"""In-process mock TAXII 2.0 / 2.1 server (and HTTP proxy) for unit tests.

Usage::

    from mock_taxii_server import MockTaxiiServer

    with MockTaxiiServer(version="2.1", auth="basic", num_objects=25,
                         max_page_size=10) as srv:
        client = TaxiiClient(auth=TaxiiAuth("basic", "user", "pass"), allow_http=True)
        root = client.resolve_api_root(srv.discovery_url)      # srv.api_root_url
        coll = client.resolve_collection(root, "Indicators")
        ...
        assert srv.requests[-1]["path"].endswith("/objects/")

Constructor arguments (all optional)
------------------------------------
version             "2.1" | "2.0" | "both" -- media types the server accepts.
                    A request whose ``Accept`` names an unsupported version
                    gets ``406``.  ``Accept: */*`` (or none) gets the
                    server's preferred version (2.1 when supported).
auth                "none" | "basic" | "bearer" | "api_key" -- checked on every
                    endpoint; failures get ``401`` (+ ``WWW-Authenticate``).
username, password  Basic credentials (default ``user`` / ``pass``).
token               Bearer token / API key value (default ``secret-token``).
api_key_header      Header carrying the API key (default ``X-API-Key``).
num_objects         Number of generated objects in the "Indicators"
                    collection (default 25).  Indicators cycle through patterns
                    for ipv4, domain, url, file hash (SHA-256 / MD5) and email.
                    ``date_added`` is strictly increasing (1 minute apart,
                    starting at ``base_date``).
other_types         If True, every 5th object is a ``malware`` SDO instead of
                    an indicator (to exercise ``match[type]``).
include_date_added  If True, objects carry a ``date_added`` property.
base_date           datetime of the first object's date_added
                    (default 2024-01-01T00:00:00Z).
max_page_size       Cap on objects per page (2.1 ``limit`` / 2.0 ``Range``).
                    Also the page size when a 2.1 client sends no ``limit``
                    (default 100 in that case).
fail_once_with      HTTP status returned by the first request only (e.g. 429,
                    503).  See also :meth:`fail_next`.
retry_after         ``Retry-After`` header value sent with injected failures.
always_status       HTTP status returned for every request (e.g. 401, 500).
omit_next           2.1: send ``more: true`` without ``next`` (client must
                    page on by date added, re-asking from just before
                    ``X-TAXII-Date-Added-Last``).
ignore_range        2.0: ignore ``Range`` and answer ``200`` with everything.
omit_date_headers   Do not send ``X-TAXII-Date-Added-First/Last``.
date_step_seconds   Seconds between consecutive date_added values of the
                    generated objects (default 60; 0 = every object shares one
                    date_added, like a bulk import).
relative_api_roots  Discovery lists API roots as relative references
                    (``/api1/`` and ``../api2``) instead of absolute URLs.
no_default          Discovery has no ``default`` API root.
redirects           ``{path: target_path}``: answer GETs of ``path`` with a
                    301 to ``target_path`` on the same server.
discovery_overrides ``{path: dict}``: serve ``dict`` as the discovery document
                    at ``path`` (``{url}`` in string values / list items is
                    replaced with the server URL).
response_delay      Seconds to sleep before answering (timeout tests).
ssl_context         ``ssl.SSLContext`` (server side) to serve https instead
                    of http.
host                Bind address (default 127.0.0.1); the port is ephemeral.

Endpoints
---------
``/taxii2/`` and ``/taxii/``         discovery (both always served; the
                                     ``discovery_url`` property returns
                                     ``/taxii2/`` unless version is "2.0").
``/api1/``                           API root "Mock API Root 1" (default).
``/api2/``                           API root "Secondary Root" (no collections).
``/apiN/collections/``               collections.
``/api1/collections/<id>/``          one collection.
``/api1/collections/<id>/objects/``  objects; honours ``added_after`` (strictly
                                     greater than), ``match[type]``,
                                     ``match[id]``, 2.1 ``limit``/``next`` and
                                     2.0 ``Range: items a-b``.
``/api1/collections/<id>/manifest/`` manifest (same filters).

Collections: ``INDICATORS_ID`` titled "Indicators" (can_read true) and
``RESTRICTED_ID`` titled "Restricted" (can_read false; objects -> 403).

Attributes / methods
--------------------
start(), stop(), context manager; ``url`` (``http://127.0.0.1:<port>``),
``discovery_url``, ``discovery_url_21``, ``discovery_url_20``,
``api_root_url``, ``api_root2_url``, ``objects_url``.
``requests``  list of dicts ``{"method", "path", "query" (dict of str->str,
              last value wins), "headers" (dict, lower-case keys), "status"}``
              appended for every request (thread-safe).
``objects``   list of all STIX objects in the Indicators collection
              (copies, without date_added unless include_date_added).
``date_added``  list of date_added strings aligned with ``objects``.
``add_objects(objs, start=None)`` append objects (date_added continues
              increasing) -- e.g. to test incremental polling.
``fail_next(status, count=1, retry_after=None, path_contains=None)``
              inject failures for the next matching requests.
``clear_requests()``.

:class:`MockProxy` is a small HTTP proxy (absolute-URI forwarding for http,
``CONNECT`` tunnelling for https) with optional Basic proxy authentication
and a ``requests`` log; see its docstring.
"""

import base64
import copy
import datetime
import hashlib
import json
import select
import socket
import threading
import time
import uuid

import http.client as http_client
import urllib.parse as urllib_parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

__all__ = ["MockTaxiiServer", "MockProxy", "INDICATORS_ID", "RESTRICTED_ID",
           "MEDIA_TAXII_21", "MEDIA_TAXII_20", "MEDIA_STIX_20", "format_ts", "parse_ts"]

MEDIA_TAXII_21 = "application/taxii+json;version=2.1"
MEDIA_TAXII_20 = "application/vnd.oasis.taxii+json; version=2.0"
MEDIA_STIX_20 = "application/vnd.oasis.stix+json; version=2.0"

INDICATORS_ID = "91a7b528-80eb-42ed-a74d-c6fbd5a26116"
RESTRICTED_ID = "52892447-4d7e-4f70-b94d-d7f22742ff63"

_UTC = datetime.timezone.utc
_DEFAULT_BASE = datetime.datetime(2024, 1, 1, 0, 0, 0, tzinfo=_UTC)


def format_ts(dt):
    """Format a datetime as a TAXII timestamp with millisecond precision."""
    dt = dt.astimezone(_UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + "{0:03d}Z".format(dt.microsecond // 1000)


def parse_ts(value):
    """Parse an RFC 3339 timestamp (``Z`` or offset, optional fraction)."""
    value = value.strip()
    if value.endswith("Z") or value.endswith("z"):
        value = value[:-1] + "+00:00"
    # Normalise fractional seconds to 6 digits for strptime.
    if "." in value:
        head, rest = value.split(".", 1)
        digits = ""
        idx = 0
        while idx < len(rest) and rest[idx].isdigit():
            digits += rest[idx]
            idx += 1
        tz = rest[idx:]
        value = head + "." + (digits + "000000")[:6] + tz
        fmt = "%Y-%m-%dT%H:%M:%S.%f%z"
    else:
        fmt = "%Y-%m-%dT%H:%M:%S%z"
    if value[-3] == ":" and value[-6] in "+-":  # %z in 3.6 wants +HHMM
        value = value[:-3] + value[-2:]
    return datetime.datetime.strptime(value, fmt)


def _pattern_for(index):
    """STIX pattern + name for the index-th generated indicator."""
    kind = index % 6
    n = index
    if kind == 0:
        ip = "198.51.100.{0}".format(n % 250 + 1)
        return "[ipv4-addr:value = '{0}']".format(ip), "Malicious IP {0}".format(ip)
    if kind == 1:
        dom = "evil{0}.example.com".format(n)
        return "[domain-name:value = '{0}']".format(dom), "Malicious domain {0}".format(dom)
    if kind == 2:
        url = "http://bad{0}.example.net/payload.exe".format(n)
        return "[url:value = '{0}']".format(url), "Malicious URL {0}".format(n)
    if kind == 3:
        digest = hashlib.sha256(str(n).encode()).hexdigest()
        return ("[file:hashes.'SHA-256' = '{0}']".format(digest),
                "Malicious file {0}".format(n))
    if kind == 4:
        email = "phish{0}@example.org".format(n)
        return "[email-addr:value = '{0}']".format(email), "Phishing sender {0}".format(email)
    digest = hashlib.md5(str(n).encode()).hexdigest()
    return ("[file:hashes.MD5 = '{0}'] OR [ipv4-addr:value = '203.0.113.{1}']".format(
        digest, n % 250 + 1), "Dropper {0}".format(n))


class _ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):  # keep test output quiet
        pass


# ---------------------------------------------------------------------------
# TAXII server
# ---------------------------------------------------------------------------

class MockTaxiiServer(object):
    """Threaded mock TAXII server; see the module docstring for the API."""

    def __init__(self, version="2.1", auth="none", username="user", password="pass",
                 token="secret-token", api_key_header="X-API-Key", num_objects=25,
                 other_types=False, include_date_added=False, base_date=None,
                 max_page_size=None, fail_once_with=None, retry_after=None,
                 always_status=None, omit_next=False, ignore_range=False,
                 omit_date_headers=False, relative_api_roots=False, no_default=False,
                 response_delay=0, ssl_context=None, host="127.0.0.1",
                 date_step_seconds=60, redirects=None, discovery_overrides=None):
        if version not in ("2.0", "2.1", "both"):
            raise ValueError("version must be '2.0', '2.1' or 'both'")
        if auth not in ("none", "basic", "bearer", "api_key"):
            raise ValueError("auth must be none, basic, bearer or api_key")
        self.version = version
        self.auth = auth
        self.username = username
        self.password = password
        self.token = token
        self.api_key_header = api_key_header
        self.other_types = other_types
        self.include_date_added = include_date_added
        # date_added values are kept at millisecond precision, the precision
        # the server advertises (format_ts, X-TAXII-Date-Added-*): with a
        # finer base date (e.g. now()), added_after=<last date added> would
        # still match the last object and every poll would get it again.
        base = base_date or _DEFAULT_BASE
        self.base_date = base.replace(microsecond=base.microsecond // 1000 * 1000)
        self.max_page_size = max_page_size
        self.retry_after = retry_after
        self.always_status = always_status
        self.omit_next = omit_next
        self.ignore_range = ignore_range
        self.omit_date_headers = omit_date_headers
        self.relative_api_roots = relative_api_roots
        self.no_default = no_default
        self.redirects = dict(redirects or {})
        self.discovery_overrides = dict(discovery_overrides or {})
        self.response_delay = response_delay
        self.ssl_context = ssl_context
        self.host = host
        self.date_step = datetime.timedelta(seconds=date_step_seconds)

        self.requests = []
        self._lock = threading.Lock()
        self._failures = []  # list of [status, remaining, retry_after, path_contains]
        if fail_once_with:
            self.fail_next(fail_once_with, 1, retry_after)
        self._records = []  # list of (datetime date_added, stix object)
        self._tokens = {}
        self._httpd = None
        self._thread = None
        self.add_objects(self._generate(num_objects))

    # ------------------------------------------------------------ data

    def _generate(self, count):
        objs = []
        for i in range(count):
            n = len(self._records) + i
            created = format_ts(self.base_date + datetime.timedelta(minutes=n))
            if self.other_types and n % 5 == 4:
                objs.append({
                    "type": "malware",
                    "spec_version": "2.1",
                    "id": "malware--{0}".format(uuid.UUID(int=n + 1)),
                    "created": created,
                    "modified": created,
                    "name": "Mock malware {0}".format(n),
                    "is_family": False,
                })
                continue
            pattern, name = _pattern_for(n)
            objs.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--{0}".format(uuid.UUID(int=n + 1)),
                "created": created,
                "modified": created,
                "name": name,
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": created,
                "indicator_types": ["malicious-activity"],
                "labels": ["malicious-activity"],
            })
        return objs

    def add_objects(self, objs, start=None, step=None):
        """Append objects with increasing date_added values.

        ``start`` (datetime) sets the first date_added; by default it follows
        the last existing record by one minute (or ``base_date``).  ``step``
        (timedelta) is the distance between consecutive objects (default
        ``date_step_seconds``; zero gives every object the same date_added).
        """
        step = self.date_step if step is None else step
        with self._lock:
            if start is None:
                if self._records:
                    start = self._records[-1][0] + datetime.timedelta(minutes=1)
                else:
                    start = self.base_date
            for i, obj in enumerate(objs):
                when = start + step * i
                when = when.replace(microsecond=when.microsecond // 1000 * 1000)
                self._records.append((when, copy.deepcopy(obj)))

    @property
    def objects(self):
        with self._lock:
            return [self._render(d, o) for d, o in self._records]

    @property
    def date_added(self):
        with self._lock:
            return [format_ts(d) for d, _ in self._records]

    def _render(self, date_added, obj):
        obj = copy.deepcopy(obj)
        if self.include_date_added:
            obj["date_added"] = format_ts(date_added)
        return obj

    # ------------------------------------------------------------ control

    def fail_next(self, status, count=1, retry_after=None, path_contains=None):
        """Answer the next ``count`` requests (whose path contains
        ``path_contains``, if given) with ``status``."""
        with self._lock:
            self._failures.append([int(status), int(count), retry_after, path_contains])

    def clear_requests(self):
        with self._lock:
            del self.requests[:]

    def start(self):
        handler = type("BoundHandler", (_TaxiiHandler,), {"mock": self})
        self._httpd = _ThreadingHTTPServer((self.host, 0), handler)
        if self.ssl_context is not None:
            self._httpd.socket = self.ssl_context.wrap_socket(
                self._httpd.socket, server_side=True)
        self._thread = threading.Thread(target=self._httpd.serve_forever,
                                        kwargs={"poll_interval": 0.05})
        self._thread.daemon = True
        self._thread.start()
        return self

    def stop(self):
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._thread.join(5)
            self._httpd = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    # ------------------------------------------------------------ URLs

    @property
    def port(self):
        return self._httpd.server_address[1]

    @property
    def url(self):
        scheme = "https" if self.ssl_context is not None else "http"
        return "{0}://{1}:{2}".format(scheme, self.host, self.port)

    @property
    def discovery_url_21(self):
        return self.url + "/taxii2/"

    @property
    def discovery_url_20(self):
        return self.url + "/taxii/"

    @property
    def discovery_url(self):
        return self.discovery_url_20 if self.version == "2.0" else self.discovery_url_21

    @property
    def api_root_url(self):
        return self.url + "/api1/"

    @property
    def api_root2_url(self):
        return self.url + "/api2/"

    @property
    def objects_url(self):
        return "{0}collections/{1}/objects/".format(self.api_root_url, INDICATORS_ID)

    # ------------------------------------------------------------ helpers used by handler

    def _pop_failure(self, path):
        with self._lock:
            for failure in self._failures:
                status, remaining, retry_after, contains = failure
                if remaining > 0 and (not contains or contains in path):
                    failure[1] -= 1
                    return status, retry_after
        return None

    def _log(self, entry):
        with self._lock:
            self.requests.append(entry)

    def _new_token(self, offset):
        token = base64.urlsafe_b64encode(uuid.uuid4().bytes).decode().rstrip("=")
        with self._lock:
            self._tokens[token] = offset
        return token

    def _token_offset(self, token):
        with self._lock:
            return self._tokens.get(token)

    def _filtered(self, query):
        """Records matching added_after / match[type] / match[id]."""
        with self._lock:
            records = list(self._records)
        after = query.get("added_after")
        if after:
            after_dt = parse_ts(after)
            records = [r for r in records if r[0] > after_dt]
        types = query.get("match[type]")
        if types:
            wanted = set(t.strip() for t in types.split(","))
            records = [r for r in records if r[1].get("type") in wanted]
        ids = query.get("match[id]")
        if ids:
            wanted = set(t.strip() for t in ids.split(","))
            records = [r for r in records if r[1].get("id") in wanted]
        return records

    def collections(self, root):
        if root != "api1":
            return []
        if self.version == "2.0":
            media = [MEDIA_STIX_20]
        elif self.version == "2.1":
            media = [MEDIA_TAXII_21]
        else:
            media = [MEDIA_TAXII_21, MEDIA_STIX_20]
        return [
            {"id": INDICATORS_ID, "title": "Indicators",
             "description": "Mock indicator feed", "alias": "indicators-feed",
             "can_read": True, "can_write": False, "media_types": media},
            {"id": RESTRICTED_ID, "title": "Restricted",
             "description": "Not readable by this account",
             "can_read": False, "can_write": False, "media_types": media},
        ]


class _TaxiiHandler(BaseHTTPRequestHandler):
    """Request handler; ``mock`` is bound to the owning MockTaxiiServer."""

    mock = None  # type: MockTaxiiServer
    server_version = "MockTAXII/1.0"
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):  # silence stderr
        pass

    # -------------------------------------------------- plumbing

    def _send(self, status, body=None, content_type=None, headers=None):
        payload = b""
        if body is not None:
            payload = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        # Record the request *before* answering so that a client which has
        # received the response always finds it in ``requests``.
        self._record(status)
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _error(self, status, title, version, headers=None):
        media = MEDIA_TAXII_21 if version == "2.1" else MEDIA_TAXII_20
        body = {"title": title, "http_status": str(status)}
        self._send(status, body, media, headers)

    def _negotiate(self, objects_endpoint):
        """Return the version to answer with, or None when not acceptable."""
        accept = (self.headers.get("Accept") or "").lower().replace(" ", "")
        supported = ["2.1", "2.0"] if self.mock.version == "both" else [self.mock.version]
        if not accept or accept.startswith("*/*") or accept == "application/json":
            return supported[0]
        if "vnd.oasis.taxii+json" in accept or "vnd.oasis.stix+json" in accept:
            wanted = "2.0"
            if objects_endpoint and "vnd.oasis.stix+json" not in accept:
                wanted = None  # 2.0 objects endpoint requires the STIX media type
        elif "taxii+json" in accept:
            wanted = "2.0" if "version=2.0" in accept else "2.1"
        else:
            wanted = None
        return wanted if wanted in supported else None

    def _authorized(self):
        mock = self.mock
        if mock.auth == "none":
            return True
        if mock.auth == "basic":
            expected = "Basic " + base64.b64encode(
                "{0}:{1}".format(mock.username, mock.password).encode()).decode()
            return self.headers.get("Authorization") == expected
        if mock.auth == "bearer":
            return self.headers.get("Authorization") == "Bearer " + mock.token
        return self.headers.get(mock.api_key_header) == mock.token

    # -------------------------------------------------- entry points

    def _record(self, status):
        if self._recorded:
            return
        self._recorded = True
        self.mock._log({
            "method": self.command,
            "path": self._parsed.path,
            "query": self._query,
            "headers": dict((k.lower(), v) for k, v in self.headers.items()),
            "status": status,
        })

    def do_GET(self):
        self._recorded = False
        self._parsed = urllib_parse.urlsplit(self.path)
        self._query = dict(urllib_parse.parse_qsl(self._parsed.query, keep_blank_values=True))
        try:
            self._dispatch(self._parsed.path, self._query)
        finally:
            self._record(None)  # only if no response was sent (handler error)

    do_HEAD = do_GET

    def _dispatch(self, path, query):
        mock = self.mock
        if mock.response_delay:
            time.sleep(mock.response_delay)
        pref = "2.1" if mock.version in ("2.1", "both") else "2.0"
        if mock.always_status:
            self._error(mock.always_status, "Injected status", pref)
            return
        failure = mock._pop_failure(path)
        if failure:
            status, retry_after = failure
            headers = {}
            ra = retry_after if retry_after is not None else mock.retry_after
            if ra is not None:
                headers["Retry-After"] = str(ra)
            self._error(status, "Injected failure", pref, headers)
            return
        if path in mock.redirects:
            self._send(301, b"", headers={"Location": mock.url + mock.redirects[path]})
            return
        if not self._authorized():
            self._error(401, "Unauthorized", pref,
                        {"WWW-Authenticate": 'Basic realm="taxii"'})
            return

        segments = [s for s in path.split("/") if s]
        is_objects = (len(segments) == 4 and segments[1] == "collections"
                      and segments[3] == "objects")
        version = self._negotiate(is_objects)
        if version is None:
            self._error(406, "Not Acceptable", pref)
            return
        media = MEDIA_TAXII_21 if version == "2.1" else MEDIA_TAXII_20

        if not path.endswith("/"):
            self._error(404, "Not Found (TAXII URLs end with '/')", version)
            return
        if path in mock.discovery_overrides:
            self._send(200, self._override(mock.discovery_overrides[path]), media)
            return
        if segments in (["taxii2"], ["taxii"]):
            self._send(200, self._discovery(), media)
            return
        if not segments or segments[0] not in ("api1", "api2"):
            self._error(404, "Not Found", version)
            return
        root = segments[0]
        if len(segments) == 1:
            self._send(200, self._api_root(root), media)
            return
        if segments[1] != "collections":
            self._error(404, "Not Found", version)
            return
        colls = dict((c["id"], c) for c in mock.collections(root))
        if len(segments) == 2:
            body = {"collections": list(colls.values())} if colls else {}
            self._send(200, body, media)
            return
        coll = colls.get(segments[2])
        if coll is None:
            self._error(404, "Collection not found", version)
            return
        if len(segments) == 3:
            self._send(200, coll, media)
            return
        if len(segments) == 4 and segments[3] in ("objects", "manifest"):
            if not coll["can_read"]:
                self._error(403, "Forbidden: no read access to collection", version)
                return
            if segments[3] == "objects":
                self._objects(query, version)
            else:
                self._manifest(query, version, media)
            return
        self._error(404, "Not Found", version)

    # -------------------------------------------------- documents

    def _discovery(self):
        mock = self.mock
        if mock.relative_api_roots:
            # Relative references resolve against the discovery URL
            # (/taxii2/ or /taxii/): "/api1/" -> /api1/, "../api2" -> /api2
            # (the client must add the trailing slash).
            roots = ["/api1/", "../api2"]
            default = "/api1/"
        else:
            roots = [mock.api_root_url, mock.api_root2_url]
            default = mock.api_root_url
        doc = {"title": "Mock TAXII Server", "description": "Unit test server",
               "contact": "test@example.com", "api_roots": roots}
        if not mock.no_default:
            doc["default"] = default
        return doc

    def _override(self, doc):
        def fill(value):
            if isinstance(value, list):
                return [fill(v) for v in value]
            if isinstance(value, str):
                return value.replace("{url}", self.mock.url)
            return value
        return dict((k, fill(v)) for k, v in doc.items())

    def _api_root(self, root):
        mock = self.mock
        if mock.version == "2.0":
            versions = ["taxii-2.0"]
        elif mock.version == "2.1":
            versions = [MEDIA_TAXII_21]
        else:
            versions = [MEDIA_TAXII_21, "taxii-2.0"]
        return {"title": "Mock API Root 1" if root == "api1" else "Secondary Root",
                "description": "Mock API root", "versions": versions,
                "max_content_length": 104857600}

    def _date_headers(self, records):
        if self.mock.omit_date_headers or not records:
            return {}
        return {"X-TAXII-Date-Added-First": format_ts(records[0][0]),
                "X-TAXII-Date-Added-Last": format_ts(records[-1][0])}

    def _objects(self, query, version):
        mock = self.mock
        records = mock._filtered(query)
        if version == "2.1":
            offset = 0
            token = query.get("next")
            if token:
                offset = mock._token_offset(token)
                if offset is None:
                    self._error(400, "Invalid next token", version)
                    return
            limit = query.get("limit")
            try:
                limit = int(limit) if limit else (mock.max_page_size or 100)
            except ValueError:
                self._error(400, "Invalid limit", version)
                return
            if mock.max_page_size:
                limit = min(limit, mock.max_page_size)
            limit = max(1, limit)
            page = records[offset:offset + limit]
            more = offset + limit < len(records)
            body = {"more": more}
            if page:
                body["objects"] = [mock._render(d, o) for d, o in page]
            if more and not mock.omit_next:
                body["next"] = mock._new_token(offset + limit)
            self._send(200, body, MEDIA_TAXII_21, self._date_headers(page))
            return

        # TAXII 2.0
        total = len(records)
        rng = self.headers.get("Range")
        bundle_id = "bundle--{0}".format(uuid.uuid4())
        if rng and not mock.ignore_range:
            try:
                unit, span = rng.split(" ", 1) if " " in rng else rng.split("=", 1)
                start_s, end_s = span.split("-", 1)
                start, end = int(start_s), int(end_s)
                if unit.strip() != "items" or end < start:
                    raise ValueError
            except ValueError:
                self._error(400, "Malformed Range header", version)
                return
            if mock.max_page_size:
                end = min(end, start + mock.max_page_size - 1)
            if start >= total:
                self._error(416, "Requested Range Not Satisfiable", version,
                            {"Content-Range": "items */{0}".format(total)})
                return
            end = min(end, total - 1)
            page = records[start:end + 1]
            body = {"type": "bundle", "id": bundle_id, "spec_version": "2.0",
                    "objects": [mock._render(d, o) for d, o in page]}
            headers = {"Content-Range": "items {0}-{1}/{2}".format(start, end, total)}
            headers.update(self._date_headers(page))
            self._send(206, body, MEDIA_STIX_20, headers)
            return
        body = {"type": "bundle", "id": bundle_id, "spec_version": "2.0",
                "objects": [mock._render(d, o) for d, o in records]}
        self._send(200, body, MEDIA_STIX_20, self._date_headers(records))

    def _manifest(self, query, version, media):
        records = self.mock._filtered(query)
        entries = []
        for date_added, obj in records:
            entries.append({"id": obj["id"], "date_added": format_ts(date_added),
                            "version": obj.get("modified"),
                            "media_type": "application/stix+json;version=2.1"})
        body = {"objects": entries}
        if version == "2.1":
            body["more"] = False
        self._send(200, body, media, self._date_headers(records))


# ---------------------------------------------------------------------------
# HTTP proxy
# ---------------------------------------------------------------------------

class MockProxy(object):
    """Minimal forwarding HTTP proxy for tests.

    * ``GET http://host/...`` (absolute URI) is forwarded to the target.
    * ``CONNECT host:port`` opens a raw TCP tunnel (used for https targets).
    * ``username``/``password`` -> require ``Proxy-Authorization: Basic``
      (``407`` otherwise).
    * ``requests`` logs ``{"method", "target", "proxy_authorization"}``.
    * Use as a context manager; ``url`` is ``http://127.0.0.1:<port>`` and
      ``proxy_url(with_auth=True)`` includes the credentials.
    """

    def __init__(self, username=None, password=None, host="127.0.0.1"):
        self.username = username
        self.password = password
        self.host = host
        self.requests = []
        self._lock = threading.Lock()
        self._httpd = None
        self._thread = None

    def start(self):
        handler = type("BoundProxyHandler", (_ProxyHandler,), {"proxy": self})
        self._httpd = _ThreadingHTTPServer((self.host, 0), handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever,
                                        kwargs={"poll_interval": 0.05})
        self._thread.daemon = True
        self._thread.start()
        return self

    def stop(self):
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._thread.join(5)
            self._httpd = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    @property
    def url(self):
        return "http://{0}:{1}".format(self.host, self._httpd.server_address[1])

    def proxy_url(self, with_auth=True):
        if with_auth and self.username:
            return "http://{0}:{1}@{2}:{3}".format(
                urllib_parse.quote(self.username, safe=""),
                urllib_parse.quote(self.password or "", safe=""),
                self.host, self._httpd.server_address[1])
        return self.url

    def _log(self, entry):
        with self._lock:
            self.requests.append(entry)


class _ProxyHandler(BaseHTTPRequestHandler):
    proxy = None  # type: MockProxy
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        pass

    def _check_auth(self):
        header = self.headers.get("Proxy-Authorization")
        self.proxy._log({"method": self.command, "target": self.path,
                         "proxy_authorization": header})  # logged before answering
        if not self.proxy.username:
            return True
        expected = "Basic " + base64.b64encode("{0}:{1}".format(
            self.proxy.username, self.proxy.password or "").encode()).decode()
        if header == expected:
            return True
        self.send_response(407)
        self.send_header("Proxy-Authenticate", 'Basic realm="proxy"')
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def do_CONNECT(self):
        if not self._check_auth():
            return
        host, _, port = self.path.rpartition(":")
        try:
            upstream = socket.create_connection((host, int(port)), timeout=10)
        except OSError:
            self.send_error(502)
            return
        self.send_response(200, "Connection established")
        self.end_headers()
        conns = [self.connection, upstream]
        try:
            while True:
                readable, _, errored = select.select(conns, [], conns, 10)
                if errored or not readable:
                    break
                done = False
                for sock in readable:
                    data = sock.recv(65536)
                    if not data:
                        done = True
                        break
                    (upstream if sock is self.connection else self.connection).sendall(data)
                if done:
                    break
        except OSError:
            pass
        finally:
            upstream.close()
        self.close_connection = True

    def do_GET(self):
        if not self._check_auth():
            return
        target = urllib_parse.urlsplit(self.path)
        conn = http_client.HTTPConnection(target.hostname, target.port or 80, timeout=10)
        path = target.path + ("?" + target.query if target.query else "")
        headers = dict((k, v) for k, v in self.headers.items()
                       if k.lower() not in ("proxy-authorization", "proxy-connection",
                                            "connection"))
        try:
            conn.request(self.command, path, headers=headers)
            resp = conn.getresponse()
            body = resp.read()
        except OSError:
            self.send_error(502)
            return
        finally:
            conn.close()
        self.send_response(resp.status, resp.reason)
        for key, value in resp.getheaders():
            if key.lower() not in ("connection", "transfer-encoding", "content-length"):
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
