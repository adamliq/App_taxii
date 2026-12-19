"""TAXII 2.0 / 2.1 HTTP client (Python standard library only).

This module implements the client side of the OASIS TAXII 2.0 and 2.1
specifications as needed by licoryx_taxii:

* Server discovery, API root information, collection listing and resolution
  (by id, alias or title, like the Splunk ES Threat Intelligence Framework
  which addresses collections by name).
* Object retrieval with both pagination styles:

  - TAXII 2.1: ``limit`` / ``next`` query parameters and the
    ``{"more": bool, "next": str, "objects": [...]}`` envelope.  When a server
    says ``more`` but sends no ``next`` token, paging continues inclusively
    with ``added_after`` = 1 ms before ``X-TAXII-Date-Added-Last`` (objects
    already returned are dropped), and stops when no new object appears.
  - TAXII 2.0: ``Range: items N-M`` request header, ``206 Partial Content`` and
    ``Content-Range: items N-M/T`` response header, STIX bundle body.  A server
    that ignores ``Range`` (``200``) is treated as returning a single page.
    Paging can start at an offset (to resume an interrupted pagination).

* Version negotiation (``version="auto"``): TAXII 2.1 media types are tried
  first and the client falls back to 2.0 when the server answers 406/415 or
  identifies itself as 2.0 through its ``Content-Type`` / API root versions.
* Retries with exponential backoff for 429/502/503/504 and transient network
  errors, honouring ``Retry-After`` (seconds or HTTP date, capped at 300 s).
* Authentication: HTTP Basic, Bearer token, API key header, and mutual TLS
  with a client certificate held in Splunk's credential manager.  PEM material
  is written to private temporary files only for the duration of
  ``SSLContext.load_cert_chain`` and deleted immediately afterwards.
* TLS verification is always enabled.  Extra trusted CAs (private PKI) can be
  supplied as PEM text; they are loaded with ``cadata`` (never written to disk).
* Optional HTTP proxy (``https`` targets are tunnelled with ``CONNECT``).
  Proxy environment variables are deliberately ignored: only the proxy that
  is configured in the add-on is used.
* A response size guard (:data:`MAX_RESPONSE_BYTES`).
* :class:`TaxiiError` carries an HTTP status, a redacted URL, a truncated
  response body and an actionable ``hint`` for troubleshooting.

Secrets (passwords, tokens, API keys, private keys, proxy credentials) are
never written to logs or included in exception messages.  URLs are redacted
(user-info and credential-looking query parameters) before being logged or
stored on exceptions.
"""

import base64
import email.utils
import json
import logging
import os
import re
import socket
import ssl
import tempfile
import time
import datetime
import http.client as http_client
import urllib.error as urllib_error
import urllib.parse as urllib_parse
import urllib.request as urllib_request

from . import TAXII_20, TAXII_21, USER_AGENT

__all__ = [
    "TaxiiError",
    "TaxiiAuth",
    "TaxiiClient",
    "TaxiiResponse",
    "ObjectPage",
    "MEDIA_TAXII_21",
    "MEDIA_TAXII_20",
    "MEDIA_STIX_20",
    "MAX_RESPONSE_BYTES",
    "redact_url",
    "ensure_trailing_slash",
]

_LOG = logging.getLogger(__name__)
_LOG.addHandler(logging.NullHandler())

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

#: TAXII 2.1 media type (used for every endpoint, including objects).
MEDIA_TAXII_21 = "application/taxii+json;version=2.1"
#: TAXII 2.0 media type for discovery / API root / collections endpoints.
MEDIA_TAXII_20 = "application/vnd.oasis.taxii+json; version=2.0"
#: TAXII 2.0 media type for the objects endpoint (STIX 2.0 bundle).
MEDIA_STIX_20 = "application/vnd.oasis.stix+json; version=2.0"

#: Largest response body the client accepts (bytes).
MAX_RESPONSE_BYTES = 100 * 1024 * 1024

#: HTTP statuses that are retried with backoff.
RETRY_STATUSES = (429, 502, 503, 504)

#: Upper bound (seconds) for any single backoff / Retry-After wait.
MAX_RETRY_WAIT = 300.0

#: Maximum characters of a response body kept on a TaxiiError.
MAX_ERROR_BODY = 2000

_READ_CHUNK = 64 * 1024

_VALID_VERSIONS = ("auto", TAXII_20, TAXII_21)

# Query parameter names whose values are masked in logged / reported URLs.
_SECRET_PARAM_RE = re.compile(
    r"(key|token|secret|password|passwd|pwd|auth|signature|sig|session)", re.I
)

_CONTENT_RANGE_RE = re.compile(r"items\s+(\d+)\s*-\s*(\d+)\s*/\s*(\d+|\*)", re.I)

_STATUS_HINTS = {
    400: "The server rejected the request parameters. Check the feed filters "
         "(object types, initial lookback / added_after) and page size.",
    401: "Authentication failed. Check the credential selected for this feed "
         "(auth type, username/password, API key header name or token) in "
         "Configuration > Credentials.",
    403: "The server accepted the credential but the account is not allowed to "
         "access this resource. Ask the TAXII provider to grant the account "
         "read access to the API root / collection.",
    404: "Not found. Check the URL (discovery URL or API root URL), the API "
         "root and the collection id/title. TAXII URLs normally end with '/'.",
    405: "Method not allowed. The URL probably points to the wrong TAXII "
         "endpoint; check the discovery / API root URL.",
    413: "The response is too large for the server to send. Reduce the page size.",
    416: "Requested range not satisfiable: the server could not return the "
         "requested page. Reduce the page size or reset the feed checkpoint.",
    429: "The server is rate limiting requests. Increase the polling interval "
         "or reduce the page size.",
    500: "The TAXII server reported an internal error. Retry later or contact "
         "the TAXII provider.",
    502: "A gateway between Splunk and the TAXII server failed. Retry later; "
         "if a proxy is configured check that it can reach the server.",
    503: "The TAXII server is unavailable. Retry later or contact the provider.",
    504: "A gateway between Splunk and the TAXII server timed out. Retry later "
         "or increase the timeout.",
}

_SSL_VERIFY_HINT = (
    "The server certificate could not be verified. If the server uses a "
    "private or internal certificate authority, paste the issuing CA "
    "certificate(s) (PEM) into the credential's CA bundle. If a proxy "
    "intercepts TLS, add the proxy's CA. Certificate verification cannot be "
    "disabled."
)
_SSL_HANDSHAKE_HINT = (
    "The TLS handshake failed. Check whether the server requires a client "
    "certificate (mutual TLS: set the client certificate and key in the "
    "credential), and that the URL/port is really a TLS (https) endpoint."
)
_DNS_HINT = (
    "DNS lookup failed for host {host}. Check the host name in the URL. If "
    "Splunk can only reach the internet through a proxy, enable the proxy for "
    "this feed."
)
_TIMEOUT_HINT = (
    "The connection timed out after {timeout}s. Check that the TAXII server "
    "is reachable from Splunk (Splunk Cloud outbound access / firewall rules), "
    "check the proxy settings, or increase the timeout."
)
_REFUSED_HINT = (
    "The connection was refused or reset. Check the host and port in the URL, "
    "firewall rules, and the proxy settings."
)
_PROXY_HINT = (
    "The proxy refused or failed the connection ({detail}). Check the proxy "
    "host, port and credentials in Configuration > Proxy."
)
_VERSION_HINT = (
    "The server does not accept the TAXII {version} media type. Set the feed's "
    "TAXII version to {other} (or 'auto')."
)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def redact_url(url):
    """Return ``url`` without user-info and with credential-like query values masked.

    Safe to log or display.  Returns the input unchanged when it cannot be
    parsed.
    """
    if not url:
        return url
    try:
        parts = urllib_parse.urlsplit(url)
    except ValueError:
        return "<unparseable url>"
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "***@" + netloc.rsplit("@", 1)[1]
    query = parts.query
    if query:
        pairs = urllib_parse.parse_qsl(query, keep_blank_values=True)
        if any(_SECRET_PARAM_RE.search(k) for k, _ in pairs):
            query = urllib_parse.urlencode(
                [(k, "********" if _SECRET_PARAM_RE.search(k) else v) for k, v in pairs]
            )
    return urllib_parse.urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def ensure_trailing_slash(url):
    """Ensure the *path* of ``url`` ends with ``/`` (query string preserved)."""
    if not url:
        return url
    parts = urllib_parse.urlsplit(url)
    path = parts.path or "/"
    if not path.endswith("/"):
        path += "/"
    return urllib_parse.urlunsplit((parts.scheme, parts.netloc, path, parts.query, parts.fragment))


def _normalise_url_for_compare(url):
    parts = urllib_parse.urlsplit(ensure_trailing_slash(url.strip()))
    netloc = parts.netloc.lower()
    # Drop default ports so https://h:443/x/ == https://h/x/
    if parts.scheme == "https" and netloc.endswith(":443"):
        netloc = netloc[:-4]
    elif parts.scheme == "http" and netloc.endswith(":80"):
        netloc = netloc[:-3]
    return urllib_parse.urlunsplit((parts.scheme.lower(), netloc, parts.path, "", ""))


def url_origin(url):
    """Return ``(scheme, host, port)`` of ``url`` (lower case, default port
    filled in); ``None`` when the URL cannot be parsed."""
    try:
        parts = urllib_parse.urlsplit((url or "").strip())
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        port = parts.port or {"https": 443, "http": 80}.get(scheme)
    except ValueError:
        return None
    if not scheme or not host:
        return None
    return scheme, host, port


def same_origin(a, b):
    """True when two URLs share scheme, host and port."""
    oa = url_origin(a)
    return oa is not None and oa == url_origin(b)


def step_back(timestamp):
    """Return the RFC 3339 timestamp 1 ms (or more) before ``timestamp``.

    TAXII ``added_after`` is exclusive; asking for ``added_after`` just
    before a boundary date returns the objects *at* that date again, which
    is needed to resume a pagination that stopped in the middle of a group
    of objects sharing one ``date_added``.  ``None`` when unparseable.
    """
    from . import stix  # local: stix does not import the client
    import math

    epoch = stix.parse_timestamp(timestamp)
    if epoch is None:
        return None
    millis = math.floor(epoch * 1000.0) - 1
    return stix.format_timestamp(millis / 1000.0)


def object_key(obj):
    """Identity of one object version (``id|modified``) for de-duplication;
    ``None`` for objects without an id."""
    if not isinstance(obj, dict) or not obj.get("id"):
        return None
    return "{0}|{1}".format(obj.get("id"), obj.get("modified") or obj.get("created") or "")


def _http_date_to_rfc3339(value):
    """Convert an HTTP ``Date`` header to an RFC 3339 timestamp (or None)."""
    if not value:
        return None
    try:
        parsed = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    from . import stix
    return stix.format_timestamp(parsed.timestamp())


def _truncate(text, limit=MAX_ERROR_BODY):
    if text is None:
        return None
    if len(text) > limit:
        return text[:limit] + "...[truncated]"
    return text


def _decode_body(body):
    if body is None:
        return None
    if isinstance(body, bytes):
        return body.decode("utf-8", "replace")
    return str(body)


def _parse_retry_after(value, now=None):
    """Parse a Retry-After header (delta-seconds or HTTP-date) into seconds.

    Returns ``None`` when absent/unparseable.  The result is clamped to
    ``[0, MAX_RETRY_WAIT]``.
    """
    if value is None:
        return None
    value = str(value).strip()
    if not value:
        return None
    seconds = None
    try:
        seconds = float(value)
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(value)
        except (TypeError, ValueError, IndexError):
            when = None
        if when is None:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=datetime.timezone.utc)
        now = now if now is not None else time.time()
        seconds = when.timestamp() - now
    return max(0.0, min(float(seconds), MAX_RETRY_WAIT))


def _media_version(content_type):
    """Infer the TAXII version from a response Content-Type (or None)."""
    if not content_type:
        return None
    ct = content_type.lower().replace(" ", "")
    if "vnd.oasis.taxii+json" in ct or "vnd.oasis.stix+json" in ct:
        return TAXII_20
    if "version=2.0" in ct:
        return TAXII_20
    if "taxii+json" in ct and "version=2.1" in ct:
        return TAXII_21
    return None


def _host_of(url):
    try:
        return urllib_parse.urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _http_error_message(status, reason, url, body_text):
    """Compose a readable message, including TAXII error ``title``/``description``."""
    msg = "HTTP {0}{1} from {2}".format(status, (" " + reason) if reason else "", redact_url(url))
    detail = None
    if body_text:
        try:
            data = json.loads(body_text)
        except ValueError:
            data = None
        if isinstance(data, dict):
            parts = [str(data[k]) for k in ("title", "description") if data.get(k)]
            if parts:
                detail = ": ".join(parts)
    if detail:
        msg += " - " + _truncate(detail, 300)
    return msg


# --------------------------------------------------------------------------
# Exceptions and value objects
# --------------------------------------------------------------------------

class TaxiiError(Exception):
    """Error talking to a TAXII server.

    Attributes:
        status: HTTP status code, or ``None`` for network/TLS/protocol errors.
        url: The (redacted) URL of the failing request.
        body: Response body text truncated to 2000 characters, or ``None``.
        hint: Human-readable remediation advice, or ``None``.

    ``str(error)`` is the message only; display ``error.hint`` separately.
    Messages and attributes never contain secrets.
    """

    def __init__(self, message, status=None, url=None, body=None, hint=None):
        super(TaxiiError, self).__init__(message)
        self.message = message
        self.status = status
        self.url = redact_url(url) if url else url
        self.body = _truncate(_decode_body(body))
        self.hint = hint

    def __str__(self):
        return self.message

    def __repr__(self):
        return "TaxiiError(status={0!r}, message={1!r})".format(self.status, self.message)


_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")


class TaxiiAuth(object):
    """Credentials for a TAXII server, as stored in the credential manager.

    ``auth_type`` is one of ``none``, ``basic``, ``bearer`` (token in
    ``api_key``), or ``api_key`` (``api_key`` sent in header
    ``api_key_header``, default ``X-API-Key``).  Client certificate / key and
    extra CA bundle are PEM strings and apply to any auth type.
    """

    AUTH_TYPES = ("none", "basic", "bearer", "api_key")
    DEFAULT_API_KEY_HEADER = "X-API-Key"

    def __init__(self, auth_type="none", username=None, password=None,
                 api_key_header=None, api_key=None,
                 client_cert_pem=None, client_key_pem=None, ca_bundle_pem=None):
        auth_type = (auth_type or "none").strip().lower()
        if auth_type not in self.AUTH_TYPES:
            raise TaxiiError(
                "Unsupported auth type '{0}'".format(auth_type),
                hint="Use one of: " + ", ".join(self.AUTH_TYPES),
            )
        self.auth_type = auth_type
        # Values pasted from files often end with a newline: strip it.  Any
        # control character left would make http.client raise an exception
        # whose message contains the whole header value (the secret), so
        # such values are refused here without ever echoing them.
        self.username = self._clean("username", (username or "").strip()) or None
        self.password = self._clean("password", (password or "").strip("\r\n")) or None
        self.api_key_header = self._clean(
            "api_key_header", (api_key_header or "").strip()) or self.DEFAULT_API_KEY_HEADER
        if not _HEADER_NAME_RE.match(self.api_key_header):
            raise TaxiiError(
                "Credential field 'api_key_header' is not a valid HTTP header name",
                hint="Use a header name such as X-API-Key (letters, digits and '-').")
        self.api_key = self._clean("api_key", (api_key or "").strip()) or None
        self.client_cert_pem = (client_cert_pem or "").strip() or None
        self.client_key_pem = (client_key_pem or "").strip() or None
        self.ca_bundle_pem = (ca_bundle_pem or "").strip() or None

    @staticmethod
    def _clean(field, value):
        if any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
            raise TaxiiError(
                "Credential field '{0}' contains control characters (e.g. a line "
                "break)".format(field),
                hint="Edit the credential in Configuration > Credentials and enter the "
                     "{0} again without line breaks or other control characters.".format(field))
        return value

    def missing_fields(self):
        """Return the names of fields required by ``auth_type`` that are empty."""
        missing = []
        if self.auth_type == "basic":
            if not self.username:
                missing.append("username")
            if not self.password:
                missing.append("password")
        elif self.auth_type in ("bearer", "api_key"):
            if not self.api_key:
                missing.append("api_key")
        if self.client_key_pem and not self.client_cert_pem:
            missing.append("client_cert_pem")
        return missing

    def headers(self):
        """Return the HTTP authentication header(s) for this credential."""
        if self.auth_type == "basic":
            raw = "{0}:{1}".format(self.username or "", self.password or "").encode("utf-8")
            return {"Authorization": "Basic " + base64.b64encode(raw).decode("ascii")}
        if self.auth_type == "bearer" and self.api_key:
            return {"Authorization": "Bearer " + self.api_key}
        if self.auth_type == "api_key" and self.api_key:
            return {self.api_key_header: self.api_key}
        return {}

    def header_names(self):
        """Names of the headers returned by :meth:`headers` (lower-case)."""
        return [h.lower() for h in self.headers()]

    def redacted(self):
        """Return a description of the credential that is safe to display."""
        def mask(value):
            return "********" if value else ""
        return {
            "auth_type": self.auth_type,
            "username": self.username or "",
            "password": mask(self.password),
            "api_key_header": self.api_key_header if self.auth_type == "api_key" else "",
            "api_key": mask(self.api_key),
            "client_cert": "configured" if self.client_cert_pem else "",
            "client_key": "configured" if self.client_key_pem else "",
            "ca_bundle": "configured" if self.ca_bundle_pem else "",
        }

    def __repr__(self):
        return "TaxiiAuth({0!r})".format(self.redacted())


class TaxiiResponse(object):
    """A successful (2xx) HTTP response."""

    def __init__(self, status, headers, body, url, elapsed_ms):
        self.status = status
        self.headers = headers  # dict with lower-case keys
        self.body = body
        self.url = url
        self.elapsed_ms = elapsed_ms

    @property
    def content_type(self):
        return self.headers.get("content-type", "")

    def json(self):
        """Parse the body as JSON; raise :class:`TaxiiError` when it is not JSON."""
        try:
            text = self.body.decode("utf-8-sig")
            return json.loads(text)
        except (UnicodeDecodeError, ValueError) as exc:
            raise TaxiiError(
                "Response from {0} is not valid JSON ({1})".format(
                    redact_url(self.url), exc.__class__.__name__),
                status=self.status, url=self.url, body=self.body,
                hint="The URL does not look like a TAXII endpoint (content-type "
                     "'{0}'). Check the URL; a login page or proxy error page "
                     "may have been returned.".format(self.content_type or "none"),
            )

    def __repr__(self):
        return "TaxiiResponse(status={0}, url={1!r}, bytes={2})".format(
            self.status, redact_url(self.url), len(self.body or b""))


class ObjectPage(object):
    """One page of objects from a collection's objects endpoint.

    Attributes:
        objects: STIX objects in this page.
        more: ``True`` when the server indicated further pages.
        next_token: TAXII 2.1 ``next`` token to request the following page,
            ``None`` when no more pages or for TAXII 2.0.
        date_added_first / date_added_last: ``X-TAXII-Date-Added-First`` /
            ``-Last`` headers, falling back to the earliest / latest
            ``date_added`` embedded in the objects; ``None`` when the server
            reports neither (the STIX ``modified`` time is never used: it is
            the producer's clock, not the date the server added the object).
        server_date: the response ``Date`` header as RFC 3339 (server clock),
            or ``None``.
        next_offset: TAXII 2.0 only: the ``Range`` offset of the following
            page (``None`` for 2.1).
        status, url, elapsed_ms: details of the HTTP request (diagnostics).
        total: TAXII 2.0 ``Content-Range`` total, when known.
    """

    def __init__(self, objects, more=False, next_token=None, date_added_first=None,
                 date_added_last=None, status=None, url=None, elapsed_ms=None, total=None,
                 server_date=None, next_offset=None):
        self.objects = objects
        self.more = more
        self.next_token = next_token
        self.date_added_first = date_added_first
        self.date_added_last = date_added_last
        self.status = status
        self.url = url
        self.elapsed_ms = elapsed_ms
        self.total = total
        self.server_date = server_date
        self.next_offset = next_offset

    def __len__(self):
        return len(self.objects)

    def __repr__(self):
        return ("ObjectPage(objects={0}, more={1}, next_token={2!r}, "
                "date_added_first={3!r}, date_added_last={4!r})").format(
                    len(self.objects), self.more, self.next_token,
                    self.date_added_first, self.date_added_last)


# --------------------------------------------------------------------------
# urllib plumbing
# --------------------------------------------------------------------------

class _SafeRedirectHandler(urllib_request.HTTPRedirectHandler):
    """Follow redirects without leaking credentials or downgrading to http.

    * A redirect from https to a non-https URL is refused (unless the client
      allows http, which is for unit tests only).
    * Authentication headers are dropped when the redirect leaves the
      original host.
    """

    def __init__(self, allow_http, auth_header_names):
        self._allow_http = allow_http
        self._auth_header_names = set(h.lower() for h in auth_header_names)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        scheme = urllib_parse.urlsplit(newurl).scheme.lower()
        if scheme != "https" and not (self._allow_http and scheme == "http"):
            raise TaxiiError(
                "Refusing to follow redirect from {0} to non-https URL {1}".format(
                    redact_url(req.full_url), redact_url(newurl)),
                status=code, url=req.full_url,
                hint="The server redirected to an insecure URL. Use the final "
                     "https URL in the feed configuration.",
            )
        new = urllib_request.HTTPRedirectHandler.redirect_request(
            self, req, fp, code, msg, headers, newurl)
        if new is not None and _host_of(newurl).lower() != _host_of(req.full_url).lower():
            for name in list(new.headers):
                if name.lower() in self._auth_header_names:
                    del new.headers[name]
        return new


class _ConfiguredProxyHandler(urllib_request.ProxyHandler):
    """ProxyHandler that always uses the configured proxy.

    The stdlib handler consults ``no_proxy`` environment variables
    (``proxy_bypass``); the add-on's proxy configuration is authoritative,
    so the environment is ignored entirely.  For https targets the request is
    tunnelled with CONNECT (``Request.set_proxy`` records the tunnel host and
    http.client moves ``Proxy-Authorization`` to the CONNECT request).
    """

    def proxy_open(self, req, proxy, type):  # noqa: A002 - stdlib signature
        parts = urllib_parse.urlsplit(proxy)
        if parts.username is not None:
            user_pass = "{0}:{1}".format(urllib_parse.unquote(parts.username),
                                         urllib_parse.unquote(parts.password or ""))
            creds = base64.b64encode(user_pass.encode("utf-8")).decode("ascii")
            req.add_header("Proxy-authorization", "Basic " + creds)
        host = parts.hostname or ""
        if ":" in host:  # IPv6 literal
            host = "[" + host + "]"
        hostport = host + (":{0}".format(parts.port) if parts.port else "")
        req.set_proxy(hostport, "http")
        # Let the http/https handler open the (proxied or tunnelled) connection.
        return None


def _read_limited(fp, limit, url, status):
    """Read at most ``limit`` bytes from ``fp``; raise TaxiiError if larger."""
    chunks = []
    total = 0
    while True:
        chunk = fp.read(_READ_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise TaxiiError(
                "Response from {0} exceeds the maximum size of {1} bytes".format(
                    redact_url(url), limit),
                status=status, url=url,
                hint="Reduce the page size of the feed so each response is smaller.",
            )
        chunks.append(chunk)
    return b"".join(chunks)


# --------------------------------------------------------------------------
# Client
# --------------------------------------------------------------------------

class TaxiiClient(object):
    """HTTP client for TAXII 2.0 and 2.1 servers.

    Args:
        auth: :class:`TaxiiAuth` (``None`` = anonymous).
        version: ``"auto"`` (negotiate, 2.1 preferred), ``"2.1"`` or ``"2.0"``.
        timeout: socket timeout in seconds for connect and each read.
        proxy_url: ``http://[user:pass@]host:port`` of an HTTP proxy; https
            targets are tunnelled with CONNECT.  ``None`` = direct connection
            (proxy environment variables are ignored).
        user_agent: User-Agent header.
        max_retries: retries (after the first attempt) for 429/502/503/504
            and transient network errors.
        backoff: base backoff in seconds; attempt *n* waits
            ``backoff * 2**n`` (capped at 300 s) unless Retry-After says otherwise.
        allow_http: permit ``http://`` URLs.  Unit tests only.
        logger: ``logging.Logger`` for debug/warning messages.
        sleep: function used to wait between retries (injectable for tests).
        max_response_bytes: response size guard.

    Attributes:
        version: ``"2.0"``/``"2.1"`` once known (configured, or negotiated in
            auto mode), else ``"auto"``.
    """

    def __init__(self, auth=None, version="auto", timeout=60, proxy_url=None,
                 user_agent=USER_AGENT, max_retries=3, backoff=2.0,
                 allow_http=False, logger=None, sleep=time.sleep,
                 max_response_bytes=MAX_RESPONSE_BYTES):
        version = (str(version).strip().lower() if version is not None else "auto") or "auto"
        if version not in _VALID_VERSIONS:
            raise TaxiiError(
                "Unsupported TAXII version '{0}'".format(version),
                hint="Use 'auto', '2.1' or '2.0'.",
            )
        self.auth = auth or TaxiiAuth()
        self.configured_version = version
        self.version = version
        try:
            self.timeout = float(timeout) if timeout else 60.0
        except (TypeError, ValueError):
            raise TaxiiError("Invalid timeout '{0}'".format(timeout),
                             hint="Timeout must be a number of seconds.")
        if self.timeout <= 0:
            self.timeout = 60.0
        self.proxy_url = self._normalise_proxy(proxy_url)
        self.user_agent = user_agent or USER_AGENT
        self.max_retries = max(0, int(max_retries or 0))
        self.backoff = max(0.0, float(backoff or 0))
        self.allow_http = bool(allow_http)
        self.logger = logger or _LOG
        self.sleep = sleep
        self.max_response_bytes = int(max_response_bytes)
        self._ssl_context = None
        self._opener = None
        self._api_root_cache = {}

    # ------------------------------------------------------------ properties

    @property
    def negotiated(self):
        """True when the protocol version is known (configured or negotiated)."""
        return self.version in (TAXII_20, TAXII_21)

    @property
    def effective_version(self):
        """Version used for the next request ("2.1" while still auto)."""
        return self.version if self.negotiated else TAXII_21

    @property
    def uses_proxy(self):
        return bool(self.proxy_url)

    @property
    def ssl_context(self):
        """The verifying :class:`ssl.SSLContext` used for all https requests.

        Built lazily; raises :class:`TaxiiError` when the CA bundle or the
        client certificate/key PEM is invalid.  Diagnostics reuse it for the
        TLS handshake check.
        """
        if self._ssl_context is None:
            self._ssl_context = self._build_ssl_context()
        return self._ssl_context

    # ------------------------------------------------------------ setup

    @staticmethod
    def _normalise_proxy(proxy_url):
        if not proxy_url:
            return None
        proxy_url = proxy_url.strip()
        if "://" not in proxy_url:
            proxy_url = "http://" + proxy_url
        scheme = urllib_parse.urlsplit(proxy_url).scheme.lower()
        if scheme != "http":
            raise TaxiiError(
                "Unsupported proxy scheme '{0}'".format(scheme),
                url=proxy_url,
                hint="Only HTTP proxies are supported (https targets are "
                     "tunnelled through them with CONNECT).",
            )
        return proxy_url

    def _build_ssl_context(self):
        context = ssl.create_default_context()
        # Defensive: verification is never disabled.
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        if self.auth.ca_bundle_pem:
            try:
                context.load_verify_locations(cadata=self.auth.ca_bundle_pem)
            except (ssl.SSLError, ValueError, TypeError) as exc:
                raise TaxiiError(
                    "The CA bundle of the credential could not be loaded ({0})".format(
                        exc.__class__.__name__),
                    hint="Paste one or more PEM certificates "
                         "('-----BEGIN CERTIFICATE-----' ...) into the CA bundle field.",
                )
        if self.auth.client_cert_pem:
            self._load_client_cert(context)
        return context

    def _load_client_cert(self, context):
        """Load the client certificate/key from PEM text via temp files.

        ``load_cert_chain`` only accepts file paths, so the PEM is written to
        files created by ``tempfile`` (mode 0600) and removed immediately.
        """
        if "ENCRYPTED" in (self.auth.client_key_pem or "") or \
                "ENCRYPTED PRIVATE KEY" in (self.auth.client_cert_pem or ""):
            raise TaxiiError(
                "The client private key of the credential is encrypted (pass phrase "
                "protected)",
                hint="Provide the private key unencrypted in PEM format, e.g. convert it "
                     "with: openssl pkey -in key.pem -out key-unencrypted.pem")
        paths = []
        try:
            cert_path = self._write_temp_pem(self.auth.client_cert_pem, paths)
            key_path = None
            if self.auth.client_key_pem:
                key_path = self._write_temp_pem(self.auth.client_key_pem, paths)
            # The password callback matters: without it OpenSSL prompts for the
            # pass phrase of an encrypted key on the TTY / stdin, which blocks
            # the input and, for a search command, reads splunkd's protocol
            # stream.  With it an encrypted key fails at once.
            context.load_cert_chain(certfile=cert_path, keyfile=key_path,
                                    password=lambda: b"")
        except (ssl.SSLError, ValueError, OSError) as exc:
            raise TaxiiError(
                "The client certificate/key of the credential could not be loaded ({0})".format(
                    exc.__class__.__name__),
                hint="Provide the client certificate and its unencrypted private "
                     "key in PEM format, and check that they belong together.",
            )
        finally:
            for path in paths:
                try:
                    os.remove(path)
                except OSError:  # pragma: no cover - best effort
                    pass

    @staticmethod
    def _write_temp_pem(pem, paths):
        """Write ``pem`` to a new private (0600) temp file and return its path.

        The path is appended to ``paths`` *before* anything is written, so the
        caller's cleanup removes the file even when writing fails (disk full).
        """
        fd, path = tempfile.mkstemp(suffix=".pem", prefix="licoryx_taxii_")
        paths.append(path)
        if not pem.endswith("\n"):
            pem += "\n"
        with os.fdopen(fd, "w") as handle:
            handle.write(pem)
        return path

    def _get_opener(self):
        if self._opener is None:
            handlers = [
                # {} disables environment proxies; only the configured proxy is used.
                _ConfiguredProxyHandler(
                    {"http": self.proxy_url, "https": self.proxy_url} if self.proxy_url else {}),
                _SafeRedirectHandler(self.allow_http, self.auth.header_names()),
            ]
            # Only build the TLS context when it can be needed (it may raise).
            handlers.append(urllib_request.HTTPSHandler(context=self.ssl_context))
            self._opener = urllib_request.build_opener(*handlers)
        return self._opener

    # ------------------------------------------------------------ requests

    def _check_url(self, url):
        if not url or not isinstance(url, str):
            raise TaxiiError("No URL configured", hint="Set the feed's discovery or API root URL.")
        try:
            parts = urllib_parse.urlsplit(url.strip())
        except ValueError:
            raise TaxiiError("Malformed URL", url=url, hint="Use https://host/path/")
        scheme = parts.scheme.lower()
        if scheme == "http" and not self.allow_http:
            raise TaxiiError(
                "Insecure URL {0}: only https is allowed".format(redact_url(url)),
                url=url, hint="TAXII servers must be reached over https.",
            )
        if scheme not in ("http", "https") or not parts.hostname:
            raise TaxiiError(
                "Invalid URL {0}".format(redact_url(url)), url=url,
                hint="Use a full URL such as https://taxii.example.com/taxii2/",
            )
        return url.strip()

    def _accept_for(self, kind, version):
        if kind == "objects":
            return MEDIA_TAXII_21 if version == TAXII_21 else MEDIA_STIX_20
        return MEDIA_TAXII_21 if version == TAXII_21 else MEDIA_TAXII_20

    @staticmethod
    def _build_url(url, params):
        if not params:
            return url
        if isinstance(params, dict):
            items = list(params.items())
        else:
            items = list(params)
        pairs = []
        for key, value in items:
            if value is None:
                continue
            if isinstance(value, (list, tuple)):
                value = ",".join(str(v) for v in value)
            pairs.append((key, str(value)))
        if not pairs:
            return url
        query = urllib_parse.urlencode(pairs, safe=",:")
        return url + ("&" if "?" in url else "?") + query

    def request(self, method, url, params=None, accept=None, extra_headers=None):
        """Perform an HTTP request with retries and version negotiation.

        ``accept=None`` requests the TAXII media type of the current version
        (with automatic 2.1 -> 2.0 fallback in auto mode).

        Returns a :class:`TaxiiResponse` for 2xx answers; raises
        :class:`TaxiiError` otherwise.
        """
        return self._request(method, url, params=params, accept=accept,
                             extra_headers=extra_headers, kind="taxii")

    def _request(self, method, url, params=None, accept=None, extra_headers=None,
                 kind="taxii"):
        url = self._check_url(url)
        full_url = self._build_url(url, params)
        negotiating = (accept is None and not self.negotiated)
        version = self.effective_version
        attempt = 0
        while True:
            req_accept = accept or self._accept_for(kind, version)
            try:
                response = self._send(method, full_url, req_accept, extra_headers)
            except TaxiiError as exc:
                if negotiating and exc.status in (406, 415) and version == TAXII_21:
                    # Auto mode: the server rejected TAXII 2.1 -> retry as 2.0.
                    self.logger.info(
                        "action=negotiate url=%s status=%s message=\"falling back to TAXII 2.0\"",
                        redact_url(full_url), exc.status)
                    version = TAXII_20
                    continue
                if exc.status in (406, 415):
                    exc.hint = self._version_hint(version)
                if (attempt < self.max_retries and getattr(exc, "_retryable", False)):
                    delay = self._retry_delay(attempt, getattr(exc, "_retry_after", None))
                    self.logger.warning(
                        "action=retry url=%s status=%s attempt=%d/%d wait_s=%.1f error=\"%s\"",
                        redact_url(full_url), exc.status, attempt + 1, self.max_retries,
                        delay, exc.message)
                    self.sleep(delay)
                    attempt += 1
                    continue
                raise
            if accept is None:
                self._learn_version(response, version)
            return response

    def _version_hint(self, version):
        other = TAXII_20 if version == TAXII_21 else TAXII_21
        return _VERSION_HINT.format(version=version, other=other)

    def _learn_version(self, response, requested_version):
        """In auto mode, fix the protocol version from a successful response."""
        if self.negotiated:
            return
        detected = _media_version(response.content_type)
        if detected is None and requested_version == TAXII_20:
            detected = TAXII_20  # the 2.0 fallback request succeeded
        if detected:
            self.version = detected
            self.logger.debug("action=negotiate taxii_version=%s", detected)

    def _retry_delay(self, attempt, retry_after):
        if retry_after is not None:
            return min(retry_after, MAX_RETRY_WAIT)
        return min(self.backoff * (2 ** attempt), MAX_RETRY_WAIT)

    def _send(self, method, url, accept, extra_headers):
        """Send one HTTP request; translate every failure into TaxiiError."""
        headers = {"User-Agent": self.user_agent, "Accept": accept}
        headers.update(self.auth.headers())
        if extra_headers:
            headers.update(extra_headers)
        req = urllib_request.Request(url, headers=headers, method=method.upper())
        opener = self._get_opener()
        start = time.time()
        try:
            fp = opener.open(req, timeout=self.timeout)
        except urllib_error.HTTPError as exc:
            self._raise_http_error(exc, url, start)
        except TaxiiError:
            raise
        except urllib_error.URLError as exc:
            raise self._network_error(exc.reason, url)
        except (socket.timeout, ssl.SSLError, OSError, http_client.HTTPException) as exc:
            raise self._network_error(exc, url)
        except (ValueError, UnicodeError) as exc:
            # e.g. http.client "Invalid header value b'...'" - the message
            # would contain the header value (a credential): never use it.
            raise TaxiiError(
                "Invalid request header or URL ({0})".format(exc.__class__.__name__),
                url=url,
                hint="A credential field or the URL contains characters that cannot be "
                     "sent in an HTTP request (e.g. a line break or non-ASCII text). "
                     "Re-enter the credential and check the URL.")
        try:
            status = fp.status if hasattr(fp, "status") else fp.getcode()
            resp_headers = dict((k.lower(), v) for k, v in fp.headers.items())
            final_url = fp.geturl() or url
            length = resp_headers.get("content-length")
            if length and length.isdigit() and int(length) > self.max_response_bytes:
                raise TaxiiError(
                    "Response from {0} is {1} bytes, above the maximum of {2}".format(
                        redact_url(url), length, self.max_response_bytes),
                    status=status, url=url,
                    hint="Reduce the page size of the feed so each response is smaller.")
            body = _read_limited(fp, self.max_response_bytes, url, status)
        except TaxiiError:
            raise
        except (socket.timeout, ssl.SSLError, OSError, http_client.HTTPException) as exc:
            raise self._network_error(exc, url)
        finally:
            fp.close()
        elapsed = int((time.time() - start) * 1000)
        self.logger.debug("action=request method=%s url=%s status=%s elapsed_ms=%d bytes=%d",
                          method.upper(), redact_url(url), status, elapsed, len(body))
        return TaxiiResponse(status, resp_headers, body, final_url, elapsed)

    def _raise_http_error(self, exc, url, start):
        status = exc.code
        try:
            body = _read_limited(exc, MAX_ERROR_BODY * 4, url, status) if exc.fp else b""
        except Exception:  # noqa - body is best effort
            body = b""
        finally:
            try:
                exc.close()
            except Exception:  # noqa
                pass
        headers = dict((k.lower(), v) for k, v in (exc.headers or {}).items())
        body_text = _decode_body(body)
        elapsed = int((time.time() - start) * 1000)
        self.logger.debug("action=request url=%s status=%s elapsed_ms=%d",
                          redact_url(url), status, elapsed)
        hint = _STATUS_HINTS.get(status)
        if hint is None and 500 <= status < 600:
            hint = _STATUS_HINTS[500]
        if status == 407:
            hint = _PROXY_HINT.format(detail="407 proxy authentication required")
        error = TaxiiError(
            _http_error_message(status, getattr(exc, "reason", None), url, body_text),
            status=status, url=url, body=body_text, hint=hint)
        error._retryable = status in RETRY_STATUSES
        error._retry_after = _parse_retry_after(headers.get("retry-after"))
        error.headers = headers
        raise error

    def _network_error(self, reason, url):
        """Map a low-level exception to a TaxiiError with an actionable hint."""
        host = _host_of(url)
        name = reason.__class__.__name__ if isinstance(reason, BaseException) else "error"
        text = str(reason)
        retryable = True
        if isinstance(reason, ssl.SSLError) or "CERTIFICATE_VERIFY_FAILED" in text:
            retryable = False
            verify_error = isinstance(reason, ssl.SSLCertVerificationError)
            if verify_error or "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text:
                detail = getattr(reason, "verify_message", None) or "certificate verify failed"
                message = "TLS certificate verification failed for {0}: {1}".format(host, detail)
                hint = _SSL_VERIFY_HINT
            else:
                message = "TLS error connecting to {0}: {1}".format(
                    host, getattr(reason, "reason", None) or name)
                hint = _SSL_HANDSHAKE_HINT
        elif isinstance(reason, socket.gaierror):
            message = "DNS lookup failed for {0} ({1})".format(host, name)
            hint = _DNS_HINT.format(host=host)
        elif isinstance(reason, (socket.timeout, TimeoutError)) or "timed out" in text:
            message = "Connection to {0} timed out after {1:g}s".format(host, self.timeout)
            hint = _TIMEOUT_HINT.format(timeout="{0:g}".format(self.timeout))
        elif "Tunnel connection failed" in text:
            # Raised by http.client when the proxy rejects CONNECT; the text
            # contains only status and reason (no credentials).
            retryable = "407" not in text
            message = "Proxy tunnel to {0} failed: {1}".format(host, _truncate(text, 200))
            hint = _PROXY_HINT.format(detail=_truncate(text, 200))
        elif isinstance(reason, (ConnectionRefusedError, ConnectionResetError,
                                 http_client.RemoteDisconnected)):
            message = "Connection to {0} failed: {1}".format(host, name)
            hint = _REFUSED_HINT
            if self.proxy_url:
                hint += " A proxy is configured: check that it is reachable."
        else:
            message = "Network error connecting to {0}: {1}".format(host, name)
            hint = _REFUSED_HINT
        error = TaxiiError(message, url=url, hint=hint)
        error._retryable = retryable
        error._retry_after = None
        return error

    # ------------------------------------------------------------ TAXII API

    def _get_json_dict(self, url, what, kind="taxii", params=None, extra_headers=None):
        response = self._request("GET", url, params=params, extra_headers=extra_headers, kind=kind)
        data = response.json() if response.body.strip() else {}
        if not isinstance(data, dict):
            raise TaxiiError(
                "Unexpected {0} response from {1}: expected a JSON object".format(
                    what, redact_url(url)),
                status=response.status, url=url, body=response.body,
                hint="Check that the URL points to a TAXII {0} endpoint.".format(what))
        return response, data

    def discover(self, url):
        """GET a discovery (or any TAXII) URL and return the JSON object."""
        url = ensure_trailing_slash(self._check_url(url))
        return self._get_json_dict(url, "discovery")[1]

    def get_api_root(self, api_root_url):
        """GET API root information (title, versions, max_content_length)."""
        api_root_url = ensure_trailing_slash(self._check_url(api_root_url))
        cached = self._api_root_cache.get(api_root_url)
        if cached is not None:
            return cached
        _, data = self._get_json_dict(api_root_url, "API root")
        self._learn_version_from_api_root(data)
        self._api_root_cache[api_root_url] = data
        return data

    def _learn_version_from_api_root(self, info):
        if self.negotiated:
            return
        versions = [str(v).lower().replace(" ", "") for v in (info.get("versions") or [])]
        if any("version=2.1" in v or v == "taxii-2.1" for v in versions):
            self.version = TAXII_21
        elif any(v == "taxii-2.0" or "version=2.0" in v for v in versions):
            self.version = TAXII_20

    def describe_discovery(self, url):
        """Read ``url`` and describe the API roots behind it.

        Returns a dict: ``url`` (requested URL, trailing slash), ``base``
        (final URL after redirects; relative ``api_roots`` / ``default`` are
        resolved against it), ``is_discovery``, ``data`` (the JSON object),
        ``roots`` (absolute API root URLs in listed order) and ``default``
        (absolute URL or ``None``).  When ``url`` answers with API root
        information instead of a discovery document, ``is_discovery`` is
        false, ``roots`` is ``[url]`` and the information is cached.

        Used by :meth:`resolve_api_root` (poller, verify-on-save) and the
        form's lookups, so both list exactly the same root URLs.
        """
        url = ensure_trailing_slash(self._check_url(url))
        response, data = self._get_json_dict(url, "discovery")
        # API root information always carries "versions" and
        # "max_content_length" (required by TAXII 2.0 and 2.1); a discovery
        # document has neither (and usually "api_roots").
        is_discovery = "api_roots" in data or (
            "versions" not in data and "max_content_length" not in data)
        if not is_discovery:
            # The URL is an API root; remember its info.
            self._learn_version_from_api_root(data)
            self._api_root_cache[url] = data
            return {"url": url, "base": url, "is_discovery": False, "data": data,
                    "roots": [url], "default": url}
        base = response.url or url
        roots = []
        for raw in data.get("api_roots") or []:
            if raw:
                root = ensure_trailing_slash(urllib_parse.urljoin(base, str(raw)))
                if root not in roots:
                    roots.append(root)
        default = data.get("default")
        default = ensure_trailing_slash(urllib_parse.urljoin(base, str(default))) if default else None
        return {"url": url, "base": base, "is_discovery": True, "data": data,
                "roots": roots, "default": default}

    @staticmethod
    def match_listed_root(roots, wanted, base):
        """The listed root (from ``roots``) that ``wanted`` names, or ``None``.

        ``wanted`` is an API root URL (absolute, or relative to ``base``) or
        a name matched against the last path segment (case-insensitive).
        Titles are not looked at (see :meth:`resolve_api_root`).
        """
        wanted = (wanted or "").strip()
        if not wanted:
            return None
        if "://" in wanted or wanted.startswith("/"):
            wanted_norm = _normalise_url_for_compare(
                ensure_trailing_slash(urllib_parse.urljoin(base, wanted)))
            for root in roots:
                if _normalise_url_for_compare(root) == wanted_norm:
                    return root
            return None
        low = wanted.strip("/").lower()
        for root in roots:
            segment = urllib_parse.urlsplit(root).path.rstrip("/").rsplit("/", 1)[-1]
            if segment.lower() == low:
                return root
        return None

    def resolve_api_root(self, url, api_root=None):
        """Return the API root URL to use for ``url`` (always ends with '/').

        If ``url`` answers with a discovery document (it has ``api_roots``),
        the API root is chosen: ``api_root`` given as a URL (absolute or
        relative to the discovery URL) -> that URL; ``api_root`` given as a
        name -> the listed root whose last path segment or title matches
        (case-insensitive); no ``api_root`` -> the server ``default``, else
        the first listed root.  Otherwise ``url`` itself is the API root.
        Relative references are resolved against the final discovery URL
        (after redirects), see :meth:`describe_discovery`.
        """
        info = self.describe_discovery(url)
        url = info["url"]
        if not info["is_discovery"]:
            return url
        base, roots, default = info["base"], info["roots"], info["default"]
        wanted = (api_root or "").strip()

        if wanted:
            listed = self.match_listed_root(roots, wanted, base)
            if listed:
                return listed
            if "://" in wanted or wanted.startswith("/"):
                chosen = ensure_trailing_slash(urllib_parse.urljoin(base, wanted))
                self._check_url(chosen)
                if not same_origin(chosen, base):
                    # The credential is only ever sent to the server it was
                    # configured for (an api_root= override must not divert
                    # it to another host).
                    raise TaxiiError(
                        "API root {0} is not listed by the discovery document at {1} and "
                        "is on another host".format(redact_url(chosen), redact_url(url)),
                        url=url,
                        hint="Use an API root listed by the discovery document, or one on "
                             "the same host. To poll another server, configure its URL "
                             "(and credential) as the feed URL.")
                self.logger.warning(
                    "action=resolve_api_root api_root=%s message=\"not listed by discovery; "
                    "using it as configured\"", redact_url(chosen))
                return chosen
            low = wanted.strip("/").lower()
            listed = []  # (title, root) for the error hint
            for root in roots:
                try:
                    root_info = self.get_api_root(root)
                except TaxiiError as exc:
                    self.logger.warning("action=resolve_api_root api_root=%s error=\"%s\"",
                                        redact_url(root), exc.message)
                    continue
                title = str(root_info.get("title") or "")
                listed.append((title or "untitled", root))
                if title.strip().lower() == low:
                    return root
            raise TaxiiError(
                "API root '{0}' not found at {1}".format(wanted, redact_url(url)),
                url=url, status=None,
                hint="Set api_root to one of the available API roots: " + (
                    ", ".join("{0} ({1})".format(t, redact_url(r)) for t, r in listed)
                    if listed else ", ".join(redact_url(r) for r in roots) or "none"))

        if default:
            return default
        if roots:
            return roots[0]
        raise TaxiiError(
            "The discovery document at {0} lists no API roots".format(redact_url(url)),
            url=url,
            hint="Configure the API root URL directly as the feed URL, or ask the "
                 "TAXII provider which API root to use.")

    def _collections_url(self, api_root_url):
        return ensure_trailing_slash(self._check_url(api_root_url)) + "collections/"

    def list_collections(self, api_root_url):
        """Return the list of collection dicts of an API root."""
        _, data = self._get_json_dict(self._collections_url(api_root_url), "collections")
        collections = data.get("collections") or []
        if not isinstance(collections, list):
            raise TaxiiError("Malformed collections response", url=api_root_url,
                             hint="The server returned an invalid 'collections' value.")
        return [c for c in collections if isinstance(c, dict)]

    def resolve_collection(self, api_root_url, collection):
        """Find a collection by id, then alias/title (case-insensitive)."""
        wanted = (collection or "").strip()
        if not wanted:
            raise TaxiiError("No collection configured",
                             hint="Set the collection id or title of the feed.")
        collections = self.list_collections(api_root_url)
        low = wanted.lower()
        for coll in collections:
            if str(coll.get("id", "")).lower() == low:
                return coll
        for key in ("alias", "title"):
            for coll in collections:
                value = coll.get(key)
                if value and str(value).strip().lower() == low:
                    return coll
        available = ", ".join(
            "{0} ({1})".format(c.get("title") or "untitled", c.get("id")) for c in collections)
        raise TaxiiError(
            "Collection '{0}' not found in API root {1}".format(wanted, redact_url(api_root_url)),
            url=api_root_url,
            hint=("Available collections: " + available) if available else
                 "The API root lists no collections readable by this account.")

    def objects_url(self, api_root_url, collection_id):
        """URL of a collection's objects endpoint."""
        return "{0}collections/{1}/objects/".format(
            ensure_trailing_slash(self._check_url(api_root_url)),
            urllib_parse.quote(str(collection_id), safe=""))

    def _ensure_version(self, api_root_url):
        if not self.negotiated:
            try:
                self.get_api_root(api_root_url)
            except TaxiiError as exc:
                self.logger.debug("action=negotiate error=\"%s\"", exc.message)

    @staticmethod
    def _types_param(types):
        if not types:
            return None
        if isinstance(types, str):
            types = types.split(",")
        cleaned = [t.strip() for t in types if t and str(t).strip()]
        return ",".join(cleaned) or None

    def iter_object_pages(self, api_root_url, collection_id, added_after=None,
                          types=None, page_size=1000, next_token=None, start_offset=0):
        """Yield :class:`ObjectPage` objects for a collection.

        ``added_after`` filters on the server's date added; ``types`` is a
        list or comma-separated string of STIX types (``match[type]``);
        ``next_token`` resumes an interrupted TAXII 2.1 pagination and
        ``start_offset`` an interrupted TAXII 2.0 one (``Range`` offset of
        the same ``added_after`` / ``types`` query).
        """
        try:
            page_size = int(page_size)
        except (TypeError, ValueError):
            page_size = 1000
        page_size = max(1, page_size)
        self._ensure_version(api_root_url)
        url = self.objects_url(api_root_url, collection_id)
        types = self._types_param(types)
        if self.effective_version == TAXII_20:
            pages = self._iter_pages_20(url, added_after, types, page_size, start_offset)
        else:
            pages = self._iter_pages_21(url, added_after, types, page_size, next_token)
        for page in pages:
            yield page

    @staticmethod
    def _date_bounds(objects, headers):
        """Return ``(date_added_first, date_added_last)`` of a page.

        Only dates reported by the server count: the ``X-TAXII-Date-Added-*``
        headers, else ``date_added`` values embedded in the objects (chosen by
        parsed time, not string order: ``...00.5Z`` sorts before ``...00Z`` as
        text).  The STIX ``modified`` time is never used.  The original
        strings are returned so the server gets its own format back.
        """
        from . import stix

        first = headers.get("x-taxii-date-added-first") or None
        last = headers.get("x-taxii-date-added-last") or None
        if not first or not last:
            added = []
            for obj in objects:
                if isinstance(obj, dict) and obj.get("date_added"):
                    value = str(obj.get("date_added"))
                    epoch = stix.parse_timestamp(value)
                    if epoch is not None:
                        added.append((epoch, value))
            if added:
                if not first:
                    first = min(added, key=lambda item: item[0])[1]
                if not last:
                    last = max(added, key=lambda item: item[0])[1]
        return first, last

    def _iter_pages_21(self, url, added_after, types, page_size, next_token):
        cur_next = next_token or None
        cur_after = added_after or None
        seen_tokens = set()
        seen_after = set([cur_after]) if cur_after else set()
        # Paging by date (more=true without next): object versions already
        # yielded, to drop the overlap of the inclusive re-query.
        seen_keys = None
        while True:
            params = [("limit", page_size)]
            if cur_after:
                params.append(("added_after", cur_after))
            if types:
                params.append(("match[type]", types))
            if cur_next:
                params.append(("next", cur_next))
            response, data = self._get_json_dict(url, "objects", kind="objects", params=params)
            objects = data.get("objects") or []
            if not isinstance(objects, list):
                raise TaxiiError("Malformed objects response", url=url,
                                 hint="The server returned an invalid 'objects' value.")
            more = bool(data.get("more"))
            nxt = data.get("next")
            nxt = str(nxt) if nxt not in (None, "") else None
            first, last = self._date_bounds(objects, response.headers)
            received = len(objects)
            if seen_keys is not None:
                fresh = []
                for obj in objects:
                    key = object_key(obj)
                    if key is not None and key in seen_keys:
                        continue
                    fresh.append(obj)
                objects = fresh
            yield ObjectPage(objects, more=more, next_token=nxt if more else None,
                             date_added_first=first, date_added_last=last,
                             status=response.status, url=response.url,
                             elapsed_ms=response.elapsed_ms,
                             server_date=_http_date_to_rfc3339(response.headers.get("date")))
            if not more:
                return
            if not received:
                self.logger.warning("action=paginate url=%s message=\"server reported more=true "
                                    "with an empty page; stopping\"", redact_url(url))
                return
            if nxt:
                if nxt in seen_tokens:
                    self.logger.warning("action=paginate url=%s message=\"repeated next token; "
                                        "stopping\"", redact_url(url))
                    return
                seen_tokens.add(nxt)
                cur_next = nxt
                seen_keys = None
            else:
                # No token: continue by date.  added_after is exclusive and
                # objects not yet returned may share the last date, so ask
                # again from just before it and drop what was already seen.
                new_after = step_back(last) if last else None
                if not new_after:
                    self.logger.warning(
                        "action=paginate url=%s message=\"more=true without next and the server "
                        "reports no date added; stopping\"", redact_url(url))
                    return
                if seen_keys is not None and not objects:
                    self.logger.warning(
                        "action=paginate url=%s added_after=%s message=\"more=true without next "
                        "and no new objects at the page boundary (more objects share one date "
                        "added than fit in a page); stopping - increase the page size\"",
                        redact_url(url), new_after)
                    return
                if seen_keys is None:
                    seen_keys = set()
                for obj in objects:
                    key = object_key(obj)
                    if key is not None:
                        seen_keys.add(key)
                if new_after in seen_after and not objects:
                    return
                seen_after.add(new_after)
                cur_next = None
                cur_after = new_after

    def _iter_pages_20(self, url, added_after, types, page_size, start_offset=0):
        try:
            start = max(0, int(start_offset or 0))
        except (TypeError, ValueError):
            start = 0
        params = []
        if added_after:
            params.append(("added_after", added_after))
        if types:
            params.append(("match[type]", types))
        while True:
            headers = {"Range": "items {0}-{1}".format(start, start + page_size - 1)}
            try:
                response, data = self._get_json_dict(url, "objects", kind="objects",
                                                     params=params, extra_headers=headers)
            except TaxiiError as exc:
                if exc.status == 416:
                    # Range beyond the end (e.g. empty collection or the total
                    # shrank between pages): nothing more to read.
                    self.logger.debug("action=paginate url=%s message=\"416 at offset %d; done\"",
                                      redact_url(url), start)
                    return
                raise
            objects = data.get("objects") or []
            if not isinstance(objects, list):
                raise TaxiiError("Malformed objects response", url=url,
                                 hint="The server returned an invalid 'objects' value.")
            more = False
            total = None
            end = None
            if response.status == 206:
                match = _CONTENT_RANGE_RE.search(response.headers.get("content-range", ""))
                if match:
                    end = int(match.group(2))
                    if match.group(3) != "*":
                        total = int(match.group(3))
                        more = end + 1 < total
                    else:
                        more = len(objects) >= page_size
                else:
                    more = len(objects) >= page_size
            # 200: the server ignored Range -> single page.
            first, last = self._date_bounds(objects, response.headers)
            new_start = end + 1 if end is not None else start + len(objects)
            if not objects or new_start <= start:
                more = False
            yield ObjectPage(objects, more=more, next_token=None,
                             date_added_first=first, date_added_last=last,
                             status=response.status, url=response.url,
                             elapsed_ms=response.elapsed_ms, total=total,
                             server_date=_http_date_to_rfc3339(response.headers.get("date")),
                             next_offset=new_start if more else None)
            if not more:
                return
            start = new_start

    def get_manifest(self, api_root_url, collection_id, added_after=None, types=None, limit=None):
        """Return the (first page of the) manifest of a collection as a dict."""
        self._ensure_version(api_root_url)
        url = "{0}collections/{1}/manifest/".format(
            ensure_trailing_slash(self._check_url(api_root_url)),
            urllib_parse.quote(str(collection_id), safe=""))
        params = []
        if added_after:
            params.append(("added_after", added_after))
        types = self._types_param(types)
        if types:
            params.append(("match[type]", types))
        headers = None
        if limit:
            if self.effective_version == TAXII_21:
                params.append(("limit", int(limit)))
            else:
                headers = {"Range": "items 0-{0}".format(int(limit) - 1)}
        return self._get_json_dict(url, "manifest", params=params, extra_headers=headers)[1]
