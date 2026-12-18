"""Unit tests for taxii2_common.client against the in-process mock server."""

import email.utils
import logging
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from mock_taxii_server import (INDICATORS_ID, MEDIA_STIX_20, MEDIA_TAXII_20, MEDIA_TAXII_21,
                               RESTRICTED_ID, MockProxy, MockTaxiiServer)
from taxii2_common import USER_AGENT
from taxii2_common import client as client_mod
from taxii2_common.client import (ObjectPage, TaxiiAuth, TaxiiClient, TaxiiError,
                                  ensure_trailing_slash, redact_url, step_back)

SECRET = "S3cr3t-P@ss"


def make_client(**kwargs):
    kwargs.setdefault("allow_http", True)
    kwargs.setdefault("sleep", lambda s: None)
    return TaxiiClient(**kwargs)


def all_objects(client, root, coll_id, **kwargs):
    pages = list(client.iter_object_pages(root, coll_id, **kwargs))
    return pages, [o for p in pages for o in p.objects]


# ---------------------------------------------------------------------------
# Small helper servers
# ---------------------------------------------------------------------------

class _Simple(object):
    """Run a tiny HTTPServer with a custom handler function."""

    def __init__(self, handler_fn):
        fn = handler_fn

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                fn(self)

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever)
        self.thread.daemon = True

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()

    @property
    def url(self):
        return "http://127.0.0.1:{0}".format(self.httpd.server_address[1])


def _free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


# ---------------------------------------------------------------------------
# Helpers and value objects
# ---------------------------------------------------------------------------

class TestHelpers(object):
    def test_redact_url_userinfo_and_secret_params(self):
        url = "https://bob:{0}@host.example/taxii2/?api_key={0}&added_after=x".format(SECRET)
        red = redact_url(url)
        assert SECRET not in red
        assert "bob" not in red
        assert "added_after=x" in red
        assert red.startswith("https://***@host.example/taxii2/")

    def test_redact_url_passthrough(self):
        assert redact_url("https://h/x/?limit=5") == "https://h/x/?limit=5"
        assert redact_url(None) is None

    def test_ensure_trailing_slash(self):
        assert ensure_trailing_slash("https://h/taxii2") == "https://h/taxii2/"
        assert ensure_trailing_slash("https://h/taxii2/") == "https://h/taxii2/"
        assert ensure_trailing_slash("https://h") == "https://h/"
        assert ensure_trailing_slash("https://h/a?x=1") == "https://h/a/?x=1"

    def test_parse_retry_after(self):
        assert client_mod._parse_retry_after("5") == 5.0
        assert client_mod._parse_retry_after("100000") == 300.0
        assert client_mod._parse_retry_after("-3") == 0.0
        assert client_mod._parse_retry_after("garbage") is None
        assert client_mod._parse_retry_after(None) is None
        now = time.time()
        date = email.utils.formatdate(now + 42, usegmt=True)
        assert 40 <= client_mod._parse_retry_after(date, now=now) <= 43

    def test_media_version(self):
        assert client_mod._media_version(MEDIA_TAXII_21) == "2.1"
        assert client_mod._media_version(MEDIA_TAXII_20) == "2.0"
        assert client_mod._media_version(MEDIA_STIX_20) == "2.0"
        assert client_mod._media_version("application/json") is None

    def test_taxii_error_truncates_body_and_redacts_url(self):
        err = TaxiiError("boom", status=500, url="https://u:p@h/x/", body="x" * 5000, hint="h")
        assert err.status == 500
        assert err.hint == "h"
        assert len(err.body) < 2100 and err.body.endswith("[truncated]")
        assert "u:p" not in err.url
        assert str(err) == "boom"

    def test_object_page(self):
        page = ObjectPage([{"id": 1}], more=True, next_token="t")
        assert len(page) == 1 and page.more and page.next_token == "t"
        assert "ObjectPage" in repr(page)


class TestAuth(object):
    def test_none(self):
        assert TaxiiAuth().headers() == {}
        assert TaxiiAuth(None).auth_type == "none"

    def test_basic(self):
        auth = TaxiiAuth("basic", username="user", password=SECRET)
        header = auth.headers()["Authorization"]
        assert header.startswith("Basic ")
        import base64
        assert base64.b64decode(header[6:]).decode() == "user:" + SECRET

    def test_bearer(self):
        assert TaxiiAuth("bearer", api_key=SECRET).headers() == {"Authorization": "Bearer " + SECRET}

    def test_api_key_default_and_custom_header(self):
        assert TaxiiAuth("api_key", api_key=SECRET).headers() == {"X-API-Key": SECRET}
        assert TaxiiAuth("api_key", api_key_header="Api-Token", api_key=SECRET).headers() == {
            "Api-Token": SECRET}

    def test_redacted_and_repr_hide_secrets(self):
        auth = TaxiiAuth("basic", username="user", password=SECRET, api_key=SECRET,
                         client_cert_pem="CERT", client_key_pem="KEY", ca_bundle_pem="CA")
        red = auth.redacted()
        assert SECRET not in str(red) and SECRET not in repr(auth)
        assert red["username"] == "user"
        assert red["password"] == "********"
        assert red["client_cert"] == "configured"
        assert "KEY" not in str(red).replace("client_key", "")

    def test_missing_fields(self):
        assert TaxiiAuth("basic").missing_fields() == ["username", "password"]
        assert TaxiiAuth("bearer").missing_fields() == ["api_key"]
        assert TaxiiAuth("api_key", api_key="x").missing_fields() == []
        assert TaxiiAuth("none", client_key_pem="k").missing_fields() == ["client_cert_pem"]

    def test_invalid_auth_type(self):
        with pytest.raises(TaxiiError) as exc:
            TaxiiAuth("kerberos")
        assert exc.value.hint

    def test_trailing_newlines_are_stripped(self):
        assert TaxiiAuth("bearer", api_key=SECRET + "\n").headers() == {
            "Authorization": "Bearer " + SECRET}
        assert TaxiiAuth("basic", username=" user\n", password=SECRET + "\r\n").password == SECRET

    @pytest.mark.parametrize("field", ["api_key", "username", "password", "api_key_header"])
    def test_control_characters_rejected_without_echoing_the_value(self, field):
        kwargs = {"api_key": "ok", "username": "u", "password": "p"}
        kwargs[field] = "abc" + SECRET + "\r\nX-Injected: 1"
        with pytest.raises(TaxiiError) as exc:
            TaxiiAuth("api_key", **kwargs)
        assert field in exc.value.message
        assert SECRET not in exc.value.message + (exc.value.hint or "")

    def test_invalid_api_key_header_name(self):
        with pytest.raises(TaxiiError):
            TaxiiAuth("api_key", api_key="x", api_key_header="X Api Key")

    def test_invalid_header_value_never_leaks_the_secret(self, mock_server_21):
        # Bypass TaxiiAuth validation: whatever http.client rejects must not
        # surface its message (it contains the header value).
        auth = TaxiiAuth("bearer", api_key="placeholder")
        auth.api_key = SECRET + "\nInjected: 1"
        client = TaxiiClient(auth=auth, allow_http=True, max_retries=0)
        with pytest.raises(TaxiiError) as exc:
            client.discover(mock_server_21.discovery_url)
        text = exc.value.message + (exc.value.hint or "") + repr(exc.value)
        assert SECRET not in text
        assert "ValueError" in exc.value.message


# ---------------------------------------------------------------------------
# Client construction and URL checks
# ---------------------------------------------------------------------------

class TestConstruction(object):
    def test_invalid_version(self):
        with pytest.raises(TaxiiError):
            TaxiiClient(version="3.0")

    def test_version_defaults(self):
        assert TaxiiClient().version == "auto"
        assert TaxiiClient(version="").version == "auto"
        assert TaxiiClient(version=None).version == "auto"
        assert TaxiiClient(version="2.0").version == "2.0"
        assert not TaxiiClient().negotiated
        assert TaxiiClient(version="2.1").negotiated

    def test_http_rejected_by_default(self):
        client = TaxiiClient()
        with pytest.raises(TaxiiError) as exc:
            client.discover("http://example.com/taxii2/")
        assert "https" in str(exc.value)

    @pytest.mark.parametrize("url", ["", "ftp://example.com/x/", "https:///nohost", "notaurl"])
    def test_invalid_urls(self, url):
        with pytest.raises(TaxiiError):
            TaxiiClient().discover(url)

    def test_proxy_scheme(self):
        assert TaxiiClient(proxy_url="proxy.local:3128").proxy_url == "http://proxy.local:3128"
        with pytest.raises(TaxiiError):
            TaxiiClient(proxy_url="socks5://proxy:1080")

    def test_user_agent_and_accept_sent(self, mock_server_21):
        make_client().discover(mock_server_21.discovery_url)
        req = mock_server_21.requests[-1]
        assert req["headers"]["user-agent"] == USER_AGENT
        assert req["headers"]["accept"] == MEDIA_TAXII_21


# ---------------------------------------------------------------------------
# Discovery and API roots
# ---------------------------------------------------------------------------

class TestDiscovery(object):
    def test_discover(self, mock_server_21):
        doc = make_client().discover(mock_server_21.discovery_url)
        assert doc["title"] == "Mock TAXII Server"
        assert doc["default"] == mock_server_21.api_root_url

    def test_discover_adds_trailing_slash(self, mock_server_21):
        doc = make_client().discover(mock_server_21.discovery_url.rstrip("/"))
        assert "api_roots" in doc
        assert mock_server_21.requests[-1]["path"] == "/taxii2/"

    def test_resolve_default(self, mock_server_21):
        root = make_client().resolve_api_root(mock_server_21.discovery_url)
        assert root == mock_server_21.api_root_url

    def test_resolve_first_when_no_default(self):
        with MockTaxiiServer(no_default=True) as srv:
            assert make_client().resolve_api_root(srv.discovery_url) == srv.api_root_url

    def test_resolve_by_title(self, mock_server_21):
        root = make_client().resolve_api_root(mock_server_21.discovery_url, "secondary ROOT")
        assert root == mock_server_21.api_root2_url

    def test_resolve_by_path_segment(self, mock_server_21):
        root = make_client().resolve_api_root(mock_server_21.discovery_url, "api2")
        assert root == mock_server_21.api_root2_url

    def test_resolve_by_url(self, mock_server_21):
        root = make_client().resolve_api_root(mock_server_21.discovery_url,
                                              mock_server_21.api_root2_url.rstrip("/"))
        assert root == mock_server_21.api_root2_url

    def test_unlisted_api_root_on_another_host_is_refused(self):
        with MockTaxiiServer(auth="basic", password=SECRET) as legit, \
                MockTaxiiServer(num_objects=1) as evil:
            client = TaxiiClient(auth=TaxiiAuth("basic", username="user", password=SECRET),
                                 allow_http=True, max_retries=0)
            with pytest.raises(TaxiiError) as exc:
                client.resolve_api_root(legit.discovery_url, evil.api_root_url)
            assert "another host" in exc.value.message
            assert evil.requests == []
            # Same host, not listed: still allowed (warning only).
            unlisted = legit.url + "/api9/"
            assert client.resolve_api_root(legit.discovery_url, unlisted) == unlisted

    def test_resolve_by_relative_url(self, mock_server_21):
        root = make_client().resolve_api_root(mock_server_21.discovery_url, "/api2")
        assert root == mock_server_21.api_root2_url

    def test_resolve_unknown_api_root(self, mock_server_21):
        with pytest.raises(TaxiiError) as exc:
            make_client().resolve_api_root(mock_server_21.discovery_url, "nope")
        assert "Mock API Root 1" in exc.value.hint
        assert "Secondary Root" in exc.value.hint

    def test_relative_api_roots(self):
        with MockTaxiiServer(relative_api_roots=True) as srv:
            client = make_client()
            assert client.resolve_api_root(srv.discovery_url) == srv.api_root_url
            assert client.resolve_api_root(srv.discovery_url, "api2") == srv.api_root2_url

    def test_url_is_api_root(self, mock_server_21):
        client = make_client()
        root = client.resolve_api_root(mock_server_21.api_root_url.rstrip("/"))
        assert root == mock_server_21.api_root_url
        # info cached: get_api_root does not issue another request
        count = len(mock_server_21.requests)
        info = client.get_api_root(root)
        assert info["title"] == "Mock API Root 1"
        assert len(mock_server_21.requests) == count

    def test_get_api_root(self, mock_server_21):
        info = make_client().get_api_root(mock_server_21.api_root_url)
        assert info["max_content_length"] == 104857600
        assert info["versions"] == [MEDIA_TAXII_21]

    def test_404_hint(self, mock_server_21):
        with pytest.raises(TaxiiError) as exc:
            make_client().discover(mock_server_21.url + "/wrong/")
        assert exc.value.status == 404
        assert "URL" in exc.value.hint
        assert "Not Found" in str(exc.value)

    def test_non_json_response(self):
        def handler(req):
            body = b"<html>login</html>"
            req.send_response(200)
            req.send_header("Content-Type", "text/html")
            req.send_header("Content-Length", str(len(body)))
            req.end_headers()
            req.wfile.write(body)

        with _Simple(handler) as srv:
            with pytest.raises(TaxiiError) as exc:
                make_client().discover(srv.url + "/taxii2/")
        assert "not valid JSON" in str(exc.value)
        assert "text/html" in exc.value.hint

    def test_non_object_json(self):
        def handler(req):
            body = b"[1, 2]"
            req.send_response(200)
            req.send_header("Content-Type", MEDIA_TAXII_21)
            req.send_header("Content-Length", str(len(body)))
            req.end_headers()
            req.wfile.write(body)

        with _Simple(handler) as srv:
            with pytest.raises(TaxiiError) as exc:
                make_client().discover(srv.url + "/taxii2/")
        assert "expected a JSON object" in str(exc.value)


# ---------------------------------------------------------------------------
# Version negotiation
# ---------------------------------------------------------------------------

class TestVersionNegotiation(object):
    def test_auto_against_21(self, mock_server_21):
        client = make_client()
        client.resolve_api_root(mock_server_21.discovery_url)
        assert client.version == "2.1"
        assert all(r["status"] == 200 for r in mock_server_21.requests)

    def test_auto_falls_back_to_20_on_406(self, mock_server_20):
        client = make_client()
        root = client.resolve_api_root(mock_server_20.discovery_url)
        assert client.version == "2.0"
        reqs = mock_server_20.requests
        assert reqs[0]["status"] == 406
        assert reqs[0]["headers"]["accept"] == MEDIA_TAXII_21
        assert reqs[1]["headers"]["accept"] == MEDIA_TAXII_20
        assert reqs[1]["status"] == 200
        # Subsequent requests use 2.0 directly, objects with the STIX media type.
        coll = client.resolve_collection(root, "Indicators")
        list(client.iter_object_pages(root, coll["id"], page_size=50))
        assert mock_server_20.requests[-1]["headers"]["accept"] == MEDIA_STIX_20
        assert not [r for r in mock_server_20.requests[2:] if r["status"] == 406]

    def test_auto_negotiates_in_iter_object_pages(self, mock_server_20):
        client = make_client()
        pages, objs = all_objects(client, mock_server_20.api_root_url, INDICATORS_ID,
                                  page_size=10)
        assert client.version == "2.0"
        assert len(objs) == 25
        assert "range" in mock_server_20.requests[-1]["headers"]

    def test_auto_against_both_prefers_21(self):
        with MockTaxiiServer(version="both") as srv:
            client = make_client()
            client.resolve_api_root(srv.discovery_url)
            assert client.version == "2.1"

    def test_forced_20_against_both(self):
        with MockTaxiiServer(version="both", max_page_size=10) as srv:
            client = make_client(version="2.0")
            pages, objs = all_objects(client, srv.api_root_url, INDICATORS_ID)
            assert len(objs) == 25
            assert srv.requests[-1]["headers"]["accept"] == MEDIA_STIX_20

    def test_forced_21_against_20_server(self, mock_server_20):
        with pytest.raises(TaxiiError) as exc:
            make_client(version="2.1").discover(mock_server_20.discovery_url)
        assert exc.value.status == 406
        assert "2.0" in exc.value.hint
        assert len(mock_server_20.requests) == 1  # no retry for forced versions

    def test_forced_20_against_21_server(self, mock_server_21):
        with pytest.raises(TaxiiError) as exc:
            make_client(version="2.0").discover(mock_server_21.discovery_url)
        assert exc.value.status == 406
        assert "2.1" in exc.value.hint

    def test_415_also_triggers_fallback(self, mock_server_20):
        mock_server_20.fail_next(415, 1)
        client = make_client()
        client.discover(mock_server_20.discovery_url)
        assert client.version == "2.0"


# ---------------------------------------------------------------------------
# Collections
# ---------------------------------------------------------------------------

class TestCollections(object):
    def test_list(self, mock_server_21):
        colls = make_client().list_collections(mock_server_21.api_root_url)
        assert [c["title"] for c in colls] == ["Indicators", "Restricted"]
        assert mock_server_21.requests[-1]["path"] == "/api1/collections/"

    def test_list_empty(self, mock_server_21):
        assert make_client().list_collections(mock_server_21.api_root2_url) == []

    @pytest.mark.parametrize("name", [INDICATORS_ID, INDICATORS_ID.upper(), "Indicators",
                                      " indicators ", "indicators-feed"])
    def test_resolve(self, mock_server_21, name):
        coll = make_client().resolve_collection(mock_server_21.api_root_url, name)
        assert coll["id"] == INDICATORS_ID

    def test_resolve_restricted(self, mock_server_21):
        coll = make_client().resolve_collection(mock_server_21.api_root_url, "restricted")
        assert coll["id"] == RESTRICTED_ID and coll["can_read"] is False

    def test_resolve_missing(self, mock_server_21):
        with pytest.raises(TaxiiError) as exc:
            make_client().resolve_collection(mock_server_21.api_root_url, "Malware")
        assert "Indicators ({0})".format(INDICATORS_ID) in exc.value.hint
        assert "Restricted" in exc.value.hint

    def test_resolve_missing_empty_root(self, mock_server_21):
        with pytest.raises(TaxiiError) as exc:
            make_client().resolve_collection(mock_server_21.api_root2_url, "x")
        assert "no collections" in exc.value.hint

    def test_resolve_blank(self, mock_server_21):
        with pytest.raises(TaxiiError):
            make_client().resolve_collection(mock_server_21.api_root_url, "  ")

    def test_restricted_objects_403(self, mock_server_21):
        with pytest.raises(TaxiiError) as exc:
            list(make_client().iter_object_pages(mock_server_21.api_root_url, RESTRICTED_ID))
        assert exc.value.status == 403
        assert "read access" in exc.value.hint

    def test_unknown_collection_404(self, mock_server_21):
        with pytest.raises(TaxiiError) as exc:
            list(make_client().iter_object_pages(mock_server_21.api_root_url, "nope"))
        assert exc.value.status == 404
        assert "collection" in exc.value.hint


# ---------------------------------------------------------------------------
# TAXII 2.1 pagination
# ---------------------------------------------------------------------------

class TestPagination21(object):
    def test_all_pages(self, mock_server_21):
        client = make_client()
        pages, objs = all_objects(client, mock_server_21.api_root_url, INDICATORS_ID,
                                  page_size=10)
        assert [len(p) for p in pages] == [10, 10, 5]
        assert objs == mock_server_21.objects
        assert [p.more for p in pages] == [True, True, False]
        assert pages[0].next_token and pages[1].next_token and pages[2].next_token is None
        dates = mock_server_21.date_added
        assert pages[0].date_added_first == dates[0]
        assert pages[0].date_added_last == dates[9]
        assert pages[2].date_added_last == dates[-1]
        objreqs = [r for r in mock_server_21.requests if r["path"].endswith("/objects/")]
        assert objreqs[0]["query"] == {"limit": "10"}
        assert objreqs[1]["query"]["next"] == pages[0].next_token
        assert objreqs[0]["headers"]["accept"] == MEDIA_TAXII_21

    def test_server_caps_page_size(self, mock_server_21):
        pages, objs = all_objects(make_client(), mock_server_21.api_root_url, INDICATORS_ID,
                                  page_size=1000)
        assert [len(p) for p in pages] == [10, 10, 5]
        assert len(objs) == 25

    def test_added_after(self, mock_server_21):
        dates = mock_server_21.date_added
        pages, objs = all_objects(make_client(), mock_server_21.api_root_url, INDICATORS_ID,
                                  added_after=dates[19], page_size=10)
        assert objs == mock_server_21.objects[20:]
        objreqs = [r for r in mock_server_21.requests if r["path"].endswith("/objects/")]
        assert objreqs[0]["query"]["added_after"] == dates[19]

    def test_added_after_kept_with_next(self, mock_server_21):
        dates = mock_server_21.date_added
        all_objects(make_client(), mock_server_21.api_root_url, INDICATORS_ID,
                    added_after=dates[0], page_size=5)
        objreqs = [r for r in mock_server_21.requests if r["path"].endswith("/objects/")]
        assert len(objreqs) == 5
        assert all(r["query"]["added_after"] == dates[0] for r in objreqs)

    def test_types_filter(self):
        with MockTaxiiServer(num_objects=20, other_types=True) as srv:
            client = make_client()
            _, objs = all_objects(client, srv.api_root_url, INDICATORS_ID, types="malware")
            assert len(objs) == 4 and all(o["type"] == "malware" for o in objs)
            _, objs = all_objects(client, srv.api_root_url, INDICATORS_ID,
                                  types=["indicator", " malware "])
            assert len(objs) == 20
            assert srv.requests[-1]["query"]["match[type]"] == "indicator,malware"
            _, objs = all_objects(client, srv.api_root_url, INDICATORS_ID,
                                  types="indicator,")
            assert len(objs) == 16

    def test_empty_collection(self):
        with MockTaxiiServer(num_objects=0) as srv:
            pages, objs = all_objects(make_client(), srv.api_root_url, INDICATORS_ID)
        assert len(pages) == 1 and objs == [] and not pages[0].more
        assert pages[0].date_added_last is None

    def test_resume_with_next_token(self, mock_server_21):
        client = make_client()
        first = next(client.iter_object_pages(mock_server_21.api_root_url, INDICATORS_ID,
                                              page_size=10))
        pages, objs = all_objects(client, mock_server_21.api_root_url, INDICATORS_ID,
                                  page_size=10, next_token=first.next_token)
        assert objs == mock_server_21.objects[10:]

    def test_more_without_next_uses_date_added_last(self):
        with MockTaxiiServer(num_objects=25, max_page_size=10, omit_next=True) as srv:
            pages, objs = all_objects(make_client(), srv.api_root_url, INDICATORS_ID,
                                      page_size=10)
            assert objs == srv.objects
            assert all(p.next_token is None for p in pages)
            objreqs = [r for r in srv.requests if r["path"].endswith("/objects/")]
            assert "added_after" not in objreqs[0]["query"]
            # Inclusive re-query: 1 ms before Date-Added-Last (added_after is
            # exclusive and unread objects may share that date).
            assert objreqs[1]["query"]["added_after"] == step_back(srv.date_added[9])
            assert objreqs[1]["query"]["added_after"] == "2024-01-01T00:08:59.999Z"
            # Page 2 = the boundary object again (dropped) + 9 new ones.
            assert objreqs[2]["query"]["added_after"] == step_back(srv.date_added[18])
            assert all("next" not in r["query"] for r in objreqs)

    def test_more_without_next_does_not_skip_objects_sharing_a_date(self):
        # 25 objects in 5 groups of 5 sharing one date added; pages of 7 end
        # in the middle of a group.
        with MockTaxiiServer(num_objects=0, max_page_size=7, omit_next=True) as srv:
            from mock_taxii_server import _DEFAULT_BASE
            import datetime
            for g in range(5):
                srv_objs = srv._generate(5)
                srv.add_objects(srv_objs, start=_DEFAULT_BASE + datetime.timedelta(minutes=g),
                                step=datetime.timedelta(0))
            pages, objs = all_objects(make_client(), srv.api_root_url, INDICATORS_ID,
                                      page_size=7)
            assert sorted(o["id"] for o in objs) == sorted(o["id"] for o in srv.objects)
            assert len(objs) == 25  # the overlap of the re-queries is dropped

    def test_more_without_next_stops_when_a_whole_page_shares_one_date(self, caplog):
        with MockTaxiiServer(num_objects=25, max_page_size=10, omit_next=True,
                             date_step_seconds=0) as srv:
            with caplog.at_level(logging.WARNING):
                pages, objs = all_objects(make_client(), srv.api_root_url, INDICATORS_ID,
                                          page_size=10)
            # Cannot page past the group without a token: stop (no endless
            # loop) and report more=true on the last page.
            assert len(objs) == 10
            assert pages[-1].more is True
            assert "increase the page size" in caplog.text

    def test_date_bounds_from_objects_date_added(self):
        with MockTaxiiServer(num_objects=5, omit_date_headers=True,
                             include_date_added=True) as srv:
            pages, _ = all_objects(make_client(), srv.api_root_url, INDICATORS_ID)
            assert pages[0].date_added_first == srv.date_added[0]
            assert pages[0].date_added_last == srv.date_added[-1]

    def test_date_bounds_never_use_modified(self):
        # 'modified' is the producer's clock, not the server's date added.
        with MockTaxiiServer(num_objects=5, omit_date_headers=True) as srv:
            pages, objs = all_objects(make_client(), srv.api_root_url, INDICATORS_ID)
            assert all(o.get("modified") for o in objs)
            assert pages[0].date_added_first is None
            assert pages[0].date_added_last is None
            assert pages[0].server_date  # the response Date header (server clock)

    def test_date_bounds_compare_parsed_times_not_strings(self):
        objs = [{"date_added": "2024-01-01T00:00:00.500Z"},
                {"date_added": "2024-01-01T00:00:00Z"},
                {"date_added": "2024-01-01T00:00:59Z"},
                {"date_added": "2024-01-01T00:00:59.900Z"},
                {"date_added": "not a date"}]
        first, last = TaxiiClient._date_bounds(objs, {})
        assert first == "2024-01-01T00:00:00Z"
        assert last == "2024-01-01T00:00:59.900Z"
        assert TaxiiClient._date_bounds([{"modified": "2024-01-01T00:00:00Z"}], {}) == \
            (None, None)

    def test_step_back(self):
        assert step_back("2024-01-01T00:00:00Z") == "2023-12-31T23:59:59.999Z"
        assert step_back("2024-01-01T00:00:00.000500Z") == "2023-12-31T23:59:59.999Z"
        assert step_back("2024-01-01T00:00:00.123Z") == "2024-01-01T00:00:00.122Z"
        assert step_back("garbage") is None

    def _fake_pages(self, monkeypatch, client, bodies):
        """Make the client receive the given 2.1 envelopes in order."""
        calls = []

        class FakeResp(object):
            status = 200
            url = "https://h/api/collections/c/objects/"
            elapsed_ms = 1
            headers = {}

        def fake(url, what, kind="taxii", params=None, extra_headers=None):
            calls.append(dict(params or []))
            return FakeResp(), bodies[min(len(calls) - 1, len(bodies) - 1)]

        monkeypatch.setattr(client, "_get_json_dict", fake)
        return calls

    def test_guard_empty_page_with_more(self, monkeypatch):
        client = TaxiiClient(version="2.1")
        calls = self._fake_pages(monkeypatch, client, [
            {"more": True, "next": "a", "objects": [{"id": "x", "modified": "2024"}]},
            {"more": True, "next": "b", "objects": []},
        ])
        pages = list(client.iter_object_pages("https://h/api/", "c"))
        assert len(pages) == 2 and len(calls) == 2

    def test_guard_repeated_next(self, monkeypatch):
        client = TaxiiClient(version="2.1")
        calls = self._fake_pages(monkeypatch, client, [
            {"more": True, "next": "same", "objects": [{"id": "x"}]},
        ])
        pages = list(client.iter_object_pages("https://h/api/", "c"))
        assert len(pages) == 2 and len(calls) == 2

    def test_guard_repeated_added_after(self, monkeypatch):
        client = TaxiiClient(version="2.1")
        calls = self._fake_pages(monkeypatch, client, [
            {"more": True, "objects": [{"id": "x", "date_added": "2024-01-01T00:00:00Z"}]},
        ])
        pages = list(client.iter_object_pages("https://h/api/", "c"))
        assert len(pages) == 2
        assert calls[1]["added_after"] == "2023-12-31T23:59:59.999Z"
        assert pages[1].objects == []  # already returned: dropped

    def test_guard_more_without_next_or_dates(self, monkeypatch):
        client = TaxiiClient(version="2.1")
        calls = self._fake_pages(monkeypatch, client, [{"more": True, "objects": [{"id": "x"}]}])
        assert len(list(client.iter_object_pages("https://h/api/", "c"))) == 1
        assert len(calls) == 1

    def test_malformed_objects(self, monkeypatch):
        client = TaxiiClient(version="2.1")
        self._fake_pages(monkeypatch, client, [{"objects": "nope"}])
        with pytest.raises(TaxiiError):
            list(client.iter_object_pages("https://h/api/", "c"))

    def test_invalid_page_size_defaults(self, mock_server_21):
        list(make_client().iter_object_pages(mock_server_21.api_root_url, INDICATORS_ID,
                                             page_size="abc"))
        objreqs = [r for r in mock_server_21.requests if r["path"].endswith("/objects/")]
        assert objreqs[0]["query"]["limit"] == "1000"

    def test_manifest(self, mock_server_21):
        man = make_client().get_manifest(mock_server_21.api_root_url, INDICATORS_ID, limit=5)
        assert len(man["objects"]) == 25
        assert mock_server_21.requests[-1]["query"]["limit"] == "5"


# ---------------------------------------------------------------------------
# TAXII 2.0 pagination
# ---------------------------------------------------------------------------

class TestPagination20(object):
    def test_all_pages_with_range(self, mock_server_20):
        client = make_client(version="2.0")
        pages, objs = all_objects(client, mock_server_20.api_root_url, INDICATORS_ID,
                                  page_size=10)
        assert [len(p) for p in pages] == [10, 10, 5]
        assert [p.more for p in pages] == [True, True, False]
        assert all(p.next_token is None and p.status == 206 for p in pages)
        assert pages[0].total == 25
        assert objs == mock_server_20.objects
        objreqs = [r for r in mock_server_20.requests if r["path"].endswith("/objects/")]
        assert [r["headers"]["range"] for r in objreqs] == [
            "items 0-9", "items 10-19", "items 20-29"]
        assert pages[1].date_added_first == mock_server_20.date_added[10]

    def test_server_caps_range(self, mock_server_20):
        pages, objs = all_objects(make_client(version="2.0"), mock_server_20.api_root_url,
                                  INDICATORS_ID, page_size=1000)
        assert [len(p) for p in pages] == [10, 10, 5]
        objreqs = [r for r in mock_server_20.requests if r["path"].endswith("/objects/")]
        assert objreqs[1]["headers"]["range"] == "items 10-1009"

    def test_ignore_range_single_page(self):
        with MockTaxiiServer(version="2.0", ignore_range=True) as srv:
            pages, objs = all_objects(make_client(version="2.0"), srv.api_root_url,
                                      INDICATORS_ID, page_size=10)
        assert len(pages) == 1 and pages[0].status == 200 and not pages[0].more
        assert len(objs) == 25

    def test_filters(self):
        with MockTaxiiServer(version="2.0", num_objects=20, other_types=True) as srv:
            client = make_client(version="2.0")
            _, objs = all_objects(client, srv.api_root_url, INDICATORS_ID,
                                  added_after=srv.date_added[9], types=["malware"])
            assert [o["id"] for o in objs] == [o["id"] for o in srv.objects[10:]
                                               if o["type"] == "malware"]
            q = srv.requests[-1]["query"]
            assert q["added_after"] == srv.date_added[9] and q["match[type]"] == "malware"

    def test_empty_collection_416(self):
        with MockTaxiiServer(version="2.0", num_objects=0) as srv:
            pages = list(make_client(version="2.0").iter_object_pages(
                srv.api_root_url, INDICATORS_ID))
            assert pages == []
            assert srv.requests[-1]["status"] == 416

    def test_exact_multiple_of_page_size(self):
        with MockTaxiiServer(version="2.0", num_objects=20) as srv:
            pages, objs = all_objects(make_client(version="2.0"), srv.api_root_url,
                                      INDICATORS_ID, page_size=10)
            assert [len(p) for p in pages] == [10, 10]
            assert len([r for r in srv.requests if r["path"].endswith("/objects/")]) == 2

    def test_416_hint_outside_pagination(self, mock_server_20):
        with pytest.raises(TaxiiError) as exc:
            make_client(version="2.0").request(
                "GET", mock_server_20.objects_url, accept=MEDIA_STIX_20,
                extra_headers={"Range": "items 100-109"})
        assert exc.value.status == 416
        assert "range" in exc.value.hint.lower()

    def test_manifest_20(self, mock_server_20):
        man = make_client().get_manifest(mock_server_20.api_root_url, INDICATORS_ID, limit=5)
        assert len(man["objects"]) == 25
        assert mock_server_20.requests[-1]["headers"]["range"] == "items 0-4"


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

class TestAuthentication(object):
    @pytest.mark.parametrize("server_kwargs,auth", [
        ({"auth": "basic", "password": SECRET}, TaxiiAuth("basic", "user", SECRET)),
        ({"auth": "bearer", "token": SECRET}, TaxiiAuth("bearer", api_key=SECRET)),
        ({"auth": "api_key", "token": SECRET, "api_key_header": "Api-Key"},
         TaxiiAuth("api_key", api_key_header="Api-Key", api_key=SECRET)),
    ])
    def test_success(self, server_kwargs, auth):
        with MockTaxiiServer(**server_kwargs) as srv:
            client = make_client(auth=auth)
            root = client.resolve_api_root(srv.discovery_url)
            _, objs = all_objects(client, root, INDICATORS_ID)
            assert len(objs) == 25

    @pytest.mark.parametrize("server_kwargs,auth", [
        ({"auth": "basic"}, TaxiiAuth("basic", "user", SECRET)),
        ({"auth": "basic"}, None),
        ({"auth": "bearer"}, TaxiiAuth("bearer", api_key=SECRET)),
        ({"auth": "api_key"}, TaxiiAuth("api_key", api_key_header="Other", api_key="secret-token")),
    ])
    def test_failure(self, server_kwargs, auth, caplog, no_sleep):
        caplog.set_level(logging.DEBUG)
        with MockTaxiiServer(**server_kwargs) as srv:
            client = make_client(auth=auth, sleep=no_sleep)
            with pytest.raises(TaxiiError) as exc:
                client.resolve_api_root(srv.discovery_url)
            assert len(srv.requests) == 1  # 401 is not retried
        err = exc.value
        assert err.status == 401
        assert "credential" in err.hint.lower()
        assert no_sleep.calls == []
        for text in (str(err), err.hint, err.body or "", err.url, repr(err), caplog.text):
            assert SECRET not in text

    def test_secrets_never_logged(self, caplog):
        caplog.set_level(logging.DEBUG)
        logger = logging.getLogger("taxii-test")
        with MockTaxiiServer(auth="basic", password=SECRET) as srv:
            client = make_client(auth=TaxiiAuth("basic", "user", SECRET), logger=logger)
            root = client.resolve_api_root(srv.discovery_url)
            list(client.iter_object_pages(root, INDICATORS_ID))
            assert srv.requests  # really authenticated
        assert "action=request" in caplog.text
        assert SECRET not in caplog.text

    def test_redirect_to_other_host_drops_auth(self):
        with MockTaxiiServer(auth="none") as srv:
            target = srv.discovery_url.replace("127.0.0.1", "localhost")

            def handler(req):
                req.send_response(302)
                req.send_header("Location", target)
                req.send_header("Content-Length", "0")
                req.end_headers()

            with _Simple(handler) as redirector:
                client = make_client(auth=TaxiiAuth("bearer", api_key=SECRET))
                doc = client.discover(redirector.url + "/taxii2/")
            assert doc["title"] == "Mock TAXII Server"
            assert "authorization" not in srv.requests[-1]["headers"]

    def test_redirect_same_host_keeps_auth(self):
        with MockTaxiiServer(auth="bearer", token=SECRET) as srv:
            def handler(req):
                req.send_response(301)
                req.send_header("Location", srv.discovery_url)
                req.send_header("Content-Length", "0")
                req.end_headers()

            with _Simple(handler) as redirector:  # same host name, other port
                client = make_client(auth=TaxiiAuth("bearer", api_key=SECRET))
                assert client.discover(redirector.url + "/taxii2/")["title"]
            assert srv.requests[-1]["headers"]["authorization"] == "Bearer " + SECRET

    def test_redirect_to_http_refused(self):
        handler_obj = client_mod._SafeRedirectHandler(False, ["authorization"])
        import urllib.request
        req = urllib.request.Request("https://a.example/x/")
        with pytest.raises(TaxiiError) as exc:
            handler_obj.redirect_request(req, None, 302, "Found", {}, "http://a.example/y/")
        assert "non-https" in str(exc.value)


# ---------------------------------------------------------------------------
# Retries and backoff
# ---------------------------------------------------------------------------

class TestRetries(object):
    def test_429_honours_retry_after(self, no_sleep):
        with MockTaxiiServer(fail_once_with=429, retry_after=7) as srv:
            client = make_client(sleep=no_sleep)
            client.discover(srv.discovery_url)
            assert [r["status"] for r in srv.requests] == [429, 200]
        assert no_sleep.calls == [7.0]

    def test_503_exponential_backoff(self, no_sleep):
        with MockTaxiiServer() as srv:
            srv.fail_next(503, 2)
            make_client(sleep=no_sleep, backoff=1.5).discover(srv.discovery_url)
            assert [r["status"] for r in srv.requests] == [503, 503, 200]
        assert no_sleep.calls == [1.5, 3.0]

    def test_retry_after_http_date(self, no_sleep):
        date = email.utils.formatdate(time.time() + 30, usegmt=True)
        with MockTaxiiServer(fail_once_with=503, retry_after=date) as srv:
            make_client(sleep=no_sleep).discover(srv.discovery_url)
        assert len(no_sleep.calls) == 1 and 25 <= no_sleep.calls[0] <= 31

    def test_retry_after_capped(self, no_sleep):
        with MockTaxiiServer(fail_once_with=429, retry_after=99999) as srv:
            make_client(sleep=no_sleep).discover(srv.discovery_url)
        assert no_sleep.calls == [300.0]

    def test_gives_up_after_max_retries(self, no_sleep):
        with MockTaxiiServer(always_status=503) as srv:
            with pytest.raises(TaxiiError) as exc:
                make_client(sleep=no_sleep, max_retries=3, backoff=2.0).discover(
                    srv.discovery_url)
            assert len(srv.requests) == 4
        assert no_sleep.calls == [2.0, 4.0, 8.0]
        assert exc.value.status == 503
        assert "unavailable" in exc.value.hint

    def test_backoff_capped(self, no_sleep):
        with MockTaxiiServer(always_status=502) as srv:
            with pytest.raises(TaxiiError):
                make_client(sleep=no_sleep, max_retries=2, backoff=200).discover(
                    srv.discovery_url)
        assert no_sleep.calls == [200, 300]

    def test_no_retries(self, no_sleep):
        with MockTaxiiServer(always_status=429) as srv:
            with pytest.raises(TaxiiError) as exc:
                make_client(sleep=no_sleep, max_retries=0).discover(srv.discovery_url)
            assert len(srv.requests) == 1
        assert "rate limiting" in exc.value.hint

    def test_500_not_retried(self, no_sleep):
        with MockTaxiiServer(always_status=500) as srv:
            with pytest.raises(TaxiiError) as exc:
                make_client(sleep=no_sleep).discover(srv.discovery_url)
            assert len(srv.requests) == 1
        assert exc.value.status == 500 and exc.value.hint
        assert "Injected status" in str(exc.value)

    def test_retry_mid_pagination(self, no_sleep):
        with MockTaxiiServer(max_page_size=10) as srv:
            srv.fail_next(503, 1, path_contains="/objects/")
            pages, objs = all_objects(make_client(sleep=no_sleep), srv.api_root_url,
                                      INDICATORS_ID, page_size=10)
            assert objs == srv.objects
        assert no_sleep.calls == [2.0]

    def test_default_sleep_is_time_sleep(self):
        assert TaxiiClient().sleep is time.sleep


# ---------------------------------------------------------------------------
# Network errors
# ---------------------------------------------------------------------------

class TestNetworkErrors(object):
    def test_connection_refused_is_retried(self, no_sleep):
        url = "http://127.0.0.1:{0}/taxii2/".format(_free_port())
        with pytest.raises(TaxiiError) as exc:
            make_client(sleep=no_sleep, max_retries=2).discover(url)
        assert exc.value.status is None
        assert "port" in exc.value.hint
        assert len(no_sleep.calls) == 2

    def test_dns_failure(self, monkeypatch, no_sleep):
        def boom(*args, **kwargs):
            raise socket.gaierror(-2, "Name or service not known")

        monkeypatch.setattr(socket, "getaddrinfo", boom)
        with pytest.raises(TaxiiError) as exc:
            make_client(sleep=no_sleep, max_retries=1).discover("https://taxii.invalid/taxii2/")
        assert "DNS lookup failed" in str(exc.value)
        assert "taxii.invalid" in exc.value.hint and "proxy" in exc.value.hint

    def test_timeout(self, no_sleep):
        with MockTaxiiServer(response_delay=1.0) as srv:
            with pytest.raises(TaxiiError) as exc:
                make_client(sleep=no_sleep, timeout=0.2, max_retries=1).discover(
                    srv.discovery_url)
        assert "timed out" in str(exc.value)
        assert "timeout" in exc.value.hint
        assert len(no_sleep.calls) == 1

    def test_max_response_size(self, mock_server_21):
        client = make_client(max_response_bytes=500)
        with pytest.raises(TaxiiError) as exc:
            list(client.iter_object_pages(mock_server_21.api_root_url, INDICATORS_ID))
        assert "maximum" in str(exc.value)
        assert "page size" in exc.value.hint

    def test_max_response_size_without_content_length(self):
        def handler(req):
            req.send_response(200)
            req.send_header("Content-Type", MEDIA_TAXII_21)
            req.end_headers()
            req.wfile.write(b"{" + b" " * 200000 + b"}")

        with _Simple(handler) as srv:
            with pytest.raises(TaxiiError) as exc:
                make_client(max_response_bytes=100000).discover(srv.url + "/taxii2/")
        assert "maximum" in str(exc.value)


# ---------------------------------------------------------------------------
# Proxy
# ---------------------------------------------------------------------------

class TestProxy(object):
    def test_http_via_proxy_with_auth(self, mock_server_21):
        with MockProxy(username="puser", password=SECRET) as proxy:
            client = make_client(proxy_url=proxy.proxy_url())
            assert client.uses_proxy
            root = client.resolve_api_root(mock_server_21.discovery_url)
            _, objs = all_objects(client, root, INDICATORS_ID)
            assert len(objs) == 25
            assert proxy.requests and all(r["proxy_authorization"] for r in proxy.requests)
            assert proxy.requests[0]["target"].startswith(mock_server_21.url)

    def test_proxy_auth_failure(self, mock_server_21, caplog, no_sleep):
        caplog.set_level(logging.DEBUG)
        with MockProxy(username="puser", password="right") as proxy:
            bad = "http://puser:{0}@127.0.0.1:{1}".format(SECRET, proxy.url.rsplit(":", 1)[1])
            with pytest.raises(TaxiiError) as exc:
                make_client(proxy_url=bad, sleep=no_sleep).discover(
                    mock_server_21.discovery_url)
        assert exc.value.status == 407
        assert "proxy" in exc.value.hint.lower()
        assert SECRET not in str(exc.value) + exc.value.hint + caplog.text

    def test_env_proxy_ignored(self, mock_server_21, monkeypatch):
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:{0}".format(_free_port()))
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:{0}".format(_free_port()))
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        assert make_client().discover(mock_server_21.discovery_url)["title"]

    def test_https_via_connect(self, tls_material):
        with MockTaxiiServer(ssl_context=tls_material.server_context()) as srv:
            with MockProxy(username="puser", password=SECRET) as proxy:
                client = TaxiiClient(auth=TaxiiAuth(ca_bundle_pem=tls_material.ca_pem),
                                     proxy_url=proxy.proxy_url(), sleep=lambda s: None)
                root = client.resolve_api_root(srv.discovery_url)
                _, objs = all_objects(client, root, INDICATORS_ID)
                assert len(objs) == 25
                assert proxy.requests[0]["method"] == "CONNECT"
                assert proxy.requests[0]["target"] == "127.0.0.1:{0}".format(srv.port)
                assert proxy.requests[0]["proxy_authorization"]

    def test_https_connect_proxy_auth_failure(self, tls_material, no_sleep):
        with MockTaxiiServer(ssl_context=tls_material.server_context()) as srv:
            with MockProxy(username="puser", password="right") as proxy:
                client = TaxiiClient(auth=TaxiiAuth(ca_bundle_pem=tls_material.ca_pem),
                                     proxy_url=proxy.proxy_url().replace("right", SECRET),
                                     sleep=no_sleep)
                with pytest.raises(TaxiiError) as exc:
                    client.discover(srv.discovery_url)
        assert "proxy" in exc.value.hint.lower()
        assert SECRET not in str(exc.value) + exc.value.hint
        assert no_sleep.calls == []  # 407 on CONNECT is not retried


# ---------------------------------------------------------------------------
# TLS: custom CA, verification failures, mutual TLS
# ---------------------------------------------------------------------------

class TestTls(object):
    def test_https_with_ca_bundle(self, tls_material):
        with MockTaxiiServer(ssl_context=tls_material.server_context()) as srv:
            assert srv.url.startswith("https://")
            client = TaxiiClient(auth=TaxiiAuth(ca_bundle_pem=tls_material.ca_pem))
            root = client.resolve_api_root(srv.discovery_url)
            _, objs = all_objects(client, root, INDICATORS_ID)
            assert len(objs) == 25

    def test_verify_failure_without_ca(self, tls_material, no_sleep):
        with MockTaxiiServer(ssl_context=tls_material.server_context()) as srv:
            with pytest.raises(TaxiiError) as exc:
                TaxiiClient(sleep=no_sleep).discover(srv.discovery_url)
            assert srv.requests == []
        assert "verification failed" in str(exc.value)
        assert "CA bundle" in exc.value.hint
        assert no_sleep.calls == []  # certificate errors are not retried

    def test_verify_failure_wrong_ca(self, tls_material, no_sleep):
        with MockTaxiiServer(ssl_context=tls_material.server_context()) as srv:
            client = TaxiiClient(auth=TaxiiAuth(ca_bundle_pem=tls_material.other_ca_pem),
                                 sleep=no_sleep)
            with pytest.raises(TaxiiError) as exc:
                client.discover(srv.discovery_url)
        assert "CA bundle" in exc.value.hint

    def test_hostname_mismatch(self, tls_material, no_sleep):
        # Certificate is for 127.0.0.1/localhost; connect via another name.
        with MockTaxiiServer(ssl_context=tls_material.server_context()) as srv:
            client = TaxiiClient(auth=TaxiiAuth(ca_bundle_pem=tls_material.ca_pem),
                                 sleep=no_sleep)
            url = srv.discovery_url.replace("127.0.0.1", "127.0.0.1.nip.invalid")
            real = socket.getaddrinfo

            def resolve(host, *a, **k):
                if host.endswith(".invalid"):
                    host = "127.0.0.1"
                return real(host, *a, **k)

            import unittest.mock
            with unittest.mock.patch.object(socket, "getaddrinfo", resolve):
                with pytest.raises(TaxiiError) as exc:
                    client.discover(url)
        assert "CA bundle" in exc.value.hint or "certificate" in str(exc.value).lower()

    def test_invalid_ca_bundle(self):
        client = TaxiiClient(auth=TaxiiAuth(ca_bundle_pem="not a certificate"))
        with pytest.raises(TaxiiError) as exc:
            client.discover("https://example.com/taxii2/")
        assert "CA bundle" in str(exc.value)
        with pytest.raises(TaxiiError):
            client.ssl_context

    def test_ssl_context_always_verifies(self, tls_material):
        import ssl
        ctx = TaxiiClient(auth=TaxiiAuth(ca_bundle_pem=tls_material.ca_pem)).ssl_context
        assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname

    def test_mtls_success_and_temp_files_removed(self, tls_material, monkeypatch):
        written = []
        original = TaxiiClient._write_temp_pem

        def recording(pem, paths):
            path = original(pem, paths)
            written.append(path)
            assert oct(os.stat(path).st_mode & 0o777) == oct(0o600)
            return path

        monkeypatch.setattr(TaxiiClient, "_write_temp_pem", staticmethod(recording))
        ctx = tls_material.server_context(require_client_cert=True)
        with MockTaxiiServer(ssl_context=ctx) as srv:
            auth = TaxiiAuth(ca_bundle_pem=tls_material.ca_pem,
                             client_cert_pem=tls_material.client_cert_pem,
                             client_key_pem=tls_material.client_key_pem)
            client = TaxiiClient(auth=auth)
            assert client.discover(srv.discovery_url)["title"] == "Mock TAXII Server"
        assert len(written) == 2
        assert not any(os.path.exists(p) for p in written)

    def test_mtls_combined_pem(self, tls_material):
        ctx = tls_material.server_context(require_client_cert=True)
        with MockTaxiiServer(ssl_context=ctx) as srv:
            auth = TaxiiAuth(ca_bundle_pem=tls_material.ca_pem,
                             client_cert_pem=tls_material.client_cert_pem + "\n" +
                             tls_material.client_key_pem)
            assert TaxiiClient(auth=auth).discover(srv.discovery_url)["title"]

    def test_mtls_missing_client_cert(self, tls_material, no_sleep):
        ctx = tls_material.server_context(require_client_cert=True)
        with MockTaxiiServer(ssl_context=ctx) as srv:
            client = TaxiiClient(auth=TaxiiAuth(ca_bundle_pem=tls_material.ca_pem),
                                 sleep=no_sleep, max_retries=0)
            with pytest.raises(TaxiiError) as exc:
                client.discover(srv.discovery_url)
        assert exc.value.hint

    def test_mtls_bad_key(self, tls_material, monkeypatch):
        written = []
        original = TaxiiClient._write_temp_pem

        def recording(pem, paths):
            path = original(pem, paths)
            written.append(path)
            return path

        monkeypatch.setattr(TaxiiClient, "_write_temp_pem", staticmethod(recording))
        auth = TaxiiAuth(client_cert_pem=tls_material.client_cert_pem,
                         client_key_pem="-----BEGIN PRIVATE KEY-----\nAAAA\n"
                                        "-----END PRIVATE KEY-----")
        with pytest.raises(TaxiiError) as exc:
            TaxiiClient(auth=auth).ssl_context
        assert "client certificate" in str(exc.value)
        assert "BEGIN" not in str(exc.value) + exc.value.hint
        assert written and not any(os.path.exists(p) for p in written)

    def test_temp_pem_removed_when_writing_fails(self, tls_material, monkeypatch, tmp_path):
        import tempfile as tempfile_mod
        monkeypatch.setattr(tempfile_mod, "tempdir", str(tmp_path))
        real_fdopen = os.fdopen

        class Full(object):
            def __init__(self, handle):
                self.handle = handle

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.handle.close()

            def write(self, data):
                raise OSError(28, "No space left on device")

        monkeypatch.setattr(client_mod.os, "fdopen",
                            lambda fd, mode="r": Full(real_fdopen(fd, mode)))
        auth = TaxiiAuth(client_cert_pem=tls_material.client_cert_pem,
                         client_key_pem=tls_material.client_key_pem)
        with pytest.raises(TaxiiError) as exc:
            TaxiiClient(auth=auth).ssl_context
        assert "OSError" in exc.value.message
        assert os.listdir(str(tmp_path)) == []  # no (partial) key file left behind

    def test_encrypted_key_fails_fast_without_prompt(self, tls_material, tmp_path):
        import shutil
        import subprocess
        if shutil.which("openssl") is None:
            pytest.skip("openssl CLI not available")
        enc = str(tmp_path / "enc.key")
        subprocess.run(["openssl", "pkey", "-in", tls_material.path("client.key"), "-aes256",
                        "-passout", "pass:secret", "-out", enc], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(enc) as handle:
            key = handle.read()
        auth = TaxiiAuth(client_cert_pem=tls_material.client_cert_pem, client_key_pem=key)
        start = time.time()
        with pytest.raises(TaxiiError) as exc:
            TaxiiClient(auth=auth).ssl_context
        assert time.time() - start < 5
        assert "encrypted" in exc.value.message
        assert "openssl pkey" in exc.value.hint

    def test_load_cert_chain_gets_a_password_callback(self, tls_material):
        # Even for a key not recognisable as encrypted, OpenSSL must never
        # prompt on the TTY / stdin (stdin is splunkd's protocol stream).
        calls = []

        class Ctx(object):
            def load_cert_chain(self, **kwargs):
                calls.append(kwargs)

        auth = TaxiiAuth(client_cert_pem=tls_material.client_cert_pem,
                         client_key_pem=tls_material.client_key_pem)
        TaxiiClient(auth=auth)._load_client_cert(Ctx())
        assert calls and callable(calls[0]["password"])
        assert calls[0]["password"]() == b""
