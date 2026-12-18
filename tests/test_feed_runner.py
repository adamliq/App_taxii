"""End-to-end tests of the modular input runtime (FeedRunner + checkpoint)
against the in-process mock TAXII 2.0 / 2.1 server.  No Splunk needed."""

import json
import logging
import sys
import types

import pytest

from mock_taxii_server import INDICATORS_ID, MockTaxiiServer
from taxii2_common import SOURCETYPE, stix
from taxii2_common.checkpoint import NEXT_TOKEN_ADDED_AFTER, MemoryCheckpoint
from taxii2_common.client import ObjectPage, TaxiiClient, TaxiiError
from taxii2_common.feed_runner import FeedRunner, kv, record_failure

# All mock objects are added on 2024-01-01 between 00:00 and 00:24 (UTC).
NOW = stix.parse_timestamp("2024-01-10T00:00:00Z")


def _noop_sleep(_seconds):
    pass


class Collector(object):
    """FeedRunner writer that keeps the events."""

    def __init__(self):
        self.events = []

    def __call__(self, event):
        self.events.append(event)

    @property
    def objects(self):
        return [json.loads(e["data"]) for e in self.events]

    @property
    def ids(self):
        return [o["id"] for o in self.objects]


def make_client(**kwargs):
    kwargs.setdefault("allow_http", True)
    kwargs.setdefault("sleep", _noop_sleep)
    kwargs.setdefault("max_retries", 0)
    return TaxiiClient(**kwargs)


def make_feed(srv, **overrides):
    feed = {
        "url": srv.discovery_url,
        "collection": "Indicators",
        "index": "threat_intel",
        "initial_lookback": "30",
        "page_size": "10",
        "max_objects_per_run": "0",
        "weight": "75",
        "threat_category": "malware_c2",
    }
    feed.update(overrides)
    return feed


def run_once(srv, cp, feed=None, name="feed1", now=NOW, client=None, logger=None, **overrides):
    writer = Collector()
    runner = FeedRunner(name, feed or make_feed(srv, **overrides), client or make_client(),
                        cp, writer, logger or logging.getLogger("test.feed_runner"),
                        now=lambda: now)
    state = runner.run()
    return state, writer, runner


@pytest.fixture(params=["2.1", "2.0"])
def server(request):
    with MockTaxiiServer(version=request.param, num_objects=25, max_page_size=10) as srv:
        yield srv


# ---------------------------------------------------------------------------
# Incremental polling, both protocol versions
# ---------------------------------------------------------------------------

def test_first_run_ingests_everything_within_lookback(server):
    cp = MemoryCheckpoint()
    state, writer, runner = run_once(server, cp)

    assert state["last_status"] == "success"
    assert len(writer.events) == 25
    assert writer.ids == [o["id"] for o in server.objects]
    assert state["objects_last_run"] == 25
    assert state["objects_total"] == 25
    assert state["pages_last_run"] == 3
    assert state["added_after"] == server.date_added[-1]
    assert state["next_token"] is None
    assert state["collection_id"] == INDICATORS_ID
    assert state["api_root"] == server.api_root_url
    assert state["taxii_version"] == server.version
    assert state["last_success"] == NOW and state["last_run"] == NOW
    assert state["last_error"] is None and state["last_hint"] is None
    # Checkpoint persisted after every page plus the final save.
    assert len(cp.saves) == 4
    assert [s["added_after"] for s in cp.saves[:3]] == [
        server.date_added[9], server.date_added[19], server.date_added[24]]
    assert cp.get("feed1") == state


def test_event_shape(server):
    cp = MemoryCheckpoint()
    _, writer, _ = run_once(server, cp)
    event = writer.events[0]
    assert event["source"] == "taxii2://feed1"
    assert event["sourcetype"] == SOURCETYPE
    assert event["index"] == "threat_intel"
    assert event["host"] == "127.0.0.1"
    assert event["time"] == stix.parse_timestamp(server.objects[0]["modified"])
    assert ", " not in event["data"] and ": " not in event["data"].split('"pattern"')[0]
    obj = json.loads(event["data"])
    block = obj["x_splunk_taxii2"]
    assert block["feed"] == "feed1"
    assert block["collection_id"] == INDICATORS_ID
    assert block["collection_title"] == "Indicators"
    assert block["api_root"] == server.api_root_url
    assert block["taxii_version"] == server.version
    assert block["weight"] == 75
    assert block["threat_category"] == "malware_c2"
    # The first mock indicator is an IPv4 pattern.
    assert block.get("ip")
    # Original fields untouched.
    original = dict(server.objects[0])
    assert dict((k, v) for k, v in obj.items() if k != "x_splunk_taxii2") == original


def test_second_run_ingests_nothing_then_only_new_objects(server):
    cp = MemoryCheckpoint()
    first, _, _ = run_once(server, cp)
    hw = first["added_after"]

    state, writer, _ = run_once(server, cp, now=NOW + 3600)
    assert writer.events == []
    assert state["last_status"] == "success"
    assert state["added_after"] == hw
    assert state["objects_total"] == 25
    assert state["last_success"] == NOW + 3600
    assert server.requests[-1]["query"].get("added_after") == hw

    new = [dict(server.objects[0], id="indicator--00000000-0000-4000-8000-0000000000{0:02d}".format(i))
           for i in range(5)]
    server.add_objects(new)
    state, writer, _ = run_once(server, cp, now=NOW + 7200)
    assert writer.ids == [o["id"] for o in new]
    assert state["objects_last_run"] == 5
    assert state["objects_total"] == 30
    assert state["added_after"] == server.date_added[-1]


def test_initial_lookback_limits_first_run(server):
    cp = MemoryCheckpoint()
    # One day after 00:10 on 2024-01-01 with a 1-day lookback -> only objects
    # added after 00:10 (00:11 .. 00:24 = 14 objects).
    now = stix.parse_timestamp("2024-01-02T00:10:00Z")
    state, writer, _ = run_once(server, cp, now=now, initial_lookback="1")
    assert len(writer.events) == 14
    assert writer.ids == [o["id"] for o in server.objects[11:]]
    assert state["added_after"] == server.date_added[-1]
    assert any(r["query"].get("added_after") == "2024-01-01T00:10:00.000Z"
               for r in server.requests)


def test_lookback_zero_requests_everything_without_filter(server):
    cp = MemoryCheckpoint()
    state, writer, _ = run_once(server, cp, now=NOW + 86400 * 3650, initial_lookback="0")
    assert len(writer.events) == 25
    objects_requests = [r for r in server.requests if r["path"].endswith("/objects/")]
    assert objects_requests and "added_after" not in objects_requests[0]["query"]


def test_no_objects_in_lookback_keeps_no_high_water_mark(server):
    cp = MemoryCheckpoint()
    state, writer, _ = run_once(server, cp, now=NOW + 86400 * 365)
    assert writer.events == []
    assert state["last_status"] == "success"
    assert state.get("added_after") is None


# ---------------------------------------------------------------------------
# max_objects_per_run
# ---------------------------------------------------------------------------

def test_max_objects_per_run_partial_then_resume(server):
    cp = MemoryCheckpoint()
    seen = []
    statuses = []
    for i in range(3):
        state, writer, _ = run_once(server, cp, now=NOW + i, max_objects_per_run="10")
        seen.extend(writer.ids)
        statuses.append(state["last_status"])
        assert len(writer.events) == (10 if i < 2 else 5)
    assert statuses == ["partial", "partial", "success"]
    assert seen == [o["id"] for o in server.objects]  # no gaps, no duplicates
    assert cp.get("feed1")["objects_total"] == 25

    state, writer, _ = run_once(server, cp, now=NOW + 10, max_objects_per_run="10")
    assert writer.events == [] and state["last_status"] == "success"


def test_cap_not_partial_when_collection_ends_exactly(server):
    cp = MemoryCheckpoint()
    state, writer, _ = run_once(server, cp, max_objects_per_run="25")
    assert len(writer.events) == 25
    assert state["last_status"] == "success"


def test_cap_smaller_than_page_size_reduces_page_size():
    with MockTaxiiServer(version="2.1", num_objects=25, max_page_size=100) as srv:
        cp = MemoryCheckpoint()
        state, writer, _ = run_once(srv, cp, page_size="1000", max_objects_per_run="7")
        assert len(writer.events) == 7
        assert state["last_status"] == "partial"
        objects_req = [r for r in srv.requests if r["path"].endswith("/objects/")]
        assert objects_req[0]["query"]["limit"] == "7"


def test_partial_21_stores_and_resumes_next_token():
    with MockTaxiiServer(version="2.1", num_objects=25, max_page_size=10) as srv:
        cp = MemoryCheckpoint()
        state, _, _ = run_once(srv, cp, max_objects_per_run="10")
        assert state["last_status"] == "partial"
        assert state["next_token"]
        token = state["next_token"]
        query_after = state[NEXT_TOKEN_ADDED_AFTER]
        assert query_after == "2023-12-11T00:00:00.000Z"  # NOW - 30 days
        assert state["added_after"] == srv.date_added[9]

        srv.clear_requests()
        state, writer, _ = run_once(srv, cp, now=NOW + 1, max_objects_per_run="10")
        assert writer.ids == [o["id"] for o in srv.objects[10:20]]
        first = [r for r in srv.requests if r["path"].endswith("/objects/")][0]
        assert first["query"]["next"] == token
        # The token is replayed with the filters of the query it belongs to.
        assert first["query"]["added_after"] == query_after


def test_rejected_resume_token_falls_back_to_high_water_mark():
    with MockTaxiiServer(version="2.1", num_objects=25, max_page_size=10) as srv:
        cp = MemoryCheckpoint({"feed1": {
            "api_root": srv.api_root_url, "collection_id": INDICATORS_ID,
            "added_after": srv.date_added[14], "next_token": "expired-token",
            NEXT_TOKEN_ADDED_AFTER: srv.date_added[4], "objects_total": 15,
        }})
        state, writer, _ = run_once(srv, cp)
        assert state["last_status"] == "success"
        assert writer.ids == [o["id"] for o in srv.objects[15:]]
        assert state["next_token"] is None
        assert state["objects_total"] == 25


def test_partial_with_more_but_no_next_token():
    with MockTaxiiServer(version="2.1", num_objects=25, max_page_size=10, omit_next=True) as srv:
        cp = MemoryCheckpoint()
        seen = []
        for i in range(3):
            state, writer, _ = run_once(srv, cp, now=NOW + i, max_objects_per_run="10")
            seen.extend(writer.ids)
            assert state["next_token"] is None
        assert seen == [o["id"] for o in srv.objects]
        assert state["last_status"] == "success"


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

def test_401_sets_error_state_and_keeps_added_after(server, caplog):
    cp = MemoryCheckpoint()
    first, _, _ = run_once(server, cp)
    server.always_status = 401
    with caplog.at_level(logging.INFO, logger="test.feed_runner"):
        state, writer, _ = run_once(server, cp, now=NOW + 60)
    assert writer.events == []
    assert state["last_status"] == "error"
    assert state["added_after"] == first["added_after"]
    assert state["last_success"] == NOW  # unchanged
    assert state["last_run"] == NOW + 60
    assert state["last_error"] and state["last_hint"]
    assert state["objects_total"] == 25
    assert cp.get("feed1")["last_status"] == "error"
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1
    line = errors[0]
    assert line.startswith("feed=feed1 action=poll status=error objects=0 pages=0 ")
    assert "http_status=401" in line and 'error="' in line and 'hint="' in line

    # Recovers on the next run.
    server.always_status = None
    state, writer, _ = run_once(server, cp, now=NOW + 120)
    assert state["last_status"] == "success" and writer.events == []
    assert state["last_error"] is None


def test_basic_auth_feed():
    with MockTaxiiServer(version="2.1", auth="basic", num_objects=5) as srv:
        from taxii2_common.client import TaxiiAuth
        cp = MemoryCheckpoint()
        client = make_client(auth=TaxiiAuth("basic", "user", "pass"))
        state, writer, _ = run_once(srv, cp, client=client)
        assert state["last_status"] == "success" and len(writer.events) == 5


def test_collection_resolved_by_title_case_insensitive_and_by_id(server):
    cp = MemoryCheckpoint()
    state, writer, _ = run_once(server, cp, collection="indicators")
    assert state["collection_id"] == INDICATORS_ID and len(writer.events) == 25
    cp2 = MemoryCheckpoint()
    state, writer, _ = run_once(server, cp2, collection=INDICATORS_ID)
    assert state["collection_id"] == INDICATORS_ID and len(writer.events) == 25


def test_unknown_collection_lists_available(server):
    cp = MemoryCheckpoint()
    state, writer, _ = run_once(server, cp, collection="nope")
    assert state["last_status"] == "error"
    assert "not found" in state["last_error"]
    assert "Indicators" in state["last_hint"]


def test_can_read_false_is_an_error(server):
    cp = MemoryCheckpoint()
    state, writer, _ = run_once(server, cp, collection="Restricted")
    assert state["last_status"] == "error"
    assert "can_read=false" in state["last_error"]
    assert "read access" in state["last_hint"]
    # The unreadable collection is not stored (it would reset the checkpoint
    # of the previously working collection).
    assert "collection_id" not in state
    assert not any(r["path"].endswith("/objects/") for r in server.requests)


def test_api_root_by_title_and_url_as_api_root(server):
    cp = MemoryCheckpoint()
    state, writer, _ = run_once(server, cp, api_root="Mock API Root 1")
    assert state["api_root"] == server.api_root_url and len(writer.events) == 25
    cp2 = MemoryCheckpoint()
    state, writer, _ = run_once(server, cp2, url=server.api_root_url)
    assert state["api_root"] == server.api_root_url and len(writer.events) == 25


def test_object_types_filter():
    for version in ("2.1", "2.0"):
        with MockTaxiiServer(version=version, num_objects=25, max_page_size=10,
                             other_types=True) as srv:
            cp = MemoryCheckpoint()
            state, writer, _ = run_once(srv, cp, object_types=" Malware , ")
            assert state["last_status"] == "success"
            assert len(writer.events) == 5
            assert set(o["type"] for o in writer.objects) == {"malware"}
            objects_req = [r for r in srv.requests if r["path"].endswith("/objects/")]
            assert all(r["query"].get("match[type]") == "malware" for r in objects_req)
            # Malware objects carry no observables.
            assert "ip" not in writer.objects[0]["x_splunk_taxii2"]


def test_changed_collection_resets_checkpoint(server):
    cp = MemoryCheckpoint({"feed1": {
        "api_root": server.api_root_url, "collection_id": "some-other-collection",
        "added_after": server.date_added[-1], "next_token": "abc",
        NEXT_TOKEN_ADDED_AFTER: server.date_added[0], "objects_total": 3,
    }})
    state, writer, _ = run_once(server, cp)
    assert len(writer.events) == 25
    assert state["collection_id"] == INDICATORS_ID
    assert state["next_token"] is None
    assert state["objects_total"] == 28


def test_changed_api_root_resets_checkpoint(server):
    cp = MemoryCheckpoint({"feed1": {
        "api_root": server.api_root2_url, "collection_id": INDICATORS_ID,
        "added_after": server.date_added[-1],
    }})
    state, writer, _ = run_once(server, cp)
    assert len(writer.events) == 25
    assert state["api_root"] == server.api_root_url


def test_same_root_without_trailing_slash_does_not_reset(server):
    cp = MemoryCheckpoint({"feed1": {
        "api_root": server.api_root_url.rstrip("/"), "collection_id": INDICATORS_ID,
        "added_after": server.date_added[19],
    }})
    state, writer, _ = run_once(server, cp)
    assert writer.ids == [o["id"] for o in server.objects[20:]]


def test_writer_failure_keeps_last_completed_page(server):
    cp = MemoryCheckpoint()
    calls = {"n": 0}

    def writer(event):
        calls["n"] += 1
        if calls["n"] == 15:
            raise IOError("broken pipe")

    runner = FeedRunner("feed1", make_feed(server), make_client(), cp, writer,
                        logging.getLogger("test"), now=lambda: NOW)
    state = runner.run()
    assert state["last_status"] == "error"
    assert "broken pipe" in state["last_error"]
    # Page 1 (10 objects) completed and was checkpointed; page 2 was not.
    assert state["added_after"] == server.date_added[9]
    assert cp.get("feed1")["added_after"] == server.date_added[9]


def test_checkpoint_read_failure_does_not_poll(server):
    class Broken(MemoryCheckpoint):
        def get(self, feed):
            raise RuntimeError("KV store is not ready")

    cp = Broken()
    state, writer, _ = run_once(server, cp)
    assert state["last_status"] == "error"
    assert "KV store" in state["last_error"]
    assert writer.events == [] and server.requests == []
    assert cp.saves == []


def test_checkpoint_save_failure_is_reported(server):
    cp = MemoryCheckpoint()
    cp.fail_on_save = RuntimeError("KV store down")
    state, writer, _ = run_once(server, cp)
    assert state["last_status"] == "error"
    assert "KV store down" in state["last_error"]
    # Stopped after the first page because it could not be checkpointed.
    assert len(writer.events) == 10


def test_record_failure_keeps_high_water_mark(caplog):
    cp = MemoryCheckpoint({"feed1": {"added_after": "2024-01-01T00:00:00.000Z",
                                     "objects_total": 9}})
    exc = TaxiiError("Credential 'x' not found", hint="Create it")
    with caplog.at_level(logging.ERROR, logger="test.rf"):
        state = record_failure("feed1", {"url": "https://h/taxii2/"}, cp,
                               logging.getLogger("test.rf"), exc, now=lambda: NOW)
    assert state["last_status"] == "error"
    assert state["added_after"] == "2024-01-01T00:00:00.000Z"
    assert state["objects_total"] == 9
    assert state["last_hint"] == "Create it"
    assert cp.get("feed1")["last_error"] == "Credential 'x' not found"
    assert 'hint="Create it"' in caplog.records[-1].getMessage()


# ---------------------------------------------------------------------------
# Unit tests with a fake client
# ---------------------------------------------------------------------------

class FakeClient(object):
    version = "2.1"

    def __init__(self, pages):
        self._pages = pages
        self.calls = []

    def resolve_api_root(self, url, api_root=None):
        return "https://taxii.example.com/api1/"

    def resolve_collection(self, api_root, collection):
        return {"id": "c1", "title": "C1", "can_read": True}

    def iter_object_pages(self, api_root, collection_id, **kwargs):
        self.calls.append(kwargs)
        for page in self._pages:
            yield page


def test_bundles_are_unwrapped_and_non_objects_skipped():
    ind = {"type": "indicator", "id": "indicator--1", "modified": "2024-05-01T00:00:00Z",
           "pattern": "[domain-name:value = 'evil.example']", "pattern_type": "stix"}
    bundle = {"type": "bundle", "id": "bundle--1",
              "objects": [ind, {"type": "malware", "id": "malware--1"}]}
    page = ObjectPage([bundle, "junk", ind], more=False,
                      date_added_last="2024-05-01T00:00:00.000Z")
    cp = MemoryCheckpoint()
    writer = Collector()
    runner = FeedRunner("f", {"url": "https://taxii.example.com/taxii2/", "collection": "C1",
                              "index": "main"}, FakeClient([page]), cp, writer,
                        logging.getLogger("t"), now=lambda: NOW)
    state = runner.run()
    assert state["last_status"] == "success"
    assert writer.ids == ["indicator--1", "malware--1", "indicator--1"]
    assert writer.objects[0]["x_splunk_taxii2"]["domain"] == ["evil.example"]
    assert writer.events[0]["host"] == "taxii.example.com"
    assert writer.events[0]["time"] == stix.parse_timestamp("2024-05-01T00:00:00Z")


def test_high_water_mark_never_moves_backwards():
    pages = [ObjectPage([{"type": "x", "id": "x--1"}], more=True, next_token="t1",
                        date_added_last="2024-03-01T00:00:00Z"),
             ObjectPage([{"type": "x", "id": "x--2"}], more=False,
                        date_added_last="2024-02-01T00:00:00Z")]
    cp = MemoryCheckpoint({"f": {"added_after": "2024-01-01T00:00:00Z"}})
    runner = FeedRunner("f", {"url": "https://t.example/", "collection": "c1"},
                        FakeClient(pages), cp, Collector(), logging.getLogger("t"),
                        now=lambda: NOW)
    state = runner.run()
    assert state["added_after"] == "2024-03-01T00:00:00Z"
    # Intermediate save carried the token and the query's added_after.
    assert cp.saves[0]["next_token"] == "t1"
    assert cp.saves[0][NEXT_TOKEN_ADDED_AFTER] == "2024-01-01T00:00:00Z"
    assert state["next_token"] is None


def test_feed_options_passed_to_client():
    client = FakeClient([ObjectPage([], more=False)])
    runner = FeedRunner("f", {"url": "https://t.example/", "collection": "c1",
                              "object_types": "indicator,malware", "page_size": "50000"},
                        client, MemoryCheckpoint(), Collector(), logging.getLogger("t"),
                        now=lambda: NOW)
    runner.run()
    assert client.calls[0]["types"] == ["indicator", "malware"]
    assert client.calls[0]["page_size"] == 10000  # clamped
    assert client.calls[0]["added_after"] == "2023-12-11T00:00:00.000Z"
    assert client.calls[0]["next_token"] is None


def test_kv_formatting():
    line = kv(feed="f", status="error", error='bad "thing"\nhere', n=3, none=None, flag=True)
    assert line == 'feed=f status=error error="bad \'thing\' here" n=3 none="" flag=1'


def test_summary_line_logged(server, caplog):
    cp = MemoryCheckpoint()
    with caplog.at_level(logging.INFO, logger="test.summary"):
        run_once(server, cp, logger=logging.getLogger("test.summary"))
    lines = [r.getMessage() for r in caplog.records if "action=poll" in r.getMessage()]
    assert len(lines) == 1
    assert lines[0] == (
        "feed=feed1 action=poll status=success objects=25 pages=3 duration_ms=0 "
        "added_after={0} taxii_version={1} collection={2}".format(
            server.date_added[-1], server.version, INDICATORS_ID))


def test_no_secrets_in_state_or_logs(caplog):
    with MockTaxiiServer(version="2.1", auth="bearer", token="s3cr3t-tok", num_objects=3) as srv:
        from taxii2_common.client import TaxiiAuth
        cp = MemoryCheckpoint()
        with caplog.at_level(logging.DEBUG):
            state, _, _ = run_once(srv, cp, client=make_client(auth=TaxiiAuth("bearer", api_key="wrong")))
        assert state["last_status"] == "error"
        dump = json.dumps(cp.docs) + " ".join(r.getMessage() for r in caplog.records)
        assert "wrong" not in dump and "s3cr3t-tok" not in dump


# ---------------------------------------------------------------------------
# taxii2_feed_helper (UCC input helper) with stubbed Splunk pieces
# ---------------------------------------------------------------------------

@pytest.fixture
def helper(monkeypatch):
    pytest.importorskip("splunklib.modularinput")
    monkeypatch.setitem(sys.modules, "import_declare_test", types.ModuleType("import_declare_test"))
    sys.modules.pop("taxii2_feed_helper", None)
    import taxii2_feed_helper
    yield taxii2_feed_helper
    sys.modules.pop("taxii2_feed_helper", None)


class FakeEventWriter(object):
    def __init__(self):
        self.events = []

    def write_event(self, event):
        self.events.append(event)


def test_helper_stream_events_isolates_failing_feeds(helper, monkeypatch):
    with MockTaxiiServer(version="2.1", num_objects=12, max_page_size=5) as srv:
        cp = MemoryCheckpoint()
        monkeypatch.setattr(helper, "FeedCheckpoint", lambda **kw: cp)
        monkeypatch.setattr(helper, "_get_logger",
                            lambda session_key=None: logging.getLogger("test.helper"))

        def build_client(session_key, feed, logger=None):
            if feed["name"] == "broken":
                raise TaxiiError("Credential 'missing' not found", hint="Create it")
            return make_client(logger=logger)

        monkeypatch.setattr(helper.config, "build_client", build_client)
        inputs = types.SimpleNamespace(
            metadata={"session_key": "abc", "server_uri": "https://127.0.0.1:8089"},
            inputs={
                "taxii2_feed://broken": {"url": srv.discovery_url, "collection": "Indicators"},
                "taxii2_feed://good": {"url": srv.discovery_url, "collection": "Indicators",
                                       "index": "intel", "initial_lookback": "0",
                                       "interval": "3600"},
            })
        ew = FakeEventWriter()
        helper.stream_events(inputs, ew)

        assert len(ew.events) == 12
        ev = ew.events[0]
        assert ev.sourceType == SOURCETYPE and ev.index == "intel"
        assert ev.source == "taxii2://good" and ev.host == "127.0.0.1"
        assert ev.stanza == "taxii2_feed://good"
        assert ev.done and ev.unbroken
        assert float(ev.time) == stix.parse_timestamp(srv.objects[0]["modified"])
        assert json.loads(ev.data)["x_splunk_taxii2"]["feed"] == "good"
        assert cp.get("broken")["last_status"] == "error"
        assert cp.get("broken")["last_hint"] == "Create it"
        assert cp.get("good")["last_status"] == "success"


def test_helper_validate_input(helper):
    good = types.SimpleNamespace(parameters={
        "url": "https://taxii.example.com/taxii2/", "collection": "x", "interval": "3600",
        "page_size": "100", "object_types": "indicator,malware", "weight": "60"},
        metadata={})
    helper.validate_input(good)
    bad = types.SimpleNamespace(parameters={
        "url": "http://taxii.example.com/", "collection": "", "page_size": "0",
        "weight": "abc", "object_types": "Indicator;x"}, metadata={})
    with pytest.raises(ValueError) as info:
        helper.validate_input(bad)
    msg = str(info.value)
    assert "https://" in msg and "Collection" in msg and "Page size" in msg
    assert "Weight" in msg and "Object types" in msg
