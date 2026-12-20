"""Tests for "Get sample" (taxii2_common.sample, the licoryx_taxii_sample REST
handler, the form control / Inputs-table cell JS and the sample dashboard),
against the mock TAXII server.  No Splunk needed: splunkd modules are stubs
(see test_lookup.py)."""

import collections
import json
import os
import re
import shutil
import subprocess
import sys
import types

import pytest

sys.modules.setdefault("import_declare_test", types.ModuleType("import_declare_test"))

from taxii2_common import config, lookup, sample, stix  # noqa: E402
from taxii2_common.client import ObjectPage, TaxiiError  # noqa: E402

from mock_taxii_server import INDICATORS_ID, RESTRICTED_ID, MockTaxiiServer  # noqa: E402
from test_lookup import Env, _AdminError, _stub_admin, conf_info  # noqa: E402

SECRET = "Sample-S3cret-Never-Returned"
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
PACKAGE = os.path.join(REPO, "licoryx_taxii", "package")
CUSTOM_JS = os.path.join(PACKAGE, "appserver", "static", "js", "build", "custom")


@pytest.fixture
def env(monkeypatch):
    return Env(monkeypatch)


@pytest.fixture
def basic_server(env):
    with MockTaxiiServer(version="2.1", auth="basic", password=SECRET, num_objects=25,
                         max_page_size=50, other_types=True, include_date_added=True) as srv:
        env.bind(srv)
        env.accounts["acct"]["password"] = SECRET
        yield srv


@pytest.fixture
def server_20(env):
    with MockTaxiiServer(version="2.0", auth="basic", password=SECRET, num_objects=25,
                         max_page_size=50) as srv:
        env.bind(srv)
        env.accounts["acct"]["password"] = SECRET
        yield srv


def run(env, **params):
    return sample.run_sample(params, "session-key", build_client=env.build_client,
                             allow_http=True)


def form(srv, **extra):
    params = {"url": srv.discovery_url, "account": "acct", "taxii_version": "auto",
              "use_proxy": "0", "api_root": "", "collection": INDICATORS_ID}
    params.update(extra)
    return params


def object_requests(srv):
    return [r for r in srv.requests if r["path"].endswith("/objects/")]


# --------------------------------------------------------------------------
# Parameters
# --------------------------------------------------------------------------

def test_parse_limit():
    assert sample.parse_limit(None) == 10
    assert sample.parse_limit("") == 10
    assert sample.parse_limit(["25"]) == 25
    assert sample.parse_limit("5000") == sample.MAX_LIMIT == 100
    for bad in ("0", "-1", "ten", "1.5"):
        with pytest.raises(ValueError):
            sample.parse_limit(bad)


def test_parse_types():
    assert sample.parse_types(" Indicator, malware,indicator ,") == ["indicator", "malware"]
    assert sample.parse_types(["indicator,x-acme-thing"]) == ["indicator", "x-acme-thing"]
    assert sample.parse_types("") == [] and sample.parse_types(None) == []
    for bad in ("indicator;drop", "a b", "-x", "ind|eval"):
        with pytest.raises(ValueError):
            sample.parse_types(bad)


def test_parse_added_after():
    now = lambda: stix.parse_timestamp("2024-03-10T12:00:00Z")  # noqa: E731
    assert sample.parse_added_after("", now=now) is None
    assert sample.parse_added_after("0", now=now) is None
    assert sample.parse_added_after("7", now=now) == "2024-03-03T12:00:00.000Z"
    assert sample.parse_added_after("2d", now=now) == "2024-03-08T12:00:00.000Z"
    assert sample.parse_added_after(["1 days"], now=now) == "2024-03-09T12:00:00.000Z"
    assert sample.parse_added_after("2024-01-01T00:00:00+01:00") == "2023-12-31T23:00:00.000Z"
    for bad in ("yesterday", "999999", "2024-13-01T00:00:00Z", "-3"):
        with pytest.raises(ValueError):
            sample.parse_added_after(bad, now=now)


def test_summarize_object_and_raw_truncation():
    obj = {"type": "indicator", "id": "indicator--1", "name": "Bad IP",
           "pattern": "[ipv4-addr:value = '198.51.100.7'] OR [domain-name:value = 'evil.example']",
           "pattern_type": "stix", "labels": ["a", "b"], "revoked": False,
           "valid_from": "2024-01-01T00:00:00Z", "created": "c", "modified": "m",
           "description": "x" * 50000}
    row = sample.summarize_object(obj)
    assert row["kind"] == "object" and row["type"] == "indicator"
    assert row["stix_id"] == "indicator--1" and row["stix_name"] == "Bad IP"
    assert "id" not in row and "name" not in row  # reserved in splunkd entries
    assert row["observables"] == "ip: 198.51.100.7; domain: evil.example"
    assert row["ip"] == "198.51.100.7" and row["observable_count"] == "2"
    assert row["labels"] == "a, b" and row["revoked"] == "false"
    assert row["raw_truncated"] == "1"
    assert len(row["raw"]) < sample.MAX_RAW_CHARS + 200
    assert "truncated" in row["raw"]
    assert all(isinstance(v, str) for v in row.values())
    small = sample.summarize_object({"type": "malware", "id": "malware--1"})
    assert small["raw_truncated"] == "0" and json.loads(small["raw"])["id"] == "malware--1"
    assert small["observables"] == "" and small["revoked"] == ""
    # Non-STIX pattern languages are not parsed (same rule as the input).
    snort = sample.summarize_object({"type": "indicator", "pattern": "alert tcp any",
                                     "pattern_type": "snort"})
    assert snort["observables"] == "" and snort["pattern"] == "alert tcp any"


# --------------------------------------------------------------------------
# run_sample against the mock server
# --------------------------------------------------------------------------

def test_sample_from_form_values_21(env, basic_server):
    result = run(env, **form(basic_server, limit="5"))
    summary, objects = result["summary"], result["objects"]
    assert summary["kind"] == "summary"
    assert summary["count"] == "5" and summary["more"] == "1" and summary["limit"] == "5"
    assert summary["taxii_version"] == "2.1"
    assert summary["collection_id"] == INDICATORS_ID
    assert summary["collection_title"] == "Indicators"
    assert summary["date_added_first"] == basic_server.date_added[0]
    assert summary["date_added_last"] == basic_server.date_added[4]
    assert int(summary["elapsed_ms"]) >= 0
    assert [o["stix_id"] for o in objects] == [o["id"] for o in basic_server.objects[:5]]
    assert objects[0]["observables"]
    assert objects[0]["date_added"] == basic_server.date_added[0]
    # A single objects request with the limit; short timeout and no retries.
    reqs = object_requests(basic_server)
    assert len(reqs) == 1 and reqs[0]["query"]["limit"] == "5"
    assert "added_after" not in reqs[0]["query"]
    feed, kwargs, client = env.built[-1]
    assert kwargs["max_retries"] == 0
    assert int(feed["timeout"]) <= 15 and client.timeout <= 15
    assert SECRET not in json.dumps(result)


def test_sample_20(env, server_20):
    result = run(env, **form(server_20, limit="3", taxii_version="2.0"))
    assert result["summary"]["taxii_version"] == "2.0"
    assert result["summary"]["count"] == "3" and result["summary"]["more"] == "1"
    reqs = object_requests(server_20)
    assert len(reqs) == 1 and reqs[0]["headers"]["range"] == "items 0-2"


def test_sample_whole_collection_has_no_more(env, basic_server):
    result = run(env, **form(basic_server, limit="100"))
    assert result["summary"]["count"] == "25" and result["summary"]["more"] == "0"


def test_limit_is_capped(env, basic_server):
    result = run(env, **form(basic_server, limit="5000"))
    assert result["summary"]["limit"] == "100"
    assert object_requests(basic_server)[0]["query"]["limit"] == "100"


def test_types_and_added_after_filters(env, basic_server):
    result = run(env, **form(basic_server, types="Malware", limit="50"))
    assert result["objects"] and {o["type"] for o in result["objects"]} == {"malware"}
    assert result["summary"]["types"] == "malware"
    assert object_requests(basic_server)[-1]["query"]["match[type]"] == "malware"
    added = basic_server.date_added[20]
    result = run(env, **form(basic_server, added_after=added))
    assert result["summary"]["count"] == "4"
    assert object_requests(basic_server)[-1]["query"]["added_after"] == \
        stix.format_timestamp(stix.parse_timestamp(added))


def test_saved_feed_uses_its_settings_and_types(env, basic_server):
    env.feeds = [{"name": "alpha", "url": basic_server.discovery_url, "account": "acct",
                  "collection": "Indicators", "api_root": "", "taxii_version": "2.1",
                  "object_types": "malware", "timeout": "120", "use_proxy": "0"}]
    result = run(env, feed="alpha", limit="3")
    assert result["summary"]["feed"] == "alpha"
    assert {o["type"] for o in result["objects"]} == {"malware"}
    assert env.built[-1][0]["timeout"] == str(sample.SAMPLE_TIMEOUT)
    # types= overrides the feed's filter; the name match is case-insensitive.
    result = run(env, feed="ALPHA", types="indicator", limit="3")
    assert {o["type"] for o in result["objects"]} == {"indicator"}


def test_saved_feed_errors(env, basic_server):
    with pytest.raises(TaxiiError) as info:
        run(env, feed="missing")
    assert "not found" in info.value.message
    for bad in ("a b", "1x", "x|y"):
        with pytest.raises(ValueError):
            run(env, feed=bad)
    with pytest.raises(ValueError) as info:
        run(env, feed="alpha", url=basic_server.discovery_url)
    assert "either feed" in str(info.value)
    assert env.built == []


def test_form_values_validated_before_any_request(env, basic_server):
    with pytest.raises(ValueError) as info:
        run(env, **form(basic_server, url="https://taxii"))
    assert "complete https TAXII URL" in str(info.value)
    with pytest.raises(ValueError) as info:
        run(env, **form(basic_server, collection=""))
    assert "collection" in str(info.value)
    for key, value in (("account", "a b"), ("taxii_version", "3.0"), ("limit", "x"),
                       ("types", "a;b"), ("added_after", "soon")):
        with pytest.raises(ValueError):
            run(env, **form(basic_server, **{key: value}))
    assert env.built == [] and basic_server.requests == []


def test_credential_binding_refused_before_any_request(env, basic_server):
    with MockTaxiiServer(version="2.1") as attacker:
        with pytest.raises(ValueError) as info:
            run(env, **form(attacker))
        assert attacker.requests == []
    assert env.built == []
    text = str(info.value)
    assert "Credential 'acct' is not configured for" in text and SECRET not in text


def test_credential_accepted_for_origin_of_a_feed_using_it(env, basic_server):
    env.accounts["acct"].pop("server_url")
    with pytest.raises(ValueError):
        run(env, **form(basic_server))
    env.feeds = [{"name": "f1", "url": basic_server.url + "/taxii/", "account": "acct"}]
    assert run(env, **form(basic_server, limit="1"))["summary"]["count"] == "1"


def test_anonymous_sample_needs_no_binding(env, mock_server_21):
    result = run(env, **form(mock_server_21, account="", limit="2"))
    assert result["summary"]["count"] == "2" and env.feed_reads == 0


def test_unreadable_collection_is_refused_with_hint(env, basic_server):
    with pytest.raises(TaxiiError) as info:
        run(env, **form(basic_server, collection=RESTRICTED_ID))
    assert "can_read is false" in info.value.message
    assert "read access" in info.value.hint
    assert object_requests(basic_server) == []


def test_errors_carry_hints(env, basic_server):
    env.accounts["acct"]["password"] = "wrong"
    with pytest.raises(TaxiiError) as info:
        run(env, **form(basic_server))
    assert info.value.status == 401
    text = lookup.error_text(info.value, prefix="Could not get a sample")
    assert text.startswith("Could not get a sample:") and "(HTTP 401)" in text
    assert info.value.hint and SECRET not in text and "wrong" not in text

    env.accounts["acct"]["password"] = SECRET
    basic_server.fail_next(503, count=5, path_contains="/objects/")
    with pytest.raises(TaxiiError) as info:
        run(env, **form(basic_server))
    assert info.value.status == 503  # no retries
    assert len(object_requests(basic_server)) == 1

    with pytest.raises(TaxiiError) as info:
        run(env, **form(basic_server, collection="Nope"))
    assert "Available collections" in info.value.hint


def test_unreachable_server(env):
    with pytest.raises(TaxiiError) as info:
        run(env, url="http://127.0.0.1:1/taxii2/", collection="x")
    assert info.value.hint


def test_bundles_are_expanded():
    objs = list(sample.iter_objects([
        {"type": "bundle", "objects": [{"type": "indicator", "id": "i1"}, "junk"]},
        {"type": "malware", "id": "m1"}, None]))
    assert [o["id"] for o in objs] == ["i1", "m1"]


def _huge_indicator(count=25000, name_chars=500000, label_chars=100000):
    pattern = " OR ".join("[ipv4-addr:value = '10.{0}.{1}.{2}']".format(
        i // 65536 % 256, i // 256 % 256, i % 256) for i in range(count))
    return {"type": "indicator", "id": "indicator--" + "a" * 5000, "name": "n" * name_chars,
            "labels": ["l" * label_chars], "pattern": pattern, "pattern_type": "stix",
            "created": {"nested": "c" * 10000}, "modified": "m" * 10000,
            "valid_from": "2024-01-01T00:00:00Z", "revoked": ["r" * 10000]}


def test_summarize_object_bounds_every_field():
    obj = _huge_indicator()
    assert 800000 < len(obj["pattern"]) <= stix.MAX_PATTERN_LENGTH
    row = sample.summarize_object(obj)
    for key, value in row.items():
        assert len(value) <= sample.MAX_RAW_CHARS + 200, key
        if key != "raw":
            assert len(value) <= sample.MAX_PATTERN_CHARS, (key, len(value))
    assert row["pattern"].endswith("...") and len(row["pattern"]) == sample.MAX_PATTERN_CHARS
    assert len(row["stix_name"]) == sample.MAX_FIELD_CHARS
    assert len(row["labels"]) == sample.MAX_FIELD_CHARS
    assert len(row["ip"]) <= sample.MAX_OBSERVABLES_CHARS and row["ip"].endswith("...")
    assert row["observable_count"] == "25000"  # counted before the cut
    assert row["raw_truncated"] == "1"
    assert sum(len(v) for v in row.values()) < 64 * 1024


class _FakeClient(object):
    version = "2.1"

    def __init__(self, objects):
        self.objects = objects

    def resolve_api_root(self, url, api_root=None):
        return "https://taxii.example/api1/"

    def resolve_collection(self, root, collection):
        return {"id": "c1", "title": "Coll", "can_read": True}

    def iter_object_pages(self, root, coll_id, added_after=None, types=None, page_size=None):
        yield ObjectPage(self.objects, more=False)


def _oversized(count):
    obj = _huge_indicator(count=2000, name_chars=50000, label_chars=50000)
    return [dict(obj, id="indicator--{0}".format(i)) for i in range(count)]


def test_fetch_sample_bounds_the_whole_response(monkeypatch):
    feed = {"url": "https://taxii.example/taxii2/", "collection": "c1", "name": "f"}
    objects = _oversized(100)
    # Default bound: 100 rows at their per-field caps fit.
    result = sample.fetch_sample(_FakeClient(objects), feed, limit=100)
    rows = result["objects"]
    total = sum(len(v) for row in rows for v in row.values())
    assert len(rows) == 100 and total <= sample.MAX_SAMPLE_CHARS
    assert result["summary"]["truncated"] == "0" and result["summary"]["more"] == "0"
    # A smaller bound: rows stop once it is reached (at most one row over).
    monkeypatch.setattr(sample, "MAX_SAMPLE_CHARS", 200000)
    result = sample.fetch_sample(_FakeClient(objects), feed, limit=100)
    rows, summary = result["objects"], result["summary"]
    sizes = [sum(len(v) for v in row.values()) for row in rows]
    assert 0 < len(rows) < 100
    assert sum(sizes) <= 200000 + max(sizes)
    assert sum(sizes[:-1]) < 200000
    assert summary["truncated"] == "1" and summary["more"] == "1"
    assert summary["count"] == str(len(rows))


# --------------------------------------------------------------------------
# Formatted STIX bundle
# --------------------------------------------------------------------------

UUID4_RE = re.compile(r"^bundle--[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def test_parse_format():
    assert sample.parse_format(None) == "objects"
    assert sample.parse_format([""]) == "objects"
    assert sample.parse_format(["Both"]) == "both"
    assert sample.parse_format("bundle") == "bundle"
    for bad in ("json", "table", "bundle,objects"):
        with pytest.raises(ValueError):
            sample.parse_format(bad)


def _ordered_objects():
    # Keys deliberately not in sorted order; non-ASCII text; nested values.
    return [
        collections.OrderedDict([
            ("type", "indicator"), ("spec_version", "2.1"), ("id", "indicator--b"),
            ("name", u"B\u00f6se IP \u2013 \u65e5\u672c"), ("pattern_type", "stix"),
            ("pattern", "[ipv4-addr:value = '198.51.100.7']"), ("created", "2024-01-01T00:00:00Z"),
            ("modified", "2024-01-02T00:00:00Z"), ("valid_from", "2024-01-01T00:00:00Z"),
            ("labels", ["a", "b"]), ("x_vendor", {"z": 1, "a": [True, None, 1.5]})]),
        collections.OrderedDict([("type", "malware"), ("id", "malware--a"),
                                 ("name", "Evil"), ("is_family", False)]),
    ]


def test_build_bundle_21_is_the_objects_as_received():
    objects = _ordered_objects()
    before = json.dumps(objects)
    info = sample.build_bundle(objects, "2.1")
    text = info["bundle"]
    assert UUID4_RE.match(info["bundle_id"])
    bundle = json.loads(text, object_pairs_hook=collections.OrderedDict)
    assert list(bundle) == ["type", "id", "objects"]
    assert bundle["type"] == "bundle" and bundle["id"] == info["bundle_id"]
    # Exactly the original objects, in order, keys in the server's order.
    assert bundle["objects"] == objects
    assert [list(o) for o in bundle["objects"]] == [list(o) for o in objects]
    assert json.dumps(objects) == before  # not modified
    assert "x_splunk_taxii2" not in text
    # Pretty-printed with indent 2, non-ASCII kept as is.
    assert text == json.dumps(bundle, indent=2, ensure_ascii=False)
    assert u"B\u00f6se IP \u2013 \u65e5\u672c" in text and "\\u00f6" not in text
    assert text.startswith('{\n  "type": "bundle",\n  "id": "bundle--')
    assert info["bundle_count"] == info["bundle_total"] == "2"
    assert info["bundle_truncated"] == "0" and info["bundle_chars"] == str(len(text))
    assert info["bundle_spec_version"] == "2.1"
    assert all(isinstance(v, str) for v in info.values())
    # A new id per bundle.
    assert sample.build_bundle(objects, "2.1")["bundle_id"] != info["bundle_id"]


def test_build_bundle_20_has_spec_version():
    objects = [{"type": "indicator", "id": "indicator--1", "labels": ["x"]}]
    info = sample.build_bundle(objects, "2.0")
    bundle = json.loads(info["bundle"], object_pairs_hook=collections.OrderedDict)
    assert list(bundle) == ["type", "id", "spec_version", "objects"]
    assert bundle["spec_version"] == "2.0" and info["bundle_spec_version"] == "2.0"
    assert bundle["objects"] == objects
    # Unknown version: STIX 2.1 form.
    assert "spec_version" not in json.loads(sample.build_bundle(objects, "")["bundle"])


def test_build_bundle_empty_and_junk():
    info = sample.build_bundle([None, "junk"], "2.1")
    assert json.loads(info["bundle"])["objects"] == []
    assert info["bundle_count"] == info["bundle_total"] == "0"
    assert info["bundle_truncated"] == "0"


def test_build_bundle_keeps_whole_objects_within_the_bound():
    objects = [{"type": "indicator", "id": "indicator--{0}".format(i), "name": u"n\u00e9" * i,
                "nested": {"list": list(range(i % 7))}} for i in range(40)]
    full = sample.build_bundle(objects, "2.1")
    size = len(full["bundle"])
    for limit in list(range(size - 600, size + 2)) + [200, 50]:
        info = sample.build_bundle(objects, "2.1", max_chars=limit)
        text = info["bundle"]
        assert len(text) <= limit or info["bundle_count"] == "0"
        bundle = json.loads(text)
        count = int(info["bundle_count"])
        assert bundle["objects"] == objects[:count]  # whole objects, in order
        assert info["bundle_total"] == "40"
        assert info["bundle_truncated"] == ("1" if count < 40 else "0")
        if count < 40:  # the next object would not have fitted
            bigger = sample.build_bundle(objects[:count + 1], "2.1", max_chars=10 ** 9)
            assert len(bigger["bundle"]) > limit
    # The default bound is the response bound (4 MB).
    assert sample.MAX_BUNDLE_CHARS == sample.MAX_SAMPLE_CHARS


def test_build_bundle_default_bound(monkeypatch):
    monkeypatch.setattr(sample, "MAX_BUNDLE_CHARS", 300)
    info = sample.build_bundle([{"type": "x", "id": "x--{0}".format(i), "v": "v" * 50}
                                for i in range(10)], "2.1")
    assert len(info["bundle"]) <= 300 and info["bundle_truncated"] == "1"
    assert 0 < int(info["bundle_count"]) < 10


def test_sample_formats(env, basic_server):
    plain = run(env, **form(basic_server, limit="3"))
    assert plain["summary"]["format"] == "objects"
    assert not any(k.startswith("bundle") for k in plain["summary"])  # no extra size
    both = run(env, **form(basic_server, limit="3", format="both"))
    summary = both["summary"]
    assert summary["format"] == "both" and len(both["objects"]) == 3
    bundle = json.loads(summary["bundle"])
    assert summary["bundle_count"] == "3" and summary["bundle_truncated"] == "0"
    assert bundle["objects"] == basic_server.objects[:3]
    assert [o["stix_id"] for o in both["objects"]] == [o["id"] for o in bundle["objects"]]
    assert "x_splunk_taxii2" not in summary["bundle"]
    assert "spec_version" not in bundle and UUID4_RE.match(bundle["id"])
    only = run(env, **form(basic_server, limit="4", format="bundle"))
    assert only["objects"] == [] and only["summary"]["count"] == "4"
    assert len(json.loads(only["summary"]["bundle"])["objects"]) == 4
    assert len(object_requests(basic_server)) == 3  # one TAXII request per sample
    with pytest.raises(ValueError):
        run(env, **form(basic_server, format="xml"))
    assert len(object_requests(basic_server)) == 3


def test_sample_bundle_20(env, server_20):
    result = run(env, **form(server_20, limit="2", taxii_version="2.0", format="bundle"))
    bundle = json.loads(result["summary"]["bundle"],
                        object_pairs_hook=collections.OrderedDict)
    assert list(bundle)[:3] == ["type", "id", "spec_version"]
    assert bundle["spec_version"] == "2.0"
    assert bundle["objects"] == server_20.objects[:2]
    assert result["summary"]["bundle_spec_version"] == "2.0"


def test_fetch_sample_bundle_bound(monkeypatch):
    feed = {"url": "https://taxii.example/taxii2/", "collection": "c1", "name": "f"}
    objects = _oversized(10)
    monkeypatch.setattr(sample, "MAX_BUNDLE_CHARS", 1024 * 1024)
    result = sample.fetch_sample(_FakeClient(objects), feed, limit=10, fmt="bundle")
    summary = result["summary"]
    assert summary["bundle_truncated"] == "1" and summary["truncated"] == "1"
    assert summary["more"] == "1"
    count = int(summary["bundle_count"])
    assert 0 < count < 10 and summary["count"] == str(count)
    assert len(summary["bundle"]) <= 1024 * 1024
    assert json.loads(summary["bundle"])["objects"] == objects[:count]  # not cut


# --------------------------------------------------------------------------
# REST handler
# --------------------------------------------------------------------------

@pytest.fixture
def handler_module(monkeypatch, env):
    splunk = types.ModuleType("splunk")
    admin = _stub_admin()
    rest = types.ModuleType("splunk.rest")
    state = {"capabilities": ["list_storage_passwords"]}

    def simple_request(path, sessionKey=None, getargs=None, **kwargs):
        assert path == "/services/authentication/current-context"
        return None, json.dumps({"entry": [{"content": {
            "capabilities": state["capabilities"]}}]}).encode()

    rest.simpleRequest = simple_request
    splunk.admin, splunk.rest = admin, rest
    monkeypatch.setitem(sys.modules, "splunk", splunk)
    monkeypatch.setitem(sys.modules, "splunk.admin", admin)
    monkeypatch.setitem(sys.modules, "splunk.rest", rest)
    for name in ("taxii2_rh_lookup", "taxii2_rh_sample"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    real = sample.run_sample
    monkeypatch.setattr(sample, "run_sample", lambda raw, key, **kw: real(
        raw, key, build_client=env.build_client, allow_http=True, **kw))
    import importlib
    module = importlib.import_module("taxii2_rh_sample")
    return types.SimpleNamespace(module=module, admin=admin, state=state)


class _Args(object):
    def __init__(self):
        self.opt = []

    def addOptArg(self, name):
        self.opt.append(name)


def make_handler(ns, **params):
    cls = ns.module.Taxii2SampleHandler
    handler = cls.__new__(cls)
    handler.requestedAction = "list"
    handler.supportedArgs = _Args()
    handler.callerArgs = types.SimpleNamespace(
        id=None, data=dict((k, [v]) for k, v in params.items()))
    handler.getSessionKey = lambda: "session-key"
    return handler


def test_handler_declares_args(handler_module):
    handler = make_handler(handler_module)
    handler.setup()
    assert handler.supportedArgs.opt == list(sample.SAMPLE_ARGS)


def test_handler_returns_summary_then_objects(handler_module, basic_server):
    handler = make_handler(handler_module, **form(basic_server, limit="3"))
    info_factory = collections.defaultdict(dict)
    handler.handleList(info_factory)
    names = sorted(info_factory)
    assert names == ["000000", "000001", "000002", "000003"]
    assert info_factory["000000"]["kind"] == "summary"
    assert info_factory["000000"]["count"] == "3"
    assert all(info_factory[n]["kind"] == "object" for n in names[1:])
    assert all("name" not in item and "id" not in item for item in info_factory.values())
    assert SECRET not in json.dumps(info_factory)


def test_handler_returns_bundle_on_the_summary(handler_module, basic_server):
    handler = make_handler(handler_module, **form(basic_server, limit="2", format="both"))
    info_factory = collections.defaultdict(dict)
    handler.handleList(info_factory)
    assert sorted(info_factory) == ["000000", "000001", "000002"]
    summary = info_factory["000000"]
    assert summary["format"] == "both" and summary["bundle_count"] == "2"
    assert json.loads(summary["bundle"])["objects"] == basic_server.objects[:2]
    assert all("bundle" not in info_factory[n] for n in ("000001", "000002"))
    handler = make_handler(handler_module, **form(basic_server, limit="2", format="bundle"))
    info_factory = collections.defaultdict(dict)
    handler.handleList(info_factory)
    assert sorted(info_factory) == ["000000"]
    handler = make_handler(handler_module, **form(basic_server, format="nope"))
    with pytest.raises(handler_module.admin.ArgValidationException):
        handler.handleList(conf_info())


def test_handler_requires_capability(handler_module, basic_server):
    handler_module.state["capabilities"] = ["search"]
    handler = make_handler(handler_module, **form(basic_server))
    with pytest.raises(_AdminError) as info:
        handler.handleList(conf_info())
    assert "list_storage_passwords" in str(info.value)
    assert basic_server.requests == []


def test_handler_reports_errors_as_400(handler_module, basic_server):
    handler = make_handler(handler_module, **form(basic_server, collection=RESTRICTED_ID))
    with pytest.raises(handler_module.admin.ArgValidationException) as info:
        handler.handleList(conf_info())
    assert str(info.value).startswith("Could not get a sample:")
    with MockTaxiiServer(version="2.1") as attacker:
        handler = make_handler(handler_module, **form(attacker))
        with pytest.raises(handler_module.admin.ArgValidationException) as info:
            handler.handleList(conf_info())
        assert attacker.requests == []
    assert "not configured for" in str(info.value)


def test_handler_hides_unexpected_errors(handler_module, basic_server, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(sample, "run_sample", boom)
    handler = make_handler(handler_module, **form(basic_server))
    with pytest.raises(handler_module.admin.InternalException) as info:
        handler.handleList(conf_info())
    assert SECRET not in str(info.value) and "RuntimeError" in str(info.value)


# --------------------------------------------------------------------------
# Feed handler: the form-only control is never stored
# --------------------------------------------------------------------------

def test_feed_handler_drops_sample_field(monkeypatch, env, basic_server):
    splunk = types.ModuleType("splunk")
    admin = _stub_admin()
    rest = types.ModuleType("splunk.rest")
    rest.simpleRequest = lambda *a, **k: (None, json.dumps({"entry": [{"content": {
        "capabilities": ["list_storage_passwords"]}}]}).encode())
    splunk.admin, splunk.rest = admin, rest
    monkeypatch.setitem(sys.modules, "splunk", splunk)
    monkeypatch.setitem(sys.modules, "splunk.admin", admin)
    monkeypatch.setitem(sys.modules, "splunk.rest", rest)
    for name in ("taxii2_rh_lookup", "taxii2_rh_feed",
                 "splunktaucclib.rest_handler.admin_external"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    monkeypatch.setattr(config, "_URL_RE", re.compile(r"^https?://\S+$", re.I))
    real = lookup.run_verification
    monkeypatch.setattr(lookup, "run_verification", lambda f, key, **kw: real(
        f, key, build_client=env.build_client, **kw))
    import importlib
    module = importlib.import_module("taxii2_rh_feed")
    calls = []
    monkeypatch.setattr(module.AdminExternalHandler, "handleCreate",
                        lambda self, ci: calls.append(dict(self.payload)))
    handler = module.Taxii2FeedHandler.__new__(module.Taxii2FeedHandler)
    handler.payload = dict(form(basic_server), interval="3600", index="main",
                           sample_preview="", skip_verification="0")
    handler.callerArgs = types.SimpleNamespace(id="f1", data={})
    handler.getSessionKey = lambda: "session-key"
    handler.handleCreate(conf_info())
    assert calls and "sample_preview" not in calls[0] and "skip_verification" not in calls[0]
    assert "sample_preview" in module.FORM_ONLY


# --------------------------------------------------------------------------
# globalConfig / dashboard / nav
# --------------------------------------------------------------------------

def global_config():
    with open(os.path.join(REPO, "licoryx_taxii", "globalConfig.json")) as handle:
        return json.load(handle)


def test_global_config_declares_sample_endpoint_and_control():
    cfg = global_config()
    handler = [h for h in cfg["options"]["restHandlers"] if h["endpoint"] == "licoryx_taxii_sample"]
    assert len(handler) == 1
    handler = handler[0]
    assert handler["capabilities"] == {"get": "list_storage_passwords"}
    assert handler["registerHandler"] == {"file": "taxii2_rh_sample.py", "actions": ["list"]}
    assert set(handler["requestParameters"]["list"]) == set(sample.SAMPLE_ARGS)
    service = cfg["pages"]["inputs"]["services"][0]
    control = [e for e in service["entity"] if e["field"] == sample.FORM_FIELD][0]
    assert control["type"] == "custom"
    assert control["options"] == {"type": "external", "src": "sample_preview"}
    assert not control.get("required")
    assert any(sample.FORM_FIELD in g["fields"] for g in service["groups"])
    header = [h for h in cfg["pages"]["inputs"]["table"]["header"]
              if h.get("customCell")]
    assert header and header[0]["customCell"] == {"type": "external", "src": "sample_link_cell"}
    for src in ("sample_preview", "sample_link_cell"):
        assert os.path.isfile(os.path.join(CUSTOM_JS, src + ".js"))


def test_sample_dashboard_and_nav():
    with open(os.path.join(PACKAGE, "default", "data", "ui", "views",
                           "taxii2_sample.xml")) as handle:
        xml = handle.read()
    queries = re.findall(r"<query>(.*?)</query>", xml, re.S)
    fetch = [q for q in queries if "taxii2fetch" in q]
    assert len(fetch) == 1  # one outbound request per search; panels post-process it
    assert "feed=$feed|s$" in fetch[0] and "types=$types|s$" in fetch[0]
    assert "added_after=$added_after|s$" in fetch[0] and "limit=$limit$" in fetch[0]
    # The same search also returns the formatted STIX bundle (format=both): the
    # object panels keep kind="object", the bundle panel kind="bundle".
    assert "format=both" in fetch[0]
    post = [q for q in queries if "taxii2fetch" not in q and "taxii2feeds" not in q]
    assert post and all(q.lstrip().startswith('| where kind=') for q in post)
    assert len([q for q in post if 'kind="bundle"' in q]) == 1
    assert "Formatted STIX bundle" in xml
    # The bundle title is reset while the search runs and never shows raw
    # $result.*$ tokens when the search fails (no rows): the 0-row condition
    # must come first inside <done>.
    bundle = re.search(r'<search base="sample">\s*<query>[^<]*kind="bundle".*?</search>', xml, re.S).group(0)
    assert re.search(r"<progress>\s*<set token=\"bundle_note\">", bundle)
    done = re.search(r"<done>(.*?)</done>", bundle, re.S).group(1)
    conds = re.findall(r"<condition( match=\"[^\"]*\")?>(.*?)</condition>", done, re.S)
    assert conds[0][0] == " match=\"'job.resultCount'==0\""
    assert "$result." not in conds[0][1] and "bundle_note" in conds[0][1]
    assert conds[-1][0] == ""
    for choice in ("10", "25", "50", "100"):
        assert '<choice value="{0}">'.format(choice) in xml
    assert "not indexed" in xml.lower() or "nothing is indexed" in xml.lower()
    with open(os.path.join(PACKAGE, "default", "data", "ui", "nav", "default.xml")) as handle:
        nav = handle.read()
    assert nav.index('"inputs"') < nav.index('"taxii2_sample"') < nav.index('"configuration"')


# --------------------------------------------------------------------------
# JavaScript (Node.js, with a tiny DOM model)
# --------------------------------------------------------------------------

JS_HARNESS = r"""
const fs = require('fs');
function load(file) {
    const src = fs.readFileSync(file, 'utf8').replace(/export default (\w+);\s*$/,
        'module.exports = $1;');
    const m = { exports: {} };
    new Function('module', 'exports', 'window', 'document', 'fetch', 'URLSearchParams',
        src)(m, m.exports, global.window, global.document, global.fetch, URLSearchParams);
    return m.exports;
}
class Node {
    constructor(tag) { this.tagName = tag; this.children = []; this.style = {};
        this.attrs = {}; this.listeners = {}; this._text = ''; }
    appendChild(c) { this.children.push(c); c.parentNode = this; return c; }
    removeChild(c) { this.children = this.children.filter((x) => x !== c); return c; }
    get firstChild() { return this.children[0] || null; }
    set textContent(v) { this.children = []; this._text = String(v); }
    get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); }
    set innerHTML(v) { throw new Error('innerHTML used'); }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    addEventListener(t, f) { this.listeners[t] = f; }
    find(pred, out) { out = out || []; if (pred(this)) out.push(this);
        this.children.forEach((c) => c.find(pred, out)); return out; }
}
class TextNode {
    constructor(text) { this._text = String(text); this.children = []; this.tagName = '#text';
        this.attrs = {}; this.style = {}; }
    get textContent() { return this._text; }
    find(pred, out) { out = out || []; if (pred(this)) out.push(this); return out; }
}
const clipboard = [];
const blobs = [];
global.window = { location: { pathname: '/en-US/app/licoryx_taxii/inputs', port: '8000' },
    setTimeout: (f, ms) => (ms > 5000 ? 0 : setTimeout(f, ms)), clearTimeout,
    navigator: { clipboard: { writeText: async (t) => { clipboard.push(t); } } },
    Blob: class { constructor(parts, opts) { this.parts = parts; this.opts = opts; } },
    URL: { createObjectURL: (b) => { blobs.push(b); return 'blob:x'; },
        revokeObjectURL: () => {} } };
global.document = { createElement: (t) => new Node(t),
    createTextNode: (t) => new TextNode(t), body: new Node('body'),
    cookie: 'splunkweb_csrf_token_8000=tok123; other=1' };
const calls = [];
const payload = JSON.parse(process.argv[3]);
global.fetch = async (url, opts) => { calls.push({ url, opts });
    return { ok: true, status: 200, json: async () => payload }; };
const out = {};
(async () => {
    const Control = load(process.argv[2] + '/sample_preview.js');
    const field = (value) => ({ value });
    const state = { data: { url: field('https://taxii.example.com/taxii2/'),
        account: field('acct'), taxii_version: field('2.1'), use_proxy: field(1),
        api_root: field(''), collection: field('C1'), object_types: field('indicator'),
        name: field('n1') } };
    let updates = 0;
    const util = { setState: (fn) => { const r = fn(state); if (r !== null) updates += 1; } };
    const el = new Node('span');
    let setValueCalls = 0;
    const c = new Control({}, el, { mode: 'create' }, () => { setValueCalls += 1; }, util);
    c.render();
    await c.run();
    out.url = calls[0].url;
    out.headers = calls[0].opts.headers;
    out.status = c.status.textContent;
    out.cells = el.find((n) => n.tagName === 'td').map((n) => n.textContent);
    out.pre = el.find((n) => n.tagName === 'pre').map((n) => n.textContent);
    // Table | STIX switch.
    const tabs = el.find((n) => n.attrs.role === 'tab');
    out.tabs = tabs.map((t) => [t.textContent, t.attrs['aria-selected'], t.tabIndex]);
    const panels = el.find((n) => n.attrs.role === 'tabpanel');
    out.panelsBefore = panels.map((p) => p.style.display || '');
    const ev = (extra) => Object.assign({ preventDefault() {}, stopPropagation() {} }, extra);
    tabs[0].listeners.keydown(ev({ key: 'ArrowRight' }));
    out.tabsAfterKey = tabs.map((t) => [t.attrs['aria-selected'], t.tabIndex]);
    out.panelsAfter = panels.map((p) => p.style.display || '');
    tabs[1].listeners.keydown(ev({ key: 'Home' }));
    out.viewAfterHome = c.view;
    tabs[1].listeners.click(ev({}));
    out.viewAfterClick = c.view;
    const stix = el.find((n) => n.attrs['data-test'] === 'taxii2-sample-bundle')[0];
    out.bundle = stix ? stix.textContent : null;
    out.spans = stix ? stix.find((n) => n.tagName === 'span').map((n) => [n.textContent,
        n.style.color || '', n.style.fontWeight || '']) : [];
    out.truncatedNote = el.find((n) => n.attrs['data-test'] === 'taxii2-sample-bundle-truncated')
        .map((n) => n.textContent);
    const byTest = (name) => el.find((n) => n.attrs['data-test'] === name)[0];
    byTest('taxii2-sample-copy').listeners.click(ev({}));
    await new Promise((r) => setTimeout(r, 10));
    out.clipboard = clipboard;
    out.copyStatus = byTest('taxii2-sample-copy-status').textContent;
    const appended = [];
    const realAppend = document.body.appendChild.bind(document.body);
    document.body.appendChild = (n) => { appended.push(n); n.click = () => { n.clicked = true; };
        return realAppend(n); };
    byTest('taxii2-sample-download').listeners.click(ev({}));
    out.download = appended.map((a) => [a.download, a.href, !!a.clicked]);
    out.blob = blobs.map((b) => [b.parts.join(''), b.opts.type]);
    out.bodyChildren = document.body.children.length;
    out.updates = updates;
    out.setValueCalls = setValueCalls;
    const Cell = load(process.argv[2] + '/sample_link_cell.js');
    const cellEl = new Node('span');
    const cell = new Cell({}, 'taxii2_feed', cellEl, { name: 'demo_feed' }, 'sample_link');
    cell.render(); cell.render();
    const links = cellEl.find((n) => n.tagName === 'a');
    out.links = links.map((a) => [a.href, a.textContent]);
    // Missing URL / collection: no request.
    state.data.collection = field('');
    await c.run();
    out.calls = calls.length;
    out.status2 = c.status.textContent;
    process.stdout.write(JSON.stringify(out));
})().catch((e) => { process.stderr.write(String(e && e.stack)); process.exit(1); });
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_form_control_and_cell_js(tmp_path):
    bundle = json.dumps({"type": "bundle", "id": "bundle--1", "objects": [
        {"id": "indicator--1", "name": "<b>x</b>", "n": -1.5e3, "ok": True, "v": None}]},
        indent=2)
    payload = {"entry": [
        {"name": "000000", "content": {"kind": "summary", "count": "1", "more": "1",
                                       "taxii_version": "2.1", "elapsed_ms": "12",
                                       "collection_title": "Indicators",
                                       "bundle": bundle, "bundle_count": "1",
                                       "bundle_total": "2", "bundle_truncated": "1",
                                       "bundle_spec_version": "2.1"}},
        {"name": "000001", "content": {"kind": "object", "type": "indicator",
                                       "stix_name": "<img src=x onerror=alert(1)>",
                                       "stix_id": "indicator--1", "modified": "2024",
                                       "observables": "ip: 1.2.3.4",
                                       "raw": "{\"id\": \"indicator--1\"}"}},
    ]}
    script = tmp_path / "harness.js"
    script.write_text(JS_HARNESS)
    proc = subprocess.run(["node", str(script), CUSTOM_JS, json.dumps(payload)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    assert proc.returncode == 0, proc.stderr.decode()
    out = json.loads(proc.stdout.decode())
    url = out["url"]
    assert url.startswith("/en-US/splunkd/__raw/servicesNS/nobody/licoryx_taxii/licoryx_taxii_sample?")
    for part in ("output_mode=json", "count=0", "account=acct", "taxii_version=2.1",
                 "use_proxy=1", "collection=C1", "types=indicator", "limit=10",
                 "format=both", "url=https%3A%2F%2Ftaxii.example.com%2Ftaxii2%2F"):
        assert part in url
    assert "name=" not in url  # the feed name is only used for the file name
    assert out["headers"]["X-Splunk-Form-Key"] == "tok123"
    assert "1 object" in out["status"] and "more on server: yes" in out["status"]
    assert "TAXII 2.1" in out["status"]
    assert out["cells"][:4] == ["indicator", "<img src=x onerror=alert(1)>", "2024",
                                "ip: 1.2.3.4"]
    assert out["pre"] == ['{"id": "indicator--1"}', bundle]
    # View switch: ARIA tabs, keyboard operable, table first.
    assert out["tabs"] == [["Table", "true", 0], ["STIX", "false", -1]]
    assert out["panelsBefore"] == ["", "none"]
    assert out["tabsAfterKey"] == [["false", -1], ["true", 0]]
    assert out["panelsAfter"] == ["none", ""]
    assert out["viewAfterHome"] == "table" and out["viewAfterClick"] == "stix"
    # The bundle text unchanged, highlighted with spans (textContent only).
    assert out["bundle"] == bundle
    spans = dict((t, (color, weight)) for t, color, weight in out["spans"])
    assert spans['"id"'][1] == "600" and spans['"<b>x</b>"'][0]
    assert spans["-1500.0"][0] and spans["true"][0] and spans["null"][0]
    assert spans["-1500.0"][0] != spans["true"][0] != spans['"<b>x</b>"'][0]
    assert out["truncatedNote"] and "1 of 2" in out["truncatedNote"][0]
    assert out["clipboard"] == [bundle] and "Copied" in out["copyStatus"]
    assert out["download"] == [["n1_sample_stix.json", "blob:x", True]]
    assert out["blob"] == [[bundle, "application/json"]]
    assert out["bodyChildren"] == 0
    assert out["updates"] == 0 and out["setValueCalls"] == 0
    assert out["links"] == [["/en-US/app/licoryx_taxii/taxii2_sample?form.feed=demo_feed",
                             "Get sample"]]
    assert out["calls"] == 1 and "collection" in out["status2"]


def test_custom_js_has_no_dynamic_code_or_html_sinks():
    for name in ("sample_preview.js", "sample_link_cell.js"):
        with open(os.path.join(CUSTOM_JS, name)) as handle:
            src = handle.read()
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function",
                    "document.write", "http://", "https://"):
            assert bad not in src, (name, bad)
