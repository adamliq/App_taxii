"""Tests for the six custom search commands (no Splunk needed).

Each command module is imported with a stub ``import_declare_test`` module.
``taxii2_common.config`` / ``checkpoint`` functions that need splunkd are
monkeypatched: feeds come from a fixture list, credentials from a dict, the
checkpoint store is a ``MemoryCheckpoint`` and ``build_client`` is the real
one with ``allow_http=True`` so that clients talk to the MockTaxiiServer.
``generate()`` is then iterated directly.
"""

import collections
import importlib
import json
import logging
import re
import sys
import types

import pytest

sys.modules.setdefault("import_declare_test", types.ModuleType("import_declare_test"))

from splunklib.searchcommands import validators  # noqa: E402

from taxii2_common import checkpoint, config  # noqa: E402
from taxii2_common.client import TaxiiError  # noqa: E402
from taxii2_common.diagnostics import ROW_FIELDS, STEPS  # noqa: E402

from mock_taxii_server import INDICATORS_ID, MockTaxiiServer  # noqa: E402

SECRET = "S3cr3t-Value-Never-Shown"

COMMANDS = {
    "taxii2feeds": "Taxii2FeedsCommand",
    "taxii2test": "Taxii2TestCommand",
    "taxii2discover": "Taxii2DiscoverCommand",
    "taxii2collections": "Taxii2CollectionsCommand",
    "taxii2fetch": "Taxii2FetchCommand",
    "taxii2reset": "Taxii2ResetCommand",
}


def load(module_name):
    module = importlib.import_module(module_name)
    return getattr(module, COMMANDS[module_name])


class Exit(Exception):
    """Raised by the stubbed error_exit."""

    def __init__(self, error, message):
        Exception.__init__(self, message)
        self.error = error
        self.message = message


class Recorder(object):
    def __init__(self):
        self.messages = []

    def __call__(self, message, *args):
        self.messages.append(message % args if args else message)


def make_command(module_name, **options):
    """Instantiate a command with stubbed search context and options."""
    cls = load(module_name)
    cmd = cls()
    cmd._metadata = types.SimpleNamespace(
        searchinfo=types.SimpleNamespace(session_key="session-key", app="licoryx_taxii"))
    cmd._service = types.SimpleNamespace(token="session-key")
    cmd._taxii_logger = logging.getLogger("test_commands")
    cmd.warnings = Recorder()
    cmd.write_warning = cmd.warnings

    def error_exit(error, message=None):
        raise Exit(error, message)

    cmd.error_exit = error_exit
    for name, value in options.items():
        setattr(cmd, name, value)
    return cmd


def run(cmd):
    return list(cmd.generate())


# --------------------------------------------------------------------------
# Fixtures: fake configuration around a mock server
# --------------------------------------------------------------------------

class Env(object):
    def __init__(self, srv, monkeypatch):
        self.srv = srv
        self.feeds = [
            {"name": "alpha", "url": srv.discovery_url, "api_root": "",
             "collection": "Indicators", "taxii_version": "auto", "account": "acct",
             "interval": "3600", "index": "threat", "initial_lookback": "30",
             "object_types": "", "page_size": "1000", "max_objects_per_run": "0",
             "timeout": "10", "weight": "70", "threat_category": "apt", "use_proxy": "0",
             "description": "Alpha feed", "disabled": False},
            {"name": "beta", "url": srv.discovery_url, "collection": "Nope",
             "account": "", "interval": "60", "disabled": True},
        ]
        self.accounts = {"acct": {"name": "acct", "auth_type": "basic",
                                  "username": "user", "password": SECRET}}
        self.store = checkpoint.MemoryCheckpoint()
        self.build_calls = []
        real_build = config.build_client

        def list_feeds(service):
            assert service is not None
            return [dict(f) for f in self.feeds]

        def get_feed(service, name):
            for feed in self.feeds:
                if feed["name"].lower() == (name or "").lower():
                    return dict(feed)
            raise TaxiiError("Feed '{0}' not found".format(name),
                             hint="Configured feeds: " + ", ".join(
                                 f["name"] for f in self.feeds))

        def get_account(session_key, name, **kwargs):
            assert session_key == "session-key"
            if not name:
                return {}
            if name not in self.accounts:
                raise TaxiiError("Credential '{0}' not found".format(name),
                                 hint="Create it in Configuration > Credentials.")
            return dict(self.accounts[name])

        def build_client(session_key, feed, logger=None):
            self.build_calls.append(dict(feed))
            return real_build(session_key, feed, logger=logger, allow_http=True,
                              sleep=lambda s: None)

        monkeypatch.setattr(config, "list_feeds", list_feeds)
        monkeypatch.setattr(config, "get_feed", get_feed)
        monkeypatch.setattr(config, "get_account", get_account)
        monkeypatch.setattr(config, "get_proxy", lambda session_key: {})
        monkeypatch.setattr(config, "get_log_level", lambda session_key: "DEBUG")
        monkeypatch.setattr(config, "build_client", build_client)
        self.capabilities = {"list_storage_passwords", "search"}
        monkeypatch.setattr(config, "get_user_capabilities",
                            lambda service: set(self.capabilities))
        monkeypatch.setattr(checkpoint, "FeedCheckpoint",
                            lambda session_key=None, service=None, **kw: self.store)


@pytest.fixture
def env21(monkeypatch):
    with MockTaxiiServer(version="2.1", auth="basic", password=SECRET, num_objects=25,
                         max_page_size=10, other_types=True) as srv:
        yield Env(srv, monkeypatch)


@pytest.fixture
def env20(monkeypatch):
    with MockTaxiiServer(version="2.0", auth="basic", password=SECRET, num_objects=25,
                         max_page_size=10) as srv:
        yield Env(srv, monkeypatch)


def assert_consistent(rows):
    """Every row has the same keys in the same order and only plain values."""
    assert rows
    keys = list(rows[0].keys())
    for row in rows:
        assert list(row.keys()) == keys
        for value in row.values():
            if isinstance(value, list):
                assert all(isinstance(v, str) for v in value)
            else:
                assert isinstance(value, (str, int, float)), (value, row)
        assert SECRET not in json.dumps(row)


# --------------------------------------------------------------------------
# Option definitions
# --------------------------------------------------------------------------

# Options every splunklib SearchCommand has.
BUILTIN_OPTIONS = {"logging_configuration", "logging_level", "record", "show_configuration"}

EXPECTED_OPTIONS = {
    "taxii2feeds": {"name"},
    "taxii2test": {"feed", "url", "account", "api_root", "collection", "taxii_version",
                   "use_proxy", "sample"},
    "taxii2discover": {"feed", "url", "account", "taxii_version"},
    "taxii2collections": {"feed", "url", "account", "api_root", "taxii_version"},
    "taxii2fetch": {"feed", "url", "account", "api_root", "collection", "limit",
                    "added_after", "types", "taxii_version", "format"},
    "taxii2reset": {"feed", "added_after"},
}


@pytest.mark.parametrize("module_name", sorted(COMMANDS))
def test_option_definitions(module_name):
    cls = load(module_name)
    names = set(option.name for _, option in cls.option_definitions) - BUILTIN_OPTIONS
    assert names == EXPECTED_OPTIONS[module_name]
    # The command name is derived from the class name by @Configuration.
    assert cls.name == module_name
    assert cls.command_name == module_name


def _options(module_name):
    return dict((option.name, option) for _, option in load(module_name).option_definitions)


def test_option_validators_and_defaults():
    test_opts = _options("taxii2test")
    assert isinstance(test_opts["taxii_version"].validate, validators.Set)
    assert isinstance(test_opts["use_proxy"].validate, validators.Boolean)
    assert isinstance(test_opts["sample"].validate, validators.Integer)
    assert test_opts["sample"].default == 1
    fetch_opts = _options("taxii2fetch")
    assert fetch_opts["limit"].default == 10
    assert not any(o.require for o in fetch_opts.values())
    reset_opts = _options("taxii2reset")
    assert reset_opts["feed"].require is True
    assert not reset_opts["added_after"].require

    cmd = make_command("taxii2test")
    with pytest.raises(ValueError):
        cmd.taxii_version = "3.0"
    with pytest.raises(ValueError):
        cmd.sample = 0
    cmd.use_proxy = "t"
    assert cmd.use_proxy is True


def test_searchbnf_mentions_every_option():
    import os
    bnf = os.path.join(os.path.dirname(config.__file__), "..", "..", "default",
                       "searchbnf.conf")
    with open(bnf) as handle:
        text = handle.read()
    for command, options in EXPECTED_OPTIONS.items():
        start = text.index("[{0}-command]".format(command))
        syntax = text[start:].split("syntax =", 1)[1].split("\n", 1)[0]
        for option in options:
            if command == "taxii2collections" and option == "api_root":
                continue  # documented with url=; also accepted as override with feed=
            assert option + "=" in syntax, (command, option)


# --------------------------------------------------------------------------
# taxii2feeds
# --------------------------------------------------------------------------

def test_taxii2feeds_lists_feeds_with_health(env21):
    import time
    now = time.time()
    env21.store.save("alpha", {"last_run": now - 10, "last_success": now - 10,
                               "last_status": "success", "added_after": "2024-01-01T00:00:00Z",
                               "api_root": env21.srv.api_root_url,
                               "collection_id": INDICATORS_ID, "taxii_version": "2.1",
                               "objects_total": "25", "objects_last_run": 5})
    rows = run(make_command("taxii2feeds"))
    assert_consistent(rows)
    assert [r["name"] for r in rows] == ["alpha", "beta"]
    alpha, beta = rows
    assert list(alpha.keys())[:6] == ["_time", "name", "disabled", "health", "last_status",
                                      "last_run"]
    assert alpha["health"] == "ok"
    assert alpha["disabled"] == 0 and beta["disabled"] == 1
    assert alpha["resolved_api_root"] == env21.srv.api_root_url
    assert alpha["negotiated_taxii_version"] == "2.1"
    assert alpha["taxii_version"] == "auto"
    assert alpha["objects_total"] == 25
    assert alpha["weight"] == "70"
    assert beta["health"] == "never_run"
    assert beta["last_run"] == "" and beta["objects_total"] == ""


def test_taxii2feeds_single_feed_and_error_health(env21):
    env21.store.save("beta", {"last_run": 5.0, "last_status": "error",
                              "last_error": "HTTP 401", "last_hint": "check credential"})
    rows = run(make_command("taxii2feeds", feed_name="BETA"))
    assert len(rows) == 1
    assert rows[0]["name"] == "beta"
    assert rows[0]["health"] == "error"
    assert rows[0]["last_hint"] == "check credential"


def test_taxii2feeds_unknown_feed_is_clean_error(env21):
    with pytest.raises(Exit) as info:
        run(make_command("taxii2feeds", feed_name="nope"))
    assert "Feed 'nope' not found" in info.value.message
    assert "Hint: Configured feeds: alpha, beta" in info.value.message


def test_taxii2feeds_survives_kv_store_errors(env21, monkeypatch):
    class Broken(object):
        def all(self):
            raise RuntimeError("kvstore down")

    monkeypatch.setattr(checkpoint, "FeedCheckpoint", lambda **kw: Broken())
    cmd = make_command("taxii2feeds")
    rows = run(cmd)
    assert len(rows) == 2 and all(r["health"] == "never_run" for r in rows)
    assert cmd.warnings.messages


# --------------------------------------------------------------------------
# taxii2test
# --------------------------------------------------------------------------

def _statuses(rows):
    return dict((r["check"], r["status"]) for r in rows)


def test_taxii2test_feed(env21):
    env21.store.save("alpha", {"last_run": 1.0, "last_success": 1.0, "last_status": "success"})
    rows = run(make_command("taxii2test", feed="alpha", sample=2))
    assert_consistent(rows)
    assert [(r["step"], r["check"]) for r in rows] == list(STEPS)
    assert list(rows[0].keys()) == ["_time"] + list(ROW_FIELDS) + ["feed", "url"]
    statuses = _statuses(rows)
    for check in ("discovery", "api_root", "authentication", "collections", "collection",
                  "objects", "checkpoint"):
        assert statuses[check] == "PASS", rows
    assert rows[0]["feed"] == "alpha"
    assert "2 object(s)" in [r for r in rows if r["check"] == "objects"][0]["detail"]


def test_taxii2test_feed_with_overrides(env21):
    rows = run(make_command("taxii2test", feed="alpha", collection="Restricted",
                            taxii_version="2.1"))
    assert env21.build_calls[-1]["collection"] == "Restricted"
    assert env21.build_calls[-1]["taxii_version"] == "2.1"
    assert _statuses(rows)["collection"] == "FAIL"
    # No checkpoint yet for alpha -> WARN (never run)
    assert _statuses(rows)["checkpoint"] == "WARN"


def test_taxii2test_ad_hoc_url(env20):
    rows = run(make_command("taxii2test", url=env20.srv.discovery_url, account="acct",
                            collection="Indicators"))
    statuses = _statuses(rows)
    assert statuses["objects"] == "PASS"
    assert statuses["checkpoint"] == "SKIP"
    assert env20.build_calls[-1] == {"name": "", "url": env20.srv.discovery_url,
                                     "account": "acct", "api_root": "",
                                     "collection": "Indicators", "taxii_version": "auto",
                                     "use_proxy": "0"}


def test_taxii2test_wrong_password(env21):
    env21.accounts["acct"]["password"] = "wrong-" + SECRET
    rows = run(make_command("taxii2test", feed="alpha"))
    assert_consistent(rows)
    assert _statuses(rows)["authentication"] == "FAIL"


def test_taxii2test_unknown_feed_and_bad_credential_are_rows(env21):
    rows = run(make_command("taxii2test", feed="nope"))
    assert rows[0]["status"] == "FAIL" and "not found" in rows[0]["detail"]
    assert "alpha" in rows[0]["remediation"]
    assert all(r["status"] == "SKIP" for r in rows[1:])

    env21.accounts["acct"] = {"name": "acct", "auth_type": "basic", "username": "user"}
    rows = run(make_command("taxii2test", feed="alpha"))
    assert rows[0]["status"] == "FAIL" and "password" in rows[0]["detail"]

    rows = run(make_command("taxii2test", url=env21.srv.discovery_url, account="missing"))
    assert rows[0]["status"] == "FAIL" and "missing" in rows[0]["detail"]


def test_taxii2test_usage_errors(env21):
    with pytest.raises(Exit) as info:
        run(make_command("taxii2test"))
    assert "feed=" in info.value.message
    with pytest.raises(Exit) as info:
        run(make_command("taxii2test", feed="alpha", url="https://x/"))
    assert "not both" in info.value.message


# --------------------------------------------------------------------------
# taxii2discover / taxii2collections
# --------------------------------------------------------------------------

@pytest.mark.parametrize("env_name", ["env21", "env20"])
def test_taxii2discover(request, env_name):
    env = request.getfixturevalue(env_name)
    rows = run(make_command("taxii2discover", feed="alpha"))
    assert_consistent(rows)
    assert [r["url"] for r in rows] == [env.srv.api_root_url, env.srv.api_root2_url]
    assert rows[0]["is_default"] == "true" and rows[1]["is_default"] == "false"
    assert rows[0]["title"] == "Mock API Root 1"
    assert rows[0]["status"] == "ok"
    assert rows[0]["max_content_length"] == 104857600
    assert rows[0]["taxii_version"] == env.srv.version
    assert rows[0]["discovery_title"] == "Mock TAXII Server"


def test_taxii2discover_api_root_url(env21):
    rows = run(make_command("taxii2discover", url=env21.srv.api_root_url, account="acct"))
    assert len(rows) == 1
    assert rows[0]["url"] == env21.srv.api_root_url
    assert rows[0]["is_default"] == "true"


def test_taxii2discover_auth_failure_is_clean_error(env21):
    with pytest.raises(Exit) as info:
        run(make_command("taxii2discover", url=env21.srv.discovery_url))
    assert "401" in info.value.message
    assert "Hint:" in info.value.message
    assert SECRET not in info.value.message


@pytest.mark.parametrize("env_name", ["env21", "env20"])
def test_taxii2collections(request, env_name):
    env = request.getfixturevalue(env_name)
    rows = run(make_command("taxii2collections", feed="alpha"))
    assert_consistent(rows)
    assert list(rows[0].keys()) == ["_time", "id", "title", "description", "alias",
                                    "can_read", "can_write", "media_types", "api_root",
                                    "taxii_version"]
    by_title = dict((r["title"], r) for r in rows)
    assert by_title["Indicators"]["id"] == INDICATORS_ID
    assert by_title["Indicators"]["can_read"] == "true"
    assert by_title["Restricted"]["can_read"] == "false"
    assert by_title["Indicators"]["api_root"] == env.srv.api_root_url


def test_taxii2collections_api_root_override(env21):
    cmd = make_command("taxii2collections", url=env21.srv.discovery_url, account="acct",
                       api_root="Secondary Root")
    assert run(cmd) == []
    assert cmd.warnings.messages


# --------------------------------------------------------------------------
# taxii2fetch
# --------------------------------------------------------------------------

@pytest.mark.parametrize("env_name", ["env21", "env20"])
def test_taxii2fetch_pages_until_limit(request, env_name):
    env = request.getfixturevalue(env_name)
    env.store.save("alpha", {"added_after": "2099-01-01T00:00:00Z"})
    before = json.dumps(env.store.docs, sort_keys=True)
    rows = run(make_command("taxii2fetch", feed="alpha", limit=15))
    assert_consistent(rows)
    assert len(rows) == 15  # 10 + 5 across two pages (page cap 10)
    # Checkpoint untouched and not used as added_after.
    assert json.dumps(env.store.docs, sort_keys=True) == before
    assert env.store.saves == [env.store.saves[0]]
    first = rows[0]
    assert list(first.keys())[:3] == ["_time", "_raw", "type"]
    raw = json.loads(first["_raw"])
    assert raw["id"] == first["id"]
    assert raw["x_splunk_taxii2"]["feed"] == "alpha"
    assert raw["x_splunk_taxii2"]["weight"] == 70
    assert raw["x_splunk_taxii2"]["collection_id"] == INDICATORS_ID
    assert first["collection_title"] == "Indicators"
    assert first["taxii_version"] == env.srv.version
    assert isinstance(first["_time"], float)
    indicators = [r for r in rows if r["type"] == "indicator"]
    assert indicators and all(r["pattern"] for r in indicators)
    for row in indicators:
        assert any(row[k] for k in row if k.startswith("threat_")), row


def test_taxii2fetch_filters(env21):
    rows = run(make_command("taxii2fetch", feed="alpha", types="malware", limit=50))
    assert rows and all(r["type"] == "malware" for r in rows)
    added = env21.srv.date_added[20]
    rows = run(make_command("taxii2fetch", feed="alpha", added_after=added))
    assert len(rows) == 4
    query = [r for r in env21.srv.requests if r["path"].endswith("/objects/")][-1]["query"]
    assert query["added_after"] == added
    assert query["limit"] == "10"


def test_taxii2fetch_limit_cap_and_ad_hoc(env21):
    cmd = make_command("taxii2fetch", url=env21.srv.discovery_url, account="acct",
                       collection=INDICATORS_ID, limit=5000)
    assert cmd.effective_limit() == 1000
    assert cmd.warnings.messages
    rows = run(cmd)
    assert len(rows) == 25
    assert rows[0]["feed"] == ""
    indicator = [r for r in rows if r["type"] == "indicator"][0]
    observable_fields = [k for k in indicator if k.startswith("threat_")]
    assert any(indicator[k] for k in observable_fields)


UUID4_BUNDLE_RE = re.compile(
    r"^bundle--[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


@pytest.mark.parametrize("env_name", ["env21", "env20"])
def test_taxii2fetch_format_bundle(request, env_name):
    env = request.getfixturevalue(env_name)
    before = json.dumps(env.store.docs, sort_keys=True)
    rows = run(make_command("taxii2fetch", feed="alpha", limit=15, format="bundle"))
    assert len(rows) == 1  # ONE result
    row = rows[0]
    assert list(row) == list(module_fields("BUNDLE_FIELDS"))
    text = row["_raw"]
    bundle = json.loads(text, object_pairs_hook=collections.OrderedDict)
    assert text == json.dumps(bundle, indent=2, ensure_ascii=False)
    assert bundle["type"] == "bundle" and UUID4_BUNDLE_RE.match(bundle["id"])
    assert row["id"] == bundle["id"] and row["type"] == "bundle" and row["kind"] == "bundle"
    if env.srv.version == "2.0":
        assert list(bundle)[:3] == ["type", "id", "spec_version"]
        assert bundle["spec_version"] == "2.0" and row["spec_version"] == "2.0"
    else:
        assert list(bundle) == ["type", "id", "objects"] and row["spec_version"] == "2.1"
    # The objects exactly as the server sent them (two pages), not enriched.
    assert bundle["objects"] == env.srv.objects[:15]
    assert [list(o) for o in bundle["objects"]] == [list(o) for o in env.srv.objects[:15]]
    assert "x_splunk_taxii2" not in text
    assert row["count"] == row["total"] == "15" and row["bundle_truncated"] == "0"
    assert row["taxii_version"] == env.srv.version
    assert row["collection_id"] == INDICATORS_ID and row["feed"] == "alpha"
    assert isinstance(row["_time"], float)
    assert json.dumps(env.store.docs, sort_keys=True) == before
    assert SECRET not in json.dumps(rows)


def module_fields(name):
    return getattr(sys.modules["taxii2fetch"], name)


def test_taxii2fetch_format_both_and_empty(env21):
    rows = run(make_command("taxii2fetch", feed="alpha", limit=4, format="both"))
    assert_consistent(rows)  # same keys on every row (one record schema)
    assert [r["kind"] for r in rows] == ["object"] * 4 + ["bundle"]
    assert list(rows[0]) == list(module_fields("BOTH_FIELDS"))
    objects = [json.loads(r["_raw"]) for r in rows[:4]]
    bundle = json.loads(rows[-1]["_raw"])
    assert [o["id"] for o in objects] == [o["id"] for o in bundle["objects"]]
    assert all("x_splunk_taxii2" in o for o in objects)  # rows stay enriched
    assert bundle["objects"] == env21.srv.objects[:4]
    assert rows[-1]["name"] == "" and rows[-1]["count"] == "4"
    reqs = [r for r in env21.srv.requests if r["path"].endswith("/objects/")]
    assert len(reqs) == 1
    # Nothing matches: still ONE bundle result, with no objects.
    rows = run(make_command("taxii2fetch", feed="alpha", format="bundle",
                            added_after="2099-01-01T00:00:00Z"))
    assert len(rows) == 1 and json.loads(rows[0]["_raw"])["objects"] == []
    assert rows[0]["count"] == "0"
    # Default unchanged.
    rows = run(make_command("taxii2fetch", feed="alpha", limit=2))
    assert "kind" not in rows[0] and len(rows) == 2
    requests = len(env21.srv.requests)
    with pytest.raises(Exit) as info:
        run(make_command("taxii2fetch", feed="alpha", format="xml"))
    assert "Invalid format" in info.value.message and "format=bundle" in info.value.message
    assert len(env21.srv.requests) == requests


def test_taxii2fetch_bundle_bound_warns(env21, monkeypatch):
    from taxii2_common import sample
    monkeypatch.setattr(sample, "MAX_BUNDLE_CHARS", 1500)
    cmd = make_command("taxii2fetch", feed="alpha", limit=10, format="bundle")
    rows = run(cmd)
    row = rows[0]
    assert len(row["_raw"]) <= 1500 and row["bundle_truncated"] == "1"
    count = int(row["count"])
    assert 0 < count < 10 and row["total"] == "10"
    assert json.loads(row["_raw"])["objects"] == env21.srv.objects[:count]
    assert cmd.warnings.messages


def test_taxii2fetch_errors(env21):
    with pytest.raises(Exit) as info:
        run(make_command("taxii2fetch", url=env21.srv.discovery_url, account="acct"))
    assert "collection" in info.value.message.lower()

    with pytest.raises(Exit) as info:
        run(make_command("taxii2fetch", feed="alpha", added_after="yesterday"))
    assert "RFC 3339" in info.value.message

    with pytest.raises(Exit) as info:
        run(make_command("taxii2fetch", feed="alpha", collection="Restricted"))
    assert "not readable" in info.value.message

    with pytest.raises(Exit) as info:
        run(make_command("taxii2fetch", url=env21.srv.discovery_url, account="acct",
                         collection="Nope"))
    assert "Available collections" in info.value.message


# --------------------------------------------------------------------------
# taxii2reset
# --------------------------------------------------------------------------

STATE = {"api_root": "https://x/api1/", "collection_id": INDICATORS_ID,
         "taxii_version": "2.1", "added_after": "2024-05-01T00:00:00.000Z",
         "next_token": "tok", "next_token_added_after": "2024-04-01T00:00:00.000Z",
         "last_run": 100.0, "last_success": 100.0, "last_status": "success",
         "objects_total": 42}


def test_taxii2reset_delete(env21):
    env21.store.save("alpha", STATE)
    rows = run(make_command("taxii2reset", feed="alpha"))
    assert_consistent(rows)
    old, new = rows
    assert (old["state"], new["state"]) == ("old", "new")
    assert old["action"] == new["action"] == "deleted"
    assert old["added_after"] == "2024-05-01T00:00:00.000Z"
    assert old["objects_total"] == 42
    assert new["feed"] == "alpha" and new["added_after"] == "" and new["last_run"] == ""
    assert "alpha" not in env21.store.docs


def test_taxii2reset_rewind(env21):
    env21.store.save("alpha", STATE)
    rows = run(make_command("taxii2reset", feed="alpha", added_after="2024-01-01T00:00:00Z"))
    old, new = rows
    assert new["action"] == "rewound"
    assert new["added_after"] == "2024-01-01T00:00:00.000Z"
    assert new["next_token"] == "" and old["next_token"] == "tok"
    assert new["objects_total"] == 42 and new["api_root"] == "https://x/api1/"
    doc = env21.store.docs["alpha"]
    assert doc["added_after"] == "2024-01-01T00:00:00.000Z"
    assert doc.get("next_token") is None and "next_token_added_after" not in doc


def test_taxii2reset_nothing_to_delete_and_errors(env21):
    rows = run(make_command("taxii2reset", feed="alpha"))
    assert [r["action"] for r in rows] == ["none", "none"]

    with pytest.raises(Exit) as info:
        run(make_command("taxii2reset", feed="ghost"))
    assert "not found" in info.value.message

    with pytest.raises(Exit) as info:
        run(make_command("taxii2reset", feed="alpha", added_after="soon"))
    assert "RFC 3339" in info.value.message


def test_taxii2reset_orphaned_checkpoint(env21):
    env21.store.save("ghost", STATE)
    cmd = make_command("taxii2reset", feed="ghost")
    rows = run(cmd)
    assert rows[0]["action"] == "deleted"
    assert cmd.warnings.messages
    assert "ghost" not in env21.store.docs


# --------------------------------------------------------------------------
# Session key / logger plumbing
# --------------------------------------------------------------------------

def test_session_key_from_searchinfo_then_service():
    cmd = make_command("taxii2feeds")
    assert cmd.session_key == "session-key"
    cmd._metadata = None
    cmd._service = types.SimpleNamespace(token="from-service")
    assert cmd.session_key == "from-service"


def test_logger_falls_back_without_splunk(monkeypatch):
    monkeypatch.setattr(config, "get_log_level", lambda session_key: "WARNING")
    cmd = make_command("taxii2feeds")
    cmd._taxii_logger = None
    monkeypatch.setitem(sys.modules, "solnlib", None)  # import fails -> stdlib logger
    logger = cmd.taxii_logger
    assert logger.name == "licoryx_taxii_commands"
    assert logger.level == logging.WARNING


# --------------------------------------------------------------------------
# Authorization and credential scoping
# --------------------------------------------------------------------------

@pytest.mark.parametrize("module_name,options", [
    ("taxii2test", {"url": "https://10.0.0.5:8443/"}),
    ("taxii2discover", {"url": "https://10.0.0.5:8443/"}),
    ("taxii2collections", {"url": "https://10.0.0.5:8443/"}),
    ("taxii2fetch", {"url": "https://127.0.0.1:8089/services/", "collection": "x"}),
    ("taxii2reset", {"feed": "alpha"}),
])
def test_commands_require_list_storage_passwords(env21, module_name, options):
    env21.capabilities = {"search"}  # e.g. the 'user' role
    env21.srv.clear_requests()
    with pytest.raises(Exit) as info:
        run(make_command(module_name, **options))
    assert "list_storage_passwords" in info.value.message
    assert env21.build_calls == [] and env21.srv.requests == []


def test_capability_lookup_failure_fails_closed(env21, monkeypatch):
    def broken(service):
        raise RuntimeError("no")
    monkeypatch.setattr(config, "get_user_capabilities", broken)
    with pytest.raises(Exit) as info:
        run(make_command("taxii2discover", url=env21.srv.discovery_url))
    assert "capabilit" in info.value.message


def test_get_user_capabilities_parses_current_context():
    body = json.dumps({"entry": [{"content": {"capabilities": [
        "search", "list_storage_passwords"]}}]}).encode()

    class Service(object):
        def get(self, path, **kwargs):
            assert path == "authentication/current-context"
            return types.SimpleNamespace(body=types.SimpleNamespace(read=lambda: body))

    assert config.get_user_capabilities(Service()) == {"search", "list_storage_passwords"}


def test_account_cannot_be_combined_with_feed(env21):
    for module_name in ("taxii2test", "taxii2discover", "taxii2collections", "taxii2fetch"):
        with pytest.raises(Exit) as info:
            run(make_command(module_name, feed="alpha", account="acct"))
        assert "account= cannot be combined with feed=" in info.value.message
    assert env21.build_calls == []


def test_stored_credential_is_not_sent_to_another_host(env21):
    with MockTaxiiServer(version="2.1", num_objects=1) as evil:
        url = evil.discovery_url.replace("127.0.0.1", "localhost")
        with pytest.raises(Exit) as info:
            run(make_command("taxii2fetch", url=url, account="acct", collection="x"))
        assert "not used by any configured feed" in info.value.message
        rows = run(make_command("taxii2test", url=url, account="acct"))
        assert rows[0]["status"] == "FAIL"
        assert "not used by any configured feed" in rows[0]["detail"]
        assert evil.requests == []
        # api_root= pointing at another host is refused before any request
        # carries the credential there.
        rows = run(make_command("taxii2test", feed="alpha", api_root=evil.api_root_url.replace(
            "127.0.0.1", "localhost")))
        assert _statuses(rows)["api_root"] == "FAIL"
        assert evil.requests == []


def test_credential_server_url_binds_url_without_a_feed(env21):
    """A credential's own TAXII server URL allows url= + account= for that
    origin before any feed uses it; other origins stay refused."""
    with MockTaxiiServer(version="2.1", auth="basic", password=SECRET, num_objects=1) as new:
        url = new.discovery_url.replace("127.0.0.1", "localhost")
        with pytest.raises(Exit):
            run(make_command("taxii2fetch", url=url, account="acct", collection="x"))
        assert new.requests == []
        env21.accounts["acct"]["server_url"] = "http://localhost:{0}/".format(new.port)
        rows = run(make_command("taxii2test", url=url, account="acct",
                                collection="Indicators"))
        assert _statuses(rows)["objects"] == "PASS"
        assert new.requests


@pytest.mark.parametrize("bad", ['alpha" api_root="https://evil.example/x/', "a b", "1abc",
                                 "alpha|delete"])
def test_feed_name_is_validated(env21, bad):
    for module_name in ("taxii2test", "taxii2fetch", "taxii2reset"):
        with pytest.raises(Exit) as info:
            run(make_command(module_name, feed=bad))
        assert "Invalid feed name" in info.value.message


def test_commands_use_the_add_on_namespace_for_checkpoints(env21, monkeypatch):
    calls = []

    def factory(session_key=None, service=None, **kwargs):
        calls.append({"session_key": session_key, "service": service, **kwargs})
        return env21.store

    monkeypatch.setattr(checkpoint, "FeedCheckpoint", factory)
    cmd = make_command("taxii2feeds")
    cmd._metadata.searchinfo.app = "search"
    cmd._metadata.searchinfo.splunkd_uri = "https://127.0.0.1:8089"
    run(cmd)
    run(make_command("taxii2reset", feed="alpha"))
    run(make_command("taxii2test", feed="alpha"))
    assert len(calls) == 3
    for call in calls:
        # Never the search's own service (bound to the app the search runs in).
        assert call["service"] is None and call["session_key"] == "session-key"
    assert calls[0]["server_uri"] == "https://127.0.0.1:8089"


def test_feed_checkpoint_connects_to_the_add_on_app(monkeypatch):
    import inspect
    from taxii2_common import APP_NAME
    seen = {}

    def fake_connect(session_key, server_uri=None, app=APP_NAME):
        seen.update(session_key=session_key, server_uri=server_uri, app=app)
        return types.SimpleNamespace(kvstore={})

    default_app = inspect.signature(checkpoint.connect_service).parameters["app"].default
    assert default_app == APP_NAME == "licoryx_taxii"
    monkeypatch.setattr(checkpoint, "connect_service", fake_connect)
    checkpoint.FeedCheckpoint(session_key="k", server_uri="https://h:8089").service
    assert seen == {"session_key": "k", "server_uri": "https://h:8089", "app": "licoryx_taxii"}


def test_taxii2feeds_redacts_urls(env21):
    env21.feeds[0]["url"] = "https://taxii.example.com/api1/?api_key=abc123"
    env21.store.save("alpha", {"api_root": "https://taxii.example.com/api1/?token=abc123"})
    rows = run(make_command("taxii2feeds", feed_name="alpha"))
    assert "abc123" not in json.dumps(rows)


def test_taxii2reset_rewind_sets_reset_generation(env21):
    env21.store.save("alpha", STATE)
    cmd = make_command("taxii2reset", feed="alpha", added_after="2024-01-01T00:00:00Z")
    run(cmd)
    assert env21.store.docs["alpha"]["reset_generation"]
    assert any("polling" in m for m in cmd.warnings.messages)


def test_unexpected_error_text_is_not_shown(env21, monkeypatch):
    secret = "SuperSecretToken"

    def boom(session_key, feed, logger=None):
        raise ValueError("Invalid header value b'Bearer {0}\\n'".format(secret))
    monkeypatch.setattr(config, "build_client", boom)
    with pytest.raises(Exit) as info:
        run(make_command("taxii2discover", feed="alpha"))
    assert secret not in info.value.message
    assert "ValueError" in info.value.message


def test_taxii2fetch_dashboard_options(env21):
    # The "TAXII 2 Feed Sample" dashboard passes empty strings when its text
    # inputs are blank, and a lookback in days for added_after.
    rows = run(make_command("taxii2fetch", feed="alpha", limit=3, types="",
                            added_after=""))
    assert len(rows) == 3
    query = [r for r in env21.srv.requests if r["path"].endswith("/objects/")][-1]["query"]
    assert "added_after" not in query and "match[type]" not in query
    rows = run(make_command("taxii2fetch", feed="alpha", limit=3, types="Malware",
                            added_after="36500"))
    assert rows and all(r["type"] == "malware" for r in rows)
    query = [r for r in env21.srv.requests if r["path"].endswith("/objects/")][-1]["query"]
    assert query["match[type]"] == "malware" and query["added_after"].endswith("Z")
    indicator = run(make_command("taxii2fetch", feed="alpha", limit=1))[0]
    assert indicator["observables"].split(":")[0] in ("ip", "domain", "url", "file_hash",
                                                      "email")
    with pytest.raises(Exit) as info:
        run(make_command("taxii2fetch", feed="alpha", types="indicator;x"))
    assert "Invalid STIX type" in info.value.message
