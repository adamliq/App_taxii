"""Tests for taxii2_common.config and the KV-store FeedCheckpoint, with
solnlib / splunklib replaced by sys.modules stubs (no Splunk needed)."""

import json
import sys
import types

import pytest

from taxii2_common import ACCOUNT_CONF, ACCOUNT_REALM, APP_NAME, SETTINGS_CONF, SETTINGS_REALM
from taxii2_common import checkpoint as checkpoint_mod
from taxii2_common import config
from taxii2_common.checkpoint import FeedCheckpoint, MemoryCheckpoint
from taxii2_common.client import TaxiiClient, TaxiiError


# ---------------------------------------------------------------------------
# Stubs
# ---------------------------------------------------------------------------

class ConfManagerException(Exception):
    pass


class ConfStanzaNotExistException(Exception):
    pass


class HTTPError(Exception):
    def __init__(self, status, message="error"):
        super(HTTPError, self).__init__(message)
        self.status = status


class FakeConfFile(object):
    def __init__(self, stanzas):
        self.stanzas = stanzas

    def get(self, stanza, only_current_app=False):
        if stanza not in self.stanzas:
            raise ConfStanzaNotExistException(stanza)
        return dict(self.stanzas[stanza])


class FakeSplunk(object):
    """Holds the fake conf files and records ConfManager construction."""

    def __init__(self):
        self.confs = {}      # conf name -> {stanza: {field: value}} (decrypted view)
        self.managers = []   # (session_key, app, realm)


@pytest.fixture
def splunk(monkeypatch):
    fake = FakeSplunk()

    class ConfManager(object):
        def __init__(self, session_key, app, owner="nobody", scheme=None, host=None,
                     port=None, realm=None, **context):
            fake.managers.append((session_key, app, realm))

        def get_conf(self, name, refresh=False):
            if name not in fake.confs:
                raise ConfManagerException(name)
            return FakeConfFile(fake.confs[name])

    conf_manager = types.ModuleType("solnlib.conf_manager")
    conf_manager.ConfManager = ConfManager
    conf_manager.ConfManagerException = ConfManagerException
    conf_manager.ConfStanzaNotExistException = ConfStanzaNotExistException
    solnlib = types.ModuleType("solnlib")
    solnlib.conf_manager = conf_manager

    binding = types.ModuleType("splunklib.binding")
    binding.HTTPError = HTTPError
    splunklib = types.ModuleType("splunklib")
    splunklib.binding = binding

    monkeypatch.setitem(sys.modules, "solnlib", solnlib)
    monkeypatch.setitem(sys.modules, "solnlib.conf_manager", conf_manager)
    monkeypatch.setitem(sys.modules, "splunklib", splunklib)
    monkeypatch.setitem(sys.modules, "splunklib.binding", binding)
    return fake


ACCOUNT = {
    "auth_type": "basic", "username": "alice", "password": "pa:ss@word",
    "api_key_header": "X-API-Key", "api_key": "", "client_cert_pem": "",
    "client_key_pem": "", "ca_bundle_pem": "", "disabled": "0",
    "eai:appName": APP_NAME, "eai:access": {"app": APP_NAME},
}


# ---------------------------------------------------------------------------
# Accounts / proxy / log level
# ---------------------------------------------------------------------------

def test_get_account_decrypted_with_account_realm(splunk):
    splunk.confs[ACCOUNT_CONF] = {"acct1": ACCOUNT}
    account = config.get_account("SESSION", "acct1")
    assert account["name"] == "acct1"
    assert account["username"] == "alice" and account["password"] == "pa:ss@word"
    assert account["api_key"] is None and account["client_cert_pem"] is None
    assert "eai:appName" not in account and "disabled" not in account
    assert splunk.managers == [("SESSION", APP_NAME, ACCOUNT_REALM)]
    assert ACCOUNT_REALM == "__REST_CREDENTIAL__#licoryx_taxii#configs/conf-licoryx_taxii_account"


def test_get_account_blank_is_anonymous(splunk):
    assert config.get_account("S", "") == {}
    assert config.get_account("S", None) == {}
    assert config.get_account("S", "   ") == {}
    assert splunk.managers == []


def test_get_account_missing_stanza_or_conf(splunk):
    with pytest.raises(TaxiiError) as info:
        config.get_account("S", "nope")  # conf file missing
    assert "not found" in str(info.value) and "Credentials" in info.value.hint
    splunk.confs[ACCOUNT_CONF] = {}
    with pytest.raises(TaxiiError):
        config.get_account("S", "nope")


def test_get_account_undecrypted_placeholder(splunk):
    splunk.confs[ACCOUNT_CONF] = {"a": dict(ACCOUNT, password="********")}
    with pytest.raises(TaxiiError) as info:
        config.get_account("S", "a")
    assert "decrypt" in str(info.value)
    assert "********" not in info.value.hint


def test_get_proxy(splunk):
    assert config.get_proxy("S") == {}  # no settings conf at all
    splunk.confs[SETTINGS_CONF] = {"logging": {"loglevel": "DEBUG"}}
    assert config.get_proxy("S") == {}  # no proxy stanza
    splunk.confs[SETTINGS_CONF]["proxy"] = {"proxy_enabled": "0", "proxy_url": "p.example"}
    assert config.get_proxy("S") == {}  # disabled
    splunk.confs[SETTINGS_CONF]["proxy"] = {
        "proxy_enabled": "1", "proxy_type": "http", "proxy_url": "proxy.example.com",
        "proxy_port": "3128", "proxy_username": "bob", "proxy_password": "pw"}
    proxy = config.get_proxy("S")
    assert proxy["proxy_url"] == "proxy.example.com" and proxy["proxy_password"] == "pw"
    assert splunk.managers[-1][2] == SETTINGS_REALM


def test_get_log_level(splunk):
    assert config.get_log_level("S") == "INFO"
    splunk.confs[SETTINGS_CONF] = {"logging": {"loglevel": "debug"}}
    assert config.get_log_level("S") == "DEBUG"
    splunk.confs[SETTINGS_CONF] = {"logging": {"loglevel": "WARN"}}
    assert config.get_log_level("S") == "WARNING"
    splunk.confs[SETTINGS_CONF] = {"logging": {"loglevel": "LOUD"}}
    assert config.get_log_level("S") == "INFO"
    splunk.confs[SETTINGS_CONF] = {"proxy": {}}
    assert config.get_log_level("S") == "INFO"


def test_get_log_level_never_raises(monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("splunkd down")
    monkeypatch.setattr(config, "_get_stanza", boom)
    assert config.get_log_level("S") == "INFO"


# ---------------------------------------------------------------------------
# build_proxy_url / build_auth / build_client
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("proxy,expected", [
    ({}, None),
    ({"proxy_enabled": "0", "proxy_url": "p"}, None),
    ({"proxy_enabled": "1", "proxy_url": ""}, None),
    ({"proxy_enabled": "1", "proxy_url": "proxy.example.com", "proxy_port": "3128"},
     "http://proxy.example.com:3128"),
    ({"proxy_url": "proxy.example.com"}, "http://proxy.example.com"),
    ({"proxy_enabled": "true", "proxy_url": "http://proxy.example.com:8080/"},
     "http://proxy.example.com:8080"),
    ({"proxy_enabled": "1", "proxy_url": "proxy.example.com:8000"},
     "http://proxy.example.com:8000"),
    ({"proxy_enabled": "1", "proxy_url": "proxy.example.com", "proxy_port": "3128",
      "proxy_username": "us er", "proxy_password": "p@ss:w/rd"},
     "http://us%20er:p%40ss%3Aw%2Frd@proxy.example.com:3128"),
    ({"proxy_enabled": "1", "proxy_url": "proxy.example.com", "proxy_port": "1",
      "proxy_username": "bob"}, "http://bob@proxy.example.com:1"),
    ({"proxy_enabled": "1", "proxy_url": "::1", "proxy_port": "3128"}, "http://[::1]:3128"),
])
def test_build_proxy_url(proxy, expected):
    assert config.build_proxy_url(proxy) == expected


def test_build_proxy_url_rejects_socks():
    with pytest.raises(TaxiiError):
        config.build_proxy_url({"proxy_enabled": "1", "proxy_type": "socks5",
                                "proxy_url": "p.example"})


def test_build_auth_variants():
    assert config.build_auth({}).auth_type == "none"
    auth = config.build_auth(dict(ACCOUNT, name="a"))
    assert auth.auth_type == "basic" and auth.headers()["Authorization"].startswith("Basic ")
    blank = config.build_auth({"name": "a", "auth_type": "", "username": "u", "password": "p"})
    assert blank.auth_type == "basic"
    assert config.build_auth({"name": "a", "auth_type": None}).auth_type == "none"
    bearer = config.build_auth({"name": "a", "auth_type": "bearer", "api_key": "tok"})
    assert bearer.headers() == {"Authorization": "Bearer tok"}
    key = config.build_auth({"name": "a", "auth_type": "api_key", "api_key": "k",
                             "api_key_header": "X-Key"})
    assert key.headers() == {"X-Key": "k"}


def test_build_auth_incomplete_names_fields_not_values():
    with pytest.raises(TaxiiError) as info:
        config.build_auth({"name": "a", "auth_type": "basic", "username": "u",
                           "password": None})
    assert "password" in str(info.value)
    with pytest.raises(TaxiiError) as info:
        config.build_auth({"name": "a", "auth_type": "api_key", "api_key": ""})
    assert "api_key" in str(info.value)


def test_build_client(splunk):
    splunk.confs[ACCOUNT_CONF] = {"acct1": ACCOUNT}
    splunk.confs[SETTINGS_CONF] = {"proxy": {
        "proxy_enabled": "1", "proxy_url": "proxy.example.com", "proxy_port": "3128"}}
    feed = {"name": "f", "url": "https://t.example/taxii2/", "account": "acct1",
            "taxii_version": "2.0", "timeout": "30", "use_proxy": "1"}
    client = config.build_client("S", feed)
    assert isinstance(client, TaxiiClient)
    assert client.auth.auth_type == "basic" and client.auth.username == "alice"
    assert client.version == "2.0" and client.timeout == 30
    assert client.proxy_url == "http://proxy.example.com:3128"

    client = config.build_client("S", dict(feed, use_proxy="0", account="",
                                           taxii_version="", timeout="9999"))
    assert client.auth.auth_type == "none" and client.proxy_url is None
    assert client.version == "auto" and client.timeout == 600


def test_build_client_proxy_required_but_disabled(splunk):
    with pytest.raises(TaxiiError) as info:
        config.build_client("S", {"name": "f", "url": "https://t/", "use_proxy": "1"})
    assert "proxy" in str(info.value).lower() and "Configuration > Proxy" in info.value.hint


# ---------------------------------------------------------------------------
# Feeds
# ---------------------------------------------------------------------------

class FakeResponse(object):
    def __init__(self, data):
        self.body = types.SimpleNamespace(read=lambda: json.dumps(data).encode("utf-8"))


class FakeService(object):
    def __init__(self, entries=None, error=None):
        self.entries = entries or []
        self.error = error
        self.calls = []

    def get(self, path, **kwargs):
        self.calls.append((path, kwargs))
        if self.error:
            raise self.error
        return FakeResponse({"entry": self.entries})


ENTRIES = [
    {"name": "zeta", "content": {"url": "https://z/", "collection": "c", "disabled": True,
                                 "interval": "3600", "eai:acl": {"app": APP_NAME},
                                 "eai:appName": APP_NAME, "password": "leak",
                                 "host": "sh1", "index": "intel"}},
    {"name": "alpha", "content": {"url": "https://a/", "collection": "c2", "disabled": "0",
                                  "account": "acct1", "api_key": "leak2"}},
]


def test_list_feeds(splunk):
    service = FakeService(ENTRIES)
    feeds = config.list_feeds(service)
    assert [f["name"] for f in feeds] == ["alpha", "zeta"]
    zeta = feeds[1]
    assert zeta["disabled"] is True and feeds[0]["disabled"] is False
    assert zeta["index"] == "intel" and zeta["url"] == "https://z/"
    assert feeds[0]["account"] == "acct1"
    for feed in feeds:
        assert not any(k.startswith("eai:") for k in feed)
        assert "password" not in feed and "api_key" not in feed
    path, kwargs = service.calls[0]
    assert path == "data/inputs/taxii2_feed"
    assert kwargs["output_mode"] == "json" and kwargs["count"] == 0
    assert kwargs["app"] == APP_NAME and kwargs["owner"] == "nobody"


def test_list_feeds_404_and_other_errors(splunk):
    assert config.list_feeds(FakeService(error=HTTPError(404))) == []
    with pytest.raises(HTTPError):
        config.list_feeds(FakeService(error=HTTPError(500)))


def test_get_feed(splunk):
    service = FakeService(ENTRIES)
    assert config.get_feed(service, "alpha")["url"] == "https://a/"
    assert config.get_feed(service, "ALPHA")["name"] == "alpha"
    with pytest.raises(TaxiiError) as info:
        config.get_feed(service, "missing")
    assert "alpha" in info.value.hint and "zeta" in info.value.hint
    with pytest.raises(TaxiiError) as info:
        config.get_feed(FakeService([]), "missing")
    assert "Inputs" in info.value.hint


def test_feed_meta_defaults_and_bounds():
    meta = config.feed_meta({"name": "f", "url": " https://x/ "})
    assert meta["feed"] == "f" and meta["url"] == "https://x/"
    assert meta["interval"] == 3600 and meta["initial_lookback"] == 30
    assert meta["page_size"] == 1000 and meta["max_objects_per_run"] == 0
    assert meta["timeout"] == 60 and meta["weight"] == 60
    assert meta["taxii_version"] == "auto" and meta["object_types"] == []
    assert meta["use_proxy"] is False and meta["api_root"] is None

    meta = config.feed_meta({"weight": "500", "page_size": "0", "timeout": "1",
                             "initial_lookback": "-3", "interval": "abc",
                             "max_objects_per_run": "12.0", "taxii_version": "2.1",
                             "object_types": "Indicator, malware,,indicator",
                             "use_proxy": "true", "threat_category": ""})
    assert meta["weight"] == 100 and meta["page_size"] == 1 and meta["timeout"] == 5
    assert meta["initial_lookback"] == 0 and meta["interval"] == 3600
    assert meta["max_objects_per_run"] == 12 and meta["taxii_version"] == "2.1"
    assert meta["object_types"] == ["indicator", "malware"]
    assert meta["use_proxy"] is True and meta["threat_category"] is None
    assert config.feed_meta({"taxii_version": "3.0"})["taxii_version"] == "auto"
    assert config.feed_meta(None)["weight"] == 60


def test_validate_feed():
    ok = {"url": "https://taxii.example.com/taxii2/", "collection": "Indicators",
          "taxii_version": "auto", "account": "acct1", "interval": "300",
          "initial_lookback": "0", "page_size": "10000", "max_objects_per_run": "0",
          "timeout": "600", "weight": "1", "object_types": "indicator, x-custom-type",
          "use_proxy": "0"}
    assert config.validate_feed(ok) == []
    assert config.validate_feed(dict(ok, interval="*/5 * * * *")) == []
    assert config.validate_feed({"url": "https://h/", "collection": "c"}) == []
    # Credentials embedded in the URL would be stored in plain text in
    # inputs.conf (and can never work: urllib does not send them).
    errors = config.validate_feed({"url": "https://user:s3cr3t@h/taxii2/", "collection": "c"})
    assert errors and "user name or password" in errors[0]
    assert "s3cr3t" not in " ".join(errors)
    errors = config.validate_feed({"url": "https://h/", "collection": "c",
                                   "api_root": "https://u:p@h/api1/"})
    assert errors and "API root" in errors[0]
    assert config.validate_feed({"url": "https://h/taxii2/?x=a@b", "collection": "c"}) == []

    errors = config.validate_feed(dict(ok, url="http://x/"))
    assert len(errors) == 1 and "https://" in errors[0]
    assert config.validate_feed(dict(ok, url="https://:99999/"))
    assert config.validate_feed(dict(ok, url=""))
    assert config.validate_feed(dict(ok, collection=" "))
    assert config.validate_feed(dict(ok, taxii_version="2.2"))
    assert config.validate_feed(dict(ok, account="1bad"))
    assert config.validate_feed(dict(ok, interval="30"))
    assert config.validate_feed(dict(ok, page_size="10001"))
    assert config.validate_feed(dict(ok, weight="1.5"))
    assert config.validate_feed(dict(ok, timeout="4"))
    assert config.validate_feed(dict(ok, initial_lookback="-1"))
    assert config.validate_feed(dict(ok, max_objects_per_run="x"))
    assert config.validate_feed(dict(ok, object_types="Indicator"))
    assert config.validate_feed(dict(ok, use_proxy="maybe"))
    assert len(config.validate_feed({})) == 2


# ---------------------------------------------------------------------------
# FeedCheckpoint (KV store) with a fake splunklib service
# ---------------------------------------------------------------------------

class FakeKVData(object):
    def __init__(self):
        self.docs = {}
        self.calls = []

    def query_by_id(self, key):
        self.calls.append(("query_by_id", key))
        if key not in self.docs:
            raise HTTPError(404)
        return json.loads(json.dumps(dict(self.docs[key], _key=key, _user="nobody")))

    def update(self, key, data):
        self.calls.append(("update", key))
        if key not in self.docs:
            raise HTTPError(404)
        self.docs[key] = json.loads(data)

    def insert(self, data):
        self.calls.append(("insert", None))
        doc = json.loads(data)
        self.docs[doc["_key"]] = doc
        return {"_key": doc["_key"]}

    def delete_by_id(self, key):
        self.calls.append(("delete_by_id", key))
        if key not in self.docs:
            raise HTTPError(404)
        del self.docs[key]

    def query(self, **kwargs):
        return [dict(d, _key=k, _user="nobody") for k, d in self.docs.items()]


class FakeKVService(object):
    def __init__(self):
        self.data = FakeKVData()
        self.kvstore = {"licoryx_taxii_checkpoints": types.SimpleNamespace(data=self.data)}


def test_feed_checkpoint_kvstore_roundtrip(splunk):
    service = FakeKVService()
    cp = FeedCheckpoint(service=service)
    assert cp.get("feed1") == {}  # 404 -> {}

    state = {"added_after": "2024-01-01T00:00:00.000Z", "next_token": None,
             "last_run": 1.5, "objects_total": 3, "last_status": "success"}
    cp.save("feed1", state)
    assert [c[0] for c in service.data.calls[-2:]] == ["update", "insert"]
    got = cp.get("feed1")
    assert got == dict(state, feed="feed1")
    assert "_key" not in got and "_user" not in got

    cp.save("feed1", dict(got, objects_total=4))
    assert service.data.calls[-1] == ("update", "feed1")
    assert cp.get("feed1")["objects_total"] == 4
    assert cp.all() == [dict(state, feed="feed1", objects_total=4)]

    cp.delete("feed1")
    cp.delete("feed1")  # missing is fine
    assert cp.get("feed1") == {}


def test_feed_checkpoint_propagates_other_errors(splunk):
    service = FakeKVService()

    def broken(key):
        raise HTTPError(503)
    service.data.query_by_id = broken
    with pytest.raises(HTTPError):
        FeedCheckpoint(service=service).get("f")


def test_feed_checkpoint_connects_lazily(splunk, monkeypatch):
    calls = []

    def fake_connect(session_key, server_uri=None, app=APP_NAME):
        calls.append((session_key, server_uri))
        return FakeKVService()

    monkeypatch.setattr(checkpoint_mod, "connect_service", fake_connect)
    cp = FeedCheckpoint(session_key="KEY", server_uri="https://127.0.0.1:8089")
    assert calls == []
    assert cp.get("x") == {}
    assert calls == [("KEY", "https://127.0.0.1:8089")]
    with pytest.raises(ValueError):
        FeedCheckpoint().get("x")


def test_connect_service_uses_server_uri(monkeypatch):
    captured = {}
    client_mod = types.ModuleType("splunklib.client")
    client_mod.connect = lambda **kw: captured.update(kw) or "service"
    splunklib = types.ModuleType("splunklib")
    splunklib.client = client_mod
    monkeypatch.setitem(sys.modules, "splunklib", splunklib)
    monkeypatch.setitem(sys.modules, "splunklib.client", client_mod)
    assert checkpoint_mod.connect_service("KEY", "https://10.0.0.1:8089") == "service"
    assert captured == {"token": "KEY", "owner": "nobody", "app": APP_NAME,
                        "scheme": "https", "host": "10.0.0.1", "port": 8089}


def test_memory_checkpoint_json_roundtrip():
    cp = MemoryCheckpoint()
    state = {"added_after": None, "last_run": 1.0, "nested": {"a": [1, 2]}}
    cp.save("f", state)
    state["nested"]["a"].append(3)  # caller mutation does not leak in
    got = cp.get("f")
    assert got == {"added_after": None, "last_run": 1.0, "nested": {"a": [1, 2]}, "feed": "f"}
    got["last_run"] = 99
    assert cp.get("f")["last_run"] == 1.0
    assert cp.all() == [cp.get("f")]
    cp.delete("f")
    assert cp.get("f") == {} and cp.all() == []



def test_global_config_url_validator_rejects_userinfo():
    import json
    import os
    import re
    path = os.path.join(os.path.dirname(config.__file__), "..", "..", "..", "globalConfig.json")
    with open(path) as handle:
        text = handle.read()
    data = json.loads(text)
    patterns = []

    def walk(node):
        if isinstance(node, dict):
            if node.get("field") == "url":
                patterns.extend(v["pattern"] for v in node.get("validators", [])
                                if v.get("type") == "regex")
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    walk(data)
    assert patterns
    for pattern in patterns:
        regex = re.compile(pattern)
        assert regex.match("https://taxii.example.com/taxii2/")
        assert regex.match("https://taxii.example.com:8443")
        assert not regex.match("https://user:pass@taxii.example.com/taxii2/")
        assert not regex.match("https://user@taxii.example.com")
        assert not regex.match("http://taxii.example.com/")
