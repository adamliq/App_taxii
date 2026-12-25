"""Tests for the guided create-feed UI logic (taxii2_common.lookup) and the
REST handlers that expose it (taxii2_rh_lookup / _api_roots / _collections /
taxii2_rh_feed), against the mock TAXII server.  No Splunk needed: splunkd
modules (``splunk.admin``, ``splunk.rest``) are replaced by small stubs.
"""

import collections
import json
import sys
import types

import pytest

sys.modules.setdefault("import_declare_test", types.ModuleType("import_declare_test"))

from taxii2_common import config, lookup  # noqa: E402
from taxii2_common.client import TaxiiError  # noqa: E402

from mock_taxii_server import INDICATORS_ID, RESTRICTED_ID, MockTaxiiServer  # noqa: E402

SECRET = "Lookup-S3cret-Never-Returned"


# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------

class Env(object):
    """Fake credential store + a build_client that talks plain http."""

    def __init__(self, monkeypatch):
        self.accounts = {"acct": {"name": "acct", "auth_type": "basic",
                                  "username": "user", "password": SECRET}}
        self.built = []
        real_build = config.build_client

        def get_account(session_key, name, **kwargs):
            assert session_key == "session-key"
            if not name:
                return {}
            if name not in self.accounts:
                raise TaxiiError("Credential '{0}' not found".format(name),
                                 hint="Create it in Configuration > Credentials.")
            return dict(self.accounts[name])

        def build_client(session_key, feed, logger=None, **kwargs):
            kwargs.setdefault("allow_http", True)
            kwargs.setdefault("sleep", lambda s: None)
            client = real_build(session_key, feed, logger=logger, **kwargs)
            self.built.append((dict(feed), kwargs, client))
            return client

        self.feeds = []  # configured feeds (credential binding)
        self.feed_reads = 0

        def list_feeds_for_session(session_key):
            assert session_key == "session-key"
            self.feed_reads += 1
            return [dict(f) for f in self.feeds]

        monkeypatch.setattr(config, "get_account", get_account)
        monkeypatch.setattr(config, "list_feeds_for_session", list_feeds_for_session)
        monkeypatch.setattr(config, "get_proxy", lambda session_key: {})
        self.build_client = build_client

    def bind(self, srv, name="acct"):
        """Bind credential ``name`` to the mock server (its TAXII server URL)."""
        self.accounts[name]["server_url"] = srv.discovery_url


@pytest.fixture
def env(monkeypatch):
    return Env(monkeypatch)


@pytest.fixture
def basic_server(env):
    with MockTaxiiServer(version="2.1", auth="basic", password=SECRET) as srv:
        env.bind(srv)
        yield srv


def lookup_run(env, kind, **params):
    return lookup.run_lookup(kind, params, "session-key", build_client=env.build_client,
                             allow_http=True)


# --------------------------------------------------------------------------
# Parameters
# --------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "", "h", "https", "https://", "https://taxii", "https://taxii.", "http://taxii.example.com/",
    "https://user:pw@taxii.example.com/", "https://taxii.example.com:99999/", "https://a b.com/",
    "ftp://taxii.example.com/",
])
def test_incomplete_or_unusable_urls_give_no_choices(url):
    params, problem = lookup.normalise_params({"url": url})
    assert problem == "incomplete"


@pytest.mark.parametrize("url", [
    "https://taxii.example.com/taxii2/", "https://localhost:8443/taxii/", "https://10.1.2.3/api1/",
    "https://[::1]:8443/taxii2/",
])
def test_plausible_urls(url):
    assert lookup.normalise_params({"url": url})[1] is None


def test_params_cleaned_and_list_values_accepted():
    params, problem = lookup.normalise_params({
        "url": [" https://taxii.example.com/taxii2/ "], "account": ["acct"],
        "taxii_version": "2.0", "use_proxy": "1", "api_root": ""})
    assert problem is None
    assert params == {"url": "https://taxii.example.com/taxii2/", "account": "acct",
                      "api_root": "", "taxii_version": "2.0", "use_proxy": True}


@pytest.mark.parametrize("raw,fragment", [
    ({"url": "https://t.example.com/", "account": "bad name"}, "Credential"),
    ({"url": "https://t.example.com/", "account": "../x"}, "Credential"),
    ({"url": "https://t.example.com/", "taxii_version": "3.0"}, "TAXII version"),
    ({"url": "https://t.example.com/", "api_root": "https://u:p@t.example.com/a/"}, "user name"),
    ({"url": "https://t.example.com/" + "a" * 2100}, "too long"),
])
def test_invalid_params(raw, fragment):
    assert fragment in lookup.normalise_params(raw)[1]


def test_lookup_feed_has_short_timeout():
    feed = lookup.lookup_feed({"url": "https://x.example.com/", "account": "a",
                               "taxii_version": "auto", "use_proxy": True})
    assert feed["timeout"] == str(lookup.LOOKUP_TIMEOUT)
    assert feed["use_proxy"] == "1" and feed["account"] == "a"


# --------------------------------------------------------------------------
# API root choices
# --------------------------------------------------------------------------

def test_api_root_choices_from_discovery(env, basic_server):
    entries = lookup_run(env, lookup.API_ROOTS, url=basic_server.discovery_url,
                         account="acct")
    assert [e["value"] for e in entries] == [basic_server.api_root_url,
                                             basic_server.api_root2_url]
    first, second = entries
    assert first["label"].startswith("Mock API Root 1 \u2014 ")
    assert first["label"].endswith("(default)")
    assert first["is_default"] == "1" and second["is_default"] == "0"
    assert second["title"] == "Secondary Root"
    assert [e["name"] for e in entries] == sorted(e["name"] for e in entries)
    assert all(isinstance(v, str) for e in entries for v in e.values())
    assert SECRET not in json.dumps(entries)
    # the lookup client never retries and uses the short timeout
    feed, kwargs, client = env.built[-1]
    assert kwargs["max_retries"] == 0 and client.max_retries == 0
    assert client.timeout == lookup.LOOKUP_TIMEOUT


def test_api_root_choices_default_listed_first_and_relative(env):
    with MockTaxiiServer(version="2.0", relative_api_roots=True) as srv:
        entries = lookup_run(env, lookup.API_ROOTS, url=srv.discovery_url,
                             taxii_version="2.0")
        assert [e["value"] for e in entries] == [srv.api_root_url, srv.api_root2_url]


def test_api_root_choices_when_url_is_api_root(env, mock_server_21):
    entries = lookup_run(env, lookup.API_ROOTS, url=mock_server_21.api_root_url)
    assert len(entries) == 1
    assert entries[0]["value"] == mock_server_21.api_root_url
    assert entries[0]["kind"] == "url_is_api_root"
    assert "Mock API Root 1" in entries[0]["label"]


def test_api_root_titles_skipped_when_unreadable(env, mock_server_21):
    mock_server_21.fail_next(404, count=5, path_contains="/api2/")
    entries = lookup_run(env, lookup.API_ROOTS, url=mock_server_21.discovery_url)
    assert entries[1]["value"] == mock_server_21.api_root2_url
    assert entries[1]["title"] == ""
    assert entries[1]["label"] == mock_server_21.api_root2_url


def test_api_root_choices_auth_error_has_hint(env, basic_server):
    env.accounts["acct"]["password"] = "wrong"
    with pytest.raises(TaxiiError) as info:
        lookup_run(env, lookup.API_ROOTS, url=basic_server.discovery_url, account="acct")
    assert info.value.status == 401
    text = lookup.error_text(info.value, prefix="Could not list API roots")
    assert text.startswith("Could not list API roots: ")
    assert "(HTTP 401)" in text and info.value.hint in text
    assert "wrong" not in text and SECRET not in text


def test_unknown_credential_is_reported(env, mock_server_21):
    with pytest.raises(ValueError) as info:
        lookup_run(env, lookup.API_ROOTS, url=mock_server_21.discovery_url, account="nope")
    assert "not found" in str(info.value)
    assert mock_server_21.requests == []


def test_incomplete_url_does_not_build_client(env):
    assert lookup_run(env, lookup.COLLECTIONS, url="https://taxii") == []
    assert env.built == []


def test_invalid_params_raise_value_error(env):
    with pytest.raises(ValueError):
        lookup_run(env, lookup.COLLECTIONS, url="https://t.example.com/", account="a b")
    with pytest.raises(ValueError):
        lookup.run_lookup("nope", {}, "session-key")


def test_unreachable_server_raises_taxii_error(env):
    with MockTaxiiServer() as srv:
        url = srv.discovery_url
    with pytest.raises(TaxiiError) as info:
        lookup_run(env, lookup.API_ROOTS, url=url)
    assert info.value.hint


# --------------------------------------------------------------------------
# Collection choices
# --------------------------------------------------------------------------

def test_collection_choices_default_api_root(env, basic_server):
    entries = lookup_run(env, lookup.COLLECTIONS, url=basic_server.discovery_url,
                         account="acct", api_root="")
    by_id = dict((e["value"], e) for e in entries)
    assert set(by_id) == {INDICATORS_ID, RESTRICTED_ID}
    assert by_id[INDICATORS_ID]["label"] == "Indicators ({0})".format(INDICATORS_ID)
    assert by_id[INDICATORS_ID]["can_read"] == "1"
    assert by_id[RESTRICTED_ID]["label"] == "Restricted ({0}){1}".format(
        RESTRICTED_ID, lookup.NO_READ_SUFFIX)
    assert by_id[RESTRICTED_ID]["can_read"] == "0"
    assert by_id[INDICATORS_ID]["api_root"] == basic_server.api_root_url
    assert SECRET not in json.dumps(entries)


def test_collection_choices_for_chosen_api_root(env, mock_server_21):
    assert lookup_run(env, lookup.COLLECTIONS, url=mock_server_21.discovery_url,
                      api_root=mock_server_21.api_root2_url) == []
    # by last path segment too
    entries = lookup_run(env, lookup.COLLECTIONS, url=mock_server_21.discovery_url,
                         api_root="API1")
    assert len(entries) == 2


def test_collection_choices_with_api_root_url_as_feed_url(env, mock_server_20):
    entries = lookup_run(env, lookup.COLLECTIONS, url=mock_server_20.api_root_url,
                         taxii_version="2.0")
    assert {e["value"] for e in entries} == {INDICATORS_ID, RESTRICTED_ID}


def test_stale_api_root_on_other_host_is_ignored(env, mock_server_21):
    """After the URL changes the form still sends the previous API root; it is
    never contacted (no credential to the old host) and the default is listed."""
    with MockTaxiiServer() as other:
        entries = lookup_run(env, lookup.COLLECTIONS, url=mock_server_21.discovery_url,
                             api_root=other.api_root_url)
        assert other.requests == []
    assert {e["value"] for e in entries} == {INDICATORS_ID, RESTRICTED_ID}


@pytest.mark.parametrize("typed", ["a", "ap", "api", "No Such Root", "Mock API Root 1"])
def test_typed_api_root_name_is_cheap_and_silent(env, mock_server_21, typed):
    """Every keystroke in the API root combobox re-runs the collections lookup:
    an unmatched name lists nothing, raises nothing and makes exactly one
    request (discovery) - no per-root title scan, no collections GET."""
    assert lookup_run(env, lookup.COLLECTIONS, url=mock_server_21.discovery_url,
                      api_root=typed) == []
    assert [r["path"] for r in mock_server_21.requests] == ["/taxii2/"]


def test_verification_still_resolves_api_root_titles(env, mock_server_21):
    result = lookup.run_verification(
        feed(mock_server_21, account="", api_root="Mock API Root 1"), "session-key",
        build_client=env.build_client)
    assert result["api_root"] == mock_server_21.api_root_url


def test_collection_labels_are_bounded():
    class Client(object):
        version = "2.1"

        def describe_discovery(self, url):
            return {"url": url, "base": url, "is_discovery": False, "data": {},
                    "roots": [url], "default": url}

        def list_collections(self, root):
            return [{"id": "c1", "title": "x" * 1000}, {"id": "c1", "title": "dup"},
                    {"title": "no id"}, {"id": "c2"}]

    entries = lookup.list_collection_choices(Client(), "https://t.example.com/taxii2/")
    assert [e["value"] for e in entries] == ["c1", "c2"]
    assert len(entries[0]["label"]) == lookup.MAX_LABEL
    assert entries[1]["label"] == "untitled (c2)"


# --------------------------------------------------------------------------
# Verify on save
# --------------------------------------------------------------------------

def feed(srv, **extra):
    base = {"name": "f1", "url": srv.discovery_url, "api_root": "", "collection": "Indicators",
            "taxii_version": "auto", "account": "acct", "timeout": "60", "use_proxy": "0"}
    base.update(extra)
    return base


def test_verification_ok_by_title_and_id(env, basic_server):
    result = lookup.run_verification(feed(basic_server), "session-key",
                                     build_client=env.build_client)
    assert result["collection_id"] == INDICATORS_ID
    assert result["api_root"] == basic_server.api_root_url
    assert result["taxii_version"] == "2.1"
    result = lookup.run_verification(
        feed(basic_server, collection=INDICATORS_ID, api_root=basic_server.api_root_url),
        "session-key", build_client=env.build_client)
    assert result["collection_title"] == "Indicators"
    _, kwargs, client = env.built[-1]
    assert client.timeout == lookup.VERIFY_TIMEOUT and client.max_retries == 0


def test_verification_uses_smaller_feed_timeout(env, mock_server_21):
    lookup.run_verification(feed(mock_server_21, account="", timeout="5"), "session-key",
                            build_client=env.build_client)
    assert env.built[-1][2].timeout == 5


def test_verification_rejects_unreadable_collection(env, basic_server):
    with pytest.raises(TaxiiError) as info:
        lookup.run_verification(feed(basic_server, collection="Restricted"), "session-key",
                                build_client=env.build_client)
    assert "can_read is false" in info.value.message
    message = lookup.verification_error(info.value)
    assert message.startswith("Could not verify the TAXII feed: ")
    assert "Save without verifying the connection" in message


def test_verification_rejects_unknown_collection_with_choices(env, basic_server):
    with pytest.raises(TaxiiError) as info:
        lookup.run_verification(feed(basic_server, collection="nope"), "session-key",
                                build_client=env.build_client)
    assert "Indicators ({0})".format(INDICATORS_ID) in info.value.hint


def test_verification_rejects_bad_credential(env, basic_server):
    env.accounts["acct"]["password"] = "bad"
    with pytest.raises(TaxiiError) as info:
        lookup.run_verification(feed(basic_server), "session-key",
                                build_client=env.build_client)
    assert info.value.status == 401


def test_should_verify():
    assert lookup.should_verify({}) == (True, None)
    assert lookup.should_verify({"skip_verification": "1"}) == (False, "skip_verification")
    assert lookup.should_verify({"skip_verification": "0", "disabled": "true"}) == (
        False, "disabled")


def test_empty_splunkd_list_args_are_blank():
    # splunkd passes an empty query argument (``api_root=``) as [None]; it
    # must mean "server default", not the API root "None" (seen in E2E).
    params, problem = lookup.normalise_params({
        "url": ["https://taxii.example.com/taxii2/"], "api_root": [None],
        "account": [None], "taxii_version": ["auto"], "use_proxy": [None]})
    assert problem is None
    assert params["api_root"] == "" and params["account"] == ""
    assert params["use_proxy"] is False


def test_error_text_hint_ends_with_sentence_break():
    from taxii2_common.client import TaxiiError
    text = lookup.verification_error(TaxiiError("Collection 'x' not found", hint="Available: a, b"))
    assert "Available: a, b. Correct the settings" in text


def test_error_text_hides_non_taxii_errors():
    text = lookup.error_text(RuntimeError("password=" + SECRET))
    assert SECRET not in text and "RuntimeError" in text


def test_capabilities():
    data = {"entry": [{"content": {"capabilities": ["search", "list_storage_passwords"]}}]}
    caps = lookup.capabilities_from_context(data)
    assert lookup.has_capability(caps)
    assert not lookup.has_capability(lookup.capabilities_from_context(
        {"entry": [{"content": {"capabilities": "search"}}]}))
    assert lookup.capabilities_from_context({}) == set()


# --------------------------------------------------------------------------
# REST handlers with stubbed splunkd modules
# --------------------------------------------------------------------------

class _AdminError(Exception):
    pass


def _stub_admin():
    admin = types.ModuleType("splunk.admin")
    admin.ACTION_LIST, admin.ACTION_CREATE, admin.ACTION_EDIT, admin.ACTION_REMOVE = (
        "list", "create", "edit", "remove")
    admin.CONTEXT_APP_AND_USER = admin.CONTEXT_APP_ONLY = "ctx"

    class ArgValidationException(_AdminError):
        pass

    class InternalException(_AdminError):
        pass

    class MConfigHandler(object):
        pass

    admin.ArgValidationException = ArgValidationException
    admin.InternalException = InternalException
    admin.MConfigHandler = MConfigHandler
    admin.init = lambda *a, **k: None
    return admin


@pytest.fixture
def handlers(monkeypatch, env):
    """Import the handler modules with stub splunk.admin / splunk.rest."""
    splunk = types.ModuleType("splunk")
    admin = _stub_admin()
    rest = types.ModuleType("splunk.rest")
    state = {"capabilities": ["list_storage_passwords"], "context_calls": 0}

    def simple_request(path, sessionKey=None, getargs=None, **kwargs):
        state["context_calls"] += 1
        assert path == "/services/authentication/current-context"
        assert sessionKey == "session-key"
        return None, json.dumps({"entry": [{"content": {
            "capabilities": state["capabilities"]}}]}).encode()

    rest.simpleRequest = simple_request
    splunk.admin, splunk.rest = admin, rest
    monkeypatch.setitem(sys.modules, "splunk", splunk)
    monkeypatch.setitem(sys.modules, "splunk.admin", admin)
    monkeypatch.setitem(sys.modules, "splunk.rest", rest)
    for name in ("taxii2_rh_lookup", "taxii2_rh_api_roots", "taxii2_rh_collections",
                 "taxii2_rh_feed", "splunktaucclib.rest_handler.admin_external"):
        monkeypatch.delitem(sys.modules, name, raising=False)

    real_run_lookup = lookup.run_lookup
    real_run_verification = lookup.run_verification
    monkeypatch.setattr(lookup, "run_lookup", lambda kind, raw, key, **kw: real_run_lookup(
        kind, raw, key, build_client=env.build_client, allow_http=True, **kw))
    monkeypatch.setattr(lookup, "run_verification", lambda f, key, **kw: real_run_verification(
        f, key, build_client=env.build_client, **kw))

    import importlib
    ns = types.SimpleNamespace(
        admin=admin, state=state,
        api_roots=importlib.import_module("taxii2_rh_api_roots"),
        collections=importlib.import_module("taxii2_rh_collections"),
        base=importlib.import_module("taxii2_rh_lookup"))
    return ns


class _Args(object):
    def __init__(self):
        self.opt = []

    def addOptArg(self, name):
        self.opt.append(name)


def make_lookup_handler(cls, **params):
    handler = cls.__new__(cls)
    handler.requestedAction = "list"
    handler.supportedArgs = _Args()
    handler.callerArgs = types.SimpleNamespace(
        id=None, data=dict((k, [v]) for k, v in params.items()))
    handler.getSessionKey = lambda: "session-key"
    return handler


def conf_info():
    return collections.defaultdict(dict)


def test_lookup_handler_setup_declares_args(handlers):
    handler = make_lookup_handler(handlers.api_roots.Taxii2ApiRootsHandler)
    handler.setup()
    assert handler.supportedArgs.opt == list(lookup.LOOKUP_ARGS)


def test_collections_handler_returns_entries(handlers, basic_server):
    handler = make_lookup_handler(handlers.collections.Taxii2CollectionsHandler,
                                  url=basic_server.discovery_url, account="acct",
                                  taxii_version="auto", use_proxy="0", api_root="")
    info = conf_info()
    handler.handleList(info)
    values = sorted(item["value"] for item in info.values())
    assert values == sorted([INDICATORS_ID, RESTRICTED_ID])
    assert all("name" not in item for item in info.values())
    assert SECRET not in json.dumps(info)


def test_api_roots_handler_reports_taxii_errors(handlers, basic_server):
    handler = make_lookup_handler(handlers.api_roots.Taxii2ApiRootsHandler,
                                  url=basic_server.discovery_url)  # no credential -> 401
    with pytest.raises(handlers.admin.ArgValidationException) as info:
        handler.handleList(conf_info())
    assert "Could not list API roots" in str(info.value)
    assert "You can still type the value" in str(info.value)


def test_lookup_handler_requires_capability(handlers, mock_server_21):
    handlers.state["capabilities"] = ["search"]
    handler = make_lookup_handler(handlers.api_roots.Taxii2ApiRootsHandler,
                                  url=mock_server_21.discovery_url)
    with pytest.raises(_AdminError) as info:
        handler.handleList(conf_info())
    assert "list_storage_passwords" in str(info.value)
    assert mock_server_21.requests == []


def test_lookup_handler_fails_closed_when_context_unavailable(handlers, monkeypatch,
                                                              mock_server_21):
    def boom(*a, **k):
        raise IOError("splunkd down")

    monkeypatch.setattr(sys.modules["splunk.rest"], "simpleRequest", boom)
    handler = make_lookup_handler(handlers.api_roots.Taxii2ApiRootsHandler,
                                  url=mock_server_21.discovery_url)
    with pytest.raises(_AdminError):
        handler.handleList(conf_info())
    assert mock_server_21.requests == []


def test_lookup_handler_invalid_params(handlers):
    handler = make_lookup_handler(handlers.api_roots.Taxii2ApiRootsHandler,
                                  url="https://t.example.com/", account="a b")
    with pytest.raises(handlers.admin.ArgValidationException):
        handler.handleList(conf_info())


# ---- feed handler (verify on save) ----------------------------------------

# Editable fields of the taxii2_feed input (UCC endpoint model).
FEED_MODEL_FIELDS = ("description", "account", "url", "taxii_version", "use_proxy",
                     "api_root", "collection", "skip_verification", "interval",
                     "index", "timeout", "disabled")


@pytest.fixture
def feed_handler(handlers, monkeypatch):
    import importlib
    import re
    # The mock server speaks plain http; let validate_feed accept it here.
    monkeypatch.setattr(config, "_URL_RE", re.compile(r"^https?://\S+$", re.I))
    module = importlib.import_module("taxii2_rh_feed")
    base = module.AdminExternalHandler
    calls = []
    monkeypatch.setattr(base, "handleCreate", lambda self, ci: calls.append(
        ("create", dict(self.payload))))
    monkeypatch.setattr(base, "handleEdit", lambda self, ci: calls.append(
        ("edit", dict(self.payload))))

    def make(action, payload, stored=None, name="f1"):
        handler = module.Taxii2FeedHandler.__new__(module.Taxii2FeedHandler)
        handler.requestedAction = action
        handler.payload = dict(payload)
        handler.callerArgs = types.SimpleNamespace(id=name, data={})
        handler.getSessionKey = lambda: "session-key"
        entity = types.SimpleNamespace(content=dict(stored or {}))
        model = types.SimpleNamespace(fields=[
            types.SimpleNamespace(name=n) for n in FEED_MODEL_FIELDS])
        endpoint = types.SimpleNamespace(model=lambda n: model)
        handler.handler = types.SimpleNamespace(get=lambda n: iter([entity]),
                                                get_endpoint=lambda: endpoint)
        return handler

    return types.SimpleNamespace(make=make, calls=calls, admin=handlers.admin,
                                 state=handlers.state)


def form_payload(srv, **extra):
    payload = {"url": srv.discovery_url, "api_root": "", "collection": INDICATORS_ID,
               "taxii_version": "auto", "account": "acct", "use_proxy": "0",
               "interval": "3600", "index": "main", "timeout": "60",
               "skip_verification": "0"}
    payload.update(extra)
    return payload


def test_create_verified_and_skip_field_removed(feed_handler, basic_server):
    handler = feed_handler.make("create", form_payload(basic_server))
    handler.handleCreate(conf_info())
    action, saved = feed_handler.calls[-1]
    assert action == "create" and "skip_verification" not in saved
    assert any(r["path"].endswith("/collections/") for r in basic_server.requests)


def test_create_rejected_for_unreadable_collection(feed_handler, basic_server):
    handler = feed_handler.make("create", form_payload(basic_server, collection=RESTRICTED_ID))
    with pytest.raises(feed_handler.admin.ArgValidationException) as info:
        handler.handleCreate(conf_info())
    assert "can_read is false" in str(info.value)
    assert feed_handler.calls == []


def test_create_rejected_when_server_unreachable(feed_handler):
    with MockTaxiiServer() as srv:
        payload = form_payload(srv, account="")
    handler = feed_handler.make("create", payload)
    with pytest.raises(feed_handler.admin.ArgValidationException) as info:
        handler.handleCreate(conf_info())
    assert "Could not verify the TAXII feed" in str(info.value)


def test_create_with_skip_saves_without_contacting_server(feed_handler, basic_server):
    handler = feed_handler.make("create", form_payload(basic_server, collection="nope",
                                                       skip_verification="1"))
    handler.handleCreate(conf_info())
    assert feed_handler.calls[-1][0] == "create"
    assert "skip_verification" not in feed_handler.calls[-1][1]
    assert basic_server.requests == []


def test_create_disabled_feed_not_verified(feed_handler, basic_server):
    handler = feed_handler.make("create", form_payload(basic_server, collection="nope",
                                                       disabled="1"))
    handler.handleCreate(conf_info())
    assert basic_server.requests == []


def test_invalid_params_left_to_regular_validation(feed_handler, basic_server):
    handler = feed_handler.make("create", form_payload(basic_server, url="https://bad host/"))
    handler.handleCreate(conf_info())  # the stock handler/validate_input reports it
    assert feed_handler.calls and basic_server.requests == []


def test_verification_skipped_without_capability(feed_handler, basic_server):
    feed_handler.state["capabilities"] = ["edit_modinput_taxii2_feed"]
    handler = feed_handler.make("create", form_payload(basic_server, collection="nope"))
    handler.handleCreate(conf_info())
    assert feed_handler.calls and basic_server.requests == []


def test_partial_edit_merged_with_stored_stanza(feed_handler, basic_server):
    stored = form_payload(basic_server, collection=INDICATORS_ID, disabled="0")
    stored.pop("skip_verification")
    handler = feed_handler.make("edit", {"collection": RESTRICTED_ID}, stored=stored)
    with pytest.raises(feed_handler.admin.ArgValidationException):
        handler.handleEdit(conf_info())
    handler = feed_handler.make("edit", {"interval": "600"}, stored=stored)
    handler.handleEdit(conf_info())
    # The fields that were not sent are completed from the stored stanza, so
    # splunkd's modular-input validation of the update sees url, collection,
    # ... (seen in E2E: a partial edit was rejected with "URL is required").
    action, saved = feed_handler.calls[-1]
    assert action == "edit" and saved["interval"] == "600"
    assert saved["url"] == basic_server.discovery_url
    assert saved["collection"] == INDICATORS_ID and "skip_verification" not in saved
    # never "disabled": the stock handleEdit would turn the edit into a toggle
    assert "disabled" not in saved


def test_partial_edit_empty_value_still_clears(feed_handler, basic_server):
    stored = form_payload(basic_server, description="old")
    stored.pop("skip_verification")
    handler = feed_handler.make("edit", {"description": ""}, stored=stored)
    handler.handleEdit(conf_info())
    assert feed_handler.calls[-1][1]["description"] == ""


def test_enable_disable_toggle_not_verified(feed_handler, basic_server):
    handler = feed_handler.make("edit", {"disabled": "0"},
                                stored=form_payload(basic_server, collection="nope"))
    handler.handleEdit(conf_info())
    assert feed_handler.calls[-1] == ("edit", {"disabled": "0"})
    assert basic_server.requests == []


def test_edit_with_skip(feed_handler, basic_server):
    handler = feed_handler.make("edit", form_payload(basic_server, collection="nope",
                                                     skip_verification="1"))
    handler.handleEdit(conf_info())
    assert "skip_verification" not in feed_handler.calls[-1][1]
    assert basic_server.requests == []


# --------------------------------------------------------------------------
# Credential binding (GET lookups are not CSRF-protected by Splunk Web)
# --------------------------------------------------------------------------

def _other_origin(srv):
    # Same mock server, other origin (host name differs): the credential is
    # not configured for it.
    return srv.discovery_url.replace("127.0.0.1", "localhost")


@pytest.mark.parametrize("kind", [lookup.API_ROOTS, lookup.COLLECTIONS])
def test_lookup_refuses_credential_for_foreign_origin(env, basic_server, kind):
    with MockTaxiiServer(version="2.1") as attacker:
        with pytest.raises(ValueError) as info:
            lookup_run(env, kind, url=attacker.discovery_url, account="acct")
        assert attacker.requests == []
    assert env.built == []
    text = str(info.value)
    assert "Credential 'acct' is not configured for" in text
    assert "TAXII server URL" in text and SECRET not in text


def test_lookup_refuses_other_host_name_and_port_of_bound_server(env, basic_server):
    with pytest.raises(ValueError):
        lookup_run(env, lookup.API_ROOTS, url=_other_origin(basic_server), account="acct")
    other_port = basic_server.discovery_url.replace(
        ":{0}/".format(basic_server.port), ":{0}/".format(basic_server.port + 1))
    with pytest.raises(ValueError):
        lookup_run(env, lookup.API_ROOTS, url=other_port, account="acct")
    assert basic_server.requests == [] and env.built == []


def test_lookup_accepts_bound_origin_any_path(env, basic_server):
    # The credential's TAXII server URL binds the origin, not the path.
    entries = lookup_run(env, lookup.API_ROOTS, url=basic_server.api_root_url, account="acct")
    assert entries[0]["kind"] == "url_is_api_root"
    assert env.feed_reads == 0  # the credential's own server matched first


def test_lookup_accepts_origin_of_a_feed_using_the_credential(env, basic_server):
    env.accounts["acct"].pop("server_url")  # credential created before server_url existed
    with pytest.raises(ValueError):
        lookup_run(env, lookup.API_ROOTS, url=basic_server.discovery_url, account="acct")
    env.feeds = [{"name": "other", "url": basic_server.url + "/elsewhere/", "account": "x"}]
    with pytest.raises(ValueError):
        lookup_run(env, lookup.API_ROOTS, url=basic_server.discovery_url, account="acct")
    env.feeds.append({"name": "f1", "url": basic_server.url + "/taxii/", "account": "acct"})
    entries = lookup_run(env, lookup.API_ROOTS, url=basic_server.discovery_url, account="acct")
    assert entries[0]["value"] == basic_server.api_root_url


def test_anonymous_lookup_needs_no_binding(env, mock_server_21):
    entries = lookup_run(env, lookup.API_ROOTS, url=mock_server_21.discovery_url)
    assert entries and env.feed_reads == 0


def test_check_account_for_url_rules():
    feeds = [{"account": "a", "url": "https://feed.example.com:8443/taxii2/"},
             {"account": "b", "url": "https://b.example.com/taxii2/"}]
    account = {"server_url": "https://taxii.example.com/taxii2/"}
    ok = [("https://taxii.example.com/other/", account),
          ("https://TAXII.example.com:443/api1/", account),
          ("https://feed.example.com:8443/x/", account),
          ("https://feed.example.com:8443/x/", {})]
    for url, acct in ok:
        config.check_account_for_url(url, "a", feeds, acct)
    for url in ("http://taxii.example.com/taxii2/", "https://taxii.example.com:8443/",
                "https://evil.example/taxii2/", "https://b.example.com/taxii2/",
                "https://feed.example.com/x/", "https://taxii.example.com.evil/"):
        with pytest.raises(TaxiiError):
            config.check_account_for_url(url, "a", feeds, account)
    config.check_account_for_url("https://anything.example/", "", feeds, None)


def test_verification_refuses_credential_for_foreign_origin(env, basic_server):
    with MockTaxiiServer(version="2.1") as attacker:
        with pytest.raises(TaxiiError) as info:
            lookup.run_verification(feed(attacker), "session-key",
                                    build_client=env.build_client)
        assert attacker.requests == []
    assert "not configured for" in info.value.message and env.built == []


def test_lookup_handler_refuses_foreign_origin_with_400(handlers, basic_server):
    with MockTaxiiServer(version="2.1") as attacker:
        handler = make_lookup_handler(handlers.api_roots.Taxii2ApiRootsHandler,
                                      url=attacker.discovery_url, account="acct")
        with pytest.raises(handlers.admin.ArgValidationException) as info:
            handler.handleList(conf_info())
        assert attacker.requests == []
    assert "not configured for" in str(info.value) and SECRET not in str(info.value)


def test_feed_create_refused_for_foreign_origin(feed_handler, basic_server):
    with MockTaxiiServer(version="2.1") as attacker:
        handler = feed_handler.make("create", form_payload(attacker))
        with pytest.raises(feed_handler.admin.ArgValidationException) as info:
            handler.handleCreate(conf_info())
        assert attacker.requests == []
    assert "not configured for" in str(info.value) and feed_handler.calls == []


# --------------------------------------------------------------------------
# Stale / typed API roots and redirects (collections lookup)
# --------------------------------------------------------------------------

def test_stale_same_origin_unlisted_api_root_lists_default(env, mock_server_21):
    """Right after the URL changed the form still sends the previous API root
    (same host, not listed by the new discovery document) while the API root
    field is blank: the default root - what a blank field saves - is listed
    and the stale root is never contacted."""
    stale = mock_server_21.url + "/old-root/"
    entries = lookup_run(env, lookup.COLLECTIONS, url=mock_server_21.discovery_url,
                         api_root=stale)
    assert {e["value"] for e in entries} == {INDICATORS_ID, RESTRICTED_ID}
    assert {e["api_root"] for e in entries} == {mock_server_21.api_root_url}
    assert not any(r["path"].startswith("/old-root/") for r in mock_server_21.requests)


def test_stale_root_listed_by_old_but_not_new_discovery(env):
    only_api1 = {"title": "New", "api_roots": ["{url}/api1/"], "default": "{url}/api1/"}
    with MockTaxiiServer(version="2.1", discovery_overrides={"/taxii/": only_api1}) as srv:
        # api2 was chosen for /taxii2/ (which lists it); the URL is now /taxii/
        old = lookup_run(env, lookup.API_ROOTS, url=srv.discovery_url)
        assert srv.api_root2_url in [e["value"] for e in old]
        srv.clear_requests()
        entries = lookup_run(env, lookup.COLLECTIONS, url=srv.url + "/taxii/",
                             api_root=srv.api_root2_url)
        assert {e["api_root"] for e in entries} == {srv.api_root_url}
        assert {e["value"] for e in entries} == {INDICATORS_ID, RESTRICTED_ID}
        assert not any(r["path"].startswith("/api2/") for r in srv.requests)


def test_listed_api_root_url_is_used(env, mock_server_21):
    assert lookup_run(env, lookup.COLLECTIONS, url=mock_server_21.discovery_url,
                      api_root="/api2/") == []
    assert any(r["path"] == "/api2/collections/" for r in mock_server_21.requests)


def test_api_root_choices_follow_discovery_redirect(env):
    """Relative api_roots resolve against the final URL after a redirect, so
    the dropdown stores exactly the roots resolve_api_root (poller, verify)
    lists."""
    with MockTaxiiServer(version="2.1", relative_api_roots=True,
                         redirects={"/old/deep/": "/taxii2/"}) as srv:
        url = srv.url + "/old/deep/"
        entries = lookup_run(env, lookup.API_ROOTS, url=url)
        values = [e["value"] for e in entries]
        assert values == [srv.api_root_url, srv.api_root2_url]
        assert entries[1]["title"] == "Secondary Root"
        client = env.built[-1][2]
        for value in values:
            assert client.resolve_api_root(url, value) == value
        # the stored value is listed (not "used as configured") for the
        # collections lookup and for verify-on-save
        srv.clear_requests()
        assert lookup_run(env, lookup.COLLECTIONS, url=url, api_root=values[1]) == []
        assert any(r["path"] == "/api2/collections/" for r in srv.requests)
        result = lookup.run_verification(
            {"name": "f", "url": url, "api_root": values[0], "collection": INDICATORS_ID,
             "account": ""}, "session-key", build_client=env.build_client)
        assert result["api_root"] == srv.api_root_url


def test_describe_discovery_reports_final_base(env):
    with MockTaxiiServer(version="2.1", relative_api_roots=True,
                         redirects={"/old/deep/": "/taxii2/"}) as srv:
        lookup_run(env, lookup.API_ROOTS, url=srv.discovery_url)
        client = env.built[-1][2]
        info = client.describe_discovery(srv.url + "/old/deep/")
        assert info["is_discovery"] and info["base"] == srv.discovery_url
        assert info["url"] == srv.url + "/old/deep/"
        assert info["roots"] == [srv.api_root_url, srv.api_root2_url]
        assert info["default"] == srv.api_root_url


# --------------------------------------------------------------------------
# Edit must not silently lose a stored API root
# --------------------------------------------------------------------------

def _stored_feed(srv):
    stored = form_payload(srv, api_root=srv.api_root2_url)
    stored.pop("skip_verification")
    return stored


@pytest.mark.parametrize("blank", ["", None])
def test_edit_blanking_api_root_with_same_url_is_refused(feed_handler, basic_server, blank):
    stored = _stored_feed(basic_server)
    payload = dict(stored, api_root=blank, account="acct", skip_verification="1")
    handler = feed_handler.make("edit", payload, stored=stored)
    with pytest.raises(feed_handler.admin.ArgValidationException) as info:
        handler.handleEdit(conf_info())
    assert "API root was cleared" in str(info.value) and "(default)" in str(info.value)
    assert feed_handler.calls == [] and basic_server.requests == []


def test_edit_keeping_api_root_or_changing_url_is_accepted(feed_handler, basic_server):
    stored = _stored_feed(basic_server)
    # api_root not sent: completed from the stored stanza
    handler = feed_handler.make("edit", {"interval": "600", "skip_verification": "1"},
                                stored=stored)
    handler.handleEdit(conf_info())
    assert feed_handler.calls[-1][1]["api_root"] == basic_server.api_root2_url
    # new URL: the API root list belonged to the old URL, blank is expected
    payload = dict(stored, url=basic_server.url + "/taxii/", api_root="",
                   skip_verification="1")
    feed_handler.make("edit", payload, stored=stored).handleEdit(conf_info())
    assert feed_handler.calls[-1][1]["api_root"] == ""
    # a stored blank API root may stay blank
    stored["api_root"] = ""
    feed_handler.make("edit", dict(stored, skip_verification="1"),
                      stored=stored).handleEdit(conf_info())
    assert feed_handler.calls[-1][0] == "edit"
