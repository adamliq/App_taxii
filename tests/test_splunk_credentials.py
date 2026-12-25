"""Credentials that reference an existing Splunk credential (storage/passwords),
e.g. one created in ES Credential Management (credential_source = splunk).

Covers the reference encoding and picker logic (taxii2_common.splunk_secrets),
run-time resolution in taxii2_common.config (stubbed storage/passwords, real
TAXII requests against the mock server), diagnostics, the picker REST handler
(taxii2_rh_splunk_credentials), the account REST handler (taxii2_rh_account),
globalConfig.json and the credential form hook (Node.js).  No Splunk needed.
"""

import collections
import importlib
import json
import os
import shutil
import subprocess
import sys
import types

import pytest

sys.modules.setdefault("import_declare_test", types.ModuleType("import_declare_test"))

from taxii2_common import ACCOUNT_CONF, APP_NAME, config, diagnostics  # noqa: E402
from taxii2_common import splunk_secrets as ss  # noqa: E402
from taxii2_common.client import TaxiiError  # noqa: E402

from mock_taxii_server import INDICATORS_ID, MockTaxiiServer  # noqa: E402
from test_config import splunk  # noqa: E402,F401 - fixture (fake solnlib ConfManager)
from test_lookup import _AdminError, _stub_admin  # noqa: E402

SECRET = "ES-Rotat3d-S3cret!"
HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.join(os.path.dirname(HERE), "licoryx_taxii")


# ---------------------------------------------------------------------------
# Reference encoding
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("app,realm,username,encoded", [
    ("search", "es_taxii", "taxii", "search:es_taxii:taxii"),
    ("SplunkEnterpriseSecuritySuite", "", "feed@vendor.example",
     "SplunkEnterpriseSecuritySuite::feed%40vendor.example"),
    ("search", "a:b", "c:d", "search:a%3Ab:c%3Ad"),
    ("DA-ESS-ThreatIntelligence", "x/y %", u"\u00fcser\\1",
     "DA-ESS-ThreatIntelligence:x%2Fy%20%25:%C3%BCser%5C1"),
])
def test_reference_roundtrip(app, realm, username, encoded):
    assert ss.encode_reference(app, realm, username) == encoded
    assert ss.parse_reference(encoded) == (app, realm, username)


@pytest.mark.parametrize("value", [
    "", "search", "search:realm", "search:r:u:x", "sea rch:r:u", "search:r:", "../x:r:u",
    "search:r:u%0A", "search:%ZZ:u", "search:r:%FF",
])
def test_invalid_references(value):
    with pytest.raises(ValueError) as info:
        ss.parse_reference(value)
    assert "Splunk credential" in str(info.value)


def test_encode_rejects_bad_app_and_blank_username():
    with pytest.raises(ValueError):
        ss.encode_reference("bad app", "r", "u")
    with pytest.raises(ValueError):
        ss.encode_reference("search", "r", "")


def test_entry_name_escapes_like_splunkd():
    # Names as splunkd 9.4 reports them (verified in the container).
    assert ss.entry_name("es_taxii", "taxii") == "es_taxii:taxii:"
    assert ss.entry_name("", "noreal") == ":noreal:"
    assert ss.entry_name("a:b", "c:d") == "a\\:b:c\\:d:"
    assert ss.entry_name("x/y", "u\\v") == "x/y:u\\\\v:"
    assert ss.entry_path("a:b", "c:d") == "a%5C%3Ab%3Ac%5C%3Ad%3A"
    assert ss.entry_path("x/y", "u\\v") == "x%2Fy%3Au%5C%5Cv%3A"


def test_normalise_source_defaults_to_local():
    for value in (None, "", "LOCAL", "local", "other", ["local"]):
        assert ss.normalise_source(value) == "local"
    assert ss.normalise_source(" Splunk ") == "splunk"
    assert ss.normalise_source(["splunk"]) == "splunk"


def test_exclusion_reasons():
    assert ss.exclusion_reason("search", "es_taxii", "taxii", "app") is None
    assert ss.exclusion_reason("search", "", "taxii", "global") is None
    assert "internal" in ss.exclusion_reason(
        "Splunk_TA_x", "__REST_CREDENTIAL__#Splunk_TA_x#configs/conf-x", "a``splunk_cred_sep``1")
    assert "Licoryx" in ss.exclusion_reason(APP_NAME, "r", "u")
    assert "splunk_secure_gateway" in ss.exclusion_reason("splunk_secure_gateway", "r", "u")
    assert "private" in ss.exclusion_reason("search", "r", "u", "user")
    assert ss.exclusion_reason("search", "r", "") is not None


def _entry(username, realm, app, sharing="app", **content):
    data = {"username": username, "realm": realm}
    data.update(content)
    name = ss.entry_name(realm, username)
    return {"name": name, "content": data, "acl": {"app": app, "sharing": sharing}}


LISTING = {"entry": [
    _entry("taxii", "es_taxii", "search", clear_password=SECRET, encr_password="$7$x"),
    _entry("ubaesuser", "uba", "SA-UEBA", "global"),
    _entry("feed", "", "SplunkEnterpriseSecuritySuite"),
    _entry("acct``splunk_cred_sep``1",
           "__REST_CREDENTIAL__#licoryx_taxii#configs/conf-licoryx_taxii_account", APP_NAME,
           "global"),
    _entry("x``splunk_cred_sep``1", "__REST_CREDENTIAL__#Splunk_TA_x#configs/conf-x",
           "Splunk_TA_x", "global"),
    _entry("own", "r", APP_NAME),
    _entry("ssg", "r", "splunk_secure_gateway"),
    _entry("mine", "r", "search", "user"),
    _entry("c:d", "a:b", "search"),
    {"name": "broken", "content": {"username": None}, "acl": {"app": "search"}},
    {"name": "noacl", "content": {"username": "u", "realm": "r"}},
]}


def test_choices_from_listing_filters_sorts_and_never_returns_secrets():
    choices = ss.choices_from_listing(LISTING)
    assert [c["value"] for c in choices] == [
        "SA-UEBA:uba:ubaesuser",
        "SplunkEnterpriseSecuritySuite::feed",
        "search:a%3Ab:c%3Ad",
        "search:es_taxii:taxii",
    ]
    assert [c["name"] for c in choices] == ["0000", "0001", "0002", "0003"]
    by_value = dict((c["value"], c) for c in choices)
    assert by_value["SplunkEnterpriseSecuritySuite::feed"]["label"] == (
        u"feed \u2014 (no realm) (SplunkEnterpriseSecuritySuite)")
    assert by_value["search:es_taxii:taxii"]["label"] == u"taxii \u2014 es_taxii (search)"
    assert by_value["SA-UEBA:uba:ubaesuser"]["es"] == "1"
    assert by_value["search:es_taxii:taxii"]["es"] == "0"
    assert by_value["SA-UEBA:uba:ubaesuser"]["sharing"] == "global"
    text = json.dumps(choices)
    assert SECRET not in text and "$7$" not in text and "password" not in text
    for choice in choices:
        assert ss.parse_reference(choice["value"]) == (
            choice["app"], choice["realm"], choice["username"])


def test_choices_tolerate_empty_listing():
    assert ss.choices_from_listing({}) == []
    assert ss.choices_from_listing(None) == []


# ---------------------------------------------------------------------------
# Run-time resolution (config)
# ---------------------------------------------------------------------------

class SecretStore(object):
    """Stub of GET servicesNS/nobody/<app>/storage/passwords/<name>."""

    def __init__(self):
        self.entries = {}   # (app, name) -> entry
        self.calls = []
        self.error = None

    def add(self, app, realm, username, password, sharing="app", acl_app=None):
        entry = _entry(username, realm, acl_app or app, sharing, clear_password=password,
                       encr_password="$7$encrypted", password="********")
        self.entries[(app, ss.entry_path(realm, username))] = entry

    def __call__(self, session_key, app, path):
        self.calls.append((session_key, app, path))
        if self.error is not None:
            raise self.error
        entry = self.entries.get((app, path))
        return {"entry": [entry]} if entry else None


@pytest.fixture
def store(monkeypatch):
    store = SecretStore()
    monkeypatch.setattr(config, "_fetch_storage_password", store)
    return store


def _account(**fields):
    data = {"server_url": "https://t.example/taxii2/", "auth_type": "basic",
            "credential_source": "splunk", "splunk_credential": "search:es_taxii:taxii",
            "username": "", "password": "", "api_key_header": "X-API-Key", "api_key": "",
            "client_cert_pem": "", "client_key_pem": "", "ca_bundle_pem": ""}
    data.update(fields)
    return data


def test_get_account_basic_reads_referenced_secret_each_time(splunk, store):  # noqa: F811
    store.add("search", "es_taxii", "taxii", SECRET)
    splunk.confs[ACCOUNT_CONF] = {"esref": _account(password="stale-local")}
    account = config.get_account("SESSION", "esref")
    assert account["credential_source"] == "splunk"
    assert account["password"] == SECRET and account["username"] == "taxii"
    assert account["splunk_ref"] == ("search", "es_taxii", "taxii")
    assert store.calls == [("SESSION", "search", "es_taxii%3Ataxii%3A")]
    # rotation in ES applies at the next use: nothing is cached
    store.add("search", "es_taxii", "taxii", "rotated")
    assert config.get_account("SESSION", "esref")["password"] == "rotated"
    assert len(store.calls) == 2


def test_get_account_own_username_overrides_referenced_one(splunk, store):  # noqa: F811
    store.add("search", "es_taxii", "taxii", SECRET)
    splunk.confs[ACCOUNT_CONF] = {"esref": _account(username="taxii_user")}
    account = config.get_account("S", "esref")
    assert account["username"] == "taxii_user" and account["password"] == SECRET


@pytest.mark.parametrize("auth_type", ["api_key", "bearer"])
def test_get_account_key_and_token_from_referenced_secret(splunk, store, auth_type):  # noqa: F811
    store.add("SplunkEnterpriseSecuritySuite", "", "vendor", SECRET)
    splunk.confs[ACCOUNT_CONF] = {"k": _account(
        auth_type=auth_type, splunk_credential="SplunkEnterpriseSecuritySuite::vendor",
        api_key="stale-local")}
    account = config.get_account("S", "k")
    assert account["api_key"] == SECRET and account["password"] is None
    auth = config.build_auth(account)
    assert auth.auth_type == auth_type and auth.api_key == SECRET
    assert auth.credential_source == "splunk"
    assert auth.splunk_reference == "SplunkEnterpriseSecuritySuite::vendor"


def test_get_account_without_resolving_or_auth_none_reads_nothing(splunk, store):  # noqa: F811
    splunk.confs[ACCOUNT_CONF] = {"esref": _account(password="stale"),
                                  "anon": _account(auth_type="none")}
    account = config.get_account("S", "esref", resolve_secret=False)
    assert account["password"] is None and account["server_url"]
    assert config.get_account("S", "anon")["password"] is None
    assert store.calls == []


def test_check_account_binding_does_not_read_the_secret(splunk, store):  # noqa: F811
    splunk.confs[ACCOUNT_CONF] = {"esref": _account()}
    config.check_account_binding("S", "https://t.example/taxii2/collections/", "esref",
                                 feeds_reader=lambda key: [])
    with pytest.raises(TaxiiError):
        config.check_account_binding("S", "https://other.example/taxii2/", "esref",
                                     feeds_reader=lambda key: [])
    assert store.calls == []


def test_local_credentials_unchanged(splunk, store):  # noqa: F811
    splunk.confs[ACCOUNT_CONF] = {"loc": _account(credential_source="", password="pw",
                                                  username="alice",
                                                  splunk_credential="search:r:u")}
    account = config.get_account("S", "loc")
    assert account["credential_source"] == "local"
    assert account["password"] == "pw" and account["username"] == "alice"
    assert "splunk_ref" not in account and store.calls == []


def test_missing_reference_is_a_clear_error(splunk, store):  # noqa: F811
    splunk.confs[ACCOUNT_CONF] = {"esref": _account(splunk_credential="")}
    with pytest.raises(TaxiiError) as info:
        config.get_account("S", "esref")
    assert "existing Splunk credential" in str(info.value)
    assert "select" in info.value.hint


def test_unresolvable_reference_errors_never_show_secrets(splunk, store):  # noqa: F811
    splunk.confs[ACCOUNT_CONF] = {"esref": _account()}
    with pytest.raises(TaxiiError) as info:
        config.get_account("S", "esref")
    message = str(info.value)
    assert message.startswith("The Splunk credential referenced by credential 'esref'")
    assert "not found or is not shared with Licoryx TAXII" in message
    assert "sharing is App or Global" in info.value.hint
    _assert_no_reference(info.value)

    # same name in the namespace, but owned by another app (global entry)
    store.add("search", "es_taxii", "taxii", SECRET, acl_app="other_app")
    with pytest.raises(TaxiiError) as info:
        config.get_account("S", "esref")
    assert "not found" in str(info.value)
    _assert_no_reference(info.value)

    store.add("search", "es_taxii", "taxii", "")
    with pytest.raises(TaxiiError) as info:
        config.get_account("S", "esref")
    assert "has no password" in str(info.value)
    _assert_no_reference(info.value)

    error = Exception("HTTP 403 Forbidden -- " + SECRET)
    error.status = 403
    store.error = error
    with pytest.raises(TaxiiError) as info:
        config.get_account("S", "esref")
    assert "permission denied (HTTP 403)" in str(info.value)
    assert "list_storage_passwords" in info.value.hint
    assert SECRET not in str(info.value) + info.value.hint
    _assert_no_reference(info.value)

    store.error = IOError("connection refused " + SECRET)
    with pytest.raises(TaxiiError) as info:
        config.get_account("S", "esref")
    assert "could not be read (OSError)" in str(info.value)
    assert SECRET not in str(info.value) + info.value.hint
    _assert_no_reference(info.value)


def _assert_no_reference(error):
    """Feed errors (readable by every role) never name the referenced entry."""
    text = str(error) + (error.hint or "")
    for fragment in ("es_taxii", "'taxii'", "'search'", "in app"):
        assert fragment not in text


def test_excluded_reference_is_refused_without_reading(splunk, store):  # noqa: F811
    splunk.confs[ACCOUNT_CONF] = {"own": _account(
        splunk_credential=ss.encode_reference(
            APP_NAME, "__REST_CREDENTIAL__#licoryx_taxii#configs/conf-licoryx_taxii_account",
            "other``splunk_cred_sep``1"))}
    with pytest.raises(TaxiiError) as info:
        config.get_account("S", "own")
    assert "cannot be used" in str(info.value)
    assert APP_NAME not in str(info.value) and "__REST_CREDENTIAL__" not in str(info.value)
    assert store.calls == []


def test_validate_account():
    assert config.validate_account({}) == []
    assert config.validate_account({"credential_source": "local", "auth_type": "none"}) == []
    assert config.validate_account(_account()) == []
    errors = config.validate_account(_account(splunk_credential=""))
    assert len(errors) == 1 and "No Splunk credential selected" in errors[0]
    errors = config.validate_account(_account(auth_type="none"))
    assert len(errors) == 1 and "uses no secret" in errors[0]
    errors = config.validate_account(_account(splunk_credential="search:r:u%0A"))
    assert "not a valid reference" in errors[0]
    errors = config.validate_account(_account(splunk_credential="splunk_secure_gateway:r:u"))
    assert "cannot be used" in errors[0]


# ---------------------------------------------------------------------------
# End to end against the mock TAXII server
# ---------------------------------------------------------------------------

def _feed(srv, account="esref"):
    return {"name": "f", "url": srv.discovery_url, "account": account, "collection": INDICATORS_ID,
            "taxii_version": "auto", "timeout": "10", "use_proxy": "0"}


def test_referenced_basic_secret_authenticates(splunk, store):  # noqa: F811
    with MockTaxiiServer(version="2.1", auth="basic", username="taxii",
                         password=SECRET) as srv:
        store.add("search", "es_taxii", "taxii", SECRET)
        splunk.confs[ACCOUNT_CONF] = {"esref": _account(server_url=srv.discovery_url)}
        client = config.build_client("S", _feed(srv), allow_http=True, max_retries=0)
        root = client.resolve_api_root(srv.discovery_url, None)
        assert client.resolve_collection(root, INDICATORS_ID)["id"] == INDICATORS_ID

        rows = diagnostics.run_diagnostics(client, srv.discovery_url,
                                           collection=INDICATORS_ID, account_name="esref")
        assert rows[0]["status"] in ("PASS", "WARN")  # WARN: the mock speaks http
        assert "credential_source=splunk splunk_credential=search:es_taxii:taxii" in (
            rows[0]["detail"])
        assert "username=taxii" in rows[0]["detail"]
        assert SECRET not in json.dumps(rows)

        # rotated in ES but not on the server: rejected at the next use
        store.add("search", "es_taxii", "taxii", "wrong")
        client = config.build_client("S", _feed(srv), allow_http=True, max_retries=0)
        with pytest.raises(TaxiiError) as info:
            client.resolve_api_root(srv.discovery_url, None)
        assert info.value.status == 401


def test_referenced_bearer_secret_authenticates(splunk, store):  # noqa: F811
    with MockTaxiiServer(version="2.1", auth="bearer", token=SECRET) as srv:
        store.add("search", "", "vendor_token", SECRET, sharing="global")
        splunk.confs[ACCOUNT_CONF] = {"tok": _account(
            server_url=srv.discovery_url, auth_type="bearer",
            splunk_credential="search::vendor_token")}
        client = config.build_client("S", _feed(srv, "tok"), allow_http=True, max_retries=0)
        root = client.resolve_api_root(srv.discovery_url, None)
        assert root


def test_unresolvable_reference_fails_diagnostics_configuration(splunk, store):  # noqa: F811
    splunk.confs[ACCOUNT_CONF] = {"esref": _account()}
    with pytest.raises(TaxiiError) as info:
        config.build_client("S", {"url": "https://t.example/taxii2/", "account": "esref"})
    rows = diagnostics.config_failure_rows(info.value.message, info.value.hint)
    assert rows[0]["status"] == "FAIL" and "not found" in rows[0]["detail"]
    assert "Configuration > Credentials" in rows[0]["remediation"]


# ---------------------------------------------------------------------------
# REST handlers
# ---------------------------------------------------------------------------

@pytest.fixture
def rest(monkeypatch):
    """Stub splunk.admin / splunk.rest; storage/passwords listing from LISTING."""
    splunk_mod = types.ModuleType("splunk")
    admin = _stub_admin()
    rest_mod = types.ModuleType("splunk.rest")
    state = {"capabilities": ["list_storage_passwords"], "paths": [], "listing": LISTING,
             "list_error": None}

    def simple_request(path, sessionKey=None, getargs=None, **kwargs):
        assert sessionKey == "session-key"
        state["paths"].append(path)
        if path == "/services/authentication/current-context":
            return None, json.dumps({"entry": [{"content": {
                "capabilities": state["capabilities"]}}]}).encode()
        assert path == ss.LIST_PATH
        if state["list_error"] is not None:
            raise state["list_error"]
        return None, json.dumps(state["listing"]).encode()

    rest_mod.simpleRequest = simple_request
    splunk_mod.admin, splunk_mod.rest = admin, rest_mod
    monkeypatch.setitem(sys.modules, "splunk", splunk_mod)
    monkeypatch.setitem(sys.modules, "splunk.admin", admin)
    monkeypatch.setitem(sys.modules, "splunk.rest", rest_mod)
    for name in ("taxii2_rh_lookup", "taxii2_rh_splunk_credentials", "taxii2_rh_account",
                 "splunktaucclib.rest_handler.admin_external"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    return types.SimpleNamespace(admin=admin, state=state)


def _list_handler(module):
    cls = module.Taxii2SplunkCredentialsHandler
    handler = cls.__new__(cls)
    handler.requestedAction = "list"
    handler.callerArgs = types.SimpleNamespace(id=None, data={})
    handler.getSessionKey = lambda: "session-key"
    return handler


def test_picker_handler_lists_references_without_secrets(rest):
    module = importlib.import_module("taxii2_rh_splunk_credentials")
    info = collections.defaultdict(dict)
    _list_handler(module).handleList(info)
    assert sorted(info) == ["0000", "0001", "0002", "0003"]
    assert info["0003"]["value"] == "search:es_taxii:taxii"
    assert info["0003"]["label"] == u"taxii \u2014 es_taxii (search)"
    assert "name" not in info["0000"]
    text = json.dumps(info)
    assert SECRET not in text and "clear_password" not in text and "$7$" not in text
    assert rest.state["paths"][-1] == ss.LIST_PATH
    assert "f=username" in ss.LIST_PATH and "search=" not in ss.LIST_PATH


def test_picker_handler_requires_capability(rest):
    module = importlib.import_module("taxii2_rh_splunk_credentials")
    rest.state["capabilities"] = ["search"]
    with pytest.raises(_AdminError) as info:
        _list_handler(module).handleList(collections.defaultdict(dict))
    assert "list_storage_passwords" in str(info.value)
    assert ss.LIST_PATH not in rest.state["paths"]


def test_picker_handler_reports_listing_errors(rest):
    module = importlib.import_module("taxii2_rh_splunk_credentials")
    error = Exception("denied " + SECRET)
    error.statusCode = 403
    rest.state["list_error"] = error
    with pytest.raises(_AdminError) as info:
        _list_handler(module).handleList(collections.defaultdict(dict))
    assert "list_storage_passwords" in str(info.value) and SECRET not in str(info.value)
    rest.state["list_error"] = IOError("boom")
    with pytest.raises(rest.admin.InternalException):
        _list_handler(module).handleList(collections.defaultdict(dict))


@pytest.fixture
def account_handler(rest, monkeypatch, store):
    module = importlib.import_module("taxii2_rh_account")
    base = module.AdminExternalHandler
    calls = []
    monkeypatch.setattr(base, "handleCreate", lambda self, ci: calls.append(
        ("create", dict(self.payload))))
    monkeypatch.setattr(base, "handleEdit", lambda self, ci: calls.append(
        ("edit", dict(self.payload))))
    monkeypatch.setattr(base, "handleList", lambda self, ci: calls.append(("list", None)))
    monkeypatch.setattr(base, "handleRemove", lambda self, ci: calls.append(("remove", None)))

    def make(payload, stored=None, name="esref"):
        handler = module.Taxii2AccountHandler.__new__(module.Taxii2AccountHandler)
        handler.payload = dict(payload)
        handler.callerArgs = types.SimpleNamespace(id=name, data={})
        handler.getSessionKey = lambda: "session-key"
        entity = types.SimpleNamespace(content=dict(stored or {}))
        handler.handler = types.SimpleNamespace(get=lambda n: iter([entity]))
        return handler

    return types.SimpleNamespace(make=make, calls=calls, admin=rest.admin, store=store,
                                 state=rest.state)


@pytest.mark.parametrize("action", ["handleList", "handleCreate", "handleEdit",
                                    "handleRemove"])
def test_account_handler_requires_capability(account_handler, action):
    # The credentials (server URL, referenced app / realm / username) are only
    # for holders of list_storage_passwords: refused on purpose, before any work.
    account_handler.state["capabilities"] = ["search"]
    with pytest.raises(_AdminError) as info:
        getattr(account_handler.make(_form()), action)({})
    assert "list_storage_passwords" in str(info.value)
    assert account_handler.calls == [] and account_handler.store.calls == []


def test_account_handler_list_and_remove_with_capability(account_handler):
    account_handler.make({}).handleList({})
    account_handler.make({}).handleRemove({})
    assert account_handler.calls == [("list", None), ("remove", None)]


def _form(**fields):
    data = {"server_url": "https://t.example/taxii2/", "auth_type": "basic",
            "credential_source": "splunk", "splunk_credential": "search:es_taxii:taxii",
            "username": "", "password": "", "api_key_header": "X-API-Key", "api_key": ""}
    data.update(fields)
    return data


def test_account_create_with_reference_is_checked_and_clears_local_secrets(account_handler):
    account_handler.store.add("search", "es_taxii", "taxii", SECRET)
    account_handler.make(_form(password="leftover", api_key="leftover")).handleCreate({})
    action, saved = account_handler.calls[-1]
    assert action == "create"
    assert saved["password"] == "" and saved["api_key"] == ""
    assert saved["credential_source"] == "splunk"
    assert saved["splunk_credential"] == "search:es_taxii:taxii"
    assert account_handler.store.calls == [("session-key", "search", "es_taxii%3Ataxii%3A")]
    assert SECRET not in json.dumps(saved)


def test_account_create_refused_when_reference_cannot_be_read(account_handler):
    with pytest.raises(account_handler.admin.ArgValidationException) as info:
        account_handler.make(_form()).handleCreate({})
    text = str(info.value)
    assert text.startswith("Could not use the existing Splunk credential")
    assert "not found or is not shared" in text
    assert account_handler.calls == []


@pytest.mark.parametrize("fields,fragment", [
    ({"splunk_credential": ""}, "No Splunk credential selected"),
    ({"splunk_credential": "nonsense"}, "not a valid reference"),
    ({"auth_type": "none"}, "uses no secret"),
])
def test_account_create_refused_for_invalid_reference(account_handler, fields, fragment):
    with pytest.raises(account_handler.admin.ArgValidationException) as info:
        account_handler.make(_form(**fields)).handleCreate({})
    assert fragment in str(info.value)
    assert account_handler.store.calls == [] and account_handler.calls == []


def test_account_local_create_unchanged_and_reference_cleared(account_handler):
    account_handler.make(_form(credential_source="local", password="pw",
                               splunk_credential="search:es_taxii:taxii")).handleCreate({})
    _, saved = account_handler.calls[-1]
    assert saved["password"] == "pw" and saved["splunk_credential"] == ""
    assert saved["credential_source"] == "local"
    account_handler.make({"server_url": "https://t.example/", "auth_type": "basic",
                          "username": "u", "password": "pw"}).handleCreate({})
    _, saved = account_handler.calls[-1]
    assert saved["credential_source"] == "local" and "splunk_credential" not in saved
    assert account_handler.store.calls == []


def test_account_partial_edit_uses_stored_values(account_handler):
    account_handler.store.add("search", "es_taxii", "taxii", SECRET)
    stored = _form()
    # a REST edit that only changes the server URL is checked on the merged credential
    account_handler.make({"server_url": "https://t2.example/"}, stored=stored).handleEdit({})
    _, saved = account_handler.calls[-1]
    assert saved["server_url"] == "https://t2.example/"
    assert saved["password"] == "" and saved["credential_source"] == "splunk"
    # switching an existing local credential to a reference without choosing one
    with pytest.raises(account_handler.admin.ArgValidationException):
        account_handler.make({"credential_source": "splunk"},
                             stored=_form(credential_source="local", splunk_credential="")
                             ).handleEdit({})
    # enable / disable toggles are not checked
    account_handler.make({"disabled": "1"}, stored=_form(splunk_credential="")).handleEdit({})
    assert account_handler.calls[-1] == ("edit", {"disabled": "1"})


# ---------------------------------------------------------------------------
# globalConfig.json
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def global_config():
    with open(os.path.join(PKG, "globalConfig.json")) as handle:
        return json.load(handle)


def _account_tab(global_config):
    return [t for t in global_config["pages"]["configuration"]["tabs"]
            if t.get("name") == "account"][0]


def test_global_config_account_tab(global_config):
    import re
    tab = _account_tab(global_config)
    assert tab["restHandlerModule"] == "taxii2_rh_account"
    assert tab["restHandlerClass"] == "Taxii2AccountHandler"
    assert tab["hook"] == {"src": "account_form_hook", "type": "external"}
    fields = [e["field"] for e in tab["entity"]]
    # credential_source rules must be applied after auth_type's on load
    assert fields.index("credential_source") > fields.index("auth_type")
    assert fields.index("credential_source") > fields.index("api_key")
    entities = dict((e["field"], e) for e in tab["entity"])
    source = entities["credential_source"]
    assert source["defaultValue"] == "local"
    assert [o["value"] for o in source["options"]["autoCompleteFields"]] == ["local", "splunk"]
    ref = entities["splunk_credential"]
    assert ref["options"]["endpointUrl"] == "licoryx_taxii_splunk_credentials"
    assert not ref.get("encrypted")
    assert entities["server_url"]["required"] is True
    pattern = re.compile([v for v in ref["validators"] if v["type"] == "regex"][0]["pattern"])
    for choice in ss.choices_from_listing(LISTING):
        assert pattern.match(choice["value"])
    assert pattern.match("")
    assert not pattern.match("search:r")
    assert not pattern.match("search:r:u x")
    for name in ("credential_source", "splunk_credential"):
        assert name in config.ACCOUNT_FIELDS
        assert name in tab["groups"][0]["fields"]


def test_global_config_picker_endpoint(global_config):
    handlers = dict((h["endpoint"], h) for h in global_config["options"]["restHandlers"])
    picker = handlers["licoryx_taxii_splunk_credentials"]
    assert picker["capabilities"] == {"get": "list_storage_passwords"}
    assert picker["registerHandler"] == {"file": "taxii2_rh_splunk_credentials.py",
                                         "actions": ["list"]}
    assert os.path.exists(os.path.join(PKG, "package", "bin", "taxii2_rh_splunk_credentials.py"))


# ---------------------------------------------------------------------------
# Credential form hook (Node.js)
# ---------------------------------------------------------------------------

HOOK = os.path.join(PKG, "package", "appserver", "static", "js", "build", "custom",
                    "account_form_hook.js")

# Models UCC 6.x: on a change only the changed field's modifyFieldsOnValue
# rules are applied (here: credential_source's "splunk" rule), then onChange.
HARNESS = r"""
const src = require('fs').readFileSync(process.argv[1], 'utf8')
    .replace(/export default AccountFormHook;\s*$/, 'module.exports = AccountFormHook;')
    .replace(/export function /g, 'function ');
const m = { exports: {} };
new Function('module', 'exports', src)(m, m.exports);
const Hook = m.exports;
const field = (value, display) => ({ value, display, error: false });
let state = { data: {
    name: field('a', true), server_url: field('https://h/', true),
    credential_source: field(null, true), splunk_credential: field('', false),
    auth_type: field('basic', true), username: field('u', true), password: field('', true),
    api_key_header: field('X-API-Key', false), api_key: field('', false),
}};
const util = { setState: (fn) => { state = fn(state); } };
const hook = new Hook({}, 'account', state, 'edit', util);
function change(name, value) {
    state = { ...state, data: { ...state.data, [name]: { ...state.data[name], value } } };
    if (name === 'credential_source' && value === 'splunk') {
        ['password', 'api_key'].forEach((f) => {
            state.data[f] = { ...state.data[f], display: false };
        });
        state.data.splunk_credential = { ...state.data.splunk_credential, display: true };
    }
    if (name === 'auth_type' && value === 'basic') {
        state.data.password = { ...state.data.password, display: true,
            modifiedEntitiesData: { required: true } };
    }
    hook.onChange(name, value, state);
}
const snap = () => {
    const out = {};
    ['credential_source', 'username', 'password', 'api_key_header', 'api_key',
     'splunk_credential'].forEach((f) => {
        const d = state.data[f];
        out[f] = { display: d.display, required: (d.modifiedEntitiesData || {}).required,
                   value: d.value, help: (d.modifiedEntitiesData || {}).help };
    });
    return out;
};
const out = {};
hook.onEditLoad(); out.load = snap();
change('credential_source', 'splunk'); out.splunk = snap();
change('auth_type', 'bearer'); out.splunk_bearer = snap();
change('auth_type', 'basic'); out.splunk_basic = snap();
change('auth_type', 'api_key'); out.splunk_api_key = snap();
change('credential_source', 'local'); out.local_api_key = snap();
change('auth_type', 'basic'); out.local_basic = snap();
console.log(JSON.stringify(out));
"""


@pytest.fixture(scope="module")
def hook_trace():
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    out = subprocess.check_output([node, "-e", HARNESS, HOOK], timeout=60)
    return json.loads(out.decode("utf-8"))


def _shown(snap):
    return sorted(f for f, v in snap.items() if v["display"] and f != "credential_source")


def test_hook_legacy_credential_defaults_to_local(hook_trace):
    load = hook_trace["load"]
    assert load["credential_source"]["value"] == "local"
    assert _shown(load) == ["password", "username"]
    assert load["password"]["required"] is True and load["username"]["required"] is True


def test_hook_splunk_source_hides_local_secrets_for_every_auth_type(hook_trace):
    assert _shown(hook_trace["splunk"]) == ["splunk_credential", "username"]
    assert hook_trace["splunk"]["username"]["required"] is False
    assert "Leave blank" in hook_trace["splunk"]["username"]["help"]
    assert hook_trace["splunk"]["splunk_credential"]["required"] is True
    assert _shown(hook_trace["splunk_bearer"]) == ["splunk_credential"]
    # UCC's auth_type rule re-showed the password: the hook hides it again
    assert _shown(hook_trace["splunk_basic"]) == ["splunk_credential", "username"]
    assert hook_trace["splunk_basic"]["password"]["required"] is False
    assert _shown(hook_trace["splunk_api_key"]) == ["api_key_header", "splunk_credential"]


def test_hook_back_to_local_shows_the_secret_fields_again(hook_trace):
    assert _shown(hook_trace["local_api_key"]) == ["api_key", "api_key_header"]
    assert hook_trace["local_api_key"]["api_key"]["required"] is True
    assert hook_trace["local_api_key"]["splunk_credential"]["required"] is False
    assert _shown(hook_trace["local_basic"]) == ["password", "username"]
    assert hook_trace["local_basic"]["username"]["help"].startswith("TAXII user name")
