"""Tests for taxii2_common.diagnostics (run_diagnostics and helpers).

All network tests run against the in-process MockTaxiiServer; clients use
``allow_http=True`` except in the TLS tests, which serve https with the
openssl-generated test PKI from ``conftest.tls_material``.
"""

import time

import pytest

from taxii2_common import diagnostics
from taxii2_common.client import TaxiiAuth, TaxiiClient, TaxiiError
from taxii2_common.diagnostics import (FAIL, PASS, ROW_FIELDS, SKIP, STEPS, WARN,
                                       compute_health, config_failure_rows, run_diagnostics)

from mock_taxii_server import INDICATORS_ID, RESTRICTED_ID, MockProxy, MockTaxiiServer

SECRET = "S3cr3t-Value-Never-Shown"


def _client(auth=None, version="auto", **kwargs):
    kwargs.setdefault("allow_http", True)
    kwargs.setdefault("sleep", lambda s: None)
    kwargs.setdefault("timeout", 5)
    return TaxiiClient(auth=auth, version=version, **kwargs)


def by_check(rows):
    return dict((r["check"], r) for r in rows)


def assert_well_formed(rows):
    """Common contract: 10 ordered rows, all fields, remediation on WARN/FAIL."""
    assert [(r["step"], r["check"]) for r in rows] == list(STEPS)
    for row in rows:
        assert tuple(row.keys()) == ROW_FIELDS
        assert row["status"] in (PASS, WARN, FAIL, SKIP)
        assert isinstance(row["duration_ms"], int) and row["duration_ms"] >= 0
        assert isinstance(row["detail"], str) and row["detail"]
        assert isinstance(row["remediation"], str)
        if row["status"] in (WARN, FAIL):
            assert row["remediation"].strip(), row


def assert_no_secret(rows, *secrets):
    for row in rows:
        text = " ".join(str(v) for v in row.values())
        for secret in secrets:
            assert secret not in text


# --------------------------------------------------------------------------
# Happy paths, TAXII 2.1 and 2.0
# --------------------------------------------------------------------------

@pytest.mark.parametrize("fixture", ["mock_server_21", "mock_server_20"])
def test_all_steps_pass_over_http(request, fixture):
    srv = request.getfixturevalue(fixture)
    rows = run_diagnostics(_client(), srv.discovery_url, collection="Indicators", sample=3,
                           checkpoint_state=None)
    assert_well_formed(rows)
    checks = by_check(rows)
    # http is only allowed for tests -> configuration WARN, TLS skipped.
    assert checks["configuration"]["status"] == WARN
    assert "http" in checks["configuration"]["detail"]
    assert checks["dns"]["status"] == PASS
    assert "127.0.0.1" in checks["dns"]["detail"]
    assert checks["tls"]["status"] == SKIP
    for name in ("discovery", "api_root", "authentication", "collections", "collection",
                 "objects"):
        assert checks[name]["status"] == PASS, checks[name]
    assert checks["checkpoint"]["status"] == SKIP  # ad hoc test
    assert "TAXII " + srv.version in checks["api_root"]["detail"]
    assert "3 object(s)" in checks["objects"]["detail"]
    assert "indicator=3" in checks["objects"]["detail"]
    assert INDICATORS_ID in checks["collection"]["detail"]
    assert "2 collection(s), 1 readable" in checks["collections"]["detail"]


def test_api_root_url_instead_of_discovery(mock_server_21):
    rows = run_diagnostics(_client(), mock_server_21.api_root_url, collection=INDICATORS_ID)
    checks = by_check(rows)
    assert checks["discovery"]["status"] == PASS
    assert "API root" in checks["discovery"]["detail"]
    assert checks["objects"]["status"] == PASS


def test_api_root_by_title(mock_server_21):
    rows = run_diagnostics(_client(), mock_server_21.discovery_url, api_root="Secondary Root",
                           collection="Indicators")
    checks = by_check(rows)
    assert checks["api_root"]["status"] == PASS
    assert "/api2/" in checks["api_root"]["detail"]
    # The secondary root has no collections.
    assert checks["collections"]["status"] == WARN
    assert checks["collection"]["status"] == FAIL
    assert checks["objects"]["status"] == SKIP


def test_forced_version_mismatch_warns(mock_server_21):
    # A 2.0-only client against a 2.1-only server: discovery gets 406.
    rows = run_diagnostics(_client(version="2.0"), mock_server_21.discovery_url,
                           collection="Indicators")
    assert_well_formed(rows)
    checks = by_check(rows)
    assert checks["discovery"]["status"] == FAIL
    assert "2.1" in checks["discovery"]["remediation"]
    assert checks["api_root"]["status"] == SKIP
    assert checks["authentication"]["status"] == SKIP


def test_both_versions_server_negotiates_21():
    with MockTaxiiServer(version="both") as srv:
        rows = run_diagnostics(_client(), srv.discovery_url, collection="Indicators")
    checks = by_check(rows)
    assert "negotiated TAXII 2.1" in checks["api_root"]["detail"]


# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------

def test_wrong_password_fails_authentication():
    with MockTaxiiServer(auth="basic", password="right") as srv:
        auth = TaxiiAuth("basic", username="user", password=SECRET)
        rows = run_diagnostics(_client(auth), srv.discovery_url, collection="Indicators",
                               account_name="acct1")
    assert_well_formed(rows)
    assert_no_secret(rows, SECRET)
    checks = by_check(rows)
    assert checks["configuration"]["status"] == WARN  # http only
    assert "account=acct1 auth_type=basic username=user" in checks["configuration"]["detail"]
    assert checks["discovery"]["status"] == FAIL
    assert "401" in checks["discovery"]["detail"]
    assert checks["authentication"]["status"] == FAIL
    assert "401" in checks["authentication"]["detail"]
    assert "Credentials" in checks["authentication"]["remediation"]
    for name in ("api_root", "collections", "collection", "objects"):
        assert checks[name]["status"] == SKIP


def test_wrong_referenced_splunk_secret_points_to_the_splunk_credential():
    """A rotated secret of an existing Splunk (ES) credential: the hint names the entry."""
    with MockTaxiiServer(auth="basic", password="right") as srv:
        auth = TaxiiAuth("basic", username="user", password=SECRET)
        auth.credential_source = "splunk"
        auth.splunk_reference = "search:es_taxii:user"
        rows = run_diagnostics(_client(auth), srv.discovery_url, collection="Indicators",
                               account_name="acct_es")
    assert_well_formed(rows)
    assert_no_secret(rows, SECRET)
    row = by_check(rows)["authentication"]
    assert row["status"] == FAIL
    assert "splunk_credential=search:es_taxii:user" in row["detail"]
    assert "Credential Management" in row["remediation"]
    assert "Re-enter the secret" not in row["remediation"]


def test_anonymous_against_protected_server():
    with MockTaxiiServer(auth="bearer") as srv:
        rows = run_diagnostics(_client(), srv.discovery_url, collection="Indicators")
    checks = by_check(rows)
    assert checks["authentication"]["status"] == FAIL
    assert "no credential" in checks["authentication"]["remediation"]


def test_403_reported_as_not_authorised():
    with MockTaxiiServer(always_status=403) as srv:
        rows = run_diagnostics(_client(), srv.discovery_url, collection="Indicators")
    checks = by_check(rows)
    assert checks["authentication"]["status"] == FAIL
    assert "403" in checks["authentication"]["detail"]
    assert "not authorised" in checks["authentication"]["remediation"]


@pytest.mark.parametrize("auth_type, kwargs", [
    ("bearer", {"api_key": SECRET}),
    ("api_key", {"api_key": SECRET, "api_key_header": "X-API-Key"}),
])
def test_token_auth_passes_and_hides_secret(auth_type, kwargs):
    with MockTaxiiServer(auth=auth_type, token=SECRET) as srv:
        rows = run_diagnostics(_client(TaxiiAuth(auth_type, **kwargs)), srv.discovery_url,
                               collection="Indicators", account_name="tok")
    assert_no_secret(rows, SECRET)
    checks = by_check(rows)
    assert checks["authentication"]["status"] == PASS
    assert "auth_type=" + auth_type in checks["authentication"]["detail"]
    assert checks["objects"]["status"] == PASS


def test_missing_credential_fields_fail_configuration(mock_server_21):
    auth = TaxiiAuth("basic", username="user")  # no password
    rows = run_diagnostics(_client(auth), mock_server_21.discovery_url,
                           collection="Indicators", account_name="incomplete")
    assert_well_formed(rows)
    checks = by_check(rows)
    assert checks["configuration"]["status"] == FAIL
    assert "password" in checks["configuration"]["detail"]
    assert "incomplete" in checks["configuration"]["remediation"]
    assert checks["dns"]["status"] == PASS  # network checks still run
    for name in ("discovery", "api_root", "authentication", "collections", "collection",
                 "objects"):
        assert checks[name]["status"] == SKIP
    assert mock_server_21.requests == []  # nothing was sent


# --------------------------------------------------------------------------
# Collections
# --------------------------------------------------------------------------

def test_wrong_collection_lists_available(mock_server_21):
    rows = run_diagnostics(_client(), mock_server_21.discovery_url, collection="Nope")
    assert_well_formed(rows)
    checks = by_check(rows)
    assert checks["collections"]["status"] == PASS
    assert checks["collection"]["status"] == FAIL
    assert "Indicators" in checks["collection"]["remediation"]
    assert "Restricted" in checks["collection"]["remediation"]
    assert checks["objects"]["status"] == SKIP


def test_restricted_collection_fails(mock_server_21):
    rows = run_diagnostics(_client(), mock_server_21.discovery_url, collection="Restricted")
    checks = by_check(rows)
    assert checks["collection"]["status"] == FAIL
    assert "can_read=false" in checks["collection"]["detail"]
    assert "read access" in checks["collection"]["remediation"]
    assert checks["objects"]["status"] == SKIP


def test_collection_by_alias_and_id(mock_server_20):
    for wanted in ("indicators-feed", INDICATORS_ID):
        rows = run_diagnostics(_client(), mock_server_20.discovery_url, collection=wanted)
        assert by_check(rows)["objects"]["status"] == PASS


def test_no_collection_configured(mock_server_21):
    rows = run_diagnostics(_client(), mock_server_21.discovery_url)
    assert_well_formed(rows)
    checks = by_check(rows)
    assert checks["configuration"]["status"] == WARN
    assert "no collection" in checks["configuration"]["detail"]
    assert checks["collections"]["status"] == PASS
    assert checks["collection"]["status"] == SKIP
    assert checks["objects"]["status"] == SKIP


def test_empty_collection_warns():
    with MockTaxiiServer(num_objects=0) as srv:
        rows = run_diagnostics(_client(), srv.discovery_url, collection="Indicators")
    checks = by_check(rows)
    assert checks["objects"]["status"] == WARN
    assert checks["objects"]["remediation"]


def test_objects_error_is_reported(mock_server_21):
    mock_server_21.fail_next(400, count=5, path_contains="/objects/")
    rows = run_diagnostics(_client(), mock_server_21.discovery_url, collection="Indicators")
    checks = by_check(rows)
    assert checks["collection"]["status"] == PASS
    assert checks["objects"]["status"] == FAIL
    assert "400" in checks["objects"]["detail"]


def test_sample_is_bounded(mock_server_21):
    rows = run_diagnostics(_client(), mock_server_21.discovery_url, collection="Indicators",
                           sample=0)
    assert "1 object(s)" in by_check(rows)["objects"]["detail"]


# --------------------------------------------------------------------------
# Network errors / configuration
# --------------------------------------------------------------------------

def test_https_required_without_allow_http(mock_server_21):
    rows = run_diagnostics(_client(allow_http=False), mock_server_21.discovery_url,
                           collection="Indicators")
    assert_well_formed(rows)
    checks = by_check(rows)
    assert checks["configuration"]["status"] == FAIL
    assert "https" in checks["configuration"]["remediation"]
    for _, name in STEPS[1:9]:
        assert checks[name]["status"] == SKIP


def test_missing_url():
    rows = run_diagnostics(_client(), "", collection="Indicators")
    assert_well_formed(rows)
    assert rows[0]["status"] == FAIL
    assert all(r["status"] == SKIP for r in rows[1:])


def test_dns_failure():
    rows = run_diagnostics(_client(), "http://no-such-host.invalid/taxii2/",
                           collection="Indicators")
    assert_well_formed(rows)
    checks = by_check(rows)
    assert checks["dns"]["status"] == FAIL
    assert "proxy" in checks["dns"]["remediation"]
    for name in ("tls", "discovery", "api_root", "authentication", "collections"):
        assert checks[name]["status"] == SKIP


def test_connection_refused_on_discovery():
    with MockTaxiiServer() as srv:
        url = srv.discovery_url
    rows = run_diagnostics(_client(max_retries=0), url, collection="Indicators")
    checks = by_check(rows)
    assert checks["dns"]["status"] == PASS
    assert checks["discovery"]["status"] == FAIL
    assert checks["discovery"]["remediation"]
    assert checks["authentication"]["status"] == SKIP


def test_unexpected_exception_does_not_escape(mock_server_21, monkeypatch):
    client = _client()

    def boom(*args, **kwargs):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(client, "list_collections", boom)
    rows = run_diagnostics(client, mock_server_21.discovery_url, collection="Indicators")
    assert_well_formed(rows)
    checks = by_check(rows)
    assert checks["collections"]["status"] == FAIL
    assert "RuntimeError" in checks["collections"]["detail"]
    assert checks["collection"]["status"] == SKIP


def test_bad_ca_bundle_fails_configuration(mock_server_21):
    auth = TaxiiAuth(ca_bundle_pem="-----BEGIN CERTIFICATE-----\nnot a cert\n"
                                   "-----END CERTIFICATE-----")
    rows = run_diagnostics(_client(auth), mock_server_21.discovery_url,
                           collection="Indicators")
    checks = by_check(rows)
    assert checks["configuration"]["status"] == FAIL
    assert "CA bundle" in checks["configuration"]["detail"]
    assert checks["discovery"]["status"] == SKIP


# --------------------------------------------------------------------------
# TLS
# --------------------------------------------------------------------------

def test_tls_pass_with_ca_bundle(tls_material):
    with MockTaxiiServer(ssl_context=tls_material.server_context()) as srv:
        client = _client(TaxiiAuth(ca_bundle_pem=tls_material.ca_pem), allow_http=False)
        rows = run_diagnostics(client, srv.discovery_url, collection="Indicators")
    assert_well_formed(rows)
    checks = by_check(rows)
    assert checks["configuration"]["status"] == PASS
    assert checks["tls"]["status"] == PASS, checks["tls"]
    detail = checks["tls"]["detail"]
    assert "TLS" in detail and "subject CN=127.0.0.1" in detail
    assert "issuer=licoryx_taxii Test ca" in detail and "days)" in detail
    assert checks["objects"]["status"] == PASS


def test_tls_untrusted_certificate(tls_material):
    with MockTaxiiServer(ssl_context=tls_material.server_context()) as srv:
        client = _client(TaxiiAuth(ca_bundle_pem=tls_material.other_ca_pem),
                         allow_http=False)
        rows = run_diagnostics(client, srv.discovery_url, collection="Indicators")
        assert srv.requests == []  # no HTTP request after the TLS failure
    assert_well_formed(rows)
    checks = by_check(rows)
    assert checks["tls"]["status"] == FAIL
    assert "CA bundle" in checks["tls"]["remediation"]
    for name in ("discovery", "api_root", "collections", "collection", "objects"):
        assert checks[name]["status"] == SKIP


def test_tls_expiry_warning(tls_material, monkeypatch):
    monkeypatch.setattr(diagnostics, "CERT_EXPIRY_WARN_DAYS", 365)
    with MockTaxiiServer(ssl_context=tls_material.server_context()) as srv:
        client = _client(TaxiiAuth(ca_bundle_pem=tls_material.ca_pem), allow_http=False)
        rows = run_diagnostics(client, srv.discovery_url, collection="Indicators")
    checks = by_check(rows)
    assert checks["tls"]["status"] == WARN
    assert "renew" in checks["tls"]["remediation"]
    assert checks["discovery"]["status"] == PASS


def test_mutual_tls(tls_material):
    ctx = tls_material.server_context(require_client_cert=True)
    with MockTaxiiServer(ssl_context=ctx) as srv:
        auth = TaxiiAuth(ca_bundle_pem=tls_material.ca_pem,
                         client_cert_pem=tls_material.client_cert_pem,
                         client_key_pem=tls_material.client_key_pem)
        rows = run_diagnostics(_client(auth, allow_http=False), srv.discovery_url,
                               collection="Indicators")
    assert_no_secret(rows, tls_material.client_key_pem.strip().splitlines()[1])
    checks = by_check(rows)
    assert "client_cert" in checks["configuration"]["detail"]
    assert checks["tls"]["status"] == PASS
    assert checks["objects"]["status"] == PASS


def test_proxy_marks_dns_and_tls_as_warn(tls_material):
    with MockTaxiiServer(ssl_context=tls_material.server_context()) as srv:
        with MockProxy(username="puser", password=SECRET) as proxy:
            client = _client(TaxiiAuth(ca_bundle_pem=tls_material.ca_pem), allow_http=False,
                             proxy_url=proxy.proxy_url())
            rows = run_diagnostics(client, srv.discovery_url, collection="Indicators")
            assert any(r["method"] == "CONNECT" for r in proxy.requests)
    assert_well_formed(rows)
    assert_no_secret(rows, SECRET)
    checks = by_check(rows)
    assert checks["dns"]["status"] == WARN
    assert "tested through proxy" in checks["dns"]["detail"].lower()
    assert checks["tls"]["status"] == WARN
    assert "tested through proxy" in checks["tls"]["detail"].lower()
    assert "proxy=http://***@127.0.0.1" in checks["configuration"]["detail"]
    for name in ("discovery", "api_root", "authentication", "collections", "collection",
                 "objects"):
        assert checks[name]["status"] == PASS, checks[name]


# --------------------------------------------------------------------------
# Checkpoint step
# --------------------------------------------------------------------------

def _state(**overrides):
    state = {"feed": "f", "api_root": None, "collection_id": INDICATORS_ID,
             "taxii_version": "2.1", "added_after": "2024-01-01T00:10:00.000Z",
             "next_token": None, "last_run": time.time() - 60,
             "last_success": time.time() - 60, "last_status": "success",
             "last_error": None, "last_hint": None, "objects_last_run": 5,
             "objects_total": 25, "pages_last_run": 1, "duration_ms_last_run": 12}
    state.update(overrides)
    return state


def test_checkpoint_states(mock_server_21):
    url = mock_server_21.discovery_url

    def check(state):
        rows = run_diagnostics(_client(), url, collection="Indicators",
                               checkpoint_state=state)
        assert_well_formed(rows)
        return by_check(rows)["checkpoint"]

    row = check(_state(api_root=mock_server_21.api_root_url))
    assert row["status"] == PASS
    assert "added_after=2024-01-01T00:10:00.000Z" in row["detail"]
    assert "objects_total=25" in row["detail"]

    assert check({})["status"] == WARN

    row = check(_state(last_status="error", last_error="HTTP 401 boom",
                       last_hint="Fix the credential"))
    assert row["status"] == FAIL
    assert "HTTP 401 boom" in row["detail"]
    assert row["remediation"] == "Fix the credential"

    row = check(_state(last_status="partial"))
    assert row["status"] == WARN and "max_objects_per_run" in row["remediation"]

    row = check(_state(collection_id=RESTRICTED_ID))
    assert row["status"] == WARN and "collection" in row["remediation"]


def test_checkpoint_step_runs_when_server_down():
    rows = run_diagnostics(_client(), "http://no-such-host.invalid/taxii2/",
                           checkpoint_state=_state(last_status="error", last_error="x",
                                                   last_hint="y"))
    assert by_check(rows)["checkpoint"]["status"] == FAIL


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def test_config_failure_rows():
    rows = config_failure_rows("Feed 'x' not found", "Configured feeds: a, b")
    assert_well_formed(rows)
    assert rows[0]["status"] == FAIL
    assert rows[0]["remediation"] == "Configured feeds: a, b"
    assert all(r["status"] == SKIP for r in rows[1:])


def test_compute_health():
    now = 1000000.0
    assert compute_health({}, 3600, now) == "never_run"
    assert compute_health(None, 3600, now) == "never_run"
    assert compute_health({"last_run": now, "last_status": "error",
                           "last_success": now}, 3600, now) == "error"
    assert compute_health({"last_run": now, "last_status": "success",
                           "last_success": now - 100}, 3600, now) == "ok"
    assert compute_health({"last_run": now, "last_status": "success",
                           "last_success": now - 3 * 3600 - 1}, "3600", now) == "stale"
    assert compute_health({"last_run": now, "last_status": "partial",
                           "last_success": None}, 3600, now) == "stale"
    # Cron intervals cannot be used for staleness.
    assert compute_health({"last_run": now, "last_status": "success",
                           "last_success": 1.0}, "0 * * * *", now) == "ok"


def test_value_helpers():
    assert diagnostics.to_bool("1") and diagnostics.to_bool("True")
    assert not diagnostics.to_bool("0") and not diagnostics.to_bool(None)
    assert diagnostics.to_int("12") == 12 and diagnostics.to_int("x", 3) == 3
    assert diagnostics.bool_str(True) == "true" and diagnostics.bool_str("f") == "false"
    assert diagnostics.format_epoch(0) == "1970-01-01T00:00:00Z"
    assert diagnostics.format_epoch(None) == ""
    assert diagnostics.split_list(" indicator, ,malware ") == ["indicator", "malware"]


def test_module_has_no_splunk_imports():
    import sys
    source = open(diagnostics.__file__).read()
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")) and not line.startswith(" "):
            assert "splunklib" not in stripped and "solnlib" not in stripped
            assert "import_declare_test" not in stripped
    assert "taxii2_common.diagnostics" in sys.modules


def test_taxii_error_hint_used_for_unknown_feed():
    err = TaxiiError("Feed 'x' not found", hint="Configured feeds: a")
    rows = config_failure_rows(err.message, err.hint)
    assert rows[0]["detail"] == "Feed 'x' not found"
