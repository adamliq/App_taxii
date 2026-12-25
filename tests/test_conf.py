"""Static checks of the shipped .conf / dashboard / metadata files (no Splunk).

SPL cannot be executed here, so these tests pin the properties that broke in
a real deployment: null-safe filters, case handling for the KV store lookup,
per-feed de-duplication, risky-command flags, command permissions and token
escaping in dashboards.
"""

import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
PACKAGE = os.path.join(os.path.dirname(HERE), "licoryx_taxii", "package")


def read(*parts):
    with open(os.path.join(PACKAGE, *parts)) as handle:
        return handle.read()


def conf(*parts):
    """Minimal .conf parser: {stanza: {key: value}} (continuations joined)."""
    stanzas = {}
    current = stanzas.setdefault("__top__", {})
    for line in read(*parts).replace("\\\n", " ").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = re.match(r"^\[(.*)\]$", stripped)
        if match:
            current = stanzas.setdefault(match.group(1), {})
            continue
        key, _, value = stripped.partition("=")
        current[key.strip()] = value.strip()
    return stanzas


def build_lookup_search():
    return conf("default", "savedsearches.conf")["TAXII2 - Build Intel Lookup"]["search"]


def test_build_lookup_keeps_indicators_without_revoked():
    search = build_lookup_search()
    # `where NOT match(tostring(revoked), ...)` is NULL (dropped) when the
    # optional STIX property is absent.
    assert re.search(r'\| where isnull\(revoked\) OR NOT match\(lower\(tostring\(revoked\)\)',
                     search)


def test_build_lookup_dedups_per_feed():
    search = build_lookup_search()
    assert "| dedup threat_feed stix_id" in search
    assert not re.search(r"\| dedup stix_id\b", search)


def test_build_lookup_lowercases_case_insensitive_types_before_key():
    search = build_lookup_search()
    lower = search.index('lower(trim(value))')
    assert 'in(observable_type, "ip", "domain", "file_hash", "email")' in search
    assert lower < search.index("| dedup feed observable_type value")
    assert lower < search.index("_key=md5(")


def test_diagnostic_commands_are_risky():
    commands = conf("default", "commands.conf")
    for name in ("taxii2test", "taxii2discover", "taxii2collections", "taxii2fetch",
                 "taxii2reset"):
        assert commands[name].get("is_risky") == "true", name
    assert commands["taxii2feeds"].get("is_risky") is None


def test_default_meta_restricts_diagnostic_commands():
    meta = conf("metadata", "default.meta")
    assert meta[""]["access"] == "read : [ * ], write : [ admin, sc_admin ]"
    assert meta[""]["export"] == "system"
    for name in ("taxii2test", "taxii2discover", "taxii2collections", "taxii2fetch",
                 "taxii2reset"):
        stanza = meta["commands/" + name]
        assert stanza["access"].startswith("read : [ admin, sc_admin ]"), name
    assert "commands/taxii2feeds" not in meta


def test_default_meta_restricts_credentials_conf():
    # The credentials name the referenced storage/passwords entry (app, realm,
    # username) and the server it is sent to: admin / sc_admin only, also for
    # configs/conf-licoryx_taxii_account.
    meta = conf("metadata", "default.meta")
    stanza = meta["licoryx_taxii_account"]
    assert stanza["access"] == "read : [ admin, sc_admin ], write : [ admin, sc_admin ]"
    assert stanza["export"] == "system"


def test_troubleshooting_dashboard_escapes_the_feed_token():
    xml = read("default", "data", "ui", "views", "taxii2_troubleshooting.xml")
    queries = re.findall(r"<query>(.*?)</query>", xml, re.S)
    uses = [q for q in queries if "$feed" in q]
    assert len(uses) == 5
    for query in uses:
        assert "$feed$" not in query and '"$feed' not in query
        assert "feed=$feed|s$" in query
