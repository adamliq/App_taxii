"""Shared constants and helpers for licoryx_taxii.

This package must stay importable without Splunk: do NOT import
``import_declare_test``, ``solnlib`` or ``splunklib`` at module level here.
Entry-point scripts in ``bin/`` import ``import_declare_test`` first, which puts
the vendored ``lib/`` directory on ``sys.path``.

The names below are the single source of truth for conf files, REST endpoints
and KV store collections; they must match ``globalConfig.json`` and the
generated UCC configuration (see docs/DESIGN.md).
"""

# Splunk app (folder) name.
APP_NAME = "licoryx_taxii"

# UCC ``meta.restRoot``: REST endpoints are /servicesNS/nobody/licoryx_taxii/licoryx_taxii_*.
REST_ROOT = "licoryx_taxii"

# UCC "account" tab (Configuration > Credentials) conf file.
ACCOUNT_CONF = "licoryx_taxii_account"

# UCC proxy + logging tabs conf file (stanzas "proxy", "logging").
SETTINGS_CONF = "licoryx_taxii_settings"

# inputs.conf scheme: taxii2_feed://<name>
INPUT_TYPE = "taxii2_feed"

# KV store collection holding per-feed checkpoint and health state
# (declared in default/collections.conf).
CHECKPOINT_COLLECTION = "licoryx_taxii_checkpoints"

# Sourcetype of indexed STIX objects.
SOURCETYPE = "taxii2:stix"

# HTTP User-Agent sent to TAXII servers.
USER_AGENT = "licoryx_taxii/1.0.0"

# Supported TAXII protocol versions.
TAXII_20 = "2.0"
TAXII_21 = "2.1"

# Realms under which UCC stores fields flagged ``"encrypted": true`` in
# storage/passwords (Splunk's built-in credential manager). Pass these to
# ``solnlib.conf_manager.ConfManager(session_key, APP_NAME, realm=...)`` so
# ``get_conf(name).get(stanza)`` returns decrypted values.
ACCOUNT_REALM = "__REST_CREDENTIAL__#{0}#configs/conf-{1}".format(APP_NAME, ACCOUNT_CONF)
SETTINGS_REALM = "__REST_CREDENTIAL__#{0}#configs/conf-{1}".format(APP_NAME, SETTINGS_CONF)

__all__ = [
    "APP_NAME",
    "REST_ROOT",
    "ACCOUNT_CONF",
    "SETTINGS_CONF",
    "INPUT_TYPE",
    "CHECKPOINT_COLLECTION",
    "SOURCETYPE",
    "USER_AGENT",
    "TAXII_20",
    "TAXII_21",
    "ACCOUNT_REALM",
    "SETTINGS_REALM",
]
