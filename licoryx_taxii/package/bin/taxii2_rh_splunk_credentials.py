"""REST endpoint ``licoryx_taxii_splunk_credentials`` (list only): existing
Splunk credentials (``storage/passwords`` entries) a Licoryx TAXII credential
can reference, for the "Existing Splunk credential" dropdown of
Configuration > Credentials.

Registered by UCC from ``globalConfig.json`` ``options.restHandlers``
(restmap.conf requires ``list_storage_passwords`` for GET; web.conf exposes
it to Splunk Web)::

    GET /<locale>/splunkd/__raw/servicesNS/nobody/licoryx_taxii/licoryx_taxii_splunk_credentials
        ?output_mode=json&count=-1

Each entry has ``label`` (``"username - realm (app)"``), ``value`` (the
reference stored in the credential's ``splunk_credential`` field,
``<app>:<realm>:<username>``, see :mod:`taxii2_common.splunk_secrets`),
``username``, ``realm``, ``app``, ``sharing`` and ``es``.  Enterprise
Security apps are listed first.

The handler checks the caller holds ``list_storage_passwords`` (also in
restmap.conf), then lists the entries the *caller* can see in every app with
``f=username&f=realm&f=eai:acl``, so splunkd does not even send the secret
values; any secret key is dropped anyway.  UCC-internal secrets, Licoryx
TAXII's own, Splunk-internal and private entries are left out
(:func:`taxii2_common.splunk_secrets.exclusion_reason`).  Nothing is logged
but counts.
"""

import import_declare_test  # noqa: F401 - puts the vendored lib/ on sys.path

import json

from splunk import admin

from taxii2_common import lookup, splunk_secrets
from taxii2_rh_lookup import _Forbidden, get_logger, require_capability

DENIED = ("Listing existing Splunk credentials requires the '{0}' capability. Ask an "
          "administrator, or store the secret in Licoryx TAXII instead.".format(
              lookup.REQUIRED_CAPABILITY))


def list_entries(session_key):
    """storage/passwords listing (JSON dict) as seen by ``session_key``."""
    import splunk.rest as splunk_rest  # available inside splunkd handlers

    _, content = splunk_rest.simpleRequest(
        splunk_secrets.LIST_PATH,
        sessionKey=session_key,
        raiseAllErrors=True,
        timeout=30,
    )
    if isinstance(content, bytes):
        content = content.decode("utf-8")
    return json.loads(content) if content else {}


class Taxii2SplunkCredentialsHandler(admin.MConfigHandler):
    """``list`` only."""

    def setup(self):
        return

    def handleList(self, confInfo):
        logger = get_logger()
        session_key = self.getSessionKey()
        require_capability(session_key, logger, denied=DENIED,
                           action="listing Splunk credentials")
        try:
            data = list_entries(session_key)
        except Exception as exc:  # noqa: BLE001 - status / class only
            status = getattr(exc, "statusCode", None) or getattr(exc, "status", None)
            logger.warning('action=list_splunk_credentials status=error http_status=%s '
                           'error="%s"', status or "", exc.__class__.__name__)
            if status in (401, 403):
                raise _Forbidden(DENIED)
            raise admin.InternalException(
                "Could not list the existing Splunk credentials ({0}).".format(
                    exc.__class__.__name__))
        choices = splunk_secrets.choices_from_listing(data)
        logger.info("action=list_splunk_credentials status=ok seen=%d listed=%d",
                    len((data or {}).get("entry") or []), len(choices))
        for choice in choices:
            item = confInfo[choice["name"]]
            for key, value in choice.items():
                if key != "name" and key not in splunk_secrets.SECRET_KEYS:
                    item[key] = value


if __name__ == "__main__":
    admin.init(Taxii2SplunkCredentialsHandler, admin.CONTEXT_APP_AND_USER)
