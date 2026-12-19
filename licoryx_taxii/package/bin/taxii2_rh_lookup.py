"""Shared base of the read-only lookup endpoints used by the feed form.

``bin/taxii2_rh_api_roots.py`` (``licoryx_taxii_api_roots``) and
``bin/taxii2_rh_collections.py`` (``licoryx_taxii_collections``) are
``admin_external`` EAI handlers registered by UCC from
``globalConfig.json`` ``options.restHandlers`` (restmap.conf + web.conf are
generated).  The UCC Inputs form calls them through Splunk Web::

    GET /<locale>/splunkd/__raw/servicesNS/nobody/licoryx_taxii/licoryx_taxii_api_roots
        ?output_mode=json&count=-1&url=...&account=...&taxii_version=...&use_proxy=...
    GET .../licoryx_taxii_collections?...&api_root=...

and shows ``entry[].content.label`` while storing ``entry[].content.value``.

Each request: checks the caller holds ``list_storage_passwords`` (the
handler decrypts the selected credential and makes outbound requests with
it; restmap.conf requires it too), builds a TAXII client with a short
timeout and no retries, and returns the choices.  Failures are reported as
HTTP 400 with the TAXII error and hint (the form shows them as a toast; the
field still accepts a typed value).  Secrets are never returned or logged.
"""

import import_declare_test  # noqa: F401 - puts the vendored lib/ on sys.path

import json
import logging

from splunk import admin

from taxii2_common import lookup
from taxii2_common.client import TaxiiError, redact_url

LOGGER_NAME = "licoryx_taxii_rest"

# splunk.admin has no dedicated "forbidden" exception in every release.
_Forbidden = getattr(admin, "PermissionsException", admin.ArgValidationException)


def get_logger():
    """Logger writing ``$SPLUNK_HOME/var/log/splunk/licoryx_taxii_rest.log``."""
    try:
        from solnlib import log

        return log.Logs().get_logger(LOGGER_NAME)
    except Exception:  # noqa: BLE001
        return logging.getLogger(LOGGER_NAME)


def caller_capabilities(session_key):
    """Capabilities of the user whose session called the handler."""
    import splunk.rest as splunk_rest  # available inside splunkd handlers

    _, content = splunk_rest.simpleRequest(
        "/services/authentication/current-context",
        sessionKey=session_key,
        getargs={"output_mode": "json"},
        raiseAllErrors=True,
        timeout=30,
    )
    if isinstance(content, bytes):
        content = content.decode("utf-8")
    return lookup.capabilities_from_context(json.loads(content))


LOOKUP_DENIED = (
    "Listing TAXII API roots and collections requires the '{0}' capability "
    "(it uses a stored credential). Type the value instead, or ask an "
    "administrator.".format(lookup.REQUIRED_CAPABILITY))


def require_capability(session_key, logger, denied=LOOKUP_DENIED, action="the lookup"):
    """Fail closed unless the caller holds ``list_storage_passwords``."""
    try:
        capabilities = caller_capabilities(session_key)
    except Exception as exc:  # noqa: BLE001
        logger.error("action=capability_check status=error error=\"%s\"",
                     exc.__class__.__name__)
        raise _Forbidden(
            "Could not determine your capabilities; {0} was refused.".format(action))
    if not lookup.has_capability(capabilities):
        raise _Forbidden(denied)


class LookupHandler(admin.MConfigHandler):
    """``list`` only.  Subclasses set ``KIND`` and ``WHAT``."""

    KIND = None
    WHAT = None

    def setup(self):
        if self.requestedAction == admin.ACTION_LIST:
            for arg in lookup.LOOKUP_ARGS:
                self.supportedArgs.addOptArg(arg)

    def handleList(self, confInfo):
        logger = get_logger()
        session_key = self.getSessionKey()
        require_capability(session_key, logger)
        raw = dict((k, v) for k, v in (self.callerArgs.data or {}).items()
                   if k in lookup.LOOKUP_ARGS)
        url = redact_url(lookup._clean(raw.get("url")))
        try:
            entries = lookup.run_lookup(self.KIND, raw, session_key, logger=logger)
        except ValueError as exc:
            raise admin.ArgValidationException(str(exc))
        except TaxiiError as exc:
            logger.warning(
                'action=lookup kind=%s url=%s status=error http_status=%s error="%s"',
                self.KIND, url, exc.status or "", exc.message)
            raise admin.ArgValidationException(
                lookup.error_text(exc, prefix="Could not list {0}".format(self.WHAT))
                + " You can still type the value.")
        except Exception as exc:  # noqa: BLE001 - class name only (may hold secrets)
            logger.error('action=lookup kind=%s url=%s status=error error="%s"',
                         self.KIND, url, exc.__class__.__name__)
            raise admin.InternalException(
                "Could not list {0}: unexpected error ({1}). You can still type the "
                "value.".format(self.WHAT, exc.__class__.__name__))
        logger.info("action=lookup kind=%s url=%s status=ok entries=%d",
                    self.KIND, url, len(entries))
        for entry in entries:
            item = confInfo[entry["name"]]
            for key, value in entry.items():
                if key != "name":
                    item[key] = value


def main(handler_class):
    admin.init(handler_class, admin.CONTEXT_APP_AND_USER)
