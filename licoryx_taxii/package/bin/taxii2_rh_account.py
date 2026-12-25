"""REST handler class of Configuration > Credentials (the UCC ``account`` tab).

``globalConfig.json`` sets ``restHandlerModule: taxii2_rh_account`` and
``restHandlerClass: Taxii2AccountHandler`` on the ``account`` tab, so the
UCC-generated ``bin/licoryx_taxii_rh_account.py`` (endpoint
``licoryx_taxii_account``) uses this class instead of the stock
``AdminExternalHandler``.

On create and edit the handler looks at where the credential's secret comes
from (``credential_source``, stored values merged with the request so that a
partial REST edit is judged on the complete credential):

* ``local`` (default, also when the field is missing): unchanged behaviour;
  a leftover ``splunk_credential`` reference is cleared.
* ``splunk`` (an existing Splunk credential, e.g. from ES Credential
  Management): ``splunk_credential`` is required and must be a valid
  reference (:func:`taxii2_common.config.validate_account`), the auth type
  must use a secret, and the referenced entry must be readable *now* with
  the caller's session (the secret is read and discarded, never stored or
  returned); otherwise the save is refused with HTTP 400 and a message
  saying what to fix.  Any secret stored by Licoryx TAXII in ``password`` or
  ``api_key`` is deleted from storage/passwords (it would be ignored and
  could confuse a later switch back to ``local``).  Client certificate, key
  and CA bundle stay local fields.

Every action (list, create, edit, remove) requires ``list_storage_passwords``
(checked in code, fail closed): a credential names the server its secret is
sent to and, for ``credential_source = splunk``, the app / realm / username of
the referenced storage/passwords entry, which must not be shown to roles that
cannot list the credential store.  ``metadata/default.meta`` also limits read
access to ``licoryx_taxii_account.conf`` to admin / sc_admin, which closes
``configs/conf-licoryx_taxii_account`` as well.
"""

import import_declare_test  # noqa: F401 - puts the vendored lib/ on sys.path

from splunk import admin
from splunktaucclib.rest_handler.admin_external import AdminExternalHandler

from taxii2_common import config, lookup, splunk_secrets
from taxii2_common.client import TaxiiError
from taxii2_rh_lookup import get_logger, require_capability

DENIED = ("Reading or changing Licoryx TAXII credentials requires the '{0}' "
          "capability. Ask an administrator.".format(lookup.REQUIRED_CAPABILITY))


class Taxii2AccountHandler(AdminExternalHandler):
    """UCC account handler that checks references to existing Splunk credentials."""

    def _require_capability(self):
        require_capability(self.getSessionKey(), get_logger(), denied=DENIED,
                           action="the credential request")

    def handleList(self, confInfo):
        self._require_capability()
        return AdminExternalHandler.handleList(self, confInfo)

    def handleRemove(self, confInfo):
        self._require_capability()
        return AdminExternalHandler.handleRemove(self, confInfo)

    def handleCreate(self, confInfo):
        self._require_capability()
        self._prepare(stored={})
        return AdminExternalHandler.handleCreate(self, confInfo)

    def handleEdit(self, confInfo):
        self._require_capability()
        if (self.payload or {}).get("disabled") is None:  # not an enable/disable toggle
            self._prepare(stored=self._stored())
        return AdminExternalHandler.handleEdit(self, confInfo)

    # ------------------------------------------------------------------ helpers

    def _stored(self):
        """Stored (masked) settings of the credential being edited ({} when unreadable)."""
        try:
            for entity in self.handler.get(self.callerArgs.id):
                return dict(entity.content or {})
        except Exception:  # noqa: BLE001 - the update reports a missing credential itself
            pass
        return {}

    def _prepare(self, stored):
        payload = self.payload
        if payload is None:
            return
        merged = dict(stored)
        merged.update(dict((k, v) for k, v in payload.items() if v is not None))
        name = self.callerArgs.id or ""
        source = splunk_secrets.normalise_source(merged.get(splunk_secrets.SOURCE_FIELD))
        payload[splunk_secrets.SOURCE_FIELD] = source
        if source != splunk_secrets.SOURCE_SPLUNK:
            if (stored.get(splunk_secrets.REFERENCE_FIELD)
                    or payload.get(splunk_secrets.REFERENCE_FIELD)):
                payload[splunk_secrets.REFERENCE_FIELD] = ""
            return
        errors = config.validate_account(merged)
        if errors:
            raise admin.ArgValidationException(" ".join(errors))
        app, realm, username = splunk_secrets.parse_reference(
            merged.get(splunk_secrets.REFERENCE_FIELD))
        payload[splunk_secrets.REFERENCE_FIELD] = splunk_secrets.encode_reference(
            app, realm, username)
        logger = get_logger()
        try:
            config.read_splunk_secret(self.getSessionKey(), app, realm, username,
                                      account_name=name or None)
        except TaxiiError as exc:
            logger.warning('action=save_credential credential=%s credential_source=splunk '
                           'app=%s status=error error="%s"', name, app, exc.message)
            raise admin.ArgValidationException(
                lookup.error_text(exc, prefix="Could not use the existing Splunk credential"))
        # The secret now comes from the referenced entry: drop local copies.
        for field in config.ACCOUNT_REFERENCED_FIELDS:
            payload[field] = ""
        logger.info("action=save_credential credential=%s credential_source=splunk app=%s "
                    "status=ok", name, app)
