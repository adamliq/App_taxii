"""REST handler class of the ``taxii2_feed`` inputs (verify-on-save).

``globalConfig.json`` sets ``restHandlerModule: taxii2_rh_feed`` and
``restHandlerClass: Taxii2FeedHandler`` on the ``taxii2_feed`` service, so
the UCC-generated ``bin/licoryx_taxii_rh_taxii2_feed.py`` (endpoint
``licoryx_taxii_taxii2_feed``) uses this class instead of the stock
``AdminExternalHandler``.

On create and edit (not on enable/disable) the handler:

1. removes the form-only ``skip_verification`` checkbox and the
   ``sample_preview`` "Get sample" control from the payload (they are never
   written to inputs.conf);
2. unless that box was ticked or the feed is disabled, and when the parameters
   pass :func:`taxii2_common.config.validate_feed` (otherwise the normal
   validation reports them), resolves the API root and the collection on the
   TAXII server exactly like the poller will - with the stored credential, a
   10 s timeout and no retries - and refuses the save (HTTP 400) with the
   TAXII error and hint when that fails or the collection is not readable.
   The feed's credential must be configured for the feed's server (the
   credential's TAXII server URL, or another feed using it on that server);
3. on edit, refuses to blank a stored API root while the URL is unchanged (a
   blank API root means "the server default", so a value lost in the form
   would silently switch the feed to another API root).

Verification needs to decrypt the credential, so it runs only for callers
holding ``list_storage_passwords``; for others it is skipped (logged) and
splunkd's own permission checks on the input apply as before.
"""

import import_declare_test  # noqa: F401 - puts the vendored lib/ on sys.path

from splunk import admin
from splunktaucclib.rest_handler.admin_external import AdminExternalHandler

from taxii2_common import config, lookup, sample
from taxii2_common.client import TaxiiError, ensure_trailing_slash, redact_url
from taxii2_rh_lookup import caller_capabilities, get_logger


# Fields of the feed form that are never stored in inputs.conf.
FORM_ONLY = (lookup.SKIP_FIELD, sample.FORM_FIELD)


class Taxii2FeedHandler(AdminExternalHandler):
    """UCC input handler that verifies the TAXII collection before saving."""

    def handleCreate(self, confInfo):
        skip = self._pop_skip()
        self._verify(dict(self.payload or {}), skip)
        return AdminExternalHandler.handleCreate(self, confInfo)

    def handleEdit(self, confInfo):
        skip = self._pop_skip()
        payload = self.payload or {}
        if payload.get("disabled") is None:  # not an enable/disable toggle
            stored = self._stored()
            # A REST edit may send only some fields ("only the fields you send
            # are changed"), but splunkd's modular-input validation of the
            # update sees just the posted fields and rejects the edit when a
            # required one (url, collection, ...) is missing.  Complete the
            # payload with the stored values of the fields that were not sent
            # (a field sent empty is still cleared).
            for key in self._model_fields():
                if key not in payload and stored.get(key) is not None:
                    payload[key] = stored[key]
            self._check_api_root_kept(stored, payload)
            merged = dict(stored)
            merged.update(dict((k, v) for k, v in payload.items() if v is not None))
            self._verify(merged, skip)
        return AdminExternalHandler.handleEdit(self, confInfo)

    # ------------------------------------------------------------------ helpers

    def _pop_skip(self):
        """Remove the form-only fields; return whether "save without verifying"
        was ticked."""
        if self.payload is None:
            return False
        self.payload.pop(sample.FORM_FIELD, None)
        return config.is_true(self.payload.pop(lookup.SKIP_FIELD, None))

    def _check_api_root_kept(self, stored, payload):
        """Refuse an edit that blanks a stored API root while the URL stays.

        A blank API root means "the server's default", so a value lost in the
        form (e.g. by an older form that cleared the dependent fields when the
        credential changed) would silently switch the feed to another API
        root.  Clearing it together with a new URL is normal: the API root
        list belongs to the old URL.
        """
        if "api_root" not in payload or str(payload.get("api_root") or "").strip():
            return
        old_root = str(stored.get("api_root") or "").strip()
        if not old_root:
            return
        old_url = ensure_trailing_slash(str(stored.get("url") or "").strip())
        new_url = ensure_trailing_slash(str(payload.get("url") or "").strip())
        if old_url.lower() != new_url.lower():
            return
        raise admin.ArgValidationException(
            "The API root was cleared (it was {0}). Choose it again in the API root list. "
            "To use the server's default API root, choose the entry marked '(default)'."
            .format(redact_url(old_root)))

    def _stored(self):
        """Stored settings of the feed being edited ({} when unreadable)."""
        try:
            for entity in self.handler.get(self.callerArgs.id):
                return dict(entity.content or {})
        except Exception:  # noqa: BLE001 - the update reports a missing feed itself
            pass
        return {}

    def _model_fields(self):
        """Names of the input's editable fields (from the UCC endpoint model)."""
        try:
            model = self.handler.get_endpoint().model(self.callerArgs.id)
            # ``disabled`` is excluded: AdminExternalHandler.handleEdit treats
            # any payload carrying it as an enable/disable toggle and would
            # then drop the edit (seen in E2E).
            return [f.name for f in model.fields
                    if f.name not in FORM_ONLY + ("disabled",)]
        except Exception:  # noqa: BLE001 - fall back to "send what you post"
            return []

    def _verify(self, feed, skip):
        logger = get_logger()
        name = self.callerArgs.id or ""
        if skip:
            feed[lookup.SKIP_FIELD] = "1"
        verify, reason = lookup.should_verify(feed)
        if not verify:
            logger.info("action=verify feed=%s status=skipped reason=%s", name, reason)
            return
        if config.validate_feed(feed):
            return  # the regular validation reports these problems
        session_key = self.getSessionKey()
        try:
            allowed = lookup.has_capability(caller_capabilities(session_key))
        except Exception as exc:  # noqa: BLE001
            logger.warning('action=verify feed=%s status=skipped reason=capability_check '
                           'error="%s"', name, exc.__class__.__name__)
            return
        if not allowed:
            logger.info("action=verify feed=%s status=skipped reason=no_%s",
                        name, lookup.REQUIRED_CAPABILITY)
            return
        url = redact_url(feed.get("url") or "")
        try:
            result = lookup.run_verification(feed, session_key, logger=logger)
        except TaxiiError as exc:
            logger.warning('action=verify feed=%s url=%s status=error http_status=%s '
                           'error="%s" hint="%s"', name, url, exc.status or "",
                           exc.message, exc.hint or "")
            raise admin.ArgValidationException(lookup.verification_error(exc))
        except Exception as exc:  # noqa: BLE001 - class name only
            logger.error('action=verify feed=%s url=%s status=error error="%s"',
                         name, url, exc.__class__.__name__)
            raise admin.ArgValidationException(lookup.verification_error(exc))
        logger.info("action=verify feed=%s url=%s status=ok api_root=%s collection=%s "
                    "taxii_version=%s", name, url, result["api_root"],
                    result["collection_id"], result["taxii_version"])
