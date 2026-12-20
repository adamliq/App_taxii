"""REST endpoint ``licoryx_taxii_sample`` (list only): a sample of STIX objects
from a TAXII 2 collection, for "Get sample" in the feed form.

Registered by UCC from ``globalConfig.json`` ``options.restHandlers``
(restmap.conf requires ``list_storage_passwords`` for GET; web.conf exposes
it to Splunk Web)::

    GET /<locale>/splunkd/__raw/servicesNS/nobody/licoryx_taxii/licoryx_taxii_sample
        ?output_mode=json&count=0&feed=<saved feed>&limit=10
    GET ...licoryx_taxii_sample?output_mode=json&count=0&url=...&account=...
        &taxii_version=...&use_proxy=...&api_root=...&collection=...
        &limit=10&types=indicator,malware&added_after=7[&format=both]

The first entry (``kind=summary``) describes the request (count, more,
TAXII version, date added range, elapsed ms); every other entry
(``kind=object``) is one STIX object (type, id, name, times, pattern,
observables and the raw JSON).  Every value is bounded: the raw JSON is cut
after 20 KB, the pattern after 2,000 characters and every other field after
at most 1,000; the response stops adding objects once it holds about 4 MB
of values (the summary then says ``truncated=1``).

``format=bundle`` or ``format=both`` (default ``objects``) also returns the
sampled objects as formatted STIX: the summary entry gets ``bundle`` (a
pretty-printed STIX bundle of the objects exactly as the server sent them,
whole objects only, at most about 4 MB), ``bundle_id``, ``bundle_count``,
``bundle_total``, ``bundle_truncated``, ``bundle_chars`` and
``bundle_spec_version``; with ``format=bundle`` there are no object entries.
Existing clients (no ``format``) get the same response as before.  See
:mod:`taxii2_common.sample`.

Like the form's lookups the handler checks that the caller holds
``list_storage_passwords`` (it decrypts the credential and makes outbound
requests with it), only sends a stored credential to its own server, uses a
short timeout and no retries, and reports failures as HTTP 400 with the
TAXII error and hint.  It requests a single page, never indexes anything
and never reads or writes the feed checkpoint.  Secrets are never returned
or logged.
"""

import import_declare_test  # noqa: F401 - puts the vendored lib/ on sys.path

from splunk import admin

from taxii2_common import lookup, sample
from taxii2_common.client import TaxiiError, redact_url
from taxii2_rh_lookup import get_logger, require_capability

DENIED = ("Getting a sample from a TAXII feed requires the '{0}' capability (it uses a "
          "stored credential). Ask an administrator.".format(lookup.REQUIRED_CAPABILITY))


class Taxii2SampleHandler(admin.MConfigHandler):
    """``list`` only."""

    def setup(self):
        if self.requestedAction == admin.ACTION_LIST:
            for arg in sample.SAMPLE_ARGS:
                self.supportedArgs.addOptArg(arg)

    def handleList(self, confInfo):
        logger = get_logger()
        session_key = self.getSessionKey()
        require_capability(session_key, logger, denied=DENIED, action="the sample request")
        raw = dict((k, v) for k, v in (self.callerArgs.data or {}).items()
                   if k in sample.SAMPLE_ARGS)
        feed = sample._clean(raw.get("feed"))
        url = redact_url(sample._clean(raw.get("url")))
        try:
            result = sample.run_sample(raw, session_key, logger=logger)
        except ValueError as exc:
            raise admin.ArgValidationException(str(exc))
        except TaxiiError as exc:
            logger.warning(
                'action=sample feed=%s url=%s status=error http_status=%s error="%s"',
                feed, url, exc.status or "", exc.message)
            raise admin.ArgValidationException(
                lookup.error_text(exc, prefix="Could not get a sample"))
        except Exception as exc:  # noqa: BLE001 - class name only (may hold secrets)
            logger.error('action=sample feed=%s url=%s status=error error="%s"',
                         feed, url, exc.__class__.__name__)
            raise admin.InternalException(
                "Could not get a sample: unexpected error ({0}).".format(
                    exc.__class__.__name__))
        summary = result["summary"]
        logger.info(
            "action=sample feed=%s url=%s status=ok api_root=%s collection=%s objects=%s "
            "more=%s taxii_version=%s format=%s bundle_count=%s elapsed_ms=%s", feed, url,
            summary["api_root"], summary["collection_id"], summary["count"], summary["more"],
            summary["taxii_version"], summary["format"], summary.get("bundle_count", ""),
            summary["elapsed_ms"])
        fill(confInfo, result)


def fill(confInfo, result):
    """Entries ``000000`` (summary) and ``000001``... (objects, in server order)."""
    item = confInfo["000000"]
    for key, value in result["summary"].items():
        item[key] = value
    for index, row in enumerate(result["objects"], 1):
        item = confInfo["{0:06d}".format(index)]
        for key, value in row.items():
            item[key] = value


if __name__ == "__main__":
    admin.init(Taxii2SampleHandler, admin.CONTEXT_APP_AND_USER)
