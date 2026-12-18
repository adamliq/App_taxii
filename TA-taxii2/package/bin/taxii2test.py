#!/usr/bin/env python
"""``| taxii2test`` - step-by-step TAXII 2 connection diagnostic.

Usage::

    | taxii2test feed=<name> [sample=1]
    | taxii2test url=<URL> [account=<credential>] [api_root=<root>]
                 [collection=<id or title>] [taxii_version=auto|2.0|2.1]
                 [use_proxy=<bool>] [sample=1]

With ``feed=`` the configured feed is tested (``api_root``, ``collection``,
``taxii_version`` and ``use_proxy`` given on the command line override the
stanza for this test only; ``account=`` is refused - the feed's own
credential is used) and its checkpoint is reviewed. With ``url=`` a server is
tested ad hoc, e.g. before creating a feed; ``account=`` is then only accepted
for the host of a configured feed that uses that credential.

Returns one row per check (see ``taxii2_common.diagnostics``): ``step``,
``check``, ``status`` (PASS / WARN / FAIL / SKIP), ``duration_ms``,
``detail`` and ``remediation``.  Nothing is indexed and no checkpoint is
modified.  Problems loading the feed or credential are reported as a FAIL of
the ``configuration`` step rather than as a search error, so the dashboard
always shows a result.
"""

import import_declare_test  # noqa: F401 - puts the vendored lib/ on sys.path

import sys
import time

from splunklib.searchcommands import (Configuration, GeneratingCommand, Option, dispatch,
                                      validators)

from taxii2_common.client import TaxiiError, redact_url
from taxii2_common.diagnostics import (ROW_FIELDS, CommandSupport, UsageError,
                                       config_failure_rows, run_diagnostics)

OUTPUT_FIELDS = ("_time",) + ROW_FIELDS + ("feed", "url")


@Configuration(distributed=False)
class Taxii2TestCommand(CommandSupport, GeneratingCommand):
    """Run a step-by-step TAXII 2 connection diagnostic.

    ##Syntax

    | taxii2test (feed=<name> | url=<url> [account=<name>] [api_root=<root>]
      [collection=<collection>] [taxii_version=auto|2.0|2.1] [use_proxy=<bool>])
      [sample=<int>]

    ##Description

    Checks configuration, DNS, TLS, discovery, API root, authentication,
    collections, the collection, sample objects and the feed checkpoint.
    """

    command_name = "taxii2test"

    feed = Option(doc="**Syntax:** **feed=***<name>* **Description:** configured feed to test.")
    url = Option(doc="**Syntax:** **url=***<url>* **Description:** discovery or API root URL "
                     "to test ad hoc.")
    account = Option(doc="**Syntax:** **account=***<name>* **Description:** credential to use.")
    api_root = Option(doc="**Syntax:** **api_root=***<url or title>* **Description:** API root.")
    collection = Option(doc="**Syntax:** **collection=***<id or title>* **Description:** "
                            "collection to test.")
    taxii_version = Option(
        doc="**Syntax:** **taxii_version=***auto|2.0|2.1*",
        validate=validators.Set("auto", "2.0", "2.1"))
    use_proxy = Option(
        doc="**Syntax:** **use_proxy=***<bool>* **Description:** use the configured proxy.",
        validate=validators.Boolean())
    sample = Option(
        doc="**Syntax:** **sample=***<int>* **Description:** objects to request (default 1).",
        default=1, validate=validators.Integer(minimum=1, maximum=1000))

    def _diagnose(self):
        """Return ``(feed_name, url, rows)``; raises UsageError on bad options."""
        try:
            feed_name, feed = self.load_target()
        except UsageError:
            raise
        except TaxiiError as exc:  # e.g. unknown feed
            return (self.feed or ""), (self.url or ""), config_failure_rows(exc.message, exc.hint)
        url = feed.get("url") or ""
        try:
            client = self.make_client(feed)
        except TaxiiError as exc:  # incomplete credential, proxy not configured, ...
            return feed_name or "", url, config_failure_rows(exc.message, exc.hint)

        state = None
        if feed_name:
            try:
                state = self.checkpoint_store().get(feed.get("name"))
            except Exception as exc:  # noqa: BLE001 - the test still runs without it
                self.write_warning("Could not read the feed checkpoint ({0}).".format(
                    exc.__class__.__name__))
                state = None
        rows = run_diagnostics(client, url, api_root=feed.get("api_root"),
                               collection=feed.get("collection"),
                               sample=self.sample if self.sample is not None else 1,
                               checkpoint_state=state, account_name=feed.get("account"))
        return feed_name or "", url, rows

    def _rows(self):
        feed_name, url, rows = self._diagnose()
        now = time.time()
        counts = {}
        for row in rows:
            counts[row["status"]] = counts.get(row["status"], 0) + 1
        self.taxii_logger.info(
            "command=taxii2test feed=%s url=%s pass=%d warn=%d fail=%d skip=%d",
            feed_name, redact_url(url), counts.get("PASS", 0), counts.get("WARN", 0),
            counts.get("FAIL", 0), counts.get("SKIP", 0))
        for row in rows:
            out = {"_time": now}
            out.update(row)
            out["feed"] = feed_name
            out["url"] = redact_url(url) or ""
            yield dict((field, out.get(field, "")) for field in OUTPUT_FIELDS)

    def generate(self):
        return self.guarded(self._rows())


if __name__ == "__main__":
    dispatch(Taxii2TestCommand, sys.argv, sys.stdin, sys.stdout, __name__)
