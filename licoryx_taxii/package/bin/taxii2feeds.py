#!/usr/bin/env python
"""``| taxii2feeds [name=<feed>]`` - configured TAXII 2 feeds and their health.

Returns one row per ``taxii2_feed://<name>`` input with its configuration
(never secrets: feed stanzas hold none, credentials live in the credential
manager), the checkpoint / health state from the ``licoryx_taxii_checkpoints``
KV store collection and a computed ``health`` field:

* ``never_run``  - no checkpoint yet
* ``error``      - the last poll failed (see ``last_error`` / ``last_hint``)
* ``stale``      - no success yet, or the last success is older than 3 x interval
* ``ok``

Checkpoint fields that clash with feed settings are renamed:
``resolved_api_root`` (the API root URL actually polled) and
``negotiated_taxii_version``.
"""

import import_declare_test  # noqa: F401 - puts the vendored lib/ on sys.path

import sys
import time

from splunklib.searchcommands import Configuration, GeneratingCommand, Option, dispatch

from taxii2_common.client import redact_url
from taxii2_common.diagnostics import CommandSupport, compute_health, to_bool, to_float, to_int

# Feed stanza fields, in output order.
FEED_FIELDS = (
    "url", "api_root", "collection", "taxii_version", "account", "interval", "index",
    "initial_lookback", "object_types", "page_size", "max_objects_per_run", "timeout",
    "weight", "threat_category", "use_proxy", "description",
)

# (checkpoint state field, output field) in output order.
STATE_OUTPUT = (
    ("api_root", "resolved_api_root"),
    ("collection_id", "collection_id"),
    ("taxii_version", "negotiated_taxii_version"),
    ("added_after", "added_after"),
    ("next_token", "next_token"),
    ("objects_last_run", "objects_last_run"),
    ("objects_total", "objects_total"),
    ("pages_last_run", "pages_last_run"),
    ("duration_ms_last_run", "duration_ms_last_run"),
)

# URL fields shown redacted (user-info and credential-like query values).
_URL_FIELDS = ("url", "api_root", "resolved_api_root")

# Numeric state fields (output as numbers, "" when unknown).
_INT_STATE = ("objects_last_run", "objects_total", "pages_last_run", "duration_ms_last_run")

OUTPUT_FIELDS = (
    ("_time", "name", "disabled", "health", "last_status", "last_run", "last_success",
     "last_error", "last_hint") + FEED_FIELDS + tuple(out for _, out in STATE_OUTPUT)
)


def _blank(value):
    return "" if value is None else value


def feed_row(feed, state, now):
    """Build one output row (ordered, every field present) for a feed."""
    state = state or {}
    row = dict((field, "") for field in OUTPUT_FIELDS)
    row["_time"] = now
    row["name"] = feed.get("name", "")
    row["disabled"] = 1 if to_bool(feed.get("disabled")) else 0
    row["health"] = compute_health(state, feed.get("interval"), now)
    row["last_status"] = _blank(state.get("last_status"))
    last_run = to_float(state.get("last_run"))
    last_success = to_float(state.get("last_success"))
    row["last_run"] = "" if last_run is None else last_run
    row["last_success"] = "" if last_success is None else last_success
    row["last_error"] = _blank(state.get("last_error"))
    row["last_hint"] = _blank(state.get("last_hint"))
    for field in FEED_FIELDS:
        value = feed.get(field)
        if isinstance(value, (list, tuple)):
            value = ",".join(str(v) for v in value)
        row[field] = _blank(value)
    for source, target in STATE_OUTPUT:
        value = state.get(source)
        if source in _INT_STATE:
            value = to_int(value, None)
        row[target] = _blank(value)
    for field in _URL_FIELDS:
        if row[field]:
            row[field] = redact_url(str(row[field]))
    return dict((field, row[field]) for field in OUTPUT_FIELDS)


@Configuration(distributed=False)
class Taxii2FeedsCommand(CommandSupport, GeneratingCommand):
    """List configured TAXII 2 feeds with their checkpoint and health state.

    ##Syntax

    | taxii2feeds [name=<feed>]

    ##Description

    One row per configured feed: settings, last run / success / status /
    error / hint, objects ingested, high-water mark and a health verdict.
    """

    command_name = "taxii2feeds"

    # The option is called "name" on the command line; the attribute cannot be
    # "name" because splunklib stores the command name there.
    feed_name = Option(
        name="name",
        doc="**Syntax:** **name=***<feed>* **Description:** only return this feed.",
        require=False)

    def _rows(self):
        from taxii2_common import config  # lazy: needs Splunk libraries

        wanted = (self.feed_name or "").strip()
        if wanted:
            feeds = [config.get_feed(self.service, wanted)]
        else:
            feeds = config.list_feeds(self.service)

        states = {}
        try:
            store = self.checkpoint_store()
            for state in store.all():
                if state.get("feed"):
                    states[state["feed"]] = state
        except Exception as exc:  # noqa: BLE001 - feeds are still useful without state
            self.taxii_logger.warning(
                'command=taxii2feeds action=read_checkpoints status=error error="%s"',
                exc.__class__.__name__)
            self.write_warning(
                "Could not read the feed checkpoints from the KV store ({0}); health "
                "is not available.".format(exc.__class__.__name__))

        now = time.time()
        self.taxii_logger.info("command=taxii2feeds action=list feeds=%d", len(feeds))
        for feed in feeds:
            yield feed_row(feed, states.get(feed.get("name")), now)

    def generate(self):
        return self.guarded(self._rows())


if __name__ == "__main__":
    dispatch(Taxii2FeedsCommand, sys.argv, sys.stdin, sys.stdout, __name__)
