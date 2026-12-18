#!/usr/bin/env python
"""``| taxii2reset feed=<name> [added_after=<RFC3339>]`` - reset a feed checkpoint.

* Without ``added_after`` the checkpoint document is deleted: the next poll
  starts again from the feed's initial lookback (objects may be re-indexed).
* With ``added_after`` the high-water mark is set to that timestamp and any
  TAXII 2.1 resume token is cleared; the rest of the state (last run,
  totals, resolved API root / collection) is kept.

Returns two rows, ``state=old`` and ``state=new``, with every checkpoint
field, plus ``action`` (``deleted``, ``rewound`` or ``none`` when there was
nothing to delete).  The feed must exist, except that an orphaned
checkpoint (feed already deleted) can still be removed.  No TAXII server is
contacted.
"""

import import_declare_test  # noqa: F401 - puts the vendored lib/ on sys.path

import sys
import time

from splunklib.searchcommands import Configuration, GeneratingCommand, Option, dispatch

from taxii2_common import stix
from taxii2_common.client import TaxiiError
from taxii2_common.diagnostics import CommandSupport, UsageError

# Checkpoint fields in output order (DESIGN.md STATE_FIELDS order) plus the
# runner's internal "added_after of the resume token" field.
STATE_FIELD_ORDER = (
    "feed", "api_root", "collection_id", "taxii_version", "added_after", "next_token",
    "last_run", "last_success", "last_status", "last_error", "last_hint",
    "objects_last_run", "objects_total", "pages_last_run", "duration_ms_last_run",
)
# Fields describing an in-progress pagination; cleared when rewinding.
RESUME_FIELDS = ("next_token", "next_token_added_after")

OUTPUT_FIELDS = ("_time", "state", "action") + STATE_FIELD_ORDER


def state_row(now, label, action, feed, state):
    """Build one ordered output row for a checkpoint state."""
    state = state or {}
    row = {"_time": now, "state": label, "action": action}
    for field in STATE_FIELD_ORDER:
        value = state.get(field)
        row[field] = "" if value is None else value
    row["feed"] = feed
    return dict((field, row[field]) for field in OUTPUT_FIELDS)


@Configuration(distributed=False)
class Taxii2ResetCommand(CommandSupport, GeneratingCommand):
    """Reset or rewind the checkpoint of a TAXII 2 feed.

    ##Syntax

    | taxii2reset feed=<name> [added_after=<timestamp>]
    """

    command_name = "taxii2reset"

    feed = Option(doc="**Syntax:** **feed=***<name>* **Description:** feed to reset.",
                  require=True)
    added_after = Option(
        doc="**Syntax:** **added_after=***<RFC3339 timestamp>* **Description:** set the "
            "high-water mark instead of deleting the checkpoint.")

    def _rows(self):
        from taxii2_common import checkpoint, config  # lazy: needs Splunk libraries

        name = (self.feed or "").strip()
        if not name:
            raise UsageError("feed=<name> is required", hint="| taxii2reset feed=<name>")
        added_after = None
        if self.added_after is not None and str(self.added_after).strip():
            epoch = stix.parse_timestamp(str(self.added_after).strip())
            if epoch is None:
                raise UsageError(
                    "Invalid added_after '{0}'".format(self.added_after),
                    hint="Use an RFC 3339 timestamp such as 2024-01-01T00:00:00Z.")
            added_after = stix.format_timestamp(epoch)

        store = checkpoint.FeedCheckpoint(service=self.service)
        try:
            name = config.get_feed(self.service, name).get("name") or name
            orphan = False
        except TaxiiError:
            orphan = True
        old = store.get(name)
        if orphan and not old:
            # Re-raise the "feed not found" error (with the list of feeds).
            config.get_feed(self.service, name)
        if orphan:
            self.write_warning("Feed '{0}' is not configured; resetting its orphaned "
                               "checkpoint.".format(name))

        if added_after is None:
            if old:
                store.delete(name)
                action = "deleted"
            else:
                action = "none"
            new = {}
        else:
            new = dict(old)
            for field in RESUME_FIELDS:
                new.pop(field, None)
            new["feed"] = name
            new["added_after"] = added_after
            new["next_token"] = None
            store.save(name, new)
            new = store.get(name) or new
            action = "rewound"

        self.taxii_logger.info(
            "command=taxii2reset feed=%s action=%s old_added_after=%s new_added_after=%s",
            name, action, (old or {}).get("added_after") or "", new.get("added_after") or "")
        now = time.time()
        yield state_row(now, "old", action, name, old)
        yield state_row(now, "new", action, name, new)

    def generate(self):
        return self.guarded(self._rows())


if __name__ == "__main__":
    dispatch(Taxii2ResetCommand, sys.argv, sys.stdin, sys.stdout, __name__)
