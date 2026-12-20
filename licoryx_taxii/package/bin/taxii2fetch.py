#!/usr/bin/env python
"""``| taxii2fetch`` - preview STIX objects of a TAXII 2 collection.

Usage::

    | taxii2fetch feed=<name> [limit=10] [added_after=<RFC3339 or days>] [types=<t1,t2>]
    | taxii2fetch url=<URL> [account=<credential>] [api_root=<root>]
                  collection=<id or title> [limit=10] [added_after=...] [types=...]
                  [taxii_version=auto|2.0|2.1]
    ... [format=objects|bundle|both]

With ``format=objects`` (the default) it returns one row per STIX object (at most ``limit``, capped at 1000):
``_raw`` is the object enriched exactly as the modular input would index it
(``x_splunk_taxii2`` block with feed metadata and extracted observables),
``_time`` is the object's modified / created time, and the fields ``type``,
``id``, ``name``, ``created``, ``modified``, ``date_added``, ``pattern``,
``pattern_type``, ``valid_from``, ``valid_until``, ``revoked``, ``labels``
and the observable fields ``threat_ip``, ``threat_domain``, ``threat_url``,
``threat_file_hash``, ``threat_email``, ``threat_file_name``,
``threat_other`` (multivalue) and ``observables`` (one summary line such as
``ip: 1.2.3.4; domain: evil.example``) are added.

``format=bundle`` returns ONE row instead: ``_raw`` is the formatted STIX
bundle of the sampled objects (pretty-printed, objects exactly as the server
sent them: no ``x_splunk_taxii2`` block, keys in the server's order;
``spec_version`` "2.0" for TAXII 2.0), with the fields ``kind`` (``bundle``),
``type`` (``bundle``), ``id`` (``bundle--<uuid4>``), ``count`` (objects in
the bundle), ``total`` (objects sampled), ``bundle_truncated`` (``1`` when
whole objects were left out to keep the bundle under about 4 MB),
``bundle_chars``, ``spec_version``, ``feed``, ``collection_id``,
``collection_title`` and ``taxii_version``.  ``format=both`` returns the
object rows followed by the bundle row, all with the same fields (``kind``
is ``object`` or ``bundle``), so one search (one TAXII request) can feed
both views, e.g. the dashboard's post-process panels.

Read only: nothing is indexed and the feed checkpoint is never read or
modified.  With ``feed=`` and no (or an empty) ``types=`` the feed's own
object type filter applies; ``added_after`` is only sent when given (an RFC
3339 timestamp, or a lookback in whole days such as ``7``; blank or ``0`` =
no filter).  The "TAXII 2 Feed Sample" dashboard runs this command; parameter
parsing is shared with the form's "Get sample" (``taxii2_common.sample``).
"""

import import_declare_test  # noqa: F401 - puts the vendored lib/ on sys.path

import json
import sys
import time

from splunklib.searchcommands import (Configuration, GeneratingCommand, Option, dispatch,
                                      validators)

from taxii2_common import sample, stix
from taxii2_common.client import TaxiiError, redact_url
from taxii2_common.diagnostics import CommandSupport, UsageError, bool_str
from taxii2_common.sample import iter_objects  # noqa: F401 - re-exported

# Hard cap on the number of objects returned by one search.
MAX_LIMIT = 1000
DEFAULT_LIMIT = 10

OBSERVABLE_FIELDS = (
    ("ip", "threat_ip"),
    ("domain", "threat_domain"),
    ("url", "threat_url"),
    ("file_hash", "threat_file_hash"),
    ("email", "threat_email"),
    ("file_name", "threat_file_name"),
    ("other", "threat_other"),
)

OUTPUT_FIELDS = (
    ("_time", "_raw", "type", "id", "name", "created", "modified", "date_added", "pattern",
     "pattern_type", "valid_from", "valid_until", "revoked", "labels") +
    tuple(field for _, field in OBSERVABLE_FIELDS) +
    ("observables", "feed", "collection_id", "collection_title", "taxii_version")
)

# Extra fields of format=bundle / format=both rows.
BUNDLE_EXTRA_FIELDS = ("kind", "count", "total", "bundle_truncated", "bundle_chars",
                       "spec_version")
BUNDLE_FIELDS = (("_time", "_raw", "type", "id") + BUNDLE_EXTRA_FIELDS +
                 ("feed", "collection_id", "collection_title", "taxii_version"))
BOTH_FIELDS = OUTPUT_FIELDS + BUNDLE_EXTRA_FIELDS


def _text(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return bool_str(value)
    if isinstance(value, (dict, list)):
        return json.dumps(value, separators=(",", ":"))
    return value


def object_row(enriched):
    """Build one ordered output row from an enriched STIX object."""
    block = enriched.get("x_splunk_taxii2") or {}
    row = {
        "_time": stix.event_time(enriched),
        "_raw": json.dumps(enriched, separators=(",", ":")),
        "labels": [str(v) for v in enriched.get("labels") or []] or "",
        "date_added": block.get("date_added") or "",
        "revoked": bool_str(enriched.get("revoked")) if "revoked" in enriched else "",
        "feed": block.get("feed") or "",
        "collection_id": block.get("collection_id") or "",
        "collection_title": block.get("collection_title") or "",
        "taxii_version": block.get("taxii_version") or "",
    }
    for field in ("type", "id", "name", "created", "modified", "pattern", "pattern_type",
                  "valid_from", "valid_until"):
        row[field] = _text(enriched.get(field))
    for key, field in OBSERVABLE_FIELDS:
        values = block.get(key) or []
        row[field] = [str(v) for v in values] if values else ""
    row["observables"] = sample.observables_text(block)
    return dict((field, row[field]) for field in OUTPUT_FIELDS)


def bundle_row(objects, meta, taxii_version, fields=BUNDLE_FIELDS, now=time.time):
    """One row whose ``_raw`` is the formatted STIX bundle of ``objects`` (as
    received, see :func:`taxii2_common.sample.build_bundle`), with ``fields``
    (:data:`BUNDLE_FIELDS`, or :data:`BOTH_FIELDS` with the object fields
    blank).  Returns ``(row, bundle_info)``."""
    info = sample.build_bundle(objects, taxii_version)
    values = {
        "_time": now(),
        "_raw": info["bundle"],
        "type": "bundle",
        "id": info["bundle_id"],
        "kind": "bundle",
        "count": info["bundle_count"],
        "total": info["bundle_total"],
        "bundle_truncated": info["bundle_truncated"],
        "bundle_chars": info["bundle_chars"],
        "spec_version": info["bundle_spec_version"],
        "feed": meta.get("feed") or "",
        "collection_id": meta.get("collection_id") or "",
        "collection_title": meta.get("collection_title") or "",
        "taxii_version": taxii_version or "",
    }
    return dict((field, values.get(field, "")) for field in fields), info


@Configuration(distributed=False)
class Taxii2FetchCommand(CommandSupport, GeneratingCommand):
    """Fetch a sample of STIX objects from a TAXII 2 collection (read only).

    ##Syntax

    | taxii2fetch (feed=<name> | url=<url> [account=<name>] [api_root=<root>]
      collection=<collection>) [limit=<int>] [added_after=<timestamp>] [types=<list>]
      [taxii_version=auto|2.0|2.1] [format=objects|bundle|both]
    """

    command_name = "taxii2fetch"

    feed = Option(doc="**Syntax:** **feed=***<name>* **Description:** configured feed.")
    url = Option(doc="**Syntax:** **url=***<url>* **Description:** discovery or API root URL.")
    account = Option(doc="**Syntax:** **account=***<name>* **Description:** credential to use.")
    api_root = Option(doc="**Syntax:** **api_root=***<url or title>* **Description:** API root.")
    collection = Option(doc="**Syntax:** **collection=***<id or title>*")
    limit = Option(
        doc="**Syntax:** **limit=***<int>* **Description:** objects to return (default 10, "
            "max 1000).",
        default=DEFAULT_LIMIT, validate=validators.Integer(minimum=1))
    added_after = Option(
        doc="**Syntax:** **added_after=***<RFC3339 timestamp or days>* **Description:** only "
            "objects added after this time (a number such as 7 means 7 days ago).")
    types = Option(
        doc="**Syntax:** **types=***<type1,type2>* **Description:** STIX types (match[type]).")
    taxii_version = Option(
        doc="**Syntax:** **taxii_version=***auto|2.0|2.1*",
        validate=validators.Set("auto", "2.0", "2.1"))
    format = Option(
        doc="**Syntax:** **format=***objects|bundle|both* **Description:** objects (default): "
            "one row per object; bundle: one row whose _raw is the formatted STIX bundle of "
            "the sampled objects (as received, not enriched); both: the object rows and the "
            "bundle row.")  # checked in output_format() (clean error, not a crash)

    def effective_limit(self):
        limit = self.limit if self.limit is not None else DEFAULT_LIMIT
        if limit > MAX_LIMIT:
            self.write_warning("limit={0} is above the maximum; returning at most {1} "
                               "objects.".format(limit, MAX_LIMIT))
            limit = MAX_LIMIT
        return max(1, int(limit))

    def normalised_added_after(self):
        """RFC 3339 ``added_after`` (a lookback in days is converted), or None."""
        value = (self.added_after or "").strip()
        try:
            return sample.parse_added_after(value)
        except ValueError:
            raise UsageError("Invalid added_after '{0}'".format(value[:100]),
                             hint="Use an RFC 3339 timestamp such as 2024-01-01T00:00:00Z, "
                                  "or a number of days such as 7.")

    def output_format(self):
        """``objects`` (default), ``bundle`` or ``both``."""
        try:
            return sample.parse_format(self.format or "")
        except ValueError as exc:
            raise UsageError(str(exc).rstrip("."), hint="Example: format=bundle.")

    def requested_types(self):
        """STIX types from ``types=`` (lower-cased), or [] when not given."""
        try:
            return sample.parse_types(self.types or "")
        except ValueError as exc:
            raise UsageError(str(exc).rstrip("."),
                             hint="Example: types=\"indicator,malware\".")

    def _rows(self):
        from taxii2_common import config  # lazy: needs Splunk libraries

        limit = self.effective_limit()
        fmt = self.output_format()
        added_after = self.normalised_added_after()
        types = self.requested_types()
        feed_name, feed = self.load_target(require_collection=True)
        meta = config.feed_meta(feed)
        types = types or list(meta.get("object_types") or [])

        client = self.make_client(feed)
        root = client.resolve_api_root(feed.get("url"), feed.get("api_root") or None)
        coll = client.resolve_collection(root, feed.get("collection"))
        if coll.get("can_read") is False:
            raise TaxiiError(
                "Collection '{0}' is not readable by this account".format(
                    coll.get("title") or coll.get("id")),
                hint="Ask the TAXII provider for read access (can_read=false), or choose "
                     "another collection (| taxii2collections).")

        meta = dict(meta)
        meta.update({
            "feed": feed_name or meta.get("feed") or "",
            "collection_id": coll.get("id"),
            "collection_title": coll.get("title"),
            "api_root": root,
        })

        count = 0
        originals = []  # objects as received, for the bundle
        pages = client.iter_object_pages(root, coll.get("id"), added_after=added_after,
                                         types=types or None, page_size=limit)
        try:
            for page in pages:
                meta["taxii_version"] = client.version
                for obj in iter_objects(page.objects):
                    count += 1
                    if fmt != "objects":
                        originals.append(obj)
                    if fmt != "bundle":
                        row = object_row(stix.enrich(obj, meta))
                        if fmt == "both":
                            row = dict((field, row.get(field, "")) for field in BOTH_FIELDS)
                            row["kind"] = "object"
                        yield row
                    if count >= limit:
                        break
                if count >= limit:
                    break
        finally:
            pages.close()
            self.taxii_logger.info(
                "command=taxii2fetch feed=%s api_root=%s collection=%s objects=%d limit=%d "
                "added_after=%s types=%s format=%s", feed_name or "", redact_url(root),
                coll.get("id"), count, limit, added_after or "", ",".join(types), fmt)
        if fmt != "objects":
            row, info = bundle_row(originals, meta, client.version,
                                   fields=BUNDLE_FIELDS if fmt == "bundle" else BOTH_FIELDS)
            if info["bundle_truncated"] == "1":
                self.write_warning(
                    "The STIX bundle holds {0} of {1} objects: only whole objects are "
                    "included, up to about {2} MB. Lower limit= to see them all.".format(
                        info["bundle_count"], info["bundle_total"],
                        sample.MAX_BUNDLE_CHARS // (1024 * 1024)))
            yield row

    def generate(self):
        return self.guarded(self._rows())


if __name__ == "__main__":
    dispatch(Taxii2FetchCommand, sys.argv, sys.stdin, sys.stdout, __name__)
