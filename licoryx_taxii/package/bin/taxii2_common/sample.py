"""Logic behind "Get sample" (no Splunk imports).

A sample is a single, small request to a TAXII collection's objects endpoint
so that an administrator can see what a feed delivers before (or without)
indexing it, the way the ES Threat Intelligence Framework lets you look at a
feed's data.  It is used by:

* the REST endpoint ``licoryx_taxii_sample`` (``bin/taxii2_rh_sample.py``),
  called by the "Get sample" control of the feed form
  (``appserver/static/js/build/custom/sample_preview.js``) with the form's
  current values, or with ``feed=<name>`` for a saved feed;
* ``| taxii2fetch`` (``bin/taxii2fetch.py``) shares the parameter parsing
  (:func:`parse_added_after`, :func:`parse_types`, :func:`parse_format`),
  :func:`iter_objects` and :func:`build_bundle`; the "TAXII 2 Feed Sample"
  dashboard (``taxii2_sample.xml``) runs it.

Both can also return the sampled objects as formatted STIX
(:func:`build_bundle`): one pretty-printed STIX bundle of the objects exactly
as the server sent them (no enrichment, keys in the server's order), with
``spec_version`` "2.0" for TAXII 2.0.  It is only built when asked for
(``format=bundle`` or ``format=both``) and holds whole objects only, up to
:data:`MAX_BUNDLE_CHARS` characters.

Responses are bounded: every field of a row is cut (see
:func:`summarize_object`; ``raw`` after :data:`MAX_RAW_CHARS`, other fields
after at most :data:`MAX_PATTERN_CHARS`) and a whole response stops adding
rows at :data:`MAX_SAMPLE_CHARS` characters (:func:`fetch_sample`).

A sample never indexes anything and never reads or writes the feed
checkpoint.  The TAXII client is built with a short timeout
(:data:`SAMPLE_TIMEOUT`) and no retries, and only the first page is
requested (``limit`` objects).  A stored credential is only sent to its own
TAXII server or the server of a feed that uses it (the same binding as the
form's lookups, :func:`taxii2_common.config.check_account_binding`).

Nothing returned here contains a secret: URLs are redacted and errors are
:class:`~taxii2_common.client.TaxiiError` texts (secret-free by contract).
"""

import json
import re
import time
import uuid

from . import config, lookup, stix
from .client import TaxiiError, redact_url

__all__ = [
    "SAMPLE_ARGS",
    "DEFAULT_LIMIT",
    "MAX_LIMIT",
    "SAMPLE_TIMEOUT",
    "MAX_RAW_CHARS",
    "MAX_FIELD_CHARS",
    "MAX_PATTERN_CHARS",
    "MAX_SAMPLE_CHARS",
    "MAX_BUNDLE_CHARS",
    "FORMATS",
    "FORM_FIELD",
    "parse_limit",
    "parse_format",
    "parse_types",
    "parse_added_after",
    "iter_objects",
    "observables_text",
    "summarize_object",
    "build_bundle",
    "fetch_sample",
    "run_sample",
    "find_feed",
]

# Query parameters accepted by the REST endpoint.
SAMPLE_ARGS = ("feed", "url", "account", "taxii_version", "use_proxy", "api_root",
               "collection", "limit", "types", "added_after", "format")

DEFAULT_LIMIT = 10
MAX_LIMIT = 100

# Per-request timeout (seconds).  A sample makes up to four sequential
# requests (discovery, API root, collections, objects); Splunk Web gives up
# on splunkd after 30 s.  No retries.
SAMPLE_TIMEOUT = 10

# The raw JSON of each object is cut after this many characters.
MAX_RAW_CHARS = 20 * 1024

# Observable summaries (and each per-kind observable list) are cut after
# this many characters.
MAX_OBSERVABLES_CHARS = 1000

# Every other text field of a sample row is cut after this many characters
# (identifiers, types and timestamps after MAX_SHORT_CHARS), the pattern after
# MAX_PATTERN_CHARS.  The full object (cut after MAX_RAW_CHARS) is in ``raw``.
MAX_FIELD_CHARS = 1000
MAX_SHORT_CHARS = 300
MAX_PATTERN_CHARS = 2000

# Bound of a whole sample response (sum of the characters of every row
# value): once reached, no further rows are added and the summary says
# ``truncated=1``.  With the per-field caps above a row is at most about
# 40 KB, so MAX_LIMIT rows normally fit.
MAX_SAMPLE_CHARS = 4 * 1024 * 1024

# Bound of the formatted STIX bundle (characters of the pretty-printed JSON).
# Objects are never cut inside a bundle: only the whole objects that fit are
# included and the result says ``bundle_truncated=1``.
MAX_BUNDLE_CHARS = MAX_SAMPLE_CHARS

# ``format``: "objects" (default: one row / entry per object), "bundle" (only
# the formatted STIX bundle) or "both".
FORMATS = ("objects", "bundle", "both")
DEFAULT_FORMAT = "objects"

# Lookback in days accepted by added_after ("7", "7d", "7 days").
MAX_LOOKBACK_DAYS = 36500

# Form-only field of the feed form (the "Get sample" control).  The feed
# REST handler removes it from the payload, so it is never written to
# inputs.conf.
FORM_FIELD = "sample_preview"

_DAYS_RE = re.compile(r"^(\d{1,6})\s*(d|day|days)?$", re.IGNORECASE)
_STIX_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_FEED_NAME_RE = re.compile(r"^[a-zA-Z]\w*$")


def _clean(value):
    # splunkd hands admin handlers every argument as a list (``[None]`` for
    # an empty query argument).
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    if value is None:
        return ""
    return str(value).strip()


def _text(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, separators=(",", ":"), sort_keys=True)
    return str(value)


def _cut(text, limit=MAX_FIELD_CHARS):
    """``text`` cut to at most ``limit`` characters (ending in ``...``)."""
    if len(text) > limit:
        return text[:limit - 3] + "..."
    return text


def _field(value, limit=MAX_FIELD_CHARS):
    return _cut(_text(value), limit)


# ---------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------

def parse_limit(value, default=DEFAULT_LIMIT, maximum=MAX_LIMIT):
    """Number of objects to request: ``default`` when blank, at most
    ``maximum`` (larger values are capped).  Raises ``ValueError`` for
    anything that is not a positive whole number."""
    text = _clean(value)
    if not text:
        return default
    try:
        limit = int(text)
    except ValueError:
        raise ValueError("Limit must be a whole number between 1 and {0}.".format(maximum))
    if limit < 1:
        raise ValueError("Limit must be a whole number between 1 and {0}.".format(maximum))
    return min(limit, maximum)


def parse_format(value):
    """``objects`` (default, also when blank), ``bundle`` or ``both``.
    Raises ``ValueError`` for anything else."""
    text = _clean(value).lower()
    if not text:
        return DEFAULT_FORMAT
    if text not in FORMATS:
        raise ValueError("Invalid format '{0}': use objects, bundle or both.".format(
            _clean(value)[:50]))
    return text


def parse_types(value):
    """STIX object types (``match[type]``) from a comma-separated string or a
    list: lower-cased, de-duplicated.  Raises ``ValueError`` for anything that
    is not a STIX type name."""
    if isinstance(value, (list, tuple)):
        items = []
        for item in value:
            items.extend(str(item or "").split(","))
    else:
        items = _clean(value).split(",")
    types = []
    for item in items:
        item = item.strip().lower()
        if not item:
            continue
        if len(item) > 250 or not _STIX_TYPE_RE.match(item):
            raise ValueError(
                "Invalid STIX type '{0}': use a comma-separated list of lower-case STIX "
                "types, e.g. indicator,malware.".format(item[:100]))
        if item not in types:
            types.append(item)
    return types


def parse_added_after(value, now=time.time):
    """``added_after`` as an RFC 3339 timestamp, or ``None`` when blank or 0.

    Accepts an RFC 3339 timestamp (``2024-01-01T00:00:00Z``) or a lookback in
    whole days (``7``, ``7d``, ``7 days`` = now minus 7 days).  Raises
    ``ValueError`` otherwise.
    """
    text = _clean(value)
    if not text:
        return None
    match = _DAYS_RE.match(text)
    if match:
        days = int(match.group(1))
        if days > MAX_LOOKBACK_DAYS:
            raise ValueError("added_after: a lookback must be at most {0} days.".format(
                MAX_LOOKBACK_DAYS))
        if days == 0:
            return None
        return stix.format_timestamp(now() - days * 86400)
    epoch = stix.parse_timestamp(text)
    if epoch is None:
        raise ValueError(
            "Invalid added_after '{0}': use an RFC 3339 timestamp such as "
            "2024-01-01T00:00:00Z, or a number of days such as 7.".format(text[:100]))
    return stix.format_timestamp(epoch)


# ---------------------------------------------------------------------------
# Objects
# ---------------------------------------------------------------------------

def iter_objects(objects):
    """Yield STIX objects, expanding embedded ``bundle`` wrappers (one level)."""
    for obj in objects or []:
        if not isinstance(obj, dict):
            continue
        if obj.get("type") == "bundle":
            for inner in obj.get("objects") or []:
                if isinstance(inner, dict):
                    yield inner
        else:
            yield obj


def observables_text(observables, limit=MAX_OBSERVABLES_CHARS):
    """``"ip: 1.2.3.4, 5.6.7.8; domain: x.example"`` for a
    :func:`stix.extract_observables` result (cut after ``limit`` characters)."""
    parts = []
    for key in stix.OBSERVABLE_KEYS:
        values = (observables or {}).get(key) or []
        if values:
            parts.append("{0}: {1}".format(key, ", ".join(str(v) for v in values)))
    text = "; ".join(parts)
    if len(text) > limit:
        text = text[:limit - 3] + "..."
    return text


def _raw_json(obj, limit=MAX_RAW_CHARS):
    try:
        text = json.dumps(obj, indent=2, ensure_ascii=False)
    except (TypeError, ValueError):
        text = _text(obj)
    if len(text) <= limit:
        return text, False, len(text)
    note = u"\n... (truncated: {0} of {1} characters shown)".format(limit, len(text))
    return text[:limit] + note, True, len(text)


def summarize_object(obj, raw_limit=MAX_RAW_CHARS):
    """One sample row (dict of strings) for a STIX object as received.

    Keys: ``kind`` (``object``), ``type``, ``stix_id``, ``stix_name``,
    ``created``, ``modified``, ``valid_from``, ``valid_until``,
    ``date_added``, ``pattern``, ``pattern_type``, ``labels``, ``revoked``,
    ``observables`` (summary text), ``observable_count``, one key per
    observable kind (``ip``, ``domain``, ...: comma-separated values),
    ``raw`` (indented JSON, cut after ``raw_limit`` characters),
    ``raw_truncated`` (``1``/``0``) and ``raw_chars``.  (``id`` and ``name``
    are prefixed: they are reserved in splunkd's REST entries.)

    Every value is bounded whatever the server sends: ``type``, ``stix_id``
    and the timestamps are cut after :data:`MAX_SHORT_CHARS` characters,
    ``pattern`` after :data:`MAX_PATTERN_CHARS`, ``observables`` and each
    per-kind list after :data:`MAX_OBSERVABLES_CHARS`, ``raw`` after
    ``raw_limit`` (plus a short note) and everything else after
    :data:`MAX_FIELD_CHARS` (a cut value ends in ``...``).
    """
    pattern = obj.get("pattern")
    pattern_type = obj.get("pattern_type")
    is_stix = pattern_type is None or str(pattern_type).strip().lower() == "stix"
    # Same rule as stix.enrich (what the modular input would extract).
    observables = (stix.extract_observables(pattern)
                   if isinstance(pattern, str) and is_stix else {})
    raw, truncated, raw_chars = _raw_json(obj, raw_limit)
    labels = obj.get("labels")
    short = MAX_SHORT_CHARS
    row = {
        "kind": "object",
        "type": _field(obj.get("type"), short),
        "stix_id": _field(obj.get("id"), short),
        "stix_name": _field(obj.get("name")),
        "created": _field(obj.get("created"), short),
        "modified": _field(obj.get("modified"), short),
        "valid_from": _field(obj.get("valid_from"), short),
        "valid_until": _field(obj.get("valid_until"), short),
        "date_added": _field(stix.object_date_added(obj), short),
        "pattern": _field(pattern, MAX_PATTERN_CHARS),
        "pattern_type": _field(obj.get("pattern_type"), short),
        "labels": _cut(", ".join(str(v) for v in labels) if isinstance(labels, list)
                       else _text(labels)),
        "revoked": _field(obj.get("revoked"), short) if "revoked" in obj else "",
        "observables": observables_text(observables),
        "observable_count": str(sum(len(v) for v in observables.values())),
        "raw": raw,
        "raw_truncated": "1" if truncated else "0",
        "raw_chars": str(raw_chars),
    }
    for key in stix.OBSERVABLE_KEYS:
        row[key] = _cut(", ".join(str(v) for v in observables.get(key) or []),
                        MAX_OBSERVABLES_CHARS)
    return row


def _pretty(value):
    return json.dumps(value, indent=2, ensure_ascii=False)


def build_bundle(objects, taxii_version="", max_chars=None, new_id=None):
    """The STIX bundle of ``objects`` (as received), pretty-printed.

    STIX 2.1 (TAXII 2.1, or an unknown version): ``{"type": "bundle", "id":
    "bundle--<uuid4>", "objects": [...]}``; TAXII 2.0 (STIX 2.0) adds
    ``"spec_version": "2.0"`` after ``id``.  The objects are not changed (no
    enrichment, keys in the order the server sent them); the text is
    ``json.dumps(bundle, indent=2, ensure_ascii=False)``.

    The text is at most ``max_chars`` characters (default
    :data:`MAX_BUNDLE_CHARS`): objects are never cut, only the leading whole
    objects that fit are included.  Returns a dict of strings: ``bundle``
    (the JSON text), ``bundle_id``, ``bundle_count`` (objects in the
    bundle), ``bundle_total`` (objects sampled), ``bundle_truncated``
    (``1`` when objects were left out), ``bundle_chars`` and
    ``bundle_spec_version`` (``2.0`` or ``2.1``).
    """
    limit = MAX_BUNDLE_CHARS if max_chars is None else max_chars
    bundle_id = "bundle--" + str(new_id() if new_id else uuid.uuid4())
    is_20 = str(taxii_version or "").strip() == "2.0"
    head = [("type", "bundle"), ("id", bundle_id)]
    if is_20:
        head.append(("spec_version", "2.0"))
    objects = [obj for obj in objects or [] if isinstance(obj, dict)]

    # Size of the bundle with no objects ('"objects": []'), then of each
    # object as it is laid out inside the bundle: indented by 4 more spaces
    # on every line, separated by ",\n".  With at least one object the list
    # is '[\n' + items + '\n  ]' (2 characters more than '[]' plus 4).
    empty = len(_pretty(dict(head + [("objects", [])])))
    used = empty
    included = []
    for obj in objects:
        text = _pretty(obj)
        size = len(text) + 4 * (text.count("\n") + 1)
        size += 2 if included else 4  # ",\n" separator, or "\n" + "\n  " around the list
        if used + size > limit:
            break
        used += size
        included.append(obj)
    text = _pretty(dict(head + [("objects", included)]))
    if len(text) > limit and included:  # defensive: never above the bound
        while included and len(text) > limit:
            included.pop()
            text = _pretty(dict(head + [("objects", included)]))
    return {
        "bundle": text,
        "bundle_id": bundle_id,
        "bundle_count": str(len(included)),
        "bundle_total": str(len(objects)),
        "bundle_truncated": "1" if len(included) < len(objects) else "0",
        "bundle_chars": str(len(text)),
        "bundle_spec_version": "2.0" if is_20 else "2.1",
    }


def fetch_sample(client, feed, limit=DEFAULT_LIMIT, types=None, added_after=None,
                 clock=time.time, fmt=DEFAULT_FORMAT):
    """Request one page of at most ``limit`` objects of a feed's collection.

    ``feed`` is a feed dict (``url``, ``api_root``, ``collection``).  The API
    root and collection are resolved like the poller does; a collection the
    credential cannot read (``can_read`` false) is refused.  Returns
    ``{"summary": dict, "objects": [summarize_object(...), ...]}``; summary
    keys (strings): ``kind`` (``summary``), ``count``, ``limit``, ``more``
    (``1`` when the server has more objects than were returned),
    ``taxii_version``, ``api_root`` (redacted), ``collection_id``,
    ``collection_title``, ``types``, ``added_after``, ``date_added_first``,
    ``date_added_last``, ``elapsed_ms``, ``feed``, ``truncated`` (``1``
    when rows were left out to keep the response under
    :data:`MAX_SAMPLE_CHARS` characters; ``count`` is then the number of
    rows returned and ``more`` is ``1``), ``format``.

    ``fmt`` (:data:`FORMATS`): with ``bundle`` or ``both`` the summary also
    holds the :func:`build_bundle` fields (``bundle``, ``bundle_count``,
    ...) for the objects received; with ``bundle`` no object rows are built
    (``objects`` is empty and ``count`` is ``bundle_count``, ``truncated``
    is ``bundle_truncated``).  Raises :class:`TaxiiError`.
    """
    start = clock()
    url = str(feed.get("url") or "").strip()
    root = client.resolve_api_root(url, str(feed.get("api_root") or "").strip() or None)
    coll = client.resolve_collection(root, str(feed.get("collection") or "").strip())
    coll_id = str(coll.get("id") or "")
    title = str(coll.get("title") or "")
    if coll.get("can_read") is False:
        raise TaxiiError(
            "Collection '{0}' ({1}) does not allow this credential to read objects "
            "(can_read is false)".format(title or "untitled", coll_id),
            url=root,
            hint="Ask the TAXII provider to grant read access to the credential, or "
                 "choose another collection.")

    objects = []
    more = False
    first = last = None
    pages = client.iter_object_pages(root, coll_id, added_after=added_after,
                                     types=types or None, page_size=limit)
    try:
        for page in pages:
            received = list(iter_objects(page.objects))
            objects = received[:limit]
            more = bool(page.more) or len(received) > limit
            first, last = page.date_added_first, page.date_added_last
            break  # a sample is a single request
    finally:
        pages.close()

    rows = []
    total = 0
    truncated = False
    for obj in objects if fmt != "bundle" else []:
        if total >= MAX_SAMPLE_CHARS:
            truncated = True
            break
        row = summarize_object(obj)
        total += sum(len(v) for v in row.values())
        rows.append(row)
    bundle = None
    if fmt in ("bundle", "both"):
        bundle = build_bundle(objects, client.version)
        if fmt == "bundle":
            truncated = bundle["bundle_truncated"] == "1"
    if truncated:
        more = True

    summary = {
        "kind": "summary",
        "count": bundle["bundle_count"] if fmt == "bundle" else str(len(rows)),
        "limit": str(limit),
        "more": "1" if more else "0",
        "taxii_version": str(client.version or ""),
        "api_root": redact_url(root),
        "collection_id": coll_id,
        "collection_title": title,
        "types": ",".join(types or []),
        "added_after": added_after or "",
        "date_added_first": str(first or ""),
        "date_added_last": str(last or ""),
        "elapsed_ms": str(int(round((clock() - start) * 1000))),
        "feed": str(feed.get("name") or ""),
        "truncated": "1" if truncated else "0",
        "format": fmt,
    }
    if bundle is not None:
        summary.update(bundle)
    return {"summary": summary, "objects": rows}


# ---------------------------------------------------------------------------
# Entry point used by the REST handler (bin/taxii2_rh_sample.py)
# ---------------------------------------------------------------------------

def find_feed(feeds, name):
    """The feed called ``name`` among ``feeds`` (exact, then case-insensitive
    match).  Raises :class:`TaxiiError` when there is none."""
    for feed in feeds or []:
        if feed.get("name") == name:
            return feed
    for feed in feeds or []:
        if str(feed.get("name") or "").lower() == name.lower():
            return feed
    raise TaxiiError("Feed '{0}' not found".format(name),
                     hint="Save the feed first, or run the sample with the form values.")


def _target(raw, session_key, feeds_reader, allow_http):
    """``(feed_dict, from_saved_feed)`` for the request parameters."""
    name = _clean(raw.get("feed"))
    if name:
        if not _FEED_NAME_RE.match(name) or len(name) > 100:
            raise ValueError("Invalid feed name.")
        for key in ("url", "account", "api_root", "collection"):
            if _clean(raw.get(key)):
                raise ValueError("Specify either feed=<name> or the connection settings "
                                 "(url, account, api_root, collection), not both.")
        feed = dict(find_feed(feeds_reader(session_key), name))
        return feed, True
    params, problem = lookup.normalise_params(raw, allow_http=allow_http)
    if problem == "incomplete":
        raise ValueError("Enter a complete https TAXII URL (discovery or API root) first.")
    if problem:
        raise ValueError(problem)
    collection = _clean(raw.get("collection"))
    if not collection:
        raise ValueError("Choose a collection first.")
    if len(collection) > 1024:
        raise ValueError("Collection is too long.")
    feed = {
        "name": "",
        "url": params["url"],
        "account": params["account"],
        "api_root": params["api_root"],
        "collection": collection,
        "taxii_version": params["taxii_version"],
        "use_proxy": "1" if params["use_proxy"] else "0",
    }
    return feed, False


def run_sample(raw_params, session_key, build_client=None, allow_http=False, logger=None,
               check_account=None, feeds_reader=None, now=time.time):
    """Answer a "Get sample" request (see :func:`fetch_sample` for the result).

    ``raw_params`` are the query parameters (:data:`SAMPLE_ARGS`; values may
    be lists, as in ``callerArgs.data``): either ``feed=<saved feed>`` or the
    form values ``url``, ``account``, ``taxii_version``, ``use_proxy``,
    ``api_root``, ``collection``; plus ``limit`` (default 10, capped at
    :data:`MAX_LIMIT`), ``types`` (default: the saved feed's object types)
    and ``added_after`` (RFC 3339 or a lookback in days; default none), and
    ``format`` (:data:`FORMATS`, default ``objects``).

    Raises ``ValueError`` for invalid parameters or a credential that is not
    configured for the URL's server (checked before any outbound request,
    from stored configuration only) and :class:`TaxiiError` when the server
    cannot be queried.  ``feeds_reader(session_key)`` defaults to
    :func:`taxii2_common.config.list_feeds_for_session`; ``build_client`` to
    :func:`taxii2_common.config.build_client`.
    """
    raw = raw_params or {}
    limit = parse_limit(raw.get("limit"))
    types = parse_types(raw.get("types"))
    added_after = parse_added_after(raw.get("added_after"), now=now)
    fmt = parse_format(raw.get("format"))
    reader = feeds_reader or config.list_feeds_for_session
    feed, saved = _target(raw, session_key, reader, allow_http)
    if saved and not types:
        types = list(config.feed_meta(feed).get("object_types") or [])
    account = _clean(feed.get("account"))
    if account:
        try:
            (check_account or config.check_account_binding)(
                session_key, _clean(feed.get("url")), account)
        except TaxiiError as exc:
            raise ValueError(lookup.error_text(exc))
    timeout = min(config.feed_meta(feed)["timeout"], SAMPLE_TIMEOUT)
    feed["timeout"] = str(timeout)
    build = build_client or config.build_client
    client = build(session_key, feed, logger=logger, max_retries=0)
    return fetch_sample(client, feed, limit=limit, types=types, added_after=added_after,
                        fmt=fmt)
