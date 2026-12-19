"""One poll cycle of one TAXII 2 feed (used by the ``taxii2_feed`` input).

:class:`FeedRunner` resolves the feed's API root and collection, pages
through the collection's objects from the checkpointed high-water mark,
writes every STIX object as one JSON event and keeps the checkpoint / health
state in the KV store.  It does not import Splunk libraries: the caller
passes a TAXII client, a checkpoint store and an event ``writer`` callable,
which makes the whole cycle unit-testable against the mock TAXII server.

Algorithm (docs/DESIGN.md, "feed_runner.py"):

1. Load state; resolve API root and collection (must be readable).
2. If the resolved API root / collection differ from the stored ones (the
   feed was edited) the high-water mark and resume token are reset.
3. ``added_after`` = stored high-water mark, else ``now - initial_lookback``
   days (or no filter when the lookback is 0).
4. Iterate pages, resuming an interrupted pagination where one was stored
   (TAXII 2.1 ``next`` token, TAXII 2.0 ``Range`` offset - both only
   together with the query's ``added_after`` and object types); enrich and
   write each object (bundles are unwrapped).
5. Persist the checkpoint after every page.  While a query is not paged to
   the end, the high-water mark is only moved to 1 ms *before* the last
   page's ``X-TAXII-Date-Added-Last`` (``added_after`` is exclusive and
   unread objects may share that date); the full date is committed when the
   query ends.  Servers that report no date added at all: the mark moves to
   the request time (server ``Date`` header) of a completed run.
6. Stop at the end of the collection or when ``max_objects_per_run`` is
   reached (status ``partial`` when more data remains).
7. Errors set ``last_status=error`` with the message and hint; the stored
   high-water mark is kept so nothing is skipped.
8. A checkpoint reset (``| taxii2reset``) made while the poll runs is
   detected before each save; the poll then stops without overwriting it.
9. Always log one ``action=poll`` summary line of key=value pairs.
"""

import json
import logging
import time

try:
    from urllib.parse import urlparse as _urlparse
except ImportError:  # pragma: no cover
    from urlparse import urlparse as _urlparse  # type: ignore

from . import SOURCETYPE
from . import config as _config
from . import stix
from .checkpoint import (BOUNDARY_KEYS, MAX_BOUNDARY_KEYS, NEXT_TOKEN_ADDED_AFTER,
                         RANGE_ADDED_AFTER, RANGE_OFFSET, RESET_GENERATION, RESUME_FIELDS,
                         RESUME_TYPES)
from .client import TaxiiError, ensure_trailing_slash, object_key, redact_url, step_back

__all__ = ["FeedRunner", "record_failure", "kv", "STATUS_SUCCESS", "STATUS_PARTIAL",
           "STATUS_ERROR"]

STATUS_SUCCESS = "success"
STATUS_PARTIAL = "partial"
STATUS_ERROR = "error"

# Safety net against a server that keeps paginating forever (the client
# already stops on empty pages and repeated tokens / dates).
MAX_PAGES_PER_RUN = 100000

# HTTP statuses that mean "this resume token is no longer valid" rather
# than an authentication / availability problem.
_TOKEN_REJECTED_STATUSES = (400, 404, 410, 416, 422)

_JSON_SEPARATORS = (",", ":")

# When the server reports no date added and sends no Date header, the local
# clock (minus this margin, for clock skew) is used as the high-water mark.
LOCAL_CLOCK_MARGIN = 300

# A KV store 503 within this many seconds of splunkd's startup is the KV store
# still starting: the run is skipped with a WARNING.  Later (or when the
# startup time cannot be read) it is an error like any other checkpoint read
# failure, so a KV store that stays down raises the poll-failure alert.
KVSTORE_STARTUP_GRACE = 600


# ---------------------------------------------------------------------------
# Logging helpers
# ---------------------------------------------------------------------------

def _kv_value(value):
    if value is None:
        return '""'
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value).replace("\r", " ").replace("\n", " ").replace('"', "'")
    if text == "" or any(c.isspace() for c in text) or "=" in text or "," in text:
        return '"{0}"'.format(text)
    return text


def kv(**pairs):
    """Format ``key=value`` pairs (quoted when needed) for Splunk auto-kv.

    Keys are emitted in the order given (Python 3.7+ keeps kwargs order).
    """
    return " ".join("{0}={1}".format(k, _kv_value(v)) for k, v in pairs.items())


def _quoted(value):
    """Always-quoted value for free-text fields (error, hint)."""
    if value is None:
        return '""'
    text = str(value).replace("\r", " ").replace("\n", " ").replace('"', "'")
    return '"{0}"'.format(text)


def _newer(current, candidate):
    """Return the later of two RFC 3339 timestamps (``current`` on ties or
    when ``candidate`` is unusable)."""
    if not candidate:
        return current
    b = stix.parse_timestamp(candidate)
    if b is None:
        return current
    if not current:
        return candidate
    a = stix.parse_timestamp(current)
    if a is None:
        return candidate
    return candidate if b > a else current


def _types_key(types):
    """Normalised ``match[type]`` filter (sorted, lower case) for comparisons."""
    if not types:
        return ""
    if isinstance(types, str):
        types = types.split(",")
    return ",".join(sorted(set(str(t).strip().lower() for t in types if str(t).strip())))


def _url_host(url):
    try:
        return _urlparse(url or "").hostname or None
    except ValueError:
        return None


def _same_url(a, b):
    return ensure_trailing_slash(str(a)).lower() == ensure_trailing_slash(str(b)).lower()


def _int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

class _CapReached(Exception):
    """Internal: stop paging because max_objects_per_run was reached."""


class _CheckpointReset(Exception):
    """Internal: the checkpoint was reset (``| taxii2reset``) during the run."""


class FeedRunner(object):
    """Run one poll cycle of one feed.

    Args:
        feed_name: input name (``taxii2_feed://<feed_name>``); checkpoint key.
        feed: input stanza dict (url, api_root, collection, index,
            initial_lookback, object_types, page_size, max_objects_per_run,
            weight, threat_category, ...).
        client: :class:`taxii2_common.client.TaxiiClient`.
        checkpoint: :class:`taxii2_common.checkpoint.FeedCheckpoint` (or
            ``MemoryCheckpoint``).
        writer: ``callable(event_dict)`` with ``event_dict`` = ``{"data":
            json_str, "time": epoch, "source": "taxii2://<feed_name>",
            "sourcetype": SOURCETYPE, "index": feed["index"], "host": url host}``.
        logger: ``logging.Logger``.
        now: clock function (tests).

    After :meth:`run`, ``objects_written`` and ``pages`` hold the counts of
    that run and ``state`` the final checkpoint state.
    """

    def __init__(self, feed_name, feed, client, checkpoint, writer, logger, now=time.time):
        self.feed_name = feed_name
        self.feed = dict(feed or {})
        self.feed.setdefault("name", feed_name)
        self.meta = _config.feed_meta(self.feed)
        self.client = client
        self.checkpoint = checkpoint
        self.writer = writer
        self.logger = logger or logging.getLogger(__name__)
        self.now = now
        self.objects_written = 0
        self.pages = 0
        self.state = {}
        self.source = "taxii2://{0}".format(feed_name)
        self.host = _url_host(self.meta.get("url"))
        self.index = self.meta.get("index")
        self._query_after = None
        self._collection_ref = None  # resolved collection id (for log lines)
        # Checkpoint as loaded at the start of the run (reset detection).
        self._loaded_exists = False
        self._generation = None
        # Object versions already indexed at the boundary of a date-resumed
        # pagination (see checkpoint.BOUNDARY_KEYS).
        self._skip_keys = frozenset()

    # ------------------------------------------------------------ helpers

    def _initial_added_after(self, now):
        lookback = self.meta.get("initial_lookback") or 0
        if lookback > 0:
            return stix.format_timestamp(now - lookback * 86400)
        return None

    def _remember_loaded(self, previous):
        self._loaded_exists = bool(previous)
        self._generation = (previous or {}).get(RESET_GENERATION)

    def _save(self, state):
        """Save ``state`` unless the checkpoint was reset since it was loaded.

        ``| taxii2reset`` deletes the document or writes a new
        ``reset_generation``; saving the in-memory state would undo it.
        """
        current = self.checkpoint.get(self.feed_name) or {}
        if (self._loaded_exists and not current) or \
                str(current.get(RESET_GENERATION)) != str(self._generation):
            raise _CheckpointReset()
        self.checkpoint.save(self.feed_name, state)

    def _write_object(self, obj, enrich_meta):
        """Write one STIX object (unwrapping bundles); return events written."""
        if not isinstance(obj, dict):
            self.logger.debug("%s", kv(feed=self.feed_name, action="skip_object",
                                       reason="not_an_object"))
            return 0
        if obj.get("type") == "bundle" and isinstance(obj.get("objects"), list):
            return sum(self._write_object(o, enrich_meta) for o in obj["objects"]
                       if not (isinstance(o, dict) and o.get("type") == "bundle"))
        enriched = stix.enrich(obj, enrich_meta)
        self.writer({
            "data": json.dumps(enriched, sort_keys=False, separators=_JSON_SEPARATORS),
            "time": stix.event_time(enriched),
            "source": self.source,
            "sourcetype": SOURCETYPE,
            "index": self.index,
            "host": self.host,
        })
        return 1

    def _iter_pages(self, api_root, collection_id, query_after, next_token, high_water,
                    start_offset=0):
        """Yield pages, retrying once without a stale resume token.

        ``high_water`` (the fallback query) is an inclusive cursor: the
        runner only stores a date 1 ms before the last page's date added
        while a pagination is unfinished.
        """
        kwargs = dict(types=self.meta.get("object_types") or None,
                      page_size=self._page_size())
        # added_after of the query currently being paged (a 2.1 ``next``
        # token / 2.0 offset is only valid together with it).
        self._query_after = query_after
        if start_offset:
            kwargs["start_offset"] = start_offset
        pages = self.client.iter_object_pages(api_root, collection_id,
                                              added_after=query_after,
                                              next_token=next_token, **kwargs)
        if not next_token:
            for page in pages:
                yield page
            return
        try:
            first = next(pages)
        except StopIteration:
            return
        except TaxiiError as exc:
            if exc.status not in _TOKEN_REJECTED_STATUSES:
                raise
            self.logger.warning("%s error=%s", kv(
                feed=self.feed_name, action="resume", status="token_rejected",
                http_status=exc.status, added_after=high_water), _quoted(exc.message))
            self._query_after = high_water
            pages = self.client.iter_object_pages(api_root, collection_id,
                                                  added_after=high_water,
                                                  next_token=None, **kwargs)
            for page in pages:
                yield page
            return
        yield first
        for page in pages:
            yield page

    def _page_size(self):
        page_size = self.meta.get("page_size") or 1000
        cap = self.meta.get("max_objects_per_run") or 0
        if cap > 0:
            page_size = min(page_size, cap)
        return max(1, page_size)

    # ------------------------------------------------------------ main

    def run(self):
        """Run one poll cycle and return the new checkpoint state.

        Never raises for TAXII or other runtime errors: they are recorded in
        the state (``last_status=error``) and logged.
        """
        start = self.now()
        self.objects_written = 0
        self.pages = 0
        try:
            previous = dict(self.checkpoint.get(self.feed_name) or {})
        except Exception as exc:  # noqa: BLE001 - KV store unavailable
            # Without the checkpoint we would re-ingest the whole lookback:
            # do not poll at all.
            state = {"feed": self.feed_name, "last_run": start}
            if getattr(exc, "status", None) == 503:
                # splunkd answers 503 while the KV store is starting (right
                # after a restart) but also while it is down or degraded.
                uptime = self._splunkd_uptime()
                if uptime is not None and 0 <= uptime < KVSTORE_STARTUP_GRACE:
                    self.state = state
                    self.logger.warning("%s", kv(
                        feed=self.feed_name, action="poll", status="skipped",
                        reason="kvstore_not_ready", http_status=503,
                        splunkd_uptime_s=int(uptime),
                        message="the KV store is still starting (Splunk started {0} s ago); "
                                "this run was skipped and the feed is polled at the next "
                                "interval".format(int(uptime))))
                    return state
                # Past the startup grace (or unknown): an error, so the
                # poll-failure alert and the troubleshooting panel see it.
                exc = TaxiiError(
                    "KV store not ready (HTTP 503): the checkpoint could not be read, "
                    "so this run did not poll",
                    status=503,
                    hint="The KV store is not ready although Splunk started more than "
                         "10 minutes ago (or its start time could not be read). If this "
                         "persists past startup, check the KV store status "
                         "(| rest /services/kvstore/status) and splunkd.log (mongod); the "
                         "feed is polled again at the next interval")
            return self._finish_error(state, exc, start, save=False)
        self._remember_loaded(previous)

        state = dict(previous)
        state.update({
            "feed": self.feed_name,
            "last_run": start,
            "objects_last_run": 0,
            "pages_last_run": 0,
        })
        state["objects_total"] = _int(previous.get("objects_total"), 0)
        self.state = state

        status = STATUS_SUCCESS
        try:
            api_root = self.client.resolve_api_root(self.meta.get("url"),
                                                    self.meta.get("api_root"))
            collection = self.client.resolve_collection(api_root, self.meta.get("collection"))
            collection_id = str(collection.get("id") or "")
            self._collection_ref = collection_id
            if collection.get("can_read") is False:
                raise TaxiiError(
                    "Collection '{0}' ({1}) is not readable (can_read=false)".format(
                        collection.get("title") or "", collection_id),
                    url=api_root,
                    hint="The account has no read access to this collection. Ask the "
                         "TAXII provider for access or choose another collection "
                         "(| taxii2collections feed={0}).".format(self.feed_name))

            # 2. The feed was edited to point at another API root/collection:
            #    the old high-water mark and token are meaningless there.
            # Stored / indexed in redacted form: the checkpoint is readable by
            # every role and an API root URL may carry a token parameter.
            safe_root = redact_url(api_root)
            old_root = previous.get("api_root")
            old_coll = previous.get("collection_id")
            if (old_root and not _same_url(old_root, safe_root)) or \
                    (old_coll and old_coll != collection_id):
                self.logger.info("%s", kv(
                    feed=self.feed_name, action="reset_checkpoint",
                    reason="api_root_or_collection_changed",
                    old_api_root=redact_url(old_root) if old_root else None,
                    api_root=safe_root, old_collection=old_coll,
                    collection=collection_id))
                for key in ("added_after",) + RESUME_FIELDS:
                    state[key] = None
            state["api_root"] = safe_root
            state["collection_id"] = collection_id

            # 3. Starting point.
            high_water = state.get("added_after") or self._initial_added_after(start)
            types_key = _types_key(self.meta.get("object_types"))
            next_token = state.get("next_token") or None
            range_offset = _int(state.get(RANGE_OFFSET), 0)
            version = getattr(self.client, "version", None)
            discard = None
            if (next_token or range_offset) and \
                    (state.get(RESUME_TYPES) or "") != types_key:
                # The resume position belongs to a query with other
                # match[type] filters: replaying it would be undefined.
                discard = "filters_changed"
            elif next_token and version == "2.0" or range_offset and version == "2.1":
                discard = "taxii_version_changed"
            if discard:
                self.logger.info("%s", kv(feed=self.feed_name, action="resume",
                                          status="token_discarded", reason=discard,
                                          added_after=high_water))
                next_token = None
                range_offset = 0
            if next_token:
                query_after = state.get(NEXT_TOKEN_ADDED_AFTER, high_water)
                self.logger.info("%s", kv(feed=self.feed_name, action="resume",
                                          added_after=query_after))
            elif range_offset:
                query_after = state.get(RANGE_ADDED_AFTER, high_water)
                self.logger.info("%s", kv(feed=self.feed_name, action="resume",
                                          added_after=query_after, offset=range_offset))
            else:
                query_after = high_water
                self._skip_keys = frozenset(state.get(BOUNDARY_KEYS) or [])

            enrich_meta = {
                "feed": self.feed_name,
                "collection_id": collection_id,
                "collection_title": collection.get("title"),
                "api_root": safe_root,
                "taxii_version": self.client.version,
                "weight": self.meta.get("weight"),
                "threat_category": self.meta.get("threat_category"),
            }
            cap = self.meta.get("max_objects_per_run") or 0

            # 4./5./6. Page loop with per-page checkpoint.
            pages = self._iter_pages(api_root, collection_id, query_after, next_token,
                                     high_water, start_offset=range_offset)
            newest = None        # latest server date added seen in this run
            undated = False      # objects arrived without any date added
            anchor = None        # request time of the run's first page
            last_page = None
            try:
                for page in pages:
                    self.pages += 1
                    last_page = page
                    if anchor is None:
                        anchor = getattr(page, "server_date", None) or \
                            stix.format_timestamp(start - LOCAL_CLOCK_MARGIN)
                    enrich_meta["taxii_version"] = self.client.version
                    for obj in page.objects or []:
                        if self._skip_keys and object_key(obj) in self._skip_keys:
                            continue  # indexed by the previous (interrupted) run
                        self.objects_written += self._write_object(obj, enrich_meta)

                    # Only a date reported by the server moves the stored
                    # high-water mark (an empty first poll keeps none, so
                    # the lookback window is recomputed next time).
                    if page.date_added_last:
                        newest = _newer(newest, page.date_added_last)
                    elif page.objects:
                        undated = True
                    if page.more:
                        # Unfinished query: objects not read yet may share
                        # the last date added, so only move to just before it.
                        if page.date_added_last:
                            state["added_after"] = _newer(
                                state.get("added_after") or high_water,
                                step_back(page.date_added_last))
                        self._store_resume(state, page, types_key)
                    else:
                        self._commit(state, newest, high_water)
                    state["taxii_version"] = self.client.version
                    state["objects_last_run"] = self.objects_written
                    state["pages_last_run"] = self.pages
                    self._save(state)

                    self.logger.debug("%s", kv(
                        feed=self.feed_name, action="page", page=self.pages,
                        objects=len(page.objects or []), more=bool(page.more),
                        added_after=state.get("added_after"), elapsed_ms=page.elapsed_ms))

                    if cap and self.objects_written >= cap:
                        if page.more:
                            status = STATUS_PARTIAL
                        break
                    if self.pages >= MAX_PAGES_PER_RUN:
                        self.logger.warning("%s", kv(
                            feed=self.feed_name, action="page_limit", message="page limit reached",
                            pages=self.pages))
                        status = STATUS_PARTIAL if page.more else STATUS_SUCCESS
                        break
                else:
                    if last_page is not None and last_page.more:
                        # The client stopped paging although the server said
                        # more (see the client's warning): resume next time.
                        status = STATUS_PARTIAL
            finally:
                close = getattr(pages, "close", None)
                if close is not None:
                    close()
            if last_page is None or not last_page.more:
                # The query was read to the end.
                for key in RESUME_FIELDS:
                    state[key] = None
                if newest is None and undated:
                    # The server reports no date added at all (no
                    # X-TAXII-Date-Added-Last header, no date_added in the
                    # objects): advance by request time instead.
                    self.logger.warning("%s", kv(
                        feed=self.feed_name, action="high_water_mark", added_after=anchor,
                        message="server sends no X-TAXII-Date-Added-Last header; the next "
                                "poll starts at the request time of this one (small overlap "
                                "possible)"))
                    state["added_after"] = _newer(state.get("added_after") or high_water,
                                                  anchor)
        except _CheckpointReset:
            return self._abort_reset(state, start)
        except Exception as exc:  # noqa: BLE001 - one feed must never crash the input
            return self._finish_error(state, exc, start)

        # Success / partial.
        end = self.now()
        state["taxii_version"] = self.client.version
        state["last_status"] = status
        state["last_success"] = end
        state["last_error"] = None
        state["last_hint"] = None
        state["objects_last_run"] = self.objects_written
        state["pages_last_run"] = self.pages
        state["objects_total"] = _int(previous.get("objects_total"), 0) + self.objects_written
        state["duration_ms_last_run"] = int(round((end - start) * 1000))
        try:
            self._save(state)
        except _CheckpointReset:
            return self._abort_reset(state, start)
        except Exception as exc:  # noqa: BLE001
            return self._finish_error(state, exc, start, save=False)
        self.state = state
        self.logger.info("%s", kv(
            feed=self.feed_name, action="poll", status=status,
            objects=self.objects_written, pages=self.pages,
            duration_ms=state["duration_ms_last_run"], added_after=state.get("added_after"),
            taxii_version=state.get("taxii_version"), collection=state.get("collection_id")))
        return state

    def _store_resume(self, state, page, types_key):
        """Remember where an unfinished pagination continues."""
        previous_keys = state.get(BOUNDARY_KEYS)
        for key in RESUME_FIELDS:
            state[key] = None
        if page.next_token:
            state["next_token"] = page.next_token
            state[NEXT_TOKEN_ADDED_AFTER] = self._query_after
        elif getattr(page, "next_offset", None):
            state[RANGE_OFFSET] = page.next_offset
            state[RANGE_ADDED_AFTER] = self._query_after
        else:
            # 2.1 without a next token: the stepped-back added_after is
            # the (inclusive) resume position; remember the objects of the
            # last page to drop them when they are returned again.
            keys = [k for k in (object_key(o) for o in page.objects or []) if k]
            if not keys and previous_keys:
                keys = list(previous_keys)
            state[BOUNDARY_KEYS] = keys[-MAX_BOUNDARY_KEYS:] or None
            return
        state[RESUME_TYPES] = types_key

    def _commit(self, state, newest, high_water):
        """The query was read to the end: commit its latest date added."""
        if newest:
            state["added_after"] = _newer(state.get("added_after") or high_water, newest)
        for key in RESUME_FIELDS:
            state[key] = None

    def _abort_reset(self, state, start):
        """The checkpoint was reset during the run: stop without saving."""
        self.state = state
        self.logger.warning("%s", kv(
            feed=self.feed_name, action="abort", reason="checkpoint_reset",
            objects=self.objects_written, pages=self.pages,
            duration_ms=int(round((self.now() - start) * 1000)),
            message="the checkpoint was reset while this poll was running; the poll "
                    "stopped without saving and the next one starts from the reset"))
        return state

    def _splunkd_uptime(self):
        """Seconds since splunkd started, or ``None`` when unknown."""
        reader = getattr(self.checkpoint, "splunkd_startup_time", None)
        if reader is None:
            return None
        try:
            started = reader()
        except Exception:  # noqa: BLE001 - best effort only
            return None
        if started is None:
            return None
        return self.now() - float(started)

    def _finish_error(self, state, exc, start, save=True):
        """Record an error in ``state``, persist it and log the summary."""
        end = self.now()
        if isinstance(exc, TaxiiError):
            message = exc.message
            hint = exc.hint
            http_status = exc.status
        else:
            # Only the class name: an unexpected exception's text may contain
            # secrets (e.g. http.client echoes invalid header values) and the
            # checkpoint is readable by every role.
            message = "Unexpected error ({0})".format(exc.__class__.__name__)
            status = getattr(exc, "status", None)
            if isinstance(status, int):
                message += " HTTP {0}".format(status)
            hint = "Unexpected error; see licoryx_taxii_taxii2_feed.log (DEBUG level shows " \
                   "the traceback) and run | taxii2test feed={0}".format(self.feed_name)
            http_status = getattr(exc, "status", None)
            self.logger.debug("feed=%s action=poll traceback", self.feed_name, exc_info=True)
        version = getattr(self.client, "version", None)
        state["last_status"] = STATUS_ERROR
        state["last_error"] = message
        state["last_hint"] = hint
        state["objects_last_run"] = self.objects_written
        state["pages_last_run"] = self.pages
        state["duration_ms_last_run"] = int(round((end - start) * 1000))
        if version in ("2.0", "2.1"):
            state["taxii_version"] = version
        # Objects of completed pages were written: count them.
        prev_total = _int(state.get("objects_total"), 0)
        state["objects_total"] = prev_total + self.objects_written
        # "added_after"/"next_token" are left as last persisted (previous run
        # or the last fully written page), so nothing is skipped.
        if save:
            try:
                self._save(state)
            except _CheckpointReset:
                return self._abort_reset(state, start)
            except Exception as save_exc:  # noqa: BLE001
                self.logger.error("%s error=%s", kv(
                    feed=self.feed_name, action="checkpoint_save", status="error"),
                    _quoted(save_exc.__class__.__name__))
        self.state = state
        self.logger.error("%s http_status=%s error=%s hint=%s", kv(
            feed=self.feed_name, action="poll", status=STATUS_ERROR,
            objects=self.objects_written, pages=self.pages,
            duration_ms=state["duration_ms_last_run"], added_after=state.get("added_after"),
            taxii_version=state.get("taxii_version") or version,
            collection=self._collection_ref or state.get("collection_id")),
            _kv_value(http_status), _quoted(message), _quoted(hint))
        return state


def record_failure(feed_name, feed, checkpoint, logger, exc, now=time.time):
    """Record a failure that happened before a :class:`FeedRunner` could run
    (e.g. the credential is missing so no client could be built).

    Updates the feed's checkpoint state to ``last_status=error`` (keeping the
    high-water mark) and logs the standard ``action=poll status=error`` line.
    Returns the state.  Never raises.
    """
    runner = FeedRunner(feed_name, feed, client=None, checkpoint=checkpoint,
                        writer=lambda event: None, logger=logger, now=now)
    start = now()
    try:
        state = dict(checkpoint.get(feed_name) or {})
        save = True
    except Exception:  # noqa: BLE001
        state = {}
        save = False
    runner._remember_loaded(state)
    state.update({"feed": feed_name, "last_run": start})
    try:
        return runner._finish_error(state, exc, start, save=save)
    except Exception:  # noqa: BLE001 - last line of defence
        return state
