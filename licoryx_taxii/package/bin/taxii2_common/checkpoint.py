"""Per-feed checkpoint and health state, stored in the KV store.

One document per feed in the ``licoryx_taxii_checkpoints`` collection (declared
in ``default/collections.conf``) with ``_key`` = feed name.  The document
holds the polling high-water mark (``added_after``), an optional TAXII 2.1
resume token (``next_token``) and the health fields shown by
``| taxii2feeds`` (see :data:`STATE_FIELDS`).

The KV store is used instead of the modular input checkpoint directory so
that search commands (``| taxii2feeds``, ``| taxii2reset``,
``| taxii2test``) running on the search head can read and reset the state,
which also works on Splunk Cloud.

``splunklib`` is imported lazily; :class:`MemoryCheckpoint` offers the same
interface backed by a dict for unit tests.
"""

import copy
import json
import logging

from . import APP_NAME, CHECKPOINT_COLLECTION

try:
    from urllib.parse import urlparse as _urlparse
except ImportError:  # pragma: no cover
    from urlparse import urlparse as _urlparse  # type: ignore

__all__ = [
    "STATE_FIELDS",
    "NEXT_TOKEN_ADDED_AFTER",
    "RANGE_OFFSET",
    "RANGE_ADDED_AFTER",
    "RESUME_TYPES",
    "BOUNDARY_KEYS",
    "RESUME_FIELDS",
    "RESET_GENERATION",
    "FeedCheckpoint",
    "MemoryCheckpoint",
    "connect_service",
]

_LOG = logging.getLogger(__name__)

# Documented state fields and their types (None allowed for optional ones).
STATE_FIELDS = {
    "feed": str,
    "api_root": str,
    "collection_id": str,
    "taxii_version": str,
    "added_after": str,          # high-water mark: next poll asks added_after=this
    "next_token": str,           # 2.1 resume token for an interrupted pagination
    "last_run": float,
    "last_success": float,
    "last_status": str,          # "success" | "partial" | "error"
    "last_error": str,
    "last_hint": str,
    "objects_last_run": int,
    "objects_total": int,
    "pages_last_run": int,
    "duration_ms_last_run": int,
}

# Extra (internal) field written by the feed runner next to ``next_token``:
# the ``added_after`` value of the query the token belongs to.  A TAXII 2.1
# ``next`` token is only meaningful together with the filters of the request
# that produced it, so a resumed pagination must repeat them.
NEXT_TOKEN_ADDED_AFTER = "next_token_added_after"

# TAXII 2.0 resume position of an interrupted pagination: the ``Range``
# offset of the next page and the ``added_after`` of the query it belongs to
# (2.0 has no resume token; resuming by date would skip objects sharing the
# boundary date_added because ``added_after`` is exclusive).
RANGE_OFFSET = "range_offset"
RANGE_ADDED_AFTER = "range_added_after"

# ``match[type]`` filter (normalised) of the query a resume position belongs
# to; the position is discarded when the feed's object types were edited.
RESUME_TYPES = "resume_types"

# TAXII 2.1 servers that send ``more`` without ``next``: an interrupted
# pagination resumes by date, inclusively (``added_after`` 1 ms before the
# last page's date added), so the last page is asked for again.  The
# ``id|modified`` keys of that page are kept to drop those duplicates.
BOUNDARY_KEYS = "boundary_keys"
MAX_BOUNDARY_KEYS = 2000

# Every field describing an in-progress pagination.
RESUME_FIELDS = ("next_token", NEXT_TOKEN_ADDED_AFTER, RANGE_OFFSET, RANGE_ADDED_AFTER,
                 RESUME_TYPES, BOUNDARY_KEYS)

# Written by ``| taxii2reset feed=<name> added_after=...``.  A poll that is
# running while the checkpoint is reset notices the changed value (or the
# deleted document) before its next save and stops without overwriting the
# reset.
RESET_GENERATION = "reset_generation"

# KV store bookkeeping fields stripped from returned documents.
_INTERNAL_KEYS = ("_key", "_user")


def _split_server_uri(server_uri):
    """Return (scheme, host, port) from ``https://127.0.0.1:8089``."""
    parsed = _urlparse(server_uri)
    if not parsed.hostname:
        raise ValueError("invalid server URI")
    port = parsed.port or (443 if parsed.scheme == "https" else 8089)
    return parsed.scheme or "https", parsed.hostname, port


def _management_uri():
    """Best-effort lookup of the local splunkd management URI."""
    try:  # Available inside Splunk's Python.
        import splunk.rest as splunk_rest  # type: ignore

        return splunk_rest.makeSplunkdUri().rstrip("/")
    except Exception:  # noqa: BLE001 - fall through to solnlib
        pass
    try:
        from solnlib import splunkenv

        scheme, host, port = splunkenv.get_splunkd_access_info()
        return "{0}://{1}:{2}".format(scheme, host, port)
    except Exception:  # noqa: BLE001
        return None


def connect_service(session_key, server_uri=None, app=APP_NAME):
    """Create a ``splunklib.client.Service`` from a session key.

    ``server_uri`` (e.g. the modular input's ``inputs.metadata['server_uri']``)
    takes precedence; otherwise the local management URI is discovered.
    """
    from splunklib import client as splunk_client  # lazy

    kwargs = {"token": session_key, "owner": "nobody", "app": app}
    uri = server_uri or _management_uri()
    if uri:
        scheme, host, port = _split_server_uri(uri)
        kwargs.update(scheme=scheme, host=host, port=port)
    return splunk_client.connect(**kwargs)


def _normalise(doc):
    """Strip KV store bookkeeping keys and make sure ``feed`` is set."""
    if not isinstance(doc, dict):
        return {}
    state = dict((k, v) for k, v in doc.items() if k not in _INTERNAL_KEYS)
    if not state.get("feed") and doc.get("_key"):
        state["feed"] = doc["_key"]
    return state


def _serialise(state):
    """JSON round-trip: drop non-JSON values early and copy the dict."""
    return json.loads(json.dumps(state, default=str))


class FeedCheckpoint(object):
    """KV store backed checkpoint store.

    Args:
        session_key: splunkd session key (used to connect lazily).
        service: an existing ``splunklib.client.Service`` (e.g. a search
            command's ``self.service``); takes precedence over ``session_key``.
        collection: KV store collection name.
        server_uri: splunkd management URI (modular input metadata).
    """

    def __init__(self, session_key=None, service=None, collection=CHECKPOINT_COLLECTION,
                 server_uri=None):
        self._session_key = session_key
        self._service = service
        self._server_uri = server_uri
        self.collection = collection
        self._data = None

    # ------------------------------------------------------------ plumbing

    @property
    def service(self):
        if self._service is None:
            if not self._session_key:
                raise ValueError("FeedCheckpoint needs a session_key or a service")
            self._service = connect_service(self._session_key, self._server_uri)
        return self._service

    def _collection_data(self):
        if self._data is None:
            self._data = self.service.kvstore[self.collection].data
        return self._data

    @staticmethod
    def _is_not_found(exc):
        return getattr(exc, "status", None) == 404

    def splunkd_startup_time(self):
        """splunkd's ``startup_time`` (epoch seconds, from ``server/info``),
        or ``None`` when it cannot be read.  Used to tell a KV store that is
        still starting after a restart from one that is down."""
        try:
            value = float(self.service.info["startup_time"])
        except Exception:  # noqa: BLE001 - best effort only
            return None
        return value if value > 0 else None

    # ------------------------------------------------------------ API

    def get(self, feed):
        """Return the state of ``feed`` (``{}`` when there is none)."""
        from splunklib import binding  # lazy

        try:
            doc = self._collection_data().query_by_id(feed)
        except binding.HTTPError as exc:
            if self._is_not_found(exc):
                return {}
            raise
        return _normalise(doc)

    def save(self, feed, state):
        """Upsert the full state document of ``feed``."""
        from splunklib import binding  # lazy

        doc = _serialise(dict(state or {}))
        doc.pop("_user", None)
        doc["_key"] = feed
        doc["feed"] = feed
        body = json.dumps(doc)
        data = self._collection_data()
        try:
            data.update(feed, body)
        except binding.HTTPError as exc:
            if not self._is_not_found(exc):
                raise
            try:
                data.insert(body)
            except binding.HTTPError as exc2:
                # Created concurrently between update and insert: update again.
                if getattr(exc2, "status", None) != 409:
                    raise
                data.update(feed, body)

    def delete(self, feed):
        """Delete the state of ``feed``; a missing document is not an error."""
        from splunklib import binding  # lazy

        try:
            self._collection_data().delete_by_id(feed)
        except binding.HTTPError as exc:
            if not self._is_not_found(exc):
                raise

    def all(self):
        """Return every stored state (list of dicts)."""
        docs = self._collection_data().query()
        return [_normalise(d) for d in (docs or [])]


class MemoryCheckpoint(FeedCheckpoint):
    """In-memory :class:`FeedCheckpoint` for unit tests.

    States are JSON round-tripped on save and copied on read, like the KV
    store.  ``saves`` records every saved state (copies) for assertions;
    set ``fail_on_save`` to an exception to simulate a KV store outage.
    """

    def __init__(self, initial=None):
        super(MemoryCheckpoint, self).__init__(service=object())
        self.docs = {}
        self.saves = []
        self.fail_on_save = None
        self.startup_time = None  # see splunkd_startup_time
        for feed, state in (initial or {}).items():
            self.docs[feed] = _serialise(state)

    def splunkd_startup_time(self):
        return self.startup_time

    def get(self, feed):
        doc = self.docs.get(feed)
        if doc is None:
            return {}
        state = copy.deepcopy(doc)
        state.setdefault("feed", feed)
        return state

    def save(self, feed, state):
        if self.fail_on_save is not None:
            raise self.fail_on_save
        doc = _serialise(dict(state or {}))
        doc.pop("_key", None)
        doc.pop("_user", None)
        doc["feed"] = feed
        self.docs[feed] = doc
        self.saves.append(copy.deepcopy(doc))

    def delete(self, feed):
        self.docs.pop(feed, None)

    def all(self):
        return [self.get(feed) for feed in sorted(self.docs)]
