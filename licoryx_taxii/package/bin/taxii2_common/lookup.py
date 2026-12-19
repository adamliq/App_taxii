"""Logic behind the guided "create feed" UI (no Splunk imports).

The UCC Inputs form asks the TAXII server itself for the choices a feed
needs, the way the Splunk ES Threat Intelligence Framework's TAXII feed
editor does:

* ``GET /servicesNS/nobody/licoryx_taxii/licoryx_taxii_api_roots`` lists the API
  roots of the discovery URL typed in the form (handler
  ``bin/taxii2_rh_api_roots.py``);
* ``GET /servicesNS/nobody/licoryx_taxii/licoryx_taxii_collections`` lists the
  collections of the chosen API root (handler ``bin/taxii2_rh_collections.py``);
* the feed's own REST handler (``bin/taxii2_rh_feed.py``) resolves the API
  root and collection again before a feed is saved and rejects the save with
  the TAXII error and hint when they cannot be resolved or are not readable.

This module holds everything those handlers do that does not need splunkd,
so it is unit tested against ``tests/mock_taxii_server.py``:

* :func:`normalise_params` - clean and validate the query parameters;
* :func:`list_api_root_choices` / :func:`list_collection_choices` - turn
  the TAXII documents into dropdown entries (``label`` / ``value``);
* :func:`verify_feed` - the verify-on-save check;
* :func:`error_text` - one friendly line (message + hint) for a failure;
* :func:`capabilities_from_context` / :func:`has_capability` - parse
  ``/services/authentication/current-context``.

Secrets are never part of any value returned here: the dropdown entries only
carry URLs (redacted for display), titles, ids and flags.
"""

import re
import time

try:  # Python 3
    from urllib import parse as urllib_parse
except ImportError:  # pragma: no cover - Python 2 is not supported
    import urlparse as urllib_parse  # type: ignore

from . import config
from .client import TaxiiError, redact_url

__all__ = [
    "LOOKUP_ARGS",
    "LOOKUP_TIMEOUT",
    "VERIFY_TIMEOUT",
    "REQUIRED_CAPABILITY",
    "NO_READ_SUFFIX",
    "normalise_params",
    "is_plausible_url",
    "lookup_feed",
    "list_api_root_choices",
    "list_collection_choices",
    "verify_feed",
    "error_text",
    "capabilities_from_context",
    "has_capability",
    "SKIP_FIELD",
    "run_lookup",
    "should_verify",
    "run_verification",
    "verification_error",
]

# Query parameters accepted by the lookup endpoints.  UCC sends the values of
# the dropdown's "dependencies" (plus count / output_mode, handled by splunkd).
LOOKUP_ARGS = ("url", "account", "api_root", "taxii_version", "use_proxy")

# Per-request timeout (seconds) of lookups made while the user fills in the
# form, and of the verify-on-save check.  Splunk Web gives up on splunkd
# after 30 s, and a lookup makes two or three sequential requests.  Lookups
# never retry.
LOOKUP_TIMEOUT = 10
VERIFY_TIMEOUT = 10

# Budget for fetching API root titles: the dropdown still works (labels fall
# back to URLs) when titles cannot all be read in time.
TITLE_BUDGET_SECONDS = 12
MAX_TITLE_LOOKUPS = 20

# Capability required to call the lookup endpoints (they decrypt a stored
# credential and make outbound requests with it).  Also declared in
# restmap.conf (globalConfig options.restHandlers[].capabilities).
REQUIRED_CAPABILITY = "list_storage_passwords"

# Appended to the label of collections the credential cannot read.
NO_READ_SUFFIX = u" \u2014 no read access"

MAX_LABEL = 300

# Form-only checkbox of the feed form: "Save without verifying the
# connection".  The feed REST handler removes it from the payload, so it is
# never written to inputs.conf.
SKIP_FIELD = "skip_verification"

API_ROOTS = "api_roots"
COLLECTIONS = "collections"

_NAME_RE = re.compile(r"^[a-zA-Z]\w*$")
_VERSIONS = ("auto", "2.0", "2.1")
_TRUE = ("1", "true", "t", "yes", "y", "on")


def _clean(value):
    # splunkd hands admin handlers every argument as a list, and an empty
    # query argument (``api_root=``) as ``[None]``.
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    if value is None:
        return ""
    return str(value).strip()


def is_plausible_url(url, allow_http=False):
    """True when ``url`` looks like a complete https URL worth contacting.

    The form sends a lookup for every keystroke in the URL field; half-typed
    values (``https://taxii.exa``) are answered with an empty list instead of
    an error.  A host needs a dot, or be ``localhost`` or an IP literal.
    """
    if not url or any(ch.isspace() for ch in url):
        return False
    try:
        parts = urllib_parse.urlsplit(url)
        host = parts.hostname or ""
        parts.port  # noqa: B018 - raises ValueError for a bad port
    except ValueError:
        return False
    schemes = ("https", "http") if allow_http else ("https",)
    if parts.scheme.lower() not in schemes or not host:
        return False
    if "@" in (parts.netloc or ""):
        return False
    if host == "localhost" or ":" in host:
        return True
    if "." not in host or host.endswith(".") and host.count(".") == 1:
        return False
    tld = host.rstrip(".").rsplit(".", 1)[-1]
    return bool(tld)


def normalise_params(raw, allow_http=False):
    """Clean the lookup query parameters.

    Returns ``(params, problem)``: ``params`` is a dict with ``url``,
    ``account``, ``api_root``, ``taxii_version`` and ``use_proxy`` (bool);
    ``problem`` is ``None`` when the lookup can run, ``"incomplete"`` when
    the URL is missing or not (yet) a plausible URL (answer with no choices),
    or an error message for invalid values.
    """
    raw = raw or {}
    params = {
        "url": _clean(raw.get("url")),
        "account": _clean(raw.get("account")),
        "api_root": _clean(raw.get("api_root")),
        "taxii_version": (_clean(raw.get("taxii_version")) or "auto").lower(),
        "use_proxy": _clean(raw.get("use_proxy")).lower() in _TRUE,
    }
    if params["account"] and not _NAME_RE.match(params["account"]):
        return params, "Credential must be the name of an existing credential."
    if params["taxii_version"] not in _VERSIONS:
        return params, "TAXII version must be auto, 2.0 or 2.1."
    if len(params["url"]) > 2048 or len(params["api_root"]) > 2048:
        return params, "URL is too long."
    if params["api_root"] and "@" in urllib_parse.urlsplit(params["api_root"]).netloc:
        return params, "API root must not contain a user name or password."
    if not is_plausible_url(params["url"], allow_http=allow_http):
        return params, "incomplete"
    return params, None


def lookup_feed(params, timeout=LOOKUP_TIMEOUT):
    """Feed dict for ``config.build_client`` from normalised lookup params."""
    return {
        "name": "ui_lookup",
        "url": params.get("url"),
        "account": params.get("account"),
        "taxii_version": params.get("taxii_version") or "auto",
        "use_proxy": "1" if params.get("use_proxy") else "0",
        "timeout": str(int(timeout)),
    }


def _label(text):
    text = " ".join(str(text).split())
    if len(text) > MAX_LABEL:
        text = text[:MAX_LABEL - 3] + "..."
    return text


def _ordered_roots(info):
    """API root URLs of a :meth:`TaxiiClient.describe_discovery` result,
    default first, and the default (or ``None``)."""
    roots = list(info.get("roots") or [])
    default = info.get("default")
    if default:
        if default in roots:
            roots.remove(default)
        roots.insert(0, default)
    return roots, default


def list_api_root_choices(client, url, clock=time.time):
    """Return dropdown entries for the API roots behind ``url``.

    Each entry is a dict of strings: ``name`` (sort key), ``label``
    (``"<title> - <url> (default)"``), ``value`` (the API root URL, stored in
    the feed's ``api_root``), ``url`` (redacted), ``title``, ``is_default``
    (``"1"``/``"0"``), ``kind`` (``api_root`` or ``url_is_api_root``).

    When ``url`` is an API root itself a single entry is returned whose
    value is ``url``.  Raises :class:`TaxiiError` when the URL cannot be read.
    """
    info = client.describe_discovery(url)
    url = info["url"]
    if not info["is_discovery"]:
        title = str(info["data"].get("title") or "").strip()
        label = u"{0} \u2014 {1} (this URL is an API root)".format(
            title or "API root", redact_url(url))
        return [_root_entry(0, url, title, True, label, "url_is_api_root")]

    # Relative api_roots are resolved against the final URL after redirects,
    # exactly like TaxiiClient.resolve_api_root (poller, verify-on-save).
    roots, default = _ordered_roots(info)
    if not roots:
        raise TaxiiError(
            "The discovery document at {0} lists no API roots".format(redact_url(url)),
            url=url,
            hint="Enter the API root URL directly as the TAXII URL, or ask the TAXII "
                 "provider which API root to use.")

    deadline = clock() + TITLE_BUDGET_SECONDS
    entries = []
    titles_ok = True
    for index, root in enumerate(roots):
        title = ""
        if titles_ok and index < MAX_TITLE_LOOKUPS and clock() < deadline:
            try:
                title = str(client.get_api_root(root).get("title") or "").strip()
            except TaxiiError as exc:
                # A root we cannot read is still listed (by URL); stop asking
                # when the server is unreachable to stay within the time budget.
                if exc.status is None:
                    titles_ok = False
        is_default = root == default
        label = u"{0}{1}{2}".format(
            (title + u" \u2014 ") if title else "",
            redact_url(root),
            " (default)" if is_default else "")
        entries.append(_root_entry(index, root, title, is_default, label, "api_root"))
    return entries


def _root_entry(index, root, title, is_default, label, kind):
    return {
        "name": "{0:03d}".format(index),
        "label": _label(label),
        "value": root,
        "url": redact_url(root),
        "title": title or "",
        "is_default": "1" if is_default else "0",
        "kind": kind,
    }


def _choose_api_root(client, url, api_root):
    """API root whose collections a lookup lists, or ``None`` for "no choices".

    The form sends a lookup on every change of the API root field (also while
    a value is being typed) and may send an API root left over from a
    previous URL, so a lookup is stricter and cheaper than
    ``TaxiiClient.resolve_api_root`` (used by verify-on-save and the poller):

    * blank -> the server default (else the first listed root): what a blank
      API root field saves;
    * an API root URL (absolute or ``/``-relative) -> used only when the
      discovery document of the *current* URL lists it.  Any other URL is a
      stale value left over from a previous URL (the API root field is blank
      then) and is ignored: the default is listed, matching what is saved,
      and the stale host is never contacted;
    * a name -> the listed root whose last path segment matches; anything
      else (e.g. a half-typed value) gives no choices and no error, without
      fetching every root to compare titles.

    When ``url`` is an API root itself it is always the one listed.
    """
    info = client.describe_discovery(url)
    if not info["is_discovery"]:
        return info["url"]
    roots, default = _ordered_roots(info)
    wanted = (api_root or "").strip()
    if wanted:
        listed = client.match_listed_root(roots, wanted, info["base"])
        if listed:
            return listed
        if "://" not in wanted and not wanted.startswith("/"):
            return None
    if default:
        return default
    if roots:
        return roots[0]
    raise TaxiiError(
        "The discovery document at {0} lists no API roots".format(redact_url(info["url"])),
        url=info["url"],
        hint="Enter the API root URL directly as the TAXII URL, or ask the TAXII "
             "provider which API root to use.")


def list_collection_choices(client, url, api_root=None):
    """Return dropdown entries for the collections of the chosen API root.

    Entry fields (strings): ``name`` (sort key), ``label``
    (``"Title (id)"`` + :data:`NO_READ_SUFFIX` when ``can_read`` is false),
    ``value`` (collection id, stored in the feed's ``collection``), ``id``,
    ``title``, ``can_read`` / ``can_write`` (``"1"``/``"0"``),
    ``api_root`` (redacted URL of the API root that was listed).

    Returns ``[]`` when ``api_root`` is a name no listed root has (e.g. while
    it is being typed).  Raises :class:`TaxiiError` when the API root or its
    collections cannot be read.
    """
    root = _choose_api_root(client, url, api_root)
    if root is None:
        return []
    collections = client.list_collections(root)
    entries = []
    seen = set()
    for coll in collections:
        coll_id = str(coll.get("id") or "").strip()
        if not coll_id or coll_id in seen:
            continue
        seen.add(coll_id)
        title = str(coll.get("title") or "").strip()
        can_read = coll.get("can_read") is not False
        label = u"{0} ({1})".format(title or "untitled", coll_id)
        if not can_read:
            label += NO_READ_SUFFIX
        entries.append({
            "name": "{0:04d}".format(len(entries)),
            "label": _label(label),
            "value": coll_id,
            "id": coll_id,
            "title": title,
            "can_read": "1" if can_read else "0",
            "can_write": "1" if coll.get("can_write") is True else "0",
            "api_root": redact_url(root),
        })
    return entries


def verify_feed(client, feed):
    """Resolve a feed's API root and collection like the poller will.

    ``feed`` is a feed dict (``url``, ``api_root``, ``collection``).  Returns
    ``{"api_root", "collection_id", "collection_title", "taxii_version"}``
    (API root redacted).  Raises :class:`TaxiiError` when the API root or the
    collection cannot be resolved, or the collection is not readable
    (``can_read`` false).
    """
    url = str(feed.get("url") or "").strip()
    api_root = str(feed.get("api_root") or "").strip() or None
    collection = str(feed.get("collection") or "").strip()
    root = client.resolve_api_root(url, api_root)
    coll = client.resolve_collection(root, collection)
    coll_id = str(coll.get("id") or "")
    title = str(coll.get("title") or "")
    if coll.get("can_read") is False:
        raise TaxiiError(
            "Collection '{0}' ({1}) does not allow this credential to read objects "
            "(can_read is false)".format(title or "untitled", coll_id),
            url=root,
            hint="Ask the TAXII provider to grant read access to the credential, or "
                 "choose another collection.")
    return {
        "api_root": redact_url(root),
        "collection_id": coll_id,
        "collection_title": title,
        "taxii_version": client.version,
    }


def error_text(exc, prefix=None):
    """One user-facing line for a failure: ``prefix: message. hint``.

    Only :class:`TaxiiError` text is shown (it never contains secrets); any
    other exception is reduced to its class name.
    """
    if isinstance(exc, TaxiiError):
        text = str(exc.message or "").strip().rstrip(".")
        if exc.status:
            text += " (HTTP {0})".format(exc.status)
        text += "."
        hint = str(exc.hint or "").strip()
        if hint:
            text += " " + hint
            if hint[-1] not in ".!?":
                text += "."
    else:
        text = "Unexpected error ({0}).".format(exc.__class__.__name__)
    if prefix:
        text = "{0}: {1}".format(prefix, text)
    return text


def capabilities_from_context(data):
    """Capabilities (set) from a JSON ``authentication/current-context`` reply."""
    capabilities = set()
    for entry in (data or {}).get("entry") or []:
        values = (entry.get("content") or {}).get("capabilities") or []
        if isinstance(values, str):
            values = [values]
        capabilities.update(str(v) for v in values)
    return capabilities


def has_capability(capabilities, required=REQUIRED_CAPABILITY):
    """True when ``required`` is among ``capabilities``."""
    return required in (capabilities or ())


# ---------------------------------------------------------------------------
# Entry points used by the REST handlers (bin/taxii2_rh_*.py)
# ---------------------------------------------------------------------------

def run_lookup(kind, raw_params, session_key, build_client=None, allow_http=False,
               logger=None, check_account=None):
    """Answer a dropdown lookup.

    ``kind`` is :data:`API_ROOTS` or :data:`COLLECTIONS`; ``raw_params`` the
    query parameters (values may be lists, as in ``callerArgs.data``).
    Returns a list of entries (empty while the URL is incomplete).  Raises
    ``ValueError`` for invalid parameters and :class:`TaxiiError` when the
    server cannot be queried.

    A stored credential (``account``) is only used when the URL is on the
    credential's own TAXII server or on the server of a feed that uses it
    (``check_account``, default
    :func:`taxii2_common.config.check_account_binding`); otherwise
    ``ValueError`` (HTTP 400) is raised before any outbound request.  These
    lookups are GET requests, which Splunk Web does not protect with its
    CSRF form key, so the binding is enforced from the stored configuration
    and never from request headers.  ``build_client`` defaults to
    :func:`taxii2_common.config.build_client` (credential decrypted from
    storage/passwords with ``session_key``); the client never retries and
    times out after :data:`LOOKUP_TIMEOUT` seconds per request.
    """
    if kind not in (API_ROOTS, COLLECTIONS):
        raise ValueError("Unknown lookup '{0}'".format(kind))
    params, problem = normalise_params(raw_params, allow_http=allow_http)
    if problem == "incomplete":
        return []
    if problem:
        raise ValueError(problem)
    if params["account"]:
        try:
            (check_account or config.check_account_binding)(
                session_key, params["url"], params["account"])
        except TaxiiError as exc:
            raise ValueError(error_text(exc))
    build = build_client or config.build_client
    client = build(session_key, lookup_feed(params), logger=logger, max_retries=0)
    if kind == API_ROOTS:
        return list_api_root_choices(client, params["url"])
    return list_collection_choices(client, params["url"], params["api_root"])


def should_verify(feed):
    """``(verify, reason)`` for a feed about to be saved.

    Verification is skipped when the form's :data:`SKIP_FIELD` checkbox is
    ticked or the feed is (or is being saved as) disabled.
    """
    if config.is_true((feed or {}).get(SKIP_FIELD)):
        return False, "skip_verification"
    if config.is_true((feed or {}).get("disabled")):
        return False, "disabled"
    return True, None


def run_verification(feed, session_key, build_client=None, logger=None, check_account=None,
                     **client_kwargs):
    """Verify a feed (see :func:`verify_feed`) with a short timeout and no
    retries; ``feed`` is the complete feed dict (stored values merged with
    the edit).  The feed's credential must be configured for the feed's
    server (``check_account``, see :func:`run_lookup`).  Raises
    :class:`TaxiiError` on failure."""
    feed = dict(feed or {})
    account = str(feed.get("account") or "").strip()
    if account:
        (check_account or config.check_account_binding)(
            session_key, str(feed.get("url") or "").strip(), account)
    meta = config.feed_meta(feed)
    feed["timeout"] = str(min(meta["timeout"], VERIFY_TIMEOUT))
    build = build_client or config.build_client
    client_kwargs.setdefault("max_retries", 0)
    client = build(session_key, feed, logger=logger, **client_kwargs)
    return verify_feed(client, feed)


def verification_error(exc):
    """Message shown in the form when verify-on-save fails."""
    return error_text(exc, prefix="Could not verify the TAXII feed") + (
        " Correct the settings, or tick 'Save without verifying the connection' "
        "to save the feed anyway.")
