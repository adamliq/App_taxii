"""Configuration access for licoryx_taxii: credentials, proxy, logging, feeds.

Everything the add-on stores is configured through the UCC-generated
Configuration and Inputs pages:

* Credentials (``licoryx_taxii_account.conf``, one stanza per credential).  Every
  field flagged ``"encrypted": true`` in ``globalConfig.json`` (password, API
  key / bearer token, client certificate and key PEM) lives in Splunk's
  built-in credential manager (``storage/passwords``) under the realm
  :data:`taxii2_common.ACCOUNT_REALM`; the ``.conf`` only holds a ``********``
  placeholder.  :func:`get_account` reads the stanza through
  ``solnlib.conf_manager.ConfManager`` with that realm, which transparently
  returns the decrypted values -- exactly how the Splunk ES Threat
  Intelligence Framework keeps TAXII credentials.
* A credential can instead reference a secret that already exists in
  ``storage/passwords`` (``credential_source = splunk``, field
  ``splunk_credential``; e.g. a credential from ES Credential Management).
  :func:`get_account` then reads that secret on every call with the
  caller's session key (:func:`read_splunk_secret`); it is never copied or
  cached.  See :mod:`taxii2_common.splunk_secrets`.
* Proxy and logging (``licoryx_taxii_settings.conf``, stanzas ``proxy`` and
  ``logging``; the proxy password is encrypted under
  :data:`taxii2_common.SETTINGS_REALM`).
* Feeds (``inputs.conf`` stanzas ``taxii2_feed://<name>``), read through the
  ``data/inputs/taxii2_feed`` REST endpoint by :func:`list_feeds` /
  :func:`get_feed`.

Splunk libraries (``solnlib``, ``splunklib``) are imported lazily inside the
functions that need them, so this module (and ``feed_runner``, which uses
:func:`feed_meta`) can be imported and unit tested without Splunk.

Secret values are never logged and never included in exception messages.
"""

import json
import logging
import re

try:  # Python 3
    from urllib.parse import quote as _url_quote, urlparse as _urlparse
except ImportError:  # pragma: no cover - Python 2 is not supported
    from urllib import quote as _url_quote  # type: ignore
    from urlparse import urlparse as _urlparse  # type: ignore

from . import splunk_secrets
from . import (
    ACCOUNT_CONF,
    ACCOUNT_REALM,
    APP_NAME,
    INPUT_TYPE,
    SETTINGS_CONF,
    SETTINGS_REALM,
)
from .client import TaxiiAuth, TaxiiClient, TaxiiError, redact_url, same_origin

__all__ = [
    "ACCOUNT_FIELDS",
    "ACCOUNT_SECRET_FIELDS",
    "NUMERIC_FIELDS",
    "get_account",
    "read_splunk_secret",
    "validate_account",
    "credential_servers",
    "check_account_for_url",
    "check_account_binding",
    "get_proxy",
    "get_log_level",
    "build_proxy_url",
    "build_auth",
    "build_client",
    "list_feeds",
    "get_feed",
    "feed_meta",
    "validate_feed",
    "parse_object_types",
    "is_true",
]

_LOG = logging.getLogger(__name__)

# Fields of a credential stanza (Configuration > Credentials).
ACCOUNT_FIELDS = (
    "server_url",
    "auth_type",
    "credential_source",
    "splunk_credential",
    "username",
    "password",
    "api_key_header",
    "api_key",
    "client_cert_pem",
    "client_key_pem",
    "ca_bundle_pem",
)
# Fields UCC stores in storage/passwords ("encrypted": true).
ACCOUNT_SECRET_FIELDS = ("password", "api_key", "client_cert_pem", "client_key_pem")
# Secret fields replaced by the referenced Splunk secret when
# credential_source is "splunk" (their stored values are then ignored).
ACCOUNT_REFERENCED_FIELDS = ("password", "api_key")

# Fields of the proxy stanza (Configuration > Proxy).
PROXY_FIELDS = (
    "proxy_enabled",
    "proxy_type",
    "proxy_url",
    "proxy_port",
    "proxy_username",
    "proxy_password",
)

# Placeholder UCC leaves in the .conf for encrypted fields.  Seeing it in a
# value returned by ConfManager means decryption did not happen.
_ENCRYPTED_PLACEHOLDER = "********"

# Numeric input fields: name -> (default, minimum, maximum).  Mirrors the
# validators in globalConfig.json.
NUMERIC_FIELDS = {
    "interval": (3600, 60, 86400),
    "initial_lookback": (30, 0, 36500),
    "page_size": (1000, 1, 10000),
    "max_objects_per_run": (0, 0, 100000000),
    "timeout": (60, 5, 600),
    "weight": (60, 1, 100),
}

_VALID_VERSIONS = ("auto", "2.0", "2.1")
_VALID_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
_NAME_RE = re.compile(r"^[a-zA-Z]\w*$")
_URL_RE = re.compile(r"^https://\S+$", re.IGNORECASE)
_STIX_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_CRON_RE = re.compile(r"^\S+(\s+\S+){4}$")

# Stanza keys that must never be returned from list_feeds/get_feed, even if
# someone added them to inputs.conf by hand.
_SECRET_KEY_RE = re.compile(r"(password|passwd|secret|token|api_?key|private|_pem$)", re.I)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def is_true(value):
    """Interpret a Splunk boolean (``1``/``true``/``yes``/``t``/``y``...)."""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in ("1", "true", "t", "yes", "y", "on")


def _clean(value):
    """Return a stripped string, or ``None`` for blank/None."""
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def _to_int(value, default, minimum=None, maximum=None):
    """Parse an int (tolerating ``"10.0"``), falling back to ``default`` and
    clamping to ``[minimum, maximum]``."""
    try:
        if isinstance(value, bool):
            raise ValueError
        number = int(float(str(value).strip()))
    except (TypeError, ValueError, OverflowError):
        number = default
    if minimum is not None and number < minimum:
        number = minimum
    if maximum is not None and number > maximum:
        number = maximum
    return number


def parse_object_types(value):
    """Split a comma-separated STIX type list into a clean list (lower-case,
    deduplicated, order kept).  Accepts a list too."""
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        items = value
    else:
        items = str(value).split(",")
    result = []
    for item in items:
        item = str(item).strip().lower()
        if item and item not in result:
            result.append(item)
    return result


def _conf_manager(session_key, realm):
    from solnlib import conf_manager  # lazy: only available inside Splunk

    return conf_manager.ConfManager(session_key, APP_NAME, realm=realm)


def _get_stanza(session_key, conf_name, realm, stanza):
    """Return a decrypted stanza dict, or ``None`` when the conf file or the
    stanza does not exist.  Other errors (e.g. splunkd unreachable)
    propagate."""
    from solnlib import conf_manager  # lazy

    try:
        conf = _conf_manager(session_key, realm).get_conf(conf_name)
    except conf_manager.ConfManagerException:
        return None
    try:
        return conf.get(stanza)
    except conf_manager.ConfStanzaNotExistException:
        return None


# ---------------------------------------------------------------------------
# Credentials, proxy, logging
# ---------------------------------------------------------------------------

def get_account(session_key, name, resolve_secret=True, secret_reader=None):
    """Return the decrypted fields of credential ``name``.

    Returns ``{}`` when ``name`` is blank (anonymous access).  Raises
    :class:`TaxiiError` with a hint when the credential does not exist or
    its secrets could not be decrypted.  The returned dict contains ``name``
    plus :data:`ACCOUNT_FIELDS` (missing ones as ``None``);
    ``credential_source`` is always ``local`` or ``splunk``.

    For ``credential_source = splunk`` the stored ``password`` / ``api_key``
    are ignored and, when ``resolve_secret`` is true, the referenced Splunk
    secret is read now (:func:`read_splunk_secret`, never cached) and put in
    ``password`` (auth type ``basic``; ``username`` defaults to the
    referenced entry's username when the credential's own is blank) or
    ``api_key`` (``api_key`` / ``bearer``).  ``splunk_ref`` then holds
    ``(app, realm, username)`` of the reference.  ``resolve_secret=False``
    (used when only the TAXII server URL is needed) skips the lookup.
    """
    name = _clean(name)
    if not name:
        return {}
    stanza = _get_stanza(session_key, ACCOUNT_CONF, ACCOUNT_REALM, name)
    if stanza is None:
        raise TaxiiError(
            "Credential '{0}' not found".format(name),
            hint="Create it in Configuration > Credentials, or select an existing "
                 "credential (or none for anonymous access) in the feed.",
        )
    account = {"name": name}
    for field in ACCOUNT_FIELDS:
        value = stanza.get(field)
        account[field] = value if value not in (None, "") else None
    source = splunk_secrets.normalise_source(account.get("credential_source"))
    account["credential_source"] = source
    if source == splunk_secrets.SOURCE_SPLUNK:
        for field in ACCOUNT_REFERENCED_FIELDS:
            account[field] = None
    for field in ACCOUNT_SECRET_FIELDS:
        if account.get(field) == _ENCRYPTED_PLACEHOLDER:
            raise TaxiiError(
                "Could not decrypt field '{0}' of credential '{1}'".format(field, name),
                hint="Re-enter the secret in Configuration > Credentials. The role "
                     "running the input needs the list_storage_passwords capability.",
            )
    if source == splunk_secrets.SOURCE_SPLUNK:
        try:
            ref = splunk_secrets.parse_reference(account.get("splunk_credential"))
        except ValueError as exc:
            raise TaxiiError(
                "Credential '{0}' uses an existing Splunk credential, but {1}".format(
                    name, _lower_first(str(exc)).rstrip(".")),
                hint="Edit the credential in Configuration > Credentials and select the "
                     "existing Splunk credential again.")
        account["splunk_ref"] = ref
        auth_type = (_clean(account.get("auth_type")) or "basic").lower()
        if resolve_secret and auth_type != "none":
            secret = read_splunk_secret(session_key, ref[0], ref[1], ref[2],
                                        fetch=secret_reader, account_name=name)
            if auth_type == "basic":
                account["password"] = secret
                if not _clean(account.get("username")):
                    account["username"] = ref[2]
            else:
                account["api_key"] = secret
    return account


def _lower_first(text):
    return text[:1].lower() + text[1:] if text else text


def _fetch_storage_password(session_key, app, path):
    """GET ``/servicesNS/nobody/<app>/storage/passwords/<path>`` (JSON).

    Returns the parsed body, or ``None`` for HTTP 404.  Other HTTP errors
    propagate as ``splunklib.binding.HTTPError``.
    """
    from solnlib.splunk_rest_client import SplunkRestClient  # lazy
    from splunklib import binding  # lazy

    client = SplunkRestClient(session_key, app, owner="nobody")
    segment = binding.UrlEncoded("storage/passwords/" + path, skip_encode=True)
    try:
        response = client.get(segment, owner="nobody", app=app, output_mode="json")
    except binding.HTTPError as exc:
        if getattr(exc, "status", None) == 404:
            return None
        raise
    return _read_body(response)


def read_splunk_secret(session_key, app, realm, username, fetch=None, account_name=None):
    """Read the secret of an existing ``storage/passwords`` entry.

    The entry is looked up by name in the namespace of its owning ``app``
    (``servicesNS/nobody/<app>``) with ``session_key``: the modular input's
    system session, or the user session of a REST handler / search command
    (the user needs ``list_storage_passwords`` and read access to the entry).
    The answer must be the entry with exactly that username and realm owned
    by ``app``.  The secret (``clear_password``) is returned and never logged,
    cached or included in an error.

    ``fetch(session_key, app, path)`` (tests) defaults to
    :func:`_fetch_storage_password`.  Raises :class:`TaxiiError` with a hint
    when the entry is missing, excluded (:func:`splunk_secrets.exclusion_reason`),
    not readable or has no password.
    """
    realm = realm or ""
    # The messages name only the Licoryx credential, never the referenced
    # app / realm / username: feed errors end up in checkpoints, logs and
    # dashboards that every role can read, while the reference itself is only
    # readable by admin / sc_admin (licoryx_taxii_account.conf).
    what = (u"The Splunk credential referenced by credential '{0}'".format(account_name)
            if account_name else u"The referenced Splunk credential")
    edit_hint = (u"Edit the credential{0} in Configuration > Credentials and select another "
                 u"existing Splunk credential, or store the secret in Licoryx TAXII.".format(
                     u" '{0}'".format(account_name) if account_name else u""))
    reason = splunk_secrets.exclusion_reason(app, realm, username)
    if reason:
        # (the reason may name the owning app: it is not part of the message)
        raise TaxiiError(u"{0} cannot be used: it is an internal or private Splunk "
                         u"credential that Licoryx TAXII may not reference".format(what),
                         hint=edit_hint)
    fetch = fetch or _fetch_storage_password
    path = splunk_secrets.entry_path(realm, username)
    try:
        data = fetch(session_key, app, path)
    except TaxiiError:
        raise
    except Exception as exc:  # noqa: BLE001 - class / status only: may hold the body
        status = getattr(exc, "status", None)
        if status in (401, 403):
            raise TaxiiError(
                u"{0} could not be read: permission denied (HTTP {1})".format(
                    what, status),
                hint=u"Reading it requires the list_storage_passwords capability and read "
                     u"permission on the credential (ES: Configure > General settings > "
                     u"Credentials, or Settings > Users and roles). " + edit_hint)
        raise TaxiiError(
            u"{0} could not be read ({1}{2})".format(
                what, exc.__class__.__name__,
                u", HTTP {0}".format(status) if status else u""),
            hint=u"Check that splunkd is reachable and try again.")
    entry = None
    for candidate in (data or {}).get("entry") or []:
        content = candidate.get("content") or {}
        acl = candidate.get("acl") or content.get("eai:acl") or {}
        if (content.get("username") == username and (content.get("realm") or "") == realm
                and str((acl or {}).get("app") or app) == app):
            entry = content
            break
    if entry is None:
        raise TaxiiError(
            u"{0} was not found or is not shared with Licoryx TAXII".format(what),
            hint=u"Check that the credential still exists (ES: Configure > General "
                 u"settings > Credentials; Splunk: storage/passwords) with the app, realm "
                 u"and username shown for this credential in Configuration > Credentials, "
                 u"and that its sharing is App or Global with read access for the role "
                 u"that runs the feed. " + edit_hint)
    secret = entry.get("clear_password")
    if not isinstance(secret, str) or not secret:
        raise TaxiiError(
            u"{0} has no password".format(what),
            hint=u"Set the password of the credential where it was created (e.g. ES "
                 u"Credential Management). " + edit_hint)
    return secret


def validate_account(params):
    """Problems (list of messages) with the secret source of credential
    ``params`` (a stanza / form payload); empty when it is fine.

    For ``credential_source = splunk``: ``splunk_credential`` must be a valid
    reference (:func:`splunk_secrets.parse_reference`) to an entry that may be
    referenced, and the auth type must use a secret (basic, api_key, bearer).
    Local credentials keep their existing rules (enforced by the form and the
    field validators).
    """
    params = params or {}
    errors = []
    if splunk_secrets.normalise_source(params.get("credential_source")) != \
            splunk_secrets.SOURCE_SPLUNK:
        return errors
    auth_type = (_clean(params.get("auth_type")) or "basic").lower()
    if auth_type == "none":
        errors.append("Authentication type None uses no secret: choose Username / "
                      "password, API key header or Bearer token to use an existing "
                      "Splunk credential, or store the credential in Licoryx TAXII.")
    try:
        app, realm, username = splunk_secrets.parse_reference(params.get("splunk_credential"))
    except ValueError as exc:
        errors.append(str(exc))
    else:
        reason = splunk_secrets.exclusion_reason(app, realm, username)
        if reason:
            errors.append(u"The Splunk credential {0} cannot be used: {1}.".format(
                splunk_secrets.describe_reference(app, realm, username), reason))
    return errors


# ---------------------------------------------------------------------------
# Credential binding: a stored credential is only sent to "its" server
# ---------------------------------------------------------------------------

def credential_servers(account_name, feeds, account=None):
    """URLs whose server (scheme, host, port) may receive credential
    ``account_name``: the credential's own TAXII server URL (``server_url``
    from Configuration > Credentials) and the URL of every configured feed
    that uses the credential."""
    urls = []
    bound = _clean((account or {}).get("server_url"))
    if bound:
        urls.append(bound)
    for feed in feeds or []:
        if _clean(feed.get("account")) == account_name and _clean(feed.get("url")):
            urls.append(_clean(feed.get("url")))
    return urls


def check_account_for_url(url, account_name, feeds, account=None):
    """Refuse to send credential ``account_name`` to the server of ``url``
    unless :func:`credential_servers` names that server (same scheme, host
    and port).  Raises :class:`TaxiiError`; no-op for anonymous access.

    Shared by the form's lookups, verify-on-save and the search commands
    (``url=... account=...``): whatever a request asks for, a stored secret
    only ever goes to a server the credential was configured for.
    """
    account_name = _clean(account_name)
    if not account_name:
        return
    for allowed in credential_servers(account_name, feeds, account):
        if same_origin(allowed, url):
            return
    raise TaxiiError(
        "Credential '{0}' is not configured for {1}: that is not the credential's TAXII "
        "server and it is not used by any configured feed on that server".format(
            account_name, redact_url(url)),
        hint="A stored credential is only sent to its own TAXII server (the "
             "credential's 'TAXII server URL' in Configuration > Credentials) or to "
             "the server of a feed that uses it. Use a URL on that server, or edit the "
             "credential's TAXII server URL.")


def list_feeds_for_session(session_key):
    """:func:`list_feeds` for code that only holds a splunkd session key
    (REST handlers)."""
    from solnlib.splunk_rest_client import SplunkRestClient  # lazy

    return list_feeds(SplunkRestClient(session_key, APP_NAME, owner="nobody"))


def check_account_binding(session_key, url, account_name, feeds_reader=None):
    """:func:`check_account_for_url` with the credential and the feeds read
    from splunkd.  The feeds are only read when the credential's own TAXII
    server URL does not match.  Raises :class:`TaxiiError`."""
    account_name = _clean(account_name)
    if not account_name:
        return
    account = get_account(session_key, account_name, resolve_secret=False)
    if same_origin(account.get("server_url"), url):
        return
    feeds = (feeds_reader or list_feeds_for_session)(session_key)
    check_account_for_url(url, account_name, feeds, account)


def get_proxy(session_key):
    """Return the proxy stanza (decrypted) when the proxy is enabled, else ``{}``."""
    stanza = _get_stanza(session_key, SETTINGS_CONF, SETTINGS_REALM, "proxy")
    if not stanza or not is_true(stanza.get("proxy_enabled")):
        return {}
    proxy = {}
    for field in PROXY_FIELDS:
        value = stanza.get(field)
        proxy[field] = value if value not in (None, "") else None
    if proxy.get("proxy_password") == _ENCRYPTED_PLACEHOLDER:
        raise TaxiiError(
            "Could not decrypt the proxy password",
            hint="Re-enter the proxy password in Configuration > Proxy.",
        )
    return proxy


def get_log_level(session_key):
    """Return the configured log level name (``INFO`` when not set/invalid)."""
    try:
        stanza = _get_stanza(session_key, SETTINGS_CONF, SETTINGS_REALM, "logging")
    except Exception as exc:  # noqa: BLE001 - logging must never break the input
        _LOG.warning("action=get_log_level status=error error=\"%s\"", exc.__class__.__name__)
        return "INFO"
    level = str((stanza or {}).get("loglevel") or "INFO").strip().upper()
    if level == "WARN":
        level = "WARNING"
    return level if level in _VALID_LOG_LEVELS else "INFO"


def build_proxy_url(proxy):
    """Build ``http://[user:pass@]host:port`` from a proxy stanza.

    Returns ``None`` when ``proxy`` is empty/disabled or has no host.  The
    username and password are URL-quoted.  ``proxy_url`` may be a bare host
    or include a scheme (``http://proxy.example.com``) and even a port.
    """
    if not proxy:
        return None
    if "proxy_enabled" in proxy and not is_true(proxy.get("proxy_enabled")):
        return None
    host = _clean(proxy.get("proxy_url"))
    if not host:
        return None
    proxy_type = (_clean(proxy.get("proxy_type")) or "http").lower()
    if proxy_type != "http":
        raise TaxiiError(
            "Unsupported proxy type '{0}'".format(proxy_type),
            hint="Only HTTP proxies are supported (https targets are tunnelled "
                 "with CONNECT). Set the proxy type to http.",
        )
    port = _clean(proxy.get("proxy_port"))
    if "://" in host:
        parsed = _urlparse(host)
        host = parsed.hostname or ""
        if not port and parsed.port:
            port = str(parsed.port)
    else:
        host = host.strip("/")
    if not host:
        return None
    if ":" in host and not host.startswith("["):
        if host.count(":") == 1:  # host:port
            host, embedded_port = host.split(":", 1)
            port = port or embedded_port
        else:  # bare IPv6 literal
            host = "[{0}]".format(host)
    userinfo = ""
    username = _clean(proxy.get("proxy_username"))
    if username:
        userinfo = _url_quote(username, safe="")
        password = proxy.get("proxy_password")
        if password:
            userinfo += ":" + _url_quote(str(password), safe="")
        userinfo += "@"
    url = "http://{0}{1}".format(userinfo, host)
    if port:
        url += ":{0}".format(port)
    return url


def build_auth(account):
    """Build a :class:`TaxiiAuth` from an account dict (``{}`` = anonymous).

    A blank ``auth_type`` is treated as ``basic`` when a username or password
    is present, else ``none``.  Raises :class:`TaxiiError` naming (never
    showing) the missing fields when the credential is incomplete.

    The returned auth carries ``credential_source`` (``local`` / ``splunk``)
    and ``splunk_reference`` (the ``<app>:<realm>:<username>`` reference of
    the Splunk credential the secret was read from, never the secret) for
    diagnostics.
    """
    if not account:
        return TaxiiAuth("none")
    auth_type = (_clean(account.get("auth_type")) or "").lower()
    if not auth_type:
        auth_type = "basic" if (account.get("username") or account.get("password")) else "none"
    auth = TaxiiAuth(
        auth_type=auth_type,
        username=account.get("username"),
        password=account.get("password"),
        api_key_header=account.get("api_key_header"),
        api_key=account.get("api_key"),
        client_cert_pem=account.get("client_cert_pem"),
        client_key_pem=account.get("client_key_pem"),
        ca_bundle_pem=account.get("ca_bundle_pem"),
    )
    auth.credential_source = splunk_secrets.normalise_source(account.get("credential_source"))
    ref = account.get("splunk_ref")
    auth.splunk_reference = (splunk_secrets.encode_reference(*ref)
                             if auth.credential_source == splunk_secrets.SOURCE_SPLUNK and ref
                             else None)
    missing = auth.missing_fields()
    if missing:
        raise TaxiiError(
            "Credential '{0}' is incomplete for auth type '{1}': missing {2}".format(
                account.get("name") or "", auth_type, ", ".join(missing)),
            hint="Edit the credential in Configuration > Credentials and fill in "
                 "the required fields.",
        )
    return auth


def build_client(session_key, feed, logger=None, **client_kwargs):
    """Create a :class:`TaxiiClient` for a feed (inputs.conf stanza dict).

    Uses the feed's ``account`` (decrypted from the credential manager),
    ``taxii_version``, ``timeout`` and -- when ``use_proxy`` is set -- the
    proxy from Configuration > Proxy.  Extra keyword arguments are passed to
    :class:`TaxiiClient` (tests).  Raises :class:`TaxiiError` on
    configuration problems (missing credential, proxy required but disabled).
    """
    feed = feed or {}
    meta = feed_meta(feed)
    auth = build_auth(get_account(session_key, meta.get("account")))
    proxy_url = None
    if meta.get("use_proxy"):
        proxy = get_proxy(session_key)
        proxy_url = build_proxy_url(proxy)
        if not proxy_url:
            raise TaxiiError(
                "Feed '{0}' is set to use the proxy but no proxy is enabled".format(
                    meta.get("name") or ""),
                hint="Enable and configure the proxy in Configuration > Proxy, or "
                     "clear 'Use proxy' on the feed.",
            )
    return TaxiiClient(
        auth=auth,
        version=meta.get("taxii_version") or "auto",
        timeout=meta.get("timeout"),
        proxy_url=proxy_url,
        logger=logger,
        **client_kwargs
    )


# ---------------------------------------------------------------------------
# Feeds (inputs.conf taxii2_feed://<name>)
# ---------------------------------------------------------------------------

def _sanitise_stanza(name, content):
    """Return a feed dict without secrets or ``eai:*`` metadata."""
    feed = {"name": name}
    for key, value in (content or {}).items():
        if key.startswith("eai:") or key == "name":
            continue
        if _SECRET_KEY_RE.search(key):
            continue
        feed[key] = value
    feed["disabled"] = is_true(feed.get("disabled"))
    return feed


def _read_body(response):
    body = getattr(response, "body", response)
    if hasattr(body, "read"):
        body = body.read()
    if isinstance(body, bytes):
        body = body.decode("utf-8")
    return json.loads(body) if body else {}


def list_feeds(service):
    """Return all ``taxii2_feed`` inputs as dicts (no secrets).

    Each dict has ``name``, the stanza fields (url, collection, account,
    interval, index, ...) and ``disabled`` as a bool.  Returns ``[]`` when
    the input type is not registered yet (404).
    """
    from splunklib import binding  # lazy

    path = "data/inputs/{0}".format(INPUT_TYPE)
    try:
        response = service.get(path, owner="nobody", app=APP_NAME, count=0,
                               output_mode="json")
    except binding.HTTPError as exc:
        if getattr(exc, "status", None) == 404:
            return []
        raise
    data = _read_body(response)
    feeds = []
    for entry in data.get("entry") or []:
        name = entry.get("name")
        if not name:
            continue
        feeds.append(_sanitise_stanza(name, entry.get("content")))
    feeds.sort(key=lambda f: f["name"].lower())
    return feeds


def get_feed(service, name):
    """Return the feed called ``name`` (see :func:`list_feeds`).

    Raises :class:`TaxiiError` when it does not exist.
    """
    wanted = _clean(name)
    if not wanted:
        raise TaxiiError("No feed name given", hint="Pass feed=<name>.")
    feeds = list_feeds(service)
    for feed in feeds:
        if feed["name"] == wanted:
            return feed
    for feed in feeds:  # tolerate case differences typed in SPL
        if feed["name"].lower() == wanted.lower():
            return feed
    available = ", ".join(f["name"] for f in feeds)
    raise TaxiiError(
        "Feed '{0}' not found".format(wanted),
        hint=("Configured feeds: " + available) if available else
             "No TAXII 2 feeds are configured. Create one on the Inputs page.",
    )


def get_user_capabilities(service):
    """Return the capabilities (set of str) of the user running a search.

    Reads ``/services/authentication/current-context`` with the search's own
    session, so the answer is about the calling user.
    """
    response = service.get("authentication/current-context", output_mode="json")
    data = _read_body(response)
    capabilities = set()
    for entry in data.get("entry") or []:
        content = entry.get("content") or {}
        values = content.get("capabilities") or []
        if isinstance(values, str):
            values = [values]
        capabilities.update(str(v) for v in values)
    return capabilities


def feed_meta(feed):
    """Normalise a feed stanza into typed settings with defaults and bounds.

    Returns a new dict with:

    * strings: ``name`` (also as ``feed``), ``url``, ``api_root``,
      ``collection``, ``account``, ``index``, ``threat_category``,
      ``description``, ``taxii_version`` (``auto``/``2.0``/``2.1``);
    * ints (clamped to :data:`NUMERIC_FIELDS`): ``interval``,
      ``initial_lookback``, ``page_size``, ``max_objects_per_run``,
      ``timeout``, ``weight``;
    * ``object_types``: list of STIX types; ``use_proxy`` / ``disabled``: bool.
    """
    feed = feed or {}
    meta = {}
    for key in ("name", "url", "api_root", "collection", "account", "index",
                "threat_category", "description"):
        meta[key] = _clean(feed.get(key))
    meta["feed"] = meta["name"]
    version = (_clean(feed.get("taxii_version")) or "auto").lower()
    meta["taxii_version"] = version if version in _VALID_VERSIONS else "auto"
    for key, (default, minimum, maximum) in NUMERIC_FIELDS.items():
        raw = feed.get(key)
        if raw in (None, ""):
            meta[key] = default
        else:
            meta[key] = _to_int(raw, default, minimum, maximum)
    meta["object_types"] = parse_object_types(feed.get("object_types"))
    meta["use_proxy"] = is_true(feed.get("use_proxy"))
    meta["disabled"] = is_true(feed.get("disabled"))
    return meta


def _check_int(params, key, errors, label):
    raw = params.get(key)
    if raw in (None, ""):
        return
    _, minimum, maximum = NUMERIC_FIELDS[key]
    try:
        text = str(raw).strip()
        if not re.match(r"^-?\d+$", text):
            raise ValueError
        number = int(text)
    except ValueError:
        errors.append("{0} must be a whole number between {1} and {2} (got '{3}').".format(
            label, minimum, maximum, raw))
        return
    if number < minimum or number > maximum:
        errors.append("{0} must be between {1} and {2} (got {3}).".format(
            label, minimum, maximum, number))


_USERINFO_ERROR = ("{0} must not contain a user name or password (user:password@host): "
                   "it would be stored in plain text in inputs.conf. Create a credential "
                   "in Configuration > Credentials and select it as the feed's credential.")


def _has_userinfo(url):
    """True when ``url`` carries ``user[:password]@`` in its authority."""
    try:
        parsed = _urlparse(url)
    except ValueError:
        return False
    return bool(parsed.scheme) and "@" in (parsed.netloc or "")


def validate_feed(params):
    """Validate feed parameters; return a list of error messages (empty = OK).

    Used by the modular input's ``validate_input`` (external validation) and
    reusable by search commands that accept ad-hoc parameters.
    """
    params = params or {}
    errors = []

    url = _clean(params.get("url"))
    if not url:
        errors.append("URL is required (https:// Discovery URL or API Root URL).")
    elif not _URL_RE.match(url):
        errors.append("URL must start with https:// and contain no spaces. "
                      "TLS is always required.")
    else:
        try:
            parsed = _urlparse(url)
            if not parsed.hostname:
                raise ValueError
            parsed.port  # noqa: B018 - raises ValueError on a bad port
        except ValueError:
            errors.append("URL '{0}' is not a valid https URL.".format(redact_url(url)))
        else:
            if _has_userinfo(url):
                errors.append(_USERINFO_ERROR.format("URL"))

    api_root = _clean(params.get("api_root"))
    if api_root and _has_userinfo(api_root):
        errors.append(_USERINFO_ERROR.format("API root"))

    if not _clean(params.get("collection")):
        errors.append("Collection (id or title) is required.")

    version = (_clean(params.get("taxii_version")) or "auto").lower()
    if version not in _VALID_VERSIONS:
        errors.append("TAXII version must be auto, 2.0 or 2.1.")

    account = _clean(params.get("account"))
    if account and not _NAME_RE.match(account):
        errors.append("Credential must be the name of an existing credential.")

    interval = _clean(params.get("interval"))
    if interval and not _CRON_RE.match(interval):
        _check_int(params, "interval", errors, "Interval (seconds)")

    _check_int(params, "initial_lookback", errors, "Initial lookback (days)")
    _check_int(params, "page_size", errors, "Page size")
    _check_int(params, "max_objects_per_run", errors, "Max objects per run")
    _check_int(params, "timeout", errors, "Timeout (seconds)")
    _check_int(params, "weight", errors, "Weight")

    types = params.get("object_types")
    if types and str(types).strip():
        bad = [t.strip() for t in str(types).split(",")
               if not _STIX_TYPE_RE.match(t.strip())]
        if bad:
            errors.append("Object types must be a comma-separated list of lower-case "
                          "STIX types, e.g. indicator,malware (invalid: {0}).".format(
                              ", ".join(repr(b) for b in bad)))

    use_proxy = _clean(params.get("use_proxy"))
    if use_proxy and use_proxy.lower() not in ("0", "1", "true", "false", "t", "f",
                                               "yes", "no", "y", "n", "on", "off"):
        errors.append("Use proxy must be 0 or 1.")

    return errors
