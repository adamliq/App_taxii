"""Step-by-step TAXII 2 connection diagnostics (``| taxii2test``).

:func:`run_diagnostics` walks through everything a feed needs, in order, and
returns one row per check so that an administrator can see exactly where a
connection breaks and what to do about it::

    1  configuration   URL is https, collection given, credential complete,
                       CA bundle / client certificate loadable
    2  dns             host name resolves (WARN when a proxy is used: the
                       proxy resolves the name, not Splunk)
    3  tls             TCP connect + TLS handshake with the client's own
                       verifying SSL context; protocol, cipher, certificate
                       subject / issuer / expiry (WARN when a proxy is used)
    4  discovery       GET the configured URL (discovery document or API root)
    5  api_root        resolved API root: title, versions, max_content_length,
                       negotiated TAXII version
    6  authentication  derived from 401 / 403 answers in steps 4-5
    7  collections     collections of the API root, can_read / can_write
    8  collection      the configured collection (id, alias or title)
    9  objects         fetch ``sample`` objects: count, types, date-added range
    10 checkpoint      stored feed state (last run / status / error / added_after)

Rows are dicts with the keys of :data:`ROW_FIELDS` (``step``, ``check``,
``status``, ``duration_ms``, ``detail``, ``remediation``).  ``status`` is one
of ``PASS``, ``WARN``, ``FAIL`` or ``SKIP``.  Every WARN and FAIL row carries
remediation text; a step whose prerequisite failed is reported as SKIP with
the reason.  :func:`run_diagnostics` never raises.

Secrets are never included: credentials are described through
``TaxiiAuth.redacted()``-style "set / not set" flags, URLs go through
``client.redact_url`` and only :class:`~taxii2_common.client.TaxiiError`
messages / hints (which are secret-free by contract) are reported.

The module also hosts small helpers shared by the custom search commands
(:func:`compute_health`, :func:`config_failure_rows`, :class:`CommandSupport`
and value formatting helpers).  Like every module in ``taxii2_common`` it has
no module-level Splunk imports, so it can be unit tested without Splunk;
``solnlib`` and the ``config`` module are imported lazily.
"""

import collections
import logging
import re
import socket
import ssl
import time
import urllib.parse as urllib_parse

from . import TAXII_20, TAXII_21
from .client import TaxiiError, ensure_trailing_slash, redact_url

__all__ = [
    "PASS", "WARN", "FAIL", "SKIP",
    "STEPS", "ROW_FIELDS", "CERT_EXPIRY_WARN_DAYS",
    "run_diagnostics", "config_failure_rows", "compute_health",
    "CommandSupport", "UsageError", "to_bool", "to_int", "to_float", "bool_str", "format_epoch",
    "split_list",
]

PASS = "PASS"
WARN = "WARN"
FAIL = "FAIL"
SKIP = "SKIP"

# Ordered (step number, check name) pairs.
STEPS = (
    (1, "configuration"),
    (2, "dns"),
    (3, "tls"),
    (4, "discovery"),
    (5, "api_root"),
    (6, "authentication"),
    (7, "collections"),
    (8, "collection"),
    (9, "objects"),
    (10, "checkpoint"),
)

ROW_FIELDS = ("step", "check", "status", "duration_ms", "detail", "remediation")

# A server certificate expiring sooner than this is reported as WARN.
CERT_EXPIRY_WARN_DAYS = 14

# Upper bound for the number of objects requested by the "objects" step.
MAX_SAMPLE = 1000

# Maximum number of collection titles / API roots listed in a detail.
_MAX_LISTED = 10

_AUTH_REMEDIATION = {
    401: ("The TAXII server rejected the credential (HTTP 401). In Configuration > "
          "Credentials check the account used by this feed: the auth type, the "
          "username/password, the API key header name and the API key / bearer "
          "token. Re-enter the secret if it was rotated."),
    403: ("The credential was accepted but is not authorised (HTTP 403). Ask the "
          "TAXII provider to grant this account read access to the API root and "
          "collection."),
}


# --------------------------------------------------------------------------
# Generic value helpers (also used by the search commands)
# --------------------------------------------------------------------------

def to_bool(value, default=False):
    """Interpret Splunk-style truthy values (``1``, ``true``, ``yes``, ``t``, ``y``, ``on``)."""
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value).strip().lower()
    if text in ("1", "true", "t", "yes", "y", "on", "enabled"):
        return True
    if text in ("0", "false", "f", "no", "n", "off", "disabled"):
        return False
    return default


def to_int(value, default=None):
    """``int(value)`` or ``default`` when it is not a number."""
    if value is None or value == "" or isinstance(value, bool):
        return default
    try:
        return int(float(value))
    except (TypeError, ValueError, OverflowError):
        return default


def to_float(value, default=None):
    """``float(value)`` or ``default`` when it is not a number."""
    if value is None or value == "" or isinstance(value, bool):
        return default
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return default


def bool_str(value):
    """``"true"`` / ``"false"`` for search output."""
    return "true" if to_bool(value) else "false"


def format_epoch(epoch):
    """Human readable UTC time for epoch seconds, or ``""``."""
    value = to_float(epoch)
    if value is None:
        return ""
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(value))
    except (ValueError, OverflowError, OSError):
        return ""


def split_list(value):
    """Split a comma separated string (or list) into stripped non-empty items."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        items = value
    else:
        items = str(value).split(",")
    return [str(i).strip() for i in items if i is not None and str(i).strip()]


def _short(text, limit=500):
    text = "" if text is None else str(text)
    return text if len(text) <= limit else text[:limit] + "..."


def _error_text(exc):
    """Secret-free one-line description of an exception."""
    if isinstance(exc, TaxiiError):
        return exc.message
    # Unexpected exception: the class name only.  Its text may contain
    # secrets (http.client echoes invalid header values, for instance).
    text = exc.__class__.__name__
    status = getattr(exc, "status", None)
    if isinstance(status, int):
        text += " (HTTP {0})".format(status)
    return text


def _error_hint(exc, default):
    hint = getattr(exc, "hint", None)
    return hint or default


# --------------------------------------------------------------------------
# Feed health (``| taxii2feeds``)
# --------------------------------------------------------------------------

def compute_health(state, interval, now=None):
    """Return ``never_run``, ``error``, ``stale`` or ``ok`` for a feed.

    * ``never_run``: no checkpoint / no ``last_run``.
    * ``error``: the last run failed (``last_status == "error"``).
    * ``stale``: no successful run yet, or ``last_success`` is older than
      3 x ``interval`` seconds (``interval`` that is not a number of seconds,
      e.g. a cron expression, disables the staleness test).
    * ``ok`` otherwise.
    """
    now = time.time() if now is None else now
    state = state or {}
    if to_float(state.get("last_run")) is None:
        return "never_run"
    if str(state.get("last_status") or "").lower() == "error":
        return "error"
    last_success = to_float(state.get("last_success"))
    if last_success is None:
        return "stale"
    seconds = to_int(interval)
    if seconds and seconds > 0 and now - last_success > 3 * seconds:
        return "stale"
    return "ok"


# --------------------------------------------------------------------------
# Diagnostics
# --------------------------------------------------------------------------

def _row(step, check, status, duration_ms, detail, remediation=""):
    return collections.OrderedDict((
        ("step", step),
        ("check", check),
        ("status", status),
        ("duration_ms", int(duration_ms)),
        ("detail", detail or ""),
        ("remediation", remediation or ""),
    ))


def config_failure_rows(message, hint=None):
    """Diagnostic rows for a configuration that could not even be loaded.

    Used by ``| taxii2test`` when the feed or its credential cannot be read
    (unknown feed, missing account, invalid proxy ...): step 1 is FAIL and all
    later steps are SKIP.
    """
    rows = [_row(1, "configuration", FAIL, 0, message,
                 hint or "Fix the feed / credential configuration and run the test again.")]
    for number, name in STEPS[1:]:
        rows.append(_row(number, name, SKIP, 0, "Skipped: the configuration could not be loaded."))
    return rows


class _Timer(object):
    def __init__(self):
        self.start = time.time()

    @property
    def ms(self):
        return int((time.time() - self.start) * 1000)


def _versions_of(info):
    """TAXII versions ("2.0" / "2.1") advertised by API root information."""
    found = []
    for raw in info.get("versions") or []:
        text = str(raw).lower().replace(" ", "")
        if "version=2.1" in text or text == "taxii-2.1":
            found.append(TAXII_21)
        elif "version=2.0" in text or text == "taxii-2.0":
            found.append(TAXII_20)
    return found


def _cert_name(name_tuples, preferred=("commonName",)):
    """Pick a readable name out of ``getpeercert()``'s subject/issuer tuples."""
    values = {}
    for rdn in name_tuples or ():
        for key, value in rdn:
            values.setdefault(key, value)
    for key in preferred + ("organizationName", "organizationalUnitName"):
        if key in values:
            return values[key]
    return ""


def _ssl_context_for(client):
    """The client's verifying SSL context (raises TaxiiError on bad PEM)."""
    context = getattr(client, "ssl_context", None)
    if context is not None:
        return context
    # Defensive fallback for clients without the public property: build an
    # equivalent verifying context from the credential's CA bundle.
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    auth = getattr(client, "auth", None)
    if auth is not None and getattr(auth, "ca_bundle_pem", None):
        context.load_verify_locations(cadata=auth.ca_bundle_pem)
    return context


class _Diagnostics(object):
    """State shared between the steps of one diagnostic run."""

    def __init__(self, client, url, api_root, collection, sample, checkpoint_state,
                 account_name):
        self.client = client
        self.url = (url or "").strip()
        self.api_root = (api_root or "").strip() or None
        self.collection = (collection or "").strip() or None
        self.sample = max(1, min(to_int(sample, 1) or 1, MAX_SAMPLE))
        self.checkpoint_state = checkpoint_state
        self.account_name = account_name or ""
        self.rows = []
        self.parts = None
        self.host = None
        self.port = None
        self.scheme = None
        self.url_ok = False         # URL can be requested at all
        self.http_ready = False     # configuration OK for HTTP requests
        self.network_ok = False     # DNS + TLS did not fail
        self.discovery_ok = False
        self.discovery_error = None
        self.api_root_url = None
        self.api_root_error = None
        self.collections = None
        self.collection_obj = None
        self.tls_material_ok = True  # CA bundle / client cert loadable
        self.proxy = bool(getattr(client, "uses_proxy", False) or
                          getattr(client, "proxy_url", None))

    # ------------------------------------------------------------ plumbing

    def add(self, step, check, status, timer, detail, remediation=""):
        if status in (WARN, FAIL) and not remediation:
            remediation = "Review the detail of this check."
        self.rows.append(_row(step, check, status, timer.ms if timer else 0,
                              detail, remediation))

    def skip(self, step, check, reason):
        self.rows.append(_row(step, check, SKIP, 0, "Skipped: " + reason))

    def run(self):
        steps = (self.step_configuration, self.step_dns, self.step_tls,
                 self.step_discovery, self.step_api_root, self.step_authentication,
                 self.step_collections, self.step_collection, self.step_objects,
                 self.step_checkpoint)
        for (number, name), func in zip(STEPS, steps):
            timer = _Timer()
            try:
                func(number, name, timer)
            except Exception as exc:  # noqa: BLE001 - diagnostics never raise
                self.add(number, name, FAIL, timer,
                         "Unexpected error: " + _error_text(exc),
                         _error_hint(exc, "Check the licoryx_taxii command log "
                                          "(licoryx_taxii_commands.log) for details."))
        return self.rows

    # ------------------------------------------------------------ 1 configuration

    def step_configuration(self, number, name, timer):
        client = self.client
        auth = getattr(client, "auth", None)
        details = []
        warnings = []
        failures = []
        remediation = []

        # URL --------------------------------------------------------------
        if not self.url:
            failures.append("no URL configured")
            remediation.append("Set the feed URL to the TAXII discovery URL or API root URL "
                               "(https://...).")
        else:
            try:
                self.parts = urllib_parse.urlsplit(self.url)
                self.scheme = (self.parts.scheme or "").lower()
                self.host = self.parts.hostname
                self.port = self.parts.port or (443 if self.scheme == "https" else 80)
            except ValueError:
                self.parts = None
            if self.parts is None or not self.host or self.scheme not in ("http", "https"):
                failures.append("URL {0} is not a valid http(s) URL".format(
                    redact_url(self.url)))
                remediation.append("Use a full URL such as https://taxii.example.com/taxii2/.")
            elif self.scheme == "http":
                if getattr(client, "allow_http", False):
                    warnings.append("URL uses plain http (only allowed in tests)")
                    remediation.append("Use an https URL; TAXII servers must be reached "
                                       "over TLS.")
                    self.url_ok = True
                else:
                    failures.append("URL {0} is not https".format(redact_url(self.url)))
                    remediation.append("TAXII servers must be reached over https. Change "
                                       "the URL to https://...")
            else:
                self.url_ok = True
            if self.url_ok:
                details.append("url={0}".format(redact_url(self.url)))
                if self.parts.username or self.parts.password:
                    warnings.append("URL contains user-info")
                    remediation.append("Remove the user name/password from the URL and "
                                       "use a credential instead.")

        # Collection / API root --------------------------------------------
        if self.api_root:
            details.append("api_root={0}".format(redact_url(self.api_root)))
        if self.collection:
            details.append("collection={0}".format(self.collection))
        else:
            warnings.append("no collection configured")
            remediation.append("Set the collection (id or title); run | taxii2collections "
                               "to list the available collections.")

        # Version / proxy / timeout ----------------------------------------
        details.append("taxii_version={0}".format(
            getattr(client, "configured_version", None) or getattr(client, "version", "auto")))
        details.append("proxy={0}".format(
            redact_url(getattr(client, "proxy_url", None)) if self.proxy else "none"))
        timeout = getattr(client, "timeout", None)
        if timeout:
            details.append("timeout={0:g}s".format(float(timeout)))

        # Credential ------------------------------------------------------
        auth_ok = True
        if auth is not None:
            auth_type = getattr(auth, "auth_type", "none")
            desc = "account={0} auth_type={1}".format(self.account_name or "(none)", auth_type)
            source = getattr(auth, "credential_source", None)
            if source == "splunk":
                # Secret read from an existing Splunk credential (reference only).
                desc += " credential_source=splunk splunk_credential={0}".format(
                    getattr(auth, "splunk_reference", None) or "?")
            elif source and self.account_name:
                desc += " credential_source={0}".format(source)
            redacted = auth.redacted() if hasattr(auth, "redacted") else {}
            if auth_type == "basic" and redacted.get("username"):
                desc += " username={0}".format(redacted.get("username"))
            if auth_type == "api_key":
                desc += " api_key_header={0}".format(redacted.get("api_key_header", ""))
            extras = [label for label, key in (("client_cert", "client_cert"),
                                               ("ca_bundle", "ca_bundle"))
                      if redacted.get(key)]
            if extras:
                desc += " " + "+".join(extras)
            details.append(desc)
            missing = auth.missing_fields() if hasattr(auth, "missing_fields") else []
            if missing:
                auth_ok = False
                failures.append("credential is missing: {0}".format(", ".join(missing)))
                remediation.append(
                    "Edit the credential '{0}' in Configuration > Credentials and fill in "
                    "{1} for auth type {2}.".format(self.account_name or "?",
                                                    ", ".join(missing), auth_type))

        # TLS material (CA bundle / client certificate) -----------------------
        tls_ok = True
        try:
            _ssl_context_for(client)
        except TaxiiError as exc:
            tls_ok = False
            failures.append(exc.message)
            remediation.append(exc.hint or "Check the PEM fields of the credential.")
        except (ssl.SSLError, ValueError) as exc:
            tls_ok = False
            failures.append("TLS settings could not be loaded ({0})".format(
                exc.__class__.__name__))
            remediation.append("Check the CA bundle / client certificate PEM of the credential.")

        self.http_ready = self.url_ok and auth_ok and tls_ok
        self.tls_material_ok = tls_ok
        if failures:
            status = FAIL
            detail = "; ".join(failures + warnings) + " | " + " ".join(details)
        elif warnings:
            status = WARN
            detail = "; ".join(warnings) + " | " + " ".join(details)
        else:
            status = PASS
            detail = " ".join(details)
        self.add(number, name, status, timer, detail, " ".join(remediation))

    # ------------------------------------------------------------ 2 dns

    def step_dns(self, number, name, timer):
        if not self.url_ok:
            return self.skip(number, name, "the URL is not valid.")
        if self.proxy:
            self.network_ok = True
            return self.add(
                number, name, WARN, timer,
                "Tested through proxy: Splunk does not resolve {0} itself, the proxy "
                "does. Name resolution is verified by the discovery step.".format(self.host),
                "No action needed if the discovery step passes; otherwise check that the "
                "proxy can resolve and reach {0}.".format(self.host))
        try:
            infos = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError) as exc:
            return self.add(
                number, name, FAIL, timer,
                "Cannot resolve {0} ({1})".format(self.host, exc.__class__.__name__),
                "Check the host name in the URL. If Splunk reaches the internet only "
                "through a proxy, configure it in Configuration > Proxy and enable "
                "use_proxy on the feed. In Splunk Cloud make sure outbound access to "
                "this host is allowed.")
        addresses = []
        for info in infos:
            addr = info[4][0]
            if addr not in addresses:
                addresses.append(addr)
        self.network_ok = True
        self.add(number, name, PASS, timer, "{0} resolves to {1}".format(
            self.host, ", ".join(addresses[:5]) + (" ..." if len(addresses) > 5 else "")))

    # ------------------------------------------------------------ 3 tls

    def step_tls(self, number, name, timer):
        if not self.url_ok:
            return self.skip(number, name, "the URL is not valid.")
        if self.scheme != "https":
            return self.skip(number, name, "the URL uses plain http (tests only), no TLS.")
        if not self.network_ok:
            return self.skip(number, name, "DNS resolution failed.")
        if not self.tls_material_ok:
            self.network_ok = False
            return self.skip(number, name, "the credential's CA bundle / client "
                                           "certificate could not be loaded.")
        if self.proxy:
            return self.add(
                number, name, WARN, timer,
                "Tested through proxy: the TLS session to {0}:{1} is tunnelled through "
                "the proxy (CONNECT) and is verified by the discovery step.".format(
                    self.host, self.port),
                "If the discovery step reports a certificate error, the proxy may be "
                "intercepting TLS: add the proxy's CA certificate to the credential's "
                "CA bundle.")
        context = _ssl_context_for(self.client)
        timeout = float(getattr(self.client, "timeout", None) or 30)
        sock = None
        try:
            sock = socket.create_connection((self.host, self.port), timeout=timeout)
            tls = context.wrap_socket(sock, server_hostname=self.host)
            sock = tls
            cert = tls.getpeercert() or {}
            protocol = tls.version() or "?"
            cipher = (tls.cipher() or ("?",))[0]
        except ssl.SSLCertVerificationError as exc:
            self.network_ok = False
            return self.add(
                number, name, FAIL, timer,
                "Certificate verification failed for {0}: {1}".format(
                    self.host, getattr(exc, "verify_message", None) or "verify failed"),
                "The server certificate is not trusted. If the server uses a private or "
                "internal CA, add the issuing CA in the credential's CA bundle "
                "(PEM). If a proxy intercepts TLS add the proxy's CA. Certificate "
                "verification cannot be disabled.")
        except ssl.SSLError as exc:
            self.network_ok = False
            reason = getattr(exc, "reason", None) or exc.__class__.__name__
            return self.add(
                number, name, FAIL, timer,
                "TLS handshake with {0}:{1} failed ({2})".format(self.host, self.port, reason),
                "Check that the URL/port is a TLS endpoint and whether the server "
                "requires a client certificate (mutual TLS): set the client certificate "
                "and key in the credential.")
        except socket.timeout:
            self.network_ok = False
            return self.add(
                number, name, FAIL, timer,
                "Connection to {0}:{1} timed out after {2:g}s".format(
                    self.host, self.port, timeout),
                "Check that the TAXII server is reachable from Splunk (Splunk Cloud "
                "outbound access / firewall rules) or use the proxy; increase the "
                "timeout if the server is slow.")
        except OSError as exc:
            self.network_ok = False
            return self.add(
                number, name, FAIL, timer,
                "Cannot connect to {0}:{1} ({2})".format(
                    self.host, self.port, exc.__class__.__name__),
                "Check the host and port in the URL and the firewall rules; in Splunk "
                "Cloud request outbound access to this host, or use the proxy.")
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:  # pragma: no cover - best effort
                    pass

        subject = _cert_name(cert.get("subject"))
        issuer = _cert_name(cert.get("issuer"))
        not_after = cert.get("notAfter") or ""
        detail = "{0} {1}; subject CN={2}; issuer={3}".format(protocol, cipher, subject, issuer)
        status, remediation = PASS, ""
        if not_after:
            try:
                expires = ssl.cert_time_to_seconds(not_after)
                days = int((expires - time.time()) // 86400)
                detail += "; notAfter={0} ({1} days)".format(not_after, days)
                if days < CERT_EXPIRY_WARN_DAYS:
                    status = WARN
                    remediation = ("The server certificate expires in {0} days; ask the TAXII "
                                   "provider to renew it.".format(days))
            except ValueError:
                detail += "; notAfter={0}".format(not_after)
        self.add(number, name, status, timer, detail, remediation)

    # ------------------------------------------------------------ 4 discovery

    def step_discovery(self, number, name, timer):
        if not self.http_ready:
            return self.skip(number, name, "fix the configuration first.")
        if not self.network_ok:
            return self.skip(number, name, "the server could not be reached (DNS/TLS).")
        try:
            data = self.client.discover(self.url)
        except TaxiiError as exc:
            self.discovery_error = exc
            return self.add(number, name, FAIL, timer,
                            "GET {0} failed: {1}".format(redact_url(self.url), exc.message),
                            exc.hint or "Check the URL.")
        self.discovery_ok = True
        is_discovery = "api_roots" in data or (
            "versions" not in data and "max_content_length" not in data)
        version = getattr(self.client, "version", "auto")
        if not is_discovery:
            self.add(number, name, PASS, timer,
                     "URL is an API root (title={0!r}); no discovery document. "
                     "Negotiated TAXII {1}.".format(data.get("title") or "", version))
            return
        roots = [str(r) for r in (data.get("api_roots") or []) if r]
        default = data.get("default")
        detail = "Discovery title={0!r}; {1} API root(s): {2}; default={3}; TAXII {4}".format(
            data.get("title") or "", len(roots),
            ", ".join(redact_url(r) for r in roots[:_MAX_LISTED]) +
            (" ..." if len(roots) > _MAX_LISTED else ""),
            redact_url(str(default)) if default else "none", version)
        if not roots:
            self.add(number, name, WARN, timer, detail,
                     "The discovery document lists no API roots. Configure the API root "
                     "URL directly as the feed URL, or ask the provider which root to use.")
        else:
            self.add(number, name, PASS, timer, detail)

    # ------------------------------------------------------------ 5 api_root

    def step_api_root(self, number, name, timer):
        if not self.discovery_ok:
            return self.skip(number, name, "the discovery step did not pass.")
        try:
            root = self.client.resolve_api_root(self.url, self.api_root)
            info = self.client.get_api_root(root)
        except TaxiiError as exc:
            self.api_root_error = exc
            return self.add(number, name, FAIL, timer,
                            "Cannot resolve the API root: {0}".format(exc.message),
                            exc.hint or "Check the api_root setting.")
        self.api_root_url = ensure_trailing_slash(root)
        versions = _versions_of(info)
        negotiated = getattr(self.client, "version", "auto")
        configured = getattr(self.client, "configured_version", "auto")
        detail = ("API root {0} title={1!r}; versions={2}; max_content_length={3}; "
                  "negotiated TAXII {4}").format(
                      redact_url(self.api_root_url), info.get("title") or "",
                      ",".join(str(v) for v in info.get("versions") or []) or "none",
                      info.get("max_content_length", "?"), negotiated)
        if configured in (TAXII_20, TAXII_21) and versions and configured not in versions:
            return self.add(
                number, name, WARN, timer, detail,
                "The feed is set to TAXII {0} but the API root advertises {1}. Set the "
                "feed's TAXII version to 'auto' or {1}.".format(configured, "/".join(versions)))
        self.add(number, name, PASS, timer, detail)

    # ------------------------------------------------------------ 6 authentication

    def step_authentication(self, number, name, timer):
        auth = getattr(self.client, "auth", None)
        auth_type = getattr(auth, "auth_type", "none") if auth is not None else "none"
        for exc in (self.discovery_error, self.api_root_error):
            status = getattr(exc, "status", None)
            if status in (401, 403):
                remediation = _AUTH_REMEDIATION[status]
                ref = getattr(auth, "splunk_reference", None)
                if status == 401 and auth_type == "none":
                    remediation = ("The server requires authentication but the feed has no "
                                   "credential. Create one in Configuration > Credentials "
                                   "and select it on the feed.")
                elif status == 401 and ref:
                    remediation = (
                        "The TAXII server rejected the credential (HTTP 401). The secret "
                        "comes from the existing Splunk credential {0}: check its password "
                        "where it is managed (ES: Configure > General settings > "
                        "Credentials, or Credential Management in ES 7; Splunk: "
                        "storage/passwords), e.g. after a rotation, and the auth type and "
                        "username of the account in Configuration > Credentials."
                        .format(ref))
                detail = "HTTP {0} with account={1} auth_type={2}".format(
                    status, self.account_name or "(none)", auth_type)
                if ref:
                    detail += " credential_source=splunk splunk_credential={0}".format(ref)
                return self.add(number, name, FAIL, timer, detail, remediation)
            if status == 407:
                return self.add(number, name, FAIL, timer,
                                "HTTP 407: the proxy requires authentication",
                                "Check the proxy username and password in "
                                "Configuration > Proxy.")
        if not self.discovery_ok or self.api_root_url is None:
            return self.skip(number, name, "the server did not answer the discovery / "
                                           "API root requests.")
        if auth_type == "none":
            detail = "Anonymous access accepted by the discovery and API root endpoints."
        else:
            detail = "Credential accepted (account={0} auth_type={1}).".format(
                self.account_name or "(none)", auth_type)
        self.add(number, name, PASS, timer, detail)

    # ------------------------------------------------------------ 7 collections

    def step_collections(self, number, name, timer):
        if self.api_root_url is None:
            return self.skip(number, name, "the API root could not be resolved.")
        try:
            colls = self.client.list_collections(self.api_root_url)
        except TaxiiError as exc:
            return self.add(number, name, FAIL, timer,
                            "Cannot list collections: {0}".format(exc.message),
                            exc.hint or "Check the API root and the credential.")
        self.collections = colls
        listed = []
        readable = 0
        for coll in colls:
            if to_bool(coll.get("can_read")):
                readable += 1
            listed.append("{0} [read={1} write={2}]".format(
                coll.get("title") or coll.get("id"),
                "yes" if to_bool(coll.get("can_read")) else "no",
                "yes" if to_bool(coll.get("can_write")) else "no"))
        detail = "{0} collection(s), {1} readable: {2}".format(
            len(colls), readable, "; ".join(listed[:_MAX_LISTED]) +
            (" ..." if len(listed) > _MAX_LISTED else ""))
        if not colls:
            return self.add(number, name, WARN, timer,
                            "The API root lists no collections for this account.",
                            "Check that the account has been given access to collections, "
                            "or that the right API root is selected (| taxii2discover).")
        if not readable:
            return self.add(number, name, WARN, timer, detail,
                            "No collection is readable by this account. Ask the TAXII "
                            "provider for read access.")
        self.add(number, name, PASS, timer, detail)

    # ------------------------------------------------------------ 8 collection

    def step_collection(self, number, name, timer):
        if self.collections is None:
            return self.skip(number, name, "the collections could not be listed.")
        if not self.collection:
            return self.skip(number, name, "no collection configured.")
        try:
            coll = self.client.resolve_collection(self.api_root_url, self.collection)
        except TaxiiError as exc:
            return self.add(number, name, FAIL, timer,
                            "Collection {0!r} not found: {1}".format(self.collection,
                                                                     exc.message),
                            "Set the feed's collection to an id or title from the list. " +
                            (exc.hint or ""))
        detail = "id={0} title={1!r} can_read={2} can_write={3} media_types={4}".format(
            coll.get("id"), coll.get("title") or "", bool_str(coll.get("can_read")),
            bool_str(coll.get("can_write")),
            ",".join(str(m) for m in coll.get("media_types") or []) or "unspecified")
        if not to_bool(coll.get("can_read")):
            return self.add(number, name, FAIL, timer, detail,
                            "The account cannot read this collection (can_read=false). Ask "
                            "the TAXII provider for read access or choose another collection.")
        self.collection_obj = coll
        self.add(number, name, PASS, timer, detail)

    # ------------------------------------------------------------ 9 objects

    def step_objects(self, number, name, timer):
        if self.collection_obj is None:
            return self.skip(number, name, "the collection is not available.")
        pages = None
        try:
            pages = self.client.iter_object_pages(
                self.api_root_url, self.collection_obj.get("id"), page_size=self.sample)
            page = next(iter(pages), None)
        except TaxiiError as exc:
            return self.add(number, name, FAIL, timer,
                            "Fetching objects failed: {0}".format(exc.message),
                            exc.hint or "Check the collection and the feed filters.")
        finally:
            close = getattr(pages, "close", None)
            if close is not None:
                close()
        objects = list(page.objects if page is not None else [])[:self.sample]
        if not objects:
            return self.add(number, name, WARN, timer,
                            "The collection returned no objects (TAXII {0}).".format(
                                getattr(self.client, "version", "auto")),
                            "The collection may be empty. If the feed should have data, "
                            "check with the TAXII provider; the feed will ingest objects "
                            "once they are published.")
        counts = collections.OrderedDict()
        indicators = with_observables = 0
        from . import stix  # local import keeps module load light
        for obj in objects:
            obj_type = obj.get("type", "?") if isinstance(obj, dict) else "?"
            counts[obj_type] = counts.get(obj_type, 0) + 1
            if obj_type == "indicator":
                indicators += 1
                if stix.extract_observables(obj.get("pattern")):
                    with_observables += 1
        detail = "{0} object(s) returned: {1}; more={2}; date_added {3} .. {4}; TAXII {5}".format(
            len(objects), ", ".join("{0}={1}".format(k, v) for k, v in counts.items()),
            bool_str(page.more), page.date_added_first or "?", page.date_added_last or "?",
            getattr(self.client, "version", "auto"))
        if indicators:
            detail += "; indicators with observables {0}/{1}".format(with_observables,
                                                                     indicators)
        self.add(number, name, PASS, timer, detail)

    # ------------------------------------------------------------ 10 checkpoint

    def step_checkpoint(self, number, name, timer):
        state = self.checkpoint_state
        if state is None:
            return self.skip(number, name, "no feed checkpoint (ad hoc test).")
        if not state:
            return self.add(number, name, WARN, timer,
                            "No checkpoint: the feed has not run yet.",
                            "If the input is enabled, wait for its interval; if it never "
                            "runs, look for ExecProcessor errors for taxii2_feed in "
                            "index=_internal.")
        detail = ("last_run={0} last_status={1} last_success={2} added_after={3} "
                  "objects_last_run={4} objects_total={5} resume_token={6}").format(
                      format_epoch(state.get("last_run")) or "never",
                      state.get("last_status") or "?",
                      format_epoch(state.get("last_success")) or "never",
                      state.get("added_after") or "none",
                      state.get("objects_last_run", 0), state.get("objects_total", 0),
                      "yes" if state.get("next_token") else "no")
        status = str(state.get("last_status") or "").lower()
        if status == "error":
            detail += "; last_error={0}".format(_short(state.get("last_error"), 300))
            return self.add(number, name, FAIL, timer, detail,
                            state.get("last_hint") or
                            "The last poll failed; see last_error and the feed log "
                            "(licoryx_taxii_taxii2_feed.log).")
        moved = []
        if (self.api_root_url and state.get("api_root") and
                ensure_trailing_slash(str(state["api_root"])) != self.api_root_url):
            moved.append("API root")
        if (self.collection_obj and state.get("collection_id") and
                str(state["collection_id"]) != str(self.collection_obj.get("id"))):
            moved.append("collection")
        if moved:
            return self.add(number, name, WARN, timer, detail,
                            "The checkpoint refers to a different {0} than the one "
                            "configured now; the next poll restarts from the initial "
                            "lookback.".format(" and ".join(moved)))
        if status == "partial":
            return self.add(number, name, WARN, timer, detail,
                            "The last run stopped at max_objects_per_run with more data "
                            "pending; it resumes next interval. Increase max_objects_per_run "
                            "or shorten the interval to catch up faster.")
        if not status:
            return self.add(number, name, WARN, timer, detail,
                            "The checkpoint has no status; run | taxii2feeds to check health.")
        self.add(number, name, PASS, timer, detail)


def run_diagnostics(client, url, api_root=None, collection=None, sample=1,
                    checkpoint_state=None, account_name=None):
    """Run the 10 diagnostic steps and return the ordered result rows.

    Args:
        client: a configured :class:`~taxii2_common.client.TaxiiClient`.
        url: discovery URL or API root URL.
        api_root: optional API root (URL or title) when ``url`` is a discovery URL.
        collection: collection id / alias / title.
        sample: number of objects requested by the ``objects`` step (1-1000).
        checkpoint_state: the feed's checkpoint dict (``{}`` = never run) or
            ``None`` for an ad hoc test (the checkpoint step is skipped).
        account_name: credential name, for display only.

    Returns:
        list of ordered dicts with keys :data:`ROW_FIELDS`. Never raises.
    """
    return _Diagnostics(client, url, api_root, collection, sample, checkpoint_state,
                        account_name).run()


# --------------------------------------------------------------------------
# Shared support for the custom search commands
# --------------------------------------------------------------------------

COMMAND_LOGGER = "licoryx_taxii_commands"

# Capability required by the commands that contact TAXII servers or change
# checkpoints (taxii2test, taxii2discover, taxii2collections, taxii2fetch,
# taxii2reset).  admin and sc_admin hold it.
REQUIRED_CAPABILITY = "list_storage_passwords"

# Feed (input) names: same rule as the UCC input name validator.
FEED_NAME_RE = re.compile(r"^[A-Za-z]\w*$")


class UsageError(TaxiiError):
    """Invalid combination of search command options (reported as a search error)."""


class CommandSupport(object):
    """Mixin for the licoryx_taxii ``GeneratingCommand`` classes.

    It deliberately does not inherit from splunklib so that this module stays
    importable without Splunk; the command classes combine it with
    ``splunklib.searchcommands.GeneratingCommand``.  It provides:

    * :attr:`session_key` - from the search metadata (``searchinfo``), falling
      back to ``self.service.token``.
    * :attr:`taxii_logger` - solnlib logger ``licoryx_taxii_commands`` (file
      ``licoryx_taxii_commands.log``), level from the add-on's logging settings.
    * :meth:`load_target` - the feed dict to work on: a configured feed
      (``feed=``) with explicitly given options layered on top, or an ad hoc
      target built from ``url=`` / ``account=`` / ... options.
    * :meth:`make_client` - ``config.build_client`` for that target.
    * :meth:`require_capability` - refuse to run unless the calling user holds
      :data:`REQUIRED_CAPABILITY`.
    * :meth:`checkpoint_store` - the KV store checkpoint store, always in the
      licoryx_taxii namespace (``self.service`` is bound to the app the search
      runs in, e.g. ``search``, where the collection does not exist).
    * :meth:`fail` - log and end the search with a clean error that includes
      the TaxiiError hint.
    """

    command_name = "taxii2"
    _taxii_logger = None

    # ------------------------------------------------------------ context

    @property
    def session_key(self):
        metadata = getattr(self, "_metadata", None)
        searchinfo = getattr(metadata, "searchinfo", None)
        key = getattr(searchinfo, "session_key", None)
        if key:
            return key
        service = getattr(self, "service", None)
        return getattr(service, "token", None)

    @property
    def taxii_logger(self):
        if self._taxii_logger is None:
            logger = None
            try:
                from solnlib import log  # lazy: only available inside Splunk
                logger = log.Logs().get_logger(COMMAND_LOGGER)
            except Exception:  # noqa: BLE001 - fall back to stdlib logging
                logger = logging.getLogger(COMMAND_LOGGER)
            try:
                from taxii2_common import config
                level = config.get_log_level(self.session_key)
                if level:
                    logger.setLevel(str(level).upper())
            except Exception:  # noqa: BLE001 - keep the default level
                pass
            self._taxii_logger = logger
        return self._taxii_logger

    @property
    def splunkd_uri(self):
        metadata = getattr(self, "_metadata", None)
        searchinfo = getattr(metadata, "searchinfo", None)
        return getattr(searchinfo, "splunkd_uri", None)

    def checkpoint_store(self):
        """FeedCheckpoint bound to the licoryx_taxii app namespace (owner nobody),
        whatever app the search runs in."""
        from taxii2_common import checkpoint  # lazy: needs Splunk libraries
        return checkpoint.FeedCheckpoint(session_key=self.session_key,
                                         server_uri=self.splunkd_uri)

    def require_capability(self):
        """Raise :class:`UsageError` unless the user may run this command.

        The commands can make the search head contact any host and use stored
        credentials, so they are limited to users holding
        :data:`REQUIRED_CAPABILITY` (also enforced by metadata/default.meta).
        """
        from taxii2_common import config  # lazy: needs Splunk libraries
        try:
            capabilities = config.get_user_capabilities(self.service)
        except Exception as exc:  # noqa: BLE001 - fail closed
            raise UsageError(
                "Could not check the capabilities of the current user ({0})".format(
                    exc.__class__.__name__),
                hint="{0} requires the {1} capability.".format(self.command_name,
                                                                REQUIRED_CAPABILITY))
        if REQUIRED_CAPABILITY not in capabilities:
            raise UsageError(
                "Permission denied: {0} requires the {1} capability".format(
                    self.command_name, REQUIRED_CAPABILITY),
                hint="Ask a Splunk administrator (admin / sc_admin) to run it.")

    @staticmethod
    def check_feed_name(name):
        """Validate a feed= value (refuses quotes, spaces, SPL fragments)."""
        if not FEED_NAME_RE.match(name or ""):
            raise UsageError(
                "Invalid feed name '{0}'".format(_short(name, 100)),
                hint="Feed names begin with a letter and contain only letters, digits "
                     "and underscores; run | taxii2feeds to list them.")
        return name

    # ------------------------------------------------------------ targets

    # Option attribute -> feed stanza key used for ad hoc targets / overrides.
    TARGET_OPTIONS = ("url", "account", "api_root", "collection", "taxii_version",
                      "use_proxy")

    def load_target(self, require_collection=False):
        """Return ``(feed_name_or_None, feed_dict)`` for the command options.

        ``feed=<name>`` loads the configured input stanza through
        ``config.get_feed``; options such as ``api_root=`` given together with
        ``feed=`` override the stanza for this search only (``account=`` is
        refused: a feed's credential is only used for that feed).  Without
        ``feed=``, ``url=`` is required and an ad hoc feed dict is built; a
        stored credential (``account=``) is then only accepted for the host of
        a configured feed that uses it.  The caller must hold
        :data:`REQUIRED_CAPABILITY`.
        Raises :class:`TaxiiError` with a hint on invalid combinations.
        """
        from taxii2_common import config  # lazy: needs Splunk libraries

        self.require_capability()
        feed_name = (getattr(self, "feed", None) or "").strip() or None
        url = (getattr(self, "url", None) or "").strip() or None
        account = (getattr(self, "account", None) or "").strip() or None
        if feed_name and url:
            raise UsageError("Specify either feed=<name> or url=<URL>, not both",
                             hint="Use feed= for a configured feed, or url= (with optional "
                                  "account=) to test a server ad hoc.")
        if feed_name and account:
            # A feed's credential is only ever used with that feed (and the
            # feed's own server): no account= override.
            raise UsageError(
                "account= cannot be combined with feed=",
                hint="feed= always uses the feed's own credential. To try another "
                     "credential, use url=<URL> account=<credential>.")
        if url and account:
            self._check_account_for_url(config, url, account)
        if feed_name:
            self.check_feed_name(feed_name)
            feed = dict(config.get_feed(self.service, feed_name))
            feed.setdefault("name", feed_name)
            for option in self.TARGET_OPTIONS:
                if option == "url" or not hasattr(type(self), option):
                    continue
                value = getattr(self, option, None)
                if value is None or value == "":
                    continue
                feed[option] = ("1" if value else "0") if isinstance(value, bool) else value
        elif url:
            feed = {"name": "", "url": url}
            for option in self.TARGET_OPTIONS[1:]:
                if not hasattr(type(self), option):
                    continue
                value = getattr(self, option, None)
                if option == "use_proxy":
                    value = "1" if to_bool(value) else "0"
                elif option == "taxii_version":
                    value = value or "auto"
                feed[option] = "" if value is None else value
        else:
            raise UsageError("No target given",
                             hint="Specify feed=<configured feed name> or url=<TAXII "
                                  "discovery or API root URL>.")
        if require_collection and not (feed.get("collection") or "").strip():
            raise UsageError("No collection given",
                             hint="Specify collection=<id or title>; run | taxii2collections "
                                  "to list the available collections.")
        return feed_name, feed

    def _check_account_for_url(self, config, url, account):
        """A stored credential may only be sent to its own TAXII server or to
        the server of a feed that is configured with it (same scheme, host and
        port); see :func:`taxii2_common.config.check_account_for_url`."""
        config.check_account_binding(
            self.session_key, url, account,
            feeds_reader=lambda _session_key: config.list_feeds(self.service))

    def make_client(self, feed):
        """Build the TaxiiClient for a feed dict (credentials decrypted by config)."""
        from taxii2_common import config
        return config.build_client(self.session_key, feed, logger=self.taxii_logger)

    # ------------------------------------------------------------ errors

    def guarded(self, rows):
        """Yield from ``rows``; turn any exception into a clean search error."""
        try:
            for row in rows:
                yield row
        except Exception as exc:  # noqa: BLE001 - reported through fail()
            self.fail(exc)

    def fail(self, exc, context=""):
        """Log ``exc`` and terminate the search with a clean error message."""
        text = _error_text(exc)
        hint = getattr(exc, "hint", None)
        message = "{0}: {1}{2}".format(self.command_name, context + ": " if context else "",
                                       text)
        if hint:
            if not message.rstrip().endswith((".", "!", "?")):
                message = message.rstrip() + "."
            message += " Hint: " + hint
        try:
            self.taxii_logger.error(
                'command=%s action=error status=error http_status=%s error="%s" hint="%s"',
                self.command_name, getattr(exc, "status", None) or "",
                text.replace('"', "'"), (hint or "").replace('"', "'"))
        except Exception:  # noqa: BLE001 - logging must not mask the error
            pass
        self.error_exit(exc, message)
