"""References to existing secrets in Splunk's credential store (no Splunk imports).

A Licoryx TAXII credential (Configuration > Credentials) normally stores its
own secret (``credential_source = local``).  With ``credential_source =
splunk`` it instead *references* a secret that already exists in Splunk's
credential store (``storage/passwords``), for example a credential created in
Splunk Enterprise Security under Configure > General settings > Credentials
(ES 8) / Configure > General > Credential Management (ES 7) for a Threat
Intelligence Framework TAXII feed.  The secret itself is never copied: it is
read from ``storage/passwords`` each time the credential is used (every poll,
lookup, sample, verify-on-save and search command), so a password rotated in
ES applies at the next use.

The reference is stored in the credential's ``splunk_credential`` field as::

    <app>:<realm>:<username>

* ``app`` - the app that owns the entry (``eai:acl.app``, e.g.
  ``SplunkEnterpriseSecuritySuite`` or ``search``).  Entries shared at the app
  level can only be read in that app's namespace, so the owning app is part
  of the reference.  Letters, digits, ``_``, ``.`` and ``-``.
* ``realm`` and ``username`` - percent-encoded (UTF-8, RFC 3986, every
  character except ``A-Z a-z 0-9 _ . - ~`` is encoded), so neither contains a
  ``:``.  The realm may be empty (``search::taxii``); the username may not.
  Only the canonical encoding (:func:`encode_reference`) is accepted, so a
  reference names exactly one entry.

Examples: ``search:es_taxii:taxii``,
``SplunkEnterpriseSecuritySuite::feed%40vendor.example`` (no realm,
username ``feed@vendor.example``), ``search:a%3Ab:c%3Ad`` (realm ``a:b``,
username ``c:d``).

At run time the entry is read with
``GET /servicesNS/nobody/<app>/storage/passwords/<name>`` where ``<name>``
is the storage/passwords entry name ``<realm>:<username>:`` with ``\\``
escaped as ``\\\\`` and ``:`` as ``\\:`` inside realm and username (the way
splunkd names entries), then percent-encoded as one path segment
(:func:`entry_path`).

Entries that can never be referenced (also hidden from the picker,
:func:`exclusion_reason`):

* UCC-internal secrets: realm starting with ``__REST_CREDENTIAL__#`` (the
  encrypted fields of any UCC add-on, including Licoryx TAXII's own);
* entries owned by Licoryx TAXII itself;
* secrets Splunk's own apps keep for their internal use
  (:data:`INTERNAL_APPS`, e.g. ``splunk_secure_gateway``);
* private entries (``sharing = user``): the modular input reads as
  ``nobody`` and could not resolve them;
* entries without a username.

The picker (:func:`choices_from_listing`) lists only ``username``, ``realm``,
the owning app and the sharing of each entry; secret keys
(:data:`SECRET_KEYS`) are dropped even if splunkd returned them.
"""

import re

try:  # Python 3
    from urllib.parse import quote as _quote, unquote as _unquote
except ImportError:  # pragma: no cover - Python 2 is not supported
    from urllib import quote as _quote, unquote as _unquote  # type: ignore

from . import APP_NAME

__all__ = [
    "SOURCE_FIELD",
    "REFERENCE_FIELD",
    "SOURCE_LOCAL",
    "SOURCE_SPLUNK",
    "SOURCES",
    "SECRET_KEYS",
    "INTERNAL_APPS",
    "INTERNAL_REALM_PREFIXES",
    "normalise_source",
    "encode_reference",
    "parse_reference",
    "entry_name",
    "entry_path",
    "describe_reference",
    "exclusion_reason",
    "is_es_app",
    "choices_from_listing",
    "LIST_PATH",
]

# Credential fields (Configuration > Credentials, licoryx_taxii_account.conf).
SOURCE_FIELD = "credential_source"
REFERENCE_FIELD = "splunk_credential"

SOURCE_LOCAL = "local"    # secret stored by Licoryx TAXII (default, as before)
SOURCE_SPLUNK = "splunk"  # reference to an existing storage/passwords entry
SOURCES = (SOURCE_LOCAL, SOURCE_SPLUNK)

# Keys of a storage/passwords entry that carry the secret (never returned).
SECRET_KEYS = ("clear_password", "encr_password", "encrypted_password", "password")

# Realm prefix of the secrets UCC add-ons store for their encrypted fields.
INTERNAL_REALM_PREFIXES = ("__REST_CREDENTIAL__#",)

# Splunk apps whose storage/passwords entries are internal to Splunk (not
# credentials for an external service an administrator would pick).
INTERNAL_APPS = frozenset([
    APP_NAME,
    "splunk_secure_gateway",
    "splunk_instrumentation",
    "splunk_assist",
    "splunk_rapid_diag",
    "splunk_monitoring_console",
    "splunk_httpinput",
    "splunk_internal_metrics",
    "python_upgrade_readiness_app",
    "splunk-dashboard-studio",
    "splunk_metrics_workspace",
    "splunk_ingest_actions",
    "dmc",
    "learned",
    "introspection_generator_addon",
])

# Splunk Enterprise Security apps: listed first in the picker.
_ES_APPS = frozenset([
    "SplunkEnterpriseSecuritySuite",
    "missioncontrol",
])
_ES_PREFIXES = ("DA-ESS-", "SA-")

# All entries the caller can see, in every app, without the secret values
# (``f=`` limits the content to these keys; verified on Splunk 9.4).  Never
# add ``search=``: it also matches the secret values.
LIST_PATH = ("/servicesNS/-/-/storage/passwords?output_mode=json&count=0"
             "&f=username&f=realm&f=eai%3Aacl")

MAX_PART = 1024
MAX_LABEL = 300
_APP_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_SAFE = "_.-~"


def _clean(value):
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    if value is None:
        return ""
    return str(value).strip()


def normalise_source(value):
    """``credential_source`` of a stanza: ``splunk`` or ``local`` (blank,
    missing or unknown values are ``local``, the behaviour of credentials
    created before the option existed)."""
    value = _clean(value).lower()
    return SOURCE_SPLUNK if value == SOURCE_SPLUNK else SOURCE_LOCAL


def encode_reference(app, realm, username):
    """Encode a storage/passwords entry as ``<app>:<realm>:<username>``."""
    app = _clean(app)
    realm = "" if realm is None else str(realm)
    username = "" if username is None else str(username)
    if not _APP_RE.match(app):
        raise ValueError("Invalid app name for a Splunk credential reference.")
    if not username:
        raise ValueError("A Splunk credential reference needs a username.")
    return "{0}:{1}:{2}".format(app, _quote(realm, safe=_SAFE),
                                _quote(username, safe=_SAFE))


def parse_reference(value):
    """Return ``(app, realm, username)`` of a reference.

    Raises ``ValueError`` with a user-facing message when ``value`` is not a
    valid reference (see the module docstring for the format).
    """
    value = _clean(value)
    problem = ("The selected Splunk credential is not a valid reference "
               "(expected <app>:<realm>:<username>). Select it again in the list.")
    if not value:
        raise ValueError("No Splunk credential selected. Select an existing Splunk "
                         "credential in the list.")
    parts = value.split(":")
    if len(parts) != 3 or any(ch.isspace() for ch in value):
        raise ValueError(problem)
    app, realm, username = parts
    if not _APP_RE.match(app):
        raise ValueError(problem)
    try:
        realm = _unquote(realm, errors="strict")
        username = _unquote(username, errors="strict")
    except (UnicodeDecodeError, ValueError):
        raise ValueError(problem)
    if not username or len(realm) > MAX_PART or len(username) > MAX_PART:
        raise ValueError(problem)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in realm + username):
        raise ValueError(problem)
    if encode_reference(app, realm, username) != value:
        raise ValueError(problem)  # not the canonical encoding (e.g. "%ZZ")
    return app, realm, username


def _escape(part):
    return part.replace("\\", "\\\\").replace(":", "\\:")


def entry_name(realm, username):
    """storage/passwords entry name: ``<realm>:<username>:`` (``\\`` and ``:``
    escaped with a backslash inside realm and username)."""
    return "{0}:{1}:".format(_escape(realm or ""), _escape(username or ""))


def entry_path(realm, username):
    """:func:`entry_name` percent-encoded as one URL path segment."""
    return _quote(entry_name(realm, username), safe="")


def describe_reference(app, realm, username):
    """Display text of a reference (never contains the secret)."""
    return u"'{0}' (realm {1}) in app '{2}'".format(
        username, u"'{0}'".format(realm) if realm else u"(none)", app)


def exclusion_reason(app, realm, username, sharing=None):
    """Why an entry cannot be referenced, or ``None`` when it can."""
    realm = realm or ""
    if not username:
        return "the entry has no username"
    for prefix in INTERNAL_REALM_PREFIXES:
        if realm.startswith(prefix):
            return "it is an add-on's internal secret (realm {0}...)".format(prefix)
    if app == APP_NAME:
        return "it belongs to Licoryx TAXII itself"
    if app in INTERNAL_APPS:
        return "it is internal to the Splunk app '{0}'".format(app)
    if (sharing or "").lower() == "user":
        return ("it is private to its owner (sharing: user); share it with the app or "
                "globally")
    return None


def is_es_app(app):
    """True for Splunk Enterprise Security apps (listed first)."""
    app = app or ""
    return app in _ES_APPS or app.startswith(_ES_PREFIXES)


def _label(text):
    text = u" ".join(text.split())
    if len(text) > MAX_LABEL:
        text = text[:MAX_LABEL - 3] + u"..."
    return text


def _entry_acl(entry):
    acl = entry.get("acl") or (entry.get("content") or {}).get("eai:acl") or {}
    return acl if isinstance(acl, dict) else {}


def choices_from_listing(data):
    """Dropdown entries for the storage/passwords listing ``data`` (JSON of
    :data:`LIST_PATH`).

    Each entry is a dict of strings: ``name`` (sort key), ``label``
    (``"username - realm (app)"``, ``(no realm)`` for a blank realm),
    ``value`` (the reference, :func:`encode_reference`), ``username``,
    ``realm``, ``app``, ``sharing`` and ``es`` (``"1"`` for ES apps).
    Enterprise Security apps come first, then by app, realm and username.
    Excluded entries (:func:`exclusion_reason`) are left out.  Secret keys
    are never read.
    """
    rows = []
    seen = set()
    for entry in (data or {}).get("entry") or []:
        content = entry.get("content") or {}
        username = content.get("username")
        realm = content.get("realm") or ""
        if not isinstance(username, str) or not isinstance(realm, str):
            continue
        acl = _entry_acl(entry)
        app = str(acl.get("app") or "")
        sharing = str(acl.get("sharing") or "")
        if not _APP_RE.match(app) or exclusion_reason(app, realm, username, sharing):
            continue
        if len(realm) > MAX_PART or len(username) > MAX_PART:
            continue
        value = encode_reference(app, realm, username)
        if value in seen:
            continue
        seen.add(value)
        label = u"{0} \u2014 {1} ({2})".format(username, realm or u"(no realm)", app)
        rows.append({
            "label": _label(label),
            "value": value,
            "username": username,
            "realm": realm,
            "app": app,
            "sharing": sharing,
            "es": "1" if is_es_app(app) else "0",
        })
    rows.sort(key=lambda r: (r["es"] != "1", r["app"].lower(), r["realm"].lower(),
                             r["username"].lower()))
    for index, row in enumerate(rows):
        row["name"] = "{0:04d}".format(index)
    return rows
