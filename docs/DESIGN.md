# Licoryx TAXII (licoryx_taxii) for Splunk Cloud

Design spec. All implementation must follow the interfaces here exactly so the
pieces fit together.

## Goals

* **Create**: configure TAXII 2.0 / 2.1 feeds and their credentials from the
  UI (and the REST API), modelled on the Splunk ES Threat Intelligence
  Framework (TIF) TAXII feed: URL + collection + polling interval + initial
  lookback ("earliest") + weight + credential that is held in Splunk's built-in
  credential manager (`storage/passwords`), never in clear text in a `.conf`.
* **Read**: poll collections on a schedule, page through results, checkpoint,
  and index each STIX object as a JSON event with extracted observables.
  SPL commands let you browse servers, collections and objects interactively.
* **Troubleshoot**: a step-by-step connection diagnostic (`| taxii2test`),
  feed health state (`| taxii2feeds`), checkpoint reset (`| taxii2reset`),
  structured logs and a troubleshooting dashboard.
* **Splunk Cloud**: must pass `splunk-appinspect inspect --included-tags cloud`
  with zero failures. Python 3 only. TLS verification is always on (no option
  to disable it). No hard-coded secrets. No writes outside the app's sanctioned
  locations (temp files only via `tempfile` and removed immediately).

## Framework

Built with **UCC** (`splunk-add-on-ucc-framework`, `ucc-gen build`). UCC
generates the Configuration and Inputs pages, the REST handlers, and stores
every field flagged `"encrypted": true` in `storage/passwords`, which is Splunk's
built-in credential manager and the store TIF uses. Python dependencies vendored
by UCC into `lib/`: `splunktaucclib`, `solnlib`, `splunk-sdk`. The TAXII client
itself uses **only the Python standard library** (`urllib`, `ssl`, `json`).

Repository layout (UCC source tree):

```
licoryx_taxii/
  globalConfig.json
  package/
    app.manifest
    README.txt
    LICENSES/LICENSE.txt
    static/appIcon*.png
    lib/requirements.txt          splunktaucclib, solnlib, splunk-sdk
    bin/
      taxii2_feed_helper.py       UCC inputHelperModule (validate_input, stream_events)
      taxii2_rh_feed.py           UCC restHandlerModule of taxii2_feed: verify-on-save
      taxii2_rh_lookup.py         shared admin_external base of the two lookup endpoints
      taxii2_rh_api_roots.py      REST licoryx_taxii_api_roots   (feed form API root dropdown)
      taxii2_rh_collections.py    REST licoryx_taxii_collections (feed form collection dropdown)
      taxii2_common/lookup.py     Splunk-free logic of the guided create UI (unit tested)
      taxii2_common/sample.py     Splunk-free logic of "Get sample" (unit tested)
      taxii2_rh_sample.py         REST handler licoryx_taxii_sample
      taxii2_rh_account.py        UCC restHandlerModule of the account tab (existing Splunk credential checks)
      taxii2_rh_splunk_credentials.py REST licoryx_taxii_splunk_credentials (existing Splunk credential picker)
      taxii2_common/splunk_secrets.py Splunk-free reference encoding + picker filtering (unit tested)
      taxii2_common/__init__.py   constants (below)
      taxii2_common/client.py     TAXII 2.0/2.1 HTTP client
      taxii2_common/stix.py       STIX object handling + pattern → observables
      taxii2_common/config.py     reads accounts / proxy / settings / feeds via solnlib
      taxii2_common/checkpoint.py KV-store checkpoint + feed health state
      taxii2_common/diagnostics.py step-by-step connection test
      taxii2_common/feed_runner.py one poll cycle of one feed (used by the input)
      taxii2feeds.py              | taxii2feeds        (custom search command)
      taxii2test.py               | taxii2test         (custom search command)
      taxii2discover.py           | taxii2discover     (custom search command)
      taxii2collections.py        | taxii2collections  (custom search command)
      taxii2fetch.py              | taxii2fetch        (custom search command)
      taxii2reset.py              | taxii2reset        (custom search command)
    default/
      commands.conf  searchbnf.conf  props.conf  transforms.conf
      collections.conf  macros.conf  savedsearches.conf  authorize.conf (only if needed)
      data/ui/nav/default.xml     (UCC nav + our dashboards)
      data/ui/views/taxii2_overview.xml
      data/ui/views/taxii2_troubleshooting.xml
      data/ui/views/taxii2_sample.xml      ("TAXII 2 Feed Sample")
    appserver/static/js/build/custom/
      feed_form_hook.js  account_form_hook.js  sample_preview.js (form control)
      sample_link_cell.js (table cell)
    metadata/default.meta         (replaces UCC's generated one: app-wide [] stanza plus
                                   admin/sc_admin-only access to the diagnostic commands)
tests/
  conftest.py  mock_taxii_server.py  test_client.py  test_stix.py
  test_feed_runner.py  test_diagnostics.py  test_lookup.py  test_sample.py
  test_splunk_credentials.py
scripts/build.sh                  ucc-gen build + package + appinspect
```

All scripts in `bin/` that are entry points (`taxii2_feed_helper.py`, the six
command scripts) begin with `import import_declare_test` (generated by UCC; it
puts `lib/` on `sys.path`). Modules in `taxii2_common/` must NOT import
`import_declare_test` and must import Splunk libraries (`solnlib`, `splunklib`)
**lazily inside functions** wherever possible, so `client.py`, `stix.py`,
`diagnostics.py` and `feed_runner.py` can be unit tested without Splunk.

Python compatibility: 3.7+ syntax (no `match`, no `X | Y` type unions, no
walrus required). Use `typing.Optional`, etc.

## Naming constants (`taxii2_common/__init__.py`)

```python
APP_NAME = "licoryx_taxii"
REST_ROOT = "licoryx_taxii"
ACCOUNT_CONF = "licoryx_taxii_account"          # UCC account tab conf
SETTINGS_CONF = "licoryx_taxii_settings"        # UCC proxy + logging tabs (stanzas "proxy", "logging")
INPUT_TYPE = "taxii2_feed"                  # inputs.conf scheme: taxii2_feed://<name>
CHECKPOINT_COLLECTION = "licoryx_taxii_checkpoints"   # KV store, declared in collections.conf
SOURCETYPE = "taxii2:stix"
USER_AGENT = "licoryx_taxii/1.0.0"
TAXII_20 = "2.0"
TAXII_21 = "2.1"
```

UCC realm for encrypted fields:
`__REST_CREDENTIAL__#licoryx_taxii#configs/conf-licoryx_taxii_account` (accounts) and
`__REST_CREDENTIAL__#licoryx_taxii#configs/conf-licoryx_taxii_settings` (proxy).
Read them through `solnlib.conf_manager.ConfManager(session_key, APP_NAME,
realm=...)`. `get_conf(name).get(stanza)` returns decrypted values.

## globalConfig.json

`meta`: name `licoryx_taxii`, restRoot `licoryx_taxii`, version `1.0.0`,
displayName `Licoryx TAXII`, schemaVersion `0.0.8`
(or whatever `ucc-gen` 6.x accepts), supportedThemes light/dark.

### Configuration → "Credentials" tab (name `account`)

This mirrors TIF Credential Management. Fields:

| field | type | notes |
|---|---|---|
| name | text | `^[a-zA-Z]\w*$`, 1–100 |
| server_url | text, required | `https://` URL of the TAXII server the credential is for. The credential is only sent to this origin or to the origin of a feed using it (`config.check_account_for_url`); TIF credentials are likewise created for one server |
| auth_type | singleSelect | `basic` (Username / password), `api_key` (API key header), `bearer` (Bearer token), `none`; default `basic` |
| username | text | shown/required for basic (use `modifyFieldsOnValue` or `groups`; if dependent display is awkward just make it optional and validate in code) |
| password | text, encrypted | basic |
| api_key_header | text | default `Authorization`... no: default `X-API-Key`; for api_key |
| api_key | text, encrypted | api_key / bearer token (bearer uses this field as the token) |
| credential_source | singleSelect | `local` (default, "Stored in Licoryx TAXII"; blank / missing = `local` for older credentials) or `splunk` ("Existing Splunk credential (e.g. ES Credential Management)") — see "Existing Splunk credentials" below |
| splunk_credential | singleSelect (dynamic, `endpointUrl: licoryx_taxii_splunk_credentials`) | only for `splunk`: reference `<app>:<realm>:<username>` (realm / username percent-encoded) to a `storage/passwords` entry; never a secret |
| client_cert_pem | textarea, encrypted, optional | PEM client certificate for mutual TLS (TIF supports cert_file) |
| client_key_pem | textarea, encrypted, optional | PEM private key |
| ca_bundle_pem | textarea, optional, not encrypted | extra trusted CA(s) PEM for private PKI; verification is never disabled |

Table header: Name, TAXII server, Auth type, Secret (credential_source), Username;
moreInfo adds the Splunk credential reference.

### Existing Splunk credentials (`credential_source = splunk`)

A credential can reference a secret that already exists in `storage/passwords`
instead of storing one — typically a credential from ES *Configure → General
settings → Credentials* (TIF `$user:<username>,realm:<realm>$`), stored as
`[credential:<realm>:<username>:]` in the passwords.conf of the app chosen in
ES (`SplunkEnterpriseSecuritySuite`, `SA-UEBA`, ... — so the app is part of the
reference; app-shared entries are only visible in their own app's namespace).

* **Reference** (`taxii2_common/splunk_secrets.py`): `splunk_credential =
  <app>:<realm>:<username>`, app `^[A-Za-z0-9_.-]{1,100}$`, realm and username
  percent-encoded (`quote(safe="_.-~")`, canonical form only), realm may be
  empty. The storage/passwords entry name is `<realm>:<username>:` with `\` →
  `\\` and `:` → `\:` in both parts (as splunkd names them, verified on 9.4),
  percent-encoded as one path segment.
* **Picker** `GET licoryx_taxii_splunk_credentials` (`taxii2_rh_splunk_credentials.py`,
  list only, `list_storage_passwords` in restmap.conf *and* in code): lists
  `/servicesNS/-/-/storage/passwords?count=0&f=username&f=realm&f=eai:acl` with the
  caller's session (splunkd then omits `clear_password` / `encr_password`; secret
  keys are dropped anyway; `search=` is never used — it also matches secret
  values). Entries: `label` `username — realm (app)` (`(no realm)`), `value` (the
  reference), `username`, `realm`, `app`, `sharing`, `es`; ES apps
  (`SplunkEnterpriseSecuritySuite`, `missioncontrol`, `DA-ESS-*`, `SA-*`) first,
  then app / realm / username. Deny-list (`exclusion_reason`, also enforced when
  saving and at run time): realm `__REST_CREDENTIAL__#*` (UCC-internal secrets of
  every add-on, ours included), app `licoryx_taxii`, Splunk-internal apps
  (`INTERNAL_APPS`: splunk_secure_gateway, splunk_instrumentation, splunk_assist,
  splunk_rapid_diag, splunk_monitoring_console, splunk_httpinput, ...), sharing
  `user` (the input reads as `nobody`), blank username.
* **Run time** (`config.get_account` → `config.read_splunk_secret`): every call
  reads `GET /servicesNS/nobody/<app>/storage/passwords/<name>` with the caller's
  session key (system key in the modular input, user key in REST handlers and
  search commands — `list_storage_passwords` is already required there) and
  accepts only the entry with exactly that username, realm and `acl.app`. Nothing
  is cached. `basic`: password = `clear_password`, username = the credential's
  own username if set, else the entry's username. `api_key`: key =
  `clear_password` (header from `api_key_header`). `bearer`: token =
  `clear_password`. `none`: nothing read. Locally stored `password` / `api_key`
  are ignored. Missing / unreadable / no password → `TaxiiError` with a hint
  (`The Splunk credential referenced by credential 'taxii_es' was not found or is
  not shared with Licoryx TAXII`; the messages never name the referenced app /
  realm / username, because feed errors reach checkpoints, logs and dashboards
  that every role reads); `| taxii2test` (admin only) reports it as a FAIL of
  step 1 and shows `credential_source=splunk splunk_credential=<ref>` when it
  resolves.
* **Who sees the reference**: `metadata/default.meta` limits
  `[licoryx_taxii_account]` (the conf, hence `configs/conf-licoryx_taxii_account`
  and the UCC handler that reads it) to `read/write : [ admin, sc_admin ]`, and
  `Taxii2AccountHandler` requires `list_storage_passwords` for every action
  (`require_capability`, fail closed). `taxii2feeds` reads only the credential
  name from inputs.conf, so it still works for every role.
  `check_account_binding` reads the stanza with `resolve_secret=False`: the server
  binding (`server_url` or a feed using the credential) is unchanged.
* **Save** (`restHandlerModule: taxii2_rh_account`, `Taxii2AccountHandler`):
  stored values merged with the payload; `splunk` requires a valid, allowed
  reference, an auth type other than `none`, and the entry must be readable with
  the caller's session (read and discarded), else HTTP 400. On success `password`
  and `api_key` are set to `""` (UCC deletes our stored copies). `local` clears a
  leftover `splunk_credential`.
* **Form** (`account_form_hook.js`): UCC applies every `modifyFieldsOnValue` rule
  on load (entity order: `credential_source` after `auth_type`) but only the
  changed field's rules on a change, so the hook recomputes display / required of
  username, password, api_key_header, api_key and splunk_credential from both
  `credential_source` and `auth_type` after either changes, and shows `local` for
  older credentials without the field.
* ES certificate files (`<app>/auth/`, TIF `cert_file` / `key_file`) are not
  referenceable (not enumerable over REST, not manageable on Splunk Cloud); mTLS
  PEMs stay local fields.

### Configuration → Proxy tab (UCC `proxyTab` type, or explicit fields)

`proxy_enabled`, `proxy_type` (http only, https proxies via CONNECT),
`proxy_url`, `proxy_port`, `proxy_username`, `proxy_password` (encrypted).
Stanza `proxy` in `licoryx_taxii_settings.conf`.

### Configuration → Logging tab (UCC `loggingTab`), stanza `logging`, field `loglevel`.

### Inputs → service `taxii2_feed`, title "TAXII 2 Feed"

| field | type | default | notes |
|---|---|---|---|
| name | text | | `^[a-zA-Z]\w*$` |
| description | text | | free text |
| url | text | | `https://...` Discovery URL **or** API Root URL (auto-detected). Validator: regex `^https://\S+$` |
| api_root | singleSelect (dynamic, `createSearchChoice`) | | optional; when `url` is a discovery URL choose an API root by URL or by title; blank = server `default`, else first listed. Choices from `licoryx_taxii_api_roots` (value = API root URL) |
| collection | singleSelect (dynamic, `createSearchChoice`) | | collection **id or title** (TIF uses the collection name). Choices from `licoryx_taxii_collections` (value = collection id) |
| skip_verification | checkbox | | form only, stripped by `taxii2_rh_feed` before saving (never in inputs.conf) |
| taxii_version | singleSelect | `auto` | `auto`, `2.1`, `2.0` |
| account | singleSelect (referenceName `account`) | | optional — blank = anonymous |
| interval | interval | 3600 | 60–86400 |
| index | index | default | |
| initial_lookback | text | `30` | days of history to request on first run (TIF `earliest=-30d`); `0` = everything |
| object_types | text | | optional comma-separated STIX types filter, e.g. `indicator,malware` (`match[type]`) |
| page_size | text | `1000` | 1–10000 |
| max_objects_per_run | text | `0` | 0 = unlimited; run resumes from checkpoint next interval |
| timeout | text | `60` | seconds |
| weight | text | `60` | 1–100, TIF weight, written into events |
| threat_category | text | | optional label written into events |
| use_proxy | checkbox | 0 | use proxy from Configuration |

Inputs table: Name, URL, Collection, Account, Interval, Index, Status.

Form groups (guided flow, see "Guided create UI" below): *Feed* (name,
description), *Connection* (account, url, taxii_version, use_proxy),
*Collection* (api_root, collection, skip_verification), *Polling* (interval,
index), *Advanced polling* (collapsed), *Threat intelligence* (collapsed).
The Credentials tab has groups *Credential* and *Client certificate and private
CA (optional)* (collapsed) and a create-mode warning explaining where secrets
are stored.

## Guided create UI

Goal: creating a feed works like the ES TIF TAXII feed editor — pick the
credential, paste the server URL, then **choose** the API root and the
collection from lists fetched live from the server; the connection is verified
before the feed is saved. Built only with UCC 6.6 features (no custom JS).

### Lookup endpoints (`options.restHandlers` in globalConfig.json)

UCC generates restmap.conf / web.conf for them:

```
[admin:licoryx_taxii_api_roots]        match = /   members = licoryx_taxii_api_roots
                                   capability.get = list_storage_passwords
[admin_external:licoryx_taxii_api_roots]
handlerfile = taxii2_rh_api_roots.py  handleractions = list  handlerpersistentmode = true
python.version = python3  python.required = 3.9, 3.13
[expose:licoryx_taxii_api_roots]       pattern = licoryx_taxii_api_roots   methods = GET
(same for licoryx_taxii_collections / taxii2_rh_collections.py)
```

* URLs: `GET /servicesNS/nobody/licoryx_taxii/licoryx_taxii_api_roots` and
  `.../licoryx_taxii_collections` (management port), or from the browser
  `/<locale>/splunkd/__raw/servicesNS/nobody/licoryx_taxii/licoryx_taxii_{api_roots,collections}`.
* Query parameters (`taxii2_common.lookup.LOOKUP_ARGS`): `url`, `account`,
  `api_root` (collections only), `taxii_version`, `use_proxy`. The UCC
  singleSelect sends `output_mode=json&count=-1` plus the current values of the
  fields listed in its `options.dependencies`; it re-queries whenever one of
  them changes (and resets its own value), and only once every *required*
  dependency (`url`, `taxii_version`) has a value. UCC builds the dependent's
  `dependencyValues` from the *previous* state, so right after a URL change
  the collections lookup still carries the API root chosen for the old URL.
* Form hook `appserver/static/js/build/custom/feed_form_hook.js`
  (`services[taxii2_feed].hook`): restores `api_root` / `collection` after a
  change of `account`, `taxii_version` or `use_proxy` (UCC nulls every
  dependent; only a URL change should reset the choices), and after a URL
  change blanks the collection lookup's stale `api_root` dependency value.
* Response: EAI entries whose `content` has `label` (shown) and `value`
  (stored) — globalConfig `labelField: label`, `valueField: value`. Entry
  names are zero-padded indexes so splunkd's name sort keeps server order.
  API roots: `label` = `Title — URL (default)`, `value` = API root URL, plus
  `url`, `title`, `is_default`, `kind` (`url_is_api_root` when the URL is an
  API root itself: a single entry whose value is that URL). Collections:
  `label` = `Title (id)` + ` — no read access` when `can_read` is false,
  `value` = collection id, plus `id`, `title`, `can_read`, `can_write`,
  `api_root` (redacted).
* Behaviour (`lookup.run_lookup`): the caller must hold
  `list_storage_passwords` (`authentication/current-context`, fail closed);
  parameters are validated; a stored credential (`account`) is only used when
  `url` has the same origin (scheme, host, port) as the credential's
  `server_url` or as the URL of a feed using it
  (`config.check_account_binding`, shared with verify-on-save and the search
  commands' `url=`+`account=`), else HTTP 400 before any outbound request.
  This does not depend on request headers: the endpoints are GET-only and
  Splunk Web does not check the CSRF form key on GET, and `MConfigHandler`
  does not see the request headers anyway; an incomplete URL (no dot in the host, not https,
  user-info, …) returns no entries instead of an error (the form queries on
  every keystroke); the client is `config.build_client` with the stored
  credential, `timeout = LOOKUP_TIMEOUT` (10 s) and `max_retries = 0`; API
  root titles are fetched within a 12 s budget (labels fall back to URLs).
  Both lookups and `resolve_api_root` read the discovery document through
  `TaxiiClient.describe_discovery`, which resolves relative `api_roots` /
  `default` against the final URL after redirects, so the dropdown stores
  exactly the root URLs the poller lists. For a collections lookup
  (`lookup._choose_api_root`) the `api_root` is used only when it names a root
  listed by the *current* discovery document (URL, or last path segment);
  an unlisted URL is a stale value (the API root field is blank then) and the
  default root is listed, which matches what a blank field saves; an
  unmatched name (half-typed) gives no entries and no error, without the
  per-root title scan of `resolve_api_root`. Failures → HTTP 400 `Could not list <what>: <TaxiiError
  message> (HTTP n). <hint> You can still type the value.` (shown by UCC as an
  error toast). Unexpected exceptions → class name only.
* `createSearchChoice: true` makes the fields comboboxes: the user can always
  type a value (API root URL/title, collection id/title) when the server is
  unreachable from Splunk; stored values stay compatible with `feed_runner`.

### Verify on save (`restHandlerModule: taxii2_rh_feed`, `restHandlerClass: Taxii2FeedHandler`)

The UCC-generated `bin/licoryx_taxii_rh_taxii2_feed.py` imports the class and
passes it to `admin_external.handle`. `Taxii2FeedHandler(AdminExternalHandler)`:

1. pops `skip_verification` and `sample_preview` (`FORM_ONLY`) from the
   payload (create and edit);
2. edit: only when the payload has no `disabled` (enable/disable toggles are
   never verified). An edit that blanks a stored `api_root` while the URL is
   unchanged is refused (HTTP 400). Fields of the endpoint model that were not sent are
   copied from the stored stanza into the payload, except `disabled` (the
   stock `handleEdit` would turn the edit into an enable/disable) and
   `skip_verification`. splunkd's modular-input validation sees only the
   posted fields, so without this step a partial REST edit is rejected with
   "URL is required". A field sent empty is still cleared. Verification then
   runs on the stored stanza merged with the edit;
3. skips when `skip_verification` is ticked, the feed is disabled, or
   `config.validate_feed` reports errors (the stock validation reports them),
   or the caller lacks `list_storage_passwords` (logged);
4. otherwise `lookup.run_verification`: `resolve_api_root` +
   `resolve_collection` with `timeout = min(feed timeout, 10)` and no retries,
   after `config.check_account_binding` (the feed's credential must be bound
   to the feed's server);
   `can_read: false` is an error. Failure → `admin.ArgValidationException`
   (HTTP 400): `Could not verify the TAXII feed: <message> (HTTP n). <hint>
   Correct the settings, or tick 'Save without verifying the connection' …`;
5. then calls the stock `handleCreate` / `handleEdit`.

Logs: `licoryx_taxii_rest.log` (`action=lookup …`, `action=verify feed=…
status=ok|error|skipped`), URLs redacted, no secrets.

## client.py — public interface

```python
class TaxiiError(Exception):
    def __init__(self, message, status=None, url=None, body=None, hint=None): ...
    # attributes: status (int|None), url, body (str|None, truncated 2000), hint (str|None)

class TaxiiAuth(object):
    def __init__(self, auth_type="none", username=None, password=None,
                 api_key_header=None, api_key=None,
                 client_cert_pem=None, client_key_pem=None, ca_bundle_pem=None): ...
    def headers(self) -> dict        # Authorization / api key header, never logs secrets
    def redacted(self) -> dict       # for diagnostics display

class TaxiiClient(object):
    def __init__(self, auth=None, version="auto", timeout=60, proxy_url=None,
                 user_agent=USER_AGENT, max_retries=3, backoff=2.0,
                 allow_http=False, logger=None): ...
    # proxy_url like "http://user:pass@host:port" (build it in config.py)
    # allow_http only for unit tests; otherwise non-https URLs raise TaxiiError.
    # SSL: ssl.create_default_context(); if ca_bundle_pem -> context.load_verify_locations(cadata=...)
    # mTLS: write cert+key to NamedTemporaryFile(delete=False) with 0600, load_cert_chain, os.remove in finally.

    version  # resolved "2.0"/"2.1" after negotiation, or the configured one

    def request(self, method, url, params=None, accept=None, extra_headers=None) -> "TaxiiResponse"
        # retries 429/502/503/504 and URLError with exponential backoff, honors Retry-After (cap 300s)
        # raises TaxiiError with hint on 401/403/404/406/415/416 etc.
    def discover(self, url) -> dict                 # GET discovery, returns parsed JSON
    def get_api_root(self, api_root_url) -> dict    # GET api root info (versions, max_content_length, title)
    def resolve_api_root(self, url, api_root=None) -> str
        # if url's response has "api_roots" -> it's discovery: pick api_root by exact URL, by title (via
        #   get_api_root on each), else "default", else first. Otherwise url itself is the API root.
        # An api_root URL not listed by discovery is used (with a warning) only when it is on the
        #   same scheme/host/port as the discovery URL; otherwise TaxiiError (the credential is
        #   never sent to another host).
        # returned URL always ends with "/"
    def list_collections(self, api_root_url) -> list   # list of collection dicts
    def resolve_collection(self, api_root_url, collection) -> dict
        # match by id first, then title (case-insensitive). TaxiiError(hint=available titles) if none.
    def iter_object_pages(self, api_root_url, collection_id, added_after=None,
                          types=None, page_size=1000, next_token=None,
                          start_offset=0) -> Iterator["ObjectPage"]
        # start_offset: TAXII 2.0 Range offset to resume an interrupted pagination of the
        #   same added_after / types query
    def get_manifest(...)  # optional, not required

class TaxiiResponse(object):
    status: int; headers: dict (lower-case keys); body: bytes; url: str; elapsed_ms: int
    def json(self) -> object

class ObjectPage(object):
    objects: list          # STIX objects in this page
    more: bool
    next_token: str|None   # 2.1 "next"; 2.0 -> None
    next_offset: int|None  # 2.0: Range offset of the following page; 2.1 -> None
    date_added_first: str|None   # X-TAXII-Date-Added-First header (or earliest object date_added)
    date_added_last: str|None    # X-TAXII-Date-Added-Last header (or latest object date_added);
                                 # None when the server reports neither. Chosen by parsed time
                                 # (not string order); STIX "modified" is NEVER used (producer clock).
    server_date: str|None  # response Date header as RFC 3339 (server clock)
```

Version negotiation (`version="auto"`): send `Accept: application/taxii+json;version=2.1`
first; if the server answers 406/415 or returns a `content-type` containing
`vnd.oasis.taxii+json` / `version=2.0`, switch to 2.0 for that client and retry.
Media types:

* 2.1: TAXII `application/taxii+json;version=2.1`, objects same media type
  (envelope `{"more": bool, "next": str, "objects": [...]}`).
* 2.0: TAXII `application/vnd.oasis.taxii+json; version=2.0`, objects
  `application/vnd.oasis.stix+json; version=2.0` (a STIX bundle
  `{"type":"bundle","objects":[...]}`); pagination via `Range: items N-M`
  request header and `Content-Range: items N-M/T` response header (206). If the
  server ignores Range (200), treat as single page. Filtering:
  `added_after`, `match[type]`.

2.1 pagination: query `limit=page_size`, `next=<token>`, `added_after`,
`match[type]`. Continue while `more` is true and `next` present. If `more` is
true but no `next`, continue inclusively with `added_after` = 1 ms before
`X-TAXII-Date-Added-Last` (`added_after` is exclusive and objects not yet
returned may share that date) and drop objects already returned (`id|modified`).
Stop (warning) when the server reports no date added, or when a re-query brings
no new object (more objects share one date added than fit in a page — the page
size must be raised). Guard against infinite loops: stop if a page returns 0
objects, or the same `next` repeats.

## stix.py — public interface

```python
def extract_observables(pattern: str) -> dict
    # parse a STIX 2.x pattern, return {"ip": [...], "domain": [...], "url": [...],
    #  "file_hash": [...], "email": [...], "file_name": [...], "other": [...]} (only non-empty keys, deduped, order kept)
    # ipv4-addr:value / ipv6-addr:value -> ip (CIDRs allowed); domain-name:value -> domain;
    # url:value -> url; file:hashes.'SHA-256' / file:hashes.MD5 etc -> file_hash;
    # email-addr:value / email-message:from_ref.value -> email; file:name -> file_name;
    # anything else -> other as "type:path=value". Handles AND/OR/FOLLOWEDBY, brackets,
    # escaped quotes \' , qualifiers (WITHIN/START/STOP/REPEATS), and = / IN (...) / LIKE / MATCHES (only = and IN yield values).
def enrich(obj: dict, feed_meta: dict) -> dict
    # returns a shallow copy with "x_splunk_taxii2": {feed, collection_id, collection_title, api_root,
    #   taxii_version, weight (int), threat_category, date_added, + observable lists from
    #   extract_observables(obj["pattern"]) for indicators with pattern_type stix (or missing pattern_type)}
    # The block is the FIRST key (JSON auto-extraction only reads the first
    # limits.conf [spath] extraction_cutoff = 5000 bytes of _raw).
    # original object fields untouched.
def event_time(obj: dict) -> float   # epoch from modified, else created, else date_added, else time.time()
def parse_timestamp(value: str) -> float|None   # RFC3339 with optional fractional secs / Z
def format_timestamp(epoch: float) -> str        # "YYYY-MM-DDTHH:MM:SS.mmmZ"
def object_date_added(obj) -> str|None           # obj.get("date_added") (some servers include it)
```

## config.py — public interface (uses solnlib lazily)

```python
def get_account(session_key, name, resolve_secret=True) -> dict  # decrypted account fields; {} if name blank
    # credential_source=splunk: password / api_key read from the referenced storage/passwords entry
def read_splunk_secret(session_key, app, realm, username) -> str  # TaxiiError with hint when unreadable
def validate_account(params) -> list[str]            # credential_source / splunk_credential rules
def get_proxy(session_key) -> dict                   # proxy stanza; {} if disabled
def get_log_level(session_key) -> str
def build_proxy_url(proxy: dict) -> str|None         # http://user:pass@host:port (url-quoted)
def build_auth(account: dict) -> TaxiiAuth
def build_client(session_key, feed: dict, logger=None) -> TaxiiClient
    # feed = input stanza dict (url, account, taxii_version, timeout, use_proxy...)
def list_feeds(service) -> list[dict]                # via splunklib service.inputs / or REST
    #  GET /servicesNS/nobody/licoryx_taxii/data/inputs/taxii2_feed?count=0&output_mode=json
    #  returns [{"name":..., all stanza fields..., "disabled": bool}]
def get_feed(service, name) -> dict                  # TaxiiError if not found
def feed_meta(feed: dict) -> dict                    # normalised ints/defaults for weight, page_size, etc.
```

## checkpoint.py — public interface

KV store collection `licoryx_taxii_checkpoints` (declared in `collections.conf`,
fields: `_key` = feed name, plus the state below). One document per feed:

```python
STATE_FIELDS = {
  "feed": str, "api_root": str, "collection_id": str, "taxii_version": str,
  "added_after": str|None,      # high-water mark: next poll asks added_after=this. While a
                                # query is unfinished: 1 ms before the last page's date added
  "next_token": str|None,       # 2.1 resume token for an interrupted pagination
  # internal resume fields (RESUME_FIELDS): next_token_added_after (query of the token),
  # range_offset + range_added_after (2.0 Range resume), resume_types (match[type] of the
  # interrupted query; a different filter discards the resume position), boundary_keys
  # (id|modified of the last page when a 2.1 server without "next" is resumed by date)
  # reset_generation: written by | taxii2reset added_after=...; a running poll that sees
  #   it change (or the document deleted) stops without saving
  "last_run": float, "last_success": float|None, "last_status": "success"|"partial"|"error",
  "last_error": str|None, "last_hint": str|None,
  "objects_last_run": int, "objects_total": int, "pages_last_run": int,
  "duration_ms_last_run": int,
}
class FeedCheckpoint(object):
    def __init__(self, session_key=None, service=None, collection=CHECKPOINT_COLLECTION): ...
    def get(self, feed) -> dict            # {} if none
    def save(self, feed, state: dict)      # upsert (full doc)
    def delete(self, feed)
    def all(self) -> list[dict]
class MemoryCheckpoint(FeedCheckpoint)    # same interface backed by a dict; used in unit tests
```
Use splunklib's `service.kvstore[collection].data` (query_by_id / insert /
update / delete_by_id) — create the service from session key with
`splunklib.client.connect(token=session_key, owner="nobody", app=APP_NAME)`
using `splunk.rest`'s management URI if available, else
`scheme/host/port` from `splunk.clilib`/`inputs.metadata["server_uri"]`. Accept an
explicit `service` too. Custom search commands must NOT pass `self.service`: it
is bound to the app the search runs in (e.g. `search`), where the KV store
collection does not exist; they use `FeedCheckpoint(session_key=...,
server_uri=searchinfo.splunkd_uri)` (owner nobody, app licoryx_taxii).

If the checkpoint cannot be read, `FeedRunner.run` does not poll, because it
would ingest the whole lookback again, and the checkpoint is not saved. A read
failure is logged as `status=error` (so the "TAXII 2 feed poll failed" alert and
the troubleshooting error panel see it), with one exception: an HTTP 503 (KV
store not ready) within `KVSTORE_STARTUP_GRACE` (600 s) of splunkd's
`startup_time` (`server/info`, read by `FeedCheckpoint.splunkd_startup_time`)
is the KV store still starting after a restart and is logged as a WARNING
(`status=skipped reason=kvstore_not_ready`). A 503 later than that, or when the
startup time cannot be read, is an error ("KV store not ready (HTTP 503)") whose
hint points to `| rest /services/kvstore/status`, so a KV store that stays down
raises the alert on every interval. (Each interval runs in a new process, so the
grace period is based on splunkd's start time, not on an in-memory counter.)

## feed_runner.py — public interface

```python
class FeedRunner(object):
    def __init__(self, feed_name, feed: dict, client, checkpoint, writer, logger, now=time.time): ...
        # writer: callable(event_dict) where event_dict = {"data": json_str, "time": epoch,
        #   "source": "taxii2://<feed_name>", "sourcetype": SOURCETYPE, "index": feed["index"], "host": url host}
    def run(self) -> dict    # returns the new checkpoint state; never raises for TAXII errors
```
Algorithm:
1. Load state. Resolve API root (`resolve_api_root`) and collection
   (`resolve_collection`) — check `can_read`; if false → error with hint.
2. If state's api_root/collection_id differ from resolved (feed was edited),
   reset `added_after` and the resume fields. The API root is stored (and
   indexed) redacted (`redact_url`).
3. `added_after` = state value, else if `initial_lookback` > 0:
   now − lookback days formatted, else None.
4. Resume an interrupted pagination when one is stored: 2.1 `next_token` with
   `next_token_added_after`, 2.0 `range_offset` with `range_added_after` — only
   when `resume_types` equals the current object type filter (else discarded,
   `action=resume status=token_discarded reason=filters_changed`). A rejected 2.1
   token falls back to `added_after` (an inclusive cursor, see 5). For each
   object: `stix.enrich`, write event (`json.dumps(sort_keys=False,
   separators=(",",":"))`), time = `stix.event_time`. Skip `bundle` wrappers,
   write their contents; skip `boundary_keys` objects (date-resumed 2.1).
5. After each page persist the checkpoint. Page with `more`: store the resume
   position and set `added_after` to 1 ms before the page's date_added_last
   (never past a date that unread objects may share — `added_after` is
   exclusive). Page without `more` (query read to the end): commit the latest
   date_added_last seen and clear the resume fields. Never use STIX `modified`.
   If a complete run received objects but the server reported no date added at
   all, set `added_after` to the request time of the run's first page (server
   `Date` header, else local start − 300 s) and log a WARN.
6. Stop when no more pages or `max_objects_per_run` reached (status `partial`
   when stopped by the cap with `more` still true, or when the client stopped
   paging although the server said `more`).
7. On TaxiiError/other exception: state last_status `error`, last_error,
   last_hint; keep previous `added_after` / resume position. Non-TaxiiError
   exceptions are recorded by class name only (their text can contain
   secrets). Log with `logger.error` using key=value pairs:
   `feed=... action=poll status=error http_status=... error="..." hint="..."`.
7b. Before every save the stored document is re-read; if `| taxii2reset`
   deleted it or changed `reset_generation`, the run stops without saving
   (`action=abort reason=checkpoint_reset`).
8. Always log a summary line: `feed=<name> action=poll status=<s> objects=<n> pages=<p>
   duration_ms=<d> added_after=<x> taxii_version=<v> collection=<id>`.

## diagnostics.py — public interface

```python
def run_diagnostics(client, url, api_root=None, collection=None, sample=1,
                    checkpoint_state=None, account_name=None) -> list[dict]
```
Returns ordered rows `{"step": int, "check": str, "status": "PASS"|"WARN"|"FAIL"|"SKIP",
"duration_ms": int, "detail": str, "remediation": str}`. Steps:

1. `configuration` – URL is https, collection given, auth fields present for auth_type.
2. `dns` – `socket.getaddrinfo` host (skipped when a proxy is used → WARN note).
3. `tls` – TCP connect + TLS handshake with the same SSL context; report
   protocol, cipher, cert subject CN, issuer, notAfter, days to expiry (WARN < 14).
   Remediation for cert verify failure: "add the issuing CA in the credential's CA bundle".
4. `discovery` – GET url; report title / api_roots / default, or note that url is an API root.
5. `api_root` – resolved API root; versions, max_content_length; negotiated version.
6. `authentication` – derived from 401/403 on the above (FAIL with remediation) else PASS.
7. `collections` – count, list titles (truncate), can_read/can_write.
8. `collection` – resolve configured collection; FAIL lists available titles.
9. `objects` – fetch `sample` objects (limit) ; report count, types, date-added headers, more.
10. `checkpoint` – when checkpoint_state given: last run/status/error and added_after.
Later steps are SKIP when a prerequisite fails. Never include secrets in details.

## Get sample

Three ways to look at a feed's data without indexing it or touching its
checkpoint; all need `list_storage_passwords` and make a single objects
request (one page, `limit` objects).

### Endpoint `licoryx_taxii_sample` (`bin/taxii2_rh_sample.py`, `taxii2_common/sample.py`)

* Registered like the lookups (`options.restHandlers`, `capabilities.get =
  list_storage_passwords` in restmap.conf, exposed GET in web.conf); the
  handler also checks the capability in code (`taxii2_rh_lookup.require_capability`,
  fail closed).
* Parameters (`sample.SAMPLE_ARGS`): `feed=<saved feed>` **or** `url`,
  `account`, `taxii_version`, `use_proxy`, `api_root`, `collection` (both →
  400); `limit` (default 10, capped at 100), `types` (validated STIX type
  names; default the saved feed's `object_types`), `added_after` (RFC 3339 or
  whole days; blank/0 = none).
* `sample.run_sample`: validates everything, then
  `config.check_account_binding` (credential only to its own server or a
  feed's server, before any outbound request), builds the client with
  `timeout = min(feed timeout, 10)` and `max_retries=0`, `fetch_sample`:
  `resolve_api_root` + `resolve_collection` (`can_read: false` refused),
  first page of `iter_object_pages(page_size=limit)`, bundles expanded,
  `more = page.more or more objects than limit`. Never touches
  `checkpoint.py` or writes events.
* Response entries: `000000` = summary (`kind=summary`, count, limit, more,
  taxii_version, api_root (redacted), collection id/title, types,
  added_after, date_added_first/last, elapsed_ms, feed); `000001`… = objects
  (`kind=object`, `sample.summarize_object`: type, `stix_id`, `stix_name`
  (`id`/`name` are reserved in EAI entries), times, pattern, observables from
  `stix.extract_observables` with the same rule as `stix.enrich`, `raw` =
  indented JSON cut at 20 KB). Every row value is bounded (`MAX_SHORT_CHARS`
  300 for ids/types/timestamps, `MAX_PATTERN_CHARS` 2,000, `MAX_FIELD_CHARS` /
  `MAX_OBSERVABLES_CHARS` 1,000), and `fetch_sample` stops adding rows once
  their values total `MAX_SAMPLE_CHARS` (4 MB), setting `truncated=1`,
  `more=1` and `count` to the rows returned. Errors: `ValueError` → 400 text,
  `TaxiiError` → 400 `Could not get a sample: <message> (HTTP n). <hint>`,
  other → 500 with class name only. Log: `licoryx_taxii_rest.log action=sample`.
* **Formatted STIX** (`format`, `sample.FORMATS` = `objects` (default) |
  `bundle` | `both`; `sample.parse_format`, invalid → 400).
  `sample.build_bundle(objects, taxii_version)` builds the STIX bundle of the
  objects of the page as received (after the one-level bundle expansion, never
  enriched, key order as parsed = the server's): `{"type": "bundle", "id":
  "bundle--<uuid4>", "objects": [...]}`, plus `"spec_version": "2.0"` after
  `id` when the client negotiated TAXII 2.0 (unknown version → 2.1 form), text
  `json.dumps(indent=2, ensure_ascii=False)`. Bound `MAX_BUNDLE_CHARS` (= 4 MB,
  like `MAX_SAMPLE_CHARS`): objects are never cut; the exact size of each object
  inside the bundle (its indented text + 4 spaces per line + separator) is
  added up and only the leading whole objects that fit are kept
  (`bundle_truncated=1`, `bundle_count` < `bundle_total`). The fields `bundle`,
  `bundle_id`, `bundle_count`, `bundle_total`, `bundle_truncated`,
  `bundle_chars`, `bundle_spec_version` go on the **summary** entry, and only
  when asked for, so existing clients get exactly the old response and no
  client pays for the bundle without wanting it; `format=bundle` skips the
  object rows (`count` = `bundle_count`, `truncated` = `bundle_truncated`).
  `format=both` costs one TAXII request, like a plain sample.

### Form control `sample_preview` (UCC `type: custom`)

* Entity `{"type": "custom", "field": "sample_preview", "options": {"type":
  "external", "src": "sample_preview"}}` in the *Collection* group;
  `appserver/static/js/build/custom/sample_preview.js`. UCC 6.6.1 loads it with
  `import(<build>/custom/sample_preview.js)` and calls
  `new Control(globalConfig, el, data, setValue, util)` then `render()` once;
  `data` is only `{value, mode, serviceName}` at open time.
* **Reading the form values**: `util` is the form's
  `{setState, setErrorFieldMsg, clearAllErrorMsg, setErrorMsg}`;
  `util.setState(updater)` calls React `setState(prev => updater(prev))` on
  the form, so on click the control passes an updater that copies
  `prev.data[field].value` for url, account, taxii_version, use_proxy,
  api_root, collection, object_types and returns `null` (React: no update, no
  re-render). Verified in Splunk 9.4 by `e2e/ui_sample.js` (create and edit
  mode).
* Never calls `setValue`; `Taxii2FeedHandler` pops `sample_preview` (with
  `skip_verification`, `FORM_ONLY`) and excludes it from the edit
  completion, so it never reaches inputs.conf (UCC still lists it in the
  generated inputs.conf.spec, like `skip_verification`).
* Calls `GET /<locale>/splunkd/__raw/servicesNS/nobody/licoryx_taxii/licoryx_taxii_sample?output_mode=json&count=0&…`
  (`<locale>` = path before `/app/`), sends `X-Splunk-Form-Key` from the
  `splunkweb_csrf_token_<port>` cookie when present (GET needs none). Plain
  DOM: values only via `textContent`; no `innerHTML`, eval or external URLs
  (tested).
* **Table | STIX** view switch next to *Get sample*: an ARIA `tablist` of two
  `button` tabs (`aria-selected`, roving `tabindex`, click / Enter / Space,
  Left / Right / Home / End) controlling two `tabpanel`s. The control asks for
  `format=both`: the bundle comes in the same request as the table, so both
  views show the same objects and the TAXII server is contacted once (a lazy
  second request on the first switch would contact it again and could return
  other objects; the extra response size is bounded and usually small). The
  STIX panel: a scrollable, focusable monospace `<pre>` (max-height 420 px)
  with highlighting built from text nodes and `<span>`s with `textContent`
  (keys bold in the inherited colour; strings / numbers / literals in mid-tone
  green / orange / purple that read on light and dark themes; bundles over
  400,000 characters are shown as plain text), **Copy**
  (`navigator.clipboard.writeText`; fallback: the text is selected and the user
  is told to press Ctrl+C), **Download .json** (`Blob` + object URL,
  `<feed name or collection>_sample_stix.json`, unsafe characters replaced by
  `_`) and a note when `bundle_truncated=1`.

### Inputs table link (UCC `customCell`)

UCC 6.6.1 table options: `actions` = edit/delete/clone/`search` (the
`search` action is hard-wired to `index=_internal source=*<name>*`, not
configurable), `customRow` (replaces the whole *more info* block) and per
column `customCell`. The add-on adds a header column *Sample* (`field:
sample_link`, not a stanza field) with `customCell: sample_link_cell`:
`new Cell(globalConfig, serviceName, el, row, field)`, `render()` on each
render → a link `/<locale>/app/licoryx_taxii/taxii2_sample?form.feed=<encoded
name>`.

### Dashboard `taxii2_sample.xml` ("TAXII 2 Feed Sample", nav after Inputs)

Inputs feed (`| taxii2feeds`), limit 10/25/50/100, types and added_after text
(empty text inputs give `types=""`, which `taxii2fetch` treats as "not
given"). One base search `| taxii2fetch feed=$feed|s$ limit=$limit$
types=$types|s$ added_after=$added_after|s$ format=both` with post-process
panels (count, types, collection, table type/name/modified/observables/pattern/id,
raw events: `| where kind="object"`; *Formatted STIX bundle*: `| where
kind="bundle"`), so one outbound request per submit, and the bundle holds the
same objects as the other panels. The bundle panel is an event viewer in
`raw` mode (the exact pretty text in the server's key order; Splunk's "Show
syntax highlighted" offers its collapsible JSON view, which sorts keys), no
pager; its title shows `STIX <version>, <n> objects` (and the size-limit note)
from the search's `<done>` result. A `<progress>` handler resets it to
"waiting for the sample" for each new search, and a first `<done>` condition
on `'job.resultCount'==0` shows "no bundle (see the search error)" when the
search fails (TAXII error, bad `added_after`), so the title never shows raw
`$result.*$` tokens or the previous run's note. Splunk's event viewer pages post-process
results by the base search's event count (objects + 1 bundle row), which
would show an empty extra page, so the *Raw objects* panel shows all sampled
objects (at most 100) on one page without a pager. `taxii2fetch` accepts
`added_after` in days and emits an `observables` summary field
(`sample.observables_text`).

## Custom search commands (splunklib.searchcommands, protocol v2, `chunked = true`)

All generating commands (`@Configuration(type="reporting")` not needed —
`GeneratingCommand`), `python.version = python3`. Each gets session key from
`self.service.token` / `self._metadata.searchinfo.session_key`.

| command | options | output |
|---|---|---|
| `taxii2feeds` | `name=<feed>` optional | one row per configured feed: stanza fields (no secrets) + checkpoint state fields + health (`ok`/`stale`/`error`/`never_run`; stale when last_success older than 3×interval) |
| `taxii2test` | `feed=<name>` **or** `url=… [account=…] [api_root=…] [collection=…] [taxii_version=auto] [use_proxy=f]`; `sample=1` | diagnostics rows |
| `taxii2discover` | `feed=` or `url=` + `account=`, `taxii_version=` | one row per API root: url, title, description, versions, max_content_length, is_default |
| `taxii2collections` | `feed=` or `url=` + `account=` + `api_root=` | one row per collection: id, title, description, can_read, can_write, media_types |
| `taxii2fetch` | `feed=` or (`url`,`account`,`collection`,`api_root`); `limit=10` (max 1000); `added_after=` (RFC 3339 or days); `types=` (empty = feed's types); `format=objects\|bundle\|both` | one row per STIX object, `_raw` = JSON, plus `type`, `id`, `name`, `created`, `modified`, `pattern`, observables (`threat_*` and an `observables` summary). `format=bundle`: ONE row, `_raw` = `sample.build_bundle` of the objects as received (pretty STIX bundle, not enriched), fields `kind=bundle`, `type=bundle`, `id`, `count`, `total`, `bundle_truncated` (+ a search warning), `bundle_chars`, `spec_version`, `feed`, `collection_*`, `taxii_version` (`BUNDLE_FIELDS`). `format=both`: object rows then the bundle row, every row with the same fields (`BOTH_FIELDS`, `kind=object`/`bundle`): the protocol-v2 record writer takes the field names from the first record of a chunk. An invalid `format` is a clean usage error. Does NOT touch checkpoints or index anything. |
| `taxii2reset` | `feed=<name>` required, `added_after=` optional | deletes (or sets) the checkpoint; returns the old + new state. |

`taxii2test`, `taxii2discover`, `taxii2collections`, `taxii2fetch` and
`taxii2reset` require the caller to have `list_storage_passwords`: checked in
code (`CommandSupport.require_capability`, via
`/services/authentication/current-context`, fail closed) before any network
access — also for `url=` without `account=` (SSRF) — and restricted to
admin/sc_admin in `metadata/default.meta`; all five are `is_risky = true` in
commands.conf. Credential scope: `account=` is refused with `feed=`; `url=` +
`account=` requires the credential's `server_url`, or a configured feed with that
credential, on the same scheme/host/port; `feed=` must match `^[A-Za-z]\w*$`. Unexpected exceptions are
shown by class name only. Errors are surfaced with
`self.error_exit(...)`/`self.write_error` with the hint.

## Knowledge objects

* `props.conf` `[taxii2:stix]`: `KV_MODE = json`, `SHOULD_LINEMERGE = false`,
  `LINE_BREAKER = ([\r\n]+)`, `TRUNCATE = 0`, `TIME_PREFIX`/`MAX_TIMESTAMP_LOOKAHEAD` not needed
  (time set by input) — set `DATETIME_CONFIG = CURRENT`? No: the input passes the time
  explicitly, so leave timestamp extraction default but add `MAX_TIMESTAMP_LOOKAHEAD = 0`? —
  use `DATETIME_CONFIG = NONE`? The modular input sets `time` on each event, which
  takes precedence; choose a setting that does not override it.
  Field aliases/EVALs: `stix_type=type`, `stix_id=id`, `threat_ip`, `threat_domain`,
  `threat_url`, `threat_file_hash`, `threat_email` from `x_splunk_taxii2.*{}`,
  `threat_feed`, `weight`, `threat_category`.
* `macros.conf`: `taxii2_index` → `index=*` default ... better `(index=main OR index=*)`?
  use `index=*` with note to edit; `taxii2_events` → `` `taxii2_index` sourcetype="taxii2:stix" ``.
* `collections.conf`: `licoryx_taxii_checkpoints`, and `licoryx_taxii_intel` (lookup
  for threat intel: `_key`, indicator_id, feed, observable_type, value, weight, threat_category,
  valid_from, valid_until, modified, revoked).
* `transforms.conf`: `licoryx_taxii_intel_lookup` (external_type = kvstore,
  collection = licoryx_taxii_intel, fields_list = ...).
* `savedsearches.conf`: `TAXII2 - Build Intel Lookup` (disabled by default,
  hourly, outputs the latest version per (feed, stix_id) of non-revoked indicators'
  observables to the KV lookup; a missing `revoked` counts as false (`isnull(revoked) OR
  ...`); ip/domain/file_hash/email values are lower-cased because the KV store only
  matches case-insensitively against lower-case stored data);
  `TAXII2 - Feed Errors` (disabled alert on `index=_internal` log errors).
* Dashboards (Simple XML, `version="1.1"`, no custom JS):
  * `taxii2_overview`: objects by feed / type over time, top observables, latest indicators.
  * `taxii2_troubleshooting`: `| taxii2feeds` health table, form inputs (feed dropdown populated
    by `| taxii2feeds | fields name`) + button-less submit running `| taxii2test feed=$feed|s$`,
    collection browser (`| taxii2collections feed=$feed|s$`), sample objects (`| taxii2fetch`);
    the token is always inserted with the `|s` filter (no SPL injection from `form.feed`),
    internal errors from `index=_internal source=*licoryx_taxii*` and modular input exits
    (`index=_internal sourcetype=splunkd component=ExecProcessor taxii2`), ingestion volume.
* Logs: solnlib logger name `licoryx_taxii_taxii2_feed` →
  `$SPLUNK_HOME/var/log/splunk/licoryx_taxii_taxii2_feed.log`; commands log to
  `licoryx_taxii_commands.log`.

## Tests (pytest, no Splunk needed)

`tests/mock_taxii_server.py`: threaded `http.server` that serves a discovery
document, an API root, collections, and paginated objects for **both** 2.0
(Range/Content-Range, bundle) and 2.1 (limit/next/more), checks Basic/Bearer
auth, can be told to return 429 once, 401, 406 for wrong Accept, etc.
Client created with `allow_http=True` for tests. Tests set `sys.path` to
`licoryx_taxii/package/bin`.

## Build

`scripts/build.sh`: create venv if needed, `ucc-gen build --source licoryx_taxii/package
--config licoryx_taxii/globalConfig.json --ta-version 1.0.0 -o output`,
`ucc-gen package --path output/licoryx_taxii -o dist`, then
`splunk-appinspect inspect dist/licoryx_taxii-*.tar.gz --mode precert --included-tags cloud`.
`output/`, `dist/`, venvs, `__pycache__` are git-ignored.
