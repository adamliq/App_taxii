# Licoryx TAXII for Splunk Cloud

App ID: `licoryx_taxii`.

A Splunk Cloud–compatible add-on that **creates**, **reads** and **troubleshoots**
TAXII 2.0 / 2.1 threat-intelligence feeds. It is modelled on the TAXII feed of the
Splunk Enterprise Security **Threat Intelligence Framework (TIF)**: a feed is a URL
+ collection + polling interval + initial lookback + weight + a credential, and the
credential lives in Splunk's built-in credential manager (`storage/passwords`) —
exactly where TIF keeps `$user:...$` credentials — never in clear text in a `.conf`.

* **Create** — Configuration and Inputs pages (built with Splunk UCC), plus a REST
  API for automation.
* **Read** — scheduled polling with pagination and a per-feed KV store checkpoint;
  each STIX object becomes one JSON event (`sourcetype=taxii2:stix`) enriched with
  extracted observables (IPs, domains, URLs, hashes, e-mails, file names).
  Interactive search commands browse servers without indexing anything.
* **Troubleshoot** — `| taxii2test` step-by-step connection diagnostic,
  `| taxii2feeds` health, `| taxii2reset` checkpoint control, structured logs and
  a troubleshooting dashboard.

Design details: [`docs/DESIGN.md`](docs/DESIGN.md).

---

## Contents

1. [Install on Splunk Cloud](#1-install-on-splunk-cloud)
2. [Create credentials](#2-create-credentials)
3. [Create feeds](#3-create-feeds) ([UI walkthrough with screenshots](#creating-a-feed-in-the-ui), [a feed that uses an ES credential](#walkthrough-a-feed-that-uses-an-es-credential), [Get a sample of a feed](#get-a-sample-of-a-feed))
4. [Proxy and logging](#4-proxy-and-logging)
5. [REST API for automation](#5-rest-api-for-automation)
6. [Searching the data](#6-searching-the-data)
7. [Troubleshooting](#7-troubleshooting)
8. [Migrating from the ES TIF TAXII feed](#8-migrating-from-the-es-threat-intelligence-framework-taxii-feed)
9. [Building from source](#9-building-from-source)
10. [Security notes](#10-security-notes)

---

## 1. Install on Splunk Cloud

The add-on is a private app. Build the package (see [§9](#9-building-from-source))
or use a released `licoryx_taxii-<version>.tar.gz`, then:

**Victoria Experience (self-service)**

1. *Apps → Manage Apps → Upload App*, choose the `.tar.gz`, accept the terms and
   enter your splunk.com credentials. Splunk Cloud runs AppInspect automatically.
2. Or with the Admin Config Service CLI:
   ```bash
   acs apps install private --acs-legal-ack Y --app-package ./dist/licoryx_taxii-1.0.0.tar.gz
   ```

**Classic Experience** — submit the package to Splunk Cloud vetting / support; the
inputs then run on the Inputs Data Manager (IDM). Feed discovery and the feed
checkpoints are local to the instance that runs the inputs, so on Classic the
feed-based troubleshooting features — `| taxii2feeds`, `feed=` with
`| taxii2test` / `| taxii2discover` / `| taxii2collections` / `| taxii2fetch`,
`| taxii2reset` and both dashboards' feed lists and health panels — only work when
you search **on the IDM**. On a search head that does not run the inputs they find
no feeds ("Feed not found") and cannot reset the IDM's checkpoints. The ad hoc
`url=` diagnostics work on any instance. Victoria Experience runs inputs and
searches on the same search head, so everything works there.

**Network** — the Splunk Cloud instance that runs the inputs must be able to reach
the TAXII server on HTTPS (443 or the server's port). For outbound restrictions use
an HTTP proxy ([§4](#4-proxy-and-logging)).

**Indexes** — create the destination index first (e.g. `threat_intel`), via
*Settings → Indexes* or `acs indexes create --name threat_intel`. Then update the
`taxii2_index` search macro (*Settings → Advanced search → Search macros*) so the
dashboards find your data.

**Permissions** — configuring credentials needs the `list_storage_passwords`
capability. `| taxii2test`, `| taxii2discover`, `| taxii2collections`,
`| taxii2fetch` and `| taxii2reset` are restricted to `admin` / `sc_admin` in
`metadata/default.meta` **and** refuse to run (before any network access) unless the
calling user holds `list_storage_passwords` — also in `url=` mode without
`account=`, because they make the search head connect to the host you name. They are
flagged `is_risky`, so Splunk Web warns before running them from a link someone else
built. `| taxii2feeds` (no secrets) is available to every role.

On-premises Splunk Enterprise: install the same package with
*Apps → Install app from file* or `splunk install app licoryx_taxii-1.0.0.tar.gz`.

## 2. Create credentials

*Licoryx TAXII → Configuration → Credentials → Add.*

| Field | Description |
|---|---|
| Name | Unique name (letters, digits, `_`; starts with a letter). Feeds refer to it. |
| TAXII server URL | **Required.** The `https://` Discovery (or API root) URL of the server this credential is for. The credential is only ever sent to this server (same scheme, host and port) or to the server of a feed that uses it — the feed form's lookups, the save-time check and `\| taxii2test url=… account=…` refuse any other host. |
| Secret | Where the password / API key / token comes from: **Stored in Licoryx TAXII** (default; also for credentials created before this option existed) or **Existing Splunk credential (e.g. ES Credential Management)**, see [below](#using-an-existing-splunk-credential-eg-from-es). |
| Authentication type | `Username / password (HTTP Basic)`, `API key header`, `Bearer token`, or `None` (anonymous / client certificate only). |
| Existing Splunk credential | Only for *Secret = Existing Splunk credential*: the `storage/passwords` entry, listed as `username — realm (app)`. |
| Username / Password | For Basic auth. Password is **encrypted** (storage/passwords). With an existing Splunk credential the password field is hidden and the username is optional (blank = the username of the Splunk credential). |
| API key header name | Header that carries the key for *API key header* (default `X-API-Key`). |
| API key / Bearer token | The key or token (**encrypted**). Bearer tokens are sent as `Authorization: Bearer <token>`. |
| Client certificate (PEM) | Optional mutual-TLS certificate (**encrypted**). Paste the PEM text including `-----BEGIN CERTIFICATE-----`. |
| Client private key (PEM) | Optional unencrypted private key for the certificate (**encrypted**). |
| Additional trusted CA certificates (PEM) | Optional CA(s) for servers using a private PKI. Added to the default trust store; verification can **not** be disabled. |

The mutual-TLS and private-CA fields are in the collapsed *Client certificate and
private CA (optional)* section. After saving, go to *Inputs → Add TAXII 2 Feed* and
select the credential (§3).

Encrypted fields are stored under the realm
`__REST_CREDENTIAL__#licoryx_taxii#configs/conf-licoryx_taxii_account` and appear as
`******` in the UI, the REST API and `licoryx_taxii_account.conf`.

### Using an existing Splunk credential (e.g. from ES)

If the TAXII password, API key or token is already in Splunk's credential store,
you can reference it and avoid a second copy. In ES it would be in *Configure → General
settings → Credentials* (ES 8) or *Configure → General → Credential Management*
(ES 7), the credentials that TIF feeds use as `$user:<username>,realm:<realm>$`.
Set **Secret** to *Existing Splunk credential* and pick the entry from **Existing
Splunk credential**:

A step-by-step walkthrough with screenshots and a feed follows [below](#walkthrough-a-feed-that-uses-an-es-credential).

* **The list.** It shows the `storage/passwords` entries you can read in every app, labelled
  `username — realm (app)` (`(no realm)` when the realm is blank), with the
  Enterprise Security apps (`SplunkEnterpriseSecuritySuite`, `DA-ESS-*`, `SA-*`,
  `missioncontrol`) first. Only names are listed, never secrets. The list needs
  the `list_storage_passwords` capability. These entries are not listed and cannot
  be referenced:
  * other add-ons' internal UCC secrets (realm `__REST_CREDENTIAL__#…`), including Licoryx TAXII's own
  * secrets Splunk's own apps keep for internal use (e.g. `splunk_secure_gateway`,
    `splunk_instrumentation`, `splunk_assist`)
  * private entries (sharing *user*): the feeds run as `nobody` and could not read them
* **What is stored.** Only the reference `splunk_credential = <app>:<realm>:<username>`,
  plus `credential_source = splunk`. Realm and username are percent-encoded, so
  `search:es_taxii:taxii`, or `SplunkEnterpriseSecuritySuite::feed%40vendor.example`
  when there is no realm. Licoryx TAXII never copies the secret. When you save, any
  password / API key it had stored for this credential is deleted. The reference is
  kept in `licoryx_taxii_account.conf`, which only `admin` / `sc_admin` can read
  (`metadata/default.meta`, also for `configs/conf-licoryx_taxii_account`); the
  Credentials REST handler additionally requires `list_storage_passwords`. Other roles
  see only the credential name (e.g. in `| taxii2feeds`).
* **How the secret is used.**
  * Username / password: it is the password. The username is the credential's own
    *Username* if you filled it in, else the Splunk credential's username.
  * API key header: it is the key, sent in *API key header name*.
  * Bearer token: it is the token.
  * *None* cannot use a secret.
  * Client certificate, key and CA bundle remain fields of the Licoryx TAXII credential.
* **When it is read.** At every use: every poll of the modular input (system
  session), the feed form's lookups, *Get sample*, verify-on-save and the search
  commands (the user's session, which needs `list_storage_passwords` anyway). A
  password changed in ES therefore applies at the next poll. The secret is never
  cached on disk or logged.
* **Server binding.** The credential still has its **TAXII server URL**. The referenced
  secret is only sent to that server, or to the server of a feed that uses the
  credential, exactly as for stored secrets.
* **Checks.**
  * Saving: the credential is refused (with the reason) if the entry cannot be read
    with your session.
  * Use: if the entry is later deleted, or no longer shared with the app or globally,
    polls and `| taxii2test` fail with *The Splunk credential referenced by credential
    'taxii_es' was not found or is not shared with Licoryx TAXII* and a hint. Feed
    errors (checkpoint, logs, dashboards) name only the Licoryx TAXII credential,
    never the app, realm or username of the referenced entry; look them up in
    *Configuration → Credentials*.
  * `| taxii2test` shows `credential_source=splunk splunk_credential=<app>:<realm>:<username>`
    in its configuration step.
* **Requirements.** The entry must be shared *App* or *Global*, with read access for the
  role that runs the feeds. ES credentials are app-shared and readable by every
  role by default.
* **Certificates.** ES certificate files (*Certificates* tab, `auth/` files) cannot be
  referenced. Paste the PEM into the credential instead.

## 3. Create feeds

*Inputs → Add TAXII 2 Feed.* The form is a guided flow, like the TAXII feed editor
of the ES Threat Intelligence Framework: the add-on asks the TAXII server itself for
the choices, so you pick the API root and the collection from lists instead of
typing ids.

1. **Feed** — enter a name (and optional description).
2. **Connection** — select the **Credential** created in §2 (blank = anonymous),
   **paste** the server's Discovery URL (or an API root URL) — it must be on the
   credential's *TAXII server URL* host — and set *TAXII version*
   / *Use proxy* if needed.
3. **Collection** — as soon as the URL is complete, the **API root** list is read
   from the server with the selected credential (`Title — URL (default)`); pick one
   or leave it blank for the server default. The **Collection** list then shows the
   collections of that API root as `Title (id)`; collections the credential cannot
   read are marked `— no read access`. Both fields also accept a typed value (an API
   root URL, last path segment or title, a collection id or title) when the server
   cannot be reached from Splunk or you prefer to type it.
4. **Polling** / **Advanced polling** / **Threat intelligence** — interval, index,
   lookback, page size, weight, … (defaults as in TIF).
5. **Add** — before the feed is saved, Splunk connects to the server and resolves
   the API root and the collection exactly as the poller will (10 s timeout, no
   retries). If that fails, or the collection is not readable, the form shows the
   TAXII error and a hint (for example *401: check the user name / password*,
   *Available collections: …*) and nothing is saved. Tick **Save without verifying
   the connection** to save anyway (the box is not stored); check the feed later with
   `| taxii2test feed=<name>`.

Notes:

* Lists are refreshed whenever the URL, credential, TAXII version, proxy setting or
  API root changes. Only changing the **URL** clears the chosen API root and
  collection (the lists then belong to another server); changing the credential,
  the TAXII version or *Use proxy* keeps both values. Choosing another API root
  clears the collection.
* Pasting the URL is better than typing it: every keystroke of a complete-looking
  URL triggers a lookup, and a lookup that fails shows a short error message.
  Likewise, typing into **API root** refreshes the collection list on each
  keystroke; a partly typed name simply lists no collections (no error) until it
  matches a listed API root (by URL or last path segment, e.g. `api1`). A typed
  API root title is accepted on save but lists no collections.
* The collection list always follows the API root that will be saved: after a URL
  change the (now blank) API root means the new server's default, and an API root
  URL that the current discovery document does not list is not used for the list.
* Editing a feed and saving it with a blank API root while the URL is unchanged is
  refused when the feed had an API root (blank means "the server default", which
  could silently switch the feed to another API root); choose the entry marked
  `(default)` to use the default explicitly.
* The lookups and the save-time check need the `list_storage_passwords` capability
  (they decrypt the credential): `admin` / `sc_admin` have it. Without it the lists
  stay empty (type the values) and the save-time check is skipped.
* Enabling / disabling a feed from the table never contacts the server; editing a
  feed verifies it again (unless the feed is disabled).

| Field | Default | Description |
|---|---|---|
| Name | | Unique feed name. Events get `source=taxii2://<name>`; it is also the checkpoint key. |
| Description | | Free text. |
| TAXII URL | | `https://` **Discovery URL** (e.g. `https://taxii.example.com/taxii2/`) **or** **API Root URL** (e.g. `https://taxii.example.com/api1/`). Auto-detected. A user name / password in the URL (`https://user:pass@host/`) is refused: it would be stored in plain text — use a credential. |
| API root | blank | Dropdown read from the server (stores the API root URL), or type an API root URL, last path segment or title. Only used for discovery URLs. Blank = server `default`, else the first listed. An API root URL that the discovery document does not list must be on the same host (scheme, host, port) as the discovery URL — the credential is never sent to another host. |
| Collection | | Dropdown read from the server (stores the collection **id**), or type an id or title (as TIF does). `\| taxii2collections` lists them too. |
| TAXII version | Auto-detect | `auto` negotiates 2.1, falls back to 2.0. Force `2.1` or `2.0` if a server misbehaves. |
| Credential | blank | From §2. Blank = anonymous. The URL must be on the credential's *TAXII server URL* host (or on the host of another feed using the credential). |
| Interval | 3600 | Seconds between polls (60–86400). |
| Index | default | Destination index. |
| Initial lookback (days) | 30 | History requested on first poll (`added_after = now - N days`). `0` = everything. |
| STIX object types | blank | Optional `match[type]` filter, e.g. `indicator,malware`. Changing it discards an interrupted pagination (resume token / offset) but does **not** re-ingest older objects of newly added types; run `\| taxii2reset feed=<name> [added_after=...]` to backfill. |
| Page size | 1000 | Objects per request (1–10000). |
| Max objects per run | 0 | `0` = unlimited. When capped, the next run resumes exactly where this one stopped (TAXII 2.1 `next` token, TAXII 2.0 `Range` offset of the same query), so objects sharing one date added are never skipped. |
| HTTP timeout (seconds) | 60 | Per request (5–600). |
| Weight | 60 | 1–100, as in TIF; written into each event (`x_splunk_taxii2.weight`). |
| Threat category | blank | Optional label written into each event. |
| Use proxy | off | Use the proxy from *Configuration → Proxy* (also for the form's lookups and save-time check). |
| Save without verifying the connection | off | Form only, never stored: skip the save-time check. |

### Creating a feed in the UI

These screenshots come from a real Splunk Enterprise 9.4 container and a mock
TAXII 2.1 server served over HTTPS by a private test CA (see [`e2e/`](e2e/README.md),
`node e2e/ui_create.js --reset`).

**1. Credentials.** *Configuration → Credentials → Add*. The add-on has no
credentials yet:

![Credentials tab](docs/screenshots/01_credentials.png)

**2. New credential.** Choose the authentication type, then enter the user name
and password. The password goes straight into Splunk's credential manager. A server
signed by a private CA needs that CA's PEM under *Client certificate and private CA
(optional)*; TLS verification is always on.

![Add Credential dialog](docs/screenshots/02_new_credential.png)

**3. Inputs.** *Inputs → Create New Input*. The page description links to the
Credentials tab and the troubleshooting dashboard:

![Empty inputs page](docs/screenshots/03_inputs_empty.png)

**4. Connection.** Enter a name, select the credential and **paste** the Discovery
URL (or an API root URL):

![Add TAXII 2 Feed: connection](docs/screenshots/04_new_feed_form.png)

**5. API root and collection.** Both lists are read live from the server with the
selected credential. The API root is shown as `Title — URL (default)` and the
collections as `Title (id)`. Collections the credential cannot read are marked
`— no read access`.

![Collection dropdown read from the server](docs/screenshots/05_collection_dropdown.png)

**6. Verified on save.** On *Add*, Splunk resolves the API root and the collection
exactly as the poller will. If that fails, the form keeps your input and shows the
TAXII error and a hint. Here the unreadable collection was picked; a wrong password
gives *HTTP 401 … Authentication failed. Check the credential …*, and an unknown
collection lists the available ones. Fix the setting, or tick *Save without
verifying the connection*.

![Verify-on-save error](docs/screenshots/09_verify_error.png)

**7. Saved.** After the readable collection is picked, the feed saves and polls
straight away:

![Inputs list with the new feed](docs/screenshots/06_inputs_list.png)

**8. Edit.** The edit form shows the stored API root and collection with their
live labels, and an *Update* is verified again:

![Update TAXII 2 Feed](docs/screenshots/10_edit_feed.png)

**9. Troubleshooting.** The *TAXII 2 Troubleshooting* dashboard shows feed health
and the step-by-step `| taxii2test`. Its live panels (`taxii2test`,
`taxii2discover`, `taxii2collections`, `taxii2fetch`) contact the TAXII server, and
the commands are flagged `is_risky`. Splunk therefore holds each of these panels
back with *Action required* until you click the warning and then **Run Query
Anyway**.

![Troubleshooting dashboard](docs/screenshots/07_troubleshooting.png)

**10. Overview.** The *TAXII 2 Overview* dashboard shows the ingested STIX objects.
The counts here include the harness's repeated runs.

![Overview dashboard](docs/screenshots/08_overview.png)

### Walkthrough: a feed that uses an ES credential

These screenshots come from the same container (`node e2e/ui_splunk_credential.js`).
ES is simulated by the `storage/passwords` entry ES Credential Management would
create: app `search`, realm `es_taxii`, username `taxii`, sharing *Global*
(`POST /servicesNS/nobody/search/storage/passwords name=taxii realm=es_taxii
password=…`, which creates it with sharing *App*, then
`POST /servicesNS/nobody/search/storage/passwords/es_taxii%3Ataxii%3A/acl
sharing=global owner=nobody`).

**1. Credential.** *Configuration → Credentials → Add*. Name `taxii_es`, TAXII
server URL `https://localhost:8443/`, *Username / password (HTTP Basic)*, **Secret**
= *Existing Splunk credential*. The password field disappears (whatever the
authentication type), and the username becomes optional. Open **Existing Splunk
credential**: the list shows `taxii — es_taxii (search)`, names only, never the
secret, and no add-on internal entries. Pick it, paste the CA PEM under *Client
certificate and private CA (optional)* and click **Add**.

![Existing Splunk credential list](docs/screenshots/16_credential_splunk_source.png)

**2. Saved.** The *Secret* column shows *Existing Splunk credential*. The stanza in
`licoryx_taxii_account.conf` holds `credential_source = splunk` and
`splunk_credential = search:es_taxii:taxii`, and Licoryx TAXII has no secret entry of
its own for `taxii_es`.

![Credentials table with the referencing credential](docs/screenshots/17_credential_splunk_saved.png)

**3. Feed.** *Inputs → Create New Input*: name `demo_feed_es`, credential `taxii_es`,
URL `https://localhost:8443/taxii2/`. The API root and collection lists are read live
from the server with the referenced secret, and **Get sample** returns objects.
**Add** verifies the feed on save, again with the referenced secret.

![Feed form using the referencing credential](docs/screenshots/18_feed_splunk_credential.png)

![Get sample with the referenced secret](docs/screenshots/18b_feed_splunk_credential_sample.png)

**4. Check.** `| taxii2feeds` shows `demo_feed_es` with health `ok` after its first
poll, and `| taxii2test feed=demo_feed_es` passes every step. Step 1 shows
`credential_source=splunk splunk_credential=search:es_taxii:taxii`.

**5. Rotation.** Change the password of the entry in ES (or storage/passwords). The
next poll and `| taxii2test` use the new password; nothing changes in Licoryx TAXII.
If the new password is wrong, step 6 (*authentication*) fails with `HTTP 401 …
credential_source=splunk splunk_credential=search:es_taxii:taxii`, and its remediation
points to the Splunk credential rather than to Licoryx TAXII. If the entry is
deleted, step 1 fails with *The Splunk credential 'taxii' (realm 'es_taxii') in app
'search' (used by credential 'taxii_es') was not found or is not shared with Licoryx
TAXII*, and saving the credential is refused with the same message.

### Get a sample of a feed

Look at what a feed delivers without indexing it or touching its checkpoint
(like previewing a TIF feed):

* **In the feed form** (create or edit): after choosing the credential, URL,
  API root and collection, pick a number of objects and click **Get sample**
  (*Collection* section). The control reads the form's current, unsaved values
  (including *STIX object types*) and shows a status line (objects returned,
  whether the server has more, TAXII version, collection, date-added range,
  time) and a table of type, name, modified time and observables; click
  **JSON** on a row for the raw object (cut after 20 KB). Switch the view from
  **Table** to **STIX** (next to *Get sample*; also with the arrow keys) to see
  the same objects as formatted STIX: one pretty-printed STIX bundle
  (`bundle--<uuid>`; `spec_version` 2.0 for TAXII 2.0) of the objects exactly as
  the server sent them (not enriched, keys in the server's order), with light
  JSON highlighting, **Copy** and **Download .json**
  (`<feed or collection>_sample_stix.json`). The bundle comes with the same
  request as the table, so both views always show the same objects. Only whole
  objects are put in the bundle, up to about 4 MB; if some do not fit, a note
  says how many are included. Errors show the TAXII error and hint. The control
  is never saved.
* **From the Inputs table**: the **Get sample** link in a feed's *Sample*
  column opens the **TAXII 2 Feed Sample** dashboard with that feed selected.
* **TAXII 2 Feed Sample** dashboard (app menu, after *Inputs*): choose the
  feed, number of objects (10/25/50/100), optional STIX types (blank = the
  feed's types) and *Added after* (RFC 3339 or days, blank = any). It runs one
  `| taxii2fetch ... format=both` (risky command: confirm **Run Query Anyway**)
  and shows the count, types, collection, a table with observables, the raw
  events as the input would index them and, in **Formatted STIX bundle**, the
  same objects as one pretty-printed STIX bundle exactly as the server sent them
  (*Show syntax highlighted* switches to Splunk's JSON view). One search, one
  TAXII request, for every panel.

All three require `list_storage_passwords` (admin / sc_admin) and make a single
request for one page of objects.

**Walkthrough.** In *Create New Input*, choose the credential, enter the URL,
pick the API root and collection from the lists read from the server, then
click **Get sample**. Here 5 objects were requested; the first object's
**JSON** is expanded:

![Get sample in the feed form](docs/screenshots/11_form_get_sample.png)

The **STIX** view of the same sample: the formatted bundle, with **Copy** and
**Download .json**. The objects are shown exactly as the server sent them (no
`x_splunk_taxii2` block); over TAXII 2.0 the bundle also has
`"spec_version": "2.0"`:

![Get sample as formatted STIX](docs/screenshots/14_form_stix_view.png)

If the credential cannot read the collection (here the mock server's
*Restricted* collection, `can_read=false`), the form shows the TAXII error and
what to do about it, instead of rows. The same check stops the feed from being
saved (verify-on-save):

![Get sample error for an unreadable collection](docs/screenshots/13_sample_error.png)

In the edit form of a saved feed, **Get sample** uses the stored values (and
any unsaved changes); updating the feed afterwards stores nothing of the
sample. On the Inputs page, the feed's **Get sample** link opens the *TAXII 2
Feed Sample* dashboard for that feed. `taxii2fetch` is flagged as a risky
command, so Splunk first asks you to confirm the search: review it and click
**Run Query Anyway** (once per page load). Then the dashboard shows the count,
the object types, the collection, one row per object with its observables, and
the raw events as the input would index them:

![TAXII 2 Feed Sample dashboard](docs/screenshots/12_feed_sample_page.png)

Further down, the *Formatted STIX bundle* panel shows the sample as one STIX
bundle:

![Formatted STIX bundle on the TAXII 2 Feed Sample dashboard](docs/screenshots/15_dashboard_stix_bundle.png)

In a search, `| taxii2fetch feed=my_feed limit=10 format=bundle` returns one
result whose `_raw` is that bundle (fields `count`, `total`,
`bundle_truncated`, `spec_version`, `taxii_version`, `collection_id`, ...);
`format=both` returns the object rows followed by the bundle row (field
`kind=object` / `kind=bundle`).

For a full step-by-step check (DNS, TLS, authentication, sample objects), run:

```spl
| taxii2test feed=my_feed
```

## 4. Proxy and logging

*Configuration → Proxy* (`licoryx_taxii_settings.conf`, stanza `proxy`): enable, host,
port, optional username / password (password encrypted under
`__REST_CREDENTIAL__#licoryx_taxii#configs/conf-licoryx_taxii_settings`). Only HTTP proxies
are supported; HTTPS TAXII traffic is tunnelled with `CONNECT`, so TLS is end-to-end
to the TAXII server. A feed only uses the proxy when its **Use proxy** box is ticked.

*Configuration → Logging* (stanza `logging`, field `loglevel`): `DEBUG`, `INFO`
(default), `WARNING`, `ERROR`, `CRITICAL`.

## 5. REST API for automation

All UI operations are available on splunkd's management port through the
UCC-generated endpoints. On Splunk Cloud the management port (8089) must be opened
for your source IPs first (`acs ip-allowlist create search-api --subnets <cidr>`).
Use an authentication token (*Settings → Tokens*) — never put passwords on the
command line in shared shells.

```bash
SPLUNK=https://<stack>.splunkcloud.com:8089      # or https://localhost:8089
APP=$SPLUNK/servicesNS/nobody/licoryx_taxii
AUTH="Authorization: Bearer $SPLUNK_TOKEN"
```

| Endpoint | Conf file | Purpose |
|---|---|---|
| `$APP/licoryx_taxii_account` | `licoryx_taxii_account.conf` | Credentials (list / create) |
| `$APP/licoryx_taxii_account/<name>` | | Read / update (POST) / delete (DELETE) one credential |
| `$APP/licoryx_taxii_taxii2_feed` | `inputs.conf` `[taxii2_feed://<name>]` | Feeds (list / create) |
| `$APP/licoryx_taxii_taxii2_feed/<name>` | | Read / update / delete / enable / disable one feed |
| `$APP/licoryx_taxii_settings/proxy` | `licoryx_taxii_settings.conf` `[proxy]` | Proxy settings |
| `$APP/licoryx_taxii_settings/logging` | `licoryx_taxii_settings.conf` `[logging]` | Log level |
| `$APP/licoryx_taxii_api_roots` (GET) | — | API roots of a server (used by the feed form) |
| `$APP/licoryx_taxii_collections` (GET) | — | Collections of an API root (used by the feed form) |

Add `output_mode=json` to every call to get JSON. Encrypted fields are returned as
`******`; to keep an existing secret on update, simply omit the field.

### Credentials

```bash
# Create a Basic-auth credential (the password goes straight into storage/passwords)
curl -s -H "$AUTH" "$APP/licoryx_taxii_account" \
  -d output_mode=json \
  --data-urlencode name=vendor_x \
  --data-urlencode server_url=https://taxii.vendor-x.example/taxii2/ \
  -d auth_type=basic \
  --data-urlencode username=svc_splunk \
  --data-urlencode password@/run/secrets/vendor_x_password

# Bearer token credential
curl -s -H "$AUTH" "$APP/licoryx_taxii_account" -d output_mode=json \
  --data-urlencode name=vendor_y -d auth_type=bearer \
  --data-urlencode server_url=https://taxii.vendor-y.example/taxii2/ \
  --data-urlencode api_key@/run/secrets/vendor_y_token

# API-key-header credential with mutual TLS and a private CA
curl -s -H "$AUTH" "$APP/licoryx_taxii_account" -d output_mode=json \
  --data-urlencode name=isac -d auth_type=api_key \
  --data-urlencode server_url=https://taxii.isac.example/taxii2/ \
  --data-urlencode api_key_header=X-API-Key \
  --data-urlencode api_key@/run/secrets/isac_key \
  --data-urlencode client_cert_pem@client.crt \
  --data-urlencode client_key_pem@client.key \
  --data-urlencode ca_bundle_pem@isac-ca.pem

# Credential that uses an existing Splunk credential (e.g. from ES Credential
# Management): realm es_taxii, username taxii, in app SplunkEnterpriseSecuritySuite.
# Refused (HTTP 400) when the entry cannot be read. List the choices with
# GET $APP/licoryx_taxii_splunk_credentials (label, value = the reference,
# username, realm, app, sharing, es; no secrets; needs list_storage_passwords).
curl -s -H "$AUTH" "$APP/licoryx_taxii_account" -d output_mode=json \
  --data-urlencode name=vendor_es -d auth_type=basic \
  --data-urlencode server_url=https://taxii.vendor-x.example/taxii2/ \
  -d credential_source=splunk \
  --data-urlencode splunk_credential=SplunkEnterpriseSecuritySuite:es_taxii:taxii

# List / read (secrets are masked)
curl -s -H "$AUTH" "$APP/licoryx_taxii_account?output_mode=json"
curl -s -H "$AUTH" "$APP/licoryx_taxii_account/vendor_x?output_mode=json"

# Rotate the password
curl -s -H "$AUTH" "$APP/licoryx_taxii_account/vendor_x" -d output_mode=json \
  --data-urlencode password@/run/secrets/vendor_x_password_new

# Delete
curl -s -H "$AUTH" -X DELETE "$APP/licoryx_taxii_account/vendor_x?output_mode=json"
```

(`--data-urlencode field@file` reads the value from a file so it never appears in
shell history or the process list.)

### Feeds

```bash
# Create a feed
curl -s -H "$AUTH" "$APP/licoryx_taxii_taxii2_feed" -d output_mode=json \
  --data-urlencode name=vendor_x_indicators \
  --data-urlencode url=https://taxii.vendor-x.example/taxii2/ \
  --data-urlencode "collection=Indicators" \
  -d taxii_version=auto -d account=vendor_x \
  -d interval=3600 -d index=threat_intel \
  -d initial_lookback=30 -d weight=60 \
  --data-urlencode object_types=indicator,malware \
  -d use_proxy=0

# List / read
curl -s -H "$AUTH" "$APP/licoryx_taxii_taxii2_feed?output_mode=json&count=0"
curl -s -H "$AUTH" "$APP/licoryx_taxii_taxii2_feed/vendor_x_indicators?output_mode=json"

# Creating or editing a feed first resolves its API root + collection on the TAXII
# server and answers HTTP 400 with the error and hint when that fails. Add
# -d skip_verification=1 to save without the check (the flag is not stored).

# Update (only the fields you send are changed)
curl -s -H "$AUTH" "$APP/licoryx_taxii_taxii2_feed/vendor_x_indicators" \
  -d output_mode=json -d interval=1800 -d weight=80

# Disable / enable
curl -s -H "$AUTH" "$APP/licoryx_taxii_taxii2_feed/vendor_x_indicators" -d output_mode=json -d disabled=1
curl -s -H "$AUTH" "$APP/licoryx_taxii_taxii2_feed/vendor_x_indicators" -d output_mode=json -d disabled=0

# Delete (the KV store checkpoint is kept; clear it with | taxii2reset)
curl -s -H "$AUTH" -X DELETE "$APP/licoryx_taxii_taxii2_feed/vendor_x_indicators?output_mode=json"
```

### Getting a sample (the form's "Get sample")

Read-only, requires `list_storage_passwords` (restmap.conf and in code). One
request for one page of objects (no retries, 10 s timeout per request); nothing
is indexed and the checkpoint is neither read nor written. Either a saved feed
(`feed=`) or the connection settings (`url`, `account`, `taxii_version`,
`use_proxy`, `api_root`, `collection`) — as with the lookups, a stored
credential is only sent to its own server. Optional: `limit` (default 10, max
100), `types` (comma-separated; default: the saved feed's object types),
`added_after` (RFC 3339, or a number of days such as `7`), `format`
(`objects` = default, unchanged response; `both` = also the formatted STIX
bundle on the summary entry; `bundle` = only the summary entry with the
bundle). Pass `count=0` so splunkd returns every entry.

```bash
curl -s -G -H "$AUTH" "$APP/licoryx_taxii_sample" -d output_mode=json -d count=0 \
  -d feed=vendor_x_indicators -d limit=3
curl -s -G -H "$AUTH" "$APP/licoryx_taxii_sample" -d output_mode=json -d count=0 \
  --data-urlencode url=https://taxii.vendor-x.example/taxii2/ -d account=vendor_x \
  -d collection=Indicators -d types=indicator -d added_after=7
# entry "000000" content: kind=summary, count, limit, more (1/0), taxii_version,
#   api_root, collection_id, collection_title, types, added_after,
#   date_added_first, date_added_last, elapsed_ms, feed, truncated (1 when
#   objects were left out to keep the response under about 4 MB)
# entries "000001".. content: kind=object, type, stix_id, stix_name, created,
#   modified, valid_from, valid_until, date_added, pattern, pattern_type, labels,
#   revoked, observables ("ip: 1.2.3.4; domain: x"), observable_count, ip, domain,
#   url, file_hash, email, file_name, other, raw (indented JSON, cut after 20 KB),
#   raw_truncated (1/0), raw_chars. Every value is bounded: pattern 2,000
#   characters, ids/types/timestamps 300, observable lists 1,000, other fields
#   1,000 (a cut value ends in "...").
curl -s -G -H "$AUTH" "$APP/licoryx_taxii_sample" -d output_mode=json -d count=0 \
  -d feed=vendor_x_indicators -d limit=10 -d format=bundle
# with format=both or format=bundle, entry "000000" also has: bundle (the STIX
#   bundle of the sampled objects as received, pretty-printed with indent 2:
#   {"type": "bundle", "id": "bundle--<uuid4>", ["spec_version": "2.0" for
#   TAXII 2.0,] "objects": [...]}), bundle_id, bundle_count, bundle_total,
#   bundle_truncated (1 when whole objects were left out to keep the bundle
#   under about 4 MB; objects are never cut), bundle_chars, bundle_spec_version,
#   format. With format=bundle there are no object entries and count is
#   bundle_count.
```

`id` and `name` are reserved in splunkd REST entries, hence `stix_id` /
`stix_name`. Errors are HTTP 400 with the TAXII error and hint (`Could not get a
sample: …`).

### Listing API roots and collections (the form's lookups)

Read-only; they require `list_storage_passwords`, decrypt the named credential
internally and never return it. Query parameters: `url` (required), `account`,
`taxii_version` (`auto` / `2.0` / `2.1`), `use_proxy` (`0` / `1`) and, for
collections, `api_root` (blank = server default).

```bash
curl -s -G -H "$AUTH" "$APP/licoryx_taxii_api_roots" -d output_mode=json \
  --data-urlencode url=https://taxii.vendor-x.example/taxii2/ -d account=vendor_x
# entry[].content: label ("Title — URL (default)"), value (API root URL), url,
#                  title, is_default (1/0), kind (api_root | url_is_api_root)

curl -s -G -H "$AUTH" "$APP/licoryx_taxii_collections" -d output_mode=json \
  --data-urlencode url=https://taxii.vendor-x.example/taxii2/ -d account=vendor_x \
  --data-urlencode api_root=https://taxii.vendor-x.example/api1/
# entry[].content: label ("Title (id)" [+ " — no read access"]), value (id), id,
#                  title, can_read (1/0), can_write (1/0), api_root
```

An incomplete URL returns no entries; a server error returns HTTP 400 with the
TAXII error and hint.

### Proxy and logging

```bash
curl -s -H "$AUTH" "$APP/licoryx_taxii_settings/proxy" -d output_mode=json \
  -d proxy_enabled=1 -d proxy_type=http \
  --data-urlencode proxy_url=proxy.example.com -d proxy_port=3128 \
  --data-urlencode proxy_username=svc_proxy \
  --data-urlencode proxy_password@/run/secrets/proxy_password

curl -s -H "$AUTH" "$APP/licoryx_taxii_settings/proxy?output_mode=json"
curl -s -H "$AUTH" "$APP/licoryx_taxii_settings/logging" -d output_mode=json -d loglevel=DEBUG
```

### Running diagnostics over REST

The search commands work through the search API too:

```bash
curl -s -H "$AUTH" "$SPLUNK/servicesNS/-/licoryx_taxii/search/v2/jobs/export" \
  -d output_mode=json --data-urlencode 'search=| taxii2test feed=vendor_x_indicators'
```

## 6. Searching the data

Each STIX object is one event (`sourcetype=taxii2:stix`, `source=taxii2://<feed>`).
The original object is untouched; the add-on adds an `x_splunk_taxii2` object (the
**first** key of the JSON event, so it stays inside Splunk's JSON auto-extraction
window — `limits.conf [spath] extraction_cutoff`, 5000 bytes by default — even for
large reports or malware objects) with
`feed`, `collection_id`, `collection_title`, `api_root`, `taxii_version`, `weight`,
`threat_category`, `date_added` and observable lists (`ip`, `domain`, `url`,
`file_hash`, `email`, `file_name`, `other`) extracted from indicator patterns.

```spl
`taxii2_events` type=indicator
| stats latest(name) as name latest(pattern) as pattern by id

`taxii2_events` type=indicator threat_ip=*
| stats values(threat_ip) as ip by threat_feed
```

The **TAXII 2 Overview** dashboard shows objects by feed and type, top observables
and the latest indicators. The (disabled by default) saved search
*TAXII2 - Build Intel Lookup* maintains the `licoryx_taxii_intel_lookup` KV store lookup
of current, non-revoked observables for correlation searches: one row per
(feed, observable type, value), using the latest version of each indicator per feed
(indicators without the optional `revoked` property count as not revoked). `ip`,
`domain`, `file_hash` and `email` values are stored lower-case, so lookups of those
types match case-insensitively; `url` and `file_name` values keep their case and
match case-sensitively.

## 7. Troubleshooting

Start with the **TAXII 2 Troubleshooting** dashboard, or run the commands directly.

| Command | What it does |
|---|---|
| `\| taxii2feeds` | One row per feed: configuration (no secrets), checkpoint state, `health` = `ok` / `stale` (no success for 3 × interval) / `error` / `never_run`, `last_error`, `last_hint`. |
| `\| taxii2feeds name=my_feed` | Same, one feed. |
| `\| taxii2test feed=my_feed` | Step-by-step diagnostic: `configuration`, `dns`, `tls` (protocol, cipher, certificate subject/issuer/expiry), `discovery`, `api_root`, `authentication`, `collections`, `collection`, `objects`, `checkpoint`. Each row has `status` (PASS/WARN/FAIL/SKIP), `detail` and `remediation`. |
| `\| taxii2test url=https://taxii.example.com/taxii2/ account=vendor_x collection="Indicators"` | Test a server **before** creating a feed (`api_root=`, `taxii_version=`, `use_proxy=t`, `sample=` also accepted). A stored credential (`account=`) is only accepted for a URL on the credential's *TAXII server URL* host or on the host of a configured feed that uses it; without `account=` the request is anonymous. With `feed=`, `account=` is refused (the feed's own credential is used); `api_root=`, `collection=`, `taxii_version=`, `use_proxy=` override the feed for this test. |
| `\| taxii2discover url=https://taxii.example.com/taxii2/ account=vendor_x` | List API roots (title, versions, max_content_length, default). |
| `\| taxii2collections feed=my_feed` | List collections (id, title, can_read, can_write, media types). Also `url=… account=… api_root=…`. |
| `\| taxii2fetch feed=my_feed limit=10` | Fetch sample objects live (no indexing, no checkpoint change). Options: `added_after=` (RFC 3339 or days, e.g. `7`), `types=`, `limit=` (max 1000). Also the **TAXII 2 Feed Sample** dashboard. |
| `\| taxii2reset feed=my_feed` | Delete the feed's checkpoint: next poll starts again from *Initial lookback*. |
| `\| taxii2reset feed=my_feed added_after=2026-01-01T00:00:00Z` | Move the high-water mark to a specific time. |

A reset made while the feed is polling is safe: the running poll notices the deleted
checkpoint (or the new `reset_generation` written by a rewind) before its next save,
stops without overwriting the reset and logs `action=abort reason=checkpoint_reset`;
objects of the page it was writing may be indexed once more by the next poll. To
avoid even that, disable the input before resetting.

Logs:

```spl
index=_internal source=*licoryx_taxii_taxii2_feed.log
index=_internal source=*licoryx_taxii_taxii2_feed.log status=error
| table _time feed http_status error hint

index=_internal source=*licoryx_taxii_commands.log
index=_internal source=*licoryx_taxii_rest.log            (form lookups, Get sample, save-time checks)
index=_internal sourcetype=splunkd component=ExecProcessor taxii2
```

Every poll writes a summary line
`feed=<name> action=poll status=<success|partial|error> objects=<n> pages=<p> duration_ms=<d> added_after=<ts> taxii_version=<v> collection=<id>`.
Set *Configuration → Logging* to `DEBUG` for request-level detail (secrets are never
logged).

Common problems:

| Symptom | Likely cause / fix |
|---|---|
| `tls` FAIL `CERTIFICATE_VERIFY_FAILED` | Server uses a private or incomplete CA chain → paste the issuing CA into the credential's *Additional trusted CA certificates*. |
| `authentication` FAIL 401 | Wrong username/password/token, or wrong auth type (Basic vs Bearer vs API key header). |
| `authentication` FAIL 403 | Credential valid but not entitled to the API root / collection — ask the provider. |
| `collection` FAIL | Collection id/title not found — the row lists available titles; or `can_read=false`. |
| 406 / 415 | Version mismatch — set *TAXII version* to `2.0` or `2.1` explicitly. |
| `dns` FAIL / timeouts | Egress blocked from Splunk Cloud → use a proxy, or ask Splunk Cloud support to allow the destination. |
| Saving a feed fails with *Could not verify the TAXII feed: …* | The save-time check could not resolve the API root / collection; the message carries the TAXII error and hint. Fix the setting, or tick *Save without verifying the connection*. |
| *Get sample* says *Enter the TAXII URL and choose a collection first* | The form has no URL or collection yet; fill them in (or type the collection id). |
| *Get sample*: *Credential 'x' is not configured for …* | The credential is only sent to its own *TAXII server URL* or the server of a feed that uses it. Use a URL on that server or edit the credential. |
| *Get sample*: *Could not get a sample: … (HTTP 401/403)* or *can_read is false* | Same causes as the `authentication` / `collection` rows above; the message carries the hint. |
| *Get sample*: *requires the 'list_storage_passwords' capability* / HTTP 403 | Only admin / sc_admin can sample (the request decrypts the credential). Ask an administrator. |
| *Get sample* returns 0 objects | The collection is empty for this filter: clear *STIX object types* / *Added after*, or check with `\| taxii2fetch`. `more on server: yes` means there is more than the sample. |
| Sample dashboard panels show *Action required* | `taxii2fetch` is flagged risky: click the warning, then **Run Query Anyway**. Logs: `index=_internal source=*licoryx_taxii_rest.log action=sample`. |
| API root / Collection list stays empty | URL incomplete, server unreachable from Splunk (see the error message), or you lack `list_storage_passwords`. Type the value, or check `index=_internal source=*licoryx_taxii_rest.log`. |
| Feed `stale` | Input disabled, or errors on every run — check `last_error` / `last_hint` in `\| taxii2feeds`. |
| No new data but `status=success objects=0` | Nothing new since the checkpoint; use `\| taxii2fetch feed=… added_after=…` to compare, or `\| taxii2reset` to re-ingest. |
| WARN `action=high_water_mark … no X-TAXII-Date-Added-Last header` | The server reports no date added (neither header nor `date_added` in objects). The add-on then moves the high-water mark to the request time of the last complete poll (server `Date` header, else local time − 5 min), never to the STIX `modified` time; a small overlap (duplicates) is possible. |
| Feed stays `partial`, WARN `more=true without next … increase the page size` | A TAXII 2.1 server that sends `more` without a `next` token can only be paged by date; when more objects share one date added than fit in a page, raise the feed's *Page size*. |

## 8. Migrating from the ES Threat Intelligence Framework TAXII feed

In ES, a TAXII feed is a threat intelligence source (*Configure → Data Enrichment →
Threat Intelligence Management*, stored as an `inputs.conf` `threatlist://` stanza
with `type = taxii`) whose collection and credentials are passed as **POST
arguments**, with the password held in the credential manager and referenced as
`$user:<name>$`. The mapping to this add-on:

| ES TIF TAXII setting | Example in TIF | Licoryx TAXII field |
|---|---|---|
| `url` | `https://taxii.example.com/taxii2/` | Feed → **TAXII URL** (discovery or API root URL) |
| POST arg `collection` | `collection="Indicators"` | Feed → **Collection** (id or title) |
| POST arg `earliest` | `earliest="-30d"` | Feed → **Initial lookback (days)** = `30` (`-1y` → `365`; omit → `0`) |
| `interval` | `43200` | Feed → **Interval** |
| `weight` | `60` | Feed → **Weight** (written into each event) |
| `description` | | Feed → **Description** |
| `taxii_username` POST arg | `taxii_username="svc_splunk"` | Credential → **Username** (auth type *Username / password*) |
| `taxii_password` POST arg | `taxii_password="$user:svc_splunk$"` | Credential → **Password** — stored encrypted in `storage/passwords`, the same credential manager TIF reads `$user:…$` from. The feed references the credential by name (**Credential** field) instead of `$user:…$`. |
| `$user:<username>,realm:<realm>$` credential (ES Credential Management; also `taxii_username` + `taxii_username_realm` without `taxii_password`, or a TAXII 2 feed's selected credential) | `$user:taxii,realm:es_taxii$` | Credential → **Secret** = *Existing Splunk credential*, then pick `taxii — es_taxii (<app>)` in **Existing Splunk credential**. The existing secret is used where it is, and rotation in ES applies at the next poll. See §2. |
| `cert_file` | `$SPLUNK_HOME/etc/apps/…/client.pem` | Credential → **Client certificate (PEM)** (paste the PEM text — Splunk Cloud has no file system access) |
| `key_file` | `…/client.key` | Credential → **Client private key (PEM)** |
| SSL CA / custom trust | | Credential → **Additional trusted CA certificates (PEM)** |
| `proxy_server`, `proxy_port` | `proxy.example.com`, `3128` | Configuration → Proxy → **Host**, **Port** (+ tick **Use proxy** on the feed) |
| `proxy_user` (+ password `$user:…$`) | | Configuration → Proxy → **Username**, **Password** (encrypted) |
| `timeout` | `30` | Feed → **HTTP timeout (seconds)** |
| `retries`, `retry_interval` (TIF download retry settings) | | Built-in: automatic retry with exponential back-off on 429/502/503/504 and network errors, honouring `Retry-After` |
| — (no TIF equivalent) | | Feed → **Threat category** (optional label written into each event) |
| `max_age`, `sinkhole`, parsing/whitelist options | | Not applicable — objects are indexed as-is; age/revocation handling is done in the *TAXII2 - Build Intel Lookup* search |

What is different:

* TAXII **2.0 and 2.1** with automatic version negotiation and pagination (2.1
  `limit`/`next`/`more`, 2.0 `Range`/`Content-Range`), plus a KV store checkpoint
  (`added_after` high-water mark and `next` token) so restarts never re-ingest
  everything.
* API key header and Bearer token authentication in addition to Basic.
* Events are raw STIX JSON in a normal index (not the ES threat collections);
  feed them into ES threat intel or your own correlation searches via the
  `licoryx_taxii_intel_lookup` lookup.
* Built-in diagnostics (`| taxii2test`) instead of reading `threatlist.log`.

## 9. Building from source

Requirements: Python 3.9+ and internet access to PyPI.

```bash
scripts/build.sh                       # creates .venv, runs tests, builds, packages, AppInspect
VENV=/path/to/venv scripts/build.sh    # reuse an existing virtualenv
SKIP_APPINSPECT=1 scripts/build.sh     # skip AppInspect
```

The script runs `ucc-gen build --source licoryx_taxii/package --config
licoryx_taxii/globalConfig.json --ta-version 1.0.0 -o output`, `ucc-gen package --path
output/licoryx_taxii -o dist` and `splunk-appinspect inspect dist/licoryx_taxii-*.tar.gz
--mode precert --included-tags cloud`, failing on any AppInspect failure. The
package is written to `dist/`.

Run the unit tests alone (no Splunk needed):

```bash
python -m pytest -q tests
```

Repository layout:

```
licoryx_taxii/globalConfig.json   UCC definition of the Configuration and Inputs pages
licoryx_taxii/package/            add-on source (bin/, default/, lib/requirements.txt, static/)
tests/                        pytest suite with a mock TAXII 2.0/2.1 server
scripts/build.sh              build + package + AppInspect
docs/DESIGN.md                design specification
```

## 10. Security notes

* Every secret (password, API key / token, client certificate and key, proxy
  password) is stored encrypted in Splunk's credential manager by the
  UCC-generated REST handlers; `.conf` files only contain `******`.
* TLS certificate and host-name verification are always on; there is no option to
  disable them. Add private CAs to the credential instead.
* Only `https://` TAXII URLs are accepted.
* Client certificate/key PEMs are written to a private (`0600`) temporary file only
  for the duration of the TLS handshake setup and removed immediately (also when
  writing fails). Pass-phrase protected keys are refused with a clear error (convert
  with `openssl pkey -in key.pem -out key-unencrypted.pem`); OpenSSL is never allowed
  to prompt for a pass phrase.
* A credential that uses an existing Splunk credential stores only its reference
  (`<app>:<realm>:<username>`). The secret is read from `storage/passwords` at every
  use and kept in memory only. The picker endpoint lists names only (it requests
  `f=username&f=realm&f=eai:acl`, drops any secret key, and never passes user input
  to `search=`, which would also match secret values). Add-on-internal, Splunk-internal
  and private entries can be neither listed nor referenced. Both the picker and
  the save-time check require `list_storage_passwords`. The reference itself is in
  `licoryx_taxii_account.conf`, readable only by `admin` / `sc_admin`
  (`metadata/default.meta`; the Credentials handler also requires
  `list_storage_passwords` in code), and errors at run time name only the Licoryx
  TAXII credential, not the referenced app / realm / username.
* Credential values containing line breaks or other control characters are refused
  (trailing newlines are stripped) and their values never appear in errors.
  Unexpected exceptions are reported by class name only in the checkpoint, logs and
  command output.
* Feed URLs with a user name / password are refused; URLs shown by `| taxii2feeds`
  and stored in the checkpoint / events are redacted (credential-like query
  parameters masked).
* A stored credential is only sent to its own server: `account=` cannot be
  combined with `feed=`; `url=` + `account=`, the form's lookups and the save-time
  check accept a URL only on the credential's *TAXII server URL* host or on the host
  of a feed using that credential (same scheme, host and port); and an API root on
  another host than the discovery URL is refused unless the discovery document lists
  it.
* The diagnostic commands require `list_storage_passwords`, are limited to
  `admin` / `sc_admin` and are flagged `is_risky`; the troubleshooting dashboard
  escapes the `feed` token (`$feed|s$`).
* The feed form's lookup endpoints (`licoryx_taxii_api_roots`, `licoryx_taxii_collections`)
  require `list_storage_passwords` (restmap.conf and an in-code check that fails
  closed), are read-only, use a 10 s timeout without retries and return only URLs,
  titles, ids and flags. They are GET requests, which Splunk Web does not protect
  with its CSRF form key, so they never trust the request: a stored credential is
  used only when the URL is on that credential's own server (see above), checked
  against the stored configuration before any outbound request (HTTP 400
  otherwise). A forged link can therefore at most make the credential's own server
  list its API roots. The save-time check uses the same rules and is skipped for
  callers without the capability.
* Secrets are never logged and never returned by the search commands or REST
  handlers.

## License

Apache License 2.0 — see [`licoryx_taxii/package/LICENSES/LICENSE.txt`](licoryx_taxii/package/LICENSES/LICENSE.txt).
