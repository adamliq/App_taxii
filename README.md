# TA-taxii2 — TAXII 2 Threat Intelligence Feeds for Splunk Cloud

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
3. [Create feeds](#3-create-feeds)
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
or use a released `TA-taxii2-<version>.tar.gz`, then:

**Victoria Experience (self-service)**

1. *Apps → Manage Apps → Upload App*, choose the `.tar.gz`, accept the terms and
   enter your splunk.com credentials. Splunk Cloud runs AppInspect automatically.
2. Or with the Admin Config Service CLI:
   ```bash
   acs apps install private --acs-legal-ack Y --app-package ./dist/TA-taxii2-1.0.0.tar.gz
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
*Apps → Install app from file* or `splunk install app TA-taxii2-1.0.0.tar.gz`.

## 2. Create credentials

*TAXII 2 Threat Intelligence Feeds → Configuration → Credentials → Add.*

| Field | Description |
|---|---|
| Name | Unique name (letters, digits, `_`; starts with a letter). Feeds refer to it. |
| Authentication type | `Username / password (HTTP Basic)`, `API key header`, `Bearer token`, or `None` (anonymous / client certificate only). |
| Username / Password | For Basic auth. Password is **encrypted** (storage/passwords). |
| API key header name | Header that carries the key for *API key header* (default `X-API-Key`). |
| API key / Bearer token | The key or token (**encrypted**). Bearer tokens are sent as `Authorization: Bearer <token>`. |
| Client certificate (PEM) | Optional mutual-TLS certificate (**encrypted**). Paste the PEM text including `-----BEGIN CERTIFICATE-----`. |
| Client private key (PEM) | Optional unencrypted private key for the certificate (**encrypted**). |
| Additional trusted CA certificates (PEM) | Optional CA(s) for servers using a private PKI. Added to the default trust store; verification can **not** be disabled. |

Encrypted fields are stored under the realm
`__REST_CREDENTIAL__#TA-taxii2#configs/conf-ta_taxii2_account` and appear as
`******` in the UI, the REST API and `ta_taxii2_account.conf`.

## 3. Create feeds

*Inputs → Create New Input → TAXII 2 Feed.*

| Field | Default | Description |
|---|---|---|
| Name | | Unique feed name. Events get `source=taxii2://<name>`; it is also the checkpoint key. |
| Description | | Free text. |
| TAXII URL | | `https://` **Discovery URL** (e.g. `https://taxii.example.com/taxii2/`) **or** **API Root URL** (e.g. `https://taxii.example.com/api1/`). Auto-detected. A user name / password in the URL (`https://user:pass@host/`) is refused: it would be stored in plain text — use a credential. |
| API root | blank | Only for discovery URLs: API root URL or title. Blank = server `default`, else the first listed. An API root URL that the discovery document does not list must be on the same host (scheme, host, port) as the discovery URL — the credential is never sent to another host. |
| Collection | | Collection **id or title**. Use `\| taxii2collections` to list them. |
| TAXII version | Auto-detect | `auto` negotiates 2.1, falls back to 2.0. Force `2.1` or `2.0` if a server misbehaves. |
| Credential | blank | From §2. Blank = anonymous. |
| Interval | 3600 | Seconds between polls (60–86400). |
| Index | default | Destination index. |
| Initial lookback (days) | 30 | History requested on first poll (`added_after = now - N days`). `0` = everything. |
| STIX object types | blank | Optional `match[type]` filter, e.g. `indicator,malware`. Changing it discards an interrupted pagination (resume token / offset) but does **not** re-ingest older objects of newly added types; run `\| taxii2reset feed=<name> [added_after=...]` to backfill. |
| Page size | 1000 | Objects per request (1–10000). |
| Max objects per run | 0 | `0` = unlimited. When capped, the next run resumes exactly where this one stopped (TAXII 2.1 `next` token, TAXII 2.0 `Range` offset of the same query), so objects sharing one date added are never skipped. |
| HTTP timeout (seconds) | 60 | Per request (5–600). |
| Weight | 60 | 1–100, as in TIF; written into each event (`x_splunk_taxii2.weight`). |
| Threat category | blank | Optional label written into each event. |
| Use proxy | off | Use the proxy from *Configuration → Proxy*. |

Before enabling a new feed, validate it:

```spl
| taxii2test feed=my_feed
```

## 4. Proxy and logging

*Configuration → Proxy* (`ta_taxii2_settings.conf`, stanza `proxy`): enable, host,
port, optional username / password (password encrypted under
`__REST_CREDENTIAL__#TA-taxii2#configs/conf-ta_taxii2_settings`). Only HTTP proxies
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
APP=$SPLUNK/servicesNS/nobody/TA-taxii2
AUTH="Authorization: Bearer $SPLUNK_TOKEN"
```

| Endpoint | Conf file | Purpose |
|---|---|---|
| `$APP/ta_taxii2_account` | `ta_taxii2_account.conf` | Credentials (list / create) |
| `$APP/ta_taxii2_account/<name>` | | Read / update (POST) / delete (DELETE) one credential |
| `$APP/ta_taxii2_taxii2_feed` | `inputs.conf` `[taxii2_feed://<name>]` | Feeds (list / create) |
| `$APP/ta_taxii2_taxii2_feed/<name>` | | Read / update / delete / enable / disable one feed |
| `$APP/ta_taxii2_settings/proxy` | `ta_taxii2_settings.conf` `[proxy]` | Proxy settings |
| `$APP/ta_taxii2_settings/logging` | `ta_taxii2_settings.conf` `[logging]` | Log level |

Add `output_mode=json` to every call to get JSON. Encrypted fields are returned as
`******`; to keep an existing secret on update, simply omit the field.

### Credentials

```bash
# Create a Basic-auth credential (the password goes straight into storage/passwords)
curl -s -H "$AUTH" "$APP/ta_taxii2_account" \
  -d output_mode=json \
  --data-urlencode name=vendor_x \
  -d auth_type=basic \
  --data-urlencode username=svc_splunk \
  --data-urlencode password@/run/secrets/vendor_x_password

# Bearer token credential
curl -s -H "$AUTH" "$APP/ta_taxii2_account" -d output_mode=json \
  --data-urlencode name=vendor_y -d auth_type=bearer \
  --data-urlencode api_key@/run/secrets/vendor_y_token

# API-key-header credential with mutual TLS and a private CA
curl -s -H "$AUTH" "$APP/ta_taxii2_account" -d output_mode=json \
  --data-urlencode name=isac -d auth_type=api_key \
  --data-urlencode api_key_header=X-API-Key \
  --data-urlencode api_key@/run/secrets/isac_key \
  --data-urlencode client_cert_pem@client.crt \
  --data-urlencode client_key_pem@client.key \
  --data-urlencode ca_bundle_pem@isac-ca.pem

# List / read (secrets are masked)
curl -s -H "$AUTH" "$APP/ta_taxii2_account?output_mode=json"
curl -s -H "$AUTH" "$APP/ta_taxii2_account/vendor_x?output_mode=json"

# Rotate the password
curl -s -H "$AUTH" "$APP/ta_taxii2_account/vendor_x" -d output_mode=json \
  --data-urlencode password@/run/secrets/vendor_x_password_new

# Delete
curl -s -H "$AUTH" -X DELETE "$APP/ta_taxii2_account/vendor_x?output_mode=json"
```

(`--data-urlencode field@file` reads the value from a file so it never appears in
shell history or the process list.)

### Feeds

```bash
# Create a feed
curl -s -H "$AUTH" "$APP/ta_taxii2_taxii2_feed" -d output_mode=json \
  --data-urlencode name=vendor_x_indicators \
  --data-urlencode url=https://taxii.vendor-x.example/taxii2/ \
  --data-urlencode "collection=Indicators" \
  -d taxii_version=auto -d account=vendor_x \
  -d interval=3600 -d index=threat_intel \
  -d initial_lookback=30 -d weight=60 \
  --data-urlencode object_types=indicator,malware \
  -d use_proxy=0

# List / read
curl -s -H "$AUTH" "$APP/ta_taxii2_taxii2_feed?output_mode=json&count=0"
curl -s -H "$AUTH" "$APP/ta_taxii2_taxii2_feed/vendor_x_indicators?output_mode=json"

# Update (only the fields you send are changed)
curl -s -H "$AUTH" "$APP/ta_taxii2_taxii2_feed/vendor_x_indicators" \
  -d output_mode=json -d interval=1800 -d weight=80

# Disable / enable
curl -s -H "$AUTH" "$APP/ta_taxii2_taxii2_feed/vendor_x_indicators" -d output_mode=json -d disabled=1
curl -s -H "$AUTH" "$APP/ta_taxii2_taxii2_feed/vendor_x_indicators" -d output_mode=json -d disabled=0

# Delete (the KV store checkpoint is kept; clear it with | taxii2reset)
curl -s -H "$AUTH" -X DELETE "$APP/ta_taxii2_taxii2_feed/vendor_x_indicators?output_mode=json"
```

### Proxy and logging

```bash
curl -s -H "$AUTH" "$APP/ta_taxii2_settings/proxy" -d output_mode=json \
  -d proxy_enabled=1 -d proxy_type=http \
  --data-urlencode proxy_url=proxy.example.com -d proxy_port=3128 \
  --data-urlencode proxy_username=svc_proxy \
  --data-urlencode proxy_password@/run/secrets/proxy_password

curl -s -H "$AUTH" "$APP/ta_taxii2_settings/proxy?output_mode=json"
curl -s -H "$AUTH" "$APP/ta_taxii2_settings/logging" -d output_mode=json -d loglevel=DEBUG
```

### Running diagnostics over REST

The search commands work through the search API too:

```bash
curl -s -H "$AUTH" "$SPLUNK/servicesNS/-/TA-taxii2/search/v2/jobs/export" \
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
*TAXII2 - Build Intel Lookup* maintains the `ta_taxii2_intel_lookup` KV store lookup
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
| `\| taxii2test url=https://taxii.example.com/taxii2/ account=vendor_x collection="Indicators"` | Test a server **before** creating a feed (`api_root=`, `taxii_version=`, `use_proxy=t`, `sample=` also accepted). A stored credential (`account=`) is only accepted for a URL on the host of a configured feed that uses it; without `account=` the request is anonymous. With `feed=`, `account=` is refused (the feed's own credential is used); `api_root=`, `collection=`, `taxii_version=`, `use_proxy=` override the feed for this test. |
| `\| taxii2discover url=https://taxii.example.com/taxii2/ account=vendor_x` | List API roots (title, versions, max_content_length, default). |
| `\| taxii2collections feed=my_feed` | List collections (id, title, can_read, can_write, media types). Also `url=… account=… api_root=…`. |
| `\| taxii2fetch feed=my_feed limit=10` | Fetch sample objects live (no indexing, no checkpoint change). Options: `added_after=`, `types=`, `limit=` (max 1000). |
| `\| taxii2reset feed=my_feed` | Delete the feed's checkpoint: next poll starts again from *Initial lookback*. |
| `\| taxii2reset feed=my_feed added_after=2026-01-01T00:00:00Z` | Move the high-water mark to a specific time. |

A reset made while the feed is polling is safe: the running poll notices the deleted
checkpoint (or the new `reset_generation` written by a rewind) before its next save,
stops without overwriting the reset and logs `action=abort reason=checkpoint_reset`;
objects of the page it was writing may be indexed once more by the next poll. To
avoid even that, disable the input before resetting.

Logs:

```spl
index=_internal source=*ta_taxii2_taxii2_feed.log
index=_internal source=*ta_taxii2_taxii2_feed.log status=error
| table _time feed http_status error hint

index=_internal source=*ta_taxii2_commands.log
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

| ES TIF TAXII setting | Example in TIF | TA-taxii2 field |
|---|---|---|
| `url` | `https://taxii.example.com/taxii2/` | Feed → **TAXII URL** (discovery or API root URL) |
| POST arg `collection` | `collection="Indicators"` | Feed → **Collection** (id or title) |
| POST arg `earliest` | `earliest="-30d"` | Feed → **Initial lookback (days)** = `30` (`-1y` → `365`; omit → `0`) |
| `interval` | `43200` | Feed → **Interval** |
| `weight` | `60` | Feed → **Weight** (written into each event) |
| `description` | | Feed → **Description** |
| `taxii_username` POST arg | `taxii_username="svc_splunk"` | Credential → **Username** (auth type *Username / password*) |
| `taxii_password` POST arg | `taxii_password="$user:svc_splunk$"` | Credential → **Password** — stored encrypted in `storage/passwords`, the same credential manager TIF reads `$user:…$` from. The feed references the credential by name (**Credential** field) instead of `$user:…$`. |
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
  `ta_taxii2_intel_lookup` lookup.
* Built-in diagnostics (`| taxii2test`) instead of reading `threatlist.log`.

## 9. Building from source

Requirements: Python 3.9+ and internet access to PyPI.

```bash
scripts/build.sh                       # creates .venv, runs tests, builds, packages, AppInspect
VENV=/path/to/venv scripts/build.sh    # reuse an existing virtualenv
SKIP_APPINSPECT=1 scripts/build.sh     # skip AppInspect
```

The script runs `ucc-gen build --source TA-taxii2/package --config
TA-taxii2/globalConfig.json --ta-version 1.0.0 -o output`, `ucc-gen package --path
output/TA-taxii2 -o dist` and `splunk-appinspect inspect dist/TA-taxii2-*.tar.gz
--mode precert --included-tags cloud`, failing on any AppInspect failure. The
package is written to `dist/`.

Run the unit tests alone (no Splunk needed):

```bash
python -m pytest -q tests
```

Repository layout:

```
TA-taxii2/globalConfig.json   UCC definition of the Configuration and Inputs pages
TA-taxii2/package/            add-on source (bin/, default/, lib/requirements.txt, static/)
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
* Credential values containing line breaks or other control characters are refused
  (trailing newlines are stripped) and their values never appear in errors.
  Unexpected exceptions are reported by class name only in the checkpoint, logs and
  command output.
* Feed URLs with a user name / password are refused; URLs shown by `| taxii2feeds`
  and stored in the checkpoint / events are redacted (credential-like query
  parameters masked).
* A stored credential is only sent to its feed's server: `account=` cannot be
  combined with `feed=`, `url=` + `account=` must point at the host of a feed using
  that credential, and an API root on another host than the discovery URL is refused
  unless the discovery document lists it.
* The diagnostic commands require `list_storage_passwords`, are limited to
  `admin` / `sc_admin` and are flagged `is_risky`; the troubleshooting dashboard
  escapes the `feed` token (`$feed|s$`).
* Secrets are never logged and never returned by the search commands.

## License

Apache License 2.0 — see [`TA-taxii2/package/LICENSES/LICENSE.txt`](TA-taxii2/package/LICENSES/LICENSE.txt).
