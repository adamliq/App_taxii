# licoryx_taxii end-to-end harness

This harness tests the add-on against a real Splunk Enterprise container and a
mock TAXII 2.0/2.1 server that runs over HTTPS. It then walks through the UI
with Playwright, the way an admin would set up a feed.

| Script | What it does |
| --- | --- |
| `run_mock_taxii.sh` | Creates a test CA and a `localhost` server certificate in `e2e/certs/` (gitignored). Copies `tests/mock_taxii_server.py` and `https_mock.py` into the container. Starts the mock server there in the background on `https://localhost:8443`, then checks it with `curl --cacert`. `run_mock_taxii.sh stop` stops it. |
| `https_mock.py` | A standalone HTTPS wrapper around `MockTaxiiServer`. It binds a fixed port and advertises `localhost` URLs. It serves TAXII 2.1 discovery at `/taxii2/` and 2.0 at `/taxii/`, with Basic auth `taxii` / `taxiipass`. It holds 50 objects (indicators plus every 5th object as `malware`) in the readable **Indicators** collection, and has a **Restricted** collection (`can_read=false`). `date_added` starts 2 days ago, so the default 30-day lookback ingests everything. |
| `install_app.sh [pkg.tar.gz]` | Runs `splunk install app -update 1` in the container, restarts Splunk, then waits for `:8089` and `:8000`. |
| `ui_create.js [--reset] [--headed] [--no-run-risky]` | Uses Playwright (Chromium, deviceScaleFactor 2) to: log in, dismiss the first-login modals, add credential `taxii_basic` (TAXII server URL, Basic auth plus the CA PEM), add feed `demo_feed` (URL, credential, API root and collection), set interval 60 and index main. It first saves with the unreadable **Restricted** collection and expects a verify-on-save error in the form (`09_verify_error.png`), then saves with **Indicators**. It then edits the feed: switching the TAXII version to 2.1 must keep the chosen API root and collection (form hook), and the update (interval 120, TAXII 2.1) is checked over REST, then set back (`10_edit_feed.png`). Finally it opens the troubleshooting and overview dashboards. Screenshots go to `docs/screenshots/01..10_*.png`. When a step fails, its DOM and screenshot are dumped to `e2e/output/` (gitignored). It also exports its helpers for `ui_sample.js`. |
| `ui_sample.js [--headed] [--no-run-risky]` | Tests **Get sample** in the browser against the `demo_feed` / `taxii_basic` that `ui_create.js` created. (a) In *Create New Input*, clicking with an empty form must ask for the URL and collection. It then fills the credential and URL, picks the API root and **Indicators** from the live lists, gets 5 objects, expands one object's raw JSON (which must parse) and takes `11_form_get_sample.png`. It then switches to the **STIX** view with the keyboard (focus *Table*, ArrowRight), checks the formatted bundle (a `bundle--<uuid>` with the same 5 objects, indent 2, not enriched, highlighted), **Copy** (the clipboard holds the bundle; the context is granted clipboard permissions) and **Download .json** (`sample_probe_sample_stix.json` with the same text), and takes `14_form_stix_view.png`. (e) In a new *Create New Input* form with the mock's TAXII 2.0 URL (`/taxii/`) and **TAXII 2.0**, it gets 5 objects and checks that the STIX view holds a STIX 2.0 bundle (keys `type, id, spec_version, objects`, `spec_version` 2.0, 5 objects, not enriched); the form is cancelled. (d) With **Restricted** chosen, it must show the friendly `can_read is false` error with its hint and no rows (`13_sample_error.png`); the form is then cancelled and no feed may exist afterwards. (b) In the edit form of `demo_feed` it gets 10 objects, clicks Update, and checks over REST that the stanza has no sample field. (c) It follows the Inputs table's **Get sample** link (the href is checked), clicks **Run Query Anyway**, and checks the dashboard: 10 objects, 10 table rows, 10 raw events and an `indicator` type. Then it takes `12_feed_sample_page.png`. The *Formatted STIX bundle* panel must show one event, a STIX bundle of the 10 objects without the `x_splunk_taxii2` block, titled `... 10 objects` with no unresolved `$result.*$` token (`15_dashboard_stix_bundle.png`). It then opens the dashboard with `added_after=garbage` (the search fails, 0 rows) and checks that the bundle title reads `no bundle (see the search error)`. It records browser console errors and page errors. Any that come from the add-on fail the run, except the expected HTTP 400 of step (d) and splunkd's 403 for the risky search before it is confirmed. |
| `ui_splunk_credential.js [--headed] [--cleanup]` | Tests a credential that uses an **existing Splunk (ES) credential**, and a feed that uses it. Over REST it deletes `demo_feed_es` (clearing its checkpoint) and `taxii_es`, and recreates the `storage/passwords` entry that ES Credential Management would create: app `search`, realm `es_taxii`, username `taxii`, password `taxiipass`, sharing *global*. In Playwright it adds credential `taxii_es` (TAXII server URL `https://localhost:8443/`, Basic) with **Secret** = *Existing Splunk credential*. The password and API key fields must stay hidden for every auth type, including after switching the auth type (form hook), and the username becomes optional. With the CA pasted, it opens the *Existing Splunk credential* list, which must show `taxii — es_taxii (search)` and no `__REST_CREDENTIAL__` secrets, and the page must not contain the secret (`16_credential_splunk_source.png`, list open). It picks the entry, saves and takes the table row (`17_credential_splunk_saved.png`). Over REST it checks that the stanza holds `credential_source=splunk`, `splunk_credential=search:es_taxii:taxii` and the server URL, that Licoryx TAXII stored no secret (no password / API key, no UCC entry in `storage/passwords`), and that the picker endpoint lists the reference without secrets. In the edit form it checks that switching back to *Stored in Licoryx TAXII* shows the password again, and that the legacy `taxii_basic` credential shows *Stored in Licoryx TAXII*. Then it creates feed `demo_feed_es` with `taxii_es` in the feed form: the API root and collection come from the live lists (so the referenced secret is resolved), **Get sample** returns 5 objects (`18_feed_splunk_credential.png` with the Credential field `taxii_es`, URL, API root and collection in frame; `18b_feed_splunk_credential_sample.png` with the sample), interval 60, index main, and verify-on-save passes. The entry, credential and feed are kept for `verify.sh`; `--cleanup` deletes them at the end. |
| `verify.sh` | Uses REST on `:8089` to run `\| taxii2test feed=demo_feed`, `\| taxii2feeds` and `index=main sourcetype=taxii2:stix \| stats count by stix_type` (polling up to 3 min). It checks that the form's lookup endpoints refuse the credential for a foreign origin (HTTP 400) and accept its own server, and that a REST edit blanking the stored API root is refused. It checks **Get sample** (`licoryx_taxii_sample`): a saved-feed sample (3 objects with type, id and raw JSON; `more=1`), `limit=500` capped at 100, a sample with unsaved form values, refusal (400) of the credential for a foreign origin, the unreadable collection (400 with hint), and `feed=` combined with `url=` (400). It checks the formatted STIX bundle: `format=both` (a pretty-printed STIX 2.1 bundle of the same 3 objects on the summary entry, not enriched), `format=bundle` over TAXII 2.0 (`spec_version` 2.0, no object entries), `format=bundle` over TAXII 2.1 (4 objects, no object entries), refusal (400) of an invalid `format` and `\| taxii2fetch ... format=bundle` (one result whose `_raw` is the bundle of 4 objects). While these run the feed is disabled. The `\| taxii2feeds` checkpoint fields (`added_after`, `objects_total`, `last_run`) and the `taxii2:stix` event count must be the same before and after: no checkpoint change and nothing indexed. For the credential using an existing Splunk credential (from `ui_splunk_credential.js`) it checks that `licoryx_taxii_account.conf` in the container holds only the reference for `taxii_es` (no password / API key, no secret), that `storage/passwords` has no Licoryx TAXII entry for it, and that the picker endpoint never returns secrets (no `taxiipass`, `clear_password` or `__REST_CREDENTIAL__`). A temporary user with only the `user` role (random password, deleted right after) must not see `taxii_es` or its reference through the picker, the Credentials handler or `configs/conf-licoryx_taxii_account`. It waits for `\| taxii2feeds` to report `demo_feed_es` with health `ok`, and checks that `\| taxii2test feed=demo_feed_es` passes all steps with `credential_source=splunk` in step 1. With `demo_feed_es` disabled it then changes the entry's password to a wrong one (authentication FAIL naming the reference and pointing to Credential Management), restores it (PASS, with no Licoryx TAXII edit), deletes the entry (step 1 FAIL *The Splunk credential referenced by credential 'taxii_es' was not found or is not shared …*, naming no app / realm / username, and saving `taxii_es` is refused with HTTP 400), recreates it (PASS) and re-enables the feed. It also greps the `licoryx_taxii*.log` files (since splunkd started) and `splunkd.log` for errors and prints a PASS/FAIL summary. Exits non-zero if any check fails. |

## Prerequisites

- Docker, and a Splunk container named `splunk`:

  ```bash
  docker run -d --name splunk -p 8000:8000 -p 8089:8089 \
    -e SPLUNK_START_ARGS=--accept-license -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
    -e SPLUNK_PASSWORD='Chang3d!Pass' splunk/splunk:9.4
  ```

  Wait until `docker ps` shows `(healthy)`. This takes a few minutes.
- `openssl`, `curl` and `python3` on the host.
- Node.js with `playwright` and Chromium installed (`npm i playwright && npx playwright install chromium`).
- A built package. Build it with `scripts/build.sh`, using `DIST_DIR=...` to choose the output directory.

## Run

```bash
VENV=/path/to/venv DIST_DIR=/tmp/dist bash scripts/build.sh
e2e/run_mock_taxii.sh                     # mock TAXII server over HTTPS, inside the container
e2e/install_app.sh /tmp/dist/licoryx_taxii-1.0.0.tar.gz
node e2e/ui_create.js --reset             # UI walkthrough + screenshots 01-10
node e2e/ui_sample.js                     # Get sample in the browser + screenshots 11-15
node e2e/ui_splunk_credential.js          # credential + feed using an existing Splunk (ES) credential + screenshots 16-18b
e2e/verify.sh                             # REST checks + log scan
```

Run `install_app.sh` before `run_mock_taxii.sh` or after it, in either order. The
mock server is a separate process, so it keeps running when Splunk restarts. If
the container is recreated, run `run_mock_taxii.sh` again.

## Environment overrides

- All scripts: `CONTAINER` (default `splunk`) and `SPLUNK_PASSWORD` (default `Chang3d!Pass`).
- `run_mock_taxii.sh`: `MOCK_PORT`, `MOCK_USER`, `MOCK_PASS`, `NUM_OBJECTS`, `MOCK_PYTHON` (default `splunk cmd python3`).
- `ui_create.js`, `ui_sample.js`: `SPLUNK_WEB`, `SPLUNK_MGMT`, `FEED_URL`, `FEED_NAME`, `CRED_NAME`, `CA_PEM`. By default `CA_PEM` is the path written to `e2e/certs/ca_path.txt`.
- `ui_splunk_credential.js`: `ES_CRED` (`taxii_es`), `FEED_ES` (`demo_feed_es`), `TAXII_USER`, `TAXII_PASS`.
- `verify.sh`: `FEED_NAME`, `INDEX`, `WAIT_SECONDS`, `EXPECTED_MIN`, `ES_CRED`, `FEED_ES`, `TAXII_USER`, `TAXII_PASS`.

## Notes

- **Self-signed certificates.** The certificate on the mock TAXII server is
  verified for real: the CA PEM is pasted into the credential's CA bundle field,
  and the add-on never disables verification. `curl -k`, and `ignoreHTTPSErrors`
  in `ui_create.js --reset`, apply only to the test container's own management
  port, which uses Splunk's default self-signed certificate.
- **Feed form.** `ui_create.js` adapts to the form it finds:
  - If API root and collection are dynamic select or combo dropdowns, it waits for
    the options fetched from the server and picks `api1` / `Indicators`.
  - If they are plain text boxes, it types `Indicators` and leaves API root blank.
  - If the form has a discover, verify or test-connection button, it clicks it.
- **Risky-command prompts.** The add-on's search commands are flagged `is_risky`,
  so Splunk holds back the dashboard panels that use them and shows "Action
  required". For the screenshots, `ui_create.js` confirms each panel's "Run Query
  Anyway" prompt. Pass `--no-run-risky` to keep the default behaviour.
- **Reruns.** `--reset` deletes `demo_feed` and `taxii_basic` over REST (and
  `demo_feed_es` / `taxii_es` of `ui_splunk_credential.js`, which recreates them), and clears the
  feeds' KV store checkpoints with `| taxii2reset` (deleting a feed keeps its
  checkpoint by design), before recreating them. Each reset makes UCC log a 404 for objects that do not exist,
  and `verify.sh` ignores those lines, as well as the ERROR splunkd logs for the
  intended verify-on-save rejection and the intended *Get sample* error for the
  *Restricted* collection and the intended refusal to save `taxii_es` while its
  `storage/passwords` entry is deleted. `verify.sh` scans `splunkd.log` only from the last
  `Splunkd starting` line, and the `licoryx_taxii*.log` files only from splunkd's
  start time, so errors from earlier runs are not counted.
- **Mock dates.** `https_mock.py` starts its objects' `date_added` at the
  current time minus 2 days, rounded to the millisecond (the precision the server
  reports), so `added_after=<last date added>` really excludes the last object
  and later polls ingest nothing new. Restarting the mock creates new dates, so
  the feed ingests the 50 objects again (as new objects).
