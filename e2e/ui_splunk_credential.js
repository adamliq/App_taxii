#!/usr/bin/env node
/*
 * E2E: a credential that uses an existing Splunk (ES) credential, and a feed
 * that uses it (Playwright).
 *
 *   node e2e/ui_splunk_credential.js [--headed] [--cleanup]
 *
 * 1. Over REST, deletes feed FEED_ES (default demo_feed_es, its checkpoint is
 *    cleared first) and credential ES_CRED (default taxii_es), and (re)creates
 *    the storage/passwords entry an ES admin would create in Configure >
 *    General settings > Credential Management: app "search", realm
 *    "es_taxii", username TAXII_USER, password TAXII_PASS, sharing global.
 * 2. Configuration > Credentials > Add: name, TAXII server URL, auth basic,
 *    Secret = "Existing Splunk credential".  The password / API key fields
 *    must disappear for every auth type (switching auth type must not bring
 *    the password back: form hook); the username becomes optional.  Opens the
 *    "Existing Splunk credential" list (16_credential_splunk_source.png: the
 *    open list, entries only, no secrets); it must list
 *    "<user> — es_taxii (search)" and no add-on internal secrets
 *    (__REST_CREDENTIAL__).  Picks it, pastes the CA PEM, saves, and shoots
 *    the saved table row (17_credential_splunk_saved.png).
 * 3. Over REST: the stanza has credential_source=splunk and
 *    splunk_credential=search:es_taxii:<user>, no password / API key, no
 *    UCC secret entry for the credential in storage/passwords, and the
 *    picker endpoint never returns the secret.
 * 4. Edit form: Secret shows "Existing Splunk credential"; switching it to
 *    "Stored in Licoryx TAXII" shows the password again (cancelled).  The
 *    legacy credential taxii_basic (if it exists) shows "Stored in Licoryx
 *    TAXII".
 * 5. Inputs > Create New Input: feed FEED_ES with credential ES_CRED; the API
 *    root and collection come from the live lists (so the referenced secret
 *    is resolved), Get sample returns 5 objects
 *    (18_feed_splunk_credential.png), interval 60, index main, saved
 *    (verify-on-save, again with the referenced secret).
 *
 * The entry, credential and feed are kept for e2e/verify.sh (health,
 * | taxii2test, rotation and missing-entry checks); --cleanup deletes them
 * at the end instead.
 *
 * Environment: as ui_create.js, plus ES_CRED, FEED_ES, TAXII_USER,
 * TAXII_PASS, CA_PEM.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');
const ui = require('./ui_create');
const { clickGetSample, sampleBox } = require('./ui_sample');

const { MGMT, USER, PASS, APP, FEED_URL, T_LONG, log, shot, dump, login, openUccPage,
  formScope, group, expandGroup, fillField, selectField, openSelect, chooseOption,
  clickSave, waitSaved, restResetCheckpoint, restExists, restDelete } = ui;

const ARGS = process.argv.slice(2);
const HEADED = ARGS.includes('--headed');
const CLEANUP = ARGS.includes('--cleanup');
const ES_CRED = process.env.ES_CRED || 'taxii_es';
const FEED_ES = process.env.FEED_ES || 'demo_feed_es';
const TAXII_USER = process.env.TAXII_USER || 'taxii';
const TAXII_PASS = process.env.TAXII_PASS || 'taxiipass';
const SERVER_URL = new URL(FEED_URL).origin + '/';
const REALM = 'es_taxii';
const REF = `search:${REALM}:${encodeURIComponent(TAXII_USER)}`;
const LABEL = `${TAXII_USER} \u2014 ${REALM} (search)`;
const ENTRY = encodeURIComponent(`${REALM}:${TAXII_USER}:`);

function caPem() {
  const marker = path.join(__dirname, 'certs', 'ca_path.txt');
  const file = process.env.CA_PEM || (fs.existsSync(marker)
    ? fs.readFileSync(marker, 'utf8').trim() : path.join(__dirname, 'certs', 'ca.pem'));
  return fs.readFileSync(file, 'utf8');
}

function rest(request) {
  const opts = (extra) => Object.assign({
    headers: { Authorization: 'Basic ' + Buffer.from(USER + ':' + PASS).toString('base64') },
    ignoreHTTPSErrors: true, // local test container's self-signed mgmt cert only
    failOnStatusCode: false,
  }, extra || {});
  return {
    get: (p) => request.get(MGMT + p + (p.includes('?') ? '&' : '?') + 'output_mode=json', opts()),
    post: (p, form) => request.post(MGMT + p, opts({ form })),
    del: (p) => request.delete(MGMT + p, opts()),
  };
}

function check(cond, what) {
  if (!cond) throw new Error('check failed: ' + what);
  log('ok: ' + what);
}

async function shown(scope, name) {
  return (await scope.locator(`[data-test="control-group"][data-name="${name}"]`).count()) > 0;
}

async function visibleFields(scope) {
  const out = [];
  for (const f of ['username', 'password', 'api_key_header', 'api_key', 'splunk_credential']) {
    if (await shown(scope, f)) out.push(f);
  }
  return out.join(',');
}

async function removeAll(request, api) {
  if (await restExists(request, 'licoryx_taxii_taxii2_feed', FEED_ES)) {
    await restResetCheckpoint(request, FEED_ES);
  }
  await restDelete(request, 'licoryx_taxii_taxii2_feed', FEED_ES);
  await restDelete(request, 'licoryx_taxii_account', ES_CRED);
  await api.del(`/servicesNS/nobody/search/storage/passwords/${ENTRY}`);
}

async function setup(request, api) {
  await removeAll(request, api);
  const r = await api.post('/servicesNS/nobody/search/storage/passwords',
    { name: TAXII_USER, realm: REALM, password: TAXII_PASS });
  check(r.status() === 201, `storage/passwords entry ${REALM}:${TAXII_USER} created in app search`);
  const acl = await api.post(`/servicesNS/nobody/search/storage/passwords/${ENTRY}/acl`,
    { sharing: 'global', owner: 'nobody' });
  check(acl.status() === 200, 'entry shared globally (as ES Credential Management does)');
}

async function createWithExistingSecret(page, pem) {
  await openUccPage(page, 'configuration', 'Credentials');
  await page.getByRole('button', { name: /^Add$/ }).first().click();
  const scope = await formScope(page);
  await group(scope, 'name').waitFor({ timeout: T_LONG });
  await fillField(scope, 'name', ES_CRED);
  await fillField(scope, 'server_url', SERVER_URL);
  await selectField(page, scope, 'auth_type', /basic/i);
  await page.waitForTimeout(500);
  check(await visibleFields(scope) === 'username,password', 'local + basic: username, password');
  await selectField(page, scope, 'credential_source', /Existing Splunk credential/);
  await page.waitForTimeout(800);
  check(await visibleFields(scope) === 'username,splunk_credential',
    'splunk + basic: username, splunk_credential');
  await selectField(page, scope, 'auth_type', /Bearer/);
  await page.waitForTimeout(800);
  check(await visibleFields(scope) === 'splunk_credential', 'splunk + bearer: splunk_credential');
  await selectField(page, scope, 'auth_type', /API key header/);
  await page.waitForTimeout(800);
  check(await visibleFields(scope) === 'api_key_header,splunk_credential',
    'splunk + api_key: api_key_header, splunk_credential');
  await selectField(page, scope, 'auth_type', /basic/i);
  await page.waitForTimeout(800);
  check(await visibleFields(scope) === 'username,splunk_credential',
    'splunk + basic again: password stays hidden');
  await expandGroup(page, scope, /Client certificate|private CA/i);
  await fillField(scope, 'ca_bundle_pem', pem);

  // Keep Secret, auth type and the list in view, with room for the list to open downwards.
  await group(scope, 'credential_source').evaluate((el) => el.scrollIntoView({ block: 'start' }));
  await page.waitForTimeout(300);
  const opts = await openSelect(page, scope, 'splunk_credential');
  const texts = (await opts.allInnerTexts()).map((t) => t.trim());
  log('Existing Splunk credential options: ' + texts.join(' | '));
  check(texts.includes(LABEL), `picker lists "${LABEL}"`);
  check(!texts.some((t) => /REST_CREDENTIAL|splunk_cred_sep|licoryx_taxii\)/.test(t)),
    'picker hides add-on internal secrets');
  const html = await page.content();
  check(html.indexOf(TAXII_PASS) < 0, 'the page never contains the secret');
  await shot(page, '16_credential_splunk_source.png');
  await chooseOption(page, opts, LABEL);
  await page.waitForTimeout(500);
  await clickSave(page, scope);
  await waitSaved(page, scope, 'credential_splunk_source');
  const row = page.locator('[data-test="row"], tbody tr').filter({ hasText: ES_CRED }).first();
  await row.waitFor({ timeout: T_LONG });
  log('credential saved: ' + ES_CRED + ' (row: ' + (await row.innerText()).replace(/\s+/g, ' ') + ')');
  await row.scrollIntoViewIfNeeded().catch(() => {});
  await shot(page, '17_credential_splunk_saved.png');
}

async function checkRest(api) {
  const r = await api.get(`/servicesNS/nobody/${APP}/licoryx_taxii_account/${ES_CRED}`);
  const c = (await r.json()).entry[0].content;
  check(c.credential_source === 'splunk' && c.splunk_credential === REF,
    `stanza: credential_source=splunk splunk_credential=${REF}`);
  check(c.server_url === SERVER_URL, 'stanza keeps the TAXII server URL ' + SERVER_URL);
  check(!c.password && !c.api_key, 'no password / API key stored by Licoryx TAXII');
  const list = await api.get('/servicesNS/-/-/storage/passwords?count=0&f=username&f=realm');
  const names = (await list.json()).entry.map((e) => e.name);
  check(!names.some((n) => n.indexOf('#licoryx_taxii#') >= 0 && n.indexOf(':' + ES_CRED + '``') >= 0),
    'no Licoryx TAXII secret entry for the credential');
  const picker = await api.get(`/servicesNS/nobody/${APP}/licoryx_taxii_splunk_credentials?count=0`);
  const body = await picker.text();
  check(picker.status() === 200 && body.indexOf(REF) >= 0, 'picker endpoint lists ' + REF);
  check(body.indexOf(TAXII_PASS) < 0 && !/clear_password|encr_password/.test(body),
    'picker endpoint never returns secrets');
}

async function openEdit(page, name) {
  await openUccPage(page, 'configuration', 'Credentials');
  const row = page.locator('[data-test="row"], tbody tr').filter({ hasText: name }).first();
  await row.locator('[data-test="edit"], button[aria-label*="Edit" i]').first().click();
  const scope = await formScope(page);
  await group(scope, 'name').waitFor({ timeout: T_LONG });
  await page.waitForTimeout(1500);
  return scope;
}

async function selectedText(scope, name) {
  return (await group(scope, name).locator('button[data-test="select"]').first().innerText()).trim();
}

async function checkEditForms(page) {
  let scope = await openEdit(page, ES_CRED);
  check(/Existing Splunk credential/.test(await selectedText(scope, 'credential_source')),
    'edit form shows Secret = Existing Splunk credential');
  check((await selectedText(scope, 'splunk_credential')).indexOf(LABEL) >= 0,
    'edit form shows the selected entry ' + LABEL);
  check(await visibleFields(scope) === 'username,splunk_credential', 'edit form: password hidden');
  await selectField(page, scope, 'credential_source', /Stored in Licoryx TAXII/);
  await page.waitForTimeout(800);
  check(await visibleFields(scope) === 'username,password', 'back to local: password shown again');
  await scope.locator('button:has-text("Cancel")').first().click();
  await page.waitForTimeout(800);
  if (await page.locator('tbody, [data-test="table"]').getByText('taxii_basic', { exact: true }).count()) {
    scope = await openEdit(page, 'taxii_basic');
    check(/Stored in Licoryx TAXII/.test(await selectedText(scope, 'credential_source')),
      'legacy credential taxii_basic shows Secret = Stored in Licoryx TAXII');
    check(await visibleFields(scope) === 'username,password', 'legacy credential: password shown');
    await scope.locator('button:has-text("Cancel")').first().click();
  }
}

async function createFeed(page, api) {
  await openUccPage(page, 'inputs', 'Create New Input');
  await page.getByRole('button', { name: /Create New Input/i }).first().click();
  const menuItem = page.locator('[role="menuitem"]:visible, [data-test="item"]:visible').filter({ hasText: /TAXII/i });
  if (await menuItem.count()) await menuItem.first().click();
  const scope = await formScope(page);
  await group(scope, 'name').waitFor({ timeout: T_LONG });
  await fillField(scope, 'name', FEED_ES);
  await selectField(page, scope, 'account', ES_CRED);
  await fillField(scope, 'url', FEED_URL);
  await group(scope, 'url').locator('input').first().press('Tab');
  await page.waitForTimeout(1500);
  // The live lists are fetched with the credential: the referenced secret is resolved.
  const root = await selectField(page, scope, 'api_root', /api1|Mock API Root 1/i, 120000);
  log('API root (live list): ' + root.replace(/\s+/g, ' '));
  await page.waitForTimeout(1500);
  const opts = await openSelect(page, scope, 'collection', 120000);
  const coll = await chooseOption(page, opts, /Indicators/);
  log('collection (live list): ' + coll.replace(/\s+/g, ' '));
  await fillField(scope, 'interval', '60');
  await selectField(page, scope, 'index', 'main');
  const res = await clickGetSample(page, scope, 5);
  log('Get sample -> "' + res.text + '" (' + res.rows + ' rows)');
  check(!res.isError && res.rows === 5 && /^5 objects/.test(res.text),
    'Get sample with the referenced Splunk credential returns 5 objects');
  check((await page.content()).indexOf(TAXII_PASS) < 0, 'the feed form never contains the secret');
  // 18: the form from the Credential field (taxii_es) down to API root and
  // Collection, so the referencing credential is visible; 18b: the sample.
  await group(scope, 'account').evaluate((el) => el.scrollIntoView({ block: 'start' }));
  await page.waitForTimeout(500);
  await shot(page, '18_feed_splunk_credential.png');
  await sampleBox(scope).scrollIntoViewIfNeeded();
  await page.waitForTimeout(500);
  await shot(page, '18b_feed_splunk_credential_sample.png');
  await clickSave(page, scope); // verify-on-save also uses the referenced secret
  await waitSaved(page, scope, 'feed_splunk_credential');
  const r = await api.get(`/servicesNS/nobody/${APP}/licoryx_taxii_taxii2_feed/${FEED_ES}`);
  const c = r.status() === 200 ? (await r.json()).entry[0].content : {};
  check(c.account === ES_CRED && /Indicators|^[0-9a-f-]{36}$/.test(c.collection || ''),
    `feed ${FEED_ES} saved with credential ${ES_CRED} (collection ${c.collection})`);
}

async function main() {
  const browser = await chromium.launch({ headless: !HEADED });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 2 });
  context.setDefaultTimeout(T_LONG);
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(String(e)));
  const api = rest(context.request);
  let step = 'setup';
  try {
    await setup(context.request, api);
    step = 'login'; await login(page);
    step = 'create'; await createWithExistingSecret(page, caPem());
    step = 'rest'; await checkRest(api);
    step = 'edit'; await checkEditForms(page);
    step = 'feed'; await createFeed(page, api);
    check(!errors.some((e) => /account_form_hook|licoryx/i.test(e)), 'no page errors from the add-on');
    log('done' + (CLEANUP ? '' : ` (kept ${FEED_ES}, ${ES_CRED} and the entry for e2e/verify.sh)`));
  } catch (err) {
    console.error('[ui] FAILED at step "' + step + '": ' + (err && err.stack || err));
    await dump(page, 'failed_splunk_credential_' + step);
    process.exitCode = 1;
  } finally {
    if (CLEANUP) await removeAll(context.request, api);
    await browser.close();
  }
}

if (require.main === module) main();
