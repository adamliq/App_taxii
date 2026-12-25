#!/usr/bin/env node
/*
 * End-to-end UI walkthrough for licoryx_taxii (Playwright + Chromium).
 *
 *   node e2e/ui_create.js [--reset] [--headed] [--no-run-risky]
 *
 * "Get sample" is covered by e2e/ui_sample.js, which reuses the helpers
 * exported here.
 *
 * 1. Logs in to Splunk Web, dismisses first-login modals / tours.
 * 2. Configuration > Credentials > Add: creates credential "taxii_basic"
 *    (Basic auth taxii / taxiipass, CA bundle = e2e/certs/ca.pem).
 * 3. Inputs > Create New Input: fills the TAXII 2 feed form ("demo_feed",
 *    https://localhost:8443/taxii2/, credential), picks the API root and
 *    collection from the live dropdowns when the form has them (otherwise
 *    types "Indicators"), clicks a connection-verify button if there is one,
 *    interval 60, index main, saves.
 * 4. Edits the feed (TAXII version change keeps the choices; update stored).
 * 5. Opens the troubleshooting dashboard (form.feed=demo_feed) and overview,
 *    confirming Splunk's risky-command prompt on panels that use the add-on's
 *    is_risky commands (--no-run-risky to leave them held back).
 *
 * Screenshots (deviceScaleFactor 2) go to docs/screenshots/; DOM dumps of
 * any failing step go to e2e/output/.
 *
 * --reset deletes demo_feed and taxii_basic over REST first (so the run is
 * repeatable).  Environment: SPLUNK_WEB (http://localhost:8000),
 * SPLUNK_MGMT (https://localhost:8089), SPLUNK_USER (admin),
 * SPLUNK_PASSWORD (Chang3d!Pass), FEED_URL, CA_PEM, FEED_NAME, CRED_NAME.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const E2E = __dirname;
const REPO = path.resolve(E2E, '..');
const SHOTS = path.join(REPO, 'docs', 'screenshots');
const OUT = path.join(E2E, 'output');
const WEB = process.env.SPLUNK_WEB || 'http://localhost:8000';
const MGMT = process.env.SPLUNK_MGMT || 'https://localhost:8089';
const USER = process.env.SPLUNK_USER || 'admin';
const PASS = process.env.SPLUNK_PASSWORD || 'Chang3d!Pass';
const APP = 'licoryx_taxii';
const CRED = process.env.CRED_NAME || 'taxii_basic';
const FEED = process.env.FEED_NAME || 'demo_feed';
const FEED_URL = process.env.FEED_URL || 'https://localhost:8443/taxii2/';
const TAXII_USER = process.env.TAXII_USER || 'taxii';
const TAXII_PASS = process.env.TAXII_PASS || 'taxiipass';
const ARGS = process.argv.slice(2);
const HEADED = ARGS.includes('--headed');
const RESET = ARGS.includes('--reset');

const T_LONG = 60000;

function caPemPath() {
  if (process.env.CA_PEM) return process.env.CA_PEM;
  const marker = path.join(E2E, 'certs', 'ca_path.txt');
  if (fs.existsSync(marker)) return fs.readFileSync(marker, 'utf8').trim();
  return path.join(E2E, 'certs', 'ca.pem');
}

function log(msg) { process.stdout.write('[ui] ' + msg + '\n'); }

async function shot(page, name) {
  const file = path.join(SHOTS, name);
  await page.waitForTimeout(800); // let animations settle
  await page.screenshot({ path: file });
  log('screenshot ' + path.relative(REPO, file));
}

async function dump(page, label) {
  try {
    fs.mkdirSync(OUT, { recursive: true });
    const base = path.join(OUT, label);
    fs.writeFileSync(base + '.html', await page.content());
    await page.screenshot({ path: base + '.png', fullPage: true });
    log('DOM dump: ' + path.relative(REPO, base) + '.html/.png');
  } catch (e) { /* page may be closed */ }
}

// ------------------------------------------------------------------ helpers

/** Dismiss Splunk first-login modals, tours and banners if present. */
async function dismissNoise(page) {
  const candidates = [
    page.getByRole('button', { name: /^Got it!?$/i }),
    page.getByRole('button', { name: /^(Skip|Skip tour|Don't show again|Not now|Close)$/i }),
    page.locator('[data-test="close"]:visible'),
    page.locator('.modal:visible .close, .modal:visible [data-dismiss="modal"]'),
  ];
  for (let round = 0; round < 3; round++) {
    let clicked = false;
    for (const loc of candidates) {
      const n = await loc.count().catch(() => 0);
      for (let i = 0; i < n; i++) {
        const el = loc.nth(i);
        if (await el.isVisible().catch(() => false)) {
          // Never close our own UCC dialogs here: only run before opening them.
          await el.click({ timeout: 3000 }).catch(() => {});
          clicked = true;
          await page.waitForTimeout(500);
        }
      }
    }
    if (!clicked) break;
  }
}

async function login(page) {
  log('login ' + WEB);
  await page.goto(WEB + '/en-US/account/login', { waitUntil: 'domcontentloaded' });
  await page.fill('input[name=username]', USER);
  await page.fill('input[name=password]', PASS);
  await Promise.all([
    page.waitForURL(/\/(app|manager)\//, { timeout: T_LONG }),
    page.click('input[type=submit], button[type=submit]'),
  ]);
  // A password-change prompt appears on very first login of some images.
  if (/change_password|changepassword/i.test(page.url())) {
    const skip = page.getByRole('button', { name: /skip/i });
    if (await skip.count()) await skip.first().click();
  }
  await page.waitForTimeout(2000);
  await dismissNoise(page);
  // Mark the instrumentation / tour prompts as seen so they stay away.
  await page.evaluate(() => { try { localStorage.setItem('splunk.tour.seen', '1'); } catch (e) {} });
}

/** Wait for a UCC page (configuration / inputs) to render. */
async function openUccPage(page, view, readyText) {
  await page.goto(`${WEB}/en-US/app/${APP}/${view}`, { waitUntil: 'domcontentloaded' });
  await dismissNoise(page);
  await page.locator(`text=${readyText} >> visible=true`).first().waitFor({ timeout: T_LONG });
  // Table finished loading (either rows or "No records found").
  await page.waitForFunction(() => {
    const t = document.body.innerText;
    return /No records found/.test(t) || document.querySelectorAll('[data-test="row"], tbody tr').length > 0;
  }, null, { timeout: T_LONG }).catch(() => {});
  await page.waitForTimeout(1000);
}

/** The visible UCC form container: a modal dialog, or the page for page-style forms. */
async function formScope(page) {
  const dlg = page.locator('[data-test="modal"]:visible, [role="dialog"]:visible')
    .filter({ has: page.locator('[data-test="control-group"]') });
  if (await dlg.count()) return dlg.last();
  return page.locator('body');
}

function group(scope, name) {
  return scope.locator(`[data-test="control-group"][data-name="${name}"]`).first();
}

/** Expand a collapsed UCC field group (CollapsiblePanel) by its title. */
async function expandGroup(page, scope, title) {
  const btn = scope.locator('button[aria-expanded="false"]').filter({ has: page.locator('[data-test="title"]', { hasText: title }) });
  if (await btn.count()) {
    await btn.first().click();
    await page.waitForTimeout(500);
  }
}

/** Clear a ComboBox/Select value so its menu lists every option again. */
async function clearField(page, scope, name) {
  const g = group(scope, name);
  const clear = g.locator('[data-test="clear"]');
  if (await clear.count() && await clear.first().isVisible().catch(() => false)) {
    await clear.first().click();
  } else {
    const box = g.locator('[data-test="combo-box"] input, input[role="combobox"]').first();
    if (await box.count()) await box.fill('');
  }
  await page.waitForTimeout(500);
}

async function hasField(scope, name) {
  return (await scope.locator(`[data-test="control-group"][data-name="${name}"]`).count()) > 0;
}

async function fillField(scope, name, value) {
  const g = group(scope, name);
  await g.waitFor({ state: 'visible', timeout: T_LONG });
  const box = g.locator('input[data-test="textbox"], textarea[data-test="textbox"], input[type="text"], input[type="password"], textarea:not([aria-hidden="true"])').first();
  await box.fill(value);
}

/** Kind of control rendered for a field: 'select' | 'combo' | 'text' | 'none'. */
async function fieldKind(scope, name) {
  if (!(await hasField(scope, name))) return 'none';
  const g = group(scope, name);
  if (await g.locator('button[data-test="select"]').count()) return 'select';
  if (await g.locator('[data-test="combo-box"], [role="combobox"]').count()) return 'combo';
  return 'text';
}

function optionLocator(page) {
  // Splunk UI popovers render options in a portal at the end of <body>.
  return page.locator('[data-test="option"]:visible, [role="option"]:visible, [role="menuitemradio"]:visible');
}

/** Open a select's popover and return its visible options (waiting for them to load). */
async function openSelect(page, scope, name, timeout) {
  const g = group(scope, name);
  await g.waitFor({ state: 'visible', timeout: T_LONG });
  const btn = g.locator('button[data-test="select"], [data-test="combo-box"] input, [role="combobox"]').first();
  const deadline = Date.now() + (timeout || T_LONG);
  // Dynamic selects may be disabled until their dependencies are filled /
  // the server answered: wait for them to become enabled.
  while (Date.now() < deadline) {
    if (await btn.isEnabled().catch(() => false)) break;
    await page.waitForTimeout(1000);
  }
  await btn.click();
  // Wait until real options (not "Loading..."/"No matches") show up.
  while (Date.now() < deadline) {
    const opts = optionLocator(page);
    const n = await opts.count();
    if (n > 0) {
      const texts = await opts.allInnerTexts();
      if (!texts.every((t) => /loading/i.test(t))) return opts;
    }
    await page.waitForTimeout(1000);
  }
  return optionLocator(page);
}

async function chooseOption(page, opts, wanted) {
  const texts = await opts.allInnerTexts();
  let idx = texts.findIndex((t) => (wanted instanceof RegExp ? wanted.test(t) : t.trim() === wanted));
  if (idx < 0 && !(wanted instanceof RegExp)) idx = texts.findIndex((t) => t.indexOf(wanted) >= 0);
  if (idx < 0) throw new Error('option ' + wanted + ' not in [' + texts.join(' | ') + ']');
  await opts.nth(idx).click();
  return texts[idx];
}

async function selectField(page, scope, name, wanted, timeout) {
  const g = group(scope, name);
  const combo = g.locator('[data-test="combo-box"] input, input[role="combobox"]').first();
  if (typeof wanted === 'string' && (await combo.count())) {
    // ComboBox: the input is its own filter (and accepts new values).
    const deadline = Date.now() + (timeout || T_LONG);
    while (Date.now() < deadline && !(await combo.isEnabled().catch(() => false))) {
      await page.waitForTimeout(1000);
    }
    await combo.click();
    await combo.fill('');
    await combo.fill(wanted);
    await page.waitForTimeout(1200);
    const exact = page.locator(`[data-test="option"][data-test-value="${wanted}"]:visible`);
    if (await exact.count()) {
      await exact.first().click();
    } else {
      await combo.press('Enter');
    }
    return wanted;
  }
  const opts = await openSelect(page, scope, name, timeout);
  const filter = page.locator('[data-test="popover"]:visible input, [data-test="filter"]:visible input').first();
  if (typeof wanted === 'string' && (await filter.count()) && (await filter.isVisible().catch(() => false))) {
    await filter.fill(wanted).catch(() => {});
    await page.waitForTimeout(800);
  }
  return chooseOption(page, optionLocator(page), wanted);
}

async function clickSave(page, scope) {
  const btn = scope.locator('button.saveBtn, [data-test="button"]:has-text("Add"), [data-test="button"]:has-text("Save"), [data-test="button"]:has-text("Update")')
    .filter({ hasNotText: /cancel/i }).last();
  await btn.click();
}

/** Wait for a UCC dialog/page form to close; surface its error message if it does not. */
async function waitSaved(page, scope, what) {
  const deadline = Date.now() + 90000;
  while (Date.now() < deadline) {
    const visible = await scope.isVisible().catch(() => false);
    const stillForm = visible && (await scope.locator('[data-test="control-group"]').count()) > 0;
    if (!stillForm) return;
    const err = scope.locator('[data-test="msg-markdown"]:visible, [data-test="message"]:visible, .errorMsg:visible')
      .filter({ hasText: /./ });
    if (await err.count()) {
      const t = (await err.first().innerText()).trim();
      if (t && !/saving|validating|verifying|loading/i.test(t) && /error|fail|invalid|unable|not |cannot|denied/i.test(t)) {
        await dump(page, 'save_failed_' + what);
        throw new Error(what + ' save failed: ' + t);
      }
    }
    await page.waitForTimeout(1000);
  }
  await dump(page, 'save_timeout_' + what);
  throw new Error(what + ': form did not close within 90s');
}

// ------------------------------------------------------------------ REST reset

/** Deleting a feed keeps its KV store checkpoint (by design); clear it so the
 *  recreated feed starts from its initial lookback. */
async function restResetCheckpoint(request, name) {
  const r = await request.post(`${MGMT}/servicesNS/nobody/${APP}/search/jobs/export`, {
    headers: { Authorization: 'Basic ' + Buffer.from(USER + ':' + PASS).toString('base64') },
    form: { search: `| taxii2reset feed="${name}"`, output_mode: 'json' },
    ignoreHTTPSErrors: true, // local test container's self-signed mgmt cert only
    failOnStatusCode: false,
  });
  const m = /"action":"([a-z]+)"/.exec(await r.text());
  log(`reset: | taxii2reset feed=${name} -> HTTP ${r.status()} action=${m ? m[1] : '?'}`);
}

async function restExists(request, endpoint, name) {
  const r = await request.get(`${MGMT}/servicesNS/nobody/${APP}/${endpoint}/${encodeURIComponent(name)}?output_mode=json`, {
    headers: { Authorization: 'Basic ' + Buffer.from(USER + ':' + PASS).toString('base64') },
    ignoreHTTPSErrors: true, // local test container's self-signed mgmt cert only
    failOnStatusCode: false,
  });
  return r.status() === 200;
}

async function restDelete(request, endpoint, name) {
  const url = `${MGMT}/servicesNS/nobody/${APP}/${endpoint}/${encodeURIComponent(name)}`;
  const opts = {
    headers: { Authorization: 'Basic ' + Buffer.from(USER + ':' + PASS).toString('base64') },
    ignoreHTTPSErrors: true, // local test container's self-signed mgmt cert only
    failOnStatusCode: false,
  };
  const get = await request.get(url + '?output_mode=json', opts);
  if (get.status() !== 200) { log(`reset: ${endpoint}/${name} absent`); return; }
  const r = await request.delete(url, opts);
  log(`reset: DELETE ${endpoint}/${name} -> HTTP ${r.status()}`);
}

// ------------------------------------------------------------------ steps

async function createCredential(page, caPem) {
  log('configuration: credentials');
  await openUccPage(page, 'configuration', 'Credentials');
  await shot(page, '01_credentials.png');

  if (await page.locator('tbody, [data-test="table"]').getByText(CRED, { exact: true }).count()) {
    log(`credential ${CRED} already exists (use --reset to recreate); skipping create`);
    await page.getByRole('button', { name: /^Add$/ }).first().click();
    const scope = await formScope(page);
    await group(scope, 'name').waitFor({ timeout: T_LONG });
    await shot(page, '02_new_credential.png');
    await scope.locator('button:has-text("Cancel"), [data-test="close"]').first().click();
    return;
  }

  await page.getByRole('button', { name: /^Add$/ }).first().click();
  const scope = await formScope(page);
  await group(scope, 'name').waitFor({ timeout: T_LONG });
  await fillField(scope, 'name', CRED);
  // The credential is bound to its TAXII server (only ever sent there).
  if (await hasField(scope, 'server_url')) await fillField(scope, 'server_url', FEED_URL);
  if ((await fieldKind(scope, 'auth_type')) === 'select') {
    await selectField(page, scope, 'auth_type', /basic/i);
  }
  await fillField(scope, 'username', TAXII_USER);
  await fillField(scope, 'password', TAXII_PASS);
  await expandGroup(page, scope, /Client certificate|private CA/i);
  if (await hasField(scope, 'ca_bundle_pem')) {
    await fillField(scope, 'ca_bundle_pem', caPem);
  } else {
    log('WARNING: no ca_bundle_pem field on the credential form');
  }
  // Show the top of the form (name, TAXII server URL, auth) in the screenshot.
  await group(scope, 'name').scrollIntoViewIfNeeded().catch(() => {});
  await shot(page, '02_new_credential.png');
  await clickSave(page, scope);
  await waitSaved(page, scope, 'credential');
  await page.locator('tbody, [data-test="table"]').getByText(CRED, { exact: true }).first().waitFor({ timeout: T_LONG });
  log('credential saved: ' + CRED);
}

async function createFeed(page) {
  log('inputs');
  await openUccPage(page, 'inputs', 'Create New Input');
  await shot(page, '03_inputs_empty.png');

  if (await page.locator('tbody, [data-test="table"]').getByText(FEED, { exact: true }).count()) {
    log(`feed ${FEED} already exists (use --reset to recreate); skipping create`);
    return false;
  }

  await page.getByRole('button', { name: /Create New Input|Add Input|Create new input/i }).first().click();
  // Multi-service apps show a menu first; pick the TAXII feed entry if so.
  const menuItem = page.locator('[role="menuitem"]:visible, [data-test="item"]:visible').filter({ hasText: /TAXII/i });
  if (await menuItem.count()) await menuItem.first().click();

  let scope = await formScope(page);
  await group(scope, 'name').waitFor({ timeout: T_LONG });
  scope = await formScope(page);

  await fillField(scope, 'name', FEED);
  if (await hasField(scope, 'description')) await fillField(scope, 'description', 'E2E demo feed (mock TAXII server)');

  // ES TIF-style guided flow: credential + URL first, then discovery.
  if ((await fieldKind(scope, 'account')) === 'select') {
    await selectField(page, scope, 'account', CRED);
  } else if (await hasField(scope, 'account')) {
    await fillField(scope, 'account', CRED);
  }
  await fillField(scope, 'url', FEED_URL);
  // Blur the URL box so dependent dropdowns refresh.
  await group(scope, 'url').locator('input').first().press('Tab');
  await page.waitForTimeout(1500);

  // Optional "discover / verify" button that loads API roots + collections.
  const discover = scope.locator('button, [data-test="button"]').filter({ hasText: /discover|load collections|fetch|connect|verify|test connection/i });
  if (await discover.count()) {
    log('clicking "' + (await discover.first().innerText()).trim() + '"');
    await discover.first().click();
    await page.waitForTimeout(3000);
  }
  await shot(page, '04_new_feed_form.png');

  // API root.
  const rootKind = await fieldKind(scope, 'api_root');
  if (rootKind === 'select' || rootKind === 'combo') {
    const picked = await selectField(page, scope, 'api_root', /api1|Mock API Root 1|default/i, 120000);
    log('API root: ' + picked.replace(/\s+/g, ' '));
    await page.waitForTimeout(1500);
  } else {
    log('API root field is ' + rootKind + '; leaving it empty (default API root)');
  }

  // Collection.
  const collKind = await fieldKind(scope, 'collection');
  if (collKind === 'select' || collKind === 'combo') {
    const opts = await openSelect(page, scope, 'collection', 120000);
    await shot(page, '05_collection_dropdown.png');
    const picked = await chooseOption(page, opts, /Indicators/);
    log('collection: ' + picked.replace(/\s+/g, ' '));
  } else {
    await fillField(scope, 'collection', 'Indicators');
    await shot(page, '05_collection_dropdown.png');
    log('collection field is ' + collKind + '; typed "Indicators"');
  }

  if (await hasField(scope, 'interval')) await fillField(scope, 'interval', '60');

  const idxKind = await fieldKind(scope, 'index');
  if (idxKind === 'select' || idxKind === 'combo') {
    await selectField(page, scope, 'index', 'main');
  } else if (idxKind === 'text') {
    await fillField(scope, 'index', 'main');
  }

  // A verify button after the collection is chosen (if the form has one).
  const verify = scope.locator('button, [data-test="button"]').filter({ hasText: /verify|test connection|check connection/i });
  if (await verify.count()) {
    log('clicking "' + (await verify.first().innerText()).trim() + '"');
    await verify.first().click();
    await page.waitForTimeout(5000);
  }

  // Negative check: verify-on-save must reject an unreadable collection with a
  // clear message in the form (screenshot 09), then the real one is chosen.
  if (collKind === 'select' || collKind === 'combo') {
    await clearField(page, scope, 'collection');
    const opts = await openSelect(page, scope, 'collection', 60000);
    const bad = await chooseOption(page, opts, /Restricted/);
    log('negative test: collection ' + bad.replace(/\s+/g, ' '));
    await clickSave(page, scope);
    const err = scope.locator('[data-test="msg-markdown"]:visible, [data-test="message"]:visible, .errorMsg:visible')
      .filter({ hasText: /collection|read|verif/i });
    await err.first().waitFor({ timeout: 60000 });
    log('verify-on-save rejected it: ' + (await err.first().innerText()).trim().replace(/\s+/g, ' '));
    await err.first().scrollIntoViewIfNeeded().catch(() => {});
    await shot(page, '09_verify_error.png');
    await clearField(page, scope, 'collection');
    const opts2 = await openSelect(page, scope, 'collection', 60000);
    const good = await chooseOption(page, opts2, /Indicators/);
    log('collection: ' + good.replace(/\s+/g, ' '));
  }

  await clickSave(page, scope);
  await waitSaved(page, scope, 'feed');
  log('feed saved: ' + FEED);
  return true;
}

async function inputsList(page) {
  await openUccPage(page, 'inputs', 'Create New Input');
  await page.locator('tbody, [data-test="table"]').getByText(FEED, { exact: true }).first().waitFor({ timeout: T_LONG });
  await shot(page, '06_inputs_list.png');
}

/**
 * Splunk SPL safeguards hold back dashboard panels that use commands marked
 * is_risky (taxii2test, taxii2collections, ...).  For the screenshots, open
 * each panel's warning and confirm "Run Query Anyway" (a person would do the
 * same after reading the query).  Disable with --no-run-risky.
 */
async function runRiskyPanels(page) {
  if (ARGS.includes('--no-run-risky')) return;
  // Each confirmation removes that panel's indicator, so always take the first.
  const indicators = page.locator('a.error-indicator[aria-label*="risky" i]:visible');
  let n = 0;
  for (; n < 20 && (await indicators.count()) > 0; n++) {
    const ind = indicators.first();
    const label = (await ind.getAttribute('aria-label', { timeout: 5000 }).catch(() => '')) || '';
    await ind.scrollIntoViewIfNeeded().catch(() => {});
    await ind.click({ timeout: 5000 }).catch(() => {});
    const confirm = page.locator('.risky-command-dialog:visible a.modal-btn-confirm');
    try {
      await confirm.first().waitFor({ timeout: 5000 });
      await confirm.first().click();
      log('confirmed risky-command panel: ' + label.replace(/\s+/g, ' ').trim());
    } catch (e) {
      log('no risky-command dialog for "' + label + '"; stopping');
      break;
    }
    await page.waitForTimeout(1000);
  }
  if (n) {
    const banner = page.locator('.dashboard-message .close:visible, [role="alert"] .close:visible');
    if (await banner.count()) await banner.first().click().catch(() => {});
  }
}

async function waitDashboardIdle(page, timeout) {
  await page.waitForFunction(() => !/Waiting for data|Search is waiting|Loading\.\.\.|Waiting for queued job/.test(document.body.innerText),
    null, { timeout: timeout || 120000 }).catch(() => log('dashboard still loading; taking screenshot anyway'));
  await page.waitForTimeout(3000);
}

async function dashboards(page) {
  log('troubleshooting dashboard');
  await page.goto(`${WEB}/en-US/app/${APP}/taxii2_troubleshooting?form.feed=${encodeURIComponent(FEED)}`,
    { waitUntil: 'domcontentloaded' });
  await dismissNoise(page);
  await page.getByText('Feed health', { exact: false }).first().waitFor({ timeout: T_LONG });
  await page.waitForTimeout(5000);
  await runRiskyPanels(page);
  await waitDashboardIdle(page);
  await page.evaluate(() => window.scrollTo(0, 0));
  await shot(page, '07_troubleshooting.png');

  log('overview dashboard');
  await page.goto(`${WEB}/en-US/app/${APP}/taxii2_overview`, { waitUntil: 'domcontentloaded' });
  await dismissNoise(page);
  await page.waitForTimeout(5000);
  await runRiskyPanels(page);
  await waitDashboardIdle(page);
  await page.evaluate(() => window.scrollTo(0, 0));
  await shot(page, '08_overview.png');
}

/** Edit the feed in the UI: the stored API root / collection must show up,
 *  and an Update (verified again on save) must really change inputs.conf. */
async function editFeed(page, request) {
  await openUccPage(page, 'inputs', 'Create New Input');
  const row = page.locator('tr', { hasText: FEED }).first();
  await row.locator('button[aria-label*="Edit" i]').first().click();
  const scope = await formScope(page);
  await group(scope, 'collection').waitFor({ timeout: T_LONG });
  await page.waitForTimeout(4000); // live labels for the stored values
  const shown = await group(scope, 'collection').locator('input').first().inputValue();
  if (!/Indicators/.test(shown)) throw new Error('edit form shows collection "' + shown + '"');
  log('edit form collection: ' + shown);
  const rootBefore = await group(scope, 'api_root').locator('input').first().inputValue();
  // Changing the TAXII version (like rotating the credential or ticking "Use
  // proxy") refreshes the lists but must keep the chosen API root / collection.
  await selectField(page, scope, 'taxii_version', /TAXII 2\.1/);
  await page.waitForTimeout(4000);
  const rootAfter = await group(scope, 'api_root').locator('input').first().inputValue();
  const collAfter = await group(scope, 'collection').locator('input').first().inputValue();
  if (!rootBefore || rootAfter !== rootBefore || !/Indicators/.test(collAfter)) {
    throw new Error('TAXII version change lost the choices: api_root "' + rootBefore + '" -> "' +
      rootAfter + '", collection "' + collAfter + '"');
  }
  log('TAXII version change kept api_root "' + rootAfter + '" and collection "' + collAfter + '"');
  await fillField(scope, 'interval', '120');
  await shot(page, '10_edit_feed.png');
  await clickSave(page, scope);
  await waitSaved(page, scope, 'feed_edit');
  const url = `${MGMT}/servicesNS/nobody/${APP}/licoryx_taxii_taxii2_feed/${encodeURIComponent(FEED)}?output_mode=json`;
  const opts = {
    headers: { Authorization: 'Basic ' + Buffer.from(USER + ':' + PASS).toString('base64') },
    ignoreHTTPSErrors: true, // local test container's self-signed mgmt cert only
  };
  const content = (await (await request.get(url, opts)).json()).entry[0].content;
  if (String(content.interval) !== '120') throw new Error('edit not stored: interval=' + content.interval);
  if (String(content.taxii_version) !== '2.1' || !content.api_root || !content.collection) {
    throw new Error('edit stored taxii_version=' + content.taxii_version + ' api_root=' +
      content.api_root + ' collection=' + content.collection);
  }
  log('edit stored: interval=120 taxii_version=2.1 api_root=' + content.api_root +
      ' collection=' + content.collection + '; restoring 60 / auto');
  await request.post(url, Object.assign({ form: { interval: '60', taxii_version: 'auto' } }, opts));
}

async function main() {
  fs.mkdirSync(SHOTS, { recursive: true });
  const caFile = caPemPath();
  if (!fs.existsSync(caFile)) {
    console.error('CA PEM not found at ' + caFile + ' (run e2e/run_mock_taxii.sh first)');
    process.exit(2);
  }
  const caPem = fs.readFileSync(caFile, 'utf8');

  const browser = await chromium.launch({ headless: !HEADED });
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 2,
  });
  context.setDefaultTimeout(T_LONG);
  const page = await context.newPage();
  let step = 'start';
  try {
    if (RESET) {
      step = 'reset';
      // Clear the checkpoint while the feed still exists (taxii2reset needs
      // the feed), then delete the feed and the credential.
      if (await restExists(context.request, 'licoryx_taxii_taxii2_feed', FEED)) {
        await restResetCheckpoint(context.request, FEED);
      }
      await restDelete(context.request, 'licoryx_taxii_taxii2_feed', FEED);
      await restDelete(context.request, 'licoryx_taxii_account', CRED);
      // Also the feed / credential of ui_splunk_credential.js (it recreates
      // them), so screenshots 01 and 06 show the documented state.
      const esFeed = process.env.FEED_ES || 'demo_feed_es';
      if (await restExists(context.request, 'licoryx_taxii_taxii2_feed', esFeed)) {
        await restResetCheckpoint(context.request, esFeed);
      }
      await restDelete(context.request, 'licoryx_taxii_taxii2_feed', esFeed);
      await restDelete(context.request, 'licoryx_taxii_account', process.env.ES_CRED || 'taxii_es');
    }
    step = 'login'; await login(page);
    step = 'credential'; await createCredential(page, caPem);
    step = 'feed'; await createFeed(page);
    step = 'inputs_list'; await inputsList(page);
    step = 'edit'; await editFeed(page, context.request);
    step = 'dashboards'; await dashboards(page);
    log('done');
  } catch (err) {
    console.error('[ui] FAILED at step "' + step + '": ' + (err && err.stack || err));
    await dump(page, 'failed_' + step);
    process.exitCode = 1;
  } finally {
    await browser.close();
  }
}

module.exports = {
  WEB, MGMT, USER, PASS, APP, CRED, FEED, FEED_URL, SHOTS, OUT, REPO, T_LONG, ARGS,
  log, shot, dump, dismissNoise, login, openUccPage, formScope, group, expandGroup,
  clearField, hasField, fillField, fieldKind, optionLocator, openSelect, chooseOption,
  selectField, clickSave, waitSaved, runRiskyPanels, waitDashboardIdle,
  restResetCheckpoint, restExists, restDelete,
};

if (require.main === module) main();
