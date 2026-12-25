#!/usr/bin/env node
/*
 * End-to-end UI check of "Get sample" (Playwright + Chromium).
 *
 *   node e2e/ui_sample.js [--headed] [--no-run-risky]
 *
 * Needs the credential and feed that e2e/ui_create.js creates (taxii_basic,
 * demo_feed) and the mock TAXII server (e2e/run_mock_taxii.sh).
 *
 * (a) Inputs > Create New Input: credential + URL, API root and collection
 *     from the live dropdowns, "Get sample", waits for the rows, expands one
 *     object's raw JSON  -> docs/screenshots/11_form_get_sample.png; then
 *     switches to the STIX view with the keyboard (Table tab, ArrowRight),
 *     checks the formatted bundle (same 5 objects, not enriched), Copy (the
 *     clipboard holds the bundle) and Download .json (file name and content)
 *     -> docs/screenshots/14_form_stix_view.png
 * (d) same unsaved form, collection "Restricted" (can_read=false): "Get
 *     sample" must show a friendly error with the hint, and no rows
 *     -> docs/screenshots/13_sample_error.png.  The form is cancelled (no
 *     feed is created).
 * (e) create form over TAXII 2.0 (the mock's /taxii/): the STIX view holds a
 *     STIX 2.0 bundle (spec_version "2.0") of the 5 objects; cancelled.
 * (b) Edit demo_feed: "Get sample" with the stored values, then Update; the
 *     stanza read over REST must have no sample_preview field.
 * (c) Inputs table "Get sample" link -> "TAXII 2 Feed Sample" dashboard,
 *     confirms the risky-command prompt ("Run Query Anyway"), checks the
 *     panels (objects returned, sample table, raw events)
 *     -> docs/screenshots/12_feed_sample_page.png, and the "Formatted STIX
 *     bundle" panel (one event, a bundle of the same 10 objects)
 *     -> docs/screenshots/15_dashboard_stix_bundle.png
 *
 * Browser console errors and uncaught page errors are collected; any that
 * come from the add-on (sample_preview, sample_link_cell, feed_form_hook,
 * licoryx_taxii) fail the run, other Splunk Web noise is only listed.
 *
 * Environment: as e2e/ui_create.js (SPLUNK_WEB, SPLUNK_MGMT, SPLUNK_USER,
 * SPLUNK_PASSWORD, FEED_URL, FEED_NAME, CRED_NAME).
 */
'use strict';

const { chromium } = require('playwright');
const ui = require('./ui_create');

const {
  WEB, MGMT, USER, PASS, APP, CRED, FEED, FEED_URL, T_LONG, ARGS, log, shot, dump,
  dismissNoise, login, openUccPage, formScope, group, fieldKind, fillField, selectField,
  openSelect, chooseOption, clearField, clickSave, waitSaved, runRiskyPanels,
  waitDashboardIdle,
} = ui;

const HEADED = ARGS.includes('--headed');
const SAMPLE_FIELD = 'sample_preview';
const STATUS_DONE = /\d+ objects? ·|Could not|HTTP \d|first|requires|expired|not found|timed out|unavailable/i;

function restOpts() {
  return {
    headers: { Authorization: 'Basic ' + Buffer.from(USER + ':' + PASS).toString('base64') },
    ignoreHTTPSErrors: true, // local test container's self-signed mgmt cert only
    failOnStatusCode: false,
  };
}

function sampleBox(scope) {
  return scope.locator('[data-test="taxii2-sample"]').first();
}

/** Click "Get sample" and return {text, rows, isError}. */
async function clickGetSample(page, scope, limit) {
  const box = sampleBox(scope);
  await box.waitFor({ state: 'attached', timeout: T_LONG });
  await box.scrollIntoViewIfNeeded();
  if (limit) await box.locator('[data-test="taxii2-sample-limit"]').selectOption(String(limit));
  const status = box.locator('[data-test="taxii2-sample-status"]');
  await box.locator('[data-test="taxii2-sample-button"]').click();
  await page.waitForFunction(
    ([el, re]) => new RegExp(re, 'i').test(el.textContent) &&
      !/Reading the form|Getting a sample/.test(el.textContent),
    [await status.elementHandle(), STATUS_DONE.source], { timeout: T_LONG });
  const text = (await status.innerText()).trim();
  const color = await status.evaluate((el) => el.style.color);
  const rows = (await box.locator('[data-test="taxii2-sample-results"] tbody tr').count()) / 2;
  return { text, rows, isError: !!color };
}

async function expandFirstJson(page, scope) {
  const box = sampleBox(scope);
  const toggle = box.locator('[data-test="taxii2-sample-results"] tbody button').first();
  await toggle.click();
  const pre = box.locator('pre:visible').first();
  await pre.waitFor({ timeout: 5000 });
  const raw = await pre.innerText();
  JSON.parse(raw); // the raw JSON must be a complete object (not truncated here)
  if (!/"type":\s*"/.test(raw) || !/"id":\s*"/.test(raw)) throw new Error('raw JSON lacks type/id');
  if ((await toggle.getAttribute('aria-expanded')) !== 'true') throw new Error('toggle not expanded');
  return { toggle, pre };
}

/** STIX view of the form control: keyboard switch, bundle, Copy, Download. */
async function checkStixView(page, scope, expected, fileName) {
  const box = sampleBox(scope);
  const tableTab = box.locator('[data-test="taxii2-sample-view-table"]');
  const stixTab = box.locator('[data-test="taxii2-sample-view-stix"]');
  await tableTab.focus();
  await page.keyboard.press('ArrowRight');
  if ((await stixTab.getAttribute('aria-selected')) !== 'true') throw new Error('ArrowRight did not select STIX');
  if (!(await stixTab.evaluate((el) => el === document.activeElement))) throw new Error('STIX tab not focused');
  if (await box.locator('[data-test="taxii2-sample-results"]').isVisible()) throw new Error('table still visible');
  const pre = box.locator('[data-test="taxii2-sample-bundle"]');
  await pre.waitFor({ state: 'visible', timeout: 5000 });
  const text = await pre.textContent();
  const bundle = JSON.parse(text);
  if (bundle.type !== 'bundle' || !/^bundle--[0-9a-f-]{36}$/.test(bundle.id)) throw new Error('not a STIX bundle');
  if (!Array.isArray(bundle.objects) || bundle.objects.length !== expected) {
    throw new Error('bundle holds ' + (bundle.objects || []).length + ' objects, expected ' + expected);
  }
  if (/x_splunk_taxii2/.test(text)) throw new Error('bundle is enriched');
  if (text !== JSON.stringify(bundle, null, 2)) throw new Error('bundle is not pretty-printed with indent 2');
  const spans = await pre.locator('span').count();
  if (spans < expected * 5) throw new Error('bundle is not highlighted (' + spans + ' spans)');
  log('  STIX view: bundle ' + bundle.id + ' with ' + bundle.objects.length + ' objects, ' + spans + ' highlighted tokens');

  await box.locator('[data-test="taxii2-sample-copy"]').click();
  const copyStatus = box.locator('[data-test="taxii2-sample-copy-status"]');
  await page.waitForFunction((el) => el.textContent.length > 0, await copyStatus.elementHandle(), { timeout: 5000 });
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  if (copied !== text) throw new Error('clipboard does not hold the bundle: ' + (await copyStatus.textContent()));
  log('  Copy -> "' + (await copyStatus.textContent()) + '"');

  const [download] = await Promise.all([
    page.waitForEvent('download', { timeout: 10000 }),
    box.locator('[data-test="taxii2-sample-download"]').click(),
  ]);
  if (download.suggestedFilename() !== fileName) throw new Error('download name ' + download.suggestedFilename());
  const stream = await download.createReadStream();
  const chunks = [];
  for await (const chunk of stream) chunks.push(chunk);
  if (Buffer.concat(chunks).toString('utf8') !== text) throw new Error('downloaded file differs from the bundle');
  log('  Download .json -> ' + download.suggestedFilename());
  await box.scrollIntoViewIfNeeded();
  await pre.evaluate((el) => { el.scrollTop = 0; });
}

/** Steps (a) and (d): sample with the unsaved values of a new feed form. */
async function createFormSample(page) {
  log('(a) create form: Get sample with unsaved values');
  await openUccPage(page, 'inputs', 'Create New Input');
  await page.getByRole('button', { name: /Create New Input/i }).first().click();
  const menuItem = page.locator('[role="menuitem"]:visible, [data-test="item"]:visible').filter({ hasText: /TAXII/i });
  if (await menuItem.count()) await menuItem.first().click();
  const scope = await formScope(page);
  await group(scope, 'name').waitFor({ timeout: T_LONG });

  // Clicking before the collection is chosen gives a clear message.
  const early = await clickGetSample(page, scope);
  log('  empty form -> "' + early.text + '"');
  if (!early.isError || !/URL and choose a collection/.test(early.text)) {
    throw new Error('empty form: unexpected status "' + early.text + '"');
  }

  await fillField(scope, 'name', 'sample_probe');
  await selectField(page, scope, 'account', CRED);
  await fillField(scope, 'url', FEED_URL);
  await group(scope, 'url').locator('input').first().press('Tab');
  await page.waitForTimeout(1500);
  const root = await selectField(page, scope, 'api_root', /api1|Mock API Root 1/i, 120000);
  log('  API root: ' + root.replace(/\s+/g, ' '));
  await page.waitForTimeout(1500);
  let opts = await openSelect(page, scope, 'collection', 120000);
  log('  collection: ' + (await chooseOption(page, opts, /Indicators/)).replace(/\s+/g, ' '));

  const ok = await clickGetSample(page, scope, 5);
  log('  sample -> "' + ok.text + '" (' + ok.rows + ' rows)');
  if (ok.isError || !/^5 objects · more on server: yes · TAXII 2\.1 · collection Indicators/.test(ok.text) || ok.rows !== 5) {
    throw new Error('create-form sample failed: ' + ok.text);
  }
  await expandFirstJson(page, scope);
  await sampleBox(scope).scrollIntoViewIfNeeded();
  await shot(page, '11_form_get_sample.png');
  await checkStixView(page, scope, 5, 'sample_probe_sample_stix.json');
  // The STIX view must scroll inside its own box, never widen the form.
  const overflow = await sampleBox(scope).evaluate((el) => {
    let worst = 0;
    for (let n = el.parentElement; n && n !== document.body; n = n.parentElement) {
      if (n.scrollWidth > n.clientWidth + 1 && getComputedStyle(n).overflowX !== 'visible') {
        worst = Math.max(worst, n.scrollWidth - n.clientWidth);
        n.scrollLeft = 0;
      }
    }
    return worst;
  });
  if (overflow > 0) throw new Error('STIX view widens the form by ' + overflow + 'px');
  await shot(page, '14_form_stix_view.png');
  await sampleBox(scope).locator('[data-test="taxii2-sample-view-table"]').click();

  log('(d) create form: Get sample for the unreadable collection');
  await clearField(page, scope, 'collection');
  opts = await openSelect(page, scope, 'collection', 60000);
  log('  collection: ' + (await chooseOption(page, opts, /Restricted/)).replace(/\s+/g, ' '));
  const bad = await clickGetSample(page, scope);
  log('  sample -> "' + bad.text + '"');
  if (!bad.isError || bad.rows !== 0 || !/^Could not get a sample: .*can_read is false.*Ask the TAXII provider/.test(bad.text)) {
    throw new Error('restricted collection: unexpected status "' + bad.text + '"');
  }
  if (/In handler|Argument validation|Traceback/.test(bad.text)) throw new Error('raw splunkd text shown: ' + bad.text);
  await sampleBox(scope).scrollIntoViewIfNeeded();
  await shot(page, '13_sample_error.png');

  await scope.getByRole('button', { name: /^Cancel$/i }).first().click();
  await page.waitForTimeout(1000);
  const list = await page.request.get(`${MGMT}/servicesNS/nobody/${APP}/licoryx_taxii_taxii2_feed?output_mode=json&count=0`, restOpts());
  const names = ((await list.json()).entry || []).map((e) => e.name);
  if (names.includes('sample_probe')) throw new Error('cancelled form created feed sample_probe');
  log('  form cancelled; feeds: ' + names.join(', '));
}

/** Step (e): TAXII 2.0 in the create form -> the bundle has spec_version 2.0. */
async function createForm20Sample(page) {
  const url20 = FEED_URL.replace(/taxii2\/?$/, 'taxii/');
  log('(e) create form: Get sample over TAXII 2.0 (' + url20 + ')');
  await openUccPage(page, 'inputs', 'Create New Input');
  await page.getByRole('button', { name: /Create New Input/i }).first().click();
  const menuItem = page.locator('[role="menuitem"]:visible, [data-test="item"]:visible').filter({ hasText: /TAXII/i });
  if (await menuItem.count()) await menuItem.first().click();
  const scope = await formScope(page);
  await group(scope, 'name').waitFor({ timeout: T_LONG });
  await fillField(scope, 'name', 'sample_probe20');
  await selectField(page, scope, 'account', CRED);
  await fillField(scope, 'url', url20);
  await group(scope, 'url').locator('input').first().press('Tab');
  await page.waitForTimeout(1500); // let the credential popover close first
  await selectField(page, scope, 'taxii_version', /TAXII 2\.0/);
  await page.waitForTimeout(1500);
  const root = await selectField(page, scope, 'api_root', /api1|Mock API Root 1/i, 120000);
  log('  API root: ' + root.replace(/\s+/g, ' '));
  await page.waitForTimeout(1500);
  const opts = await openSelect(page, scope, 'collection', 120000);
  log('  collection: ' + (await chooseOption(page, opts, /Indicators/)).replace(/\s+/g, ' '));
  const res = await clickGetSample(page, scope, 5);
  log('  sample -> "' + res.text + '" (' + res.rows + ' rows)');
  if (res.isError || res.rows !== 5 || !/TAXII 2\.0/.test(res.text)) throw new Error('TAXII 2.0 sample failed: ' + res.text);
  const box = sampleBox(scope);
  await box.locator('[data-test="taxii2-sample-view-stix"]').click();
  const text = await box.locator('[data-test="taxii2-sample-bundle"]').textContent();
  const bundle = JSON.parse(text);
  const keys = Object.keys(bundle).join(',');
  if (bundle.type !== 'bundle' || bundle.spec_version !== '2.0' || keys !== 'type,id,spec_version,objects' ||
      bundle.objects.length !== 5 || /x_splunk_taxii2/.test(text)) {
    throw new Error('TAXII 2.0 bundle: keys=' + keys + ' spec_version=' + bundle.spec_version +
      ' objects=' + (bundle.objects || []).length);
  }
  log('  STIX view: STIX 2.0 bundle ' + bundle.id + ' (spec_version 2.0) with 5 objects');
  await scope.getByRole('button', { name: /^Cancel$/i }).first().click();
  await page.waitForTimeout(1000);
}

/** Step (b): sample in the edit form, then Update; the field is never stored. */
async function editFormSample(page) {
  log('(b) edit form of ' + FEED + ': Get sample, then Update');
  await openUccPage(page, 'inputs', 'Create New Input');
  const row = page.locator('tr', { hasText: FEED }).first();
  await row.locator('button[aria-label*="Edit" i]').first().click();
  const scope = await formScope(page);
  await group(scope, 'collection').waitFor({ timeout: T_LONG });
  await page.waitForTimeout(3000); // live labels for the stored values
  const res = await clickGetSample(page, scope, 10);
  log('  sample -> "' + res.text + '" (' + res.rows + ' rows)');
  if (res.isError || res.rows !== 10 || !/collection Indicators/.test(res.text)) {
    throw new Error('edit-form sample failed: ' + res.text);
  }
  await expandFirstJson(page, scope);
  await clickSave(page, scope);
  await waitSaved(page, scope, 'feed_edit_sample');
  const r = await page.request.get(`${MGMT}/servicesNS/nobody/${APP}/licoryx_taxii_taxii2_feed/${encodeURIComponent(FEED)}?output_mode=json`, restOpts());
  const content = (await r.json()).entry[0].content;
  const leaked = Object.keys(content).filter((k) => /sample/i.test(k));
  if (leaked.length) throw new Error('sample field stored in inputs.conf: ' + leaked.join(','));
  if (!content.collection || !content.api_root) throw new Error('update lost api_root/collection');
  log('  updated; stanza has no sample field (collection=' + content.collection + ')');
}

/** Step (c): Inputs table link -> TAXII 2 Feed Sample dashboard. */
async function samplePage(page) {
  log('(c) Inputs table link -> sample page');
  await openUccPage(page, 'inputs', 'Create New Input');
  const link = page.locator('tr', { hasText: FEED }).first().locator('[data-test="taxii2-sample-link"]').first();
  await link.waitFor({ timeout: T_LONG });
  const href = await link.getAttribute('href');
  if (href !== `/en-US/app/${APP}/taxii2_sample?form.feed=${encodeURIComponent(FEED)}`) {
    throw new Error('unexpected sample link ' + href);
  }
  await Promise.all([page.waitForURL(/taxii2_sample/, { timeout: T_LONG }), link.click()]);
  await dismissNoise(page);
  await page.getByText('Objects returned', { exact: false }).first().waitFor({ timeout: T_LONG });
  await page.waitForTimeout(4000);
  if (!ARGS.includes('--no-run-risky')) {
    // The shared base search raises Splunk's risky-command dialog at once.
    const confirm = page.locator('.risky-command-dialog.in a.modal-btn-confirm:visible');
    for (let i = 0; i < 10 && (await confirm.count()); i++) {
      await confirm.last().click({ timeout: 5000 }).catch(() => {});
      log('  clicked "Run Query Anyway"');
      await page.waitForTimeout(1500);
    }
    await runRiskyPanels(page);
  }
  await waitDashboardIdle(page);
  // The single value is SVG text: read textContent, not innerText.
  const single = ((await page.locator('.dashboard-panel:has-text("Objects returned") .single-result').first().textContent().catch(() => '')) || '').trim();
  const tableRows = await page.locator('.dashboard-panel:has-text("Sample of") table tbody tr').count();
  const events = await page.locator('.dashboard-panel:has-text("Raw objects") .shared-eventsviewer-list-body-row').count();
  log('  objects returned=' + single + ', sample rows=' + tableRows + ', raw events=' + events);
  if (single !== '10' || tableRows !== 10 || events !== 10) throw new Error('sample page did not render the sample');
  const types = await page.locator('.dashboard-panel:has-text("Object types") table tbody').innerText();
  if (!/indicator/.test(types)) throw new Error('object types panel: ' + types);
  await page.evaluate(() => window.scrollTo(0, 0));
  await shot(page, '12_feed_sample_page.png');

  // The same search (format=both) also gives the formatted STIX bundle.
  const panel = page.locator('.dashboard-panel:has-text("Formatted STIX bundle")').first();
  await panel.scrollIntoViewIfNeeded();
  const bundleEvents = await panel.locator('.shared-eventsviewer-list-body-row').count();
  const bundleText = await panel.locator('.shared-eventsviewer-list-body-row').first().innerText();
  const ids = bundleText.match(/indicator--|malware--/g) || [];
  log('  STIX bundle panel: ' + bundleEvents + ' event, ' + ids.length + ' object ids');
  const title = await panel.locator('.panel-head, h2').first().innerText().catch(() => '');
  log('  STIX bundle panel title: ' + title.trim());
  if (bundleEvents !== 1 || !/bundle--[0-9a-f-]{36}/.test(bundleText) || ids.length < 10 || !/10 objects/.test(title)) {
    throw new Error('STIX bundle panel did not render the bundle');
  }
  if (/x_splunk_taxii2/.test(bundleText)) throw new Error('STIX bundle panel shows enriched objects');
  if (/\$result\./.test(title)) throw new Error('STIX bundle panel title has unresolved tokens: ' + title);
  await panel.evaluate((el) => el.scrollIntoView({ block: 'start' }));
  await shot(page, '15_dashboard_stix_bundle.png');

  // A failing search (bad added_after: taxii2fetch errors, 0 rows) must not
  // leave raw $result.*$ tokens or the previous run's note in the title.
  await page.goto(WEB + '/en-US/app/' + APP + '/taxii2_sample?form.feed=' + encodeURIComponent(FEED) +
    '&form.limit=10&form.added_after=garbage', { waitUntil: 'domcontentloaded' });
  await dismissNoise(page);
  await page.getByText('Formatted STIX bundle', { exact: false }).first().waitFor({ timeout: T_LONG });
  await page.waitForTimeout(4000);
  if (!ARGS.includes('--no-run-risky')) {
    const confirm = page.locator('.risky-command-dialog.in a.modal-btn-confirm:visible');
    for (let i = 0; i < 10 && (await confirm.count()); i++) {
      await confirm.last().click({ timeout: 5000 }).catch(() => {});
      await page.waitForTimeout(1500);
    }
    await runRiskyPanels(page);
  }
  await waitDashboardIdle(page);
  const errPanel = page.locator('.dashboard-panel:has-text("Formatted STIX bundle")').first();
  const errTitle = ((await errPanel.locator('.panel-head, h2').first().innerText().catch(() => '')) || '').trim();
  log('  STIX bundle panel title on a failed search: ' + errTitle);
  if (/\$result\./.test(errTitle) || !/no bundle/.test(errTitle)) {
    throw new Error('STIX bundle panel title on a failed search: ' + errTitle);
  }
}

async function main() {
  const browser = await chromium.launch({ headless: !HEADED });
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, acceptDownloads: true,
  });
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: WEB });
  context.setDefaultTimeout(T_LONG);
  const page = await context.newPage();
  const consoleErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text() + ' @ ' + ((msg.location() || {}).url || ''));
  });
  page.on('pageerror', (err) => consoleErrors.push('pageerror: ' + (err && err.stack || err)));
  let step = 'login';
  try {
    await login(page);
    step = 'create_form'; await createFormSample(page);
    step = 'create_form_20'; await createForm20Sample(page);
    step = 'edit_form'; await editFormSample(page);
    step = 'sample_page'; await samplePage(page);
    step = 'console';
    // Expected failed requests: the 400 of step (d) (Restricted collection)
    // and splunkd refusing the dashboard's risky search (403) until "Run
    // Query Anyway" is confirmed.  Anything else from the add-on fails.
    const expected = (e) => /^Failed to load resource: .* 400 .*\/licoryx_taxii_sample\?/.test(e) ||
      /^Failed to load resource: .* 403 .*\/licoryx_taxii\/search\/v2\/jobs$/.test(e);
    const ours = consoleErrors.filter((e) => /sample_preview|sample_link_cell|feed_form_hook|licoryx_taxii|taxii/i.test(e) && !expected(e));
    consoleErrors.forEach((e) => log('  console: ' + e.slice(0, 300)));
    if (ours.length) throw new Error(ours.length + ' browser console error(s) from the add-on');
    const sample400 = consoleErrors.filter((e) => / 400 .*licoryx_taxii_sample/.test(e)).length;
    if (sample400 !== 1) throw new Error('expected exactly one HTTP 400 sample request (step d), got ' + sample400);
    log('browser console: ' + consoleErrors.length + ' error(s), none from the add-on');
    log('done');
  } catch (err) {
    console.error('[ui] FAILED at step "' + step + '": ' + (err && err.stack || err));
    await dump(page, 'sample_failed_' + step);
    process.exitCode = 1;
  } finally {
    await browser.close();
  }
}

module.exports = { clickGetSample, sampleBox, restOpts };

if (require.main === module) main();
