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
 *     object's raw JSON  -> docs/screenshots/11_form_get_sample.png
 * (d) same unsaved form, collection "Restricted" (can_read=false): "Get
 *     sample" must show a friendly error with the hint, and no rows
 *     -> docs/screenshots/13_sample_error.png.  The form is cancelled (no
 *     feed is created).
 * (b) Edit demo_feed: "Get sample" with the stored values, then Update; the
 *     stanza read over REST must have no sample_preview field.
 * (c) Inputs table "Get sample" link -> "TAXII 2 Feed Sample" dashboard,
 *     confirms the risky-command prompt ("Run Query Anyway"), checks the
 *     panels (objects returned, sample table, raw events)
 *     -> docs/screenshots/12_feed_sample_page.png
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
}

async function main() {
  const browser = await chromium.launch({ headless: !HEADED });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 });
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

main();
