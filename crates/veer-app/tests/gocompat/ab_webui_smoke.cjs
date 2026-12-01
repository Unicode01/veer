#!/usr/bin/env node
// Phase 5e (docs/riir/phase5.md §9): a scripted smoke of the WebUI against a
// live daemon, the same steps for Go and Rust. Playwright's own suite
// (internal/app/web_e2e) mocks every API route, so it cannot target a live
// server; this script drives the real one.
//
//   node ab_webui_smoke.cjs run --url URL --label LABEL --out DIR
//       token in $AB_UI_TOKEN (the panel's web token); browser: Playwright's
//       chromium with channel $VEER_PLAYWRIGHT_CHANNEL (default "chrome": no
//       bundled browser on the Windows host). Steps: open the panel, sign in
//       with the token, open every page of the sidebar (the core pages, the
//       plugin manager, diagnostics and each plugin page with its frame),
//       sign out. Records every console error and warning, page error,
//       failed request and response >= 400 (with the step it happened in),
//       and per page what rendered: visible, headings, table rows, buttons,
//       error notices, the frame's content for plugin pages, a screenshot.
//       Writes DIR/LABEL.json and DIR/LABEL-<page>.png; exit 1 on any
//       console error, page error, failed request or a page that did not
//       render.
//   node ab_webui_smoke.cjs compare A.json B.json
//       the pages and their structure side by side; exit 1 when the pages
//       or their structure differ, or either run failed.
// Run from the repository (it resolves @playwright/test from node_modules).
'use strict';

const fs = require('node:fs');
const path = require('node:path');

function args(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i].startsWith('--')) { out[argv[i].slice(2)] = argv[i + 1]; i += 1; }
  }
  return out;
}

function mask(text) {
  return String(text || '').replace(/\s+/g, ' ').trim().replace(/\d+/g, '#');
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// What a page (or a plugin frame) shows, without values that move.
async function pageShape(scope) {
  return scope.evaluate(() => {
    const visible = (el) => !!(el && (el.offsetWidth || el.offsetHeight || el.getClientRects().length));
    const norm = (s) => String(s || '').replace(/\s+/g, ' ').trim().replace(/\d+/g, '#');
    const root = document;
    const all = (sel) => Array.from(root.querySelectorAll(sel)).filter(visible);
    return {
      headings: all('h1, h2, h3').map((el) => norm(el.textContent)).filter(Boolean).slice(0, 40),
      rows: all('tbody tr').length,
      buttons: all('button').length,
      inputs: all('input, select, textarea').length,
      errors: all('.error, .error-message, .alert-error, .notice-error, .veer-error, [role="alert"]')
        .map((el) => norm(el.textContent)).filter(Boolean).slice(0, 20),
      text_chars: (document.body && document.body.innerText || '').length
    };
  });
}

async function panelShape(page, tab) {
  return page.evaluate((tab) => {
    const visible = (el) => !!(el && (el.offsetWidth || el.offsetHeight || el.getClientRects().length));
    const norm = (s) => String(s || '').replace(/\s+/g, ' ').trim().replace(/\d+/g, '#');
    const panel = document.getElementById('tab-' + tab);
    if (!panel) return { exists: false };
    const all = (sel) => Array.from(panel.querySelectorAll(sel)).filter(visible);
    return {
      exists: true,
      visible: visible(panel),
      active: panel.classList.contains('active'),
      headings: all('h1, h2, h3').map((el) => norm(el.textContent)).filter(Boolean).slice(0, 40),
      rows: all('tbody tr').length,
      buttons: all('button').length,
      empty_states: all('.empty-state, .empty, .placeholder').map((el) => norm(el.textContent)).filter(Boolean).slice(0, 10),
      errors: all('.error, .error-message, .alert-error, .notice-error, [role="alert"]').map((el) => norm(el.textContent)).filter(Boolean).slice(0, 20),
      iframe: Array.from(panel.querySelectorAll('iframe')).some(visible),
      text_chars: (panel.innerText || '').length
    };
  }, tab);
}

async function run(opts) {
  const { chromium } = require('@playwright/test');
  const url = (opts.url || 'http://127.0.0.1:18080').replace(/\/$/, '');
  const label = opts.label || 'run';
  const out = opts.out || '.';
  const token = process.env.AB_UI_TOKEN || '';
  if (!token) throw new Error('AB_UI_TOKEN is empty');
  fs.mkdirSync(out, { recursive: true });
  const result = { label, url, started: new Date().toISOString(), steps: [], pages: [], console: [], page_errors: [],
    request_failed: [], bad_responses: [], requests: 0, errors: [] };
  let step = 'open';
  const browser = await chromium.launch({ channel: process.env.VEER_PLAYWRIGHT_CHANNEL || 'chrome' });
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, locale: 'en-US' });
  const page = await context.newPage();
  const rel = (u) => { try { const x = new URL(u); return x.origin === new URL(url).origin ? x.pathname + x.search : u; } catch (_) { return u; } };
  page.on('console', (msg) => {
    if (msg.type() === 'error' || msg.type() === 'warning') {
      result.console.push({ step, type: msg.type(), text: msg.text().slice(0, 500), at: rel((msg.location() || {}).url || '') });
    }
  });
  page.on('pageerror', (err) => result.page_errors.push({ step, message: String(err && err.message || err).slice(0, 500) }));
  context.on('requestfailed', (req) => result.request_failed.push({ step, method: req.method(), url: rel(req.url()), failure: (req.failure() || {}).errorText || '' }));
  context.on('response', (resp) => {
    result.requests += 1;
    if (resp.status() >= 400) result.bad_responses.push({ step, method: resp.request().method(), url: rel(resp.url()), status: resp.status() });
  });
  const mark = (name, extra) => { step = name; result.steps.push(Object.assign({ step: name, at: new Date().toISOString() }, extra || {})); };
  try {
    mark('open');
    await page.goto(url + '/', { waitUntil: 'load' });
    await page.locator('#tokenModal').waitFor({ state: 'visible', timeout: 20000 });
    result.signin = { realms_shown: await page.locator('#loginRealmToken').isVisible() };
    mark('signin');
    if (await page.locator('#loginRealmToken').isVisible()) await page.locator('#loginRealmToken').click();
    await page.locator('#tokenInput').fill(token);
    await page.locator('#tokenInput').press('Enter');
    await page.locator('#app').waitFor({ state: 'visible', timeout: 20000 });
    await page.evaluate(() => document.fonts.ready);
    result.signin.version = (await page.locator('#masterVersion').textContent().catch(() => '')) || '';
    result.signin.identity = await page.evaluate(() => {
      const t = (id) => (document.getElementById(id) || {}).textContent || '';
      return { name: t('sessionIdentityName'), realm: t('sessionIdentityRealm') };
    });
    // The plugin pages appear once the catalog has loaded.
    const deadline = Date.now() + 20000;
    let last = -1;
    let stable = 0;
    while (Date.now() < deadline) {
      const n = await page.locator('[data-tab^="plugin-"]').count();
      stable = n === last && n > 0 ? stable + 1 : 0;
      last = n;
      if (stable >= 3) break;
      await sleep(500);
    }
    const tabs = await page.$$eval('[data-tab]', (els) => {
      const seen = new Set();
      return els.map((el) => ({ tab: el.dataset.tab, title: (el.textContent || '').replace(/\s+/g, ' ').trim() }))
        .filter((t) => t.tab && !seen.has(t.tab) && seen.add(t.tab));
    });
    result.tabs = tabs;
    for (const t of tabs) {
      mark('page ' + t.tab);
      const entry = { tab: t.tab, title: mask(t.title) };
      try {
        const button = page.locator('[data-tab="' + t.tab + '"]').first();
        await button.dispatchEvent('click');
        await page.waitForFunction((tab) => {
          const panel = document.getElementById('tab-' + tab);
          return panel && panel.classList.contains('active');
        }, t.tab, { timeout: 10000 });
        await sleep(2500);
        entry.panel = await panelShape(page, t.tab);
        if (entry.panel.iframe) {
          let frame = null;
          for (const handle of await page.$$('#tab-' + t.tab + ' iframe')) {
            if (await handle.isVisible()) { frame = await handle.contentFrame(); break; }
          }
          if (frame) {
            await frame.waitForFunction(() => document.body && document.body.innerText.trim().length > 0, null, { timeout: 15000 }).catch(() => {});
            await sleep(1500);
            entry.frame = await pageShape(frame);
          } else {
            entry.frame = { missing: true };
          }
        }
        entry.rendered = !!(entry.panel.visible && entry.panel.active && entry.panel.text_chars > 0 &&
          (!entry.panel.iframe || (entry.frame && entry.frame.text_chars > 0)));
        await page.screenshot({ path: path.join(out, label + '-' + t.tab + '.png') });
      } catch (err) {
        entry.rendered = false;
        entry.error = String(err && err.message || err).slice(0, 400);
      }
      result.pages.push(entry);
    }
    mark('signout');
    await page.locator('#logoutBtn').click();
    await page.locator('#confirmModal').waitFor({ state: 'visible', timeout: 10000 });
    await page.locator('#confirmSubmitBtn').click();
    await page.locator('#tokenModal').waitFor({ state: 'visible', timeout: 15000 });
    result.signed_out = true;
    await sleep(1000);
  } catch (err) {
    result.errors.push(step + ': ' + String(err && err.message || err).slice(0, 500));
    await page.screenshot({ path: path.join(out, label + '-error.png') }).catch(() => {});
  } finally {
    await browser.close();
  }
  mark('done');
  // Chrome asks for /favicon.ico by itself; the panel declares none and the
  // daemon answers 404: counted apart, not as a panel error.
  const favicon = (c) => /\/favicon\.ico$/.test(c.at || c.url || '');
  // Signing out ends the session while plugin frames still poll: a 401 for
  // a request made after the sign-out click is that, not a failure.
  const afterSignout = (c) => c.step === 'signout' && (c.status === 401 || /status of 401/.test(c.text || ''));
  const known = (c) => favicon(c) || afterSignout(c);
  const consoleErrors = result.console.filter((c) => c.type === 'error' && !known(c));
  result.summary = {
    pages: result.pages.length,
    rendered: result.pages.filter((p) => p.rendered).length,
    not_rendered: result.pages.filter((p) => !p.rendered).map((p) => p.tab),
    console_errors: consoleErrors.length,
    console_warnings: result.console.filter((c) => c.type === 'warning').length,
    page_errors: result.page_errors.length,
    request_failed: result.request_failed.length,
    bad_responses: result.bad_responses.filter((r) => !known(r)).length,
    favicon_404: result.bad_responses.filter(favicon).length || result.console.filter(favicon).length,
    after_signout_401: result.bad_responses.filter(afterSignout).length,
    requests: result.requests,
    errors: result.errors
  };
  result.ok = result.errors.length === 0 && result.summary.not_rendered.length === 0 && consoleErrors.length === 0 &&
    result.page_errors.length === 0 && result.request_failed.length === 0 && result.summary.bad_responses === 0;
  fs.writeFileSync(path.join(out, label + '.json'), JSON.stringify(result, null, 1));
  console.log(JSON.stringify({ label, ok: result.ok, summary: result.summary }));
  return result.ok ? 0 : 1;
}

function compare(fileA, fileB) {
  const a = JSON.parse(fs.readFileSync(fileA, 'utf8'));
  const b = JSON.parse(fs.readFileSync(fileB, 'utf8'));
  const lines = [];
  let differs = false;
  const byTab = (r) => new Map(r.pages.map((p) => [p.tab, p]));
  const pa = byTab(a);
  const pb = byTab(b);
  const tabs = Array.from(new Set([...pa.keys(), ...pb.keys()]));
  lines.push('| page | ' + a.label + ' | ' + b.label + ' | structure |');
  lines.push('|---|---|---|---|');
  for (const tab of tabs) {
    const x = pa.get(tab);
    const y = pb.get(tab);
    const show = (p) => !p ? 'absent' : (p.rendered ? 'rendered' : 'NOT rendered') +
      (p.panel ? ' (rows ' + p.panel.rows + ', buttons ' + p.panel.buttons + (p.frame ? '; frame rows ' + p.frame.rows + ', buttons ' + p.frame.buttons + ', inputs ' + p.frame.inputs : '') + ')' : '');
    const shape = (p) => p ? JSON.stringify({ title: p.title, rendered: p.rendered, panel: p.panel && { headings: p.panel.headings, rows: p.panel.rows, buttons: p.panel.buttons, errors: p.panel.errors, iframe: p.panel.iframe },
      frame: p.frame && { headings: p.frame.headings, rows: p.frame.rows, buttons: p.frame.buttons, inputs: p.frame.inputs, errors: p.frame.errors } }) : 'absent';
    const same = shape(x) === shape(y);
    if (!same || !x || !y || !x.rendered || !y.rendered) differs = true;
    lines.push('| ' + tab + ' | ' + show(x) + ' | ' + show(y) + ' | ' + (same ? 'same' : 'DIFFERS') + ' |');
    if (!same) {
      lines.push('|   | `' + shape(x).slice(0, 600) + '` | `' + shape(y).slice(0, 600) + '` | |');
    }
  }
  lines.push('');
  for (const r of [a, b]) {
    lines.push(r.label + ': ' + JSON.stringify(r.summary));
    if (!r.ok) differs = true;
    for (const c of r.console) lines.push('  console ' + c.type + ' [' + c.step + '] ' + c.text + (c.at ? ' (' + c.at + ')' : ''));
    for (const e of r.page_errors) lines.push('  page error [' + e.step + '] ' + e.message);
    for (const f of r.request_failed) lines.push('  request failed [' + f.step + '] ' + f.method + ' ' + f.url + ' ' + f.failure);
    for (const f of r.bad_responses) lines.push('  response ' + f.status + ' [' + f.step + '] ' + f.method + ' ' + f.url);
  }
  console.log(lines.join('\n'));
  return differs ? 1 : 0;
}

async function main() {
  const [mode, ...rest] = process.argv.slice(2);
  if (mode === 'run') return run(args(rest));
  if (mode === 'compare' && rest.length === 2) return compare(rest[0], rest[1]);
  console.error('usage: ab_webui_smoke.cjs run --url URL --label LABEL --out DIR | compare A.json B.json');
  return 2;
}

main().then((code) => process.exit(code), (err) => { console.error(err); process.exit(2); });
