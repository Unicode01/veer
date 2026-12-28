'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const htmlPath = path.join(__dirname, 'ui', 'index.html');
const manifestPath = path.join(__dirname, 'plugin.json');
const html = fs.readFileSync(htmlPath, 'utf8');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

function extractBetween(source, startMarker, endMarker) {
  const start = source.indexOf(startMarker);
  assert.notEqual(start, -1, 'missing start marker: ' + startMarker);
  const end = source.indexOf(endMarker, start);
  assert.notEqual(end, -1, 'missing end marker: ' + endMarker);
  return source.slice(start, end);
}

function loadMessages() {
  const block = extractBetween(html, '  var messages = {', '  function t(key, params)');
  return new Function(block + '\nreturn messages;')();
}

function loadHelpers() {
  const messages = loadMessages();
  const helpers = [
    extractBetween(html, '  function validSetKey(', '  var root = '),
    extractBetween(html, '  function lines(', '  function field('),
    extractBetween(html, '  function endpoint(', '  function logCard('),
  ].join('\n');
  const t = (key, params) => {
    let text = messages['en-US'][key] || key;
    if (params) {
      for (const [k, v] of Object.entries(params)) {
        text = text.replace(new RegExp('\\{\\{' + k + '\\}\\}', 'g'), String(v));
      }
    }
    return text;
  };
  return new Function('t', helpers + '\nreturn { validSetKey, parseStrictInt, parseSourceLines, lines, list, endpoint, eventTarget };')(t);
}

test('firewall manifest pins LF-normalized ui.sha256, needs UI capabilities and leaves read-only optional', () => {
  const normalized = html.replace(/\r\n/g, '\n');
  const sha = crypto.createHash('sha256').update(normalized, 'utf8').digest('hex');
  assert.equal(manifest.control.register.ui.sha256, sha);
  assert.equal(manifest.stability, 'stable');
  assert.ok(manifest.compatibility.features.includes('ui.capabilities.v1'));
  // Read-only support is optional: an older host has no read-only mode and
  // must still load the plugin, as after a rollback that keeps it.
  assert.ok(!manifest.compatibility.features.includes('control.read_only.v1'));

  const actionIds = manifest.control.register.actions.map((a) => a.id);
  assert.deepEqual([...manifest.control.register.ui.actions].sort(), [...actionIds].sort());
  const uiRes = manifest.control.register.ui.resources.map((r) => r.resource);
  assert.deepEqual(uiRes.sort(), ['policies', 'sets', 'settings']);
});

test('firewall UI i18n defines matching zh-CN and en-US keys, placeholders and runtime reason/kind/counter keys', () => {
  const messages = loadMessages();
  assert.deepEqual(Object.keys(messages).sort(), ['en-US', 'zh-CN']);
  assert.deepEqual(Object.keys(messages['zh-CN']).sort(), Object.keys(messages['en-US']).sort());

  const ph = (s) => [...String(s).matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]).sort().join(',');
  for (const [key, zh] of Object.entries(messages['zh-CN'])) {
    assert.equal(ph(messages['en-US'][key]), ph(zh), 'placeholder mismatch for ' + key);
  }

  for (const reason of ['acl', 'ban', 'rate', 'evasive', 'blocklist', 'bogon', 'urpf', 'tcp_flags', 'fragment', 'unknown']) {
    assert.ok(messages['zh-CN']['reasonDrop_' + reason], 'missing reasonDrop_' + reason);
  }
  for (const kind of ['static', 'api', 'policy', 'unknown']) {
    assert.ok(messages['zh-CN']['kind_' + kind], 'missing kind_' + kind);
  }
  for (const gc of ['established', 'related', 'essential', 'blocklist', 'bogon', 'urpf', 'tcp_flags', 'fragment', 'ct_new', 'ct_full', 'ct_short', 'set_add', 'set_full']) {
    assert.ok(messages['zh-CN']['g_' + gc], 'missing g_' + gc);
  }
});

test('firewall UI source rule parser rejects typos instead of silently coercing to allow', () => {
  const H = loadHelpers();
  assert.deepEqual(H.parseSourceLines('192.0.2.1 allow\n198.51.100.0/24 drop\n@office\n@deny drop'), [
    { cidr: '192.0.2.1', action: 'allow' },
    { cidr: '198.51.100.0/24', action: 'drop' },
    { set: 'office', action: 'allow' },
    { set: 'deny', action: 'drop' },
  ]);
  for (const bad of ['192.0.2.1 deny', '192.0.2.1 block', '192.0.2.1 dtop', '192.0.2.1 allow extra']) {
    assert.throws(() => H.parseSourceLines(bad), /Invalid source rule action/, bad);
  }
});

test('firewall UI numeric and set-key validators reject invalid inputs cleanly', () => {
  const H = loadHelpers();
  assert.equal(H.validSetKey('office_lan-1'), true);
  assert.equal(H.validSetKey('BadName'), false);
  assert.equal(H.validSetKey('-leading'), false);
  assert.equal(H.validSetKey('a'.repeat(49)), false);

  assert.equal(H.parseStrictInt('120', 30, 600, 'timeout'), 120);
  assert.equal(H.parseStrictInt('', 30, 600, 'timeout', 120), 120);
  assert.equal(H.parseStrictInt('0', 0, 1000, 'rate', 10), 0);
  for (const bad of ['29', '601', '30.5', 'abc', '0x20']) {
    assert.throws(() => H.parseStrictInt(bad, 30, 600, 'timeout'), /integer between 30 and 600/, bad);
  }
  assert.equal(H.endpoint('2001:db8::1', 443), '[2001:db8::1]:443');
  assert.equal(H.endpoint('192.0.2.1', 80), '192.0.2.1:80');
});

test('firewall UI guards read-only mode, pending apply, visibility and pagehide cleanup', () => {
  assert.match(html, /if \(readOnly\(\) \|\| busyAction\) return;/);
  assert.match(html, /writeButton\(t\('apply'\), apply, false, !!\(state\.status && state\.status\.pending\), t\('pendingDisabled'\)\)/);
  // An apply that is being taken back is not offered to be kept.
  const undo = extractBetween(html, 'if (st.pending && st.pending.installing) {', '} else if (st.pending) {');
  assert.match(undo, /rollbackNow/);
  assert.doesNotMatch(undo, /confirmNow/);
  assert.match(html, /if \(stRes && stRes\.dirty/);
  assert.match(html, /document\.visibilityState === 'hidden'/);
  assert.match(html, /addEventListener\('pagehide'/);
  // The cards are compared with those on the page, and a form stays as long as
  // it has edits or shows what is stored.
  assert.match(html, /redraw\(stack, \[/);
  assert.doesNotMatch(html, /\.replaceWith\(/);
  assert.match(html, /kept\.target === target && \(kept\.dirty \|\| kept\.shape === shape\)/);
});
