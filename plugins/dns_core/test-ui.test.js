const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.join(__dirname, 'ui', 'index.html'), 'utf8');
const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'plugin.json'), 'utf8'));
const register = manifest.control.register;

// Evaluates the part of the page between two markers and returns `names`.
function pageFunctions(from, to, names) {
  const start = source.indexOf(from);
  const end = source.indexOf(to, start);
  assert.ok(start >= 0 && end > start, 'markers ' + from + ' .. ' + to);
  return new Function(source.slice(start, end) + '\nreturn {' + names.join(', ') + '};')();
}

test('DNS manifest pins the page by its hash and grants only what the page uses', () => {
  // The hash is of the file as stored: LF line endings.
  const stored = source.replace(/\r\n/g, '\n');
  assert.equal(register.ui.sha256, crypto.createHash('sha256').update(stored, 'utf8').digest('hex'));
  assert.equal(register.ui.page, 'dns');
  assert.deepEqual(register.ui.actions, ['flush_cache', 'lookup', 'status']);
  const actions = new Map(register.actions.map((action) => [action.id, action]));
  register.ui.actions.forEach((id) => assert.ok(actions.has(id), id));
  assert.equal(actions.get('status').runtime_update, 'runtime_query');
  assert.equal(actions.get('lookup').runtime_update, 'runtime_query');
  register.ui.resources.forEach((entry) => {
    const resource = register.resources.find((item) => item.id === entry.resource);
    assert.ok(resource, entry.resource);
    entry.methods.forEach((method) => assert.ok(resource.methods.includes(method), entry.resource + ' ' + method));
  });
  assert.ok(manifest.control.permissions.includes('ui'));
  assert.ok(manifest.compatibility.features.includes('ui.capabilities.v1'));
});

test('DNS page reads the status every 5 s only while it is visible', () => {
  assert.match(source, /const STATUS_REFRESH_MS = 5000;/);
  assert.match(source, /window\.setInterval\(function \(\) \{\n\s+if \(document\.visibilityState !== 'hidden'\) loadStatus\(\);\n\s+\}, STATUS_REFRESH_MS\);/);
  assert.match(source, /addEventListener\('visibilitychange', function \(\) \{\n\s+if \(document\.visibilityState === 'visible'\) loadStatus\(\);/);
  assert.match(source, /addEventListener\('pagehide', function \(\) \{\n\s+window\.clearInterval\(statusTimer\);/);
  // One status request at a time.
  assert.match(source, /if \(statusInFlight\) return;/);
});

test('DNS page turns off its write buttons in read-only mode and keeps the queries', () => {
  assert.match(source, /function readOnly\(\) \{ return F\.readOnly === true; \}/);
  assert.match(source, /F\.onReadOnlyChange\(function \(\) \{ syncButtons\(\); renderHosts\(\); \}\)/);
  assert.match(source, /disabled: \(writes && readOnly\(\)\) \|\| /);
  for (const key of ['saveSettings', 'saveUpstreams', 'addHost', 'flush']) {
    assert.match(source, new RegExp("buttonState\\(\\w+, 'action\\." + key + "', true\\);"), key);
  }
  for (const key of ['refresh', 'lookup', 'reload']) {
    assert.match(source, new RegExp("buttonState\\(\\w+, 'action\\." + key + "', false\\);"), key);
  }
  // Edit and delete in every row.
  assert.match(source, /disabled: readOnly\(\),\n\s+title: readOnly\(\) \? T\('hint\.readOnly'\) : ''/);
  assert.match(source, /veer readonly off/);
});

test('DNS page derives a stable record key from a local name', () => {
  const { hostKey } = pageFunctions('function hash(text) {', '// ---- elements', ['hostKey']);
  const pattern = /^[a-z0-9][a-z0-9_.-]{0,63}$/;
  assert.equal(hostKey('nas.lan'), 'nas.lan');
  assert.equal(hostKey(' NAS.Lan. '), 'nas.lan');
  assert.equal(hostKey('*.dev.lan'), 'wildcard.dev.lan');
  assert.equal(hostKey('_sip.lan'), 'n_sip.lan');
  assert.equal(hostKey('printer two.lan'), 'printer-two.lan');
  const long = 'a'.repeat(60) + '.example.lan';
  assert.match(hostKey(long), pattern);
  assert.equal(hostKey(long), hostKey(long.toUpperCase()));
  assert.notEqual(hostKey(long), hostKey('a'.repeat(60) + '.example.home'));
  ['nas.lan', '*.dev.lan', '_sip.lan', long, 'x'].forEach((name) => assert.match(hostKey(name), pattern, name));
});

test('DNS page starts from the plugin defaults when there is no record', () => {
  const { SETTINGS_DEFAULTS, UPSTREAM_DEFAULTS } = pageFunctions('const RECORD_KEY', 'const LOOKUP_TYPES', ['SETTINGS_DEFAULTS', 'UPSTREAM_DEFAULTS']);
  assert.deepEqual(SETTINGS_DEFAULTS, { enabled: false, listen_interfaces: [], port: 53, cache_entries: 10000, min_ttl: 0, max_ttl: 86400, negative_max_ttl: 600, local_ttl: 60 });
  assert.deepEqual(UPSTREAM_DEFAULTS, { servers: [], strategy: 'race', timeout_ms: 2000 });
});

test('DNS page explains the order strategy and marks a moved-back server', () => {
  // The hints state the rules the service follows: the hold of 30 s to
  // 10 min and the 5 s query deadline.
  assert.match(source, /'hint\.order': 'order：按列表顺序问。[^']*30 秒到 10 分钟。'/);
  assert.match(source, /'hint\.order': 'order: ask the servers in the listed order\.[^']*30 s to 10 min\.'/);
  assert.match(source, /'hint\.timeout': '单台超时只用于 order[^']*5 秒后放弃。'/);
  assert.match(source, /'hint\.timeout': 'The per-server timeout applies only to order[^']*after 5 s\.'/);
  assert.match(source, /'server\.demoted': '暂时排后'/);
  assert.match(source, /'server\.demoted': 'Moved back'/);
  assert.match(source, /server\.demoted\n\s+\? F\.h\('span', \{ className: F\.classes\.status \+ ' dns-demoted', text: T\('server\.demoted'\), attrs: \{ 'data-tone': 'warn', title: T\('server\.demotedHint'\) \} \}\)/);
  // Flush and refresh sit in the statistics card's header.
  assert.match(source, /cardHead\('stats\.title', 'stats\.desc', F\.h\('div', \{ className: 'dns-head-actions' \}, \[flushButton, refreshButton\]\)\)/);
  assert.match(source, /cardHead\('listen\.title', 'listen\.desc'\),\n\s+listenBody\n\s+\]\)/);
});
