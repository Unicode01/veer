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
  assert.deepEqual(register.ui.actions, ['flush_cache', 'lookup', 'refresh_lists', 'status']);
  const actions = new Map(register.actions.map((action) => [action.id, action]));
  register.ui.actions.forEach((id) => assert.ok(actions.has(id), id));
  assert.equal(actions.get('status').runtime_update, 'runtime_query');
  assert.equal(actions.get('lookup').runtime_update, 'runtime_query');
  assert.equal(actions.get('refresh_lists').runtime_update, 'runtime_apply');
  // The list states come with the status action, not from a resource.
  assert.ok(!register.ui.resources.some((entry) => entry.resource === 'list_state'));
  assert.deepEqual(register.ui.resources.find((entry) => entry.resource === 'rules').methods, ['list', 'create', 'update', 'delete']);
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
  assert.match(source, /F\.onReadOnlyChange\(function \(\) \{ rulesShape = ''; syncButtons\(\); renderHosts\(\); renderGroups\(\); renderRules\(\); \}\)/);
  // A poll rewrites the rule rows in place only while records, language and read-only mode are unchanged.
  assert.match(source, /const shape = JSON\.stringify\(\[F\.locale \|\| '', readOnly\(\), ruleRecords\]\);/);
  assert.match(source, /disabled: \(writes && readOnly\(\)\) \|\| /);
  for (const key of ['saveSettings', 'saveUpstreams', 'addHost', 'flush', 'addGroup', 'addRule', 'refreshLists', 'save']) {
    assert.match(source, new RegExp("buttonState\\(\\w+, 'action\\." + key + "', true\\);"), key);
  }
  for (const key of ['refresh', 'lookup', 'reload', 'cancel']) {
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
  const { SETTINGS_DEFAULTS, UPSTREAM_DEFAULTS, RULE_DEFAULTS, MAX_DOMAINS } = pageFunctions('const RECORD_KEY', 'const LOOKUP_TYPES', ['SETTINGS_DEFAULTS', 'UPSTREAM_DEFAULTS', 'RULE_DEFAULTS', 'MAX_DOMAINS']);
  assert.deepEqual(RULE_DEFAULTS, { action: 'block', domains: [], url: '', category: '', interval_hours: 24, interface: '' });
  assert.equal(MAX_DOMAINS, 2000);
  assert.deepEqual(SETTINGS_DEFAULTS, { enabled: false, listen_interfaces: [], port: 53, cache_entries: 10000, min_ttl: 0, max_ttl: 86400, negative_max_ttl: 600, local_ttl: 60, block_response: 'zero' });
  assert.deepEqual(UPSTREAM_DEFAULTS, { servers: [], strategy: 'race', timeout_ms: 2000, interface: '', through_exit: false });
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

test('DNS page derives rule set keys that fit a blob name and checks group keys', () => {
  const { ruleKey, validGroupKey } = pageFunctions('const RECORD_KEY', '// ---- elements', ['ruleKey', 'validGroupKey']);
  assert.equal(ruleKey('Ads'), 'ads');
  assert.equal(ruleKey('  My Ad List! '), 'my-ad-list');
  assert.match(ruleKey('广告'), /^rules-[0-9a-f]{8}$/);
  assert.equal(ruleKey('广告'), ruleKey('广告'));
  const long = ruleKey('x'.repeat(80));
  assert.ok(long.length <= 40, long);
  assert.equal(ruleKey('ads', (key) => key === 'ads'), 'ads-2');
  assert.equal(ruleKey('ads', (key) => key === 'ads' || key === 'ads-2'), 'ads-3');
  ['Ads', '广告', 'x'.repeat(80), '-a-'].forEach((name) => assert.match(ruleKey(name), /^[a-z0-9][a-z0-9_.-]{0,39}$/, name));
  assert.ok(validGroupKey('office'));
  assert.ok(validGroupKey('vpn-2'));
  assert.ok(!validGroupKey('default'));
  assert.ok(!validGroupKey('Office'));
  assert.ok(!validGroupKey('-x'));
});

test('DNS page checks the categories of a geosite.dat like the plugin', () => {
  const { geositeCategories } = pageFunctions('const RECORD_KEY', '// ---- elements', ['geositeCategories']);
  assert.deepEqual(geositeCategories(''), []);
  assert.deepEqual(geositeCategories(' geosite:CN, Geolocation-!cn google@ads,cn '), ['cn', 'geolocation-!cn', 'google@ads']);
  assert.equal(geositeCategories(Array.from({ length: 16 }, (_, i) => 'c' + i).join(',')).length, 16);
  ['a/b', 'cn@', '@ads', '谷歌', 'a"b', 'a'.repeat(300), Array.from({ length: 17 }, (_, i) => 'c' + i).join(',')].forEach((text) => assert.equal(geositeCategories(text), null, text));
  // It is saved with the URL and names what is used of the list.
  assert.match(source, /url, category: categories\.join\(', '\), interval_hours: interval/);
  // Every format the plugin reports has a name on the page.
  const { listFormat } = pageFunctions('function listFormat(format) {', 'function listCell(record) {', ['listFormat: ((global) => { global.T = (key) => key; return listFormat; })(globalThis)']);
  ['text', 'yaml', 'json', 'srs', 'mrs', 'geosite'].forEach((format) => assert.notEqual(listFormat(format), format, format));
  assert.equal(listFormat('later'), 'later');
});

test('DNS page sends forward rule sets to a group and turns its new buttons off in read-only mode', () => {
  assert.match(source, /if \(action === 'forward'\) data\.upstream = ruleGroupSelect\.value; else delete data\.upstream;/);
  assert.match(source, /groupField\.hidden = ruleActionSelect\.value !== 'forward';/);
  assert.match(source, /F\.action\('refresh_lists', key \? \{ key \} : \{\}\)/);
  // A rule set keeps the key it was made with.
  assert.match(source, /const key = ruleEditing\.key \|\| ruleKey\(name, /);
  // Rows: update, edit and delete go through rowButton, which read-only mode turns off.
  assert.match(source, /rowButton\('action\.update', function \(\) \{ refreshLists\(record\.key\); \}\)/);
  assert.match(source, /rowButton\('action\.delete', function \(\) \{ deleteRule\(record\); \}, true\)/);
  assert.match(source, /rowButton\('action\.delete', function \(\) \{ deleteGroup\(record\); \}, true\)/);
});

test('DNS UI defines complete zh-CN/en-US parity and guards badInput, TTL order, multi-group latency and DOM leaks', () => {
  const { messages } = pageFunctions('const messages = {', '// What the plugin uses', ['messages']);
  assert.deepEqual(Object.keys(messages).sort(), ['en-US', 'zh-CN']);
  assert.deepEqual(Object.keys(messages['zh-CN']).sort(), Object.keys(messages['en-US']).sort());
  const ph = (s) => [...String(s).matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]).sort().join(',');
  for (const [k, zh] of Object.entries(messages['zh-CN'])) {
    assert.equal(ph(messages['en-US'][k]), ph(zh), 'placeholder mismatch for ' + k);
  }
  assert.ok(manifest.compatibility.features.includes('control.read_only.v1'));
  assert.match(source, /el\.validity && el\.validity\.badInput/);
  assert.match(source, /if \(minTtl > maxTtl\) throw new Error/);
  assert.match(source, /if \(enabled && data\.url\) buttons\.push\(rowButton\('action\.update'/);
  assert.doesNotMatch(source, /listenBody\.appendChild\(textNode\(/);
  assert.match(source, /stats\.groups\.reduce/);
});
