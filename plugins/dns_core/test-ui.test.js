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
  assert.deepEqual(register.ui.actions, ['clear_query_log', 'flush_cache', 'interfaces', 'lookup', 'query_log', 'refresh_lists', 'status']);
  const actions = new Map(register.actions.map((action) => [action.id, action]));
  register.ui.actions.forEach((id) => assert.ok(actions.has(id), id));
  assert.equal(actions.get('status').runtime_update, 'runtime_query');
  assert.equal(actions.get('lookup').runtime_update, 'runtime_query');
  assert.equal(actions.get('refresh_lists').runtime_update, 'runtime_apply');
  assert.equal(actions.get('interfaces').runtime_update, 'runtime_query');
  assert.equal(actions.get('query_log').runtime_update, 'runtime_query');
  assert.equal(actions.get('clear_query_log').runtime_update, 'runtime_apply');
  // Uploaded lists: looked at before they are kept; the host asks, not the page.
  const area = manifest.control.files.find((item) => item.area === 'rulesets');
  assert.deepEqual(area.ui, ['list', 'put', 'delete']);
  assert.equal(area.max_bytes, 64 * 1024 * 1024);
  assert.equal(actions.get(area.verify_action).runtime_update, 'runtime_query');
  assert.ok(!register.ui.actions.includes(area.verify_action));
  assert.match(source, /const FILE_AREA = 'rulesets';/);
  // A proxy password is kept encrypted and never reaches the page.
  for (const id of ['rules', 'upstreams']) {
    assert.deepEqual(register.resources.find((item) => item.id === id).secret_fields, ['proxy_password'], id);
  }
  assert.deepEqual(manifest.control.resource_access, ['egress_target_plans', 'steering_assignments'].map((resource) => ({ plugin: 'vpn_core', resource, methods: ['list'] })));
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
  // About once a second while lists are being read, and only then.
  assert.match(source, /const UPDATING_REFRESH_MS = 1000;/);
  assert.match(source, /if \(viewError \|\| !updating \|\| !Object\.keys\(updating\)\.length \|\| document\.visibilityState === 'hidden'\) return;/);
  assert.match(source, /window\.clearInterval\(statusTimer\);\n\s+window\.clearTimeout\(updatingTimer\);/);
  // The log is read when asked for: no row moves away under the pointer.
  assert.ok(!/setInterval\([^\n]*loadLog/.test(source));
  assert.equal(source.match(/setInterval\(/g).length, 1);
});

test('DNS page turns off its write buttons in read-only mode and keeps the queries', () => {
  assert.match(source, /function readOnly\(\) \{ return F\.readOnly === true; \}/);
  assert.match(source, /F\.onReadOnlyChange\(function \(\) \{ syncButtons\(\); renderHosts\(\); renderGroups\(\); renderRules\(\); renderLog\(\); \}\)/);
  // A refresh changes the rows on the page in place (F.patch), matched by
  // record key or log sequence: selected text and a click under way outlive it.
  assert.match(source, /if \(keys && keys\[rowIndex\] != null\) tr\.patchKey = 'row:' \+ keys\[rowIndex\];/);
  for (const body of ['hostsBody', 'groupsBody', 'rulesBody', 'lookupBody', 'logBody']) {
    assert.ok(!new RegExp(body + '\\.replaceChildren\\(').test(source), body);
    assert.match(source, new RegExp('redraw\\(' + body + ', '), body);
  }
  assert.match(source, /disabled: \(writes && readOnly\(\)\) \|\| /);
  for (const key of ['saveSettings', 'saveUpstreams', 'addHost', 'flush', 'addGroup', 'addRule', 'refreshLists', 'save', 'upload', 'deleteFile', 'logClear']) {
    assert.match(source, new RegExp("buttonState\\(\\w+, 'action\\." + key + "', true\\);"), key);
  }
  for (const key of ['refresh', 'lookup', 'reload', 'cancel', 'category', 'logMore']) {
    assert.match(source, new RegExp("buttonState\\(\\w+, 'action\\." + key + "', false\\);"), key);
  }
  assert.match(source, /buttonState\(logToggleButton, logOn\(\) \? 'action\.logOff' : 'action\.logOn', true\);/);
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
  assert.deepEqual(RULE_DEFAULTS, { action: 'block', clients: [], domains: [], url: '', file: '', category: '', interval_hours: 24, interface: '', proxy: '', proxy_username: '' });
  assert.equal(MAX_DOMAINS, 2000);
  assert.deepEqual(SETTINGS_DEFAULTS, { enabled: false, listen_interfaces: [], port: 53, cache_entries: 10000, min_ttl: 0, max_ttl: 86400, negative_max_ttl: 600, local_ttl: 60, block_response: 'zero', stale_seconds: 0, prefetch: false, query_log: false, follow_exits: false });
  assert.deepEqual(UPSTREAM_DEFAULTS, { servers: [], strategy: 'race', timeout_ms: 2000, interface: '', through_exit: false, bootstrap: [], proxy: '', proxy_username: '' });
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
  assert.match(source, /url, file, category: categories\.join\(', '\), interval_hours: interval/);
  // Every format the plugin reports has a name on the page.
  const { listFormat } = pageFunctions('function listFormat(format) {', 'function listCell(record) {', ['listFormat: ((global) => { global.T = (key) => key; return listFormat; })(globalThis)']);
  ['text', 'yaml', 'json', 'srs', 'mrs', 'geosite'].forEach((format) => assert.notEqual(listFormat(format), format, format));
  assert.equal(listFormat('later'), 'later');
});

test('DNS page asks for geosite categories only where they mean something', () => {
  const { looksLikeGeosite } = pageFunctions('const RECORD_KEY', '// ---- elements', ['looksLikeGeosite']);
  ['https://rules.example/geosite.dat', 'https://rules.example/release/GeoSite-lite.dat?token=1', 'dlc.dat', 'geosite.dat', 'https://rules.example/geosite-cn'].forEach((source) => assert.ok(looksLikeGeosite(source), source));
  ['', 'https://lists.example/hosts.txt', 'https://geosite.example/hosts.txt', 'ads.srs', 'https://lists.example/list.txt?file=geosite.dat'].forEach((source) => assert.ok(!looksLikeGeosite(source), source));
  assert.match(source, /categoryField\.hidden = !geosite;\n\s+categoryMore\.hidden = geosite;/);
});

test('DNS page names uploaded files like the host takes them and checks proxies like the plugin', () => {
  const { listFileName, validProxy, bytes } = pageFunctions('const RECORD_KEY', '// ---- elements', ['listFileName', 'validProxy', 'bytes']);
  const pattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
  assert.equal(listFileName('geosite.dat'), 'geosite.dat');
  assert.equal(listFileName('My list (1).txt'), 'My-list-1-.txt');
  assert.equal(listFileName('..\\..\\etc\\passwd'), 'etc-passwd');
  assert.equal(listFileName('广告.srs'), 'srs');
  assert.equal(listFileName('广告'), '');
  assert.match(listFileName('x'.repeat(200) + '.txt'), pattern);
  assert.ok(listFileName('x'.repeat(200) + '.txt').endsWith('.txt'));
  ['http://proxy.lan:3128', 'socks5://192.168.1.2:1080', 'SOCKS5H://proxy:1/', 'http://[fd00::1]:8080'].forEach((proxy) => assert.ok(validProxy(proxy), proxy));
  ['proxy.lan:3128', 'https://proxy.lan:3128', 'http://proxy.lan', 'http://me:secret@proxy.lan:1', 'socks4://a:1', 'http://a:0', 'http://a:65536', 'http://a:80/path', 'http://a b:80'].forEach((proxy) => assert.ok(!validProxy(proxy), proxy));
  assert.deepEqual([0, 1023, 1024, 3250586, 67108864, 204800000].map(bytes), ['0 B', '1023 B', '1.0 KiB', '3.1 MiB', '64.0 MiB', '195 MiB']);
});

test('DNS page tells encrypted servers and keeps saved proxy passwords', () => {
  const { encryptedServer, keepPassword } = pageFunctions('const RECORD_KEY', '// ---- elements', ['encryptedServer', 'keepPassword']);
  ['tls://1.1.1.1', 'TLS://dns.example:8853', 'https://dns.example/dns-query'].forEach((server) => assert.ok(encryptedServer(server), server));
  ['1.1.1.1', '[2400:3200::1]:53', 'http://dns.example/dns-query', 'dns.example'].forEach((server) => assert.ok(!encryptedServer(server), server));
  const kept = (typed, user, saved) => {
    const data = { proxy_password: '__redacted__' };
    keepPassword(data, typed, user, saved);
    return data;
  };
  assert.deepEqual(kept('new', 'u', true), { proxy_password: 'new' });
  assert.deepEqual(kept('', 'u', true), {}, 'the host keeps the one it has');
  assert.deepEqual(kept('', '', true), { proxy_password: '' }, 'no user, no password');
  assert.deepEqual(kept('', '', false), {});
});

test('DNS page checks the clients of a rule set like the plugin and names a list of them briefly', () => {
  const { validClient } = pageFunctions('const RECORD_KEY', '// ---- elements', ['validClient']);
  ['192.168.1.20', '192.168.2.0/24', '0.0.0.0/0', '10.0.0.1/32', 'fd00::20', 'fd00:1::/64', '::/0', '::ffff:192.0.2.1', '::ffff:192.0.2.0/120', '::ffff:0:0/96', '::ffff:1/64', 'aa:bb:cc:dd:ee:ff', 'AA-BB-CC-DD-EE-FF', '00:11:22:33:44:55'].forEach((client) => assert.ok(validClient(client), client));
  ['', 'nas.lan', '192.168.1', '192.168.1.20.1', '192.168.1.256', '192.168.1.', '192.168.1.0/33', '192.168.1.0/', '192.168.1.0/24/1', '192.168.1.10-20', '01.2.3.4', 'fd00::/129', '::ffff:192.0.2.0/95', '0:0:0:0:0:ffff:c000:201/64', 'fd00:::1', '1:2:3', '[fd00::1]', 'fe80::1%br-lan', 'aa:bb:cc:dd:ee', 'aa:bb-cc:dd:ee:ff', '01:00:5e:00:00:01', '00:00:00:00:00:00', 'aabb.ccdd.eeff'].forEach((client) => assert.ok(!validClient(client), client));
  const { clientsText } = pageFunctions('function clientsText(clients) {', 'function syncRuleForm(', ['clientsText: ((global) => { global.T = (key, params) => key + JSON.stringify(params); global.count = String; return clientsText; })(globalThis)']);
  assert.equal(clientsText(['a', 'b', 'c']), 'a, b, c');
  assert.equal(clientsText(['a', 'b', 'c', 'd']), 'value.moreClients{"clients":"a, b","count":"4"}');
  // The one-click rules of the log are for everyone, whatever limited sets there are.
  assert.equal(source.match(/&& !ruleClients\(record\)\.length/g).length, 1);
});

test('DNS page finds the rule set that still lets a blocked name through', () => {
  const { stillAllowing } = pageFunctions('function covers(entry, name) {', 'async function quickRule', ["stillAllowing: ((global) => { global.ruleData = (record) => record.data; global.ruleEnabled = (record) => record.enabled !== false; global.ruleClients = (record) => record.data.clients || []; return stillAllowing; })(globalThis)"]);
  const set = (key, data, enabled) => ({ key, data: { action: 'allow', ...data }, enabled });
  const found = (...records) => (stillAllowing(records, 'x.tracker.example') || {}).key;
  const all = set('all', { domains: ['tracker.example'] }), tv = set('tv', { domains: ['tracker.example'], clients: ['192.168.1.30'] });
  assert.equal(found(tv, all), 'all', 'the one for everyone says more');
  assert.equal(found(tv), 'tv');
  assert.equal(found(set('every', { clients: ['192.168.1.30'] })), 'every');
  for (const other of [set('off', tv.data, false), set('ads', { ...all.data, action: 'block' }), set('else', { domains: ['other.example'] }), set('list', { clients: ['192.168.1.30'], url: 'https://lists.example/a' }), set('empty', {})]) assert.equal(found(other), undefined, other.key);
});

test('DNS page names the upstream group of a VPN exit after the exit', () => {
  const { groupName, exitOfGroup } = pageFunctions('function exitOfGroup(key) {', 'function serverTable(', ['exitOfGroup', "groupName: ((global) => { global.T = (key, params) => key + ':' + params.name; global.EXIT_GROUP = 'vpn:'; return groupName; })(globalThis)"]);
  assert.match(source, /const EXIT_GROUP = 'vpn:';/);
  assert.equal(groupName('vpn:hk'), 'choice.exit:hk');
  assert.equal(groupName('office'), 'stats.group:office');
  assert.equal(exitOfGroup('vpn-2'), '');
  assert.equal(exitOfGroup(undefined), '');
});

test('DNS page knows which names of the log a rule set covers', () => {
  const { covers } = pageFunctions('function covers(entry, name) {', 'async function quickRule', ['covers']);
  for (const [entry, name, expected] of [
    ['example.com', 'example.com', true], ['Example.com.', 'a.example.com', true], ['example.com', 'badexample.com', false],
    ['=example.com', 'example.com', true], ['=example.com', 'a.example.com', false], ['*.example.com', 'a.example.com', true]
  ]) assert.equal(covers(entry, name), expected, entry + ' ' + name);
});

test('DNS page says what became of the addresses of a name behind the VPN exit', () => {
  const { exitResult } = pageFunctions('function exitResult(exit) {', 'function renderLookup() {', ['exitResult: ((global) => { global.T = (key, params) => key + (params ? JSON.stringify(params) : \'\'); global.count = String; return exitResult; })(globalThis)']);
  assert.deepEqual(exitResult({ state: 'kept', addresses: 2, kept: 2, error: '' }), { text: 'exit.kept{"count":"2","kept":"2"}', tone: 'live', hint: 'exit.keptHint' });
  assert.equal(exitResult({ state: 'partly', addresses: 2, kept: 1, error: 'the map is full' }).error, 'exits.failed{"error":"the map is full"}');
  assert.equal(exitResult({ state: 'no_address', addresses: 0, kept: 0, error: '' }).tone, 'off');
  assert.equal(exitResult({ state: 'waiting', addresses: 2, kept: 0, error: 'not shared' }).hint, 'exits.waiting');
  assert.equal(exitResult({ state: 'waiting', addresses: 2, kept: 0, error: 'not shared' }).error, undefined);
  assert.equal(exitResult({ state: 'unsupported', addresses: 1, kept: 0, error: '' }).text, 'exit.missed');
  for (const state of ['failed', 'off', 'later']) assert.equal(exitResult({ state, addresses: 1, kept: 0, error: '' }).text, 'exit.missed', state);
  // Nothing failed: a full table let them go.
  assert.equal(exitResult({ state: 'partly', addresses: 2, kept: 1, error: '' }).hint, 'exit.gone');
});

test('DNS page sends forward rule sets to a group and turns its new buttons off in read-only mode', () => {
  assert.match(source, /if \(action === 'forward'\) data\.upstream = ruleGroupSelect\.value; else delete data\.upstream;/);
  assert.match(source, /groupField\.hidden = ruleActionSelect\.value !== 'forward';/);
  assert.match(source, /F\.action\('refresh_lists', key \? \{ key \} : \{\}\)/);
  // A rule set keeps the key it was made with; only a new one looks for a free key.
  assert.match(source, /const own = ruleEditing\.key \|\| sentKey\(\);/);
  assert.match(source, /key = own \|\| freeKey\(\);/);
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
  assert.match(source, /if \(enabled && \(data\.url \|\| data\.file\)\) buttons\.push\(rowButton\('action\.update'/);
  assert.doesNotMatch(source, /listenBody\.appendChild\(textNode\(/);
  assert.match(source, /stats\.groups\.reduce/);
});
