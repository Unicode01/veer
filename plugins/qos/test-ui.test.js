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

const helpers = () => pageFunctions('// What the plugin accepts', 'const textBindings', ['kbpsFromMbit', 'mbitText', 'optionalInt', 'dropUnstored', 'linesFromRows', 'sampleRates', 'LINKS']);
// `T` that shows the key and its parameters, so a test can tell the messages apart.
const T = (key, params) => key + (params ? ' ' + JSON.stringify(params) : '');

test('QoS manifest pins the page by its hash and grants only what the page uses', () => {
  const stored = source.replace(/\r\n/g, '\n');
  assert.equal(register.ui.sha256, crypto.createHash('sha256').update(stored, 'utf8').digest('hex'));
  assert.equal(register.ui.page, 'qos');
  assert.equal(manifest.stability, 'lab');
  assert.equal(manifest.control.worker, 'shared');
  assert.deepEqual(register.ui.actions, ['stats']);
  assert.equal(register.actions.find((action) => action.id === 'stats').runtime_update, 'runtime_query');
  assert.deepEqual(register.ui.resources.find((entry) => entry.resource === 'settings').methods, ['list', 'create', 'update']);
  assert.deepEqual(register.ui.resources.find((entry) => entry.resource === 'status').methods, ['list']);
  register.ui.resources.forEach((entry) => {
    const resource = register.resources.find((item) => item.id === entry.resource);
    assert.ok(resource, entry.resource);
    entry.methods.forEach((method) => assert.ok(resource.methods.includes(method), entry.resource + ' ' + method));
  });
  // The page reads WAN Core's and LAN Core's status records.
  assert.deepEqual(register.ui.resource_access.map((entry) => entry.plugin + '/' + entry.resource), ['wan_core/status', 'lan_core/status']);
  assert.match(source, /F\.plugins\.resources\.list\('wan_core', 'status'/);
  assert.match(source, /F\.plugins\.resources\.list\('lan_core', 'status'/);
  assert.ok(manifest.control.permissions.includes('ui'));
  assert.ok(manifest.compatibility.features.includes('ui.capabilities.v1'));
});

test('QoS page offers the line types and options the plugin accepts', () => {
  const { LINKS } = helpers();
  const schema = register.resources.find((item) => item.id === 'settings').schema;
  const line = schema.properties.lines.items.properties;
  assert.deepEqual(LINKS, line.link.enum);
  assert.deepEqual(line.ack_filter.enum, ['auto', 'on', 'off']);
  LINKS.forEach((link) => {
    assert.match(source, new RegExp("'link\\." + link + "': '"), link);
  });
  // Every warning code the plugin writes has a text in both languages.
  for (const code of ['xdp_engine', 'lan_shares', 'remove_failed']) {
    assert.equal((source.match(new RegExp("'warn\\." + code + "': '", 'g')) || []).length, 2, code);
  }
  assert.match(source, /'hint\.rate': '填实测速率的 90%–95%/);
});

test('QoS page turns Mbit/s into the kbit/s the plugin takes', () => {
  const { kbpsFromMbit, mbitText } = helpers();
  assert.equal(kbpsFromMbit(''), 0);
  assert.equal(kbpsFromMbit(' 0 '), 0);
  assert.equal(kbpsFromMbit('19'), 19000);
  assert.equal(kbpsFromMbit('0.1'), 100);
  assert.equal(kbpsFromMbit('95.5'), 95500);
  assert.equal(kbpsFromMbit('10000'), 10000000);
  assert.equal(kbpsFromMbit('0.05'), null);
  assert.equal(kbpsFromMbit('10001'), null);
  assert.equal(kbpsFromMbit('fast'), null);
  assert.equal(mbitText(19000), '19');
  assert.equal(mbitText(95500), '95.5');
  assert.equal(mbitText(0), '');
});

test('QoS page builds the settings lines from the form rows', () => {
  const { linesFromRows } = helpers();
  const row = (fields) => Object.assign({ wan: '', interface: '', upload: '', download: '', link: 'auto', overhead: '', mpu: '', link_layer: '', ack_filter: 'auto' }, fields);
  assert.deepEqual(linesFromRows([row({ wan: 'wan', upload: '19', download: '95' }), row({ wan: 'wan2' })], T), [
    { wan: 'wan', interface: null, upload_kbps: 19000, download_kbps: 95000, link: 'auto', overhead: null, mpu: null, link_layer: null, ack_filter: 'auto' }
  ]);
  assert.deepEqual(linesFromRows([row({ interface: ' eth1 ', upload: '8', link: 'vdsl2', overhead: '-4', mpu: '64', link_layer: 'ptm', ack_filter: 'on' })], T), [
    { wan: null, interface: 'eth1', upload_kbps: 8000, download_kbps: 0, link: 'vdsl2', overhead: -4, mpu: 64, link_layer: 'ptm', ack_filter: 'on' }
  ]);
  assert.throws(() => linesFromRows([row({ wan: 'wan', upload: '0.01' })], T), /^Error: error\.rate .*field\.upload/);
  assert.throws(() => linesFromRows([row({ upload: '8' })], T), /^Error: error\.interface$/);
  assert.throws(() => linesFromRows([row({ wan: 'wan', upload: '8', overhead: '300' })], T), /^Error: error\.int .*"min":-64,"max":256/);
  assert.throws(() => linesFromRows([row({ wan: 'wan', upload: '8', mpu: '1.5' })], T), /^Error: error\.int .*field\.mpu/);
  assert.throws(() => linesFromRows([row({ wan: 'wan', upload: '8', link: 'raw', overhead: '8' })], T), /^Error: error\.raw/);
});

test('QoS page shows no line that was not stored', () => {
  const { dropUnstored } = helpers();
  const row = (fields) => Object.assign({ wan: '', interface: '', upload: '', download: '', link: 'auto' }, fields);
  const blank = (item) => row({ wan: item.wan }), isLine = (key) => key !== 'gone';
  const rows = [row({ wan: 'wan', upload: '19' }), row({ wan: 'wan2', link: 'atm', open: true }), row({ interface: 'eth1' }), row({ wan: 'gone' }), row({ interface: 'eth2', download: '95' })];
  assert.equal(dropUnstored(rows, isLine, blank), true);
  assert.deepEqual(rows, [row({ wan: 'wan', upload: '19' }), row({ wan: 'wan2', open: true }), row({ interface: 'eth2', download: '95' })]);
  assert.equal(dropUnstored(rows, isLine, blank), false);
});

test('QoS page turns two stats readings into rates', () => {
  const { sampleRates } = helpers();
  const reading = (at, bytes, drops, marks) => ({
    sampled_at_ms: at,
    interfaces: [{ interface: 'eth0', stats: { bytes, drops, cake: { tins: [{ ecn_marked_packets: marks }, { ecn_marked_packets: 1 }] } } }]
  });
  assert.deepEqual(sampleRates(reading(1000, 0, 0, 0), reading(3000, 2500000, 10, 4)), { eth0: { bps: 10000000, drops: 5, ecn: 2 } });
  assert.deepEqual(sampleRates(null, reading(3000, 1, 0, 0)), {});
  // A shaper replaced in between starts its counters again: no rate.
  assert.deepEqual(sampleRates(reading(1000, 5000, 0, 0), reading(3000, 100, 0, 0)), {});
  assert.deepEqual(sampleRates(reading(3000, 0, 0, 0), reading(3000, 100, 0, 0)), {});
});

test('QoS page reads the counters every 2 s only while it is visible', () => {
  assert.match(source, /const STATS_REFRESH_MS = 2000;/);
  assert.match(source, /window\.setInterval\(function \(\) \{\n\s+if \(document\.visibilityState !== 'hidden'\) loadStats\(\);\n\s+\}, STATS_REFRESH_MS\);/);
  assert.match(source, /addEventListener\('visibilitychange', function \(\) \{\n\s+if \(document\.visibilityState === 'visible'\) loadStats\(\);/);
  assert.match(source, /addEventListener\('pagehide', function \(\) \{\n\s+window\.clearInterval\(statsTimer\);/);
  assert.match(source, /if \(statsInFlight\) return;/);
  assert.match(source, /F\.action\('stats', \{\}\)/);
});

test('QoS page turns off its write buttons in read-only mode and keeps the queries', () => {
  assert.match(source, /function readOnly\(\) \{ return F\.readOnly === true; \}/);
  assert.match(source, /F\.onReadOnlyChange\(function \(\) \{ syncButtons\(\); syncLines\(\); \}\)/);
  assert.match(source, /disabled: \(writes && readOnly\(\)\) \|\| /);
  for (const key of ['save', 'addLine']) {
    assert.match(source, new RegExp("buttonState\\(\\w+, 'action\\." + key + "', true\\);"), key);
  }
  for (const key of ['reload', 'refresh']) {
    assert.match(source, new RegExp("buttonState\\(\\w+, 'action\\." + key + "', false\\);"), key);
  }
  assert.match(source, /disabled: readOnly\(\),\n\s+title: readOnly\(\) \? T\('hint\.readOnly'\) : ''/);
  assert.match(source, /veer readonly off/);
});

test('QoS page has the device limit switch and shows its ports apart from the shapers', () => {
  assert.match(source, /pace_limits: paceInput\.checked/);
  assert.match(source, /paceInput\.checked = data\.pace_limits;/);
  assert.match(source, /enabledInput\.disabled = paceInput\.disabled = readOnly\(\) \|\| firstLoad;/);
  assert.match(source, /function entries\(\) \{ return statusRows\(false\); \}/);
  assert.equal(register.resources.find((resource) => resource.id === 'settings').schema.properties.pace_limits.type, 'boolean');
  // The page's own words, not the setting's name.
  const { messages } = pageFunctions('const messages = {', '// What the plugin accepts', ['messages']);
  for (const locale of Object.values(messages)) {
    Object.values(locale).forEach((text) => assert.doesNotMatch(text, /pace_limits/));
  }
});

test('QoS UI validates edge rates, duplicate/invalid interfaces, NaN counters and full i18n parity', () => {
  const { kbpsFromMbit, optionalInt, linesFromRows, sampleRates } = helpers();
  assert.equal(kbpsFromMbit('0.0004'), null);
  assert.equal(kbpsFromMbit('-0.0004'), null);
  assert.equal(kbpsFromMbit('-1'), null);
  assert.equal(kbpsFromMbit('Infinity'), null);
  assert.equal(optionalInt('', -64, 256), null);
  assert.equal(optionalInt('0', 0, 100), 0);
  assert.equal(optionalInt('101', 0, 100), undefined);
  assert.equal(optionalInt('1.5', 0, 100), undefined);

  const row = (fields) => Object.assign({ wan: '', interface: '', upload: '', download: '', link: 'auto', overhead: '', mpu: '', link_layer: '', ack_filter: 'auto' }, fields);
  assert.throws(() => linesFromRows([row({ interface: 'eth:0', upload: '10' })], T), /error\.interfaceInvalid/);
  assert.throws(() => linesFromRows([row({ interface: 'eth0', upload: '10' }), row({ interface: 'eth0', upload: '20' })], T), /error\.duplicateInterface/);
  assert.throws(() => linesFromRows(Array.from({ length: 9 }, (_, i) => row({ interface: 'eth' + i, upload: '10' })), T), /error\.maxLines/);

  // Non-numeric / NaN counter values must not poison rate calculations.
  const prev = { sampled_at_ms: 1000, interfaces: [{ interface: 'eth0', stats: { bytes: 0, drops: 0 } }] };
  const bad = { sampled_at_ms: 2000, interfaces: [{ interface: 'eth0', stats: { bytes: 'oops', drops: 0 } }] };
  assert.deepEqual(sampleRates(prev, bad), {});

  const { messages } = pageFunctions('const messages = {', '// What the plugin accepts', ['messages']);
  assert.deepEqual(Object.keys(messages).sort(), ['en-US', 'zh-CN']);
  assert.deepEqual(Object.keys(messages['zh-CN']).sort(), Object.keys(messages['en-US']).sort());
  const ph = (s) => [...String(s).matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]).sort().join(',');
  for (const [k, zh] of Object.entries(messages['zh-CN'])) {
    assert.equal(ph(messages['en-US'][k]), ph(zh), 'placeholder mismatch for ' + k);
  }
  assert.ok(manifest.compatibility.features.includes('control.read_only.v1'));
  assert.doesNotMatch(source, /sharesBody\.appendChild\(textNode\(/);
});
