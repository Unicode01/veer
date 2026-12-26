const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, 'ui', 'index.html'), 'utf8');
const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'plugin.json'), 'utf8'));

test('PPPoE page locks configuration while a session is active and shows traffic as stats', () => {
  assert.match(source, /const action = active \|\| redialing \? 'disconnect' : 'dial'/);
  assert.match(source, /setConfigurationLocked\(active \|\| redialing \|\| pending\)/);
  assert.match(source, /stats\.push\(\.\.\.trafficStats\(data\)\)/);
  assert.doesNotMatch(source, /'traffic\.title'/);
  assert.doesNotMatch(source, /const trafficBody/);
});

test('PPPoE page defaults keepalive to a 10 s echo, 3 misses, no grace, adaptive', () => {
  assert.match(source, /const keepalive = input\('10000'/);
  assert.match(source, /const keepaliveFailures = input\('3'/);
  assert.match(source, /let keepaliveFailureGraceMs = 0;/);
  assert.match(source, /keepalive_adaptive: keepaliveAdaptive/);
  // Profiles stored by earlier pages all carry the hidden 60000 grace.
  assert.match(source, /data\.keepalive_failure_grace_ms === 60000 \? 0/);
  assert.match(source, /'peer_terminated'\]\.includes\(sessionPhase\)/);
});

test('manifest leaves read-only optional and redacts the password', () => {
  // Read-only support is optional: an older host has no read-only mode and
  // must still load the plugin, as after a rollback that keeps it.
  assert.ok(!manifest.compatibility.features.includes('control.read_only.v1'));
  // Older hosts refuse an action field they do not know, so debug_stats
  // carries read_only only where the host has read-only mode.
  const debug = manifest.control.register.actions.filter((a) => a.id === 'debug_stats');
  assert.deepEqual(debug.map((a) => [a.read_only, a.when]), [
    ['plugin', { feature: 'control.read_only.v1' }],
    [undefined, { not_feature: 'control.read_only.v1' }],
  ]);
  const { read_only: _ro, when: _w1, ...withMode } = debug[0];
  const { when: _w2, ...without } = debug[1];
  assert.deepEqual(withMode, without);
  for (const action of manifest.control.register.actions) {
    if (action.read_only !== undefined) assert.equal(action.when?.feature, 'control.read_only.v1', action.id);
  }
  const profiles = manifest.control.register.resources.find((r) => r.id === 'profiles');
  assert.ok(profiles && profiles.secret_fields.includes('password'));
});

test('zh-CN and en-US message catalogs are complete and symmetric', () => {
  const match = source.match(/const messages = (\{[\s\S]*?\n      \});/);
  assert.ok(match, 'messages object not found');
  const messages = vm.runInNewContext(`(${match[1]})`);
  const zhKeys = Object.keys(messages['zh-CN']).sort();
  const enKeys = Object.keys(messages['en-US']).sort();
  assert.deepEqual(zhKeys, enKeys);
  for (const key of zhKeys) {
    assert.ok(messages['zh-CN'][key].trim().length > 0, `empty zh-CN key: ${key}`);
    assert.ok(messages['en-US'][key].trim().length > 0, `empty en-US key: ${key}`);
  }
  const used = new Set();
  for (const re of [
    /\bT\(\s*'([^']+)'/g,
    /\bi18nButton\(\s*'([^']+)'/g,
    /\bsetStatus\(\s*'([^']+)'/g,
    /\bfield\(\s*'([^']+)'/g,
    /\btoggleField\(\s*'([^']+)'/g,
    /\btextNode\([^,]+,[^,]+,\s*'([^']+)'/g,
    /\bbindText\([^,]+,\s*'([^']+)'/g,
    /\bsection\(\s*'([^']+)',\s*'([^']+)'/g,
  ]) {
    let m;
    while ((m = re.exec(source))) {
      for (let i = 1; i < m.length; i++) used.add(m[i]);
    }
  }
  const missing = [...used].filter((key) => !key.endsWith('.') && !Object.hasOwn(messages['zh-CN'], key));
  assert.deepEqual(missing, []);
  for (const state of ['online', 'degraded', 'redialing', 'offline', 'unknown', 'error']) {
    assert.ok(Object.hasOwn(messages['zh-CN'], 'runtime.' + state));
  }
});

test('startup guard, read-only locks, MAC lock, credential hygiene and validation', () => {
  const guardIdx = source.indexOf('if (!F)');
  const notifyIdx = source.indexOf('const notify = F.notify;');
  assert.ok(guardIdx > 0 && notifyIdx > guardIdx, 'if (!F) must come before F.notify');
  assert.match(source, /macAddress\.disabled = configurationLocked \|\| readOnly\(\) \|\| macMode\.value !== 'manual'/);
  assert.match(source, /if \(readOnly\(\) \|\| pendingAction\) return;/);
  assert.match(source, /if \(!confirmed \|\| readOnly\(\) \|\| pendingAction\) return;/);
  assert.match(source, /password\.value && password\.value !== '__redacted__'/);
  assert.match(source, /wholeNumberInRange\(tunnelMTU, 1492, 576, 1492, 'error\.tunnelMtuRange'\)/);
  assert.match(source, /p = \{ profile_key: activeProfileKey \|\| requireProfileKey\(\), send_padt: true \}/);
  assert.match(source, /pppoe-error-banner/);
});
