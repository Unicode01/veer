const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, 'ui', 'index.html'), 'utf8');
const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'plugin.json'), 'utf8'));

test('WAN page uses record pickers and a structured route editor', () => {
  assert.match(source, /F\.recordPicker/);
  assert.match(source, /F\.collectionEditor/);
  // A single WAN needs no picker, except to name a second one.
  assert.match(source, /wanProfileField\.hidden = keys === 0 \|\| keys === 1 && !profilePicker\.isNew\(\);/);
  assert.doesNotMatch(source, /Routes JSON/);
});

test('WAN page uses host button states for update and danger actions', () => {
  assert.match(source, /F\.setButtonState/);
  assert.match(source, /'action\.update'/);
  assert.match(source, /tone: 'danger'/);
});

test('manifest pins ui.sha256 and leaves read-only optional', () => {
  const normalized = source.replace(/\r\n/g, '\n');
  const digest = crypto.createHash('sha256').update(normalized, 'utf8').digest('hex');
  assert.equal(manifest.control.register.ui.sha256, digest);
  // Read-only support is optional: an older host has no read-only mode and
  // must still load the plugin, as after a rollback that keeps it.
  assert.ok(!manifest.compatibility.features.includes('control.read_only.v1'));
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
    /\brenderEffectiveList\(\s*'([^']+)'/g,
    /\btextNode\([^,]+,[^,]+,\s*'([^']+)'/g,
    /\bbindText\([^,]+,\s*'([^']+)'/g,
    /\bi18nStat\(\s*'([^']+)',\s*'([^']+)',\s*'([^']+)'/g,
  ]) {
    let m;
    while ((m = re.exec(source))) {
      for (let i = 1; i < m.length; i++) used.add(m[i]);
    }
  }
  const missing = [...used].filter((key) => !Object.hasOwn(messages['zh-CN'], key));
  assert.deepEqual(missing, []);
});

test('startup guard checks VeerPluginHost before reading notify/toast', () => {
  const guardIdx = source.indexOf('if (!F)');
  const notifyIdx = source.indexOf('const notify = F.notify;');
  assert.ok(guardIdx > 0 && notifyIdx > guardIdx, 'if (!F) must come before F.notify');
});

test('payload preserves driver fields, validates numbers/CIDRs, and teardown uses key only', () => {
  assert.match(source, /'handoff_mode', 'pipeline_interface', 'interface_preparation', 'rules', 'neighbors', 'ipv6_route_table', 'ipv6_rule_priority'/);
  assert.match(source, /wholeNumberInRange\(mtu, 1492, 576, 65535, 'error\.mtuRange'\)/);
  assert.match(source, /wholeNumberInRange\(metricV4, 0, 0, 2147483647, 'error\.metricRange'\)/);
  assert.match(source, /error\.localInterfaceInvalid/);
  assert.match(source, /error\.addressInvalid/);
  assert.match(source, /F\.action\('teardown', \{ key: key, wan_id: key, profile_key: key \}\)/);
  assert.match(source, /record\.data\.updated_at \|\| record\.updated_at \|\| ''/);
});

test('read-only guards, teardown availability, and error display without textBindings leaks', () => {
  assert.match(source, /function syncFormControls\(\)/);
  assert.match(source, /if \(readOnly\(\) \|\| pendingButton\) return;/);
  assert.match(source, /if \(!confirmed \|\| readOnly\(\) \|\| pendingButton\) return;/);
  assert.match(source, /removable: phase !== '' && phase !== 'deleted'/);
  assert.match(source, /function renderErrors\(data\)/);
  assert.match(source, /data\.cleanup_errors/);
  assert.match(source, /data\.link_delete_skip_reason/);
  const effectiveIdx = source.indexOf('function renderEffectiveList');
  const statusIdx = source.indexOf('function renderStatus');
  const dynamicSlice = source.slice(effectiveIdx, statusIdx);
  assert.doesNotMatch(dynamicSlice, /\btextNode\(/, 'dynamic render helpers must not push detached nodes into textBindings');
});
