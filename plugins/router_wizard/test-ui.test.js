const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, 'ui', 'index.html'), 'utf8');
const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'plugin.json'), 'utf8'));

test('router wizard page uses host button states for update and danger actions', () => {
  assert.match(source, /F\.setButtonState/);
  assert.match(source, /'action\.update'/);
  assert.match(source, /tone: 'danger'/);
});

test('the page writes the stored config only through an apply', () => {
  const body = source.match(/async function applyRouter\(button\) \{([\s\S]*?)\n      \}/);
  assert.ok(body, 'applyRouter function should exist');
  assert.match(body[1], /F\.action\('apply_router'/);
  // The stored config is what a failed apply goes back to.
  assert.doesNotMatch(source, /F\.data\.(upsert|update|create|put)/);
});

test('refusals and warnings of the plugin have a text on the page', () => {
  const plugin = fs.readFileSync(path.join(__dirname, 'src', 'lib.rs'), 'utf8');
  const codes = [...plugin.matchAll(/\badd\("(\w+)"/g)].map((m) => m[1]);
  assert.ok(codes.length >= 5);
  for (const code of codes) assert.ok(source.includes(`'warning.${code}': `), `no text for the warning ${code}`);
  const refusals = [...source.matchAll(/\['([^']+)', 'error\.\w+'\]/g)].map((m) => m[1]);
  assert.equal(refusals.length, 5);
  for (const text of refusals) assert.ok(plugin.includes(text), `the plugin never says: ${text}`);
  assert.ok(plugin.includes('network interface {interface} does not exist on this host'));
});

test('router wizard renders recovery steps without a raw status dump', () => {
  assert.match(source, /lastStatus\.steps/);
  assert.match(source, /lastStatus\.rollback_steps/);
  assert.match(source, /lastStatus\.restore_steps/);
  assert.match(source, /lastStatus\.restore_rollback_steps/);
  assert.match(source, /appendStepGroup/);
  assert.doesNotMatch(source, /JSON\.stringify\(value \|\| \{\}, null, 2\)/);
  assert.doesNotMatch(source, /json\.raw/);
});

test('manifest declares read-only capability and config password secret_fields', () => {
  assert.ok(manifest.compatibility.features.includes('control.read_only.v1'));
  const configRes = manifest.control.register.resources.find((r) => r.id === 'config');
  assert.ok(configRes && configRes.secret_fields.includes('password') && configRes.secret_fields.includes('pppoe_password'));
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
    /\bcontrolField\(\s*'([^']+)'/g,
    /\bcheckboxField\(\s*'([^']+)'/g,
    /\bsection\(\s*'([^']+)'/g,
    /\btextNode\([^,]+,[^,]+,\s*'([^']+)'/g,
    /\bbindText\([^,]+,\s*'([^']+)'/g,
  ]) {
    let m;
    while ((m = re.exec(source))) {
      for (let i = 1; i < m.length; i++) used.add(m[i]);
    }
  }
  const missing = [...used].filter((key) => !Object.hasOwn(messages['zh-CN'], key));
  assert.deepEqual(missing, []);
});

test('startup guard, read-only form locks, live refresh, validation and error banner', () => {
  const guardIdx = source.indexOf('if (!F)');
  const notifyIdx = source.indexOf('const notify = F.notify;');
  assert.ok(guardIdx > 0 && notifyIdx > guardIdx, 'if (!F) must come before F.notify');
  assert.match(source, /function syncFormControls\(\)/);
  assert.match(source, /if \(readOnly\(\) \|\| pendingButton\) return;/);
  assert.match(source, /if \(!confirmed \|\| readOnly\(\) \|\| pendingButton\) return;/);
  assert.match(source, /F\.action\('refresh_status', \{\}\)/);
  assert.match(source, /F\.action\('teardown_router', \{\}\)/);
  assert.match(source, /function parseLanMtu\(\)/);
  assert.match(source, /router-error-banner/);
});
