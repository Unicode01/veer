const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, 'ui', 'index.html'), 'utf8');
const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'plugin.json'), 'utf8'));

test('manifest declares read-only capability and native control', () => {
  assert.ok(manifest.compatibility.features.includes('control.native.v1'));
  assert.ok(manifest.compatibility.features.includes('control.read_only.v1'));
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
    /\btextNode\([^,]+,[^,]+,\s*'([^']+)'/g,
    /\bbindText\([^,]+,\s*'([^']+)'/g,
    /\bbindAttr\([^,]+,[^,]+,\s*'([^']+)'/g,
  ]) {
    let m;
    while ((m = re.exec(source))) {
      for (let i = 1; i < m.length; i++) used.add(m[i]);
    }
  }
  const missing = [...used].filter((key) => !Object.hasOwn(messages['zh-CN'], key));
  assert.deepEqual(missing, []);
});

test('startup guard, hex validation, read-only locks and no textBindings leak', () => {
  const guardIdx = source.indexOf('if (!F)');
  const notifyIdx = source.indexOf('F.notify || F.toast');
  assert.ok(guardIdx > 0 && notifyIdx > guardIdx, 'if (!F) must come before F.notify || F.toast');
  assert.doesNotMatch(source, /\bGoja\b/);
  assert.match(source, /if \(readOnly\(\)\) return;/);
  assert.match(source, /if \(!confirmed \|\| readOnly\(\)\) return;/);
  assert.match(source, /\[nameInput, keyInput, valueInput\]\.forEach/);
  assert.match(source, /\^\[0-9a-f\]\{8\}\$/);
  assert.match(source, /\^\[0-9a-f\]\{16\}\$/);
  const renderIdx = source.indexOf('function renderRecords');
  const loadIdx = source.indexOf('async function loadRecords');
  const dynamicSlice = source.slice(renderIdx, loadIdx);
  assert.doesNotMatch(dynamicSlice, /\bi18nButton\(/, 'renderRecords must not leak row delete buttons into textBindings');
});
