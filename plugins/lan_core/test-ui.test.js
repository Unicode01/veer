const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.join(__dirname, 'ui', 'index.html'), 'utf8');
const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'plugin.json'), 'utf8'));
const register = manifest.control.register;

// Evaluates the part of the page between two markers after `prelude`, with
// `scope` in reach, and returns `names`.
function pageFunctions(from, to, names, scope, prelude) {
  const start = source.indexOf(from);
  const end = source.indexOf(to, start);
  assert.ok(start >= 0 && end > start, 'markers ' + from + ' .. ' + to);
  const keys = Object.keys(scope || {});
  return new Function(...keys, (prelude || '') + source.slice(start, end) + '\nreturn {' + names.join(', ') + '};')(...keys.map((key) => scope[key]));
}

test('LAN page hides single-choice profile and WAN pickers', () => {
  assert.match(source, /F\.recordPicker/);
  // A single LAN needs no picker, except to name a second one.
  assert.match(source, /lanProfileField\.hidden = keys === 0 \|\| keys === 1 && !lanPicker\.isNew\(\);/);
  assert.match(source, /wanReferenceField\.hidden = wanPicker\.keys\(\)\.length <= 1/);
});

test('LAN traffic card shows the member port total, not the bridge device', () => {
  assert.match(source, /total: trafficLinkView\(\{\s+name: '\/total\/' \+ totalPorts\.join\('\/'\),\s+statistics: data\.total\.statistics/);
  assert.match(source, /const totalStats = trafficView\.total;/);
  assert.doesNotMatch(source, /trafficView\.bridge|trafficLinkView\(data\.bridge/);
});

test('LAN page uses host button states for update and danger actions', () => {
  assert.match(source, /F\.setButtonState/);
  assert.match(source, /'action\.update'/);
  assert.match(source, /tone: 'danger'/);
});

test('LAN manifest pins the page by its hash and offers dns_local_status as a query', () => {
  // The hash is of the file as stored: LF line endings.
  assert.equal(register.ui.sha256, crypto.createHash('sha256').update(source.replace(/\r\n/g, '\n'), 'utf8').digest('hex'));
  const action = register.actions.find((item) => item.id === 'dns_local_status');
  assert.equal(action.runtime_update, 'runtime_query');
  assert.ok(action.max_payload_bytes <= 2048);
  assert.ok(register.ui.actions.includes('dns_local_status'));
  assert.ok(register.services.find((service) => service.id === 'lan.adapter').actions.includes('dns_local_status'));
  assert.deepEqual(manifest.control.resource_access.find((entry) => entry.plugin === 'dns_core'), { plugin: 'dns_core', resource: 'status', methods: ['get'] });
  // dns_core is not in the stable bundle: no dependency may require it.
  assert.ok(!(manifest.dependencies || []).some((dependency) => dependency.id === 'dns_core' && dependency.optional !== true));
});

test('LAN page offers this router as DNS only where DNS Core serves the bridge', () => {
  assert.match(source, /\['local', 'value\.dnsLocal'\]/);
  assert.match(source, /'value\.dnsLocal': '本机 DNS（dns_core）'/);
  assert.match(source, /'value\.dnsLocal': 'This router \(dns_core\)'/);
  // A stored local profile keeps the option.
  assert.match(source, /dnsLocalOption\.disabled = !!problem && storedDNSMode !== 'local';/);
  // Asked when the form opens and, debounced, when the bridge changes.
  assert.match(source, /bridge\.addEventListener\('input', function \(\) \{ scheduleDNSLocalCheck\(false\); \}\);/);
  assert.match(source, /F\.action\('dns_local_status', \{ bridges: wanted \}\)/);
  // The backup switch goes out only in local mode.
  assert.match(source, /if \(out\.dns_mode === 'local'\) out\.dns_local_backup = dnsLocalBackup\.checked;/);
  for (const locale of ['zh-CN', 'en-US']) {
    const block = source.slice(source.indexOf("'" + locale + "': {"));
    for (const key of ['not_installed', 'disabled', 'not_listed', 'port', 'not_bound', 'other']) {
      assert.match(block, new RegExp("'dnsLocal\\.code\\." + key + "': '"), locale + ' ' + key);
    }
    for (const key of ['active', 'pending', 'fallback']) assert.match(block, new RegExp("'dnsLocal\\.state\\." + key + "': '"), locale + ' ' + key);
  }
});

test('LAN page names why local DNS is unavailable from the plugin answer', () => {
  const messages = { 'dnsLocal.code.not_listed': 'not listed {{bridge}}', 'dnsLocal.code.not_bound': 'not bound {{bridge}} ({{reason}})', 'dnsLocal.code.other': 'other {{reason}}' };
  const T = (key, params) => String(messages[key] || key).replace(/\{\{(\w+)\}\}/g, (_, name) => params[name]);
  const fns = pageFunctions('      function dnsLocalProblem(name) {', '      function formBridge() {', ['dnsLocalProblem', 'dnsLocalHint', 'answer'], { T },
    'let dnsLocalAnswer = null;\nfunction answer(value) { dnsLocalAnswer = value; }\n');
  const evaluate = (value, name) => {
    fns.answer(value);
    const problem = fns.dnsLocalProblem(name);
    return problem && fns.dnsLocalHint(problem, name);
  };
  // Nothing known: no problem to report.
  assert.equal(evaluate(null, 'br-lan'), null);
  assert.equal(evaluate({ bridges: {} }, 'br-lan'), null);
  assert.equal(evaluate({ bridges: { 'br-lan': { available: true } } }, 'br-lan'), null);
  assert.equal(evaluate({ bridges: { 'br-lan': { available: false, code: 'not_listed' } } }, 'br-lan'), 'not listed br-lan');
  assert.equal(evaluate({ bridges: { 'br-lan': { available: false, code: 'not_bound', reason: 'busy' } } }, 'br-lan'), 'not bound br-lan (busy)');
  assert.equal(evaluate({ bridges: { 'br-lan': { available: false, code: 'new_code', reason: 'why' } } }, 'br-lan'), 'other why');
});

test('LAN UI maintains full zh-CN/en-US parity and guards startup, read-only, ICMP default, dhcpv4_cidr and leaks', () => {
  const { messages } = pageFunctions('      const messages = {', '      const textBindings =', ['messages']);
  assert.deepEqual(Object.keys(messages).sort(), ['en-US', 'zh-CN']);
  assert.deepEqual(Object.keys(messages['zh-CN']).sort(), Object.keys(messages['en-US']).sort());
  const ph = (s) => [...String(s).matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]).sort().join(',');
  for (const [k, zh] of Object.entries(messages['zh-CN'])) {
    assert.equal(ph(messages['en-US'][k]), ph(zh), 'placeholder mismatch for ' + k);
  }
  // Read-only support is optional: an older host has no read-only mode and
  // must still load the plugin, as after a rollback that keeps it.
  assert.ok(!manifest.compatibility.features.includes('control.read_only.v1'));
  // VeerPluginHost null check must precede F.notify dereference.
  assert.ok(source.indexOf('if (!F)') < source.indexOf('const notify = F.notify;'));
  assert.match(source, /protocolICMP\.checked = true;/);
  // DHCPv4 follows the addresses in the plugin, unless its network was chosen
  // apart from them, which the page does not show.
  assert.doesNotMatch(source, /dhcpv4_cidr:/);
  assert.match(source, /await F\.action\('teardown', \{ key: lanKey, lan_id: lanKey \}\)/);
  assert.doesNotMatch(source, /textNode\('span', \{ className: 'lan-effective-label' \}/);
});
