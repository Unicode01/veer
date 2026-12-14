const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.join(__dirname, 'ui', 'index.html'), 'utf8');
const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'plugin.json'), 'utf8'));
const register = manifest.control.register;

function pageFunctions(from, to, names) {
  const start = source.indexOf(from);
  const end = source.indexOf(to, start);
  assert.ok(start >= 0 && end > start, 'markers ' + from + ' .. ' + to);
  return new Function(source.slice(start, end) + '\nreturn {' + names.join(', ') + '};')();
}

const T = (key) => key;

test('Multi-WAN manifest pins UI hash, declares new_flows without accounting, and respects read-only contract', () => {
  const stored = source.replace(/\r\n/g, '\n');
  assert.equal(register.ui.sha256, crypto.createHash('sha256').update(stored, 'utf8').digest('hex'));
  assert.equal(register.ui.page, 'multiwan');
  assert.equal(manifest.kind, 'pipeline');
  assert.equal(manifest.stability, 'lab');
  assert.equal(manifest.control.worker, 'dedicated');

  // Must preserve TC flow_cache via flow_cache: "new_flows" with NO accounting and NO reply hook
  assert.equal(register.pipeline_attach.length, 1);
  const hook = register.pipeline_attach[0];
  assert.equal(hook.id, 'mwan-steer');
  assert.equal(hook.direction, 'forward');
  assert.equal(hook.attach, 'ingress');
  assert.ok(hook.priority < 1000 && hook.priority < 150, 'runs at pre_forward before vpn_core steer (150)');
  assert.equal(hook.binding_required, true);
  assert.equal(hook.flow_cache, 'new_flows');
  assert.deepEqual(hook.policy, ['egress']);
  assert.equal(hook.packet_metadata, undefined);

  // Must NOT declare exec permission or accounting feature
  assert.ok(!manifest.control.permissions.includes('exec'));
  assert.ok(!manifest.compatibility.features.includes('dataplane.accounting.v1'));
  assert.ok(manifest.compatibility.features.includes('dataplane.policy.v1'));
  assert.ok(manifest.compatibility.features.includes('dataplane.egress_targets.v1'));
  assert.ok(manifest.compatibility.features.includes('dataplane.flow_evict.v1'));
  assert.ok(manifest.compatibility.features.includes('control.read_only.v1'));
  assert.ok(manifest.compatibility.features.includes('ui.capabilities.v1'));

  // All UI resources & actions match manifest definitions
  const actions = new Map(register.actions.map((a) => [a.id, a]));
  register.ui.actions.forEach((id) => assert.ok(actions.has(id), id));
  assert.equal(actions.get('status').runtime_update, 'runtime_query');
  assert.equal(actions.get('interfaces').runtime_update, 'runtime_query');
  assert.equal(actions.get('events').runtime_update, 'runtime_query');
  for (const writeId of ['apply', 'probe_now', 'force_state', 'evict_flows', 'reset_health']) {
    assert.equal(actions.get(writeId).runtime_update, 'runtime_apply', writeId);
  }
  register.ui.resources.forEach((entry) => {
    const resource = register.resources.find((r) => r.id === entry.resource);
    assert.ok(resource, entry.resource);
    entry.methods.forEach((m) => assert.ok(resource.methods.includes(m), entry.resource + ' ' + m));
  });
});

test('Multi-WAN UI keeps symmetric zh-CN and en-US message catalogs', () => {
  const { messages } = pageFunctions('const messages = {', '// ---- pure helpers', ['messages']);
  const zh = Object.keys(messages['zh-CN']).sort();
  const en = Object.keys(messages['en-US']).sort();
  assert.deepEqual(zh, en);
  assert.ok(zh.length > 80);
});

test('Multi-WAN UI validates settings, WAN members, and policy routing rules', () => {
  const {
    validKey, validIpv4Cidr, validMac, validIface, formatBytes,
    buildSettingsPayload, buildWanPayload, buildRulePayload
  } = pageFunctions(
    '// ---- pure helpers',
    '// ---- UI state & elements',
    ['validKey', 'validIpv4Cidr', 'validMac', 'validIface', 'formatBytes', 'buildSettingsPayload', 'buildWanPayload', 'buildRulePayload']
  );

  assert.equal(validKey('wan1'), true);
  assert.equal(validKey('Bad Key'), false);
  assert.equal(validIpv4Cidr('10.0.0.0/8'), true);
  assert.equal(validIpv4Cidr('192.168.1.99'), true);
  assert.equal(validIpv4Cidr('192.168.1.1/33'), false);
  assert.equal(validMac('aa:bb:cc:dd:ee:02'), true);
  assert.equal(validMac('ff:ff:ff:ff:ff:ff'), false);
  assert.equal(validMac('00:00:00:00:00:00'), false);
  assert.equal(validIface('br-lan'), true);
  assert.equal(validIface('lo'), false);
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(2048), '2.0 KiB');

  const st = buildSettingsPayload({
    enabled: true,
    lan_interfaces: 'br-lan, br-guest',
    sticky_mode: 'src_ip',
    sticky_seed: '0',
    fail_policy: 'fallback',
    evict_on_failover: true,
    evict_on_recovery: false,
    probe_interval_seconds: '15',
    probe_timeout_ms: '3000',
    probe_rise: '2',
    probe_fall: '3'
  }, T);
  assert.deepEqual(st.lan_interfaces, ['br-lan', 'br-guest']);
  assert.throws(() => buildSettingsPayload({ enabled: true, lan_interfaces: '' }, T), /error\.lanRequired/);
  assert.throws(() => buildSettingsPayload({ enabled: false, probe_interval_seconds: '2' }, T), /error\.probeParams/);

  const wan = buildWanPayload({
    key: 'wan1',
    name: 'ISP A',
    enabled: true,
    interface: 'eth0',
    slot: '1',
    weight: '30',
    tier: '1',
    probe_mode: 'ping',
    probe_targets: '223.5.5.5, 1.1.1.1'
  }, T);
  assert.equal(wan.key, 'wan1');
  assert.equal(wan.data.weight, 30);
  assert.deepEqual(wan.data.probe_targets, ['223.5.5.5', '1.1.1.1']);
  assert.throws(() => buildWanPayload({ key: 'wan1', interface: '', wan_id: '', slot: '1', weight: '10', tier: '1', probe_mode: 'link' }, T), /error\.ifaceOrWan/);
  assert.throws(() => buildWanPayload({ key: 'wan1', interface: 'eth0', slot: '17', weight: '10', tier: '1', probe_mode: 'link' }, T), /error\.slot/);
  assert.throws(() => buildWanPayload({ key: 'wan1', interface: 'eth0', slot: '1', weight: '10', tier: '1', probe_mode: 'ping', probe_targets: '' }, T), /error\.targets/);

  const rule = buildRulePayload({
    key: 'bank-rule',
    name: 'Bank Pin',
    enabled: true,
    priority: '50',
    match_type: 'mac',
    match_value: 'AA-BB-CC-DD-EE-02',
    action: 'wan',
    target_wan: 'wan1',
    fallback: 'blackhole'
  }, T);
  assert.equal(rule.data.match_value, 'aa:bb:cc:dd:ee:02');
  assert.equal(rule.data.target_wan, 'wan1');
  assert.throws(() => buildRulePayload({ key: 'r1', match_type: 'mac', match_value: 'ff:ff:ff:ff:ff:ff', action: 'direct' }, T), /error\.matchValue/);
  assert.throws(() => buildRulePayload({ key: 'r1', match_type: 'source_cidr', match_value: '192.168.1.5', action: 'wan', target_wan: '' }, T), /error\.targetWan/);
});

test('Multi-WAN UI locks write controls in read-only mode and handles visibility/pagehide cleanly', () => {
  assert.match(source, /function readOnly\(\) \{ return F\.readOnly === true; \}/);
  assert.match(source, /F\.onReadOnlyChange\(function \(\) \{ syncButtons\(\); renderAll\(\); \}\)/);
  assert.match(source, /btn\.disabled = \(writes && readOnly\(\)\) \|\| busy \|\| Boolean\(opts\.disabled\);/);
  assert.match(source, /veer readonly off/);
  assert.match(source, /const STATUS_REFRESH_MS = 5000;/);
  assert.match(source, /if \(document\.visibilityState !== 'hidden'\) loadStatus\(\);/);
  assert.match(source, /addEventListener\('visibilitychange', function \(\) \{\n\s+if \(document\.visibilityState === 'visible'\) loadStatus\(\);/);
  assert.match(source, /addEventListener\('pagehide', function \(\) \{\n\s+window\.clearInterval\(statusTimer\);/);
  assert.match(source, /if \(statusInFlight\) return;/);
});
