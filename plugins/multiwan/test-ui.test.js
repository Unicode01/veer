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

test('Multi-WAN manifest pins UI hash, uses shared worker, v28 net.icmp.ping, v33/v34 IPv6, and new_flows', () => {
  const stored = source.replace(/\r\n/g, '\n');
  assert.equal(register.ui.sha256, crypto.createHash('sha256').update(stored, 'utf8').digest('hex'));
  assert.equal(register.ui.page, 'multiwan');
  assert.equal(manifest.kind, 'pipeline');
  assert.equal(manifest.stability, 'lab');
  assert.equal(manifest.control.worker, 'shared', 'shared worker suffices with host net.icmp.ping');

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

  // v28 net.icmp.ping permissions and dedicated icmp net_access rule (no remote_ports!)
  assert.ok(manifest.control.permissions.includes('net.icmp'));
  const icmpAccess = manifest.control.net_access.find((n) => (n.operations || []).includes('icmp'));
  assert.ok(icmpAccess, 'dedicated icmp net_access rule');
  assert.deepEqual(icmpAccess.operations, ['icmp']);
  assert.equal(icmpAccess.remote_ports, undefined, 'icmp net_access must not carry remote_ports');

  // v28 + v33/v34 features declared; no exec or accounting
  assert.ok(!manifest.control.permissions.includes('exec'));
  assert.ok(!manifest.compatibility.features.includes('dataplane.accounting.v1'));
  for (const feat of [
    'control.net_icmp.v1',
    'control.typed_services.v1',
    'control.read_only.v1',
    'dataplane.policy.v1',
    'dataplane.egress_targets.v1',
    'dataplane.egress_targets.ipv6_route.v1',
    'dataplane.egress_targets.ipv6_nptv6.v1',
    'dataplane.flow_evict.v1',
    'ui.capabilities.v1'
  ]) {
    assert.ok(manifest.compatibility.features.includes(feat), feat);
  }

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
  assert.ok(zh.length > 90);
});

test('Multi-WAN UI validates settings, WAN members (including IPv6 route/NPTv6), and IPv4/IPv6 policy rules', () => {
  const {
    validKey, validIpv4Cidr, validIpv6Cidr, validIpCidr, validNptv6Prefix, validMac, validIface, formatBytes,
    buildSettingsPayload, buildWanPayload, buildRulePayload
  } = pageFunctions(
    '// ---- pure helpers',
    '// ---- UI state & elements',
    ['validKey', 'validIpv4Cidr', 'validIpv6Cidr', 'validIpCidr', 'validNptv6Prefix', 'validMac', 'validIface', 'formatBytes', 'buildSettingsPayload', 'buildWanPayload', 'buildRulePayload']
  );

  assert.equal(validKey('wan1'), true);
  assert.equal(validKey('Bad Key'), false);
  assert.equal(validIpv4Cidr('10.0.0.0/8'), true);
  assert.equal(validIpv6Cidr('2001:db8:1::/64', 64), true);
  assert.equal(validIpv6Cidr('2001:db8:1::/80', 64), false);
  assert.equal(validIpCidr('2606:4700::/32'), true);
  assert.equal(validNptv6Prefix('auto'), false);
  assert.equal(validNptv6Prefix('2001:db8:aa00::/56'), true);
  assert.equal(validMac('aa:bb:cc:dd:ee:02'), true);
  assert.equal(validMac('ff:ff:ff:ff:ff:ff'), false);
  assert.equal(validIface('br-lan'), true);
  assert.equal(validIface('lo'), false);
  assert.equal(formatBytes(2048), '2.0 KiB');

  const st = buildSettingsPayload({
    enabled: true,
    lan_interfaces: 'br-lan, br-guest',
    ipv6_lan_prefix: '2001:db8:1::/64',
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
  assert.equal(st.ipv6_lan_prefix, '2001:db8:1::/64');
  assert.throws(() => buildSettingsPayload({ enabled: false, ipv6_lan_prefix: 'auto' }, T), /error\.ipv6Prefix/);
  for (const name of ['lo', 'a-name-of-16-char', 'br/lan']) {
    assert.throws(() => buildSettingsPayload({ enabled: true, lan_interfaces: 'br-lan, ' + name }, (key, params) => key + ' ' + (params && params.name)), new RegExp('error\\.lanName ' + name));
  }
  assert.throws(() => buildSettingsPayload({ enabled: true, lan_interfaces: 'a b c d e f g h i' }, T), /error\.lanCount/);

  const wan = buildWanPayload({
    key: 'wan2',
    name: 'ISP B',
    enabled: true,
    interface: 'eth1',
    wan_id: 'isp2',
    slot: '2',
    weight: '30',
    tier: '1',
    ipv6_mode: 'nptv6',
    ipv6_prefix: '',
    probe_mode: 'ping',
    probe_targets: '223.5.5.5, 2001:4860:4860::8888'
  }, T);
  assert.equal(wan.data.ipv6_mode, 'nptv6');
  assert.throws(() => buildWanPayload({ key: 'wan2', interface: 'eth1', wan_id: '', slot: '2', weight: '10', tier: '1', ipv6_mode: 'nptv6', ipv6_prefix: '', probe_mode: 'link' }, T), /error\.nptv6Source/);
  assert.throws(() => buildWanPayload({ key: 'wan2', interface: 'eth1', wan_id: 'isp2', slot: '2', weight: '10', tier: '1', ipv6_mode: 'nptv6', ipv6_prefix: 'auto', probe_mode: 'link' }, T), /error\.ipv6Prefix/);

  const rule6 = buildRulePayload({
    key: 'cf-v6',
    name: 'CF IPv6',
    enabled: true,
    priority: '50',
    match_type: 'dest_cidr',
    match_value: '2606:4700::/32',
    action: 'wan',
    target_wan: 'wan2',
    fallback: 'pool'
  }, T);
  assert.equal(rule6.data.match_value, '2606:4700::/32');
});

test('Multi-WAN UI locks write controls in read-only mode and handles visibility/pagehide cleanly', () => {
  assert.match(source, /function readOnly\(\) \{ return F\.readOnly === true; \}/);
  assert.match(source, /F\.onReadOnlyChange\(function \(\) \{ wansShape = ''; rulesShape = ''; syncButtons\(\); renderAll\(\); \}\)/);
  // A poll keeps the WAN rows only while their shape, language and read-only mode are unchanged.
  assert.match(source, /const shape = JSON\.stringify\(\[F\.locale \|\| '', readOnly\(\), rows\.map\(wanShape\)\]\);/);
  assert.match(source, /const shape = JSON\.stringify\(\[F\.locale \|\| '', readOnly\(\), ruleRecords\]\);/);
  assert.match(source, /btn\.disabled = \(writes && readOnly\(\)\) \|\| busy \|\| Boolean\(opts\.disabled\);/);
  assert.match(source, /veer readonly off/);
  assert.match(source, /const STATUS_REFRESH_MS = 5000;/);
  assert.match(source, /if \(document\.visibilityState === 'hidden'\) return;\n\s+if \(statusSkips > 0\) \{ statusSkips -= 1; return; \}\n\s+loadStatus\(\);/);
  // Failed reads back off to 10, 20, 40, then 60 s, with one error toast per outage.
  assert.match(source, /statusSkips = Math\.min\(11, Math\.pow\(2, statusFailures\) - 1\);/);
  assert.match(source, /if \(statusFailures === 1\) notifyError\(err\);/);
  assert.match(source, /addEventListener\('visibilitychange', function \(\) \{\n\s+if \(document\.visibilityState === 'visible'\) loadStatus\(\);/);
  assert.match(source, /addEventListener\('pagehide', function \(\) \{\n\s+window\.clearInterval\(statusTimer\);/);
  assert.match(source, /if \(statusInFlight\) return;/);
});

test('Multi-WAN element helper passes host options to F.h and sets the rest on the element', () => {
  const calls = [];
  const F = { classes: { input: 'veer-input' }, h: (tag, opts, children) => { calls.push({ tag, opts, children }); return { style: {} }; } };
  const start = source.indexOf('// ---- element helper');
  const end = source.indexOf('// ---- end element helper');
  assert.ok(start >= 0 && end > start);
  const h = new Function('F', source.slice(start, end) + '\nreturn h;')(F);
  const click = () => {};
  const input = h('input', { className: 'veer-input', type: 'checkbox', checked: true, value: undefined, attrs: { id: 'x' } });
  assert.deepEqual(calls[0].opts, { className: 'veer-input', attrs: { id: 'x' } });
  assert.equal(input.type, 'checkbox');
  assert.equal(input.checked, true);
  assert.equal('value' in input, false, 'undefined options stay unset');
  const button = h('button', { type: 'button', onclick: click, disabled: false }, ['x']);
  assert.equal(button.onclick, click);
  assert.equal(button.disabled, false);
  assert.deepEqual(calls[1].children, ['x']);
  const bar = h('div', { style: 'width:5%' });
  assert.equal(bar.style.cssText, 'width:5%');
  h('input', { type: 'number' });
  h('select', null, []);
  assert.deepEqual([calls[3].opts, calls[4].opts], [{ className: 'veer-input' }, { className: 'veer-input' }], 'form controls take the host input style');
  // Every element goes through the helper, so no option is silently dropped.
  assert.equal((source.match(/F\.h\(/g) || []).length, 2, 'only the helper (and its comment) call F.h');
});
