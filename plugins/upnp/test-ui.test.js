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

test('UPnP manifest pins the page by its hash and declares dedicated worker & core plans', () => {
  const stored = source.replace(/\r\n/g, '\n');
  assert.equal(register.ui.sha256, crypto.createHash('sha256').update(stored, 'utf8').digest('hex'));
  assert.equal(register.ui.page, 'upnp');
  assert.equal(manifest.stability, 'lab');
  assert.equal(manifest.control.worker, 'dedicated');
  assert.ok(manifest.compatibility.features.includes('plans.core.v1'));
  assert.ok(manifest.compatibility.features.includes('control.read_only.v1'));
  assert.ok(register.resources.some((r) => r.id === 'forward_rule_plans'));
  const roSub = register.subscriptions.find((s) => s.topic === 'readonly.changed');
  assert.ok(roSub, 'readonly.changed subscription must be declared');
  assert.equal(roSub.handler, 'onReadOnlyChange');
  assert.deepEqual(roSub.when, { feature: 'control.read_only_events.v1' });

  assert.deepEqual(register.ui.actions, ['status', 'interfaces', 'revoke_mapping', 'clear_mappings']);
  const actions = new Map(register.actions.map((a) => [a.id, a]));
  assert.equal(actions.get('status').runtime_update, 'runtime_query');
  assert.equal(actions.get('interfaces').runtime_update, 'runtime_query');
  assert.equal(actions.get('revoke_mapping').runtime_update, 'runtime_apply');
  assert.equal(actions.get('clear_mappings').runtime_update, 'runtime_apply');

  register.ui.resources.forEach((entry) => {
    const resource = register.resources.find((r) => r.id === entry.resource);
    assert.ok(resource, entry.resource);
    entry.methods.forEach((m) => assert.ok(resource.methods.includes(m), entry.resource + ' ' + m));
  });
});

test('UPnP page keeps identical zh-CN and en-US message keys', () => {
  const { messages } = pageFunctions('const messages = {', '// ---- pure helpers', ['messages']);
  assert.deepEqual(Object.keys(messages['zh-CN']).sort(), Object.keys(messages['en-US']).sort());
});

test('UPnP page validates port ranges, CIDRs, lease limits and formats lease duration', () => {
  const { validPortRange, validIpv4Cidr, formatLease, buildSettingsPayload } = pageFunctions(
    '// ---- pure helpers',
    '// ---- UI state & elements',
    ['validPortRange', 'validIpv4Cidr', 'formatLease', 'buildSettingsPayload']
  );

  assert.equal(validPortRange('1024-65535'), true);
  assert.equal(validPortRange('8080'), true);
  assert.equal(validPortRange('0-100'), false);
  assert.equal(validPortRange('9000-8000'), false);

  assert.equal(validIpv4Cidr('192.168.1.0/24'), true);
  assert.equal(validIpv4Cidr('10.0.0.5'), true);
  assert.equal(validIpv4Cidr('192.168.1.0/33'), false);
  assert.equal(validIpv4Cidr('300.1.1.1/24'), false);

  assert.equal(formatLease({ permanent: true }, 'Permanent'), 'Permanent');
  assert.equal(formatLease({ permanent: false, remaining_seconds: 45 }, 'Permanent'), '45s');
  assert.equal(formatLease({ permanent: false, remaining_seconds: 125 }, 'Permanent'), '2m 5s');
  assert.equal(formatLease({ permanent: false, remaining_seconds: 3665 }, 'Permanent'), '1h 1m');

  const ok = buildSettingsPayload({
    enabled: true,
    lan_interfaces: 'br-lan, br-guest',
    http_port: '49152',
    allowed_client_cidrs: '192.168.1.0/24',
    allowed_external_ports: '1024-65535',
    allowed_internal_ports: '1024-65535',
    max_mappings: '64',
    default_lease_seconds: '3600',
    max_lease_seconds: '86400',
    notify_interval_seconds: '900'
  }, T);
  assert.deepEqual(ok.lan_interfaces, ['br-lan', 'br-guest']);
  assert.equal(ok.secure_mode, true);

  assert.throws(() => buildSettingsPayload({ enabled: true, lan_interfaces: '' }, T), /error\.lanRequired/);
  assert.throws(() => buildSettingsPayload({ enabled: false, http_port: '80', allowed_external_ports: '1024-65535', allowed_internal_ports: '1024-65535' }, T), /error\.httpPort/);
  assert.throws(() => buildSettingsPayload({ enabled: false, default_lease_seconds: '7200', max_lease_seconds: '3600', allowed_external_ports: '1024-65535', allowed_internal_ports: '1024-65535' }, T), /error\.leaseRange/);
  assert.throws(() => buildSettingsPayload({ enabled: false, allowed_external_ports: 'bad', allowed_internal_ports: '1024-65535' }, T), /error\.portRanges/);
});

test('UPnP page locks write buttons in read-only mode and refreshes only when visible', () => {
  assert.match(source, /function readOnly\(\) \{ return F\.readOnly === true; \}/);
  assert.match(source, /F\.onReadOnlyChange\(function \(\) \{ syncButtons\(\); renderAll\(\); \}\)/);
  assert.match(source, /buttonState\(saveBtn, 'action\.save', true\);/);
  assert.match(source, /buttonState\(clearAllBtn, 'action\.clearAll', true,/);
  assert.match(source, /buttonState\(refreshBtn, 'action\.refresh', false\);/);
  assert.match(source, /veer readonly off/);
  assert.match(source, /const STATUS_REFRESH_MS = 5000;/);
  assert.match(source, /if \(document\.visibilityState !== 'hidden'\) loadStatus\(\);/);
  assert.match(source, /addEventListener\('pagehide', function \(\) \{\n\s+window\.clearInterval\(statusTimer\);/);
});
