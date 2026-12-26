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

test('DDNS manifest pins the page by its hash and grants only what the page uses', () => {
  const stored = source.replace(/\r\n/g, '\n');
  assert.equal(register.ui.sha256, crypto.createHash('sha256').update(stored, 'utf8').digest('hex'));
  assert.equal(register.ui.page, 'ddns');
  assert.equal(manifest.stability, 'lab');
  assert.equal(manifest.control.worker, 'shared');
  assert.deepEqual(register.ui.actions, ['set_credentials', 'delete_profile', 'trigger_update', 'test_profile', 'status', 'interfaces']);

  const actions = new Map(register.actions.map((a) => [a.id, a]));
  register.ui.actions.forEach((id) => assert.ok(actions.has(id), id));
  assert.equal(actions.get('test_profile').runtime_update, 'runtime_query');
  assert.equal(actions.get('status').runtime_update, 'runtime_query');
  assert.equal(actions.get('interfaces').runtime_update, 'runtime_query');
  assert.equal(actions.get('set_credentials').runtime_update, 'runtime_apply');
  assert.equal(actions.get('delete_profile').runtime_update, 'runtime_apply');
  assert.equal(actions.get('trigger_update').runtime_update, 'runtime_apply');

  register.ui.resources.forEach((entry) => {
    const resource = register.resources.find((r) => r.id === entry.resource);
    assert.ok(resource, entry.resource);
    entry.methods.forEach((m) => assert.ok(resource.methods.includes(m), entry.resource + ' ' + m));
  });
  assert.ok(manifest.control.permissions.includes('secret'));
  assert.ok(manifest.control.permissions.includes('net.http'));
  assert.ok(manifest.control.permissions.includes('ui'));
  assert.ok(manifest.compatibility.features.includes('control.read_only.v1'));
  assert.ok(manifest.compatibility.features.includes('ui.capabilities.v1'));
});

test('DDNS page messages keep identical keys in zh-CN and en-US', () => {
  const { messages } = pageFunctions('const messages = {', '// ---- pure helpers', ['messages']);
  const zh = Object.keys(messages['zh-CN']).sort();
  const en = Object.keys(messages['en-US']).sort();
  assert.deepEqual(zh, en);
  assert.ok(zh.length > 50);
});

test('DDNS page derives stable keys and validates profile and credential forms', () => {
  const { profileKey, buildProfilePayload, buildCredentialPayload, PROVIDERS } = pageFunctions(
    '// ---- pure helpers',
    '// ---- UI state & elements',
    ['profileKey', 'buildProfilePayload', 'buildCredentialPayload', 'PROVIDERS']
  );
  assert.deepEqual(PROVIDERS, ['cloudflare', 'aliyun', 'dnspod', 'huaweicloud', 'webhook']);
  assert.equal(profileKey('Home CF'), 'home-cf');
  assert.match(profileKey('家里宽带'), /^ddns-[0-9a-f]{8}$/);
  assert.equal(profileKey('home', (k) => k === 'home'), 'home-2');
  // The plugin refuses a key that ends in '-', wherever a long name is cut.
  assert.equal(profileKey('Branch office router second floor, main uplink A - telecom'), 'branch-office-router-second-floor-main-uplink-a');
  assert.equal(profileKey('a'.repeat(47) + ' b'), 'a'.repeat(47));

  const cf = buildProfilePayload({
    name: 'Home',
    provider: 'cloudflare',
    domain: 'home.example.com.',
    source_mode: 'wan',
    wan_id: 'default',
    ip_version: 'both',
    ttl: '1',
    proxied: true,
    interval_seconds: '300'
  }, T);
  assert.equal(cf.domain, 'home.example.com');
  assert.equal(cf.ttl, 1);
  assert.equal(cf.proxied, true);

  assert.throws(() => buildProfilePayload({ name: '', provider: 'cloudflare', domain: 'a.com' }, T), /error\.nameRequired/);
  assert.throws(() => buildProfilePayload({ name: 'x', provider: 'aliyun', domain: 'invalid' }, T), /error\.domainRequired/);
  assert.throws(() => buildProfilePayload({ name: 'x', provider: 'aliyun', domain: 'a.com', source_mode: 'interface', interface: '' }, T), /error\.interfaceRequired/);
  assert.throws(() => buildProfilePayload({ name: 'x', provider: 'aliyun', domain: 'a.com', ttl: '1' }, T), /error\.ttlRange/);
  assert.throws(() => buildProfilePayload({ name: 'x', provider: 'cloudflare', domain: 'a.com', interval_seconds: '10' }, T), /error\.intervalRange/);

  assert.deepEqual(buildCredentialPayload('k1', 'cloudflare', { api_token: 'tok' }, T), { key: 'k1', provider: 'cloudflare', api_token: 'tok' });
  assert.throws(() => buildCredentialPayload('k1', 'aliyun', { access_key_id: 'id', access_key_secret: '' }, T), /error\.credsRequired/);
  assert.deepEqual(buildCredentialPayload('k1', 'dnspod', { login_token: '1,abc' }, T), { key: 'k1', provider: 'dnspod', login_token: '1,abc' });
});

test('DDNS page offers the providers of the profile schema, each with a name', () => {
  const { PROVIDERS } = pageFunctions('// ---- pure helpers', '// ---- UI state & elements', ['PROVIDERS']);
  const { messages } = pageFunctions('const messages = {', '// ---- pure helpers', ['messages']);
  const profiles = register.resources.find((r) => r.id === 'profiles');
  assert.deepEqual(PROVIDERS, profiles.schema.properties.provider.enum);
  for (const locale of ['zh-CN', 'en-US']) PROVIDERS.forEach((id) => assert.ok(messages[locale]['provider.' + id], locale + ' ' + id));
});

test('DDNS page builds Huawei Cloud profiles and credentials', () => {
  const { buildProfilePayload, buildCredentialPayload } = pageFunctions('// ---- pure helpers', '// ---- UI state & elements', ['buildProfilePayload', 'buildCredentialPayload']);
  const form = { name: 'HW', provider: 'huaweicloud', domain: 'example.com', record: 'home', ip_version: 'both', ttl: '', zone_id: ' 2c9eb155587194ec01587224c9f90149 ', proxied: true, line: '默认' };
  const data = buildProfilePayload(form, T);
  assert.equal(data.ttl, 300);
  assert.equal(data.zone_id, '2c9eb155587194ec01587224c9f90149');
  assert.equal(data.proxied, false);
  assert.ok(!('line' in data));
  assert.throws(() => buildProfilePayload({ ...form, ttl: '1' }, T), /error\.ttlRange/);
  // Only the providers with zone IDs store one.
  assert.ok(!('zone_id' in buildProfilePayload({ ...form, provider: 'aliyun' }, T)));

  assert.deepEqual(buildCredentialPayload('k1', 'huaweicloud', { huawei_access_key: ' AK ', huawei_secret_key: 'SK', access_key_id: 'other' }, T), { key: 'k1', provider: 'huaweicloud', huawei_access_key: 'AK', huawei_secret_key: 'SK' });
  assert.throws(() => buildCredentialPayload('k1', 'huaweicloud', { huawei_access_key: 'AK' }, T), /error\.credsRequired/);
});

test('DDNS page starts from a TTL the free plans of a provider accept', () => {
  const { defaultTtl, buildProfilePayload, PROVIDERS } = pageFunctions('// ---- pure helpers', '// ---- UI state & elements', ['defaultTtl', 'buildProfilePayload', 'PROVIDERS']);
  const ttls = Object.fromEntries(PROVIDERS.map((provider) => [provider, buildProfilePayload({ name: 'x', provider, domain: 'example.com', ttl: '', webhook_url: 'https://hook.example/' }, T).ttl]));
  assert.deepEqual(ttls, { cloudflare: 1, aliyun: 600, dnspod: 600, huaweicloud: 300, webhook: 300 });
  PROVIDERS.forEach((provider) => assert.equal(Number(defaultTtl(provider)), ttls[provider]));
  // Paid plans take less.
  assert.equal(buildProfilePayload({ name: 'x', provider: 'aliyun', domain: 'example.com', ttl: '60' }, T).ttl, 60);
});

test('DDNS page keeps the request headers of a webhook profile and of no other', () => {
  const { buildProfilePayload } = pageFunctions('// ---- pure helpers', '// ---- UI state & elements', ['buildProfilePayload']);
  const form = { name: 'x', domain: 'example.com', webhook_url: 'https://hook.example/', webhook_headers: { 'X-Zone': 'home' } };
  assert.deepEqual(buildProfilePayload({ ...form, provider: 'webhook' }, T).webhook_headers, { 'X-Zone': 'home' });
  assert.ok(!('webhook_headers' in buildProfilePayload({ ...form, provider: 'aliyun' }, T)));
  assert.ok(!('webhook_headers' in buildProfilePayload({ ...form, provider: 'webhook', webhook_headers: null }, T)));
});

test('DDNS page has a name for everything that starts an update', () => {
  const { messages } = pageFunctions('const messages = {', '// ---- pure helpers', ['messages']);
  const triggers = ['address_event', 'schedule', 'manual', 'reconcile', 'profile_change', 'profile_deleted', 'credentials_updated', 'credentials_cleared'];
  for (const locale of ['zh-CN', 'en-US']) triggers.forEach((name) => assert.ok(messages[locale]['trigger.' + name], locale + ' ' + name));
});

test('DDNS page locks write actions in read-only mode and keeps queries/tests active', () => {
  assert.match(source, /function readOnly\(\) \{ return F\.readOnly === true; \}/);
  assert.match(source, /F\.onReadOnlyChange\(function \(\) \{ syncButtons\(\); renderProfiles\(\); \}\)/);
  assert.match(source, /disabled: \(writes && readOnly\(\)\) \|\| busy/);
  assert.match(source, /rowButton\('action\.test', function \(\) \{ testProfile\(rec\.key\); \}, false, false\)/);
  assert.match(source, /rowButton\('action\.updateNow', function \(\) \{ triggerUpdate\(rec\.key\); \}, false, true\)/);
  assert.match(source, /veer readonly off/);
});

test('DDNS page refreshes status only while visible and stops on pagehide', () => {
  assert.match(source, /const STATUS_REFRESH_MS = 15000;/);
  assert.match(source, /if \(document\.visibilityState !== 'hidden'\) loadStatus\(\);/);
  assert.match(source, /addEventListener\('visibilitychange', function \(\) \{\n\s+if \(document\.visibilityState === 'visible'\) loadStatus\(\);/);
  assert.match(source, /addEventListener\('pagehide', function \(\) \{\n\s+window\.clearInterval\(statusTimer\);/);
  assert.match(source, /if \(statusInFlight\) return;/);
});
