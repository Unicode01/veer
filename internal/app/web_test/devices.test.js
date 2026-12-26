const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const devicesPath = path.join(__dirname, '..', 'web', 'js', 'devices.js');

function loadDevices() {
  const app = {
    state: {},
    el: {},
    $: () => null,
    compareValues(a, b) {
      if (typeof a === 'number' && typeof b === 'number') return a - b;
      return String(a).localeCompare(String(b));
    }
  };
  const context = vm.createContext({ window: { VeerApp: app }, console });
  vm.runInContext(fs.readFileSync(devicesPath, 'utf8'), context, { filename: devicesPath });
  return app;
}

function list(at, devices) {
  return { enabled: true, sampled_at_ms: at, devices };
}

function device(mac, up, down) {
  return { mac, upload_bytes: up, download_bytes: down, sources: ['table'] };
}

test('device rates divide the counter change by the daemon sample time', () => {
  const app = loadDevices();
  const first = app.nextDeviceRates(null, list(10_000, [device('02:00:00:00:00:0a', 1000, 5000)]));
  assert.equal(first.at, 10_000);
  assert.equal(first.rates.size, 0, 'one sample gives no rate');

  const second = app.nextDeviceRates(first, list(15_000, [
    device('02:00:00:00:00:0a', 6000, 30_000),
    device('02:00:00:00:00:0b', 100, 100)
  ]));
  assert.deepEqual({ ...second.rates.get('02:00:00:00:00:0a') }, { up: 1000, down: 5000 });
  assert.equal(second.rates.has('02:00:00:00:00:0b'), false, 'a new device has no rate yet');
});

test('device rates hold over a list closer than a second and skip a counter that went down', () => {
  const app = loadDevices();
  const first = app.nextDeviceRates(null, list(10_000, [device('02:00:00:00:00:0a', 1000, 1000)]));
  const second = app.nextDeviceRates(first, list(12_000, [device('02:00:00:00:00:0a', 3000, 3000)]));
  const close = app.nextDeviceRates(second, list(12_400, [device('02:00:00:00:00:0a', 9000, 9000)]));
  assert.equal(close, second, 'a list 0.4 s later keeps the last rates');

  const reset = app.nextDeviceRates(second, list(14_000, [device('02:00:00:00:00:0a', 10, 5000)]));
  assert.deepEqual({ ...reset.rates.get('02:00:00:00:00:0a') }, { up: null, down: 1000 });

  const jitter = app.nextDeviceRates(second, list(11_600, [device('02:00:00:00:00:0a', 1, 1)]));
  assert.equal(jitter, second, 'a list 0.4 s earlier keeps the last rates too');
});

test('device rates start anew when the clock of the router was set back', () => {
  const app = loadDevices();
  const mac = '02:00:00:00:00:0a';
  const first = app.nextDeviceRates(null, list(3_600_000, [device(mac, 1000, 1000)]));
  const back = app.nextDeviceRates(first, list(5000, [device(mac, 6000, 6000)]));
  assert.equal(back.at, 5000);
  assert.equal(back.rates.size, 0, 'no rate over a negative time');
  const next = app.nextDeviceRates(back, list(10_000, [device(mac, 11_000, 16_000)]));
  assert.deepEqual({ ...next.rates.get(mac) }, { up: 1000, down: 2000 });
});

test('the device list follows the order of the requests, not the clock of the router', async () => {
  const app = loadDevices();
  const answers = [];
  Object.assign(app, {
    apiCall: () => new Promise((resolve) => answers.push(resolve)),
    noteListLoad: () => false,
    markDataFresh() {},
    renderDevicesTable() {}
  });
  app.state.devices.reservationNetworksAt = Date.now();
  const shown = () => app.state.devices.data.map((item) => item.mac);
  const settle = () => new Promise((resolve) => setImmediate(resolve));

  const loads = [app.loadDevices(), app.loadDevices(), app.loadDevices()];
  answers[1](list(20_000, [device('02:00:00:00:00:02', 1, 1)]));
  await settle();
  assert.deepEqual([...shown()], ['02:00:00:00:00:02']);
  answers[0](list(30_000, [device('02:00:00:00:00:01', 1, 1)]));
  await settle();
  assert.deepEqual([...shown()], ['02:00:00:00:00:02'], 'a late answer to an older request');
  answers[2](list(5000, [device('02:00:00:00:00:03', 1, 1)]));
  await Promise.all(loads);
  assert.deepEqual([...shown()], ['02:00:00:00:00:03'], 'the newest answer counts, whatever its clock says');
  assert.equal(app.state.devices.count, 1);
});

test('device rates reset when the table is off', () => {
  const app = loadDevices();
  const first = app.nextDeviceRates(null, list(10_000, [device('02:00:00:00:00:0a', 1, 1)]));
  const off = app.nextDeviceRates(first, { enabled: false, sampled_at_ms: 0, devices: [device('02:00:00:00:00:0a', 0, 0)] });
  assert.equal(off.at, 0);
  assert.equal(off.samples.size, 0);
});

test('device names: the given one, then the host name, then the reservation remark', () => {
  const app = loadDevices();
  assert.equal(app.deviceDisplayName({ name: 'Study NAS', hostname: 'phone', reservation: { remark: 'printer' } }), 'Study NAS');
  assert.equal(app.deviceDisplayName({ name: '', hostname: 'phone', reservation: { remark: 'printer' } }), 'phone');
  assert.equal(app.deviceDisplayName({ hostname: 'phone', reservation: { remark: 'printer' } }), 'phone');
  assert.equal(app.deviceDisplayName({ hostname: '', reservation: { remark: 'printer' } }), 'printer');
  assert.equal(app.deviceDisplayName({ mac: '02:00:00:00:00:0a' }), '');
});

test('a decision about a device names its MAC address too', () => {
  const app = loadDevices();
  assert.equal(app.deviceIdentity({ mac: '02:00:00:00:00:0a', hostname: 'laptop' }), 'laptop (02:00:00:00:00:0a)');
  assert.equal(app.deviceIdentity({ mac: '02:00:00:00:00:0a', hostname: '' }), '02:00:00:00:00:0a');
});

test('devices are listed by address until a header is clicked', () => {
  const app = loadDevices();
  assert.deepEqual([app.state.devices.sortKey, app.state.devices.defaultSort, app.state.devices.sortAsc], ['address', 'address', true]);
  const compare = (a, b) => String(a).localeCompare(String(b), 'zh-CN', { numeric: true, sensitivity: 'base' });
  const order = [['2a02::1'], ['192.168.1.10', 'fe80::a'], [], ['fe80::1:0'], ['192.168.1.9'], ['fe80::1e5'], ['240e:1::1'], ['fe80::9'], ['2001:db8::1'], ['10.0.0.1'], ['fe80::a']]
    .map((addresses) => ({ addresses, first: addresses[0] || '-', value: app.getDeviceSortValue({ addresses }, 'address') }))
    .sort((a, b) => compare(a.value, b.value));
  assert.deepEqual(order.map((item) => item.first), ['10.0.0.1', '192.168.1.9', '192.168.1.10', '2001:db8::1', '240e:1::1', '2a02::1', 'fe80::9', 'fe80::a', 'fe80::1e5', 'fe80::1:0', '-']);
});

test('device sort values leave uncounted devices last', () => {
  const app = loadDevices();
  app.state.devices.enabled = true;
  app.state.devices.rates = app.nextDeviceRates(
    app.nextDeviceRates(null, list(10_000, [device('02:00:00:00:00:0a', 0, 0)])),
    list(20_000, [device('02:00:00:00:00:0a', 10_000, 20_000)])
  );
  const counted = Object.assign(device('02:00:00:00:00:0a', 10_000, 20_000), { connections: 4, online: true });
  const leaseOnly = { mac: '02:00:00:00:00:0b', sources: ['lease'], upload_bytes: 0, download_bytes: 0, online: false };
  assert.equal(app.getDeviceSortValue(counted, 'up'), 1000);
  assert.equal(app.getDeviceSortValue(counted, 'down'), 2000);
  assert.equal(app.getDeviceSortValue(counted, 'total'), 30_000);
  assert.equal(app.getDeviceSortValue(counted, 'connections'), 4);
  for (const key of ['up', 'down', 'total', 'connections']) assert.equal(app.getDeviceSortValue(leaseOnly, key), -1, key);
  assert.equal(app.getDeviceSortValue(leaseOnly, 'online'), 0);

  app.state.devices.enabled = false;
  assert.equal(app.getDeviceSortValue(counted, 'up'), -1, 'nothing is counted with the table off');
});

test('handshake times read as milliseconds', () => {
  const app = loadDevices();
  assert.deepEqual([400, 1540, 9940, 9960, 23_400, 812_345].map((us) => app.formatDeviceLatency(us)), ['0.4', '1.5', '9.9', '10', '23', '812']);
});

test('device limits read Mbit/s and send kbit/s', () => {
  const app = loadDevices();
  assert.deepEqual({ ...app.parseDeviceLimitMbit('') }, { kbps: 0 });
  assert.deepEqual({ ...app.parseDeviceLimitMbit(' 0 ') }, { kbps: 0 });
  assert.deepEqual({ ...app.parseDeviceLimitMbit('10') }, { kbps: 10_000 });
  assert.deepEqual({ ...app.parseDeviceLimitMbit('1.5') }, { kbps: 1500 });
  assert.deepEqual({ ...app.parseDeviceLimitMbit('0.001') }, { kbps: 1 });
  assert.deepEqual({ ...app.parseDeviceLimitMbit('10000') }, { kbps: 10_000_000 });
  assert.equal(app.parseDeviceLimitMbit('10000.5').error, 'devices.limit.range');
  assert.equal(app.parseDeviceLimitMbit('0.0001').error, 'devices.limit.range', 'rounds to no limit');
  for (const bad of ['-1', 'abc', '1e3', '1,5', '.5']) assert.equal(app.parseDeviceLimitMbit(bad).error, 'devices.limit.invalid', bad);
  assert.equal(app.formatDeviceMbit(10_000), '10');
  assert.equal(app.formatDeviceMbit(1500), '1.5');
  assert.equal(app.formatDeviceMbit(1), '0.001');
});

test('device actions follow the table, the policy and the networks with reservations', () => {
  const app = loadDevices();
  const networks = app.managedReservationNetworks([
    { id: 3, name: 'LAN', bridge: 'br-lan', enabled: true, ipv4_enabled: true },
    { id: 4, name: 'off', bridge: 'br-off', enabled: false, ipv4_enabled: true },
    { id: 5, name: 'v6 only', bridge: 'br-v6', enabled: true, ipv4_enabled: false }
  ]).concat(app.pluginReservationNetworks('lan_core', [{ key: 'home', enabled: true, data: { bridge: 'br-home', enabled: true } }]));
  const plain = { mac: '02:00:00:00:00:0a', interface: 'br-lan', addresses: ['fe80::1', '192.168.1.20'] };
  assert.deepEqual([...app.deviceActions(plain, { enabled: true, networks })], ['rename', 'limit', 'block', 'reserve']);
  assert.deepEqual([...app.deviceActions({ ...plain, blocked: true }, { enabled: true, networks })], ['rename', 'limit', 'unblock', 'clear', 'reserve']);
  assert.deepEqual([...app.deviceActions({ ...plain, download_kbps: 10_000 }, { enabled: true, networks })], ['rename', 'limit', 'block', 'clear', 'reserve']);
  assert.deepEqual([...app.deviceActions(plain, { enabled: false, networks })], ['rename', 'reserve'], 'the table off: only the name and the reservation');
  assert.deepEqual([...app.deviceActions({ ...plain, reservation: { address: '192.168.1.20' } }, { enabled: false, networks })], ['rename']);
  assert.deepEqual([...app.deviceActions({ ...plain, interface: 'br-home' }, { enabled: false, networks })], ['rename', 'reserve'], 'a LAN whose DHCPv4 a plugin runs');
  // Other bridges, disabled networks and IPv6-only networks have no reservation.
  for (const iface of ['br-lan2', 'br-off', 'br-v6']) {
    assert.deepEqual([...app.deviceActions({ ...plain, interface: iface }, { enabled: true, networks })], ['rename', 'limit', 'block'], iface);
  }
  // The lease's bridge counts when the device is offline; no IPv4 address, no reservation.
  const offline = { mac: '02:00:00:00:00:0b', interface: '', addresses: [], lease: { interface: 'br-lan', address: '192.168.1.50' } };
  assert.equal(app.deviceReservationNetwork(offline, networks).managedNetworkID, 3);
  assert.equal(app.deviceReservationAddress(offline), '192.168.1.50');
  assert.equal(app.deviceReservationAddress(plain), '192.168.1.20');
  assert.deepEqual([...app.deviceActions({ ...plain, addresses: ['fe80::1'] }, { enabled: false, networks })], ['rename']);
});

test('LANs of a plugin take reservations when its service has the action and DHCPv4 serves them', () => {
  const app = loadDevices();
  const service = { id: 'lan.adapter', actions: ['apply_network', 'set_reservation'], resources: ['profiles', 'dhcpv4_plans'] };
  const plugins = [
    { id: 'lan_core', status: 'active', services: [service] },
    { id: 'stopped_lan', status: 'disabled', services: [service] },
    { id: 'old_lan', status: 'active', services: [{ ...service, actions: ['apply_network'] }] },
    { id: 'no_plans', status: 'active', services: [{ ...service, resources: ['profiles'] }] },
    { id: 'wan_core', status: 'active', services: [{ id: 'wan.adapter', actions: ['set_reservation'], resources: ['dhcpv4_plans'] }] },
    { id: 'plain', status: 'active' }
  ];
  assert.deepEqual([...app.reservationPlugins(plugins)], ['lan_core']);
  assert.deepEqual([...app.reservationPlugins(null)], []);
  const plan = (key, data, enabled) => ({ key, enabled: enabled !== false, data });
  const networks = app.pluginReservationNetworks('lan_core', [
    plan('home', { bridge: 'br-home', enabled: true }),
    plan('off', { bridge: 'br-off', enabled: false }),
    plan('gone', { bridge: 'br-gone', enabled: true }, false),
    plan('', { bridge: 'br-x', enabled: true })
  ]);
  assert.deepEqual(JSON.parse(JSON.stringify(networks)), [{ bridge: 'br-home', name: 'home', plugin: 'lan_core', lan: 'home' }]);
});

test('device records the daemon marks removable get a delete action last', () => {
  const app = loadDevices();
  const networks = app.managedReservationNetworks([{ id: 3, name: 'LAN', bridge: 'br-lan', enabled: true, ipv4_enabled: true }]);
  const offline = { mac: '02:00:00:00:00:0c', interface: '', addresses: [], online: false, sources: ['table', 'lease'], lease: { interface: 'br-lan', address: '192.168.1.50' } };
  assert.deepEqual([...app.deviceActions({ ...offline, removable: true }, { enabled: true, networks })], ['rename', 'limit', 'block', 'reserve', 'remove']);
  assert.deepEqual([...app.deviceActions({ ...offline, removable: true }, { enabled: false, networks: [] })], ['rename', 'remove'], 'the table off: the stored record still goes');
  // The daemon decides: no flag (an older daemon), false, or a truthy non-boolean keep it.
  for (const removable of [undefined, false, 'true', 1]) {
    assert.deepEqual([...app.deviceActions({ ...offline, removable }, { enabled: false, networks: [] })], ['rename'], String(removable));
  }
});

test('the automatic cleanup offers off and fixed days, and keeps a value set elsewhere', () => {
  const app = loadDevices();
  app.t = (key, vars) => (vars ? key + ':' + vars.count : key);
  const values = (current) => [...app.deviceAutoCleanupOptions(current).map((o) => o.value)];
  assert.deepEqual(values(30), ['0', '7', '14', '30', '60', '90', '180', '365']);
  assert.deepEqual(values(45), ['0', '7', '14', '30', '45', '60', '90', '180', '365']);
  assert.deepEqual(values(3650), ['0', '7', '14', '30', '60', '90', '180', '365', '3650']);
  for (const bad of [undefined, null, -1, 2.5, 'x']) assert.deepEqual(values(bad), ['0', '7', '14', '30', '60', '90', '180', '365'], String(bad));
  const options = app.deviceAutoCleanupOptions(30);
  assert.equal(options[0].label, 'devices.autoCleanup.off');
  assert.equal(options[3].label, 'devices.autoCleanup.days:30');
});

test('device policy badges', () => {
  const app = loadDevices();
  assert.equal(app.devicePolicyState({ mac: 'x' }), null);
  assert.deepEqual({ ...app.devicePolicyState({ blocked: true, upload_kbps: 5 }) }, { kind: 'blocked' });
  assert.deepEqual({ ...app.devicePolicyState({ upload_kbps: 2000, download_kbps: 10_000 }) }, { kind: 'limited', limits: '↑2 ↓10' });
  assert.deepEqual({ ...app.devicePolicyState({ download_kbps: 1500 }) }, { kind: 'limited', limits: '↓1.5' });
});
