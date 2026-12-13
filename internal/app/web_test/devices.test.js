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

  const older = app.nextDeviceRates(second, list(11_000, [device('02:00:00:00:00:0a', 1, 1)]));
  assert.equal(older, second, 'an older list changes nothing');
});

test('device rates reset when the table is off', () => {
  const app = loadDevices();
  const first = app.nextDeviceRates(null, list(10_000, [device('02:00:00:00:00:0a', 1, 1)]));
  const off = app.nextDeviceRates(first, { enabled: false, sampled_at_ms: 0, devices: [device('02:00:00:00:00:0a', 0, 0)] });
  assert.equal(off.at, 0);
  assert.equal(off.samples.size, 0);
});

test('device names fall back to the reservation remark', () => {
  const app = loadDevices();
  assert.equal(app.deviceDisplayName({ hostname: 'phone', reservation: { remark: 'printer' } }), 'phone');
  assert.equal(app.deviceDisplayName({ hostname: '', reservation: { remark: 'printer' } }), 'printer');
  assert.equal(app.deviceDisplayName({ mac: '02:00:00:00:00:0a' }), '');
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
