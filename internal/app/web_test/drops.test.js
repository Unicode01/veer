const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const domStub = require('./dom_stub.js');

const dropsPath = path.join(__dirname, '..', 'web', 'js', 'drops.js');
const texts = {
  'drops.reason.NO_SOCKET': 'nobody listens',
  'drops.seconds.option': '{{count}} s',
  'drops.status.running': 'running {{elapsed}}/{{seconds}} {{packets}}',
  'drops.status.finished': 'done {{elapsed}} {{packets}} {{bytes}}',
  'drops.status.failed': 'failed {{message}}',
  'drops.startFailed': 'start failed {{message}}',
  'drops.note.card': '{{name}} {{missed}}/{{received}}/{{sent}}',
  'drops.note.handedOver': 'module {{count}}',
  'drops.note.otherNamespaces': 'elsewhere {{count}}',
  'drops.note.notRecorded': 'unlisted {{count}}',
  'drops.note.leftOut': 'hidden {{count}}'
};

function node(tag, options) {
  const opts = options || {};
  const listeners = {};
  return {
    tag,
    className: opts.className || '',
    textContent: opts.text == null ? '' : String(opts.text),
    childNodes: (opts.children || []).filter(Boolean),
    hidden: false,
    disabled: false,
    appendChild(child) { this.childNodes.push(child); return child; },
    addEventListener(type, listener) { listeners[type] = listener; },
    click() { return listeners.click(); }
  };
}

function textOf(item) {
  return item.textContent + item.childNodes.map(textOf).join(' ');
}

// answers: "METHOD path" to a view, an Error, or a function.
function loadDrops(answers) {
  const calls = [];
  const timers = [];
  const toasts = [];
  const el = {};
  ['dropsStartBtn', 'dropsStopBtn', 'dropsStatus', 'dropsTableBox', 'dropsBody', 'dropsNotes', 'dropsSeconds'].forEach((id) => { el[id] = node('div'); });
  el.dropsSeconds.value = '30';
  el.dropsSeconds.options = [{ value: '10' }, { value: '30' }];
  const app = Object.assign({
    state: { activeTab: 'diagnostics' },
    el,
    t(key, params) { return (texts[key] || key).replace(/\{\{(\w+)\}\}/g, (_, name) => String((params || {})[name])); },
    formatBytes: (n) => n + ' B',
    createNode: node,
    createCell(content, className) {
      const cell = node('td', { className });
      [].concat(content).filter(Boolean).forEach((item) => cell.appendChild(typeof item === 'object' ? item : node('text', { text: item })));
      return cell;
    },
    emptyCellNode: () => node('span', { text: '-' }),
    notify: (kind, message) => toasts.push([kind, message]),
    async apiCall(method, url, body) {
      calls.push([method, url, body]);
      const answer = answers[method];
      const value = typeof answer === 'function' ? answer() : answer;
      if (value instanceof Error) throw value;
      return value;
    }
  }, domStub);
  const context = vm.createContext({
    window: { VeerApp: app },
    document: { hidden: false },
    console: { error() {} },
    setTimeout: (run, ms) => { timers.push({ run, ms }); return timers.length; },
    clearTimeout() {}
  });
  vm.runInContext(fs.readFileSync(dropsPath, 'utf8'), context, { filename: dropsPath });
  return { app, el, calls, timers, toasts };
}

const entry = {
  packets: 1200, bytes: 9, reason: 'NO_SOCKET', reason_code: 3, function: 'tcp_v4_rcv', interface: 'wan0', ifindex: 2, protocol: 'IPv4', transport: 'TCP',
  example: { source: '192.0.2.1', source_port: 40000, destination: '198.51.100.7', destination_port: 23, length: 60 }
};

function view(state, extra) {
  return Object.assign({ state, seconds: 30, elapsed_seconds: 2.4, has_reasons: true, has_packets: true, packets: 1200, bytes: 9, entries: [entry], cards: [] }, extra);
}

test('a watch is started for the chosen time and read each second until it ends', async () => {
  let reads = 0;
  const h = loadDrops({ POST: view('running'), GET: () => (++reads < 2 ? view('running') : view('finished', { elapsed_seconds: 30 })) });
  h.app.renderDrops();
  assert.deepEqual([h.el.dropsStartBtn.hidden, h.el.dropsStopBtn.hidden, h.el.dropsStatus.hidden, h.el.dropsTableBox.hidden, h.el.dropsNotes.hidden], [false, true, true, true, true]);
  assert.deepEqual(h.el.dropsSeconds.options.map((option) => option.textContent), ['10 s', '30 s']);

  await h.el.dropsStartBtn.click();
  assert.equal(JSON.stringify(h.calls), JSON.stringify([['POST', '/api/diagnostics/drops', { seconds: 30 }]]));
  assert.equal(h.el.dropsStatus.textContent, 'running 2/30 1,200');
  assert.deepEqual([h.el.dropsStartBtn.hidden, h.el.dropsStopBtn.hidden, h.el.dropsSeconds.disabled], [true, false, true]);
  assert.equal(h.timers.length, 1);
  assert.equal(h.timers[0].ms, 1000);

  await h.timers[0].run();
  assert.equal(h.timers.length, 2, 'still running: read again');
  await h.timers[1].run();
  assert.equal(h.timers.length, 2, 'a finished watch is not read again');
  assert.equal(h.el.dropsStatus.textContent, 'done 30 1,200 9 B');
  assert.deepEqual([h.el.dropsStartBtn.hidden, h.el.dropsStopBtn.hidden, h.el.dropsSeconds.disabled], [false, true, false]);
});

test('a line says how many, why, where and which packet came first', async () => {
  const other = { packets: 1, reason: 'BRAND_NEW', interface: '', ifindex: 7, protocol: 'IPv6', transport: 'UDP', function: '', example: { source: '2001:db8::1', source_port: 1, destination: '2001:db8::2', destination_port: 2 } };
  const bare = { packets: 2, reason: '', reason_code: 0, protocol: '', transport: '', function: 'kfree', example: null };
  const h = loadDrops({ GET: view('finished', { entries: [entry, other, bare] }) });
  await h.app.loadDrops();
  const rows = h.el.dropsBody.childNodes.map((tr) => tr.childNodes.map(textOf).map((text) => text.trim()));
  assert.deepEqual(rows, [
    ['1,200', 'NO_SOCKET nobody listens', 'wan0', 'IPv4 TCP', '192.0.2.1:40000 → 198.51.100.7:23 60 B', 'tcp_v4_rcv'],
    ['1', 'BRAND_NEW', '#7', 'IPv6 UDP', '[2001:db8::1]:1 → [2001:db8::2]:2', '-'],
    ['2', '-', '-', '-', '-', 'kfree']
  ]);
  assert.equal(new Set(h.el.dropsBody.childNodes.map((tr) => tr.patchKey)).size, 3);
});

test('what the table leaves out is said below it', () => {
  const { app } = loadDrops({});
  const notes = (extra) => Array.from(app.dropNotes(view('finished', extra)));
  assert.deepEqual(notes({}), []);
  assert.deepEqual(notes({
    has_reasons: false, has_packets: false, handed_over: 5, other_namespaces: 6, not_recorded: 7, entries_left_out: 8,
    entries: Array.from({ length: 52 }, () => entry), cards: [{ interface: 'wan0', rx_missed: 15, rx_errors: 1, tx_errors: 0 }]
  }), ['drops.note.noReasons', 'drops.note.noPackets', 'wan0 15/1/0', 'module 5', 'elsewhere 6', 'unlisted 7', 'hidden 10']);
  assert.equal(app.dropNotes({ state: 'idle' }).length, 0);
  assert.equal(app.dropNotes({ state: 'finished', error: 'x', other_namespaces: 3 }).length, 0);
});

test('a watch somebody else started is shown; other failures are said', async () => {
  const busy = Object.assign(new Error('watched already'), { status: 409 });
  const taken = loadDrops({ POST: busy, GET: view('running') });
  await taken.el.dropsStartBtn.click();
  assert.equal(taken.el.dropsStatus.textContent, 'running 2/30 1,200');
  assert.deepEqual(taken.toasts, []);

  const broken = loadDrops({ POST: new Error('no such map') });
  await broken.el.dropsStartBtn.click();
  assert.deepEqual(broken.toasts, [['error', 'start failed no such map']]);
  assert.equal(broken.el.dropsStartBtn.disabled, false);

  const ended = loadDrops({ GET: view('finished', { error: 'gone' }), DELETE: view('finished') });
  await ended.app.loadDrops();
  assert.equal(ended.el.dropsStatus.textContent, 'failed gone');
  await ended.el.dropsStopBtn.click();
  assert.deepEqual(ended.calls.map((call) => call[0]), ['GET', 'DELETE']);
});

test('a running watch is not read while another page is open', async () => {
  const h = loadDrops({ GET: view('running') });
  h.app.state.activeTab = 'rules';
  await h.app.loadDrops();
  assert.equal(h.timers.length, 0);
});

test('a watch is read again after a failure, not after the login ended', async () => {
  let failure = null;
  const h = loadDrops({ GET: () => failure || view('running') });
  await h.app.loadDrops();
  assert.equal(h.timers.length, 1);
  failure = new Error('timeout');
  await h.timers[0].run();
  assert.equal(h.timers.length, 2);
  failure = new Error('unauthorized');
  await h.timers[1].run();
  assert.equal(h.timers.length, 2);
});
