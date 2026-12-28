// What a plugin page writes is what the person saw stored, or typed: no
// defaults of a form that was never filled, no record that an older answer
// brought back, and no new entry over an existing one of the same name.
const { expect, test } = require('@playwright/test');
const { browserErrors, clickFar, localeOf, openPlugin, holdPolling } = require('./fixtures.cjs');

test.afterEach(async ({ page }) => {
  // The browser logs the answers these tests give on purpose: no such record,
  // the key is taken, not applied, no answer or a lost one.
  const errors = [...(earlier.get(page) || []), ...(browserErrors.get(page) || [])].filter((entry) => !/status of (404|409|500|503)|ERR_FAILED/.test(entry));
  expect(errors, 'browser console and page errors').toEqual([]);
});

// Every opening of the panel starts a new list of errors.
const earlier = new WeakMap();

const copy = (value) => JSON.parse(JSON.stringify(value));

// A plugin page over records kept the way the daemon keeps them: a list is
// what was stored when it was asked for, however late the answer goes out, a
// key is in small letters, a record is created once, and a write answers with
// the record it stored, also when that could not be applied (`rig.unapplied`).
// What is in `rig.lost` is done without an answer, a new record in `rig.late`
// only when the next write comes; what is in `rig.failing` gets an error, a
// write as 'PUT name' before it is done. `store` is
// { resource: { key: data } }, `answers` the results of actions, `others`
// records of other plugins as 'plugin/resource'; `prepare` runs before the
// page opens.
async function openStored(page, testInfo, id, store, { answers = {}, others = {}, files, prepare } = {}) {
  const locale = localeOf(testInfo), text = (zh, en) => locale === 'zh-CN' ? zh : en;
  const held = new Map(), rig = { store: copy(store), writes: [], failing: new Set(), unapplied: new Set(), lost: new Set(), late: new Set(), locale, text };
  const record = (resource, key) => ({ key, enabled: true, revision: 1, data: copy(rig.store[resource][key]) });
  // Requests of that name wait from now on. `pass` lets later ones through,
  // `release` also the ones that wait.
  rig.hold = (name) => {
    const gate = { waiting: 0 }, wait = new Promise((resolve) => { gate.open = resolve; });
    gate.wait = () => { gate.waiting += 1; return wait; };
    gate.pass = () => { if (held.get(name) === gate) held.delete(name); };
    gate.release = () => { gate.pass(); gate.open(); };
    held.set(name, gate);
    return gate;
  };
  if (prepare) prepare(rig);
  earlier.set(page, [...(earlier.get(page) || []), ...(browserErrors.get(page) || [])]);
  const opened = await openPlugin(page, testInfo, id, async ({ plugin, method, kind, name, key: named, body, payload }) => {
    const asked = (plugin === id ? '' : plugin + '/') + name;
    const list = rig.store[name] || {}, key = kind === 'files' ? named : named.toLowerCase();
    let answer;
    if (plugin !== id) answer = { records: others[asked] || [] };
    else if (kind === 'files') return files({ method, name: key });
    else if (kind === 'actions') answer = { result: typeof answers[name] === 'function' ? answers[name](payload, rig) : answers[name] || {} };
    else if (method === 'GET') answer = key ? (list[key] ? record(name, key) : { status: 404, json: { error: 'record not found' } }) : { records: Object.keys(list).map((item) => record(name, item)) };
    const fails = rig.failing.has(asked) || !!key && rig.failing.has(asked + '/' + key);
    const gate = held.get(method === 'GET' || kind === 'actions' ? asked : 'write ' + name);
    if (gate) await gate.wait();
    if (fails && answer || rig.failing.has(method + ' ' + name)) return { status: 503, json: { error: 'no answer' } };
    if (answer) return rig.lost.has(name) && kind === 'actions' ? { lost: true } : answer;
    if (method === 'POST' && rig.late.delete(name)) {
      rig.waiting = () => { rig.store[name] = { ...rig.store[name], [body.key.toLowerCase()]: body.data }; };
      return { lost: true };
    }
    if (rig.waiting) rig.waiting();
    rig.waiting = null;
    // As it is when the write runs: another one may have ended meanwhile.
    const now = rig.store[name] || {}, unapplied = rig.unapplied.has(name) ? { error: 'not applied', runtime_error: 'not applied' } : null;
    if (method !== 'POST' && !now[key]) return { status: 404, json: { error: 'record not found' } };
    if (method === 'DELETE') {
      rig.writes.push(['DELETE', name, key]);
      delete now[key];
      return unapplied ? { status: 500, json: { status: 'deleted', ...unapplied } } : { status: 'deleted' };
    }
    const stored = key || String(body.key || name + '-' + (Object.keys(now).length + 1)).toLowerCase();
    if (method === 'POST' && now[stored]) return { status: 409, json: { error: 'record key already exists' } };
    rig.writes.push([method === 'POST' ? 'create' : 'update', name, stored, body.data]);
    rig.store[name] = { ...now, [stored]: body.data };
    if (rig.lost.has(name)) return { lost: true };
    return unapplied ? { status: 500, json: { ...record(name, stored), ...unapplied } } : record(name, stored);
  }, locale, [...new Set(Object.keys(others).map((item) => item.split('/')[0]))]);
  await holdPolling(page);
  const { frame, panel, header } = opened;
  rig.page = page;
  rig.toasts = page.locator('#toastStack');
  rig.button = (zh, en, scope = frame) => scope.getByRole('button', { name: text(zh, en), exact: true });
  rig.box = (zh, en, scope = frame) => scope.getByRole('textbox', { name: text(zh, en), exact: true });
  rig.row = (name) => frame.locator('tbody tr').filter({ hasText: name });
  rig.edit = (name) => rig.button('编辑', 'Edit', rig.row(name));
  // The part of the DNS page that has this field.
  rig.around = (zh, en) => frame.locator('.dns-editor').filter({ has: page.getByRole('textbox', { name: text(zh, en), exact: true }) });
  rig.save = (scope) => rig.button('保存', 'Save', scope);
  return Object.assign(rig, opened, { panel, header });
}

// ---- a form that was not filled -------------------------------------------

const ADDRESS = ['198.51.100.7/32'];
// `held` and `failed` name the answers that are out, or none, while the
// buttons of the page can be pressed; `bar` is where a button is.
const FORMS = [
  { id: 'dns_core', store: { settings: { default: { enabled: true, listen_interfaces: ['br-stored'], port: 5353 } }, upstreams: { default: { servers: ['9.9.9.9'], strategy: 'order' } }, hosts: {}, rules: {} },
    held: ['settings', 'hosts'], failed: ['upstreams', 'rules'], save: [['保存设置', 'Save Settings', 'header'], ['保存上游', 'Save Upstreams', 'frame']], stored: { listen_interfaces: ['br-stored'], port: 5353 } },
  { id: 'wan_core', store: { profiles: { default: { local_interface: 'veerstored0', mtu: 1400, addresses: ADDRESS } }, sessions: {}, status: {} },
    held: [], failed: ['sessions', 'status'], save: [['保存覆盖', 'Save Overrides', 'header'], ['应用', 'Apply', 'header']], stored: { local_interface: 'veerstored0', mtu: 1400, addresses: ADDRESS } },
  { id: 'vtolocal', store: { links: { default: { local_interface: 'veerstored0', mtu: 1400, addresses: ADDRESS } }, status: {} },
    held: [], failed: ['status'], save: [['保存并应用', 'Save and Apply', 'header']], stored: { local_interface: 'veerstored0', mtu: 1400, addresses: ADDRESS } },
  { id: 'lan_core', store: { profiles: { default: { bridge: 'br-stored', ports: ['eth7'], addresses: ['10.9.9.1/24'] } }, status: {}, reservations: {} }, others: { 'wan_core/status': [] },
    held: ['wan_core/status', 'status'], failed: ['status'], save: [['应用网络', 'Apply Network', 'header']], stored: { bridge: 'br-stored', ports: ['eth7'], addresses: ['10.9.9.1/24'] } },
  { id: 'upnp', store: { settings: { default: { enabled: true, wan_id: 'stored', lan_interfaces: ['br-stored'] } } }, answers: { status: { status: {}, mappings: [], stats: {} } },
    held: ['settings'], failed: ['settings'], save: [['保存设置', 'Save Settings', 'header']], stored: { wan_id: 'stored', lan_interfaces: ['br-stored'] } }
];
for (const form of FORMS) {
  test('The ' + form.id + ' page saves nothing while one of its answers is out, or was none', async ({ page }, testInfo) => {
    test.setTimeout(120000);
    for (const [how, late] of [...form.held.map((name) => ['held', name]), ...form.failed.map((name) => ['failed', name])]) {
      const applied = [], step = late + ' ' + how, apply = (payload) => { applied.push(payload); return {}; };
      let gate = null;
      const rig = await openStored(page, testInfo, form.id, form.store, { answers: { ...form.answers, apply_network: apply, prepare_handoff: apply }, others: form.others,
        prepare(rig) { if (how === 'failed') rig.failing.add(late); else gate = rig.hold(late); } });
      const buttons = form.save.map(([zh, en, bar]) => rig.button(zh, en, rig[bar]));
      if (gate) await expect.poll(() => gate.waiting).toBeGreaterThan(0);
      for (const button of buttons) {
        // Pressed again: the failure may still be on its way to the page.
        await expect(async () => {
          await expect(button).toBeEnabled();
          await rig.toasts.evaluate((el) => el.replaceChildren());
          await clickFar(button);
          await expect(rig.toasts, step).toContainText(gate ? rig.text('还没有加载完', 'still loading') : rig.text('不能保存', 'Nothing can be saved'), { timeout: 2000 });
        }).toPass({ timeout: 20000 });
      }
      expect([rig.writes, applied], step).toEqual([[], []]);
      if (!gate) continue;
      // Once it is in, the form shows what is stored, and that is what is written.
      gate.release();
      await expect(async () => {
        await buttons[0].click();
        await expect.poll(() => rig.writes.length + applied.length, { timeout: 1500 }).toBeGreaterThan(0);
      }).toPass();
      expect(applied[0] || rig.writes[0][3], step).toMatchObject(form.stored);
    }
  });
}

test('DNS: what is typed before the settings are read does not keep the defaults around it', async ({ page }, testInfo) => {
  const store = { settings: { default: { enabled: true, listen_interfaces: ['br-stored'], port: 5353, max_ttl: 7200 } }, upstreams: { default: { servers: ['tls://9.9.9.9'], strategy: 'order' } }, hosts: {}, rules: {} };
  const rig = await openStored(page, testInfo, 'dns_core', store, { prepare(rig) { rig.first = rig.hold('rules'); } });
  const ttl = rig.frame.getByRole('spinbutton', { name: rig.text('最大 TTL（秒）', 'Max TTL (s)'), exact: true }), servers = rig.box('服务器（每行一个）', 'Servers (one per line)');
  await expect.poll(() => rig.first.waiting).toBe(1);
  await ttl.fill('600');
  await servers.fill('192.0.2.53');
  rig.first.release();
  await expect(ttl).toHaveValue('7200');
  await expect(servers).toHaveValue('tls://9.9.9.9');
  await clickFar(rig.button('保存设置', 'Save Settings', rig.header));
  await expect.poll(() => rig.writes.length).toBe(1);
  await clickFar(rig.button('保存上游', 'Save Upstreams'));
  await expect.poll(() => rig.writes.length).toBe(2);
  expect(rig.store).toMatchObject(store);
});

// ---- an entry edited again right after a save -----------------------------

// Saves `first` in the open editor, opens the entry again while no list has
// come back since, and saves `second` over it. An answer from before the
// saves, let go at the end, changes nothing any more. `waits`: Save is off
// until that list is in.
async function editTwice(rig, { list, open, field, save, editor, values: [first, second], waits }) {
  await clickFar(open());
  await field.fill(first);
  const late = rig.hold(list);
  await save.click();
  await expect(editor).toBeHidden();
  await expect.poll(() => late.waiting).toBeGreaterThan(0);
  await clickFar(open());
  await expect(field).toHaveValue(first);
  // The first list stays out, the later ones come in.
  if (waits) late.release(); else late.pass();
  await field.fill(second);
  await save.click();
  await expect(editor).toBeHidden();
  await expect(rig.row(second)).toHaveCount(1);
  late.open();
  await rig.page.waitForTimeout(300);
  await expect(rig.row(second)).toHaveCount(1);
  await clickFar(open());
  await expect(field).toHaveValue(second);
}

// A list that Refresh asked for before a save and that is answered after it
// changes nothing either, also when no newer one came in.
async function refreshedLate(rig, { list, refresh, open, field, save, editor, value }) {
  await clickFar(open());
  await field.fill(value);
  const late = rig.hold(list);
  await clickFar(refresh);
  await expect.poll(() => late.waiting).toBe(1);
  late.pass();
  rig.failing.add(list);
  await clickFar(save);
  await expect(editor).toBeHidden();
  await expect(rig.toasts).toContainText('no answer');
  late.open();
  await rig.page.waitForTimeout(300);
  rig.failing.delete(list);
  await clickFar(open());
  await expect(field).toHaveValue(value);
}

const DNS = { settings: { default: { enabled: true, listen_interfaces: ['br-lan'], port: 53, query_log: true } }, upstreams: { default: { servers: ['9.9.9.9'] }, abroad: { servers: ['192.0.2.53'] } },
  hosts: { nas: { name: 'nas', addresses: ['192.0.2.10'], enabled: true } }, rules: { quick_block: { name: 'Quick', action: 'block', domains: ['old.example'], enabled: true }, 'rules-1': { name: 'Mine', action: 'block', domains: ['mine.example'], enabled: true } } };
const dnsLog = (names) => ({ status: { status: { state: 'running', listeners: [], problems: [] }, stats: null, updating: {}, lists: {} }, interfaces: { interfaces: [] },
  query_log: { enabled: true, capacity: 1000, total: names.length, next: null, entries: names.map((name, i) => ({ sequence: 9 - i, time: Date.now(), client: '192.0.2.9', name, type: 'A', rcode: 'NOERROR', source: 'upstream' })) } });
const openDns = (page, testInfo, names = []) => openStored(page, testInfo, 'dns_core', DNS, { answers: dnsLog(names) });

test('DNS: a name, a group or a rule set opened right after its save shows what was saved', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const rig = await openDns(page, testInfo);
  const addresses = rig.box('地址（逗号或空格分隔）', 'Addresses (comma or space separated)');
  await editTwice(rig, { list: 'hosts', open: () => rig.edit('nas'), field: addresses, save: rig.save(), editor: addresses, values: ['192.0.2.11', '192.0.2.12'] });
  await rig.button('取消', 'Cancel').click();
  expect(rig.store.hosts.nas.addresses).toEqual(['192.0.2.12']);

  const servers = rig.box('服务器（每行一个）', 'Servers (one per line)', rig.around('组名', 'Group Key'));
  await editTwice(rig, { list: 'upstreams', open: () => rig.edit('abroad'), field: servers, save: rig.save(), editor: servers, values: ['192.0.2.54', '192.0.2.55'] });
  await rig.button('取消', 'Cancel').click();

  const name = rig.box('名称', 'Name', rig.around('域名（每行一个）', 'Domains (one per line)'));
  await editTwice(rig, { list: 'rules', open: () => rig.edit(/Mine|Ours|Theirs/), field: name, save: rig.save(), editor: name, values: ['Ours', 'Theirs'] });
  await rig.button('取消', 'Cancel').click();

  // What was deleted is gone at once.
  const late = rig.hold('hosts');
  await clickFar(rig.button('删除', 'Delete', rig.row('nas')));
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => late.waiting).toBe(1);
  await expect(rig.row('nas')).toHaveCount(0);
  late.release();
});

test('DNS: a renamed name moves at once', async ({ page }, testInfo) => {
  const rig = await openDns(page, testInfo);
  await clickFar(rig.edit('nas'));
  await rig.box('名称', 'Name', rig.around('地址（逗号或空格分隔）', 'Addresses (comma or space separated)')).fill('files');
  const late = rig.hold('hosts');
  await rig.save().click();
  await expect.poll(() => late.waiting).toBe(1);
  await expect(rig.row('files')).toHaveCount(1);
  await expect(rig.row('nas')).toHaveCount(0);
  late.release();
  await expect(rig.row('files')).toHaveCount(1);
  expect(Object.keys(rig.store.hosts)).toEqual(['files']);
});

test('DNS: a rule set opened while a name is being blocked has that name', async ({ page }, testInfo) => {
  const rig = await openDns(page, testInfo, ['ads.example']);
  const block = rig.button('拦截', 'Block', rig.row('ads.example'));
  await expect(block).toBeVisible();
  const writing = rig.hold('write rules');
  await clickFar(block);
  await expect.poll(() => writing.waiting).toBe(1);
  await clickFar(rig.edit('Quick'));
  await page.waitForTimeout(200);
  writing.release();
  const domains = rig.box('域名（每行一个）', 'Domains (one per line)');
  await expect(domains).toHaveValue('old.example\nads.example');
  await domains.fill('old.example\nads.example\nmore.example');
  await rig.save().click();
  await expect(domains).toBeHidden();
  expect(rig.store.rules.quick_block.domains).toEqual(['old.example', 'ads.example', 'more.example']);
});

test('Firewall: a policy or a set opened right after its save shows what was saved', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const rig = await openStored(page, testInfo, 'firewall', { settings: { default: { interfaces: ['eth0'] } }, policies: { web: { name: 'web', protocol: 'tcp', ports: ['80'], default_action: 'drop' } }, sets: { friends: { elements: ['192.0.2.1/32'] } } },
    { answers: { status: { generation: 1, loaded: true, interfaces: ['eth0'], policies: [], sets: [], global: {}, attachments: { interfaces: [] } }, interfaces: [], check: { errors: [], warnings: [], token: '' }, bans: { items: [], done: true }, events: [] } });
  const policy = rig.frame.locator('.fw-policy-editor'), ports = rig.box('端口', 'Ports', policy);
  await editTwice(rig, { list: 'policies', open: () => rig.edit('web'), field: ports, save: rig.save(policy), editor: policy, values: ['8080', '8443'] });
  await rig.button('取消', 'Cancel', policy).click();
  expect(rig.store.policies.web.ports).toEqual(['8443']);

  const set = rig.frame.locator('.fw-set-editor'), elements = rig.box('静态元素', 'Static elements', set);
  await clickFar(rig.edit('friends'));
  await elements.fill('192.0.2.1/32\n192.0.2.2/32');
  let late = rig.hold('sets');
  await rig.save(set).click();
  await expect(set).toBeHidden();
  await expect.poll(() => late.waiting).toBe(1);
  await clickFar(rig.edit('friends'));
  await expect(elements).toHaveValue('192.0.2.1/32\n192.0.2.2/32');
  await rig.button('取消', 'Cancel', set).click();
  late.release();

  // A new policy gets its key from the answer: opened again it is that one.
  late = rig.hold('policies');
  await clickFar(rig.button('新建策略', 'New policy'));
  await rig.box('名称', 'Name', policy).fill('mail');
  await ports.fill('25');
  await rig.save(policy).click();
  await expect(policy).toBeHidden();
  await clickFar(rig.edit('mail'));
  await ports.fill('587');
  late.release();
  await rig.save(policy).click();
  await expect(policy).toBeHidden();
  expect(Object.values(rig.store.policies).map((item) => [item.name, item.ports])).toEqual([['web', ['8443']], ['mail', ['587']]]);
});

const MULTIWAN = { settings: { default: { enabled: true, lan_interfaces: ['br-lan'] } },
  wans: { wan2: { name: 'ISP', enabled: true, interface: 'eth1', slot: 1, weight: 10, tier: 1, ipv6_mode: 'off', probe_mode: 'ping', probe_targets: ['223.5.5.5'] } },
  rules: { rule1: { name: 'Guests', enabled: true, priority: 100, match_type: 'source_cidr', match_value: '192.0.2.0/24', action: 'wan', target_wan: 'wan2', fallback: 'any' } } };
const MULTIWAN_STATUS = { status: { wans: [], events: [], warnings: [] } };

test('Multi-WAN: a line or a rule opened right after its save shows what was saved', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const rig = await openStored(page, testInfo, 'multiwan', MULTIWAN, { answers: MULTIWAN_STATUS });
  const name = rig.box('显示名称', 'Display Name'), lines = rig.frame.locator('tbody').first(), refresh = rig.button('刷新', 'Refresh', rig.header);
  for (const [list, open, values] of [['wans', () => rig.button('编辑', 'Edit', lines), ['Fibre', 'Cable', 'Coax']], ['rules', () => rig.edit('192.0.2.0/24'), ['Office', 'Studio', 'Attic']]]) {
    await editTwice(rig, { list, open, field: name, save: rig.save(), editor: name, values, waits: true });
    await rig.button('取消', 'Cancel').click();
    await refreshedLate(rig, { list, refresh, open, field: name, save: rig.save(), editor: name, value: values[2] });
    await rig.button('取消', 'Cancel').click();
  }
});

test('LAN: a fixed IP changed again right after its save starts from what was saved', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const mac = '02:00:00:00:00:0a';
  const rig = await openStored(page, testInfo, 'lan_core', { profiles: { default: { lan_id: 'default', bridge: 'br-lan', ports: ['eth1'], addresses: ['192.168.100.1/24'], dhcpv4_enabled: true } }, status: {}, dhcpv4_plans: {},
    reservations: { default: { lan_id: 'default', items: [{ mac_address: mac, ipv4_address: '192.168.100.20', remark: 'printer' }] } } }, { others: { 'wan_core/status': [] }, answers: {
    set_reservation(payload, rig) { const { items } = rig.store.reservations.default; Object.assign(items.find((item) => item.mac_address === payload.mac_address), payload); return {}; },
    delete_reservation(payload, rig) { rig.store.reservations.default.items = []; return {}; } } });
  const card = rig.frame.locator('.lan-reservations-card'), address = rig.box('地址', 'Address', card);
  const open = () => rig.button('修改', 'Edit', card.locator('tbody'));
  await editTwice(rig, { list: 'reservations', open, field: address, save: rig.save(card), editor: card.locator('.lan-reservation-editor'), values: ['192.168.100.21', '192.168.100.22'] });
  await rig.button('取消', 'Cancel', card).click();
  // Another one for the same device is a change of that one.
  await clickFar(rig.button('添加', 'Add', card));
  await rig.box('MAC', 'MAC', card).fill('02-00-00-00-00-0A');
  await address.fill('192.168.100.30');
  await rig.save(card).click();
  await expect(card.locator('.lan-reservation-editor')).toContainText(/printer.*192\.168\.100\.22|192\.168\.100\.22.*printer/);
  expect(rig.store.reservations.default.items).toEqual([expect.objectContaining({ ipv4_address: '192.168.100.22', remark: 'printer' })]);
  await rig.button('取消', 'Cancel', card).click();
  // Also when another page has added that one since.
  const theirs = { mac_address: '02:00:00:00:00:0b', ipv4_address: '192.168.100.50', remark: 'camera' };
  rig.store.reservations.default.items.push(theirs);
  await clickFar(rig.button('添加', 'Add', card));
  await rig.box('MAC', 'MAC', card).fill('02:00:00:00:00:0b');
  await address.fill('192.168.100.31');
  await rig.save(card).click();
  await expect(card.locator('.lan-reservation-editor')).toContainText(/camera.*192\.168\.100\.50|192\.168\.100\.50.*camera/);
  await expect(card.locator('tbody tr')).toHaveCount(2);
  expect(rig.store.reservations.default.items[1]).toEqual(theirs);
  await rig.button('取消', 'Cancel', card).click();
  rig.store.reservations.default.items.pop();
  const late = rig.hold('reservations');
  await clickFar(rig.button('删除', 'Delete', card.locator('tbody tr').first()));
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => late.waiting).toBe(1);
  await expect(card.locator('tbody tr').filter({ hasText: 'printer' })).toHaveCount(0);
  late.release();
});

// ---- a new entry is not an existing one -----------------------------------

test('Multi-WAN: a new line or rule never takes the place of a stored one', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const rig = await openStored(page, testInfo, 'multiwan', MULTIWAN, { answers: MULTIWAN_STATUS, prepare(rig) { rig.first = rig.hold('wans'); } });
  const key = rig.box('成员标识', 'Member Key'), ruleKey = rig.box('规则标识', 'Rule Key'), iface = rig.box('出口网卡', 'Egress Interface');
  // Nothing is added before the page knows what there is.
  await expect.poll(() => rig.first.waiting).toBe(1);
  await expect(rig.button('添加 WAN', 'Add WAN')).toBeDisabled();
  await expect(rig.button('添加规则', 'Add Rule')).toBeDisabled();
  rig.first.release();
  // The only line is wan2 in slot 1: the new one goes to slot 2 under a name of its own.
  await clickFar(rig.button('添加 WAN', 'Add WAN'));
  await expect(rig.frame.getByRole('spinbutton', { name: rig.text('出口槽位', 'Egress Slot'), exact: true })).toHaveValue('2');
  await expect(key).not.toHaveValue('wan2');
  await iface.fill('eth9');
  await key.fill('wan2');
  await rig.save().click();
  await expect(rig.toasts).toContainText('wan2');
  await expect(key).toBeVisible();
  expect(rig.writes).toEqual([]);
  await key.fill('wan3');
  await rig.save().click();
  await expect(key).toBeHidden();
  expect(rig.writes.map((item) => item.slice(0, 3))).toEqual([['create', 'wans', 'wan3']]);

  await clickFar(rig.button('添加规则', 'Add Rule'));
  await ruleKey.fill('rule1');
  await rig.box('匹配值', 'Match Value').fill('198.51.100.0/24');
  await rig.save().click();
  await expect(rig.toasts).toContainText('rule1');
  expect(rig.writes).toHaveLength(1);
});

for (const { id, resource, store, others, save, fill } of [
  { id: 'wan_core', resource: 'profiles', store: { profiles: { default: { mtu: 1400 }, office: { mtu: 1410 } }, sessions: {}, status: {} }, save: [['保存覆盖', 'Save Overrides'], ['应用', 'Apply']] },
  { id: 'vtolocal', resource: 'links', store: { links: { default: { mtu: 1400 }, office: { mtu: 1410 } }, status: {} }, save: [['保存并应用', 'Save and Apply']] },
  { id: 'lan_core', resource: 'profiles', store: { profiles: { default: { bridge: 'br-lan', addresses: ['192.0.2.1/25'] }, office: { bridge: 'br-office', addresses: ['192.0.2.129/25'] } }, status: {} }, others: { 'wan_core/status': [] }, save: [['应用网络', 'Apply Network']] },
  { id: 'pppoe_client', resource: 'profiles', store: { profiles: { default: { interface: 'eth0', username: 'a' }, office: { interface: 'eth1', username: 'b' } }, sessions: {} }, save: [['保存配置', 'Save Profile'], ['拨号', 'Dial']], fill: ['接口', 'Interface', 'eth2'] }
]) {
  test('The ' + id + ' page does not store a new profile over one of that name', async ({ page }, testInfo) => {
    const applied = [], apply = (payload) => { applied.push(payload); return {}; };
    const rig = await openStored(page, testInfo, id, store, { others, answers: { apply_network: apply, prepare_handoff: apply } });
    const select = rig.frame.locator('select').filter({ has: page.locator('option', { hasText: 'office' }) }).first();
    const typed = rig.frame.getByPlaceholder(rig.text(/^输入新/, /^Enter a new/));
    await expect(select).toHaveValue('default');
    await select.selectOption({ label: rig.text(id === 'lan_core' ? '新建 LAN...' : '新建配置...', id === 'lan_core' ? 'New LAN...' : 'New profile...') });
    // The host keeps every name in small letters; the plugin tells the LAN page how it writes one.
    await typed.fill(id === 'lan_core' ? 'office' : 'Office');
    if (fill) await rig.box(fill[0], fill[1]).fill(fill[2]);
    for (const [zh, en] of save) {
      const button = rig.button(zh, en, rig.header);
      await rig.toasts.evaluate((el) => el.replaceChildren());
      await expect(button).toBeEnabled();
      await clickFar(button);
      await expect(rig.toasts).toContainText('office');
    }
    expect([rig.writes, applied]).toEqual([[], []]);
    // A name the plugin would write as the one of that profile is none.
    if (id !== 'lan_core') {
      await typed.fill('Office-');
      await rig.toasts.evaluate((el) => el.replaceChildren());
      await rig.button(save[0][0], save[0][1], rig.header).click();
      await expect(rig.toasts).toContainText(rig.text('不能以“-”结尾', 'does not end with "-"'));
      expect([rig.writes, applied]).toEqual([[], []]);
    }
    // Nor over one that another page has stored since.
    const cellar = { mtu: 1300, interface: 'eth3' };
    rig.store[resource].cellar = cellar;
    await typed.fill('cellar');
    await rig.toasts.evaluate((el) => el.replaceChildren());
    await rig.button(save[0][0], save[0][1], rig.header).click();
    await expect(rig.toasts).toContainText('cellar');
    expect([rig.writes, applied]).toEqual([[], []]);
    await expect(typed).toHaveValue('cellar');
    await expect(select.locator('option', { hasText: 'cellar' })).toHaveCount(1);
    // Under a name of its own it is stored, and is that profile from then on.
    await typed.fill('Attic');
    await rig.button(save[0][0], save[0][1], rig.header).click();
    await expect.poll(() => applied.length + rig.writes.length).toBeGreaterThan(0);
    if (id === 'lan_core') return;
    await expect(select).toHaveValue('attic');
    await expect(typed).toBeHidden();
    await rig.button(save[0][0], save[0][1], rig.header).click();
    await expect.poll(() => rig.writes.filter((item) => item[1] === resource).map((item) => item.slice(0, 3))).toEqual([['create', resource, 'attic'], ['update', resource, 'attic']]);
    expect(rig.store[resource]).toMatchObject({ office: store[resource].office, cellar });
  });
}

const KEY = (byte) => Buffer.alloc(32, byte).toString('base64');
const openVpn = (page, testInfo, store, answers, prepare, files) => openStored(page, testInfo, 'vpn_core', store, { prepare, files: files || (() => ({ area: 'rulesets', max_files: 128, bytes: 0, files: [] })), answers: {
  health_status: { items: [] }, steering_get: { plan: { interfaces: [], bypass: [], rules: [] }, exits: [], targets: [], interfaces: [], missing: [], active: false, steer_interfaces: [] }, steering_stats: { rules: [], targets: [] },
  inspect: { phase: 'down', driver: 'wireguard', peers: [] }, ...answers } });

test('VPN: a new outlet waits for the list and does not take the place of a stored one', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const outlet = { driver: 'wireguard', slot: 2, mtu: 1420, addresses: ['10.77.0.1/32'], peers: [{ public_key: KEY(7), endpoint: 'vpn.example:51820', allowed_ips: ['0.0.0.0/0'] }] };
  const keys = [];
  const rig = await openVpn(page, testInfo, { profiles: { vpn1: outlet }, status: {} }, { set_key(payload) { keys.push(payload); return {}; } }, (rig) => { rig.first = rig.hold('profiles'); });
  const create = rig.button('新建出口', 'New outlet', rig.header), key = rig.box('出口标识', 'Outlet ID');
  await expect.poll(() => rig.first.waiting).toBe(1);
  await expect(create).toBeDisabled();
  rig.first.release();
  await expect(create).toBeEnabled();
  await clickFar(create);
  await expect(key).not.toHaveValue('vpn1');
  await key.fill('vpn1');
  await rig.box('本机 WireGuard 地址', 'Local WireGuard address').fill('10.78.0.1/32');
  await rig.frame.getByLabel(rig.text('WireGuard 私钥', 'WireGuard private key'), { exact: true }).fill(KEY(9));
  await rig.frame.getByLabel(rig.text('Peer 公钥', 'Peer public key'), { exact: true }).fill(KEY(8));
  await clickFar(rig.button('保存草稿', 'Save draft'));
  await expect(rig.toasts).toContainText(rig.text('已有标识为 vpn1', 'vpn1 exists already'));
  expect([rig.writes, keys]).toEqual([[], []]);
  await key.fill('office');
  await clickFar(rig.button('保存草稿', 'Save draft'));
  await expect.poll(() => rig.writes.map((item) => item.slice(0, 3))).toEqual([['create', 'profiles', 'office']]);
  expect(rig.store.profiles.vpn1).toEqual(outlet);

  // Opened before the next list is in, an outlet has what was just saved.
  await rig.button('收起编辑', 'Close editor').click();
  const card = rig.frame.locator('.vpn-outlet').filter({ hasText: 'office' }), addresses = rig.box('本机 WireGuard 地址', 'Local WireGuard address');
  await clickFar(rig.button('编辑', 'Edit', card));
  await expect(addresses).toHaveValue('10.78.0.1/32');
  await addresses.fill('10.78.0.2/32');
  rig.failing.add('profiles');
  await clickFar(rig.button('保存草稿', 'Save draft'));
  await expect.poll(() => rig.store.profiles.office.addresses).toEqual(['10.78.0.2/32']);
  await rig.button('收起编辑', 'Close editor').click();
  await clickFar(rig.button('编辑', 'Edit', card));
  await expect(addresses).toHaveValue('10.78.0.2/32');
});

test('VPN: a new outlet leaves the one of another page alone', async ({ page }, testInfo) => {
  const theirs = { driver: 'wireguard', slot: 5, mtu: 1420, addresses: ['10.77.0.1/32'], peers: [{ public_key: KEY(7), endpoint: 'vpn.example:51820', allowed_ips: ['0.0.0.0/0'] }] };
  const keys = [];
  const rig = await openVpn(page, testInfo, { profiles: {}, status: {} }, { set_key(payload) { keys.push(payload); return {}; } });
  const create = rig.button('新建出口', 'New outlet', rig.header);
  await expect(create).toBeEnabled();
  await clickFar(create);
  const key = await rig.box('出口标识', 'Outlet ID').inputValue();
  await rig.box('本机 WireGuard 地址', 'Local WireGuard address').fill('10.78.0.1/32');
  await rig.frame.getByLabel(rig.text('WireGuard 私钥', 'WireGuard private key'), { exact: true }).fill(KEY(9));
  await rig.frame.getByLabel(rig.text('Peer 公钥', 'Peer public key'), { exact: true }).fill(KEY(8));
  rig.store.profiles[key] = theirs;
  await clickFar(rig.button('保存草稿', 'Save draft'));
  await expect(rig.toasts).toContainText(rig.text('已有标识为 ' + key, key + ' exists already'));
  expect([rig.writes, keys, rig.store.profiles]).toEqual([[], [], { [key]: theirs }]);
  // The list has it to edit now.
  await expect(rig.frame.locator('.vpn-outlet').filter({ hasText: key })).toHaveCount(1);
  // One stored while the keys of this one are written stays as well, and
  // what was typed is there for another ID.
  const storing = rig.hold('set_key');
  await rig.box('出口标识', 'Outlet ID').fill('mine');
  await clickFar(rig.button('保存草稿', 'Save draft'));
  await expect.poll(() => storing.waiting).toBe(1);
  rig.store.profiles.mine = theirs;
  await rig.toasts.evaluate((el) => el.replaceChildren());
  storing.release();
  await expect(rig.toasts).toContainText(rig.text('已有标识为 mine', 'mine exists already'));
  expect([rig.writes, rig.store.profiles.mine]).toEqual([[], theirs]);
  await rig.box('出口标识', 'Outlet ID').fill('ours');
  await clickFar(rig.button('保存草稿', 'Save draft'));
  await expect.poll(() => rig.writes.map((item) => item.slice(0, 3))).toEqual([['create', 'profiles', 'ours']]);
  expect(keys[keys.length - 1]).toMatchObject({ key: 'ours', value: KEY(9) });
});

test('VPN: a preshared key stays with its peer over the next saves and after a refusal', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const keys = [];
  const rig = await openVpn(page, testInfo, { profiles: {}, status: {} }, { set_key(payload) { keys.push([payload.name || 'own', payload.value]); return {}; } });
  const create = rig.button('新建出口', 'New outlet', rig.header), save = rig.button('保存草稿', 'Save draft');
  await expect(create).toBeEnabled();
  await clickFar(create);
  const id = await rig.box('出口标识', 'Outlet ID').inputValue(), address = rig.box('本机 WireGuard 地址', 'Local WireGuard address');
  const own = rig.frame.getByLabel(rig.text('WireGuard 私钥', 'WireGuard private key'), { exact: true }), psk = rig.frame.getByLabel(rig.text('Peer 预共享密钥', 'Peer preshared key'), { exact: true });
  await address.fill('10.78.0.1/32');
  await own.fill(KEY(9));
  await rig.frame.getByLabel(rig.text('Peer 公钥', 'Peer public key'), { exact: true }).fill(KEY(8));
  await psk.fill(KEY(5));
  // Refused, the keys stay for the next try.
  rig.failing.add('set_key');
  await clickFar(save);
  await expect(rig.toasts).toContainText('no answer');
  await expect(own).toHaveValue(KEY(9));
  await expect(psk).toHaveValue(KEY(5));
  rig.failing.clear();
  keys.length = 0;
  await clickFar(save);
  await expect.poll(() => rig.writes.length).toBe(1);
  await expect(psk).toHaveValue('');
  await address.fill('10.78.0.2/32');
  await clickFar(save);
  await expect.poll(() => rig.writes.length).toBe(2);
  const secret = 'psk_' + id + '_0';
  expect(keys).toEqual([['own', KEY(9)], [secret, KEY(5)]]);
  expect(rig.store.profiles[id]).toMatchObject({ addresses: ['10.78.0.2/32'], peers: [{ public_key: KEY(8), preshared_key_secret: secret }] });
});

test('VPN: a list asked for before a save does not bring the old outlet back', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const outlet = { driver: 'wireguard', slot: 1, mtu: 1420, addresses: ['10.77.0.1/32'], peers: [{ public_key: KEY(7), endpoint: '192.0.2.9:51820', allowed_ips: ['0.0.0.0/0'] }] };
  // While an outlet starts, the page asks for the lists every few seconds.
  const rig = await openVpn(page, testInfo, { profiles: { vpn1: outlet }, status: { vpn1: { phase: 'starting' } } }, {});
  const card = rig.frame.locator('.vpn-outlet').filter({ hasText: 'vpn1' }), addresses = rig.box('本机 WireGuard 地址', 'Local WireGuard address');
  await clickFar(rig.button('编辑', 'Edit', card));
  await addresses.fill('10.78.0.9/32');
  const late = rig.hold('profiles');
  await expect.poll(() => late.waiting, { timeout: 10000 }).toBe(1);
  late.pass();
  rig.failing.add('profiles');
  await clickFar(rig.button('保存草稿', 'Save draft'));
  await expect.poll(() => rig.store.profiles.vpn1.addresses).toEqual(['10.78.0.9/32']);
  await clickFar(rig.button('收起编辑', 'Close editor'));
  late.open();
  await page.waitForTimeout(300);
  await clickFar(rig.button('编辑', 'Edit', card));
  await expect(addresses).toHaveValue('10.78.0.9/32');
});

test('VPN: a client that was stored but could not be applied outlives the next save of its server', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const peer = (name, byte) => ({ name, public_key: KEY(byte), allowed_ips: ['10.66.0.' + byte + '/32'] });
  const rig = await openVpn(page, testInfo, { profiles: { srv: { role: 'server', driver: 'wireguard', listen_port: 51820, addresses: ['10.66.0.1/24'], peers: [peer('laptop', 2)] } }, status: { srv: { phase: 'applied', role: 'server' } } }, {
    wg_peer_add(payload, rig) { rig.store.profiles.srv.peers.push(peer(payload.name, 3)); return {}; },
    wg_peer_remove(payload, rig) { rig.store.profiles.srv.peers = rig.store.profiles.srv.peers.filter((item) => item.public_key !== payload.public_key); return {}; } });
  const card = rig.frame.locator('.vpn-outlet').filter({ hasText: 'srv' }), details = rig.frame.locator('.vpn-details');
  const names = () => rig.store.profiles.srv.peers.map((item) => item.name);
  rig.failing.add('wg_peer_add').add('wg_peer_remove');
  await clickFar(rig.button('客户端', 'Clients', card));
  await rig.box('客户端名称', 'Client name', details).fill('phone');
  await clickFar(rig.button('添加客户端', 'Add client', details));
  await expect(rig.toasts).toContainText('no answer');
  await expect(details.locator('.vpn-client')).toHaveCount(2);
  // It is stored: added again it would be a second one.
  await expect(rig.box('客户端名称', 'Client name', details)).toHaveValue('');
  await clickFar(rig.button('删除客户端', 'Remove client', details.locator('.vpn-client').filter({ hasText: 'laptop' })));
  await page.locator('#confirmSubmitBtn').click();
  await expect(details.locator('.vpn-client')).toHaveCount(1);
  await clickFar(rig.button('编辑', 'Edit', card));
  await rig.box('服务端地址', 'Server addresses').fill('10.66.0.254/24');
  // Another page adds one while the editor is open.
  rig.store.profiles.srv.peers.push(peer('tablet', 4));
  await clickFar(rig.button('保存草稿', 'Save draft'));
  await expect.poll(() => rig.writes.length).toBe(1);
  expect(names()).toEqual(['phone', 'tablet']);
});

test('VPN: the client this page adds is told from one another page has added', async ({ page }, testInfo) => {
  const peer = (name, byte) => ({ name, public_key: KEY(byte), allowed_ips: ['10.66.0.' + byte + '/32'], key_secret: 'key_' + byte });
  const shown = [];
  const rig = await openVpn(page, testInfo, { profiles: { srv: { role: 'server', driver: 'wireguard', listen_port: 51820, addresses: ['10.66.0.1/24'], peers: [] } }, status: { srv: { phase: 'applied', role: 'server' } } }, {
    wg_peer_add(payload, rig) { if (!rig.failing.size) rig.store.profiles.srv.peers.push(peer('phone', 3), peer(payload.name, 4)); return {}; },
    wg_peer_config(payload) { shown.push(payload.public_key); return { config: '[Interface]' }; } });
  const details = rig.frame.locator('.vpn-details'), name = rig.box('客户端名称', 'Client name', details), key = rig.box('客户端公钥（可选）', 'Client public key (optional)', details), add = rig.button('添加客户端', 'Add client', details);
  await clickFar(rig.button('客户端', 'Clients', rig.frame.locator('.vpn-outlet').filter({ hasText: 'srv' })));
  await name.fill('laptop');
  await clickFar(add);
  await expect(rig.toasts).toContainText(/laptop/);
  await expect.poll(() => shown).toEqual([KEY(4)]);
  // A refusal leaves what was typed, whoever else was added.
  rig.store.profiles.srv.peers.push(peer('tablet', 5));
  rig.failing.add('wg_peer_add');
  await name.fill('tv');
  await key.fill('typo');
  await clickFar(add);
  await expect(rig.toasts).toContainText('no answer');
  await expect(details.locator('.vpn-client').filter({ hasText: 'tablet' })).toHaveCount(1);
  await expect(name).toHaveValue('tv');
  await expect(key).toHaveValue('typo');
});

test('VPN: a client that was added is not left in the form when the lists fail', async ({ page }, testInfo) => {
  const rig = await openVpn(page, testInfo, { profiles: { srv: { role: 'server', driver: 'wireguard', listen_port: 51820, addresses: ['10.66.0.1/24'], peers: [] } }, status: { srv: { phase: 'applied', role: 'server' } } }, {
    wg_peer_add(payload, rig) { rig.failing.add('status'); return {}; } });
  const details = rig.frame.locator('.vpn-details'), name = rig.box('客户端名称', 'Client name', details);
  await clickFar(rig.button('客户端', 'Clients', rig.frame.locator('.vpn-outlet').filter({ hasText: 'srv' })));
  await name.fill('phone');
  await clickFar(rig.button('添加客户端', 'Add client', details));
  await expect(rig.toasts).toContainText('no answer');
  await expect(name).toHaveValue('');
});

test('VPN: a new subscription, remote rule set or rule set file does not take the place of a stored one', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const files = [], stored = [], put = [], save = (name) => (payload) => { stored.push([name, payload.key || payload.name]); return {}; };
  const rig = await openVpn(page, testInfo, { profiles: {}, status: {}, ruleset_sources: {} }, { sub_list: () => ({ items: rig.subs }), sub_save: save('sub'), ruleset_source_save: save('source') }, (rig) => { rig.subs = []; }, ({ method, name }) => {
    if (method === 'PUT') { put.push(name); return {}; }
    return { area: 'rulesets', max_files: 128, bytes: 10 * files.length, files: files.map((name) => ({ name, bytes: 10, updated_at: '2026-12-01T00:00:00Z' })) };
  });
  const tab = (zh, en) => rig.frame.getByRole('tab', { name: rig.text(zh, en), exact: true }).click();
  // Each of them was added on another page after this one was read.
  await tab('订阅', 'Subscriptions');
  await clickFar(rig.button('添加订阅', 'Add subscription'));
  await rig.box('订阅标识', 'Subscription ID').fill('air');
  rig.subs = [{ key: 'air', name: 'Air', nodes: 0 }];
  await clickFar(rig.button('保存订阅', 'Save subscription'));
  await expect(rig.toasts).toContainText(rig.text('已有标识为 air 的订阅', 'subscription with the ID air exists'));
  await rig.box('订阅标识', 'Subscription ID').fill('sea');
  await clickFar(rig.button('保存订阅', 'Save subscription'));
  await expect.poll(() => stored).toEqual([['sub', 'sea']]);
  // The ID of a stored one stays.
  await clickFar(rig.button('编辑', 'Edit', rig.frame.locator('.vpn-sub-card').filter({ hasText: 'Air' })));
  await expect(rig.box('订阅标识', 'Subscription ID')).toHaveValue('air');
  await expect(rig.box('订阅标识', 'Subscription ID')).not.toBeEditable();
  await clickFar(rig.button('取消', 'Cancel'));
  stored.length = 0;
  stored.push(['sub', 'sea']);

  await tab('规则集', 'Rule sets');
  await clickFar(rig.button('添加远端规则集', 'Add remote rule set'));
  await rig.box('文件名', 'File name').fill('cn.mrs');
  rig.store.ruleset_sources.cn = { name: 'cn.mrs', url_display: 'https://lists.example/cn.mrs', interval_hours: 24, state: 'ready' };
  await rig.box('下载地址', 'Download URL').fill('https://other.example/cn.mrs');
  await clickFar(rig.button('仅保存', 'Save only'));
  await expect(rig.toasts).toContainText(rig.text('cn.mrs 已经是远端规则集', 'cn.mrs is a remote rule set already'));
  expect(stored).toHaveLength(1);
  await clickFar(rig.button('取消', 'Cancel'));
  const item = (name) => rig.frame.locator('.vpn-ruleset-item').filter({ hasText: name });
  await expect(rig.button('远端设置', 'Remote settings', item('cn.mrs'))).toBeVisible();
  // A file that was only uploaded, as far as this page knows.
  files.push('ads.mrs');
  await clickFar(rig.button('刷新', 'Refresh', rig.frame.locator('.vpn-panel').filter({ has: item('cn.mrs') })));
  await clickFar(rig.button('设置远端', 'Set remote', item('ads.mrs')));
  rig.store.ruleset_sources.ads = { name: 'ads.mrs', url_display: 'https://lists.example/ads.mrs', interval_hours: 24, state: 'ready' };
  await rig.box('下载地址', 'Download URL').fill('https://other.example/ads.mrs');
  await clickFar(rig.button('仅保存', 'Save only'));
  await expect(rig.toasts).toContainText(rig.text('ads.mrs 已经是远端规则集', 'ads.mrs is a remote rule set already'));
  expect(stored).toHaveLength(1);
  await clickFar(rig.button('取消', 'Cancel'));

  await clickFar(rig.button('新建文本规则集', 'New text rule set'));
  await rig.box('文件名', 'File name').fill('mine.list');
  await rig.box('内容', 'Content').fill('mine.example');
  files.push('mine.list');
  await clickFar(rig.save());
  await expect(page.locator('#confirmModal')).toContainText('mine.list');
  await page.locator('#confirmCancelBtn').click();
  await expect(rig.box('内容', 'Content')).toHaveValue('mine.example');
  expect(put).toEqual([]);
});

test('VPN: the text of a rule set is the answer to its last opening', async ({ page }, testInfo) => {
  const texts = ['old.example\n', 'new.example\n'], gates = [];
  const rig = await openVpn(page, testInfo, { profiles: {}, status: {}, ruleset_sources: {} }, {}, null, async ({ name }) => {
    if (!name) return { area: 'rulesets', max_files: 128, bytes: 10, files: [{ name: 'mine.list', bytes: 10, updated_at: '2026-12-01T00:00:00Z' }] };
    const text = texts[gates.length];
    await new Promise((resolve) => gates.push(resolve));
    return { body: text };
  });
  await rig.frame.getByRole('tab', { name: rig.text('规则集', 'Rule sets'), exact: true }).click();
  const edit = rig.button('编辑', 'Edit', rig.frame.locator('.vpn-ruleset-item')), content = rig.box('内容', 'Content');
  await clickFar(edit);
  await expect.poll(() => gates.length).toBe(1);
  await rig.button('取消', 'Cancel').click();
  await clickFar(edit);
  await expect.poll(() => gates.length).toBe(2);
  gates[0]();
  await page.waitForTimeout(300);
  await expect(content).toHaveValue('');
  gates[1]();
  await expect(content).toHaveValue('new.example\n');
});

// ---- answers that are missing do not lock the rest ------------------------

test('UPnP: settings the plugin refuses can be read and put right', async ({ page }, testInfo) => {
  const rig = await openStored(page, testInfo, 'upnp', { settings: { default: { enabled: true, wan_id: 'stored', lan_interfaces: ['br-stored'] } } }, { prepare(rig) { rig.failing.add('status'); } });
  const lan = rig.box('LAN 监听接口', 'LAN Listen Interfaces');
  await expect(lan).toHaveValue('br-stored');
  await expect(rig.toasts).toContainText('no answer');
  await lan.fill('br-lan');
  await rig.button('保存设置', 'Save Settings', rig.header).click();
  await expect.poll(() => rig.writes.length).toBe(1);
  expect(rig.writes[0][3]).toMatchObject({ enabled: true, wan_id: 'stored', lan_interfaces: ['br-lan'] });
});

test('PPPoE: a profile that could not be read is not saved over', async ({ page }, testInfo) => {
  const applied = [], apply = (payload) => { applied.push(payload); return {}; };
  const stored = { default: { interface: 'eth0', username: 'stored' } };
  const rig = await openStored(page, testInfo, 'pppoe_client', { profiles: stored, sessions: {} }, { answers: { dial: apply, discover: apply }, prepare(rig) { rig.failing.add('profiles/default'); } });
  const user = rig.box('用户名', 'Username'), iface = rig.box('接口', 'Interface');
  await expect(rig.frame.locator('select').filter({ has: page.locator('option', { hasText: 'default' }) }).first()).toHaveValue('default');
  await iface.fill('eth9');
  for (const [zh, en, bar] of [['保存配置', 'Save Profile', 'header'], ['拨号', 'Dial', 'header'], ['发现', 'Discover', 'frame']]) {
    await rig.toasts.evaluate((el) => el.replaceChildren());
    await clickFar(rig.button(zh, en, rig[bar]));
    await expect(rig.toasts, en).toContainText(rig.text('不能保存', 'Nothing can be saved'));
  }
  expect([rig.writes, applied]).toEqual([[], []]);
  rig.failing.clear();
  await clickFar(rig.button('加载配置', 'Load Profile'));
  await page.locator('#confirmSubmitBtn').click();
  await expect(user).toHaveValue('stored');
  await user.fill('changed');
  await rig.button('保存配置', 'Save Profile', rig.header).click();
  await expect.poll(() => rig.writes.map((item) => [item[0], item[2], item[3].interface, item[3].username])).toEqual([['update', 'default', 'eth0', 'changed']]);
});

test('PPPoE: a dial stores its profile, also when it fails, and a session can be cut without one', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const dialed = [];
  const rig = await openStored(page, testInfo, 'pppoe_client', { profiles: { default: { interface: 'eth0', username: 'stored' } }, sessions: {} }, { answers: {
    dial(payload, rig) { dialed.push(payload.profile_key); rig.store.profiles[payload.profile_key] = { interface: payload.interface, username: payload.username }; return {}; },
    disconnect(payload) { dialed.push(['disconnect', payload.profile_key]); return {}; } } });
  const select = rig.frame.locator('select').filter({ has: page.locator('option', { hasText: 'default' }) }).first(), typed = rig.frame.getByPlaceholder(rig.text(/^输入新/, /^Enter a new/));
  const dial = rig.button('拨号', 'Dial', rig.header), user = rig.box('用户名', 'Username');
  await expect(select).toHaveValue('default');
  await select.selectOption({ label: rig.text('新建配置...', 'New profile...') });
  await user.fill('second');
  // A name the plugin would keep under another one.
  for (const name of ['家里', 'work-']) {
    await typed.fill(name);
    await rig.toasts.evaluate((el) => el.replaceChildren());
    await clickFar(dial);
    await expect(rig.toasts).toContainText(rig.text('以字母或数字开头', 'starts with a letter or digit'));
  }
  expect(dialed).toEqual([]);
  await typed.fill('Work');
  rig.failing.add('dial');
  await clickFar(dial);
  await expect(rig.toasts).toContainText('no answer');
  await expect(select).toHaveValue('work');
  await user.fill('third');
  await clickFar(rig.button('保存配置', 'Save Profile', rig.header));
  await expect.poll(() => rig.writes.map((item) => [item[0], item[2], item[3].username])).toEqual([['update', 'work', 'third']]);
  expect(dialed).toEqual(['work']);
  expect(rig.store.profiles.default.username).toBe('stored');

  const session = { profile_key: 'default', session_id: 7, lcp_ready: true, phase: 'connected' };
  const other = await openStored(page, testInfo, 'pppoe_client', { profiles: { default: { interface: 'eth0', username: 'stored' } }, sessions: { last: session } }, {
    answers: { disconnect(payload) { dialed.push(['disconnect', payload.profile_key]); return {}; } }, prepare(rig) { rig.failing.add('profiles/default'); } });
  await clickFar(other.button('断开', 'Disconnect', other.header));
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => dialed.slice(1)).toEqual([['disconnect', 'default']]);
  // What could not be read at first is read with the next refresh.
  await expect(user).toHaveValue('');
  other.failing.clear();
  await clickFar(other.button('刷新状态', 'Refresh State'));
  await expect(user).toHaveValue('stored');
});

test('Firewall: a page that could not be read offers nothing to edit, in either language', async ({ page }, testInfo) => {
  const rig = await openStored(page, testInfo, 'firewall', { settings: { default: { interfaces: ['eth0'] } }, policies: {}, sets: {} }, { answers: { status: { generation: 1, loaded: true, interfaces: ['eth0'], policies: [], sets: [], global: {}, attachments: { interfaces: [] } }, interfaces: [], check: { errors: [], warnings: [], token: '' }, bans: { items: [], done: true }, events: [] },
    prepare(rig) { rig.failing.add('policies'); } });
  const retry = (locale) => rig.frame.getByRole('button', { name: locale === 'zh-CN' ? '重试' : 'Retry', exact: true });
  await expect(retry(rig.locale)).toBeVisible();
  const next = rig.locale === 'zh-CN' ? 'en-US' : 'zh-CN';
  await page.evaluate((locale) => window.VeerApp.setLocale(locale), next);
  await expect(retry(next)).toBeVisible();
  await expect(rig.frame.locator('.fw-status-card')).toHaveCount(0);
  await page.evaluate((locale) => window.VeerApp.setLocale(locale), rig.locale);
  rig.failing.clear();
  await clickFar(retry(rig.locale));
  await expect(rig.frame.locator('.fw-status-card')).toHaveCount(1);
  // A set another page has made since then stays.
  const set = rig.frame.locator('.fw-set-editor');
  await clickFar(rig.button('新建集合', 'New set'));
  rig.store.sets.friends = { elements: ['192.0.2.1/32'] };
  await rig.box('集合名', 'Set name', set).fill('friends');
  await clickFar(rig.save(set));
  await expect(set).toContainText(rig.text('集合 friends 已存在', 'Set friends already exists'));
  await expect(rig.row('friends')).toHaveCount(1);
  expect(rig.writes).toEqual([]);
});

test('DDNS: a job added before the list is read does not take the place of a stored one', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const home = { name: 'home', provider: 'cloudflare', domain: 'stored.example', source_mode: 'interface', interface: 'eth0', enabled: true };
  const rig = await openStored(page, testInfo, 'ddns', { profiles: { home } }, { answers: { status: { summary: {}, profiles: [], history: [] }, interfaces: { wans: [], interfaces: [] } }, prepare(rig) { rig.first = rig.hold('profiles'); } });
  const name = rig.box('名称', 'Name'), domain = rig.box('主域名 / 完整域名', 'Domain / FQDN'), save = rig.button('保存配置', 'Save Profile');
  await expect.poll(() => rig.first.waiting).toBe(1);
  await clickFar(rig.button('添加任务', 'Add Profile', rig.header));
  await name.fill('home');
  await domain.fill('mine.example');
  await rig.box('网卡接口', 'Interface').fill('eth1');
  await clickFar(save);
  await expect(rig.toasts).toContainText(rig.text('还没有加载完', 'still loading'));
  rig.first.release();
  await expect(rig.row('stored.example')).toHaveCount(1);
  await clickFar(save);
  await expect(name).toBeHidden();
  expect(rig.writes.map((item) => item.slice(0, 3))).toEqual([['create', 'profiles', 'home-2']]);
  expect(rig.store.profiles.home).toEqual(home);

  await refreshedLate(rig, { list: 'profiles', refresh: rig.button('刷新状态', 'Refresh', rig.header), open: () => rig.edit(/stored\.example|moved\.example/), field: domain, save, editor: name, value: 'moved.example' });
});

// ---- stored, but not applied ----------------------------------------------

test('DNS: an entry that is stored but could not be applied is the one in the editor from then on', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const rig = await openDns(page, testInfo);
  const addresses = rig.box('地址（逗号或空格分隔）', 'Addresses (comma or space separated)'), host = rig.around('地址（逗号或空格分隔）', 'Addresses (comma or space separated)');
  const group = rig.around('组名', 'Group Key'), rule = rig.around('域名（每行一个）', 'Domains (one per line)');
  const steps = [
    ['hosts', 'printer', host, () => rig.button('添加名称', 'Add Name'), async () => { await rig.box('名称', 'Name', host).fill('printer'); await addresses.fill('192.0.2.20'); }],
    ['upstreams', 'home', group, () => rig.button('添加上游组', 'Add Group'), async () => { await rig.box('组名', 'Group Key').fill('home'); await rig.box('服务器（每行一个）', 'Servers (one per line)', group).fill('192.0.2.54'); }],
    ['rules', 'ads', rule, () => rig.button('添加规则集', 'Add Rule Set'), async () => { await rig.box('名称', 'Name', rule).fill('Ads'); await rig.box('域名（每行一个）', 'Domains (one per line)').fill('ads.example'); }]
  ];
  for (const [resource, key, editor, add, fill] of steps) {
    rig.writes.length = 0;
    rig.unapplied.add(resource);
    await clickFar(add());
    await fill();
    await clickFar(rig.save(editor));
    await expect(editor).toContainText('not applied');
    await expect(editor.getByRole('heading')).toContainText(new RegExp(key, 'i'));
    rig.unapplied.delete(resource);
    await clickFar(rig.save(editor));
    await expect(editor).toBeHidden();
    expect(rig.writes.map((item) => item.slice(0, 3)), resource).toEqual([['create', resource, key], ['update', resource, key]]);
  }

  // A rename is finished all the same, and what was deleted is gone.
  rig.unapplied.add('hosts');
  await clickFar(rig.edit('printer'));
  await rig.box('名称', 'Name', host).fill('scanner');
  await clickFar(rig.save(host));
  await expect(host).toContainText('not applied');
  await expect(rig.row('scanner')).toHaveCount(1);
  await expect(rig.row('printer')).toHaveCount(0);
  await clickFar(rig.button('取消', 'Cancel', host));
  await clickFar(rig.button('删除', 'Delete', rig.row('scanner')));
  await page.locator('#confirmSubmitBtn').click();
  await expect(rig.row('scanner')).toHaveCount(0);
  expect(Object.keys(rig.store.hosts)).toEqual(['nas']);

  // The old name is taken off with the next save when that failed, and one
  // can go back to it.
  rig.unapplied.clear();
  rig.failing.add('DELETE hosts');
  await clickFar(rig.edit('nas'));
  for (const next of ['files', 'nas', 'files']) {
    await rig.box('名称', 'Name', host).fill(next);
    await clickFar(rig.save(host));
    await expect(host).toContainText('no answer');
    await expect(host.getByRole('heading')).toContainText(next);
  }
  rig.failing.clear();
  await clickFar(rig.save(host));
  await expect(host).toBeHidden();
  await expect(rig.row('nas')).toHaveCount(0);
  expect(Object.keys(rig.store.hosts)).toEqual(['files']);
});

test('DNS: a proxy password stored with settings that could not be applied can be taken off again', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const rig = await openDns(page, testInfo);
  const group = rig.around('组名', 'Group Key'), defaults = rig.frame.locator('section').filter({ has: rig.button('保存上游', 'Save Upstreams') });
  await clickFar(rig.button('添加上游组', 'Add Group'));
  await rig.box('组名', 'Group Key').fill('home');
  rig.unapplied.add('upstreams');
  for (const [form, save] of [[group, rig.save(group)], [defaults, rig.button('保存上游', 'Save Upstreams')]]) {
    const password = form.getByLabel(rig.text('代理密码（可空）', 'Proxy Password (optional)'), { exact: true }), user = rig.box('代理用户名（可空）', 'Proxy User (optional)', form);
    rig.writes.length = 0;
    await rig.box('服务器（每行一个）', 'Servers (one per line)', form).fill('tls://192.0.2.54');
    await form.getByRole('combobox', { name: rig.text('上游代理（可空）', 'Upstream Proxy (optional)'), exact: true }).fill('socks5://192.0.2.7:1080');
    await user.fill('me');
    await password.fill('secret');
    await clickFar(save);
    await expect.poll(() => rig.writes.length).toBe(1);
    await expect(password).toHaveAttribute('placeholder', rig.text('已保存，留空不修改', 'Saved; leave empty to keep'));
    await password.fill('');
    await user.fill('');
    await clickFar(save);
    await expect.poll(() => rig.writes.length).toBe(2);
    expect(rig.writes.map((item) => item[3].proxy_password)).toEqual(['secret', '']);
  }
  // Both are stored: there is nothing left to save.
  await expect(rig.frame.getByText(rig.text('未保存', 'Unsaved'), { exact: true }).filter({ visible: true })).toHaveCount(0);
});

test('DNS: a name blocked while another page makes the rule set for it goes into that one', async ({ page }, testInfo) => {
  const store = copy(DNS);
  delete store.rules.quick_block;
  store.rules.quick_allow = { name: 'Allowed', action: 'allow', domains: ['ads.example', 'good.example'], enabled: true };
  const rig = await openStored(page, testInfo, 'dns_core', store, { answers: dnsLog(['ads.example']) });
  const block = rig.button('拦截', 'Block', rig.row('ads.example'));
  await expect(block).toBeVisible();
  const writing = rig.hold('write rules');
  await clickFar(block);
  await expect.poll(() => writing.waiting).toBe(1);
  rig.store.rules.quick_block = { name: 'Quick', action: 'block', domains: ['theirs.example'], enabled: true };
  writing.release();
  await expect(rig.toasts).toContainText('ads.example');
  await expect.poll(() => rig.store.rules.quick_block.domains).toEqual(['theirs.example', 'ads.example']);
  expect(rig.store.rules.quick_allow.domains).toEqual(['good.example']);
});

test('DNS: a new entry leaves the one of another page alone', async ({ page }, testInfo) => {
  const rig = await openDns(page, testInfo);
  const host = rig.around('地址（逗号或空格分隔）', 'Addresses (comma or space separated)'), rule = rig.around('域名（每行一个）', 'Domains (one per line)');
  const theirs = { hosts: { name: 'printer', addresses: ['192.0.2.99'], enabled: true }, rules: { name: 'Ads', action: 'allow', domains: ['theirs.example'], enabled: true } };
  rig.store.hosts.printer = theirs.hosts;
  rig.store.rules.ads = theirs.rules;
  await clickFar(rig.button('添加名称', 'Add Name'));
  await rig.box('名称', 'Name', host).fill('Printer');
  await rig.box('地址（逗号或空格分隔）', 'Addresses (comma or space separated)').fill('192.0.2.20');
  await clickFar(rig.save(host));
  await expect(host).toContainText(rig.text('请换一个名字', 'choose another name'));
  await expect(rig.row('192.0.2.99')).toHaveCount(1);
  await clickFar(rig.button('取消', 'Cancel', host));
  // The key of a rule set is made from its name: the next free one.
  await clickFar(rig.button('添加规则集', 'Add Rule Set'));
  await rig.box('名称', 'Name', rule).fill('Ads');
  await rig.box('域名（每行一个）', 'Domains (one per line)').fill('mine.example');
  await clickFar(rig.save(rule));
  await expect(rule).toBeHidden();
  expect(rig.writes.map((item) => item.slice(0, 3))).toEqual([['create', 'rules', 'ads-2']]);
  expect([rig.store.hosts.printer, rig.store.rules.ads]).toEqual([theirs.hosts, theirs.rules]);
});

test('Multi-WAN: a line or a rule that is stored but could not be applied is the one in the editor from then on', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const rig = await openStored(page, testInfo, 'multiwan', MULTIWAN, { answers: MULTIWAN_STATUS });
  const line = rig.box('成员标识', 'Member Key'), rule = rig.box('规则标识', 'Rule Key'), name = rig.box('显示名称', 'Display Name');
  for (const [resource, id, key, add, fill] of [
    ['wans', line, 'wan9', rig.button('添加 WAN', 'Add WAN'), () => rig.box('出口网卡', 'Egress Interface').fill('eth9')],
    ['rules', rule, 'rule9', rig.button('添加规则', 'Add Rule'), () => rig.box('匹配值', 'Match Value').fill('198.51.100.0/24')]
  ]) {
    rig.writes.length = 0;
    rig.unapplied.add(resource);
    await clickFar(add);
    await id.fill(key);
    await fill();
    await rig.toasts.evaluate((el) => el.replaceChildren());
    await clickFar(rig.save());
    await expect(rig.toasts).toContainText('not applied');
    await expect(id).toBeDisabled();
    await expect(id).toHaveValue(key);
    // Refreshed meanwhile, it is still this one.
    await clickFar(rig.button('刷新', 'Refresh', rig.header));
    await name.fill('Mine');
    rig.unapplied.delete(resource);
    await clickFar(rig.save());
    await expect(id).toBeHidden();
    expect(rig.writes.map((item) => item.slice(0, 3)), resource).toEqual([['create', resource, key], ['update', resource, key]]);
  }
  // What was deleted is gone.
  rig.unapplied.add('rules');
  await clickFar(rig.button('删除', 'Delete', rig.row('198.51.100.0/24')));
  await page.locator('#confirmSubmitBtn').click();
  await expect(rig.row('198.51.100.0/24')).toHaveCount(0);
  await expect(rig.row('192.0.2.0/24')).toHaveCount(1);
});

test('Multi-WAN: a line that only the status knows is read before it is edited, and its slot is taken', async ({ page }, testInfo) => {
  const other = { ...MULTIWAN.wans.wan2, name: 'Other', slot: 2 };
  const rig = await openStored(page, testInfo, 'multiwan', MULTIWAN, { answers: { status: () => ({ ...MULTIWAN_STATUS.status, wans: [{ key: 'wan3', name: 'Other', slot: 2, interface: 'eth2', tier: 1, weight: 10, health: {} }] }) } });
  const line = rig.box('成员标识', 'Member Key');
  await expect(rig.row('Other')).toHaveCount(1);
  await clickFar(rig.button('添加 WAN', 'Add WAN'));
  await expect(rig.frame.getByRole('spinbutton', { name: rig.text('出口槽位', 'Egress Slot'), exact: true })).toHaveValue('3');
  await expect(line).toHaveValue('wan4');
  await clickFar(rig.button('取消', 'Cancel'));
  rig.store.wans.wan3 = other;
  await clickFar(rig.edit('Other'));
  await expect(line).toHaveValue('wan3');
  await expect(rig.box('显示名称', 'Display Name')).toHaveValue('Other');
});

test('DDNS: a job that is stored but could not be applied is the one in the editor from then on', async ({ page }, testInfo) => {
  const rig = await openStored(page, testInfo, 'ddns', { profiles: {} }, { answers: { status: { summary: {}, profiles: [], history: [] }, interfaces: { wans: [], interfaces: [] } } });
  const name = rig.box('名称', 'Name'), save = rig.button('保存配置', 'Save Profile');
  rig.unapplied.add('profiles');
  // Another page has made one of that name meanwhile.
  await expect(rig.button('添加任务', 'Add Profile', rig.header)).toBeEnabled();
  await clickFar(rig.button('添加任务', 'Add Profile', rig.header));
  const theirs = { name: 'home', provider: 'cloudflare', domain: 'theirs.example', source_mode: 'interface', interface: 'eth0', enabled: true };
  rig.store.profiles.home = theirs;
  await name.fill('home');
  await rig.box('主域名 / 完整域名', 'Domain / FQDN').fill('mine.example');
  await rig.box('网卡接口', 'Interface').fill('eth1');
  await clickFar(save);
  await expect(rig.toasts).toContainText('not applied');
  await expect(rig.row('mine.example')).toHaveCount(1);
  rig.unapplied.clear();
  await clickFar(save);
  await expect(name).toBeHidden();
  expect(rig.writes.map((item) => item.slice(0, 3))).toEqual([['create', 'profiles', 'home-2'], ['update', 'profiles', 'home-2']]);
  expect(rig.store.profiles.home).toEqual(theirs);
});

test('Local interfaces: a new profile that is stored but could not be applied is that profile from then on', async ({ page }, testInfo) => {
  const rig = await openStored(page, testInfo, 'vtolocal', { links: { default: { mtu: 1400 }, office: { mtu: 1410 } }, status: {} });
  const select = rig.frame.locator('select').filter({ has: page.locator('option', { hasText: 'office' }) }).first(), save = rig.button('保存并应用', 'Save and Apply', rig.header);
  await expect(select).toHaveValue('default');
  await select.selectOption({ label: rig.text('新建配置...', 'New profile...') });
  await rig.frame.getByPlaceholder(rig.text(/^输入新/, /^Enter a new/)).fill('attic');
  rig.unapplied.add('links');
  await clickFar(save);
  await expect(rig.toasts).toContainText('not applied');
  await expect(select).toHaveValue('attic');
  rig.unapplied.clear();
  await clickFar(save);
  await expect.poll(() => rig.writes.map((item) => item.slice(0, 3))).toEqual([['create', 'links', 'attic'], ['update', 'links', 'attic']]);
});

test('UPnP and Multi-WAN: settings that are stored but could not be applied are not called unsaved', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  for (const [id, store, answers, zh, en] of [
    ['upnp', { settings: { default: { enabled: true, wan_id: 'stored', lan_interfaces: ['br-stored'] } } }, { status: { status: {}, mappings: [], stats: {} } }, 'LAN 监听接口', 'LAN Listen Interfaces'],
    ['multiwan', MULTIWAN, MULTIWAN_STATUS, '受管 LAN 接口', 'Steered LAN Interfaces']
  ]) {
    const rig = await openStored(page, testInfo, id, store, { answers }), lan = rig.box(zh, en), unsaved = rig.frame.getByText(rig.text(/未保存/, /unsaved/i)).filter({ visible: true });
    await expect(lan).not.toHaveValue('');
    await lan.fill('br-other');
    await expect(unsaved).toHaveCount(1);
    rig.unapplied.add('settings');
    await clickFar(rig.button('保存设置', 'Save Settings', rig.header));
    await expect(rig.toasts).toContainText('not applied');
    await expect(unsaved).toHaveCount(0);
    await expect(lan).toHaveValue('br-other');
    expect(rig.store.settings.default.lan_interfaces).toEqual(['br-other']);
  }
});

// ---- stored, but the answer was lost --------------------------------------

test('DDNS and DNS: a new entry whose answer was lost is saved again, not twice', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  let rig = await openStored(page, testInfo, 'ddns', { profiles: {} }, { answers: { status: { summary: {}, profiles: [], history: [] }, interfaces: { wans: [], interfaces: [] } } });
  const add = rig.button('添加任务', 'Add Profile', rig.header), job = rig.box('名称', 'Name');
  await expect(add).toBeEnabled();
  await clickFar(add);
  await job.fill('home');
  await rig.box('主域名 / 完整域名', 'Domain / FQDN').fill('mine.example');
  await rig.box('网卡接口', 'Interface').fill('eth1');
  rig.lost.add('profiles');
  await clickFar(rig.button('保存配置', 'Save Profile'));
  await expect.poll(() => rig.writes.length).toBe(1);
  await expect(rig.row('mine.example')).toHaveCount(1);
  rig.lost.clear();
  // Changed and refused, then changed once more, name and all: still that one.
  rig.failing.add('PUT profiles');
  await rig.box('网卡接口', 'Interface').fill('eth3');
  await rig.toasts.evaluate((el) => el.replaceChildren());
  await clickFar(rig.button('保存配置', 'Save Profile'));
  await expect(rig.toasts).toContainText('no answer');
  rig.failing.clear();
  await job.fill('Office');
  await rig.box('网卡接口', 'Interface').fill('eth2');
  await clickFar(rig.button('保存配置', 'Save Profile'));
  await expect(job).toBeHidden();
  expect(rig.writes.map((item) => item.slice(0, 3))).toEqual([['create', 'profiles', 'home'], ['update', 'profiles', 'home']]);
  expect(rig.store.profiles.home.interface).toBe('eth2');

  rig = await openDns(page, testInfo);
  const rule = rig.around('域名（每行一个）', 'Domains (one per line)');
  await clickFar(rig.button('添加规则集', 'Add Rule Set'));
  await rig.box('名称', 'Name', rule).fill('Ads');
  await rig.box('域名（每行一个）', 'Domains (one per line)').fill('ads.example');
  await rig.box('订阅地址（可空）', 'Subscription URL (optional)', rule).fill('https://lists.example/ads.txt');
  await rule.getByRole('combobox', { name: rig.text('下载代理（可空）', 'Download Proxy (optional)'), exact: true }).fill('http://192.0.2.7:3128');
  const user = rig.box('代理用户名（可空）', 'Proxy User (optional)', rule), password = rule.getByLabel(rig.text('代理密码（可空）', 'Proxy Password (optional)'), { exact: true });
  await user.fill('me');
  await password.fill('secret');
  rig.lost.add('rules');
  await clickFar(rig.save(rule));
  await expect(rig.row('Ads')).toHaveCount(1);
  rig.lost.clear();
  rig.failing.add('PUT rules');
  await rig.box('域名（每行一个）', 'Domains (one per line)').fill('more.example');
  await clickFar(rig.save(rule));
  await expect(rule).toContainText('no answer');
  rig.failing.clear();
  await rig.box('名称', 'Name', rule).fill('Trackers');
  await user.fill('');
  await password.fill('');
  await clickFar(rig.save(rule));
  await expect(rule).toBeHidden();
  expect(rig.writes.map((item) => item.slice(0, 3))).toEqual([['create', 'rules', 'ads'], ['update', 'rules', 'ads']]);
  expect(rig.store.rules.ads).toMatchObject({ name: 'Trackers', domains: ['more.example'], proxy_username: '', proxy_password: '' });
});

test('DDNS and DNS: a new entry that is stored only while it is saved again is not stored twice', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  let rig = await openStored(page, testInfo, 'ddns', { profiles: {} }, { answers: { status: { summary: {}, profiles: [], history: [] }, interfaces: { wans: [], interfaces: [] } } });
  const add = rig.button('添加任务', 'Add Profile', rig.header), job = rig.box('名称', 'Name');
  await expect(add).toBeEnabled();
  await clickFar(add);
  await job.fill('home');
  await rig.box('主域名 / 完整域名', 'Domain / FQDN').fill('mine.example');
  await rig.box('网卡接口', 'Interface').fill('eth1');
  rig.late.add('profiles');
  await clickFar(rig.button('保存配置', 'Save Profile'));
  await expect.poll(() => !!rig.waiting).toBe(true);
  await expect(rig.button('保存配置', 'Save Profile')).toBeEnabled();
  expect(rig.store.profiles).toEqual({});
  await rig.box('网卡接口', 'Interface').fill('eth2');
  await clickFar(rig.button('保存配置', 'Save Profile'));
  await expect(job).toBeHidden();
  expect(Object.keys(rig.store.profiles)).toEqual(['home']);
  expect(rig.store.profiles.home.interface).toBe('eth2');

  rig = await openDns(page, testInfo);
  const rule = rig.around('域名（每行一个）', 'Domains (one per line)'), password = rule.getByLabel(rig.text('代理密码（可空）', 'Proxy Password (optional)'), { exact: true });
  await clickFar(rig.button('添加规则集', 'Add Rule Set'));
  await rig.box('名称', 'Name', rule).fill('Ads');
  await rig.box('订阅地址（可空）', 'Subscription URL (optional)', rule).fill('https://lists.example/ads.txt');
  await rule.getByRole('combobox', { name: rig.text('下载代理（可空）', 'Download Proxy (optional)'), exact: true }).fill('http://192.0.2.7:3128');
  await rig.box('代理用户名（可空）', 'Proxy User (optional)', rule).fill('me');
  await password.fill('secret');
  rig.late.add('rules');
  await clickFar(rig.save(rule));
  await expect.poll(() => !!rig.waiting).toBe(true);
  await expect(rig.save(rule)).toBeEnabled();
  expect(Object.keys(rig.store.rules)).toEqual(['quick_block', 'rules-1']);
  // Without its password now, which a write that says nothing of it would keep.
  await password.fill('');
  await clickFar(rig.save(rule));
  await expect(rule).toBeHidden();
  expect(Object.keys(rig.store.rules)).toEqual(['quick_block', 'rules-1', 'ads']);
  expect(rig.store.rules.ads).toMatchObject({ proxy_username: 'me', proxy_password: '' });
});

test('LAN: a new LAN whose answer was lost is applied again, one of another page is not replaced', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const applied = [], same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const open = () => openStored(page, testInfo, 'lan_core', { profiles: {}, status: {}, reservations: {} }, { others: { 'wan_core/status': [] }, answers: {
    check_network: (payload, rig) => ({ lan_id: payload.lan_id, leaving_addresses: [], stored: same(rig.store.profiles[payload.lan_id], payload) }),
    apply_network(payload, rig) { applied.push(payload); rig.store.profiles[payload.lan_id] = payload; return {}; } } });
  let rig = await open();
  const ports = rig.box('LAN 端口', 'LAN Ports'), apply = rig.button('应用网络', 'Apply Network', rig.header), name = rig.frame.getByPlaceholder(rig.text('输入新', 'Enter a new'));
  await expect(apply).toBeEnabled();
  await ports.fill('eth1');
  await expect(name).toBeHidden();
  rig.lost.add('apply_network');
  await clickFar(apply);
  await expect.poll(() => applied.length).toBe(1);
  await expect(apply).toBeEnabled();
  rig.lost.clear();
  await ports.fill('eth2');
  await clickFar(apply);
  await expect.poll(() => applied.map((item) => item.ports)).toEqual([['eth1'], ['eth2']]);
  // From here on it is the stored one.
  await expect(rig.toasts).toContainText(rig.text('已应用', 'applied'));

  rig = await open();
  await expect(apply).toBeEnabled();
  await ports.fill('eth3');
  const theirs = { bridge: 'br-theirs', ports: ['eth9'], addresses: ['10.9.9.1/24'] };
  rig.store.profiles.default = theirs;
  await clickFar(apply);
  await expect(rig.toasts).toContainText('default');
  expect([applied.length, rig.store.profiles.default]).toEqual([2, theirs]);
  // The name and the list are there now, and so is what was typed.
  await expect(name).toBeVisible();
  await expect(rig.frame.locator('select').filter({ has: page.locator('option', { hasText: 'default' }) }).first()).toBeVisible();
  await expect(ports).toHaveValue('eth3');
  await name.fill('guest');
  await clickFar(apply);
  await expect.poll(() => applied.length).toBe(3);
  expect(Object.keys(rig.store.profiles)).toEqual(['default', 'guest']);
});
