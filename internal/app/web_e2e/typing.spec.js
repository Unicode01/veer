// What a person does in a field of a plugin page outlives what the page does
// by itself: polls, answers that come late and the answers to a save leave the
// focus, the selected text, the scroll position and what is typed alone.
const { expect, test } = require('@playwright/test');
const { browserErrors, clickFar, localeOf, openPlugin, holdPolling } = require('./fixtures.cjs');

test.afterEach(async ({ page }) => {
  expect(browserErrors.get(page) || [], 'browser console and page errors').toEqual([]);
});

const words = (testInfo) => (zh, en) => localeOf(testInfo) === 'zh-CN' ? zh : en;
const forget = (page, pattern) => browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !pattern.test(entry)));
const NETWORKS = Array.from({ length: 60 }, (_, i) => '10.' + i + '.0.0/16');

// An answer that waits: `held.wait` is what the fixture waits for once
// `held.on()` was called, `held.off()` lets it go.
function gate() {
  const held = { wait: null, off() {} };
  held.on = () => { held.wait = new Promise((resolve) => { held.off = () => { held.wait = null; resolve(); }; }); };
  return held;
}

// Someone reads a long text in a field: it is scrolled down and a part of it
// is selected. `place` tells where they are, `place(true)` with the dashboard.
async function read(page, field) {
  await clickFar(field);
  await field.evaluate((el) => { el.setSelectionRange(100, 140); el.scrollTop = 120; window.__field = el; });
  const place = async () => ({
    ...await field.evaluate((el) => ({ same: el === window.__field, focused: document.activeElement === el, selected: [el.selectionStart, el.selectionEnd], top: Math.round(el.scrollTop) })),
    scrollY: await page.evaluate(() => Math.round(window.scrollY))
  });
  const start = await place();
  expect(start).toMatchObject({ same: true, focused: true, selected: [100, 140] });
  expect(start.top).toBeGreaterThan(50);
  return { start, place };
}

// ---- VPN -----------------------------------------------------------------

const vpnRecord = { key: 'home', revision: 1, enabled: true, data: { driver: 'wireguard', slot: 1, mtu: 1420, addresses: ['10.77.0.1/32'], peers: [{ public_key: Buffer.alloc(32, 7).toString('base64'), endpoint: 'vpn.example:51820', allowed_ips: ['0.0.0.0/0'], keepalive: 25 }] } };
async function openVpn(page, testInfo, answers = {}) {
  const rig = { text: words(testInfo), steering: gate(), phase: answers.phase || 'applied', bytes: 2048, plan: { interfaces: ['br-lan'], bypass: NETWORKS, rules: [{ id: 'r1', match: 'mac', value: 'aa:bb:cc:dd:ee:01', action: 'exit', exit: 'home', ipv6: 'block', enabled: true, remark: '' }], bypass_sets: [] }, polls: 0 };
  rig.applied = 0;
  const target = () => ({ egress_id: 64001, record_key: 'home', status: 'up', bytes_in: rig.bytes, bytes_out: 0, active_flows: 2 });
  const opened = await openPlugin(page, testInfo, 'vpn_core', async ({ kind, name, key }) => {
    if (kind === 'resources' && name === 'profiles' && !key) return { records: answers.records || [vpnRecord] };
    if (kind === 'resources' && name === 'status') { rig.polls += 1; return { records: (answers.records || [vpnRecord]).map((record) => ({ key: record.key, data: { phase: record.key === 'home' ? rig.phase : 'applied', local_interface: 'veerwg' + record.data.slot, profile_revision: 1 } })) }; }
    if (kind === 'resources' && name === 'ruleset_sources') return { records: [] };
    if (kind === 'files') return { area: 'rulesets', max_files: 128, bytes: 0, files: [] };
    if (kind !== 'actions') return undefined;
    if (name === 'health_status') return { result: { items: [] } };
    if (name === 'steering_apply') { rig.applied += 1; return { status: 'completed' }; }
    if (name === 'steering_get') {
      const plan = JSON.parse(JSON.stringify(rig.plan));
      if (rig.steering.wait) await rig.steering.wait;
      return { result: { plan, exits: [{ key: 'home', egress_id: 64001, interface: 'veerwg1' }], targets: [target()], interfaces: [{ name: 'br-lan', kind: 'bridge', up: true }], missing: [], active: true, steer_interfaces: ['br-lan'] } };
    }
    if (name === 'steering_stats') return { result: { flow_cache: 'new_flows', rules: [], targets: [target()] } };
    if (name === 'inspect') return { result: { phase: 'applied', driver: 'wireguard', local_interface: 'veerwg1', peers: [] } };
    return undefined;
  }, localeOf(testInfo));
  rig.tab = (zh, en) => opened.frame.getByRole('tab', { name: rig.text(zh, en), exact: true });
  return Object.assign(rig, opened);
}

test('VPN steering: the direct targets keep the selection and both scroll positions when the plan arrives late', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  await page.setViewportSize({ width: page.viewportSize().width, height: 620 });
  const rig = await openVpn(page, testInfo), { frame, text } = rig;
  await holdPolling(page);
  await rig.tab('分流', 'Steering').click();
  const direct = frame.getByLabel(text('直连目标', 'Bypass destinations'), { exact: true });
  await expect(direct).toHaveValue(NETWORKS.join('\n'));

  // Seen before, the tab shows the plan it has and reads it again behind that.
  rig.steering.on();
  await rig.tab('规则集', 'Rule sets').click();
  await rig.tab('分流', 'Steering').click();
  const { start, place } = await read(page, direct);
  expect(start.scrollY).toBeGreaterThan(100);
  rig.bytes = 7168;
  rig.steering.off();
  // The figures around the field are those of the answer.
  await expect(frame.locator('.vpn-stats tbody tr').first()).toContainText('7.0 KiB');
  await page.waitForTimeout(300);
  expect(await place()).toEqual(start);

  // The switch of the list below still goes to the plan of the page.
  await frame.locator('.vpn-steer-rule').first().getByRole('checkbox').first().uncheck();
  await expect(direct).toHaveValue(NETWORKS.join('\n'));
});

test('VPN steering: a stored plan that changed is shown once nobody is in the field', async ({ page }, testInfo) => {
  const rig = await openVpn(page, testInfo), { frame, text } = rig;
  await holdPolling(page);
  await rig.tab('分流', 'Steering').click();
  const direct = frame.getByLabel(text('直连目标', 'Bypass destinations'), { exact: true });
  await expect(direct).toHaveValue(NETWORKS.join('\n'));
  rig.plan = { ...rig.plan, bypass: ['172.16.0.0/12'] };
  rig.steering.on();
  await rig.tab('规则集', 'Rule sets').click();
  await rig.tab('分流', 'Steering').click();
  const { start, place } = await read(page, direct);
  rig.bytes = 7168;
  rig.steering.off();
  await page.waitForTimeout(500);
  expect(await place()).toEqual(start);
  await expect(direct).toHaveValue(NETWORKS.join('\n'));
  await rig.tab('规则集', 'Rule sets').click();
  await rig.tab('分流', 'Steering').click();
  await expect(direct).toHaveValue('172.16.0.0/12');
});

test('VPN steering: nothing to type into before the plan is read, and Apply is not left off', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const rig = await openVpn(page, testInfo), { frame, text } = rig;
  await holdPolling(page);
  const direct = frame.getByLabel(text('直连目标', 'Bypass destinations'), { exact: true });
  rig.steering.on();
  await rig.tab('分流', 'Steering').click();
  await expect(rig.tab('分流', 'Steering')).toHaveAttribute('aria-selected', 'true');
  await page.waitForTimeout(200);
  await expect(direct).toBeHidden();
  rig.steering.off();
  await expect(direct).toBeVisible();
  await expect(direct).toHaveValue(NETWORKS.join('\n'));

  // The answer comes while the pointer is held down beside the button: it is drawn after the release.
  const apply = frame.getByRole('button', { name: text('应用分流', 'Apply steering'), exact: true });
  await expect(apply).toBeEnabled();
  const asked = rig.applied;
  rig.steering.on();
  await apply.focus();
  await page.keyboard.press('Enter');
  await expect.poll(() => rig.applied).toBe(asked + 1);
  await expect(apply).toBeDisabled();
  await apply.evaluate((el) => el.closest('.vpn-savebar').dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, buttons: 1 })));
  rig.steering.off();
  await expect(page.locator('#toastStack')).toContainText(text('已应用', 'applied'), { ignoreCase: true });
  await page.waitForTimeout(200);
  await apply.evaluate((el) => el.closest('.vpn-savebar').dispatchEvent(new PointerEvent('pointerup', { bubbles: true })));
  await page.waitForTimeout(200);
  await expect(apply).toBeEnabled();
});

test('VPN editor: a rule set chosen in place of a missing one is the one the list shows', async ({ page }, testInfo) => {
  const text = words(testInfo);
  const record = { key: 'hk', revision: 1, enabled: true, data: { driver: 'mihomo', slot: 2, mtu: 1420, upstream_interface: 'eth0', config_secret: 'core_mihomo_hk', controller: true } };
  const file = (name) => ({ area: 'rulesets', name, bytes: 100, sha256: 'ab'.repeat(32), updated_at: '2026-12-18T10:00:00Z' });
  const form = { mode: 'links', driver: 'mihomo', nodes: [{ name: 'JP1', type: 'ss' }], selected: 0, via: [], options: {}, inbounds: [], overlay_bytes: 0, groups: [], rule_sets: [{ file: 'gone.mrs', target: 'DIRECT', behavior: 'domain' }] };
  const { frame } = await openPlugin(page, testInfo, 'vpn_core', ({ kind, name, key }) => {
    if (kind === 'resources' && name === 'profiles') return key ? record : { records: [record] };
    if (kind === 'resources') return { records: [] };
    if (kind === 'files') return { area: 'rulesets', max_files: 128, bytes: 300, files: ['ads.mrs', 'cn.mrs', 'lan.mrs'].map(file) };
    if (name === 'core_form') return { result: form };
    if (name === 'health_status' || name === 'upstream_interfaces') return { result: { items: [] } };
    return { result: {} };
  }, localeOf(testInfo));
  await frame.locator('.vpn-outlet').getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  await clickFar(frame.locator('.vpn-proxy-advanced summary > span').first());
  const list = frame.locator('.vpn-ruleset-rule select').first(), options = list.locator('option');
  await expect(options).toHaveText([text('gone.mrs · 未上传', 'gone.mrs · not uploaded'), 'ads.mrs', 'cn.mrs', 'lan.mrs']);
  await expect(list).toHaveValue('gone.mrs');
  await list.focus();
  await list.selectOption('cn.mrs');
  await expect(options).toHaveText(['ads.mrs', 'cn.mrs', 'lan.mrs']);
  await expect(list).toHaveValue('cn.mrs');
  await expect(list).toBeFocused();
});

test('VPN exits: an open editor stays where it is while the exits around it change', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const records = ['home', 'office', 'lab'].map((key, i) => ({ ...vpnRecord, key, data: { ...vpnRecord.data, slot: i + 1 } }));
  const rig = await openVpn(page, testInfo, { records, phase: 'starting' }), { frame, text } = rig;
  await holdPolling(page);
  const card = (key) => frame.locator('.vpn-outlet').filter({ hasText: key }).first();
  await card('home').getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  const panel = frame.locator('.vpn-outlet-panel, .vpn-editor').first();
  const field = panel.getByRole('textbox').first();
  await expect(field).toBeVisible();
  await field.click();
  await field.evaluate((el) => { el.select(); window.__field = el; });
  const length = (await field.inputValue()).length, seen = rig.polls;
  await expect(card('home')).toContainText(text('启动中', 'Starting'));
  rig.phase = 'applied';
  await expect(card('home')).not.toContainText(text('启动中', 'Starting'), { timeout: 15000 });
  expect(rig.polls).toBeGreaterThan(seen);
  expect(await field.evaluate((el) => [el === window.__field, document.activeElement === el, el.selectionStart, el.selectionEnd])).toEqual([true, true, 0, length]);
});

// ---- Firewall ------------------------------------------------------------

async function openFirewall(page, testInfo, stored) {
  const rig = { text: words(testInfo), writes: [], hold: gate(), adding: gate(), checking: gate(), logged: 0, runtime: [], polls: 0,
    settings: { interfaces: ['eth0'], trusted_sources: NETWORKS, confirm_timeout_seconds: 120, log_per_second: 10, ...stored }, status: { pending: null, draft_changed: false },
    policies: [{ key: 'ssh', enabled: true, data: { name: 'ssh', protocol: 'tcp', ports: ['22'], default_action: 'drop', sources: NETWORKS.map((cidr) => ({ cidr, action: 'allow' })) } }] };
  rig.sets = [{ key: 'friends', enabled: true, data: { elements: NETWORKS } }];
  rig.applied = [{ key: 'friends', id: 1 }];
  const opened = await openPlugin(page, testInfo, 'firewall', async ({ method, kind, name, body }) => {
    if (kind === 'actions') {
      if (name === 'status') rig.polls += 1;
      if (name === 'check' && rig.checking.wait) await rig.checking.wait;
      if (name === 'set_add') { if (rig.adding.wait) await rig.adding.wait; rig.runtime.push({ cidr: '198.51.100.7/32', kind: 'api', remaining_seconds: null }); }
      const results = {
        status: { generation: 7, loaded: true, interfaces: ['eth0'], policies: [{ key: 'ssh', counters: { pass: 100 + rig.polls, drop: 5, trusted: 0 } }], sets: rig.applied, global: {},
          connection_tracking: { available: true, enabled: true }, attachments: { interfaces: [] }, drop_log: { logged: rig.logged += 1, lost: 0 }, ...rig.status },
        check: { errors: [], warnings: [], token: '' }, interfaces: [{ name: 'eth0', kind: 'device', up: true, l3: true }, { name: 'eth1', kind: 'device', up: true, l3: true }],
        bans: { items: [], done: true }, events: [], set_list: { items: rig.runtime, done: true }
      };
      return { status: 'completed', result: results[name] || {} };
    }
    if (kind === 'resources' && method === 'GET') return { records: { policies: rig.policies, sets: rig.sets, settings: [{ key: 'default', enabled: true, data: rig.settings }] }[name] || [] };
    if (kind === 'resources') {
      rig.writes.push(body);
      if (rig.hold.wait) await rig.hold.wait;
      if (rig.failing) return { status: 500, json: { error: 'the disk is full' } };
      if (name === 'settings') rig.settings = body.data;
      return {};
    }
    return undefined;
  }, localeOf(testInfo));
  rig.field = (zh, en) => opened.frame.getByLabel(rig.text(zh, en), { exact: true });
  rig.button = (zh, en) => opened.frame.getByRole('button', { name: rig.text(zh, en), exact: true });
  rig.edit = (name) => opened.frame.locator('tbody tr').filter({ hasText: name }).getByRole('button', { name: rig.text('编辑', 'Edit'), exact: true }).first();
  return Object.assign(rig, opened);
}
// Reads the lists again the way an action does, without a press inside the page.
const reload = (frame, button) => button.evaluate((el) => el.click());

test('Firewall: reading in a field outlives a reload of the page, with and without edits', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const rig = await openFirewall(page, testInfo), { frame, text } = rig;
  await holdPolling(page);
  const refresh = rig.button('刷新', 'Refresh'), counter = frame.locator('.fw-counter').first();
  const reloads = async (place, start) => {
    const before = await counter.innerText();
    await reload(frame, refresh);
    await expect(counter).not.toHaveText(before);
    expect(await place()).toEqual(start);
  };
  const trusted = rig.field('信任来源', 'Trusted sources');
  let at = await read(page, trusted);
  await reloads(at.place, at.start);
  // The state of an apply that waits comes and goes above the form.
  rig.status = { pending: { remaining_seconds: 100, installing: false } };
  await reload(frame, refresh);
  await expect(frame.locator('.fw-pending')).toBeVisible();
  expect(await at.place()).toMatchObject({ ...at.start, scrollY: expect.any(Number) });
  rig.status = {};
  await reload(frame, refresh);
  await expect(frame.locator('.fw-pending')).toHaveCount(0);
  // With an edit in the form as well.
  await trusted.press('End');
  await trusted.press('Space');
  at = await read(page, trusted);
  await reloads(at.place, at.start);

  // The editors above the lists.
  await rig.edit('ssh').click();
  const sources = frame.locator('.fw-policy-editor textarea').last();
  at = await read(page, sources);
  await reloads(at.place, at.start);
  await rig.edit('friends').click();
  at = await read(page, rig.field('静态元素', 'Static elements'));
  await reloads(at.place, at.start);
  await expect(frame.locator('.fw-policy-editor')).toBeVisible();

  // The settings the form shows were changed elsewhere: a form without edits shows them.
  await frame.locator('.fw-policy-editor').getByRole('button', { name: text('取消', 'Cancel'), exact: true }).click();
  rig.policies = [{ ...rig.policies[0], data: { ...rig.policies[0].data, name: 'admin' } }];
  await reload(frame, refresh);
  await rig.edit('admin').click();
  await expect(frame.locator('.fw-policy-editor').getByLabel(text('名称', 'Name'), { exact: true })).toHaveValue('admin');
});

test('Firewall: a form without edits shows settings that were changed elsewhere', async ({ page }, testInfo) => {
  const rig = await openFirewall(page, testInfo), { frame } = rig;
  const trusted = rig.field('信任来源', 'Trusted sources');
  await expect(trusted).toHaveValue(NETWORKS.join('\n'));
  rig.settings = { ...rig.settings, trusted_sources: ['192.0.2.0/24'] };
  await rig.button('刷新', 'Refresh').click();
  await expect(trusted).toHaveValue('192.0.2.0/24');
  await expect(frame.locator('.fw-unsaved:visible')).toHaveCount(0);
});

test('Firewall: what is typed while the settings are saved stays, still unsaved', async ({ page }, testInfo) => {
  const rig = await openFirewall(page, testInfo), { frame } = rig;
  const trusted = rig.field('信任来源', 'Trusted sources'), rate = rig.field('丢包日志速率', 'Drop log rate'), unsaved = frame.locator('.fw-unsaved:visible');
  const save = rig.button('保存设置', 'Save settings');
  await trusted.fill('192.0.2.0/24\n\n198.51.100.0/24\n');
  await expect(unsaved).toHaveCount(1);
  // A save that fails leaves the edits unsaved.
  rig.failing = true;
  await save.click();
  await expect(page.locator('#toastStack')).toContainText('the disk is full');
  await expect(unsaved).toHaveCount(1);
  await expect(trusted).toHaveValue('192.0.2.0/24\n\n198.51.100.0/24\n');
  rig.failing = false;
  rig.hold.on();
  await save.click();
  await expect.poll(() => rig.writes.length).toBe(2);
  await rate.fill('77');
  rig.hold.off();
  await expect(page.locator('#toastStack')).toContainText(rig.text('已保存', 'Saved'));
  await expect(rate).toHaveValue('77');
  await expect(rate).toBeFocused();
  await expect(unsaved).toHaveCount(1);
  // Without an edit in between the form is saved, and shows what was stored.
  await save.click();
  await expect(unsaved).toHaveCount(0);
  await expect(trusted).toHaveValue('192.0.2.0/24\n198.51.100.0/24');
  expect(rig.writes[2].data).toMatchObject({ trusted_sources: ['192.0.2.0/24', '198.51.100.0/24'], log_per_second: 77 });
  await rig.button('刷新', 'Refresh').click();
  await expect(rate).toHaveValue('77');
  forget(page, /status of 500/);
});

test('Firewall: the next addresses can be typed while the last ones are added to a set', async ({ page }, testInfo) => {
  const rig = await openFirewall(page, testInfo), { frame } = rig;
  await rig.edit('friends').click();
  const typed = rig.field('加入元素', 'Add elements'), add = rig.button('立即加入', 'Add now');
  await expect(frame.locator('.fw-set-editor .fw-runtime')).toContainText(rig.text('当前没有运行时元素', 'No runtime elements yet'));
  await typed.fill('198.51.100.7');
  rig.adding.on();
  await add.click();
  await typed.fill('198.51.100.8');
  rig.adding.off();
  await expect(frame.locator('.fw-set-editor tbody')).toContainText('198.51.100.7/32');
  await expect(typed).toHaveValue('198.51.100.8');
  await expect(typed).toBeFocused();
  // Typing here is not an edit of the set.
  await expect(frame.locator('.fw-set-editor .fw-unsaved')).toBeHidden();
  await add.click();
  await expect(typed).toHaveValue('');
});

test('Firewall: a set made while the settings were edited can be chosen once they are saved', async ({ page }, testInfo) => {
  const rig = await openFirewall(page, testInfo), { frame } = rig;
  const trusted = rig.field('信任来源', 'Trusted sources'), box = rig.field('blocked', 'blocked');
  await expect(rig.field('friends', 'friends')).toBeVisible();
  await trusted.fill('192.0.2.0/24');
  rig.sets.push({ key: 'blocked', enabled: true, data: { elements: ['198.51.100.0/24'] } });
  await rig.button('刷新', 'Refresh').click();
  await expect(frame.locator('tbody').filter({ hasText: 'blocked' })).toHaveCount(1);
  // The edited form stays as it is until it is saved.
  await expect(box).toHaveCount(0);
  await rig.button('保存设置', 'Save settings').click();
  await expect(box).toBeVisible();
  await expect(trusted).toHaveValue('192.0.2.0/24');
  await expect(frame.locator('.fw-unsaved:visible')).toHaveCount(0);
});

test('Firewall: a saved form drops what only the old settings had, and a reload from before the save does not undo it', async ({ page }, testInfo) => {
  const rig = await openFirewall(page, testInfo, { interfaces: ['eth0', 'eth9'] }), { frame } = rig;
  const gone = frame.locator('.fw-iface').filter({ hasText: 'eth9' }), rate = rig.field('丢包日志速率', 'Drop log rate');
  await expect(gone).toContainText(rig.text('不存在', 'not present'));
  await gone.getByRole('checkbox').uncheck();
  await rate.fill('55');
  // This reload has read the old settings when they are saved, and answers after that.
  rig.checking.on();
  const polls = rig.polls;
  await reload(frame, rig.button('刷新', 'Refresh'));
  await expect.poll(() => rig.polls).toBeGreaterThan(polls);
  const late = rig.checking.off;
  rig.checking.wait = null;
  await rig.button('保存设置', 'Save settings').click();
  await expect(page.locator('#toastStack')).toContainText(rig.text('已保存', 'Saved'));
  await expect(gone).toHaveCount(0);
  await expect(rate).toHaveValue('55');
  await rate.focus();
  late();
  await page.waitForTimeout(400);
  await expect(rate).toHaveValue('55');
  await expect(rate).toBeFocused();
  expect(rig.settings).toMatchObject({ interfaces: ['eth0'], log_per_second: 55 });
});

test('Firewall: an open set shows its running entries once it is applied, and its fields outlive a new language', async ({ page }, testInfo) => {
  const rig = await openFirewall(page, testInfo), { frame } = rig;
  const runtime = frame.locator('.fw-set-editor .fw-runtime'), refresh = rig.button('刷新', 'Refresh');
  rig.applied = [];
  await refresh.click();
  await rig.edit('friends').click();
  await expect(runtime).not.toContainText(rig.text('当前没有运行时元素', 'No runtime elements yet'));
  rig.applied = [{ key: 'friends', id: 1 }];
  await reload(frame, refresh);
  await expect(runtime).toContainText(rig.text('当前没有运行时元素', 'No runtime elements yet'));
  // Taken out and applied again, it is another set: its entries are read anew.
  rig.applied = [];
  await reload(frame, refresh);
  await expect(runtime).not.toContainText(rig.text('当前没有运行时元素', 'No runtime elements yet'));
  rig.runtime.push({ cidr: '203.0.113.9/32', kind: 'api', remaining_seconds: null });
  rig.applied = [{ key: 'friends', id: 2 }];
  await reload(frame, refresh);
  await expect(runtime).toContainText('203.0.113.9/32');

  // The set holds an edit, so the editor is not built again for the other language.
  await rig.field('静态元素', 'Static elements').fill('192.0.2.0/24');
  await rig.field('加入元素', 'Add elements').fill('198.51.100.9');
  const other = localeOf(testInfo) === 'zh-CN' ? 'en-US' : 'zh-CN';
  await page.evaluate((locale) => window.VeerApp.setLocale(locale), other);
  const typed = runtime.locator('textarea');
  await expect(runtime.getByRole('button', { name: other === 'en-US' ? 'Add now' : '立即加入', exact: true })).toBeVisible();
  await expect(typed).toHaveCount(1);
  await expect(typed).toBeVisible();
  await expect(typed).toHaveValue('198.51.100.9');
});

// ---- LAN, WAN, VTap, PPPoE -------------------------------------------------

async function openLan(page, testInfo) {
  const rig = { text: words(testInfo), lists: gate(), applying: gate(), traffic: () => ({ result: stats() }), polls: 0 };
  const stats = () => ({ available: true, profile_key: 'default', sampled_at_ms: Date.now(), total: { ports: ['eth1'], statistics: { rx_bytes: 1e9, tx_bytes: 1e9, rx_packets: 1, tx_packets: 1 } },
    ports: ['eth1', 'eth2', 'eth3'].map((name) => ({ name, up: true, statistics: { rx_bytes: 1e6, tx_bytes: 1e6, rx_packets: 1, tx_packets: 1 } })) });
  const profile = { key: 'default', enabled: true, data: { bridge: 'br-lan', ports: ['eth1', 'eth2'], addresses: ['192.168.100.1/24'], mtu: 1500, protocol: 'tcp+udp+icmp' } };
  let phase = 'applied';
  rig.lists.on();
  const opened = await openPlugin(page, testInfo, 'lan_core', async ({ plugin, method, kind, name, payload }) => {
    if (kind === 'resources' && rig.lists.wait) await rig.lists.wait;
    if (plugin === 'wan_core') return { records: [] };
    if (kind === 'resources' && method === 'GET') return { records: name === 'profiles' ? [profile] : name === 'status' ? [{ key: 'default', data: { phase, lan_id: 'default', bridge: 'br-lan', bridge_members: ['eth1', 'eth2'] } }] : [] };
    if (name === 'traffic_stats') { rig.polls += 1; return rig.traffic(); }
    if (name === 'dns_local_status') return { result: { provider: false, bridges: {} } };
    if (name === 'check_network') return { result: { lan_id: 'default', leaving_addresses: [], stored: true } };
    if (rig.applying.wait) await rig.applying.wait;
    if (name === 'apply_network') profile.data = payload;
    if (name === 'teardown') phase = 'deleted';
    return { status: 'ok' };
  }, localeOf(testInfo), ['wan_core']);
  rig.field = (zh, en) => opened.frame.getByRole('textbox', { name: rig.text(zh, en), exact: true });
  rig.mtu = opened.frame.getByLabel('MTU', { exact: true });
  return Object.assign(rig, opened);
}
const locked = (field) => field.evaluate((el) => !!el.closest('[inert]') || el.disabled);

test('LAN: the form takes input only while no answer is on its way to fill it', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const rig = await openLan(page, testInfo), { frame, header, text } = rig;
  const ports = rig.field('LAN 端口', 'LAN Ports');
  // The defaults of a form that is not read yet are nothing to edit.
  expect(await locked(ports)).toBe(true);
  rig.lists.off();
  await expect(ports).toHaveValue('eth1, eth2');
  expect(await locked(ports)).toBe(false);

  await ports.fill('eth1, eth2, eth3');
  rig.applying.on();
  await header.getByRole('button', { name: text('更新网络', 'Update Network'), exact: true }).click();
  await expect.poll(() => locked(ports)).toBe(true);
  rig.applying.off();
  await expect(page.locator('#toastStack')).toContainText(text('LAN bridge 已应用', 'LAN bridge applied'));
  await expect(ports).toHaveValue('eth1, eth2, eth3');
  expect(await locked(ports)).toBe(false);

  // Taking the LAN down says nothing about the edits: they stay, not applied.
  const dirty = frame.locator('.lan-form-section .lan-title-row > .veer-status');
  await rig.mtu.fill('1400');
  await expect(dirty).toBeVisible();
  await frame.getByRole('button', { name: text('拆除', 'Teardown'), exact: true }).click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(frame.getByRole('button', { name: text('拆除', 'Teardown'), exact: true })).toBeDisabled();
  await expect(rig.mtu).toHaveValue('1400');
  await expect(dirty).toBeVisible();
  expect(await locked(rig.mtu)).toBe(false);
});

test('LAN: one traffic poll without an answer leaves the figures and the height of the page', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const rig = await openLan(page, testInfo), { frame } = rig;
  rig.lists.off();
  const table = frame.locator('.lan-traffic-table');
  await expect(table).toBeVisible();
  await table.evaluate((el) => { window.__table = el; });
  rig.traffic = () => ({ status: 502, json: { error: 'Veer is restarting' } });
  let seen = rig.polls;
  await expect.poll(() => rig.polls, { timeout: 12000 }).toBe(seen + 1);
  await page.waitForTimeout(300);
  expect(await table.evaluate((el) => el === window.__table)).toBe(true);
  // The second one in a row says that nothing is known.
  await expect(table).toHaveCount(0, { timeout: 12000 });
  forget(page, /status of 502/);
});

for (const id of ['wan_core', 'vtolocal']) {
  test((id === 'wan_core' ? 'WAN Core' : 'VTap To Local') + ': routes and the profile list wait for an answer, and a new profile keeps its name', async ({ page }, testInfo) => {
    test.setTimeout(60000);
    const text = words(testInfo), saving = gate(), lists = gate(), writes = [];
    const main = id === 'wan_core' ? 'profiles' : 'links';
    const stored = ['first', 'second'].map((key) => ({ key, enabled: true, data: { local_interface: 'veerlocal0', mtu: 1492, addresses: [], routes: [{ dst: '198.51.100.0/24', gateway: '192.0.2.1', dev: '', src: '', table: 0, metric: 0 }] } }));
    lists.on();
    const { frame, header } = await openPlugin(page, testInfo, id, async ({ method, kind, name, key, body }) => {
      if (kind === 'resources' && method === 'GET') { if (lists.wait) await lists.wait; return { records: name === main ? stored : [] }; }
      writes.push({ name, key, body });
      if (saving.wait) await saving.wait;
      if (kind === 'resources' && !stored.some((record) => record.key === key)) stored.push({ key, enabled: true, data: body.data });
      return {};
    }, localeOf(testInfo));
    const button = (zh, en) => frame.getByRole('button', { name: text(zh, en), exact: true });
    const picker = frame.locator('.veer-record-picker select'), name = frame.locator('.veer-record-picker input');
    const mtu = frame.getByLabel('MTU', { exact: true }), routes = frame.locator('.veer-collection-editor');
    await expect(mtu).toBeDisabled();
    lists.off();
    await expect(mtu).toBeEnabled();
    await expect(picker).toHaveValue('first');
    if (id === 'wan_core') await frame.locator('details.wan-advanced summary > span').first().click();
    await expect(routes.locator('.veer-collection-row')).toHaveCount(1);

    await mtu.fill('1400');
    saving.on();
    await (id === 'wan_core' ? header.getByRole('button', { name: text('保存覆盖', 'Save Overrides'), exact: true }) : header.getByRole('button', { name: text('保存并应用', 'Save and Apply'), exact: true })).click();
    await expect.poll(() => writes.length).toBe(1);
    expect(await locked(routes.locator('input').first())).toBe(true);
    await expect(picker).toBeDisabled();
    saving.off();
    await expect(picker).toBeEnabled();
    expect(await locked(routes.locator('input').first())).toBe(false);

    // A new profile: Refresh and a question answered with Cancel keep the name typed for it.
    await picker.selectOption({ index: 2 });
    await name.fill('lab2');
    await mtu.fill('1380');
    await button('刷新', 'Refresh').click();
    await expect(picker).toBeEnabled();
    await expect(name).toHaveValue('lab2');
    await expect(name).toBeVisible();
    await expect(mtu).toHaveValue('1380');
    await picker.selectOption('second');
    await page.locator('#confirmCancelBtn').click();
    await expect(name).toBeVisible();
    await expect(name).toHaveValue('lab2');
    await expect(mtu).toHaveValue('1380');
  });
}

test('PPPoE: the form takes no input before it shows the stored profile, nor while another one is read', async ({ page }, testInfo) => {
  const text = words(testInfo), traffic = gate(), reading = gate();
  const profile = (key, username) => ({ key, enabled: true, data: { interface: 'eth1', username, auth: 'auto', password_stored: true } });
  const records = [profile('default', 'alice'), profile('second', 'bob')];
  traffic.on();
  const { frame } = await openPlugin(page, testInfo, 'pppoe_client', async ({ method, kind, name, key }) => {
    if (kind === 'resources' && method === 'GET' && name === 'profiles') { if (key && reading.wait) await reading.wait; return key ? records.find((record) => record.key === key) || { status: 404, json: { error: 'no such record' } } : { records }; }
    if (kind === 'resources' && method === 'GET') return { records: [] };
    // The plugin answers one question after the other: this one waits behind a dial.
    if (name === 'traffic_stats' && traffic.wait) await traffic.wait;
    return { result: { available: false } };
  }, localeOf(testInfo));
  const user = frame.getByLabel(text('用户名', 'Username'), { exact: true });
  await expect(user).toBeDisabled();
  traffic.off();
  await expect(user).toBeEnabled();
  await expect(user).toHaveValue('alice');
  reading.on();
  await frame.locator('.pppoe-profile-picker select').selectOption('second');
  await expect(user).toBeDisabled();
  reading.off();
  await expect(user).toBeEnabled();
  await expect(user).toHaveValue('bob');
  // The keyboard goes on in the list of profiles.
  const list = frame.locator('.pppoe-profile-picker select');
  await list.focus();
  reading.on();
  await list.selectOption('default');
  await expect(list).toBeDisabled();
  reading.off();
  await expect(user).toHaveValue('alice');
  await expect(list).toBeFocused();
  // A profile that cannot be read is not the one the list names.
  const name = await list.evaluate((el) => el.value);
  records.pop();
  await list.selectOption('second');
  await expect(page.locator('#toastStack')).toContainText('no such record');
  await expect(list).toBeEnabled();
  await expect(list).toHaveValue(name);
  await expect(user).toHaveValue('alice');
  forget(page, /status of 404/);
});

// ---- QoS, Multi-WAN, UPnP, DNS, DDNS ---------------------------------------

test('QoS: a save keeps what is typed meanwhile, the caret and the opened sections', async ({ page }, testInfo) => {
  const text = words(testInfo), saving = gate(), writes = [];
  let failing = false;
  const settings = { key: 'default', enabled: true, data: { enabled: true, lines: [{ interface: 'eth1', upload_kbps: 20000, download_kbps: 100000 }, { interface: 'eth2', upload_kbps: 30000, download_kbps: 90000 }], lan_shares: {} } };
  const { frame, header } = await openPlugin(page, testInfo, 'qos', async ({ plugin, method, kind, name, body }) => {
    if (plugin !== 'qos') return { records: [] };
    if (kind === 'actions') return { result: { status: { enabled: true, warnings: [], interfaces: [] }, interfaces: [], sampled_at_ms: Date.now() } };
    if (method === 'GET') return { records: [settings] };
    writes.push(body.data);
    if (saving.wait) await saving.wait;
    if (failing) return { status: 500, json: { error: 'the disk is full' } };
    settings.data = body.data;
    return settings;
  }, localeOf(testInfo), ['wan_core', 'lan_core']);
  const line = (n) => frame.locator('.qos-line').nth(n), upload = (n) => line(n).getByLabel(text('上行（Mbit/s）', 'Upload (Mbit/s)'), { exact: true });
  const save = header.getByRole('button', { name: text('保存设置', 'Save Settings'), exact: true }), state = frame.locator('.veer-context');
  await line(0).locator('summary').click();
  await line(0).getByLabel(text('开销（字节）', 'Overhead (bytes)'), { exact: true }).fill('22');
  saving.on();
  await save.click();
  await expect.poll(() => writes.length).toBe(1);
  await upload(1).fill('45');
  await upload(1).evaluate((el) => { window.__field = el; });
  saving.off();
  await expect(page.locator('#toastStack')).toContainText(text('已保存', 'saved'), { ignoreCase: true });
  await expect(state).toContainText(text('有未保存的更改', 'Unsaved changes'));
  await expect(upload(1)).toHaveValue('45');
  expect(await upload(1).evaluate((el) => el === window.__field && document.activeElement === el)).toBe(true);
  await expect(line(0).locator('details')).toHaveAttribute('open', '');
  expect(settings.data.lines[1].upload_kbps).toBe(30000);
  // The next save takes it along, and a failed one leaves it unsaved.
  await save.click();
  await expect.poll(() => settings.data.lines[1].upload_kbps).toBe(45000);
  await expect(state).toContainText(text('已保存', 'Saved'));
  failing = true;
  await upload(1).fill('46');
  await save.click();
  await expect(page.locator('#toastStack')).toContainText('the disk is full');
  await frame.getByRole('button', { name: text('重新加载', 'Reload'), exact: true }).click();
  await expect(page.locator('#confirmMessage')).toBeVisible();
  await page.locator('#confirmCancelBtn').click();
  // One more line leaves the opened section open.
  await frame.getByRole('button', { name: text('添加接口线路', 'Add Interface Line'), exact: true }).click();
  await expect(frame.locator('.qos-line')).toHaveCount(3);
  await expect(line(0).locator('details')).toHaveAttribute('open', '');
  await expect(line(1).locator('details')).not.toHaveAttribute('open', '');
  // A line without rates is not stored: once saved, it is not shown any more.
  failing = false;
  await line(2).getByRole('textbox').first().fill('eth9');
  await save.click();
  await expect(frame.locator('.qos-line')).toHaveCount(2);
  await expect(state).toContainText(text('已保存', 'Saved'));
  await expect(line(0).locator('details')).toHaveAttribute('open', '');
  expect(settings.data.lines.map((item) => item.interface)).toEqual(['eth1', 'eth2']);
  forget(page, /status of 500/);
});

test('QoS and Multi-WAN: nothing is saved before the stored settings are read', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const text = words(testInfo), writes = [], notLoaded = text('没有读到当前配置', 'could not be read');
  const qos = { key: 'default', enabled: true, data: { enabled: true, lines: [{ interface: 'eth1', upload_kbps: 20000, download_kbps: 100000 }, { wan: 'old', upload_kbps: 5000 }], lan_shares: {} } };
  let failing = true;
  let rig = await openPlugin(page, testInfo, 'qos', async ({ plugin, method, kind, body }) => {
    if (plugin !== 'qos') return { records: [] };
    if (kind === 'actions') return { result: { status: { enabled: true, warnings: [], interfaces: [] }, interfaces: [], sampled_at_ms: Date.now() } };
    if (method !== 'GET') { writes.push(body.data); qos.data = body.data; return qos; }
    return failing ? { status: 500, json: { error: 'the disk is full' } } : { records: [qos] };
  }, localeOf(testInfo), ['wan_core', 'lan_core']);
  let save = rig.header.getByRole('button', { name: text('保存设置', 'Save Settings'), exact: true });
  await expect(page.locator('#toastStack')).toContainText('the disk is full');
  await save.click();
  await expect(page.locator('#toastStack')).toContainText(notLoaded);
  expect(writes).toEqual([]);
  failing = false;
  await rig.frame.getByRole('button', { name: text('重新加载', 'Reload'), exact: true }).click();
  const lines = rig.frame.locator('.qos-line');
  await expect(lines).toHaveCount(2);
  // A line WAN Core has no more goes once it is saved without rates.
  await lines.nth(1).getByLabel(text('上行（Mbit/s）', 'Upload (Mbit/s)'), { exact: true }).fill('');
  await save.click();
  await expect(lines).toHaveCount(1);
  expect(writes).toHaveLength(1);
  forget(page, /status of 500/);

  const reading = gate();
  reading.on();
  await page.unroute('**/api/plugins/*/**');
  rig = await openPlugin(page, testInfo, 'multiwan', async ({ method, kind, name, body }) => {
    if (kind === 'resources' && method === 'GET') { if (reading.wait) await reading.wait; return { records: name === 'settings' ? [{ key: 'default', enabled: true, data: { enabled: true, lan_interfaces: ['br-lan'], probe_interval_seconds: 25 } }] : [] }; }
    if (kind === 'resources') { writes.push(body.data); return {}; }
    return { result: { wans: [], events: [], warnings: [] } };
  }, localeOf(testInfo));
  save = rig.header.getByRole('button', { name: text('保存设置', 'Save Settings'), exact: true });
  // What was typed over the defaults and refused is no save that an answer
  // could be older than.
  const interval = rig.frame.getByLabel(text('默认探测间隔 (秒)', 'Default Probe Interval (s)'), { exact: true });
  await interval.fill('40');
  await clickFar(save);
  await expect(page.locator('#toastStack')).toContainText(notLoaded);
  reading.off();
  await expect(interval).toHaveValue('25');
  expect(writes).toHaveLength(1);
});

test('Multi-WAN: a save keeps what is typed meanwhile, and an editor waits for its own', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const text = words(testInfo), checking = gate(), saving = gate(), reading = gate();
  let settings = { enabled: true, lan_interfaces: ['br-lan'], probe_interval_seconds: 17 }, reads = 0, failing = false, away = false;
  // The requests of a save that have arrived.
  const asked = { check: 0, store: 0 };
  let rules = [];
  const wans = ['wan1', 'wan2'].map((key, i) => ({ key, enabled: true, data: { name: 'ISP ' + (i + 1), enabled: true, interface: 'eth' + (i + 1), slot: i + 1, weight: 10, tier: 1, ipv6_mode: 'off', probe_mode: 'ping', probe_targets: ['223.5.5.5'] } }));
  const { frame, header } = await openPlugin(page, testInfo, 'multiwan', async ({ method, kind, name, key, body }) => {
    if (away && name !== 'status') { asked[method] = (asked[method] || 0) + 1; return { status: 500, json: { error: 'nobody answers' } }; }
    if (kind === 'resources' && method === 'GET') {
      const records = name === 'wans' ? wans : name === 'settings' ? [{ key: 'default', enabled: true, data: settings }] : name === 'rules' ? rules : [];
      if (name === 'settings') { reads += 1; if (reading.wait) await reading.wait; }
      return { records };
    }
    if (name === 'status') return { result: { enabled: true, active: true, healthy_wans: 2, enabled_wans: 2, wans: wans.map((w, i) => ({ key: w.key, name: w.data.name, interface: w.data.interface, egress_id: 63001 + i, tier: 1, weight: 10, share_percent: 50, ring_slots: 128, role: 'active' })), events: [], warnings: [] } };
    if (kind === 'actions') {
      if (name === 'check_record') { asked.check += 1; if (checking.wait) await checking.wait; }
      return { status: 'ok' };
    }
    asked.store += 1;
    if (saving.wait) await saving.wait;
    if (failing) return { status: 500, json: { error: 'the disk is full' } };
    if (name === 'settings') settings = body.data; else wans.find((w) => w.key === key).data = body.data;
    return {};
  }, localeOf(testInfo));
  const unsaved = frame.getByText(text('未保存', 'Unsaved'), { exact: true }).filter({ visible: true });
  const lans = frame.getByLabel(text('受管 LAN 接口', 'Steered LAN Interfaces'), { exact: true }).or(frame.locator('.mwan-form-grid input[type="text"]').first()).first();
  const interval = frame.getByLabel(text('默认探测间隔 (秒)', 'Default Probe Interval (s)'), { exact: true });
  // Not the default of the page: seeing it means that it was read.
  await expect(interval).toHaveValue('17');
  await interval.fill('20');
  saving.on();
  await clickFar(header.getByRole('button', { name: text('保存设置', 'Save Settings'), exact: true }));
  const prefix = frame.getByLabel(text('默认 LAN IPv6 前缀', 'Default LAN IPv6 Prefix'), { exact: true });
  await prefix.fill('fd00:1::/64');
  saving.off();
  await expect(page.locator('#toastStack')).toContainText(text('已保存', 'saved'), { ignoreCase: true });
  await expect(prefix).toHaveValue('fd00:1::/64');
  await expect(prefix).toBeFocused();
  await expect(unsaved).toHaveCount(1);
  expect(settings.probe_interval_seconds).toBe(20);
  await expect(lans).toHaveCount(1);

  const rows = frame.locator('tbody').first().locator('tr'), editor = frame.locator('.mwan-editor').first(), name = editor.getByLabel(text('显示名称', 'Display Name'), { exact: true });
  await clickFar(rows.first().getByRole('button', { name: text('编辑', 'Edit'), exact: true }));
  await name.fill('Fibre');
  saving.on();
  await clickFar(editor.getByRole('button', { name: text('保存', 'Save'), exact: true }));
  await expect.poll(() => locked(name)).toBe(true);
  await clickFar(rows.nth(1).getByRole('button', { name: text('编辑', 'Edit'), exact: true }));
  await expect(name).toHaveValue('Fibre');
  saving.off();
  await expect(editor).toBeHidden();
  await expect(rows.first()).toContainText('Fibre');
  await clickFar(rows.nth(1).getByRole('button', { name: text('编辑', 'Edit'), exact: true }));
  await expect(name).toHaveValue('ISP 2');
  expect(await locked(name)).toBe(false);

  // An answer from before a save does not bring the old values back into the
  // form, whether it comes while the plugin checks the settings or while they
  // are stored. The rule that comes with it, and with no poll of the status,
  // tells that the page has it.
  const save = header.getByRole('button', { name: text('保存设置', 'Save Settings'), exact: true });
  const refresh = header.getByRole('button', { name: text('刷新', 'Refresh'), exact: true });
  // The panel shows no more than five toasts: each step starts without any.
  const toasts = page.locator('#toastStack'), clear = () => toasts.evaluate((el) => el.replaceChildren());
  let before = reads;
  await clickFar(save);
  await expect.poll(() => reads).toBe(before + 1);
  await expect(refresh).toBeEnabled();
  expect(settings.ipv6_lan_prefix).toBe('fd00:1::/64');
  failing = true;
  for (const [step, held] of [['check', checking], ['store', saving]]) {
    await clear();
    await interval.fill('25');
    reading.on();
    before = reads;
    rules = [{ key: step, enabled: true, data: { name: 'Late ' + step, match_value: '192.0.2.0/24' } }];
    await clickFar(refresh);
    await expect.poll(() => reads).toBe(before + 1);
    held.on();
    const sent = asked[step];
    await clickFar(save);
    await expect.poll(() => asked[step]).toBe(sent + 1);
    reading.off();
    await expect(frame.locator('main')).toContainText('Late ' + step);
    await expect(interval).toHaveValue('25');
    held.off();
    await expect(refresh).toBeEnabled();
    await expect(toasts).toContainText('the disk is full');
    await expect(interval).toHaveValue('25');
    await expect(unsaved).toHaveCount(1);
  }
  expect(settings.probe_interval_seconds).toBe(20);

  // Without edits there is nothing to keep: the form shows what somebody else
  // stored, also when the answer that had it came during a save that failed.
  failing = false;
  await clickFar(save);
  await expect.poll(() => settings.probe_interval_seconds).toBe(25);
  await expect(unsaved).toHaveCount(0);
  await expect(refresh).toBeEnabled();
  settings = { ...settings, probe_interval_seconds: 30 };
  rules = [{ key: 'other', enabled: true, data: { name: 'Late other', match_value: '192.0.2.0/24' } }];
  reading.on();
  before = reads;
  await clickFar(refresh);
  await expect.poll(() => reads).toBe(before + 1);
  failing = true;
  checking.on();
  const checks = asked.check;
  await clickFar(save);
  await expect.poll(() => asked.check).toBe(checks + 1);
  reading.off();
  await expect(frame.locator('main')).toContainText('Late other');
  checking.off();
  await expect(refresh).toBeEnabled();
  await expect(interval).toHaveValue('30');
  await expect(unsaved).toHaveCount(0);
  expect(settings.probe_interval_seconds).toBe(30);

  // When reading again fails as well, the person hears of it once.
  away = true;
  await clear();
  await clickFar(save);
  await expect.poll(() => asked.GET).toBe(3);
  const errors = toasts.locator('.toast-error').filter({ hasText: 'nobody answers' });
  await expect(errors).toHaveCount(1);
  await page.waitForTimeout(300);
  await expect(errors).toHaveCount(1);
  forget(page, /status of 500/);
});

test('Multi-WAN: an answer that comes after a newer one does not bring old records back', async ({ page }, testInfo) => {
  const text = words(testInfo), reading = gate();
  let reads = 0;
  const wan = { key: 'wan1', enabled: true, data: { name: 'ISP', enabled: true, interface: 'eth1', slot: 1, weight: 10, tier: 1, ipv6_mode: 'off', probe_mode: 'ping', probe_targets: ['223.5.5.5'] } };
  const { frame, header } = await openPlugin(page, testInfo, 'multiwan', async ({ method, kind, name, body }) => {
    if (kind === 'resources' && method === 'GET') {
      if (name === 'settings') { reads += 1; if (reading.wait) await reading.wait; }
      return { records: name === 'wans' ? [wan] : [] };
    }
    if (kind === 'resources') { wan.data = body.data; return {}; }
    return name === 'status' ? { result: { wans: [], events: [], warnings: [] } } : { status: 'ok' };
  }, localeOf(testInfo));
  const refresh = header.getByRole('button', { name: text('刷新', 'Refresh'), exact: true });
  const editor = frame.locator('.mwan-editor').first(), weight = editor.getByRole('spinbutton', { name: text('权重', 'Weight'), exact: true });
  const edit = frame.locator('tbody').first().locator('tr').getByRole('button', { name: text('编辑', 'Edit'), exact: true });
  await clickFar(edit);
  await expect(weight).toHaveValue('10');
  // A refresh whose list of the WANs is in while its last answer is not.
  const before = reads;
  reading.on();
  await clickFar(refresh);
  await expect.poll(() => reads).toBe(before + 1);
  reading.wait = null;
  await weight.fill('50');
  await clickFar(editor.getByRole('button', { name: text('保存', 'Save'), exact: true }));
  await expect(editor).toBeHidden();
  await expect.poll(() => reads).toBe(before + 2);
  await expect(refresh).toBeEnabled();
  reading.off();
  await page.waitForTimeout(300);
  await clickFar(edit);
  await expect(weight).toHaveValue('50');
});

test('UPnP: a setting typed while the last ones are saved counts as unsaved', async ({ page }, testInfo) => {
  const text = words(testInfo), saving = gate(), reading = gate();
  let failing = false;
  const settings = { key: 'default', enabled: true, data: { enabled: true, wan_id: 'default', lan_interfaces: ['br-lan'], friendly_name: 'Veer', max_mappings: 256 } };
  const { frame, header } = await openPlugin(page, testInfo, 'upnp', async ({ method, kind, body }) => {
    if (kind === 'actions') return { result: { status: { state: 'running', warnings: [], listeners: [], stats: {} }, mappings: [], stats: {} } };
    if (method === 'GET') { if (reading.wait) await reading.wait; return { records: [settings] }; }
    if (saving.wait) await saving.wait;
    if (failing) return { status: 500, json: { error: 'the disk is full' } };
    settings.data = body.data;
    return settings;
  }, localeOf(testInfo));
  const save = header.getByRole('button', { name: text('保存设置', 'Save Settings'), exact: true });
  const name = frame.getByLabel(text('设备名称（friendlyName）', 'Device Friendly Name'), { exact: true }), limit = frame.getByLabel(text('最大映射条数', 'Max Mappings'), { exact: true });
  const unsaved = frame.locator('.upnp-note, .veer-notice').filter({ hasText: text('未保存', 'unsaved') });
  await name.fill('Router');
  await expect(unsaved).toBeVisible();
  saving.on();
  await save.click();
  await limit.fill('99');
  saving.off();
  await expect.poll(() => settings.data.friendly_name).toBe('Router');
  await expect(page.locator('#toastStack')).toContainText(text('已保存', 'saved'), { ignoreCase: true });
  await expect(limit).toHaveValue('99');
  await expect(unsaved).toBeVisible();
  await save.click();
  await expect.poll(() => settings.data.max_mappings).toBe(99);
  await expect(unsaved).toBeHidden();
  failing = true;
  await limit.fill('98');
  await save.click();
  await expect(page.locator('#toastStack')).toContainText('the disk is full');
  await expect(unsaved).toBeVisible();
  // Reload asks before it drops an edit; what is typed while it reads is a new one.
  reading.on();
  await frame.getByRole('button', { name: text('重新加载', 'Reload'), exact: true }).click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(unsaved).toBeHidden();
  await name.fill('Attic');
  reading.off();
  await page.waitForTimeout(400);
  await expect(name).toHaveValue('Attic');
  await expect(unsaved).toBeVisible();
  forget(page, /status of 500/);
});

test('DNS: the answer to a save leaves the caret, and the tile of encrypted connections stays', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const text = words(testInfo), saving = gate();
  const records = { settings: [{ key: 'default', enabled: true, data: { enabled: true, listen_interfaces: ['br-lan'], port: 53 } }], upstreams: [{ key: 'default', enabled: true, data: { servers: ['tls://1.1.1.1'] } }], rules: [], hosts: [] };
  let connections = 0, polls = 0;
  const { frame, header } = await openPlugin(page, testInfo, 'dns_core', async ({ method, kind, name, key, body }) => {
    if (kind === 'resources' && method === 'GET') return { records: records[name] || [] };
    if (kind === 'resources') { if (saving.wait) await saving.wait; records[name] = [{ key: key || body.key, enabled: true, data: body.data }]; return {}; }
    if (kind === 'files') return { area: 'rulesets', files: [] };
    if (name === 'interfaces') return { result: { interfaces: [] } };
    if (name === 'query_log') return { result: { entries: [] } };
    polls += 1;
    return { result: { status: { state: 'running', listeners: [], problems: [] }, lists: {}, stats: { queries: polls, cache_hits: 0, cache_misses: 1, forwarded: polls, coalesced: 0, failed: 0, timeouts: 0, connections, rules: [], groups: [{ key: 'default', upstreams: [{ server: 'tls://1.1.1.1', sent: 1, answered: 1, failed: 0, timeouts: 0 }] }] } } };
  }, localeOf(testInfo));
  const caret = (field) => field.evaluate((el) => [document.activeElement === el, el.selectionStart, el.selectionEnd]);
  const servers = frame.locator('.dns-fill textarea').first();
  await expect(servers).toHaveValue('tls://1.1.1.1');
  await servers.fill('tls://1.1.1.1\ntls://8.8.8.8\n\n');
  saving.on();
  await frame.getByRole('button', { name: text('保存上游', 'Save Upstreams'), exact: true }).click();
  await servers.click();
  await servers.evaluate((el) => el.setSelectionRange(3, 9));
  saving.off();
  await expect(page.locator('#toastStack')).toContainText(text('已保存', 'saved'), { ignoreCase: true });
  await expect(servers).toHaveValue('tls://1.1.1.1\ntls://8.8.8.8');
  expect(await caret(servers)).toEqual([true, 3, 9]);

  const listen = frame.getByRole('textbox', { name: text('监听接口', 'Listen Interfaces'), exact: true });
  await listen.fill('br-lan,br-guest');
  saving.on();
  await header.getByRole('button', { name: text('保存设置', 'Save Settings'), exact: true }).click();
  await listen.click();
  await listen.evaluate((el) => el.setSelectionRange(1, 4));
  saving.off();
  await expect.poll(() => records.settings[0].data.listen_interfaces).toEqual(['br-lan', 'br-guest']);
  await expect(listen).toHaveValue('br-lan, br-guest');
  await page.waitForTimeout(300);
  expect(await caret(listen)).toEqual([true, 1, 4]);

  // A connection nobody uses is closed after a minute; its tile shows 0 then.
  const tile = frame.locator('.veer-stat').filter({ hasText: text('加密连接', 'Encrypted Connections') });
  await expect(tile).toContainText('0');
  connections = 2;
  await expect(tile).toContainText('2', { timeout: 12000 });
});

test('DDNS: the result of a test does not take a person out of the editor', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: page.viewportSize().width, height: 620 });
  const text = words(testInfo), testing = gate();
  const profile = (key) => ({ key, enabled: true, data: { enabled: true, name: key, provider: 'cloudflare', domain: key + '.example.com', record: '', source_mode: 'wan', wan_id: 'default', interface: '', ip_version: 'ipv4', ttl: 1, interval_seconds: 300 } });
  const { frame } = await openPlugin(page, testInfo, 'ddns', async ({ method, kind, name }) => {
    if (kind === 'resources' && method === 'GET') return { records: [profile('home')] };
    if (name === 'interfaces') return { result: { wans: [{ key: 'default' }], interfaces: [{ name: 'eth0' }] } };
    if (name === 'test_profile') { if (testing.wait) await testing.wait; return { result: { key: 'home', ok: true, fqdn: 'home.example.com', resolved_interface: 'pppoe-wan', records: [] } }; }
    return { result: { summary: { total: 1, synced: 1, waiting: 0, error: 0 }, history: [], profiles: [{ key: 'home', fqdn: 'home.example.com', state: 'synced', credential_configured: true }] } };
  }, localeOf(testInfo));
  await holdPolling(page);
  const row = frame.locator('tbody').first().locator('tr').first(), press = (zh, en) => row.getByRole('button', { name: text(zh, en), exact: true }).click();
  const result = frame.locator('.veer-card').filter({ hasText: text('手动测试结果', 'Dry-Run Test Result') });
  await press('编辑', 'Edit');
  testing.on();
  await press('测试', 'Test');
  const domain = frame.getByLabel(text('主域名 / 完整域名', 'Domain / FQDN'), { exact: true });
  await domain.click();
  await page.waitForTimeout(500);
  const before = await page.evaluate(() => Math.round(window.scrollY));
  testing.off();
  await expect(page.locator('#toastStack')).toContainText(text('测试通过', 'Test passed'));
  await expect(result).toHaveCount(1);
  await page.waitForTimeout(500);
  await expect(domain).toBeFocused();
  expect(Math.abs(await page.evaluate(() => Math.round(window.scrollY)) - before)).toBeLessThanOrEqual(1);
  // Out of the editor the result comes into view.
  await press('测试', 'Test');
  await expect(result).toBeInViewport();
});
