// What the plugin pages say about the state of things: the words of the
// panel's language and never a code, a colour that agrees with the words, and
// a dash where nothing is known.
const { expect, test } = require('@playwright/test');
const { browserErrors, clickFar, localeOf, openPlugin, openDashboard } = require('./fixtures.cjs');

test.afterEach(async ({ page }) => {
  expect(browserErrors.get(page) || [], 'browser console and page errors').toEqual([]);
});

const now = () => new Date().toISOString();
const words = (testInfo) => (zh, en) => localeOf(testInfo) === 'zh-CN' ? zh : en;
// A figure of a page's grid: its label and what stands under it.
const figure = (frame, label) => frame.locator('.veer-stat').filter({ has: frame.getByText(label, { exact: true }) }).first();
const forget = (page, pattern) => browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !pattern.test(entry)));

test('a status pill takes its colour from the page, or from words that are not well', async ({ page }, testInfo) => {
  let online = true;
  const { frame, header } = await openPlugin(page, testInfo, 'pppoe_client', ({ kind, method, name }) => {
    if (kind === 'resources' && method === 'GET') return { records: name === 'sessions' && online ? [{ key: 'last', data: { profile_key: 'default', session_id: 4660, phase: 'session_ready', lcp_ready: true, updated_at: now() } }] : [] };
    return { result: { available: false } };
  }, localeOf(testInfo));
  const tones = await frame.locator('main').evaluate(() => {
    const tone = (...args) => window.VeerPluginHost.status(...args).getAttribute('data-tone');
    const all = (...texts) => [...new Set(texts.map((text) => tone(text)))];
    return {
      live: all('在线', 'Online', '已应用', 'Applied', 'Ready'),
      warn: all('部分应用', 'Partly applied', '等待重拨', 'Waiting to redial', '没有收到结果', 'No result arrived', '拆除不完整', 'Teardown incomplete', '已禁用，有残留', 'Disabled, with leftovers'),
      off: all('已断开', 'Disconnected', 'Changes not applied', '已删除', 'Deleted', 'Removed', '已拆除', 'Torn down', '空闲', 'Idle', '未配置', 'Not configured', '保存配置中', 'Saving profile', '安装隧道中', 'Installing Tunnel'),
      error: all('拨号失败', 'Disconnect failed', 'Failed'),
      given: [tone('Partly applied', 'error'), tone('Failed', 'off')]
    };
  });
  expect(tones).toEqual({ live: ['live'], warn: ['warn'], off: ['off'], error: ['error'], given: ['error', 'off'] });
  // The one button that cuts the line is red in the panel's header as well.
  const text = words(testInfo);
  await expect(header.getByRole('button', { name: text('断开', 'Disconnect'), exact: true })).toHaveClass(/mini-btn-danger/);
  online = false;
  await frame.getByRole('button', { name: text('刷新状态', 'Refresh State'), exact: true }).click();
  await expect(header.getByRole('button', { name: text('拨号', 'Dial'), exact: true })).not.toHaveClass(/mini-btn-danger/);
});

test('Router says what became of each part, green only for one that works', async ({ page }, testInfo) => {
  const text = words(testInfo);
  const status = { phase: 'partial', wan_mode: 'pppoe', lan_id: 'default', lan_bridge: 'br-lan', steps: [], warnings: [], downstream: {} };
  const { frame } = await openPlugin(page, testInfo, 'router_wizard', ({ method, kind, name }) => {
    if (kind === 'resources' && method === 'GET') return name === 'config' ? { key: 'default', enabled: true, data: { wan: { mode: 'pppoe', pppoe: { interface: 'eth9', username: 'alice', password: '__redacted__' } }, lan: { bridge: 'br-lan', ports: ['eth1'], addresses: ['192.168.60.1/24'] } } } : { key: 'default', enabled: true, data: status };
    if (name === 'refresh_status') return { result: status };
    return undefined;
  }, localeOf(testInfo));
  const refresh = frame.getByRole('button', { name: text('刷新', 'Refresh'), exact: true });
  const pills = frame.locator('.router-plugin-row .veer-status');
  const parts = [
    ['up', '在线', 'Online', 'live'], ['peer_terminated', '已被运营商断开', 'Ended by the provider', 'off'], ['disconnected', '已断开', 'Disconnected', 'off'],
    ['redial_retry', '重拨失败，稍后重试', 'Redial failed, trying again', 'warn'], ['handoff_error', '接入失败', 'Could not be connected', 'error'], ['timeout', '拨号超时', 'Dial timed out', 'error'], ['delete_failed', '拆除失败', 'Teardown failed', 'error'],
    ['something_new', 'something new', 'something new', 'off']
  ];
  for (const [phase, zh, en, tone] of parts) {
    status.downstream = { pppoe_link: { phase } };
    await refresh.click();
    await expect(pills.nth(3)).toHaveText(text(zh, en));
    await expect(pills.nth(3)).toHaveAttribute('data-tone', tone);
  }
  // A part that works needs no explanation; one that does not has it.
  const nat = frame.locator('.router-plugin-row').nth(2);
  status.downstream = { egress_nat: { phase: 'applied', out_interface: 'pppoe0', note: 'why it is as it is' } };
  await refresh.click();
  await expect(nat).toContainText('out=pppoe0');
  await expect(nat).not.toContainText('why it is');
  status.downstream = { egress_nat: { phase: 'disabled', note: 'why it is as it is' } };
  await refresh.click();
  await expect(nat).toContainText('why it is');
  await expect(nat.locator('.veer-status')).toHaveAttribute('data-tone', 'off');
});

test('PPPoE shows no address of a session that ended, names why it redials and which line is not checked', async ({ page }, testInfo) => {
  const text = words(testInfo);
  const profile = { key: 'default', enabled: true, data: { interface: 'eth1', username: 'alice', auth: 'auto', keepalive_interval_ms: 0, password_stored: true } };
  let session = { phase: 'session_ready', lcp_ready: true };
  const { frame } = await openPlugin(page, testInfo, 'pppoe_client', ({ method, kind, name, key }) => {
    if (kind === 'resources' && method === 'GET' && name === 'profiles') return key ? profile : { records: [profile] };
    if (kind === 'resources' && method === 'GET' && name === 'sessions') return { records: [
      { key: 'last', data: { profile_key: 'default', session_id: 4660, session_id_hex: '1234', interface: 'eth1', ipcp: { address: '100.64.12.34' }, updated_at: now(), ...session } },
      { key: 'redial_last', data: { phase: 'redial_retry', trigger: 'dial_failed', updated_at: now() } }
    ] };
    if (kind === 'resources' && method === 'GET') return { records: [] };
    return { result: { available: false } };
  }, localeOf(testInfo));
  const refresh = frame.getByRole('button', { name: text('刷新状态', 'Refresh State'), exact: true });
  const ipv4 = figure(frame, 'IPv4'), keepalive = figure(frame, 'Keepalive');
  await expect(ipv4).toContainText('100.64.12.34');
  await expect(keepalive).toContainText(text('不检测', 'Off'));
  await expect(frame.locator('main')).toContainText(text('拨号失败', 'Dial failed'));
  await expect(frame.locator('main')).not.toContainText(/redial_retry|dial_failed/);
  // The password is stored, and the field says so.
  await expect(frame.locator('input[type="password"]').first()).toHaveAttribute('placeholder', text('已保存，留空不变', 'Saved; leave empty to keep'));

  session = { phase: 'peer_terminated', lcp_ready: false };
  await refresh.click();
  await expect(ipv4).toContainText('—');
  await expect(ipv4).not.toContainText('100.64');
  await expect(frame.locator('main')).not.toContainText('0x1234');
});

test('LAN says why a plan does nothing and nothing about one that works', async ({ page }, testInfo) => {
  const text = words(testInfo);
  const plan = (data) => ({ key: 'default', enabled: true, data });
  const lists = {
    profiles: [plan({ lan_id: 'default', bridge: 'br-lan', ports: ['eth1'], addresses: ['192.168.60.1/24'], dhcpv4_enabled: true, dns_mode: 'auto' })],
    status: [plan({ phase: 'applied', lan_id: 'default', bridge: 'br-lan', updated_at: now() })],
    egress_nat_plans: [plan({ enabled: true, parent_interface: 'br-lan', out_interface: 'pppoe0', nat_type: 'full_cone', note: 'Apply generated outbound NAT to core: parent_interface=LAN bridge, out_interface=WAN egress.' })],
    dhcpv4_plans: [plan({ enabled: true, dns_mode: 'auto', dns_servers: ['192.0.2.53'], note: 'Serve DHCPv4 on the existing LAN bridge and distribute the effective IPv4 DNS servers.' })],
    ipv6_assignment_plans: [plan({ enabled: false, target_interface: 'br-lan', note: 'disabled because lan_core profile is disabled' })], reservations: []
  };
  const { frame } = await openPlugin(page, testInfo, 'lan_core', ({ method, kind, name, key }) => {
    if (kind === 'resources' && method === 'GET') return key ? (lists[name] || []).find((record) => record.key === key) || { records: [] } : { records: lists[name] || [] };
    if (kind === 'actions') return { result: {} };
    return undefined;
  }, localeOf(testInfo), ['wan_core']);
  const main = frame.locator('main');
  const english = /Apply generated|Serve DHCPv4|disabled because|not set yet; keep|has not published|status record is unavailable/;
  await expect(main).toContainText('pppoe0');
  await expect(main).not.toContainText(english);
  await expect(frame.locator('.lan-runtime-note:visible')).toHaveCount(0);
  lists.egress_nat_plans[0].data = { lan_id: 'default', enabled: false, parent_interface: 'br-lan', note: 'WAN egress interface is not set yet; keep generated outbound NAT disabled until wan_core publishes one. WAN status record is unavailable or disabled' };
  lists.dhcpv4_plans[0].data = { enabled: true, dns_mode: 'auto', dns_servers: [], note: 'WAN Core has not published usable DNS servers yet.' };
  lists.ipv6_assignment_plans[0].data = { enabled: false, target_interface: 'br-lan', note: 'Delegated prefix cannot provide the selected /64.', last_error: 'subnet_index 1 exceeds /64 capacity' };
  await frame.getByRole('button', { name: text('刷新状态', 'Refresh Status'), exact: true }).click();
  await expect(main).toContainText(text('还没有 WAN 出口接口，出向 NAT 没有启用。', 'There is no WAN interface yet, so Egress NAT is off.'));
  await expect(main).toContainText(text('WAN 还没有给出 DNS 服务器。', 'The WAN has not given any DNS servers yet.'));
  await expect(main).not.toContainText(english);
  // An error of a plan is a warning still.
  await expect(frame.locator('.lan-runtime-note:visible')).toContainText(text('委派到的前缀里分不出所选的 /64 子网。', 'The delegated prefix has no room for the chosen /64.'));
  await expect(frame.locator('.lan-runtime-note:visible')).toContainText('subnet_index 1 exceeds /64 capacity');
  // The reason of the WAN stays, in words of the page where it has them, and as it came where not.
  const refresh = frame.getByRole('button', { name: text('刷新状态', 'Refresh Status'), exact: true });
  await expect(main).toContainText(text('WAN 状态记录不存在或已停用。', 'The WAN status record is missing or disabled.'));
  lists.egress_nat_plans[0].data.note = 'WAN egress interface is not set yet; keep generated outbound NAT disabled until wan_core publishes one. plugin wan_core is stopped';
  await refresh.click();
  await expect(main).toContainText('plugin wan_core is stopped');
  // Switched off by the user, Egress NAT waits for no WAN.
  lists.profiles[0].data.auto_egress_nat = false;
  await frame.getByRole('button', { name: text('加载配置', 'Load Profile'), exact: true }).click();
  await expect(frame.getByRole('checkbox', { name: text('自动接入出向 NAT', 'Auto Egress NAT') }).first()).not.toBeChecked();
  await refresh.click();
  await expect(main).not.toContainText(text('出向 NAT 没有启用', 'so Egress NAT is off'));
});

test('Packet Observer says Applied after an apply, not the word of the host', async ({ page }, testInfo) => {
  const text = words(testInfo);
  const { frame, header } = await openPlugin(page, testInfo, 'packet_observer', ({ method, kind }) => {
    if (kind === 'resources' && method === 'GET') return { records: [] };
    if (kind === 'actions') return { status: 'completed' };
    return undefined;
  }, localeOf(testInfo));
  await header.getByRole('button', { name: text('应用运行时', 'Apply runtime'), exact: true }).click();
  await expect(page.locator('#toastStack .toast')).toHaveCount(1);
  await expect(frame.locator('main .veer-status').filter({ hasText: text('已应用', 'Applied') })).toBeVisible();
  await expect(frame.locator('main')).not.toContainText('completed');
});

test('Multi-WAN lists all the events it was given, in the words of the page', async ({ page }, testInfo) => {
  const text = words(testInfo);
  const kinds = ['failover', 'recovery', 'override', 'evict', 'reset'];
  const events = Array.from({ length: 50 }, (_, i) => ({ at: 1765600000000 - i * 60000, kind: kinds[i % 5], wan: 'wan1', detail: 'event ' + i }));
  const wans = [{ key: 'wan1', enabled: true, data: { name: 'ISP', enabled: true, interface: 'eth1', slot: 1, weight: 10, tier: 1 } }];
  const { frame } = await openPlugin(page, testInfo, 'multiwan', ({ method, kind, name }) => {
    if (kind === 'resources' && method === 'GET') return { records: name === 'wans' ? wans : name === 'settings' ? [{ key: 'default', enabled: true, data: { enabled: true, lan_interfaces: ['br-lan'] } }] : [] };
    if (kind === 'actions') return { result: { enabled: true, active: true, healthy_wans: 1, enabled_wans: 1, steer_interfaces: ['br-lan'], warnings: [], missing_interfaces: [], events,
      wans: [{ key: 'wan1', name: 'ISP', interface: 'eth1', tier: 1, weight: 10, role: 'down', health: { state: 'down', override_mode: 'down' }, ipv6_mode: 'nptv6', egress_target: { bytes_in: 0, bytes_out: 0, active_flows: 0, ipv6: { mode: 'nptv6', status: 'pending' } } }] } };
    return undefined;
  }, localeOf(testInfo));
  const rows = frame.locator('tbody').last().locator('tr');
  await expect(rows).toHaveCount(50);
  for (const [i, word] of [text('故障切换', 'Failover'), text('恢复', 'Recovery'), text('手动设置', 'Set by hand'), text('连接清理', 'Flows evicted'), text('重置', 'Reset')].entries()) await expect(rows.nth(i)).toContainText(word);
  await expect(rows.nth(49)).toContainText('event 49');
  await expect(rows.nth(49)).toContainText('2025');
  await expect(frame.locator('main')).toContainText(text('已手动排空', 'Drained by hand'));
  await expect(frame.locator('main')).toContainText(text('等待中', 'waiting'));
  await expect(frame.locator('main')).not.toContainText(/pending/);
});

test('QoS shows the stored shares again after a reload that drops the changes', async ({ page }, testInfo) => {
  const text = words(testInfo);
  const settings = { key: 'default', enabled: true, data: { enabled: true, lan_shares: { lan: 60, guest: 40 }, lines: [{ wan: 'default', interface: null, upload_kbps: 20000, download_kbps: 100000, link: 'auto', ack_filter: 'auto' }] } };
  const lan = (key, bridge) => ({ key, enabled: true, data: { phase: 'applied', bridge } });
  const { frame } = await openPlugin(page, testInfo, 'qos', ({ plugin, method, kind, name }) => {
    if (plugin === 'wan_core') return { records: [{ key: 'default', enabled: true, data: { usable: true, real_interface: 'eth0', driver: 'dhcp' } }] };
    if (plugin === 'lan_core') return { records: [lan('lan', 'br-lan'), lan('guest', 'br-guest')] };
    if (kind === 'resources' && name === 'settings' && method === 'GET') return { records: [settings] };
    if (kind === 'actions' && name === 'stats') return { result: { status: { enabled: true, warnings: [], interfaces: [] }, interfaces: [], sampled_at_ms: 1 }, status: 'completed' };
    return undefined;
  }, localeOf(testInfo), ['wan_core', 'lan_core']);
  const shares = frame.locator('.qos-shares input');
  await expect(shares).toHaveCount(2);
  const stored = await shares.evaluateAll((inputs) => inputs.map((input) => input.value));
  await shares.first().fill('7');
  await clickFar(frame.getByRole('button', { name: text('重新加载', 'Reload'), exact: true }));
  await expect(page.locator('#confirmSubmitBtn')).toHaveText(text('放弃并重新加载', 'Discard and Reload'));
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => shares.evaluateAll((inputs) => inputs.map((input) => input.value))).toEqual(stored);
});

test('UPnP keeps saying that its state could not be read, and says it once', async ({ page }, testInfo) => {
  const text = words(testInfo);
  let down = true, asked = 0;
  const { frame, header } = await openPlugin(page, testInfo, 'upnp', ({ method, kind, name }) => {
    if (kind === 'resources' && method === 'GET') return { records: [{ key: 'default', enabled: true, data: { enabled: true, wan_id: 'default', lan_interfaces: ['br-lan'] } }] };
    if (kind === 'actions' && name === 'status') { asked += 1; return down ? { status: 502, json: { error: 'the plugin is restarting' } } : { result: { status: { state: 'running', wan_ip: '203.0.113.7', max_mappings: 64, warnings: [], listeners: [] }, mappings: [], stats: {} } }; }
    return undefined;
  }, localeOf(testInfo));
  const notice = frame.locator('.upnp-note').filter({ hasText: text('读不到服务状态', 'could not be read') });
  await expect(notice).toContainText('the plugin is restarting');
  // Nothing was ever read: no zeros, and no word on what there is.
  await expect(frame.locator('main')).not.toContainText('0 / 64');
  await expect(frame.locator('.veer-stat').filter({ hasText: '—' })).toHaveCount(4);
  await expect(frame.locator('main')).not.toContainText(text('当前没有活跃', 'No active UPnP'));
  const before = asked;
  await expect.poll(() => asked, { timeout: 20000 }).toBeGreaterThan(before);
  await expect(notice).toHaveCount(1);
  expect(await page.locator('#toastStack .toast').count()).toBeLessThanOrEqual(1);
  down = false;
  await header.getByRole('button', { name: text('刷新状态', 'Refresh'), exact: true }).click();
  await expect(notice).toHaveCount(0);
  await expect(frame.locator('main')).toContainText('203.0.113.7');
  forget(page, /status of 502/);
});

test('Firewall warns in the language of the panel and keeps what is typed for a set', async ({ page }, testInfo) => {
  const text = words(testInfo);
  const policies = [{ key: 'ssh', enabled: true, data: { name: 'admin access', protocol: 'tcp', ports: ['22'], default_action: 'drop', sources: [] } }];
  const sets = [{ key: 'friends', enabled: true, data: { name: 'friends', elements: ['192.0.2.1'] } }];
  const warnings = [{ id: 'lockout:ssh', policy: 'ssh', message: '策略 admin access 默认丢弃 tcp 22（SSH），且没有信任来源', params: { ports: [22], new_only: false } },
    { id: 'reply_ports:ssh', policy: 'ssh', message: '策略 admin access 的端口 20000-20100 在端口池内', params: { nat: '20000-20100', ephemeral: null, tracking: false } }];
  const status = { generation: 7, loaded: true, draft_changed: true, pending: null, interfaces: ['eth0'], policies: [], sets: [{ key: 'friends', name: 'friends', id: 1 }], global: {}, connection_tracking: { available: true, enabled: false }, attachments: { interfaces: [] } };
  const { frame } = await openPlugin(page, testInfo, 'firewall', ({ method, kind, name }) => {
    if (kind === 'actions') return { status: 'completed', result: { status, check: { errors: [], warnings, token: 'x' }, interfaces: [{ name: 'eth0', kind: 'device', up: true, l3: true }], bans: { items: [], done: true }, set_list: { items: [], done: true }, events: [] }[name] || {} };
    if (kind === 'resources' && method === 'GET') return { records: { policies, sets, settings: [{ key: 'default', enabled: true, data: { interfaces: ['eth0'], confirm_timeout_seconds: 120 } }] }[name] || [] };
    return undefined;
  }, localeOf(testInfo));
  const check = frame.locator('.fw-check');
  await expect(check).toContainText('admin access');
  await expect(check).toContainText(text('默认丢弃 tcp 22（SSH）', 'drops TCP 22 (SSH) by default'));
  await expect(check).toContainText('20000-20100');
  if (localeOf(testInfo) === 'en-US') await expect(check).not.toContainText(/[一-鿿]/);

  await frame.locator('tbody tr').filter({ hasText: 'friends' }).getByRole('button', { name: text('编辑', 'Edit'), exact: true }).first().click();
  const typed = frame.getByLabel(text('加入元素', 'Add elements'), { exact: true });
  await typed.fill('198.51.100.7\n198.51.100.8');
  await frame.getByRole('button', { name: text('刷新', 'Refresh'), exact: true }).first().click();
  await expect(typed).toHaveValue('198.51.100.7\n198.51.100.8');
  // Given up with the editor, it is not there the next time.
  await frame.getByRole('button', { name: text('取消', 'Cancel'), exact: true }).first().click();
  await frame.locator('tbody tr').filter({ hasText: 'friends' }).getByRole('button', { name: text('编辑', 'Edit'), exact: true }).first().click();
  await expect(typed).toHaveValue('');
});

test('VPN steering keeps a draft while another tab is looked at, and counts what was sent as sent', async ({ page }, testInfo) => {
  const text = words(testInfo);
  const record = { key: 'home', revision: 1, enabled: true, data: { driver: 'wireguard', slot: 1, mtu: 1420, addresses: ['10.77.0.1/32'], peers: [{ public_key: Buffer.alloc(32, 7).toString('base64'), endpoint: 'vpn.example:51820', allowed_ips: ['0.0.0.0/0'], keepalive: 25 }] } };
  const plan = { interfaces: ['br-lan', 'br-guest'], bypass: ['10.0.0.0/8'], rules: [] };
  let target = { egress_id: 64001, record_key: 'home', status: 'down', bytes_in: 0, bytes_out: 0, active_flows: 2 };
  const { frame } = await openPlugin(page, testInfo, 'vpn_core', ({ kind, name, key }) => {
    if (kind === 'resources' && name === 'profiles' && !key) return { records: [record] };
    if (kind === 'resources' && name === 'status') return { records: [{ key: 'home', data: { phase: 'applied', local_interface: 'veerwg1', profile_revision: 1 } }] };
    if (kind === 'resources' && name === 'ruleset_sources') return { records: [] };
    if (kind === 'files') return { area: 'rulesets', max_files: 128, bytes: 0, files: [] };
    if (kind !== 'actions') return undefined;
    if (name === 'health_status') return { result: { items: [] } };
    if (name === 'steering_get') return { result: { plan, exits: [{ key: 'home', egress_id: 64001, interface: 'veerwg1' }], targets: [target], interfaces: [{ name: 'br-lan', kind: 'bridge', up: true }, { name: 'br-guest', kind: 'bridge', up: true }], missing: [], active: true, steer_interfaces: ['br-lan'] } };
    if (name === 'steering_stats') return { result: { flow_cache: 'new_flows', rules: [], targets: [target] } };
    if (name === 'inspect') return { result: { phase: 'applied', driver: 'wireguard', local_interface: 'veerwg1', peers: [] } };
    return undefined;
  }, localeOf(testInfo));
  // An exit that is down needs a look although its configuration is applied.
  await expect(frame.locator('.vpn-kpis .veer-stat').filter({ hasText: text('需处理', 'Need attention') })).toContainText('1');
  const tab = (zh, en) => frame.getByRole('tab', { name: text(zh, en), exact: true });
  await tab('分流', 'Steering').click();
  const table = frame.locator('.vpn-stats table'), cells = table.locator('tbody tr').first().locator('td');
  // Figures that nobody counts are none.
  await expect(cells.nth(2)).toHaveText('—');
  await expect(cells.nth(3)).toHaveText('—');
  await expect(frame.locator('.vpn-stats')).not.toContainText(text('还没有统计', 'No counters yet'));
  target = { ...target, bytes_in: 2048, bytes_out: 4096 };
  await frame.getByRole('button', { name: text('刷新统计', 'Refresh'), exact: true }).click();
  await expect(cells.nth(2)).toHaveText('2.0 KiB');
  await expect(cells.nth(3)).toHaveText('4.0 KiB');
  await expect(table.locator('th').nth(2)).toHaveText(text('发出', 'Sent'));

  const direct = frame.getByLabel(text('直连目标', 'Bypass destinations'), { exact: true });
  await expect(direct).toHaveValue('10.0.0.0/8');
  await direct.fill('172.16.0.0/12');
  await tab('规则集', 'Rule sets').click();
  // The new figure tells that the page has read the plan again.
  target = { ...target, bytes_in: 3072 };
  await tab('分流', 'Steering').click();
  await expect(cells.nth(2)).toHaveText('3.0 KiB');
  await expect(direct).toHaveValue('172.16.0.0/12');
  // Without a draft the stored plan is read again. An interface taken out and put back is none.
  await direct.fill('10.0.0.0/8');
  const lan = frame.getByRole('checkbox', { name: 'br-lan' });
  await lan.uncheck();
  await lan.check();
  plan.bypass = ['192.168.0.0/16'];
  await tab('规则集', 'Rule sets').click();
  await tab('分流', 'Steering').click();
  await expect(direct).toHaveValue('192.168.0.0/16');
});
