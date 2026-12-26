// The panel's lists fit every window: no page scrolls sideways, and a row's
// last button ends inside its panel. What a phone cannot show in a tooltip,
// and names nobody can shorten, stay readable too.
const { expect, test } = require('@playwright/test');
const { bundledPluginEntry, browserErrors, openDashboard, pluginCatalog } = require('./fixtures.cjs');

test.afterEach(async ({ page }) => {
  expect(browserErrors.get(page) || [], 'browser console and page errors').toEqual([]);
});

const V6 = '2001:db8:85a3:1201:1111:2222:3333:4444';
const LISTS = {
  rules: 'rulesTable', sites: 'sitesTable', ranges: 'rangesTable', 'managed-networks': 'managedNetworksTable', 'egress-nats': 'egressNATsTable',
  'ipv6-assignments': 'ipv6AssignmentsTable', devices: 'devicesTable', plugins: 'pluginsTable'
};

// Six ordinary rows for every list, and where there are names and addresses one row with long ones.
function listFixtures() {
  const kernel = { effective_engine: 'kernel', effective_kernel_engine: 'tc', enabled: true, transparent: false, status: 'running' };
  const rule = (id, remark, tag, port, ip, out, extra) => ({ id, in_interface: 'pppoe0', in_ip: '0.0.0.0', in_port: port, out_interface: '', out_ip: ip, out_source_ip: '', out_port: out, protocol: 'tcp', remark, tag, ...kernel, ...extra });
  const rules = [
    rule(1, 'NAS HTTPS', 'nas', 5001, '192.168.1.20', 5001, { transparent: true }),
    rule(2, 'WireGuard', 'vpn', 51820, '192.168.1.2', 51820, { protocol: 'udp' }),
    rule(3, 'Minecraft', 'game', 25565, '192.168.1.41', 25565, { protocol: 'tcp+udp' }),
    rule(4, 'mail', '', 25, '192.168.100.200', 25565, { in_interface: 'eth0', out_interface: 'vmbr1' }),
    rule(5, 'camera', 'cam', 8554, '192.168.1.60', 554, { status: 'error', runtime_error: 'listen tcp 0.0.0.0:8554: bind: address already in use' }),
    rule(6, 'old web', '', 8080, '192.168.1.99', 80, { enabled: false, status: 'stopped' }),
    rule(7, 'A very long remark for a port forward', 'production-web-servers', 443, V6, 8443)
  ];
  const sites = ['nas', 'git', 'blog', 'media', 'photos', 'pve-node-03.lan.home'].map((name, i) => ({
    ...kernel, id: i + 1, domain: name + '.example.com', listen_ip: '0.0.0.0', listen_interface: i % 2 ? 'pppoe0' : '', backend_ip: i === 5 ? V6 : '192.168.1.' + (20 + i), backend_source_ip: '',
    backend_http_port: i === 1 ? 0 : 8080, backend_https_port: 443, quic: i < 2, tag: i % 2 ? '' : 'web', transparent: i === 0
  }));
  const ranges = ['RTP', 'games', 'torrent', 'cameras', 'passive FTP', 'lab'].map((remark, i) => ({
    ...kernel, id: i + 1, in_interface: 'pppoe0', in_ip: i === 5 ? V6 : '0.0.0.0', start_port: 30000 + i * 1000, end_port: 30100 + i * 1000, out_interface: '', out_ip: '192.168.1.' + (40 + i), out_source_ip: '',
    out_start_port: 30000 + i * 1000, protocol: ['udp', 'tcp', 'tcp+udp'][i % 3], remark, tag: i % 2 ? '' : 'voip'
  }));
  const nats = ['br-lan', 'vmbr1', 'vmbr2', 'br-guest', 'br-iot', 'enp0s31f6.4094'].map((parent, i) => ({
    ...kernel, id: i + 1, parent_interface: parent, child_interface: i === 2 ? 'tap101i0' : '', out_interface: i % 2 ? 'eno1' : 'pppoe0', out_source_ip: i % 2 ? '203.0.113.7' : '', protocol: 'tcp+udp+icmp', nat_type: i % 2 ? 'symmetric' : 'full_cone'
  }));
  const networks = ['lab', 'guests', 'iot', 'dmz', 'office', 'the very long name of a network'].map((name, i) => ({
    id: i + 1, name, bridge_mode: 'create', bridge: 'vmbr' + (i + 1), bridge_mtu: 1500, uplink_interface: 'eno1', ipv4_enabled: true, ipv4_cidr: '10.10.' + i + '.1/24', ipv4_gateway: '10.10.' + i + '.1',
    ipv4_pool_start: '10.10.' + i + '.100', ipv4_pool_end: '10.10.' + i + '.200', ipv6_enabled: false, auto_egress_nat: true, generated_egress_nat: true, remark: '', enabled: true, child_interface_count: 2, child_interfaces: ['tap101i0', 'tap102i0'], ipv4_runtime_status: 'running', preview_warnings: [], repair_issues: []
  }));
  const assignments = ['LAN', 'guests', 'iot', 'dmz', 'office', 'lab'].map((remark, i) => ({
    id: i + 1, parent_interface: 'pppoe0', target_interface: ['br-lan', 'vmbr1', 'vmbr2', 'br-iot', 'br-guest', 'tap101i0'][i], parent_prefix: '2001:db8:85a3:1200::/56', assigned_prefix: '2001:db8:85a3:120' + i + '::/64',
    address: '2001:db8:85a3:120' + i + '::', prefix_len: 64, remark, enabled: true, runtime_status: 'running', runtime_detail: ''
  }));
  const devices = [
    ['desktop-7950x', ['192.168.1.101', 'fe80::1a2b'], [2.1e6, 11.4e6], {}], ['iPhone-15', ['192.168.1.112'], [24e3, 610e3], {}], ['living-room-tv', ['192.168.1.120'], [18e3, 1047e3], { download_kbps: 50000 }],
    ['nas', ['192.168.1.20'], [1047e3, 120e3], { upload_kbps: 1048576, download_kbps: 2345678 }], ['cam-front-door', ['192.168.100.200', 'fe80::60'], [260e3, 4e3], { blocked: true }], ['', ['192.168.1.133'], [0, 0], {}],
    ['MacBook-Pro-von-Thomas-Mueller', [V6, 'fe80::1'], [123e6, 987e3], { port: 'enxaabbccddeeff' }], ['printer', [], [0, 0], { online: false, port: '' }]
  ];
  const deviceList = (sample) => ({ enabled: true, capacity: 4095, sampled_at_ms: 1765000000000 + sample * 5000, connections_sampled_at_ms: 1765000000000 + sample * 5000, cleanup_after_days: 30,
    devices: devices.map(([hostname, addresses, rate, extra], i) => ({ mac: '02:42:ac:11:00:1' + i, hostname, addresses, interface: 'br-lan', port: 'lan' + i % 4, online: true, sources: ['table', 'lease'], upload_bytes: 4e10 + sample * 5 * rate[0], download_bytes: 4e11 + sample * 5 * rate[1], connections: 184, blocked: false, upload_kbps: 0, download_kbps: 0, ...extra })) });
  const flow = (item, i, key) => ({ [key]: item.id, current_conns: 3, total_conns: 48210, rejected_conns: 0, speed_in: [1.2e6, 2.2e5, 3.1e4, 0][i % 4], speed_out: [8.9e6, 1.8e5, 9.2e4, 0][i % 4], bytes_in: 31e9, bytes_out: 412e9 });
  const paged = (items, key) => ({ page: 1, page_size: 500, total: items.length, sort_asc: true, items: items.map((item, i) => flow(item, i, key)) });
  const plugins = ['wan_core', 'lan_core', 'pppoe_client', 'dns_core', 'firewall', 'ddns'].map(bundledPluginEntry);
  const off = { ...bundledPluginEntry('upnp'), enabled: false, status: 'disabled' };
  let sample = 0;
  return {
    '/api/rules': () => rules, '/api/sites': () => sites, '/api/ranges': () => ranges, '/api/egress-nats': () => nats, '/api/managed-networks': () => networks, '/api/ipv6-assignments': () => assignments,
    '/api/devices': () => deviceList(++sample), '/api/plugins': () => ({ ...pluginCatalog, plugins: [pluginCatalog.plugins[0], ...plugins, off] }),
    '/api/rules/stats': () => paged(rules, 'rule_id'), '/api/ranges/stats': () => paged(ranges, 'range_id'), '/api/egress-nats/stats': () => paged(nats, 'egress_nat_id'), '/api/sites/stats': () => sites.map((item, i) => flow(item, i, 'site_id'))
  };
}

async function openLists(page, testInfo, locale) {
  await openDashboard(page, testInfo);
  const lists = listFixtures();
  await page.route((url) => url.pathname in lists, (route) => route.fulfill({ json: lists[new URL(route.request().url()).pathname]() }));
  await page.evaluate((locale) => { window.VeerApp.stopPolling(); window.VeerApp.setLocale(locale); }, locale);
}

async function showList(page, tab) {
  await page.evaluate((tab) => window.VeerApp.activateTab(tab, { persist: false }), tab);
  const rows = page.locator('#' + LISTS[tab] + ' tbody tr');
  // Twice: a device's rates come from two lists.
  for (let i = 0; i < 2; i++) await page.evaluate(() => window.VeerApp.refreshActiveTab());
  await expect(rows.nth(5)).toBeVisible();
}

// The first width of every band of the style sheets is its tightest: text is up to a tenth wider
// on Linux than on Windows, and a row has no spare room there.
const PHONE_WIDTHS = [360, 390, 430, 480, 600, 679];
const WIDTHS = [680, 700, 720, 767, 768, 800, 859, 860, 880, 900, 939, 940, 980, 1023, 1024, 1060, 1080, 1100, 1120, 1200, 1280, 1360, 1366, 1400, 1440, 1460, 1520, 1920];

for (const locale of ['zh-CN', 'en-US']) {
  test('every list keeps its row buttons in view at every width, ' + locale, async ({ page }, testInfo) => {
    // Eight lists at 28 widths: near the usual limit on an idle machine already.
    test.slow();
    await openLists(page, testInfo, locale);
    const widths = testInfo.project.name.startsWith('mobile') ? PHONE_WIDTHS : WIDTHS;
    for (const tab of Object.keys(LISTS)) {
      await page.setViewportSize({ width: widths[widths.length - 1], height: 900 });
      await showList(page, tab);
      const out = [];
      for (const width of widths) {
        await page.setViewportSize({ width, height: 900 });
        const now = await page.evaluate((id) => {
          const table = document.getElementById(id), scroll = table.closest('.table-scroll'), edge = scroll.getBoundingClientRect().right;
          const visible = (el) => el.getClientRects().length > 0, cut = (el) => el.scrollWidth > el.clientWidth;
          const rows = [...table.tBodies[0].rows], last = rows.map((row) => [...row.querySelectorAll('button')].filter(visible).pop()).filter(Boolean);
          return {
            buttons: last.length >= 6,
            past: last.filter((button) => button.getBoundingClientRect().right > edge + 0.5).length,
            over: scroll.scrollWidth - scroll.clientWidth,
            page: document.documentElement.scrollWidth - document.documentElement.clientWidth,
            // Short names are whole, with a tag or without one.
            names: innerWidth < 860 || innerWidth > 1023 ? [] : [...table.querySelectorAll('.resource-name strong')].filter((name) => name.textContent.length < 12 && cut(name)).map((name) => name.textContent)
          };
        }, LISTS[tab]);
        if (!now.buttons || now.past || now.over > 0 || now.page > 0 || now.names.length) out.push({ width, ...now });
      }
      expect.soft(out, tab).toEqual([]);
    }
  });
}

test('on a phone the reason a rule failed is there to its end, and a very long one stops after four lines', async ({ page }, testInfo) => {
  await openLists(page, testInfo, 'en-US');
  const reasons = ['listen tcp 0.0.0.0:8554: bind: address already in use', 'interface ' + 'enp0s31f6-'.repeat(60) + ' is gone'];
  const rule = listFixtures()['/api/rules']()[4];
  await page.route('**/api/rules', (route) => route.fulfill({ json: reasons.map((reason, i) => ({ ...rule, id: i + 1, runtime_error: reason })) }));
  for (const width of [390, 360]) {
    await page.setViewportSize({ width, height: 844 });
    await page.evaluate(() => window.VeerApp.activateTab('rules', { persist: false }));
    await page.evaluate(() => window.VeerApp.refreshActiveTab());
    const lines = page.locator('#rulesTable .resource-reason');
    await expect(lines).toHaveText(reasons);
    const [whole, long] = await lines.evaluateAll((items) => items.map((item) => ({ lines: Math.round(item.clientHeight / parseFloat(getComputedStyle(item).lineHeight)), across: item.scrollWidth - item.clientWidth, below: item.scrollHeight - item.clientHeight })));
    expect(whole, 'at ' + width).toEqual({ lines: 2, across: 0, below: 0 });
    expect(long, 'at ' + width).toMatchObject({ lines: 4, across: 0 });
    expect(long.below, 'at ' + width).toBeGreaterThan(0);
  }
});

test('a long name of the panel certificate breaks inside its card', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const names = ['pve-node-03.' + 'panel-for-the-routers-of-the-second-building.'.repeat(2) + 'example.net', 'a'.repeat(63) + '.example.net', 'pve-node-03.lan'];
  const day = (days) => new Date(Date.now() + days * 86400000).toISOString();
  const certificate = { sha256: Array(32).fill('AB').join(':'), common_name: 'pve-node-03', organization: 'Veer', issuer_common_name: 'pve-node-03', issuer_organization: 'Veer', self_signed: true, dns_names: names, ip_addresses: ['192.0.2.10'], not_before: day(-90), not_after: day(3560), key_type: 'ECDSA P-384', chain_length: 1, warnings: [] };
  const parts = {
    system: { version: 'v0.7.0', platform: 'linux/amd64', hostname: 'pve-node-03', kernel_helper: {}, rollback: { present: false }, started_at: day(-1) },
    certificate: { enabled: true, origin: 'generated', path: '', certificate },
    config: { revision: '1', restart: { available: true, hot: true, requested: false, restore_pending: false }, pending_restart: [], fields: [] },
    backup: { busy: null, restarting: false, pending: false, restarts_itself: true, directory: '/opt/veer/backups', upload_max_bytes: 1, counts: [], plugins: 0, saved: [], last_restore: null, free_bytes: 1 },
    'read-only-keys': { keys: [], max: 64 }
  };
  await page.route('**/api/settings/*', (route) => route.fulfill({ json: parts[new URL(route.request().url()).pathname.split('/').pop()] }));
  await page.evaluate(() => window.VeerApp.activateTab('settings', { persist: false }));
  await page.locator('#settingsTab-certificate').click();
  const chips = page.locator('#settingsPanel-certificate .popover-chip');
  await expect(chips).toHaveText(names.concat('192.0.2.10'));
  for (const width of [360, 390, 900]) {
    await page.setViewportSize({ width, height: 900 });
    const at = await chips.evaluateAll((items) => {
      const card = items[0].closest('.settings-card').getBoundingClientRect(), lines = (item) => Math.round((item.getBoundingClientRect().height - 2) / 18);
      return { outside: items.filter((item) => item.getBoundingClientRect().right > card.right || item.scrollWidth > item.clientWidth).length, short: items.slice(2).map(lines), page: document.documentElement.scrollWidth - document.documentElement.clientWidth };
    });
    expect(at, 'at ' + width).toEqual({ outside: 0, short: [1, 1], page: 0 });
  }
});

// Traffic the kernel forwards is only counted when the settings say so. Then
// its zeros are no figures: the row says that nothing was counted, not "Idle".
test('a list tells traffic that is not counted from none', async ({ page }, testInfo) => {
  await openLists(page, testInfo, 'en-US');
  const rules = listFixtures()['/api/rules']().slice(1, 4).map((rule, i) => ({ ...rule, effective_engine: i === 1 ? 'userspace' : 'kernel', effective_kernel_engine: i === 1 ? '' : 'tc' }));
  let counted = false, busy = false;
  const flows = (key, items) => ({ page: 1, page_size: 500, total: items.length, items: items.map((item) => ({ [key]: item.id, total_conns: 9, speed_in: busy ? 1e6 : 0, speed_out: busy ? 3e6 : 0, bytes_in: 0, bytes_out: 0 })) });
  await page.route('**/api/kernel/runtime', (route) => route.fulfill({ json: { available: true, traffic_stats: counted, engines: [] } }));
  await page.route('**/api/rules', (route) => route.fulfill({ json: rules }));
  await page.route('**/api/rules/stats**', (route) => route.fulfill({ json: flows('rule_id', rules) }));
  await page.route('**/api/egress-nats/stats**', (route) => route.fulfill({ json: flows('egress_nat_id', listFixtures()['/api/egress-nats']()) }));
  await page.reload();
  await page.evaluate(() => window.VeerApp.stopPolling());
  const zh = testInfo.project.name.startsWith('desktop'), L = (a, b) => zh ? a : b;
  const show = async (tab) => {
    await page.evaluate((tab) => window.VeerApp.activateTab(tab, { persist: false }), tab);
    await page.evaluate(() => window.VeerApp.refreshActiveTab());
  };
  await show('rules');
  const rate = (table, row) => page.locator('#' + table + ' tbody tr').nth(row).locator('.traffic-rate');
  await expect(rate('rulesTable', 0)).toHaveText(L('未统计', 'Not counted'));
  await expect(rate('rulesTable', 0)).toHaveAttribute('title', L(/设置/, /Settings/));
  // A rule served outside the kernel is counted either way.
  await expect(rate('rulesTable', 1)).toHaveText(L('无流量', 'Idle'));
  const throughput = page.locator('.kpi').filter({ visible: true }).first();
  await expect(throughput).toContainText('—');
  await expect(throughput).toContainText(L('未统计', 'Not counted'));

  // An Egress NAT sends out what the LAN uploads, and its strip says so.
  counted = busy = true;
  await page.reload();
  await page.evaluate(() => window.VeerApp.stopPolling());
  await show('egress-nats');
  await expect(rate('egressNATsTable', 0)).toHaveText('3.8 MB/s');
  await expect(throughput).toContainText(/↑ 5\.7 MB\/s\s+↓ 17 MB\/s/);
});

test('a managed network that runs says so, and one that failed too', async ({ page }, testInfo) => {
  await openLists(page, testInfo, 'en-US');
  const networks = listFixtures()['/api/managed-networks']();
  networks[1].ipv4_runtime_status = 'error';
  networks[1].ipv4_runtime_detail = 'dhcpv4: bind: address already in use';
  networks[2].enabled = false;
  await page.route('**/api/managed-networks', (route) => route.fulfill({ json: networks }));
  await showList(page, 'managed-networks');
  const badge = (row) => page.locator('#managedNetworksTable tbody tr').nth(row).locator('.badge').first();
  await expect(badge(0)).toHaveText('Running');
  await expect(badge(1)).toHaveText('Error');
  await expect(badge(2)).toHaveText('Disabled');
});

test('on a phone the badges of a device leave its name, addresses and menu alone', async ({ page }, testInfo) => {
  await openLists(page, testInfo, 'zh-CN');
  for (const locale of ['zh-CN', 'en-US']) {
    await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
    for (const width of [360, 390, 430]) {
      await page.setViewportSize({ width, height: 844 });
      await showList(page, 'devices');
      const touching = await page.locator('#devicesTable tbody tr').evaluateAll((rows) => rows.flatMap((row) => {
        const status = row.querySelector('.device-status').closest('td');
        // The boxes of the text and the buttons of the other cells.
        const others = [...row.cells].filter((cell) => cell !== status && cell.checkVisibility()).flatMap((cell) => {
          const range = document.createRange();
          range.selectNodeContents(cell);
          return [...range.getClientRects()].map((r) => ({ r, text: cell.textContent.trim() }));
        });
        return [...status.querySelectorAll('.badge')].flatMap((badge) => {
          const a = badge.getBoundingClientRect();
          return others.filter(({ r }) => Math.min(a.right, r.right) - Math.max(a.left, r.left) > 1 && Math.min(a.bottom, r.bottom) - Math.max(a.top, r.top) > 1).map((b) => badge.textContent + ' over ' + b.text);
        });
      }));
      expect.soft(touching, locale + ' at ' + width).toEqual([]);
    }
  }
});
