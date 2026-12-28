// Bundled plugin pages with real and extreme data: long names and keys, long
// domains and URLs, full IPv6 prefixes, long node names, public keys and errors,
// many records with many buttons. Each page is checked at desktop width and at
// 375 px for sideways scrolling, cut text and panels that do not fit, and its
// interactions are walked as a person would use them.
const { expect, test } = require('@playwright/test');
const fs = require('node:fs');
const path = require('node:path');
const {
  browserErrors,
  localeOf,
  openPlugin,
  expectNoPageOverflow,
  bundledPluginEntry,
  countPluginFrameRequests,
  pacePluginFrameRequests,
  clickFar
} = require('./fixtures.cjs');

const key32 = (n) => Buffer.alloc(32, n).toString('base64');
const longKey = 'branch-office-shanghai-pudong-datacenter-uplink-primary-0123456789';
// VPN outlet keys are at most 11 characters.
const vpnKey = 'branch_shan';
const longHost = 'very-long-subdomain-name-for-layout-testing.region-1.example-provider-network.com';
const longURL = 'https://' + longHost + '/api/v1/subscriptions/0123456789abcdef0123456789abcdef?token=REDACTED&flag=clash-meta';
const fullV6 = '2001:0db8:85a3:0000:0000:8a2e:0370:7334/128';
const fullV6Prefix = '2001:0db8:85a3:1234:5678:9abc:def0:0000/64';
const longError = 'core exited with status 1: failed to parse configuration at line 4096: proxy "' + longKey + '" references unknown group "' + longKey + '-fallback" and the controller refused the reload request from 127.0.0.1:9090';
const longNode = '🇭🇰 香港 HKG 01 | IPLC 专线 x1.5 倍率 | 超长节点名称用于测试换行与省略效果 Premium-Node-With-A-Very-Long-Name';

test.afterEach(async ({ page }) => {
  expect(browserErrors.get(page) || [], 'browser console and page errors').toEqual([]);
});

// A picture of the full page resizes the page for a moment, and a click into a
// plugin's frame right after it can land beside the frame. Where a click comes
// next, the picture is of the viewport only.

// What a person would see as broken: the page scrolling sideways, an element
// past the page edge, text cut by a hidden overflow, an ellipsis that leaves
// no way to read the whole text, or a bordered disclosure whose text and
// controls touch its border (a host default overriding the plugin's padding).
async function layoutIssues(frame) {
  return frame.locator('body').evaluate(() => {
    const issues = [], root = document.documentElement, width = root.clientWidth;
    if (root.scrollWidth > width + 1) issues.push('page scrolls sideways by ' + (root.scrollWidth - width) + ' px');
    const name = (el) => el.tagName.toLowerCase() + (typeof el.className === 'string' && el.className.trim() ? '.' + el.className.trim().split(/\s+/).join('.') : '') +
      ' "' + (el.textContent || el.value || '').trim().replace(/\s+/g, ' ').slice(0, 40) + '"';
    const scroller = (el) => {
      for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) {
        const style = getComputedStyle(p);
        if (/(auto|scroll|hidden|clip)/.test(style.overflowX)) return p;
      }
      return null;
    };
    document.querySelectorAll('body *').forEach((el) => {
      if (el.closest('.veer-tip-box, script, style, option') || !el.checkVisibility()) return;
      const box = el.getBoundingClientRect();
      if (!box.width || !box.height) return;
      const clip = scroller(el), style = getComputedStyle(el);
      if (!clip) {
        const parent = el.parentElement.getBoundingClientRect();
        if ((box.right > width + 1 || box.left < -1) && parent.right <= width + 1 && parent.left >= -1) issues.push(name(el) + ' passes the page edge (' + Math.round(box.left) + '..' + Math.round(box.right) + ' of ' + width + ')');
      } else if (/(hidden|clip)/.test(getComputedStyle(clip).overflowX) && style.textOverflow !== 'ellipsis' && el.children.length === 0 && (el.textContent || '').trim()) {
        const limit = clip.getBoundingClientRect();
        if (box.right > limit.right + 1) issues.push(name(el) + ' is cut by a hidden overflow');
      }
      if (style.textOverflow === 'ellipsis' && el.scrollWidth > el.clientWidth + 1 && !el.closest('[title]')) issues.push(name(el) + ' ends in an ellipsis without a title');
    });
    // On a wide screen every column of a table is in view.
    document.querySelectorAll('table').forEach((el) => {
      const box = el.parentElement;
      if (el.checkVisibility() && width >= 1100 && box.scrollWidth > box.clientWidth + 1) issues.push('the table ' + name(el.tHead || el) + ' is ' + (box.scrollWidth - box.clientWidth) + ' px wider than its card');
    });
    // A check box looks like the panel's, not like the browser's own blue one,
    // and the dashed box of an empty list keeps its distance from the title.
    document.querySelectorAll('input[type="checkbox"]').forEach((el) => {
      const style = getComputedStyle(el);
      if (el.checkVisibility() && style.appearance !== 'none' && style.accentColor === 'auto') issues.push('the browser draws the check box of ' + name(el.closest('label, td, div') || el));
    });
    document.querySelectorAll('.veer-card p').forEach((el) => {
      if (!el.checkVisibility() || getComputedStyle(el).borderTopStyle !== 'dashed') return;
      const above = Math.max(...[...el.closest('.veer-card').querySelectorAll('h2, h3')].map((title) => title.getBoundingClientRect().bottom).filter((bottom) => bottom <= el.getBoundingClientRect().top + 1));
      if (el.getBoundingClientRect().top - above < 8) issues.push(name(el) + ' touches the title above it');
    });
    // A <details> with a border on both sides keeps its summary text and every
    // visible control at least 8 px from the border; open, its last content
    // also stays 8 px above the bottom border.
    document.querySelectorAll('details').forEach((d) => {
      const style = getComputedStyle(d);
      if (!d.checkVisibility() || !(parseFloat(style.borderLeftWidth) > 0 && parseFloat(style.borderRightWidth) > 0)) return;
      const box = d.getBoundingClientRect(), min = 8, edges = [];
      const range = document.createRange();
      range.selectNodeContents(d.querySelector(':scope > summary'));
      const text = range.getBoundingClientRect();
      if (text.width) edges.push(['summary text', text]);
      d.querySelectorAll(':scope > summary ~ * input, :scope > summary ~ * select, :scope > summary ~ * textarea, :scope > summary ~ * button, :scope > summary ~ * label, :scope > summary ~ * p').forEach((el) => {
        if (el.checkVisibility() && el.getBoundingClientRect().width) edges.push([name(el), el.getBoundingClientRect()]);
      });
      edges.forEach(([what, r]) => {
        const gaps = { left: r.left - box.left - parseFloat(style.borderLeftWidth), right: box.right - r.right - parseFloat(style.borderRightWidth), top: r.top - box.top - parseFloat(style.borderTopWidth) };
        Object.entries(gaps).forEach(([side, gap]) => { if (gap < min - 0.5) issues.push(name(d) + ': ' + what + ' is ' + Math.round(gap) + ' px from its ' + side + ' border'); });
      });
      if (d.open && edges.length > 1) {
        const bottom = Math.max(...edges.map(([, r]) => r.bottom));
        const gap = box.bottom - bottom - parseFloat(style.borderBottomWidth);
        if (gap < min - 0.5) issues.push(name(d) + ': its content is ' + Math.round(gap) + ' px from the bottom border');
      }
    });
    return [...new Set(issues)].slice(0, 30);
  });
}

async function expectCleanLayout(page, frame, label) {
  await page.evaluate(() => document.fonts.ready);
  expect.soft(await layoutIssues(frame), label).toEqual([]);
  if (page.viewportSize().width >= 1200) {
    // The words of the other language are longer or shorter. What is typed stays.
    const html = frame.locator('html'), locale = await html.getAttribute('lang'), other = locale === 'zh-CN' ? 'en-US' : 'zh-CN';
    for (const next of [other, locale]) {
      await page.evaluate((next) => window.VeerApp.setLocale(next), next);
      await expect(html).toHaveAttribute('lang', next);
      if (next === other) expect.soft(await layoutIssues(frame), label + ' in ' + other).toEqual([]);
    }
  }
  expect.soft(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), label + ': dashboard scrolls sideways').toBeLessThanOrEqual(1);
}

// Long descriptions live behind a "?" whose text shows on hover, focus or tap.
async function expectTip(page, frame, tip, text) {
  const phone = page.viewportSize().width < 600;
  // A phone has no pointer that stays where the last click was: after the
  // scroll it could rest on another "?" and show that one's text instead.
  if (phone) await page.mouse.move(0, 0);
  await tip.scrollIntoViewIfNeeded();
  if (phone) await tip.tap(); else await tip.hover();
  const box = frame.locator('#veer-tip-box');
  await expect(box).toBeVisible();
  if (text) await expect(box).toContainText(text);
  const inside = await box.evaluate((el) => {
    const r = el.getBoundingClientRect(), w = document.documentElement.clientWidth;
    return r.left >= 0 && r.right <= w + 1;
  });
  expect(inside, 'tip stays inside the page').toBe(true);
  await tip.press('Escape');
  await expect(box).toBeHidden();
}

// The last row of an exit's facts: its egress target and its last health check,
// in the two columns of the facts above them, each a state and its details.
test('VPN outlet cards line up the egress target and the health check with the facts above', async ({ page }, testInfo) => {
  const zh = localeOf(testInfo) === 'zh-CN', phone = page.viewportSize().width < 600;
  const proxy = (key, slot) => ({ key, revision: 1, enabled: true, data: { driver: 'mihomo', slot, mtu: 1420, upstream_interface: 'eth0', config_secret: 'core_mihomo_' + key, controller: true } });
  const records = { up: proxy('up', 1), failing: proxy('failing', 2), fresh: proxy('fresh', 3), draft: proxy('draft', 4),
    wg: { key: 'wg', revision: 1, enabled: true, data: { driver: 'wireguard', slot: 5, mtu: 1420, addresses: ['10.77.0.1/32'], peers: [{ public_key: key32(2), endpoint: '198.51.100.7:51820', allowed_ips: ['0.0.0.0/0'], keepalive: 25 }] } },
    srv: { key: 'srv', revision: 1, enabled: true, data: { driver: 'wireguard', role: 'server', listen_port: 51820, mtu: 1420, addresses: ['10.66.0.1/24'], endpoint_host: 'vpn.example.com', peers: [] } } };
  const applied = (slot) => ({ phase: 'applied', local_interface: 'veervpn' + slot, profile_revision: 1, wan_addresses: ['198.18.0.' + slot + '/32'], node: { name: 'hk-' + slot, type: 'vless' } });
  const statuses = { up: applied(1), failing: applied(2), fresh: applied(3), wg: { ...applied(5), local_interface: 'veerwg5' }, srv: { phase: 'applied', role: 'server', driver: 'wireguard', interface: 'vwgsrv', listen_port: 51820, profile_revision: 1 } };
  const checked = Date.UTC(2026, 11, 20, 13, 52, 12);
  let health = [
    { key: 'up', settings: { enabled: false }, state: 'healthy', result: { state: 'healthy', latency_ms: 2353, checked_at: checked } },
    { key: 'failing', settings: { enabled: false }, state: 'unhealthy', result: { state: 'unhealthy', reason: 'network', latency_ms: 5000, checked_at: checked, consecutive_failures: 3 } },
    { key: 'fresh', settings: { enabled: false }, state: 'unknown', result: null },
    { key: 'draft', settings: { enabled: false }, state: 'unavailable', result: null },
    { key: 'wg', settings: { enabled: false }, state: 'stale', result: { state: 'healthy', latency_ms: 40, checked_at: checked } }
  ];
  const targets = [{ egress_id: 64001, record_key: 'up', status: 'running', active_flows: 184 }, { egress_id: 64002, record_key: 'failing', status: 'down', active_flows: 0, error: 'interface veervpn2 is down' },
    { egress_id: 64005, record_key: 'wg', status: 'pending', active_flows: 12 }];
  const { frame } = await openPlugin(page, testInfo, 'vpn_core', ({ kind, name, key, payload }) => {
    if (kind === 'resources' && name === 'profiles' && !key) return { records: Object.values(records) };
    if (kind === 'resources' && name === 'status') return { records: Object.keys(statuses).map((k) => ({ key: k, data: statuses[k] })) };
    if (kind !== 'actions') return undefined;
    switch (name) {
      case 'health_status': return { result: { items: health } };
      case 'steering_get': return { result: { plan: { interfaces: [], bypass: [], rules: [], bypass_sets: [] }, exits: [], targets, interfaces: [], missing: [], active: false } };
      case 'inspect': return { result: payload.key === 'srv' ? { role: 'server', phase: 'applied', peers: [] }
        : { phase: 'applied', driver: records[payload.key].data.driver, traffic: { rx_bytes: 3221225472, tx_bytes: 1048576 }, peers: [], process: { state: 'running', pid: 4141, starts: 1, started_at: Date.now() - 60000 } } };
    }
    return undefined;
  }, localeOf(testInfo));
  const card = (name) => frame.locator('.vpn-outlet').filter({ has: frame.getByRole('heading', { name, exact: true }) });
  const target = (name) => card(name).locator('.vpn-state-target'), check = (name) => card(name).locator('.vpn-state-health');
  const time = new Date(checked);
  const clock = await page.evaluate(([at, locale]) => new Date(at).toLocaleTimeString(locale), [time.getTime(), localeOf(testInfo)]);

  // What each cell says.
  await expect(target('up')).toHaveText(zh ? '出口目标运行中184 个活动连接' : 'Egress targetRunning184 active flows');
  await expect(check('up')).toHaveText((zh ? '健康检测链路可用' : 'Health checkLink up') + '2353 ms · ' + clock);
  await expect(target('failing')).toContainText('interface veervpn2 is down');
  await expect(check('failing')).toContainText(zh ? '连续失败 3 次' : '3 consecutive failures');
  // A running exit keeps both cells while there is nothing to show yet.
  await expect(target('fresh')).toHaveText(zh ? '出口目标—' : 'Egress target—');
  await expect(check('fresh')).toHaveText(zh ? '健康检测未检测' : 'Health checkNot checked');
  await expect(check('wg')).toHaveText(zh ? '健康检测需重新检测' : 'Health checkCheck again');
  // An exit that was never applied has neither, and a server has no such facts.
  await expect(target('draft')).toBeHidden();
  await expect(check('draft')).toBeHidden();
  await expect(card('srv').locator('.vpn-state')).toHaveCount(0);

  // Where they are: label over label and value over value, as in the rows above.
  const cells = (name) => card(name).locator('.vpn-metadata > div').evaluateAll((list) => list.map((cell) => {
    const [label, value] = [cell.querySelector('dt'), cell.querySelector('dd')].map((el) => el.getBoundingClientRect());
    const first = (cell.querySelector('dd > *') || cell.querySelector('dd')).getBoundingClientRect();
    return { left: Math.round(label.left), valueLeft: Math.round(first.left), top: Math.round(label.top), middle: Math.round(first.top + first.height / 2), bottom: Math.round(value.bottom) };
  }));
  for (const name of ['up', 'failing', 'fresh', 'wg']) {
    const all = await cells(name);
    expect(all.length, name).toBe(6);
    const [a, b] = all.slice(-2);
    const left = all.filter((_, i) => i % 2 === 0), right = all.filter((_, i) => i % 2 === 1);
    expect(new Set(left.flatMap((c) => [c.left, c.valueLeft])).size, name + ': the left column has one edge').toBe(1);
    expect(new Set(right.flatMap((c) => [c.left, c.valueLeft])).size, name + ': the right column has one edge').toBe(1);
    if (phone) {
      expect(b.left, name).toBe(a.left);
      expect(b.top, name).toBeGreaterThan(a.bottom);
    } else {
      expect(b.top, name + ': labels share a line').toBe(a.top);
      expect(Math.abs(b.middle - a.middle), name + ': states share a line').toBeLessThanOrEqual(1);
    }
  }
  await expectCleanLayout(page, frame, 'outlet states');
  await page.screenshot({ path: testInfo.outputPath('vpn-states-light.png'), fullPage: true });
  await page.evaluate(() => window.VeerApp.setTheme('dark'));
  await expect(frame.locator('html')).toHaveAttribute('data-theme', 'dark');
  await expectCleanLayout(page, frame, 'outlet states, dark');
  await page.screenshot({ path: testInfo.outputPath('vpn-states-dark.png'), fullPage: true });
});

test('VPN page holds many outlets with long names, keys, IPv6 prefixes and errors', async ({ page }, testInfo) => {
  test.setTimeout(120000);
  const records = {
    [vpnKey]: { key: vpnKey, revision: 1, enabled: true, data: { driver: 'wireguard', slot: 1, mtu: 1420, addresses: ['10.77.0.1/32', fullV6],
      peers: [{ public_key: key32(2), endpoint: longHost + ':51820', allowed_ips: ['0.0.0.0/0', '::/0', fullV6Prefix], keepalive: 25 }], remote_routes: [fullV6Prefix] } },
    mihomo_hk: { key: 'mihomo_hk', revision: 1, enabled: true, data: { driver: 'mihomo', slot: 2, mtu: 1420, upstream_interface: 'pppoe-wan-backup-line-02', config_secret: 'core_mihomo_mihomo_hk', controller: true } },
    xray_jp: { key: 'xray_jp', revision: 1, enabled: true, data: { driver: 'xray', slot: 3, mtu: 1420, upstream_interface: 'eth0', config_secret: 'core_xray_xray_jp' } },
    sb_service: { key: 'sb_service', revision: 1, enabled: true, data: { driver: 'sing_box', role: 'service', config_secret: 'core_sing_box_sb_service', controller: false } },
    tun_corp: { key: 'tun_corp', revision: 1, enabled: true, data: { driver: 'tun', slot: 4, mtu: 1400, tun_interface: 'tun-corp-vpn-0123', tun_alias: 'Corporate VPN tunnel to the headquarters datacenter in Frankfurt' } },
    srv: { key: 'srv', revision: 1, enabled: true, data: { driver: 'wireguard', role: 'server', listen_port: 51820, mtu: 1420, addresses: ['10.66.0.1/24', fullV6Prefix], endpoint_host: longHost,
      client_dns: ['10.66.0.1', '2001:4860:4860::8888'], client_allowed_ips: ['0.0.0.0/0', '::/0'], masquerade: true,
      peers: Array.from({ length: 6 }, (_, i) => ({ name: 'phone-of-someone-with-a-long-device-name-' + i, public_key: key32(10 + i), allowed_ips: ['10.66.0.' + (i + 2) + '/32', '2001:db8:66::' + (i + 2) + '/128'], keepalive: 0, key_secret: 'wgc_srv_' + i })) } }
  };
  const statuses = {
    [vpnKey]: { phase: 'applied', local_interface: 'veerwg1', profile_revision: 1, wan_addresses: ['10.77.0.1/32', fullV6] },
    mihomo_hk: { phase: 'error', local_interface: 'veervpn2', profile_revision: 1, controller: true, error: longError, error_code: 'core_start_failed', node: { name: longNode, type: 'vless' } },
    xray_jp: { phase: 'applied', local_interface: 'veervpn3', profile_revision: 0, node: { name: longNode, type: 'trojan' } },
    sb_service: { phase: 'applied', role: 'service', driver: 'sing_box', controller: false, profile_revision: 1 },
    tun_corp: { phase: 'down' },
    srv: { phase: 'applied', role: 'server', driver: 'wireguard', interface: 'vwgsrv', listen_port: 51820, profile_revision: 1 }
  };
  const forms = {
    mihomo_hk: { mode: 'links', driver: 'mihomo', nodes: Array.from({ length: 12 }, (_, i) => ({ name: longNode + ' #' + i, type: i % 2 ? 'trojan' : 'vless' })), selected: 3, via: [], options: { direct_cidrs: [fullV6Prefix], direct_domains: [longHost] },
      inbounds: [{ tag: 'socks-in-' + longKey, type: 'socks', listen: '::', port: 1080, users: [{ name: 'user-with-a-long-name-' + longKey, has_password: true }], udp: true }], overlay_bytes: 120 },
    xray_jp: { mode: 'native', driver: 'xray', nodes: [], selected: 0, via: [], options: {}, inbounds: [], overlay_bytes: 0 }
  };
  const groups = [{ name: 'PROXY-' + longKey, type: 'Selector', now: longNode + ' #1', all: Array.from({ length: 10 }, (_, i) => longNode + ' #' + i) },
    { name: 'AUTO', type: 'URLTest', now: longNode + ' #2', all: [longNode + ' #2', longNode + ' #3'] }];
  const connections = Array.from({ length: 6 }, (_, i) => ({ id: 'c' + i, upload: 1e6 * i, download: 3e7 * i, chains: [longNode + ' #1', 'PROXY-' + longKey],
    metadata: { network: i % 2 ? 'udp' : 'tcp', sourceIP: '2001:db8:85a3::8a2e:370:' + (7334 + i), sourcePort: '50000', host: longHost, destinationPort: '443' } }));
  const subs = [{ key: 'airport-' + longKey, name: 'Airport subscription with a long display name ' + longKey, url: longURL, format: 'clash', node_count: 128,
    userinfo: { upload: 5e9, download: 9.5e10, total: 2e11, expire: 1893456000 }, last_error: longError,
    nodes: Array.from({ length: 8 }, (_, i) => ({ name: longNode + ' #' + i, protocol: 'vless', server: longHost, port: 443, compatible_drivers: ['mihomo', 'sing_box', 'xray'] })) }];
  const plan = { interfaces: ['br-lan', 'br-guest-network-0'], bypass: [fullV6Prefix, '192.168.0.0/16'], rules: Array.from({ length: 4 }, (_, i) => ({ id: 'r' + i, group: i + 1, match: ['mac', 'src', 'iface', 'mac'][i],
    value: ['aa:bb:cc:dd:ee:0' + i, fullV6Prefix, 'br-guest-network-0', 'aa:bb:cc:dd:ee:ff'][i], action: i === 3 ? 'direct' : 'exit', exit: 'mihomo_hk', ipv6: 'block', enabled: true, remark: 'Remark for a device with a long description ' + longKey })),
    bypass_sets: [{ file: 'geoip-cn-with-a-long-name-' + 'a'.repeat(30) + '.mrs' }, { file: 'GeoIP.dat', value: 'cn' }] };
  const direct = { v4: 65000, v6: 32000, max_v4: 65536, max_v6: 32768, max_sets: 16, sets: [{ ...plan.bypass_sets[0], v4: 8765, v6: 4321, skipped: 123456 }, { ...plan.bypass_sets[1], v4: 0, v6: 0, skipped: 0, error: '[steer_set_too_large] GeoIP.dat does not fit: ' + longError }] };
  const exitsView = Object.keys(records).filter((k) => records[k].data.role !== 'server' && records[k].data.role !== 'service').map((k, i) => ({ key: k, egress_id: 64001 + i, interface: statuses[k].local_interface || 'veerwg' + (i + 1) }));
  const targets = exitsView.map((e) => ({ egress_id: e.egress_id, record_key: e.key, out_interface: e.interface, status: 'running', bytes_in: 123456789012, bytes_out: 98765432101, active_flows: 1234 }));
  const { frame, header } = await openPlugin(page, testInfo, 'vpn_core', ({ kind, name, key, payload, method }) => {
    if (kind === 'resources' && name === 'profiles' && !key) return { records: Object.values(records) };
    if (kind === 'resources' && name === 'status') return { records: Object.keys(statuses).map((k) => ({ key: k, data: statuses[k] })) };
    if (kind === 'resources' && name === 'profiles' && key) {
      if (method === 'PUT') records[key] = { key, revision: (records[key]?.revision || 0) + 1, enabled: true, data: payload || {} };
      return records[key];
    }
    // The manifest's rule-set area: the editor reads it for rule-set routing.
    if (kind === 'files' && name === 'rulesets' && !key) return { area: 'rulesets', max_files: 128, bytes: 0, files: [] };
    if (kind !== 'actions') return undefined;
    switch (name) {
      case 'health_status': return { result: { items: [{ key: vpnKey, settings: { enabled: true }, state: 'unhealthy', result: { reason: 'http_status', status_code: 503, message: longError, latency_ms: 1234, checked_at: Date.now(), consecutive_failures: 12 } }] } };
      case 'upstream_interfaces': return { result: { items: [{ name: 'pppoe-wan-backup-line-02', kind: 'ppp', up: true, addresses: ['100.64.12.34/32', fullV6] }, { name: 'eth0', kind: 'ether', up: true, addresses: ['192.0.2.9/24'] }] } };
      case 'core_status': return { result: { driver: payload && payload.driver || 'mihomo', version: 'v1.19.33-alpha-' + 'abcdef0123456789'.repeat(2), previous: 'v1.19.32', versions: [{ version: 'v1.19.33-alpha-' + 'abcdef0123456789'.repeat(2) }, { version: 'v1.19.32' }], installed: true } };
      case 'core_form': return { result: forms[payload.key] || { mode: 'empty' } };
      case 'inspect':
        if (payload.key === 'srv') return { result: { role: 'server', driver: 'wireguard', interface: 'vwgsrv', listen_port: 51820, addresses: records.srv.data.addresses, masquerade: true, endpoint_host: longHost, phase: 'applied', public_key: key32(7),
          traffic: { rx_bytes: 4096e6, tx_bytes: 8192e6 }, peers: records.srv.data.peers.map((p) => ({ ...p, endpoint: '[2001:db8:85a3::8a2e:370:7334]:40000', latest_handshake: Math.floor(Date.now() / 1000) - 20, rx_bytes: 1024e6, tx_bytes: 2048e6, has_key: true })) } };
        return { result: { phase: 'applied', driver: records[payload.key].data.driver, interface: 'veertun1', local_interface: statuses[payload.key].local_interface, handoff_mode: 'direct', dataplane: 'bpf', boundary_gso: true, node: { name: longNode, type: 'vless' },
          process: { state: 'running', pid: 4141, starts: 3, started_at: Date.now() - 60000, last_error: longError },
          peers: [{ public_key: key32(2), endpoint: longHost + ':51820', latest_handshake: Math.floor(Date.now() / 1000) - 5, rx_bytes: 1e9, tx_bytes: 2e9, allowed_ips: ['0.0.0.0/0', '::/0', fullV6Prefix] }] } };
      case 'core_logs': return { result: { stdout: Array.from({ length: 40 }, (_, i) => '2026-12-15T10:00:' + String(i).padStart(2, '0') + 'Z info [TCP] ' + longHost + ':443 --> ' + longNode + ' using ' + longKey).join('\n'), stderr: longError, cursor: 'c1' } };
      case 'core_api': {
        const route = payload.path.join('/');
        if (route === 'version') return { result: { status: 200, data: { version: 'v1.19.33', meta: true }, truncated: false } };
        if (route === 'group') return { result: { status: 200, data: { proxies: groups }, truncated: false } };
        if (route === 'connections') return { result: { status: 200, data: { downloadTotal: 104857600000, uploadTotal: 2048000000, connections }, truncated: false } };
        if (route === 'rules') return { result: { status: 200, data: { rules: [{ type: 'DOMAIN-SUFFIX', payload: longHost, proxy: 'PROXY-' + longKey }] }, truncated: false } };
        return { result: { status: 200, data: { delay: 87 }, truncated: false } };
      }
      case 'sub_list': return { result: { items: subs } };
      case 'steering_get': return { result: { plan, exits: exitsView, targets, interfaces: [{ name: 'br-lan', kind: 'bridge', up: true }, { name: 'br-guest-network-0', kind: 'bridge', up: true }, { name: 'eth1', kind: 'ether', up: false }], missing: ['lan9-removed-port'], active: true, steer_interfaces: plan.interfaces, direct } };
      case 'steering_stats': return { result: { flow_cache: 'new_flows', rules: [], targets, at: Date.now() } };
      case 'health_check': case 'apply': case 'teardown': return { status: 'completed' };
    }
    return undefined;
  });
  await countPluginFrameRequests(page);
  await expect(frame.locator('.vpn-outlet')).toHaveCount(6);
  await expectCleanLayout(page, frame, 'outlet cards');
  await page.screenshot({ path: testInfo.outputPath('vpn-outlets.png'), fullPage: true });
  const card = (name) => frame.locator('.vpn-outlet').filter({ has: frame.getByRole('heading', { name, exact: true }) });
  const panels = frame.locator('.vpn-editor:visible, .vpn-details:visible, .vpn-api:visible');
  // The gap between a panel and the bottom of the row of the card that opened it.
  const gapBelow = (selector, name) => frame.locator('.vpn-list').evaluate((list, [selector, name]) => {
    const panel = list.querySelector(selector), cards = [...list.querySelectorAll(':scope > .vpn-outlet')];
    const opener = cards.find((el) => el.dataset.key === name), row = cards.filter((el) => el.offsetTop === opener.offsetTop);
    return Math.round(panel.getBoundingClientRect().top - Math.max(...row.map((el) => el.getBoundingClientRect().bottom)));
  }, [selector, name]);
  // One panel at a time, right under the row of the card that opened it, with the usual gap.
  const clients = card('srv').getByRole('button', { name: /^(Clients|客户端)$/ });
  await clients.click();
  await expect(frame.locator('.vpn-details')).toBeVisible();
  await expect(clients).toHaveAttribute('aria-expanded', 'true');
  expect(await gapBelow('.vpn-details', 'srv')).toBe(16);
  await expect(frame.locator('.vpn-details')).toBeInViewport();
  await expectCleanLayout(page, frame, 'server clients');
  await pacePluginFrameRequests(page);
  const details = card(vpnKey).getByRole('button', { name: /^(Details|详情)$/ });
  await details.click();
  await expect(panels).toHaveCount(1);
  await expect(clients).toHaveAttribute('aria-expanded', 'false');
  expect(await gapBelow('.vpn-details', vpnKey)).toBe(16);
  await expect(frame.locator('.vpn-outlet[data-open]')).toHaveCount(1);
  await expectCleanLayout(page, frame, 'runtime details');
  await page.screenshot({ path: testInfo.outputPath('vpn-details.png') });
  // The same button closes it again.
  await details.click();
  await expect(panels).toHaveCount(0);
  await expect(frame.locator('.vpn-outlet[data-open]')).toHaveCount(0);
  await pacePluginFrameRequests(page);
  await card('mihomo_hk').getByRole('button', { name: /^(Edit|编辑)$/ }).click();
  await expect(frame.locator('.vpn-editor')).toBeVisible();
  await expect(panels).toHaveCount(1);
  expect(await gapBelow('.vpn-editor', 'mihomo_hk')).toBe(16);
  await expect(frame.locator('.vpn-editor')).toBeInViewport();
  // Help is behind the "?" of each field and section, and its text stays inside the page.
  await expect(frame.locator('.vpn-editor .vpn-field-help:visible')).toHaveCount(0);
  await expectTip(page, frame, frame.locator('.vpn-editor .veer-field .veer-tip').first());
  await expectTip(page, frame, frame.locator('.vpn-editor .vpn-title-row .veer-tip').first());
  await expectCleanLayout(page, frame, 'editor');
  // Both disclosures open: the bordered routing box keeps its own padding
  // (the host's details defaults do not override it) and nothing in it
  // touches the border.
  const disclosures = frame.locator('.vpn-editor details.vpn-advanced:visible > summary');
  await expect(disclosures).toHaveCount(2);
  for (const i of [0, 1]) await disclosures.nth(i).click();
  const routing = frame.locator('.vpn-editor details.vpn-proxy-advanced');
  await expect(routing.locator(':scope > summary')).toContainText(/Routing and advanced settings|分流与高级配置/);
  await expect(routing).toHaveAttribute('open', '');
  expect(await routing.evaluate((d) => { const s = getComputedStyle(d); return [s.paddingTop, s.paddingRight, s.paddingBottom, s.paddingLeft]; })).toEqual(['2px', '16px', '16px', '16px']);
  await expectCleanLayout(page, frame, 'editor with its disclosures open');
  await page.screenshot({ path: testInfo.outputPath('vpn-editor-advanced.png'), fullPage: true });
  await page.screenshot({ path: testInfo.outputPath('vpn-editor.png'), fullPage: true });
  await pacePluginFrameRequests(page);
  await frame.getByRole('tab', { name: /^(Subscriptions|订阅)$/ }).click();
  await expect(frame.locator('.vpn-sub-card:visible')).toHaveCount(1);
  await frame.locator('.vpn-sub-card:visible').getByRole('button', { name: /^(Nodes|节点列表)$/ }).click();
  await expectCleanLayout(page, frame, 'subscriptions');
  await page.screenshot({ path: testInfo.outputPath('vpn-subscriptions.png'), fullPage: true });
  await pacePluginFrameRequests(page);
  await frame.getByRole('tab', { name: /^(Steering|分流)$/ }).click();
  await expect(frame.locator('.vpn-steer-rule:not(.vpn-steer-set)')).toHaveCount(4);
  await expect(frame.locator('.vpn-steer-set')).toHaveCount(2);
  await expectCleanLayout(page, frame, 'steering');
  await page.screenshot({ path: testInfo.outputPath('vpn-steering.png'), fullPage: true });
  await pacePluginFrameRequests(page);
  await frame.getByRole('tab', { name: /^(Cores|核心管理)$/ }).click();
  await expectCleanLayout(page, frame, 'cores');
  await page.screenshot({ path: testInfo.outputPath('vpn-cores.png'), fullPage: true });
  void header;
});

test('VPN editor switches between outlets, drivers and roles without leftovers or needless questions', async ({ page }, testInfo) => {
  test.setTimeout(120000);
  const records = {
    wg_exit: { key: 'wg_exit', revision: 1, enabled: true, data: { driver: 'wireguard', slot: 1, mtu: 1420, addresses: ['10.77.0.1/32', fullV6], peers: [{ public_key: key32(2), endpoint: '[2001:db8::2]:51820', allowed_ips: ['0.0.0.0/0'], keepalive: 25 }] } },
    hk: { key: 'hk', revision: 1, enabled: true, data: { driver: 'mihomo', slot: 2, mtu: 1420, upstream_interface: 'ppp0', config_secret: 'core_mihomo_hk', controller: true } },
    jp: { key: 'jp', revision: 1, enabled: true, data: { driver: 'xray', slot: 3, mtu: 1400, upstream_interface: 'eth0', config_secret: 'core_xray_jp' } },
    svc: { key: 'svc', revision: 1, enabled: true, data: { driver: 'sing_box', role: 'service', config_secret: 'core_sing_box_svc', controller: false } },
    corp: { key: 'corp', revision: 1, enabled: true, data: { driver: 'tun', slot: 4, mtu: 1400, tun_interface: 'tun7', tun_alias: 'corp vpn' } },
    srv: { key: 'srv', revision: 1, enabled: true, data: { driver: 'wireguard', role: 'server', listen_port: 51999, mtu: 1420, addresses: ['10.66.0.1/24'], endpoint_host: 'vpn.example.com', client_dns: [], client_allowed_ips: ['0.0.0.0/0'], masquerade: false, peers: [] } }
  };
  const statuses = { wg_exit: { phase: 'down' }, hk: { phase: 'down' }, jp: { phase: 'applied', local_interface: 'veervpn3', profile_revision: 1 }, svc: { phase: 'down' }, corp: { phase: 'down' }, srv: { phase: 'down' } };
  const forms = {
    hk: { mode: 'links', driver: 'mihomo', nodes: [{ name: 'hk-1', type: 'ss' }, { name: 'hk-2', type: 'trojan' }], selected: 1, via: [], options: { direct_cidrs: ['10.0.0.0/8'] },
      inbounds: [{ tag: 'socks-in', type: 'socks', listen: '192.168.1.1', port: 1080, users: [], udp: true }], overlay_bytes: 0 },
    jp: { mode: 'native', driver: 'xray', nodes: [], selected: 0, via: [], options: {}, inbounds: [], overlay_bytes: 0 },
    svc: { mode: 'links', driver: 'sing_box', nodes: [], selected: 0, via: [], options: {}, inbounds: [{ tag: 'mixed-in', type: 'mixed', listen: '127.0.0.1', port: 7890, users: [], udp: true }], overlay_bytes: 0 }
  };
  const { frame, header } = await openPlugin(page, testInfo, 'vpn_core', ({ kind, name, key, payload }) => {
    if (kind === 'resources' && name === 'profiles') return key ? records[key] : { records: Object.values(records) };
    if (kind === 'resources' && name === 'status') return { records: Object.keys(statuses).map((k) => ({ key: k, data: statuses[k] })) };
    // The manifest's rule-set area: the editor reads it for rule-set routing.
    if (kind === 'files' && name === 'rulesets' && !key) return { area: 'rulesets', max_files: 128, bytes: 0, files: [] };
    if (kind !== 'actions') return undefined;
    if (name === 'core_form') return { result: forms[payload.key] || { mode: 'empty' } };
    if (name === 'health_status') return { result: { items: [] } };
    if (name === 'upstream_interfaces') return { result: { items: [{ name: 'eth0', kind: 'ether', up: true, addresses: ['192.0.2.9/24'] }] } };
    if (name === 'inspect') return { result: { key: payload.key, phase: 'applied', interface: 'veervpn3' } };
    if (name === 'steering_get') return { result: { plan: { interfaces: [], bypass: [], rules: [] }, exits: [], targets: [], interfaces: [], missing: [], active: false, steer_interfaces: [] } };
    return undefined;
  }, 'en-US');
  const card = (name) => frame.locator('.vpn-outlet').filter({ has: frame.getByRole('heading', { name, exact: true }) });
  const editor = frame.locator('.vpn-editor');
  const title = editor.locator('h2').first();
  const nodes = frame.getByLabel('Node', { exact: true });
  let confirms = 0;
  page.on('dialog', () => {});
  const countConfirm = () => page.locator('#confirmMessage').isVisible().then((shown) => { if (shown) confirms++; return shown; });

  await clickFar(card('hk').getByRole('button', { name: 'Edit', exact: true }));
  await expect(title).toHaveText('Edit outlet · hk');
  await expect(nodes.locator('option')).toHaveCount(2);
  await expect(nodes).toHaveValue('1');
  await expect(editor.locator('.vpn-inbound')).toHaveCount(1);
  // Another outlet replaces the form: no node, listener or field of the previous one is left.
  await clickFar(card('jp').getByRole('button', { name: 'Edit', exact: true }));
  expect(await countConfirm()).toBe(false);
  await expect(title).toHaveText('Edit outlet · jp');
  await expect(editor.locator('.vpn-inbound')).toHaveCount(0);
  await expect(frame.getByLabel('Core configuration', { exact: true })).toHaveValue('native');
  await expect(frame.getByLabel('Outbound interface', { exact: true })).toHaveValue('eth0');
  // jp is running: its type and role stay, and the editor says why.
  await expect(editor.getByRole('button', { name: 'Mihomo', exact: true })).toBeDisabled();
  await expect(editor.getByRole('button', { name: 'Service only', exact: true })).toBeDisabled();
  await expect(editor.locator('.vpn-type-lock')).toBeVisible();
  // An unsaved change asks before another outlet is opened; Stay keeps it.
  await frame.getByLabel('Outbound interface', { exact: true }).fill('eth9');
  await clickFar(card('srv').getByRole('button', { name: 'Edit', exact: true }));
  await expect(page.locator('#confirmMessage')).toBeVisible();
  await page.locator('#confirmCancelBtn').click();
  await expect(title).toHaveText('Edit outlet · jp');
  await expect(frame.getByLabel('Outbound interface', { exact: true })).toHaveValue('eth9');
  await clickFar(card('srv').getByRole('button', { name: 'Edit', exact: true }));
  await page.locator('#confirmSubmitBtn').click();
  await expect(title).toHaveText('Edit outlet · srv');
  await expect(frame.getByLabel('Listen port (UDP)', { exact: true })).toHaveValue('51999');
  await expect(frame.getByLabel('Address for clients', { exact: true })).toHaveValue('vpn.example.com');
  await expect(editor.locator('.vpn-type-lock')).toBeHidden();
  await clickFar(card('wg_exit').getByRole('button', { name: 'Edit', exact: true }));
  await expect(title).toHaveText('Edit outlet · wg_exit');
  await expect(frame.getByLabel('Local WireGuard address', { exact: true })).toHaveValue('10.77.0.1/32, ' + fullV6);
  await expect(frame.getByLabel('Peer endpoint').first()).toHaveValue('[2001:db8::2]:51820');
  await clickFar(card('svc').getByRole('button', { name: 'Edit', exact: true }));
  await expect(title).toHaveText('Edit outlet · svc');
  await expect(editor.getByRole('button', { name: 'Service only', exact: true })).toHaveAttribute('aria-pressed', 'true');
  await expect(editor.locator('.vpn-inbound')).toHaveCount(1);
  await expect(frame.getByLabel('Local WireGuard address', { exact: true })).toHaveCount(0);
  await clickFar(card('corp').getByRole('button', { name: 'Edit', exact: true }));
  await expect(frame.getByLabel('TUN interface', { exact: true })).toHaveValue('tun7');

  // A new outlet starts from the defaults; trying types and roles asks nothing until something is typed.
  await header.getByRole('button', { name: 'New outlet', exact: true }).click();
  await expect(title).toHaveText('New outlet');
  await expect(frame.getByLabel('Local WireGuard address', { exact: true })).toHaveValue('');
  await expect(frame.getByLabel('Peer endpoint')).toHaveCount(1);
  await expect(frame.getByLabel('Peer endpoint')).toHaveValue('');
  // The new outlet's editor comes first, above the cards.
  expect(await frame.locator('.vpn-list').evaluate((list) => list.firstElementChild.classList.contains('vpn-editor'))).toBe(true);
  for (const [type, heading] of [['Mihomo', 'Mihomo proxy outlet'], ['sing-box', 'sing-box proxy outlet'], ['Xray', 'Xray proxy outlet'], ['External TUN', 'Attach an existing TUN'], ['WireGuard', 'WireGuard connection']]) {
    await editor.getByRole('button', { name: type, exact: true }).click();
    await expect(editor.locator('.vpn-title-row h3').first()).toHaveText(heading);
    await expect(page.locator('#confirmMessage')).toBeHidden();
  }
  await editor.getByRole('button', { name: 'WireGuard server', exact: true }).click();
  await expect(frame.getByLabel('Listen port (UDP)', { exact: true })).toHaveValue('51820');
  await editor.getByRole('button', { name: 'Exit', exact: true }).click();
  await expect(frame.getByLabel('Peer endpoint')).toHaveCount(1);
  await editor.getByRole('button', { name: 'sing-box', exact: true }).click();
  await editor.getByRole('button', { name: 'Service only', exact: true }).click();
  await expect(editor.locator('.vpn-title-row h3').first()).toHaveText('sing-box service');
  await expect(page.locator('#confirmMessage')).toBeHidden();
  // Typed data is not dropped silently: switching the type now asks first.
  await editor.getByRole('button', { name: 'WireGuard', exact: true }).click();
  await frame.getByLabel('Local WireGuard address', { exact: true }).fill('10.88.0.1/32');
  await editor.getByRole('button', { name: 'Mihomo', exact: true }).click();
  await expect(page.locator('#confirmMessage')).toBeVisible();
  await page.locator('#confirmSubmitBtn').click();
  await expect(editor.locator('.vpn-title-row h3').first()).toHaveText('Mihomo proxy outlet');
  await editor.getByRole('button', { name: 'WireGuard', exact: true }).click();
  await expect(frame.getByLabel('Local WireGuard address', { exact: true })).toHaveValue('');
  await expectCleanLayout(page, frame, 'new outlet editor');
  await page.screenshot({ path: testInfo.outputPath('vpn-new-outlet.png'), fullPage: true });
});

// With strategy groups the generated configuration starts from the primary
// group and ignores the single node and its chain: the editor names the group
// instead of offering a node that saving would not use, and the picker comes
// back once the groups are gone (the subscription's group preset set to a
// single node).
test('VPN editor names the strategy group in place of the node picker and brings the picker back without groups', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const records = {
    hk: { key: 'hk', revision: 1, enabled: true, data: { driver: 'mihomo', slot: 2, mtu: 1420, upstream_interface: 'eth0', config_secret: 'core_mihomo_hk', controller: true } },
    sb: { key: 'sb', revision: 1, enabled: true, data: { driver: 'sing_box', slot: 3, mtu: 1420, upstream_interface: 'eth0', config_secret: 'core_sing_box_sb', controller: true } }
  };
  const statuses = { hk: { phase: 'down' }, sb: { phase: 'down' } };
  const nodes = [{ name: 'JP1 Landing', type: 'ss' }, { name: 'JP2 Relay', type: 'trojan' }, { name: longNode, type: 'vless' }];
  const groups = [{ name: 'Proxy', type: 'select', nodes: ['Auto', '*'] }, { name: 'Auto', type: 'url-test', nodes: ['*'] }];
  const forms = {
    hk: { mode: 'links', driver: 'mihomo', nodes, selected: 0, via: [1], options: {}, inbounds: [], overlay_bytes: 0, groups },
    sb: { mode: 'links', driver: 'sing_box', nodes, selected: 0, via: [], options: {}, inbounds: [], overlay_bytes: 0, groups: [groups[0]] }
  };
  const saved = [];
  const { frame } = await openPlugin(page, testInfo, 'vpn_core', ({ kind, name, key, payload, method }) => {
    if (kind === 'resources' && name === 'profiles' && !key) return { records: Object.values(records) };
    if (kind === 'resources' && name === 'profiles') {
      if (method === 'PUT') records[key] = { key, revision: records[key].revision + 1, enabled: true, data: payload || {} };
      return records[key];
    }
    if (kind === 'resources' && name === 'status') return { records: Object.keys(statuses).map((k) => ({ key: k, data: statuses[k] })) };
    if (kind === 'files' && name === 'rulesets' && !key) return { area: 'rulesets', max_files: 128, bytes: 0, files: [] };
    if (kind !== 'actions') return undefined;
    if (name === 'core_form') return { result: forms[payload.key] || { mode: 'empty' } };
    if (name === 'set_core_config') { saved.push(payload); return { result: {} }; }
    if (name === 'inspect') return { result: { key: payload.key, phase: 'down' } };
    if (name === 'health_status') return { result: { items: [] } };
    if (name === 'upstream_interfaces') return { result: { items: [{ name: 'eth0', kind: 'ether', up: true, addresses: ['192.0.2.9/24'] }] } };
    if (name === 'steering_get') return { result: { plan: { interfaces: [], bypass: [], rules: [] }, exits: [], targets: [], interfaces: [], missing: [], active: false, steer_interfaces: [] } };
    return undefined;
  }, localeOf(testInfo));
  const zh = localeOf(testInfo) === 'zh-CN';
  const card = (name) => frame.locator('.vpn-outlet').filter({ has: frame.getByRole('heading', { name, exact: true }) });
  const edit = (name) => clickFar(card(name).getByRole('button', { name: zh ? '编辑' : 'Edit', exact: true }));
  const editor = frame.locator('.vpn-editor');
  const picker = frame.getByLabel(zh ? '使用节点' : 'Node', { exact: true });
  const firstHop = frame.getByLabel(zh ? '链式代理：第一跳' : 'Proxy chain: first hop', { exact: true });
  const note = editor.locator('.vpn-group-mode');

  await edit('hk');
  await expect(editor.locator('h2').first()).toHaveText(zh ? '编辑出口 · hk' : 'Edit outlet · hk');
  await expect(note).toBeVisible();
  await expect(note).toHaveAttribute('role', 'note');
  await expect(note.locator('.vpn-group-mode-title')).toHaveText(zh ? '节点由主策略组「Proxy」选择（共 2 个策略组）' : 'The primary strategy group “Proxy” picks the node (2 groups)');
  await expect(note).toContainText(zh ? '控制 API' : 'Control API');
  await expect(picker).toHaveCount(0);
  await expect(firstHop).toHaveCount(0);
  await expect(editor.locator('.vpn-via')).toHaveCount(0);
  await expect(editor).not.toContainText('JP1 Landing · ss');
  await expectCleanLayout(page, frame, 'editor with strategy groups');
  await page.screenshot({ path: testInfo.outputPath('vpn-editor-groups.png') });
  // One group: no count.
  await edit('sb');
  await expect(note.locator('.vpn-group-mode-title')).toHaveText(zh ? '节点由策略组「Proxy」选择' : 'The strategy group “Proxy” picks the node');
  await expect(picker).toHaveCount(0);

  // The groups are cleared elsewhere; the next edit offers the node and its chain again.
  forms.hk = { ...forms.hk, groups: [] };
  await edit('hk');
  await expect(editor.locator('h2').first()).toHaveText(zh ? '编辑出口 · hk' : 'Edit outlet · hk');
  await expect(note).toHaveCount(0);
  await expect(picker.locator('option')).toHaveCount(3);
  await expect(picker).toHaveValue('0');
  await expect(firstHop).toHaveValue('1');
  await expectCleanLayout(page, frame, 'editor without strategy groups');
});

test('QoS page keeps many long lines, LANs and shapers readable and guards unsaved edits', async ({ page }, testInfo) => {
  test.setTimeout(120000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const wanKeys = ['pppoe_branch_office_shanghai_pudong_primary', 'dhcp_backup_line_02', 'cellular_5g_modem_wwan0_failover_line', 'wan4', 'wan5', 'wan6'];
  const wanStatus = wanKeys.map((key, i) => ({ key, enabled: true, data: { usable: i % 3 !== 2, real_interface: 'enp3s0f' + i + 'np1', driver: i ? 'dhcp' : 'pppoe' } }));
  const lanKeys = ['lan', 'guest_wireless_network_for_visitors_floor_12', 'iot_devices_cameras_and_sensors', 'office'];
  const lanStatus = lanKeys.map((key, i) => ({ key, enabled: true, data: { phase: 'applied', bridge: ['br-lan', 'br-guest-wifi12', 'br-iot-cameras', 'br-office'][i] } }));
  const settings = { key: 'default', enabled: true, data: { enabled: true, lan_shares: { lan: 40, office: 20 }, lines: [
    ...wanKeys.slice(0, 5).map((wan, i) => ({ wan, interface: null, upload_kbps: 19000 + i, download_kbps: 950000, link: ['pppoe', 'auto', 'docsis', 'vdsl2-pppoe', 'custom'][i], overhead: i === 4 ? 44 : null, mpu: i === 4 ? 84 : null, link_layer: i === 4 ? 'ptm' : null, ack_filter: 'auto' })),
    { wan: null, interface: 'enp3s0f1np1.40', upload_kbps: 8000, download_kbps: 0, link: 'ethernet', overhead: null, mpu: null, link_layer: null, ack_filter: 'on' }
  ] } };
  const status = { enabled: true, warnings: [{ code: 'xdp_engine', message: 'xdp' }, { code: 'remove_failed', message: longError }],
    interfaces: [
      ...wanKeys.slice(0, 5).map((line, i) => ({ interface: 'enp3s0f' + i + 'np1', role: 'upload', line, lines: [line, longKey], state: ['active', 'waiting', 'error', 'active', 'unsupported'][i], bandwidth_kbps: 19000 + i, link: 'pppoe', message: i === 2 ? longError : '' })),
      ...lanStatus.map((lan, i) => ({ interface: lan.data.bridge, role: 'download', lan: lan.key, state: i === 1 ? 'conflict' : 'active', bandwidth_kbps: 237500, link: 'pppoe', message: i === 1 ? 'net.qdisc.replace: ' + lan.data.bridge + ' has a root qdisc fq_codel 8001: that this plugin did not set; refusing to replace it' : '' }))
    ] };
  let reading = 0;
  const stats = () => {
    reading += 1;
    const tins = [1, 2, 3, 4].map((n) => ({ avg_delay_us: 1200 * n, peak_delay_us: 45000 * n, ecn_marked_packets: n * reading }));
    const item = (name, bytes) => ({ interface: name, kind: 'cake', handle: '8001:', options: {}, stats: { bytes: bytes * reading, packets: 100 * reading, drops: 7 * reading, backlog_bytes: 1234567, cake: { tins } } });
    return { status, interfaces: status.interfaces.map((entry, i) => item(entry.interface, 12500000 * (i + 1))), sampled_at_ms: 1765600000000 + 2000 * reading };
  };
  const writes = [];
  const { frame, header } = await openPlugin(page, testInfo, 'qos', ({ plugin, method, kind, name, body }) => {
    if (plugin === 'wan_core') return { records: wanStatus };
    if (plugin === 'lan_core') return { records: lanStatus };
    if (kind === 'actions' && name === 'stats') return { result: stats(), status: 'completed' };
    if (kind === 'resources' && name === 'settings' && method === 'GET') return { records: [settings] };
    if (kind === 'resources' && name === 'settings') { writes.push(body); settings.data = body.data; return settings; }
    return undefined;
  }, locale, ['wan_core', 'lan_core']);
  const lines = frame.locator('.qos-line');
  await expect(lines).toHaveCount(7);
  await expect(frame.locator('.qos-shares input')).toHaveCount(4);
  await expect(frame.locator('table').first().locator('tbody tr')).toHaveCount(9);
  await expect(frame.locator('main > .veer-stack > .veer-grid')).toContainText('Mbit/s', { timeout: 10000 });
  await expectCleanLayout(page, frame, 'qos with data');
  await page.screenshot({ path: testInfo.outputPath('qos-full.png'), fullPage: true });

  // The settings card has room between its parts, and its help is behind the "?" beside each title and field.
  const gaps = await frame.locator('.qos-line').last().evaluate((line) => {
    const card = line.closest('.veer-card'), parts = [...card.children].filter((el) => el.checkVisibility());
    return parts.slice(1).map((el, i) => Math.round(el.getBoundingClientRect().top - parts[i].getBoundingClientRect().bottom));
  });
  expect(Math.min(...gaps), 'gaps between the parts of the settings card: ' + gaps).toBeGreaterThanOrEqual(12);
  await expect(frame.locator('.qos-hints')).toHaveCount(0);
  await expectTip(page, frame, frame.locator('.veer-context .veer-tip'), text('物理口', 'physical interface'));
  await expectTip(page, frame, frame.locator('.qos-title-row').filter({ has: frame.locator('h3', { hasText: text('线路', 'Lines') }) }).locator('.veer-tip'), '90%');
  await expectTip(page, frame, lines.first().locator('.qos-label .veer-tip'), text('LAN 网桥', 'LAN bridge'));
  // The download field is named by its label alone, not by its help.
  await expect(lines.first().getByLabel(text('下行（Mbit/s）', 'Download (Mbit/s)'), { exact: true })).toHaveValue('950');
  await lines.first().locator('summary').click();
  await expect(lines.first().getByLabel(text('链路层', 'Link Layer'), { exact: true }).locator('option')).toHaveText(text(['按线路类型', '无', 'ATM', 'PTM'], ['From the line type', 'None', 'ATM', 'PTM']));

  // A new line comes into view with its interface field focused, and the page says there are unsaved changes.
  await frame.getByRole('button', { name: text('添加接口线路', 'Add Interface Line') }).click();
  await expect(lines).toHaveCount(8);
  await expect(lines.last()).toBeInViewport();
  await expect(lines.last().getByLabel(text('出口接口', 'Egress Interface'))).toBeFocused();
  await expect(frame.locator('.veer-context')).toContainText(text('有未保存的更改', 'Unsaved changes'));
  // Reload asks before it drops them; Cancel keeps them.
  const reload = frame.getByRole('button', { name: text('重新加载', 'Reload') });
  await reload.click();
  await expect(page.locator('#confirmMessage')).toBeVisible();
  await page.locator('#confirmCancelBtn').click();
  await expect(lines).toHaveCount(8);
  await reload.click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(lines).toHaveCount(7);
  await expect(frame.locator('.veer-context')).not.toContainText(text('有未保存的更改', 'Unsaved changes'));
  // Saving clears the unsaved state too.
  await lines.nth(5).getByLabel(text('上行（Mbit/s）', 'Upload (Mbit/s)'), { exact: true }).fill('9');
  await expect(frame.locator('.veer-context')).toContainText(text('有未保存的更改', 'Unsaved changes'));
  await header.getByRole('button', { name: text('保存设置', 'Save Settings') }).click();
  await expect.poll(() => writes.length).toBe(1);
  await expect(frame.locator('.veer-context')).toContainText(text('已保存', 'Saved'));
  await expectCleanLayout(page, frame, 'qos after edits');
});

test('Packet Observer page keeps many long records readable and asks before deleting', async ({ page }, testInfo) => {
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const records = Array.from({ length: 14 }, (_, i) => ({ key: 'binding-' + i + '-' + longKey, revision: 1000 + i, enabled: true,
    data: { name: i % 2 ? longKey.slice(0, 64) : longNode, key_hex: '0102030' + (i % 10), value_hex: '1112131415161718' } }));
  const { frame } = await openPlugin(page, testInfo, 'packet_observer', ({ method, kind, name }) => {
    if (kind === 'resources' && name === 'bindings' && method === 'GET') return { records };
    return undefined;
  }, locale);
  await expect(frame.locator('.po-record-name')).toHaveCount(14);
  await expectCleanLayout(page, frame, 'packet observer records');
  await page.screenshot({ path: testInfo.outputPath('packet-observer.png'), fullPage: true });
  // The card intros and stat details are behind a "?".
  await expect(frame.locator('main')).not.toContainText(text('它不会拿到 API Token', 'receives no API token'));
  await expectTip(page, frame, frame.locator('.po-title-row .veer-tip').first(), 'sandbox');
  await expectTip(page, frame, frame.locator('.po-stat-label .veer-tip').first(), text('Veer Core', 'Veer Core'));
  // Delete asks first; Cancel keeps the record.
  await frame.getByRole('button', { name: text('删除', 'Delete'), exact: true }).first().click();
  await expect(page.locator('#confirmMessage')).toContainText('binding-0-');
  await page.locator('#confirmCancelBtn').click();
  await expect(frame.locator('.po-record-name')).toHaveCount(14);
});

test('VTap To Local page keeps long addresses, routes and errors readable and guards unsaved edits', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const routes = Array.from({ length: 10 }, (_, i) => ({ dst: '2001:0db8:85a3:' + i + '000:0000:8a2e:0370:0000/64', gateway: 'fe80::1:2:3:' + i, dev: 'veerlocal0', src: '2001:0db8:85a3:0000:0000:8a2e:0370:7334', table: 2147483647 - i, metric: 4294967 + i }));
  const profile = (key, i) => ({ key, enabled: true, data: { local_interface: 'veerlocal' + i, mtu: 1492, addresses: ['192.0.2.2/32', fullV6, fullV6Prefix], routes } });
  const links = [profile('default', 0), profile(longKey, 1), profile('lab', 2)];
  const status = links.map((record, i) => ({ key: record.key, data: { ...record.data, phase: i === 1 ? 'error' : 'applied', local_ifindex: 4242 + i, managed_link: true, updated_at: new Date().toISOString(),
    last_error: i === 1 ? longError : '', cleanup_errors: i === 1 ? ['route ' + fullV6Prefix + ' via fe80::1 dev veerlocal1 table 2147483647: ' + longError] : [] } }));
  const { frame, header } = await openPlugin(page, testInfo, 'vtolocal', ({ method, kind, name }) => {
    if (kind === 'resources' && name === 'links' && method === 'GET') return { records: links };
    if (kind === 'resources' && name === 'status' && method === 'GET') return { records: status };
    return undefined;
  }, locale);
  const picker = frame.locator('.veer-record-picker select');
  const mtu = frame.getByLabel('MTU', { exact: true });
  await expect(mtu).toHaveValue('1492');
  await picker.selectOption(longKey);
  await expect(frame.locator('.local-error-list li')).toHaveCount(2);
  await expectCleanLayout(page, frame, 'vtolocal with long data');
  await page.screenshot({ path: testInfo.outputPath('vtolocal.png'), fullPage: true });
  await expectTip(page, frame, frame.locator('.local-title-row .veer-tip'), 'Linux');
  await expectTip(page, frame, frame.locator('.local-stat-label .veer-tip').first(), 'veth');

  // An edit shows as unsaved; another profile asks first, and Cancel keeps the form and the selection.
  await mtu.fill('1400');
  await expect(frame.locator('.veer-context')).toContainText(text('有未保存的更改', 'Unsaved changes'));
  await picker.selectOption('lab');
  await expect(page.locator('#confirmMessage')).toBeVisible();
  await page.locator('#confirmCancelBtn').click();
  await expect(picker).toHaveValue(longKey);
  await expect(mtu).toHaveValue('1400');
  // Refresh reads the state again without dropping the edit; Reload asks.
  await frame.getByRole('button', { name: text('刷新', 'Refresh'), exact: true }).click();
  await expect(frame.locator('.veer-context')).toContainText(text('有未保存的更改', 'Unsaved changes'));
  await expect(mtu).toHaveValue('1400');
  await header.getByRole('button', { name: text('重新加载', 'Reload'), exact: true }).click();
  await expect(page.locator('#confirmMessage')).toBeVisible();
  await page.locator('#confirmSubmitBtn').click();
  await expect(mtu).toHaveValue('1492');
  // With nothing unsaved, another profile opens at once.
  await picker.selectOption('lab');
  await expect(page.locator('#confirmMessage')).toBeHidden();
  await expect(frame.getByLabel(text('本地接口', 'Local Interface'), { exact: true })).toHaveValue('veerlocal2');
});

test('UPnP page keeps many long mappings readable, names its fields and guards unsaved settings', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const mappings = Array.from({ length: 24 }, (_, i) => ({ key: (i % 2 ? 'udp' : 'tcp') + '-' + (40000 + i), protocol: i % 2 ? 'UDP' : 'TCP', external_port: 40000 + i,
    internal_ip: '192.168.100.' + (100 + i), internal_port: 65000 + i, description: i % 3 ? longNode : 'qBittorrent ' + longKey, lan_interface: 'br-guest-wifi12', permanent: i === 3, remaining_seconds: 86399 - i }));
  const status = { status: { state: 'degraded', wan_ip: '203.0.113.7', max_mappings: 256, warnings: [longError], ssdp_listening: false, ssdp_error: 'bind 239.255.255.250:1900 on br-guest-wifi12: ' + longError,
    listeners: [{ interface: 'br-guest-wifi12', address: '[' + fullV6.split('/')[0] + ']:49152', listening: true }, { interface: 'br-iot-cameras', address: '', listening: false, error: longError }],
    soap_read_only: true, stats: { soap_requests: 123456789, mappings_rejected: 98765 } }, mappings, stats: { soap_requests: 123456789, mappings_rejected: 98765 } };
  const settings = { key: 'default', enabled: true, data: { enabled: true, wan_id: longKey.slice(0, 40), lan_interfaces: ['br-guest-wifi12', 'br-iot-cameras', 'br-office', 'br-lan'], friendly_name: longNode.slice(0, 64),
    allowed_client_cidrs: ['192.168.100.0/24', '172.31.255.0/24', '10.200.0.0/16'], allowed_external_ports: ['1024-65535', '8080'], allowed_internal_ports: ['1024-65535'], http_port: 49152, max_mappings: 256 } };
  const writes = [];
  const { frame, header } = await openPlugin(page, testInfo, 'upnp', ({ method, kind, name, body }) => {
    if (kind === 'actions' && name === 'status') return { result: status };
    if (kind === 'resources' && name === 'settings' && method === 'GET') return { records: [settings] };
    if (kind === 'resources' && name === 'settings') { writes.push(body); return settings; }
    return undefined;
  }, locale);
  // 24 mappings, then SSDP and two SOAP listeners.
  await expect(frame.locator('tbody tr')).toHaveCount(27);
  await expectCleanLayout(page, frame, 'upnp with long data');
  // Long errors and descriptions wrap in their cells, so neither table needs a side scroll.
  for (const box of await frame.locator('div:has(> .veer-table)').all()) {
    expect(await box.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1);
  }
  await page.screenshot({ path: testInfo.outputPath('upnp.png'), fullPage: true });
  // Every field is named by its short label; the details are behind its "?".
  await expect(frame.getByLabel(text('LAN 监听接口', 'LAN Listen Interfaces'), { exact: true })).toHaveValue('br-guest-wifi12, br-iot-cameras, br-office, br-lan');
  await expect(frame.getByLabel(text('允许的客户端网段', 'Allowed Client CIDRs'), { exact: true })).toHaveValue('192.168.100.0/24, 172.31.255.0/24, 10.200.0.0/16');
  await expect(frame.locator('.upnp-hints')).toHaveCount(0);
  await expectTip(page, frame, frame.locator('.upnp-check').filter({ hasText: text('安全模式', 'Secure Mode') }).locator('.veer-tip'), '1024');
  await expectTip(page, frame, frame.locator('.upnp-intro .veer-tip'), 'SSDP');
  // Revoke is a secondary button in each row and asks first.
  const revoke = frame.locator('tbody tr').first().getByRole('button', { name: text('撤销', 'Revoke'), exact: true });
  await expect(revoke).toHaveClass(/secondary/);
  await revoke.click();
  await expect(page.locator('#confirmMessage')).toContainText('40000');
  await page.locator('#confirmCancelBtn').click();
  // An edit is called out; Reload asks before it drops it.
  const port = frame.getByLabel(text('SOAP HTTP 端口', 'SOAP HTTP Port'), { exact: true });
  await port.fill('50000');
  await expect(frame.locator('.upnp-note').filter({ hasText: text('未保存', 'unsaved') })).toBeVisible();
  await frame.getByRole('button', { name: text('重新加载', 'Reload'), exact: true }).click();
  await expect(page.locator('#confirmMessage')).toBeVisible();
  await page.locator('#confirmCancelBtn').click();
  await expect(port).toHaveValue('50000');
  await header.getByRole('button', { name: text('保存设置', 'Save Settings'), exact: true }).click();
  await expect.poll(() => writes.length).toBe(1);
  await expect(frame.locator('.upnp-note').filter({ hasText: text('未保存', 'unsaved') })).toBeHidden();
});

test('WAN Core page keeps long sessions, IPv6 state and errors readable and guards unsaved edits', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const routes = Array.from({ length: 8 }, (_, i) => ({ dst: i ? '2001:0db8:85a3:' + i + '000:0000:8a2e:0370:0000/64' : '0.0.0.0/0', gateway: i ? 'fe80::1:2:3:' + i : '100.64.0.1', dev: 'pppoe-wan-telecom', src: '', table: 2147483647 - i, metric: 4294967 + i }));
  const sessionKeys = ['pppoe-wan', longKey, 'ipoe-backup-unicom-link'];
  const sessions = sessionKeys.map((key, i) => ({ key, enabled: true, data: { wan_id: key, state: i === 1 ? 'down' : 'up', usable: i !== 1, driver: i === 2 ? 'ipoe' : 'pppoe_client', real_interface: 'enp3s0f1np1.4094',
    local_interface: 'pppoe-wan-tele', mtu: 1492, ipv4: '100.64.' + i + '.123/32', ipv6: fullV6, ipv6_link_local: 'fe80::1234:5678:9abc:def0', ipv6_gateway: 'fe80::ffff:eeee:dddd:cccc', pd_prefix: fullV6Prefix, routes,
    last_error: i === 1 ? longError : '', updated_at: new Date().toISOString() } }));
  const profiles = sessionKeys.map((key) => ({ key, enabled: true, data: { wan_id: key, profile_key: key, local_interface: 'pppoe-wan-tele', mtu: 1492, addresses: ['198.51.100.2/32', fullV6], routes: routes.slice(0, 3), route_metric: 100 } }));
  const status = sessionKeys.map((key, i) => ({ key, data: { ...sessions[i].data, phase: i === 1 ? 'error' : 'applied', local_ifindex: 4242 + i, veer_core: { mode: 'tc_redirect', parent_interface: 'enp3s0f1np1.4094' }, addresses: ['100.64.' + i + '.123/32', fullV6, 'fe80::1234:5678:9abc:def0/64'],
    cleanup_errors: i === 1 ? ['route ' + fullV6Prefix + ' table 2147483647: ' + longError] : [] } }));
  const { frame, header } = await openPlugin(page, testInfo, 'wan_core', ({ method, kind, name }) => {
    if (kind === 'resources' && method === 'GET' && name === 'profiles') return { records: profiles };
    if (kind === 'resources' && method === 'GET' && name === 'sessions') return { records: sessions };
    if (kind === 'resources' && method === 'GET' && name === 'status') return { records: status };
    return undefined;
  }, locale);
  const picker = frame.locator('.veer-record-picker select');
  const mtu = frame.getByLabel('MTU', { exact: true });
  await expect(mtu).toHaveValue('1492');
  await picker.selectOption(longKey);
  await expect(frame.locator('.wan-error-list li')).toHaveCount(2);
  const advanced = frame.locator('details.wan-advanced');
  await advanced.locator('summary > span').first().click();
  await expect(advanced).toHaveAttribute('open', '');
  await expectCleanLayout(page, frame, 'wan_core with long data');
  await page.screenshot({ path: testInfo.outputPath('wan_core.png'), fullPage: true });
  await expectTip(page, frame, frame.locator('.wan-title-row .veer-tip'), text('driver', 'Driver'));
  await expectTip(page, frame, frame.locator('.wan-stat-label .veer-tip').last(), 'PPPoE');
  // The help in the summary opens without folding the section.
  await expectTip(page, frame, advanced.locator('summary .veer-tip'), 'driver');
  await expect(advanced).toHaveAttribute('open', '');

  // An edit shows as unsaved; another session asks first, and Cancel keeps the form and the selection.
  await frame.getByLabel(text('IPv4 路由 Metric', 'IPv4 Route Metric'), { exact: true }).fill('300');
  await expect(frame.locator('.veer-context')).toContainText(text('有未保存的更改', 'Unsaved changes'));
  await picker.selectOption('pppoe-wan');
  await expect(page.locator('#confirmMessage')).toBeVisible();
  await page.locator('#confirmCancelBtn').click();
  await expect(picker).toHaveValue(longKey);
  await expect(frame.getByLabel(text('IPv4 路由 Metric', 'IPv4 Route Metric'), { exact: true })).toHaveValue('300');
  // Refresh keeps the edit; Reload asks and Discard brings the saved value back.
  await frame.getByRole('button', { name: text('刷新', 'Refresh'), exact: true }).click();
  await expect(frame.locator('.veer-context')).toContainText(text('有未保存的更改', 'Unsaved changes'));
  await frame.getByRole('button', { name: text('重新加载', 'Reload'), exact: true }).click();
  await expect(page.locator('#confirmMessage')).toBeVisible();
  await page.locator('#confirmSubmitBtn').click();
  await expect(frame.getByLabel(text('IPv4 路由 Metric', 'IPv4 Route Metric'), { exact: true })).toHaveValue('100');
  await picker.selectOption('pppoe-wan');
  await expect(page.locator('#confirmMessage')).toBeHidden();
  await expect(header.getByRole('button', { name: text('更新边界', 'Update Boundary'), exact: true })).toBeVisible();
});

test('Firewall page keeps long policies, sets and logs readable and keeps unsaved edits across redraws', async ({ page }, testInfo) => {
  test.setTimeout(120000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const setKey = 'blocklist-honeypot-ssh-bruteforce-sources-2026-12';
  const policies = Array.from({ length: 18 }, (_, i) => ({ key: 'p' + String(i).padStart(2, '0'), enabled: i % 5 !== 4, data: {
    name: i ? longNode + ' #' + i : 'ssh', protocol: ['tcp', 'udp', 'tcp+udp', 'icmpv6', 'ip', 'any'][i % 6], ports: ['22', '80', '443', '8000-8999', '10000-20000', '51413'],
    icmp_types: ['echo-request', '3/4', '128'], ip_protocols: ['gre', 'esp', '47'], destinations: [fullV6Prefix, '198.51.100.0/24'], default_action: i % 2 ? 'allow' : 'drop',
    sources: [{ cidr: fullV6Prefix, action: 'allow' }, { set: setKey, action: 'drop' }], tcp_new_only: i % 3 === 0,
    syn_limit: i % 4 ? { max_new: 1000000, window_seconds: 3600, ban_seconds: 604800, ipv6_prefix: 64 } : undefined,
    add_to_set: i % 3 ? undefined : { set: setKey, timeout_seconds: 2592000, ipv6_prefix: 48 } } }));
  const sets = [setKey, 'office-and-branch-networks-trusted-for-management', 'deny'].map((key, i) => ({ key, enabled: true, data: { elements: Array.from({ length: 6 * (i + 1) }, (_, j) => '2001:db8:' + j + '::/48') } }));
  const ifaces = ['enp3s0f1np1', 'enp3s0f1np1.4094', 'br-guest-wifi12', 'br-iot-cameras', 'pppoe-wan-tele', 'wg-site-to-site-branch'].map((name, i) => ({ name, kind: i > 1 ? 'bridge' : 'device', up: true, master: i === 1 ? 'br-lan-office-very-long' : '', l3: i !== 1 }));
  const counters = (n) => ({ pass: 123456789 + n, drop: 98765432, trusted: 1234567, banned: 7654321, rate_limited: 1000000 });
  const status = {
    generation: 4294967295, loaded: true, pending: null, draft_changed: true, last_error: longError, interfaces: ifaces.map((l) => l.name),
    policies: policies.map((p, i) => ({ key: p.key, counters: counters(i) })), sets: sets.map((s, i) => ({ key: s.key, id: i + 1 })),
    global: { established: 98321123456, related: 4, essential: 17, blocklist: 55, bogon: 3, urpf: 1, tcp_flags: 2, fragment: 0, ct_new: 812, ct_full: 1, ct_short: 2, set_add: 3, set_full: 4 },
    connection_tracking: { available: true, enabled: true }, core: { prefers_xdp: true, pinned_to_tc: true },
    attachments: { error: '', reason: '', interfaces: ifaces.map((l, i) => ({ interface: l.name, attached: i !== 3, mode: i ? 'tc' : 'driver', error: i === 3 ? longError : '', egress: i !== 2 })) },
    drop_log: { logged: 123456789, lost: 98765 },
  };
  const events = Array.from({ length: 12 }, (_, i) => ({ at_ms: Date.now() - i * 60000, reason: ['acl', 'blocklist', 'rate', 'urpf'][i % 4], interface: ifaces[i % ifaces.length].name,
    source: '2001:0db8:85a3:0000:0000:8a2e:0370:' + (7000 + i), source_port: 65000 + i, protocol: i % 3 ? 'tcp' : 'icmpv6', icmp_type: 128, icmp_code: 0,
    destination: '2001:0db8:85a3:1234:5678:9abc:def0:0001', port: 51413, policy: 'p01', policy_name: longNode, set: i % 4 === 1 ? setKey : '' }));
  const bans = { items: Array.from({ length: 6 }, (_, i) => ({ key: 'b' + i, source: '2001:0db8:85a3:' + i + '::/64', policy: 'p01', policy_name: longNode, remaining_seconds: 604800 - i })), cursor: 'next', done: false, clock: true };
  const settings = { key: 'default', enabled: true, data: { interfaces: [...ifaces.map((l) => l.name), 'gone-interface-from-last-week'], trusted_sources: [fullV6Prefix, '198.51.100.0/24'], connection_tracking: true,
    blocklists: [setKey, 'removed-set'], baseline: { bogon_sources: 'all', urpf: 'strict', invalid_tcp_flags: true, drop_fragments: true }, confirm_timeout_seconds: 600, log_per_second: 1000 } };
  const writes = [];
  const { frame } = await openPlugin(page, testInfo, 'firewall', ({ method, kind, name, key, body }) => {
    if (kind === 'actions') {
      const results = { status, check: { errors: [], warnings: [{ message: longError }], token: 'tok' }, interfaces: ifaces, bans, events,
        set_list: { items: [{ cidr: '2001:0db8:85a3:0000:0000:8a2e:0370:7334/128', kind: 'api', remaining_seconds: 2592000 }, { cidr: '198.51.100.7/32', kind: 'policy', remaining_seconds: null }], cursor: '', done: true } };
      return { status: 'completed', result: results[name] || {} };
    }
    if (kind === 'resources' && method === 'GET') return { records: name === 'policies' ? policies : name === 'sets' ? sets : name === 'settings' ? [settings] : [] };
    if (kind === 'resources') { writes.push({ method, name, key, body }); return { key: key || 'new', enabled: true, data: body && body.data }; }
    return undefined;
  }, locale);
  await expect(frame.locator('.fw-table').first().locator('tbody tr')).toHaveCount(18);
  await expectCleanLayout(page, frame, 'firewall with long data');
  // Long names, matches and counters wrap, so no table hides its buttons behind a side scroll.
  for (const box of await frame.locator('div:has(> .veer-table)').all()) {
    expect.soft(await box.evaluate((el) => el.scrollWidth - el.clientWidth), await box.evaluate((el) => el.closest('.veer-card').querySelector('h3, h2').textContent)).toBeLessThanOrEqual(1);
  }
  // A set used by many policies names the first few.
  await expect(frame.locator('.fw-table').nth(1).locator('tbody tr').first()).toContainText(text('等另外', 'more'));
  await page.screenshot({ path: testInfo.outputPath('firewall.png'), fullPage: true });
  // Long help sits behind "?"; the interfaces are a named group of check boxes, not one label.
  await expectTip(page, frame, frame.locator('.fw-title-row').first().locator('.veer-tip'), 'XDP');
  const ifaceGroup = frame.getByRole('group', { name: text('挂载接口', 'Interfaces'), exact: true });
  await expect(ifaceGroup.getByRole('checkbox')).toHaveCount(7);
  await expect(ifaceGroup).toContainText(text('不存在', 'not present'));
  await expectTip(page, frame, ifaceGroup.locator('.veer-tip'), 'XDP');
  await expect(frame.getByRole('combobox', { name: text('反向路径检查', 'Reverse-path check'), exact: true })).toHaveValue('strict');

  // A settings edit survives a reload of the lists and says it is unsaved.
  const trusted = frame.getByLabel(text('信任来源', 'Trusted sources'), { exact: true });
  await trusted.fill('192.0.2.0/24');
  await expect(frame.locator('.fw-unsaved:visible')).toHaveCount(1);
  await frame.getByRole('button', { name: text('刷新', 'Refresh'), exact: true }).click();
  await expect(trusted).toHaveValue('192.0.2.0/24');

  // Edit on the last policy opens the editor at the top, in view, with the caret in it.
  await frame.locator('.fw-table').first().locator('tbody tr').last().getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  const editor = frame.locator('.fw-policy-editor');
  await expect(editor).toBeInViewport();
  await expect(frame.getByLabel(text('名称', 'Name'), { exact: true })).toBeFocused();
  await frame.getByLabel(text('名称', 'Name'), { exact: true }).fill('edited');
  // Another policy asks before dropping the edit; Cancel keeps it.
  await frame.locator('.fw-table').first().locator('tbody tr').first().getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  await expect(page.locator('#confirmMessage')).toBeVisible();
  await expect(page.locator('#confirmSubmitBtn')).toHaveText(text('放弃更改', 'Discard Changes'));
  await page.locator('#confirmCancelBtn').click();
  await expect(frame.getByLabel(text('名称', 'Name'), { exact: true })).toHaveValue('edited');
  // Apply says the open edits are not part of it.
  await frame.getByRole('button', { name: text('应用', 'Apply'), exact: true }).click();
  await expect(page.locator('#confirmMessage')).toContainText(text('未保存的编辑', 'not saved'));
  await expect(page.locator('#confirmSubmitBtn')).toHaveText(text('应用', 'Apply'));
  await page.locator('#confirmCancelBtn').click();
  // The catch-all explains itself only while it is chosen.
  const protocol = frame.getByRole('combobox', { name: text('协议', 'Protocol'), exact: true });
  await protocol.selectOption('any');
  await expectTip(page, frame, editor.locator('.veer-tip').first(), text('默认拒绝入站', 'default-deny'));
  await protocol.selectOption('tcp');
  await expect(editor.locator('.veer-tip').first()).toBeHidden();
  await expect(frame.getByLabel(text('端口', 'Ports'), { exact: true })).toBeVisible();
  // A set opens with its runtime list; deleting a policy names its button.
  await frame.locator('.fw-table').nth(1).getByRole('button', { name: text('编辑', 'Edit'), exact: true }).first().click();
  await expect(page.locator('#confirmMessage')).toBeHidden();
  await expect(frame.locator('.fw-set-editor')).toBeInViewport();
  await expect(frame.locator('.fw-set-editor')).toContainText('2001:0db8:85a3:0000:0000:8a2e:0370:7334/128');
  await expect(frame.getByLabel(text('名称', 'Name'), { exact: true })).toHaveValue('edited');
  await frame.locator('.fw-table').first().locator('tbody tr').first().getByRole('button', { name: text('删除', 'Delete'), exact: true }).click();
  await expect(page.locator('#confirmSubmitBtn')).toHaveText(text('删除', 'Delete'));
  await page.locator('#confirmCancelBtn').click();
  await expectCleanLayout(page, frame, 'firewall with both editors open');
  expect(writes).toEqual([]);
});

test('Router page keeps long status and steps readable, names its fields and guards edits', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const config = { key: 'default', enabled: true, data: { wan: { mode: 'pppoe', pppoe: { interface: 'enp3s0f1np1', mac_mode: 'random', username: 'user-' + longKey + '@isp.example', password: '__redacted__', service: longNode.slice(0, 40), auth: 'chap', negotiate_ipv6: true, request_pd: true } },
    lan: { bridge: 'br-lan', ports: ['enp4s0f0np0', 'enp4s0f1np1', 'enp5s0', 'enp6s0', 'wlan0-guest'], addresses: ['192.168.100.1/24', fullV6Prefix], mtu: 1500, dns_mode: 'manual', dns_servers: ['223.5.5.5', '2400:3200:baba:0000:0000:0000:0000:0001'], protocol: 'tcp+udp+icmp' } } };
  const step = (i, ok) => ({ name: 'lan_core.apply_bridge_member_' + longKey + '_' + i, ok, detail: ok ? 'ifindex=' + (4000 + i) + ' ' + fullV6 : '', error: ok ? '' : longError });
  const status = { key: 'default', data: { phase: 'error', wan_mode: 'pppoe', lan_id: longKey, lan_bridge: 'br-lan', wan_egress_interface: 'pppoe-wan-tele', updated_at: new Date().toISOString(), last_error: longError,
    steps: Array.from({ length: 8 }, (_, i) => step(i, i !== 5)), rollback_steps: [step(9, false), step(10, true)],
    downstream: { wan_core: { phase: 'applied', interface: 'pppoe-wan-tele', parent_interface: 'enp3s0f1np1.4094' }, lan_core: { phase: 'error', interface: 'br-lan', last_error: longError },
      egress_nat: { phase: 'applied', out_interface: 'pppoe-wan-tele', source_ip: '203.0.113.7' }, pppoe_link: { phase: 'applied', interface: 'pppoe-wan-tele', note: fullV6Prefix } } } };
  const writes = [];
  const { frame, header } = await openPlugin(page, testInfo, 'router_wizard', ({ method, kind, name, payload }) => {
    if (kind === 'resources' && name === 'config' && method === 'GET') return config;
    if (kind === 'resources' && name === 'status' && method === 'GET') return status;
    if (kind === 'actions' && name === 'apply_router') { writes.push(payload); return { result: status.data }; }
    if (kind === 'actions' && name === 'refresh_status') return { result: status.data };
    if (kind === 'actions' && name === 'check_router') return { result: { redial: false, leaving_addresses: [], in_force: false } };
    return undefined;
  }, locale);
  const user = frame.getByLabel(text('PPPoE 用户名', 'PPPoE Username'), { exact: true });
  await expect(user).toHaveValue(config.data.wan.pppoe.username);
  await expect(frame.locator('.router-step')).toHaveCount(10);
  // Steps and rollback steps share the columns: the details and the pills
  // start at the same x in every row of both groups, whatever the pill says.
  const stepColumns = await frame.locator('.router-step-list').evaluate((el) => [1, 2].map((i) => [...el.querySelectorAll('.router-step')].map((row) => row.children[i].getBoundingClientRect().left)));
  for (const column of stepColumns) expect(Math.max(...column) - Math.min(...column)).toBeLessThan(1);
  const pluginColumns = await frame.locator('.router-status-list').evaluate((el) => [1, 2].map((i) => [...el.querySelectorAll('.router-plugin-row')].map((row) => row.children[i].getBoundingClientRect().left)));
  for (const column of pluginColumns) expect(Math.max(...column) - Math.min(...column)).toBeLessThan(1);
  await expectCleanLayout(page, frame, 'router with long data');
  await page.screenshot({ path: testInfo.outputPath('router_wizard.png'), fullPage: true });
  // A saved password is not shown, and the field says so.
  await expect(frame.getByLabel(text('PPPoE 密码', 'PPPoE Password'), { exact: true })).toHaveAttribute('placeholder', text('已保存，留空则不变', 'saved; leave empty to keep it'));
  // Field help opens on hover, focus or tap, not only as a mouse tooltip.
  await expectTip(page, frame, frame.locator('.router-check-field').filter({ hasText: 'DHCPv4' }).locator('.veer-tip'), 'DHCPv4');
  await expect(frame.getByRole('button', { name: text('NAT 协议 TCP / UDP / ICMP', 'NAT Protocol TCP / UDP / ICMP'), exact: true })).toBeVisible();
  // Clicking a label's text focuses its field, not the "?" beside it; the "?" itself still opens.
  await frame.getByText(text('LAN 端口', 'LAN Ports'), { exact: true }).click();
  await expect(frame.getByLabel(text('LAN 端口', 'LAN Ports'), { exact: true })).toBeFocused();
  await expect(frame.locator('#veer-tip-box')).toBeHidden();
  await frame.getByText(text('启用 DHCPv4', 'Enable DHCPv4'), { exact: true }).click();
  await expect(frame.getByLabel(text('启用 DHCPv4', 'Enable DHCPv4'), { exact: true })).toBeChecked();
  await frame.getByText(text('启用 DHCPv4', 'Enable DHCPv4'), { exact: true }).click();
  await expect(frame.getByLabel(text('启用 DHCPv4', 'Enable DHCPv4'), { exact: true })).not.toBeChecked();
  // An edit is marked until it is applied; Reload asks first.
  await frame.getByLabel('LAN MTU', { exact: true }).fill('1492');
  await expect(frame.locator('.veer-context')).toContainText(text('有未应用的更改', 'Changes not applied'));
  await frame.getByRole('button', { name: text('刷新', 'Refresh'), exact: true }).click();
  await expect(frame.locator('.veer-context')).toContainText(text('有未应用的更改', 'Changes not applied'));
  await frame.getByRole('button', { name: text('加载', 'Load'), exact: true }).click();
  await expect(page.locator('#confirmMessage')).toBeVisible();
  await page.locator('#confirmCancelBtn').click();
  await expect(frame.getByLabel('LAN MTU', { exact: true })).toHaveValue('1492');
  await expect(frame.getByRole('button', { name: text('保存', 'Save'), exact: true })).toHaveCount(0);
  await expect(header.getByRole('button')).toHaveCount(1);
  await header.getByRole('button').click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0].lan.mtu).toBe(1492);
  await expect(frame.locator('.veer-context')).not.toContainText(text('有未应用的更改', 'Changes not applied'));
});

test('Router page asks before it cuts something off and tells a partial apply from a whole one', async ({ page }, testInfo) => {
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  let config = null;
  let status = null;
  let refuse = '';
  let warnings = [];
  // What the plugin says an apply comes to.
  let check = {};
  const checked = [];
  const applied = [];
  const { frame, header } = await openPlugin(page, testInfo, 'router_wizard', ({ method, kind, name, payload }) => {
    if (kind === 'resources' && method === 'GET') {
      const record = name === 'config' ? config : status;
      return record || { status: 404, json: { error: 'record not found' } };
    }
    if (name === 'refresh_status') return { result: status.data };
    if (name === 'check_router') {
      checked.push(payload);
      return refuse ? { status: 500, json: { error: refuse } } : { result: { redial: false, leaving_addresses: [], in_force: false, ...check } };
    }
    if (name !== 'apply_router') return undefined;
    applied.push(payload);
    const stored = JSON.parse(JSON.stringify(payload));
    if (stored.wan.pppoe) stored.wan.pppoe.password = '__redacted__';
    config = { key: 'default', enabled: true, data: stored };
    status = { key: 'default', enabled: true, data: { phase: warnings.length ? 'partial' : 'applied', warnings, wan_mode: payload.wan.mode, lan_id: 'default', lan_bridge: 'br-lan', steps: [{ name: 'pppoe_client.dial', ok: true, detail: 'unchanged' }] } };
    return { result: status.data };
  }, locale);
  const field = (a, b) => frame.getByLabel(text(a, b), { exact: true });
  const apply = header.getByRole('button');
  const question = page.locator('#confirmMessage');
  const toasts = page.locator('#toastStack');
  const quiet = () => browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of (404|500)|ERR_FAILED/.test(entry)));

  // A new form does not offer to inherit DNS an existing WAN does not have.
  await expect(field('DNS 下发', 'DNS Distribution')).toHaveValue('manual');
  await expect(field('手动 DNS', 'Manual DNS')).toBeVisible();
  await field('WAN 模式', 'WAN Mode').selectOption('pppoe');
  await expect(field('DNS 下发', 'DNS Distribution')).toHaveValue('auto');
  await expect(field('手动 DNS', 'Manual DNS')).toBeHidden();

  // Servers typed in mean manual DNS, whatever the WAN is changed to.
  await field('WAN 模式', 'WAN Mode').selectOption('existing');
  await field('手动 DNS', 'Manual DNS').fill('192.0.2.53');
  await field('WAN 模式', 'WAN Mode').selectOption('pppoe');
  await expect(field('DNS 下发', 'DNS Distribution')).toHaveValue('manual');

  // A refusal is told in the page's language, before anything is applied.
  await field('PPPoE 物理口', 'PPPoE Physical Interface').fill('eth9');
  await field('PPPoE 用户名', 'PPPoE Username').fill('alice');
  await field('PPPoE 密码', 'PPPoE Password').fill('first');
  for (const [error, want] of [
    ['network interface eth9 does not exist on this host', text('没有网卡 eth9', 'no network interface eth9')],
    ['the existing WAN has no DNS servers to inherit: choose manual DNS and enter the servers, or do not hand out DNS', text('没有可继承的 DNS', 'no DNS to inherit')]
  ]) {
    refuse = 'plugin action failed: ' + error;
    await apply.click();
    await expect(toasts).toContainText(want);
  }
  expect(applied).toHaveLength(0);
  refuse = '';
  quiet();

  // The first dial cuts nothing off.
  await field('PPPoE 物理口', 'PPPoE Physical Interface').fill('eth0');
  await apply.click();
  await expect.poll(() => applied.length).toBe(1);
  expect(applied[0].wan.pppoe.password).toBe('first');
  expect(checked.at(-1)).toEqual(applied[0]);
  await expect(toasts).toContainText(text('Router 编排已完成', 'Router orchestration completed'));
  await expect(frame.locator('.router-step-detail')).toHaveText([text('未变化', 'Unchanged')]);

  // A LAN change leaves the session alone and asks nothing; what is missing is said.
  warnings = [{ code: 'lan_ports_missing', items: ['eth7'] }];
  await field('LAN 端口', 'LAN Ports').fill('eth1, eth7');
  await apply.click();
  await expect.poll(() => applied.length).toBe(2);
  await expect(toasts).toContainText(text('已应用，但有问题', 'Applied, but not without problems'));
  await expect(frame.locator('.router-warning')).toContainText('eth7');
  await expect(frame.locator('.veer-context')).toContainText(text('部分应用', 'Partly applied'));
  await expectCleanLayout(page, frame, 'router with a warning');

  // The plugin knows whether the settings in the form redial.
  check = { redial: true };
  await frame.getByRole('button', { name: text('加载', 'Load'), exact: true }).click();
  await expect(field('PPPoE 密码', 'PPPoE Password')).toHaveValue('');
  await expect(toasts).toContainText(text('配置已加载', 'Config loaded'));
  await field('PPPoE 密码', 'PPPoE Password').fill('second');
  await apply.click();
  await expect(question).toContainText(text('重新拨号', 'dials again'));
  await page.locator('#confirmCancelBtn').click();
  await expect(question).toBeHidden();
  expect(applied).toHaveLength(2);

  // A LAN address that leaves is named, together with the redial. The panel
  // shows five notices at a time, and this test has been quick.
  await toasts.evaluate((el) => el.replaceChildren());
  await field('网关 CIDR', 'Gateway CIDRs').fill('192.168.60.1/24');
  check = { redial: true, leaving_addresses: ['192.168.100.1'] };
  await page.route('**/api/plugins/router_wizard/actions/apply_router', (route) => { applied.push(route.request().postDataJSON().payload); return route.abort(); });
  await apply.click();
  await expect(question).toContainText('192.168.100.1');
  await expect(question).toContainText('192.168.60.1');
  await expect(question).toContainText(text('重新拨号', 'dials again'));
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => applied.length).toBe(3);
  await expect(toasts).toContainText(text('请用 192.168.60.1 打开面板', 'Open the panel on 192.168.60.1'));
  await expect(frame.locator('.veer-context')).toContainText(text('地址已更换', 'Address changed'));
  await expectNoPageOverflow(page);
  quiet();

  // Whether that apply came into force shows once the panel answers again.
  const context = frame.locator('.veer-context');
  const refresh = frame.getByRole('button', { name: text('刷新', 'Refresh'), exact: true });
  await refresh.click();
  await expect(context).toContainText(text('有未应用的更改', 'Changes not applied'));
  expect(checked.at(-1)).toEqual(applied[2]);
  check = { in_force: true };
  warnings = [];
  status.data = { ...status.data, phase: 'applied', warnings };
  await refresh.click();
  await expect(context).toContainText(text('已应用', 'Applied'));
  await expect(field('PPPoE 密码', 'PPPoE Password')).toHaveValue('');

  // Nothing is asked about a form that has been changed since.
  const asked = checked.length;
  await field('网关 CIDR', 'Gateway CIDRs').fill('192.168.61.1/24');
  await refresh.click();
  await expect(context).toContainText(text('有未应用的更改', 'Changes not applied'));
  expect(checked).toHaveLength(asked);

  // Leaving PPPoE hangs up, which is asked about like a redial.
  await toasts.evaluate((el) => el.replaceChildren());
  check = { hangup: true };
  await apply.click();
  await expect(question).toContainText(text('会话会断开', 'it disconnects'));
  await page.locator('#confirmCancelBtn').click();
  await expect(question).toBeHidden();
  expect(applied).toHaveLength(3);

  // An apply the host cut off at its time limit goes on there: no failure.
  // Its texts are the daemon's (plugin_native_instance.rs, vm.rs).
  const cutOff = 'plugin process exited: native plugin router_wizard handler onAction timed out';
  let failure = cutOff;
  check = {};
  await page.unroute('**/api/plugins/router_wizard/actions/apply_router');
  await page.route('**/api/plugins/router_wizard/actions/apply_router', (route) => { applied.push(route.request().postDataJSON().payload); return route.fulfill({ status: 500, json: { status: 'error', error: failure, runtime_error: failure } }); });
  await apply.click();
  await expect.poll(() => applied.length).toBe(4);
  await expect(toasts).toContainText(text('操作可能还在进行', 'may still be running'));
  await expect(context).toContainText(text('没有收到结果', 'No result arrived'));
  // A refresh waits for it there, and may get no answer in time either, or
  // come while the host is starting the plugin again.
  const refreshed = '**/api/plugins/router_wizard/actions/refresh_status';
  const says = (error) => (route) => route.fulfill({ status: 500, json: { status: 'error', error } });
  const stillRuns = async (busy) => {
    await page.route(refreshed, busy);
    await toasts.evaluate((el) => el.replaceChildren());
    await refresh.click();
    await expect(toasts).toContainText(text('操作可能还在进行', 'may still be running'));
    await expect(context).toContainText(text('没有收到结果', 'No result arrived'));
    await page.unroute(refreshed, busy);
  };
  await stillRuns((route) => route.abort());
  await stillRuns(says('plugin control execution timed out for router_wizard'));
  check = { in_force: true };
  await refresh.click();
  await expect(context).toContainText(text('已应用', 'Applied'));

  // The plugin's own failure is one, whatever it was about.
  check = {};
  failure = 'control handler onAction failed: plugins.services.call: pppoe_client.dial: ' + cutOff;
  await apply.click();
  await expect.poll(() => applied.length).toBe(5);
  await expect(toasts).toContainText('pppoe_client.dial');
  await expect(context).toContainText(text('失败', 'Failed'));

  // A teardown takes the panel's address along: no answer is no failure, and
  // neither is one the host cut off.
  const teardown = frame.getByRole('button', { name: text('拆除', 'Teardown'), exact: true });
  let answer = (route) => route.abort();
  await page.route('**/api/plugins/router_wizard/actions/teardown_router', (route) => answer(route));
  for (const want of [text('路由器应该已经拆除', 'the router has probably been torn down'), text('操作可能还在进行', 'may still be running')]) {
    await toasts.evaluate((el) => el.replaceChildren());
    await teardown.click();
    await expect(question).toContainText(text('就连不上了', 'out of reach'));
    await page.locator('#confirmSubmitBtn').click();
    await expect(toasts).toContainText(want);
    await expect(context).toContainText(text('没有收到结果', 'No result arrived'));
    answer = says(cutOff);
  }
  await stillRuns(says('plugin restart backoff active for 500ms (until 2026-12-23T12:00:00Z)'));
  await refresh.click();
  // With nothing under way there is no pill: "Idle" would read as the state of the router.
  await expect(context.locator('.veer-status')).toBeHidden();
  // With nothing under way the same answer is a failure.
  await toasts.evaluate((el) => el.replaceChildren());
  await page.route(refreshed, says('plugin control execution timed out for router_wizard'));
  await refresh.click();
  await expect(toasts).toContainText('timed out for router_wizard');
  await expect(context).toContainText(text('失败', 'Failed'));
  quiet();
});

// What PPPoE Client says of a failed dial (session_failure in its lease.rs, and
// the errors of its packet reader and of the host), and what the pages make of it.
const dialFailures = [
  ['PPPoE authentication failed: the provider refused the user name or password ("Authentication failure, "bad" account")', '运营商拒绝了 PPPoE 用户名或密码，说明是：Authentication failure, "bad" account', 'refused the PPPoE user name or password and says: Authentication failure, "bad" account'],
  ['PPPoE authentication failed: the provider refused the user name or password', '运营商拒绝了 PPPoE 用户名或密码。', 'The provider refused the PPPoE user name or password.'],
  ['PPPoE authentication failed: no answer from the provider, or it ended the session', '登录没有得到运营商的答复', 'did not answer the PPPoE login or ended the session'],
  ['PPPoE authentication failed: the provider ended the session', '请检查用户名和密码', 'Check the user name and password'],
  ['PPPoE link negotiation failed: no answer from the provider, or it ended the session', '链路协商没有得到应答', 'did not answer the link negotiation or ended the session'],
  ['PPPoE link negotiation failed: the provider ended the session', '在链路协商时断开了会话', 'ended the session during the link negotiation'],
  ['peer requires CHAP authentication but profile auth is pap', '运营商要求用 CHAP 认证', 'asks for CHAP authentication'],
  ['PADO timeout', '没有找到 PPPoE 服务器', 'No PPPoE server was found'],
  ['PADS timeout', '没有应答会话请求', 'did not answer the request for a session'],
  ['link not found: enp9s0.409', '没有网卡 enp9s0.409', 'no network interface enp9s0.409'],
  ['plugin storage is full', 'plugin storage is full', 'plugin storage is full']
];

// In two parts: a plugin page may ask the panel 120 times in 10 seconds, and
// going through all of them at once comes to more on a fast machine.
for (const [part, failures] of [['', dialFailures.slice(0, 6)], [', and stops redialing', dialFailures.slice(6)]]) test('PPPoE page says in its own language why a dial failed' + part, async ({ page }, testInfo) => {
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const profile = { key: 'default', enabled: true, data: { interface: 'eth9', username: 'alice', password: '__redacted__', auth: 'pap', auto_redial: true } };
  let error = '';
  let records = [];
  let meanwhile = null;
  const { frame, header, calls } = await openPlugin(page, testInfo, 'pppoe_client', ({ method, kind, name, key }) => {
    if (kind === 'resources' && method === 'GET' && name === 'profiles') return key ? profile : { records: [profile] };
    if (kind === 'resources' && method === 'GET' && name === 'sessions') return { records };
    if (kind === 'actions' && name === 'traffic_stats') return { result: { available: false, reason: 'no session' } };
    if (name === 'dial') return { status: 500, json: { status: 'error', error: 'control handler onAction failed: ' + error } };
    if (name === 'disconnect') records = meanwhile || [{ key: 'last', data: { ...records[0].data, phase: 'disconnected', desired_state: 'down', padt_sent: false } }, records[1]];
    return { status: 'completed' };
  }, locale);
  const refresh = () => frame.getByRole('button', { name: text('刷新状态', 'Refresh State'), exact: true }).click();
  const state = frame.locator('.pppoe-runtime-status');
  const toasts = page.locator('#toastStack');
  const now = new Date().toISOString();
  const expected500 = () => browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500/.test(entry)));
  for (const [raw, chinese, english] of failures) {
    error = raw;
    records = [];
    await refresh();
    await expect(state).toHaveText(text('离线', 'Offline'));
    await toasts.evaluate((el) => el.replaceChildren());
    await header.getByRole('button', { name: text('拨号', 'Dial'), exact: true }).click();
    await expect(toasts).toContainText(text(chinese, english));
    // The same while it waits to dial again.
    records = [{ key: 'last', data: { phase: 'redial_wait', profile_key: 'default', wan_id: 'default', lcp_ready: false, updated_at: now } }, { key: 'keepalive', data: { phase: 'redial_wait', profile_key: 'default', redial_error: raw, updated_at: now } }];
    await refresh();
    await expect(frame.locator('.pppoe-error-banner')).toContainText(text(chinese, english));
    await expect(state).toHaveText(text('重拨中', 'Redialing'));
  }
  if (!part) return expected500();

  // The profile cannot be changed while it redials, which the page can stop.
  const iface = frame.getByRole('textbox', { name: text('接口', 'Interface'), exact: true });
  await expect(iface).toBeDisabled();
  await expect(frame.locator('.pppoe-note')).toContainText(text('请先停止重拨', 'Stop redialing before'));
  await toasts.evaluate((el) => el.replaceChildren());
  await header.getByRole('button', { name: text('停止重拨', 'Stop Redialing'), exact: true }).click();
  await expect(toasts).toContainText(text('已停止重拨', 'Redialing stopped'));
  expect(calls.filter((call) => call.name === 'disconnect').map((call) => call.payload.profile_key)).toEqual(['default']);
  await expect(state).toHaveText(text('离线', 'Offline'));
  await expect(iface).toBeEnabled();
  await expect(header.getByRole('button', { name: text('拨号', 'Dial'), exact: true })).toBeEnabled();

  // Nothing redials after that, whatever a probe or a dial comes to; only the
  // session record says who waits, also after a restart, which has no other.
  const waiting = records[1];
  records = [{ key: 'last', data: { phase: 'timeout', profile_key: 'default', message: 'PADO timeout', updated_at: now } }, waiting];
  await refresh();
  await expect(frame.locator('.pppoe-error-banner')).toContainText(text('没有找到 PPPoE 服务器', 'No PPPoE server was found'));
  await expect(state).toHaveText(text('离线', 'Offline'));
  await expect(iface).toBeEnabled();
  const online = { key: 'last', data: { phase: 'session_probe', profile_key: 'default', desired_state: 'up', session_id: 7, ac_mac: '02:00:00:00:00:01', lcp_ready: true, updated_at: now } };
  records = [online, waiting];
  await refresh();
  await expect(state).toHaveText(text('在线', 'Online'));
  await expect(frame.locator('.pppoe-error-banner')).toHaveCount(0);
  records = [{ key: 'last', data: { phase: 'redial_wait', profile_key: 'default', desired_state: 'up', lcp_ready: false, redial_error: 'PADS timeout', updated_at: now } }];
  await refresh();
  await expect(state).toHaveText(text('重拨中', 'Redialing'));
  await expect(frame.locator('.pppoe-error-banner')).toContainText(text('没有应答会话请求', 'did not answer the request for a session'));

  // It connected since the page last looked: that is not cut off.
  meanwhile = [online];
  await toasts.evaluate((el) => el.replaceChildren());
  await header.getByRole('button', { name: text('停止重拨', 'Stop Redialing'), exact: true }).click();
  await expect(toasts).toContainText(text('刚刚拨通了', 'has just connected'));
  await expect(state).toHaveText(text('在线', 'Online'));
  expect(calls.filter((call) => call.name === 'disconnect').map((call) => call.payload.redial_only)).toEqual([true, true]);
  await expect(header.getByRole('button', { name: text('断开', 'Disconnect'), exact: true })).toBeEnabled();
  expected500();
});

test('Router page says in its own language why a dial failed and what still goes on', async ({ page }, testInfo) => {
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const config = { key: 'default', enabled: true, data: { wan: { mode: 'pppoe', pppoe: { interface: 'eth9', username: 'alice', password: '__redacted__', auth: 'pap' } }, lan: { bridge: 'br-lan', ports: ['eth1'], addresses: ['192.168.60.1/24'], dns_mode: 'auto' } } };
  const status = { phase: 'applied', wan_mode: 'pppoe', lan_id: 'default', lan_bridge: 'br-lan', steps: [] };
  let failure = '';
  const { frame, header, calls } = await openPlugin(page, testInfo, 'router_wizard', ({ method, kind, name }) => {
    if (kind === 'resources' && method === 'GET') return name === 'config' ? config : { key: 'default', enabled: true, data: status };
    if (name === 'check_router') return { result: { redial: false, leaving_addresses: [], in_force: false } };
    if (name === 'refresh_status') return { result: status };
    if (name === 'apply_router') return { status: 500, json: { status: 'error', error: 'control handler onAction failed: ' + failure } };
    return undefined;
  }, locale);
  const toasts = page.locator('#toastStack');
  const context = frame.locator('.veer-context');
  const refresh = frame.getByRole('button', { name: text('刷新', 'Refresh'), exact: true });
  await expect(frame.getByLabel(text('PPPoE 用户名', 'PPPoE Username'), { exact: true })).toHaveValue('alice');
  for (const [raw, chinese, english] of [...dialFailures, ['the apply took too long and was cut off', '应用用时太长', 'The apply took too long'], ['the apply was interrupted before it began: apply again', '请再应用一次', 'Apply once more']]) {
    // As the service call puts it, and with a way back that failed as well.
    failure = 'plugins.services.call: pppoe_client.dial: ' + raw + '; rollback: PADO timeout';
    Object.assign(status, { phase: 'error', last_error: raw, steps: [{ name: 'pppoe_client.dial', ok: false, error: raw }], downstream: { pppoe_link: { phase: 'redial_wait', last_error: raw } } });
    await toasts.evaluate((el) => el.replaceChildren());
    await header.getByRole('button').click();
    await expect(toasts).toContainText(text(chinese, english));
    if (chinese !== raw) await expect(toasts).toContainText(text('恢复原配置时也有问题', 'Going back to the previous config had problems'));
    await expect(frame.locator('.router-step-detail')).toHaveText([text(chinese, english)].map((s) => new RegExp(s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))));
    await expect(frame.locator('.router-output-grid')).toContainText(text('最近错误', 'Last Error') + ': ');
    await expect(frame.locator('main')).toContainText(text('等待重拨', 'Waiting to redial'));
  }
  await expectCleanLayout(page, frame, 'router with a failed dial');

  // An apply that was cut off and goes on is no finished one.
  Object.assign(status, { phase: 'applied', last_error: '', steps: [{ name: 'pppoe_client.dial', ok: true, detail: 'redial_wait' }], downstream: {}, running: 'apply' });
  await refresh.click();
  await expect(context).toContainText(text('应用中', 'Applying'));
  await expect(frame.locator('.router-step-detail')).toHaveText([text('等待重拨', 'Waiting to redial')]);
  status.running = 'teardown';
  await refresh.click();
  await expect(context).toContainText(text('拆除中', 'Tearing'));
  delete status.running;
  Object.assign(status, { phase: 'partial', warnings: [{ code: 'wan_offline', items: ['eth9'] }] });
  await refresh.click();
  await expect(context).not.toContainText(text('拆除中', 'Tearing'));
  await expect(frame.locator('.router-warning')).toHaveText(text('PPPoE 没有连接，也没有在自动重拨：请到 PPPoE 页拨号。', 'PPPoE is not connected and does not redial by itself: dial it on the PPPoE page.'));
  expect(calls.filter((call) => call.name === 'read_status')).toHaveLength(0);
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500/.test(entry)));
});

test('Router page shows the state of the moment in read-only mode', async ({ page }, testInfo) => {
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const stored = { phase: 'applied', wan_mode: 'pppoe', lan_id: 'default', lan_bridge: 'br-lan', steps: [], downstream: { pppoe_link: { phase: 'session_ready' } } };
  const { frame, calls } = await openPlugin(page, testInfo, 'router_wizard', ({ method, kind, name }) => {
    if (kind === 'resources' && method === 'GET') return name === 'config' ? { status: 404, json: { error: 'record not found' } } : { key: 'default', enabled: true, data: stored };
    if (name === 'read_status') return { result: { ...stored, phase: 'error', last_error: 'PADO timeout', downstream: { pppoe_link: { phase: 'redial_wait' } } } };
    // The host lets it run and stores nothing.
    if (name === 'refresh_status') return {};
    return undefined;
  }, locale);
  const main = frame.locator('main');
  await expect(main).not.toContainText(text('等待重拨', 'Waiting to redial'));
  await page.route('**/api/tags', (route) => route.fulfill({ json: [], headers: { 'X-Veer-Read-Only': '1' } }));
  await page.evaluate(() => window.VeerApp.authFetch('/api/tags'));
  await expect.poll(() => page.evaluate(() => window.VeerApp.state.readOnly)).toBe(true);
  await frame.getByRole('button', { name: text('刷新', 'Refresh'), exact: true }).click();
  await expect(main).toContainText(text('等待重拨', 'Waiting to redial'));
  await expect(main).toContainText(text('没有找到 PPPoE 服务器', 'No PPPoE server was found'));
  expect(calls.filter((call) => call.kind === 'actions').map((call) => call.name)).toEqual(['read_status']);
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 404/.test(entry)));
});

test('VPN page tells an outlet that is starting or failed from an applied one', async ({ page }, testInfo) => {
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  // Changed since the last apply, so that a card always offers one.
  const record = (key, data) => ({ key, revision: 2, enabled: true, data });
  const records = [
    record('hk', { driver: 'mihomo', slot: 1, mtu: 1420, upstream_interface: 'eth0', config_secret: 'core_hk', controller: true }),
    record('home', { role: 'server', driver: 'wireguard', slot: 2, mtu: 1420, addresses: ['10.9.0.1/24'], listen_port: 51821, peers: [] })
  ];
  const statuses = {};
  let next = {};
  const { frame } = await openPlugin(page, testInfo, 'vpn_core', ({ method, kind, name, key, payload }) => {
    if (kind === 'resources' && name === 'profiles') {
      if (method === 'PUT') return records.find((r) => r.key === key);
      return key ? records.find((r) => r.key === key) : { records };
    }
    if (kind === 'resources' && name === 'status') return { records: Object.keys(statuses).map((k) => ({ key: k, data: statuses[k] })) };
    if (kind === 'files' && name === 'rulesets' && !key) return { area: 'rulesets', max_files: 128, bytes: 0, files: [] };
    if (kind !== 'actions') return undefined;
    if (name === 'apply') {
      statuses[payload.key] = { driver: 'mihomo', profile_revision: 1, ...next };
      return next.phase === 'error' ? { status: 500, json: { status: 'error', error: 'control handler onAction failed: ' + next.error } } : { status: 'completed' };
    }
    if (name === 'health_status') return { result: { items: [] } };
    if (name === 'core_form') return { result: { mode: 'native', driver: 'mihomo', nodes: [], selected: 0, via: [], options: {}, inbounds: [], overlay_bytes: 0 } };
    if (name === 'core_status') return { result: { driver: 'mihomo', versions: [], installed: true } };
    if (name === 'upstream_interfaces') return { result: { items: [] } };
    if (name === 'steering_get') return { result: { plan: { interfaces: [], bypass: [], rules: [] }, exits: [], targets: [], interfaces: [], missing: [], active: false, steer_interfaces: [] } };
    if (name === 'inspect') return { result: { phase: (statuses[payload.key] || {}).phase || 'missing', driver: 'mihomo' } };
    return undefined;
  }, locale);
  const toasts = page.locator('#toastStack');
  const card = (key) => frame.locator('.vpn-outlet[data-key="' + key + '"]');
  const applies = (key) => card(key).getByRole('button', { name: /^(应用|Apply)$/ });
  const said = async (phase, want, press) => {
    next = phase;
    await toasts.evaluate((el) => el.replaceChildren());
    await press();
    await expect(toasts).toContainText(want);
    await expect(toasts.locator(':scope > *')).toHaveCount(2);
    if (phase.phase !== 'applied') await expect(toasts).not.toContainText(text('已应用', 'Applied'));
  };
  const failed = { phase: 'failed', error_code: 'core_exited', error: 'Core exited with code 1 after 4 start(s)', process: { state: 'failed', exit_code: 1, starts: 4 } };
  await said({ phase: 'starting' }, text('出口正在启动', 'The outlet is starting'), () => clickFar(applies('hk')));
  await expect(card('hk')).toContainText(text('启动中', 'Starting'));
  await said(failed, text('核心', 'core'), () => clickFar(applies('hk')));
  await said({ phase: 'applied' }, text('已应用。请在 LAN', 'Applied. Select this outlet'), () => clickFar(applies('hk')));
  await said({ phase: 'applied', egress_nat_interface: 'veerwg1', egress_nat_source_ip: '198.18.0.2' }, 'veerwg1', () => clickFar(applies('hk')));
  // One that is refused may have taken the outlet down before.
  await said({ phase: 'error', error: 'tun veerwg1 has MTU 1500' }, 'veerwg1', () => clickFar(applies('hk')));
  await expect(card('hk')).toContainText(text('需要处理', 'Needs attention'));
  await said({ role: 'server', driver: 'wireguard', phase: 'applied', listen_port: 51821 }, text('在 UDP 51821 端口监听', 'listens on UDP port 51821'), () => clickFar(applies('home')));
  // Save and Apply in the editor says the same.
  await clickFar(card('hk').getByRole('button', { name: text('编辑', 'Edit'), exact: true }));
  await said({ phase: 'starting' }, text('出口正在启动', 'The outlet is starting'), () => clickFar(frame.getByRole('button', { name: text('保存并应用', 'Save and apply'), exact: true })));
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500/.test(entry)));
});

test('DDNS page keeps many long profiles readable and guards unsaved edits when switching', async ({ page }, testInfo) => {
  test.setTimeout(120000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const v6 = '2001:0db8:85a3:0000:0000:8a2e:0370:7334';
  const providers = ['cloudflare', 'aliyun', 'dnspod', 'webhook'];
  const records = Array.from({ length: 12 }, (_, i) => ({ key: 'p' + i, enabled: i !== 3, data: {
    name: i % 3 ? 'home-' + i : longKey + '-' + i, provider: providers[i % 4], domain: i % 2 ? longHost : 'example.com', record: i % 2 ? '' : 'branch-' + i,
    source_mode: ['wan', 'interface', 'http'][i % 3], wan_id: longKey, interface: 'enp3s0f1np1.4094', ip_version: ['ipv4', 'ipv6', 'both'][i % 3],
    ttl: i % 4 === 0 ? 1 : 600, interval_seconds: 300, webhook_url: longURL } }));
  const profiles = records.map((r, i) => ({ key: r.key, fqdn: (r.data.record ? r.data.record + '.' : '') + r.data.domain,
    state: i % 4 === 1 ? 'error' : (i % 4 === 2 ? 'waiting_credentials' : 'synced'), credential_configured: i % 4 !== 2,
    current_ipv4: '203.0.113.' + i, current_ipv6: i % 3 ? v6 : '', last_error: i % 4 === 1 ? longError : '', last_update_at: Date.now() - i * 60000, resolved_interface: 'enp3s0f1np1.4094' }));
  const history = Array.from({ length: 20 }, (_, i) => ({ at: Date.now() - i * 3600000, name: records[i % 12].data.name, fqdn: profiles[i % 12].fqdn,
    trigger: i % 2 ? 'wan_event' : 'manual', family: i % 2 ? 'ipv6' : 'ipv4', ip: i % 2 ? v6 : '203.0.113.' + i,
    result: i % 5 === 0 ? 'error' : 'updated', message: i % 5 === 0 ? longError : 'record ' + longHost + ' updated' }));
  const status = { summary: { total: 12, synced: 6, waiting: 3, error: 3 }, profiles, history };
  const testResult = { ok: false, key: 'p11', fqdn: profiles[11].fqdn, resolved_interface: 'enp3s0f1np1.4094', warnings: [longError],
    records: [{ record_type: 'A', ip: '203.0.113.11', remote_ip: '198.51.100.1', result: 'updated', message: longError }, { record_type: 'AAAA', ip: v6, remote_ip: v6, result: 'error', message: longError }] };
  const writes = [];
  const { frame, header } = await openPlugin(page, testInfo, 'ddns', ({ method, kind, name, body }) => {
    if (kind === 'resources' && name === 'profiles' && method === 'GET') return { records };
    if (kind === 'actions' && name === 'status') return { result: status };
    if (kind === 'actions' && name === 'interfaces') return { result: { wans: [{ key: longKey }], interfaces: [{ name: 'enp3s0f1np1.4094' }] } };
    if (kind === 'actions' && name === 'test_profile') return { result: testResult };
    writes.push({ method, kind, name, body });
    return {};
  }, locale);
  const rows = frame.locator('tbody').first().locator('tr');
  await expect(rows).toHaveCount(12);
  await expect(frame.locator('tbody').nth(1).locator('tr')).toHaveCount(20);
  await expectCleanLayout(page, frame, 'ddns with long data');
  for (const box of await frame.locator('div:has(> .veer-table)').all()) {
    expect(await box.evaluate((el) => el.scrollWidth - el.clientWidth), 'table scrolls sideways').toBeLessThanOrEqual(1);
  }
  await page.screenshot({ path: testInfo.outputPath('ddns.png'), fullPage: true });
  await expectTip(page, frame, frame.locator('main > .veer-stack > .veer-context .ddns-title-row .veer-tip'), 'Cloudflare');
  await expect(frame.getByRole('button', { name: text('全部立即更新', 'Update All'), exact: true })).toBeEnabled();

  // Edit on the last row: the editor comes into view with its name field focused.
  const name = frame.getByLabel(text('名称', 'Name'), { exact: true });
  await rows.last().getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  await expect(frame.locator('.ddns-editor').first()).toBeInViewport();
  await expect(name).toBeFocused();
  await expect(name).toHaveValue('home-11');
  await expectTip(page, frame, frame.locator('.ddns-label').filter({ hasText: 'TTL' }).locator('.veer-tip'), '86400');
  await frame.locator('.ddns-editor .ddns-label').getByText(text('主机记录', 'Record'), { exact: true }).click();
  await expect(frame.getByLabel(text('主机记录', 'Record'), { exact: true })).toBeFocused();
  await expectCleanLayout(page, frame, 'ddns editor');
  // An unsaved edit is marked; another profile asks first, and Keep Editing keeps it.
  await frame.getByLabel(text('主域名 / 完整域名', 'Domain / FQDN'), { exact: true }).fill('edited.example.com');
  await expect(frame.locator('.ddns-editor-head .veer-status').first()).toHaveText(text('未保存', 'Unsaved'));
  await rows.first().getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  await expect(page.locator('#confirmMessage')).toContainText('home-11');
  await page.locator('#confirmCancelBtn').click();
  await expect(name).toHaveValue('home-11');
  await rows.first().getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(name).toHaveValue(longKey + '-0');
  await expect(frame.locator('.ddns-editor-head .veer-status').first()).toBeHidden();

  // A new profile: a TTL left at the provider's default follows the provider; a typed TTL stays.
  await header.getByRole('button', { name: text('添加任务', 'Add Profile'), exact: true }).click();
  await expect(name).toBeFocused();
  const provider = frame.getByLabel(text('服务商', 'Provider'), { exact: true });
  const ttl = frame.getByLabel(text('TTL（秒）', 'TTL (seconds)'), { exact: true });
  await expect(ttl).toHaveValue('1');
  await provider.selectOption('aliyun');
  await expect(ttl).toHaveValue('600');
  await provider.selectOption('huaweicloud');
  await expect(ttl).toHaveValue('300');
  await provider.selectOption('cloudflare');
  await expect(ttl).toHaveValue('1');
  await ttl.fill('900');
  await provider.selectOption('dnspod');
  await expect(ttl).toHaveValue('900');
  await frame.locator('.ddns-editor').first().getByRole('button', { name: text('取消', 'Cancel'), exact: true }).click();
  await expect(frame.locator('.ddns-editor').first()).toBeHidden();

  // Credentials for a profile with none saved: Clear says why it is off.
  await rows.nth(2).getByRole('button', { name: text('凭据', 'Credentials'), exact: true }).click();
  const creds = frame.locator('.ddns-editor').nth(1);
  await expect(creds).toBeInViewport();
  await expect(creds.getByRole('button', { name: text('清除凭据', 'Clear Credentials'), exact: true })).toBeDisabled();
  await expect(creds.getByRole('button', { name: text('清除凭据', 'Clear Credentials'), exact: true })).toHaveAttribute('title', text('这个任务还没有保存凭据。', 'This profile has no saved credentials.'));
  await expect(creds.locator('.veer-status').first()).toHaveText(text('未配置', 'Missing'));
  await creds.getByRole('button', { name: text('取消', 'Cancel'), exact: true }).click();
  await expect(creds).toBeHidden();

  // Test shows its result in view, readable, and Close puts it away.
  await rows.last().getByRole('button', { name: text('测试', 'Test'), exact: true }).click();
  const result = frame.locator('.veer-card').filter({ hasText: text('手动测试结果', 'Dry-Run Test Result') });
  await expect(result).toBeInViewport();
  await expectCleanLayout(page, frame, 'ddns test result');
  for (const box of await result.locator('div:has(> .veer-table)').all()) {
    expect(await box.evaluate((el) => el.scrollWidth - el.clientWidth), 'test table scrolls sideways').toBeLessThanOrEqual(1);
  }
  await result.getByRole('button', { name: text('关闭', 'Close'), exact: true }).click();
  await expect(result).toBeHidden();

  // Delete names its button; cancelling writes nothing.
  await clickFar(rows.first().getByRole('button', { name: text('删除', 'Delete'), exact: true }));
  await expect(page.locator('#confirmSubmitBtn')).toHaveText(text('删除', 'Delete'));
  await page.locator('#confirmCancelBtn').click();
  expect(writes).toEqual([]);
});

test('DDNS page sets up a Huawei Cloud profile and its access key', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const phone = page.viewportSize().width < 600;
  if (phone) await page.setViewportSize({ width: 390, height: 844 });
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const zone = '2c9eb155587194ec01587224c9f90149';
  const base = { enabled: true, domain: 'example.com', record: 'home', source_mode: 'wan', wan_id: 'default', interface: '', ip_version: 'both', interval_seconds: 300 };
  const records = [{ key: 'hw', enabled: true, data: { ...base, name: 'Huawei', provider: 'huaweicloud', ttl: 300, zone_id: zone } }];
  const status = { summary: { total: 1, synced: 0, waiting: 1, error: 0 }, history: [],
    profiles: [{ key: 'hw', fqdn: 'home.example.com', state: 'waiting_credentials', credential_configured: false, current_ipv4: '203.0.113.7', current_ipv6: '2001:db8::7', resolved_interface: 'pppoe-wan' }] };
  const writes = [];
  const { frame, header } = await openPlugin(page, testInfo, 'ddns', ({ method, kind, name, body }) => {
    if (kind === 'resources' && name === 'profiles' && method === 'GET') return { records };
    if (kind === 'actions' && name === 'status') return { result: status };
    if (kind === 'actions' && name === 'interfaces') return { result: { wans: [{ key: 'default' }], interfaces: [{ name: 'eth0' }] } };
    writes.push({ method, name, body });
    return {};
  }, locale);
  const field = (zhName, enName) => frame.getByLabel(text(zhName, enName), { exact: true });
  const provider = field('服务商', 'Provider'), zoneID = field('Zone ID', 'Zone ID'), api = field('API 地址', 'API Base URL');
  const row = frame.locator('tbody').first().locator('tr').first();
  await expect(row).toContainText(text('华为云 DNS', 'Huawei Cloud DNS'));
  // The row's last fields fill it to its end; on a phone each has its own row.
  const expectFilled = async (first, last, label) => {
    const [a, b] = [await first.boundingBox(), await last.boundingBox()];
    const width = await first.evaluate((el) => el.closest('.ddns-form-grid').getBoundingClientRect().width);
    if (phone) {
      expect(Math.abs(a.width - width), label).toBeLessThanOrEqual(1);
      expect(Math.abs(b.width - a.width), label).toBeLessThanOrEqual(1);
      expect(b.y, label).toBeGreaterThan(a.y);
    } else {
      expect(Math.abs(a.y - b.y), label).toBeLessThanOrEqual(1);
      expect(Math.abs(a.width - b.width), label).toBeLessThanOrEqual(1);
      expect(Math.abs(b.x + b.width - a.x - width), label).toBeLessThanOrEqual(1);
    }
  };

  await row.getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  await expect(provider).toHaveValue('huaweicloud');
  await expect(zoneID).toHaveValue(zone);
  await expect(field('线路', 'Record Line')).toBeHidden();
  await expect(field('Cloudflare 代理（橙云）', 'Cloudflare Proxied')).toBeHidden();
  await expectFilled(zoneID, api, 'zone ID and API address');
  await expectCleanLayout(page, frame, 'ddns huawei profile');
  await frame.locator('.ddns-editor').first().screenshot({ path: testInfo.outputPath('ddns-huawei-profile.png') });
  // The zone ID is Huawei Cloud's: another provider starts without one.
  await provider.selectOption('cloudflare');
  await expect(zoneID).toHaveValue('');
  await zoneID.fill('cf-zone');
  await provider.selectOption('huaweicloud');
  await expect(zoneID).toHaveValue(zone);
  await frame.locator('.ddns-editor').first().getByRole('button', { name: text('取消', 'Cancel'), exact: true }).click();
  await expect(frame.locator('.ddns-editor').first()).toBeHidden();

  await header.getByRole('button', { name: text('添加任务', 'Add Profile'), exact: true }).click();
  await field('名称', 'Name').fill('Office');
  await provider.selectOption('huaweicloud');
  await expect(zoneID).toHaveValue('');
  await expect(field('TTL（秒）', 'TTL (seconds)')).toHaveValue('300');
  await field('主域名 / 完整域名', 'Domain / FQDN').fill('example.org');
  await field('主机记录', 'Record').fill('office');
  await field('IP 协议族', 'IP Family').selectOption('both');
  await frame.getByRole('button', { name: text('保存配置', 'Save Profile'), exact: true }).click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0].body.data).toMatchObject({ provider: 'huaweicloud', domain: 'example.org', record: 'office', ip_version: 'both', ttl: 300, proxied: false });
  expect(writes[0].body.data).not.toHaveProperty('zone_id');
  expect(writes[0].body.data).not.toHaveProperty('line');

  // The rows are ready for the next click as soon as the profile is saved.
  await expect(row.getByRole('button', { name: text('凭据', 'Credentials'), exact: true })).toBeEnabled({ timeout: 3000 });
  await row.getByRole('button', { name: text('凭据', 'Credentials'), exact: true }).click();
  const creds = frame.locator('.ddns-editor').nth(1);
  const ak = field('华为云 Access Key ID（AK）', 'Huawei Cloud Access Key ID (AK)'), sk = field('华为云 Secret Access Key（SK）', 'Huawei Cloud Secret Access Key (SK)');
  await expect(ak).toBeFocused();
  await expect(creds.locator('input:visible')).toHaveCount(2);
  await expect(sk).toHaveAttribute('type', 'password');
  await expectFilled(ak, sk, 'access key and secret key');
  await expectTip(page, frame, creds.locator('.ddns-label').filter({ hasText: 'Access Key ID' }).locator('.veer-tip'), text('访问密钥', 'access key'));
  await expectCleanLayout(page, frame, 'ddns huawei credentials');
  await creds.screenshot({ path: testInfo.outputPath('ddns-huawei-credentials.png') });
  // Both parts of the key are needed.
  await ak.fill('HWAK');
  await creds.getByRole('button', { name: text('保存加密凭据', 'Save Credentials'), exact: true }).click();
  await expect(page.locator('.toast').last()).toContainText(text('请填写当前服务商所需的凭据字段', 'required credentials'));
  expect(writes).toHaveLength(1);
  await sk.fill('hw-secret');
  await creds.getByRole('button', { name: text('保存加密凭据', 'Save Credentials'), exact: true }).click();
  await expect.poll(() => writes.length).toBe(2);
  expect(writes[1].name).toBe('set_credentials');
  expect(writes[1].body.payload || writes[1].body).toEqual({ key: 'hw', provider: 'huaweicloud', huawei_access_key: 'HWAK', huawei_secret_key: 'hw-secret' });
  await expect(creds).toBeHidden();
});

// The DDNS page over profiles that are kept as they are written. `rig.status`
// answers the status query, `rig.hold` is waited for before a write is done.
async function openDdns(page, testInfo, records, status) {
  const locale = localeOf(testInfo), text = (a, b) => locale === 'zh-CN' ? a : b;
  const rig = { status, wans: [{ key: 'default' }], hold: null, writes: [], text };
  const opened = await openPlugin(page, testInfo, 'ddns', async ({ method, kind, name, key, body, payload }) => {
    if (kind === 'resources' && method === 'GET') return { records };
    if (kind === 'actions' && name === 'status') return rig.status();
    if (kind === 'actions' && name === 'interfaces') return { result: { wans: rig.wans, interfaces: [{ name: 'eth0' }, { name: 'eth1' }] } };
    key = key || (body && body.key); // a new record names itself in the body
    rig.writes.push({ name, key, data: body && body.data, payload });
    if (rig.hold) await rig.hold;
    if (rig.failing) return { status: 500, json: { error: 'the disk is full' } };
    if (kind === 'resources') records = records.filter((record) => record.key !== key).concat([{ key, enabled: body.enabled, data: body.data }]);
    return {};
  }, locale);
  const { frame, header } = opened;
  rig.field = (zhName, enName) => frame.getByLabel(text(zhName, enName), { exact: true });
  rig.button = (scope, zhName, enName) => scope.getByRole('button', { name: text(zhName, enName), exact: true });
  rig.row = (name) => frame.locator('tbody').first().locator('tr').filter({ hasText: name });
  rig.edit = (name) => clickFar(rig.button(rig.row(name), '编辑', 'Edit'));
  rig.add = () => rig.button(header, '添加任务', 'Add Profile').click();
  rig.save = () => clickFar(rig.button(frame, '保存配置', 'Save Profile'));
  rig.editor = frame.locator('.ddns-editor').first();
  return Object.assign(rig, opened);
}
const ddnsProfile = (key, more) => ({ key, enabled: true, data: { enabled: true, name: key, provider: 'cloudflare', domain: key + '.example.com', record: '', source_mode: 'wan', wan_id: 'default', interface: '', ip_version: 'ipv4', ttl: 1, interval_seconds: 300, ...more } });
const ddnsStatus = (keys, more) => () => ({ result: { summary: { total: keys.length, synced: keys.length, waiting: 0, error: 0 }, history: [], ...more,
  profiles: keys.map((key) => ({ key, fqdn: key + '.example.com', state: 'synced', credential_configured: true, current_ipv4: '203.0.113.7', resolved_interface: 'pppoe-wan' })) } });

test('DDNS page lists the profiles while their status cannot be read', async ({ page }, testInfo) => {
  const rig = await openDdns(page, testInfo, [ddnsProfile('home'), ddnsProfile('office')], () => ({ status: 500, json: { error: 'runtime query result exceeds 65536 bytes' } }));
  const { frame, text } = rig;
  const unread = frame.locator('.ddns-note.is-error');
  await expect(rig.row('home')).toBeVisible();
  await expect(rig.row('office')).toBeVisible();
  await expect(unread).toContainText(text('读不到任务状态', 'could not be read'));
  await expect(unread).toContainText('exceeds 65536 bytes');
  // It is a lasting state: no toast at every poll, and nothing is claimed that is not known.
  await expect(page.locator('.toast')).toHaveCount(0);
  await expect(rig.row('home')).not.toContainText(text('未配置', 'Missing'));
  await expect(rig.row('home').locator('.veer-status')).toHaveCount(0);
  await expect(frame.locator('main')).not.toContainText(text('还没有更新历史', 'No update history'));
  await expectCleanLayout(page, frame, 'ddns without a status');
  await page.screenshot({ path: testInfo.outputPath('ddns-unread.png') });
  await rig.button(rig.row('home'), '凭据', 'Credentials').click();
  await expect(rig.button(frame, '清除凭据', 'Clear Credentials')).toBeEnabled();
  await rig.edit('home');
  await rig.field('主域名 / 完整域名', 'Domain / FQDN').fill('changed.example.com');
  await rig.save();
  await expect(rig.editor).toBeHidden();
  expect(rig.writes[0]).toMatchObject({ key: 'home', data: { domain: 'changed.example.com' } });

  // The entry of a profile the plugin cannot read says nothing about credentials.
  rig.status = () => {
    const answer = ddnsStatus(['home', 'office'])();
    answer.result.profiles[1] = { key: 'office', name: 'office', state: 'error', last_error: 'ttl must be an integer' };
    return answer;
  };
  await rig.button(rig.header, '刷新状态', 'Refresh').click();
  await expect(unread).toHaveCount(0);
  await expect(rig.row('home')).toContainText('203.0.113.7');
  await expect(rig.row('home')).toContainText(text('已配置', 'Configured'));
  await expect(rig.row('office')).toContainText('ttl must be an integer');
  await expect(rig.row('office')).not.toContainText(text('未配置', 'Missing'));
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500/.test(entry)));
});

test('DDNS page names an interface only for the source that reads one', async ({ page }, testInfo) => {
  const rig = await openDdns(page, testInfo, [ddnsProfile('home')], ddnsStatus(['home']));
  const source = rig.field('地址来源', 'Address Source'), iface = rig.field('网卡接口', 'Interface');
  await rig.add();
  await expect(source).toHaveValue('wan');
  await expect(iface).toHaveValue('');
  // Offered with the source that needs one, and taken back with it.
  await source.selectOption('interface');
  await expect(iface).toHaveValue('eth0');
  await source.selectOption('http');
  await expect(iface).toHaveValue('');
  await rig.field('名称', 'Name').fill('Office');
  await rig.field('主域名 / 完整域名', 'Domain / FQDN').fill('office.example.com');
  await source.selectOption('wan');
  await rig.save();
  await expect(rig.editor).toBeHidden();
  expect(rig.writes[0]).toMatchObject({ key: 'office', data: { source_mode: 'wan', wan_id: 'default', interface: '' } });
  // One that was typed is the way out for every source.
  await rig.edit('Office');
  await iface.fill('eth1');
  await source.selectOption('interface');
  await expect(iface).toHaveValue('eth1');
  await source.selectOption('http');
  await rig.save();
  await expect(rig.editor).toBeHidden();
  expect(rig.writes[1].data).toMatchObject({ source_mode: 'http', interface: 'eth1' });
  // Without a WAN the source is an interface at once.
  rig.wans = [];
  await rig.button(rig.header, '刷新状态', 'Refresh').click();
  await expect(async () => {
    await rig.add();
    await expect(source).toHaveValue('interface', { timeout: 300 });
  }).toPass();
  await expect(iface).toHaveValue('eth0');
});

test('DDNS page keeps the headers of a webhook and an API address for each provider', async ({ page }, testInfo) => {
  const headers = { 'X-Zone': 'home', Accept: 'application/json' };
  const rig = await openDdns(page, testInfo, [
    ddnsProfile('hook', { provider: 'webhook', ttl: 300, webhook_url: 'https://hook.example/update', webhook_method: 'POST', webhook_headers: headers }),
    ddnsProfile('cloud', { api_base: 'https://proxy.example/cf' })
  ], ddnsStatus(['hook', 'cloud']));
  const provider = rig.field('服务商', 'Provider'), api = rig.field('API 地址', 'API Base URL'), domain = rig.field('主域名 / 完整域名', 'Domain / FQDN');
  await rig.edit('hook');
  // A webhook has its URL and no use for an API address.
  await expect(api).toBeHidden();
  await domain.fill('hook2.example.com');
  await rig.save();
  await expect(rig.editor).toBeHidden();
  expect(rig.writes[0].data).toMatchObject({ domain: 'hook2.example.com', webhook_headers: headers });
  // They are the webhook's alone.
  await rig.edit('hook');
  await provider.selectOption('aliyun');
  await rig.save();
  await expect(rig.editor).toBeHidden();
  expect(rig.writes[1].data.provider).toBe('aliyun');
  expect(rig.writes[1].data).not.toHaveProperty('webhook_headers');

  await rig.edit('cloud');
  await expect(api).toBeVisible();
  await expect(api).toHaveValue('https://proxy.example/cf');
  await provider.selectOption('dnspod');
  await expect(api).toHaveValue('');
  await provider.selectOption('cloudflare');
  await expect(api).toHaveValue('https://proxy.example/cf');
  await provider.selectOption('huaweicloud');
  await rig.save();
  await expect(rig.editor).toBeHidden();
  expect(rig.writes[2].data.api_base || '').toBe('');
});

test('DDNS page takes no typing into an editor being saved and opens no other one', async ({ page }, testInfo) => {
  const rig = await openDdns(page, testInfo, [ddnsProfile('home'), ddnsProfile('office')], ddnsStatus(['home', 'office']));
  const name = rig.field('名称', 'Name'), domain = rig.field('主域名 / 完整域名', 'Domain / FQDN');
  for (const failing of [true, false]) {
    let release;
    rig.failing = failing;
    rig.hold = new Promise((resolve) => { release = resolve; });
    await rig.edit('home');
    await domain.fill('changed.example.com');
    await rig.save();
    await expect(rig.button(rig.row('office'), '编辑', 'Edit')).toBeDisabled();
    await expect(rig.button(rig.row('office'), '凭据', 'Credentials')).toBeDisabled();
    await expect(domain.click({ timeout: 500 }).then(() => 'clicked', () => 'refused')).resolves.toBe('refused');
    await page.keyboard.type('lost');
    await expect(domain).toHaveValue('changed.example.com');
    release();
    if (failing) {
      // What was not saved stays, and can be changed.
      await expect(page.locator('.toast').last()).toContainText('the disk is full');
      await domain.fill('again.example.com');
      await expect(rig.editor.locator('.ddns-editor-head .veer-status')).toBeVisible();
      await rig.button(rig.editor, '取消', 'Cancel').click();
    }
    await expect(rig.editor).toBeHidden();
  }
  expect(rig.writes.map((write) => write.data.domain)).toEqual(['changed.example.com', 'changed.example.com']);
  await rig.edit('office');
  await expect(name).toHaveValue('office');
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500/.test(entry)));
});

test('DDNS history tells what started an update in the language of the panel', async ({ page }, testInfo) => {
  const at = 1765500000000;
  const names = { address_event: ['地址变化', 'Address Change'], schedule: ['定期检查', 'Schedule'], manual: ['手动', 'Manual'], reconcile: ['启动检查', 'Startup'], wan_event: ['wan_event', 'wan_event'] };
  const history = Object.keys(names).map((trigger, i) => ({ at: at - i * 1000, profile: 'home', name: 'home', fqdn: 'home.example.com', trigger, family: i === 1 ? 'ipv6' : 'ipv4', ip: i === 1 ? '2001:db8:1:2:3:4:5:6' : '203.0.113.7', result: i ? 'updated' : 'error',
    message: i ? 'record created' : longError }));
  const rig = await openDdns(page, testInfo, [ddnsProfile('home'), ddnsProfile('office')], ddnsStatus(['home', 'office'], { history }));
  const { frame } = rig;
  const lines = frame.locator('tbody').nth(1).locator('tr');
  await expect(lines).toHaveCount(history.length);
  const phone = testInfo.project.name !== 'desktop-chromium';
  // The width of a common phone, not only the narrowest one.
  if (phone) await page.setViewportSize({ width: 390, height: 844 });
  const first = localeOf(testInfo);
  for (const locale of [first, first === 'zh-CN' ? 'en-US' : 'zh-CN']) {
    await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
    const time = await page.evaluate(([at, locale]) => new Date(at).toLocaleString(locale), [at, locale]);
    await expect(lines.first()).toContainText(time);
    for (const [i, name] of Object.values(names).entries()) await expect(lines.nth(i)).toContainText(name[locale === 'zh-CN' ? 0 : 1]);
    await expectCleanLayout(page, frame, 'ddns history ' + locale);
    for (const box of await frame.locator('div:has(> .veer-table)').all()) {
      expect(await box.evaluate((el) => el.scrollWidth - el.clientWidth), 'table scrolls sideways').toBeLessThanOrEqual(1);
    }
    // The long message of one line does not break the names and addresses of the others.
    const broken = await frame.locator('tbody').evaluateAll((bodies) => bodies.flatMap((body) => Array.from(body.querySelectorAll('.veer-mono'))).filter((el) => {
      const range = document.createRange();
      range.selectNodeContents(el);
      return new Set(Array.from(range.getClientRects()).map((rect) => Math.round(rect.top))).size > 1;
    }).map((el) => el.textContent));
    expect(broken).toEqual([]);
    // Above its buttons, not at the other end of the column.
    if (!phone) {
      const head = frame.locator('thead').first().locator('th').last();
      await expect(head).toHaveCSS('text-align', 'right');
    }
    await page.screenshot({ path: testInfo.outputPath('ddns-history-' + locale + '.png'), fullPage: true });
  }
});

test('Multi-WAN page keeps long members, rules and events readable and guards edits, modes and evictions', async ({ page }, testInfo) => {
  test.setTimeout(150000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const wans = Array.from({ length: 8 }, (_, i) => ({ key: 'wan' + (i + 1), enabled: true, data: {
    name: i % 2 ? 'ISP-' + i : longKey + '-' + i, enabled: true, interface: 'enp3s0f1np1.40' + i, wan_id: i % 2 ? '' : longKey, source_ip: '', slot: i + 1, weight: 10 + i, tier: 1 + (i % 3),
    ipv6_mode: ['off', 'route', 'nptv6'][i % 3], ipv6_lan_prefix: i % 3 === 2 ? fullV6Prefix : '', ipv6_prefix: i % 3 === 2 ? fullV6Prefix : '',
    probe_mode: i === 7 ? 'ping' : ['http', 'tcp', 'ping'][i % 3], probe_targets: i === 7 ? ['223.5.5.5', '1.1.1.1'] : [longURL, longURL.replace('https', 'http')].slice(0, 1 + (i % 2)),
    probe_port: 443, expected_status: 0, resolver_ip: '', remark: longNode } }));
  const waiting = 'WAN wan3: NPTv6 waiting for the prefix the ISP delegates';
  const status = { enabled: true, active: true, healthy_wans: 6, enabled_wans: 8, active_tier: 1, active_rules: 15, total_rules: 15, steer_interfaces: ['br-lan'],
    warnings: ['WAN ' + longKey + ': NPTv6 prefix invalid: ' + fullV6Prefix, waiting], missing_interfaces: ['br-guest-' + longKey.slice(0, 20)],
    wans: wans.map((w, i) => ({ key: w.key, name: w.data.name, interface: w.data.interface, wan_id: w.data.wan_id, egress_id: 63001 + i, tier: w.data.tier, weight: w.data.weight,
      share_percent: Math.round(100 / 8), ring_slots: 32, role: ['active', 'standby', 'down', 'disabled'][i % 4], probe_mode: w.data.probe_mode, probe_targets: w.data.probe_targets,
      ipv6_mode: w.data.ipv6_mode, ipv6_lan_prefix: w.data.ipv6_lan_prefix, ipv6_prefix: i === 2 ? '' : w.data.ipv6_prefix, ipv6_note: i === 2 ? waiting : '',
      ...(i === 7 ? { wan_id: 'isp8', pd_prefix: '2001:db8:aa00::/56' } : {}), egress_target: { bytes_in: i === 3 ? 0 : 123456789 * (i + 1), bytes_out: i === 3 ? 0 : 987654321 * (i + 1), active_flows: 12, ipv6: { status: 'pending' } },
      tcp_latency: i % 2 ? undefined : { samples: 12345, late: 67, median_us: 23400, p90_us: 181000 },
      health: { ewma_rtt_ms: 12 + i, last_error: i % 4 === 2 ? longError : '', override_mode: i === 3 ? 'down' : 'auto' } })),
    events: Array.from({ length: 20 }, (_, i) => ({ at: Date.now() - i * 60000, kind: i % 2 ? 'failover' : 'probe_down', wan: wans[i % 8].key + '-' + longKey, detail: longError })) };
  const rules = Array.from({ length: 15 }, (_, i) => ({ key: 'rule' + (i + 1), enabled: i % 4 !== 3, data: {
    name: i % 2 ? 'bank-' + i : longKey + '-' + i, enabled: i % 4 !== 3, priority: 100 + i, match_type: ['dest_cidr', 'mac', 'source_cidr', 'interface'][i % 4],
    match_value: [fullV6Prefix, '02:11:22:33:44:55', '192.168.100.0/24', 'br-guest'][i % 4], action: ['wan', 'pool', 'direct', 'blackhole'][i % 4],
    target_wan: 'wan1', fallback: 'pool', pool_wans: wans.map((w) => w.key), remark: '' } }));
  const settings = { key: 'default', enabled: true, data: { enabled: true, lan_interfaces: ['br-lan', 'br-guest'], ipv6_lan_prefix: fullV6Prefix, sticky_mode: 'src_ip', fail_policy: 'fallback' } };
  const writes = [];
  const { frame, header } = await openPlugin(page, testInfo, 'multiwan', ({ method, kind, name, body }) => {
    if (kind === 'resources' && method === 'GET' && name === 'settings') return { records: [settings] };
    if (kind === 'resources' && method === 'GET' && name === 'wans') return { records: wans };
    if (kind === 'resources' && method === 'GET' && name === 'rules') return { records: rules };
    if (kind === 'actions' && name === 'status') return { result: status };
    writes.push({ method, kind, name, body });
    return {};
  }, locale);
  const wanRows = frame.locator('tbody').nth(0).locator('tr');
  const ruleRows = frame.locator('tbody').nth(1).locator('tr');
  await expect(wanRows).toHaveCount(8);
  await expect(ruleRows).toHaveCount(15);
  await expect(frame.locator('tbody').nth(2).locator('tr')).toHaveCount(20);
  await expectCleanLayout(page, frame, 'multiwan with long data');
  // What went up and down over the line. The host counts only when told to: a
  // line without figures shows none, not "0 B", and says where to turn them on.
  const traffic = (row) => wanRows.nth(row).locator('.mwan-traffic');
  await expect(traffic(0).locator('span')).toHaveText(['↑ 118 MiB', '↓ 942 MiB']);
  await expect(traffic(0).locator('.veer-tip')).toHaveCount(0);
  await expect(traffic(3)).toHaveText('- ?');
  await expectTip(page, frame, traffic(3).locator('.veer-tip'), text('内核流量统计', 'Kernel traffic counters'));
  for (const box of await frame.locator('div:has(> .veer-table)').all()) {
    expect(await box.evaluate((el) => el.scrollWidth - el.clientWidth), 'table scrolls sideways').toBeLessThanOrEqual(1);
  }
  await page.screenshot({ path: testInfo.outputPath('multiwan.png'), fullPage: true });
  await expectTip(page, frame, frame.locator('main > .veer-stack > .veer-context .mwan-title-row .veer-tip'), 'new_flows');
  await expect(frame.locator('.mwan-note.is-error')).toContainText(text('找不到这些 LAN 接口', 'LAN interfaces not found'));
  await expect(frame.locator('.mwan-notes')).toContainText(text('等待运营商分配 IPv6 前缀', 'waiting for the ISP to delegate an IPv6 prefix'));
  await expect(frame.locator('.mwan-notes')).not.toContainText(waiting);

  // Every row of the settings is full: no hole beside or between the fields.
  const lan = frame.getByLabel(text('受管 LAN 接口', 'Steered LAN Interfaces'), { exact: true });
  const holes = await frame.locator('.mwan-form-grid').filter({ has: lan }).evaluate((grid) => {
    const edge = grid.getBoundingClientRect(), rows = new Map();
    [...grid.children].forEach((el) => { const r = el.getBoundingClientRect(), key = Math.round(r.bottom); rows.set(key, Math.max(rows.get(key) || 0, r.right)); });
    return [...rows.values()].filter((right) => right < edge.right - 1).length;
  });
  expect(holes).toBe(0);

  // Unsaved settings survive a refresh and say so.
  await expect(lan).toHaveValue('br-lan, br-guest');
  await lan.fill('br-lan');
  await header.getByRole('button', { name: text('刷新', 'Refresh'), exact: true }).click();
  await expect(lan).toHaveValue('br-lan');
  await expect(frame.locator('.veer-card').filter({ has: lan }).locator('.mwan-title-row .veer-status')).toHaveText(text('未保存', 'Unsaved'));

  // Edit on the last member: the editor comes into view; fields follow the probe and IPv6 modes.
  const wanEd = frame.locator('.mwan-editor').nth(0);
  await wanRows.last().getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  await expect(wanEd).toBeInViewport();
  await expect(wanEd.getByLabel(text('显示名称', 'Display Name'), { exact: true })).toBeFocused();
  await expect(wanEd.getByLabel(text('成员标识', 'Member Key'), { exact: true })).toBeDisabled();
  await expect(wanEd.getByLabel(text('成员标识', 'Member Key'), { exact: true })).toHaveAttribute('title', text('标识创建后不能修改。', 'The key cannot change after creation.'));
  // The fixed key does not look like the fields beside it.
  const fixed = await wanEd.getByLabel(text('成员标识', 'Member Key'), { exact: true }).evaluate((el) => {
    const open = el.closest('.mwan-editor').querySelector('input.veer-input:not(:disabled):not([type=checkbox])');
    return { cursor: getComputedStyle(el).cursor, sameGround: getComputedStyle(el).backgroundColor === getComputedStyle(open).backgroundColor };
  });
  expect(fixed).toEqual({ cursor: 'not-allowed', sameGround: false });
  const probeMode = wanEd.getByLabel(text('探测协议', 'Probe Protocol'), { exact: true });
  const targets = wanEd.getByLabel(text('探测目标', 'Probe Targets'), { exact: true });
  const port = wanEd.getByLabel(text('TCP 默认端口', 'Default TCP Port'), { exact: true });
  const expected = wanEd.getByLabel(text('HTTP 期望状态码', 'Expected HTTP Status'), { exact: true });
  await expect(targets).toHaveValue('223.5.5.5, 1.1.1.1');
  await expect(port).toBeHidden();
  await probeMode.selectOption('http');
  await expect(targets).toHaveValue('');
  await expect(expected).toBeVisible();
  await expect(port).toBeHidden();
  await probeMode.selectOption('tcp');
  await expect(port).toBeVisible();
  await expect(expected).toBeHidden();
  await probeMode.selectOption('link');
  await expect(targets).toBeHidden();
  await probeMode.selectOption('ping');
  await expect(targets).toHaveValue('223.5.5.5, 1.1.1.1');
  const linePrefix = wanEd.getByLabel(text('线路 IPv6 前缀', 'Line IPv6 Prefix'), { exact: true });
  await wanEd.getByLabel(text('IPv6 出口模式', 'IPv6 Egress Mode'), { exact: true }).selectOption('off');
  await expect(linePrefix).toBeHidden();
  await wanEd.getByLabel(text('IPv6 出口模式', 'IPv6 Egress Mode'), { exact: true }).selectOption('nptv6');
  await expect(linePrefix).toBeVisible();
  // Left blank, the prefix of a line of wan_core follows what the ISP delegates.
  await expect(linePrefix).toHaveAttribute('placeholder', '2001:db8:aa00::/56');
  const wanID = wanEd.getByLabel(text('wan_core 状态 ID', 'wan_core Status ID'), { exact: true });
  await wanID.fill('isp9');
  await expect(linePrefix).toHaveAttribute('placeholder', text('自动', 'Automatic'));
  await wanID.fill('isp8');
  await expect(linePrefix).toHaveAttribute('placeholder', text('自动', 'Automatic') + ' (2001:db8:aa00::/56)');
  await wanID.fill('');
  await expectTip(page, frame, wanEd.locator('.mwan-label').filter({ hasText: text('优先级层级', 'Priority Tier') }).locator('.veer-tip'), '8');
  await expectCleanLayout(page, frame, 'multiwan editor');
  // Another member asks before the edits are dropped.
  await expect(wanEd.locator('.mwan-title-row .veer-status')).toBeVisible();
  await wanRows.first().getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  await expect(page.locator('#confirmMessage')).toContainText('wan8');
  await page.locator('#confirmCancelBtn').click();
  await expect(wanEd.getByLabel(text('显示名称', 'Display Name'), { exact: true })).toHaveValue('ISP-7');
  await wanRows.first().getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(wanEd.getByLabel(text('显示名称', 'Display Name'), { exact: true })).toHaveValue(longKey + '-0');
  await expect(wanEd.locator('.mwan-title-row .veer-status')).toBeHidden();
  await wanEd.getByRole('button', { name: text('取消', 'Cancel'), exact: true }).click();
  await expect(wanEd).toBeHidden();

  // A new rule: only the fields its action uses, with the fallback default following the action.
  const ruleEd = frame.locator('.mwan-editor').nth(1);
  await frame.getByRole('button', { name: text('添加规则', 'Add Rule'), exact: true }).click();
  await expect(ruleEd).toBeInViewport();
  const ruleKey = ruleEd.getByLabel(text('规则标识', 'Rule Key'), { exact: true });
  await expect(ruleKey).toBeFocused();
  await expect(ruleKey).toHaveValue('rule16');
  const target = ruleEd.getByLabel(text('指定 WAN 成员', 'Target WAN Member'), { exact: true });
  const fallback = ruleEd.getByLabel(text('目标不可用时回退', 'Fallback when Unavailable'), { exact: true });
  const pool = ruleEd.getByLabel(text('池成员', 'Pool WANs'), { exact: true });
  await expect(target.locator('option')).toHaveCount(8);
  await expect(fallback).toHaveValue('pool');
  await expect(pool).toBeHidden();
  const action = ruleEd.getByLabel(text('动作', 'Action'), { exact: true });
  await action.selectOption('pool');
  await expect(fallback).toHaveValue('direct');
  await expect(pool).toBeVisible();
  await expect(target).toBeHidden();
  await action.selectOption('direct');
  await expect(fallback).toBeHidden();
  await ruleEd.getByLabel(text('匹配类型', 'Match Type'), { exact: true }).selectOption('mac');
  await expect(ruleEd.getByLabel(text('匹配值', 'Match Value'), { exact: true })).toHaveAttribute('placeholder', '02:11:22:33:44:55');
  await ruleEd.getByRole('button', { name: text('取消', 'Cancel'), exact: true }).click();

  // Evicting and resetting ask first; Cancel sends nothing.
  await wanRows.first().getByRole('button', { name: text('驱逐流', 'Evict Flows'), exact: true }).click();
  await expect(page.locator('#confirmMessage')).toContainText('wan1');
  await page.locator('#confirmCancelBtn').click();
  await frame.getByRole('button', { name: text('驱逐全部流', 'Evict All Flows'), exact: true }).click();
  await expect(page.locator('#confirmSubmitBtn')).toHaveText(text('驱逐全部流', 'Evict All Flows'));
  await page.locator('#confirmCancelBtn').click();
  await frame.getByRole('button', { name: text('重置健康状态', 'Reset Health'), exact: true }).click();
  await expect(page.locator('#confirmMessage')).toBeVisible();
  await page.locator('#confirmCancelBtn').click();
  await ruleRows.first().getByRole('button', { name: text('删除', 'Delete'), exact: true }).click();
  await expect(page.locator('#confirmSubmitBtn')).toHaveText(text('删除', 'Delete'));
  await page.locator('#confirmCancelBtn').click();
  expect(writes).toEqual([]);
});

test('PPPoE page keeps a long session readable, explains locked fields and guards unsaved profile edits', async ({ page }, testInfo) => {
  test.setTimeout(150000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const base = { interface: 'enp3s0f1np1.409', mac_mode: 'manual', mac_address: '02:11:22:33:44:55', username: 'user-' + longKey + '@broadband.example.net', password: '__redacted__',
    service: longKey, auth: 'chap', timeout_ms: 700, negotiate_ipv4: true, negotiate_ipv6: true, request_pd: true, keepalive_interval_ms: 10000, keepalive_failure_threshold: 3,
    auto_redial: true, install_tunnel: true, local_interface: 'veerlocal0', tunnel_mtu: 1492, prepare_interfaces: true, prepare_local_mtu: true, prepare_wan_mtu: false,
    prepare_offloads: true, allow_unsafe_offloads: false, wan_core_sync: true, wan_core_apply: true };
  const profiles = [
    { key: 'default', enabled: true, data: base },
    { key: 'backup-line', enabled: true, data: { ...base, interface: 'eth1', mac_mode: 'interface', mac_address: '', username: 'backup', password: '', service: '', negotiate_ipv6: false, request_pd: false, prepare_interfaces: false, wan_core_sync: false } },
    { key: longKey, enabled: true, data: { ...base, username: longKey + '@' + longHost } }
  ];
  const now = new Date().toISOString();
  let online = true;
  let givenUp = false;
  const session = () => ({ profile_key: 'default', wan_id: 'default', session_id: 4660, session_id_hex: '1234', lcp_ready: !givenUp, phase: online ? 'session_ready' : 'disconnected', padt_sent: !online,
    interface: 'enp3s0f1np1.409', auth_sent: true, auth_method: 'chap', updated_at: now, ipcp: { address: '100.64.12.34' },
    ipv6cp: { phase: 'opened', link_local: 'fe80::1234:5678:9abc:def0', peer_link_local: 'fe80::ffff:eeee:dddd:cccc' },
    ipv6_ra: { router: 'fe80::ffff:eeee:dddd:cccc', prefix: fullV6Prefix, address: fullV6 },
    dhcpv6_pd: { phase: 'bound', address: fullV6, prefix: fullV6Prefix, renew_at: now, expires_at: now, dns_servers: [fullV6, fullV6], last_renew_error: longError },
    tunnel: { mode: 'tc-redirect-kfuncs-direct-' + longKey, prepared_l2_note: longError }, handoff_error: longError,
    frames: Array.from({ length: 30 }, (_, i) => ({ protocol: ['PADI', 'PADO', 'PADR', 'PADS', 'LCP', 'CHAP', 'IPCP', 'IPv6CP'][i % 8], event: i % 5 ? 'Configure-Request' : 'Configure-Nak-' + longKey, code: i })),
    tags: Array.from({ length: 12 }, (_, i) => ({ type: ['AC-Name', 'Service-Name', 'AC-Cookie', 'Host-Uniq'][i % 4], bytes: 64 + i, text: i % 2 ? longNode : longKey + '-' + longHost })) });
  const sessions = () => [
    { key: 'last', data: session() },
    { key: 'keepalive', data: { session_id: 4660, profile_key: 'default', phase: givenUp ? 'keepalive_confirm_timeout' : 'keepalive_ok', keepalive_failures: 0, keepalive_failure_threshold: 3, updated_at: now } },
    { key: 'redial_last', data: { phase: 'redial_ok', trigger: 'keepalive_failure_threshold_reached_' + longKey, error: longError, updated_at: now } }
  ];
  const writes = [];
  const { frame, header } = await openPlugin(page, testInfo, 'pppoe_client', ({ method, kind, name, key, payload }) => {
    if (kind === 'resources' && method === 'GET' && name === 'profiles') return key ? profiles.find((r) => r.key === key) : { records: profiles };
    if (kind === 'resources' && method === 'GET' && name === 'sessions') return { records: sessions() };
    if (kind === 'actions' && name === 'traffic_stats') return { result: online ? { available: true, profile_key: 'default', session_id: 4660, sampled_at_ms: Date.now(), rx_packets: 123456789, tx_packets: 98765432, rx_bytes: 987654321098, tx_bytes: 123456789012 } : { available: false, reason: 'no session' } };
    writes.push({ method, kind, name, key, payload });
    return {};
  }, locale);
  const profile = frame.getByRole('combobox', { name: text('配置', 'Profile'), exact: true });
  const iface = frame.getByRole('textbox', { name: text('接口', 'Interface'), exact: true });
  const note = frame.locator('.pppoe-note');
  const dirty = frame.locator('.pppoe-title-row > .veer-status');
  await expect(profile).toHaveValue('default');
  await expect(iface).toHaveValue('enp3s0f1np1.409');

  // Online: the long session fits, and the form says why it cannot be changed.
  await expect(frame.locator('.pppoe-runtime-status')).toHaveText(text('在线', 'Online'));
  await expect(frame.locator('.pppoe-runtime tbody').nth(0).locator('tr')).toHaveCount(30);
  await expect(frame.locator('.pppoe-runtime tbody').nth(1).locator('tr')).toHaveCount(12);
  await expect(frame.locator('.pppoe-error-banner')).toContainText('core exited with status 1');
  await expect(note).toHaveText(text('请先断开当前 PPPoE 会话，再修改配置或执行探测。', 'Disconnect the active PPPoE session before changing the profile or running probes.'));
  await expect(iface).toBeDisabled();
  await expectCleanLayout(page, frame, 'pppoe online with long data');
  for (const box of await frame.locator('div:has(> .veer-table)').all()) {
    expect(await box.evaluate((el) => el.scrollWidth - el.clientWidth), 'table scrolls sideways').toBeLessThanOrEqual(1);
  }
  await page.screenshot({ path: testInfo.outputPath('pppoe-online.png'), fullPage: true });
  // The details behind each stat are a list a touch screen can open; it stays open across redraws.
  const details = frame.locator('.pppoe-details');
  await details.locator('summary').click();
  await expect(details).toContainText('dhcpv6=bound');
  await frame.getByRole('button', { name: text('刷新状态', 'Refresh State'), exact: true }).click();
  await expect(frame.locator('.pppoe-details')).toHaveAttribute('open', '');
  await expectCleanLayout(page, frame, 'pppoe diagnostics');
  await expectTip(page, frame, frame.locator('.pppoe-title-row').filter({ hasText: text('配置', 'Profile') }).first().locator('.veer-tip'), text('保存会持久化配置', 'Save stores the profile'));
  // Disconnecting asks first; Cancel sends nothing.
  await header.getByRole('button', { name: text('断开', 'Disconnect'), exact: true }).click();
  await expect(page.locator('#confirmMessage')).toContainText('default');
  await page.locator('#confirmCancelBtn').click();

  // A session that was given up on is offline, not one whose check failed.
  givenUp = true;
  await frame.getByRole('button', { name: text('刷新状态', 'Refresh State'), exact: true }).click();
  await expect(frame.locator('.pppoe-runtime-status')).toHaveText(text('离线', 'Offline'));
  givenUp = false;

  // Offline: the form opens up.
  online = false;
  await frame.getByRole('button', { name: text('刷新状态', 'Refresh State'), exact: true }).click();
  await expect(note).toBeHidden();
  await expect(iface).toBeEnabled();
  // Clicking the label text focuses the field, not its "?".
  await frame.locator('.pppoe-label').filter({ hasText: text('接口', 'Interface') }).first().locator('span').first().click();
  await expect(iface).toBeFocused();
  await expect(frame.locator('#veer-tip-box')).toBeHidden();
  await expectTip(page, frame, frame.locator('.pppoe-label').filter({ hasText: text('Keepalive 间隔', 'Keepalive Interval') }).locator('.veer-tip'), 'LCP echo');
  const password = frame.getByLabel(text('密码', 'Password'), { exact: true });
  await expect(password).toHaveAttribute('placeholder', text('已保存，留空不变', 'Saved; leave empty to keep'));

  // Fields that need another one say so.
  const mac = frame.getByRole('textbox', { name: text('指定 MAC', 'Manual MAC'), exact: true });
  await expect(mac).toBeEnabled();
  await frame.getByRole('combobox', { name: text('MAC 模式', 'MAC Mode'), exact: true }).selectOption('interface');
  await expect(mac).toBeDisabled();
  await expect(mac).toHaveAttribute('title', text('选择「手动 MAC」后可以填写。', 'Choose Manual MAC to enter one.'));
  const ipv6 = frame.getByRole('checkbox', { name: 'IPv6CP', exact: true });
  const pd = frame.getByRole('checkbox', { name: 'DHCPv6-PD', exact: true });
  await ipv6.uncheck();
  await expect(pd).not.toBeChecked();
  await pd.check();
  await expect(ipv6).toBeChecked();
  const localMtu = frame.getByRole('checkbox', { name: text('设置本地接口 MTU', 'Set Local MTU'), exact: true });
  await frame.getByRole('checkbox', { name: text('准备接口', 'Prepare interfaces'), exact: true }).uncheck();
  await expect(localMtu).toBeDisabled();
  await expect(frame.locator('.pppoe-check').filter({ has: localMtu })).toHaveAttribute('title', text('先开启「准备接口」。', 'Turn on Prepare interfaces first.'));
  // A disabled box's label is not a click target.
  expect(await localMtu.evaluate((el) => getComputedStyle(el.closest('label')).cursor)).not.toBe('pointer');
  const apply = frame.getByRole('checkbox', { name: text('应用 WAN Core', 'Apply WAN Core'), exact: true });
  await frame.getByRole('checkbox', { name: text('同步 WAN Core', 'Sync WAN Core'), exact: true }).uncheck();
  await expect(apply).toBeDisabled();
  await iface.fill('eth9');
  await expect(dirty).toHaveText(text('未保存', 'Unsaved'));

  // Another profile asks before dropping the edits; Keep Editing keeps them.
  await profile.selectOption('backup-line');
  await expect(page.locator('#confirmMessage')).toContainText('default');
  await page.locator('#confirmCancelBtn').click();
  await expect(profile).toHaveValue('default');
  await expect(iface).toHaveValue('eth9');
  await profile.selectOption('backup-line');
  await page.locator('#confirmSubmitBtn').click();
  await expect(iface).toHaveValue('eth1');
  await expect(frame.getByRole('textbox', { name: text('用户名', 'Username'), exact: true })).toHaveValue('backup');
  await expect(dirty).toBeHidden();
  await expect(password).toHaveAttribute('placeholder', text('宽带密码', 'Broadband password'));
  await expect(localMtu).toBeDisabled();
  // Without edits a switch loads at once.
  await profile.selectOption('default');
  await expect(iface).toHaveValue('enp3s0f1np1.409');
  await expect(page.locator('#confirmMessage')).toBeHidden();

  // Tunnel Probe installs the tunnel for the probe without ticking the box.
  const tunnel = frame.getByRole('checkbox', { name: text('安装隧道', 'Install Tunnel'), exact: true });
  await tunnel.uncheck();
  await frame.getByRole('button', { name: text('隧道探测', 'Tunnel Probe'), exact: true }).click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0]).toMatchObject({ kind: 'actions', name: 'traffic_probe', payload: { profile_key: 'default', install_tunnel: true } });
  await expect(tunnel).not.toBeChecked();
  await expectTip(page, frame, frame.locator('.pppoe-title-row').filter({ hasText: text('配置', 'Profile') }).first().locator('.veer-tip'), text('隧道探测', 'Tunnel Probe'));

  // The long-named profile loads after a confirm and still fits.
  await profile.selectOption(longKey);
  await page.locator('#confirmSubmitBtn').click();
  await expect(frame.getByRole('textbox', { name: text('用户名', 'Username'), exact: true })).toHaveValue(longKey + '@' + longHost);
  // A new profile has nothing to load and stores no password unless one is typed.
  await profile.selectOption('__new_profile__');
  const newKey = frame.getByRole('textbox', { name: text('配置', 'Profile'), exact: true });
  await expect(newKey).toBeFocused();
  const load = frame.getByRole('button', { name: text('加载配置', 'Load Profile'), exact: true });
  await expect(load).toBeDisabled();
  await expect(load).toHaveAttribute('title', text('新配置还没有保存，没有可载入的值。', 'This new profile is not saved yet, so there is nothing to load.'));
  await expect(password).toHaveAttribute('placeholder', text('宽带密码', 'Broadband password'));
  await expectCleanLayout(page, frame, 'pppoe offline form');
  await page.screenshot({ path: testInfo.outputPath('pppoe-offline.png'), fullPage: true });
  expect(writes).toHaveLength(1);
});

test('LAN page keeps long status and plans readable and guards unsaved edits when switching LANs', async ({ page }, testInfo) => {
  test.setTimeout(150000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const v6gw = '2001:0db8:85a3:1234:5678:9abc:def0:0001/64';
  const profiles = [
    { key: 'default', enabled: true, data: { lan_id: 'default', bridge: 'br-lan', ports: ['enp3s0f1np1', 'enp3s0f2np2', 'enp3s0f3np3', 'wlan0', 'lan-port-veth9'], addresses: ['192.168.100.1/24', v6gw],
      mtu: 1500, wan_ref: 'pppoe-wan', wan_egress_interface: 'pppoe-wan-tele', wan_egress_source_ip: '203.0.113.7', nat_type: 'full_cone', protocol: 'tcp+udp+icmp',
      dhcpv4_enabled: true, dns_mode: 'manual', dns_servers: [fullV6, '223.5.5.5'], dhcpv4_pool_start: '192.168.100.100', dhcpv4_pool_end: '192.168.100.200', ipv6_subnet_id: 4095 } },
    { key: 'iot', enabled: true, data: { lan_id: 'iot', bridge: 'br-iot', ports: ['eth3'], addresses: ['10.10.0.1/24'], mtu: 1500, wan_ref: 'pppoe-wan', dhcpv4_enabled: false, dns_mode: 'auto' } },
    { key: 'guest-' + longKey.slice(0, 40), enabled: true, data: { lan_id: 'guest-' + longKey.slice(0, 40), bridge: 'br-guest', ports: [], addresses: ['192.168.200.1/24'], dns_mode: 'auto' } }
  ];
  const members = Array.from({ length: 12 }, (_, i) => ({ name: ['enp3s0f' + i + 'np' + i, 'wlan' + i, 'veth-guest-' + i, 'tap10' + i + 'i0'][i % 4], kind: ['ethernet', 'wifi', 'veth', 'tap'][i % 4], oper_state: i % 5 ? 'up' : 'down', configured: i < 5, managed: i < 4, gro: i % 3 !== 0 }));
  const status = { key: 'default', enabled: true, data: { phase: 'applied', lan_id: 'default', bridge: 'br-lan', bridge_members: members, configured_ports: profiles[0].data.ports, managed_ports: profiles[0].data.ports.slice(0, 4),
    bridge_addresses: ['192.168.100.1/24', v6gw, 'fe80::1234:5678:9abc:def0/64'], member_gro: { required: true, members: members.slice(0, 6).map((m) => m.name), errors: [longError] }, wan_ref: 'pppoe-wan',
    dns: { mode: 'manual', servers: [fullV6, fullV6.replace('0db8', '0db9'), '223.5.5.5'] }, bridge_mtu: 1500, updated_at: new Date().toISOString(),
    missing_ports: ['enp9s0f9np9', 'lan-port-veth9'], failed_ports: [{ name: 'wlan0', error: longError }], cleanup_errors: [longError], last_error: longError } };
  const plans = { key: 'default', enabled: true, data: { enabled: true, parent_interface: 'enp3s0f1np1.4094', out_interface: 'pppoe-wan-tele', out_source_ip: '203.0.113.7', protocol: 'tcp+udp+icmp', nat_type: 'full_cone', redirect_mode: 'prepared_l2', note: longError } };
  const ipv6Plans = { key: 'default', enabled: true, data: { parent_prefix: '2001:0db8:85a3:1200:0000:0000:0000:0000/56', assigned_prefix: fullV6Prefix, target_interface: 'br-lan', enabled: true, last_error: longError } };
  const dhcpv4Plans = { key: 'default', enabled: true, data: { enabled: true, dns_mode: 'manual', dns_servers: [fullV6, '223.5.5.5'], pool_start: '192.168.100.100', pool_end: '192.168.100.200' } };
  const reservation = (n, address, remark) => ({ mac_address: '02:00:00:00:00:' + (16 + n).toString(16), ipv4_address: address, remark });
  const reserved = [reservation(0, '10.9.9.9', 'old subnet'), reservation(1, '192.168.100.5', longKey.slice(0, 64)), reservation(2, '192.168.100.6', '')];
  const reservations = { key: 'default', enabled: true, data: { lan_id: 'default', items: reserved } };
  dhcpv4Plans.data.reservations = reserved.slice(1);
  const lists = { profiles, status: [status], egress_nat_plans: [plans], ipv6_assignment_plans: [ipv6Plans], dhcpv4_plans: [dhcpv4Plans], reservations: [reservations] };
  const portStats = (name, i) => ({ name, up: true, statistics: { rx_packets: 1e6 * (i + 1), tx_packets: 2e6 * (i + 1), rx_bytes: 1e9 * (i + 1), tx_bytes: 3e9 * (i + 1), rx_errors: 0, tx_errors: 0 } });
  const writes = [];
  const { frame, header } = await openPlugin(page, testInfo, 'lan_core', ({ plugin, method, kind, name }) => {
    if (plugin === 'wan_core') return { records: [{ key: 'pppoe-wan', enabled: true, data: { phase: 'applied', usable: true } }, { key: longKey, enabled: true, data: { phase: 'down', usable: false } }] };
    if (kind === 'resources' && method === 'GET' && lists[name]) return { records: lists[name] };
    if (kind === 'actions' && name === 'traffic_stats') return { result: { available: true, profile_key: 'default', sampled_at_ms: Date.now(), total: { ports: members.slice(0, 6).map((m) => m.name), statistics: portStats('', 20).statistics }, ports: members.slice(0, 6).map((m, i) => portStats(m.name, i)) } };
    if (kind === 'actions' && name === 'dns_local_status') return { result: { provider: true, state: 'running', bridges: { 'br-lan': { available: false, code: 'not_bound', reason: longError } } } };
    writes.push({ method, kind, name });
    return {};
  }, locale, ['wan_core']);
  const picker = frame.locator('.veer-record-picker select').first();
  const ports = frame.getByRole('textbox', { name: text('LAN 端口', 'LAN Ports'), exact: true });
  const dirty = frame.locator('.lan-form-section .lan-title-row > .veer-status');
  await expect(picker).toHaveValue('default');
  await expect(ports).toHaveValue(profiles[0].data.ports.join(', '));
  await expect(frame.locator('.lan-effective-list').first().locator('.veer-badge')).toHaveCount(12);
  await expect(frame.locator('.lan-traffic-table tbody tr')).toHaveCount(6);
  await expect(frame.locator('.lan-output-card').first()).toContainText(text('找不到这些端口：enp9s0f9np9', 'Ports not found: enp9s0f9np9'));
  await expectCleanLayout(page, frame, 'lan with long data');
  for (const box of await frame.locator('div:has(> .veer-table)').all()) {
    expect(await box.evaluate((el) => el.scrollWidth - el.clientWidth), 'table scrolls sideways').toBeLessThanOrEqual(1);
  }
  await page.screenshot({ path: testInfo.outputPath('lan.png'), fullPage: true });

  // Fixed IPs: what the DHCPv4 plan carries is in force, an entry of another subnet waits.
  const fixed = frame.locator('.lan-reservations-card');
  await expect(fixed.locator('tbody .veer-status')).toHaveText([text('不在网段内', 'Outside subnet'), text('生效', 'Active'), text('生效', 'Active')]);

  // Help sits behind "?": the intro, a field, a checkbox, the overview and the traffic card.
  await expectTip(page, frame, frame.locator('.veer-context .lan-title-row .veer-tip'), 'Linux bridge');
  await expectTip(page, frame, frame.locator('.lan-field-label').filter({ hasText: text('LAN 端口', 'LAN Ports') }).locator('.veer-tip'), text('逗号分隔', 'Comma'));
  await expectTip(page, frame, frame.locator('.lan-check-field').filter({ hasText: text('自动下放 IPv6 PD', 'Auto IPv6 PD') }).locator('.veer-tip'), '/64');
  await expectTip(page, frame, frame.locator('.lan-overview .veer-tip').first(), 'bridge');
  await expectTip(page, frame, frame.locator('.lan-title-row').filter({ hasText: text('流量', 'Traffic') }).locator('.veer-tip'), text('成员口', 'member ports'));
  await expect(frame.getByRole('group', { name: text('协议', 'Protocols'), exact: true }).getByRole('checkbox')).toHaveCount(3);
  // Clicking the label text focuses the field, not its "?".
  await frame.locator('.lan-field-label').filter({ hasText: text('LAN 端口', 'LAN Ports') }).locator('span').first().click();
  await expect(ports).toBeFocused();
  await expect(frame.locator('#veer-tip-box')).toBeHidden();

  // Another LAN asks before the edits are dropped; Keep Editing keeps them.
  await ports.fill('eth9, eth10');
  await expect(dirty).toHaveText(text('未应用', 'Not applied'));
  await picker.selectOption('iot');
  await expect(page.locator('#confirmMessage')).toContainText('default');
  await page.locator('#confirmCancelBtn').click();
  await expect(picker).toHaveValue('default');
  await expect(ports).toHaveValue('eth9, eth10');
  // So does Load, which reads the stored profile back.
  await frame.locator('.lan-actions').getByRole('button', { name: text('加载配置', 'Load Profile'), exact: true }).click();
  await expect(page.locator('#confirmMessage')).toContainText('default');
  await page.locator('#confirmCancelBtn').click();
  await expect(ports).toHaveValue('eth9, eth10');
  await picker.selectOption('iot');
  await page.locator('#confirmSubmitBtn').click();
  await expect(ports).toHaveValue('eth3');
  await expect(dirty).toBeHidden();
  // Without edits a switch loads at once; a new LAN starts blank.
  await picker.selectOption('default');
  await expect(ports).toHaveValue(profiles[0].data.ports.join(', '));
  await expect(page.locator('#confirmMessage')).toBeHidden();

  // Teardown names the LAN and its bridge; Cancel sends nothing.
  await frame.locator('.lan-actions').getByRole('button', { name: text('拆除', 'Teardown'), exact: true }).click();
  await expect(page.locator('#confirmMessage')).toContainText('default');
  await expect(page.locator('#confirmMessage')).toContainText('br-lan');
  await page.locator('#confirmCancelBtn').click();
  await picker.selectOption({ index: 0 });
  await expect(frame.getByRole('textbox', { name: 'Bridge', exact: true })).toHaveValue('br-lan');
  await expectCleanLayout(page, frame, 'lan after switching');
  expect(writes).toEqual([]);
});

test('LAN page asks before an address leaves and says where the panel went', async ({ page }, testInfo) => {
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const profile = { key: 'default', enabled: true, data: { lan_id: 'default', bridge: 'br-lan', ports: ['eth1'], addresses: ['192.168.100.1/24', 'fd00::1/64'], dhcpv4_enabled: true, dns_mode: 'auto' } };
  const profiles = [profile, { key: 'iot', enabled: true, data: { lan_id: 'iot', bridge: 'br-iot', addresses: ['10.0.8.1/24'] } }];
  const status = { key: 'default', enabled: true, data: { phase: 'applied', lan_id: 'default', bridge: 'br-lan', bridge_addresses: ['192.168.100.1/24', 'fd00::1/64'] } };
  // What the plugin says an apply comes to.
  let check = {};
  let refusal = '';
  let fail = '';
  const applied = [];
  const { frame, header } = await openPlugin(page, testInfo, 'lan_core', ({ plugin, method, kind, name, payload }) => {
    if (plugin === 'wan_core') return { records: [] };
    if (kind === 'resources' && method === 'GET') return { records: name === 'profiles' ? profiles : name === 'status' ? [status] : [] };
    if (name === 'traffic_stats') return { result: { available: false } };
    if (name === 'dns_local_status') return { result: { provider: false, bridges: {} } };
    if (name === 'check_network') return refusal ? { status: 500, json: { error: refusal } } : { result: { lan_id: 'default', leaving_addresses: [], stored: false, ...check } };
    if (name !== 'apply_network') return undefined;
    applied.push(payload);
    if (check.lan_id) profiles.push({ key: check.lan_id, enabled: true, data: { ...payload, lan_id: check.lan_id } });
    else profile.data = payload;
    if (!fail) return { status: 'ok' };
    check = { stored: true };
    status.data = { ...status.data, phase: 'error', last_error: fail };
    return { status: 500, json: { error: fail } };
  }, locale, ['wan_core']);
  const addresses = frame.getByRole('textbox', { name: text('网关 CIDR', 'Gateway CIDRs'), exact: true });
  const apply = header.getByRole('button');
  await expect(addresses).toHaveValue('192.168.100.1/24, fd00::1/64');
  await expect(apply).toHaveText([text('更新网络', 'Update Network')]);

  // An apply that takes no address away asks nothing.
  await addresses.fill('192.168.100.1/23, FD00:0::1/64, 10.9.0.1/24');
  await apply.click();
  await expect.poll(() => applied.length).toBe(1);
  await expect(page.locator('#toastStack')).toContainText(text('LAN bridge 已应用', 'LAN bridge applied'));

  // A pool that does not go with the new address: the host would not serve it.
  const start = frame.getByRole('textbox', { name: text('地址池起点', 'Pool Start'), exact: true });
  await start.fill('192.168.100.100');
  refusal = 'control handler onAction failed: the DHCPv4 range has to lie in the network of 192.168.60.1/24 and leave out that address';
  await addresses.fill('192.168.60.1/24');
  await apply.click();
  await expect(page.locator('#toastStack')).toContainText(text('地址池必须在 192.168.60.1/24 所在的网段内', 'has to lie in the network of 192.168.60.1/24 and leave out that address. Change'));
  expect(applied).toHaveLength(1);
  refusal = '';
  await start.fill('');

  // An address that leaves is named together with what stays; Cancel sends nothing.
  check = { leaving_addresses: ['192.168.100.1', 'fd00::1', '10.9.0.1'] };
  await addresses.fill('192.168.60.1/24');
  await apply.click();
  const question = page.locator('#confirmMessage');
  await expect(question).toContainText('192.168.100.1, fd00::1, 10.9.0.1');
  await expect(question).toContainText('192.168.60.1');
  await page.locator('#confirmCancelBtn').click();
  await expect(question).toBeHidden();
  await expect(addresses).toHaveValue('192.168.60.1/24');
  expect(applied).toHaveLength(1);

  // The answer to a panel on the old address never arrives: that is no failure.
  const lost = '**/api/plugins/lan_core/actions/apply_network';
  await page.route(lost, (route) => { applied.push(route.request().postDataJSON().payload); return route.abort(); });
  await apply.click();
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => applied.length).toBe(2);
  expect(applied[1].addresses).toEqual(['192.168.60.1/24']);
  await expect(page.locator('#toastStack')).toContainText(text('请用 192.168.60.1 打开面板', 'Open the panel on 192.168.60.1'));
  await expect(frame.locator('.veer-context')).toContainText(text('地址已更换', 'Address changed'));
  await expect(frame.locator('body')).not.toContainText(text('应用失败', 'Apply failed'));
  await page.unroute(lost);
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/ERR_FAILED/.test(entry)));

  // Applied with a port missing is not simply applied.
  await frame.locator('.lan-actions').getByRole('button', { name: text('刷新状态', 'Refresh Status'), exact: true }).click();
  await addresses.fill('192.168.100.1/24, fd00::1/64, 10.9.0.1/24');
  check = {};
  status.data.phase = 'partial';
  status.data.missing_ports = ['eth1'];
  await apply.click();
  await expect.poll(() => applied.length).toBe(3);
  await expect(page.locator('#toastStack')).toContainText(text('已应用，但有问题', 'Applied, but not without problems'));
  await expect(frame.locator('.veer-context')).toContainText(text('部分应用', 'Partly applied'));
  await expectNoPageOverflow(page);

  // An apply that fails halfway has stored the form and changed the LAN: the
  // page shows both, not the state before.
  const dirty = frame.locator('.lan-form-section .lan-title-row > .veer-status');
  fail = 'plugin action failed: address already in use';
  await addresses.fill('192.168.100.1/24');
  await expect(dirty).toBeVisible();
  await apply.click();
  await expect.poll(() => applied.length).toBe(4);
  await expect(frame.locator('.lan-output-card').first()).toContainText('address already in use');
  await expect(frame.locator('.veer-context')).toContainText(text('应用失败', 'Apply failed'));
  await expect(dirty).toBeHidden();
  await expect(addresses).toHaveValue('192.168.100.1/24');
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500/.test(entry)));

  // A new LAN is shown under the key the plugin gave it.
  fail = '';
  check = { lan_id: 'guest' };
  const picker = frame.locator('.veer-record-picker').first();
  await picker.locator('select').selectOption('__veer_new_record__');
  await picker.getByRole('textbox').fill('Guest');
  await frame.getByRole('textbox', { name: 'Bridge', exact: true }).fill('br-guest');
  await apply.click();
  await expect.poll(() => applied.length).toBe(5);
  expect(applied[4].lan_id).toBe('Guest');
  await expect(picker.locator('select')).toHaveValue('guest');
  await expect(frame.getByRole('textbox', { name: 'Bridge', exact: true })).toHaveValue('br-guest');
  await expect(dirty).toBeHidden();
});

test('LAN page tells what became of a teardown and of the switch to its own DNS', async ({ page }, testInfo) => {
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const profile = { key: 'default', enabled: true, data: { lan_id: 'default', bridge: 'br-lan', ports: ['eth1'], addresses: ['192.168.100.1/24'], dhcpv4_enabled: true, dns_mode: 'auto' } };
  const status = { key: 'default', enabled: true, data: { phase: 'applied', lan_id: 'default', bridge: 'br-lan', bridge_addresses: ['192.168.100.1/24'], dns: { mode: 'auto', effective: ['192.0.2.53'] } } };
  let stored = false;
  const applied = [];
  const { frame } = await openPlugin(page, testInfo, 'lan_core', ({ plugin, method, kind, name, payload }) => {
    if (plugin === 'wan_core') return { records: [] };
    if (kind === 'resources' && method === 'GET') return { records: name === 'profiles' ? [profile] : name === 'status' ? [status] : [] };
    if (name === 'traffic_stats') return { result: { available: false } };
    if (name === 'dns_local_status') return { result: { provider: true, bridges: { 'br-lan': { available: true } } } };
    if (name === 'check_network') return { result: { lan_id: 'default', leaving_addresses: [], stored: stored && applied.length > 0 } };
    if (name === 'apply_network') {
      applied.push(payload);
      return { status: 500, json: { error: 'plugin action failed: netlink: device or resource busy' } };
    }
    if (name === 'teardown') {
      status.data = { phase: 'delete_partial', lan_id: 'default', bridge: 'br-lan', last_error: 'eth1 could not be detached' };
      return { status: 'ok' };
    }
    return undefined;
  }, locale, ['wan_core']);
  const mode = frame.getByRole('combobox', { name: text('DNS 下发', 'DNS Distribution'), exact: true });
  const localDNS = frame.getByRole('button', { name: text('改用本机 DNS', 'Use this router as DNS'), exact: true });
  const context = frame.locator('.veer-context');
  const toasts = page.locator('#toastStack');
  await expect(mode).toHaveValue('auto');

  // A switch that was not stored is taken back in the form; one that was, for
  // the plugin to try again, stays.
  await localDNS.click();
  await expect.poll(() => applied.length).toBe(1);
  await expect(context).toContainText(text('应用失败', 'Apply failed'));
  await expect(mode).toHaveValue('auto');
  stored = true;
  await localDNS.click();
  await expect.poll(() => applied.length).toBe(2);
  expect(applied[1].dns_mode).toBe('local');
  await expect(localDNS).toBeEnabled();
  await expect(mode).toHaveValue('local');

  // What a teardown leaves behind is said.
  const question = page.locator('#confirmMessage');
  const teardown = frame.locator('.lan-actions').getByRole('button', { name: text('拆除', 'Teardown'), exact: true });
  await teardown.click();
  await expect(question).toContainText(text('就连不上了', 'out of reach'));
  await page.locator('#confirmSubmitBtn').click();
  await expect(toasts).toContainText(text('没有全部清理干净', 'not everything could be removed'));
  await expect(context).toContainText(text('已禁用，有残留', 'Disabled, with leftovers'));

  // It may take the address of the panel along: no answer is no failure.
  await page.route('**/api/plugins/lan_core/actions/teardown', (route) => route.abort());
  await teardown.click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(toasts).toContainText(text('LAN 网络应该已经禁用', 'the LAN network has probably been disabled'));
  await expect(context).toContainText(text('没有收到结果', 'No result arrived'));
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500|ERR_FAILED/.test(entry)));
});

test('LAN page adds, changes and deletes fixed IPs without an apply', async ({ page }, testInfo) => {
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  let items = [];
  let serving = true;
  let refuse = '';
  const calls = [];
  const profile = { key: 'default', enabled: true, data: { lan_id: 'default', bridge: 'br-lan', ports: ['eth1'], addresses: ['fd00::1/64', '192.168.100.1/24'], dhcpv4_enabled: true, dns_mode: 'auto' } };
  const { frame } = await openPlugin(page, testInfo, 'lan_core', ({ plugin, method, kind, name, payload }) => {
    if (plugin === 'wan_core') return { records: [] };
    if (kind === 'resources' && method === 'GET') {
      if (name === 'profiles') return { records: [profile, { key: 'guest', enabled: true, data: { lan_id: 'guest', bridge: 'br-guest', addresses: ['10.0.0.1/24'] } }] };
      if (name === 'reservations') return { records: items.length ? [{ key: 'default', enabled: true, data: { lan_id: 'default', items } }] : [] };
      if (name === 'dhcpv4_plans') return { records: [{ key: 'default', enabled: serving, data: { enabled: serving, bridge: 'br-lan', ...(items.length ? { reservations: items } : {}) } }] };
      return { records: [] };
    }
    if (name === 'traffic_stats') return { result: { available: false } };
    if (name === 'dns_local_status') return { result: { provider: false, bridges: {} } };
    calls.push({ kind, name, payload });
    if (refuse) return { status: 500, json: { error: refuse } };
    if (name === 'set_reservation') items = items.filter((item) => item.mac_address !== payload.mac_address).concat({ mac_address: payload.mac_address, ipv4_address: payload.ipv4_address, remark: payload.remark });
    if (name === 'delete_reservation') items = items.filter((item) => item.mac_address !== payload.mac_address);
    return { status: 'ok' };
  }, locale, ['wan_core']);
  const card = frame.locator('.lan-reservations-card');
  const editor = card.locator('.lan-reservation-editor');
  const button = (scope, a, b) => scope.getByRole('button', { name: text(a, b), exact: true });
  const mac = editor.getByRole('textbox', { name: 'MAC', exact: true });
  const address = editor.getByRole('textbox', { name: text('地址', 'Address'), exact: true });
  const remark = editor.getByRole('textbox', { name: text('备注', 'Remark'), exact: true });
  await expect(card).toContainText(text('还没有固定 IP', 'No fixed IPs yet'));
  await expect(editor).toBeHidden();

  // What is wrong is said before anything is sent; the text goes when it is fixed.
  await clickFar(button(card, '添加', 'Add'));
  await expect(mac).toBeFocused();
  for (const [badMac, badAddress, message] of [
    ['', '192.168.100.20', text('MAC 地址', 'MAC address')],
    ['ff:ff:ff:ff:ff:ff', '192.168.100.20', text('MAC 地址', 'MAC address')],
    ['02-00-00-00-00-0A', '192.168.100', text('IPv4 地址', 'IPv4 address')],
    ['02-00-00-00-00-0A', '192.168.101.20', text('不在 LAN 网段 192.168.100.1/24 内', 'outside the LAN subnet 192.168.100.1/24')]
  ]) {
    await mac.fill(badMac);
    await address.fill(badAddress);
    await button(editor, '保存', 'Save').click();
    await expect(editor.locator('.lan-runtime-note')).toContainText(message);
  }
  expect(calls).toEqual([]);
  await expectCleanLayout(page, frame, 'fixed IP editor with an error');

  // Enter saves; the MAC goes out in one form.
  await address.fill('192.168.100.20');
  await remark.fill('printer');
  await remark.press('Enter');
  await expect(editor).toBeHidden();
  expect(calls.splice(0)).toEqual([{ kind: 'actions', name: 'set_reservation', payload: { lan_id: 'default', mac_address: '02:00:00:00:00:0a', ipv4_address: '192.168.100.20', remark: 'printer' } }]);
  await expect(card.locator('tbody tr')).toHaveCount(1);
  await expect(card.locator('tbody .veer-status')).toHaveText(text('生效', 'Active'));
  await expect(page.locator('#toastStack')).toContainText('192.168.100.20');

  // Another device cannot take the address.
  await button(card, '添加', 'Add').click();
  await mac.fill('020000000b0b');
  await address.fill('192.168.100.20');
  await button(editor, '保存', 'Save').click();
  await expect(editor.locator('.lan-runtime-note')).toContainText('printer');
  await mac.press('Escape');
  await expect(editor).toBeHidden();

  // Edit keeps the device; a refusal stays in the form and the entry as it was.
  await button(card.locator('tbody'), '修改', 'Edit').click();
  await expect(mac).toHaveValue('02:00:00:00:00:0a');
  await expect(mac).toHaveAttribute('readonly', '');
  await address.fill('192.168.100.1');
  refuse = '192.168.100.1 is the router\'s own address';
  await button(editor, '保存', 'Save').click();
  await expect(editor.locator('.lan-runtime-note')).toContainText('router');
  await expect(card.locator('tbody')).toContainText('192.168.100.20');
  refuse = '';
  // The browser reports the refused request itself.
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500/.test(entry)));
  await address.fill('192.168.100.21');
  await button(editor, '保存', 'Save').click();
  await expect(card.locator('tbody')).toContainText('192.168.100.21');
  expect(calls.splice(0).map((call) => call.payload.ipv4_address)).toEqual(['192.168.100.1', '192.168.100.21']);

  // The LAN form is not dirty from this, and a LAN without DHCPv4 says so.
  await expect(frame.locator('.lan-form-section .lan-title-row > .veer-status')).toBeHidden();
  serving = false;
  await frame.locator('.lan-actions').getByRole('button', { name: text('刷新状态', 'Refresh Status'), exact: true }).click();
  await expect(card).toContainText(text('没有启用 DHCPv4', 'DHCPv4 is off'));
  await expect(card.locator('tbody .veer-status')).toHaveText(text('未生效', 'Inactive'));
  await expectCleanLayout(page, frame, 'fixed IPs');
  await page.screenshot({ path: testInfo.outputPath('lan-fixed-ips.png'), fullPage: true });

  // Another LAN has its own list.
  const picker = frame.locator('.veer-record-picker select').first();
  await picker.selectOption('guest');
  await expect(card.locator('tbody tr')).toHaveCount(0);
  await picker.selectOption('default');
  await expect(card.locator('tbody tr')).toHaveCount(1);

  // Delete names the device and the address; Cancel sends nothing.
  await button(card.locator('tbody'), '删除', 'Delete').click();
  await expect(page.locator('#confirmMessage')).toContainText('printer');
  await expect(page.locator('#confirmMessage')).toContainText('192.168.100.21');
  await page.locator('#confirmCancelBtn').click();
  expect(calls).toEqual([]);
  await button(card.locator('tbody'), '删除', 'Delete').click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(card).toContainText(text('还没有固定 IP', 'No fixed IPs yet'));
  expect(calls).toEqual([{ kind: 'actions', name: 'delete_reservation', payload: { lan_id: 'default', mac_address: '02:00:00:00:00:0a' } }]);
});

test('DNS page fetches lists over a chosen way, takes uploaded files and shows what a lookup did', async ({ page }, testInfo) => {
  test.setTimeout(120000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const records = {
    settings: [{ key: 'default', enabled: true, data: { enabled: true, listen_interfaces: ['br-lan'], port: 53 } }],
    upstreams: [{ key: 'default', enabled: true, data: { servers: ['223.5.5.5'] } }, { key: 'abroad', enabled: true, data: { servers: ['1.1.1.1'], interface: 'veer-vpn-tokyo', through_exit: true } }],
    rules: [
      { key: 'ads', enabled: true, data: { name: 'Ads', action: 'block', domains: [], url: 'https://lists.example/hosts.txt', interval_hours: 24, proxy: 'http://192.168.1.2:3128', proxy_username: 'veer', proxy_password: '__redacted__' } },
      { key: 'cn', enabled: true, data: { name: 'China', action: 'allow', domains: [], file: 'geosite.dat', category: 'cn' } }
    ],
    hosts: []
  };
  let files = [{ area: 'rulesets', name: 'geosite.dat', bytes: 6291456, sha256: 'a', updated_at: '2026-12-20T00:00:00Z' }];
  const state = { status: { state: 'running', listeners: [], problems: [], restarts: 0 }, stats: null, exits: { state: 'active', error: '' }, updating: {},
    lists: { ads: { state: 'ok', format: 'text', entries: 1200, skipped: 0, revision: 2, fetched_at: 1765500000000, next_at: 1765590300000 }, cn: { state: 'ok', format: 'geosite', entries: 5600, skipped: 0, revision: 1, fetched_at: 1765500000000, next_at: 0 } } };
  const exits = {
    'kept.example': { state: 'kept', addresses: 2, kept: 2, error: '' },
    'full.example': { state: 'partly', addresses: 2, kept: 1, error: 'the table is full' },
    'plain.example': null
  };
  const writes = [], uploads = [], removed = [], refreshed = [];
  let statusReads = 0;
  const { frame } = await openPlugin(page, testInfo, 'dns_core', ({ method, kind, name, key, body, payload }) => {
    if (kind === 'resources' && method === 'GET') return { records: records[name] || [] };
    if (kind === 'resources') {
      const recordKey = key || body.key;
      writes.push({ key: recordKey, data: body.data });
      const data = { ...body.data };
      if (data.proxy_password || data.proxy_password === undefined && name === 'rules' && records.rules.some((record) => record.key === recordKey && record.data.proxy_password)) data.proxy_password = '__redacted__';
      records[name] = records[name].filter((record) => record.key !== recordKey).concat([{ key: recordKey, enabled: true, data }]);
      return {};
    }
    if (kind === 'files') {
      if (method === 'PUT') {
        uploads.push(key);
        files = files.filter((file) => file.name !== key).concat([{ area: 'rulesets', name: key, bytes: 16, sha256: 'b', updated_at: '2026-12-20T00:00:00Z' }]);
        return files.at(-1);
      }
      if (method === 'DELETE') { removed.push(key); files = files.filter((file) => file.name !== key); return { deleted: true }; }
      return { area: 'rulesets', files };
    }
    if (name === 'status') { statusReads++; return { result: state }; }
    if (name === 'interfaces') return { result: { interfaces: [{ name: 'br-lan', up: true, addresses: ['192.168.1.1'], exit: null }, { name: 'wan2', up: false, addresses: ['198.51.100.4'], exit: null }, { name: 'veer-vpn-tokyo', up: true, addresses: ['10.9.0.2'], exit: 'tokyo' }] } };
    if (name === 'refresh_lists') { refreshed.push(payload); state.updating = { ads: { state: 'running', bytes: 0, total: 0 }, cn: { state: 'waiting' } }; return {}; }
    if (name === 'lookup') return { result: { name: payload.name, type: 'A', source: 'upstream', server: '1.1.1.1:53', upstream: 'abroad', rcode: 'NOERROR', elapsed_ms: 8, through_exit: exits[payload.name], answers: [{ type: 'A', ttl: 300, data: '192.0.2.1' }] } };
    return undefined;
  });
  const rules = frame.locator('section').filter({ has: frame.getByRole('button', { name: text('添加规则集', 'Add Rule Set'), exact: true }) });
  const row = (name) => rules.locator('tbody tr').filter({ hasText: name });
  const editor = rules.locator('.dns-editor');
  const box = (zhLabel, enLabel) => editor.getByRole('textbox', { name: text(zhLabel, enLabel), exact: true });
  const combo = (zhLabel, enLabel) => editor.getByRole('combobox', { name: text(zhLabel, enLabel), exact: true });
  const save = () => editor.getByRole('button', { name: text('保存', 'Save'), exact: true }).click();
  const source = combo('列表来源', 'List From');
  const url = box('订阅地址（可空）', 'Subscription URL (optional)');
  const category = box('geosite 分类', 'Geosite Categories');
  const openCategory = editor.getByRole('button', { name: text('填写 geosite 分类', 'Set Geosite Categories'), exact: true });
  await expect(row('Ads')).toContainText(text('文本', 'Text'));
  await expect(row('China')).toContainText('geosite.dat');

  // A list being read says so in its row, with how far it is, and the page
  // keeps asking until it is done.
  await row('Ads').getByRole('button', { name: text('立即更新', 'Update Now'), exact: true }).click();
  await expect(row('Ads').locator('.dns-updating')).toHaveText(text('更新中…', 'Updating…'));
  await expect(row('China')).toContainText(text('等待更新', 'Waiting to update'));
  expect(refreshed).toEqual([{ key: 'ads' }]);
  // Of the longest list there can be: the badge is at its widest.
  state.updating = { ads: { state: 'running', bytes: 32505856, total: 67108864 } };
  await expect(row('Ads').locator('.dns-updating')).toHaveText(text('更新中… 31.0 MiB / 64.0 MiB', 'Updating… 31.0 MiB / 64.0 MiB'));
  await expect(row('Ads')).toContainText('1,200');
  await expectCleanLayout(page, frame, 'dns list being read');
  state.updating = {};
  await expect(rules.locator('.dns-updating')).toHaveCount(0);
  const settled = statusReads;
  await page.waitForTimeout(2500);
  expect(statusReads - settled).toBeLessThanOrEqual(1);

  // An ordinary list: no category field, and its proxy keeps its password.
  await row('Ads').getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  await expect(source).toHaveValue('url');
  await expect(category).toBeHidden();
  await expect(openCategory).toBeVisible();
  await expect(box('代理用户名（可空）', 'Proxy User (optional)')).toHaveValue('veer');
  const password = editor.locator('input[type="password"]');
  await expect(password).toHaveValue('');
  await expect(password).toHaveAttribute('placeholder', text('已保存，留空不修改', 'Saved; leave empty to keep'));
  await url.fill('https://rules.example/geosite.dat');
  await expect(category).toBeVisible();
  await expect(openCategory).toBeHidden();
  await url.fill('https://lists.example/hosts.txt');
  await expect(category).toBeHidden();
  await openCategory.click();
  await expect(category).toBeFocused();
  // The interface is offered, exits marked, and any name may be typed.
  const listInterface = combo('下载接口（可空）', 'Download Interface (optional)');
  const offered = frame.locator('datalist#' + await listInterface.getAttribute('list') + ' option');
  await expect(offered).toHaveCount(3);
  await expect(offered.last()).toHaveAttribute('label', text('veer-vpn-tokyo · VPN 出口 tokyo · 10.9.0.2', 'veer-vpn-tokyo · VPN exit tokyo · 10.9.0.2'));
  await expect(offered.nth(1)).toHaveAttribute('label', text('wan2 · 198.51.100.4 · 未启用', 'wan2 · 198.51.100.4 · down'));
  await expect(frame.getByRole('combobox', { name: text('出口接口（可空）', 'Interface (optional)'), exact: true }).first()).toHaveAttribute('list', await listInterface.getAttribute('list'));
  await listInterface.fill('veer-vpn-tokyo');
  const proxy = combo('下载代理（可空）', 'Download Proxy (optional)');
  await proxy.fill('proxy.lan');
  await save();
  await expect(editor.locator('.dns-note.is-error')).toContainText('socks5://');
  expect(writes).toEqual([]);
  await proxy.fill('socks5://192.168.1.2:1080');
  await expectCleanLayout(page, frame, 'dns rule editor with a proxy');
  await page.screenshot({ path: testInfo.outputPath('dns-rule-proxy.png') });
  await save();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0]).toEqual({ key: 'ads', data: { name: 'Ads', action: 'block', clients: [], domains: [], url: 'https://lists.example/hosts.txt', file: '', category: '', interval_hours: 24, interface: 'veer-vpn-tokyo', proxy: 'socks5://192.168.1.2:1080', proxy_username: 'veer', enabled: true } });
  // Without the proxy its password goes as well.
  await expect(editor).toBeHidden();
  await row('Ads').getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  await proxy.fill('');
  await expect(password).toBeHidden();
  await save();
  await expect.poll(() => writes.length).toBe(2);
  expect(writes[1].data).toMatchObject({ proxy: '', proxy_username: '', proxy_password: '' });

  // A rule set that reads an uploaded file: its categories show at once, and
  // the file in use cannot be deleted.
  await expect(editor).toBeHidden();
  await row('China').getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  await expect(source).toHaveValue('file');
  await expect(url).toBeHidden();
  await expect(listInterface).toBeHidden();
  await expect(category).toHaveValue('cn');
  const fileSelect = combo('列表文件', 'List File');
  const removeFile = editor.getByRole('button', { name: text('删除文件', 'Delete File'), exact: true });
  await expect(fileSelect.locator('option')).toHaveText(['geosite.dat · 6.0 MiB']);
  await expect(removeFile).toBeDisabled();
  await expect(removeFile).toHaveAttribute('title', new RegExp('China'));
  await editor.getByRole('button', { name: text('取消', 'Cancel'), exact: true }).click();

  // Upload a file for a new rule set; the same name again asks first.
  await rules.getByRole('button', { name: text('添加规则集', 'Add Rule Set'), exact: true }).click();
  await box('名称', 'Name').fill('Trackers');
  await source.selectOption('file');
  const pick = editor.locator('input[type="file"]');
  await pick.setInputFiles({ name: 'My trackers.txt', mimeType: 'text/plain', buffer: Buffer.from('tracker.example\n') });
  await expect(fileSelect).toHaveValue('My-trackers.txt');
  expect(uploads).toEqual(['My-trackers.txt']);
  await expect(category).toBeHidden();
  await pick.setInputFiles({ name: 'My trackers.txt', mimeType: 'text/plain', buffer: Buffer.from('tracker.example\nads.example\n') });
  await expect(page.locator('#confirmMessage')).toContainText('My-trackers.txt');
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => uploads.length).toBe(2);
  await expect(removeFile).toBeEnabled();
  await expectCleanLayout(page, frame, 'dns rule editor with a file');
  await page.screenshot({ path: testInfo.outputPath('dns-rule-file.png') });
  await save();
  await expect.poll(() => writes.length).toBe(3);
  expect(writes[2]).toEqual({ key: 'trackers', data: { name: 'Trackers', action: 'block', clients: [], domains: [], url: '', file: 'My-trackers.txt', category: '', interval_hours: 24, interface: '', proxy: '', proxy_username: '', enabled: true } });
  // A file no rule set uses can go.
  files = files.concat([{ area: 'rulesets', name: 'old.srs', bytes: 900, sha256: 'c', updated_at: '2026-12-20T00:00:00Z' }]);
  await expect(editor).toBeHidden();
  await row('China').getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  await expect(fileSelect.locator('option')).toHaveCount(3);
  await fileSelect.selectOption('old.srs');
  await removeFile.click();
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => removed).toEqual(['old.srs']);
  await expect(fileSelect.locator('option')).toHaveCount(2);

  // The lookup says whether the addresses are behind the exit.
  const lookup = frame.locator('section').filter({ has: frame.getByRole('button', { name: text('解析', 'Look Up'), exact: true }) });
  const ask = async (name) => {
    await lookup.getByRole('textbox', { name: text('名字', 'Name'), exact: true }).fill(name);
    await lookup.getByRole('button', { name: text('解析', 'Look Up'), exact: true }).click();
  };
  const exit = lookup.locator('.dns-lookup-exit');
  await ask('kept.example');
  await expect(exit).toContainText(text('已登记 2 个地址', '2 addresses registered'));
  await ask('full.example');
  await expect(exit).toContainText(text('只登记了 1 / 2 个地址', '1 of 2 addresses registered'));
  await expect(lookup.locator('.dns-note.is-error')).toContainText('the table is full');
  await expectCleanLayout(page, frame, 'dns lookup with an exit');
  await page.locator('#toastStack').evaluate((stack) => stack.replaceChildren());
  await lookup.locator('tbody').scrollIntoViewIfNeeded();
  await page.screenshot({ path: testInfo.outputPath('dns-lookup-exit.png') });
  await ask('plain.example');
  await expect(lookup.locator('tbody')).toContainText('192.0.2.1');
  await expect(exit).toHaveCount(0);
});

test('DNS page logs queries, turns names into rules and takes encrypted upstreams', async ({ page }, testInfo) => {
  test.setTimeout(120000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const records = {
    settings: [{ key: 'default', enabled: true, data: { enabled: true, listen_interfaces: ['br-lan'], port: 53 } }],
    upstreams: [
      { key: 'default', enabled: true, data: { servers: ['223.5.5.5'] } },
      { key: 'abroad', enabled: true, data: { servers: ['https://doh.example/dns-query'], proxy: 'socks5://192.168.1.2:1080', proxy_username: 'veer', proxy_password: '__redacted__' } }
    ],
    rules: [
      { key: 'rules-0a1b2c3d', enabled: true, data: { name: '广告 Ads', action: 'block', domains: ['ads.example'] } },
      { key: 'work', enabled: true, data: { name: 'Work', action: 'allow', domains: ['corp.example'] } }
    ],
    hosts: []
  };
  const now = Date.now();
  const entry = (sequence, name, source, more) => ({ sequence, time: now - (100 - sequence) * 1000, client: '192.168.1.' + sequence, name, type: 'A', rcode: 'NOERROR', source, rule: null, upstream: null, server: null, elapsed_ms: 0, exit: null, ...more });
  let log = [
    entry(9, 'x.ads.example', 'blocked', { rule: 'rules-0a1b2c3d' }),
    entry(8, 'a-rather-long-label-of-a-content-network.region-eu-central-1.cdn.provider.example', 'upstream', { upstream: 'abroad', server: 'https://doh.example/dns-query', elapsed_ms: 23.4, exit: { addresses: 3, kept: 1 }, type: 'HTTPS' }),
    entry(7, 'nas.lan', 'hosts'),
    entry(6, 'vpn.corp.example', 'cache', { upstream: 'default' }),
    entry(5, 'gone.example', 'failed', { rcode: 'SERVFAIL', upstream: 'default', elapsed_ms: 5000 }),
    entry(4, 'old.example', 'stale', { upstream: 'default' }),
    entry(3, '7.1.168.192.in-addr.arpa', 'upstream', { type: 'PTR', rcode: 'NXDOMAIN', upstream: 'default', server: '223.5.5.5:53', elapsed_ms: 8 })
  ];
  const stats = { queries: 9, cache_hits: 2, cache_misses: 3, forwarded: 3, coalesced: 0, failed: 1, timeouts: 0, blocked: 1, stale: 4, refreshes: 6, connections: 2, cache: { entries: 4, capacity: 10000 }, rules: [],
    groups: [{ key: 'default', interface: '', upstreams: [{ server: '223.5.5.5:53', sent: 3, answered: 3, failed: 0, timeouts: 0, average_ms: 8, last_ms: 8, demoted: false, error: '' }] },
      { key: 'abroad', interface: '', upstreams: [{ server: 'https://doh.example/dns-query', sent: 2, answered: 0, failed: 2, timeouts: 0, average_ms: 0, last_ms: 0, demoted: false, error: "the server's certificate is for another name" }] }] };
  const writes = [], asked = [];
  const { frame } = await openPlugin(page, testInfo, 'dns_core', ({ method, kind, name, key, body, payload }) => {
    if (kind === 'resources' && method === 'GET') return { records: records[name] || [] };
    if (kind === 'resources') {
      const recordKey = key || body.key;
      writes.push({ method, resource: name, key: recordKey, data: body && body.data });
      const saved = records[name].some((record) => record.key === recordKey && record.data.proxy_password);
      records[name] = records[name].filter((record) => record.key !== recordKey);
      if (method !== 'DELETE') {
        // Like the host: a password left out is kept, and never shown.
        const data = { ...body.data };
        if (data.proxy_password || data.proxy_password === undefined && saved) data.proxy_password = '__redacted__';
        records[name].push({ key: recordKey, enabled: true, data });
      }
      return {};
    }
    if (kind === 'files') return { area: 'rulesets', files: [] };
    if (name === 'status') return { result: { status: { state: 'running', listeners: [], problems: [], restarts: 0 }, stats, exits: { state: 'active', error: '' }, updating: {}, lists: {} } };
    if (name === 'interfaces') return { result: { interfaces: [] } };
    if (name === 'clear_query_log') { log = []; return {}; }
    if (name === 'query_log') {
      asked.push(payload);
      const found = log.filter((item) => (!payload.search || item.name.includes(payload.search) || item.client.includes(payload.search) || (payload.rules || []).includes(item.rule))
        && (payload.result === 'all' || item.source === payload.result || payload.result === 'cache' && item.source === 'stale') && (!payload.before || item.sequence < payload.before));
      // Parts of five, whatever the page asks for.
      return { result: { enabled: true, capacity: 1000, total: log.length, entries: found.slice(0, 5), next: found.length > 5 ? found[4].sequence : null } };
    }
    return undefined;
  });
  const button = (scope, a, b) => scope.getByRole('button', { name: text(a, b), exact: true });
  const card = frame.locator('section').filter({ has: frame.getByRole('heading', { name: text('查询日志', 'Query Log'), exact: true }) });
  const row = (name) => card.locator('tbody tr').filter({ hasText: name });

  // Off by default; turning it on changes nothing else in the settings.
  await expect(card).toContainText(text('日志已关闭', 'The log is off'));
  await expect(button(card, '清空日志', 'Clear Log')).toBeHidden();
  expect(asked).toEqual([]);
  await clickFar(button(card, '开启日志', 'Turn Log On'));
  await expect(card.locator('tbody tr')).toHaveCount(5);
  expect(writes).toEqual([{ method: 'PUT', resource: 'settings', key: 'default', data: { enabled: true, listen_interfaces: ['br-lan'], port: 53, query_log: true } }]);
  await expect(button(card, '关闭日志', 'Turn Log Off')).toBeVisible();
  await expect(row('x.ads.example')).toContainText('广告 Ads');
  await expect(row('x.ads.example')).toContainText(text('已拦截', 'Blocked'));
  await expect(row('cdn.provider.example')).toContainText(text('登记了 1 / 3 个地址', '1 of 3 Registered'));
  await expect(row('cdn.provider.example')).toContainText('23.4');
  await expect(row('gone.example')).toContainText('SERVFAIL');
  await expect(row('nas.lan').getByRole('button')).toHaveCount(0);
  await clickFar(button(card, '更早的查询', 'Earlier Queries'));
  await expect(card.locator('tbody tr')).toHaveCount(7);
  await expect(button(card, '更早的查询', 'Earlier Queries')).toBeHidden();
  await expect(row('old.example')).toContainText(text('过期缓存', 'Stale Cache'));
  await expectCleanLayout(page, frame, 'dns query log');
  await page.locator('#toastStack').evaluate((stack) => stack.replaceChildren());
  await card.locator('tbody tr').first().scrollIntoViewIfNeeded();
  await page.screenshot({ path: testInfo.outputPath('dns-query-log.png') });

  // Search and filter are the plugin's work; a rule set is found by its name.
  const search = card.getByRole('textbox', { name: text('搜索', 'Search'), exact: true });
  await search.fill('广告');
  await expect(card.locator('tbody tr')).toHaveCount(1);
  expect(asked.at(-1)).toEqual({ search: '广告', result: 'all', limit: 50, rules: ['rules-0a1b2c3d'] });
  await search.fill('nothing');
  await expect(card).toContainText(text('没有符合条件的查询。', 'No query matches.'));
  await search.fill('');
  await card.getByRole('combobox', { name: text('结果', 'Result'), exact: true }).selectOption('cache');
  await expect(card.locator('tbody tr')).toHaveCount(2);
  await card.getByRole('combobox', { name: text('结果', 'Result'), exact: true }).selectOption('all');
  await expect(card.locator('tbody tr')).toHaveCount(5);

  // One click makes a rule; the row then offers the opposite, and a name
  // moves from one set to the other.
  writes.length = 0;
  const allow = text('放行', 'Allow'), block = text('拦截', 'Block');
  await clickFar(row('x.ads.example').getByRole('button', { name: allow, exact: true }));
  await expect(row('x.ads.example').getByRole('button', { name: block, exact: true })).toBeVisible();
  expect(writes).toEqual([{ method: 'POST', resource: 'rules', key: 'quick_allow', data: { name: text('快速放行', 'Quick Allow'), action: 'allow', enabled: true, domains: ['x.ads.example'] } }]);
  await expect(page.locator('#toastStack')).toContainText(text('已放行 x.ads.example。', 'x.ads.example is allowed.'));
  await clickFar(row('gone.example').getByRole('button', { name: block, exact: true }));
  await expect(row('gone.example').getByRole('button', { name: allow, exact: true })).toBeVisible();
  await clickFar(row('x.ads.example').getByRole('button', { name: block, exact: true }));
  await expect(row('x.ads.example').getByRole('button', { name: allow, exact: true })).toBeVisible();
  expect(writes.slice(1)).toEqual([
    { method: 'POST', resource: 'rules', key: 'quick_block', data: { name: text('快速拦截', 'Quick Block'), action: 'block', enabled: true, domains: ['gone.example'] } },
    { method: 'DELETE', resource: 'rules', key: 'quick_allow', data: null },
    { method: 'PUT', resource: 'rules', key: 'quick_block', data: { name: text('快速拦截', 'Quick Block'), action: 'block', enabled: true, domains: ['gone.example', 'x.ads.example'] } }
  ]);
  // Another rule set lets the name through: the page says so.
  await clickFar(row('vpn.corp.example').getByRole('button', { name: block, exact: true }));
  await expect(page.locator('#toastStack')).toContainText(text('规则集「Work」放行了 vpn.corp.example', 'the rule set "Work" allows vpn.corp.example'));
  // Nor does it write under an editor that is open.
  const rules = frame.locator('section').filter({ has: button(frame, '添加规则集', 'Add Rule Set') });
  await clickFar(rules.locator('tbody tr').filter({ hasText: text('快速拦截', 'Quick Block') }).getByRole('button', { name: text('编辑', 'Edit'), exact: true }));
  writes.length = 0;
  await clickFar(row('cdn.provider.example').getByRole('button', { name: block, exact: true }));
  await expect(page.locator('#toastStack')).toContainText(text('正在编辑', 'is being edited'));
  expect(writes).toEqual([]);
  await clickFar(rules.locator('.dns-editor').getByRole('button', { name: text('取消', 'Cancel'), exact: true }));

  await clickFar(button(card, '清空日志', 'Clear Log'));
  await expect(card).toContainText(text('还没有查询。', 'No queries yet.'));

  // Servers over TLS: what they need shows with the first of them.
  const upstream = frame.locator('section').filter({ has: button(frame, '保存上游', 'Save Upstreams') });
  const servers = upstream.getByRole('textbox', { name: text('服务器（每行一个）', 'Servers (one per line)'), exact: true });
  const bootstrap = upstream.getByRole('textbox', { name: text('引导服务器（可空）', 'Bootstrap Servers (optional)'), exact: true });
  const proxy = upstream.getByRole('combobox', { name: text('上游代理（可空）', 'Upstream Proxy (optional)'), exact: true });
  await expect(bootstrap).toBeHidden();
  await expect(proxy).toBeHidden();
  await servers.fill('223.5.5.5\ntls://dot.example');
  await expect(bootstrap).toBeVisible();
  await bootstrap.fill('223.5.5.5, 1.1.1.1');
  await proxy.fill('socks5://192.168.1.2:1080');
  await upstream.locator('input[type="password"]').fill('pa ss');
  await page.locator('#toastStack').evaluate((stack) => stack.replaceChildren());
  await clickFar(button(upstream, '保存上游', 'Save Upstreams'));
  await expect(page.locator('#toastStack')).toContainText(text('223.5.5.5 不是', '223.5.5.5 is neither'));
  await servers.fill('tls://dot.example\nhttps://doh.example:8443/dns-query');
  await page.locator('#toastStack').evaluate((stack) => stack.replaceChildren());
  await clickFar(button(upstream, '保存上游', 'Save Upstreams'));
  await expect(page.locator('#toastStack')).toContainText(text('填了代理密码就要填用户名', 'needs a user name'));
  await upstream.getByRole('textbox', { name: text('代理用户名（可空）', 'Proxy User (optional)'), exact: true }).fill('someone');
  await expectCleanLayout(page, frame, 'dns encrypted upstreams');
  await page.locator('#toastStack').evaluate((stack) => stack.replaceChildren());
  await proxy.scrollIntoViewIfNeeded();
  await page.screenshot({ path: testInfo.outputPath('dns-encrypted-upstreams.png') });
  expect(writes).toEqual([]);
  await clickFar(button(upstream, '保存上游', 'Save Upstreams'));
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0].data).toEqual({ servers: ['tls://dot.example', 'https://doh.example:8443/dns-query'], strategy: 'race', timeout_ms: 2000, interface: '', through_exit: false, bootstrap: ['223.5.5.5', '1.1.1.1'], proxy: 'socks5://192.168.1.2:1080', proxy_username: 'someone', proxy_password: 'pa ss' });

  // A group keeps its saved password, and loses it with the proxy.
  const groups = frame.locator('section').filter({ has: button(frame, '添加上游组', 'Add Group') });
  const editor = groups.locator('.dns-editor');
  await expect(groups.locator('tbody tr')).toContainText(text('经代理', 'Proxy'));
  await clickFar(groups.locator('tbody tr').getByRole('button', { name: text('编辑', 'Edit'), exact: true }));
  await expect(editor.locator('input[type="password"]')).toHaveAttribute('placeholder', text('已保存，留空不修改', 'Saved; leave empty to keep'));
  await clickFar(button(editor, '保存', 'Save'));
  await expect.poll(() => writes.length).toBe(2);
  expect('proxy_password' in writes[1].data).toBe(false);
  await expect(editor).toBeHidden();
  await clickFar(button(groups, '编辑', 'Edit'));
  await editor.getByRole('combobox', { name: text('上游代理（可空）', 'Upstream Proxy (optional)'), exact: true }).fill('');
  await clickFar(button(editor, '保存', 'Save'));
  await expect.poll(() => writes.length).toBe(3);
  expect(writes[2].data).toMatchObject({ proxy: '', proxy_username: '', proxy_password: '' });

  // The settings of the cache, and what the statistics say.
  const settings = frame.locator('section').filter({ has: frame.getByRole('spinbutton', { name: text('过期后仍可用（秒）', 'Usable After Expiry (s)'), exact: true }) });
  await settings.getByRole('spinbutton', { name: text('过期后仍可用（秒）', 'Usable After Expiry (s)'), exact: true }).fill('3600');
  const early = settings.getByRole('checkbox', { name: text('提前更新常用应答', 'Refresh Answers in Use Early'), exact: true });
  await clickFar(early);
  await expect(early).toBeChecked();
  // The settings are saved with the button in the page's header.
  await clickFar(page.locator('#tab-plugin-dns .plugin-header-actions').getByRole('button', { name: text('保存设置', 'Save Settings'), exact: true }));
  await expect.poll(() => writes.length).toBe(4);
  expect(writes[3].data).toMatchObject({ stale_seconds: 3600, prefetch: true, query_log: true });
  await expect(frame.locator('.dns-error-text')).toHaveText([text('服务器的证书属于另一个域名', "The server's certificate is for another name")]);
  await expectCleanLayout(page, frame, 'dns statistics of encrypted servers');
});

test('DNS page limits rule sets to clients, follows their VPN exits and looks names up as a client', async ({ page }, testInfo) => {
  test.setTimeout(120000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const wide = testInfo.project.name.startsWith('desktop');
  const records = {
    settings: [{ key: 'default', enabled: true, data: { enabled: true, listen_interfaces: ['br-lan'], port: 53 } }],
    upstreams: [{ key: 'default', enabled: true, data: { servers: ['223.5.5.5'] } }, { key: 'family', enabled: true, data: { servers: ['1.1.1.3'] } }],
    rules: [
      { key: 'ads', enabled: true, data: { name: 'Ads', action: 'block', domains: ['ads.example'] } },
      { key: 'kids', enabled: true, data: { name: 'Kids', action: 'forward', upstream: 'family', clients: ['aa:bb:cc:dd:ee:ff', '192.168.1.64/26', '2001:db8:85a3:1234:5678:9abc:def0:7334', '192.168.1.40'], domains: [] } }
    ],
    hosts: []
  };
  const server = (name) => ({ server: name, sent: 4, answered: 4, failed: 0, timeouts: 0, average_ms: 30, last_ms: 31, demoted: false, error: '' });
  const group = (key, iface, servers) => ({ key, interface: iface, upstreams: servers.map(server) });
  let follow = { state: 'off', exits: [] }, extra = [];
  const now = Date.now();
  const entry = (sequence, upstream, source) => ({ sequence, time: now, client: '192.168.1.' + sequence, name: 'site-' + sequence + '.example', type: 'A', rcode: source === 'failed' ? 'SERVFAIL' : 'NOERROR', source, rule: null, upstream, server: source === 'failed' ? null : '10.64.0.1:53', elapsed_ms: 30, exit: null });
  const writes = [], asked = [];
  const { frame, header } = await openPlugin(page, testInfo, 'dns_core', ({ method, kind, name, key, body, payload }) => {
    if (kind === 'resources' && method === 'GET') return { records: records[name] || [] };
    if (kind === 'resources') {
      const recordKey = key || body.key;
      writes.push({ resource: name, key: recordKey, data: body && body.data });
      records[name] = records[name].filter((record) => record.key !== recordKey).concat([{ key: recordKey, enabled: true, data: body.data }]);
      return {};
    }
    if (kind === 'files') return { area: 'rulesets', files: [] };
    if (name === 'status') return { result: { status: { state: 'running', listeners: [], problems: [], restarts: 0, follow },
      stats: { queries: 9, cache: { entries: 1, capacity: 10000 }, rules: [{ key: 'kids', hits: 7 }], groups: [group('default', '', ['223.5.5.5:53'])].concat(extra) }, updating: {}, lists: {} } };
    if (name === 'interfaces') return { result: { interfaces: [] } };
    if (name === 'query_log') return { result: { enabled: true, capacity: 1000, total: 3, entries: [entry(9, 'vpn:hk', 'upstream'), entry(8, 'vpn:home', 'failed'), entry(7, 'family', 'upstream')], next: null } };
    if (name === 'lookup') {
      asked.push(payload);
      if (payload.client === '10.9.9.9') return { status: 400, json: { error: 'client 10.9.9.9 is not on a LAN this server listens on' } };
      return { result: { name: payload.name, type: payload.type, source: 'upstream', server: '10.64.0.1:53', upstream: payload.client ? 'vpn:hk' : 'default', rcode: 'NOERROR', elapsed_ms: 31, answers: [{ type: 'A', ttl: 60, data: '203.0.113.7' }] } };
    }
    return undefined;
  });
  const button = (scope, a, b) => scope.getByRole('button', { name: text(a, b), exact: true });
  const box = (scope, a, b) => scope.getByRole('textbox', { name: text(a, b), exact: true });
  const shot = async (name, target) => {
    await page.locator('#toastStack').evaluate((stack) => stack.replaceChildren());
    for (const theme of process.env.VEER_E2E_SHOTS ? ['light', 'dark'] : []) {
      await page.evaluate((value) => window.VeerApp.setTheme(value), theme);
      await page.waitForTimeout(250);
      await target.screenshot({ path: testInfo.outputPath(name + '-' + theme + '.png') });
    }
    await page.evaluate(() => window.VeerApp.setTheme('light'));
  };

  // A row says who a rule set is for; one for everyone says nothing more.
  const rules = frame.locator('section').filter({ has: button(frame, '添加规则集', 'Add Rule Set') });
  const row = (name) => rules.locator('tbody tr').filter({ hasText: name });
  await expect(row('Kids')).toContainText(text('aa:bb:cc:dd:ee:ff, 192.168.1.64/26 等 4 个', 'aa:bb:cc:dd:ee:ff, 192.168.1.64/26 and more, 4 in all'));
  await expect(row('Kids')).toContainText(text('所有域名', 'All names'));
  await expect(row('Kids').locator('[title*="192.168.1.40"]')).toHaveCount(1);
  await expect(row('Ads').locator('.dns-log-below')).toHaveCount(0);

  // The editor: clients are checked before anything is sent, and stand in for domains.
  const editor = rules.locator('.dns-editor');
  await clickFar(row('Kids').getByRole('button', { name: text('编辑', 'Edit'), exact: true }));
  const clients = box(editor, '只对这些终端（每行一个，可空）', 'Only for these clients (one per line, optional)');
  await expect(clients).toHaveValue('aa:bb:cc:dd:ee:ff\n192.168.1.64/26\n2001:db8:85a3:1234:5678:9abc:def0:7334\n192.168.1.40');
  await expectTip(page, frame, editor.locator('.dns-field-label').filter({ hasText: text('只对这些终端', 'Only for these clients') }).locator('.veer-tip'), 'MAC');
  await expectCleanLayout(page, frame, 'dns rule set for clients');
  const area = (locator) => locator.evaluate((el) => { const r = el.getBoundingClientRect(); return { left: r.left, top: r.top, width: r.width, height: r.height }; });
  const [left, right] = [await area(box(editor, '域名（每行一个）', 'Domains (one per line)')), await area(clients)];
  expect(Math.abs(left.width - right.width) + Math.abs(left.height - right.height), 'domains and clients are as large').toBeLessThanOrEqual(2);
  expect(wide ? Math.abs(left.top - right.top) : Math.abs(left.left - right.left), 'side by side, or one under the other').toBeLessThanOrEqual(1);
  await shot('clients', rules);
  await clients.fill('192.168.1.40 192.168.1.300');
  await clickFar(button(editor, '保存', 'Save'));
  await expect(editor.locator('.dns-note.is-error')).toContainText(text('192.168.1.300 不是 IP、网段或 MAC 地址。', '192.168.1.300 is not an IP address, a network or a MAC address.'));
  await clients.fill('');
  await clickFar(button(editor, '保存', 'Save'));
  await expect(editor.locator('.dns-note.is-error')).toContainText(text('只对哪些终端', 'name the clients'));
  expect(writes).toEqual([]);
  await clients.fill('192.168.1.40, aa-bb-cc-dd-ee-ff\n192.168.2.0/24');
  await clickFar(button(editor, '保存', 'Save'));
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0]).toMatchObject({ resource: 'rules', key: 'kids', data: { clients: ['192.168.1.40', 'aa-bb-cc-dd-ee-ff', '192.168.2.0/24'], domains: [], action: 'forward', upstream: 'family' } });
  await expect(editor).toBeHidden();
  await expect(row('Kids')).toContainText('192.168.1.40, aa-bb-cc-dd-ee-ff, 192.168.2.0/24');

  // Following: off says nothing; then what the switch comes to, beside it.
  const settings = frame.locator('section').filter({ has: box(frame, '监听接口', 'Listen Interfaces') });
  const state = settings.locator('.dns-follow-state');
  const line = settings.locator('.dns-check').filter({ hasText: text('跟随终端的 VPN 出口', 'Follow the VPN exit of a client') });
  const toggle = settings.getByRole('checkbox', { name: text('跟随终端的 VPN 出口', 'Follow the VPN exit of a client'), exact: true });
  const stats = frame.locator('section').filter({ has: button(frame, '刷新状态', 'Refresh Status') });
  const refresh = () => clickFar(button(stats, '刷新状态', 'Refresh Status'));
  await expect(toggle).not.toBeChecked();
  await expect(state).toBeHidden();
  follow = { state: 'waiting', exits: [] };
  await clickFar(toggle);
  await expect(toggle).toBeChecked();
  await clickFar(button(header, '保存设置', 'Save Settings'));
  await expect.poll(() => writes.length).toBe(2);
  expect(writes[1]).toMatchObject({ resource: 'settings', data: { follow_exits: true, listen_interfaces: ['br-lan'] } });
  await expect(state.locator('.veer-status')).toHaveText(text('等待 VPN Core', 'Waiting for VPN Core'));
  await expect(state.locator('.veer-status')).toHaveAttribute('data-tone', 'warn');
  follow = { state: 'unread', exits: [] };
  await refresh();
  await expect(state.locator('.veer-status')).toHaveText(text('读不到 VPN Core 的分流', 'VPN Core cannot be read'));
  await expect(state.locator('.veer-status')).toHaveAttribute('data-tone', 'warn');
  follow = { state: 'idle', exits: [] };
  await refresh();
  await expect(state.locator('.veer-status')).toHaveText(text('没有要跟随的终端', 'No client to follow'));
  follow = { state: 'active', exits: [
    { key: 'hk', interface: 'veer-vpn-hk', servers: ['10.64.0.1:53', '[fd00:64::1]:53'], clients: 3 },
    { key: 'home', interface: '', servers: [], clients: 1 },
    { key: 'us', interface: 'veer-vpn-us', servers: [], clients: 2 }
  ] };
  extra = [group('vpn:hk', 'veer-vpn-hk', ['10.64.0.1:53', '[fd00:64::1]:53']), group('vpn:home', '', [])];
  await refresh();
  await expect(state.locator('.veer-status')).toHaveText(text('跟随中', 'Following'));
  await expect(state).toContainText(text('hk：DNS 10.64.0.1, [fd00:64::1]（3 条终端规则）', 'hk: DNS 10.64.0.1, [fd00:64::1] (client rules: 3)'));
  await expect(state).toContainText(text('home：出口没有生效', 'home: the exit is not applied'));
  await expect(state).toContainText(text('us：没有可用的 DNS 服务器', 'us: no usable DNS server'));
  await expect(state.locator('.veer-status')).toHaveAttribute('data-tone', 'warn');
  if (wide) {
    const middle = (locator) => locator.evaluate((el) => { const r = el.getBoundingClientRect(); return [r.left, (r.top + r.bottom) / 2]; });
    const [left, right] = [await middle(toggle), await middle(state.locator('.veer-status'))];
    expect(right[0], 'the state is beside its switch').toBeGreaterThan(left[0]);
    expect(Math.abs(right[1] - left[1]), 'on the same line, however many lines the exits take').toBeLessThanOrEqual(3);
  }
  await expectTip(page, frame, line.locator('.veer-tip'), text('不会改走默认线路', 'instead of taking the default uplink'));
  await expectCleanLayout(page, frame, 'dns following exits');
  await shot('follow', settings);

  // The groups of the exits go by the exit's name everywhere, never by their key.
  await expect(stats.getByRole('heading', { name: text('VPN 出口 hk · veer-vpn-hk', 'VPN exit hk · veer-vpn-hk'), exact: true })).toBeVisible();
  await expect(stats).toContainText(text('出口没有生效或没有 DNS 服务器', 'The exit is not applied or has no DNS server'));
  await shot('follow-stats', stats);

  const lookup = frame.locator('section').filter({ has: button(frame, '解析', 'Look Up') });
  await box(lookup, '名字', 'Name').fill('site.example');
  await clickFar(button(lookup, '解析', 'Look Up'));
  await expect(lookup).toContainText('203.0.113.7');
  await expect(lookup).not.toContainText(text('VPN 出口 hk', 'VPN exit hk'));
  await box(lookup, '终端 IP（可空）', 'Client IP (optional)').fill(' 192.168.1.40 ');
  await box(lookup, '终端 IP（可空）', 'Client IP (optional)').press('Enter');
  await expect(lookup).toContainText(text('上游 · 10.64.0.1:53 · VPN 出口 hk', 'Upstream · 10.64.0.1:53 · VPN exit hk'));
  expect(asked).toEqual([{ name: 'site.example', type: 'A' }, { name: 'site.example', type: 'A', client: '192.168.1.40' }]);
  await expectCleanLayout(page, frame, 'dns lookup as a client');
  await shot('lookup', lookup);
  await box(lookup, '终端 IP（可空）', 'Client IP (optional)').fill('10.9.9.9');
  await clickFar(button(lookup, '解析', 'Look Up'));
  await expect(lookup.locator('.dns-note.is-error')).toContainText('10.9.9.9');
  browserErrors.set(page, (browserErrors.get(page) || []).filter((item) => !/status of 400/.test(item)));

  const log = frame.locator('section').filter({ has: frame.getByRole('heading', { name: text('查询日志', 'Query Log'), exact: true }) });
  await clickFar(button(log, '开启日志', 'Turn Log On'));
  await expect(log.locator('tbody tr').filter({ hasText: 'site-9.example' })).toContainText(text('VPN 出口 hk', 'VPN exit hk'));
  await expect(log.locator('tbody tr').filter({ hasText: 'site-8.example' })).toContainText(text('VPN 出口 home', 'VPN exit home'));
  await expect(log.locator('tbody tr').filter({ hasText: 'site-7.example' })).toContainText('family');
  await expect(frame.locator('main')).not.toContainText('vpn:');
  await expectCleanLayout(page, frame, 'dns log with exits');
});

// The DNS page over records that are kept as they are written. `rig.hold` is
// waited for before a write is done; `rig.speak` changes the language.
async function openDns(page, testInfo, records, answers = {}) {
  let locale = localeOf(testInfo);
  const text = (a, b) => locale === 'zh-CN' ? a : b;
  records = { settings: [{ key: 'default', enabled: true, data: { enabled: true, listen_interfaces: ['br-lan'], port: 53, query_log: !!answers.query_log } }],
    upstreams: [{ key: 'default', enabled: true, data: { servers: ['223.5.5.5'] } }], rules: [], hosts: [], ...records };
  const rig = { records, hold: null, writes: [], text };
  const opened = await openPlugin(page, testInfo, 'dns_core', async ({ method, kind, name, key, body, payload }) => {
    if (kind === 'resources' && method === 'GET') return { records: records[name] || [] };
    if (kind === 'resources') {
      const recordKey = key || body.key;
      rig.writes.push({ method, resource: name, key: recordKey, data: body && body.data });
      if (rig.hold) await rig.hold;
      records[name] = records[name].filter((record) => record.key !== recordKey);
      if (method !== 'DELETE') records[name].push({ key: recordKey, enabled: true, data: body.data });
      return {};
    }
    if (kind === 'files') return { area: 'rulesets', files: [] };
    if (name === 'status') return { result: { status: { state: 'running', listeners: [], problems: answers.problems || [], restarts: 0 }, stats: null, exits: { state: 'active', error: '' }, updating: {}, lists: {} } };
    if (name === 'interfaces') return { result: { interfaces: [] } };
    return answers[name] ? { result: answers[name](payload) } : undefined;
  }, locale);
  const { frame } = opened;
  rig.button = (scope, zhName, enName) => scope.getByRole('button', { name: text(zhName, enName), exact: true });
  rig.box = (scope, zhName, enName) => scope.getByRole('textbox', { name: text(zhName, enName), exact: true });
  rig.card = (zhName, enName) => frame.locator('section').filter({ has: rig.button(frame, zhName, enName) });
  rig.row = (card, name) => card.locator('tbody tr').filter({ hasText: name });
  rig.wait = () => {
    let release;
    rig.hold = new Promise((resolve) => { release = () => { rig.hold = null; resolve(); }; });
    return release;
  };
  rig.speak = async (other) => {
    locale = other;
    await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
  };
  return Object.assign(rig, opened);
}
const otherLocale = (testInfo) => localeOf(testInfo) === 'zh-CN' ? 'en-US' : 'zh-CN';
const dnsRule = (key, data) => ({ key, enabled: true, data: { domains: [], enabled: true, ...data } });

test('DNS page names the rule set of an answer and says its own errors in the language of the moment', async ({ page }, testInfo) => {
  const rig = await openDns(page, testInfo, { rules: [dnsRule('rules-0a1b2c3d', { name: '广告 Ads', action: 'block', domains: ['ads.example'] })] }, {
    lookup: (payload) => payload.name === 'gone.example' ? { name: payload.name, type: 'A', source: 'blocked', rule: 'deleted-set', rcode: 'NOERROR', elapsed_ms: 0, answers: [] }
      : { name: payload.name, type: 'A', source: 'blocked', rule: 'rules-0a1b2c3d', rcode: 'NOERROR', elapsed_ms: 0, answers: [] }
  });
  const { text } = rig;
  const lookup = rig.card('解析', 'Look Up'), hosts = rig.card('添加名称', 'Add Name'), groups = rig.card('添加上游组', 'Add Group'), rules = rig.card('添加规则集', 'Add Rule Set');
  const ask = async (name) => {
    await rig.box(lookup, '名字', 'Name').fill(name);
    await rig.button(lookup, '解析', 'Look Up').click();
  };
  await ask('x.ads.example');
  await expect(lookup.locator('.dns-lookup-stats')).toContainText('广告 Ads');
  await expect(lookup.locator('.dns-lookup-stats')).not.toContainText('rules-0a1b2c3d');
  await ask('gone.example');
  await expect(lookup.locator('.dns-lookup-stats')).toContainText('deleted-set');

  // One error in each form, one of them about a field with a name of its own.
  await ask('');
  await rig.button(hosts, '添加名称', 'Add Name').click();
  await rig.button(hosts.locator('.dns-editor'), '保存', 'Save').click();
  await rig.button(groups, '添加上游组', 'Add Group').click();
  await groups.locator('.dns-editor input[type="number"]').fill('9999');
  await rig.button(groups.locator('.dns-editor'), '保存', 'Save').click();
  await rig.button(rules, '添加规则集', 'Add Rule Set').click();
  await rig.button(rules.locator('.dns-editor'), '保存', 'Save').click();
  const expectErrors = async () => {
    const error = (zhName, enName) => rig.card(zhName, enName).locator('.dns-note.is-error');
    await expect(error('解析', 'Look Up')).toContainText(text('请输入要解析的名字。', 'Enter a name to look up.'));
    await expect(error('添加名称', 'Add Name')).toContainText(text('请输入名称。', 'Enter a name.'));
    await expect(error('添加规则集', 'Add Rule Set')).toContainText(text('请输入名称。', 'Enter a name.'));
    await expect(error('添加上游组', 'Add Group')).toContainText(text('单台超时（毫秒）必须是 200 到 5000 之间的整数。', 'Per-server Timeout (ms) must be a whole number from 200 to 5000.'));
  };
  await expectErrors();
  await rig.speak(otherLocale(testInfo));
  await expectErrors();
  expect(rig.writes).toEqual([]);
});

test('DNS page shows a rule set without its upstream group as not in effect and tells problems in its own language', async ({ page }, testInfo) => {
  const rig = await openDns(page, testInfo, { rules: [dnsRule('work', { name: 'Work Names', action: 'forward', upstream: 'gone', domains: ['corp.example'] }), dnsRule('ads', { name: 'Ads', action: 'block', domains: ['ads.example'] })] }, {
    problems: ['rule set work: upstream group gone does not exist, so it is not used', 'eth9: no such interface', 'something the page has no words for']
  });
  const { text, frame } = rig;
  const rules = rig.card('添加规则集', 'Add Rule Set');
  const work = rig.row(rules, 'Work Names'), pill = work.locator('.veer-status').last();
  await expect(work).toContainText(text('gone（组不在了）', 'gone (missing)'));
  await expect(pill).toHaveText(text('未生效', 'Not in effect'));
  await expect(pill).toHaveAttribute('data-tone', 'warn');
  await expect(rig.row(rules, 'Ads').locator('.veer-status').last()).toHaveAttribute('data-tone', 'live');
  const main = frame.locator('main');
  await expect(main).toContainText('something the page has no words for');
  await expect(main).toContainText(text('规则集 work：上游组 gone 不存在，规则集没有生效', 'Rule set work: upstream group gone does not exist, so it is not used'));
  await expect(main).toContainText(text('eth9：没有这个接口', 'eth9: no such interface'));
});

test('DNS rule editor follows the upstream groups and keeps the one it had', async ({ page }, testInfo) => {
  const rig = await openDns(page, testInfo, {
    upstreams: [{ key: 'default', enabled: true, data: { servers: ['223.5.5.5'] } }, ...['abroad', 'work'].map((key) => ({ key, enabled: true, data: { servers: ['1.1.1.1'] } }))],
    rules: [dnsRule('corp', { name: 'Corp', action: 'forward', upstream: 'work', domains: ['corp.example'] }), dnsRule('lost', { name: 'Lost', action: 'forward', upstream: 'deleted', domains: ['lost.example'] }),
      dnsRule('ads', { name: 'Ads', action: 'block', domains: ['ads.example'] })]
  });
  const { text } = rig;
  const groups = rig.card('添加上游组', 'Add Group'), rules = rig.card('添加规则集', 'Add Rule Set'), editor = rules.locator('.dns-editor');
  const group = editor.getByRole('combobox', { name: text('上游组', 'Upstream Group'), exact: true });
  const options = group.locator('option');
  const edit = async (name) => {
    await rig.button(rig.row(rules, name), '编辑', 'Edit').click();
    await expect(rig.box(editor, '名称', 'Name')).toHaveValue(name);
  };
  const missing = (name) => text(name + '（组不在了）', name + ' (missing)');
  await edit('Corp');
  await expect(options).toHaveText(['abroad', 'work']);
  await expect(group).toHaveValue('work');

  // A group added meanwhile is offered at once.
  await rig.button(groups, '添加上游组', 'Add Group').click();
  await rig.box(groups, '组名', 'Group Key').fill('lab');
  await rig.box(groups, '服务器（每行一个）', 'Servers (one per line)').fill('9.9.9.9');
  await rig.button(groups.locator('.dns-editor'), '保存', 'Save').click();
  await expect(options).toHaveText(['abroad', 'lab', 'work']);
  await expect(group).toHaveValue('work');

  // The group in use goes: no other one takes its place, whatever is drawn again.
  await clickFar(rig.button(rig.row(groups, 'work'), '删除', 'Delete'));
  await page.locator('#confirmSubmitBtn').click();
  await expect(options).toHaveText([missing('work'), 'abroad', 'lab']);
  await expect(group).toHaveValue('work');
  await rig.speak(otherLocale(testInfo));
  await expect(rig.frame.locator('.dns-editor option[value="work"]')).toHaveText(missing('work'));
  await rig.speak(localeOf(testInfo));
  await expect(group).toHaveValue('work');
  rig.writes.length = 0;
  await rig.button(editor, '保存', 'Save').click();
  await expect(editor.locator('.dns-note.is-error')).toContainText(text('上游组 work 不在了', 'The upstream group work is missing'));
  expect(rig.writes).toEqual([]);
  await expectCleanLayout(page, rig.frame, 'dns rule editor without its group');
  await editor.screenshot({ path: testInfo.outputPath('dns-rule-group-missing.png') });
  await group.selectOption('lab');
  await rig.button(editor, '保存', 'Save').click();
  await expect(editor).toBeHidden();
  expect(rig.writes).toEqual([{ method: 'PUT', resource: 'rules', key: 'corp', data: expect.objectContaining({ action: 'forward', upstream: 'lab' }) }]);

  // Another rule set starts from its own group, or from none.
  await edit('Lost');
  await expect(options).toHaveText([missing('deleted'), 'abroad', 'lab']);
  await expect(group).toHaveValue('deleted');
  await edit('Ads');
  await editor.getByRole('combobox', { name: text('动作', 'Action'), exact: true }).selectOption('forward');
  await expect(options).toHaveText(['abroad', 'lab']);
  await expect(group).toHaveValue('abroad');
});

test('DNS page keeps what is typed while a save runs', async ({ page }, testInfo) => {
  const rig = await openDns(page, testInfo, { rules: [dnsRule('ads', { name: 'Ads', action: 'block', domains: ['ads.example'] })], hosts: [{ key: 'nas_lan', enabled: true, data: { name: 'nas.lan', addresses: ['192.168.1.5'], enabled: true } }] });
  const { frame, text } = rig;
  const port = frame.getByRole('spinbutton', { name: text('端口', 'Port'), exact: true });
  const unsaved = frame.locator('section').filter({ has: port }).getByText(text('未保存', 'Unsaved'), { exact: true });
  const saveSettings = rig.button(rig.header, '保存设置', 'Save Settings');
  let release = rig.wait();
  await port.fill('5353');
  await saveSettings.click();
  await expect.poll(() => rig.writes.length).toBe(1);
  await port.fill('5454');
  release();
  await expect(saveSettings).toBeEnabled();
  await expect(port).toHaveValue('5454');
  await expect(unsaved).toBeVisible();
  await saveSettings.click();
  await expect(unsaved).toBeHidden();
  await expect(port).toHaveValue('5454');
  expect(rig.writes.map((write) => write.data.port)).toEqual([5353, 5454]);

  // An editor closes after its save, so it takes nothing until then.
  const rules = rig.card('添加规则集', 'Add Rule Set'), hosts = rig.card('添加名称', 'Add Name');
  for (const [card, name, field] of [[hosts, 'nas.lan', rig.box(hosts, '地址（逗号或空格分隔）', 'Addresses (comma or space separated)')], [rules, 'Ads', rig.box(rules, '域名（每行一个）', 'Domains (one per line)')]]) {
    rig.writes.length = 0;
    release = rig.wait();
    await clickFar(rig.button(rig.row(card, name), '编辑', 'Edit'));
    await field.fill('192.168.1.6');
    await rig.button(card.locator('.dns-editor'), '保存', 'Save').click();
    await expect.poll(() => rig.writes.length).toBe(1);
    await expect(field.click({ timeout: 500 }).then(() => 'clicked', () => 'refused')).resolves.toBe('refused');
    await page.keyboard.type('lost');
    await expect(field).toHaveValue('192.168.1.6');
    release();
    await expect(card.locator('.dns-editor')).toBeHidden();
    await clickFar(rig.button(rig.row(card, name), '编辑', 'Edit'));
    await field.fill('192.168.1.7');
    await rig.button(card.locator('.dns-editor'), '取消', 'Cancel').click();
  }
});

test('DNS query log blocks two names clicked at once and never mixes two filters', async ({ page }, testInfo) => {
  const now = Date.now(), asked = [];
  const log = Array.from({ length: 12 }, (_, i) => ({ sequence: 12 - i, time: now - i * 1000, client: '192.168.1.9', name: (i % 2 ? 'odd' : 'even') + i + '.example', type: 'A', rcode: 'NOERROR', source: 'upstream', rule: null, upstream: 'default', server: '223.5.5.5:53', elapsed_ms: 8, exit: null }));
  const rig = await openDns(page, testInfo, {}, { query_log: (payload) => {
    asked.push(payload);
    const found = log.filter((item) => item.name.includes(payload.search) && (!payload.before || item.sequence < payload.before));
    return { enabled: true, capacity: 1000, total: log.length, entries: found.slice(0, 4), next: found.length > 4 ? found[3].sequence : null };
  } });
  const { frame, text } = rig;
  const card = frame.locator('section').filter({ has: frame.getByRole('heading', { name: text('查询日志', 'Query Log'), exact: true }) });
  const lines = card.locator('tbody tr');
  await expect(lines).toHaveCount(4);

  // The second click comes while the first rule set is still being written.
  const release = rig.wait();
  const block = (name) => rig.button(rig.row(card, name), '拦截', 'Block');
  await clickFar(block('even0.example'));
  await expect.poll(() => rig.writes.length).toBe(1);
  await block('odd1.example').click();
  await page.waitForTimeout(300);
  release();
  await expect.poll(() => rig.writes.length).toBe(2);
  await expect.poll(() => rig.records.rules.map((record) => record.data.domains)).toEqual([['even0.example', 'odd1.example']]);
  await expect(page.locator('#toastStack')).toContainText('odd1.example');

  // Another search, and the button for earlier queries before it has been asked:
  // the rows of the first filter stay out of the second.
  asked.length = 0;
  const more = rig.button(card, '更早的查询', 'Earlier Queries');
  await more.scrollIntoViewIfNeeded();
  await more.evaluate((button, input) => {
    input.value = 'odd';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    button.click();
  }, await rig.box(card, '搜索', 'Search').elementHandle());
  await expect.poll(() => asked.length).toBeGreaterThan(0);
  await expect(lines).toHaveCount(4);
  expect(await lines.allInnerTexts()).toEqual(Array(4).fill(expect.stringContaining('odd')));
  expect(asked[0]).not.toHaveProperty('before');
  // With the filter of the rows shown it goes on where they end.
  await more.click();
  await expect(lines).toHaveCount(6);
  expect(asked.at(-1)).toMatchObject({ search: 'odd', before: 5 });
});

test('DNS page keeps long names, servers, rule sets and answers readable and guards unsaved edits', async ({ page }, testInfo) => {
  test.setTimeout(150000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const v6 = (n) => '2001:0db8:85a3:0000:0000:8a2e:0370:' + (7000 + n).toString(16);
  const v6server = (n) => '[' + v6(n) + ']:5353';
  const groupKey = longKey.slice(0, 60);
  const records = {
    settings: [{ key: 'default', enabled: true, data: { enabled: true, listen_interfaces: Array.from({ length: 16 }, (_, i) => 'br-guest-vlan' + (10 + i)), port: 53, cache_entries: 200000, min_ttl: 30, max_ttl: 86400, negative_max_ttl: 600, local_ttl: 60, block_response: 'zero' } }],
    upstreams: [{ key: 'default', enabled: true, data: { servers: [v6server(1), v6server(2), '223.5.5.5', '119.29.29.29:53'], strategy: 'order', timeout_ms: 2000, interface: 'pppoe-wan-tele' } }]
      .concat(Array.from({ length: 6 }, (_, i) => ({ key: i ? 'office-' + i : groupKey, enabled: true, data: { servers: [v6server(10 + i), v6server(20 + i), v6server(30 + i), '10.8.0.' + i], strategy: i % 2 ? 'race' : 'order', timeout_ms: 1500, interface: 'wg-' + longKey.slice(0, 12), through_exit: i === 0 } }))),
    rules: Array.from({ length: 12 }, (_, i) => ({ key: 'rules-' + i, enabled: i % 4 !== 3, data: { name: i ? 'Rule set ' + i + ' ' + longNode.slice(0, 30) : longKey + '-' + longKey, action: ['block', 'allow', 'forward'][i % 3], upstream: i % 3 === 2 ? groupKey : undefined, domains: ['ads' + i + '.example', '=' + longHost], url: i % 2 ? longURL : '', interval_hours: 24, interface: '' } })),
    hosts: Array.from({ length: 30 }, (_, i) => ({ key: 'host-' + i, enabled: i % 7 !== 6, data: { name: i ? 'host-' + i + '.lan' : longHost, addresses: i % 2 ? ['192.168.1.' + i] : [v6(i), v6(i + 100), '192.168.1.' + i, fullV6.replace('/128', '')], enabled: i % 7 !== 6 } }))
  };
  const serverStats = (server, i) => ({ server, sent: 120000 + i, answered: 119000 + i, failed: i, timeouts: 2 * i, average_ms: 12.4 + i, last_ms: 9.8, demoted: i === 0 });
  const status = {
    status: { state: 'degraded', listeners: Array.from({ length: 8 }, (_, i) => ({ interface: 'br-guest-vlan' + (10 + i), address: i % 2 ? 'fe80::' + (0x1234 + i).toString(16) + ':5678:9abc:def0%br-guest-vlan' + (10 + i) : v6(50 + i), port: 53, listening: i !== 3, error: i === 3 ? longError : '' })),
      upstreams: [v6server(1)], strategy: 'order', groups: [], rules: 12, hosts: 30, problems: [longError, 'listen interface ' + longKey + ' does not exist'], restarts: 2 },
    exits: { state: 'active', error: '' },
    stats: { exits: { held: 4321, written: 9876, failed: 2, error: longError }, uptime_ms: 86400000, queries: 123456789, cache_hits: 100000000, cache_misses: 23456789, forwarded: 23456789, coalesced: 41, failed: 3, timeouts: 7, blocked: 987654,
      cache: { entries: 199999, capacity: 200000 },
      groups: [{ key: 'default', strategy: 'order', interface: 'pppoe-wan-tele', upstreams: [v6server(1), v6server(2), '223.5.5.5:53'].map(serverStats) },
        { key: groupKey, strategy: 'order', interface: 'wg-' + longKey.slice(0, 12), upstreams: [v6server(10), v6server(20)].map(serverStats) }],
      rules: records.rules.map((rule, i) => ({ key: rule.key, action: rule.data.action, entries: 120000 + i, hits: 9876543 + i })) },
    lists: Object.fromEntries(records.rules.filter((rule) => rule.data.url).map((rule, i) => [rule.key, i % 2
      ? { state: 'error', format: 'geosite', entries: 120001, skipped: 12345, revision: 3, fetched_at: 1765500000000, next_at: 1765590300000, error: longError }
      : { state: 'ok', format: i ? 'json' : '', entries: 1234567, skipped: 0, revision: 4, fetched_at: 1765500000000, next_at: 1765590300000 }]))
  };
  const writes = [];
  const { frame, header } = await openPlugin(page, testInfo, 'dns_core', ({ method, kind, name, key, body, payload }) => {
    if (kind === 'resources' && method === 'GET') return { records: records[name] || [] };
    if (kind === 'resources') {
      writes.push({ method, name, key: key || (body && body.key), data: body && body.data });
      if (method === 'PUT' || method === 'POST') {
        const recordKey = key || body.key;
        records[name] = records[name].filter((record) => record.key !== recordKey).concat([{ key: recordKey, enabled: true, data: body.data }]);
      }
      return {};
    }
    if (name === 'status') return { result: status };
    if (name === 'interfaces') return { result: { interfaces: [] } };
    if (name === 'lookup') return { result: { name: payload.name, type: 'TXT', source: 'upstream', server: v6server(10), upstream: groupKey, rcode: 'NOERROR', elapsed_ms: 31.2,
      answers: [{ type: 'TXT', ttl: 300, data: '"v=spf1 ' + longError + '"' }, { type: 'AAAA', ttl: 300, data: fullV6.replace('/128', '') }] } };
    return undefined;
  });
  const card = (button) => frame.locator('section').filter({ has: frame.getByRole('button', { name: button, exact: true }) });
  const settings = frame.locator('section').filter({ has: frame.getByRole('textbox', { name: text('监听接口', 'Listen Interfaces'), exact: true }) });
  const upstreams = card(text('保存上游', 'Save Upstreams'));
  const hosts = card(text('添加名称', 'Add Name'));
  const groups = card(text('添加上游组', 'Add Group'));
  const rules = card(text('添加规则集', 'Add Rule Set'));
  await expect(hosts.locator('tbody tr')).toHaveCount(30);
  await expect(rules.locator('tbody tr')).toHaveCount(12);
  await expect(groups.locator('tbody tr')).toHaveCount(6);
  await expect(frame.locator('main')).toContainText(longError);
  // A bind error has its own column; the state stays a short pill beside the interface.
  const listenRow = frame.locator('tr').filter({ hasText: 'br-guest-vlan13' });
  await expect(listenRow.locator('.veer-status')).toHaveText(text('绑定失败', 'Bind failed'));
  await expect(listenRow).toContainText(longError);
  await expectCleanLayout(page, frame, 'dns with long data');
  for (const box of await frame.locator('div:has(> .veer-table)').all()) {
    expect.soft(await box.evaluate((el) => el.scrollWidth - el.clientWidth), 'table scrolls sideways').toBeLessThanOrEqual(1);
  }
  await page.screenshot({ path: testInfo.outputPath('dns.png'), fullPage: true });

  // Help sits behind "?": the intro, a card, a field, and the two strategy rules in one tip.
  await expectTip(page, frame, frame.locator('.veer-context .veer-tip'), 'worker');
  await expectTip(page, frame, rules.locator('.dns-title-row .veer-tip'), 'AdBlock');
  await expectTip(page, frame, settings.locator('.dns-field-label').filter({ hasText: text('最小 TTL', 'Min TTL') }).locator('.veer-tip'), text('否定应答', 'Negative answers'));
  await expectTip(page, frame, upstreams.locator('.dns-field-label').filter({ hasText: text('策略', 'Strategy') }).locator('.veer-tip'), text('30 秒到 10 分钟', '30 s to 10 min'));
  await expect(upstreams.locator('.dns-hints')).toHaveCount(0);
  // Clicking the label text focuses the field, not its "?".
  const port = settings.getByRole('spinbutton', { name: text('端口', 'Port'), exact: true });
  await clickFar(settings.locator('.dns-field-label').filter({ hasText: text('端口', 'Port') }).locator('span').first());
  await expect(port).toBeFocused();
  await expect(frame.locator('#veer-tip-box')).toBeHidden();

  // Saving the settings keeps unsaved upstream edits; each form shows its own state.
  const servers = upstreams.getByRole('textbox', { name: text('服务器（每行一个）', 'Servers (one per line)'), exact: true });
  await port.fill('5353');
  await servers.fill('9.9.9.9');
  await expect(settings.locator('.dns-title-row .veer-status')).toBeVisible();
  await expect(upstreams.locator('.dns-title-row .veer-status')).toHaveText(text('未保存', 'Unsaved'));
  await header.getByRole('button', { name: text('保存设置', 'Save Settings'), exact: true }).click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0]).toMatchObject({ name: 'settings', key: 'default' });
  await expect(settings.locator('.dns-title-row .veer-status')).toBeHidden();
  await expect(servers).toHaveValue('9.9.9.9');
  await expect(upstreams.locator('.dns-title-row .veer-status')).toBeVisible();
  // Reload asks first; Keep Editing keeps the edit, Discard brings the stored servers back.
  const reload = settings.getByRole('button', { name: text('重新加载', 'Reload'), exact: true });
  await clickFar(reload);
  await expect(page.locator('#confirmMessage')).toContainText(text('上游服务器', 'Upstream Servers'));
  await page.locator('#confirmCancelBtn').click();
  await expect(servers).toHaveValue('9.9.9.9');
  await clickFar(reload);
  await page.locator('#confirmSubmitBtn').click();
  await expect(servers).toHaveValue(records.upstreams[0].data.servers.join('\n'));
  await expect(upstreams.locator('.dns-title-row .veer-status')).toBeHidden();

  // A group whose names use the VPN exit: marked in the table, set in the
  // editor, and what became of its addresses is told.
  const exitLabel = text('这些域名走 VPN 出口', 'These names use the VPN exit');
  const groupNamed = (name) => groups.locator('tbody tr').filter({ hasText: name }).first();
  await expect(groupNamed(groupKey).locator('.veer-status')).toHaveText(text('走 VPN 出口', 'VPN exit'));
  await expect(groupNamed('office-1').locator('.veer-status')).toHaveCount(0);
  await expect(frame.locator('main')).toContainText('4,321');
  await expect(frame.locator('main')).toContainText(text('走出口的地址没有登记成功：', 'Addresses for the VPN exit could not be stored: '));
  await expect(upstreams.getByRole('checkbox', { name: exitLabel, exact: true })).not.toBeChecked();
  await clickFar(groupNamed('office-1').getByRole('button', { name: text('编辑', 'Edit'), exact: true }));
  const groupEditor = groups.locator('.dns-editor');
  await expectTip(page, frame, groupEditor.locator('.dns-check .veer-tip'), 'VPN Core');
  await groupEditor.getByRole('checkbox', { name: exitLabel, exact: true }).check();
  await expectCleanLayout(page, frame, 'dns group editor');
  await clickFar(groupEditor.getByRole('button', { name: text('保存', 'Save'), exact: true }));
  await expect(groupNamed('office-1').locator('.veer-status')).toHaveText(text('走 VPN 出口', 'VPN exit'));
  expect(writes.at(-1)).toMatchObject({ name: 'upstreams', key: 'office-1', data: { through_exit: true, strategy: 'race' } });
  status.exits = { state: 'waiting', error: 'not shared' };
  delete status.stats.exits;
  await clickFar(frame.getByRole('button', { name: text('刷新状态', 'Refresh Status'), exact: true }));
  await expect(frame.locator('main')).toContainText(text('VPN Core 没有在用直连规则集', 'VPN Core uses no direct rule set'));

  // Editors open in view; another entry asks before edits go; the same one just shows.
  const hostRow = (name) => hosts.locator('tbody tr').filter({ hasText: name }).first();
  await clickFar(hostRow('host-29.lan').getByRole('button', { name: text('编辑', 'Edit'), exact: true }));
  const hostEditor = hosts.locator('.dns-editor');
  await expect(hostEditor).toBeInViewport();
  const hostName = hostEditor.getByRole('textbox', { name: text('名称', 'Name'), exact: true });
  await expect(hostName).toHaveValue('host-29.lan');
  await expectTip(page, frame, hostEditor.locator('.veer-tip').first(), '*.dev.lan');
  await hostName.fill('renamed.lan');
  await clickFar(hostRow('host-2.lan').getByRole('button', { name: text('编辑', 'Edit'), exact: true }));
  await expect(page.locator('#confirmMessage')).toContainText('host-29.lan');
  await page.locator('#confirmCancelBtn').click();
  await expect(hostName).toHaveValue('renamed.lan');
  await clickFar(hostRow('host-29.lan').getByRole('button', { name: text('编辑', 'Edit'), exact: true }));
  await expect(page.locator('#confirmModal')).toBeHidden();
  await expect(hostName).toHaveValue('renamed.lan');
  await clickFar(hosts.getByRole('button', { name: text('添加名称', 'Add Name'), exact: true }));
  await page.locator('#confirmSubmitBtn').click();
  await expect(hostName).toHaveValue('');
  await expect(hostEditor.locator('h3')).toHaveText(text('添加本地名称', 'New Local Name'));
  await clickFar(hostEditor.getByRole('button', { name: text('取消', 'Cancel'), exact: true }));
  await expect(hostEditor).toBeHidden();

  // A saved group keeps its key and says why; deleting a group names the rule sets that use it.
  const groupRow = groups.locator('tbody tr').filter({ hasText: groupKey });
  await clickFar(groupRow.getByRole('button', { name: text('编辑', 'Edit'), exact: true }));
  const keyInput = groups.getByRole('textbox', { name: text('组名', 'Group Key'), exact: true });
  await expect(keyInput).toBeDisabled();
  await expect(keyInput).toHaveAttribute('title', text(/不能修改/, /cannot change/));
  await expect(groups.locator('.dns-editor')).toBeInViewport();
  await clickFar(groupRow.getByRole('button', { name: text('删除', 'Delete'), exact: true }));
  await expect(page.locator('#confirmMessage')).toContainText('Rule set 2');
  await expect(page.locator('#confirmMessage')).toContainText(groupKey);
  await page.locator('#confirmCancelBtn').click();
  await clickFar(groups.getByRole('button', { name: text('取消', 'Cancel'), exact: true }));

  // A forward rule set offers the groups; with groups there is no "add one first" note.
  await clickFar(rules.getByRole('button', { name: text('添加规则集', 'Add Rule Set'), exact: true }));
  await expect(rules.locator('.dns-editor')).toBeInViewport();
  await rules.getByRole('combobox', { name: text('动作', 'Action'), exact: true }).selectOption('forward');
  await expect(rules.getByRole('combobox', { name: text('上游组', 'Upstream Group'), exact: true })).toBeVisible();
  await expect(rules.locator('.dns-editor .dns-note')).toBeHidden();
  await clickFar(rules.getByRole('button', { name: text('取消', 'Cancel'), exact: true }));

  // The list of a rule set tells its format and what it could not use; a
  // table from before that was known says neither. The categories of a
  // geosite.dat are checked, and saved the way the plugin reads them.
  const ruleRow = (name) => rules.locator('tbody tr').filter({ hasText: name }).first();
  await expect(ruleRow('Rule set 3 ')).toContainText(text('geosite.dat · 跳过 12,345 条', 'geosite.dat · 12,345 skipped'));
  await expect(ruleRow('Rule set 5 ')).toContainText(text('sing-box JSON · 下次检查', 'sing-box JSON · Next check'));
  await clickFar(ruleRow('Rule set 5 ').getByRole('button', { name: text('编辑', 'Edit'), exact: true }));
  const ruleForm = rules.locator('.dns-editor');
  const category = ruleForm.getByRole('textbox', { name: text('geosite 分类', 'Geosite Categories'), exact: true });
  await expect(category).toBeHidden();
  await clickFar(ruleForm.getByRole('button', { name: text('填写 geosite 分类', 'Set Geosite Categories'), exact: true }));
  await expect(category).toHaveValue('');
  await expectTip(page, frame, ruleForm.locator('.dns-field-label').filter({ hasText: text('订阅地址', 'Subscription URL') }).locator('.veer-tip'), 'Quantumult X');
  await expectTip(page, frame, ruleForm.locator('.dns-field-label').filter({ hasText: text('geosite 分类', 'Geosite Categories') }).locator('.veer-tip'), 'google@ads');
  await category.fill('cn/x');
  await clickFar(ruleForm.getByRole('button', { name: text('保存', 'Save'), exact: true }));
  await expect(ruleForm.locator('.dns-note')).toContainText('google@ads');
  await category.fill('geosite:CN  google@ads,cn');
  await expectCleanLayout(page, frame, 'dns rule set editor');
  await page.screenshot({ path: testInfo.outputPath('dns-rule.png') });
  await clickFar(ruleForm.getByRole('button', { name: text('保存', 'Save'), exact: true }));
  await expect(ruleForm).toBeHidden();
  expect(writes.at(-1)).toMatchObject({ name: 'rules', key: 'rules-5', data: { action: 'forward', url: longURL, category: 'cn, google@ads', interval_hours: 24 } });

  // A long answer wraps in its card.
  const lookup = frame.locator('section').filter({ has: frame.getByRole('button', { name: text('解析', 'Look Up'), exact: true }) });
  await lookup.getByRole('textbox', { name: text('名字', 'Name'), exact: true }).fill(longHost);
  await clickFar(lookup.getByRole('button', { name: text('解析', 'Look Up'), exact: true }));
  await expect(lookup.locator('tbody tr')).toHaveCount(2);
  await expect(lookup.locator('.dns-lookup-stats')).toContainText(groupKey);
  await expectCleanLayout(page, frame, 'dns after edits and a lookup');
  await page.screenshot({ path: testInfo.outputPath('dns-after.png'), fullPage: true });
  expect(writes.length).toBe(3);
});

// Status polls rewrite what ticks in place: the row a person is on keeps its
// buttons, its focus and a click in progress, also when the record changes.
const keptAcrossPolls = (handle) => handle.evaluate((el) => el.isConnected && document.activeElement === el);

test('Multi-WAN status polls update rows in place and back off when the status fails', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  let polls = 0, fail = false, override = 'auto';
  const wans = ['wan1', 'wan2'].map((key, i) => ({ key, enabled: true, data: { name: 'ISP ' + (i + 1), enabled: true, interface: 'eth' + (i + 1), slot: i + 1, weight: 10, tier: 1, ipv6_mode: 'off', probe_mode: 'ping', probe_targets: ['223.5.5.5'] } }));
  const rules = [{ key: 'r1', enabled: true, data: { name: 'bank', enabled: true, priority: 100, match_type: 'source_cidr', match_value: '192.168.1.0/24', action: 'wan', target_wan: 'wan1', fallback: 'pool' } }];
  const status = () => ({ enabled: true, active: true, healthy_wans: 2, enabled_wans: 2, active_tier: 1, active_rules: 1, total_rules: 1, steer_interfaces: ['br-lan'], warnings: [], missing_interfaces: [], events: [],
    wans: wans.map((w, i) => ({ key: w.key, name: w.data.name, interface: w.data.interface, egress_id: 63001 + i, tier: 1, weight: 10, share_percent: 50, ring_slots: 128, role: 'active', probe_mode: 'ping', probe_targets: ['223.5.5.5'],
      egress_target: { bytes_in: 1048576 * (polls + 1), bytes_out: 0 }, health: { ewma_rtt_ms: 10.1 + polls * 0.7, override_mode: i === 0 ? override : 'auto' } })) });
  const failures = [];
  const { frame } = await openPlugin(page, testInfo, 'multiwan', ({ method, kind, name }) => {
    if (kind === 'resources' && method === 'GET') return { records: name === 'wans' ? wans : name === 'rules' ? rules : name === 'settings' ? [{ key: 'default', enabled: true, data: { enabled: true, lan_interfaces: ['br-lan'] } }] : [] };
    if (kind === 'actions' && name === 'status') {
      polls += 1;
      if (fail) { failures.push(Date.now()); return { status: 502, json: { error: 'status unavailable' } }; }
      return { result: status() };
    }
    return undefined;
  }, locale);
  const wanRows = frame.locator('tbody').nth(0).locator('tr');
  await expect(wanRows).toHaveCount(2);
  const edit = await wanRows.first().getByRole('button', { name: text('编辑', 'Edit'), exact: true }).elementHandle();
  const ruleEdit = await frame.locator('tbody').nth(1).getByRole('button', { name: text('编辑', 'Edit'), exact: true }).elementHandle();
  await edit.focus();
  const before = await wanRows.first().locator('.mwan-sub').last().innerText();
  const counted = await wanRows.first().locator('.mwan-traffic').innerText();
  expect(counted).toMatch(/^↑ \d+\.0 MiB\s+↓ 0 B$/);
  const seen = polls;
  await expect.poll(() => polls, { timeout: 12000 }).toBeGreaterThan(seen + 1);
  // Traffic and RTT moved on; the row, its buttons and the focus stayed.
  await expect(wanRows.first().locator('.mwan-sub').last()).not.toHaveText(before);
  expect(await wanRows.first().locator('.mwan-traffic').innerText()).not.toBe(counted);
  // The smoothed RTT is a float (10.1 + 0.7 n): one decimal, never the raw value.
  await expect(wanRows.first().locator('.mwan-sub').last()).toHaveText(/^RTT: \d+\.\d ms$/);
  expect(await keptAcrossPolls(edit)).toBe(true);
  expect(await ruleEdit.evaluate((el) => el.isConnected)).toBe(true);
  // An override adds a button to the row; the others stay, with the focus.
  override = 'down';
  await expect(wanRows.first().getByRole('button', { name: text('恢复自动', 'Auto'), exact: true })).toBeVisible({ timeout: 12000 });
  expect(await keptAcrossPolls(edit)).toBe(true);
  expect(await ruleEdit.evaluate((el) => el.isConnected)).toBe(true);
  // A failing status says so once, then polls less often.
  fail = true;
  await expect.poll(() => failures.length, { timeout: 12000 }).toBeGreaterThanOrEqual(1);
  await expect(page.locator('#toastStack > *')).toHaveCount(1);
  await expect.poll(() => failures.length, { timeout: 25000 }).toBeGreaterThanOrEqual(2);
  expect(failures[1] - failures[0]).toBeGreaterThan(8000);
  // The first toast has gone; the second failure posts none.
  await expect(page.locator('#toastStack > *')).toHaveCount(0);
  // The status answers again: no more failed loads after this one is seen.
  fail = false;
  const failed = failures.length, answered = polls;
  await expect.poll(() => polls, { timeout: 30000 }).toBeGreaterThan(answered);
  expect(failures.length).toBe(failed);
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 502/.test(entry)));
});

// The host stores a record before the plugin hears of it, so the page lets the
// plugin check a change first: what it refuses is never stored.
test('Multi-WAN stores nothing the plugin would refuse', async ({ page }, testInfo) => {
  const text = (a, b) => localeOf(testInfo) === 'zh-CN' ? a : b;
  const wans = ['wan1', 'wan2'].map((key, i) => ({ key, enabled: true, data: { enabled: true, interface: 'eth' + (i + 1), slot: i + 1, weight: 10, tier: 1, ipv6_mode: 'off', probe_mode: 'link', probe_targets: [] } }));
  const rules = [{ key: 'bank', enabled: true, data: { enabled: true, priority: 100, match_type: 'source_cidr', match_value: '192.168.1.0/24', action: 'pool', pool_wans: ['wan1'] } }];
  const status = { enabled: true, events: [], warnings: [], missing_interfaces: [],
    wans: wans.map((w, i) => ({ key: w.key, name: w.key, interface: w.data.interface, egress_id: 63001 + i, tier: 1, weight: 10, share_percent: 50, ring_slots: 128, role: 'active', probe_mode: 'link', probe_targets: [], health: {}, egress_target: {} })) };
  const checks = [], writes = [];
  const refuse = (error) => ({ status: 500, json: { error } });
  const { frame, header } = await openPlugin(page, testInfo, 'multiwan', ({ method, kind, name, body }) => {
    if (kind === 'resources' && method === 'GET') return { records: { wans, rules, settings: [{ key: 'default', enabled: true, data: { enabled: true, lan_interfaces: ['br-lan'] } }] }[name] || [] };
    if (kind === 'actions' && name === 'status') return { result: status };
    if (kind === 'actions' && name === 'check_record') {
      checks.push(body.payload);
      const data = body.payload.data;
      if (data === null) return refuse('multiwan_unknown_wan: Pool rule references unknown WAN member: wan1');
      if (data.slot === 1) return refuse('multiwan_slot_conflict: WAN slot 1 is already assigned to another member');
      return data.source_ip ? refuse('invalid_request: source_ip must be an IPv4 address') : { result: { ok: true } };
    }
    writes.push({ method, kind, name });
    return {};
  }, localeOf(testInfo));
  const toast = page.locator('#toastStack');
  const field = (scope, zh, en) => scope.getByLabel(text(zh, en), { exact: true });
  const lan = field(frame, '受管 LAN 接口', 'Steered LAN Interfaces');
  const saveSettings = header.getByRole('button', { name: text('保存设置', 'Save Settings'), exact: true });
  await lan.fill('br-lan, lo');
  await saveSettings.click();
  await expect(toast).toContainText(text('LAN 接口 lo 的名称无效', 'The LAN interface name lo is not valid'));
  expect(checks).toEqual([]);

  const wanRows = frame.locator('tbody').nth(0).locator('tr');
  await wanRows.nth(1).getByRole('button', { name: text('编辑', 'Edit'), exact: true }).click();
  const editor = frame.locator('.mwan-editor').nth(0);
  const save = editor.getByRole('button', { name: text('保存', 'Save'), exact: true });
  await field(editor, '出口槽位', 'Egress Slot').fill('1');
  await save.click();
  await expect(toast).toContainText(text('出口槽位 1 已被 WAN 成员 wan1 使用', 'Egress slot 1 is taken by the WAN member wan1'));
  await field(editor, '出口槽位', 'Egress Slot').fill('2');
  await field(editor, 'SNAT 源 IPv4', 'SNAT Source IPv4').fill('999.1.1.1');
  await save.click();
  await expect(toast).toContainText('source_ip must be an IPv4 address');
  await expect(editor).toBeVisible();
  expect(checks).toMatchObject([{ resource: 'wans', key: 'wan2', data: { slot: 1 } }, { resource: 'wans', key: 'wan2', data: { slot: 2, source_ip: '999.1.1.1' } }]);

  await wanRows.nth(0).getByRole('button', { name: text('删除', 'Delete'), exact: true }).click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(toast).toContainText(text('策略路由规则 bank 仍在使用这个 WAN', 'The policy routing rule bank still uses this WAN'));
  expect(checks[2]).toEqual({ resource: 'wans', key: 'wan1', data: null });
  expect(writes).toEqual([]);

  // What passes the check is stored after it.
  await field(editor, 'SNAT 源 IPv4', 'SNAT Source IPv4').fill('');
  await save.click();
  await expect.poll(() => writes).toEqual([{ method: 'PUT', kind: 'resources', name: 'wans' }]);
  expect(checks).toHaveLength(4);
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500/.test(entry)));
});

// What was typed over the defaults of a page that could not be read is no
// change of the stored settings: saved later, it would take their place.
test('Multi-WAN shows the stored settings once they can be read', async ({ page }, testInfo) => {
  const text = (a, b) => localeOf(testInfo) === 'zh-CN' ? a : b;
  const calls = [];
  let failing = true;
  const { frame, header } = await openPlugin(page, testInfo, 'multiwan', ({ method, kind, name }) => {
    if (failing) return { status: 503, json: { error: 'Veer is restarting' } };
    if (kind === 'resources' && method === 'GET') return { records: name === 'settings' ? [{ key: 'default', enabled: true, data: { enabled: true, lan_interfaces: ['br-lan'], sticky_mode: 'five_tuple' } }] : [] };
    if (kind === 'actions' && name === 'status') return { result: { enabled: true, wans: [], events: [], warnings: [], missing_interfaces: [] } };
    calls.push(name);
    return { result: { ok: true } };
  }, localeOf(testInfo));
  const lan = frame.getByLabel(text('受管 LAN 接口', 'Steered LAN Interfaces'), { exact: true });
  await lan.fill('br-typed');
  await header.getByRole('button', { name: text('保存设置', 'Save Settings'), exact: true }).click();
  await expect(page.locator('#toastStack')).toContainText(text('不能保存', 'Nothing can be saved'));
  failing = false;
  await header.getByRole('button', { name: text('刷新', 'Refresh'), exact: true }).click();
  await expect(lan).toHaveValue('br-lan');
  // From then on, what is typed stays.
  await lan.fill('br-lan, br-guest');
  await header.getByRole('button', { name: text('刷新', 'Refresh'), exact: true }).click();
  await expect(header.getByRole('button', { name: text('刷新', 'Refresh'), exact: true })).toBeEnabled();
  await expect(lan).toHaveValue('br-lan, br-guest');
  expect(calls).toEqual([]);
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 503/.test(entry)));
});

// Settings of an earlier version that the plugin refuses fail its status too.
// The page still reads the records, and the settings can be put right there.
test('Multi-WAN settings the plugin refuses can be put right', async ({ page }, testInfo) => {
  const text = (a, b) => localeOf(testInfo) === 'zh-CN' ? a : b;
  let stored = { enabled: true, lan_interfaces: ['br-lan', 'lo'], sticky_mode: 'five_tuple' };
  const { frame, header } = await openPlugin(page, testInfo, 'multiwan', ({ method, kind, name, body }) => {
    if (kind === 'actions' && name === 'status') {
      if (stored.lan_interfaces.includes('lo')) return { status: 500, json: { error: 'invalid_request: Invalid interface name: lo' } };
      return { result: { enabled: true, wans: [], events: [], warnings: [], missing_interfaces: [] } };
    }
    if (kind === 'actions') return { result: { ok: true } };
    if (method !== 'GET') stored = body.data;
    return { records: name === 'settings' ? [{ key: 'default', enabled: true, data: stored }] : [] };
  }, localeOf(testInfo));
  const lan = frame.getByLabel(text('受管 LAN 接口', 'Steered LAN Interfaces'), { exact: true });
  await expect(lan).toHaveValue('br-lan, lo');
  await expect(page.locator('#toastStack')).toContainText('lo');
  await lan.fill('br-lan');
  await header.getByRole('button', { name: text('保存设置', 'Save Settings'), exact: true }).click();
  await expect.poll(() => stored).toMatchObject({ lan_interfaces: ['br-lan'], sticky_mode: 'five_tuple' });
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500/.test(entry)));
});

// The status leaves out a WAN the plugin does not accept, and names none while
// it fails. The records are listed all the same, to be changed or deleted.
test('Multi-WAN lists the records its status does not name', async ({ page }, testInfo) => {
  const text = (a, b) => localeOf(testInfo) === 'zh-CN' ? a : b;
  let answers = false;
  let wans = [
    { key: 'wan1', enabled: true, data: { name: 'Fiber', interface: 'eth0', slot: 1, tier: 1, weight: 3, enabled: true } },
    { key: 'wan2', enabled: true, data: { name: 'Cable', interface: 'eth1', slot: 1, tier: 2, weight: 1, enabled: true } },
  ];
  const { frame, header } = await openPlugin(page, testInfo, 'multiwan', ({ method, kind, name }) => {
    if (kind === 'actions' && name === 'status') {
      if (!answers) return { status: 500, json: { error: 'internal: no answer' } };
      return { result: { enabled: true, active: true, wans: [{ key: 'wan1', name: 'Fiber', interface: 'eth0', egress_id: 65101, tier: 1, weight: 3, share_percent: 100, ring_slots: 256, role: 'active', probe_mode: 'ping', probe_targets: [], health: {}, egress_target: {} }], events: [], warnings: [], missing_interfaces: [] } };
    }
    if (kind === 'actions') return { result: { ok: true } };
    if (method === 'DELETE') wans = wans.filter((rec) => rec.key !== 'wan2');
    return { records: name === 'wans' ? wans : [] };
  }, localeOf(testInfo));
  const row = (name) => frame.getByRole('row').filter({ hasText: name });
  await expect(row('Fiber (wan1)')).toContainText(text('状态未知', 'Unknown'));
  await expect(row('Cable (wan2)')).toContainText(text('状态未知', 'Unknown'));
  answers = true;
  await header.getByRole('button', { name: text('刷新', 'Refresh'), exact: true }).click();
  await expect(row('Fiber (wan1)')).toContainText('100%');
  await expect(row('Cable (wan2)')).toContainText(text('未生效', 'Not in use'));
  await expect(row('Cable (wan2)').getByRole('button')).toHaveText([text('编辑', 'Edit'), text('删除', 'Delete')]);
  await row('Cable (wan2)').getByRole('button', { name: text('删除', 'Delete'), exact: true }).click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(row('Cable (wan2)')).toHaveCount(0);
  await expect(row('Fiber (wan1)')).toHaveCount(1);
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500/.test(entry)));
});

// The two columns of the default upstream end at the same height, and each
// editor ends in one row: its checkbox on the left, its buttons on the right.
// VEER_E2E_SHOTS=1 keeps pictures of the forms in both themes.
test('DNS page forms line up', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const wide = testInfo.project.name.startsWith('desktop');
  const records = {
    settings: [{ key: 'default', enabled: true, data: { enabled: true, listen_interfaces: ['br-lan'] } }],
    upstreams: [{ key: 'default', enabled: true, data: { servers: ['223.5.5.5', '119.29.29.29'], strategy: 'race', timeout_ms: 1500 } },
      { key: 'office', enabled: true, data: { servers: ['10.8.0.1'], strategy: 'order', timeout_ms: 1500, interface: 'wg0', through_exit: true } }],
    rules: [{ key: 'ads', enabled: true, data: { name: 'Ads', action: 'block', domains: ['ads.example.com'], url: 'https://example.com/hosts.txt', interval_hours: 24 } }],
    hosts: [{ key: 'nas', enabled: true, data: { name: 'nas.lan', addresses: ['192.168.1.10'], enabled: true } }]
  };
  const { frame } = await openPlugin(page, testInfo, 'dns_core', ({ method, kind, name }) => {
    if (kind === 'resources' && method === 'GET') return { records: records[name] || [] };
    if (name === 'status') return { result: { status: { state: 'running', listeners: [], upstreams: [], groups: [], problems: [] }, stats: { groups: [], rules: [], cache: {} }, lists: {} } };
    if (name === 'interfaces') return { result: { interfaces: [] } };
    return undefined;
  });
  const card = (button) => frame.locator('section').filter({ has: frame.getByRole('button', { name: button, exact: true }) });
  const at = (locator) => locator.evaluate((el) => { const r = el.getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, height: r.height, middle: (r.top + r.bottom) / 2 }; });
  const shot = async (name, target) => {
    if (!process.env.VEER_E2E_SHOTS) return;
    for (const theme of ['light', 'dark']) {
      await page.evaluate((value) => window.VeerApp.setTheme(value), theme);
      await page.waitForTimeout(250);
      await target.screenshot({ path: testInfo.outputPath(name + '-' + theme + '.png') });
    }
    await page.evaluate(() => window.VeerApp.setTheme('light'));
  };

  const upstreams = card(text('保存上游', 'Save Upstreams'));
  const servers = upstreams.getByRole('textbox', { name: text('服务器（每行一个）', 'Servers (one per line)'), exact: true });
  const column = upstreams.locator('.dns-form-grid > .veer-stack');
  async function expectColumns() {
    const [area, right] = [await at(servers), await at(column)];
    if (wide) {
      expect(Math.abs(area.bottom - right.bottom), 'the columns end together').toBeLessThanOrEqual(1);
      expect(area.right).toBeLessThan(right.left);
    } else {
      expect(area.bottom, 'the columns stack').toBeLessThan(right.top);
      expect(area.height).toBeGreaterThanOrEqual(120);
      expect(area.height).toBeLessThan(260);
    }
  }
  await expect(servers).toHaveValue('223.5.5.5\n119.29.29.29');
  await expectColumns();
  await shot('upstreams', upstreams);
  await servers.fill('tls://dot.example.net\nhttps://doh.example.net/dns-query');
  await expect(upstreams.getByRole('textbox', { name: text('引导服务器（可空）', 'Bootstrap Servers (optional)'), exact: true })).toBeVisible();
  await expectColumns();
  await shot('upstreams-encrypted', upstreams);

  async function expectFooter(section, name, checkbox) {
    const editor = section.locator('.dns-editor');
    await expect(editor).toBeVisible();
    const foot = editor.locator('.dns-editor-foot');
    const check = foot.getByRole('checkbox', { name: checkbox, exact: true });
    const cancel = foot.getByRole('button', { name: text('取消', 'Cancel'), exact: true });
    const save = foot.getByRole('button', { name: text('保存', 'Save'), exact: true });
    const [row, box, first, last] = [await at(foot), await at(check), await at(cancel), await at(save)];
    expect(Math.abs(first.middle - last.middle), name + ': the buttons share a row').toBeLessThanOrEqual(1);
    expect(box.left - row.left, name + ': the checkbox starts the row').toBeLessThanOrEqual(2);
    expect(row.right - last.right, name + ': the buttons end it').toBeLessThanOrEqual(1);
    if (wide) expect(Math.abs(box.middle - last.middle), name + ': one row').toBeLessThanOrEqual(1);
    else expect(box.bottom, name + ': the buttons go below').toBeLessThanOrEqual(first.top);
    // No form row above ends half empty: its last field reaches the right edge.
    if (wide) {
      const gaps = await editor.locator('.dns-form-grid').evaluate((grid) => {
        const edge = grid.getBoundingClientRect().right;
        const rows = new Map();
        Array.from(grid.children).filter((el) => el.offsetParent).forEach((el) => {
          const r = el.getBoundingClientRect(), key = Math.round(r.bottom);
          rows.set(key, Math.max(rows.get(key) || 0, r.right));
        });
        return Array.from(rows.values(), (right) => Math.round(edge - right));
      });
      expect(gaps.every((gap) => gap <= 1), name + ': row ends ' + gaps).toBe(true);
    }
    await expectCleanLayout(page, frame, name);
    await shot(name, section);
  }
  const edit = (section) => clickFar(section.locator('tbody tr').first().getByRole('button', { name: text('编辑', 'Edit'), exact: true }));
  const exit = text('这些域名走 VPN 出口', 'These names use the VPN exit'), enabled = text('启用', 'Enabled');
  const groups = card(text('添加上游组', 'Add Group')), rules = card(text('添加规则集', 'Add Rule Set')), hosts = card(text('添加名称', 'Add Name'));
  await edit(groups);
  await expectFooter(groups, 'group', exit);
  await edit(rules);
  await expectFooter(rules, 'rule', enabled);
  await rules.getByRole('combobox', { name: text('动作', 'Action'), exact: true }).selectOption('forward');
  await expectFooter(rules, 'rule-forward', enabled);
  await edit(hosts);
  await expectFooter(hosts, 'host', enabled);
});

test('DNS status polls update rule hits in place and keep the rule buttons', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  let polls = 0;
  const rules = [{ key: 'ads', enabled: true, data: { name: 'Ads', action: 'block', domains: ['ads.example'], url: longURL, interval_hours: 24 } }];
  const { frame } = await openPlugin(page, testInfo, 'dns_core', ({ method, kind, name }) => {
    if (kind === 'resources' && method === 'GET') return { records: name === 'rules' ? rules : [] };
    if (name === 'interfaces') return { result: { interfaces: [] } };
    if (name === 'status') {
      polls += 1;
      return { result: { status: { state: 'running', listeners: [], problems: [] }, stats: { queries: 1000 * polls, cache_hits: 10, cache_misses: 5, rules: [{ key: 'ads', hits: 7000 + polls }] },
        lists: { ads: { state: 'ok', entries: 1234 + polls, revision: polls, fetched_at: 1765500000000, next_at: 1765590300000 } } } };
    }
    return undefined;
  }, locale);
  const row = frame.locator('tr').filter({ hasText: 'Ads' });
  await expect(row).toHaveCount(1);
  const edit = await row.getByRole('button', { name: text('编辑', 'Edit'), exact: true }).elementHandle();
  await edit.focus();
  const seen = polls;
  await expect.poll(() => polls, { timeout: 12000 }).toBeGreaterThan(seen);
  await expect(row).toContainText((7000 + polls).toLocaleString(locale));
  await expect(row).toContainText('1 + ' + (1234 + polls).toLocaleString(locale));
  expect(await keptAcrossPolls(edit)).toBe(true);
});

test('Firewall confirmation countdown ticks without replacing the Keep and Roll back buttons', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  let polls = 0, fail = false, installing = false;
  const policies = [{ key: 'ssh', enabled: true, data: { name: 'ssh', protocol: 'tcp', ports: ['22'], default_action: 'drop', sources: [] } }];
  const status = () => ({ generation: 7, loaded: true, draft_changed: false, pending: { remaining_seconds: 120 - polls, installing }, interfaces: ['eth0'],
    policies: [{ key: 'ssh', counters: { pass: 100 + polls, drop: 5, trusted: 0 } }], sets: [], global: { established: 1000 + polls },
    connection_tracking: { available: true, enabled: true }, attachments: { interfaces: [{ interface: 'eth0', attached: true, mode: 'tc', egress: true }] },
    drop_log: { logged: polls, lost: 0 } });
  const { frame } = await openPlugin(page, testInfo, 'firewall', ({ method, kind, name }) => {
    if (kind === 'actions') {
      if (name === 'status') {
        if (fail) return { status: 502, json: { error: 'status unavailable' } };
        polls += 1;
        return { status: 'completed', result: status() };
      }
      const results = { check: { errors: [], warnings: [], token: '' }, interfaces: [{ name: 'eth0', kind: 'device', up: true, l3: true }], bans: { items: [], done: true }, events: [] };
      return { status: 'completed', result: results[name] || {} };
    }
    if (kind === 'resources' && method === 'GET') return { records: name === 'policies' ? policies : name === 'settings' ? [{ key: 'default', enabled: true, data: { interfaces: ['eth0'], confirm_timeout_seconds: 120 } }] : [] };
    return undefined;
  }, locale);
  const keep = frame.getByRole('button', { name: text('确认保留', 'Keep'), exact: true });
  await expect(keep).toBeVisible();
  const handle = await keep.elementHandle();
  const rollback = await frame.getByRole('button', { name: text('立即回滚', 'Roll back now'), exact: true }).elementHandle();
  await handle.focus();
  const seen = polls;
  await expect.poll(() => polls, { timeout: 8000 }).toBeGreaterThan(seen + 1);
  await expect(frame.locator('.fw-countdown')).toContainText(String(120 - polls));
  await expect(frame.locator('.fw-counter')).toContainText(String(100 + polls) + ' / 5 / 0');
  expect(await keptAcrossPolls(handle)).toBe(true);
  expect(await rollback.evaluate((el) => el.isConnected)).toBe(true);
  // A failed read is said, not swallowed; the next good one clears it.
  fail = true;
  await expect(frame.locator('.fw-status-error')).toContainText('status unavailable', { timeout: 8000 });
  await expect(frame.getByRole('button', { name: text('确认保留', 'Keep'), exact: true })).toBeVisible();
  fail = false;
  await expect(frame.locator('.fw-status-error')).toHaveCount(0, { timeout: 8000 });
  // While an apply is taken back there is nothing to keep, and no countdown.
  installing = true;
  await expect(frame.locator('.fw-pending')).toContainText(text('正在回到上一次确认的规则', 'Going back to the last confirmed rules'), { timeout: 8000 });
  await expect(frame.getByRole('button', { name: text('确认保留', 'Keep'), exact: true })).toHaveCount(0);
  await expect(frame.getByRole('button', { name: text('立即回滚', 'Roll back now'), exact: true })).toBeEnabled();
  await expect(frame.locator('.fw-countdown')).toHaveCount(0);
  await expectCleanLayout(page, frame, 'firewall going back');
  await page.screenshot({ path: testInfo.outputPath('firewall-undo.png') });
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 502/.test(entry)));
});

test('VPN steering adds direct rule sets and shows what each one gave', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  const record = { key: 'wg1', revision: 1, enabled: true, data: { driver: 'wireguard', slot: 1, mtu: 1420, addresses: ['10.77.0.1/32'], peers: [{ public_key: key32(2), endpoint: 'vpn.example:51820', allowed_ips: ['0.0.0.0/0'], keepalive: 25 }] } };
  const file = (name) => ({ area: 'rulesets', name, bytes: 100, sha256: 'ab'.repeat(32), updated_at: '2026-12-18T10:00:00Z' });
  const rules = [{ id: 'r1', match: 'mac', value: 'aa:bb:cc:dd:ee:01', action: 'exit', exit: 'wg1', ipv6: 'block', enabled: true }];
  let plan = { interfaces: ['br-lan'], bypass: [], rules }, direct = { v4: 0, v6: 0, max_v4: 65536, max_v6: 32768, max_sets: 16, sets: [] };
  const applied = [];
  const { frame } = await openPlugin(page, testInfo, 'vpn_core', ({ kind, name, key, payload }) => {
    if (kind === 'resources' && name === 'profiles' && !key) return { records: [record] };
    if (kind === 'resources' && name === 'status') return { records: [{ key: 'wg1', data: { phase: 'applied', local_interface: 'veerwg1', profile_revision: 1 } }] };
    if (kind === 'files' && name === 'rulesets' && !key) return { area: 'rulesets', max_files: 128, bytes: 400, files: ['geoip-cn.srs', 'GeoIP.dat', 'GeoSite.dat', 'Country.mmdb'].map(file) };
    if (kind !== 'actions') return undefined;
    if (name === 'health_status') return { result: { items: [] } };
    if (name === 'steering_apply') {
      applied.push(payload.plan);
      const last = payload.plan.bypass_sets?.at(-1);
      if (last && last.value === 'zz') return { status: 400, json: { error: '[steer_set_no_country] GeoIP.dat has no "zz"' } };
      plan = { ...payload.plan, bypass_sets: (payload.plan.bypass_sets || []).map((s) => (s.value ? { ...s, value: s.value.toLowerCase() } : s)) };
      direct = { ...direct, v4: 8766, v6: 12, sets: (plan.bypass_sets || []).map((s) => ({ ...s, v4: 8765, v6: 12, skipped: s.value ? 0 : 3 })) };
      return { status: 'completed' };
    }
    if (name === 'steering_get') return { result: { plan, exits: [{ key: 'wg1', egress_id: 64001, interface: 'veerwg1' }], targets: [], interfaces: [{ name: 'br-lan', kind: 'bridge', up: true }], missing: [], active: true, steer_interfaces: ['br-lan'], direct } };
    if (name === 'steering_stats') return { result: { rules: [], targets: [] } };
    if (name === 'inspect') return { result: { phase: 'applied', driver: 'wireguard', local_interface: 'veerwg1', peers: [] } };
    return undefined;
  }, locale);
  await frame.getByRole('tab', { name: text('分流', 'Steering'), exact: true }).click();
  const sets = frame.locator('.vpn-steer-set'), add = frame.getByRole('button', { name: text('添加规则集', 'Add rule set'), exact: true });
  const apply = frame.getByRole('button', { name: text('应用分流', 'Apply steering'), exact: true });
  await expect(add).toBeVisible();
  await expect(sets).toHaveCount(0);
  await add.click();
  await add.click();
  await expect(sets).toHaveCount(2);
  // Only files the kernel can match by address are offered.
  const files = sets.nth(0).getByLabel(text('规则集', 'Rule set'), { exact: true });
  await expect(files.locator('option')).toHaveText(['geoip-cn.srs', 'GeoIP.dat']);
  await expect(files).toHaveValue('geoip-cn.srs');
  const country = sets.nth(1).getByRole('textbox', { name: text('国家代码', 'Country code') });
  await expect(country).toHaveValue('cn');
  await expect(sets.nth(0).getByRole('textbox')).toHaveCount(0);
  // A refused plan keeps what was typed.
  await country.fill('zz');
  await apply.click();
  await expect(page.getByRole('alert')).toContainText(text('GeoIP.dat 里没有这个国家代码', 'GeoIP.dat has no such country code'));
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 400/.test(entry)));
  await expect(country).toHaveValue('zz');
  await country.fill(' CN ');
  await apply.click();
  await expect(sets.nth(0)).toContainText(text('IPv4 8765 段，IPv6 12 段 · 忽略 3 条', '8765 IPv4 and 12 IPv6 ranges · 3 rules'));
  await expect(sets.nth(1)).toContainText(text('IPv4 8765 段，IPv6 12 段', '8765 IPv4 and 12 IPv6 ranges'));
  await expect(frame.getByText(text('直连表共有 IPv4 8766 段（上限 65536）', 'The direct table holds 8766 of 65536 IPv4'))).toBeVisible();
  expect(applied.at(-1).bypass_sets).toEqual([{ file: 'geoip-cn.srs' }, { file: 'GeoIP.dat', value: 'CN' }]);
  await sets.nth(0).getByRole('button', { name: text('删除', 'Remove'), exact: true }).click();
  await sets.nth(0).getByRole('button', { name: text('删除', 'Remove'), exact: true }).click();
  await apply.click();
  await expect.poll(() => applied.length).toBe(3);
  expect(applied.at(-1)).not.toHaveProperty('bypass_sets');
  await expectCleanLayout(page, frame, 'direct rule sets');
});

test('VPN cards are not rebuilt by the starting poll, nor when the exit is up', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  const locale = localeOf(testInfo), zh = locale === 'zh-CN', text = (a, b) => zh ? a : b;
  let polls = 0, phase = 'starting';
  const record = { key: 'wg1', revision: 1, enabled: true, data: { driver: 'wireguard', slot: 1, mtu: 1420, addresses: ['10.77.0.1/32'], peers: [{ public_key: key32(2), endpoint: 'vpn.example:51820', allowed_ips: ['0.0.0.0/0'], keepalive: 25 }] } };
  const { frame } = await openPlugin(page, testInfo, 'vpn_core', ({ kind, name, key }) => {
    if (kind === 'resources' && name === 'profiles' && !key) return { records: [record] };
    if (kind === 'resources' && name === 'status') { polls += 1; return { records: [{ key: 'wg1', data: { phase, local_interface: 'veerwg1', profile_revision: 1 } }] }; }
    if (kind === 'files' && name === 'rulesets' && !key) return { area: 'rulesets', max_files: 128, bytes: 0, files: [] };
    if (kind !== 'actions') return undefined;
    if (name === 'health_status') return { result: { items: [] } };
    if (name === 'steering_get') return { result: { plan: { interfaces: [], bypass: [], rules: [] }, exits: [], targets: [], interfaces: [], missing: [], active: false, steer_interfaces: [] } };
    if (name === 'inspect') return { result: { phase, driver: 'wireguard', local_interface: 'veerwg1', peers: [] } };
    return undefined;
  }, locale);
  const card = frame.locator('.vpn-outlet');
  await expect(card).toHaveCount(1);
  await expect(card).toContainText(text('启动中', 'Starting'));
  const edit = await card.getByRole('button', { name: text('编辑', 'Edit'), exact: true }).elementHandle();
  await edit.focus();
  const seen = polls;
  await expect.poll(() => polls, { timeout: 10000 }).toBeGreaterThan(seen + 1);
  expect(await keptAcrossPolls(edit)).toBe(true);
  phase = 'applied';
  await expect(card).not.toContainText(text('启动中', 'Starting'), { timeout: 10000 });
  expect(await keptAcrossPolls(edit)).toBe(true);
});

// A page whose records cannot be read shows its defaults. Saving or applying those would
// replace the stored configuration, so the panel refuses until a reload has read it.
for (const id of ['qos', 'vtolocal', 'wan_core', 'router_wizard', 'multiwan', 'dns_core', 'lan_core']) {
  test('The ' + id + ' page saves nothing while its configuration could not be read', async ({ page }, testInfo) => {
    let failing = true;
    // Veer may be back when the button is pressed: a query made for the
    // defaults in the form must not get in the way either.
    let back = false;
    const queries = new Set(bundledPluginEntry(id).actions.filter((action) => action.runtime_update === 'runtime_query').map((action) => action.id));
    const { frame, panel, calls } = await openPlugin(page, testInfo, id, (call) => {
      if (failing && (call.method === 'GET' || (queries.has(call.name) && !back))) return { status: 503, json: { error: 'Veer is restarting' } };
      if (failing && back && /^check_/.test(call.name)) return { status: 500, json: { error: 'control handler onAction failed: a check of the defaults' } };
      return call.method === 'GET' && !call.key ? { records: [] } : call.method === 'GET' ? { status: 404, json: { error: 'record not found' } } : { ok: true, result: {} };
    }, undefined, ['wan_core', 'lan_core'].filter((item) => item !== id));
    const writes = () => calls.filter((call) => call.method !== 'GET' && !queries.has(call.name)).map((call) => call.method + ' ' + call.endpoint);
    const notice = panel.locator('.plugin-page-notice');
    await expect(notice).toBeVisible();
    const save = /^(保存|应用|Save|Apply)/;
    const buttons = [panel.locator('.plugin-header-actions button').filter({ hasText: save }), frame.locator('button').filter({ hasText: save })];
    const usable = async () => {
      const found = [];
      for (const group of buttons) {
        for (const button of await group.all()) {
          if (await button.isVisible() && await button.isEnabled()) found.push(button);
        }
      }
      return found;
    };
    // The panel's notice can come before the page has drawn its buttons or let go of them.
    await expect.poll(async () => (await usable()).length, { message: 'a save or apply button can be used' }).toBeGreaterThan(0);
    for (const button of await usable()) await button.click({ timeout: 3000 });
    const refused = localeOf(testInfo) === 'zh-CN' ? '不能保存' : 'Nothing can be saved';
    await expect(page.locator('#toastStack')).toContainText(refused);
    back = true;
    await page.locator('#toastStack').evaluate((el) => el.replaceChildren());
    await expect.poll(async () => (await usable()).length).toBeGreaterThan(0);
    for (const button of await usable()) await button.click({ timeout: 3000 });
    await expect(page.locator('#toastStack')).toContainText(refused);
    expect(writes()).toEqual([]);
    await expectNoPageOverflow(page);
    await page.screenshot({ path: testInfo.outputPath('not-loaded.png') });

    failing = false;
    await notice.getByRole('button').click();
    await expect(notice).toBeHidden();
    await expect(frame.locator('main')).toBeVisible();
    expect(writes()).toEqual([]);
    browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of (50[03]|404)/.test(entry)));
  });
}
