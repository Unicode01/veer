// Views that are drawn again every few seconds: the nodes on the page stay the
// same ones, only what changed is written, and a click whose press and release
// lie on either side of a refresh still lands.
const { expect, test } = require('@playwright/test');
const {
  browserErrors,
  localeOf,
  openPlugin,
  openDashboard,
  holdPolling,
  redrawLikeAPoll,
  navigatePage,
  pluginCatalog
} = require('./fixtures.cjs');

test.afterEach(async ({ page }) => {
  expect(browserErrors.get(page) || [], 'browser console and page errors').toEqual([]);
});

// Records what is written into the page from now on; takeWrites returns it.
// The time since the last refresh in the top bar changes by itself, and the
// traffic charts take a new point every few seconds.
const watchWrites = (target) => target.evaluate(() => {
  window.__writes = [];
  const name = (node) => {
    const el = node.nodeType === 1 ? node : node.parentElement;
    const tab = el && el.closest('[id]');
    return (tab ? '#' + tab.id + ' ' : '') + (el ? el.nodeName.toLowerCase() + (el.classList[0] ? '.' + el.classList[0] : '') : node.nodeName);
  };
  new MutationObserver((records) => records.map((record) => record.type + ' ' + name(record.target))
    .filter((write) => !write.includes('#lastSyncLabel ') && !write.endsWith(' svg.sparkline')).forEach((write) => window.__writes.push(write)))
    .observe(document.body, { childList: true, characterData: true, subtree: true });
});
const takeWrites = (target) => target.evaluate(async () => {
  await new Promise((resolve) => setTimeout(resolve, 0));
  return [...new Set(window.__writes.splice(0))].sort();
});
// The controls and rows under a selector, kept to see later that they stayed.
const keep = (target, selector) => target.evaluate((selector) => {
  window.__kept = Array.from(document.querySelectorAll(selector));
  return window.__kept.length;
}, selector);
const gone = (target) => target.evaluate(() => window.__kept.filter((node) => !node.isConnected).map((node) => node.outerHTML.slice(0, 160)));

test('a redraw in place keeps nodes, handlers, focus, selection and what a person opened', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await holdPolling(page);
  const result = await page.evaluate(() => {
    const app = window.VeerApp, out = {}, clicks = [];
    const box = document.createElement('div');
    document.body.appendChild(box);
    const row = (key, text) => {
      const el = document.createElement('p'), name = document.createElement('b'), button = document.createElement('button');
      el.patchKey = key;
      name.textContent = text;
      button.textContent = 'Close';
      button.onclick = () => clicks.push(key + ':' + text);
      el.append(name, button);
      return el;
    };
    const names = () => Array.from(box.querySelectorAll('b')).map((el) => el.textContent).join(' ');

    // Rows are found by key wherever they go; a handler belongs to the last drawing.
    app.patchChildren(box, [row('a', 'a1'), row('b', 'b1'), row('c', 'c1')]);
    const [a, b, c] = box.children, button = b.lastChild;
    button.focus();
    app.patchChildren(box, [row('c', 'c2'), row('d', 'd2'), row('b', 'b2')]);
    out.order = names();
    out.same = box.children[0] === c && box.children[2] === b && b.lastChild === button && !a.isConnected;
    out.focus = document.activeElement === button;
    button.click();
    out.clicks = clicks.splice(0).join(' ');

    // Nothing new, nothing written.
    const observer = new MutationObserver(() => {});
    observer.observe(box, { childList: true, characterData: true, attributes: true, subtree: true });
    app.patchChildren(box, [row('c', 'c2'), row('d', 'd2'), row('b', 'b2')]);
    out.writes = observer.takeRecords().length;

    // A disclosure stays as a person left it, until the drawing itself changes it.
    const details = (open) => {
      const el = document.createElement('details');
      el.open = open;
      el.append(document.createElement('summary'), document.createElement('i'));
      return el;
    };
    app.patchChildren(box, [details(false)]);
    const shown = box.firstChild;
    shown.open = true;
    app.patchChildren(box, [details(false)]);
    out.details = shown.open && box.firstChild === shown;
    app.patchChildren(box, [details(true)]);
    app.patchChildren(box, [details(false)]);
    out.detailsClosed = !shown.open;

    // Fields take the drawn value, but not under the focus.
    const field = (value) => Object.assign(document.createElement('input'), { value });
    app.patchChildren(box, [field('one'), field('two')]);
    const [first, second] = box.children;
    first.focus();
    first.value = 'typing';
    app.patchChildren(box, [field('1'), field('2')]);
    out.fields = first.value + ' ' + second.value;

    // Text that grows keeps what is selected in it.
    const log = (text) => { const el = document.createElement('pre'); el.textContent = text; return el; };
    app.patchChildren(box, [log('first line\n')]);
    const range = document.createRange();
    range.setStart(box.firstChild.firstChild, 0);
    range.setEnd(box.firstChild.firstChild, 5);
    getSelection().removeAllRanges();
    getSelection().addRange(range);
    app.patchChildren(box, [log('first line\nsecond line\n')]);
    out.selection = getSelection().toString();
    out.log = box.textContent;

    // While a button inside is held down the last drawing waits for the release.
    app.patchChildren(box, [row('a', 'a1'), row('b', 'b1')]);
    const held = box.children[1].lastChild;
    const pointer = (type, buttons) => held.dispatchEvent(new PointerEvent(type, { bubbles: true, buttons }));
    pointer('pointerdown', 1);
    out.pressed = app.pointerPressed();
    app.patchChildren(box, [row('a', 'a2')]);
    app.patchChildren(box, [row('a', 'a3')]);
    out.waits = names();
    pointer('pointerup', 0);
    held.click();
    out.heldClick = clicks.splice(0).join(' ');
    out.released = names() + ' ' + app.pointerPressed();

    // A release the page never saw (outside the window) ends with the next move.
    pointer.call(null, 'pointerdown', 1);
    out.lost = app.pointerPressed();
    box.dispatchEvent(new PointerEvent('pointermove', { bubbles: true, buttons: 0 }));
    out.lostAfter = app.pointerPressed();
    box.remove();
    return out;
  });
  expect(result).toEqual({
    order: 'c2 d2 b2', same: true, focus: true, clicks: 'b:b2', writes: 0,
    details: true, detailsClosed: true, fields: 'typing 2',
    selection: 'first', log: 'first line\nsecond line\n',
    pressed: true, waits: 'a1 b1', heldClick: 'b:b1', released: 'a3 false', lost: false, lostAfter: false
  });
});

// A node taken out of the page and put back loses its selection and its scroll
// position, so a list goes around the one a person is in.
test('a redraw moves the other nodes, not the one a person reads or types in', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await holdPolling(page);
  const result = await page.evaluate(() => {
    const app = window.VeerApp, out = {}, text = Array.from({ length: 80 }, (_, i) => '10.0.' + i + '.0/24').join('\n');
    const box = document.createElement('div');
    document.body.appendChild(box);
    const plain = (key) => Object.assign(document.createElement('p'), { patchKey: key, textContent: key });
    const card = (key, value) => {
      const el = document.createElement('section'), area = document.createElement('textarea');
      el.patchKey = key;
      area.rows = 4;
      area.textContent = value;
      el.append(area);
      return el;
    };
    const order = () => Array.from(box.children, (el) => el.patchKey).join(' ');

    app.patchChildren(box, [card('text', text), plain('a'), plain('b'), plain('c')]);
    const area = box.querySelector('textarea');
    area.focus();
    area.setSelectionRange(50, 90);
    area.scrollTop = 200;
    const top = area.scrollTop;
    const place = () => [document.activeElement === area, area.selectionStart, area.selectionEnd, top > 0 && area.scrollTop === top].join(' ');
    // The shortest way to this order takes the card out and puts it at the end.
    app.patchChildren(box, [plain('a'), plain('b'), plain('c'), card('text', text)]);
    out.moved = order() + ' ' + place();
    app.patchChildren(box, [plain('c'), card('text', text), plain('d'), plain('a')]);
    out.mixed = order() + ' ' + place();
    // The text of a field nobody typed in is its value: another drawing leaves it, too.
    app.patchChildren(box, [card('text', 'one line'), plain('a')]);
    out.value = (area.value === text) + ' ' + place();
    area.blur();
    app.patchChildren(box, [card('text', 'one line'), plain('a')]);
    out.blurred = area.value;

    // The same with text selected on the page, outside of any field.
    app.patchChildren(box, [plain('read'), plain('a'), plain('b')]);
    getSelection().selectAllChildren(box.firstChild);
    app.patchChildren(box, [plain('a'), plain('b'), plain('read')]);
    out.selected = order() + ' ' + getSelection().toString().trim();

    // The options of a list a person is in change around the chosen one.
    const list = (values, value) => {
      const el = document.createElement('select');
      values.forEach((text) => el.append(Object.assign(document.createElement('option'), { value: text, textContent: text })));
      el.value = value;
      return el;
    };
    app.patchChildren(box, [list(['gone', 'one', 'two', 'three'], 'two')]);
    box.firstChild.focus();
    app.patchChildren(box, [list(['one', 'two', 'three'], 'two')]);
    out.list = [document.activeElement === box.firstChild, box.firstChild.value].join(' ');
    app.patchChildren(box, [list(['one', 'three'], 'one')]);
    out.listWithout = box.firstChild.value;
    box.remove();
    return out;
  });
  expect(result).toEqual({
    moved: 'a b c text true 50 90 true', mixed: 'c text d a true 50 90 true',
    value: 'true true 50 90 true', blurred: 'one line', selected: 'a b read read',
    list: 'true two', listWithout: 'one'
  });
});

// One list per page of the panel: what the API answers, what a later tick
// changes, and the controls in it.
const common = { tag: 'prod', enabled: true, transparent: false, status: 'running', effective_engine: 'kernel', effective_kernel_engine: 'tc' };
const rule = (id, extra) => ({ ...common, id, in_interface: 'eth0', in_ip: '203.0.113.10', in_port: 8000 + id, out_interface: 'br0', out_ip: '10.0.0.' + id, out_port: 80, protocol: 'tcp', remark: 'rule-' + id, ...extra });
const device = (n, extra) => ({ mac: '02:00:00:00:00:0' + n, hostname: 'device-' + n, addresses: ['192.168.1.' + (10 + n)], interface: 'br-lan', port: 'lan' + n, online: true, sources: ['table', 'neighbour'], upload_bytes: 1000, download_bytes: 1000, upload_kbps: 0, download_kbps: 0, blocked: false, connections: n, ...extra });
const deviceList = (devices) => ({ enabled: true, available: true, capacity: 1024, sampled_at_ms: 1760000000000, devices });
const resources = {
  rules: { body: '#rulesBody', url: '**/api/rules', list: () => Array.from({ length: 25 }, (_, i) => rule(i + 1)), press: '.action-dropdown-trigger', opened: '#rulesBody .action-dropdown.open' },
  sites: { body: '#sitesBody', url: '**/api/sites', list: () => [1, 2, 3].map((id) => ({ ...common, id, domain: 'site-' + id + '.example.com', listen_ip: '203.0.113.10', listen_interface: 'eth0', backend_ip: '10.0.0.' + id, backend_http_port: 80, backend_https_port: 443 })), press: '.action-dropdown-trigger', opened: '#sitesBody .action-dropdown.open' },
  ranges: { body: '#rangesBody', url: '**/api/ranges', list: () => [1, 2, 3].map((id) => ({ ...common, id, in_interface: 'eth0', in_ip: '203.0.113.10', start_port: 1000 * id, end_port: 1000 * id + 99, out_interface: 'br0', out_ip: '10.0.0.' + id, out_start_port: 1000, protocol: 'tcp', remark: 'range-' + id })), press: '.action-dropdown-trigger', opened: '#rangesBody .action-dropdown.open' },
  'egress-nats': { body: '#egressNATsBody', url: '**/api/egress-nats', list: () => [1, 2, 3].map((id) => ({ ...common, id, parent_interface: 'br' + id, child_interface: 'lan' + id, out_interface: 'eth0', out_source_ip: '', protocol: 'tcp+udp', nat_type: 'symmetric' })), press: '.action-dropdown-trigger', opened: '#egressNATsBody .action-dropdown.open' },
  'ipv6-assignments': { body: '#ipv6AssignmentsBody', url: '**/api/ipv6-assignments', list: () => [1, 2, 3].map((id) => ({ ...common, id, parent_interface: 'eth0', target_interface: 'lan' + id, parent_prefix: '2001:db8::/48', assigned_prefix: '2001:db8:' + id + '::/64', remark: 'prefix-' + id })), press: '.action-dropdown-trigger', opened: '#ipv6AssignmentsBody .action-dropdown.open' },
  'managed-networks': { body: '#managedNetworksBody', url: '**/api/managed-networks', list: () => [1, 2, 3].map((id) => ({ ...common, id, name: 'LAN ' + id, bridge_mode: 'create', bridge: 'br-lan' + id, uplink_interface: 'eth0', ipv4_enabled: true, ipv4_cidr: '192.168.' + id + '.1/24' })), press: '.action-dropdown-trigger', opened: '#managedNetworksBody .action-dropdown.open' }
};
// What a tick brings: the last entry is gone, the first has another state.
const later = (list) => list.slice(0, -1).map((item, index) => index ? item : { ...item, enabled: false, status: 'stopped' });

for (const tab of Object.keys(resources)) {
  test('a refresh of the ' + tab + ' list leaves its rows, buttons and header in place', async ({ page }, testInfo) => {
    const { body, url, list, press, opened } = resources[tab];
    let items = list();
    await openDashboard(page, testInfo);
    await page.route(url, (route) => route.request().method() === 'GET' ? route.fulfill({ json: items }) : route.fallback());
    await holdPolling(page);
    await navigatePage(page, tab);
    await redrawLikeAPoll(page);
    const rows = page.locator(body + ' tr');
    await expect(rows.first()).toBeVisible();
    const shown = await rows.count();
    expect(shown).toBe(Math.min(items.length, 10));

    // Ticks without news write nothing, here or anywhere on the page.
    await redrawLikeAPoll(page);
    await watchWrites(page);
    await redrawLikeAPoll(page);
    await redrawLikeAPoll(page);
    expect(await takeWrites(page)).toEqual([]);

    // A tick with news changes cells. Text a person is selecting stays selected.
    // Not kept: the last row, which goes, and the closed menus, where Enable
    // takes the place of Disable.
    expect(await keep(page, ['button:not(.action-dropdown-menu *)', 'input', 'th', 'tbody tr'].map((part) => '#tab-' + tab + ' ' + part + ':not(tbody tr:last-child, tbody tr:last-child *)').join(', '))).toBeGreaterThan(shown);
    const name = rows.nth(0).locator('.resource-name strong, .resource-name .network-detail-link').first();
    const label = await name.textContent(), state = await rows.nth(0).locator('.resource-status').textContent();
    await name.evaluate((el) => getSelection().selectAllChildren(el));
    items = later(items);
    await redrawLikeAPoll(page);
    await expect(rows.nth(0).locator('.resource-status')).not.toHaveText(state);
    expect(await page.evaluate(() => getSelection().toString())).toBe(label);
    expect(await gone(page)).toEqual([]);
    await expect(rows).toHaveCount(Math.min(items.length, 10));

    // A press and its release around a tick that changes the pressed row.
    const trigger = rows.nth(0).locator(press);
    await trigger.scrollIntoViewIfNeeded();
    await trigger.hover();
    await page.mouse.down();
    items = list();
    await redrawLikeAPoll(page);
    await page.mouse.up();
    await expect(page.locator(opened)).toHaveCount(1);
    await expect(page.locator(opened)).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.locator(opened)).toHaveCount(0);

    // The same for the filter chips and, on a wide page, a column header.
    const chip = page.locator('#tab-' + tab + ' .status-chip').nth(3);
    const press2 = async (target, next) => {
      await target.scrollIntoViewIfNeeded();
      await target.hover();
      await page.mouse.down();
      items = next;
      await redrawLikeAPoll(page);
      await page.mouse.up();
    };
    await press2(chip, later(list()));
    await expect(chip).toHaveAttribute('aria-pressed', 'true');
    await expect(rows).toHaveCount(1);
    await page.locator('#tab-' + tab + ' .status-chip').first().click();
    const header = page.locator('#tab-' + tab + ' .column-sort[data-column="status"]');
    if (await header.isVisible()) {
      await press2(header, list());
      await expect(header.locator('xpath=..')).toHaveAttribute('aria-sort', 'ascending');
      await expect(header).toBeFocused();
    }
  });
}

test('checkboxes, pages and the toolbar of the rules list outlive a refresh under the pointer', async ({ page }, testInfo) => {
  let items = resources.rules.list();
  await openDashboard(page, testInfo);
  await page.route('**/api/rules', (route) => route.fulfill({ json: items }));
  await holdPolling(page);
  await navigatePage(page, 'rules');
  await redrawLikeAPoll(page);
  const press = async (target) => {
    await target.scrollIntoViewIfNeeded();
    await target.hover();
    await page.mouse.down();
    items = items.length === 25 ? later(resources.rules.list()) : resources.rules.list();
    await redrawLikeAPoll(page);
    await page.mouse.up();
  };
  const boxes = page.locator('#rulesBody input[type="checkbox"]');
  await press(boxes.nth(1));
  await expect(boxes.nth(1)).toBeChecked();
  await press(boxes.nth(2));
  await expect(page.locator('#rulesBody input[type="checkbox"]:checked')).toHaveCount(2);
  const next = page.locator('#rulesPagination button').last();
  await press(next);
  await expect(page.locator('#rulesBody tr').first()).toContainText('rule-11');
});

test('the device list keeps its rows, cards and the cleanup choice while the counters run', async ({ page }, testInfo) => {
  let items = [device(1), device(2), device(3)];
  await openDashboard(page, testInfo);
  await page.route('**/api/devices**', (route) => route.fulfill({ json: deviceList(items) }));
  await holdPolling(page);
  await navigatePage(page, 'devices');
  await redrawLikeAPoll(page);
  const rows = page.locator('#devicesBody tr');
  await expect(rows).toHaveCount(3);
  await redrawLikeAPoll(page);
  await watchWrites(page);
  await redrawLikeAPoll(page);
  expect(await takeWrites(page)).toEqual([]);
  expect(await keep(page, '#tab-devices button, #tab-devices select, #tab-devices input, #tab-devices th, #devicesBody tr')).toBeGreaterThan(6);
  items = [device(3, { connections: 9, upload_bytes: 5000000 }), device(2), device(1, { online: false })];
  await redrawLikeAPoll(page);
  expect(await gone(page)).toEqual([]);

  const button = rows.filter({ hasText: 'device-2' }).getByRole('button').first();
  await button.scrollIntoViewIfNeeded();
  await button.hover();
  await page.mouse.down();
  items = [device(1), device(2, { connections: 40 }), device(3)];
  await redrawLikeAPoll(page);
  await page.mouse.up();
  await expect(page.locator('.modal.active, .modal.show, .modal[aria-hidden="false"], #tab-devices .action-dropdown.open').first()).toBeVisible();
});

test('the plugin list and the widgets on the start page stay in place across refreshes', async ({ page }, testInfo) => {
  let catalog = JSON.parse(JSON.stringify(pluginCatalog));
  await openDashboard(page, testInfo);
  await page.route('**/api/plugins', (route) => route.fulfill({ json: catalog }));
  await holdPolling(page);
  await navigatePage(page, 'plugins');
  await redrawLikeAPoll(page);
  const rows = page.locator('#pluginsBody tr');
  await expect(rows).toHaveCount(3);
  await redrawLikeAPoll(page);
  await watchWrites(page);
  await redrawLikeAPoll(page);
  expect(await takeWrites(page)).toEqual([]);
  expect(await keep(page, '#tab-plugins button, #tab-plugins input, #pluginsBody tr, #tab-plugins th')).toBeGreaterThan(5);

  // The details of a chain step open with a click around a tick that changes the row.
  const row = rows.filter({ hasText: 'Netfilter Counter' }), step = row.locator('button[aria-expanded]').first();
  await step.scrollIntoViewIfNeeded();
  await step.hover();
  await page.mouse.down();
  catalog = JSON.parse(JSON.stringify(pluginCatalog));
  catalog.plugins[2].version = '1.0.1';
  await redrawLikeAPoll(page);
  await page.mouse.up();
  await expect(step).toHaveAttribute('aria-expanded', 'true');
  await expect(row).toContainText('1.0.1');
  expect(await gone(page)).toEqual([]);
});

test('a plugin card on the start page opens its page from a click around a refresh', async ({ page }, testInfo) => {
  const catalog = JSON.parse(JSON.stringify(pluginCatalog));
  const plugin = catalog.plugins.find((item) => item.ui && item.ui.entry);
  plugin.ui.dashboard_widgets = ['one', 'two'].map((id) => ({ id, title: 'Card ' + id, source: { resource: 'status', key: id }, refresh_seconds: 10 }));
  let packets = 1;
  await openDashboard(page, testInfo);
  await page.route('**/api/plugins', (route) => route.fulfill({ json: catalog }));
  await page.route('**/api/plugins/*/resources/status/*', (route) => route.fulfill({ json: { data: { items: [{ label: 'Packets', value: packets }, { label: 'State', value: 'ok', tone: 'ok' }] } } }));
  await holdPolling(page);
  await navigatePage(page, 'rules');
  await redrawLikeAPoll(page);
  const cards = page.locator('#overviewPluginWidgets .overview-plugin-widget');
  await expect(cards).toHaveCount(2);
  await expect(cards.nth(1)).toContainText('ok');
  await redrawLikeAPoll(page);
  await watchWrites(page);
  await redrawLikeAPoll(page);
  expect(await takeWrites(page)).toEqual([]);
  expect(await keep(page, '#overviewPluginWidgets button, #overviewPluginWidgets li')).toBe(6);
  packets = 2;
  await expect(cards.nth(1)).toContainText('2', { timeout: 20000 });
  expect(await gone(page)).toEqual([]);
  await cards.nth(1).scrollIntoViewIfNeeded();
  await cards.nth(1).hover();
  await page.mouse.down();
  plugin.version = '9.9.9';
  await redrawLikeAPoll(page);
  await page.mouse.up();
  await expect(page.locator('#tab-plugin-' + plugin.ui.page)).toBeVisible();
});

test('the workers list and the kernel cards of Diagnostics stay in place across refreshes', async ({ page }, testInfo) => {
  let workers = [
    { kind: 'kernel', index: 0, status: 'running', binary_hash: '0123456789abcdef', rule_count: 2, rules: [rule(1), rule(2)] },
    { kind: 'rule', index: 1, status: 'running', binary_hash: '0123456789abcdef', rule_count: 1, rules: [rule(3)] }];
  await openDashboard(page, testInfo);
  await page.route('**/api/workers', (route) => route.fulfill({ json: { binary_hash: '0123456789abcdef', workers } }));
  let rules = 2;
  await page.route('**/api/kernel/runtime', (route) => route.fulfill({ json: {
    available: true, default_engine: 'auto', configured_order: ['tc'], traffic_stats: false, kernel_tc_flow_cache: true,
    active_rule_count: rules, active_range_count: 0, kernel_fallback_rule_count: 0, kernel_fallback_range_count: 0,
    transient_fallback_rule_count: 0, transient_fallback_range_count: 0, retry_pending: false, kernel_retry_count: 0,
    kernel_incremental_retry_count: 0, kernel_incremental_retry_fallback_count: 0, engines: []
  } }));
  await page.route('**/api/kernel/memory', (route) => route.fulfill({ json: {
    kernel_release: '6.12.0-1-amd64', accuracy: 'usage', total_bytes: 63000000, map_count: 1, map_bytes: 62200000, program_count: 40, program_bytes: 800000,
    program_translated_bytes: 500000, program_jited_bytes: 300000, scanned_fds: 180, cpu: { bpf_stats_enabled: false },
    maps: [{ name: 'flows_v4', id: 1, type: 'Hash', key_size: 16, value_size: 64, max_entries: 131072, bytes: 62200000, owner: 'tc' }]
  } }));
  await holdPolling(page);
  await navigatePage(page, 'diagnostics');
  await redrawLikeAPoll(page);
  const rows = page.locator('#workersBody tr');
  await expect(rows).toHaveCount(2);
  await redrawLikeAPoll(page);
  await watchWrites(page);
  await redrawLikeAPoll(page);
  expect(await takeWrites(page)).toEqual([]);
  expect(await keep(page, '#tab-diagnostics button, #workersBody tr, #workersBody td, .kernel-runtime-card')).toBeGreaterThan(13);
  const failed = await page.evaluate(() => window.VeerApp.statusInfo('error').text);
  rules = 17;
  workers = [{ ...workers[1], status: 'error', last_error: 'address in use' }, workers[0]];
  await redrawLikeAPoll(page);
  const type = (name) => rows.filter({ has: page.locator('.worker-type-' + name) });
  await expect(type('rule')).toContainText(failed);
  await expect(type('kernel')).not.toContainText(failed);
  await expect(page.locator('#kernelRuntimeSummary')).toContainText('17');
  expect(await gone(page)).toEqual([]);
});

// The tick of a plugin page: the pages read their state at once when they
// become visible, which is the same code their timers run.
async function pluginFrame(page, id, ui) {
  const handle = await page.locator('#tab-plugin-' + ui + ' iframe').elementHandle();
  return handle.contentFrame();
}
async function tick(frame, calls, name) {
  const count = () => calls.filter((call) => call.name === name).length, before = count();
  await frame.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  await expect.poll(count).toBeGreaterThan(before);
  // The answer to a later call comes after the page drew the first one.
  await frame.evaluate((name) => window.VeerPluginHost.action(name, {}).catch(() => null), name);
}
async function pressAcross(page, target, meanwhile) {
  await target.scrollIntoViewIfNeeded();
  await target.hover();
  await page.mouse.down();
  await meanwhile();
  await page.mouse.up();
}

test('DDNS: row buttons, the history and selected text stay across status ticks', async ({ page }, testInfo) => {
  const zh = localeOf(testInfo) === 'zh-CN', text = (a, b) => zh ? a : b;
  const records = ['home', 'office'].map((key) => ({ key, enabled: true, data: { name: key, provider: 'cloudflare', domain: 'example.com', record: key, source_mode: 'wan', wan_id: 'default', ip_version: 'ipv4', ttl: 1, interval_seconds: 300 } }));
  let ip = 1;
  const history = [];
  const status = () => ({ summary: { total: 2, synced: 2, waiting: 0, error: 0 }, history: history.slice(),
    profiles: records.map((r) => ({ key: r.key, fqdn: r.key + '.example.com', state: 'synced', credential_configured: true, current_ipv4: '203.0.113.' + ip, last_update_at: 1760000000000 + ip * 1000 })) });
  const { frame: shown, calls } = await openPlugin(page, testInfo, 'ddns', ({ method, kind, name }) => {
    if (kind === 'resources' && name === 'profiles' && method === 'GET') return { records };
    if (name === 'status') return { result: status() };
    if (name === 'interfaces') return { result: { wans: [], interfaces: [] } };
    return {};
  });
  const frame = await pluginFrame(page, 'ddns', 'ddns');
  const rows = shown.locator('tbody').first().locator('tr');
  await expect(rows).toHaveCount(2);
  await tick(frame, calls, 'status');
  await watchWrites(frame);
  await tick(frame, calls, 'status');
  expect(await takeWrites(frame)).toEqual([]);

  // A new address and a first history entry: the cells change, the rows stay.
  expect(await keep(frame, 'main button, main tbody tr, main .veer-stat')).toBeGreaterThan(14);
  await rows.nth(1).locator('strong').evaluate((el) => getSelection().selectAllChildren(el));
  ip = 2;
  history.unshift({ at: 1760000000000, name: 'home', profile: 'home', fqdn: 'home.example.com', trigger: 'wan_event', family: 'ipv4', ip: '203.0.113.2', result: 'updated', message: 'updated' });
  await tick(frame, calls, 'status');
  await expect(rows.nth(1)).toContainText('203.0.113.2');
  expect(await gone(frame)).toEqual([]);
  expect(await frame.evaluate(() => getSelection().toString())).toBe('office');
  const past = shown.locator('tbody').nth(1).locator('tr');
  await expect(past).toHaveCount(1);
  const first = await past.first().elementHandle();
  history.unshift({ ...history[0], at: 1760000005000, ip: '203.0.113.3' });
  await tick(frame, calls, 'status');
  await expect(past).toHaveCount(2);
  expect(await first.evaluate((el) => el.isConnected && el === el.parentNode.lastChild)).toBe(true);

  await pressAcross(page, rows.nth(1).getByRole('button', { name: text('删除', 'Delete'), exact: true }), async () => { ip = 4; await tick(frame, calls, 'status'); });
  await expect(page.locator('#confirmModal')).toBeVisible();
  await expect(page.locator('#confirmMessage')).toContainText('office');
  await page.locator('#confirmCancelBtn').click();
  await expect(rows.nth(1)).toContainText('203.0.113.4');
});

test('UPnP: a mapping can be removed while leases count down and others come and go', async ({ page }, testInfo) => {
  const zh = localeOf(testInfo) === 'zh-CN', text = (a, b) => zh ? a : b;
  const mapping = (n, left) => ({ key: 'tcp-' + n, protocol: 'TCP', external_port: n, internal_ip: '192.168.1.20', internal_port: n, description: 'game-' + n, lan_interface: 'br-lan', permanent: false, remaining_seconds: left });
  let mappings = [mapping(4001, 3000), mapping(4002, 3000)], warnings = ['The WAN address is private'];
  const revoked = [];
  const { frame: shown, calls } = await openPlugin(page, testInfo, 'upnp', ({ method, kind, name, payload }) => {
    if (name === 'status') return { result: { status: { state: 'running', wan_ip: '203.0.113.7', max_mappings: 64, warnings, ssdp_listening: true, listeners: [{ interface: 'br-lan', address: '192.168.1.1:49152', listening: true }] }, mappings, stats: { soap_requests: 1, mappings_rejected: 0 } } };
    if (name === 'settings' && method === 'GET') return { records: [] };
    if (name === 'revoke_mapping') { revoked.push(payload.key); mappings = mappings.filter((m) => m.key !== payload.key); return {}; }
    return {};
  });
  const frame = await pluginFrame(page, 'upnp', 'upnp');
  const rows = shown.locator('tbody').first().locator('tr');
  await expect(rows).toHaveCount(2);
  await tick(frame, calls, 'status');
  await watchWrites(frame);
  await tick(frame, calls, 'status');
  expect(await takeWrites(frame)).toEqual([]);

  expect(await keep(frame, 'main button, main tbody tr, main .veer-notice, main .veer-stat')).toBeGreaterThan(9);
  mappings = [mapping(3999, 3600), mapping(4001, 2400), mapping(4002, 2400)];
  await tick(frame, calls, 'status');
  await expect(rows).toHaveCount(3);
  await expect(rows.first()).toContainText('3999');
  expect(await gone(frame)).toEqual([]);

  await pressAcross(page, rows.nth(2).getByRole('button'), async () => {
    mappings = [mapping(4002, 1200), mapping(4005, 3600)];
    await tick(frame, calls, 'status');
  });
  await expect(page.locator('#confirmMessage')).toContainText('4002');
  await expect(rows.first()).toContainText('4002');
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => revoked).toEqual(['tcp-4002']);
  await expect(rows).toHaveCount(1);

  // The warning closes with a click around a tick, and stays closed.
  const note = shown.locator('.upnp-note');
  await pressAcross(page, note.locator('.veer-notice-close'), () => tick(frame, calls, 'status'));
  await expect(note).toBeHidden();
  await tick(frame, calls, 'status');
  await expect(note).toBeHidden();
});

test('PPPoE: opened details and selected text stay while the session counters run', async ({ page }, testInfo) => {
  let bytes = 1000000, failure = '';
  const session = () => ({ profile_key: 'default', wan_id: 'default', session_id: 4660, session_id_hex: '1234', lcp_ready: true, phase: 'session_ready', interface: 'eth0', auth_sent: true, auth_method: 'chap', updated_at: '2026-01-01T00:00:00Z',
    ipcp: { address: '100.64.12.34' }, message: failure, tunnel: { mode: 'tc', prepared_l2_note: 'mtu 1492' },
    frames: [{ protocol: 'LCP', event: 'Configure-Request', code: 1 }, { protocol: 'IPCP', event: 'Configure-Ack', code: 2 }], tags: [] });
  const { frame: shown, calls } = await openPlugin(page, testInfo, 'pppoe_client', ({ method, kind, name }) => {
    if (kind === 'resources' && name === 'profiles') return { records: [{ key: 'default', enabled: true, data: { interface: 'eth0', username: 'user' } }] };
    if (kind === 'resources' && name === 'sessions') return { records: [{ key: 'last', data: session() }] };
    if (name === 'traffic_stats') return { result: { available: true, profile_key: 'default', session_id: 4660, sampled_at_ms: 1760000000000 + bytes, rx_packets: 10, tx_packets: 10, rx_bytes: bytes, tx_bytes: bytes } };
    return {};
  });
  const frame = await pluginFrame(page, 'pppoe_client', 'pppoe');
  const state = shown.locator('.pppoe-runtime'), details = state.locator('details');
  await expect(details).toBeVisible();

  // Opened with a click around a tick, still open and the same element after others.
  await pressAcross(page, details.locator('summary'), async () => { bytes += 5000000; await tick(frame, calls, 'traffic_stats'); });
  await expect(details).toHaveAttribute('open', '');
  expect(await keep(frame, '.pppoe-runtime details, .pppoe-runtime summary, .pppoe-runtime .veer-stat, .pppoe-runtime tr')).toBeGreaterThan(12);
  const address = state.locator('.veer-stat').filter({ hasText: '100.64.12.34' }).locator('span').last();
  await address.evaluate((el) => getSelection().selectAllChildren(el));
  for (let n = 0; n < 2; n++) {
    bytes += 5000000;
    await tick(frame, calls, 'traffic_stats');
  }
  await expect(details).toHaveAttribute('open', '');
  expect(await gone(frame)).toEqual([]);
  expect(await frame.evaluate(() => getSelection().toString())).toBe('100.64.12.34');

  // An error notice comes and goes between the counters and the details.
  failure = 'LCP echo timed out';
  await tick(frame, calls, 'traffic_stats');
  await expect(state.locator('.pppoe-error-banner')).toContainText('LCP echo timed out');
  failure = '';
  await tick(frame, calls, 'traffic_stats');
  await expect(state.locator('.pppoe-error-banner')).toHaveCount(0);
  expect(await gone(frame)).toEqual([]);

  // Closed by hand it stays closed.
  await details.locator('summary').click();
  await expect(details).not.toHaveAttribute('open', '');
  bytes += 5000000;
  await tick(frame, calls, 'traffic_stats');
  await expect(details).not.toHaveAttribute('open', '');
});

test('VPN control API: a connection can be closed and its text selected while the list refreshes every 2 s', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  const zh = localeOf(testInfo) === 'zh-CN', text = (a, b) => zh ? a : b;
  const phone = page.viewportSize().width < 860;
  const profile = { key: 'hk', revision: 1, enabled: true, data: { driver: 'mihomo', slot: 1, mtu: 1420, upstream_interface: 'eth0', config_secret: 'core_mihomo_hk', controller: true } };
  let round = 0, order = ['c1', 'c2', 'c3'];
  const closed = [];
  const connection = (id) => ({ id, upload: 1000 * (round + 1), download: 2000 * (round + 1), chains: ['hk-1', 'PROXY'], metadata: { network: 'tcp', sourceIP: '192.168.1.20', sourcePort: '50000', host: id + '.example.com', destinationPort: '443' } });
  const { frame: shown } = await openPlugin(page, testInfo, 'vpn_core', ({ kind, name, payload }) => {
    if (kind === 'resources' && name === 'profiles') return { records: [profile] };
    if (kind === 'resources' && name === 'status') return { records: [{ key: 'hk', data: { phase: 'applied', local_interface: 'veervpn1', profile_revision: 1, controller: true } }] };
    if (kind === 'resources') return { records: [] };
    switch (name) {
      case 'health_status': return { result: { items: [] } };
      case 'core_status': return { result: { versions: [] } };
      case 'upstream_interfaces': return { result: { items: [] } };
      case 'core_form': return { result: { mode: 'empty' } };
      case 'inspect': return { result: { phase: 'applied', driver: 'mihomo', interface: 'veertun1', local_interface: 'veervpn1' } };
      case 'steering_get': return { result: { plan: { interfaces: [], bypass: [], rules: [] }, exits: [], targets: [], interfaces: [], missing: [], active: false, steer_interfaces: [] } };
      case 'steering_stats': return { result: { rules: [], targets: [], at: 1760000000000 } };
      case 'core_api': case 'core_api_call': {
        const target = payload.path.join('/');
        if (payload.method === 'DELETE') { closed.push(target); order = order.filter((id) => 'connections/' + id !== target); return { result: { status: 204, data: null, truncated: false } }; }
        if (target === 'version') return { result: { status: 200, data: { version: 'v1.19.33' }, truncated: false } };
        if (target === 'group') return { result: { status: 200, data: { proxies: [{ name: 'PROXY', type: 'Selector', now: 'hk-1', all: ['hk-1'] }] }, truncated: false } };
        if (target === 'rules') return { result: { status: 200, data: { rules: [], total: 0, matched: 0 }, truncated: false } };
        round++;
        return { result: { status: 200, data: { uploadTotal: 1000 * round, downloadTotal: 2000 * round, connections: order.map(connection), total: order.length, matched: order.length }, truncated: false } };
      }
    }
    return {};
  });
  const frame = await pluginFrame(page, 'vpn_core', 'vpn');
  await shown.locator('.vpn-outlet').getByRole('button', { name: text('控制 API', 'Control API'), exact: true }).click();
  const list = shown.locator('.vpn-api-conns'), rows = list.locator('.vpn-api-conn');
  await expect(rows).toHaveCount(3);
  const refreshes = async (count) => { const until = round + count; await expect.poll(() => round, { timeout: 15000 }).toBeGreaterThanOrEqual(until); await frame.evaluate(() => window.VeerPluginHost.action('core_status', {})); };
  const hosts = () => rows.locator('.vpn-api-target').allTextContents();
  const named = (...ids) => ids.map((id) => id + '.example.com:443');

  // Two refreshes, the order reversed: the rows move, none is built anew, and
  // the selected address stays selected.
  expect(await keep(frame, '.vpn-api-conns, .vpn-api-conn, .vpn-api-conn-head, .vpn-api-conn button, .vpn-api-conns ~ .vpn-actions button')).toBe(9);
  await page.mouse.move(2, 2);
  order = ['c3', 'c2', 'c1'];
  await refreshes(2);
  await expect.poll(hosts).toEqual(named('c3', 'c2', 'c1'));
  await rows.nth(1).locator('.vpn-api-target span').evaluate((el) => getSelection().selectAllChildren(el));
  order = ['c1', 'c3', 'c2'];
  await refreshes(2);
  // Text in the list is selected: the rows keep their places meanwhile.
  expect(await hosts()).toEqual(named('c3', 'c2', 'c1'));
  expect(await frame.evaluate(() => getSelection().toString())).toBe('c2.example.com:443');
  await expect(rows.nth(1).locator('.vpn-api-traffic')).not.toContainText('2.0 KiB');
  expect(await gone(frame)).toEqual([]);
  await frame.evaluate(() => getSelection().removeAllRanges());
  await refreshes(1);
  await expect.poll(hosts).toEqual(named('c1', 'c3', 'c2'));

  // Under the pointer they keep their places too, a new one comes last.
  if (!phone) {
    await rows.nth(1).hover();
    order = ['c4', 'c2', 'c3', 'c1'];
    await refreshes(2);
    expect(await hosts()).toEqual(named('c1', 'c3', 'c2', 'c4'));
  }

  // Press Close, two refreshes later release: that connection is closed, no other.
  const target = rows.filter({ hasText: 'c3.example.com' }).getByRole('button');
  await pressAcross(page, target, async () => { order = ['c2', 'c3', 'c1']; await refreshes(2); });
  await expect.poll(() => closed).toEqual(['connections/c3']);
  await expect(rows.filter({ hasText: 'c3.example.com' })).toHaveCount(0);

  // Close all asks first.
  await pressAcross(page, shown.locator('.vpn-api').getByRole('button', { name: text('断开全部连接', 'Close all connections'), exact: true }), () => refreshes(1));
  await expect(page.locator('#confirmModal')).toBeVisible();
  await page.locator('#confirmCancelBtn').click();
  expect(closed).toEqual(['connections/c3']);
});

test('DNS: the query log and the rule sets keep their rows, selected text and the scroll position across refreshes and a reload', async ({ page }, testInfo) => {
  const zh = localeOf(testInfo) === 'zh-CN', text = (a, b) => zh ? a : b;
  const now = Date.now();
  const entry = (sequence) => ({ sequence, time: now - (100 - sequence) * 1000, client: '192.168.1.' + sequence, name: 'host-' + sequence + '.example', type: 'A', rcode: 'NOERROR', source: 'upstream', rule: null, upstream: 'default', server: '223.5.5.5:53', elapsed_ms: 8, exit: null });
  const log = Array.from({ length: 30 }, (_, i) => entry(30 - i));
  const records = {
    settings: [{ key: 'default', enabled: true, data: { enabled: true, listen_interfaces: ['br-lan'], port: 53, query_log: true } }],
    upstreams: [{ key: 'default', enabled: true, data: { servers: ['223.5.5.5'] } }],
    rules: ['ads', 'trackers', 'work'].map((key) => ({ key, enabled: true, data: { name: key, action: 'block', domains: [key + '.example'] } })),
    hosts: []
  };
  let hits = 1;
  const stats = () => ({ queries: hits, cache_hits: 0, cache_misses: hits, forwarded: hits, coalesced: 0, failed: 0, timeouts: 0, blocked: 0, stale: 0, refreshes: 0, connections: 0, cache: { entries: 1, capacity: 10000 },
    rules: records.rules.map((record) => ({ key: record.key, entries: 1, hits })), groups: [] });
  const { frame: shown, panel, calls } = await openPlugin(page, testInfo, 'dns_core', ({ method, kind, name, payload }) => {
    if (kind === 'resources' && method === 'GET') return { records: records[name] || [] };
    if (kind === 'files') return { area: 'rulesets', files: [] };
    if (name === 'status') return { result: { status: { state: 'running', listeners: [], problems: [], restarts: 0 }, stats: stats(), exits: { state: 'active', error: '' }, updating: {}, lists: {} } };
    if (name === 'interfaces') return { result: { interfaces: [] } };
    if (name === 'query_log') return { result: { enabled: true, capacity: 1000, total: log.length, entries: log.slice(0, payload.limit), next: null } };
    return undefined;
  });
  const frame = await pluginFrame(page, 'dns_core', 'dns');
  const card = (zhName, enName) => shown.locator('section').filter({ has: shown.getByRole('heading', { name: text(zhName, enName), exact: true }) });
  const logRows = card('查询日志', 'Query Log').locator('tbody tr');
  const ruleRows = card('规则集', 'Rule Sets').locator('tbody tr');
  await expect(logRows).toHaveCount(30);
  await expect(ruleRows).toHaveCount(3);
  await holdPolling(page);

  // The dashboard scrolled to the middle of the log, a query name selected.
  await logRows.nth(20).scrollIntoViewIfNeeded();
  const scrolled = await page.evaluate(() => window.scrollY);
  expect(scrolled).toBeGreaterThan(300);
  await page.evaluate(() => {
    window.__lowestScroll = window.scrollY;
    window.addEventListener('scroll', () => { window.__lowestScroll = Math.min(window.__lowestScroll, window.scrollY); });
  });
  expect(await keep(frame, 'main tbody tr, main tbody button')).toBeGreaterThan(33);
  await logRows.nth(20).locator('td').nth(2).evaluate((el) => getSelection().selectAllChildren(el));
  const selected = await frame.evaluate(() => getSelection().toString());
  expect(selected).toContain('host-10.example');

  // New queries come in above; the rows shown stay, and so does what is selected.
  log.unshift(entry(33), entry(32), entry(31));
  await card('查询日志', 'Query Log').getByRole('button', { name: text('刷新日志', 'Refresh Log'), exact: true }).dispatchEvent('click');
  await expect(logRows).toHaveCount(33);
  await expect(logRows.first()).toContainText('host-33.example');
  expect(await gone(frame)).toEqual([]);
  expect(await frame.evaluate(() => getSelection().toString())).toBe(selected);

  // The hits of the rule sets change with the status; the rows stay.
  hits = 7;
  await tick(frame, calls, 'status');
  await expect(ruleRows.first().locator('td').nth(4)).toHaveText('7');
  expect(await gone(frame)).toEqual([]);
  expect(await frame.evaluate(() => getSelection().toString())).toBe(selected);
  expect(await page.evaluate(() => [window.scrollY, window.__lowestScroll])).toEqual([scrolled, scrolled]);

  // The page loaded again: the frame keeps its height until the new page is
  // drawn, so the dashboard stays where it was scrolled.
  const before = await panel.locator('iframe').evaluate((el) => el.getBoundingClientRect().height);
  const asked = calls.filter((call) => call.name === 'query_log').length;
  await page.evaluate(() => {
    const iframe = document.querySelector('#tab-plugin-dns iframe');
    window.__lowestFrame = iframe.getBoundingClientRect().height;
    new MutationObserver(() => { window.__lowestFrame = Math.min(window.__lowestFrame, iframe.getBoundingClientRect().height); }).observe(iframe, { attributes: true });
  });
  await panel.locator('.plugin-page-toolbar .btn-reload-plugin-page').dispatchEvent('click');
  await expect.poll(() => calls.filter((call) => call.name === 'query_log').length).toBeGreaterThan(asked);
  await expect(logRows).toHaveCount(33);
  await page.waitForTimeout(300);
  expect(await page.evaluate(() => window.__lowestFrame)).toBeGreaterThanOrEqual(before - 1);
  expect(await page.evaluate(() => window.__lowestScroll)).toBe(scrolled);
  expect(await page.evaluate(() => window.scrollY)).toBe(scrolled);
});
