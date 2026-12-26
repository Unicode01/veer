// The sidebar's list of pages, and what a list remembers between visits.
const { expect, test } = require('@playwright/test');
const { pluginCatalog, openDashboard, holdPolling, redrawLikeAPoll, navigatePage, bundledPluginEntry, expectReadableThemes } = require('./fixtures.cjs');

const ALL = ['ddns', 'dns_core', 'firewall', 'lan_core', 'multiwan', 'packet_observer', 'pppoe_client', 'qos', 'router_wizard', 'upnp', 'vpn_core', 'vtolocal', 'wan_core'];
const ORDER = ['router', 'wan', 'pppoe', 'multiwan', 'lan', 'dns', 'firewall', 'vpn', 'qos', 'upnp', 'ddns', 'vtolocal', 'observe'];
const catalog = (ids) => ({ ...pluginCatalog, plugins: [pluginCatalog.plugins[0], ...ids.map(bundledPluginEntry)] });
const nav = (page) => page.locator('#mainSidebar nav');
const pluginTabs = (page) => page.locator('.tabs .plugin-page-tab').evaluateAll((items) => items.map((item) => item.dataset.tab.replace('plugin-', '')));
// How far an entry reaches out of the part of the sidebar that is seen; 0 when all of it is seen.
const hidden = (page, tab) => page.evaluate((tab) => {
  const view = document.querySelector('#mainSidebar nav').getBoundingClientRect(), box = document.getElementById('tab-' + tab + '-button').getBoundingClientRect();
  return Math.max(0, Math.ceil(view.top - box.top - 0.5), Math.ceil(box.bottom - view.bottom - 0.5));
}, tab);

test('plugin pages stand in the order of a router, also one that comes later', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await holdPolling(page);
  let plugins = catalog(ALL.filter((id) => id !== 'lan_core'));
  await page.route('**/api/plugins', (route) => route.fulfill({ json: plugins }));
  await redrawLikeAPoll(page);
  expect(await pluginTabs(page)).toEqual(ORDER.filter((name) => name !== 'lan'));
  await page.evaluate(() => { window.__tabs = new Map([...document.querySelectorAll('.tabs .tab')].map((tab) => [tab.dataset.tab, tab])); });

  plugins = catalog(ALL);
  await redrawLikeAPoll(page);
  expect(await pluginTabs(page)).toEqual(ORDER);
  // The others are the same buttons, and all of them sit in the plugins' group.
  expect(await page.evaluate(() => [...document.querySelectorAll('.tabs .tab')].filter((tab) => window.__tabs.get(tab.dataset.tab) !== tab).map((tab) => tab.dataset.tab))).toEqual(['plugin-lan']);
  const all = await page.locator('.tabs > *').evaluateAll((items) => items.map((item) => item.dataset.tab || item.className.split(' ').pop()));
  expect(all.slice(all.indexOf('nav-group-extensions'))).toEqual(['nav-group-extensions', 'plugins', ...ORDER.map((name) => 'plugin-' + name), 'nav-group-runtime', 'diagnostics', 'settings']);
});

test('a sidebar taller than the window shows the entry of the current page', async ({ page }, testInfo) => {
  test.skip(testInfo.project.name.startsWith('mobile'), 'the phone sidebar puts the focus on the entry when it opens');
  await page.setViewportSize({ width: 1280, height: 720 });
  await openDashboard(page, testInfo);
  await holdPolling(page);
  let plugins = catalog(ALL);
  await page.route('**/api/plugins', (route) => route.fulfill({ json: plugins }));
  await redrawLikeAPoll(page);
  const top = () => nav(page).evaluate((el) => el.scrollTop);
  expect(await top()).toBe(0);
  expect(await hidden(page, 'settings')).toBeGreaterThan(0);

  // Opened from elsewhere, not by a click in the sidebar.
  await page.evaluate(() => window.VeerApp.activateTab('settings'));
  expect(await hidden(page, 'settings')).toBe(0);
  await page.evaluate(() => window.VeerApp.activateTab('rules'));
  expect(await hidden(page, 'rules')).toBe(0);
  await page.evaluate(() => window.VeerApp.activateTab('plugin-observe', { skipLoad: true }));
  expect(await hidden(page, 'plugin-observe')).toBe(0);

  // Somebody looks elsewhere in the list: a refresh leaves it there.
  await nav(page).evaluate((el) => { el.scrollTop = 0; });
  expect(await hidden(page, 'plugin-observe')).toBeGreaterThan(0);
  await redrawLikeAPoll(page);
  expect(await top()).toBe(0);
  // So does a page that goes away, or one that comes in below the current one.
  plugins = catalog(ALL.filter((id) => id !== 'wan_core'));
  await redrawLikeAPoll(page);
  expect(await pluginTabs(page)).toHaveLength(ALL.length - 1);
  expect(await top()).toBe(0);
  plugins = catalog(ALL);
  await page.evaluate(() => window.VeerApp.activateTab('rules'));
  await nav(page).evaluate((el) => { el.scrollTop = 200; });
  expect(await hidden(page, 'rules')).toBeGreaterThan(0);
  for (const ids of [ALL.filter((id) => id !== 'qos'), ALL]) {
    plugins = catalog(ids);
    await redrawLikeAPoll(page);
    expect(await pluginTabs(page)).toHaveLength(ids.length);
    expect(await top()).toBe(200);
  }
  // One that comes in above it pushes it out of sight: it is shown again.
  plugins = catalog(ALL.filter((id) => id !== 'wan_core'));
  await redrawLikeAPoll(page);
  await page.evaluate(() => window.VeerApp.activateTab('plugin-observe', { skipLoad: true }));
  await nav(page).evaluate((el) => { el.scrollTop -= document.getElementById('tab-plugin-observe-button').offsetHeight; });
  expect(await hidden(page, 'plugin-observe')).toBe(0);
  plugins = catalog(ALL);
  await redrawLikeAPoll(page);
  expect(await hidden(page, 'plugin-observe')).toBe(0);

  // The list does not move under a click, not even on an entry the edge cuts in half.
  await nav(page).evaluate((el) => { el.scrollTop = 0; });
  const cut = page.locator('#tab-plugin-multiwan-button');
  await nav(page).evaluate((el) => {
    const view = el.getBoundingClientRect(), box = document.getElementById('tab-plugin-multiwan-button').getBoundingClientRect();
    el.scrollTop += Math.round(box.top + box.height / 2 - view.bottom);
  });
  const before = await top(), box = await cut.boundingBox();
  expect(await hidden(page, 'plugin-multiwan')).toBeGreaterThan(5);
  await page.mouse.dblclick(box.x + 60, box.y + 6);
  await expect(cut).toHaveAttribute('aria-selected', 'true');
  expect(await top()).toBe(before);

  // After a reload the plugins' pages come in above the last entries.
  await page.evaluate(() => window.VeerApp.activateTab('settings'));
  await page.mouse.move(900, 400);
  await page.reload();
  await expect(page.locator('.tabs .plugin-page-tab')).toHaveCount(ORDER.length);
  await expect(page.locator('#tab-settings-button')).toHaveAttribute('aria-selected', 'true');
  await expect.poll(() => hidden(page, 'settings')).toBe(0);
});

test('"Plugins" says how many plugins failed and which', async ({ page }, testInfo) => {
  const phone = testInfo.project.name.startsWith('mobile');
  await openDashboard(page, testInfo);
  await holdPolling(page);
  let plugins = catalog(['wan_core', 'lan_core', 'vpn_core']);
  await page.route('**/api/plugins', (route) => route.fulfill({ json: plugins }));
  await redrawLikeAPoll(page);
  const entry = page.locator('#tab-plugins-button'), mark = entry.locator('.nav-alert');
  await expect(mark).toHaveCount(0);

  // A failed plugin has no page; one that is switched off is no failure.
  plugins = catalog(['wan_core', 'lan_core', 'vpn_core']);
  Object.assign(plugins.plugins[3], { status: 'error', asset_base_path: '' });
  Object.assign(plugins.plugins[2], { status: 'disabled', enabled: false, asset_base_path: '' });
  await redrawLikeAPoll(page);
  await expect(mark).toHaveText(phone ? '1 failed' : '1 异常');
  await expect(mark).toHaveAttribute('title', plugins.plugins[3].name);
  await expect(entry.locator('.nav-count')).toHaveText('4');
  expect(await pluginTabs(page)).toEqual(['wan']);
  // On one line, readable in both themes: at rest, then selected on its tint.
  if (phone) await page.locator('#sidebarToggle').click();
  const line = await entry.evaluate((el) => ({ height: el.offsetHeight, over: el.scrollWidth - el.clientWidth, usual: document.getElementById('tab-rules-button').offsetHeight }));
  expect(line).toEqual({ height: line.usual, over: 0, usual: line.usual });
  await expectReadableThemes(page, entry);
  if (phone) await page.keyboard.press('Escape');
  await page.evaluate(() => window.VeerApp.activateTab('plugins', { skipLoad: true }));
  if (phone) await page.locator('#sidebarToggle').click();
  await expectReadableThemes(page, entry);

  plugins = catalog(['wan_core', 'lan_core', 'vpn_core']);
  await redrawLikeAPoll(page);
  await expect(mark).toHaveCount(0);
});

test('a list keeps its page size over a reload and over "Reset View"', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await holdPolling(page);
  const rows = page.locator('#rulesBody tr'), size = page.locator('#tab-rules .pagination-size-select'), reset = page.locator('#clearRulesFilter');
  const rules = await page.evaluate(() => Array.from({ length: 30 }, (_, i) => ({ ...window.VeerApp.state.rules.data[0], id: i + 1, remark: 'rule-' + (i + 1), in_port: 20000 + i })));
  await page.route('**/api/rules', (route) => route.fulfill({ json: rules }));
  await redrawLikeAPoll(page);
  await expect(rows).toHaveCount(10);
  await size.selectOption('20');
  await expect(rows).toHaveCount(20);

  await page.reload();
  await expect(rows).toHaveCount(20);
  await holdPolling(page);
  await expect(size).toHaveValue('20');
  // A size is no change of the view: nothing to reset, and a reset leaves it.
  await expect(reset).toBeHidden();
  await page.locator('#rulesSearchInput').fill('rule-');
  await expect(reset).toBeVisible();
  await reset.click();
  await expect(rows).toHaveCount(20);
  await expect(reset).toBeHidden();
  const sizes = () => page.evaluate(() => ['sites', 'devices', 'ruleStats'].map((table) => window.VeerApp.state[table].pageSize));
  expect(await sizes()).toEqual([10, 25, 20]);

  // The usual size is not written down. A size the list does not offer, or a broken note, counts for nothing.
  await size.selectOption('10');
  expect(await page.evaluate(() => localStorage.getItem('veer_page_sizes'))).toBe('{}');
  for (const [stored, devices] of [['{"rules":7,"devices":50,"sites":"50"}', 50], ['{"rules":', 25], ['null', 25], ['[50]', 25]]) {
    await page.evaluate((stored) => localStorage.setItem('veer_page_sizes', stored), stored);
    await page.reload();
    await expect(rows).toHaveCount(10);
    expect(await sizes(), stored).toEqual([10, devices, 20]);
  }
});
