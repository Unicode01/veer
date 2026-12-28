// What the panel and the script it puts into every plugin page agree on: when
// a page rests, which of its requests count as a person's, how long a question
// waits for its answer, and where a help tip opens.
const { expect, test } = require('@playwright/test');
const { browserErrors, localeOf, openPlugin, openDashboard, navigatePage } = require('./fixtures.cjs');

test.afterEach(async ({ page }) => {
  expect(browserErrors.get(page) || [], 'browser console and page errors').toEqual([]);
});

// Timers and Date.now run ten times as fast in the panel and in the plugin's
// frame, or at another speed. page.clock does not reach a sandboxed frame, and an init script may
// come there after the page's own scripts, so the panel hands it over.
const SPEED = 10;
async function fastTime(page, speed = SPEED) {
  await page.addInitScript((speed) => {
    if (window !== window.top) return;
    const speedUp = (speed) => {
      const now = Date.now, start = now(), later = window.setTimeout, every = window.setInterval;
      Date.now = () => start + (now() - start) * speed;
      window.setTimeout = (fn, ms, ...args) => later(fn, (ms || 0) / speed, ...args);
      window.setInterval = (fn, ms, ...args) => every(fn, (ms || 0) / speed, ...args);
    };
    speedUp(speed);
    const { set } = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'srcdoc');
    Object.defineProperty(HTMLIFrameElement.prototype, 'srcdoc', {
      configurable: true,
      set(html) { set.call(this, html.replace(/<head[^>]*>/, (head) => head + '<script>(' + speedUp + ')(' + speed + ')</' + 'script>')); }
    });
  }, speed);
}
const pass = (page, seconds) => page.waitForTimeout(seconds * 1000 / SPEED);

// The DNS page reads its status every 5 s and at once when it becomes visible.
async function openDNSPage(page, testInfo) {
  await fastTime(page);
  const asked = [];
  page.on('request', (request) => {
    const match = /\/api\/plugins\/dns_core\/(actions\/.*)$/.exec(request.url());
    if (match) asked.push({ name: match[1], background: request.headers()['x-veer-background'] === '1' });
  });
  const opened = await openPlugin(page, testInfo, 'dns_core', ({ method, kind, name }) => {
    if (kind === 'resources' && method === 'GET') return { records: [] };
    if (name === 'interfaces') return { result: { interfaces: [] } };
    if (name === 'query_log') return { result: { entries: [] } };
    if (name === 'status') return { result: { status: { state: 'running', listeners: [], problems: [] }, stats: { queries: 1, cache_hits: 0, cache_misses: 1, rules: [] }, lists: {} } };
    return undefined;
  }, localeOf(testInfo));
  await expect.poll(() => asked.filter((call) => call.name === 'actions/status').length).toBeGreaterThan(0);
  return { ...opened, asked };
}

test('a plugin page rests while another tab of the panel is open and refreshes when it is shown again', async ({ page }, testInfo) => {
  const { frame, asked } = await openDNSPage(page, testInfo);
  asked.length = 0;
  await expect.poll(() => asked.length, 'the open page polls').toBeGreaterThan(1);

  await navigatePage(page, 'rules');
  await expect.poll(() => frame.locator('body').evaluate(() => document.visibilityState)).toBe('hidden');
  asked.length = 0;
  await pass(page, 20);
  expect(asked, 'requests of a page nobody sees').toEqual([]);

  // Without its timers only being shown again can make it ask.
  await frame.locator('body').evaluate(() => {
    for (let id = window.setTimeout(() => {}, 0); id > 0; id--) window.clearTimeout(id);
  });
  await navigatePage(page, 'plugin-dns');
  await expect.poll(() => asked.map((call) => call.name)).toEqual(['actions/status']);
  expect(await frame.locator('body').evaluate(() => [document.visibilityState, document.hidden])).toEqual(['visible', false]);

  // Behind the sign-in form it rests as well.
  await page.evaluate(() => window.VeerApp.showTokenModal({}));
  await expect.poll(() => frame.locator('body').evaluate(() => document.visibilityState)).toBe('hidden');
});

// This page has a poll of its own for each thing that may be under way.
test('the VPN page asks for nothing while nobody sees it and makes up for it at once', async ({ page }, testInfo) => {
  await fastTime(page);
  const asked = [];
  const { frame } = await openPlugin(page, testInfo, 'vpn_core', ({ kind, name, key }) => {
    asked.push(name);
    if (kind === 'files') return { area: 'rulesets', max_files: 128, bytes: 0, files: [] };
    if (kind === 'resources' && !key) {
      if (name === 'profiles') return { records: [{ key: 'wg1', revision: 1, enabled: true, data: { driver: 'wireguard', slot: 1, mtu: 1420, addresses: ['10.77.0.1/32'], peers: [] } }] };
      return { records: name === 'status' ? [{ key: 'wg1', data: { phase: 'starting', local_interface: 'veerwg1', profile_revision: 1 } }] : [] };
    }
    if (name === 'health_status') return { result: { items: [{ key: 'wg1', state: 'healthy', settings: { enabled: true } }] } };
    if (name === 'steering_get') return { result: { plan: { interfaces: [], bypass: [], rules: [] }, exits: [], targets: [], interfaces: [], missing: [], active: false, steer_interfaces: [] } };
    if (name === 'inspect') return { result: { phase: 'starting', driver: 'wireguard', local_interface: 'veerwg1', peers: [] } };
    return undefined;
  }, localeOf(testInfo));
  await expect(frame.locator('.vpn-outlet')).toHaveCount(1);
  asked.length = 0;
  await expect.poll(() => asked.filter((name) => name === 'status').length, 'the open page polls').toBeGreaterThan(1);

  await navigatePage(page, 'rules');
  await expect.poll(() => frame.locator('body').evaluate(() => document.visibilityState)).toBe('hidden');
  await pass(page, 5);
  asked.length = 0;
  await pass(page, 30);
  expect(asked, 'requests of a page nobody sees').toEqual([]);
  await navigatePage(page, 'plugin-vpn');
  await expect.poll(() => ['status', 'health_status', 'inspect'].filter((name) => !asked.includes(name))).toEqual([]);
});

test('the polls of a plugin page left alone are background requests and leave the refresh button alone', async ({ page }, testInfo) => {
  const { frame, asked } = await openDNSPage(page, testInfo);
  // Past the seconds that still belong to opening the page.
  await pass(page, 15);
  await page.evaluate(() => {
    window.refreshButtonChanges = 0;
    new MutationObserver((list) => { window.refreshButtonChanges += list.length; })
      .observe(document.getElementById('refreshNowBtn'), { attributes: true, attributeFilter: ['disabled'] });
  });
  asked.length = 0;
  await pass(page, 20);
  expect(asked.length).toBeGreaterThan(1);
  expect(asked.filter((call) => !call.background), 'polls that count as activity').toEqual([]);
  expect(await page.evaluate(() => window.refreshButtonChanges)).toBe(0);

  // A key press on the page is seen by the frame alone.
  await frame.locator('body').evaluate((body) => { body.tabIndex = -1; body.focus(); });
  await page.keyboard.press('Shift');
  await expect.poll(() => asked.filter((call) => !call.background).map((call) => call.name)).toContain('actions/status');
  await expect.poll(() => page.evaluate(() => window.refreshButtonChanges)).toBeGreaterThan(0);
});

// A page of the test's own in the catalog fixture's plugin.
async function openFixturePage(page, testInfo, html) {
  await openDashboard(page, testInfo);
  if (html) await page.route('**/api/plugins/nf_counter/assets/index.html', (route) => route.fulfill({ contentType: 'text/html; charset=utf-8', body: html }));
  await navigatePage(page, 'plugin-firewall');
  const frame = page.frameLocator('#tab-plugin-firewall iframe');
  await expect(frame.locator('main')).toBeVisible();
  return frame;
}

test('a plugin confirmation answered after half a minute still counts', async ({ page }, testInfo) => {
  await fastTime(page);
  const frame = await openFixturePage(page, testInfo);
  await frame.locator('#confirm').click();
  const submit = page.locator('#confirmSubmitBtn');
  await expect(submit).toBeVisible();
  await pass(page, 40);
  await expect(submit).toBeVisible();
  const answer = () => frame.locator('body').evaluate(() => window.fixtureConfirmResult);
  expect(await answer()).toBe('pending');
  await submit.click();
  await expect.poll(answer).toBe(true);
});

const tipText = 'Which exit a client takes is decided by the first rule that names it, by its address or by its network. '.repeat(4).trim();
const tipPage = (rowHeight) => `<!doctype html>
<html><head><meta charset="utf-8"><title>Tips</title></head>
<body><main class="veer-page"><div id="rows"></div></main>
<script>
  for (var i = 0; i < 60; i++) {
    var row = document.createElement('div');
    row.style.height = '${rowHeight}px';
    row.append('Row ' + i + ' ', window.VeerPluginHost.tip(${JSON.stringify(tipText)}));
    document.getElementById('rows').append(row);
  }
</script></body></html>`;

const isPhone = (testInfo) => testInfo.project.name.startsWith('mobile');

async function openTipPage(page, testInfo, rowHeight = 40) {
  await page.setViewportSize({ width: page.viewportSize().width, height: 800 });
  const frame = await openFixturePage(page, testInfo, tipPage(rowHeight));
  const box = frame.locator('#veer-tip-box');
  // Puts the top of a row's "?" at a height in the window and opens its tip.
  const openTipAt = async (row, y) => {
    const tip = frame.locator('.veer-tip').nth(row);
    await page.evaluate((by) => window.scrollBy({ top: by, behavior: 'instant' }), (await tip.boundingBox()).y - y);
    await expect.poll(async () => Math.abs((await tip.boundingBox()).y - y)).toBeLessThan(2);
    if (isPhone(testInfo)) await tip.tap(); else await tip.hover();
    await expect(box).toBeVisible();
    return tip;
  };
  const place = async (tip) => {
    const t = await box.boundingBox(), at = await tip.boundingBox(), bar = await page.locator('.topbar').boundingBox();
    return t && { side: t.y > at.y ? 'below' : 'above', shown: t.y >= bar.y + bar.height && t.y + t.height <= page.viewportSize().height };
  };
  const isOpen = (tip) => tip.evaluate((el) => el.hasAttribute('aria-describedby'));
  return { frame, box, openTipAt, place, isOpen };
}

test('a help tip opens where the window shows it', async ({ page }, testInfo) => {
  const { box, openTipAt, place } = await openTipPage(page, testInfo);
  const closeTip = async (tip) => { await tip.press('Escape'); await expect(box).toBeHidden(); };

  let tip = await openTipAt(20, 300);
  await expect.poll(() => place(tip)).toEqual({ side: 'below', shown: true });
  await closeTip(tip);
  tip = await openTipAt(30, 770);
  await expect.poll(() => place(tip)).toEqual({ side: 'above', shown: true });
  await closeTip(tip);
  // The last row: the page ends right below it.
  tip = await openTipAt(59, 700);
  await expect.poll(() => place(tip)).toEqual({ side: 'above', shown: true });
  await closeTip(tip);

  // No room on either side: the dashboard scrolls the tip into view.
  await page.setViewportSize({ width: page.viewportSize().width, height: 330 });
  tip = await openTipAt(30, 190);
  await expect.poll(async () => (await place(tip))?.shown).toBe(true);
});

// The scroll that shows the whole tip takes the "?" from under a pointer that rests on it.
async function openScrolledTips(page, testInfo, rowHeight) {
  const tips = await openTipPage(page, testInfo, rowHeight);
  await page.setViewportSize({ width: page.viewportSize().width, height: 330 });
  const openScrolled = async (row) => {
    const tip = await tips.openTipAt(row, 190);
    await expect.poll(async () => (await tips.place(tip))?.shown).toBe(true);
    // Past the scroll, when the browser looks again at what is under the pointer.
    await page.waitForTimeout(400);
    expect(Math.abs((await tip.boundingBox()).y - 190), 'how far the "?" went').toBeGreaterThan(24);
    expect(await tips.isOpen(tip)).toBe(true);
    expect((await tips.place(tip))?.shown).toBe(true);
    return tip;
  };
  return { ...tips, openScrolled };
}

test('a help tip scrolled into view stays open until the pointer leaves', async ({ page }, testInfo) => {
  test.skip(isPhone(testInfo), 'a phone has no pointer to rest');
  // Nothing but the row is where the "?" was.
  const { box, openScrolled, isOpen } = await openScrolledTips(page, testInfo, 200);
  let tip = await openScrolled(10);
  const at = await tip.boundingBox(), x = at.x + at.width / 2;
  // A hand is never quite still, and it may click what it came for.
  await page.mouse.move(x + 3, 203);
  await page.mouse.down();
  await page.mouse.up();
  await page.waitForTimeout(100);
  expect(await isOpen(tip)).toBe(true);
  await page.mouse.move(x + 40, 203);
  await expect(box).toBeHidden();

  // Scrolling on leaves the tip behind.
  tip = await openScrolled(12);
  await page.mouse.wheel(0, 30);
  await expect(box).toBeHidden();
});

test('a "?" that comes under a resting pointer opens once the pointer moves on over it', async ({ page }, testInfo) => {
  test.skip(isPhone(testInfo), 'a phone has no pointer to rest');
  const { frame, openScrolled, isOpen } = await openScrolledTips(page, testInfo, 200);
  const tip = await openScrolled(10), next = frame.locator('#next');
  const at = await tip.boundingBox(), x = at.x + at.width / 2;
  const frameAt = await page.locator('#tab-plugin-firewall iframe').boundingBox();
  // A large one, so that the pointer enters it once only, while it rests.
  await frame.locator('body').evaluate((body, [left, top]) => {
    const el = window.VeerPluginHost.tip('The next one.');
    el.id = 'next';
    el.style.cssText = 'position:absolute;width:80px;height:80px;margin:0;transform:none;left:' + left + 'px;top:' + top + 'px';
    body.append(el);
  }, [x - frameAt.x - 40, 200 - frameAt.y - 40]);
  await page.waitForTimeout(200);
  expect([await isOpen(tip), await isOpen(next)]).toEqual([true, false]);
  await page.mouse.move(x + 20, 200, { steps: 5 });
  await expect.poll(async () => [await isOpen(tip), await isOpen(next)]).toEqual([false, true]);
});

test('a pointer that only passes over a "?" does not scroll the dashboard', async ({ page }, testInfo) => {
  test.skip(isPhone(testInfo), 'a phone has no pointer to rest');
  // Slowly, so that a busy machine passes over it in time.
  await fastTime(page, 0.1);
  const { box, openTipAt } = await openTipPage(page, testInfo, 200);
  await page.setViewportSize({ width: page.viewportSize().width, height: 330 });
  const tip = await openTipAt(10, 190), at = await tip.boundingBox();
  await page.mouse.move(at.x + 60, 200);
  await expect(box).toBeHidden();
  await page.waitForTimeout(1500);
  expect(Math.abs((await tip.boundingBox()).y - 190), 'how far the "?" went').toBeLessThan(2);
});

test('a redraw under a resting pointer gives the new "?" the tip', async ({ page }, testInfo) => {
  test.skip(isPhone(testInfo), 'a phone has no pointer to rest');
  const { frame, box, openTipAt, isOpen } = await openTipPage(page, testInfo);
  const tip = await openTipAt(20, 300);
  await tip.evaluate((el) => {
    el.replaceWith(window.VeerPluginHost.tip('The text of the redrawn page.'));
    document.getElementById('rows').append('One line more.');
  });
  await expect(box).toHaveText('The text of the redrawn page.');
  await expect.poll(() => isOpen(frame.locator('.veer-tip').nth(20))).toBe(true);
  await expect.poll(async () => Math.abs((await box.boundingBox()).y - 300)).toBeLessThan(60);
});

test('an open help tip leaves the dashboard where it was scrolled to', async ({ page }, testInfo) => {
  const { width } = page.viewportSize();
  await page.setViewportSize({ width, height: 800 });
  const frame = await openFixturePage(page, testInfo, tipPage(40));
  const tip = frame.locator('.veer-tip').nth(3);
  if (testInfo.project.name.startsWith('mobile')) await tip.tap(); else await tip.click();
  const box = frame.locator('#veer-tip-box');
  await expect(box).toBeVisible();

  await page.evaluate(() => window.scrollBy({ top: 1100, behavior: 'instant' }));
  await expect.poll(async () => (await box.boundingBox()).y).toBeLessThan(0);
  const frameHeight = () => page.evaluate(() => document.querySelector('#tab-plugin-firewall iframe').offsetHeight);
  const before = { y: await page.evaluate(() => window.scrollY), height: await frameHeight() };
  // A poll of the page draws one more line.
  await frame.locator('#rows').evaluate((rows) => rows.append(rows.lastChild.cloneNode(true)));
  await expect.poll(frameHeight).toBeGreaterThan(before.height);
  await page.waitForTimeout(500);
  expect(await page.evaluate(() => window.scrollY)).toBe(before.y);
  await expect(box).toBeVisible();
});

// A field with a long text whose label holds a "?", scrolled to its middle.
const fieldPage = `<!doctype html>
<html><head><meta charset="utf-8"><title>Field</title></head>
<body><main class="veer-page"><label id="label" style="display:block;padding:24px"><span id="name">Networks </span><br><textarea id="area" rows="5"></textarea></label></main>
<script>
  document.getElementById('name').append(window.VeerPluginHost.tip('Networks that skip the exit.'));
  document.getElementById('area').value = Array.from({ length: 80 }, function (_, i) { return '10.0.' + i + '.0/24'; }).join('\\n');
</script></body></html>`;

test('a click on the label of a long field keeps the place a person reads at', async ({ page }, testInfo) => {
  const frame = await openFixturePage(page, testInfo, fieldPage);
  const area = frame.locator('#area');
  const place = () => area.evaluate((el) => [document.activeElement === el, Math.round(el.scrollTop)]);
  await area.click();
  await area.evaluate((el) => { el.setSelectionRange(0, 0); el.scrollTop = 300; });
  const [, top] = await place();
  expect(top).toBeGreaterThan(100);
  await frame.locator('#name').click({ position: { x: 5, y: 5 } });
  expect(await place()).toEqual([true, top]);
  // Coming from elsewhere as well: the label brings the focus, not the caret into view.
  await area.evaluate((el) => el.blur());
  await frame.locator('#label').click({ position: { x: 5, y: 5 } });
  expect(await place()).toEqual([true, top]);
});

test('a selection drawn out of a field onto its label stays and opens no tip', async ({ page }, testInfo) => {
  test.skip(isPhone(testInfo), 'drawn with a mouse');
  const frame = await openFixturePage(page, testInfo, fieldPage);
  const area = frame.locator('#area');
  await area.evaluate((el) => { el.scrollTop = 300; });
  const from = await area.boundingBox();
  const place = () => area.evaluate((el) => ({ focused: document.activeElement === el, start: el.selectionStart, end: el.selectionEnd }));
  for (const target of ['.veer-tip', '#name', '#label']) {
    const to = await frame.locator(target).boundingBox();
    await page.mouse.move(from.x + 60, from.y + 60);
    await page.mouse.down();
    await page.mouse.move(from.x + 30, from.y + 20, { steps: 4 });
    // Not above the field: a pointer held there goes on scrolling it.
    const drawn = await place();
    expect(drawn.end - drawn.start, target).toBeGreaterThan(5);
    const at = target === '#label' ? { x: from.x - 10, y: from.y + 20 } : { x: to.x + (target === '#name' ? 5 : to.width / 2), y: to.y + to.height / 2 };
    await page.mouse.move(at.x, at.y, { steps: 6 });
    await page.waitForTimeout(400);
    await expect(frame.locator('#veer-tip-box:visible'), target).toHaveCount(0);
    const held = await place();
    await page.mouse.up();
    await page.waitForTimeout(100);
    expect(await place(), target).toEqual(held);
    expect(held.focused && held.end > held.start, target).toBe(true);
    await page.mouse.move(from.x + 60, from.y + from.height + 60);
    await area.evaluate((el) => { el.setSelectionRange(0, 0); el.scrollTop = 300; });
  }
  // The "?" still opens for a pointer that comes to it with no button down.
  await frame.locator('.veer-tip').hover();
  await expect(frame.locator('#veer-tip-box')).toBeVisible();
});

test('a page that could not be read again stays as it is, with what was typed', async ({ page }, testInfo) => {
  const frame = await openFixturePage(page, testInfo, fieldPage);
  await frame.locator('#area').fill('typed');
  const asked = [];
  let failing = true;
  await page.route('**/api/plugins/nf_counter/assets/index.html', (route) => {
    asked.push(failing);
    return failing ? route.fulfill({ status: 502, body: '' }) : route.fallback();
  });
  await page.evaluate(() => window.VeerApp.loadPluginPageForTab('plugin-firewall', { force: true }));
  await expect(page.locator('#toastStack')).toContainText('Bad Gateway');
  expect(asked).toEqual([true]);
  // The next refresh of the panel does not take the page away.
  failing = false;
  await page.evaluate(() => window.VeerApp.loadPluginPageForTab('plugin-firewall'));
  await page.waitForTimeout(300);
  await expect(frame.locator('#area')).toHaveValue('typed');
  expect(asked).toEqual([true]);
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 502/.test(entry)));
});
