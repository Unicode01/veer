// Fixtures and helpers shared by the dashboard and plugin page specs.
const { expect } = require('@playwright/test');
const fs = require('node:fs');
const path = require('node:path');
const { contrastIssues, brightDarkSurfaces } = require('./contrast.cjs');

const pluginPageHTML = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Firewall fixture</title></head>
<body>
  <main class="veer-page">
    <section class="veer-card">
      <h1 class="veer-title">Firewall fixture</h1>
      <div class="veer-actions">
        <button id="shrink" type="button">Shrink</button>
        <button id="grow" type="button">Grow</button>
        <button id="confirm" type="button">Confirm</button>
      </div>
      <label>Mode <select id="fixtureSelect"><option value="a">Alpha</option><option value="b">Beta</option></select></label>
      <button id="fixtureMenuButton" type="button" aria-haspopup="menu" aria-expanded="false" aria-controls="fixtureMenu">More</button>
      <div id="fixtureMenu" role="menu" hidden><button type="button" role="menuitem">Item</button></div>
      <div id="resizable" style="height: 480px"></div>
    </section>
  </main>
  <script>
    document.getElementById('shrink').addEventListener('click', function () {
      document.getElementById('resizable').style.height = '20px';
      if (window.VeerPluginHost) window.VeerPluginHost.requestResize();
    });
    document.getElementById('grow').addEventListener('click', function () {
      document.getElementById('resizable').style.height = '480px';
      if (window.VeerPluginHost) window.VeerPluginHost.requestResize();
    });
    document.getElementById('fixtureMenuButton').addEventListener('click', function () {
      var menu = document.getElementById('fixtureMenu');
      menu.hidden = !menu.hidden;
      this.setAttribute('aria-expanded', String(!menu.hidden));
    });
    document.getElementById('confirm').addEventListener('click', function () {
      window.fixtureConfirmResult = 'pending';
      window.VeerPluginHost.confirm({
        title: 'Plugin confirmation',
        message: 'Confirm from sandbox',
        confirmText: 'Proceed',
        cancelText: 'Cancel',
        danger: true
      }).then(function (confirmed) {
        window.fixtureConfirmResult = confirmed;
      });
    });
    var hostAction = window.VeerPluginHost.button('Fixture action', function () {
      window.fixtureHeaderClicks = (window.fixtureHeaderClicks || 0) + 1;
      window.VeerPluginHost.notify('Header action completed');
    });
    hostAction.id = 'fixtureHeaderAction';
    document.body.appendChild(hostAction);
    window.VeerPluginHost.headerActions([hostAction]);
  </script>
</body>
</html>`;

const netfilterDropper = {
  id: 'nf_dropper',
  name: 'Netfilter Dropper',
  kind: 'pipeline',
  stability: 'stable',
  version: '1.0.0',
  status: 'active',
  enabled: true,
  runtime: {
    mode: 'dataplane',
    attachable: true,
    attached: true,
    attachment_count: 1,
    attachments: [{
      hook_id: 'drop',
      engine: 'netfilter',
      family: 'ipv4',
      netfilter_hook: 'forward',
      phase: 'filter',
      namespace: 'host',
      attach: 'forward',
      stage: 'filter',
      interface: 'host',
      priority: 10,
      order: 0,
      program: 'dropper:nf_drop',
      filter_handle: 'bpf_link:priority=4',
      status: 'attached'
    }]
  }
};

const netfilterCounter = {
  id: 'nf_counter',
  name: 'Netfilter Counter',
  description: 'Counts packets at the native Netfilter forward hook.',
  kind: 'pipeline',
  stability: 'stable',
  version: '1.0.0',
  status: 'active',
  enabled: true,
  capabilities: ['netfilter', 'observe'],
  hooks: [{
    id: 'count',
    engine: 'netfilter',
    family: 'inet',
    hook: 'forward',
    phase: 'filter',
    namespace: 'host',
    priority: 20,
    program: 'counter:nf_count'
  }],
  ui: { entry: 'index.html', page: 'firewall', page_title: 'Firewall' },
  asset_base_path: '/api/plugins/nf_counter/assets/',
  runtime: {
    mode: 'dataplane',
    attachable: true,
    attached: true,
    attachment_count: 1,
    attachments: [{
      hook_id: 'count',
      engine: 'netfilter',
      family: 'ipv4',
      netfilter_hook: 'forward',
      phase: 'filter',
      namespace: 'host',
      attach: 'forward',
      stage: 'filter',
      interface: 'host',
      priority: 20,
      order: 1,
      program: 'counter:nf_count',
      filter_handle: 'bpf_link:priority=5',
      status: 'attached'
    }]
  }
};

const pluginCatalog = {
  external_plugins_enabled: true,
  directory: 'plugins',
  runtime: {
    control_enabled: true,
    external_dataplane_attach: true,
    core_priority: 1000
  },
  hot_reload: {
    enabled: true,
    update_available: false,
    last_check_result: 'unchanged',
    updates: []
  },
  plugins: [
    {
      id: 'veer_core',
      name: 'Veer Core',
      kind: 'builtin',
      stability: 'stable',
      version: '1.0.0',
      status: 'builtin',
      builtin: true,
      enabled: true,
      runtime: { mode: 'builtin', attachable: true, attached: true, attachment_count: 0, attachments: [] }
    },
    netfilterDropper,
    netfilterCounter
  ]
};

function signedInView(name, realm) {
  return {
    authenticated: true,
    identity: { realm, user: realm === 'system' ? name.split('@')[0] : '', name, via: 'session' },
    csrf_token: 'e2e-csrf',
    session: { issued_at: '2026-11-20T08:00:00Z', expires_at: '2026-11-20T20:00:00Z', idle_timeout_seconds: 1800 },
    methods: {
      realms: ['system', 'token'],
      system: { enabled: true, available: true, default_user: 'root' },
      token: { enabled: true, available: true }
    },
    transport: { secure: true, loopback: false }
  };
}

function signedOutView(overrides) {
  return Object.assign({
    authenticated: false,
    methods: {
      realms: ['system', 'token'],
      system: { enabled: true, available: true, default_user: 'root' },
      token: { enabled: true, available: true }
    },
    transport: { secure: true, loopback: false }
  }, overrides || {});
}

const apiFixtures = new Map([
  ['/api/auth/session', signedInView('root@system', 'system')],
  ['/api/tags', []],
  ['/api/interfaces', []],
  ['/api/host-network', { interfaces: [], host: { name: 'pve-node-03', os: 'linux', arch: 'amd64', kernel_release: '6.8.12-pve', uptime_seconds: 3564000 } }],
  ['/api/rules', []],
  ['/api/rules/stats', { items: [], page: 1, page_size: 500, total: 0 }],
  ['/api/sites', []],
  ['/api/sites/stats', []],
  ['/api/ranges', []],
  ['/api/ranges/stats', { items: [], page: 1, page_size: 500, total: 0 }],
  ['/api/egress-nats/stats', { items: [], page: 1, page_size: 500, total: 0 }],
  ['/api/managed-networks', []],
  ['/api/managed-networks/runtime-status', {}],
  ['/api/managed-network-reservation-candidates', []],
  ['/api/managed-network-reservations', []],
  ['/api/egress-nats', []],
  ['/api/ipv6-assignments', []],
  ['/api/devices', { enabled: false, capacity: 0, sampled_at_ms: 0, devices: [] }],
  ['/api/kernel/runtime', { available: true, default_engine: 'auto', configured_order: ['tc'], traffic_stats: true, engines: [] }],
  ['/api/plugins', pluginCatalog],
  ['/api/workers', { binary_hash: '0123456789abcdef', workers: [] }]
]);

const browserErrors = new WeakMap();

async function installDashboardFixtures(page, locale) {
  const errors = [];
  browserErrors.set(page, errors);
  page.on('pageerror', (error) => errors.push('pageerror: ' + error.message));
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push('console: ' + message.text());
  });

  await page.addInitScript((selectedLocale) => {
    if (window !== window.top || location.protocol === 'about:') return;
    localStorage.setItem('veer_locale', selectedLocale);
    localStorage.setItem('veer_theme', 'light');
  }, locale);

  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/plugins/nf_counter/assets/index.html') {
      await route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: pluginPageHTML });
      return;
    }
    if (route.request().method() === 'GET' && apiFixtures.has(url.pathname)) {
      await route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify(apiFixtures.get(url.pathname)) });
      return;
    }
    await route.fulfill({
      status: 404,
      contentType: 'application/json; charset=utf-8',
      body: JSON.stringify({ error: 'missing E2E fixture: ' + route.request().method() + ' ' + url.pathname })
    });
  });
}

async function openDashboard(page, testInfo) {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  const locale = testInfo.project.name.startsWith('mobile') ? 'en-US' : 'zh-CN';
  // A page the test had open goes first: these answers are not for what it
  // still asks for.
  if (page.url() !== 'about:blank') await page.goto('about:blank');
  await installDashboardFixtures(page, locale);
  await page.goto('/');
  await expect(page.locator('#app')).toBeVisible();
  await expect(page.locator('#masterVersion')).toHaveText('01234567');
  await page.evaluate(() => document.fonts.ready);
}

async function expectReadableThemes(page, scope) {
  for (const theme of ['light', 'dark']) {
    await page.evaluate((theme) => window.VeerApp.setTheme(theme), theme);
    await expect.poll(() => scope.evaluate(() => document.documentElement.dataset.theme)).toBe(theme);
    expect(await contrastIssues(scope), theme).toEqual([]);
    if (theme === 'dark') expect(await brightDarkSurfaces(scope)).toEqual([]);
  }
}

async function expectNoPageOverflow(page) {
  const overflow = await page.evaluate(() => Array.from(document.querySelectorAll('body *')).filter((el) => {
    const box = el.getBoundingClientRect();
    return box.width > 0 && box.left >= 0 && box.right > window.innerWidth + 1;
  }).slice(0, 15).map((el) => ({ element: el.tagName + '#' + el.id + '.' + el.className, width: el.getBoundingClientRect().width, right: el.getBoundingClientRect().right, minWidth: getComputedStyle(el).minWidth, display: getComputedStyle(el).display })));
  if (await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1)) console.log('Overflow elements:', overflow);
  await expect.poll(() => page.evaluate(() => (
    document.documentElement.scrollWidth - document.documentElement.clientWidth
  )), { message: 'page-level horizontal overflow' }).toBeLessThanOrEqual(1);
}

// The host admits 120 requests from a plugin frame in any 10 s, header
// updates and toasts included. A long walk-through of a plugin page sends
// more than that at machine speed, and on a fast runner the host refused
// one: such a test counts its frame requests and, before each section,
// waits until the last 10 s hold at most `room` of them.
async function countPluginFrameRequests(page) {
  await page.evaluate(() => {
    window.pluginFrameRequests = [];
    window.addEventListener('message', (event) => {
      if (event.data && typeof event.data.op === 'string' && typeof event.data.id === 'string') window.pluginFrameRequests.push(Date.now());
    }, true);
  });
}

async function pacePluginFrameRequests(page, room = 50) {
  const wait = await page.evaluate((room) => {
    const now = Date.now(), recent = window.pluginFrameRequests.filter((at) => now - at < 10000);
    return recent.length > room ? 10100 - (now - recent[recent.length - room - 1]) : 0;
  }, room);
  if (wait > 0) await page.waitForTimeout(wait);
}

// Labels built once (aria-label, placeholder, title) must follow a locale switch,
// so no element may keep a string that only the other locale uses. A plugin frame's
// title is the plugin's name, not a translation.
async function staleLocaleStrings(page) {
  return page.evaluate(() => {
    const app = window.VeerApp;
    const current = app.translations[app.state.locale];
    const previous = app.translations[app.state.locale === 'en-US' ? 'zh-CN' : 'en-US'];
    const currentValues = new Set(Object.values(current));
    const stale = new Set(Object.keys(previous).map((key) => previous[key]).filter((value) => !/\{\{/.test(value) && !currentValues.has(value)));
    const found = [];
    // Attributes are checked everywhere: hidden palettes and drawers keep theirs when shown.
    // Text is checked where visible: hidden tabs re-render when they are opened.
    document.querySelectorAll('body *').forEach((el) => {
      const name = el.tagName.toLowerCase() + (el.id ? '#' + el.id : '');
      ['aria-label', 'placeholder', 'title'].forEach((attr) => {
        if (stale.has(el.getAttribute(attr)) && !(el.tagName === 'IFRAME' && attr === 'title')) found.push(name + '@' + attr + ': ' + el.getAttribute(attr));
      });
      if (el.closest('script, style, option') || !el.checkVisibility()) return;
      el.childNodes.forEach((child) => {
        if (child.nodeType === Node.TEXT_NODE && stale.has(child.textContent.trim())) found.push(name + ': ' + child.textContent.trim());
      });
    });
    return found;
  });
}

async function navigatePage(page, tab) {
  if (page.viewportSize().width < 860) await page.locator('#sidebarToggle').click();
  await page.locator('[data-tab="' + tab + '"]').click();
}

const bundledPlugin = (id) => ({
  manifest: JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../plugins', id, 'plugin.json'), 'utf8')),
  asset: (name) => fs.readFileSync(path.resolve(__dirname, '../../../plugins', id, 'ui', name), 'utf8')
});

// The plugin printed in docs/PLUGIN-AI.md, which is also what `veer plugin
// init --kind ui` writes (a Rust test compares the two).
function guidePlugin() {
  const guide = fs.readFileSync(path.resolve(__dirname, '../../../docs/PLUGIN-AI.md'), 'utf8').replace(/\r/g, '');
  const block = (name) => guide.split('\n`' + name + '`:\n\n```')[1].split('\n```\n')[0].replace(/^.*\n/, '');
  return { manifest: JSON.parse(block('plugin.json')), asset: (name) => block('ui/' + name) };
}

function pluginEntry(manifest) {
  const ui = manifest.control.register.ui;
  const byId = new Map(manifest.control.register.actions.map((action) => [action.id, action]));
  return { ...manifest, status: 'active', enabled: true, ui, resources: ui.resources.map((entry) => ({ id: entry.resource, methods: entry.methods })), actions: ui.actions.map((id) => ({ id, runtime_update: byId.get(id).runtime_update, read_only: byId.get(id).read_only || '' })), control: { ...manifest.control, resource_access: ui.resource_access }, asset_base_path: '/api/plugins/' + manifest.id + '/assets/', runtime: { mode: 'control' } };
}

const bundledPluginEntry = (id) => pluginEntry(bundledPlugin(id).manifest);

// The locale a test page uses: Chinese on the desktop project, English on the phone one.
const localeOf = (testInfo) => testInfo.project.name.startsWith('mobile') ? 'en-US' : 'zh-CN';

// Serves the page of one bundled plugin (its id) or of guidePlugin(); every other call goes to handler(call),
// which returns the JSON body, {status, json} or undefined for "no fixture".
// Calls to the plugins in `providers` (status lists the page reads) carry their id in call.plugin.
async function openPlugin(page, testInfo, source, handler, locale, providers) {
  const { manifest, asset } = typeof source === 'string' ? bundledPlugin(source) : source;
  const id = manifest.id;
  await openDashboard(page, testInfo);
  if (locale) await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
  const plugin = pluginEntry(manifest);
  const calls = [];
  const queries = new Set((plugin.actions || []).filter((action) => action.runtime_update === 'runtime_query').map((action) => action.id));
  const provider = (pid) => ({ id: pid, name: pid, version: '1.0.0', kind: 'control', status: 'active', enabled: true, resources: [{ id: 'status', methods: ['list', 'get'] }], actions: [], runtime: { mode: 'control' } });
  // The catalog fixture's nf_counter page is also called firewall.
  const others = pluginCatalog.plugins.filter((item) => !(item.ui && item.ui.page === plugin.ui.page));
  await page.route('**/api/plugins', (route) => route.fulfill({ json: { ...pluginCatalog, plugins: [...others, ...(providers || []).map(provider), plugin] } }));
  await page.route('**/api/plugins/*/**', async (route) => {
    const url = new URL(route.request().url());
    const [pid, ...rest] = url.pathname.split('/api/plugins/')[1].split('/');
    if (pid !== id && !(providers || []).includes(pid)) return route.fallback();
    const endpoint = rest.join('/');
    if (pid === id && endpoint.startsWith('assets/')) {
      const file = endpoint.slice('assets/'.length);
      return route.fulfill({ contentType: file.endsWith('.css') ? 'text/css' : file.endsWith('.js') ? 'application/javascript' : 'text/html; charset=utf-8', body: asset(file) });
    }
    const method = route.request().method();
    let body = null;
    try { body = route.request().postDataJSON(); } catch (_) { body = null; }
    const parts = endpoint.split('/');
    const call = { plugin: pid, method, endpoint, body, kind: parts[0], name: parts[1], key: parts[2] ? decodeURIComponent(parts[2]) : '', payload: body && body.payload };
    calls.push(call);
    const out = await handler(call);
    if (out === undefined) {
      // The browser logs only the status; this names the call that has no fixture.
      console.log('missing fixture: ' + method + ' ' + pid + '/' + endpoint);
      return route.fulfill({ status: 404, json: { error: 'missing fixture: ' + method + ' ' + pid + '/' + endpoint } });
    }
    // Done, but the answer never arrives.
    if (out && out.lost) return route.abort();
    if (out && out.status >= 400) return route.fulfill({ status: out.status, json: out.json });
    // The bytes of a file.
    if (out && typeof out.body === 'string') return route.fulfill({ contentType: 'application/octet-stream', body: out.body });
    // The daemon hands on the result of a query only.
    if (pid === id && call.kind === 'actions' && !queries.has(call.name)) return route.fulfill({ json: { ...out, result: undefined } });
    return route.fulfill({ json: out });
  });
  await page.evaluate(async () => { await window.VeerApp.loadPlugins(); window.VeerApp.stopPolling(); });
  await navigatePage(page, 'plugin-' + plugin.ui.page);
  const frame = page.frameLocator('#tab-plugin-' + plugin.ui.page + ' iframe');
  await expect(frame.locator('main')).toBeVisible();
  return { frame, panel: page.locator('#tab-plugin-' + plugin.ui.page), header: page.locator('#tab-plugin-' + plugin.ui.page + ' .plugin-header-actions'), calls };
}

async function holdPolling(page) {
  await page.evaluate(() => window.VeerApp.stopPolling());
  await expect.poll(() => page.evaluate(() => window.VeerApp.state.pollRefreshInFlight === null)).toBe(true);
}
// What a refresh does once it runs, past the pause: the active page's data
// and the plugin list (which redraws the plugin tabs).
const redrawLikeAPoll = (page) => page.evaluate(async () => {
  const app = window.VeerApp;
  await app.refreshDashboard({ activeTabOnly: true, activeTab: app.state.activeTab });
  await app.loadPlugins();
});

// A plugin page is a frame in a process of its own: right after a long scroll the
// browser may still send the mouse to where things were, and a click that comes
// at once goes to another place. The button is pressed once the mouse is on it.
async function clickFar(target) {
  await expect(async () => {
    await target.hover();
    expect(await target.evaluate((el) => el.matches(':hover'))).toBe(true);
  }).toPass();
  await target.click();
}

module.exports = {
  guidePlugin,
  localeOf,
  openPlugin,
  holdPolling,
  redrawLikeAPoll,
  pluginPageHTML,
  netfilterDropper,
  netfilterCounter,
  pluginCatalog,
  signedInView,
  signedOutView,
  apiFixtures,
  browserErrors,
  installDashboardFixtures,
  openDashboard,
  expectReadableThemes,
  expectNoPageOverflow,
  countPluginFrameRequests,
  pacePluginFrameRequests,
  staleLocaleStrings,
  navigatePage,
  bundledPluginEntry,
  clickFar,
};
