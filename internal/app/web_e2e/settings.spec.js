const { expect, test } = require('@playwright/test');

const {
  browserErrors,
  openDashboard,
  expectReadableThemes,
  expectNoPageOverflow,
  navigatePage
} = require('./fixtures.cjs');

const DAY = 86400000;

const sha256 = (seed) => Array.from({ length: 32 }, (_, i) => ((i * 37 + seed) % 256).toString(16).padStart(2, '0').toUpperCase()).join(':');

function certificate(overrides) {
  return {
    sha256: sha256(11),
    common_name: 'pve-node-03',
    organization: 'Veer',
    issuer_common_name: 'pve-node-03',
    issuer_organization: 'Veer',
    self_signed: true,
    dns_names: ['localhost', 'pve-node-03', 'pve-node-03.lan'],
    ip_addresses: ['127.0.0.1', '::1', '192.0.2.10', '2001:db8:10::3'],
    not_before: new Date(Date.now() - 90 * DAY).toISOString(),
    not_after: new Date(Date.now() + 3560.5 * DAY).toISOString(),
    key_type: 'ECDSA P-384',
    chain_length: 1,
    warnings: [],
    ...overrides
  };
}

const counts = [['rules', 24, 21], ['ranges', 3, 3], ['sites', 5, 6], ['egress_nats', 2, 2], ['managed_networks', 2, 1], ['reservations', 18, 18], ['ipv6_assignments', 0, 0], ['plugin_records', 37, 41]];

function candidate(overrides) {
  return {
    id: 'candidate-1',
    file_name: 'veer-backup-pve-node-01-20261218-093000-with-secrets.tar.gz',
    bytes: 18874368,
    sha256: 'ab'.repeat(32),
    created_at: '2026-12-18T09:30:00Z',
    hostname: 'pve-node-01',
    version: 'v0.7.0',
    platform: 'linux/amd64',
    edition: '',
    includes_secrets: true,
    counts: counts.map(([name, current, backup]) => ({ name, current, backup })),
    plugins: [
      { id: 'wan_core', name: 'WAN Core', version: '1.8.2', installed_version: '1.8.2', enabled: true, state: 'same' },
      { id: 'lan_core', name: 'LAN Core', version: '1.5.5', installed_version: '1.5.5', enabled: true, state: 'same' },
      { id: 'dns_core', name: 'DNS Core', version: '0.6.0', installed_version: '0.5.0', enabled: true, state: 'older' },
      { id: 'ddns', name: 'DDNS', version: '0.2.0', installed_version: '', enabled: true, state: 'missing' }
    ],
    panel_access: { available: true, certificate_missing: false, bind: '0.0.0.0', port: 8443, https: true, address_here: true },
    warnings: [{ code: 'other_host', hostname: 'pve-node-01' }],
    ...overrides
  };
}

// config.json as GET /api/settings/config draws it (host_config.rs): every
// setting the page knows, a few of them set in the file.
const LIMITS = [['objects_per_plugin', 16, 1, 128], ['capabilities_per_plugin', 128, 1, 1024], ['programs_per_plugin', 128, 1, 2048], ['maps_per_plugin', 128, 1, 2048],
  ['hooks_per_plugin', 128, 1, 1024], ['resources_per_plugin', 64, 1, 1024], ['actions_per_plugin', 64, 1, 1024], ['services_per_plugin', 64, 1, 1024],
  ['virtual_interfaces_per_plugin', 64, 1, 1024], ['instructions_per_program', 262144, 4096, 1000000], ['instructions_per_plugin', 1048576, 4096, 16000000],
  ['map_memory_mb', 64, 1, 16384], ['plugin_map_memory_mb', 256, 1, 32768], ['global_map_memory_mb', 1024, 1, 65536], ['plugin_database_mb', 256, 1, 16384],
  ['global_database_mb', 2048, 1, 65536], ['blob_objects_per_plugin', 1024, 1, 65536], ['blob_object_mb', 64, 1, 4096], ['plugin_blob_mb', 256, 1, 65536],
  ['global_blob_mb', 2048, 1, 262144], ['plugin_file_mb', 4096, 1, 1048576], ['global_file_mb', 16384, 1, 4194304], ['control_memory_mb', 512, 32, 16384],
  ['global_control_memory_mb', 2048, 32, 65536], ['control_process_memory_mb', 224, 16, 16384], ['control_pids', 64, 1, 4096], ['global_control_pids', 512, 1, 65536],
  ['control_cpu_percent', 200, 10, 6400]];
const EXPERIMENTAL = ['bridge_xdp', 'kernel_traffic_stats', 'kernel_tc_diag', 'kernel_tc_diag_verbose', 'kernel_tc_redirect_neigh_fast', 'kernel_tc_prepared_l2', 'kernel_tc_reply_l2_cache', 'kernel_tc_legacy_attach', 'xdp_plugin_no_tc_fallback'];

// What the settings left to Veer come to on this host.
const AUTO = { default_engine: 'kernel', max_workers: 8, kernel_rules_map_limit: 16384, kernel_flows_map_limit: 1048576, kernel_nat_ports_map_limit: 524288, kernel_tcp_established_idle_timeout_seconds: 86400 };

function configFields(values) {
  const bool = (key, section, def, apply) => ({ key, section, type: 'bool', default: def, apply: apply || 'restart' });
  const int = (key, section, def, min, max, apply, auto) => ({ key, section, type: 'int', default: def, min, max, apply: apply || 'restart', ...(auto ? { auto: true } : {}) });
  const fields = [
    { key: 'web_bind', section: 'access', type: 'address', default: '127.0.0.1', apply: 'restart' },
    int('web_port', 'access', 8080, 1, 65535),
    bool('web_tls', 'access', false),
    { key: 'web_auth_realms', section: 'access', type: 'subset', default: ['token'], choices: ['system', 'token'], apply: 'restart' },
    bool('web_root_login', 'access', true),
    { key: 'web_admin_groups', section: 'access', type: 'words', default: ['sudo', 'wheel'], apply: 'restart' },
    int('web_session_idle_minutes', 'access', 30, 1, 1440, 'live'),
    int('web_session_max_hours', 'access', 12, 1, 720, 'live'),
    { key: 'web_trusted_proxies', section: 'access', type: 'networks', default: [], apply: 'restart' },
    { key: 'tags', section: 'access', type: 'words', default: [], apply: 'live' },
    { ...bool('web_ui_enabled', 'access', true), locked: true },
    { key: 'default_engine', section: 'dataplane', type: 'choice', default: 'auto', choices: ['auto', 'kernel', 'userspace'], apply: 'restart' },
    { key: 'kernel_engine_order', section: 'dataplane', type: 'subset', default: ['tc'], choices: ['tc', 'xdp'], apply: 'restart' },
    bool('managed_network_auto_repair', 'dataplane', true, 'live'),
    bool('kernel_tc_flow_cache', 'dataplane', true),
    bool('xdp_generic', 'dataplane', true),
    bool('device_table', 'dataplane', false),
    bool('tcp_latency', 'dataplane', false),
    bool('kernel_ipv6_maps', 'dataplane', false),
    bool('kernel_maps_preallocate', 'dataplane', false),
    bool('kernel_receive_steering', 'dataplane', false),
    int('max_workers', 'dataplane', 0, 0, 1024, 'restart', true),
    int('drain_timeout_hours', 'dataplane', 24, 1, 720),
    int('kernel_rules_map_limit', 'dataplane', 0, 0, 16777216, 'restart', true),
    int('kernel_flows_map_limit', 'dataplane', 0, 0, 16777216, 'restart', true),
    int('kernel_nat_ports_map_limit', 'dataplane', 0, 0, 16777216, 'restart', true),
    int('kernel_nat_port_min', 'dataplane', 20000, 1024, 65535),
    int('kernel_nat_port_max', 'dataplane', 65535, 1024, 65535),
    int('kernel_tcp_established_idle_timeout_seconds', 'dataplane', 0, 0, 9223372036, 'restart', true),
    ...EXPERIMENTAL.map((name) => bool('experimental_features.' + name, 'dataplane', false)),
    bool('plugins_enabled', 'plugins', true),
    bool('plugins_dataplane_enabled', 'plugins', true),
    ...LIMITS.map(([name, def, min, max]) => int('plugins_resource_limits.' + name, 'plugins', def, min, max))
  ];
  return fields.map((field) => {
    const set = Object.prototype.hasOwnProperty.call(values, field.key);
    return { ...field, value: set ? values[field.key] : field.default, set, pending: false, ...(AUTO[field.key] ? { auto_value: AUTO[field.key] } : {}) };
  });
}

function configState(values) {
  return { revision: 'a1b2c3d4e5f60718', restart: { available: true, hot: true, requested: false, restore_pending: false }, pending_restart: [], fields: configFields(values) };
}

// What PUT /api/settings/config does to the state: null takes a setting
// back to its default; those that wait for a restart say so.
function saveConfig(config, changes) {
  const fields = config.fields.map((field) => {
    if (!Object.prototype.hasOwnProperty.call(changes, field.key)) return field;
    const value = changes[field.key] === null ? field.default : changes[field.key];
    return { ...field, value, set: changes[field.key] !== null, pending: field.apply === 'restart' };
  });
  return { ...config, revision: 'f00dfeedc0ffee01', fields, pending_restart: fields.filter((field) => field.pending).map((field) => field.key) };
}

// The daemon's side of the page: what it answers, and what it was asked.
async function installSettings(page, overrides) {
  const server = {
    readOnly: false,
    requests: [],
    system: {
      version: 'v0.7.0', release: true, revision: '2ed7fa7c0f4b1e6a9d8835b7a1c2d3e4f5a6b7c8', modified: false, commit_time: '2026-12-17T06:40:00Z', build_id: '',
      toolchain: 'rustc 1.100.0', platform: 'linux/amd64', edition: '', hostname: 'pve-node-03', kernel_release: '6.8.12-pve',
      kernel_helper: { name: 'veer_kfuncs', compiled: true, loaded: true, available: true, module_installed: true },
      rollback: { present: true, bytes: 14680064, saved_at: '2026-12-17T14:37:00Z' },
      install_dir: '/opt/veer', service_manager: 'systemd', started_at: '2026-12-17T14:37:20Z'
    },
    certificate: { enabled: true, origin: 'generated', path: '', certificate: certificate() },
    checked: certificate({ sha256: sha256(91), common_name: 'panel.example.net', organization: '', issuer_common_name: 'E7', issuer_organization: "Let's Encrypt", self_signed: false, dns_names: ['panel.example.net'], ip_addresses: [], not_after: new Date(Date.now() + 74.5 * DAY).toISOString(), covers_host: true, host: '127.0.0.1', current: false }),
    backup: {
      busy: null, restarting: false, pending: false, restarts_itself: true, directory: '/opt/veer/backups', upload_max_bytes: 4294967296,
      counts: counts.map(([name, current]) => ({ name, current })), plugins: 4, saved: [], last_restore: null, free_bytes: 42949672960
    },
    candidate: candidate(),
    afterRestart: { outcome: 'applied', backup_created_at: '2026-12-18T09:30:00Z' },
    config: configState({ web_port: 8443, web_tls: true, web_bind: '0.0.0.0', tags: ['edge'], kernel_flows_map_limit: 262144 }),
    configRefusal: null,
    keys: [
      { id: '3f9a1c02be77', name: 'Prometheus', created_at: '2026-12-20T09:00:00Z' },
      { id: 'c41d20aa9e13', name: 'NOC display', created_at: '2026-12-21T10:30:00Z' }
    ],
    ready: true,
    ...overrides
  };
  const json = (route, value, status) => route.fulfill({ status: status || 200, json: value, headers: { 'X-Veer-Read-Only': server.readOnly ? '1' : '0' } });

  await page.route('**/readyz', (route) => route.fulfill({ status: server.ready ? 200 : 503, body: '' }));
  await page.route('**/api/settings/**', async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname.slice('/api/settings/'.length);
    const method = request.method();
    const key = method + ' ' + path;
    const body = () => JSON.parse(request.postData() || '{}');
    server.requests.push({ key, query: url.search, body: path === 'backup/upload' ? null : request.postData() });
    const refuse = (status, code, error) => json(route, { code, error: error || code }, status);
    if (server.readOnly && method !== 'GET' && key !== 'POST backup/export') return refuse(423, 'read_only');
    switch (key) {
      case 'GET system': return json(route, server.system);
      case 'GET certificate': return json(route, server.certificate);
      case 'GET certificate/download': return route.fulfill({ headers: { 'Content-Disposition': 'attachment; filename="veer-panel-pve-node-03.crt"' }, body: '-----BEGIN CERTIFICATE-----\n' });
      case 'POST certificate/check': return /BEGIN/.test(body().private_key) ? json(route, server.checked) : refuse(422, 'key_pem');
      case 'POST certificate/upload':
        server.certificate = { enabled: true, origin: 'uploaded', path: 'tls/uploaded-0011.crt', certificate: server.checked };
        return json(route, server.certificate);
      case 'POST certificate/self-signed':
        server.certificate = { enabled: true, origin: 'generated', path: '', certificate: certificate(body().renew ? { sha256: sha256(57) } : {}) };
        return json(route, server.certificate);
      case 'GET config': return json(route, server.config);
      case 'POST config/check': return json(route, { ok: true });
      case 'PUT config': {
        if (server.configRefusal) return json(route, server.configRefusal, server.configRefusal.status);
        server.config = saveConfig(server.config, body().changes);
        return json(route, server.config);
      }
      case 'GET read-only-keys':
        if (server.keysBroken) return refuse(500, 'keys_unusable', 'auth/read-only-keys.json is not owned by root');
        return json(route, { keys: server.keys, max: 64 });
      case 'POST read-only-keys': {
        const name = body().name;
        if (server.keysDelay) await new Promise((resolve) => setTimeout(resolve, server.keysDelay));
        if (server.keys.some((item) => item.name.toLowerCase() === name.toLowerCase())) return refuse(409, 'key_name_taken');
        const made = { id: 'a0b1c2d3e4f' + server.keys.length, name, created_at: '2026-12-23T08:00:00Z' };
        server.keys = server.keys.concat(made);
        if (server.keysLost) return route.abort('connectionreset');
        return json(route, { ...made, key: 'veer_ro_' + 'Zx9'.repeat(10) + 'Qk' });
      }
      case 'POST restart':
        server.config = { ...server.config, restart: { ...server.config.restart, requested: true } };
        server.ready = false;
        return json(route, { restarting: true, kind: 'hot' });
      case 'GET backup': return json(route, server.backup);
      case 'POST backup/export': {
        const name = 'veer-backup-pve-node-03-20261220-201500' + (body().include_secrets ? '-with-secrets' : '') + '.tar.gz';
        return json(route, { id: 'export-1', name, bytes: 18874368, sha256: 'cd'.repeat(32), includes_secrets: body().include_secrets, url: '/api/settings/backup/download/export-1' });
      }
      case 'GET backup/download/export-1': return route.fulfill({ headers: { 'Content-Disposition': 'attachment; filename="veer-backup.tar.gz"', 'Content-Type': 'application/gzip' }, body: 'archive' });
      case 'POST backup/upload':
        if (server.uploadError) return refuse(422, 'invalid_backup', server.uploadError);
        server.backup = { ...server.backup, candidate: server.candidate };
        return json(route, server.backup);
      case 'DELETE backup/upload':
        server.backup = { ...server.backup, candidate: undefined };
        return json(route, server.backup);
      case 'DELETE backup/restore':
        server.backup = { ...server.backup, pending: false };
        return json(route, server.backup);
      case 'POST backup/restore': {
        const restarting = server.backup.restarts_itself;
        server.backup = { ...server.backup, candidate: undefined, pending: true, restarting };
        server.ready = false;
        server.finish = () => {
          server.ready = true;
          server.backup = { ...server.backup, pending: false, restarting: false, last_restore: { id: 'restore-1', finished_at: '2026-12-20T12:16:00Z', ...server.afterRestart } };
        };
        return json(route, { id: 'restore-1', safety_backup: 'veer-before-restore-20261220-201600.tar.gz', restarting });
      }
      default:
        if (key.endsWith('/open')) {
          server.backup = { ...server.backup, candidate: candidate({ file_name: decodeURIComponent(path.split('/')[2]), hostname: 'pve-node-03', warnings: [] }) };
          return json(route, server.backup);
        }
        if (method === 'DELETE' && path.startsWith('read-only-keys/')) {
          if (!server.keys.some((item) => item.id === path.split('/')[1])) return refuse(404, 'key_not_found');
          server.keys = server.keys.filter((item) => item.id !== path.split('/')[1]);
          return json(route, { keys: server.keys, max: 64 });
        }
        if (method === 'DELETE' && path.startsWith('backup/saved/')) {
          server.backup = { ...server.backup, saved: server.backup.saved.filter((item) => item.name !== decodeURIComponent(path.split('/')[2])) };
          return json(route, server.backup);
        }
        return refuse(404, 'not_found');
    }
  });
  return server;
}

const asked = (server, key) => server.requests.filter((request) => request.key === key);

async function showSection(page, name) {
  await page.locator('#settingsTab-' + name).click();
  await expect(page.locator('#settingsPanel-' + name)).toBeVisible();
}

// Opens the page on `section` (General & access by default).
async function openSettings(page, testInfo, overrides, section) {
  await openDashboard(page, testInfo);
  // The steps read the Chinese page; the phone project opens it in English
  // in the layout test.
  await page.evaluate(() => window.VeerApp.setLocale('zh-CN'));
  const server = await installSettings(page, overrides);
  await navigatePage(page, 'settings');
  await expect(page.locator('#settingsSystemBody dl')).toBeAttached();
  await expect(page.locator('#cfg-web-port')).toBeAttached();
  if (section) await showSection(page, section);
  return server;
}

const backupFile = { name: 'veer-backup.tar.gz', mimeType: 'application/gzip', buffer: Buffer.from('archive') };

// Pictures to look at, in both themes: VEER_E2E_SHOTS=1.
async function shots(page, testInfo, name, target) {
  if (!process.env.VEER_E2E_SHOTS) return;
  const scope = target || page.locator('#mainContent');
  for (const theme of ['light', 'dark']) {
    await page.evaluate((theme) => window.VeerApp.setTheme(theme), theme);
    await scope.screenshot({ path: testInfo.outputPath(name + '-' + theme + '.png'), animations: 'disabled' });
  }
  await page.evaluate(() => window.VeerApp.setTheme('light'));
}

test('settings sit below diagnostics and read well on every screen', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await installSettings(page);
  const phone = page.viewportSize().width < 860;
  if (phone) await page.locator('#sidebarToggle').click();
  const order = await page.locator('.tabs > *').evaluateAll((items) => items.map((item) => item.dataset.tab || item.className));
  expect(order.slice(-3)).toEqual(['nav-group nav-group-runtime', 'diagnostics', 'settings']);
  await page.locator('#tab-settings-button').click();
  await expect(page).toHaveURL(/#settings$/);
  await expect(page.locator('#pageTitle')).toHaveText(phone ? 'Settings' : '设置');
  await expect(page.locator('#settingsTabs [role="tab"]')).toHaveCount(6);
  await expect(page.locator('#settingsTab-general')).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#settingsSystemBody dl')).toContainText('v0.7.0');
  await expect(page.locator('#settingsReadOnly')).toBeHidden();
  // The heading starts where the sub-tabs and cards do, short as its text is.
  const left = (selector) => page.locator(selector).first().evaluate((el) => Math.round(el.getBoundingClientRect().left));
  for (const locale of ['zh-CN', 'en-US', phone ? 'en-US' : 'zh-CN']) {
    await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
    expect(await left('#pageTitle'), locale).toBe(await left('#settingsTabs'));
    expect(await left('#pageTitle'), locale).toBe(await left('#settingsPanel-general .settings-card'));
  }
  await expectNoPageOverflow(page);
  await shots(page, testInfo, 'settings');
  await expectReadableThemes(page, page.locator('#tab-settings'));
  await page.evaluate(() => window.VeerApp.setTheme('light'));

  // Nothing is left in the language it was drawn in first.
  for (const locale of ['en-US', 'zh-CN']) {
    await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
    await expect(page.locator('#settingsBackupTitle')).toHaveText(locale === 'en-US' ? 'Backup and restore' : '备份与恢复');
    await expect(page.locator('#tab-settings')).not.toContainText(/settings\.[a-z]/);
    if (locale === 'en-US') await expect(page.locator('#tab-settings')).not.toContainText(/[\u4e00-\u9fff]/);
  }
  // The 5 s refresh leaves the page alone.
  await page.evaluate(() => window.VeerApp.runAutoRefresh());
  expect(browserErrors.get(page)).toEqual([]);
});

test('every sub-tab fits the screen and reads well, its folds opened', async ({ page }, testInfo) => {
  // Six sub-tabs, each checked in both themes.
  test.slow();
  await openSettings(page, testInfo);
  for (const name of ['general', 'dataplane', 'plugins', 'certificate', 'backup', 'system']) {
    await showSection(page, name);
    await expect(page.locator('.settings-panel:not([hidden])')).toHaveCount(1);
    await expectNoPageOverflow(page);
    // Folded settings stay folded until opened.
    for (const fold of await page.locator('#settingsPanel-' + name + ' details.settings-more').all()) {
      await expect(fold).not.toHaveAttribute('open', '');
      await fold.locator('summary').click();
      await expect(fold).toHaveAttribute('open', '');
    }
    await expectNoPageOverflow(page);
    await shots(page, testInfo, 'settings-' + name);
    await expectReadableThemes(page, page.locator('#settingsPanel-' + name));
    await page.evaluate(() => window.VeerApp.setTheme('light'));
  }
  // The arrow keys move between the sub-tabs.
  await page.locator('#settingsTab-system').focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.locator('#settingsTab-general')).toBeFocused();
  await expect(page.locator('#settingsPanel-general')).toBeVisible();
  await page.keyboard.press('End');
  await expect(page.locator('#settingsTab-system')).toHaveAttribute('aria-selected', 'true');
  expect(browserErrors.get(page)).toEqual([]);
});

// Where things sit on the page, in whole pixels.
const place = (page, selector) => page.locator(selector).first().evaluate((el) => {
  const box = el.getBoundingClientRect();
  return { left: Math.round(box.left), top: Math.round(box.top + window.scrollY), right: Math.round(box.right), bottom: Math.round(box.bottom + window.scrollY), width: Math.round(box.width) };
});

test('cards and folded settings leave no empty columns', async ({ page }, testInfo) => {
  await openSettings(page, testInfo);
  const phone = page.viewportSize().width < 860;
  const panel = await place(page, '#settingsPanel-general');
  const card = (id) => place(page, '.settings-card[aria-labelledby="settingsGroup-' + id + '"]');
  const [address, signIn, tags, browser, keys] = [await card('panel'), await card('signIn'), await card('tags'), await card('browser'), await card('keys')];
  // The name is on top of the settings, which take the width of the card.
  const head = await place(page, '#settingsPanel-general .settings-card-head');
  const row = await place(page, '#settingsPanel-general .settings-option');
  expect(row.top).toBeGreaterThanOrEqual(head.bottom);
  expect(address.width - row.width).toBeLessThan(50);
  if (phone) {
    for (const item of [address, signIn, tags, browser, keys]) expect(item.width).toBe(panel.width);
    expect(signIn.top).toBeGreaterThan(address.bottom);
  } else {
    // Panel address beside Sign-in, Host tags beside This browser.
    expect([signIn.top, signIn.bottom, signIn.right]).toEqual([address.top, address.bottom, panel.right]);
    expect([browser.top, browser.bottom, browser.left]).toEqual([tags.top, tags.bottom, signIn.left]);
    expect(signIn.left - address.right).toBeLessThan(24);
    expect([keys.left, keys.right]).toEqual([address.left, panel.right]);
  }

  // Folded settings: the name and its number in one line, three to a row on
  // a desktop.
  await showSection(page, 'plugins');
  await page.locator('#settingsFold-limits summary').click();
  const ids = ['objects-per-plugin', 'capabilities-per-plugin', 'programs-per-plugin', 'maps-per-plugin'].map((name) => '#cfg-plugins-resource-limits-' + name);
  const labels = await Promise.all(ids.map((id) => place(page, id + '-label')));
  const inputs = await Promise.all(ids.map((id) => place(page, id)));
  labels.forEach((label, index) => {
    expect(label.right).toBeLessThanOrEqual(inputs[index].left);
    expect(label.top).toBeGreaterThanOrEqual(inputs[index].top);
    expect(label.bottom).toBeLessThanOrEqual(inputs[index].bottom);
  });
  expect(inputs.map((input) => input.top === inputs[0].top)).toEqual([true, !phone, !phone, false]);

  // Nothing is cut off where two columns are at their narrowest, in the
  // longer language.
  if (!phone) {
    await page.evaluate(() => window.VeerApp.setLocale('en-US'));
    for (const width of [1100, 1200, 860]) {
      await page.setViewportSize({ width, height: 900 });
      for (const name of ['general', 'dataplane', 'plugins', 'certificate', 'backup', 'system']) {
        await showSection(page, name);
        await expectNoPageOverflow(page);
        const cut = await page.locator('#settingsPanel-' + name).evaluate((panel) => Array.from(panel.querySelectorAll('.settings-option, .settings-line, .settings-fact, .settings-command, .settings-card-head'))
          .filter((item) => item.scrollWidth > item.clientWidth + 1).map((item) => item.textContent.slice(0, 40)));
        expect(cut, name + ' at ' + width).toEqual([]);
      }
    }
  }
  expect(browserErrors.get(page)).toEqual([]);
});

test('hints are written out on everyday settings and behind a "?" in the dense folds', async ({ page }, testInfo) => {
  test.slow();
  await openSettings(page, testInfo);
  const phone = page.viewportSize().width < 860;
  const box = page.locator('#kernelRuntimeFloatingTooltip');
  // Who gets in is told in full, folded or not.
  await page.locator('#settingsFold-accessMore summary').click();
  await expect(page.locator('#settingsPanel-general .veer-tip')).toHaveCount(0);
  await expect(page.locator('#settingsFold-accessMore .settings-option p')).toHaveCount(3);
  await expect(page.locator('#cfg-web-root-login')).toHaveAccessibleDescription(/管理员组/);
  await expect(page.locator('#cfg-web-bind-hint')).toBeVisible();

  await showSection(page, 'dataplane');
  const engine = page.locator('.settings-card[aria-labelledby="settingsGroup-engine"]');
  await expect(engine.locator('.settings-option p')).toHaveCount(6);
  await expect(engine.locator('.veer-tip')).toHaveCount(0);
  const folds = [['kernelMore', 4, { 1440: 3, 1280: 2, 1200: 2, 1100: 2 }], ['experimental', 9, { 1440: 3, 1280: 3, 1200: 3, 1100: 2, 860: 2 }]];
  for (const [id, count] of folds) {
    const fold = page.locator('#settingsFold-' + id);
    await fold.locator('summary').click();
    await expect(fold.locator('.settings-option p')).toHaveCount(0);
    await expect(fold.locator('.veer-tip')).toHaveCount(count);
  }

  // The "?" says it on hover, focus or a tap, changes nothing, and describes
  // the control to a screen reader.
  const control = page.locator('#cfg-kernel-receive-steering');
  const tip = page.locator('#cfg-kernel-receive-steering-hint');
  await expect(control).toHaveAccessibleDescription(/一个接收队列/);
  const before = await control.isChecked();
  if (phone) await tip.tap();
  else await tip.hover();
  await expect(box).toContainText('一个接收队列');
  if (!phone) {
    await page.mouse.move(2, 2);
    await expect(box).toBeHidden();
    await tip.focus();
    await expect(box).toBeVisible();
    await tip.click();
  }
  await page.keyboard.press('Escape');
  await expect(box).toBeHidden();
  expect(await control.isChecked()).toBe(before);
  await expect(page.locator('#settingsSaveBar')).toBeHidden();

  // As many to a row as fit (the boxes that show "Auto" are wider); three
  // side by side are of one height, and a "?" never leaves the line of its
  // name.
  for (const locale of ['zh-CN', 'en-US']) {
    await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
    for (const width of phone ? [375, 320] : [1440, 1280, 1200, 1100, 860]) {
      await page.setViewportSize({ width, height: 900 });
      await expectNoPageOverflow(page);
      const at = locale + ' at ' + width;
      for (const [id, , columns] of folds) {
        const rows = await page.locator('#settingsFold-' + id + ' .settings-option').evaluateAll((items) => items.map((item) => {
          const [row, name, tip, control] = [item, item.querySelector('label'), item.querySelector('.veer-tip'), item.querySelector('.settings-control')].map((el) => el && el.getBoundingClientRect());
          return {
            top: Math.round(row.top),
            height: Math.round(row.height),
            cut: item.scrollWidth > item.clientWidth + 1 || name.right > control.left && name.bottom > control.top + 1 && name.top < control.bottom - 1,
            stray: !!tip && (tip.left < name.right || (tip.top + tip.bottom) / 2 < name.top || (tip.top + tip.bottom) / 2 > name.bottom || tip.right > control.left && tip.bottom > control.top + 5)
          };
        }));
        expect(rows.filter((row) => row.cut || row.stray), id + ' ' + at).toEqual([]);
        const perRow = rows.filter((row) => row.top === rows[0].top).length;
        expect(perRow, id + ' ' + at).toBe(columns[width] || 1);
        if (perRow === 3) expect(Math.max(...rows.map((row) => row.height)) - Math.min(...rows.map((row) => row.height)), id + ' ' + at).toBeLessThanOrEqual(1);
      }
      await shots(page, testInfo, 'hints-' + locale + '-' + width, page.locator('#settingsPanel-dataplane'));
    }
  }
  expect(browserErrors.get(page)).toEqual([]);
});

test('a backup is exported with and without its keys', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo, {}, 'backup');
  let download = page.waitForEvent('download');
  await page.locator('#settingsExportBackup').click();
  expect((await download).suggestedFilename()).toMatch(/^veer-backup/);
  expect(JSON.parse(asked(server, 'POST backup/export')[0].body)).toEqual({ include_secrets: false });
  await expect(page.locator('#toastStack')).toContainText('备份已生成');

  await expect(page.locator('#settingsBackupBody .settings-note')).toHaveCount(0);
  await page.getByLabel('同时包含密钥和密码').check();
  await expect(page.locator('#settingsIncludeSecrets')).toBeFocused();
  await expect(page.locator('#settingsBackupBody .settings-note')).toContainText('可以登录面板');

  // Keys take nothing more than the session.
  download = page.waitForEvent('download');
  await page.locator('#settingsExportBackup').click();
  await download;
  const exports = asked(server, 'POST backup/export');
  expect(JSON.parse(exports[exports.length - 1].body)).toEqual({ include_secrets: true });
  await expect(page.locator('#settingsExportBackup')).toBeEnabled();
  await expect(page.locator('#settingsUnlockModal')).toHaveCount(0);
});

test('a backup is looked at before it replaces anything', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo, {}, 'backup');
  await page.locator('#settingsBackupFile').setInputFiles(backupFile);
  const box = page.locator('#settingsCandidate');
  await expect(box).toBeVisible();
  expect(asked(server, 'POST backup/upload').pop().query).toBe('?name=veer-backup.tar.gz');
  await expect(box).toContainText('pve-node-01');
  await expect(box.locator('tbody tr')).toHaveCount(7);
  // The column names stay with their table, not at the top of the screen.
  await expect(box.locator('thead th').first()).toHaveCSS('position', 'static');
  await expect(box.locator('tbody tr').first()).toHaveText(/端口转发\s*24\s*21/);
  await expect(box.locator('.settings-note')).toContainText('另一台主机');
  await expect(box.locator('.settings-plugins li')).toHaveCount(2);
  await expect(box.locator('.settings-plugins')).toContainText('另有 2 个插件');
  await expectNoPageOverflow(page);
  await shots(page, testInfo, 'candidate', page.locator('#settingsBackupBody'));
  await expectReadableThemes(page, box);
  await page.evaluate(() => window.VeerApp.setTheme('light'));

  // Discarding and cancelling leave everything as it is.
  await page.locator('#settingsDiscardBackup').click();
  await expect(box).toHaveCount(0);
  await page.locator('#settingsBackupFile').setInputFiles(backupFile);
  await expect(box).toBeVisible();
  await page.locator('#settingsRestoreBackup').click();
  await expect(page.locator('#confirmMessage')).not.toContainText('重新登录');
  await page.locator('#confirmCancelBtn').click();
  expect(asked(server, 'POST backup/restore')).toHaveLength(0);

  await page.getByLabel('同时恢复面板的地址、登录方式和证书').check();
  await expect(box).toContainText('https://127.0.0.1:8443');
  await page.locator('#settingsRestoreBackup').click();
  await expect(page.locator('#confirmMessage')).toContainText('自动保存当前状态');
  await expect(page.locator('#confirmMessage')).toContainText('https://127.0.0.1:8443，你可能需要重新登录');
  await expect(page.locator('#confirmSubmitBtn')).toHaveClass(/is-danger/);
  await shots(page, testInfo, 'confirm', page.locator('#confirmModal'));
  await page.locator('#confirmSubmitBtn').click();
  const progress = page.locator('#settingsProgressModal');
  await expect(progress).toContainText('正在重启');
  expect(JSON.parse(asked(server, 'POST backup/restore')[0].body)).toEqual({ id: 'candidate-1', panel_access: true });
  await page.keyboard.press('Escape');
  await expect(progress).toBeVisible();
  await shots(page, testInfo, 'progress', progress);
  server.finish();
  await expect(progress.getByRole('heading')).toHaveText('恢复完成', { timeout: 10000 });
  await expect(progress.getByRole('button', { name: '重新载入面板' })).toBeFocused();
  await progress.getByRole('button', { name: '重新载入面板' }).click();
  await expect(page.locator('#settingsBackupBody')).toContainText(/上次恢复成功|Last restore succeeded/);
});

test('the panel settings of a backup say where they lead or why they stay out', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo, {}, 'backup');
  const box = page.locator('#settingsCandidate');
  const look = async (access) => {
    server.candidate = candidate({ panel_access: access });
    await page.locator('#settingsBackupFile').setInputFiles(backupFile);
    await expect(box).toBeVisible();
  };
  await look({ available: true, certificate_missing: true, bind: '2001:db8::1', port: 8080, https: false, address_here: false });
  await expect(box).toContainText('面板保持现在的地址');
  await page.locator('#settingsPanelAccess').check();
  await expect(box).toContainText('http://[2001:db8::1]:8080');
  await expect(box).toContainText('改用自签名证书');
  await expect(box).toContainText('这台主机现在没有这个地址');
  await expectNoPageOverflow(page);
  await shots(page, testInfo, 'access', box);
  await page.locator('#settingsDiscardBackup').click();

  // Ticked before, but this one cannot come along.
  await look({ available: false, code: 'lockout', field: 'web_bind', error: 'web_bind: it would shut you out' });
  await expect(page.locator('#settingsPanelAccess')).toHaveCount(0);
  await expect(box).toContainText('面板不能改成只在本机监听');
  await page.locator('#settingsRestoreBackup').click();
  await expect(page.locator('#confirmMessage')).not.toContainText('重新登录');
  await page.locator('#confirmCancelBtn').click();
  await page.locator('#settingsDiscardBackup').click();

  await look({ available: false, code: 'port_in_use', field: 'web_port', error: 'web_port: address in use' });
  await expect(box).toContainText('面板端口已被这台主机上的其他程序占用');
  await page.locator('#settingsDiscardBackup').click();
  await look({ available: false });
  await expect(box).toContainText('这份备份不含密钥');
});

test('a restore that did not work says so', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo, { afterRestart: { outcome: 'rolled_back', error: 'open database: file is not a database', backup_created_at: '2026-12-18T09:30:00Z' } }, 'backup');
  server.uploadError = 'backup.json is missing';
  await page.locator('#settingsBackupFile').setInputFiles(backupFile);
  await expect(page.locator('#toastStack')).toContainText('不是可用的 Veer 备份');
  await expect(page.locator('#settingsCandidate')).toHaveCount(0);
  server.uploadError = '';
  await page.locator('#settingsBackupFile').setInputFiles(backupFile);
  await page.locator('#settingsRestoreBackup').click();
  await page.locator('#confirmSubmitBtn').click();
  const progress = page.locator('#settingsProgressModal');
  await expect(progress).toBeVisible();
  server.finish();
  await expect(progress.getByRole('heading')).toHaveText('没有恢复成功', { timeout: 10000 });
  await expect(progress).toContainText('已自动退回');
  await expect(progress).toContainText('file is not a database');
  await shots(page, testInfo, 'rolled-back', progress);
});

test('a restore waits when nothing restarts Veer, and can be dropped', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo, {}, 'backup');
  server.backup = { ...server.backup, restarts_itself: false };
  await page.locator('#settingsBackupFile').setInputFiles(backupFile);
  await page.locator('#settingsRestoreBackup').click();
  await page.locator('#confirmSubmitBtn').click();
  const waiting = page.locator('#settingsBackupBody .settings-note');
  await expect(waiting).toContainText('下次启动 Veer 时生效');
  await expect(page.locator('#settingsChooseBackup')).toBeDisabled();
  await shots(page, testInfo, 'pending', page.locator('#settingsBackupBody'));
  await page.locator('#settingsDropRestore').click();
  await expect(waiting).toHaveCount(0);
  await expect(page.locator('#settingsChooseBackup')).toBeEnabled();
});

test('the states saved before a restore can be fetched, restored and deleted', async ({ page }, testInfo) => {
  const saved = [['veer-before-restore-20261220-201600.tar.gz', '2026-12-20T12:16:00Z'], ['veer-before-restore-20261201-080000.tar.gz', '2026-12-01T00:00:00Z']].map(([name, created_at]) => ({ name, bytes: 18874368, created_at }));
  const server = await openSettings(page, testInfo, {}, 'backup');
  server.backup = { ...server.backup, saved, last_restore: { id: 'r', outcome: 'applied', finished_at: '2026-12-20T12:16:30Z' } };
  await page.evaluate(() => window.VeerApp.loadSettings());
  const rows = page.locator('#settingsBackupBody .settings-list li');
  await expect(rows).toHaveCount(2);
  await expect(page.locator('#settingsBackupBody')).toContainText('/opt/veer/backups');
  await expectNoPageOverflow(page);
  await shots(page, testInfo, 'saved', page.locator('#settingsBackupBody'));
  await rows.first().getByRole('button', { name: '查看并恢复' }).click();
  await expect(page.locator('#settingsCandidate')).toContainText(saved[0].name);
  await rows.last().getByRole('button', { name: '删除' }).click();
  await expect(page.locator('#confirmMessage')).toContainText('不能找回');
  await page.locator('#confirmSubmitBtn').click();
  await expect(rows).toHaveCount(1);
});

test('the certificate is shown, copied, downloaded and renewed', async ({ page, context }, testInfo) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  const server = await openSettings(page, testInfo, {}, 'certificate');
  const body = page.locator('#settingsCertificateBody');
  await expect(body).toContainText('HTTPS 已开启');
  await expect(body.locator('.settings-fingerprint')).toHaveText(server.certificate.certificate.sha256);
  await expect(body).toContainText('2001:db8:10::3');
  await body.getByRole('button', { name: '复制指纹' }).click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(server.certificate.certificate.sha256);
  await expect(body.getByRole('button', { name: '已复制' })).toBeVisible();
  // Over plain HTTP the browser has no clipboard API: the old way copies.
  await page.evaluate(() => Object.defineProperty(window, 'isSecureContext', { value: false }));
  expect(await page.evaluate(() => window.VeerApp.copyText('plain'))).toBe(true);
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('plain');

  const download = page.waitForEvent('download');
  await page.locator('#settingsDownloadCertificate').click();
  expect((await download).suggestedFilename()).toMatch(/\.crt$/);

  await page.locator('#settingsRenewCertificate').click();
  await expect(page.locator('#confirmMessage')).toContainText('固定了旧指纹');
  await page.locator('#confirmCancelBtn').click();
  expect(asked(server, 'POST certificate/self-signed')).toHaveLength(0);
  await page.locator('#settingsRenewCertificate').click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(body.locator('.settings-fingerprint')).toHaveText(sha256(57));
  await expect(body.locator('.settings-note')).toContainText('核对下面的指纹');
  await shots(page, testInfo, 'certificate', body);
});

test('the certificate fills the width of its card, with HTTPS on and off', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo, {}, 'certificate');
  const body = page.locator('#settingsCertificateBody');
  const phone = page.viewportSize().width < 860;
  const boxes = (selector) => body.locator(selector).evaluateAll((items) => items.map((item) => {
    const box = item.getBoundingClientRect();
    return { left: Math.round(box.left), right: Math.round(box.right), top: Math.round(box.top), height: Math.round(box.height) };
  }));
  const widths = phone ? [375, 320] : [1440, 1280, 1100, 860];
  for (const locale of ['en-US', 'zh-CN']) {
    await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
    for (const width of widths) {
      await page.setViewportSize({ width, height: 900 });
      await expectNoPageOverflow(page);
      const at = locale + ' at ' + width;
      const [card] = await boxes(':scope');
      const facts = await boxes('.settings-fact');
      const actions = await boxes('.settings-actions .mini-btn');
      expect([facts.length, actions.length], at).toEqual([8, 3]);
      if (width >= 1280) {
        // Six short facts in pairs, the two long ones in a line each.
        expect(new Set(facts.slice(0, 6).map((fact) => fact.top)).size, at).toBe(3);
        for (const fact of facts.slice(6)) expect([fact.left, fact.right], at).toEqual([facts[0].left, facts[1].right]);
        expect(Math.max(...facts.map((fact) => fact.height)), at).toBeLessThan(44);
      }
      // What can be done stands side by side under them, the buttons in line.
      expect(new Set(actions.map((action) => action.top)).size, at).toBe(width >= 1100 ? 1 : 3);
      if (width >= 1100) expect(actions[2].left - card.left, at).toBeGreaterThan((card.right - card.left) * 0.6);
      await shots(page, testInfo, 'certificate-on-' + locale + '-' + width, body);
    }
  }

  server.certificate = { enabled: false };
  await page.evaluate(() => window.VeerApp.loadSettings());
  await expect(body).toContainText('HTTPS 没有开启');
  for (const locale of ['en-US', 'zh-CN']) {
    await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
    for (const width of widths) {
      await page.setViewportSize({ width, height: 900 });
      await expectNoPageOverflow(page);
      // What it means beside what to do about it, about as tall.
      const blocks = await boxes('.settings-block');
      expect(blocks.length).toBe(2);
      if (width >= 1100) expect([blocks[1].top, blocks[1].height], locale + ' at ' + width).toEqual([blocks[0].top, blocks[0].height]);
      await shots(page, testInfo, 'certificate-off-' + locale + '-' + width, body);
    }
  }
  // The button leads to the switch.
  await page.locator('#settingsOpenHTTPS').click();
  await expect(page.locator('#settingsPanel-general')).toBeVisible();
  await expect(page.locator('#cfg-web-tls')).toBeFocused();
  expect(browserErrors.get(page)).toEqual([]);
});

test('an uploaded certificate is checked before it is used', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo, {}, 'certificate');
  server.checked = { ...server.checked, covers_host: false, warnings: ['p256_issuer'] };
  await page.locator('#settingsUploadCertificate').click();
  const dialog = page.locator('#settingsCertificateModal');
  await expect(dialog.locator('#settingsCertificatePem')).toBeFocused();
  await dialog.getByRole('button', { name: '检查' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('请填入证书。');
  await dialog.locator('#settingsCertificatePemFile').setInputFiles({ name: 'fullchain.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from('-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n') });
  await expect(dialog.locator('#settingsCertificatePem')).toHaveValue(/BEGIN CERTIFICATE/);
  await dialog.locator('#settingsKeyPem').fill('nothing');
  await dialog.getByRole('button', { name: '检查' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('没有读到 PEM 私钥。');
  await shots(page, testInfo, 'upload', dialog);
  await dialog.locator('#settingsKeyPem').fill('-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n');
  await dialog.getByRole('button', { name: '检查' }).click();
  await expect(dialog).toContainText('panel.example.net');
  await expect(dialog).toContainText('不包含你现在打开面板用的地址 127.0.0.1');
  await expect(dialog).toContainText('2027 年 3 月 15 日');
  await shots(page, testInfo, 'upload-checked', dialog);
  await expectReadableThemes(page, dialog);
  await page.evaluate(() => window.VeerApp.setTheme('light'));
  expect(asked(server, 'POST certificate/upload')).toHaveLength(0);
  await dialog.getByRole('button', { name: '返回修改' }).click();
  await expect(dialog.locator('#settingsKeyPem')).toHaveValue(/BEGIN PRIVATE KEY/);
  await dialog.getByRole('button', { name: '检查' }).click();
  await dialog.getByRole('button', { name: '使用这份证书' }).click();
  await expect(dialog).toHaveCount(0);
  const body = page.locator('#settingsCertificateBody');
  await expect(body).toContainText('从面板上传的证书');
  await expect(body).toContainText("E7 · Let's Encrypt");
  // Going back to the self-signed one is offered now.
  await page.locator('#settingsSelfSigned').click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(body).toContainText('Veer 生成的自签名证书');
  expect(JSON.parse(asked(server, 'POST certificate/self-signed')[0].body)).toEqual({ renew: false });
});

test('read-only keys are made, shown once and revoked one by one', async ({ page, context }, testInfo) => {
  const server = await openSettings(page, testInfo);
  const card = page.locator('.settings-card[aria-labelledby="settingsGroup-keys"]');
  const names = card.locator('.settings-keys strong');
  await expect(names).toHaveText(['Prometheus', 'NOC display']);
  const modal = page.locator('#settingsKeyModal');
  const submit = modal.locator('button[type="submit"]');

  // A name is asked for; a refusal stays in the dialog with what was typed.
  await page.locator('#settingsNewKey').click();
  await expect(page.locator('#settingsKeyName')).toBeFocused();
  await submit.click();
  await expect(modal.locator('.settings-dialog-error')).toHaveText('请填写名称。');
  await page.locator('#settingsKeyName').fill('prometheus');
  await expect(modal.locator('.settings-dialog-error')).toBeHidden();
  await submit.click();
  await expect(modal.locator('.settings-dialog-error')).toHaveText('已经有同名的只读 Key。');
  await expect(page.locator('#settingsKeyName')).toBeFocused();
  await shots(page, testInfo, 'key-name', modal.locator('form'));
  await page.locator('#settingsKeyName').fill('  Home Assistant ');
  await submit.dblclick();

  // The key is there this once: neither the second click of a double click,
  // Escape nor a click beside the dialog takes it away before it is saved, and
  // an Enter too many copies it.
  const key = 'veer_ro_' + 'Zx9'.repeat(10) + 'Qk';
  await expect(modal.locator('code')).toHaveText(key);
  await expect(modal.locator('h2')).toHaveText('“Home Assistant”的只读 Key');
  await context.grantPermissions(['clipboard-read', 'clipboard-write']).catch(() => {});
  await expect(modal.locator('.settings-copy')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(modal.locator('.settings-copy')).toHaveClass(/is-done/);
  expect(JSON.parse(asked(server, 'POST read-only-keys').pop().body)).toEqual({ name: 'Home Assistant' });
  await expectReadableThemes(page, modal.locator('form'));
  await shots(page, testInfo, 'key-made', modal.locator('form'));
  await page.keyboard.press('Escape');
  await page.mouse.click(5, 5);
  await expect(modal).toBeVisible();
  await modal.getByRole('button', { name: '已保存' }).click();
  await expect(modal).toHaveCount(0);
  await expect(page.locator('#settingsNewKey')).toBeFocused();
  await expect(names).toHaveText(['Prometheus', 'NOC display', 'Home Assistant']);
  expect(await page.evaluate((key) => document.documentElement.outerHTML.includes(key) || JSON.stringify(window.VeerApp.state.settings).includes(key), key)).toBe(false);
  await shots(page, testInfo, 'keys', card);

  // Revoking asks first and ends that one alone.
  const confirm = page.locator('#confirmModal');
  await page.locator('#settingsRevokeKey-3f9a1c02be77').click();
  await expect(confirm).toContainText('吊销“Prometheus”？');
  await page.locator('#confirmCancelBtn').click();
  await expect(names).toHaveCount(3);
  expect(asked(server, 'DELETE read-only-keys/3f9a1c02be77')).toEqual([]);
  await page.locator('#settingsRevokeKey-3f9a1c02be77').click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(names).toHaveText(['NOC display', 'Home Assistant']);
  // One that someone else revoked meanwhile goes from the list too.
  server.keys = server.keys.filter((item) => item.name !== 'NOC display');
  await page.locator('#settingsRevokeKey-c41d20aa9e13').click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(names).toHaveText(['Home Assistant']);

  // While the host makes a key nothing closes the dialog. When its answer is
  // lost the key may exist: the dialog says so, and the list behind has it.
  await page.locator('#settingsNewKey').click();
  await page.locator('#settingsKeyName').fill('Wall panel');
  Object.assign(server, { keysDelay: 400, keysLost: true });
  await submit.click();
  await expect(modal.getByRole('button', { name: '取消' })).toBeDisabled();
  await expect(modal.locator('.settings-dialog-error')).toContainText('没有收到主机的答复');
  await expect(names).toHaveText(['Home Assistant', 'Wall panel']);
  await modal.getByRole('button', { name: '取消' }).click();
  await expect(modal).toHaveCount(0);
  Object.assign(server, { keysDelay: 0, keysLost: false });

  // A file the host cannot use turns every key off: none is listed.
  server.keysBroken = true;
  await page.evaluate(() => window.VeerApp.loadSettings());
  await expect(card).toContainText('读不出保存的只读 Key，现在一个都不能使用');
  await expect(names).toHaveCount(0);
  server.keysBroken = false;
  // The panel's own refresh may be quicker, and take the button away.
  await page.evaluate(() => document.getElementById('settingsRetry-read-only-keys')?.click());
  await expect(names).toHaveText(['Home Assistant', 'Wall panel']);

  // Read-only mode shows them and changes none.
  server.readOnly = true;
  await page.evaluate(() => window.VeerApp.loadSettings());
  await expect(page.locator('#settingsNewKey')).toBeDisabled();
  await expect(page.locator('#settingsRevokeKey-a0b1c2d3e4f2')).toBeDisabled();
  await expectNoPageOverflow(page);
});

test('read-only mode leaves looking and exporting', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo, { readOnly: true }, 'backup');
  server.backup = { ...server.backup, candidate: candidate(), saved: [{ name: 'veer-before-restore-20261220-201600.tar.gz', bytes: 18874368, created_at: '2026-12-20T12:16:00Z' }] };
  await page.evaluate(() => window.VeerApp.loadSettings());
  await expect(page.locator('#settingsReadOnly')).toContainText('只读模式');
  await expect(page.locator('#settingsCandidate')).toBeVisible();
  for (const id of ['settingsChooseBackup', 'settingsDiscardBackup', 'settingsRestoreBackup', 'settingsPanelAccess', 'settingsUploadCertificate', 'settingsRenewCertificate']) {
    await expect(page.locator('#' + id), id).toBeDisabled();
  }
  await expect(page.locator('#settingsRestoreBackup')).toHaveAttribute('title', '只读模式下不能执行');
  for (const button of await page.locator('.settings-list button').all()) await expect(button).toBeDisabled();
  // config.json is shown, not changed: no control takes input, no save bar.
  for (const control of await page.locator('.settings-config :is(input, select):not(#settingsStartPage)').all()) await expect(control).toBeDisabled();
  await expect(page.locator('#settingsSaveBar')).toBeHidden();
  await expect(page.locator('#settingsRestart')).toBeDisabled();
  await shots(page, testInfo, 'read-only');
  const download = page.waitForEvent('download');
  await page.locator('#settingsExportBackup').click();
  await download;
  // Leaving read-only mode gives the controls back.
  server.readOnly = false;
  await page.evaluate(() => window.VeerApp.loadSettings());
  await expect(page.locator('#settingsReadOnly')).toBeHidden();
  await expect(page.locator('#settingsChooseBackup')).toBeEnabled();
});

test('a panel over plain HTTP and a bare host are explained', async ({ page }, testInfo) => {
  const system = {
    version: '0123456789ab', release: false, revision: '0123456789abcdef0123456789abcdef01234567', modified: true, commit_time: '2026-12-20T02:00:00Z', platform: 'linux/arm64', edition: '', kernel_release: '6.12.63-generic',
    kernel_helper: { name: 'veer_kfuncs', compiled: true, loaded: false, available: false, module_installed: false, kernel_release: '6.12.63-generic', reason: 'missing', rebuild_command: '/opt/veer/veer kfuncs build' },
    rollback: { present: false }, install_dir: '/opt/veer', service_manager: '', started_at: '2026-12-20T02:10:00Z'
  };
  const server = await openSettings(page, testInfo, { certificate: { enabled: false }, system }, 'system');
  await expect(page.locator('#settingsCertificateBody')).toContainText('HTTPS 没有开启');
  await expect(page.locator('#settingsCertificateBody code')).toHaveText('"web_tls": true');
  const facts = page.locator('#settingsSystemBody');
  await expect(facts).toContainText('开发版');
  await expect(facts).toContainText('完整版 · 内核 6.12.63-generic');
  await expect(facts).toContainText('有未提交的改动');
  await expect(facts).toContainText('当前内核 6.12.63-generic 没有对应的模块');
  await expect(facts.locator('code')).toHaveText(['/opt/veer/veer kfuncs build', 'veer backup create', /bootstrap\.sh/]);
  await shots(page, testInfo, 'bare');
  // A part that cannot be read does not hide the others.
  await page.route('**/api/settings/system', (route) => route.fulfill({ status: 503, json: { error: 'restarting' } }));
  await page.evaluate(() => {
    // The refresh every few seconds would bring it back before the button does.
    window.clearInterval(window.VeerApp.state.pollerId);
    window.VeerApp.state.settings.system = null;
    return window.VeerApp.loadSettings();
  });
  await expect(facts).toContainText('没有读取成功');
  await page.unroute('**/api/settings/system');
  await page.locator('#settingsRetry-system').click();
  await expect(facts).toContainText('开发版');
});

test('the panel opens on the last visited page or on a chosen one', async ({ page }, testInfo) => {
  await openSettings(page, testInfo);
  const select = page.locator('#settingsStartPage');
  await expect(select).toHaveValue('');
  await expect(select.locator('option').first()).toHaveText('上次访问的页面');
  expect(await select.locator('option').evaluateAll((items) => items.map((item) => item.value))).toEqual(expect.arrayContaining(['rules', 'devices', 'plugins', 'diagnostics', 'settings', 'plugin-firewall']));

  const open = async () => {
    await page.goto('about:blank');
    await page.goto('/');
    await expect(page.locator('#app')).toBeVisible();
  };
  const active = () => page.evaluate(() => window.VeerApp.state.activeTab);
  // By default: where the panel was left, plugin pages included.
  await open();
  await expect.poll(active).toBe('settings');
  await navigatePage(page, 'plugin-firewall');
  await open();
  await expect.poll(active).toBe('plugin-firewall');
  // Back and forward count as visits too.
  await navigatePage(page, 'rules');
  await navigatePage(page, 'devices');
  await page.goBack();
  await expect.poll(active).toBe('rules');
  await open();
  await expect.poll(active).toBe('rules');

  // A chosen page wins over the last one; an address wins over both.
  await navigatePage(page, 'settings');
  await select.selectOption('diagnostics');
  await navigatePage(page, 'devices');
  await open();
  await expect.poll(active).toBe('diagnostics');
  await navigatePage(page, 'devices');
  await page.reload();
  await expect.poll(active).toBe('devices');

  // A chosen plugin page that is gone gives the rules, and stays listed.
  await page.evaluate(() => localStorage.setItem('veer_start_page', 'plugin-gone'));
  await open();
  await expect.poll(active).toBe('rules');
  await navigatePage(page, 'settings');
  await expect(select).toHaveValue('plugin-gone');
  await expect(select.locator('option:checked')).toContainText('gone');
  await select.selectOption('');
  expect(await page.evaluate(() => localStorage.getItem('veer_start_page'))).toBe(null);
});


test('what runs is told in rows of one height, a "?" says what a restart does', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo, {}, 'system');
  const phone = page.viewportSize().width < 860;
  const tip = page.locator('#settingsSystemBody .veer-tip');
  const box = page.getByRole('tooltip');
  // The longest texts a host is likely to have.
  server.system = { ...server.system, kernel_release: '6.12.117+deb12-cloud-amd64', rollback: { present: true, bytes: 28.8 * 1048576, saved_at: '2026-12-22T12:38:00' }, started_at: '2026-12-22T12:38:20' };
  await page.evaluate(() => window.VeerApp.loadSettings());
  await expect(page.locator('#settingsSystemBody')).toContainText('6.12.117+deb12-cloud-amd64');
  for (const locale of ['en-US', 'zh-CN']) {
    await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
    for (const width of phone ? [375, 320] : [1440, 1366, 1280, 1200, 1100, 860]) {
      await page.setViewportSize({ width, height: 900 });
      await expectNoPageOverflow(page);
      const rows = await page.locator('#settingsSystemBody .settings-fact').evaluateAll((items) => items.map((item) => {
        const rect = item.getBoundingClientRect();
        const parts = Array.from(item.querySelector('dd').children).map((part) => { const at = part.getBoundingClientRect(); return (at.top + at.bottom) / 2; });
        return { top: Math.round(rect.top), height: Math.round(rect.height), lines: Math.max(...parts) - Math.min(...parts) < 4 ? 1 : 2 };
      }));
      if (!phone) {
        expect(rows.map((row) => [row.height, row.lines]), locale + ' at ' + width).toEqual(rows.map(() => [rows[0].height, 1]));
        expect(new Set(rows.map((row) => row.top)).size, locale + ' at ' + width).toBe(width < 1280 ? 6 : 3);
      }
      await shots(page, testInfo, 'version-' + locale + '-' + width, page.locator('#settingsSystemBody'));
    }
  }
  await expect(box).toBeHidden();
  if (phone) {
    await tip.tap();
    await expect(box).toHaveText('热重启：转发不中断，重新读取 config.json。');
    await tip.tap();
  } else {
    await tip.hover();
    await expect(box).toHaveText('热重启：转发不中断，重新读取 config.json。');
    await page.mouse.move(0, 0);
    await expect(box).toBeHidden();
    // From the keyboard, right after the button.
    await page.locator('#settingsRestart').focus();
    await page.keyboard.press('Tab');
    await expect(tip).toBeFocused();
    await expect(box).toBeVisible();
    await page.keyboard.press('Escape');
  }
  await expect(box).toBeHidden();
  // Where nothing starts Veer again, it says so instead.
  server.config = { ...server.config, restart: { ...server.config.restart, available: false } };
  await page.evaluate(() => window.VeerApp.loadSettings());
  await expect(page.locator('#settingsRestart')).toBeDisabled();
  await expect(tip).toHaveAccessibleName(/不是由服务管理器启动的/);
  expect(browserErrors.get(page)).toEqual([]);
});

test('config.json settings are drafted, saved and applied by a restart', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo);
  const general = page.locator('#settingsGeneralBody');
  // Everyday settings in view, the rest folded; no key names on the page.
  await expect(page.locator('#cfg-web-port')).toHaveValue('8443');
  await expect(page.locator('#cfg-web-tls')).toBeChecked();
  await expect(page.locator('#cfg-web-bind')).toHaveValue('0.0.0.0');
  await expect(page.locator('#settingsFold-accessMore')).not.toHaveAttribute('open', '');
  await expect(page.locator('#cfg-web-session-idle-minutes')).toHaveValue('30');
  await expect(general.locator('.settings-option').filter({ hasText: '闲置多久后退出' }).locator('.settings-mark')).toHaveText('立即生效');
  await expect(page.locator('#tab-settings')).not.toContainText(/web_port|web_bind|plugins_resource_limits/);
  await expect(page.locator('#settingsSaveBar')).toBeHidden();
  // Nothing speaks of a restart until something waits for one.
  for (const name of ['general', 'dataplane', 'plugins']) await expect(page.locator('#settingsPanel-' + name)).not.toContainText('重启');
  await expect(page.locator('#settingsNotice')).toBeHidden();

  // A change and its way back leave nothing to save.
  await page.locator('#cfg-web-port').fill('9443');
  await page.locator('#cfg-web-port').press('Tab');
  await expect(page.locator('#settingsSaveBar')).toContainText('1 项更改未保存');
  await expect(page.locator('#settingsSaveBar')).toContainText('重启 Veer 后生效');
  await page.locator('#cfg-web-port').fill('8443');
  await page.locator('#cfg-web-port').press('Tab');
  await expect(page.locator('#settingsSaveBar')).toBeHidden();

  // A value out of range is marked where it is, and nothing is saved.
  await page.locator('#cfg-web-port').fill('70000');
  await page.locator('#cfg-web-port').press('Tab');
  await expect(general.getByRole('alert')).toHaveText('请输入 1 到 65535 之间的整数。');
  await expect(page.locator('#settingsSave')).toBeDisabled();
  await page.locator('#cfg-web-port').fill('9443');
  await page.locator('#cfg-web-port').press('Tab');
  await expect(general.getByRole('alert')).toHaveCount(0);

  await page.locator('#cfg-tags').fill('edge, lab  edge');
  await page.locator('#cfg-tags').press('Tab');
  await page.locator('#cfg-web-session-idle-minutes').fill('5');
  await page.locator('#cfg-web-session-idle-minutes').press('Tab');
  // A draft outlives a look at another sub-tab.
  await showSection(page, 'certificate');
  await expect(page.locator('#settingsSaveBar')).toContainText('3 项更改未保存');
  await expect(page.locator('#settingsSaveBar')).toContainText('其中 1 项在重启后生效');
  await showSection(page, 'general');
  await expect(page.locator('#cfg-tags')).toHaveValue('edge, lab');
  await shots(page, testInfo, 'config-draft');
  await page.locator('#settingsSave').click();
  await expect(page.locator('#toastStack')).toContainText('设置已保存，部分设置在重启后生效。');
  expect(JSON.parse(asked(server, 'PUT config')[0].body)).toEqual({ revision: 'a1b2c3d4e5f60718', changes: { web_port: 9443, tags: ['edge', 'lab'], web_session_idle_minutes: 5 } });
  await expect(page.locator('#settingsSaveBar')).toBeHidden();

  // What waits for a restart says so, and the restart is offered.
  const notice = page.locator('#settingsNotice');
  await expect(notice).toContainText('已保存的设置在 Veer 重启后生效：端口');
  await expect(general.locator('.settings-option').filter({ hasText: '端口' }).locator('.settings-mark')).toHaveText('等待重启');
  await page.locator('#settingsRestartNow').click();
  await expect(page.locator('#confirmMessage')).toContainText('热重启');
  await page.locator('#confirmSubmitBtn').click();
  const dialog = page.locator('#settingsRestartModal');
  await expect(dialog).toContainText('面板改到了新地址：https://127.0.0.1:9443/');
  expect(asked(server, 'POST restart')).toHaveLength(1);
  await shots(page, testInfo, 'config-restart', dialog);
});

test('folded settings show what is not default and go back to the defaults', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo, {}, 'dataplane');
  const fold = page.locator('#settingsFold-kernelMore');
  await expect(fold.locator('summary')).toContainText('1 项不是默认值');
  await expect(page.locator('#settingsFold-experimental summary .settings-count')).toHaveCount(0);
  await fold.locator('summary').click();
  // 0 is shown as automatic, not as a number.
  await expect(page.locator('#cfg-kernel-rules-map-limit')).toHaveValue('');
  await expect(page.locator('#cfg-kernel-rules-map-limit')).toHaveAttribute('placeholder', '自动 (16384)');
  await expect(page.locator('#cfg-kernel-flows-map-limit')).toHaveValue('262144');
  await page.locator('#cfg-kernel-nat-port-min').fill('30000');
  await page.locator('#cfg-kernel-nat-port-min').press('Tab');
  await expect(fold.locator('summary')).toContainText('2 项不是默认值');
  await page.locator('#settingsReset-kernelMore').click();
  await expect(fold.locator('summary .settings-count')).toHaveCount(0);
  await expect(fold).toHaveAttribute('open', '');
  await page.locator('#settingsFold-experimental summary').click();
  await page.locator('#cfg-experimental-features-kernel-tc-diag').check();
  await shots(page, testInfo, 'config-folds');
  await page.locator('#settingsSave').click();
  await expect(page.locator('#settingsSaveBar')).toBeHidden();
  expect(JSON.parse(asked(server, 'PUT config')[0].body).changes).toEqual({ kernel_flows_map_limit: null, 'experimental_features.kernel_tc_diag': true });

  // Plugin limits sit in parts of their own.
  await showSection(page, 'plugins');
  await page.locator('#settingsFold-limits summary').click();
  await expect(page.locator('#settingsFold-limits .settings-part h4')).toHaveText(['每个插件的数量', 'eBPF 指令', 'eBPF 映射内存', '存储', '控制进程']);
  await expect(page.locator('#cfg-plugins-resource-limits-control-cpu-percent')).toHaveValue('200');
  await expectNoPageOverflow(page);
});

// What does not fit its box: the browser cuts a placeholder, a number or the
// text of a select off without a trace.
const cutTexts = (page, selector) => page.locator(selector).evaluateAll((controls) => controls.filter((control) => control.offsetParent).map((control) => {
  const style = getComputedStyle(control);
  const probe = document.createElement('span');
  const select = control.tagName === 'SELECT';
  probe.textContent = select ? control.selectedOptions[0].textContent : control.value || control.placeholder;
  Object.assign(probe.style, { position: 'absolute', whiteSpace: 'pre', font: style.font, fontVariantNumeric: style.fontVariantNumeric, letterSpacing: style.letterSpacing });
  document.body.appendChild(probe);
  const needs = probe.getBoundingClientRect().width;
  probe.remove();
  // A select keeps room for its arrow.
  const room = control.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight) - (select ? 20 : 0);
  return needs > room ? `${control.id}: ${probe.textContent} takes ${Math.ceil(needs)} of ${Math.floor(room)}` : '';
}).filter(Boolean));

test('settings left to Veer show what it uses now', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo, {}, 'dataplane');
  const phone = page.viewportSize().width < 860;
  await page.locator('#settingsFold-kernelMore summary').click();
  const flows = page.locator('#cfg-kernel-flows-map-limit');
  const engine = page.locator('#cfg-default-engine option:checked');
  for (const [locale, auto, current] of [['en-US', 'Auto', 'Auto (current: Kernel)'], ['zh-CN', '自动', '自动（当前：内核）']]) {
    await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
    await expect(engine).toHaveText(current);
    await expect(page.locator('#cfg-max-workers')).toHaveAttribute('placeholder', auto + ' (8)');
    await expect(page.locator('#cfg-kernel-nat-ports-map-limit')).toHaveAttribute('placeholder', auto + ' (524288)');
    await expect(page.locator('#cfg-kernel-tcp-established-idle-timeout-seconds')).toHaveAttribute('placeholder', auto + ' (86400)');
    // A number of one's own hides it; without one it is back.
    await expect(flows).toHaveValue('262144');
    await flows.fill('');
    await flows.press('Tab');
    await expect(flows).toHaveAttribute('placeholder', auto + ' (1048576)');
    for (const width of phone ? [375, 320] : [1440, 1280, 1200, 1100, 860]) {
      await page.setViewportSize({ width, height: 900 });
      expect(await cutTexts(page, '#settingsPanel-dataplane :is(input[type="number"], select)'), locale + ' at ' + width).toEqual([]);
      // No name runs under the control beside it.
      const names = await page.locator('#settingsPanel-dataplane .settings-label').evaluateAll((labels) => labels.filter((item) => item.scrollWidth > item.clientWidth).map((item) => item.textContent));
      expect(names, locale + ' at ' + width).toEqual([]);
      await expectNoPageOverflow(page);
      await shots(page, testInfo, 'auto-' + locale + '-' + width, page.locator('#settingsFold-kernelMore'));
    }
    await page.locator('#settingsDiscard').click();
  }
  // A daemon that does not say leaves it at automatic.
  server.config = { ...server.config, fields: server.config.fields.map(({ auto_value, ...field }) => field) };
  await page.evaluate(() => window.VeerApp.loadSettings());
  await expect(engine).toHaveText('自动（推荐）');
  await expect(page.locator('#cfg-max-workers')).toHaveAttribute('placeholder', '自动');
  expect(browserErrors.get(page)).toEqual([]);
});

test('risky changes are confirmed and refusals are shown at the setting', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo, {}, 'plugins');
  // Installing plugins is not a setting here: the host's veer plugin does it.
  await expect(page.locator('#tab-settings')).toContainText('veer plugin');
  await expect(page.locator('#cfg-plugins-remote-install-enabled')).toHaveCount(0);
  await page.locator('#cfg-plugins-enabled').uncheck();
  await page.locator('#settingsSave').click();
  await expect(page.locator('#confirmMessage')).toContainText('所有插件都会停止，包括拨号、局域网和 DNS。');
  await page.locator('#confirmCancelBtn').click();
  expect(asked(server, 'PUT config')).toHaveLength(0);
  await page.locator('#settingsDiscard').click();
  await expect(page.locator('#cfg-plugins-enabled')).toBeChecked();

  // The daemon refuses what would lock this session out.
  await showSection(page, 'general');
  server.configRefusal = { status: 409, code: 'lockout', field: 'web_auth_realms', reason: 'you are signed in with the API key: keep that way of signing in, or sign in another way first' };
  await page.locator('#cfg-web-auth-realms-token').uncheck();
  await expect(page.locator('#settingsGeneralBody').getByRole('alert')).toHaveText('至少保留一种登录方式。');
  await page.locator('#cfg-web-auth-realms-system').check();
  await expect(page.locator('#settingsGeneralBody').getByRole('alert')).toHaveCount(0);
  await page.locator('#settingsSave').click();
  await expect(page.locator('#toastStack')).toContainText('这样会把你自己挡在面板外：登录方式');
  await expect(page.locator('#settingsGeneralBody').getByRole('alert')).toHaveText('你正用这种方式登录，不能把它关掉。请保留它，或先换一种方式登录。');
  await expect(page.locator('#settingsSave')).toBeDisabled();
  await shots(page, testInfo, 'config-lockout');
  // Changing the setting again clears the refusal; a file changed meanwhile
  // is read again and the draft kept.
  await page.locator('#cfg-web-auth-realms-token').check();
  await expect(page.locator('#settingsSaveBar')).toContainText('1 项更改未保存');
  server.configRefusal = { status: 409, code: 'changed', error: 'config.json changed since the page read it' };
  const reads = asked(server, 'GET config').length;
  await page.locator('#settingsSave').click();
  await expect(page.locator('#toastStack')).toContainText('配置文件刚被改过');
  await expect(page.locator('#settingsSaveBar')).toBeVisible();
  await expect.poll(() => asked(server, 'GET config').length).toBeGreaterThan(reads);
  // A port something else listens on: said under the setting.
  server.configRefusal = { status: 422, code: 'port_in_use', field: 'web_port', reason: 'is in use on this host' };
  await page.locator('#cfg-web-port').fill('9443');
  await page.locator('#settingsSave').click();
  await expect(page.locator('#toastStack')).toContainText('这个端口在主机上已被占用。');
  await expect(page.locator('#settingsGeneralBody').getByRole('alert')).toContainText('这个端口在主机上已被占用。');
  await page.locator('#cfg-web-port').fill('9444');
  await page.locator('#cfg-web-port').press('Tab');
  await expect(page.locator('#settingsGeneralBody').getByRole('alert')).toHaveCount(0);
});
