const { expect, test } = require('@playwright/test');

const {
  browserErrors,
  openDashboard,
  expectReadableThemes,
  expectNoPageOverflow,
  navigatePage
} = require('./fixtures.cjs');

const ADMIN_TOKEN = 'fixture-administrator-token';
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
    panel_access: { available: true, certificate_missing: false },
    warnings: [{ code: 'other_host', hostname: 'pve-node-01' }],
    ...overrides
  };
}

// The daemon's side of the page: what it answers, and what it was asked.
async function installSettings(page, overrides) {
  const server = {
    token: ADMIN_TOKEN,
    readOnly: false,
    requests: [],
    system: {
      version: 'v0.7.0', release: true, revision: '2ed7fa7c0f4b1e6a9d8835b7a1c2d3e4f5a6b7c8', modified: false, commit_time: '2026-12-17T06:40:00Z', build_id: '',
      toolchain: 'rustc 1.100.0', platform: 'linux/amd64', edition: '', hostname: 'pve-node-03', kernel_release: '6.8.12-pve',
      kernel_helper: { name: 'veer_kfuncs', compiled: true, loaded: true, available: true, module_installed: true },
      rollback: { present: true, bytes: 14680064, saved_at: '2026-12-17T14:37:00Z' },
      install_dir: '/opt/veer', service_manager: 'systemd', started_at: '2026-12-17T14:37:20Z', administrator: { configured: true, authorized: false }
    },
    certificate: { enabled: true, origin: 'generated', path: '', certificate: certificate() },
    checked: certificate({ sha256: sha256(91), common_name: 'panel.example.net', organization: '', issuer_common_name: 'E7', issuer_organization: "Let's Encrypt", self_signed: false, dns_names: ['panel.example.net'], ip_addresses: [], not_after: new Date(Date.now() + 74.5 * DAY).toISOString(), covers_host: true, host: '127.0.0.1', current: false }),
    backup: {
      busy: null, restarting: false, pending: false, restarts_itself: true, directory: '/opt/veer/backups', upload_max_bytes: 4294967296,
      counts: counts.map(([name, current]) => ({ name, current })), plugins: 4, saved: [], last_restore: null, free_bytes: 42949672960
    },
    candidate: candidate(),
    afterRestart: { outcome: 'applied', backup_created_at: '2026-12-18T09:30:00Z' },
    ready: true,
    ...overrides
  };
  const json = (route, value, status) => route.fulfill({ status: status || 200, json: value, headers: { 'X-Veer-Read-Only': server.readOnly ? '1' : '0' } });
  const authorized = (request) => !!server.token && request.headers()['x-veer-plugin-admin'] === server.token;

  await page.route('**/readyz', (route) => route.fulfill({ status: server.ready ? 200 : 503, body: '' }));
  await page.route('**/api/plugin-admin/status', (route) => json(route, { configured: !!server.token, authorized: authorized(route.request()) }));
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
    const needsAdmin = ['POST backup/upload', 'POST backup/restore', 'DELETE backup/restore'].includes(key) || path.startsWith('backup/saved/') || (key === 'POST backup/export' && body().include_secrets);
    if (needsAdmin && !authorized(request)) return refuse(403, '', 'plugin administrator authorization is required');
    switch (key) {
      case 'GET system': return json(route, { ...server.system, administrator: { configured: !!server.token, authorized: authorized(request) } });
      case 'GET certificate': return json(route, server.certificate);
      case 'GET certificate/download': return route.fulfill({ headers: { 'Content-Disposition': 'attachment; filename="veer-panel-pve-node-03.crt"' }, body: '-----BEGIN CERTIFICATE-----\n' });
      case 'POST certificate/check': return /BEGIN/.test(body().private_key) ? json(route, server.checked) : refuse(422, 'key_pem');
      case 'POST certificate/upload':
        server.certificate = { enabled: true, origin: 'uploaded', path: 'tls/uploaded-0011.crt', certificate: server.checked };
        return json(route, server.certificate);
      case 'POST certificate/self-signed':
        server.certificate = { enabled: true, origin: 'generated', path: '', certificate: certificate(body().renew ? { sha256: sha256(57) } : {}) };
        return json(route, server.certificate);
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

async function openSettings(page, testInfo, overrides) {
  await openDashboard(page, testInfo);
  // The steps read the Chinese page; the phone project opens it in English
  // in the layout test.
  await page.evaluate(() => window.VeerApp.setLocale('zh-CN'));
  const server = await installSettings(page, overrides);
  await navigatePage(page, 'settings');
  await expect(page.locator('#settingsSystemBody dl')).toBeVisible();
  return server;
}

async function unlock(page) {
  const dialog = page.locator('#settingsUnlockModal');
  await expect(dialog).toBeVisible();
  await dialog.getByLabel('插件管理员令牌').fill(ADMIN_TOKEN);
  await dialog.getByRole('button', { name: '继续' }).click();
  await expect(dialog).toHaveCount(0);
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
  await expect(page.locator('.settings-card')).toHaveCount(4);
  await expect(page.locator('#settingsSystemBody dl')).toContainText('v0.7.0');
  await expect(page.locator('#settingsReadOnly')).toBeHidden();
  await expectNoPageOverflow(page);
  // The heading starts where the cards do, short as its text is.
  const left = (selector) => page.locator(selector).first().evaluate((el) => Math.round(el.getBoundingClientRect().left));
  for (const locale of ['zh-CN', 'en-US', phone ? 'en-US' : 'zh-CN']) {
    await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
    expect(await left('#pageTitle'), locale).toBe(await left('.settings-card'));
  }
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

test('a backup is exported with and without its keys', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo);
  let download = page.waitForEvent('download');
  await page.locator('#settingsExportBackup').click();
  expect((await download).suggestedFilename()).toMatch(/^veer-backup/);
  expect(JSON.parse(asked(server, 'POST backup/export')[0].body)).toEqual({ include_secrets: false });
  await expect(page.locator('#toastStack')).toContainText('备份已生成');

  await expect(page.locator('#settingsBackupBody .settings-note')).toHaveCount(0);
  await page.getByLabel('同时包含密钥和密码').check();
  await expect(page.locator('#settingsIncludeSecrets')).toBeFocused();
  await expect(page.locator('#settingsBackupBody .settings-note')).toContainText('可以登录面板');

  // Keys take the administrator token; a wrong one says so and stays open.
  await page.locator('#settingsExportBackup').click();
  const dialog = page.locator('#settingsUnlockModal');
  await expect(dialog.getByLabel('插件管理员令牌')).toBeFocused();
  await shots(page, testInfo, 'unlock', dialog);
  await expect(page.locator('#settingsExportBackup')).toHaveText('导出');
  await dialog.getByRole('button', { name: '继续' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('请输入令牌。');
  await dialog.getByLabel('插件管理员令牌').fill('something else');
  await page.keyboard.press('Enter');
  await expect(dialog.getByRole('alert')).toHaveText('令牌不对。');
  download = page.waitForEvent('download');
  await unlock(page);
  await download;
  const exports = asked(server, 'POST backup/export');
  expect(JSON.parse(exports[exports.length - 1].body)).toEqual({ include_secrets: true });
  await expect(page.locator('#settingsExportBackup')).toBeEnabled();
  // The token is known now: no second question.
  download = page.waitForEvent('download');
  await page.locator('#settingsExportBackup').click();
  await download;
});

test('a backup is looked at before it replaces anything', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo);
  await page.locator('#settingsBackupFile').setInputFiles(backupFile);
  await unlock(page);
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
  await page.locator('#settingsRestoreBackup').click();
  await expect(page.locator('#confirmMessage')).toContainText('自动保存当前状态');
  await expect(page.locator('#confirmMessage')).toContainText('重新登录');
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

test('a restore that did not work says so', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo, { afterRestart: { outcome: 'rolled_back', error: 'open database: file is not a database', backup_created_at: '2026-12-18T09:30:00Z' } });
  server.uploadError = 'backup.json is missing';
  await page.locator('#settingsBackupFile').setInputFiles(backupFile);
  await unlock(page);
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
  const server = await openSettings(page, testInfo);
  server.backup = { ...server.backup, restarts_itself: false };
  await page.locator('#settingsBackupFile').setInputFiles(backupFile);
  await unlock(page);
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
  const server = await openSettings(page, testInfo);
  server.backup = { ...server.backup, saved, last_restore: { id: 'r', outcome: 'applied', finished_at: '2026-12-20T12:16:30Z' } };
  await page.evaluate(() => window.VeerApp.loadSettings());
  const rows = page.locator('#settingsBackupBody .settings-list li');
  await expect(rows).toHaveCount(2);
  await expect(page.locator('#settingsBackupBody')).toContainText('/opt/veer/backups');
  await expectNoPageOverflow(page);
  await shots(page, testInfo, 'saved', page.locator('#settingsBackupBody'));
  await rows.first().getByRole('button', { name: '查看并恢复' }).click();
  await unlock(page);
  await expect(page.locator('#settingsCandidate')).toContainText(saved[0].name);
  await rows.last().getByRole('button', { name: '删除' }).click();
  await expect(page.locator('#confirmMessage')).toContainText('不能找回');
  await page.locator('#confirmSubmitBtn').click();
  await expect(rows).toHaveCount(1);
});

test('the certificate is shown, copied, downloaded and renewed', async ({ page, context }, testInfo) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  const server = await openSettings(page, testInfo);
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

test('an uploaded certificate is checked before it is used', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo);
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

test('read-only mode leaves looking and exporting', async ({ page }, testInfo) => {
  const server = await openSettings(page, testInfo, { readOnly: true });
  server.backup = { ...server.backup, candidate: candidate(), saved: [{ name: 'veer-before-restore-20261220-201600.tar.gz', bytes: 18874368, created_at: '2026-12-20T12:16:00Z' }] };
  await page.evaluate(() => window.VeerApp.loadSettings());
  await expect(page.locator('#settingsReadOnly')).toContainText('只读模式');
  await expect(page.locator('#settingsCandidate')).toBeVisible();
  for (const id of ['settingsChooseBackup', 'settingsDiscardBackup', 'settingsRestoreBackup', 'settingsPanelAccess', 'settingsUploadCertificate', 'settingsRenewCertificate']) {
    await expect(page.locator('#' + id), id).toBeDisabled();
  }
  await expect(page.locator('#settingsRestoreBackup')).toHaveAttribute('title', '只读模式下不能执行');
  for (const button of await page.locator('.settings-list button').all()) await expect(button).toBeDisabled();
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
  const server = await openSettings(page, testInfo, { token: '', certificate: { enabled: false }, system });
  await expect(page.locator('#settingsCertificateBody')).toContainText('HTTPS 没有开启');
  await expect(page.locator('#settingsCertificateBody code')).toHaveText('"web_tls": true');
  const facts = page.locator('#settingsSystemBody');
  await expect(facts).toContainText('开发版');
  await expect(facts).toContainText('完整版 · 内核 6.12.63-generic');
  await expect(facts).toContainText('有未提交的改动');
  await expect(facts).toContainText('当前内核 6.12.63-generic 没有对应的模块');
  await expect(facts.locator('code')).toHaveText(['/opt/veer/veer kfuncs build', 'veer backup create', /bootstrap\.sh/]);
  await shots(page, testInfo, 'bare');
  // Without a token on the host there is nothing to type: how to make one.
  await page.locator('#settingsBackupFile').setInputFiles(backupFile);
  const dialog = page.locator('#settingsUnlockModal');
  await expect(dialog.locator('code')).toHaveText('veer token reset --plugin-admin');
  await expect(dialog.locator('input')).toHaveCount(0);
  await dialog.getByRole('button', { name: '关闭' }).click();
  expect(asked(server, 'POST backup/upload')).toHaveLength(0);
  // A part that cannot be read does not hide the others.
  await page.route('**/api/settings/system', (route) => route.fulfill({ status: 503, json: { error: 'restarting' } }));
  await page.evaluate(() => { window.VeerApp.state.settings.system = null; return window.VeerApp.loadSettings(); });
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
