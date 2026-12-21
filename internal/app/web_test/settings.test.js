const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const root = path.join(__dirname, '..', '..', '..');
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');
const catalog = read('internal/app/web/js/i18n.js');

// The page shows what the daemon names by a code; a code without a text
// would show up as its key.
function translated(family, codes) {
  assert.ok(codes.length, family);
  for (const code of codes) {
    assert.equal(catalog.split(`'settings.${family}.${code}':`).length - 1, 2, `settings.${family}.${code} in both languages`);
  }
}

function between(source, from, to) {
  const start = source.indexOf(from);
  assert.ok(start >= 0, from);
  return source.slice(start, source.indexOf(to, start));
}

test('every code the settings API sends has a text in both languages', () => {
  translated('count', [...new Set([...between(read('crates/veer-app/src/host_backup.rs'), '("rules", "rules")', ']').matchAll(/\("([a-z0-9_]+)",/g)].map((match) => match[1]))]);
  translated('plugin', ['newer', 'older', 'missing', 'extra']);
  translated('warning', ['newer_version', 'other_host', 'lost_secrets', 'config']);
  translated('last', ['applied', 'failed', 'rolled_back']);
  translated('outcome', ['applied', 'failed', 'rolled_back']);
  translated('origin', ['generated', 'uploaded', 'files']);
  translated('certificateWarning', ['expired', 'not_yet_valid', 'expires_soon', 'p256_key', 'p256_issuer', 'chain_order']);
  translated('error', ['busy', 'restarting', 'no_candidate', 'other_candidate', 'pending', 'invalid_backup', 'too_large', 'upload_failed', 'read_only', 'tls_off',
    'key_encrypted', 'switched', 'certificate_pem', 'key_mismatch', 'key_pem', 'key_unsupported', 'invalid', 'expired', 'not_yet_valid', 'not_for_servers', 'no_names']);
});

test('the upgrade command is the one of the README', () => {
  const command = read('internal/app/web/js/settings.js').match(/const BOOTSTRAP = '([^']+)'/)[1];
  assert.ok(read('docs/README.md').includes(command) || read('README.md').includes(command), command);
});

// Every config.json setting GET /api/settings/config lists has a name in
// both languages, and so do the choices and refusals the page shows.
test('every config.json setting has a name in both languages', () => {
  const source = read('crates/veer-app/src/host_config.rs');
  const list = between(source, 'pub fn fields()', '\n}\n');
  // The page leaves out the one locked setting (web_ui_enabled).
  const keys = [...list.matchAll(/field\("([a-z0-9_]+)"/g), ...list.matchAll(/plugin\("([a-z0-9_]+)"/g)].map((match) => match[1]).filter((key) => key !== 'web_ui_enabled');
  const experimental = [...between(source, 'pub const EXPERIMENTAL_SETTINGS', '];').matchAll(/([A-Z0-9_]+_FEATURE[A-Z0-9_]*)/g)].map((match) => match[1]);
  const config = read('crates/veer-app/src/config.rs');
  for (const name of experimental) {
    const value = config.match(new RegExp(`const ${name}: &str = "([a-z0-9_]+)"`));
    assert.ok(value, name);
    keys.push('experimental_features.' + value[1]);
  }
  const limits = [...between(read('crates/veer-app/src/plugin_resource_limits.rs'), 'PLUGIN_RESOURCE_LIMIT_BOUNDS', '];').matchAll(/\("([a-z0-9_]+)",/g)].map((match) => match[1]);
  assert.ok(keys.length > 40 && limits.length > 20, `${keys.length} settings, ${limits.length} limits`);
  for (const name of limits) keys.push('plugins_resource_limits.' + name);
  translated('cfg', keys);
  // The browser tests draw the same settings.
  const spec = read('internal/app/web_e2e/settings.spec.js');
  for (const name of limits) assert.ok(spec.includes(`['${name}',`), `${name} in settings.spec.js`);
  translated('cfg.choice.default_engine', ['auto', 'kernel', 'userspace']);
  translated('cfg.choice.plugins_min_sandbox_level', ['none', 'minimal', 'partial', 'full']);
  translated('cfg.realm', ['system', 'token']);
  translated('error', ['changed', 'lockout', 'invalid_value', 'invalid_config', 'locked', 'unavailable', 'unknown_field', 'no_change', 'no_service_manager']);
  translated('lockout', ['web_auth_realms', 'web_bind', 'web_root_login', 'web_admin_groups', 'web_trusted_proxies', 'web_tls']);
});
