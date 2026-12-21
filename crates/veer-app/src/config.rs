//! Port of internal/app/config.go. The `Config` type itself is generated
//! (crate::model::Config); its methods and the loader live here.

use anyhow::{anyhow, Result};

use crate::config_web_auth::normalize_web_auth_config;
use crate::dataplane::{is_valid_rule_engine_preference, normalize_rule_engine_preference, RULE_ENGINE_AUTO};
use crate::edition;
use crate::goerr::path_error;
use crate::ip_family::normalize_kernel_nat_port_range;
use crate::kernel_capacity::{normalize_kernel_flows_map_limit, normalize_kernel_nat_map_limit, normalize_kernel_rules_map_limit};
use crate::kernel_runtime::normalize_kernel_engine_order;
use crate::management_token::{configured_token_digest, management_token_sha256_hex, normalize_management_token_sha256, TokenDigest};

/// The API key's members, and those of its former name.
pub const API_KEY: &str = "api_key";
pub const API_KEY_SHA256: &str = "api_key_sha256";
pub const LEGACY_WEB_TOKEN: &str = "web_token";
pub const LEGACY_WEB_TOKEN_SHA256: &str = "web_token_sha256";
/// The plugin administrator token and its hash: configs from before the API
/// key may have them; nothing reads them.
pub const RETIRED_PLUGIN_ADMIN_TOKEN: &str = "plugin_admin_token";
pub const RETIRED_PLUGIN_ADMIN_TOKEN_SHA256: &str = "plugin_admin_token_sha256";
use crate::model::Config;
use crate::plugin_resource_limits::normalize_plugin_resource_limit_config;
use crate::plugin_runtime::{
    DEFAULT_PLUGINS_DIR, PLUGIN_SANDBOX_LEVEL_FULL, PLUGIN_SANDBOX_LEVEL_MINIMAL, PLUGIN_SANDBOX_LEVEL_NONE,
    PLUGIN_SANDBOX_LEVEL_PARTIAL,
};
use veer_gocompat::json::{GoMap, GoSlice};

pub const EXPERIMENTAL_FEATURE_BRIDGE_XDP: &str = "bridge_xdp";
pub const EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC: &str = "kernel_traffic_stats";
pub const EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG: &str = "kernel_tc_diag";
pub const EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG_VERBOSE: &str = "kernel_tc_diag_verbose";
pub const EXPERIMENTAL_FEATURE_KERNEL_TC_REDIRECT_NEIGH_FAST: &str = "kernel_tc_redirect_neigh_fast";
pub const EXPERIMENTAL_FEATURE_KERNEL_TC_PREPARED_L2: &str = "kernel_tc_prepared_l2";
pub const EXPERIMENTAL_FEATURE_KERNEL_TC_REPLY_L2_CACHE: &str = "kernel_tc_reply_l2_cache";
pub const EXPERIMENTAL_FEATURE_KERNEL_TC_LEGACY_ATTACH: &str = "kernel_tc_legacy_attach";
/// Runs XDP plugin hooks in generic mode where native XDP is missing,
/// ignoring their tc_fallback programs.
pub const EXPERIMENTAL_FEATURE_XDP_PLUGIN_NO_TC_FALLBACK: &str = "xdp_plugin_no_tc_fallback";
pub const INSECURE_DEFAULT_API_KEY: &str = "change-me-to-a-secure-api-key";
/// The placeholder config.example.json had while the key was web_token.
pub const INSECURE_LEGACY_WEB_TOKEN: &str = "change-me-to-a-secure-token";
pub const REMOTE_MANAGEMENT_MINIMUM_TOKEN_CHARACTERS: usize = 24;
pub const KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MODE_AUTO: &str = "auto";
pub const KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MODE_FIXED: &str = "fixed";
pub const KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MAX_SECONDS: i64 = 9_223_372_036;

/// The flow cache was an experimental feature before kernel_tc_flow_cache
/// became a setting of its own; configs may still enable it there.
pub const LEGACY_EXPERIMENTAL_FEATURE_KERNEL_TC_FLOW_CACHE: &str = "kernel_tc_flow_cache";

/// Go `loadConfig`.
pub fn load_config(path: &str) -> Result<Config> {
    let info = std::fs::symlink_metadata(path).map_err(|e| anyhow!(path_error("lstat", path, &e)))?;
    if info.file_type().is_symlink() {
        return Err(anyhow!("config file must not be a symbolic link: {path}"));
    }
    if !info.file_type().is_file() {
        return Err(anyhow!("config path is not a regular file: {path}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| anyhow!("secure config permissions: {}", path_error("chmod", path, &e)))?;
    }
    let data = std::fs::read(path).map_err(|e| anyhow!(path_error("open", path, &e)))?;
    load_config_data(&data)
}

/// The part of [`load_config`] after reading the file: decodes, checks and
/// normalizes a config (`veer token` checks what it writes with it).
pub fn load_config_data(data: &[u8]) -> Result<Config> {
    let mut cfg = Config::default();
    veer_gocompat::json::unmarshal(data, &mut cfg).map_err(|e| anyhow!("{e}"))?;
    if cfg.web_port == 0 {
        cfg.web_port = 8080;
    }
    cfg.web_bind = normalize_web_bind(&cfg.web_bind);
    normalize_api_key(&mut cfg)?;
    cfg.web_tls_cert_file = go_trim_space(&cfg.web_tls_cert_file).to_string();
    cfg.web_tls_key_file = go_trim_space(&cfg.web_tls_key_file).to_string();
    if cfg.web_tls_cert_file.is_empty() != cfg.web_tls_key_file.is_empty() {
        return Err(anyhow!("web_tls_cert_file and web_tls_key_file must be set together"));
    }
    normalize_web_auth_config(&mut cfg)?;
    if cfg.max_workers < 0 {
        cfg.max_workers = 0;
    }
    if cfg.drain_timeout_hours == 0 {
        cfg.drain_timeout_hours = 24;
    }
    cfg.plugins_dir = normalize_plugins_dir(&cfg.plugins_dir);
    cfg.plugins_min_sandbox_level = go_trim_space(&cfg.plugins_min_sandbox_level).to_lowercase();
    if cfg.plugins_min_sandbox_level.is_empty() {
        cfg.plugins_min_sandbox_level = PLUGIN_SANDBOX_LEVEL_FULL.to_string();
    }
    if !valid_plugin_sandbox_level(&cfg.plugins_min_sandbox_level) {
        return Err(anyhow!("plugins_min_sandbox_level must be one of none, minimal, partial, full"));
    }
    cfg.plugins_max_installed = normalize_bounded_config_value(cfg.plugins_max_installed, 128, 1, 1024);
    cfg.plugins_max_staged = normalize_bounded_config_value(cfg.plugins_max_staged, 32, 1, 256);
    cfg.plugins_storage_limit_mb = normalize_bounded_config_value(cfg.plugins_storage_limit_mb, 2048, 256, 65536);
    cfg.plugins_repository_refresh_minutes =
        normalize_bounded_config_value(cfg.plugins_repository_refresh_minutes, 360, 15, 10080);
    cfg.plugins_resource_limits = normalize_plugin_resource_limit_config(cfg.plugins_resource_limits.clone())?;
    cfg.kernel_rules_map_limit = normalize_kernel_rules_map_limit(cfg.kernel_rules_map_limit);
    cfg.kernel_flows_map_limit = normalize_kernel_flows_map_limit(cfg.kernel_flows_map_limit);
    validate_kernel_tcp_established_idle_timeout_seconds(cfg.kernel_tcp_established_idle_timeout_seconds)?;
    cfg.kernel_nat_map_limit = normalize_kernel_nat_map_limit(cfg.kernel_nat_map_limit);
    let (port_min, port_max) = normalize_kernel_nat_port_range(cfg.kernel_nat_port_min, cfg.kernel_nat_port_max)?;
    cfg.kernel_nat_port_min = port_min;
    cfg.kernel_nat_port_max = port_max;
    cfg.default_engine = normalize_rule_engine_preference(&cfg.default_engine);
    if !is_valid_rule_engine_preference(&cfg.default_engine) {
        cfg.default_engine = RULE_ENGINE_AUTO.to_string();
    }
    cfg.kernel_engine_order = normalize_kernel_engine_order(&cfg.kernel_engine_order);
    cfg.experimental = normalize_experimental_features(&cfg.experimental);
    Ok(cfg)
}

/// Checks the API key and moves it from its former names (web_token,
/// web_token_sha256) into api_key and api_key_sha256. A config may name it
/// both ways when both say the same key. plugin_admin_token and its hash,
/// which configs from before the API key may still have, are not read:
/// the API key does what they did.
fn normalize_api_key(cfg: &mut Config) -> Result<()> {
    validate_configured_management_token(API_KEY, &cfg.api_key)?;
    validate_configured_management_token(LEGACY_WEB_TOKEN, &cfg.legacy_web_token)?;
    let key = go_trim_space(&cfg.api_key).to_string();
    let legacy = go_trim_space(&std::mem::take(&mut cfg.legacy_web_token)).to_string();
    let hashed = normalize_management_token_sha256(API_KEY_SHA256, &cfg.api_key_sha256)?;
    let legacy_hashed = normalize_management_token_sha256(LEGACY_WEB_TOKEN_SHA256, &std::mem::take(&mut cfg.legacy_web_token_sha256))?;
    for placeholder in [INSECURE_DEFAULT_API_KEY, INSECURE_LEGACY_WEB_TOKEN] {
        for (name, value) in [(API_KEY, &key), (LEGACY_WEB_TOKEN, &legacy)] {
            if value == placeholder {
                return Err(anyhow!("{name} must not use the example placeholder value"));
            }
        }
        for (name, value) in [(API_KEY_SHA256, &hashed), (LEGACY_WEB_TOKEN_SHA256, &legacy_hashed)] {
            if *value == management_token_sha256_hex(placeholder) {
                return Err(anyhow!("{name} must not be the hash of the example placeholder value"));
            }
        }
    }
    let current = configured_token_digest(&key, &hashed);
    let former = configured_token_digest(&legacy, &legacy_hashed);
    if current.is_some() && former.is_some() && current != former {
        return Err(anyhow!("api_key and web_token (its former name) hold different keys; keep api_key only"));
    }
    let (key, hashed) = if current.is_some() { (key, hashed) } else { (legacy, legacy_hashed) };
    if !key.is_empty() && !hashed.is_empty() {
        return Err(anyhow!("set either api_key or api_key_sha256, not both"));
    }
    if key.is_empty() && hashed.is_empty() {
        return Err(anyhow!("api_key must not be empty"));
    }
    cfg.api_key = key;
    cfg.api_key_sha256 = hashed;
    Ok(())
}

pub fn validate_kernel_tcp_established_idle_timeout_seconds(value: i64) -> Result<()> {
    if !(0..=KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MAX_SECONDS).contains(&value) {
        return Err(anyhow!(
            "kernel_tcp_established_idle_timeout_seconds must be between 0 and {}",
            KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MAX_SECONDS
        ));
    }
    Ok(())
}

pub fn kernel_tcp_established_idle_timeout_mode(configured_seconds: i64) -> &'static str {
    if configured_seconds == 0 {
        KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MODE_AUTO
    } else {
        KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MODE_FIXED
    }
}

pub fn validate_configured_management_token(name: &str, value: &str) -> Result<()> {
    if value.chars().any(|r| r.is_whitespace() || r.is_control()) {
        return Err(anyhow!("{name} must not contain whitespace or control characters"));
    }
    Ok(())
}

/// Go `remoteManagementTokenWarnings`.
/// Nil when web_bind is local, a non-nil (possibly empty) list otherwise.
pub fn remote_management_token_warnings(cfg: Option<&Config>) -> GoSlice<String> {
    let Some(cfg) = cfg else { return GoSlice::nil() };
    if !crate::api::api_bind_exposes_remote_clients(Some(cfg)) {
        return GoSlice::nil();
    }
    // Only a plaintext key can be measured; a hashed one was checked where
    // it was made (deploy.sh, `veer token reset`).
    let mut warnings = GoSlice::from_vec(Vec::with_capacity(1));
    if !cfg.api_key.is_empty() && cfg.api_key.chars().count() < REMOTE_MANAGEMENT_MINIMUM_TOKEN_CHARACTERS {
        warnings.push(format!(
            "api_key contains fewer than {REMOTE_MANAGEMENT_MINIMUM_TOKEN_CHARACTERS} characters while web_bind exposes remote clients; accepted for compatibility, but rotating to a generated key (veer token reset) is recommended"
        ));
    }
    warnings
}

pub fn normalize_bounded_config_value(value: i64, fallback: i64, minimum: i64, maximum: i64) -> i64 {
    if value == 0 {
        return fallback;
    }
    if value < minimum {
        return minimum;
    }
    if value > maximum {
        return maximum;
    }
    value
}

pub fn normalize_web_bind(value: &str) -> String {
    let mut value = go_trim_space(value);
    if value.starts_with('[') && value.ends_with(']') && value.len() > 2 {
        value = &value[1..value.len() - 1];
    }
    if value.is_empty() {
        return "127.0.0.1".to_string();
    }
    value.to_string()
}

impl Config {
    pub fn experimental_feature_enabled(&self, name: &str) -> bool {
        let name = normalize_experimental_feature_name(name);
        if name.is_empty() || self.experimental.is_nil() {
            return false;
        }
        self.experimental.get(name.as_str()).copied().unwrap_or(false)
    }

    /// Whether the TC flow cache is switched on. It is on by default. The
    /// top-level setting wins; without it, a value the former experimental
    /// feature of the same name holds still counts.
    pub fn kernel_tc_flow_cache_enabled(&self) -> bool {
        if let Some(setting) = &self.kernel_tc_flow_cache_setting {
            return **setting;
        }
        if let Some(legacy) = self.experimental.get(LEGACY_EXPERIMENTAL_FEATURE_KERNEL_TC_FLOW_CACHE) {
            return *legacy;
        }
        true
    }

    /// Whether the panel serves HTTPS. A config without web_tls predates the
    /// setting and keeps plain HTTP.
    pub fn web_tls_enabled(&self) -> bool {
        self.web_tls_setting.as_deref().copied().unwrap_or(false)
    }

    /// Whether an XDP program may attach in generic (skb) mode on an
    /// interface whose driver has no native XDP. It is on by default and
    /// only the setting turns it off. The former experimental feature of the
    /// same name is ignored: deploy wrote it into every config as false while
    /// generic attachment was off by default, so a false there was never a
    /// choice.
    pub fn xdp_generic_enabled(&self) -> bool {
        self.xdp_generic_setting.as_deref().copied().unwrap_or(true)
    }

    pub fn managed_network_auto_repair_enabled(&self) -> bool {
        self.managed_network_auto_repair.as_deref().copied().unwrap_or(true)
    }

    pub fn web_ui_enabled(&self) -> bool {
        self.web_ui_enabled_setting.as_deref().copied().unwrap_or(true)
    }

    pub fn plugins_enabled(&self) -> bool {
        // A build without a plugin host and without linked plugins has none
        // to enable.
        (edition::PLUGIN_HOST || edition::LINKED_PLUGINS) && self.plugins_enabled_setting.as_deref().copied().unwrap_or(edition::PLUGINS_DEFAULT)
    }

    pub fn plugins_dataplane_enabled(&self) -> bool {
        self.plugins_dataplane_setting.as_deref().copied().unwrap_or(edition::PLUGINS_DEFAULT)
    }

    pub fn plugin_minimum_sandbox_level(&self) -> String {
        let level = go_trim_space(&self.plugins_min_sandbox_level).to_lowercase();
        if level.is_empty() || !valid_plugin_sandbox_level(&level) {
            return PLUGIN_SANDBOX_LEVEL_FULL.to_string();
        }
        level
    }

    pub fn plugins_require_signed_packages(&self) -> bool {
        self.plugins_require_signed.as_deref().copied().unwrap_or(true)
    }

    /// This policy is read from the local configuration at startup. Remote
    /// package management and arbitrary host execution must never be
    /// enabled together.
    pub fn plugin_remote_install_enabled(&self) -> bool {
        edition::PLUGIN_HOST && self.plugins_remote_install_enabled
    }

    pub fn plugin_exec_enabled(&self) -> bool {
        !self.plugin_remote_install_enabled()
    }

    /// The SHA-256 of the API key, from api_key_sha256 or api_key (after
    /// load_config_data; before it, from their former names too).
    pub fn api_key_digest(&self) -> Option<TokenDigest> {
        configured_token_digest(&self.api_key, &self.api_key_sha256)
            .or_else(|| configured_token_digest(&self.legacy_web_token, &self.legacy_web_token_sha256))
    }

    /// Nil when no feature is listed; otherwise a non-nil list of the
    /// enabled ones in sorted order.
    pub fn enabled_experimental_features(&self) -> GoSlice<String> {
        if self.experimental.is_empty() {
            return GoSlice::nil();
        }
        // GoMap iterates in key order, which is Go's sort.Strings order.
        GoSlice::from_vec(self.experimental.iter().filter(|(_, enabled)| **enabled).map(|(name, _)| name.clone()).collect())
    }
}

/// Go methods on a nil `*Config` return their defaults; the Rust port calls
/// these where Go code passes a possibly nil config.
pub mod nil_config {
    pub const KERNEL_TC_FLOW_CACHE_ENABLED: bool = true;
    pub const XDP_GENERIC_ENABLED: bool = true;
    pub const MANAGED_NETWORK_AUTO_REPAIR_ENABLED: bool = true;
    pub const WEB_UI_ENABLED: bool = true;
    pub const PLUGINS_ENABLED: bool = false;
    pub const PLUGINS_DATAPLANE_ENABLED: bool = false;
    pub const PLUGINS_REQUIRE_SIGNED_PACKAGES: bool = true;
}

pub fn valid_plugin_sandbox_level(level: &str) -> bool {
    matches!(
        level,
        PLUGIN_SANDBOX_LEVEL_NONE | PLUGIN_SANDBOX_LEVEL_MINIMAL | PLUGIN_SANDBOX_LEVEL_PARTIAL | PLUGIN_SANDBOX_LEVEL_FULL
    )
}

pub fn normalize_plugins_dir(value: &str) -> String {
    let value = go_trim_space(value);
    if value.is_empty() {
        return DEFAULT_PLUGINS_DIR.to_string();
    }
    value.to_string()
}

pub fn normalize_experimental_features(values: &GoMap<String, bool>) -> GoMap<String, bool> {
    if values.is_empty() {
        return GoMap::nil();
    }
    let mut out = GoMap::new();
    // Go ranges over the map in random order, so with two raw names that
    // normalize alike the survivor is arbitrary there; here the later one in
    // key order wins.
    for (raw, enabled) in values {
        let name = normalize_experimental_feature_name(raw);
        if name.is_empty() {
            continue;
        }
        out.insert(name, *enabled);
    }
    if out.is_empty() {
        return GoMap::nil();
    }
    out
}

pub fn normalize_experimental_feature_name(value: &str) -> String {
    let value = go_trim_space(&value.to_lowercase()).to_string();
    if value.is_empty() {
        return String::new();
    }
    let mut value = value.replace('-', "_").replace(' ', "_");
    while value.contains("__") {
        value = value.replace("__", "_");
    }
    value.trim_matches('_').to_string()
}

/// Go `strings.TrimSpace`: trims Unicode white space at both ends.
pub fn go_trim_space(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn experimental_feature_names_normalize_like_go() {
        assert_eq!(normalize_experimental_feature_name("  Kernel-TC  Diag__ "), "kernel_tc_diag");
        assert_eq!(normalize_experimental_feature_name("___"), "");
    }

    #[test]
    fn web_bind_strips_brackets_and_defaults_to_loopback() {
        assert_eq!(normalize_web_bind(" [::1] "), "::1");
        assert_eq!(normalize_web_bind(""), "127.0.0.1");
        assert_eq!(normalize_web_bind("[]"), "[]");
    }

    #[test]
    fn the_api_key_loads_from_plaintext_or_sha256_and_from_its_former_name() {
        use crate::management_token::{management_token_matches, management_token_sha256_hex};
        let key = "0123456789abcdefghijklmnopqrstuv";
        let other = "zyxwvutsrqponmlkjihgfedcba987654";
        let load = |text: String| load_config_data(text.as_bytes());

        let cfg = load(format!(r#"{{"web_bind":"0.0.0.0","api_key_sha256":" {} "}}"#, management_token_sha256_hex(key).to_ascii_uppercase())).unwrap();
        assert_eq!(cfg.api_key_sha256, management_token_sha256_hex(key), "trimmed and lowercase");
        assert!(management_token_matches(cfg.api_key_digest().as_ref(), key));
        // A hashed key cannot be measured: no short-key warning.
        assert!(remote_management_token_warnings(Some(&cfg)).is_empty());

        let cfg = load(format!(r#"{{"api_key":"{key}"}}"#)).unwrap();
        assert!(management_token_matches(cfg.api_key_digest().as_ref(), key));

        // The former names load into the new ones; a plugin administrator
        // token is not read.
        let cfg = load(format!(r#"{{"web_token":"{key}","plugin_admin_token":"{other}"}}"#)).unwrap();
        assert_eq!((cfg.api_key.as_str(), cfg.legacy_web_token.as_str()), (key, ""));
        assert!(management_token_matches(cfg.api_key_digest().as_ref(), key));
        assert!(!management_token_matches(cfg.api_key_digest().as_ref(), other));
        let cfg = load(format!(r#"{{"web_token_sha256":"{}","plugin_admin_token_sha256":"{}"}}"#, management_token_sha256_hex(key), management_token_sha256_hex(other))).unwrap();
        assert_eq!((cfg.api_key_sha256.clone(), cfg.legacy_web_token_sha256.as_str()), (management_token_sha256_hex(key), ""));
        // Both names for the same key, in either form.
        let cfg = load(format!(r#"{{"api_key":"{key}","web_token_sha256":"{}"}}"#, management_token_sha256_hex(key))).unwrap();
        assert_eq!((cfg.api_key.as_str(), cfg.api_key_sha256.as_str()), (key, ""));

        for (text, want) in [
            (format!(r#"{{"api_key":"{key}","api_key_sha256":"{}"}}"#, management_token_sha256_hex(key)), "set either api_key or api_key_sha256"),
            (format!(r#"{{"web_token":"{key}","web_token_sha256":"{}"}}"#, management_token_sha256_hex(key)), "set either api_key or api_key_sha256"),
            (format!(r#"{{"api_key":"{key}","web_token":"{other}"}}"#), "hold different keys"),
            (r#"{"api_key_sha256":"sha256:abc"}"#.to_string(), "api_key_sha256 must be 64 hexadecimal digits"),
            (r#"{"web_token_sha256":"sha256:abc"}"#.to_string(), "web_token_sha256 must be 64 hexadecimal digits"),
            (r#"{"api_key":"","plugin_admin_token":"x"}"#.to_string(), "api_key must not be empty"),
            (r#"{"api_key":"a b"}"#.to_string(), "api_key must not contain whitespace"),
            (format!(r#"{{"api_key":"{INSECURE_DEFAULT_API_KEY}"}}"#), "api_key must not use the example placeholder value"),
            (format!(r#"{{"web_token":"{INSECURE_LEGACY_WEB_TOKEN}"}}"#), "web_token must not use the example placeholder value"),
            (format!(r#"{{"api_key_sha256":"{}"}}"#, management_token_sha256_hex(INSECURE_LEGACY_WEB_TOKEN)), "api_key_sha256 must not be the hash of the example placeholder value"),
        ] {
            let err = load(text.clone()).expect_err(&text);
            assert!(err.to_string().contains(want), "{text}: {err}");
        }
    }

    #[test]
    fn bounded_values_clamp_and_default() {
        assert_eq!(normalize_bounded_config_value(0, 128, 1, 1024), 128);
        assert_eq!(normalize_bounded_config_value(-5, 128, 1, 1024), 1);
        assert_eq!(normalize_bounded_config_value(5000, 128, 1, 1024), 1024);
    }
}
