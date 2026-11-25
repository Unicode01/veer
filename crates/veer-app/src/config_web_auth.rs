//! Port of internal/app/config_web_auth.go.

use std::time::Duration;

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoSlice;
use veer_sys::goip::{self, IpNet};

use crate::config::{go_trim_space, normalize_bounded_config_value};
use crate::model::Config;
use crate::system_accounts::{contains_string, valid_system_account_name};

// Web login realms. "token" is the web_token entered on the login page;
// "system" is a host account checked against /etc/shadow. Bearer requests
// with web_token are API calls, not a realm, and always work.
pub const WEB_AUTH_REALM_SYSTEM: &str = "system";
pub const WEB_AUTH_REALM_TOKEN: &str = "token";

pub const DEFAULT_WEB_SESSION_IDLE_MINUTES: i64 = 30;
pub const DEFAULT_WEB_SESSION_MAX_HOURS: i64 = 12;
pub const MAX_WEB_SESSION_IDLE_MINUTES: i64 = 24 * 60;
pub const MAX_WEB_SESSION_MAX_HOURS: i64 = 30 * 24;

pub const DEFAULT_WEB_ADMIN_GROUPS: [&str; 2] = ["sudo", "wheel"];

/// Go `normalizeWebAuthConfig`: validates the login settings of a loaded
/// config.
pub fn normalize_web_auth_config(cfg: &mut Config) -> Result<()> {
    if !cfg.web_auth_realms_setting.is_nil() {
        if cfg.web_auth_realms_setting.is_empty() {
            return Err(anyhow!(
                "web_auth_realms must list at least one of {}, {}",
                veer_gocompat::fmt::quote(WEB_AUTH_REALM_SYSTEM),
                veer_gocompat::fmt::quote(WEB_AUTH_REALM_TOKEN)
            ));
        }
        let mut realms: Vec<String> = Vec::with_capacity(cfg.web_auth_realms_setting.len());
        for raw in cfg.web_auth_realms_setting.iter() {
            let realm = go_trim_space(raw).to_lowercase();
            if realm != WEB_AUTH_REALM_SYSTEM && realm != WEB_AUTH_REALM_TOKEN {
                return Err(anyhow!(
                    "web_auth_realms: unknown realm {} (use {} or {})",
                    veer_gocompat::fmt::quote(raw),
                    veer_gocompat::fmt::quote(WEB_AUTH_REALM_SYSTEM),
                    veer_gocompat::fmt::quote(WEB_AUTH_REALM_TOKEN)
                ));
            }
            if !realms.contains(&realm) {
                realms.push(realm);
            }
        }
        cfg.web_auth_realms_setting = GoSlice::from_vec(realms);
    }
    if cfg.web_session_idle_minutes < 0 || cfg.web_session_max_hours < 0 {
        return Err(anyhow!("web_session_idle_minutes and web_session_max_hours must not be negative"));
    }
    cfg.web_session_idle_minutes =
        normalize_bounded_config_value(cfg.web_session_idle_minutes, DEFAULT_WEB_SESSION_IDLE_MINUTES, 1, MAX_WEB_SESSION_IDLE_MINUTES);
    cfg.web_session_max_hours =
        normalize_bounded_config_value(cfg.web_session_max_hours, DEFAULT_WEB_SESSION_MAX_HOURS, 1, MAX_WEB_SESSION_MAX_HOURS);
    if let Some(setting) = cfg.web_admin_groups_setting.as_mut() {
        let mut groups: Vec<String> = Vec::with_capacity(setting.len());
        for raw in setting.iter() {
            let group = go_trim_space(raw).to_string();
            if !valid_system_account_name(&group) {
                return Err(anyhow!("web_admin_groups: invalid group name {}", veer_gocompat::fmt::quote(raw)));
            }
            if !contains_string(&groups, &group) {
                groups.push(group);
            }
        }
        // Go writes through the pointer into a fresh, non-nil slice.
        **setting = GoSlice::from_vec(groups);
    }
    let mut proxies: Vec<String> = Vec::with_capacity(cfg.web_trusted_proxies.len());
    for raw in cfg.web_trusted_proxies.iter() {
        let value = go_trim_space(raw).to_string();
        if let Err(err) = parse_trusted_proxy(&value) {
            return Err(anyhow!("web_trusted_proxies: {err}"));
        }
        proxies.push(value);
    }
    // Go: make([]string, 0, n) — never nil after loading.
    cfg.web_trusted_proxies = GoSlice::from_vec(proxies);
    Ok(())
}

impl Config {
    /// The enabled web login realms. A config without web_auth_realms
    /// predates system accounts and keeps token login only.
    pub fn web_auth_realms(&self) -> Vec<String> {
        if self.web_auth_realms_setting.is_empty() {
            return vec![WEB_AUTH_REALM_TOKEN.to_string()];
        }
        self.web_auth_realms_setting.to_vec()
    }

    pub fn web_auth_realm_enabled(&self, realm: &str) -> bool {
        contains_string(&self.web_auth_realms(), realm)
    }

    pub fn web_session_idle_timeout(&self) -> Duration {
        let minutes = if self.web_session_idle_minutes > 0 { self.web_session_idle_minutes } else { DEFAULT_WEB_SESSION_IDLE_MINUTES };
        Duration::from_secs(minutes as u64 * 60)
    }

    pub fn web_session_lifetime(&self) -> Duration {
        let hours = if self.web_session_max_hours > 0 { self.web_session_max_hours } else { DEFAULT_WEB_SESSION_MAX_HOURS };
        Duration::from_secs(hours as u64 * 3600)
    }

    /// The groups whose members may log in with a system account besides
    /// uid 0. Unset means sudo and wheel; an empty list means uid 0 only.
    pub fn web_admin_groups(&self) -> GoSlice<String> {
        match &self.web_admin_groups_setting {
            None => DEFAULT_WEB_ADMIN_GROUPS.iter().map(|g| g.to_string()).collect(),
            // Go append([]string(nil), groups...) is nil for an empty list.
            Some(groups) if groups.is_empty() => GoSlice::nil(),
            Some(groups) => GoSlice::from_vec(groups.to_vec()),
        }
    }

    /// Whether uid 0 accounts may log in directly.
    pub fn web_root_login_allowed(&self) -> bool {
        self.web_root_login_setting.as_deref().copied().unwrap_or(true)
    }
}

/// Go `parseTrustedProxy`: an IP address or a CIDR prefix.
pub fn parse_trusted_proxy(value: &str) -> Result<IpNet> {
    if value.is_empty() {
        return Err(anyhow!("empty entry"));
    }
    if value.contains('/') {
        return match goip::parse_cidr(value) {
            Ok((_, network)) => Ok(network),
            Err(_) => Err(anyhow!("invalid prefix {}", veer_gocompat::fmt::quote(value))),
        };
    }
    let Some(ip) = goip::parse_ip(value) else {
        return Err(anyhow!("invalid address {}", veer_gocompat::fmt::quote(value)));
    };
    if let Some(v4) = goip::to4(&ip) {
        return Ok(IpNet::new(std::net::IpAddr::V4(v4), 32));
    }
    Ok(IpNet::new(ip, 128))
}
