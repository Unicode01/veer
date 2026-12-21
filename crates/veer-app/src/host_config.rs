//! config.json from the Settings page (not in Go): the settings the panel
//! may change, what the file and the running daemon say about each, and
//! changes checked the way the daemon loads them and written in place
//! (config_document.rs keeps every other byte, unknown keys included).
//! A few settings apply at once ([`LiveConfig`]); the others wait for the
//! next start, which the page can ask for.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::json::{self, GoValue};

use crate::config::*;
use crate::config_web_auth::{WEB_AUTH_REALM_SYSTEM, WEB_AUTH_REALM_TOKEN};
use crate::dataplane::RULE_ENGINE_AUTO;
use crate::plugin_runtime::PLUGIN_SANDBOX_LEVEL_FULL;
use crate::config_document::ConfigDocument;
use crate::config_web_auth::{
    parse_trusted_proxy, DEFAULT_WEB_SESSION_IDLE_MINUTES, DEFAULT_WEB_SESSION_MAX_HOURS, MAX_WEB_SESSION_IDLE_MINUTES, MAX_WEB_SESSION_MAX_HOURS,
};
use crate::edition;
use crate::gosync::Mutex;
use crate::model::Config;
use crate::plugin_resource_limits::PLUGIN_RESOURCE_LIMIT_BOUNDS;

pub const SECTION_ACCESS: &str = "access";
pub const SECTION_DATAPLANE: &str = "dataplane";
pub const SECTION_PLUGINS: &str = "plugins";

const EXPERIMENTAL_PARENT: &str = "experimental_features";
const RESOURCE_LIMITS_PARENT: &str = "plugins_resource_limits";

/// The experimental features the page offers, all off by default.
pub const EXPERIMENTAL_SETTINGS: &[&str] = &[
    EXPERIMENTAL_FEATURE_BRIDGE_XDP,
    EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC,
    EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG,
    EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG_VERBOSE,
    EXPERIMENTAL_FEATURE_KERNEL_TC_REDIRECT_NEIGH_FAST,
    EXPERIMENTAL_FEATURE_KERNEL_TC_PREPARED_L2,
    EXPERIMENTAL_FEATURE_KERNEL_TC_REPLY_L2_CACHE,
    EXPERIMENTAL_FEATURE_KERNEL_TC_LEGACY_ATTACH,
    EXPERIMENTAL_FEATURE_XDP_PLUGIN_NO_TC_FALLBACK,
];

/// The most entries a kernel map limit may ask for here (the file may say
/// more; the panel does not write it).
const MAP_LIMIT_MAX: i64 = 1 << 24;
const LIST_MAX_ITEMS: usize = 64;
const WORD_MAX_CHARS: usize = 64;

/// When a change takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Apply {
    /// At once, in the running daemon.
    Live,
    /// At the next start.
    Restart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Bool(bool),
    /// `auto`: 0 asks the daemon to choose; `default` is what an unset
    /// setting means.
    Int { min: i64, max: i64, default: i64, auto: bool },
    /// One of the names, the second the default.
    Choice(&'static [&'static str], &'static str),
    /// An IP address to listen on.
    Address(&'static str),
    /// Short words (tags, group names), the default list second.
    Words(&'static [&'static str]),
    /// Addresses or networks.
    Networks,
    /// Some of the names, in order, at least one; the default second.
    Subset(&'static [&'static str], &'static [&'static str]),
}

#[derive(Debug, Clone)]
pub struct Field {
    /// The member of config.json; `parent.child` inside an object member.
    pub key: String,
    pub section: &'static str,
    pub kind: Kind,
    pub apply: Apply,
    /// Shown but not changed from the panel.
    pub locked: bool,
    /// False when this build has no use for it.
    pub available: bool,
}

fn field(key: &str, section: &'static str, kind: Kind, apply: Apply) -> Field {
    Field { key: key.to_string(), section, kind, apply, locked: false, available: true }
}

/// Every setting the page knows, in the order it lists them.
pub fn fields() -> Vec<Field> {
    use Apply::{Live, Restart};
    let int = |min, max, default| Kind::Int { min, max, default, auto: false };
    let auto = |max| Kind::Int { min: 0, max, default: 0, auto: true };
    let plugins = edition::PLUGIN_HOST || edition::LINKED_PLUGINS;
    // Without userspace forwarding the daemon takes "userspace" for auto.
    let engines: &'static [&'static str] = if edition::USERSPACE_FORWARD { &[RULE_ENGINE_AUTO, "kernel", "userspace"] } else { &[RULE_ENGINE_AUTO, "kernel"] };
    let mut out = vec![
        field("web_bind", SECTION_ACCESS, Kind::Address("127.0.0.1"), Restart),
        field("web_port", SECTION_ACCESS, int(1, 65535, 8080), Restart),
        field("web_tls", SECTION_ACCESS, Kind::Bool(false), Restart),
        field("web_auth_realms", SECTION_ACCESS, Kind::Subset(&[WEB_AUTH_REALM_SYSTEM, WEB_AUTH_REALM_TOKEN], &[WEB_AUTH_REALM_TOKEN]), Restart),
        field("web_root_login", SECTION_ACCESS, Kind::Bool(true), Restart),
        field("web_admin_groups", SECTION_ACCESS, Kind::Words(&["sudo", "wheel"]), Restart),
        field("web_session_idle_minutes", SECTION_ACCESS, int(1, MAX_WEB_SESSION_IDLE_MINUTES, DEFAULT_WEB_SESSION_IDLE_MINUTES), Live),
        field("web_session_max_hours", SECTION_ACCESS, int(1, MAX_WEB_SESSION_MAX_HOURS, DEFAULT_WEB_SESSION_MAX_HOURS), Live),
        field("web_trusted_proxies", SECTION_ACCESS, Kind::Networks, Restart),
        field("tags", SECTION_ACCESS, Kind::Words(&[]), Live),
        Field { locked: true, ..field("web_ui_enabled", SECTION_ACCESS, Kind::Bool(true), Restart) },
        field("default_engine", SECTION_DATAPLANE, Kind::Choice(engines, RULE_ENGINE_AUTO), Restart),
        field("kernel_engine_order", SECTION_DATAPLANE, Kind::Subset(&["tc", "xdp"], &["tc"]), Restart),
        field("managed_network_auto_repair", SECTION_DATAPLANE, Kind::Bool(true), Live),
        field("kernel_tc_flow_cache", SECTION_DATAPLANE, Kind::Bool(true), Restart),
        field("xdp_generic", SECTION_DATAPLANE, Kind::Bool(true), Restart),
        field("device_table", SECTION_DATAPLANE, Kind::Bool(false), Restart),
        field("kernel_ipv6_maps", SECTION_DATAPLANE, Kind::Bool(false), Restart),
        Field { available: edition::USERSPACE_FORWARD, ..field("max_workers", SECTION_DATAPLANE, auto(1024), Restart) },
        Field { available: edition::USERSPACE_FORWARD, ..field("drain_timeout_hours", SECTION_DATAPLANE, int(1, 720, 24), Restart) },
        field("kernel_rules_map_limit", SECTION_DATAPLANE, auto(MAP_LIMIT_MAX), Restart),
        field("kernel_flows_map_limit", SECTION_DATAPLANE, auto(MAP_LIMIT_MAX), Restart),
        field("kernel_nat_ports_map_limit", SECTION_DATAPLANE, auto(MAP_LIMIT_MAX), Restart),
        field("kernel_nat_port_min", SECTION_DATAPLANE, int(1024, 65535, 20000), Restart),
        field("kernel_nat_port_max", SECTION_DATAPLANE, int(1024, 65535, 65535), Restart),
        field("kernel_tcp_established_idle_timeout_seconds", SECTION_DATAPLANE, auto(KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MAX_SECONDS), Restart),
    ];
    for name in EXPERIMENTAL_SETTINGS {
        out.push(field(&format!("{EXPERIMENTAL_PARENT}.{name}"), SECTION_DATAPLANE, Kind::Bool(false), Restart));
    }
    let plugin = |key: &str, kind: Kind| Field { available: plugins, ..field(key, SECTION_PLUGINS, kind, Restart) };
    out.extend([
        plugin("plugins_enabled", Kind::Bool(edition::PLUGINS_DEFAULT)),
        plugin("plugins_dataplane_enabled", Kind::Bool(edition::PLUGINS_DEFAULT)),
        plugin("plugins_min_sandbox_level", Kind::Choice(&["none", "minimal", "partial", PLUGIN_SANDBOX_LEVEL_FULL], PLUGIN_SANDBOX_LEVEL_FULL)),
        Field { available: edition::PLUGIN_HOST, ..plugin("plugins_require_signed_packages", Kind::Bool(true)) },
        Field { available: edition::PLUGIN_HOST, ..plugin("plugins_remote_install_enabled", Kind::Bool(false)) },
        Field { available: edition::PLUGIN_HOST, ..plugin("plugins_max_installed", int(1, 1024, 128)) },
        Field { available: edition::PLUGIN_HOST, ..plugin("plugins_max_staged", int(1, 256, 32)) },
        plugin("plugins_storage_limit_mb", int(256, 65536, 2048)),
        Field { available: edition::PLUGIN_HOST, ..plugin("plugins_repository_refresh_minutes", int(15, 10080, 360)) },
    ]);
    for (name, default, min, max) in PLUGIN_RESOURCE_LIMIT_BOUNDS {
        out.push(plugin(&format!("{RESOURCE_LIMITS_PARENT}.{name}"), int(*min, *max, *default)));
    }
    out
}

pub fn find_field(key: &str) -> Option<Field> {
    fields().into_iter().find(|field| field.key == key)
}

/// The settings that apply in the running daemon, shared by those who use
/// them (web sign-in, the tag list, managed network repair).
#[derive(Debug)]
pub struct LiveConfig {
    session_idle_minutes: AtomicI64,
    session_max_hours: AtomicI64,
    auto_repair: AtomicBool,
    tags: Mutex<Vec<String>>,
}

impl LiveConfig {
    pub fn new(cfg: &Config) -> LiveConfig {
        let live = LiveConfig {
            session_idle_minutes: AtomicI64::new(0),
            session_max_hours: AtomicI64::new(0),
            auto_repair: AtomicBool::new(true),
            tags: Mutex::new(Vec::new()),
        };
        live.apply(cfg);
        live
    }

    /// Takes the live settings of `cfg` (a config the loader made).
    pub fn apply(&self, cfg: &Config) {
        self.session_idle_minutes.store(cfg.web_session_idle_minutes, Ordering::Relaxed);
        self.session_max_hours.store(cfg.web_session_max_hours, Ordering::Relaxed);
        self.auto_repair.store(cfg.managed_network_auto_repair_enabled(), Ordering::Relaxed);
        *self.tags.lock() = cfg.tags.to_vec();
    }

    pub fn session_idle_timeout(&self) -> std::time::Duration {
        let minutes = self.session_idle_minutes.load(Ordering::Relaxed);
        let minutes = if minutes > 0 { minutes } else { DEFAULT_WEB_SESSION_IDLE_MINUTES };
        std::time::Duration::from_secs(minutes as u64 * 60)
    }

    pub fn session_lifetime(&self) -> std::time::Duration {
        let hours = self.session_max_hours.load(Ordering::Relaxed);
        let hours = if hours > 0 { hours } else { DEFAULT_WEB_SESSION_MAX_HOURS };
        std::time::Duration::from_secs(hours as u64 * 3600)
    }

    pub fn managed_network_auto_repair(&self) -> bool {
        self.auto_repair.load(Ordering::Relaxed)
    }

    pub fn tags(&self) -> Vec<String> {
        self.tags.lock().clone()
    }
}

/// What the file says: its revision (to notice a change between reading
/// and writing) and the config the daemon would load from it.
pub struct ConfigFile {
    pub data: Vec<u8>,
    pub revision: String,
    pub loaded: Config,
}

pub fn revision(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

pub fn read_config_file(path: &str) -> Result<ConfigFile> {
    let data = std::fs::read(path).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("open", path, &err)))?;
    let loaded = load_config_data(&data).map_err(|err| anyhow!("{path}: {err:#}"))?;
    Ok(ConfigFile { revision: revision(&data), data, loaded })
}

/// The value the daemon uses for `key` with `cfg` (defaults filled in).
pub fn effective(cfg: &Config, key: &str) -> GoValue {
    let list = |items: Vec<String>| GoValue::Array(items.into_iter().map(GoValue::from).collect());
    let int = GoValue::Int;
    let flag = GoValue::Bool;
    if let Some(name) = key.strip_prefix("experimental_features.") {
        return flag(cfg.experimental_feature_enabled(name));
    }
    if let Some(name) = key.strip_prefix("plugins_resource_limits.") {
        return members(&cfg.plugins_resource_limits).remove(name).and_then(|value| number(&value)).map(GoValue::Int).unwrap_or(GoValue::Nil);
    }
    match key {
        "web_bind" => GoValue::from(cfg.web_bind.as_str()),
        "web_port" => int(cfg.web_port),
        "web_tls" => flag(cfg.web_tls_enabled()),
        "web_ui_enabled" => flag(cfg.web_ui_enabled()),
        "web_auth_realms" => list(cfg.web_auth_realms()),
        "web_root_login" => flag(cfg.web_root_login_allowed()),
        "web_admin_groups" => list(cfg.web_admin_groups().to_vec()),
        "web_session_idle_minutes" => int(cfg.web_session_idle_minutes),
        "web_session_max_hours" => int(cfg.web_session_max_hours),
        "web_trusted_proxies" => list(cfg.web_trusted_proxies.to_vec()),
        "tags" => list(cfg.tags.to_vec()),
        "default_engine" => GoValue::from(cfg.default_engine.as_str()),
        "kernel_engine_order" => list(cfg.kernel_engine_order.to_vec()),
        "managed_network_auto_repair" => flag(cfg.managed_network_auto_repair_enabled()),
        "kernel_tc_flow_cache" => flag(cfg.kernel_tc_flow_cache_enabled()),
        "xdp_generic" => flag(cfg.xdp_generic_enabled()),
        "device_table" => flag(cfg.device_table),
        "kernel_ipv6_maps" => flag(cfg.kernel_ipv6_maps),
        "max_workers" => int(cfg.max_workers),
        "drain_timeout_hours" => int(cfg.drain_timeout_hours),
        "kernel_rules_map_limit" => int(cfg.kernel_rules_map_limit),
        "kernel_flows_map_limit" => int(cfg.kernel_flows_map_limit),
        "kernel_nat_ports_map_limit" => int(cfg.kernel_nat_map_limit),
        "kernel_nat_port_min" => int(cfg.kernel_nat_port_min),
        "kernel_nat_port_max" => int(cfg.kernel_nat_port_max),
        "kernel_tcp_established_idle_timeout_seconds" => int(cfg.kernel_tcp_established_idle_timeout_seconds),
        "plugins_enabled" => flag(cfg.plugins_enabled_setting.as_deref().copied().unwrap_or(edition::PLUGINS_DEFAULT)),
        "plugins_dataplane_enabled" => flag(cfg.plugins_dataplane_enabled()),
        "plugins_min_sandbox_level" => GoValue::from(cfg.plugin_minimum_sandbox_level().as_str()),
        "plugins_require_signed_packages" => flag(cfg.plugins_require_signed_packages()),
        "plugins_remote_install_enabled" => flag(cfg.plugins_remote_install_enabled),
        "plugins_max_installed" => int(cfg.plugins_max_installed),
        "plugins_max_staged" => int(cfg.plugins_max_staged),
        "plugins_storage_limit_mb" => int(cfg.plugins_storage_limit_mb),
        "plugins_repository_refresh_minutes" => int(cfg.plugins_repository_refresh_minutes),
        _ => GoValue::Nil,
    }
}

/// A whole number in a JSON value (decoded numbers are floats).
pub fn number(value: &GoValue) -> Option<i64> {
    let float = match value {
        GoValue::Int(n) => return Some(*n),
        GoValue::Uint(n) => return i64::try_from(*n).ok(),
        GoValue::Float(f) => *f,
        GoValue::Number(n) => n.as_str().parse::<f64>().ok()?,
        _ => return None,
    };
    (float.fract() == 0.0 && float.abs() < 9.0e15).then_some(float as i64)
}

/// `value` as the JSON object it is written as.
pub fn members<T: json::Marshal + ?Sized>(value: &T) -> BTreeMap<String, GoValue> {
    let mut out = GoValue::Nil;
    if let Ok(data) = json::marshal(value) {
        let _ = json::unmarshal(&data, &mut out);
    }
    out.as_object_mut().map(std::mem::take).unwrap_or_default()
}

/// Whether the file sets `key` itself (names match without case, as the
/// daemon reads them).
pub fn is_set(data: &[u8], key: &str) -> bool {
    let mut raw = GoValue::Nil;
    if json::unmarshal(data, &mut raw).is_err() {
        return false;
    }
    let lookup = |object: &GoValue, name: &str| object.as_object().and_then(|members| members.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.clone()));
    let (parent, child) = match key.split_once('.') {
        Some((parent, child)) => (parent, Some(child)),
        None => (key, None),
    };
    let Some(value) = lookup(&raw, parent).filter(|value| !matches!(value, GoValue::Nil)) else { return false };
    match child {
        None => true,
        Some(child) if parent == EXPERIMENTAL_PARENT => value
            .as_object()
            .is_some_and(|features| features.keys().any(|name| normalize_experimental_feature_name(name) == child)),
        Some(child) => lookup(&value, child).is_some_and(|value| !matches!(value, GoValue::Nil)),
    }
}

/// A value the page sent for `field`, checked and in the form the file
/// keeps; Nil asks for the default (the member goes).
pub fn checked_value(field: &Field, value: &GoValue) -> std::result::Result<GoValue, String> {
    if matches!(value, GoValue::Nil) {
        return Ok(GoValue::Nil);
    }
    match field.kind {
        Kind::Bool(_) => match value {
            GoValue::Bool(_) => Ok(value.clone()),
            _ => Err("must be true or false".into()),
        },
        Kind::Int { min, max, auto, .. } => {
            let number = number(value).ok_or("must be a whole number")?;
            if auto && number == 0 {
                return Ok(GoValue::Int(0));
            }
            if !(min..=max).contains(&number) {
                let low = if auto { format!("0 (automatic) or {min}") } else { min.to_string() };
                return Err(format!("must be between {low} and {max}"));
            }
            Ok(GoValue::Int(number))
        }
        Kind::Choice(choices, _) => {
            let text = value.as_str().ok_or("must be text")?.trim().to_ascii_lowercase();
            if !choices.contains(&text.as_str()) {
                return Err(format!("must be one of {}", choices.join(", ")));
            }
            Ok(GoValue::from(text.as_str()))
        }
        Kind::Address(_) => {
            let text = value.as_str().ok_or("must be text")?.trim();
            let bare = text.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')).unwrap_or(text);
            if bare.parse::<std::net::IpAddr>().is_err() {
                return Err("must be an IP address (0.0.0.0 or :: for every address of this host)".into());
            }
            Ok(GoValue::from(bare))
        }
        Kind::Words(_) | Kind::Networks => {
            let items = strings(value)?;
            for item in &items {
                if item.chars().count() > WORD_MAX_CHARS || item.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return Err(format!("{} is not a valid entry", veer_gocompat::fmt::quote(item)));
                }
                if field.kind == Kind::Networks && parse_trusted_proxy(item).is_err() {
                    return Err(format!("{} is no address or network", veer_gocompat::fmt::quote(item)));
                }
            }
            Ok(GoValue::Array(items.into_iter().map(GoValue::from).collect()))
        }
        Kind::Subset(choices, _) => {
            let items: Vec<String> = strings(value)?.into_iter().map(|item| item.to_ascii_lowercase()).collect();
            if items.is_empty() {
                return Err("needs at least one".into());
            }
            if let Some(unknown) = items.iter().find(|item| !choices.contains(&item.as_str())) {
                return Err(format!("{} is not one of {}", veer_gocompat::fmt::quote(unknown), choices.join(", ")));
            }
            Ok(GoValue::Array(items.into_iter().map(GoValue::from).collect()))
        }
    }
}

/// The distinct, trimmed, non-empty strings of a JSON list.
fn strings(value: &GoValue) -> std::result::Result<Vec<String>, String> {
    let list = value.as_array().ok_or("must be a list")?;
    if list.len() > LIST_MAX_ITEMS {
        return Err(format!("may hold at most {LIST_MAX_ITEMS} entries"));
    }
    let mut out: Vec<String> = Vec::with_capacity(list.len());
    for item in list {
        let text = item.as_str().ok_or("must be a list of text")?.trim().to_string();
        if !text.is_empty() && !out.contains(&text) {
            out.push(text);
        }
    }
    Ok(out)
}

/// A refused change: the HTTP status, a code the page explains and the
/// setting it is about.
#[derive(Debug)]
pub struct ChangeRefusal {
    pub status: u16,
    pub code: &'static str,
    pub field: String,
    pub message: String,
}

impl std::fmt::Display for ChangeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.field.is_empty() {
            return f.write_str(&self.message);
        }
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for ChangeRefusal {}

pub fn refuse_change(status: u16, code: &'static str, field: &str, message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(ChangeRefusal { status, code, field: field.to_string(), message: message.into() })
}

/// The file with `changes` made (Nil: back to the default), and the config
/// the daemon would load from it. Refuses unknown, locked and unusable
/// settings, values out of range and a result the daemon would not load.
pub fn plan_changes(path: &str, data: &[u8], changes: &[(String, GoValue)]) -> Result<(Vec<u8>, Config)> {
    if changes.is_empty() {
        return Err(refuse_change(400, "no_change", "", "nothing to change"));
    }
    let mut doc = ConfigDocument::parse(path, data.to_vec())?;
    for (key, value) in changes {
        let Some(field) = find_field(key) else {
            return Err(refuse_change(400, "unknown_field", key, "is not a setting the panel changes"));
        };
        if field.locked {
            return Err(refuse_change(403, "locked", key, "can be changed only in the configuration on the host"));
        }
        if !field.available {
            return Err(refuse_change(409, "unavailable", key, "this build of Veer has no use for it"));
        }
        let value = checked_value(&field, value).map_err(|why| refuse_change(422, "invalid_value", key, why))?;
        doc = match key.split_once('.') {
            None => set_member(doc, key, &value)?,
            Some((parent, child)) => set_nested(doc, parent, child, &value)?,
        };
    }
    let loaded = load_config_data(&doc.data).map_err(|err| refuse_change(422, "invalid_config", "", format!("{err:#}")))?;
    Ok((doc.data, loaded))
}

fn set_member(doc: ConfigDocument, key: &str, value: &GoValue) -> Result<ConfigDocument> {
    if matches!(value, GoValue::Nil) {
        return doc.without(key);
    }
    let raw = json::marshal(value).map_err(|err| anyhow!("{err}"))?;
    doc.with(key, &raw)
}

/// `parent.child` set inside the object member `parent`, which keeps its
/// other members and their formatting.
fn set_nested(doc: ConfigDocument, parent: &str, child: &str, value: &GoValue) -> Result<ConfigDocument> {
    let existing = doc.member(parent)?.map(|member| member.raw.clone()).filter(|raw| raw.as_slice() != b"null");
    let Some(raw) = existing else {
        if matches!(value, GoValue::Nil) {
            return Ok(doc);
        }
        let object = GoValue::Object(BTreeMap::from([(child.to_string(), value.clone())]));
        return doc.with(parent, &json::marshal(&object).map_err(|err| anyhow!("{err}"))?);
    };
    let mut inner = ConfigDocument::parse(&format!("{}: {parent}", doc.path), raw)?;
    // An experimental feature may be written in other spellings
    // (Kernel-TC-Diag); they all go, so the one written here counts.
    if parent == EXPERIMENTAL_PARENT {
        let spellings: Vec<String> = inner.members.iter().map(|member| member.key.clone()).filter(|key| normalize_experimental_feature_name(key) == child).collect();
        for key in spellings {
            inner = inner.without(&key)?;
        }
    }
    inner = set_member(inner, child, value)?;
    doc.with(parent, &inner.data)
}

#[cfg(test)]
mod tests;
