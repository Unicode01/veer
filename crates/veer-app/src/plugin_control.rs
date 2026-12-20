//! Port of internal/app/plugin_control.go: a plugin's control section as the
//! catalog resolves it (the control digest, a legacy `control.main` script
//! read beneath the plugin root and its hash) and the grant checks the host
//! makes on it (permissions, resource/action/event access, stability,
//! `net_access` and `namespace_access` patterns).

use std::net::IpAddr;

use anyhow::{anyhow, Result};
use veer_gocompat::json;
use veer_gocompat::strings::to_lower;

use crate::config::go_trim_space;
use crate::model::{Config, LoadedPlugin, PluginControl, PluginNetAccess};
use crate::plugin_control_runtime::pending::{filepath_abs, filepath_eval_symlinks, filepath_join};
use crate::plugin_control_runtime::{PLUGIN_CONTROL_KV_RESOURCE_ID, PLUGIN_CONTROL_SECRET_RESOURCE_ID};
use crate::plugin_native_manifest::{plugin_uses_native_control, resolve_plugin_native_control};
use crate::plugin_paths::{path_within_root, plugin_path_escapes_root, read_plugin_rooted_regular_file};
use crate::plugin_runtime::{
    PLUGIN_CONTROL_MAX_SIZE, PLUGIN_STABILITY_DEPRECATED, PLUGIN_STABILITY_LAB, PLUGIN_STABILITY_PREVIEW, PLUGIN_STABILITY_STABLE,
};

/// Go `resolvePluginControl`: the control source resolved, then its digest.
pub fn resolve_plugin_control(plugin: &mut LoadedPlugin) -> Result<()> {
    let result = resolve_plugin_control_source(plugin);
    if result.is_ok() {
        if let Some(control) = plugin.control() {
            plugin.control_digest = plugin_control_digest(control);
        }
    }
    result
}

/// Go `pluginControlDigest`: the sha256 of the control section's JSON
/// (part of the control VM key; empty when it does not encode).
pub fn plugin_control_digest(control: &PluginControl) -> String {
    match json::marshal(control) {
        Ok(data) => crate::plugin_object::sha256_hex(&data),
        Err(_) => String::new(),
    }
}

/// Go `resolvePluginControlSource`: a native library build, or a legacy
/// `control.main` script read beneath the plugin root, hashed and checked
/// against `control.sha256`.
pub fn resolve_plugin_control_source(plugin: &mut LoadedPlugin) -> Result<()> {
    if plugin_uses_native_control(plugin) {
        return resolve_plugin_native_control(plugin);
    }
    let main = match plugin.control() {
        Some(control) if !control.main.is_empty() => control.main.clone(),
        _ => return Ok(()),
    };
    let data = match read_plugin_rooted_regular_file(&plugin.root_dir, &main, PLUGIN_CONTROL_MAX_SIZE) {
        Ok((data, _)) => data,
        Err(err) if plugin_path_escapes_root(&err) => return Err(anyhow!("control.main escapes plugin root")),
        Err(err) => return Err(anyhow!("control.main: {err:#}")),
    };
    let main_path = filepath_join(&plugin.root_dir, &main);
    let clean_root = filepath_abs(&plugin.root_dir).map_err(|err| anyhow!("resolve plugin root: {err:#}"))?;
    let real_root = filepath_eval_symlinks(&clean_root).map_err(|err| anyhow!("resolve plugin root: {err:#}"))?;
    let clean_main = filepath_abs(&main_path).map_err(|err| anyhow!("resolve control.main: {err:#}"))?;
    if !path_within_root(&clean_root, &clean_main) {
        return Err(anyhow!("control.main escapes plugin root"));
    }
    let real_main = filepath_eval_symlinks(&clean_main).map_err(|err| anyhow!("control.main: {err:#}"))?;
    if !path_within_root(&real_root, &real_main) {
        return Err(anyhow!("control.main escapes plugin root"));
    }
    let got = crate::plugin_object::sha256_hex(&data);
    let required = plugin_control_sha256_required(plugin);
    let control = plugin.plugin_manifest__control.as_deref_mut().expect("checked above");
    control.resolved_sha256 = got.clone();
    if required && control.sha256.is_empty() {
        return Err(anyhow!("control.sha256 is required for stable and preview plugins"));
    }
    if !control.sha256.is_empty() && control.sha256 != got {
        return Err(anyhow!("control.sha256 mismatch"));
    }
    plugin.control_main_path = real_main;
    Ok(())
}

/// Go `pluginControlSHA256Required`.
pub fn plugin_control_sha256_required(plugin: &LoadedPlugin) -> bool {
    if plugin.builtin {
        return false;
    }
    matches!(go_trim_space(&to_lower(&plugin.plugin_manifest__stability)), PLUGIN_STABILITY_STABLE | PLUGIN_STABILITY_PREVIEW)
}

/// Go `pluginControlHasPermission`.
pub fn plugin_control_has_permission(plugin: &LoadedPlugin, permission: &str) -> bool {
    plugin.control().is_some_and(|control| control.permissions.iter().any(|value| value == permission))
}

/// Go `pluginControlHasResourceAccess`.
pub fn plugin_control_has_resource_access(plugin: &LoadedPlugin, target_plugin_id: &str, resource_id: &str, method: &str) -> bool {
    plugin.control().is_some_and(|control| {
        control.resource_access.iter().any(|access| {
            access.plugin == target_plugin_id && access.resource == resource_id && access.methods.iter().any(|value| value == method)
        })
    })
}

/// Go `pluginControlHasActionAccess`.
pub fn plugin_control_has_action_access(plugin: &LoadedPlugin, target_plugin_id: &str, action_id: &str) -> bool {
    plugin.control().is_some_and(|control| {
        control.action_access.iter().any(|access| access.plugin == target_plugin_id && access.actions.iter().any(|value| value == action_id))
    })
}

/// Go `pluginControlHasEventAccess`.
pub fn plugin_control_has_event_access(plugin: &LoadedPlugin, source_plugin_id: &str, topic: &str) -> bool {
    if !plugin_control_has_permission(plugin, "plugin.event") {
        return false;
    }
    plugin.control().is_some_and(|control| {
        control.event_access.iter().any(|access| {
            access.plugin == source_plugin_id && access.topic_prefixes.iter().any(|prefix| pending::plugin_event_topic_within_prefix(topic, prefix))
        })
    })
}

fn normalized_stability(plugin: &LoadedPlugin) -> String {
    let stability = go_trim_space(&to_lower(&plugin.plugin_manifest__stability)).to_string();
    if stability.is_empty() {
        PLUGIN_STABILITY_LAB.to_string()
    } else {
        stability
    }
}

/// Go `pluginControlStabilityAllowed`.
pub fn plugin_control_stability_allowed(plugin: &LoadedPlugin, _cfg: Option<&Config>) -> (bool, String) {
    match normalized_stability(plugin).as_str() {
        PLUGIN_STABILITY_STABLE | PLUGIN_STABILITY_PREVIEW | PLUGIN_STABILITY_LAB => (true, String::new()),
        PLUGIN_STABILITY_DEPRECATED => (false, "plugin stability is deprecated; control execution is disabled".to_string()),
        _ => (false, "plugin stability is unknown; control execution is disabled".to_string()),
    }
}

/// Go `pluginControlRegistrationAllowed`.
pub fn plugin_control_registration_allowed(plugin: &LoadedPlugin) -> (bool, String) {
    match normalized_stability(plugin).as_str() {
        PLUGIN_STABILITY_STABLE | PLUGIN_STABILITY_PREVIEW | PLUGIN_STABILITY_LAB => (true, String::new()),
        PLUGIN_STABILITY_DEPRECATED => (false, "plugin stability is deprecated; control registration is disabled".to_string()),
        _ => (false, "plugin stability is unknown; control registration is disabled".to_string()),
    }
}

/// Go `pluginControlReservedResourceID`.
pub fn plugin_control_reserved_resource_id(resource_id: &str) -> bool {
    resource_id == PLUGIN_CONTROL_KV_RESOURCE_ID || resource_id == PLUGIN_CONTROL_SECRET_RESOURCE_ID
}

/// Go `pluginControlHasNetAccess`.
pub fn plugin_control_has_net_access(plugin: &LoadedPlugin, operation: &str, interface_name: &str) -> bool {
    plugin.control().is_some_and(|control| {
        control.net_access.iter().any(|access| plugin_net_access_has_operation(access, operation) && plugin_net_access_matches_interface(access, interface_name))
    })
}

/// Go `pluginControlNetEndpointPolicy`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlNetEndpointPolicy {
    pub authorized: bool,
    pub any_ip: bool,
    pub prefixes: Vec<veer_sys::goip::IpNet>,
}

impl PluginControlNetEndpointPolicy {
    /// Whether no address is outside it: declared without `remote_cidrs`,
    /// or with all of IPv4 and all of IPv6.
    pub fn allows_any_ip(&self) -> bool {
        let all = |bits: i32| self.prefixes.iter().any(|prefix| prefix.prefix_len == 0 && prefix.bits() == bits);
        self.authorized && (self.any_ip || (all(32) && all(128)))
    }

    /// Go `AllowsIP`.
    pub fn allows_ip(&self, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip else { return false };
        if !self.authorized {
            return false;
        }
        if self.any_ip {
            return true;
        }
        let address = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            IpAddr::V4(_) => ip,
        };
        self.prefixes.iter().any(|prefix| prefix.contains(&address))
    }
}

/// Go `pluginControlNetEndpointPolicyFor`: the endpoints `net_access` grants
/// for `operation` on `interface_name` to `host`/`port`, and whether `ip`
/// (when given) is inside them. Like Go, the policy is returned with the
/// error too.
pub fn plugin_control_net_endpoint_policy_for(
    plugin: &LoadedPlugin,
    operation: &str,
    interface_name: &str,
    host: &str,
    ip: Option<IpAddr>,
    port: i64,
) -> (PluginControlNetEndpointPolicy, Result<()>) {
    let mut policy = PluginControlNetEndpointPolicy::default();
    let Some(control) = plugin.control() else {
        return (policy, Err(anyhow!("network access {operation} on interface {interface_name} is not declared")));
    };
    let host = to_lower(go_trim_space(host).strip_suffix('.').unwrap_or(go_trim_space(host)));
    for access in control.net_access.iter() {
        if !plugin_net_access_has_operation(access, operation) || !plugin_net_access_matches_interface(access, interface_name) {
            continue;
        }
        if !plugin_net_access_matches_remote_host(access, &host) || !plugin_net_access_matches_remote_port(access, port) {
            continue;
        }
        policy.authorized = true;
        if access.remote_cidrs.is_empty() {
            policy.any_ip = true;
            policy.prefixes.clear();
            break;
        }
        for value in access.remote_cidrs.iter() {
            if let Ok((_, prefix)) = veer_sys::goip::parse_cidr(value) {
                policy.prefixes.push(prefix);
            }
        }
    }
    if !policy.authorized {
        let err = anyhow!("network endpoint access {operation} on interface {interface_name} for {} is not declared", plugin_control_net_endpoint_label(&host, ip, port));
        return (policy, Err(err));
    }
    if ip.is_some() && !policy.allows_ip(ip) {
        let err = anyhow!(
            "network endpoint access {operation} on interface {interface_name} for {} is outside remote_cidrs",
            plugin_control_net_endpoint_label(&host, ip, port)
        );
        return (policy, Err(err));
    }
    (policy, Ok(()))
}

/// [`plugin_control_net_endpoint_policy_for`] where only its error counts.
pub fn plugin_control_net_endpoint_authorized(plugin: &LoadedPlugin, operation: &str, interface_name: &str, host: &str, ip: Option<IpAddr>, port: i64) -> Result<()> {
    plugin_control_net_endpoint_policy_for(plugin, operation, interface_name, host, ip, port).1
}

/// Go `pluginNetAccessMatchesInterface`.
pub fn plugin_net_access_matches_interface(access: &PluginNetAccess, interface_name: &str) -> bool {
    access.interfaces.iter().any(|pattern| plugin_interface_pattern_matches(pattern, interface_name))
}

/// Go `pluginNetAccessMatchesRemoteHost`.
pub fn plugin_net_access_matches_remote_host(access: &PluginNetAccess, host: &str) -> bool {
    if access.remote_hosts.is_empty() {
        return true;
    }
    if host.is_empty() {
        return false;
    }
    access.remote_hosts.iter().any(|pattern| {
        if pattern == "*" || pattern == host {
            return true;
        }
        match pattern.strip_prefix('*') {
            Some(suffix) if pattern.starts_with("*.") => host.len() > suffix.len() && host.ends_with(suffix),
            _ => false,
        }
    })
}

/// Go `pluginNetAccessMatchesRemotePort`.
pub fn plugin_net_access_matches_remote_port(access: &PluginNetAccess, port: i64) -> bool {
    access.remote_ports.is_empty() || access.remote_ports.iter().any(|allowed| *allowed == port)
}

/// Go `pluginControlNetEndpointLabel`.
pub fn plugin_control_net_endpoint_label(host: &str, ip: Option<IpAddr>, port: i64) -> String {
    let mut value = host.to_string();
    if let Some(ip) = ip {
        value = veer_sys::goip::ip_string(&ip);
    }
    if value.is_empty() {
        value = "<unspecified>".to_string();
    }
    if port > 0 {
        // net.JoinHostPort
        if value.contains(':') {
            return format!("[{value}]:{port}");
        }
        return format!("{value}:{port}");
    }
    value
}

/// Go `pluginControlHasAnyNetAccess`.
pub fn plugin_control_has_any_net_access(plugin: &LoadedPlugin, operation: &str) -> bool {
    plugin.control().is_some_and(|control| control.net_access.iter().any(|access| plugin_net_access_has_operation(access, operation) && !access.interfaces.is_empty()))
}

/// Go `pluginControlHasNamespaceAccess`.
pub fn plugin_control_has_namespace_access(plugin: &LoadedPlugin, namespace: &str) -> bool {
    let namespace = normalize_plugin_control_namespace(namespace);
    plugin.control().is_some_and(|control| control.namespace_access.iter().any(|pattern| plugin_interface_pattern_matches(pattern, &namespace)))
}

/// Go `normalizePluginControlNamespace`: lower-cased, `host` when empty.
pub fn normalize_plugin_control_namespace(namespace: &str) -> String {
    let namespace = go_trim_space(&to_lower(namespace)).to_string();
    if namespace.is_empty() {
        return "host".to_string();
    }
    namespace
}

/// Go `pluginNetAccessHasOperation`.
pub fn plugin_net_access_has_operation(access: &PluginNetAccess, operation: &str) -> bool {
    access.operations.iter().any(|value| value == operation)
}

/// Go `pluginInterfacePatternMatches`: `*` wildcards, anchored at both
/// ends unless the pattern starts or ends with one.
pub fn plugin_interface_pattern_matches(pattern: &str, interface_name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if !pattern.contains('*') {
        return pattern == interface_name;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut pos = 0usize;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        let Some(idx) = interface_name[pos..].find(part) else { return false };
        if i == 0 && !pattern.starts_with('*') && idx != 0 {
            return false;
        }
        pos += idx + part.len();
    }
    if !pattern.ends_with('*') {
        if let Some(last) = parts.iter().rev().find(|part| !part.is_empty()) {
            if !interface_name.ends_with(last) {
                return false;
            }
        }
    }
    true
}

/// Items of other groups' Go files the grant checks call.
pub mod pending {
    pub use crate::plugin_control_events::plugin_event_topic_within_prefix;
}
