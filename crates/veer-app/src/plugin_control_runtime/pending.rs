//! Items of other groups' Go files that the control runtime calls. Each is
//! marked with its owner. "faithful" items are copies of the Go code the
//! runtime needs to run handlers at all (the upgrade gate, handler health,
//! plugin logs, the surface checks, the resource data helpers); the owner
//! replaces each with a `pub use` of its real item. "stub" items panic with
//! `RIIR-NEEDS` where the owner's code is needed; "faithful when empty"
//! items reproduce Go for the case with nothing to do (no subscriptions,
//! no secret fields, no migration rows) and panic otherwise.
//!
//! The host methods whose bodies are other groups' are at the end: each
//! runs its Go gate (phase and permission checks) and then panics with the
//! owner's `RIIR-NEEDS`, so the method table is complete and the capability
//! probe sees every gate.

#![allow(unused_variables)]

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::{self, GoValue};
use veer_gocompat::log;
use veer_store::{Db, PluginRecord, RuleStore};

use super::host::{object_field, optional_string_object_field, throwf, HostResult, PluginControlHost, GO_NIL_DEREFERENCE};
use super::vm::{PluginControlRequest, PluginControlResult};
use super::{
    PluginControlControllers, PluginControlEvent, PluginControlManager, PluginControlUpgradeEvent, PluginControlVM, PluginControlWorkerKey,
    PluginRuntimeDataApplier, PLUGIN_CONTROL_EXECUTION_LOCK_TIMEOUT, PLUGIN_CONTROL_MAX_LOG_MESSAGE_BYTES, PLUGIN_CONTROL_SECRET_RESOURCE_ID,
};
use crate::config::go_trim_space;
use crate::gosync::{Condvar, Mutex};
use crate::model::{
    Config, LoadedPlugin, PluginAction, PluginCatalog, PluginControl, PluginHostFeatureStatus, PluginLogEntry, PluginResource,
    PluginResourceRecord, PluginRuntimeState, PluginRuntimeSurface,
};
use crate::plugin_manifest::pending::{
    plugin_control_has_permission, plugin_token_matches, PLUGIN_RESOURCE_DEFAULT_MAX_RECORDS, PLUGIN_RESOURCE_DEFAULT_MAX_RECORD_BYTES,
    PLUGIN_RUNTIME_MODE_CONTROL, PLUGIN_RUNTIME_MODE_DISABLED, PLUGIN_RUNTIME_MODE_ERROR, PLUGIN_STABILITY_DEPRECATED, PLUGIN_STABILITY_LAB,
    PLUGIN_STABILITY_PREVIEW, PLUGIN_STABILITY_STABLE, PLUGIN_STATUS_ACTIVE, PLUGIN_STATUS_ERROR, PLUGIN_TOKEN_PATTERN,
};

// ======== 3c-10: plugin_dataplane.go (faithful) ========

/// Go `pluginRuntimeSnapshot` (RIIR-NEEDS(3c-10), faithful; the Linux
/// kernel runtime still has an empty placeholder of the same name).
#[derive(Debug, Clone, Default)]
pub struct PluginRuntimeSnapshot {
    pub plugins: Option<BTreeMap<String, PluginRuntimeState>>,
    pub surfaces: Option<BTreeMap<String, PluginRuntimeSurface>>,
}

impl PluginRuntimeSnapshot {
    /// Go `stateFor`.
    pub fn state_for(&self, id: &str) -> Option<PluginRuntimeState> {
        self.plugins.as_ref()?.get(id).cloned()
    }
}

/// Go `applyPluginRuntimeSnapshot` (RIIR-NEEDS(3c-10), faithful for
/// surfaces and states).
pub fn apply_plugin_runtime_snapshot(catalog: &mut PluginCatalog, snapshot: &PluginRuntimeSnapshot) {
    if let Some(surfaces) = snapshot.surfaces.as_ref().filter(|surfaces| !surfaces.is_empty()) {
        for plugin in catalog.plugins.iter_mut() {
            if let Some(surface) = surfaces.get(plugin.id()) {
                apply_plugin_runtime_surface(plugin, surface);
            }
        }
    }
    for plugin in catalog.plugins.iter_mut() {
        if let Some(state) = snapshot.state_for(plugin.id()) {
            plugin.runtime = state;
        }
    }
}

/// Go `pluginRuntimeErrorState` (RIIR-NEEDS(3c-10), faithful).
pub fn plugin_runtime_error_state(message: &str) -> PluginRuntimeState {
    PluginRuntimeState {
        mode: PLUGIN_RUNTIME_MODE_ERROR.to_string(),
        reason: "plugin runtime failed".to_string(),
        error: message.to_string(),
        ..Default::default()
    }
}

/// Go `disabledPluginRuntimeState` (plugin_runtime.go, RIIR-NEEDS(3c-3), faithful).
pub fn disabled_plugin_runtime_state() -> PluginRuntimeState {
    PluginRuntimeState { mode: PLUGIN_RUNTIME_MODE_DISABLED.to_string(), reason: "plugin disabled".to_string(), ..Default::default() }
}

/// Go `applyPluginRuntimeSurface` (RIIR-NEEDS(3c-10)): the surface copied
/// in, then `finalizePluginRuntimeSurface`, faithful for the checks this
/// crate already has and for surfaces without services, event or ring
/// subscriptions or UI access (the other checks are 3c-3's, 3c-5's and
/// 3c-10's).
pub fn apply_plugin_runtime_surface(plugin: &mut LoadedPlugin, surface: &PluginRuntimeSurface) {
    if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE {
        return;
    }
    plugin.capabilities = surface.capabilities.to_vec().into();
    plugin.virtual_interfaces = surface.virtual_interfaces.to_vec().into();
    plugin.objects = surface.objects.to_vec().into();
    plugin.hooks = surface.hooks.to_vec().into();
    plugin.resources = surface.resources.to_vec().into();
    plugin.actions = surface.actions.to_vec().into();
    plugin.services = surface.services.to_vec().into();
    plugin.event_subscriptions = surface.event_subscriptions.to_vec().into();
    plugin.ring_subscriptions = surface.ring_subscriptions.to_vec().into();
    plugin.ui = surface.ui.clone();
    finalize_plugin_runtime_surface(plugin);
}

fn finalize_plugin_runtime_surface(plugin: &mut LoadedPlugin) {
    if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE {
        return;
    }
    if plugin.resource_limits.objects_per_plugin == 0 {
        plugin.resource_limits = crate::plugin_resource_limits::plugin_resource_limits_from_config(None);
    }
    let checks: [fn(&mut LoadedPlugin) -> Result<()>; 9] = [
        validate_plugin_surface_definition_limits,
        |p| if p.services.is_empty() { Ok(()) } else { todo!("RIIR-NEEDS(3c-3): validate_plugin_services") },
        |p| if p.event_subscriptions.is_empty() { Ok(()) } else { todo!("RIIR-NEEDS(3c-5): validate_plugin_event_subscriptions") },
        |p| if p.ring_subscriptions.is_empty() { Ok(()) } else { todo!("RIIR-NEEDS(3c-5): validate_plugin_ring_subscriptions") },
        |p| if p.ui.is_none() { Ok(()) } else { todo!("RIIR-NEEDS(3c-10): validate_plugin_ui_access") },
        crate::plugin_object::resolve_plugin_objects,
        |p| if p.objects.is_empty() { Ok(()) } else { todo!("RIIR-NEEDS(3c-10): validate_plugin_aggregate_object_limits") },
        |p| crate::plugin_object::validate_plugin_hook_program_refs(p),
        crate::plugin_assets::resolve_plugin_assets,
    ];
    for check in checks {
        if let Err(err) = check(plugin) {
            plugin.status = PLUGIN_STATUS_ERROR.to_string();
            plugin.runtime = crate::plugin_compatibility::invalid_plugin_runtime_state();
            plugin.error = format!("{err:#}");
            plugin.static_dir.clear();
            plugin.asset_base_path.clear();
            return;
        }
    }
}

/// Go `validatePluginSurfaceDefinitionLimits` (plugin_resource_limits.go, faithful).
fn validate_plugin_surface_definition_limits(plugin: &mut LoadedPlugin) -> Result<()> {
    let limits = &plugin.resource_limits;
    let checks = [
        ("objects", plugin.objects.len() as i64, limits.objects_per_plugin),
        ("capabilities", plugin.capabilities.len() as i64, limits.capabilities_per_plugin),
        ("hooks", plugin.hooks.len() as i64, limits.hooks_per_plugin),
        ("resources", plugin.resources.len() as i64, limits.resources_per_plugin),
        ("actions", plugin.actions.len() as i64, limits.actions_per_plugin),
        ("services", plugin.services.len() as i64, limits.services_per_plugin),
        ("virtual interfaces", plugin.virtual_interfaces.len() as i64, limits.virtual_ifaces_per_plugin),
    ];
    for (name, value, limit) in checks {
        if value > limit {
            return Err(anyhow!("plugin resource budget: {name} = {value} exceeds limit {limit}"));
        }
    }
    Ok(())
}

/// Go `clonePluginRuntimeSurfaces` (plugin_control_lifecycle.go, faithful:
/// nil for an empty map).
pub fn clone_plugin_runtime_surfaces(values: Option<&BTreeMap<String, PluginRuntimeSurface>>) -> Option<BTreeMap<String, PluginRuntimeSurface>> {
    match values {
        Some(values) if !values.is_empty() => Some(values.clone()),
        _ => None,
    }
}

/// Go `preservePreviousPluginControlRuntime` (RIIR-NEEDS(3c-3), faithful).
pub fn preserve_previous_plugin_control_runtime(
    plugin_id: &str,
    previous_plugins: Option<&BTreeMap<String, LoadedPlugin>>,
    previous_surfaces: Option<&BTreeMap<String, PluginRuntimeSurface>>,
    registered: &mut BTreeMap<String, LoadedPlugin>,
    surfaces: &mut BTreeMap<String, PluginRuntimeSurface>,
) -> bool {
    let Some(previous) = previous_plugins.and_then(|plugins| plugins.get(plugin_id)) else { return false };
    registered.insert(plugin_id.to_string(), previous.clone());
    if let Some(surface) = previous_surfaces.and_then(|surfaces| surfaces.get(plugin_id)) {
        surfaces.insert(plugin_id.to_string(), surface.clone());
        return true;
    }
    surfaces.insert(
        plugin_id.to_string(),
        PluginRuntimeSurface {
            capabilities: previous.capabilities.to_vec().into(),
            virtual_interfaces: previous.virtual_interfaces.to_vec().into(),
            objects: previous.objects.to_vec().into(),
            hooks: previous.hooks.to_vec().into(),
            resources: previous.resources.to_vec().into(),
            actions: previous.actions.to_vec().into(),
            services: previous.services.to_vec().into(),
            event_subscriptions: previous.event_subscriptions.to_vec().into(),
            ring_subscriptions: previous.ring_subscriptions.to_vec().into(),
            ui: previous.ui.clone(),
        },
    );
    true
}

/// Go `preservedPluginControlRuntimeState` (RIIR-NEEDS(3c-3), faithful).
pub fn preserved_plugin_control_runtime_state(reason: &str, err: Option<&anyhow::Error>) -> PluginRuntimeState {
    PluginRuntimeState {
        mode: PLUGIN_RUNTIME_MODE_CONTROL.to_string(),
        reason: reason.to_string(),
        error: err.map(|err| format!("{err:#}")).unwrap_or_default(),
        ..Default::default()
    }
}

// ======== 3c-3: plugin_runtime_update.go ========

/// Go `errPluginRuntimeTargetNotLoaded` (RIIR-NEEDS(3c-3)): the Linux
/// kernel runtime's copy, so `errors.Is` matches across both.
#[cfg(target_os = "linux")]
pub use crate::kernel_runtime_chain_linux::pending::{err_plugin_runtime_target_not_loaded as linux_err_not_loaded, PluginRuntimeTargetNotLoaded};

/// Go `errPluginRuntimeTargetNotLoaded` (RIIR-NEEDS(3c-3), faithful).
#[cfg(not(target_os = "linux"))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PluginRuntimeTargetNotLoaded;

#[cfg(not(target_os = "linux"))]
impl std::fmt::Display for PluginRuntimeTargetNotLoaded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("plugin runtime target is not loaded")
    }
}

#[cfg(not(target_os = "linux"))]
impl std::error::Error for PluginRuntimeTargetNotLoaded {}

/// `errPluginRuntimeTargetNotLoaded` as an error.
pub fn err_plugin_runtime_target_not_loaded() -> anyhow::Error {
    anyhow::Error::new(PluginRuntimeTargetNotLoaded)
}

/// `errors.Is(err, errPluginRuntimeTargetNotLoaded)`.
pub fn is_plugin_runtime_target_not_loaded(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        e.downcast_ref::<PluginRuntimeTargetNotLoaded>().is_some()
            || e.downcast_ref::<super::GoWrapError>().is_some_and(|w| w.sentinel == super::GoSentinel::TargetNotLoaded)
    })
}

/// Go `loadPluginResourceRecordsWithSecretStore` (RIIR-NEEDS(3c-3), faithful
/// for resources without secret fields).
pub fn load_plugin_resource_records_with_secret_store(rt: &PluginControlManager, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<Vec<PluginResourceRecord>> {
    let db = rt.db.as_ref().ok_or_else(|| anyhow!("plugin resource store is unavailable"))?;
    let records = veer_store::get_plugin_records(db, plugin.id(), &resource.id)?;
    if !resource.secret_fields.is_empty() {
        todo!("RIIR-NEEDS(3c-11): decrypt secret fields of runtime_apply records")
    }
    Ok(records
        .into_iter()
        .map(|record| PluginResourceRecord {
            key: record.record_key,
            data: json::RawJson::new(record.data_json.into_bytes()),
            enabled: record.enabled,
            revision: record.revision,
            updated_at: record.updated_at,
        })
        .collect())
}

/// Go `markPluginRuntimeError` (RIIR-NEEDS(3c-3), faithful).
pub fn mark_plugin_runtime_error(db: &dyn RuleStore, plugin_id: &str, target_type: &str, target_id: &str, err: &anyhow::Error) -> Result<()> {
    veer_store::mark_plugin_runtime_error(db, plugin_id, target_type, target_id, &format!("{err:#}"))
}

/// Go `markPluginRuntimeAppliedToCurrentRevision` (RIIR-NEEDS(3c-3), faithful).
pub fn mark_plugin_runtime_applied_to_current_revision(db: &dyn RuleStore, plugin_id: &str, target_type: &str, target_id: &str) -> Result<()> {
    match veer_store::plugin_runtime_status_or_nil(db, plugin_id, target_type, target_id)? {
        None => veer_store::upsert_plugin_runtime_status(
            db,
            veer_store::PluginRuntimeStatus {
                plugin_id: plugin_id.to_string(),
                target_type: target_type.to_string(),
                target_id: target_id.to_string(),
                status: "applied".to_string(),
                applied_revision: 0,
                ..Default::default()
            },
        ),
        Some(status) => veer_store::mark_plugin_runtime_applied(db, plugin_id, target_type, target_id, status.revision),
    }
}

/// Go `pluginResourceMutationStatus` (RIIR-NEEDS(3c-3), faithful).
fn plugin_resource_mutation_status(resource: &PluginResource) -> &'static str {
    match resource.runtime_update.as_str() {
        "manual" | "plugin_reconcile" | "runtime_apply" => "pending",
        _ => "stored",
    }
}

/// Go `markPluginResourceMutation` (RIIR-NEEDS(3c-3), faithful).
pub fn mark_plugin_resource_mutation(db: &dyn RuleStore, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<()> {
    veer_store::upsert_plugin_runtime_status(
        db,
        veer_store::PluginRuntimeStatus {
            plugin_id: plugin.id().to_string(),
            target_type: "resource".to_string(),
            target_id: resource.id.clone(),
            status: plugin_resource_mutation_status(resource).to_string(),
            last_error: String::new(),
            ..Default::default()
        },
    )
}

/// Go `applyPluginResourceDataWithAppliers` (RIIR-NEEDS(3c-3), faithful).
pub fn apply_plugin_resource_data_with_appliers(
    appliers: &[Arc<dyn PluginRuntimeDataApplier>],
    plugin: &LoadedPlugin,
    resource: &PluginResource,
    records: &[PluginResourceRecord],
) -> Result<()> {
    let mut not_loaded: Option<anyhow::Error> = None;
    for applier in appliers {
        match applier.apply_plugin_resource_data(plugin, resource, records) {
            Ok(()) => return Ok(()),
            Err(err) if is_plugin_runtime_target_not_loaded(&err) => not_loaded = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(not_loaded.unwrap_or_else(|| anyhow!("plugin runtime data applier is unavailable")))
}

/// Go `applyPluginActionWithAppliers` (RIIR-NEEDS(3c-3), faithful).
pub fn apply_plugin_action_with_appliers(appliers: &[Arc<dyn PluginRuntimeDataApplier>], plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()> {
    let mut not_loaded: Option<anyhow::Error> = None;
    for applier in appliers {
        match applier.apply_plugin_action(plugin, action, payload) {
            Ok(()) => return Ok(()),
            Err(err) if is_plugin_runtime_target_not_loaded(&err) => not_loaded = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(not_loaded.unwrap_or_else(|| anyhow!("plugin runtime data applier is unavailable")))
}

// ======== 3c-3: plugin_control.go (faithful) ========

fn normalized_stability(plugin: &LoadedPlugin) -> String {
    let stability = go_trim_space(&veer_gocompat::strings::to_lower(&plugin.plugin_manifest__stability)).to_string();
    if stability.is_empty() {
        PLUGIN_STABILITY_LAB.to_string()
    } else {
        stability
    }
}

/// Go `pluginControlStabilityAllowed` (RIIR-NEEDS(3c-3), faithful).
pub fn plugin_control_stability_allowed(plugin: &LoadedPlugin, _cfg: Option<&Config>) -> (bool, String) {
    match normalized_stability(plugin).as_str() {
        PLUGIN_STABILITY_STABLE | PLUGIN_STABILITY_PREVIEW | PLUGIN_STABILITY_LAB => (true, String::new()),
        PLUGIN_STABILITY_DEPRECATED => (false, "plugin stability is deprecated; control execution is disabled".to_string()),
        _ => (false, "plugin stability is unknown; control execution is disabled".to_string()),
    }
}

/// Go `pluginControlRegistrationAllowed` (RIIR-NEEDS(3c-3), faithful).
pub fn plugin_control_registration_allowed(plugin: &LoadedPlugin) -> (bool, String) {
    match normalized_stability(plugin).as_str() {
        PLUGIN_STABILITY_STABLE | PLUGIN_STABILITY_PREVIEW | PLUGIN_STABILITY_LAB => (true, String::new()),
        PLUGIN_STABILITY_DEPRECATED => (false, "plugin stability is deprecated; control registration is disabled".to_string()),
        _ => (false, "plugin stability is unknown; control registration is disabled".to_string()),
    }
}

/// Go `pluginControlHasResourceAccess` (RIIR-NEEDS(3c-3), faithful).
pub fn plugin_control_has_resource_access(plugin: &LoadedPlugin, target_plugin_id: &str, resource_id: &str, method: &str) -> bool {
    plugin.control().is_some_and(|control| {
        control.resource_access.iter().any(|access| {
            access.plugin == target_plugin_id && access.resource == resource_id && access.methods.iter().any(|value| value == method)
        })
    })
}

/// Go `pluginControlHasActionAccess` (RIIR-NEEDS(3c-3), faithful).
pub fn plugin_control_has_action_access(plugin: &LoadedPlugin, target_plugin_id: &str, action_id: &str) -> bool {
    plugin.control().is_some_and(|control| {
        control.action_access.iter().any(|access| access.plugin == target_plugin_id && access.actions.iter().any(|value| value == action_id))
    })
}

/// Go `pluginInterfacePatternMatches` (RIIR-NEEDS(3c-3), faithful).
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
        if i == 0 && idx != 0 {
            return false;
        }
        pos += idx + part.len();
    }
    let last = parts[parts.len() - 1];
    last.is_empty() || interface_name.ends_with(last)
}

fn net_access_has_operation(access: &crate::model::PluginNetAccess, operation: &str) -> bool {
    access.operations.iter().any(|value| value == operation)
}

/// Go `pluginControlHasNetAccess` (RIIR-NEEDS(3c-3), faithful).
pub fn plugin_control_has_net_access(plugin: &LoadedPlugin, operation: &str, interface_name: &str) -> bool {
    plugin.control().is_some_and(|control| {
        control.net_access.iter().any(|access| {
            net_access_has_operation(access, operation) && access.interfaces.iter().any(|pattern| plugin_interface_pattern_matches(pattern, interface_name))
        })
    })
}

/// Go `pluginControlHasAnyNetAccess` (RIIR-NEEDS(3c-3), faithful).
pub fn plugin_control_has_any_net_access(plugin: &LoadedPlugin, operation: &str) -> bool {
    plugin.control().is_some_and(|control| control.net_access.iter().any(|access| net_access_has_operation(access, operation) && !access.interfaces.is_empty()))
}

/// Go `pluginControlHasNamespaceAccess` (RIIR-NEEDS(3c-3), faithful).
pub fn plugin_control_has_namespace_access(plugin: &LoadedPlugin, namespace: &str) -> bool {
    let namespace = crate::plugin_manifest::pending::normalize_plugin_control_namespace(namespace);
    plugin.control().is_some_and(|control| control.namespace_access.iter().any(|pattern| plugin_interface_pattern_matches(pattern, &namespace)))
}

/// Go `pluginControlDigest` (RIIR-NEEDS(3c-3), faithful): the sha256 of
/// the control section's JSON.
pub fn plugin_control_digest(control: &PluginControl) -> String {
    match json::marshal(control) {
        Ok(data) => crate::plugin_object::sha256_hex(&data),
        Err(_) => String::new(),
    }
}

/// Go `pluginControlNetEndpointPolicyFor` + `AllowsIP` (RIIR-NEEDS(3c-3),
/// faithful).
pub fn plugin_control_net_endpoint_authorized(plugin: &LoadedPlugin, operation: &str, interface_name: &str, host: &str, ip: Option<IpAddr>, port: i64) -> Result<()> {
    let Some(control) = plugin.control() else {
        return Err(anyhow!("network access {operation} on interface {interface_name} is not declared"));
    };
    let host = veer_gocompat::strings::to_lower(go_trim_space(host).trim_end_matches('.'));
    let mut authorized = false;
    let mut any_ip = false;
    let mut prefixes: Vec<veer_sys::goip::IpNet> = Vec::new();
    for access in control.net_access.iter() {
        if !net_access_has_operation(access, operation) || !access.interfaces.iter().any(|pattern| plugin_interface_pattern_matches(pattern, interface_name)) {
            continue;
        }
        let host_ok = access.remote_hosts.is_empty()
            || (!host.is_empty()
                && access.remote_hosts.iter().any(|pattern| {
                    pattern == "*" || *pattern == host || (pattern.starts_with("*.") && host.len() > pattern.len() - 1 && host.ends_with(&pattern[1..]))
                }));
        let port_ok = access.remote_ports.is_empty() || access.remote_ports.iter().any(|allowed| *allowed == port);
        if !host_ok || !port_ok {
            continue;
        }
        authorized = true;
        if access.remote_cidrs.is_empty() {
            any_ip = true;
            prefixes.clear();
            break;
        }
        for cidr in access.remote_cidrs.iter() {
            if let Ok((_, net)) = veer_sys::goip::parse_cidr(cidr) {
                prefixes.push(net);
            }
        }
    }
    if !authorized {
        let label = plugin_control_net_endpoint_label(&host, ip, port);
        return Err(anyhow!("network endpoint access {operation} on interface {interface_name} for {label} is not declared"));
    }
    let Some(ip) = ip else {
        return Ok(());
    };
    let unmapped = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    };
    if any_ip || prefixes.iter().any(|net| net.contains(&unmapped)) {
        return Ok(());
    }
    let label = plugin_control_net_endpoint_label(&host, Some(ip), port);
    Err(anyhow!("network endpoint access {operation} on interface {interface_name} for {label} is outside remote_cidrs"))
}

fn plugin_control_net_endpoint_label(host: &str, ip: Option<IpAddr>, port: i64) -> String {
    let mut value = host.to_string();
    if let Some(ip) = ip {
        value = veer_sys::goip::ip_string(&ip);
    }
    if value.is_empty() {
        value = "<unspecified>".to_string();
    }
    if port > 0 {
        if value.contains(':') {
            return format!("[{value}]:{port}");
        }
        return format!("{value}:{port}");
    }
    value
}

// ======== 3c-3: plugin_control_lifecycle.go (faithful) ========

#[derive(Default)]
struct GateState {
    active: i64,
    upgrading: bool,
}

/// Go `pluginControlUpgradeGate` (RIIR-NEEDS(3c-3), faithful).
#[derive(Default)]
pub struct PluginControlUpgradeGate {
    mu: Mutex<GateState>,
    cond: Condvar,
}

/// Go `pluginControlUpgradeLease` (RIIR-NEEDS(3c-3), faithful).
pub struct PluginControlUpgradeLease {
    gate: Arc<PluginControlUpgradeGate>,
    exclusive: bool,
    once: std::sync::Once,
}

impl std::fmt::Debug for PluginControlUpgradeLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginControlUpgradeLease").field("exclusive", &self.exclusive).finish()
    }
}

impl PluginControlUpgradeGate {
    fn wait_locked<'a>(&self, guard: crate::gosync::MutexGuard<'a, GateState>, deadline: Option<Instant>) -> (crate::gosync::MutexGuard<'a, GateState>, bool) {
        match deadline {
            None => (self.cond.wait(guard), true),
            Some(deadline) => {
                if Instant::now() >= deadline {
                    return (guard, false);
                }
                let (guard, timed_out) = self.cond.wait_until(guard, deadline);
                (guard, !timed_out)
            }
        }
    }

    /// Go `enter`.
    pub fn enter(self: &Arc<Self>, inherited: bool, deadline: Option<Instant>) -> Result<Arc<PluginControlUpgradeLease>> {
        let mut st = self.mu.lock();
        if !inherited {
            while st.upgrading {
                let (next, ok) = self.wait_locked(st, deadline);
                st = next;
                if !ok && st.upgrading {
                    return Err(anyhow!("plugin control upgrade gate timed out"));
                }
            }
        }
        st.active += 1;
        Ok(Arc::new(PluginControlUpgradeLease { gate: self.clone(), exclusive: false, once: std::sync::Once::new() }))
    }

    /// Go `begin`.
    pub fn begin(self: &Arc<Self>, deadline: Option<Instant>) -> Result<Arc<PluginControlUpgradeLease>> {
        let mut st = self.mu.lock();
        while st.upgrading {
            let (next, ok) = self.wait_locked(st, deadline);
            st = next;
            if !ok && st.upgrading {
                return Err(anyhow!("plugin control upgrade gate timed out"));
            }
        }
        st.upgrading = true;
        while st.active > 0 {
            let (next, ok) = self.wait_locked(st, deadline);
            st = next;
            if ok || st.active == 0 {
                continue;
            }
            st.upgrading = false;
            self.cond.notify_all();
            return Err(anyhow!("plugin control upgrade timed out while draining {} request(s)", st.active));
        }
        Ok(Arc::new(PluginControlUpgradeLease { gate: self.clone(), exclusive: true, once: std::sync::Once::new() }))
    }
}

impl PluginControlUpgradeLease {
    /// Go `release` (once).
    pub fn release(&self) {
        self.once.call_once(|| {
            let mut st = self.gate.mu.lock();
            if self.exclusive {
                st.upgrading = false;
            } else if st.active > 0 {
                st.active -= 1;
            }
            self.gate.cond.notify_all();
        });
    }
}

/// Go `lease.release()` on a possibly nil lease.
pub fn release_lease(lease: Option<Arc<PluginControlUpgradeLease>>) {
    if let Some(lease) = lease {
        lease.release();
    }
}

/// Releases a lease when dropped (Go's `defer lease.release()`).
pub struct LeaseGuard(pub Option<Arc<PluginControlUpgradeLease>>);

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        if let Some(lease) = self.0.take() {
            lease.release();
        }
    }
}

/// Go `pluginControlEventKey` (RIIR-NEEDS(3c-3), faithful).
pub fn plugin_control_event_key(event: &PluginControlEvent) -> String {
    match event.kind.as_str() {
        "resource_apply" | "resource_migrate" => {
            if let Some(resource) = &event.resource {
                return format!("{}:{}", event.kind, resource.id);
            }
        }
        "ebpf_state_migrate" => {
            if let Some(migration) = &event.ebpf_migration {
                return format!(
                    "{}:{}:{}:{}",
                    event.kind, migration.migration.object_id, migration.migration.source_map, migration.migration.target_map
                );
            }
        }
        "action" => {
            if let Some(action) = &event.action {
                return format!("{}:{}", event.kind, action.id);
            }
        }
        "timer" => {
            if let Some(timer) = &event.timer {
                return format!("{}:{}", event.kind, timer.name);
            }
        }
        "worker" => {
            if let Some(worker) = &event.worker {
                return format!("{}:{}:{}", event.kind, worker.name, worker.handler);
            }
        }
        _ => {}
    }
    if go_trim_space(&event.kind).is_empty() {
        return "reconcile".to_string();
    }
    event.kind.clone()
}

struct WorkerUpgrade {
    key: PluginControlWorkerKey,
    old: Arc<PluginControlVM>,
    // Read by the transactional hand-over (RIIR-NEEDS(3c-3)).
    #[allow(dead_code)]
    candidate: Option<Arc<PluginControlVM>>,
}

impl PluginControlManager {
    /// Go `pluginControlUpgradeGate` (RIIR-NEEDS(3c-3), faithful).
    pub fn plugin_control_upgrade_gate(&self, plugin_id: &str) -> Result<Arc<PluginControlUpgradeGate>> {
        let plugin_id = go_trim_space(&veer_gocompat::strings::to_lower(plugin_id)).to_string();
        if plugin_id.is_empty() {
            return Err(anyhow!("plugin id is required"));
        }
        let mut st = self.mu.lock();
        if st.closed {
            return Err(err_plugin_runtime_target_not_loaded());
        }
        Ok(st.upgrade_gates.entry(plugin_id).or_default().clone())
    }

    /// Go `acquirePluginControlUpgradeLease` (RIIR-NEEDS(3c-3), faithful).
    pub fn acquire_plugin_control_upgrade_lease(&self, plugin_id: &str, deadline: Option<Instant>, inherited: bool) -> Result<Option<Arc<PluginControlUpgradeLease>>> {
        let gate = self.plugin_control_upgrade_gate(plugin_id)?;
        gate.enter(inherited, deadline).map(Some)
    }

    /// Go `interruptPluginControlIfRunning` (RIIR-NEEDS(3c-3), faithful).
    pub fn interrupt_plugin_control_if_running(&self, plugin_id: &str, reason: &str) {
        let vm = self.mu.lock().control_vms.as_ref().and_then(|vms| vms.get(plugin_id)).cloned();
        if let Some(vm) = vm {
            vm.interrupt_if_running(reason);
        }
    }

    /// Go `installPluginControlCandidate` (RIIR-NEEDS(3c-3), faithful).
    pub fn install_plugin_control_candidate(&self, plugin: &LoadedPlugin, candidate: Arc<PluginControlVM>) -> Result<Arc<PluginControlVM>> {
        let gate = match self.plugin_control_upgrade_gate(plugin.id()) {
            Ok(gate) => gate,
            Err(err) => {
                candidate.stop_vm();
                return Err(err);
            }
        };
        let exclusive = match gate.begin(Some(Instant::now() + PLUGIN_CONTROL_EXECUTION_LOCK_TIMEOUT)) {
            Ok(lease) => lease,
            Err(err) => {
                candidate.stop_vm();
                return Err(err);
            }
        };
        let _release = LeaseGuard(Some(exclusive));

        let (old, old_workers) = {
            let st = self.mu.lock();
            if st.closed {
                drop(st);
                candidate.stop_vm();
                return Err(err_plugin_runtime_target_not_loaded());
            }
            let old = st.control_vms.as_ref().and_then(|vms| vms.get(plugin.id())).cloned();
            if let Some(old) = &old {
                if old.key == candidate.key {
                    drop(st);
                    candidate.stop_vm();
                    return Ok(old.clone());
                }
            }
            let mut workers: Vec<WorkerUpgrade> = st
                .plugin_workers
                .as_ref()
                .map(|workers| {
                    workers
                        .iter()
                        .filter(|(key, _)| key.plugin_id == plugin.id())
                        .map(|(key, vm)| WorkerUpgrade { key: key.clone(), old: vm.clone(), candidate: None })
                        .collect()
                })
                .unwrap_or_default();
            workers.sort_by(|a, b| a.key.name.cmp(&b.key.name));
            (old, workers)
        };

        // A first start has nothing to hand over, so the candidate's restore
        // hook does not run.
        if old.is_none() && old_workers.is_empty() && self.plugin_control_upgrade_timer_metadata(plugin.id()).is_empty() {
            return self.commit_cold_plugin_control_replacement(plugin, old, old_workers, candidate);
        }

        let mut old_has_snapshot = false;
        if let Some(old) = &old {
            match probe_plugin_control_upgrade_hook(old, &old.plugin(), "snapshot", "control", "") {
                Ok(found) => old_has_snapshot = found,
                Err(err) => {
                    candidate.stop_vm();
                    return Err(err);
                }
            }
        }
        let new_has_restore = match probe_plugin_control_upgrade_hook(&candidate, plugin, "restore", "control", "") {
            Ok(found) => found,
            Err(err) => {
                candidate.stop_vm();
                return Err(err);
            }
        };
        if old_has_snapshot && !new_has_restore {
            candidate.stop_vm();
            return Err(anyhow!("plugin {} exports onUpgradeSnapshot but the candidate does not export onUpgradeRestore", plugin.id()));
        }
        if !old_has_snapshot && !new_has_restore {
            return self.commit_cold_plugin_control_replacement(plugin, old, old_workers, candidate);
        }
        todo!("RIIR-NEEDS(3c-3): transactional upgrade (snapshot/restore hand-over of timers, sockets and workers)")
    }

    /// Go `commitColdPluginControlReplacement` (RIIR-NEEDS(3c-3), faithful;
    /// the socket and blob generations are 3c-7's and 3c-5's).
    fn commit_cold_plugin_control_replacement(
        &self,
        plugin: &LoadedPlugin,
        old: Option<Arc<PluginControlVM>>,
        old_workers: Vec<WorkerUpgrade>,
        candidate: Arc<PluginControlVM>,
    ) -> Result<Arc<PluginControlVM>> {
        {
            let mut st = self.mu.lock();
            let current = st.control_vms.as_ref().and_then(|vms| vms.get(plugin.id())).cloned();
            let same = match (&current, &old) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            };
            if st.closed || !same {
                drop(st);
                candidate.stop_vm();
                return Err(anyhow!("plugin {} control runtime changed during replacement", plugin.id()));
            }
            if old.is_some() {
                super::timers::clear_plugin_timers_locked(&mut st, plugin.id());
            }
            if let Some(workers) = st.plugin_workers.as_mut() {
                for worker in &old_workers {
                    workers.remove(&worker.key);
                }
            }
            st.control_vms.get_or_insert_with(HashMap::new).insert(plugin.id().to_string(), candidate.clone());
            st.plugins.get_or_insert_with(BTreeMap::new).insert(plugin.id().to_string(), plugin.clone());
        }
        if let Some(old) = &old {
            close_plugin_generation(self, plugin.id(), &old.key);
            old.stop_vm();
        }
        for worker in old_workers {
            worker.old.stop_vm();
        }
        Ok(candidate)
    }
}

/// Go `probePluginControlUpgradeHook` (RIIR-NEEDS(3c-3), faithful).
pub fn probe_plugin_control_upgrade_hook(vm: &PluginControlVM, plugin: &LoadedPlugin, phase: &str, scope: &str, worker_name: &str) -> Result<bool> {
    let event = PluginControlEvent {
        upgrade: Some(PluginControlUpgradeEvent { phase: phase.to_string(), scope: scope.to_string(), worker_name: worker_name.to_string(), ..Default::default() }),
        bypass_upgrade_gate: true,
        ..PluginControlEvent::kind("upgrade_probe")
    };
    match vm.run(plugin, event, true) {
        Ok(result) => Ok(result.handled),
        Err(err) => Err(anyhow!("plugin {} {} upgrade hook validation failed: {:#}", plugin.id(), scope, err)),
    }
}

/// Go `beginSynchronousPluginCall` of the host (RIIR-NEEDS(3c-3),
/// faithful): the guard ends the call.
pub fn begin_synchronous_plugin_call(host: &PluginControlHost, target_plugin_id: &str, operation: &str) -> HostResult<SyncCallGuard> {
    let source = host.plugin().id().to_string();
    let Some(rt) = host.runtime() else { return Ok(SyncCallGuard(None)) };
    if target_plugin_id == source {
        return Ok(SyncCallGuard(None));
    }
    if let Err(err) = rt.begin_synchronous_plugin_call(&source, target_plugin_id) {
        throwf!("plugins: {operation} {target_plugin_id}/{source}: {err:#}");
    }
    Ok(SyncCallGuard(Some((Arc::downgrade(&rt), source, target_plugin_id.to_string()))))
}

/// Ends a synchronous plugin call when dropped.
pub struct SyncCallGuard(Option<(Weak<PluginControlManager>, String, String)>);

impl Drop for SyncCallGuard {
    fn drop(&mut self) {
        if let Some((rt, source, target)) = self.0.take() {
            if let Some(rt) = rt.upgrade() {
                rt.end_synchronous_plugin_call(&source, &target);
            }
        }
    }
}

impl PluginControlManager {
    /// Go `beginSynchronousPluginCall` (RIIR-NEEDS(3c-3), faithful).
    pub fn begin_synchronous_plugin_call(&self, source: &str, target: &str) -> Result<()> {
        let source = go_trim_space(&veer_gocompat::strings::to_lower(source)).to_string();
        let target = go_trim_space(&veer_gocompat::strings::to_lower(target)).to_string();
        if source.is_empty() || target.is_empty() {
            return Err(anyhow!("plugin call source and target are required"));
        }
        if source == target {
            return Err(anyhow!("synchronous self-call is not supported"));
        }
        let mut st = self.mu.lock();
        if st.closed {
            return Err(err_plugin_runtime_target_not_loaded());
        }
        let graph = st.sync_calls.get_or_insert_with(HashMap::new);
        if let Some(path) = plugin_sync_call_path(graph, &target, &source) {
            let mut cycle = vec![source.clone()];
            cycle.extend(path);
            return Err(anyhow!("synchronous plugin call cycle rejected: {}", cycle.join(" -> ")));
        }
        *graph.entry(source).or_default().entry(target).or_default() += 1;
        Ok(())
    }

    /// Go `endSynchronousPluginCall` (RIIR-NEEDS(3c-3), faithful).
    pub fn end_synchronous_plugin_call(&self, source: &str, target: &str) {
        let mut st = self.mu.lock();
        let Some(graph) = st.sync_calls.as_mut() else { return };
        let Some(targets) = graph.get_mut(source) else { return };
        match targets.get_mut(target) {
            Some(count) if *count > 1 => *count -= 1,
            _ => {
                targets.remove(target);
            }
        }
        if targets.is_empty() {
            graph.remove(source);
        }
    }
}

fn plugin_sync_call_path(graph: &HashMap<String, HashMap<String, i64>>, from: &str, target: &str) -> Option<Vec<String>> {
    fn visit(graph: &HashMap<String, HashMap<String, i64>>, current: &str, target: &str, visited: &mut std::collections::HashSet<String>) -> Option<Vec<String>> {
        if current == target {
            return Some(vec![current.to_string()]);
        }
        if !visited.insert(current.to_string()) {
            return None;
        }
        let mut next: Vec<&String> = graph.get(current).map(|targets| targets.iter().filter(|(_, count)| **count > 0).map(|(k, _)| k).collect()).unwrap_or_default();
        next.sort();
        for candidate in next {
            if let Some(path) = visit(graph, candidate, target, visited) {
                let mut out = vec![current.to_string()];
                out.extend(path);
                return Some(out);
            }
        }
        None
    }
    visit(graph, from, target, &mut std::collections::HashSet::new())
}

// ======== 3c-3: plugin_services.go ========

/// Go `invokePluginAction` (RIIR-NEEDS(3c-3)).
pub fn invoke_plugin_action(host: &PluginControlHost, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8], api: &str) -> HostResult<GoValue> {
    todo!("RIIR-NEEDS(3c-3): invoke_plugin_action")
}

// ======== 3c-3: plugin_control_health.go (faithful) ========

const PLUGIN_CONTROL_CIRCUIT_FAILURE_THRESHOLD: i64 = 5;
const PLUGIN_CONTROL_CIRCUIT_BASE_BACKOFF: Duration = Duration::from_secs(1);
const PLUGIN_CONTROL_CIRCUIT_MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Go `pluginControlCircuitRuntime`.
#[derive(Debug, Default, Clone)]
pub struct PluginControlCircuitRuntime {
    pub plugin_id: String,
    pub key: String,
    pub calls: u64,
    pub successes: u64,
    pub failures: u64,
    pub rejected: u64,
    pub consecutive_failures: i64,
    pub open_count: i64,
    pub half_open: bool,
    pub open_until: Option<(Instant, veer_gocompat::time::GoTime)>,
    pub total_duration: Duration,
    pub max_duration: Duration,
    pub last_error: String,
}

/// Go `pluginControlInvocation`.
#[derive(Debug, Clone)]
pub struct PluginControlInvocation {
    plugin_id: String,
    key: String,
    started: Instant,
    tracked: bool,
    probe: bool,
}

fn plugin_control_circuit_tracks(event: &PluginControlEvent) -> bool {
    !matches!(
        event.kind.as_str(),
        "" | "register" | "deactivate" | "resource_migrate" | "ebpf_state_migrate" | "upgrade_probe" | "upgrade_restore" | "upgrade_snapshot"
    )
}

/// Go `pluginControlCircuitKey` (faithful).
pub fn plugin_control_circuit_key(event: &PluginControlEvent) -> String {
    match event.kind.as_str() {
        "event" => {
            if let Some(bus) = &event.bus_event {
                let mut key = format!("event:{}", bus.topic);
                if !bus.subscription_id.is_empty() {
                    key.push(':');
                    key.push_str(&bus.subscription_id);
                }
                return key;
            }
        }
        "worker" => {
            if let Some(worker) = &event.worker {
                return format!("worker:{}:{}", worker.name, worker.handler);
            }
        }
        _ => {}
    }
    plugin_control_event_key(event)
}

fn plugin_control_circuit_backoff(open_count: i64) -> Duration {
    let open_count = open_count.max(1);
    let mut delay = PLUGIN_CONTROL_CIRCUIT_BASE_BACKOFF;
    let mut i = 1;
    while i < open_count && delay < PLUGIN_CONTROL_CIRCUIT_MAX_BACKOFF {
        if delay > PLUGIN_CONTROL_CIRCUIT_MAX_BACKOFF / 2 {
            return PLUGIN_CONTROL_CIRCUIT_MAX_BACKOFF;
        }
        delay *= 2;
        i += 1;
    }
    delay.min(PLUGIN_CONTROL_CIRCUIT_MAX_BACKOFF)
}

/// Go `boundedPluginControlHealthError` (faithful; a cut inside a UTF-8
/// sequence is replaced as Go's JSON would show it).
pub fn bounded_plugin_control_health_error(message: &str) -> String {
    let message = go_trim_space(message);
    if message.len() <= PLUGIN_CONTROL_MAX_LOG_MESSAGE_BYTES {
        return message.to_string();
    }
    format!("{}...<truncated>", String::from_utf8_lossy(&message.as_bytes()[..PLUGIN_CONTROL_MAX_LOG_MESSAGE_BYTES]))
}

/// Go `beginPluginControlInvocation` (RIIR-NEEDS(3c-3), faithful).
pub fn begin_plugin_control_invocation(rt: &PluginControlManager, plugin: &LoadedPlugin, event: &PluginControlEvent, now: Instant) -> Result<PluginControlInvocation> {
    let mut invocation = PluginControlInvocation { plugin_id: plugin.id().to_string(), key: plugin_control_circuit_key(event), started: now, tracked: false, probe: false };
    if !plugin_control_circuit_tracks(event) || plugin.id().is_empty() {
        return Ok(invocation);
    }
    invocation.tracked = true;
    let map_key = format!("{}\x00{}", invocation.plugin_id, invocation.key);
    let mut circuits = rt.ext.circuits.lock();
    let circuit = circuits
        .entry(map_key)
        .or_insert_with(|| PluginControlCircuitRuntime { plugin_id: plugin.id().to_string(), key: invocation.key.clone(), ..Default::default() });
    if let Some((open_until, open_until_wall)) = &circuit.open_until {
        if now < *open_until {
            circuit.rejected += 1;
            return Err(anyhow!("plugin control circuit {} is open until {}", invocation.key, open_until_wall.utc().format_rfc3339_nano()));
        }
        if circuit.half_open {
            circuit.rejected += 1;
            return Err(anyhow!("plugin control circuit {} is waiting for its recovery probe", invocation.key));
        }
        circuit.half_open = true;
        invocation.probe = true;
    }
    circuit.calls += 1;
    Ok(invocation)
}

/// Go `finishPluginControlInvocation` (RIIR-NEEDS(3c-3), faithful).
pub fn finish_plugin_control_invocation(rt: &PluginControlManager, invocation: PluginControlInvocation, call_err: Option<&anyhow::Error>, now: Instant) {
    if !invocation.tracked {
        return;
    }
    let duration = now.saturating_duration_since(invocation.started);
    let map_key = format!("{}\x00{}", invocation.plugin_id, invocation.key);
    let mut circuits = rt.ext.circuits.lock();
    let Some(circuit) = circuits.get_mut(&map_key) else { return };
    circuit.total_duration += duration;
    circuit.max_duration = circuit.max_duration.max(duration);
    let Some(err) = call_err else {
        circuit.successes += 1;
        circuit.consecutive_failures = 0;
        circuit.open_count = 0;
        circuit.half_open = false;
        circuit.open_until = None;
        circuit.last_error.clear();
        return;
    };
    circuit.failures += 1;
    circuit.consecutive_failures += 1;
    circuit.last_error = bounded_plugin_control_health_error(&format!("{err:#}"));
    if !invocation.probe && circuit.consecutive_failures < PLUGIN_CONTROL_CIRCUIT_FAILURE_THRESHOLD {
        return;
    }
    circuit.open_count += 1;
    circuit.half_open = false;
    let backoff = plugin_control_circuit_backoff(circuit.open_count);
    circuit.open_until = Some((now + backoff, veer_gocompat::time::GoTime::now().add(veer_gocompat::time::GoDuration::from_std(backoff))));
}

/// Go `reconcilePluginControlCircuits` (RIIR-NEEDS(3c-3), faithful: drops
/// the circuits of plugins no longer registered or whose version changed).
pub fn reconcile_plugin_control_circuits(rt: &PluginControlManager, previous: Option<&BTreeMap<String, LoadedPlugin>>, active: &BTreeMap<String, LoadedPlugin>) {
    rt.ext.circuits.lock().retain(|_, circuit| match active.get(&circuit.plugin_id) {
        None => false,
        Some(plugin) => previous.and_then(|previous| previous.get(&circuit.plugin_id)).is_none_or(|old| old.plugin_manifest__version == plugin.plugin_manifest__version),
    });
}

// ======== 3c-4: plugin_host_runtime.go, plugin_native_engine.go ========

/// The native instance of a VM (Go `native` and `nativeDeferred`,
/// RIIR-NEEDS(3c-4)).
#[derive(Default)]
pub struct PluginControlVmNative {}

/// Go `pluginHostFatalError` (RIIR-NEEDS(3c-4)): only a native instance
/// fails fatally; scripts never do.
pub fn plugin_host_fatal_error(err: &anyhow::Error) -> bool {
    let _ = err;
    false
}

/// Go `initNative` (RIIR-NEEDS(3c-4)).
pub fn init_native(vm: &PluginControlVM, rt: &PluginControlManager, plugin: &LoadedPlugin) -> Result<Arc<PluginControlHost>> {
    todo!("RIIR-NEEDS(3c-4): init_native")
}

/// Go `runNativeWithTimeout` (RIIR-NEEDS(3c-4)).
pub fn run_native_with_timeout(vm: &PluginControlVM, rt: &PluginControlManager, host: &Arc<PluginControlHost>, req: &PluginControlRequest) -> PluginControlResult {
    todo!("RIIR-NEEDS(3c-4): run_native_with_timeout")
}

/// Go `dropNativeInstance` (RIIR-NEEDS(3c-4)): nothing to drop without one.
pub fn drop_native_instance(vm: &PluginControlVM) {}

/// Go `notePluginHostFailure` (RIIR-NEEDS(3c-4), faithful).
pub fn note_plugin_host_failure(vm: &PluginControlVM, err: Option<&anyhow::Error>) {
    let Some(err) = err else { return };
    let mut current = vm.current.lock();
    current.host_failure_count += 1;
    let shift = (current.host_failure_count - 1).min(16) as u32;
    let delay = (Duration::from_millis(250) * (1u32 << shift)).min(Duration::from_secs(30));
    current.host_restart_after = Some((Instant::now() + delay, veer_gocompat::time::GoTime::now().add(veer_gocompat::time::GoDuration::from_std(delay))));
    let message = go_trim_space(&format!("{err:#}")).to_string();
    current.host_last_error = if message.is_empty() {
        "plugin host request failed".to_string()
    } else if message.len() <= crate::plugin_host_protocol::PLUGIN_HOST_MAX_ERROR_BYTES {
        message
    } else {
        format!("{}...<truncated>", String::from_utf8_lossy(&message.as_bytes()[..crate::plugin_host_protocol::PLUGIN_HOST_MAX_ERROR_BYTES]))
    };
}

/// Go `notePluginHostSuccess` (RIIR-NEEDS(3c-4), faithful).
pub fn note_plugin_host_success(vm: &PluginControlVM) {
    let mut current = vm.current.lock();
    current.host_failure_count = 0;
    current.host_restart_after = None;
}

/// Go `closeNativePool` part of `Close` (RIIR-NEEDS(3c-4)): no pool yet.
pub fn close_native_pool(rt: &PluginControlManager) {}

/// Go `pluginHostFeatureAvailability`.
#[derive(Debug, Clone, Default)]
pub struct PluginHostFeatureAvailability {
    pub available: Vec<String>,
    pub status: BTreeMap<String, PluginHostFeatureStatus>,
}

/// Go `currentPluginHostFeatureAvailability` (plugin_host_preflight.go,
/// RIIR-NEEDS(3c-4)): faithful off Linux; on Linux the kernel capability
/// checks are faithful, the raw L2, offload, namespace and TUN/TAP probes
/// are approximations until 3c-4 ports plugin_host_preflight_linux.go.
pub fn current_plugin_host_feature_availability() -> PluginHostFeatureAvailability {
    let mut status: BTreeMap<String, PluginHostFeatureStatus> = BTreeMap::new();
    for feature in crate::plugin_compatibility::PLUGIN_RUNTIME_FEATURES {
        status.insert(feature.to_string(), PluginHostFeatureStatus { available: true, reason: String::new() });
    }
    #[cfg(not(all(target_os = "linux", feature = "veer_kfuncs")))]
    use crate::kernel_module_disabled as kmod;
    #[cfg(all(target_os = "linux", feature = "veer_kfuncs"))]
    use crate::kernel_module_linux as kmod;
    status.insert("dataplane.kfuncs.handoff.v1".into(), kmod::optional_kernel_module_feature_status());
    status.insert("dataplane.kfuncs.handoff_ingress.v1".into(), kmod::optional_kernel_module_ingress_feature_status());
    status.insert("dataplane.kfuncs.wan.v1".into(), kmod::optional_kernel_module_wan_feature_status());
    let caps = veer_sys::kernelcap::detect_kernel_capabilities();
    let mut os_name = go_trim_space(&veer_gocompat::strings::to_lower(&caps.os)).to_string();
    if os_name.is_empty() {
        os_name = crate::host_summary::GOOS.to_string();
    }
    if os_name != "linux" {
        for feature in [
            "control.net_admin",
            "control.net_offloads.v1",
            "control.http_client.v1",
            "control.dns_client.v1",
            "control.net_events.v1",
            "control.net_policy_events.v1",
            "control.net_leases.v1",
            "control.netns_provider.v1",
            "control.netns_scoped.v1",
            "control.net_policy.v1",
            "control.net_transactions.v1",
            "control.raw_l2",
            "control.socket_events.v1",
            "control.sockets",
            "control.tuntap_provider.v1",
            "dataplane.tc_pipeline.v2",
            "dataplane.kfuncs.handoff.v1",
            "dataplane.kfuncs.handoff_ingress.v1",
            "dataplane.kfuncs.wan.v1",
            "dataplane.xdp_pipeline.v1",
            "dataplane.xdp_tc_fallback.v1",
            "dataplane.xdp_tc_egress.v1",
            "dataplane.netfilter_pipeline.v1",
            "dataplane.netfilter_skb_dynptr.v1",
            "ebpf.bounded_reads.v1",
            "ebpf.map_transactions.v1",
            "ebpf.private_maps",
            "ebpf.map_state.v1",
            "ebpf.map_migration.v1",
            "ebpf.monotonic_clock.v1",
        ] {
            status.insert(feature.to_string(), PluginHostFeatureStatus { available: false, reason: "feature requires Linux".to_string() });
        }
        return finalize_feature_availability(status);
    }
    let check = |label: &str, checks: &[&veer_model::kernelcap::CapabilityCheck]| -> PluginHostFeatureStatus {
        let reasons: Vec<String> = checks
            .iter()
            .filter(|check| !check.available)
            .map(|check| {
                let reason = go_trim_space(&check.reason);
                if reason.is_empty() { "required kernel capability is unavailable".to_string() } else { reason.to_string() }
            })
            .collect();
        if reasons.is_empty() {
            PluginHostFeatureStatus { available: true, reason: String::new() }
        } else {
            PluginHostFeatureStatus { available: false, reason: format!("{label} unavailable: {}", reasons.join("; ")) }
        }
    };
    let nl = &caps.netlink;
    status.insert("dataplane.tc_pipeline.v2".into(), check("TC pipeline", &[&caps.tc]));
    status.insert("dataplane.xdp_pipeline.v1".into(), check("XDP plugin pipeline", &[&caps.bpfxdp, &caps.bpf_map_prog_array, &nl.link_list]));
    status.insert("dataplane.xdp_tc_fallback.v1".into(), check("XDP plugin TC fallback", &[&caps.bpfxdp, &caps.bpf_map_prog_array, &nl.link_list, &caps.tc]));
    status.insert("dataplane.xdp_tc_egress.v1".into(), check("XDP plugin TC egress programs", &[&caps.bpfxdp, &caps.bpf_map_prog_array, &nl.link_list, &caps.tc]));
    status.insert("dataplane.netfilter_pipeline.v1".into(), check("Netfilter plugin pipeline", &[&caps.bpf_netfilter, &caps.netfilter_attach]));
    status.insert("dataplane.netfilter_skb_dynptr.v1".into(), check("Netfilter skb dynptr access", &[&caps.bpf_netfilter, &caps.bpf_netfilter_dynptr]));
    let map_status = check(
        "eBPF private maps",
        &[&caps.bpf_map_array, &caps.bpf_map_hash, &caps.bpf_map_per_cpu_hash, &caps.bpf_map_per_cpu_array, &caps.bpf_map_prog_array],
    );
    for feature in ["ebpf.private_maps", "ebpf.map_state.v1", "ebpf.map_migration.v1", "ebpf.map_transactions.v1"] {
        status.insert(feature.into(), map_status.clone());
    }
    status.insert(
        "ebpf.bounded_reads.v1".into(),
        check(
            "bounded eBPF map reads",
            &[&caps.bpf_map_array, &caps.bpf_map_hash, &caps.bpf_map_per_cpu_hash, &caps.bpf_map_per_cpu_array, &caps.bpf_map_ring_buf],
        ),
    );
    let net_admin = check("route netlink", &[&nl.route_socket, &nl.link_list, &nl.route_list]);
    for feature in ["control.net_admin", "control.net_leases.v1", "control.net_policy.v1", "control.net_transactions.v1", "control.net_policy_events.v1"] {
        status.insert(feature.into(), net_admin.clone());
    }
    status.insert(
        "control.net_events.v1".into(),
        check("route netlink events", &[&nl.link_subscribe, &nl.address_subscribe, &nl.neighbor_subscribe, &nl.route_subscribe]),
    );
    // RIIR-NEEDS(3c-4): plugin_host_preflight_linux.go's probes (AF_PACKET
    // and AF_INET sockets, capabilities, /dev/net/tun) are left available.
    finalize_feature_availability(status)
}

fn finalize_feature_availability(status: BTreeMap<String, PluginHostFeatureStatus>) -> PluginHostFeatureAvailability {
    let available = status.iter().filter(|(_, item)| item.available).map(|(feature, _)| feature.clone()).collect();
    PluginHostFeatureAvailability { available, status }
}

// ======== 3c-3: plugin_control_attachments.go ========

/// Go `kernelEngineOrder` of the host (RIIR-NEEDS(3c-3), faithful).
pub fn host_kernel_engine_order(cfg: Option<&Config>) -> Vec<String> {
    match cfg {
        None => crate::kernel_runtime::default_kernel_engine_order().to_vec(),
        Some(cfg) => crate::kernel_runtime::normalize_kernel_engine_order(&cfg.kernel_engine_order).to_vec(),
    }
}

/// Go `coreEnginePinnedToTC` (RIIR-NEEDS(3c-3)): false without an
/// attachment status provider (the process manager's, 3d-1).
pub fn host_core_engine_pinned_to_tc(host: &PluginControlHost) -> bool {
    false
}

pub use crate::kernel_runtime::KERNEL_ENGINE_TC;

// ======== 3c-3: plugin_hot_reload.go, plugin_runtime.go, plugin_dataplane.go (catalog) ========

/// Go `pluginCatalogConfigForProcess` (RIIR-NEEDS(3c-3), faithful without
/// a process manager).
pub fn plugin_catalog_config_for_process(pm: Option<&crate::procmgr::ProcessManager>, fallback: Option<Arc<Config>>) -> Option<Arc<Config>> {
    match pm {
        None => fallback,
        Some(pm) => fallback.map(|cfg| applied_plugin_catalog_config(pm, &cfg)),
    }
}

/// Go `pm.appliedPluginCatalogConfig` (RIIR-NEEDS(3c-3)).
pub fn applied_plugin_catalog_config(pm: &crate::procmgr::ProcessManager, cfg: &Arc<Config>) -> Arc<Config> {
    todo!("RIIR-NEEDS(3c-3): applied_plugin_catalog_config")
}

/// Go `loadPluginCatalogWithState` (RIIR-NEEDS(3c-3)).
pub fn load_plugin_catalog_with_state(cfg: &Config, db: Option<&Db>) -> PluginCatalog {
    #[cfg(test)]
    if let Some(catalog) = super::test_support::test_catalog_override(cfg, db) {
        return catalog;
    }
    todo!("RIIR-NEEDS(3c-3): load_plugin_catalog_with_state")
}

/// Go `loadPluginCatalogWithControlRegistrationAndState` (RIIR-NEEDS(3c-10)):
/// faithful without a config (Go's catalog then holds only the builtin
/// plugin, which no host lookup accepts).
pub fn load_plugin_catalog_with_control_registration_and_state(cfg: Option<&Config>, db: Option<&Db>) -> PluginCatalog {
    if cfg.is_none() {
        return PluginCatalog::default();
    }
    #[cfg(test)]
    if let Some(catalog) = cfg.and_then(|cfg| super::test_support::test_catalog_override(cfg, db)) {
        return catalog;
    }
    todo!("RIIR-NEEDS(3c-10): load_plugin_catalog_with_control_registration_and_state")
}

/// Go's controller assertions on the `*ProcessManager` passed to
/// `newPluginControlRuntime` (RIIR-NEEDS(3c-10, 3c-3, 3d-1)): the process
/// manager's map controller and appliers are other groups'; until they
/// land it is recorded for the catalog lookups only.
pub fn plugin_control_controllers_for_process_manager(pm: Weak<crate::procmgr::ProcessManager>) -> PluginControlControllers {
    PluginControlControllers { process_manager: Some(pm), ..Default::default() }
}

/// Go `validatePluginActionRequest` (api_plugin_data.go, RIIR-NEEDS(3d-3)):
/// faithful for actions without a request schema.
pub fn validate_plugin_action_request(action: &PluginAction, payload: &[u8]) -> Result<()> {
    if payload.len() as i64 > crate::plugin_manifest::pending::plugin_action_max_payload_bytes(action) {
        return Err(anyhow!("payload exceeds action max_payload_bytes"));
    }
    if !action.request_schema.is_empty() {
        todo!("RIIR-NEEDS(3d-3): validate_plugin_action_request schema")
    }
    Ok(())
}

/// Go `validatePluginActionResponse` (RIIR-NEEDS(3d-3)): faithful for
/// actions without a response schema.
pub fn validate_plugin_action_response(action: &PluginAction, value: &GoValue) -> Result<()> {
    if !action.response_schema.is_empty() {
        todo!("RIIR-NEEDS(3d-3): validate_plugin_action_response schema")
    }
    Ok(())
}

// ======== 3d-3: api_plugin_data.go (faithful) ========

pub const PLUGIN_RESOURCE_LIST_DEFAULT_LIMIT: i64 = 1000;
pub const PLUGIN_RESOURCE_LIST_HARD_LIMIT: i64 = 5000;

/// Go `pluginRecordListPage`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PluginRecordListPage {
    pub limit: i64,
    pub offset: i64,
}

/// Go `normalizePluginRecordListPage` (RIIR-NEEDS(3d-3), faithful).
pub fn normalize_plugin_record_list_page(limit: i64, has_limit: bool, offset: i64, has_offset: bool) -> Result<PluginRecordListPage> {
    let limit = if has_limit { limit } else { PLUGIN_RESOURCE_LIST_DEFAULT_LIMIT };
    let offset = if has_offset { offset } else { 0 };
    if limit <= 0 || limit > PLUGIN_RESOURCE_LIST_HARD_LIMIT {
        return Err(anyhow!("limit must be between 1 and {PLUGIN_RESOURCE_LIST_HARD_LIMIT}"));
    }
    if offset < 0 {
        return Err(anyhow!("offset must be >= 0"));
    }
    Ok(PluginRecordListPage { limit, offset })
}

/// Go `url.PathUnescape`.
fn path_unescape(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = |b: u8| (b as char).to_digit(16);
            match (bytes.get(i + 1).and_then(|b| hex(*b)), bytes.get(i + 2).and_then(|b| hex(*b))) {
                (Some(hi), Some(lo)) => {
                    out.push((hi * 16 + lo) as u8);
                    i += 3;
                }
                _ => return Err(anyhow!("invalid URL escape")),
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Go `pluginPathToken` (RIIR-NEEDS(3d-3), faithful).
pub fn plugin_path_token(value: &str) -> Result<String> {
    let decoded = path_unescape(go_trim_space(value)).map_err(|_| anyhow!("invalid path token"))?;
    let decoded = go_trim_space(&veer_gocompat::strings::to_lower(&decoded)).to_string();
    if !plugin_token_matches(&decoded) {
        return Err(anyhow!("token must match {PLUGIN_TOKEN_PATTERN}"));
    }
    Ok(decoded)
}

/// Go `canonicalPluginRecordJSON` (RIIR-NEEDS(3d-3), faithful).
pub fn canonical_plugin_record_json(raw: &[u8]) -> Result<String> {
    if raw.is_empty() {
        return Err(anyhow!("data is required"));
    }
    if !json::valid(raw) {
        return Err(anyhow!("data must be valid json"));
    }
    let mut decoder = json::Decoder::new(raw);
    decoder.use_number();
    let mut value = GoValue::Nil;
    if decoder.decode(&mut value).is_err() {
        return Err(anyhow!("data must be valid json"));
    }
    let out = json::marshal(&value).map_err(|err| anyhow!("marshal json: {err}"))?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Go `pluginResourceMaxRecordBytes` (faithful).
pub fn plugin_resource_max_record_bytes(resource: &PluginResource) -> i64 {
    if resource.max_record_bytes <= 0 {
        PLUGIN_RESOURCE_DEFAULT_MAX_RECORD_BYTES
    } else {
        resource.max_record_bytes
    }
}

/// Go `pluginResourceMaxRecords` (faithful).
pub fn plugin_resource_max_records(resource: &PluginResource) -> i64 {
    if resource.max_records <= 0 {
        PLUGIN_RESOURCE_DEFAULT_MAX_RECORDS
    } else {
        resource.max_records
    }
}

/// Go `pluginRecordDataJSON` (RIIR-NEEDS(3d-3), faithful).
pub fn plugin_record_data_json(raw: &[u8], resource: &PluginResource) -> Result<String> {
    if raw.is_empty() {
        return Err(anyhow!("data is required"));
    }
    let out = canonical_plugin_record_json(raw)?;
    if out.len() as i64 > plugin_resource_max_record_bytes(resource) {
        return Err(anyhow!("data exceeds resource max_record_bytes"));
    }
    crate::plugin_schema::validate_plugin_schema(&resource.schema_digest, &resource.schema, out.as_bytes())
        .map_err(|err| anyhow!("resource {} data {err:#}", resource.id))?;
    Ok(out)
}

/// Go `pluginRecordDataJSONForUpdate` (RIIR-NEEDS(3d-3), faithful without
/// secret fields).
pub fn plugin_record_data_json_for_update(raw: &[u8], resource: &PluginResource, existing_data_json: &str) -> Result<String> {
    let data_json = plugin_record_data_json(raw, resource)?;
    if resource.secret_fields.is_empty() {
        return Ok(data_json);
    }
    todo!("RIIR-NEEDS(3c-11): merge_plugin_secret_fields_for_update")
}

/// Go `redactPluginResourceData` (RIIR-NEEDS(3d-3), faithful without
/// secret fields).
pub fn redact_plugin_resource_data(data_json: &str, resource: &PluginResource) -> Vec<u8> {
    if go_trim_space(data_json).is_empty() {
        return b"null".to_vec();
    }
    if resource.secret_fields.is_empty() {
        return data_json.as_bytes().to_vec();
    }
    todo!("RIIR-NEEDS(3c-11): transform_plugin_secret_fields")
}

/// Go `pluginResourceAllows` (RIIR-NEEDS(3d-3), faithful).
pub fn plugin_resource_allows(resource: &PluginResource, method: &str) -> bool {
    let method = go_trim_space(&veer_gocompat::strings::to_lower(method)).to_string();
    resource.methods.iter().any(|value| *value == method)
}

/// Go `pluginResourceControlAllows` (RIIR-NEEDS(3d-3), faithful).
pub fn plugin_resource_control_allows(resource: &PluginResource, method: &str) -> bool {
    if resource.control_methods.is_empty() {
        return plugin_resource_allows(resource, method);
    }
    let method = go_trim_space(&veer_gocompat::strings::to_lower(method)).to_string();
    resource.control_methods.iter().any(|value| *value == method)
}

// ======== 3c-8: plugin_resource_migration.go ========

/// Go `newPluginPackageID` (plugin_package_trust.go, RIIR-NEEDS(3c-13), faithful).
pub fn new_plugin_package_id() -> Result<String> {
    let mut raw = [0u8; 16];
    fill_random(&mut raw)?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

/// Go `commitPluginResourceMigrationTransaction` (RIIR-NEEDS(3c-8),
/// faithful when the transaction staged nothing).
pub fn commit_plugin_resource_migration_transaction(db: &Db, transaction_id: &str) -> Result<()> {
    if transaction_id.is_empty() {
        return Ok(());
    }
    let migrations = veer_store::get_plugin_resource_migrations(db, transaction_id)?;
    if migrations.is_empty() {
        return Ok(());
    }
    todo!("RIIR-NEEDS(3c-8): commit_plugin_resource_migration_transaction")
}

/// Go `rollbackPluginResourceMigrationTransaction` (RIIR-NEEDS(3c-8),
/// faithful when the transaction staged nothing).
pub fn rollback_plugin_resource_migration_transaction(db: &Db, transaction_id: &str) -> Result<()> {
    if transaction_id.is_empty() {
        return Ok(());
    }
    let migrations = veer_store::get_plugin_resource_migrations(db, transaction_id)?;
    if migrations.is_empty() {
        return Ok(());
    }
    todo!("RIIR-NEEDS(3c-8): rollback_plugin_resource_migration_transaction")
}

/// Go `ensurePluginResourceSchema` (RIIR-NEEDS(3c-8)): faithful when the
/// stored schema state already matches the resource.
pub fn ensure_plugin_resource_schema(rt: &PluginControlManager, plugin: &LoadedPlugin, resource: &PluginResource, transaction_id: &str) -> Result<()> {
    let db = rt.db.as_ref().expect("checked by the caller");
    let state = veer_store::plugin_resource_schema_state_or_nil(db, plugin.id(), &resource.id)?;
    if let Some(state) = &state {
        if state.status != "active" || !state.transaction_id.is_empty() {
            if state.status == "pending" && state.transaction_id == transaction_id && state.schema_version == resource.schema_version && state.schema_digest == resource.schema_digest {
                return Ok(());
            }
            return Err(anyhow!("another migration {} is pending", state.transaction_id));
        }
        if state.schema_version == resource.schema_version {
            if state.schema_digest != resource.schema_digest {
                return Err(anyhow!("schema changed without increasing schema_version {}", resource.schema_version));
            }
            return Ok(());
        }
    }
    todo!("RIIR-NEEDS(3c-8): ensure_plugin_resource_schema staging for {}/{}", plugin.id(), resource.id)
}

/// Go `pluginControlManager.preparePluginResourceMutation` (RIIR-NEEDS(3c-8)).
pub fn prepare_plugin_resource_mutation(rt: &PluginControlManager, transaction_id: &str, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<()> {
    let Some(db) = rt.db.as_ref() else { return Err(anyhow!("plugin resource store is unavailable")) };
    if transaction_id.is_empty() {
        return veer_store::ensure_plugin_resource_mutation_allowed(db, plugin.id(), &resource.id);
    }
    if rt.current_plugin_resource_migration_transaction() != transaction_id {
        return Err(anyhow!("plugin resource migration transaction is no longer active"));
    }
    let state = veer_store::plugin_resource_schema_state_or_nil(db, plugin.id(), &resource.id)?;
    if let Some(state) = &state {
        if state.status != "active" || !state.transaction_id.is_empty() {
            return veer_store::ensure_plugin_resource_mutation_allowed_for_transaction(db, plugin.id(), &resource.id, transaction_id);
        }
    }
    todo!("RIIR-NEEDS(3c-8): stage_plugin_resource_migration journal for {}/{}", plugin.id(), resource.id)
}

// ======== 3c-8: plugin_resource_ownership.go ========

/// Go `cleanupInactivePluginOwnedResources` (RIIR-NEEDS(3c-8)): Go returns
/// nothing without a net admin, and the net admin is 3c-6's.
pub fn cleanup_inactive_plugin_owned_resources(rt: &PluginControlManager, active: &BTreeMap<String, LoadedPlugin>) -> Vec<(String, anyhow::Error)> {
    Vec::new()
}

// ======== 3c-7: plugin_control_net_journal.go ========

/// Go `recoverPendingPluginNetTransactions` (RIIR-NEEDS(3c-7)): faithful
/// when the journal is empty.
pub fn recover_pending_plugin_net_transactions(db: Option<&Db>, ext: &PluginControlManagerExt) -> Result<()> {
    let Some(db) = db else { return Ok(()) };
    if veer_store::get_plugin_net_transactions(db)?.is_empty() {
        return Ok(());
    }
    todo!("RIIR-NEEDS(3c-7): recover_pending_plugin_net_transactions")
}

// ======== 3c-5: plugin_control_events.go, plugin_control_ring.go, plugin_control_metrics.go ========

/// Go `pluginControlBusEvent` (RIIR-NEEDS(3c-5), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginControlBusEvent {
    pub topic: String,
    pub subscription_id: String,
    pub sequence: u64,
    pub published_at: String,
    pub source_plugin: String,
    pub target_plugin: String,
    pub resource_id: String,
    pub schema_version: i64,
    pub payload: Vec<u8>,
    pub delivery_id: String,
    pub delivery_attempt: i64,
    pub delivery_max_attempts: i64,
    pub durable: bool,
}

/// Go `reconcilePluginEventSubscriptions` (RIIR-NEEDS(3c-5)): faithful
/// when no plugin subscribes.
pub fn reconcile_plugin_event_subscriptions(rt: &PluginControlManager, active: &BTreeMap<String, LoadedPlugin>) {
    if active.values().all(|plugin| plugin.event_subscriptions.is_empty()) {
        return;
    }
    todo!("RIIR-NEEDS(3c-5): reconcile_plugin_event_subscriptions")
}

/// Go `stopAllPluginRingSubscriptions` (RIIR-NEEDS(3c-5)): none run yet.
pub fn stop_all_plugin_ring_subscriptions(rt: &PluginControlManager) {}

/// Go `reconcilePluginRingSubscriptions` (RIIR-NEEDS(3c-5)): faithful when
/// no plugin subscribes.
pub fn reconcile_plugin_ring_subscriptions(rt: &PluginControlManager, plugins: &BTreeMap<String, LoadedPlugin>, snapshot: &PluginRuntimeSnapshot) {
    if plugins.values().all(|plugin| plugin.ring_subscriptions.is_empty()) {
        return;
    }
    todo!("RIIR-NEEDS(3c-5): reconcile_plugin_ring_subscriptions")
}

/// Go `publishPluginLifecycleChanges` (RIIR-NEEDS(3c-5)): no subscriber
/// can exist before 3c-5's event bus.
pub fn publish_plugin_lifecycle_changes(rt: &PluginControlManager, previous: Option<&BTreeMap<String, LoadedPlugin>>, active: &BTreeMap<String, LoadedPlugin>) {}

/// Go `publishPluginResourceChanged` (RIIR-NEEDS(3c-5)): no subscriber
/// can exist before 3c-5's event bus.
pub fn publish_plugin_resource_changed(rt: Option<&PluginControlManager>, source: &str, plugin: &LoadedPlugin, resource: &PluginResource, operation: &str, key: &str) {}

/// Go `clearInactivePluginMetrics` (RIIR-NEEDS(3c-5)): no metrics yet.
pub fn clear_inactive_plugin_metrics(rt: &PluginControlManager, active: &BTreeMap<String, LoadedPlugin>) {}

/// Go `clearPluginMetrics` (RIIR-NEEDS(3c-5)): no metrics yet.
pub fn clear_plugin_metrics(rt: &PluginControlManager, plugin_id: &str) {}

/// Go `pluginRingReadConflictError` (RIIR-NEEDS(3c-5)): faithful when the
/// plugin has no ring subscriptions.
pub fn plugin_ring_read_conflict_error(plugin: &LoadedPlugin, object_id: &str, map_name: &str) -> Result<()> {
    if plugin.ring_subscriptions.is_empty() {
        return Ok(());
    }
    todo!("RIIR-NEEDS(3c-5): plugin_ring_read_conflict_error")
}

pub const PLUGIN_CONTROL_MAP_SCAN_DEFAULT_ENTRIES: i64 = 64;
pub const PLUGIN_CONTROL_MAP_SCAN_MAX_ENTRIES: i64 = 256;
pub const PLUGIN_CONTROL_MAP_SCAN_DEFAULT_BYTES: i64 = 256 << 10;
pub const PLUGIN_CONTROL_MAP_SCAN_MAX_BYTES: i64 = 1 << 20;
pub const PLUGIN_CONTROL_RING_DEFAULT_RECORDS: i64 = 64;
pub const PLUGIN_CONTROL_RING_MAX_RECORDS: i64 = 256;
pub const PLUGIN_CONTROL_RING_DEFAULT_BYTES: i64 = 256 << 10;
pub const PLUGIN_CONTROL_RING_MAX_BYTES: i64 = 1 << 20;

/// Go `pluginEBPFMapScanRequest` (plugin_ebpf_maps.go, RIIR-NEEDS(3c-10), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginEBPFMapScanRequest {
    pub cursor: Vec<u8>,
    pub limit: i64,
    pub max_bytes: i64,
}

/// Go `pluginEBPFMapScanEntry` (RIIR-NEEDS(3c-10), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginEBPFMapScanEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// Go `pluginEBPFMapScanResult` (RIIR-NEEDS(3c-10), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginEBPFMapScanResult {
    pub entries: Vec<PluginEBPFMapScanEntry>,
    pub cursor: Vec<u8>,
    pub done: bool,
}

/// Go `pluginEBPFRingReadRequest` (RIIR-NEEDS(3c-10), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginEBPFRingReadRequest {
    pub max_records: i64,
    pub max_bytes: i64,
    pub timeout_ms: i64,
}

/// Go `pluginEBPFRingRecord` (RIIR-NEEDS(3c-10), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginEBPFRingRecord {
    pub raw_sample: Vec<u8>,
    pub remaining: i64,
}

/// Go `pluginEBPFRingReadResult` (RIIR-NEEDS(3c-10), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginEBPFRingReadResult {
    pub records: Vec<PluginEBPFRingRecord>,
    pub bytes: i64,
    pub dropped_records: u64,
    pub remaining: i64,
    pub timed_out: bool,
    pub limit_reached: bool,
}

/// Go `pluginEBPFMapScanController` (RIIR-NEEDS(3c-10)).
pub trait PluginEBPFMapScanController: Send + Sync {
    fn scan_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFMapScanRequest) -> Result<PluginEBPFMapScanResult>;
}

/// Go `pluginEBPFRingReadController` (RIIR-NEEDS(3c-10)).
pub trait PluginEBPFRingReadController: Send + Sync {
    fn read_plugin_ring_buffer(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFRingReadRequest) -> Result<PluginEBPFRingReadResult>;
}

/// Go `pluginEBPFMapTransactionController` (RIIR-NEEDS(3c-10)); the
/// request is 3c-5's (plugin_control_ebpf_transaction.go).
pub trait PluginEBPFMapTransactionController: Send + Sync {}

/// Go `pluginControlSocketEvent` (RIIR-NEEDS(3c-7)): the payload the worker
/// queue budgets count; the rest is 3c-7's.
#[derive(Debug, Clone, Default)]
pub struct PluginControlSocketEvent {
    pub payload: Vec<u8>,
}

/// Go `pluginControlSocketEventObject` (RIIR-NEEDS(3c-7)).
pub fn plugin_control_socket_event_object(event: &PluginControlSocketEvent) -> GoValue {
    todo!("RIIR-NEEDS(3c-7): plugin_control_socket_event_object")
}

// ======== the parts of the manager other groups own ========

/// What later groups add to `pluginControlManager` (Go fields `circuitMu`
/// and `controlCircuits` (3c-3), `logMu` and the log buffers (3c-5), the
/// transports and registries (3c-6/3c-7/3c-11), the secret and blob stores
/// (3c-11), the native worker pool (3c-4)).
#[derive(Default)]
pub struct PluginControlManagerExt {
    pub circuits: Mutex<HashMap<String, PluginControlCircuitRuntime>>,
    pub logs: Mutex<PluginLogs>,
    pub l2_transport: Mutex<Option<Arc<dyn PluginControlL2Transport>>>,
    pub udp_transport: Mutex<Option<Arc<dyn PluginControlUDPTransport>>>,
}

impl PluginControlManagerExt {
    /// Go's construction of these fields in `newPluginControlRuntime`.
    pub fn new(db: Option<&Db>, cfg: Option<&Config>) -> PluginControlManagerExt {
        // RIIR-NEEDS(3c-7): newPluginControlL2Transport/newPluginControlUDPTransport;
        // RIIR-NEEDS(3c-11): newPluginSecretStore, process registry;
        // RIIR-NEEDS(3c-7): socket registry; RIIR-NEEDS(3c-6): net admin;
        // RIIR-NEEDS(3c-5): log persistence; RIIR-NEEDS(3c-4): native pool.
        PluginControlManagerExt::default()
    }
}

/// Go's `processRegistry.setStateNotifier` wiring (RIIR-NEEDS(3c-11)).
pub fn install_plugin_control_manager_ext(manager: &Arc<PluginControlManager>) {}

/// Go's per-plugin cleanup of `Reconcile` for a plugin no longer active
/// (process, socket registries and blob uploads; RIIR-NEEDS(3c-11, 3c-7,
/// 3c-5)): none exist yet.
pub fn close_plugin_external_state(rt: &PluginControlManager, plugin_id: &str) {}

/// Go's `socketRegistry.CloseInactive` and blob `AbortPlugin` of
/// `Reconcile` (RIIR-NEEDS(3c-7, 3c-5)): none exist yet.
pub fn close_inactive_plugin_external_state(rt: &PluginControlManager, active: &BTreeMap<String, LoadedPlugin>, previous: Option<&BTreeMap<String, LoadedPlugin>>) {}

/// Go's `socketRegistry.CloseInactive` (RIIR-NEEDS(3c-7)).
pub fn close_inactive_plugin_sockets(rt: &PluginControlManager, active: &BTreeMap<String, LoadedPlugin>) {}

/// Go's per-plugin cleanup of `deactivatePluginControl` (event and ring
/// subscriptions, circuits, processes, sockets, blobs).
pub fn deactivate_plugin_external_state(rt: &PluginControlManager, plugin_id: &str) {
    rt.ext.circuits.lock().retain(|_, circuit| circuit.plugin_id != plugin_id);
}

/// Go's socket and blob generation cleanup of a replaced VM (RIIR-NEEDS(3c-7, 3c-5)).
pub fn close_plugin_generation(rt: &PluginControlManager, plugin_id: &str, key: &str) {}

/// Go's cleanup of `Close` for the parts other groups own.
pub fn close_plugin_control_manager_ext(rt: &PluginControlManager) {
    rt.ext.circuits.lock().clear();
    rt.ext.logs.lock().buffers.clear();
}

/// Go's per-plugin additions to `Snapshot` (operations 3c-5, leases 3c-8,
/// event bus 3c-5, rings 3c-5, health 3c-3, isolation 3c-4, metrics 3c-5).
pub fn complete_plugin_runtime_snapshot(rt: &PluginControlManager, plugins: &BTreeMap<String, LoadedPlugin>, plugin_ids: &[String], states: &mut BTreeMap<String, PluginRuntimeState>) {
    // RIIR-NEEDS(3c-3, 3c-4, 3c-5, 3c-8): the health, isolation, event,
    // ring, operation, lease and metric views of each plugin.
}


// ======== 3c-11: plugin_secrets.go ========

/// Go `migratePluginSecretsForPlugin` step of `Reconcile` (RIIR-NEEDS(3c-11)):
/// Go skipped it without a store; there is none until 3c-11.
pub fn migrate_plugin_secrets_for_plugin(rt: &PluginControlManager, plugin: &LoadedPlugin) -> std::result::Result<(), (&'static str, String)> {
    Ok(())
}

fn uses_secret_store(resource: &PluginResource) -> bool {
    resource.id == PLUGIN_CONTROL_SECRET_RESOURCE_ID || !resource.secret_fields.is_empty()
}

fn plugin_secret_store_or_throw(host: &PluginControlHost, api: &str) -> HostResult<()> {
    if host.runtime().is_none() {
        throwf!("{api}: plugin secret store is unavailable");
    }
    todo!("RIIR-NEEDS(3c-11): plugin secret store for {api}")
}

/// Go `decryptPluginRecord` (RIIR-NEEDS(3c-11)): faithful for resources
/// without secrets and for a host without a runtime.
pub fn decrypt_plugin_record(host: &PluginControlHost, record: PluginRecord, resource: &PluginResource, api: &str) -> HostResult<PluginRecord> {
    if !uses_secret_store(resource) {
        return Ok(record);
    }
    plugin_secret_store_or_throw(host, api)?;
    unreachable!()
}

/// Go `decryptPluginRecords` (RIIR-NEEDS(3c-11)).
pub fn decrypt_plugin_records(host: &PluginControlHost, records: Vec<PluginRecord>, resource: &PluginResource, api: &str) -> HostResult<Vec<PluginRecord>> {
    if !uses_secret_store(resource) {
        return Ok(records);
    }
    plugin_secret_store_or_throw(host, api)?;
    unreachable!()
}

/// Go `encryptPluginRecordData` (RIIR-NEEDS(3c-11)).
pub fn encrypt_plugin_record_data(host: &PluginControlHost, plugin_id: &str, resource: &PluginResource, key: &str, data_json: &str, api: &str) -> HostResult<String> {
    if !uses_secret_store(resource) {
        return Ok(data_json.to_string());
    }
    plugin_secret_store_or_throw(host, api)?;
    unreachable!()
}

// ======== 3c-5: plugin_control_logs.go (faithful, without persistence) ========

const PLUGIN_LOG_MAX_ENTRIES_PER_PLUGIN: usize = 500;
const PLUGIN_LOG_MAX_FIELDS_BYTES: usize = 8 << 10;
const PLUGIN_LOG_RATE_WINDOW: Duration = Duration::from_secs(1);
const PLUGIN_LOG_RATE_LIMIT: i64 = 100;
const PLUGIN_LOG_DEFAULT_LIST_LIMIT: usize = 100;
const PLUGIN_LOG_MAX_LIST_LIMIT: usize = 500;

/// Go `pluginLogBuffer`.
#[derive(Default)]
pub struct PluginLogBuffer {
    pub entries: Vec<PluginLogEntry>,
    pub dropped: u64,
    pub total_entries: u64,
    window_start: Option<Instant>,
    window_count: i64,
}

/// Go's log fields of the manager (`logMu`, `pluginLogs`, `pluginLogSequence`).
#[derive(Default)]
pub struct PluginLogs {
    pub buffers: HashMap<String, PluginLogBuffer>,
    pub sequence: u64,
}

/// Go `appendPluginLog` (RIIR-NEEDS(3c-5), faithful; persistence is 3c-5's).
pub fn append_plugin_log(rt: &PluginControlManager, mut entry: PluginLogEntry) -> bool {
    if entry.plugin_id.is_empty() {
        return false;
    }
    let now = Instant::now();
    let mut logs = rt.ext.logs.lock();
    let buffer = logs.buffers.entry(entry.plugin_id.clone()).or_default();
    if buffer.window_start.is_none_or(|start| now.duration_since(start) >= PLUGIN_LOG_RATE_WINDOW) {
        buffer.window_start = Some(now);
        buffer.window_count = 0;
    }
    if buffer.window_count >= PLUGIN_LOG_RATE_LIMIT {
        buffer.dropped += 1;
        return false;
    }
    buffer.window_count += 1;
    logs.sequence += 1;
    entry.sequence = logs.sequence;
    entry.created_at = veer_gocompat::time::GoTime::now().utc().format_rfc3339_nano();
    entry.level = normalize_plugin_log_level(&entry.level);
    entry.message = bounded_plugin_control_health_error(&entry.message);
    entry.fields = sanitize_plugin_log_fields(Some(entry.fields.clone().into_map()), 0).map(Into::into).unwrap_or_else(json::GoMap::nil);
    let buffer = logs.buffers.get_mut(&entry.plugin_id).expect("inserted above");
    buffer.total_entries += 1;
    if buffer.entries.len() >= PLUGIN_LOG_MAX_ENTRIES_PER_PLUGIN {
        buffer.entries.remove(0);
    }
    buffer.entries.push(entry);
    true
}

/// Go `pluginLogEntries` (RIIR-NEEDS(3c-5), faithful without persistence):
/// the newest `limit` entries at `level` (or all levels).
pub fn plugin_log_entries(rt: &PluginControlManager, plugin_id: &str, level: &str, limit: usize) -> Vec<PluginLogEntry> {
    let limit = if limit == 0 || limit > PLUGIN_LOG_MAX_LIST_LIMIT { PLUGIN_LOG_DEFAULT_LIST_LIMIT } else { limit };
    let level = go_trim_space(&veer_gocompat::strings::to_lower(level)).to_string();
    let logs = rt.ext.logs.lock();
    let Some(buffer) = logs.buffers.get(plugin_id) else { return Vec::new() };
    let mut out: Vec<PluginLogEntry> = buffer.entries.iter().rev().filter(|entry| level.is_empty() || entry.level == level).take(limit).cloned().collect();
    out.reverse();
    out
}

/// Go `pluginControlFailureLogEntry` (RIIR-NEEDS(3c-5), faithful).
pub fn plugin_control_failure_log_entry(plugin: &LoadedPlugin, worker: &str, event: &PluginControlEvent, err: &anyhow::Error) -> PluginLogEntry {
    let mut fields = json::GoMap::new();
    fields.insert("kind".to_string(), GoValue::String(event.kind.clone()));
    PluginLogEntry {
        plugin_id: plugin.id().to_string(),
        level: "error".to_string(),
        message: format!("{err:#}"),
        event: plugin_control_circuit_key(event),
        worker: worker.to_string(),
        fields,
        ..Default::default()
    }
}

fn normalize_plugin_log_level(level: &str) -> String {
    let level = go_trim_space(&veer_gocompat::strings::to_lower(level)).to_string();
    match level.as_str() {
        "debug" | "info" | "warn" | "error" => level,
        _ => "info".to_string(),
    }
}

fn plugin_log_sensitive_field(key: &str) -> bool {
    let key = go_trim_space(&veer_gocompat::strings::to_lower(key)).replace('-', "_");
    matches!(
        key.as_str(),
        "authorization" | "cookie" | "password" | "passwd" | "private_key" | "secret" | "token" | "api_key" | "web_token" | "access_token" | "refresh_token"
    ) || key.ends_with("_password")
        || key.ends_with("_secret")
        || key.ends_with("_token")
}

/// Go `sanitizePluginLogFields`.
fn sanitize_plugin_log_fields(fields: Option<BTreeMap<String, GoValue>>, depth: i64) -> Option<BTreeMap<String, GoValue>> {
    let fields = fields?;
    if depth > 8 {
        return None;
    }
    Some(
        fields
            .into_iter()
            .map(|(key, value)| {
                if plugin_log_sensitive_field(&key) {
                    (key, GoValue::String("__redacted__".to_string()))
                } else {
                    (key, sanitize_plugin_log_value(value, depth + 1))
                }
            })
            .collect(),
    )
}

fn sanitize_plugin_log_value(value: GoValue, depth: i64) -> GoValue {
    if depth > 8 {
        return GoValue::String("__truncated__".to_string());
    }
    match value {
        GoValue::Object(map) => sanitize_plugin_log_fields(Some(map), depth).map(GoValue::Object).unwrap_or(GoValue::Nil),
        GoValue::Array(items) => GoValue::Array(items.into_iter().map(|item| sanitize_plugin_log_value(item, depth + 1)).collect()),
        other => other,
    }
}

/// Go `structuredPluginLogMessage`.
fn structured_plugin_log_message(call: &FunctionCall) -> (String, Option<BTreeMap<String, GoValue>>) {
    let mut arguments: &[Value] = &call.arguments;
    let mut fields: Option<BTreeMap<String, GoValue>> = None;
    if arguments.len() > 1 {
        if let GoValue::Object(candidate) = arguments[arguments.len() - 1].export() {
            fields = sanitize_plugin_log_fields(Some(candidate), 0);
            arguments = &arguments[..arguments.len() - 1];
        }
    }
    let parts: Vec<String> = arguments.iter().filter(|arg| !arg.is_undefined()).map(|arg| arg.string()).collect();
    let mut message = bounded_plugin_control_health_error(&parts.join(" "));
    if message.is_empty() {
        message = "plugin log".to_string();
    }
    if let Some(map) = &fields {
        if !map.is_empty() {
            match json::marshal(&GoValue::Object(map.clone())) {
                Ok(raw) if raw.len() <= PLUGIN_LOG_MAX_FIELDS_BYTES => {}
                _ => fields = Some([("_truncated".to_string(), GoValue::Bool(true))].into_iter().collect()),
            }
        }
    }
    (message, fields)
}

/// Go `writePluginLog` (RIIR-NEEDS(3c-5), faithful).
pub fn write_plugin_log(host: &PluginControlHost, level: &str, call: &FunctionCall) {
    let (message, fields) = structured_plugin_log_message(call);
    let plugin = host.plugin();
    let event = host.state.lock().event_stack.last().cloned().unwrap_or_default();
    let entry = PluginLogEntry {
        plugin_id: plugin.id().to_string(),
        level: level.to_string(),
        message: message.clone(),
        fields: fields.clone().map(Into::into).unwrap_or_else(json::GoMap::nil),
        worker: host.worker_name.clone(),
        event,
        ..Default::default()
    };
    if let Some(rt) = host.runtime() {
        append_plugin_log(&rt, entry);
    }
    match fields.filter(|fields| !fields.is_empty()) {
        None => log::printf!("plugin {} {}: {}", plugin.id(), level, message),
        Some(fields) => {
            let raw = json::marshal(&GoValue::Object(fields)).unwrap_or_default();
            log::printf!("plugin {} {}: {} fields={}", plugin.id(), level, message, String::from_utf8_lossy(&raw));
        }
    }
}

// ======== crypto (Go standard library) ========

/// Go `md5.Sum`.
pub fn md5_digest(data: &[u8]) -> [u8; 16] {
    use md5::Digest;
    md5::Md5::digest(data).into()
}

/// Go `crypto/rand.Read`.
pub fn fill_random(out: &mut [u8]) -> Result<()> {
    getrandom::fill(out).map_err(|err| anyhow!("{err}"))
}

// ======== Go path/filepath with the platform's rules ========

/// Go `filepath.IsAbs`.
pub fn filepath_is_abs(path: &str) -> bool {
    std::path::Path::new(path).is_absolute() || (cfg!(not(unix)) && path.starts_with('/'))
}

/// Go `filepath.Abs`.
pub fn filepath_abs(path: &str) -> Result<String> {
    if cfg!(unix) {
        return veer_gocompat::filepath::abs(path).map_err(|err| anyhow!("{err}"));
    }
    let joined = if std::path::Path::new(path).is_absolute() { std::path::PathBuf::from(path) } else { std::env::current_dir()?.join(path) };
    Ok(joined.to_string_lossy().into_owned())
}

/// Go `filepath.EvalSymlinks`.
pub fn filepath_eval_symlinks(path: &str) -> Result<String> {
    crate::plugin_object::eval_symlinks(path).map_err(|err| anyhow!("{err}"))
}

/// Go `filepath.Join`.
pub fn filepath_join(root: &str, rel: &str) -> String {
    if cfg!(unix) {
        return veer_gocompat::filepath::join(&[root, rel]);
    }
    let joined = std::path::Path::new(root).join(rel);
    let text = joined.to_string_lossy().replace('/', "\\");
    // Lexical clean of `..` the way filepath.Join would.
    let mut parts: Vec<&str> = Vec::new();
    for part in text.split('\\') {
        match part {
            "" | "." if !parts.is_empty() => {}
            ".." if parts.len() > 1 => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("\\")
}

/// Go `filepath.FromSlash`.
pub fn filepath_from_slash(path: &str) -> String {
    if cfg!(unix) {
        path.to_string()
    } else {
        path.replace('/', "\\")
    }
}

// ======== 3c-6/3c-7: plugin_control_net.go, plugin_control_l2.go, plugin_control_udp.go ========

pub const PLUGIN_CONTROL_L2_MAX_PAYLOAD_BYTES: usize = 64 << 10;
pub const PLUGIN_CONTROL_L2_DEFAULT_TIMEOUT: Duration = Duration::from_millis(100);
pub const PLUGIN_CONTROL_L2_MAX_TIMEOUT: Duration = Duration::from_secs(5);
pub const PLUGIN_CONTROL_L2_MAX_RECV_FRAMES: i64 = 64;
pub const PLUGIN_CONTROL_UDP_MAX_PAYLOAD_BYTES: usize = 64 << 10;
pub const PLUGIN_CONTROL_UDP_DEFAULT_TIMEOUT: Duration = Duration::from_millis(1000);
pub const PLUGIN_CONTROL_UDP_MAX_TIMEOUT: Duration = Duration::from_secs(30);

/// Go `pluginControlL2SendRequest` (RIIR-NEEDS(3c-7), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginControlL2SendRequest {
    pub namespace: String,
    pub interface: String,
    pub ether_type: u16,
    pub dst_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub has_src_mac: bool,
    pub payload: Vec<u8>,
}

/// Go `pluginControlL2RecvRequest` (RIIR-NEEDS(3c-7), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginControlL2RecvRequest {
    pub namespace: String,
    pub interface: String,
    pub ether_type: u16,
    pub timeout: Duration,
    pub max_bytes: i64,
    pub src_mac: [u8; 6],
    pub has_src_mac: bool,
    pub dst_mac: [u8; 6],
    pub has_dst_mac: bool,
    pub pppoe_code: u8,
    pub has_pppoe_code: bool,
    pub pppoe_session_id: u16,
    pub has_pppoe_session_id: bool,
}

/// Go `pluginControlL2RecvManyRequest` (RIIR-NEEDS(3c-7), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginControlL2RecvManyRequest {
    pub recv: PluginControlL2RecvRequest,
    pub max_frames: i64,
    pub idle_timeout: Duration,
}

/// Go `pluginControlL2ExchangeRequest` (RIIR-NEEDS(3c-7), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginControlL2ExchangeRequest {
    pub send: PluginControlL2SendRequest,
    pub recv: PluginControlL2RecvRequest,
}

/// Go `pluginControlL2ExchangeManyRequest` (RIIR-NEEDS(3c-7), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginControlL2ExchangeManyRequest {
    pub send: PluginControlL2SendRequest,
    pub recv: PluginControlL2RecvManyRequest,
}

/// Go `pluginControlL2Frame` (RIIR-NEEDS(3c-7), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginControlL2Frame {
    pub namespace: String,
    pub interface: String,
    pub if_index: i64,
    pub ether_type: u16,
    pub dst_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub payload: Vec<u8>,
    pub frame: Vec<u8>,
}

/// Go `pluginControlL2Transport` (RIIR-NEEDS(3c-7)).
pub trait PluginControlL2Transport: Send + Sync {
    fn send(&self, req: &PluginControlL2SendRequest) -> Result<()>;
    fn recv(&self, req: &PluginControlL2RecvRequest) -> Result<PluginControlL2Frame>;
    fn recv_many(&self, req: &PluginControlL2RecvManyRequest) -> Result<Vec<PluginControlL2Frame>>;
    fn exchange(&self, req: &PluginControlL2ExchangeRequest) -> Result<PluginControlL2Frame>;
    fn exchange_many(&self, req: &PluginControlL2ExchangeManyRequest) -> Result<Vec<PluginControlL2Frame>>;
}

/// Go `errPluginControlL2Timeout` (RIIR-NEEDS(3c-7)).
#[derive(Debug, Clone, Copy)]
pub struct PluginControlL2Timeout;

impl std::fmt::Display for PluginControlL2Timeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("raw l2 receive timed out")
    }
}

impl std::error::Error for PluginControlL2Timeout {}

pub fn is_plugin_control_l2_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.downcast_ref::<PluginControlL2Timeout>().is_some())
}

/// Go `pluginControlUDPSendRequest` (RIIR-NEEDS(3c-7), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginControlUDPSendRequest {
    pub namespace: String,
    pub interface: String,
    pub local_ip: Option<IpAddr>,
    pub local_port: i64,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: i64,
    pub payload: Vec<u8>,
    pub timeout: Duration,
}

/// Go `pluginControlUDPRecvRequest` (RIIR-NEEDS(3c-7), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginControlUDPRecvRequest {
    pub namespace: String,
    pub interface: String,
    pub local_ip: Option<IpAddr>,
    pub local_port: i64,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: i64,
    pub has_remote_filter: bool,
    pub timeout: Duration,
    pub max_bytes: i64,
}

/// Go `pluginControlUDPExchangeRequest` (RIIR-NEEDS(3c-7), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginControlUDPExchangeRequest {
    pub send: PluginControlUDPSendRequest,
    pub recv: PluginControlUDPRecvRequest,
}

/// Go `pluginControlUDPResult` (RIIR-NEEDS(3c-7), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginControlUDPResult {
    pub namespace: String,
    pub interface: String,
    pub local_addr: Option<PluginControlUDPAddr>,
    pub remote_addr: Option<PluginControlUDPAddr>,
    pub bytes: i64,
}

/// Go `pluginControlUDPDatagram` (RIIR-NEEDS(3c-7), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginControlUDPDatagram {
    pub namespace: String,
    pub interface: String,
    pub local_addr: Option<PluginControlUDPAddr>,
    pub remote_addr: Option<PluginControlUDPAddr>,
    pub payload: Vec<u8>,
}

/// Go `pluginControlUDPTransport` (RIIR-NEEDS(3c-7)).
pub trait PluginControlUDPTransport: Send + Sync {
    fn send(&self, req: &PluginControlUDPSendRequest) -> Result<PluginControlUDPResult>;
    fn recv(&self, req: &PluginControlUDPRecvRequest) -> Result<PluginControlUDPDatagram>;
    fn exchange(&self, req: &PluginControlUDPExchangeRequest) -> Result<PluginControlUDPDatagram>;
}

/// Go `errPluginControlUDPTimeout` (RIIR-NEEDS(3c-7)).
#[derive(Debug, Clone, Copy)]
pub struct PluginControlUDPTimeout;

impl std::fmt::Display for PluginControlUDPTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("udp receive timed out")
    }
}

impl std::error::Error for PluginControlUDPTimeout {}

pub fn is_plugin_control_udp_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.downcast_ref::<PluginControlUDPTimeout>().is_some())
}

/// Go `net.UDPAddr` as the UDP transport reports it (RIIR-NEEDS(3c-7)):
/// the IP may be nil, which Go prints as `<nil>` and `:port`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlUDPAddr {
    pub ip: Option<IpAddr>,
    pub port: i64,
    pub zone: String,
}

impl PluginControlUDPAddr {
    pub fn new(ip: Option<IpAddr>, port: i64) -> Self {
        Self { ip, port, zone: String::new() }
    }

    /// Go `net.IP.String()` of the address's IP.
    pub fn ip_string(&self) -> String {
        match &self.ip {
            Some(ip) => veer_sys::goip::ip_string(ip),
            None => "<nil>".to_string(),
        }
    }
}

impl From<SocketAddr> for PluginControlUDPAddr {
    fn from(addr: SocketAddr) -> Self {
        Self::new(Some(addr.ip()), addr.port() as i64)
    }
}

/// Go `(*net.UDPAddr).String()`.
pub fn go_udp_addr_string(addr: &PluginControlUDPAddr) -> String {
    let mut ip = match &addr.ip {
        Some(ip) => veer_sys::goip::ip_string(ip),
        None => String::new(),
    };
    if !addr.zone.is_empty() {
        ip = format!("{ip}%{}", addr.zone);
    }
    if ip.contains(':') {
        format!("[{ip}]:{}", addr.port)
    } else {
        format!("{ip}:{}", addr.port)
    }
}

/// Go `validatePluginControlInterfaceName` (RIIR-NEEDS(3c-6), faithful).
pub fn validate_plugin_control_interface_name(value: &str, field: &str) -> Result<()> {
    let value = go_trim_space(value);
    if value.is_empty() {
        return Err(anyhow!("{field} is required"));
    }
    let max = crate::plugin_manifest::pending::LINUX_INTERFACE_NAME_MAX_BYTES;
    if value.contains('\0') || value.contains(['/', '\\', ' ', '\t', '\r', '\n']) || value.len() > max {
        return Err(anyhow!("{field} contains invalid characters or exceeds {max} bytes"));
    }
    Ok(())
}

/// Go `normalizePluginControlRequestNamespace` (RIIR-NEEDS(3c-6), faithful).
pub fn normalize_plugin_control_request_namespace(namespace: &str) -> Result<String> {
    crate::plugin_manifest::pending::validate_plugin_control_namespace_name(namespace, true)
}

/// Go `netNamespaceObjectField` (RIIR-NEEDS(3c-6), faithful).
pub fn net_namespace_object_field(host: &PluginControlHost, obj: &hv::Object, operation: &str) -> HostResult<String> {
    let mut namespace = optional_string_object_field(obj, "namespace");
    if namespace.is_empty() {
        namespace = optional_string_object_field(obj, "netns");
    }
    match normalize_plugin_control_request_namespace(&namespace) {
        Ok(namespace) => Ok(namespace),
        Err(err) => throwf!("{operation}: {err:#}"),
    }
}

/// Go `requirePluginNetworkNamespace` (RIIR-NEEDS(3c-6)): faithful for the
/// host namespace; other namespaces need 3c-7's provider.
pub fn require_plugin_network_namespace(host: &PluginControlHost, namespace: &str, operation: &str) -> HostResult<String> {
    let namespace = match normalize_plugin_control_request_namespace(namespace) {
        Ok(namespace) => namespace,
        Err(err) => throwf!("{operation}: {err:#}"),
    };
    if namespace == "host" {
        return Ok(namespace);
    }
    require_namespace_access(host, &namespace, operation)?;
    host.require_permission("net.namespace")?;
    todo!("RIIR-NEEDS(3c-7): network namespace provider lookup of {namespace}")
}

/// Go `requireNamespaceAccess` (RIIR-NEEDS(3c-7), faithful).
pub fn require_namespace_access(host: &PluginControlHost, namespace: &str, api: &str) -> HostResult<String> {
    let namespace = crate::plugin_manifest::pending::normalize_plugin_control_namespace(namespace);
    if !plugin_control_has_namespace_access(&host.plugin(), &namespace) {
        throwf!("{api}: namespace_access for {namespace} is not declared");
    }
    Ok(namespace)
}

/// Go `requireNetAccess` (RIIR-NEEDS(3c-6), faithful).
pub fn require_net_access(host: &PluginControlHost, operation: &str, interface_name: &str, api: &str) -> HostResult<()> {
    if !plugin_control_has_net_access(&host.plugin(), operation, interface_name) {
        throwf!("{api}: net_access operation {operation} on interface {interface_name} is not declared");
    }
    Ok(())
}

/// Go `requireNetEndpointAccess` (RIIR-NEEDS(3c-6)).
pub fn require_net_endpoint_access(host: &PluginControlHost, operation: &str, interface_name: &str, host_name: &str, ip: Option<IpAddr>, port: i64, api: &str) -> HostResult<()> {
    match plugin_control_net_endpoint_authorized(&host.plugin(), operation, interface_name, host_name, ip, port) {
        Ok(()) => Ok(()),
        Err(err) => throwf!("{api}: {err:#}"),
    }
}

// ======== host methods of other groups: their gates, then RIIR-NEEDS ========

fn needs(group: &str, method: &str) -> ! {
    todo!("RIIR-NEEDS({group}): host method {method}")
}

/// Go `requireAnyPermission` (plugin_services.go, RIIR-NEEDS(3c-3), faithful).
fn require_any_permission(host: &PluginControlHost, api: &str, permissions: &[&str]) -> HostResult<()> {
    {
        let st = host.state.lock();
        if st.migration_phase {
            throwf!("{api} is unavailable during plugin resource migration");
        }
        if st.upgrade_phase {
            throwf!("{api} is unavailable during plugin upgrade snapshot/restore");
        }
        if st.registration_phase {
            throwf!("{api} is unavailable during plugin registration");
        }
    }
    let plugin = host.plugin();
    if permissions.iter().any(|permission| plugin_control_has_permission(&plugin, permission)) {
        return Ok(());
    }
    throwf!("{api} requires one of {}", permissions.join(", "));
}

/// Go `requireRuntimeHandlerPhase` (plugin_control_attachments.go, faithful).
fn require_runtime_handler_phase(host: &PluginControlHost, api: &str) -> HostResult<()> {
    let st = host.state.lock();
    if st.registration_phase {
        throwf!("{api} is unavailable during plugin registration");
    }
    if st.migration_phase {
        throwf!("{api} is unavailable during plugin resource migration");
    }
    if st.upgrade_phase {
        throwf!("{api} is unavailable during plugin upgrade snapshot/restore");
    }
    if st.ebpf_migration_phase {
        throwf!("{api} is unavailable during eBPF state migration");
    }
    Ok(())
}

/// Go `managedProcessRegistry` (plugin_control_process.go, faithful gate).
fn managed_process_registry(host: &PluginControlHost, api: &str) -> HostResult<()> {
    host.require_permission("exec")?;
    let cfg = host.cfg();
    if !cfg.as_deref().map(|cfg| cfg.plugin_exec_enabled()).unwrap_or_else(|| Config::default().plugin_exec_enabled()) {
        throwf!("{api} is disabled while remote plugin installation is enabled");
    }
    if !cfg!(target_os = "linux") {
        throwf!("{api} requires Linux");
    }
    if host.worker_vm || host.runtime().is_none() {
        throwf!("{api} requires a main plugin runtime");
    }
    if host.execution_deadline().is_some_and(|deadline| Instant::now() >= deadline) {
        throwf!("{api}: plugin execution deadline exceeded");
    }
    Ok(())
}

/// Go `socketRegistryOrThrow` (plugin_control_socket_api.go): no socket
/// registry until 3c-7.
fn socket_registry_or_throw(host: &PluginControlHost, api: &str) -> HostResult<Value> {
    throwf!("{api}: persistent socket registry is unavailable");
}

/// Go `requireOperationAPI` (plugin_control_operations.go, faithful).
fn require_operation_api(host: &PluginControlHost, api: &str) -> HostResult<()> {
    host.require_permission("operation")?;
    if host.worker_vm {
        throwf!("{api} is only available in the plugin main VM");
    }
    if host.db().is_none() {
        throwf!("{api}: plugin operation store is unavailable");
    }
    Ok(())
}

/// Go `pluginBlobStoreOrThrow` (plugin_control_blob_api.go, faithful gate).
fn plugin_blob_store_or_throw(host: &PluginControlHost, api: &str) -> HostResult<Value> {
    host.require_permission("blob")?;
    if host.runtime().is_none() {
        throwf!("{api}: plugin blob runtime is unavailable");
    }
    needs("3c-5", api)
}

/// Go `metricRuntime` (plugin_control_metrics.go, faithful gate).
fn metric_runtime(host: &PluginControlHost, api: &str) -> HostResult<Value> {
    if host.runtime().is_none() {
        throwf!("plugin metrics runtime is unavailable");
    }
    needs("3c-5", api)
}

/// Go `netAdminOrThrow` (plugin_control_net.go): no net admin until 3c-6.
fn net_admin_or_throw(host: &PluginControlHost, operation: &str) -> HostResult<Value> {
    host.require_permission("net.admin")?;
    throwf!("{operation}: net.admin controller is unavailable");
}

/// Go `networkProviderOrThrow` (plugin_control_netns.go): no provider until 3c-7.
fn network_provider_or_throw(host: &PluginControlHost, permission: &str, operation: &str) -> HostResult<Value> {
    host.require_permission(permission)?;
    throwf!("{operation}: network provider is unavailable on this platform");
}

macro_rules! stub_methods {
    ($($name:ident => |$host:ident, $call:ident| $body:expr;)*) => {
        impl PluginControlHost {
            $(
                #[doc = concat!("A host method of another group's Go file (gate first; see the module docs): `", stringify!($name), "`.")]
                #[allow(unused_braces)]
                pub fn $name(&self, $call: &FunctionCall) -> HostResult<Value> {
                    let $host = self;
                    let _ = &$call;
                    $body
                }
            )*
        }
    };
}

stub_methods! {
    process_exec => |h, call| { h.require_permission("exec")?; needs("3c-11", "process.exec") };
    process_start => |h, call| { managed_process_registry(h, "process.start")?; needs("3c-11", "process.start") };
    process_status => |h, call| { managed_process_registry(h, "process.status")?; needs("3c-11", "process.status") };
    process_list => |h, call| { managed_process_registry(h, "process.list")?; needs("3c-11", "process.list") };
    process_stop => |h, call| { managed_process_registry(h, "process.stop")?; needs("3c-11", "process.stop") };
    process_restart => |h, call| { managed_process_registry(h, "process.restart")?; needs("3c-11", "process.restart") };
    process_logs => |h, call| { managed_process_registry(h, "process.logs")?; needs("3c-11", "process.logs") };
    process_binary_install => |h, call| { managed_process_registry(h, "process.binaryInstall")?; needs("3c-11", "process.binaryInstall") };
    process_binary_status => |h, call| { managed_process_registry(h, "process.binaryStatus")?; needs("3c-11", "process.binaryStatus") };
    process_binary_select => |h, call| { managed_process_registry(h, "process.binarySelect")?; needs("3c-11", "process.binarySelect") };
    process_binary_remove => |h, call| { managed_process_registry(h, "process.binaryRemove")?; needs("3c-11", "process.binaryRemove") };
    plugin_attachments => |h, call| { require_runtime_handler_phase(h, "plugin.attachments")?; needs("3c-3", "plugin.attachments") };
    plugin_register_service => |h, call| { h.require_registration_permission("plugin.register", "plugin.service")?; needs("3c-3", "plugin.service") };
    plugin_service_list => |h, call| { require_any_permission(h, "plugins.services.list", &["plugin.action", "plugin.resource"])?; needs("3c-3", "plugins.services.list") };
    plugin_service_resolve => |h, call| { require_any_permission(h, "plugins.services.resolve", &["plugin.action", "plugin.resource"])?; needs("3c-3", "plugins.services.resolve") };
    plugin_service_call => |h, call| { h.require_permission("plugin.action")?; needs("3c-3", "plugins.services.call") };
    resource_transaction => |h, call| { h.require_permission("resource")?; needs("3c-8", "resources.transaction") };
    plugin_resource_transaction => |h, call| { h.require_permission("plugin.resource")?; needs("3c-8", "plugins.resources.transaction") };
    ebpf_map_transaction => |h, call| {
        h.require_permission("ebpf.map_write")?;
        if h.state.lock().controllers.transaction.is_none() {
            throwf!("ebpf.mapTransaction: eBPF map transaction controller is unavailable");
        }
        needs("3c-5", "ebpf.mapTransaction")
    };
    ebpf_ring_subscribe => |h, call| {
        h.require_registration_permission("ebpf.load", "ebpf.ringSubscribe")?;
        if !plugin_control_has_permission(&h.plugin(), "ebpf.map_read") {
            throwf!("ebpf.ringSubscribe requires ebpf.map_read permission");
        }
        if !crate::plugin_native_manifest::plugin_handles_async_events(&h.plugin()) {
            throwf!("ebpf.ringSubscribe requires worker permission");
        }
        needs("3c-5", "ebpf.ringSubscribe")
    };
    ebpf_ring_stats => |h, call| {
        h.require_permission("ebpf.map_read")?;
        if h.runtime().is_none() {
            let mut state = BTreeMap::new();
            state.insert("subscription_count".to_string(), GoValue::Int(0));
            needs("3c-5", "ebpf.ringStats (PluginRingBusState of a runtime-less host)")
        }
        needs("3c-5", "ebpf.ringStats")
    };
    ebpf_monotonic_ms => |h, call| {
        {
            let st = h.state.lock();
            if st.registration_phase {
                throwf!("ebpf.monotonicMs is unavailable during plugin registration");
            }
            if st.migration_phase {
                throwf!("ebpf.monotonicMs is unavailable during plugin resource migration");
            }
        }
        needs("3c-3", "ebpf.monotonicMs")
    };
    socket_open => |h, call| { socket_registry_or_throw(h, "net.socket.open") };
    socket_listen => |h, call| { socket_registry_or_throw(h, "net.socket.listen") };
    socket_accept => |h, call| { socket_registry_or_throw(h, "net.socket.accept") };
    socket_read => |h, call| { socket_registry_or_throw(h, "net.socket.read") };
    socket_write => |h, call| { socket_registry_or_throw(h, "net.socket.write") };
    socket_close => |h, call| { socket_registry_or_throw(h, "net.socket.close") };
    socket_status => |h, call| { socket_registry_or_throw(h, "net.socket.status") };
    socket_list => |h, call| { socket_registry_or_throw(h, "net.socket.list") };
    socket_watch => |h, call| { h.require_permission("worker")?; socket_registry_or_throw(h, "net.socket.watch") };
    socket_unwatch => |h, call| { h.require_permission("worker")?; socket_registry_or_throw(h, "net.socket.unwatch") };
    socket_watch_list => |h, call| { h.require_permission("worker")?; socket_registry_or_throw(h, "net.socket.watchList") };
    http_request => |h, call| {
        if call.arguments.len() != 1 {
            throwf!("net.http.request requires exactly one request object");
        }
        h.require_permission("net.http")?;
        needs("3c-4", "net.http.request")
    };
    dns_lookup => |h, call| {
        if call.arguments.len() != 1 {
            throwf!("net.dns.lookup requires exactly one request object");
        }
        h.require_permission("net.dns")?;
        needs("3c-4", "net.dns.lookup")
    };
    net_prefix_subnet => |h, call| {
        if h.state.lock().upgrade_phase {
            throwf!("net.prefix.subnet is unavailable during plugin upgrade snapshot/restore");
        }
        needs("3c-6", "net.prefix.subnet")
    };
    net_lease_list => |h, call| { net_admin_or_throw(h, "net.lease.list") };
    net_lease_restore => |h, call| { net_admin_or_throw(h, "net.lease.restore") };
    net_namespace_get => |h, call| { network_provider_or_throw(h, "net.namespace", "net.namespace.get") };
    net_namespace_list => |h, call| { network_provider_or_throw(h, "net.namespace", "net.namespace.list") };
    net_namespace_ensure => |h, call| { network_provider_or_throw(h, "net.namespace", "net.namespace.ensure") };
    net_namespace_delete => |h, call| { network_provider_or_throw(h, "net.namespace", "net.namespace.delete") };
    net_namespace_release => |h, call| { network_provider_or_throw(h, "net.namespace", "net.namespace.release") };
    net_namespace_owned => |h, call| { network_provider_or_throw(h, "net.namespace", "net.namespace.owned") };
    net_tuntap_ensure => |h, call| { network_provider_or_throw(h, "net.tuntap", "net.tuntap.ensure") };
    net_tuntap_close => |h, call| { network_provider_or_throw(h, "net.tuntap", "net.tuntap.close") };
    net_tuntap_read => |h, call| { network_provider_or_throw(h, "net.tuntap", "net.tuntap.read") };
    net_tuntap_write => |h, call| { network_provider_or_throw(h, "net.tuntap", "net.tuntap.write") };
    net_tuntap_list => |h, call| { network_provider_or_throw(h, "net.tuntap", "net.tuntap.list") };
    net_tuntap_owned => |h, call| { network_provider_or_throw(h, "net.tuntap", "net.tuntap.owned") };
    net_link_get => |h, call| { net_admin_or_throw(h, "net.link.get") };
    net_link_list => |h, call| { net_admin_or_throw(h, "net.link.list") };
    net_link_ensure_bridge => |h, call| { net_admin_or_throw(h, "net.link.ensureBridge") };
    net_link_ensure_veth => |h, call| { net_admin_or_throw(h, "net.link.ensureVeth") };
    net_link_ensure_helper_wan => |h, call| { net_admin_or_throw(h, "net.link.ensureHelperWAN") };
    net_link_ensure_dummy => |h, call| { net_admin_or_throw(h, "net.link.ensureDummy") };
    net_link_ensure_macvlan => |h, call| { net_admin_or_throw(h, "net.link.ensureMacvlan") };
    net_link_ensure_vlan => |h, call| { net_admin_or_throw(h, "net.link.ensureVLAN") };
    net_link_ensure_vrf => |h, call| { net_admin_or_throw(h, "net.link.ensureVRF") };
    net_link_delete => |h, call| { net_admin_or_throw(h, "net.link.delete") };
    net_link_release => |h, call| { net_admin_or_throw(h, "net.link.release") };
    net_link_owned => |h, call| { net_admin_or_throw(h, "net.link.owned") };
    net_link_set_master => |h, call| { net_admin_or_throw(h, "net.link.setMaster") };
    net_link_clear_master => |h, call| { net_admin_or_throw(h, "net.link.clearMaster") };
    net_link_set_up => |h, call| { net_admin_or_throw(h, "net.link.setUp") };
    net_link_set_mtu => |h, call| { net_admin_or_throw(h, "net.link.setMTU") };
    net_link_set_arp => |h, call| { net_admin_or_throw(h, "net.link.setARP") };
    net_link_set_promiscuous => |h, call| { net_admin_or_throw(h, "net.link.setPromiscuous") };
    net_link_get_offloads => |h, call| { net_admin_or_throw(h, "net.link.getOffloads") };
    net_link_set_offloads => |h, call| { net_admin_or_throw(h, "net.link.setOffloads") };
    net_link_set_gso => |h, call| { net_admin_or_throw(h, "net.link.setGSO") };
    net_addr_replace => |h, call| { net_admin_or_throw(h, "net.addr.replace") };
    net_addr_delete => |h, call| { net_admin_or_throw(h, "net.addr.delete") };
    net_route_replace => |h, call| { net_admin_or_throw(h, "net.route.replace") };
    net_route_delete => |h, call| { net_admin_or_throw(h, "net.route.delete") };
    net_route_transaction => |h, call| { net_admin_or_throw(h, "net.route.transaction") };
    net_rule_replace => |h, call| { net_admin_or_throw(h, "net.rule.replace") };
    net_rule_delete => |h, call| { net_admin_or_throw(h, "net.rule.delete") };
    net_rule_transaction => |h, call| { net_admin_or_throw(h, "net.rule.transaction") };
    net_neigh_list => |h, call| { net_admin_or_throw(h, "net.neigh.list") };
    net_neigh_replace => |h, call| { net_admin_or_throw(h, "net.neigh.replace") };
    net_neigh_delete => |h, call| { net_admin_or_throw(h, "net.neigh.delete") };
    net_neigh_transaction => |h, call| { net_admin_or_throw(h, "net.neigh.transaction") };
    net_bridge_fdb_list => |h, call| { net_admin_or_throw(h, "net.bridge.fdb.list") };
    event_subscribe => |h, call| { h.require_registration_permission("event", "events.subscribe")?; needs("3c-5", "events.subscribe") };
    event_publish => |h, call| {
        h.require_permission("event")?;
        if h.registration_phase() {
            throwf!("events.publish is unavailable during plugin registration");
        }
        needs("3c-5", "events.publish")
    };
    event_stats => |h, call| { h.require_permission("event")?; needs("3c-5", "events.stats") };
    event_dead_letters => |h, call| {
        h.require_permission("event")?;
        if h.registration_phase() {
            throwf!("events.deadLetters is unavailable during plugin registration");
        }
        needs("3c-5", "events.deadLetters")
    };
    event_retry => |h, call| {
        h.require_permission("event")?;
        if h.registration_phase() {
            throwf!("events.retry is unavailable during plugin registration");
        }
        needs("3c-5", "events.retry")
    };
    event_discard => |h, call| {
        h.require_permission("event")?;
        if h.registration_phase() {
            throwf!("events.discard is unavailable during plugin registration");
        }
        needs("3c-5", "events.discard")
    };
    operation_begin => |h, call| { require_operation_api(h, "operations.begin")?; needs("3c-5", "operations.begin") };
    operation_get => |h, call| { require_operation_api(h, "operations.get")?; needs("3c-5", "operations.get") };
    operation_get_by_key => |h, call| { require_operation_api(h, "operations.getByKey")?; needs("3c-5", "operations.getByKey") };
    operation_list => |h, call| { require_operation_api(h, "operations.list")?; needs("3c-5", "operations.list") };
    operation_claim => |h, call| { require_operation_api(h, "operations.claim")?; needs("3c-5", "operations.claim") };
    operation_checkpoint => |h, call| { require_operation_api(h, "operations.checkpoint")?; needs("3c-5", "operations.checkpoint") };
    operation_complete => |h, call| { require_operation_api(h, "operations.complete")?; needs("3c-5", "operations.complete") };
    operation_retry => |h, call| { require_operation_api(h, "operations.retry")?; needs("3c-5", "operations.retry") };
    operation_fail => |h, call| { require_operation_api(h, "operations.fail")?; needs("3c-5", "operations.fail") };
    operation_cancel => |h, call| { require_operation_api(h, "operations.cancel")?; needs("3c-5", "operations.cancel") };
    operation_remove => |h, call| { require_operation_api(h, "operations.remove")?; needs("3c-5", "operations.remove") };
    operation_stats => |h, call| { require_operation_api(h, "operations.stats")?; needs("3c-5", "operations.stats") };
    metric_counter => |h, call| {
        h.require_permission("metrics")?;
        if call.arguments.is_empty() || call.arguments.len() > 3 {
            throwf!("metrics.counter: expected name, optional delta, and optional labels");
        }
        metric_runtime(h, "metrics.counter")
    };
    metric_gauge => |h, call| {
        h.require_permission("metrics")?;
        if call.arguments.len() < 2 || call.arguments.len() > 3 {
            throwf!("metrics.gauge: expected name, value, and optional labels");
        }
        metric_runtime(h, "metrics.gauge")
    };
    metric_delete => |h, call| {
        h.require_permission("metrics")?;
        if call.arguments.is_empty() || call.arguments.len() > 2 {
            throwf!("metrics.delete: expected name and optional labels");
        }
        metric_runtime(h, "metrics.delete")
    };
    metric_clear => |h, call| {
        h.require_permission("metrics")?;
        if !call.arguments.is_empty() {
            throwf!("metrics.clear: no arguments are accepted");
        }
        metric_runtime(h, "metrics.clear")
    };
    metric_list => |h, call| {
        h.require_permission("metrics")?;
        if !call.arguments.is_empty() {
            throwf!("metrics.list: no arguments are accepted");
        }
        metric_runtime(h, "metrics.list")
    };
    blob_begin => |h, call| { plugin_blob_store_or_throw(h, "blob.begin") };
    blob_write => |h, call| { plugin_blob_store_or_throw(h, "blob.write") };
    blob_commit => |h, call| { plugin_blob_store_or_throw(h, "blob.commit") };
    blob_abort => |h, call| { plugin_blob_store_or_throw(h, "blob.abort") };
    blob_put => |h, call| { plugin_blob_store_or_throw(h, "blob.put") };
    blob_read => |h, call| { plugin_blob_store_or_throw(h, "blob.read") };
    blob_stat => |h, call| { plugin_blob_store_or_throw(h, "blob.stat") };
    blob_list => |h, call| { plugin_blob_store_or_throw(h, "blob.list") };
    blob_delete => |h, call| { plugin_blob_store_or_throw(h, "blob.delete") };
    blob_verify => |h, call| { plugin_blob_store_or_throw(h, "blob.verify") };
}

#[allow(dead_code)]
fn unused(_: &PluginControlVM, _: GoValue, _: &str) -> &'static str {
    GO_NIL_DEREFERENCE
}

#[allow(dead_code)]
fn unused_field(obj: &hv::Object) -> Value {
    object_field(obj, "")
}
