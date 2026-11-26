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

use std::sync::{Arc, Weak};
use std::time::Instant;

use anyhow::{anyhow, Result};
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::{self, GoValue};
use veer_gocompat::log;
use veer_store::{Db, PluginRecord};

use super::host::{object_field, throwf, HostResult, PluginControlHost, GO_NIL_DEREFERENCE};
use super::{PluginControlControllers, PluginControlManager, PluginControlVM, PLUGIN_CONTROL_SECRET_RESOURCE_ID};
use crate::config::go_trim_space;
use crate::gosync::Mutex;
use crate::model::{
    Config, LoadedPlugin, PluginAction, PluginCatalog, PluginResource, PluginResourceRecord,
    PluginRuntimeState, PluginRuntimeSurface,
};
use crate::plugin_manifest::pending::{
    plugin_control_has_permission, plugin_token_matches, PLUGIN_RESOURCE_DEFAULT_MAX_RECORDS, PLUGIN_RESOURCE_DEFAULT_MAX_RECORD_BYTES,
    PLUGIN_RUNTIME_MODE_ERROR, PLUGIN_STATUS_ACTIVE, PLUGIN_STATUS_ERROR, PLUGIN_TOKEN_PATTERN,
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

pub use crate::plugin_runtime::disabled_plugin_runtime_state;

/// Go `applyPluginRuntimeSurface` (RIIR-NEEDS(3c-10)): the surface copied
/// in, then `finalizePluginRuntimeSurface`, faithful for the checks this
/// crate already has (the aggregate object limits are 3c-10's).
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
        crate::plugin_services::validate_plugin_services,
        crate::plugin_control_events::validate_plugin_event_subscriptions,
        crate::plugin_control_ring::validate_plugin_ring_subscriptions,
        validate_plugin_ui_access,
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

/// Go `validatePluginUIAccess` (plugin_dataplane.go, RIIR-NEEDS(3c-10), faithful).
fn validate_plugin_ui_access(plugin: &mut LoadedPlugin) -> Result<()> {
    let Some(ui) = plugin.ui.as_deref() else { return Ok(()) };
    for access in ui.resources.iter() {
        let Some(resource) = plugin.resources.iter().find(|resource| resource.id == access.resource) else {
            return Err(anyhow!("ui.resources references undeclared resource {}", veer_gocompat::fmt::quote(&access.resource)));
        };
        for method in access.methods.iter() {
            if !plugin_resource_allows(resource, method) {
                return Err(anyhow!("ui.resources method {method} is not exposed by resource {}", veer_gocompat::fmt::quote(&access.resource)));
            }
        }
    }
    for action in ui.actions.iter() {
        if !plugin.actions.iter().any(|declared| declared.id == *action) {
            return Err(anyhow!("ui.actions references undeclared action {}", veer_gocompat::fmt::quote(action)));
        }
    }
    for access in ui.resource_access.iter() {
        for method in access.methods.iter() {
            if !crate::plugin_control::plugin_control_has_resource_access(plugin, &access.plugin, &access.resource, method) {
                return Err(anyhow!(
                    "ui.resource_access {}/{} method {method} is not granted by control.resource_access",
                    access.plugin,
                    access.resource
                ));
            }
        }
    }
    Ok(())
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

pub use crate::plugin_control_lifecycle::{clone_plugin_runtime_surfaces, preserve_previous_plugin_control_runtime, preserved_plugin_control_runtime_state};

// ======== 3c-3: plugin_runtime_update.go ========

pub use crate::plugin_runtime_update::{
    apply_plugin_action_with_appliers, apply_plugin_resource_data_with_appliers, err_plugin_runtime_target_not_loaded, is_plugin_runtime_target_not_loaded,
    mark_plugin_resource_mutation, mark_plugin_runtime_applied_to_current_revision, mark_plugin_runtime_error, PluginRuntimeTargetNotLoaded,
};

/// Go `loadPluginResourceRecordsWithSecretStore(rt.db, rt.secrets, ...)`:
/// the runtime's store.
pub fn load_plugin_resource_records_with_secret_store(rt: &PluginControlManager, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<Vec<PluginResourceRecord>> {
    let db = rt.db.as_ref().ok_or_else(|| anyhow!("plugin resource store is unavailable"))?;
    crate::plugin_runtime_update::load_plugin_resource_records_with_secret_store(db, plugin, resource)
}

// ======== 3c-3: plugin_control.go ========

pub use crate::plugin_control::{
    plugin_control_digest, plugin_control_has_action_access, plugin_control_has_any_net_access, plugin_control_has_namespace_access,
    plugin_control_has_net_access, plugin_control_has_resource_access, plugin_control_net_endpoint_authorized, plugin_control_registration_allowed,
    plugin_control_stability_allowed, plugin_interface_pattern_matches,
};

// ======== 3c-3: plugin_control_lifecycle.go ========

pub use crate::plugin_control_lifecycle::{
    begin_synchronous_plugin_call, plugin_control_event_key, probe_plugin_control_upgrade_hook, release_lease, LeaseGuard, PluginControlUpgradeGate,
    PluginControlUpgradeLease, SyncCallGuard,
};

// ======== 3c-3: plugin_services.go ========

pub use crate::plugin_services::invoke_plugin_action;

// ======== 3c-3: plugin_control_health.go ========

pub use crate::plugin_control_health::{bounded_plugin_control_health_error, plugin_control_circuit_key, PluginControlCircuitRuntime};

// ======== 3c-4: plugin_host_runtime.go, plugin_native_engine.go, plugin_host_preflight.go ========

pub use crate::plugin_host_preflight::{current_plugin_host_feature_availability, PluginHostFeatureAvailability};
pub use crate::plugin_host_runtime::{note_plugin_host_failure, note_plugin_host_success, plugin_host_fatal_error};
pub use crate::plugin_native_engine::{drop_native_instance, init_native, run_native_with_timeout, PluginControlVmNative};

/// Go's `rt.nativePool.Close()` part of `Close`.
pub fn close_native_pool(rt: &PluginControlManager) {
    if let Some(pool) = &rt.ext.native_pool {
        pool.close();
    }
}

// ======== 3c-3: plugin_control_attachments.go ========

pub use crate::kernel_runtime::KERNEL_ENGINE_TC;
pub use crate::plugin_control_attachments::{host_core_engine_pinned_to_tc, host_kernel_engine_order};

// ======== 3c-3 and 3c-10: the catalog ========

pub use crate::plugin_hot_reload::plugin_catalog_config_for_process;
pub use crate::plugin_runtime::load_plugin_catalog_with_state;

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
/// `newPluginControlRuntime` (RIIR-NEEDS(3c-10, 3d-1)): the process
/// manager's map controller and appliers are other groups'; until they
/// land it is recorded for the catalog lookups and as the attachment status
/// provider (plugin_control_attachments.go).
pub fn plugin_control_controllers_for_process_manager(pm: Weak<crate::procmgr::ProcessManager>) -> PluginControlControllers {
    PluginControlControllers {
        attachment_status: Some(Arc::new(crate::plugin_control_attachments::ProcessManagerAttachmentStatus(pm.clone()))),
        process_manager: Some(pm),
        ..Default::default()
    }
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

/// Go `cleanupInactivePluginOwnedResources` (RIIR-NEEDS(3c-8)): faithful
/// when no inactive plugin owns a network resource.
pub fn cleanup_inactive_plugin_owned_resources(rt: &PluginControlManager, active: &BTreeMap<String, LoadedPlugin>) -> Vec<(String, anyhow::Error)> {
    let Some(db) = rt.db.as_ref() else { return Vec::new() };
    if rt.ext.net_admin.lock().is_none() {
        return Vec::new();
    }
    let items = match veer_store::get_plugin_owned_resources(db, "") {
        Ok(items) => items,
        Err(err) => return vec![("ownership".to_string(), err)],
    };
    let owners: std::collections::BTreeSet<&str> = items.iter().map(|item| item.plugin_id.as_str()).filter(|id| !active.contains_key(*id)).collect();
    if owners.is_empty() {
        return Vec::new();
    }
    todo!("RIIR-NEEDS(3c-8): cleanup_plugin_owned_resources of {}", owners.into_iter().collect::<Vec<_>>().join(","))
}

// ======== 3c-5: plugin_control_events.go, plugin_control_ring.go, plugin_control_metrics.go ========

pub use crate::plugin_control_events::{publish_plugin_lifecycle_changes, publish_plugin_resource_changed, reconcile_plugin_event_subscriptions, PluginControlBusEvent};
pub use crate::plugin_control_ring::{plugin_ring_read_conflict_error, reconcile_plugin_ring_subscriptions, stop_all_plugin_ring_subscriptions};

/// Go `clearInactivePluginMetrics`.
pub fn clear_inactive_plugin_metrics(rt: &PluginControlManager, active: &BTreeMap<String, LoadedPlugin>) {
    rt.clear_inactive_plugin_metrics(active);
}

/// Go `clearPluginMetrics`.
pub fn clear_plugin_metrics(rt: &PluginControlManager, plugin_id: &str) {
    rt.clear_plugin_metrics(plugin_id);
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
/// request types are in plugin_control_ebpf_transaction.rs.
pub trait PluginEBPFMapTransactionController: Send + Sync {
    fn transaction_plugin_maps(&self, plugin_id: &str, request: &crate::plugin_control_ebpf_transaction::PluginEBPFMapTransactionRequest) -> Result<()>;
}

pub use crate::plugin_control_socket_events::{plugin_control_socket_event_object, PluginControlSocketEvent};

// ======== the parts of the manager other groups own ========

/// What later groups add to `pluginControlManager` (Go fields `circuitMu`
/// and `controlCircuits` (3c-3), the event bus, rings, logs, metrics and
/// their persistence (3c-5), the transports and registries
/// (3c-6/3c-7/3c-11), the secret and blob stores (3c-11; 3c-5 holds the
/// part operations need), the native worker pool (3c-4)).
pub struct PluginControlManagerExt {
    pub circuits: Mutex<HashMap<String, PluginControlCircuitRuntime>>,
    pub logs: Mutex<PluginLogs>,
    /// Go `logPersistence` (None without a database).
    pub log_persistence: Option<crate::plugin_control_log_persistence::PluginLogPersistence>,
    /// Go `eventMu`, `eventSubscriptions`, `eventSequence`.
    pub events: crate::plugin_control_events::PluginEventBus,
    /// Go `ringMu`, `ringSubscriptions`, `ringPendingBytes`.
    pub rings: crate::plugin_control_ring::PluginRingBus,
    /// Go `metricMu`, `pluginMetrics`.
    pub metrics: crate::plugin_control_metrics::PluginMetrics,
    /// Go `secretStore` and `secretStoreErr` (the error as its text).
    pub secret_store: std::result::Result<Option<Arc<crate::plugin_control_operations::PluginSecretStore>>, String>,
    /// Go `blobMu` and `blobStore` (opened on first use).
    pub blob_store: Mutex<Option<Arc<dyn crate::plugin_control_blob_api::PluginBlobStore>>>,
    pub l2_transport: Mutex<Option<Arc<dyn PluginControlL2Transport>>>,
    pub udp_transport: Mutex<Option<Arc<dyn PluginControlUDPTransport>>>,
    /// Go `nativePool` (3c-4).
    pub native_pool: Option<Arc<crate::plugin_native_worker::PluginNativeWorkerPool>>,
    /// Go `nativeHostCalls` (3c-4).
    pub native: crate::plugin_native_engine::PluginNativeRuntimeState,
    /// Go `networkBroker` (3c-4; tests replace it).
    pub network_broker: Mutex<Option<Arc<dyn crate::plugin_control_client::PluginControlNetworkBroker>>>,
    /// Go `netAdmin` (3c-6; tests replace it).
    pub net_admin: Mutex<Option<Arc<dyn crate::plugin_control_net::PluginControlNetAdmin>>>,
    /// Go `socketRegistry` (3c-7; tests replace it).
    pub socket_registry: Mutex<Option<Arc<crate::plugin_control_socket::PluginControlSocketRegistry>>>,
}

impl Default for PluginControlManagerExt {
    fn default() -> Self {
        PluginControlManagerExt {
            circuits: Mutex::default(),
            logs: Mutex::default(),
            log_persistence: None,
            events: Default::default(),
            rings: Default::default(),
            metrics: Mutex::default(),
            secret_store: Ok(None),
            blob_store: Mutex::new(None),
            l2_transport: Mutex::new(None),
            udp_transport: Mutex::new(None),
            native_pool: None,
            native: Default::default(),
            network_broker: Mutex::new(None),
            net_admin: Mutex::new(None),
            socket_registry: Mutex::new(None),
        }
    }
}

impl PluginControlManagerExt {
    /// Go's construction of these fields in `newPluginControlRuntime`: the
    /// L2 and UDP transports, the socket transport the socket registry and
    /// the network broker share, the net admin.
    pub fn new(db: Option<&Db>, cfg: Option<&Config>) -> PluginControlManagerExt {
        // RIIR-NEEDS(3c-11): process registry (the secret store is
        // plugin_control_operations' part of it).
        let socket_transport = crate::plugin_control_socket::new_plugin_control_socket_transport();
        PluginControlManagerExt {
            native_pool: Some(crate::plugin_native_worker::new_plugin_native_worker_pool(cfg.map(|cfg| Arc::new(cfg.clone())))),
            l2_transport: Mutex::new(Some(crate::plugin_control_l2::new_plugin_control_l2_transport())),
            udp_transport: Mutex::new(Some(crate::plugin_control_udp::new_plugin_control_udp_transport())),
            socket_registry: Mutex::new(Some(crate::plugin_control_socket::PluginControlSocketRegistry::new(Some(socket_transport.clone())))),
            network_broker: Mutex::new(Some(crate::plugin_control_client::new_plugin_control_network_broker(Some(socket_transport)))),
            secret_store: crate::plugin_control_operations::pending::new_plugin_secret_store(db).map_err(|err| format!("{err:#}")),
            log_persistence: crate::plugin_control_log_persistence::new_plugin_log_persistence(db),
            net_admin: Mutex::new(Some(crate::plugin_control_net::new_plugin_control_net_admin())),
            ..Default::default()
        }
    }
}

/// The runtime's socket registry (Go `rt.socketRegistry`, possibly nil).
fn socket_registry(rt: &PluginControlManager) -> Option<Arc<crate::plugin_control_socket::PluginControlSocketRegistry>> {
    rt.ext.socket_registry.lock().clone()
}

/// Go's `processRegistry.setStateNotifier` wiring (RIIR-NEEDS(3c-11)).
pub fn install_plugin_control_manager_ext(manager: &Arc<PluginControlManager>) {}

/// Go's per-plugin cleanup of `Reconcile` for a plugin no longer active:
/// its sockets and blob uploads (the process registry is
/// RIIR-NEEDS(3c-11)).
pub fn close_plugin_external_state(rt: &PluginControlManager, plugin_id: &str) {
    if let Some(registry) = socket_registry(rt) {
        registry.close_plugin(plugin_id);
    }
    if let Some(store) = rt.current_plugin_blob_store() {
        store.abort_plugin(plugin_id);
    }
}

/// Go's `socketRegistry.CloseInactive` and the blob `AbortPlugin` of
/// `Reconcile` for plugins no longer active.
pub fn close_inactive_plugin_external_state(rt: &PluginControlManager, active: &BTreeMap<String, LoadedPlugin>, previous: Option<&BTreeMap<String, LoadedPlugin>>) {
    close_inactive_plugin_sockets(rt, active);
    if let (Some(store), Some(previous)) = (rt.current_plugin_blob_store(), previous) {
        for plugin_id in previous.keys() {
            if !active.contains_key(plugin_id) {
                store.abort_plugin(plugin_id);
            }
        }
    }
}

/// Go's `socketRegistry.CloseInactive`.
pub fn close_inactive_plugin_sockets(rt: &PluginControlManager, active: &BTreeMap<String, LoadedPlugin>) {
    if let Some(registry) = socket_registry(rt) {
        registry.close_inactive(active);
    }
}

/// Go's per-plugin cleanup of `deactivatePluginControl` (event and ring
/// subscriptions, circuits, sockets, blob uploads; processes are
/// RIIR-NEEDS(3c-11)).
pub fn deactivate_plugin_external_state(rt: &PluginControlManager, plugin_id: &str) {
    rt.stop_plugin_event_subscriptions(plugin_id);
    rt.stop_plugin_ring_subscriptions(plugin_id);
    rt.ext.circuits.lock().retain(|_, circuit| circuit.plugin_id != plugin_id);
    if let Some(registry) = socket_registry(rt) {
        registry.close_plugin(plugin_id);
    }
    if let Some(store) = rt.current_plugin_blob_store() {
        store.abort_plugin(plugin_id);
    }
}

/// Go's socket and blob generation cleanup of a replaced VM.
pub fn close_plugin_generation(rt: &PluginControlManager, plugin_id: &str, key: &str) {
    if let Some(registry) = socket_registry(rt) {
        registry.close_plugin_generation(plugin_id, key);
    }
    if let Some(store) = rt.current_plugin_blob_store() {
        store.abort_generation(plugin_id, key);
    }
}

/// Go's cleanup of `Close` for the parts other groups own: subscriptions,
/// circuits, the log writer (flushed), logs, metrics, the blob store,
/// the socket registry and the managed TUN/TAP devices (the process
/// registry: RIIR-NEEDS(3c-11)).
pub fn close_plugin_control_manager_ext(rt: &PluginControlManager) {
    rt.stop_all_plugin_event_subscriptions();
    crate::plugin_control_ring::stop_all_plugin_ring_subscriptions(rt);
    rt.ext.circuits.lock().clear();
    if let Some(persistence) = &rt.ext.log_persistence {
        if !persistence.close_and_flush(crate::plugin_control_log_persistence::PLUGIN_LOG_PERSIST_TIMEOUT) {
            log::printf!("plugin log persistence shutdown timed out");
        }
    }
    crate::plugin_control_logs::clear_all_plugin_logs(rt);
    rt.clear_all_plugin_metrics();
    if let Some(registry) = socket_registry(rt) {
        registry.close_all();
    }
    if let Some(store) = rt.current_plugin_blob_store() {
        let _ = store.close();
    }
    let admin = rt.ext.net_admin.lock().clone();
    if let Some(provider) = admin.as_deref().and_then(|admin| admin.network_provider()) {
        provider.tuntap_close_all("");
    }
}

/// Go's per-plugin additions to `Snapshot`: operations, event bus, rings,
/// health (3c-3), isolation (3c-4), metrics (leases: RIIR-NEEDS(3c-8)).
pub fn complete_plugin_runtime_snapshot(rt: &PluginControlManager, plugins: &BTreeMap<String, LoadedPlugin>, plugin_ids: &[String], states: &mut BTreeMap<String, PluginRuntimeState>) {
    let mut operation_states = BTreeMap::new();
    if let Some(db) = rt.db.as_ref() {
        let operation_plugin_ids: Vec<String> = plugin_ids
            .iter()
            .filter(|plugin_id| plugins.get(*plugin_id).is_some_and(|plugin| plugin_control_has_permission(plugin, "operation")))
            .cloned()
            .collect();
        match crate::plugin_control_operations::plugin_operation_runtime_snapshots(db, &operation_plugin_ids) {
            Ok(summaries) => operation_states = summaries,
            Err(err) => log::printf!("plugin operation snapshot failed: {:#}", err),
        }
        // RIIR-NEEDS(3c-8): pluginOwnedResourceLeaseStatesByPlugin.
    }
    let empty = LoadedPlugin::default();
    for plugin_id in plugin_ids {
        let Some(state) = states.get_mut(plugin_id) else { continue };
        let plugin = plugins.get(plugin_id).unwrap_or(&empty);
        let events = rt.plugin_event_bus_snapshot(plugin_id);
        if events.subscription_count > 0 || plugin_control_has_permission(plugin, "event") {
            state.event_bus = Some(Box::new(events));
        }
        let rings = rt.plugin_ring_bus_snapshot(plugin_id);
        if rings.subscription_count > 0 || !plugin.ring_subscriptions.is_empty() {
            state.ring_buffers = Some(Box::new(rings));
        }
        let health = rt.plugin_control_health_snapshot(plugin_id);
        if health.calls > 0 || health.rejected > 0 || plugin.control().is_some() {
            state.control_health = Some(Box::new(health));
        }
        state.isolation = Some(Box::new(rt.plugin_host_isolation_snapshot(plugin_id)));
        state.metrics = rt.plugin_metric_snapshot(plugin_id).into();
        if rt.db.is_some() {
            if let Some(operations) = operation_states.get(plugin_id) {
                state.operations = Some(Box::new(operations.clone()));
            }
        }
    }
}

// ======== 3c-11: plugin_secrets.go ========

/// Go `migratePluginSecretsForPlugin` step of `Reconcile` (RIIR-NEEDS(3c-11)):
/// re-encrypts what a rotated key or new secret fields left behind; with
/// the one-key store operations use (plugin_control_operations) there is
/// nothing to migrate until 3c-11's rotation lands.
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

// ======== 3c-5: plugin_control_logs.go ========

pub use crate::plugin_control_logs::{
    append_plugin_log, plugin_control_failure_log_entry, plugin_log_entries, write_plugin_log, PluginLogBuffer, PluginLogs,
};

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

// ======== 3c-6/3c-7: plugin_control_net.go, plugin_control_l2.go, plugin_control_udp.go, plugin_control_netns.go ========

pub use crate::plugin_control_l2::{
    is_plugin_control_l2_timeout, PluginControlL2ExchangeManyRequest, PluginControlL2ExchangeRequest, PluginControlL2Frame,
    PluginControlL2RecvManyRequest, PluginControlL2RecvRequest, PluginControlL2SendRequest, PluginControlL2Timeout, PluginControlL2Transport,
    PLUGIN_CONTROL_L2_DEFAULT_TIMEOUT, PLUGIN_CONTROL_L2_MAX_PAYLOAD_BYTES, PLUGIN_CONTROL_L2_MAX_RECV_FRAMES, PLUGIN_CONTROL_L2_MAX_TIMEOUT,
};
pub use crate::plugin_control_net::{
    net_namespace_object_field, require_net_access, require_net_endpoint_access, require_plugin_network_namespace,
    validate_plugin_control_interface_name,
};
pub use crate::plugin_control_net_scope::normalize_plugin_control_request_namespace;
pub use crate::plugin_control_netns::require_namespace_access;
pub use crate::plugin_control_udp::{
    go_udp_addr_string, is_plugin_control_udp_timeout, PluginControlUDPAddr, PluginControlUDPDatagram, PluginControlUDPExchangeRequest,
    PluginControlUDPRecvRequest, PluginControlUDPResult, PluginControlUDPSendRequest, PluginControlUDPTimeout, PluginControlUDPTransport,
    PLUGIN_CONTROL_UDP_DEFAULT_TIMEOUT, PLUGIN_CONTROL_UDP_MAX_PAYLOAD_BYTES, PLUGIN_CONTROL_UDP_MAX_TIMEOUT,
};

// ======== host methods of other groups: their gates, then RIIR-NEEDS ========

fn needs(group: &str, method: &str) -> ! {
    todo!("RIIR-NEEDS({group}): host method {method}")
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
    resource_transaction => |h, call| { h.require_permission("resource")?; needs("3c-8", "resources.transaction") };
    plugin_resource_transaction => |h, call| { h.require_permission("plugin.resource")?; needs("3c-8", "plugins.resources.transaction") };
}

#[allow(dead_code)]
fn unused(_: &PluginControlVM, _: GoValue, _: &str) -> &'static str {
    GO_NIL_DEREFERENCE
}

#[allow(dead_code)]
fn unused_field(obj: &hv::Object) -> Value {
    object_field(obj, "")
}
