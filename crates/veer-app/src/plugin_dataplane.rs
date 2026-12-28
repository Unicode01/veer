//! Port of internal/app/plugin_dataplane.go: the plugin runtime snapshots
//! (what each plugin's dataplane and control runtimes report, combined
//! for the API), the surfaces control scripts register, the catalog views
//! the process manager serves (with the control surfaces, the runtime
//! states and the database usage), and the plugin reconcile pass that
//! drives the control runtime, the kernel pipeline and the plugin
//! dataplane runtime (plugin_dataplane_{linux,other}.rs) in turn.
//!
//! Go's `pluginRuntimeSnapshot` maps are `Option<BTreeMap>`: `None` is a
//! nil map (`len()` 0, never written to without `make`).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::fmt::quote;
use veer_gocompat::json::GoSlice;
use veer_gocompat::log;
use veer_gocompat::time::GoTime;
use veer_store::{PluginRecord, RuleStore};

use crate::config::go_trim_space;
use crate::model::{
    Config, LoadedPlugin, PluginAttachmentState, PluginCatalog, PluginEBPFStateMigration, PluginHook, PluginResource, PluginRuntimeState,
    PluginRuntimeSurface,
};
use crate::plugin_runtime::{
    PLUGIN_RUNTIME_MODE_DATAPLANE, PLUGIN_RUNTIME_MODE_ERROR, PLUGIN_RUNTIME_MODE_INVALID, PLUGIN_RUNTIME_MODE_REGISTERED,
    PLUGIN_STABILITY_DEPRECATED, PLUGIN_STABILITY_LAB, PLUGIN_STABILITY_PREVIEW, PLUGIN_STABILITY_STABLE, PLUGIN_STATUS_ACTIVE,
    PLUGIN_STATUS_ERROR,
};
use crate::plugin_state_map_migration::PluginEBPFStateMigrationRuntime;
use crate::procmgr::ProcessManager;

#[cfg(target_os = "linux")]
pub use crate::plugin_dataplane_linux::new_plugin_dataplane_runtime;
#[cfg(not(target_os = "linux"))]
pub use crate::plugin_dataplane_other::new_plugin_dataplane_runtime;

/// Go `pluginDataplaneRuntime`: the runtime of plugin hooks outside the
/// ordered kernel pipeline (direct TC attachments and netfilter links on
/// Linux). The accessors are Go's optional interfaces.
pub trait PluginDataplaneRuntime: Send + Sync {
    fn reconcile(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot;
    fn snapshot(&self) -> PluginRuntimeSnapshot;
    fn close(&self) -> Result<()>;
    /// `rt.(pluginDataplaneHealthRuntime)`.
    fn as_health(&self) -> Option<&dyn PluginDataplaneHealthRuntime> {
        None
    }
    /// `rt.(pluginRuntimeDataApplier)` (plugin_runtime_update.go): none of
    /// the daemon's plugin dataplane runtimes applies plugin data (none did
    /// in Go); tests give one.
    fn as_plugin_runtime_data_applier(&self) -> Option<&dyn crate::plugin_control_runtime::PluginRuntimeDataApplier> {
        None
    }
    /// The plugin eBPF map controllers it implements (plugin_ebpf_maps.go).
    fn plugin_map_controllers(&self) -> crate::plugin_ebpf_maps::PluginEBPFMapControllers<'_> {
        Default::default()
    }
    /// `rt.(pluginObjectRefSource)` (plugin_map_handoff_linux.go).
    #[cfg(target_os = "linux")]
    fn plugin_object_refs_for_handoff(&self) -> Vec<crate::plugin_dataplane_linux::LoadedPluginObjectRef> {
        Vec::new()
    }
    /// `rt.(pluginEBPFStateMigrationRuntime)`.
    fn as_ebpf_state_migration_runtime(&self) -> Option<&dyn PluginEBPFStateMigrationRuntime> {
        None
    }
}

/// Go `pluginDataplaneHealthRuntime`.
pub trait PluginDataplaneHealthRuntime {
    fn plugin_dataplane_healthy(&self) -> bool;
}

/// Go `disabledPluginDataplaneRuntime`.
#[derive(Debug, Default)]
pub struct DisabledPluginDataplaneRuntime;

impl PluginDataplaneRuntime for DisabledPluginDataplaneRuntime {
    fn reconcile(&self, _catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
        PluginRuntimeSnapshot::default()
    }
    fn snapshot(&self) -> PluginRuntimeSnapshot {
        PluginRuntimeSnapshot::default()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

/// Go `pluginPipelineRuntime`: a kernel runtime with a plugin pipeline (the
/// TC engine and the ordered runtime).
pub trait PluginPipelineRuntime {
    fn reconcile_plugins(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot;
    fn plugin_snapshot(&self) -> PluginRuntimeSnapshot;
}

/// Go `pluginRuntimeSnapshot`.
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

/// Go `snapshot.Plugins[id] = state` on a snapshot whose map may be nil.
pub fn snapshot_plugins_mut(snapshot: &mut PluginRuntimeSnapshot) -> &mut BTreeMap<String, PluginRuntimeState> {
    snapshot.plugins.get_or_insert_with(BTreeMap::new)
}

/// Go `applyPluginRuntimeSnapshot`.
pub fn apply_plugin_runtime_snapshot(catalog: &mut PluginCatalog, snapshot: &PluginRuntimeSnapshot) {
    apply_plugin_runtime_surfaces(catalog, snapshot.surfaces.as_ref());
    for plugin in catalog.plugins.iter_mut() {
        if let Some(state) = snapshot.state_for(plugin.id()) {
            plugin.runtime = state;
        }
    }
}

/// Go `applyPluginRuntimeSurfaces`.
pub fn apply_plugin_runtime_surfaces(catalog: &mut PluginCatalog, surfaces: Option<&BTreeMap<String, PluginRuntimeSurface>>) {
    let Some(surfaces) = surfaces.filter(|surfaces| !surfaces.is_empty()) else { return };
    for plugin in catalog.plugins.iter_mut() {
        if let Some(surface) = surfaces.get(plugin.id()) {
            apply_plugin_runtime_surface(plugin, surface);
        }
    }
    crate::plugin_resource_limits::enforce_plugin_catalog_global_resource_limits(catalog);
}

/// A catalog update replaces the files before the new versions have
/// registered: until then the running versions stay in the catalog, as their
/// surfaces describe the files of the previous snapshot. Without them the
/// digests would not match and a dataplane pass in between would take the
/// plugins' hooks off.
fn keep_registered_plugin_versions(catalog: &mut PluginCatalog, registered: &BTreeMap<String, LoadedPlugin>) {
    for plugin in catalog.plugins.iter_mut() {
        if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE {
            continue;
        }
        if let Some(running) = registered.get(plugin.id()).filter(|running| running.root_dir != plugin.root_dir) {
            *plugin = LoadedPlugin { enabled: plugin.enabled, resource_usage: plugin.resource_usage.take(), ..running.clone() };
        }
    }
}

/// Go `loadPluginCatalogWithControlRegistration`.
pub fn load_plugin_catalog_with_control_registration(cfg: Option<&Config>) -> PluginCatalog {
    let mut catalog = crate::plugin_runtime::load_plugin_catalog(cfg);
    apply_plugin_control_registration_surfaces(&mut catalog, cfg);
    catalog
}

/// Go `loadPluginCatalogWithControlRegistrationAndState`.
pub fn load_plugin_catalog_with_control_registration_and_state(cfg: Option<&Config>, db: Option<&dyn RuleStore>) -> PluginCatalog {
    let mut catalog = crate::plugin_runtime::load_plugin_catalog_with_state(cfg, db);
    apply_plugin_control_registration_surfaces(&mut catalog, cfg);
    resolve_plugin_catalog_after_runtime_surfaces(catalog)
}

/// Go `loadActivePluginCoreResourceRecords`: the records of `resource_id`
/// that belong to plugins `active` admits; with no catalog the records
/// are read first and the catalog is loaded only when there are some.
pub fn load_active_plugin_core_resource_records(
    db: &dyn RuleStore,
    cfg: Option<&Config>,
    catalog: Option<&PluginCatalog>,
    resource_id: &str,
    active: fn(&LoadedPlugin, Option<&Config>) -> bool,
) -> Result<Vec<PluginRecord>> {
    let mut records = None;
    let loaded;
    let catalog = match catalog {
        Some(catalog) => catalog,
        None => {
            let found = veer_store::get_plugin_records_by_resource(db, resource_id)?;
            if found.is_empty() {
                return Ok(found);
            }
            records = Some(found);
            loaded = load_plugin_catalog_with_control_registration_and_state(cfg, Some(db));
            &loaded
        }
    };
    let active_plugins: HashSet<&str> = catalog.plugins.iter().filter(|plugin| active(plugin, cfg)).map(|plugin| plugin.id()).collect();
    if active_plugins.is_empty() {
        return Ok(Vec::new());
    }
    let records = match records {
        Some(records) => records,
        None => {
            let found = veer_store::get_plugin_records_by_resource(db, resource_id)?;
            if found.is_empty() {
                return Ok(found);
            }
            found
        }
    };
    Ok(records.into_iter().filter(|record| active_plugins.contains(record.plugin_id.as_str())).collect())
}

/// Go `resolvePluginCatalogAfterRuntimeSurfaces`.
pub fn resolve_plugin_catalog_after_runtime_surfaces(mut catalog: PluginCatalog) -> PluginCatalog {
    crate::plugin_compatibility::clear_plugin_resolution_errors(&mut catalog);
    crate::plugin_compatibility::resolve_plugin_catalog_relationships(catalog, &crate::plugin_compatibility::current_plugin_host_environment())
}

/// Go `applyPluginControlRegistrationSurfaces`: runs each active plugin's
/// `register` handler in a throwaway control runtime and applies the
/// surface it returns.
pub fn apply_plugin_control_registration_surfaces(catalog: &mut PluginCatalog, cfg: Option<&Config>) {
    let Some(rt) = crate::plugin_control_runtime::new_plugin_control_manager(None, cfg.map(|cfg| Arc::new(cfg.clone())), Default::default()) else {
        return;
    };
    let env = crate::plugin_compatibility::current_plugin_host_environment();
    for i in crate::plugin_compatibility::plugin_catalog_execution_indexes(catalog) {
        let plugin = catalog.plugins[i].clone();
        if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE || plugin.control_main_path.is_empty() {
            continue;
        }
        if !crate::plugin_control::plugin_control_registration_allowed(&plugin).0 {
            continue;
        }
        let event = crate::plugin_control_runtime::PluginControlEvent { kind: "register".into(), ..Default::default() };
        match rt.run_plugin_control_with_surface(&plugin, event, true) {
            Err(err) => {
                let entry = &mut catalog.plugins[i];
                entry.status = PLUGIN_STATUS_ERROR.to_string();
                entry.runtime = crate::plugin_runtime::invalid_plugin_runtime_state();
                entry.error = format!("{err:#}");
                entry.static_dir.clear();
                entry.asset_base_path.clear();
                *catalog = crate::plugin_compatibility::resolve_plugin_catalog_relationships(std::mem::take(catalog), &env);
            }
            Ok(surface) => {
                apply_plugin_runtime_surface(&mut catalog.plugins[i], &surface);
                if catalog.plugins[i].status != PLUGIN_STATUS_ACTIVE {
                    *catalog = crate::plugin_compatibility::resolve_plugin_catalog_relationships(std::mem::take(catalog), &env);
                }
            }
        }
    }
    crate::plugin_resource_limits::enforce_plugin_catalog_global_resource_limits(catalog);
    *catalog = crate::plugin_compatibility::resolve_plugin_catalog_relationships(std::mem::take(catalog), &env);
    let _ = crate::plugin_control_runtime::PluginControlRuntime::close(&*rt);
}

/// Go `pluginCatalogNeedsControlRegistration`: an active plugin with a
/// control script and no registered surface yet.
pub fn plugin_catalog_needs_control_registration(catalog: &PluginCatalog) -> bool {
    catalog.plugins.iter().any(|plugin| {
        !plugin.builtin
            && plugin.status == PLUGIN_STATUS_ACTIVE
            && !plugin.control_main_path.is_empty()
            && plugin.capabilities.is_empty()
            && plugin.virtual_interfaces.is_empty()
            && plugin.objects.is_empty()
            && plugin.hooks.is_empty()
            && plugin.resources.is_empty()
            && plugin.actions.is_empty()
            && plugin.services.is_empty()
            && plugin.event_subscriptions.is_empty()
            && plugin.ui.is_none()
    })
}

/// Go `ensurePluginCatalogControlRegistration`.
pub fn ensure_plugin_catalog_control_registration(catalog: &mut PluginCatalog, cfg: Option<&Config>) {
    if !plugin_catalog_needs_control_registration(catalog) {
        return;
    }
    apply_plugin_control_registration_surfaces(catalog, cfg);
}

/// Go `applyPluginRuntimeSurface`.
pub fn apply_plugin_runtime_surface(plugin: &mut LoadedPlugin, surface: &PluginRuntimeSurface) {
    if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE {
        return;
    }
    plugin.capabilities = GoSlice::appended(surface.capabilities.to_vec());
    plugin.virtual_interfaces = GoSlice::appended(surface.virtual_interfaces.to_vec());
    plugin.objects = GoSlice::appended(surface.objects.to_vec());
    plugin.hooks = clone_plugin_hooks(&surface.hooks);
    plugin.resources = GoSlice::appended(surface.resources.to_vec());
    plugin.actions = GoSlice::appended(surface.actions.to_vec());
    plugin.services = crate::plugin_services::clone_plugin_services(&surface.services);
    plugin.event_subscriptions = GoSlice::appended(surface.event_subscriptions.to_vec());
    plugin.ring_subscriptions = GoSlice::appended(surface.ring_subscriptions.to_vec());
    plugin.ui = crate::plugin_control_lifecycle::clone_plugin_ui(surface.ui.as_deref());
    finalize_plugin_runtime_surface(plugin);
}

/// Go `finalizePluginRuntimeSurface`: the checks a registered surface must
/// pass; the first failure puts the plugin in error.
pub fn finalize_plugin_runtime_surface(plugin: &mut LoadedPlugin) {
    if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE {
        return;
    }
    if plugin.resource_limits.objects_per_plugin == 0 {
        plugin.resource_limits = crate::plugin_resource_limits::plugin_resource_limits_from_config(None);
    }
    let checks: [fn(&mut LoadedPlugin) -> Result<()>; 9] = [
        crate::plugin_resource_limits::validate_plugin_surface_definition_limits,
        crate::plugin_services::validate_plugin_services,
        crate::plugin_control_events::validate_plugin_event_subscriptions,
        crate::plugin_control_ring::validate_plugin_ring_subscriptions,
        validate_plugin_ui_access,
        crate::plugin_object::resolve_plugin_objects,
        crate::plugin_resource_limits::validate_plugin_aggregate_object_limits,
        |plugin| crate::plugin_object::validate_plugin_hook_program_refs(plugin),
        crate::plugin_assets::resolve_plugin_assets,
    ];
    for check in checks {
        if let Err(err) = check(plugin) {
            plugin.status = PLUGIN_STATUS_ERROR.to_string();
            plugin.runtime = crate::plugin_runtime::invalid_plugin_runtime_state();
            plugin.error = format!("{err:#}");
            plugin.static_dir.clear();
            plugin.asset_base_path.clear();
            return;
        }
    }
}

/// Go `pluginManifestOnlyRuntimeSnapshot`: every active external plugin as
/// manifest-only.
pub fn plugin_manifest_only_runtime_snapshot(catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
    let states = catalog
        .plugins
        .iter()
        .filter(|plugin| !plugin.builtin && plugin.status == PLUGIN_STATUS_ACTIVE)
        .map(|plugin| (plugin.id().to_string(), crate::plugin_runtime::external_plugin_runtime_state()))
        .collect();
    PluginRuntimeSnapshot { plugins: Some(states), surfaces: None }
}

/// Go `completePluginRuntimeSnapshot`: the snapshot with a manifest-only
/// state for every active plugin it does not report.
pub fn complete_plugin_runtime_snapshot(catalog: &PluginCatalog, snapshot: &PluginRuntimeSnapshot) -> PluginRuntimeSnapshot {
    if snapshot.plugins.as_ref().is_none_or(BTreeMap::is_empty) {
        return plugin_manifest_only_runtime_snapshot(catalog);
    }
    let mut out = clone_plugin_runtime_snapshot(snapshot);
    let plugins = snapshot_plugins_mut(&mut out);
    for plugin in catalog.plugins.iter() {
        if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE {
            continue;
        }
        plugins.entry(plugin.id().to_string()).or_insert_with(crate::plugin_runtime::external_plugin_runtime_state);
    }
    out
}

/// Go `applyPluginCatalogDatabaseUsage`: each plugin's stored record usage.
pub fn apply_plugin_catalog_database_usage(catalog: &mut PluginCatalog, db: Option<&dyn RuleStore>) {
    if let Some(db) = db {
        crate::plugin_resource_limits::apply_plugin_database_resource_usage(catalog, db);
    }
}

/// The kernel runtime's plugin pipeline (`pm.kernelRuntime.(pluginPipelineRuntime)`).
fn kernel_plugin_pipeline(pm: &ProcessManager) -> Option<&dyn PluginPipelineRuntime> {
    pm.kernel_runtime.as_deref().and_then(|rt| rt.as_plugin_pipeline())
}

impl ProcessManager {
    /// Go `pluginCatalogWithConfig`: the catalog the API lists, with the
    /// runtime states and the database usage.
    pub fn plugin_catalog_with_config(&self, fallback: Option<&Config>) -> PluginCatalog {
        let mut catalog = self.plugin_catalog_with_runtime_state(fallback);
        apply_plugin_catalog_database_usage(&mut catalog, self.db.as_ref().map(|db| db as &dyn RuleStore));
        catalog
    }

    /// Go `pluginCatalogWithRuntimeState`: what plugin actions and resource
    /// requests look up.
    pub fn plugin_catalog_with_runtime_state(&self, fallback: Option<&Config>) -> PluginCatalog {
        let cfg = self.cfg.as_deref().or(fallback);
        let mut catalog = self.plugin_catalog_with_control_surface(cfg);
        if let Some(runtime) = kernel_plugin_pipeline(self) {
            let mut snapshots = vec![runtime.plugin_snapshot()];
            if let Some(plugin_runtime) = self.plugin_runtime() {
                snapshots.push(plugin_runtime.snapshot());
            }
            let combined = combine_plugin_dataplane_snapshots(&catalog, &snapshots);
            let complete = complete_plugin_runtime_snapshot(&catalog, &combined);
            merge_plugin_runtime_snapshot(&mut catalog, &complete);
            catalog = resolve_plugin_catalog_after_runtime_surfaces(catalog);
            catalog.hot_reload = Some(Box::new(self.snapshot_plugin_catalog_hot_reload_status()));
            return catalog;
        }
        let Some(plugin_runtime) = self.plugin_runtime() else {
            catalog.hot_reload = Some(Box::new(self.snapshot_plugin_catalog_hot_reload_status()));
            return catalog;
        };
        let snapshot = plugin_runtime.reconcile(&catalog);
        merge_plugin_runtime_snapshot(&mut catalog, &snapshot);
        catalog = resolve_plugin_catalog_after_runtime_surfaces(catalog);
        catalog.hot_reload = Some(Box::new(self.snapshot_plugin_catalog_hot_reload_status()));
        catalog
    }

    /// Go `pluginCatalogWithControlSurface`: the running catalog with the
    /// surfaces the control runtime registered and the stored hook bindings.
    pub fn plugin_catalog_with_control_surface(&self, cfg: Option<&Config>) -> PluginCatalog {
        let (mut catalog, catalog_cfg, source_dir) = self.plugin_catalog_with_state(cfg);
        if !source_dir.is_empty() {
            catalog.directory = source_dir;
        }
        let db = self.db.as_ref().map(|db| db as &dyn RuleStore);
        let snapshot = self.plugin_control_runtime().map(|rt| match rt.as_plugin_control_manager() {
            Some(manager) => {
                let (snapshot, registered) = manager.snapshot_with_plugins();
                keep_registered_plugin_versions(&mut catalog, &registered);
                snapshot
            }
            None => rt.snapshot(),
        });
        match snapshot {
            Some(snapshot) if snapshot.plugins.as_ref().is_some_and(|p| !p.is_empty()) || snapshot.surfaces.as_ref().is_some_and(|s| !s.is_empty()) => {
                apply_plugin_runtime_snapshot(&mut catalog, &snapshot);
            }
            // No control runtime, or one that has not reconciled yet (the
            // initial dataplane reconcile under redistribute_mu):
            // registration is side-effect free.
            _ => apply_plugin_control_registration_surfaces(&mut catalog, Some(&catalog_cfg)),
        }
        let catalog = resolve_plugin_catalog_after_runtime_surfaces(catalog);
        crate::plugin_hook_bindings::apply_plugin_hook_bindings_from_db(catalog, db)
    }

    /// Go `reconcilePluginDataplaneForCatalog`: the kernel pipeline (through
    /// a redistribution when the kernel runtime takes the catalog with its
    /// rules) and the plugin dataplane runtime; whether it redistributed.
    pub fn reconcile_plugin_dataplane_for_catalog(&self, catalog: &PluginCatalog) -> (PluginRuntimeSnapshot, bool) {
        let mut snapshots = Vec::with_capacity(2);
        let mut redistributed = false;
        let outputs = crate::plugin_hook_bindings::plugin_hook_outputs(catalog);
        self.sync_device_hook_outputs(outputs.clone());
        *self.hook_outputs.lock() = outputs;
        let pipeline = kernel_plugin_pipeline(self);
        if let Some(runtime) = pipeline {
            if self.kernel_runtime.as_deref().is_some_and(|rt| rt.as_with_plugin_catalog().is_some()) {
                self.redistribute_workers();
                snapshots.push(runtime.plugin_snapshot());
                redistributed = true;
            } else {
                snapshots.push(runtime.reconcile_plugins(catalog));
            }
        }
        if let Some(plugin_runtime) = self.plugin_runtime() {
            let independent =
                if pipeline.is_some() { plugin_catalog_with_hook_engines(catalog, &[crate::plugin_runtime::PLUGIN_ENGINE_NETFILTER]) } else { catalog.clone() };
            snapshots.push(plugin_runtime.reconcile(&independent));
        }
        if !redistributed {
            // A redistribution did it.
            self.sync_receive_steering();
        }
        if snapshots.is_empty() {
            return (plugin_manifest_only_runtime_snapshot(catalog), redistributed);
        }
        (complete_plugin_runtime_snapshot(catalog, &combine_plugin_dataplane_snapshots(catalog, &snapshots)), redistributed)
    }

    /// Go `reconcilePluginsForRuntime`.
    pub fn reconcile_plugins_for_runtime(&self) -> PluginRuntimeSnapshot {
        self.reconcile_plugins_for_runtime_with_error().0
    }

    /// Go `reconcilePluginsForRuntimeWithError`: one plugin reconcile under
    /// `plugin_reconcile_mu`, with its status and retry schedule.
    pub fn reconcile_plugins_for_runtime_with_error(&self) -> (PluginRuntimeSnapshot, Result<()>) {
        let _reconcile = self.plugin_reconcile_mu.lock();
        // Plugins can contribute managed networks; a reconcile may change them.
        struct NoteInputs<'a>(&'a ProcessManager);
        impl Drop for NoteInputs<'_> {
            fn drop(&mut self) {
                self.0.note_managed_runtime_inputs_changed();
            }
        }
        let _note = NoteInputs(self);
        let started_at = GoTime::now();
        self.state.lock().plugin_reconcile.plugin_reconcile_last_attempt_at = started_at;
        let (mut catalog, _, source_dir) = self.plugin_catalog_with_state(self.cfg.as_deref());
        catalog.directory = source_dir;
        // Go took every plugin for enabled when their states could not be
        // read: the pass started the disabled ones, and did not stop the one
        // it ran for.
        let (snapshot, result) = match crate::plugin_runtime::stored_plugin_states(self.db.as_ref().map(|db| db as &dyn RuleStore)) {
            Ok(states) => self.reconcile_plugin_catalog_for_runtime(crate::plugin_runtime::apply_plugin_enabled_states(catalog, states)),
            Err(err) => (PluginRuntimeSnapshot::default(), Err(anyhow!("read plugin states: {err:#}"))),
        };
        let completed_at = GoTime::now();
        {
            let mut st = self.state.lock();
            let p = &mut st.plugin_reconcile;
            match &result {
                Err(err) => {
                    p.plugin_reconcile_last_error = go_trim_space(&format!("{err:#}")).to_string();
                    p.plugin_reconcile_retry_count += 1;
                    p.plugin_reconcile_next_retry_at =
                        completed_at.add(crate::controlplane_reconcile::next_dataplane_reconcile_retry_delay(p.plugin_reconcile_retry_count));
                }
                Ok(()) => {
                    p.plugin_reconcile_last_error.clear();
                    p.plugin_reconcile_retry_count = 0;
                    p.plugin_reconcile_next_retry_at = GoTime::default();
                    p.plugin_reconcile_last_applied_at = completed_at;
                }
            }
        }
        (snapshot, result)
    }

    /// Go `reconcilePluginCatalogForRuntime`: the control runtime, the
    /// dataplanes, the pending eBPF state migrations and the post-dataplane
    /// resource replay, inside a resource migration transaction the pass
    /// owns unless one is already open.
    pub fn reconcile_plugin_catalog_for_runtime(&self, mut catalog: PluginCatalog) -> (PluginRuntimeSnapshot, Result<()>) {
        use crate::plugin_resource_migration::PluginResourceMigrationTransactionRuntime;

        let control = self.plugin_control_runtime().cloned();
        let migration_runtime: Option<&dyn PluginResourceMigrationTransactionRuntime> = control.as_deref().and_then(|rt| rt.as_resource_migration_transaction_runtime());
        let mut migration_owned = false;
        if let Some(runtime) = migration_runtime {
            if runtime.plugin_resource_migration_transaction_id().is_empty() {
                if let Err(err) = runtime.begin_plugin_resource_migration_transaction() {
                    return (PluginRuntimeSnapshot::default(), Err(anyhow!("begin plugin resource migration transaction: {err:#}")));
                }
                migration_owned = true;
            }
        }
        struct Rollback<'a> {
            runtime: Option<&'a dyn PluginResourceMigrationTransactionRuntime>,
            armed: bool,
        }
        impl Drop for Rollback<'_> {
            fn drop(&mut self) {
                if let (true, Some(runtime)) = (self.armed, self.runtime) {
                    let _ = runtime.rollback_plugin_resource_migration_transaction();
                }
            }
        }
        let mut rollback = Rollback { runtime: migration_runtime, armed: migration_owned };

        let db = self.db.as_ref().map(|db| db as &dyn RuleStore);
        let mut issues: BTreeMap<String, String> = BTreeMap::new();
        match control.as_deref() {
            Some(control) => {
                let control_snapshot = control.reconcile(&catalog);
                apply_plugin_runtime_snapshot(&mut catalog, &control_snapshot);
                catalog = crate::plugin_runtime::apply_plugin_states_from_db(catalog, db);
                for plugin in catalog.plugins.iter() {
                    let Some(state) = control_snapshot.state_for(plugin.id()).filter(|state| !state.error.is_empty()) else { continue };
                    record_plugin_runtime_issue(&mut issues, plugin.id(), &state.error);
                    log::printf!("plugin control runtime: {}: {}", plugin.id(), state.error);
                }
            }
            None => {
                apply_plugin_control_registration_surfaces(&mut catalog, self.cfg.as_deref());
                catalog = crate::plugin_runtime::apply_plugin_states_from_db(catalog, db);
            }
        }
        let refresh_core_plans = crate::plugin_runtime_update::plugin_catalog_may_affect_active_core_plans(&catalog, self.cfg.as_deref());
        let catalog = crate::plugin_hook_bindings::apply_plugin_hook_bindings_from_db(catalog, db);
        let (snapshot, redistributed) = self.reconcile_plugin_dataplane_for_catalog(&catalog);
        let mut migration_failed = false;
        let (migration_runtimes, pending_migrations) = pending_plugin_ebpf_state_migrations_for_process(self);
        let mut completed_migrations: Vec<PluginEBPFStateMigration> = Vec::new();
        if !pending_migrations.is_empty() {
            match control.as_deref().and_then(|rt| rt.as_ebpf_state_migrator()) {
                None => {
                    for migration in &pending_migrations {
                        record_plugin_runtime_issue(&mut issues, &migration.plugin_id, "plugin control runtime does not support eBPF state migration");
                    }
                    migration_failed = true;
                }
                Some(migrator) => {
                    let (completed, failures) = migrator.apply_plugin_ebpf_state_migrations(&catalog, &snapshot, &pending_migrations);
                    completed_migrations = completed;
                    for (plugin_id, err) in failures.unwrap_or_default() {
                        record_plugin_runtime_issue(&mut issues, &plugin_id, &format!("{err:#}"));
                        log::printf!("plugin eBPF state migration: {}: {:#}", plugin_id, err);
                        migration_failed = true;
                    }
                }
            }
        }
        if let (Some(reconciler), false) = (control.as_deref().and_then(|rt| rt.as_post_dataplane_reconciler()), migration_failed) {
            let replay_catalog = plugin_catalog_without_runtime_issues(&catalog, &issues);
            for (plugin_id, err) in reconciler.reapply_plugin_runtime_resources_after_dataplane(&replay_catalog, &snapshot).unwrap_or_default() {
                record_plugin_runtime_issue(&mut issues, &plugin_id, &format!("{err:#}"));
                log::printf!("plugin post-dataplane runtime resource replay: {}: {:#}", plugin_id, err);
            }
        }
        for plugin in catalog.plugins.iter() {
            let Some(state) = snapshot.state_for(plugin.id()).filter(|state| !state.error.is_empty()) else { continue };
            record_plugin_runtime_issue(&mut issues, plugin.id(), &state.error);
            log::printf!("plugin runtime: {}: {}", plugin.id(), state.error);
        }
        if issues.is_empty() {
            if let (Some(runtime), true) = (migration_runtime, migration_owned) {
                if let Err(err) = runtime.commit_plugin_resource_migration_transaction() {
                    return (snapshot, Err(anyhow!("commit plugin resource migration transaction: {err:#}")));
                }
                rollback.armed = false;
            }
            for runtime in &migration_runtimes {
                runtime.complete_plugin_ebpf_state_migrations(&completed_migrations);
            }
            self.mark_plugin_reconcile_resources_after_runtime(&catalog, &snapshot);
            if refresh_core_plans && !redistributed {
                self.redistribute_workers();
            }
            return (snapshot, Ok(()));
        }
        if let (Some(runtime), true) = (migration_runtime, migration_owned) {
            if let Err(err) = runtime.rollback_plugin_resource_migration_transaction() {
                record_plugin_runtime_issue(&mut issues, "resource_migration", &format!("{err:#}"));
            }
            rollback.armed = false;
        }
        self.mark_plugin_reconcile_resources_after_runtime(&catalog, &snapshot);
        if refresh_core_plans {
            self.redistribute_workers();
        }
        let messages: Vec<String> = issues.iter().map(|(id, message)| format!("{id}: {message}")).collect();
        (snapshot, Err(anyhow!("plugin runtime update failed: {}", messages.join("; "))))
    }

    /// Go `ApplyPluginResourceReconcileFromControl`: a resource write whose
    /// runtime update is `plugin_reconcile` re-runs the dataplanes.
    pub fn apply_plugin_resource_reconcile_from_control(&self, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<()> {
        let Some(db) = self.db.as_ref() else { return Err(anyhow!("plugin process manager is unavailable")) };
        if resource.runtime_update != "plugin_reconcile" {
            return crate::plugin_runtime_update::apply_plugin_resource_runtime_update(db, Some(self), plugin, resource);
        }
        let (allowed, reason) = crate::plugin_control::plugin_control_stability_allowed(plugin, self.cfg.as_deref());
        if !allowed {
            let err = anyhow!("{reason}");
            let _ = crate::plugin_runtime_update::mark_plugin_runtime_error(db, plugin.id(), "resource", &resource.id, &err);
            return Err(err);
        }
        let (mut catalog, catalog_cfg, _) = self.plugin_catalog_with_state(self.cfg.as_deref());
        apply_plugin_control_registration_surfaces(&mut catalog, Some(&catalog_cfg));
        let catalog = resolve_plugin_catalog_after_runtime_surfaces(catalog);
        let refresh_core_plans = crate::plugin_runtime_update::plugin_catalog_may_affect_active_core_plans(&catalog, Some(&catalog_cfg))
            || crate::plugin_runtime_update::plugin_resource_affects_active_core_plans(plugin, resource, Some(&catalog_cfg));
        let catalog = crate::plugin_hook_bindings::apply_plugin_hook_bindings_from_db(catalog, Some(db));
        let (snapshot, redistributed) = self.reconcile_plugin_dataplane_for_catalog(&catalog);
        if let Some(ringer) = self.plugin_control_runtime().and_then(|rt| rt.as_ring_reconciler()) {
            ringer.reconcile_plugin_ring_subscriptions_after_dataplane(&snapshot);
        }
        for plugin in catalog.plugins.iter() {
            if let Some(state) = snapshot.state_for(plugin.id()).filter(|state| !state.error.is_empty()) {
                log::printf!("plugin runtime: {}: {}", plugin.id(), state.error);
            }
        }
        self.mark_plugin_reconcile_resources_after_runtime(&catalog, &snapshot);
        if refresh_core_plans && !redistributed {
            self.redistribute_workers();
        }
        crate::plugin_runtime_update::plugin_reconcile_resource_error(Some(db), plugin.id(), &resource.id)
    }

    /// Go `markPluginReconcileResourcesAfterRuntime`: the runtime status of
    /// every `plugin_reconcile` resource after a pass.
    pub fn mark_plugin_reconcile_resources_after_runtime(&self, catalog: &PluginCatalog, snapshot: &PluginRuntimeSnapshot) {
        let Some(db) = self.db.as_ref() else { return };
        for plugin in catalog.plugins.iter() {
            if plugin.status != PLUGIN_STATUS_ACTIVE {
                continue;
            }
            let state = snapshot.state_for(plugin.id());
            for resource in plugin.resources.iter().filter(|resource| resource.runtime_update == "plugin_reconcile") {
                let status = match veer_store::plugin_runtime_status_or_nil(db, plugin.id(), "resource", &resource.id) {
                    Ok(status) => status,
                    Err(err) => {
                        log::printf!("plugin runtime status lookup failed: {}/{}: {:#}", plugin.id(), resource.id, err);
                        continue;
                    }
                };
                let Some(status) = status else { continue };
                if let Some(state) = state.as_ref().filter(|state| !go_trim_space(&state.error).is_empty()) {
                    if let Err(err) = crate::plugin_runtime_update::mark_plugin_runtime_error(db, plugin.id(), "resource", &resource.id, &anyhow!("{}", state.error)) {
                        log::printf!("plugin runtime status error update failed: {}/{}: {:#}", plugin.id(), resource.id, err);
                    }
                    continue;
                }
                if status.status == "applied" && status.last_error.is_empty() && status.applied_revision == status.revision {
                    continue;
                }
                if let Err(err) = crate::plugin_runtime_update::mark_plugin_runtime_applied_to_current_revision(db, plugin.id(), "resource", &resource.id) {
                    log::printf!("plugin runtime status applied update failed: {}/{}: {:#}", plugin.id(), resource.id, err);
                }
            }
        }
    }
}

/// Go `pluginCatalogWithHookEngines`: the catalog with only the hooks of
/// the given engines.
pub fn plugin_catalog_with_hook_engines(catalog: &PluginCatalog, engines: &[&str]) -> PluginCatalog {
    let mut out = catalog.clone();
    for plugin in out.plugins.iter_mut() {
        let hooks: Vec<PluginHook> = plugin.hooks.iter().filter(|hook| engines.contains(&hook.engine.as_str())).cloned().collect();
        plugin.hooks = clone_plugin_hooks(&hooks);
    }
    out
}

/// Go `recordPluginRuntimeIssue`.
pub fn record_plugin_runtime_issue(issues: &mut BTreeMap<String, String>, plugin_id: &str, message: &str) {
    if go_trim_space(plugin_id).is_empty() || go_trim_space(message).is_empty() {
        return;
    }
    let current = issues.get(plugin_id).cloned().unwrap_or_default();
    issues.insert(plugin_id.to_string(), join_plugin_runtime_text(&[&current, message]));
}

/// Go `pluginCatalogWithoutRuntimeIssues`.
pub fn plugin_catalog_without_runtime_issues(catalog: &PluginCatalog, issues: &BTreeMap<String, String>) -> PluginCatalog {
    if issues.is_empty() {
        return catalog.clone();
    }
    let mut out = catalog.clone();
    let plugins: Vec<LoadedPlugin> =
        catalog.plugins.iter().filter(|plugin| go_trim_space(issues.get(plugin.id()).map(String::as_str).unwrap_or("")).is_empty()).cloned().collect();
    out.plugins = GoSlice::from_vec(plugins);
    out
}

/// Go `pendingPluginEBPFStateMigrationsForProcess`: the runtimes with
/// loaded objects, and their pending migrations, distinct and in key order.
pub fn pending_plugin_ebpf_state_migrations_for_process(pm: &ProcessManager) -> (Vec<&dyn PluginEBPFStateMigrationRuntime>, Vec<PluginEBPFStateMigration>) {
    let mut runtimes: Vec<&dyn PluginEBPFStateMigrationRuntime> = Vec::with_capacity(2);
    if let Some(runtime) = pm.kernel_runtime.as_deref().and_then(|rt| rt.as_plugin_ebpf_state_migration_runtime()) {
        runtimes.push(runtime);
    }
    if let Some(runtime) = pm.plugin_runtime().and_then(|rt| rt.as_ebpf_state_migration_runtime()) {
        runtimes.push(runtime);
    }
    let mut seen = HashSet::new();
    let mut pending = Vec::new();
    for runtime in &runtimes {
        for migration in runtime.pending_plugin_ebpf_state_migrations() {
            if seen.insert(migration.key()) {
                pending.push(migration);
            }
        }
    }
    pending.sort_by_key(PluginEBPFStateMigration::key);
    (runtimes, pending)
}

/// Go `mergePluginRuntimeSnapshot`: a dataplane snapshot over the catalog's
/// control states.
pub fn merge_plugin_runtime_snapshot(catalog: &mut PluginCatalog, snapshot: &PluginRuntimeSnapshot) {
    apply_plugin_runtime_surfaces(catalog, snapshot.surfaces.as_ref());
    for plugin in catalog.plugins.iter_mut() {
        let Some(mut next) = snapshot.state_for(plugin.id()) else { continue };
        let mut current = plugin.runtime.clone();
        if next.worker_queue.is_none() {
            next.worker_queue = current.worker_queue.clone();
        }
        if current.mode.is_empty() || current.mode == PLUGIN_RUNTIME_MODE_REGISTERED || current.mode == PLUGIN_RUNTIME_MODE_INVALID {
            plugin.runtime = next;
            continue;
        }
        if next.mode == PLUGIN_RUNTIME_MODE_DATAPLANE || next.attached || next.attachment_count > 0 || !next.attachments.is_empty() {
            next.reason = join_plugin_runtime_text(&[&current.reason, &next.reason]);
            next.error = join_plugin_runtime_text(&[&current.error, &next.error]);
            plugin.runtime = next;
            continue;
        }
        if next.error.is_empty() {
            continue;
        }
        current.error = join_plugin_runtime_text(&[&current.error, &next.error]);
        current.reason = join_plugin_runtime_text(&[&current.reason, &next.reason]);
        plugin.runtime = current;
    }
}

/// Go `joinPluginRuntimeText`: the trimmed, non-empty, distinct values
/// joined with "; ".
pub fn join_plugin_runtime_text(values: &[&str]) -> String {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out: Vec<&str> = Vec::with_capacity(values.len());
    for value in values {
        let value = go_trim_space(value);
        if value.is_empty() || !seen.insert(value) {
            continue;
        }
        out.push(value);
    }
    out.join("; ")
}

/// Go `combinePluginDataplaneSnapshots`: the manifest-only states combined
/// with each snapshot's, the surfaces of the last snapshot that has each.
pub fn combine_plugin_dataplane_snapshots(catalog: &PluginCatalog, snapshots: &[PluginRuntimeSnapshot]) -> PluginRuntimeSnapshot {
    let mut result = plugin_manifest_only_runtime_snapshot(catalog);
    for snapshot in snapshots {
        for (id, next) in snapshot.plugins.iter().flatten() {
            let plugins = snapshot_plugins_mut(&mut result);
            let current = plugins.remove(id).unwrap_or_default();
            plugins.insert(id.clone(), combine_plugin_runtime_states(current, next.clone()));
        }
        if let Some(surfaces) = snapshot.surfaces.as_ref().filter(|surfaces| !surfaces.is_empty()) {
            let result_surfaces = result.surfaces.get_or_insert_with(BTreeMap::new);
            for (id, surface) in surfaces {
                result_surfaces.insert(id.clone(), surface.clone());
            }
        }
    }
    result
}

fn mode_is_placeholder(mode: &str) -> bool {
    mode.is_empty() || mode == PLUGIN_RUNTIME_MODE_REGISTERED || mode == PLUGIN_RUNTIME_MODE_INVALID
}

/// Go `combinePluginRuntimeStates`: two runtimes' states of one plugin.
pub fn combine_plugin_runtime_states(mut current: PluginRuntimeState, next: PluginRuntimeState) -> PluginRuntimeState {
    if mode_is_placeholder(&current.mode) {
        current = next;
    } else if !mode_is_placeholder(&next.mode) {
        current.attachments.extend(next.attachments.iter().cloned());
        current.attachable = current.attachable || next.attachable;
        current.attached = current.attached || next.attached;
        current.reason = join_plugin_runtime_text(&[&current.reason, &next.reason]);
        current.error = join_plugin_runtime_text(&[&current.error, &next.error]);
        if next.worker_queue.is_some() {
            current.worker_queue = next.worker_queue;
        }
        if next.event_bus.is_some() {
            current.event_bus = next.event_bus;
        }
        if next.operations.is_some() {
            current.operations = next.operations;
        }
        if next.ring_buffers.is_some() {
            current.ring_buffers = next.ring_buffers;
        }
        if next.control_health.is_some() {
            current.control_health = next.control_health;
        }
        if next.isolation.is_some() {
            current.isolation = next.isolation;
        }
        if !next.metrics.is_empty() {
            current.metrics.extend(next.metrics.iter().cloned());
        }
        if !next.leases.is_empty() {
            current.leases.extend(next.leases.iter().cloned());
        }
        if !current.error.is_empty() {
            current.mode = PLUGIN_RUNTIME_MODE_ERROR.to_string();
        } else if current.attached || !current.attachments.is_empty() {
            current.mode = PLUGIN_RUNTIME_MODE_DATAPLANE.to_string();
        } else if !next.mode.is_empty() {
            current.mode = next.mode;
        }
    }
    current.attachments = unique_plugin_attachment_states(&current.attachments);
    current.attachment_count = current.attachments.len() as i64;
    current.attached = current.attached || current.attachment_count > 0;
    current
}

/// Go `uniquePluginAttachmentStates`: distinct by engine, hook, attach,
/// stage, interface, netfilter placement, program and slot; sorted.
pub fn unique_plugin_attachment_states(states: &[PluginAttachmentState]) -> GoSlice<PluginAttachmentState> {
    if states.len() < 2 {
        return sorted_plugin_attachment_states(states);
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(states.len());
    for state in states {
        let key = [
            state.engine.as_str(),
            &state.hook_id,
            &state.attach,
            &state.stage,
            &state.interface,
            &state.family,
            &state.netfilter_hook,
            &state.phase,
            &state.namespace,
            &state.program,
            &state.chain_slot.to_string(),
        ]
        .join("\x00");
        if seen.insert(key) {
            out.push(state.clone());
        }
    }
    sorted_plugin_attachment_states(&out)
}

/// Go `pluginRuntimeErrorState`.
pub fn plugin_runtime_error_state(message: &str) -> PluginRuntimeState {
    PluginRuntimeState {
        mode: PLUGIN_RUNTIME_MODE_ERROR.to_string(),
        reason: "plugin runtime failed".to_string(),
        error: message.to_string(),
        ..Default::default()
    }
}

/// Go `pluginDataplaneStabilityAllowed`.
pub fn plugin_dataplane_stability_allowed(plugin: &LoadedPlugin) -> (bool, String) {
    let mut stability = go_trim_space(&veer_gocompat::strings::to_lower(&plugin.plugin_manifest__stability)).to_string();
    if stability.is_empty() {
        stability = PLUGIN_STABILITY_LAB.to_string();
    }
    match stability.as_str() {
        PLUGIN_STABILITY_STABLE | PLUGIN_STABILITY_PREVIEW | PLUGIN_STABILITY_LAB => (true, String::new()),
        PLUGIN_STABILITY_DEPRECATED => (false, "plugin stability is deprecated; external dataplane attach is disabled".to_string()),
        _ => (false, "plugin stability is unknown; external dataplane attach is disabled".to_string()),
    }
}

/// Go `sortedPluginAttachmentStates` (nil for none).
pub fn sorted_plugin_attachment_states(states: &[PluginAttachmentState]) -> GoSlice<PluginAttachmentState> {
    if states.is_empty() {
        return GoSlice::nil();
    }
    let mut out = states.to_vec();
    out.sort_by(|a, b| {
        use std::cmp::Ordering;
        if a.interface != b.interface {
            return a.interface.cmp(&b.interface);
        }
        if a.attach != b.attach {
            return a.attach.cmp(&b.attach);
        }
        if a.stage != b.stage {
            return a.stage.cmp(&b.stage);
        }
        if a.chain_slot != b.chain_slot {
            if a.chain_slot == 0 {
                return Ordering::Greater;
            }
            if b.chain_slot == 0 {
                return Ordering::Less;
            }
            return a.chain_slot.cmp(&b.chain_slot);
        }
        (a.priority, &a.hook_id, &a.family, &a.netfilter_hook, &a.phase, &a.namespace, &a.program).cmp(&(
            b.priority,
            &b.hook_id,
            &b.family,
            &b.netfilter_hook,
            &b.phase,
            &b.namespace,
            &b.program,
        ))
    });
    GoSlice::from_vec(out)
}

/// Go `clonePluginRuntimeSnapshot`: a copy with every state's attachments
/// sorted; `plugins` is always set (Go makes the map), `surfaces` only
/// when there are some.
pub fn clone_plugin_runtime_snapshot(snapshot: &PluginRuntimeSnapshot) -> PluginRuntimeSnapshot {
    let mut plugins = BTreeMap::new();
    for (id, state) in snapshot.plugins.iter().flatten() {
        let mut state = state.clone();
        state.attachments = sorted_plugin_attachment_states(&state.attachments);
        state.leases = GoSlice::appended(state.leases.to_vec());
        plugins.insert(id.clone(), state);
    }
    let surfaces = snapshot.surfaces.as_ref().filter(|surfaces| !surfaces.is_empty()).cloned();
    PluginRuntimeSnapshot { plugins: Some(plugins), surfaces }
}

/// Go `validatePluginUIAccess`: the UI may only use declared resources and
/// actions and the resource access the control section grants.
pub fn validate_plugin_ui_access(plugin: &mut LoadedPlugin) -> Result<()> {
    let Some(ui) = plugin.ui.as_deref() else { return Ok(()) };
    for access in ui.resources.iter() {
        let Some(resource) = plugin.resources.iter().find(|resource| resource.id == access.resource) else {
            return Err(anyhow!("ui.resources references undeclared resource {}", quote(&access.resource)));
        };
        for method in access.methods.iter() {
            if !crate::plugin_control_runtime::pending::plugin_resource_allows(resource, method) {
                return Err(anyhow!("ui.resources method {method} is not exposed by resource {}", quote(&access.resource)));
            }
        }
    }
    for action in ui.actions.iter() {
        if !plugin.actions.iter().any(|declared| declared.id == *action) {
            return Err(anyhow!("ui.actions references undeclared action {}", quote(action)));
        }
    }
    for access in ui.resource_access.iter() {
        for method in access.methods.iter() {
            if !crate::plugin_control::plugin_control_has_resource_access(plugin, &access.plugin, &access.resource, method) {
                return Err(anyhow!("ui.resource_access {}/{} method {method} is not granted by control.resource_access", access.plugin, access.resource));
            }
        }
    }
    Ok(())
}

/// Go `clonePluginHooks` (nil for none).
pub fn clone_plugin_hooks(hooks: &[PluginHook]) -> GoSlice<PluginHook> {
    GoSlice::appended(hooks.to_vec())
}

#[cfg(test)]
mod tests;
