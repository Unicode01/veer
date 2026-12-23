//! Port of internal/app/plugin_dataplane_linux.go: the plugin dataplane
//! runtime of hooks outside the ordered kernel pipeline. TC hooks in
//! observe mode with explicit interfaces attach directly as cls_bpf filters
//! (priorities and handles from 40000, a generation update in
//! plugin_dataplane_reconcile_linux.rs); netfilter hooks go to the netfilter
//! runtime (kernel_plugin_netfilter_linux.rs). Also the loaded plugin
//! objects every runtime shares.
//!
//! Go's `*ebpf.Collection` pointers that several object references share
//! are `Arc<Collection>` here: Go's `coll.Close()` is dropping the last
//! reference (a generation that no runtime keeps closes its collections),
//! and its `%p` identity is `Arc::as_ptr`. Go's `*netlink.BpfFilter`
//! pointers are `Arc<BpfFilter>`, compared with `Arc::ptr_eq`.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, RwLock};

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_ebpf::netlink::{self as tcnl, BpfFilter};
use veer_ebpf::{Collection, CollectionOptions, CollectionSpec, Map, Program};
use veer_gocompat::fmt::quote;
use veer_gocompat::json::GoSlice;
use veer_gocompat::log;

use crate::gosync::Mutex;
use crate::kernel_plugin_netfilter_linux::{kernel_netfilter_plugin_attachments_staged, new_kernel_netfilter_plugin_pipeline_runtime, KernelNetfilterPluginPipelineRuntime};
use crate::kernel_runtime::KERNEL_ENGINE_TC;
use crate::model::{Config, LoadedPlugin, PluginCatalog, PluginEBPFStateMigration, PluginObject, PluginObjectStateMap, PluginRuntimeState};
use crate::plugin_dataplane::{
    clone_plugin_runtime_snapshot, combine_plugin_dataplane_snapshots, complete_plugin_runtime_snapshot, plugin_dataplane_stability_allowed,
    plugin_runtime_error_state, DisabledPluginDataplaneRuntime, PluginDataplaneHealthRuntime, PluginDataplaneRuntime, PluginRuntimeSnapshot,
};
use crate::plugin_dataplane_reconcile_linux::PluginDirectTCUpdate;
use crate::plugin_runtime::{PLUGIN_OBJECT_STATUS_VERIFIED, PLUGIN_RUNTIME_MODE_ERROR, PLUGIN_STATUS_ACTIVE};
use crate::plugin_state_map_migration::PluginEBPFStateMigrationRuntime;
use crate::plugin_state_map_migration_linux::PluginObjectMigrationRef;

/// Go `pluginTCFilterPriorityBase`.
pub const PLUGIN_TC_FILTER_PRIORITY_BASE: u16 = 40000;
/// Go `pluginTCFilterHandleBase`.
pub const PLUGIN_TC_FILTER_HANDLE_BASE: u16 = 40000;
/// Go `pluginTCFilterMaxCount`.
pub const PLUGIN_TC_FILTER_MAX_COUNT: usize = 20000;

/// Go `newPluginDataplaneRuntime`.
pub fn new_plugin_dataplane_runtime(cfg: Option<Arc<Config>>) -> Arc<dyn PluginDataplaneRuntime> {
    match cfg {
        Some(cfg) if cfg.plugins_enabled() => Arc::new(LinuxPluginDataplaneRuntime {
            operation_mu: RwLock::new(()),
            state: Mutex::new(DirectTcState::default()),
            netfilter: Some(new_kernel_netfilter_plugin_pipeline_runtime(Some(cfg.clone()))),
            cfg: Some(cfg),
            combined: Mutex::new(PluginRuntimeSnapshot::default()),
        }),
        _ => Arc::new(DisabledPluginDataplaneRuntime),
    }
}

/// Go `linuxPluginDataplaneRuntime`: `operationMu` serialises reconciles,
/// health checks and close; `mu` is [`DirectTcState`]; `combinedMu` the
/// last combined snapshot.
#[derive(Debug)]
pub struct LinuxPluginDataplaneRuntime {
    pub operation_mu: RwLock<()>,
    pub cfg: Option<Arc<Config>>,
    pub state: Mutex<DirectTcState>,
    pub netfilter: Option<KernelNetfilterPluginPipelineRuntime>,
    pub combined: Mutex<PluginRuntimeSnapshot>,
}

/// The fields of Go's `linuxPluginDataplaneRuntime` that `mu` guards.
#[derive(Debug, Default)]
pub struct DirectTcState {
    pub fingerprint: String,
    pub loaded: BTreeMap<String, LoadedPluginDataplane>,
    pub snapshot: PluginRuntimeSnapshot,
    pub pending_tc: BTreeMap<String, PluginDirectTCUpdate>,
    pub retired_tc: BTreeMap<String, LoadedPluginDataplane>,
}

/// Go `loadedPluginDataplane`: one plugin's direct TC generation.
#[derive(Debug, Clone, Default)]
pub struct LoadedPluginDataplane {
    pub objects: Vec<LoadedPluginObjectRef>,
    pub filters: Vec<Arc<BpfFilter>>,
    pub plans: Vec<PluginTCAttachPlan>,
}

/// Go `pluginDataplaneDesiredPlugin`.
#[derive(Debug, Clone, Default)]
pub struct PluginDataplaneDesiredPlugin {
    pub plugin: LoadedPlugin,
    pub attachments: Vec<PluginTCAttachPlan>,
    pub warnings: Vec<String>,
}

veer_gocompat::go_json_struct! {
    /// Go `pluginTCAttachPlan`.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct PluginTCAttachPlan ["app.pluginTCAttachPlan"] {
        pub plugin_id: String => "plugin_id",
        pub hook_id: String => "hook_id",
        pub object_id: String => "object_id",
        pub object_path: String => "object_path",
        pub object_sha256: String => "object_sha256" [omitempty],
        pub program_ref: String => "program_ref",
        pub program_section: String => "program_section",
        pub interface: String => "interface",
        pub if_index: i64 => "ifindex" as "int",
        pub attach: String => "attach",
        pub mode: String => "mode",
        pub relative_prio: i64 => "relative_priority" as "int",
        pub priority: u16 => "priority" as "uint16",
        pub handle_minor: u16 => "handle_minor" as "uint16",
    }
}


/// Go `loadedPluginObject`: one plugin object loaded into the kernel.
#[derive(Debug, Clone)]
pub struct LoadedPluginObject {
    pub path: String,
    pub spec: Arc<CollectionSpec>,
    pub coll: Option<Arc<Collection>>,
    pub migrations: Vec<PluginEBPFStateMigration>,
}

/// Go `loadedPluginObjectRef`: a loaded object a runtime keeps.
#[derive(Debug, Clone, Default)]
pub struct LoadedPluginObjectRef {
    pub plugin_id: String,
    /// The plugin's version when the object was loaded. Not in Go.
    pub plugin_version: String,
    /// The newest version this one was put in place of by a step back, which
    /// may have to come back when the step fails. Not in Go.
    pub stepped_back_from: String,
    pub object_id: String,
    pub object_path: String,
    pub object_sha256: String,
    pub state_maps: Vec<PluginObjectStateMap>,
    /// The maps loaded as placeholders (`idle_maps` of the hook bindings).
    pub idle_maps: Vec<String>,
    pub migrations: Vec<PluginEBPFStateMigration>,
    pub spec: Option<Arc<CollectionSpec>>,
    pub coll: Option<Arc<Collection>>,
}

impl LoadedPluginObjectRef {
    /// Go `ref.coll.Maps[name]`.
    pub fn map(&self, name: &str) -> Option<&Map> {
        self.coll.as_deref().and_then(|coll| coll.maps.get(name))
    }
}

impl PluginObjectMigrationRef for LoadedPluginObjectRef {
    fn state_maps(&self) -> &[PluginObjectStateMap] {
        &self.state_maps
    }
    fn migrations(&self) -> &[PluginEBPFStateMigration] {
        &self.migrations
    }
    fn migrations_mut(&mut self) -> &mut Vec<PluginEBPFStateMigration> {
        &mut self.migrations
    }
    fn loaded(&self) -> bool {
        self.coll.is_some()
    }
    fn has_loaded_map(&self, name: &str) -> bool {
        self.map(name).is_some()
    }
}

/// A program of a loaded object (Go's `*ebpf.Program` into the object's
/// collection): the collection and the program's name in it.
#[derive(Debug, Clone)]
pub struct PluginProgramHandle {
    pub coll: Arc<Collection>,
    pub name: String,
}

impl PluginProgramHandle {
    /// The program; `None` only for a handle a test made up.
    pub fn program(&self) -> Option<&Program> {
        self.coll.programs.get(&self.name)
    }

    /// Go `prog.FD()` (-1 without a program).
    pub fn fd(&self) -> i32 {
        self.program().map(Program::fd).unwrap_or(-1)
    }
}

/// Go `uniqueLoadedPluginObjectRefs`: each plugin/object/path/collection
/// once, in order.
pub fn unique_loaded_plugin_object_refs(refs: Vec<LoadedPluginObjectRef>) -> Vec<LoadedPluginObjectRef> {
    if refs.len() < 2 {
        return refs;
    }
    let mut seen: HashSet<(String, String, String, usize)> = HashSet::new();
    let mut out = Vec::with_capacity(refs.len());
    for item in refs {
        let ptr = item.coll.as_ref().map(|coll| Arc::as_ptr(coll) as usize).unwrap_or(0);
        if seen.insert((item.plugin_id.clone(), item.object_id.clone(), item.object_path.clone(), ptr)) {
            out.push(item);
        }
    }
    out
}

/// Go `cleanupLoadedPluginObjectCache`: closes every cached collection
/// (drops this cache's references).
pub fn cleanup_loaded_plugin_object_cache(objects: &mut BTreeMap<String, LoadedPluginObject>) {
    for object in objects.values_mut() {
        object.coll = None;
    }
}

/// Go `pluginProgramForAttach`: the program of `section` in the object,
/// the one named `program_ref` when several share it.
pub fn plugin_program_for_attach(object: &LoadedPluginObject, section: &str, program_ref: &str) -> Result<PluginProgramHandle> {
    let Some(coll) = object.coll.as_ref() else {
        return Err(anyhow!("plugin object is not loaded"));
    };
    let mut name: Option<&str> = None;
    for (candidate, spec) in &object.spec.programs {
        if spec.section_name != section {
            continue;
        }
        if candidate == program_ref {
            name = Some(candidate);
            break;
        }
        if name.is_none() {
            name = Some(candidate);
        }
    }
    let Some(name) = name else {
        return Err(anyhow!("program section {} not found in {}", quote(section), object.path));
    };
    if !coll.programs.contains_key(name) {
        return Err(anyhow!("program {} not loaded from {}", quote(name), object.path));
    }
    Ok(PluginProgramHandle { coll: coll.clone(), name: name.to_string() })
}


/// Go `loadPluginObjectForAttach`: the object at `object_path` from the
/// cache, or loaded (and cached) after its digest check.
pub fn load_plugin_object_for_attach(cache: &mut BTreeMap<String, LoadedPluginObject>, object_path: &str, expected_sha256: &str) -> Result<LoadedPluginObject> {
    if let Some(object) = cache.get(object_path) {
        return Ok(object.clone());
    }
    if let Err(err) = veer_ebpf::features::remove_memlock() {
        log::printf!("plugin runtime: remove memlock limit: {err:#}");
    }
    let spec = crate::plugin_object::load_verified_plugin_object_collection_spec(object_path, expected_sha256)
        .map_err(|err| anyhow!("load plugin object spec {object_path}: {err:#}"))?;
    let coll = match Collection::new_with_options(&spec, &CollectionOptions::kernel(Default::default())) {
        Ok(coll) => coll,
        Err(err) => {
            crate::kernel_plugin_pipeline_linux::log_kernel_verifier_details(&err);
            return Err(anyhow!("load plugin object {object_path}: {err}"));
        }
    };
    let object = LoadedPluginObject { path: object_path.to_string(), spec: Arc::new(spec), coll: Some(Arc::new(coll)), migrations: Vec::new() };
    cache.insert(object_path.to_string(), object.clone());
    Ok(object)
}

impl PluginDataplaneRuntime for LinuxPluginDataplaneRuntime {
    /// Go `Reconcile`: the direct TC hooks, then the netfilter hooks.
    fn reconcile(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
        let _operation = self.operation_mu.write().unwrap_or_else(|poison| poison.into_inner());
        let direct = self.reconcile_direct_tc(catalog);
        let netfilter = match &self.netfilter {
            Some(netfilter) => netfilter.reconcile(catalog),
            None => crate::kernel_plugin_pipeline_linux::kernel_plugin_pipeline_manifest_only_snapshot(catalog),
        };
        let combined = complete_plugin_runtime_snapshot(catalog, &combine_plugin_dataplane_snapshots(catalog, &[direct, netfilter]));
        *self.combined.lock() = clone_plugin_runtime_snapshot(&combined);
        combined
    }

    /// Go `Snapshot`.
    fn snapshot(&self) -> PluginRuntimeSnapshot {
        clone_plugin_runtime_snapshot(&self.combined.lock())
    }

    /// Go `Close`.
    fn close(&self) -> Result<()> {
        let _operation = self.operation_mu.write().unwrap_or_else(|poison| poison.into_inner());
        let mut failures = Vec::new();
        if let Err(err) = self.close_direct_tc() {
            failures.push(format!("{err:#}"));
        }
        if let Some(netfilter) = &self.netfilter {
            if let Err(err) = netfilter.close() {
                failures.push(format!("{err:#}"));
            }
        }
        if !failures.is_empty() {
            return Err(anyhow!("plugin dataplane cleanup: {}", failures.join("; ")));
        }
        *self.combined.lock() = PluginRuntimeSnapshot::default();
        Ok(())
    }

    fn as_health(&self) -> Option<&dyn PluginDataplaneHealthRuntime> {
        Some(self)
    }

    fn as_ebpf_state_migration_runtime(&self) -> Option<&dyn PluginEBPFStateMigrationRuntime> {
        Some(self)
    }

    fn plugin_map_controllers(&self) -> crate::plugin_ebpf_maps::PluginEBPFMapControllers<'_> {
        self.plugin_map_controllers_of_runtime()
    }

    fn plugin_object_refs_for_handoff(&self) -> Vec<LoadedPluginObjectRef> {
        self.plugin_object_refs()
    }
}

impl PluginDataplaneHealthRuntime for LinuxPluginDataplaneRuntime {
    /// Go `PluginDataplaneHealthy`: every direct filter is in place and no
    /// update is pending; the netfilter links are attached and not staged.
    fn plugin_dataplane_healthy(&self) -> bool {
        let _operation = self.operation_mu.read().unwrap_or_else(|poison| poison.into_inner());
        let direct_healthy = self.state.lock().loaded_attachments_healthy_locked();
        let Some(netfilter) = self.netfilter.as_ref().filter(|_| direct_healthy) else { return direct_healthy };
        let st = netfilter.state.lock();
        if st.desired.is_empty() {
            return true;
        }
        if kernel_netfilter_plugin_attachments_staged(&st.attachments) {
            return false;
        }
        st.attachments_healthy_locked(&st.desired)
    }
}

impl PluginEBPFStateMigrationRuntime for LinuxPluginDataplaneRuntime {
    /// Go `PendingPluginEBPFStateMigrations` (plugin_state_map_migration_linux.go):
    /// the netfilter objects' migrations.
    fn pending_plugin_ebpf_state_migrations(&self) -> Vec<PluginEBPFStateMigration> {
        self.netfilter.as_ref().map(PluginEBPFStateMigrationRuntime::pending_plugin_ebpf_state_migrations).unwrap_or_default()
    }
    /// Go `CompletePluginEBPFStateMigrations`.
    fn complete_plugin_ebpf_state_migrations(&self, completed: &[PluginEBPFStateMigration]) {
        if let Some(netfilter) = &self.netfilter {
            netfilter.complete_plugin_ebpf_state_migrations(completed);
        }
    }
}

impl LinuxPluginDataplaneRuntime {
    /// Go `pluginObjectRefs` (plugin_map_handoff_linux.go): the netfilter
    /// runtime's objects.
    pub fn plugin_object_refs(&self) -> Vec<LoadedPluginObjectRef> {
        self.netfilter.as_ref().map(KernelNetfilterPluginPipelineRuntime::plugin_object_refs).unwrap_or_default()
    }

    /// Go `reconcileDirectTC`.
    fn reconcile_direct_tc(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
        let mut st = self.state.lock();
        let mut states = BTreeMap::new();
        if !self.dataplane_enabled() {
            for plugin in catalog.plugins.iter().filter(|plugin| !plugin.builtin && plugin.status == PLUGIN_STATUS_ACTIVE) {
                states.insert(plugin.id().to_string(), crate::plugin_runtime::external_plugin_runtime_state());
            }
            if let Err(err) = st.cleanup_locked() {
                for (id, state) in st.snapshot.plugins.iter().flatten() {
                    let mut state = state.clone();
                    state.mode = PLUGIN_RUNTIME_MODE_ERROR.to_string();
                    state.error = format!("{err:#}");
                    states.insert(id.clone(), state);
                }
            }
            st.fingerprint.clear();
            st.snapshot = PluginRuntimeSnapshot { plugins: Some(states), surfaces: None };
            return clone_plugin_runtime_snapshot(&st.snapshot);
        }
        let (desired, plan_states) = self.build_desired_plugins(catalog);
        states.extend(plan_states);
        st.reconcile_direct_tc_plans(desired, states)
    }

    /// Go `closeDirectTC`.
    fn close_direct_tc(&self) -> Result<()> {
        let mut st = self.state.lock();
        st.cleanup_locked()?;
        st.snapshot = PluginRuntimeSnapshot::default();
        st.fingerprint.clear();
        Ok(())
    }

    /// Go `dataplaneEnabled`.
    fn dataplane_enabled(&self) -> bool {
        self.cfg.as_deref().is_some_and(|cfg| cfg.plugins_enabled() && cfg.plugins_dataplane_enabled())
    }

    /// Go `buildDesiredPlugins`: the plugins with direct TC attachments, in
    /// ID order, with their filter priorities assigned.
    fn build_desired_plugins(&self, catalog: &PluginCatalog) -> (Vec<PluginDataplaneDesiredPlugin>, BTreeMap<String, PluginRuntimeState>) {
        let mut states = BTreeMap::new();
        let mut desired = Vec::new();
        for plugin in catalog.plugins.iter().filter(|plugin| !plugin.builtin && plugin.status == PLUGIN_STATUS_ACTIVE) {
            let (allowed, reason) = plugin_dataplane_stability_allowed(plugin);
            if !allowed {
                let mut state = crate::plugin_runtime::external_plugin_runtime_state();
                state.reason = reason;
                states.insert(plugin.id().to_string(), state);
                continue;
            }
            let (item, state) = build_desired_plugin_dataplane(plugin);
            if item.attachments.is_empty() || !state.error.is_empty() {
                states.insert(plugin.id().to_string(), state);
                continue;
            }
            desired.push(item);
        }
        desired.sort_by(|a, b| a.plugin.id().cmp(b.plugin.id()));
        if let Err(err) = assign_plugin_tc_filter_ids(&mut desired) {
            for item in &desired {
                states.insert(item.plugin.id().to_string(), plugin_runtime_error_state(&format!("{err:#}")));
            }
            return (Vec::new(), states);
        }
        (desired, states)
    }
}

impl DirectTcState {
    /// Go `cleanupLocked`: every generation (live, retired, pending) is
    /// retired; what could not be detached stays retired.
    pub fn cleanup_locked(&mut self) -> Result<()> {
        let mut all = BTreeMap::new();
        for (id, loaded) in std::mem::take(&mut self.loaded) {
            all.insert(format!("live/{id}"), loaded);
        }
        for (id, loaded) in std::mem::take(&mut self.retired_tc) {
            all.insert(format!("retired/{id}"), loaded);
        }
        for (id, update) in std::mem::take(&mut self.pending_tc) {
            for (key, loaded) in update.next {
                all.insert(format!("pending/{id}/{key}"), loaded);
            }
        }
        let (remaining, result) = crate::plugin_dataplane_reconcile_linux::retire_plugin_tc_generation(&all, None);
        self.retired_tc = remaining;
        self.fingerprint.clear();
        result
    }

    /// Go `loadedAttachmentsHealthyLocked`.
    pub fn loaded_attachments_healthy_locked(&self) -> bool {
        if !self.pending_tc.is_empty() || !self.retired_tc.is_empty() {
            return false;
        }
        self.loaded.values().all(|loaded| loaded.filters.iter().all(|filter| plugin_tc_filter_exists(filter)))
    }
}

/// Go `pluginTCFilterExists`: a bpf filter at the position with the name
/// (and the program, when known).
pub fn plugin_tc_filter_exists(filter: &BpfFilter) -> bool {
    let Ok(filters) = plugin_tc_filter_list(filter.link_index, filter.parent) else { return false };
    filters.iter().filter_map(|item| item.bpf.as_ref()).any(|bpf| {
        bpf.priority == filter.priority && bpf.handle == filter.handle && bpf.name == filter.name && (filter.id == 0 || bpf.id == filter.id)
    })
}

/// Go `buildDesiredPluginDataplane`: a plugin's direct TC attachments (tc
/// hooks in observe mode on explicit interfaces), sorted by relative
/// priority, interface, direction, hook and program.
pub fn build_desired_plugin_dataplane(plugin: &LoadedPlugin) -> (PluginDataplaneDesiredPlugin, PluginRuntimeState) {
    let mut item = PluginDataplaneDesiredPlugin { plugin: plugin.clone(), ..Default::default() };
    let mut objects: BTreeMap<&str, &PluginObject> = BTreeMap::new();
    for object in plugin.objects.iter().filter(|object| object.status == PLUGIN_OBJECT_STATUS_VERIFIED) {
        objects.insert(&object.id, object);
        objects.insert(&object.path, object);
    }
    for hook in plugin.hooks.iter() {
        if hook.engine == "control" {
            continue;
        }
        if hook.engine != KERNEL_ENGINE_TC {
            item.warnings.push(format!("hook {} skipped by direct tc runtime: {} hooks require the ordered kernel pipeline", hook.id, hook.engine));
            continue;
        }
        if hook.mode != "observe" {
            item.warnings.push(format!("hook {} skipped: only observe mode can be attached directly", hook.id));
            continue;
        }
        if hook.interfaces.is_empty() {
            item.warnings.push(format!("hook {} skipped: interfaces is required for direct tc attach", hook.id));
            continue;
        }
        let Some((object_ref, program_ref)) = crate::plugin_object::parse_plugin_program_ref(&hook.program) else {
            return (item, plugin_runtime_error_state("program must use object:program for tc hooks"));
        };
        let Some(object) = objects.get(object_ref.as_str()).copied() else {
            return (item, plugin_runtime_error_state(&format!("hook {} references missing object {}", hook.id, quote(&object_ref))));
        };
        let Some(program) = crate::plugin_object::plugin_object_program_by_ref(object, &program_ref) else {
            let message = format!("hook {} references missing program {} in object {}", hook.id, quote(&program_ref), quote(&object_ref));
            return (item, plugin_runtime_error_state(&message));
        };
        if program.r#type != KERNEL_ENGINE_TC {
            let message = format!("hook {} program {} type = {}, want tc", hook.id, quote(&program_ref), quote(&program.r#type));
            return (item, plugin_runtime_error_state(&message));
        }
        let attaches = plugin_hook_attach_directions(&hook.attach);
        if attaches.is_empty() {
            item.warnings.push(format!("hook {} skipped: attach=none", hook.id));
            continue;
        }
        let mut indexes = BTreeMap::new();
        for iface in hook.interfaces.iter() {
            match crate::plugin_control_net_linux::plugin_control_net_link_by_name(iface) {
                Ok(link) => {
                    indexes.insert(iface.clone(), link.attrs().index as i64);
                }
                Err(err) => {
                    let message = format!("resolve plugin hook interface {} for hook {}: {err:#}", quote(iface), hook.id);
                    return (item, plugin_runtime_error_state(&message));
                }
            }
        }
        let real_path = match crate::plugin_object::resolve_plugin_object_real_path(plugin, object) {
            Ok(path) => path,
            Err(err) => return (item, plugin_runtime_error_state(&format!("hook {} object path: {err:#}", hook.id))),
        };
        for iface in hook.interfaces.iter() {
            for attach in &attaches {
                item.attachments.push(PluginTCAttachPlan {
                    plugin_id: plugin.id().to_string(),
                    hook_id: hook.id.clone(),
                    object_id: object.id.clone(),
                    object_path: real_path.clone(),
                    object_sha256: object.resolved_sha256.clone(),
                    program_ref: program_ref.clone(),
                    program_section: program.section.clone(),
                    interface: iface.clone(),
                    if_index: indexes[iface],
                    attach: attach.to_string(),
                    mode: hook.mode.clone(),
                    relative_prio: hook.priority,
                    ..Default::default()
                });
            }
        }
    }
    if item.attachments.is_empty() {
        let mut state = crate::plugin_runtime::external_plugin_runtime_state();
        if !item.warnings.is_empty() {
            state.reason = item.warnings.join("; ");
        }
        return (item, state);
    }
    item.attachments.sort_by(|a, b| {
        (a.relative_prio, &a.interface, &a.attach, &a.hook_id, &a.program_ref).cmp(&(b.relative_prio, &b.interface, &b.attach, &b.hook_id, &b.program_ref))
    });
    (item, PluginRuntimeState::default())
}

/// Go `pluginHookAttachDirections`.
pub fn plugin_hook_attach_directions(attach: &str) -> Vec<&'static str> {
    match attach {
        "egress" => vec!["egress"],
        "both" => vec!["ingress", "egress"],
        "none" => Vec::new(),
        _ => vec!["ingress"],
    }
}

/// Go `assignPluginTCFilterIDs`: consecutive priorities and handles from
/// the bases, in plugin and attachment order.
pub fn assign_plugin_tc_filter_ids(items: &mut [PluginDataplaneDesiredPlugin]) -> Result<()> {
    let total: usize = items.iter().map(|item| item.attachments.len()).sum();
    if total > PLUGIN_TC_FILTER_MAX_COUNT {
        return Err(anyhow!("too many plugin tc attachments: {total} > {PLUGIN_TC_FILTER_MAX_COUNT}"));
    }
    let mut index: u16 = 0;
    for plan in items.iter_mut().flat_map(|item| item.attachments.iter_mut()) {
        plan.priority = PLUGIN_TC_FILTER_PRIORITY_BASE.wrapping_add(index);
        plan.handle_minor = PLUGIN_TC_FILTER_HANDLE_BASE.wrapping_add(index);
        index = index.wrapping_add(1);
    }
    Ok(())
}

/// Go `newPluginTCFilter`.
pub fn new_plugin_tc_filter(plan: &PluginTCAttachPlan, prog: &PluginProgramHandle) -> BpfFilter {
    BpfFilter {
        link_index: plan.if_index as i32,
        handle: tcnl::make_handle(0, plan.handle_minor),
        parent: plugin_tc_parent(&plan.attach),
        priority: plan.priority,
        protocol: tcnl::ETH_P_ALL,
        fd: prog.fd(),
        name: plugin_tc_filter_name(plan),
        id: crate::kernel_runtime_xdp_linux::kernel_program_id(prog.program()),
        direct_action: true,
        ..Default::default()
    }
}

/// Go `installPluginTCFilter`.
pub fn install_plugin_tc_filter(plan: &PluginTCAttachPlan, filter: &BpfFilter) -> Result<()> {
    crate::kernel_runtime_linux::ensure_clsact_qdisc(plan.if_index)?;
    ensure_plugin_tc_filter_slot_available(plan, &filter.name)?;
    tcnl::filter_replace(filter)?;
    Ok(())
}

/// Go `ensurePluginTCFilterSlotAvailable`: the position is free or holds
/// this hook's filter.
pub fn ensure_plugin_tc_filter_slot_available(plan: &PluginTCAttachPlan, name: &str) -> Result<()> {
    let filters = plugin_tc_filter_list(plan.if_index as i32, plugin_tc_parent(&plan.attach))?;
    let handle = tcnl::make_handle(0, plan.handle_minor);
    for item in &filters {
        if item.priority != plan.priority || item.handle != handle {
            continue;
        }
        if item.bpf.as_ref().is_some_and(|bpf| bpf.name == name) {
            return Ok(());
        }
        return Err(anyhow!("tc filter priority/handle slot already used by {} filter", item.kind));
    }
    Ok(())
}

/// Go `pluginTCFilterList`: the link by index, then its filters (with the
/// dump retry).
pub fn plugin_tc_filter_list(link_index: i32, parent: u32) -> Result<Vec<tcnl::Filter>> {
    crate::plugin_control_net_linux::plugin_control_net_link_by_index(link_index)?;
    crate::plugin_control_net_linux::plugin_control_net_retry_dump(|| Ok(tcnl::filter_list(link_index, parent)?))
}

/// Go `pluginTCParent`.
pub fn plugin_tc_parent(attach: &str) -> u32 {
    if attach == "egress" {
        tcnl::HANDLE_MIN_EGRESS
    } else {
        tcnl::HANDLE_MIN_INGRESS
    }
}

/// Go `pluginTCFilterName`: `veerplug_<plugin>_<hook>` with `.`, `:` and
/// `/` as `_`, at most 63 bytes.
pub fn plugin_tc_filter_name(plan: &PluginTCAttachPlan) -> String {
    let value = format!("veerplug_{}_{}", plan.plugin_id, plan.hook_id).replace(['.', ':', '/'], "_");
    if value.len() > 63 {
        return String::from_utf8_lossy(&value.as_bytes()[..63]).into_owned();
    }
    value
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct FingerprintPlugin ["app.fingerprintPlugin"] {
        id: String => "id",
        attachments: GoSlice<PluginTCAttachPlan> => "attachments",
        warnings: GoSlice<String> => "warnings" [omitempty],
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct FingerprintState ["app.fingerprintState"] {
        id: String => "id",
        mode: String => "mode",
        reason: String => "reason" [omitempty],
        error: String => "error" [omitempty],
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct FingerprintPayload ["app.fingerprintPayload"] {
        plugins: GoSlice<FingerprintPlugin> => "plugins",
        states: GoSlice<FingerprintState> => "states" [omitempty],
    }
}

/// Go `pluginDataplaneFingerprint`: sha256 of the plans and the states.
pub fn plugin_dataplane_fingerprint(items: &[PluginDataplaneDesiredPlugin], states: &BTreeMap<String, PluginRuntimeState>) -> String {
    let mut payload = FingerprintPayload { plugins: GoSlice::new(), states: GoSlice::nil() };
    for item in items {
        payload.plugins.push(FingerprintPlugin {
            id: item.plugin.id().to_string(),
            attachments: GoSlice::appended(item.attachments.clone()),
            warnings: GoSlice::appended(item.warnings.clone()),
        });
    }
    for (id, state) in states {
        payload.states.push(FingerprintState { id: id.clone(), mode: state.mode.clone(), reason: state.reason.clone(), error: state.error.clone() });
    }
    let data = veer_gocompat::json::marshal(&payload).unwrap_or_default();
    Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
