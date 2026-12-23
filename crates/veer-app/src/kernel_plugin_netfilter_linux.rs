//! Port of internal/app/kernel_plugin_netfilter_linux.go: netfilter plugin
//! hooks as netfilter BPF links (Linux 6.4+), grouped by
//! namespace/family/hook/phase. A hook's kernel priority is its phase's
//! base priority plus its order in the group; an update attaches the new
//! links at staging priorities (offset by the group hook limit), then
//! replaces the old ones, so the hooks never all go away at once.
//!
//! State: Go's `mu` and the fields it guards are [`NetfilterPluginState`]
//! in a mutex.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_ebpf::link::{self as bpflink, Link};
use veer_ebpf::{Collection, CollectionOptions};
use veer_gocompat::json::GoSlice;
use veer_gocompat::log;

use crate::gosync::Mutex;
use crate::kernel_plugin_pipeline_linux::pending::{
    cleanup_loaded_plugin_object_cache, load_plugin_object_with_handoff, plugin_object_stepped_back_from, plugin_versions, refresh_plugin_object_versions,
    PluginObjectCandidate,
};
use crate::kernel_plugin_pipeline_linux::{
    clone_plugin_runtime_snapshot, join_plugin_runtime_text, kernel_plugin_pipeline_manifest_only_snapshot, log_kernel_verifier_details,
    plugin_dataplane_stability_allowed, plugin_has_hook_engine, plugin_pipeline_map_replacements, plugin_program_for_attach, plugin_runtime_error_state,
    sorted_plugin_attachment_states, verified_plugin_objects, LoadedPluginObject, LoadedPluginObjectRef, PluginProgramHandle, PluginRuntimeSnapshot,
};
use crate::kernel_plugin_xdp_linux::complete_kernel_plugin_snapshot;
use crate::kernel_runtime_xdp_linux::kernel_program_id;
use crate::model::{
    Config, LoadedPlugin, PluginAttachmentState, PluginCatalog, PluginControlNetNamespaceIdentity, PluginEBPFStateMigration, PluginObjectStateMap,
    PluginRuntimeState,
};
use crate::plugin_control_netns::plugin_control_namespace_identity_equal;
use crate::plugin_control_netns_linux::{linux_plugin_namespace_lookup, linux_plugin_run_in_namespace_with_identity};
use crate::plugin_hook_order::{plugin_hook_order_key, resolve_plugin_hook_order, PluginHookOrderNode};
use crate::plugin_object::{load_verified_plugin_object_collection_spec, parse_plugin_program_ref, plugin_object_program_by_ref, resolve_plugin_object_real_path};
use crate::plugin_runtime::{
    external_plugin_runtime_state, PLUGIN_ENGINE_NETFILTER, PLUGIN_NETFILTER_PIPELINE_GROUP_LIMIT, PLUGIN_NETFILTER_PIPELINE_HOOK_LIMIT,
    PLUGIN_RUNTIME_MODE_DATAPLANE, PLUGIN_RUNTIME_MODE_ERROR, PLUGIN_STATUS_ACTIVE,
};
use crate::plugin_state_map_migration_linux::{
    complete_plugin_ebpf_state_migrations, pending_plugin_ebpf_state_migrations, plan_plugin_object_state_migrations, PluginObjectMigrationRef,
};

veer_gocompat::go_json_struct! {
    /// Go `kernelNetfilterPluginGroupKey`.
    #[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct KernelNetfilterPluginGroupKey ["app.kernelNetfilterPluginGroupKey"] {
        pub namespace: String => "namespace",
        pub family: String => "family",
        pub hook: String => "hook",
        pub phase: String => "phase",
    }
}

impl std::fmt::Display for KernelNetfilterPluginGroupKey {
    /// Go `String`: "namespace/family/hook/phase".
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}/{}/{}", self.namespace, self.family, self.hook, self.phase)
    }
}

veer_gocompat::go_json_struct! {
    /// Go `kernelNetfilterPluginHookPlan`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelNetfilterPluginHookPlan ["app.kernelNetfilterPluginHookPlan"] {
        pub plugin_id: String => "plugin_id",
        pub hook_id: String => "hook_id",
        pub object_id: String => "object_id",
        pub object_path: String => "object_path",
        pub object_sha256: String => "object_sha256" [omitempty],
        pub object_state_maps: Vec<PluginObjectStateMap> => "object_state_maps" [omitempty],
        pub program_ref: String => "program_ref",
        pub program_section: String => "program_section",
        pub group: KernelNetfilterPluginGroupKey => "group",
        pub mode: String => "mode",
        pub priority: i64 => "priority" as "int",
        pub before: Vec<String> => "before" [omitempty],
        pub after: Vec<String> => "after" [omitempty],
        pub order: i64 => "order" as "int",
    }
}

/// Go `kernelNetfilterPluginDesiredPlugin`.
#[derive(Debug, Clone, Default)]
pub struct KernelNetfilterPluginDesiredPlugin {
    pub plugin: LoadedPlugin,
    pub hooks: Vec<KernelNetfilterPluginHookPlan>,
}

veer_gocompat::go_json_struct! {
    /// Go `kernelNetfilterPluginGroupPlan` (no JSON tags: Go's field names).
    #[derive(Debug, Clone, Default)]
    pub struct KernelNetfilterPluginGroupPlan ["app.kernelNetfilterPluginGroupPlan"] {
        pub key: KernelNetfilterPluginGroupKey => "Key",
        pub hooks: GoSlice<KernelNetfilterPluginHookPlan> => "Hooks",
    }
}

/// Go `loadedKernelNetfilterPluginProgram`.
#[derive(Debug, Clone)]
pub struct LoadedKernelNetfilterPluginProgram {
    pub plan: KernelNetfilterPluginHookPlan,
    pub prog: PluginProgramHandle,
}

/// Go `loadedKernelNetfilterPluginAttachment`: one netfilter link.
#[derive(Debug)]
pub struct LoadedKernelNetfilterPluginAttachment {
    pub plan: KernelNetfilterPluginHookPlan,
    pub prog: PluginProgramHandle,
    pub link: Option<Link>,
    pub program_id: u32,
    pub kernel_priority: i32,
    pub staging: bool,
    pub namespace_identity: PluginControlNetNamespaceIdentity,
}

/// The fields of Go's `kernelNetfilterPluginPipelineRuntime` that `mu`
/// guards.
#[derive(Debug, Default)]
pub struct NetfilterPluginState {
    pub attachments: Vec<LoadedKernelNetfilterPluginAttachment>,
    pub loaded: Vec<LoadedPluginObjectRef>,
    pub desired: Vec<KernelNetfilterPluginDesiredPlugin>,
    pub fingerprint: String,
    pub snapshot: PluginRuntimeSnapshot,
    /// The states of the running links, without the error of an update that
    /// failed since (not in Go).
    pub applied: PluginRuntimeSnapshot,
}

/// Go `kernelNetfilterPluginPipelineRuntime`.
#[derive(Debug, Default)]
pub struct KernelNetfilterPluginPipelineRuntime {
    pub cfg: Option<Arc<Config>>,
    pub state: Mutex<NetfilterPluginState>,
}

/// Go `newKernelNetfilterPluginPipelineRuntime`.
pub fn new_kernel_netfilter_plugin_pipeline_runtime(cfg: Option<Arc<Config>>) -> KernelNetfilterPluginPipelineRuntime {
    KernelNetfilterPluginPipelineRuntime { cfg, state: Mutex::new(NetfilterPluginState::default()) }
}

impl KernelNetfilterPluginPipelineRuntime {
    /// Go `enabled`.
    pub fn enabled(&self) -> bool {
        self.cfg.as_ref().is_some_and(|cfg| cfg.plugins_enabled() && cfg.plugins_dataplane_enabled())
    }

    /// Go `Reconcile`.
    pub fn reconcile(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
        let mut st = self.state.lock();
        if !self.enabled() {
            if let Err(err) = st.cleanup_locked() {
                log::printf!("netfilter plugin pipeline cleanup while disabled: {err:#}");
            }
            st.snapshot = kernel_plugin_pipeline_manifest_only_snapshot(catalog);
            return clone_plugin_runtime_snapshot(&st.snapshot);
        }

        let (desired, groups, mut states) = build_kernel_netfilter_plugin_desired(catalog, self.cfg.as_deref());
        let fingerprint = kernel_netfilter_plugin_fingerprint(&desired, &groups, &states);
        if fingerprint == st.fingerprint && st.attachments_healthy_locked(&desired) {
            refresh_plugin_object_versions(&mut st.loaded, &plugin_versions(desired.iter().map(|item| &item.plugin)));
            st.snapshot = clone_plugin_runtime_snapshot(&st.applied);
            return clone_plugin_runtime_snapshot(&st.snapshot);
        }
        if groups.is_empty() {
            if let Err(err) = st.cleanup_locked() {
                let message = format!("{err:#}");
                for state in states.values_mut() {
                    state.error = join_plugin_runtime_text(&[&state.error, &message]);
                }
            }
            st.fingerprint = fingerprint;
            st.snapshot = complete_kernel_plugin_snapshot(catalog, states);
            return clone_plugin_runtime_snapshot(&st.snapshot);
        }

        if let Some(err) = crate::kernel_runtime_linux::ensure_memlock() {
            log::printf!("netfilter plugin pipeline: remove memlock limit: {err}");
        }
        let (loaded_objects, programs) = match st.load_programs_locked(&desired) {
            Ok(loaded) => loaded,
            Err(err) => {
                st.snapshot = st.failure_snapshot(catalog, &desired, states, &err);
                return clone_plugin_runtime_snapshot(&st.snapshot);
            }
        };
        let mut old_attachments = std::mem::take(&mut st.attachments);
        let old_loaded = std::mem::take(&mut st.loaded);
        let mut attachments: Vec<LoadedKernelNetfilterPluginAttachment>;
        let mut result: Result<()>;
        if old_attachments.is_empty() {
            (attachments, result) = attach_kernel_netfilter_plugin_programs(&programs, 0);
        } else if kernel_netfilter_plugin_attachments_staged(&old_attachments) {
            (attachments, result) = attach_kernel_netfilter_plugin_programs(&programs, 0);
            if result.is_ok() {
                let _ = close_kernel_netfilter_plugin_attachments(&mut old_attachments);
            }
        } else {
            let (mut staged, staged_result) = attach_kernel_netfilter_plugin_programs(&programs, PLUGIN_NETFILTER_PIPELINE_HOOK_LIMIT);
            result = staged_result;
            if result.is_err() {
                let _ = close_kernel_netfilter_plugin_attachments(&mut staged);
                attachments = Vec::new();
            } else {
                let close_old = close_kernel_netfilter_plugin_attachments(&mut old_attachments);
                (attachments, result) = attach_kernel_netfilter_plugin_programs(&programs, 0);
                if result.is_ok() {
                    if let Err(err) = close_old {
                        result = Err(anyhow!("close previous netfilter links: {err:#}"));
                    }
                }
                if result.is_ok() {
                    let _ = close_kernel_netfilter_plugin_attachments(&mut staged);
                } else {
                    let err = result.unwrap_err();
                    let _ = close_kernel_netfilter_plugin_attachments(&mut attachments);
                    let (restored, restore_result) = attach_kernel_netfilter_plugin_programs(&kernel_netfilter_programs_from_attachments(&old_attachments), 0);
                    match restore_result {
                        Ok(()) => {
                            st.attachments = restored;
                            st.loaded = old_loaded;
                            let _ = close_kernel_netfilter_plugin_attachments(&mut staged);
                            drop(loaded_objects);
                            st.snapshot = st.failure_snapshot(catalog, &desired, states, &err);
                            return clone_plugin_runtime_snapshot(&st.snapshot);
                        }
                        Err(restore_err) => {
                            let mut restored = restored;
                            let _ = close_kernel_netfilter_plugin_attachments(&mut restored);
                            let staging_failure =
                                anyhow!("{err:#}; restore previous links: {restore_err:#}; new links retained at staging priorities");
                            st.snapshot = kernel_netfilter_staging_failure_snapshot(catalog, &desired, states, &staged, &staging_failure);
                            st.applied = clone_plugin_runtime_snapshot(&st.snapshot);
                            st.attachments = staged;
                            st.loaded = loaded_objects;
                            st.desired = desired;
                            st.fingerprint = String::new();
                            drop(old_loaded);
                            return clone_plugin_runtime_snapshot(&st.snapshot);
                        }
                    }
                }
            }
        }
        if let Err(err) = result {
            let _ = close_kernel_netfilter_plugin_attachments(&mut attachments);
            drop(loaded_objects);
            st.attachments = old_attachments;
            st.loaded = old_loaded;
            st.remember_initial_failure_locked(&desired);
            st.snapshot = st.failure_snapshot(catalog, &desired, states, &err);
            return clone_plugin_runtime_snapshot(&st.snapshot);
        }

        let attachment_states = kernel_netfilter_plugin_attachment_states(&attachments);
        for item in &desired {
            let plugin_attachments = sorted_plugin_attachment_states(attachment_states.get(item.plugin.id()).map(Vec::as_slice).unwrap_or(&[]));
            states.insert(
                item.plugin.id().to_string(),
                PluginRuntimeState {
                    mode: PLUGIN_RUNTIME_MODE_DATAPLANE.to_string(),
                    attachable: true,
                    attached: !plugin_attachments.is_empty(),
                    attachment_count: plugin_attachments.len() as i64,
                    attachments: plugin_attachments,
                    ..Default::default()
                },
            );
        }

        st.attachments = attachments;
        st.loaded = loaded_objects;
        st.desired = desired;
        st.fingerprint = fingerprint;
        st.snapshot = complete_kernel_plugin_snapshot(catalog, states);
        st.applied = clone_plugin_runtime_snapshot(&st.snapshot);

        if !old_attachments.is_empty() && !kernel_netfilter_plugin_attachments_closed(&old_attachments) {
            if let Err(err) = close_kernel_netfilter_plugin_attachments(&mut old_attachments) {
                log::printf!("netfilter plugin pipeline cleanup previous links: {err:#}");
            }
        }
        drop(old_attachments);
        drop(old_loaded);
        clone_plugin_runtime_snapshot(&st.snapshot)
    }

    /// Go `Snapshot`.
    pub fn snapshot(&self) -> PluginRuntimeSnapshot {
        clone_plugin_runtime_snapshot(&self.state.lock().snapshot)
    }

    /// Go `Close`.
    pub fn close(&self) -> Result<()> {
        self.state.lock().cleanup_locked()
    }

    /// Go `pluginObjectRefs` (plugin_map_handoff_linux.go).
    pub fn plugin_object_refs(&self) -> Vec<LoadedPluginObjectRef> {
        self.state.lock().loaded.clone()
    }
}

impl crate::plugin_state_map_migration::PluginEBPFStateMigrationRuntime for KernelNetfilterPluginPipelineRuntime {
    /// Go `PendingPluginEBPFStateMigrations` (plugin_state_map_migration_linux.go).
    fn pending_plugin_ebpf_state_migrations(&self) -> Vec<PluginEBPFStateMigration> {
        pending_plugin_ebpf_state_migrations(&self.state.lock().loaded)
    }
    /// Go `CompletePluginEBPFStateMigrations`.
    fn complete_plugin_ebpf_state_migrations(&self, completed: &[PluginEBPFStateMigration]) {
        complete_plugin_ebpf_state_migrations(&mut self.state.lock().loaded, completed)
    }
}

impl NetfilterPluginState {
    /// Go `failureSnapshot`: keeps the previous links' states (with the
    /// error) while they run.
    fn failure_snapshot(
        &self,
        catalog: &PluginCatalog,
        desired: &[KernelNetfilterPluginDesiredPlugin],
        mut states: BTreeMap<String, PluginRuntimeState>,
        failure: &anyhow::Error,
    ) -> PluginRuntimeSnapshot {
        let mut message = format!("{failure:#}");
        if message.is_empty() {
            message = "netfilter plugin pipeline failed".to_string();
        }
        if !self.attachments.is_empty() && self.applied.plugins.as_ref().is_some_and(|plugins| !plugins.is_empty()) {
            let mut preserved = clone_plugin_runtime_snapshot(&self.applied);
            let plugins = preserved.plugins.get_or_insert_with(BTreeMap::new);
            for item in desired {
                let state = plugins.entry(item.plugin.id().to_string()).or_default();
                state.reason = join_plugin_runtime_text(&[&state.reason, "netfilter plugin update failed; previous links preserved"]);
                state.error = join_plugin_runtime_text(&[&state.error, &message]);
            }
            return preserved;
        }
        for item in desired {
            states.insert(item.plugin.id().to_string(), plugin_runtime_error_state(&message));
        }
        complete_kernel_plugin_snapshot(catalog, states)
    }

    /// Go `rememberInitialFailureLocked`.
    fn remember_initial_failure_locked(&mut self, desired: &[KernelNetfilterPluginDesiredPlugin]) {
        if !self.attachments.is_empty() {
            return;
        }
        self.desired = desired.to_vec();
        self.fingerprint = String::new();
    }

    /// Go `loadProgramsLocked`: the hook programs in group order, each
    /// object loaded once per plugin, ID and path.
    fn load_programs_locked(&self, desired: &[KernelNetfilterPluginDesiredPlugin]) -> Result<(Vec<LoadedPluginObjectRef>, Vec<LoadedKernelNetfilterPluginProgram>)> {
        let mut plans: Vec<KernelNetfilterPluginHookPlan> = desired.iter().flat_map(|item| item.hooks.iter().cloned()).collect();
        plans.sort_by(kernel_netfilter_plugin_hook_cmp);
        let mut cache: BTreeMap<String, LoadedPluginObject> = BTreeMap::new();
        let mut refs = Vec::new();
        let mut ref_seen = std::collections::BTreeSet::new();
        let mut programs = Vec::with_capacity(plans.len());
        let versions = plugin_versions(desired.iter().map(|item| &item.plugin));
        for plan in plans {
            let plugin_version = versions.get(plan.plugin_id.as_str()).copied().unwrap_or_default();
            let cache_key = format!("{}\x00{}\x00{}", plan.plugin_id, plan.object_id, plan.object_path);
            let object = match cache.get(&cache_key) {
                Some(object) => object.clone(),
                None => {
                    let (previous, unchanged) = previous_kernel_netfilter_plugin_object(&self.loaded, &plan);
                    let candidate = PluginObjectCandidate {
                        plugin_id: &plan.plugin_id,
                        object_id: &plan.object_id,
                        plugin_version,
                        state_maps: &plan.object_state_maps,
                    };
                    let loaded = load_plugin_object_with_handoff(&candidate, previous, unchanged, &mut |previous, unchanged| {
                        load_kernel_netfilter_plugin_object(&plan, previous, unchanged)
                    });
                    match loaded {
                        Ok(object) => {
                            cache.insert(cache_key.clone(), object.clone());
                            object
                        }
                        Err(err) => {
                            cleanup_loaded_plugin_object_cache(&mut cache);
                            return Err(anyhow!("load plugin {} object {}: {err:#}", plan.plugin_id, plan.object_id));
                        }
                    }
                }
            };
            let prog = match plugin_program_for_attach(&object, &plan.program_section, &plan.program_ref) {
                Ok(prog) => prog,
                Err(err) => {
                    cleanup_loaded_plugin_object_cache(&mut cache);
                    return Err(anyhow!("load plugin {} hook {}: {err:#}", plan.plugin_id, plan.hook_id));
                }
            };
            programs.push(LoadedKernelNetfilterPluginProgram { plan: plan.clone(), prog });
            if ref_seen.insert(cache_key) {
                refs.push(LoadedPluginObjectRef {
                    plugin_id: plan.plugin_id.clone(),
                    plugin_version: plugin_version.to_string(),
                    stepped_back_from: plugin_object_stepped_back_from(plugin_version, previous_kernel_netfilter_plugin_object(&self.loaded, &plan).0),
                    object_id: plan.object_id.clone(),
                    object_path: plan.object_path.clone(),
                    object_sha256: plan.object_sha256.clone(),
                    state_maps: plan.object_state_maps.clone(),
                    idle_maps: Vec::new(),
                    migrations: object.migrations.clone(),
                    spec: Some(object.spec.clone()),
                    coll: object.coll.clone(),
                });
            }
        }
        Ok((refs, programs))
    }

    /// Go `attachmentsHealthyLocked`: one live link per desired hook, with
    /// the expected program, placement and priority, in the namespace it
    /// was attached in.
    pub(crate) fn attachments_healthy_locked(&self, desired: &[KernelNetfilterPluginDesiredPlugin]) -> bool {
        let wanted: usize = desired.iter().map(|item| item.hooks.len()).sum();
        if wanted == 0 || wanted != self.attachments.len() || self.loaded.is_empty() {
            return false;
        }
        for attached in &self.attachments {
            if !kernel_netfilter_plugin_attachment_healthy(attached) {
                return false;
            }
            let Ok(identity) = kernel_netfilter_namespace_identity(&attached.plan.group.namespace) else { return false };
            if attached.plan.group.namespace != "host" && !plugin_control_namespace_identity_equal(&identity, &attached.namespace_identity) {
                return false;
            }
        }
        true
    }

    /// Go `cleanupLocked`.
    pub fn cleanup_locked(&mut self) -> Result<()> {
        let result = close_kernel_netfilter_plugin_attachments(&mut self.attachments);
        self.attachments = Vec::new();
        self.loaded = Vec::new();
        self.desired = Vec::new();
        self.fingerprint = String::new();
        self.snapshot = PluginRuntimeSnapshot::default();
        self.applied = PluginRuntimeSnapshot::default();
        result
    }
}

/// Go `kernelNetfilterStagingFailureSnapshot`: the plugins run their new
/// links at staging priorities.
fn kernel_netfilter_staging_failure_snapshot(
    catalog: &PluginCatalog,
    desired: &[KernelNetfilterPluginDesiredPlugin],
    mut states: BTreeMap<String, PluginRuntimeState>,
    attachments: &[LoadedKernelNetfilterPluginAttachment],
    failure: &anyhow::Error,
) -> PluginRuntimeSnapshot {
    let attachment_states = kernel_netfilter_plugin_attachment_states(attachments);
    let mut message = format!("{failure:#}");
    if message.is_empty() {
        message = "netfilter plugin links are running at staging priorities".to_string();
    }
    for item in desired {
        let plugin_attachments = sorted_plugin_attachment_states(attachment_states.get(item.plugin.id()).map(Vec::as_slice).unwrap_or(&[]));
        states.insert(
            item.plugin.id().to_string(),
            PluginRuntimeState {
                mode: PLUGIN_RUNTIME_MODE_ERROR.to_string(),
                attachable: true,
                attached: !plugin_attachments.is_empty(),
                attachment_count: plugin_attachments.len() as i64,
                attachments: plugin_attachments,
                reason: "netfilter update degraded; retry will promote staging links".to_string(),
                error: message.clone(),
                ..Default::default()
            },
        );
    }
    complete_kernel_plugin_snapshot(catalog, states)
}

/// Go `buildKernelNetfilterPluginDesired`: the netfilter hooks of the
/// active plugins, grouped by placement and ordered within each group;
/// plugins over a limit or with invalid ordering fail and the rest are
/// grouped again without them.
pub fn build_kernel_netfilter_plugin_desired(
    catalog: &PluginCatalog,
    _cfg: Option<&Config>,
) -> (Vec<KernelNetfilterPluginDesiredPlugin>, Vec<KernelNetfilterPluginGroupPlan>, BTreeMap<String, PluginRuntimeState>) {
    let mut states = BTreeMap::new();
    let mut desired = Vec::with_capacity(catalog.plugins.len());
    for plugin in catalog.plugins.iter() {
        if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE || !plugin_has_hook_engine(plugin, PLUGIN_ENGINE_NETFILTER) {
            continue;
        }
        let (ok, reason) = plugin_dataplane_stability_allowed(plugin);
        if !ok {
            let mut state = external_plugin_runtime_state();
            state.reason = reason;
            states.insert(plugin.id().to_string(), state);
            continue;
        }
        let (item, state) = build_kernel_netfilter_plugin_desired_plugin(plugin);
        if item.hooks.is_empty() || !state.error.is_empty() {
            states.insert(plugin.id().to_string(), state);
            continue;
        }
        desired.push(item);
    }

    while !desired.is_empty() {
        let mut groups = group_kernel_netfilter_plugin_hooks(&desired);
        let mut invalid: BTreeMap<String, String> = BTreeMap::new();
        for group in groups.iter_mut() {
            if group.hooks.len() as i64 > PLUGIN_NETFILTER_PIPELINE_HOOK_LIMIT {
                let message = format!("netfilter placement {} has {} hooks, limit is {PLUGIN_NETFILTER_PIPELINE_HOOK_LIMIT}", group.key, group.hooks.len());
                for hook in group.hooks.iter() {
                    invalid.insert(hook.plugin_id.clone(), message.clone());
                }
                continue;
            }
            let nodes: Vec<PluginHookOrderNode> = group
                .hooks
                .iter()
                .map(|hook| PluginHookOrderNode {
                    plugin_id: hook.plugin_id.clone(),
                    hook_id: hook.hook_id.clone(),
                    stage: group.key.to_string(),
                    priority: hook.priority,
                    before: hook.before.clone(),
                    after: hook.after.clone(),
                })
                .collect();
            let (order, ordering_invalid) = resolve_plugin_hook_order(&nodes);
            let ordering_invalid = ordering_invalid.unwrap_or_default();
            let ordering_failed = !ordering_invalid.is_empty();
            invalid.extend(ordering_invalid);
            if !ordering_failed {
                let order = order.unwrap_or_default();
                for hook in group.hooks.iter_mut() {
                    hook.order = order.get(&plugin_hook_order_key(&hook.plugin_id, &hook.hook_id)).copied().unwrap_or(0);
                }
                group.hooks.sort_by(kernel_netfilter_plugin_hook_cmp);
            }
        }
        if groups.len() as i64 > PLUGIN_NETFILTER_PIPELINE_GROUP_LIMIT {
            let message = format!("netfilter pipeline has {} placements, limit is {PLUGIN_NETFILTER_PIPELINE_GROUP_LIMIT}", groups.len());
            for item in &desired {
                invalid.insert(item.plugin.id().to_string(), message.clone());
            }
        }
        if invalid.is_empty() {
            apply_kernel_netfilter_group_order_to_desired(&mut desired, &groups);
            desired.sort_by(|a, b| a.plugin.id().cmp(b.plugin.id()));
            return (desired, groups, states);
        }
        let before = desired.len();
        desired.retain(|item| match invalid.get(item.plugin.id()) {
            Some(message) => {
                states.insert(item.plugin.id().to_string(), plugin_runtime_error_state(message));
                false
            }
            None => true,
        });
        if desired.len() == before {
            break;
        }
    }
    (Vec::new(), Vec::new(), states)
}

/// Go `buildKernelNetfilterPluginDesiredPlugin`: one plan per hook and
/// family (`inet` is both).
pub fn build_kernel_netfilter_plugin_desired_plugin(plugin: &LoadedPlugin) -> (KernelNetfilterPluginDesiredPlugin, PluginRuntimeState) {
    use veer_gocompat::fmt::quote;
    let mut item = KernelNetfilterPluginDesiredPlugin { plugin: plugin.clone(), hooks: Vec::new() };
    let objects = verified_plugin_objects(plugin);
    for hook in plugin.hooks.iter() {
        if hook.engine != PLUGIN_ENGINE_NETFILTER {
            continue;
        }
        let Some((object_ref, program_ref)) = parse_plugin_program_ref(&hook.program) else {
            return (item, plugin_runtime_error_state("program must use object:program for netfilter hooks"));
        };
        let Some(object) = objects.get(&object_ref).copied() else {
            return (item, plugin_runtime_error_state(&format!("hook {} references missing object {}", hook.id, quote(&object_ref))));
        };
        let Some(program) = plugin_object_program_by_ref(object, &program_ref) else {
            return (
                item,
                plugin_runtime_error_state(&format!("hook {} references missing program {} in object {}", hook.id, quote(&program_ref), quote(&object_ref))),
            );
        };
        if program.r#type != PLUGIN_ENGINE_NETFILTER {
            return (
                item,
                plugin_runtime_error_state(&format!("hook {} program {} type = {}, want netfilter", hook.id, quote(&program_ref), quote(&program.r#type))),
            );
        }
        let real_path = match resolve_plugin_object_real_path(plugin, object) {
            Ok(path) => path,
            Err(err) => return (item, plugin_runtime_error_state(&format!("hook {} object path: {err:#}", hook.id))),
        };
        for family in expand_kernel_netfilter_plugin_families(&hook.family) {
            item.hooks.push(KernelNetfilterPluginHookPlan {
                plugin_id: plugin.id().to_string(),
                hook_id: hook.id.clone(),
                object_id: object.id.clone(),
                object_path: real_path.clone(),
                object_sha256: object.resolved_sha256.clone(),
                object_state_maps: object.state_maps.to_vec(),
                program_ref: program_ref.clone(),
                program_section: program.section.clone(),
                group: KernelNetfilterPluginGroupKey {
                    namespace: hook.namespace.clone(),
                    family: family.to_string(),
                    hook: hook.netfilter_hook.clone(),
                    phase: hook.phase.clone(),
                },
                mode: hook.mode.clone(),
                priority: hook.priority,
                before: hook.before.to_vec(),
                after: hook.after.to_vec(),
                order: 0,
            });
        }
    }
    if item.hooks.is_empty() {
        let mut state = external_plugin_runtime_state();
        state.reason = "no supported netfilter hook is declared".to_string();
        return (item, state);
    }
    (item, PluginRuntimeState::default())
}

/// Go `expandKernelNetfilterPluginFamilies`.
pub fn expand_kernel_netfilter_plugin_families(family: &str) -> Vec<&str> {
    if family == "inet" {
        return vec!["ipv4", "ipv6"];
    }
    vec![family]
}

/// Go `groupKernelNetfilterPluginHooks`: the hooks by placement, the
/// groups sorted by their key text.
pub fn group_kernel_netfilter_plugin_hooks(desired: &[KernelNetfilterPluginDesiredPlugin]) -> Vec<KernelNetfilterPluginGroupPlan> {
    let mut by_key: BTreeMap<String, KernelNetfilterPluginGroupPlan> = BTreeMap::new();
    for hook in desired.iter().flat_map(|item| item.hooks.iter()) {
        by_key
            .entry(hook.group.to_string())
            .or_insert_with(|| KernelNetfilterPluginGroupPlan { key: hook.group.clone(), hooks: GoSlice::new() })
            .hooks
            .push(hook.clone());
    }
    by_key.into_values().collect()
}

/// Go `applyKernelNetfilterGroupOrderToDesired`.
pub fn apply_kernel_netfilter_group_order_to_desired(desired: &mut [KernelNetfilterPluginDesiredPlugin], groups: &[KernelNetfilterPluginGroupPlan]) {
    let mut orders: BTreeMap<String, i64> = BTreeMap::new();
    for group in groups {
        for hook in group.hooks.iter() {
            orders.insert(format!("{}\x00{}", group.key, plugin_hook_order_key(&hook.plugin_id, &hook.hook_id)), hook.order);
        }
    }
    for item in desired.iter_mut() {
        for hook in item.hooks.iter_mut() {
            hook.order = orders.get(&format!("{}\x00{}", hook.group, plugin_hook_order_key(&hook.plugin_id, &hook.hook_id))).copied().unwrap_or(0);
        }
        item.hooks.sort_by(kernel_netfilter_plugin_hook_cmp);
    }
}

/// Go `kernelNetfilterPluginHookLess` as an ordering: placement, order,
/// priority, plugin, hook.
pub fn kernel_netfilter_plugin_hook_cmp(left: &KernelNetfilterPluginHookPlan, right: &KernelNetfilterPluginHookPlan) -> std::cmp::Ordering {
    (left.group.to_string(), left.order, left.priority, &left.plugin_id, &left.hook_id).cmp(&(
        right.group.to_string(),
        right.order,
        right.priority,
        &right.plugin_id,
        &right.hook_id,
    ))
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct NetfilterFingerprintPlugin ["struct"] {
        id: String => "id",
        hooks: Vec<KernelNetfilterPluginHookPlan> => "hooks",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct NetfilterFingerprintState ["struct"] {
        id: String => "id",
        reason: String => "reason" [omitempty],
        error: String => "error" [omitempty],
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct NetfilterFingerprintPayload ["struct"] {
        plugins: GoSlice<NetfilterFingerprintPlugin> => "plugins",
        groups: GoSlice<KernelNetfilterPluginGroupPlan> => "groups",
        states: Vec<NetfilterFingerprintState> => "states" [omitempty],
    }
}

/// Go `kernelNetfilterPluginFingerprint`.
pub fn kernel_netfilter_plugin_fingerprint(
    desired: &[KernelNetfilterPluginDesiredPlugin],
    groups: &[KernelNetfilterPluginGroupPlan],
    states: &BTreeMap<String, PluginRuntimeState>,
) -> String {
    let mut payload = NetfilterFingerprintPayload { groups: if groups.is_empty() { GoSlice::nil() } else { GoSlice::from_vec(groups.to_vec()) }, ..Default::default() };
    for item in desired {
        payload.plugins.push(NetfilterFingerprintPlugin { id: item.plugin.id().to_string(), hooks: item.hooks.clone() });
    }
    for (id, state) in states {
        payload.states.push(NetfilterFingerprintState { id: id.clone(), reason: state.reason.clone(), error: state.error.clone() });
    }
    crate::kernel_plugin_xdp_linux::hash_plugin_runtime_source(&veer_gocompat::json::marshal(&payload).unwrap_or_default())
}

/// Go `previousKernelNetfilterPluginObject`: the loaded object of the same
/// plugin and object ID, unchanged when hash and state contracts match.
pub fn previous_kernel_netfilter_plugin_object<'a>(
    refs: &'a [LoadedPluginObjectRef],
    plan: &KernelNetfilterPluginHookPlan,
) -> (Option<&'a LoadedPluginObjectRef>, bool) {
    let hash = crate::config::go_trim_space(&plan.object_sha256).to_lowercase();
    for item in refs {
        if item.plugin_id != plan.plugin_id || item.object_id != plan.object_id || item.coll.is_none() {
            continue;
        }
        let unchanged = !hash.is_empty()
            && crate::config::go_trim_space(&item.object_sha256).to_lowercase() == hash
            && crate::plugin_manifest::plugin_object_state_maps_equal(&item.state_maps, &plan.object_state_maps);
        return (Some(item), unchanged);
    }
    (None, false)
}

/// Go `loadKernelNetfilterPluginObject`.
pub fn load_kernel_netfilter_plugin_object(
    plan: &KernelNetfilterPluginHookPlan,
    previous: Option<&LoadedPluginObjectRef>,
    unchanged: bool,
) -> Result<LoadedPluginObject> {
    let spec = load_verified_plugin_object_collection_spec(&plan.object_path, &plan.object_sha256)?;
    let replacements = plugin_pipeline_map_replacements(&spec, Default::default(), &plan.object_state_maps, &[], previous, unchanged)?;
    let migrations =
        plan_plugin_object_state_migrations(&plan.plugin_id, &plan.object_id, &plan.object_state_maps, previous.map(|p| p as &dyn PluginObjectMigrationRef))?;
    let coll = match Collection::new_with_options(&spec, &CollectionOptions::kernel(replacements)) {
        Ok(coll) => coll,
        Err(err) => {
            log_kernel_verifier_details(&err);
            return Err(err.into());
        }
    };
    Ok(LoadedPluginObject { path: plan.object_path.clone(), spec: Arc::new(spec), coll: Some(Arc::new(coll)), migrations })
}

/// Go `attachKernelNetfilterPluginPrograms`: the links made so far and the
/// first failure.
pub fn attach_kernel_netfilter_plugin_programs(
    programs: &[LoadedKernelNetfilterPluginProgram],
    priority_offset: i64,
) -> (Vec<LoadedKernelNetfilterPluginAttachment>, Result<()>) {
    let mut attachments = Vec::with_capacity(programs.len());
    for item in programs {
        match attach_kernel_netfilter_plugin_program(item, priority_offset) {
            Ok(attached) => attachments.push(attached),
            Err(err) => {
                let err = anyhow!("attach netfilter plugin {}/{} at {}: {err:#}", item.plan.plugin_id, item.plan.hook_id, item.plan.group);
                return (attachments, Err(err));
            }
        }
    }
    (attachments, Ok(()))
}

/// Go `kernelNetfilterProgramsFromAttachments`.
pub fn kernel_netfilter_programs_from_attachments(attachments: &[LoadedKernelNetfilterPluginAttachment]) -> Vec<LoadedKernelNetfilterPluginProgram> {
    attachments
        .iter()
        .filter(|attached| attached.prog.program().is_some())
        .map(|attached| LoadedKernelNetfilterPluginProgram { plan: attached.plan.clone(), prog: attached.prog.clone() })
        .collect()
}

/// Go `kernelNetfilterPluginAttachmentsStaged`.
pub fn kernel_netfilter_plugin_attachments_staged(attachments: &[LoadedKernelNetfilterPluginAttachment]) -> bool {
    !attachments.is_empty() && attachments.iter().all(|attached| attached.staging)
}

/// Go `kernelNetfilterPluginAttachmentsClosed`.
pub fn kernel_netfilter_plugin_attachments_closed(attachments: &[LoadedKernelNetfilterPluginAttachment]) -> bool {
    attachments.iter().all(|attached| attached.link.is_none())
}

/// Go `attachKernelNetfilterPluginProgram`: one netfilter link, made in
/// the hook's namespace (a thread that ends in it) and verified.
pub fn attach_kernel_netfilter_plugin_program(item: &LoadedKernelNetfilterPluginProgram, priority_offset: i64) -> Result<LoadedKernelNetfilterPluginAttachment> {
    let Some(prog) = item.prog.program() else { return Err(anyhow!("program is nil")) };
    let priority = kernel_netfilter_plugin_priority(&item.plan.group.phase, item.plan.order, priority_offset);
    let family = kernel_netfilter_protocol_family(&item.plan.group.family);
    let hook = kernel_netfilter_hook(&item.plan.group.hook);
    let mut attached: Option<Link> = None;
    let mut attach = || -> Result<()> {
        attached = Some(bpflink::attach_netfilter(&bpflink::NetfilterOptions { program: prog, protocol_family: family, hook, priority, netfilter_flags: 0 })?);
        Ok(())
    };
    let identity = if item.plan.group.namespace == "host" {
        attach()?;
        PluginControlNetNamespaceIdentity::default()
    } else {
        linux_plugin_run_in_namespace_with_identity(&item.plan.group.namespace, &mut attach)?
    };
    let Some(link) = attached else { return Err(anyhow!("netfilter link was not made")) };
    let result = LoadedKernelNetfilterPluginAttachment {
        plan: item.plan.clone(),
        prog: item.prog.clone(),
        link: Some(link),
        program_id: kernel_program_id(Some(prog)),
        kernel_priority: priority,
        staging: priority_offset != 0,
        namespace_identity: identity,
    };
    if !kernel_netfilter_plugin_attachment_healthy(&result) {
        return Err(anyhow!("attached link could not be verified"));
    }
    Ok(result)
}

/// Go `kernelNetfilterProtocolFamily` (NFPROTO_IPV4 for anything but ipv6).
pub fn kernel_netfilter_protocol_family(family: &str) -> u32 {
    if family == "ipv6" {
        bpflink::NETFILTER_PROTO_IPV6
    } else {
        bpflink::NETFILTER_PROTO_IPV4
    }
}

/// Go `kernelNetfilterHook` (forward for anything else).
pub fn kernel_netfilter_hook(hook: &str) -> u32 {
    match hook {
        "prerouting" => bpflink::NETFILTER_INET_PRE_ROUTING,
        "input" => bpflink::NETFILTER_INET_LOCAL_IN,
        "output" => bpflink::NETFILTER_INET_LOCAL_OUT,
        "postrouting" => bpflink::NETFILTER_INET_POST_ROUTING,
        _ => bpflink::NETFILTER_INET_FORWARD,
    }
}

/// Go `kernelNetfilterPhasePriority`: the phases sit at the priorities of
/// the netfilter tables they mirror.
pub fn kernel_netfilter_phase_priority(phase: &str) -> i32 {
    match phase {
        "early" => -500,
        "raw" => -290,
        "mangle" => -140,
        "dstnat" => -90,
        "security" => 60,
        "srcnat" => 110,
        "late" => 30000,
        _ => 10,
    }
}

/// Go `kernelNetfilterPluginPriority`.
pub fn kernel_netfilter_plugin_priority(phase: &str, order: i64, priority_offset: i64) -> i32 {
    kernel_netfilter_phase_priority(phase).wrapping_add((order + priority_offset) as i32)
}

/// Go `kernelNetfilterNamespaceIdentity`: the identity of a named
/// namespace (zero for the host).
pub fn kernel_netfilter_namespace_identity(namespace: &str) -> Result<PluginControlNetNamespaceIdentity> {
    if namespace == "host" {
        return Ok(PluginControlNetNamespaceIdentity::default());
    }
    let (info, found) = linux_plugin_namespace_lookup(namespace).map_err(|err| anyhow!("inspect namespace {namespace}: {err:#}"))?;
    if !found {
        return Err(anyhow!("namespace {namespace} no longer exists"));
    }
    Ok(info.identity)
}

/// Go `kernelNetfilterPluginAttachmentStates`.
pub fn kernel_netfilter_plugin_attachment_states(attachments: &[LoadedKernelNetfilterPluginAttachment]) -> BTreeMap<String, Vec<PluginAttachmentState>> {
    let mut result: BTreeMap<String, Vec<PluginAttachmentState>> = BTreeMap::new();
    for attached in attachments {
        let plan = &attached.plan;
        result.entry(plan.plugin_id.clone()).or_default().push(PluginAttachmentState {
            hook_id: plan.hook_id.clone(),
            engine: PLUGIN_ENGINE_NETFILTER.to_string(),
            attach: plan.group.hook.clone(),
            stage: plan.group.phase.clone(),
            interface: plan.group.namespace.clone(),
            family: plan.group.family.clone(),
            netfilter_hook: plan.group.hook.clone(),
            phase: plan.group.phase.clone(),
            namespace: plan.group.namespace.clone(),
            program: format!("{}:{}", plan.object_id, plan.program_ref),
            mode: plan.mode.clone(),
            priority: plan.priority,
            before: GoSlice::from_vec(plan.before.clone()),
            after: GoSlice::from_vec(plan.after.clone()),
            order: plan.order,
            filter_handle: format!("bpf_link:priority={}", attached.kernel_priority),
            status: if attached.staging { "staging" } else { "attached" }.to_string(),
            ..Default::default()
        });
    }
    result
}

/// Go `kernelNetfilterPluginAttachmentHealthy`: the link still runs the
/// program at the expected family, hook and priority.
pub fn kernel_netfilter_plugin_attachment_healthy(attached: &LoadedKernelNetfilterPluginAttachment) -> bool {
    let Some(link) = attached.link.as_ref() else { return false };
    if attached.program_id == 0 {
        return false;
    }
    let Ok(info) = link.info() else { return false };
    if info.program != attached.program_id {
        return false;
    }
    let Some(netfilter) = info.netfilter() else { return false };
    netfilter.protocol_family == kernel_netfilter_protocol_family(&attached.plan.group.family)
        && netfilter.hook == kernel_netfilter_hook(&attached.plan.group.hook)
        && netfilter.priority == attached.kernel_priority
}

/// Go `closeKernelNetfilterPluginAttachments`: closes every link, last
/// first.
pub fn close_kernel_netfilter_plugin_attachments(attachments: &mut [LoadedKernelNetfilterPluginAttachment]) -> Result<()> {
    for attached in attachments.iter_mut().rev() {
        if let Some(link) = attached.link.take() {
            link.close();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
