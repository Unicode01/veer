//! Port of internal/app/plugin_dataplane_reconcile_linux.go: a direct TC
//! update installs a plugin's new generation of filters beside the live
//! one, rolls back to the previous filters when a step fails, and retires
//! the old generation once the new one is in. A plugin whose rollback or
//! retirement fails is fenced (pending or retired) until a later reconcile
//! finishes it; the others keep updating.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_ebpf::netlink::{self as tcnl, BpfFilter};
use veer_gocompat::log;

use crate::kernel_runtime::KERNEL_ENGINE_TC;
use crate::model::{PluginAttachmentState, PluginRuntimeState};
use crate::plugin_dataplane::{clone_plugin_runtime_snapshot, sorted_plugin_attachment_states, PluginRuntimeSnapshot};
use crate::plugin_dataplane_linux::{
    install_plugin_tc_filter, load_plugin_object_for_attach, new_plugin_tc_filter, plugin_dataplane_fingerprint, plugin_program_for_attach,
    plugin_tc_filter_exists, plugin_tc_filter_list, unique_loaded_plugin_object_refs, DirectTcState, LoadedPluginDataplane, LoadedPluginObject,
    LoadedPluginObjectRef, PluginDataplaneDesiredPlugin, PluginTCAttachPlan, PLUGIN_TC_FILTER_HANDLE_BASE,
};
use crate::plugin_runtime::{PLUGIN_RUNTIME_MODE_DATAPLANE, PLUGIN_RUNTIME_MODE_ERROR};

/// Go `pluginTCSlot`: a filter's position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PluginTCSlot {
    pub index: i32,
    pub parent: u32,
    pub priority: u16,
    pub handle: u32,
}

/// Go `pluginTCFilterSlot`.
pub fn plugin_tc_filter_slot(filter: &BpfFilter) -> PluginTCSlot {
    PluginTCSlot { index: filter.link_index, parent: filter.parent, priority: filter.priority, handle: filter.handle }
}

/// Go `pluginDirectTCUpdate`: a candidate generation, the live filters at
/// its positions, and what it installed so far.
#[derive(Debug, Default)]
pub struct PluginDirectTCUpdate {
    pub next: BTreeMap<String, LoadedPluginDataplane>,
    pub previous: HashMap<PluginTCSlot, Arc<BpfFilter>>,
    pub installed: Vec<Arc<BpfFilter>>,
}

impl PluginDirectTCUpdate {
    /// Go `rollback`: newest first, each installed filter gives its position
    /// back to the live filter (or is removed); the ones that fail stay.
    pub fn rollback(&mut self) -> Result<()> {
        let mut failures = Vec::new();
        let mut pending = Vec::new();
        for filter in self.installed.iter().rev() {
            let result = match self.previous.get(&plugin_tc_filter_slot(filter)) {
                // The old fd stays open until commit or rollback completes.
                Some(old) if plugin_tc_filter_exists(filter) => tcnl::filter_replace(old).map_err(anyhow::Error::from),
                // An interface removal or an external replacement may have
                // taken the candidate already; the next reconcile repairs a
                // missing desired attachment.
                Some(old) if !plugin_tc_filter_exists(old) => remove_owned_plugin_tc_filter(filter),
                Some(_) => Ok(()),
                None => remove_owned_plugin_tc_filter(filter),
            };
            if let Err(err) = result {
                failures.push(format!("{err:#}"));
                pending.push(filter.clone());
            }
        }
        self.installed = pending;
        join_errors(failures)
    }
}

/// Go `errors.Join` of the messages (None for none).
fn join_errors(failures: Vec<String>) -> Result<()> {
    if failures.is_empty() {
        Ok(())
    } else {
        Err(anyhow!("{}", failures.join("\n")))
    }
}

/// Go `assignStablePluginTCHandles`: a hook keeps its handle across
/// generations, new hooks take the free ones from the base; priorities
/// still express the order. Every reserved handle is taken, so no hook can
/// take a slot whose cleanup is pending.
pub fn assign_stable_plugin_tc_handles(items: &mut [PluginDataplaneDesiredPlugin], previous: &BTreeMap<String, LoadedPluginDataplane>) -> Result<()> {
    type Identity = (String, String, String, String, String, String);
    let key = |p: &PluginTCAttachPlan| -> Identity {
        (p.plugin_id.clone(), p.hook_id.clone(), p.object_id.clone(), p.program_ref.clone(), p.interface.clone(), p.attach.clone())
    };
    let mut known: HashMap<Identity, u16> = HashMap::new();
    let mut used: HashSet<u16> = HashSet::new();
    for loaded in previous.values() {
        for plan in &loaded.plans {
            known.insert(key(plan), plan.handle_minor);
            used.insert(plan.handle_minor);
        }
    }
    let mut next = PLUGIN_TC_FILTER_HANDLE_BASE as u32;
    for plan in items.iter_mut().flat_map(|item| item.attachments.iter_mut()) {
        if let Some(handle) = known.get(&key(plan)) {
            plan.handle_minor = *handle;
            continue;
        }
        while next <= u16::MAX as u32 && used.contains(&(next as u16)) {
            next += 1;
        }
        if next > u16::MAX as u32 {
            return Err(anyhow!("no free tc handles for live and candidate plugin attachments"));
        }
        plan.handle_minor = next as u16;
        used.insert(plan.handle_minor);
    }
    Ok(())
}

impl DirectTcState {
    /// Go `reconcileDirectTCPlans`: finish fenced updates and retirements,
    /// retire removed plugins, then install each changed plugin's new
    /// generation.
    pub fn reconcile_direct_tc_plans(&mut self, mut desired: Vec<PluginDataplaneDesiredPlugin>, mut states: BTreeMap<String, PluginRuntimeState>) -> PluginRuntimeSnapshot {
        let mut failures = Failures::default();
        let previous_snapshot = self.snapshot.clone();
        // A failed rollback fences only that plugin; the others can still
        // repair missing attachments, update or be removed.
        for id in self.pending_tc.keys().cloned().collect::<Vec<_>>() {
            let mut update = self.pending_tc.remove(&id).unwrap_or_default();
            if let Err(err) = update.rollback() {
                failures.record(&mut states, &previous_snapshot, &id, format!("{err:#}"));
                self.pending_tc.insert(id, update);
            }
        }
        for id in self.retired_tc.keys().cloned().collect::<Vec<_>>() {
            let old = self.retired_tc.remove(&id).unwrap_or_default();
            let generation_id = plugin_tc_generation_id(&id, Some(&old));
            let (mut remaining, result) = retire_plugin_tc_generation(&BTreeMap::from([(id.clone(), old)]), Some(&self.loaded));
            if let Err(err) = result {
                if let Some(left) = remaining.remove(&id) {
                    self.retired_tc.insert(id.clone(), left);
                }
                failures.record(&mut states, &previous_snapshot, &generation_id, format!("{err:#}"));
            }
        }
        let wanted: HashSet<String> = desired.iter().map(|item| item.plugin.id().to_string()).collect();
        for id in self.loaded.keys().cloned().collect::<Vec<_>>() {
            if wanted.contains(&id) || failures.has(&id) {
                continue;
            }
            let old = self.loaded.remove(&id).unwrap_or_default();
            let (mut remaining, result) = retire_plugin_tc_generation(&BTreeMap::from([(id.clone(), old)]), None);
            if let Err(err) = result {
                if let Some(left) = remaining.remove(&id) {
                    self.loaded.insert(id.clone(), left);
                }
                failures.record(&mut states, &previous_snapshot, &id, format!("{err:#}"));
            }
        }
        // Reserve the candidate and retired handles too: no healthy plugin
        // may reuse a slot whose cleanup is still pending.
        let mut reserved = self.loaded.clone();
        for (id, old) in &self.retired_tc {
            reserved.insert(format!("retired/{id}"), old.clone());
        }
        for (id, update) in &self.pending_tc {
            for (key, old) in &update.next {
                reserved.insert(format!("pending/{id}/{key}"), old.clone());
            }
        }
        let mut fingerprint = None;
        if let Err(err) = assign_stable_plugin_tc_handles(&mut desired, &reserved) {
            for item in &desired {
                failures.record(&mut states, &previous_snapshot, item.plugin.id(), format!("{err:#}"));
            }
        } else {
            let next_fingerprint = plugin_dataplane_fingerprint(&desired, &states);
            if failures.is_empty() && next_fingerprint == self.fingerprint && self.loaded_attachments_healthy_locked() {
                return clone_plugin_runtime_snapshot(&self.snapshot);
            }
            fingerprint = Some(next_fingerprint);
            for item in &desired {
                let id = item.plugin.id().to_string();
                if failures.has(&id) {
                    continue;
                }
                let old = self.loaded.get(&id).cloned();
                let loaded = match prepare_plugin_direct_tc(item, old.as_ref()) {
                    Ok(loaded) => loaded,
                    Err(err) => {
                        failures.record(&mut states, &previous_snapshot, &id, format!("prepare: {err:#}"));
                        continue;
                    }
                };
                let mut update = PluginDirectTCUpdate { next: BTreeMap::from([(id.clone(), loaded.clone())]), ..Default::default() };
                if let Some(old) = &old {
                    for filter in &old.filters {
                        update.previous.insert(plugin_tc_filter_slot(filter), filter.clone());
                    }
                }
                let mut attach_err = None;
                for (i, filter) in loaded.filters.iter().enumerate() {
                    if update.previous.get(&plugin_tc_filter_slot(filter)).is_some_and(|previous| Arc::ptr_eq(previous, filter)) {
                        continue;
                    }
                    if let Err(err) = install_plugin_tc_filter(&loaded.plans[i], filter) {
                        attach_err = Some(err);
                        break;
                    }
                    update.installed.push(filter.clone());
                }
                if let Some(err) = attach_err {
                    let mut message = format!("attach: {err:#}");
                    if let Err(rollback_err) = update.rollback() {
                        message = format!("{message}\n{rollback_err:#}");
                        self.pending_tc.insert(id.clone(), update);
                    }
                    failures.record(&mut states, &previous_snapshot, &id, message);
                    continue;
                }
                self.loaded.insert(id.clone(), loaded.clone());
                states.insert(id.clone(), plugin_direct_tc_runtime_state(item, &loaded));
                if let Some(old) = old {
                    let (mut remaining, result) = retire_plugin_tc_generation(&BTreeMap::from([(id.clone(), old)]), Some(&self.loaded));
                    if let Err(err) = result {
                        if let Some(left) = remaining.remove(&id) {
                            self.retired_tc.insert(id.clone(), left);
                        }
                        failures.record(&mut states, &previous_snapshot, &id, format!("retire: {err:#}"));
                    }
                }
            }
        }
        self.snapshot = PluginRuntimeSnapshot { plugins: Some(states), surfaces: None };
        // Go sets the fingerprint (deferred) only after a clean pass.
        self.fingerprint = match fingerprint {
            Some(fingerprint) if failures.is_empty() => fingerprint,
            _ => String::new(),
        };
        clone_plugin_runtime_snapshot(&self.snapshot)
    }

    /// Go `pendingTCObjects`: the candidate generations of fenced updates.
    pub fn pending_tc_objects(&self) -> BTreeMap<String, LoadedPluginDataplane> {
        let mut all = BTreeMap::new();
        for (id, update) in &self.pending_tc {
            for (key, loaded) in &update.next {
                all.insert(format!("{id}/{key}"), loaded.clone());
            }
        }
        all
    }
}

/// Go `pluginDirectTCRuntimeState`.
pub fn plugin_direct_tc_runtime_state(item: &PluginDataplaneDesiredPlugin, loaded: &LoadedPluginDataplane) -> PluginRuntimeState {
    let attachments: Vec<PluginAttachmentState> = loaded
        .plans
        .iter()
        .zip(&loaded.filters)
        .map(|(plan, filter)| PluginAttachmentState {
            hook_id: plan.hook_id.clone(),
            engine: KERNEL_ENGINE_TC.to_string(),
            attach: plan.attach.clone(),
            interface: plan.interface.clone(),
            program: format!("{}:{}", plan.object_id, plan.program_ref),
            mode: plan.mode.clone(),
            priority: plan.priority as i64,
            filter_handle: format!("0x{:x}", filter.handle),
            status: "attached".to_string(),
            ..Default::default()
        })
        .collect();
    PluginRuntimeState {
        mode: PLUGIN_RUNTIME_MODE_DATAPLANE.to_string(),
        attachable: true,
        attached: !loaded.filters.is_empty(),
        attachment_count: loaded.filters.len() as i64,
        reason: item.warnings.join("; "),
        attachments: sorted_plugin_attachment_states(&attachments),
        ..Default::default()
    }
}

/// Go `preparePluginDirectTC`: the candidate generation's filters, reusing
/// the previous generation's collection for an unchanged object and its
/// filter for an unchanged position.
pub fn prepare_plugin_direct_tc(item: &PluginDataplaneDesiredPlugin, previous: Option<&LoadedPluginDataplane>) -> Result<LoadedPluginDataplane> {
    let mut loaded = LoadedPluginDataplane { plans: item.attachments.clone(), ..Default::default() };
    let mut cache: BTreeMap<String, LoadedPluginObject> = BTreeMap::new();
    if let Some(previous) = previous {
        for plan in &item.attachments {
            if let Some(reference) = previous
                .objects
                .iter()
                .find(|reference| !plan.object_sha256.is_empty() && reference.object_id == plan.object_id && reference.object_sha256 == plan.object_sha256)
            {
                if let Some(spec) = reference.spec.clone() {
                    cache.insert(
                        plan.object_path.clone(),
                        LoadedPluginObject { path: plan.object_path.clone(), spec, coll: reference.coll.clone(), migrations: Vec::new() },
                    );
                }
            }
        }
    }
    // A failure drops the candidate: the collections it loaded close with
    // it, the reused ones stay with `previous`.
    for plan in &item.attachments {
        let object = load_plugin_object_for_attach(&mut cache, &plan.object_path, &plan.object_sha256)?;
        let program = plugin_program_for_attach(&object, &plan.program_section, &plan.program_ref)?;
        let mut filter = Arc::new(new_plugin_tc_filter(plan, &program));
        if let Some(previous) = previous {
            if let Some(old) = previous.filters.iter().find(|old| {
                plugin_tc_filter_slot(old) == plugin_tc_filter_slot(&filter) && old.id == filter.id && old.name == filter.name && plugin_tc_filter_exists(old)
            }) {
                filter = old.clone();
            }
        }
        loaded.filters.push(filter);
        loaded.objects.push(LoadedPluginObjectRef {
            plugin_id: plan.plugin_id.clone(),
            object_id: plan.object_id.clone(),
            object_path: plan.object_path.clone(),
            object_sha256: plan.object_sha256.clone(),
            spec: Some(object.spec.clone()),
            coll: object.coll.clone(),
            ..Default::default()
        });
    }
    loaded.objects = unique_loaded_plugin_object_refs(loaded.objects);
    Ok(loaded)
}

/// Go `removeOwnedPluginTCFilter`: deletes our filter at its position (a
/// gone interface or filter is no error).
pub fn remove_owned_plugin_tc_filter(filter: &BpfFilter) -> Result<()> {
    if let Err(err) = crate::plugin_control_net_linux::plugin_control_net_link_by_index(filter.link_index) {
        if veer_sys::netlink::is_link_not_found(&err) || veer_sys::netlink::errno_is(&err, nix::libc::ENODEV) {
            return Ok(());
        }
        return Err(err);
    }
    let filters = plugin_tc_filter_list(filter.link_index, filter.parent)?;
    for current in &filters {
        let Some(bpf) = current.bpf.as_ref() else { continue };
        if plugin_tc_filter_slot(bpf) == plugin_tc_filter_slot(filter) && bpf.name == filter.name && (filter.id == 0 || bpf.id == filter.id) {
            return match tcnl::filter_del(bpf) {
                Err(err) if matches!(err.raw_os_error(), Some(nix::libc::ENOENT) | Some(nix::libc::ENODEV)) => Ok(()),
                result => result.map_err(anyhow::Error::from),
            };
        }
    }
    Ok(())
}

/// Go `retirePluginTCGeneration`: removes the filters of `previous` that
/// `next` does not hold; what could not be removed is returned
/// (with the objects it still needs) and the error joins the failures.
pub fn retire_plugin_tc_generation(
    previous: &BTreeMap<String, LoadedPluginDataplane>,
    next: Option<&BTreeMap<String, LoadedPluginDataplane>>,
) -> (BTreeMap<String, LoadedPluginDataplane>, Result<()>) {
    retire_plugin_tc_generation_with_remove(previous, next, &mut |filter| remove_owned_plugin_tc_filter(filter))
}

/// Go `retirePluginTCGenerationWithRemove`.
pub fn retire_plugin_tc_generation_with_remove(
    previous: &BTreeMap<String, LoadedPluginDataplane>,
    next: Option<&BTreeMap<String, LoadedPluginDataplane>>,
    remove: &mut dyn FnMut(&BpfFilter) -> Result<()>,
) -> (BTreeMap<String, LoadedPluginDataplane>, Result<()>) {
    let keep: HashSet<PluginTCSlot> = next.into_iter().flat_map(|generations| generations.values()).flat_map(|loaded| &loaded.filters).map(|filter| plugin_tc_filter_slot(filter)).collect();
    let mut remaining = BTreeMap::new();
    let mut failures = Vec::new();
    for (id, loaded) in previous {
        let mut pending = LoadedPluginDataplane { objects: loaded.objects.clone(), ..Default::default() };
        for (i, filter) in loaded.filters.iter().enumerate() {
            if keep.contains(&plugin_tc_filter_slot(filter)) {
                continue;
            }
            if let Err(err) = remove(filter) {
                failures.push(format!("{id}: {err:#}"));
                pending.filters.push(filter.clone());
                if let Some(plan) = loaded.plans.get(i) {
                    pending.plans.push(plan.clone());
                }
            }
        }
        if !pending.filters.is_empty() {
            remaining.insert(id.clone(), pending);
        }
    }
    // The collections of `previous` close as its generations drop, unless
    // `next` or `remaining` still hold them.
    (remaining, join_errors(failures))
}

/// Go `pluginTCGenerationID`: the plugin a generation belongs to.
pub fn plugin_tc_generation_id(fallback: &str, loaded: Option<&LoadedPluginDataplane>) -> String {
    match loaded.and_then(|loaded| loaded.plans.first()).filter(|plan| !plan.plugin_id.is_empty()) {
        Some(plan) => plan.plugin_id.clone(),
        None => fallback.to_string(),
    }
}

/// The failures of one reconcile by plugin (Go's `failures` map and its
/// `failed` closure).
#[derive(Default)]
struct Failures(BTreeMap<String, Vec<String>>);

impl Failures {
    fn has(&self, id: &str) -> bool {
        self.0.contains_key(id)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Go `failed`: the plugin's state keeps its live attachments (or the
    /// last snapshot's) and carries the joined errors.
    fn record(&mut self, states: &mut BTreeMap<String, PluginRuntimeState>, snapshot: &PluginRuntimeSnapshot, id: &str, err: String) {
        let messages = self.0.entry(id.to_string()).or_default();
        messages.push(err.clone());
        let mut state = match states.get(id) {
            Some(state) if state.attached => state.clone(),
            _ => snapshot.state_for(id).unwrap_or_default(),
        };
        state.mode = PLUGIN_RUNTIME_MODE_ERROR.to_string();
        state.error = messages.join("\n");
        state.reason = "tc update incomplete; live attachments retained".to_string();
        states.insert(id.to_string(), state);
        log::printf!("plugin direct tc {id}: {err}");
    }
}

/// plugin_dataplane_reconcile_linux_test.go (group 4e).
#[cfg(test)]
mod tests;
