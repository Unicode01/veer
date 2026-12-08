//! Port of internal/app/plugin_control_lifecycle.go: the per-plugin upgrade
//! gate (every request holds a shared lease; installing a new control
//! instance takes it exclusively), the replacement of a plugin's control
//! instance (cold, or transactional through `onUpgradeSnapshot` /
//! `onUpgradeRestore` with timers, sockets and workers handed over), the
//! previous runtime kept when a new registration fails, and the
//! synchronous call graph between plugins (cycles rejected).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Weak};
use std::time::Instant;

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoValue;

use crate::config::go_trim_space;
use crate::gosync::{Condvar, Mutex};
use crate::model::{LoadedPlugin, PluginRuntimeState, PluginRuntimeSurface, PluginUI};
use crate::plugin_control::plugin_control_has_permission;
use crate::plugin_control_runtime::pending::{apply_plugin_runtime_surface, close_plugin_generation};
use crate::plugin_control_runtime::{
    err_plugin_runtime_target_not_loaded, plugin_control_vm_key, throwf, HostResult, PluginControlEvent, PluginControlHost, PluginControlManager,
    PluginControlUpgradeEvent, PluginControlVM, PluginControlWorkerKey, PLUGIN_CONTROL_EXECUTION_LOCK_TIMEOUT,
};
use crate::plugin_runtime::{PLUGIN_RUNTIME_MODE_CONTROL, PLUGIN_STATUS_ACTIVE};
use crate::plugin_services::clone_plugin_services;

#[cfg(test)]
mod tests;

#[derive(Default)]
struct GateState {
    active: i64,
    upgrading: bool,
}

/// Go `pluginControlUpgradeGate`.
#[derive(Default)]
pub struct PluginControlUpgradeGate {
    mu: Mutex<GateState>,
    cond: Condvar,
}

/// Go `pluginControlUpgradeLease`.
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

    /// Whether an exclusive upgrade holds or waits for the gate (Go tests
    /// read `gate.upgrading`).
    pub fn upgrading_for_test(&self) -> bool {
        self.mu.lock().upgrading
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

/// Go `pluginControlEventKey`.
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

/// Go `pluginControlWorkerUpgrade`.
pub struct WorkerUpgrade {
    pub key: PluginControlWorkerKey,
    pub old: Arc<PluginControlVM>,
    pub candidate: Option<Arc<PluginControlVM>>,
}

impl PluginControlManager {
    /// Go `pluginControlUpgradeGate`.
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

    /// Go `acquirePluginControlUpgradeLease`.
    pub fn acquire_plugin_control_upgrade_lease(&self, plugin_id: &str, deadline: Option<Instant>, inherited: bool) -> Result<Option<Arc<PluginControlUpgradeLease>>> {
        let gate = self.plugin_control_upgrade_gate(plugin_id)?;
        gate.enter(inherited, deadline).map(Some)
    }

    /// Go `interruptPluginControlIfRunning`.
    pub fn interrupt_plugin_control_if_running(&self, plugin_id: &str, reason: &str) {
        let vm = self.mu.lock().control_vms.as_ref().and_then(|vms| vms.get(plugin_id)).cloned();
        if let Some(vm) = vm {
            vm.interrupt_if_running(reason);
        }
    }

    /// Go `installPluginControlCandidate`.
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

        let timers = self.plugin_control_upgrade_timer_metadata(plugin.id());
        if !timers.is_empty() && !plugin_control_has_permission(plugin, "timer") {
            candidate.stop_vm();
            return Err(anyhow!("plugin {} cannot inherit {} timer(s) without the timer permission", plugin.id(), timers.len()));
        }
        if !old_workers.is_empty() && !plugin_control_has_permission(plugin, "worker") {
            candidate.stop_vm();
            return Err(anyhow!("plugin {} cannot inherit {} worker(s) without the worker permission", plugin.id(), old_workers.len()));
        }
        let sockets = match &old {
            Some(old) => pending::plugin_control_upgrade_socket_metadata(self, plugin.id(), &old.key),
            None => Vec::new(),
        };
        let from_version = old.as_ref().map(|old| old.plugin().plugin_manifest__version).unwrap_or_default();
        let control_state = match snapshot_plugin_control_upgrade_state(
            old.as_deref(),
            old_has_snapshot,
            &from_version,
            &plugin.plugin_manifest__version,
            "control",
            "",
            &timers,
            &sockets,
        ) {
            Ok(state) => state,
            Err(err) => {
                candidate.stop_vm();
                return Err(err);
            }
        };
        if let Err(err) = restore_plugin_control_upgrade_state(&candidate, plugin, &from_version, "control", "", control_state, &timers, &sockets) {
            candidate.stop_vm();
            return Err(err);
        }

        let mut prepared_workers: Vec<WorkerUpgrade> = Vec::with_capacity(old_workers.len());
        for worker in old_workers {
            match self.prepare_plugin_control_worker_upgrade(plugin, worker, old_has_snapshot, &from_version, &timers, &sockets) {
                Ok(prepared) => prepared_workers.push(prepared),
                Err(err) => {
                    stop_prepared_plugin_control_workers(&prepared_workers);
                    candidate.stop_vm();
                    return Err(err);
                }
            }
        }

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
                stop_prepared_plugin_control_workers(&prepared_workers);
                candidate.stop_vm();
                return Err(anyhow!("plugin {} control runtime changed during upgrade", plugin.id()));
            }
            if let Some(old) = &old {
                if let Err(err) = pending::transfer_plugin_socket_generation(self, plugin, &old.key, &candidate.key) {
                    drop(st);
                    stop_prepared_plugin_control_workers(&prepared_workers);
                    candidate.stop_vm();
                    return Err(anyhow!("plugin {} socket handoff failed: {err:#}", plugin.id()));
                }
            }
            st.control_vms.get_or_insert_with(HashMap::new).insert(plugin.id().to_string(), candidate.clone());
            st.plugins.get_or_insert_with(BTreeMap::new).insert(plugin.id().to_string(), plugin.clone());
            let workers = st.plugin_workers.get_or_insert_with(HashMap::new);
            for worker in &prepared_workers {
                if let Some(candidate) = &worker.candidate {
                    workers.insert(worker.key.clone(), candidate.clone());
                }
            }
        }

        if let Some(old) = &old {
            pending::abort_plugin_blob_generation(self, plugin.id(), &old.key);
            old.stop_vm();
        }
        for worker in prepared_workers {
            worker.old.stop_vm();
        }
        Ok(candidate)
    }

    /// Go `commitColdPluginControlReplacement` (the socket and blob
    /// generations are 3c-7's and 3c-11's).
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
                crate::plugin_control_runtime::clear_plugin_timers_locked(&mut st, plugin.id());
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

/// Go `probePluginControlUpgradeHook`.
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

/// Go `beginSynchronousPluginCall` of the host: the guard ends the call.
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
    /// Go `beginSynchronousPluginCall`.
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

    /// Go `endSynchronousPluginCall`.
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


impl PluginControlManager {
    /// Go `pluginControlWorkerUpgradesLocked`: the plugin's workers by name.
    pub fn plugin_control_worker_upgrades_locked(st: &crate::plugin_control_runtime::PluginControlManagerState, plugin_id: &str) -> Vec<WorkerUpgrade> {
        let mut out: Vec<WorkerUpgrade> = st
            .plugin_workers
            .as_ref()
            .map(|workers| {
                workers
                    .iter()
                    .filter(|(key, _)| key.plugin_id == plugin_id)
                    .map(|(key, vm)| WorkerUpgrade { key: key.clone(), old: vm.clone(), candidate: None })
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by(|a, b| a.key.name.cmp(&b.key.name));
        out
    }

    /// Go `preparePluginControlWorkerUpgrade`: a registered candidate for
    /// one worker, with the old worker's state restored into it.
    pub fn prepare_plugin_control_worker_upgrade(
        &self,
        plugin: &LoadedPlugin,
        mut worker: WorkerUpgrade,
        old_has_snapshot: bool,
        from_version: &str,
        timers: &[GoValue],
        sockets: &[GoValue],
    ) -> Result<WorkerUpgrade> {
        let key = plugin_control_vm_key(plugin, "worker", &worker.key.name)?;
        let candidate = PluginControlVM::new_for_plugin(self, plugin, &key, "worker", &worker.key.name);
        let registration = match candidate.run(plugin, PluginControlEvent { bypass_upgrade_gate: true, ..PluginControlEvent::kind("register") }, true) {
            Ok(registration) => registration,
            Err(err) => {
                candidate.stop_vm();
                return Err(anyhow!("plugin worker {} registration failed: {err:#}", worker.key.name));
            }
        };
        let mut validated = plugin.clone();
        apply_plugin_runtime_surface(&mut validated, &registration.surface);
        if validated.status != PLUGIN_STATUS_ACTIVE {
            candidate.stop_vm();
            return Err(anyhow!("plugin worker {} surface validation failed: {}", worker.key.name, go_trim_space(&validated.error)));
        }
        candidate.set_plugin(validated.clone());
        let has_restore = match probe_plugin_control_upgrade_hook(&candidate, &validated, "restore", "worker", &worker.key.name) {
            Ok(found) => found,
            Err(err) => {
                candidate.stop_vm();
                return Err(err);
            }
        };
        if !has_restore {
            candidate.stop_vm();
            return Err(anyhow!("plugin worker {} does not export onUpgradeRestore", worker.key.name));
        }
        let state = match snapshot_plugin_control_upgrade_state(
            Some(&worker.old),
            old_has_snapshot,
            from_version,
            &plugin.plugin_manifest__version,
            "worker",
            &worker.key.name,
            timers,
            sockets,
        ) {
            Ok(state) => state,
            Err(err) => {
                candidate.stop_vm();
                return Err(err);
            }
        };
        if let Err(err) = restore_plugin_control_upgrade_state(&candidate, &validated, from_version, "worker", &worker.key.name, state, timers, sockets) {
            candidate.stop_vm();
            return Err(err);
        }
        worker.candidate = Some(candidate);
        Ok(worker)
    }
}

/// Go `snapshotPluginControlUpgradeState`: the old instance's
/// `onUpgradeSnapshot` result (nil when it has no hook).
#[allow(clippy::too_many_arguments)]
pub fn snapshot_plugin_control_upgrade_state(
    vm: Option<&PluginControlVM>,
    enabled: bool,
    from_version: &str,
    to_version: &str,
    scope: &str,
    worker_name: &str,
    timers: &[GoValue],
    sockets: &[GoValue],
) -> Result<GoValue> {
    let Some(vm) = vm.filter(|_| enabled) else { return Ok(GoValue::Nil) };
    let event = PluginControlEvent {
        upgrade: Some(PluginControlUpgradeEvent {
            phase: "snapshot".to_string(),
            scope: scope.to_string(),
            worker_name: worker_name.to_string(),
            from_version: from_version.to_string(),
            to_version: to_version.to_string(),
            timers: Some(timers.to_vec()),
            sockets: Some(sockets.to_vec()),
            ..Default::default()
        }),
        bypass_upgrade_gate: true,
        ..PluginControlEvent::kind("upgrade_snapshot")
    };
    match vm.run(&vm.plugin(), event, false) {
        Ok(result) => Ok(result.value),
        Err(err) => Err(anyhow!("plugin {} {} upgrade snapshot failed: {err:#}", vm.plugin_id, scope)),
    }
}

/// Go `restorePluginControlUpgradeState`: the candidate's
/// `onUpgradeRestore` with the snapshot, timers and sockets.
#[allow(clippy::too_many_arguments)]
pub fn restore_plugin_control_upgrade_state(
    vm: &PluginControlVM,
    plugin: &LoadedPlugin,
    from_version: &str,
    scope: &str,
    worker_name: &str,
    state: GoValue,
    timers: &[GoValue],
    sockets: &[GoValue],
) -> Result<()> {
    let event = PluginControlEvent {
        upgrade: Some(PluginControlUpgradeEvent {
            phase: "restore".to_string(),
            scope: scope.to_string(),
            worker_name: worker_name.to_string(),
            from_version: from_version.to_string(),
            to_version: plugin.plugin_manifest__version.clone(),
            state,
            timers: Some(timers.to_vec()),
            sockets: Some(sockets.to_vec()),
        }),
        bypass_upgrade_gate: true,
        ..PluginControlEvent::kind("upgrade_restore")
    };
    vm.run(plugin, event, false).map(|_| ()).map_err(|err| anyhow!("plugin {} {} upgrade restore failed: {err:#}", plugin.id(), scope))
}

/// Go `stopPreparedPluginControlWorkers`.
pub fn stop_prepared_plugin_control_workers(workers: &[WorkerUpgrade]) {
    for worker in workers {
        if let Some(candidate) = &worker.candidate {
            candidate.stop_vm();
        }
    }
}

/// Go `clonePluginRuntimeSurfaces` (nil when empty).
pub fn clone_plugin_runtime_surfaces(values: Option<&BTreeMap<String, PluginRuntimeSurface>>) -> Option<BTreeMap<String, PluginRuntimeSurface>> {
    match values {
        Some(values) if !values.is_empty() => Some(values.clone()),
        _ => None,
    }
}

/// Go `preservePreviousPluginControlRuntime`: the previous registration
/// (and surface) kept for a plugin whose new one failed.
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
            services: clone_plugin_services(&previous.services),
            event_subscriptions: previous.event_subscriptions.to_vec().into(),
            ring_subscriptions: previous.ring_subscriptions.to_vec().into(),
            ui: clone_plugin_ui(previous.ui.as_deref()),
        },
    );
    true
}

/// Go `clonePluginUI` (Rust's `Clone` copies the lists).
pub fn clone_plugin_ui(value: Option<&PluginUI>) -> Option<Box<PluginUI>> {
    value.map(|ui| Box::new(ui.clone()))
}

/// Go `preservedPluginControlRuntimeState`.
pub fn preserved_plugin_control_runtime_state(reason: &str, err: Option<&anyhow::Error>) -> PluginRuntimeState {
    PluginRuntimeState {
        mode: PLUGIN_RUNTIME_MODE_CONTROL.to_string(),
        reason: reason.to_string(),
        error: err.map(|err| format!("{err:#}")).unwrap_or_default(),
        ..Default::default()
    }
}

/// Go `pluginControlUpgradeSocketMetadata(rt.socketRegistry.List(plugin,
/// key))`: the sockets of the old generation as the candidate's
/// `onUpgradeRestore` sees them (none without a registry).
pub fn plugin_control_upgrade_socket_metadata(rt: &PluginControlManager, plugin_id: &str, key: &str) -> Vec<GoValue> {
    let Some(registry) = rt.ext.socket_registry.lock().clone() else { return Vec::new() };
    registry.list(plugin_id, key).iter().map(crate::plugin_control_socket_api::plugin_control_socket_info_object).collect()
}

/// Go `rt.socketRegistry.TransferPluginGeneration(plugin, from, to)`.
pub fn transfer_plugin_socket_generation(rt: &PluginControlManager, plugin: &LoadedPlugin, from: &str, to: &str) -> Result<()> {
    let Some(registry) = rt.ext.socket_registry.lock().clone() else { return Ok(()) };
    registry.transfer_plugin_generation(plugin, from, to).map(|_| ())
}

/// Items of other groups' Go files the upgrade hand-over calls.
pub mod pending {
    pub use super::{plugin_control_upgrade_socket_metadata, transfer_plugin_socket_generation};
    use super::*;

    /// Go `rt.currentPluginBlobStore().AbortGeneration` (plugin_blob_store.go).
    pub fn abort_plugin_blob_generation(rt: &PluginControlManager, plugin_id: &str, key: &str) {
        if let Some(store) = rt.current_plugin_blob_store() {
            store.abort_generation(plugin_id, key);
        }
    }
}
