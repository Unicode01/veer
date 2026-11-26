//! Port of internal/app/kernel_runtime_chain_linux.go: the ordered runtime
//! (`orderedKernelRuleRuntime`) that tries the configured engines in order
//! (XDP before TC by default) and gives each rule to the first engine that
//! runs it, and the static unavailable runtime.
//!
//! # State and locking
//!
//! [`OrderedKernelRuleRuntime`] is the third implementation of
//! [`KernelRuleRuntime`]. Its entries and the XDP plugin runtime are fixed
//! at construction (Go read them without `mu` where it said so); Go's `mu`
//! is [`OrderedKernelRuleRuntime::state`], held for whole reconciles, the
//! maintenance pass, stats, assignments and close, exactly where Go held it
//! (the engines' calls run under it, as in Go). `corePinnedToTC` is an
//! `AtomicBool` read without the lock.
//!
//! The ordered runtime's other Go methods live with their files:
//! the attachment health and heal in kernel_runtime_recovery_linux.rs, the
//! pressure snapshot in kernel_runtime_pressure_linux.rs, the handoff
//! retention and candidate rules in kernel_runtime_handoff_linux.rs.
//!
//! The XDP plugin dispatcher (`kernelXDPPluginPipelineRuntime`, group 3c-9)
//! and the plugin pipeline/map controller interfaces (groups 3c-2 and
//! 3c-10) are placeholders in [`pending`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::log;

use crate::config::go_trim_space;
use crate::gosync::Mutex;
use crate::kernel_runtime::{
    kernel_runtime_reconcile_in_progress, normalize_kernel_engine_order, KernelHandoffRetentionRuntime, KernelPathHoldReleaser,
    KernelReconcileGate, KernelReconcileProgressRuntime, KernelRetainedAssignmentRuntime, KernelRetainedAssignmentRuntimeWithPluginCatalog,
    KernelRuleApplyResult, KernelRuleApplyResults, KernelRuleIdSnapshotRuntime, KernelRuleRuntime, KernelRuleRuntimeWithPluginCatalog,
    KernelRuleStatsSnapshot, KernelRuleSupportRuntime, KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP,
};
use crate::kernel_runtime_linux::{new_tc_kernel_rule_runtime, PluginRuntimeSnapshot};
use crate::kernel_runtime_log::KernelKeyedStateLogger;
use crate::kernel_runtime_pressure::KernelPressureAwareRuntime;
use crate::kernel_runtime_recovery::{KernelAttachmentHealRuntime, KernelAttachmentHealthRuntime};
use crate::kernel_runtime_view::{snapshot_ordered_kernel_runtime_engines_with_force, KernelOrderedRuntimeViewer};
use crate::kernel_runtime_xdp_linux::new_xdp_kernel_rule_runtime;
use crate::model::{Config, KernelEngineRuntimeView, PluginCatalog, Rule};

pub use pending::*;

/// Go `orderedKernelRuntimeEntry`.
#[derive(Clone)]
pub struct OrderedKernelRuntimeEntry {
    pub name: String,
    pub rt: Arc<dyn KernelRuleRuntime>,
}

/// The fields Go's `orderedKernelRuleRuntime.mu` guards.
#[derive(Debug, Default)]
pub struct OrderedRuntimeState {
    pub assignment_log: KernelKeyedStateLogger,
    pub engine_fallback_log: KernelKeyedStateLogger,
    /// Set for a reconcile whose catalog has active XDP plugin hooks: the
    /// unassigned XDP engine then detaches rather than drains, because the
    /// plugin dispatcher needs those interfaces.
    pub yield_xdp_to_plugins: bool,
}

/// Go `orderedKernelRuleRuntime`.
pub struct OrderedKernelRuleRuntime {
    pub cfg: Option<Arc<Config>>,
    /// Fixed at construction.
    pub entries: Vec<OrderedKernelRuntimeEntry>,
    /// Fixed at construction.
    pub xdp_plugins: Option<Arc<KernelXDPPluginPipelineRuntime>>,
    /// Whether the last reconcile restricted the core to the TC engine
    /// because runtime plugin hooks were active. Read without the lock so
    /// plugin handlers can query it while a reconcile that runs their
    /// migration handlers holds it.
    pub core_pinned_to_tc: AtomicBool,
    pub reconciling: KernelReconcileGate,
    /// Go `mu` and the fields it guards.
    pub state: Mutex<OrderedRuntimeState>,
}

impl OrderedKernelRuleRuntime {
    /// An ordered runtime over the given engines (Go's struct literal of
    /// the tests: no config, no XDP plugin runtime).
    pub fn with_entries(entries: Vec<OrderedKernelRuntimeEntry>) -> OrderedKernelRuleRuntime {
        OrderedKernelRuleRuntime {
            cfg: None,
            entries,
            xdp_plugins: None,
            core_pinned_to_tc: AtomicBool::new(false),
            reconciling: KernelReconcileGate::default(),
            state: Mutex::new(OrderedRuntimeState::default()),
        }
    }

    /// Go's `append([]orderedKernelRuntimeEntry(nil), rt.entries...)` under
    /// `mu`.
    pub fn entries_snapshot(&self) -> Vec<OrderedKernelRuntimeEntry> {
        let _st = self.state.lock();
        self.entries.clone()
    }
}

/// Go `newOrderedKernelRuleRuntime`: the engines of the order, or a static
/// unavailable runtime when none is supported.
pub fn new_ordered_kernel_rule_runtime(order: &[String], cfg: Option<&Config>) -> Arc<dyn KernelRuleRuntime> {
    let normalized = normalize_kernel_engine_order(order);
    let mut entries = Vec::with_capacity(normalized.len());
    for name in normalized.iter() {
        match name.as_str() {
            KERNEL_ENGINE_XDP => entries.push(OrderedKernelRuntimeEntry { name: name.clone(), rt: Arc::new(new_xdp_kernel_rule_runtime(cfg)) }),
            KERNEL_ENGINE_TC => entries.push(OrderedKernelRuntimeEntry { name: name.clone(), rt: Arc::new(new_tc_kernel_rule_runtime(cfg)) }),
            _ => {}
        }
    }
    if entries.is_empty() {
        return Arc::new(StaticUnavailableKernelRuleRuntime { reason: "no supported kernel dataplane engines configured".to_string() });
    }
    let cfg = cfg.map(|cfg| Arc::new(cfg.clone()));
    Arc::new(OrderedKernelRuleRuntime {
        xdp_plugins: Some(Arc::new(new_kernel_xdp_plugin_pipeline_runtime(cfg.clone()))),
        cfg,
        entries,
        core_pinned_to_tc: AtomicBool::new(false),
        reconciling: KernelReconcileGate::default(),
        state: Mutex::new(OrderedRuntimeState::default()),
    })
}

impl OrderedKernelRuleRuntime {
    /// Go `ReconcilePlugins`.
    pub fn reconcile_plugins(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
        let entries = self.entries_snapshot();
        let mut snapshots = Vec::with_capacity(2);
        for entry in &entries {
            if let Some(runtime) = as_plugin_pipeline_runtime(entry.rt.as_ref()) {
                snapshots.push(runtime.reconcile_plugins(catalog));
            }
        }
        if let Some(xdp_plugins) = &self.xdp_plugins {
            snapshots.push(xdp_plugins.reconcile(catalog));
        }
        combine_plugin_dataplane_snapshots(catalog, &snapshots)
    }

    /// Go `CoreEnginePinnedToTC`: whether the last reconcile restricted the
    /// core forwarding rules to the TC engine because runtime TC or XDP
    /// plugin hooks were active.
    pub fn core_engine_pinned_to_tc(&self) -> bool {
        self.core_pinned_to_tc.load(Ordering::SeqCst)
    }

    /// Go `PluginSnapshot`: reads the entries and the XDP plugin runtime,
    /// fixed at construction, without the lock: a reconcile holds it
    /// throughout, and the plugin views must not wait for it.
    pub fn plugin_snapshot(&self) -> PluginRuntimeSnapshot {
        let mut snapshots = Vec::with_capacity(2);
        for entry in &self.entries {
            if let Some(runtime) = as_plugin_pipeline_runtime(entry.rt.as_ref()) {
                snapshots.push(runtime.plugin_snapshot());
            }
        }
        if let Some(xdp_plugins) = &self.xdp_plugins {
            snapshots.push(xdp_plugins.snapshot());
        }
        combine_plugin_dataplane_snapshots(&PluginCatalog::default(), &snapshots)
    }

    /// Go `pluginMapCandidates`: the engines, then the XDP plugin runtime.
    pub fn plugin_map_candidates(&self) -> Vec<PluginMapCandidate> {
        let _st = self.state.lock();
        let mut out: Vec<PluginMapCandidate> = self.entries.iter().map(|entry| PluginMapCandidate::Engine(entry.rt.clone())).collect();
        if let Some(xdp_plugins) = &self.xdp_plugins {
            out.push(PluginMapCandidate::XdpPlugins(xdp_plugins.clone()));
        }
        out
    }

    /// The loop of Go's plugin map methods: the first controller that has
    /// the target answers; "not loaded" from every one is the last such
    /// error.
    fn first_plugin_map_controller<T>(&self, mut call: impl FnMut(&PluginMapCandidate) -> Option<Result<T>>) -> Result<T> {
        let mut not_loaded: Option<anyhow::Error> = None;
        for candidate in self.plugin_map_candidates() {
            match call(&candidate) {
                None => continue,
                Some(Ok(value)) => return Ok(value),
                Some(Err(err)) if is_plugin_runtime_target_not_loaded(&err) => not_loaded = Some(err),
                Some(Err(err)) => return Err(err),
            }
        }
        Err(not_loaded.unwrap_or_else(err_plugin_runtime_target_not_loaded))
    }

    /// Go `PutPluginMapValue`.
    pub fn put_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8], value: &[u8]) -> Result<()> {
        self.first_plugin_map_controller(|c| c.map_controller().map(|m| m.put_plugin_map_value(plugin_id, object_id, map_name, key, value)))
    }

    /// Go `TransactionPluginMaps`.
    pub fn transaction_plugin_maps(&self, plugin_id: &str, request: &PluginEBPFMapTransactionRequest) -> Result<()> {
        self.first_plugin_map_controller(|c| c.transaction_controller().map(|m| m.transaction_plugin_maps(plugin_id, request)))
    }

    /// Go `GetPluginMapValue`.
    pub fn get_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<u8>> {
        self.first_plugin_map_controller(|c| c.map_controller().map(|m| m.get_plugin_map_value(plugin_id, object_id, map_name, key)))
    }

    /// Go `GetPluginMapPerCPUValues`.
    pub fn get_plugin_map_per_cpu_values(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.first_plugin_map_controller(|c| c.per_cpu_controller().map(|m| m.get_plugin_map_per_cpu_values(plugin_id, object_id, map_name, key)))
    }

    /// Go `ScanPluginMap`.
    pub fn scan_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFMapScanRequest) -> Result<PluginEBPFMapScanResult> {
        self.first_plugin_map_controller(|c| c.scan_controller().map(|m| m.scan_plugin_map(plugin_id, object_id, map_name, request)))
    }

    /// Go `ReadPluginRingBuffer`.
    pub fn read_plugin_ring_buffer(
        &self,
        plugin_id: &str,
        object_id: &str,
        map_name: &str,
        request: &PluginEBPFRingReadRequest,
    ) -> Result<PluginEBPFRingReadResult> {
        self.first_plugin_map_controller(|c| c.ring_read_controller().map(|m| m.read_plugin_ring_buffer(plugin_id, object_id, map_name, request)))
    }

    /// Go `DeletePluginMapValue`.
    pub fn delete_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<()> {
        self.first_plugin_map_controller(|c| c.map_controller().map(|m| m.delete_plugin_map_value(plugin_id, object_id, map_name, key)))
    }

    /// Go `ClearPluginMap`.
    pub fn clear_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> Result<()> {
        self.first_plugin_map_controller(|c| c.map_controller().map(|m| m.clear_plugin_map(plugin_id, object_id, map_name)))
    }

    /// Go `reconcileInProgress`: a reconcile of this runtime or of one of
    /// its engines, which a plugin reconcile can start on its own. The
    /// entries are fixed at construction, so this reads them without the
    /// lock.
    pub fn reconcile_in_progress_any(&self) -> bool {
        if self.reconciling.active() {
            return true;
        }
        self.entries.iter().any(|entry| kernel_runtime_reconcile_in_progress(Some(entry.rt.as_ref())))
    }

    /// The XDP plugin reconcile Go runs before the engines (detach) or
    /// defers after them (attach); returns the deferred catalog.
    fn start_xdp_plugin_reconcile(&self, st: &mut OrderedRuntimeState, catalog: Option<&PluginCatalog>) -> Option<PluginCatalog> {
        st.yield_xdp_to_plugins = match catalog {
            Some(catalog) => kernel_xdp_plugin_catalog_has_runtime_hooks(catalog, self.cfg.as_deref()),
            None => false,
        };
        let (Some(catalog), Some(xdp_plugins)) = (catalog, &self.xdp_plugins) else { return None };
        if st.yield_xdp_to_plugins {
            // Attach once the core's XDP engine has left the interfaces.
            return Some(catalog.clone());
        }
        // Detach first, so the core's XDP engine finds the interfaces free
        // instead of falling back past the plugin's program.
        xdp_plugins.reconcile(catalog);
        None
    }

    fn finish_xdp_plugin_reconcile(&self, deferred: Option<PluginCatalog>) {
        if let (Some(catalog), Some(xdp_plugins)) = (deferred, &self.xdp_plugins) {
            xdp_plugins.reconcile(&catalog);
        }
    }

    /// Go `reconcileWithOptionalPluginCatalog`.
    pub fn reconcile_with_optional_plugin_catalog(&self, rules: &[Rule], catalog: Option<&PluginCatalog>) -> Result<KernelRuleApplyResults> {
        let _reconciling = self.reconciling.begin();
        let mut st = self.state.lock();
        let deferred = self.start_xdp_plugin_reconcile(&mut st, catalog);
        let results = self.reconcile_locked(&mut st, rules, catalog);
        self.finish_xdp_plugin_reconcile(deferred);
        results
    }

    fn reconcile_locked(&self, st: &mut OrderedRuntimeState, rules: &[Rule], catalog: Option<&PluginCatalog>) -> Result<KernelRuleApplyResults> {
        let entries = self.entries_for_catalog_locked(catalog);
        let cleanup_entries = self.entries.clone();
        let mut results = KernelRuleApplyResults::new();
        let mut failures_by_rule: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        let mut pending: Vec<Rule> = rules.to_vec();
        let mut assigned_entries: BTreeSet<String> = BTreeSet::new();
        let mut assigned_log_keys: BTreeSet<String> = BTreeSet::new();
        let mut fallback_log_keys: BTreeSet<String> = BTreeSet::new();

        for entry in &entries {
            let (available, mut reason) = entry.rt.available();
            if !available {
                if reason.is_empty() {
                    reason = "unavailable".to_string();
                }
                for rule in &pending {
                    failures_by_rule.entry(rule.id).or_default().push(format!("{} unavailable: {reason}", entry.name));
                }
                if let Err(err) = reconcile_kernel_runtime_entry_with_plugin_catalog(entry.rt.as_ref(), &[], catalog) {
                    log::printf!("kernel dataplane engine cleanup after unavailable ({}): {err:#}", entry.name);
                }
                continue;
            }

            let (engine_results, err) = split_reconcile(reconcile_kernel_runtime_entry_with_plugin_catalog(entry.rt.as_ref(), &pending, catalog));
            let mut next_pending = Vec::with_capacity(pending.len());
            let mut running_count = 0;
            for rule in &pending {
                let result = engine_results.get(&rule.id);
                if let Some(result) = result.filter(|result| result.running) {
                    let mut result = result.clone();
                    if result.engine.is_empty() {
                        result.engine = entry.name.clone();
                    }
                    results.insert(rule.id, result);
                    running_count += 1;
                    continue;
                }
                let reason = kernel_runtime_reconcile_failure_reason(result, err.as_ref());
                failures_by_rule.entry(rule.id).or_default().push(format!("{}: {reason}", entry.name));
                next_pending.push(rule.clone());
            }

            let plugin_pipeline_active = kernel_runtime_plugin_pipeline_has_active_attachments(entry.rt.as_ref());
            if running_count > 0 || plugin_pipeline_active {
                assigned_entries.insert(entry.name.clone());
            }
            if running_count > 0 {
                assigned_log_keys.insert(entry.name.clone());
                st.assignment_log.log(&entry.name, format!("kernel dataplane engine assigned: {} entries={running_count}", entry.name));
            }
            if let Some(err) = &err {
                fallback_log_keys.insert(entry.name.clone());
                st.engine_fallback_log.log(&entry.name, format!("kernel dataplane engine fallback: {} reconcile failed: {err:#}", entry.name));
            }
            pending = next_pending;

            if pending.is_empty() {
                st.assignment_log.retain(&assigned_log_keys);
                st.engine_fallback_log.retain(&fallback_log_keys);
                self.cleanup_unassigned_locked(st, &cleanup_entries, &assigned_entries);
                return Ok(results);
            }
        }

        st.assignment_log.retain(&assigned_log_keys);
        st.engine_fallback_log.retain(&fallback_log_keys);
        self.cleanup_unassigned_locked(st, &cleanup_entries, &assigned_entries);
        finish_pending_results(&mut results, &pending, &failures_by_rule);
        Ok(results)
    }

    /// Go `reconcileRetainingAssignmentsWithOptionalPluginCatalog`.
    pub fn reconcile_retaining_assignments_with_optional_plugin_catalog(
        &self,
        retained_by_engine: &BTreeMap<String, Vec<Rule>>,
        new_rules: &[Rule],
        catalog: Option<&PluginCatalog>,
    ) -> Result<KernelRuleApplyResults> {
        let _reconciling = self.reconciling.begin();
        let mut st = self.state.lock();
        let deferred = self.start_xdp_plugin_reconcile(&mut st, catalog);
        let results = self.reconcile_retaining_locked(&mut st, retained_by_engine, new_rules, catalog);
        self.finish_xdp_plugin_reconcile(deferred);
        results
    }

    fn reconcile_retaining_locked(
        &self,
        st: &mut OrderedRuntimeState,
        retained_by_engine: &BTreeMap<String, Vec<Rule>>,
        new_rules: &[Rule],
        catalog: Option<&PluginCatalog>,
    ) -> Result<KernelRuleApplyResults> {
        let entries = self.entries_for_catalog_locked(catalog);
        let cleanup_entries = self.entries.clone();
        let (retained_by_engine, new_rules) = retained_kernel_assignments_for_runtime_entries(&entries, retained_by_engine, new_rules);
        let mut results = KernelRuleApplyResults::new();
        let mut failures_by_rule: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        let mut pending: Vec<Rule> = new_rules;
        let mut assigned_entries: BTreeSet<String> = BTreeSet::new();
        let mut assigned_log_keys: BTreeSet<String> = BTreeSet::new();
        let mut fallback_log_keys: BTreeSet<String> = BTreeSet::new();

        for entry in &entries {
            let fixed: Vec<Rule> = retained_by_engine.get(&entry.name).cloned().unwrap_or_default();
            if !fixed.is_empty() {
                assigned_entries.insert(entry.name.clone());
                assigned_log_keys.insert(entry.name.clone());
            }

            let (available, mut reason) = entry.rt.available();
            if !available {
                if !fixed.is_empty() {
                    if go_trim_space(&reason).is_empty() {
                        reason = "unavailable".to_string();
                    }
                    return Err(anyhow!("retained {} kernel assignments became unavailable: {reason}", entry.name));
                }
                if reason.is_empty() {
                    reason = "unavailable".to_string();
                }
                for rule in &pending {
                    failures_by_rule.entry(rule.id).or_default().push(format!("{} unavailable: {reason}", entry.name));
                }
                if let Err(err) = reconcile_kernel_runtime_entry_with_plugin_catalog(entry.rt.as_ref(), &[], catalog) {
                    log::printf!("kernel dataplane engine cleanup after unavailable ({}): {err:#}", entry.name);
                }
                continue;
            }

            let mut request = Vec::with_capacity(fixed.len() + pending.len());
            request.extend(fixed.iter().cloned());
            request.extend(pending.iter().cloned());
            if request.is_empty() {
                continue;
            }

            let (engine_results, err) = split_reconcile(reconcile_kernel_runtime_entry_with_plugin_catalog(entry.rt.as_ref(), &request, catalog));
            let mut running_count = 0;
            for rule in &fixed {
                let result = engine_results.get(&rule.id);
                if result.is_some_and(|result| result.running) {
                    running_count += 1;
                    continue;
                }
                return Err(anyhow!(
                    "retained {} kernel rule {} could not be preserved: {}",
                    entry.name,
                    rule.id,
                    kernel_runtime_reconcile_failure_reason(result, err.as_ref())
                ));
            }

            let mut next_pending = Vec::with_capacity(pending.len());
            for rule in &pending {
                let result = engine_results.get(&rule.id);
                if let Some(result) = result.filter(|result| result.running) {
                    let mut result = result.clone();
                    if result.engine.is_empty() {
                        result.engine = entry.name.clone();
                    }
                    results.insert(rule.id, result);
                    running_count += 1;
                    continue;
                }
                let reason = kernel_runtime_reconcile_failure_reason(result, err.as_ref());
                failures_by_rule.entry(rule.id).or_default().push(format!("{}: {reason}", entry.name));
                next_pending.push(rule.clone());
            }

            if running_count > 0 {
                assigned_entries.insert(entry.name.clone());
                assigned_log_keys.insert(entry.name.clone());
                st.assignment_log.log(&entry.name, format!("kernel dataplane engine assigned: {} entries={running_count}", entry.name));
            }
            if let Some(err) = &err {
                fallback_log_keys.insert(entry.name.clone());
                st.engine_fallback_log.log(&entry.name, format!("kernel dataplane engine fallback: {} reconcile failed: {err:#}", entry.name));
            }
            pending = next_pending;
        }

        st.assignment_log.retain(&assigned_log_keys);
        st.engine_fallback_log.retain(&fallback_log_keys);
        self.cleanup_unassigned_locked(st, &cleanup_entries, &assigned_entries);
        finish_pending_results(&mut results, &pending, &failures_by_rule);
        Ok(results)
    }

    /// Go `cleanupUnassignedLocked`: drains every engine the reconcile did
    /// not assign; the XDP engine yields to XDP plugin hooks instead.
    fn cleanup_unassigned_locked(&self, st: &OrderedRuntimeState, entries: &[OrderedKernelRuntimeEntry], assigned_entries: &BTreeSet<String>) {
        for entry in entries {
            if assigned_entries.contains(&entry.name) {
                continue;
            }
            if let Some(yielder) = entry.rt.as_xdp_plugin_yielder() {
                if st.yield_xdp_to_plugins && entry.name == KERNEL_ENGINE_XDP {
                    yielder.yield_to_xdp_plugin_hooks();
                    continue;
                }
            }
            if let Err(err) = entry.rt.reconcile(&[]) {
                log::printf!("kernel dataplane engine cleanup after assignment ({}): {err:#}", entry.name);
            }
        }
    }

    /// Go `entriesForCatalogLocked`: every engine, or only TC while runtime
    /// plugin hooks are active.
    fn entries_for_catalog_locked(&self, catalog: Option<&PluginCatalog>) -> Vec<OrderedKernelRuntimeEntry> {
        let entries = self.entries.clone();
        let pinned = match catalog {
            None => false,
            Some(catalog) => {
                kernel_plugin_pipeline_catalog_has_runtime_hooks(catalog, self.cfg.as_deref())
                    || kernel_xdp_plugin_catalog_has_runtime_hooks(catalog, self.cfg.as_deref())
            }
        };
        self.core_pinned_to_tc.store(pinned, Ordering::SeqCst);
        if !pinned {
            return entries;
        }
        entries.into_iter().filter(|entry| entry.name == KERNEL_ENGINE_TC).collect()
    }

    /// Go `selectLocked`: the first available engine.
    fn select_locked(&self) -> (bool, String) {
        let mut failures: Vec<String> = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let (available, mut reason) = entry.rt.available();
            if available {
                if reason.is_empty() {
                    reason = "ready".to_string();
                }
                if !failures.is_empty() {
                    return (true, format!("selected {} kernel engine: {reason} (skipped: {})", entry.name, failures.join("; ")));
                }
                return (true, format!("selected {} kernel engine: {reason}", entry.name));
            }
            if reason.is_empty() {
                reason = "unavailable".to_string();
            }
            failures.push(format!("{}={reason}", entry.name));
        }
        if failures.is_empty() {
            return (false, "no kernel dataplane engines configured".to_string());
        }
        (false, format!("no kernel dataplane engines available: {}", failures.join("; ")))
    }
}

/// Go's `(map, error)` of an engine reconcile: the results (empty with an
/// error, as every engine's error path has none) and the error.
fn split_reconcile(result: Result<KernelRuleApplyResults>) -> (KernelRuleApplyResults, Option<anyhow::Error>) {
    match result {
        Ok(results) => (results, None),
        Err(err) => (KernelRuleApplyResults::new(), Some(err)),
    }
}

/// The failure results of the rules no engine took.
fn finish_pending_results(results: &mut KernelRuleApplyResults, pending: &[Rule], failures_by_rule: &BTreeMap<i64, Vec<String>>) {
    for rule in pending {
        let reason = match failures_by_rule.get(&rule.id) {
            Some(failures) if !failures.is_empty() => failures.join("; "),
            _ => "no kernel dataplane engines accepted the rule".to_string(),
        };
        results.insert(rule.id, KernelRuleApplyResult::error(reason));
    }
}

/// Go `kernelRuntimePluginPipelineHasActiveAttachments`: the engine has
/// plugin hooks attached, so it stays assigned without rules.
pub fn kernel_runtime_plugin_pipeline_has_active_attachments(rt: &dyn KernelRuleRuntime) -> bool {
    let Some(runtime) = as_plugin_pipeline_runtime(rt) else { return false };
    plugin_runtime_snapshot_has_active_dataplane_attachments(&runtime.plugin_snapshot())
}

/// Go `reconcileKernelRuntimeEntryWithPluginCatalog`.
pub fn reconcile_kernel_runtime_entry_with_plugin_catalog(
    rt: &dyn KernelRuleRuntime,
    rules: &[Rule],
    catalog: Option<&PluginCatalog>,
) -> Result<KernelRuleApplyResults> {
    if let Some(catalog) = catalog {
        if let Some(with_catalog) = rt.as_with_plugin_catalog() {
            return with_catalog.reconcile_with_plugin_catalog(rules, catalog);
        }
    }
    rt.reconcile(rules)
}

/// Go `retainedKernelAssignmentsForRuntimeEntries`: the retained rules of
/// engines the reconcile does not use become new rules (first).
pub fn retained_kernel_assignments_for_runtime_entries(
    entries: &[OrderedKernelRuntimeEntry],
    retained_by_engine: &BTreeMap<String, Vec<Rule>>,
    new_rules: &[Rule],
) -> (BTreeMap<String, Vec<Rule>>, Vec<Rule>) {
    if retained_by_engine.is_empty() {
        return (retained_by_engine.clone(), new_rules.to_vec());
    }
    let selected: BTreeSet<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
    let mut next_retained = BTreeMap::new();
    let mut migrated = Vec::new();
    // Go ranges over the map; the order of the migrated rules follows the
    // engine names here.
    for (engine, rules) in retained_by_engine {
        if selected.contains(engine.as_str()) {
            next_retained.insert(engine.clone(), rules.clone());
            continue;
        }
        migrated.extend(rules.iter().cloned());
    }
    if migrated.is_empty() {
        return (next_retained, new_rules.to_vec());
    }
    migrated.extend(new_rules.iter().cloned());
    (next_retained, migrated)
}

/// Go `kernelRuntimeReconcileFailureReason`.
pub fn kernel_runtime_reconcile_failure_reason(result: Option<&KernelRuleApplyResult>, err: Option<&anyhow::Error>) -> String {
    if let Some(result) = result {
        if !result.error.is_empty() {
            return result.error.clone();
        }
    }
    if let Some(err) = err {
        return format!("{err:#}");
    }
    "rule was not accepted by the engine".to_string()
}

/// Go `kernelRuntimeFailureResults`.
pub fn kernel_runtime_failure_results(rules: &[Rule], reason: &str) -> KernelRuleApplyResults {
    rules.iter().map(|rule| (rule.id, KernelRuleApplyResult::error(reason))).collect()
}

impl KernelRuleRuntime for OrderedKernelRuleRuntime {
    /// Go `Available`.
    fn available(&self) -> (bool, String) {
        let _st = self.state.lock();
        self.select_locked()
    }

    /// Go `Reconcile`.
    fn reconcile(&self, rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        self.reconcile_with_optional_plugin_catalog(rules, None)
    }

    /// Go `SnapshotStats`: the engines' stats summed by rule ID.
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        let _st = self.state.lock();
        let mut out = KernelRuleStatsSnapshot::default();
        for entry in &self.entries {
            let snapshot = entry.rt.snapshot_stats()?;
            for (rule_id, stats) in snapshot.by_rule_id {
                let current = out.by_rule_id.entry(rule_id).or_default();
                current.tcp_active_conns += stats.tcp_active_conns;
                current.udp_nat_entries += stats.udp_nat_entries;
                current.icmp_nat_entries += stats.icmp_nat_entries;
                current.total_conns += stats.total_conns;
                current.bytes_in += stats.bytes_in;
                current.bytes_out += stats.bytes_out;
            }
        }
        Ok(out)
    }

    /// Go `Maintain`: every engine, then the XDP plugin dispatcher; the
    /// first error stops it.
    fn maintain(&self) -> Result<()> {
        let _st = self.state.lock();
        for entry in &self.entries {
            entry.rt.maintain()?;
        }
        if let Some(xdp_plugins) = &self.xdp_plugins {
            xdp_plugins.maintain()?;
        }
        Ok(())
    }

    /// Go `SnapshotAssignments`.
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        let _st = self.state.lock();
        let mut out = BTreeMap::new();
        for entry in &self.entries {
            out.extend(entry.rt.snapshot_assignments());
        }
        out
    }

    /// Go `Close`: every engine and the XDP plugin dispatcher; the first
    /// error.
    fn close(&self) -> Result<()> {
        let _st = self.state.lock();
        let mut first_err: Option<anyhow::Error> = None;
        for entry in &self.entries {
            if let Err(err) = entry.rt.close() {
                first_err.get_or_insert(err);
            }
        }
        if let Some(xdp_plugins) = &self.xdp_plugins {
            if let Err(err) = xdp_plugins.close() {
                first_err.get_or_insert(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn as_reconcile_progress(&self) -> Option<&dyn KernelReconcileProgressRuntime> {
        Some(self)
    }

    /// The impl is below (Go's is in kernel_bridge_path_hold_linux.go).
    fn as_path_hold_releaser(&self) -> Option<&dyn KernelPathHoldReleaser> {
        Some(self)
    }

    fn as_with_plugin_catalog(&self) -> Option<&dyn KernelRuleRuntimeWithPluginCatalog> {
        Some(self)
    }

    fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
        Some(self)
    }

    /// The impl is in kernel_runtime_handoff_linux.rs.
    fn as_handoff_retention(&self) -> Option<&dyn KernelHandoffRetentionRuntime> {
        Some(self)
    }

    /// The impl is in kernel_runtime_handoff_linux.rs.
    fn as_rule_id_snapshot(&self) -> Option<&dyn KernelRuleIdSnapshotRuntime> {
        Some(self)
    }

    fn as_retained_assignment(&self) -> Option<&dyn KernelRetainedAssignmentRuntime> {
        Some(self)
    }

    fn as_retained_assignment_with_plugin_catalog(&self) -> Option<&dyn KernelRetainedAssignmentRuntimeWithPluginCatalog> {
        Some(self)
    }

    fn as_ordered_view(&self) -> Option<&dyn KernelOrderedRuntimeViewer> {
        Some(self)
    }

    /// The impl is in kernel_runtime_pressure_linux.rs.
    fn as_pressure_aware(&self) -> Option<&dyn KernelPressureAwareRuntime> {
        Some(self)
    }

    /// The impl is in kernel_runtime_recovery_linux.rs.
    fn as_attachment_health(&self) -> Option<&dyn KernelAttachmentHealthRuntime> {
        Some(self)
    }

    /// The impl is in kernel_runtime_recovery_linux.rs.
    fn as_attachment_heal(&self) -> Option<&dyn KernelAttachmentHealRuntime> {
        Some(self)
    }
}

impl KernelReconcileProgressRuntime for OrderedKernelRuleRuntime {
    fn reconcile_in_progress(&self) -> bool {
        self.reconcile_in_progress_any()
    }
}

impl KernelRuleRuntimeWithPluginCatalog for OrderedKernelRuleRuntime {
    /// Go `ReconcileWithPluginCatalog`.
    fn reconcile_with_plugin_catalog(&self, rules: &[Rule], catalog: &PluginCatalog) -> Result<KernelRuleApplyResults> {
        self.reconcile_with_optional_plugin_catalog(rules, Some(catalog))
    }
}

impl KernelRetainedAssignmentRuntime for OrderedKernelRuleRuntime {
    /// Go `ReconcileRetainingAssignments`.
    fn reconcile_retaining_assignments(&self, retained_by_engine: &BTreeMap<String, Vec<Rule>>, new_rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        self.reconcile_retaining_assignments_with_optional_plugin_catalog(retained_by_engine, new_rules, None)
    }
}

impl KernelRetainedAssignmentRuntimeWithPluginCatalog for OrderedKernelRuleRuntime {
    /// Go `ReconcileRetainingAssignmentsWithPluginCatalog`.
    fn reconcile_retaining_assignments_with_plugin_catalog(
        &self,
        retained_by_engine: &BTreeMap<String, Vec<Rule>>,
        new_rules: &[Rule],
        catalog: &PluginCatalog,
    ) -> Result<KernelRuleApplyResults> {
        self.reconcile_retaining_assignments_with_optional_plugin_catalog(retained_by_engine, new_rules, Some(catalog))
    }
}

impl KernelRuleSupportRuntime for OrderedKernelRuleRuntime {
    /// Go `SupportsRule`: the first engine that accepts the rule, else every
    /// engine's reason.
    fn supports_rule(&self, rule: &Rule) -> (bool, String) {
        let entries = self.entries_snapshot();
        let mut reasons = Vec::with_capacity(entries.len());
        for entry in &entries {
            let Some(supporter) = entry.rt.as_rule_support() else { continue };
            let (supported, reason) = supporter.supports_rule(rule);
            if supported {
                return (true, String::new());
            }
            let mut reason = go_trim_space(&reason).to_string();
            if reason.is_empty() {
                reason = "rule was not accepted by the engine".to_string();
            }
            reasons.push(format!("{}: {reason}", entry.name));
        }
        if reasons.is_empty() {
            return (false, "kernel dataplane could not evaluate rule eligibility".to_string());
        }
        (false, reasons.join("; "))
    }
}

impl KernelOrderedRuntimeViewer for OrderedKernelRuleRuntime {
    /// Go `snapshotKernelRuntimeEnginesWithForce` (kernel_runtime_view_linux.go).
    fn snapshot_kernel_runtime_engines_with_force(&self, force: bool) -> Vec<KernelEngineRuntimeView> {
        let entries: Vec<(String, Arc<dyn KernelRuleRuntime>)> =
            self.entries_snapshot().into_iter().map(|entry| (entry.name, entry.rt)).collect();
        snapshot_ordered_kernel_runtime_engines_with_force(&entries, force)
    }
}

impl KernelPathHoldReleaser for OrderedKernelRuleRuntime {
    /// Go `takeKernelPathHoldRelease` (kernel_bridge_path_hold_linux.go):
    /// whether any engine released a path hold; every engine's flag is
    /// taken.
    fn take_kernel_path_hold_release(&self) -> bool {
        let _st = self.state.lock();
        let mut released = false;
        for entry in &self.entries {
            if let Some(releaser) = entry.rt.as_path_hold_releaser() {
                if releaser.take_kernel_path_hold_release() {
                    released = true;
                }
            }
        }
        released
    }
}

/// Go `staticUnavailableKernelRuleRuntime`.
#[derive(Debug, Clone, Default)]
pub struct StaticUnavailableKernelRuleRuntime {
    pub reason: String,
}

impl KernelRuleRuntime for StaticUnavailableKernelRuleRuntime {
    fn available(&self) -> (bool, String) {
        (false, self.reason.clone())
    }

    fn reconcile(&self, rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        Ok(kernel_runtime_failure_results(rules, &self.reason))
    }

    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        Ok(KernelRuleStatsSnapshot::default())
    }

    fn maintain(&self) -> Result<()> {
        Ok(())
    }

    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        BTreeMap::new()
    }

    fn close(&self) -> Result<()> {
        Ok(())
    }

    fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
        Some(self)
    }
}

impl KernelRuleSupportRuntime for StaticUnavailableKernelRuleRuntime {
    fn supports_rule(&self, _rule: &Rule) -> (bool, String) {
        (false, self.reason.clone())
    }
}

/// Items of other groups' files the ordered runtime uses: the XDP plugin
/// dispatcher (3c-9), the plugin pipeline and map controller interfaces and
/// their request types (3c-2, 3c-3, 3c-10). Each names its group.
#[allow(unused_variables)]
pub mod pending {
    use std::sync::Arc;

    use anyhow::Result;

    use crate::kernel_runtime::KernelRuleRuntime;
    use crate::kernel_runtime_linux::PluginRuntimeSnapshot;
    use crate::model::{Config, PluginCatalog};

    // ======== 3c-9: kernel_plugin_xdp_linux.go ========

    /// RIIR-NEEDS(3c-9): kernel_plugin_xdp_linux.go
    /// `kernelXDPPluginPipelineRuntime` (its config; the rest is 3c-9's).
    #[derive(Debug, Default)]
    pub struct KernelXDPPluginPipelineRuntime {
        pub cfg: Option<Arc<Config>>,
    }

    /// RIIR-NEEDS(3c-9): `newKernelXDPPluginPipelineRuntime` (faithful).
    pub fn new_kernel_xdp_plugin_pipeline_runtime(cfg: Option<Arc<Config>>) -> KernelXDPPluginPipelineRuntime {
        KernelXDPPluginPipelineRuntime { cfg }
    }

    impl KernelXDPPluginPipelineRuntime {
        /// RIIR-NEEDS(3c-9): `Reconcile`.
        pub fn reconcile(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
            todo!("RIIR-NEEDS(3c-9): KernelXDPPluginPipelineRuntime::reconcile")
        }
        /// RIIR-NEEDS(3c-9): `Snapshot`.
        pub fn snapshot(&self) -> PluginRuntimeSnapshot {
            todo!("RIIR-NEEDS(3c-9): KernelXDPPluginPipelineRuntime::snapshot")
        }
        /// RIIR-NEEDS(3c-9): `Maintain`.
        pub fn maintain(&self) -> Result<()> {
            todo!("RIIR-NEEDS(3c-9): KernelXDPPluginPipelineRuntime::maintain")
        }
        /// RIIR-NEEDS(3c-9): `Close`.
        pub fn close(&self) -> Result<()> {
            todo!("RIIR-NEEDS(3c-9): KernelXDPPluginPipelineRuntime::close")
        }
    }

    /// RIIR-NEEDS(3c-9): kernel_plugin_xdp_linux.go `kernelXDPPluginCatalogHasRuntimeHooks`.
    pub fn kernel_xdp_plugin_catalog_has_runtime_hooks(catalog: &PluginCatalog, cfg: Option<&Config>) -> bool {
        todo!("RIIR-NEEDS(3c-9): kernel_xdp_plugin_catalog_has_runtime_hooks")
    }

    /// RIIR-NEEDS(3c-9): kernel_plugin_pipeline_linux.go `kernelPluginPipelineCatalogHasRuntimeHooks`.
    pub fn kernel_plugin_pipeline_catalog_has_runtime_hooks(catalog: &PluginCatalog, cfg: Option<&Config>) -> bool {
        todo!("RIIR-NEEDS(3c-9): kernel_plugin_pipeline_catalog_has_runtime_hooks")
    }

    // ======== 3c-10: plugin_dataplane.go, plugin_ebpf_maps.go ========

    /// RIIR-NEEDS(3c-10): plugin_dataplane.go `pluginPipelineRuntime`.
    pub trait PluginPipelineRuntime {
        fn reconcile_plugins(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot;
        fn plugin_snapshot(&self) -> PluginRuntimeSnapshot;
    }

    /// RIIR-NEEDS(3c-9, 3c-10): `rt.(pluginPipelineRuntime)`. No Rust engine
    /// implements the interface yet (Go's TC runtime does, in
    /// kernel_plugin_pipeline_linux.go); 3c-9 adds an `as_plugin_pipeline`
    /// accessor to KernelRuleRuntime and this becomes it.
    pub fn as_plugin_pipeline_runtime(rt: &dyn KernelRuleRuntime) -> Option<&dyn PluginPipelineRuntime> {
        None
    }

    /// RIIR-NEEDS(3c-10): the loop of `kernelRuntimePluginPipelineHasActiveAttachments`
    /// over `snapshot.Plugins` (a dataplane-mode plugin with attachments).
    pub fn plugin_runtime_snapshot_has_active_dataplane_attachments(snapshot: &PluginRuntimeSnapshot) -> bool {
        todo!("RIIR-NEEDS(3c-10): plugin_runtime_snapshot_has_active_dataplane_attachments")
    }

    /// RIIR-NEEDS(3c-10): plugin_dataplane.go `combinePluginDataplaneSnapshots`.
    pub fn combine_plugin_dataplane_snapshots(catalog: &PluginCatalog, snapshots: &[PluginRuntimeSnapshot]) -> PluginRuntimeSnapshot {
        todo!("RIIR-NEEDS(3c-10): combine_plugin_dataplane_snapshots")
    }

    /// RIIR-NEEDS(3c-10): plugin_ebpf_maps.go `pluginEBPFMapTransactionRequest`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginEBPFMapTransactionRequest {}

    /// RIIR-NEEDS(3c-10): `pluginEBPFMapScanRequest`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginEBPFMapScanRequest {}

    /// RIIR-NEEDS(3c-10): `pluginEBPFMapScanResult`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginEBPFMapScanResult {}

    /// RIIR-NEEDS(3c-10): `pluginEBPFRingReadRequest`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginEBPFRingReadRequest {}

    /// RIIR-NEEDS(3c-10): `pluginEBPFRingReadResult`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginEBPFRingReadResult {}

    /// RIIR-NEEDS(3c-2): plugin_control_runtime.go `pluginEBPFMapController`.
    pub trait PluginEBPFMapController {
        fn get_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<u8>>;
        fn put_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8], value: &[u8]) -> Result<()>;
        fn delete_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<()>;
        fn clear_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> Result<()>;
    }

    /// RIIR-NEEDS(3c-2): `pluginEBPFPerCPUMapController`.
    pub trait PluginEBPFPerCPUMapController {
        fn get_plugin_map_per_cpu_values(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<Vec<u8>>>;
    }

    /// RIIR-NEEDS(3c-10): plugin_ebpf_maps.go `pluginEBPFMapTransactionController`.
    pub trait PluginEBPFMapTransactionController {
        fn transaction_plugin_maps(&self, plugin_id: &str, request: &PluginEBPFMapTransactionRequest) -> Result<()>;
    }

    /// RIIR-NEEDS(3c-10): `pluginEBPFMapScanController`.
    pub trait PluginEBPFMapScanController {
        fn scan_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFMapScanRequest) -> Result<PluginEBPFMapScanResult>;
    }

    /// RIIR-NEEDS(3c-10): `pluginEBPFRingReadController`.
    pub trait PluginEBPFRingReadController {
        fn read_plugin_ring_buffer(
            &self,
            plugin_id: &str,
            object_id: &str,
            map_name: &str,
            request: &PluginEBPFRingReadRequest,
        ) -> Result<PluginEBPFRingReadResult>;
    }

    /// A candidate of Go's `pluginMapCandidates` (`[]any`): an engine or the
    /// XDP plugin dispatcher, asked for each controller interface.
    #[derive(Clone)]
    pub enum PluginMapCandidate {
        Engine(Arc<dyn KernelRuleRuntime>),
        XdpPlugins(Arc<KernelXDPPluginPipelineRuntime>),
    }

    impl PluginMapCandidate {
        /// RIIR-NEEDS(3c-10): `candidate.(pluginEBPFMapController)`; the
        /// engines get accessors when 3c-10 ports their controllers.
        pub fn map_controller(&self) -> Option<&dyn PluginEBPFMapController> {
            match self {
                PluginMapCandidate::Engine(_) => None,
                PluginMapCandidate::XdpPlugins(rt) => Some(rt.as_ref()),
            }
        }
        /// RIIR-NEEDS(3c-10): `candidate.(pluginEBPFPerCPUMapController)`.
        pub fn per_cpu_controller(&self) -> Option<&dyn PluginEBPFPerCPUMapController> {
            match self {
                PluginMapCandidate::Engine(_) => None,
                PluginMapCandidate::XdpPlugins(rt) => Some(rt.as_ref()),
            }
        }
        /// RIIR-NEEDS(3c-10): `candidate.(pluginEBPFMapTransactionController)`.
        pub fn transaction_controller(&self) -> Option<&dyn PluginEBPFMapTransactionController> {
            match self {
                PluginMapCandidate::Engine(_) => None,
                PluginMapCandidate::XdpPlugins(rt) => Some(rt.as_ref()),
            }
        }
        /// RIIR-NEEDS(3c-10): `candidate.(pluginEBPFMapScanController)`.
        pub fn scan_controller(&self) -> Option<&dyn PluginEBPFMapScanController> {
            match self {
                PluginMapCandidate::Engine(_) => None,
                PluginMapCandidate::XdpPlugins(rt) => Some(rt.as_ref()),
            }
        }
        /// RIIR-NEEDS(3c-10): `candidate.(pluginEBPFRingReadController)`.
        pub fn ring_read_controller(&self) -> Option<&dyn PluginEBPFRingReadController> {
            match self {
                PluginMapCandidate::Engine(_) => None,
                PluginMapCandidate::XdpPlugins(rt) => Some(rt.as_ref()),
            }
        }
    }

    impl PluginEBPFMapController for KernelXDPPluginPipelineRuntime {
        fn get_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<u8>> {
            todo!("RIIR-NEEDS(3c-9): KernelXDPPluginPipelineRuntime::get_plugin_map_value")
        }
        fn put_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8], value: &[u8]) -> Result<()> {
            todo!("RIIR-NEEDS(3c-9): KernelXDPPluginPipelineRuntime::put_plugin_map_value")
        }
        fn delete_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<()> {
            todo!("RIIR-NEEDS(3c-9): KernelXDPPluginPipelineRuntime::delete_plugin_map_value")
        }
        fn clear_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> Result<()> {
            todo!("RIIR-NEEDS(3c-9): KernelXDPPluginPipelineRuntime::clear_plugin_map")
        }
    }

    impl PluginEBPFPerCPUMapController for KernelXDPPluginPipelineRuntime {
        fn get_plugin_map_per_cpu_values(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<Vec<u8>>> {
            todo!("RIIR-NEEDS(3c-9): KernelXDPPluginPipelineRuntime::get_plugin_map_per_cpu_values")
        }
    }

    impl PluginEBPFMapTransactionController for KernelXDPPluginPipelineRuntime {
        fn transaction_plugin_maps(&self, plugin_id: &str, request: &PluginEBPFMapTransactionRequest) -> Result<()> {
            todo!("RIIR-NEEDS(3c-9): KernelXDPPluginPipelineRuntime::transaction_plugin_maps")
        }
    }

    impl PluginEBPFMapScanController for KernelXDPPluginPipelineRuntime {
        fn scan_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFMapScanRequest) -> Result<PluginEBPFMapScanResult> {
            todo!("RIIR-NEEDS(3c-9): KernelXDPPluginPipelineRuntime::scan_plugin_map")
        }
    }

    impl PluginEBPFRingReadController for KernelXDPPluginPipelineRuntime {
        fn read_plugin_ring_buffer(
            &self,
            plugin_id: &str,
            object_id: &str,
            map_name: &str,
            request: &PluginEBPFRingReadRequest,
        ) -> Result<PluginEBPFRingReadResult> {
            todo!("RIIR-NEEDS(3c-9): KernelXDPPluginPipelineRuntime::read_plugin_ring_buffer")
        }
    }

    // ======== 3c-3: plugin_runtime_update.go ========

    /// RIIR-NEEDS(3c-3): plugin_runtime_update.go `errPluginRuntimeTargetNotLoaded` (faithful).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct PluginRuntimeTargetNotLoaded;

    impl std::fmt::Display for PluginRuntimeTargetNotLoaded {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("plugin runtime target is not loaded")
        }
    }

    impl std::error::Error for PluginRuntimeTargetNotLoaded {}

    /// RIIR-NEEDS(3c-3): `errPluginRuntimeTargetNotLoaded` as an error.
    pub fn err_plugin_runtime_target_not_loaded() -> anyhow::Error {
        anyhow::Error::new(PluginRuntimeTargetNotLoaded)
    }

    /// RIIR-NEEDS(3c-3): `errors.Is(err, errPluginRuntimeTargetNotLoaded)`.
    pub fn is_plugin_runtime_target_not_loaded(err: &anyhow::Error) -> bool {
        err.chain().any(|e| e.downcast_ref::<PluginRuntimeTargetNotLoaded>().is_some())
    }
}

#[cfg(test)]
mod tests;
