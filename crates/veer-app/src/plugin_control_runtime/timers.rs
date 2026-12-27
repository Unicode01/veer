//! Plugin timers (Go's timer half of plugin_control_runtime.go): journaled
//! by a handler, applied after it, fired on their own thread like Go's
//! `time.AfterFunc`, and the worker list/stats views.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoValue;
use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};

use super::pending;
use super::{
    is_plugin_control_disabled_by_state, PluginControlEvent, PluginControlManager, PluginControlManagerState, PLUGIN_CONTROL_MAX_TIMERS_PER_PLUGIN,
    PLUGIN_CONTROL_MIN_TIMER_DELAY, PLUGIN_CONTROL_TIMER_KIND_INTERVAL, PLUGIN_CONTROL_TIMER_KIND_TIMEOUT, PLUGIN_CONTROL_TIMER_OPERATION_CLEAR,
    PLUGIN_CONTROL_TIMER_OPERATION_SET, PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_ERR, PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_OK,
    PLUGIN_CONTROL_TIMER_RUNTIME_TARGET,
};
use crate::gosync::{Condvar, Mutex};
use crate::model::{LoadedPlugin, PluginControlWorkerQueueState};

/// Go `pluginControlTimerKey`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PluginControlTimerKey {
    pub plugin_id: String,
    pub name: String,
}

/// Go `pluginControlTimerSpec`. `next_fire` is the wall clock Go formats;
/// `next_fire_at` the monotonic instant it compares.
#[derive(Debug, Clone, Default)]
pub struct PluginControlTimerSpec {
    pub name: String,
    pub kind: String,
    pub delay: Duration,
    pub payload: Vec<u8>,
    pub next_fire: GoTime,
    pub next_fire_at: Option<Instant>,
}

/// Go `pluginControlTimerState`.
#[derive(Default)]
pub struct PluginControlTimerState {
    pub spec: PluginControlTimerSpec,
    pub timer: Option<TimerHandle>,
    /// Tells a timer from the ones that had its name before: no two timers
    /// of the manager have the same. A repeated interval keeps its own.
    pub generation: u64,
}

/// Go `pluginControlTimerOperation`.
#[derive(Debug, Clone)]
pub struct PluginControlTimerOperation {
    pub op: &'static str,
    pub spec: PluginControlTimerSpec,
}

// ---- time.AfterFunc ----

struct TimerEntry {
    stopped: AtomicBool,
    fired: AtomicBool,
    callback: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

/// Go `*time.Timer` from `time.AfterFunc`.
#[derive(Clone)]
pub struct TimerHandle(Arc<TimerEntry>);

impl TimerHandle {
    /// Go `Stop`: whether the call stopped a pending timer.
    pub fn stop(&self) -> bool {
        if self.0.fired.load(Ordering::SeqCst) {
            return false;
        }
        let was_running = !self.0.stopped.swap(true, Ordering::SeqCst);
        self.0.callback.lock().take();
        was_running
    }
}

struct TimerService {
    heap: Mutex<BinaryHeap<(Reverse<Instant>, Reverse<u64>, TimerSlot)>>,
    cond: Condvar,
    seq: AtomicU64,
}

struct TimerSlot(Arc<TimerEntry>);

impl PartialEq for TimerSlot {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for TimerSlot {}
impl PartialOrd for TimerSlot {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for TimerSlot {
    fn cmp(&self, _: &Self) -> std::cmp::Ordering {
        std::cmp::Ordering::Equal
    }
}

fn timer_service() -> &'static TimerService {
    static SERVICE: OnceLock<TimerService> = OnceLock::new();
    SERVICE.get_or_init(|| {
        let spawned = std::thread::Builder::new().name("plugin-timers".to_string()).spawn(timer_service_loop);
        if let Err(err) = spawned {
            log::printf!("plugin timer service could not start: {}", err);
        }
        TimerService { heap: Mutex::new(BinaryHeap::new()), cond: Condvar::default(), seq: AtomicU64::new(0) }
    })
}

fn timer_service_loop() {
    let service = timer_service();
    let mut heap = service.heap.lock();
    loop {
        let now = Instant::now();
        let next = heap.peek().map(|(Reverse(at), _, _)| *at);
        match next {
            Some(at) if at <= now => {
                let (_, _, TimerSlot(entry)) = heap.pop().expect("peeked");
                if entry.stopped.load(Ordering::SeqCst) {
                    continue;
                }
                entry.fired.store(true, Ordering::SeqCst);
                let callback = entry.callback.lock().take();
                if let Some(callback) = callback {
                    // Go runs each AfterFunc callback on its own goroutine.
                    let _ = std::thread::Builder::new().name("plugin-timer".to_string()).spawn(callback);
                }
            }
            Some(at) => heap = service.cond.wait_until(heap, at).0,
            None => heap = service.cond.wait_timeout(heap, Duration::from_secs(3600)).0,
        }
    }
}

/// Go `time.AfterFunc`.
pub fn after_func(delay: Duration, callback: impl FnOnce() + Send + 'static) -> TimerHandle {
    let entry = Arc::new(TimerEntry { stopped: AtomicBool::new(false), fired: AtomicBool::new(false), callback: Mutex::new(Some(Box::new(callback))) });
    let service = timer_service();
    let seq = service.seq.fetch_add(1, Ordering::Relaxed);
    service.heap.lock().push((Reverse(Instant::now() + delay), Reverse(seq), TimerSlot(entry.clone())));
    service.cond.notify_all();
    TimerHandle(entry)
}

// ---- the manager's timers ----

/// Go `cancelInactivePluginTimersLocked`.
pub fn cancel_inactive_plugin_timers_locked(st: &mut PluginControlManagerState, active: &BTreeMap<String, LoadedPlugin>) {
    let inactive: Vec<PluginControlTimerKey> = st.timers.keys().filter(|key| !active.contains_key(&key.plugin_id)).cloned().collect();
    for key in inactive {
        clear_plugin_timer_locked(st, &key);
    }
}

/// Go `clearPluginTimersLocked`.
pub fn clear_plugin_timers_locked(st: &mut PluginControlManagerState, plugin_id: &str) {
    let keys: Vec<PluginControlTimerKey> = st.timers.keys().filter(|key| key.plugin_id == plugin_id).cloned().collect();
    for key in keys {
        clear_plugin_timer_locked(st, &key);
    }
}

/// Go `clearPluginTimerLocked`.
pub fn clear_plugin_timer_locked(st: &mut PluginControlManagerState, key: &PluginControlTimerKey) {
    if let Some(state) = st.timers.remove(key) {
        if let Some(timer) = &state.timer {
            timer.stop();
        }
    }
}

/// Go `validateTimerOperationsLocked`.
fn validate_timer_operations_locked(st: &PluginControlManagerState, plugin_id: &str, ops: &[PluginControlTimerOperation]) -> Result<()> {
    let mut names: std::collections::BTreeSet<String> = st.timers.keys().filter(|key| key.plugin_id == plugin_id).map(|key| key.name.clone()).collect();
    for op in ops {
        let name = crate::config::go_trim_space(&op.spec.name);
        if name.is_empty() {
            continue;
        }
        match op.op {
            PLUGIN_CONTROL_TIMER_OPERATION_SET => {
                names.insert(name.to_string());
            }
            PLUGIN_CONTROL_TIMER_OPERATION_CLEAR => {
                names.remove(name);
            }
            _ => {}
        }
    }
    if names.len() > PLUGIN_CONTROL_MAX_TIMERS_PER_PLUGIN {
        return Err(anyhow!("plugin timer limit reached: {} > {}", names.len(), PLUGIN_CONTROL_MAX_TIMERS_PER_PLUGIN));
    }
    Ok(())
}

impl PluginControlManager {
    /// Go `applyTimerOperations`.
    pub fn apply_timer_operations(&self, plugin: &LoadedPlugin, ops: &[PluginControlTimerOperation]) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let mut st = self.mu.lock();
        if st.closed {
            return Ok(());
        }
        if !st.plugins.as_ref().is_some_and(|plugins| plugins.contains_key(plugin.id())) {
            return Ok(());
        }
        validate_timer_operations_locked(&st, plugin.id(), ops)?;
        for op in ops {
            let key = PluginControlTimerKey { plugin_id: plugin.id().to_string(), name: op.spec.name.clone() };
            match op.op {
                PLUGIN_CONTROL_TIMER_OPERATION_SET => self.set_plugin_timer_locked(&mut st, key, op.spec.clone()),
                PLUGIN_CONTROL_TIMER_OPERATION_CLEAR => clear_plugin_timer_locked(&mut st, &key),
                _ => {}
            }
        }
        Ok(())
    }

    /// Go `setPluginTimerLocked`.
    fn set_plugin_timer_locked(&self, st: &mut PluginControlManagerState, key: PluginControlTimerKey, mut spec: PluginControlTimerSpec) {
        if key.plugin_id.is_empty() || key.name.is_empty() {
            return;
        }
        spec.name = key.name.clone();
        if spec.kind.is_empty() {
            spec.kind = PLUGIN_CONTROL_TIMER_KIND_TIMEOUT.to_string();
        }
        if spec.delay < PLUGIN_CONTROL_MIN_TIMER_DELAY {
            spec.delay = PLUGIN_CONTROL_MIN_TIMER_DELAY;
        }
        if spec.payload.is_empty() {
            spec.payload = b"{}".to_vec();
        }
        clear_plugin_timer_locked(st, &key);
        // Go counted per name and began again once the name was cleared or
        // its one-shot timer had fired: a fire still under way then took the
        // new timer for its own, and a new interval was armed twice.
        st.timer_generation += 1;
        let state = PluginControlTimerState { spec, timer: None, generation: st.timer_generation };
        self.arm_plugin_timer_locked(st, key, state);
    }

    /// Go `armPluginTimerLocked`.
    fn arm_plugin_timer_locked(&self, st: &mut PluginControlManagerState, key: PluginControlTimerKey, mut state: PluginControlTimerState) {
        if state.spec.delay.is_zero() {
            state.spec.delay = PLUGIN_CONTROL_MIN_TIMER_DELAY;
        }
        state.spec.next_fire = GoTime::now().add(GoDuration::from_std(state.spec.delay));
        state.spec.next_fire_at = Some(Instant::now() + state.spec.delay);
        let generation = state.generation;
        let weak = self.weak();
        let fire_key = key.clone();
        state.timer = Some(after_func(state.spec.delay, move || {
            if let Some(rt) = weak.upgrade() {
                rt.fire_plugin_timer(&fire_key, generation);
            }
        }));
        st.timers.insert(key, state);
    }

    /// Go `firePluginTimer`.
    pub fn fire_plugin_timer(&self, key: &PluginControlTimerKey, generation: u64) {
        let Ok(upgrade_lease) = self.acquire_plugin_control_upgrade_lease(&key.plugin_id, None, false) else { return };
        let _release = pending::LeaseGuard(upgrade_lease);

        let (plugin, spec) = {
            let mut st = self.mu.lock();
            if st.closed {
                return;
            }
            match st.timers.get(key) {
                Some(state) if state.generation == generation => {}
                _ => return,
            }
            let Some(plugin) = st.plugins.as_ref().and_then(|plugins| plugins.get(&key.plugin_id)).cloned() else {
                clear_plugin_timer_locked(&mut st, key);
                return;
            };
            let state = st.timers.get_mut(key).expect("checked");
            let spec = state.spec.clone();
            state.timer = None;
            if spec.kind == PLUGIN_CONTROL_TIMER_KIND_TIMEOUT {
                st.timers.remove(key);
            }
            (plugin, spec)
        };

        if let Err(timer_err) = self.require_plugin_enabled_for_control(plugin.id()) {
            if is_plugin_control_disabled_by_state(&timer_err) {
                return;
            }
            log::printf!("plugin control timer {}/{} failed: {:#}", key.plugin_id, key.name, timer_err);
            self.record_timer_error(key, &timer_err);
            return;
        }

        let event = PluginControlEvent { timer: Some(spec), inherit_upgrade_gate: true, ..PluginControlEvent::kind("timer") };
        let mut timer_result = self.run_plugin_control(&plugin, event, true);
        if timer_result.is_ok() {
            timer_result = self.apply_stale_runtime_resources_after_timer(&plugin);
        }
        match timer_result {
            Err(timer_err) => {
                log::printf!("plugin control timer {}/{} failed: {:#}", key.plugin_id, key.name, timer_err);
                self.record_timer_error(key, &timer_err);
            }
            Ok(()) => self.clear_plugin_timer_runtime_error(key),
        }

        let mut st = self.mu.lock();
        if st.closed {
            return;
        }
        let state = match st.timers.remove(key) {
            Some(state) if state.generation == generation && state.spec.kind == PLUGIN_CONTROL_TIMER_KIND_INTERVAL => state,
            Some(state) => {
                st.timers.insert(key.clone(), state);
                return;
            }
            None => return,
        };
        if !st.plugins.as_ref().is_some_and(|plugins| plugins.contains_key(&key.plugin_id)) {
            if let Some(timer) = &state.timer {
                timer.stop();
            }
            return;
        }
        self.arm_plugin_timer_locked(&mut st, key.clone(), state);
    }

    fn record_timer_error(&self, key: &PluginControlTimerKey, err: &anyhow::Error) {
        let Some(db) = self.db.as_ref() else { return };
        let _ = veer_store::upsert_plugin_runtime_status(
            db,
            veer_store::PluginRuntimeStatus {
                plugin_id: key.plugin_id.clone(),
                target_type: PLUGIN_CONTROL_TIMER_RUNTIME_TARGET.to_string(),
                target_id: key.name.clone(),
                status: PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_ERR.to_string(),
                last_error: format!("{err:#}"),
                ..Default::default()
            },
        );
    }

    /// Go `applyStaleRuntimeResourcesAfterTimer`.
    pub fn apply_stale_runtime_resources_after_timer(&self, plugin: &LoadedPlugin) -> Result<()> {
        let Some(db) = self.db.as_ref() else { return Ok(()) };
        let mut failures: Vec<String> = Vec::new();
        for resource in plugin.resources.iter() {
            if resource.runtime_update != "runtime_apply" {
                continue;
            }
            let current = resource.clone();
            let status = match veer_store::plugin_runtime_status_or_nil(db, plugin.id(), "resource", &current.id) {
                Ok(status) => status,
                Err(err) => {
                    failures.push(format!("{}: {:#}", current.id, err));
                    continue;
                }
            };
            if !plugin_runtime_status_needs_recovery(status.as_ref()) {
                continue;
            }
            let records = match pending::load_plugin_resource_records_with_secret_store(self, plugin, &current) {
                Ok(records) => records,
                Err(err) => {
                    let _ = pending::mark_plugin_runtime_error(db, plugin.id(), "resource", &current.id, &err);
                    failures.push(format!("{}: {:#}", current.id, err));
                    continue;
                }
            };
            let event = PluginControlEvent { resource: Some(current.clone()), records, ..PluginControlEvent::kind("resource_apply") };
            if let Err(err) = self.run_plugin_control(plugin, event, false) {
                let _ = pending::mark_plugin_runtime_error(db, plugin.id(), "resource", &current.id, &err);
                failures.push(format!("{}: {:#}", current.id, err));
                continue;
            }
            if let Err(err) = pending::mark_plugin_runtime_applied_to_current_revision(db, plugin.id(), "resource", &current.id) {
                failures.push(format!("{}: {:#}", current.id, err));
            }
        }
        if !failures.is_empty() {
            return Err(anyhow!("runtime_apply resource recovery failed: {}", failures.join("; ")));
        }
        Ok(())
    }

    /// Go `clearPluginTimerRuntimeError`.
    pub fn clear_plugin_timer_runtime_error(&self, key: &PluginControlTimerKey) {
        let Some(db) = self.db.as_ref() else { return };
        if key.plugin_id.is_empty() || key.name.is_empty() {
            return;
        }
        let status = match veer_store::plugin_runtime_status_or_nil(db, &key.plugin_id, PLUGIN_CONTROL_TIMER_RUNTIME_TARGET, &key.name) {
            Ok(status) => status,
            Err(err) => {
                log::printf!("plugin control timer {}/{} status lookup failed: {:#}", key.plugin_id, key.name, err);
                return;
            }
        };
        if status.as_ref().is_none_or(|status| status.status != PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_ERR) {
            return;
        }
        if let Err(err) = veer_store::upsert_plugin_runtime_status(
            db,
            veer_store::PluginRuntimeStatus {
                plugin_id: key.plugin_id.clone(),
                target_type: PLUGIN_CONTROL_TIMER_RUNTIME_TARGET.to_string(),
                target_id: key.name.clone(),
                status: PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_OK.to_string(),
                last_error: String::new(),
                ..Default::default()
            },
        ) {
            log::printf!("plugin control timer {}/{} status recovery failed: {:#}", key.plugin_id, key.name, err);
        }
    }

    /// Go `pluginTimerList` (sorted by name; Go's map order was random).
    pub fn plugin_timer_list(&self, plugin_id: &str) -> GoValue {
        let st = self.mu.lock();
        let mut entries: Vec<(&PluginControlTimerKey, &PluginControlTimerState)> = st.timers.iter().filter(|(key, _)| key.plugin_id == plugin_id).collect();
        entries.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        let items = entries
            .into_iter()
            .map(|(_, state)| {
                let mut map = BTreeMap::new();
                map.insert("name".to_string(), GoValue::String(state.spec.name.clone()));
                map.insert("kind".to_string(), GoValue::String(state.spec.kind.clone()));
                map.insert("delay_ms".to_string(), GoValue::Int(state.spec.delay.as_millis() as i64));
                map.insert("next_fire".to_string(), GoValue::String(state.spec.next_fire.utc().format_rfc3339_nano()));
                GoValue::Object(map)
            })
            .collect();
        GoValue::Array(items)
    }

    /// Go `pluginControlUpgradeTimerMetadata` (plugin_control_lifecycle.go):
    /// the timers a candidate inherits, sorted by name.
    pub fn plugin_control_upgrade_timer_metadata(&self, plugin_id: &str) -> Vec<GoValue> {
        let st = self.mu.lock();
        let mut entries: Vec<(&PluginControlTimerKey, &PluginControlTimerState)> = st.timers.iter().filter(|(key, _)| key.plugin_id == plugin_id).collect();
        entries.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        entries
            .into_iter()
            .map(|(key, state)| {
                let remaining = state.spec.next_fire_at.map(|at| at.saturating_duration_since(Instant::now())).unwrap_or_default();
                let mut map = BTreeMap::new();
                map.insert("name".to_string(), GoValue::String(key.name.clone()));
                map.insert("kind".to_string(), GoValue::String(state.spec.kind.clone()));
                map.insert("delay_ms".to_string(), GoValue::Int(state.spec.delay.as_millis() as i64));
                map.insert("remaining_ms".to_string(), GoValue::Int(remaining.as_millis() as i64));
                map.insert("next_fire".to_string(), GoValue::String(state.spec.next_fire.utc().format_rfc3339_nano()));
                map.insert("payload".to_string(), super::plugin_control_decode_json(&state.spec.payload));
                GoValue::Object(map)
            })
            .collect()
    }

    /// Go `pluginWorkerList` (sorted by name; Go's map order was random).
    pub fn plugin_worker_list(&self, plugin_id: &str) -> GoValue {
        let st = self.mu.lock();
        let mut workers: Vec<_> = st
            .plugin_workers
            .as_ref()
            .map(|workers| workers.iter().filter(|(key, _)| key.plugin_id == plugin_id).map(|(key, vm)| (key.clone(), vm.clone())).collect())
            .unwrap_or_default();
        drop(st);
        workers.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        let items = workers
            .into_iter()
            .map(|(key, vm)| {
                let (pending_requests, pending_bytes) = vm.worker_queue_pending();
                let (depth, capacity) = vm.queue_len_cap();
                let mut map = BTreeMap::new();
                map.insert("name".to_string(), GoValue::String(key.name.clone()));
                map.insert("mode".to_string(), GoValue::String(vm.mode.clone()));
                map.insert("executing".to_string(), GoValue::Bool(vm.is_executing()));
                map.insert("queue_depth".to_string(), GoValue::Int(depth as i64));
                map.insert("queue_capacity".to_string(), GoValue::Int(capacity as i64));
                map.insert("pending_requests".to_string(), GoValue::Int(pending_requests as i64));
                map.insert("pending_bytes".to_string(), GoValue::Int(pending_bytes));
                GoValue::Object(map)
            })
            .collect();
        GoValue::Array(items)
    }
}

/// Go `pluginRuntimeStatusNeedsRecovery`.
pub fn plugin_runtime_status_needs_recovery(status: Option<&veer_store::PluginRuntimeStatus>) -> bool {
    match status {
        None => false,
        Some(status) => status.status != "applied" || !status.last_error.is_empty() || status.applied_revision != status.revision,
    }
}

/// Go `pluginControlWorkerQueueSnapshotMap`.
pub fn plugin_control_worker_queue_snapshot_map(snapshot: &PluginControlWorkerQueueState) -> GoValue {
    let mut map = BTreeMap::new();
    map.insert("pending_requests".to_string(), GoValue::Int(snapshot.pending_requests));
    map.insert("pending_bytes".to_string(), GoValue::Int(snapshot.pending_bytes));
    map.insert("peak_pending_requests".to_string(), GoValue::Int(snapshot.peak_pending_requests));
    map.insert("peak_pending_bytes".to_string(), GoValue::Int(snapshot.peak_pending_bytes));
    map.insert("rejected_requests".to_string(), GoValue::Uint(snapshot.rejected_requests));
    map.insert("request_limit".to_string(), GoValue::Int(snapshot.request_limit));
    map.insert("byte_limit".to_string(), GoValue::Int(snapshot.byte_limit));
    GoValue::Object(map)
}
