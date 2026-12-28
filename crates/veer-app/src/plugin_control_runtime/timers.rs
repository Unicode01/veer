//! Plugin timers (Go's timer half of plugin_control_runtime.go): journaled
//! by a handler, applied after it, fired on their own thread like Go's
//! `time.AfterFunc`, and the worker list/stats views.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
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
    PLUGIN_CONTROL_TIMER_OPERATION_SET, PLUGIN_CONTROL_TIMER_RETRY_DELAY, PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_ERR, PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_OK,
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

/// How long until a timer whose thread could not start is tried again.
const TIMER_THREAD_RETRY_DELAY: Duration = Duration::from_secs(1);

type TimerCallback = Box<dyn FnOnce() + Send>;

/// Starts a thread of this name (a parameter for the tests).
type StartThread = fn(&'static str, TimerCallback) -> std::io::Result<()>;

fn start_thread(name: &'static str, run: TimerCallback) -> std::io::Result<()> {
    std::thread::Builder::new().name(name.to_string()).spawn(run).map(drop)
}

/// What a timer runs; taken when it runs or is stopped.
struct TimerEntry(Mutex<Option<TimerCallback>>);

/// Go `*time.Timer` from `time.AfterFunc`.
#[derive(Clone)]
pub struct TimerHandle(Arc<TimerEntry>);

impl TimerHandle {
    /// Go `Stop`: whether the call stopped a pending timer.
    pub fn stop(&self) -> bool {
        let callback = self.0 .0.lock().take();
        callback.is_some()
    }
}

struct TimerService {
    queue: Mutex<TimerQueue>,
    cond: Condvar,
    start_thread: StartThread,
}

#[derive(Default)]
struct TimerQueue {
    heap: BinaryHeap<(Reverse<Instant>, Reverse<u64>, TimerSlot)>,
    seq: u64,
    /// Whether the thread that waits for the timers runs.
    running: bool,
}

impl TimerQueue {
    fn push(&mut self, at: Instant, entry: Arc<TimerEntry>) {
        self.seq += 1;
        self.heap.push((Reverse(at), Reverse(self.seq), TimerSlot(entry)));
    }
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

impl TimerService {
    fn new(start_thread: StartThread) -> TimerService {
        TimerService { queue: Mutex::default(), cond: Condvar::default(), start_thread }
    }

    /// Starts the thread that waits for the timers, unless it runs. Without
    /// it no timer comes due.
    fn start(&'static self) -> std::io::Result<()> {
        let mut queue = self.queue.lock();
        if !queue.running {
            (self.start_thread)("plugin-timers", Box::new(move || self.run()))?;
            queue.running = true;
        }
        Ok(())
    }

    fn after_func(&self, delay: Duration, callback: impl FnOnce() + Send + 'static) -> TimerHandle {
        let entry = Arc::new(TimerEntry(Mutex::new(Some(Box::new(callback)))));
        self.queue.lock().push(Instant::now() + delay, entry.clone());
        self.cond.notify_all();
        TimerHandle(entry)
    }

    fn run(&self) {
        let mut refused = false;
        let mut queue = self.queue.lock();
        loop {
            let now = Instant::now();
            let next = queue.heap.peek().map(|(Reverse(at), _, _)| *at);
            match next {
                Some(at) if at <= now => {
                    let (_, _, TimerSlot(entry)) = queue.heap.pop().expect("peeked");
                    if entry.0.lock().is_none() {
                        continue;
                    }
                    // Go runs each AfterFunc callback on its own goroutine,
                    // which always starts. A thread may not: the entry keeps
                    // the callback until it runs, and comes due again.
                    let due = entry.clone();
                    let started = (self.start_thread)(
                        "plugin-timer",
                        Box::new(move || {
                            let callback = due.0.lock().take();
                            if let Some(callback) = callback {
                                callback();
                            }
                        }),
                    );
                    match started {
                        Ok(()) => refused = false,
                        Err(err) => {
                            if !refused {
                                log::printf!("plugin timer could not start its thread and is tried again: {}", err);
                            }
                            refused = true;
                            queue.push(now + TIMER_THREAD_RETRY_DELAY, entry);
                        }
                    }
                }
                Some(at) => queue = self.cond.wait_until(queue, at).0,
                None => queue = self.cond.wait_timeout(queue, Duration::from_secs(3600)).0,
            }
        }
    }
}

fn timer_service() -> &'static TimerService {
    static SERVICE: OnceLock<TimerService> = OnceLock::new();
    SERVICE.get_or_init(|| TimerService::new(start_thread))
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

/// The plugin of a timer that came due, None when the timer was cleared or set
/// anew meanwhile.
fn due_plugin_timer_locked<'a>(st: &'a mut PluginControlManagerState, key: &PluginControlTimerKey, generation: u64) -> Option<&'a LoadedPlugin> {
    if st.closed || st.timers.get(key).is_none_or(|state| state.generation != generation) {
        return None;
    }
    if !st.plugins.as_ref().is_some_and(|plugins| plugins.contains_key(&key.plugin_id)) {
        clear_plugin_timer_locked(st, key);
    }
    st.plugins.as_ref()?.get(&key.plugin_id)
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
        // A timer nothing waits for would look pending and never run. The
        // handler fails instead, and the next one that sets it tries again.
        if ops.iter().any(|op| op.op == PLUGIN_CONTROL_TIMER_OPERATION_SET) {
            timer_service().start().map_err(|err| anyhow!("plugin timers could not start: {err}"))?;
        }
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
        let after = spec.delay;
        let state = PluginControlTimerState { spec, timer: None, generation: st.timer_generation };
        self.arm_plugin_timer_locked(st, key, state, after);
    }

    /// Go `armPluginTimerLocked`.
    fn arm_plugin_timer_locked(&self, st: &mut PluginControlManagerState, key: PluginControlTimerKey, mut state: PluginControlTimerState, after: Duration) {
        state.spec.next_fire = GoTime::now().add(GoDuration::from_std(after));
        state.spec.next_fire_at = Some(Instant::now() + after);
        let generation = state.generation;
        let weak = self.weak();
        let fire_key = key.clone();
        state.timer = Some(timer_service().after_func(after, move || {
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

        if due_plugin_timer_locked(&mut self.mu.lock(), key, generation).is_none() {
            return;
        }
        // Go took the timer first: when the database could not answer, an
        // interval had ended and a one-shot timer was gone. The timers of a
        // disabled plugin go with the reconcile that follows the change, or
        // run on when it is enabled again before.
        if let Err(timer_err) = self.require_plugin_enabled_for_control(&key.plugin_id) {
            if !is_plugin_control_disabled_by_state(&timer_err) {
                log::printf!("plugin control timer {}/{} failed: {:#}", key.plugin_id, key.name, timer_err);
                self.record_timer_error(key, &timer_err);
            }
            self.rearm_plugin_timer(key, generation);
            return;
        }

        let (plugin, spec) = {
            let mut st = self.mu.lock();
            let Some(plugin) = due_plugin_timer_locked(&mut st, key, generation).cloned() else { return };
            let state = st.timers.get_mut(key).expect("checked");
            let spec = state.spec.clone();
            state.timer = None;
            if spec.kind == PLUGIN_CONTROL_TIMER_KIND_TIMEOUT {
                st.timers.remove(key);
            }
            (plugin, spec)
        };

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

        self.rearm_plugin_timer(key, generation);
    }

    /// Arms a timer that came due again, unless it was cleared or set anew
    /// meanwhile: an interval for its next period, a one-shot timer that did
    /// not run for a moment later.
    fn rearm_plugin_timer(&self, key: &PluginControlTimerKey, generation: u64) {
        let mut st = self.mu.lock();
        if due_plugin_timer_locked(&mut st, key, generation).is_none() {
            return;
        }
        let state = st.timers.remove(key).expect("checked");
        let after = if state.spec.kind == PLUGIN_CONTROL_TIMER_KIND_INTERVAL { state.spec.delay } else { PLUGIN_CONTROL_TIMER_RETRY_DELAY };
        self.arm_plugin_timer_locked(&mut st, key.clone(), state, after);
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
            // Not for a plugin that was disabled meanwhile: it would come after
            // its onDeactivate and set up again what that took down.
            if self.require_plugin_enabled_for_control(plugin.id()).is_err() {
                break;
            }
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

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc::{self, RecvTimeoutError};

    use super::*;

    const SOON: Duration = Duration::from_secs(10);

    fn service(start_thread: StartThread) -> &'static TimerService {
        Box::leak(Box::new(TimerService::new(start_thread)))
    }

    /// A timer whose thread could not start runs a moment later, once.
    #[test]
    fn a_timer_whose_thread_does_not_start_runs_later() {
        static STARTS: AtomicUsize = AtomicUsize::new(0);
        let service = service(|name, run| {
            if name == "plugin-timer" && STARTS.fetch_add(1, Ordering::SeqCst) < 2 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            start_thread(name, run)
        });
        service.start().unwrap();
        let (tx, rx) = mpsc::channel();
        let start = Instant::now();
        let timer = service.after_func(Duration::from_millis(10), move || tx.send(()).unwrap());
        rx.recv_timeout(SOON).expect("the timer was lost");
        assert!(start.elapsed() >= 2 * TIMER_THREAD_RETRY_DELAY, "ran after {:?}", start.elapsed());
        assert_eq!(rx.recv_timeout(SOON), Err(RecvTimeoutError::Disconnected), "the timer ran twice");
        assert_eq!(STARTS.load(Ordering::SeqCst), 3);
        assert!(!timer.stop(), "a timer that ran was stopped");
    }

    /// Stopped while it waits for its thread, it does not run any more.
    #[test]
    fn a_timer_that_waits_for_its_thread_can_be_stopped() {
        static REFUSED: AtomicBool = AtomicBool::new(false);
        static STOPPED: AtomicBool = AtomicBool::new(false);
        let service = service(|name, run| {
            if name == "plugin-timer" && !STOPPED.load(Ordering::SeqCst) {
                REFUSED.store(true, Ordering::SeqCst);
                return Err(io::ErrorKind::WouldBlock.into());
            }
            start_thread(name, run)
        });
        service.start().unwrap();
        let (tx, rx) = mpsc::channel();
        let (other_tx, other_rx) = mpsc::channel();
        let timer = service.after_func(Duration::from_millis(10), move || tx.send(()).unwrap());
        while !REFUSED.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(timer.stop());
        assert!(!timer.stop());
        STOPPED.store(true, Ordering::SeqCst);
        // Due after the retry of the first one.
        service.after_func(TIMER_THREAD_RETRY_DELAY + Duration::from_millis(50), move || other_tx.send(()).unwrap());
        other_rx.recv_timeout(SOON).expect("the other timer was lost");
        assert_eq!(rx.recv_timeout(SOON), Err(RecvTimeoutError::Disconnected), "a stopped timer ran");
    }

    /// The thread that waits for the timers did not start: that is an error,
    /// and the next call tries again. There is only one.
    #[test]
    fn the_thread_that_waits_is_tried_again() {
        static STARTS: AtomicUsize = AtomicUsize::new(0);
        let service = service(|name, run| {
            if name == "plugin-timers" && STARTS.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            start_thread(name, run)
        });
        assert_eq!(service.start().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        service.start().unwrap();
        service.start().unwrap();
        assert_eq!(STARTS.load(Ordering::SeqCst), 2);
        let (tx, rx) = mpsc::channel();
        service.after_func(Duration::from_millis(10), move || tx.send(()).unwrap());
        rx.recv_timeout(SOON).expect("the timer was lost");
    }
}
