//! The per-plugin execution queue (Go `pluginControlVM`): one OS thread
//! with a bounded request queue, the request deadlines and the worker queue
//! budgets. See the parent module for the concurrency model.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once, Weak};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoValue;
use veer_gocompat::log;

use super::host::PluginControlHost;
use super::pending::{self, PluginControlUpgradeLease};
use super::{
    err_plugin_runtime_target_not_loaded, PluginControlEvent, PluginControlManager, PluginControlWorkerQueueUsage,
    PLUGIN_CONTROL_EXECUTION_LOCK_TIMEOUT, PLUGIN_CONTROL_QUEUE_SIZE, PLUGIN_CONTROL_WORKER_MAX_PENDING, PLUGIN_CONTROL_WORKER_MAX_PENDING_BYTES,
    PLUGIN_CONTROL_WORKER_QUEUE_SIZE,
};
use crate::gosync::{Condvar, Mutex};
use crate::model::{LoadedPlugin, PluginRuntimeSurface};
use crate::plugin_control_script::PluginControlScript;

/// Go `pluginControlWorkerKey`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PluginControlWorkerKey {
    pub plugin_id: String,
    pub name: String,
}

/// Go `pluginControlResult`.
#[derive(Default)]
pub struct PluginControlResult {
    pub surface: PluginRuntimeSurface,
    pub value: GoValue,
    pub err: Option<anyhow::Error>,
    pub handled: bool,
}

impl std::fmt::Debug for PluginControlResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginControlResult")
            .field("value", &self.value)
            .field("err", &self.err.as_ref().map(|err| format!("{err:#}")))
            .field("handled", &self.handled)
            .finish()
    }
}

impl PluginControlResult {
    pub fn with_err(err: anyhow::Error) -> PluginControlResult {
        PluginControlResult { err: Some(err), ..Default::default() }
    }

    /// Go's `return result, result.err`.
    pub fn into_result(mut self) -> Result<PluginControlResult> {
        match self.err.take() {
            Some(err) => Err(err),
            None => Ok(self),
        }
    }
}

/// Go `pluginControlRequestState`.
#[derive(Debug)]
pub struct PluginControlRequestState {
    pub deadline: Instant,
    canceled: AtomicBool,
}

/// Go `newPluginControlRequestState`.
pub fn new_plugin_control_request_state(timeout: Duration) -> Arc<PluginControlRequestState> {
    Arc::new(PluginControlRequestState { deadline: Instant::now() + timeout, canceled: AtomicBool::new(false) })
}

impl PluginControlRequestState {
    /// Go `cancel` (idempotent).
    pub fn cancel(&self) {
        self.canceled.store(true, Ordering::SeqCst);
    }

    pub fn is_canceled(&self) -> bool {
        self.canceled.load(Ordering::SeqCst)
    }

    /// Go `executionError`.
    pub fn execution_error(&self) -> Option<anyhow::Error> {
        if self.is_canceled() {
            return Some(anyhow!("request canceled"));
        }
        if Instant::now() >= self.deadline {
            return Some(anyhow!("request deadline exceeded"));
        }
        None
    }
}

/// A reply channel of capacity one (Go `chan pluginControlResult`).
#[derive(Default)]
pub struct ReplySlot {
    value: Mutex<Option<PluginControlResult>>,
    cond: Condvar,
}

impl ReplySlot {
    fn put(&self, result: PluginControlResult) {
        *self.value.lock() = Some(result);
        self.cond.notify_all();
    }

    /// Takes the reply, waiting until `deadline`; None when it timed out or
    /// the VM finished first.
    pub fn wait(&self, deadline: Instant, done: &Latch) -> Result<PluginControlResult, ReplyWait> {
        let mut guard = self.value.lock();
        loop {
            if let Some(result) = guard.take() {
                return Ok(result);
            }
            if done.is_set() {
                return Err(ReplyWait::Done);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(ReplyWait::Timeout);
            }
            // The VM's done latch has its own condition variable; poll it.
            let step = (deadline - now).min(Duration::from_millis(20));
            guard = self.cond.wait_timeout(guard, step).0;
        }
    }

    /// Takes the reply when there is one (tests).
    pub fn try_take(&self) -> Option<PluginControlResult> {
        self.value.lock().take()
    }
}

/// Why waiting for a reply ended without one.
#[derive(Debug, PartialEq, Eq)]
pub enum ReplyWait {
    Done,
    Timeout,
}

/// A latch (Go's closed channel): set once, waited on by many.
#[derive(Default)]
pub struct Latch {
    set: Mutex<bool>,
    cond: Condvar,
    /// Callbacks for waiters that block on something else (see `on_set`).
    wakers: Mutex<Vec<Weak<dyn Fn() + Send + Sync>>>,
}

impl Latch {
    pub fn set(&self) {
        *self.set.lock() = true;
        self.cond.notify_all();
        self.wake_all();
    }

    /// Calls `wake` once the latch is set, or dropped, for as long as the
    /// caller keeps `wake`; at once when it already is set.
    pub fn on_set(&self, wake: &Arc<dyn Fn() + Send + Sync>) {
        {
            let mut wakers = self.wakers.lock();
            // `set` stores the flag before it takes the callbacks: either
            // it finds this one or this call sees the flag.
            if !*self.set.lock() {
                wakers.retain(|waker| waker.strong_count() > 0);
                wakers.push(Arc::downgrade(wake));
                return;
            }
        }
        wake();
    }

    fn wake_all(&self) {
        let wakers = std::mem::take(&mut *self.wakers.lock());
        for wake in wakers.iter().filter_map(Weak::upgrade) {
            wake();
        }
    }

    pub fn is_set(&self) -> bool {
        *self.set.lock()
    }

    /// Waits until set or `timeout`; whether it was set.
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut guard = self.set.lock();
        while !*guard {
            let (next, timed_out) = self.cond.wait_until(guard, deadline);
            guard = next;
            if timed_out && !*guard {
                return false;
            }
        }
        true
    }
}

impl Drop for Latch {
    /// A latch that goes away is never set: its waiters look again.
    fn drop(&mut self) {
        self.wake_all();
    }
}

/// Go `pluginControlRequest`.
pub struct PluginControlRequest {
    pub plugin: LoadedPlugin,
    pub event: PluginControlEvent,
    pub optional_handler: bool,
    pub reply: Option<Arc<ReplySlot>>,
    pub state: Option<Arc<PluginControlRequestState>>,
    pub reservation: Option<Arc<PluginControlWorkerQueueReservation>>,
    pub upgrade_lease: Option<Arc<PluginControlUpgradeLease>>,
}

/// Go `pluginControlWorkerQueueReservation`.
#[derive(Debug)]
pub struct PluginControlWorkerQueueReservation {
    runtime: Weak<PluginControlManager>,
    plugin_id: String,
    pub bytes: i64,
    once: Once,
}

impl PluginControlWorkerQueueReservation {
    /// Go `release` (once).
    pub fn release(&self) {
        self.once.call_once(|| {
            if let Some(runtime) = self.runtime.upgrade() {
                runtime.release_plugin_control_worker_queue(&self.plugin_id, self.bytes);
            }
        });
    }
}

fn ptr_key<T>(value: &Arc<T>) -> usize {
    Arc::as_ptr(value) as *const () as usize
}

/// What Go's `currentMu` guarded.
#[derive(Default)]
pub struct VmCurrent {
    /// The running control script of a test plugin (see
    /// `plugin_control_script`); production plugins are native.
    pub script: Option<Arc<dyn PluginControlScript>>,
    pub executing: bool,
    pub host_ever_started: bool,
    pub host_restart_count: u64,
    pub host_failure_count: i64,
    pub host_restart_after: Option<(Instant, veer_gocompat::time::GoTime)>,
    pub host_last_error: String,
}

/// What Go's `pendingMu` guarded.
struct VmPending {
    accepting: bool,
    pending: Option<HashMap<usize, (Arc<PluginControlWorkerQueueReservation>, Arc<PluginControlRequestState>)>>,
    upgrade_leases: Option<HashMap<usize, (Arc<PluginControlUpgradeLease>, Arc<PluginControlRequestState>)>>,
}

struct Queue {
    items: VecDeque<PluginControlRequest>,
    capacity: usize,
}

/// Go `pluginControlVM`.
pub struct PluginControlVM {
    pub rt: Weak<PluginControlManager>,
    pub plugin_id: String,
    pub key: String,
    pub mode: String,
    pub worker_name: String,
    plugin: Mutex<LoadedPlugin>,
    queue: Mutex<Queue>,
    queue_cond: Condvar,
    stop: Latch,
    pub done: Latch,
    stop_once: Once,
    thread: Mutex<Option<ThreadId>>,
    pub current: Mutex<VmCurrent>,
    pending: Mutex<VmPending>,
    /// The plugin's native instance and deferred events (3c-4); only the VM
    /// thread touches them.
    pub native: pending::PluginControlVmNative,
}

impl std::fmt::Debug for PluginControlVM {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginControlVM").field("plugin_id", &self.plugin_id).field("mode", &self.mode).field("worker", &self.worker_name).finish()
    }
}

impl PluginControlVM {
    /// Go `newPluginControlVM`.
    pub fn new(rt: &PluginControlManager, plugin_id: &str, key: &str, mode: &str, worker_name: &str) -> Arc<PluginControlVM> {
        let mut plugin = LoadedPlugin::default();
        plugin.plugin_manifest_id = plugin_id.to_string();
        Self::new_for_plugin(rt, &plugin, key, mode, worker_name)
    }

    /// Go `newPluginControlVMForPlugin`: starts the VM thread.
    pub fn new_for_plugin(rt: &PluginControlManager, plugin: &LoadedPlugin, key: &str, mode: &str, worker_name: &str) -> Arc<PluginControlVM> {
        let capacity = if mode == "worker" { PLUGIN_CONTROL_WORKER_QUEUE_SIZE } else { PLUGIN_CONTROL_QUEUE_SIZE };
        let vm = Arc::new(PluginControlVM {
            rt: rt.weak(),
            plugin_id: plugin.id().to_string(),
            key: key.to_string(),
            mode: mode.to_string(),
            worker_name: worker_name.to_string(),
            plugin: Mutex::new(plugin.clone()),
            queue: Mutex::new(Queue { items: VecDeque::new(), capacity }),
            queue_cond: Condvar::default(),
            stop: Latch::default(),
            done: Latch::default(),
            stop_once: Once::new(),
            thread: Mutex::new(None),
            current: Mutex::new(VmCurrent::default()),
            pending: Mutex::new(VmPending { accepting: true, pending: Some(HashMap::new()), upgrade_leases: Some(HashMap::new()) }),
            native: pending::PluginControlVmNative::default(),
        });
        let runner = vm.clone();
        let name = format!("plugin-vm-{}", vm.plugin_id);
        let spawned = std::thread::Builder::new().name(name).spawn(move || runner.run_loop());
        if let Err(err) = spawned {
            log::printf!("plugin control VM {} could not start: {}", vm.plugin_id, err);
            vm.done.set();
        }
        vm
    }

    /// The plugin the VM was registered with (Go `vm.plugin`).
    pub fn plugin(&self) -> LoadedPlugin {
        self.plugin.lock().clone()
    }

    pub fn set_plugin(&self, plugin: LoadedPlugin) {
        *self.plugin.lock() = plugin;
    }

    fn manager(&self) -> Option<Arc<PluginControlManager>> {
        self.rt.upgrade()
    }

    /// Whether the caller is this VM's own thread.
    pub fn on_vm_thread(&self) -> bool {
        *self.thread.lock() == Some(std::thread::current().id())
    }

    /// Go `run`: queues a request and waits for its result.
    pub fn run(&self, plugin: &LoadedPlugin, event: PluginControlEvent, optional_handler: bool) -> Result<PluginControlResult> {
        let state = new_plugin_control_request_state(PLUGIN_CONTROL_EXECUTION_LOCK_TIMEOUT);
        let upgrade_lease = match self.acquire_plugin_control_request_lease(&event, state.deadline) {
            Ok(lease) => lease,
            Err(err) => {
                state.cancel();
                return Err(err);
            }
        };
        let reservation = match self.reserve_worker_request(&event, &state) {
            Ok(reservation) => reservation,
            Err(err) => {
                state.cancel();
                pending::release_lease(upgrade_lease);
                return Err(err);
            }
        };
        if let Err(err) = self.track_plugin_control_upgrade_lease(upgrade_lease.as_ref(), &state) {
            state.cancel();
            self.release_worker_request(reservation.as_ref());
            pending::release_lease(upgrade_lease);
            return Err(err);
        }
        let reply = Arc::new(ReplySlot::default());
        let req = PluginControlRequest {
            plugin: plugin.clone(),
            event,
            optional_handler,
            reply: Some(reply.clone()),
            state: Some(state.clone()),
            reservation: reservation.clone(),
            upgrade_lease: upgrade_lease.clone(),
        };
        match self.send_request(req, Some(state.deadline)) {
            Ok(()) => {}
            Err(ReplyWait::Done) => {
                state.cancel();
                self.release_plugin_control_request(reservation.as_ref(), upgrade_lease.as_ref());
                return Err(err_plugin_runtime_target_not_loaded());
            }
            Err(ReplyWait::Timeout) => {
                state.cancel();
                self.release_plugin_control_request(reservation.as_ref(), upgrade_lease.as_ref());
                return Err(anyhow!("plugin control queue timed out for {}", self.plugin_id));
            }
        }
        match reply.wait(state.deadline, &self.done) {
            Ok(result) => result.into_result(),
            Err(ReplyWait::Done) => {
                state.cancel();
                self.release_plugin_control_request(reservation.as_ref(), upgrade_lease.as_ref());
                Err(err_plugin_runtime_target_not_loaded())
            }
            Err(ReplyWait::Timeout) => {
                state.cancel();
                Err(anyhow!("plugin control execution timed out for {}", self.plugin_id))
            }
        }
    }

    /// Go `dispatch`: queues a request without waiting for its result.
    pub fn dispatch(&self, plugin: &LoadedPlugin, event: PluginControlEvent, optional_handler: bool) -> Result<()> {
        let state = new_plugin_control_request_state(PLUGIN_CONTROL_EXECUTION_LOCK_TIMEOUT);
        let upgrade_lease = match self.acquire_plugin_control_request_lease(&event, state.deadline) {
            Ok(lease) => lease,
            Err(err) => {
                state.cancel();
                return Err(err);
            }
        };
        let reservation = match self.reserve_worker_request(&event, &state) {
            Ok(reservation) => reservation,
            Err(err) => {
                state.cancel();
                pending::release_lease(upgrade_lease);
                return Err(err);
            }
        };
        if let Err(err) = self.track_plugin_control_upgrade_lease(upgrade_lease.as_ref(), &state) {
            state.cancel();
            self.release_worker_request(reservation.as_ref());
            pending::release_lease(upgrade_lease);
            return Err(err);
        }
        let req = PluginControlRequest {
            plugin: plugin.clone(),
            event,
            optional_handler,
            reply: None,
            state: Some(state.clone()),
            reservation: reservation.clone(),
            upgrade_lease: upgrade_lease.clone(),
        };
        match self.send_request(req, Some(state.deadline)) {
            Ok(()) => Ok(()),
            Err(ReplyWait::Done) => {
                state.cancel();
                self.release_plugin_control_request(reservation.as_ref(), upgrade_lease.as_ref());
                Err(err_plugin_runtime_target_not_loaded())
            }
            Err(ReplyWait::Timeout) => {
                state.cancel();
                self.release_plugin_control_request(reservation.as_ref(), upgrade_lease.as_ref());
                Err(anyhow!("plugin worker queue timed out for {}/{}", self.plugin_id, self.worker_name))
            }
        }
    }

    /// Go `vm.requests <- req` with a deadline (None waits for room).
    pub fn send_request(&self, req: PluginControlRequest, deadline: Option<Instant>) -> Result<(), ReplyWait> {
        let mut queue = self.queue.lock();
        loop {
            if self.done.is_set() {
                return Err(ReplyWait::Done);
            }
            if queue.items.len() < queue.capacity {
                queue.items.push_back(req);
                self.queue_cond.notify_all();
                return Ok(());
            }
            match deadline {
                Some(deadline) => {
                    if Instant::now() >= deadline {
                        return Err(ReplyWait::Timeout);
                    }
                    let step = (deadline - Instant::now()).min(Duration::from_millis(20));
                    queue = self.queue_cond.wait_timeout(queue, step).0;
                }
                None => queue = self.queue_cond.wait_timeout(queue, Duration::from_millis(20)).0,
            }
        }
    }

    /// Go `len(vm.requests)` and `cap(vm.requests)`.
    pub fn queue_len_cap(&self) -> (usize, usize) {
        let queue = self.queue.lock();
        (queue.items.len(), queue.capacity)
    }

    fn recv_request(&self) -> Option<PluginControlRequest> {
        let mut queue = self.queue.lock();
        loop {
            if self.stop.is_set() {
                return None;
            }
            if let Some(req) = queue.items.pop_front() {
                self.queue_cond.notify_all();
                return Some(req);
            }
            // An idle VM sleeps until a request or stop_vm, which notifies
            // with the queue lock taken, so its wakeup cannot fall between
            // the stop check above and this wait.
            queue = self.queue_cond.wait(queue);
        }
    }

    /// Go `loop`.
    fn run_loop(self: Arc<Self>) {
        *self.thread.lock() = Some(std::thread::current().id());
        let mut host: Option<Arc<PluginControlHost>> = None;
        while !self.stopped() {
            let Some(req) = self.recv_request() else { break };
            if self.handle_request(&mut host, req) {
                break;
            }
        }
        pending::drop_native_instance(&self);
        self.set_script(None);
        drop(host);
        self.done.set();
        self.queue_cond.notify_all();
    }

    /// One request of Go's loop; whether the loop stops.
    fn handle_request(self: &Arc<Self>, host: &mut Option<Arc<PluginControlHost>>, req: PluginControlRequest) -> bool {
        struct Release<'a> {
            vm: &'a PluginControlVM,
            reservation: Option<Arc<PluginControlWorkerQueueReservation>>,
            lease: Option<Arc<PluginControlUpgradeLease>>,
        }
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.vm.release_plugin_control_request(self.reservation.as_ref(), self.lease.as_ref());
            }
        }
        let _release = Release { vm: self, reservation: req.reservation.clone(), lease: req.upgrade_lease.clone() };

        if self.stopped() {
            self.reply(&req, PluginControlResult::with_err(err_plugin_runtime_target_not_loaded()));
            return true;
        }
        if let Some(err) = req.state.as_ref().and_then(|state| state.execution_error()) {
            self.reply(
                &req,
                PluginControlResult::with_err(anyhow!(
                    "plugin control request for {} was discarded before execution: {:#}",
                    self.plugin_id,
                    err
                )),
            );
            return false;
        }
        let Some(rt) = self.manager() else {
            self.reply(&req, PluginControlResult::with_err(err_plugin_runtime_target_not_loaded()));
            return true;
        };
        let invocation = match rt.begin_plugin_control_invocation(&req.plugin, &req.event, veer_gocompat::time::GoTime::now()) {
            Ok(invocation) => invocation,
            Err(err) => {
                self.reply(&req, PluginControlResult::with_err(err));
                return false;
            }
        };
        let native = crate::plugin_native_manifest::plugin_uses_native_control(&req.plugin);
        if host.is_none() {
            let init = if native { pending::init_native(self, &rt, &req.plugin) } else { self.init_script(&rt, &req.plugin) };
            match init {
                Ok(created) => *host = Some(created),
                Err(err) => {
                    rt.finish_plugin_control_invocation(invocation, Some(&err), veer_gocompat::time::GoTime::now());
                    pending::append_plugin_log(&rt, pending::plugin_control_failure_log_entry(&req.plugin, &self.worker_name, &req.event, &err));
                    self.reply(&req, PluginControlResult::with_err(err));
                    return false;
                }
            }
        }
        let current_host = host.clone().expect("host initialised");
        current_host.set_plugin(req.plugin.clone());
        let result = if native {
            pending::run_native_with_timeout(self, &rt, &current_host, &req)
        } else {
            self.run_script_with_timeout(&rt, &current_host, &req)
        };
        if result.err.as_ref().is_some_and(pending::plugin_host_fatal_error) {
            pending::drop_native_instance(self);
            self.set_script(None);
            *host = None;
            pending::note_plugin_host_failure(self, result.err.as_ref());
        } else {
            pending::note_plugin_host_success(self);
        }
        rt.finish_plugin_control_invocation(invocation, result.err.as_ref(), veer_gocompat::time::GoTime::now());
        if let Some(err) = &result.err {
            pending::append_plugin_log(&rt, pending::plugin_control_failure_log_entry(&req.plugin, &self.worker_name, &req.event, err));
        }
        self.reply(&req, result);
        false
    }

    /// Go `reserveWorkerRequest`.
    fn reserve_worker_request(
        &self,
        event: &PluginControlEvent,
        state: &Arc<PluginControlRequestState>,
    ) -> Result<Option<Arc<PluginControlWorkerQueueReservation>>> {
        if event.worker.is_none() {
            return Ok(None);
        }
        let Some(rt) = self.manager() else { return Err(err_plugin_runtime_target_not_loaded()) };
        let mut payload_bytes = event.payload.len();
        if let Some(socket) = &event.socket_event {
            payload_bytes += socket.payload_len();
        }
        let reservation = rt.reserve_plugin_control_worker_queue(&self.plugin_id, payload_bytes as i64)?;
        let mut pending = self.pending.lock();
        if !pending.accepting {
            drop(pending);
            reservation.release();
            return Err(err_plugin_runtime_target_not_loaded());
        }
        pending.pending.get_or_insert_with(HashMap::new).insert(ptr_key(&reservation), (reservation.clone(), state.clone()));
        Ok(Some(reservation))
    }

    /// Go `releaseWorkerRequest`.
    fn release_worker_request(&self, reservation: Option<&Arc<PluginControlWorkerQueueReservation>>) {
        let Some(reservation) = reservation else { return };
        if let Some(pending) = self.pending.lock().pending.as_mut() {
            pending.remove(&ptr_key(reservation));
        }
        reservation.release();
    }

    /// Go `releasePluginControlRequest`.
    pub fn release_plugin_control_request(
        &self,
        reservation: Option<&Arc<PluginControlWorkerQueueReservation>>,
        lease: Option<&Arc<PluginControlUpgradeLease>>,
    ) {
        self.release_worker_request(reservation);
        let Some(lease) = lease else { return };
        if let Some(leases) = self.pending.lock().upgrade_leases.as_mut() {
            leases.remove(&ptr_key(lease));
        }
        lease.release();
    }

    /// Go `stopAcceptingWorkerRequests`.
    fn stop_accepting_worker_requests(&self) {
        let (pending, leases) = {
            let mut st = self.pending.lock();
            st.accepting = false;
            (st.pending.take(), st.upgrade_leases.take())
        };
        for (reservation, state) in pending.unwrap_or_default().into_values() {
            state.cancel();
            reservation.release();
        }
        for (lease, state) in leases.unwrap_or_default().into_values() {
            state.cancel();
            lease.release();
        }
    }

    /// Go `acquirePluginControlRequestLease`.
    fn acquire_plugin_control_request_lease(&self, event: &PluginControlEvent, deadline: Instant) -> Result<Option<Arc<PluginControlUpgradeLease>>> {
        if event.bypass_upgrade_gate {
            return Ok(None);
        }
        let Some(rt) = self.manager() else { return Err(err_plugin_runtime_target_not_loaded()) };
        rt.acquire_plugin_control_upgrade_lease(&self.plugin_id, Some(deadline), event.inherit_upgrade_gate)
    }

    /// Go `trackPluginControlUpgradeLease`.
    fn track_plugin_control_upgrade_lease(&self, lease: Option<&Arc<PluginControlUpgradeLease>>, state: &Arc<PluginControlRequestState>) -> Result<()> {
        let Some(lease) = lease else { return Ok(()) };
        let mut st = self.pending.lock();
        if !st.accepting {
            return Err(err_plugin_runtime_target_not_loaded());
        }
        st.upgrade_leases.get_or_insert_with(HashMap::new).insert(ptr_key(lease), (lease.clone(), state.clone()));
        Ok(())
    }

    /// Go `reply`.
    fn reply(&self, req: &PluginControlRequest, result: PluginControlResult) {
        if let Some(reply) = &req.reply {
            reply.put(result);
            return;
        }
        if let Some(err) = &result.err {
            if let Some(worker) = &req.event.worker {
                log::printf!("plugin worker {}/{} handler {} failed: {:#}", self.plugin_id, self.worker_name, worker.handler, err);
                return;
            }
            log::printf!("plugin control {} event {} failed: {:#}", self.plugin_id, req.event.kind, err);
        }
    }

    /// Go `stopVM`.
    pub fn stop_vm(&self) {
        self.stop_once.call_once(|| {
            self.stop_accepting_worker_requests();
            self.stop.set();
            drop(self.queue.lock());
            self.queue_cond.notify_all();
            self.interrupt_current_runtime("plugin control VM stopped");
            // The VM's own thread cannot wait for itself (a handler that
            // stops its own VM); it stops when the handler returns.
            if self.on_vm_thread() {
                return;
            }
            if !self.done.wait_timeout(PLUGIN_CONTROL_EXECUTION_LOCK_TIMEOUT) {
                log::printf!(
                    "plugin control VM {}/{} did not stop before timeout",
                    quote_to_ascii(&self.plugin_id),
                    quote_to_ascii(&self.worker_name)
                );
            }
        });
    }

    /// Go `stopped`.
    pub fn stopped(&self) -> bool {
        self.stop.is_set()
    }

    /// Calls `wake` when the VM stops or goes away (see `Latch::on_set`).
    pub fn on_stop(&self, wake: &Arc<dyn Fn() + Send + Sync>) {
        self.stop.on_set(wake);
    }

    /// Go `setExecuting`.
    pub fn set_executing(&self, executing: bool) {
        self.current.lock().executing = executing;
    }

    /// Go `isExecuting`.
    pub fn is_executing(&self) -> bool {
        self.current.lock().executing
    }

    /// Go `interruptIfRunning`.
    pub fn interrupt_if_running(&self, reason: &str) {
        let (script, executing) = {
            let current = self.current.lock();
            (current.script.clone(), current.executing)
        };
        if executing {
            if let Some(script) = script {
                script.interrupt(reason);
            }
        }
    }

    /// Go `interruptCurrentRuntime`.
    pub fn interrupt_current_runtime(&self, reason: &str) {
        let script = self.current.lock().script.clone();
        if let Some(script) = script {
            script.interrupt(reason);
        }
    }

    /// Go `workerQueuePending`.
    pub fn worker_queue_pending(&self) -> (usize, i64) {
        let st = self.pending.lock();
        let Some(pending) = st.pending.as_ref() else { return (0, 0) };
        let bytes = pending.values().map(|(reservation, _)| reservation.bytes).sum();
        (pending.len(), bytes)
    }
}

/// Go `strconv.QuoteToASCII`.
pub fn quote_to_ascii(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) < 0x80 => out.push(c),
            '\u{fffd}' => out.push_str("\\ufffd"),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push('"');
    out
}

impl PluginControlManager {
    /// Go `reservePluginControlWorkerQueue`.
    pub fn reserve_plugin_control_worker_queue(&self, plugin_id: &str, payload_bytes: i64) -> Result<Arc<PluginControlWorkerQueueReservation>> {
        let bytes = payload_bytes.max(0);
        let mut guard = self.queue_mu.lock();
        let usage = guard.get_or_insert_with(HashMap::new).entry(plugin_id.to_string()).or_insert_with(PluginControlWorkerQueueUsage::default);
        if usage.pending_requests >= PLUGIN_CONTROL_WORKER_MAX_PENDING {
            usage.rejected_requests += 1;
            return Err(anyhow!("plugin worker pending request limit reached: {PLUGIN_CONTROL_WORKER_MAX_PENDING}"));
        }
        if bytes > PLUGIN_CONTROL_WORKER_MAX_PENDING_BYTES - usage.pending_bytes {
            usage.rejected_requests += 1;
            return Err(anyhow!("plugin worker pending payload budget exceeded: {PLUGIN_CONTROL_WORKER_MAX_PENDING_BYTES} bytes"));
        }
        usage.pending_requests += 1;
        usage.pending_bytes += bytes;
        usage.peak_pending_requests = usage.peak_pending_requests.max(usage.pending_requests);
        usage.peak_pending_bytes = usage.peak_pending_bytes.max(usage.pending_bytes);
        Ok(Arc::new(PluginControlWorkerQueueReservation { runtime: self.weak(), plugin_id: plugin_id.to_string(), bytes, once: Once::new() }))
    }

    /// Go `releasePluginControlWorkerQueue`.
    pub fn release_plugin_control_worker_queue(&self, plugin_id: &str, bytes: i64) {
        let mut guard = self.queue_mu.lock();
        let Some(usage) = guard.as_mut().and_then(|usage| usage.get_mut(plugin_id)) else { return };
        if usage.pending_requests > 0 {
            usage.pending_requests -= 1;
        }
        if bytes >= usage.pending_bytes {
            usage.pending_bytes = 0;
        } else if bytes > 0 {
            usage.pending_bytes -= bytes;
        }
    }
}

/// Go `pluginControlVMKey`.
pub fn plugin_control_vm_key(plugin: &LoadedPlugin, mode: &str, worker_name: &str) -> Result<String> {
    let Some(control) = plugin.control() else { return Err(err_plugin_runtime_target_not_loaded()) };
    if plugin.control_main_path.is_empty() {
        return Err(err_plugin_runtime_target_not_loaded());
    }
    let sum = if control.resolved_sha256.is_empty() {
        crate::plugin_object::sha256_file(&plugin.control_main_path).map_err(|err| anyhow!("hash control.main: {err:#}"))?
    } else {
        control.resolved_sha256.clone()
    };
    let digest = if plugin.control_digest.is_empty() { pending::plugin_control_digest(control) } else { plugin.control_digest.clone() };
    let mut parts = vec![
        plugin.id().to_string(),
        mode.to_string(),
        worker_name.to_string(),
        sum,
        plugin.source_fingerprint.clone(),
        digest,
    ];
    // An instance registered before the kernel module was loaded runs the
    // eBPF objects for a host without it; a different feature set makes a
    // new instance, which takes over like an upgrade.
    if plugin.native_follows_host_features {
        parts.push(crate::plugin_native_manifest::plugin_changing_host_features_key());
    }
    Ok(parts.join("\x00"))
}
