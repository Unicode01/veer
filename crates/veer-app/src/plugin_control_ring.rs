//! Port of internal/app/plugin_control_ring.go: eBPF ring buffer push
//! subscriptions (`ebpf.ringSubscribe` at registration, `ebpf.ringStats`).
//! Each subscription of an attached plugin has a reader that polls the ring
//! through the map controller (`ReadPluginRingBuffer`, 3c-10's) and a
//! delivery loop that hands each batch to the plugin's worker handler as a
//! `worker` event; batches over the queue or the plugin's 16 MiB pending
//! budget are dropped and counted, read errors back off 100 ms..5 s.
//!
//! Go ran the reader and the delivery loop as goroutines; here each is an
//! OS thread (the reader blocks in the controller for up to the poll
//! timeout). Both hold the manager weakly. Stopping a subscription waits
//! for its reader at most the poll timeout plus a second, as Go did.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use anyhow::{anyhow, Result};
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::{self, GoSlice, GoValue};
use veer_gocompat::time::GoTime;

use crate::config::go_trim_space;
use crate::gosync::{Condvar, Mutex};
use crate::model::{LoadedPlugin, PluginRingBusState, PluginRingSubscription, PluginRingSubscriptionState};
use crate::plugin_control_health::bounded_plugin_control_health_error;
use crate::plugin_control_runtime::pending::{
    plugin_path_token, PluginEBPFRingReadController, PluginEBPFRingReadRequest, PluginEBPFRingReadResult, PluginRuntimeSnapshot,
};
use crate::plugin_control_runtime::{
    plugin_control_reserved_map_reason, throwf, valid_plugin_control_handler_name, HostResult, PluginControlEvent, PluginControlHost, PluginControlManager,
    PluginControlWorkerEvent,
};
use crate::plugin_control_events::PLUGIN_EVENT_DEFAULT_WORKER;
use crate::plugin_manifest::pending::{plugin_bpf_map_matches, plugin_control_has_permission};
use crate::plugin_native_manifest::plugin_handles_async_events;
use crate::procmgr::Latch;

pub const PLUGIN_RING_MAX_SUBSCRIPTIONS: i64 = 16;
pub const PLUGIN_RING_DEFAULT_QUEUE_SIZE: i64 = 16;
pub const PLUGIN_RING_MAX_QUEUE_SIZE: i64 = 64;
pub const PLUGIN_RING_DEFAULT_BATCH_RECORDS: i64 = 64;
pub const PLUGIN_RING_MAX_BATCH_RECORDS: i64 = 128;
pub const PLUGIN_RING_DEFAULT_BATCH_BYTES: i64 = 64 << 10;
pub const PLUGIN_RING_MAX_BATCH_BYTES: i64 = 256 << 10;
pub const PLUGIN_RING_DEFAULT_POLL_TIMEOUT_MS: i64 = 500;
pub const PLUGIN_RING_MIN_POLL_TIMEOUT_MS: i64 = 10;
pub const PLUGIN_RING_MAX_POLL_TIMEOUT_MS: i64 = 1000;
pub const PLUGIN_RING_PLUGIN_PENDING_BYTE_LIMIT: i64 = 16 << 20;
pub const PLUGIN_RING_READ_RETRY_MIN: Duration = Duration::from_millis(100);
pub const PLUGIN_RING_READ_RETRY_MAX: Duration = Duration::from_secs(5);

/// Go `pluginRingBatch`.
#[derive(Debug, Clone, Default)]
pub struct PluginRingBatch {
    pub payload: Vec<u8>,
    pub records: usize,
}

#[derive(Default)]
struct RingLast {
    read_at: String,
    delivery: String,
    error: String,
}

/// Go `pluginRingSubscriptionRuntime`.
pub struct PluginRingSubscriptionRuntime {
    pub key: String,
    pub plugin_id: String,
    pub spec: PluginRingSubscription,
    capacity: usize,
    queue: Mutex<VecDeque<PluginRingBatch>>,
    cond: Condvar,
    stop: Arc<Latch>,
    reader_done: Latch,
    delivery_done: Latch,
    stopped: AtomicBool,
    pub pending_bytes: AtomicI64,
    pub peak_bytes: AtomicI64,
    pub read_calls: AtomicU64,
    pub read_records: AtomicU64,
    pub read_bytes: AtomicU64,
    pub read_dropped: AtomicU64,
    pub enqueued: AtomicU64,
    pub delivered: AtomicU64,
    pub dropped: AtomicU64,
    pub drop_records: AtomicU64,
    pub read_errors: AtomicU64,
    pub handler_errs: AtomicU64,
    last: Mutex<RingLast>,
}

impl PluginRingSubscriptionRuntime {
    fn new(key: String, plugin_id: &str, spec: PluginRingSubscription) -> Arc<PluginRingSubscriptionRuntime> {
        let capacity = spec.queue_size.max(0) as usize;
        Arc::new(PluginRingSubscriptionRuntime {
            key,
            plugin_id: plugin_id.to_string(),
            spec,
            capacity,
            queue: Mutex::new(VecDeque::new()),
            cond: Condvar::new(),
            stop: Arc::new(Latch::new()),
            reader_done: Latch::new(),
            delivery_done: Latch::new(),
            stopped: AtomicBool::new(false),
            pending_bytes: AtomicI64::new(0),
            peak_bytes: AtomicI64::new(0),
            read_calls: AtomicU64::new(0),
            read_records: AtomicU64::new(0),
            read_bytes: AtomicU64::new(0),
            read_dropped: AtomicU64::new(0),
            enqueued: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            drop_records: AtomicU64::new(0),
            read_errors: AtomicU64::new(0),
            handler_errs: AtomicU64::new(0),
            last: Mutex::new(RingLast::default()),
        })
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Go `stopRuntime`: idempotent.
    pub fn stop_runtime(&self) {
        if !self.stopped.swap(true, Ordering::SeqCst) {
            self.stop.close();
            let _guard = self.queue.lock();
            self.cond.notify_all();
        }
    }

    /// Go `noteRingRead`. The time goes first, and the snapshot reads it
    /// last, so what is counted always has one.
    fn note_ring_read(&self, result: &PluginEBPFRingReadResult) {
        {
            let mut last = self.last.lock();
            last.read_at = GoTime::now().utc().format_rfc3339_nano();
            last.error.clear();
        }
        self.read_records.fetch_add(result.records.len() as u64, Ordering::SeqCst);
        self.read_bytes.fetch_add(result.bytes.max(0) as u64, Ordering::SeqCst);
        self.read_dropped.fetch_add(result.dropped_records, Ordering::SeqCst);
    }

    /// Go `noteRingDelivery`, in the order of [`Self::note_ring_read`].
    fn note_ring_delivery(&self) {
        {
            let mut last = self.last.lock();
            last.delivery = GoTime::now().utc().format_rfc3339_nano();
            last.error.clear();
        }
        self.delivered.fetch_add(1, Ordering::SeqCst);
    }

    /// Go `noteRingError`.
    fn note_ring_error(&self, err: &anyhow::Error) {
        self.last.lock().error = bounded_plugin_control_health_error(&format!("{err:#}"));
    }
}

/// The ring part of the manager: Go `ringMu`, `ringSubscriptions` and
/// `ringPendingBytes`.
#[derive(Default)]
pub struct PluginRingBus {
    pub state: Mutex<PluginRingBusInner>,
}

#[derive(Default)]
pub struct PluginRingBusInner {
    pub subscriptions: HashMap<String, Arc<PluginRingSubscriptionRuntime>>,
    pub pending_bytes: HashMap<String, i64>,
}

impl Drop for PluginRingBus {
    fn drop(&mut self) {
        for sub in self.state.get_mut().subscriptions.values() {
            sub.stop_runtime();
        }
    }
}

fn struct_value<T: json::Marshal + Send + Sync + 'static>(value: T) -> Value {
    hv::to_value(GoValue::dynamic(value))
}

impl PluginControlHost {
    /// Go `ebpfRingSubscribe`.
    pub fn ebpf_ring_subscribe(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_registration_permission("ebpf.load", "ebpf.ringSubscribe")?;
        let plugin = self.plugin();
        if !plugin_control_has_permission(&plugin, "ebpf.map_read") {
            throwf!("ebpf.ringSubscribe requires ebpf.map_read permission");
        }
        if !plugin_handles_async_events(&plugin) {
            throwf!("ebpf.ringSubscribe requires worker permission");
        }
        let arg = call.argument(0);
        if call.arguments.len() != 1 || arg.is_undefined() || arg.is_null() {
            throwf!("ebpf.ringSubscribe: spec is required");
        }
        let mut spec = PluginRingSubscription::default();
        self.export_json_value(&arg, &mut spec, "ebpf.ringSubscribe")?;
        if let Err(err) = normalize_plugin_ring_subscription(&mut spec) {
            throwf!("ebpf.ringSubscribe: {err:#}");
        }
        self.require_plugin_object_id(&spec.object, "ebpf.ringSubscribe")?;
        self.require_plugin_map(&spec.map, "ebpf.ringSubscribe")?;
        let mut st = self.state.lock();
        if st.surface.ring_subscriptions.len() as i64 >= PLUGIN_RING_MAX_SUBSCRIPTIONS {
            throwf!("ebpf.ringSubscribe: subscription limit reached: {PLUGIN_RING_MAX_SUBSCRIPTIONS}");
        }
        for current in st.surface.ring_subscriptions.iter() {
            if current.id == spec.id {
                throwf!("ebpf.ringSubscribe: duplicate subscription {}", veer_gocompat::fmt::quote(&spec.id));
            }
            if current.object == spec.object && current.map == spec.map {
                throwf!("ebpf.ringSubscribe: map {}:{} already has a consumer", spec.object, spec.map);
            }
        }
        st.surface.ring_subscriptions.push(spec);
        Ok(Value::Undefined)
    }

    /// Go `ebpfRingStats`.
    pub fn ebpf_ring_stats(&self, _call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("ebpf.map_read")?;
        match self.runtime() {
            None => Ok(struct_value(PluginRingBusState { pending_byte_limit: PLUGIN_RING_PLUGIN_PENDING_BYTE_LIMIT, ..Default::default() })),
            Some(rt) => Ok(struct_value(rt.plugin_ring_bus_snapshot(self.plugin().id()))),
        }
    }
}

/// Go `normalizePluginRingSubscription`.
pub fn normalize_plugin_ring_subscription(spec: &mut PluginRingSubscription) -> Result<()> {
    spec.id = plugin_path_token(&spec.id).map_err(|err| anyhow!("id: {err:#}"))?;
    spec.object = plugin_path_token(&spec.object).map_err(|err| anyhow!("object: {err:#}"))?;
    spec.map = go_trim_space(&spec.map).to_string();
    if !plugin_bpf_map_matches(&spec.map) {
        return Err(anyhow!("map is invalid"));
    }
    if let Some(reason) = plugin_control_reserved_map_reason(&spec.map) {
        return Err(anyhow!("map {} is reserved for {reason}", spec.map));
    }
    // As with event subscriptions, no worker means the default one; native
    // plugins have no workers and leave it out.
    if go_trim_space(&spec.worker).is_empty() {
        spec.worker = PLUGIN_EVENT_DEFAULT_WORKER.to_string();
    }
    spec.worker = plugin_path_token(&spec.worker).map_err(|err| anyhow!("worker: {err:#}"))?;
    spec.handler = go_trim_space(&spec.handler).to_string();
    if !valid_plugin_control_handler_name(&spec.handler) {
        return Err(anyhow!("handler contains invalid characters"));
    }
    if spec.queue_size == 0 {
        spec.queue_size = PLUGIN_RING_DEFAULT_QUEUE_SIZE;
    }
    if spec.queue_size < 1 || spec.queue_size > PLUGIN_RING_MAX_QUEUE_SIZE {
        return Err(anyhow!("queue_size must be between 1 and {PLUGIN_RING_MAX_QUEUE_SIZE}"));
    }
    if spec.max_records == 0 {
        spec.max_records = PLUGIN_RING_DEFAULT_BATCH_RECORDS;
    }
    if spec.max_records < 1 || spec.max_records > PLUGIN_RING_MAX_BATCH_RECORDS {
        return Err(anyhow!("max_records must be between 1 and {PLUGIN_RING_MAX_BATCH_RECORDS}"));
    }
    if spec.max_bytes == 0 {
        spec.max_bytes = PLUGIN_RING_DEFAULT_BATCH_BYTES;
    }
    if spec.max_bytes < 1 || spec.max_bytes > PLUGIN_RING_MAX_BATCH_BYTES {
        return Err(anyhow!("max_bytes must be between 1 and {PLUGIN_RING_MAX_BATCH_BYTES}"));
    }
    if spec.poll_timeout_ms == 0 {
        spec.poll_timeout_ms = PLUGIN_RING_DEFAULT_POLL_TIMEOUT_MS;
    }
    if spec.poll_timeout_ms < PLUGIN_RING_MIN_POLL_TIMEOUT_MS || spec.poll_timeout_ms > PLUGIN_RING_MAX_POLL_TIMEOUT_MS {
        return Err(anyhow!("poll_timeout_ms must be between {PLUGIN_RING_MIN_POLL_TIMEOUT_MS} and {PLUGIN_RING_MAX_POLL_TIMEOUT_MS}"));
    }
    Ok(())
}

/// Go `validatePluginRingSubscriptions`: normalizes the plugin's
/// registered ring subscriptions in place.
pub fn validate_plugin_ring_subscriptions(plugin: &mut LoadedPlugin) -> Result<()> {
    if plugin.ring_subscriptions.is_empty() {
        return Ok(());
    }
    if !plugin_control_has_permission(plugin, "ebpf.load") || !plugin_control_has_permission(plugin, "ebpf.map_read") || !plugin_handles_async_events(plugin) {
        return Err(anyhow!("ring subscriptions require ebpf.load, ebpf.map_read, and worker permissions"));
    }
    if plugin.ring_subscriptions.len() as i64 > PLUGIN_RING_MAX_SUBSCRIPTIONS {
        return Err(anyhow!("ring subscription count exceeds {PLUGIN_RING_MAX_SUBSCRIPTIONS}"));
    }
    let object_ids: HashSet<String> = plugin.objects.iter().map(|object| object.id.clone()).collect();
    let mut ids: HashSet<String> = HashSet::new();
    let mut targets: HashSet<String> = HashSet::new();
    for index in 0..plugin.ring_subscriptions.len() {
        let mut spec = plugin.ring_subscriptions[index].clone();
        normalize_plugin_ring_subscription(&mut spec).map_err(|err| anyhow!("ring subscription {index}: {err:#}"))?;
        if !object_ids.contains(&spec.object) {
            return Err(anyhow!("ring subscription {} references unknown object {}", spec.id, spec.object));
        }
        if ids.contains(&spec.id) {
            return Err(anyhow!("duplicate ring subscription {}", veer_gocompat::fmt::quote(&spec.id)));
        }
        let target = format!("{}\x00{}", spec.object, spec.map);
        if targets.contains(&target) {
            return Err(anyhow!("ring map {}:{} has multiple consumers", spec.object, spec.map));
        }
        ids.insert(spec.id.clone());
        targets.insert(target);
        plugin.ring_subscriptions[index] = spec;
    }
    Ok(())
}

/// Go `pluginHasRingSubscription`.
pub fn plugin_has_ring_subscription(plugin: &LoadedPlugin, object_id: &str, map_name: &str) -> bool {
    plugin.ring_subscriptions.iter().any(|spec| spec.object == object_id && spec.map == map_name)
}

/// Go `pluginRingReadConflictError`: a pull read of a map that has a push
/// subscription would steal its records.
pub fn plugin_ring_read_conflict_error(plugin: &LoadedPlugin, object_id: &str, map_name: &str) -> Result<()> {
    if plugin_has_ring_subscription(plugin, object_id, map_name) {
        return Err(anyhow!("ring map has an active push subscription; use ebpf.ringStats instead of a second consumer"));
    }
    Ok(())
}

/// Go `reconcilePluginRingSubscriptions`: stops every reader, then starts
/// one per subscription of each plugin the snapshot shows attached without
/// error.
pub fn reconcile_plugin_ring_subscriptions(rt: &PluginControlManager, plugins: &BTreeMap<String, LoadedPlugin>, snapshot: &PluginRuntimeSnapshot) {
    stop_all_plugin_ring_subscriptions(rt);
    let Some(controller) = rt.controllers.ring_read.clone() else { return };
    let mut started: Vec<Arc<PluginRingSubscriptionRuntime>> = Vec::new();
    {
        let mut state = rt.ext.rings.state.lock();
        for (plugin_id, plugin) in plugins {
            let Some(runtime) = snapshot.state_for(plugin_id) else { continue };
            if !runtime.attached || !go_trim_space(&runtime.error).is_empty() {
                continue;
            }
            for spec in plugin.ring_subscriptions.iter() {
                let key = format!("{plugin_id}\x00{}", spec.id);
                let sub = PluginRingSubscriptionRuntime::new(key.clone(), plugin_id, spec.clone());
                state.subscriptions.insert(key, sub.clone());
                started.push(sub);
            }
        }
    }
    for sub in started {
        let reader = sub.clone();
        let reader_rt = rt.weak();
        let reader_controller = controller.clone();
        let name = format!("plugin-ring-{}", sub.plugin_id);
        if std::thread::Builder::new().name(name.clone()).spawn(move || run_plugin_ring_reader(reader_rt, reader_controller, reader)).is_err() {
            sub.reader_done.close();
        }
        let delivery = sub.clone();
        let delivery_rt = rt.weak();
        if std::thread::Builder::new().name(name).spawn(move || run_plugin_ring_delivery(delivery_rt, delivery)).is_err() {
            sub.delivery_done.close();
        }
    }
}

impl PluginControlManager {
    /// Go `ReconcilePluginRingSubscriptionsAfterDataplane`: points ring
    /// readers at the objects a dataplane reconcile just attached. A
    /// plugin_reconcile resource written from a control handler (hook
    /// bindings, say) reconciles only the dataplane: without this, a ring
    /// subscription of an object that attached there never started, and
    /// one whose object was reloaded kept reading the old ring. Handlers do
    /// not hold `mu` while they run, so this is safe to call from inside
    /// one.
    pub fn reconcile_plugin_ring_subscriptions_after_dataplane(&self, snapshot: &PluginRuntimeSnapshot) {
        let plugins = crate::plugin_control_runtime::clone_loaded_plugin_map(self.mu.lock().plugins.as_ref()).unwrap_or_default();
        reconcile_plugin_ring_subscriptions(self, &plugins, snapshot);
    }

    /// Go `enqueuePluginRingBatch`: reserves the batch's bytes in the
    /// plugin's pending budget and queues it; false when it does not fit.
    pub fn enqueue_plugin_ring_batch(&self, sub: &PluginRingSubscriptionRuntime, batch: PluginRingBatch) -> bool {
        let bytes = batch.payload.len() as i64;
        {
            let mut state = self.ext.rings.state.lock();
            let current = state.pending_bytes.get(&sub.plugin_id).copied().unwrap_or(0);
            let registered = state.subscriptions.get(&sub.key).is_some_and(|registered| std::ptr::eq(Arc::as_ptr(registered), sub));
            if sub.is_stopped() || !registered || bytes > PLUGIN_RING_PLUGIN_PENDING_BYTE_LIMIT - current {
                return false;
            }
            *state.pending_bytes.entry(sub.plugin_id.clone()).or_default() += bytes;
            let pending = sub.pending_bytes.fetch_add(bytes, Ordering::SeqCst) + bytes;
            sub.peak_bytes.fetch_max(pending, Ordering::SeqCst);
        }
        let mut queue = sub.queue.lock();
        if queue.len() < sub.capacity {
            queue.push_back(batch);
            drop(queue);
            sub.cond.notify_all();
            sub.enqueued.fetch_add(1, Ordering::SeqCst);
            return true;
        }
        drop(queue);
        self.release_plugin_ring_pending(sub, bytes);
        false
    }

    /// Go `releasePluginRingPending`.
    pub fn release_plugin_ring_pending(&self, sub: &PluginRingSubscriptionRuntime, bytes: i64) {
        if bytes <= 0 {
            return;
        }
        let mut state = self.ext.rings.state.lock();
        let current = state.pending_bytes.get(&sub.plugin_id).copied().unwrap_or(0);
        if bytes >= current {
            state.pending_bytes.remove(&sub.plugin_id);
        } else {
            state.pending_bytes.insert(sub.plugin_id.clone(), current - bytes);
        }
        sub.pending_bytes.fetch_sub(bytes, Ordering::SeqCst);
    }

    /// Go `stopPluginRingSubscriptions`.
    pub fn stop_plugin_ring_subscriptions(&self, plugin_id: &str) {
        let stopped: Vec<Arc<PluginRingSubscriptionRuntime>> = {
            let mut state = self.ext.rings.state.lock();
            let keys: Vec<String> = state.subscriptions.iter().filter(|(_, sub)| sub.plugin_id == plugin_id).map(|(key, _)| key.clone()).collect();
            keys.iter()
                .filter_map(|key| state.subscriptions.remove(key))
                .inspect(|sub| sub.stop_runtime())
                .collect()
        };
        wait_plugin_ring_readers(&stopped);
    }

    /// Go `pluginRingBusSnapshot`.
    pub fn plugin_ring_bus_snapshot(&self, plugin_id: &str) -> PluginRingBusState {
        let mut state = PluginRingBusState { pending_byte_limit: PLUGIN_RING_PLUGIN_PENDING_BYTE_LIMIT, ..Default::default() };
        let mut items: Vec<PluginRingSubscriptionState> = Vec::new();
        {
            let bus = self.ext.rings.state.lock();
            state.pending_bytes = bus.pending_bytes.get(plugin_id).copied().unwrap_or(0);
            for sub in bus.subscriptions.values() {
                if sub.plugin_id != plugin_id {
                    continue;
                }
                let mut item = PluginRingSubscriptionState {
                    plugin_ring_subscription_id: sub.spec.id.clone(),
                    plugin_ring_subscription__object: sub.spec.object.clone(),
                    plugin_ring_subscription__map: sub.spec.map.clone(),
                    plugin_ring_subscription__worker: sub.spec.worker.clone(),
                    plugin_ring_subscription__handler: sub.spec.handler.clone(),
                    plugin_ring_subscription__queue_size: sub.spec.queue_size,
                    plugin_ring_subscription__max_records: sub.spec.max_records,
                    plugin_ring_subscription__max_bytes: sub.spec.max_bytes,
                    plugin_ring_subscription__poll_timeout_ms: sub.spec.poll_timeout_ms,
                    pending: sub.queue.lock().len() as i64,
                    pending_bytes: sub.pending_bytes.load(Ordering::SeqCst),
                    peak_pending_bytes: sub.peak_bytes.load(Ordering::SeqCst),
                    read_calls: sub.read_calls.load(Ordering::SeqCst),
                    read_records: sub.read_records.load(Ordering::SeqCst),
                    read_bytes: sub.read_bytes.load(Ordering::SeqCst),
                    read_dropped_records: sub.read_dropped.load(Ordering::SeqCst),
                    enqueued_batches: sub.enqueued.load(Ordering::SeqCst),
                    delivered_batches: sub.delivered.load(Ordering::SeqCst),
                    dropped_batches: sub.dropped.load(Ordering::SeqCst),
                    dropped_records: sub.drop_records.load(Ordering::SeqCst),
                    read_errors: sub.read_errors.load(Ordering::SeqCst),
                    handler_errors: sub.handler_errs.load(Ordering::SeqCst),
                    ..Default::default()
                };
                {
                    let last = sub.last.lock();
                    item.last_read_at = last.read_at.clone();
                    item.last_delivery_at = last.delivery.clone();
                    item.last_error = last.error.clone();
                }
                state.subscription_count += 1;
                state.pending += item.pending;
                state.read_records += item.read_records;
                state.read_bytes += item.read_bytes;
                state.read_dropped_records += item.read_dropped_records;
                state.enqueued_batches += item.enqueued_batches;
                state.delivered_batches += item.delivered_batches;
                state.dropped_batches += item.dropped_batches;
                state.dropped_records += item.dropped_records;
                state.read_errors += item.read_errors;
                state.handler_errors += item.handler_errors;
                items.push(item);
            }
        }
        items.sort_by(|left, right| left.plugin_ring_subscription_id.cmp(&right.plugin_ring_subscription_id));
        if !items.is_empty() {
            state.subscriptions = GoSlice::from_vec(items);
        }
        state
    }
}

/// Go `stopAllPluginRingSubscriptions`.
pub fn stop_all_plugin_ring_subscriptions(rt: &PluginControlManager) {
    let stopped: Vec<Arc<PluginRingSubscriptionRuntime>> = {
        let mut state = rt.ext.rings.state.lock();
        state.subscriptions.drain().map(|(_, sub)| sub).inspect(|sub| sub.stop_runtime()).collect()
    };
    wait_plugin_ring_readers(&stopped);
}

/// Go `waitPluginRingReaders`: each reader gets its poll timeout plus a
/// second to finish its read.
fn wait_plugin_ring_readers(subscriptions: &[Arc<PluginRingSubscriptionRuntime>]) {
    for sub in subscriptions {
        sub.reader_done.wait_blocking_timeout(Duration::from_millis(sub.spec.poll_timeout_ms.max(0) as u64) + Duration::from_secs(1));
    }
}

/// Go `runPluginRingReader`: reads the ring and queues each non-empty
/// read as a batch; read errors back off 100 ms doubling to 5 s. A read
/// waits until records come or the subscription stops: an idle ring
/// costs no wakeups.
pub fn run_plugin_ring_reader(rt: Weak<PluginControlManager>, controller: Arc<dyn PluginEBPFRingReadController>, sub: Arc<PluginRingSubscriptionRuntime>) {
    let mut retry = PLUGIN_RING_READ_RETRY_MIN;
    while !sub.is_stopped() {
        let request = PluginEBPFRingReadRequest {
            max_records: sub.spec.max_records,
            max_bytes: sub.spec.max_bytes,
            timeout_ms: sub.spec.poll_timeout_ms,
            wake: Some(sub.stop.clone()),
        };
        let result = controller.read_plugin_ring_buffer(&sub.plugin_id, &sub.spec.object, &sub.spec.map, &request);
        if sub.is_stopped() {
            break;
        }
        sub.read_calls.fetch_add(1, Ordering::SeqCst);
        let result = match result {
            Ok(result) => result,
            Err(err) => {
                sub.read_errors.fetch_add(1, Ordering::SeqCst);
                sub.note_ring_error(&err);
                if sub.stop.wait_blocking_timeout(retry) {
                    break;
                }
                retry = if retry < PLUGIN_RING_READ_RETRY_MAX / 2 { retry * 2 } else { PLUGIN_RING_READ_RETRY_MAX };
                continue;
            }
        };
        retry = PLUGIN_RING_READ_RETRY_MIN;
        sub.note_ring_read(&result);
        if result.records.is_empty() {
            continue;
        }
        let payload = match plugin_ring_batch_payload(&sub.spec, &result) {
            Ok(payload) => payload,
            Err(err) => {
                sub.read_errors.fetch_add(1, Ordering::SeqCst);
                sub.note_ring_error(&err);
                continue;
            }
        };
        let batch = PluginRingBatch { payload, records: result.records.len() };
        let records = batch.records as u64;
        let queued = match rt.upgrade() {
            Some(rt) => rt.enqueue_plugin_ring_batch(&sub, batch),
            None => break,
        };
        if !queued {
            sub.dropped.fetch_add(1, Ordering::SeqCst);
            sub.drop_records.fetch_add(records, Ordering::SeqCst);
        }
    }
    sub.reader_done.close();
}

/// Go `runPluginRingDelivery`: hands each queued batch to the plugin's
/// worker handler; after a stop it waits for the reader and releases what
/// is still queued.
pub fn run_plugin_ring_delivery(rt: Weak<PluginControlManager>, sub: Arc<PluginRingSubscriptionRuntime>) {
    loop {
        let batch = {
            let mut queue = sub.queue.lock();
            loop {
                if let Some(batch) = queue.pop_front() {
                    break Some(batch);
                }
                if sub.is_stopped() {
                    break None;
                }
                queue = sub.cond.wait(queue);
            }
        };
        let Some(batch) = batch else { break };
        let Some(rt) = rt.upgrade() else { break };
        rt.release_plugin_ring_pending(&sub, batch.payload.len() as i64);
        if sub.is_stopped() {
            continue;
        }
        let plugin = rt.plugin_by_id(&sub.plugin_id);
        if plugin.id().is_empty() {
            sub.handler_errs.fetch_add(1, Ordering::SeqCst);
            sub.note_ring_error(&anyhow!("plugin is no longer active"));
            continue;
        }
        let result = rt.get_plugin_control_vm(&plugin, "worker", &sub.spec.worker).and_then(|vm| {
            vm.run(
                &plugin,
                PluginControlEvent {
                    payload: batch.payload.clone(),
                    worker: Some(PluginControlWorkerEvent { name: sub.spec.worker.clone(), handler: sub.spec.handler.clone() }),
                    ..PluginControlEvent::kind("worker")
                },
                false,
            )
        });
        match result {
            Err(err) => {
                sub.handler_errs.fetch_add(1, Ordering::SeqCst);
                sub.note_ring_error(&err);
            }
            Ok(_) => sub.note_ring_delivery(),
        }
    }
    // Stopped: wait for the reader, then release what is still queued.
    sub.reader_done.wait_blocking();
    let remaining: Vec<PluginRingBatch> = sub.queue.lock().drain(..).collect();
    if let Some(rt) = rt.upgrade() {
        for batch in remaining {
            rt.release_plugin_ring_pending(&sub, batch.payload.len() as i64);
        }
    }
    sub.delivery_done.close();
}

/// Go `pluginRingBatchPayload`: the batch as the handler's payload.
pub fn plugin_ring_batch_payload(spec: &PluginRingSubscription, result: &PluginEBPFRingReadResult) -> Result<Vec<u8>> {
    plugin_ring_batch_payload_at(spec, result, &GoTime::now().utc().format_rfc3339_nano())
}

/// [`plugin_ring_batch_payload`] with the read time given (fixtures).
pub fn plugin_ring_batch_payload_at(spec: &PluginRingSubscription, result: &PluginEBPFRingReadResult, read_at: &str) -> Result<Vec<u8>> {
    let records: Vec<GoValue> = result
        .records
        .iter()
        .map(|record| {
            GoValue::Object(BTreeMap::from([
                ("data".to_string(), GoValue::String(hex_encode(&record.raw_sample))),
                ("size".to_string(), GoValue::Int(record.raw_sample.len() as i64)),
                ("remaining".to_string(), GoValue::Int(record.remaining)),
            ]))
        })
        .collect();
    let payload = GoValue::Object(BTreeMap::from([
        ("subscription".to_string(), GoValue::String(spec.id.clone())),
        ("object".to_string(), GoValue::String(spec.object.clone())),
        ("map".to_string(), GoValue::String(spec.map.clone())),
        ("records".to_string(), GoValue::Array(records)),
        ("bytes".to_string(), GoValue::Int(result.bytes)),
        ("dropped_records".to_string(), GoValue::Uint(result.dropped_records)),
        ("remaining".to_string(), GoValue::Int(result.remaining)),
        ("limit_reached".to_string(), GoValue::Bool(result.limit_reached)),
        ("read_at".to_string(), GoValue::String(read_at.to_string())),
    ]));
    json::marshal(&payload).map_err(|err| anyhow!("{err}"))
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
