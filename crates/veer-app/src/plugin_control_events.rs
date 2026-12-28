//! Port of internal/app/plugin_control_events.go: the plugin event bus
//! (topics, subscriptions, volatile and durable delivery, dead letters,
//! retries and their schedule, `plugin.lifecycle`, `resource.changed` and
//! the `net.*` publishers of the process manager).
//!
//! # Concurrency
//!
//! Go ran one goroutine per subscription that selected on the stop
//! channel, the durable wake channel, the durable retry timer and the
//! event channel. Here each subscription has one OS thread
//! ([`run_plugin_event_subscription`]) waiting on a condition variable over
//! the bounded queue (capacity `queue_size`), a wake flag (Go's buffered(1)
//! wake channel) and the retry deadline. Publishers never block: a full
//! queue drops (volatile) or defers to the store (durable), as in Go; only
//! `resource.changed` keeps the last change of every record beyond it
//! ([`PluginControlEventSubscriptionRuntime::try_send`]). A
//! delivery runs the handler through the plugin's VM and waits for it on
//! the subscription's thread, never on the publisher's, so a handler that
//! publishes does not wait for itself. The thread holds the manager weakly
//! and exits when the subscription stops or the manager is gone.
//!
//! Locks: the bus lock (Go `eventMu`) is held while a publication is
//! matched and queued, including the durable store write, as in Go; the
//! manager's `mu` is never held with it.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::{self, GoSlice, GoValue};
use veer_gocompat::log;
use veer_gocompat::time::GoTime;
use veer_store::{self as store, Db};

use crate::config::go_trim_space;
use crate::gosync::{Condvar, Mutex};
use crate::model::{
    LoadedPlugin, PluginControlEventPublishResult, PluginEventBusState, PluginEventSubscription, PluginEventSubscriptionState, PluginResource,
};
use crate::plugin_action_schema::validate_plugin_schema_version_change;
use crate::plugin_control::{
    plugin_control_has_any_net_access, plugin_control_has_event_access, plugin_control_has_net_access, plugin_control_has_resource_access,
};
use crate::plugin_control_runtime::pending::{new_plugin_package_id, plugin_path_token};
use crate::plugin_control_runtime::{
    is_plugin_control_disabled_by_state, plugin_control_decode_json, throwf, valid_plugin_control_handler_name, HostResult, PluginControlEvent,
    PluginControlHost, PluginControlManager, PluginControlWorkerEvent,
};
use crate::plugin_manifest::pending::{plugin_control_has_permission, plugin_id_matches, reserved_builtin_plugin_id};
use crate::plugin_native_manifest::{plugin_handles_async_events, plugin_uses_native_control};
use crate::plugin_schema::{normalize_plugin_schema, validate_plugin_schema, PLUGIN_SCHEMA_MAX_VERSION};
use crate::procmgr::ProcessManager;

pub const PLUGIN_EVENT_DEFAULT_QUEUE_SIZE: i64 = 64;
pub const PLUGIN_EVENT_MAX_QUEUE_SIZE: i64 = 256;
pub const PLUGIN_EVENT_MAX_SUBSCRIPTIONS: i64 = 64;
pub const PLUGIN_EVENT_MAX_ACCESS_ENTRIES: usize = 64;
pub const PLUGIN_EVENT_MAX_ACCESS_TOPICS: usize = 256;
pub const PLUGIN_EVENT_MAX_PAYLOAD_BYTES: i64 = 64 << 10;
pub const PLUGIN_EVENT_DEFAULT_WORKER: &str = "events";
pub const PLUGIN_EVENT_DEFAULT_HANDLER: &str = "onEvent";
pub const PLUGIN_EVENT_MATCH_EXACT: &str = "exact";
pub const PLUGIN_EVENT_MATCH_PREFIX: &str = "prefix";
pub const PLUGIN_EVENT_DELIVERY_VOLATILE: &str = "volatile";
pub const PLUGIN_EVENT_DELIVERY_DURABLE: &str = "durable";
pub const PLUGIN_EVENT_DURABLE_MAX_ATTEMPTS: i64 = 16;
pub const PLUGIN_EVENT_DURABLE_DEFAULT_TRIES: i64 = 8;
pub const PLUGIN_EVENT_DURABLE_MIN_RETRY_MS: i64 = 100;
pub const PLUGIN_EVENT_DURABLE_MAX_RETRY_MS: i64 = 60_000;
pub const PLUGIN_EVENT_DURABLE_DEFAULT_RETRY: i64 = 500;
pub const PLUGIN_EVENT_DURABLE_POLL_INTERVAL: Duration = Duration::from_millis(250);
pub const PLUGIN_EVENT_DURABLE_RECOVERY_INTERVAL: Duration = Duration::from_secs(30);
pub const PLUGIN_EVENT_DURABLE_PER_PLUGIN_MAX: i64 = 2048;
pub const PLUGIN_EVENT_DURABLE_GLOBAL_MAX: i64 = 16_384;
pub const PLUGIN_EVENT_DEAD_LETTER_LIST_MAX: i64 = 100;
pub const PLUGIN_EVENT_TOPIC_NET_LINK: &str = "net.link";
pub const PLUGIN_EVENT_TOPIC_NET_ADDR: &str = "net.addr";
pub const PLUGIN_EVENT_TOPIC_NET_NEIGH: &str = "net.neigh";
pub const PLUGIN_EVENT_TOPIC_NET_ROUTE: &str = "net.route";
pub const PLUGIN_EVENT_TOPIC_NET_RULE: &str = "net.rule";
pub const PLUGIN_EVENT_TOPIC_NET_OFFLOAD: &str = "net.offload";
pub const PLUGIN_EVENT_TOPIC_PROCESS_STATE: &str = "process.state";
/// Go `pluginEventNetResync`: the net.link operation that tells subscribers
/// network events may have been lost: rebuild from the kernel state.
pub const PLUGIN_EVENT_NET_RESYNC: &str = "resync";
pub const PLUGIN_EVENT_TOPIC_RESOURCE_CHANGED: &str = "resource.changed";
pub const PLUGIN_EVENT_TOPIC_PLUGIN_LIFECYCLE: &str = "plugin.lifecycle";
/// Not in Go: read-only mode turned on or off, or a pause began or ended
/// (`{"read_only": bool, "paused_until": unix seconds or 0}`), for every
/// plugin.
pub const PLUGIN_EVENT_TOPIC_READ_ONLY_CHANGED: &str = "readonly.changed";
/// Not in Go: how many records with a change to tell a volatile subscription
/// holds beyond its `queue_size`.
pub const PLUGIN_EVENT_RESOURCE_OVERFLOW_MAX: usize = 1024;
/// Go `pluginEventMaxBatch`: how many queued events one native message carries.
pub const PLUGIN_EVENT_MAX_BATCH: usize = 64;

/// Go `pluginControlBusEvent`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlBusEvent {
    pub topic: String,
    pub subscription_id: String,
    pub sequence: u64,
    pub published_at: String,
    pub source_plugin: String,
    pub target_plugin: String,
    pub resource_id: String,
    pub schema_version: i64,
    pub payload: Vec<u8>,
    pub delivery_id: String,
    pub delivery_attempt: i64,
    pub delivery_max_attempts: i64,
    pub durable: bool,
    /// Not in Go: the record a `resource.changed` event is about, empty for
    /// every other topic.
    pub record_key: String,
}

impl PluginControlBusEvent {
    /// Whether both tell of changes of one record by one source. A plugin may
    /// pass over changes of its own, so those stand for no one else's.
    fn same_record(&self, other: &PluginControlBusEvent) -> bool {
        self.record_key == other.record_key
            && self.topic == other.topic
            && self.resource_id == other.resource_id
            && self.target_plugin == other.target_plugin
            && self.source_plugin == other.source_plugin
    }
}

/// What became of an event offered to a subscription's queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendOutcome {
    Queued,
    /// Queued in place of an earlier change of the same record.
    Replaced,
    Full,
}

/// Go `pluginControlEventPublication`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlEventPublication {
    pub topic: String,
    pub source_plugin: String,
    pub target_plugin: String,
    pub resource_id: String,
    pub schema_version: i64,
    pub payload: Vec<u8>,
}

/// Go `pluginDurableEventTarget`.
struct PluginDurableEventTarget {
    sub: Arc<PluginControlEventSubscriptionRuntime>,
    event: PluginControlBusEvent,
    item: store::PluginEventDelivery,
}

/// The queue half of a subscription: Go's `queue` channel and its
/// buffered(1) `wake` channel.
#[derive(Default)]
struct SubscriptionQueue {
    events: VecDeque<PluginControlBusEvent>,
    wake: bool,
}

#[derive(Default)]
struct SubscriptionLast {
    event_at: String,
    error: String,
}

/// Go `pluginControlEventSubscriptionRuntime`.
pub struct PluginControlEventSubscriptionRuntime {
    pub plugin_id: String,
    pub spec: PluginEventSubscription,
    capacity: usize,
    queue: Mutex<SubscriptionQueue>,
    cond: Condvar,
    stopped: AtomicBool,
    pub enqueued: AtomicU64,
    pub delivered: AtomicU64,
    pub dropped: AtomicU64,
    pub rejected: AtomicU64,
    pub errors: AtomicU64,
    pub retried: AtomicU64,
    pub durable_pending: AtomicI64,
    pub dead_letters: AtomicI64,
    durable_in_flight: Mutex<HashSet<String>>,
    last: Mutex<SubscriptionLast>,
    /// Go `lost`: set when a network event could not be queued; a resync
    /// follows once the queue has drained.
    lost: AtomicBool,
}

impl std::fmt::Debug for PluginControlEventSubscriptionRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginControlEventSubscriptionRuntime").field("plugin_id", &self.plugin_id).field("id", &self.spec.id).finish_non_exhaustive()
    }
}

impl PluginControlEventSubscriptionRuntime {
    /// A subscription with Go's `make(chan pluginControlBusEvent, spec.QueueSize)`.
    pub fn new(plugin_id: &str, spec: PluginEventSubscription) -> Arc<PluginControlEventSubscriptionRuntime> {
        let capacity = spec.queue_size.max(0) as usize;
        Arc::new(PluginControlEventSubscriptionRuntime {
            plugin_id: plugin_id.to_string(),
            spec,
            capacity,
            queue: Mutex::new(SubscriptionQueue::default()),
            cond: Condvar::new(),
            stopped: AtomicBool::new(false),
            enqueued: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            retried: AtomicU64::new(0),
            durable_pending: AtomicI64::new(0),
            dead_letters: AtomicI64::new(0),
            durable_in_flight: Mutex::new(HashSet::new()),
            last: Mutex::new(SubscriptionLast::default()),
            lost: AtomicBool::new(false),
        })
    }

    /// Go `sub.stopped.Load()`.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Go `len(sub.queue)`.
    pub fn queue_len(&self) -> usize {
        self.queue.lock().events.len()
    }

    /// Go `cap(sub.queue)`.
    pub fn queue_capacity(&self) -> usize {
        self.capacity
    }

    /// Go's non-blocking `sub.queue <- event`. When the queue is full, a
    /// `resource.changed` event is still taken: in place of an earlier change
    /// of its record, or beyond `queue_size`. A plugin that writes more records
    /// than its queue holds would otherwise lose the changes of others.
    fn try_send(&self, event: PluginControlBusEvent) -> SendOutcome {
        let mut queue = self.queue.lock();
        let mut outcome = SendOutcome::Queued;
        if queue.events.len() >= self.capacity {
            if event.record_key.is_empty() || event.durable {
                return SendOutcome::Full;
            }
            if let Some(earlier) = queue.events.iter().position(|queued| queued.same_record(&event)) {
                queue.events.remove(earlier);
                outcome = SendOutcome::Replaced;
            } else if queue.events.len() >= self.capacity + PLUGIN_EVENT_RESOURCE_OVERFLOW_MAX {
                return SendOutcome::Full;
            }
        }
        queue.events.push_back(event);
        drop(queue);
        self.cond.notify_all();
        outcome
    }

    /// Go's non-blocking receive `<-sub.queue`.
    fn try_recv(&self) -> Option<PluginControlBusEvent> {
        self.queue.lock().events.pop_front()
    }

    /// Go `stopRuntime`: idempotent.
    pub fn stop_runtime(&self) {
        if !self.stopped.swap(true, Ordering::SeqCst) {
            let _guard = self.queue.lock();
            self.cond.notify_all();
        }
    }

    /// Go `enqueueDurableEvent`: queues a durable delivery unless it is
    /// already in flight or the queue is full.
    pub fn enqueue_durable_event(&self, event: PluginControlBusEvent) -> bool {
        if event.delivery_id.is_empty() || self.is_stopped() {
            return false;
        }
        if !self.durable_in_flight.lock().insert(event.delivery_id.clone()) {
            return false;
        }
        self.enqueue_claimed_durable_event(event)
    }

    /// Queues a delivery its caller has claimed (it is in flight). Gives
    /// the claim up when it cannot: the recovery scan then finds the
    /// delivery in the store.
    fn enqueue_claimed_durable_event(&self, event: PluginControlBusEvent) -> bool {
        let delivery_id = event.delivery_id.clone();
        if !self.is_stopped() && self.try_send(event) != SendOutcome::Full {
            self.enqueued.fetch_add(1, Ordering::SeqCst);
            return true;
        }
        self.unmark_durable_in_flight(&delivery_id);
        false
    }

    /// Claims a new delivery and counts it as pending, before it is
    /// stored: once it is, the recovery scan sees it, and would queue it,
    /// and even finish it, ahead of its own publication.
    fn claim_new_durable_event(&self, delivery_id: &str) {
        self.durable_in_flight.lock().insert(delivery_id.to_string());
        self.durable_pending.fetch_add(1, Ordering::SeqCst);
    }

    /// Takes `claim_new_durable_event` back: the delivery was not stored.
    fn release_new_durable_event(&self, delivery_id: &str) {
        self.durable_pending.fetch_sub(1, Ordering::SeqCst);
        self.unmark_durable_in_flight(delivery_id);
    }

    /// Go `unmarkDurableInFlight`.
    pub fn unmark_durable_in_flight(&self, delivery_id: &str) {
        if delivery_id.is_empty() {
            return;
        }
        self.durable_in_flight.lock().remove(delivery_id);
    }

    /// Go `signalDurableWake`.
    pub fn signal_durable_wake(&self) {
        if self.spec.delivery != PLUGIN_EVENT_DELIVERY_DURABLE || self.is_stopped() {
            return;
        }
        let mut queue = self.queue.lock();
        queue.wake = true;
        drop(queue);
        self.cond.notify_all();
    }

    /// Go `noteStoreError`.
    pub fn note_store_error(&self, err: &anyhow::Error) {
        self.last.lock().error = format!("{err:#}");
    }

    /// Go `noteResult`.
    pub fn note_result(&self, published_at: &str, err: Option<&anyhow::Error>) {
        match err {
            None => self.delivered.fetch_add(1, Ordering::SeqCst),
            Some(_) => self.errors.fetch_add(1, Ordering::SeqCst),
        };
        let mut last = self.last.lock();
        last.event_at = published_at.to_string();
        last.error = err.map(|err| format!("{err:#}")).unwrap_or_default();
    }

    /// Go `noteRejection`.
    pub fn note_rejection(&self, published_at: &str, err: Option<&anyhow::Error>) {
        self.rejected.fetch_add(1, Ordering::SeqCst);
        let mut last = self.last.lock();
        last.event_at = published_at.to_string();
        if let Some(err) = err {
            last.error = format!("{err:#}");
        }
    }

    /// The last error the subscription recorded (Go `sub.lastError`).
    pub fn last_error(&self) -> String {
        self.last.lock().error.clone()
    }
}

/// Go `decrementPluginEventCounter`: never below zero.
fn decrement_plugin_event_counter(counter: &AtomicI64) {
    loop {
        let current = counter.load(Ordering::SeqCst);
        if current <= 0 || counter.compare_exchange(current, current - 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
            return;
        }
    }
}

/// The event bus part of the manager: Go `eventMu`, `eventSubscriptions`
/// and `eventSequence`.
#[derive(Default)]
pub struct PluginEventBus {
    pub subscriptions: Mutex<HashMap<String, Arc<PluginControlEventSubscriptionRuntime>>>,
    pub sequence: AtomicU64,
}

impl Drop for PluginEventBus {
    fn drop(&mut self) {
        for sub in self.subscriptions.get_mut().values() {
            sub.stop_runtime();
        }
    }
}

fn subscription_key(plugin_id: &str, subscription_id: &str) -> String {
    format!("{plugin_id}\x00{subscription_id}")
}

fn unix_milli_now() -> i64 {
    GoTime::now().unix_milli()
}

fn published_at_now() -> String {
    GoTime::now().utc().format_rfc3339_nano()
}

// ---- the host methods ----

veer_gocompat::go_json_struct! {
    /// The options of `events.publish` (Go's anonymous struct).
    #[derive(Debug, Clone, Default)]
    struct PluginEventPublishOptions ["struct { SchemaVersion int \"json:\\\"schema_version,omitempty\\\"\" }"] {
        schema_version: i64 => "schema_version" [omitempty] as "int",
    }
}

veer_gocompat::go_json_struct! {
    /// The options of `events.deadLetters` (Go's anonymous struct).
    #[derive(Debug, Clone, Default)]
    struct PluginEventDeadLetterOptions ["struct { Limit int \"json:\\\"limit,omitempty\\\"\" }"] {
        limit: i64 => "limit" [omitempty] as "int",
    }
}

fn struct_value<T: json::Marshal + Send + Sync + 'static>(value: T) -> Value {
    hv::to_value(GoValue::dynamic(value))
}

fn present(call: &FunctionCall, index: usize) -> Option<Value> {
    let value = call.arguments.get(index)?;
    if value.is_undefined() || value.is_null() {
        None
    } else {
        Some(value.clone())
    }
}

impl PluginControlHost {
    /// Go `eventSubscribe`.
    pub fn event_subscribe(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_registration_permission("event", "events.subscribe")?;
        let plugin = self.plugin();
        // JavaScript plugins handle events in a worker VM; native plugins
        // handle them on their own instance.
        if !plugin_handles_async_events(&plugin) {
            throwf!("events.subscribe requires worker permission");
        }
        let Some(arg) = present(call, 0) else { throwf!("events.subscribe: spec is required") };
        let mut spec = PluginEventSubscription::default();
        self.export_json_value(&arg, &mut spec, "events.subscribe")?;
        if let Err(err) = normalize_plugin_event_subscription(&plugin, &mut spec) {
            throwf!("events.subscribe: {err:#}");
        }
        let mut st = self.state.lock();
        if st.surface.event_subscriptions.len() as i64 >= PLUGIN_EVENT_MAX_SUBSCRIPTIONS {
            throwf!("events.subscribe: subscription limit reached: {PLUGIN_EVENT_MAX_SUBSCRIPTIONS}");
        }
        if plugin_event_subscription_index(&st.surface.event_subscriptions, &spec.id).is_some() {
            throwf!("events.subscribe: duplicate subscription {}", veer_gocompat::fmt::quote(&spec.id));
        }
        st.surface.event_subscriptions.push(spec);
        Ok(Value::Undefined)
    }

    /// Go `eventPublish`.
    pub fn event_publish(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("event")?;
        if self.registration_phase() {
            throwf!("events.publish is unavailable during plugin registration");
        }
        let Some(topic_arg) = present(call, 0) else { throwf!("events.publish: topic is required") };
        let plugin = self.plugin();
        let topic = normalize_plugin_event_topic(&topic_arg.string());
        let prefix = format!("plugin.{}.", plugin.id());
        if !valid_plugin_event_topic(&topic) || !topic.starts_with(&prefix) || topic.len() <= prefix.len() {
            throwf!("events.publish: custom topics must use {prefix}*");
        }
        let mut payload = b"{}".to_vec();
        if let Some(value) = present(call, 1) {
            payload = self.json_from_value(&value)?.into_bytes();
        }
        if payload.len() as i64 > PLUGIN_EVENT_MAX_PAYLOAD_BYTES {
            throwf!("events.publish: payload exceeds {PLUGIN_EVENT_MAX_PAYLOAD_BYTES} bytes");
        }
        let mut options = PluginEventPublishOptions { schema_version: 1 };
        if let Some(value) = present(call, 2) {
            self.export_json_value(&value, &mut options, "events.publish")?;
        }
        if options.schema_version <= 0 || options.schema_version > PLUGIN_SCHEMA_MAX_VERSION {
            throwf!("events.publish: schema_version must be between 1 and {PLUGIN_SCHEMA_MAX_VERSION}");
        }
        let Some(rt) = self.runtime() else { return Ok(struct_value(PluginControlEventPublishResult::default())) };
        let result = rt.publish_plugin_control_event(PluginControlEventPublication {
            topic,
            source_plugin: plugin.id().to_string(),
            target_plugin: plugin.id().to_string(),
            schema_version: options.schema_version,
            payload,
            ..Default::default()
        });
        Ok(struct_value(result))
    }

    /// Go `eventStats`.
    pub fn event_stats(&self, _call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("event")?;
        match self.runtime() {
            None => Ok(struct_value(PluginEventBusState::default())),
            Some(rt) => Ok(struct_value(rt.plugin_event_bus_snapshot(self.plugin().id()))),
        }
    }

    /// Go `eventDeadLetters`.
    pub fn event_dead_letters(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("event")?;
        if self.registration_phase() {
            throwf!("events.deadLetters is unavailable during plugin registration");
        }
        let mut limit = 50;
        if call.arguments.len() > 1 {
            throwf!("events.deadLetters accepts at most one options object");
        }
        if call.arguments.len() == 1 {
            if let Some(value) = present(call, 0) {
                let mut options = PluginEventDeadLetterOptions::default();
                self.export_json_value(&value, &mut options, "events.deadLetters")?;
                if options.limit != 0 {
                    limit = options.limit;
                }
            }
        }
        if !(1..=PLUGIN_EVENT_DEAD_LETTER_LIST_MAX).contains(&limit) {
            throwf!("events.deadLetters: limit must be between 1 and {PLUGIN_EVENT_DEAD_LETTER_LIST_MAX}");
        }
        let Some(db) = self.runtime().and_then(|rt| rt.db.clone()) else {
            throwf!("events.deadLetters: durable event delivery store is unavailable")
        };
        let items = match store::get_dead_plugin_event_deliveries(Some(&db), self.plugin().id(), limit) {
            Ok(items) => items,
            Err(err) => throwf!("events.deadLetters: {err:#}"),
        };
        let out: Vec<GoValue> = items.iter().map(plugin_event_delivery_public_state).collect();
        Ok(hv::to_value(GoValue::Array(out)))
    }

    /// Go `eventRetry`.
    pub fn event_retry(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("event")?;
        if self.registration_phase() {
            throwf!("events.retry is unavailable during plugin registration");
        }
        let delivery_id = self.event_delivery_id_arg(call, "events.retry")?;
        let runtime = self.runtime();
        let Some((rt, db)) = runtime.and_then(|rt| rt.db.clone().map(|db| (rt, db))) else {
            throwf!("events.retry: durable event delivery store is unavailable")
        };
        let item = match store::retry_dead_plugin_event_delivery(Some(&db), self.plugin().id(), &delivery_id, unix_milli_now()) {
            Ok(item) => item,
            Err(err) => throwf!("events.retry: {err:#}"),
        };
        rt.note_retried_dead_plugin_event(&item);
        Ok(hv::to_value(plugin_event_delivery_public_state(&item)))
    }

    /// Go `eventDiscard`.
    pub fn event_discard(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("event")?;
        if self.registration_phase() {
            throwf!("events.discard is unavailable during plugin registration");
        }
        let delivery_id = self.event_delivery_id_arg(call, "events.discard")?;
        let runtime = self.runtime();
        let Some((rt, db)) = runtime.and_then(|rt| rt.db.clone().map(|db| (rt, db))) else {
            throwf!("events.discard: durable event delivery store is unavailable")
        };
        let plugin_id = self.plugin().id().to_string();
        let item = match store::get_plugin_event_delivery(Some(&db), &plugin_id, &delivery_id) {
            Ok(item) => item,
            Err(err) if store::is_no_rows(&err) => throwf!("events.discard: delivery was not found"),
            Err(err) => throwf!("events.discard: {err:#}"),
        };
        if item.status != store::PLUGIN_EVENT_DELIVERY_DEAD {
            throwf!("events.discard: delivery is not dead-lettered");
        }
        let deleted = match store::delete_dead_plugin_event_delivery(Some(&db), &plugin_id, &delivery_id) {
            Ok(deleted) => deleted,
            Err(err) => throwf!("events.discard: {err:#}"),
        };
        if deleted {
            rt.note_discarded_plugin_event(&item);
        }
        Ok(Value::Bool(deleted))
    }

    /// Go `eventDeliveryIDArg`.
    fn event_delivery_id_arg(&self, call: &FunctionCall, api: &str) -> HostResult<String> {
        if call.arguments.len() != 1 || present(call, 0).is_none() {
            throwf!("{api} requires one delivery id");
        }
        let delivery_id = go_trim_space(&veer_gocompat::strings::to_lower(&call.argument(0).string())).to_string();
        if pending::validate_plugin_package_id(&delivery_id).is_err() {
            throwf!("{api}: delivery id is invalid");
        }
        Ok(delivery_id)
    }
}

/// Go `pluginEventDeliveryPublicState`: a durable delivery as plugins and
/// the dead-letter API see it.
pub fn plugin_event_delivery_public_state(item: &store::PluginEventDelivery) -> GoValue {
    let entries: Vec<(&str, GoValue)> = vec![
        ("delivery_id", GoValue::String(item.delivery_id.clone())),
        ("subscription", GoValue::String(item.subscription_id.clone())),
        ("topic", GoValue::String(item.topic.clone())),
        ("sequence", GoValue::Uint(item.sequence)),
        ("published_at", GoValue::String(item.published_at.clone())),
        ("source_plugin", GoValue::String(item.source_plugin.clone())),
        ("target_plugin", GoValue::String(item.target_plugin.clone())),
        ("resource", GoValue::String(item.resource_id.clone())),
        ("schema_version", GoValue::Int(item.schema_version)),
        ("payload", plugin_control_decode_json(item.payload_json.as_bytes())),
        ("attempts", GoValue::Int(item.attempts)),
        ("max_attempts", GoValue::Int(item.max_attempts)),
        ("status", GoValue::String(item.status.clone())),
        ("last_error", GoValue::String(item.last_error.clone())),
        ("created_at", GoValue::String(item.created_at.clone())),
        ("updated_at", GoValue::String(item.updated_at.clone())),
    ];
    GoValue::Object(entries.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

// ---- validation ----

/// Go `normalizePluginEventSubscription`.
pub fn normalize_plugin_event_subscription(plugin: &LoadedPlugin, spec: &mut PluginEventSubscription) -> Result<()> {
    let id = plugin_path_token(&spec.id).map_err(|err| anyhow!("id: {err:#}"))?;
    spec.id = id;
    spec.topic = normalize_plugin_event_topic(&spec.topic);
    if !valid_plugin_event_topic(&spec.topic) {
        return Err(anyhow!("topic is invalid"));
    }
    spec.r#match = trim_lower(&spec.r#match);
    if spec.r#match.is_empty() {
        spec.r#match = PLUGIN_EVENT_MATCH_EXACT.to_string();
    }
    if spec.r#match != PLUGIN_EVENT_MATCH_EXACT && spec.r#match != PLUGIN_EVENT_MATCH_PREFIX {
        return Err(anyhow!("match must be exact or prefix"));
    }
    spec.worker = trim_lower(&spec.worker);
    if spec.worker.is_empty() {
        spec.worker = PLUGIN_EVENT_DEFAULT_WORKER.to_string();
    }
    plugin_path_token(&spec.worker).map_err(|err| anyhow!("worker: {err:#}"))?;
    spec.handler = go_trim_space(&spec.handler).to_string();
    if spec.handler.is_empty() {
        spec.handler = PLUGIN_EVENT_DEFAULT_HANDLER.to_string();
    }
    if !valid_plugin_control_handler_name(&spec.handler) {
        return Err(anyhow!("handler contains invalid characters"));
    }
    if spec.queue_size == 0 {
        spec.queue_size = PLUGIN_EVENT_DEFAULT_QUEUE_SIZE;
    }
    if spec.queue_size < 1 || spec.queue_size > PLUGIN_EVENT_MAX_QUEUE_SIZE {
        return Err(anyhow!("queue_size must be between 1 and {PLUGIN_EVENT_MAX_QUEUE_SIZE}"));
    }
    spec.delivery = trim_lower(&spec.delivery);
    if spec.delivery.is_empty() {
        spec.delivery = PLUGIN_EVENT_DELIVERY_VOLATILE.to_string();
    }
    if spec.delivery != PLUGIN_EVENT_DELIVERY_VOLATILE && spec.delivery != PLUGIN_EVENT_DELIVERY_DURABLE {
        return Err(anyhow!("delivery must be volatile or durable"));
    }
    if spec.delivery == PLUGIN_EVENT_DELIVERY_DURABLE {
        if plugin_event_topic_requires_net_admin(&spec.topic) {
            return Err(anyhow!("durable delivery is not available for high-rate network events"));
        }
        if spec.max_attempts == 0 {
            spec.max_attempts = PLUGIN_EVENT_DURABLE_DEFAULT_TRIES;
        }
        if spec.max_attempts < 1 || spec.max_attempts > PLUGIN_EVENT_DURABLE_MAX_ATTEMPTS {
            return Err(anyhow!("max_attempts must be between 1 and {PLUGIN_EVENT_DURABLE_MAX_ATTEMPTS}"));
        }
        if spec.retry_delay_ms == 0 {
            spec.retry_delay_ms = PLUGIN_EVENT_DURABLE_DEFAULT_RETRY;
        }
        if spec.retry_delay_ms < PLUGIN_EVENT_DURABLE_MIN_RETRY_MS || spec.retry_delay_ms > PLUGIN_EVENT_DURABLE_MAX_RETRY_MS {
            return Err(anyhow!("retry_delay_ms must be between {PLUGIN_EVENT_DURABLE_MIN_RETRY_MS} and {PLUGIN_EVENT_DURABLE_MAX_RETRY_MS}"));
        }
    } else if spec.max_attempts != 0 || spec.retry_delay_ms != 0 {
        return Err(anyhow!("max_attempts and retry_delay_ms require durable delivery"));
    }
    normalize_plugin_schema(&mut spec.schema_version, &mut spec.schema, &mut spec.schema_digest).map_err(|err| anyhow!("schema: {err:#}"))?;
    if plugin_event_topic_requires_net_admin(&spec.topic) && !plugin_control_has_permission(plugin, "net.admin") {
        return Err(anyhow!("topic {} requires net.admin permission", spec.topic));
    }
    if plugin_event_topic_requires_net_admin(&spec.topic) && !plugin_control_has_any_net_access(plugin, "link.read") {
        return Err(anyhow!("topic {} requires net_access link.read", spec.topic));
    }
    if spec.topic == PLUGIN_EVENT_TOPIC_PLUGIN_LIFECYCLE {
        // System lifecycle events use the plugin.* namespace but are published by Veer.
    } else if spec.topic.starts_with("plugin.") {
        let Some(source_plugin) = plugin_custom_event_source(&spec.topic) else {
            return Err(anyhow!("custom topic {} is invalid", veer_gocompat::fmt::quote(&spec.topic)));
        };
        if source_plugin != plugin.id() {
            if !plugin_control_has_permission(plugin, "plugin.event") {
                return Err(anyhow!("custom topic {} requires plugin.event permission", spec.topic));
            }
            if !plugin_control_has_event_access(plugin, &source_plugin, &spec.topic) {
                return Err(anyhow!("custom topic {} is not declared in event_access for plugin {source_plugin}", spec.topic));
            }
        }
    } else if !valid_plugin_system_event_subscription_topic(&spec.topic, &spec.r#match) {
        return Err(anyhow!("unsupported system topic {}", veer_gocompat::fmt::quote(&spec.topic)));
    }
    Ok(())
}

fn trim_lower(value: &str) -> String {
    go_trim_space(&veer_gocompat::strings::to_lower(value)).to_string()
}

/// Go `normalizePluginEventTopic`.
pub fn normalize_plugin_event_topic(value: &str) -> String {
    veer_gocompat::strings::to_lower(go_trim_space(value)).trim_matches('.').to_string()
}

/// Go `pluginCustomEventSource`: the plugin a `plugin.<id>.*` topic
/// belongs to.
pub fn plugin_custom_event_source(topic: &str) -> Option<String> {
    if topic == PLUGIN_EVENT_TOPIC_PLUGIN_LIFECYCLE || !valid_plugin_event_topic(topic) {
        return None;
    }
    let parts: Vec<&str> = topic.split('.').collect();
    if parts.len() < 2 || parts[0] != "plugin" || !plugin_id_matches(parts[1]) || reserved_builtin_plugin_id(parts[1]) {
        return None;
    }
    Some(parts[1].to_string())
}

/// Go `pluginEventTopicWithinPrefix`.
pub fn plugin_event_topic_within_prefix(topic: &str, prefix: &str) -> bool {
    topic == prefix || topic.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('.'))
}

/// Go `validPluginEventTopic`.
pub fn valid_plugin_event_topic(value: &str) -> bool {
    if value.is_empty() || value.len() > 128 || value.contains("..") {
        return false;
    }
    for part in value.split('.') {
        if part.is_empty() || part.len() > 64 {
            return false;
        }
        for (i, r) in part.char_indices() {
            if r.is_ascii_lowercase() || r.is_ascii_digit() {
                continue;
            }
            if i > 0 && (r == '_' || r == '-') {
                continue;
            }
            return false;
        }
    }
    true
}

/// Go `validPluginSystemEventSubscriptionTopic`.
pub fn valid_plugin_system_event_subscription_topic(topic: &str, r#match: &str) -> bool {
    if r#match == PLUGIN_EVENT_MATCH_PREFIX && matches!(topic, "net" | "resource" | "plugin" | "process" | "readonly") {
        return true;
    }
    matches!(
        topic,
        PLUGIN_EVENT_TOPIC_NET_LINK
            | PLUGIN_EVENT_TOPIC_NET_ADDR
            | PLUGIN_EVENT_TOPIC_NET_NEIGH
            | PLUGIN_EVENT_TOPIC_NET_ROUTE
            | PLUGIN_EVENT_TOPIC_NET_RULE
            | PLUGIN_EVENT_TOPIC_NET_OFFLOAD
            | PLUGIN_EVENT_TOPIC_PROCESS_STATE
            | PLUGIN_EVENT_TOPIC_RESOURCE_CHANGED
            | PLUGIN_EVENT_TOPIC_PLUGIN_LIFECYCLE
            | PLUGIN_EVENT_TOPIC_READ_ONLY_CHANGED
    )
}

/// Go `pluginEventTopicRequiresNetAdmin`.
pub fn plugin_event_topic_requires_net_admin(topic: &str) -> bool {
    topic == "net" || topic.starts_with("net.")
}

/// Go `pluginEventSubscriptionIndex`.
pub fn plugin_event_subscription_index(values: &[PluginEventSubscription], id: &str) -> Option<usize> {
    values.iter().position(|value| value.id == id)
}

/// Go `validatePluginEventSubscriptions`: normalizes the plugin's
/// registered subscriptions in place.
pub fn validate_plugin_event_subscriptions(plugin: &mut LoadedPlugin) -> Result<()> {
    if plugin.event_subscriptions.is_empty() {
        return Ok(());
    }
    if !plugin_control_has_permission(plugin, "event") {
        return Err(anyhow!("event subscriptions require event permission"));
    }
    if !plugin_handles_async_events(plugin) {
        return Err(anyhow!("event subscriptions require event and worker permissions"));
    }
    if plugin.event_subscriptions.len() as i64 > PLUGIN_EVENT_MAX_SUBSCRIPTIONS {
        return Err(anyhow!("event subscription count exceeds {PLUGIN_EVENT_MAX_SUBSCRIPTIONS}"));
    }
    let mut seen: HashSet<String> = HashSet::new();
    for i in 0..plugin.event_subscriptions.len() {
        let mut spec = plugin.event_subscriptions[i].clone();
        normalize_plugin_event_subscription(plugin, &mut spec).map_err(|err| anyhow!("event subscription {i}: {err:#}"))?;
        if !seen.insert(spec.id.clone()) {
            return Err(anyhow!("duplicate event subscription {}", veer_gocompat::fmt::quote(&spec.id)));
        }
        plugin.event_subscriptions[i] = spec;
    }
    Ok(())
}

/// Go `pluginEventSubscriptionMatches`.
pub fn plugin_event_subscription_matches(spec: &PluginEventSubscription, topic: &str) -> bool {
    if spec.r#match == PLUGIN_EVENT_MATCH_EXACT {
        return topic == spec.topic;
    }
    plugin_event_topic_within_prefix(topic, &spec.topic)
}

/// Go `pluginEventSubscriptionEqual` (the schema itself is covered by its
/// digest).
pub fn plugin_event_subscription_equal(left: &PluginEventSubscription, right: &PluginEventSubscription) -> bool {
    left.id == right.id
        && left.topic == right.topic
        && left.r#match == right.r#match
        && left.worker == right.worker
        && left.handler == right.handler
        && left.queue_size == right.queue_size
        && left.delivery == right.delivery
        && left.max_attempts == right.max_attempts
        && left.retry_delay_ms == right.retry_delay_ms
        && left.schema_version == right.schema_version
        && left.schema_digest == right.schema_digest
}

/// Go `validatePluginEventPayload`.
pub fn validate_plugin_event_payload(spec: &PluginEventSubscription, event: &PluginControlBusEvent) -> Result<()> {
    if event.schema_version != spec.schema_version {
        return Err(anyhow!(
            "event {} schema_version {} is incompatible with subscription {} schema_version {}",
            event.topic,
            event.schema_version,
            spec.id,
            spec.schema_version
        ));
    }
    validate_plugin_schema(&spec.schema_digest, &spec.schema, &event.payload).map_err(|err| anyhow!("event {} payload {err:#}", event.topic))
}

/// Go `pluginEventDeliveryAllowed`: whether `plugin` may see `event`.
pub fn plugin_event_delivery_allowed(plugin: &LoadedPlugin, event: &PluginControlBusEvent) -> bool {
    match event.topic.as_str() {
        PLUGIN_EVENT_TOPIC_NET_RULE => {
            return plugin_control_has_permission(plugin, "net.admin") && plugin_event_rule_access_allowed(plugin, &event.payload);
        }
        // A managed process belongs to the plugin that started it.
        PLUGIN_EVENT_TOPIC_PROCESS_STATE => return !event.target_plugin.is_empty() && event.target_plugin == plugin.id(),
        // The host's own state, the same for every plugin.
        PLUGIN_EVENT_TOPIC_READ_ONLY_CHANGED => return true,
        _ => {}
    }
    if plugin_event_topic_requires_net_admin(&event.topic) {
        return plugin_control_has_permission(plugin, "net.admin") && plugin_event_net_access_allowed(plugin, &event.payload);
    }
    match event.topic.as_str() {
        PLUGIN_EVENT_TOPIC_RESOURCE_CHANGED => {
            if event.target_plugin == plugin.id() {
                return true;
            }
            plugin_control_has_resource_access(plugin, &event.target_plugin, &event.resource_id, "get")
                || plugin_control_has_resource_access(plugin, &event.target_plugin, &event.resource_id, "list")
        }
        PLUGIN_EVENT_TOPIC_PLUGIN_LIFECYCLE => {
            if event.target_plugin == plugin.id() {
                return true;
            }
            plugin.plugin_manifest__dependencies.iter().any(|dependency| dependency.id == event.target_plugin)
        }
        _ => {
            let Some(source_plugin) = plugin_custom_event_source(&event.topic) else { return false };
            if event.source_plugin != source_plugin {
                return false;
            }
            if source_plugin == plugin.id() {
                return true;
            }
            plugin_control_has_permission(plugin, "event")
                && plugin_handles_async_events(plugin)
                && plugin_control_has_event_access(plugin, &source_plugin, &event.topic)
        }
    }
}

veer_gocompat::go_json_struct! {
    /// The fields of a net.rule payload Go's access check reads.
    #[derive(Debug, Clone, Default)]
    struct PluginEventRulePayload ["struct { IIF string \"json:\\\"iif\\\"\"; OIF string \"json:\\\"oif\\\"\" }"] {
        iif: String => "iif",
        oif: String => "oif",
    }
}

/// Go `pluginEventRuleAccessAllowed`: mirrors net.rule writes: a rule
/// naming iif or oif needs rule.write on those interfaces, one naming
/// neither needs any rule.write entry.
pub fn plugin_event_rule_access_allowed(plugin: &LoadedPlugin, payload: &[u8]) -> bool {
    let mut value = PluginEventRulePayload::default();
    if json::unmarshal(payload, &mut value).is_err() {
        return false;
    }
    let names: Vec<String> = [&value.iif, &value.oif].iter().map(|name| go_trim_space(name).to_string()).filter(|name| !name.is_empty()).collect();
    if names.is_empty() {
        return plugin_control_has_any_net_access(plugin, "rule.write");
    }
    names.iter().all(|name| plugin_control_has_net_access(plugin, "rule.write", name))
}

veer_gocompat::go_json_struct! {
    /// The fields of a net.* payload Go's access check reads.
    #[derive(Debug, Clone, Default)]
    struct PluginEventNetPayload ["struct { Operation string \"json:\\\"operation\\\"\"; ... }"] {
        operation: String => "operation",
        interface: String => "interface",
        interfaces: GoSlice<String> => "interfaces",
        interface_resolution_complete: Option<bool> => "interface_resolution_complete",
        name: String => "name",
    }
}

/// Go `pluginEventNetAccessAllowed`: every interface a network event names
/// must be readable (`link.read`), and it must name one.
pub fn plugin_event_net_access_allowed(plugin: &LoadedPlugin, payload: &[u8]) -> bool {
    let mut value = PluginEventNetPayload::default();
    if json::unmarshal(payload, &mut value).is_err() {
        return false;
    }
    if value.operation == PLUGIN_EVENT_NET_RESYNC {
        // Only the host publishes net topics; a resync names no interface.
        return true;
    }
    if value.interface_resolution_complete == Some(false) {
        return false;
    }
    let mut names: Vec<String> = value.interfaces.iter().cloned().collect();
    let interface = go_trim_space(&value.interface);
    if !interface.is_empty() {
        names.push(interface.to_string());
    }
    let name = go_trim_space(&value.name);
    if !name.is_empty() {
        names.push(name.to_string());
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut allowed = 0;
    for name in names {
        let name = go_trim_space(&name).to_string();
        if name.is_empty() || !seen.insert(name.clone()) {
            continue;
        }
        if !plugin_control_has_net_access(plugin, "link.read", &name) {
            return false;
        }
        allowed += 1;
    }
    allowed > 0
}

veer_gocompat::go_json_struct! {
    /// The field of a resource.changed payload that names the record.
    #[derive(Debug, Clone, Default)]
    struct PluginEventRecordPayload ["struct { Key string \"json:\\\"key\\\"\" }"] {
        key: String => "key",
    }
}

fn plugin_event_record_key(payload: &[u8]) -> String {
    let mut value = PluginEventRecordPayload::default();
    match json::unmarshal(payload, &mut value) {
        Ok(()) => value.key,
        Err(_) => String::new(),
    }
}

/// Go `validatePluginEventContractUpgrade`: a subscription's payload schema
/// may only change with a new schema_version.
pub fn validate_plugin_event_contract_upgrade(previous: &LoadedPlugin, candidate: &LoadedPlugin) -> Result<()> {
    let previous_subscriptions: BTreeMap<&str, &PluginEventSubscription> =
        previous.event_subscriptions.iter().map(|subscription| (subscription.id.as_str(), subscription)).collect();
    for subscription in candidate.event_subscriptions.iter() {
        let Some(old) = previous_subscriptions.get(subscription.id.as_str()) else { continue };
        validate_plugin_schema_version_change(
            "event subscription",
            &subscription.id,
            "payload",
            old.schema_version,
            &old.schema_digest,
            subscription.schema_version,
            &subscription.schema_digest,
        )?;
    }
    Ok(())
}

/// Go `pluginDurableEventRetryDelay`: the base delay doubled per earlier
/// attempt, at most 60 s.
pub fn plugin_durable_event_retry_delay(base_ms: i64, attempt: i64) -> Duration {
    let base_ms = base_ms.max(PLUGIN_EVENT_DURABLE_MIN_RETRY_MS);
    let mut delay = base_ms;
    let mut i = 1;
    while i < attempt && delay < PLUGIN_EVENT_DURABLE_MAX_RETRY_MS {
        delay *= 2;
        if delay > PLUGIN_EVENT_DURABLE_MAX_RETRY_MS {
            delay = PLUGIN_EVENT_DURABLE_MAX_RETRY_MS;
        }
        i += 1;
    }
    Duration::from_millis(delay as u64)
}

/// Go `pluginControlBusEventFromStore`: a stored delivery, attempt
/// counted from one.
pub fn plugin_control_bus_event_from_store(item: &store::PluginEventDelivery) -> PluginControlBusEvent {
    PluginControlBusEvent {
        topic: item.topic.clone(),
        subscription_id: item.subscription_id.clone(),
        sequence: item.sequence,
        published_at: item.published_at.clone(),
        source_plugin: item.source_plugin.clone(),
        target_plugin: item.target_plugin.clone(),
        resource_id: item.resource_id.clone(),
        schema_version: item.schema_version,
        payload: item.payload_json.clone().into_bytes(),
        delivery_id: item.delivery_id.clone(),
        delivery_attempt: item.attempts + 1,
        delivery_max_attempts: item.max_attempts,
        durable: true,
        // Only a full volatile queue asks for it.
        record_key: String::new(),
    }
}

/// Go `enqueueDueDurablePluginEvents`: queues the subscription's due
/// stored deliveries and returns when to look again (the next stored
/// retry, at most the 30 s recovery scan; 250 ms after a store error).
pub fn enqueue_due_durable_plugin_events(db: Option<&Db>, sub: &PluginControlEventSubscriptionRuntime) -> Duration {
    let Some(db) = db else { return PLUGIN_EVENT_DURABLE_RECOVERY_INTERVAL };
    if sub.is_stopped() || sub.spec.delivery != PLUGIN_EVENT_DELIVERY_DURABLE {
        return PLUGIN_EVENT_DURABLE_RECOVERY_INTERVAL;
    }
    // Drain the current batch before reading it from SQLite again. The
    // delivery loop is serial and every acknowledgement/failure wakes this
    // scheduler.
    if sub.queue_len() != 0 {
        return PLUGIN_EVENT_DURABLE_RECOVERY_INTERVAL;
    }
    let limit = sub.queue_capacity() as i64;
    let items = match store::get_due_plugin_event_deliveries(Some(db), &sub.plugin_id, &sub.spec.id, unix_milli_now(), limit) {
        Ok(items) => items,
        Err(err) => {
            sub.note_store_error(&err);
            return PLUGIN_EVENT_DURABLE_POLL_INTERVAL;
        }
    };
    for item in &items {
        sub.enqueue_durable_event(plugin_control_bus_event_from_store(item));
    }
    if !items.is_empty() {
        return PLUGIN_EVENT_DURABLE_RECOVERY_INTERVAL;
    }
    match store::next_plugin_event_delivery_time(db, &sub.plugin_id, &sub.spec.id) {
        Err(err) => {
            sub.note_store_error(&err);
            PLUGIN_EVENT_DURABLE_POLL_INTERVAL
        }
        Ok(Some(next)) => {
            let until = GoTime::until(&GoTime::unix_milli_time(next));
            let until = if until.0 <= 0 { Duration::ZERO } else { Duration::from_nanos(until.0 as u64) };
            until.min(PLUGIN_EVENT_DURABLE_RECOVERY_INTERVAL).max(Duration::from_millis(1))
        }
        Ok(None) => PLUGIN_EVENT_DURABLE_RECOVERY_INTERVAL,
    }
}

enum SubscriptionStep {
    Refill,
    Event(PluginControlBusEvent),
}

/// Go `runPluginEventSubscription`: the subscription's delivery loop, on
/// its own thread. Durable subscriptions also refill their queue from the
/// store when woken (after each acknowledgement or failure) and when their
/// retry timer is due.
pub fn run_plugin_event_subscription(rt: Weak<PluginControlManager>, sub: Arc<PluginControlEventSubscriptionRuntime>) {
    let durable = sub.spec.delivery == PLUGIN_EVENT_DELIVERY_DURABLE;
    let db = rt.upgrade().and_then(|rt| rt.db.clone());
    let mut refill_at: Option<Instant> = None;
    if durable && !sub.is_stopped() {
        refill_at = Some(Instant::now() + enqueue_due_durable_plugin_events(db.as_ref(), &sub));
    }
    loop {
        let step = {
            let mut queue = sub.queue.lock();
            loop {
                if sub.is_stopped() {
                    return;
                }
                if queue.wake {
                    queue.wake = false;
                    break SubscriptionStep::Refill;
                }
                if refill_at.is_some_and(|at| Instant::now() >= at) {
                    break SubscriptionStep::Refill;
                }
                if let Some(event) = queue.events.pop_front() {
                    break SubscriptionStep::Event(event);
                }
                queue = match refill_at {
                    Some(at) => sub.cond.wait_until(queue, at).0,
                    None => sub.cond.wait(queue),
                };
            }
        };
        match step {
            SubscriptionStep::Refill => {
                if durable {
                    refill_at = Some(Instant::now() + enqueue_due_durable_plugin_events(db.as_ref(), &sub));
                }
            }
            SubscriptionStep::Event(event) => {
                if sub.is_stopped() {
                    return;
                }
                let Some(rt) = rt.upgrade() else { return };
                if !durable && plugin_uses_native_control(&rt.plugin_by_id(&sub.plugin_id)) {
                    // A native plugin takes whatever has queued up in one
                    // message: a burst costs one round trip, not one per event.
                    let mut batch = vec![event];
                    while batch.len() < PLUGIN_EVENT_MAX_BATCH {
                        match sub.try_recv() {
                            Some(next) => batch.push(next),
                            None => break,
                        }
                    }
                    rt.deliver_plugin_control_event_batch(&sub, batch);
                } else {
                    rt.deliver_plugin_control_event(&sub, event);
                }
                // Events were dropped while the queue was full: once it has
                // drained, tell the subscriber to rebuild from the kernel.
                if sub.queue_len() == 0 && sub.lost.swap(false, Ordering::SeqCst) {
                    if let Some(resync) = rt.plugin_net_resync_event(&sub, "queue_overflow") {
                        rt.deliver_plugin_control_event(&sub, resync);
                    }
                }
            }
        }
    }
}

fn spawn_plugin_event_subscription(rt: &PluginControlManager, sub: Arc<PluginControlEventSubscriptionRuntime>) {
    let weak = rt.weak();
    let name = format!("plugin-events-{}", sub.plugin_id);
    let runner = sub.clone();
    if let Err(err) = std::thread::Builder::new().name(name).spawn(move || run_plugin_event_subscription(weak, runner)) {
        log::printf!("plugin event subscription {}/{} could not start: {}", sub.plugin_id, sub.spec.id, err);
    }
}

// ---- the manager ----

impl PluginControlManager {
    /// Go `pluginByID`: the registered plugin a subscription delivers to, or
    /// the zero plugin. Not in Go: a disabled plugin counts as gone. Its
    /// subscriptions outlive its onDeactivate and its instance, and a delivery
    /// could undo the one or start the other again.
    pub fn plugin_by_id(&self, plugin_id: &str) -> LoadedPlugin {
        if self.require_plugin_enabled_for_control(plugin_id).is_err_and(|err| is_plugin_control_disabled_by_state(&err)) {
            return LoadedPlugin::default();
        }
        self.mu.lock().plugins.as_ref().and_then(|plugins| plugins.get(plugin_id)).cloned().unwrap_or_default()
    }

    /// The running subscriptions of `plugin_id`.
    pub fn plugin_event_subscriptions(&self, plugin_id: &str) -> Vec<Arc<PluginControlEventSubscriptionRuntime>> {
        self.ext.events.subscriptions.lock().values().filter(|sub| sub.plugin_id == plugin_id).cloned().collect()
    }

    /// Go `pluginNetResyncEvent`: the resync event for a network
    /// subscription, on its own topic when that names one, on net.link
    /// for a prefix.
    pub fn plugin_net_resync_event(&self, sub: &PluginControlEventSubscriptionRuntime, reason: &str) -> Option<PluginControlBusEvent> {
        if !plugin_event_topic_requires_net_admin(&sub.spec.topic) {
            return None;
        }
        let mut topic = sub.spec.topic.clone();
        if sub.spec.r#match != PLUGIN_EVENT_MATCH_EXACT && !topic.starts_with("net.") {
            topic = PLUGIN_EVENT_TOPIC_NET_LINK.to_string();
        }
        let payload = json::marshal(&GoValue::Object(
            [("operation".to_string(), GoValue::from(PLUGIN_EVENT_NET_RESYNC)), ("reason".to_string(), GoValue::from(reason))].into_iter().collect(),
        ))
        .unwrap_or_default();
        let event = PluginControlBusEvent {
            topic,
            sequence: self.next_plugin_event_sequence(),
            published_at: published_at_now(),
            source_plugin: "veer".to_string(),
            schema_version: 1,
            payload,
            ..Default::default()
        };
        if validate_plugin_event_payload(&sub.spec, &event).is_err() {
            return None;
        }
        Some(event)
    }

    /// Go `queuePluginNetResync`: queues a resync for a network
    /// subscription, or marks it for one after the queue drains when the
    /// queue is full.
    pub fn queue_plugin_net_resync(&self, sub: &PluginControlEventSubscriptionRuntime, reason: &str) {
        let Some(event) = self.plugin_net_resync_event(sub, reason) else { return };
        if sub.spec.delivery == PLUGIN_EVENT_DELIVERY_DURABLE {
            return;
        }
        if sub.try_send(event) != SendOutcome::Full {
            sub.enqueued.fetch_add(1, Ordering::SeqCst);
        } else {
            sub.lost.store(true, Ordering::SeqCst);
        }
    }

    /// Go `initializeDurablePluginEventSubscription`: the counters of what
    /// the store already holds for the subscription.
    pub fn initialize_durable_plugin_event_subscription(&self, sub: &PluginControlEventSubscriptionRuntime) {
        if sub.spec.delivery != PLUGIN_EVENT_DELIVERY_DURABLE {
            return;
        }
        let Some(db) = self.db.as_ref() else {
            sub.note_store_error(&anyhow!("durable event delivery requires a persistent database"));
            return;
        };
        let pending = match store::count_plugin_event_deliveries(Some(db), &sub.plugin_id, &sub.spec.id, store::PLUGIN_EVENT_DELIVERY_PENDING) {
            Ok(count) => count,
            Err(err) => {
                sub.note_store_error(&err);
                return;
            }
        };
        let dead = match store::count_plugin_event_deliveries(Some(db), &sub.plugin_id, &sub.spec.id, store::PLUGIN_EVENT_DELIVERY_DEAD) {
            Ok(count) => count,
            Err(err) => {
                sub.note_store_error(&err);
                return;
            }
        };
        sub.durable_pending.store(pending, Ordering::SeqCst);
        sub.dead_letters.store(dead, Ordering::SeqCst);
    }

    /// Go `deliverPluginControlEventBatch`: hands a native plugin several
    /// events in one message: ctx.events holds all of them, ctx.event the
    /// last.
    pub fn deliver_plugin_control_event_batch(&self, sub: &PluginControlEventSubscriptionRuntime, events: Vec<PluginControlBusEvent>) {
        let plugin = self.plugin_by_id(&sub.plugin_id);
        let mut accepted: Vec<PluginControlBusEvent> = Vec::with_capacity(events.len());
        for mut event in events {
            event.subscription_id = sub.spec.id.clone();
            if plugin.id().is_empty() {
                sub.note_result(&event.published_at, Some(&anyhow!("plugin is no longer active")));
            } else if let Err(err) = validate_plugin_event_payload(&sub.spec, &event) {
                sub.note_result(&event.published_at, Some(&anyhow!("event contract validation before delivery: {err:#}")));
            } else if !plugin_event_delivery_allowed(&plugin, &event) {
                sub.note_result(&event.published_at, Some(&anyhow!("event delivery is no longer authorized")));
            } else {
                accepted.push(event);
            }
        }
        let Some(last) = accepted.last().cloned() else { return };
        let result = self.get_plugin_control_vm(&plugin, "worker", &sub.spec.worker).and_then(|vm| {
            vm.run(
                &plugin,
                PluginControlEvent {
                    payload: last.payload.clone(),
                    bus_event: Some(last),
                    bus_events: accepted.clone(),
                    worker: Some(PluginControlWorkerEvent { name: sub.spec.worker.clone(), handler: sub.spec.handler.clone() }),
                    ..PluginControlEvent::kind("event")
                },
                false,
            )
        });
        let err = result.err();
        for event in &accepted {
            sub.note_result(&event.published_at, err.as_ref());
        }
    }

    /// Go `deliverPluginControlEvent`: one event to the subscription's
    /// handler; durable deliveries are then acknowledged or rescheduled.
    pub fn deliver_plugin_control_event(&self, sub: &PluginControlEventSubscriptionRuntime, mut event: PluginControlBusEvent) {
        event.subscription_id = sub.spec.id.clone();
        let delivery_err: Option<anyhow::Error> = match validate_plugin_event_payload(&sub.spec, &event) {
            Err(err) => Some(anyhow!("event contract validation before delivery: {err:#}")),
            Ok(()) => {
                let plugin = self.plugin_by_id(&sub.plugin_id);
                if plugin.id().is_empty() {
                    if event.durable {
                        // No attempt: it stays in the store, for when the
                        // plugin is enabled again.
                        sub.unmark_durable_in_flight(&event.delivery_id);
                        return;
                    }
                    Some(anyhow!("plugin is no longer active"))
                } else if !plugin_event_delivery_allowed(&plugin, &event) {
                    Some(anyhow!("event delivery is no longer authorized"))
                } else {
                    self.get_plugin_control_vm(&plugin, "worker", &sub.spec.worker)
                        .and_then(|vm| {
                            let mut request = PluginControlEvent {
                                payload: event.payload.clone(),
                                bus_event: Some(event.clone()),
                                worker: Some(PluginControlWorkerEvent { name: sub.spec.worker.clone(), handler: sub.spec.handler.clone() }),
                                ..PluginControlEvent::kind("event")
                            };
                            if plugin_uses_native_control(&plugin) {
                                request.bus_events = vec![event.clone()];
                            }
                            vm.run(&plugin, request, false)
                        })
                        .err()
                }
            }
        };
        if !event.durable {
            sub.note_result(&event.published_at, delivery_err.as_ref());
            return;
        }
        self.finish_durable_plugin_event_delivery(sub, &event, delivery_err);
    }

    /// Go `finishDurablePluginEventDelivery`: deletes an acknowledged
    /// delivery, or records the failure with the next retry time (dead
    /// after `max_attempts`).
    pub fn finish_durable_plugin_event_delivery(&self, sub: &PluginControlEventSubscriptionRuntime, event: &PluginControlBusEvent, delivery_err: Option<anyhow::Error>) {
        self.finish_durable_plugin_event_delivery_inner(sub, event, delivery_err);
        sub.unmark_durable_in_flight(&event.delivery_id);
        sub.signal_durable_wake();
    }

    fn finish_durable_plugin_event_delivery_inner(&self, sub: &PluginControlEventSubscriptionRuntime, event: &PluginControlBusEvent, mut delivery_err: Option<anyhow::Error>) {
        let Some(db) = self.db.as_ref() else {
            sub.note_result(&event.published_at, Some(&anyhow!("durable event delivery store is unavailable")));
            return;
        };
        if delivery_err.is_none() {
            let err = match store::delete_plugin_event_delivery(Some(db), &sub.plugin_id, &event.delivery_id) {
                Ok(true) => {
                    sub.durable_pending.fetch_sub(1, Ordering::SeqCst);
                    sub.note_result(&event.published_at, None);
                    return;
                }
                Ok(false) => anyhow!("durable event delivery disappeared before acknowledgement"),
                Err(err) => err,
            };
            delivery_err = Some(anyhow!("acknowledge durable event: {err:#}"));
        }
        let delivery_err = delivery_err.expect("set above");
        let attempt = event.delivery_attempt.max(1);
        let max_attempts = if event.delivery_max_attempts < 1 { sub.spec.max_attempts } else { event.delivery_max_attempts };
        let dead = attempt >= max_attempts;
        let next_attempt = unix_milli_now() + plugin_durable_event_retry_delay(sub.spec.retry_delay_ms, attempt).as_millis() as i64;
        if let Err(err) =
            store::mark_plugin_event_delivery_failure(Some(db), &sub.plugin_id, &event.delivery_id, attempt, next_attempt, dead, &format!("{delivery_err:#}"))
        {
            sub.note_result(&event.published_at, Some(&anyhow!("record durable event failure: {err:#}")));
            return;
        }
        if dead {
            sub.durable_pending.fetch_sub(1, Ordering::SeqCst);
            sub.dead_letters.fetch_add(1, Ordering::SeqCst);
        } else {
            sub.retried.fetch_add(1, Ordering::SeqCst);
        }
        sub.note_result(&event.published_at, Some(&delivery_err));
    }

    /// Go `noteRetriedDeadPluginEvent`: a dead letter an admin or the
    /// plugin queued again.
    pub fn note_retried_dead_plugin_event(&self, item: &store::PluginEventDelivery) {
        let subscriptions = self.ext.events.subscriptions.lock();
        if let Some(sub) = subscriptions.get(&subscription_key(&item.plugin_id, &item.subscription_id)) {
            decrement_plugin_event_counter(&sub.dead_letters);
            sub.durable_pending.fetch_add(1, Ordering::SeqCst);
            sub.signal_durable_wake();
        }
    }

    /// Go `noteDiscardedPluginEvent`.
    pub fn note_discarded_plugin_event(&self, item: &store::PluginEventDelivery) {
        let subscriptions = self.ext.events.subscriptions.lock();
        if let Some(sub) = subscriptions.get(&subscription_key(&item.plugin_id, &item.subscription_id)) {
            sub.unmark_durable_in_flight(&item.delivery_id);
            match item.status.as_str() {
                store::PLUGIN_EVENT_DELIVERY_PENDING => decrement_plugin_event_counter(&sub.durable_pending),
                store::PLUGIN_EVENT_DELIVERY_DEAD => decrement_plugin_event_counter(&sub.dead_letters),
                _ => {}
            }
            sub.signal_durable_wake();
        }
    }

    /// Go `stopAllPluginEventSubscriptions`.
    pub fn stop_all_plugin_event_subscriptions(&self) {
        let stopped: Vec<Arc<PluginControlEventSubscriptionRuntime>> = self.ext.events.subscriptions.lock().drain().map(|(_, sub)| sub).collect();
        for sub in stopped {
            sub.stop_runtime();
        }
    }

    /// Go `publishPluginControlEvent`: matches the publication against the
    /// running subscriptions; volatile ones are queued (or dropped when
    /// full), durable ones are written to the store first.
    pub fn publish_plugin_control_event(&self, mut publication: PluginControlEventPublication) -> PluginControlEventPublishResult {
        let mut result = PluginControlEventPublishResult::default();
        if !valid_plugin_event_topic(&publication.topic)
            || publication.payload.len() as i64 > PLUGIN_EVENT_MAX_PAYLOAD_BYTES
            || !json::valid(&publication.payload)
        {
            return result;
        }
        let (plugins, closed) = {
            let st = self.mu.lock();
            (st.plugins.clone().unwrap_or_default(), st.closed)
        };
        if closed {
            return result;
        }
        if publication.schema_version == 0 {
            publication.schema_version = 1;
        }
        if publication.schema_version < 1 || publication.schema_version > PLUGIN_SCHEMA_MAX_VERSION {
            return result;
        }
        let record_key = if publication.topic == PLUGIN_EVENT_TOPIC_RESOURCE_CHANGED { plugin_event_record_key(&publication.payload) } else { String::new() };
        let event = PluginControlBusEvent {
            topic: publication.topic,
            sequence: self.next_plugin_event_sequence(),
            published_at: published_at_now(),
            source_plugin: publication.source_plugin,
            target_plugin: publication.target_plugin,
            resource_id: publication.resource_id,
            schema_version: publication.schema_version,
            record_key,
            payload: publication.payload,
            ..Default::default()
        };
        let subscriptions = self.ext.events.subscriptions.lock();
        let mut durable: Vec<PluginDurableEventTarget> = Vec::new();
        for sub in subscriptions.values() {
            let Some(plugin) = plugins.get(&sub.plugin_id) else { continue };
            if sub.is_stopped() || !plugin_event_subscription_matches(&sub.spec, &event.topic) || !plugin_event_delivery_allowed(plugin, &event) {
                continue;
            }
            result.matched += 1;
            if let Err(err) = validate_plugin_event_payload(&sub.spec, &event) {
                sub.note_rejection(&event.published_at, Some(&err));
                result.rejected += 1;
                continue;
            }
            if sub.spec.delivery == PLUGIN_EVENT_DELIVERY_DURABLE {
                let delivery_id = match new_plugin_package_id() {
                    Ok(id) => id,
                    Err(err) => {
                        sub.note_rejection(&event.published_at, Some(&anyhow!("create durable event id: {err:#}")));
                        result.rejected += 1;
                        continue;
                    }
                };
                let durable_event = PluginControlBusEvent {
                    delivery_id: delivery_id.clone(),
                    delivery_attempt: 1,
                    delivery_max_attempts: sub.spec.max_attempts,
                    durable: true,
                    ..event.clone()
                };
                durable.push(PluginDurableEventTarget {
                    sub: sub.clone(),
                    event: durable_event,
                    item: store::PluginEventDelivery {
                        delivery_id,
                        plugin_id: sub.plugin_id.clone(),
                        subscription_id: sub.spec.id.clone(),
                        topic: event.topic.clone(),
                        sequence: event.sequence,
                        published_at: event.published_at.clone(),
                        source_plugin: event.source_plugin.clone(),
                        target_plugin: event.target_plugin.clone(),
                        resource_id: event.resource_id.clone(),
                        schema_version: event.schema_version,
                        payload_json: String::from_utf8_lossy(&event.payload).into_owned(),
                        max_attempts: sub.spec.max_attempts,
                        next_attempt_unix_ms: unix_milli_now(),
                        ..Default::default()
                    },
                });
                continue;
            }
            if sub.is_stopped() {
                continue;
            }
            match sub.try_send(event.clone()) {
                SendOutcome::Queued => {
                    sub.enqueued.fetch_add(1, Ordering::SeqCst);
                    result.enqueued += 1;
                }
                // The event it stands for is already counted.
                SendOutcome::Replaced => result.enqueued += 1,
                SendOutcome::Full => {
                    sub.dropped.fetch_add(1, Ordering::SeqCst);
                    result.dropped += 1;
                    if plugin_event_topic_requires_net_admin(&event.topic) {
                        sub.lost.store(true, Ordering::SeqCst);
                    }
                }
            }
        }
        if durable.is_empty() {
            return result;
        }
        let items: Vec<store::PluginEventDelivery> = durable.iter().map(|target| target.item.clone()).collect();
        for target in &durable {
            target.sub.claim_new_durable_event(&target.item.delivery_id);
        }
        if let Err(err) = store::create_plugin_event_deliveries(self.db.as_ref(), &items, PLUGIN_EVENT_DURABLE_PER_PLUGIN_MAX, PLUGIN_EVENT_DURABLE_GLOBAL_MAX) {
            let err = anyhow!("persist durable event: {err:#}");
            for target in &durable {
                target.sub.release_new_durable_event(&target.item.delivery_id);
                target.sub.note_rejection(&event.published_at, Some(&err));
            }
            result.rejected += durable.len() as i64;
            return result;
        }
        result.persisted = durable.len() as i64;
        for target in durable {
            if target.sub.enqueue_claimed_durable_event(target.event) {
                result.enqueued += 1;
            } else {
                result.deferred += 1;
                target.sub.signal_durable_wake();
            }
        }
        drop(subscriptions);
        result
    }

    /// Go `nextPluginEventSequence`.
    pub fn next_plugin_event_sequence(&self) -> u64 {
        self.ext.events.sequence.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Go `pluginEventBusSnapshot`: the plugin's subscriptions and their
    /// counters, sorted by id.
    pub fn plugin_event_bus_snapshot(&self, plugin_id: &str) -> PluginEventBusState {
        let mut state = PluginEventBusState::default();
        let mut items: Vec<PluginEventSubscriptionState> = Vec::new();
        {
            let subscriptions = self.ext.events.subscriptions.lock();
            for sub in subscriptions.values() {
                if sub.plugin_id != plugin_id {
                    continue;
                }
                let (last_event_at, last_error) = {
                    let last = sub.last.lock();
                    (last.event_at.clone(), last.error.clone())
                };
                let snapshot = PluginEventSubscriptionState {
                    id: sub.spec.id.clone(),
                    topic: sub.spec.topic.clone(),
                    r#match: sub.spec.r#match.clone(),
                    worker: sub.spec.worker.clone(),
                    handler: sub.spec.handler.clone(),
                    delivery: sub.spec.delivery.clone(),
                    schema_version: sub.spec.schema_version,
                    schema_digest: sub.spec.schema_digest.clone(),
                    pending: sub.queue_len() as i64,
                    queue_size: sub.queue_capacity() as i64,
                    enqueued: sub.enqueued.load(Ordering::SeqCst),
                    delivered: sub.delivered.load(Ordering::SeqCst),
                    dropped: sub.dropped.load(Ordering::SeqCst),
                    rejected: sub.rejected.load(Ordering::SeqCst),
                    errors: sub.errors.load(Ordering::SeqCst),
                    retried: sub.retried.load(Ordering::SeqCst),
                    durable_pending: sub.durable_pending.load(Ordering::SeqCst),
                    dead_letters: sub.dead_letters.load(Ordering::SeqCst),
                    last_event_at,
                    last_error,
                };
                state.subscription_count += 1;
                state.pending += snapshot.pending;
                state.queue_capacity += snapshot.queue_size;
                state.enqueued += snapshot.enqueued;
                state.delivered += snapshot.delivered;
                state.dropped += snapshot.dropped;
                state.rejected += snapshot.rejected;
                state.errors += snapshot.errors;
                state.retried += snapshot.retried;
                state.durable_pending += snapshot.durable_pending;
                state.dead_letters += snapshot.dead_letters;
                items.push(snapshot);
            }
        }
        items.sort_by(|left, right| left.id.cmp(&right.id));
        if !items.is_empty() {
            state.subscriptions = GoSlice::from_vec(items);
        }
        state
    }

    /// Go `publishPluginSystemEvent`: a Veer event with `payload` as JSON.
    pub fn publish_plugin_system_event<P: json::Marshal + ?Sized>(&self, topic: &str, target_plugin: &str, resource_id: &str, payload: &P) {
        let raw = match json::marshal(payload) {
            Ok(raw) => raw,
            Err(err) => {
                log::printf!("plugin event {} marshal failed: {}", topic, err);
                return;
            }
        };
        if raw.len() as i64 > PLUGIN_EVENT_MAX_PAYLOAD_BYTES {
            return;
        }
        self.publish_plugin_control_event(PluginControlEventPublication {
            topic: normalize_plugin_event_topic(topic),
            source_plugin: "veer".to_string(),
            target_plugin: target_plugin.to_string(),
            resource_id: resource_id.to_string(),
            schema_version: 1,
            payload: raw,
        });
    }

    /// Go `pluginEventTopicSubscribed`: whether any running subscription
    /// matches `topic`.
    pub fn plugin_event_topic_subscribed(&self, topic: &str) -> bool {
        let topic = normalize_plugin_event_topic(topic);
        self.ext.events.subscriptions.lock().values().any(|sub| !sub.is_stopped() && plugin_event_subscription_matches(&sub.spec, &topic))
    }
}

/// Go `reconcilePluginEventSubscriptions`: keeps unchanged subscriptions
/// running, stops removed or changed ones and starts new ones (each with
/// a resync on network topics: changes made before it existed were never
/// published to it).
pub fn reconcile_plugin_event_subscriptions(rt: &PluginControlManager, plugins: &BTreeMap<String, LoadedPlugin>) {
    let mut desired: HashMap<String, (String, PluginEventSubscription)> = HashMap::new();
    for (plugin_id, plugin) in plugins {
        if !plugin_control_has_permission(plugin, "event") || !plugin_handles_async_events(plugin) {
            continue;
        }
        for spec in plugin.event_subscriptions.iter() {
            desired.insert(subscription_key(plugin_id, &spec.id), (plugin_id.clone(), spec.clone()));
        }
    }
    let mut stopped: Vec<Arc<PluginControlEventSubscriptionRuntime>> = Vec::new();
    let mut started: Vec<Arc<PluginControlEventSubscriptionRuntime>> = Vec::new();
    {
        let mut subscriptions = rt.ext.events.subscriptions.lock();
        let keys: Vec<String> = subscriptions.keys().cloned().collect();
        for key in keys {
            let current = subscriptions.get(&key).expect("listed above").clone();
            if let Some((_, spec)) = desired.get(&key) {
                if plugin_event_subscription_equal(&current.spec, spec) {
                    desired.remove(&key);
                    continue;
                }
            }
            subscriptions.remove(&key);
            stopped.push(current);
        }
        for (key, (plugin_id, spec)) in desired {
            let sub = PluginControlEventSubscriptionRuntime::new(&plugin_id, spec);
            // Counted before anything can be published to it, which takes
            // this lock too: a delivery stored meanwhile would count twice
            // or not at all.
            rt.initialize_durable_plugin_event_subscription(&sub);
            subscriptions.insert(key, sub.clone());
            started.push(sub);
        }
    }
    for sub in stopped {
        sub.stop_runtime();
    }
    for sub in started {
        // Changes made before the subscription existed (during start-up,
        // reconcile or an upgrade) were never published to it.
        rt.queue_plugin_net_resync(&sub, "subscription_started");
        spawn_plugin_event_subscription(rt, sub);
    }
}

/// Go `publishPluginResourceChanged`: `resource.changed` for a record
/// written by `source_plugin` (nothing without a runtime).
pub fn publish_plugin_resource_changed(
    rt: Option<&PluginControlManager>,
    source_plugin: &str,
    plugin: &LoadedPlugin,
    resource: &PluginResource,
    operation: &str,
    key: &str,
) {
    let Some(rt) = rt else { return };
    let payload: BTreeMap<String, GoValue> = [
        ("plugin_id".to_string(), GoValue::from(plugin.id())),
        ("resource_id".to_string(), GoValue::from(resource.id.as_str())),
        ("operation".to_string(), GoValue::from(operation)),
        ("key".to_string(), GoValue::from(key)),
    ]
    .into_iter()
    .collect();
    let raw = json::marshal(&GoValue::Object(payload)).unwrap_or_default();
    rt.publish_plugin_control_event(PluginControlEventPublication {
        topic: PLUGIN_EVENT_TOPIC_RESOURCE_CHANGED.to_string(),
        source_plugin: source_plugin.to_string(),
        target_plugin: plugin.id().to_string(),
        resource_id: resource.id.clone(),
        schema_version: 1,
        payload: raw,
    });
}

/// Go `publishPluginLifecycleChanges`: `plugin.lifecycle` for every plugin
/// that was activated, deactivated or updated, in plugin id order.
pub fn publish_plugin_lifecycle_changes(rt: &PluginControlManager, previous: Option<&BTreeMap<String, LoadedPlugin>>, current: &BTreeMap<String, LoadedPlugin>) {
    let empty = BTreeMap::new();
    let previous = previous.unwrap_or(&empty);
    let mut ids: Vec<&String> = previous.keys().chain(current.keys()).collect();
    ids.sort();
    ids.dedup();
    for id in ids {
        let before = previous.get(id);
        let after = current.get(id);
        let operation = match (before, after) {
            (None, Some(_)) => "activated",
            (Some(_), None) => "deactivated",
            (Some(before), Some(after)) if before.version() != after.version() || before.source_fingerprint != after.source_fingerprint => "updated",
            _ => continue,
        };
        let version = match after {
            Some(after) => after.version().to_string(),
            None => before.map(|before| before.version().to_string()).unwrap_or_default(),
        };
        let payload: BTreeMap<String, GoValue> = [
            ("plugin_id".to_string(), GoValue::from(id.as_str())),
            ("operation".to_string(), GoValue::from(operation)),
            ("version".to_string(), GoValue::from(version.as_str())),
        ]
        .into_iter()
        .collect();
        rt.publish_plugin_system_event(PLUGIN_EVENT_TOPIC_PLUGIN_LIFECYCLE, id, "", &GoValue::Object(payload));
    }
}

impl ProcessManager {
    /// Go `(*ProcessManager).publishPluginSystemEvent`.
    pub fn publish_plugin_system_event<P: json::Marshal + ?Sized>(&self, topic: &str, target_plugin: &str, resource_id: &str, payload: &P) {
        if let Some(rt) = self.plugin_control_runtime().and_then(|runtime| runtime.as_plugin_control_manager()) {
            rt.publish_plugin_system_event(topic, target_plugin, resource_id, payload);
        }
    }

    /// Go `publishPluginNetResync`: tells network subscribers that events
    /// may have been lost, so they rebuild from the kernel state.
    pub fn publish_plugin_net_resync(&self, reason: &str) {
        self.publish_plugin_system_event_for(PLUGIN_EVENT_TOPIC_NET_LINK, || {
            GoValue::Object([("operation".to_string(), GoValue::from(PLUGIN_EVENT_NET_RESYNC)), ("reason".to_string(), GoValue::from(reason))].into())
        });
    }

    /// Go `publishPluginSystemEventFor`: publishes the payload built by
    /// `build`, calling it only when some plugin subscribes to `topic`:
    /// building a netlink payload looks the interface up, once per
    /// neighbour or route change.
    pub fn publish_plugin_system_event_for<F: FnOnce() -> GoValue>(&self, topic: &str, build: F) {
        let Some(rt) = self.plugin_control_runtime().and_then(|runtime| runtime.as_plugin_control_manager()) else { return };
        if !rt.plugin_event_topic_subscribed(topic) {
            return;
        }
        rt.publish_plugin_system_event(topic, "", "", &build());
    }
}

/// Items of other groups' Go files the event bus uses.
pub mod pending {
    /// Go `validatePluginPackageID` (plugin_package_stage.go, 3c-12).
    pub use crate::plugin_package_stage::validate_plugin_package_id;
}

#[cfg(test)]
mod tests;
