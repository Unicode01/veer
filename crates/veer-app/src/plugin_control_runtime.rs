//! Port of internal/app/plugin_control_runtime.go: the plugin control
//! runtime (`pluginControlManager`), its per-plugin execution queues
//! (`pluginControlVM`), the host API bindings every plugin handler calls
//! (`pluginControlHost`), timers, workers and the handler contexts.
//!
//! # Concurrency model
//!
//! Go ran each `pluginControlVM` as one goroutine with a 64-slot request
//! channel. Here each VM is one OS thread ([`vm`]) with a bounded queue
//! (a mutex-guarded deque of 64 requests and a condition variable), for the
//! same reasons Go used a goroutine: a handler blocks (the store, a native
//! worker exchange, a script engine), and the VM must serialise one plugin's
//! handlers. A tokio task would have to move every handler to a blocking
//! thread anyway.
//!
//! A handler can call the host, and the host can run a nested handler of
//! the same plugin (an own `runtime_apply` resource written with
//! `apply=true` runs `onResourceApply` before the call returns). Go relied
//! on re-entrancy through the same goroutine; the nested handler here also
//! runs on the VM's own thread, through the host's remote event invoker,
//! never through the queue, so it cannot wait for itself. Nested events are
//! bounded (16, recursion on the same event key rejected) as in Go.
//! Calls into another plugin (`worker.call`, `plugins.actions.call`) go
//! through that plugin's queue; the synchronous call graph rejects cycles
//! and every wait is bounded by Go's timeouts (handler 20 s, queue and lock
//! 22 s), with the same error texts.
//!
//! Locks follow Go's: `mu` (plugins, VMs, timers, snapshot), `queue_mu`
//! (worker queue budgets), `enabled_mu`, `migration_mu`; none is held while
//! a handler runs or while a VM stops.
//!
//! Host methods whose bodies live in other groups' Go files are registered
//! in the method table with their permission and phase gates, and panic
//! with `RIIR-NEEDS(<group>)` after the gates (see `pending`).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::json::{self, GoValue, RawJson};
use veer_gocompat::log;
use veer_gocompat::time::GoTime;
use veer_store::Db;

use crate::config::go_trim_space;
use crate::gosync::Mutex;
use crate::model::{
    Config, LoadedPlugin, PluginAction, PluginCatalog, PluginControlWorkerQueueState, PluginEBPFStateMigration, PluginResource,
    PluginResourceRecord, PluginRuntimeState, PluginRuntimeSurface,
};
use crate::plugin_compatibility::{plugin_catalog_execution_indexes, plugin_map_execution_order, plugin_required_dependency_failure};
use crate::plugin_manifest::pending::{
    plugin_control_has_permission, PLUGIN_CONTROL_MAX_SIZE, PLUGIN_RUNTIME_MODE_CONTROL, PLUGIN_RUNTIME_MODE_ERROR, PLUGIN_RUNTIME_MODE_REGISTERED,
    PLUGIN_STATUS_ACTIVE,
};
use crate::plugin_paths::{read_bounded_regular_file_at_path, read_plugin_rooted_regular_file};

mod host;
mod methods;
pub mod pending;
mod timers;
mod vm;

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
#[cfg(all(test, target_os = "linux"))]
mod integration_linux_tests;

pub(crate) use host::{throwf, GO_NIL_DEREFERENCE};
pub(crate) use timers::clear_plugin_timers_locked;
pub use host::{
    decode_plugin_control_hex_bytes, delete_plugin_control_record, format_plugin_control_mac, parse_plugin_control_ether_type,
    parse_plugin_control_mac, parse_plugin_control_uint, upsert_plugin_control_record, valid_plugin_control_handler_name, HostResult,
    PluginControlHost, PluginControlHostState, RemoteEventInvoker,
};
pub use pending::{err_plugin_runtime_target_not_loaded, is_plugin_runtime_target_not_loaded, PluginRuntimeSnapshot, PluginRuntimeTargetNotLoaded};
pub use timers::{PluginControlTimerKey, PluginControlTimerOperation, PluginControlTimerSpec};
pub use vm::{
    new_plugin_control_request_state, plugin_control_vm_key, quote_to_ascii, Latch, PluginControlRequest, PluginControlRequestState, PluginControlResult,
    PluginControlVM, PluginControlWorkerKey,
};

// ---- constants ----

/// getPluginControlVM mode for worker.dispatch of a native plugin.
pub const PLUGIN_CONTROL_NATIVE_DISPATCH_MODE: &str = "native_dispatch";
pub const PLUGIN_CONTROL_KV_RESOURCE_ID: &str = "__kv";
pub const PLUGIN_CONTROL_SECRET_RESOURCE_ID: &str = "__secret";
pub const PLUGIN_CONTROL_TIMEOUT: Duration = Duration::from_secs(20);
pub const PLUGIN_CONTROL_MAX_SECRET_BYTES: usize = 2 << 20;
pub const PLUGIN_CONTROL_MAX_SECRETS: i64 = 128;
pub const PLUGIN_CONTROL_MAX_KV_RECORDS: i64 = 1024;
pub const PLUGIN_CONTROL_MAX_KV_RECORD_BYTES: usize = 64 << 10;
pub const PLUGIN_CONTROL_MAX_LOG_MESSAGE_BYTES: usize = 4096;
pub const PLUGIN_CONTROL_MAX_RANDOM_BYTES: i64 = 1024;
pub const PLUGIN_CONTROL_MAX_TIMER_PAYLOAD_BYTES: usize = 16 << 10;
pub const PLUGIN_CONTROL_MAX_TIMERS_PER_PLUGIN: usize = 64;
pub const PLUGIN_CONTROL_MIN_TIMER_DELAY: Duration = Duration::from_millis(10);
pub const PLUGIN_CONTROL_MAX_TIMER_DELAY: Duration = Duration::from_secs(24 * 60 * 60);
/// When a one-shot timer that could not run comes due again. Not in Go.
pub const PLUGIN_CONTROL_TIMER_RETRY_DELAY: Duration = Duration::from_secs(5);
pub const PLUGIN_CONTROL_EXECUTION_LOCK_TIMEOUT: Duration = Duration::from_secs(22);
pub const PLUGIN_CONTROL_QUEUE_SIZE: usize = 64;
pub const PLUGIN_CONTROL_WORKER_QUEUE_SIZE: usize = 64;
pub const PLUGIN_CONTROL_MAX_WORKERS_PER_PLUGIN: usize = 16;
pub const PLUGIN_CONTROL_WORKER_MAX_PAYLOAD_BYTES: usize = 1 << 20;
pub const PLUGIN_CONTROL_WORKER_MAX_PENDING: i64 = 256;
pub const PLUGIN_CONTROL_WORKER_MAX_PENDING_BYTES: i64 = 16 << 20;
pub const PLUGIN_CONTROL_QUERY_MAX_RESULT_BYTES: usize = 64 << 10;
pub const PLUGIN_CONTROL_UPGRADE_MAX_STATE_BYTES: usize = 256 << 10;
pub const PLUGIN_CONTROL_MAX_CALL_STACK_DEPTH: usize = 512;
pub const PLUGIN_CONTROL_MAX_NESTED_EVENTS: usize = 16;
pub const PLUGIN_CONTROL_TIMER_KIND_TIMEOUT: &str = "timeout";
pub const PLUGIN_CONTROL_TIMER_KIND_INTERVAL: &str = "interval";
pub const PLUGIN_CONTROL_TIMER_OPERATION_SET: &str = "set";
pub const PLUGIN_CONTROL_TIMER_OPERATION_CLEAR: &str = "clear";
pub const PLUGIN_CONTROL_TIMER_RUNTIME_TARGET: &str = "timer";
pub const PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_ERR: &str = "error";
pub const PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_OK: &str = "completed";

/// Go `pluginControlReservedMapNames` (name -> what Veer uses it for).
pub const PLUGIN_CONTROL_RESERVED_MAP_NAMES: &[(&str, &str)] = &[
    ("tc_prog_chain_v4", "shared Veer TC tail-call chain"),
    ("tc_plugin_hooks_v4", "host-managed Veer TC plugin hook slots"),
    ("tc_plugin_config_v4", "shared Veer TC pipeline configuration"),
    ("tc_plugin_interfaces_v4", "shared Veer TC interface masks"),
    ("tc_dispatch_scratch_v4", "shared Veer TC dispatch scratch"),
    ("tc_dispatch_scratch_v6", "shared Veer TC IPv6 dispatch scratch"),
    ("tc_plugin_ctx_v4", "shared Veer TC packet context"),
    ("tc_plugin_ctx_v6", "shared Veer TC IPv6 packet context"),
    ("tc_plugin_metrics", "shared Veer TC plugin metrics"),
    ("tc_packet_meta_bindings_v1", "host-managed Veer packet metadata bindings"),
    ("tc_packet_meta_generation_v4", "shared Veer IPv4 packet metadata generation"),
    ("tc_packet_meta_generation_v6", "shared Veer IPv6 packet metadata generation"),
    ("tc_packet_meta_v4", "shared Veer IPv4 packet metadata"),
    ("tc_packet_meta_v6", "shared Veer IPv6 packet metadata"),
    ("xdp_prog_chain", "shared XDP tail-call chain"),
    ("xdp_plugin_hooks", "host-managed XDP plugin hook slots"),
];

/// What Veer reserves `name` for, if it is one of
/// `pluginControlReservedMapNames`.
pub fn plugin_control_reserved_map_reason(name: &str) -> Option<&'static str> {
    PLUGIN_CONTROL_RESERVED_MAP_NAMES.iter().find(|(reserved, _)| *reserved == name).map(|(_, reason)| *reason)
}

/// Whether `name` is in Go `pluginControlReservedMapNames`.
pub fn plugin_control_reserved_map_name(name: &str) -> bool {
    plugin_control_reserved_map_reason(name).is_some()
}

// ---- errors ----

/// Go `errPluginControlDisabledByState`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PluginControlDisabledByState;

impl std::fmt::Display for PluginControlDisabledByState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("plugin is disabled")
    }
}

impl std::error::Error for PluginControlDisabledByState {}

/// Go `errors.Is(err, errPluginControlDisabledByState)`.
pub fn is_plugin_control_disabled_by_state(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        e.downcast_ref::<PluginControlDisabledByState>().is_some()
            || e.downcast_ref::<GoWrapError>().is_some_and(|w| w.sentinel == GoSentinel::DisabledByState)
    })
}

/// The Go sentinels a wrapped error can carry (see [`GoWrapError`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoSentinel {
    TargetNotLoaded,
    DisabledByState,
}

/// Go `fmt.Errorf("...%w...", sentinel)`: the full text Go prints, and the
/// sentinel `errors.Is` finds. The text already contains the sentinel's, so
/// the sentinel is not exposed as a `source` (`{:#}` prints the text once).
#[derive(Debug, Clone)]
pub struct GoWrapError {
    pub text: String,
    pub sentinel: GoSentinel,
}

impl std::fmt::Display for GoWrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for GoWrapError {}

/// `fmt.Errorf("%w: %s", errPluginRuntimeTargetNotLoaded, detail)` (for
/// the native engine, 3c-4, and the eBPF map lookups, 3c-10).
pub fn wrap_target_not_loaded(detail: &str) -> anyhow::Error {
    anyhow::Error::new(GoWrapError { text: format!("{PluginRuntimeTargetNotLoaded}: {detail}"), sentinel: GoSentinel::TargetNotLoaded })
}

// ---- events ----

/// Go `pluginControlEvent`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlEvent {
    pub kind: String,
    pub resource: Option<PluginResource>,
    pub migration: Option<PluginControlResourceMigrationEvent>,
    pub ebpf_migration: Option<PluginControlEBPFStateMigrationEvent>,
    pub action: Option<PluginAction>,
    pub timer: Option<PluginControlTimerSpec>,
    pub records: Vec<PluginResourceRecord>,
    pub payload: Vec<u8>,
    pub worker: Option<PluginControlWorkerEvent>,
    pub upgrade: Option<PluginControlUpgradeEvent>,
    pub bus_event: Option<pending::PluginControlBusEvent>,
    /// The batch a native plugin receives in one message; the last one is
    /// also `bus_event`.
    pub bus_events: Vec<pending::PluginControlBusEvent>,
    pub socket_event: Option<pending::PluginControlSocketEvent>,
    pub reason: String,

    pub bypass_upgrade_gate: bool,
    pub inherit_upgrade_gate: bool,
    pub resource_mutation_transaction: String,
    /// Who asked for an action (not in Go): `ctx.request` of `onAction`.
    pub request: Option<PluginCallRequest>,
}

/// Who asked for a plugin action (not in Go), passed to `onAction` as
/// `ctx.request`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginCallRequest {
    /// "api" (the panel or an API client over the network), "cli" (the
    /// local API socket) or "internal" (the daemon or another plugin).
    pub source: String,
    /// Read-only mode applies to this call: the plugin must not change
    /// anything.
    pub read_only: bool,
}

thread_local! {
    static PLUGIN_CALL_REQUEST: std::cell::RefCell<Option<PluginCallRequest>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f` with `request` as the request of the plugin actions it starts
/// on this thread (the API handlers call the runtime synchronously).
pub fn with_plugin_call_request<R>(request: PluginCallRequest, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<PluginCallRequest>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            PLUGIN_CALL_REQUEST.with(|cell| *cell.borrow_mut() = previous);
        }
    }
    let previous = PLUGIN_CALL_REQUEST.with(|cell| cell.borrow_mut().replace(request));
    let _restore = Restore(previous);
    f()
}

/// The request [`with_plugin_call_request`] set on this thread.
pub fn current_plugin_call_request() -> Option<PluginCallRequest> {
    PLUGIN_CALL_REQUEST.with(|cell| cell.borrow().clone())
}

impl PluginControlEvent {
    /// An event of `kind` with nothing else set.
    pub fn kind(kind: &str) -> PluginControlEvent {
        PluginControlEvent { kind: kind.to_string(), ..Default::default() }
    }
}

/// Go `pluginControlResourceMigrationEvent`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlResourceMigrationEvent {
    pub from_version: i64,
    pub to_version: i64,
    pub from_digest: String,
    pub to_digest: String,
}

/// Go `pluginControlEBPFStateMigrationEvent`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlEBPFStateMigrationEvent {
    pub migration: PluginEBPFStateMigration,
    pub protocol_version: i64,
    pub batch: i64,
    pub cursor: String,
    pub max_entries: i64,
    pub max_bytes: i64,
}

/// Go `pluginControlWorkerEvent`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlWorkerEvent {
    pub name: String,
    pub handler: String,
}

/// Go `pluginControlUpgradeEvent`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlUpgradeEvent {
    pub phase: String,
    pub scope: String,
    pub worker_name: String,
    pub from_version: String,
    pub to_version: String,
    pub state: GoValue,
    /// Go `[]map[string]any` (None is Go's nil slice, `null` in JSON).
    pub timers: Option<Vec<GoValue>>,
    pub sockets: Option<Vec<GoValue>>,
}

// ---- interfaces ----

/// Go `pluginRuntimeDataApplier`.
pub trait PluginRuntimeDataApplier: Send + Sync {
    fn apply_plugin_resource_data(&self, plugin: &LoadedPlugin, resource: &PluginResource, records: &[PluginResourceRecord]) -> Result<()>;
    fn apply_plugin_action(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()>;
    /// Whether this applier is the control runtime itself (Go compares the
    /// interface value with `rt`).
    fn is_plugin_control_manager(&self) -> bool {
        false
    }
}

/// Go `pluginControlRuntime`.
pub trait PluginControlRuntime: PluginRuntimeDataApplier {
    fn reconcile(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot;
    fn snapshot(&self) -> PluginRuntimeSnapshot;
    fn query_plugin_action(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<GoValue>;
    fn close(&self) -> Result<()>;
    /// Go's type assertion `runtime.(*pluginControlManager)`.
    fn as_plugin_control_manager(&self) -> Option<&PluginControlManager> {
        None
    }
    /// `runtime.(pluginResourceMigrationTransactionRuntime)`.
    fn as_resource_migration_transaction_runtime(&self) -> Option<&dyn crate::plugin_resource_migration::PluginResourceMigrationTransactionRuntime> {
        self.as_plugin_control_manager().map(|manager| manager as _)
    }
    /// `runtime.(pluginControlEBPFStateMigrator)`.
    fn as_ebpf_state_migrator(&self) -> Option<&dyn crate::plugin_state_map_migration::PluginControlEBPFStateMigrator> {
        self.as_plugin_control_manager().map(|manager| manager as _)
    }
    /// `runtime.(pluginControlPostDataplaneReconciler)`.
    fn as_post_dataplane_reconciler(&self) -> Option<&dyn PluginControlPostDataplaneReconciler> {
        self.as_plugin_control_manager().map(|manager| manager as _)
    }
    /// `runtime.(pluginControlRingReconciler)`.
    fn as_ring_reconciler(&self) -> Option<&dyn PluginControlRingReconciler> {
        self.as_plugin_control_manager().map(|manager| manager as _)
    }
}

/// Go `pluginControlPostDataplaneReconciler`: replays runtime resources
/// once the dataplanes are up; the failures by plugin (None for none).
pub trait PluginControlPostDataplaneReconciler {
    fn reapply_plugin_runtime_resources_after_dataplane(&self, catalog: &PluginCatalog, snapshot: &PluginRuntimeSnapshot) -> Option<BTreeMap<String, anyhow::Error>>;
}

impl PluginControlPostDataplaneReconciler for PluginControlManager {
    fn reapply_plugin_runtime_resources_after_dataplane(&self, catalog: &PluginCatalog, snapshot: &PluginRuntimeSnapshot) -> Option<BTreeMap<String, anyhow::Error>> {
        PluginControlManager::reapply_plugin_runtime_resources_after_dataplane(self, catalog, snapshot)
    }
}

/// Go `pluginControlRingReconciler`.
pub trait PluginControlRingReconciler {
    fn reconcile_plugin_ring_subscriptions_after_dataplane(&self, snapshot: &PluginRuntimeSnapshot);
}

impl PluginControlRingReconciler for PluginControlManager {
    fn reconcile_plugin_ring_subscriptions_after_dataplane(&self, snapshot: &PluginRuntimeSnapshot) {
        PluginControlManager::reconcile_plugin_ring_subscriptions_after_dataplane(self, snapshot)
    }
}

/// Go `disabledPluginControlRuntime`.
#[derive(Debug, Default)]
pub struct DisabledPluginControlRuntime;

impl PluginRuntimeDataApplier for DisabledPluginControlRuntime {
    fn apply_plugin_resource_data(&self, _: &LoadedPlugin, _: &PluginResource, _: &[PluginResourceRecord]) -> Result<()> {
        Err(err_plugin_runtime_target_not_loaded())
    }
    fn apply_plugin_action(&self, _: &LoadedPlugin, _: &PluginAction, _: &[u8]) -> Result<()> {
        Err(err_plugin_runtime_target_not_loaded())
    }
}

impl PluginControlRuntime for DisabledPluginControlRuntime {
    fn reconcile(&self, _: &PluginCatalog) -> PluginRuntimeSnapshot {
        PluginRuntimeSnapshot::default()
    }
    fn snapshot(&self) -> PluginRuntimeSnapshot {
        PluginRuntimeSnapshot::default()
    }
    fn query_plugin_action(&self, _: &LoadedPlugin, _: &PluginAction, _: &[u8]) -> Result<GoValue> {
        Err(err_plugin_runtime_target_not_loaded())
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

/// Go `pluginEBPFMapController`.
pub trait PluginEBPFMapController: Send + Sync {
    fn get_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<u8>>;
    fn put_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8], value: &[u8]) -> Result<()>;
    fn delete_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<()>;
    fn clear_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> Result<()>;
}

/// Go `pluginEBPFPerCPUMapController`.
pub trait PluginEBPFPerCPUMapController: Send + Sync {
    fn get_plugin_map_per_cpu_values(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<Vec<u8>>>;
}

/// Go `pluginRuntimeDataApplierProvider`.
pub trait PluginRuntimeDataApplierProvider: Send + Sync {
    fn plugin_runtime_data_appliers(&self) -> Vec<Arc<dyn PluginRuntimeDataApplier>>;
}

/// Go `pluginResourceRuntimeUpdateProvider`.
pub trait PluginResourceRuntimeUpdateProvider: Send + Sync {
    fn apply_plugin_resource_runtime_update(&self, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<()>;
}

/// Go `pluginActionRuntimeUpdateProvider`.
pub trait PluginActionRuntimeUpdateProvider: Send + Sync {
    fn apply_plugin_action_runtime_update(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()>;
}

/// Go `pluginResourceControlReconcileProvider` (asserted on the update
/// provider).
pub trait PluginResourceControlReconcileProvider: Send + Sync {
    fn apply_plugin_resource_reconcile_from_control(&self, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<()>;
}

/// Go's `mapController` argument of `newPluginControlRuntime` and the
/// interfaces Go asserts on it. Each is optional, as each assertion could
/// fail.
#[derive(Clone, Default)]
pub struct PluginControlControllers {
    pub map: Option<Arc<dyn PluginEBPFMapController>>,
    pub per_cpu: Option<Arc<dyn PluginEBPFPerCPUMapController>>,
    pub scan: Option<Arc<dyn pending::PluginEBPFMapScanController>>,
    pub ring_read: Option<Arc<dyn pending::PluginEBPFRingReadController>>,
    /// Not in Go: opens plugin maps for `ebpf.mapOpen`.
    pub open: Option<Arc<dyn crate::plugin_ebpf_maps::PluginEBPFMapOpenController>>,
    pub transaction: Option<Arc<dyn pending::PluginEBPFMapTransactionController>>,
    pub data_applier_provider: Option<Arc<dyn PluginRuntimeDataApplierProvider>>,
    pub update_provider: Option<Arc<dyn PluginResourceRuntimeUpdateProvider>>,
    pub reconcile_provider: Option<Arc<dyn PluginResourceControlReconcileProvider>>,
    pub action_update_provider: Option<Arc<dyn PluginActionRuntimeUpdateProvider>>,
    /// Go `mapController.(*ProcessManager)`.
    pub process_manager: Option<Weak<crate::procmgr::ProcessManager>>,
    /// Go `mapController.(pluginAttachmentStatusProvider)`
    /// (plugin_control_attachments.go).
    pub attachment_status: Option<Arc<dyn crate::plugin_control_attachments::PluginAttachmentStatusProvider>>,
    /// Flow eviction, policy accounting and egress targets
    /// (crate::dataplane_policy).
    pub dataplane_policy: Option<Arc<dyn crate::dataplane_policy::DataplanePolicyController>>,
    /// The device inventory (crate::plugin_control_devices).
    pub devices: Option<Arc<dyn crate::plugin_control_devices::DeviceInventoryController>>,
}

// ---- the manager ----

/// What Go's `pluginControlManager.mu` guarded.
#[derive(Default)]
pub struct PluginControlManagerState {
    pub snapshot: PluginRuntimeSnapshot,
    /// Go `plugins` (nil and empty differ: `ensurePluginCatalogForControlEvents`).
    pub plugins: Option<BTreeMap<String, LoadedPlugin>>,
    /// The plugins as they registered `snapshot.surfaces`. While an update
    /// registers its versions one by one, `plugins` is ahead. Not in Go.
    pub surface_plugins: BTreeMap<String, LoadedPlugin>,
    pub timers: HashMap<PluginControlTimerKey, timers::PluginControlTimerState>,
    /// The generation of the timer set last.
    pub timer_generation: u64,
    pub control_vms: Option<HashMap<String, Arc<PluginControlVM>>>,
    pub plugin_workers: Option<HashMap<PluginControlWorkerKey, Arc<PluginControlVM>>>,
    pub sync_calls: Option<HashMap<String, HashMap<String, i64>>>,
    pub upgrade_gates: HashMap<String, Arc<pending::PluginControlUpgradeGate>>,
    pub closed: bool,
}

/// Go `pluginControlWorkerQueueUsage`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlWorkerQueueUsage {
    pub pending_requests: i64,
    pub pending_bytes: i64,
    pub peak_pending_requests: i64,
    pub peak_pending_bytes: i64,
    pub rejected_requests: u64,
}

/// Go `pluginEnabledCacheEntry`.
#[derive(Debug, Clone)]
struct PluginEnabledCacheEntry {
    enabled: bool,
    generation: u64,
    read_at: Instant,
}

/// Go's migration fields (`migrationMu`).
#[derive(Debug, Default)]
pub struct PluginControlMigrationState {
    pub transaction: String,
    pub deferred: bool,
}

/// Go `pluginControlManager`.
pub struct PluginControlManager {
    self_ref: Weak<PluginControlManager>,
    pub mu: Mutex<PluginControlManagerState>,
    reconcile_mu: Mutex<()>,
    pub db: Option<Db>,
    pub cfg: Option<Arc<Config>>,
    /// Go `executionTimeout` (nanoseconds; tests shorten it).
    execution_timeout_ns: AtomicI64,
    pub controllers: PluginControlControllers,
    /// Go `queueMu` and `workerQueueUsage` (None after Close, Go's nil map).
    pub queue_mu: Mutex<Option<HashMap<String, PluginControlWorkerQueueUsage>>>,
    enabled_mu: Mutex<HashMap<String, PluginEnabledCacheEntry>>,
    pub migration_mu: Mutex<PluginControlMigrationState>,
    /// The parts of the manager other groups own (transports, registries,
    /// stores, events, logs, metrics, circuits, native worker pool).
    pub ext: pending::PluginControlManagerExt,
    /// Read-only mode, once the daemon wires it ([`Self::set_read_only_mode`]).
    read_only: Mutex<PluginControlReadOnly>,
}

/// Not in Go: read-only mode as plugins see it.
#[derive(Default)]
struct PluginControlReadOnly {
    mode: Option<Arc<crate::api_read_only::ReadOnlyMode>>,
    watcher: Option<crate::api_read_only_watch::ReadOnlyWatcher>,
}

impl std::fmt::Debug for PluginControlManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginControlManager").finish_non_exhaustive()
    }
}

/// Go `newPluginControlRuntime`: the disabled runtime when plugins are off.
/// `pm` is the manager Go passed as its `pluginEBPFMapController`, held
/// weakly (the manager owns the runtime).
pub fn new_plugin_control_runtime(db: &Db, cfg: &Arc<Config>, pm: Weak<crate::procmgr::ProcessManager>) -> Arc<dyn PluginControlRuntime> {
    let controllers = pending::plugin_control_controllers_for_process_manager(pm);
    new_plugin_control_runtime_with(Some(db.clone()), Some(cfg.clone()), controllers)
}

/// Go `newPluginControlRuntime` with an explicit controller set (tests pass
/// none or a fake, as Go passed nil or a test controller).
pub fn new_plugin_control_runtime_with(db: Option<Db>, cfg: Option<Arc<Config>>, controllers: PluginControlControllers) -> Arc<dyn PluginControlRuntime> {
    match new_plugin_control_manager(db, cfg, controllers) {
        Some(manager) => manager,
        None => Arc::new(DisabledPluginControlRuntime),
    }
}

/// The concrete manager of [`new_plugin_control_runtime_with`] (None when
/// plugins are disabled).
pub fn new_plugin_control_manager(db: Option<Db>, cfg: Option<Arc<Config>>, controllers: PluginControlControllers) -> Option<Arc<PluginControlManager>> {
    match cfg.as_deref() {
        Some(c) if c.plugins_enabled() => {}
        _ => return None,
    }
    let ext = pending::PluginControlManagerExt::new(db.as_ref(), cfg.as_deref());
    let manager = Arc::new_cyclic(|self_ref| PluginControlManager {
        self_ref: self_ref.clone(),
        mu: Mutex::new(PluginControlManagerState {
            timers: HashMap::new(),
            control_vms: Some(HashMap::new()),
            plugin_workers: Some(HashMap::new()),
            sync_calls: Some(HashMap::new()),
            ..Default::default()
        }),
        reconcile_mu: Mutex::new(()),
        db,
        cfg,
        execution_timeout_ns: AtomicI64::new(PLUGIN_CONTROL_TIMEOUT.as_nanos() as i64),
        controllers,
        queue_mu: Mutex::new(Some(HashMap::new())),
        enabled_mu: Mutex::new(HashMap::new()),
        migration_mu: Mutex::new(PluginControlMigrationState::default()),
        ext,
        read_only: Mutex::new(PluginControlReadOnly::default()),
    });
    pending::install_plugin_control_manager_ext(&manager);
    Some(manager)
}

/// Go `pluginControlProcessManager`.
pub fn plugin_control_process_manager(rt: Option<&PluginControlManager>) -> Option<Arc<crate::procmgr::ProcessManager>> {
    rt?.controllers.process_manager.as_ref()?.upgrade()
}

/// Go `cloneLoadedPluginMap` (nil for an empty map).
pub fn clone_loaded_plugin_map(values: Option<&BTreeMap<String, LoadedPlugin>>) -> Option<BTreeMap<String, LoadedPlugin>> {
    match values {
        Some(values) if !values.is_empty() => Some(values.clone()),
        _ => None,
    }
}

impl PluginControlManager {
    /// The manager as an `Arc` (Go's `rt` pointer).
    pub fn arc(&self) -> Arc<PluginControlManager> {
        self.self_ref.upgrade().expect("plugin control manager is alive while in use")
    }

    pub fn weak(&self) -> Weak<PluginControlManager> {
        self.self_ref.clone()
    }

    /// Go `handlerTimeout`.
    pub fn handler_timeout(&self) -> Duration {
        let ns = self.execution_timeout_ns.load(Ordering::Relaxed);
        if ns > 0 {
            Duration::from_nanos(ns as u64)
        } else {
            PLUGIN_CONTROL_TIMEOUT
        }
    }

    /// Sets Go's `executionTimeout` (tests).
    pub fn set_execution_timeout(&self, timeout: Duration) {
        self.execution_timeout_ns.store(timeout.as_nanos() as i64, Ordering::Relaxed);
    }

    pub fn is_closed(&self) -> bool {
        self.mu.lock().closed
    }

    /// The loaded plugins (Go reads `rt.plugins` under `mu`).
    pub fn plugins(&self) -> BTreeMap<String, LoadedPlugin> {
        self.mu.lock().plugins.clone().unwrap_or_default()
    }

    /// Go `Reconcile`.
    pub fn reconcile_catalog(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
        let _reconcile = self.reconcile_mu.lock();
        let net_admin = self.ext.net_admin.lock().clone();
        if let Err(err) = crate::plugin_control_net_journal::recover_pending_plugin_net_transactions(self.db.as_ref(), net_admin.as_ref()) {
            log::printf!("plugin network recovery remains pending: {err:#}");
        }

        let (_, implicit_migration_transaction, migration_transaction_err) = match self.begin_implicit_plugin_resource_migration_transaction() {
            Ok((id, implicit)) => (id, implicit, None),
            Err(err) => (String::new(), false, Some(err)),
        };

        let (previous_plugins, previous_surfaces) = {
            let st = self.mu.lock();
            (clone_loaded_plugin_map(st.plugins.as_ref()), pending::clone_plugin_runtime_surfaces(st.snapshot.surfaces.as_ref()))
        };

        let mut active_plugins: Vec<LoadedPlugin> = Vec::with_capacity(catalog.plugins.len());
        let mut states: BTreeMap<String, PluginRuntimeState> = BTreeMap::new();
        let mut surfaces: BTreeMap<String, PluginRuntimeSurface> = BTreeMap::new();
        for index in plugin_catalog_execution_indexes(catalog) {
            let plugin = &catalog.plugins[index];
            if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE || plugin.control_main_path.is_empty() {
                continue;
            }
            let (ok, reason) = pending::plugin_control_registration_allowed(plugin);
            if !ok {
                states.insert(
                    plugin.id().to_string(),
                    PluginRuntimeState { mode: PLUGIN_RUNTIME_MODE_REGISTERED.to_string(), reason, ..Default::default() },
                );
                continue;
            }
            active_plugins.push(plugin.clone());
        }

        let mut registered_by_id: BTreeMap<String, LoadedPlugin> = BTreeMap::new();
        let mut registration_failures: BTreeMap<String, String> = BTreeMap::new();
        for plugin in &active_plugins {
            let id = plugin.id().to_string();
            if let Some(err) = &migration_transaction_err {
                let mut state = pending::plugin_runtime_error_state(&format!("{err:#}"));
                state.reason = "resource migration transaction initialization failed".to_string();
                states.insert(id.clone(), state);
                registration_failures.insert(id, format!("{err:#}"));
                continue;
            }
            let reason = plugin_required_dependency_failure(plugin, &registration_failures);
            if !reason.is_empty() {
                let mut state = pending::plugin_runtime_error_state(&reason);
                state.reason = "required dependency control registration failed".to_string();
                states.insert(id.clone(), state);
                registration_failures.insert(id, reason);
                continue;
            }
            let surface = match self.run_plugin_control_with_surface(plugin, PluginControlEvent::kind("register"), true) {
                Ok(surface) => surface,
                Err(err) => {
                    if pending::preserve_previous_plugin_control_runtime(
                        &id,
                        previous_plugins.as_ref(),
                        previous_surfaces.as_ref(),
                        &mut registered_by_id,
                        &mut surfaces,
                    ) {
                        states.insert(
                            id.clone(),
                            pending::preserved_plugin_control_runtime_state("plugin control registration failed; previous runtime preserved", Some(&err)),
                        );
                    } else {
                        let mut state = pending::plugin_runtime_error_state(&format!("{err:#}"));
                        state.reason = "plugin control registration failed".to_string();
                        states.insert(id.clone(), state);
                        registration_failures.insert(id, format!("{err:#}"));
                    }
                    continue;
                }
            };
            let mut registered = plugin.clone();
            pending::apply_plugin_runtime_surface(&mut registered, &surface);
            if registered.status != PLUGIN_STATUS_ACTIVE {
                let validation_err = anyhow!("{}", go_trim_space(&registered.error));
                if pending::preserve_previous_plugin_control_runtime(
                    &id,
                    previous_plugins.as_ref(),
                    previous_surfaces.as_ref(),
                    &mut registered_by_id,
                    &mut surfaces,
                ) {
                    states.insert(
                        id.clone(),
                        pending::preserved_plugin_control_runtime_state(
                            "plugin control surface validation failed; previous runtime preserved",
                            Some(&validation_err),
                        ),
                    );
                } else {
                    let mut state = pending::plugin_runtime_error_state(&registered.error);
                    state.reason = "plugin control surface validation failed".to_string();
                    states.insert(id.clone(), state);
                    registration_failures.insert(id, registered.error.clone());
                }
                continue;
            }
            surfaces.insert(id.clone(), surface);
            let (ok, reason) = pending::plugin_control_stability_allowed(&registered, self.cfg.as_deref());
            if !ok {
                states.insert(
                    id.clone(),
                    PluginRuntimeState { mode: PLUGIN_RUNTIME_MODE_REGISTERED.to_string(), reason: reason.clone(), ..Default::default() },
                );
                registration_failures.insert(id, reason);
                continue;
            }
            if let Err(err) = pending::migrate_plugin_secrets_for_plugin(self, &registered) {
                let (reason, text) = err;
                let mut state = pending::plugin_runtime_error_state(&text);
                state.reason = reason.to_string();
                states.insert(id.clone(), state);
                registration_failures.insert(id, text);
                continue;
            }
            if let Err(err) = self.ensure_plugin_resource_schemas(&registered) {
                let mut state = pending::plugin_runtime_error_state(&format!("{err:#}"));
                state.reason = "plugin resource schema migration failed".to_string();
                states.insert(id.clone(), state);
                registration_failures.insert(id, format!("{err:#}"));
                continue;
            }
            registered_by_id.insert(id, registered);
        }

        if let Some(previous) = &previous_plugins {
            for previous in plugin_map_execution_order(previous, true) {
                let plugin_id = previous.id().to_string();
                if registered_by_id.contains_key(&plugin_id) {
                    continue;
                }
                self.interrupt_plugin_control_if_running(&plugin_id, "plugin deactivation requested");
                let event = PluginControlEvent {
                    reason: "plugin disabled, removed, or no longer loadable".to_string(),
                    ..PluginControlEvent::kind("deactivate")
                };
                if let Err(err) = self.run_plugin_control_with_surface(&previous, event, true) {
                    log::printf!("plugin control deactivate {} failed: {:#}", plugin_id, err);
                }
                pending::close_plugin_external_state(self, &plugin_id);
            }
        }
        for (plugin_id, err) in pending::cleanup_inactive_plugin_owned_resources(self, &registered_by_id) {
            log::printf!("plugin owned resource cleanup {} failed: {:#}", plugin_id, err);
            if registered_by_id.contains_key(&plugin_id) {
                continue;
            }
            let mut state = pending::plugin_runtime_error_state(&format!("{err:#}"));
            state.reason = "plugin owned resource cleanup failed".to_string();
            states.insert(plugin_id.clone(), state);
            registration_failures.insert(plugin_id, format!("{err:#}"));
        }

        let inactive_vms = {
            let mut st = self.mu.lock();
            if st.closed {
                drop(st);
                if implicit_migration_transaction {
                    let _ = self.rollback_plugin_resource_migration_transaction();
                }
                return PluginRuntimeSnapshot::default();
            }
            st.plugins = Some(registered_by_id.clone());
            // What the handlers write below reconciles the dataplanes, which
            // must not look for the files of the previous versions.
            st.snapshot.surfaces = Some(surfaces.clone());
            st.surface_plugins = registered_by_id.clone();
            timers::cancel_inactive_plugin_timers_locked(&mut st, &registered_by_id);
            inactive_plugin_control_vms_locked(&mut st, &registered_by_id)
        };
        pending::close_inactive_plugin_external_state(self, &registered_by_id, previous_plugins.as_ref());
        stop_plugin_control_vms(inactive_vms);
        self.clear_inactive_plugin_control_worker_queue_usage(&registered_by_id);
        pending::clear_inactive_plugin_metrics(self, &registered_by_id);

        let mut runtime_failures: BTreeMap<String, String> = BTreeMap::new();
        for plugin in &active_plugins {
            let Some(plugin) = registered_by_id.get(plugin.id()) else { continue };
            let id = plugin.id().to_string();
            if states.contains_key(&id) {
                continue;
            }
            let reason = plugin_required_dependency_failure(plugin, &runtime_failures);
            if !reason.is_empty() {
                let mut state = pending::plugin_runtime_error_state(&reason);
                state.reason = "required dependency reconcile failed".to_string();
                states.insert(id.clone(), state);
                runtime_failures.insert(id, reason);
                continue;
            }
            let mut state = PluginRuntimeState {
                mode: PLUGIN_RUNTIME_MODE_CONTROL.to_string(),
                reason: "plugin control loaded".to_string(),
                ..Default::default()
            };
            if let Err(err) = self.run_plugin_control_with_surface(plugin, PluginControlEvent::kind("reconcile"), true) {
                state = pending::plugin_runtime_error_state(&format!("{err:#}"));
                state.reason = "plugin control reconcile failed".to_string();
            } else if plugin.objects.is_empty() {
                if let Err(err) = self.apply_runtime_resources_for_reconcile(plugin) {
                    state = pending::plugin_runtime_error_state(&format!("{err:#}"));
                    state.reason = "plugin control runtime resource reconcile failed".to_string();
                }
            }
            if state.mode == PLUGIN_RUNTIME_MODE_ERROR {
                runtime_failures.insert(id.clone(), state.error.clone());
            }
            states.insert(id, state);
        }
        if implicit_migration_transaction {
            let migration_err = if !registration_failures.is_empty() || !runtime_failures.is_empty() {
                self.rollback_plugin_resource_migration_transaction()
            } else {
                self.commit_plugin_resource_migration_transaction()
            };
            if let Err(err) = migration_err {
                for plugin in &active_plugins {
                    let mut state = pending::plugin_runtime_error_state(&format!("{err:#}"));
                    state.reason = "plugin resource migration finalization failed".to_string();
                    states.insert(plugin.id().to_string(), state);
                }
            }
        }

        {
            let mut st = self.mu.lock();
            st.snapshot = PluginRuntimeSnapshot { plugins: Some(states), surfaces: Some(surfaces) };
        }
        self.reconcile_plugin_control_circuits(previous_plugins.as_ref(), &registered_by_id);
        pending::reconcile_plugin_event_subscriptions(self, &registered_by_id);
        pending::stop_all_plugin_ring_subscriptions(self);
        pending::publish_plugin_lifecycle_changes(self, previous_plugins.as_ref(), &registered_by_id);
        self.snapshot_state()
    }

    /// Go `Snapshot`.
    pub fn snapshot_state(&self) -> PluginRuntimeSnapshot {
        self.snapshot_with_plugins().0
    }

    /// The snapshot, and the plugins its surfaces were registered by.
    pub fn snapshot_with_plugins(&self) -> (PluginRuntimeSnapshot, BTreeMap<String, LoadedPlugin>) {
        let (mut snapshot, plugins, worker_plugins, surface_plugins) = {
            let st = self.mu.lock();
            let snapshot = st.snapshot.clone();
            let plugins = st.plugins.clone().unwrap_or_default();
            let worker_plugins: Vec<String> =
                plugins.iter().filter(|(_, plugin)| plugin_control_has_permission(plugin, "worker")).map(|(id, _)| id.clone()).collect();
            (snapshot, plugins, worker_plugins, st.surface_plugins.clone())
        };
        if let Some(states) = snapshot.plugins.as_mut() {
            for plugin_id in &worker_plugins {
                if let Some(state) = states.get_mut(plugin_id) {
                    state.worker_queue = Some(Box::new(self.plugin_control_worker_queue_snapshot(plugin_id)));
                }
            }
            let plugin_ids: Vec<String> = states.keys().cloned().collect();
            pending::complete_plugin_runtime_snapshot(self, &plugins, &plugin_ids, states);
        }
        (snapshot, surface_plugins)
    }

    /// Go `Close`.
    pub fn close_runtime(&self) -> Result<()> {
        let vms = {
            let mut st = self.mu.lock();
            st.closed = true;
            st.snapshot = PluginRuntimeSnapshot::default();
            st.plugins = None;
            st.surface_plugins.clear();
            st.sync_calls = None;
            for (_, state) in st.timers.drain() {
                if let Some(timer) = &state.timer {
                    timer.stop();
                }
            }
            let vms = all_plugin_control_vms_locked(&st);
            st.control_vms = None;
            st.plugin_workers = None;
            vms
        };
        pending::close_plugin_control_manager_ext(self);
        stop_plugin_control_vms(vms);
        pending::close_native_pool(self);
        *self.queue_mu.lock() = None;
        let watcher = self.read_only.lock().watcher.take();
        drop(watcher);
        Ok(())
    }

    /// Not in Go: wires the daemon's read-only mode. `plugin.host()`
    /// reports it, and on Linux a change is published as
    /// `readonly.changed` (a watch that cannot start is logged; plugins
    /// then see the mode only in `plugin.host()`).
    pub fn set_read_only_mode(&self, mode: Arc<crate::api_read_only::ReadOnlyMode>) {
        let rt = self.self_ref.clone();
        let on_change: crate::api_read_only_watch::ReadOnlyChangeFn = Arc::new(move |state| {
            if let Some(rt) = rt.upgrade() {
                rt.publish_read_only_changed(state);
            }
        });
        let watcher = match crate::api_read_only_watch::ReadOnlyWatcher::start(Arc::clone(&mode), on_change) {
            Ok(watcher) => Some(watcher),
            Err(err) => {
                log::printf!("readonly.changed events unavailable: {err:#}");
                None
            }
        };
        let previous = {
            let mut slot = self.read_only.lock();
            slot.mode = Some(mode);
            std::mem::replace(&mut slot.watcher, watcher)
        };
        drop(previous);
    }

    /// The read-only mode [`Self::set_read_only_mode`] wired.
    pub fn read_only_mode(&self) -> Option<Arc<crate::api_read_only::ReadOnlyMode>> {
        self.read_only.lock().mode.clone()
    }

    /// Publishes `readonly.changed` to every subscriber.
    pub fn publish_read_only_changed(&self, state: crate::api_read_only_watch::ReadOnlyState) {
        let payload: BTreeMap<String, GoValue> =
            [("read_only".to_string(), GoValue::Bool(state.read_only)), ("paused_until".to_string(), GoValue::Int(state.paused_until))].into_iter().collect();
        self.publish_plugin_system_event(crate::plugin_control_events::PLUGIN_EVENT_TOPIC_READ_ONLY_CHANGED, "", "", &GoValue::Object(payload));
    }

    /// Go `ApplyPluginResourceData`.
    pub fn apply_resource_data(&self, plugin: &LoadedPlugin, resource: &PluginResource, records: &[PluginResourceRecord]) -> Result<()> {
        if self.db.is_none() || plugin.control_main_path.is_empty() {
            return Err(err_plugin_runtime_target_not_loaded());
        }
        self.require_plugin_enabled_for_control(plugin.id())?;
        self.ensure_plugin_catalog_for_control_events();
        let plugin = self.resolve_plugin_for_control_events(plugin.clone());
        self.run_plugin_control(
            &plugin,
            PluginControlEvent { resource: Some(resource.clone()), records: records.to_vec(), ..PluginControlEvent::kind("resource_apply") },
            false,
        )
    }

    /// Go `ApplyPluginAction`.
    pub fn apply_action(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()> {
        if self.db.is_none() || plugin.control_main_path.is_empty() {
            return Err(err_plugin_runtime_target_not_loaded());
        }
        self.require_plugin_enabled_for_control(plugin.id())?;
        self.ensure_plugin_catalog_for_control_events();
        let plugin = self.resolve_plugin_for_control_events(plugin.clone());
        let payload = if payload.is_empty() { b"{}".to_vec() } else { payload.to_vec() };
        pending::validate_plugin_action_request(action, &payload)?;
        self.run_plugin_control(
            &plugin,
            PluginControlEvent { action: Some(action.clone()), payload, request: current_plugin_call_request(), ..PluginControlEvent::kind("action") },
            false,
        )
    }

    /// Go `QueryPluginAction`.
    pub fn query_action(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<GoValue> {
        if self.db.is_none() || plugin.control_main_path.is_empty() {
            return Err(err_plugin_runtime_target_not_loaded());
        }
        if action.runtime_update != "runtime_query" {
            return Err(anyhow!("action {} is not a runtime query", action.id));
        }
        self.require_plugin_enabled_for_control(plugin.id())?;
        self.ensure_plugin_catalog_for_control_events();
        let plugin = self.resolve_plugin_for_control_events(plugin.clone());
        let payload = if payload.is_empty() { b"{}".to_vec() } else { payload.to_vec() };
        pending::validate_plugin_action_request(action, &payload)?;
        let result = self.run_plugin_control_result(
            &plugin,
            PluginControlEvent { action: Some(action.clone()), payload, request: current_plugin_call_request(), ..PluginControlEvent::kind("action") },
            false,
        )?;
        pending::validate_plugin_action_response(action, &result.value)?;
        Ok(result.value)
    }

    /// Go `ensurePluginCatalogForControlEvents`.
    pub fn ensure_plugin_catalog_for_control_events(&self) {
        let Some(cfg) = self.cfg.clone() else { return };
        {
            let st = self.mu.lock();
            if st.closed || st.plugins.as_ref().is_some_and(|plugins| !plugins.is_empty()) {
                return;
            }
        }
        let catalog_cfg = match plugin_control_process_manager(Some(self)) {
            Some(pm) => pm.applied_plugin_catalog_config(Some(&cfg)).0,
            None => (*cfg).clone(),
        };
        let catalog = pending::load_plugin_catalog_with_state(Some(&catalog_cfg), self.db.as_ref().map(|db| db as &dyn veer_store::RuleStore));
        let mut registered_by_id: BTreeMap<String, LoadedPlugin> = BTreeMap::new();
        for plugin in catalog.plugins.iter() {
            if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE || plugin.control_main_path.is_empty() {
                continue;
            }
            if !pending::plugin_control_registration_allowed(plugin).0 {
                continue;
            }
            let Ok(surface) = self.run_plugin_control_with_surface(plugin, PluginControlEvent::kind("register"), true) else { continue };
            let mut registered = plugin.clone();
            pending::apply_plugin_runtime_surface(&mut registered, &surface);
            if registered.status == PLUGIN_STATUS_ACTIVE {
                registered_by_id.insert(registered.id().to_string(), registered);
            }
        }

        let inactive_vms = {
            let mut st = self.mu.lock();
            if st.closed || st.plugins.as_ref().is_some_and(|plugins| !plugins.is_empty()) {
                return;
            }
            st.plugins = Some(registered_by_id.clone());
            timers::cancel_inactive_plugin_timers_locked(&mut st, &registered_by_id);
            inactive_plugin_control_vms_locked(&mut st, &registered_by_id)
        };
        pending::close_inactive_plugin_sockets(self, &registered_by_id);
        stop_plugin_control_vms(inactive_vms);
        self.clear_inactive_plugin_control_worker_queue_usage(&registered_by_id);
    }

    /// Go `resolvePluginForControlEvents`.
    pub fn resolve_plugin_for_control_events(&self, mut plugin: LoadedPlugin) -> LoadedPlugin {
        let catalog_managed = self.controllers.process_manager.is_some();
        let key = plugin_control_vm_key(&plugin, "control", "");
        let existing = {
            let mut st = self.mu.lock();
            if st.closed {
                return plugin;
            }
            let plugins = st.plugins.get_or_insert_with(BTreeMap::new);
            let existing = plugins.get(plugin.id()).cloned();
            let vm = st.control_vms.as_ref().and_then(|vms| vms.get(plugin.id())).cloned();
            if let (Some(existing), Some(vm)) = (&existing, &vm) {
                if catalog_managed || key.as_ref().is_ok_and(|key| *key == vm.key) {
                    return existing.clone();
                }
            }
            existing
        };

        if let Some(existing) = existing {
            if catalog_managed {
                plugin = existing.clone();
            }
            let surface = match self.run_plugin_control_with_surface(&plugin, PluginControlEvent::kind("register"), true) {
                Ok(surface) => surface,
                Err(err) => {
                    log::printf!("plugin control hot reload {} rejected; preserving previous runtime: {:#}", plugin.id(), err);
                    return existing;
                }
            };
            let mut registered = plugin.clone();
            pending::apply_plugin_runtime_surface(&mut registered, &surface);
            if registered.status != PLUGIN_STATUS_ACTIVE {
                log::printf!("plugin control hot reload {} rejected; preserving previous runtime: {}", plugin.id(), registered.error);
                return existing;
            }
            plugin = registered;
        }

        let mut st = self.mu.lock();
        if !st.closed {
            st.plugins.get_or_insert_with(BTreeMap::new).insert(plugin.id().to_string(), plugin.clone());
        }
        plugin
    }

    /// Go `requirePluginEnabledForControl`.
    pub fn require_plugin_enabled_for_control(&self, plugin_id: &str) -> Result<()> {
        if self.db.is_none() {
            return Ok(());
        }
        let enabled = self.plugin_enabled_for_control(plugin_id).map_err(|err| anyhow!("plugin {plugin_id} state lookup failed: {err:#}"))?;
        if enabled {
            return Ok(());
        }
        self.deactivate_plugin_control(plugin_id);
        Err(anyhow::Error::new(GoWrapError {
            text: format!("{PluginControlDisabledByState}: {plugin_id}"),
            sentinel: GoSentinel::DisabledByState,
        }))
    }

    /// Go `pluginEnabledForControl`: no state row counts as enabled; the
    /// answer is kept until plugin_states is written again (or a minute).
    pub fn plugin_enabled_for_control(&self, plugin_id: &str) -> Result<bool> {
        const PLUGIN_ENABLED_CACHE_TTL: Duration = Duration::from_secs(60);
        let generation = veer_store::plugin_state_generation();
        let now = Instant::now();
        if let Some(entry) = self.enabled_mu.lock().get(plugin_id) {
            if entry.generation == generation && now.duration_since(entry.read_at) < PLUGIN_ENABLED_CACHE_TTL {
                return Ok(entry.enabled);
            }
        }
        let db = self.db.as_ref().ok_or_else(|| anyhow!("plugin data store is unavailable"))?;
        let state = veer_store::plugin_state_or_nil(db, plugin_id)?;
        let enabled = state.map(|state| state.enabled).unwrap_or(true);
        self.enabled_mu.lock().insert(plugin_id.to_string(), PluginEnabledCacheEntry { enabled, generation, read_at: now });
        Ok(enabled)
    }

    /// Go `deactivatePluginControl`.
    pub fn deactivate_plugin_control(&self, plugin_id: &str) {
        let vms = {
            let mut st = self.mu.lock();
            if st.closed {
                return;
            }
            if let Some(plugins) = st.plugins.as_mut() {
                plugins.remove(plugin_id);
            }
            st.surface_plugins.remove(plugin_id);
            timers::clear_plugin_timers_locked(&mut st, plugin_id);
            let mut vms = Vec::new();
            if let Some(vm) = st.control_vms.as_mut().and_then(|vms| vms.remove(plugin_id)) {
                vms.push(vm);
            }
            if let Some(workers) = st.plugin_workers.as_mut() {
                let keys: Vec<PluginControlWorkerKey> = workers.keys().filter(|key| key.plugin_id == plugin_id).cloned().collect();
                for key in keys {
                    if let Some(vm) = workers.remove(&key) {
                        vms.push(vm);
                    }
                }
            }
            if let Some(states) = st.snapshot.plugins.as_mut() {
                states.insert(plugin_id.to_string(), pending::disabled_plugin_runtime_state());
            }
            if let Some(surfaces) = st.snapshot.surfaces.as_mut() {
                surfaces.remove(plugin_id);
            }
            vms
        };
        pending::deactivate_plugin_external_state(self, plugin_id);
        stop_plugin_control_vms(vms);
        self.clear_plugin_control_worker_queue_usage(plugin_id);
        pending::clear_plugin_metrics(self, plugin_id);
    }

    /// Go `runPluginControl`.
    pub fn run_plugin_control(&self, plugin: &LoadedPlugin, event: PluginControlEvent, optional_handler: bool) -> Result<()> {
        self.run_plugin_control_with_surface(plugin, event, optional_handler).map(|_| ())
    }

    /// Go `runPluginControlWithSurface`.
    pub fn run_plugin_control_with_surface(&self, plugin: &LoadedPlugin, event: PluginControlEvent, optional_handler: bool) -> Result<PluginRuntimeSurface> {
        self.run_plugin_control_result(plugin, event, optional_handler).map(|result| result.surface)
    }

    /// Go `runPluginControlResult`.
    pub fn run_plugin_control_result(&self, plugin: &LoadedPlugin, mut event: PluginControlEvent, optional_handler: bool) -> Result<PluginControlResult> {
        if event.bypass_upgrade_gate || event.inherit_upgrade_gate || event.kind == "register" {
            let vm = self.get_plugin_control_vm(plugin, "", "")?;
            return vm.run(plugin, event, optional_handler);
        }

        let deadline = Instant::now() + PLUGIN_CONTROL_EXECUTION_LOCK_TIMEOUT;
        let mut plugin = plugin.clone();
        loop {
            let outer_lease = self.acquire_plugin_control_upgrade_lease(plugin.id(), Some(deadline), false)?;
            let vm = {
                let st = self.mu.lock();
                if let Some(current) = st.plugins.as_ref().and_then(|plugins| plugins.get(plugin.id())) {
                    plugin = current.clone();
                }
                st.control_vms.as_ref().and_then(|vms| vms.get(plugin.id())).cloned()
            };
            let key = plugin_control_vm_key(&plugin, "control", "");
            if let (Ok(key), Some(vm)) = (&key, &vm) {
                if *key == vm.key {
                    event.inherit_upgrade_gate = true;
                    let result = vm.run(&plugin, event, optional_handler);
                    pending::release_lease(outer_lease);
                    return result;
                }
            }
            pending::release_lease(outer_lease);
            key?;
            if Instant::now() >= deadline {
                return Err(anyhow!("plugin control VM preparation timed out for {}", plugin.id()));
            }
            self.get_plugin_control_vm(&plugin, "", "")?;
        }
    }

    /// Go `getPluginControlVM`.
    pub fn get_plugin_control_vm(&self, plugin: &LoadedPlugin, mode: &str, worker_name: &str) -> Result<Arc<PluginControlVM>> {
        let (mode, worker_name) = if mode == PLUGIN_CONTROL_NATIVE_DISPATCH_MODE {
            // worker.dispatch of a native plugin: the named worker gets an
            // instance of its own, so blocking work there does not hold up
            // the plugin's queue.
            ("worker", worker_name)
        } else if mode.is_empty() || (mode == "worker" && crate::plugin_native_manifest::plugin_uses_native_control(plugin)) {
            // Events, ring records and socket notifications of a native
            // plugin go to its instance like everything else.
            ("control", "")
        } else {
            (mode, worker_name)
        };
        let key = plugin_control_vm_key(plugin, mode, worker_name)?;

        {
            let mut st = self.mu.lock();
            if st.closed {
                return Err(err_plugin_runtime_target_not_loaded());
            }
            st.control_vms.get_or_insert_with(HashMap::new);
            st.plugin_workers.get_or_insert_with(HashMap::new);
            if mode == "worker" {
                let worker_key = PluginControlWorkerKey { plugin_id: plugin.id().to_string(), name: worker_name.to_string() };
                let existing = st.plugin_workers.as_ref().and_then(|workers| workers.get(&worker_key)).cloned();
                if let Some(existing) = &existing {
                    if existing.key == key {
                        return Ok(existing.clone());
                    }
                }
                if existing.is_none() && plugin_worker_count_locked(&st, plugin.id()) >= PLUGIN_CONTROL_MAX_WORKERS_PER_PLUGIN {
                    return Err(anyhow!("plugin worker limit reached: {PLUGIN_CONTROL_MAX_WORKERS_PER_PLUGIN}"));
                }
            } else if let Some(existing) = st.control_vms.as_ref().and_then(|vms| vms.get(plugin.id())) {
                if existing.key == key {
                    return Ok(existing.clone());
                }
            }
        }

        let candidate = PluginControlVM::new_for_plugin(self, plugin, &key, mode, worker_name);
        let registration = match candidate.run(plugin, PluginControlEvent { bypass_upgrade_gate: true, ..PluginControlEvent::kind("register") }, true) {
            Ok(registration) => registration,
            Err(err) => {
                candidate.stop_vm();
                return Err(err);
            }
        };
        let mut validated = plugin.clone();
        pending::apply_plugin_runtime_surface(&mut validated, &registration.surface);
        if validated.status != PLUGIN_STATUS_ACTIVE {
            candidate.stop_vm();
            return Err(anyhow!("plugin control surface validation failed: {}", go_trim_space(&validated.error)));
        }
        candidate.set_plugin(validated.clone());

        if mode != "worker" {
            return self.install_plugin_control_candidate(&validated, candidate);
        }

        let old = {
            let mut st = self.mu.lock();
            if st.closed {
                drop(st);
                candidate.stop_vm();
                return Err(err_plugin_runtime_target_not_loaded());
            }
            let worker_key = PluginControlWorkerKey { plugin_id: plugin.id().to_string(), name: worker_name.to_string() };
            let existing = st.plugin_workers.as_ref().and_then(|workers| workers.get(&worker_key)).cloned();
            if let Some(existing) = &existing {
                if existing.key == key {
                    drop(st);
                    candidate.stop_vm();
                    return Ok(existing.clone());
                }
            }
            if existing.is_none() && plugin_worker_count_locked(&st, plugin.id()) >= PLUGIN_CONTROL_MAX_WORKERS_PER_PLUGIN {
                drop(st);
                candidate.stop_vm();
                return Err(anyhow!("plugin worker limit reached: {PLUGIN_CONTROL_MAX_WORKERS_PER_PLUGIN}"));
            }
            st.plugin_workers.get_or_insert_with(HashMap::new).insert(worker_key, candidate.clone());
            existing
        };
        if let Some(old) = old {
            old.stop_vm();
        }
        Ok(candidate)
    }

    /// Go `applyRuntimeResourcesForReconcile`.
    pub fn apply_runtime_resources_for_reconcile(&self, plugin: &LoadedPlugin) -> Result<()> {
        let Some(db) = self.db.as_ref() else { return Ok(()) };
        let mut failures: Vec<String> = Vec::new();
        let migration_transaction = self.current_plugin_resource_migration_transaction();
        for resource in plugin.resources.iter() {
            if resource.runtime_update != "runtime_apply" {
                continue;
            }
            let current = resource.clone();
            let records = match pending::load_plugin_resource_records_with_secret_store(self, plugin, &current) {
                Ok(records) => records,
                Err(err) => {
                    let _ = pending::mark_plugin_runtime_error(db, plugin.id(), "resource", &current.id, &err);
                    failures.push(format!("{}: {:#}", current.id, err));
                    continue;
                }
            };
            let status = match veer_store::plugin_runtime_status_or_nil(db, plugin.id(), "resource", &current.id) {
                Ok(status) => status,
                Err(err) => {
                    let _ = pending::mark_plugin_runtime_error(db, plugin.id(), "resource", &current.id, &err);
                    failures.push(format!("{}: {:#}", current.id, err));
                    continue;
                }
            };
            if records.is_empty() && status.as_ref().is_none_or(|status| status.status == "applied") {
                continue;
            }
            let event = PluginControlEvent {
                resource: Some(current.clone()),
                records,
                resource_mutation_transaction: migration_transaction.clone(),
                ..PluginControlEvent::kind("resource_apply")
            };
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
            return Err(anyhow!("runtime_apply resource reconcile failed: {}", failures.join("; ")));
        }
        Ok(())
    }

    /// Go `ReapplyPluginRuntimeResourcesAfterDataplane`.
    pub fn reapply_plugin_runtime_resources_after_dataplane(
        &self,
        catalog: &PluginCatalog,
        snapshot: &PluginRuntimeSnapshot,
    ) -> Option<BTreeMap<String, anyhow::Error>> {
        let plugins = clone_loaded_plugin_map(self.mu.lock().plugins.as_ref()).unwrap_or_default();
        pending::reconcile_plugin_ring_subscriptions(self, &plugins, snapshot);
        let mut failures = BTreeMap::new();
        for catalog_plugin in catalog.plugins.iter() {
            let Some(plugin) = plugins.get(catalog_plugin.id()) else { continue };
            if plugin.objects.is_empty() {
                continue;
            }
            let Some(state) = snapshot.state_for(plugin.id()) else { continue };
            if !state.attached || !go_trim_space(&state.error).is_empty() {
                continue;
            }
            if let Err(err) = self.apply_runtime_resources_for_reconcile(plugin) {
                failures.insert(plugin.id().to_string(), err);
            }
        }
        if failures.is_empty() {
            None
        } else {
            Some(failures)
        }
    }

    /// Go `pluginControlWorkerQueueSnapshot`.
    pub fn plugin_control_worker_queue_snapshot(&self, plugin_id: &str) -> PluginControlWorkerQueueState {
        let mut snapshot = PluginControlWorkerQueueState {
            request_limit: PLUGIN_CONTROL_WORKER_MAX_PENDING,
            byte_limit: PLUGIN_CONTROL_WORKER_MAX_PENDING_BYTES,
            ..Default::default()
        };
        if let Some(usage) = self.queue_mu.lock().as_ref().and_then(|usage| usage.get(plugin_id)) {
            snapshot.pending_requests = usage.pending_requests;
            snapshot.pending_bytes = usage.pending_bytes;
            snapshot.peak_pending_requests = usage.peak_pending_requests;
            snapshot.peak_pending_bytes = usage.peak_pending_bytes;
            snapshot.rejected_requests = usage.rejected_requests;
        }
        snapshot
    }

    /// Go `clearPluginControlWorkerQueueUsage`.
    pub fn clear_plugin_control_worker_queue_usage(&self, plugin_id: &str) {
        if let Some(usage) = self.queue_mu.lock().as_mut() {
            usage.remove(plugin_id);
        }
    }

    /// Go `clearInactivePluginControlWorkerQueueUsage`.
    pub fn clear_inactive_plugin_control_worker_queue_usage(&self, active: &BTreeMap<String, LoadedPlugin>) {
        if let Some(usage) = self.queue_mu.lock().as_mut() {
            usage.retain(|plugin_id, _| active.contains_key(plugin_id));
        }
    }

    /// Go `runtimeDataAppliers`.
    pub fn runtime_data_appliers(&self) -> Vec<Arc<dyn PluginRuntimeDataApplier>> {
        if let Some(provider) = &self.controllers.data_applier_provider {
            let appliers = provider.plugin_runtime_data_appliers();
            if !appliers.is_empty() {
                return appliers;
            }
        }
        vec![self.arc()]
    }

    /// Go `runtimeDataAppliersExcludingControl`.
    pub fn runtime_data_appliers_excluding_control(&self) -> Vec<Arc<dyn PluginRuntimeDataApplier>> {
        self.runtime_data_appliers().into_iter().filter(|applier| !applier.is_plugin_control_manager()).collect()
    }
}

impl PluginRuntimeDataApplier for PluginControlManager {
    fn apply_plugin_resource_data(&self, plugin: &LoadedPlugin, resource: &PluginResource, records: &[PluginResourceRecord]) -> Result<()> {
        self.apply_resource_data(plugin, resource, records)
    }
    fn apply_plugin_action(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()> {
        self.apply_action(plugin, action, payload)
    }
    fn is_plugin_control_manager(&self) -> bool {
        true
    }
}

impl PluginControlRuntime for PluginControlManager {
    fn reconcile(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
        self.reconcile_catalog(catalog)
    }
    fn snapshot(&self) -> PluginRuntimeSnapshot {
        self.snapshot_state()
    }
    fn query_plugin_action(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<GoValue> {
        self.query_action(plugin, action, payload)
    }
    fn close(&self) -> Result<()> {
        self.close_runtime()
    }
    fn as_plugin_control_manager(&self) -> Option<&PluginControlManager> {
        Some(self)
    }
}

/// Go's type assertion `runtime.(*pluginControlManager)`.
pub fn plugin_control_manager(runtime: &dyn PluginControlRuntime) -> Option<&PluginControlManager> {
    runtime.as_plugin_control_manager()
}

/// Go `inactivePluginControlVMsLocked`.
pub fn inactive_plugin_control_vms_locked(st: &mut PluginControlManagerState, active: &BTreeMap<String, LoadedPlugin>) -> Vec<Arc<PluginControlVM>> {
    let mut out = Vec::new();
    if let Some(vms) = st.control_vms.as_mut() {
        let inactive: Vec<String> = vms.keys().filter(|id| !active.contains_key(*id)).cloned().collect();
        for id in inactive {
            if let Some(vm) = vms.remove(&id) {
                out.push(vm);
            }
        }
    }
    if let Some(workers) = st.plugin_workers.as_mut() {
        let inactive: Vec<PluginControlWorkerKey> = workers.keys().filter(|key| !active.contains_key(&key.plugin_id)).cloned().collect();
        for key in inactive {
            if let Some(vm) = workers.remove(&key) {
                out.push(vm);
            }
        }
    }
    out
}

/// Go `allPluginControlVMsLocked`.
pub fn all_plugin_control_vms_locked(st: &PluginControlManagerState) -> Vec<Arc<PluginControlVM>> {
    let mut out: Vec<Arc<PluginControlVM>> = Vec::new();
    if let Some(vms) = st.control_vms.as_ref() {
        out.extend(vms.values().cloned());
    }
    if let Some(workers) = st.plugin_workers.as_ref() {
        out.extend(workers.values().cloned());
    }
    out
}

/// Go `stopPluginControlVMs`.
pub fn stop_plugin_control_vms(vms: Vec<Arc<PluginControlVM>>) {
    for vm in vms {
        vm.stop_vm();
    }
}

/// Go `pluginWorkerCountLocked`.
pub fn plugin_worker_count_locked(st: &PluginControlManagerState, plugin_id: &str) -> usize {
    st.plugin_workers.as_ref().map(|workers| workers.keys().filter(|key| key.plugin_id == plugin_id).count()).unwrap_or(0)
}

/// Go `pluginControlDecodeUpgradeState`.
pub fn plugin_control_decode_upgrade_state(data: &[u8]) -> Result<GoValue> {
    json::from_slice::<GoValue>(data).map_err(|err| anyhow!("decode upgrade snapshot: {err}"))
}

/// Go `readPluginControlScript`.
pub fn read_plugin_control_script(plugin: &LoadedPlugin) -> Result<String> {
    if plugin.control_main_path.is_empty() {
        return Err(err_plugin_runtime_target_not_loaded());
    }
    let control = plugin.control();
    let read = match control {
        Some(control) if !plugin.root_dir.is_empty() && !control.main.is_empty() => {
            read_plugin_rooted_regular_file(&plugin.root_dir, &control.main, PLUGIN_CONTROL_MAX_SIZE)
        }
        _ => read_bounded_regular_file_at_path(&plugin.control_main_path, PLUGIN_CONTROL_MAX_SIZE, true),
    };
    let (data, _) = read.map_err(|err| anyhow!("read control.main: {err:#}"))?;
    if let Some(control) = control {
        if !control.resolved_sha256.is_empty() {
            let got = crate::plugin_object::sha256_hex(&data);
            if got != control.resolved_sha256 {
                return Err(anyhow!(
                    "control.main sha256 changed after catalog verification: got {}, want {}",
                    got,
                    control.resolved_sha256
                ));
            }
        }
    }
    Ok(String::from_utf8_lossy(&data).into_owned())
}

/// Go `pluginControlHandlerName`.
pub fn plugin_control_handler_name(event: &PluginControlEvent) -> String {
    match event.kind.as_str() {
        "register" => String::new(),
        "resource_apply" => "onResourceApply".to_string(),
        "resource_migrate" => "onResourceMigrate".to_string(),
        "ebpf_state_migrate" => "onEBPFStateMigrate".to_string(),
        "action" => "onAction".to_string(),
        "timer" => "onTimer".to_string(),
        "worker" | "event" | "socket" => event.worker.as_ref().map(|worker| worker.handler.clone()).unwrap_or_default(),
        "deactivate" => "onDeactivate".to_string(),
        "wake" => "onWake".to_string(),
        "upgrade_snapshot" => "onUpgradeSnapshot".to_string(),
        "upgrade_restore" => "onUpgradeRestore".to_string(),
        "upgrade_probe" => match &event.upgrade {
            None => String::new(),
            Some(upgrade) if upgrade.phase == "snapshot" => "onUpgradeSnapshot".to_string(),
            Some(_) => "onUpgradeRestore".to_string(),
        },
        _ => "onReconcile".to_string(),
    }
}

/// Go `pluginControlRawContext`: the handler context with payloads kept as
/// raw JSON.
pub fn plugin_control_raw_context(plugin: &LoadedPlugin, event: &PluginControlEvent) -> BTreeMap<String, GoValue> {
    plugin_control_context_with(plugin, event, plugin_control_raw_json)
}

/// Go `pluginControlRawJSON`.
pub fn plugin_control_raw_json(raw: &[u8]) -> GoValue {
    if raw.is_empty() || !json::valid(raw) {
        return plugin_control_decode_json(raw);
    }
    GoValue::Raw(RawJson::new(raw.to_vec()))
}

fn object(entries: Vec<(&str, GoValue)>) -> GoValue {
    GoValue::Object(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn s(value: &str) -> GoValue {
    GoValue::String(value.to_string())
}

/// Go `pluginControlBusEventContext`.
pub fn plugin_control_bus_event_context(event: &pending::PluginControlBusEvent, decode: fn(&[u8]) -> GoValue) -> GoValue {
    let mut entries = vec![
        ("topic", s(&event.topic)),
        ("subscription", s(&event.subscription_id)),
        ("sequence", GoValue::Uint(event.sequence)),
        ("published_at", s(&event.published_at)),
        ("source_plugin", s(&event.source_plugin)),
        ("target_plugin", s(&event.target_plugin)),
        ("resource", s(&event.resource_id)),
        ("schema_version", GoValue::Int(event.schema_version)),
        ("payload", decode(&event.payload)),
    ];
    if event.durable {
        entries.push(("delivery", s("durable")));
        entries.push(("delivery_id", s(&event.delivery_id)));
        entries.push(("attempt", GoValue::Int(event.delivery_attempt)));
    } else {
        entries.push(("delivery", s("volatile")));
    }
    object(entries)
}

/// Go `pluginControlContextWith`.
pub fn plugin_control_context_with(plugin: &LoadedPlugin, event: &PluginControlEvent, decode: fn(&[u8]) -> GoValue) -> BTreeMap<String, GoValue> {
    let mut ctx: BTreeMap<String, GoValue> = BTreeMap::new();
    ctx.insert("kind".into(), s(&event.kind));
    ctx.insert(
        "plugin".into(),
        object(vec![("id", s(plugin.id())), ("name", s(&plugin.plugin_manifest__name)), ("version", s(&plugin.plugin_manifest__version))]),
    );
    if let Some(resource) = &event.resource {
        ctx.insert("resource".into(), object(vec![("id", s(&resource.id)), ("runtime_update", s(&resource.runtime_update))]));
        let records: Vec<GoValue> = event
            .records
            .iter()
            .map(|record| {
                object(vec![
                    ("key", s(&record.key)),
                    ("data", decode(record.data.as_bytes())),
                    ("enabled", GoValue::Bool(record.enabled)),
                    ("revision", GoValue::Int(record.revision)),
                    ("updated_at", s(&record.updated_at)),
                ])
            })
            .collect();
        ctx.insert("records".into(), GoValue::Array(records));
    }
    if let Some(migration) = &event.migration {
        ctx.insert(
            "migration".into(),
            object(vec![
                ("from_version", GoValue::Int(migration.from_version)),
                ("to_version", GoValue::Int(migration.to_version)),
                ("from_digest", s(&migration.from_digest)),
                ("to_digest", s(&migration.to_digest)),
            ]),
        );
    }
    if let Some(migration) = &event.ebpf_migration {
        ctx.insert(
            "ebpf_migration".into(),
            object(vec![
                ("protocol_version", GoValue::Int(migration.protocol_version)),
                ("object_id", s(&migration.migration.object_id)),
                ("source_map", s(&migration.migration.source_map)),
                ("target_map", s(&migration.migration.target_map)),
                ("from_schema_version", GoValue::Int(migration.migration.from_schema_version)),
                ("to_schema_version", GoValue::Int(migration.migration.to_schema_version)),
                ("batch", GoValue::Int(migration.batch)),
                ("cursor", s(&migration.cursor)),
                ("max_entries", GoValue::Int(migration.max_entries)),
                ("max_bytes", GoValue::Int(migration.max_bytes)),
            ]),
        );
    }
    if let Some(action) = &event.action {
        ctx.insert(
            "action".into(),
            object(vec![
                ("id", s(&action.id)),
                ("runtime_update", s(&action.runtime_update)),
                ("request_schema_version", GoValue::Int(action.request_schema_version)),
                ("response_schema_version", GoValue::Int(action.response_schema_version)),
            ]),
        );
        ctx.insert("payload".into(), decode(&event.payload));
        let request = event.request.clone().unwrap_or_default();
        let source = if request.source.is_empty() { "internal" } else { request.source.as_str() };
        ctx.insert("request".into(), object(vec![("source", s(source)), ("read_only", GoValue::Bool(request.read_only))]));
    }
    if let Some(timer) = &event.timer {
        ctx.insert(
            "timer".into(),
            object(vec![
                ("name", s(&timer.name)),
                ("kind", s(&timer.kind)),
                ("delay_ms", GoValue::Int(timer.delay.as_millis() as i64)),
                ("payload", decode(&timer.payload)),
                ("next_fire", s(&timer.next_fire.utc().format_rfc3339_nano())),
                ("fired_at", s(&GoTime::now().utc().format_rfc3339_nano())),
            ]),
        );
    }
    if let Some(worker) = &event.worker {
        ctx.insert("worker".into(), object(vec![("name", s(&worker.name)), ("handler", s(&worker.handler))]));
        ctx.insert("payload".into(), decode(&event.payload));
    }
    if event.kind == "wake" {
        ctx.insert("payload".into(), decode(&event.payload));
    }
    if let Some(bus_event) = &event.bus_event {
        ctx.insert("event".into(), plugin_control_bus_event_context(bus_event, decode));
    }
    if !event.bus_events.is_empty() {
        let events: Vec<GoValue> = event.bus_events.iter().map(|item| plugin_control_bus_event_context(item, decode)).collect();
        ctx.insert("events".into(), GoValue::Array(events));
    }
    if let Some(socket_event) = &event.socket_event {
        ctx.insert("socket".into(), pending::plugin_control_socket_event_object(socket_event));
    }
    if event.kind == "deactivate" {
        ctx.insert("reason".into(), s(&event.reason));
    }
    if let Some(upgrade) = &event.upgrade {
        let mut entries = vec![
            ("protocol_version", GoValue::Int(1)),
            ("phase", s(&upgrade.phase)),
            ("scope", s(&upgrade.scope)),
            ("from_version", s(&upgrade.from_version)),
            ("to_version", s(&upgrade.to_version)),
            ("state", upgrade.state.clone()),
            ("timers", upgrade.timers.clone().map(GoValue::Array).unwrap_or(GoValue::Nil)),
            ("sockets", upgrade.sockets.clone().map(GoValue::Array).unwrap_or(GoValue::Nil)),
        ];
        if !upgrade.worker_name.is_empty() {
            entries.push(("worker_name", s(&upgrade.worker_name)));
        }
        ctx.insert("upgrade".into(), object(entries));
    }
    ctx
}

/// Go `pluginControlDecodeJSON`: the first JSON value (numbers as float64),
/// or the raw text when it does not decode; nil for empty input.
pub fn plugin_control_decode_json(raw: &[u8]) -> GoValue {
    if raw.is_empty() {
        return GoValue::Nil;
    }
    let mut decoder = json::Decoder::new(raw);
    let mut value = GoValue::Nil;
    match decoder.decode(&mut value) {
        Ok(()) => value,
        Err(_) => GoValue::String(String::from_utf8_lossy(raw).into_owned()),
    }
}
