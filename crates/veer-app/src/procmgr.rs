//! Port of the `ProcessManager` struct and constructor of
//! internal/app/procmgr.go, with the types and constants the struct needs
//! (`WorkerInfo`, `kernelCandidateOwner`, the timing constants,
//! `configuredKernelMaintenanceInterval`). The methods follow in later
//! groups (3d-1 for procmgr.go itself; every other file adds its own `impl
//! ProcessManager` block).
//!
//! # Concurrency design
//!
//! Read this before adding a method; later groups build on it.
//!
//! **Sharing.** The daemon holds one `Arc<ProcessManager>`. Tokio tasks (the
//! HTTP API, the worker IPC accept loop, the background loops) and blocking
//! threads share it. [`new_process_manager`] returns the `Arc`.
//!
//! **Where the work runs.** The long operations (dataplane reconcile,
//! redistribute, kernel runtime updates, plugin reconcile, package apply)
//! chain dozens of blocking store, netlink and bpf calls, as in Go. They are
//! *synchronous* Rust methods, run on blocking threads (`spawn_blocking`, or
//! a thread that owns the work); async callers wrap them. The background
//! loops (Go's `go pm.monitorLoop()` and friends) are tokio tasks
//! (`async fn ...(self: Arc<Self>)`) that sleep and wake with tokio
//! primitives and hand each pass's blocking work to `spawn_blocking`.
//!
//! **Locks.** All are [`crate::gosync`] locks (std's, without poisoning;
//! `lock()` returns the guard), sync and usable from tasks and blocking
//! threads. No lock is ever held across an `.await`.
//! - [`ProcessManager::state`] is Go's `mu` and holds every field Go guarded
//!   with it (grouped in [`PmState`]). Critical sections stay short: never
//!   hold it across a blocking call (store, netlink, bpf, a worker write) —
//!   release it where Go released `mu` around a slow call. Go methods named
//!   `...Locked` become methods on [`PmState`] (or one of its groups),
//!   called with the guard.
//! - `redistribute_mu`, `dataplane_reconcile_mu`, `plugin_reconcile_mu`,
//!   `plugin_package_mu` are Go's serialization mutexes (`Mutex<()>`). They
//!   are held for a whole long operation, so take them only on blocking
//!   threads, never in async code.
//! - [`ProcessManager::plugin_catalog_update`] is Go's
//!   `pluginCatalogUpdateMu` with the two fields it guards inside.
//! - Order (outer first): `dataplane_reconcile_mu` → `redistribute_mu`;
//!   the plugin mutation gate → `plugin_reconcile_mu`;
//!   `plugin_catalog_update`; `state` is innermost — take no other lock of
//!   this list while holding it.
//! - The sub-runtimes (kernel, managed network, IPv6, plugin control and
//!   dataplane), the plugin catalog cache and the plugin mutation gate lock
//!   themselves, as in Go; they are set at construction and never replaced.
//! - Go's `atomic.Bool`s are `AtomicBool`s; the panel relay (`atomic.Value`
//!   of a string) is a `Mutex<String>`.
//!
//! **Signals.** Go's buffered(1) wake channels (`managedRuntimeReloadWake`,
//! `redistributeWake`, `kernelNetlinkRecoverWake`) are `tokio::sync::Notify`
//! (`notify_one` stores one permit like a non-blocking send; the loop
//! awaits `notified()`). Go channels that are only ever closed
//! (`shutdownCh`, the `...Done` channels, the in-flight
//! `kernelStatsRefreshWait`/`kernelRuntimeSnapshotWait`, `kernelNetlinkStop`)
//! are [`Latch`]es, which both tasks (`wait().await`) and blocking threads
//! (`wait_blocking`) can wait on.
//!
//! **Data.** Go `time.Time` fields are `GoTime` (zero = unset, monotonic
//! readings from `GoTime::now()`, JSON-ready for the API views);
//! `time.Duration` is `GoDuration`. Go maps are `BTreeMap`s,
//! `map[K]struct{}` are `BTreeSet`s; Go's nil and empty maps are the same
//! here. Go `*WorkerInfo` pointers become values owned by the worker
//! collections of [`WorkerState`]; code that kept a pointer across an
//! unlock keeps the worker's [`WorkerId`] and looks it up again
//! ([`WorkerState::find_mut`]); Go's pointer comparisons compare ids.
//!
//! **Tests.** Go tests build `&ProcessManager{...}` literals; Rust tests use
//! `ProcessManager { db: Some(db), ..ProcessManager::bare() }` and fill
//! `state` through its lock.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{anyhow, Result};
use tokio::sync::Notify;
use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};
use veer_store::Db;

use crate::gosync::{Condvar, Mutex};
use crate::host_network::InterfaceInfo;
use crate::model::{
    Config, EgressNATStatsReport, KernelRuntimeResponse, PluginCatalogUpdate, PortRange, RangeStatsReport, Rule,
    RuleStatsReport, Site, SiteStatsReport, UserspaceWorkerHandoffRecord,
};
use crate::network_inventory_stability::NetworkInterfaceMissingState;
use crate::runtime_env::preferred_environment_value;
use crate::runtime_support::{prepare_secure_ipc_listener, IpcListener};
use pending::*;

// ---- constants (procmgr.go) ----

pub const WORKER_KIND_RULE: &str = "rule";
pub const WORKER_KIND_RANGE: &str = "range";
pub const WORKER_KIND_SHARED: &str = "shared";

pub const WORKER_RETRY_BASE_DELAY: GoDuration = GoDuration::from_secs(1);
pub const WORKER_RETRY_MAX_DELAY: GoDuration = GoDuration::from_secs(60);
pub const WORKER_ISSUE_LOG_EVERY: GoDuration = GoDuration::from_secs(10 * 60);
pub const WORKER_CONTROL_STALE_TIMEOUT: GoDuration = GoDuration::from_secs(30);
pub const WORKER_CONTROL_STALE_RECOVER_EVERY: GoDuration = GoDuration::from_secs(30);
pub const WORKER_CONTROL_STOP_WRITE_TIMEOUT: GoDuration = GoDuration::from_millis(250);
pub const WORKER_CONTROL_WRITE_TIMEOUT: GoDuration = GoDuration::from_secs(5);
pub const WORKER_CONFIG_ACK_TIMEOUT: GoDuration = GoDuration::from_secs(15);
pub const USERSPACE_WORKER_RECONNECT_GRACE: GoDuration = GoDuration::from_secs(3);
pub const WORKER_REGISTRATION_FAILURE_UNHEALTHY_FOR: GoDuration = GoDuration::from_secs(10);
/// A pending reconcile keeps readiness this long.
pub const READINESS_RECONCILE_GRACE: GoDuration = GoDuration::from_secs(30);
pub const KERNEL_DEGRADED_REBUILD_COOLDOWN: GoDuration = GoDuration::from_secs(30);
pub const REDISTRIBUTE_RETRY_DELAY: GoDuration = GoDuration::from_millis(250);
pub const KERNEL_STATS_REFRESH_INTERVAL: GoDuration = GoDuration::from_secs(5);
pub const KERNEL_STATS_DEMAND_WINDOW: GoDuration = GoDuration::from_secs(15);
pub const KERNEL_STATS_SNAPSHOT_SHARE_TTL: GoDuration = GoDuration::from_secs(1);
pub const KERNEL_RUNTIME_SNAPSHOT_SHARE_TTL: GoDuration = GoDuration::from_secs(1);
pub const KERNEL_MAINTENANCE_INTERVAL: GoDuration = GoDuration::from_secs(10);
pub const KERNEL_FALLBACK_RETRY_INTERVAL: GoDuration = GoDuration::from_secs(30);
pub const KERNEL_FALLBACK_RETRY_LOG_EVERY: GoDuration = GoDuration::from_secs(10 * 60);
pub const KERNEL_ATTACHMENT_CHECK_EVERY: GoDuration = GoDuration::from_secs(15);
pub const KERNEL_ATTACHMENT_HEAL_BACKOFF: GoDuration = GoDuration::from_secs(30);
pub const KERNEL_NETLINK_RETRY_DEBOUNCE: GoDuration = GoDuration::from_secs(3);
pub const KERNEL_NETLINK_OWNER_RETRY_COOLDOWN: GoDuration = GoDuration::from_secs(6);
pub const KERNEL_NETLINK_OWNER_RETRY_COOLDOWN_MAX: GoDuration = GoDuration::from_secs(30);
pub const KERNEL_USERSPACE_WARMUP_TIMEOUT: GoDuration = GoDuration::from_secs(5);
pub const KERNEL_USERSPACE_WARMUP_POLL: GoDuration = GoDuration::from_millis(100);
pub const MANAGED_NETWORK_RELOAD_DEBOUNCE: GoDuration = GoDuration::from_secs(1);
pub const MANAGED_NETWORK_DRIFT_CHECK_EVERY: GoDuration = GoDuration::from_secs(10);
/// While the netlink monitor follows links and addresses, the drift check
/// runs after a change it saw and otherwise only as a safety net at this
/// interval. The attachment check keeps KERNEL_ATTACHMENT_CHECK_EVERY: a tcx
/// link or clsact qdisc removed by hand sends no link event.
pub const MANAGED_NETWORK_DRIFT_SAFETY_EVERY: GoDuration = GoDuration::from_secs(5 * 60);
pub const MANAGED_NETWORK_SELF_EVENT_SUPPRESS_FOR: GoDuration = GoDuration::from_secs(2);
pub const MANAGED_NETWORK_LINK_CHANGE_SUPPRESS_FOR: GoDuration = GoDuration::from_secs(10);
pub const MANAGED_NETWORK_RELOAD_RETRY_MIN: GoDuration = GoDuration::from_secs(5);
pub const MANAGED_NETWORK_RELOAD_RETRY_MAX: GoDuration = GoDuration::from_secs(60);
pub const PLUGIN_CATALOG_DRIFT_CHECK_EVERY: GoDuration = GoDuration::from_secs(2);

pub const VEER_KERNEL_MAINTENANCE_INTERVAL_ENV: &str = "VEER_KERNEL_MAINTENANCE_INTERVAL_MS";
pub const FORWARD_KERNEL_MAINTENANCE_INTERVAL_ENV: &str = "FORWARD_KERNEL_MAINTENANCE_INTERVAL_MS";

/// Go `configuredKernelMaintenanceInterval`: the kernel maintenance period,
/// from VEER_KERNEL_MAINTENANCE_INTERVAL_MS (legacy
/// FORWARD_KERNEL_MAINTENANCE_INTERVAL_MS) when it is a positive number of
/// milliseconds.
pub fn configured_kernel_maintenance_interval() -> GoDuration {
    let raw = preferred_environment_value(VEER_KERNEL_MAINTENANCE_INTERVAL_ENV, FORWARD_KERNEL_MAINTENANCE_INTERVAL_ENV);
    if raw.is_empty() {
        return KERNEL_MAINTENANCE_INTERVAL;
    }
    match veer_gocompat::strconv::atoi(&raw) {
        Ok(ms) if ms > 0 => GoDuration(ms.saturating_mul(1_000_000)),
        _ => KERNEL_MAINTENANCE_INTERVAL,
    }
}

// ---- Latch: a channel that is only ever closed ----

/// Go's `chan struct{}` that is only closed (`close(ch)` / `<-ch`): closes
/// once; every waiter, async or blocking, passes from then on.
#[derive(Debug, Default)]
pub struct Latch {
    closed: AtomicBool,
    lock: Mutex<()>,
    cond: Condvar,
    notify: Notify,
}

impl Latch {
    pub fn new() -> Latch {
        Latch::default()
    }

    /// Closes the latch; true when this call closed it. (Go panics on a
    /// second close; here it is a no-op.)
    pub fn close(&self) -> bool {
        let guard = self.lock.lock();
        if self.closed.swap(true, Ordering::SeqCst) {
            return false;
        }
        drop(guard);
        self.cond.notify_all();
        self.notify.notify_waiters();
        true
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Waits until the latch is closed (Go `<-ch`).
    pub async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_closed() {
                return;
            }
            notified.await;
        }
    }

    /// Blocks the thread until the latch is closed; for blocking threads
    /// only.
    pub fn wait_blocking(&self) {
        let mut guard = self.lock.lock();
        while !self.is_closed() {
            guard = self.cond.wait(guard);
        }
    }

    /// Like [`Latch::wait_blocking`] with a limit; true when the latch
    /// closed in time.
    pub fn wait_blocking_timeout(&self, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self.lock.lock();
        while !self.is_closed() {
            let (next, timed_out) = self.cond.wait_until(guard, deadline);
            guard = next;
            if timed_out {
                return self.is_closed();
            }
        }
        true
    }
}

// ---- workers ----

/// The identity of a [`WorkerInfo`] (Go compared `*WorkerInfo` pointers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkerId(pub u64);

impl WorkerId {
    /// A process-unique id.
    pub fn next() -> WorkerId {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        WorkerId(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// A worker process the daemon started or adopted (Go `*os.Process`). The
/// task that spawned it owns the child and reaps it, then closes
/// [`WorkerInfo::wait`].
// RIIR-NEEDS(3d-1): signalling (kill/terminate) goes through veer-sys; Go
// used os.Process.Kill/Signal and os.FindProcess for adopted workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerProcess {
    pub pid: i64,
}

/// Go `WorkerInfo`: one userspace worker process and what it was sent.
/// Owned by [`WorkerState`] and changed under [`ProcessManager::state`].
#[derive(Debug, Clone)]
pub struct WorkerInfo {
    /// Stands in for the Go pointer identity.
    pub id: WorkerId,
    pub worker_index: i64,
    pub kind: String,
    pub rules: Vec<Rule>,
    pub ranges: Vec<PortRange>,
    pub sites: Vec<Site>,
    pub desired_generation: u64,
    pub applied_generation: u64,
    pub config_sent_at: GoTime,
    pub failed_rules: BTreeMap<i64, bool>,
    pub failed_ranges: BTreeMap<i64, bool>,
    pub failed_sites: BTreeMap<i64, bool>,
    pub rule_errors: BTreeMap<i64, String>,
    pub range_errors: BTreeMap<i64, String>,
    pub last_error: String,
    pub rule_stats: BTreeMap<i64, RuleStatsReport>,
    pub range_stats: BTreeMap<i64, RangeStatsReport>,
    pub site_stats_map: Vec<SiteStatsReport>,
    pub process: Option<WorkerProcess>,
    pub process_start_ticks: u64,
    pub adopted_process: bool,
    /// The control connection. Go's `writeMu` serialized writes on it; that
    /// lock lives inside the connection here.
    pub conn: Option<Arc<WorkerConn>>,
    pub starting: bool,
    pub running: bool,
    pub errored: bool,
    pub draining: bool,
    pub active_rule_ids: Vec<i64>,
    pub active_range_ids: Vec<i64>,
    pub retry_count: i64,
    pub next_retry: GoTime,
    pub binary_hash: String,
    pub last_start: GoTime,
    pub last_message_at: GoTime,
    pub last_issue_at: GoTime,
    pub last_issue_text: String,
    pub stale_recover_at: GoTime,
    /// Closed when the process exits (Go `waitCh`).
    pub wait: Option<Arc<Latch>>,
}

impl Default for WorkerInfo {
    fn default() -> WorkerInfo {
        WorkerInfo {
            id: WorkerId::next(),
            worker_index: 0,
            kind: String::new(),
            rules: Vec::new(),
            ranges: Vec::new(),
            sites: Vec::new(),
            desired_generation: 0,
            applied_generation: 0,
            config_sent_at: GoTime::default(),
            failed_rules: BTreeMap::new(),
            failed_ranges: BTreeMap::new(),
            failed_sites: BTreeMap::new(),
            rule_errors: BTreeMap::new(),
            range_errors: BTreeMap::new(),
            last_error: String::new(),
            rule_stats: BTreeMap::new(),
            range_stats: BTreeMap::new(),
            site_stats_map: Vec::new(),
            process: None,
            process_start_ticks: 0,
            adopted_process: false,
            conn: None,
            starting: false,
            running: false,
            errored: false,
            draining: false,
            active_rule_ids: Vec::new(),
            active_range_ids: Vec::new(),
            retry_count: 0,
            next_retry: GoTime::default(),
            binary_hash: String::new(),
            last_start: GoTime::default(),
            last_message_at: GoTime::default(),
            last_issue_at: GoTime::default(),
            last_issue_text: String::new(),
            stale_recover_at: GoTime::default(),
            wait: None,
        }
    }
}

/// Go `kernelCandidateOwner`: the rule or range a kernel entry belongs to.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelCandidateOwner {
    pub kind: String,
    pub id: i64,
}

// ---- the state Go guarded with `mu` ----

/// Every field Go's `ProcessManager.mu` guarded, grouped. Lock it through
/// [`ProcessManager::state`]; see the module documentation.
#[derive(Default)]
pub struct PmState {
    pub workers: WorkerState,
    pub reconcile: ReconcileState,
    pub plans: PlanState,
    pub plugin_catalog: PluginCatalogState,
    pub plugin_reconcile: PluginReconcileState,
    pub managed: ManagedRuntimeState,
    pub kernel: KernelState,
    pub kernel_stats: KernelStatsState,
    pub kernel_retry: KernelRetryState,
    pub kernel_netlink: KernelNetlinkState,
    pub inventory: NetworkInventoryState,
    pub redistribute: RedistributeState,
    pub shutting_down: bool,
}

/// The userspace workers.
#[derive(Default)]
pub struct WorkerState {
    pub rule_workers: BTreeMap<i64, WorkerInfo>,
    pub range_workers: BTreeMap<i64, WorkerInfo>,
    pub shared_proxy: Option<WorkerInfo>,
    pub draining_workers: Vec<WorkerInfo>,
    pub preserved_workers: BTreeMap<UserspaceWorkerHandoffKey, UserspaceWorkerHandoffRecord>,
    pub last_worker_registration_failure_at: GoTime,
}

impl WorkerState {
    /// The worker with this id, wherever it is (Go held the pointer).
    pub fn find(&self, id: WorkerId) -> Option<&WorkerInfo> {
        self.rule_workers
            .values()
            .chain(self.range_workers.values())
            .chain(self.shared_proxy.iter())
            .chain(self.draining_workers.iter())
            .find(|wi| wi.id == id)
    }

    pub fn find_mut(&mut self, id: WorkerId) -> Option<&mut WorkerInfo> {
        self.rule_workers
            .values_mut()
            .chain(self.range_workers.values_mut())
            .chain(self.shared_proxy.iter_mut())
            .chain(self.draining_workers.iter_mut())
            .find(|wi| wi.id == id)
    }
}

/// Dataplane reconcile generations and readiness.
#[derive(Default)]
pub struct ReconcileState {
    pub ready: bool,
    pub desired_generation: u64,
    pub prepared_generation: u64,
    pub applied_generation: u64,
    pub reconcile_pending_since: GoTime,
    pub reconcile_last_error: String,
    pub reconcile_retry_count: i64,
    pub reconcile_last_attempt_at: GoTime,
    pub reconcile_last_applied_at: GoTime,
}

/// The engine plans of rules, ranges and egress NATs, and the planner logs.
#[derive(Default)]
pub struct PlanState {
    pub rule_plans: BTreeMap<i64, RuleDataplanePlan>,
    pub range_plans: BTreeMap<i64, RangeDataplanePlan>,
    pub egress_nat_plans: BTreeMap<i64, RuleDataplanePlan>,
    pub enabled_egress_nats: BTreeMap<i64, bool>,
    pub dynamic_egress_nat_parents: BTreeSet<String>,
    pub last_rule_plan_log: BTreeMap<i64, String>,
    pub last_range_plan_log: BTreeMap<i64, String>,
    pub last_planner_summary: String,
}

/// The plugin update monitor: applied snapshot, detected changes, watch.
#[derive(Default)]
pub struct PluginCatalogState {
    pub plugin_catalog_scan_running: bool,
    pub plugin_catalog_watch: Option<Arc<PluginCatalogWatcher>>,
    pub plugin_catalog_watch_open_at: GoTime,
    pub plugin_catalog_scan_mode: PluginCatalogScanMode,
    pub plugin_catalog_source_dir: String,
    pub plugin_catalog_applied_dir: String,
    pub plugin_catalog_applied_fingerprint: String,
    pub plugin_catalog_detected_fingerprint: String,
    pub plugin_catalog_pending_updates: Vec<PluginCatalogUpdate>,
    pub plugin_catalog_check_at: GoTime,
    pub plugin_catalog_last_check_result: String,
    pub plugin_catalog_last_check_error: String,
    pub plugin_catalog_last_reload_at: GoTime,
    pub plugin_catalog_last_reload_source: String,
    pub plugin_catalog_last_reload_result: String,
    pub plugin_catalog_last_reload_error: String,
}

/// The plugin reconcile and probation timers.
#[derive(Default)]
pub struct PluginReconcileState {
    pub plugin_probation_check_at: GoTime,
    pub plugin_reconcile_last_error: String,
    pub plugin_reconcile_retry_count: i64,
    pub plugin_reconcile_next_retry_at: GoTime,
    pub plugin_reconcile_last_attempt_at: GoTime,
    pub plugin_reconcile_last_applied_at: GoTime,
}

/// Managed networks and IPv6 assignments: the runtime reload queue and its
/// status.
#[derive(Default)]
pub struct ManagedRuntimeState {
    pub managed_runtime_reload_applied_fingerprint: String,
    pub managed_runtime_drift_check_at: GoTime,
    pub managed_network_interfaces: BTreeSet<String>,
    pub ipv6_assignments_configured: bool,
    pub ipv6_assignment_interfaces: BTreeSet<String>,
    pub managed_runtime_reload_pending: bool,
    pub managed_runtime_reload_due_at: GoTime,
    pub managed_runtime_reload_interfaces: BTreeSet<String>,
    pub managed_runtime_reload_suppress_until: BTreeMap<String, GoTime>,
    pub managed_runtime_reload_retry_delay: GoDuration,
    pub managed_runtime_link_instances: BTreeMap<String, ManagedRuntimeLinkInstance>,
    pub managed_runtime_reload_last_requested_at: GoTime,
    pub managed_runtime_reload_last_request_source: String,
    pub managed_runtime_reload_last_request_summary: String,
    pub managed_runtime_reload_last_started_at: GoTime,
    pub managed_runtime_reload_last_completed_at: GoTime,
    pub managed_runtime_reload_last_result: String,
    pub managed_runtime_reload_last_applied_summary: String,
    pub managed_runtime_reload_last_error: String,
}

/// What the kernel dataplane carries, its maintenance timers, attachment
/// health and pressure.
#[derive(Default)]
pub struct KernelState {
    pub kernel_rules: BTreeMap<i64, bool>,
    pub kernel_ranges: BTreeMap<i64, bool>,
    pub kernel_egress_nats: BTreeMap<i64, bool>,
    pub kernel_rule_engines: BTreeMap<i64, String>,
    pub kernel_range_engines: BTreeMap<i64, String>,
    pub kernel_egress_nat_engines: BTreeMap<i64, String>,
    pub kernel_flow_owners: BTreeMap<u32, KernelCandidateOwner>,
    pub kernel_maintenance_at: GoTime,
    pub kernel_attachment_check_at: GoTime,
    pub kernel_attachment_heal_at: GoTime,
    pub kernel_degraded_check_at: GoTime,
    pub last_kernel_attachment_issue: String,
    pub last_kernel_attachment_heal_summary: String,
    pub last_kernel_attachment_heal_error: String,
    pub kernel_pressure_snapshot: KernelRuntimePressureSnapshot,
}

/// Kernel traffic statistics and the shared runtime view, with their
/// single-flight waits.
#[derive(Default)]
pub struct KernelStatsState {
    pub kernel_rule_stats: BTreeMap<i64, RuleStatsReport>,
    pub kernel_range_stats: BTreeMap<i64, RangeStatsReport>,
    pub kernel_egress_nat_stats: BTreeMap<i64, EgressNATStatsReport>,
    /// Go initializes it with `emptyKernelRuleStatsSnapshot()`.
    pub kernel_stats_snapshot: KernelRuleStatsSnapshot,
    pub kernel_stats_at: GoTime,
    pub kernel_stats_snapshot_at: GoTime,
    /// Set while a stats refresh runs; closed when it is done.
    pub kernel_stats_refresh_wait: Option<Arc<Latch>>,
    pub kernel_runtime_snapshot: KernelRuntimeResponse,
    pub kernel_runtime_dismissed_note_keys: BTreeSet<String>,
    pub kernel_runtime_snapshot_at: GoTime,
    /// Set while a runtime snapshot runs; closed when it is done.
    pub kernel_runtime_snapshot_wait: Option<Arc<Latch>>,
    pub kernel_stats_last_duration: GoDuration,
    pub kernel_stats_last_error: String,
    pub kernel_stats_demand_at: GoTime,
}

/// The kernel fallback retry and the incremental (owner-scoped) retry.
#[derive(Default)]
pub struct KernelRetryState {
    pub kernel_retry_at: GoTime,
    pub kernel_retry_log_at: GoTime,
    pub kernel_retry_count: i64,
    pub last_kernel_retry_at: GoTime,
    pub last_kernel_retry_reason: String,
    pub kernel_incremental_retry_count: i64,
    pub kernel_incremental_retry_fallback_count: i64,
    pub last_kernel_incremental_retry_at: GoTime,
    pub last_kernel_incremental_retry_result: String,
    pub last_kernel_incremental_retry_matched_rule_owners: i64,
    pub last_kernel_incremental_retry_matched_range_owners: i64,
    pub last_kernel_incremental_retry_attempted_rule_owners: i64,
    pub last_kernel_incremental_retry_attempted_range_owners: i64,
    pub last_kernel_incremental_retry_retained_rule_owners: i64,
    pub last_kernel_incremental_retry_retained_range_owners: i64,
    pub last_kernel_incremental_retry_recovered_rule_owners: i64,
    pub last_kernel_incremental_retry_recovered_range_owners: i64,
    pub last_kernel_incremental_retry_cooldown_rule_owners: i64,
    pub last_kernel_incremental_retry_cooldown_range_owners: i64,
    pub last_kernel_incremental_retry_cooldown_summary: String,
    pub last_kernel_incremental_retry_cooldown_scope: String,
    pub last_kernel_incremental_retry_backoff_rule_owners: i64,
    pub last_kernel_incremental_retry_backoff_range_owners: i64,
    pub last_kernel_incremental_retry_backoff_summary: String,
    pub last_kernel_incremental_retry_backoff_scope: String,
    pub last_kernel_incremental_retry_backoff_max_failures: i64,
    pub last_kernel_incremental_retry_backoff_max_delay: GoDuration,
    pub last_kernel_retry_log: String,
}

/// The kernel netlink monitor: its stop latch and wake, the pending
/// recovery and the per-owner retry cooldowns.
#[derive(Default)]
pub struct KernelNetlinkState {
    /// Set while the monitor runs; closing it stops the monitor.
    pub kernel_netlink_stop: Option<Arc<Latch>>,
    /// Set while the monitor runs (Go's buffered(1) wake channel).
    pub kernel_netlink_recover_wake: Option<Arc<Notify>>,
    pub kernel_netlink_retry_at: GoTime,
    pub kernel_netlink_recover_pending: bool,
    pub kernel_netlink_recover_source: String,
    pub kernel_netlink_recover_summary: String,
    pub kernel_netlink_recover_trigger: KernelNetlinkRecoveryTrigger,
    pub kernel_netlink_recover_requested_at: GoTime,
    pub kernel_netlink_link_states: BTreeMap<i64, KernelNetlinkLinkSnapshot>,
    pub kernel_netlink_owner_retry_cooldown_until: BTreeMap<KernelCandidateOwner, KernelNetlinkOwnerRetryCooldownState>,
    pub kernel_netlink_owner_retry_failures: BTreeMap<KernelCandidateOwner, i64>,
}

/// The stabilized interface inventory (network_inventory_stability.rs).
#[derive(Default)]
pub struct NetworkInventoryState {
    pub network_inventory_stable_recheck_at: GoTime,
    pub stable_interface_infos: BTreeMap<String, InterfaceInfo>,
    pub missing_interface_states: BTreeMap<String, NetworkInterfaceMissingState>,
}

/// The debounced redistribute request.
#[derive(Default)]
pub struct RedistributeState {
    pub redistribute_pending: bool,
    pub redistribute_due_at: GoTime,
    pub redistribute_generation: u64,
}

/// What Go's `pluginCatalogUpdateMu` guarded.
#[derive(Default)]
pub struct PluginCatalogUpdateState {
    pub plugin_catalog_scan_cache: PluginCatalogFingerprintCache,
    pub plugin_catalog_compared_applied: String,
}

// ---- ProcessManager ----

/// Go `ProcessManager`: the daemon's supervisor of workers, kernel
/// dataplane, managed networks and plugins. See the module documentation
/// for the locking rules.
pub struct ProcessManager {
    // Set at construction, read-only afterwards.
    pub db: Option<Db>,
    pub cfg: Option<Arc<Config>>,
    pub sock_path: String,
    pub binary_hash: String,
    pub kernel_maintenance_every: GoDuration,

    // Sub-runtimes; each locks itself. Set at construction, never replaced
    // (the plugin runtimes right after the Arc exists: the control runtime
    // needs a reference back to the manager).
    pub kernel_runtime: Option<Arc<dyn KernelRuleRuntime>>,
    pub managed_network_runtime: Option<Arc<dyn ManagedNetworkRuntime>>,
    pub ipv6_runtime: Option<Arc<dyn Ipv6AssignmentRuntime>>,
    pub plugin_control_runtime: OnceLock<Arc<dyn PluginControlRuntime>>,
    pub plugin_runtime: OnceLock<Arc<dyn PluginDataplaneRuntime>>,
    pub plugin_catalog_cache: PluginCatalogCache,
    pub plugin_mutation_gate: PluginMutationGate,

    /// Go `mu` and everything it guarded.
    pub state: Mutex<PmState>,

    // Go's serialization mutexes; blocking threads only.
    /// Serializes redistributeWorkers calls.
    pub redistribute_mu: Mutex<()>,
    pub dataplane_reconcile_mu: Mutex<()>,
    pub plugin_reconcile_mu: Mutex<()>,
    pub plugin_package_mu: Mutex<()>,
    /// Go `pluginCatalogUpdateMu` and the fields it guarded.
    pub plugin_catalog_update: Mutex<PluginCatalogUpdateState>,

    /// Go `panelRelay` (an `atomic.Value` holding a string); see
    /// notePanelRelayForward.
    pub panel_relay: Mutex<String>,
    /// Set by changes that can move the managed network fingerprint.
    pub managed_runtime_drift_dirty: AtomicBool,
    /// True while the netlink monitor holds both its link and address
    /// subscriptions.
    pub netlink_inventory_watched: AtomicBool,

    /// The worker control socket until the accept loop takes it.
    pub listener: Mutex<Option<IpcListener>>,

    // Wakeups (Go buffered(1) channels) and lifecycle latches.
    pub managed_runtime_reload_wake: Notify,
    pub redistribute_wake: Notify,
    /// Go `shutdownCh`.
    pub shutdown: Latch,
    pub monitor_done: Latch,
    pub managed_runtime_reload_done: Latch,
    pub redistribute_done: Latch,
    pub plugin_repository_refresh_done: Latch,
}

// The manager is shared between tasks and threads.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ProcessManager>();
};

impl ProcessManager {
    /// A manager with nothing set up: Go's `&ProcessManager{}` (tests fill
    /// in what they need with struct update syntax and through `state`).
    pub fn bare() -> ProcessManager {
        ProcessManager {
            db: None,
            cfg: None,
            sock_path: String::new(),
            binary_hash: String::new(),
            kernel_maintenance_every: GoDuration::default(),
            kernel_runtime: None,
            managed_network_runtime: None,
            ipv6_runtime: None,
            plugin_control_runtime: OnceLock::new(),
            plugin_runtime: OnceLock::new(),
            plugin_catalog_cache: PluginCatalogCache::default(),
            plugin_mutation_gate: PluginMutationGate::default(),
            state: Mutex::new(PmState::default()),
            redistribute_mu: Mutex::new(()),
            dataplane_reconcile_mu: Mutex::new(()),
            plugin_reconcile_mu: Mutex::new(()),
            plugin_package_mu: Mutex::new(()),
            plugin_catalog_update: Mutex::new(PluginCatalogUpdateState::default()),
            panel_relay: Mutex::new(String::new()),
            managed_runtime_drift_dirty: AtomicBool::new(false),
            netlink_inventory_watched: AtomicBool::new(false),
            listener: Mutex::new(None),
            managed_runtime_reload_wake: Notify::new(),
            redistribute_wake: Notify::new(),
            shutdown: Latch::new(),
            monitor_done: Latch::new(),
            managed_runtime_reload_done: Latch::new(),
            redistribute_done: Latch::new(),
            plugin_repository_refresh_done: Latch::new(),
        }
    }

    /// The plugin control runtime, once set (Go's nil check).
    pub fn plugin_control_runtime(&self) -> Option<&Arc<dyn PluginControlRuntime>> {
        self.plugin_control_runtime.get()
    }

    /// The plugin dataplane runtime, once set (Go's nil check).
    pub fn plugin_runtime(&self) -> Option<&Arc<dyn PluginDataplaneRuntime>> {
        self.plugin_runtime.get()
    }

    /// Closes the control socket and removes its file; the constructor's
    /// cleanup when it fails after the listener was made.
    fn abandon_listener(&self) {
        drop(self.listener.lock().take());
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

/// Go `newProcessManager`: recovers interrupted plugin state, builds the
/// sub-runtimes, loads the userspace worker handoff and starts the
/// background loops.
///
/// It blocks (store, netlink, bpf loading): call it on a blocking thread of
/// the daemon's tokio runtime (`spawn_blocking`); the loops are spawned on
/// that runtime.
pub fn new_process_manager(db: Db, cfg: Arc<Config>, binary_hash: &str) -> Result<Arc<ProcessManager>> {
    let exe = std::env::current_exe().map_err(|err| anyhow!("get executable path: {}", crate::goerr::errno_or_io_text(&err)))?;
    let (ln, sock_path) = prepare_secure_ipc_listener(&exe.to_string_lossy())?;
    let abandon = |ln: IpcListener| {
        drop(ln);
        let _ = std::fs::remove_file(&sock_path);
    };
    if let Err(err) = recover_plugin_package_state_if_present(&cfg, &db) {
        abandon(ln);
        return Err(err.context("recover plugin package state"));
    }
    if let Err(err) = recover_pending_plugin_resource_migrations(&db) {
        abandon(ln);
        return Err(err.context("recover plugin resource migrations"));
    }
    if let Err(err) = recover_pending_plugin_net_transactions(&db, new_plugin_control_net_admin()) {
        // Retain failed journals and fence only their slots. A broken plugin
        // or disappearing interface must not stop unrelated forwarding at
        // startup.
        log::printf!("plugin network recovery incomplete; affected resources remain fenced: {err:#}");
    }

    let pm = Arc::new(ProcessManager {
        db: Some(db.clone()),
        cfg: Some(cfg.clone()),
        sock_path: sock_path.clone(),
        binary_hash: binary_hash.to_string(),
        kernel_maintenance_every: configured_kernel_maintenance_interval(),
        managed_network_runtime: Some(new_managed_network_runtime()),
        ipv6_runtime: Some(new_ipv6_assignment_runtime()),
        kernel_runtime: new_kernel_rule_runtime(&cfg),
        listener: Mutex::new(Some(ln)),
        ..ProcessManager::bare()
    });
    pm.state.lock().kernel_stats.kernel_stats_snapshot = empty_kernel_rule_stats_snapshot();

    pm.initialize_plugin_catalog_snapshot();
    let control = new_plugin_control_runtime(&db, &cfg, Arc::downgrade(&pm));
    let _ = pm.plugin_control_runtime.set(control.clone());
    if let Some(manager) = plugin_control_manager(control.as_ref()) {
        let secrets = match manager.require_plugin_secret_store() {
            Ok(secrets) => secrets,
            Err(err) => {
                let _ = control.close();
                pm.abandon_listener();
                return Err(err.context("initialize plugin secret store"));
            }
        };
        // Read through the cache, so the first reconcile does not scan again.
        let (mut catalog, catalog_cfg, _) = pm.plugin_catalog_with_state(Some(&cfg));
        apply_plugin_control_registration_surfaces(&mut catalog, &catalog_cfg);
        let catalog = resolve_plugin_catalog_after_runtime_surfaces(catalog);
        if let Err(err) = secrets.migrate_plugin_secrets(&catalog) {
            let _ = control.close();
            pm.abandon_listener();
            return Err(err.context("migrate plugin secrets"));
        }
    }
    if let Some(runtime) = new_plugin_dataplane_runtime(&cfg) {
        let _ = pm.plugin_runtime.set(runtime);
    }
    match load_userspace_worker_handoff(&sock_path, userspace_worker_preserve_on_close()) {
        Err(err) => log::printf!("userspace worker handoff unavailable: {err:#}"),
        Ok(preserved) if !preserved.is_empty() => {
            let count = preserved.len();
            pm.state.lock().workers.preserved_workers = preserved;
            log::printf!("userspace worker handoff: loaded {count} preserved process(es)");
        }
        Ok(_) => {}
    }

    if let Some(kernel) = &pm.kernel_runtime {
        let (available, reason) = kernel.available();
        let profile_fields = kernel_adaptive_map_profile_log_fields(&current_kernel_adaptive_map_profile());
        if available {
            log::printf!("kernel dataplane ready (default_engine={}): {reason} | {profile_fields}", cfg.default_engine);
        } else {
            log::printf!("kernel dataplane unavailable (default_engine={}): {reason} | {profile_fields}", cfg.default_engine);
        }
    }

    let runtime = tokio::runtime::Handle::current();
    runtime.spawn(pm.clone().monitor_loop());
    runtime.spawn(pm.clone().managed_runtime_reload_loop());
    runtime.spawn(pm.clone().redistribute_loop());
    if cfg.plugins_enabled() {
        runtime.spawn(pm.clone().plugin_repository_refresh_loop());
    } else {
        pm.plugin_repository_refresh_done.close();
    }
    pm.start_kernel_netlink_monitor();

    Ok(pm)
}

/// Types, functions and methods of later groups the skeleton refers to.
/// Plain data types that the skeleton's own code reads are faithful copies
/// of the Go types; the others are empty placeholders; functions are
/// `todo!()` stubs. Each names the group that owns it (`RIIR-NEEDS`); the
/// coordinator moves the real ones in at merge and deletes these.
pub mod pending {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Weak};

    use anyhow::Result;
    use veer_gocompat::time::GoTime;
    use veer_store::Db;

    use super::ProcessManager;
    use crate::model::{Config, PluginCatalog, UserspaceWorkerHandoffRecord};

    // ---- placeholder types ----

    /// RIIR-NEEDS(3b-6): dataplane.go `ruleDataplanePlan` (PreferredEngine,
    /// EffectiveEngine, KernelEligible, KernelReason, FallbackReason,
    /// TransientFallback, AddrRefresh).
    #[derive(Debug, Clone, Default)]
    pub struct RuleDataplanePlan {}

    /// Go `rangeDataplanePlan = ruleDataplanePlan`.
    pub type RangeDataplanePlan = RuleDataplanePlan;

    /// RIIR-NEEDS(3b-8): userspace_hotrestart.go `userspaceWorkerHandoffKey`
    /// (faithful). The generated `UserspaceWorkerHandoffRecord` lacks Go's
    /// unexported `process *os.Process`.
    #[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct UserspaceWorkerHandoffKey {
        pub kind: String,
        pub index: i64,
    }

    /// RIIR-NEEDS(3c-3): plugin_hot_reload.go `pluginCatalogFingerprintCache`
    /// (files map, fullScanAt).
    #[derive(Debug, Default)]
    pub struct PluginCatalogFingerprintCache {}

    /// RIIR-NEEDS(3c-3): plugin_hot_reload.go `pluginCatalogScanMode`
    /// (faithful).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub enum PluginCatalogScanMode {
        /// Trusts unchanged size and mtime, hashing everything every
        /// pluginCatalogFullScanEvery; used while the tree is not watched.
        #[default]
        Auto,
        /// Hashes everything: a watched change may keep size and mtime.
        Full,
        /// Trusts size and mtime: the safety scan of a watched tree.
        TrustStat,
    }

    /// RIIR-NEEDS(3c-1): plugin_catalog_watch_{linux,other}.go
    /// `pluginCatalogWatcher` (inotify watch with its own lock).
    #[derive(Debug, Default)]
    pub struct PluginCatalogWatcher {}

    /// RIIR-NEEDS(3c-1): plugin_catalog_cache.go `pluginCatalogCache`
    /// (locks itself).
    #[derive(Debug, Default)]
    pub struct PluginCatalogCache {}

    /// RIIR-NEEDS(3c-3): plugin_mutation_gate.go `pluginMutationGate`
    /// (mutex + condition variable inside).
    #[derive(Debug, Default)]
    pub struct PluginMutationGate {}

    /// RIIR-NEEDS(3b-1): kernel_runtime.go `kernelRuleStatsSnapshot`
    /// (ByRuleID map[uint32]kernelRuleStats). Its Default must equal Go's
    /// `emptyKernelRuleStatsSnapshot()`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelRuleStatsSnapshot {}

    /// RIIR-NEEDS(3b-6): procmgr_kernel_netlink.go
    /// `kernelNetlinkRecoveryTrigger` (faithful fields; its methods are 3b-6's).
    #[derive(Debug, Clone, Default)]
    pub struct KernelNetlinkRecoveryTrigger {
        pub interface_names: BTreeSet<String>,
        pub link_indexes: BTreeSet<i64>,
        pub link_neighbor_interfaces: BTreeSet<String>,
        pub link_neighbor_indexes: BTreeSet<i64>,
        pub link_fdb_interfaces: BTreeSet<String>,
        pub link_fdb_indexes: BTreeSet<i64>,
        pub addr_families: BTreeSet<String>,
        pub backend_ips: BTreeSet<String>,
        pub backend_macs: BTreeSet<String>,
        pub sources: BTreeSet<String>,
    }

    /// RIIR-NEEDS(3b-6): procmgr_kernel_netlink.go `kernelNetlinkLinkSnapshot`
    /// (faithful).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct KernelNetlinkLinkSnapshot {
        pub name: String,
        pub link_type: String,
        pub master_index: i64,
        pub admin_up: bool,
        pub lower_up: bool,
        pub oper_state: String,
    }

    /// RIIR-NEEDS(3b-6): procmgr_kernel_retry_partial.go
    /// `kernelNetlinkOwnerRetryCooldownState` (faithful).
    #[derive(Debug, Clone, Default)]
    pub struct KernelNetlinkOwnerRetryCooldownState {
        pub until: GoTime,
        pub source: String,
    }

    /// RIIR-NEEDS(3b-5): kernel_runtime_pressure.go
    /// `kernelRuntimePressureSnapshot` (Engine, Level, Active, Reason,
    /// AssignedEntries, SampledAt, Flows/NAT entries and capacities).
    #[derive(Debug, Clone, Default)]
    pub struct KernelRuntimePressureSnapshot {}

    /// RIIR-NEEDS(3b-7): procmgr_managed_network_reload.go
    /// `managedRuntimeLinkInstance` (faithful).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct ManagedRuntimeLinkInstance {
        pub ifindex: i64,
        pub master_index: i64,
    }

    /// RIIR-NEEDS(3d-1): a worker's control connection: an id for Go's
    /// `wi.conn == conn` comparisons, the write half behind a tokio Mutex
    /// (Go `writeMu`, held across the write), and close.
    #[derive(Debug, Default)]
    pub struct WorkerConn {}

    /// RIIR-NEEDS(3c-2): plugin_control_runtime.go's concrete
    /// `*pluginControlManager`.
    #[derive(Debug, Default)]
    pub struct PluginControlManager {}

    /// RIIR-NEEDS(3c-11): plugin_secrets.go's secret store.
    #[derive(Debug, Default)]
    pub struct PluginSecretStore {}

    /// RIIR-NEEDS(3b-2): kernel_capacity.go `kernelAdaptiveMapProfile`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelAdaptiveMapProfile {}

    // ---- placeholder traits (Go interfaces) ----

    /// RIIR-NEEDS(3b-1): kernel_runtime.go `kernelRuleRuntime` (Available,
    /// Reconcile, SnapshotStats, Maintain, SnapshotAssignments, Close).
    pub trait KernelRuleRuntime: Send + Sync {
        fn available(&self) -> (bool, String);
    }

    /// RIIR-NEEDS(3b-7): managed_network_runtime.go `managedNetworkRuntime`.
    pub trait ManagedNetworkRuntime: Send + Sync {}

    /// RIIR-NEEDS(3b-7): ipv6_assignment_runtime.go `ipv6AssignmentRuntime`.
    pub trait Ipv6AssignmentRuntime: Send + Sync {}

    /// RIIR-NEEDS(3c-2): plugin_control_runtime.go `pluginControlRuntime`.
    pub trait PluginControlRuntime: Send + Sync {
        fn close(&self) -> Result<()>;
    }

    /// RIIR-NEEDS(3c-10): plugin_dataplane.go `pluginDataplaneRuntime`.
    pub trait PluginDataplaneRuntime: Send + Sync {}

    /// RIIR-NEEDS(3c-6): plugin_control_net.go `pluginControlNetAdmin`.
    pub trait PluginControlNetAdmin: Send + Sync {}

    // ---- stub functions ----

    /// RIIR-NEEDS(3c-13): plugin_package_trust.go `recoverPluginPackageStateIfPresent`.
    pub fn recover_plugin_package_state_if_present(_cfg: &Config, _db: &Db) -> Result<()> {
        todo!("RIIR-NEEDS(3c-13): recover_plugin_package_state_if_present")
    }

    /// RIIR-NEEDS(3c-8): plugin_resource_migration.go `recoverPendingPluginResourceMigrations`.
    pub fn recover_pending_plugin_resource_migrations(_db: &Db) -> Result<()> {
        todo!("RIIR-NEEDS(3c-8): recover_pending_plugin_resource_migrations")
    }

    /// RIIR-NEEDS(3c-7): plugin_control_net_journal.go `recoverPendingPluginNetTransactions`.
    pub fn recover_pending_plugin_net_transactions(_db: &Db, _admin: Box<dyn PluginControlNetAdmin>) -> Result<()> {
        todo!("RIIR-NEEDS(3c-7): recover_pending_plugin_net_transactions")
    }

    /// RIIR-NEEDS(3c-6): plugin_control_net_{linux,other}.go `newPluginControlNetAdmin`.
    pub fn new_plugin_control_net_admin() -> Box<dyn PluginControlNetAdmin> {
        todo!("RIIR-NEEDS(3c-6): new_plugin_control_net_admin")
    }

    /// RIIR-NEEDS(3b-7): managed_network_runtime_linux.go / kernel_runtime_other.go
    /// `newManagedNetworkRuntime`.
    pub fn new_managed_network_runtime() -> Arc<dyn ManagedNetworkRuntime> {
        todo!("RIIR-NEEDS(3b-7): new_managed_network_runtime")
    }

    /// RIIR-NEEDS(3b-7): ipv6_assignment_runtime_linux.go / kernel_runtime_other.go
    /// `newIPv6AssignmentRuntime`.
    pub fn new_ipv6_assignment_runtime() -> Arc<dyn Ipv6AssignmentRuntime> {
        todo!("RIIR-NEEDS(3b-7): new_ipv6_assignment_runtime")
    }

    /// RIIR-NEEDS(3b-1): kernel_runtime_{linux,other}.go `newKernelRuleRuntime`
    /// (Go may return nil).
    pub fn new_kernel_rule_runtime(_cfg: &Config) -> Option<Arc<dyn KernelRuleRuntime>> {
        todo!("RIIR-NEEDS(3b-1): new_kernel_rule_runtime")
    }

    /// RIIR-NEEDS(3b-1): kernel_runtime.go `emptyKernelRuleStatsSnapshot`.
    pub fn empty_kernel_rule_stats_snapshot() -> KernelRuleStatsSnapshot {
        KernelRuleStatsSnapshot::default()
    }

    /// RIIR-NEEDS(3c-2): plugin_control_runtime.go `newPluginControlRuntime`;
    /// Go passes the manager as its `pluginEBPFMapController`, here as a
    /// weak reference (the manager owns the runtime).
    pub fn new_plugin_control_runtime(_db: &Db, _cfg: &Config, _pm: Weak<ProcessManager>) -> Arc<dyn PluginControlRuntime> {
        todo!("RIIR-NEEDS(3c-2): new_plugin_control_runtime")
    }

    /// RIIR-NEEDS(3c-2): Go's type assertion
    /// `pm.pluginControlRuntime.(*pluginControlManager)`.
    pub fn plugin_control_manager(_runtime: &dyn PluginControlRuntime) -> Option<&PluginControlManager> {
        todo!("RIIR-NEEDS(3c-2): plugin_control_manager")
    }

    impl PluginControlManager {
        /// RIIR-NEEDS(3c-11): `requirePluginSecretStore`.
        pub fn require_plugin_secret_store(&self) -> Result<Arc<PluginSecretStore>> {
            todo!("RIIR-NEEDS(3c-11): require_plugin_secret_store")
        }
    }

    impl PluginSecretStore {
        /// RIIR-NEEDS(3c-11): `migratePluginSecrets`.
        pub fn migrate_plugin_secrets(&self, _catalog: &PluginCatalog) -> Result<()> {
            todo!("RIIR-NEEDS(3c-11): migrate_plugin_secrets")
        }
    }

    /// RIIR-NEEDS(3c-10): plugin_dataplane.go `applyPluginControlRegistrationSurfaces`.
    pub fn apply_plugin_control_registration_surfaces(_catalog: &mut PluginCatalog, _cfg: &Config) {
        todo!("RIIR-NEEDS(3c-10): apply_plugin_control_registration_surfaces")
    }

    /// RIIR-NEEDS(3c-10): plugin_dataplane.go `resolvePluginCatalogAfterRuntimeSurfaces`.
    pub fn resolve_plugin_catalog_after_runtime_surfaces(_catalog: PluginCatalog) -> PluginCatalog {
        todo!("RIIR-NEEDS(3c-10): resolve_plugin_catalog_after_runtime_surfaces")
    }

    /// RIIR-NEEDS(3c-10): plugin_dataplane_{linux,other}.go `newPluginDataplaneRuntime`.
    pub fn new_plugin_dataplane_runtime(_cfg: &Config) -> Option<Arc<dyn PluginDataplaneRuntime>> {
        todo!("RIIR-NEEDS(3c-10): new_plugin_dataplane_runtime")
    }

    /// RIIR-NEEDS(3b-8): userspace_hotrestart_{linux,other}.go `loadUserspaceWorkerHandoff`.
    pub fn load_userspace_worker_handoff(
        _sock_path: &str,
        _enabled: bool,
    ) -> Result<BTreeMap<UserspaceWorkerHandoffKey, UserspaceWorkerHandoffRecord>> {
        todo!("RIIR-NEEDS(3b-8): load_userspace_worker_handoff")
    }

    /// RIIR-NEEDS(3b-7): managed_network_runtime_linux.go / kernel_runtime_other.go
    /// `userspaceWorkerPreserveOnClose`.
    pub fn userspace_worker_preserve_on_close() -> bool {
        todo!("RIIR-NEEDS(3b-7): userspace_worker_preserve_on_close")
    }

    /// RIIR-NEEDS(3b-2): kernel_capacity.go `currentKernelAdaptiveMapProfile`.
    pub fn current_kernel_adaptive_map_profile() -> KernelAdaptiveMapProfile {
        todo!("RIIR-NEEDS(3b-2): current_kernel_adaptive_map_profile")
    }

    /// RIIR-NEEDS(3b-2): kernel_capacity.go `kernelAdaptiveMapProfileLogFields`.
    pub fn kernel_adaptive_map_profile_log_fields(_profile: &KernelAdaptiveMapProfile) -> String {
        todo!("RIIR-NEEDS(3b-2): kernel_adaptive_map_profile_log_fields")
    }

    // ---- stub methods ----

    impl ProcessManager {
        /// RIIR-NEEDS(3c-3): plugin_hot_reload.go `initializePluginCatalogSnapshot`.
        pub fn initialize_plugin_catalog_snapshot(&self) {
            todo!("RIIR-NEEDS(3c-3): initialize_plugin_catalog_snapshot")
        }

        /// RIIR-NEEDS(3c-1): plugin_catalog_cache.go `pluginCatalogWithState`
        /// (catalog, the config it was read with, its fingerprint).
        pub fn plugin_catalog_with_state(&self, _fallback: Option<&Config>) -> (PluginCatalog, Config, String) {
            todo!("RIIR-NEEDS(3c-1): plugin_catalog_with_state")
        }

        /// RIIR-NEEDS(3d-1): procmgr.go `monitorLoop` (a tokio task).
        pub async fn monitor_loop(self: Arc<Self>) {
            todo!("RIIR-NEEDS(3d-1): monitor_loop")
        }

        /// RIIR-NEEDS(3b-7): procmgr_managed_network_reload.go
        /// `managedRuntimeReloadLoop` (a tokio task).
        pub async fn managed_runtime_reload_loop(self: Arc<Self>) {
            todo!("RIIR-NEEDS(3b-7): managed_runtime_reload_loop")
        }

        /// RIIR-NEEDS(3d-1): procmgr.go `redistributeLoop` (a tokio task).
        pub async fn redistribute_loop(self: Arc<Self>) {
            todo!("RIIR-NEEDS(3d-1): redistribute_loop")
        }

        /// RIIR-NEEDS(3c-13): plugin_repository_refresh.go
        /// `pluginRepositoryRefreshLoop` (a tokio task; closes
        /// plugin_repository_refresh_done when it ends).
        pub async fn plugin_repository_refresh_loop(self: Arc<Self>) {
            todo!("RIIR-NEEDS(3c-13): plugin_repository_refresh_loop")
        }

        /// RIIR-NEEDS(3b-6): procmgr_kernel_netlink_linux.go `startKernelNetlinkMonitor`.
        pub fn start_kernel_netlink_monitor(self: &Arc<Self>) {
            todo!("RIIR-NEEDS(3b-6): start_kernel_netlink_monitor")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_maintenance_interval_reads_the_environment() {
        // One test owns both variables (tests run in parallel).
        std::env::remove_var(VEER_KERNEL_MAINTENANCE_INTERVAL_ENV);
        std::env::remove_var(FORWARD_KERNEL_MAINTENANCE_INTERVAL_ENV);
        assert_eq!(configured_kernel_maintenance_interval(), KERNEL_MAINTENANCE_INTERVAL);
        std::env::set_var(FORWARD_KERNEL_MAINTENANCE_INTERVAL_ENV, "250");
        assert_eq!(configured_kernel_maintenance_interval(), GoDuration::from_millis(250));
        std::env::set_var(VEER_KERNEL_MAINTENANCE_INTERVAL_ENV, " 1500 ");
        assert_eq!(configured_kernel_maintenance_interval(), GoDuration::from_millis(1500));
        for bad in ["0", "-5", "fast", "1.5"] {
            std::env::set_var(VEER_KERNEL_MAINTENANCE_INTERVAL_ENV, bad);
            assert_eq!(configured_kernel_maintenance_interval(), KERNEL_MAINTENANCE_INTERVAL, "value {bad:?}");
        }
        // Set but empty: the primary wins, so the default applies.
        std::env::set_var(VEER_KERNEL_MAINTENANCE_INTERVAL_ENV, "");
        assert_eq!(configured_kernel_maintenance_interval(), KERNEL_MAINTENANCE_INTERVAL);
        std::env::remove_var(VEER_KERNEL_MAINTENANCE_INTERVAL_ENV);
        std::env::remove_var(FORWARD_KERNEL_MAINTENANCE_INTERVAL_ENV);
    }

    #[test]
    fn latch_releases_blocking_and_async_waiters() {
        let latch = Arc::new(Latch::new());
        assert!(!latch.wait_blocking_timeout(Duration::from_millis(10)));
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let waiter = {
            let latch = latch.clone();
            std::thread::spawn(move || latch.wait_blocking())
        };
        let task = {
            let latch = latch.clone();
            runtime.spawn(async move { latch.wait().await })
        };
        std::thread::sleep(Duration::from_millis(20));
        assert!(latch.close());
        assert!(!latch.close(), "a second close is a no-op");
        waiter.join().unwrap();
        runtime.block_on(task).unwrap();
        // Waiting on a closed latch returns at once.
        runtime.block_on(latch.wait());
        assert!(latch.wait_blocking_timeout(Duration::ZERO));
    }

    #[test]
    fn workers_are_found_by_id_wherever_they_are() {
        let mut workers = WorkerState::default();
        let rule = WorkerInfo { worker_index: 0, kind: WORKER_KIND_RULE.into(), ..Default::default() };
        let draining = WorkerInfo { worker_index: 3, kind: WORKER_KIND_RANGE.into(), draining: true, ..Default::default() };
        let (rule_id, draining_id) = (rule.id, draining.id);
        assert_ne!(rule_id, draining_id);
        workers.rule_workers.insert(0, rule);
        workers.draining_workers.push(draining);
        workers.find_mut(draining_id).unwrap().errored = true;
        assert!(workers.find(draining_id).unwrap().errored);
        assert_eq!(workers.find(rule_id).unwrap().kind, "rule");
        assert!(workers.find(WorkerId::next()).is_none());
    }

    #[test]
    fn bare_manager_starts_empty() {
        let pm = ProcessManager::bare();
        let st = pm.state.lock();
        assert!(!st.reconcile.ready && !st.shutting_down);
        assert!(st.workers.rule_workers.is_empty() && st.workers.shared_proxy.is_none());
        assert!(st.kernel_stats.kernel_runtime_snapshot_at.is_zero());
        drop(st);
        assert!(pm.plugin_control_runtime().is_none() && pm.plugin_runtime().is_none());
        assert!(!pm.shutdown.is_closed());
    }
}
