//! The body of Go's `runWorker` and `runRangeWorker`, which differ only in
//! their item type, message names and log prefix: the reconnect loop, the
//! config handling (binary-hash drain, diff and apply, status and stats
//! replies), the speed/send timers and the drain-exit check.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use veer_gocompat::json::{GoMap, GoSlice};
use veer_gocompat::log;

use super::ipc::{run_ipc_loop, IpcClient, IpcDialer, IpcFlow, IpcHandler};
use super::{
    build_range_stats_reports, build_rule_stats_reports, diff_configs, retry_unavailable_rule_bindings, reuse_live_rule_stats, rule_stats_map_has_activity,
    same_userspace_rule_config, sorted_int64_set_keys, sorted_rule_active_ids, start_rule_binding_with_degraded_state, RuleBinding, RuleStats, RuleStatsMap,
};
use crate::gocontext::Ctx;
use crate::gosync::Mutex;
use crate::listener_set::{stats_send_interval, stats_update_interval, WORKER_STATS_IDLE_SEND_INTERVAL, WORKER_STATS_IDLE_UPDATE_INTERVAL};
use crate::model::{IPCMessage, PortRange, Rule};
use crate::range_worker::{retry_unavailable_range_bindings, same_userspace_range_config, start_range_binding_with_degraded_state, RangeBinding};
use crate::userspace_binding::{userspace_binding_status, UserspaceBindingGroup};

/// What differs between the rule worker and the range worker.
pub trait UserspaceWorkerKind: Send + Sync + 'static {
    type Item: Clone + Send + Sync + 'static;
    type Binding: Send + Sync + 'static;

    /// The log prefix: `worker` / `range worker`.
    const LOG_NAME: &'static str;
    const REGISTER_TYPE: &'static str;
    const CONFIG_TYPE: &'static str;
    /// `rules` / `ranges` in the drain-exit log line.
    const ITEMS: &'static str;

    fn id(item: &Self::Item) -> i64;
    fn items(msg: &IPCMessage) -> &[Self::Item];
    fn same_config(a: &Self::Item, b: &Self::Item) -> bool;
    fn group(binding: &Self::Binding) -> Option<&Arc<UserspaceBindingGroup>>;
    fn start(worker_index: i64, item: &Self::Item, stats: Option<Arc<RuleStats>>) -> impl Future<Output = anyhow::Result<(Arc<Self::Binding>, Option<anyhow::Error>)>> + Send;
    fn retry(keep: &mut BTreeSet<i64>, start: Vec<Self::Item>, stop: Vec<i64>, desired: &[Self::Item], bindings: &BTreeMap<i64, Arc<Self::Binding>>) -> (Vec<Self::Item>, Vec<i64>);
    fn status_message(generation: u64, status: &str, error: &str, failed_ids: Vec<i64>, errors: BTreeMap<i64, String>) -> IPCMessage;
    fn draining_message(generation: u64, active_ids: Vec<i64>) -> IPCMessage;
    /// The stats message, `None` when there are no stats.
    fn stats_message(stats: Option<&RuleStatsMap>) -> Option<IPCMessage>;
    /// `all %d rule bindings failed` / `all %d port range bindings failed`.
    fn all_failed(count: usize) -> String;
}

/// The rule worker (`--worker`).
pub struct RuleWorkerKind;

impl UserspaceWorkerKind for RuleWorkerKind {
    type Item = Rule;
    type Binding = RuleBinding;
    const LOG_NAME: &'static str = "worker";
    const REGISTER_TYPE: &'static str = "register";
    const CONFIG_TYPE: &'static str = "config";
    const ITEMS: &'static str = "rules";

    fn id(item: &Rule) -> i64 {
        item.id
    }
    fn items(msg: &IPCMessage) -> &[Rule] {
        &msg.rules
    }
    fn same_config(a: &Rule, b: &Rule) -> bool {
        same_userspace_rule_config(a, b)
    }
    fn group(binding: &RuleBinding) -> Option<&Arc<UserspaceBindingGroup>> {
        binding.group.as_ref()
    }
    fn start(worker_index: i64, item: &Rule, stats: Option<Arc<RuleStats>>) -> impl Future<Output = anyhow::Result<(Arc<RuleBinding>, Option<anyhow::Error>)>> + Send {
        let item = item.clone();
        async move { start_rule_binding_with_degraded_state(worker_index, &item, stats).await }
    }
    fn retry(keep: &mut BTreeSet<i64>, start: Vec<Rule>, stop: Vec<i64>, desired: &[Rule], bindings: &BTreeMap<i64, Arc<RuleBinding>>) -> (Vec<Rule>, Vec<i64>) {
        retry_unavailable_rule_bindings(keep, start, stop, desired, bindings)
    }
    fn status_message(generation: u64, status: &str, error: &str, failed_ids: Vec<i64>, errors: BTreeMap<i64, String>) -> IPCMessage {
        super::rule_status_message(generation, status, error, failed_ids, errors)
    }
    fn draining_message(generation: u64, active_ids: Vec<i64>) -> IPCMessage {
        IPCMessage { r#type: "status".into(), generation, status: "draining".into(), active_rule_ids: GoSlice::appended(active_ids), ..Default::default() }
    }
    fn stats_message(stats: Option<&RuleStatsMap>) -> Option<IPCMessage> {
        let reports = build_rule_stats_reports(stats);
        (!reports.is_empty()).then(|| IPCMessage { r#type: "stats".into(), stats: GoSlice::from_vec(reports), ..Default::default() })
    }
    fn all_failed(count: usize) -> String {
        format!("all {count} rule bindings failed")
    }
}

/// The range worker (`--range-worker`).
pub struct RangeWorkerKind;

impl UserspaceWorkerKind for RangeWorkerKind {
    type Item = PortRange;
    type Binding = RangeBinding;
    const LOG_NAME: &'static str = "range worker";
    const REGISTER_TYPE: &'static str = "register_range";
    const CONFIG_TYPE: &'static str = "range_config";
    const ITEMS: &'static str = "ranges";

    fn id(item: &PortRange) -> i64 {
        item.id
    }
    fn items(msg: &IPCMessage) -> &[PortRange] {
        &msg.port_ranges
    }
    fn same_config(a: &PortRange, b: &PortRange) -> bool {
        same_userspace_range_config(a, b)
    }
    fn group(binding: &RangeBinding) -> Option<&Arc<UserspaceBindingGroup>> {
        binding.group.as_ref()
    }
    fn start(worker_index: i64, item: &PortRange, stats: Option<Arc<RuleStats>>) -> impl Future<Output = anyhow::Result<(Arc<RangeBinding>, Option<anyhow::Error>)>> + Send {
        let item = item.clone();
        async move { start_range_binding_with_degraded_state(worker_index, &item, stats).await }
    }
    fn retry(keep: &mut BTreeSet<i64>, start: Vec<PortRange>, stop: Vec<i64>, desired: &[PortRange], bindings: &BTreeMap<i64, Arc<RangeBinding>>) -> (Vec<PortRange>, Vec<i64>) {
        retry_unavailable_range_bindings(keep, start, stop, desired, bindings)
    }
    fn status_message(generation: u64, status: &str, error: &str, failed_ids: Vec<i64>, errors: BTreeMap<i64, String>) -> IPCMessage {
        IPCMessage {
            r#type: "status".into(),
            generation,
            status: status.into(),
            error: error.into(),
            failed_range_ids: GoSlice::appended(failed_ids),
            range_errors: GoMap::from(errors),
            ..Default::default()
        }
    }
    fn draining_message(generation: u64, active_ids: Vec<i64>) -> IPCMessage {
        IPCMessage { r#type: "status".into(), generation, status: "draining".into(), active_range_ids: GoSlice::appended(active_ids), ..Default::default() }
    }
    fn stats_message(stats: Option<&RuleStatsMap>) -> Option<IPCMessage> {
        let reports = build_range_stats_reports(stats);
        (!reports.is_empty()).then(|| IPCMessage { r#type: "range_stats".into(), range_stats: GoSlice::from_vec(reports), ..Default::default() })
    }
    fn all_failed(count: usize) -> String {
        format!("all {count} port range bindings failed")
    }
}

/// What the drain check does once a binary upgrade drained: exit the
/// process (production, Go `os.Exit(0)`) or end the worker (tests).
pub trait DrainExit: Send + Sync + 'static {
    fn exit(&self, ctx: &Ctx);
}

/// `os.Exit(0)`.
pub struct ExitOnDrain;

impl DrainExit for ExitOnDrain {
    fn exit(&self, _ctx: &Ctx) {
        std::process::exit(0);
    }
}

/// Cancels the worker's context instead of exiting (tests).
pub struct CancelOnDrain;

impl DrainExit for CancelOnDrain {
    fn exit(&self, ctx: &Ctx) {
        ctx.cancel();
    }
}

/// Go's drain checkers ticked every 2 s from the start and did nothing until
/// an upgrade was pending. This waits for `pending` (signalled through
/// `started`) and returns a ticker on the same 2 s grid from the call, or
/// none once `ctx` ends.
pub(crate) async fn drain_ticker(ctx: &Ctx, pending: &AtomicBool, started: &tokio::sync::Notify) -> Option<tokio::time::Interval> {
    const EVERY: Duration = Duration::from_secs(2);
    let start = tokio::time::Instant::now();
    while !pending.load(Ordering::SeqCst) {
        tokio::select! {
            _ = ctx.done() => return None,
            _ = started.notified() => {}
        }
    }
    let ticks = start.elapsed().as_nanos() / EVERY.as_nanos() + 1;
    let first = start + EVERY * u32::try_from(ticks).unwrap_or(u32::MAX);
    let mut ticker = tokio::time::interval_at(first, EVERY);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    Some(ticker)
}

/// Go's `stateMu` fields.
struct WorkerState<K: UserspaceWorkerKind> {
    stats: Option<RuleStatsMap>,
    items: Option<BTreeMap<i64, K::Item>>,
    binds: Option<BTreeMap<i64, Arc<K::Binding>>>,
    generation: u64,
}

impl<K: UserspaceWorkerKind> Default for WorkerState<K> {
    fn default() -> Self {
        WorkerState { stats: None, items: None, binds: None, generation: 0 }
    }
}

/// One worker process's state.
pub struct UserspaceWorker<K: UserspaceWorkerKind> {
    pub index: i64,
    pub hash: String,
    pub ipc: IpcClient,
    state: Mutex<WorkerState<K>>,
    pending_upgrade: AtomicBool,
    /// Signalled once `pending_upgrade` turns true.
    upgrade_started: tokio::sync::Notify,
}

impl<K: UserspaceWorkerKind> UserspaceWorker<K> {
    pub fn new(index: i64, hash: String) -> UserspaceWorker<K> {
        UserspaceWorker {
            index,
            hash,
            ipc: IpcClient::default(),
            state: Mutex::new(WorkerState::default()),
            pending_upgrade: AtomicBool::new(false),
            upgrade_started: tokio::sync::Notify::new(),
        }
    }

    async fn send(&self, msg: IPCMessage) {
        let _ = self.ipc.send(&msg).await;
    }

    async fn send_status(&self, generation: u64, status: &str, error: &str, failed: Vec<i64>, errors: BTreeMap<i64, String>) {
        self.send(K::status_message(generation, status, error, failed, errors)).await;
    }

    /// Go `stopBindings(clearStats)`.
    pub async fn stop_bindings(&self, clear_stats: bool) {
        let bindings = {
            let mut state = self.state.lock();
            state.items = None;
            if clear_stats {
                state.stats = None;
            }
            state.binds.take()
        };
        for binding in bindings.into_iter().flat_map(|b| b.into_values()) {
            if let Some(group) = K::group(&binding) {
                group.stop().await;
            }
        }
    }

    /// Go `applyRules`/`applyRanges`.
    async fn apply(&self, generation: u64, items: &[K::Item]) {
        let ids: Vec<i64> = items.iter().map(K::id).collect();
        let (prev_stats, prev_items, prev_binds) = {
            let state = self.state.lock();
            (state.stats.clone(), state.items.clone(), state.binds.clone().unwrap_or_default())
        };
        let diff = diff_configs(prev_items.as_ref(), items, K::id, K::same_config);
        let mut keep = diff.keep_ids;
        let (start, stop) = K::retry(&mut keep, diff.start, diff.stop_ids, items, &prev_binds);
        let stats = reuse_live_rule_stats(prev_stats.as_ref(), &ids);
        let mut next: BTreeMap<i64, Arc<K::Binding>> = keep.iter().filter_map(|id| prev_binds.get(id).map(|b| (*id, b.clone()))).collect();
        for id in &stop {
            if let Some(group) = prev_binds.get(id).and_then(|b| K::group(b)) {
                group.stop().await;
            }
        }
        let mut failed = BTreeSet::new();
        let mut errors = BTreeMap::new();
        for item in &start {
            let id = K::id(item);
            match K::start(self.index, item, stats.get(&id).cloned()).await {
                Err(err) => {
                    failed.insert(id);
                    errors.insert(id, format!("{err:#}"));
                }
                Ok((binding, degraded)) => {
                    next.insert(id, binding);
                    if let Some(degraded) = degraded {
                        failed.insert(id);
                        errors.insert(id, format!("{degraded:#}"));
                    }
                }
            }
        }
        {
            let mut state = self.state.lock();
            state.stats = Some(stats.clone());
            state.items = Some(diff.desired);
            state.binds = Some(next.clone());
            state.generation = generation;
        }
        if items.is_empty() {
            self.send_status(generation, "idle", "", Vec::new(), BTreeMap::new()).await;
            return;
        }
        for (id, binding) in &next {
            if let (_, Some(err)) = userspace_binding_status(K::group(binding).map(|g| g.as_ref())) {
                failed.insert(*id);
                errors.insert(*id, format!("{err:#}"));
            }
        }
        let failed_ids = sorted_int64_set_keys(&failed);
        if next.is_empty() {
            self.send_status(generation, "error", &K::all_failed(items.len()), failed_ids, errors).await;
            return;
        }
        self.send_status(generation, "running", "", failed_ids, errors).await;
        if let Some(msg) = K::stats_message(Some(&stats)) {
            self.send(msg).await;
        }
    }

    /// The speed and send timers (Go's first goroutine after applyRules).
    async fn stats_loop(&self, ctx: &Ctx) {
        let start = tokio::time::Instant::now();
        let mut speed_at = start + WORKER_STATS_IDLE_UPDATE_INTERVAL;
        let mut send_at = start + WORKER_STATS_IDLE_SEND_INTERVAL;
        loop {
            let speed_first = speed_at <= send_at;
            tokio::select! {
                _ = ctx.done() => return,
                _ = tokio::time::sleep_until(if speed_first { speed_at } else { send_at }) => {}
            }
            if speed_first {
                let (stats, active) = {
                    let state = self.state.lock();
                    (state.stats.clone(), rule_stats_map_has_activity(state.stats.as_ref()))
                };
                for st in stats.iter().flat_map(|m| m.values()) {
                    st.update_speed();
                }
                speed_at = tokio::time::Instant::now() + stats_update_interval(active);
            } else {
                let (stats, active, generation, failures, errors, has_items) = {
                    let state = self.state.lock();
                    let mut failures = BTreeSet::new();
                    let mut errors = BTreeMap::new();
                    for id in state.items.iter().flat_map(|m| m.keys()) {
                        let group = state.binds.as_ref().and_then(|b| b.get(id)).and_then(|b| K::group(b));
                        if let (_, Some(err)) = userspace_binding_status(group.map(|g| g.as_ref())) {
                            failures.insert(*id);
                            errors.insert(*id, format!("{err:#}"));
                        }
                    }
                    let has_items = state.items.as_ref().is_some_and(|m| !m.is_empty());
                    (state.stats.clone(), rule_stats_map_has_activity(state.stats.as_ref()), state.generation, failures, errors, has_items)
                };
                if self.ipc.is_connected() {
                    if has_items && !self.pending_upgrade.load(Ordering::SeqCst) {
                        self.send_status(generation, "running", "", sorted_int64_set_keys(&failures), errors).await;
                    }
                    if let Some(msg) = K::stats_message(stats.as_ref()) {
                        self.send(msg).await;
                    }
                }
                send_at = tokio::time::Instant::now() + stats_send_interval(active);
            }
        }
    }

    /// The drain check (Go's ticker goroutine): every 2 s while an upgrade
    /// is pending, exit once no session is left. The ticks keep Go's grid
    /// from the start, but the ticker only runs once an upgrade is pending.
    async fn drain_loop(&self, ctx: &Ctx, exit: &dyn DrainExit) {
        let Some(mut ticker) = drain_ticker(ctx, &self.pending_upgrade, &self.upgrade_started).await else { return };
        loop {
            tokio::select! {
                _ = ctx.done() => return,
                _ = ticker.tick() => {}
            }
            // Go's snapshotRuleStatsMap: nil for an empty map too.
            let stats = self.state.lock().stats.clone().filter(|m| !m.is_empty());
            let Some(stats) = stats else {
                log::printf!("{}[{}]: binary upgraded, no {}, exiting", K::LOG_NAME, self.index, K::ITEMS);
                exit.exit(ctx);
                return;
            };
            let total: i64 = stats.values().map(|st| st.active_conns.load(Ordering::Relaxed) + st.nat_table_size.load(Ordering::Relaxed)).sum();
            if total == 0 {
                log::printf!("{}[{}]: binary upgraded and connections drained, exiting", K::LOG_NAME, self.index);
                exit.exit(ctx);
                return;
            }
        }
    }

    /// The current stats map (tests).
    pub fn stats_snapshot(&self) -> Option<RuleStatsMap> {
        self.state.lock().stats.clone()
    }

    /// The running bindings (tests).
    pub fn bindings(&self) -> BTreeMap<i64, Arc<K::Binding>> {
        self.state.lock().binds.clone().unwrap_or_default()
    }

    /// Whether a binary upgrade is pending.
    pub fn pending_upgrade(&self) -> bool {
        self.pending_upgrade.load(Ordering::SeqCst)
    }
}

impl<K: UserspaceWorkerKind> IpcHandler for UserspaceWorker<K> {
    fn handle(&self, msg: IPCMessage) -> impl Future<Output = IpcFlow> + Send {
        async move {
            if msg.r#type == K::CONFIG_TYPE {
                if !msg.binary_hash.is_empty() && msg.binary_hash != self.hash && !self.pending_upgrade.swap(true, Ordering::SeqCst) {
                    self.upgrade_started.notify_one();
                    log::printf!("{}[{}]: binary update detected, closing listeners for new worker", K::LOG_NAME, self.index);
                    self.stop_bindings(false).await;
                }
                if self.pending_upgrade.load(Ordering::SeqCst) {
                    log::printf!("{}[{}]: pending upgrade, ignoring config update", K::LOG_NAME, self.index);
                    let active = sorted_rule_active_ids(self.state.lock().stats.as_ref());
                    self.send(K::draining_message(msg.generation, active)).await;
                    return IpcFlow::Continue;
                }
                let items = K::items(&msg);
                if items.is_empty() {
                    self.stop_bindings(true).await;
                    self.send_status(msg.generation, "idle", "", Vec::new(), BTreeMap::new()).await;
                    return IpcFlow::Continue;
                }
                self.apply(msg.generation, items).await;
            } else if msg.r#type == "stop" {
                self.stop_bindings(true).await;
                return IpcFlow::Exit;
            }
            IpcFlow::Continue
        }
    }
}

/// Go `runWorker`/`runRangeWorker` after the hash: runs until `ctx` is
/// cancelled or a `stop` arrives, then stops every binding.
pub async fn run_userspace_worker<K: UserspaceWorkerKind>(ctx: Ctx, index: i64, hash: String, dialer: &dyn IpcDialer, exit: impl DrainExit) {
    let worker = Arc::new(UserspaceWorker::<K>::new(index, hash));
    run_userspace_worker_with(ctx, worker, dialer, Arc::new(exit)).await;
}

/// [`run_userspace_worker`] with a worker the caller keeps (tests).
pub async fn run_userspace_worker_with<K: UserspaceWorkerKind>(ctx: Ctx, worker: Arc<UserspaceWorker<K>>, dialer: &dyn IpcDialer, exit: Arc<dyn DrainExit>) {
    let stats_task = {
        let (worker, ctx) = (worker.clone(), ctx.clone());
        tokio::spawn(async move { worker.stats_loop(&ctx).await })
    };
    let drain_task = {
        let (worker, ctx) = (worker.clone(), ctx.clone());
        tokio::spawn(async move { worker.drain_loop(&ctx, exit.as_ref()).await })
    };
    let register = IPCMessage { r#type: K::REGISTER_TYPE.into(), worker_index: worker.index, binary_hash: worker.hash.clone(), ..Default::default() };
    let disconnected = format!("{}[{}]: disconnected from master, reconnecting...", K::LOG_NAME, worker.index);
    run_ipc_loop(&ctx, dialer, &worker.ipc, &register, &disconnected, worker.as_ref()).await;
    worker.ipc.close_current();
    worker.stop_bindings(true).await;
    ctx.cancel();
    let _ = stats_task.await;
    let _ = drain_task.await;
}
