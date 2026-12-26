//! Port of the monitor of internal/app/procmgr.go: `monitorLoop` (every
//! 2 s: kernel maintenance, attachment checks and self-heal, the idle
//! degraded rebuild check, kernel pressure, the transient fallback retry,
//! the kernel stats refresh, worker retries, restarts, ACK timeouts and
//! stale controls, draining worker cleanup, the managed network and plugin
//! catalog drift checks, the plugin reconcile retry and the plugin package
//! probation check) and `scheduleKernelDegradedIdleRebuildCheck`.
//!
//! Each pass blocks (store, netlink, bpf, worker starts and stops), so the
//! loop runs on a thread of its own that sleeps between passes: one wakeup a
//! pass, where a runtime timer that hands each pass to the blocking pool
//! wakes several threads. The tokio task only waits for that thread.
//!
//! Not in Go: the loop sleeps until the earliest item is due (kernel
//! maintenance every 10 s, the attachment check every 15 s, ...), at most
//! [`MONITOR_IDLE_MAX`], instead of passing every 2 s. It keeps the 2 s
//! pass while anything needs it: userspace workers, draining workers,
//! kernel pressure, a plugin directory without a working watch. A change
//! that may need a pass sooner wakes it ([`MonitorWake`]): a managed
//! network input, a dataplane reconcile, a plugin directory event, a
//! stats reader, the netlink monitor losing its subscription. Passes stay
//! at least 2 s apart.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use crate::edition;
use crate::gosync::{Condvar, Mutex};

use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::go_trim_space;
use crate::controlplane_reconcile::next_dataplane_reconcile_retry_delay;
use crate::db::db_get_sites;
use crate::kernel_runtime_pressure::{kernel_runtime_needs_redistribute_snapshot, kernel_runtime_pressure_cleared, snapshot_kernel_runtime_pressure, KernelRuntimePressureSnapshot};
use crate::kernel_runtime_recovery::{
    heal_kernel_attachments, kernel_attachment_heal_error_is_disappearing_interface, kernel_attachment_heal_error_requires_redistribute,
    kernel_attachment_heal_outcome_summary, next_kernel_attachment_heal_state, snapshot_kernel_attachment_health, summarize_kernel_attachment_heal_results,
    summarize_unhealthy_kernel_attachments,
};
use crate::kernel_runtime::PluginHookLinks;
use crate::kernel_runtime_view::snapshot_kernel_runtime_engines;
use crate::kernel_runtime_pressure::KernelRuntimePressureLevel;
use crate::plugin_hot_reload::PLUGIN_CATALOG_DRIFT_SAFETY_EVERY;
use crate::plugin_package_probation::{plugin_package_probation_check_idle, PLUGIN_PACKAGE_PROBATION_CHECK_EVERY, PLUGIN_PACKAGE_PROBATION_IDLE_RECHECK_EVERY};
use crate::plugin_package_trust::plugin_package_state_generation;
use crate::procmgr::{
    KernelState, PmState, ProcessManager, WorkerInfo, KERNEL_ATTACHMENT_CHECK_EVERY, KERNEL_DEGRADED_REBUILD_COOLDOWN, KERNEL_FALLBACK_RETRY_INTERVAL,
    KERNEL_STATS_REFRESH_INTERVAL, MANAGED_NETWORK_DRIFT_CHECK_EVERY, MANAGED_NETWORK_DRIFT_SAFETY_EVERY, MANAGED_NETWORK_RELOAD_DEBOUNCE,
    REDISTRIBUTE_RETRY_DELAY, WORKER_KIND_RANGE, WORKER_KIND_RULE, WORKER_KIND_SHARED,
};
use crate::plugin_catalog_watch::plugin_catalog_watch_healthy;
use crate::procmgr_ipc::{mark_worker_config_ack_timeout, WorkerConn};
use crate::procmgr_managed_network_reload::managed_runtime_drift_check_due;
use crate::procmgr_redistribute::CloseOnDrop;
use crate::procmgr_shutdown::round_duration;
use crate::procmgr_workers::{kill_worker_info, next_worker_retry_delay, should_log_worker_issue, should_recover_stale_worker_control};
use crate::userspace_hotrestart::{refresh_adopted_worker_process, should_start_missing_userspace_worker};

#[cfg(target_os = "linux")]
use crate::kernel_runtime_degraded_linux::kernel_runtime_idle_degraded_rebuild_reason;
#[cfg(not(target_os = "linux"))]
use crate::kernel_runtime_view::kernel_runtime_idle_degraded_rebuild_reason;

/// The monitor's tick while something needs watching, and the shortest
/// time between two passes.
pub const MONITOR_INTERVAL: GoDuration = GoDuration::from_secs(2);

/// How long an interface whose plugin hook a full re-evaluation could not
/// attach waits for the next one, unless something changes on it.
pub const PLUGIN_HOOK_RETRY_EVERY: GoDuration = GoDuration::from_secs(300);

/// The longest the monitor sleeps when nothing is due sooner: the pressure
/// sampler's idle interval (20 s), which a pass refreshes.
pub const MONITOR_IDLE_MAX: GoDuration = GoDuration::from_secs(20);

/// Brings the monitor's next pass forward: a change that may need a pass
/// before the earliest item it waited for. Shared (an Arc) with the plugin
/// directory watch, which wakes it from its own thread.
#[derive(Debug, Default)]
pub struct MonitorWake {
    generation: Mutex<u64>,
    cond: Condvar,
}

impl MonitorWake {
    pub fn wake(&self) {
        let mut generation = self.generation.lock();
        *generation = generation.wrapping_add(1);
        drop(generation);
        self.cond.notify_all();
    }

    pub fn generation(&self) -> u64 {
        *self.generation.lock()
    }

    /// Waits until `deadline` or a wake after `seen`; the generation then.
    pub fn wait_until(&self, seen: u64, deadline: Instant) -> u64 {
        let mut generation = self.generation.lock();
        // By the clock: a timed wait may end early, as on a busy Windows.
        while *generation == seen && Instant::now() < deadline {
            (generation, _) = self.cond.wait_until(generation, deadline);
        }
        *generation
    }
}

/// When `at` plus `every` comes, from `now` (now when `at` is unset).
fn due_after(at: &GoTime, every: GoDuration, now: &GoTime) -> GoDuration {
    if at.is_zero() {
        return GoDuration(0);
    }
    at.add(every).sub(now)
}

impl PmState {
    /// How long the monitor may sleep after a pass at `now`: until the
    /// earliest item its next pass would run is due, MONITOR_INTERVAL while
    /// anything needs the 2 s pass, and never longer than
    /// MONITOR_IDLE_MAX. `kernel_maintenance_every` is the manager's, None
    /// without a kernel runtime; `plugins_enabled` says whether the plugin
    /// directory is watched; `netlink_watched` and `drift_dirty` are the
    /// manager's flags.
    pub fn monitor_next_delay_locked(
        &self,
        now: &GoTime,
        kernel_maintenance_every: Option<GoDuration>,
        plugins_enabled: bool,
        netlink_watched: bool,
        drift_dirty: bool,
    ) -> GoDuration {
        let w = &self.workers;
        let workers = w.rule_workers.values().any(|wi| !wi.rules.is_empty())
            || w.range_workers.values().any(|wi| !wi.ranges.is_empty())
            || w.shared_proxy.is_some()
            || !w.draining_workers.is_empty();
        let pressure = &self.kernel.kernel_pressure_snapshot;
        let pressured = pressure.is_active() || pressure.level() != KernelRuntimePressureLevel::None || self.has_pressure_triggered_kernel_fallbacks_locked();
        let catalog = &self.plugin_catalog;
        let catalog_unwatched = plugins_enabled && (catalog.plugin_catalog_scan_running || !plugin_catalog_watch_healthy(catalog.plugin_catalog_watch.as_deref()));
        if workers || pressured || catalog_unwatched {
            return MONITOR_INTERVAL;
        }
        let mut due = vec![MONITOR_IDLE_MAX];
        if let Some(maintenance_every) = kernel_maintenance_every {
            let k = &self.kernel;
            due.push(due_after(&k.kernel_maintenance_at, maintenance_every, now));
            due.push(due_after(&k.kernel_attachment_check_at, KERNEL_ATTACHMENT_CHECK_EVERY, now));
            due.push(due_after(&k.kernel_degraded_check_at, KERNEL_DEGRADED_REBUILD_COOLDOWN, now));
            if !self.summarize_transient_kernel_fallbacks_locked().is_empty() {
                due.push(due_after(&self.kernel_retry.kernel_retry_at, KERNEL_FALLBACK_RETRY_INTERVAL, now));
            }
            let ks = &self.kernel_stats;
            if k.has_stats_owners() && !ks.kernel_stats_demand_at.is_zero() && now.sub(&ks.kernel_stats_demand_at) <= crate::procmgr::KERNEL_STATS_DEMAND_WINDOW {
                due.push(due_after(&ks.kernel_stats_at, KERNEL_STATS_REFRESH_INTERVAL, now));
            }
        }
        let drift_every = if !netlink_watched || drift_dirty { MANAGED_NETWORK_DRIFT_CHECK_EVERY } else { MANAGED_NETWORK_DRIFT_SAFETY_EVERY };
        due.push(due_after(&self.managed.managed_runtime_drift_check_at, drift_every, now));
        if plugins_enabled {
            due.push(due_after(&catalog.plugin_catalog_check_at, PLUGIN_CATALOG_DRIFT_SAFETY_EVERY, now));
        }
        let pr = &self.plugin_reconcile;
        if edition::PLUGIN_HOST {
            let probation_idle = plugin_package_probation_check_idle(pr.plugin_probation_idle.as_ref(), plugin_package_state_generation(), now);
            let probation_every = if probation_idle { PLUGIN_PACKAGE_PROBATION_IDLE_RECHECK_EVERY } else { PLUGIN_PACKAGE_PROBATION_CHECK_EVERY };
            due.push(due_after(&pr.plugin_probation_check_at, probation_every, now));
        }
        if !go_trim_space(&pr.plugin_reconcile_last_error).is_empty() {
            due.push(if pr.plugin_reconcile_next_retry_at.is_zero() { GoDuration(0) } else { pr.plugin_reconcile_next_retry_at.sub(now) });
        }
        let recheck = &self.inventory.network_inventory_stable_recheck_at;
        if !recheck.is_zero() {
            due.push(recheck.sub(now));
        }
        let earliest = due.into_iter().min().unwrap_or(MONITOR_IDLE_MAX);
        earliest.max(MONITOR_INTERVAL).min(MONITOR_IDLE_MAX)
    }
}

impl KernelState {
    /// Notes where the plugin hooks run. The interfaces that need a full
    /// re-evaluation now because their hook is missing: a hook goes by
    /// ifindex, and no rule, NAT or egress target has to use the interface.
    /// Each set is asked for once, then every PLUGIN_HOOK_RETRY_EVERY.
    pub fn note_plugin_hook_links(&mut self, links: PluginHookLinks, now: &GoTime) -> Vec<String> {
        self.plugin_hook_links = links.names;
        let asked = links.unhooked == self.unhooked_links && now.sub(&self.unhooked_links_at) < PLUGIN_HOOK_RETRY_EVERY;
        if links.unhooked.is_empty() || asked {
            if links.unhooked.is_empty() {
                self.unhooked_links.clear();
            }
            return Vec::new();
        }
        self.unhooked_links = links.unhooked;
        self.unhooked_links_at = now.clone();
        self.unhooked_links.keys().cloned().collect()
    }
}

/// Go `scheduleKernelDegradedIdleRebuildCheck`: (check now, next last
/// check time), at most every 30 s and only with a kernel runtime.
pub fn schedule_kernel_degraded_idle_rebuild_check(last_checked_at: &GoTime, now: &GoTime, runtime_present: bool) -> (bool, GoTime) {
    if !runtime_present {
        return (false, last_checked_at.clone());
    }
    if !last_checked_at.is_zero() && now.sub(last_checked_at) < KERNEL_DEGRADED_REBUILD_COOLDOWN {
        return (false, last_checked_at.clone());
    }
    (true, now.clone())
}

/// Go's `workerRetryTask`.
struct WorkerRetryTask {
    index: i64,
    failure_count: i64,
}

/// Go's `staleControlTask`.
struct StaleControlTask {
    kind: &'static str,
    index: i64,
    conn: Option<Arc<WorkerConn>>,
    last_message_at: GoTime,
    log_issue: bool,
}

/// What a slot needs this pass (the per-slot part of Go's loop body).
enum SlotAction {
    None,
    Stale(StaleControlTask),
    RetryConfig(WorkerRetryTask),
    Restart,
}

fn check_worker_slot(wi: &mut WorkerInfo, kind: &'static str, index: i64, now: &GoTime, ready: bool) -> SlotAction {
    refresh_adopted_worker_process(wi);
    mark_worker_config_ack_timeout(wi, now);
    if should_recover_stale_worker_control(wi, now) {
        let task = StaleControlTask {
            kind,
            index,
            conn: wi.conn.clone(),
            last_message_at: wi.last_message_at.clone(),
            log_issue: should_log_worker_issue(wi, "stale control connection", now),
        };
        wi.conn = None;
        wi.running = false;
        return SlotAction::Stale(task);
    }
    if wi.errored {
        if wi.next_retry.is_zero() {
            wi.next_retry = now.add(next_worker_retry_delay(wi.retry_count + 1));
        }
        if !now.before(&wi.next_retry) {
            wi.next_retry = now.add(next_worker_retry_delay(wi.retry_count + 1));
            if wi.conn.is_some() {
                return SlotAction::RetryConfig(WorkerRetryTask { index, failure_count: wi.retry_count });
            }
            if should_start_missing_userspace_worker(Some(wi), now, ready) {
                return SlotAction::Restart;
            }
        }
        return SlotAction::None;
    }
    if should_start_missing_userspace_worker(Some(wi), now, ready) {
        return SlotAction::Restart;
    }
    SlotAction::None
}

impl ProcessManager {
    /// Go `monitorLoop` (a tokio task): a pass every 2 s until shutdown,
    /// on the "veer-monitor" thread; the task ends with the thread. The
    /// thread enters the runtime, as the blocking pool's threads do.
    pub async fn monitor_loop(self: Arc<Self>) {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let runtime = tokio::runtime::Handle::current();
        let pm = self.clone();
        let spawned = std::thread::Builder::new().name("veer-monitor".into()).spawn(move || {
            let _runtime = runtime.enter();
            pm.run_monitor();
            drop(done_tx);
        });
        match spawned {
            Ok(_) => {
                let _ = done_rx.await;
            }
            Err(err) => {
                log::printf!("monitor: no thread of its own ({err}); running on the blocking pool");
                let _ = tokio::task::spawn_blocking(move || self.run_monitor()).await;
            }
        }
    }

    /// The monitor's loop: the first pass MONITOR_INTERVAL in, each next
    /// one when [`PmState::monitor_next_delay_locked`] says from the start
    /// of the last (right away after one that took longer), or sooner on a
    /// wake, but never within MONITOR_INTERVAL of the last. Blocks until
    /// shutdown (which wakes it).
    fn run_monitor(self: &Arc<Self>) {
        let _done = CloseOnDrop(&self.monitor_done);
        let _watch = CloseWatchOnDrop(self);
        let period = MONITOR_INTERVAL.to_std();
        let mut seen = self.monitor_wake.generation();
        let mut last_pass: Option<Instant> = None;
        let mut next = Instant::now() + period;
        loop {
            loop {
                if self.shutdown.is_closed() {
                    return;
                }
                if Instant::now() >= next {
                    break;
                }
                let generation = self.monitor_wake.wait_until(seen, next);
                if generation != seen {
                    seen = generation;
                    let now = Instant::now();
                    let earliest = last_pass.map_or(now, |at| (at + period).max(now));
                    next = next.min(earliest);
                }
            }
            let started = Instant::now();
            last_pass = Some(started);
            if !self.monitor_pass() {
                return;
            }
            next = started + self.monitor_next_delay().to_std();
        }
    }

    /// See [`PmState::monitor_next_delay_locked`]. Also hands the plugin
    /// directory watch (which a pass may have opened) the wake.
    pub fn monitor_next_delay(&self) -> GoDuration {
        // Without a plugin host there is no directory to watch.
        let plugins_enabled = edition::PLUGIN_HOST && self.cfg.as_deref().is_some_and(|cfg| cfg.plugins_enabled());
        let st = self.state.lock();
        if let Some(watch) = &st.plugin_catalog.plugin_catalog_watch {
            let wake = self.monitor_wake.clone();
            watch.set_waker(Arc::new(move || wake.wake()));
        }
        st.monitor_next_delay_locked(
            &GoTime::now(),
            self.kernel_runtime.is_some().then_some(self.kernel_maintenance_every),
            plugins_enabled,
            self.netlink_inventory_watched.load(Ordering::SeqCst),
            self.managed_runtime_drift_dirty.load(Ordering::SeqCst),
        )
    }

    /// Wakes the monitor for a pass sooner than its next due item.
    pub fn wake_monitor(&self) {
        self.monitor_wake.wake();
    }

    /// One pass of the monitor (the body of Go's loop); false once the
    /// manager shuts down. Blocks.
    pub fn monitor_pass(self: &Arc<Self>) -> bool {
        let mut restart_rule_idx = Vec::new();
        let mut retry_rule_config = Vec::new();
        let mut restart_range_idx = Vec::new();
        let mut retry_range_config = Vec::new();
        let mut retry_shared_proxy = false;
        let mut shared_proxy_failure_count = 0;
        let mut stale_controls = Vec::new();
        let mut stop_draining = Vec::new();
        let mut proxy_dead = false;
        let mut refresh_kernel_stats = false;
        let mut run_kernel_maintenance = false;
        let mut check_kernel_attachments = false;
        let check_kernel_degraded_idle_rebuild;
        let mut retry_kernel_fallbacks = false;
        let mut retry_kernel_log_line = String::new();
        let mut recover_pressure_fallbacks = false;
        let mut pressure_recovery_log_line = String::new();
        let mut check_managed_runtime_drift = false;
        let mut check_plugin_catalog_drift = false;
        let mut check_plugin_probations = false;
        let mut repair_plugin_dataplane = false;
        let mut retry_plugin_reconcile = false;
        let mut kernel_attachment_recovered = String::new();
        let mut attempt_kernel_attachment_heal = false;
        let mut kernel_degraded_idle_rebuild_reason = String::new();
        let mut kernel_pressure_prev = KernelRuntimePressureSnapshot::default();
        let mut has_pressure_fallbacks = false;
        let now = GoTime::now();
        let recheck_stable_network_inventory = self.take_network_inventory_stable_recheck(now.clone());

        if self.is_shutting_down() {
            return false;
        }

        let runtime = self.kernel_runtime.clone();
        {
            let mut st = self.state.lock();
            if st.shutting_down {
                return false;
            }
            st.reap_exited_workers_locked();
            let ready = st.reconcile.ready;
            if st.should_refresh_kernel_stats_locked(self, &now) {
                refresh_kernel_stats = true;
            }
            if runtime.is_some() && (st.kernel.kernel_maintenance_at.is_zero() || now.sub(&st.kernel.kernel_maintenance_at) >= self.kernel_maintenance_every) {
                run_kernel_maintenance = true;
                st.kernel.kernel_maintenance_at = now.clone();
            }
            let netlink_watched = self.netlink_inventory_watched.load(Ordering::SeqCst);
            if runtime.is_some() && (st.kernel.kernel_attachment_check_at.is_zero() || now.sub(&st.kernel.kernel_attachment_check_at) >= KERNEL_ATTACHMENT_CHECK_EVERY) {
                check_kernel_attachments = true;
                st.kernel.kernel_attachment_check_at = now.clone();
            }
            if managed_runtime_drift_check_due(&st.managed.managed_runtime_drift_check_at, &now, netlink_watched, self.managed_runtime_drift_dirty.load(Ordering::SeqCst)) {
                check_managed_runtime_drift = true;
                st.managed.managed_runtime_drift_check_at = now.clone();
                self.managed_runtime_drift_dirty.store(false, Ordering::SeqCst);
            }
            if st.should_check_plugin_catalog_drift_locked(self.cfg.as_deref(), now.clone()) {
                check_plugin_catalog_drift = true;
                st.plugin_catalog.plugin_catalog_check_at = now.clone();
            }
            let probation_at = &st.plugin_reconcile.plugin_probation_check_at;
            if edition::PLUGIN_HOST && (probation_at.is_zero() || now.sub(probation_at) >= PLUGIN_PACKAGE_PROBATION_CHECK_EVERY) {
                check_plugin_probations = true;
                st.plugin_reconcile.plugin_probation_check_at = now.clone();
            }
            let pr = &mut st.plugin_reconcile;
            if !go_trim_space(&pr.plugin_reconcile_last_error).is_empty() && (pr.plugin_reconcile_next_retry_at.is_zero() || !now.before(&pr.plugin_reconcile_next_retry_at)) {
                retry_plugin_reconcile = true;
                pr.plugin_reconcile_next_retry_at = now.add(next_dataplane_reconcile_retry_delay(pr.plugin_reconcile_retry_count + 1));
            }
            let (check, checked_at) = schedule_kernel_degraded_idle_rebuild_check(&st.kernel.kernel_degraded_check_at, &now, runtime.is_some());
            check_kernel_degraded_idle_rebuild = check;
            st.kernel.kernel_degraded_check_at = checked_at;
            if runtime.is_some() {
                let transient_summary = st.summarize_transient_kernel_fallbacks_locked();
                has_pressure_fallbacks = st.has_pressure_triggered_kernel_fallbacks_locked();
                kernel_pressure_prev = st.kernel.kernel_pressure_snapshot.clone();
                if transient_summary.is_empty() {
                    st.take_kernel_retry_log_line_locked("", &now);
                } else if st.kernel_retry.kernel_retry_at.is_zero() || now.sub(&st.kernel_retry.kernel_retry_at) >= KERNEL_FALLBACK_RETRY_INTERVAL {
                    retry_kernel_fallbacks = true;
                    let retry = &mut st.kernel_retry;
                    retry.kernel_retry_at = now.clone();
                    retry.kernel_retry_count += 1;
                    retry.last_kernel_retry_at = now.clone();
                    retry.last_kernel_retry_reason = transient_summary.clone();
                    retry_kernel_log_line = st.take_kernel_retry_log_line_locked(&transient_summary, &now);
                }
            }
            for (idx, wi) in st.workers.rule_workers.iter_mut() {
                if wi.rules.is_empty() {
                    continue;
                }
                match check_worker_slot(wi, WORKER_KIND_RULE, *idx, &now, ready) {
                    SlotAction::None => {}
                    SlotAction::Stale(task) => stale_controls.push(task),
                    SlotAction::RetryConfig(task) => retry_rule_config.push(task),
                    SlotAction::Restart => restart_rule_idx.push(*idx),
                }
            }
            for (idx, wi) in st.workers.range_workers.iter_mut() {
                if wi.ranges.is_empty() {
                    continue;
                }
                match check_worker_slot(wi, WORKER_KIND_RANGE, *idx, &now, ready) {
                    SlotAction::None => {}
                    SlotAction::Stale(task) => stale_controls.push(task),
                    SlotAction::RetryConfig(task) => retry_range_config.push(task),
                    SlotAction::Restart => restart_range_idx.push(*idx),
                }
            }
            if let Some(proxy) = st.workers.shared_proxy.as_mut() {
                match check_worker_slot(proxy, WORKER_KIND_SHARED, 0, &now, ready) {
                    SlotAction::None => {}
                    SlotAction::Stale(task) => stale_controls.push(task),
                    SlotAction::RetryConfig(task) => {
                        retry_shared_proxy = true;
                        shared_proxy_failure_count = task.failure_count;
                    }
                    SlotAction::Restart => proxy_dead = true,
                }
            }
            if !st.workers.draining_workers.is_empty() {
                let drain_timeout = GoDuration(self.cfg.as_ref().map_or(0, |cfg| cfg.drain_timeout_hours).saturating_mul(GoDuration::HOUR.0));
                let mut kept = Vec::new();
                for mut dw in std::mem::take(&mut st.workers.draining_workers) {
                    let mut stop_now = match dw.kind.as_str() {
                        WORKER_KIND_RULE => dw.draining && !dw.running && dw.active_rule_ids.is_empty(),
                        WORKER_KIND_RANGE => dw.draining && !dw.running && dw.active_range_ids.is_empty(),
                        // The shared proxy ends by itself once its last
                        // connection did (its drain checker, every 2 s); only
                        // the drain timeout stops it. Go stopped it here as
                        // it never reports running while draining, which cut
                        // its connections about 2 s after a binary upgrade.
                        WORKER_KIND_SHARED => false,
                        _ => false,
                    };
                    if !stop_now && !dw.draining && !dw.running {
                        stop_now = true;
                    }
                    if drain_timeout.0 > 0 && !stop_now && !dw.last_start.is_zero() && now.sub(&dw.last_start) > drain_timeout {
                        log::printf!("draining {} worker[{}]: timeout after {}, force stopping", dw.kind, dw.worker_index, drain_timeout.go_string());
                        stop_now = true;
                    }
                    if stop_now {
                        dw.draining = false;
                        dw.running = false;
                        stop_draining.push(dw);
                        continue;
                    }
                    kept.push(dw);
                }
                st.workers.draining_workers = kept;
            }
        }

        if run_kernel_maintenance {
            if let Some(rt) = &runtime {
                if let Err(err) = rt.maintain() {
                    log::printf!("kernel dataplane maintenance failed: {err:#}");
                }
                if rt.as_path_hold_releaser().is_some_and(|releaser| releaser.take_kernel_path_hold_release()) {
                    self.request_redistribute_workers(GoDuration(0));
                }
            }
        }
        if recheck_stable_network_inventory {
            log::print!("network runtime: interface inventory settle window elapsed, re-evaluating deferred runtime state");
            self.request_redistribute_workers(GoDuration(0));
        }
        let mut kernel_attachment_issue = String::new();
        if check_kernel_attachments {
            if let Some(rt) = &runtime {
                kernel_attachment_issue = summarize_unhealthy_kernel_attachments(&snapshot_kernel_attachment_health(Some(rt.as_ref())));
                let mut st = self.state.lock();
                let k = &mut st.kernel;
                let (issue, recovered, attempt, heal_at) =
                    next_kernel_attachment_heal_state(&k.last_kernel_attachment_issue, &k.kernel_attachment_heal_at, &now, &kernel_attachment_issue);
                k.last_kernel_attachment_issue = issue;
                kernel_attachment_recovered = recovered;
                attempt_kernel_attachment_heal = attempt;
                k.kernel_attachment_heal_at = heal_at;
                drop(st);
                #[cfg(target_os = "linux")]
                rt.repair_device_v6();
                let hook_links = rt.plugin_hook_links();
                let unhooked = self.state.lock().kernel.note_plugin_hook_links(hook_links, &now);
                if !unhooked.is_empty() {
                    log::printf!("kernel dataplane self-heal: no plugin hook on {}; scheduling full re-evaluation", unhooked.join(", "));
                    self.request_redistribute_workers(GoDuration(0));
                }
            }
            if self.plugin_runtime().and_then(|rt| rt.as_health()).is_some_and(|health| !health.plugin_dataplane_healthy()) {
                repair_plugin_dataplane = true;
            }
        }
        if attempt_kernel_attachment_heal {
            if let Some(rt) = &runtime {
                let (heal_results, heal_err) = heal_kernel_attachments(Some(rt.as_ref()));
                match heal_err {
                    Some(heal_err) => {
                        {
                            let mut st = self.state.lock();
                            st.kernel.last_kernel_attachment_heal_summary.clear();
                            st.kernel.last_kernel_attachment_heal_error = format!("{heal_err:#}");
                        }
                        if kernel_attachment_heal_error_requires_redistribute(Some(&heal_err)) {
                            if kernel_attachment_heal_error_is_disappearing_interface(Some(&heal_err)) {
                                log::printf!(
                                    "kernel dataplane self-heal: targeted attachment repair hit a disappearing interface ({kernel_attachment_issue}): {heal_err:#}; scheduling full re-evaluation"
                                );
                                self.request_redistribute_workers(MANAGED_NETWORK_RELOAD_DEBOUNCE);
                            } else {
                                log::printf!("kernel dataplane self-heal: targeted attachment repair failed ({kernel_attachment_issue}): {heal_err:#}");
                                self.request_redistribute_workers(GoDuration(0));
                            }
                        } else {
                            log::printf!(
                                "kernel dataplane self-heal: targeted attachment repair hit a disappearing interface ({kernel_attachment_issue}): {heal_err:#}; waiting for link-driven recovery"
                            );
                        }
                    }
                    None => {
                        let raw_summary = summarize_kernel_attachment_heal_results(&heal_results);
                        let post_heal_issue = summarize_unhealthy_kernel_attachments(&snapshot_kernel_attachment_health(Some(rt.as_ref())));
                        let heal_summary = kernel_attachment_heal_outcome_summary(&raw_summary, &post_heal_issue);
                        {
                            let mut st = self.state.lock();
                            st.kernel.last_kernel_attachment_issue = post_heal_issue.clone();
                            st.kernel.last_kernel_attachment_heal_summary = heal_summary;
                            st.kernel.last_kernel_attachment_heal_error.clear();
                        }
                        if go_trim_space(&post_heal_issue).is_empty() {
                            if !go_trim_space(&raw_summary).is_empty() {
                                log::printf!("kernel dataplane self-heal: repaired attachments: {raw_summary}");
                            } else {
                                log::printf!("kernel dataplane self-heal: attachment issue cleared without a full redistribute");
                            }
                        } else {
                            if !go_trim_space(&raw_summary).is_empty() {
                                log::printf!("kernel dataplane self-heal: partial repair applied ({raw_summary}), remaining issue: {post_heal_issue}");
                            } else {
                                log::printf!("kernel dataplane self-heal: targeted repair could not clear attachment issue ({post_heal_issue}), re-evaluating kernel assignments");
                            }
                            self.request_redistribute_workers(GoDuration(0));
                        }
                    }
                }
            }
        }
        if check_kernel_degraded_idle_rebuild {
            if let Some(rt) = &runtime {
                for engine in snapshot_kernel_runtime_engines(Some(rt.as_ref())) {
                    let reason = kernel_runtime_idle_degraded_rebuild_reason(&engine);
                    if !reason.is_empty() {
                        kernel_degraded_idle_rebuild_reason = reason;
                        break;
                    }
                }
            }
        }
        let kernel_pressure_current = snapshot_kernel_runtime_pressure(runtime.as_deref());
        self.state.lock().kernel.kernel_pressure_snapshot = kernel_pressure_current.clone();
        if kernel_runtime_needs_redistribute_snapshot(&kernel_pressure_current).0 {
            self.request_redistribute_workers(GoDuration(0));
        }
        if has_pressure_fallbacks && kernel_runtime_pressure_cleared(&kernel_pressure_prev, &kernel_pressure_current) {
            let mut engine = go_trim_space(&kernel_pressure_prev.engine).to_string();
            if engine.is_empty() {
                engine = "kernel".into();
            }
            recover_pressure_fallbacks = true;
            pressure_recovery_log_line = format!("kernel dataplane retry: {engine} pressure cleared, re-evaluating table pressure fallbacks");
        }
        if refresh_kernel_stats {
            self.refresh_kernel_stats_cache();
        }
        if !retry_kernel_log_line.is_empty() {
            log::print!("{retry_kernel_log_line}");
        }
        if !pressure_recovery_log_line.is_empty() {
            log::print!("{pressure_recovery_log_line}");
        }
        if !kernel_attachment_recovered.is_empty() {
            log::printf!("kernel dataplane attachments recovered: {kernel_attachment_recovered}");
        }
        if retry_kernel_fallbacks && self.kernel_may_take_a_waiting_owner() {
            self.request_redistribute_workers(REDISTRIBUTE_RETRY_DELAY);
        }
        if recover_pressure_fallbacks {
            self.request_redistribute_workers(GoDuration(0));
        }
        if !kernel_degraded_idle_rebuild_reason.is_empty() {
            log::printf!("kernel dataplane self-heal: {kernel_degraded_idle_rebuild_reason}; rebuilding kernel dataplane now");
            self.request_redistribute_workers(GoDuration(0));
        }
        // Both passes yield to a plugin action or resource write made
        // through the API (the plugin mutation gate); the next attachment
        // check repeats a deferred self-heal, a deferred retry comes back
        // shortly.
        if repair_plugin_dataplane {
            match self.reconcile_plugins_in_background() {
                (_, Err(err)) => log::printf!("plugin dataplane self-heal failed: {err:#}"),
                (true, Ok(())) => log::printf!("plugin dataplane self-heal: reconciled unhealthy attachments"),
                (false, Ok(())) => {}
            }
        }
        if retry_plugin_reconcile && !repair_plugin_dataplane {
            match self.reconcile_plugins_in_background() {
                (_, Err(err)) => log::printf!("plugin runtime retry failed: {err:#}"),
                (true, Ok(())) => log::printf!("plugin runtime retry: desired state applied"),
                (false, Ok(())) => {
                    self.state.lock().plugin_reconcile.plugin_reconcile_next_retry_at = GoTime::now().add(REDISTRIBUTE_RETRY_DELAY);
                }
            }
        }
        if check_managed_runtime_drift {
            self.detect_managed_network_runtime_drift();
        }
        if edition::PLUGIN_HOST && check_plugin_catalog_drift {
            self.start_plugin_catalog_drift_check();
        }
        if edition::PLUGIN_HOST && check_plugin_probations {
            self.check_plugin_package_probations(&now);
        }

        for task in &stale_controls {
            let Some(conn) = &task.conn else { continue };
            if task.log_issue {
                let age = round_duration(GoTime::since(&task.last_message_at), GoDuration::SECOND).go_string();
                match task.kind {
                    WORKER_KIND_RULE => log::printf!("worker[{}]: stale control connection after {age}, forcing reconnect", task.index),
                    WORKER_KIND_RANGE => log::printf!("range worker[{}]: stale control connection after {age}, forcing reconnect", task.index),
                    _ => log::printf!("shared proxy: stale control connection after {age}, forcing reconnect"),
                }
            }
            conn.close();
        }
        for idx in restart_rule_idx {
            log::printf!("restarting rule worker[{idx}]");
            if let Err(err) = self.start_rule_worker(idx) {
                log::printf!("restart rule worker[{idx}]: {err:#}");
            }
        }
        for idx in restart_range_idx {
            log::printf!("restarting range worker[{idx}]");
            if let Err(err) = self.start_range_worker(idx) {
                log::printf!("restart range worker[{idx}]: {err:#}");
            }
        }
        for task in retry_rule_config {
            let id = {
                let st = self.state.lock();
                st.workers.rule_workers.get(&task.index).filter(|wi| wi.conn.is_some() && !wi.rules.is_empty()).map(|wi| wi.id)
            };
            let Some(id) = id else { continue };
            log::printf!("retrying rule worker[{}] config (failure_count={})", task.index, task.failure_count);
            let _ = self.send_rule_config(id);
        }
        for task in retry_range_config {
            let id = {
                let st = self.state.lock();
                st.workers.range_workers.get(&task.index).filter(|wi| wi.conn.is_some() && !wi.ranges.is_empty()).map(|wi| wi.id)
            };
            let Some(id) = id else { continue };
            log::printf!("retrying range worker[{}] config (failure_count={})", task.index, task.failure_count);
            let _ = self.send_range_config(id);
        }
        for dw in &stop_draining {
            log::printf!("stopping stale draining {} worker[{}]", dw.kind, dw.worker_index);
            kill_worker_info(dw);
        }

        if retry_shared_proxy || proxy_dead {
            let sites = match self.db.as_ref() {
                Some(db) => db_get_sites(db).ok(),
                None => None,
            };
            if let Some(sites) = sites {
                let enabled_sites = sites.iter().filter(|s| s.enabled).count();
                if retry_shared_proxy {
                    let id = {
                        let st = self.state.lock();
                        st.workers.shared_proxy.as_ref().filter(|p| p.conn.is_some()).map(|p| p.id)
                    };
                    if let Some(id) = id.filter(|_| enabled_sites > 0) {
                        log::printf!("retrying shared proxy config (failure_count={shared_proxy_failure_count})");
                        let _ = self.send_sites_config(id);
                    }
                }
                if proxy_dead && enabled_sites > 0 {
                    log::println!("restarting shared proxy");
                    self.start_shared_proxy();
                }
            }
        }
        // Hourly, on a pass that runs anyway (docs/DEVICES.md 9.4).
        self.auto_clean_devices(Instant::now());
        true
    }
}

/// Go's `defer pm.closePluginCatalogWatch()` of the monitor.
struct CloseWatchOnDrop<'a>(&'a ProcessManager);

impl Drop for CloseWatchOnDrop<'_> {
    fn drop(&mut self) {
        self.0.close_plugin_catalog_watch();
    }
}

#[cfg(test)]
mod tests;
