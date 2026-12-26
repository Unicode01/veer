//! Port of the worker lifecycle of internal/app/procmgr.go: the retry and
//! backoff state (`nextWorkerRetryDelay`, `resetWorkerRetryState`,
//! `scheduleWorkerRetry`, `shouldLogWorkerIssue`,
//! `shouldRecoverStaleWorkerControl`, `recordWorkerStatusError`), readiness
//! (`setReady`, `isReady`, `isReadyLocked`, `reconcileSettlingLocked`,
//! `workerReadyForGeneration`), the worker processes (`startRuleWorker`,
//! `startRangeWorker`, `startSharedProxy`), and their stop and detach
//! (`killWorkerInfo`, `detachWorkerInfo`, `uniqueWorkerInfosByProcess`).
//!
//! Processes: the daemon spawns `<exe> --worker --id N --sock PATH` (range:
//! `--range-worker`, proxy: `--shared-proxy --sock PATH`) with inherited
//! stdio in a process group of its own (netservices.md §1.2). Go waited on
//! each child in a goroutine that also cleared the slot; here a thread
//! reaps the child and closes the slot's wait latch, and the slot is
//! cleared by the next look at it ([`PmState::reap_exited_workers_locked`]:
//! the monitor pass, the worker starts and the assignment updates), since
//! the thread holds no reference to the manager. Own children are killed
//! through their `Child` handle (never by a pid that may have been
//! reused); adopted workers by pid and start time
//! ([`stop_userspace_handoff_process`]).

use std::collections::{BTreeMap, BTreeSet};
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::go_trim_space;
use crate::controlplane_reconcile::worker_generation_applied;
use crate::dataplane::RULE_ENGINE_KERNEL;
use crate::edition;
use crate::gosync::{Mutex, RwLock};
use crate::model::{IPCMessage, UserspaceWorkerHandoffRecord};
use crate::procmgr::{
    Latch, PmState, ProcessManager, WorkerInfo, WorkerProcess, READINESS_RECONCILE_GRACE, WORKER_CONTROL_STALE_RECOVER_EVERY, WORKER_CONTROL_STALE_TIMEOUT,
    WORKER_CONTROL_STOP_WRITE_TIMEOUT, WORKER_ISSUE_LOG_EVERY, WORKER_REGISTRATION_FAILURE_UNHEALTHY_FOR, WORKER_RETRY_BASE_DELAY, WORKER_RETRY_MAX_DELAY,
};
use crate::procmgr_status::egress_nat_plan_has_nothing_to_apply;
use crate::userspace_hotrestart::{stop_userspace_handoff_process, userspace_worker_control_ready};

// ---- retry and issue state ----

/// Go `nextWorkerRetryDelay`: 1 s doubling per retry, at most a minute.
pub fn next_worker_retry_delay(retry_count: i64) -> GoDuration {
    if retry_count <= 1 {
        return WORKER_RETRY_BASE_DELAY;
    }
    let mut delay = WORKER_RETRY_BASE_DELAY;
    for _ in 1..retry_count {
        if delay >= WORKER_RETRY_MAX_DELAY {
            return WORKER_RETRY_MAX_DELAY;
        }
        delay = delay * 2;
    }
    delay.min(WORKER_RETRY_MAX_DELAY)
}

/// Go `resetWorkerRetryState`.
pub fn reset_worker_retry_state(wi: &mut WorkerInfo) {
    wi.errored = false;
    wi.retry_count = 0;
    wi.next_retry = GoTime::default();
    wi.last_issue_at = GoTime::default();
    wi.last_issue_text.clear();
    wi.last_error.clear();
    wi.rule_errors = BTreeMap::new();
    wi.range_errors = BTreeMap::new();
}

/// Go `noteWorkerMessage`: the worker is alive.
pub fn note_worker_message(wi: &mut WorkerInfo, now: &GoTime) {
    wi.last_message_at = now.clone();
    wi.stale_recover_at = GoTime::default();
}

/// Go `scheduleWorkerRetry`.
pub fn schedule_worker_retry(wi: &mut WorkerInfo, now: &GoTime) {
    wi.errored = true;
    wi.retry_count += 1;
    wi.next_retry = now.add(next_worker_retry_delay(wi.retry_count));
}

/// Go `shouldLogWorkerIssue`: a new issue, or the same one after 10
/// minutes.
pub fn should_log_worker_issue(wi: &mut WorkerInfo, issue: &str, now: &GoTime) -> bool {
    let mut issue = go_trim_space(issue);
    if issue.is_empty() {
        issue = "unknown issue";
    }
    if wi.last_issue_text != issue || wi.last_issue_at.is_zero() || now.sub(&wi.last_issue_at) >= WORKER_ISSUE_LOG_EVERY {
        wi.last_issue_text = issue.to_string();
        wi.last_issue_at = now.clone();
        return true;
    }
    false
}

/// Go `shouldRecoverStaleWorkerControl`: a connected, non-draining worker
/// silent for 30 s gets its connection dropped, at most every 30 s.
pub fn should_recover_stale_worker_control(wi: &mut WorkerInfo, now: &GoTime) -> bool {
    if wi.conn.is_none() || wi.draining || wi.last_message_at.is_zero() {
        return false;
    }
    if now.sub(&wi.last_message_at) < WORKER_CONTROL_STALE_TIMEOUT {
        return false;
    }
    if !wi.stale_recover_at.is_zero() && now.sub(&wi.stale_recover_at) < WORKER_CONTROL_STALE_RECOVER_EVERY {
        return false;
    }
    wi.stale_recover_at = now.clone();
    true
}

/// Go `cloneInt64StringMap`: the non-blank entries (empty for none).
pub fn clone_int64_string_map(src: &BTreeMap<i64, String>) -> BTreeMap<i64, String> {
    src.iter().filter(|(_, v)| !go_trim_space(v).is_empty()).map(|(k, v)| (*k, v.clone())).collect()
}

/// Go `recordWorkerStatusError`.
pub fn record_worker_status_error(wi: &mut WorkerInfo, status: &IPCMessage) {
    let error = go_trim_space(&status.error);
    if !error.is_empty() {
        wi.last_error = error.to_string();
    }
    if !status.rule_errors.is_nil() {
        wi.rule_errors = clone_int64_string_map(&status.rule_errors);
    }
    if !status.range_errors.is_nil() {
        wi.range_errors = clone_int64_string_map(&status.range_errors);
    }
}

// ---- readiness ----

impl ProcessManager {
    /// Go `setReady`: becoming ready restarts the reconnect grace of every
    /// slot without a worker.
    pub fn set_ready(&self, ready: bool) {
        let mut st = self.state.lock();
        if ready && !st.reconcile.ready {
            let now = GoTime::now();
            let workers = &mut st.workers;
            for wi in workers.rule_workers.values_mut().chain(workers.range_workers.values_mut()).chain(workers.shared_proxy.iter_mut()) {
                if wi.process.is_none() && wi.conn.is_none() {
                    wi.last_start = now.clone();
                }
            }
        }
        st.reconcile.ready = ready;
    }

    /// Go `isReady`.
    pub fn is_ready(&self) -> bool {
        self.state.lock().is_ready_locked(&GoTime::now())
    }
}

impl PmState {
    /// Go `isReadyLocked`: what /readyz reports.
    pub fn is_ready_locked(&self, now: &GoTime) -> bool {
        let r = &self.reconcile;
        if !r.ready {
            return false;
        }
        let settling = self.reconcile_settling_locked(now);
        if (r.desired_generation > r.applied_generation && !settling)
            || !go_trim_space(&r.reconcile_last_error).is_empty()
            || !self.worker_reconcile_error_locked().is_empty()
            || !go_trim_space(&self.plugin_reconcile.plugin_reconcile_last_error).is_empty()
        {
            return false;
        }
        let failure_at = &self.workers.last_worker_registration_failure_at;
        if !failure_at.is_zero() && now.sub(failure_at) < WORKER_REGISTRATION_FAILURE_UNHEALTHY_FOR {
            return false;
        }
        let desired = r.desired_generation;
        for wi in self.workers.rule_workers.values() {
            if !wi.rules.is_empty() && !userspace_worker_control_ready(Some(wi)) {
                return false;
            }
            if desired > 0 && !wi.rules.is_empty() && !worker_ready_for_generation(Some(wi), desired, settling) {
                return false;
            }
        }
        for wi in self.workers.range_workers.values() {
            if !wi.ranges.is_empty() && !userspace_worker_control_ready(Some(wi)) {
                return false;
            }
            if desired > 0 && !wi.ranges.is_empty() && !worker_ready_for_generation(Some(wi), desired, settling) {
                return false;
            }
        }
        for id in self.plans.enabled_egress_nats.keys() {
            let Some(plan) = self.plans.egress_nat_plans.get(id) else { return false };
            if egress_nat_plan_has_nothing_to_apply(plan) {
                continue;
            }
            let engine = self.kernel.kernel_egress_nat_engines.get(id).map(String::as_str).unwrap_or("");
            if !plan.kernel_eligible
                || plan.effective_engine != RULE_ENGINE_KERNEL
                || !self.kernel.kernel_egress_nats.get(id).copied().unwrap_or(false)
                || go_trim_space(engine).is_empty()
            {
                return false;
            }
        }
        let Some(proxy) = self.workers.shared_proxy.as_ref() else { return true };
        if !userspace_worker_control_ready(Some(proxy)) {
            return false;
        }
        desired == 0 || worker_ready_for_generation(Some(proxy), desired, settling)
    }

    /// Go `reconcileSettlingLocked`: a reconcile is being applied on top of
    /// an applied generation, for less than the 30 s grace. The dataplane
    /// keeps serving the applied state meanwhile, so readiness holds.
    pub fn reconcile_settling_locked(&self, now: &GoTime) -> bool {
        let r = &self.reconcile;
        r.desired_generation > r.applied_generation
            && r.applied_generation > 0
            && !r.reconcile_pending_since.is_zero()
            && now.sub(&r.reconcile_pending_since) < READINESS_RECONCILE_GRACE
    }

    /// Clears the slots whose own (not adopted) worker process exited (Go's
    /// wait goroutine did it at once; see the module docs).
    pub fn reap_exited_workers_locked(&mut self) {
        let workers = &mut self.workers;
        for wi in workers.rule_workers.values_mut().chain(workers.range_workers.values_mut()).chain(workers.shared_proxy.iter_mut()) {
            let exited = wi.process.is_some() && !wi.adopted_process && wi.wait.as_ref().is_some_and(|wait| wait.is_closed());
            if exited {
                wi.process = None;
                wi.process_start_ticks = 0;
                wi.adopted_process = false;
                wi.running = false;
                wi.conn = None;
            }
        }
    }
}

/// Go `workerReadyForGeneration`: the worker applied `generation`, or,
/// while a reconcile settles, it has not failed.
pub fn worker_ready_for_generation(wi: Option<&WorkerInfo>, generation: u64, settling: bool) -> bool {
    if settling {
        return wi.map_or(true, |wi| !wi.errored);
    }
    worker_generation_applied(wi, generation)
}

// ---- worker processes ----

/// Builds the command of a worker process from its arguments (the
/// daemon's own executable by default; see [`set_worker_command_builder`]).
pub type WorkerCommandBuilder = Arc<dyn Fn(&[String]) -> Command + Send + Sync>;

static WORKER_COMMAND_BUILDER: RwLock<Option<WorkerCommandBuilder>> = RwLock::new(None);

/// Replaces the worker command (`None` restores the default). For tests,
/// whose binary is not the daemon: they run the worker through a helper
/// test of their own binary. Process-wide.
pub fn set_worker_command_builder(builder: Option<WorkerCommandBuilder>) {
    *WORKER_COMMAND_BUILDER.write() = builder;
}

/// Go `os.Executable()` (which drops the " (deleted)" suffix Linux adds
/// when the binary was replaced).
pub fn daemon_executable() -> Result<String> {
    let exe = std::env::current_exe().map_err(|err| anyhow!("{}", veer_gocompat::os::io_text(&err)))?;
    let path = exe.to_string_lossy().into_owned();
    Ok(path.strip_suffix(" (deleted)").map(str::to_string).unwrap_or(path))
}

fn worker_command(args: &[String]) -> Result<Command> {
    if let Some(builder) = WORKER_COMMAND_BUILDER.read().clone() {
        return Ok(builder(args));
    }
    let mut cmd = Command::new(daemon_executable()?);
    cmd.args(args);
    Ok(cmd)
}

/// Own worker children by their wait latch, so a kill always reaches the
/// child itself.
static CHILDREN: Mutex<BTreeMap<usize, Arc<Mutex<Child>>>> = Mutex::new(BTreeMap::new());

fn latch_key(latch: &Arc<Latch>) -> usize {
    Arc::as_ptr(latch) as usize
}

/// Spawns a worker process: its pid and the latch its reaper closes.
fn spawn_worker_process(args: &[String]) -> Result<(WorkerProcess, Arc<Latch>)> {
    let mut cmd = worker_command(args)?;
    // Go's exec.Cmd: stdin from the null device, stdout and stderr the
    // daemon's.
    cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::inherit()).stderr(std::process::Stdio::inherit());
    crate::runtime_support::set_sys_proc_attr(&mut cmd);
    let child = cmd.spawn()?;
    let process = WorkerProcess { pid: child.id() as i64 };
    let latch = Arc::new(Latch::new());
    let child = Arc::new(Mutex::new(child));
    CHILDREN.lock().insert(latch_key(&latch), child.clone());
    let reaper_latch = latch.clone();
    let reaper = move || {
        wait_for_child_exit(&child);
        CHILDREN.lock().remove(&latch_key(&reaper_latch));
        reaper_latch.close();
    };
    if let Err(err) = std::thread::Builder::new().name("veer-worker-reaper".into()).spawn(reaper) {
        log::printf!("worker process {}: reaper unavailable: {}", process.pid, veer_gocompat::os::io_text(&err));
    }
    Ok((process, latch))
}

/// Blocks until the child exits, and reaps it. On Linux the wait holds no
/// lock: `waitid(WEXITED|WNOWAIT)` leaves the exited child a zombie, so its
/// pid cannot be reused before `Child::wait` reaps it under the lock, and a
/// kill through the handle never reaches another process. Elsewhere (tests
/// only), or if that wait fails, the child is polled.
fn wait_for_child_exit(child: &Mutex<Child>) {
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{waitid, Pid, WaitId, WaitIdOptions};
        let pid = i32::try_from(child.lock().id()).ok().and_then(Pid::from_raw);
        if let Some(pid) = pid {
            loop {
                match waitid(WaitId::Pid(pid), WaitIdOptions::EXITED | WaitIdOptions::NOWAIT) {
                    Ok(_) => {
                        let _ = child.lock().wait();
                        return;
                    }
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(_) => break,
                }
            }
        }
    }
    while matches!(child.lock().try_wait(), Ok(None)) {
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Go `cmd.Process.Kill()` of an own child.
fn kill_worker_child(latch: &Arc<Latch>) {
    let child = CHILDREN.lock().get(&latch_key(latch)).cloned();
    if let Some(child) = child {
        let _ = child.lock().kill();
    }
}

/// The kinds of slots [`ProcessManager::start_worker_slot`] starts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Rule(i64),
    Range(i64),
}

impl ProcessManager {
    /// Go `startRuleWorker`: starts the process of rule slot `idx` unless
    /// it has no rules, is starting, or has a process or connection.
    pub fn start_rule_worker(&self, idx: i64) -> Result<()> {
        self.start_worker_slot(Slot::Rule(idx))
    }

    /// Go `startRangeWorker`.
    pub fn start_range_worker(&self, idx: i64) -> Result<()> {
        self.start_worker_slot(Slot::Range(idx))
    }

    fn start_worker_slot(&self, slot: Slot) -> Result<()> {
        if !edition::USERSPACE_FORWARD {
            return Ok(());
        }
        let id = {
            let mut st = self.state.lock();
            st.reap_exited_workers_locked();
            let shutting_down = st.shutting_down;
            let wi = match slot {
                Slot::Rule(idx) => st.workers.rule_workers.get_mut(&idx).filter(|wi| !wi.rules.is_empty()),
                Slot::Range(idx) => st.workers.range_workers.get_mut(&idx).filter(|wi| !wi.ranges.is_empty()),
            };
            let Some(wi) = wi else { return Ok(()) };
            if shutting_down || wi.starting || wi.process.is_some() || wi.conn.is_some() {
                return Ok(());
            }
            wi.starting = true;
            wi.id
        };
        let clear_starting = || {
            let mut st = self.state.lock();
            if let Some(wi) = slot_worker(&mut st, slot).filter(|wi| wi.id == id) {
                wi.starting = false;
                wi.last_start = GoTime::now();
            }
        };
        let args: Vec<String> = match slot {
            Slot::Rule(idx) => vec!["--worker".into(), "--id".into(), idx.to_string(), "--sock".into(), self.sock_path.clone()],
            Slot::Range(idx) => vec!["--range-worker".into(), "--id".into(), idx.to_string(), "--sock".into(), self.sock_path.clone()],
        };
        let (process, wait) = match spawn_worker_process(&args) {
            Ok(spawned) => spawned,
            Err(err) => {
                clear_starting();
                if err.downcast_ref::<std::io::Error>().is_none() {
                    // os.Executable failed: Go returned its error as is.
                    return Err(err);
                }
                let what = match slot {
                    Slot::Rule(_) => "start worker process",
                    Slot::Range(_) => "start range worker process",
                };
                return Err(anyhow!("{what}: {}", spawn_error_text(&err)));
            }
        };
        let mut st = self.state.lock();
        let shutting_down = st.shutting_down;
        match slot_worker(&mut st, slot).filter(|wi| wi.id == id) {
            Some(wi) if !shutting_down && wi.process.is_none() && wi.conn.is_none() => {
                wi.process = Some(process);
                wi.process_start_ticks = 0;
                wi.adopted_process = false;
                wi.wait = Some(wait);
                wi.starting = false;
                wi.running = false;
                reset_worker_retry_state(wi);
                wi.last_start = GoTime::now();
                Ok(())
            }
            current => {
                if let Some(wi) = current {
                    wi.starting = false;
                }
                drop(st);
                kill_worker_child(&wait);
                wait.wait_blocking();
                Ok(())
            }
        }
    }

    /// Go `startSharedProxy`: starts the shared proxy process unless it is
    /// starting or has a process or connection. Errors are logged.
    pub fn start_shared_proxy(&self) {
        if !edition::SITES {
            return;
        }
        let id = {
            let mut st = self.state.lock();
            st.reap_exited_workers_locked();
            let shutting_down = st.shutting_down;
            let Some(proxy) = st.workers.shared_proxy.as_mut() else { return };
            if shutting_down || proxy.starting || proxy.process.is_some() || proxy.conn.is_some() {
                return;
            }
            proxy.starting = true;
            proxy.id
        };
        let clear_starting = || {
            let mut st = self.state.lock();
            if let Some(proxy) = st.workers.shared_proxy.as_mut().filter(|p| p.id == id) {
                proxy.starting = false;
                proxy.last_start = GoTime::now();
            }
        };
        let args: Vec<String> = vec!["--shared-proxy".into(), "--sock".into(), self.sock_path.clone()];
        let (process, wait) = match spawn_worker_process(&args) {
            Ok(spawned) => spawned,
            Err(err) => {
                clear_starting();
                if err.downcast_ref::<std::io::Error>().is_some() {
                    log::printf!("start shared proxy process: {}", spawn_error_text(&err));
                } else {
                    log::printf!("start shared proxy: {err:#}");
                }
                return;
            }
        };
        let mut st = self.state.lock();
        let shutting_down = st.shutting_down;
        match st.workers.shared_proxy.as_mut().filter(|p| p.id == id) {
            Some(proxy) if !shutting_down && proxy.process.is_none() && proxy.conn.is_none() => {
                proxy.process = Some(process);
                proxy.process_start_ticks = 0;
                proxy.adopted_process = false;
                proxy.wait = Some(wait);
                proxy.starting = false;
                proxy.running = false;
                proxy.last_start = GoTime::now();
                reset_worker_retry_state(proxy);
            }
            current => {
                if let Some(proxy) = current {
                    proxy.starting = false;
                }
                drop(st);
                kill_worker_child(&wait);
                wait.wait_blocking();
            }
        }
    }
}

fn slot_worker(st: &mut PmState, slot: Slot) -> Option<&mut WorkerInfo> {
    match slot {
        Slot::Rule(idx) => st.workers.rule_workers.get_mut(&idx),
        Slot::Range(idx) => st.workers.range_workers.get_mut(&idx),
    }
}

fn spawn_error_text(err: &anyhow::Error) -> String {
    match err.downcast_ref::<std::io::Error>() {
        Some(io) => veer_gocompat::os::io_text(io),
        None => format!("{err:#}"),
    }
}

// ---- stop and detach ----

/// Go `detachWorkerInfo`: closes the connection without `stop`; the
/// process keeps running (hot restart hand-off).
pub fn detach_worker_info(wi: &WorkerInfo) {
    if let Some(conn) = &wi.conn {
        conn.close();
    }
}

/// Go `killWorkerInfo`: `stop` within 250 ms and close, then wait up to
/// 3 s for an own child before killing it; an adopted process gets
/// SIGTERM, 3 s, SIGKILL. Blocks.
pub fn kill_worker_info(wi: &WorkerInfo) {
    if let Some(conn) = &wi.conn {
        // Go set a 250 ms write deadline (failing a blocked write) and then
        // took the write lock for the stop. A write that does not end in
        // time loses the stop: the close ends it.
        conn.set_write_deadline_in(WORKER_CONTROL_STOP_WRITE_TIMEOUT.to_std());
        if let Some(guard) = conn.lock_writes_timeout(WORKER_CONTROL_STOP_WRITE_TIMEOUT.to_std()) {
            let _ = guard.write(&IPCMessage { r#type: "stop".into(), ..Default::default() }, WORKER_CONTROL_STOP_WRITE_TIMEOUT);
        }
        conn.close();
    }
    if let (Some(_), Some(wait)) = (wi.process, wi.wait.as_ref()) {
        if !wait.wait_blocking_timeout(Duration::from_secs(3)) {
            kill_worker_child(wait);
            wait.wait_blocking();
        }
        return;
    }
    if let Some(process) = wi.process {
        if wi.adopted_process && wi.process_start_ticks != 0 {
            stop_userspace_handoff_process(
                &UserspaceWorkerHandoffRecord {
                    kind: wi.kind.clone(),
                    index: wi.worker_index,
                    pid: process.pid,
                    start_ticks: wi.process_start_ticks,
                    binary_hash: String::new(),
                },
                Duration::from_secs(3),
            );
        }
    }
}

/// Go `uniqueWorkerInfosByProcess`: one entry per process (a draining entry
/// and its slot can share one), plus every entry without a process.
pub fn unique_worker_infos_by_process(items: Vec<WorkerInfo>) -> Vec<WorkerInfo> {
    let mut seen_process = BTreeSet::new();
    let mut seen_no_process = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for wi in items {
        match wi.process {
            Some(process) if process.pid > 0 => {
                if !seen_process.insert(process.pid) {
                    continue;
                }
            }
            _ => {
                if !seen_no_process.insert(wi.id) {
                    continue;
                }
            }
        }
        out.push(wi);
    }
    out
}

#[cfg(test)]
mod tests;

#[cfg(all(test, target_os = "linux", feature = "userspace-forward", feature = "sites"))]
pub(crate) mod live_tests;
