//! Port of internal/app/plugin_native_instance.go: one veer-plugin-worker
//! process ([`PluginNativeWorker`]) and one plugin loaded in it
//! ([`PluginNativeInstance`]).
//!
//! A worker's control socket carries LOAD and SHUTDOWN to the worker and
//! HELLO, POST and LOG back; a reader thread serves it, another logs the
//! worker's stderr and a third reaps the process (Go's three goroutines).
//! Every instance has a socket of its own, used only by the plugin VM that
//! owns the instance, so a message costs one wake-up in each direction.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::json::{self, GoValue, RawJson};
use veer_gocompat::log;
use veer_gocompat::time::GoTime;

use crate::config::go_trim_space;
use crate::edition;
use crate::gosync::{Condvar, Mutex};
use crate::model::{LoadedPlugin, PluginNativeWorkerState};
use crate::plugin_builtin::{linked_group, linked_library_plugin, LINKED_GROUP_PREFIX};
use crate::plugin_host_runtime::{bounded_plugin_host_error, plugin_host_process_error, PluginHostProcessExited};
use crate::plugin_native_manifest::{plugin_native_host_triple, PLUGIN_NATIVE_ABI_MAJOR};
use crate::plugin_native_protocol::*;
use crate::plugin_native_worker::{
    PluginNativeInstanceHooks, PluginNativeWorkerPool, PLUGIN_NATIVE_MAX_CALLS_PER_EVENT, PLUGIN_NATIVE_WORKER_ENV, PLUGIN_NATIVE_WORKER_START_TIMEOUT,
    PLUGIN_NATIVE_WORKER_STOP_GRACE,
};

#[cfg(target_os = "linux")]
use crate::plugin_native_worker_linux as platform;
#[cfg(not(target_os = "linux"))]
use crate::plugin_native_worker_other as platform;

/// A latch (Go's closed channel): set once, waited on by many.
#[derive(Default)]
pub struct PluginNativeLatch {
    set: Mutex<bool>,
    cond: Condvar,
}

impl PluginNativeLatch {
    pub fn set(&self) {
        *self.set.lock() = true;
        self.cond.notify_all();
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
            if timed_out {
                return *guard;
            }
        }
        true
    }

    pub fn wait(&self) {
        let mut guard = self.set.lock();
        while !*guard {
            guard = self.cond.wait(guard);
        }
    }
}

veer_gocompat::go_json_struct! {
    /// Go `pluginNativeWorkerHello`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginNativeWorkerHello ["app.pluginNativeWorkerHello"] {
        pub abi_major: i64 => "abi_major" as "int",
        pub abi_minor: i64 => "abi_minor" as "int",
        pub version: String => "version",
        pub pid: i64 => "pid" as "int",
    }
}

/// What the worker keeps of each instance: enough to route POST and LOG
/// frames and to wake a handler when the worker goes away.
struct PluginNativeInstanceEntry {
    plugin_id: String,
    hooks: PluginNativeInstanceHooks,
    conn: Arc<dyn PluginNativeConn>,
    posts: Mutex<PluginNativePosts>,
}

/// How many messages of an instance to itself (POST) may wait.
const PLUGIN_NATIVE_MAX_WAITING_POSTS: usize = 64;

/// The messages of an instance to itself that wait for their turn. One
/// thread delivers them while there are any: a plugin posts what others
/// make it post (a device that asks UPnP for ports), and a thread for each
/// message used up the threads of the daemon.
#[derive(Default)]
struct PluginNativePosts {
    waiting: VecDeque<Vec<u8>>,
    delivering: bool,
    dropped: u64,
}

impl PluginNativePosts {
    /// Adds a message, unless one like it still waits: it says nothing new.
    /// Whether a thread has to be started, which is also so for what waits
    /// since one could not be.
    fn push(&mut self, payload: Vec<u8>) -> bool {
        if !self.waiting.contains(&payload) {
            if self.waiting.len() < PLUGIN_NATIVE_MAX_WAITING_POSTS {
                self.waiting.push_back(payload);
            } else {
                self.dropped += 1;
            }
        }
        !std::mem::replace(&mut self.delivering, true)
    }

    /// The next message; without one the thread ends. With it, how many
    /// were dropped since.
    fn next(&mut self) -> (Option<Vec<u8>>, u64) {
        let payload = self.waiting.pop_front();
        self.delivering = payload.is_some();
        (payload, std::mem::take(&mut self.dropped))
    }
}

impl PluginNativeInstanceEntry {
    fn post(self: Arc<Self>, payload: Vec<u8>) {
        let Some(hook) = self.hooks.post.clone() else { return };
        if !self.posts.lock().push(payload) {
            return;
        }
        let entry = self.clone();
        let started = std::thread::Builder::new().name("veer-plugin-post".into()).spawn(move || loop {
            let (payload, dropped) = entry.posts.lock().next();
            if dropped > 0 {
                log::printf!("plugin {}: {} messages to itself dropped, {} were waiting", entry.plugin_id, dropped, PLUGIN_NATIVE_MAX_WAITING_POSTS);
            }
            let Some(payload) = payload else { return };
            // Each used to have a thread of its own to panic in.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hook(payload)));
        });
        if let Err(err) = started {
            self.posts.lock().delivering = false;
            log::printf!("plugin {}: its message to itself waits for the next one: {err}", self.plugin_id);
        }
    }
}

/// Go `pluginNativeWorker`: one veer-plugin-worker process.
pub struct PluginNativeWorker {
    self_ref: Weak<PluginNativeWorker>,
    pool: Weak<PluginNativeWorkerPool>,
    pub group: String,
    process: Arc<platform::PluginNativeProcess>,
    conn: Arc<platform::PluginNativeSocket>,
    started_at: GoTime,
    write_mu: Mutex<()>,
    instances: Mutex<HashMap<u32, Arc<PluginNativeInstanceEntry>>>,
    next_id: AtomicU64,
    next_instance: AtomicU32,
    /// Closes once the worker failed or stopped.
    pub done: PluginNativeLatch,
    /// Closes once the process is reaped; `done` can close earlier, when
    /// the worker drops its socket while it is still exiting.
    pub exited: PluginNativeLatch,
    exit_err: Mutex<Option<String>>,
    /// Go `doneOnce`.
    finished: AtomicBool,
    stopping: AtomicBool,
    /// The host stopped the worker because a plugin in it misbehaved
    /// (`stop_broken`), not because the worker was to go away.
    broken: AtomicBool,
}

impl std::fmt::Debug for PluginNativeWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginNativeWorker").field("group", &self.group).finish_non_exhaustive()
    }
}

/// Go `pluginNativeWorkerExecutable`: `$VEER_PLUGIN_WORKER`, the copy built
/// into this binary, or a file next to the veer executable.
pub fn plugin_native_worker_executable() -> Result<String> {
    if let Ok(path) = std::env::var(PLUGIN_NATIVE_WORKER_ENV) {
        let path = go_trim_space(&path);
        if !path.is_empty() {
            return Ok(path.to_string());
        }
    }
    match crate::plugin_native_worker_embed::extract_embedded_plugin_native_worker() {
        Ok(path) if !path.is_empty() => return Ok(path),
        Ok(_) | Err(crate::plugin_native_worker_embed::ExtractError::NotExist) => {}
        Err(crate::plugin_native_worker_embed::ExtractError::Failed(err)) => return Err(err),
    }
    if let Ok(executable) = std::env::current_exe() {
        if let Some(dir) = executable.parent() {
            let candidate = dir.join("veer-plugin-worker");
            if std::fs::metadata(&candidate).is_ok_and(|info| info.is_file()) {
                return Ok(candidate.to_string_lossy().into_owned());
            }
        }
    }
    Err(anyhow!("veer-plugin-worker is not available for {}", plugin_native_host_triple()))
}

/// Go `startPluginNativeWorker`: spawns the worker for `group`, puts it in
/// its cgroup, and waits for its HELLO.
///
/// The worker of a group of linked plugins runs in this process instead
/// (plugin_builtin.rs): it has no cgroup, no stderr and no PID of its own.
pub fn start_plugin_native_worker(pool: &Arc<PluginNativeWorkerPool>, group: &str, deadline: Instant) -> Result<Arc<PluginNativeWorker>> {
    let linked = linked_group(group);
    let spawned = if linked {
        platform::serve_linked_plugins()?
    } else if edition::PLUGIN_HOST {
        let executable = plugin_native_worker_executable()?;
        platform::spawn_plugin_native_worker(&executable, group, pool.cfg.as_deref())?
    } else {
        return Err(anyhow!(edition::NO_PLUGIN_HOST));
    };
    let worker = Arc::new_cyclic(|self_ref| PluginNativeWorker {
        self_ref: self_ref.clone(),
        pool: Arc::downgrade(pool),
        group: group.to_string(),
        process: spawned.process.clone(),
        conn: spawned.conn.clone(),
        started_at: GoTime::now(),
        write_mu: Mutex::new(()),
        instances: Mutex::new(HashMap::new()),
        next_id: AtomicU64::new(0),
        next_instance: AtomicU32::new(0),
        done: PluginNativeLatch::default(),
        exited: PluginNativeLatch::default(),
        exit_err: Mutex::new(None),
        finished: AtomicBool::new(false),
        stopping: AtomicBool::new(false),
        broken: AtomicBool::new(false),
    });
    if pool.cfg.is_some() && !linked {
        // A delegated service cgroup can only enable controllers for the
        // worker cgroups once Veer itself has moved into a leaf of its own.
        let limits = crate::plugin_host_sandbox::plugin_host_resource_limits_from_config(pool.cfg.as_deref());
        let attached = crate::plugin_host_sandbox::prepare_plugin_host_resource_limit_root().and_then(|()| {
            crate::plugin_host_sandbox::attach_plugin_host_resource_limits(worker.process.pid(), &format!("worker-{}", group.replace(':', "-")), &limits)
        });
        match attached {
            Err(err) => {
                if !pool.limit_warned.swap(true, Ordering::SeqCst) {
                    log::printf!("plugin worker resource limits unavailable: {:#}", err);
                }
            }
            Ok((cleanup, warning)) => {
                if !warning.is_empty() {
                    log::printf!("plugin worker {} resource limits partially applied: {}", group, warning);
                }
                // A cgroup can only be removed once it has no processes.
                let waiter = worker.clone();
                let _ = std::thread::Builder::new().name("veer-worker-cgroup".into()).spawn(move || {
                    waiter.exited.wait();
                    cleanup.run();
                });
            }
        }
    }
    let (hello_tx, hello_rx) = std::sync::mpsc::sync_channel::<PluginNativeFrame>(1);
    let reader = worker.clone();
    let _ = std::thread::Builder::new().name(format!("veer-worker-{group}")).spawn(move || reader.read_loop(hello_tx));
    if let Some(stderr) = spawned.stderr {
        let group_name = group.to_string();
        let _ = std::thread::Builder::new().name("veer-worker-stderr".into()).spawn(move || plugin_native_worker_stderr_loop(&group_name, stderr));
    }
    let waiter = worker.clone();
    let run = spawned.run;
    let started = std::thread::Builder::new().name(if linked { "veer-plugins" } else { "veer-worker-wait" }.into()).spawn(move || {
        let failure = run();
        waiter.process.set_reaped();
        waiter.exited.set();
        waiter.finish(Some(match failure {
            None => anyhow!("plugin worker {} exited", waiter.group),
            Some(text) => anyhow!("plugin worker {} exited: {text}", waiter.group),
        }));
    });
    if let Err(err) = started {
        // For linked plugins this thread is the worker.
        worker.finish(Some(anyhow!("start plugin worker {group}: {}", veer_gocompat::os::io_text(&err))));
        return Err(worker.failure());
    }

    let mut wait = deadline.saturating_duration_since(Instant::now());
    if wait.is_zero() || wait > PLUGIN_NATIVE_WORKER_START_TIMEOUT {
        wait = PLUGIN_NATIVE_WORKER_START_TIMEOUT;
    }
    let limit = Instant::now() + wait;
    loop {
        let step = limit.saturating_duration_since(Instant::now()).min(Duration::from_millis(20));
        match hello_rx.recv_timeout(step) {
            Ok(frame) => {
                let mut info = PluginNativeWorkerHello::default();
                if let Err(err) = json::unmarshal(&frame.payload, &mut info) {
                    worker.stop("invalid hello");
                    return Err(anyhow!("plugin worker {group} sent an invalid hello: {err}"));
                }
                if info.abi_major != PLUGIN_NATIVE_ABI_MAJOR {
                    worker.stop("ABI mismatch");
                    return Err(anyhow!("plugin worker {group} speaks plugin ABI {}, host needs {}", info.abi_major, PLUGIN_NATIVE_ABI_MAJOR));
                }
                return Ok(worker);
            }
            Err(_) if worker.done.is_set() => return Err(worker.failure()),
            Err(_) if Instant::now() >= limit => {
                worker.stop("start timed out");
                return Err(plugin_host_process_error(Some(anyhow!("plugin worker {group} did not start in time"))));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => std::thread::sleep(step.max(Duration::from_millis(1))),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

/// Go `stderrLoop`: the first 256 lines of the worker's stderr, each
/// bounded, in the daemon log; a line over 64 KiB ends the loop as Go's
/// scanner did.
fn plugin_native_worker_stderr_loop(group: &str, stderr: impl Read) {
    let mut reader = BufReader::with_capacity(4096, stderr);
    let mut lines = 0usize;
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.by_ref().take(64 << 10).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if line.last() != Some(&b'\n') && line.len() >= 64 << 10 {
            return;
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if lines < 256 {
            log::printf!("plugin worker {}: {}", group, bounded_plugin_host_error(&String::from_utf8_lossy(&line)));
        }
        lines += 1;
    }
}

impl PluginNativeWorker {
    fn arc(&self) -> Option<Arc<PluginNativeWorker>> {
        self.self_ref.upgrade()
    }

    /// The worker process's PID.
    pub fn pid(&self) -> i64 {
        self.process.pid()
    }

    /// Go `alive`.
    pub fn alive(&self) -> bool {
        !self.done.is_set() && !self.stopping.load(Ordering::SeqCst)
    }

    /// Go `failure`: why the worker ended (always errPluginHostProcessExited).
    pub fn failure(&self) -> anyhow::Error {
        match self.exit_err.lock().clone() {
            Some(text) => anyhow::Error::new(PluginHostProcessExited { text }),
            None => crate::plugin_host_runtime::err_plugin_host_process_exited(),
        }
    }

    /// Go `finish` (once): records the failure, closes the control socket
    /// and wakes every handler waiting on an instance socket.
    pub fn finish(&self, err: Option<anyhow::Error>) {
        if self.finished.swap(true, Ordering::SeqCst) {
            return;
        }
        let text = format!("{:#}", plugin_host_process_error(err));
        *self.exit_err.lock() = Some(text.clone());
        self.done.set();
        self.conn.close();
        let instances: Vec<Arc<PluginNativeInstanceEntry>> = self.instances.lock().values().cloned().collect();
        for instance in &instances {
            instance.conn.close();
        }
        if let (Some(pool), Some(me)) = (self.pool.upgrade(), self.arc()) {
            pool.forget(&me);
        }
        if self.restarts_plugins_on_exit() {
            for instance in &instances {
                if let Some(exit) = &instance.hooks.exit {
                    exit(text.clone());
                }
            }
        }
    }

    /// Whether the plugins of this worker are started again when it exits
    /// now: a dedicated worker that ended by itself, or that the host
    /// stopped because a plugin in it misbehaved (`stop_broken`). The
    /// plugin in it may do its work on threads of its own, which no handler
    /// restarts. Shared and group workers come back with the next handler
    /// (at once for a plugin whose handler the end cut off, see
    /// `reconciled_after_cut_off`),
    /// and a worker the host retired (reload, shutdown, a newer worker for
    /// the group) is the host's to replace.
    pub fn restarts_plugins_on_exit(&self) -> bool {
        let retired = self.stopping.load(Ordering::SeqCst) && !self.broken.load(Ordering::SeqCst);
        plugin_native_exit_restarts_plugins(&self.group, retired)
    }

    /// Go `readLoop`: serves the control socket.
    fn read_loop(self: Arc<Self>, hello: std::sync::mpsc::SyncSender<PluginNativeFrame>) {
        let conn: Arc<dyn PluginNativeConn> = self.conn.clone();
        let mut reader = PluginNativeFrameReader::new(conn, PLUGIN_NATIVE_MAX_WORKER_FRAME_BYTES);
        loop {
            let frame = match reader.read() {
                Ok(frame) => frame,
                Err(err) => {
                    if plugin_native_end_of_stream(&err) {
                        self.finish(Some(anyhow!("plugin worker {} closed its connection", self.group)));
                    } else {
                        self.finish(Some(anyhow!("read plugin worker {}: {}", self.group, plugin_native_io_text(&err))));
                    }
                    self.process.kill();
                    return;
                }
            };
            match frame.frame_type {
                PLUGIN_NATIVE_FRAME_HELLO => {
                    let _ = hello.try_send(frame);
                }
                PLUGIN_NATIVE_FRAME_POST => {
                    if let Some(instance) = self.instance(frame.instance) {
                        instance.post(frame.payload);
                    }
                }
                PLUGIN_NATIVE_FRAME_LOG => {
                    if let Some(instance) = self.instance(frame.instance) {
                        if let Some(log_hook) = &instance.hooks.log {
                            log_hook(frame.status, String::from_utf8_lossy(&frame.payload).into_owned());
                        }
                    }
                }
                other => {
                    self.finish(Some(anyhow!("plugin worker {} sent unexpected control frame type {other}", self.group)));
                    self.process.kill();
                    return;
                }
            }
        }
    }

    fn instance(&self, id: u32) -> Option<Arc<PluginNativeInstanceEntry>> {
        self.instances.lock().get(&id).cloned()
    }

    /// Go `sendControl`: one frame on the control socket, with `attach`
    /// passed along when given.
    fn send_control(&self, frame: &PluginNativeFrame, attach: Option<&platform::PluginNativeFile>) -> Result<()> {
        let data = encode_plugin_native_frame(frame);
        let _guard = self.write_mu.lock();
        if self.done.is_set() {
            return Err(self.failure());
        }
        let written = match attach {
            Some(file) => platform::send_plugin_native_frame_with_file(&self.conn, &data, file),
            None => self.conn.write_all(&data),
        };
        if let Err(err) = written {
            self.finish(Some(anyhow!("write plugin worker {}: {}", self.group, veer_gocompat::os::io_text(&err))));
            return Err(self.failure());
        }
        Ok(())
    }

    /// Go `load`: creates an instance, a fresh socket pair with one end
    /// sent to the worker on the LOAD frame. The flag of an error says the
    /// worker must restart first (LOADED with ESHUTDOWN: the library
    /// changed after this worker mapped an older copy).
    pub fn load(self: &Arc<Self>, plugin: &LoadedPlugin, hooks: PluginNativeInstanceHooks, deadline: Instant) -> std::result::Result<Arc<PluginNativeInstance>, (anyhow::Error, bool)> {
        let id = self.next_instance.fetch_add(1, Ordering::SeqCst) + 1;
        let (conn, child) = platform::plugin_native_socket_pair().map_err(|err| (err, false))?;
        let instance = Arc::new(PluginNativeInstance {
            worker: Some(self.clone()),
            id,
            plugin_id: plugin.id().to_string(),
            hooks: hooks.clone(),
            conn: conn.clone(),
            reader: Mutex::new(PluginNativeFrameReader::new(conn.clone(), PLUGIN_NATIVE_MAX_WORKER_FRAME_BYTES)),
            next_id: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        });
        // The worker serves the plugin's system-call methods itself and
        // checks them against the same declarations the host would.
        let config = plugin_native_load_config(plugin, id, &hooks).map_err(|err| (err, false))?;
        self.instances.lock().insert(id, Arc::new(PluginNativeInstanceEntry { plugin_id: plugin.id().to_string(), hooks, conn: conn.clone(), posts: Mutex::default() }));
        let fail = || {
            self.instances.lock().remove(&id);
            conn.close();
        };
        let request_id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let load = PluginNativeFrame {
            frame_type: PLUGIN_NATIVE_FRAME_LOAD,
            instance: id,
            id: request_id,
            name: linked_library_plugin(&plugin.native_library_path).unwrap_or(&plugin.native_library_path).as_bytes().to_vec(),
            payload: config,
            ..Default::default()
        };
        if let Err(err) = self.send_control(&load, Some(&child)) {
            fail();
            return Err((err, false));
        }
        drop(child);
        let frame = {
            let mut reader = instance.reader.lock();
            reader.deadline = Some(deadline);
            let frame = reader.read();
            reader.deadline = None;
            frame
        };
        let frame = match frame {
            Ok(frame) => frame,
            Err(err) => {
                fail();
                if !self.alive() {
                    return Err((self.failure(), false));
                }
                if plugin_native_deadline_exceeded(&err) {
                    self.stop_broken("plugin load timed out");
                    return Err((plugin_host_process_error(Some(anyhow!("loading native plugin {} timed out", plugin.id()))), false));
                }
                return Err((plugin_host_process_error(Some(anyhow!("load native plugin {}: {}", plugin.id(), plugin_native_io_text(&err)))), false));
            }
        };
        if frame.frame_type != PLUGIN_NATIVE_FRAME_LOADED || frame.reference != request_id {
            fail();
            self.stop_broken("protocol violation");
            return Err((
                plugin_host_process_error(Some(anyhow!("plugin worker {} answered LOAD with frame type {}", self.group, frame.frame_type))),
                false,
            ));
        }
        if frame.status == PLUGIN_NATIVE_STATUS_OK {
            return Ok(instance);
        }
        fail();
        let mut message = go_trim_space(&String::from_utf8_lossy(&frame.payload)).to_string();
        if message.is_empty() {
            message = format!("status {}", frame.status);
        }
        Err((
            anyhow!("load native plugin {}: {}", plugin.id(), bounded_plugin_host_error(&message)),
            frame.status == PLUGIN_NATIVE_STATUS_SHUTDOWN,
        ))
    }

    /// Go `stop`: SHUTDOWN, a grace period, then SIGKILL. The worker is
    /// retired: nothing in it is started again because of this.
    pub fn stop(&self, reason: &str) {
        self.stop_worker(reason, false);
    }

    /// `stop` for a worker that has to go because a plugin in it misbehaved
    /// (a handler or a load that timed out, too many host calls, a broken
    /// frame): the plugins of a dedicated worker are started again as after
    /// an exit of its own (`restarts_plugins_on_exit`).
    pub fn stop_broken(&self, reason: &str) {
        self.stop_worker(reason, true);
    }

    fn stop_worker(&self, reason: &str, broken: bool) {
        // Marked before `stopping`: the worker may end at any moment after
        // that, and `finish` reads both. A worker already being retired
        // stays retired.
        if broken && !self.stopping.load(Ordering::SeqCst) {
            self.broken.store(true, Ordering::SeqCst);
        }
        if self.stopping.swap(true, Ordering::SeqCst) {
            return;
        }
        if let (Some(pool), Some(me)) = (self.pool.upgrade(), self.arc()) {
            pool.forget(&me);
        }
        let _ = self.send_control(&PluginNativeFrame { frame_type: PLUGIN_NATIVE_FRAME_SHUTDOWN, ..Default::default() }, None);
        if self.done.wait_timeout(PLUGIN_NATIVE_WORKER_STOP_GRACE) {
            return;
        }
        self.process.kill();
        self.finish(Some(anyhow!("plugin worker {} stopped: {}", self.group, reason)));
    }

    /// Go `state`.
    pub fn state(&self) -> PluginNativeWorkerState {
        let mut plugins: Vec<(u32, String)> = self.instances.lock().iter().map(|(id, entry)| (*id, entry.plugin_id.clone())).collect();
        plugins.sort();
        let mut state = PluginNativeWorkerState {
            group: self.group.clone(),
            plugins: plugins.into_iter().map(|(_, plugin)| plugin).collect::<Vec<_>>().into(),
            started_at: self.started_at.clone(),
            ..Default::default()
        };
        state.pid = self.pid();
        if linked_group(&self.group) {
            // The process is the daemon: its memory is not the plugins'.
            return state;
        }
        if let Ok(rss) = crate::plugin_host_sandbox::plugin_host_process_rss(state.pid) {
            state.rss_bytes = rss;
        }
        state
    }
}

/// The rule of [`PluginNativeWorker::restarts_plugins_on_exit`] for a worker
/// of `group` that the host retired (`retired`) or that ended otherwise.
pub fn plugin_native_exit_restarts_plugins(group: &str, retired: bool) -> bool {
    !retired && plugin_native_group_dedicated(group)
}

/// Whether `group` is one plugin's own worker.
pub fn plugin_native_group_dedicated(group: &str) -> bool {
    group.strip_prefix(LINKED_GROUP_PREFIX).unwrap_or(group).starts_with("dedicated:")
}

/// The LOAD config of an instance (Go's `json.Marshal(map[string]any{...})`).
pub fn plugin_native_load_config(plugin: &LoadedPlugin, instance: u32, hooks: &PluginNativeInstanceHooks) -> Result<Vec<u8>> {
    let raw = |value: Vec<u8>| GoValue::Raw(RawJson::new(value));
    let (permissions, net_access, namespace_access) = match plugin.control() {
        Some(control) => (json::marshal(&control.permissions)?, json::marshal(&control.net_access)?, json::marshal(&control.namespace_access)?),
        None => (b"null".to_vec(), b"null".to_vec(), b"null".to_vec()),
    };
    let worker_methods = match &hooks.local_methods {
        Some(methods) => GoValue::Array(methods.iter().map(|method| GoValue::String(method.clone())).collect()),
        None => GoValue::Nil,
    };
    let plugin_info: std::collections::BTreeMap<String, GoValue> = [
        ("id".to_string(), GoValue::String(plugin.id().to_string())),
        ("name".to_string(), GoValue::String(plugin.plugin_manifest__name.clone())),
        ("version".to_string(), GoValue::String(plugin.version().to_string())),
    ]
    .into_iter()
    .collect();
    let config: std::collections::BTreeMap<String, GoValue> = [
        ("plugin".to_string(), GoValue::Object(plugin_info)),
        ("root".to_string(), GoValue::String(plugin.root_dir.clone())),
        ("instance".to_string(), GoValue::Uint(instance as u64)),
        ("library_sha256".to_string(), GoValue::String(plugin.native_library_sha256.clone())),
        ("permissions".to_string(), raw(permissions)),
        ("net_access".to_string(), raw(net_access)),
        ("namespace_access".to_string(), raw(namespace_access)),
        ("worker_methods".to_string(), worker_methods),
    ]
    .into_iter()
    .collect();
    Ok(json::marshal(&GoValue::Object(config))?)
}

/// Go `pluginNativeCallHandler`: serves one host API call from the plugin
/// and returns a status and a payload (JSON on success, an error message
/// otherwise).
pub type PluginNativeCallHandler<'a> = &'a mut dyn FnMut(&str, &[u8]) -> (i32, Vec<u8>);

#[cfg(unix)]
thread_local! {
    /// Not in Go: the descriptor the running host call of a native plugin
    /// hands its worker with the reply (`ebpf.mapOpen`). Some while such a
    /// call runs on this thread.
    static CALL_REPLY_FD: std::cell::RefCell<Option<Option<std::os::fd::OwnedFd>>> = const { std::cell::RefCell::new(None) };
}

/// Whether the running host call came from a native plugin's worker, which
/// can take a descriptor with the reply.
pub fn native_call_reply_can_attach() -> bool {
    #[cfg(unix)]
    {
        CALL_REPLY_FD.with(|slot| slot.borrow().is_some())
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Hands `fd` to the worker with the reply of the running call (a
/// successful one; it is closed otherwise).
#[cfg(unix)]
pub fn attach_to_native_call_reply(fd: std::os::fd::OwnedFd) {
    CALL_REPLY_FD.with(|slot| {
        if let Some(attachment) = slot.borrow_mut().as_mut() {
            *attachment = Some(fd);
        }
    });
}

/// Go `pluginNativeInstance`: one plugin loaded in a worker. Its socket
/// carries only this instance's messages, and only the owning plugin VM
/// uses it.
pub struct PluginNativeInstance {
    /// The worker (None for an instance on a bare connection, as Go's tests
    /// made one).
    pub worker: Option<Arc<PluginNativeWorker>>,
    pub id: u32,
    pub plugin_id: String,
    pub hooks: PluginNativeInstanceHooks,
    conn: Arc<dyn PluginNativeConn>,
    reader: Mutex<PluginNativeFrameReader>,
    next_id: AtomicU64,
    pub closed: AtomicBool,
}

impl std::fmt::Debug for PluginNativeInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginNativeInstance").field("id", &self.id).field("plugin_id", &self.plugin_id).finish_non_exhaustive()
    }
}

/// The handler deadline a MSG carries in its reference: Unix milliseconds.
fn deadline_unix_millis(deadline: Instant) -> u64 {
    let now = Instant::now();
    let wall = GoTime::now().unix_milli();
    let millis = if deadline >= now { wall + (deadline - now).as_millis() as i64 } else { wall - (now - deadline).as_millis() as i64 };
    millis as u64
}

impl PluginNativeInstance {
    /// An instance on a bare connection (Go's tests built one without a
    /// worker).
    pub fn for_connection(id: u32, plugin_id: &str, conn: Arc<dyn PluginNativeConn>) -> PluginNativeInstance {
        PluginNativeInstance {
            worker: None,
            id,
            plugin_id: plugin_id.to_string(),
            hooks: PluginNativeInstanceHooks::default(),
            conn: conn.clone(),
            reader: Mutex::new(PluginNativeFrameReader::new(conn, PLUGIN_NATIVE_MAX_WORKER_FRAME_BYTES)),
            next_id: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        }
    }

    /// Whether the instance's worker is still running.
    pub fn worker_alive(&self) -> bool {
        self.worker.as_ref().is_none_or(|worker| worker.alive())
    }

    /// Go `write`.
    fn write(&self, frame: &PluginNativeFrame) -> Result<()> {
        let data = encode_plugin_native_frame(frame);
        if data.len() - 4 > PLUGIN_NATIVE_MAX_HOST_FRAME_BYTES {
            return Err(anyhow!("plugin message of {} bytes exceeds {}", data.len() - 4, PLUGIN_NATIVE_MAX_HOST_FRAME_BYTES));
        }
        self.conn.write_all(&data).map_err(|err| self.connection_error(&err))
    }

    /// `write` with `fd` passed to the worker on the frame's first byte.
    #[cfg(unix)]
    fn write_with_fd(&self, frame: &PluginNativeFrame, fd: std::os::fd::BorrowedFd<'_>) -> Result<()> {
        let data = encode_plugin_native_frame(frame);
        self.conn.write_all_with_fd(&data, fd).map_err(|err| self.connection_error(&err))
    }

    /// Go `connectionError`.
    fn connection_error(&self, err: &std::io::Error) -> anyhow::Error {
        if let Some(worker) = &self.worker {
            if !worker.alive() {
                return worker.failure();
            }
        }
        plugin_host_process_error(Some(anyhow!("native plugin {} connection: {}", self.plugin_id, plugin_native_io_text(err))))
    }

    /// Go `exchange`: delivers one message and serves the plugin's host
    /// calls until its result arrives.
    pub fn exchange(&self, kind: u32, handler: &str, payload: &[u8], calls: PluginNativeCallHandler<'_>, deadline: Option<Instant>) -> Result<(i32, Vec<u8>)> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(plugin_host_process_error(Some(anyhow!("native plugin {} instance is closed", self.plugin_id))));
        }
        let request_id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        // The worker bounds its own waits (raw frames, sockets) by the
        // handler's deadline, which a MSG carries in its reference.
        let deadline_millis = deadline.map(deadline_unix_millis).unwrap_or(0);
        if let Err(err) = self.write(&PluginNativeFrame {
            frame_type: PLUGIN_NATIVE_FRAME_MSG,
            instance: self.id,
            id: request_id,
            reference: deadline_millis,
            status: kind as i32,
            name: handler.as_bytes().to_vec(),
            payload: payload.to_vec(),
            ..Default::default()
        }) {
            self.note_worker_failure(&format!("its worker failed while it was handling {handler}"));
            return Err(err);
        }
        let mut reader = self.reader.lock();
        reader.deadline = deadline;
        struct ClearDeadline<'a, 'b>(&'a mut crate::gosync::MutexGuard<'b, PluginNativeFrameReader>);
        impl Drop for ClearDeadline<'_, '_> {
            fn drop(&mut self) {
                self.0.deadline = None;
            }
        }
        let reader = ClearDeadline(&mut reader);
        let mut served: i64 = 0;
        loop {
            let frame = match reader.0.read() {
                Ok(frame) => frame,
                Err(err) => {
                    if plugin_native_deadline_exceeded(&err) {
                        self.note_worker_failure(&format!("its {handler} handler timed out"));
                        if let Some(worker) = &self.worker {
                            worker.stop_broken("plugin handler timed out");
                        }
                        return Err(plugin_host_process_error(Some(anyhow!("native plugin {} handler {} timed out", self.plugin_id, handler))));
                    }
                    self.note_worker_failure(&format!("its worker exited while it was handling {handler}"));
                    return Err(self.connection_error(&err));
                }
            };
            match frame.frame_type {
                PLUGIN_NATIVE_FRAME_RESULT => {
                    if frame.reference == request_id {
                        return Ok((frame.status, frame.payload));
                    }
                }
                PLUGIN_NATIVE_FRAME_CALL => {
                    if frame.reference != request_id {
                        self.write(&PluginNativeFrame {
                            frame_type: PLUGIN_NATIVE_FRAME_CALL_REPLY,
                            instance: self.id,
                            reference: frame.id,
                            status: PLUGIN_NATIVE_STATUS_PERM,
                            payload: b"host call does not belong to the running handler".to_vec(),
                            ..Default::default()
                        })?;
                        continue;
                    }
                    served += 1;
                    if served > PLUGIN_NATIVE_MAX_CALLS_PER_EVENT {
                        self.note_worker_failure("it exceeded the host call limit");
                        if let Some(worker) = &self.worker {
                            worker.stop_broken("plugin exceeded the host call limit");
                        }
                        return Err(plugin_host_process_error(Some(anyhow!(
                            "native plugin {} exceeded {} host calls in one handler",
                            self.plugin_id,
                            PLUGIN_NATIVE_MAX_CALLS_PER_EVENT
                        ))));
                    }
                    let name = String::from_utf8_lossy(&frame.name).into_owned();
                    // A call may hand the worker a descriptor; nested
                    // exchanges on this thread keep their own.
                    #[cfg(unix)]
                    let outer = CALL_REPLY_FD.with(|slot| slot.replace(Some(None)));
                    let (mut status, mut reply) = calls(&name, &frame.payload);
                    #[cfg(unix)]
                    let attachment = CALL_REPLY_FD.with(|slot| slot.replace(outer)).flatten();
                    // A result too large for one message fails the call, not
                    // the exchange: the worker waits for this reply, and
                    // without one it refused every later message as nested
                    // until it restarted.
                    let limit = PLUGIN_NATIVE_MAX_HOST_FRAME_BYTES - PLUGIN_NATIVE_FRAME_HEADER_LEN;
                    if reply.len() > limit {
                        status = PLUGIN_NATIVE_STATUS_ERROR;
                        reply = format!("host call {name} returned {} bytes, more than one plugin message carries ({limit})", reply.len()).into_bytes();
                    }
                    let reply_frame = PluginNativeFrame {
                        frame_type: PLUGIN_NATIVE_FRAME_CALL_REPLY,
                        instance: self.id,
                        reference: frame.id,
                        status,
                        payload: reply,
                        ..Default::default()
                    };
                    #[cfg(unix)]
                    let written = match &attachment {
                        Some(fd) if status == PLUGIN_NATIVE_STATUS_OK => {
                            use std::os::fd::AsFd;
                            self.write_with_fd(&reply_frame, fd.as_fd())
                        }
                        _ => self.write(&reply_frame),
                    };
                    #[cfg(not(unix))]
                    let written = self.write(&reply_frame);
                    if let Err(err) = written {
                        self.note_worker_failure(&format!("its worker failed while it was handling {handler}"));
                        return Err(err);
                    }
                }
                other => {
                    if let Some(worker) = &self.worker {
                        worker.stop_broken("protocol violation");
                    }
                    return Err(plugin_host_process_error(Some(anyhow!("native plugin {} sent unexpected frame type {other}", self.plugin_id))));
                }
            }
        }
    }

    /// Go `noteWorkerFailure`: demotes the plugin when it took a shared
    /// worker down.
    fn note_worker_failure(&self, reason: &str) {
        let Some(worker) = &self.worker else { return };
        if !plugin_native_group_dedicated(&worker.group) {
            if let Some(pool) = worker.pool.upgrade() {
                pool.demote(&self.plugin_id, reason);
            }
        }
    }

    /// Go `unload`: UNLOAD and a wait for UNLOADED until `deadline`.
    pub fn unload(&self, deadline: Instant) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.unload_inner(deadline);
        if let Some(worker) = &self.worker {
            worker.instances.lock().remove(&self.id);
        }
        self.conn.close();
    }

    fn unload_inner(&self, deadline: Instant) {
        if !self.worker_alive() {
            return;
        }
        let request_id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        if self.write(&PluginNativeFrame { frame_type: PLUGIN_NATIVE_FRAME_UNLOAD, instance: self.id, id: request_id, ..Default::default() }).is_err() {
            return;
        }
        let mut reader = self.reader.lock();
        reader.deadline = Some(deadline);
        loop {
            match reader.read() {
                Err(err) => {
                    if plugin_native_deadline_exceeded(&err) {
                        if let Some(worker) = &self.worker {
                            worker.stop_broken("plugin unload timed out");
                        }
                    }
                    return;
                }
                Ok(frame) if frame.frame_type == PLUGIN_NATIVE_FRAME_UNLOADED => return,
                Ok(_) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
