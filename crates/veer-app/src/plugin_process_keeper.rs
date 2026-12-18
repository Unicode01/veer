//! Port of internal/app/plugin_process_keeper{,_linux}.go: the daemon's
//! side of a process keeper. A keeper is the plugin worker binary run as
//! `veer-process-keeper` (sdk/native/worker/src/keeper.rs) that owns one
//! execution of a managed process: started by this daemon with a control
//! socket as fd 3, or handed over by the previous daemon and dialled at
//! an abstract socket. The protocol is one JSON message per line
//! ([`PluginKeeperMessage`], byte fields base64 as Go's `[]byte`).
//!
//! Go's channels become one state and condition variable per keeper run;
//! managed processes waiting on a run's exit register to be woken.

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::json;

use crate::edition;
use crate::gosync::{Condvar, Mutex};
pub use crate::model::PluginKeeperMessage;
use crate::plugin_control_process::{PluginManagedProcess, PluginProcessLog};

pub const PLUGIN_KEEPER_PROTOCOL_VERSION: i64 = 1;
pub const PLUGIN_KEEPER_MESSAGE_LIMIT: usize = 4 << 20;
pub const PLUGIN_KEEPER_START_TIMEOUT: Duration = Duration::from_secs(10);
pub const PLUGIN_KEEPER_STOP_GRACE: Duration = Duration::from_secs(2);
pub const PLUGIN_KEEPER_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
pub const PLUGIN_KEEPER_ADOPT_WAIT: Duration = Duration::from_secs(90);

/// Go `pluginProcessKeeperArgv0`: the worker binary runs as the keeper
/// under this name, which is also its whole command line.
pub const PLUGIN_PROCESS_KEEPER_ARGV0: &str = "veer-process-keeper";

/// The keeper's control connection (a Unix stream socket; the type only
/// exists elsewhere so the registry compiles: no keeper starts there).
#[cfg(unix)]
pub type KeeperStream = std::os::unix::net::UnixStream;
#[cfg(not(unix))]
pub type KeeperStream = std::net::TcpStream;

/// What Go's `pluginKeeperRun` keeps under `mu`, plus its channels.
struct KeeperRunState {
    conn: Option<KeeperStream>,
    core_pid: i64,
    started_at: i64,
    core_ticks: u64,
    exit_code: i64,
    released: bool,
    /// Go `started` (buffered 1: the first "started" or "error" event).
    started: Option<PluginKeeperMessage>,
    /// Go `detached` (buffered 1).
    detached: bool,
}

/// Go `pluginKeeperRun`: the daemon's handle on one keeper.
pub struct PluginKeeperRun {
    pub keeper_pid: i64,
    /// Identifies an adopted keeper, which is not this daemon's child and
    /// whose PID could be reused after it exits (0 for our own keepers).
    pub keeper_ticks: u64,
    st: Mutex<KeeperRunState>,
    cond: Condvar,
    /// Go `exited` (closed once).
    exited: AtomicBool,
    /// Go `reaped`: set once a keeper this daemon started was waited for.
    reaped: Option<Arc<crate::plugin_control_runtime::Latch>>,
    /// Managed processes to wake when the run exits.
    watchers: Mutex<Vec<Weak<PluginManagedProcess>>>,
}

impl std::fmt::Debug for PluginKeeperRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginKeeperRun").field("keeper_pid", &self.keeper_pid).finish_non_exhaustive()
    }
}

impl PluginKeeperRun {
    /// Go `newPluginKeeperRun`.
    pub fn new(conn: Option<KeeperStream>, keeper_pid: i64, keeper_ticks: u64, reaped: Option<Arc<crate::plugin_control_runtime::Latch>>) -> Arc<PluginKeeperRun> {
        Arc::new(PluginKeeperRun {
            keeper_pid,
            keeper_ticks,
            st: Mutex::new(KeeperRunState { conn, core_pid: 0, started_at: 0, core_ticks: 0, exit_code: -1, released: false, started: None, detached: false }),
            cond: Condvar::default(),
            exited: AtomicBool::new(false),
            reaped,
            watchers: Mutex::new(Vec::new()),
        })
    }

    /// A run with only the identities set (tests, and Go's
    /// `&pluginKeeperRun{keeperPID, keeperTicks}` that kills a record's
    /// keeper).
    pub fn detached_handle(keeper_pid: i64, keeper_ticks: u64, core_pid: i64, core_ticks: u64) -> Arc<PluginKeeperRun> {
        let run = PluginKeeperRun::new(None, keeper_pid, keeper_ticks, None);
        {
            let mut st = run.st.lock();
            st.core_pid = core_pid;
            st.core_ticks = core_ticks;
        }
        run
    }

    /// Wakes `process` when this run exits.
    pub fn watch(&self, process: &Arc<PluginManagedProcess>) {
        self.watchers.lock().push(Arc::downgrade(process));
        if self.has_exited() {
            process.wake();
        }
    }

    /// Go `<-run.exited` without blocking.
    pub fn has_exited(&self) -> bool {
        self.exited.load(Ordering::SeqCst)
    }

    /// Go `send`: one message, versioned, with a write deadline.
    pub fn send(&self, mut msg: PluginKeeperMessage) -> Result<()> {
        let mut st = self.st.lock();
        if st.released {
            return Err(anyhow!("process keeper connection is closed"));
        }
        let Some(conn) = st.conn.as_mut() else { return Err(anyhow!("process keeper connection is closed")) };
        msg.version = PLUGIN_KEEPER_PROTOCOL_VERSION;
        let mut data = json::marshal(&msg)?;
        data.push(b'\n');
        let _ = conn.set_write_timeout(Some(PLUGIN_KEEPER_WRITE_TIMEOUT));
        conn.write_all(&data)?;
        Ok(())
    }

    /// A reader of the control connection (Go's scanner over `conn`).
    pub fn reader(&self) -> Option<BufReader<KeeperStream>> {
        self.st.lock().conn.as_ref().and_then(|conn| conn.try_clone().ok()).map(|conn| BufReader::with_capacity(64 << 10, conn))
    }

    /// Go `read`: applies keeper events until the keeper reports the exit
    /// or the connection closes (an exit with code -1).
    pub fn read<R: Read>(&self, mut reader: BufReader<R>, stdout: &PluginProcessLog, stderr: &PluginProcessLog) {
        while let Some(line) = read_keeper_line(&mut reader) {
            let mut msg = PluginKeeperMessage::default();
            if json::unmarshal(&line, &mut msg).is_err() {
                break;
            }
            match msg.event.as_str() {
                "output" => {
                    if msg.stream == "stderr" {
                        stderr.write(&msg.data);
                    } else {
                        stdout.write(&msg.data);
                    }
                }
                "started" | "error" => {
                    let mut st = self.st.lock();
                    if st.started.is_none() {
                        st.started = Some(msg);
                    }
                    drop(st);
                    self.cond.notify_all();
                }
                "detached" => {
                    self.st.lock().detached = true;
                    self.cond.notify_all();
                }
                "exited" => {
                    self.finish(msg.code, true);
                    return;
                }
                _ => {}
            }
        }
        self.finish(-1, false);
    }

    /// Go `finish`: records the exit once and wakes everyone waiting.
    pub fn finish(&self, code: i64, reported: bool) {
        {
            let mut st = self.st.lock();
            if self.exited.load(Ordering::SeqCst) {
                return;
            }
            if reported {
                st.exit_code = code;
            }
            self.exited.store(true, Ordering::SeqCst);
        }
        self.cond.notify_all();
        let watchers: Vec<Arc<PluginManagedProcess>> = self.watchers.lock().iter().filter_map(Weak::upgrade).collect();
        for process in watchers {
            process.wake();
        }
    }

    /// Go `code`.
    pub fn code(&self) -> i64 {
        self.st.lock().exit_code
    }

    /// Go `core`: the executable's PID and start time (Unix ms).
    pub fn core(&self) -> (i64, i64) {
        let st = self.st.lock();
        (st.core_pid, st.started_at)
    }

    /// Sets the executable's PID and start time (attach, start).
    pub fn set_core(&self, pid: i64, started_at: i64) {
        let mut st = self.st.lock();
        st.core_pid = pid;
        st.started_at = started_at;
    }

    /// The recorded start ticks of the executable (tests).
    pub fn core_ticks(&self) -> u64 {
        self.st.lock().core_ticks
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn set_core_ticks_for_test(&self, ticks: u64) {
        self.st.lock().core_ticks = ticks;
    }

    /// Closes the connection without the keeper's cooperation (tests: a
    /// daemon that vanished).
    pub fn close_connection_for_test(&self) {
        if let Some(conn) = self.st.lock().conn.as_ref() {
            let _ = conn.shutdown(std::net::Shutdown::Both);
        }
    }

    /// Waits until the run exited or `timeout`; whether it exited.
    pub fn wait_exited(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut st = self.st.lock();
        while !self.has_exited() {
            let (next, timed_out) = self.cond.wait_until(st, deadline);
            st = next;
            if timed_out {
                return self.has_exited();
            }
        }
        true
    }

    /// Go `awaitStart`: whether the keeper started the executable (one that
    /// starts and exits at once still counts as started).
    pub fn await_start(&self) -> Result<()> {
        let deadline = Instant::now() + PLUGIN_KEEPER_START_TIMEOUT;
        let mut st = self.st.lock();
        let msg = loop {
            if let Some(msg) = st.started.take() {
                break msg;
            }
            if self.has_exited() {
                return Err(anyhow!("process keeper exited before starting the executable"));
            }
            let (next, timed_out) = self.cond.wait_until(st, deadline);
            st = next;
            if timed_out && st.started.is_none() && !self.has_exited() {
                return Err(anyhow!("process keeper did not respond"));
            }
        };
        if msg.event == "error" {
            return Err(anyhow!("{}", msg.error));
        }
        st.core_pid = msg.pid;
        st.started_at = msg.started_at;
        Ok(())
    }

    /// Go `stop`: asks the keeper to stop its process and waits for the
    /// exit; a keeper that does not answer in time is killed with it.
    pub fn stop(&self, timeout: Duration) {
        let request = PluginKeeperMessage { op: "stop".into(), timeout_ms: timeout.as_millis() as i64, ..Default::default() };
        if self.send(request).is_ok() && self.wait_exited(timeout + PLUGIN_KEEPER_STOP_GRACE) {
            return;
        }
        self.kill();
        self.wait_exited(PLUGIN_KEEPER_STOP_GRACE);
    }

    /// Go `detach`: arms the keeper to wait for a successor at `name`.
    /// Until the connection is released the daemon can still stop it.
    pub fn detach(&self, name: &str, token: &str, wait: Duration) -> Result<()> {
        self.send(PluginKeeperMessage { op: "detach".into(), name: name.into(), token: token.into(), timeout_ms: wait.as_millis() as i64, ..Default::default() })?;
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut st = self.st.lock();
        loop {
            if st.detached {
                st.detached = false;
                return Ok(());
            }
            if self.has_exited() {
                return Err(anyhow!("process exited"));
            }
            let (next, timed_out) = self.cond.wait_until(st, deadline);
            st = next;
            if timed_out && !st.detached && !self.has_exited() {
                return Err(anyhow!("process keeper did not acknowledge the handoff"));
            }
        }
    }

    /// Go `release`: closes the connection without stopping a handed-off
    /// keeper.
    pub fn release(&self) {
        let mut st = self.st.lock();
        st.released = true;
        if let Some(conn) = st.conn.take() {
            let _ = conn.shutdown(std::net::Shutdown::Both);
        }
    }

    /// Go `kill`: SIGKILL to the keeper's group and to the executable's
    /// group (an adopted keeper only while its PID still names it).
    pub fn kill(&self) {
        #[cfg(target_os = "linux")]
        {
            if self.keeper_pid > 0 {
                let same = self.keeper_ticks == 0
                    || crate::kernel_runtime_hotrestart_linux::kernel_process_start_ticks(self.keeper_pid).is_ok_and(|ticks| ticks == self.keeper_ticks);
                if same {
                    kill_group(self.keeper_pid);
                }
            }
            let group = self.core_group();
            if group > 0 {
                kill_group(group);
            }
        }
    }

    /// Go `noteCoreStart`: the start ticks of the executable the keeper
    /// reported, when it still exists.
    pub fn note_core_start(&self) {
        #[cfg(target_os = "linux")]
        {
            let (core_pid, _) = self.core();
            if core_pid <= 0 {
                return;
            }
            if let Ok(ticks) = crate::kernel_runtime_hotrestart_linux::kernel_process_start_ticks(core_pid) {
                self.st.lock().core_ticks = ticks;
            }
        }
    }

    /// Go `coreGroup`: the executable's process group, or 0 once its PID
    /// names another process (the kernel hands out no PID still used as a
    /// group ID, so the group is gone then). A PID naming nothing is still
    /// returned: the group may live on in the executable's children.
    pub fn core_group(&self) -> i64 {
        let (core_pid, core_ticks) = {
            let st = self.st.lock();
            (st.core_pid, st.core_ticks)
        };
        if core_pid <= 0 {
            return 0;
        }
        #[cfg(target_os = "linux")]
        if core_ticks != 0 {
            if let Ok(ticks) = crate::kernel_runtime_hotrestart_linux::kernel_process_start_ticks(core_pid) {
                if ticks != core_ticks {
                    return 0;
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = core_ticks;
        core_pid
    }

    /// Go `teardown`: kills the keeper and the executable's group, waits
    /// until they are gone, then releases their resource limits.
    pub fn teardown(&self, release_limits: impl FnOnce()) {
        self.kill();
        self.await_gone(PLUGIN_KEEPER_STOP_GRACE);
        self.await_group_gone(PLUGIN_KEEPER_STOP_GRACE);
        release_limits();
    }

    /// Go `awaitGroupGone`.
    pub fn await_group_gone(&self, timeout: Duration) {
        let group = self.core_group();
        if group <= 0 {
            return;
        }
        let deadline = Instant::now() + timeout;
        while plugin_process_group_running(group) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Go `awaitGone`: until the keeper no longer exists (ours: reaped; an
    /// adopted one: its PID no longer names it).
    pub fn await_gone(&self, timeout: Duration) {
        if let Some(reaped) = &self.reaped {
            reaped.wait_timeout(timeout);
            return;
        }
        #[cfg(target_os = "linux")]
        {
            let deadline = Instant::now() + timeout;
            while Instant::now() < deadline {
                match crate::kernel_runtime_hotrestart_linux::kernel_process_start_ticks(self.keeper_pid) {
                    Ok(ticks) if ticks == self.keeper_ticks => std::thread::sleep(Duration::from_millis(10)),
                    _ => return,
                }
            }
        }
    }
}

/// One line of at most [`PLUGIN_KEEPER_MESSAGE_LIMIT`] bytes (Go's scanner
/// stops on a longer one), without its newline.
fn read_keeper_line<R: Read>(reader: &mut BufReader<R>) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        if available.is_empty() {
            return if line.is_empty() { None } else { Some(line) };
        }
        match available.iter().position(|&b| b == b'\n') {
            Some(end) => {
                line.extend_from_slice(&available[..end]);
                reader.consume(end + 1);
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return if line.len() > PLUGIN_KEEPER_MESSAGE_LIMIT { None } else { Some(line) };
            }
            None => {
                let n = available.len();
                line.extend_from_slice(available);
                reader.consume(n);
                if line.len() > PLUGIN_KEEPER_MESSAGE_LIMIT {
                    return None;
                }
            }
        }
    }
}

/// SIGKILL to a process group.
#[cfg(target_os = "linux")]
pub fn kill_group(pgid: i64) {
    if let Some(pid) = rustix::process::Pid::from_raw(pgid as i32) {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
}

/// Go `pluginPIDInUse`: whether a process with this PID exists.
pub fn plugin_pid_in_use(pid: i64) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Some(pid) = rustix::process::Pid::from_raw(pid as i32) else { return false };
        match rustix::process::test_kill_process(pid) {
            Ok(()) => true,
            Err(err) => err == rustix::io::Errno::PERM,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}

/// Go `pluginProcessGroupRunning`: whether a member of the group has not
/// exited yet (zombies have).
pub fn plugin_process_group_running(pgid: i64) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Some(pid) = rustix::process::Pid::from_raw(pgid as i32) else { return false };
        if rustix::process::test_kill_process_group(pid) == Err(rustix::io::Errno::SRCH) {
            return false;
        }
        let Ok(entries) = std::fs::read_dir("/proc") else { return false };
        let group = pgid.to_string();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.parse::<i64>().is_err() {
                continue;
            }
            let Ok(data) = std::fs::read_to_string(format!("/proc/{name}/stat")) else { continue };
            let Some(close) = data.rfind(')') else { continue };
            let fields: Vec<&str> = data[close + 1..].split_whitespace().collect();
            if fields.len() >= 3 && fields[2] == group && fields[0] != "Z" && fields[0] != "X" {
                return true;
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pgid;
        false
    }
}

/// Go `pluginProcessKeeperExecutable`: the plugin worker binary, or this
/// one when it has the worker's code linked in (veer_app::main looks at
/// the name the program was started by; the unit tests' main does not, see
/// tests/linked_keeper.rs).
pub fn plugin_process_keeper_executable() -> Result<String> {
    if edition::PLUGIN_HOST {
        match crate::plugin_native_instance::plugin_native_worker_executable() {
            Ok(path) => return Ok(path),
            Err(err) if !edition::LINKED_PLUGINS || cfg!(test) => return Err(anyhow!("process keeper: {err:#}")),
            Err(_) => {}
        }
    }
    if edition::LINKED_PLUGINS {
        return Ok("/proc/self/exe".to_string());
    }
    Err(anyhow!("process keeper: {}", edition::NO_PLUGIN_HOST))
}

/// Go `dialPluginKeeper`: attaches to a keeper the previous daemon handed
/// off at the abstract socket `name`.
#[cfg(target_os = "linux")]
pub fn dial_plugin_keeper(name: &str, token: &str, keeper_pid: i64, keeper_ticks: u64) -> Result<(Arc<PluginKeeperRun>, PluginKeeperMessage, BufReader<KeeperStream>)> {
    use std::os::linux::net::SocketAddrExt;
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
    let conn = std::os::unix::net::UnixStream::connect_addr(&addr)?;
    let read_conn = conn.try_clone()?;
    let run = PluginKeeperRun::new(Some(conn), keeper_pid, keeper_ticks, None);
    run.send(PluginKeeperMessage { op: "attach".into(), token: token.into(), ..Default::default() })?;
    let _ = read_conn.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::with_capacity(64 << 10, read_conn);
    let mut msg = PluginKeeperMessage::default();
    let accepted = read_keeper_line(&mut reader).is_some_and(|line| json::unmarshal(&line, &mut msg).is_ok())
        && msg.event == "attached"
        && msg.version == PLUGIN_KEEPER_PROTOCOL_VERSION;
    if !accepted {
        run.release();
        return Err(anyhow!("process keeper did not accept the attachment"));
    }
    let _ = reader.get_ref().set_read_timeout(None);
    run.set_core(msg.pid, msg.started_at);
    run.note_core_start();
    Ok((run, msg, reader))
}

/// Go `runPluginProcessKeeper`: `veer --plugin-process-keeper` from a
/// daemon of before the worker keeper becomes the worker's keeper under
/// the same PID (and keeps fd 3, its control socket).
pub fn run_plugin_process_keeper() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let executable = plugin_process_keeper_executable()?;
        let err = std::process::Command::new(&executable)
            .arg0(PLUGIN_PROCESS_KEEPER_ARGV0)
            .env_clear()
            .envs(crate::plugin_control_exec::plugin_exec_environment())
            .exec();
        Err(anyhow!("{}", veer_gocompat::os::path_error("exec", &executable, &err)))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(anyhow!("process keepers require Linux"))
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests;
