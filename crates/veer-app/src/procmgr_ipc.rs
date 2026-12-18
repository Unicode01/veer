//! Port of the daemon side of the worker control socket in
//! internal/app/procmgr.go: the connection type (`WorkerConn`, Go's
//! `net.Conn` plus `WorkerInfo.writeMu`), `writeIPC`/`writeIPCWithTimeout`,
//! `sendStop`, the accept loop (`startAccepting`, `acceptLoop`,
//! `handleWorkerConn`), registration authorization
//! (`authorizeIPCRegistration`, `expectedIPCProcess`,
//! `noteWorkerRegistrationFailure`), the three connection handlers
//! (`handleRuleWorkerConn`, `handleRangeWorkerConn`,
//! `handleSharedProxyConn`), the config sends and their write failure,
//! sent and ACK timeout bookkeeping, and `closeReplacedWorkerConnection`.
//!
//! The wire format is the contract of docs/riir/netservices.md §2: one
//! Go-encoded `IPCMessage` JSON per line, lines read like Go's
//! `bufio.Scanner` with a 1 MiB limit, writes serialized per connection
//! with a deadline.
//!
//! Concurrency: Go ran a goroutine per connection. Here the accept loop is
//! a tokio task (it ends when the manager shuts down) and every accepted
//! connection is handled on a thread of its own with blocking I/O, so the
//! handlers can call the manager's blocking methods (config sends, worker
//! starts) directly. Writes block too; they run on the threads that call
//! the sends (the reconcile and monitor passes run on blocking threads).

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::go_trim_space;
use crate::controlplane_reconcile::note_worker_generation_status_locked;
use crate::edition;
use crate::gosync::{Condvar, Mutex};
use crate::model::{IPCMessage, UserspaceWorkerHandoffRecord};
use crate::procmgr::{
    ProcessManager, WorkerId, WorkerInfo, WORKER_CONFIG_ACK_TIMEOUT, WORKER_CONTROL_STOP_WRITE_TIMEOUT, WORKER_CONTROL_WRITE_TIMEOUT, WORKER_KIND_RANGE,
    WORKER_KIND_RULE, WORKER_KIND_SHARED,
};
use crate::procmgr_assign::{merge_range_snapshots_by_id, merge_rule_snapshots_by_id};
use crate::procmgr_workers::{clone_int64_string_map, note_worker_message, record_worker_status_error, reset_worker_retry_state, schedule_worker_retry, should_log_worker_issue};
use crate::userspace_hotrestart::{stop_userspace_handoff_process, userspace_worker_process_start_ticks, validate_userspace_worker_process_identity};

/// When this daemon started (clock ticks since boot; read once).
fn daemon_start_ticks() -> Option<u64> {
    static TICKS: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *TICKS.get_or_init(|| userspace_worker_process_start_ticks(std::process::id() as i64))
}

/// Go's scanner buffer and maximum token size.
pub const IPC_MAX_LINE_BYTES: usize = 1024 * 1024;

// ---- streams ----

/// The byte stream under a control connection: the Unix socket in
/// production, an in-memory pipe in tests (Go's tests used `net.Pipe`).
/// Every method may be called from several threads at once; the writes of
/// one connection are serialized by [`WorkerConn`].
pub trait IpcStream: Send + Sync {
    /// One read (Go `conn.Read`): 0 at EOF.
    fn read(&self, buf: &mut [u8]) -> io::Result<usize>;
    /// One write (Go `conn.Write`), bounded by the write deadline.
    fn write(&self, buf: &[u8]) -> io::Result<usize>;
    /// Go `SetWriteDeadline` (`None` clears it).
    fn set_write_deadline(&self, deadline: Option<Instant>) -> io::Result<()>;
    /// Go `Close`: ends both directions; blocked reads and writes return.
    fn shutdown(&self);
    /// Go `ValidateIPCPeerProcess(conn, pid)`: the peer is that process.
    fn validate_peer_process(&self, expected_pid: i64) -> Result<()>;
    /// The peer's process (SO_PEERCRED), where the stream has one.
    fn peer_pid(&self) -> Option<i64> {
        None
    }
}

/// The error text of a write that ran past its deadline (Go
/// `os.ErrDeadlineExceeded`).
#[cfg_attr(not(unix), allow(dead_code))]
fn timeout_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")
}

#[cfg_attr(not(unix), allow(dead_code))]
fn remaining_until(deadline: Option<Instant>) -> io::Result<Option<Duration>> {
    match deadline {
        None => Ok(None),
        Some(deadline) => {
            let now = Instant::now();
            if now >= deadline {
                return Err(timeout_error());
            }
            Ok(Some(deadline - now))
        }
    }
}

/// A Unix-domain control connection.
#[cfg(unix)]
pub struct UnixIpcStream {
    stream: std::os::unix::net::UnixStream,
    deadline: Mutex<Option<Instant>>,
}

#[cfg(unix)]
impl UnixIpcStream {
    /// Wraps a connected socket (switched to blocking mode).
    pub fn new(stream: std::os::unix::net::UnixStream) -> io::Result<UnixIpcStream> {
        stream.set_nonblocking(false)?;
        Ok(UnixIpcStream { stream, deadline: Mutex::new(None) })
    }
}

#[cfg(unix)]
impl IpcStream for UnixIpcStream {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        use std::io::Read;
        loop {
            match (&self.stream).read(buf) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }

    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        use std::io::Write;
        let deadline = *self.deadline.lock();
        loop {
            let remaining = remaining_until(deadline)?;
            self.stream.set_write_timeout(remaining)?;
            match (&self.stream).write(buf) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => return Err(timeout_error()),
                other => return other,
            }
        }
    }

    fn set_write_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        *self.deadline.lock() = deadline;
        Ok(())
    }

    fn shutdown(&self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }

    fn validate_peer_process(&self, expected_pid: i64) -> Result<()> {
        crate::runtime_support::validate_ipc_peer_process(&self.stream, expected_pid)
    }

    #[cfg(target_os = "linux")]
    fn peer_pid(&self) -> Option<i64> {
        crate::runtime_support::ipc_peer_pid(&self.stream).ok()
    }
}

/// A connection that discards writes and reads EOF (tests that only need a
/// connection to be present).
#[derive(Debug, Default)]
pub struct NullIpcStream;

impl IpcStream for NullIpcStream {
    fn read(&self, _buf: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn set_write_deadline(&self, _deadline: Option<Instant>) -> io::Result<()> {
        Ok(())
    }
    fn shutdown(&self) {}
    fn validate_peer_process(&self, _expected_pid: i64) -> Result<()> {
        Err(anyhow!("unexpected connection type"))
    }
}

// ---- WorkerConn ----

/// A worker's control connection (Go `net.Conn`; its pointer identity is
/// the `Arc`'s, see [`WorkerConn::same`]). It also carries the write lock
/// Go kept in `WorkerInfo.writeMu`: a send holds it from reading what to
/// send until its write is done, so a later generation never overtakes an
/// earlier one on the wire.
pub struct WorkerConn {
    stream: Arc<dyn IpcStream>,
    writing: Mutex<bool>,
    write_done: Condvar,
    closed: AtomicBool,
}

impl std::fmt::Debug for WorkerConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerConn").field("closed", &self.is_closed()).finish()
    }
}

impl Default for WorkerConn {
    fn default() -> WorkerConn {
        WorkerConn::from_stream(Arc::new(NullIpcStream))
    }
}

/// Holds a connection's write lock.
pub struct WorkerConnWriteGuard<'a> {
    conn: &'a WorkerConn,
}

impl Drop for WorkerConnWriteGuard<'_> {
    fn drop(&mut self) {
        *self.conn.writing.lock() = false;
        self.conn.write_done.notify_one();
    }
}

impl WorkerConnWriteGuard<'_> {
    /// Go `writeIPCWithTimeout(conn, msg, timeout)` under the lock.
    pub fn write(&self, msg: &IPCMessage, timeout: GoDuration) -> Result<()> {
        write_ipc_stream(self.conn.stream.as_ref(), msg, timeout)
    }
}

impl WorkerConn {
    pub fn from_stream(stream: Arc<dyn IpcStream>) -> WorkerConn {
        WorkerConn { stream, writing: Mutex::new(false), write_done: Condvar::new(), closed: AtomicBool::new(false) }
    }

    pub fn new(stream: Arc<dyn IpcStream>) -> Arc<WorkerConn> {
        Arc::new(WorkerConn::from_stream(stream))
    }

    /// Go's `conn == other`.
    pub fn same(a: &Arc<WorkerConn>, b: &Arc<WorkerConn>) -> bool {
        Arc::ptr_eq(a, b)
    }

    pub fn stream(&self) -> &Arc<dyn IpcStream> {
        &self.stream
    }

    /// Takes the write lock (Go `wi.writeMu.Lock()`).
    pub fn lock_writes(&self) -> WorkerConnWriteGuard<'_> {
        let mut writing = self.writing.lock();
        while *writing {
            writing = self.write_done.wait(writing);
        }
        *writing = true;
        WorkerConnWriteGuard { conn: self }
    }

    /// Takes the write lock unless a write holds it for longer than
    /// `timeout`.
    pub fn lock_writes_timeout(&self, timeout: Duration) -> Option<WorkerConnWriteGuard<'_>> {
        let deadline = Instant::now() + timeout;
        let mut writing = self.writing.lock();
        while *writing {
            let (next, timed_out) = self.write_done.wait_until(writing, deadline);
            writing = next;
            if timed_out && *writing {
                return None;
            }
        }
        *writing = true;
        Some(WorkerConnWriteGuard { conn: self })
    }

    /// Go `conn.Close()`.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.stream.shutdown();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Go `conn.SetWriteDeadline(now + d)` (killWorkerInfo bounds a
    /// blocked write with it).
    pub fn set_write_deadline_in(&self, d: Duration) {
        let _ = self.stream.set_write_deadline(Some(Instant::now() + d));
    }
}

/// Go `writeIPC(conn, msg)`: the 5 s write timeout.
pub fn write_ipc(conn: Option<&WorkerConn>, msg: &IPCMessage) -> Result<()> {
    write_ipc_with_timeout(conn, msg, WORKER_CONTROL_WRITE_TIMEOUT)
}

/// Go `writeIPCWithTimeout(conn, msg, timeout)`: the line, all of it,
/// within `timeout` (none for 0). Takes the connection's write lock.
pub fn write_ipc_with_timeout(conn: Option<&WorkerConn>, msg: &IPCMessage, timeout: GoDuration) -> Result<()> {
    let Some(conn) = conn else {
        return Err(anyhow!("control connection is unavailable"));
    };
    conn.lock_writes().write(msg, timeout)
}

/// Go `writeIPCWithTimeout` on the stream (the caller holds the lock).
pub fn write_ipc_stream(stream: &dyn IpcStream, msg: &IPCMessage, timeout: GoDuration) -> Result<()> {
    let mut data = veer_gocompat::json::marshal(msg).map_err(|err| anyhow!("encode control message: {err}"))?;
    data.push(b'\n');
    if timeout.0 > 0 {
        stream
            .set_write_deadline(Some(Instant::now() + timeout.to_std()))
            .map_err(|err| anyhow!("set control write deadline: {}", veer_gocompat::os::io_text(&err)))?;
    }
    let result = (|| {
        let mut data = &data[..];
        while !data.is_empty() {
            let n = stream.write(data).map_err(|err| anyhow!("write control message: {}", veer_gocompat::os::io_text(&err)))?;
            if n == 0 {
                return Err(ErrShortWrite.into());
            }
            data = &data[n..];
        }
        Ok(())
    })();
    if timeout.0 > 0 {
        let _ = stream.set_write_deadline(None);
    }
    result
}

/// Go `io.ErrShortWrite`: a write that took no bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrShortWrite;

impl std::fmt::Display for ErrShortWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("short write")
    }
}

impl std::error::Error for ErrShortWrite {}

/// `errors.Is(err, io.ErrShortWrite)`.
pub fn is_short_write(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.is::<ErrShortWrite>())
}

/// Go `registerIPCConnection`: the registration is written first, and the
/// connection published as the current one only when that worked. (The
/// worker processes do the same in worker/ipc.rs's reconnect loop.)
pub fn register_ipc_connection(conn: &Arc<WorkerConn>, msg: &IPCMessage, target: &Mutex<Option<Arc<WorkerConn>>>) -> Result<()> {
    write_ipc(Some(conn), msg)?;
    *target.lock() = Some(conn.clone());
    Ok(())
}

/// Go `sendStop(conn)`: `{"type":"stop"}` with the 250 ms timeout, errors
/// ignored.
pub fn send_stop(conn: &WorkerConn) {
    let _ = write_ipc_with_timeout(Some(conn), &IPCMessage { r#type: "stop".into(), ..Default::default() }, WORKER_CONTROL_STOP_WRITE_TIMEOUT);
}

/// Go `closeReplacedWorkerConnection(previous, current)`.
pub fn close_replaced_worker_connection(previous: Option<&Arc<WorkerConn>>, current: &Arc<WorkerConn>) {
    if let Some(previous) = previous {
        if !WorkerConn::same(previous, current) {
            previous.close();
        }
    }
}

// ---- lines ----

/// Go `bufio.Scanner` with `ScanLines` and a 1 MiB buffer and token limit,
/// over a control connection: lines without their `\n` (and a trailing
/// `\r`), the last one also without a newline at EOF; a line that does not
/// fit ends the scan like a read error.
pub struct IpcLineReader {
    stream: Arc<dyn IpcStream>,
    buf: Vec<u8>,
    start: usize,
    eof: bool,
}

impl IpcLineReader {
    pub fn new(stream: Arc<dyn IpcStream>) -> IpcLineReader {
        IpcLineReader { stream, buf: Vec::with_capacity(4096), start: 0, eof: false }
    }

    fn take(&mut self, end: usize, next: usize) -> Vec<u8> {
        let mut line = self.buf[self.start..end].to_vec();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        self.start = next;
        line
    }

    /// Go `scanner.Scan()` and `scanner.Bytes()`: `None` at EOF or on an
    /// error.
    pub fn next_line(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(pos) = self.buf[self.start..].iter().position(|&b| b == b'\n') {
                let end = self.start + pos;
                return Some(self.take(end, end + 1));
            }
            if self.eof {
                if self.start < self.buf.len() {
                    let end = self.buf.len();
                    return Some(self.take(end, end));
                }
                return None;
            }
            if self.start > 0 {
                self.buf.drain(..self.start);
                self.start = 0;
            }
            if self.buf.len() >= IPC_MAX_LINE_BYTES {
                return None;
            }
            let room = (IPC_MAX_LINE_BYTES - self.buf.len()).min(64 * 1024);
            let old = self.buf.len();
            self.buf.resize(old + room, 0);
            match self.stream.read(&mut self.buf[old..]) {
                Ok(n) => {
                    self.buf.truncate(old + n);
                    if n == 0 {
                        self.eof = true;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => self.buf.truncate(old),
                Err(_) => {
                    self.buf.truncate(old);
                    return None;
                }
            }
        }
    }

    /// The next line that decodes as an `IPCMessage` (Go skipped the
    /// others).
    pub fn next_message(&mut self) -> Option<IPCMessage> {
        loop {
            let line = self.next_line()?;
            let mut msg = IPCMessage::default();
            if veer_gocompat::json::unmarshal(&line, &mut msg).is_ok() {
                return Some(msg);
            }
        }
    }
}

// ---- accept loop and registration ----

/// Go `ipcProcessExpectation`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpcProcessExpectation {
    pub pid: i64,
    pub start_ticks: u64,
    pub desc: String,
}

/// Which worker a connection handler serves (Go's `wi`/`target` pointers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// The slot's own `WorkerInfo`.
    Slot,
    /// The draining entry the connection moved to.
    Draining(WorkerId),
}

impl ProcessManager {
    /// Go `startAccepting`: stops the preserved workers no slot claimed
    /// (blocks up to 3 s each), then accepts worker connections until the
    /// manager shuts down. Call it on a blocking thread of the daemon's
    /// tokio runtime, after the initial reconcile.
    pub fn start_accepting(self: &Arc<Self>) {
        self.stop_unclaimed_preserved_workers();
        self.accept_loop_spawn();
    }

    #[cfg(unix)]
    fn accept_loop_spawn(self: &Arc<Self>) {
        let listener = {
            let guard = self.listener.lock();
            match guard.as_ref().map(|ln| ln.try_clone()) {
                Some(Ok(ln)) => ln,
                Some(Err(err)) => {
                    log::printf!("control socket: accept loop unavailable: {}", veer_gocompat::os::io_text(&err));
                    return;
                }
                None => return,
            }
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            log::printf!("control socket: accept loop needs the daemon runtime");
            return;
        };
        runtime.spawn(self.clone().accept_loop(listener));
    }

    #[cfg(not(unix))]
    fn accept_loop_spawn(self: &Arc<Self>) {}

    /// Go `acceptLoop`: one handler thread per connection. Ends when the
    /// manager shuts down (Go: when stopAll closes the listener).
    #[cfg(unix)]
    pub async fn accept_loop(self: Arc<Self>, listener: std::os::unix::net::UnixListener) {
        if listener.set_nonblocking(true).is_err() {
            return;
        }
        let Ok(listener) = tokio::net::UnixListener::from_std(listener) else { return };
        loop {
            let accepted = tokio::select! {
                _ = self.shutdown.wait() => return,
                accepted = listener.accept() => accepted,
            };
            let Ok((stream, _)) = accepted else { return };
            let stream = match stream.into_std().and_then(UnixIpcStream::new) {
                Ok(stream) => stream,
                Err(_) => continue,
            };
            let conn = WorkerConn::new(Arc::new(stream));
            let pm = self.clone();
            let spawned = std::thread::Builder::new().name("veer-worker-conn".into()).spawn(move || pm.handle_worker_conn(conn));
            if spawned.is_err() {
                log::printf!("control socket: cannot start a connection handler");
            }
        }
    }

    /// Go `handleWorkerConn`: reads the registration, authorizes it and
    /// serves the connection until it ends. Blocks.
    pub fn handle_worker_conn(self: &Arc<Self>, conn: Arc<WorkerConn>) {
        let mut lines = IpcLineReader::new(conn.stream().clone());
        let Some(line) = lines.next_line() else {
            conn.close();
            return;
        };
        let mut msg = IPCMessage::default();
        if veer_gocompat::json::unmarshal(&line, &mut msg).is_err() {
            conn.close();
            return;
        }
        if let Some(orphan) = self.orphan_worker_peer(&conn, &msg) {
            let what = if orphan.kind == WORKER_KIND_SHARED { "shared proxy".to_string() } else { format!("{} worker[{}]", orphan.kind, orphan.index) };
            log::printf!("control socket: stopping {what} process {} left by a previous daemon", orphan.pid);
            conn.close();
            stop_userspace_handoff_process(&orphan, Duration::from_secs(3));
            return;
        }
        if !edition::USERSPACE_FORWARD && !edition::SITES {
            conn.close();
            return;
        }
        if let Err(err) = self.authorize_ipc_registration(&conn, &msg) {
            log::printf!("control socket: rejected {} registration: {err:#}", go_trim_space(&msg.r#type));
            conn.close();
            return;
        }
        match msg.r#type.as_str() {
            "register" => self.handle_rule_worker_conn(conn, lines, msg.worker_index, &msg.binary_hash),
            "register_range" => self.handle_range_worker_conn(conn, lines, msg.worker_index, &msg.binary_hash),
            "register_proxy" => self.handle_shared_proxy_conn(conn, lines, &msg.binary_hash),
            _ => conn.close(),
        }
    }

    /// Go `authorizeIPCRegistration`: the slot expects a process, the peer
    /// is that process and (for an adopted one) still has its start time.
    pub fn authorize_ipc_registration(&self, conn: &WorkerConn, msg: &IPCMessage) -> Result<()> {
        let expected = match self.expected_ipc_process(msg) {
            Ok(expected) => expected,
            Err(err) => {
                self.note_worker_registration_failure(msg);
                return Err(err);
            }
        };
        if let Err(err) = conn.stream().validate_peer_process(expected.pid) {
            self.note_worker_registration_failure(msg);
            return Err(anyhow!("{} peer validation failed: {err:#}", expected.desc));
        }
        if let Err(err) = validate_userspace_worker_process_identity(expected.pid, expected.start_ticks) {
            self.note_worker_registration_failure(msg);
            return Err(anyhow!("{} process identity validation failed: {err:#}", expected.desc));
        }
        Ok(())
    }

    /// Go `noteWorkerRegistrationFailure`: a failed worker registration
    /// keeps the daemon unready for a while.
    pub fn note_worker_registration_failure(&self, msg: &IPCMessage) {
        if !matches!(msg.r#type.as_str(), "register" | "register_range" | "register_proxy") {
            return;
        }
        self.state.lock().workers.last_worker_registration_failure_at = GoTime::now();
    }

    /// A worker that registers although no daemon handed it to this one: it
    /// started before this daemon and is in none of its slots, draining
    /// entries or hand-over records. A daemon that ended without its
    /// shutdown (a crash, kill -9; the unit keeps its other processes) left
    /// it, with its listeners. Go rejected it on every retry (every 2 s),
    /// which kept the daemon unready and the shared proxy's ports taken; it
    /// is stopped instead, and its registration is no failure.
    pub fn orphan_worker_peer(&self, conn: &WorkerConn, msg: &IPCMessage) -> Option<UserspaceWorkerHandoffRecord> {
        if !matches!(msg.r#type.as_str(), "register" | "register_range" | "register_proxy") {
            return None;
        }
        let pid = conn.stream().peer_pid()?;
        let started = userspace_worker_process_start_ticks(pid)?;
        self.orphan_worker_peer_at(msg, pid, started, daemon_start_ticks()?)
    }

    /// [`Self::orphan_worker_peer`] for a peer `pid` that started at
    /// `started`, in a daemon that started at `daemon_started` (clock ticks
    /// since boot). A worker started after the daemon is its own, even
    /// before its pid is recorded.
    pub fn orphan_worker_peer_at(&self, msg: &IPCMessage, pid: i64, started: u64, daemon_started: u64) -> Option<UserspaceWorkerHandoffRecord> {
        if pid <= 0 || pid == std::process::id() as i64 || started == 0 || started >= daemon_started {
            return None;
        }
        let kind = match msg.r#type.as_str() {
            "register" => WORKER_KIND_RULE,
            "register_range" => WORKER_KIND_RANGE,
            "register_proxy" => WORKER_KIND_SHARED,
            _ => return None,
        };
        let st = self.state.lock();
        let workers = &st.workers;
        let mut all = workers.rule_workers.values().chain(workers.range_workers.values()).chain(workers.shared_proxy.iter()).chain(workers.draining_workers.iter());
        if all.any(|wi| wi.process.map(|p| p.pid) == Some(pid)) || workers.preserved_workers.values().any(|record| record.pid == pid) {
            return None;
        }
        let index = if kind == WORKER_KIND_SHARED { 0 } else { msg.worker_index };
        Some(UserspaceWorkerHandoffRecord { kind: kind.into(), index, pid, start_ticks: started, binary_hash: msg.binary_hash.clone() })
    }

    /// Go `expectedIPCProcess`: the process the registering slot runs.
    pub fn expected_ipc_process(&self, msg: &IPCMessage) -> Result<IpcProcessExpectation> {
        let st = self.state.lock();
        let workers = &st.workers;
        let expect = |wi: &WorkerInfo, desc: String| IpcProcessExpectation { pid: wi.process.map(|p| p.pid).unwrap_or(0), start_ticks: wi.process_start_ticks, desc };
        match msg.r#type.as_str() {
            "register" => {
                let idx = msg.worker_index;
                let Some(wi) = workers.rule_workers.get(&idx) else { return Err(anyhow!("unknown rule worker[{idx}]")) };
                if wi.process.is_none() {
                    return Err(anyhow!("rule worker[{idx}] process not running"));
                }
                Ok(expect(wi, format!("rule worker[{idx}]")))
            }
            "register_range" => {
                let idx = msg.worker_index;
                let Some(wi) = workers.range_workers.get(&idx) else { return Err(anyhow!("unknown range worker[{idx}]")) };
                if wi.process.is_none() {
                    return Err(anyhow!("range worker[{idx}] process not running"));
                }
                Ok(expect(wi, format!("range worker[{idx}]")))
            }
            "register_proxy" => {
                let Some(proxy) = workers.shared_proxy.as_ref() else { return Err(anyhow!("shared proxy not expected")) };
                if proxy.process.is_none() {
                    return Err(anyhow!("shared proxy process not running"));
                }
                Ok(expect(proxy, "shared proxy".to_string()))
            }
            other => Err(anyhow!("unsupported registration type {}", veer_gocompat::fmt::quote(go_trim_space(other)))),
        }
    }

    /// Go `handleRuleWorkerConn`: the rule worker of slot `worker_index`
    /// connected. Blocks until the connection ends.
    pub fn handle_rule_worker_conn(self: &Arc<Self>, conn: Arc<WorkerConn>, mut lines: IpcLineReader, worker_index: i64, worker_hash: &str) {
        let registered = {
            let mut st = self.state.lock();
            match st.workers.rule_workers.get_mut(&worker_index) {
                None => None,
                Some(wi) => {
                    let previous = wi.conn.replace(conn.clone());
                    wi.running = false;
                    reset_worker_retry_state(wi);
                    note_worker_message(wi, &GoTime::now());
                    wi.binary_hash = worker_hash.to_string();
                    Some((wi.id, previous, wi.rules.clone()))
                }
            }
        };
        let Some((wi_id, previous, rules)) = registered else {
            send_stop(&conn);
            conn.close();
            return;
        };
        close_replaced_worker_connection(previous.as_ref(), &conn);

        if let Err(err) = self.send_rule_config(wi_id) {
            log::printf!("worker[{worker_index}]: send initial config: {err:#}");
        }

        let mut target = Target::Slot;
        while let Some(status) = lines.next_message() {
            if status.r#type == "status" {
                let mut start_new_worker = false;
                let mut log_issue = false;
                let mut issue_text = String::new();
                {
                    let mut st = self.state.lock();
                    let now = GoTime::now();
                    match target {
                        Target::Slot => {
                            let Some(wi) = st.workers.rule_workers.get_mut(&worker_index).filter(|wi| wi.id == wi_id && conn_is(&wi.conn, &conn)) else { break };
                            if status.generation != 0 && status.generation != wi.desired_generation {
                                note_worker_message(wi, &now);
                                continue;
                            }
                            if status.status == "draining" {
                                let dw = WorkerInfo {
                                    worker_index,
                                    kind: WORKER_KIND_RULE.into(),
                                    conn: Some(conn.clone()),
                                    draining: true,
                                    binary_hash: worker_hash.to_string(),
                                    active_rule_ids: status.active_rule_ids.to_vec(),
                                    rules: merge_rule_snapshots_by_id(&wi.rules, &rules),
                                    rule_errors: clone_int64_string_map(&status.rule_errors),
                                    last_error: go_trim_space(&status.error).to_string(),
                                    rule_stats: wi.rule_stats.clone(),
                                    process: wi.process,
                                    process_start_ticks: wi.process_start_ticks,
                                    adopted_process: wi.adopted_process,
                                    wait: wi.wait.clone(),
                                    last_start: now.clone(),
                                    last_message_at: now.clone(),
                                    ..Default::default()
                                };
                                wi.conn = None;
                                wi.running = false;
                                wi.process = None;
                                wi.process_start_ticks = 0;
                                wi.adopted_process = false;
                                wi.wait = None;
                                wi.rule_stats = BTreeMap::new();
                                wi.last_start = GoTime::now();
                                start_new_worker = !wi.rules.is_empty();
                                target = Target::Draining(dw.id);
                                st.workers.draining_workers.push(dw);
                                log::printf!("worker[{worker_index}]: moved to draining list");
                            } else {
                                (log_issue, issue_text) = apply_rule_status(wi, &status, &now, true);
                                st.refresh_dataplane_applied_locked(now);
                            }
                        }
                        Target::Draining(id) => {
                            let Some(dw) = st.workers.draining_workers.iter_mut().find(|dw| dw.id == id) else { continue };
                            (log_issue, issue_text) = apply_rule_status(dw, &status, &now, false);
                            st.refresh_dataplane_applied_locked(now);
                        }
                    }
                }
                if start_new_worker {
                    log::printf!("worker[{worker_index}]: starting replacement worker");
                    if let Err(err) = self.start_rule_worker(worker_index) {
                        log::printf!("start replacement rule worker[{worker_index}]: {err:#}");
                    }
                }
                if log_issue {
                    log::printf!("worker[{worker_index}] issue: {issue_text}");
                }
            } else if status.r#type == "stats" {
                let mut st = self.state.lock();
                let Some(target_wi) = rule_target(&mut st.workers, target, worker_index, wi_id, &conn) else {
                    if target == Target::Slot {
                        break;
                    }
                    continue;
                };
                note_worker_message(target_wi, &GoTime::now());
                for s in status.stats.iter() {
                    target_wi.rule_stats.insert(s.rule_id, s.clone());
                }
            }
        }

        let mut st = self.state.lock();
        match target {
            Target::Slot => {
                if let Some(wi) = st.workers.rule_workers.get_mut(&worker_index).filter(|wi| wi.id == wi_id && conn_is(&wi.conn, &conn)) {
                    wi.conn = None;
                    wi.running = false;
                }
            }
            Target::Draining(id) => st.workers.draining_workers.retain(|dw| dw.id != id),
        }
    }

    /// Go `handleRangeWorkerConn` (see [`ProcessManager::handle_rule_worker_conn`]).
    pub fn handle_range_worker_conn(self: &Arc<Self>, conn: Arc<WorkerConn>, mut lines: IpcLineReader, worker_index: i64, worker_hash: &str) {
        let registered = {
            let mut st = self.state.lock();
            match st.workers.range_workers.get_mut(&worker_index) {
                None => None,
                Some(wi) => {
                    let previous = wi.conn.replace(conn.clone());
                    wi.running = false;
                    reset_worker_retry_state(wi);
                    note_worker_message(wi, &GoTime::now());
                    wi.binary_hash = worker_hash.to_string();
                    Some((wi.id, previous, wi.ranges.clone()))
                }
            }
        };
        let Some((wi_id, previous, ranges)) = registered else {
            send_stop(&conn);
            conn.close();
            return;
        };
        close_replaced_worker_connection(previous.as_ref(), &conn);

        if let Err(err) = self.send_range_config(wi_id) {
            log::printf!("range worker[{worker_index}]: send initial config: {err:#}");
        }

        let mut target = Target::Slot;
        while let Some(status) = lines.next_message() {
            if status.r#type == "status" {
                let mut start_new_worker = false;
                let mut log_issue = false;
                let mut issue_text = String::new();
                {
                    let mut st = self.state.lock();
                    let now = GoTime::now();
                    match target {
                        Target::Slot => {
                            let Some(wi) = st.workers.range_workers.get_mut(&worker_index).filter(|wi| wi.id == wi_id && conn_is(&wi.conn, &conn)) else { break };
                            if status.generation != 0 && status.generation != wi.desired_generation {
                                note_worker_message(wi, &now);
                                continue;
                            }
                            if status.status == "draining" {
                                let dw = WorkerInfo {
                                    worker_index,
                                    kind: WORKER_KIND_RANGE.into(),
                                    conn: Some(conn.clone()),
                                    draining: true,
                                    binary_hash: worker_hash.to_string(),
                                    active_range_ids: status.active_range_ids.to_vec(),
                                    ranges: merge_range_snapshots_by_id(&wi.ranges, &ranges),
                                    range_errors: clone_int64_string_map(&status.range_errors),
                                    last_error: go_trim_space(&status.error).to_string(),
                                    range_stats: wi.range_stats.clone(),
                                    process: wi.process,
                                    process_start_ticks: wi.process_start_ticks,
                                    adopted_process: wi.adopted_process,
                                    wait: wi.wait.clone(),
                                    last_start: now.clone(),
                                    last_message_at: now.clone(),
                                    ..Default::default()
                                };
                                wi.conn = None;
                                wi.running = false;
                                wi.process = None;
                                wi.process_start_ticks = 0;
                                wi.adopted_process = false;
                                wi.wait = None;
                                wi.range_stats = BTreeMap::new();
                                wi.last_start = GoTime::now();
                                start_new_worker = !wi.ranges.is_empty();
                                target = Target::Draining(dw.id);
                                st.workers.draining_workers.push(dw);
                                log::printf!("range worker[{worker_index}]: moved to draining list");
                            } else {
                                (log_issue, issue_text) = apply_range_status(wi, &status, &now, true);
                                st.refresh_dataplane_applied_locked(now);
                            }
                        }
                        Target::Draining(id) => {
                            let Some(dw) = st.workers.draining_workers.iter_mut().find(|dw| dw.id == id) else { continue };
                            (log_issue, issue_text) = apply_range_status(dw, &status, &now, false);
                            st.refresh_dataplane_applied_locked(now);
                        }
                    }
                }
                if start_new_worker {
                    log::printf!("range worker[{worker_index}]: starting replacement worker");
                    if let Err(err) = self.start_range_worker(worker_index) {
                        log::printf!("start replacement range worker[{worker_index}]: {err:#}");
                    }
                }
                if log_issue {
                    log::printf!("range worker[{worker_index}] issue: {issue_text}");
                }
            } else if status.r#type == "range_stats" {
                let mut st = self.state.lock();
                let Some(target_wi) = range_target(&mut st.workers, target, worker_index, wi_id, &conn) else {
                    if target == Target::Slot {
                        break;
                    }
                    continue;
                };
                note_worker_message(target_wi, &GoTime::now());
                for s in status.range_stats.iter() {
                    target_wi.range_stats.insert(s.range_id, s.clone());
                }
            }
        }

        let mut st = self.state.lock();
        match target {
            Target::Slot => {
                if let Some(wi) = st.workers.range_workers.get_mut(&worker_index).filter(|wi| wi.id == wi_id && conn_is(&wi.conn, &conn)) {
                    wi.conn = None;
                    wi.running = false;
                }
            }
            Target::Draining(id) => st.workers.draining_workers.retain(|dw| dw.id != id),
        }
    }

    /// Go `handleSharedProxyConn`: the shared proxy connected. Blocks until
    /// the connection ends.
    pub fn handle_shared_proxy_conn(self: &Arc<Self>, conn: Arc<WorkerConn>, mut lines: IpcLineReader, worker_hash: &str) {
        let registered = {
            let mut st = self.state.lock();
            match st.workers.shared_proxy.as_mut() {
                None => None,
                Some(proxy) => {
                    let previous = proxy.conn.replace(conn.clone());
                    proxy.running = false;
                    proxy.failed_sites = BTreeMap::new();
                    reset_worker_retry_state(proxy);
                    note_worker_message(proxy, &GoTime::now());
                    proxy.binary_hash = worker_hash.to_string();
                    Some((proxy.id, previous))
                }
            }
        };
        let Some((proxy_id, previous)) = registered else {
            send_stop(&conn);
            conn.close();
            return;
        };
        close_replaced_worker_connection(previous.as_ref(), &conn);

        if let Err(err) = self.send_sites_config(proxy_id) {
            log::printf!("shared proxy: send initial config: {err:#}");
        }

        let mut target = Target::Slot;
        while let Some(status) = lines.next_message() {
            if status.r#type == "status" {
                let mut start_new_proxy = false;
                let mut log_issue = false;
                let mut issue_text = String::new();
                {
                    let mut st = self.state.lock();
                    let now = GoTime::now();
                    match target {
                        Target::Slot => {
                            let Some(proxy) = st.workers.shared_proxy.as_mut().filter(|p| p.id == proxy_id && conn_is(&p.conn, &conn)) else { break };
                            if status.generation != 0 && status.generation != proxy.desired_generation {
                                note_worker_message(proxy, &now);
                                continue;
                            }
                            if status.status == "draining" {
                                let dw = WorkerInfo {
                                    kind: WORKER_KIND_SHARED.into(),
                                    conn: Some(conn.clone()),
                                    draining: true,
                                    binary_hash: worker_hash.to_string(),
                                    site_stats_map: proxy.site_stats_map.clone(),
                                    process: proxy.process,
                                    process_start_ticks: proxy.process_start_ticks,
                                    adopted_process: proxy.adopted_process,
                                    wait: proxy.wait.clone(),
                                    last_start: now.clone(),
                                    last_message_at: now.clone(),
                                    ..Default::default()
                                };
                                proxy.conn = None;
                                proxy.running = false;
                                proxy.process = None;
                                proxy.process_start_ticks = 0;
                                proxy.adopted_process = false;
                                proxy.wait = None;
                                proxy.site_stats_map = Vec::new();
                                proxy.last_start = GoTime::now();
                                start_new_proxy = true;
                                target = Target::Draining(dw.id);
                                st.workers.draining_workers.push(dw);
                                log::println!("shared proxy: moved to draining list");
                            } else {
                                (log_issue, issue_text) = apply_proxy_status(proxy, &status, &now, true);
                                st.refresh_dataplane_applied_locked(now);
                            }
                        }
                        Target::Draining(id) => {
                            let Some(dw) = st.workers.draining_workers.iter_mut().find(|dw| dw.id == id) else { continue };
                            (log_issue, issue_text) = apply_proxy_status(dw, &status, &now, false);
                            st.refresh_dataplane_applied_locked(now);
                        }
                    }
                }
                if start_new_proxy {
                    log::println!("shared proxy: starting replacement proxy");
                    self.start_shared_proxy();
                }
                if log_issue {
                    log::printf!("shared proxy issue: {issue_text}");
                }
            } else if status.r#type == "site_stats" {
                let mut st = self.state.lock();
                let found = match target {
                    Target::Slot => st.workers.shared_proxy.as_mut().filter(|p| p.id == proxy_id && conn_is(&p.conn, &conn)),
                    Target::Draining(id) => st.workers.draining_workers.iter_mut().find(|dw| dw.id == id),
                };
                let Some(target_wi) = found else {
                    if target == Target::Slot {
                        break;
                    }
                    continue;
                };
                target_wi.site_stats_map = status.site_stats.to_vec();
                note_worker_message(target_wi, &GoTime::now());
            }
        }

        let mut st = self.state.lock();
        match target {
            Target::Slot => {
                if let Some(proxy) = st.workers.shared_proxy.as_mut().filter(|p| p.id == proxy_id && conn_is(&p.conn, &conn)) {
                    proxy.conn = None;
                    proxy.running = false;
                }
            }
            Target::Draining(id) => st.workers.draining_workers.retain(|dw| dw.id != id),
        }
    }

    /// Go `sendRuleConfig(wi)`: the slot's rules for its desired
    /// generation, on its connection (nothing without one).
    pub fn send_rule_config(&self, id: WorkerId) -> Result<()> {
        self.send_worker_config(id, |wi, generation, hash| IPCMessage {
            r#type: "config".into(),
            generation,
            rules: wi.rules.clone().into(),
            binary_hash: hash.to_string(),
            ..Default::default()
        })
    }

    /// Go `sendRangeConfig(wi)`.
    pub fn send_range_config(&self, id: WorkerId) -> Result<()> {
        self.send_worker_config(id, |wi, generation, hash| IPCMessage {
            r#type: "range_config".into(),
            generation,
            port_ranges: wi.ranges.clone().into(),
            binary_hash: hash.to_string(),
            ..Default::default()
        })
    }

    /// Go `sendSitesConfig(wi)`.
    pub fn send_sites_config(&self, id: WorkerId) -> Result<()> {
        self.send_worker_config(id, |wi, generation, hash| IPCMessage {
            r#type: "sites_config".into(),
            generation,
            sites: wi.sites.clone().into(),
            binary_hash: hash.to_string(),
            ..Default::default()
        })
    }

    /// The body of the three sends: under the connection's write lock,
    /// snapshot what to send, write it, and record the result. A send that
    /// finds the worker on another connection than the one it locked uses
    /// that one instead.
    fn send_worker_config(&self, id: WorkerId, build: impl Fn(&WorkerInfo, u64, &str) -> IPCMessage) -> Result<()> {
        for _ in 0..8 {
            let Some(conn) = self.state.lock().workers.find(id).and_then(|wi| wi.conn.clone()) else { return Ok(()) };
            let guard = conn.lock_writes();
            let (msg, generation) = {
                let st = self.state.lock();
                let Some(wi) = st.workers.find(id) else { return Ok(()) };
                if !conn_is(&wi.conn, &conn) {
                    if wi.conn.is_none() {
                        return Ok(());
                    }
                    continue;
                }
                let generation = wi.desired_generation;
                (build(wi, generation, &self.binary_hash), generation)
            };
            let result = guard.write(&msg, WORKER_CONTROL_WRITE_TIMEOUT);
            match &result {
                Err(err) => self.note_worker_config_write_failure(id, &conn, err),
                Ok(()) => self.note_worker_config_sent(id, &conn, generation),
            }
            return result;
        }
        Ok(())
    }

    /// Go `noteWorkerConfigWriteFailure`: the connection is dropped and a
    /// retry scheduled.
    pub fn note_worker_config_write_failure(&self, id: WorkerId, conn: &Arc<WorkerConn>, err: &anyhow::Error) {
        let now = GoTime::now();
        {
            let mut st = self.state.lock();
            let Some(wi) = st.workers.find_mut(id) else { return };
            if !conn_is(&wi.conn, conn) {
                return;
            }
            wi.conn = None;
            wi.running = false;
            wi.config_sent_at = GoTime::default();
            wi.last_error = go_trim_space(&format!("{err:#}")).to_string();
            schedule_worker_retry(wi, &now);
        }
        conn.close();
    }

    /// Go `noteWorkerConfigSent`: the ACK wait for `generation` starts.
    pub fn note_worker_config_sent(&self, id: WorkerId, conn: &Arc<WorkerConn>, generation: u64) {
        if generation == 0 {
            return;
        }
        let mut st = self.state.lock();
        let Some(wi) = st.workers.find_mut(id) else { return };
        if conn_is(&wi.conn, conn) && wi.desired_generation == generation && wi.applied_generation < generation {
            wi.config_sent_at = GoTime::now();
        }
    }
}

/// `wi.conn == conn`.
pub fn conn_is(current: &Option<Arc<WorkerConn>>, conn: &Arc<WorkerConn>) -> bool {
    current.as_ref().is_some_and(|current| WorkerConn::same(current, conn))
}

fn rule_target<'a>(workers: &'a mut crate::procmgr::WorkerState, target: Target, idx: i64, wi_id: WorkerId, conn: &Arc<WorkerConn>) -> Option<&'a mut WorkerInfo> {
    match target {
        Target::Slot => workers.rule_workers.get_mut(&idx).filter(|wi| wi.id == wi_id && conn_is(&wi.conn, conn)),
        Target::Draining(id) => workers.draining_workers.iter_mut().find(|dw| dw.id == id),
    }
}

fn range_target<'a>(workers: &'a mut crate::procmgr::WorkerState, target: Target, idx: i64, wi_id: WorkerId, conn: &Arc<WorkerConn>) -> Option<&'a mut WorkerInfo> {
    match target {
        Target::Slot => workers.range_workers.get_mut(&idx).filter(|wi| wi.id == wi_id && conn_is(&wi.conn, conn)),
        Target::Draining(id) => workers.draining_workers.iter_mut().find(|dw| dw.id == id),
    }
}

/// The non-draining status of a rule worker (the `else` branch of Go's
/// handler); `slot` is `target == wi`. Returns (log the issue, its text).
fn apply_rule_status(target: &mut WorkerInfo, status: &IPCMessage, now: &GoTime, slot: bool) -> (bool, String) {
    target.running = status.status == "running";
    target.draining = status.status == "draining";
    target.active_rule_ids = status.active_rule_ids.to_vec();
    note_worker_message(target, now);
    target.failed_rules = status.failed_rule_ids.iter().map(|id| (*id, true)).collect();
    let issue_active = status.status == "error" || !target.failed_rules.is_empty();
    let mut log_issue = false;
    let mut issue_text = String::new();
    if issue_active {
        record_worker_status_error(target, status);
        issue_text = go_trim_space(&status.error).to_string();
        if issue_text.is_empty() {
            issue_text = format!("{} rule binding(s) unavailable", target.failed_rules.len());
            target.last_error = issue_text.clone();
        }
        log_issue = should_log_worker_issue(target, &issue_text, now);
        if slot {
            schedule_worker_retry(target, now);
        } else {
            target.errored = true;
        }
    } else {
        reset_worker_retry_state(target);
        record_worker_status_error(target, status);
        if slot {
            target.errored = false;
        }
    }
    note_worker_generation_status_locked(target, status, !issue_active && (status.status == "running" || status.status == "idle"));
    (log_issue, issue_text)
}

/// The non-draining status of a range worker.
fn apply_range_status(target: &mut WorkerInfo, status: &IPCMessage, now: &GoTime, slot: bool) -> (bool, String) {
    target.running = status.status == "running";
    target.draining = status.status == "draining";
    target.active_range_ids = status.active_range_ids.to_vec();
    note_worker_message(target, now);
    target.failed_ranges = status.failed_range_ids.iter().map(|id| (*id, true)).collect();
    let issue_active = status.status == "error" || !target.failed_ranges.is_empty();
    let mut log_issue = false;
    let mut issue_text = String::new();
    if issue_active {
        record_worker_status_error(target, status);
        issue_text = go_trim_space(&status.error).to_string();
        if issue_text.is_empty() {
            issue_text = format!("{} port range binding(s) unavailable", target.failed_ranges.len());
            target.last_error = issue_text.clone();
        }
        log_issue = should_log_worker_issue(target, &issue_text, now);
        if slot {
            schedule_worker_retry(target, now);
        } else {
            target.errored = true;
        }
    } else {
        reset_worker_retry_state(target);
        record_worker_status_error(target, status);
    }
    note_worker_generation_status_locked(target, status, !issue_active && (status.status == "running" || status.status == "idle"));
    (log_issue, issue_text)
}

/// The non-draining status of the shared proxy.
fn apply_proxy_status(target: &mut WorkerInfo, status: &IPCMessage, now: &GoTime, slot: bool) -> (bool, String) {
    target.running = status.status == "running";
    target.draining = status.status == "draining";
    target.failed_sites = status.failed_site_ids.iter().map(|id| (*id, true)).collect();
    note_worker_message(target, now);
    let mut issue_text = go_trim_space(&status.error).to_string();
    let issue_active = status.status == "error" || !status.failed_site_ids.is_empty();
    let mut log_issue = false;
    if issue_active {
        if issue_text.is_empty() {
            issue_text = format!("{} site listener(s) unavailable", target.failed_sites.len());
        }
        target.last_error = issue_text.clone();
        log_issue = should_log_worker_issue(target, &issue_text, now);
        if slot {
            schedule_worker_retry(target, now);
        } else {
            target.errored = true;
        }
    } else {
        reset_worker_retry_state(target);
        record_worker_status_error(target, status);
    }
    note_worker_generation_status_locked(target, status, !issue_active && (status.status == "running" || status.status == "idle"));
    (log_issue, issue_text)
}

/// Go `workerConfigACKTimedOut`: a sent config was not acknowledged within
/// 15 s.
pub fn worker_config_ack_timed_out(wi: &WorkerInfo, now: &GoTime) -> bool {
    wi.conn.is_some() && wi.desired_generation > wi.applied_generation && !wi.config_sent_at.is_zero() && now.sub(&wi.config_sent_at) >= WORKER_CONFIG_ACK_TIMEOUT
}

/// Go `markWorkerConfigACKTimeout`: an unacknowledged config errors the
/// worker (once) and schedules a retry.
pub fn mark_worker_config_ack_timeout(wi: &mut WorkerInfo, now: &GoTime) -> bool {
    if !worker_config_ack_timed_out(wi, now) {
        return false;
    }
    wi.config_sent_at = GoTime::default();
    wi.last_error = format!("configuration generation {} ACK timed out", wi.desired_generation);
    schedule_worker_retry(wi, now);
    true
}

/// An in-memory connection pair with Go `net.Pipe` semantics: a write
/// returns once the other end read all of it (or the deadline passes, or
/// the pipe closes); closing either end closes both.
#[cfg(test)]
pub mod test_pipe {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::Arc;
    use std::time::Instant;

    use anyhow::{anyhow, Result};

    use super::IpcStream;
    use crate::gosync::{Condvar, Mutex};

    #[derive(Default)]
    struct Shared {
        /// Bytes towards end 0 and end 1.
        buf: [VecDeque<u8>; 2],
        closed: bool,
        deadline: [Option<Instant>; 2],
    }

    struct Pipe {
        state: Mutex<Shared>,
        cond: Condvar,
    }

    pub struct PipeEnd {
        pipe: Arc<Pipe>,
        side: usize,
    }

    /// Go `net.Pipe()`.
    pub fn pipe() -> (Arc<PipeEnd>, Arc<PipeEnd>) {
        let pipe = Arc::new(Pipe { state: Mutex::new(Shared::default()), cond: Condvar::new() });
        (Arc::new(PipeEnd { pipe: pipe.clone(), side: 0 }), Arc::new(PipeEnd { pipe, side: 1 }))
    }

    impl PipeEnd {
        /// Reads one line (without the newline); `None` at EOF.
        pub fn read_line(&self) -> Option<String> {
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                match self.read(&mut byte) {
                    Ok(1) if byte[0] == b'\n' => return Some(String::from_utf8_lossy(&line).into_owned()),
                    Ok(1) => line.push(byte[0]),
                    _ => return if line.is_empty() { None } else { Some(String::from_utf8_lossy(&line).into_owned()) },
                }
            }
        }

        /// Writes an IPC message line.
        pub fn write_message(&self, msg: &crate::model::IPCMessage) {
            let mut data = veer_gocompat::json::marshal(msg).unwrap();
            data.push(b'\n');
            let mut rest = &data[..];
            while !rest.is_empty() {
                let n = self.write(rest).expect("pipe write");
                rest = &rest[n..];
            }
        }
    }

    impl IpcStream for PipeEnd {
        fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            let mut st = self.pipe.state.lock();
            loop {
                if !st.buf[self.side].is_empty() {
                    let n = buf.len().min(st.buf[self.side].len());
                    for b in buf.iter_mut().take(n) {
                        *b = st.buf[self.side].pop_front().expect("len checked");
                    }
                    self.pipe.cond.notify_all();
                    return Ok(n);
                }
                if st.closed {
                    return Ok(0);
                }
                st = self.pipe.cond.wait(st);
            }
        }

        fn write(&self, buf: &[u8]) -> io::Result<usize> {
            let other = 1 - self.side;
            let mut st = self.pipe.state.lock();
            if st.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "io: read/write on closed pipe"));
            }
            st.buf[other].extend(buf.iter().copied());
            self.pipe.cond.notify_all();
            loop {
                if st.buf[other].is_empty() {
                    return Ok(buf.len());
                }
                if st.closed {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "io: read/write on closed pipe"));
                }
                match st.deadline[self.side] {
                    Some(deadline) => {
                        let (next, timed_out) = self.pipe.cond.wait_until(st, deadline);
                        st = next;
                        if timed_out && !st.buf[other].is_empty() {
                            let unread = st.buf[other].len().min(buf.len());
                            // Take back what the reader did not get.
                            let keep = st.buf[other].len() - unread;
                            st.buf[other].truncate(keep);
                            return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
                        }
                    }
                    None => st = self.pipe.cond.wait(st),
                }
            }
        }

        fn set_write_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
            self.pipe.state.lock().deadline[self.side] = deadline;
            self.pipe.cond.notify_all();
            Ok(())
        }

        fn shutdown(&self) {
            self.pipe.state.lock().closed = true;
            self.pipe.cond.notify_all();
        }

        fn validate_peer_process(&self, _expected_pid: i64) -> Result<()> {
            Err(anyhow!("unexpected connection type"))
        }
    }
}

#[cfg(test)]
mod tests;
