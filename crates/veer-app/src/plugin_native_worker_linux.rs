//! Port of internal/app/plugin_native_worker_linux.go: starting a worker
//! process with its control socket as fd 3, the per-instance socket pairs,
//! passing a socket with SCM_RIGHTS on a LOAD frame, and the memory file
//! the embedded worker runs from.
//!
//! Go deviation: Go set `Pdeathsig: SIGKILL` before exec. Without unsafe
//! code here (no `pre_exec` of our own) the worker's own
//! `PR_SET_PDEATHSIG(SIGKILL)`, its first action (sdk/native/worker
//! worker.rs), covers it; only the instant between exec and that call
//! differs. RIIR-NEEDS(veer-sys): a spawn helper with Go's ExtraFiles and
//! Pdeathsig would close it.
//!
//! The parent death signal follows the thread that forked the worker, so
//! every worker is spawned on one launcher thread that never exits
//! ([`spawn_on_launcher_thread`]).

use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, Result};
use command_fds::{CommandFdExt, FdMapping};

use crate::gosync::Mutex;
use crate::model::Config;
use crate::plugin_native_protocol::PluginNativeConn;

/// Go `pluginNativeWorkerArgv0`: the embedded worker runs from
/// /proc/self/fd/N, which would make its command line the bare
/// descriptor number.
pub const PLUGIN_NATIVE_WORKER_ARGV0: &str = "veer-plugin-worker";

/// The memory file descriptor the embedded worker runs from.
pub type PluginNativeMemfd = OwnedFd;

/// The worker's end of an instance socket, passed with a LOAD frame.
pub type PluginNativeFile = OwnedFd;

/// A unix stream socket of the worker protocol.
pub struct PluginNativeSocket {
    stream: UnixStream,
}

impl PluginNativeSocket {
    pub(crate) fn new(stream: UnixStream) -> PluginNativeSocket {
        PluginNativeSocket { stream }
    }
}

impl PluginNativeConn for PluginNativeSocket {
    fn read(&self, buf: &mut [u8], deadline: Option<Instant>) -> io::Result<usize> {
        loop {
            let timeout = match deadline {
                Some(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
                    }
                    Some(deadline - now)
                }
                None => None,
            };
            self.stream.set_read_timeout(timeout)?;
            match (&self.stream).read(buf) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"))
                }
                other => return other,
            }
        }
    }

    fn write_all(&self, data: &[u8]) -> io::Result<()> {
        io::Write::write_all(&mut &self.stream, data)
    }

    fn write_all_with_fd(&self, data: &[u8], fd: std::os::fd::BorrowedFd<'_>) -> io::Result<()> {
        send_plugin_native_frame_with_fd(self, data, fd)
    }

    fn close(&self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

/// The worker process: its PID and a pidfd for signals, so a kill after it
/// was reaped can never reach a recycled PID.
pub struct PluginNativeProcess {
    pub pid: i64,
    pidfd: Option<OwnedFd>,
    /// Set from the start for a worker inside this process, so that nothing
    /// ever signals it.
    reaped: Mutex<bool>,
}

impl PluginNativeProcess {
    /// Go `Process.Kill` (ignored once the process is gone).
    pub fn kill(&self) {
        let reaped = self.reaped.lock();
        if *reaped {
            return;
        }
        match &self.pidfd {
            Some(pidfd) => {
                let _ = rustix::process::pidfd_send_signal(pidfd, rustix::process::Signal::KILL);
            }
            None => {
                if let Some(pid) = rustix::process::Pid::from_raw(self.pid as i32) {
                    let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
                }
            }
        }
    }

    /// Marks the process reaped (after `wait` returned).
    pub fn set_reaped(&self) {
        *self.reaped.lock() = true;
    }
}

/// Runs until the worker ends and says what was wrong with the end, if
/// anything was.
pub type PluginNativeWorkerRun = Box<dyn FnOnce() -> Option<String> + Send>;

/// What [`spawn_plugin_native_worker`] started.
pub struct SpawnedPluginNativeWorker {
    pub process: Arc<PluginNativeProcess>,
    pub run: PluginNativeWorkerRun,
    pub conn: Arc<PluginNativeSocket>,
    pub stderr: Option<ChildStderr>,
}

/// Go `spawnPluginNativeWorker`: the worker for `group` with one end of a
/// unix socket pair as fd 3, in a process group of its own. Its command
/// line is "veer-plugin-worker <group>"; the worker ignores the arguments.
pub fn spawn_plugin_native_worker(executable: &str, group: &str, _cfg: Option<&Config>) -> Result<SpawnedPluginNativeWorker> {
    let (parent, child_end) = UnixStream::pair().map_err(|err| anyhow!("create plugin worker socket: {}", veer_gocompat::os::io_text(&err)))?;
    let child_fd: OwnedFd = child_end.into();
    let mut command = Command::new(executable);
    command
        .arg0(PLUGIN_NATIVE_WORKER_ARGV0)
        .arg(group)
        .env_clear()
        .envs(plugin_native_worker_environment())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0);
    command
        .fd_mappings(vec![FdMapping { parent_fd: child_fd, child_fd: 3 }])
        .map_err(|err| anyhow!("start plugin worker {executable}: {err}"))?;
    // The command keeps the child's end until it is dropped, which the
    // launcher does right after the spawn.
    let mut child = spawn_on_launcher_thread(command)
        .map_err(|err| anyhow!("start plugin worker {executable}: fork/exec {executable}: {}", veer_gocompat::os::io_text(&err)))?;
    let pid = child.id() as i64;
    let pidfd = rustix::process::Pid::from_raw(pid as i32).and_then(|pid| rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok());
    let stderr = child.stderr.take();
    Ok(SpawnedPluginNativeWorker {
        process: Arc::new(PluginNativeProcess { pid, pidfd, reaped: Mutex::new(false) }),
        run: Box::new(move || match child.wait() {
            Ok(status) if status.success() => None,
            Ok(status) => Some(veer_sys::cmdexec::exit_status_text(&status)),
            Err(err) => Some(veer_gocompat::os::io_text(&err)),
        }),
        conn: Arc::new(PluginNativeSocket::new(parent)),
        stderr,
    })
}

/// A worker of the plugins linked into this binary: `run` serves them, on
/// the thread that calls it, and returns once the control socket closes.
/// There is no process to kill; closing the socket is all there is.
pub fn serve_linked_plugins() -> Result<SpawnedPluginNativeWorker> {
    let (parent, end) = UnixStream::pair().map_err(|err| anyhow!("create plugin worker socket: {}", veer_gocompat::os::io_text(&err)))?;
    Ok(SpawnedPluginNativeWorker {
        process: Arc::new(PluginNativeProcess { pid: std::process::id() as i64, pidfd: None, reaped: Mutex::new(true) }),
        run: Box::new(move || match veer_builtin_plugins::serve(end) {
            0 => None,
            status => Some(format!("status {status}")),
        }),
        conn: Arc::new(PluginNativeSocket::new(parent)),
        stderr: None,
    })
}

/// One spawn request for the launcher thread: the command and where its
/// result goes.
type LaunchJob = (Command, std::sync::mpsc::SyncSender<io::Result<Child>>);

/// Spawns `command` on a thread that lives as long as the process. The
/// worker arms PR_SET_PDEATHSIG(SIGKILL), and the kernel delivers it when
/// the *thread* that forked the worker ends, not the process (prctl(2)).
/// Spawned on the caller's thread (a plugin's VM thread, which ends when
/// the plugin stops or is upgraded; a blocking pool thread), the shared
/// worker and every plugin in it would be killed with that thread. Go's
/// runtime keeps its threads, so Go never hit this. If the launcher
/// cannot start, the caller's thread spawns.
fn spawn_on_launcher_thread(command: Command) -> io::Result<Child> {
    static LAUNCHER: std::sync::OnceLock<Option<std::sync::mpsc::Sender<LaunchJob>>> = std::sync::OnceLock::new();
    let launcher = LAUNCHER.get_or_init(|| {
        let (jobs, queue) = std::sync::mpsc::channel::<LaunchJob>();
        std::thread::Builder::new()
            .name("veer-worker-launch".to_string())
            .spawn(move || {
                for (mut command, reply) in queue {
                    let result = command.spawn();
                    drop(command);
                    let _ = reply.send(result);
                }
            })
            .ok()
            .map(|_| jobs)
    });
    let Some(jobs) = launcher else {
        let mut command = command;
        return command.spawn();
    };
    let (reply, result) = std::sync::mpsc::sync_channel(1);
    jobs.send((command, reply)).map_err(|_| io::Error::other("plugin worker launcher thread is gone"))?;
    result.recv().map_err(|_| io::Error::other("plugin worker launcher thread is gone"))?
}

/// Go `pluginNativeWorkerEnvironment`: the control descriptor and the
/// daemon's locale, zone and PATH, nothing else.
pub fn plugin_native_worker_environment() -> Vec<(String, String)> {
    let mut values = vec![("VEER_PLUGIN_WORKER_FD".to_string(), "3".to_string())];
    for name in ["LANG", "LC_ALL", "TZ", "PATH"] {
        if let Ok(value) = std::env::var(name) {
            if !value.is_empty() {
                values.push((name.to_string(), value));
            }
        }
    }
    values
}

/// Go `pluginNativeSocketPair`: the host end of a new instance socket and
/// the end to pass to the worker.
pub fn plugin_native_socket_pair() -> Result<(Arc<dyn PluginNativeConn>, PluginNativeFile)> {
    let (parent, child) = UnixStream::pair().map_err(|err| anyhow!("create plugin instance socket: {}", veer_gocompat::os::io_text(&err)))?;
    Ok((Arc::new(PluginNativeSocket::new(parent)), child.into()))
}

/// Go `sendPluginNativeFrameWithFile`: one frame with `file` attached as
/// SCM_RIGHTS ancillary data on its first byte.
pub fn send_plugin_native_frame_with_file(conn: &PluginNativeSocket, data: &[u8], file: &PluginNativeFile) -> io::Result<()> {
    send_plugin_native_frame_with_fd(conn, data, file.as_fd())
}

/// One frame with `fd` attached as SCM_RIGHTS ancillary data on its first
/// byte.
fn send_plugin_native_frame_with_fd(conn: &PluginNativeSocket, data: &[u8], fd: std::os::fd::BorrowedFd<'_>) -> io::Result<()> {
    use rustix::net::{sendmsg, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    let fds = [fd];
    let mut space = [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::Error::other("plugin worker control message does not fit"));
    }
    let written = loop {
        match sendmsg(conn.stream.as_fd(), &[io::IoSlice::new(data)], &mut control, SendFlags::NOSIGNAL) {
            Ok(written) => break written,
            Err(rustix::io::Errno::INTR) => continue,
            Err(err) => return Err(err.into()),
        }
    };
    if written < data.len() {
        conn.write_all(&data[written..])?;
    }
    Ok(())
}

/// Go `pluginNativeMemfdExecutable`: `data` in a sealed anonymous memory
/// file, duplicated above the low descriptor numbers, and the path that
/// executes it.
pub fn plugin_native_memfd_executable(data: &[u8]) -> Result<(String, PluginNativeMemfd)> {
    use rustix::fs::{MemfdFlags, SealFlags};
    if let Ok(value) = std::fs::read("/proc/sys/vm/memfd_noexec") {
        if value.first() == Some(&b'2') {
            return Err(anyhow!("executable memory files are disabled"));
        }
    }
    let fd = rustix::fs::memfd_create("veer-plugin-worker", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING).map_err(|err| anyhow!("{}", io::Error::from(err)))?;
    let mut file = std::fs::File::from(fd);
    io::Write::write_all(&mut file, data)?;
    let _ = rustix::fs::fcntl_add_seals(&file, SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL);
    let high = rustix::io::fcntl_dupfd_cloexec(&file, 64).map_err(|err| anyhow!("{}", io::Error::from(err)))?;
    drop(file);
    let path = format!("/proc/self/fd/{}", high.as_raw_fd());
    if !plugin_native_path_executable(&path) {
        return Err(anyhow!("memory file is not executable"));
    }
    Ok((path, high))
}

/// Go `pluginNativePathExecutable`: access(2) with X_OK, which honours
/// noexec mounts.
pub fn plugin_native_path_executable(path: &str) -> bool {
    rustix::fs::access(path, rustix::fs::Access::EXEC_OK).is_ok()
}

impl PluginNativeProcess {
    /// The process ID (Go `Process.Pid`).
    pub fn pid(&self) -> i64 {
        self.pid
    }
}
