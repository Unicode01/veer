//! Port of internal/app/plugin_control_exec{,_linux,_other,_windows}.go:
//! `process.exec`, one command run to completion in the trusted host (not
//! the plugin sandbox). argv is passed as it is (no shell), stdin is the
//! request's text, the environment is a fixed minimal one, the working
//! directory is the command's volume root, and stdout and stderr share a
//! 64 KiB budget. On Linux the command leads its own process group, which
//! is killed on timeout, stop or truncation, and once more after the
//! command exits so nothing it left behind survives.
//!
//! With `work_dir` (control.exec.work_dir.v1) the command runs instead in
//! a new private directory holding the request's files, which `{work_dir}`
//! in argv names and which is removed with everything in it when the
//! command ends.
//!
//! Go's os/exec `WaitDelay` (100 ms) is kept: output pipes still held by a
//! leftover child after the command exits (or after it was cancelled) are
//! abandoned after that delay, which counts as truncated output when the
//! command otherwise succeeded.

use std::io::{Read, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::{self, Decoder, GoSlice, GoValue};

use crate::model::{Config, PluginFileInfo, PluginProcessFile};
use crate::plugin_control_process::{materialize_plugin_process_files, platform, validate_plugin_work_dir_files, PLUGIN_PROCESS_WORK_DIR_PLACEHOLDER};
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost};

pub const PLUGIN_EXEC_DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
pub const PLUGIN_EXEC_MAX_TIMEOUT: Duration = Duration::from_secs(15);
pub const PLUGIN_EXEC_MAX_INPUT_BYTES: usize = 64 << 10;
pub const PLUGIN_EXEC_MAX_OUTPUT_BYTES: usize = 64 << 10;
/// Go's `command.WaitDelay`.
const PLUGIN_EXEC_WAIT_DELAY: Duration = Duration::from_millis(100);

veer_gocompat::go_json_struct! {
    /// Go `pluginExecRequest`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginExecRequest ["app.pluginExecRequest"] {
        pub command: String => "command",
        pub args: GoSlice<String> => "args",
        pub stdin: String => "stdin",
        pub timeout_ms: i64 => "timeout_ms" as "int64",
        /// Run in a new private directory that is removed when the command
        /// ends (control.exec.work_dir.v1); `{work_dir}` in args names it.
        /// Left out of the JSON when false.
        pub work_dir: bool => "work_dir" [omitempty],
        /// Files of the plugin's file areas copied into that directory
        /// first, as for process.start.
        pub files: GoSlice<PluginProcessFile> => "files" [omitempty],
    }
}

/// The private directory of one `process.exec` with `work_dir`: new for
/// the call (0700; on Linux under the managed-process root, so a daemon
/// killed mid-call leaves nothing for long), holding the request's files,
/// and removed with everything in it when dropped. Symbolic links the
/// command made there are removed, not followed.
pub struct PluginExecWorkDir {
    path: String,
}

impl PluginExecWorkDir {
    pub fn create(files: &[PluginProcessFile], open: &dyn Fn(&str) -> Result<(PluginFileInfo, std::fs::File)>) -> Result<PluginExecWorkDir> {
        let path = platform::new_plugin_managed_process_directory().map_err(|err| anyhow!("create private work directory: {err:#}"))?;
        let dir = PluginExecWorkDir { path };
        materialize_plugin_process_files(&dir.path, files, open)?;
        Ok(dir)
    }

    pub fn path(&self) -> &str {
        &self.path
    }
}

impl Drop for PluginExecWorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Go `pluginExecResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginExecResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i64,
    pub timed_out: bool,
    pub cancelled: bool,
    pub truncated: bool,
}

impl PluginControlHost {
    /// Go `processExec`.
    pub fn process_exec(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "process.exec";
        self.require_permission("exec")?;
        let cfg = self.cfg();
        if !cfg.as_deref().map(Config::plugin_exec_enabled).unwrap_or_else(|| Config::default().plugin_exec_enabled()) {
            throwf!("{API} is disabled while remote plugin installation is enabled");
        }
        let obj = self.required_object_arg(call, 0, "request")?;
        let data = match json::marshal(&obj.export()) {
            Ok(data) if data.len() <= PLUGIN_EXEC_MAX_INPUT_BYTES => data,
            _ => throwf!("{API} request must be JSON and at most {PLUGIN_EXEC_MAX_INPUT_BYTES} bytes"),
        };
        let mut request = PluginExecRequest::default();
        let mut decoder = Decoder::new(&data[..]);
        decoder.disallow_unknown_fields();
        if let Err(err) = decoder.decode(&mut request) {
            throwf!("{API}: invalid request: {err}");
        }
        let timeout = match validate_plugin_exec_request(&request) {
            Ok(timeout) => timeout,
            Err(err) => throwf!("{API}: {err:#}"),
        };
        self.bounded_transport_timeout(timeout, API)?;
        // Arguments, stdin and output may hold credentials: only metadata
        // is audited.
        let audit = |outcome: &str, result: &PluginExecResult| {
            let mut details = vec![
                ("command", GoValue::String(request.command.clone())),
                ("exit_code", GoValue::Int(result.exit_code)),
                ("timed_out", GoValue::Bool(result.timed_out)),
                ("cancelled", GoValue::Bool(result.cancelled)),
                ("truncated", GoValue::Bool(result.truncated)),
            ];
            if request.work_dir {
                details.push(("files", GoValue::Int(request.files.len() as i64)));
            }
            pending::record_plugin_audit(self.db().as_ref(), self.plugin().id(), API, "control", outcome, details.into_iter().map(|(key, value)| (key.to_string(), value)).collect());
        };
        // The files are in place before the command's time starts.
        let work = if request.work_dir {
            match PluginExecWorkDir::create(&request.files, &|file| self.plugin_file_open(file)) {
                Ok(dir) => Some(dir),
                Err(err) => {
                    audit("error", &PluginExecResult { exit_code: -1, ..Default::default() });
                    throwf!("{API}: {err:#}");
                }
            }
        } else {
            None
        };
        let timeout = self.bounded_transport_timeout(timeout, API)?;
        let stop = self.execution_stop.clone();
        let stopped = move || stop.as_ref().and_then(|vm| vm.upgrade()).is_some_and(|vm| vm.stopped());
        let (result, err) = run_plugin_exec_in(&request, work.as_ref().map(PluginExecWorkDir::path), timeout, &stopped);
        drop(work);
        let outcome = if err.is_some() || result.exit_code != 0 || result.timed_out || result.cancelled || result.truncated { "error" } else { "success" };
        audit(outcome, &result);
        if let Some(err) = err {
            throwf!("{API}: {err:#}");
        }
        Ok(hv::to_value(GoValue::Object(
            [
                ("stdout", GoValue::String(result.stdout)),
                ("stderr", GoValue::String(result.stderr)),
                ("exit_code", GoValue::Int(result.exit_code)),
                ("timed_out", GoValue::Bool(result.timed_out)),
                ("cancelled", GoValue::Bool(result.cancelled)),
                ("truncated", GoValue::Bool(result.truncated)),
            ]
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
        )))
    }
}

/// Go `validatePluginExecRequest`: the timeout the request asks for.
pub fn validate_plugin_exec_request(request: &PluginExecRequest) -> Result<Duration> {
    if !crate::plugin_control_runtime::pending::filepath_is_abs(&request.command) || request.command.contains('\0') {
        return Err(anyhow!("command must be an absolute executable path without NUL bytes"));
    }
    if request.args.len() > 128 {
        return Err(anyhow!("args exceeds 128 arguments"));
    }
    let mut size = request.command.len() + request.stdin.len();
    for arg in request.args.iter() {
        if arg.contains('\0') {
            return Err(anyhow!("args must not contain NUL bytes"));
        }
        size += arg.len();
    }
    for file in request.files.iter() {
        size += file.name.len() + file.file.len();
    }
    if size > PLUGIN_EXEC_MAX_INPUT_BYTES {
        return Err(anyhow!("input exceeds {PLUGIN_EXEC_MAX_INPUT_BYTES} bytes"));
    }
    if !request.work_dir && request.args.iter().any(|arg| arg.contains(PLUGIN_PROCESS_WORK_DIR_PLACEHOLDER)) {
        return Err(anyhow!("{{work_dir}} requires work_dir"));
    }
    validate_plugin_work_dir_files(request.work_dir, &request.files)?;
    if request.timeout_ms == 0 {
        return Ok(PLUGIN_EXEC_DEFAULT_TIMEOUT);
    }
    let max = PLUGIN_EXEC_MAX_TIMEOUT.as_millis() as i64;
    if request.timeout_ms < 1 || request.timeout_ms > max {
        return Err(anyhow!("timeout_ms must be between 1 and {max}"));
    }
    Ok(Duration::from_millis(request.timeout_ms as u64))
}

/// Go `pluginExecEnvironment`.
pub fn plugin_exec_environment() -> Vec<(String, String)> {
    #[cfg(windows)]
    {
        let mut environment = vec![("LANG".to_string(), "C".to_string()), ("LC_ALL".to_string(), "C".to_string())];
        if let Some(root) = std::env::var_os("SystemRoot").map(|root| root.to_string_lossy().into_owned()).filter(|root| !root.is_empty()) {
            environment.push(("SystemRoot".to_string(), root.clone()));
            environment.push(("PATH".to_string(), format!("{root}\\System32")));
        }
        environment
    }
    #[cfg(not(windows))]
    {
        vec![
            ("PATH".to_string(), "/usr/sbin:/usr/bin:/sbin:/bin".to_string()),
            ("LANG".to_string(), "C".to_string()),
            ("LC_ALL".to_string(), "C".to_string()),
        ]
    }
}

/// Go `filepath.VolumeName(command) + string(filepath.Separator)`.
fn plugin_exec_directory(command: &str) -> String {
    #[cfg(windows)]
    {
        let bytes = command.as_bytes();
        if bytes.len() >= 2 && bytes[1] == b':' {
            return format!("{}\\", &command[..2]);
        }
        "\\".to_string()
    }
    #[cfg(not(windows))]
    {
        let _ = command;
        "/".to_string()
    }
}

/// Go `pluginExecOutput` with the two `pluginExecWriter` buffers.
#[derive(Default)]
struct ExecOutput {
    remaining: usize,
    truncated: bool,
    abandoned: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Go `pluginExecWriter.Write`, as a pipe reader thread: keeps what fits
/// in the shared budget and cancels the command on the first byte that
/// does not.
fn spawn_exec_reader(mut pipe: impl Read + Send + 'static, output: Arc<Mutex<ExecOutput>>, cancel: Arc<AtomicBool>, stderr: bool) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buf = [0u8; 32 << 10];
        loop {
            let n = match pipe.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            let mut out = output.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if out.abandoned {
                continue;
            }
            let kept = n.min(out.remaining);
            if stderr {
                out.stderr.extend_from_slice(&buf[..kept]);
            } else {
                out.stdout.extend_from_slice(&buf[..kept]);
            }
            out.remaining -= kept;
            if kept < n {
                out.truncated = true;
                cancel.store(true, Ordering::SeqCst);
            }
        }
    })
}

/// Why Go's context ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ContextEnd {
    DeadlineExceeded,
    Canceled,
}

/// Go `configurePluginExecCommand`: the command leads a new process group
/// (Linux) or gets no console window (Windows).
fn configure_plugin_exec_command(command: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
}

/// Go's `command.Cancel` (Linux: SIGKILL to the process group; elsewhere
/// the process). Ok(false) is Go's `os.ErrProcessDone`.
fn cancel_plugin_exec_command(child: &mut std::process::Child) -> std::io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) else { return Ok(false) };
        match rustix::process::kill_process_group(pid, rustix::process::Signal::KILL) {
            Ok(()) => Ok(true),
            Err(rustix::io::Errno::SRCH) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        match child.kill() {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => Ok(false),
            Err(err) => Err(err),
        }
    }
}

/// Go's cleanup of `configurePluginExecCommand` on Linux: once the command
/// is reaped its PID is only reused after its group is gone, so a free PID
/// means the group may still hold leftovers to kill.
fn cleanup_plugin_exec_command(pid: u32) {
    #[cfg(target_os = "linux")]
    {
        let Some(pid) = rustix::process::Pid::from_raw(pid as i32) else { return };
        let in_use = match rustix::process::test_kill_process(pid) {
            Ok(()) => true,
            Err(err) => err == rustix::io::Errno::PERM,
        };
        if !in_use {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = pid;
}

/// Go `ProcessState.ExitCode()`: -1 for a signalled process.
fn exit_code(status: &ExitStatus) -> i64 {
    status.code().map(i64::from).unwrap_or(-1)
}

/// Go `runPluginExec`: the result and, for a command that did not start,
/// the error (`execute command: ...`). `stopped` is Go's `executionStop`
/// channel.
pub fn run_plugin_exec(request: &PluginExecRequest, timeout: Duration, stopped: &dyn Fn() -> bool) -> (PluginExecResult, Option<anyhow::Error>) {
    run_plugin_exec_in(request, None, timeout, stopped)
}

/// `run_plugin_exec` in `work_dir` (the current directory and `{work_dir}`
/// of argv) when given.
pub fn run_plugin_exec_in(request: &PluginExecRequest, work_dir: Option<&str>, timeout: Duration, stopped: &dyn Fn() -> bool) -> (PluginExecResult, Option<anyhow::Error>) {
    let deadline = Instant::now() + timeout;
    if stopped() {
        return (PluginExecResult::default(), Some(anyhow!("plugin execution stopped")));
    }
    let args = request.args.iter().map(|arg| match work_dir {
        Some(dir) => arg.replace(PLUGIN_PROCESS_WORK_DIR_PLACEHOLDER, dir),
        None => arg.clone(),
    });
    let mut command = Command::new(&request.command);
    command
        .args(args)
        .env_clear()
        .envs(plugin_exec_environment())
        .current_dir(work_dir.map(str::to_string).unwrap_or_else(|| plugin_exec_directory(&request.command)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_plugin_exec_command(&mut command);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            let result = PluginExecResult { exit_code: -1, ..Default::default() };
            let text = if cfg!(unix) { veer_gocompat::os::path_error("fork/exec", &request.command, &err) } else { format!("exec: {err}") };
            return (result, Some(anyhow!("execute command: {text}")));
        }
    };
    let pid = child.id();
    let output = Arc::new(Mutex::new(ExecOutput { remaining: PLUGIN_EXEC_MAX_OUTPUT_BYTES, ..Default::default() }));
    let cancel = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        readers.push(spawn_exec_reader(stdout, output.clone(), cancel.clone(), false));
    }
    if let Some(stderr) = child.stderr.take() {
        readers.push(spawn_exec_reader(stderr, output.clone(), cancel.clone(), true));
    }
    if let Some(mut stdin) = child.stdin.take() {
        let input = request.stdin.clone().into_bytes();
        // Go ignores EPIPE from a command that does not read its input.
        std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
    }

    let mut context_end: Option<ContextEnd> = None;
    let mut cancel_injected = false;
    let mut wait_delay_start: Option<Instant> = None;
    let mut killed_after_delay = false;
    let mut backoff = Duration::from_millis(1);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(_) => break child.wait().unwrap_or_else(|_| std::process::ExitStatus::default()),
        }
        if context_end.is_none() {
            if cancel.load(Ordering::SeqCst) || stopped() {
                context_end = Some(ContextEnd::Canceled);
            } else if Instant::now() >= deadline {
                context_end = Some(ContextEnd::DeadlineExceeded);
            }
            if context_end.is_some() {
                // Go's watchCtx: Cancel, then the WaitDelay timer.
                cancel_injected = matches!(cancel_plugin_exec_command(&mut child), Ok(true));
                wait_delay_start = Some(Instant::now());
            }
        } else if !killed_after_delay && wait_delay_start.is_some_and(|start| start.elapsed() >= PLUGIN_EXEC_WAIT_DELAY) {
            let _ = child.kill();
            killed_after_delay = true;
        }
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_millis(10));
    };
    // Go's awaitGoroutines: the copiers get until WaitDelay after the
    // context ended or the exit was seen, then the pipes are abandoned.
    let pipes_deadline = wait_delay_start.unwrap_or_else(Instant::now) + PLUGIN_EXEC_WAIT_DELAY;
    let mut pipes_timed_out = false;
    while readers.iter().any(|reader| !reader.is_finished()) {
        if Instant::now() >= pipes_deadline {
            pipes_timed_out = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    cleanup_plugin_exec_command(pid);
    let (stdout, stderr, truncated) = {
        let mut out = output.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        out.abandoned = true;
        (std::mem::take(&mut out.stdout), std::mem::take(&mut out.stderr), out.truncated)
    };
    // Go: ErrWaitDelay only for a command that otherwise succeeded (no
    // exit error, no error from the context watcher).
    let err_wait_delay = pipes_timed_out && status.success() && !cancel_injected;
    let result = PluginExecResult {
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        exit_code: exit_code(&status),
        timed_out: context_end == Some(ContextEnd::DeadlineExceeded),
        truncated: truncated || err_wait_delay,
        cancelled: context_end == Some(ContextEnd::Canceled) && !truncated,
    };
    (result, None)
}

/// Items of other groups' Go files the host methods call.
pub mod pending {
    /// api_plugin_audit.go `recordPluginAudit`.
    pub use crate::api::plugin_audit::{record_plugin_audit, PLUGIN_AUDIT_MAX_DETAILS_SIZE};
}

#[cfg(test)]
mod tests;
