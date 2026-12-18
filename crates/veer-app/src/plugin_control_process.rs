//! Port of internal/app/plugin_control_process{,_linux,_other}.go: managed
//! processes (`process.start/status/list/stop/restart/logs`), owned by a
//! plugin control generation rather than an action's deadline. Each runs
//! under a keeper (plugin_process_keeper) in its own cgroup with a private
//! directory for its configuration (`{config}` in the arguments, or
//! `{config.json}` for a program that takes the format from the file
//! name, such as Xray: the file is then config.json), a fixed
//! environment and no shell; a supervisor thread restarts it on failure
//! within a budget that a run of 10 minutes refills, with backoff 1 s .. 16 s.
//! A hot restart hands running processes to the successor
//! (plugin_process_handoff_linux), which keeps them for the first
//! generation that starts the same specification.
//!
//! Go's `select` over channels becomes one state and condition variable
//! per process; the owner's stop (the VM's stop channel in Go) is polled.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::{self, Decoder, GoValue};

use crate::config::normalize_plugins_dir;
use crate::gosync::{Condvar, Mutex};
use crate::model::Config;
use crate::plugin_blob_store::pending::{ensure_plugin_package_directory, remove_plugin_package_managed_path, PLUGIN_PACKAGE_STATE_SUFFIX};
use crate::plugin_control_runtime::pending::{filepath_abs, filepath_eval_symlinks, filepath_join};
pub use crate::model::{PluginProcessFile, PluginProcessRequest, PluginProcessStatus};
use crate::plugin_control_exec::pending::record_plugin_audit;
use crate::plugin_control_exec::{validate_plugin_exec_request, PluginExecRequest, PLUGIN_EXEC_MAX_OUTPUT_BYTES};
use crate::plugin_control_runtime::{throwf, HostResult, Latch, PluginControlHost};
use crate::plugin_process_binaries::PluginBinaryStore;
use crate::plugin_process_keeper::PluginKeeperRun;

#[cfg(target_os = "linux")]
pub use crate::plugin_control_process_linux as platform;
#[cfg(not(target_os = "linux"))]
pub use crate::plugin_control_process_other as platform;

pub const PLUGIN_PROCESS_CONFIG_LIMIT: usize = 1 << 20;

/// The argument placeholders of the configuration file and its names.
pub const PLUGIN_PROCESS_CONFIG_PLACEHOLDER: &str = "{config}";
pub const PLUGIN_PROCESS_CONFIG_JSON_PLACEHOLDER: &str = "{config.json}";
/// The argument placeholder of the persistent work directory.
pub const PLUGIN_PROCESS_WORK_DIR_PLACEHOLDER: &str = "{work_dir}";
/// Persistent work directories: `<plugins_dir>.veer-state/processes/<plugin>/<id>`.
pub const PLUGIN_PROCESS_WORK_DIRECTORY_NAME: &str = "processes";
/// The most a plugin's work directories may hold together when one of its
/// processes starts or restarts (checked then, not while it runs).
pub const PLUGIN_PROCESS_WORK_DIR_PLUGIN_BYTES: u64 = 1 << 30;

/// The name of a process's configuration file in its private directory:
/// config.json when the arguments name it so (control.process.config_json.v1),
/// else config.
pub fn plugin_process_config_name<'a>(args: impl IntoIterator<Item = &'a String>) -> &'static str {
    if args.into_iter().any(|arg| arg.contains(PLUGIN_PROCESS_CONFIG_JSON_PLACEHOLDER)) {
        "config.json"
    } else {
        "config"
    }
}

/// The arguments with the configuration placeholders replaced by the
/// file's path, and `{work_dir}` by the persistent work directory.
pub fn plugin_process_config_args<'a>(args: impl IntoIterator<Item = &'a String>, dir: &str, work_dir: Option<&str>) -> Vec<String> {
    args.into_iter()
        .map(|arg| {
            let arg = arg.replace(PLUGIN_PROCESS_CONFIG_JSON_PLACEHOLDER, &format!("{dir}/config.json")).replace(PLUGIN_PROCESS_CONFIG_PLACEHOLDER, &format!("{dir}/config"));
            match work_dir {
                Some(work_dir) => arg.replace(PLUGIN_PROCESS_WORK_DIR_PLACEHOLDER, work_dir),
                None => arg,
            }
        })
        .collect()
}

/// `<plugins_dir>.veer-state`, which holds the persistent work directories
/// under `processes/`; plugins_dir must not be a symbolic link.
pub fn plugin_process_state_root(cfg: Option<&Config>) -> Result<String> {
    let dir = normalize_plugins_dir(cfg.map(|cfg| cfg.plugins_dir.as_str()).unwrap_or(""));
    let abs = filepath_abs(&dir)?;
    if !filepath_eval_symlinks(&abs).is_ok_and(|real| real == abs) {
        return Err(anyhow!("process work directories require plugins_dir without symbolic links"));
    }
    Ok(format!("{abs}{PLUGIN_PACKAGE_STATE_SUFFIX}"))
}

/// `<state_root>/processes/<plugin>/<id>`.
pub fn plugin_process_work_dir(state_root: &str, plugin: &str, id: &str) -> String {
    filepath_join(&filepath_join(&filepath_join(state_root, PLUGIN_PROCESS_WORK_DIRECTORY_NAME), plugin), id)
}

/// The work directory of process `id` of `plugin`, created (0700, each
/// level a real directory) when missing, after checking that the plugin's
/// work directories hold at most [`PLUGIN_PROCESS_WORK_DIR_PLUGIN_BYTES`].
pub fn prepare_plugin_process_work_dir(state_root: &str, plugin: &str, id: &str) -> Result<String> {
    if !crate::plugin_runtime::plugin_id_matches(plugin) || !plugin_process_id_matches(id) {
        return Err(anyhow!("invalid process work directory owner"));
    }
    let root = filepath_join(state_root, PLUGIN_PROCESS_WORK_DIRECTORY_NAME);
    let plugin_dir = filepath_join(&root, plugin);
    let dir = filepath_join(&plugin_dir, id);
    for path in [state_root, &root, &plugin_dir, &dir] {
        ensure_plugin_package_directory(path, 0o700).map_err(|err| anyhow!("prepare process work directory: {err:#}"))?;
    }
    let used = plugin_process_work_dir_bytes(&plugin_dir)?;
    if used > PLUGIN_PROCESS_WORK_DIR_PLUGIN_BYTES {
        return Err(anyhow!(
            "the work directories of the plugin hold {} MiB, more than {} MiB; clear them with process.clearWorkDir",
            used.div_ceil(1 << 20),
            PLUGIN_PROCESS_WORK_DIR_PLUGIN_BYTES >> 20
        ));
    }
    Ok(dir)
}

/// The bytes of the regular files under `dir`, symbolic links not followed;
/// a missing directory holds none.
pub fn plugin_process_work_dir_bytes(dir: &str) -> Result<u64> {
    let mut total = 0u64;
    let mut pending = vec![std::path::PathBuf::from(dir)];
    while let Some(path) = pending.pop() {
        let entries = match std::fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(anyhow!("{}", veer_gocompat::os::path_error("open", &path.to_string_lossy(), &err))),
        };
        for entry in entries {
            let entry = entry.map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("readdirent", &path.to_string_lossy(), &err)))?;
            let Ok(info) = entry.metadata() else { continue };
            if info.is_dir() {
                pending.push(entry.path());
            } else if info.is_file() {
                total = total.saturating_add(info.len());
            }
        }
    }
    Ok(total)
}

/// A plugin's persistent work directories removed (an uninstall that
/// purges its data); none is not an error.
pub fn purge_plugin_process_work_dirs(state_root: &str, plugin_id: &str) -> Result<()> {
    if !crate::plugin_runtime::plugin_id_matches(plugin_id) {
        return Err(anyhow!("plugin id is invalid"));
    }
    let root = filepath_join(state_root, PLUGIN_PROCESS_WORK_DIRECTORY_NAME);
    remove_plugin_package_managed_path(&root, &filepath_join(&root, plugin_id))
}

/// Go `pluginProcessStableRun` (ms): how long a run must last to end a
/// crash streak; tests shorten it.
pub static PLUGIN_PROCESS_STABLE_RUN_MS: AtomicU64 = AtomicU64::new(10 * 60 * 1000);

fn plugin_process_stable_run() -> Duration {
    Duration::from_millis(PLUGIN_PROCESS_STABLE_RUN_MS.load(Ordering::Relaxed))
}

/// Go `pluginProcessIDPattern`: `^[a-z][a-z0-9_-]{0,31}$`.
pub fn plugin_process_id_matches(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty() && bytes.len() <= 32 && bytes[0].is_ascii_lowercase() && bytes[1..].iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

/// Go's owner stop channel (`<-chan struct{}`).
pub trait ProcessOwnerStop: Send + Sync {
    /// Whether the owner stopped.
    fn stopped(&self) -> bool;
    /// Calls `wake` when the owner stops, for as long as the caller keeps
    /// `wake`; at once when it already has.
    fn on_stop(&self, wake: &Arc<dyn Fn() + Send + Sync>);
}

impl ProcessOwnerStop for Latch {
    fn stopped(&self) -> bool {
        self.is_set()
    }

    fn on_stop(&self, wake: &Arc<dyn Fn() + Send + Sync>) {
        self.on_set(wake);
    }
}

/// A plugin VM as an owner: stopped once it stops or goes away.
struct VmOwnerStop(Weak<crate::plugin_control_runtime::PluginControlVM>);

impl ProcessOwnerStop for VmOwnerStop {
    fn stopped(&self) -> bool {
        self.0.upgrade().is_none_or(|vm| vm.stopped())
    }

    fn on_stop(&self, wake: &Arc<dyn Fn() + Send + Sync>) {
        match self.0.upgrade() {
            Some(vm) => vm.on_stop(wake),
            None => wake(),
        }
    }
}

pub type OwnerStop = Option<Arc<dyn ProcessOwnerStop>>;

fn owner_stopped(stop: &OwnerStop) -> bool {
    stop.as_ref().is_some_and(|owner| owner.stopped())
}

/// The cleanup of one run (Go `cleanup func()`): kills what is left and
/// releases the run's resource limits.
pub type RunCleanup = Box<dyn FnOnce() + Send>;

/// Go `pluginProcessStatus.value()`.
pub fn plugin_process_status_value(status: &PluginProcessStatus) -> GoValue {
    GoValue::Object(
        [
            ("id", GoValue::String(status.id.clone())),
            ("state", GoValue::String(status.state.clone())),
            ("pid", GoValue::Int(status.pid)),
            ("starts", GoValue::Int(status.starts)),
            ("exit_code", GoValue::Int(status.exit_code)),
            ("started_at", GoValue::Int(status.started_at)),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect(),
    )
}

fn stopped_status(id: &str) -> PluginProcessStatus {
    PluginProcessStatus { id: id.to_string(), state: "stopped".into(), exit_code: -1, ..Default::default() }
}

/// Go `pluginProcessLog`: the last 64 KiB of a stream, and how many bytes
/// it took in all, the offsets of `process.logs` cursors.
#[derive(Default)]
pub struct PluginProcessLog {
    st: Mutex<ProcessLogState>,
}

#[derive(Default)]
struct ProcessLogState {
    tail: Vec<u8>,
    /// Something was dropped from the start of the tail.
    truncated: bool,
    /// The bytes written since the log began; the tail ends at this offset.
    total: u64,
}

impl PluginProcessLog {
    /// Go `Write`.
    pub fn write(&self, data: &[u8]) {
        let mut st = self.st.lock();
        st.total += data.len() as u64;
        let ProcessLogState { tail: log, truncated, .. } = &mut *st;
        let limit = PLUGIN_EXEC_MAX_OUTPUT_BYTES;
        if data.len() >= limit {
            log.clear();
            log.extend_from_slice(&data[data.len() - limit..]);
            *truncated = true;
        } else {
            let excess = (log.len() + data.len()).saturating_sub(limit);
            if excess > 0 {
                log.drain(..excess);
                *truncated = true;
            }
            log.extend_from_slice(data);
        }
    }

    /// Go `snapshot`: the text (each run of invalid UTF-8 one U+FFFD, as
    /// Go's `strings.ToValidUTF8`) and whether anything was dropped.
    pub fn snapshot(&self) -> (String, bool) {
        let st = self.st.lock();
        (go_to_valid_utf8(&st.tail), st.truncated)
    }

    /// The bytes written so far.
    pub fn total(&self) -> u64 {
        self.st.lock().total
    }

    /// For a `process.logs` cursor: the text after byte offset `from`
    /// (`None`: the whole tail, as [`Self::snapshot`]), whether bytes after
    /// `from` are gone (from the start of the log for `None`), and the
    /// offset to go on from. That offset leaves out a UTF-8 character the
    /// stream has not finished writing, which comes whole the next time;
    /// a tail that starts inside a character after a drop starts at the
    /// next one. `from` past the end returns nothing.
    pub fn read_from(&self, from: Option<u64>) -> (String, bool, u64) {
        let st = self.st.lock();
        let end = st.tail.len() - incomplete_utf8_suffix(&st.tail);
        let start = st.total - st.tail.len() as u64;
        let next = start + end as u64;
        let Some(from) = from else { return (go_to_valid_utf8(&st.tail), st.truncated, next) };
        let dropped = from < start;
        let skip = from.saturating_sub(start).min(end as u64) as usize;
        let mut bytes = &st.tail[skip..end];
        if dropped {
            let inside = bytes.iter().take(3).take_while(|b| **b & 0xc0 == 0x80).count();
            bytes = &bytes[inside..];
        }
        (go_to_valid_utf8(bytes), dropped, next.max(from))
    }
}

/// The length of a UTF-8 sequence that `data` ends inside of: a lead byte
/// in the last three bytes whose sequence has not all arrived; 0 when the
/// end is a character boundary (or not UTF-8 there at all).
pub fn incomplete_utf8_suffix(data: &[u8]) -> usize {
    for back in 1..=3.min(data.len()) {
        let b = data[data.len() - back];
        if b & 0xc0 == 0x80 {
            continue;
        }
        let need = match b {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => return 0,
        };
        return if back < need { back } else { 0 };
    }
    0
}

/// A `process.logs` cursor: the log's epoch (new for each process, so a
/// cursor of another one, or of the previous daemon, is told apart) and the
/// offsets in stdout and stderr.
pub fn plugin_process_log_cursor(epoch: u64, stdout: u64, stderr: u64) -> String {
    format!("{epoch:016x}.{stdout}.{stderr}")
}

/// [`plugin_process_log_cursor`] read back.
pub fn parse_plugin_process_log_cursor(text: &str) -> Option<(u64, u64, u64)> {
    let mut parts = text.split('.');
    let (epoch, stdout, stderr) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || epoch.len() != 16 {
        return None;
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(stdout) || !digits(stderr) {
        return None;
    }
    Some((u64::from_str_radix(epoch, 16).ok()?, stdout.parse().ok()?, stderr.parse().ok()?))
}

/// Go `strings.ToValidUTF8(s, "�")`.
pub fn go_to_valid_utf8(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len());
    let mut in_run = false;
    for chunk in data.utf8_chunks() {
        if !chunk.valid().is_empty() {
            out.push_str(chunk.valid());
            in_run = false;
        }
        if !chunk.invalid().is_empty() && !in_run {
            out.push('\u{FFFD}');
            in_run = true;
        }
    }
    out
}

/// Go `validatePluginProcessRequest`: the request with its defaults
/// (restart "never", stop timeout 1000 ms) checked.
pub fn validate_plugin_process_request(req: &mut PluginProcessRequest) -> Result<()> {
    if !plugin_process_id_matches(&req.id) {
        return Err(anyhow!("invalid process id"));
    }
    // The command, argv and stdin limits of process.exec; `{work_dir}` is
    // process.start's own (its files are checked below).
    validate_plugin_exec_request(&PluginExecRequest { command: req.command.clone(), args: req.args.clone(), stdin: req.stdin.clone(), work_dir: req.work_dir, ..Default::default() })?;
    if req.config.len() > PLUGIN_PROCESS_CONFIG_LIMIT {
        return Err(anyhow!("config exceeds {PLUGIN_PROCESS_CONFIG_LIMIT} bytes"));
    }
    if req.restart.is_empty() {
        req.restart = "never".into();
    }
    if req.restart != "never" && req.restart != "on-failure" {
        return Err(anyhow!("restart must be never or on-failure"));
    }
    if !(0..=10).contains(&req.max_restarts) {
        return Err(anyhow!("max_restarts must be between 0 and 10"));
    }
    if req.stop_timeout_ms == 0 {
        req.stop_timeout_ms = 1000;
    }
    if !(1..=3000).contains(&req.stop_timeout_ms) {
        return Err(anyhow!("stop_timeout_ms must be between 1 and 3000"));
    }
    let plain = req.args.iter().any(|arg| arg.contains(PLUGIN_PROCESS_CONFIG_PLACEHOLDER));
    let json = req.args.iter().any(|arg| arg.contains(PLUGIN_PROCESS_CONFIG_JSON_PLACEHOLDER));
    if plain && json {
        return Err(anyhow!("args may name the configuration as {{config}} or {{config.json}}, not both"));
    }
    if req.config.is_empty() && (plain || json) {
        return Err(anyhow!("{{config}} requires nonempty config"));
    }
    if !req.work_dir && req.args.iter().any(|arg| arg.contains(PLUGIN_PROCESS_WORK_DIR_PLACEHOLDER)) {
        return Err(anyhow!("{{work_dir}} requires work_dir"));
    }
    validate_plugin_process_files(req)
}

/// Most files one `process.start` may place in its work directory.
pub const PLUGIN_PROCESS_MAX_FILES: usize = 32;

/// One segment of a process file name: `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`.
fn plugin_process_file_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    !bytes.is_empty() && bytes.len() <= 64 && bytes[0].is_ascii_alphanumeric() && bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `files` of a request: with `work_dir`, at most 32, each a file
/// (`<area>/<name>`) of the plugin's file areas at a name of one or two
/// segments, names unique.
pub fn validate_plugin_process_files(req: &PluginProcessRequest) -> Result<()> {
    validate_plugin_work_dir_files(req.work_dir, &req.files)
}

/// The `files` rules of `process.start` and `process.exec`.
pub fn validate_plugin_work_dir_files(work_dir: bool, files: &[PluginProcessFile]) -> Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    if !work_dir {
        return Err(anyhow!("files require work_dir"));
    }
    if files.len() > PLUGIN_PROCESS_MAX_FILES {
        return Err(anyhow!("at most {PLUGIN_PROCESS_MAX_FILES} files are allowed"));
    }
    let mut names = std::collections::BTreeSet::new();
    for file in files.iter() {
        let segments: Vec<&str> = file.name.split('/').collect();
        if segments.len() > 2 || !segments.iter().all(|segment| plugin_process_file_segment(segment)) || file.name.contains("..") {
            return Err(anyhow!("file name {} is invalid", veer_gocompat::fmt::quote(&file.name)));
        }
        if crate::plugin_file_store::parse_plugin_file_ref(&file.file).is_err() {
            return Err(anyhow!("file {} must name <area>/<name> of the plugin's file areas", file.name));
        }
        if !names.insert(file.name.to_ascii_lowercase()) {
            return Err(anyhow!("file {} is listed twice", file.name));
        }
    }
    Ok(())
}

/// The SHA256 of a regular file (not a link), or None.
fn plugin_process_file_sha256(path: &str, bytes: i64) -> Option<String> {
    let info = std::fs::symlink_metadata(path).ok()?;
    if !info.is_file() || info.len() as i64 != bytes {
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher).ok()?;
    Some(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Copies the request's files into the work directory `dir`: a file
/// already holding the source's bytes stays, any other is replaced
/// atomically (0600). Reports how many were written. The process may be
/// running: a start with its own specification gives it changed files.
pub fn materialize_plugin_process_files(dir: &str, files: &[PluginProcessFile], open: &dyn Fn(&str) -> Result<(crate::model::PluginFileInfo, std::fs::File)>) -> Result<usize> {
    use std::io::Read as _;
    let mut written = 0;
    for file in files {
        let (info, mut reader) = open(&file.file).map_err(|err| anyhow!("file {}: {}: {err:#}", file.name, file.file))?;
        let target = filepath_join(dir, &file.name);
        if let Some((parent, _)) = file.name.split_once('/') {
            ensure_plugin_package_directory(&filepath_join(dir, parent), 0o700).map_err(|err| anyhow!("file {}: {err:#}", file.name))?;
        }
        if std::fs::symlink_metadata(&target).is_ok_and(|info| !info.is_file()) {
            return Err(anyhow!("file {}: the path exists and is not a regular file", file.name));
        }
        if plugin_process_file_sha256(&target, info.bytes).as_deref() == Some(info.sha256.as_str()) {
            continue;
        }
        let temp = format!("{target}.veer-{}.tmp", std::process::id());
        let result = (|| -> Result<()> {
            // A new file, never one (or a link) the process put there.
            let _ = std::fs::remove_file(&temp);
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut out = options.open(&temp).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("open", &temp, &err)))?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 64 << 10];
            let mut total = 0i64;
            loop {
                let n = reader.read(&mut buf).map_err(|err| anyhow!("read {}: {err}", file.file))?;
                if n == 0 {
                    break;
                }
                std::io::Write::write_all(&mut out, &buf[..n]).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("write", &temp, &err)))?;
                hasher.update(&buf[..n]);
                total += n as i64;
            }
            let sum: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
            if total != info.bytes || sum != info.sha256 {
                return Err(anyhow!("{} failed SHA256 verification", file.file));
            }
            out.sync_all().map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("sync", &temp, &err)))?;
            std::fs::rename(&temp, &target).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("rename", &target, &err)))?;
            Ok(())
        })();
        if let Err(err) = result {
            let _ = std::fs::remove_file(&temp);
            return Err(anyhow!("file {}: {err:#}", file.name));
        }
        written += 1;
    }
    Ok(written)
}

/// Go `pluginProcessFingerprint`: sha256 of the request's JSON.
pub fn plugin_process_fingerprint(req: &PluginProcessRequest) -> [u8; 32] {
    Sha256::digest(json::marshal(req).unwrap_or_default()).into()
}

/// Go `pluginManagedProcessLimitOwner`: the cgroup leaf of a process.
pub fn plugin_managed_process_limit_owner(key: &str) -> String {
    let identity = Sha256::digest(key.as_bytes());
    format!("managed-{}", identity[..24].iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// Go `writePluginProcessConfig`; name from [`plugin_process_config_name`].
pub fn write_plugin_process_config(dir: &str, name: &str, config: &str) -> Result<()> {
    if config.is_empty() {
        return Ok(());
    }
    let path = std::path::Path::new(dir).join(name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = options.open(&path).and_then(|mut file| std::io::Write::write_all(&mut file, config.as_bytes()));
    result.map_err(|err| anyhow!("write private process configuration: {}", veer_gocompat::os::path_error("open", &path.to_string_lossy(), &err)))
}

/// Go `pluginProcessClaim`.
pub struct PluginProcessClaim {
    pub req: PluginProcessRequest,
    pub dir: String,
    pub owner_stop: OwnerStop,
}

/// What Go's `pluginManagedProcess` keeps under `mu`, plus its channels.
pub struct ManagedProcessState {
    pub status: PluginProcessStatus,
    pub generation: String,
    pub restart_policy: String,
    pub stop_timeout: Duration,
    pub run: Option<Arc<PluginKeeperRun>>,
    /// A process handed over by the previous daemon: no generation until a
    /// plugin starts the same specification again.
    pub adopted: bool,
    pub handed_off: bool,
    pub owner: String,
    /// Restarts since the last run that lasted the stable run; only these
    /// count against `max_restarts`.
    pub restarts: i64,
    /// Go `stop` (closed once).
    stop: bool,
    /// Go `restart` (buffered 1).
    restart: bool,
    /// Go `claims` (unbuffered): a claim waiting for `await_claim`, and
    /// whether it still waits for one.
    claim: Option<PluginProcessClaim>,
    awaiting_claim: bool,
}

/// Go `pluginManagedProcess`.
pub struct PluginManagedProcess {
    pub st: Mutex<ManagedProcessState>,
    cond: Condvar,
    /// Go `done` (closed when the supervisor ends).
    pub done: Latch,
    pub fingerprint: [u8; 32],
    pub command: String,
    pub max_restarts: i64,
    pub stdout: PluginProcessLog,
    pub stderr: PluginProcessLog,
    /// Random for each process: the epoch of its `process.logs` cursors.
    pub log_epoch: u64,
    pub limit_owner: String,
    pub limit_config: Option<Arc<Config>>,
    registry: Weak<PluginProcessRegistry>,
}

impl std::fmt::Debug for PluginManagedProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginManagedProcess").field("command", &self.command).finish_non_exhaustive()
    }
}

/// How a new managed process starts.
pub struct ManagedProcessSpec {
    pub fingerprint: [u8; 32],
    pub command: String,
    pub max_restarts: i64,
    pub limit_owner: String,
    pub limit_config: Option<Arc<Config>>,
    pub state: ManagedProcessState,
}

impl ManagedProcessState {
    /// An adopted process waits for a claim from the start (Go's
    /// unbuffered `claims`, received once its watcher runs).
    pub fn set_awaiting_claim(&mut self) {
        self.awaiting_claim = true;
    }

    pub fn new(status: PluginProcessStatus, generation: &str, restart_policy: &str, stop_timeout: Duration, owner: &str) -> ManagedProcessState {
        ManagedProcessState {
            status,
            generation: generation.to_string(),
            restart_policy: restart_policy.to_string(),
            stop_timeout,
            run: None,
            adopted: false,
            handed_off: false,
            owner: owner.to_string(),
            restarts: 0,
            stop: false,
            restart: false,
            claim: None,
            awaiting_claim: false,
        }
    }
}

impl PluginManagedProcess {
    pub fn new(spec: ManagedProcessSpec, registry: Weak<PluginProcessRegistry>) -> Arc<PluginManagedProcess> {
        Arc::new(PluginManagedProcess {
            st: Mutex::new(spec.state),
            cond: Condvar::default(),
            done: Latch::default(),
            fingerprint: spec.fingerprint,
            command: spec.command,
            max_restarts: spec.max_restarts,
            stdout: PluginProcessLog::default(),
            stderr: PluginProcessLog::default(),
            log_epoch: new_log_epoch(),
            limit_owner: spec.limit_owner,
            limit_config: spec.limit_config,
            registry,
        })
    }

    /// Wakes a supervisor waiting on this process.
    /// The persistent work directory of a run of `req`, prepared and
    /// checked against the plugin's limit, when the request asks for one.
    pub fn prepare_work_dir(&self, req: &PluginProcessRequest) -> Result<Option<String>> {
        if !req.work_dir {
            return Ok(None);
        }
        let owner = self.st.lock().owner.clone();
        let state_root = plugin_process_state_root(self.limit_config.as_deref())?;
        prepare_plugin_process_work_dir(&state_root, &owner, &req.id).map(Some)
    }

    pub fn wake(&self) {
        let _st = self.st.lock();
        self.cond.notify_all();
    }

    /// Go `snapshot`.
    pub fn snapshot(&self) -> PluginProcessStatus {
        self.st.lock().status.clone()
    }

    /// Go `close`.
    pub fn close(&self) {
        self.st.lock().stop = true;
        self.cond.notify_all();
    }

    /// Go `ownedBy`.
    pub fn owned_by(&self) -> String {
        self.st.lock().generation.clone()
    }

    /// Go `unclaimed`.
    pub fn unclaimed(&self) -> bool {
        let st = self.st.lock();
        st.adopted && st.generation.is_empty()
    }

    /// Go `isHandedOff`.
    pub fn is_handed_off(&self) -> bool {
        self.st.lock().handed_off
    }

    /// The current keeper run (Go `p.run`).
    pub fn run(&self) -> Option<Arc<PluginKeeperRun>> {
        self.st.lock().run.clone()
    }

    /// Go `restartsUsedLocked`: a run that has lasted the stable run ends
    /// the streak.
    fn restarts_used_locked(st: &mut ManagedProcessState, now_ms: i64) -> i64 {
        if st.status.started_at > 0 && now_ms - st.status.started_at >= plugin_process_stable_run().as_millis() as i64 {
            st.restarts = 0;
        }
        st.restarts
    }

    /// Go `requestRestart`: a health restart, which uses the failure
    /// budget too.
    pub fn request_restart(&self) -> Result<PluginProcessStatus> {
        let mut st = self.st.lock();
        if st.handed_off || (st.adopted && st.generation.is_empty()) {
            return Err(anyhow!("process is not supervised by this plugin generation"));
        }
        if st.status.state == "restarting" || st.status.state == "backoff" {
            return Ok(st.status.clone());
        }
        if Self::restarts_used_locked(&mut st, now_unix_ms()) >= self.max_restarts {
            return Err(anyhow!("restart budget exhausted"));
        }
        if st.status.state != "running" {
            return Err(anyhow!("process is not running"));
        }
        st.status.state = "restarting".into();
        st.restart = true;
        let status = st.status.clone();
        drop(st);
        self.cond.notify_all();
        Ok(status)
    }

    /// Go `publishState`: the owning plugin learns the state.
    pub fn publish_state(&self) {
        let Some(registry) = self.registry.upgrade() else { return };
        let owner = self.st.lock().owner.clone();
        if owner.is_empty() {
            return;
        }
        let notify = registry.notify.lock().clone();
        if let Some(notify) = notify {
            notify(&owner, &self.snapshot());
        }
    }

    /// The supervisor's wait: (stopping, restart requested); neither means
    /// the run exited.
    fn wait_supervise_event(&self, run: &PluginKeeperRun, owner_stop: &OwnerStop) -> (bool, bool) {
        let mut st = self.st.lock();
        loop {
            if st.stop || owner_stopped(owner_stop) {
                return (true, false);
            }
            if st.restart {
                st.restart = false;
                return (false, true);
            }
            if run.has_exited() {
                return (false, false);
            }
            // Stop, restart, the run's exit and the owner's stop all
            // notify: nothing to poll.
            st = self.cond.wait(st);
        }
    }

    /// Go's backoff wait: false when stopped first.
    fn wait_backoff(&self, delay: Duration, owner_stop: &OwnerStop) -> bool {
        let deadline = Instant::now() + delay;
        let mut st = self.st.lock();
        loop {
            if st.stop || owner_stopped(owner_stop) {
                st.status.state = "stopped".into();
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return true;
            }
            st = self.cond.wait_timeout(st, deadline - now).0;
        }
    }

    /// Go `supervise`: waits for the run to exit or be stopped, restarts it
    /// within the budget, and ends with the process.
    pub fn supervise(self: &Arc<Self>, req: PluginProcessRequest, dir: String, run: Arc<PluginKeeperRun>, cleanup: RunCleanup, owner_stop: OwnerStop) {
        let mut run = run;
        let mut cleanup = Some(cleanup);
        let mut handed_off = false;
        run.watch(self);
        // Kept for the whole supervision: the owner's stop wakes the waits.
        let _owner_wake = owner_stop.as_ref().map(|owner| {
            let process = Arc::downgrade(self);
            let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                if let Some(process) = process.upgrade() {
                    process.wake();
                }
            });
            owner.on_stop(&wake);
            wake
        });
        loop {
            let (stopping, mut requested) = self.wait_supervise_event(&run, &owner_stop);
            if stopping && self.is_handed_off() {
                // The successor adopts the keeper: the process, its cgroup
                // and its directory stay.
                handed_off = true;
                run.release();
                break;
            }
            if stopping || requested {
                self.st.lock().status.state = if stopping { "stopping".into() } else { "restarting".into() };
                run.stop(Duration::from_millis(req.stop_timeout_ms as u64));
            }
            // Reap descendants even if the leader exited on its own.
            if let Some(cleanup) = cleanup.take() {
                cleanup();
            }
            let (restart, used) = {
                let mut st = self.st.lock();
                // A health request may race the leader's natural exit:
                // consumed here, never in a later run.
                if st.restart {
                    st.restart = false;
                    requested = true;
                }
                st.status.pid = 0;
                st.status.exit_code = run.code();
                st.status.state = if stopping { "stopped".into() } else { "exited".into() };
                let used = Self::restarts_used_locked(&mut st, now_unix_ms());
                let restart = !stopping && (requested || (req.restart == "on-failure" && st.status.exit_code != 0)) && used < req.max_restarts;
                if restart {
                    st.status.state = "backoff".into();
                    st.restarts += 1;
                }
                (restart, used)
            };
            self.publish_state();
            if !restart {
                break;
            }
            if !self.wait_backoff(Duration::from_secs(1u64 << used.clamp(0, 4)), &owner_stop) {
                break;
            }
            match self.launch(&req, &dir) {
                Err(err) => {
                    // The plugin reads why in the log (process.logs).
                    self.stderr.write(format!("veer: restart failed: {err:#}\n").as_bytes());
                    self.st.lock().status.state = "failed".into();
                    self.publish_state();
                    break;
                }
                Ok((next, next_cleanup)) => {
                    run = next;
                    cleanup = Some(next_cleanup);
                    run.watch(self);
                    self.publish_state();
                }
            }
        }
        if !handed_off {
            let _ = std::fs::remove_dir_all(&dir);
        }
        self.done.set();
    }
}

/// A random log epoch (the time and a counter if the system has no
/// randomness to give).
fn new_log_epoch() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_ok() {
        return u64::from_le_bytes(bytes);
    }
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or_default();
    nanos ^ NEXT.fetch_add(1, Ordering::Relaxed).rotate_left(48)
}

/// Unix milliseconds now.
pub fn now_unix_ms() -> i64 {
    veer_gocompat::time::GoTime::now().unix_milli()
}

/// What Go's `pluginProcessRegistry` keeps under `mu`.
#[derive(Default)]
pub struct RegistryState {
    pub closed: bool,
    pub entries: HashMap<String, Arc<PluginManagedProcess>>,
    pub binaries: Option<Arc<PluginBinaryStore>>,
}

/// Go's state notifier.
pub type PluginProcessStateNotifier = Arc<dyn Fn(&str, &PluginProcessStatus) + Send + Sync>;

/// Go `pluginProcessRegistry`.
pub struct PluginProcessRegistry {
    pub mu: Mutex<RegistryState>,
    pub cfg: Option<Arc<Config>>,
    notify: Mutex<Option<PluginProcessStateNotifier>>,
    pub self_ref: Weak<PluginProcessRegistry>,
}

impl std::fmt::Debug for PluginProcessRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginProcessRegistry").finish_non_exhaustive()
    }
}

/// Go `newPluginProcessRegistry`: adopts the processes the previous daemon
/// handed off before plugins reconcile and ask for them.
pub fn new_plugin_process_registry(cfg: Option<Arc<Config>>) -> Arc<PluginProcessRegistry> {
    let registry = PluginProcessRegistry::empty(cfg);
    registry.adopt_handed_off_processes();
    registry
}

impl PluginProcessRegistry {
    /// Go `&pluginProcessRegistry{cfg: cfg}` (no adoption).
    pub fn empty(cfg: Option<Arc<Config>>) -> Arc<PluginProcessRegistry> {
        Arc::new_cyclic(|self_ref| PluginProcessRegistry { mu: Mutex::default(), cfg, notify: Mutex::new(None), self_ref: self_ref.clone() })
    }

    /// Go `setStateNotifier`.
    pub fn set_state_notifier(&self, notify: PluginProcessStateNotifier) {
        *self.notify.lock() = Some(notify);
    }

    /// Go `get`.
    pub fn get(&self, owner: &str, id: &str) -> Option<Arc<PluginManagedProcess>> {
        self.mu.lock().entries.get(&format!("{owner}/{id}")).cloned()
    }

    /// The registry's entries (tests).
    pub fn entry_count(&self) -> usize {
        self.mu.lock().entries.len()
    }

    /// Go `Start`: starts the process, returns the one this generation
    /// already runs with the same specification, or claims an adopted one.
    pub fn start(&self, owner: &str, generation: &str, mut req: PluginProcessRequest, owner_stop: OwnerStop) -> Result<PluginProcessStatus> {
        validate_plugin_process_request(&mut req)?;
        let fingerprint = plugin_process_fingerprint(&req);
        // An adopted process goes to the first generation that starts the
        // same specification; anything else replaces it.
        if let Some(old) = self.get(owner, &req.id).filter(|old| old.unclaimed()) {
            if old.fingerprint == fingerprint {
                if let Some(status) = self.claim(&old, generation, &req, owner_stop.clone()) {
                    return Ok(status);
                }
            }
            self.stop(owner, &req.id);
        }
        let mut st = self.mu.lock();
        if st.closed {
            return Err(anyhow!("process registry is closed"));
        }
        if owner_stopped(&owner_stop) {
            return Err(anyhow!("plugin has stopped"));
        }
        let key = format!("{owner}/{}", req.id);
        if let Some(old) = st.entries.get(&key) {
            if old.owned_by() != generation || old.fingerprint != fingerprint {
                return Err(anyhow!("process id is already owned by another specification or generation; stop it first"));
            }
            return Ok(old.snapshot());
        }
        let count = st.entries.keys().filter(|name| name.starts_with(&format!("{owner}/"))).count();
        if count >= 8 || st.entries.len() >= 32 {
            return Err(anyhow!("managed process limit reached"));
        }
        let dir = platform::new_plugin_managed_process_directory().map_err(|err| anyhow!("create private process directory: {err:#}"))?;
        if let Err(err) = write_plugin_process_config(&dir, plugin_process_config_name(req.args.iter()), &req.config) {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(err);
        }
        let process = PluginManagedProcess::new(
            ManagedProcessSpec {
                fingerprint,
                command: req.command.clone(),
                max_restarts: req.max_restarts,
                limit_owner: plugin_managed_process_limit_owner(&key),
                limit_config: self.cfg.clone(),
                state: ManagedProcessState::new(
                    PluginProcessStatus { id: req.id.clone(), state: "starting".into(), exit_code: -1, ..Default::default() },
                    generation,
                    &req.restart,
                    Duration::from_millis(req.stop_timeout_ms as u64),
                    owner,
                ),
            },
            self.self_ref.clone(),
        );
        let (run, cleanup) = match process.launch(&req, &dir) {
            Ok(launched) => launched,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(err);
            }
        };
        st.entries.insert(key, process.clone());
        let status = process.snapshot();
        let supervised = process.clone();
        std::thread::Builder::new()
            .name("veer-plugin-process".into())
            .spawn(move || supervised.supervise(req, dir, run, cleanup, owner_stop))
            .map_err(|err| anyhow!("start process supervisor: {err}"))?;
        Ok(status)
    }

    /// Go `claim`: hands an adopted process to the generation that asked
    /// for its exact specification. The new private directory serves later
    /// restarts; the running process keeps what its predecessor gave it.
    fn claim(&self, process: &Arc<PluginManagedProcess>, generation: &str, req: &PluginProcessRequest, owner_stop: OwnerStop) -> Option<PluginProcessStatus> {
        if self.mu.lock().closed {
            return None;
        }
        let dir = platform::new_plugin_managed_process_directory().ok()?;
        if write_plugin_process_config(&dir, plugin_process_config_name(req.args.iter()), &req.config).is_err() {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        {
            let mut st = process.st.lock();
            if st.awaiting_claim && st.claim.is_none() && !process.done.is_set() {
                st.claim = Some(PluginProcessClaim { req: req.clone(), dir, owner_stop });
                st.generation = generation.to_string();
                st.restart_policy = req.restart.clone();
                st.stop_timeout = Duration::from_millis(req.stop_timeout_ms as u64);
                drop(st);
                process.cond.notify_all();
                return Some(process.snapshot());
            }
        }
        // Go's send blocks until the watcher ends without taking it.
        while !process.done.wait_timeout(Duration::from_secs(1)) {}
        let _ = std::fs::remove_dir_all(&dir);
        None
    }

    /// Go `awaitClaim`: watches an adopted process until a plugin claims it;
    /// one nobody claims before `deadline` is stopped (a removed or
    /// disabled plugin cannot leave one running).
    pub fn await_claim(&self, key: &str, process: &Arc<PluginManagedProcess>, cleanup: RunCleanup, deadline: Duration) {
        if let Some((owner, _)) = key.split_once('/') {
            process.st.lock().owner = owner.to_string();
        }
        let Some(run) = process.run() else {
            process.done.set();
            return;
        };
        run.watch(process);
        let until = Instant::now() + deadline;
        let mut state = "stopped";
        let mut expired = false;
        {
            let mut st = process.st.lock();
            st.awaiting_claim = true;
            loop {
                if let Some(claim) = st.claim.take() {
                    st.awaiting_claim = false;
                    drop(st);
                    process.supervise(claim.req, claim.dir, run, cleanup, claim.owner_stop);
                    return;
                }
                if run.has_exited() {
                    st.awaiting_claim = false;
                    state = "exited";
                    break;
                }
                if st.stop {
                    st.awaiting_claim = false;
                    if st.handed_off {
                        drop(st);
                        run.release();
                        process.done.set();
                        return;
                    }
                    let timeout = st.stop_timeout;
                    drop(st);
                    run.stop(timeout);
                    st = process.st.lock();
                    break;
                }
                let now = Instant::now();
                if now >= until {
                    st.awaiting_claim = false;
                    expired = true;
                    let timeout = st.stop_timeout;
                    drop(st);
                    run.stop(timeout);
                    st = process.st.lock();
                    break;
                }
                // A claim, the run's exit and a stop all notify.
                st = process.cond.wait_timeout(st, until - now).0;
            }
            drop(st);
        }
        cleanup();
        {
            let mut st = process.st.lock();
            st.status.pid = 0;
            st.status.exit_code = run.code();
            st.status.state = state.into();
        }
        process.done.set();
        if expired {
            let mut st = self.mu.lock();
            if st.entries.get(key).is_some_and(|entry| Arc::ptr_eq(entry, process)) {
                st.entries.remove(key);
            }
        }
    }

    /// Go `Stop`: stops the process and waits for its supervisor.
    pub fn stop(&self, owner: &str, id: &str) -> PluginProcessStatus {
        let Some(process) = self.get(owner, id) else { return stopped_status(id) };
        process.close();
        while !process.done.wait_timeout(Duration::from_secs(1)) {}
        let key = format!("{owner}/{id}");
        let mut st = self.mu.lock();
        if st.entries.get(&key).is_some_and(|entry| Arc::ptr_eq(entry, &process)) {
            st.entries.remove(&key);
        }
        drop(st);
        process.snapshot()
    }

    /// Go `ClosePlugin`: stops a plugin's processes and binary installs.
    pub fn close_plugin(&self, owner: &str) {
        let prefix = format!("{owner}/");
        let (binaries, ids) = {
            let st = self.mu.lock();
            let mut ids = Vec::new();
            for (key, process) in &st.entries {
                if key.starts_with(&prefix) {
                    ids.push(process.snapshot().id);
                    process.close();
                }
            }
            (st.binaries.clone(), ids)
        };
        if let Some(binaries) = binaries {
            binaries.cancel_owner(owner, false);
        }
        for id in ids {
            self.stop(owner, &id);
        }
    }

    /// Go `CloseAll`: stops everything; later starts fail.
    pub fn close_all(&self) {
        let (binaries, entries) = {
            let mut st = self.mu.lock();
            st.closed = true;
            let entries: Vec<Arc<PluginManagedProcess>> = st.entries.values().cloned().collect();
            for process in &entries {
                process.close();
            }
            (st.binaries.clone(), entries)
        };
        if let Some(binaries) = binaries {
            binaries.cancel_owner("", true);
        }
        for process in entries {
            while !process.done.wait_timeout(Duration::from_secs(1)) {}
        }
        self.mu.lock().entries.clear();
    }

    /// Removes the work directory of process `id` of `owner` and returns
    /// the bytes it held. Refused while the process runs, restarts or
    /// waits for a claim; the registry lock keeps a start out meanwhile.
    pub fn clear_work_dir(&self, owner: &str, id: &str) -> Result<u64> {
        let st = self.mu.lock();
        if st.entries.get(&format!("{owner}/{id}")).is_some_and(|process| !process.done.is_set()) {
            return Err(anyhow!("the process is running; stop it first"));
        }
        let state_root = plugin_process_state_root(self.cfg.as_deref())?;
        let dir = plugin_process_work_dir(&state_root, owner, id);
        let bytes = plugin_process_work_dir_bytes(&dir)?;
        remove_plugin_package_managed_path(&filepath_join(&state_root, PLUGIN_PROCESS_WORK_DIRECTORY_NAME), &dir)?;
        drop(st);
        Ok(bytes)
    }

    /// Go `binaryInUse`: whether a managed process runs this executable.
    pub fn binary_in_use(&self, path: &str) -> bool {
        self.mu.lock().entries.values().any(|process| process.command == path)
    }
}

impl PluginControlHost {
    /// Go `managedProcessRegistry`: the permission, policy and phase gates
    /// of the process methods.
    pub fn managed_process_registry(&self, api: &str) -> HostResult<Arc<PluginProcessRegistry>> {
        self.require_permission("exec")?;
        let cfg = self.cfg();
        if !cfg.as_deref().map(Config::plugin_exec_enabled).unwrap_or_else(|| Config::default().plugin_exec_enabled()) {
            throwf!("{api} is disabled while remote plugin installation is enabled");
        }
        if !cfg!(target_os = "linux") {
            throwf!("{api} requires Linux");
        }
        if self.worker_vm {
            throwf!("{api} requires a main plugin runtime");
        }
        let Some(rt) = self.runtime() else { throwf!("{api} requires a main plugin runtime") };
        if self.execution_deadline().is_some_and(|deadline| Instant::now() >= deadline) {
            throwf!("{api}: plugin execution deadline exceeded");
        }
        match rt.ext.process_registry.clone() {
            Some(registry) => Ok(registry),
            None => throwf!("{api} requires a main plugin runtime"),
        }
    }

    /// Go's `executionStop` as an owner stop.
    pub fn process_owner_stop(&self) -> OwnerStop {
        Some(Arc::new(VmOwnerStop(self.execution_stop.clone()?)))
    }

    /// Go `processIDArg`.
    pub fn process_id_arg(&self, call: &FunctionCall) -> HostResult<String> {
        match call.argument(0).export() {
            GoValue::String(id) if plugin_process_id_matches(&id) => Ok(id),
            _ => throwf!("invalid process id"),
        }
    }

    fn audit(&self, api: &str, outcome: &str, details: Vec<(&str, GoValue)>) {
        record_plugin_audit(self.db().as_ref(), self.plugin().id(), api, "control", outcome, details.into_iter().map(|(key, value)| (key.to_string(), value)).collect());
    }

    /// Go `processStart`.
    pub fn process_start(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "process.start";
        let registry = self.managed_process_registry(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let data = match json::marshal(&obj.export()) {
            Ok(data) if data.len() <= 2 * PLUGIN_PROCESS_CONFIG_LIMIT => data,
            _ => throwf!("{API}: request is too large or invalid"),
        };
        let mut req = PluginProcessRequest::default();
        let mut decoder = Decoder::new(&data[..]);
        decoder.disallow_unknown_fields();
        if decoder.decode(&mut req).is_err() {
            throwf!("{API}: invalid request");
        }
        if let Err(err) = validate_plugin_process_request(&mut req) {
            throwf!("{API}: {err:#}");
        }
        if !req.files.is_empty() {
            // The plugin's files land in the work directory before the
            // process starts; the work directory keeps them for restarts.
            let placed = (|| -> Result<usize> {
                let state_root = plugin_process_state_root(self.cfg().as_deref())?;
                let dir = prepare_plugin_process_work_dir(&state_root, self.plugin().id(), &req.id)?;
                materialize_plugin_process_files(&dir, &req.files, &|file| self.plugin_file_open(file))
            })();
            if let Err(err) = placed {
                self.audit(API, "error", vec![("id", GoValue::String(req.id.clone())), ("files", GoValue::Int(req.files.len() as i64))]);
                throwf!("{API}: {err:#}");
            }
        }
        let (id, command) = (req.id.clone(), req.command.clone());
        let result = registry.start(self.plugin().id(), &self.control_generation, req, self.process_owner_stop());
        self.audit(API, if result.is_ok() { "success" } else { "error" }, vec![("id", GoValue::String(id)), ("command", GoValue::String(command))]);
        match result {
            Ok(status) => Ok(hv::to_value(plugin_process_status_value(&status))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `processStatus`.
    pub fn process_status(&self, call: &FunctionCall) -> HostResult<Value> {
        let registry = self.managed_process_registry("process.status")?;
        let id = self.process_id_arg(call)?;
        let status = registry.get(self.plugin().id(), &id).map(|process| process.snapshot()).unwrap_or_else(|| stopped_status(&id));
        Ok(hv::to_value(plugin_process_status_value(&status)))
    }

    /// Go `processList`: the plugin's processes by id.
    pub fn process_list(&self, _call: &FunctionCall) -> HostResult<Value> {
        let registry = self.managed_process_registry("process.list")?;
        let prefix = format!("{}/", self.plugin().id());
        let mut items: Vec<PluginProcessStatus> = registry.mu.lock().entries.iter().filter(|(key, _)| key.starts_with(&prefix)).map(|(_, process)| process.snapshot()).collect();
        items.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(hv::to_value(GoValue::Array(items.iter().map(plugin_process_status_value).collect())))
    }

    /// Go `processLogs`, and `process.logs(id, {since})`: with the `next`
    /// of an earlier call only what came after it.
    pub fn process_logs(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "process.logs";
        let registry = self.managed_process_registry(API)?;
        let id = self.process_id_arg(call)?;
        let since = match call.argument(1).export() {
            GoValue::Nil => None,
            GoValue::Object(options) => match options.get("since") {
                None | Some(GoValue::Nil) => None,
                Some(GoValue::String(text)) => match parse_plugin_process_log_cursor(text) {
                    Some(cursor) => Some(cursor),
                    None => throwf!("{API}: since is not a cursor from process.logs"),
                },
                Some(_) => throwf!("{API}: since is not a cursor from process.logs"),
            },
            _ => throwf!("{API}: options must be an object"),
        };
        let Some(process) = registry.get(self.plugin().id(), &id) else { throwf!("{API}: process not found") };
        // A cursor of another process (or of a previous daemon) starts over.
        let (stdout, stderr) = (&process.stdout, &process.stderr);
        let from = since.filter(|(epoch, out, err)| *epoch == process.log_epoch && *out <= stdout.total() && *err <= stderr.total());
        let reset = since.is_some() && from.is_none();
        let (out_text, out_dropped, out_next) = stdout.read_from(from.map(|(_, out, _)| out));
        let (err_text, err_dropped, err_next) = stderr.read_from(from.map(|(_, _, err)| err));
        Ok(hv::to_value(GoValue::Object(
            [
                ("stdout", GoValue::String(out_text)),
                ("stderr", GoValue::String(err_text)),
                ("truncated", GoValue::Bool(out_dropped || err_dropped)),
                ("next", GoValue::String(plugin_process_log_cursor(process.log_epoch, out_next, err_next))),
                ("reset", GoValue::Bool(reset)),
            ]
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
        )))
    }

    /// Go `processStop`.
    pub fn process_stop(&self, call: &FunctionCall) -> HostResult<Value> {
        let registry = self.managed_process_registry("process.stop")?;
        let id = self.process_id_arg(call)?;
        let status = registry.stop(self.plugin().id(), &id);
        self.audit("process.stop", "success", vec![("id", GoValue::String(id))]);
        Ok(hv::to_value(plugin_process_status_value(&status)))
    }

    /// `process.clearWorkDir(id)`: the process's persistent work directory
    /// removed; `{id, bytes}` with the bytes it held.
    pub fn process_clear_work_dir(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "process.clearWorkDir";
        let registry = self.managed_process_registry(API)?;
        let id = self.process_id_arg(call)?;
        let result = registry.clear_work_dir(self.plugin().id(), &id);
        self.audit(API, if result.is_ok() { "success" } else { "error" }, vec![("id", GoValue::String(id.clone()))]);
        match result {
            Ok(bytes) => Ok(hv::to_value(GoValue::Object(
                [("id".to_string(), GoValue::String(id)), ("bytes".to_string(), GoValue::Int(bytes as i64))].into_iter().collect(),
            ))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `processRestart`.
    pub fn process_restart(&self, call: &FunctionCall) -> HostResult<Value> {
        let registry = self.managed_process_registry("process.restart")?;
        let id = self.process_id_arg(call)?;
        let Some(process) = registry.get(self.plugin().id(), &id) else { throwf!("process.restart: process not found") };
        let status = match process.request_restart() {
            Ok(status) => status,
            Err(err) => throwf!("process.restart: {err:#}"),
        };
        self.audit("process.restart", "success", vec![("id", GoValue::String(id))]);
        Ok(hv::to_value(plugin_process_status_value(&status)))
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests;

#[cfg(test)]
mod log_cursor_tests;
