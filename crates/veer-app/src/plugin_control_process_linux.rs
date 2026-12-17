//! Port of internal/app/plugin_control_process_linux.go and the launch of
//! plugin_process_keeper_linux.go: private process directories (reclaimed
//! after a daemon that was killed), the resource cgroup of a managed
//! process, and the keeper that starts it.

use std::io::BufReader;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use command_fds::{CommandFdExt, FdMapping};

use crate::model::Config;
use crate::plugin_control_exec::plugin_exec_environment;
use crate::plugin_control_process::{PluginManagedProcess, PluginProcessRequest, RunCleanup};
use crate::plugin_control_runtime::Latch;
use crate::plugin_process_keeper::{plugin_process_keeper_executable, PluginKeeperMessage, PluginKeeperRun, PLUGIN_KEEPER_STOP_GRACE, PLUGIN_PROCESS_KEEPER_ARGV0};

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Go `os.MkdirTemp(dir, prefix)`: `<dir>/<prefix><random digits>`, 0700.
pub fn mkdir_temp(dir: &str, prefix: &str) -> Result<String> {
    for _ in 0..10000 {
        let mut raw = [0u8; 4];
        crate::plugin_control_runtime::pending::fill_random(&mut raw)?;
        let path = format!("{dir}/{prefix}{}", u32::from_le_bytes(raw));
        match std::fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return Ok(path),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(anyhow!("{}", veer_gocompat::os::path_error("mkdirtemp", &format!("{dir}/{prefix}*"), &err))),
        }
    }
    Err(anyhow!("mkdirtemp {dir}/{prefix}*: too many attempts"))
}

/// Go `os.CreateTemp(dir, prefix + "*")`: a new 0600 file.
pub fn create_temp_file(dir: &str, prefix: &str) -> Result<String> {
    use std::os::unix::fs::OpenOptionsExt;
    for _ in 0..10000 {
        let mut raw = [0u8; 4];
        crate::plugin_control_runtime::pending::fill_random(&mut raw)?;
        let path = format!("{dir}/{prefix}{}", u32::from_le_bytes(raw));
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
            Ok(_) => return Ok(path),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(anyhow!("{}", veer_gocompat::os::path_error("open", &format!("{dir}/{prefix}*"), &err))),
        }
    }
    Err(anyhow!("createtemp {dir}/{prefix}*: too many attempts"))
}

/// Go `newPluginManagedProcessDirectory`: a private directory under
/// `$TMPDIR/veer-plugin-processes-<euid>`, named after this daemon.
pub fn new_plugin_managed_process_directory() -> Result<String> {
    let root = std::env::temp_dir().join(format!("veer-plugin-processes-{}", euid())).to_string_lossy().into_owned();
    cleanup_plugin_managed_process_directories(&root)?;
    mkdir_temp(&root, &format!("{}-", std::process::id()))
}

/// Go `cleanupPluginBinaryStages`.
pub fn cleanup_plugin_binary_stages(root: &str) -> Result<()> {
    cleanup_plugin_managed_process_directories(root)
}

/// Go `cleanupPluginManagedProcessDirectories`: a daemon killed with
/// SIGKILL runs no cleanup; its directories (`<pid>-...` of a PID that is
/// gone) go on the next start. Live owners and symlinks are left alone.
pub fn cleanup_plugin_managed_process_directories(root: &str) -> Result<()> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(root).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("mkdir", root, &err)))?;
    let info = std::fs::symlink_metadata(root).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("lstat", root, &err)))?;
    if !info.is_dir() || info.uid() != euid() || info.permissions().mode() & 0o077 != 0 {
        return Err(anyhow!("managed process directory must be private and owned by the service user"));
    }
    let mut entries: Vec<(String, bool)> = Vec::new();
    for entry in std::fs::read_dir(root).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("open", root, &err)))? {
        let entry = entry?;
        let is_dir = entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
        entries.push((entry.file_name().to_string_lossy().into_owned(), is_dir));
    }
    entries.sort();
    for (name, is_dir) in entries {
        let Some((pid_text, suffix)) = name.split_once('-') else { continue };
        let Ok(pid) = pid_text.parse::<i32>() else { continue };
        if suffix.is_empty() || pid <= 0 || !is_dir {
            continue;
        }
        let Some(pid) = rustix::process::Pid::from_raw(pid) else { continue };
        if rustix::process::test_kill_process(pid) != Err(rustix::io::Errno::SRCH) {
            continue;
        }
        let path = format!("{root}/{name}");
        std::fs::remove_dir_all(&path).map_err(|err| anyhow!("clean orphan process directory: {}", veer_gocompat::os::path_error("unlinkat", &path, &err)))?;
    }
    Ok(())
}

/// Go `limitPluginManagedProcess`: the keeper joins the process's resource
/// cgroup, which the executable and its descendants inherit. Without
/// cgroup support the limits are skipped unless the sandbox level is
/// "full".
pub fn limit_plugin_managed_process(pid: i64, owner: &str, cfg: Option<&Config>) -> Result<RunCleanup> {
    let Some(cfg) = cfg else { return Ok(Box::new(|| {})) };
    let full = cfg.plugin_minimum_sandbox_level() == crate::plugin_runtime::PLUGIN_SANDBOX_LEVEL_FULL;
    if let Err(err) = crate::plugin_host_sandbox_linux::prepare_plugin_host_resource_limit_root() {
        if full {
            return Err(anyhow!("managed process resource limits: {err:#}"));
        }
        return Ok(Box::new(|| {}));
    }
    let limits = crate::plugin_resource_limits::plugin_host_resource_limits_from_config(Some(cfg));
    let cleanup = match crate::plugin_host_sandbox_linux::attach_plugin_host_resource_limits(pid, owner, &limits) {
        Ok((cleanup, _)) => cleanup,
        Err(err) => {
            if full {
                return Err(anyhow!("managed process resource limits: {err:#}"));
            }
            return Ok(Box::new(|| {}));
        }
    };
    let owner = owner.to_string();
    Ok(Box::new(move || {
        if let Ok(root) = crate::plugin_host_sandbox_linux::plugin_host_cgroup_root_path() {
            let group = format!("{root}/veer-plugins-{}/{owner}", std::process::id());
            if std::fs::write(format!("{group}/cgroup.kill"), b"1").is_ok() {
                await_plugin_cgroup_empty(&group, PLUGIN_KEEPER_STOP_GRACE);
            }
        }
        cleanup.run();
    }))
}

/// Go `awaitPluginCgroupEmpty`: until every task of the cgroup has exited
/// (cgroup.kill only sends SIGKILL), so it can be removed.
pub fn await_plugin_cgroup_empty(group: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match std::fs::read_to_string(format!("{group}/cgroup.events")) {
            Ok(events) if events.contains("populated 1") => std::thread::sleep(Duration::from_millis(10)),
            _ => return,
        }
    }
}

impl PluginManagedProcess {
    /// Go `launch`: starts a keeper, puts it in the process's cgroup, and
    /// only then lets it start the executable, so every descendant
    /// inherits the limits.
    pub fn launch(self: &Arc<Self>, req: &PluginProcessRequest, dir: &str) -> Result<(Arc<PluginKeeperRun>, RunCleanup)> {
        let work_dir = self.prepare_work_dir(req)?;
        let args = crate::plugin_control_process::plugin_process_config_args(req.args.iter(), dir, work_dir.as_deref());
        let executable = plugin_process_keeper_executable()?;
        let (local, remote) = std::os::unix::net::UnixStream::pair().map_err(|err| anyhow!("create process keeper channel: {err}"))?;
        let mut keeper = std::process::Command::new(&executable);
        // Go's nil Stdin/Stdout/Stderr: /dev/null (the keeper reports
        // output over its socket; it must not hold the daemon's streams).
        keeper
            .arg0(PLUGIN_PROCESS_KEEPER_ARGV0)
            .env_clear()
            .envs(plugin_exec_environment())
            .current_dir("/")
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        keeper.fd_mappings(vec![FdMapping { parent_fd: remote.into(), child_fd: 3 }]).map_err(|err| anyhow!("start process keeper: {err}"))?;
        let mut child = keeper.spawn().map_err(|err| anyhow!("start process keeper: {}", veer_gocompat::os::path_error("fork/exec", &executable, &err)))?;
        drop(keeper);
        let keeper_pid = i64::from(child.id());
        let reaped = Arc::new(Latch::default());
        let read_conn = local.try_clone().map_err(|err| anyhow!("open process keeper channel: {err}"))?;
        let run = PluginKeeperRun::new(Some(local), keeper_pid, 0, Some(reaped.clone()));
        std::thread::Builder::new()
            .name("keeper-wait".into())
            .spawn(move || {
                let _ = child.wait();
                reaped.set();
            })
            .expect("spawn process keeper reaper thread");
        {
            let run = run.clone();
            let process = self.clone();
            std::thread::Builder::new()
                .name("keeper-read".into())
                .spawn(move || run.read(BufReader::with_capacity(64 << 10, read_conn), &process.stdout, &process.stderr))
                .expect("spawn process keeper reader thread");
        }
        let limit_cleanup = match limit_plugin_managed_process(keeper_pid, &self.limit_owner, self.limit_config.as_deref()) {
            Ok(cleanup) => cleanup,
            Err(err) => {
                run.kill();
                run.release();
                return Err(err);
            }
        };
        let cleanup_run = run.clone();
        let cleanup: RunCleanup = Box::new(move || cleanup_run.teardown(limit_cleanup));
        let start = PluginKeeperMessage {
            op: "start".into(),
            command: req.command.clone(),
            args: args.into(),
            env: plugin_exec_environment().into_iter().map(|(key, value)| format!("{key}={value}")).collect::<Vec<_>>().into(),
            // The program runs in its work directory, else in the private
            // one that holds its configuration.
            dir: work_dir.unwrap_or_else(|| dir.to_string()),
            stdin: req.stdin.clone(),
            ..Default::default()
        };
        if let Err(err) = run.send(start) {
            cleanup();
            return Err(anyhow!("start executable: {err:#}"));
        }
        if let Err(err) = run.await_start() {
            cleanup();
            return Err(anyhow!("start executable: {err:#}"));
        }
        run.note_core_start();
        let (core_pid, started_at) = run.core();
        {
            let mut st = self.st.lock();
            st.run = Some(run.clone());
            st.status.state = "running".into();
            st.status.pid = core_pid;
            st.status.exit_code = -1;
            st.status.starts += 1;
            st.status.started_at = started_at;
        }
        Ok((run, cleanup))
    }
}
