//! Port of internal/app/plugin_host_sandbox_linux.go: cgroup v2 limits for
//! plugin worker processes and managed processes. Veer creates
//! `<delegated root>/veer-plugins-<pid>/<name>` leaves with memory, PID and
//! CPU limits; when the delegated root has not enabled the controllers,
//! Veer first moves itself (and its children) into
//! `<root>/veer-main-<pid>` so the root can enable them.

use std::io;

use anyhow::{anyhow, Result};
use veer_gocompat::os::PathError;

use crate::gosync::{Mutex, MutexGuard};

pub const PLUGIN_HOST_CGROUP_MOUNT_ROOT: &str = "/sys/fs/cgroup";
pub const PLUGIN_HOST_PROC_SELF_CGROUP_PATH: &str = "/proc/self/cgroup";
pub const PLUGIN_HOST_CGROUP_MEMORY_MAX: i64 = 512 << 20;
pub const PLUGIN_HOST_PROCESS_RSS_MAX: u64 = 224 << 20;

/// Go `pluginHostRequiredCgroupControllers`.
pub const PLUGIN_HOST_REQUIRED_CGROUP_CONTROLLERS: &[&str] = &["memory", "pids", "cpu"];

/// Go `pluginHostCgroupPreparation` (its fields; `err` is the error text,
/// returned anew on every call).
#[derive(Debug, Default)]
pub struct PluginHostCgroupPreparation {
    pub ready: bool,
    pub root: String,
    pub err: Option<String>,
}

static PLUGIN_HOST_CGROUP_PREPARATION: Mutex<PluginHostCgroupPreparation> =
    Mutex::new(PluginHostCgroupPreparation { ready: false, root: String::new(), err: None });

/// Go `pluginHostCgroupPreparation.Lock()` (the process handoff, 3c-11,
/// reads and sets it under the lock).
pub fn plugin_host_cgroup_preparation() -> MutexGuard<'static, PluginHostCgroupPreparation> {
    PLUGIN_HOST_CGROUP_PREPARATION.lock()
}

fn self_pid() -> u32 {
    std::process::id()
}

fn join(parts: &[&str]) -> String {
    veer_gocompat::filepath::join(parts)
}

/// Go `os.ReadFile`.
fn go_read_file(path: &str) -> Result<Vec<u8>, PathError> {
    std::fs::read(path).map_err(|err| PathError::new(if err.kind() == io::ErrorKind::IsADirectory { "read" } else { "open" }, path, err))
}

/// Go `os.WriteFile(path, data, 0o644)`: open (create, truncate), then one
/// write.
fn go_write_file(path: &str, data: &[u8]) -> Result<(), PathError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file =
        std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).open(path).map_err(|err| PathError::new("open", path, err))?;
    file.write_all(data).map_err(|err| PathError::new("write", path, err))
}

fn go_mkdir(path: &str) -> Result<(), PathError> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o755).create(path).map_err(|err| PathError::new("mkdir", path, err))
}

fn go_remove(path: &str) -> Result<(), PathError> {
    match std::fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.raw_os_error() == Some(libc_enotdir()) => std::fs::remove_file(path).map_err(|err| PathError::new("remove", path, err)),
        Err(err) => Err(PathError::new("remove", path, err)),
    }
}

fn libc_enotdir() -> i32 {
    rustix::io::Errno::NOTDIR.raw_os_error()
}

/// Go `os.ReadDir`: the directory's entries, sorted by name.
fn go_read_dir(path: &str) -> Result<Vec<(String, bool)>, PathError> {
    let entries = std::fs::read_dir(path).map_err(|err| PathError::new("open", path, err))?;
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| PathError::new("readdirent", path, err))?;
        let is_dir = entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
        out.push((entry.file_name().to_string_lossy().into_owned(), is_dir));
    }
    out.sort();
    Ok(out)
}

fn is_exist(err: &PathError) -> bool {
    err.err.kind() == io::ErrorKind::AlreadyExists
}

/// What [`attach_plugin_host_resource_limits`] created (Go's cleanup
/// closure): the leaf and the per-daemon parent, removed once the leaf has
/// no processes.
#[derive(Debug, Clone, Default)]
pub struct PluginHostCgroupCleanup {
    group: String,
    base: String,
}

impl PluginHostCgroupCleanup {
    /// Runs Go's cleanup (both removals are best effort).
    pub fn run(&self) {
        if self.group.is_empty() {
            return;
        }
        let _ = go_remove(&self.group);
        let _ = go_remove(&self.base);
    }
}

/// Go `attachPluginHostResourceLimits`: the cgroup leaf `name` under
/// `veer-plugins-<daemon pid>` with the limits, `pid` moved into it. Returns
/// the cleanup and a warning about optional settings that failed.
pub fn attach_plugin_host_resource_limits(
    pid: i64,
    plugin_id: &str,
    limits: &crate::plugin_host_sandbox::PluginHostResourceLimits,
) -> Result<(PluginHostCgroupCleanup, String)> {
    if pid <= 0 || !crate::plugin_manifest::pending::plugin_id_matches(plugin_id) {
        return Err(anyhow!("invalid plugin host resource identity"));
    }
    let mut warnings: Vec<String> = Vec::new();
    let cgroup_root = plugin_host_cgroup_root_path()?;
    if let Err(err) = cleanup_orphan_plugin_host_cgroups_at(&cgroup_root) {
        warnings.push(format!("cleanup orphan plugin cgroups: {err:#}"));
    }
    enable_plugin_host_cgroup_controllers(&cgroup_root, PLUGIN_HOST_REQUIRED_CGROUP_CONTROLLERS)
        .map_err(|err| anyhow!("prepare cgroup v2 root: {err:#}"))?;
    let base = join(&[&cgroup_root, &format!("veer-plugins-{}", self_pid())]);
    let group = join(&[&base, plugin_id]);
    veer_gocompat::os::mkdir_all(&base, 0o755)?;
    let cleanup = PluginHostCgroupCleanup { group: group.clone(), base: base.clone() };
    if let Err(err) = enable_plugin_host_cgroup_controllers(&base, PLUGIN_HOST_REQUIRED_CGROUP_CONTROLLERS) {
        cleanup.run();
        return Err(anyhow!("enable plugin cgroup controllers: {err:#}"));
    }
    for (name, value) in [("memory.max", limits.global_memory_bytes.to_string()), ("pids.max", limits.global_pids.to_string())] {
        if let Err(err) = go_write_file(&join(&[&base, name]), value.as_bytes()) {
            cleanup.run();
            return Err(anyhow!("configure global {name}: {err}"));
        }
    }
    if let Err(err) = go_mkdir(&group) {
        if !is_exist(&err) {
            cleanup.run();
            return Err(err.into());
        }
    }
    for (name, value) in [
        ("memory.max", limits.memory_bytes.to_string()),
        ("pids.max", limits.pids.to_string()),
        ("cpu.max", format!("{} 100000", limits.cpu_percent * 1000)),
    ] {
        if let Err(err) = go_write_file(&join(&[&group, name]), value.as_bytes()) {
            cleanup.run();
            return Err(anyhow!("configure {name}: {err}"));
        }
    }
    if let Err(err) = go_write_file(&join(&[&group, "memory.oom.group"]), b"1") {
        warnings.push(format!("configure optional memory.oom.group: {err}"));
    }
    if let Err(err) = go_write_file(&join(&[&group, "cgroup.procs"]), pid.to_string().as_bytes()) {
        cleanup.run();
        return Err(anyhow!("attach pid to cgroup: {err}"));
    }
    Ok((cleanup, warnings.join("; ")))
}

/// The processes a hot restart hands to this daemon (userspace workers and
/// process keepers), as pid and start time: they are not its descendants
/// but belong to it, with what they started.
static PLUGIN_HOST_ADOPTED_PROCESSES: Mutex<Vec<(i64, u64)>> = Mutex::new(Vec::new());

/// Names a process of the previous daemon as this daemon's own.
pub fn add_plugin_host_adopted_process(pid: i64, start_ticks: u64) {
    if pid > 0 && start_ticks != 0 {
        PLUGIN_HOST_ADOPTED_PROCESSES.lock().push((pid, start_ticks));
    }
}

/// Whether the process is in this daemon's tree or in that of a process it
/// was handed.
fn plugin_host_process_is_own(pid: i64) -> Result<bool> {
    if plugin_host_process_descends_from(pid, self_pid() as i64)? {
        return Ok(true);
    }
    for &(adopted, start_ticks) in PLUGIN_HOST_ADOPTED_PROCESSES.lock().iter() {
        let current = crate::kernel_runtime_hotrestart_linux::kernel_process_start_ticks(adopted);
        if current.is_ok_and(|current| current == start_ticks) && plugin_host_process_descends_from(pid, adopted)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Go `preparePluginHostResourceLimitRoot`: once per process, makes the
/// delegated root able to enable the controllers for Veer's leaves. Go took
/// the processes a hot restart handed over for foreign ones, and then left
/// the plugins without limits.
pub fn prepare_plugin_host_resource_limit_root() -> Result<()> {
    let mut prep = plugin_host_cgroup_preparation();
    if prep.ready {
        return prep.err.clone().map_or(Ok(()), |err| Err(anyhow!(err)));
    }
    prep.ready = true;
    let result = prepare_locked(&mut prep);
    if let Err(err) = &result {
        prep.err = Some(format!("{err:#}"));
    }
    result
}

fn prepare_locked(prep: &mut PluginHostCgroupPreparation) -> Result<()> {
    let root = current_plugin_host_cgroup_root_path()?;
    prep.root = root.clone();
    cleanup_orphan_plugin_host_main_cgroups_at(&root)?;
    let missing = plugin_host_missing_cgroup_controllers(&root, PLUGIN_HOST_REQUIRED_CGROUP_CONTROLLERS)?;
    if missing.is_empty() {
        return Ok(());
    }
    let processes = go_read_file(&join(&[&root, "cgroup.procs"])).map_err(|err| anyhow!("read delegated cgroup processes: {err}"))?;
    let processes = String::from_utf8_lossy(&processes).into_owned();
    let process_ids: Vec<&str> = processes.split_whitespace().collect();
    let self_text = self_pid().to_string();
    let outside = || anyhow!("delegated cgroup contains a process outside the Veer process tree; cannot enable plugin controllers");
    for pid_text in &process_ids {
        let pid: i64 = match pid_text.parse() {
            Ok(pid) if pid > 0 => pid,
            _ => return Err(outside()),
        };
        match plugin_host_process_is_own(pid) {
            Ok(true) => {}
            Ok(false) => return Err(outside()),
            Err(err) if plugin_host_process_unavailable(&err) => continue,
            Err(err) => return Err(anyhow!("inspect delegated cgroup process {pid}: {err:#}")),
        }
    }
    let main_leaf = join(&[&root, &format!("veer-main-{self_text}")]);
    if let Err(err) = go_mkdir(&main_leaf) {
        if !is_exist(&err) {
            return Err(anyhow!("create Veer main cgroup leaf: {err}"));
        }
    }
    let rollback = || {
        for pid_text in &process_ids {
            let _ = go_write_file(&join(&[&root, "cgroup.procs"]), pid_text.as_bytes());
        }
        let _ = go_remove(&main_leaf);
    };
    for pid_text in &process_ids {
        if *pid_text == self_text {
            continue;
        }
        if let Err(err) = go_write_file(&join(&[&main_leaf, "cgroup.procs"]), pid_text.as_bytes()) {
            let err = anyhow::Error::new(err);
            if !plugin_host_process_unavailable(&err) {
                rollback();
                return Err(anyhow!("move Veer child {pid_text} into main cgroup leaf: {err:#}"));
            }
        }
    }
    if let Err(err) = go_write_file(&join(&[&main_leaf, "cgroup.procs"]), self_text.as_bytes()) {
        rollback();
        return Err(anyhow!("move Veer into main cgroup leaf: {err}"));
    }
    if let Err(err) = enable_plugin_host_cgroup_controllers(&root, PLUGIN_HOST_REQUIRED_CGROUP_CONTROLLERS) {
        rollback();
        return Err(anyhow!("enable delegated plugin controllers: {err:#}"));
    }
    Ok(())
}

/// Go `pluginHostProcessDescendsFrom`: walks `PPid` up to 64 levels.
pub fn plugin_host_process_descends_from(mut pid: i64, ancestor: i64) -> Result<bool> {
    if pid <= 0 || ancestor <= 0 {
        return Ok(false);
    }
    for _ in 0..64 {
        if pid <= 0 {
            break;
        }
        if pid == ancestor {
            return Ok(true);
        }
        let data = go_read_file(&format!("/proc/{pid}/status"))?;
        let parent = plugin_host_process_parent(&data).map_err(|err| anyhow!("read parent of process {pid}: {err:#}"))?;
        if parent <= 0 || parent == pid {
            return Ok(false);
        }
        pid = parent;
    }
    Ok(false)
}

/// Go `pluginHostProcessParent`: the `PPid:` of a /proc status file.
pub fn plugin_host_process_parent(status: &[u8]) -> Result<i64> {
    for line in String::from_utf8_lossy(status).split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 2 || fields[0] != "PPid:" {
            continue;
        }
        return match fields[1].parse::<i64>() {
            Ok(parent) if parent >= 0 => Ok(parent),
            _ => Err(anyhow!("invalid PPid value {}", veer_gocompat::fmt::quote(fields[1]))),
        };
    }
    Err(anyhow!("PPid is unavailable"))
}

/// Go `pluginHostProcessUnavailable`: the process is gone (ENOENT or
/// ESRCH anywhere in the chain).
pub fn plugin_host_process_unavailable(err: &anyhow::Error) -> bool {
    let gone = |err: &io::Error| err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error());
    err.chain().any(|cause| {
        cause.downcast_ref::<PathError>().is_some_and(|path| gone(&path.err)) || cause.downcast_ref::<io::Error>().is_some_and(gone)
    })
}

/// Go `pluginHostMissingCgroupControllers`.
pub fn plugin_host_missing_cgroup_controllers(parent: &str, required: &[&str]) -> Result<Vec<String>> {
    let controllers = go_read_file(&join(&[parent, "cgroup.controllers"])).map_err(|err| anyhow!("cgroup v2 is unavailable: {err}"))?;
    let enabled = go_read_file(&join(&[parent, "cgroup.subtree_control"])).map_err(|err| anyhow!("read cgroup subtree controllers: {err}"))?;
    plugin_host_cgroup_controller_changes(&controllers, &enabled, required)
}

/// Go `pluginHostCgroupRootPath`: the prepared root, or the current one.
pub fn plugin_host_cgroup_root_path() -> Result<String> {
    {
        let prep = plugin_host_cgroup_preparation();
        if prep.ready {
            return match &prep.err {
                Some(err) => Err(anyhow!("{err}")),
                None => Ok(prep.root.clone()),
            };
        }
    }
    current_plugin_host_cgroup_root_path()
}

/// Go `currentPluginHostCgroupRootPath`.
pub fn current_plugin_host_cgroup_root_path() -> Result<String> {
    let data = go_read_file(PLUGIN_HOST_PROC_SELF_CGROUP_PATH).map_err(|err| anyhow!("read current cgroup: {err}"))?;
    let root = resolve_plugin_host_cgroup_root(PLUGIN_HOST_CGROUP_MOUNT_ROOT, &data)?;
    let controllers = join(&[&root, "cgroup.controllers"]);
    if let Err(err) = std::fs::metadata(&controllers) {
        return Err(anyhow!("current delegated cgroup is unavailable: {}", veer_gocompat::os::path_error("stat", &controllers, &err)));
    }
    Ok(root)
}

fn pid_is_gone(pid_text: &str) -> bool {
    matches!(std::fs::metadata(format!("/proc/{pid_text}")), Err(err) if err.kind() == io::ErrorKind::NotFound)
}

/// Go `cleanupOrphanPluginHostMainCgroupsAt`: `veer-main-<pid>` leaves of
/// daemons that are gone. One that still holds processes (userspace workers
/// a hot restart handed over) stays until a later daemon finds it empty; Go
/// failed on it.
pub fn cleanup_orphan_plugin_host_main_cgroups_at(cgroup_root: &str) -> Result<()> {
    const PREFIX: &str = "veer-main-";
    for (name, is_dir) in go_read_dir(cgroup_root)? {
        let Some(pid_text) = name.strip_prefix(PREFIX).filter(|_| is_dir) else { continue };
        match pid_text.parse::<i64>() {
            Ok(pid) if pid > 0 && pid != self_pid() as i64 => {}
            _ => continue,
        }
        if !pid_is_gone(pid_text) {
            continue;
        }
        if let Err(err) = go_remove(&join(&[cgroup_root, &name])) {
            if !err.is_not_exist() && err.err.raw_os_error() != Some(rustix::io::Errno::BUSY.raw_os_error()) {
                return Err(anyhow!("cleanup orphan Veer main cgroup {name}: {err}"));
            }
        }
    }
    Ok(())
}

/// Go `resolvePluginHostCgroupRoot`: the unified (`0::`) cgroup of
/// /proc/self/cgroup under the mount root.
pub fn resolve_plugin_host_cgroup_root(mount_root: &str, data: &[u8]) -> Result<String> {
    let mount_root = veer_gocompat::filepath::clean(crate::config::go_trim_space(mount_root));
    if !veer_gocompat::filepath::is_abs(&mount_root) {
        return Err(anyhow!("cgroup mount root must be absolute"));
    }
    for line in String::from_utf8_lossy(data).split('\n') {
        let parts: Vec<&str> = crate::config::go_trim_space(line).splitn(3, ':').collect();
        if parts.len() != 3 || parts[0] != "0" || !parts[1].is_empty() {
            continue;
        }
        let cgroup_path = veer_gocompat::filepath::clean(parts[2]);
        if !veer_gocompat::filepath::is_abs(&cgroup_path) {
            return Err(anyhow!("current unified cgroup path must be absolute"));
        }
        if cgroup_path == "/" {
            return Ok(mount_root);
        }
        // A cleaned absolute path has no leading "..", so the joined root
        // always stays under the mount root (Go's filepath.Rel check).
        let relative = cgroup_path.trim_start_matches('/');
        let root = join(&[&mount_root, relative]);
        if root != mount_root && !root.starts_with(&format!("{}/", mount_root.trim_end_matches('/'))) {
            return Err(anyhow!("current unified cgroup escapes mount root"));
        }
        return Ok(root);
    }
    Err(anyhow!("cgroup v2 unified hierarchy is unavailable"))
}

/// Go `enablePluginHostCgroupControllers`.
pub fn enable_plugin_host_cgroup_controllers(parent: &str, required: &[&str]) -> Result<()> {
    let controllers = go_read_file(&join(&[parent, "cgroup.controllers"])).map_err(|err| anyhow!("cgroup v2 is unavailable: {err}"))?;
    let subtree_path = join(&[parent, "cgroup.subtree_control"]);
    let enabled = go_read_file(&subtree_path).map_err(|err| anyhow!("read cgroup subtree controllers: {err}"))?;
    let missing = plugin_host_cgroup_controller_changes(&controllers, &enabled, required)?;
    if missing.is_empty() {
        return Ok(());
    }
    go_write_file(&subtree_path, missing.join(" ").as_bytes()).map_err(|err| anyhow!("enable cgroup subtree controllers: {err}"))?;
    let enabled = go_read_file(&subtree_path).map_err(|err| anyhow!("verify cgroup subtree controllers: {err}"))?;
    let missing = plugin_host_cgroup_controller_changes(&controllers, &enabled, required)?;
    if let Some(first) = missing.first() {
        return Err(anyhow!("cgroup v2 controller {} was not enabled", first.trim_start_matches('+')));
    }
    Ok(())
}

/// Go `pluginHostCgroupControllerChanges`: the `+controller` entries to
/// write to enable every required controller.
pub fn plugin_host_cgroup_controller_changes(available_data: &[u8], enabled_data: &[u8], required: &[&str]) -> Result<Vec<String>> {
    let available_text = String::from_utf8_lossy(available_data);
    let enabled_text = String::from_utf8_lossy(enabled_data);
    let available: Vec<&str> = available_text.split_whitespace().collect();
    let enabled: Vec<&str> = enabled_text.split_whitespace().collect();
    let mut missing = Vec::with_capacity(required.len());
    for controller in required {
        if !available.contains(controller) {
            return Err(anyhow!("cgroup v2 controller {controller} is unavailable"));
        }
        if !enabled.contains(controller) {
            missing.push(format!("+{controller}"));
        }
    }
    Ok(missing)
}

/// Go `cleanupOrphanPluginHostCgroups`.
pub fn cleanup_orphan_plugin_host_cgroups() -> Result<()> {
    let root = plugin_host_cgroup_root_path()?;
    cleanup_orphan_plugin_host_cgroups_at(&root)
}

/// Go `cleanupOrphanPluginHostCgroupsAt`: `veer-plugins-<pid>` trees of
/// daemons that are gone.
pub fn cleanup_orphan_plugin_host_cgroups_at(cgroup_root: &str) -> Result<()> {
    const PREFIX: &str = "veer-plugins-";
    let mut failures: Vec<String> = Vec::new();
    for (name, is_dir) in go_read_dir(cgroup_root)? {
        let Some(pid_text) = name.strip_prefix(PREFIX).filter(|_| is_dir) else { continue };
        match pid_text.parse::<i64>() {
            Ok(pid) if pid > 0 && pid != self_pid() as i64 => {}
            _ => continue,
        }
        if !pid_is_gone(pid_text) {
            continue;
        }
        let base = join(&[cgroup_root, &name]);
        let children = match go_read_dir(&base) {
            Ok(children) => children,
            Err(err) => {
                failures.push(format!("{name}: {err}"));
                continue;
            }
        };
        for (child, child_is_dir) in children {
            if !child_is_dir {
                continue;
            }
            if let Err(err) = go_remove(&join(&[&base, &child])) {
                if !err.is_not_exist() {
                    failures.push(format!("{name}/{child}: {err}"));
                }
            }
        }
        if let Err(err) = go_remove(&base) {
            if !err.is_not_exist() {
                failures.push(format!("{name}: {err}"));
            }
        }
    }
    if !failures.is_empty() {
        return Err(anyhow!("{}", failures.join("; ")));
    }
    Ok(())
}

/// Go `pluginHostProcessRSS`: `VmRSS` of a process in bytes.
pub fn plugin_host_process_rss(pid: i64) -> Result<u64> {
    let data = go_read_file(&format!("/proc/{pid}/status"))?;
    for line in String::from_utf8_lossy(&data).split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 || fields[0] != "VmRSS:" {
            continue;
        }
        let kilobytes = veer_gocompat::strconv::parse_uint(fields[1], 10, 64).map_err(|err| anyhow!("{err}"))?;
        return Ok(kilobytes << 10);
    }
    Err(anyhow!("VmRSS is unavailable"))
}

#[cfg(test)]
mod tests;
