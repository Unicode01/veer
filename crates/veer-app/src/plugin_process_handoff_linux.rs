//! Port of internal/app/plugin_process_handoff_linux.go: managed processes
//! survive a hot restart through their keepers. The old daemon arms each
//! keeper with a one-time abstract socket and token, records them in a
//! private file (`<metadata state root>/plugin-processes/handoff.json`,
//! Go's format), and moves the processes out of its resource cgroups; the
//! successor attaches, reapplies the limits and waits for the plugin to
//! claim each process by starting the same specification.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use veer_gocompat::json;
use veer_gocompat::log;
use veer_gocompat::time::GoTime;

use crate::model::Config;
pub use crate::model::{PluginProcessHandoffRecord, PluginProcessHandoffState};
use crate::plugin_control_process::{
    plugin_managed_process_limit_owner, plugin_process_id_matches, ManagedProcessSpec, ManagedProcessState, PluginManagedProcess, PluginProcessRegistry,
    PluginProcessStatus, RunCleanup,
};
use crate::plugin_control_runtime::PluginControlRuntime;
use crate::plugin_process_keeper::{dial_plugin_keeper, PluginKeeperRun, PLUGIN_KEEPER_ADOPT_WAIT};

pub const PLUGIN_PROCESS_HANDOFF_FORMAT_VERSION: i64 = 1;
pub const PLUGIN_PROCESS_HANDOFF_MAX_BYTES: u64 = 1 << 20;
pub const PLUGIN_PROCESS_HANDOFF_LEAF: &str = "veer-handoff";

/// Go `pluginProcessClaimDeadline` (ms): how long an adopted process waits
/// for its plugin; tests shorten it.
pub static PLUGIN_PROCESS_CLAIM_DEADLINE_MS: AtomicU64 = AtomicU64::new(2 * 60 * 1000);

/// Go `pluginProcessHandoffTokenPattern`: `^[0-9a-f]{32,64}$`.
fn handoff_token_matches(token: &str) -> bool {
    (32..=64).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Go `pluginProcessHandoff`.
pub struct PluginProcessHandoff {
    pub registry: Arc<PluginProcessRegistry>,
    pub records: Vec<PluginProcessHandoffRecord>,
}

/// Go `pluginProcessHandoffPath`.
pub fn plugin_process_handoff_path() -> String {
    crate::kernel_runtime_hotrestart_linux::kernel_metadata_state_root().join("plugin-processes").join("handoff.json").to_string_lossy().into_owned()
}

fn random_hex(bytes: usize) -> Result<String> {
    let mut data = vec![0u8; bytes];
    crate::plugin_control_runtime::pending::fill_random(&mut data)?;
    Ok(data.iter().map(|b| format!("{b:02x}")).collect())
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Go `handOffPluginProcesses`: arms every running managed process for the
/// successor (before the control runtime closes, which would stop them).
pub fn hand_off_plugin_processes(rt: &dyn PluginControlRuntime) -> Option<PluginProcessHandoff> {
    let registry = rt.as_plugin_control_manager()?.ext.process_registry.clone()?;
    let records = registry.hand_off(PLUGIN_KEEPER_ADOPT_WAIT);
    if records.is_empty() {
        return None;
    }
    if let Err(err) = write_plugin_process_handoff(&records) {
        log::printf!("plugin processes: handoff unavailable, stopping them: {:#}", err);
        registry.cancel_hand_off(&records);
        return None;
    }
    log::printf!("plugin processes: handed {} process(es) to the successor", records.len());
    Some(PluginProcessHandoff { registry, records })
}

impl PluginProcessRegistry {
    /// Go `handOff`: detaches each running process's keeper (in key order).
    pub fn hand_off(&self, wait: Duration) -> Vec<PluginProcessHandoffRecord> {
        let mut entries: Vec<(String, Arc<PluginManagedProcess>)> = self.mu.lock().entries.iter().map(|(key, process)| (key.clone(), process.clone())).collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut records = Vec::new();
        for (key, process) in entries {
            let owner = key.split_once('/').map(|(owner, _)| owner.to_string()).unwrap_or_default();
            let (run, status, restarts, restart, stop_timeout) = {
                let st = process.st.lock();
                (st.run.clone(), st.status.clone(), st.restarts, st.restart_policy.clone(), st.stop_timeout)
            };
            let Some(run) = run.filter(|_| status.state == "running") else { continue };
            let Ok(ticks) = crate::kernel_runtime_hotrestart_linux::kernel_process_start_ticks(run.keeper_pid) else { continue };
            let Ok(name) = random_hex(16) else { continue };
            let Ok(token) = random_hex(32) else { continue };
            let socket = format!("veer-keeper-{name}");
            if let Err(err) = run.detach(&socket, &token, wait) {
                log::printf!("plugin processes: {} stays with this daemon: {:#}", key, err);
                continue;
            }
            process.st.lock().handed_off = true;
            records.push(PluginProcessHandoffRecord {
                owner,
                id: status.id.clone(),
                fingerprint: hex(&process.fingerprint),
                command: process.command.clone(),
                restart,
                max_restarts: process.max_restarts,
                stop_timeout_ms: stop_timeout.as_millis() as i64,
                starts: status.starts,
                restarts,
                started_at: status.started_at,
                keeper_pid: run.keeper_pid,
                keeper_start_ticks: ticks,
                socket,
                token,
                limit_owner: process.limit_owner.clone(),
            });
        }
        records
    }

    /// Go `cancelHandOff`: armed processes return to normal supervision
    /// (their keepers are still connected).
    pub fn cancel_hand_off(&self, records: &[PluginProcessHandoffRecord]) {
        for record in records {
            if let Some(process) = self.get(&record.owner, &record.id) {
                process.st.lock().handed_off = false;
            }
        }
    }

    /// Go `adoptHandedOffProcesses`: attaches to the keepers the previous
    /// daemon handed off. The file is consumed either way; keepers nobody
    /// attaches to stop their processes once their wait expires.
    pub fn adopt_handed_off_processes(&self) {
        let path = plugin_process_handoff_path();
        let state = read_plugin_process_handoff(&path);
        let _ = std::fs::remove_file(&path);
        let state = match state {
            Err(err) => {
                log::printf!("plugin processes: ignore handoff: {:#}", err);
                return;
            }
            Ok(None) => return,
            Ok(Some(state)) => state,
        };
        // All of them first: a keeper is in the delegated root if the
        // previous daemon had no limits.
        for record in state.processes.iter() {
            crate::plugin_host_sandbox_linux::add_plugin_host_adopted_process(record.keeper_pid, record.keeper_start_ticks);
        }
        let mut adopted = 0;
        for record in state.processes.iter() {
            if let Err(err) = self.adopt_handed_off_process(record) {
                log::printf!("plugin processes: {}/{} not adopted: {:#}", record.owner, record.id, err);
                continue;
            }
            adopted += 1;
        }
        if adopted > 0 {
            log::printf!("plugin processes: adopted {} process(es) from the previous daemon", adopted);
        }
    }

    /// Go `adoptHandedOffProcess`.
    pub fn adopt_handed_off_process(&self, record: &PluginProcessHandoffRecord) -> Result<()> {
        if !crate::plugin_runtime::plugin_id_matches(&record.owner)
            || !plugin_process_id_matches(&record.id)
            || !handoff_token_matches(&record.token)
            || !record.socket.starts_with("veer-keeper-")
            || record.keeper_pid <= 0
            || record.limit_owner != plugin_managed_process_limit_owner(&format!("{}/{}", record.owner, record.id))
        {
            return Err(anyhow!("invalid record"));
        }
        let fingerprint = decode_hex(&record.fingerprint).filter(|fingerprint| fingerprint.len() == 32).ok_or_else(|| anyhow!("invalid fingerprint"))?;
        match crate::kernel_runtime_hotrestart_linux::kernel_process_start_ticks(record.keeper_pid) {
            Ok(ticks) if ticks == record.keeper_start_ticks => {}
            _ => return Err(anyhow!("keeper is gone")),
        }
        let (run, attached, reader) = dial_plugin_keeper(&record.socket, &record.token, record.keeper_pid, record.keeper_start_ticks)?;
        if !attached.running {
            run.release();
            return Err(anyhow!("process exited during the restart"));
        }
        let key = format!("{}/{}", record.owner, record.id);
        let mut state = ManagedProcessState::new(
            PluginProcessStatus { id: record.id.clone(), state: "running".into(), pid: attached.pid, starts: record.starts, exit_code: -1, started_at: record.started_at },
            "",
            &record.restart,
            Duration::from_millis(record.stop_timeout_ms.max(0) as u64),
            &record.owner,
        );
        state.adopted = true;
        state.restarts = record.restarts;
        state.run = Some(run.clone());
        state.set_awaiting_claim();
        let process = PluginManagedProcess::new(
            ManagedProcessSpec {
                fingerprint: fingerprint.try_into().expect("32 bytes"),
                command: record.command.clone(),
                max_restarts: record.max_restarts,
                limit_owner: record.limit_owner.clone(),
                limit_config: self.cfg.clone(),
                state,
            },
            self.self_ref.clone(),
        );
        process.stdout.write(&attached.stdout);
        process.stderr.write(&attached.stderr);
        {
            let run = run.clone();
            let process = process.clone();
            std::thread::Builder::new()
                .name("keeper-read".into())
                .spawn(move || run.read(reader, &process.stdout, &process.stderr))
                .expect("spawn process keeper reader thread");
        }
        let limit_cleanup = adopt_plugin_managed_process_limits(record.keeper_pid, &record.limit_owner, self.cfg.as_deref());
        let cleanup_run = run.clone();
        let cleanup: RunCleanup = Box::new(move || cleanup_run.teardown(limit_cleanup));
        {
            let mut st = self.mu.lock();
            if st.closed || st.entries.contains_key(&key) {
                drop(st);
                let timeout = process.st.lock().stop_timeout;
                run.stop(timeout);
                cleanup();
                return Err(anyhow!("process id is already in use"));
            }
            st.entries.insert(key.clone(), process.clone());
        }
        let registry = self.self_ref.upgrade().ok_or_else(|| anyhow!("process registry is closed"))?;
        let deadline = Duration::from_millis(PLUGIN_PROCESS_CLAIM_DEADLINE_MS.load(Ordering::Relaxed));
        std::thread::Builder::new()
            .name("keeper-claim".into())
            .spawn(move || registry.await_claim(&key, &process, cleanup, deadline))
            .expect("spawn adopted process thread");
        Ok(())
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok()).collect()
}

/// Go `writePluginProcessHandoff`: the records in a private file, written
/// atomically.
pub fn write_plugin_process_handoff(records: &[PluginProcessHandoffRecord]) -> Result<()> {
    let path = plugin_process_handoff_path();
    let dir = std::path::Path::new(&path).parent().map(|dir| dir.to_string_lossy().into_owned()).unwrap_or_default();
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let data = json::marshal(&PluginProcessHandoffState {
        format_version: PLUGIN_PROCESS_HANDOFF_FORMAT_VERSION,
        owner_pid: i64::from(std::process::id()),
        created_at: GoTime::now().utc(),
        processes: records.to_vec().into(),
    })?;
    let tmp = crate::plugin_control_process_linux::create_temp_file(&dir, ".handoff-")?;
    let result = (|| -> Result<()> {
        let mut file = std::fs::OpenOptions::new().write(true).open(&tmp)?;
        std::io::Write::write_all(&mut file, &data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &path)?;
        Ok(())
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

impl PluginProcessHandoff {
    /// Go `finalize`: after the plugin hosts stopped, the handed-off
    /// processes move into controller-free leaves and the delegated root
    /// gives up its controllers (systemd can only place the successor in
    /// it then). If that is impossible they are killed instead.
    pub fn finalize(&self) -> Result<()> {
        if self.records.is_empty() {
            return Ok(());
        }
        if let Err(err) = release_plugin_process_handoff_cgroups(&self.records) {
            for record in &self.records {
                PluginKeeperRun::detached_handle(record.keeper_pid, record.keeper_start_ticks, 0, 0).kill();
            }
            let _ = std::fs::remove_file(plugin_process_handoff_path());
            return Err(anyhow!("release cgroups for handed-off processes, stopped them instead: {err:#}"));
        }
        Ok(())
    }
}

/// Go `preparedPluginHostCgroupRoot`: the delegated root whose controllers
/// this daemon enabled.
pub fn prepared_plugin_host_cgroup_root() -> Option<String> {
    let prep = crate::plugin_host_sandbox_linux::plugin_host_cgroup_preparation();
    (prep.ready && prep.err.is_none() && !prep.root.is_empty()).then(|| prep.root.clone())
}

/// Handed-over userspace workers need the same of the delegated root as
/// [`PluginProcessHandoff::finalize`]: they stay in the cgroup, and systemd
/// places no successor in a root with controllers (the unit fails with
/// 219/CGROUP). Go only did it for handed-off plugin processes.
pub fn release_plugin_host_cgroup_controllers() -> Result<()> {
    release_plugin_process_handoff_cgroups(&[])
}

/// Go `releasePluginProcessHandoffCgroups`.
pub fn release_plugin_process_handoff_cgroups(records: &[PluginProcessHandoffRecord]) -> Result<()> {
    let Some(root) = prepared_plugin_host_cgroup_root() else { return Ok(()) };
    match std::fs::read_to_string(format!("{root}/cgroup.subtree_control")) {
        Ok(enabled) if !enabled.trim().is_empty() => {}
        _ => return Ok(()),
    }
    for record in records {
        let Ok(source) = plugin_process_cgroup_path(record.keeper_pid) else { continue };
        if !plugin_cgroup_within(&root, &source) {
            continue;
        }
        let target = format!("{root}/{PLUGIN_PROCESS_HANDOFF_LEAF}/{}", record.limit_owner);
        if source == target {
            continue;
        }
        std::fs::create_dir_all(&target)?;
        move_plugin_process_tree(&source, &target, record.keeper_pid)?;
        let parent = std::path::Path::new(&source).parent().and_then(|parent| parent.file_name()).map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        if parent.starts_with("veer-plugins-") {
            let _ = std::fs::remove_dir(&source);
        }
    }
    let base = format!("{root}/veer-plugins-{}", std::process::id());
    if let Ok(children) = std::fs::read_dir(&base) {
        // A worker that is still exiting keeps its leaf (Go failed on it):
        // the leaf needs no removal, the tree must only hold no controller.
        for child in children.flatten() {
            if child.file_type().is_ok_and(|kind| kind.is_dir()) {
                let _ = std::fs::remove_dir(child.path());
            }
        }
        if std::fs::remove_dir(&base).is_err_and(|err| err.kind() != std::io::ErrorKind::NotFound) {
            disable_cgroup_controllers(&base).map_err(|err| anyhow!("{base}: {err:#}"))?;
        }
    }
    disable_cgroup_controllers(&root)
}

/// Disables every controller the cgroup enables for its children.
fn disable_cgroup_controllers(path: &str) -> Result<()> {
    let control = format!("{path}/cgroup.subtree_control");
    let enabled = match std::fs::read_to_string(&control) {
        Ok(enabled) => enabled,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(anyhow!("read {control}: {err}")),
    };
    let disable: Vec<String> = enabled.split_whitespace().map(|controller| format!("-{controller}")).collect();
    if disable.is_empty() {
        return Ok(());
    }
    std::fs::write(&control, disable.join(" ")).map_err(|err| anyhow!("disable delegated controllers: {err}"))?;
    match std::fs::read_to_string(&control) {
        Ok(remaining) if remaining.trim().is_empty() => Ok(()),
        Ok(remaining) => Err(anyhow!("delegated controllers remain enabled: {}", veer_gocompat::fmt::quote(remaining.trim()))),
        Err(_) => Err(anyhow!("delegated controllers remain enabled: \"\"")),
    }
}

/// Go `pluginProcessCgroupPath`.
pub fn plugin_process_cgroup_path(pid: i64) -> Result<String> {
    let data = std::fs::read(format!("/proc/{pid}/cgroup"))?;
    crate::plugin_host_sandbox_linux::resolve_plugin_host_cgroup_root(crate::plugin_host_sandbox_linux::PLUGIN_HOST_CGROUP_MOUNT_ROOT, &data)
}

/// Go `pluginCgroupWithin`: `path` strictly beneath `root`.
pub fn plugin_cgroup_within(root: &str, path: &str) -> bool {
    // Go's filepath.Rel of two clean absolute paths: beneath means a
    // longer path under root's prefix.
    let root = veer_gocompat::filepath::clean(root);
    let path = veer_gocompat::filepath::clean(path);
    let prefix = if root == "/" { "/".to_string() } else { format!("{root}/") };
    path != root && path.starts_with(&prefix)
}

/// Go `movePluginProcessTree`: the keeper and its descendants (which may
/// share a cgroup with unrelated processes) into `target`.
pub fn move_plugin_process_tree(source: &str, target: &str, keeper_pid: i64) -> Result<()> {
    let data = std::fs::read_to_string(format!("{source}/cgroup.procs"))?;
    for field in data.split_whitespace() {
        let Ok(pid) = field.parse::<i64>() else { continue };
        if pid <= 0 {
            continue;
        }
        if !crate::plugin_host_sandbox_linux::plugin_host_process_descends_from(pid, keeper_pid).unwrap_or(false) {
            continue;
        }
        if let Err(err) = std::fs::write(format!("{target}/cgroup.procs"), field) {
            let err = anyhow::Error::new(err);
            if !crate::plugin_host_sandbox_linux::plugin_host_process_unavailable(&err) {
                return Err(anyhow!("move process {pid}: {err:#}"));
            }
        }
    }
    Ok(())
}

/// Go `readPluginProcessHandoff`: None without a file.
pub fn read_plugin_process_handoff(path: &str) -> Result<Option<PluginProcessHandoffState>> {
    let info = match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(anyhow!("{}", veer_gocompat::os::path_error("lstat", path, &err))),
        Ok(info) => info,
    };
    if !info.is_file() || info.permissions().mode() & 0o077 != 0 || info.uid() != rustix::process::geteuid().as_raw() || info.len() > PLUGIN_PROCESS_HANDOFF_MAX_BYTES {
        return Err(anyhow!("handoff file must be a private regular file owned by the service user"));
    }
    let data = std::fs::read(path)?;
    let mut state = PluginProcessHandoffState::default();
    json::unmarshal(&data, &mut state).map_err(|err| anyhow!("{err}"))?;
    if state.format_version != PLUGIN_PROCESS_HANDOFF_FORMAT_VERSION || state.processes.len() > 32 {
        return Err(anyhow!("unsupported handoff format"));
    }
    Ok(Some(state))
}

/// Go `adoptPluginManagedProcessLimits`: the adopted keeper and its
/// descendants join this daemon's resource cgroup; without limits they
/// stay where the previous daemon left them, and that leaf goes once they
/// have exited.
pub fn adopt_plugin_managed_process_limits(keeper_pid: i64, owner: &str, cfg: Option<&Config>) -> RunCleanup {
    // Preparing the root may move the process: read its cgroup after that.
    if cfg.is_some() {
        let _ = crate::plugin_host_sandbox_linux::prepare_plugin_host_resource_limit_root();
    }
    let source = plugin_process_cgroup_path(keeper_pid).ok();
    let remove_handoff_leaf = {
        let source = source.clone();
        move || {
            let Some(source) = &source else { return };
            let path = std::path::Path::new(source);
            if path.parent().and_then(|parent| parent.file_name()).is_some_and(|name| name == PLUGIN_PROCESS_HANDOFF_LEAF) {
                let _ = std::fs::remove_dir(path);
                if let Some(parent) = path.parent() {
                    let _ = std::fs::remove_dir(parent);
                }
            }
        }
    };
    let cleanup = match crate::plugin_control_process_linux::limit_plugin_managed_process(keeper_pid, owner, cfg) {
        Ok(cleanup) => cleanup,
        Err(err) => {
            log::printf!("plugin processes: adopted process keeps its previous cgroup: {:#}", err);
            return Box::new(remove_handoff_leaf);
        }
    };
    if let Some(source) = &source {
        if let Ok(target) = plugin_process_cgroup_path(keeper_pid) {
            if target != *source {
                if let Err(err) = move_plugin_process_tree(source, &target, keeper_pid) {
                    log::printf!("plugin processes: move adopted process tree: {:#}", err);
                }
            }
        }
    }
    remove_handoff_leaf();
    Box::new(move || {
        cleanup();
        remove_handoff_leaf();
    })
}

#[cfg(test)]
mod tests;
