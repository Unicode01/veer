//! Port of internal/app/userspace_hotrestart.go,
//! userspace_hotrestart_linux.go and userspace_hotrestart_other.go: the
//! hand-off of running user-space worker processes across a daemon hot
//! restart (`<socket dir>/userspace-workers.json`), their adoption by the
//! next daemon (Go or Rust: the file is the contract), and the slot checks
//! of the monitor.
//!
//! `prepare`, `load` and the stop of unclaimed processes block (file I/O,
//! `/proc`, up to 3 s of polling per process): call them from a blocking
//! thread.

use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use veer_gocompat::filepath;
use veer_gocompat::log;
use veer_gocompat::time::GoTime;

use crate::model::UserspaceWorkerHandoffRecord;
use crate::procmgr::{PmState, ProcessManager, WorkerInfo, WorkerProcess, USERSPACE_WORKER_RECONNECT_GRACE, WORKER_KIND_RANGE, WORKER_KIND_RULE, WORKER_KIND_SHARED};

pub const USERSPACE_WORKER_HANDOFF_FORMAT_VERSION: i64 = 1;
pub const USERSPACE_WORKER_HANDOFF_FILE_NAME: &str = "userspace-workers.json";
/// Go `userspaceWorkerHandoffMaxBytes`.
pub const USERSPACE_WORKER_HANDOFF_MAX_BYTES: u64 = 1 << 20;

/// Go `userspaceWorkerHandoffKey`: a worker slot.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UserspaceWorkerHandoffKey {
    pub kind: String,
    pub index: i64,
}

/// Go `userspaceWorkerHandoffPath`: next to the control socket.
pub fn userspace_worker_handoff_path(sock_path: &str) -> String {
    if sock_path.is_empty() {
        return String::new();
    }
    filepath::join(&[&filepath::dir(sock_path), USERSPACE_WORKER_HANDOFF_FILE_NAME])
}

/// Go `userspaceWorkerKey`: the shared proxy is always index 0.
pub fn userspace_worker_key(kind: &str, index: i64) -> Result<UserspaceWorkerHandoffKey> {
    match kind {
        WORKER_KIND_RULE | WORKER_KIND_RANGE => {
            if index < 0 {
                return Err(anyhow!("invalid {kind} worker index {index}"));
            }
            Ok(UserspaceWorkerHandoffKey { kind: kind.to_string(), index })
        }
        WORKER_KIND_SHARED => Ok(UserspaceWorkerHandoffKey { kind: kind.to_string(), index: 0 }),
        _ => Err(anyhow!("unsupported worker kind {}", veer_gocompat::fmt::quote(kind))),
    }
}

/// Go `restorePreservedWorkerLocked` on the preserved records: a slot
/// being (re)created for `(kind, index)` claims its record.
pub fn restore_preserved_worker(preserved: &mut BTreeMap<UserspaceWorkerHandoffKey, UserspaceWorkerHandoffRecord>, wi: &mut WorkerInfo) -> bool {
    if preserved.is_empty() {
        return false;
    }
    let Ok(key) = userspace_worker_key(&wi.kind, wi.worker_index) else { return false };
    match preserved.get(&key) {
        Some(record) if record.pid > 0 && record.start_ticks != 0 => {}
        _ => return false,
    }
    let record = preserved.remove(&key).expect("present");
    wi.process = Some(WorkerProcess { pid: record.pid });
    wi.process_start_ticks = record.start_ticks;
    wi.adopted_process = true;
    wi.binary_hash = record.binary_hash;
    wi.last_start = GoTime::now();
    true
}

impl PmState {
    /// Go `(*ProcessManager).restorePreservedWorkerLocked(wi)` (with `mu`
    /// held; `wi` is a slot not yet stored in the state).
    pub fn restore_preserved_worker_locked(&mut self, wi: &mut WorkerInfo) -> bool {
        restore_preserved_worker(&mut self.workers.preserved_workers, wi)
    }
}

fn sort_records(records: &mut [UserspaceWorkerHandoffRecord]) {
    records.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.index.cmp(&b.index)));
}

impl ProcessManager {
    /// Go `stopUnclaimedPreservedWorkers`: after the initial reconcile,
    /// the records no slot claimed are stopped (SIGTERM, 3 s, SIGKILL).
    /// Blocks.
    pub fn stop_unclaimed_preserved_workers(&self) {
        let mut records: Vec<UserspaceWorkerHandoffRecord> = std::mem::take(&mut self.state.lock().workers.preserved_workers).into_values().collect();
        sort_records(&mut records);
        if !records.is_empty() {
            log::printf!("userspace worker handoff: stopping {} unclaimed process(es)", records.len());
        }
        for record in &records {
            stop_userspace_handoff_process(record, std::time::Duration::from_secs(3));
        }
    }
}

/// Go `refreshAdoptedWorkerProcess`: an adopted process that is gone (or
/// whose pid was reused) leaves its slot.
pub fn refresh_adopted_worker_process(wi: &mut WorkerInfo) {
    if !wi.adopted_process {
        return;
    }
    let Some(process) = wi.process else { return };
    if userspace_worker_process_identity_alive(process.pid, wi.process_start_ticks) {
        return;
    }
    wi.process = None;
    wi.process_start_ticks = 0;
    wi.adopted_process = false;
    wi.running = false;
}

/// Go `userspaceWorkerControlReady`.
pub fn userspace_worker_control_ready(wi: Option<&WorkerInfo>) -> bool {
    wi.is_some_and(|wi| wi.conn.is_some())
}

/// Go `shouldStartMissingUserspaceWorker`: a slot without process or
/// connection starts a worker once the daemon is ready and the reconnect
/// grace since the last start passed.
pub fn should_start_missing_userspace_worker(wi: Option<&WorkerInfo>, now: &GoTime, ready: bool) -> bool {
    let Some(wi) = wi else { return false };
    if !ready || wi.starting || wi.process.is_some() || wi.conn.is_some() {
        return false;
    }
    now.sub(&wi.last_start) > USERSPACE_WORKER_RECONNECT_GRACE
}

/// Go's `%#o` of a permission value.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn go_octal(mode: u32) -> String {
    if mode == 0 {
        "0".to_string()
    } else {
        format!("0{mode:o}")
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, Result};
    use veer_gocompat::filepath;
    use veer_gocompat::json::GoSlice;
    use veer_gocompat::os::{path_error, LinkError};
    use veer_gocompat::time::GoTime;

    use super::{
        go_octal, sort_records, userspace_worker_handoff_path, userspace_worker_key, UserspaceWorkerHandoffKey, USERSPACE_WORKER_HANDOFF_FORMAT_VERSION,
        USERSPACE_WORKER_HANDOFF_MAX_BYTES,
    };
    use crate::kernel_runtime_hotrestart_linux::kernel_process_start_ticks;
    use crate::model::{UserspaceWorkerHandoffRecord, UserspaceWorkerHandoffState};
    use crate::procmgr::{WorkerId, WorkerInfo};

    /// Go `prepareUserspaceWorkerHandoff(sockPath, workers)`: records every
    /// worker with a process (its pid and start time; a worker that has a
    /// connection but no process, or whose adopted pid was reused, aborts
    /// the hand-off) and publishes the file atomically (0600 in a 0700
    /// directory). Returns the ids of the preserved workers; with none the
    /// file is removed.
    pub fn prepare_userspace_worker_handoff(sock_path: &str, workers: &[&WorkerInfo]) -> Result<Vec<WorkerId>> {
        let path = userspace_worker_handoff_path(sock_path);
        if path.is_empty() {
            return Err(anyhow!("userspace worker handoff path is empty"));
        }
        let mut records = Vec::with_capacity(workers.len());
        let mut preserved = Vec::with_capacity(workers.len());
        let mut seen = BTreeSet::new();
        for wi in workers {
            if wi.process.is_none() && wi.conn.is_none() {
                continue;
            }
            let key = userspace_worker_key(&wi.kind, wi.worker_index)?;
            if seen.contains(&key) {
                return Err(anyhow!("duplicate userspace worker handoff slot {}[{}]", key.kind, key.index));
            }
            let pid = match wi.process {
                Some(process) if process.pid > 0 => process.pid,
                _ => return Err(anyhow!("{} worker[{}] has no process identity", key.kind, key.index)),
            };
            let start_ticks = kernel_process_start_ticks(pid).map_err(|err| anyhow!("read {} worker[{}] process identity: {err:#}", key.kind, key.index))?;
            if wi.adopted_process && wi.process_start_ticks != 0 && wi.process_start_ticks != start_ticks {
                return Err(anyhow!("{} worker[{}] pid {pid} was reused", key.kind, key.index));
            }
            records.push(UserspaceWorkerHandoffRecord { kind: key.kind.clone(), index: key.index, pid, start_ticks, binary_hash: wi.binary_hash.clone() });
            seen.insert(key);
            preserved.push(wi.id);
        }
        if records.is_empty() {
            remove_userspace_worker_handoff(sock_path);
            return Ok(Vec::new());
        }
        sort_records(&mut records);
        let state = UserspaceWorkerHandoffState {
            format_version: USERSPACE_WORKER_HANDOFF_FORMAT_VERSION,
            owner_pid: std::process::id() as i64,
            created_at: GoTime::now().utc(),
            workers: GoSlice::from_vec(records),
        };
        let data = veer_gocompat::json::marshal(&state).map_err(|err| anyhow!("marshal userspace worker handoff: {err}"))?;
        write_handoff_file(&path, &data)?;
        Ok(preserved)
    }

    /// The publish of [`prepare_userspace_worker_handoff`].
    pub fn write_handoff_file(path: &str, data: &[u8]) -> Result<()> {
        let dir = filepath::dir(path);
        veer_gocompat::os::mkdir_all(&dir, 0o700).map_err(|err| anyhow!("create userspace worker handoff directory: {err}"))?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|err| anyhow!("secure userspace worker handoff directory: {}", path_error("chmod", &dir, &err)))?;
        let (mut tmp, tmp_path) = veer_gocompat::os::create_temp(&dir, ".userspace-workers-*").map_err(|err| anyhow!("create userspace worker handoff temp file: {err}"))?;
        let result = (|| -> Result<()> {
            tmp.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|err| anyhow!("secure userspace worker handoff temp file: {}", path_error("chmod", &tmp_path, &err)))?;
            tmp.write_all(data).map_err(|err| anyhow!("write userspace worker handoff: {}", path_error("write", &tmp_path, &err)))?;
            tmp.sync_all().map_err(|err| anyhow!("sync userspace worker handoff: {}", path_error("sync", &tmp_path, &err)))?;
            drop(tmp);
            std::fs::rename(&tmp_path, path).map_err(|err| anyhow!("publish userspace worker handoff: {}", LinkError::new("rename", &tmp_path, path, err)))?;
            Ok(())
        })();
        let _ = std::fs::remove_file(&tmp_path);
        result
    }

    /// Go `loadUserspaceWorkerHandoff(sockPath, enabled)`: the records of
    /// processes that still run with the recorded start time. Without
    /// `enabled` (no hot-restart marker) the file is removed. The file is
    /// rejected as a whole if it is not a private regular file of this
    /// user, too large, malformed, of another format, or has bad records.
    pub fn load_userspace_worker_handoff(sock_path: &str, enabled: bool) -> Result<BTreeMap<UserspaceWorkerHandoffKey, UserspaceWorkerHandoffRecord>> {
        let path = userspace_worker_handoff_path(sock_path);
        if path.is_empty() {
            return Ok(BTreeMap::new());
        }
        if !enabled {
            let _ = std::fs::remove_file(&path);
            return Ok(BTreeMap::new());
        }
        let info = match std::fs::symlink_metadata(&path) {
            Ok(info) => info,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(err) => return Err(anyhow!("inspect userspace worker handoff: {}", path_error("lstat", &path, &err))),
        };
        if !info.file_type().is_file() {
            return Err(anyhow!("userspace worker handoff is not a regular file"));
        }
        let perm = info.mode() & 0o777;
        if perm & 0o077 != 0 {
            return Err(anyhow!("userspace worker handoff permissions are {}, want no group or other access", go_octal(perm)));
        }
        let euid = rustix::process::geteuid().as_raw();
        if info.uid() != euid {
            return Err(anyhow!("userspace worker handoff owner uid is {}, want {euid}", info.uid()));
        }
        if info.len() > USERSPACE_WORKER_HANDOFF_MAX_BYTES {
            return Err(anyhow!("userspace worker handoff is too large: {} bytes", info.len()));
        }
        let data = std::fs::read(&path).map_err(|err| anyhow!("read userspace worker handoff: {}", path_error("open", &path, &err)))?;
        decode_userspace_worker_handoff(&data, |pid, ticks| kernel_process_start_ticks(pid).is_ok_and(|current| current == ticks))
    }

    /// The parse and validation of [`load_userspace_worker_handoff`];
    /// `alive(pid, start_ticks)` stands for the `/proc` identity check.
    pub fn decode_userspace_worker_handoff(
        data: &[u8],
        alive: impl Fn(i64, u64) -> bool,
    ) -> Result<BTreeMap<UserspaceWorkerHandoffKey, UserspaceWorkerHandoffRecord>> {
        let mut state = UserspaceWorkerHandoffState::default();
        veer_gocompat::json::unmarshal(data, &mut state).map_err(|err| anyhow!("decode userspace worker handoff: {err}"))?;
        if state.format_version != USERSPACE_WORKER_HANDOFF_FORMAT_VERSION {
            return Err(anyhow!("userspace worker handoff format is {}, want {}", state.format_version, USERSPACE_WORKER_HANDOFF_FORMAT_VERSION));
        }
        if state.workers.len() > 4096 {
            return Err(anyhow!("userspace worker handoff contains too many workers: {}", state.workers.len()));
        }
        let mut loaded = BTreeMap::new();
        for record in state.workers.into_vec() {
            let key = userspace_worker_key(&record.kind, record.index)?;
            if loaded.contains_key(&key) {
                return Err(anyhow!("duplicate userspace worker handoff slot {}[{}]", key.kind, key.index));
            }
            if record.pid <= 0 || record.start_ticks == 0 {
                return Err(anyhow!("invalid process identity for {} worker[{}]", key.kind, key.index));
            }
            if !alive(record.pid, record.start_ticks) {
                continue;
            }
            loaded.insert(key, record);
        }
        Ok(loaded)
    }

    /// Go `removeUserspaceWorkerHandoff`.
    pub fn remove_userspace_worker_handoff(sock_path: &str) {
        let path = userspace_worker_handoff_path(sock_path);
        if !path.is_empty() {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Go `validateUserspaceWorkerProcessIdentity`: the pid still has the
    /// recorded start time (0 skips the check).
    pub fn validate_userspace_worker_process_identity(pid: i64, start_ticks: u64) -> Result<()> {
        if start_ticks == 0 {
            return Ok(());
        }
        let current = kernel_process_start_ticks(pid)?;
        if current != start_ticks {
            return Err(anyhow!("peer pid {pid} start time changed"));
        }
        Ok(())
    }

    /// Go `userspaceWorkerProcessIdentityAlive`.
    pub fn userspace_worker_process_identity_alive(pid: i64, start_ticks: u64) -> bool {
        validate_userspace_worker_process_identity(pid, start_ticks).is_ok()
    }

    /// When the process started (clock ticks since boot), if it runs.
    pub fn userspace_worker_process_start_ticks(pid: i64) -> Option<u64> {
        kernel_process_start_ticks(pid).ok()
    }

    fn signal(pid: i64, sig: rustix::process::Signal) {
        if let Some(pid) = i32::try_from(pid).ok().and_then(rustix::process::Pid::from_raw) {
            let _ = rustix::process::kill_process(pid, sig);
        }
    }

    /// Go `stopUserspaceHandoffProcess`: SIGTERM, poll the identity every
    /// 25 ms until `timeout`, then SIGKILL. Blocks.
    pub fn stop_userspace_handoff_process(record: &UserspaceWorkerHandoffRecord, timeout: Duration) {
        if record.pid <= 0 || !userspace_worker_process_identity_alive(record.pid, record.start_ticks) {
            return;
        }
        signal(record.pid, rustix::process::Signal::TERM);
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if !userspace_worker_process_identity_alive(record.pid, record.start_ticks) {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if userspace_worker_process_identity_alive(record.pid, record.start_ticks) {
            signal(record.pid, rustix::process::Signal::KILL);
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(not(target_os = "linux"))]
mod other {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use anyhow::Result;

    use super::UserspaceWorkerHandoffKey;
    use crate::model::UserspaceWorkerHandoffRecord;
    use crate::procmgr::{WorkerId, WorkerInfo};

    /// Go `prepareUserspaceWorkerHandoff` on other systems: nothing.
    pub fn prepare_userspace_worker_handoff(_sock_path: &str, _workers: &[&WorkerInfo]) -> Result<Vec<WorkerId>> {
        Ok(Vec::new())
    }

    /// Go `loadUserspaceWorkerHandoff` on other systems: nothing.
    pub fn load_userspace_worker_handoff(_sock_path: &str, _enabled: bool) -> Result<BTreeMap<UserspaceWorkerHandoffKey, UserspaceWorkerHandoffRecord>> {
        Ok(BTreeMap::new())
    }

    /// Go `removeUserspaceWorkerHandoff` on other systems: nothing.
    pub fn remove_userspace_worker_handoff(_sock_path: &str) {}

    /// Go `validateUserspaceWorkerProcessIdentity` on other systems.
    pub fn validate_userspace_worker_process_identity(_pid: i64, _start_ticks: u64) -> Result<()> {
        Ok(())
    }

    /// Go `userspaceWorkerProcessIdentityAlive` on other systems: never.
    pub fn userspace_worker_process_identity_alive(_pid: i64, _start_ticks: u64) -> bool {
        false
    }

    /// No start times off Linux.
    pub fn userspace_worker_process_start_ticks(_pid: i64) -> Option<u64> {
        None
    }

    /// Go `stopUserspaceHandoffProcess` on other systems (Go sends
    /// os.Interrupt, which fails on Windows): nothing.
    pub fn stop_userspace_handoff_process(_record: &UserspaceWorkerHandoffRecord, _timeout: Duration) {}
}

#[cfg(not(target_os = "linux"))]
pub use other::*;

#[cfg(test)]
mod tests;
