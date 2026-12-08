//! Port of internal/app/plugin_repository_lock.go and its platform files
//! (`_linux`, `_windows`, `_other`): the cross-process lock of a publisher
//! workspace, `<workspace>/.repository.lock`, held for one CLI command.
//!
//! Linux: the file opened with `O_NOFOLLOW|O_CLOEXEC` (0600) and
//! `flock(LOCK_EX|LOCK_NB)`, as Go. Windows: std's `File::try_lock`
//! (`LockFileEx` with `LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY`)
//! over the whole file, where Go locks its first byte; the two ranges
//! overlap, so Go and Rust publishers still exclude each other. Other
//! systems refuse publishing as Go does.

use anyhow::{anyhow, Result};

use crate::config::go_trim_space;
use crate::plugin_control_runtime::pending::{filepath_abs, filepath_join};

/// Go `pluginRepositoryPublisherLockFile`.
pub const PLUGIN_REPOSITORY_PUBLISHER_LOCK_FILE: &str = ".repository.lock";

/// Go `errPluginRepositoryPublisherLocked`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginRepositoryPublisherLocked;

impl std::fmt::Display for PluginRepositoryPublisherLocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("plugin repository workspace is locked by another publisher")
    }
}

impl std::error::Error for PluginRepositoryPublisherLocked {}

/// Go `errors.Is(err, errPluginRepositoryPublisherLocked)`.
pub fn is_plugin_repository_publisher_locked(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.downcast_ref::<PluginRepositoryPublisherLocked>().is_some())
}

/// Go `pluginRepositoryPublisherLock`: released on [`close`](Self::close)
/// or drop.
#[derive(Debug)]
pub struct PluginRepositoryPublisherLock {
    file: Option<std::fs::File>,
}

/// Go `acquirePluginRepositoryPublisherLock`: the absolute workspace (a
/// real directory) and its lock.
pub fn acquire_plugin_repository_publisher_lock(directory: &str) -> Result<(String, PluginRepositoryPublisherLock)> {
    let workspace = filepath_abs(go_trim_space(directory))?;
    let info = std::fs::symlink_metadata(&workspace).map_err(|err| crate::plugin_package_trust::path_error("lstat", &workspace, err))?;
    if info.file_type().is_symlink() || !info.is_dir() {
        return Err(anyhow!("repository workspace must be a regular directory"));
    }
    let file = open_and_lock_plugin_repository_publisher_file(&filepath_join(&workspace, PLUGIN_REPOSITORY_PUBLISHER_LOCK_FILE))?;
    Ok((workspace, PluginRepositoryPublisherLock { file: Some(file) }))
}

impl PluginRepositoryPublisherLock {
    /// Go `Close`: unlock, then close.
    pub fn close(&mut self) -> Result<()> {
        let Some(file) = self.file.take() else { return Ok(()) };
        let unlocked = unlock_plugin_repository_publisher_file(&file);
        drop(file);
        unlocked
    }
}

impl Drop for PluginRepositoryPublisherLock {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(target_os = "linux")]
fn open_and_lock_plugin_repository_publisher_file(path: &str) -> Result<std::fs::File> {
    use rustix::fs::{FlockOperation, Mode, OFlags};
    let fd = rustix::fs::open(path, OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW, Mode::from_raw_mode(0o600))
        .map_err(|err| anyhow!("open plugin repository workspace lock: {}", veer_gocompat::syscall::errno_text(err.raw_os_error())))?;
    let file = std::fs::File::from(fd);
    if let Err(err) = rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
        drop(file);
        if err == rustix::io::Errno::WOULDBLOCK || err == rustix::io::Errno::AGAIN {
            return Err(PluginRepositoryPublisherLocked.into());
        }
        return Err(anyhow!("lock plugin repository workspace: {}", veer_gocompat::syscall::errno_text(err.raw_os_error())));
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
fn unlock_plugin_repository_publisher_file(file: &std::fs::File) -> Result<()> {
    rustix::fs::flock(file, rustix::fs::FlockOperation::Unlock)
        .map_err(|err| anyhow!("unlock plugin repository workspace: {}", veer_gocompat::syscall::errno_text(err.raw_os_error())))
}

#[cfg(windows)]
fn open_and_lock_plugin_repository_publisher_file(path: &str) -> Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|err| anyhow!("open plugin repository workspace lock: {}", veer_gocompat::os::path_error("open", path, &err)))?;
    match std::fs::symlink_metadata(path) {
        Err(err) => return Err(anyhow!("inspect plugin repository workspace lock: {}", veer_gocompat::os::path_error("lstat", path, &err))),
        Ok(info) if info.file_type().is_symlink() || !info.is_file() => return Err(anyhow!("plugin repository workspace lock must be a regular file")),
        Ok(_) => {}
    }
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(PluginRepositoryPublisherLocked.into()),
        Err(std::fs::TryLockError::Error(err)) => Err(anyhow!("lock plugin repository workspace: {}", veer_gocompat::os::io_text(&err))),
    }
}

#[cfg(windows)]
fn unlock_plugin_repository_publisher_file(file: &std::fs::File) -> Result<()> {
    file.unlock().map_err(|err| anyhow!("unlock plugin repository workspace: {}", veer_gocompat::os::io_text(&err)))
}

#[cfg(not(any(target_os = "linux", windows)))]
fn open_and_lock_plugin_repository_publisher_file(_path: &str) -> Result<std::fs::File> {
    Err(anyhow!("plugin repository publishing is unsupported on {}", crate::host_summary::GOOS))
}

#[cfg(not(any(target_os = "linux", windows)))]
fn unlock_plugin_repository_publisher_file(_file: &std::fs::File) -> Result<()> {
    Ok(())
}
