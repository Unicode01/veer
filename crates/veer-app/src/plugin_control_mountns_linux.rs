//! Port of internal/app/plugin_control_mountns_linux.go: the host mount
//! namespace a service may name in `VEER_HOST_MOUNT_NAMESPACE` (a daemon
//! started in a private mount namespace still creates named network
//! namespaces under the host's /run/netns), and running an operation on a
//! thread of its own inside it.

use std::os::fd::{AsFd, AsRawFd, OwnedFd};

use anyhow::{anyhow, Result};
use rustix::fs::{Mode, OFlags};

/// Go `pluginHostMountNamespaceEnv`.
pub const PLUGIN_HOST_MOUNT_NAMESPACE_ENV: &str = "VEER_HOST_MOUNT_NAMESPACE";

/// The magic of nsfs (`NSFS_MAGIC`), the file system of namespace files.
const NSFS_MAGIC: i64 = 0x6e73_6673;

fn errno_text(err: rustix::io::Errno) -> String {
    veer_gocompat::os::io_text(&std::io::Error::from(err))
}

/// Go's `unix.IoctlRetInt(fd, NS_GET_NSTYPE) == CLONE_NEWNS`: on nsfs the
/// namespace type is the prefix of the descriptor's link text
/// (`mnt:[4026531841]`); any other file fails as the ioctl did (ENOTTY).
fn validate_mount_namespace(fd: &OwnedFd) -> Result<()> {
    let statfs = rustix::fs::fstatfs(fd).map_err(|err| anyhow!("{}", errno_text(err)))?;
    if statfs.f_type as i64 != NSFS_MAGIC {
        return Err(anyhow!("{}", errno_text(rustix::io::Errno::NOTTY)));
    }
    let link = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd())).map_err(|err| anyhow!("{}", veer_gocompat::os::io_text(&err)))?;
    if !link.to_string_lossy().starts_with("mnt:[") {
        return Err(anyhow!("not a mount namespace"));
    }
    Ok(())
}

/// Go `openLinuxPluginHostMountNamespace`: the namespace the environment
/// names, None when it names none.
pub fn open_linux_plugin_host_mount_namespace() -> Result<Option<OwnedFd>> {
    let path = std::env::var(PLUGIN_HOST_MOUNT_NAMESPACE_ENV).unwrap_or_default();
    let path = crate::config::go_trim_space(&path);
    if path.is_empty() {
        return Ok(None);
    }
    let fd = rustix::fs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
        .map_err(|err| anyhow!("open host mount namespace: {}", errno_text(err)))?;
    validate_mount_namespace(&fd).map_err(|err| anyhow!("validate host mount namespace: {err:#}"))?;
    Ok(Some(fd))
}

/// Go `runLinuxPluginHostMountOperation`: `operation` on a thread of its
/// own that enters the host mount namespace first (with a private
/// filesystem context); the thread ends with the operation, so the
/// namespace change never reaches another thread.
pub fn run_linux_plugin_host_mount_operation<F>(operation: F) -> Result<()>
where
    F: FnOnce() -> Result<()> + Send + 'static,
{
    let thread = std::thread::Builder::new().name("veer-host-mount".to_string()).spawn(move || -> Result<()> {
        let fd = open_linux_plugin_host_mount_namespace()?;
        if let Some(fd) = &fd {
            // CLONE_FS only: this thread's root, cwd and umask become its
            // own. (rustix marks unshare deprecated for CLONE_FILES, which
            // can strand descriptors; CLONE_FS has no such effect.)
            #[allow(deprecated)]
            rustix::thread::unshare(rustix::thread::UnshareFlags::FS)
                .map_err(|err| anyhow!("unshare namespace broker filesystem state: {}", errno_text(err)))?;
            rustix::thread::move_into_link_name_space(fd.as_fd(), Some(rustix::thread::LinkNameSpaceType::Mount))
                .map_err(|err| anyhow!("enter host mount namespace: {}", errno_text(err)))?;
        }
        operation()
    });
    match thread {
        Ok(handle) => handle.join().unwrap_or_else(|_| Err(anyhow!("host mount namespace operation panicked"))),
        Err(err) => Err(anyhow!("start host mount namespace thread: {err}")),
    }
}

#[cfg(test)]
mod tests;
