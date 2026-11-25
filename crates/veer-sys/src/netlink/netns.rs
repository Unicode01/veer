//! Network namespaces: github.com/vishvananda/netns v0.0.5 (netns_linux.go,
//! nshandle_linux.go) and `executeInNetns` of the netlink `nl` package.
//! Linux only.
//!
//! As in Go, entering a namespace changes the calling thread only. Go code
//! pins the goroutine with `runtime.LockOSThread` first; Rust code runs the
//! work on the thread it is on, so call these from a thread you control
//! (`spawn_blocking` or a dedicated thread), never from a tokio worker that
//! other tasks share.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use anyhow::{anyhow, Result};

use super::Errno;

/// Go `bindMountPath`.
pub const BIND_MOUNT_PATH: &str = "/run/netns";

fn errno_err() -> anyhow::Error {
    anyhow::Error::new(Errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)))
}

/// Go `netns.NsHandle`: an open namespace file.
#[derive(Debug)]
pub struct NsHandle {
    fd: OwnedFd,
}

impl NsHandle {
    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Go `UniqueId`: "NS(dev:ino)".
    pub fn unique_id(&self) -> String {
        match self.stat() {
            Ok(st) => format!("NS({}:{})", st.st_dev, st.st_ino),
            Err(_) => "NS(unknown)".to_string(),
        }
    }

    /// fstat of the namespace file (Go code compares dev and inode).
    pub fn stat(&self) -> Result<libc::stat> {
        // SAFETY: an all-zero stat is valid output storage.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fd is open and st is writable.
        if unsafe { libc::fstat(self.fd(), &mut st) } < 0 {
            return Err(errno_err());
        }
        Ok(st)
    }

    /// Go `Equal`: the same namespace (device and inode).
    pub fn equal(&self, other: &NsHandle) -> bool {
        match (self.stat(), other.stat()) {
            (Ok(a), Ok(b)) => a.st_dev == b.st_dev && a.st_ino == b.st_ino,
            _ => false,
        }
    }

    /// Duplicates the handle (its own fd).
    pub fn try_clone(&self) -> Result<NsHandle> {
        Ok(NsHandle { fd: self.fd.try_clone().map_err(|e| anyhow::Error::new(Errno(e.raw_os_error().unwrap_or(libc::EIO))))? })
    }
}

impl AsRawFd for NsHandle {
    fn as_raw_fd(&self) -> RawFd {
        self.fd()
    }
}

fn gettid() -> i64 {
    // SAFETY: gettid has no arguments and cannot fail.
    unsafe { libc::syscall(libc::SYS_gettid) as i64 }
}

/// Go `netns.GetFromPath`.
pub fn get_from_path(path: &str) -> Result<NsHandle> {
    let c = std::ffi::CString::new(path).map_err(|_| anyhow::Error::new(Errno(libc::EINVAL)))?;
    // SAFETY: open(2) on a NUL-terminated path; the result is checked.
    let raw = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(errno_err());
    }
    // SAFETY: raw is a fresh descriptor we own.
    Ok(NsHandle { fd: unsafe { OwnedFd::from_raw_fd(raw) } })
}

/// Go `netns.GetFromName`: /run/netns/<name>.
pub fn get_from_name(name: &str) -> Result<NsHandle> {
    get_from_path(&format!("{BIND_MOUNT_PATH}/{name}"))
}

/// Go `netns.GetFromPid`.
pub fn get_from_pid(pid: i32) -> Result<NsHandle> {
    get_from_path(&format!("/proc/{pid}/ns/net"))
}

/// Go `netns.GetFromThread`.
pub fn get_from_thread(pid: i32, tid: i64) -> Result<NsHandle> {
    get_from_path(&format!("/proc/{pid}/task/{tid}/ns/net"))
}

/// Go `netns.Get`: the calling thread's namespace.
pub fn get() -> Result<NsHandle> {
    get_from_thread(std::process::id() as i32, gettid())
}

/// Go `netns.Setns(ns, nstype)`.
pub fn setns(ns: &NsHandle, nstype: i32) -> Result<()> {
    // SAFETY: setns(2) with an open namespace fd.
    if unsafe { libc::setns(ns.fd(), nstype) } < 0 {
        return Err(errno_err());
    }
    Ok(())
}

/// Go `netns.Set`: moves the calling thread into `ns`.
pub fn set(ns: &NsHandle) -> Result<()> {
    setns(ns, libc::CLONE_NEWNET)
}

/// Go `netns.New`: unshares a new namespace for the calling thread and
/// returns it.
pub fn new() -> Result<NsHandle> {
    // SAFETY: unshare(2) with a constant flag.
    if unsafe { libc::unshare(libc::CLONE_NEWNET) } < 0 {
        return Err(errno_err());
    }
    get()
}

/// Go `netns.NewNamed`: a new namespace for the calling thread, bind
/// mounted at /run/netns/<name>.
pub fn new_named(name: &str) -> Result<NsHandle> {
    if std::fs::metadata(BIND_MOUNT_PATH).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        create_dir_all_mode(BIND_MOUNT_PATH, 0o755)?;
    }
    let new_ns = new()?;
    let named_path = format!("{BIND_MOUNT_PATH}/{name}");
    let c_named = std::ffi::CString::new(named_path.as_str()).map_err(|_| anyhow::Error::new(Errno(libc::EINVAL)))?;
    // SAFETY: open(2) O_CREAT|O_EXCL on a NUL-terminated path.
    let raw = unsafe { libc::open(c_named.as_ptr(), libc::O_RDONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o444 as libc::c_uint) };
    if raw < 0 {
        return Err(anyhow!("open {named_path}: {}", Errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))));
    }
    // SAFETY: raw is ours to close.
    unsafe { libc::close(raw) };
    let ns_path = format!("/proc/{}/task/{}/ns/net", std::process::id(), gettid());
    let c_ns = std::ffi::CString::new(ns_path).expect("no NUL");
    let c_bind = c"bind";
    // SAFETY: mount(2) with NUL-terminated strings.
    if unsafe { libc::mount(c_ns.as_ptr(), c_named.as_ptr(), c_bind.as_ptr(), libc::MS_BIND, std::ptr::null()) } < 0 {
        return Err(errno_err());
    }
    Ok(new_ns)
}

/// Go `os.MkdirAll(path, perm)` error text aside: creates the directories.
fn create_dir_all_mode(path: &str, mode: u32) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(mode).create(path).map_err(|e| anyhow!("mkdir {path}: {}", Errno(e.raw_os_error().unwrap_or(libc::EIO))))
}

/// Go `netns.DeleteNamed`: unmounts /run/netns/<name> (MNT_DETACH) and
/// removes the file. A missing name fails with ENOENT from umount2, as in
/// Go (whose callers test `os.ErrNotExist`).
pub fn delete_named(name: &str) -> Result<()> {
    let named_path = format!("{BIND_MOUNT_PATH}/{name}");
    let c = std::ffi::CString::new(named_path.as_str()).map_err(|_| anyhow::Error::new(Errno(libc::EINVAL)))?;
    // SAFETY: umount2(2) on a NUL-terminated path.
    if unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) } < 0 {
        return Err(errno_err());
    }
    std::fs::remove_file(&named_path).map_err(|e| anyhow!("remove {named_path}: {}", Errno(e.raw_os_error().unwrap_or(libc::EIO))))
}

/// Go `executeInNetns(newNs, curNs)` around `f`: runs `f` with the calling
/// thread in `ns` (when given) and moves the thread back afterwards.
pub fn execute_in_netns<T>(ns: Option<&NsHandle>, f: impl FnOnce() -> T) -> Result<T> {
    let Some(ns) = ns else {
        return Ok(f());
    };
    let current = get().map_err(|err| anyhow!("could not get current namespace while creating netlink socket: {err:#}"))?;
    if let Err(err) = set(ns) {
        return Err(anyhow!("failed to set into network namespace {} while creating netlink socket: {err:#}", ns.fd()));
    }
    let out = f();
    let _ = set(&current);
    Ok(out)
}
