//! Port of internal/app/plugin_control_netns_linux.go: the Linux namespace
//! and TUN/TAP provider of the net admin. Named namespaces are the bind
//! mounts under /run/netns that `ip netns` uses (created and deleted in the
//! host mount namespace, plugin_control_mountns_linux.rs); a namespace's
//! identity is the device and inode of its nsfs file. Managed TUN/TAP
//! devices are non-persistent: the device lives while the host holds its
//! descriptor, and `close` removes it.
//!
//! Namespace changes follow the calling thread (CONVENTIONS §3), so every
//! operation in another namespace runs on a thread of its own that ends
//! with it ([`linux_plugin_run_in_namespace`]); sockets and devices it
//! opens keep the namespace they were created in.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use veer_sys::netlink;

use crate::gosync::{Mutex, RwLock};
use crate::model::{PluginControlNetNamespaceIdentity, PluginControlNetNamespaceInfo, PluginControlNetTunTapInfo};
use crate::plugin_control_mountns_linux::run_linux_plugin_host_mount_operation;
use crate::plugin_control_net_linux::{plugin_control_net_link_by_name, LinuxPluginControlNetAdmin};
use crate::plugin_control_netns::{
    plugin_control_namespace_identity_equal, plugin_control_tuntap_resource_key, validate_plugin_control_namespace_name, PluginControlNetNamespaceRequest,
    PluginControlNetNamespaceResult, PluginControlNetTunTapCloseRequest, PluginControlNetTunTapPacket, PluginControlNetTunTapReadRequest,
    PluginControlNetTunTapRequest, PluginControlNetTunTapResult, PluginControlNetTunTapWriteRequest, PluginControlNetworkProvider,
};

/// Go `pluginControlNamedNetNSDir`.
pub const PLUGIN_CONTROL_NAMED_NETNS_DIR: &str = "/run/netns";

/// The magic of nsfs (`NSFS_MAGIC`), the file system of namespace files.
const NSFS_MAGIC: i64 = 0x6e73_6673;

const IFF_TUN: u16 = 0x0001;
const IFF_TAP: u16 = 0x0002;
const IFF_NO_PI: u16 = 0x1000;
const IFF_TUN_EXCL: u16 = 0x8000;

fn errno_error(err: Errno) -> anyhow::Error {
    anyhow::Error::new(netlink::Errno(err.raw_os_error()))
}

/// Go `linuxPluginNetworkProvider`: the open TUN/TAP devices by
/// `<namespace>/<name>`.
#[derive(Debug, Default)]
pub struct LinuxPluginNetworkProvider {
    handles: RwLock<HashMap<String, Arc<LinuxPluginTunTapHandle>>>,
}

impl LinuxPluginNetworkProvider {
    /// Go `newLinuxPluginNetworkProvider`.
    pub fn new() -> LinuxPluginNetworkProvider {
        LinuxPluginNetworkProvider::default()
    }

    /// Go `handle`.
    fn handle(&self, owner: &str, namespace: &str, name: &str) -> Result<Arc<LinuxPluginTunTapHandle>> {
        let key = plugin_control_tuntap_resource_key(namespace, name);
        let Some(handle) = self.handles.read().get(&key).cloned() else { return Err(anyhow!("device {key} is not open")) };
        if handle.owner != owner {
            return Err(anyhow!("device {key} is open by another plugin"));
        }
        Ok(handle)
    }
}

/// The descriptors of an open device: the device and the read end of the
/// wake pipe (None once closed).
#[derive(Debug)]
struct LinuxPluginTunTapFds {
    fd: OwnedFd,
    wake_read: OwnedFd,
}

/// The poll a handle's reads make (Go's `pluginTunTapPoll`; tests replace it
/// to interrupt it).
pub type LinuxPluginTunTapPoll = fn(&mut [PollFd<'_>], i32) -> rustix::io::Result<usize>;

fn linux_plugin_tuntap_poll(fds: &mut [PollFd<'_>], timeout_ms: i32) -> rustix::io::Result<usize> {
    let timeout = Timespec { tv_sec: (timeout_ms / 1000) as _, tv_nsec: ((timeout_ms % 1000) as i64 * 1_000_000) as _ };
    rustix::event::poll(fds, Some(&timeout))
}

/// Go `linuxPluginTunTapHandle`. Reads and writes hold the lifecycle lock
/// shared; `close` wakes a blocked read through the pipe, then takes it
/// exclusively and closes the descriptors.
#[derive(Debug)]
pub struct LinuxPluginTunTapHandle {
    owner: String,
    info: PluginControlNetTunTapInfo,
    wake_write: Mutex<Option<OwnedFd>>,
    lifecycle: RwLock<Option<LinuxPluginTunTapFds>>,
    read_mu: Mutex<()>,
    write_mu: Mutex<()>,
    poll: LinuxPluginTunTapPoll,
    reads: AtomicU64,
    read_bytes: AtomicU64,
    writes: AtomicU64,
    write_bytes: AtomicU64,
    read_errors: AtomicU64,
    write_errors: AtomicU64,
}

impl LinuxPluginTunTapHandle {
    /// A handle on `fd` with its wake pipe.
    pub fn new(owner: &str, fd: OwnedFd, wake_read: OwnedFd, wake_write: OwnedFd, info: PluginControlNetTunTapInfo) -> LinuxPluginTunTapHandle {
        LinuxPluginTunTapHandle {
            owner: owner.to_string(),
            info,
            wake_write: Mutex::new(Some(wake_write)),
            lifecycle: RwLock::new(Some(LinuxPluginTunTapFds { fd, wake_read })),
            read_mu: Mutex::new(()),
            write_mu: Mutex::new(()),
            poll: linux_plugin_tuntap_poll,
            reads: AtomicU64::new(0),
            read_bytes: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            write_bytes: AtomicU64::new(0),
            read_errors: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
        }
    }

    /// Replaces the poll (tests).
    pub fn with_poll(mut self, poll: LinuxPluginTunTapPoll) -> LinuxPluginTunTapHandle {
        self.poll = poll;
        self
    }

    pub fn read_errors(&self) -> u64 {
        self.read_errors.load(Ordering::Relaxed)
    }

    /// Go `snapshot`: the info with the counters.
    pub fn snapshot(&self) -> PluginControlNetTunTapInfo {
        let mut info = self.info.clone();
        info.reads = self.reads.load(Ordering::Relaxed);
        info.read_bytes = self.read_bytes.load(Ordering::Relaxed);
        info.writes = self.writes.load(Ordering::Relaxed);
        info.write_bytes = self.write_bytes.load(Ordering::Relaxed);
        info.read_errors = self.read_errors.load(Ordering::Relaxed);
        info.write_errors = self.write_errors.load(Ordering::Relaxed);
        info
    }

    /// Go `read`: one packet of at most `max_bytes` within `timeout`. A
    /// signal interrupting the poll or the read is no device error: both
    /// are retried for the time that is left.
    pub fn read(&self, max_bytes: i64, timeout: Duration) -> Result<PluginControlNetTunTapPacket> {
        let lifecycle = self.lifecycle.read();
        let Some(fds) = lifecycle.as_ref() else { return Err(anyhow!("device is closed")) };
        let _read = self.read_mu.lock();
        let deadline = Instant::now() + timeout;
        let mut packet = vec![0u8; max_bytes.max(0) as usize];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout_ms = if remaining.is_zero() { 0 } else { remaining.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32 };
            let (ready, device_revents, wake_revents) = {
                let mut poll = [PollFd::new(&fds.fd, PollFlags::IN), PollFd::new(&fds.wake_read, PollFlags::IN)];
                match (self.poll)(&mut poll, timeout_ms) {
                    Err(Errno::INTR) => continue,
                    Err(err) => {
                        self.read_errors.fetch_add(1, Ordering::Relaxed);
                        return Err(errno_error(err));
                    }
                    Ok(ready) => (ready, poll[0].revents(), poll[1].revents()),
                }
            };
            if ready == 0 {
                return Ok(PluginControlNetTunTapPacket { timed_out: true, ..Default::default() });
            }
            if !wake_revents.is_empty() {
                let mut wake = [0u8; 8];
                let _ = rustix::io::read(&fds.wake_read, &mut wake);
                return Err(anyhow!("device is closing"));
            }
            if device_revents.intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL) {
                self.read_errors.fetch_add(1, Ordering::Relaxed);
                return Err(anyhow!("device poll failed with revents 0x{:x}", device_revents.bits()));
            }
            match rustix::io::read(&fds.fd, &mut packet[..]) {
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => return Ok(PluginControlNetTunTapPacket { timed_out: true, ..Default::default() }),
                Err(err) => {
                    self.read_errors.fetch_add(1, Ordering::Relaxed);
                    return Err(errno_error(err));
                }
                Ok(n) => {
                    self.reads.fetch_add(1, Ordering::Relaxed);
                    self.read_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    packet.truncate(n);
                    return Ok(PluginControlNetTunTapPacket { packet, timed_out: false });
                }
            }
        }
    }

    /// Go `write`: the whole packet or an error.
    pub fn write(&self, packet: &[u8]) -> Result<i64> {
        let lifecycle = self.lifecycle.read();
        let Some(fds) = lifecycle.as_ref() else { return Err(anyhow!("device is closed")) };
        let _write = self.write_mu.lock();
        match rustix::io::write(&fds.fd, packet) {
            Err(err) => {
                self.write_errors.fetch_add(1, Ordering::Relaxed);
                Err(errno_error(err))
            }
            Ok(n) if n != packet.len() => {
                self.write_errors.fetch_add(1, Ordering::Relaxed);
                Err(anyhow!("short packet write: {n} of {} bytes", packet.len()))
            }
            Ok(n) => {
                self.writes.fetch_add(1, Ordering::Relaxed);
                self.write_bytes.fetch_add(n as u64, Ordering::Relaxed);
                Ok(n as i64)
            }
        }
    }

    /// Go `close`: wakes a blocked read, then closes the descriptors once
    /// no read or write holds them. Closing an already closed handle does
    /// nothing.
    pub fn close(&self) -> Result<()> {
        if let Some(wake) = self.wake_write.lock().as_ref() {
            let _ = rustix::io::write(wake, &[1]);
        }
        let mut lifecycle = self.lifecycle.write();
        let Some(fds) = lifecycle.take() else { return Ok(()) };
        drop(fds);
        self.wake_write.lock().take();
        Ok(())
    }
}

impl LinuxPluginControlNetAdmin {
    /// Go `pluginNetworkProvider`.
    fn plugin_network_provider(&self) -> Result<&Arc<LinuxPluginNetworkProvider>> {
        self.provider.as_ref().ok_or_else(|| anyhow!("network provider is not initialized"))
    }
}

impl PluginControlNetworkProvider for LinuxPluginControlNetAdmin {
    fn namespace_lookup(&self, name: &str) -> Result<(PluginControlNetNamespaceInfo, bool)> {
        self.plugin_network_provider()?;
        linux_plugin_namespace_lookup(name)
    }

    fn namespace_list(&self) -> Result<Vec<PluginControlNetNamespaceInfo>> {
        self.plugin_network_provider()?;
        let entries = match std::fs::read_dir(PLUGIN_CONTROL_NAMED_NETNS_DIR) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(anyhow!("{}", veer_gocompat::os::path_error("open", PLUGIN_CONTROL_NAMED_NETNS_DIR, &err))),
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let Ok(name) = validate_plugin_control_namespace_name(&entry.file_name().to_string_lossy(), false) else { continue };
            if let Ok((info, true)) = linux_plugin_namespace_lookup(&name) {
                out.push(info);
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn namespace_ensure(&self, req: &PluginControlNetNamespaceRequest) -> Result<PluginControlNetNamespaceResult> {
        self.plugin_network_provider()?;
        let name = validate_plugin_control_namespace_name(&req.name, false)?;
        let (info, present) = linux_plugin_namespace_lookup(&name)?;
        if present {
            return Ok(PluginControlNetNamespaceResult { info, created: false });
        }
        let loopback_up = req.loopback_up;
        let created: Arc<Mutex<Option<PluginControlNetNamespaceInfo>>> = Arc::new(Mutex::new(None));
        let result = created.clone();
        run_linux_plugin_host_mount_operation(move || {
            // The new namespace becomes this thread's, which ends with the
            // operation.
            let handle = netlink::netns::new_named(&name)?;
            let stat = handle.stat()?;
            let identity = PluginControlNetNamespaceIdentity { device: stat.st_dev, inode: stat.st_ino };
            *result.lock() = Some(PluginControlNetNamespaceInfo { name: name.clone(), identity: identity.clone() });
            let mut failure = None;
            if loopback_up {
                match plugin_control_net_link_by_name("lo") {
                    Err(err) => failure = Some(anyhow!("resolve loopback: {err:#}")),
                    Ok(loopback) => {
                        if let Err(err) = netlink::link_set_up(&loopback) {
                            failure = Some(anyhow!("set loopback up: {err:#}"));
                        }
                    }
                }
            }
            if let Some(err) = failure {
                let _ = delete_linux_plugin_named_namespace(&name, &identity);
                return Err(err);
            }
            Ok(())
        })?;
        let info = created.lock().take().expect("the operation recorded the namespace");
        Ok(PluginControlNetNamespaceResult { info, created: true })
    }

    fn namespace_delete(&self, name: &str, identity: &PluginControlNetNamespaceIdentity) -> Result<()> {
        let provider = self.plugin_network_provider()?;
        let name = validate_plugin_control_namespace_name(name, false)?;
        if provider.handles.read().values().any(|handle| handle.info.namespace == name) {
            return Err(anyhow!("namespace {name} still has an open managed TUN/TAP device"));
        }
        let identity = identity.clone();
        run_linux_plugin_host_mount_operation(move || delete_linux_plugin_named_namespace(&name, &identity))
    }

    fn tuntap_ensure(&self, owner: &str, req: &PluginControlNetTunTapRequest) -> Result<PluginControlNetTunTapResult> {
        let provider = self.plugin_network_provider()?;
        let owner = veer_gocompat::strings::to_lower(crate::config::go_trim_space(owner));
        if owner.is_empty() {
            return Err(anyhow!("owner is required"));
        }
        let key = plugin_control_tuntap_resource_key(&req.namespace, &req.name);
        let mut handles = provider.handles.write();
        if let Some(existing) = handles.get(&key) {
            if existing.owner != owner {
                return Err(anyhow!("device {key} is already open by another plugin"));
            }
            if existing.info.mode != req.mode {
                return Err(anyhow!("existing device mode is {}, want {}", existing.info.mode, req.mode));
            }
            return Ok(PluginControlNetTunTapResult { info: existing.snapshot(), created: false });
        }
        let (fd, info) = linux_plugin_open_tuntap(req)?;
        let (wake_read, wake_write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::NONBLOCK | rustix::pipe::PipeFlags::CLOEXEC)
            .map_err(|err| anyhow!("create TUN/TAP wake pipe: {:#}", errno_error(err)))?;
        let handle = Arc::new(LinuxPluginTunTapHandle::new(&owner, fd, wake_read, wake_write, info));
        let snapshot = handle.snapshot();
        handles.insert(key, handle);
        Ok(PluginControlNetTunTapResult { info: snapshot, created: true })
    }

    fn tuntap_close(&self, owner: &str, req: &PluginControlNetTunTapCloseRequest) -> Result<()> {
        let provider = self.plugin_network_provider()?;
        let key = plugin_control_tuntap_resource_key(&req.namespace, &req.name);
        let handle = {
            let mut handles = provider.handles.write();
            let Some(handle) = handles.get(&key) else { return Ok(()) };
            if handle.owner != owner {
                return Err(anyhow!("device {key} is open by another plugin"));
            }
            if req.if_index > 0 && handle.info.if_index != req.if_index {
                return Err(anyhow!("device {key} changed identity"));
            }
            handles.remove(&key).expect("present above")
        };
        handle.close()
    }

    fn tuntap_read(&self, owner: &str, req: &PluginControlNetTunTapReadRequest) -> Result<PluginControlNetTunTapPacket> {
        let provider = self.plugin_network_provider()?;
        provider.handle(owner, &req.namespace, &req.name)?.read(req.max_bytes, req.timeout)
    }

    fn tuntap_write(&self, owner: &str, req: &PluginControlNetTunTapWriteRequest) -> Result<i64> {
        let provider = self.plugin_network_provider()?;
        provider.handle(owner, &req.namespace, &req.name)?.write(&req.packet)
    }

    fn tuntap_list(&self, owner: &str) -> Vec<PluginControlNetTunTapInfo> {
        let Ok(provider) = self.plugin_network_provider() else { return Vec::new() };
        let mut out: Vec<PluginControlNetTunTapInfo> =
            provider.handles.read().values().filter(|handle| handle.owner == owner).map(|handle| handle.snapshot()).collect();
        out.sort_by(|a, b| a.namespace.cmp(&b.namespace).then_with(|| a.name.cmp(&b.name)));
        out
    }

    fn tuntap_close_all(&self, owner: &str) {
        let Ok(provider) = self.plugin_network_provider() else { return };
        let handles: Vec<Arc<LinuxPluginTunTapHandle>> = {
            let mut handles = provider.handles.write();
            let keys: Vec<String> = handles.iter().filter(|(_, handle)| owner.is_empty() || handle.owner == owner).map(|(key, _)| key.clone()).collect();
            keys.iter().filter_map(|key| handles.remove(key)).collect()
        };
        for handle in handles {
            let _ = handle.close();
        }
    }
}

/// Go `deleteLinuxPluginNamedNamespace`: unmounts and removes the name if
/// it still is the namespace with `identity` (any, when unset).
pub fn delete_linux_plugin_named_namespace(name: &str, identity: &PluginControlNetNamespaceIdentity) -> Result<()> {
    let (current, present) = linux_plugin_namespace_lookup(name)?;
    if !present {
        return Ok(());
    }
    if (identity.device != 0 || identity.inode != 0) && !plugin_control_namespace_identity_equal(&current.identity, identity) {
        return Err(anyhow!("namespace {name} changed identity"));
    }
    if let Err(err) = netlink::netns::delete_named(name) {
        if !netlink::errno_is(&err, Errno::NOENT.raw_os_error()) {
            return Err(err);
        }
    }
    Ok(())
}

/// Go `linuxPluginNamespaceLookup`: the namespace /run/netns/<name> holds,
/// which must be an nsfs file.
pub fn linux_plugin_namespace_lookup(name: &str) -> Result<(PluginControlNetNamespaceInfo, bool)> {
    let name = validate_plugin_control_namespace_name(name, false)?;
    let path = format!("{PLUGIN_CONTROL_NAMED_NETNS_DIR}/{name}");
    let fd = match rustix::fs::open(path.as_str(), OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok((PluginControlNetNamespaceInfo::default(), false)),
        Err(err) => return Err(errno_error(err)),
    };
    let statfs = rustix::fs::fstatfs(&fd).map_err(errno_error)?;
    if statfs.f_type as i64 != NSFS_MAGIC {
        return Err(anyhow!("{path} is not a network namespace"));
    }
    let stat = rustix::fs::fstat(&fd).map_err(errno_error)?;
    Ok((PluginControlNetNamespaceInfo { name, identity: PluginControlNetNamespaceIdentity { device: stat.st_dev, inode: stat.st_ino } }, true))
}

/// Go `linuxPluginRunInNamespace`.
pub fn linux_plugin_run_in_namespace(name: &str, f: &mut (dyn FnMut() -> Result<()> + Send)) -> Result<()> {
    linux_plugin_run_in_namespace_with_identity(name, f).map(|_| ())
}

/// Go `linuxPluginRunInNamespaceWithIdentity`: `f` with the calling... here
/// with a thread of its own in namespace `name`; the thread ends with `f`
/// (Go locked its thread and switched back, keeping the thread when the
/// switch back failed), so the change never reaches another thread and
/// there is nothing to restore.
pub fn linux_plugin_run_in_namespace_with_identity(name: &str, f: &mut (dyn FnMut() -> Result<()> + Send)) -> Result<PluginControlNetNamespaceIdentity> {
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new().name("veer-netns".to_string()).spawn_scoped(scope, move || -> Result<PluginControlNetNamespaceIdentity> {
            let target = netlink::netns::get_from_name(name).map_err(|err| anyhow!("open namespace {name}: {err:#}"))?;
            let stat = target.stat().map_err(|err| anyhow!("inspect namespace {name}: {err:#}"))?;
            let identity = PluginControlNetNamespaceIdentity { device: stat.st_dev, inode: stat.st_ino };
            netlink::netns::set(&target).map_err(|err| anyhow!("enter namespace {name}: {err:#}"))?;
            f()?;
            Ok(identity)
        });
        match thread {
            Ok(handle) => handle.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            Err(err) => Err(anyhow!("start namespace thread: {err}")),
        }
    })
}

/// Go `linuxPluginOpenTunTap`: a non-persistent device in the request's
/// namespace, with the MTU and state asked for.
pub fn linux_plugin_open_tuntap(req: &PluginControlNetTunTapRequest) -> Result<(OwnedFd, PluginControlNetTunTapInfo)> {
    let run = |req: &PluginControlNetTunTapRequest| -> Result<(OwnedFd, PluginControlNetTunTapInfo)> {
        let fd = rustix::fs::open("/dev/net/tun", OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty())
            .map_err(|err| anyhow!("open /dev/net/tun: {:#}", errno_error(err)))?;
        let mut flags = IFF_NO_PI | IFF_TUN_EXCL;
        flags |= if req.mode == "tap" { IFF_TAP } else { IFF_TUN };
        veer_sys::netlink::tun_set_iff_fd(std::os::fd::AsFd::as_fd(&fd), &req.name, flags)
            .map_err(|err| anyhow!("create {} device {}: {}", req.mode, req.name, err))?;
        let link = plugin_control_net_link_by_name(&req.name).map_err(|err| anyhow!("resolve created device: {err:#}"))?;
        if req.mtu > 0 && link.attrs.mtu as i64 != req.mtu {
            netlink::link_set_mtu(&link, req.mtu as i32).map_err(|err| anyhow!("set mtu: {err:#}"))?;
        }
        if req.up {
            netlink::link_set_up(&link).map_err(|err| anyhow!("set link up: {err:#}"))?;
        }
        let link = plugin_control_net_link_by_name(&req.name)?;
        let info = PluginControlNetTunTapInfo {
            name: req.name.clone(),
            namespace: req.namespace.clone(),
            mode: req.mode.clone(),
            if_index: link.attrs.index as i64,
            mtu: link.attrs.mtu as i64,
            up: link.attrs.flags & 1 != 0,
            mac: link.attrs.hardware_addr.as_deref().map(veer_sys::goip::hardware_addr_string).unwrap_or_default(),
            ..Default::default()
        };
        Ok((fd, info))
    };
    if req.namespace == "host" {
        return run(req);
    }
    let mut opened: Option<(OwnedFd, PluginControlNetTunTapInfo)> = None;
    linux_plugin_run_in_namespace(&req.namespace, &mut || {
        opened = Some(run(req)?);
        Ok(())
    })?;
    Ok(opened.expect("the operation opened the device"))
}

#[cfg(test)]
mod tests;
