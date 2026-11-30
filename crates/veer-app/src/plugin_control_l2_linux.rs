//! Port of internal/app/plugin_control_l2_linux.go: raw ethernet frames on
//! AF_PACKET sockets. Every call opens its own socket for the frame's
//! EtherType, bound to the interface; a receive skips frames of other
//! interfaces, outgoing frames, other EtherTypes and frames the filters
//! refuse. A request naming another namespace runs in it (on a thread of
//! its own, plugin_control_netns_linux.rs).
//!
//! The link-layer address a packet socket is bound with comes from
//! getifaddrs (its AF_PACKET entry of the interface, protocol 0, so the
//! socket keeps the EtherType it was opened with), and frames go out with
//! `send` on the bound socket instead of Go's `sendto` with the same
//! address: building a `sockaddr_ll` needs `unsafe`, which veer-app
//! forbids. RIIR-NEEDS(veer-sys): a `sockaddr_ll` bind/sendto pair would
//! also cover interfaces without a hardware address, which getifaddrs
//! lists without one (no ethernet frames go there anyway).

use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use nix::sys::socket::{LinkAddr, MsgFlags, SockaddrLike};
use rustix::event::{PollFd, PollFlags, Timespec};
use veer_sys::netlink;

use crate::plugin_control::normalize_plugin_control_namespace;
use crate::plugin_control_l2::{
    htons, plugin_control_l2_frame_matches_recv_filters, PluginControlL2ExchangeManyRequest, PluginControlL2ExchangeRequest, PluginControlL2Frame,
    PluginControlL2RecvManyRequest, PluginControlL2RecvRequest, PluginControlL2SendRequest, PluginControlL2Timeout, PluginControlL2Transport,
    PLUGIN_CONTROL_L2_MAX_RECV_FRAMES,
};
use crate::plugin_control_net_linux::plugin_control_net_link_by_name;
use crate::plugin_control_netns_linux::linux_plugin_run_in_namespace;

const PACKET_OUTGOING: u8 = 4;

/// Go `linuxPluginControlL2Transport`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxPluginControlL2Transport;

fn errno_error(code: i32) -> anyhow::Error {
    anyhow::Error::new(netlink::Errno(code))
}

/// Runs `f` in `namespace` with the requests switched to the host's (Go
/// recursed with `Namespace: "host"` inside `linuxPluginRunInNamespace`).
fn in_namespace<T: Send + Default>(namespace: &str, f: impl FnOnce() -> Result<T> + Send) -> Result<T> {
    let mut f = Some(f);
    let mut out: Option<T> = None;
    let result = linux_plugin_run_in_namespace(namespace, &mut || {
        let f = f.take().expect("the namespace runner calls the operation once");
        out = Some(f()?);
        Ok(())
    });
    result.map(|_| out.unwrap_or_default())
}

/// The interface as Go's `net.InterfaceByName` reports it: its index and
/// its MAC when it has a non-zero 6-byte one.
struct L2Interface {
    index: i32,
    mac: Option<[u8; 6]>,
    address: LinkAddr,
}

fn resolve_interface(name: &str) -> Result<L2Interface> {
    let link = plugin_control_net_link_by_name(name).map_err(|_| anyhow!("resolve interface {}: route ip+net: no such network interface", veer_gocompat::fmt::quote(name)))?;
    let index = link.attrs.index;
    let mac = link.attrs.hardware_addr.as_deref().and_then(|mac| <[u8; 6]>::try_from(mac).ok()).filter(|mac| mac.iter().any(|byte| *byte != 0));
    let address = nix::ifaddrs::getifaddrs()
        .map_err(|err| anyhow!("resolve interface {}: {}", veer_gocompat::fmt::quote(name), netlink::Errno(err as i32)))?
        .filter_map(|entry| entry.address.and_then(|address| address.as_link_addr().copied()))
        .find(|address| address.ifindex() == index as usize)
        .ok_or_else(|| anyhow!("resolve interface {}: no link-layer address for raw frames", veer_gocompat::fmt::quote(name)))?;
    Ok(L2Interface { index, mac, address })
}

/// Go `resolvePluginControlL2Send`: the interface and the source MAC.
fn resolve_send(req: &PluginControlL2SendRequest) -> Result<(L2Interface, [u8; 6])> {
    let iface = resolve_interface(&req.interface)?;
    let src = if req.has_src_mac {
        req.src_mac
    } else {
        match iface.mac {
            Some(mac) => mac,
            None => return Err(anyhow!("interface {} has no ethernet MAC address", veer_gocompat::fmt::quote(&req.interface))),
        }
    };
    Ok((iface, src))
}

/// A packet socket for the EtherType, bound to the interface.
fn open_bound_socket(ether_type: u16, iface: &L2Interface) -> Result<OwnedFd> {
    let protocol = std::num::NonZeroU32::new(htons(ether_type) as u32).map(rustix::net::Protocol::from_raw);
    let fd = rustix::net::socket_with(rustix::net::AddressFamily::PACKET, rustix::net::SocketType::RAW, rustix::net::SocketFlags::CLOEXEC, protocol)
        .map_err(|err| errno_error(err.raw_os_error()))?;
    nix::sys::socket::bind(fd.as_raw_fd(), &iface.address as &dyn SockaddrLike).map_err(|err| errno_error(err as i32))?;
    Ok(fd)
}

/// Go `openPluginControlL2RecvSocket`.
fn open_recv_socket(req: &PluginControlL2RecvRequest) -> Result<(OwnedFd, L2Interface)> {
    let iface = resolve_interface(&req.interface)?;
    let fd = open_bound_socket(req.ether_type, &iface)?;
    Ok((fd, iface))
}

/// Go `sendPluginControlL2Frame`: the ethernet header and the payload in
/// one frame.
fn send_frame(fd: &OwnedFd, req: &PluginControlL2SendRequest, src: [u8; 6]) -> Result<()> {
    let mut frame = Vec::with_capacity(14 + req.payload.len());
    frame.extend_from_slice(&req.dst_mac);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&req.ether_type.to_be_bytes());
    frame.extend_from_slice(&req.payload);
    nix::sys::socket::send(fd.as_raw_fd(), &frame, MsgFlags::empty()).map_err(|err| errno_error(err as i32))?;
    Ok(())
}

/// One frame the request accepts, read before `until` (truncated to
/// milliseconds as Go's poll timeout); None on timeout.
fn next_frame(fd: &OwnedFd, iface: &L2Interface, req: &PluginControlL2RecvRequest, buf: &mut [u8], until: Instant) -> Result<Option<PluginControlL2Frame>> {
    loop {
        let timeout_ms = until.saturating_duration_since(Instant::now()).as_millis() as i64;
        if timeout_ms <= 0 {
            return Ok(None);
        }
        let timeout = Timespec { tv_sec: (timeout_ms / 1000) as _, tv_nsec: ((timeout_ms % 1000) * 1_000_000) as _ };
        let ready = {
            let mut fds = [PollFd::new(fd, PollFlags::IN)];
            match rustix::event::poll(&mut fds, Some(&timeout)) {
                Ok(ready) => ready,
                Err(rustix::io::Errno::INTR) => continue,
                Err(err) => return Err(errno_error(err.raw_os_error())),
            }
        };
        if ready == 0 {
            return Ok(None);
        }
        let (nread, from) = match nix::sys::socket::recvfrom::<LinkAddr>(fd.as_raw_fd(), buf) {
            Ok(read) => read,
            Err(nix::errno::Errno::EINTR) | Err(nix::errno::Errno::EAGAIN) => continue,
            Err(err) => return Err(errno_error(err as i32)),
        };
        if nread < 14 {
            continue;
        }
        if let Some(from) = from {
            if from.ifindex() != iface.index as usize || from.pkttype() == PACKET_OUTGOING {
                continue;
            }
        }
        let frame = &buf[..nread];
        let ether_type = u16::from_be_bytes([frame[12], frame[13]]);
        if ether_type != req.ether_type || !plugin_control_l2_frame_matches_recv_filters(req, frame) {
            continue;
        }
        let mut dst = [0u8; 6];
        let mut src = [0u8; 6];
        dst.copy_from_slice(&frame[0..6]);
        src.copy_from_slice(&frame[6..12]);
        return Ok(Some(PluginControlL2Frame {
            namespace: normalize_plugin_control_namespace(&req.namespace),
            interface: req.interface.clone(),
            if_index: iface.index as i64,
            ether_type,
            dst_mac: dst,
            src_mac: src,
            payload: frame[14..].to_vec(),
            frame: frame.to_vec(),
        }));
    }
}

/// Go `recvPluginControlL2Frame`.
fn recv_frame(fd: &OwnedFd, iface: &L2Interface, req: &PluginControlL2RecvRequest) -> Result<PluginControlL2Frame> {
    let until = Instant::now() + req.timeout;
    let mut buf = vec![0u8; req.max_bytes.max(0) as usize];
    next_frame(fd, iface, req, &mut buf, until)?.ok_or_else(|| anyhow::Error::new(PluginControlL2Timeout))
}

/// Go `recvManyPluginControlL2Frames`: frames until `max_frames`, the
/// deadline, or the idle timeout after the last one.
fn recv_many_frames(fd: &OwnedFd, iface: &L2Interface, req: &PluginControlL2RecvManyRequest) -> Result<Vec<PluginControlL2Frame>> {
    let max_frames = if req.max_frames <= 0 || req.max_frames > PLUGIN_CONTROL_L2_MAX_RECV_FRAMES { PLUGIN_CONTROL_L2_MAX_RECV_FRAMES } else { req.max_frames } as usize;
    let mut frames = Vec::with_capacity(max_frames);
    let deadline = Instant::now() + req.recv.timeout;
    let mut idle = req.idle_timeout;
    if idle.is_zero() || idle > req.recv.timeout {
        idle = Duration::from_millis(10);
    }
    let mut buf = vec![0u8; req.recv.max_bytes.max(0) as usize];
    while frames.len() < max_frames {
        let mut until = deadline;
        if !frames.is_empty() {
            until = until.min(Instant::now() + idle);
        }
        match next_frame(fd, iface, &req.recv, &mut buf, until)? {
            Some(frame) => frames.push(frame),
            None => break,
        }
    }
    Ok(frames)
}

impl PluginControlL2Transport for LinuxPluginControlL2Transport {
    /// Raw frames are AF_PACKET calls the plugin worker makes itself.
    fn worker_can_replace(&self) -> bool {
        true
    }

    fn send(&self, req: &PluginControlL2SendRequest) -> Result<()> {
        let namespace = normalize_plugin_control_namespace(&req.namespace);
        if namespace != "host" {
            let req = PluginControlL2SendRequest { namespace: "host".into(), ..req.clone() };
            return in_namespace(&namespace, move || LinuxPluginControlL2Transport.send(&req));
        }
        let (iface, src) = resolve_send(req)?;
        let fd = open_bound_socket(req.ether_type, &iface)?;
        send_frame(&fd, req, src)
    }

    fn recv(&self, req: &PluginControlL2RecvRequest) -> Result<PluginControlL2Frame> {
        let namespace = normalize_plugin_control_namespace(&req.namespace);
        if namespace != "host" {
            let req = PluginControlL2RecvRequest { namespace: "host".into(), ..req.clone() };
            let mut frame = in_namespace(&namespace, move || LinuxPluginControlL2Transport.recv(&req))?;
            frame.namespace = namespace;
            return Ok(frame);
        }
        let (fd, iface) = open_recv_socket(req)?;
        recv_frame(&fd, &iface, req)
    }

    fn recv_many(&self, req: &PluginControlL2RecvManyRequest) -> Result<Vec<PluginControlL2Frame>> {
        let namespace = normalize_plugin_control_namespace(&req.recv.namespace);
        if namespace != "host" {
            let mut req = req.clone();
            req.recv.namespace = "host".into();
            let mut frames = in_namespace(&namespace, move || LinuxPluginControlL2Transport.recv_many(&req))?;
            for frame in &mut frames {
                frame.namespace = namespace.clone();
            }
            return Ok(frames);
        }
        let (fd, iface) = open_recv_socket(&req.recv)?;
        recv_many_frames(&fd, &iface, req)
    }

    fn exchange(&self, req: &PluginControlL2ExchangeRequest) -> Result<PluginControlL2Frame> {
        let namespace = normalize_plugin_control_namespace(&req.send.namespace);
        if normalize_plugin_control_namespace(&req.recv.namespace) != namespace {
            return Err(anyhow!("send and receive namespace must match"));
        }
        if namespace != "host" {
            let mut req = req.clone();
            req.send.namespace = "host".into();
            req.recv.namespace = "host".into();
            let mut frame = in_namespace(&namespace, move || LinuxPluginControlL2Transport.exchange(&req))?;
            frame.namespace = namespace;
            return Ok(frame);
        }
        if req.send.interface != req.recv.interface {
            return Err(anyhow!("send and receive interface must match"));
        }
        let (fd, iface) = open_recv_socket(&req.recv)?;
        let (_, src) = resolve_send(&req.send)?;
        send_frame(&fd, &req.send, src)?;
        recv_frame(&fd, &iface, &req.recv)
    }

    fn exchange_many(&self, req: &PluginControlL2ExchangeManyRequest) -> Result<Vec<PluginControlL2Frame>> {
        let namespace = normalize_plugin_control_namespace(&req.send.namespace);
        if normalize_plugin_control_namespace(&req.recv.recv.namespace) != namespace {
            return Err(anyhow!("send and receive namespace must match"));
        }
        if namespace != "host" {
            let mut req = req.clone();
            req.send.namespace = "host".into();
            req.recv.recv.namespace = "host".into();
            let mut frames = in_namespace(&namespace, move || LinuxPluginControlL2Transport.exchange_many(&req))?;
            for frame in &mut frames {
                frame.namespace = namespace.clone();
            }
            return Ok(frames);
        }
        if req.send.interface != req.recv.recv.interface {
            return Err(anyhow!("send and receive interface must match"));
        }
        let (fd, iface) = open_recv_socket(&req.recv.recv)?;
        let (_, src) = resolve_send(&req.send)?;
        send_frame(&fd, &req.send, src)?;
        recv_many_frames(&fd, &iface, &req.recv)
    }
}

/// plugin_pppoe_mss_linux_test.go (group 4e): the bundled pppoe_client
/// plugin's BPF helpers and its tunnel beside an L2 control socket.
#[cfg(test)]
mod pppoe_mss_tests;
