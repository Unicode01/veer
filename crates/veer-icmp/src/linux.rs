//! The probes on Linux sockets.

use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use crate::{echo_request, errno_text, match_reply, payload, Expect, Outcome, Probe, Request, SocketChoice, SocketKind, COOKIE_BYTES};

// <linux/icmp.h>, <linux/icmpv6.h>: the type filters of raw sockets.
const ICMP_FILTER: libc::c_int = 1;
const ICMPV6_FILTER: libc::c_int = 1;
const ICMPV6_ECHO_REPLY: u32 = 129;

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

fn open(v6: bool, kind: SocketKind) -> Result<OwnedFd, i32> {
    let domain = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let ty = match kind {
        SocketKind::Datagram => libc::SOCK_DGRAM,
        SocketKind::Raw => libc::SOCK_RAW,
    };
    let protocol = if v6 { libc::IPPROTO_ICMPV6 } else { libc::IPPROTO_ICMP };
    // SAFETY: plain socket(2); the descriptor is owned below.
    let fd = unsafe { libc::socket(domain, ty | libc::SOCK_CLOEXEC, protocol) };
    if fd < 0 {
        return Err(errno());
    }
    // SAFETY: a new descriptor nobody else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn set_option(fd: RawFd, level: libc::c_int, name: libc::c_int, value: &[u8]) -> Result<(), i32> {
    // SAFETY: value points at value.len() readable bytes.
    let rc = unsafe { libc::setsockopt(fd, level, name, value.as_ptr().cast(), value.len() as libc::socklen_t) };
    if rc < 0 {
        return Err(errno());
    }
    Ok(())
}

fn set_int(fd: RawFd, level: libc::c_int, name: libc::c_int, value: libc::c_int) -> Result<(), i32> {
    set_option(fd, level, name, &value.to_ne_bytes())
}

fn sockaddr(ip: IpAddr, port: u16, scope: u32) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: an all-zero sockaddr_storage is valid.
    let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
    let len = match ip {
        IpAddr::V4(v4) => {
            // SAFETY: sockaddr_storage is large and aligned enough for any sockaddr.
            let addr = unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_port = port.to_be();
            addr.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(v4.octets()) };
            size_of::<libc::sockaddr_in>()
        }
        IpAddr::V6(v6) => {
            // SAFETY: as above.
            let addr = unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            addr.sin6_port = port.to_be();
            addr.sin6_addr = libc::in6_addr { s6_addr: v6.octets() };
            addr.sin6_scope_id = scope;
            size_of::<libc::sockaddr_in6>()
        }
    };
    (storage, len as libc::socklen_t)
}

fn address_of(storage: &libc::sockaddr_storage) -> Option<(IpAddr, u16)> {
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family says it holds a sockaddr_in.
            let addr = unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            Some((IpAddr::V4(Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes())), u16::from_be(addr.sin_port)))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says it holds a sockaddr_in6.
            let addr = unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            Some((IpAddr::V6(Ipv6Addr::from(addr.sin6_addr.s6_addr)), u16::from_be(addr.sin6_port)))
        }
        _ => None,
    }
}

fn local_address(fd: RawFd) -> Option<(IpAddr, u16)> {
    // SAFETY: an all-zero sockaddr_storage is valid.
    let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: storage and len describe a writable buffer.
    if unsafe { libc::getsockname(fd, (&mut storage as *mut libc::sockaddr_storage).cast(), &mut len) } < 0 {
        return None;
    }
    address_of(&storage)
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    let mut filled = 0;
    while filled < N {
        // SAFETY: the rest of `out` is writable.
        let n = unsafe { libc::getrandom(out[filled..].as_mut_ptr().cast(), N - filled, 0) };
        if n > 0 {
            filled += n as usize;
            continue;
        }
        if errno() == libc::EINTR {
            continue;
        }
        // No getrandom(2) (kernels before 3.17).
        use std::io::Read;
        if std::fs::File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut out[filled..])).is_err() {
            let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0) ^ (u64::from(std::process::id()) << 40);
            for (i, byte) in out[filled..].iter_mut().enumerate() {
                *byte = seed.rotate_left(i as u32 * 8 % 64) as u8;
            }
        }
        break;
    }
    out
}

fn interface_index(name: &str) -> Result<u32, String> {
    let c_name = std::ffi::CString::new(name).map_err(|_| format!("interface {name}: invalid name"))?;
    // SAFETY: a NUL-terminated name.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if index == 0 {
        return Err(format!("interface {name}: {}", errno_text(errno())));
    }
    Ok(index)
}

fn link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80)
}

/// The socket of one call, set up for `req`.
fn socket(req: &Request, choice: SocketChoice) -> Result<(OwnedFd, SocketKind), String> {
    let v6 = req.is_v6();
    let (fd, kind) = match choice {
        SocketChoice::Only(kind) => (open(v6, kind).map_err(|err| format!("socket: {}", errno_text(err)))?, kind),
        SocketChoice::Auto => match open(v6, SocketKind::Datagram) {
            Ok(fd) => (fd, SocketKind::Datagram),
            // ping_group_range leaves the process out, or the kernel has no
            // ping sockets.
            Err(libc::EACCES | libc::EPERM | libc::EPROTONOSUPPORT | libc::ESOCKTNOSUPPORT) => {
                (open(v6, SocketKind::Raw).map_err(|err| format!("socket: {}", errno_text(err)))?, SocketKind::Raw)
            }
            Err(err) => return Err(format!("socket: {}", errno_text(err))),
        },
    };
    let raw = fd.as_raw_fd();
    if !req.interface.is_empty() {
        set_option(raw, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, req.interface.as_bytes()).map_err(|err| format!("bind to device {}: {}", req.interface, errno_text(err)))?;
    }
    if let Some(local) = req.local {
        let scope = if link_local(local) { interface_index(&req.interface)? } else { 0 };
        let (addr, len) = sockaddr(local, 0, scope);
        // SAFETY: addr holds a sockaddr of len bytes.
        if unsafe { libc::bind(raw, (&addr as *const libc::sockaddr_storage).cast(), len) } < 0 {
            return Err(format!("bind {local}: {}", errno_text(errno())));
        }
    }
    if let Some(ttl) = req.ttl {
        let (level, name) = if v6 { (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS) } else { (libc::IPPROTO_IP, libc::IP_TTL) };
        set_int(raw, level, name, libc::c_int::from(ttl)).map_err(|err| format!("ttl: {}", errno_text(err)))?;
    }
    if kind == SocketKind::Raw {
        // Only echo replies wake the call: a raw socket gets a copy of every
        // ICMP message of the namespace.
        // A set bit blocks its type. The checks of each reply do not depend
        // on the filter, so a kernel without one only wakes the call more.
        let _ = if v6 {
            let mut blocked = [u32::MAX; 8];
            blocked[(ICMPV6_ECHO_REPLY >> 5) as usize] &= !(1 << (ICMPV6_ECHO_REPLY & 31));
            set_option(raw, libc::IPPROTO_ICMPV6, ICMPV6_FILTER, &blocked.iter().flat_map(|word| word.to_ne_bytes()).collect::<Vec<u8>>())
        } else {
            set_option(raw, libc::SOL_RAW, ICMP_FILTER, &(!1u32).to_ne_bytes())
        };
    }
    Ok((fd, kind))
}

struct Waiting {
    sent_at: Option<Instant>,
    done: bool,
}

pub fn ping(req: &Request, choice: SocketChoice) -> Result<Outcome, String> {
    let v6 = req.is_v6();
    let (fd, kind) = socket(req, choice)?;
    let raw = fd.as_raw_fd();
    let scope = if link_local(req.remote) { interface_index(&req.interface)? } else { 0 };
    let (target, target_len) = sockaddr(req.remote, 0, scope);
    let cookie: [u8; COOKIE_BYTES] = random_bytes();
    let data = payload(&cookie, req.size);
    // A raw socket's identifier is ours to pick; a datagram socket's is its
    // local port, known once its first send has bound it.
    let mut id = match kind {
        SocketKind::Raw => Some(u16::from_ne_bytes(random_bytes())),
        SocketKind::Datagram => None,
    };
    let count = usize::from(req.count);
    let mut probes: Vec<Probe> = (1..=req.count).map(|seq| Probe { seq, ..Probe::default() }).collect();
    let mut waiting: Vec<Waiting> = (0..count).map(|_| Waiting { sent_at: None, done: false }).collect();
    let mut outcome_error = None;
    let started = Instant::now();
    let mut next = 0usize;
    let mut buf = vec![0u8; req.size + 8 + 128];
    loop {
        let now = Instant::now();
        while next < count && started + req.interval * next as u32 <= now {
            let packet = echo_request(v6, id.unwrap_or(0), probes[next].seq, &data);
            let sent_at = Instant::now();
            // SAFETY: packet and target are valid for their lengths.
            let rc = unsafe { libc::sendto(raw, packet.as_ptr().cast(), packet.len(), 0, (&target as *const libc::sockaddr_storage).cast(), target_len) };
            if rc < 0 {
                probes[next].error = Some(format!("sendto: {}", errno_text(errno())));
                waiting[next].done = true;
            } else {
                waiting[next].sent_at = Some(sent_at);
                if id.is_none() {
                    id = local_address(raw).map(|(_, port)| port);
                }
            }
            next += 1;
        }
        let now = Instant::now();
        for slot in waiting.iter_mut().filter(|slot| !slot.done) {
            if slot.sent_at.is_some_and(|sent| now >= sent + req.timeout) {
                slot.done = true;
            }
        }
        if next == count && waiting.iter().all(|slot| slot.done) {
            break;
        }
        // Sleep until the next send or the next probe's time runs out.
        let mut wake = waiting.iter().filter(|slot| !slot.done).filter_map(|slot| slot.sent_at.map(|sent| sent + req.timeout)).min();
        if next < count {
            let send = started + req.interval * next as u32;
            wake = Some(wake.map_or(send, |at| at.min(send)));
        }
        let wait = wake.map_or(Duration::ZERO, |at| at.saturating_duration_since(now));
        let mut poll = libc::pollfd { fd: raw, events: libc::POLLIN, revents: 0 };
        let wait_ms = (wait.as_micros().div_ceil(1000)).min(i32::MAX as u128) as libc::c_int;
        // SAFETY: one valid pollfd.
        let ready = unsafe { libc::poll(&mut poll, 1, wait_ms) };
        if ready < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return Err(format!("poll: {}", errno_text(errno())));
        }
        if ready == 0 {
            continue;
        }
        // Drain what arrived.
        for _ in 0..256 {
            // SAFETY: an all-zero sockaddr_storage is valid.
            let mut from: libc::sockaddr_storage = unsafe { zeroed() };
            let mut from_len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            // SAFETY: buf, from and from_len describe writable buffers.
            let n = unsafe { libc::recvfrom(raw, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT, (&mut from as *mut libc::sockaddr_storage).cast(), &mut from_len) };
            if n < 0 {
                match errno() {
                    libc::EAGAIN | libc::EINTR => break,
                    err => {
                        // An error the network reported (a datagram socket's
                        // ICMP unreachable); the kernel clears it once read.
                        outcome_error = Some(errno_text(err));
                        break;
                    }
                }
            }
            let arrived = Instant::now();
            let Some((source, _)) = address_of(&from) else { continue };
            let expect = Expect { v6, ip_header: kind == SocketKind::Raw && !v6, remote: req.remote, id, payload: &data };
            let Some((seq, bytes)) = match_reply(&expect, &buf[..n as usize], source) else { continue };
            let Some(index) = (seq as usize).checked_sub(1).filter(|index| *index < count) else { continue };
            let slot = &mut waiting[index];
            let Some(sent) = slot.sent_at else { continue };
            if slot.done || arrived.duration_since(sent) > req.timeout {
                continue;
            }
            slot.done = true;
            probes[index].rtt = Some(arrived.duration_since(sent));
            probes[index].bytes = bytes;
        }
    }
    let local = req.local.or_else(|| local_address(raw).map(|(ip, _)| ip).filter(|ip| !ip.is_unspecified()));
    Ok(Outcome { socket: kind, local, probes, error: outcome_error })
}
