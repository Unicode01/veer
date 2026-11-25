//! Port of internal/socketio (socketio.go, socketio_linux.go,
//! socketio_other.go): the socket plumbing of userspace forwarding —
//! outbound sockets bound to an interface and source address, transparent
//! sockets, and UDP replies sent from the address and interface a request
//! came in on (IP_PKTINFO / IPV6_PKTINFO).
//!
//! The functions take any socket (`std`, tokio or socket2) through
//! [`AsSock`]; the read and write calls are single non-waiting-agnostic
//! syscalls returning `io::Result`, so a tokio caller wraps them in
//! `try_io`/`async_io` and gets `WouldBlock` through.

use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use socket2::{Domain, SockAddr, SockRef, Socket, Type};

use crate::goip;

/// A socket of any kind: what `socket2::SockRef` can borrow.
#[cfg(unix)]
pub trait AsSock: std::os::fd::AsFd {}
#[cfg(unix)]
impl<T: std::os::fd::AsFd> AsSock for T {}
/// A socket of any kind: what `socket2::SockRef` can borrow.
#[cfg(windows)]
pub trait AsSock: std::os::windows::io::AsSocket {}
#[cfg(windows)]
impl<T: std::os::windows::io::AsSocket> AsSock for T {}

/// Go's `net.Dialer.Control` as Veer uses it: run on a new socket before
/// it is bound or connected.
pub type ControlFn = Arc<dyn Fn(SockRef<'_>) -> io::Result<()> + Send + Sync>;

/// Go `socketio.ReplyInfo`: where a UDP request arrived, so the reply can
/// leave from there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplyInfo {
    pub source_ip: Option<IpAddr>,
    pub if_index: i32,
}

/// Go `ReplyInfoHasSourceIP`.
pub fn reply_info_has_source_ip(info: &ReplyInfo) -> bool {
    info.source_ip.as_ref().is_some_and(|ip| !goip::is_unspecified(ip))
}

/// Go `ReplyKey(src, reply)`: "<src>|<source ip>[|<ifindex>]", "" without
/// a source address.
pub fn reply_key(src: Option<&SocketAddr>, reply: &ReplyInfo) -> String {
    let Some(src) = src else {
        return String::new();
    };
    let mut key = udp_addr_string(src);
    key.push('|');
    if reply_info_has_source_ip(reply) {
        key.push_str(&goip::ip_string(reply.source_ip.as_ref().expect("checked")));
    }
    if reply.if_index > 0 {
        key.push('|');
        key.push_str(&reply.if_index.to_string());
    }
    key
}

/// Go `(*net.UDPAddr).String()`: an IPv4-mapped address prints dotted, an
/// IPv6 one in brackets with its zone (the interface name of the scope id,
/// or the number).
pub fn udp_addr_string(addr: &SocketAddr) -> String {
    match addr {
        SocketAddr::V4(a) => format!("{}:{}", a.ip(), a.port()),
        SocketAddr::V6(a) => {
            let ip = IpAddr::V6(*a.ip());
            let mut host = goip::ip_string(&ip);
            if a.scope_id() != 0 {
                host.push('%');
                host.push_str(&zone_name(a.scope_id()));
            }
            if host.contains(':') {
                format!("[{host}]:{}", a.port())
            } else {
                format!("{host}:{}", a.port())
            }
        }
    }
}

/// Go `zoneCache.name`: the interface name of an index, else the number.
fn zone_name(index: u32) -> String {
    #[cfg(unix)]
    {
        let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
        // SAFETY: if_indextoname writes at most IF_NAMESIZE bytes into buf.
        let p = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
        if !p.is_null() {
            // SAFETY: on success buf holds a NUL-terminated name.
            return unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned();
        }
    }
    index.to_string()
}

/// Go `ResolveDialSourceIP`: the parsed source address, `None` for "".
pub fn resolve_dial_source_ip(source_ip: &str) -> Result<Option<IpAddr>> {
    let source_ip = source_ip.trim();
    if source_ip.is_empty() {
        return Ok(None);
    }
    match goip::parse_ip(source_ip) {
        Some(ip) => Ok(Some(goip::canonical(&ip))),
        None => Err(anyhow!("invalid outbound source IP {}", veer_gocompat::fmt::quote(source_ip))),
    }
}

/// Go's `net.Dialer` as far as Veer sets it up: a local address to bind and
/// a control function. [`Dialer::prepare`] makes a socket the way Go's
/// dialer does before it connects.
#[derive(Clone, Default)]
pub struct Dialer {
    pub local_addr: Option<SocketAddr>,
    pub control: Option<ControlFn>,
}

impl std::fmt::Debug for Dialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dialer").field("local_addr", &self.local_addr).field("control", &self.control.is_some()).finish()
    }
}

impl Dialer {
    /// A socket of `ty` for `remote`'s family (IPv4 for IPv4-mapped
    /// addresses, IPv6-only otherwise, as Go's "tcp4"/"udp6" networks),
    /// with Go's defaults (SO_BROADCAST on datagram sockets), the control
    /// function run and the local address bound.
    pub fn prepare(&self, remote: &SocketAddr, ty: Type) -> io::Result<Socket> {
        let v4 = goip::to4(&remote.ip()).is_some();
        let domain = if v4 { Domain::IPV4 } else { Domain::IPV6 };
        let socket = Socket::new(domain, ty, None)?;
        if !v4 {
            socket.set_only_v6(true)?;
        }
        if ty == Type::DGRAM {
            socket.set_broadcast(true)?;
        }
        if let Some(control) = &self.control {
            control(SockRef::from(&socket))?;
        }
        if let Some(local) = &self.local_addr {
            socket.bind(&SockAddr::from(sockaddr_for_family(v4, local)?))?;
        }
        Ok(socket)
    }
}

/// The address in the form a socket of the family takes: IPv4-mapped for an
/// IPv4 address on an IPv6 socket, plain IPv4 for a mapped one on an IPv4
/// socket (Go `ipToSockaddr`).
fn sockaddr_for_family(v4_socket: bool, addr: &SocketAddr) -> io::Result<SocketAddr> {
    let ip = addr.ip();
    if v4_socket {
        return match goip::to4(&ip) {
            Some(v4) => Ok(SocketAddr::V4(SocketAddrV4::new(v4, addr.port()))),
            None => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("address {}: non-IPv4 address", goip::ip_string(&ip)))),
        };
    }
    match addr {
        SocketAddr::V6(a) => Ok(SocketAddr::V6(*a)),
        SocketAddr::V4(a) => {
            let ip6 = if a.ip().is_unspecified() { std::net::Ipv6Addr::UNSPECIFIED } else { a.ip().to_ipv6_mapped() };
            Ok(SocketAddr::V6(SocketAddrV6::new(ip6, a.port(), 0, 0)))
        }
    }
}

/// Go `ConfigureOutboundTCPDialer(dialer, outIface, sourceIP)`: binds to
/// `source_ip` (when set, port 0) and to the device `out_iface` (the control
/// function is replaced, cleared for "").
pub fn configure_outbound_tcp_dialer(dialer: &mut Dialer, out_iface: &str, source_ip: &str) -> Result<()> {
    if let Some(ip) = resolve_dial_source_ip(source_ip)? {
        dialer.local_addr = Some(SocketAddr::new(ip, 0));
    }
    dialer.control = control_bind_to_device(out_iface);
    Ok(())
}

/// Go `DialOutboundUDP(targetAddr, outIface, sourceIP, bufferSize)`: a UDP
/// socket connected to `target`, from `source_ip` and `out_iface` when set,
/// with both buffers set to `buffer_size` (failures there ignored). The
/// socket is blocking; give it to tokio with `set_nonblocking(true)` and
/// `UdpSocket::from_std`.
pub fn dial_outbound_udp(target: &SocketAddr, out_iface: &str, source_ip: &str, buffer_size: i64) -> Result<std::net::UdpSocket> {
    let mut dialer = Dialer::default();
    configure_outbound_tcp_dialer(&mut dialer, out_iface, source_ip)?;
    let network = crate::netutil::udp_network_for_ip(Some(&target.ip()));
    let dial = || -> io::Result<Socket> {
        let socket = dialer.prepare(target, Type::DGRAM)?;
        let remote = sockaddr_for_family(goip::to4(&target.ip()).is_some(), target)?;
        socket.connect(&SockAddr::from(remote))?;
        Ok(socket)
    };
    let socket = dial().map_err(|err| anyhow!("dial {network} {}: {}", udp_addr_string(target), crate::cmdexec::io_text(&err)))?;
    let _ = configure_udp_conn_buffers(&socket, buffer_size);
    Ok(socket.into())
}

/// Go `ConfigureUDPConnBuffers(conn, bufferSize)`: both buffers; the first
/// error is returned, both are tried. Nothing for `buffer_size <= 0`.
pub fn configure_udp_conn_buffers<S: AsSock>(conn: &S, buffer_size: i64) -> io::Result<()> {
    if buffer_size <= 0 {
        return Ok(());
    }
    let sock = SockRef::from(conn);
    let size = buffer_size as usize;
    let read = sock.set_recv_buffer_size(size);
    let write = sock.set_send_buffer_size(size);
    read.and(write)
}

/// What the reply path needs to know about a UDP socket, read once (Go
/// caches it in the `UDPConn`): the local IP replies default to (Go's
/// `listenerLocalIP`: `None` when unbound or the wildcard, the 4-byte form
/// for IPv4) and whether the socket is IPv4 (destinations are converted to
/// the socket's family).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplySocketInfo {
    pub local_ip: Option<IpAddr>,
    pub v4: bool,
}

/// Reads [`ReplySocketInfo`] of a bound socket (one getsockname).
pub fn reply_socket_info<S: AsSock>(conn: &S) -> io::Result<ReplySocketInfo> {
    let local = SockRef::from(conn)
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "udp local addr unavailable"))?;
    let ip = local.ip();
    let local_ip = if goip::is_unspecified(&ip) { None } else { Some(goip::canonical(&ip)) };
    Ok(ReplySocketInfo { local_ip, v4: local.is_ipv4() })
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::net::{IpAddr, SocketAddr};
    use std::os::fd::AsRawFd;
    use std::sync::Arc;

    use anyhow::{anyhow, Result};
    use socket2::SockRef;

    use super::{parse_reply_info, pktinfo_control, reply_info_has_source_ip, reply_socket_info, sockaddr_for_family, AsSock, ControlFn, ReplyInfo, ReplySocketInfo};
    use crate::goip;

    /// Go `ControlBindToDevice(iface)`: SO_BINDTODEVICE, `None` for "".
    pub fn control_bind_to_device(iface: &str) -> Option<ControlFn> {
        if iface.is_empty() {
            return None;
        }
        let iface = iface.to_string();
        Some(Arc::new(move |sock: SockRef<'_>| sock.bind_device(Some(iface.as_bytes()))))
    }

    /// Go `ControlTransparent(clientIP, outIface)`: IP_TRANSPARENT (at
    /// SOL_IP, also on IPv6 sockets, as Go sets it), then SO_BINDTODEVICE
    /// when `out_iface` is set, whose failure is ignored.
    pub fn control_transparent(_client_ip: Option<IpAddr>, out_iface: &str) -> Option<ControlFn> {
        let out_iface = out_iface.to_string();
        Some(Arc::new(move |sock: SockRef<'_>| {
            sock.set_ip_transparent_v4(true)?;
            if !out_iface.is_empty() {
                let _ = sock.bind_device(Some(out_iface.as_bytes()));
            }
            Ok(())
        }))
    }

    fn setsockopt_int(fd: i32, level: i32, opt: i32, value: i32) -> io::Result<()> {
        // SAFETY: an int option of the given size.
        let rc = unsafe { libc::setsockopt(fd, level, opt, &value as *const i32 as *const libc::c_void, 4) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Go `EnableUDPReplyPacketInfo(conn)`: IPV6_RECVPKTINFO on a socket
    /// bound to an IPv6 address (the wildcard "::" included), IP_PKTINFO
    /// otherwise. Returns the socket's [`ReplySocketInfo`] for the reads and
    /// writes that follow.
    pub fn enable_udp_reply_packet_info<S: AsSock>(conn: &S) -> Result<ReplySocketInfo> {
        let sock = SockRef::from(conn);
        let local = sock.local_addr().ok().and_then(|a| a.as_socket()).ok_or_else(|| anyhow!("udp local addr unavailable"))?;
        let ip = local.ip();
        let fd = conn.as_fd().as_raw_fd();
        let res = if matches!(ip, IpAddr::V6(_)) && goip::to4(&ip).is_none() {
            setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)
        } else {
            setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)
        };
        res.map_err(|err| anyhow!("enable udp packet info: {}", crate::cmdexec::io_text(&err)))?;
        reply_socket_info(conn).map_err(|err| anyhow!("udp local addr unavailable: {err}"))
    }

    /// Go `UDPReplyPacketInfoBufferSize()`: room for either pktinfo.
    pub fn udp_reply_packet_info_buffer_size() -> usize {
        // SAFETY: CMSG_SPACE only computes a size.
        let (s4, s6) = unsafe { (libc::CMSG_SPACE(12) as usize, libc::CMSG_SPACE(20) as usize) };
        s4.max(s6)
    }

    fn sockaddr_to_std(storage: &libc::sockaddr_storage, _len: libc::socklen_t) -> Option<SocketAddr> {
        match storage.ss_family as i32 {
            libc::AF_INET => {
                // SAFETY: an AF_INET sockaddr_storage holds a sockaddr_in.
                let sin = unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
                let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                Some(SocketAddr::new(IpAddr::V4(ip), u16::from_be(sin.sin_port)))
            }
            libc::AF_INET6 => {
                // SAFETY: an AF_INET6 sockaddr_storage holds a sockaddr_in6.
                let sin6 = unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in6) };
                let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                Some(SocketAddr::V6(std::net::SocketAddrV6::new(ip, u16::from_be(sin6.sin6_port), sin6.sin6_flowinfo, sin6.sin6_scope_id)))
            }
            _ => None,
        }
    }

    /// Go `ReadUDPWithReplyInfo(conn, payload, oob)`: one recvmsg. The
    /// reply info starts as the socket's own address and is replaced by the
    /// pktinfo of the datagram when the socket asked for it.
    pub fn read_udp_with_reply_info<S: AsSock>(conn: &S, local: &ReplySocketInfo, payload: &mut [u8], oob: &mut [u8]) -> io::Result<(usize, SocketAddr, ReplyInfo)> {
        let fd = conn.as_fd().as_raw_fd();
        // SAFETY: an all-zero sockaddr_storage and msghdr are valid.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec { iov_base: payload.as_mut_ptr() as *mut libc::c_void, iov_len: payload.len() };
        // SAFETY: as above.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = &mut storage as *mut libc::sockaddr_storage as *mut libc::c_void;
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if !oob.is_empty() {
            msg.msg_control = oob.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = oob.len() as _;
        }
        // SAFETY: msg points at live buffers of the stated sizes.
        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let src = sockaddr_to_std(&storage, msg.msg_namelen).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "recvmsg returned no source address"))?;
        let mut info = ReplyInfo { source_ip: local.local_ip, if_index: 0 };
        let oobn = (msg.msg_controllen as usize).min(oob.len());
        if oobn > 0 {
            parse_reply_info(&oob[..oobn], &mut info);
        }
        Ok((n as usize, src, info))
    }

    /// Go `WriteUDPWithReplyInfo(conn, payload, dst, info)`: a plain sendto
    /// without reply info, otherwise a sendmsg carrying the source address
    /// and interface as pktinfo of the source's family.
    pub fn write_udp_with_reply_info<S: AsSock>(conn: &S, local: &ReplySocketInfo, payload: &[u8], dst: &SocketAddr, info: &ReplyInfo) -> io::Result<usize> {
        let sock = SockRef::from(conn);
        let to = socket2::SockAddr::from(sockaddr_for_family(local.v4, dst)?);
        if !reply_info_has_source_ip(info) && info.if_index == 0 {
            return sock.send_to(payload, &to);
        }
        let family_v6 = match &info.source_ip {
            Some(ip) if reply_info_has_source_ip(info) => goip::to4(ip).is_none(),
            _ => goip::to4(&dst.ip()).is_none(),
        };
        let mut control = pktinfo_control(family_v6, info);
        let mut iov = libc::iovec { iov_base: payload.as_ptr() as *mut libc::c_void, iov_len: payload.len() };
        // SAFETY: an all-zero msghdr is valid.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = to.as_ptr() as *mut libc::c_void;
        msg.msg_namelen = to.len();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = control.len() as _;
        // SAFETY: msg points at live buffers of the stated sizes.
        let n = unsafe { libc::sendmsg(conn.as_fd().as_raw_fd(), &msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}

#[cfg(not(target_os = "linux"))]
pub use other::*;

#[cfg(not(target_os = "linux"))]
mod other {
    use std::io;
    use std::mem::MaybeUninit;
    use std::net::{IpAddr, SocketAddr};

    use anyhow::Result;
    use socket2::SockRef;

    use super::{reply_socket_info, sockaddr_for_family, AsSock, ControlFn, ReplyInfo, ReplySocketInfo};

    /// Go `ControlBindToDevice` on other systems: none.
    pub fn control_bind_to_device(_iface: &str) -> Option<ControlFn> {
        None
    }

    /// Go `ControlTransparent` on other systems: none.
    pub fn control_transparent(_client_ip: Option<IpAddr>, _out_iface: &str) -> Option<ControlFn> {
        None
    }

    /// Go `EnableUDPReplyPacketInfo` on other systems: no packet info; the
    /// socket's [`ReplySocketInfo`].
    pub fn enable_udp_reply_packet_info<S: AsSock>(conn: &S) -> Result<ReplySocketInfo> {
        reply_socket_info(conn).map_err(|err| anyhow::anyhow!("{err}"))
    }

    /// Go `UDPReplyPacketInfoBufferSize` on other systems: 0.
    pub fn udp_reply_packet_info_buffer_size() -> usize {
        0
    }

    /// Go `ReadUDPWithReplyInfo` on other systems: a plain recvfrom.
    pub fn read_udp_with_reply_info<S: AsSock>(conn: &S, local: &ReplySocketInfo, payload: &mut [u8], _oob: &mut [u8]) -> io::Result<(usize, SocketAddr, ReplyInfo)> {
        let sock = SockRef::from(conn);
        // SAFETY: recv_from only writes initialized bytes into the buffer;
        // viewing initialized u8 as MaybeUninit<u8> is always valid.
        let buf = unsafe { &mut *(payload as *mut [u8] as *mut [MaybeUninit<u8>]) };
        let (n, from) = sock.recv_from(buf)?;
        let src = from.as_socket().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "recvfrom returned no source address"))?;
        Ok((n, src, ReplyInfo { source_ip: local.local_ip, if_index: 0 }))
    }

    /// Go `WriteUDPWithReplyInfo` on other systems: a plain sendto.
    pub fn write_udp_with_reply_info<S: AsSock>(conn: &S, local: &ReplySocketInfo, payload: &[u8], dst: &SocketAddr, _info: &ReplyInfo) -> io::Result<usize> {
        SockRef::from(conn).send_to(payload, &socket2::SockAddr::from(sockaddr_for_family(local.v4, dst)?))
    }
}

// ---- control messages (the Linux layout: cmsghdr { len: usize, level:
// i32, type: i32 }, data aligned to usize) ----

const SOL_IP: i32 = 0;
const IP_PKTINFO: i32 = 8;
const SOL_IPV6: i32 = 41;
const IPV6_PKTINFO: i32 = 50;
const SIZEOF_INET4_PKTINFO: usize = 12;
const SIZEOF_INET6_PKTINFO: usize = 20;
const SIZEOF_CMSGHDR: usize = std::mem::size_of::<usize>() + 8;

fn cmsg_align(len: usize) -> usize {
    let a = std::mem::size_of::<usize>();
    (len + a - 1) & !(a - 1)
}

/// Go `unix.PktInfo6`/`unix.PktInfo4` of a reply: the control message
/// carrying the source address and interface.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn pktinfo_control(family_v6: bool, info: &ReplyInfo) -> Vec<u8> {
    let (level, ty, data) = if family_v6 {
        // struct in6_pktinfo { addr[16], ifindex u32 }
        let mut data = vec![0u8; SIZEOF_INET6_PKTINFO];
        if reply_info_has_source_ip(info) {
            data[..16].copy_from_slice(&goip::to16(info.source_ip.as_ref().expect("checked")));
        }
        if info.if_index > 0 {
            data[16..20].copy_from_slice(&(info.if_index as u32).to_ne_bytes());
        }
        (SOL_IPV6, IPV6_PKTINFO, data)
    } else {
        // struct in_pktinfo { ifindex i32, spec_dst[4], addr[4] }
        let mut data = vec![0u8; SIZEOF_INET4_PKTINFO];
        if let Some(v4) = info.source_ip.as_ref().and_then(goip::to4) {
            if !v4.is_unspecified() {
                data[4..8].copy_from_slice(&v4.octets());
            }
        }
        if info.if_index > 0 {
            data[0..4].copy_from_slice(&info.if_index.to_ne_bytes());
        }
        (SOL_IP, IP_PKTINFO, data)
    };
    let hdr = cmsg_align(SIZEOF_CMSGHDR);
    let mut b = vec![0u8; hdr + cmsg_align(data.len())];
    let len = hdr + data.len();
    let w = std::mem::size_of::<usize>();
    b[..w].copy_from_slice(&len.to_ne_bytes()[..w]);
    b[w..w + 4].copy_from_slice(&level.to_ne_bytes());
    b[w + 4..w + 8].copy_from_slice(&ty.to_ne_bytes());
    b[hdr..hdr + data.len()].copy_from_slice(&data);
    b
}

/// The pktinfo in received control data, as Go's `ReadUDPWithReplyInfo`
/// reads it: the first IP_PKTINFO (its header destination, else its
/// spec_dst) or IPV6_PKTINFO wins; control data that does not parse is
/// ignored.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_reply_info(oob: &[u8], info: &mut ReplyInfo) {
    let w = std::mem::size_of::<usize>();
    let hdr = cmsg_align(SIZEOF_CMSGHDR);
    let mut msgs = Vec::new();
    let mut i = 0;
    // Go `unix.ParseSocketControlMessage`: one bad header fails it all.
    while i + hdr <= oob.len() {
        let b = &oob[i..];
        let mut len_bytes = [0u8; 8];
        len_bytes[..w].copy_from_slice(&b[..w]);
        let len = u64::from_ne_bytes(len_bytes) as usize;
        if len < SIZEOF_CMSGHDR || len > b.len() {
            return;
        }
        let level = i32::from_ne_bytes(b[w..w + 4].try_into().expect("4 bytes"));
        let ty = i32::from_ne_bytes(b[w + 4..w + 8].try_into().expect("4 bytes"));
        msgs.push((level, ty, &b[hdr.min(len)..len]));
        i += cmsg_align(len);
    }
    for (level, ty, data) in msgs {
        if level == SOL_IP && ty == IP_PKTINFO && data.len() >= SIZEOF_INET4_PKTINFO {
            info.if_index = i32::from_ne_bytes(data[0..4].try_into().expect("4 bytes"));
            let spec_dst = &data[4..8];
            let addr = &data[8..12];
            if addr.iter().any(|&b| b != 0) {
                info.source_ip = goip::ip_from_bytes(addr);
            } else if spec_dst.iter().any(|&b| b != 0) {
                info.source_ip = goip::ip_from_bytes(spec_dst);
            }
            return;
        }
        if level == SOL_IPV6 && ty == IPV6_PKTINFO && data.len() >= SIZEOF_INET6_PKTINFO {
            info.if_index = u32::from_ne_bytes(data[16..20].try_into().expect("4 bytes")) as i32;
            if data[..16].iter().any(|&b| b != 0) {
                info.source_ip = goip::ip_from_bytes(&data[..16]);
            }
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn reply_keys_follow_go() {
        let src: SocketAddr = "192.0.2.10:5353".parse().unwrap();
        assert_eq!(reply_key(None, &ReplyInfo::default()), "");
        assert_eq!(reply_key(Some(&src), &ReplyInfo::default()), "192.0.2.10:5353|");
        let info = ReplyInfo { source_ip: Some(ip("::ffff:198.51.100.1")), if_index: 7 };
        assert_eq!(reply_key(Some(&src), &info), "192.0.2.10:5353|198.51.100.1|7");
        let unspecified = ReplyInfo { source_ip: Some(ip("0.0.0.0")), if_index: 0 };
        assert_eq!(reply_key(Some(&src), &unspecified), "192.0.2.10:5353|");
        let mapped: SocketAddr = "[::ffff:192.0.2.10]:53".parse().unwrap();
        assert_eq!(udp_addr_string(&mapped), "192.0.2.10:53");
        let v6: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
        assert_eq!(udp_addr_string(&v6), "[2001:db8::1]:53");
        let zoned = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 4_000_000));
        assert_eq!(udp_addr_string(&zoned), "[fe80::1%4000000]:53");
    }

    #[test]
    fn dial_source_ip_parses_like_go() {
        assert_eq!(resolve_dial_source_ip(" ").unwrap(), None);
        assert_eq!(resolve_dial_source_ip("::ffff:10.0.0.1").unwrap(), Some(ip("10.0.0.1")));
        assert_eq!(resolve_dial_source_ip("bogus").unwrap_err().to_string(), "invalid outbound source IP \"bogus\"");
        let mut dialer = Dialer::default();
        configure_outbound_tcp_dialer(&mut dialer, "", "2001:db8::5").unwrap();
        assert_eq!(dialer.local_addr, Some("[2001:db8::5]:0".parse().unwrap()));
        assert!(dialer.control.is_none());
    }

    #[test]
    fn pktinfo_control_round_trips() {
        let info = ReplyInfo { source_ip: Some(ip("198.51.100.7")), if_index: 3 };
        let control = pktinfo_control(false, &info);
        assert_eq!(control.len(), cmsg_align(SIZEOF_CMSGHDR) + cmsg_align(SIZEOF_INET4_PKTINFO));
        // As sent, the address is the spec_dst; read back it comes through
        // the same fallback.
        let mut got = ReplyInfo::default();
        parse_reply_info(&control, &mut got);
        assert_eq!(got, info);

        let info6 = ReplyInfo { source_ip: Some(ip("2001:db8::7")), if_index: 9 };
        let mut got = ReplyInfo::default();
        parse_reply_info(&pktinfo_control(true, &info6), &mut got);
        assert_eq!(got, info6);

        // A truncated header makes the whole control buffer unreadable.
        let mut got = ReplyInfo { source_ip: Some(ip("10.0.0.1")), if_index: 0 };
        let mut bad = pktinfo_control(false, &info);
        bad[0] = 0xff;
        parse_reply_info(&bad, &mut got);
        assert_eq!(got.source_ip, Some(ip("10.0.0.1")));
    }

    #[test]
    fn udp_replies_carry_and_report_their_address() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let local = enable_udp_reply_packet_info(&server).unwrap();
        assert_eq!(local, ReplySocketInfo { local_ip: Some(ip("127.0.0.1")), v4: true });
        let client = dial_outbound_udp(&server.local_addr().unwrap(), "", "127.0.0.1", 1 << 16).unwrap();
        client.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        client.send(b"ping").unwrap();

        let mut payload = [0u8; 64];
        let mut oob = vec![0u8; udp_reply_packet_info_buffer_size()];
        let (n, src, info) = read_udp_with_reply_info(&server, &local, &mut payload, &mut oob).unwrap();
        assert_eq!(&payload[..n], b"ping");
        assert_eq!(src, client.local_addr().unwrap());
        assert_eq!(info.source_ip, Some(ip("127.0.0.1")));
        if cfg!(target_os = "linux") {
            assert!(info.if_index > 0, "pktinfo ifindex: {info:?}");
        }

        assert_eq!(write_udp_with_reply_info(&server, &local, b"pong", &src, &info).unwrap(), 4);
        let mut buf = [0u8; 16];
        let n = client.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"pong");
    }
}
