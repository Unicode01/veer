//! Go's `net.ListenConfig` and `net.Dialer` as the workers use them, on
//! socket2 sockets handed to tokio: the socket options Go sets by default
//! (SO_REUSEADDR on TCP listeners, IPV6_V6ONLY by network, SO_BROADCAST on
//! datagram sockets, the listen backlog from net.core.somaxconn, TCP_NODELAY
//! and 15 s / 15 s / 9 keepalive on accepted and dialled TCP connections,
//! close-on-exec and non-blocking), the address family Go picks for
//! `tcp`/`tcp4`/`tcp6` (`favoriteAddrFamily`), and Go's error texts
//! (`*net.OpError`: `listen tcp4 127.0.0.1:80: bind: address already in
//! use`), which reach the API as a rule's `runtime_error`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{anyhow, Result};
use socket2::{Domain, SockAddr, SockRef, Socket, TcpKeepalive, Type};
use veer_gocompat::os::io_text;
use veer_sys::goip;
use veer_sys::netutil::split_host_port;
use veer_sys::socketio::{ControlFn, Dialer};

use crate::gocontext::Ctx;

/// Go `net.JoinHostPort`.
pub fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Go `(*net.TCPAddr).String()` / `(*net.UDPAddr).String()` of an address
/// that may lack an IP (`:80`).
fn addr_string(ip: Option<&IpAddr>, zone: &str, port: u16) -> String {
    let mut host = ip.map(goip::ip_string).unwrap_or_default();
    if !zone.is_empty() {
        host.push('%');
        host.push_str(zone);
    }
    join_host_port(&host, &port.to_string())
}

/// A host:port resolved the way Go resolves a literal (no DNS: the workers
/// only see literals).
#[derive(Debug, Clone)]
pub struct ResolvedAddr {
    pub ip: Option<IpAddr>,
    pub zone: String,
    pub port: u16,
}

impl ResolvedAddr {
    /// Go's `Addr.String()`.
    pub fn text(&self) -> String {
        addr_string(self.ip.as_ref(), &self.zone, self.port)
    }
}

/// Go `net.ResolveTCPAddr`/`ResolveUDPAddr` of a literal address; the
/// error text is Go's `*net.OpError` body (without the op prefix).
pub fn resolve_literal_addr(addr: &str) -> Result<ResolvedAddr> {
    let (host, port) = split_host_port(addr)?;
    let port = parse_port(&port).ok_or_else(|| anyhow!("address {addr}: invalid port"))?;
    if host.is_empty() {
        return Ok(ResolvedAddr { ip: None, zone: String::new(), port });
    }
    match goip::parse_addr(&host) {
        Ok((ip, zone)) => Ok(ResolvedAddr { ip: Some(ip), zone, port }),
        Err(_) => Err(anyhow!("lookup {host}: no such host")),
    }
}

/// Go `parsePort` for the decimal ports the workers build.
fn parse_port(port: &str) -> Option<u16> {
    if port.is_empty() || !port.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    port.parse::<u32>().ok().filter(|p| *p <= 65535).map(|p| p as u16)
}

/// The socket family Go picks (`favoriteAddrFamily`): the family and
/// whether IPV6_V6ONLY is set.
fn favorite_family(network: &str, ip: Option<&IpAddr>, listen: bool) -> (Domain, bool) {
    match network.as_bytes().last() {
        Some(b'4') => return (Domain::IPV4, false),
        Some(b'6') => return (Domain::IPV6, true),
        _ => {}
    }
    let wildcard = ip.is_none_or(goip::is_unspecified);
    if listen && wildcard {
        return (Domain::IPV6, false);
    }
    if ip.is_none_or(|ip| goip::to4(ip).is_some()) {
        return (Domain::IPV4, false);
    }
    (Domain::IPV6, false)
}

/// The socket address of `ip:port` for a socket of `domain` (Go
/// `ipToSockaddr`); the error is Go's AddrError text.
fn sockaddr_in(domain: Domain, ip: Option<&IpAddr>, zone: &str, port: u16) -> io::Result<SocketAddr> {
    if domain == Domain::IPV4 {
        let v4 = match ip {
            None => Ipv4Addr::UNSPECIFIED,
            Some(ip) => goip::to4(ip).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("address {}: non-IPv4 address", goip::ip_string(ip))))?,
        };
        return Ok(SocketAddr::V4(SocketAddrV4::new(v4, port)));
    }
    let v6 = match ip {
        None => Ipv6Addr::UNSPECIFIED,
        Some(IpAddr::V4(v4)) if v4.is_unspecified() => Ipv6Addr::UNSPECIFIED,
        Some(IpAddr::V4(v4)) => v4.to_ipv6_mapped(),
        Some(IpAddr::V6(v6)) => *v6,
    };
    let scope = zone_index(zone);
    Ok(SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope)))
}

/// Go's zone to scope id: an interface index or name.
fn zone_index(zone: &str) -> u32 {
    if zone.is_empty() {
        return 0;
    }
    if let Ok(n) = zone.parse::<u32>() {
        return n;
    }
    #[cfg(target_os = "linux")]
    if let Ok(link) = veer_sys::nlretry::link_by_name(zone) {
        return link.attrs().index as u32;
    }
    0
}

/// Go `maxListenerBacklog`: net.core.somaxconn, SOMAXCONN (4096) when it
/// cannot be read.
fn max_listener_backlog() -> i32 {
    static BACKLOG: OnceLock<i32> = OnceLock::new();
    *BACKLOG.get_or_init(|| {
        let Ok(text) = std::fs::read_to_string("/proc/sys/net/core/somaxconn") else { return 4096 };
        let digits: String = text.trim_start().chars().take_while(|c| c.is_ascii_digit()).collect();
        match digits.parse::<u64>() {
            Ok(n) if n > 0 => n.min(i32::MAX as u64) as i32,
            _ => 4096,
        }
    })
}

/// A socket error under one of Go's syscall names (`bind: ...`).
fn syscall_text(name: &str, err: &io::Error) -> String {
    format!("{name}: {}", io_text(err))
}

fn new_socket(domain: Domain, ty: Type, v6only: bool) -> std::result::Result<Socket, String> {
    let socket = Socket::new(domain, ty, None).map_err(|err| syscall_text("socket", &err))?;
    socket.set_nonblocking(true).map_err(|err| syscall_text("setnonblock", &err))?;
    if domain == Domain::IPV6 {
        socket.set_only_v6(v6only).map_err(|err| syscall_text("setsockopt", &err))?;
    }
    if ty == Type::DGRAM {
        socket.set_broadcast(true).map_err(|err| syscall_text("setsockopt", &err))?;
    }
    Ok(socket)
}

/// Go `ListenConfig{Control}.Listen(ctx, network, addr)` for TCP: a bound,
/// listening, non-blocking socket. The error reads like Go's
/// (`listen tcp4 127.0.0.1:80: bind: address already in use`).
pub fn go_listen_tcp(network: &str, addr: &str, control: Option<&ControlFn>) -> Result<std::net::TcpListener> {
    let resolved = resolve_literal_addr(addr).map_err(|err| anyhow!("listen {network}: {err:#}"))?;
    let fail = |text: String| anyhow!("listen {network} {}: {text}", resolved.text());
    let (domain, v6only) = favorite_family(network, resolved.ip.as_ref(), true);
    let sockaddr = sockaddr_in(domain, resolved.ip.as_ref(), &resolved.zone, resolved.port).map_err(|err| fail(err.to_string()))?;
    let socket = new_socket(domain, Type::STREAM, v6only).map_err(fail)?;
    // Go sets SO_REUSEADDR on Unix listeners only (on Windows it would let
    // a socket take a port another one listens on).
    #[cfg(unix)]
    socket.set_reuse_address(true).map_err(|err| fail(syscall_text("setsockopt", &err)))?;
    if let Some(control) = control {
        control(SockRef::from(&socket)).map_err(|err| fail(io_text(&err)))?;
    }
    socket.bind(&SockAddr::from(sockaddr)).map_err(|err| fail(syscall_text("bind", &err)))?;
    // Linux hands the options on to every connection the socket accepts.
    #[cfg(target_os = "linux")]
    set_go_tcp_conn_options(&socket);
    socket.listen(max_listener_backlog()).map_err(|err| fail(syscall_text("listen", &err)))?;
    Ok(socket.into())
}

/// Go `ListenConfig{Control}.ListenPacket(ctx, network, addr)` for UDP.
pub fn go_listen_udp(network: &str, addr: &str, control: Option<&ControlFn>) -> Result<std::net::UdpSocket> {
    let resolved = resolve_literal_addr(addr).map_err(|err| anyhow!("listen {network}: {err:#}"))?;
    let fail = |text: String| anyhow!("listen {network} {}: {text}", resolved.text());
    let (domain, v6only) = favorite_family(network, resolved.ip.as_ref(), true);
    let sockaddr = sockaddr_in(domain, resolved.ip.as_ref(), &resolved.zone, resolved.port).map_err(|err| fail(err.to_string()))?;
    let socket = new_socket(domain, Type::DGRAM, v6only).map_err(fail)?;
    if let Some(control) = control {
        control(SockRef::from(&socket)).map_err(|err| fail(io_text(&err)))?;
    }
    socket.bind(&SockAddr::from(sockaddr)).map_err(|err| fail(syscall_text("bind", &err)))?;
    Ok(socket.into())
}

/// What Go sets on every TCP connection it accepts or dials: TCP_NODELAY
/// and keepalive (15 s idle, 15 s interval, 9 probes). Failures are
/// ignored, as in Go.
pub fn set_go_tcp_conn_options<S: veer_sys::socketio::AsSock>(conn: &S) {
    let sock = SockRef::from(conn);
    let _ = sock.set_tcp_nodelay(true);
    #[allow(unused_mut)]
    let mut keepalive = TcpKeepalive::new().with_time(Duration::from_secs(15));
    #[cfg(any(target_os = "linux", windows))]
    {
        keepalive = keepalive.with_interval(Duration::from_secs(15));
    }
    #[cfg(target_os = "linux")]
    {
        keepalive = keepalive.with_retries(9);
    }
    let _ = sock.set_tcp_keepalive(&keepalive);
}

/// [`set_go_tcp_conn_options`] for a connection a [`go_listen_tcp`]
/// listener accepted: on Linux it has them from the listener, which saves
/// five system calls per connection.
pub fn set_go_tcp_accepted_options<S: veer_sys::socketio::AsSock>(conn: &S) {
    #[cfg(not(target_os = "linux"))]
    set_go_tcp_conn_options(conn);
    #[cfg(target_os = "linux")]
    let _ = conn;
}

/// The text of a Go dial error: `dial tcp 192.0.2.1:0->198.51.100.1:80:
/// connect: connection refused`.
fn dial_error(network: &str, local: Option<&SocketAddr>, remote: &str, text: &str) -> anyhow::Error {
    match local {
        Some(local) => anyhow!("dial {network} {}->{remote}: {text}", addr_string(Some(&local.ip()), "", local.port())),
        None => anyhow!("dial {network} {remote}: {text}"),
    }
}

/// The remote address of a literal `host:port` for a dial.
fn dial_target(network: &str, addr: &str) -> Result<SocketAddr> {
    let resolved = resolve_literal_addr(addr).map_err(|err| anyhow!("dial {network}: {err:#}"))?;
    let ip = match resolved.ip {
        // Go dials the local system for an empty host.
        None => IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(ip) => ip,
    };
    let ip = goip::canonical(&ip);
    Ok(match ip {
        IpAddr::V4(v4) => SocketAddr::V4(SocketAddrV4::new(v4, resolved.port)),
        IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, resolved.port, 0, zone_index(&resolved.zone))),
    })
}

/// Go `(&net.Dialer{Timeout, LocalAddr, Control}).DialContext(ctx,
/// network, addr)` for TCP: connects within `timeout` (or until `ctx` is
/// cancelled) and sets Go's connection options.
pub async fn go_dial_tcp(ctx: &Ctx, dialer: &Dialer, network: &str, addr: &str, timeout: Duration) -> Result<tokio::net::TcpStream> {
    let target = dial_target(network, addr)?;
    let remote = addr_string(Some(&target.ip()), "", target.port());
    let local = dialer.local_addr;
    if network == "tcp4" && goip::to4(&target.ip()).is_none() {
        return Err(dial_error(network, local.as_ref(), &remote, &format!("address {}: no suitable address found", goip::ip_string(&target.ip()))));
    }
    let socket = dialer.prepare(&target, Type::STREAM).map_err(|err| dial_error(network, local.as_ref(), &remote, &io_text(&err)))?;
    socket.set_nonblocking(true).map_err(|err| dial_error(network, local.as_ref(), &remote, &io_text(&err)))?;
    let socket = tokio::net::TcpSocket::from_std_stream(socket.into());
    let connect = socket.connect(target);
    let stream = tokio::select! {
        result = tokio::time::timeout(timeout, connect) => match result {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => return Err(dial_error(network, local.as_ref(), &remote, &syscall_text("connect", &err))),
            Err(_) => return Err(dial_error(network, local.as_ref(), &remote, "i/o timeout")),
        },
        _ = ctx.done() => return Err(dial_error(network, local.as_ref(), &remote, "operation was canceled")),
    };
    set_go_tcp_conn_options(&stream);
    Ok(stream)
}

/// Go `(&net.Dialer{LocalAddr, Control}).Dial(network, addr)` for UDP: a
/// connected, non-blocking UDP socket.
pub fn go_dial_udp(dialer: &Dialer, network: &str, target: &SocketAddr) -> Result<std::net::UdpSocket> {
    let remote = addr_string(Some(&target.ip()), "", target.port());
    let local = dialer.local_addr;
    let fail = |text: String| dial_error(network, local.as_ref(), &remote, &text);
    let v4 = goip::to4(&target.ip()).is_some();
    if network == "udp4" && !v4 {
        return Err(fail(format!("address {}: no suitable address found", goip::ip_string(&target.ip()))));
    }
    let socket = dialer.prepare(target, Type::DGRAM).map_err(|err| fail(io_text(&err)))?;
    let domain = if v4 { Domain::IPV4 } else { Domain::IPV6 };
    let remote_addr = sockaddr_in(domain, Some(&target.ip()), "", target.port()).map_err(|err| fail(err.to_string()))?;
    socket.connect(&SockAddr::from(remote_addr)).map_err(|err| fail(syscall_text("connect", &err)))?;
    socket.set_nonblocking(true).map_err(|err| fail(io_text(&err)))?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn accepted_connections_have_the_listeners_options() {
        let ln = go_listen_tcp("tcp", "127.0.0.1:0", None).unwrap();
        ln.set_nonblocking(false).unwrap();
        let _client = std::net::TcpStream::connect(ln.local_addr().unwrap()).unwrap();
        let (conn, _) = ln.accept().unwrap();
        set_go_tcp_accepted_options(&conn);
        let sock = SockRef::from(&conn);
        assert!(sock.tcp_nodelay().unwrap() && sock.keepalive().unwrap());
        assert_eq!((sock.tcp_keepalive_time().unwrap(), sock.tcp_keepalive_interval().unwrap()), (Duration::from_secs(15), Duration::from_secs(15)));
        assert_eq!(sock.tcp_keepalive_retries().unwrap(), 9);
    }

    #[test]
    fn families_follow_go() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(favorite_family("tcp4", None, true), (Domain::IPV4, false));
        assert_eq!(favorite_family("tcp6", Some(&ip("::1")), true), (Domain::IPV6, true));
        assert_eq!(favorite_family("tcp", None, true), (Domain::IPV6, false));
        assert_eq!(favorite_family("tcp", Some(&ip("0.0.0.0")), true), (Domain::IPV6, false));
        assert_eq!(favorite_family("tcp", Some(&ip("10.0.0.1")), true), (Domain::IPV4, false));
        assert_eq!(favorite_family("tcp", Some(&ip("2001:db8::1")), false), (Domain::IPV6, false));
        assert_eq!(favorite_family("tcp", Some(&ip("10.0.0.1")), false), (Domain::IPV4, false));
    }

    #[test]
    fn addresses_print_like_go() {
        assert_eq!(resolve_literal_addr(":80").unwrap().text(), ":80");
        assert_eq!(resolve_literal_addr("[::]:443").unwrap().text(), "[::]:443");
        assert_eq!(resolve_literal_addr("[::ffff:10.0.0.1]:53").unwrap().text(), "10.0.0.1:53");
        assert_eq!(join_host_port("2001:db8::1", "80"), "[2001:db8::1]:80");
        assert_eq!(format!("{:#}", resolve_literal_addr("10.0.0.1").unwrap_err()), "address 10.0.0.1: missing port in address");
    }

    #[test]
    fn listen_errors_read_like_go() {
        let first = go_listen_tcp("tcp4", "127.0.0.1:0", None).unwrap();
        let port = first.local_addr().unwrap().port();
        let addr = format!("127.0.0.1:{port}");
        let err = go_listen_tcp("tcp4", &addr, None).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.starts_with(&format!("listen tcp4 {addr}: bind: ")), "{text}");
        if cfg!(target_os = "linux") {
            assert_eq!(text, format!("listen tcp4 {addr}: bind: address already in use"));
        }
        let udp = go_listen_udp("udp4", "127.0.0.1:0", None).unwrap();
        let addr = format!("127.0.0.1:{}", udp.local_addr().unwrap().port());
        let text = format!("{:#}", go_listen_udp("udp4", &addr, None).unwrap_err());
        assert!(text.starts_with(&format!("listen udp4 {addr}: bind: ")), "{text}");
    }

    #[tokio::test]
    async fn dial_connects_and_reports_refusals() {
        let listener = tokio::net::TcpListener::from_std(go_listen_tcp("tcp4", "127.0.0.1:0", None).unwrap()).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let ctx = Ctx::background();
        let stream = go_dial_tcp(&ctx, &Dialer::default(), "tcp", &addr, Duration::from_secs(5)).await.unwrap();
        assert!(stream.nodelay().unwrap());
        drop(listener);
        let err = go_dial_tcp(&ctx, &Dialer::default(), "tcp", &addr, Duration::from_secs(5)).await.unwrap_err();
        assert!(format!("{err:#}").starts_with(&format!("dial tcp {addr}: connect: ")), "{err:#}");
    }
}
