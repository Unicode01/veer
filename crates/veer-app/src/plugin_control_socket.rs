//! Port of internal/app/plugin_control_socket.go: the registry of
//! persistent plugin sockets (`net.socket.*`): TCP connections and
//! listeners, UDP sockets, each a handle `sock_<32 hex>` owned by a plugin
//! control generation, at most 32 per plugin. A transactional upgrade
//! moves a generation's sockets (and their watchers) to the candidate
//! generation ([`PluginControlSocketRegistry::transfer_plugin_generation`]);
//! a cold replacement, a deactivation or the runtime's close closes them.
//!
//! Go's `net.Conn`, `net.PacketConn` and deadline listener are the traits
//! [`PluginControlNetConn`], [`PluginControlPacketConn`] and
//! [`PluginControlDeadlineListener`]; every read, write and accept takes
//! its timeout (Go set a deadline first and cleared it after). The std
//! socket implementations here are what the Linux transport
//! (plugin_control_socket_linux.rs) and the tests hand the registry; their
//! errors read like Go's `*net.OpError`
//! (`read tcp4 10.0.0.1:179->10.0.0.2:40000: read: connection reset by peer`).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::os::io_text;
use veer_gocompat::time::GoTime;
use veer_sys::goip;

use crate::config::go_trim_space;
use crate::gosync::Mutex;
use crate::model::LoadedPlugin;
use crate::plugin_control::{
    normalize_plugin_control_namespace, plugin_control_has_namespace_access, plugin_control_has_net_access, plugin_control_net_endpoint_policy_for,
};
use crate::plugin_control_runtime::err_plugin_runtime_target_not_loaded;
use crate::plugin_manifest::pending::plugin_control_has_permission;
use crate::plugin_native_manifest::plugin_handles_async_events;

pub use crate::plugin_control_socket_events::{
    PluginControlSocketEvent, PluginControlSocketEventHandler, PluginControlSocketWatchInfo, PluginControlSocketWatchRuntime, PluginControlSocketWatchSpec,
};

/// Go `pluginControlSocketMaxPerPlugin`.
pub const PLUGIN_CONTROL_SOCKET_MAX_PER_PLUGIN: usize = 32;
/// Go `pluginControlSocketMaxPayload`.
pub const PLUGIN_CONTROL_SOCKET_MAX_PAYLOAD: i64 = 1 << 20;
/// Go `pluginControlSocketDefaultTimeout`.
pub const PLUGIN_CONTROL_SOCKET_DEFAULT_TIMEOUT: Duration = Duration::from_secs(1);
/// Go `pluginControlSocketMaxTimeout`.
pub const PLUGIN_CONTROL_SOCKET_MAX_TIMEOUT: Duration = Duration::from_secs(15);
/// Go `pluginControlSocketHandleBytes`.
pub const PLUGIN_CONTROL_SOCKET_HANDLE_BYTES: usize = 16;

/// Go `errPluginControlSocketNotFound`.
#[derive(Debug, Clone, Copy)]
pub struct PluginControlSocketNotFound;

impl std::fmt::Display for PluginControlSocketNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("plugin socket handle not found")
    }
}

impl std::error::Error for PluginControlSocketNotFound {}

/// Go `errPluginControlSocketTimeout`.
#[derive(Debug, Clone, Copy)]
pub struct PluginControlSocketTimeout;

impl std::fmt::Display for PluginControlSocketTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("plugin socket operation timed out")
    }
}

impl std::error::Error for PluginControlSocketTimeout {}

/// `errors.Is(err, errPluginControlSocketNotFound)`.
pub fn is_plugin_control_socket_not_found(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.downcast_ref::<PluginControlSocketNotFound>().is_some())
}

/// A network error of a socket (Go's `*net.OpError` or `io.EOF`): its
/// Go text, and what `net.Error.Timeout()`, `errors.Is(err, net.ErrClosed)`
/// and `errors.Is(err, io.EOF)` report.
#[derive(Debug, Clone)]
pub struct GoNetError {
    pub text: String,
    pub timeout: bool,
    pub closed: bool,
    pub eof: bool,
}

impl std::fmt::Display for GoNetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for GoNetError {}

impl GoNetError {
    /// Go `io.EOF`.
    pub fn eof() -> anyhow::Error {
        anyhow::Error::new(GoNetError { text: "EOF".into(), timeout: false, closed: false, eof: true })
    }
}

fn net_error_of(err: &anyhow::Error) -> Option<&GoNetError> {
    err.chain().find_map(|cause| cause.downcast_ref::<GoNetError>())
}

/// `errors.Is(err, io.EOF)`.
pub fn plugin_control_socket_error_is_eof(err: &anyhow::Error) -> bool {
    net_error_of(err).is_some_and(|err| err.eof)
}

/// `errors.Is(err, net.ErrClosed)`.
pub fn plugin_control_socket_error_is_closed(err: &anyhow::Error) -> bool {
    net_error_of(err).is_some_and(|err| err.closed)
}

/// Go `pluginControlSocketErrorIsTimeout`.
pub fn plugin_control_socket_error_is_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<PluginControlSocketTimeout>().is_some()
            || cause.downcast_ref::<GoNetError>().is_some_and(|err| err.timeout)
            || cause.downcast_ref::<io::Error>().is_some_and(|err| matches!(err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock))
    })
}

// ======== addresses ========

/// Go's `net.Addr` of a socket: a TCP or UDP address, or another
/// implementation (tests) known only by its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginControlSocketAddr {
    Tcp(SocketAddr),
    Udp(SocketAddr),
    Other(String),
}

/// Go `(*net.TCPAddr).String()` of an address.
pub fn go_socket_addr_string(addr: &SocketAddr) -> String {
    let mut host = goip::ip_string(&addr.ip());
    if let SocketAddr::V6(v6) = addr {
        if v6.scope_id() != 0 {
            host = format!("{host}%{}", v6.scope_id());
        }
    }
    crate::worker::gonet::join_host_port(&host, &addr.port().to_string())
}

impl PluginControlSocketAddr {
    /// Go `Addr.String()`.
    pub fn go_string(&self) -> String {
        match self {
            PluginControlSocketAddr::Tcp(addr) | PluginControlSocketAddr::Udp(addr) => go_socket_addr_string(addr),
            PluginControlSocketAddr::Other(text) => text.clone(),
        }
    }

    /// The socket address of a TCP or UDP address.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match self {
            PluginControlSocketAddr::Tcp(addr) | PluginControlSocketAddr::Udp(addr) => Some(*addr),
            PluginControlSocketAddr::Other(_) => None,
        }
    }
}

// ======== connections ========

/// Go `net.Conn` as the registry uses it.
pub trait PluginControlNetConn: Send + Sync {
    /// `SetReadDeadline(now + timeout)`, `Read`. End of stream is
    /// [`GoNetError::eof`].
    fn read(&self, buf: &mut [u8], timeout: Duration) -> Result<usize>;
    /// `SetWriteDeadline(now + timeout)`, `Write`.
    fn write(&self, buf: &[u8], timeout: Duration) -> Result<usize>;
    fn local_addr(&self) -> Option<PluginControlSocketAddr>;
    fn remote_addr(&self) -> Option<PluginControlSocketAddr>;
    fn close(&self) -> Result<()>;
    /// Go's `conn.(*net.TCPConn)`: the TCP stream when it is one.
    fn tcp_stream(&self) -> Option<&TcpStream> {
        None
    }
}

/// Go `net.PacketConn` as the registry uses it.
pub trait PluginControlPacketConn: Send + Sync {
    fn read_from(&self, buf: &mut [u8], timeout: Duration) -> Result<(usize, Option<PluginControlSocketAddr>)>;
    fn write_to(&self, buf: &[u8], addr: &PluginControlSocketAddr, timeout: Duration) -> Result<usize>;
    fn local_addr(&self) -> Option<PluginControlSocketAddr>;
    fn close(&self) -> Result<()>;
}

/// Go `pluginControlDeadlineListener`.
pub trait PluginControlDeadlineListener: Send + Sync {
    /// `SetDeadline(now + timeout)`, `Accept`.
    fn accept(&self, timeout: Duration) -> Result<Box<dyn PluginControlNetConn>>;
    fn addr(&self) -> Option<PluginControlSocketAddr>;
    fn close(&self) -> Result<()>;
}

/// The address text of an `*net.OpError`: `src->dst`, ` dst` or nothing.
fn op_error(op: &str, net: &str, source: Option<&PluginControlSocketAddr>, addr: Option<&PluginControlSocketAddr>, text: &str, err: &io::Error) -> anyhow::Error {
    let timeout = matches!(err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock);
    let detail = if timeout { "i/o timeout".to_string() } else { format!("{text}: {}", io_text(err)) };
    anyhow::Error::new(GoNetError { text: op_error_text(op, net, source, addr, &detail), timeout, closed: false, eof: false })
}

fn op_error_text(op: &str, net: &str, source: Option<&PluginControlSocketAddr>, addr: Option<&PluginControlSocketAddr>, detail: &str) -> String {
    let mut text = op.to_string();
    if !net.is_empty() {
        text.push(' ');
        text.push_str(net);
    }
    if let Some(source) = source {
        text.push(' ');
        text.push_str(&source.go_string());
    }
    if let Some(addr) = addr {
        text.push_str(if source.is_some() { "->" } else { " " });
        text.push_str(&addr.go_string());
    }
    text.push_str(": ");
    text.push_str(detail);
    text
}

fn closed_error(op: &str, net: &str, source: Option<&PluginControlSocketAddr>, addr: Option<&PluginControlSocketAddr>) -> anyhow::Error {
    anyhow::Error::new(GoNetError {
        text: op_error_text(op, net, source, addr, "use of closed network connection"),
        timeout: false,
        closed: true,
        eof: false,
    })
}

/// A timeout std accepts (it refuses zero).
fn socket_timeout(timeout: Duration) -> Option<Duration> {
    Some(timeout.max(Duration::from_micros(1)))
}

/// A TCP connection (Go `*net.TCPConn`): dialled or accepted. `network` is
/// the network the socket was made for (`tcp4`/`tcp6`), as Go's errors name
/// it.
pub struct PluginControlTcpConn {
    stream: TcpStream,
    network: String,
    local: Option<PluginControlSocketAddr>,
    remote: Option<PluginControlSocketAddr>,
    closed: AtomicBool,
}

impl PluginControlTcpConn {
    pub fn new(stream: TcpStream, network: &str) -> io::Result<PluginControlTcpConn> {
        stream.set_nonblocking(false)?;
        let local = stream.local_addr().ok().map(PluginControlSocketAddr::Tcp);
        let remote = stream.peer_addr().ok().map(PluginControlSocketAddr::Tcp);
        Ok(PluginControlTcpConn { stream, network: network.to_string(), local, remote, closed: AtomicBool::new(false) })
    }
}

impl PluginControlNetConn for PluginControlTcpConn {
    fn read(&self, buf: &mut [u8], timeout: Duration) -> Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error("read", &self.network, self.local.as_ref(), self.remote.as_ref()));
        }
        self.stream
            .set_read_timeout(socket_timeout(timeout))
            .map_err(|err| op_error("set", &self.network, self.local.as_ref(), self.remote.as_ref(), "setsockopt", &err))?;
        let result = (&self.stream).read(buf);
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error("read", &self.network, self.local.as_ref(), self.remote.as_ref()));
        }
        match result {
            Ok(0) if !buf.is_empty() => Err(GoNetError::eof()),
            Ok(n) => Ok(n),
            Err(err) => Err(op_error("read", &self.network, self.local.as_ref(), self.remote.as_ref(), "read", &err)),
        }
    }

    fn write(&self, buf: &[u8], timeout: Duration) -> Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error("write", &self.network, self.local.as_ref(), self.remote.as_ref()));
        }
        self.stream
            .set_write_timeout(socket_timeout(timeout))
            .map_err(|err| op_error("set", &self.network, self.local.as_ref(), self.remote.as_ref(), "setsockopt", &err))?;
        // Go's Write writes everything or fails.
        let mut written = 0;
        while written < buf.len() {
            match (&self.stream).write(&buf[written..]) {
                Ok(0) => return Err(op_error("write", &self.network, self.local.as_ref(), self.remote.as_ref(), "write", &io::Error::from(io::ErrorKind::WriteZero))),
                Ok(n) => written += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(op_error("write", &self.network, self.local.as_ref(), self.remote.as_ref(), "write", &err)),
            }
        }
        Ok(written)
    }

    fn local_addr(&self) -> Option<PluginControlSocketAddr> {
        self.local.clone()
    }

    fn remote_addr(&self) -> Option<PluginControlSocketAddr> {
        self.remote.clone()
    }

    fn close(&self) -> Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.stream.shutdown(Shutdown::Both);
        }
        Ok(())
    }

    fn tcp_stream(&self) -> Option<&TcpStream> {
        Some(&self.stream)
    }
}

/// A connected UDP socket (Go `*net.UDPConn` from a dial).
pub struct PluginControlUdpConn {
    socket: UdpSocket,
    network: String,
    local: Option<PluginControlSocketAddr>,
    remote: Option<PluginControlSocketAddr>,
    closed: AtomicBool,
}

impl PluginControlUdpConn {
    pub fn new(socket: UdpSocket, network: &str) -> io::Result<PluginControlUdpConn> {
        socket.set_nonblocking(false)?;
        let local = socket.local_addr().ok().map(PluginControlSocketAddr::Udp);
        let remote = socket.peer_addr().ok().map(PluginControlSocketAddr::Udp);
        Ok(PluginControlUdpConn { socket, network: network.to_string(), local, remote, closed: AtomicBool::new(false) })
    }
}

impl PluginControlNetConn for PluginControlUdpConn {
    fn read(&self, buf: &mut [u8], timeout: Duration) -> Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error("read", &self.network, self.local.as_ref(), self.remote.as_ref()));
        }
        self.socket
            .set_read_timeout(socket_timeout(timeout))
            .map_err(|err| op_error("set", &self.network, self.local.as_ref(), self.remote.as_ref(), "setsockopt", &err))?;
        let result = self.socket.recv(buf);
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error("read", &self.network, self.local.as_ref(), self.remote.as_ref()));
        }
        result.map_err(|err| op_error("read", &self.network, self.local.as_ref(), self.remote.as_ref(), "read", &err))
    }

    fn write(&self, buf: &[u8], timeout: Duration) -> Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error("write", &self.network, self.local.as_ref(), self.remote.as_ref()));
        }
        self.socket
            .set_write_timeout(socket_timeout(timeout))
            .map_err(|err| op_error("set", &self.network, self.local.as_ref(), self.remote.as_ref(), "setsockopt", &err))?;
        self.socket.send(buf).map_err(|err| op_error("write", &self.network, self.local.as_ref(), self.remote.as_ref(), "write", &err))
    }

    fn local_addr(&self) -> Option<PluginControlSocketAddr> {
        self.local.clone()
    }

    fn remote_addr(&self) -> Option<PluginControlSocketAddr> {
        self.remote.clone()
    }

    fn close(&self) -> Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = socket2::SockRef::from(&self.socket).shutdown(Shutdown::Both);
        }
        Ok(())
    }
}

/// A listening UDP socket (Go `*net.UDPConn` from `ListenPacket`).
pub struct PluginControlUdpPacketConn {
    socket: UdpSocket,
    network: String,
    local: Option<PluginControlSocketAddr>,
    closed: AtomicBool,
}

impl PluginControlUdpPacketConn {
    pub fn new(socket: UdpSocket, network: &str) -> io::Result<PluginControlUdpPacketConn> {
        socket.set_nonblocking(false)?;
        let local = socket.local_addr().ok().map(PluginControlSocketAddr::Udp);
        Ok(PluginControlUdpPacketConn { socket, network: network.to_string(), local, closed: AtomicBool::new(false) })
    }
}

impl PluginControlPacketConn for PluginControlUdpPacketConn {
    fn read_from(&self, buf: &mut [u8], timeout: Duration) -> Result<(usize, Option<PluginControlSocketAddr>)> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error("read", &self.network, self.local.as_ref(), None));
        }
        self.socket.set_read_timeout(socket_timeout(timeout)).map_err(|err| op_error("set", &self.network, self.local.as_ref(), None, "setsockopt", &err))?;
        let result = self.socket.recv_from(buf);
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error("read", &self.network, self.local.as_ref(), None));
        }
        match result {
            Ok((n, from)) => Ok((n, Some(PluginControlSocketAddr::Udp(from)))),
            Err(err) => Err(op_error("read", &self.network, self.local.as_ref(), None, "recvfrom", &err)),
        }
    }

    fn write_to(&self, buf: &[u8], addr: &PluginControlSocketAddr, timeout: Duration) -> Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error("write", &self.network, self.local.as_ref(), Some(addr)));
        }
        let Some(target) = addr.socket_addr() else {
            return Err(anyhow::Error::new(GoNetError {
                text: op_error_text("write", &self.network, self.local.as_ref(), Some(addr), "invalid argument"),
                timeout: false,
                closed: false,
                eof: false,
            }));
        };
        self.socket
            .set_write_timeout(socket_timeout(timeout))
            .map_err(|err| op_error("set", &self.network, self.local.as_ref(), Some(addr), "setsockopt", &err))?;
        let target = if self.local.as_ref().and_then(|local| local.socket_addr()).is_some_and(|local| local.is_ipv6()) {
            match target {
                SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
                other => other,
            }
        } else {
            target
        };
        self.socket.send_to(buf, target).map_err(|err| op_error("write", &self.network, self.local.as_ref(), Some(addr), "sendto", &err))
    }

    fn local_addr(&self) -> Option<PluginControlSocketAddr> {
        self.local.clone()
    }

    fn close(&self) -> Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = socket2::SockRef::from(&self.socket).shutdown(Shutdown::Both);
        }
        Ok(())
    }
}

/// A TCP listener (Go `*net.TCPListener`). Accepts wait for the listener
/// to become readable (poll on Linux, short sleeps elsewhere).
pub struct PluginControlTcpListener {
    listener: TcpListener,
    network: String,
    local: Option<PluginControlSocketAddr>,
    closed: AtomicBool,
}

impl PluginControlTcpListener {
    pub fn new(listener: TcpListener, network: &str) -> io::Result<PluginControlTcpListener> {
        listener.set_nonblocking(true)?;
        let local = listener.local_addr().ok().map(PluginControlSocketAddr::Tcp);
        Ok(PluginControlTcpListener { listener, network: network.to_string(), local, closed: AtomicBool::new(false) })
    }

    #[cfg(target_os = "linux")]
    fn wait_readable(&self, until: Instant) -> io::Result<bool> {
        use rustix::event::{PollFd, PollFlags, Timespec};
        loop {
            let remaining = until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            let timeout = Timespec { tv_sec: remaining.as_secs() as _, tv_nsec: remaining.subsec_nanos() as _ };
            let mut fds = [PollFd::new(&self.listener, PollFlags::IN)];
            match rustix::event::poll(&mut fds, Some(&timeout)) {
                Ok(0) => return Ok(false),
                Ok(_) => return Ok(true),
                Err(rustix::io::Errno::INTR) => continue,
                Err(err) => return Err(io::Error::from_raw_os_error(err.raw_os_error())),
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn wait_readable(&self, until: Instant) -> io::Result<bool> {
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        std::thread::sleep(remaining.min(Duration::from_millis(5)));
        Ok(true)
    }
}

impl PluginControlDeadlineListener for PluginControlTcpListener {
    fn accept(&self, timeout: Duration) -> Result<Box<dyn PluginControlNetConn>> {
        let until = Instant::now() + timeout;
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(closed_error("accept", &self.network, None, self.local.as_ref()));
            }
            match self.listener.accept() {
                Ok((stream, _)) => {
                    crate::worker::gonet::set_go_tcp_conn_options(&stream);
                    let conn = PluginControlTcpConn::new(stream, &self.network).map_err(|err| op_error("accept", &self.network, None, self.local.as_ref(), "accept", &err))?;
                    return Ok(Box::new(conn));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => {
                    if self.closed.load(Ordering::Acquire) {
                        return Err(closed_error("accept", &self.network, None, self.local.as_ref()));
                    }
                    return Err(op_error("accept", &self.network, None, self.local.as_ref(), "accept", &err));
                }
            }
            match self.wait_readable(until) {
                Ok(true) => continue,
                Ok(false) => return Err(op_error("accept", &self.network, None, self.local.as_ref(), "accept", &io::Error::from(io::ErrorKind::TimedOut))),
                Err(err) => return Err(op_error("accept", &self.network, None, self.local.as_ref(), "accept", &err)),
            }
        }
    }

    fn addr(&self) -> Option<PluginControlSocketAddr> {
        self.local.clone()
    }

    fn close(&self) -> Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = socket2::SockRef::from(&self.listener).shutdown(Shutdown::Read);
        }
        Ok(())
    }
}

// ======== the transport ========

/// Go `pluginControlSocketOpenRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlSocketOpenRequest {
    pub network: String,
    pub namespace: String,
    pub interface: String,
    pub local_ip: Option<IpAddr>,
    pub local_port: i64,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: i64,
    pub timeout: Duration,
    pub keep_alive: Duration,
    pub no_delay: bool,
}

/// Go `pluginControlSocketListenRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlSocketListenRequest {
    pub network: String,
    pub namespace: String,
    pub interface: String,
    pub local_ip: Option<IpAddr>,
    pub local_port: i64,
    pub keep_alive: Duration,
    pub no_delay: bool,
}

/// The `net.Conn` a dial returns: a TCP stream or a connected UDP socket
/// (the plugin network broker, plugin_control_client.rs, uses them
/// directly; Go told them apart with a `PacketConn` assertion).
#[derive(Debug)]
pub enum PluginControlSocketConn {
    Tcp(std::net::TcpStream),
    Udp(std::net::UdpSocket),
}

impl PluginControlSocketConn {
    /// The network name and the local and remote addresses, as Go's
    /// `OpError` prints them.
    pub fn addresses(&self) -> (&'static str, String, String) {
        let show = |addr: io::Result<SocketAddr>| addr.map(|addr| go_socket_addr_string(&addr)).unwrap_or_default();
        match self {
            PluginControlSocketConn::Tcp(stream) => ("tcp", show(stream.local_addr()), show(stream.peer_addr())),
            PluginControlSocketConn::Udp(socket) => ("udp", show(socket.local_addr()), show(socket.peer_addr())),
        }
    }

    /// The registry's view of the connection (`network` names it in
    /// errors).
    pub fn into_net_conn(self, network: &str) -> Result<Box<dyn PluginControlNetConn>> {
        match self {
            PluginControlSocketConn::Tcp(stream) => Ok(Box::new(PluginControlTcpConn::new(stream, network)?)),
            PluginControlSocketConn::Udp(socket) => Ok(Box::new(PluginControlUdpConn::new(socket, network)?)),
        }
    }
}

/// Go `pluginControlSocketTransport`, shared by the socket registry and the
/// plugin network broker (which only dials). `dial_conn` is the registry's
/// dial; transports that hand out other connections (tests) override it.
pub trait PluginControlSocketTransport: Send + Sync {
    fn dial(&self, req: &PluginControlSocketOpenRequest) -> Result<PluginControlSocketConn>;

    fn dial_conn(&self, req: &PluginControlSocketOpenRequest) -> Result<Box<dyn PluginControlNetConn>> {
        self.dial(req)?.into_net_conn(&req.network)
    }

    fn listen(&self, req: &PluginControlSocketListenRequest) -> Result<Box<dyn PluginControlDeadlineListener>> {
        Err(anyhow!("listen {} is unsupported by this socket transport", req.network))
    }

    fn listen_packet(&self, req: &PluginControlSocketListenRequest) -> Result<Box<dyn PluginControlPacketConn>> {
        Err(anyhow!("listen {} is unsupported by this socket transport", req.network))
    }
}

/// Go `newPluginControlSocketTransport`.
#[cfg(target_os = "linux")]
pub fn new_plugin_control_socket_transport() -> Arc<dyn PluginControlSocketTransport> {
    Arc::new(crate::plugin_control_socket_linux::LinuxPluginControlSocketTransport)
}

/// Go `newPluginControlSocketTransport`.
#[cfg(not(target_os = "linux"))]
pub fn new_plugin_control_socket_transport() -> Arc<dyn PluginControlSocketTransport> {
    Arc::new(crate::plugin_control_socket_other::UnsupportedPluginControlSocketTransport)
}

// ======== network helpers ========

/// Go `normalizePluginControlSocketNetwork`.
pub fn normalize_plugin_control_socket_network(value: &str) -> Result<String> {
    let value = veer_gocompat::strings::to_lower(go_trim_space(value));
    match value.as_str() {
        "tcp" | "tcp4" | "tcp6" | "udp" | "udp4" | "udp6" => Ok(value),
        _ => Err(anyhow!("network must be one of tcp, tcp4, tcp6, udp, udp4, udp6")),
    }
}

/// Go `pluginControlSocketIsTCP`.
pub fn plugin_control_socket_is_tcp(network: &str) -> bool {
    network.starts_with("tcp")
}

/// Go `pluginControlSocketIsUDP`.
pub fn plugin_control_socket_is_udp(network: &str) -> bool {
    network.starts_with("udp")
}

/// Go `pluginControlSocketIPIsIPv6`.
pub fn plugin_control_socket_ip_is_ipv6(ip: Option<&IpAddr>) -> bool {
    ip.is_some_and(|ip| goip::to4(ip).is_none())
}

/// Go `pluginControlSocketResolveNetwork`: the explicit network for the
/// addresses (`tcp` and `udp` pick the family of the addresses).
pub fn plugin_control_socket_resolve_network(network: &str, local_ip: Option<IpAddr>, remote_ip: Option<IpAddr>) -> Result<String> {
    let normalized = normalize_plugin_control_socket_network(network)?;
    let want_v6 = plugin_control_socket_ip_is_ipv6(remote_ip.as_ref()) || plugin_control_socket_ip_is_ipv6(local_ip.as_ref());
    if normalized.ends_with('4') && want_v6 {
        return Err(anyhow!("network {normalized} does not accept IPv6 addresses"));
    }
    if normalized.ends_with('6') {
        for ip in [local_ip, remote_ip].into_iter().flatten() {
            if !plugin_control_socket_ip_is_ipv6(Some(&ip)) {
                return Err(anyhow!("network {normalized} does not accept IPv4 addresses"));
            }
        }
    }
    Ok(match normalized.as_str() {
        "tcp" => if want_v6 { "tcp6" } else { "tcp4" }.to_string(),
        "udp" => if want_v6 { "udp6" } else { "udp4" }.to_string(),
        _ => normalized,
    })
}

/// Go `pluginControlSocketAddress`: `ip:port` (`:port` without an IP).
pub fn plugin_control_socket_address(ip: Option<&IpAddr>, port: i64) -> String {
    let host = ip.map(goip::ip_string).unwrap_or_default();
    crate::worker::gonet::join_host_port(&host, &port.to_string())
}

/// Go `pluginControlSocketRemoteEndpoint`: the IP and port (1..65535) of a
/// `host:port` text.
pub fn plugin_control_socket_remote_endpoint(value: &str) -> Option<(IpAddr, i64)> {
    let (host, port_text) = veer_sys::netutil::split_host_port(go_trim_space(value)).ok()?;
    let ip = goip::parse_ip(host.trim_matches(|c| c == '[' || c == ']'))?;
    let port = veer_gocompat::strconv::atoi(&port_text).ok()?;
    if !(1..=65535).contains(&port) {
        return None;
    }
    Some((ip, port))
}

/// Go `configurePluginControlTCPConn`: TCP_NODELAY as asked, keepalive
/// with the period when one is set (others connections: nothing).
pub fn configure_plugin_control_tcp_conn(conn: &dyn PluginControlNetConn, no_delay: bool, keep_alive: Duration) -> Result<()> {
    let Some(stream) = conn.tcp_stream() else { return Ok(()) };
    let source = conn.local_addr();
    let remote = conn.remote_addr();
    let set_error = |err: io::Error| {
        anyhow::Error::new(GoNetError {
            text: op_error_text("set", "tcp", source.as_ref(), remote.as_ref(), &format!("setsockopt: {}", io_text(&err))),
            timeout: false,
            closed: false,
            eof: false,
        })
    };
    stream.set_nodelay(no_delay).map_err(|err| anyhow!("set TCP_NODELAY: {:#}", set_error(err)))?;
    if !keep_alive.is_zero() {
        let sock = socket2::SockRef::from(stream);
        sock.set_keepalive(true).map_err(|err| anyhow!("enable TCP keepalive: {:#}", set_error(err)))?;
        // The kernel takes seconds; Go rounds up.
        let secs = keep_alive.as_nanos().div_ceil(1_000_000_000) as u64;
        sock.set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(Duration::from_secs(secs)))
            .map_err(|err| anyhow!("set TCP keepalive period: {:#}", set_error(err)))?;
    }
    Ok(())
}

// ======== the registry ========

/// Go `pluginControlSocketOwner`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PluginControlSocketOwner {
    pub plugin_id: String,
    pub generation: String,
}

impl PluginControlSocketOwner {
    pub fn new(plugin_id: &str, generation: &str) -> PluginControlSocketOwner {
        PluginControlSocketOwner { plugin_id: plugin_id.to_string(), generation: generation.to_string() }
    }
}

/// Go `pluginControlSocketInfo`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlSocketInfo {
    pub handle: String,
    pub network: String,
    pub kind: String,
    pub namespace: String,
    pub interface: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub parent_handle: String,
    pub state: String,
    pub created_at: GoTime,
    pub last_read_at: GoTime,
    pub last_write_at: GoTime,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub last_error: String,
    pub watch: Option<PluginControlSocketWatchInfo>,
}

/// Go `pluginControlSocketWriteRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlSocketWriteRequest {
    pub payload: Vec<u8>,
    pub remote_addr: Option<PluginControlSocketAddr>,
    pub timeout: Duration,
}

/// Go `pluginControlSocketReadResult`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlSocketReadResult {
    pub payload: Vec<u8>,
    pub remote_addr: Option<PluginControlSocketAddr>,
    pub timeout: bool,
    pub eof: bool,
}

/// Go `pluginControlSocketWriteResult`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlSocketWriteResult {
    pub bytes: i64,
}

/// Go `pluginControlSocketReservation`.
#[derive(Debug, Clone)]
pub struct PluginControlSocketReservation {
    owner: PluginControlSocketOwner,
    plugin_epoch: u64,
    generation_epoch: u64,
}

#[derive(Default)]
pub(crate) struct PluginControlSocketRegistryState {
    pub(crate) entries: HashMap<String, Arc<PluginControlSocketEntry>>,
    pub(crate) pending: HashMap<PluginControlSocketOwner, usize>,
    pub(crate) plugin_epoch: HashMap<String, u64>,
    pub(crate) generation_epoch: HashMap<PluginControlSocketOwner, u64>,
    pub(crate) closed: bool,
}

/// Go `pluginControlSocketRegistry`.
pub struct PluginControlSocketRegistry {
    transport: Option<Arc<dyn PluginControlSocketTransport>>,
    pub(crate) mu: Mutex<PluginControlSocketRegistryState>,
}

#[derive(Debug, Default)]
pub(crate) struct PluginControlSocketEntryMeta {
    last_read_at: GoTime,
    last_write_at: GoTime,
    bytes_read: u64,
    bytes_written: u64,
    last_error: String,
    eof: bool,
}

/// Go `pluginControlSocketEntry`. The owner changes only under the
/// registry's lock (a generation transfer); the handle is set once, when
/// the entry is committed.
pub struct PluginControlSocketEntry {
    pub(crate) read_mu: Mutex<()>,
    pub(crate) write_mu: Mutex<()>,
    meta: Mutex<PluginControlSocketEntryMeta>,
    pub(crate) watch: Mutex<Option<Arc<PluginControlSocketWatchRuntime>>>,
    pub(crate) owner: Mutex<PluginControlSocketOwner>,
    pub(crate) handle: OnceLock<String>,
    pub(crate) network: String,
    pub(crate) kind: String,
    pub(crate) namespace: String,
    pub(crate) interface_name: String,
    pub(crate) parent_handle: String,
    pub(crate) conn: Option<Box<dyn PluginControlNetConn>>,
    pub(crate) packet: Option<Box<dyn PluginControlPacketConn>>,
    pub(crate) listener: Option<Box<dyn PluginControlDeadlineListener>>,
    pub(crate) keep_alive: Duration,
    pub(crate) no_delay: bool,
    created_at: GoTime,
    closed: AtomicBool,
}

impl PluginControlSocketEntry {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        owner: PluginControlSocketOwner,
        network: &str,
        kind: &str,
        namespace: &str,
        interface_name: &str,
        parent_handle: &str,
        keep_alive: Duration,
        no_delay: bool,
    ) -> PluginControlSocketEntry {
        PluginControlSocketEntry {
            read_mu: Mutex::new(()),
            write_mu: Mutex::new(()),
            meta: Mutex::new(PluginControlSocketEntryMeta::default()),
            watch: Mutex::new(None),
            owner: Mutex::new(owner),
            handle: OnceLock::new(),
            network: network.to_string(),
            kind: kind.to_string(),
            namespace: namespace.to_string(),
            interface_name: interface_name.to_string(),
            parent_handle: parent_handle.to_string(),
            conn: None,
            packet: None,
            listener: None,
            keep_alive,
            no_delay,
            created_at: GoTime::now(),
            closed: AtomicBool::new(false),
        }
    }

    pub(crate) fn handle(&self) -> String {
        self.handle.get().cloned().unwrap_or_default()
    }

    pub(crate) fn owner(&self) -> PluginControlSocketOwner {
        self.owner.lock().clone()
    }

    /// Go `info`.
    pub fn info(&self) -> PluginControlSocketInfo {
        let watch = self.watch_info();
        let meta = self.meta.lock();
        let state = if self.listener.is_some() {
            "listening"
        } else if meta.eof {
            "eof"
        } else {
            "open"
        };
        let mut info = PluginControlSocketInfo {
            handle: self.handle(),
            network: self.network.clone(),
            kind: self.kind.clone(),
            namespace: normalize_plugin_control_namespace(&self.namespace),
            interface: self.interface_name.clone(),
            parent_handle: self.parent_handle.clone(),
            state: state.to_string(),
            created_at: self.created_at.clone(),
            last_read_at: meta.last_read_at.clone(),
            last_write_at: meta.last_write_at.clone(),
            bytes_read: meta.bytes_read,
            bytes_written: meta.bytes_written,
            last_error: meta.last_error.clone(),
            watch,
            ..Default::default()
        };
        if let Some(conn) = &self.conn {
            info.local_addr = conn.local_addr().map(|addr| addr.go_string()).unwrap_or_default();
            info.remote_addr = conn.remote_addr().map(|addr| addr.go_string()).unwrap_or_default();
        } else if let Some(packet) = &self.packet {
            info.local_addr = packet.local_addr().map(|addr| addr.go_string()).unwrap_or_default();
        } else if let Some(listener) = &self.listener {
            info.local_addr = listener.addr().map(|addr| addr.go_string()).unwrap_or_default();
        }
        info
    }

    /// Go `markRead`.
    pub(crate) fn mark_read(&self, n: usize) {
        let mut meta = self.meta.lock();
        meta.bytes_read += n as u64;
        meta.last_read_at = GoTime::now();
        meta.last_error.clear();
    }

    /// Go `markWrite`.
    pub(crate) fn mark_write(&self, n: usize) {
        let mut meta = self.meta.lock();
        meta.bytes_written += n as u64;
        meta.last_write_at = GoTime::now();
        meta.last_error.clear();
    }

    /// Go `markError`.
    pub(crate) fn mark_error(&self, err: &anyhow::Error) {
        self.meta.lock().last_error = format!("{err:#}");
    }

    /// Go `markEOF`.
    pub(crate) fn mark_eof(&self) {
        let mut meta = self.meta.lock();
        meta.eof = true;
        meta.last_read_at = GoTime::now();
    }

    /// Go `close` (once): stops the watcher, closes the endpoint.
    pub fn close(&self) -> Result<()> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.stop_watch();
        if let Some(conn) = &self.conn {
            return conn.close();
        }
        if let Some(packet) = &self.packet {
            return packet.close();
        }
        if let Some(listener) = &self.listener {
            return listener.close();
        }
        Ok(())
    }
}

/// Go `closePluginControlSocketEntries`.
fn close_plugin_control_socket_entries(entries: Vec<Arc<PluginControlSocketEntry>>) {
    for entry in entries {
        let _ = entry.close();
    }
}

/// Go `newPluginControlSocketHandle`: `sock_` and 16 random bytes in hex.
pub fn new_plugin_control_socket_handle() -> Result<String> {
    let mut raw = [0u8; PLUGIN_CONTROL_SOCKET_HANDLE_BYTES];
    getrandom::fill(&mut raw).map_err(|err| anyhow!("generate plugin socket handle: {err}"))?;
    Ok(format!("sock_{}", raw.iter().map(|byte| format!("{byte:02x}")).collect::<String>()))
}

impl PluginControlSocketRegistry {
    /// Go `newPluginControlSocketRegistry`.
    pub fn new(transport: Option<Arc<dyn PluginControlSocketTransport>>) -> Arc<PluginControlSocketRegistry> {
        Arc::new(PluginControlSocketRegistry { transport, mu: Mutex::new(PluginControlSocketRegistryState::default()) })
    }

    fn transport(&self) -> Result<&Arc<dyn PluginControlSocketTransport>> {
        self.transport.as_ref().ok_or_else(|| anyhow!("persistent socket transport is unavailable"))
    }

    /// Go `Open`: dials outside the lock, then commits the connection
    /// unless the plugin or generation was closed meanwhile.
    pub fn open(&self, plugin_id: &str, generation: &str, req: &PluginControlSocketOpenRequest) -> Result<PluginControlSocketInfo> {
        let transport = self.transport()?.clone();
        let reservation = self.reserve(plugin_id, generation)?;
        let conn = match transport.dial_conn(req) {
            Ok(conn) => conn,
            Err(err) => {
                self.release(&reservation);
                return Err(err);
            }
        };
        let kind = if plugin_control_socket_is_udp(&req.network) { "datagram" } else { "connection" };
        let mut entry = PluginControlSocketEntry::new(
            reservation.owner.clone(),
            &req.network,
            kind,
            &normalize_plugin_control_namespace(&req.namespace),
            &req.interface,
            "",
            req.keep_alive,
            req.no_delay,
        );
        entry.conn = Some(conn);
        let entry = Arc::new(entry);
        match self.commit(&reservation, entry.clone()) {
            Ok(info) => Ok(info),
            Err(err) => {
                let _ = entry.close();
                Err(err)
            }
        }
    }

    /// Go `Listen`: a TCP listener or a UDP socket.
    pub fn listen(&self, plugin_id: &str, generation: &str, req: &PluginControlSocketListenRequest) -> Result<PluginControlSocketInfo> {
        let transport = self.transport()?.clone();
        let reservation = self.reserve(plugin_id, generation)?;
        let tcp = plugin_control_socket_is_tcp(&req.network);
        let mut entry = PluginControlSocketEntry::new(
            reservation.owner.clone(),
            &req.network,
            if tcp { "listener" } else { "datagram" },
            &normalize_plugin_control_namespace(&req.namespace),
            &req.interface,
            "",
            req.keep_alive,
            req.no_delay,
        );
        if tcp {
            match transport.listen(req) {
                Ok(listener) => entry.listener = Some(listener),
                Err(err) => {
                    self.release(&reservation);
                    return Err(err);
                }
            }
        } else {
            match transport.listen_packet(req) {
                Ok(packet) => entry.packet = Some(packet),
                Err(err) => {
                    self.release(&reservation);
                    return Err(err);
                }
            }
        }
        let entry = Arc::new(entry);
        match self.commit(&reservation, entry.clone()) {
            Ok(info) => Ok(info),
            Err(err) => {
                let _ = entry.close();
                Err(err)
            }
        }
    }

    /// Go `Accept`: `(info, timed out)`.
    pub fn accept(&self, plugin_id: &str, generation: &str, handle: &str, timeout: Duration) -> Result<(PluginControlSocketInfo, bool)> {
        self.accept_with(plugin_id, generation, handle, timeout, false)
    }

    fn accept_with(&self, plugin_id: &str, generation: &str, handle: &str, timeout: Duration, watched: bool) -> Result<(PluginControlSocketInfo, bool)> {
        let entry = self.entry(plugin_id, generation, handle)?;
        let Some(listener) = &entry.listener else { return Err(anyhow!("socket {handle} is not a TCP listener")) };
        if !watched && entry.watching() {
            return Err(anyhow!("socket {handle} is watched; accepts are delivered to its worker"));
        }
        let reservation = self.reserve(plugin_id, generation)?;
        let _read = entry.read_mu.lock();
        let conn = match listener.accept(timeout) {
            Ok(conn) => conn,
            Err(err) => {
                self.release(&reservation);
                if plugin_control_socket_error_is_timeout(&err) {
                    return Ok((PluginControlSocketInfo::default(), true));
                }
                entry.mark_error(&err);
                return Err(err);
            }
        };
        let accepted = match accepted_entry(&entry, conn) {
            Ok(mut accepted) => {
                accepted.owner = Mutex::new(reservation.owner.clone());
                Arc::new(accepted)
            }
            Err(err) => {
                self.release(&reservation);
                return Err(err);
            }
        };
        match self.commit(&reservation, accepted.clone()) {
            Ok(info) => Ok((info, false)),
            Err(err) => {
                let _ = accepted.close();
                Err(err)
            }
        }
    }

    /// Go `Read`.
    pub fn read(&self, plugin_id: &str, generation: &str, handle: &str, max_bytes: i64, timeout: Duration) -> Result<PluginControlSocketReadResult> {
        let entry = self.entry(plugin_id, generation, handle)?;
        self.read_entry(&entry, handle, max_bytes, timeout, false)
    }

    /// Go `read` on an entry already looked up (`handle` as the caller gave
    /// it, for the messages). The watcher reads its own entry through it:
    /// Go's watcher looked the entry up again by the owner it had just
    /// read, and a generation transfer between the two stopped the watcher
    /// (the upgraded plugin got no more data).
    pub(crate) fn read_entry(&self, entry: &Arc<PluginControlSocketEntry>, handle: &str, max_bytes: i64, timeout: Duration, watched: bool) -> Result<PluginControlSocketReadResult> {
        if entry.listener.is_some() {
            return Err(anyhow!("socket {handle} is a listener"));
        }
        if !watched && entry.watching() {
            return Err(anyhow!("socket {handle} is watched; reads are delivered to its worker"));
        }
        let _read = entry.read_mu.lock();
        let mut buf = vec![0u8; max_bytes.max(0) as usize];
        let result = if let Some(conn) = &entry.conn {
            conn.read(&mut buf, timeout).map(|n| (n, None))
        } else if let Some(packet) = &entry.packet {
            packet.read_from(&mut buf, timeout)
        } else {
            return Err(anyhow!("socket {handle} has no readable endpoint"));
        };
        let (n, remote) = match result {
            Ok(read) => read,
            Err(err) => {
                if plugin_control_socket_error_is_timeout(&err) {
                    return Ok(PluginControlSocketReadResult { timeout: true, ..Default::default() });
                }
                if plugin_control_socket_error_is_eof(&err) {
                    entry.mark_eof();
                    return Ok(PluginControlSocketReadResult { eof: true, ..Default::default() });
                }
                entry.mark_error(&err);
                return Err(err);
            }
        };
        if entry.packet.is_some() {
            let invalid = match &remote {
                None => Some(anyhow!("datagram socket returned no remote endpoint")),
                Some(addr) if plugin_control_socket_remote_endpoint(&addr.go_string()).is_none() => Some(anyhow!("datagram socket returned an invalid remote endpoint")),
                Some(_) => None,
            };
            if let Some(err) = invalid {
                entry.mark_error(&err);
                drop(_read);
                if let Some(owner) = self.socket_entry_owner(entry) {
                    let _ = self.close(&owner.plugin_id, &owner.generation, handle);
                }
                return Err(err);
            }
        }
        buf.truncate(n);
        entry.mark_read(n);
        Ok(PluginControlSocketReadResult { payload: buf, remote_addr: remote, ..Default::default() })
    }

    /// Go `Write`.
    pub fn write(&self, plugin_id: &str, generation: &str, handle: &str, req: &PluginControlSocketWriteRequest) -> Result<PluginControlSocketWriteResult> {
        let entry = self.entry(plugin_id, generation, handle)?;
        if entry.listener.is_some() {
            return Err(anyhow!("socket {handle} is a listener"));
        }
        let _write = entry.write_mu.lock();
        let result = if let Some(conn) = &entry.conn {
            if req.remote_addr.is_some() {
                return Err(anyhow!("connected socket {handle} does not accept remote_addr"));
            }
            conn.write(&req.payload, req.timeout)
        } else if let Some(packet) = &entry.packet {
            let Some(remote) = &req.remote_addr else { return Err(anyhow!("datagram socket {handle} requires remote_ip and remote_port")) };
            packet.write_to(&req.payload, remote, req.timeout)
        } else {
            return Err(anyhow!("socket {handle} has no writable endpoint"));
        };
        match result {
            Ok(n) => {
                entry.mark_write(n);
                Ok(PluginControlSocketWriteResult { bytes: n as i64 })
            }
            Err(err) if plugin_control_socket_error_is_timeout(&err) => Err(anyhow::Error::new(PluginControlSocketTimeout)),
            Err(err) => {
                entry.mark_error(&err);
                Err(err)
            }
        }
    }

    /// Go `Info`.
    pub fn info(&self, plugin_id: &str, generation: &str, handle: &str) -> Result<PluginControlSocketInfo> {
        Ok(self.entry(plugin_id, generation, handle)?.info())
    }

    /// Go `List`: the generation's sockets by handle.
    pub fn list(&self, plugin_id: &str, generation: &str) -> Vec<PluginControlSocketInfo> {
        let owner = PluginControlSocketOwner::new(plugin_id, generation);
        let entries: Vec<Arc<PluginControlSocketEntry>> = self.mu.lock().entries.values().filter(|entry| entry.owner() == owner).cloned().collect();
        let mut out: Vec<PluginControlSocketInfo> = entries.iter().map(|entry| entry.info()).collect();
        out.sort_by(|a, b| a.handle.cmp(&b.handle));
        out
    }

    /// Go `Close`: whether the generation had the handle.
    pub fn close(&self, plugin_id: &str, generation: &str, handle: &str) -> Result<bool> {
        let owner = PluginControlSocketOwner::new(plugin_id, generation);
        let entry = {
            let mut st = self.mu.lock();
            match st.entries.get(handle) {
                Some(entry) if entry.owner() == owner => st.entries.remove(handle).expect("present above"),
                _ => return Ok(false),
            }
        };
        entry.close().map(|_| true)
    }

    /// Go `ClosePluginGeneration`: closes the generation's sockets and
    /// invalidates its pending opens.
    pub fn close_plugin_generation(&self, plugin_id: &str, generation: &str) -> usize {
        let owner = PluginControlSocketOwner::new(plugin_id, generation);
        let entries = {
            let mut st = self.mu.lock();
            *st.generation_epoch.entry(owner.clone()).or_default() += 1;
            remove_entries_locked(&mut st, |entry| entry.owner() == owner)
        };
        let count = entries.len();
        close_plugin_control_socket_entries(entries);
        count
    }

    /// Go `TransferPluginGeneration`: every socket of `old_generation` moves
    /// to `new_generation`, all or none; each must still be allowed by the
    /// plugin's permissions, net access, endpoint policy and namespace
    /// access.
    pub fn transfer_plugin_generation(&self, plugin: &LoadedPlugin, old_generation: &str, new_generation: &str) -> Result<usize> {
        let plugin_id = veer_gocompat::strings::to_lower(go_trim_space(plugin.id()));
        let old_generation = go_trim_space(old_generation).to_string();
        let new_generation = go_trim_space(new_generation).to_string();
        if plugin_id.is_empty() || old_generation.is_empty() || new_generation.is_empty() {
            return Err(anyhow!("plugin socket transfer owner is invalid"));
        }
        if old_generation == new_generation {
            return Ok(0);
        }
        let old_owner = PluginControlSocketOwner::new(&plugin_id, &old_generation);
        let new_owner = PluginControlSocketOwner::new(&plugin_id, &new_generation);
        let mut st = self.mu.lock();
        if st.closed {
            return Err(err_plugin_runtime_target_not_loaded());
        }
        if let Some(pending) = st.pending.get(&old_owner).filter(|pending| **pending > 0) {
            return Err(anyhow!("old plugin generation still has {pending} pending socket operation(s)"));
        }
        if let Some(pending) = st.pending.get(&new_owner).filter(|pending| **pending > 0) {
            return Err(anyhow!("new plugin generation already has {pending} pending socket operation(s)"));
        }
        let mut entries = Vec::new();
        // Go walked the map in random order; by handle here.
        let mut all: Vec<&Arc<PluginControlSocketEntry>> = st.entries.values().collect();
        all.sort_by_key(|entry| entry.handle());
        for entry in all {
            let owner = entry.owner();
            if owner == new_owner {
                return Err(anyhow!("new plugin generation already owns socket {}", entry.handle()));
            }
            if owner != old_owner {
                continue;
            }
            let info = entry.info();
            let (permission, operation) = plugin_control_socket_permission(&info.network);
            if !plugin_control_has_permission(plugin, permission) {
                return Err(anyhow!("socket {} requires retained {permission} permission", info.handle));
            }
            if !plugin_control_has_net_access(plugin, operation, &info.interface) {
                return Err(anyhow!("socket {} is no longer allowed on interface {} for {operation}", info.handle, info.interface));
            }
            if !go_trim_space(&info.remote_addr).is_empty() {
                let Some((remote_ip, remote_port)) = plugin_control_socket_remote_endpoint(&info.remote_addr) else {
                    return Err(anyhow!("socket {} has an invalid remote endpoint", info.handle));
                };
                if let (_, Err(err)) = plugin_control_net_endpoint_policy_for(plugin, operation, &info.interface, "", Some(remote_ip), remote_port) {
                    return Err(anyhow!("socket {} remote endpoint is no longer allowed: {err:#}", info.handle));
                }
            }
            if info.namespace != "host" && (!plugin_control_has_permission(plugin, "net.namespace") || !plugin_control_has_namespace_access(plugin, &info.namespace)) {
                return Err(anyhow!("socket {} is no longer allowed in namespace {}", info.handle, info.namespace));
            }
            if info.watch.is_some() && !plugin_handles_async_events(plugin) {
                return Err(anyhow!("socket {} watcher requires retained worker permission", info.handle));
            }
            entries.push(entry.clone());
        }
        *st.generation_epoch.entry(old_owner).or_default() += 1;
        for entry in &entries {
            *entry.owner.lock() = new_owner.clone();
        }
        Ok(entries.len())
    }

    /// Go `ClosePlugin`: every generation of the plugin.
    pub fn close_plugin(&self, plugin_id: &str) -> usize {
        let entries = {
            let mut st = self.mu.lock();
            *st.plugin_epoch.entry(plugin_id.to_string()).or_default() += 1;
            for (owner, epoch) in st.generation_epoch.iter_mut() {
                if owner.plugin_id == plugin_id {
                    *epoch += 1;
                }
            }
            remove_entries_locked(&mut st, |entry| entry.owner().plugin_id == plugin_id)
        };
        let count = entries.len();
        close_plugin_control_socket_entries(entries);
        count
    }

    /// Go `CloseInactive`: the sockets (and pending opens) of plugins not in
    /// `active`.
    pub fn close_inactive(&self, active: &std::collections::BTreeMap<String, LoadedPlugin>) -> usize {
        let entries = {
            let mut st = self.mu.lock();
            let mut invalidated: std::collections::HashSet<String> = std::collections::HashSet::new();
            let pending_owners: Vec<String> = st.pending.keys().map(|owner| owner.plugin_id.clone()).collect();
            for plugin_id in pending_owners {
                if active.contains_key(&plugin_id) || invalidated.contains(&plugin_id) {
                    continue;
                }
                *st.plugin_epoch.entry(plugin_id.clone()).or_default() += 1;
                invalidated.insert(plugin_id);
            }
            let inactive: Vec<String> = st.entries.values().map(|entry| entry.owner().plugin_id).filter(|plugin_id| !active.contains_key(plugin_id)).collect();
            for plugin_id in inactive {
                if invalidated.insert(plugin_id.clone()) {
                    *st.plugin_epoch.entry(plugin_id).or_default() += 1;
                }
            }
            remove_entries_locked(&mut st, |entry| !active.contains_key(&entry.owner().plugin_id))
        };
        let count = entries.len();
        close_plugin_control_socket_entries(entries);
        count
    }

    /// Go `CloseAll`: closes everything and refuses new sockets.
    pub fn close_all(&self) -> usize {
        let entries = {
            let mut st = self.mu.lock();
            st.closed = true;
            remove_entries_locked(&mut st, |_| true)
        };
        let count = entries.len();
        close_plugin_control_socket_entries(entries);
        count
    }

    /// Go `reserve`: a pending slot of the plugin's 32.
    pub fn reserve(&self, plugin_id: &str, generation: &str) -> Result<PluginControlSocketReservation> {
        let plugin_id = veer_gocompat::strings::to_lower(go_trim_space(plugin_id));
        let generation = go_trim_space(generation).to_string();
        if plugin_id.is_empty() || generation.is_empty() {
            return Err(anyhow!("plugin socket owner is invalid"));
        }
        let owner = PluginControlSocketOwner::new(&plugin_id, &generation);
        let mut st = self.mu.lock();
        if st.closed {
            return Err(err_plugin_runtime_target_not_loaded());
        }
        if plugin_socket_count_locked(&st, &plugin_id) >= PLUGIN_CONTROL_SOCKET_MAX_PER_PLUGIN {
            return Err(anyhow!("plugin socket limit reached: {PLUGIN_CONTROL_SOCKET_MAX_PER_PLUGIN}"));
        }
        *st.pending.entry(owner.clone()).or_default() += 1;
        Ok(PluginControlSocketReservation {
            plugin_epoch: st.plugin_epoch.get(&plugin_id).copied().unwrap_or(0),
            generation_epoch: st.generation_epoch.get(&owner).copied().unwrap_or(0),
            owner,
        })
    }

    /// Go `release`.
    pub fn release(&self, reservation: &PluginControlSocketReservation) {
        release_locked(&mut self.mu.lock(), &reservation.owner);
    }

    /// Go `commit`: the entry under a fresh handle, unless its plugin or
    /// generation was closed since the reservation.
    fn commit(&self, reservation: &PluginControlSocketReservation, entry: Arc<PluginControlSocketEntry>) -> Result<PluginControlSocketInfo> {
        let mut handle = match new_plugin_control_socket_handle() {
            Ok(handle) => handle,
            Err(err) => {
                self.release(reservation);
                return Err(err);
            }
        };
        {
            let mut st = self.mu.lock();
            release_locked(&mut st, &reservation.owner);
            if st.closed
                || st.plugin_epoch.get(&reservation.owner.plugin_id).copied().unwrap_or(0) != reservation.plugin_epoch
                || st.generation_epoch.get(&reservation.owner).copied().unwrap_or(0) != reservation.generation_epoch
            {
                return Err(err_plugin_runtime_target_not_loaded());
            }
            while st.entries.contains_key(&handle) {
                handle = new_plugin_control_socket_handle()?;
            }
            let _ = entry.handle.set(handle.clone());
            st.entries.insert(handle, entry.clone());
        }
        Ok(entry.info())
    }

    /// Go `entry`: the generation's entry for the handle.
    pub(crate) fn entry(&self, plugin_id: &str, generation: &str, handle: &str) -> Result<Arc<PluginControlSocketEntry>> {
        let owner = PluginControlSocketOwner::new(&veer_gocompat::strings::to_lower(go_trim_space(plugin_id)), go_trim_space(generation));
        let handle = go_trim_space(handle);
        let st = self.mu.lock();
        match st.entries.get(handle) {
            Some(entry) if entry.owner() == owner => Ok(entry.clone()),
            _ => Err(anyhow::Error::new(PluginControlSocketNotFound)),
        }
    }
}

/// The child entry of an accepted connection (its owner is set by the
/// caller), after Go's option and endpoint checks.
pub(crate) fn accepted_entry(parent: &PluginControlSocketEntry, conn: Box<dyn PluginControlNetConn>) -> Result<PluginControlSocketEntry> {
    if let Err(err) = configure_plugin_control_tcp_conn(conn.as_ref(), parent.no_delay, parent.keep_alive) {
        let _ = conn.close();
        return Err(err);
    }
    let Some(remote) = conn.remote_addr() else {
        let _ = conn.close();
        return Err(anyhow!("accepted socket returned no remote endpoint"));
    };
    if plugin_control_socket_remote_endpoint(&remote.go_string()).is_none() {
        let _ = conn.close();
        return Err(anyhow!("accepted socket returned an invalid remote endpoint"));
    }
    let mut accepted = PluginControlSocketEntry::new(
        PluginControlSocketOwner::default(),
        &parent.network,
        "connection",
        &parent.namespace,
        &parent.interface_name,
        &parent.handle(),
        parent.keep_alive,
        parent.no_delay,
    );
    accepted.conn = Some(conn);
    Ok(accepted)
}

/// The plugin's sockets and pending opens (all generations).
pub(crate) fn plugin_socket_count_locked(st: &PluginControlSocketRegistryState, plugin_id: &str) -> usize {
    let pending: usize = st.pending.iter().filter(|(owner, _)| owner.plugin_id == plugin_id).map(|(_, count)| *count).sum();
    pending + st.entries.values().filter(|entry| entry.owner().plugin_id == plugin_id).count()
}

/// Go `releaseLocked`.
fn release_locked(st: &mut PluginControlSocketRegistryState, owner: &PluginControlSocketOwner) {
    match st.pending.get_mut(owner) {
        Some(count) if *count > 1 => *count -= 1,
        _ => {
            st.pending.remove(owner);
        }
    }
}

/// Go `removeEntriesLocked`.
fn remove_entries_locked(st: &mut PluginControlSocketRegistryState, matches: impl Fn(&PluginControlSocketEntry) -> bool) -> Vec<Arc<PluginControlSocketEntry>> {
    let handles: Vec<String> = st.entries.iter().filter(|(_, entry)| matches(entry)).map(|(handle, _)| handle.clone()).collect();
    handles.iter().filter_map(|handle| st.entries.remove(handle)).collect()
}

/// Go `pluginControlSocketPermission`: the permission and `net_access`
/// operation of a network.
pub fn plugin_control_socket_permission(network: &str) -> (&'static str, &'static str) {
    if plugin_control_socket_is_tcp(network) {
        ("net.tcp", "tcp")
    } else {
        ("net.udp", "udp")
    }
}

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
#[cfg(all(test, target_os = "linux"))]
mod live_tests;
