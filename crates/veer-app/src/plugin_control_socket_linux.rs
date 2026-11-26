//! Port of internal/app/plugin_control_socket_linux.go: the Linux socket
//! transport. Sockets are bound to the request's interface
//! (SO_BINDTODEVICE) and made inside the request's network namespace (on a
//! thread of its own, plugin_control_netns_linux.rs); they keep that
//! namespace afterwards. Dials and listens follow Go's `net.Dialer` and
//! `net.ListenConfig` (worker/gonet.rs): IPv6 sockets are IPv6-only, TCP
//! listeners reuse addresses, TCP connections get Go's keepalive, and
//! errors read like Go's (`dial tcp4 198.51.100.1:179: connect: connection
//! refused`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::{anyhow, Result};
use socket2::{Domain, SockAddr, Socket, Type};
use veer_gocompat::os::io_text;
use veer_sys::socketio::control_bind_to_device;

use crate::plugin_control::normalize_plugin_control_namespace;
use crate::plugin_control_netns_linux::linux_plugin_run_in_namespace;
use crate::plugin_control_socket::{
    configure_plugin_control_tcp_conn, go_socket_addr_string, plugin_control_socket_address, plugin_control_socket_is_tcp, PluginControlDeadlineListener,
    PluginControlNetConn, PluginControlPacketConn, PluginControlSocketConn, PluginControlSocketListenRequest, PluginControlSocketOpenRequest,
    PluginControlSocketTransport, PluginControlTcpListener, PluginControlUdpPacketConn,
};
use crate::worker::gonet::{go_listen_tcp, go_listen_udp, set_go_tcp_conn_options};

/// Go `linuxPluginControlSocketTransport`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxPluginControlSocketTransport;

/// Runs `f` in `namespace` (on the calling thread for the host's).
fn in_namespace<T: Send>(namespace: &str, f: impl FnOnce() -> Result<T> + Send) -> Result<T> {
    let namespace = normalize_plugin_control_namespace(namespace);
    if namespace == "host" {
        return f();
    }
    let mut f = Some(f);
    let mut out: Option<T> = None;
    linux_plugin_run_in_namespace(&namespace, &mut || {
        let f = f.take().expect("the namespace runner calls the operation once");
        out = Some(f()?);
        Ok(())
    })?;
    Ok(out.expect("the operation ran"))
}

/// Go `net.Dialer{Control, KeepAlive, LocalAddr}.DialContext` with the
/// request's timeout, for tcp4/tcp6/udp4/udp6.
fn dial(req: &PluginControlSocketOpenRequest) -> Result<PluginControlSocketConn> {
    let network = req.network.as_str();
    let tcp = plugin_control_socket_is_tcp(network);
    let remote_ip = req.remote_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let remote = SocketAddr::new(veer_sys::goip::canonical(&remote_ip), req.remote_port as u16);
    let remote_text = go_socket_addr_string(&remote);
    let v6 = network.ends_with('6');
    let local = (req.local_ip.is_some() || req.local_port > 0).then(|| {
        let ip = req.local_ip.map(|ip| veer_sys::goip::canonical(&ip)).unwrap_or(if v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) });
        SocketAddr::new(ip, req.local_port as u16)
    });
    let fail = |text: String| match &local {
        Some(local) => anyhow!("dial {network} {}->{remote_text}: {text}", go_socket_addr_string(local)),
        None => anyhow!("dial {network} {remote_text}: {text}"),
    };
    let (domain, ty) = (if v6 { Domain::IPV6 } else { Domain::IPV4 }, if tcp { Type::STREAM } else { Type::DGRAM });
    if v6 != veer_sys::goip::to4(&remote.ip()).is_none() {
        return Err(fail(format!("address {}: no suitable address found", veer_sys::goip::ip_string(&remote.ip()))));
    }
    let socket = Socket::new(domain, ty, None).map_err(|err| fail(format!("socket: {}", io_text(&err))))?;
    if v6 {
        socket.set_only_v6(true).map_err(|err| fail(format!("setsockopt: {}", io_text(&err))))?;
    }
    if !tcp {
        socket.set_broadcast(true).map_err(|err| fail(format!("setsockopt: {}", io_text(&err))))?;
    }
    if let Some(control) = control_bind_to_device(&req.interface) {
        control(socket2::SockRef::from(&socket)).map_err(|err| fail(io_text(&err)))?;
    }
    if let Some(local) = &local {
        socket.bind(&SockAddr::from(*local)).map_err(|err| fail(format!("bind: {}", io_text(&err))))?;
    }
    if tcp {
        let timeout = req.timeout.max(Duration::from_micros(1));
        if let Err(err) = socket.connect_timeout(&SockAddr::from(remote), timeout) {
            if matches!(err.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) {
                return Err(fail("i/o timeout".to_string()));
            }
            return Err(fail(format!("connect: {}", io_text(&err))));
        }
        let stream: std::net::TcpStream = socket.into();
        set_go_tcp_conn_options(&stream);
        if !req.keep_alive.is_zero() {
            let secs = req.keep_alive.as_nanos().div_ceil(1_000_000_000) as u64;
            let mut keepalive = socket2::TcpKeepalive::new().with_time(Duration::from_secs(secs)).with_interval(Duration::from_secs(15));
            keepalive = keepalive.with_retries(9);
            let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
        }
        return Ok(PluginControlSocketConn::Tcp(stream));
    }
    socket.connect(&SockAddr::from(remote)).map_err(|err| fail(format!("connect: {}", io_text(&err))))?;
    Ok(PluginControlSocketConn::Udp(socket.into()))
}

impl PluginControlSocketTransport for LinuxPluginControlSocketTransport {
    /// Go `Dial`.
    fn dial(&self, req: &PluginControlSocketOpenRequest) -> Result<PluginControlSocketConn> {
        let mut host_req = req.clone();
        host_req.namespace = "host".into();
        in_namespace(&req.namespace, move || dial(&host_req))
    }

    /// Go `Dial`, then `configurePluginControlTCPConn` (Go configured the
    /// connection inside Dial).
    fn dial_conn(&self, req: &PluginControlSocketOpenRequest) -> Result<Box<dyn PluginControlNetConn>> {
        let conn = self.dial(req)?.into_net_conn(&req.network)?;
        if plugin_control_socket_is_tcp(&req.network) {
            if let Err(err) = configure_plugin_control_tcp_conn(conn.as_ref(), req.no_delay, req.keep_alive) {
                let _ = conn.close();
                return Err(err);
            }
        }
        Ok(conn)
    }

    /// Go `Listen`.
    fn listen(&self, req: &PluginControlSocketListenRequest) -> Result<Box<dyn PluginControlDeadlineListener>> {
        let network = req.network.clone();
        let address = plugin_control_socket_address(req.local_ip.as_ref(), req.local_port);
        let control = control_bind_to_device(&req.interface);
        let listener = in_namespace(&req.namespace, move || go_listen_tcp(&network, &address, control.as_ref()))?;
        Ok(Box::new(PluginControlTcpListener::new(listener, &req.network)?))
    }

    /// Go `ListenPacket`.
    fn listen_packet(&self, req: &PluginControlSocketListenRequest) -> Result<Box<dyn PluginControlPacketConn>> {
        let network = req.network.clone();
        let address = plugin_control_socket_address(req.local_ip.as_ref(), req.local_port);
        let control = control_bind_to_device(&req.interface);
        let socket = in_namespace(&req.namespace, move || go_listen_udp(&network, &address, control.as_ref()))?;
        Ok(Box::new(PluginControlUdpPacketConn::new(socket, &req.network)?))
    }
}
