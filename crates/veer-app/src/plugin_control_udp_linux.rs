//! Port of internal/app/plugin_control_udp_linux.go: one-shot datagrams.
//! Every call listens on its own UDP socket (Go's `ListenConfig.
//! ListenPacket`, bound to the interface with SO_BINDTODEVICE, from the
//! local address), sends and/or receives one datagram and closes it. A
//! request naming another namespace runs in it.

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::os::io_text;
use veer_sys::socketio::control_bind_to_device;

use crate::plugin_control::normalize_plugin_control_namespace;
use crate::plugin_control_netns_linux::linux_plugin_run_in_namespace;
use crate::plugin_control_udp::{
    go_udp_addr_string, plugin_control_udp_network, plugin_control_udp_remote_matches, PluginControlUDPAddr, PluginControlUDPDatagram,
    PluginControlUDPExchangeRequest, PluginControlUDPRecvRequest, PluginControlUDPResult, PluginControlUDPSendRequest, PluginControlUDPTimeout,
    PluginControlUDPTransport,
};
use crate::worker::gonet::go_listen_udp;

/// Go `linuxPluginControlUDPTransport`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxPluginControlUDPTransport;

fn in_namespace<T: Send + Default>(namespace: &str, f: impl FnOnce() -> Result<T> + Send) -> Result<T> {
    let mut f = Some(f);
    let mut out: Option<T> = None;
    linux_plugin_run_in_namespace(namespace, &mut || {
        let f = f.take().expect("the namespace runner calls the operation once");
        out = Some(f()?);
        Ok(())
    })?;
    Ok(out.unwrap_or_default())
}

/// The socket of one call, with the names Go's errors use.
struct UdpListener {
    socket: UdpSocket,
    network: &'static str,
    local: PluginControlUDPAddr,
}

/// A timeout std accepts (it refuses zero).
fn socket_timeout(timeout: Duration) -> Option<Duration> {
    Some(timeout.max(Duration::from_micros(1)))
}

impl UdpListener {
    /// Go `*net.OpError` text of an operation on the socket.
    fn op_error(&self, op: &str, syscall: &str, addr: Option<&PluginControlUDPAddr>, err: &std::io::Error) -> anyhow::Error {
        let mut text = format!("{op} {} {}", self.network, go_udp_addr_string(&self.local));
        if let Some(addr) = addr {
            text.push_str("->");
            text.push_str(&go_udp_addr_string(addr));
        }
        if matches!(err.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) {
            return anyhow!("{text}: i/o timeout");
        }
        anyhow!("{text}: {syscall}: {}", io_text(err))
    }

    /// Go `WriteToUDP` within `timeout`.
    fn write_to(&self, payload: &[u8], remote: &PluginControlUDPAddr, timeout: Duration) -> Result<i64> {
        self.socket.set_write_timeout(socket_timeout(timeout)).map_err(|err| self.op_error("set", "setsockopt", None, &err))?;
        let ip = remote.ip.map(|ip| veer_sys::goip::canonical(&ip)).unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let target = match (self.socket.local_addr(), ip) {
            (Ok(SocketAddr::V6(_)), std::net::IpAddr::V4(v4)) => SocketAddr::new(std::net::IpAddr::V6(v4.to_ipv6_mapped()), remote.port as u16),
            _ => SocketAddr::new(ip, remote.port as u16),
        };
        let n = self.socket.send_to(payload, target).map_err(|err| self.op_error("write", "sendto", Some(remote), &err))?;
        Ok(n as i64)
    }
}

/// Go `listenPluginControlUDP`: the call's socket and the remote address.
fn listen(interface: &str, local_ip: Option<std::net::IpAddr>, local_port: i64, remote_ip: Option<std::net::IpAddr>, remote_port: i64) -> Result<(UdpListener, PluginControlUDPAddr)> {
    let network = plugin_control_udp_network(local_ip.as_ref(), remote_ip.as_ref());
    let address = go_udp_addr_string(&PluginControlUDPAddr::new(local_ip, local_port));
    let control = control_bind_to_device(interface);
    let socket = go_listen_udp(network, &address, control.as_ref())?;
    socket.set_nonblocking(false)?;
    let local = socket.local_addr().map(PluginControlUDPAddr::from).unwrap_or_default();
    Ok((UdpListener { socket, network, local }, PluginControlUDPAddr::new(remote_ip, remote_port)))
}

/// Go `recvPluginControlUDPDatagram`: the first datagram the filter
/// accepts within the request's timeout.
fn recv_datagram(conn: &UdpListener, req: &PluginControlUDPRecvRequest) -> Result<PluginControlUDPDatagram> {
    let deadline = Instant::now() + req.timeout;
    let mut buf = vec![0u8; req.max_bytes.max(0) as usize];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(anyhow::Error::new(PluginControlUDPTimeout));
        }
        conn.socket.set_read_timeout(socket_timeout(remaining)).map_err(|err| conn.op_error("set", "setsockopt", None, &err))?;
        let (n, from) = match conn.socket.recv_from(&mut buf) {
            Ok(read) => read,
            Err(err) if matches!(err.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => return Err(anyhow::Error::new(PluginControlUDPTimeout)),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(conn.op_error("read", "recvfrom", None, &err)),
        };
        let remote = PluginControlUDPAddr::from(from);
        if req.has_remote_filter && !plugin_control_udp_remote_matches(Some(&remote), req.remote_ip.as_ref(), req.remote_port) {
            continue;
        }
        return Ok(PluginControlUDPDatagram {
            namespace: normalize_plugin_control_namespace(&req.namespace),
            interface: req.interface.clone(),
            local_addr: Some(conn.local.clone()),
            remote_addr: Some(remote),
            payload: buf[..n].to_vec(),
        });
    }
}

impl PluginControlUDPTransport for LinuxPluginControlUDPTransport {
    /// Datagrams are socket calls the plugin worker makes itself.
    fn worker_can_replace(&self) -> bool {
        true
    }

    fn send(&self, req: &PluginControlUDPSendRequest) -> Result<PluginControlUDPResult> {
        let namespace = normalize_plugin_control_namespace(&req.namespace);
        if namespace != "host" {
            let req = PluginControlUDPSendRequest { namespace: "host".into(), ..req.clone() };
            let mut result = in_namespace(&namespace, move || LinuxPluginControlUDPTransport.send(&req))?;
            result.namespace = namespace;
            return Ok(result);
        }
        let (conn, remote) = listen(&req.interface, req.local_ip, req.local_port, req.remote_ip, req.remote_port)?;
        let bytes = conn.write_to(&req.payload, &remote, req.timeout)?;
        Ok(PluginControlUDPResult { namespace, interface: req.interface.clone(), local_addr: Some(conn.local.clone()), remote_addr: Some(remote), bytes })
    }

    fn recv(&self, req: &PluginControlUDPRecvRequest) -> Result<PluginControlUDPDatagram> {
        let namespace = normalize_plugin_control_namespace(&req.namespace);
        if namespace != "host" {
            let req = PluginControlUDPRecvRequest { namespace: "host".into(), ..req.clone() };
            let mut datagram = in_namespace(&namespace, move || LinuxPluginControlUDPTransport.recv(&req))?;
            datagram.namespace = namespace;
            return Ok(datagram);
        }
        let (conn, _) = listen(&req.interface, req.local_ip, req.local_port, req.remote_ip, req.remote_port)?;
        recv_datagram(&conn, req)
    }

    fn exchange(&self, req: &PluginControlUDPExchangeRequest) -> Result<PluginControlUDPDatagram> {
        let namespace = normalize_plugin_control_namespace(&req.send.namespace);
        if normalize_plugin_control_namespace(&req.recv.namespace) != namespace {
            return Err(anyhow!("send and receive namespace must match"));
        }
        if namespace != "host" {
            let mut req = req.clone();
            req.send.namespace = "host".into();
            req.recv.namespace = "host".into();
            let mut datagram = in_namespace(&namespace, move || LinuxPluginControlUDPTransport.exchange(&req))?;
            datagram.namespace = namespace;
            return Ok(datagram);
        }
        let send = &req.send;
        let (conn, remote) = listen(&send.interface, send.local_ip, send.local_port, send.remote_ip, send.remote_port)?;
        conn.write_to(&send.payload, &remote, send.timeout)?;
        recv_datagram(&conn, &req.recv)
    }
}
