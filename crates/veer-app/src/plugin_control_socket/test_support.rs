//! Go's socket test transports (plugin_control_socket_test.go): a dial
//! is a connected loopback TCP pair (Go used `net.Pipe`), whose far end
//! the test reads and writes; listens are real loopback sockets. The
//! endpoint transport hands out a connection or datagram socket that
//! reports a malformed remote endpoint.

use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Result};

use super::*;

/// A connected loopback pair: the registry's end and the peer's.
pub fn loopback_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    (client, server)
}

/// Go `pluginControlSocketRemoteAddrConn`: a connection that reports
/// another remote address (changeable, for the transfer case).
pub struct RemoteAddrConn {
    pub inner: Box<dyn PluginControlNetConn>,
    pub remote: Arc<Mutex<Option<PluginControlSocketAddr>>>,
}

impl PluginControlNetConn for RemoteAddrConn {
    fn read(&self, buf: &mut [u8], timeout: Duration) -> Result<usize> {
        self.inner.read(buf, timeout)
    }
    fn write(&self, buf: &[u8], timeout: Duration) -> Result<usize> {
        self.inner.write(buf, timeout)
    }
    fn local_addr(&self) -> Option<PluginControlSocketAddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> Option<PluginControlSocketAddr> {
        self.remote.lock().unwrap().clone()
    }
    fn close(&self) -> Result<()> {
        self.inner.close()
    }
}

/// A dial function of the test transport (Go `dialFunc`).
pub type DialFunc = Box<dyn Fn(&PluginControlSocketOpenRequest) -> Result<Box<dyn PluginControlNetConn>> + Send + Sync>;

/// Go `pluginControlSocketTestTransport`.
pub struct PluginControlSocketTestTransport {
    peers_tx: Mutex<Sender<TcpStream>>,
    peers_rx: Mutex<Receiver<TcpStream>>,
    pub dials: Mutex<Vec<PluginControlSocketOpenRequest>>,
    pub dial_func: Mutex<Option<DialFunc>>,
}

impl PluginControlSocketTestTransport {
    /// Go `newPluginControlSocketTestTransport`.
    pub fn new() -> Arc<PluginControlSocketTestTransport> {
        let (tx, rx) = channel();
        Arc::new(PluginControlSocketTestTransport { peers_tx: Mutex::new(tx), peers_rx: Mutex::new(rx), dials: Mutex::new(Vec::new()), dial_func: Mutex::new(None) })
    }

    /// Go `nextPeer`: the far end of the next dial.
    pub fn next_peer(&self) -> TcpStream {
        self.peers_rx.lock().unwrap().recv_timeout(Duration::from_secs(1)).expect("persistent socket transport did not dial")
    }

    /// Go `dialCount`.
    pub fn dial_count(&self) -> usize {
        self.dials.lock().unwrap().len()
    }

    /// Go `closePeers`.
    pub fn close_peers(&self) {
        while let Ok(peer) = self.peers_rx.lock().unwrap().try_recv() {
            let _ = peer.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl PluginControlSocketTransport for PluginControlSocketTestTransport {
    fn dial(&self, _req: &PluginControlSocketOpenRequest) -> Result<PluginControlSocketConn> {
        Err(anyhow!("the test transport dials through dial_conn"))
    }

    fn dial_conn(&self, req: &PluginControlSocketOpenRequest) -> Result<Box<dyn PluginControlNetConn>> {
        if let Some(dial) = self.dial_func.lock().unwrap().as_ref() {
            return dial(req);
        }
        let (client, peer) = loopback_pair();
        let remote_ip = req.remote_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let remote = SocketAddr::new(remote_ip, req.remote_port as u16);
        let remote = if plugin_control_socket_is_udp(&req.network) { PluginControlSocketAddr::Udp(remote) } else { PluginControlSocketAddr::Tcp(remote) };
        self.dials.lock().unwrap().push(req.clone());
        self.peers_tx.lock().unwrap().send(peer).unwrap();
        Ok(Box::new(RemoteAddrConn { inner: Box::new(PluginControlTcpConn::new(client, "tcp")?), remote: Arc::new(Mutex::new(Some(remote))) }))
    }

    fn listen(&self, req: &PluginControlSocketListenRequest) -> Result<Box<dyn PluginControlDeadlineListener>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        Ok(Box::new(PluginControlTcpListener::new(listener, &req.network)?))
    }

    fn listen_packet(&self, req: &PluginControlSocketListenRequest) -> Result<Box<dyn PluginControlPacketConn>> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        Ok(Box::new(PluginControlUdpPacketConn::new(socket, &req.network)?))
    }
}

/// A dial of the test transport that returns a fresh pair, handing the far
/// end to `peer` (Go's `net.Pipe` in the dial functions of the late-dial
/// cases).
pub fn pipe_conn(peer: &Sender<TcpStream>) -> Result<Box<dyn PluginControlNetConn>> {
    let (client, far) = loopback_pair();
    peer.send(far).unwrap();
    Ok(Box::new(PluginControlTcpConn::new(client, "tcp")?))
}

/// Go `pluginControlSocketTestListener`: accepts its one connection.
pub struct TestListener {
    pub conn: Mutex<Option<Box<dyn PluginControlNetConn>>>,
    pub closed: AtomicBool,
}

impl PluginControlDeadlineListener for TestListener {
    fn accept(&self, _timeout: Duration) -> Result<Box<dyn PluginControlNetConn>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error("accept", "tcp", None, None));
        }
        self.conn.lock().unwrap().take().ok_or_else(|| closed_error("accept", "tcp", None, None))
    }
    fn addr(&self) -> Option<PluginControlSocketAddr> {
        Some(PluginControlSocketAddr::Tcp("127.0.0.1:179".parse().unwrap()))
    }
    fn close(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        if let Some(conn) = self.conn.lock().unwrap().take() {
            conn.close()?;
        }
        Ok(())
    }
}

/// Go `pluginControlSocketTestPacketConn`: every read is one byte 0x42
/// from `remote`.
pub struct TestPacketConn {
    pub remote: PluginControlSocketAddr,
    pub closed: Arc<AtomicBool>,
}

impl PluginControlPacketConn for TestPacketConn {
    fn read_from(&self, buf: &mut [u8], _timeout: Duration) -> Result<(usize, Option<PluginControlSocketAddr>)> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error("read", "udp", None, None));
        }
        if buf.is_empty() {
            return Ok((0, Some(self.remote.clone())));
        }
        buf[0] = 0x42;
        Ok((1, Some(self.remote.clone())))
    }
    fn write_to(&self, buf: &[u8], _addr: &PluginControlSocketAddr, _timeout: Duration) -> Result<usize> {
        Ok(buf.len())
    }
    fn local_addr(&self) -> Option<PluginControlSocketAddr> {
        Some(PluginControlSocketAddr::Udp("127.0.0.1:5353".parse().unwrap()))
    }
    fn close(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        Ok(())
    }
}

/// Go `pluginControlSocketEndpointTestTransport`.
#[derive(Default)]
pub struct EndpointTestTransport {
    pub dial: Mutex<Option<Box<dyn PluginControlNetConn>>>,
    pub listener: Mutex<Option<Box<dyn PluginControlDeadlineListener>>>,
    pub packet: Mutex<Option<Box<dyn PluginControlPacketConn>>>,
}

impl PluginControlSocketTransport for EndpointTestTransport {
    fn dial(&self, _req: &PluginControlSocketOpenRequest) -> Result<PluginControlSocketConn> {
        Err(anyhow!("test dial is unavailable"))
    }
    fn dial_conn(&self, _req: &PluginControlSocketOpenRequest) -> Result<Box<dyn PluginControlNetConn>> {
        self.dial.lock().unwrap().take().ok_or_else(|| anyhow!("test dial is unavailable"))
    }
    fn listen(&self, _req: &PluginControlSocketListenRequest) -> Result<Box<dyn PluginControlDeadlineListener>> {
        self.listener.lock().unwrap().take().ok_or_else(|| anyhow!("test listener is unavailable"))
    }
    fn listen_packet(&self, _req: &PluginControlSocketListenRequest) -> Result<Box<dyn PluginControlPacketConn>> {
        self.packet.lock().unwrap().take().ok_or_else(|| anyhow!("test packet listener is unavailable"))
    }
}

/// `io.ReadFull` on the peer with a deadline.
pub fn read_full(peer: &mut TcpStream, n: usize, timeout: Duration) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    peer.set_read_timeout(Some(timeout))?;
    let mut buf = vec![0u8; n];
    peer.read_exact(&mut buf)?;
    Ok(buf)
}
