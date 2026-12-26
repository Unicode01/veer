//! Port of the helpers group 4e's in-process core dataplane tests share
//! (docs/riir/phase4.md section 8): the egress NAT test topology of
//! egress_nat_integration_linux_test.go (`setupEgressNATIntegrationTopology`,
//! `seedEgressNATIntegrationNeighbor`), its backend and client helpers
//! (`runEgressNATBackendHelper`, `runEgressNATClientHelper` for TCP, the
//! TCP stream and UDP), the probe (`runEgressNATIntegrationProbe`) and the
//! TCP stream of kernel_tc_flow_cache_linux_test.go (`egressNATTCStream`),
//! and the steady client and fdinfo map lookup of
//! kernel_tc_rule_mutation_integration_linux_test.go
//! (`startTCRuleMutationSteadyClientWithDuration`,
//! `tcRuleMutationMapIDFromFDInfo`).
//!
//! The topology is Go's: a bridge with the guest's port (a veth whose peer
//! is in the client namespace) and an uplink veth whose peer is in the
//! backend namespace, the host routing between them with IPv4 forwarding
//! on. Go ran its socket helpers as processes of the test binary under `ip
//! netns exec`, configured by environment variables, and they reported the
//! peer they saw in a file; here they are threads that entered the named
//! namespace (crate::dataplane_perf_test_support), take their settings as
//! arguments and return what they saw. Go's helper deadlines stay
//! absolute (10 s from the start of the exchange). The tests are root
//! tests run inside the test-box wrapper (docs/riir/CONVENTIONS.md
//! section 6).
//!
//! Dropped against Go: the tcpdump captures Go's probe printed on failure
//! (diagnostics only, as in 4d) and the ICMP and stream-echo modes of the
//! helpers (no 4e test uses them).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::dataplane_perf_test_support::*;

/// Go `egressNATBridgeAddr` and the other topology addresses.
pub const EGRESS_NAT_BRIDGE_ADDR: &str = "198.18.0.1";
pub const EGRESS_NAT_CLIENT_ADDR: &str = "198.18.0.2";
pub const EGRESS_NAT_UPLINK_ADDR: &str = "198.19.0.1";
pub const EGRESS_NAT_BACKEND_ADDR: &str = "198.19.0.2";
/// Go `egressNATProbePort`.
pub const EGRESS_NAT_PROBE_PORT: u16 = 24001;
/// Go `egressNATProbePayload`.
pub const EGRESS_NAT_PROBE_PAYLOAD: &[u8] = b"egress-nat-probe";

/// Go's helper deadline: every exchange ends 10 s after it starts.
const HELPER_DEADLINE: Duration = Duration::from_secs(10);

/// Go `egressNATIntegrationTopology`; dropping it does Go's cleanups: the
/// links and namespaces deleted, then IPv4 forwarding back to what it was.
#[derive(Debug)]
pub struct EgressNATIntegrationTopology {
    pub client_ns: String,
    pub backend_ns: String,
    pub bridge_if: String,
    pub child_host_if: String,
    pub client_ns_if: String,
    pub uplink_host_if: String,
    pub backend_ns_if: String,
    original_ip_forward: String,
}

impl EgressNATIntegrationTopology {
    fn cleanup(&self) {
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.child_host_if]);
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.uplink_host_if]);
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.bridge_if]);
        run_dataplane_perf_cmd(&["ip", "netns", "del", &self.client_ns]);
        run_dataplane_perf_cmd(&["ip", "netns", "del", &self.backend_ns]);
    }
}

impl Drop for EgressNATIntegrationTopology {
    fn drop(&mut self) {
        self.cleanup();
        // Go `ensureEgressNATIntegrationIPForwarding`'s cleanup.
        if !self.original_ip_forward.is_empty() {
            let setting = format!("net.ipv4.ip_forward={}", self.original_ip_forward);
            match std::process::Command::new("sysctl").args(["-w", &setting]).output() {
                Ok(output) if output.status.success() => {}
                other => eprintln!("egress nat integration: restore {setting} failed: {other:?}"),
            }
        }
    }
}

/// Go `setupEgressNATIntegrationTopology`: the client on a port of a bridge.
pub fn setup_egress_nat_integration_topology() -> EgressNATIntegrationTopology {
    setup_egress_nat_topology(true)
}

/// Go `setupEgressNATIntegrationDirectTopology`: no bridge, `bridge_if` is
/// the host's end of the client's link itself and `child_host_if` is empty.
pub fn setup_egress_nat_integration_direct_topology() -> EgressNATIntegrationTopology {
    setup_egress_nat_topology(false)
}

fn setup_egress_nat_topology(bridged: bool) -> EgressNATIntegrationTopology {
    let suffix = (std::process::id() % 100000).to_string();
    let mut topology = EgressNATIntegrationTopology {
        client_ns: format!("fwec{suffix}"),
        backend_ns: format!("fweb{suffix}"),
        bridge_if: truncate_if_name(format!("{}{suffix}", if bridged { "vmbr" } else { "fwfr" })),
        child_host_if: if bridged { truncate_if_name(format!("tap{suffix}")) } else { String::new() },
        client_ns_if: truncate_if_name(format!("fwcn{suffix}")),
        uplink_host_if: truncate_if_name(format!("fwup{suffix}")),
        backend_ns_if: truncate_if_name(format!("fwbn{suffix}")),
        original_ip_forward: String::new(),
    };
    // Go `ensureEgressNATIntegrationIPForwarding`.
    topology.original_ip_forward = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").expect("read /proc/sys/net/ipv4/ip_forward").trim().to_string();
    must_run_dataplane_perf_cmd(&["sysctl", "-w", "net.ipv4.ip_forward=1"]);
    topology.cleanup();

    let t = &topology;
    must_run_dataplane_perf_cmd(&["ip", "netns", "add", &t.client_ns]);
    must_run_dataplane_perf_cmd(&["ip", "netns", "add", &t.backend_ns]);

    if bridged {
        must_run_dataplane_perf_cmd(&["ip", "link", "add", &t.bridge_if, "type", "bridge"]);
        must_run_dataplane_perf_cmd(&["ip", "link", "add", &t.child_host_if, "type", "veth", "peer", "name", &t.client_ns_if]);
        must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.child_host_if, "master", &t.bridge_if]);
        must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.child_host_if, "up"]);
    } else {
        must_run_dataplane_perf_cmd(&["ip", "link", "add", &t.bridge_if, "type", "veth", "peer", "name", &t.client_ns_if]);
    }
    must_run_dataplane_perf_cmd(&["ip", "addr", "add", &format!("{EGRESS_NAT_BRIDGE_ADDR}/24"), "dev", &t.bridge_if]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.bridge_if, "up"]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.client_ns_if, "netns", &t.client_ns]);

    must_run_dataplane_perf_cmd(&["ip", "link", "add", &t.uplink_host_if, "type", "veth", "peer", "name", &t.backend_ns_if]);
    must_run_dataplane_perf_cmd(&["ip", "addr", "add", &format!("{EGRESS_NAT_UPLINK_ADDR}/24"), "dev", &t.uplink_host_if]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.uplink_host_if, "up"]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.backend_ns_if, "netns", &t.backend_ns]);

    for (ns, nsif, addr, gateway) in [
        (&t.client_ns, &t.client_ns_if, EGRESS_NAT_CLIENT_ADDR, EGRESS_NAT_BRIDGE_ADDR),
        (&t.backend_ns, &t.backend_ns_if, EGRESS_NAT_BACKEND_ADDR, EGRESS_NAT_UPLINK_ADDR),
    ] {
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"]);
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "addr", "add", &format!("{addr}/24"), "dev", nsif]);
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "link", "set", nsif, "up"]);
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "route", "replace", "default", "via", gateway, "dev", nsif]);
    }

    if dataplane_perf_disable_offloads() && bridged {
        best_effort_disable_dataplane_perf_offloads_on(&t.child_host_if, &t.uplink_host_if, (&t.client_ns, &t.client_ns_if), (&t.backend_ns, &t.backend_ns_if));
    }
    topology
}

/// Go `seedEgressNATIntegrationNeighbor`.
pub fn seed_egress_nat_integration_neighbor(t: &EgressNATIntegrationTopology) {
    let bridge_mac = must_read_host_interface_mac(&t.bridge_if);
    let uplink_mac = must_read_host_interface_mac(&t.uplink_host_if);
    let client_peer_mac = must_read_dataplane_perf_netns_mac(&t.client_ns, &t.client_ns_if);
    let backend_peer_mac = must_read_dataplane_perf_netns_mac(&t.backend_ns, &t.backend_ns_if);

    must_run_dataplane_perf_cmd(&["ip", "route", "replace", &format!("{EGRESS_NAT_BACKEND_ADDR}/32"), "dev", &t.uplink_host_if, "src", EGRESS_NAT_UPLINK_ADDR]);
    must_run_dataplane_perf_cmd(&[
        "ip", "netns", "exec", &t.client_ns, "ip", "neigh", "replace", EGRESS_NAT_BRIDGE_ADDR, "lladdr", &bridge_mac, "dev", &t.client_ns_if, "nud", "permanent",
    ]);
    // Classic routed SNAT returns through the bridge master, while the
    // kernel dataplane fast path may redirect straight to the child port.
    run_dataplane_perf_cmd(&["ip", "neigh", "del", EGRESS_NAT_CLIENT_ADDR, "dev", &t.bridge_if]);
    must_run_dataplane_perf_cmd(&["ip", "route", "replace", &format!("{EGRESS_NAT_CLIENT_ADDR}/32"), "dev", &t.bridge_if, "src", EGRESS_NAT_BRIDGE_ADDR]);
    must_run_dataplane_perf_cmd(&["ip", "neigh", "replace", EGRESS_NAT_CLIENT_ADDR, "lladdr", &client_peer_mac, "dev", &t.bridge_if, "nud", "permanent"]);
    if !t.child_host_if.trim().is_empty() {
        run_dataplane_perf_cmd(&["ip", "neigh", "del", EGRESS_NAT_CLIENT_ADDR, "dev", &t.child_host_if]);
        must_run_dataplane_perf_cmd(&["ip", "neigh", "replace", EGRESS_NAT_CLIENT_ADDR, "lladdr", &client_peer_mac, "dev", &t.child_host_if, "nud", "permanent"]);
    }
    run_dataplane_perf_cmd(&["ip", "neigh", "del", EGRESS_NAT_BACKEND_ADDR, "dev", &t.uplink_host_if]);
    must_run_dataplane_perf_cmd(&["ip", "neigh", "replace", EGRESS_NAT_BACKEND_ADDR, "lladdr", &backend_peer_mac, "dev", &t.uplink_host_if, "nud", "permanent"]);
    must_run_dataplane_perf_cmd(&[
        "ip", "netns", "exec", &t.backend_ns, "ip", "neigh", "replace", EGRESS_NAT_UPLINK_ADDR, "lladdr", &uplink_mac, "dev", &t.backend_ns_if, "nud", "permanent",
    ]);
}

/// Go `egressNATObservedFmtHost` / `egressNATObservedFmtHostPort`: how the
/// backend reports the peer it saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedFormat {
    Host,
    HostPort,
}

/// Go `writeEgressNATObservedPeer`'s text (`peerHost` / `peerHostPort`).
fn observed_peer(peer: SocketAddr, format: ObservedFormat) -> String {
    match format {
        ObservedFormat::Host => peer.ip().to_string(),
        ObservedFormat::HostPort => peer.to_string(),
    }
}

fn remaining(deadline: Instant) -> Result<Duration, String> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("i/o timeout".into());
    }
    Ok(left)
}

/// Go `conn.SetDeadline(deadline)` for the next read or write.
fn set_stream_deadline(conn: &TcpStream, deadline: Instant) -> Result<(), String> {
    let left = remaining(deadline)?;
    conn.set_read_timeout(Some(left)).map_err(|err| err.to_string())?;
    conn.set_write_timeout(Some(left)).map_err(|err| err.to_string())
}

/// Accepts one connection before `deadline`, giving up early once `stop`
/// is set (Go's listener deadline and the helper's SIGTERM).
fn accept_before(ln: &TcpListener, deadline: Instant, stop: &AtomicBool) -> Result<(TcpStream, SocketAddr), String> {
    ln.set_nonblocking(true).map_err(|err| err.to_string())?;
    loop {
        match ln.accept() {
            Ok((conn, peer)) => {
                conn.set_nonblocking(false).map_err(|err| err.to_string())?;
                return Ok((conn, peer));
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if stop.load(Ordering::SeqCst) {
                    return Err("stopped before a connection arrived".into());
                }
                if Instant::now() >= deadline {
                    return Err("accept: i/o timeout".into());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) => return Err(format!("accept: {err}")),
        }
    }
}

/// Go `runEgressNATBackendHelper` (TCP, the TCP stream and UDP), in the
/// calling thread's namespace: `ready` hears once it listens.
fn run_egress_nat_backend_helper(
    proto: &str,
    listen: &str,
    format: ObservedFormat,
    stream_cycles: u32,
    stop: &AtomicBool,
    ready: &mpsc::Sender<Result<(), String>>,
) -> Result<String, String> {
    match proto {
        "udp" => {
            let sock = match UdpSocket::bind(listen) {
                Ok(sock) => sock,
                Err(err) => {
                    let message = format!("listen udp4 {listen}: {err}");
                    let _ = ready.send(Err(message.clone()));
                    return Err(message);
                }
            };
            let _ = ready.send(Ok(()));
            let deadline = Instant::now() + HELPER_DEADLINE;
            let mut buf = [0u8; 128];
            let (n, peer) = loop {
                if stop.load(Ordering::SeqCst) {
                    return Err("stopped before a datagram arrived".into());
                }
                let left = remaining(deadline).map_err(|err| format!("read: {err}"))?;
                sock.set_read_timeout(Some(left.min(Duration::from_millis(50)))).map_err(|err| err.to_string())?;
                match sock.recv_from(&mut buf) {
                    Ok(read) => break read,
                    Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                    Err(err) => return Err(format!("read: {err}")),
                }
            };
            let observed = observed_peer(peer, format);
            sock.send_to(&buf[..n], peer).map_err(|err| format!("write: {err}"))?;
            Ok(observed)
        }
        "tcp" => {
            let ln = match TcpListener::bind(listen) {
                Ok(ln) => ln,
                Err(err) => {
                    let message = format!("listen tcp4 {listen}: {err}");
                    let _ = ready.send(Err(message.clone()));
                    return Err(message);
                }
            };
            let _ = ready.send(Ok(()));
            let (mut conn, peer) = accept_before(&ln, Instant::now() + HELPER_DEADLINE, stop)?;
            drop(ln);
            let deadline = Instant::now() + HELPER_DEADLINE;
            let observed = observed_peer(peer, format);
            let mut buf = [0u8; 128];
            set_stream_deadline(&conn, deadline)?;
            let n = if stream_cycles > 0 {
                conn.read_exact(&mut buf[..EGRESS_NAT_PROBE_PAYLOAD.len()]).map_err(|err| format!("read: {err}"))?;
                EGRESS_NAT_PROBE_PAYLOAD.len()
            } else {
                conn.read(&mut buf).map_err(|err| format!("read: {err}"))?
            };
            if stream_cycles > 0 {
                for _ in 0..stream_cycles {
                    if stop.load(Ordering::SeqCst) {
                        return Err("stopped during the stream".into());
                    }
                    set_stream_deadline(&conn, deadline)?;
                    conn.write_all(&buf[..n]).map_err(|err| format!("write: {err}"))?;
                    std::thread::sleep(Duration::from_millis(25));
                }
                return Ok(observed);
            }
            conn.write_all(&buf[..n]).map_err(|err| format!("write: {err}"))?;
            Ok(observed)
        }
        other => panic!("the Rust port of the egress NAT helpers drives tcp and udp, not {other}"),
    }
}

/// Go's backend helper process (`startEgressNATBackendHelperInNamespace
/// WithObservedFormat`): a thread in the namespace that serves one
/// exchange. [`EgressNATBackendHelper::wait`] is Go's
/// `waitForEgressNATHelperExit` and the read of the observed-peer file;
/// dropping it stops the helper (Go's `stopDataplanePerfHelper`).
pub struct EgressNATBackendHelper {
    proto: String,
    stop: Arc<AtomicBool>,
    result: mpsc::Receiver<Result<String, String>>,
    logs: Arc<Mutex<String>>,
    handle: Option<JoinHandle<()>>,
}

impl EgressNATBackendHelper {
    /// What Go's helper wrote to stderr: its error, once it failed.
    pub fn logs(&self) -> String {
        self.logs.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
    }

    /// Go `waitForEgressNATHelperExit(t, cmd, label, logs)` and the read of
    /// the observed peer: the peer the helper saw.
    pub fn wait_labeled(self, label: &str) -> String {
        match self.result.recv_timeout(HELPER_DEADLINE) {
            Ok(Ok(observed)) => observed.trim().to_string(),
            Ok(Err(err)) => panic!("{label} backend helper failed: {err}"),
            Err(_) => {
                self.stop.store(true, Ordering::SeqCst);
                panic!("{label} backend helper timed out\n{}", self.logs())
            }
        }
    }

    /// [`Self::wait_labeled`] with the protocol as the label.
    pub fn wait(self) -> String {
        let label = self.proto.clone();
        self.wait_labeled(&label)
    }
}

impl Drop for EgressNATBackendHelper {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Go `startEgressNATBackendHelperInNamespace` (`format` Host) and
/// `...WithObservedFormat`; `stream_cycles` is Go's
/// `FORWARD_EGRESS_NAT_STREAM_CYCLES` (0: one echo).
pub fn start_egress_nat_backend_helper_in_namespace(namespace: &str, proto: &str, listen: &str, format: ObservedFormat, stream_cycles: u32) -> EgressNATBackendHelper {
    let stop = Arc::new(AtomicBool::new(false));
    let logs = Arc::new(Mutex::new(String::new()));
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
    let (result_tx, result_rx) = mpsc::channel();
    let (thread_proto, thread_listen, thread_stop, thread_logs) = (proto.to_string(), listen.to_string(), stop.clone(), logs.clone());
    let handle = spawn_in_named_netns(namespace, move || {
        let result = run_egress_nat_backend_helper(&thread_proto, &thread_listen, format, stream_cycles, &thread_stop, &ready_tx);
        if let Err(err) = &result {
            thread_logs.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).push_str(&format!("{err}\n"));
        }
        let _ = result_tx.send(result);
    });
    let helper = EgressNATBackendHelper { proto: proto.to_string(), stop, result: result_rx, logs, handle: Some(handle) };
    match ready_rx.recv_timeout(HELPER_DEADLINE) {
        Ok(Ok(())) => helper,
        Ok(Err(err)) => panic!("{proto} backend helper ready: {err}"),
        Err(mpsc::RecvTimeoutError::Disconnected) => panic!("{proto} backend helper ready: backend helper exited before ready"),
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("{proto} backend helper ready timeout"),
    }
}

/// Go `runEgressNATClientHelper` (TCP, the TCP stream and UDP), in the
/// calling thread's namespace: sends the probe payload to `target` and
/// checks the echo (each of `stream_cycles` echoes for a stream). `local`
/// is Go's `FORWARD_EGRESS_NAT_LOCAL_ADDR` (UDP only).
pub fn run_egress_nat_client_helper(proto: &str, target: &str, local: Option<&str>, stream_cycles: u32) -> Result<(), String> {
    let payload = EGRESS_NAT_PROBE_PAYLOAD;
    match proto {
        "udp" => {
            let sock = UdpSocket::bind(local.unwrap_or("0.0.0.0:0")).map_err(|err| format!("listen udp4: {err}"))?;
            sock.connect(target).map_err(|err| format!("dial udp4 {target}: {err}"))?;
            let deadline = Instant::now() + HELPER_DEADLINE;
            sock.set_write_timeout(Some(remaining(deadline)?)).map_err(|err| err.to_string())?;
            sock.send(payload).map_err(|err| format!("write: {err}"))?;
            let mut buf = vec![0u8; payload.len()];
            sock.set_read_timeout(Some(remaining(deadline)?)).map_err(|err| err.to_string())?;
            let n = sock.recv(&mut buf).map_err(|err| format!("read: {err}"))?;
            if &buf[..n] != payload {
                return Err(format!("udp echo mismatch: got {:?} want {:?}", String::from_utf8_lossy(&buf[..n]), String::from_utf8_lossy(payload)));
            }
            Ok(())
        }
        "tcp" => {
            let addr: SocketAddr = target.parse().map_err(|err| format!("parse {target}: {err}"))?;
            let mut conn = TcpStream::connect_timeout(&addr, HELPER_DEADLINE).map_err(|err| format!("dial tcp4 {target}: {err}"))?;
            let deadline = Instant::now() + HELPER_DEADLINE;
            set_stream_deadline(&conn, deadline)?;
            conn.write_all(payload).map_err(|err| format!("write: {err}"))?;
            let mut buf = vec![0u8; payload.len()];
            if stream_cycles > 0 {
                for _ in 0..stream_cycles {
                    set_stream_deadline(&conn, deadline)?;
                    conn.read_exact(&mut buf).map_err(|err| format!("read: {err}"))?;
                    if buf != payload {
                        return Err(format!("tcp stream echo mismatch: got {:?} want {:?}", String::from_utf8_lossy(&buf), String::from_utf8_lossy(payload)));
                    }
                }
                return Ok(());
            }
            set_stream_deadline(&conn, deadline)?;
            conn.read_exact(&mut buf).map_err(|err| format!("read: {err}"))?;
            if buf != payload {
                return Err(format!("tcp echo mismatch: got {:?} want {:?}", String::from_utf8_lossy(&buf), String::from_utf8_lossy(payload)));
            }
            Ok(())
        }
        other => panic!("the Rust port of the egress NAT helpers drives tcp and udp, not {other}"),
    }
}

/// Go `runEgressNATIntegrationProbe` (TCP and UDP): one exchange from the
/// client namespace to the backend; the source address the backend saw.
pub fn run_egress_nat_integration_probe(t: &EgressNATIntegrationTopology, proto: &str) -> String {
    let target = format!("{EGRESS_NAT_BACKEND_ADDR}:{EGRESS_NAT_PROBE_PORT}");
    let backend = start_egress_nat_backend_helper_in_namespace(&t.backend_ns, proto, &target, ObservedFormat::Host, 0);
    let (client_proto, client_target) = (proto.to_string(), target.clone());
    let client = in_named_netns(&t.client_ns, move || run_egress_nat_client_helper(&client_proto, &client_target, None, 0));
    if let Err(err) = client {
        panic!("{proto} client helper failed: {err}\nbackend logs:\n{}", backend.logs());
    }
    backend.wait()
}

/// Go `egressNATTCStream`: the streaming TCP client of the egress NAT tests
/// against the backend namespace. Dropping it ends both helpers (the client
/// at its deadline).
pub struct EgressNATTCStream {
    client: Option<JoinHandle<Result<(), String>>>,
    backend: Option<EgressNATBackendHelper>,
}

/// Go `startEgressNATTCStream` with `FORWARD_EGRESS_NAT_STREAM_CYCLES` set
/// to `stream_cycles`.
pub fn start_egress_nat_tc_stream(t: &EgressNATIntegrationTopology, stream_cycles: u32) -> EgressNATTCStream {
    let target = format!("{EGRESS_NAT_BACKEND_ADDR}:{EGRESS_NAT_PROBE_PORT}");
    let backend = start_egress_nat_backend_helper_in_namespace(&t.backend_ns, "tcp", &target, ObservedFormat::Host, stream_cycles);
    let client = spawn_in_named_netns(&t.client_ns, move || run_egress_nat_client_helper("tcp", &target, None, stream_cycles));
    EgressNATTCStream { client: Some(client), backend: Some(backend) }
}

impl EgressNATTCStream {
    /// Go `logs`: the helpers' errors so far.
    pub fn logs(&self) -> String {
        let client = match &self.client {
            Some(handle) if handle.is_finished() => "client ended".to_string(),
            Some(_) => "client running".to_string(),
            None => String::new(),
        };
        let backend = self.backend.as_ref().map(EgressNATBackendHelper::logs).unwrap_or_default();
        format!("client logs:\n{client}\nbackend logs:\n{backend}")
    }

    /// Go `wait`: the stream completed through the NAT address.
    pub fn wait(self) {
        let observed = self.wait_exit();
        assert_eq!(observed, EGRESS_NAT_UPLINK_ADDR, "streaming backend observed source IP {observed:?}, want {EGRESS_NAT_UPLINK_ADDR:?}");
    }

    /// Go `clientCmd.Wait()` then `waitForEgressNATHelperExit(..,
    /// "tcp-stream", ..)`: both helpers succeeded; the peer the backend saw.
    pub fn wait_exit(mut self) -> String {
        let client = self.client.take().expect("stream client").join().unwrap_or_else(|_| Err("client helper panicked".into()));
        if let Err(err) = client {
            panic!("streaming client helper failed: {err}\n{}", self.logs());
        }
        self.backend.take().expect("stream backend").wait_labeled("tcp-stream")
    }
}

impl Drop for EgressNATTCStream {
    fn drop(&mut self) {
        // The backend stops at once; the client ends at its deadline.
        drop(self.backend.take());
        if let Some(client) = self.client.take() {
            let _ = client.join();
        }
    }
}

// ---- kernel_tc_rule_mutation_integration_linux_test.go ----

/// Go `tcRuleMutationSteadyStepDeadline` and `tcRuleMutationSteadyPayload`.
const TC_RULE_MUTATION_STEADY_STEP_DEADLINE: Duration = Duration::from_millis(1500);
const TC_RULE_MUTATION_STEADY_PAYLOAD: &[u8] = b"forward-tc-rule-mutation";
/// Go `dataplanePerfTCPSocketBuf`.
const DATAPLANE_PERF_TCP_SOCKET_BUF: usize = 4 << 20;

/// Go `tcRuleMutationSteadyClient`: the steady TCP client of Go's
/// `TestTCKernelRuleMutationIntegrationHelperProcess` (an echo exchange of
/// a short payload after another until the duration ends), as a thread in
/// the client namespace.
pub struct TcRuleMutationSteadyClient {
    ready: mpsc::Receiver<Result<(), String>>,
    handle: Option<JoinHandle<Result<String, String>>>,
    stop: Arc<AtomicBool>,
}

/// Go `startTCRuleMutationSteadyClientWithDuration`.
pub fn start_tc_rule_mutation_steady_client_with_duration(client_ns: &str, target: &str, duration: Duration) -> TcRuleMutationSteadyClient {
    let (ready_tx, ready_rx) = mpsc::channel();
    let target = target.to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let handle = spawn_in_named_netns(client_ns, move || {
        // Go runTCRuleMutationSteadyClientHelper.
        let run = || -> Result<String, String> {
            let addr: SocketAddr = target.parse().map_err(|err| format!("parse {target}: {err}"))?;
            let mut conn = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|err| format!("dial tcp4 {target}: {err}"))?;
            // Go configureDataplanePerfTCPConn.
            let _ = conn.set_nodelay(true);
            let sock = socket2::SockRef::from(&conn);
            let _ = sock.set_recv_buffer_size(DATAPLANE_PERF_TCP_SOCKET_BUF);
            let _ = sock.set_send_buffer_size(DATAPLANE_PERF_TCP_SOCKET_BUF);
            let deadline = Instant::now() + duration;
            let mut reply = vec![0u8; TC_RULE_MUTATION_STEADY_PAYLOAD.len()];
            let mut total = 0usize;
            let mut exchange = |conn: &mut TcpStream| -> Result<(), String> {
                set_stream_deadline(conn, Instant::now() + TC_RULE_MUTATION_STEADY_STEP_DEADLINE)?;
                conn.write_all(TC_RULE_MUTATION_STEADY_PAYLOAD).map_err(|err| format!("write: {err}"))?;
                conn.read_exact(&mut reply).map_err(|err| format!("read: {err}"))?;
                if reply != TC_RULE_MUTATION_STEADY_PAYLOAD {
                    return Err(format!("echo payload mismatch: got {:?}", String::from_utf8_lossy(&reply)));
                }
                total += TC_RULE_MUTATION_STEADY_PAYLOAD.len();
                Ok(())
            };
            exchange(&mut conn)?;
            let _ = ready_tx.send(Ok(()));
            while Instant::now() < deadline && !stopped.load(Ordering::Relaxed) {
                exchange(&mut conn)?;
            }
            Ok(format!("DONE payload_bytes={total} elapsed_ms={}", duration.as_millis()))
        };
        let result = run();
        if let Err(err) = &result {
            let _ = ready_tx.send(Err(err.clone()));
        }
        result
    });
    TcRuleMutationSteadyClient { ready: ready_rx, handle: Some(handle), stop }
}

impl TcRuleMutationSteadyClient {
    /// Go `waitForTCRuleMutationSteadyClientReady`.
    pub fn wait_ready(&self) {
        match self.ready.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(())) => {}
            Ok(Err(err)) => panic!("steady client ready failed: {err}"),
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!("steady client ready failed: steady client exited before ready"),
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("steady client ready timeout"),
        }
    }

    /// Go `waitForTCRuleMutationSteadyClient`: the client's output, or its
    /// error.
    pub fn wait(mut self) -> Result<String, String> {
        self.handle.take().expect("steady client").join().unwrap_or_else(|_| Err("steady client panicked".into()))
    }

    /// Whether the exchange goes on: neither failed nor over.
    pub fn is_running(&self) -> bool {
        self.handle.as_ref().is_some_and(|handle| !handle.is_finished())
    }

    /// Ends the exchange before its time.
    pub fn finish(self) -> Result<String, String> {
        self.stop.store(true, Ordering::Relaxed);
        self.wait()
    }
}

impl Drop for TcRuleMutationSteadyClient {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Go `tcRuleMutationMapIDFromFDInfo`: the `map_id` of an fdinfo, Ok(None)
/// for a descriptor that is no map.
pub fn tc_rule_mutation_map_id_from_fd_info(data: &str) -> Result<Option<u32>, String> {
    for line in data.lines() {
        let Some((field, value)) = line.split_once(':') else { continue };
        if field.trim() != "map_id" {
            continue;
        }
        return match veer_gocompat::strconv::parse_uint(value.trim(), 10, 32) {
            Ok(0) => Err("map_id is zero".into()),
            Ok(id) => Ok(Some(id as u32)),
            Err(err) => Err(err.to_string()),
        };
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    // kernel_tc_rule_mutation_integration_linux_test.go TestTCRuleMutationMapIDFromFDInfo.
    #[test]
    fn tc_rule_mutation_map_id_from_fd_info_follows_go() {
        for (name, data, want_id, want_ok, want_err) in [
            ("ordinary_fd", "pos:\t0\nflags:\t0100000\n", 0, false, false),
            ("map_fd", "pos:\t0\nmap_type:\t1\nmap_id:\t742\n", 742, true, false),
            ("whitespace", "map_id :  19  \n", 19, true, false),
            ("zero", "map_id:\t0\n", 0, false, true),
            ("invalid", "map_id:\tnot-a-number\n", 0, false, true),
            ("overflow", "map_id:\t4294967296\n", 0, false, true),
        ] {
            let result = tc_rule_mutation_map_id_from_fd_info(data);
            assert_eq!(result.is_err(), want_err, "{name}: error = {result:?}, wantErr {want_err}");
            let (id, ok) = match result {
                Ok(Some(id)) => (id, true),
                _ => (0, false),
            };
            assert_eq!((id, ok), (want_id, want_ok), "{name}");
        }
    }
}
