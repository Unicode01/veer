//! The in-process cases of egress_nat_integration_linux_test.go (a TC
//! runtime of the test process over Go's egress NAT topology:
//! TestEgressNATTCActiveTCPRefreshesBothFlowEntries,
//! TestEgressNATTCNextHopCacheFollowsNeighbourChange,
//! TestEgressNATTCFullConeSYNRetryKeepsNATPort) and
//! kernel_egress_transparent_proxy_integration_linux_test.go. The other
//! tests of that file start a daemon (4b's black-box runs). `#[ignore]`d
//! `root_*` tests: run them on the test box inside the wrapper of
//! docs/riir/CONVENTIONS.md section 6, one at a time.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::core_dataplane_test_support::*;
use crate::dataplane_perf_test_support::*;
use crate::egress_nat::{build_egress_nat_synthetic_rule, EGRESS_NAT_TYPE_FULL_CONE, EGRESS_NAT_TYPE_SYMMETRIC};
use crate::kernel_runtime::{KernelRuleApplyResults, KernelRuleRuntime, KERNEL_ENGINE_TC};
use crate::kernel_runtime_linux::{
    lookup_kernel_collection_pieces, TcFlowKeyV4, TcFlowValueV4, KERNEL_FLOW_FLAG_EGRESS_NAT, KERNEL_FLOW_FLAG_FRONT_ENTRY, KERNEL_FLOW_FLAG_REPLY_SEEN,
    KERNEL_IF_PARENT_MAP_NAME,
};
use crate::kernel_tc_ifindex_hints_linux::{KERNEL_TC_IFINDEX_HINTS_MAP_NAME, KERNEL_TC_IFINDEX_HINT_HAS_PARENT, KERNEL_TC_IFINDEX_HINT_KNOWN, KERNEL_TC_IFINDEX_HINT_RULE_ANY};
use crate::model::{Config, EgressNAT, Rule};

const IPPROTO_TCP: u8 = 6;

/// Go's skip when a command is missing.
fn require_commands(commands: &[&str]) -> bool {
    for command in commands {
        if veer_sys::cmdexec::look_path(command).is_none() {
            eprintln!("skipped: {command} command is required");
            return false;
        }
    }
    true
}

fn link_index(name: &str) -> u32 {
    veer_sys::netlink::link_by_name(name).unwrap_or_else(|err| panic!("interface {name}: {err:#}")).attrs().index as u32
}

fn assert_running_tc(results: &KernelRuleApplyResults, id: i64, context: &str) {
    let result = results.get(&id).cloned().unwrap_or_default();
    assert!(result.running && result.engine == KERNEL_ENGINE_TC && result.error.is_empty(), "{context} = {result:?}, want running tc");
}

/// Go `buildEgressNATSyntheticRule(EgressNAT{ID: 1, ParentInterface:
/// bridge, OutInterface: uplink, OutSourceIP: uplink address, Protocol:
/// protocol, NATType: nat_type, Enabled: true}, child, id, proto)`.
fn egress_nat_rule(t: &EgressNATIntegrationTopology, protocol: &str, nat_type: &str, id: i64, proto: &str) -> Rule {
    build_egress_nat_synthetic_rule(
        &EgressNAT {
            id: 1,
            parent_interface: t.bridge_if.clone(),
            out_interface: t.uplink_host_if.clone(),
            out_source_ip: EGRESS_NAT_UPLINK_ADDR.into(),
            protocol: protocol.into(),
            nat_type: nat_type.into(),
            enabled: true,
            ..Default::default()
        },
        &t.child_host_if,
        id,
        proto,
    )
}

/// A TC runtime running one TCP egress NAT rule of `nat_type`.
fn tc_with_egress_nat(t: &EgressNATIntegrationTopology, nat_type: &str, context: &str) -> (Tc, Rule) {
    let rt = Tc::new(&Config::default());
    let rule = egress_nat_rule(t, "tcp", nat_type, 1, "tcp");
    let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    assert_running_tc(&results, rule.id, context);
    (rt, rule)
}

// TestEgressNATTCActiveTCPRefreshesBothFlowEntries: an established
// connection's packets refresh both of its flow entries.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_active_tcp_refreshes_both_flow_entries() {
    if !require_commands(&["ip"]) {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let (rt, rule) = tc_with_egress_nat(&topology, EGRESS_NAT_TYPE_SYMMETRIC, "egress NAT result");
    let coll = rt.coll();
    let pieces = lookup_kernel_collection_pieces(Some(&coll)).unwrap_or_else(|err| panic!("lookupKernelCollectionPieces() error = {err:#}"));
    let flows = pieces.flows_v4.expect("TC flows_v4 map is unavailable");

    let stream = start_egress_nat_tc_stream(&topology, 240);
    type Entry = Option<(TcFlowKeyV4, TcFlowValueV4)>;
    let read_pair = || -> (Entry, Entry) {
        let (mut front, mut reply) = (None, None);
        let mut iter = flows.iterate();
        while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
            if value.rule_id != rule.id as u32 || value.flags & KERNEL_FLOW_FLAG_EGRESS_NAT == 0 || key.proto != IPPROTO_TCP {
                continue;
            }
            if value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0 {
                front = Some((key, value));
            } else {
                reply = Some((key, value));
            }
        }
        if let Some(err) = iter.into_err() {
            panic!("read egress NAT flow pair: {err}");
        }
        (front, reply)
    };

    let deadline = Instant::now() + Duration::from_secs(3);
    let (mut front, mut reply) = loop {
        let (front, reply) = read_pair();
        if let (Some(f), Some(r)) = (&front, &reply) {
            if f.1.flags & KERNEL_FLOW_FLAG_REPLY_SEEN != 0 && r.1.flags & KERNEL_FLOW_FLAG_REPLY_SEEN != 0 {
                break (f.clone(), r.clone());
            }
        }
        if Instant::now() > deadline {
            panic!("active egress NAT flow pair was not established: front={front:?} reply={reply:?}\n{}", stream.logs());
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    let initial_last_seen = front.1.last_seen_ns.max(reply.1.last_seen_ns);
    front.1.last_seen_ns = 1;
    reply.1.last_seen_ns = 1;
    flows.put(&front.0, &front.1).unwrap_or_else(|err| panic!("age egress NAT front flow: {err}"));
    flows.put(&reply.0, &reply.1).unwrap_or_else(|err| panic!("age egress NAT reply flow: {err}"));

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (front, reply) = read_pair();
        if let (Some(f), Some(r)) = (&front, &reply) {
            if f.1.last_seen_ns > initial_last_seen && r.1.last_seen_ns > initial_last_seen {
                break;
            }
        }
        if Instant::now() > deadline {
            panic!("active traffic did not refresh both egress NAT flow entries: front={front:?} reply={reply:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    stream.wait();
}

veer_ebpf::pod! {
    /// Go `tcL2CacheKeyV4` (struct tc_l2_key_v4).
    #[derive(Debug)]
    struct TcL2CacheKeyV4 {
        if_index: u32,
        src_addr: u32,
        dst_addr: u32,
    }
}

veer_ebpf::pod! {
    /// Go `tcL2CacheValueV4` (struct tc_l2_value_v4).
    #[derive(Debug)]
    struct TcL2CacheValueV4 {
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        out_if_index: u32,
        max_len: u32,
        pad: u32,
        confirmed_ns: u64,
    }
}

/// Go `assertEgressNATTCIfindexHints`: the ingress interface of an egress
/// NAT rule holds only the wildcard rule form, and its parent hint agrees
/// with the reply parent map.
fn assert_egress_nat_tc_ifindex_hints(rt: &Tc, t: &EgressNATIntegrationTopology) {
    let coll = rt.coll();
    let hints_map = coll.maps.get(KERNEL_TC_IFINDEX_HINTS_MAP_NAME).unwrap_or_else(|| panic!("TC {KERNEL_TC_IFINDEX_HINTS_MAP_NAME} map is unavailable"));
    for name in [&t.child_host_if, &t.uplink_host_if] {
        let index = link_index(name);
        let hints: u32 = hints_map.lookup(&index).unwrap_or_else(|err| panic!("lookup {KERNEL_TC_IFINDEX_HINTS_MAP_NAME}[{name}]: {err}"));
        let want_forms = if *name == t.child_host_if { KERNEL_TC_IFINDEX_HINT_RULE_ANY } else { 0 };
        let has_parent = coll.maps.get(KERNEL_IF_PARENT_MAP_NAME).is_some_and(|parents| parents.lookup::<u32, u32>(&index).is_ok());
        assert!(
            hints & KERNEL_TC_IFINDEX_HINT_KNOWN != 0 && hints & 0xff == want_forms && (hints & KERNEL_TC_IFINDEX_HINT_HAS_PARENT != 0) == has_parent,
            "{KERNEL_TC_IFINDEX_HINTS_MAP_NAME}[{name}] = {hints:#x}, want known, rule forms {want_forms:#x}, parent {has_parent}"
        );
    }
}

fn parse_mac(text: &str) -> [u8; 6] {
    let bytes: Vec<u8> = text.split(':').map(|part| u8::from_str_radix(part, 16).unwrap_or_else(|_| panic!("parse MAC {text:?}"))).collect();
    <[u8; 6]>::try_from(bytes).unwrap_or_else(|_| panic!("parse MAC {text:?}"))
}

fn mac_text(mac: [u8; 6]) -> String {
    mac.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(":")
}

// TestEgressNATTCNextHopCacheFollowsNeighbourChange: established flows send
// through the next hop their slow path recorded; that record must follow a
// neighbour change within the fast-path window. Full-cone flows share one
// front entry per source, so they take the same check.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_next_hop_cache_follows_neighbour_change() {
    if !require_commands(&["ip"]) {
        return;
    }
    for nat_type in [EGRESS_NAT_TYPE_SYMMETRIC, EGRESS_NAT_TYPE_FULL_CONE] {
        eprintln!("=== {nat_type}");
        egress_nat_tc_next_hop_cache_follows_neighbour_change(nat_type);
    }
}

fn egress_nat_tc_next_hop_cache_follows_neighbour_change(nat_type: &str) {
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let (rt, _rule) = tc_with_egress_nat(&topology, nat_type, "egress NAT result");
    assert_egress_nat_tc_ifindex_hints(&rt, &topology);
    let coll = rt.coll();
    let cache = coll.maps.get("tc_l2_cache_v4").expect("TC tc_l2_cache_v4 map is unavailable");
    let uplink = link_index(&topology.uplink_host_if);
    let backend_mac = parse_mac(&must_read_dataplane_perf_netns_mac(&topology.backend_ns, &topology.backend_ns_if));
    let backend_addr = u32::from(EGRESS_NAT_BACKEND_ADDR.parse::<std::net::Ipv4Addr>().unwrap());
    let client_addr = u32::from(EGRESS_NAT_CLIENT_ADDR.parse::<std::net::Ipv4Addr>().unwrap());

    let stream = start_egress_nat_tc_stream(&topology, 240);
    // Polls the cache until `found` reports the wanted entry.
    let wait_for = |what: &str, found: &dyn Fn(&TcL2CacheKeyV4, &TcL2CacheValueV4) -> bool| {
        let deadline = Instant::now() + Duration::from_millis(2500);
        loop {
            let mut seen = Vec::new();
            let mut iter = cache.iterate();
            while let Some((key, value)) = iter.next::<TcL2CacheKeyV4, TcL2CacheValueV4>() {
                if found(&key, &value) {
                    return;
                }
                seen.push(format!("{key:?}=>{}/{}", mac_text(value.dst_mac), value.out_if_index));
            }
            if let Some(err) = iter.into_err() {
                panic!("iterate tc_l2_cache_v4: {err}");
            }
            if Instant::now() > deadline {
                panic!("{what}: tc_l2_cache_v4 = {seen:?}\n{}", stream.logs());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let forward_hop = |mac: [u8; 6]| {
        move |key: &TcL2CacheKeyV4, value: &TcL2CacheValueV4| key.if_index == uplink && key.dst_addr == backend_addr && value.out_if_index == uplink && value.dst_mac == mac
    };

    wait_for("forward next hop was not recorded", &forward_hop(backend_mac));
    wait_for("reply next hop was not recorded", &|key, value| key.dst_addr == client_addr && value.out_if_index != 0);

    let moved = [0x02, 0x00, 0x5e, 0x10, 0x20, 0x30];
    must_run_dataplane_perf_cmd(&["ip", "neigh", "replace", EGRESS_NAT_BACKEND_ADDR, "lladdr", &mac_text(moved), "dev", &topology.uplink_host_if, "nud", "permanent"]);
    wait_for("forward next hop did not follow the neighbour change", &forward_hop(moved));
    must_run_dataplane_perf_cmd(&["ip", "neigh", "replace", EGRESS_NAT_BACKEND_ADDR, "lladdr", &mac_text(backend_mac), "dev", &topology.uplink_host_if, "nud", "permanent"]);
    wait_for("forward next hop did not return to the restored neighbour", &forward_hop(backend_mac));

    // Go checks that both helpers succeeded, not the peer here.
    stream.wait_exit();
}

/// Go `egressNATTCPSYNObservation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpSynObservation {
    source_port: u16,
    sequence: u64,
}

/// Go `parseEgressNATTCPSYNObservations`: the SYNs from the NAT address to
/// the probe port in tcpdump's `-nn -S` lines.
fn parse_egress_nat_tcp_syn_observations(capture: &str) -> Result<Vec<TcpSynObservation>, String> {
    let source_marker = format!("IP {EGRESS_NAT_UPLINK_ADDR}.");
    let destination_marker = format!(" > {EGRESS_NAT_BACKEND_ADDR}.{EGRESS_NAT_PROBE_PORT}:");
    let mut observations = Vec::new();
    for line in capture.lines() {
        let Some(source_start) = line.find(&source_marker) else { continue };
        if !line.contains(&destination_marker) {
            continue;
        }
        let source = &line[source_start + source_marker.len()..];
        let source_end = source.find(" > ").filter(|end| *end > 0).ok_or_else(|| format!("missing source endpoint separator in {line:?}"))?;
        let source_port: u16 = source[..source_end].parse().map_err(|err| format!("parse source port in {line:?}: {err}"))?;
        let sequence_start = line.find("seq ").ok_or_else(|| format!("missing TCP sequence in {line:?}"))?;
        let sequence_text = &line[sequence_start + 4..];
        let digits = sequence_text.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return Err(format!("invalid TCP sequence in {line:?}"));
        }
        let sequence: u32 = sequence_text[..digits].parse().map_err(|err| format!("parse TCP sequence in {line:?}: {err}"))?;
        observations.push(TcpSynObservation { source_port, sequence: sequence as u64 });
    }
    Ok(observations)
}

/// The loss qdisc of Go's SYN retry test on the backend's link: Go's
/// `removeLoss`, also run when dropped.
struct SynAckLoss {
    namespace: String,
    if_name: String,
    active: bool,
}

impl SynAckLoss {
    fn remove(&mut self) -> Result<(), String> {
        if !self.active {
            return Ok(());
        }
        let output = Command::new("ip")
            .args(["netns", "exec", &self.namespace, "tc", "qdisc", "del", "dev", &self.if_name, "root"])
            .output()
            .map_err(|err| err.to_string())?;
        if !output.status.success() {
            return Err(format!("remove backend SYN-ACK loss qdisc: {} ({})", output.status, String::from_utf8_lossy(&output.stderr).trim()));
        }
        self.active = false;
        Ok(())
    }
}

impl Drop for SynAckLoss {
    fn drop(&mut self) {
        if let Err(err) = self.remove() {
            eprintln!("{err}");
        }
    }
}

fn capture_text(output: Option<std::process::Output>) -> String {
    output.map(|o| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))).unwrap_or_default()
}

// TestEgressNATTCFullConeSYNRetryKeepsNATPort: a full-cone mapping keeps
// its NAT port across the client's SYN retransmissions, and the connection
// completes on it once the SYN-ACKs get through.
#[test]
#[ignore = "root: needs tc, tcpdump, the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_full_cone_syn_retry_keeps_nat_port() {
    if !require_commands(&["ip", "tc", "tcpdump"]) {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let (_rt, _rule) = tc_with_egress_nat(&topology, EGRESS_NAT_TYPE_FULL_CONE, "full-cone egress NAT result");

    let target = format!("{EGRESS_NAT_BACKEND_ADDR}:{EGRESS_NAT_PROBE_PORT}");
    let backend = start_egress_nat_backend_helper_in_namespace(&topology.backend_ns, "tcp", &target, ObservedFormat::HostPort, 0);

    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &topology.backend_ns, "tc", "qdisc", "replace", "dev", &topology.backend_ns_if, "root", "netem", "loss", "100%"]);
    let mut loss = SynAckLoss { namespace: topology.backend_ns.clone(), if_name: topology.backend_ns_if.clone(), active: true };

    let filter = format!("tcp dst port {EGRESS_NAT_PROBE_PORT} and tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack = 0");
    let mut capture = Command::new("ip")
        .args(["netns", "exec", &topology.backend_ns, "tcpdump", "-l", "-nn", "-S", "-i", &topology.backend_ns_if, "-c", "2", &filter])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("start TCP SYN capture: {err}"));
    std::thread::sleep(Duration::from_millis(300));

    let client_target = target.clone();
    let client = spawn_in_named_netns(&topology.client_ns, move || run_egress_nat_client_helper("tcp", &client_target, None, 0));

    let deadline = Instant::now() + Duration::from_secs(6);
    let status = loop {
        if let Some(status) = capture.try_wait().unwrap_or_else(|err| panic!("wait for the TCP SYN capture: {err}")) {
            break status;
        }
        if client.is_finished() {
            let _ = capture.kill();
            let output = capture.wait_with_output().ok();
            let _ = loss.remove();
            let result = client.join().unwrap_or_else(|_| Err("client panicked".into()));
            panic!("TCP client exited before two SYN packets were captured: {result:?}\npacket capture:\n{}", capture_text(output));
        }
        if Instant::now() > deadline {
            let _ = capture.kill();
            let output = capture.wait_with_output().ok();
            let _ = loss.remove();
            panic!("timed out waiting for TCP SYN retransmission\npacket capture:\n{}", capture_text(output));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let output = capture.wait_with_output().unwrap_or_else(|err| panic!("read the TCP SYN capture: {err}"));
    let (stdout, stderr) = (String::from_utf8_lossy(&output.stdout).into_owned(), String::from_utf8_lossy(&output.stderr).into_owned());
    if !status.success() {
        let _ = loss.remove();
        panic!("capture retransmitted TCP SYN: {status}\nstdout:\n{stdout}\nstderr:\n{stderr}");
    }

    loss.remove().unwrap_or_else(|err| panic!("{err}"));
    let observations = parse_egress_nat_tcp_syn_observations(&stdout).unwrap_or_else(|err| panic!("parse TCP SYN capture: {err}\n{stdout}"));
    assert_eq!(observations.len(), 2, "captured TCP SYN count\n{stdout}");
    assert_eq!(observations[0].sequence, observations[1].sequence, "TCP SYN sequence changed across retransmission");
    assert_eq!(observations[0].source_port, observations[1].source_port, "full-cone NAT source port changed across TCP SYN retransmission");

    if let Err(err) = client.join().unwrap_or_else(|_| Err("client panicked".into())) {
        panic!("TCP client did not recover after restoring SYN-ACK delivery: {err}\nbackend logs:\n{}", backend.logs());
    }
    let observed = backend.wait_labeled("tcp-syn-retry");
    let peer: SocketAddr = observed.parse().unwrap_or_else(|err| panic!("parse SYN retry observed peer {observed:?}: {err}"));
    assert_eq!(peer.ip().to_string(), EGRESS_NAT_UPLINK_ADDR, "backend observed source IP");
    assert_eq!(peer.port(), observations[0].source_port, "established connection source port, want the retransmitted SYN port");
}

// Symmetric egress NAT takes shared ports in turn (forward_common.h): each
// new mapping gets the port after the last one taken, so a port whose old
// tuple the server may still hold in TIME_WAIT comes round again only after
// the whole window has. The client's own ports (the namespace's ephemeral
// range) lie outside the window, so none is kept.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_symmetric_ports_take_turns() {
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let (rt, _rule) = tc_with_egress_nat(&topology, EGRESS_NAT_TYPE_SYMMETRIC, "symmetric egress NAT result");
    let (port_min, port_max) = (rt.0.conf.nat_port_min as u16, rt.0.conf.nat_port_max as u16);

    let target = format!("{EGRESS_NAT_BACKEND_ADDR}:{EGRESS_NAT_PROBE_PORT}");
    let mut ports = Vec::new();
    for round in 0..4 {
        let backend = start_egress_nat_backend_helper_in_namespace(&topology.backend_ns, "tcp", &target, ObservedFormat::HostPort, 0);
        let client_target = target.clone();
        if let Err(err) = in_named_netns(&topology.client_ns, move || run_egress_nat_client_helper("tcp", &client_target, None, 0)) {
            panic!("connection {round}: {err}\nbackend logs:\n{}", backend.logs());
        }
        let observed = backend.wait_labeled("symmetric port turn");
        let peer: SocketAddr = observed.parse().unwrap_or_else(|err| panic!("parse observed peer {observed:?}: {err}"));
        assert_eq!(peer.ip().to_string(), EGRESS_NAT_UPLINK_ADDR, "connection {round}: backend observed source IP");
        assert!((port_min..=port_max).contains(&peer.port()), "connection {round}: NAT port {} outside {port_min}-{port_max}", peer.port());
        ports.push(peer.port());
    }
    for pair in ports.windows(2) {
        let want = if pair[0] == port_max { port_min } else { pair[0] + 1 };
        assert_eq!(pair[1], want, "NAT ports {ports:?} in {port_min}-{port_max}: each new mapping should take the port after the last one");
    }
}

/// One echo exchange with the probe target from a fixed client port,
/// ended with a reset, so that neither side keeps the tuple in TIME_WAIT
/// and the same tuple can connect again at once.
fn tcp_echo_from_port_then_reset(port: u16, target: &str) -> Result<(), String> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).map_err(|err| err.to_string())?;
    sock.set_reuse_address(true).map_err(|err| err.to_string())?;
    sock.set_linger(Some(Duration::ZERO)).map_err(|err| err.to_string())?;
    let local = SocketAddr::from(([0, 0, 0, 0], port));
    sock.bind(&SockAddr::from(local)).map_err(|err| format!("bind {local}: {err}"))?;
    let remote: SocketAddr = target.parse().map_err(|err| format!("parse {target}: {err}"))?;
    sock.connect_timeout(&SockAddr::from(remote), Duration::from_secs(5)).map_err(|err| format!("dial tcp4 {target} from port {port}: {err}"))?;
    let mut conn: TcpStream = sock.into();
    conn.set_read_timeout(Some(Duration::from_secs(5))).map_err(|err| err.to_string())?;
    conn.write_all(EGRESS_NAT_PROBE_PAYLOAD).map_err(|err| format!("write: {err}"))?;
    let mut buf = vec![0u8; EGRESS_NAT_PROBE_PAYLOAD.len()];
    conn.read_exact(&mut buf).map_err(|err| format!("read: {err}"))?;
    if buf != EGRESS_NAT_PROBE_PAYLOAD {
        return Err(format!("tcp echo mismatch: got {:?}", String::from_utf8_lossy(&buf)));
    }
    Ok(())
}

// A client whose SYN met the peer's TIME_WAIT resets the peer's answer and
// sends the SYN again on the same tuple; it must come out on the same NAT
// port, whose TIME_WAIT the reset ended, not on the next one in turn
// (forward_common.h). Here the first connection ends with the client's
// reset, which removes its mapping, and the same tuple connects again right
// after, so only the port kept for the tuple can give it the same port.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_symmetric_syn_again_keeps_nat_port() {
    // Outside the NAT window, so the client's port is not kept as it is.
    const CLIENT_PORT: u16 = 45001;
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let (rt, rule) = tc_with_egress_nat(&topology, EGRESS_NAT_TYPE_SYMMETRIC, "symmetric egress NAT result");
    let coll = rt.coll();
    let pieces = lookup_kernel_collection_pieces(Some(&coll)).unwrap_or_else(|err| panic!("lookupKernelCollectionPieces() error = {err:#}"));
    let flows = pieces.flows_v4.expect("TC flows_v4 map is unavailable");
    let live_entries = || {
        let mut count = 0;
        let mut iter = flows.iterate();
        while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
            if value.rule_id == rule.id as u32 && value.flags & KERNEL_FLOW_FLAG_EGRESS_NAT != 0 && key.proto == IPPROTO_TCP {
                count += 1;
            }
        }
        if let Some(err) = iter.into_err() {
            panic!("read egress NAT flows: {err}");
        }
        count
    };

    let target = format!("{EGRESS_NAT_BACKEND_ADDR}:{EGRESS_NAT_PROBE_PORT}");
    let mut ports = Vec::new();
    for round in 0..2 {
        let backend = start_egress_nat_backend_helper_in_namespace(&topology.backend_ns, "tcp", &target, ObservedFormat::HostPort, 0);
        let client_target = target.clone();
        if let Err(err) = in_named_netns(&topology.client_ns, move || tcp_echo_from_port_then_reset(CLIENT_PORT, &client_target)) {
            panic!("connection {round}: {err}\nbackend logs:\n{}", backend.logs());
        }
        let observed = backend.wait_labeled("same tuple again");
        let peer: SocketAddr = observed.parse().unwrap_or_else(|err| panic!("parse observed peer {observed:?}: {err}"));
        assert_eq!(peer.ip().to_string(), EGRESS_NAT_UPLINK_ADDR, "connection {round}: backend observed source IP");
        assert_ne!(peer.port(), CLIENT_PORT, "connection {round}: the client's port outside the NAT window was kept");
        ports.push(peer.port());
        let deadline = Instant::now() + Duration::from_secs(3);
        while live_entries() > 0 {
            assert!(Instant::now() < deadline, "connection {round}: its flow entries stayed after the reset");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    assert_eq!(ports[1], ports[0], "the same tuple connecting again got NAT port {} after {}", ports[1], ports[0]);
}

/// An echo server in `namespace` that answers any number of clients of
/// `proto` and records where each came from. Stops when dropped.
struct EchoRecorder {
    seen: std::sync::Arc<std::sync::Mutex<Vec<SocketAddr>>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl EchoRecorder {
    fn start(namespace: &str, proto: &'static str, listen: &str) -> EchoRecorder {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{mpsc, Arc, Mutex};
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        let (thread_seen, thread_stop, listen) = (seen.clone(), stop.clone(), listen.to_string());
        let handle = spawn_in_named_netns(namespace, move || {
            if proto == "udp" {
                let sock = match UdpSocket::bind(&listen) {
                    Ok(sock) => sock,
                    Err(err) => return drop(ready_tx.send(Err(format!("bind udp {listen}: {err}")))),
                };
                sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
                let _ = ready_tx.send(Ok(()));
                let mut buf = [0u8; 2048];
                while !thread_stop.load(Ordering::Relaxed) {
                    if let Ok((n, from)) = sock.recv_from(&mut buf) {
                        thread_seen.lock().unwrap().push(from);
                        let _ = sock.send_to(&buf[..n], from);
                    }
                }
                return;
            }
            let listener = match std::net::TcpListener::bind(&listen) {
                Ok(listener) => listener,
                Err(err) => return drop(ready_tx.send(Err(format!("bind tcp {listen}: {err}")))),
            };
            listener.set_nonblocking(true).unwrap();
            let _ = ready_tx.send(Ok(()));
            let mut conns = Vec::new();
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut conn, from)) => {
                        thread_seen.lock().unwrap().push(from);
                        conn.set_nonblocking(false).unwrap();
                        conns.push(std::thread::spawn(move || {
                            let mut buf = [0u8; 2048];
                            while let Ok(n) = conn.read(&mut buf) {
                                if n == 0 || conn.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        }));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
            drop(conns);
        });
        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => {}
            Ok(Err(err)) => panic!("{proto} echo recorder: {err}"),
            Err(err) => panic!("{proto} echo recorder ready: {err}"),
        }
        EchoRecorder { seen, stop, handle: Some(handle) }
    }

    fn ports(&self) -> Vec<u16> {
        self.seen.lock().unwrap().iter().map(SocketAddr::port).collect()
    }
}

impl Drop for EchoRecorder {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn udp_echo_from_port(sock: &UdpSocket, target: &str) -> Result<(), String> {
    sock.set_read_timeout(Some(Duration::from_secs(1))).map_err(|err| err.to_string())?;
    sock.send_to(EGRESS_NAT_PROBE_PAYLOAD, target).map_err(|err| format!("send to {target}: {err}"))?;
    let mut buf = [0u8; 256];
    let (n, _) = sock.recv_from(&mut buf).map_err(|err| format!("no echo from {target}: {err}"))?;
    if &buf[..n] != EGRESS_NAT_PROBE_PAYLOAD {
        return Err(format!("udp echo mismatch: got {:?}", String::from_utf8_lossy(&buf[..n])));
    }
    Ok(())
}

fn tcp_echo_from_port(port: u16, target: &str) -> Result<TcpStream, String> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).map_err(|err| err.to_string())?;
    sock.set_reuse_address(true).map_err(|err| err.to_string())?;
    sock.set_linger(Some(Duration::ZERO)).map_err(|err| err.to_string())?;
    let local = SocketAddr::from(([0, 0, 0, 0], port));
    sock.bind(&SockAddr::from(local)).map_err(|err| format!("bind {local}: {err}"))?;
    let remote: SocketAddr = target.parse().map_err(|err| format!("parse {target}: {err}"))?;
    sock.connect_timeout(&SockAddr::from(remote), Duration::from_secs(1)).map_err(|err| format!("dial tcp4 {target} from port {port}: {err}"))?;
    let mut conn: TcpStream = sock.into();
    conn.set_read_timeout(Some(Duration::from_secs(2))).map_err(|err| err.to_string())?;
    conn.write_all(EGRESS_NAT_PROBE_PAYLOAD).map_err(|err| format!("write: {err}"))?;
    let mut buf = vec![0u8; EGRESS_NAT_PROBE_PAYLOAD.len()];
    conn.read_exact(&mut buf).map_err(|err| format!("read: {err}"))?;
    if buf != EGRESS_NAT_PROBE_PAYLOAD {
        return Err(format!("tcp echo mismatch: got {:?}", String::from_utf8_lossy(&buf)));
    }
    Ok(conn)
}

/// Whether `port` could be a mapping outside a one-port window at 20000:
/// from 1024 up, outside the window and none of `taken`.
fn outside_mapping(port: u16, taken: &[u16]) -> bool {
    port >= 1024 && port != 20000 && !taken.contains(&port)
}

// Once the NAT window has no free port for a peer, symmetric egress NAT
// maps a flow outside it, as netfilter does, instead of dropping the flow
// (forward_common.h, reserve_nat_peer_outside): to the client's own source
// port, or to another free port when that one is in the window or a host
// socket holds it (the mapping would take that socket's packets). The window
// here is one port, so the second flow to the same peer already finds it
// full.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_symmetric_full_window_maps_outside() {
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let rt = Tc::new(&Config { kernel_nat_port_min: 20000, kernel_nat_port_max: 20000, ..Default::default() });
    assert_eq!((rt.0.conf.nat_port_min, rt.0.conf.nat_port_max), (20000, 20000), "NAT window");
    let rules: Vec<Rule> = ["tcp", "udp"].iter().enumerate().map(|(i, proto)| egress_nat_rule(&topology, "tcp+udp", EGRESS_NAT_TYPE_SYMMETRIC, i as i64 + 1, proto)).collect();
    let results = rt.reconcile(&rules).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    for rule in &rules {
        assert_running_tc(&results, rule.id, "symmetric egress NAT result");
    }
    let target = format!("{EGRESS_NAT_BACKEND_ADDR}:{EGRESS_NAT_PROBE_PORT}");

    // UDP: 45001 takes the window's port and 45002 keeps its own. 45003,
    // which a host socket is bound to, and 20000, the window's port, which
    // 45001's mapping holds, get other ports outside the window.
    let udp = EchoRecorder::start(&topology.backend_ns, "udp", &target);
    let host_udp = UdpSocket::bind("0.0.0.0:45003").unwrap_or_else(|err| panic!("bind the host's UDP socket: {err}"));
    let udp_target = target.clone();
    let udp_results = in_named_netns(&topology.client_ns, move || {
        let socks: Vec<UdpSocket> = [45001u16, 45002, 45003, 20000].iter().map(|port| UdpSocket::bind(("0.0.0.0", *port)).unwrap()).collect();
        socks.iter().map(|sock| udp_echo_from_port(sock, &udp_target)).collect::<Vec<_>>()
    });
    drop(host_udp);
    assert!(udp_results.iter().all(Result::is_ok), "UDP echoes: {udp_results:?}");
    let seen = udp.ports();
    assert_eq!(seen.len(), 4, "UDP source ports the peer saw: {seen:?}");
    assert_eq!(seen[..2], [20000, 45002], "UDP source ports the peer saw: {seen:?}");
    assert!(outside_mapping(seen[2], &[45002, 45003]) && outside_mapping(seen[3], &[45002, 45003, seen[2]]), "UDP source ports the peer saw: {seen:?}");

    // TCP: the same with connections that stay open, and a host listener.
    let tcp = EchoRecorder::start(&topology.backend_ns, "tcp", &target);
    let host_tcp = std::net::TcpListener::bind("0.0.0.0:45013").unwrap_or_else(|err| panic!("bind the host's TCP listener: {err}"));
    let tcp_target = target.clone();
    let tcp_results = in_named_netns(&topology.client_ns, move || {
        let conns: Vec<_> = [45011u16, 45012, 45013, 20000].iter().map(|port| tcp_echo_from_port(*port, &tcp_target)).collect();
        conns.into_iter().map(|conn| conn.map(drop)).collect::<Vec<_>>()
    });
    drop(host_tcp);
    assert!(tcp_results.iter().all(Result::is_ok), "TCP echoes: {tcp_results:?}");
    let seen = tcp.ports();
    assert_eq!(seen.len(), 4, "TCP source ports the peer saw: {seen:?}");
    assert_eq!(seen[..2], [20000, 45012], "TCP source ports the peer saw: {seen:?}");
    assert!(outside_mapping(seen[2], &[45012, 45013]) && outside_mapping(seen[3], &[45012, 45013, seen[2]]), "TCP source ports the peer saw: {seen:?}");
}

// ---- kernel_egress_transparent_proxy_integration_linux_test.go ----

/// Go `transparentProxyIntegrationClientAddr`, the table and the port.
const TRANSPARENT_PROXY_INTEGRATION_CLIENT_ADDR: &str = "203.0.113.77";
const TRANSPARENT_PROXY_INTEGRATION_TABLE: &str = "197";
const TRANSPARENT_PROXY_INTEGRATION_PORT: u16 = 24101;

/// Go `dialAsTransparentClient`: connects from the test's namespace to
/// `target` with source address `from`, the way Veer's user space
/// transparent proxy dials a backend as the original client.
fn dial_as_transparent_client(from: &str, target: &str) -> std::io::Result<TcpStream> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_ip_transparent_v4(true)?;
    let local: SocketAddr = format!("{from}:0").parse().expect("transparent source");
    sock.bind(&SockAddr::from(local))?;
    let remote: SocketAddr = target.parse().expect("transparent target");
    sock.connect_timeout(&SockAddr::from(remote), Duration::from_secs(5))?;
    Ok(sock.into())
}

/// Go's policy routing of the test (`cleanupRoute`), undone when dropped.
struct TransparentProxyRoute;

impl TransparentProxyRoute {
    fn cleanup() {
        run_dataplane_perf_cmd(&["ip", "rule", "del", "to", TRANSPARENT_PROXY_INTEGRATION_CLIENT_ADDR, "lookup", TRANSPARENT_PROXY_INTEGRATION_TABLE]);
        run_dataplane_perf_cmd(&["ip", "route", "flush", "table", TRANSPARENT_PROXY_INTEGRATION_TABLE]);
    }
}

impl Drop for TransparentProxyRoute {
    fn drop(&mut self) {
        TransparentProxyRoute::cleanup();
    }
}

// TestEgressNATTCLeavesTransparentProxyRepliesToTheHost covers a
// transparent shared site or user space forward whose backend is a guest
// behind egress NAT. The proxy dials the guest from the client's address,
// so the guest's answers go to that address; they belong to the host's
// transparent socket, not to a new outbound mapping. A host socket
// listening on a wildcard address must not take a guest's own outbound
// traffic.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_leaves_transparent_proxy_replies_to_the_host() {
    if !require_commands(&["ip"]) {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let rt = Tc::new(&Config::default());
    let rules: Vec<Rule> = ["tcp", "udp"].iter().enumerate().map(|(i, proto)| egress_nat_rule(&topology, "tcp+udp", EGRESS_NAT_TYPE_SYMMETRIC, i as i64 + 1, proto)).collect();
    let results = rt.reconcile(&rules).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    for rule in &rules {
        let result = results.get(&rule.id).cloned().unwrap_or_default();
        assert!(result.running && result.error.is_empty(), "egress NAT rule {} result = {result:?}, want running", rule.id);
    }

    // Policy routing a transparent proxy relies on: answers to the client's
    // address are delivered to this host.
    TransparentProxyRoute::cleanup();
    let _route = TransparentProxyRoute;
    must_run_dataplane_perf_cmd(&["ip", "route", "add", "local", "default", "dev", "lo", "table", TRANSPARENT_PROXY_INTEGRATION_TABLE]);
    must_run_dataplane_perf_cmd(&["ip", "rule", "add", "to", TRANSPARENT_PROXY_INTEGRATION_CLIENT_ADDR, "lookup", TRANSPARENT_PROXY_INTEGRATION_TABLE, "priority", "50"]);

    let listen = format!("{EGRESS_NAT_CLIENT_ADDR}:{TRANSPARENT_PROXY_INTEGRATION_PORT}");
    let guest = start_egress_nat_backend_helper_in_namespace(&topology.client_ns, "tcp", &listen, ObservedFormat::Host, 0);
    let mut conn = dial_as_transparent_client(TRANSPARENT_PROXY_INTEGRATION_CLIENT_ADDR, &listen)
        .unwrap_or_else(|err| panic!("transparent dial to the guest failed: {err}\nguest logs:\n{}", guest.logs()));
    let _ = conn.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = conn.set_write_timeout(Some(Duration::from_secs(10)));
    conn.write_all(EGRESS_NAT_PROBE_PAYLOAD).unwrap_or_else(|err| panic!("write to the guest: {err}"));
    let mut echo = vec![0u8; EGRESS_NAT_PROBE_PAYLOAD.len()];
    conn.read_exact(&mut echo).unwrap_or_else(|err| panic!("read the guest's answer: {err}\nguest logs:\n{}", guest.logs()));
    drop(conn);
    let got = guest.wait_labeled("tcp");
    assert!(got.starts_with(TRANSPARENT_PROXY_INTEGRATION_CLIENT_ADDR), "guest saw the connection from {got:?}, want the client's address {TRANSPARENT_PROXY_INTEGRATION_CLIENT_ADDR}");

    // A host UDP socket on every address, at the port the guest talks to
    // outside, is no transparent socket: the guest's datagram is translated.
    let _host_socket = UdpSocket::bind(format!("0.0.0.0:{EGRESS_NAT_PROBE_PORT}")).unwrap_or_else(|err| panic!("listen on the host: {err}"));
    let observed = run_egress_nat_integration_probe(&topology, "udp");
    assert_eq!(observed, EGRESS_NAT_UPLINK_ADDR, "guest datagram reached the outside from {observed:?}, want the NAT address");
}
