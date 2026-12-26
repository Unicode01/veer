//! Traffic between real sockets through a core runtime of the test process:
//! port forwards on the XDP and the TC engine (full NAT, transparent, IPv6,
//! a port range), egress NAT on both, what a client learns behind an uplink
//! with a smaller MTU, that stray ACKs open no flow, and what a rule or a
//! bridge change does to an established connection.
//!
//! These were tests of the Go black-box driver, which started a daemon for
//! them (docs/riir/go-driver.md, step 1). What they check is the data plane,
//! so here the runtime runs in the test itself. `#[ignore]`d `root_*` tests:
//! run them inside the wrapper of docs/riir/CONVENTIONS.md section 6, one at
//! a time.

use std::collections::BTreeSet;
use std::io::{ErrorKind, Read, Write};
use std::mem::offset_of;
use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::core_dataplane_test_support::*;
use crate::dataplane::{new_rule_dataplane_planner, RULE_ENGINE_KERNEL};
use crate::dataplane_perf_test_support::*;
use crate::egress_nat::{build_egress_nat_synthetic_rule, EGRESS_NAT_TYPE_FULL_CONE, EGRESS_NAT_TYPE_SYMMETRIC};
use crate::kernel_dualstack_maps_linux::{TcFlowValueV6, KERNEL_FLOWS_MAP_NAME_V4, KERNEL_FLOWS_MAP_NAME_V6};
use crate::kernel_runtime::{KernelRuleRuntime, KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};
use crate::kernel_runtime_linux::{
    kernel_release, lookup_kernel_collection_pieces, new_tc_kernel_rule_runtime, TcFlowKeyV4, TcFlowValueV4, KERNEL_FLOW_FLAG_FRONT_CLOSING,
    KERNEL_FLOW_FLAG_FRONT_ENTRY, KERNEL_FLOW_FLAG_FULL_NAT, KERNEL_FLOW_FLAG_HALF_OPEN, KERNEL_FLOW_FLAG_REPLY_CLOSING,
};
use crate::kernel_runtime_xdp_linux::{new_xdp_kernel_rule_runtime, xdp_veth_nat_redirect_guard_reason_for_release};
use crate::model::{Config, EgressNAT, KernelEngineRuntimeView, PortRange, Rule};
use crate::plugin_control_l2::{PluginControlL2SendRequest, PluginControlL2Transport};
use crate::plugin_control_l2_linux::LinuxPluginControlL2Transport;
use crate::procmgr_kernel_plan::build_kernel_candidate_rules_with_reserved_entries;

const FRONT_PORT: i64 = DATAPLANE_PERF_FRONT_PORT;
const BACKEND_PORT: i64 = DATAPLANE_PERF_BACKEND_PORT;

/// A core engine, closed when the test ends.
struct Engine {
    name: &'static str,
    rt: Arc<dyn KernelRuleRuntime>,
    /// The programs and maps it runs now.
    coll: Box<dyn Fn() -> Option<Arc<veer_ebpf::Collection>>>,
}

impl Engine {
    fn tc() -> Engine {
        let rt = Arc::new(new_tc_kernel_rule_runtime(Some(&Config::default())));
        Engine { name: KERNEL_ENGINE_TC, rt: rt.clone(), coll: Box::new(move || rt.state.lock().coll.clone()) }
    }

    /// None (and the reason) where the kernel cannot redirect translated
    /// packets between veth links, which every topology here is made of.
    fn xdp() -> Option<Engine> {
        let reason = xdp_veth_nat_redirect_guard_reason_for_release(&kernel_release());
        if !reason.is_empty() {
            eprintln!("skipped: {reason}");
            return None;
        }
        let rt = Arc::new(new_xdp_kernel_rule_runtime(Some(&Config::default())));
        Some(Engine { name: KERNEL_ENGINE_XDP, rt: rt.clone(), coll: Box::new(move || rt.state.lock().coll.clone()) })
    }

    /// Runs exactly `rules`, every one of them on this engine.
    fn run(&self, rules: &[Rule]) {
        let results = self.rt.reconcile(rules).unwrap_or_else(|err| panic!("{} reconcile: {err:#}", self.name));
        for rule in rules {
            let result = results.get(&rule.id).cloned().unwrap_or_default();
            assert!(result.running && result.engine == self.name && result.error.is_empty(), "rule {} = {result:?}, want it on {}", rule.id, self.name);
        }
    }

    fn view(&self) -> KernelEngineRuntimeView {
        self.rt.as_engine_view().expect("an engine renders its view").snapshot_runtime_view_with_force(true)
    }

    fn connections(&self, rule: &Rule) -> i64 {
        let stats = self.rt.snapshot_stats().unwrap_or_else(|err| panic!("{} statistics: {err:#}", self.name));
        stats.by_rule_id.get(&(rule.id as u32)).map_or(0, |stats| stats.total_conns)
    }

    /// The flags of every flow entry of a client's port.
    fn flow_flags(&self, client_port: u16) -> Vec<u16> {
        let coll = (self.coll)().expect("the engine has a collection");
        let mut found = Vec::new();
        for (name, port_at) in [(KERNEL_FLOWS_MAP_NAME_V4, offset_of!(TcFlowValueV4, client_port)), (KERNEL_FLOWS_MAP_NAME_V6, offset_of!(TcFlowValueV6, client_port))] {
            let Some(flows) = coll.maps.get(name) else { continue };
            for key in flows.keys().unwrap_or_else(|err| panic!("{}: read {name}: {err:#}", self.name)) {
                // The entries of both engines begin alike, up to the flags.
                let Some(entry) = flows.lookup_bytes(&key).expect("read a flow") else { continue };
                let field = |at: usize| u16::from_ne_bytes([entry[at], entry[at + 1]]);
                if field(port_at) == client_port {
                    found.push(field(port_at + 4));
                }
            }
        }
        found
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Err(err) = self.rt.close() {
            eprintln!("close the {} runtime: {err:#}", self.name);
        }
    }
}

fn forward_topology() -> DataplanePerfTopology {
    let t = setup_dataplane_perf_topology();
    seed_dataplane_perf_neighbors(&t);
    t
}

/// front:`port` to the backend's port of the same offset, the source the
/// host's address toward the backend.
fn full_nat(t: &DataplanePerfTopology, id: i64, proto: &str, port: i64) -> Rule {
    Rule {
        id,
        in_interface: t.client_host_if.clone(),
        in_ip: DATAPLANE_PERF_FRONT_ADDR.into(),
        in_port: port,
        out_interface: t.backend_host_if.clone(),
        out_ip: DATAPLANE_PERF_BACKEND_ADDR.into(),
        out_source_ip: DATAPLANE_PERF_BACKEND_HOST.into(),
        out_port: port - FRONT_PORT + BACKEND_PORT,
        protocol: proto.into(),
        enabled: true,
        engine_preference: RULE_ENGINE_KERNEL.into(),
        ..Default::default()
    }
}

fn transparent(t: &DataplanePerfTopology, id: i64, proto: &str, port: i64) -> Rule {
    Rule { transparent: true, out_source_ip: String::new(), ..full_nat(t, id, proto, port) }
}

/// One exchange of the client with `target` that arrives at `listen` on the
/// backend: the address the backend saw it from.
fn exchange(client_ns: &str, backend_ns: &str, proto: &str, target: &str, listen: &str) -> Result<String, String> {
    let backend = start_egress_nat_backend_helper_in_namespace(backend_ns, proto, listen, ObservedFormat::Host, 0);
    let local = target.starts_with('[').then_some("[::]:0");
    in_named_netns(client_ns, || run_egress_nat_client_helper(proto, target, local, 0)).map_err(|err| format!("{proto} to {target}: {err}; backend: {}", backend.logs()))?;
    Ok(backend.wait())
}

fn through(t: &DataplanePerfTopology, rule: &Rule) -> Result<String, String> {
    let (target, listen) = (format!("{DATAPLANE_PERF_FRONT_ADDR}:{}", rule.in_port), format!("{DATAPLANE_PERF_BACKEND_ADDR}:{}", rule.out_port));
    exchange(&t.client_ns, &t.backend_ns, &rule.protocol, &target, &listen)
}

fn assert_forwards(t: &DataplanePerfTopology, rule: &Rule, context: &str) {
    let want = if rule.transparent { DATAPLANE_PERF_CLIENT_ADDR } else { DATAPLANE_PERF_BACKEND_HOST };
    assert_eq!(through(t, rule).as_deref(), Ok(want), "{context}: rule {} ({}): the source the backend saw", rule.id, rule.protocol);
}

#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_xdp_full_nat_and_transparent_forwards_side_by_side() {
    let t = forward_topology();
    let Some(xdp) = Engine::xdp() else { return };
    let rules = [full_nat(&t, 1, "tcp", FRONT_PORT), full_nat(&t, 2, "udp", FRONT_PORT), transparent(&t, 3, "tcp", FRONT_PORT + 1)];
    xdp.run(&rules);
    for rule in &rules {
        assert_forwards(&t, rule, "side by side");
    }
}

#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_xdp_full_nat_stops_with_its_rule_and_returns_with_it() {
    let t = forward_topology();
    let Some(xdp) = Engine::xdp() else { return };
    let rules = [full_nat(&t, 1, "tcp", FRONT_PORT), full_nat(&t, 2, "udp", FRONT_PORT)];
    for round in ["first", "again"] {
        xdp.run(&rules);
        assert!(xdp.view().active_entries > 0, "{round}: {:?}", xdp.view());
        for rule in &rules {
            assert_forwards(&t, rule, round);
        }
        xdp.run(&[]);
        assert_eq!(xdp.view().active_entries, 0, "{round}: entries without a rule");
        for rule in &rules {
            assert!(through(&t, rule).is_err(), "{round}: {} still arrives without its rule", rule.protocol);
        }
    }
}

fn ipv6_forward(t: &DataplanePerfTopology, id: i64, proto: &str) -> Rule {
    Rule {
        in_ip: TC_IPV6_INTEGRATION_FRONT_ADDR.into(),
        in_port: TC_IPV6_INTEGRATION_FRONT_PORT,
        out_ip: TC_IPV6_INTEGRATION_BACKEND_ADDR.into(),
        out_source_ip: TC_IPV6_INTEGRATION_BACKEND_HOST.into(),
        out_port: TC_IPV6_INTEGRATION_BACKEND_PORT,
        ..full_nat(t, id, proto, FRONT_PORT)
    }
}

fn assert_forwards_ipv6(t: &DataplanePerfTopology, rule: &Rule) {
    let (target, listen) = (format!("[{TC_IPV6_INTEGRATION_FRONT_ADDR}]:{}", rule.in_port), format!("[{TC_IPV6_INTEGRATION_BACKEND_ADDR}]:{}", rule.out_port));
    let observed = exchange(&t.client_ns, &t.backend_ns, &rule.protocol, &target, &listen);
    assert_eq!(observed.as_deref(), Ok(TC_IPV6_INTEGRATION_BACKEND_HOST), "{} on port {}: the source the backend saw", rule.protocol, rule.in_port);
}

#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_ipv6_forwards_carry_tcp_and_udp_on_both_engines() {
    let t = forward_topology();
    seed_tc_ipv6_integration_neighbors(&t);
    let rules = [ipv6_forward(&t, 1, "tcp"), ipv6_forward(&t, 2, "udp")];
    for engine in [Some(Engine::tc()), Engine::xdp()].into_iter().flatten() {
        engine.run(&rules);
        for rule in &rules {
            assert_forwards_ipv6(&t, rule);
        }
    }
}

#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_tc_ipv6_port_range_reaches_the_port_of_the_same_offset() {
    let t = forward_topology();
    seed_tc_ipv6_integration_neighbors(&t);
    let tc = Engine::tc();
    let model = ipv6_forward(&t, 0, "tcp+udp");
    let range = PortRange {
        id: 1,
        in_interface: model.in_interface,
        in_ip: model.in_ip,
        start_port: 16010,
        end_port: 16014,
        out_interface: model.out_interface,
        out_ip: model.out_ip,
        out_source_ip: model.out_source_ip,
        out_start_port: 26110,
        protocol: model.protocol,
        enabled: true,
        ..Default::default()
    };
    let planner = new_rule_dataplane_planner(Some(tc.rt.clone()), RULE_ENGINE_KERNEL);
    let (candidates, _, plans) = build_kernel_candidate_rules_with_reserved_entries(&[], std::slice::from_ref(&range), &planner, 0, 0);
    let rules: Vec<Rule> = candidates.into_iter().map(|candidate| candidate.rule).collect();
    assert_eq!(rules.len(), 10, "five ports, two protocols; plan {:?}", plans.get(&range.id));
    tc.run(&rules);
    for rule in rules.iter().filter(|rule| [16010, 16012, 16014].contains(&rule.in_port)) {
        assert_eq!(rule.out_port, rule.in_port + 10100);
        assert_forwards_ipv6(&t, rule);
    }
}

const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

fn checksum(data: &[u8]) -> [u8; 2] {
    let mut sum: u32 = data.chunks(2).map(|pair| u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0))).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

fn ipv4_packet(src: SocketAddrV4, dst: SocketAddrV4, proto: u8, id: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((20 + payload.len() as u16).to_be_bytes());
    packet.extend(id.to_be_bytes());
    packet.extend([0, 0, 64, proto, 0, 0]);
    packet.extend(src.ip().octets());
    packet.extend(dst.ip().octets());
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum);
    packet.extend(payload);
    packet
}

fn ipv6_packet(src: SocketAddrV6, dst: SocketAddrV6, proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend((payload.len() as u16).to_be_bytes());
    packet.extend([proto, 64]);
    packet.extend(src.ip().octets());
    packet.extend(dst.ip().octets());
    packet.extend(payload);
    packet
}

/// An empty TCP segment with only `flags` set.
fn tcp_segment(src: SocketAddr, dst: SocketAddr, flags: u8, seq: u32) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20);
    tcp.extend(src.port().to_be_bytes());
    tcp.extend(dst.port().to_be_bytes());
    tcp.extend(seq.to_be_bytes());
    tcp.extend([0, 0, 0, 0, 5 << 4, flags]);
    tcp.extend(64240u16.to_be_bytes());
    tcp.extend([0; 4]);
    let proto = nix::libc::IPPROTO_TCP as u8;
    let mut pseudo: Vec<u8> = [src, dst]
        .iter()
        .flat_map(|end| match end.ip() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        })
        .collect();
    pseudo.extend([0, proto, 0, tcp.len() as u8]);
    pseudo.extend(&tcp);
    let sum = checksum(&pseudo);
    tcp[16..18].copy_from_slice(&sum);
    match (src, dst) {
        (SocketAddr::V4(src), SocketAddr::V4(dst)) => ipv4_packet(src, dst, proto, seq as u16, &tcp),
        (SocketAddr::V6(src), SocketAddr::V6(dst)) => ipv6_packet(src, dst, proto, &tcp),
        _ => panic!("{src} and {dst} are of two families"),
    }
}

/// Sends packets that bring their own IP header to `dst`.
fn send_raw(netns: &str, dst: IpAddr, packets: &[Vec<u8>]) {
    in_named_netns(netns, || {
        let raw = Some(Protocol::from(nix::libc::IPPROTO_RAW));
        let socket = Socket::new(if dst.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 }, Type::RAW, raw).expect("raw socket");
        for packet in packets {
            socket.send_to(packet, &SockAddr::from(SocketAddr::new(dst, 0))).expect("send a packet");
        }
    });
}

fn socket_addr(ip: &str, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(ip.parse().unwrap(), port)
}

/// `count` TCP segments with only `flags` set, each from another port.
fn send_segments(client_ns: &str, port: i64, flags: u8, count: u16) {
    let front = socket_addr(DATAPLANE_PERF_FRONT_ADDR, port as u16);
    let segments: Vec<_> = (0..count).map(|n| tcp_segment(socket_addr(DATAPLANE_PERF_CLIENT_ADDR, 10000 + n).into(), front.into(), flags, u32::from(n) + 1)).collect();
    send_raw(client_ns, IpAddr::V4(*front.ip()), &segments);
}

/// What new sessions leave behind: the rule's connections, the engine's
/// flows, and the TCP segments that arrived at the rule's backend port.
fn sessions(engine: &Engine, rule: &Rule, arrived: &AtomicBool) -> (i64, i64, bool) {
    (engine.connections(rule), engine.view().flows_map_entries as i64, arrived.load(Ordering::SeqCst))
}

// A flood of ACKs that belong to no connection must not fill the flow table
// or reach the backend of a transparent rule; a SYN still opens a flow.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_stray_acks_open_no_flow_on_either_engine() {
    let t = forward_topology();
    let rule = transparent(&t, 1, "tcp", FRONT_PORT);
    for engine in [Some(Engine::tc()), Engine::xdp()].into_iter().flatten() {
        engine.run(std::slice::from_ref(&rule));
        let (arrived, stop) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let sniffer = {
            let (arrived, stop, port) = (arrived.clone(), stop.clone(), rule.out_port as u16);
            let socket = in_named_netns(&t.backend_ns, || {
                let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP)).expect("raw TCP socket");
                socket.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
                socket
            });
            std::thread::spawn(move || {
                let mut socket = socket;
                let mut packet = [0u8; 256];
                while !stop.load(Ordering::SeqCst) {
                    // The IP header has no options here: the port is at 22.
                    if matches!(socket.read(&mut packet), Ok(n) if n >= 40 && packet[22..24] == port.to_be_bytes()) {
                        arrived.store(true, Ordering::SeqCst);
                    }
                }
            })
        };
        let before = sessions(&engine, &rule, &arrived);
        assert!(!before.2, "{}: the backend is quiet before the test", engine.name);

        send_segments(&t.client_ns, FRONT_PORT, ACK, 64);
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(sessions(&engine, &rule, &arrived), before, "{}: (connections, flows, segment at the backend) after stray ACKs", engine.name);

        send_segments(&t.client_ns, FRONT_PORT, SYN, 64);
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            let now = sessions(&engine, &rule, &arrived);
            // Nobody listens on the backend: its resets remove the flows again.
            if now.0 > before.0 && now.2 {
                break;
            }
            assert!(Instant::now() < deadline, "{}: SYNs opened no connection: before {before:?}, now {now:?}", engine.name);
            std::thread::sleep(Duration::from_millis(50));
        }
        stop.store(true, Ordering::SeqCst);
        sniffer.join().unwrap();
    }
}

/// The steady client's connection through `rule`, open and exchanging.
fn steady_client(t: &DataplanePerfTopology, rule: &Rule, seconds: u64) -> TcRuleMutationSteadyClient {
    let client = start_tc_rule_mutation_steady_client_with_duration(&t.client_ns, &format!("{DATAPLANE_PERF_FRONT_ADDR}:{}", rule.in_port), Duration::from_secs(seconds));
    client.wait_ready();
    client
}

/// A new connection to the rule's port that echoes.
fn new_connection(t: &DataplanePerfTopology, rule: &Rule) -> Result<(), String> {
    let target: SocketAddr = format!("{DATAPLANE_PERF_FRONT_ADDR}:{}", rule.in_port).parse().unwrap();
    in_named_netns(&t.client_ns, || {
        let mut conn = TcpStream::connect_timeout(&target, Duration::from_secs(3)).map_err(|err| format!("connect: {err}"))?;
        conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        conn.write_all(b"new").map_err(|err| format!("write: {err}"))?;
        let mut reply = [0u8; 3];
        conn.read_exact(&mut reply).map_err(|err| format!("read: {err}"))
    })
}

#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_tc_connection_ends_with_its_rule_and_only_with_it() {
    let t = forward_topology();
    let _backend = start_dataplane_perf_backend(&t);
    let rule = transparent(&t, 1, "tcp", FRONT_PORT);
    let elsewhere = Rule { out_port: BACKEND_PORT + 1, ..rule.clone() };
    let renamed = Rule { remark: "renamed".into(), tag: "other".into(), ..rule.clone() };
    for (change, rules, lives) in [
        ("another rule", vec![rule.clone(), transparent(&t, 2, "tcp", FRONT_PORT + 17)], true),
        ("another remark and tag", vec![renamed], true),
        ("another backend port", vec![elsewhere], false),
        ("the rule deleted", vec![], false),
    ] {
        let tc = Engine::tc();
        tc.run(std::slice::from_ref(&rule));
        let client = steady_client(&t, &rule, 4);
        tc.run(&rules);
        let result = client.wait();
        assert_eq!(result.is_ok(), lives, "{change}: the established connection: {result:?}");
        let result = new_connection(&t, &rule);
        assert_eq!(result.is_ok(), lives, "{change}: a new connection: {result:?}");
    }
}

/// The bridge of the backend's port, which knows no station: the flow stays
/// on the bridge instead of a member port.
struct BackendBridge<'a> {
    t: &'a DataplanePerfTopology,
    name: String,
}

impl BackendBridge<'_> {
    fn new(t: &DataplanePerfTopology) -> BackendBridge<'_> {
        let name = truncate_if_name(format!("fwbr{}", std::process::id() % 100000));
        let (port, address) = (t.backend_host_if.as_str(), format!("{DATAPLANE_PERF_BACKEND_HOST}/24"));
        let backend_mac = must_read_dataplane_perf_netns_mac(&t.backend_ns, &t.backend_ns_if);
        run_dataplane_perf_cmd(&["ip", "link", "del", &name]);
        let bridge = BackendBridge { t, name: name.clone() };
        for command in [
            vec!["ip", "link", "add", &name, "type", "bridge"],
            vec!["ip", "link", "set", &name, "up"],
            vec!["ip", "addr", "del", &address, "dev", port],
            vec!["ip", "link", "set", port, "master", &name],
            vec!["ip", "link", "set", port, "up"],
            vec!["ip", "addr", "add", &address, "dev", &name],
            vec!["ip", "route", "replace", &format!("{DATAPLANE_PERF_BACKEND_ADDR}/32"), "dev", &name, "src", DATAPLANE_PERF_BACKEND_HOST],
            vec!["ip", "neigh", "replace", DATAPLANE_PERF_BACKEND_ADDR, "lladdr", &backend_mac, "dev", &name, "nud", "permanent"],
            vec!["bridge", "link", "set", "dev", port, "learning", "off"],
        ] {
            must_run_dataplane_perf_cmd(&command);
        }
        run_dataplane_perf_cmd(&["bridge", "fdb", "del", &backend_mac, "dev", port, "master"]);
        bridge
    }
}

impl Drop for BackendBridge<'_> {
    fn drop(&mut self) {
        run_dataplane_perf_cmd(&["ip", "link", "set", &self.t.backend_host_if, "nomaster"]);
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.name]);
    }
}

/// Eight more ports of a bridge, as guests that start and stop.
struct BridgeGuests(Vec<String>);

impl BridgeGuests {
    fn start(bridge: &str) -> BridgeGuests {
        let prefix = format!("fwj{:03}", std::process::id() % 1000);
        let guests = BridgeGuests((0..8).map(|n| format!("{prefix}h{n:02}")).collect());
        for host in &guests.0 {
            let peer = host.replace('h', "p");
            run_dataplane_perf_cmd(&["ip", "link", "del", host]);
            must_run_dataplane_perf_cmd(&["ip", "link", "add", host, "type", "veth", "peer", "name", &peer]);
            must_run_dataplane_perf_cmd(&["ip", "link", "set", host, "master", bridge]);
            must_run_dataplane_perf_cmd(&["ip", "link", "set", host, "up"]);
            must_run_dataplane_perf_cmd(&["ip", "link", "set", &peer, "up"]);
        }
        guests
    }

    fn set(&self, args: &[&str]) {
        for host in &self.0 {
            must_run_dataplane_perf_cmd(&[&["ip", "link", "set", host], args].concat());
        }
    }
}

impl Drop for BridgeGuests {
    fn drop(&mut self) {
        for host in &self.0 {
            run_dataplane_perf_cmd(&["ip", "link", "del", host]);
        }
    }
}

// Guests that start, stop and move on the bridge a rule sends to cut no
// connection of the rule.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_tc_connection_outlives_other_ports_of_its_bridge() {
    let t = forward_topology();
    let _backend = start_dataplane_perf_backend(&t);
    let bridge = BackendBridge::new(&t);
    let tc = Tc::new(&Config::default());
    let rule = Rule { out_interface: bridge.name.clone(), out_source_ip: String::new(), ..full_nat(&t, 1, "tcp", FRONT_PORT) };
    let bridge_index = veer_sys::netlink::link_by_name(&bridge.name).expect("the bridge").attrs().index as u32;
    // The rule applied again after a change, as the daemon does for an event.
    let apply = |change: &str| {
        let results = tc.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("{change}: reconcile: {err:#}"));
        assert!(results.get(&rule.id).is_some_and(|result| result.running && result.error.is_empty()), "{change}: {results:?}");
        new_connection(&t, &rule).unwrap_or_else(|err| panic!("{change}: a new connection: {err}"));
        // The reply entry of the full NAT stays on the bridge itself.
        let coll = tc.coll();
        let flows = lookup_kernel_collection_pieces(Some(&coll)).expect("the collection's maps").flows_v4.expect("flows_v4");
        let mut found = false;
        let mut iter = flows.iterate();
        while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
            let reply = value.flags & (KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY) == KERNEL_FLOW_FLAG_FULL_NAT;
            found |= value.rule_id == rule.id as u32 && key.if_index == bridge_index && reply;
        }
        assert!(found, "{change}: no reply flow of the rule on the bridge");
    };
    let results = tc.reconcile(std::slice::from_ref(&rule)).expect("reconcile");
    assert!(results.get(&rule.id).is_some_and(|result| result.running), "{results:?}");
    let client = steady_client(&t, &rule, 120);
    let apply = |change: &str| {
        apply(change);
        assert!(client.is_running(), "{change}: the established connection has ended");
    };
    apply("before");
    let guests = BridgeGuests::start(&bridge.name);
    apply("eight ports added");
    guests.set(&["down"]);
    apply("they went down");
    guests.set(&["up"]);
    apply("they came up");
    guests.set(&["nomaster"]);
    apply("they left the bridge");
    guests.set(&["master", &bridge.name]);
    apply("they joined again");
    drop(guests);
    apply("they were deleted");
    drop(BridgeGuests::start(&bridge.name));
    apply("they came and went between two applies");
    client.finish().unwrap_or_else(|err| panic!("the established connection: {err}"));
}

fn egress_nat(t: &EgressNATIntegrationTopology, id: i64, child: &str, proto: &str, nat_type: &str) -> Rule {
    let item = EgressNAT {
        id: 1,
        parent_interface: t.bridge_if.clone(),
        out_interface: t.uplink_host_if.clone(),
        out_source_ip: EGRESS_NAT_UPLINK_ADDR.into(),
        protocol: proto.into(),
        nat_type: nat_type.into(),
        enabled: true,
        ..Default::default()
    };
    build_egress_nat_synthetic_rule(&item, child, id, proto)
}

/// A ping of the backend from the client: the address the backend saw it from.
fn ping_backend(t: &EgressNATIntegrationTopology) -> String {
    let socket = in_named_netns(&t.backend_ns, || {
        let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)).expect("raw ICMP socket");
        socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        UdpSocket::from(socket)
    });
    run_dataplane_perf_ping(&t.client_ns, EGRESS_NAT_BACKEND_ADDR).unwrap_or_else(|err| panic!("ping: {err}"));
    let mut packet = [0u8; 1500];
    let (n, from) = socket.recv_from(&mut packet).expect("the ping at the backend");
    // After the 20-byte IP header: an echo request.
    assert!(n > 28 && packet[20] == 8, "{:?}", &packet[..n]);
    from.ip().to_string()
}

#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_translates_tcp_udp_and_icmp() {
    let t = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&t);
    let tc = Engine::tc();
    let nat: Vec<Rule> = ["tcp", "udp", "icmp"].iter().zip(1..).map(|(proto, id)| egress_nat(&t, id, &t.child_host_if, proto, EGRESS_NAT_TYPE_SYMMETRIC)).collect();
    // A forward to the client on every address of the uplink, beside the NAT.
    let forward = Rule {
        id: 4,
        in_interface: t.uplink_host_if.clone(),
        in_ip: "0.0.0.0".into(),
        in_port: 24080,
        out_interface: t.bridge_if.clone(),
        out_ip: EGRESS_NAT_CLIENT_ADDR.into(),
        out_port: i64::from(EGRESS_NAT_PROBE_PORT),
        protocol: "tcp".into(),
        transparent: true,
        enabled: true,
        engine_preference: RULE_ENGINE_KERNEL.into(),
        ..Default::default()
    };
    for (context, rules) in [("alone", nat.clone()), ("beside a forward on 0.0.0.0", [nat.clone(), vec![forward]].concat())] {
        tc.run(&rules);
        for proto in ["tcp", "udp"] {
            assert_eq!(run_egress_nat_integration_probe(&t, proto), EGRESS_NAT_UPLINK_ADDR, "{proto} {context}: the source the backend saw");
        }
        assert_eq!(ping_backend(&t), EGRESS_NAT_UPLINK_ADDR, "icmp {context}: the source the backend saw");
    }
    let (target, listen) = (format!("{EGRESS_NAT_UPLINK_ADDR}:24080"), format!("{EGRESS_NAT_CLIENT_ADDR}:{EGRESS_NAT_PROBE_PORT}"));
    let observed = exchange(&t.backend_ns, &t.client_ns, "tcp", &target, &listen);
    assert_eq!(observed.as_deref(), Ok(EGRESS_NAT_BACKEND_ADDR), "the forward beside the NAT");
}

#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_xdp_translates_tcp_and_udp() {
    let t = setup_egress_nat_integration_direct_topology();
    seed_egress_nat_integration_neighbor(&t);
    let Some(xdp) = Engine::xdp() else { return };
    let child = t.bridge_if.clone();
    xdp.run(&[egress_nat(&t, 1, &child, "tcp", EGRESS_NAT_TYPE_SYMMETRIC), egress_nat(&t, 2, &child, "udp", EGRESS_NAT_TYPE_SYMMETRIC)]);
    for proto in ["tcp", "udp"] {
        assert_eq!(run_egress_nat_integration_probe(&t, proto), EGRESS_NAT_UPLINK_ADDR, "{proto}: the source the backend saw");
    }
}

// One socket of the client that sends to three peers: full cone keeps its
// external port for all of them, symmetric does not.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_udp_mapping_follows_the_nat_type() {
    let t = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&t);
    // Not a port of the NAT pool: one of those is kept, for every peer.
    let local = format!("{EGRESS_NAT_CLIENT_ADDR}:35001");
    for nat_type in [EGRESS_NAT_TYPE_SYMMETRIC, EGRESS_NAT_TYPE_FULL_CONE] {
        let tc = Engine::tc();
        tc.run(&[egress_nat(&t, 1, &t.child_host_if, "udp", nat_type)]);
        let mut ports = BTreeSet::new();
        for port in [EGRESS_NAT_PROBE_PORT, EGRESS_NAT_PROBE_PORT + 1, EGRESS_NAT_PROBE_PORT + 2] {
            let target = format!("{EGRESS_NAT_BACKEND_ADDR}:{port}");
            let backend = start_egress_nat_backend_helper_in_namespace(&t.backend_ns, "udp", &target, ObservedFormat::HostPort, 0);
            in_named_netns(&t.client_ns, || run_egress_nat_client_helper("udp", &target, Some(&local), 0)).unwrap_or_else(|err| panic!("{nat_type}: {target}: {err}"));
            let observed: SocketAddr = backend.wait().parse().expect("the peer the backend saw");
            assert_eq!(observed.ip().to_string(), EGRESS_NAT_UPLINK_ADDR, "{nat_type}");
            ports.insert(observed.port());
        }
        assert_eq!(ports.len() == 1, nat_type == EGRESS_NAT_TYPE_FULL_CONE, "{nat_type}: external ports {ports:?}");
    }
}

/// The egress NAT on each engine, with the topology it needs: the XDP engine
/// takes no bridge ports.
fn egress_nat_engines(proto: &str, nat_type: &str, check: impl Fn(&EgressNATIntegrationTopology, &Engine)) {
    {
        let t = setup_egress_nat_integration_topology();
        seed_egress_nat_integration_neighbor(&t);
        let tc = Engine::tc();
        tc.run(&[egress_nat(&t, 1, &t.child_host_if, proto, nat_type)]);
        check(&t, &tc);
    }
    let t = setup_egress_nat_integration_direct_topology();
    seed_egress_nat_integration_neighbor(&t);
    let Some(xdp) = Engine::xdp() else { return };
    xdp.run(&[egress_nat(&t, 1, &t.bridge_if, proto, nat_type)]);
    check(&t, &xdp);
}

/// A connection of the client from `port`, and the server's end of it.
struct Connection {
    client: TcpStream,
    server: TcpStream,
    /// The client as the server sees it.
    seen: SocketAddr,
}

impl Connection {
    fn open(t: &EgressNATIntegrationTopology, port: u16, server_port: u16) -> Connection {
        let server = socket_addr(EGRESS_NAT_BACKEND_ADDR, server_port).into();
        let connection = Connection::between((&t.client_ns, socket_addr(EGRESS_NAT_CLIENT_ADDR, port).into()), server, (&t.backend_ns, server));
        assert_eq!(connection.seen.ip().to_string(), EGRESS_NAT_UPLINK_ADDR, "the client as the server sees it");
        connection
    }

    /// The client, a namespace and an address there, connects to `target`,
    /// which leads to the address of the server in its namespace.
    fn between(client: (&str, SocketAddr), target: SocketAddr, server: (&str, SocketAddr)) -> Connection {
        Connection::try_between(client, target, server).unwrap_or_else(|err| panic!("connect {} to {target}: {err}", client.1))
    }

    /// The same, with the error of a client that does not get through.
    fn try_between(client: (&str, SocketAddr), target: SocketAddr, server: (&str, SocketAddr)) -> std::io::Result<Connection> {
        let listener = in_named_netns(server.0, || TcpListener::bind(server.1).expect("listen on the backend"));
        let client = in_named_netns(client.0, || {
            let socket = Socket::new(Domain::for_address(target), Type::STREAM, None).expect("client socket");
            socket.set_reuse_address(true).unwrap();
            socket.bind(&SockAddr::from(client.1)).expect("bind the client");
            // Time for three SYNs.
            socket.connect_timeout(&SockAddr::from(target), Duration::from_secs(5)).map(|()| TcpStream::from(socket))
        })?;
        let (server, seen) = listener.accept().expect("accept");
        for end in [&client, &server] {
            end.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            end.set_nodelay(true).unwrap();
        }
        let mut connection = Connection { client, server, seen };
        connection.exchange("a new connection");
        Ok(connection)
    }

    /// The server speaks first: its packets need the mapping to exist.
    fn exchange(&mut self, context: &str) {
        let mut pass = |from: &str, message: &[u8]| {
            let (sender, receiver) = if from == "server" { (&mut self.server, &mut self.client) } else { (&mut self.client, &mut self.server) };
            sender.write_all(message).unwrap_or_else(|err| panic!("{context}: the {from} writes: {err}"));
            let mut got = vec![0u8; message.len()];
            receiver.read_exact(&mut got).unwrap_or_else(|err| panic!("{context}: reading what the {from} wrote: {err}"));
            assert_eq!(got, message, "{context}");
        };
        pass("server", b"from the server");
        pass("client", b"from the client");
        pass("server", b"and once more");
    }

    /// Both ends say FIN, and the last of them is acknowledged.
    fn close(mut self) {
        self.client.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(self.server.read(&mut [0u8; 8]).expect("the client's FIN"), 0);
        self.server.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(self.client.read(&mut [0u8; 8]).expect("the server's FIN"), 0);
        std::thread::sleep(Duration::from_millis(100));
    }

    /// The server has nothing more to say, the client still has.
    fn half_close(&mut self, context: &str) {
        self.server.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(self.client.read(&mut [0u8; 8]).unwrap_or_else(|err| panic!("{context}: the server's FIN: {err}")), 0, "{context}");
        for round in 0..3 {
            std::thread::sleep(Duration::from_millis(50));
            self.client_says(&format!("{context}: round {round} after the server's FIN"));
        }
    }

    fn client_says(&mut self, context: &str) {
        self.client.write_all(b"more").unwrap_or_else(|err| panic!("{context}: write: {err}"));
        self.server.read_exact(&mut [0u8; 4]).unwrap_or_else(|err| panic!("{context}: read: {err}"));
    }

    /// The client's FIN, and the server's reset in answer to it. The client's
    /// port is free again at once.
    fn close_and_reset(mut self) {
        self.client.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(self.server.read(&mut [0u8; 8]).expect("the client's FIN"), 0);
        self.reset("server");
    }

    /// Ends the connection with a reset of `end`.
    fn reset(self, end: &str) {
        let (sender, mut receiver) = if end == "server" { (self.server, self.client) } else { (self.client, self.server) };
        socket2::SockRef::from(&sender).set_linger(Some(Duration::ZERO)).unwrap();
        drop(sender);
        let err = receiver.read(&mut [0u8; 8]).expect_err("a reset connection");
        assert_eq!(err.kind(), ErrorKind::ConnectionReset, "the {end}'s reset at the other end");
    }
}

// Anybody on the Internet can send a reset with a server's address. The
// client's TCP takes one only if its sequence number fits; the translation,
// which looks at none, must not end the connection for a wrong one.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_connection_survives_a_forged_reset() {
    for nat_type in [EGRESS_NAT_TYPE_SYMMETRIC, EGRESS_NAT_TYPE_FULL_CONE] {
        egress_nat_engines("tcp", nat_type, |t, engine| {
            let context = format!("{nat_type} on {}", engine.name);
            let mut connection = Connection::open(t, 25010, 24210);
            for round in 0..3 {
                let forged = tcp_segment(socket_addr(EGRESS_NAT_BACKEND_ADDR, 24210).into(), connection.seen, RST, 0x1234_5678 + round);
                send_raw(&t.backend_ns, connection.seen.ip(), &[forged.clone(), forged]);
                std::thread::sleep(Duration::from_millis(50));
                connection.exchange(&format!("{context}: after a forged reset"));
            }
            connection.reset("server");
            Connection::open(t, 25011, 24210).reset("client");
        });
    }
}

/// A port forward, and how a connection through it is made.
struct Forwarded<'a> {
    t: &'a DataplanePerfTopology,
    engine: &'a Engine,
    context: String,
    client: IpAddr,
    front: SocketAddr,
    backend: SocketAddr,
}

impl<'a> Forwarded<'a> {
    /// `rule`, which the engine runs, to its own address.
    fn new(t: &'a DataplanePerfTopology, engine: &'a Engine, kind: &str, rule: &Rule) -> Forwarded<'a> {
        let end = |ip: &str, port: i64| SocketAddr::new(ip.parse().unwrap(), port as u16);
        let (front, backend) = (end(&rule.in_ip, rule.in_port), end(&rule.out_ip, rule.out_port));
        let client = if front.is_ipv6() { TC_IPV6_INTEGRATION_CLIENT_ADDR } else { DATAPLANE_PERF_CLIENT_ADDR };
        Forwarded { t, engine, context: format!("{kind} on {}", engine.name), client: client.parse().unwrap(), front, backend }
    }

    fn client(&self, port: u16) -> SocketAddr {
        SocketAddr::new(self.client, port)
    }

    fn open(&self, port: u16) -> Connection {
        Connection::between((&self.t.client_ns, self.client(port)), self.front, (&self.t.backend_ns, self.backend))
    }

    /// The same, and once more after a reset, which a takeover ended with once
    /// on a busy machine. The cause is not known: it never came back in 85000
    /// takeovers. Both ends send again after a second here, at the same
    /// moment, which two machines hardly do.
    fn open_at_last(&self, port: u16) -> Connection {
        match Connection::try_between((&self.t.client_ns, self.client(port)), self.front, (&self.t.backend_ns, self.backend)) {
            Ok(connection) => connection,
            Err(err) if err.kind() == ErrorKind::ConnectionReset => {
                eprintln!("{}: port {port}: {err}, once more", self.context);
                self.open(port)
            }
            Err(err) => panic!("{}: port {port}: {err}", self.context),
        }
    }

    /// Two resets that no TCP takes: from the client's address, or from the
    /// backend's to the client as the backend sees it.
    fn forge_resets(&self, from: &str, port: u16, seen: SocketAddr, seq: u32) {
        let (netns, src, dst) = if from == "client" { (&self.t.client_ns, self.client(port), self.front) } else { (&self.t.backend_ns, self.backend, seen) };
        let forged = tcp_segment(src, dst, RST, seq);
        send_raw(netns, dst.ip(), &[forged.clone(), forged]);
    }
}

/// A port forward of each kind.
fn port_forward_rules(t: &DataplanePerfTopology) -> [(&'static str, Rule); 3] {
    [("full NAT", full_nat(t, 1, "tcp", FRONT_PORT)), ("transparent", transparent(t, 2, "tcp", FRONT_PORT + 1)), ("IPv6", ipv6_forward(t, 3, "tcp"))]
}

/// Every kind of port forward on each engine.
fn port_forwards(check: impl Fn(&Forwarded)) {
    let t = forward_topology();
    seed_tc_ipv6_integration_neighbors(&t);
    let rules = port_forward_rules(&t);
    for engine in [Some(Engine::tc()), Engine::xdp()].into_iter().flatten() {
        engine.run(&rules.each_ref().map(|(_, rule)| rule.clone()));
        for (kind, rule) in &rules {
            check(&Forwarded::new(&t, &engine, kind, rule));
        }
    }
}

// The same for a port forward, whose client is anybody on the Internet, and
// whose backend may be there too.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_port_forward_connection_survives_a_forged_reset() {
    port_forwards(|forward| {
        let mut connection = forward.open(25030);
        for round in 0..3 {
            for from in ["client", "backend"] {
                forward.forge_resets(from, 25030, connection.seen, 0x1234_5678 + round);
                std::thread::sleep(Duration::from_millis(50));
                connection.exchange(&format!("{}: after a forged reset of the {from}", forward.context));
            }
        }
        connection.reset("server");
        forward.open(25031).reset("client");
        // The flows of both are still there, for the next connection of the port.
        forward.open(25030).close();
        forward.open(25031).close();
    });
}

// What the client sent before it learnt of the server's reset still passes. It
// must not keep the flow of a connection that has ended: its server is silent.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_port_forward_flow_ends_with_the_reset_of_a_silent_server() {
    port_forwards(|forward| {
        // Every entry of the flow is half-open, or none is.
        let assert_half_open = |want: bool, when: &str| {
            let flags = forward.engine.flow_flags(25050);
            let as_wanted = |flags: &u16| (flags & KERNEL_FLOW_FLAG_HALF_OPEN != 0) == want;
            assert!(!flags.is_empty() && flags.iter().all(as_wanted), "{}: {when}: flags {flags:x?}, want half-open {want}", forward.context);
        };
        let mut connection = forward.open(25050);
        assert_half_open(false, "a connection in use");
        forward.forge_resets("backend", 25050, connection.seen, 0x1234_5678);
        std::thread::sleep(Duration::from_millis(50));
        assert_half_open(true, "after a forged reset");
        connection.exchange(&format!("{}: after a forged reset", forward.context));
        assert_half_open(false, "the server went on after it");

        connection.reset("server");
        // The backend sends nothing more, not even a reset.
        let family = if forward.front.is_ipv4() { "-4" } else { "-6" };
        let silence = |action: &str| must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &forward.t.backend_ns, "ip", family, "rule", action, "pref", "1", "blackhole"]);
        silence("add");
        let late = tcp_segment(forward.client(25050), forward.front, ACK, 0x1234_5678);
        send_raw(&forward.t.client_ns, forward.front.ip(), &[late.clone(), late]);
        std::thread::sleep(Duration::from_millis(50));
        silence("del");
        assert_half_open(true, "after a late packet of the client's");
        forward.open(25050).close();
    });
}

// A backend that still holds an old connection from the same port answers a
// SYN with an ACK for that one, and the client resets it. That is no answer to
// the client: the flow must not stay and tie the next SYN to the same NAT port.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_port_forward_flow_ends_where_the_backend_holds_an_old_connection() {
    let t = forward_topology();
    seed_tc_ipv6_integration_neighbors(&t);
    for (kind, rule) in port_forward_rules(&t).iter().filter(|(kind, _)| *kind != "transparent") {
        for start in [|| Some(Engine::tc()), Engine::xdp] {
            let run = || start().inspect(|engine| engine.run(std::slice::from_ref(rule)));
            let Some(engine) = run() else { continue };
            // A client port of the NAT pool stays what it is.
            let Connection { client, mut server, .. } = Forwarded::new(&t, &engine, kind, rule).open(25070);
            // The client acknowledges the last data late. A server that misses
            // that sends the data again, and this host would reset it.
            std::thread::sleep(Duration::from_millis(100));
            // While the engine is down nobody tells the backend of the client's end.
            drop(engine);
            socket2::SockRef::from(&client).set_linger(Some(Duration::ZERO)).unwrap();
            drop(client);
            std::thread::sleep(Duration::from_millis(50));

            let engine = run().expect("the engine again");
            let forward = Forwarded::new(&t, &engine, kind, rule);
            server.set_nonblocking(true).unwrap();
            let before = server.peek(&mut [0u8; 8]).map_err(|err| err.kind());
            assert_eq!(before, Err(ErrorKind::WouldBlock), "{}: the backend still has the old connection", forward.context);
            server.set_nonblocking(false).unwrap();
            send_raw(&t.client_ns, forward.front.ip(), &[tcp_segment(forward.client(25070), forward.front, SYN, 0x1234_5678)]);
            // The client's reset for the ACK ends the old connection.
            let err = server.read(&mut [0u8; 8]).expect_err("the old connection");
            assert_eq!(err.kind(), ErrorKind::ConnectionReset, "{}: the end of the old connection", forward.context);
            assert_eq!(engine.flow_flags(25070), [0u16; 0], "{}: flows after the reset", forward.context);
            forward.open(25070).close();
        }
    }
}

/// The addresses and ports that lead a client to one backend: a transparent
/// rule for every address of the host, and a second one on another port. The
/// backend sees the same client on each.
fn transparent_fronts(t: &DataplanePerfTopology) -> ([Rule; 2], [SocketAddr; 3]) {
    const SECOND_FRONT_ADDR: &str = "198.18.0.3";
    must_run_dataplane_perf_cmd(&["ip", "addr", "add", &format!("{SECOND_FRONT_ADDR}/24"), "dev", &t.client_host_if]);
    let rule = Rule { in_ip: "0.0.0.0".into(), ..transparent(t, 1, "tcp", FRONT_PORT) };
    let second = Rule { id: 2, in_port: FRONT_PORT + 1, ..rule.clone() };
    let fronts = [(DATAPLANE_PERF_FRONT_ADDR, FRONT_PORT), (SECOND_FRONT_ADDR, FRONT_PORT), (DATAPLANE_PERF_FRONT_ADDR, FRONT_PORT + 1)];
    ([rule, second], fronts.map(|(ip, port)| SocketAddr::from(socket_addr(ip, port as u16))))
}

// The replies of a connection come from the address and port it was made to,
// and packets to the others do not end it.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_transparent_forward_answers_from_the_address_of_the_connection() {
    let t = forward_topology();
    let (rules, fronts) = transparent_fronts(&t);
    for engine in [Some(Engine::tc()), Engine::xdp()].into_iter().flatten() {
        engine.run(&rules);
        for front in [fronts[0], fronts[1], fronts[2], fronts[0]] {
            let forward = Forwarded { front, ..Forwarded::new(&t, &engine, &front.to_string(), &rules[0]) };
            // All of them reach the same interface, so one address leads the way.
            let forge = |port: u16, packets: &[(SocketAddr, u8)]| {
                let segments: Vec<_> = packets.iter().map(|(to, flags)| tcp_segment(forward.client(port), *to, *flags, 0x1234_5678)).collect();
                send_raw(&t.client_ns, front.ip(), &segments);
                std::thread::sleep(Duration::from_millis(20));
            };
            let others = || fronts.into_iter().filter(|other| *other != front);
            let mut connection = forward.open(25060);
            for other in others() {
                for (kind, flags) in [("reset", RST), ("ACK", ACK), ("SYN", SYN)] {
                    forge(25060, &[(other, flags)]);
                    connection.exchange(&format!("{}: after a forged {kind} to {other}", forward.context));
                }
                forge(25060, &[(front, RST), (other, SYN)]);
                connection.exchange(&format!("{}: after a forged reset and a SYN to {other}", forward.context));
            }
            let mut half_closed = forward.open(25062);
            half_closed.half_close(&forward.context);
            for other in others() {
                forge(25062, &[(other, SYN)]);
                half_closed.client_says(&format!("{}: half-closed, after a SYN to {other}", forward.context));
            }
            // The reset leaves the flow for the next connection of the port.
            connection.reset("server");
            assert_eq!(engine.flow_flags(25060).len(), 1, "{}", forward.context);
        }
    }
}

// A client that is gone without a word leaves its connection's flow in use. A
// new connection from its port to another address still gets through, though
// whatever still comes from the first address is lost on the way to it.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_transparent_forward_gives_way_to_a_new_connection() {
    let t = forward_topology();
    let (rules, fronts) = transparent_fronts(&t);
    let ip = |netns: &str, args: &str| must_run_dataplane_perf_cmd(&["ip", "-n", netns].into_iter().chain(args.split(' ')).collect::<Vec<_>>());
    // Closes the socket, and the other end does not hear of it.
    let forget = |stream: TcpStream, netns: &str| {
        ip(netns, "rule add pref 1 blackhole");
        socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO)).unwrap();
        drop(stream);
        ip(netns, "rule del pref 1 blackhole");
    };
    for engine in [Some(Engine::tc()), Engine::xdp()].into_iter().flatten() {
        engine.run(&rules);
        for (port, server_forgets) in [(25064, false), (25065, true)] {
            for (old, new) in [(fronts[0], fronts[1]), (fronts[1], fronts[2])] {
                let [old, new] = [old, new].map(|front| Forwarded { front, ..Forwarded::new(&t, &engine, &front.to_string(), &rules[0]) });
                let Connection { client, server, .. } = old.open(port);
                forget(client, &t.client_ns);
                let mut server = Some(server);
                if server_forgets {
                    forget(server.take().unwrap(), &t.backend_ns);
                }
                ip(&t.client_ns, &format!("route add blackhole {}/32", old.front.ip()));
                new.open_at_last(port).close();
                ip(&t.client_ns, &format!("route del blackhole {}/32", old.front.ip()));
            }
        }
    }
}

// A connection that ends with a FIN and a reset leaves its flow for a while.
// The next one from the same port must not inherit the end of the last.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_connection_from_a_port_just_closed_is_a_new_one() {
    port_forwards(|forward| {
        forward.open(25040).close_and_reset();
        forward.open(25040).half_close(&forward.context);
    });
    for nat_type in [EGRESS_NAT_TYPE_SYMMETRIC, EGRESS_NAT_TYPE_FULL_CONE] {
        egress_nat_engines("tcp", nat_type, |t, engine| {
            Connection::open(t, 25040, 24240).close_and_reset();
            Connection::open(t, 25040, 24240).half_close(&format!("{nat_type} on {}", engine.name));
        });
    }
}

// A refused connection leaves nothing behind: the backend has not answered it.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_refused_connection_leaves_no_flow() {
    let t = forward_topology();
    seed_tc_ipv6_integration_neighbors(&t);
    let rules = [full_nat(&t, 1, "tcp", FRONT_PORT), transparent(&t, 2, "tcp", FRONT_PORT + 1), ipv6_forward(&t, 3, "tcp")];
    for engine in [Some(Engine::tc()), Engine::xdp()].into_iter().flatten() {
        engine.run(&rules);
        for rule in &rules {
            let front = SocketAddr::new(rule.in_ip.parse().unwrap(), rule.in_port as u16);
            let refused = in_named_netns(&t.client_ns, || TcpStream::connect_timeout(&front, Duration::from_secs(3)).map(drop));
            assert_eq!(refused.map_err(|err| err.kind()), Err(ErrorKind::ConnectionRefused), "{}: {front}", engine.name);
            assert_eq!(engine.connections(rule), 1, "{}: {front}", engine.name);
        }
        assert_eq!(engine.view().flows_map_entries, 0, "{}: flows after refused connections", engine.name);
    }
}

// All connections of one client port share a full-cone mapping. The end of
// one of them, however it ends, leaves the others alone.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_full_cone_connections_do_not_end_with_a_neighbour() {
    egress_nat_engines("tcp", EGRESS_NAT_TYPE_FULL_CONE, |t, engine| {
        let mut stays = Connection::open(t, 25020, 24220);
        for (ending, port) in [("both ends close", 24221), ("the client resets", 24222), ("the server resets", 24223)] {
            let context = format!("{}: {ending}", engine.name);
            let other = Connection::open(t, 25020, port);
            assert_eq!(other.seen, stays.seen, "{context}: one mapping for both");
            match ending {
                "both ends close" => other.close(),
                "the client resets" => other.reset("client"),
                _ => other.reset("server"),
            }
            stays.exchange(&context);
        }
    });
}

// The client also listens on the port of its mapping. A connection that comes
// in after the last one has closed is a new one, also when the client sends no
// data in it.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_full_cone_connection_from_outside_is_a_new_one() {
    const CLOSING: u16 = KERNEL_FLOW_FLAG_FRONT_CLOSING | KERNEL_FLOW_FLAG_REPLY_CLOSING;
    egress_nat_engines("tcp", EGRESS_NAT_TYPE_FULL_CONE, |t, engine| {
        let connection = Connection::open(t, 25080, 24250);
        let mapped = connection.seen;
        connection.close();
        let flags = engine.flow_flags(25080);
        assert!(!flags.is_empty() && flags.iter().all(|flags| flags & CLOSING == CLOSING), "{}: flags after the close: {flags:x?}", engine.name);

        let inside = SocketAddr::from(socket_addr(EGRESS_NAT_CLIENT_ADDR, 25080));
        let listener = in_named_netns(&t.client_ns, || TcpListener::bind(inside).expect("listen on the client's port"));
        let mut outside = in_named_netns(&t.backend_ns, || TcpStream::connect_timeout(&mapped, Duration::from_secs(3)).expect("connect to the mapping"));
        let (mut accepted, _) = listener.accept().expect("accept");
        accepted.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        for _ in 0..3 {
            outside.write_all(b"data").unwrap();
            accepted.read_exact(&mut [0u8; 4]).expect("data from outside");
        }
        std::thread::sleep(Duration::from_millis(50));
        let flags = engine.flow_flags(25080);
        let ends = CLOSING | KERNEL_FLOW_FLAG_HALF_OPEN;
        assert!(!flags.is_empty() && flags.iter().all(|flags| flags & ends == 0), "{}: flags of the connection from outside: {flags:x?}", engine.name);
    });
}

// A VLAN's frames pass the parent interface first, where their tag is out of
// sight, before the kernel hands them to the VLAN's interface. A rule of the
// parent must not take them; a priority tag (VLAN 0) makes no VLAN.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_leaves_the_frames_of_a_vlan_alone() {
    egress_nat_engines("udp", EGRESS_NAT_TYPE_SYMMETRIC, |t, engine| {
        let backend = in_named_netns(&t.backend_ns, || UdpSocket::bind(socket_addr(EGRESS_NAT_BACKEND_ADDR, 24230)).expect("backend"));
        backend.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let router = veer_sys::netlink::link_by_name(&t.bridge_if).expect("the router's interface").attrs().hardware_addr.clone().expect("its MAC");
        let send = |tag: u16, port: u16, message: &[u8]| {
            let mut udp = Vec::new();
            udp.extend(port.to_be_bytes());
            udp.extend(24230u16.to_be_bytes());
            udp.extend((8 + message.len() as u16).to_be_bytes());
            udp.extend([0, 0]);
            udp.extend(message);
            let packet = ipv4_packet(socket_addr(EGRESS_NAT_CLIENT_ADDR, port), socket_addr(EGRESS_NAT_BACKEND_ADDR, 24230), nix::libc::IPPROTO_UDP as u8, port, &udp);
            let request = PluginControlL2SendRequest {
                interface: t.client_ns_if.clone(),
                ether_type: 0x8100,
                dst_mac: router.as_slice().try_into().expect("an Ethernet address"),
                payload: [&tag.to_be_bytes()[..], &0x0800u16.to_be_bytes(), &packet].concat(),
                ..Default::default()
            };
            in_named_netns(&t.client_ns, || LinuxPluginControlL2Transport.send(&request)).unwrap_or_else(|err| panic!("send a frame with tag {tag:#x}: {err:#}"));
        };
        let flows = engine.view().flows_map_entries;
        send(20, 25030, b"VLAN 20");
        send(7 << 13, 25031, b"priority 7");
        let mut buf = [0u8; 64];
        let (n, from) = backend.recv_from(&mut buf).unwrap_or_else(|err| panic!("{}: a frame with a priority tag: {err}", engine.name));
        assert_eq!((&buf[..n], from.ip().to_string().as_str()), (&b"priority 7"[..], EGRESS_NAT_UPLINK_ADDR), "{}", engine.name);
        assert!(backend.recv_from(&mut buf).is_err(), "{}: a frame of VLAN 20 went out by the parent's rule", engine.name);
        assert_eq!(engine.view().flows_map_entries, flows + 2, "{}: the flow of the untagged packet only", engine.name);
    });
}

const UPLINK_MTU: usize = 1400;

/// The backend of the MTU test: notes the datagrams it gets (sender, size)
/// and answers "BIG" with 3000 bytes; answers a finished TCP upload with
/// the number of its bytes.
struct MtuBackend {
    datagrams: Arc<Mutex<Vec<(String, usize)>>>,
    udp: SocketAddr,
    tcp: SocketAddr,
    stop: Arc<AtomicBool>,
}

impl MtuBackend {
    fn start(t: &EgressNATIntegrationTopology) -> MtuBackend {
        let (udp, tcp) = in_named_netns(&t.backend_ns, || {
            let udp = UdpSocket::bind((EGRESS_NAT_BACKEND_ADDR, 24101)).expect("backend UDP socket");
            udp.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
            (udp, TcpListener::bind((EGRESS_NAT_BACKEND_ADDR, 24102)).expect("backend TCP socket"))
        });
        let backend = MtuBackend { datagrams: Arc::default(), udp: udp.local_addr().unwrap(), tcp: tcp.local_addr().unwrap(), stop: Arc::default() };
        let (datagrams, stop) = (backend.datagrams.clone(), backend.stop.clone());
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !stop.load(Ordering::SeqCst) {
                let Ok((n, from)) = udp.recv_from(&mut buf) else { continue };
                datagrams.lock().unwrap().push((from.ip().to_string(), n));
                if &buf[..n] == b"BIG" {
                    let _ = udp.send_to(&[b'R'; 3000], from);
                }
            }
        });
        std::thread::spawn(move || {
            let Ok((mut conn, _)) = tcp.accept() else { return };
            conn.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            let received = std::io::copy(&mut conn, &mut std::io::sink()).unwrap_or(0);
            let _ = conn.write_all(received.to_string().as_bytes());
        });
        backend
    }

    fn got(&self, size: usize) -> Option<String> {
        self.datagrams.lock().unwrap().iter().find(|datagram| datagram.1 == size).map(|datagram| datagram.0.clone())
    }

    fn client(&self, t: &EgressNATIntegrationTopology) -> UdpSocket {
        in_named_netns(&t.client_ns, || {
            let socket = UdpSocket::bind("0.0.0.0:0").expect("client UDP socket");
            socket.connect(self.udp).expect("connect the UDP socket");
            socket.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            socket
        })
    }
}

impl Drop for MtuBackend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

// An uplink with a smaller MTU than the LAN (PPPoE, a tunnel) is the common
// router setup. A packet too big for it must make the client learn the path
// MTU, as the stack's "fragmentation needed" does, instead of vanishing on
// the uplink; and datagrams fragmented on either side must be translated
// whole, not only their first fragment.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_clients_learn_the_uplink_mtu() {
    let t = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&t);
    let mtu = UPLINK_MTU.to_string();
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.uplink_host_if, "mtu", &mtu]);
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.backend_ns, "ip", "link", "set", &t.backend_ns_if, "mtu", &mtu]);
    // A server on a 1500-byte link offers MSS 1460, whatever the uplink takes.
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.backend_ns, "ip", "route", "replace", "198.19.0.0/24", "dev", &t.backend_ns_if, "advmss", "1460"]);
    let tc = Engine::tc();
    let child = t.child_host_if.clone();
    tc.run(&[egress_nat(&t, 1, &child, "tcp", EGRESS_NAT_TYPE_SYMMETRIC), egress_nat(&t, 2, &child, "udp", EGRESS_NAT_TYPE_SYMMETRIC)]);
    let backend = MtuBackend::start(&t);

    // A TCP upload.
    const UPLOAD: usize = 4 << 20;
    let mut conn = in_named_netns(&t.client_ns, || TcpStream::connect_timeout(&backend.tcp, Duration::from_secs(5)).expect("connect"));
    conn.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    conn.write_all(&vec![b'T'; UPLOAD]).unwrap_or_else(|err| panic!("the upload stalled: {err}"));
    conn.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    conn.read_to_string(&mut reply).unwrap_or_else(|err| panic!("the upload's answer: {err}"));
    assert_eq!(reply, UPLOAD.to_string(), "bytes the backend counted");

    // A datagram that fits the LAN, not the uplink, sent without leave to
    // fragment it: what a UDP socket does until it knows a smaller path MTU.
    // The upload has taught the client's stack this one's.
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.client_ns, "ip", "route", "flush", "cache"]);
    let socket = backend.client(&t);
    let path_mtu = || nix::sys::socket::getsockopt(&socket, nix::sys::socket::sockopt::IpMtu).expect("IP_MTU") as usize;
    assert_eq!(path_mtu(), 1500, "the client knows no smaller path MTU yet");
    let payload = [b'D'; 1500 - 28];
    let deadline = Instant::now() + Duration::from_secs(5);
    while path_mtu() != UPLINK_MTU {
        assert!(Instant::now() < deadline, "the client never learned the uplink's MTU: {}", path_mtu());
        // An ICMP error of the last one, if it came in as one.
        let _ = socket.send(&payload);
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(backend.got(payload.len()), None, "the uplink carried a datagram larger than its MTU");

    // From here on the client fragments to fit the uplink.
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.client_ns, "ip", "route", "replace", "default", "via", EGRESS_NAT_BRIDGE_ADDR, "dev", &t.client_ns_if, "mtu", &mtu]);
    backend.client(&t).send(&[b'F'; 3000]).expect("send a fragmented datagram");
    let deadline = Instant::now() + Duration::from_secs(3);
    let from = loop {
        if let Some(from) = backend.got(3000) {
            break from;
        }
        assert!(Instant::now() < deadline, "the fragmented datagram never arrived whole");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(from, EGRESS_NAT_UPLINK_ADDR, "the fragmented datagram's source");

    let socket = backend.client(&t);
    let mut buf = [0u8; 4096];
    let received = (0..3).find_map(|_| {
        socket.send(b"BIG").expect("ask for a large answer");
        match socket.recv(&mut buf) {
            Ok(n) => Some(n),
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => None,
            Err(err) => panic!("the large answer: {err}"),
        }
    });
    assert_eq!(received, Some(3000), "the fragmented answer");

    let view = tc.view();
    assert!(view.diag_pmtu_to_stack > 0 && view.diag_fragment_forwarded > 0, "both are counted: {view:?}");
}
