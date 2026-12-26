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
use std::net::{SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::core_dataplane_test_support::*;
use crate::dataplane::{new_rule_dataplane_planner, RULE_ENGINE_KERNEL};
use crate::dataplane_perf_test_support::*;
use crate::egress_nat::{build_egress_nat_synthetic_rule, EGRESS_NAT_TYPE_FULL_CONE, EGRESS_NAT_TYPE_SYMMETRIC};
use crate::kernel_runtime::{KernelRuleRuntime, KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};
use crate::kernel_runtime_linux::{
    kernel_release, lookup_kernel_collection_pieces, new_tc_kernel_rule_runtime, TcFlowKeyV4, TcFlowValueV4, KERNEL_FLOW_FLAG_FRONT_ENTRY, KERNEL_FLOW_FLAG_FULL_NAT,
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
}

impl Engine {
    fn tc() -> Engine {
        Engine { name: KERNEL_ENGINE_TC, rt: Arc::new(new_tc_kernel_rule_runtime(Some(&Config::default()))) }
    }

    /// None (and the reason) where the kernel cannot redirect translated
    /// packets between veth links, which every topology here is made of.
    fn xdp() -> Option<Engine> {
        let reason = xdp_veth_nat_redirect_guard_reason_for_release(&kernel_release());
        if !reason.is_empty() {
            eprintln!("skipped: {reason}");
            return None;
        }
        Some(Engine { name: KERNEL_ENGINE_XDP, rt: Arc::new(new_xdp_kernel_rule_runtime(Some(&Config::default()))) })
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

/// An empty TCP segment with only `flags` set.
fn tcp_segment(src: SocketAddrV4, dst: SocketAddrV4, flags: u8, seq: u32) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20);
    tcp.extend(src.port().to_be_bytes());
    tcp.extend(dst.port().to_be_bytes());
    tcp.extend(seq.to_be_bytes());
    tcp.extend([0, 0, 0, 0, 5 << 4, flags]);
    tcp.extend(64240u16.to_be_bytes());
    tcp.extend([0; 4]);
    let mut pseudo = [src.ip().octets(), dst.ip().octets()].concat();
    pseudo.extend([0, nix::libc::IPPROTO_TCP as u8, 0, tcp.len() as u8]);
    pseudo.extend(&tcp);
    let sum = checksum(&pseudo);
    tcp[16..18].copy_from_slice(&sum);
    ipv4_packet(src, dst, nix::libc::IPPROTO_TCP as u8, seq as u16, &tcp)
}

/// Sends packets that bring their own IP header.
fn send_ipv4(netns: &str, packets: &[Vec<u8>]) {
    in_named_netns(netns, || {
        let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(nix::libc::IPPROTO_RAW))).expect("raw socket");
        for packet in packets {
            let dst: [u8; 4] = packet[16..20].try_into().unwrap();
            socket.send_to(packet, &SockAddr::from(SocketAddrV4::new(dst.into(), 0))).expect("send a packet");
        }
    });
}

fn socket_addr(ip: &str, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(ip.parse().unwrap(), port)
}

/// `count` TCP segments with only `flags` set, each from another port.
fn send_segments(client_ns: &str, port: i64, flags: u8, count: u16) {
    let front = socket_addr(DATAPLANE_PERF_FRONT_ADDR, port as u16);
    let segments: Vec<_> = (0..count).map(|n| tcp_segment(socket_addr(DATAPLANE_PERF_CLIENT_ADDR, 10000 + n), front, flags, u32::from(n) + 1)).collect();
    send_ipv4(client_ns, &segments);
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
    seen: SocketAddrV4,
}

impl Connection {
    fn open(t: &EgressNATIntegrationTopology, port: u16, server_port: u16) -> Connection {
        let server = socket_addr(EGRESS_NAT_BACKEND_ADDR, server_port);
        let listener = in_named_netns(&t.backend_ns, || TcpListener::bind(server).expect("listen on the backend"));
        let client = in_named_netns(&t.client_ns, || {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, None).expect("client socket");
            socket.set_reuse_address(true).unwrap();
            socket.bind(&SockAddr::from(socket_addr(EGRESS_NAT_CLIENT_ADDR, port))).expect("bind the client");
            socket.connect_timeout(&SockAddr::from(server), Duration::from_secs(3)).unwrap_or_else(|err| panic!("connect {port} to {server}: {err}"));
            TcpStream::from(socket)
        });
        let (server, seen) = listener.accept().expect("accept");
        for end in [&client, &server] {
            end.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            end.set_nodelay(true).unwrap();
        }
        let SocketAddr::V4(seen) = seen else { panic!("{seen}") };
        assert_eq!(seen.ip().to_string(), EGRESS_NAT_UPLINK_ADDR, "the client as the server sees it");
        let mut connection = Connection { client, server, seen };
        connection.exchange("a new connection");
        connection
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
                let forged = tcp_segment(socket_addr(EGRESS_NAT_BACKEND_ADDR, 24210), connection.seen, RST, 0x1234_5678 + round);
                send_ipv4(&t.backend_ns, &[forged.clone(), forged]);
                std::thread::sleep(Duration::from_millis(50));
                connection.exchange(&format!("{context}: after a forged reset"));
            }
            connection.reset("server");
            Connection::open(t, 25011, 24210).reset("client");
        });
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
