//! Root tests of the terminal table over the egress NAT topology of the
//! core tests: a TC runtime of the test process with `device_table` on or
//! off, and a [`DeviceTable`] programming its maps. They cover a flow that
//! exists before its device is registered taking the device's index within
//! about a second, counters of both directions, blocking, a rate limit's
//! drops, every packet of an existing flow counted once across fast-path
//! windows for both NAT types, the off setting's one-entry maps, a policy
//! that is in the maps before the programs attach, the devices' IPv6
//! (crate::kernel_device_v6_linux), and the handshake times
//! (crate::tcp_latency) of a device's connections over a line with a known
//! delay.
//!
//! `#[ignore]`d: run them on the test box inside the wrapper of
//! docs/riir/CONVENTIONS.md section 6, one at a time (`--test-threads=1`).

use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use veer_ebpf::hotrestart::names;

use veer_ebpf::netlink as tcnl;

use super::{terminal_maps_identity, CollectionTerminalMaps, NetlinkDeviceNetwork};
use crate::core_dataplane_test_support::*;
use crate::dataplane_perf_test_support::*;
use crate::device_table::{format_mac, parse_mac, unix_now, DeviceCounters, DevicePolicy, DeviceTable, NoDeviceNetwork, TerminalMaps};
use crate::kernel_device_v6_linux::{is_device_v6_filter, DeviceV6};
use crate::kernel_tc_bridge_ports_linux::bridge_egress_use;
use crate::egress_nat::{build_egress_nat_synthetic_rule, EGRESS_NAT_TYPE_FULL_CONE, EGRESS_NAT_TYPE_SYMMETRIC};
use crate::kernel_runtime::{KernelRuleRuntime, KERNEL_ENGINE_TC};
use crate::kernel_runtime_linux::{
    lookup_kernel_collection_pieces, KernelTCAttachmentProgramMode, TcFlowKeyV4, TcFlowValueV4, KERNEL_DIAG_MAP_NAME, KERNEL_FLOW_FLAG_EGRESS_NAT,
    KERNEL_FLOW_FLAG_FRONT_ENTRY,
};
use crate::kernel_tc_flow_cache_linux::prog_test_support::flow_cache_hits_for_test;
use crate::model::{Config, EgressNAT, Rule};

const BULK_PORT: u16 = 24011;
const ECHO_PORT: u16 = 24012;

const LAN_V6: &str = "2001:db8:a::1";
const CLIENT_V6: &str = "2001:db8:a::2";
const WAN_V6: &str = "2001:db8:b::1";
const BACKEND_V6: &str = "2001:db8:b::2";
/// A network behind another router of the LAN, and an address in it.
const BEHIND_LAN_V6: &str = "2001:db8:c::/64";
const NEIGHBOUR_V6: &str = "2001:db8:c::2";
/// Behind the backend: an exit that is gone holds back what is not on a
/// network of this host.
const FAR: &str = "203.0.113.9";

fn egress_nat_rule(t: &EgressNATIntegrationTopology) -> Rule {
    egress_nat_rule_of(t, "tcp", EGRESS_NAT_TYPE_SYMMETRIC)
}

fn egress_nat_rule_of(t: &EgressNATIntegrationTopology, proto: &str, nat_type: &str) -> Rule {
    build_egress_nat_synthetic_rule(
        &EgressNAT {
            id: 1,
            parent_interface: t.bridge_if.clone(),
            out_interface: t.uplink_host_if.clone(),
            out_source_ip: EGRESS_NAT_UPLINK_ADDR.into(),
            protocol: proto.into(),
            nat_type: nat_type.into(),
            enabled: true,
            ..Default::default()
        },
        &t.child_host_if,
        1,
        proto,
    )
}

fn tc_running(t: &EgressNATIntegrationTopology, device_table: bool) -> (Tc, Rule) {
    tc_running_rule(device_table, egress_nat_rule(t))
}

fn tc_running_rule(device_table: bool, rule: Rule) -> (Tc, Rule) {
    tc_running_config(&Config { device_table, ..Default::default() }, rule)
}

fn tc_running_config(cfg: &Config, rule: Rule) -> (Tc, Rule) {
    let rt = Tc::new(cfg);
    let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    let result = results.get(&rule.id).cloned().unwrap_or_default();
    assert!(result.running && result.engine == KERNEL_ENGINE_TC && result.error.is_empty(), "egress NAT = {result:?}, want running tc");
    (rt, rule)
}

/// The egress NAT flow entries of `rule`'s TCP flows: (front, reply) terminals.
fn flow_terminals(rt: &Tc, rule: &Rule) -> Vec<(bool, u32)> {
    let coll = rt.coll();
    let pieces = lookup_kernel_collection_pieces(Some(&coll)).unwrap_or_else(|err| panic!("lookupKernelCollectionPieces() error = {err:#}"));
    let flows = pieces.flows_v4.expect("TC flows_v4 map is unavailable");
    let mut out = Vec::new();
    let mut iter = flows.iterate();
    while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
        if value.rule_id == rule.id as u32 && value.flags & KERNEL_FLOW_FLAG_EGRESS_NAT != 0 && key.proto == 6 {
            out.push((value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0, value.terminal));
        }
    }
    out
}

/// A table on the runtime's maps with the bridge as its LAN interface.
fn table_on(rt: &Tc, t: &EgressNATIntegrationTopology) -> DeviceTable {
    let table = DeviceTable::new(true, None);
    let coll = rt.coll();
    let identity = terminal_maps_identity(&coll).expect("terminal map ids");
    let attached = table
        .attach_maps(identity, || -> anyhow::Result<Box<dyn TerminalMaps>> { Ok(Box::new(CollectionTerminalMaps::from_collection(&coll)?)) })
        .expect("attach the terminal maps");
    assert!(attached);
    table.set_lan_interfaces(std::slice::from_ref(&t.bridge_if), &NetlinkDeviceNetwork, unix_now());
    table
}

fn client_mac(t: &EgressNATIntegrationTopology) -> [u8; 6] {
    let text = must_read_dataplane_perf_netns_mac(&t.client_ns, &t.client_ns_if);
    parse_mac(&text).unwrap_or_else(|| panic!("client MAC {text:?}"))
}

fn device_counters(table: &DeviceTable, mac: [u8; 6]) -> DeviceCounters {
    let list = table.list(&NetlinkDeviceNetwork, unix_now()).expect("list devices");
    list.devices.iter().find(|d| d.mac == mac).map(|d| d.counters).unwrap_or_default()
}

/// One TCP connection from the client to the backend: the backend sends
/// `bytes` bytes; the bytes the client read within `secs` seconds.
fn bulk_download(t: &EgressNATIntegrationTopology, bytes: usize, secs: u64) -> usize {
    bulk_download_from(t, EGRESS_NAT_BACKEND_ADDR.parse().unwrap(), bytes, secs)
}

fn bulk_download_from(t: &EgressNATIntegrationTopology, addr: IpAddr, bytes: usize, secs: u64) -> usize {
    let target = SocketAddr::new(addr, BULK_PORT);
    let deadline = Instant::now() + Duration::from_secs(secs);
    let server = spawn_in_named_netns(&t.backend_ns, move || {
        let listener = TcpListener::bind(target).expect("bulk listener");
        listener.set_nonblocking(true).unwrap();
        loop {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    conn.set_nonblocking(false).unwrap();
                    conn.set_write_timeout(Some(Duration::from_secs(secs))).unwrap();
                    let chunk = vec![0x5au8; 16 * 1024];
                    let mut sent = 0;
                    while sent < bytes && Instant::now() < deadline {
                        match conn.write(&chunk[..chunk.len().min(bytes - sent)]) {
                            Ok(n) => sent += n,
                            Err(_) => break,
                        }
                    }
                    let _ = conn.shutdown(Shutdown::Write);
                    return Some(conn);
                }
                Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => return None,
            }
        }
    });
    std::thread::sleep(Duration::from_millis(100));
    let got = in_named_netns(&t.client_ns, move || {
        let Ok(mut conn) = TcpStream::connect_timeout(&target, Duration::from_secs(2)) else { return 0 };
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0;
        while Instant::now() < deadline {
            conn.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1)))).unwrap();
            match conn.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
        }
        got
    });
    // A download given up half way leaves segments nobody acknowledged. After
    // an ordinary close the backend sends one of them again, up to seconds
    // later, into what the test counts by then: reset the connection.
    if let Ok(Some(conn)) = server.join() {
        socket2::SockRef::from(&conn).set_linger(Some(Duration::ZERO)).unwrap();
    }
    got
}

/// Whether a TCP connection to the backend opens within two seconds (the
/// echo helper answers it).
fn tcp_opens(t: &EgressNATIntegrationTopology) -> bool {
    let target = format!("{EGRESS_NAT_BACKEND_ADDR}:{EGRESS_NAT_PROBE_PORT}");
    let backend = start_egress_nat_backend_helper_in_namespace(&t.backend_ns, "tcp", &target, ObservedFormat::Host, 0);
    let addr: SocketAddr = target.parse().unwrap();
    let opened = in_named_netns(&t.client_ns, move || {
        let Ok(mut conn) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else { return false };
        conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = vec![0u8; EGRESS_NAT_PROBE_PAYLOAD.len()];
        conn.write_all(EGRESS_NAT_PROBE_PAYLOAD).is_ok() && conn.read_exact(&mut buf).is_ok()
    });
    drop(backend);
    opened
}

#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_device_table_follows_counts_blocks_and_limits_egress_nat_flows() {
    let t = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&t);
    let (rt, rule) = tc_running(&t, true);
    let coll = rt.coll();
    let sizes: Vec<u32> = [names::TERMINAL_IDS, names::TERMINALS, names::TERMINAL_STATS].iter().map(|name| coll.maps[*name].max_entries()).collect();
    assert_eq!(sizes, vec![4095, 4096, 4096]);

    // A flow that exists before its device is registered.
    let stream = start_egress_nat_tc_stream(&t, 200);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let entries = flow_terminals(&rt, &rule);
        if entries.iter().any(|e| e.0) && entries.iter().any(|e| !e.0) {
            assert!(entries.iter().all(|e| e.1 == 0), "no device yet: {entries:?}");
            break;
        }
        assert!(Instant::now() < deadline, "the stream's flow pair did not appear: {entries:?}\n{}", stream.logs());
        std::thread::sleep(Duration::from_millis(10));
    }
    let table = table_on(&rt, &t);
    let mac = client_mac(&t);
    let index = *table.snapshot_indices().get(&mac).expect("the client is registered from the bridge's neighbour table");
    let registered = Instant::now();
    loop {
        let entries = flow_terminals(&rt, &rule);
        if !entries.is_empty() && entries.iter().all(|e| e.1 == index) {
            break;
        }
        assert!(registered.elapsed() < Duration::from_millis(1600), "the flow did not take index {index} within a second: {entries:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    eprintln!("the flow took its device's index after {:?}", registered.elapsed());
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let c = device_counters(&table, mac);
        if c.packets[0] > 0 && c.packets[1] > 0 && c.bytes[0] > 0 && c.bytes[1] > 0 {
            break;
        }
        assert!(Instant::now() < deadline, "counters of both directions: {c:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
    stream.wait();

    // Blocked: nothing opens, drops are counted; unblocked it opens again.
    assert!(tcp_opens(&t), "a connection opens before the block");
    let net = NetlinkDeviceNetwork;
    table.put_policy(&net, EGRESS_NAT_CLIENT_ADDR, DevicePolicy { blocked: true, ..Default::default() }, unix_now()).expect("block by address");
    let before = device_counters(&table, mac);
    assert!(!tcp_opens(&t), "a blocked device opens no connection");
    let after = device_counters(&table, mac);
    assert!(after.dropped[0] > before.dropped[0], "the block counted upload drops: {before:?} -> {after:?}");
    table.delete_policy(&net, EGRESS_NAT_CLIENT_ADDR).expect("unblock");
    assert!(tcp_opens(&t), "a connection opens after the block");

    // A download limit of 1000 kbit/s: a 2 MiB download in 2 s gets about
    // the burst (64 KiB) and 250 KB, and counts drops.
    table.put_policy(&net, EGRESS_NAT_CLIENT_ADDR, DevicePolicy { download_kbps: 1000, ..Default::default() }, unix_now()).expect("limit");
    let before = device_counters(&table, mac);
    let got = bulk_download(&t, 2 << 20, 2);
    let after = device_counters(&table, mac);
    eprintln!("limited download: {got} bytes in 2 s; {before:?} -> {after:?}");
    assert!(got > 0 && got < 1 << 20, "the limit holds the download back: {got} bytes");
    assert!(after.dropped[1] > before.dropped[1], "the limit counted download drops");
    table.delete_policy(&net, EGRESS_NAT_CLIENT_ADDR).expect("unlimit");
    let got = bulk_download(&t, 2 << 20, 3);
    assert_eq!(got, 2 << 20, "the whole download without the limit");
}

/// A UDP echo on the backend for `secs` seconds; the datagrams it echoed.
fn udp_echo(t: &EgressNATIntegrationTopology, secs: u64) -> std::thread::JoinHandle<usize> {
    udp_echo_at(&t.backend_ns, EGRESS_NAT_BACKEND_ADDR.parse().unwrap(), secs)
}

fn udp_echo_at(ns: &str, addr: IpAddr, secs: u64) -> std::thread::JoinHandle<usize> {
    let addr = SocketAddr::new(addr, ECHO_PORT);
    let deadline = Instant::now() + Duration::from_secs(secs);
    let echo = spawn_in_named_netns(ns, move || {
        let sock = UdpSocket::bind(addr).expect("echo socket");
        sock.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let mut buf = [0u8; 8192];
        let mut echoed = 0;
        while Instant::now() < deadline {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                if sock.send_to(&buf[..n], from).is_ok() {
                    echoed += 1;
                }
            }
        }
        echoed
    });
    std::thread::sleep(Duration::from_millis(100));
    echo
}

/// From a new client socket: `count` datagrams of 512 bytes `gap` apart, each
/// waiting for its echo; the echoes that came back.
fn udp_round_trips(t: &EgressNATIntegrationTopology, count: usize, gap: Duration) -> usize {
    udp_round_trips_to(t, EGRESS_NAT_BACKEND_ADDR.parse().unwrap(), 512, count, gap)
}

fn udp_round_trips_to(t: &EgressNATIntegrationTopology, addr: IpAddr, size: usize, count: usize, gap: Duration) -> usize {
    let target = SocketAddr::new(addr, ECHO_PORT);
    in_named_netns(&t.client_ns, move || {
        let sock = UdpSocket::bind(if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).expect("client socket");
        sock.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut buf = [0u8; 8192];
        let mut back = 0;
        for i in 0..count {
            if i > 0 {
                std::thread::sleep(gap);
            }
            sock.send_to(&vec![0x5a; size], target).expect("send");
            if sock.recv(&mut buf).is_ok_and(|n| n == size) {
                back += 1;
            }
        }
        back
    })
}

/// docs/DEVICES.md 2.5: each packet of an existing flow counts once in each
/// direction, the one that reopens the fast-path window and the first one
/// the dispatcher's fast path sends after it too: 20 datagrams 200 ms apart
/// cross four windows. The flow cache (on by default) serves the others,
/// which the test checks, as that is what makes the dispatcher's fast path
/// carry a packet.
fn counts_every_packet_across_fast_path_windows(nat_type: &str) {
    let t = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&t);
    let (rt, _rule) = tc_running_rule(true, egress_nat_rule_of(&t, "udp", nat_type));
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::DispatchV4, "attachment mode");
    let coll = rt.coll();
    let diag = coll.maps.get(KERNEL_DIAG_MAP_NAME).expect("diag map");
    let echo = udp_echo(&t, 12);
    // The client's first datagram puts it in the bridge's neighbour table.
    assert_eq!(udp_round_trips(&t, 1, Duration::ZERO), 1, "the echo answers before the table is on");
    let table = table_on(&rt, &t);
    let mac = client_mac(&t);
    assert!(table.snapshot_indices().contains_key(&mac), "the client is registered from the bridge's neighbour table");
    let before = device_counters(&table, mac);
    let hits_before = flow_cache_hits_for_test(diag);
    let back = udp_round_trips(&t, 20, Duration::from_millis(200));
    std::thread::sleep(Duration::from_millis(50));
    let after = device_counters(&table, mac);
    let hits = flow_cache_hits_for_test(diag) - hits_before;
    eprintln!("{nat_type}: {back} echoes, {hits} flow cache hits; {before:?} -> {after:?}");
    assert_eq!(back, 20, "every datagram came back");
    assert!(hits >= 20, "the flow cache served most of the 40 packets: {hits} hits");
    assert_eq!(after.packets[0] - before.packets[0], 20, "upload packets ({nat_type})");
    assert_eq!(after.packets[1] - before.packets[1], 20, "download packets ({nat_type})");
    assert_eq!(after.bytes[0] - before.bytes[0], 20 * (20 + 8 + 512), "upload IPv4 bytes ({nat_type})");
    assert_eq!(after.dropped, before.dropped, "nothing dropped");
    assert_eq!(echo.join().unwrap(), 21);
    rt.close().expect("close the runtime");
}

#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_device_table_counts_every_packet_across_fast_path_windows_symmetric() {
    counts_every_packet_across_fast_path_windows(EGRESS_NAT_TYPE_SYMMETRIC);
}

#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_device_table_counts_every_packet_across_fast_path_windows_full_cone() {
    counts_every_packet_across_fast_path_windows(EGRESS_NAT_TYPE_FULL_CONE);
}

/// docs/DEVICES.md 7.4: the live connections of each device, counted by
/// terminal index over the flow table, match the connections it holds.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_device_table_counts_live_connections_by_terminal() {
    const CONNECTIONS: usize = 3;
    let t = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&t);
    let (rt, rule) = tc_running(&t, true);
    let table = table_on(&rt, &t);
    let index = *table.snapshot_indices().get(&client_mac(&t)).expect("the client is registered from the bridge's neighbour table");
    assert_eq!(rt.count_flows_by_terminal().expect("count").expect("the TC runtime counts"), Default::default(), "no flow yet");

    let target: SocketAddr = format!("{EGRESS_NAT_BACKEND_ADDR}:{BULK_PORT}").parse().unwrap();
    let (done, wait_done) = std::sync::mpsc::channel::<()>();
    let server = spawn_in_named_netns(&t.backend_ns, move || {
        let listener = TcpListener::bind(target).expect("listener");
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut held = Vec::new();
        while held.len() < CONNECTIONS && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    conn.set_nonblocking(false).unwrap();
                    conn.write_all(b"x").expect("greet");
                    held.push(conn);
                }
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        let _ = wait_done.recv_timeout(Duration::from_secs(20));
        held.len()
    });
    std::thread::sleep(Duration::from_millis(100));
    let conns: Vec<TcpStream> = in_named_netns(&t.client_ns, move || {
        (0..CONNECTIONS)
            .map(|_| {
                let mut conn = TcpStream::connect_timeout(&target, Duration::from_secs(2)).expect("connect");
                conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut byte = [0u8; 1];
                conn.read_exact(&mut byte).expect("greeting");
                conn.write_all(b"y").expect("answer");
                conn
            })
            .collect()
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    let counts = loop {
        let counts = rt.count_flows_by_terminal().expect("count").expect("the TC runtime counts");
        if counts.get(&index).copied() == Some(CONNECTIONS as u64) {
            break counts;
        }
        assert!(Instant::now() < deadline, "terminal {index}: {counts:?}, want {CONNECTIONS}; entries {:?}", flow_terminals(&rt, &rule));
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(counts.len(), 1, "only the client's index has flows: {counts:?}");

    drop(conns);
    let _ = done.send(());
    assert_eq!(server.join().expect("server"), CONNECTIONS);
}

#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_device_table_off_has_one_entry_maps_and_traffic_flows() {
    let t = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&t);
    let (rt, rule) = tc_running(&t, false);
    let coll = rt.coll();
    let sizes: Vec<u32> = [names::TERMINAL_IDS, names::TERMINALS, names::TERMINAL_STATS].iter().map(|name| coll.maps[*name].max_entries()).collect();
    assert_eq!(sizes, vec![1, 1, 1]);
    assert!(rt.0.device_table_collection().is_none(), "no collection for the device table while it is off");
    assert_eq!(run_egress_nat_integration_probe(&t, "tcp"), EGRESS_NAT_UPLINK_ADDR);
    // A stream's flow pair while it runs (a closed connection's entries
    // go away): no device on either entry, also after the fast path window.
    let stream = start_egress_nat_tc_stream(&t, 120);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let entries = flow_terminals(&rt, &rule);
        if entries.iter().any(|e| e.0) && entries.iter().any(|e| !e.0) {
            break;
        }
        assert!(Instant::now() < deadline, "the stream's flow pair did not appear: {entries:?}\n{}", stream.logs());
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(1200));
    let entries = flow_terminals(&rt, &rule);
    assert!(!entries.is_empty() && entries.iter().all(|e| e.1 == 0), "{entries:?}");
    stream.wait();
}

/// The hook the process manager installs: the runtime hands each new
/// collection over before its programs attach, so a policy set before the
/// dataplane exists holds from the first packet.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_device_table_hook_programs_policies_before_the_programs_attach() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let t = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&t);
    let mac = client_mac(&t);
    let table = Arc::new(DeviceTable::new(true, None));
    table.put_policy(&NoDeviceNetwork, &format_mac(&mac), DevicePolicy { blocked: true, ..Default::default() }, unix_now()).expect("block before the maps exist");

    let rt = Tc::new(&Config { device_table: true, ..Default::default() });
    let calls = Arc::new(AtomicUsize::new(0));
    let hook_table = table.clone();
    let hook_calls = calls.clone();
    rt.0.set_device_table_hook(Arc::new(move |coll| {
        hook_calls.fetch_add(1, Ordering::SeqCst);
        let identity = terminal_maps_identity(coll).expect("terminal map ids");
        hook_table
            .attach_maps(identity, || -> anyhow::Result<Box<dyn TerminalMaps>> { Ok(Box::new(CollectionTerminalMaps::from_collection(coll)?)) })
            .expect("attach the terminal maps");
    }));
    let rule = egress_nat_rule(&t);
    let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    let result = results.get(&rule.id).cloned().unwrap_or_default();
    assert!(result.running && result.engine == KERNEL_ENGINE_TC && result.error.is_empty(), "egress NAT = {result:?}, want running tc");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "the hook ran once for the new collection");

    assert!(!tcp_opens(&t), "the device is blocked from the first packet");
    let net = NetlinkDeviceNetwork;
    table.set_lan_interfaces(std::slice::from_ref(&t.bridge_if), &net, unix_now());
    let dropped = device_counters(&table, mac).dropped[0];
    assert!(dropped > 0, "the block counted the connection attempt's packets: {dropped}");
    table.delete_policy(&net, &format_mac(&mac)).expect("unblock");
    assert!(tcp_opens(&t), "a connection opens after the block");

    // A second reconcile keeps the collection's maps: the hook finds the
    // same ones and writes nothing.
    rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    assert!(tcp_opens(&t), "a connection opens after another reconcile");
}

/// Opens `count` connections one after the other and closes them. The
/// backend accepts them without a word.
fn open_connections(t: &EgressNATIntegrationTopology, port: u16, count: usize) -> Vec<std::io::Result<Duration>> {
    let target: SocketAddr = format!("{EGRESS_NAT_BACKEND_ADDR}:{port}").parse().unwrap();
    in_named_netns(&t.client_ns, move || {
        (0..count)
            .map(|_| {
                let started = Instant::now();
                TcpStream::connect_timeout(&target, Duration::from_secs(8)).map(|_| started.elapsed())
            })
            .collect()
    })
}

/// The delay of everything the backend sends.
fn backend_delay(t: &EgressNATIntegrationTopology, delay: &str) {
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.backend_ns, "tc", "qdisc", "replace", "dev", &t.backend_ns_if, "root", "netem", "delay", delay]);
}

/// The handshake times by exit and device are the line's delay, for both
/// kinds of NAT; a refused connection has none, and an answer after the SYN
/// was sent again is late.
#[test]
#[ignore = "root: needs tc netem, the egress NAT topology and the wrapper's namespaces"]
fn root_tcp_latency_times_the_handshakes_of_each_exit_and_device() {
    const CONNECTIONS: usize = 20;
    let t = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&t);
    let cfg = Config { device_table: true, tcp_latency: true, ..Default::default() };
    // A port of the backend's for each kind. The backend keeps its side of a
    // connection the client closed, and full cone takes any port of the NAT's:
    // one of those again would be answered with an ACK first, not a SYN-ACK.
    for (nat_type, port) in [(EGRESS_NAT_TYPE_SYMMETRIC, BULK_PORT), (EGRESS_NAT_TYPE_FULL_CONE, BULK_PORT + 2)] {
        let listen: SocketAddr = format!("{EGRESS_NAT_BACKEND_ADDR}:{port}").parse().unwrap();
        let _listener = in_named_netns(&t.backend_ns, move || TcpListener::bind(listen)).expect("backend listener");
        let (rt, _rule) = tc_running_config(&cfg, egress_nat_rule_of(&t, "tcp", nat_type));
        let table = table_on(&rt, &t);
        let device = *table.snapshot_indices().get(&client_mac(&t)).expect("the client is registered from the bridge's neighbour table");
        let exit = veer_sys::netlink::link_by_name(&t.uplink_host_if).expect("the uplink").attrs.index as u32;
        let read = || rt.0.as_policy().expect("policy runtime").read_tcp_latency().expect("read").expect("the times are on");
        assert!(read().counts.is_empty(), "{nat_type}: nothing opened yet");

        backend_delay(&t, "40ms");
        assert!(open_connections(&t, ECHO_PORT, 3).iter().all(|result| result.is_err()), "nobody listens there");
        assert!(read().counts.is_empty(), "{nat_type}: a refused connection has no handshake");
        let mut took: Vec<Duration> = open_connections(&t, port, CONNECTIONS).into_iter().map(|result| result.expect("connect")).collect();
        took.sort();
        let snapshot = read();
        assert_eq!(snapshot.counts.keys().copied().collect::<Vec<_>>(), [(exit, device)], "{nat_type}: {snapshot:?}");
        let times = snapshot.counts[&(exit, device)];
        let (median, p90) = (times.quantile_us(0.5).unwrap(), times.quantile_us(0.9).unwrap());
        eprintln!("{nat_type}: the client waited {:?} (median), the dataplane counted median {median} us, p90 {p90} us", took[CONNECTIONS / 2]);
        assert_eq!((times.samples(), times.late), (CONNECTIONS as u64, 0), "{nat_type}: {times:?}");
        // 40 ms lie in the bucket from 32.8 to 49.2 ms.
        assert!((32_768..=49_152).contains(&median) && (32_768..=65_536).contains(&p90), "{nat_type}: median {median} us, p90 {p90} us: {times:?}");

        backend_delay(&t, "1200ms");
        assert!(open_connections(&t, port, 1).iter().all(|result| result.is_ok()), "{nat_type}: the slow line");
        let times = read().counts[&(exit, device)];
        assert_eq!((times.samples(), times.late), (CONNECTIONS as u64, 1), "{nat_type}: {times:?}");
        // Answers of the slow line are still under way.
        std::thread::sleep(Duration::from_millis(2500));
    }
}

/// A counter of a namespace's kernel, as `protocol` ("Ip: ") and `name`.
fn snmp_counter(ns: &str, protocol: &str, name: &str) -> u64 {
    let snmp = in_named_netns(ns, || std::fs::read_to_string("/proc/thread-self/net/snmp").expect("read the kernel's counters"));
    let mut lines = snmp.lines().filter_map(|line| line.strip_prefix(protocol));
    let (names, values) = (lines.next().expect("names"), lines.next().expect("values"));
    let at = names.split(' ').position(|other| other == name).unwrap_or_else(|| panic!("no counter {name}"));
    values.split(' ').nth(at).and_then(|value| value.parse().ok()).expect("a count")
}

/// The IPv4 fragments the backend's kernel was given to put together.
fn fragments_at_backend(t: &EgressNATIntegrationTopology) -> u64 {
    snmp_counter(&t.backend_ns, "Ip: ", "ReasmReqds")
}

/// docs/DEVICES.md 2.5: the later fragments of a datagram count into its
/// device too, and none leaves the router when its first one is refused:
/// the kernel would send it on with the LAN's address as its source.
fn counts_fragments_and_drops_refused_datagrams_whole(nat_type: &str) {
    const SIZE: usize = 4000;
    const FRAGMENTS: u64 = 3;
    let t = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&t);
    let (rt, rule) = tc_running_rule(true, egress_nat_rule_of(&t, "udp", nat_type));
    let echo = udp_echo(&t, 8);
    let backend: IpAddr = EGRESS_NAT_BACKEND_ADDR.parse().unwrap();
    assert_eq!(udp_round_trips(&t, 1, Duration::ZERO), 1, "the echo answers before the table is on");
    let table = table_on(&rt, &t);
    let mac = client_mac(&t);
    let look = || (device_counters(&table, mac), fragments_at_backend(&t));

    let (before, arrived) = look();
    assert_eq!(udp_round_trips_to(&t, backend, SIZE, 20, Duration::from_millis(2)), 20, "{nat_type}: whole datagrams both ways");
    let (after, arrived_after) = look();
    assert_eq!(arrived_after - arrived, 20 * FRAGMENTS);
    let bytes = 20 * (FRAGMENTS * 20 + 8 + SIZE as u64);
    for direction in [0, 1] {
        let (packets, counted) = (after.packets[direction] - before.packets[direction], after.bytes[direction] - before.bytes[direction]);
        assert_eq!((packets, counted), (20 * FRAGMENTS, bytes), "{nat_type}: direction {direction}: {before:?} -> {after:?}");
    }

    let net = NetlinkDeviceNetwork;
    table.put_policy(&net, EGRESS_NAT_CLIENT_ADDR, DevicePolicy { blocked: true, ..Default::default() }, unix_now()).expect("block");
    let (before, arrived) = look();
    assert_eq!(udp_round_trips_to(&t, backend, SIZE, 1, Duration::ZERO), 0, "{nat_type}: a blocked device gets no answer");
    let (after, arrived_after) = look();
    assert_eq!(arrived_after, arrived, "{nat_type}: a fragment of a blocked device left the router");
    assert_eq!((after.packets, after.dropped[0] - before.dropped[0]), (before.packets, FRAGMENTS), "{nat_type}: {before:?} -> {after:?}");

    // An upload limit of 1000 kbit/s and 400 KB at once: what the device
    // table let through is what arrived, the rest it dropped.
    table.put_policy(&net, EGRESS_NAT_CLIENT_ADDR, DevicePolicy { upload_kbps: 1000, ..Default::default() }, unix_now()).expect("limit");
    let (before, arrived) = look();
    in_named_netns(&t.client_ns, move || {
        let sock = UdpSocket::bind("0.0.0.0:0").expect("client socket");
        for _ in 0..100 {
            sock.send_to(&[0x5a; SIZE], (backend, ECHO_PORT)).expect("send");
        }
    });
    std::thread::sleep(Duration::from_millis(200));
    let (after, arrived_after) = look();
    let (passed, dropped) = (after.packets[0] - before.packets[0], after.dropped[0] - before.dropped[0]);
    eprintln!("{nat_type}: {passed} of 300 fragments passed the limit, {dropped} dropped, {} arrived", arrived_after - arrived);
    assert!(passed > 0 && dropped > 0 && passed + dropped == 100 * FRAGMENTS, "{nat_type}: {before:?} -> {after:?}");
    assert_eq!(arrived_after - arrived, passed, "{nat_type}: fragments left the router uncounted");

    // What an exit that is gone holds back is no drop of the device's.
    table.delete_policy(&net, EGRESS_NAT_CLIENT_ADDR).expect("unlimit");
    must_run_dataplane_perf_cmd(&["ip", "-n", &t.backend_ns, "addr", "add", FAR, "dev", "lo"]);
    must_run_dataplane_perf_cmd(&["ip", "route", "add", FAR, "via", EGRESS_NAT_BACKEND_ADDR, "dev", &t.uplink_host_if]);
    let gone = Rule { out_interface: "fwgone0".into(), ..rule };
    rt.reconcile(std::slice::from_ref(&gone)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    let (before, arrived) = look();
    assert_eq!(udp_round_trips_to(&t, FAR.parse().unwrap(), SIZE, 1, Duration::ZERO), 0);
    assert_eq!(look(), (before, arrived), "{nat_type}: neither dropped by the device table nor sent");
    drop(echo);
    rt.close().expect("close the runtime");
}

#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_device_table_counts_fragments_and_drops_refused_datagrams_whole_symmetric() {
    counts_fragments_and_drops_refused_datagrams_whole(EGRESS_NAT_TYPE_SYMMETRIC);
}

#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_device_table_counts_fragments_and_drops_refused_datagrams_whole_full_cone() {
    counts_fragments_and_drops_refused_datagrams_whole(EGRESS_NAT_TYPE_FULL_CONE);
}

/// The later fragments go where the first one did, with the table on or off:
/// nowhere from an Egress NAT whose exit is gone, though the host has a route
/// of its own there, and to the backend of a transparent forward beside an
/// Egress NAT, whose connections name no device.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_device_table_leaves_no_fragment_behind_its_first_one() {
    const SIZE: usize = 4000;
    const FRAGMENTS: u64 = 3;
    const COUNT: u64 = 10;
    const FRONT_PORT: u16 = 24013;
    let t = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&t);
    must_run_dataplane_perf_cmd(&["ip", "-n", &t.backend_ns, "addr", "add", FAR, "dev", "lo"]);
    must_run_dataplane_perf_cmd(&["ip", "route", "add", FAR, "via", EGRESS_NAT_BACKEND_ADDR, "dev", &t.uplink_host_if]);
    let send = |addr: &str, port: u16| {
        let (before, to) = (fragments_at_backend(&t), SocketAddr::new(addr.parse().unwrap(), port));
        in_named_netns(&t.client_ns, move || {
            let sock = UdpSocket::bind("0.0.0.0:0").expect("client socket");
            (0..COUNT).for_each(|_| assert_eq!(sock.send_to(&[0x5a; SIZE], to).expect("send"), SIZE));
        });
        std::thread::sleep(Duration::from_millis(200));
        fragments_at_backend(&t) - before
    };
    for device_table in [true, false] {
        let cfg = Config { device_table, ..Default::default() };
        assert_eq!(send(FAR, 9), COUNT * FRAGMENTS, "the host's own route");
        let rt = Tc::new(&cfg);
        let gone = Rule { out_interface: "fwgone0".into(), ..egress_nat_rule_of(&t, "udp", EGRESS_NAT_TYPE_SYMMETRIC) };
        rt.reconcile(std::slice::from_ref(&gone)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
        assert_eq!(send(FAR, 9), 0, "table {device_table}: a fragment left by the host's route");
        rt.close().expect("close the runtime");

        let forward = Rule {
            id: 2,
            in_interface: t.child_host_if.clone(),
            in_ip: EGRESS_NAT_BRIDGE_ADDR.into(),
            in_port: FRONT_PORT.into(),
            out_interface: t.uplink_host_if.clone(),
            out_ip: EGRESS_NAT_BACKEND_ADDR.into(),
            out_port: ECHO_PORT.into(),
            protocol: "udp".into(),
            transparent: true,
            enabled: true,
            ..Default::default()
        };
        let rt = Tc::new(&cfg);
        rt.reconcile(&[egress_nat_rule_of(&t, "udp", EGRESS_NAT_TYPE_SYMMETRIC), forward]).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
        let echo = udp_echo(&t, 2);
        assert_eq!(send(EGRESS_NAT_BRIDGE_ADDR, FRONT_PORT), COUNT * FRAGMENTS, "table {device_table}: a transparent forward's fragments");
        assert_eq!(echo.join().unwrap(), COUNT as usize, "table {device_table}: whole datagrams at the backend");
        rt.close().expect("close the runtime");
    }
}

/// Fragments that are too long for the exit and may not be fragmented again:
/// the stack gets them all. With connection tracking it puts the datagram
/// together first, and says "fragmentation needed" for the whole one.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_device_table_leaves_a_df_datagram_to_the_stack_whole() {
    if !std::process::Command::new("nft").arg("--version").output().is_ok_and(|output| output.status.success()) {
        eprintln!("skipped: no nft to turn connection tracking on with");
        return;
    }
    const FIRST: usize = 1480;
    let t = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&t);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.uplink_host_if, "mtu", "1400"]);
    must_run_dataplane_perf_cmd(&["nft", "add table ip track; add chain ip track pre { type filter hook prerouting priority 0; }; add rule ip track pre ct state new accept"]);
    let (rt, _rule) = tc_running_rule(true, egress_nat_rule_of(&t, "udp", EGRESS_NAT_TYPE_SYMMETRIC));
    let refused = || snmp_counter(&t.client_ns, "Icmp: ", "InDestUnreachs");
    let before = refused();
    in_named_netns(&t.client_ns, || {
        let addr = |text: &str| text.parse::<std::net::Ipv4Addr>().unwrap();
        let (from, to) = (addr(EGRESS_NAT_CLIENT_ADDR), addr(EGRESS_NAT_BACKEND_ADDR));
        let mut datagram = vec![0x5a; 1700];
        datagram[..2].copy_from_slice(&40000u16.to_be_bytes());
        datagram[2..4].copy_from_slice(&ECHO_PORT.to_be_bytes());
        datagram[4..6].copy_from_slice(&1700u16.to_be_bytes());
        datagram[6..8].fill(0);
        // IPPROTO_RAW: the packets come with their headers.
        let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::RAW, Some(socket2::Protocol::from(255))).expect("raw socket");
        for (data, place) in [(&datagram[..FIRST], 0x6000), (&datagram[FIRST..], 0x4000 | (FIRST / 8) as u16)] {
            let (len, place) = ((20 + data.len()) as u16, place.to_be_bytes());
            let mut packet = vec![0x45, 0, len.to_be_bytes()[0], len.to_be_bytes()[1], 0x12, 0x34, place[0], place[1], 64, 17, 0, 0];
            packet.extend(from.octets());
            packet.extend(to.octets());
            packet.extend(data);
            sock.send_to(&packet, &SocketAddr::new(to.into(), 0).into()).expect("send a fragment");
        }
    });
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(refused(), before + 1, "the client hears that its datagram is too long");
    rt.close().expect("close the runtime");
}

/// IPv6 routed by the kernel between the topology's client and backend, and
/// a second station on the LAN with an address of a network of its own.
/// Returns the station's namespace.
fn add_ipv6(t: &EgressNATIntegrationTopology) -> String {
    let station = t.client_ns.replace("fwec", "fwed");
    let (port, inner) = (t.child_host_if.replace("tap", "tbp"), t.client_ns_if.replace("fwcn", "fwdn"));
    let ip = |args: &[&str]| must_run_dataplane_perf_cmd(&[&["ip", "-6"], args].concat());
    run_dataplane_perf_cmd(&["ip", "netns", "del", &station]);
    must_run_dataplane_perf_cmd(&["ip", "netns", "add", &station]);
    must_run_dataplane_perf_cmd(&["ip", "link", "add", &port, "type", "veth", "peer", "name", &inner, "netns", &station]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &port, "master", &t.bridge_if, "up"]);
    must_run_dataplane_perf_cmd(&["sysctl", "-w", "net.ipv6.conf.all.forwarding=1"]);
    ip(&["addr", "add", &format!("{LAN_V6}/64"), "dev", &t.bridge_if, "nodad"]);
    ip(&["addr", "add", &format!("{WAN_V6}/64"), "dev", &t.uplink_host_if, "nodad"]);
    ip(&["route", "add", BEHIND_LAN_V6, "dev", &t.bridge_if]);
    for (ns, dev, addr, gateway) in [
        (&t.client_ns, &t.client_ns_if, CLIENT_V6, LAN_V6),
        (&t.backend_ns, &t.backend_ns_if, BACKEND_V6, WAN_V6),
        (&station, &inner, NEIGHBOUR_V6, LAN_V6),
    ] {
        ip(&["-n", ns, "link", "set", dev, "up"]);
        ip(&["-n", ns, "addr", "add", &format!("{addr}/64"), "dev", dev, "nodad"]);
        ip(&["-n", ns, "route", "replace", "default", "via", gateway, "dev", dev, "onlink"]);
    }
    station
}

/// The device programs' filters on an interface: (ingress, egress).
fn device_v6_filters(name: &str) -> (usize, usize) {
    let ifindex = veer_sys::netlink::link_by_name(name).expect("the interface").attrs.index;
    let count = |parent| tcnl::filter_list(ifindex, parent).unwrap_or_default().iter().filter(|filter| is_device_v6_filter(filter)).count();
    (count(tcnl::HANDLE_MIN_INGRESS), count(tcnl::HANDLE_MIN_EGRESS))
}

/// docs/DEVICES.md 2.8: the kernel routes the LAN's IPv6, and the device
/// programs count each packet once in each direction, drop a blocked
/// device's and hold a limited one back; what stays within the LANs or is
/// for this host does not count. The bridge keeps its direct ports, and the
/// programs go with the runtime.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_device_table_counts_blocks_and_limits_ipv6() {
    let t = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&t);
    let station = add_ipv6(&t);
    let v6 = |text: &str| text.parse::<IpAddr>().unwrap();
    let (rt, rule) = tc_running(&t, true);
    assert_eq!(device_v6_filters(&t.bridge_if), (1, 1), "the programs are on the bridge");
    for name in [&t.child_host_if, &t.uplink_host_if] {
        assert_eq!(device_v6_filters(name), (0, 0), "and only there, not on {name}");
    }
    let bridge = veer_sys::netlink::link_by_name(&t.bridge_if).expect("the bridge").attrs.index;
    let qdiscs = tcnl::qdisc_list(0).expect("list qdiscs");
    assert_eq!(bridge_egress_use(bridge, &qdiscs), "", "the bridge keeps its direct ports");

    let internet = udp_echo_at(&t.backend_ns, v6(BACKEND_V6), 20);
    let neighbour = udp_echo_at(&station, v6(NEIGHBOUR_V6), 20);
    assert_eq!(udp_round_trips_to(&t, v6(BACKEND_V6), 512, 1, Duration::ZERO), 1, "the kernel routes IPv6 before the device is known");
    let table = table_on(&rt, &t);
    let mac = client_mac(&t);
    assert!(table.snapshot_indices().contains_key(&mac), "the client is registered from the bridge's neighbour table");

    let before = device_counters(&table, mac);
    assert_eq!(udp_round_trips_to(&t, v6(BACKEND_V6), 512, 20, Duration::from_millis(5)), 20);
    let after = device_counters(&table, mac);
    assert_eq!((after.packets[0] - before.packets[0], after.packets[1] - before.packets[1]), (20, 20), "{before:?} -> {after:?}");
    let bytes = 20 * (40 + 8 + 512);
    assert_eq!((after.bytes[0] - before.bytes[0], after.bytes[1] - before.bytes[1]), (bytes, bytes), "IPv6 bytes");

    // Another station of the LANs, and addresses of this host: one that was
    // there, one that comes while the runtime runs.
    let ping = |addr: &str| must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.client_ns, "ping", "-6", "-c", "3", "-i", "0.1", "-W", "2", addr]);
    let before = after;
    assert_eq!(udp_round_trips_to(&t, v6(NEIGHBOUR_V6), 512, 10, Duration::from_millis(5)), 10);
    ping(LAN_V6);
    ping(WAN_V6);
    assert_eq!(device_counters(&table, mac), before, "traffic within the LANs and with this host does not count");
    must_run_dataplane_perf_cmd(&["ip", "-6", "addr", "add", "2001:db8:d::1/64", "dev", &t.uplink_host_if, "nodad"]);
    // The kernel adds the address's route a moment later. The daemon hears
    // of that route; here the refresh has to wait for it.
    crate::plugin_control_runtime::test_support::wait_until("the route of the new address", Duration::from_secs(5), || {
        let routes = std::process::Command::new("ip").args(["-6", "route", "show", "table", "local", "2001:db8:d::1"]).output().expect("ip route");
        !routes.stdout.is_empty()
    });
    rt.0.refresh_device_nets_v6();
    ping("2001:db8:d::1");
    assert_eq!(device_counters(&table, mac), before, "nor does that with an address this host got later");

    let net = NetlinkDeviceNetwork;
    table.put_policy(&net, EGRESS_NAT_CLIENT_ADDR, DevicePolicy { blocked: true, ..Default::default() }, unix_now()).expect("block");
    assert_eq!(udp_round_trips_to(&t, v6(BACKEND_V6), 512, 1, Duration::ZERO), 0, "a blocked device reaches nothing by IPv6");
    let after = device_counters(&table, mac);
    assert_eq!((after.packets, after.dropped[0]), (before.packets, before.dropped[0] + 1), "the block counts what it drops");
    // Nor with a priority tag (VLAN 0) on its frames, which the kernel takes
    // off again after the hook.
    let router = veer_sys::netlink::link_by_name(&t.bridge_if).expect("the bridge").attrs.hardware_addr.expect("its MAC address");
    let in_client = |args: &[&str]| must_run_dataplane_perf_cmd(&[&["ip", "-6", "-n", &t.client_ns], args].concat());
    must_run_dataplane_perf_cmd(&["ip", "-n", &t.client_ns, "link", "add", "link", &t.client_ns_if, "name", "prio0", "type", "vlan", "id", "0"]);
    in_client(&["link", "set", "prio0", "up"]);
    in_client(&["addr", "add", "2001:db8:a::7/128", "dev", "prio0", "nodad"]);
    in_client(&["neigh", "add", "fe80::1", "lladdr", &format_mac(router.as_slice().try_into().expect("6 bytes")), "dev", "prio0"]);
    in_client(&["route", "add", "2001:db8:b::7", "via", "fe80::1", "dev", "prio0", "src", "2001:db8:a::7"]);
    run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.client_ns, "ping", "-6", "-c", "3", "-i", "0.1", "-W", "1", "2001:db8:b::7"]);
    assert_eq!(device_counters(&table, mac).dropped[0], after.dropped[0] + 3, "frames with a priority tag are dropped too");
    // Two of them, one in the other: the kernel takes off both.
    must_run_dataplane_perf_cmd(&["ip", "-n", &t.client_ns, "link", "add", "link", "prio0", "name", "prio1", "type", "vlan", "id", "0"]);
    in_client(&["link", "set", "prio1", "up"]);
    in_client(&["neigh", "add", "fe80::1", "lladdr", &format_mac(router.as_slice().try_into().expect("6 bytes")), "dev", "prio1"]);
    in_client(&["route", "add", &format!("{BACKEND_V6}/128"), "via", "fe80::1", "dev", "prio1", "src", "2001:db8:a::7"]);
    let packets = |link: &str, direction: &str| -> u64 {
        let path = format!("/sys/class/net/{link}/statistics/{direction}_packets");
        std::fs::read_to_string(&path).ok().and_then(|text| text.trim().parse().ok()).unwrap_or_else(|| panic!("read {path}"))
    };
    let sent = || packets(&t.uplink_host_if, "tx");
    let before_nested = sent();
    run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.client_ns, "ping", "-6", "-c", "20", "-i", "0.05", "-W", "1", BACKEND_V6]);
    let left = sent() - before_nested;
    assert!(left < 10, "{left} packets left by the uplink behind two priority tags");
    must_run_dataplane_perf_cmd(&["ip", "-n", &t.client_ns, "link", "del", "prio1"]);
    // A VLAN behind the first one has its own interface, which the kernel
    // finds: this one's table does not take its frames.
    must_run_dataplane_perf_cmd(&["ip", "-n", &t.client_ns, "link", "add", "link", "prio0", "name", "vlan7", "type", "vlan", "id", "7"]);
    must_run_dataplane_perf_cmd(&["ip", "link", "add", "link", &t.bridge_if, "name", "vlan7", "type", "vlan", "id", "7"]);
    for (ip, address) in [(&["ip", "-6", "-n", &t.client_ns][..], "2001:db8:c::2/64"), (&["ip", "-6"][..], "2001:db8:c::1/64")] {
        must_run_dataplane_perf_cmd(&[ip, &["link", "set", "vlan7", "up"]].concat());
        must_run_dataplane_perf_cmd(&[ip, &["addr", "add", address, "dev", "vlan7", "nodad"]].concat());
    }
    in_client(&["neigh", "add", "2001:db8:c::1", "lladdr", &format_mac(router.as_slice().try_into().expect("6 bytes")), "dev", "vlan7"]);
    let received = || packets("vlan7", "rx");
    let before_vlan = received();
    // The answers have the inner tag alone, for which the client has no interface.
    run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.client_ns, "ping", "-6", "-c", "10", "-i", "0.05", "-W", "1", "2001:db8:c::1"]);
    let arrived = received() - before_vlan;
    assert!(arrived >= 10, "{arrived} of 10 frames of the VLAN behind a priority tag arrived");
    must_run_dataplane_perf_cmd(&["ip", "link", "del", "vlan7"]);
    must_run_dataplane_perf_cmd(&["ip", "-n", &t.client_ns, "link", "del", "vlan7"]);
    must_run_dataplane_perf_cmd(&["ip", "-n", &t.client_ns, "link", "del", "prio0"]);
    assert_eq!(udp_round_trips_to(&t, v6(NEIGHBOUR_V6), 512, 1, Duration::ZERO), 1, "the LAN stays open to it");
    table.delete_policy(&net, EGRESS_NAT_CLIENT_ADDR).expect("unblock");
    assert_eq!(udp_round_trips_to(&t, v6(BACKEND_V6), 512, 1, Duration::ZERO), 1, "open again");

    // As the IPv4 test: about the burst and 250 KB in 2 s.
    table.put_policy(&net, EGRESS_NAT_CLIENT_ADDR, DevicePolicy { download_kbps: 1000, ..Default::default() }, unix_now()).expect("limit");
    let before = device_counters(&table, mac);
    let got = bulk_download_from(&t, v6(BACKEND_V6), 2 << 20, 2);
    let after = device_counters(&table, mac);
    eprintln!("limited IPv6 download: {got} bytes in 2 s; {before:?} -> {after:?}");
    assert!(got > 0 && got < 1 << 20, "the limit holds the download back: {got} bytes");
    assert!(after.dropped[1] > before.dropped[1], "the limit counted download drops");
    table.delete_policy(&net, EGRESS_NAT_CLIENT_ADDR).expect("unlimit");
    let before = device_counters(&table, mac);
    assert_eq!(bulk_download_from(&t, v6(BACKEND_V6), 2 << 20, 5), 2 << 20, "the whole download without the limit");
    // Large packets count as the segments they become.
    let counted = device_counters(&table, mac).bytes[1] - before.bytes[1];
    assert!((2 << 20..(2 << 20) * 11 / 10).contains(&counted), "a 2 MiB download counts {counted} bytes");

    // Another program clears the bridge's qdisc, and the filters with it;
    // the monitor's check puts them back.
    must_run_dataplane_perf_cmd(&["tc", "qdisc", "del", "dev", &t.bridge_if, "clsact"]);
    assert_eq!(device_v6_filters(&t.bridge_if), (0, 0), "they go with the qdisc");
    rt.0.repair_device_v6();
    assert_eq!(device_v6_filters(&t.bridge_if), (1, 1), "the check puts them back");
    let before = device_counters(&table, mac);
    assert_eq!(udp_round_trips_to(&t, v6(BACKEND_V6), 512, 5, Duration::from_millis(5)), 5);
    let after = device_counters(&table, mac);
    assert_eq!((after.packets[0] - before.packets[0], after.packets[1] - before.packets[1]), (5, 5), "and they count: {before:?} -> {after:?}");

    // A process with the table off takes away what another left; the next
    // reconcile of this one puts it back.
    DeviceV6::default().remove();
    assert_eq!(device_v6_filters(&t.bridge_if), (0, 0), "the leftovers are gone");
    let results = rt.reconcile(std::slice::from_ref(&rule)).expect("reconcile");
    assert!(results.values().all(|result| result.running), "{results:?}");
    assert_eq!(device_v6_filters(&t.bridge_if), (1, 1), "the programs are back");
    rt.close().expect("close the runtime");
    assert_eq!(device_v6_filters(&t.bridge_if), (0, 0), "they go with the runtime");

    let (rt, _rule) = tc_running(&t, false);
    assert_eq!(device_v6_filters(&t.bridge_if), (0, 0), "none without the table");
    rt.close().expect("close the runtime");
    assert!(internet.join().unwrap() >= 27 && neighbour.join().unwrap() == 11);
    run_dataplane_perf_cmd(&["ip", "netns", "del", &station]);
}
