//! Root tests of the terminal table over the egress NAT topology of the
//! core tests: a TC runtime of the test process with `device_table` on or
//! off, and a [`DeviceTable`] programming its maps. They cover a flow that
//! exists before its device is registered taking the device's index within
//! about a second, counters of both directions, blocking, a rate limit's
//! drops, the off setting's one-entry maps, and a policy that is in the maps
//! before the programs attach.
//!
//! `#[ignore]`d: run them on the test box inside the wrapper of
//! docs/riir/CONVENTIONS.md section 6, one at a time (`--test-threads=1`).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use veer_ebpf::hotrestart::names;

use super::{terminal_maps_identity, CollectionTerminalMaps, NetlinkDeviceNetwork};
use crate::core_dataplane_test_support::*;
use crate::dataplane_perf_test_support::*;
use crate::device_table::{format_mac, parse_mac, unix_now, DeviceCounters, DevicePolicy, DeviceTable, NoDeviceNetwork, TerminalMaps};
use crate::egress_nat::{build_egress_nat_synthetic_rule, EGRESS_NAT_TYPE_SYMMETRIC};
use crate::kernel_runtime::{KernelRuleRuntime, KERNEL_ENGINE_TC};
use crate::kernel_runtime_linux::{lookup_kernel_collection_pieces, TcFlowKeyV4, TcFlowValueV4, KERNEL_FLOW_FLAG_EGRESS_NAT, KERNEL_FLOW_FLAG_FRONT_ENTRY};
use crate::model::{Config, EgressNAT, Rule};

const BULK_PORT: u16 = 24011;

fn egress_nat_rule(t: &EgressNATIntegrationTopology) -> Rule {
    build_egress_nat_synthetic_rule(
        &EgressNAT {
            id: 1,
            parent_interface: t.bridge_if.clone(),
            out_interface: t.uplink_host_if.clone(),
            out_source_ip: EGRESS_NAT_UPLINK_ADDR.into(),
            protocol: "tcp".into(),
            nat_type: EGRESS_NAT_TYPE_SYMMETRIC.into(),
            enabled: true,
            ..Default::default()
        },
        &t.child_host_if,
        1,
        "tcp",
    )
}

fn tc_running(t: &EgressNATIntegrationTopology, device_table: bool) -> (Tc, Rule) {
    let rt = Tc::new(&Config { device_table, ..Default::default() });
    let rule = egress_nat_rule(t);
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
    let target: SocketAddr = format!("{EGRESS_NAT_BACKEND_ADDR}:{BULK_PORT}").parse().unwrap();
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
                    return;
                }
                Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => return,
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
    let _ = server.join();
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
