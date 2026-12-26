//! The `root_*` tests are `#[ignore]`d: run them on the test box inside the
//! wrapper of docs/riir/CONVENTIONS.md section 6, with `--test-threads=1`.

use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

use veer_sys::netlink::qdisc::CakeOptions;

use super::*;
use crate::core_dataplane_test_support::*;
use crate::dataplane::RULE_ENGINE_KERNEL;
use crate::dataplane_perf_test_support::*;
use crate::egress_nat::{build_egress_nat_synthetic_rule, EGRESS_NAT_TYPE_FULL_CONE, EGRESS_NAT_TYPE_SYMMETRIC};
use crate::kernel_runtime::{KernelRuleRuntime, KERNEL_ENGINE_TC};
use crate::kernel_runtime_linux::KERNEL_DIAG_MAP_NAME;
use crate::kernel_tc_flow_cache_linux::prog_test_support::flow_cache_hits_for_test;
use crate::kernel_tc_flow_cache_linux::{TcFlowCacheStateV4, TC_FLOW_CACHE_MARK_LAN_SENDER, TC_FLOW_CACHE_ON};
use crate::model::{Config, EgressNAT, Rule};

/// The mark `mark_lan_sender_v4` gives the packets of `sender`.
fn mark_of(sender: &str) -> u32 {
    let a = u32::from(sender.parse::<Ipv4Addr>().unwrap());
    ((LAN_SENDER_MARK_PREFIX as u32) << 16) + ((a ^ (a >> 10) ^ (a >> 20)) & 0x3ff) + 1
}

/// Every number is a host cake takes, and the hosts of a /22 differ.
#[test]
fn sender_numbers_fit_cakes_hosts() {
    let numbers: BTreeSet<u32> = (0..1024u32).map(|i| mark_of(&Ipv4Addr::from(0x0a00_0400 + i).to_string()) & 0xffff).collect();
    assert_eq!(numbers.len(), 1024);
    assert_eq!((numbers.first(), numbers.last()), (Some(&1), Some(&1024)));
}

#[test]
#[ignore = "root: loads the classifier"]
fn root_lan_sender_classifier_reads_only_veers_marks() {
    let program = bpf::prog_load(bpf::BPF_PROG_TYPE_SCHED_CLS, 0, &classifier(), "GPL", LAN_SENDER_CLASSIFIER_NAME).expect("load the classifier");
    let classid = |mark: u32| {
        // struct __sk_buff: mark at 8 (192 bytes in all).
        let mut skb = [0u8; 192];
        skb[8..12].copy_from_slice(&mark.to_ne_bytes());
        veer_ebpf::sys::prog_test_run(program.as_raw_fd(), &[0u8; 64], 0, 1, Some(&skb)).expect("run the classifier").retval
    };
    assert_eq!(classid(0x7666_0001), 0x0001_0000);
    assert_eq!(classid(0x7666_0400), 0x0400_0000);
    assert_eq!(classid(mark_of("192.168.1.20")), (mark_of("192.168.1.20") & 0xffff) << 16);
    // No mark, the egress routes' (0x7665....) and someone else's.
    for mark in [0, 1, 0x7665_0001, 0x0001_7666, 0xffff_ffff] {
        assert_eq!(classid(mark), 0, "{mark:#x}");
    }
}

/// A cake on `dev` with or without the classifier, as `net.qdisc.replace`
/// makes it; its handle.
fn put_cake(dev: &str, veer_nat: bool) -> u32 {
    let index = link_index(dev);
    let options = tc::cake_options_attr(&CakeOptions { flow_mode: tc::CAKE_FLOW_DUAL_SRC, ..Default::default() }, false);
    netlink::qdisc_replace_root(index, "cake", Some(options)).unwrap_or_else(|err| panic!("cake on {dev}: {err:#}"));
    let root = netlink::qdisc_root(index).unwrap().expect("a root qdisc");
    set_lan_sender_classifier(index, root.handle, veer_nat).unwrap_or_else(|err| panic!("classifier on {dev}: {err:#}"));
    assert_eq!(lan_sender_classifier_attached(index, root.handle), veer_nat);
    root.handle
}

fn link_index(name: &str) -> i32 {
    netlink::link_by_name(name).unwrap_or_else(|err| panic!("resolve {name}: {err:#}")).attrs().index
}

/// IPv4 packets leaving `dev`, by `skb->mark`: the filters sit on the
/// egress hook before the qdisc and let everything pass.
struct Marks<'a> {
    dev: &'a str,
}

impl<'a> Marks<'a> {
    fn count(dev: &'a str, mark: u32) -> Marks<'a> {
        run_dataplane_perf_cmd(&["tc", "qdisc", "add", "dev", dev, "clsact"]);
        let handle = format!("{mark:#x}");
        must_run_dataplane_perf_cmd(&["tc", "filter", "add", "dev", dev, "egress", "protocol", "ip", "prio", "100", "handle", &handle, "fw", "action", "ok"]);
        must_run_dataplane_perf_cmd(&["tc", "filter", "add", "dev", dev, "egress", "protocol", "ip", "prio", "101", "matchall", "action", "ok"]);
        Marks { dev }
    }

    /// The packets with the mark and all others, so far.
    fn read(&self) -> (u64, u64) {
        // The plain output: tc's JSON for a fw filter is broken (6.1).
        let of = |prio: &str| {
            let out = std::process::Command::new("tc").args(["-s", "filter", "show", "dev", self.dev, "egress", "prio", prio]).output().expect("run tc");
            let text = String::from_utf8_lossy(&out.stdout);
            // "Sent 8520 bytes 60 pkt (dropped 0, ..."
            let sent = text.lines().filter_map(|line| line.trim().strip_prefix("Sent ")?.split_whitespace().nth(2)?.parse::<u64>().ok());
            sent.reduce(|a, b| a + b).unwrap_or_else(|| panic!("no counters of filter {prio} on {}: {text}", self.dev))
        };
        (of("100"), of("101"))
    }
}

/// Without the commands and modules these tests need, a reason.
fn missing() -> Option<String> {
    for command in ["ip", "tc"] {
        if veer_sys::cmdexec::look_path(command).is_none() {
            return Some(format!("{command} command is required"));
        }
    }
    for module in ["sch_cake", "cls_bpf", "cls_fw", "cls_matchall", "act_gact"] {
        let _ = std::process::Command::new("modprobe").arg(module).output();
        // Built in or loaded, or a build without module directories.
        if std::path::Path::new("/sys/module").exists() && !std::path::Path::new(&format!("/sys/module/{module}")).exists() {
            return Some(format!("module {module} is not available"));
        }
    }
    None
}

fn config(flow_cache: bool) -> Config {
    Config { kernel_tc_flow_cache_setting: Some(Box::new(flow_cache)), ..Default::default() }
}

/// The switch as the programs read it: the flag in nat_config_v4 and the
/// flow cache's setting.
fn switch(rt: &Tc) -> (bool, u32) {
    let coll = rt.coll();
    let nat: TcNATConfigValueV4 = coll.maps[KERNEL_NAT_CONFIG_MAP_NAME].lookup(&0u32).unwrap();
    let cache: TcFlowCacheStateV4 = coll.maps[KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME].lookup(&0u32).unwrap();
    (nat.pad0 & KERNEL_NAT_CONFIG_FLAG_MARK_LAN_SENDER != 0, cache.enabled)
}

fn reconcile(rt: &Tc, rule: &Rule) {
    let results = rt.reconcile(std::slice::from_ref(rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    let result = results.get(&rule.id).cloned().unwrap_or_default();
    assert!(result.running && result.engine == KERNEL_ENGINE_TC && result.error.is_empty(), "{result:?}, want running tc");
}

fn egress_nat_rule(t: &EgressNATIntegrationTopology, nat_type: &str, protocol: &str) -> Rule {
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
        1,
        protocol,
    )
}

/// Sends `count` datagrams of `size` bytes from `client_ns` to `target` and
/// waits for the answer of each; the answers it got.
fn udp_exchange(client_ns: &str, server_ns: &str, listen: &str, target: &str, size: usize, count: usize) -> usize {
    let listen = listen.to_string();
    let server = spawn_in_named_netns(server_ns, move || {
        let sock = UdpSocket::bind(&listen).expect("echo socket");
        sock.set_read_timeout(Some(Duration::from_millis(1500))).unwrap();
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let _ = sock.send_to(&buf[..n], from);
        }
    });
    let answers = in_named_netns(client_ns, || {
        std::thread::sleep(Duration::from_millis(100));
        let sock = UdpSocket::bind("0.0.0.0:0").expect("client socket");
        sock.connect(target).expect("connect");
        sock.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        let (payload, mut buf) = (vec![7u8; size], vec![0u8; 65536]);
        (0..count)
            .filter(|_| {
                sock.send(&payload).expect("send");
                sock.recv(&mut buf).is_ok_and(|n| n == size)
            })
            .count()
    });
    server.join().expect("echo server");
    answers
}

/// What a LAN host sends through the egress NAT carries its mark on the
/// uplink, with the flow cache and without, and none of it while no cake
/// asks; a later fragment is marked like the first.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_lan_sender_marks_egress_nat_packets() {
    if let Some(reason) = missing() {
        eprintln!("skipped: {reason}");
        return;
    }
    for nat_type in [EGRESS_NAT_TYPE_SYMMETRIC, EGRESS_NAT_TYPE_FULL_CONE] {
        for flow_cache in [true, false] {
            let case = format!("{nat_type}, flow cache {flow_cache}");
            let t = setup_egress_nat_integration_topology();
            seed_egress_nat_integration_neighbor(&t);
            let rt = Tc::new(&config(flow_cache));
            reconcile(&rt, &egress_nat_rule(&t, nat_type, "udp"));
            let marks = Marks::count(&t.uplink_host_if, mark_of(EGRESS_NAT_CLIENT_ADDR));
            let target = format!("{EGRESS_NAT_BACKEND_ADDR}:{EGRESS_NAT_PROBE_PORT}");
            let exchange = |size: usize| udp_exchange(&t.client_ns, &t.backend_ns, &target, &target, size, 60);

            // A cake that does not ask.
            put_cake(&t.uplink_host_if, false);
            rt.note_shaper_classifiers();
            assert_eq!(switch(&rt), (false, if flow_cache { TC_FLOW_CACHE_ON } else { 0 }), "{case}");
            assert!(exchange(100) >= 55, "{case}: answers");
            let (marked, other) = marks.read();
            assert!(marked == 0 && other >= 55, "{case}: {marked} marked and {other} other packets before a cake asked");

            put_cake(&t.uplink_host_if, true);
            rt.note_shaper_classifiers();
            assert_eq!(switch(&rt), (true, if flow_cache { TC_FLOW_CACHE_ON | TC_FLOW_CACHE_MARK_LAN_SENDER } else { 0 }), "{case}");
            let hits = || flow_cache_hits_for_test(&rt.coll().maps[KERNEL_DIAG_MAP_NAME]);
            let hits_before = hits();
            assert!(exchange(100) >= 55, "{case}: answers");
            let small = marks.read();
            let hits = hits() - hits_before;
            eprintln!("{case}: {} marked, {} other, {hits} cache hits", small.0, small.1 - other);
            assert!(small.0 >= 55 && small.1 == other, "{case}: {} marked and {} other packets", small.0, small.1 - other);
            assert_eq!(hits > 0, flow_cache, "{case}: {hits} cache hits");

            // Three fragments each.
            assert!(exchange(4000) >= 55, "{case}: answers to fragmented datagrams");
            let large = marks.read();
            eprintln!("{case}: {} marked fragments, {} other", large.0 - small.0, large.1 - small.1);
            assert!(large.0 - small.0 >= 165 && large.1 == small.1, "{case}: {} marked and {} other fragments", large.0 - small.0, large.1 - small.1);
        }
    }
}

/// The replies of a port forward are its LAN backend's upload: they carry
/// the backend's mark on the uplink.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_lan_sender_marks_port_forward_replies() {
    if let Some(reason) = missing() {
        eprintln!("skipped: {reason}");
        return;
    }
    for transparent in [false, true] {
        for flow_cache in [true, false] {
            let case = format!("transparent {transparent}, flow cache {flow_cache}");
            let t = setup_dataplane_perf_topology();
            seed_dataplane_perf_neighbors(&t);
            // The client's side is the uplink.
            put_cake(&t.client_host_if, true);
            let rt = Tc::new(&config(flow_cache));
            let rule = Rule {
                id: 1,
                in_interface: t.client_host_if.clone(),
                in_ip: DATAPLANE_PERF_FRONT_ADDR.into(),
                in_port: DATAPLANE_PERF_FRONT_PORT,
                out_interface: t.backend_host_if.clone(),
                out_ip: DATAPLANE_PERF_BACKEND_ADDR.into(),
                out_port: DATAPLANE_PERF_BACKEND_PORT,
                protocol: "udp".into(),
                transparent,
                enabled: true,
                engine_preference: RULE_ENGINE_KERNEL.into(),
                ..Default::default()
            };
            reconcile(&rt, &rule);
            assert!(switch(&rt).0, "{case}: the reconcile found the cake");
            let (up, down) = (
                Marks::count(&t.client_host_if, mark_of(DATAPLANE_PERF_BACKEND_ADDR)),
                Marks::count(&t.backend_host_if, mark_of(DATAPLANE_PERF_CLIENT_ADDR)),
            );
            let answers = udp_exchange(
                &t.client_ns,
                &t.backend_ns,
                &format!("{DATAPLANE_PERF_BACKEND_ADDR}:{DATAPLANE_PERF_BACKEND_PORT}"),
                &format!("{DATAPLANE_PERF_FRONT_ADDR}:{DATAPLANE_PERF_FRONT_PORT}"),
                100,
                60,
            );
            let (up, down) = (up.read(), down.read());
            eprintln!("{case}: {answers} answers, replies (marked, other) {up:?}, requests {down:?}");
            assert!(answers >= 55 && up.0 >= 55 && up.1 == 0, "{case}: {answers} answers, replies (marked, other) {up:?}");
            assert!(down.0 == 0 && down.1 >= 55, "{case}: requests (marked, other) {down:?}, want none marked");
        }
    }
}

/// The marks follow the cakes the kernel has: on with the first that asks,
/// off with the last, found again by a new runtime, gone with a link.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_lan_sender_marks_follow_the_cakes() {
    if let Some(reason) = missing() {
        eprintln!("skipped: {reason}");
        return;
    }
    let t = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&t);
    let rule = egress_nat_rule(&t, EGRESS_NAT_TYPE_SYMMETRIC, "tcp");
    const OFF: (bool, u32) = (false, TC_FLOW_CACHE_ON);
    const ON: (bool, u32) = (true, TC_FLOW_CACHE_ON | TC_FLOW_CACHE_MARK_LAN_SENDER);
    {
        let rt = Tc::new(&config(true));
        reconcile(&rt, &rule);
        assert_eq!(switch(&rt), OFF);
        let (uplink, bridge) = (put_cake(&t.uplink_host_if, true), put_cake(&t.bridge_if, true));
        rt.note_shaper_classifiers();
        assert_eq!(switch(&rt), ON);
        // Changed in place, a cake keeps the classifier.
        let options = tc::cake_options_attr(&CakeOptions { base_rate: 1_000_000, ..Default::default() }, false);
        netlink::qdisc_replace_root(link_index(&t.uplink_host_if), "cake", Some(options)).unwrap();
        assert!(lan_sender_classifier_attached(link_index(&t.uplink_host_if), uplink));
        // A later reconcile keeps the switch.
        reconcile(&rt, &rule);
        assert_eq!(switch(&rt), ON);
        netlink::qdisc_delete_root(link_index(&t.uplink_host_if), uplink).unwrap();
        rt.note_shaper_classifiers();
        assert_eq!(switch(&rt), ON, "another cake still asks");
        set_lan_sender_classifier(link_index(&t.bridge_if), bridge, false).unwrap();
        rt.note_shaper_classifiers();
        assert_eq!(switch(&rt), OFF);
        put_cake(&t.uplink_host_if, true);
    }
    // After a restart.
    let rt = Tc::new(&config(true));
    reconcile(&rt, &rule);
    assert_eq!(switch(&rt), ON);
    let uplink = link_index(&t.uplink_host_if);
    must_run_dataplane_perf_cmd(&["ip", "link", "del", &t.uplink_host_if]);
    rt.note_bridge_link(uplink, true, 0, false);
    assert!(!rt.lan_sender_marks.on());
}
