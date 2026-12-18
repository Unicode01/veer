//! Root tests of `kernel_idle_reply_linux` on the forwarding topology of the
//! plugin pipeline tests: the reply program a deleted port forward leaves on
//! its LAN interface goes with the rule while another rule keeps running,
//! and it stays for as long as a connection of another rule is keyed on that
//! interface.
//!
//! `#[ignore]`d: run them on the test box inside the wrapper of
//! docs/riir/CONVENTIONS.md section 6, one at a time (`--test-threads=1`).

use std::collections::BTreeSet;

use veer_ebpf::netlink as tcnl;

use crate::dataplane_perf_test_support::*;
use crate::kernel_dualstack_maps_linux::KERNEL_FLOWS_MAP_NAME_V4;
use crate::kernel_ipv6_maps_root_tests::{ipv4_probe, ipv4_rule, reconcile, topology};
use crate::kernel_runtime_linux::{
    TcFlowKeyV4, TcFlowValueV4, KERNEL_FLOW_FLAG_EGRESS_NAT, KERNEL_FLOW_FLAG_FRONT_ENTRY, KERNEL_FLOW_FLAG_FULL_NAT, KERNEL_REPLY_FILTER_PRIO,
};
use crate::kernel_tc_flow_cache_linux::prog_test_support::monotonic_now_ns_for_test;
use crate::model::{Config, Rule};

fn link_index(name: &str) -> i32 {
    std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex")).unwrap_or_else(|err| panic!("{name}: {err}")).trim().parse().expect("ifindex")
}

/// A port forward the other way round: its replies enter where the clients
/// of `ipv4_rule` are, so the two share no reply program.
fn opposite_rule(t: &DataplanePerfTopology) -> Rule {
    Rule {
        id: 2,
        in_interface: t.backend_host_if.clone(),
        in_ip: DATAPLANE_PERF_BACKEND_HOST.into(),
        in_port: DATAPLANE_PERF_FRONT_PORT + 7,
        out_interface: t.client_host_if.clone(),
        out_ip: DATAPLANE_PERF_CLIENT_ADDR.into(),
        out_source_ip: DATAPLANE_PERF_FRONT_ADDR.into(),
        ..ipv4_rule(t)
    }
}

/// The interfaces of the runtime's reply ingress positions.
fn reply_positions(rt: &Tc) -> BTreeSet<i64> {
    rt.attachments().iter().filter_map(|att| att.key()).filter(|key| key.is_reply_ingress()).map(|key| key.link_index).collect()
}

/// How many IPv4 reply filters the kernel has on an interface's ingress.
/// Through tcx (Linux 6.6 and later) there are none, only links.
fn reply_filters(name: &str) -> usize {
    let filters = tcnl::filter_list(link_index(name), tcnl::HANDLE_MIN_INGRESS).unwrap_or_else(|err| panic!("{name}: list filters: {err}"));
    filters.iter().filter(|f| f.bpf.as_ref().is_some_and(|b| b.priority == KERNEL_REPLY_FILTER_PRIO)).count()
}

fn steady(rt: &Tc, rules: &[Rule], context: &str) {
    reconcile(rt, rules, context);
    let view = rt.snapshot_runtime_view_with_force(true);
    assert!(view.last_reconcile_mode == "steady" && !view.degraded, "{context}: view = {view:?}, want steady and not degraded");
}

#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_reply_program_goes_with_the_last_port_forward_of_its_interface() {
    let t = topology();
    let (lan, wan) = (link_index(&t.backend_host_if) as i64, link_index(&t.client_host_if) as i64);
    let rt = Tc::new(&Config::default());
    let (forward, other) = (ipv4_rule(&t), opposite_rule(&t));
    let both = [forward.clone(), other.clone()];
    reconcile(&rt, &both, "both rules");
    assert_eq!(reply_positions(&rt), BTreeSet::from([lan, wan]), "reply programs of both rules");
    ipv4_probe(&t, "both rules");
    let filters_before = reply_filters(&t.backend_host_if);

    // The connection of the probe belongs to the deleted rule, and its flow
    // entries go with the rule.
    let remaining = [other.clone()];
    reconcile(&rt, &remaining, "the port forward deleted");
    assert_eq!(reply_positions(&rt), BTreeSet::from([wan]), "the LAN interface keeps no reply program");
    assert_eq!(reply_filters(&t.backend_host_if), 0, "reply filters on the LAN interface, {filters_before} before");
    assert!(rt.0.state.lock().unplanned_replies.is_empty(), "nothing is left to check");
    steady(&rt, &remaining, "the port forward deleted, again");

    // It comes back with the next port forward.
    reconcile(&rt, &both, "the port forward added again");
    assert_eq!(reply_positions(&rt), BTreeSet::from([lan, wan]), "reply programs of both rules, again");
    ipv4_probe(&t, "the port forward added again");
}

#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_reply_program_stays_while_connections_need_it() {
    let t = topology();
    let (lan, wan) = (link_index(&t.backend_host_if) as i64, link_index(&t.client_host_if) as i64);
    let rt = Tc::new(&Config::default());
    let (forward, other) = (ipv4_rule(&t), opposite_rule(&t));
    reconcile(&rt, &[forward, other.clone()], "both rules");

    // A connection of the rule that stays whose replies enter on the LAN
    // interface, as after a rule moved to another interface. The front entry
    // alone, keyed on the same interface, needs no reply program.
    let addr = |text: &str| u32::from(text.parse::<std::net::Ipv4Addr>().expect("address"));
    let now = monotonic_now_ns_for_test();
    let front = TcFlowValueV4 {
        rule_id: other.id as u32,
        client_addr: addr(DATAPLANE_PERF_CLIENT_ADDR),
        client_port: 50123,
        front_addr: addr("198.51.100.7"),
        front_port: 443,
        nat_addr: addr(DATAPLANE_PERF_BACKEND_HOST),
        nat_port: 40123,
        in_if_index: lan as u32,
        flags: KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_EGRESS_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY,
        last_seen_ns: now,
        session_id: 91,
        ..Default::default()
    };
    let front_key = TcFlowKeyV4 {
        if_index: lan as u32,
        src_addr: front.client_addr,
        dst_addr: front.front_addr,
        src_port: front.client_port,
        dst_port: front.front_port,
        proto: 17,
        pad: [0; 3],
    };
    let reply = TcFlowValueV4 { flags: front.flags & !KERNEL_FLOW_FLAG_FRONT_ENTRY, ..front };
    let reply_key = TcFlowKeyV4 { src_addr: front.front_addr, dst_addr: front.nat_addr, src_port: front.front_port, dst_port: front.nat_port, ..front_key };
    {
        let coll = rt.coll();
        let flows = &coll.maps[KERNEL_FLOWS_MAP_NAME_V4];
        flows.put(&front_key, &front).expect("write the front entry");
        flows.put(&reply_key, &reply).expect("write the reply entry");
    }

    let remaining = [other];
    reconcile(&rt, &remaining, "the port forward deleted");
    assert_eq!(reply_positions(&rt), BTreeSet::from([lan, wan]), "a connection still needs the reply program");
    let waiting: BTreeSet<i64> = rt.0.state.lock().unplanned_replies.iter().map(|key| key.link_index).collect();
    assert_eq!(waiting, BTreeSet::from([lan]), "the position to check again");
    steady(&rt, &remaining, "the port forward deleted, again");

    let maintain = |context: &str| {
        rt.0.state.lock().maintenance_state.force_full = true;
        rt.maintain_runtime().unwrap_or_else(|err| panic!("{context}: {err:#}"));
    };
    maintain("maintenance with the connection open");
    assert_eq!(reply_positions(&rt), BTreeSet::from([lan, wan]), "maintenance keeps it while the connection is there");

    rt.coll().maps[KERNEL_FLOWS_MAP_NAME_V4].delete(&reply_key).expect("end the connection");
    maintain("maintenance after the connection");
    assert_eq!(reply_positions(&rt), BTreeSet::from([wan]), "maintenance detaches it once the connection is gone");
    assert_eq!(reply_filters(&t.backend_host_if), 0, "reply filters on the LAN interface");
    steady(&rt, &remaining, "after the connection");
}
