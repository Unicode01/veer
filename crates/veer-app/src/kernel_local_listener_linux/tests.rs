use super::*;

use crate::dataplane_policy::EgressTarget;
use crate::kernel_runtime_linux::{load_embedded_kernel_collection_spec_with_settings, TcRuleValueV4, EMBEDDED_FORWARD_TC_OBJECT, KERNEL_RULE_FLAG_DROP};
use veer_sys::netlink::{LinkAttrs, LinkKind};

fn link(index: i32, master: i32, bridge: bool) -> Link {
    let kind = if bridge { LinkKind::Bridge(Default::default()) } else { LinkKind::Device };
    Link::new(LinkAttrs { index, master_index: master, name: format!("if{index}"), ..Default::default() }, kind)
}

#[test]
fn the_object_splits_into_the_core_and_the_listener_programs() {
    if EMBEDDED_FORWARD_TC_OBJECT.is_empty() {
        eprintln!("skipped: forward-tc-bpf.o was not embedded");
        return;
    }
    let settings = KernelLoadSettings::traffic_stats(true);
    let core = load_embedded_kernel_collection_spec_with_settings(settings).unwrap();
    assert!(!core.programs.contains_key(KERNEL_LOCAL_LISTENER_PROGRAM_NAME) && !core.programs.contains_key(KERNEL_LOCAL_LISTENER_REPLY_PROGRAM_NAME));
    assert!(!core.maps.contains_key(KERNEL_LOCAL_CONNS_MAP_NAME) && core.maps[KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME].max_entries > TC_LOCAL_LISTENER_CHAIN_INDEX);
    let listener = local_listener_spec(load_embedded_kernel_object_spec(settings).unwrap()).unwrap();
    assert_eq!(listener.programs.keys().collect::<Vec<_>>(), [KERNEL_LOCAL_LISTENER_PROGRAM_NAME, KERNEL_LOCAL_LISTENER_REPLY_PROGRAM_NAME]);
    // All it uses besides its own table is the core's.
    for name in listener.maps.keys().filter(|name| *name != KERNEL_LOCAL_CONNS_MAP_NAME) {
        assert!(core.maps.contains_key(name), "map {name} is not the core's");
    }
    // It goes back to the core's programs for what no listener takes.
    for name in ["egress_targets_v4", "tc_egress_nat_new_chain_v4", "tc_prog_chain_v4"] {
        assert!(listener.maps.contains_key(name), "no map {name}");
    }
}

#[test]
fn replies_are_counted_on_the_lan_interfaces() {
    let nat = |index: i64, flags: u16| PreparedKernelRule {
        in_if_index: index,
        value: TcRuleValueV4 { flags, ..Default::default() },
        ..Default::default()
    };
    let links = [link(1, 0, false), link(2, 10, false), link(3, 10, false), link(4, 11, false), link(10, 0, true), link(11, 0, false)];
    let prepared = [
        nat(2, KERNEL_RULE_FLAG_EGRESS_NAT),
        nat(3, KERNEL_RULE_FLAG_EGRESS_NAT),
        // Not a bridge's port: its own egress hook.
        nat(4, KERNEL_RULE_FLAG_EGRESS_NAT),
        // A port forward, and an interface that is gone.
        nat(1, 0),
        nat(99, KERNEL_RULE_FLAG_EGRESS_NAT),
    ];
    assert_eq!(local_listener_reply_interfaces(&prepared, &links), BTreeSet::from([4, 10]));
    assert!(local_listener_reply_interfaces(&[], &links).is_empty());
}

#[test]
fn routing_rules_are_told_from_others() {
    let [output, input] = local_listener_rules();
    assert!(is_local_listener_rule(&output) && is_local_listener_rule(&input));
    assert_eq!((output.iif_name.as_str(), output.table), ("lo", RT_TABLE_MAIN));
    assert!(output.priority < input.priority, "the rule for this host's own packets comes first");
    assert!(same_rule(&input, &input) && !same_rule(&input, &output));
    // Another mark at the same priority, and the mark at another one.
    let mut other = local_listener_rules()[1].clone();
    other.mark = 0x7665_0001;
    assert!(!is_local_listener_rule(&other));
    let mut other = local_listener_rules()[1].clone();
    other.priority = 100;
    assert!(!is_local_listener_rule(&other));
}

#[test]
fn connections_count_until_both_sides_closed_or_evicted() {
    let now = 2 * LOCAL_CONN_ACTIVE_NS;
    let conn = |flags: u32, last_seen_ns: u64| LocalConnValueV4 { flags, last_seen_ns, ..Default::default() };
    assert!(local_conn_active(&conn(0, now), now));
    assert!(local_conn_active(&conn(0x2, now), now) && local_conn_active(&conn(0x4, now), now), "one side closed");
    assert!(!local_conn_active(&conn(LOCAL_CONN_CLOSING, now), now));
    assert!(!local_conn_active(&conn(LOCAL_CONN_EVICTED, now), now));
    assert!(!local_conn_active(&conn(0, now - LOCAL_CONN_ACTIVE_NS), now), "idle");
    // The program's clock may be ahead of ours.
    assert!(local_conn_active(&conn(0, now + 5), now));
}

#[test]
fn status_names_what_keeps_the_listener_from_its_connections() {
    let target = |port: u16, flags: u16| PreparedEgressTarget {
        target: EgressTarget { egress_id: 2, tcp_listener_port: port, ..Default::default() },
        value: TcRuleValueV4 { flags, ..Default::default() },
        ..Default::default()
    };
    let mut listeners = LocalListeners::default();
    assert_eq!(listeners.status(&target(0, 0), 0), None);
    let status = listeners.status(&target(7893, KERNEL_RULE_FLAG_DROP), 0).unwrap();
    assert_eq!((status.status.as_str(), status.error.as_str()), (EGRESS_TARGET_STATUS_DOWN, "the target is down"));
    listeners.error = "load the listener programs".into();
    let status = listeners.status(&target(7893, 0), 0).unwrap();
    assert_eq!((status.status.as_str(), status.error.as_str()), (EGRESS_TARGET_STATUS_DOWN, "load the listener programs"));
}
