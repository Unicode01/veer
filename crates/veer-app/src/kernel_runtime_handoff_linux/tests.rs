//! kernel_runtime_handoff_linux_test.go and the retention of the TC, XDP and
//! ordered runtimes.

use std::sync::Arc;

use super::*;
use crate::kernel_runtime::KernelRuleRuntime;
use crate::kernel_runtime_chain_linux::OrderedKernelRuntimeEntry;
use crate::kernel_runtime_linux::{new_tc_kernel_rule_runtime, KernelFlowPurgeTarget};
use crate::kernel_runtime_xdp_linux::new_xdp_kernel_rule_runtime;

// TestActiveOwnerRulesMatchEgressNATRejectsConfigurationChanges.
#[test]
#[ignore = "RIIR-NEEDS(3b-7): activeOwnerRulesMatchEgressNAT and buildEgressNATSyntheticRule (egress_nat.go)"]
fn active_owner_rules_match_egress_nat_rejects_configuration_changes() {
    let item = EgressNAT { id: 10, protocol: "tcp+udp".into(), enabled: true, ..Default::default() };
    assert!(!active_owner_rules_match_egress_nat(&[], &item));
}

fn port_rule(id: i64, owner: i64, kind: &str, in_port: i64, out_port: i64, protocol: &str) -> Rule {
    Rule {
        id,
        in_interface: "vmbr0".into(),
        in_ip: "198.51.100.10".into(),
        in_port,
        out_interface: "vmbr1".into(),
        out_ip: "192.0.2.6".into(),
        out_port,
        protocol: protocol.into(),
        kernel_log_kind: kind.into(),
        kernel_log_owner_id: owner,
        ..Default::default()
    }
}

#[test]
fn active_owner_rules_match_rule_needs_every_protocol_variant() {
    let owner = Rule { id: 7, protocol: "tcp+udp".into(), ..port_rule(7, 0, "", 2222, 22, "tcp+udp") };
    let tcp = port_rule(7, 0, "", 2222, 22, "tcp");
    let udp = port_rule(8, 7, "", 2222, 22, "udp");
    assert!(active_owner_rules_match_rule(&[tcp.clone(), udp.clone()], &owner));
    assert!(!active_owner_rules_match_rule(&[tcp.clone()], &owner), "one variant missing");
    assert!(!active_owner_rules_match_rule(&[tcp.clone(), tcp.clone()], &owner), "a duplicate variant");
    let mut moved = udp.clone();
    moved.out_ip = "192.0.2.7".into();
    assert!(!active_owner_rules_match_rule(&[tcp.clone(), moved], &owner), "the dataplane changed");
    assert!(!active_owner_rules_match_rule(&[], &owner));
    assert!(!active_owner_rules_match_rule(&[tcp], &Rule { protocol: "icmp".into(), ..owner }));
    assert_eq!(kernel_protocol_variants("tcp+udp"), &["tcp", "udp"]);
    assert!(kernel_protocol_variants("sctp").is_empty());
}

fn range(protocol: &str) -> PortRange {
    PortRange {
        id: 3,
        in_interface: "vmbr0".into(),
        in_ip: "198.51.100.10".into(),
        start_port: 1000,
        end_port: 1001,
        out_interface: "vmbr1".into(),
        out_ip: "192.0.2.6".into(),
        out_start_port: 2000,
        protocol: protocol.into(),
        ..Default::default()
    }
}

#[test]
fn active_owner_rules_match_range_needs_every_port_and_variant() {
    let pr = range("tcp");
    let rules = vec![port_rule(10, 3, WORKER_KIND_RANGE, 1000, 2000, "tcp"), port_rule(11, 3, WORKER_KIND_RANGE, 1001, 2001, "tcp")];
    assert!(active_owner_rules_match_range(&rules, &pr));
    assert!(!active_owner_rules_match_range(&rules[..1], &pr), "a port missing");
    let shifted = vec![rules[0].clone(), port_rule(11, 3, WORKER_KIND_RANGE, 1001, 2002, "tcp")];
    assert!(!active_owner_rules_match_range(&shifted, &pr), "an out port shifted");
    let dup = vec![rules[0].clone(), rules[0].clone()];
    assert!(!active_owner_rules_match_range(&dup, &pr), "a duplicate port");
    let wrong_proto = vec![rules[0].clone(), port_rule(11, 3, WORKER_KIND_RANGE, 1001, 2001, "udp")];
    assert!(!active_owner_rules_match_range(&wrong_proto, &pr), "a protocol outside the range");
    let both = range("tcp+udp");
    let mut four = rules.clone();
    four.push(port_rule(12, 3, WORKER_KIND_RANGE, 1000, 2000, "udp"));
    four.push(port_rule(13, 3, WORKER_KIND_RANGE, 1001, 2001, "udp"));
    assert!(active_owner_rules_match_range(&four, &both));
    let mut transparent = pr.clone();
    transparent.transparent = true;
    assert!(!active_owner_rules_match_range(&rules, &transparent));
    let mut empty = pr;
    empty.end_port = 999;
    assert!(!active_owner_rules_match_range(&rules, &empty));
}

fn prepared(rule: Rule) -> PreparedKernelRule {
    PreparedKernelRule { rule, ..Default::default() }
}

#[test]
fn tc_runtime_retains_the_kernel_rules_of_an_owner() {
    let rt = new_tc_kernel_rule_runtime(None);
    let range_rules = vec![port_rule(10, 3, WORKER_KIND_RANGE, 1000, 2000, "tcp"), port_rule(11, 3, WORKER_KIND_RANGE, 1001, 2001, "tcp")];
    let rule = port_rule(7, 0, "", 2222, 22, "tcp");
    {
        let mut st = rt.state.lock();
        st.prepared_rules = range_rules.iter().cloned().chain([rule.clone()]).map(prepared).collect();
    }
    let retainer = rt.as_handoff_retention().unwrap();
    let (candidates, ok) = retainer.retained_kernel_range_candidates(&range("tcp"));
    assert!(ok);
    assert_eq!(candidates.iter().map(|r| r.id).collect::<Vec<_>>(), vec![10, 11]);
    let (candidates, ok) = retainer.retained_kernel_rule_candidates(&rule);
    assert!(ok && candidates.len() == 1 && candidates[0].id == 7);
    let mut changed = rule.clone();
    changed.out_port = 23;
    assert!(!retainer.retained_kernel_rule_candidates(&changed).1);
    assert!(collect_prepared_kernel_owner_rules(&[], WORKER_KIND_RANGE, 3).is_empty());
    assert!(collect_prepared_kernel_owner_rules(&rt.state.lock().prepared_rules, WORKER_KIND_RANGE, 0).is_empty());

    // The candidate rules for rule ID stabilization are the prepared rules.
    let snapshot = rt.as_rule_id_snapshot().unwrap().snapshot_kernel_candidate_rules();
    assert_eq!(snapshot.iter().map(|r| r.id).collect::<Vec<_>>(), vec![10, 11, 7]);
}

#[test]
fn xdp_runtime_keeps_no_egress_nat_and_retains_rules() {
    let rt = new_xdp_kernel_rule_runtime(None);
    let rule = port_rule(7, 0, "", 2222, 22, "tcp");
    rt.state.lock().prepared_rules = vec![crate::kernel_runtime_xdp_linux::PreparedXDPKernelRule { rule: rule.clone(), ..Default::default() }];
    let retainer = rt.as_handoff_retention().unwrap();
    assert!(retainer.retained_kernel_rule_candidates(&rule).1);
    assert!(!retainer.retained_kernel_egress_nat_candidates(&EgressNAT { id: 1, ..Default::default() }).1);
    assert_eq!(rt.as_rule_id_snapshot().unwrap().snapshot_kernel_candidate_rules().len(), 1);
}

#[test]
fn ordered_runtime_asks_its_engines_in_order() {
    let tc = Arc::new(new_tc_kernel_rule_runtime(None));
    let xdp = Arc::new(new_xdp_kernel_rule_runtime(None));
    let rule = port_rule(7, 0, "", 2222, 22, "tcp");
    tc.state.lock().prepared_rules = vec![prepared(rule.clone())];
    xdp.state.lock().prepared_rules =
        vec![crate::kernel_runtime_xdp_linux::PreparedXDPKernelRule { rule: port_rule(9, 0, "", 80, 80, "udp"), ..Default::default() }];
    let ordered = crate::kernel_runtime_chain_linux::OrderedKernelRuleRuntime::with_entries(vec![
        OrderedKernelRuntimeEntry { name: "xdp".into(), rt: xdp.clone() as Arc<dyn KernelRuleRuntime> },
        OrderedKernelRuntimeEntry { name: "tc".into(), rt: tc.clone() as Arc<dyn KernelRuleRuntime> },
    ]);
    let (candidates, ok) = ordered.as_handoff_retention().unwrap().retained_kernel_rule_candidates(&rule);
    assert!(ok && candidates[0].id == 7, "the TC engine retains it");
    assert!(!ordered.as_handoff_retention().unwrap().retained_kernel_range_candidates(&range("tcp")).1);
    let all = ordered.as_rule_id_snapshot().unwrap().snapshot_kernel_candidate_rules();
    assert_eq!(all.iter().map(|r| r.id).collect::<Vec<_>>(), vec![9, 7]);
}

#[test]
fn handoff_metadata_records_the_prepared_rules_and_pending_purges() {
    let rt = new_tc_kernel_rule_runtime(None);
    let mut st = rt.state.lock();
    st.prepared_rules = vec![prepared(port_rule(7, 0, "", 2222, 22, "tcp"))];
    st.flow_purge_retry.add(&[KernelFlowPurgeTarget { rule_id: 9, rule_revision: 3, if_index: 0 }].into());
    let meta = st.hot_restart_metadata_with_rule_state(KernelHotRestartMetadata::default());
    assert_eq!(meta.candidate_rules.len(), 1);
    assert_eq!(meta.candidate_rules.as_slice()[0].rule_id, 7);
    assert_eq!(meta.pending_flow_purges.len(), 1);
    assert_eq!(meta.pending_flow_purges.as_slice()[0].rule_id, 9);
}
