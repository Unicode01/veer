//! Port of procmgr_kernel_failures_test.go, procmgr_pressure_policy_test.go,
//! procmgr_range_planning_test.go, kernel_fallback_retry_test.go,
//! kernel_retry_log_test.go and the kernel planning half of
//! port_validation_test.go's TestPortRangeTargetBounds (its API validation
//! half tests api_validation.go, 3d-2). The differential cases against Go are
//! in tests/procmgr_fixtures.rs.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::*;
use crate::kernel_runtime::{
    empty_kernel_rule_stats_snapshot, KernelRuleApplyResult, KernelRuleRuntime, KernelRuleStatsSnapshot, KernelRuleSupportRuntime, KERNEL_ENGINE_TC,
};

/// Go `countingKernelSupportRuntime`.
#[derive(Default)]
pub(crate) struct CountingKernelSupportRuntime {
    pub support_calls: AtomicUsize,
}

impl KernelRuleRuntime for CountingKernelSupportRuntime {
    fn available(&self) -> (bool, String) {
        (true, "counting kernel runtime".into())
    }
    fn reconcile(&self, _rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        Ok(KernelRuleApplyResults::new())
    }
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        Ok(empty_kernel_rule_stats_snapshot())
    }
    fn maintain(&self) -> Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        BTreeMap::new()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
    fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
        Some(self)
    }
}

impl KernelRuleSupportRuntime for CountingKernelSupportRuntime {
    fn supports_rule(&self, _rule: &Rule) -> (bool, String) {
        self.support_calls.fetch_add(1, Ordering::SeqCst);
        (true, String::new())
    }
}

/// Go `benchmarkPortRange`.
pub(crate) fn benchmark_port_range(id: i64, start_port: i64, width: i64, protocol: &str) -> PortRange {
    PortRange {
        id,
        in_interface: "eno1".into(),
        in_ip: "198.19.0.1".into(),
        start_port,
        end_port: start_port + width - 1,
        out_interface: "eno2".into(),
        out_ip: "203.0.113.20".into(),
        out_start_port: 30000,
        protocol: protocol.into(),
        remark: "benchmark".into(),
        enabled: true,
        ..Default::default()
    }
}

fn owner(kind: &str, id: i64) -> Owner {
    Owner { kind: kind.into(), id }
}

fn candidate(kind: &str, id: i64, rule_id: i64) -> KernelCandidateRule {
    KernelCandidateRule { owner: owner(kind, id), rule: Rule { id: rule_id, ..Default::default() } }
}

fn kernel_plan() -> RuleDataplanePlan {
    RuleDataplanePlan { effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() }
}

fn plans(ids: &[i64]) -> Plans {
    ids.iter().map(|id| (*id, kernel_plan())).collect()
}

fn previous(ids: &[i64]) -> BTreeMap<i64, bool> {
    ids.iter().map(|id| (*id, true)).collect()
}

fn pressure(level: KernelRuntimePressureLevel, reason: &str) -> KernelRuntimePressureSnapshot {
    KernelRuntimePressureSnapshot { level, active: true, reason: reason.into(), ..Default::default() }
}

fn engine(plans: &Plans, id: i64) -> &str {
    plans.get(&id).map(|plan| plan.effective_engine.as_str()).unwrap_or("")
}

// TestCollectKernelOwnerFailuresAggregatesAndDeduplicatesReasons.
#[test]
fn collect_kernel_owner_failures_aggregates_and_deduplicates_reasons() {
    let o = owner(WORKER_KIND_RULE, 18);
    let candidates = [candidate(WORKER_KIND_RULE, 18, 101), candidate(WORKER_KIND_RULE, 18, 102)];
    let results = KernelRuleApplyResults::from([
        (101, KernelRuleApplyResult::error(r#"xdp: xdp dataplane outbound bridge support requires experimental feature "bridge_xdp""#)),
        (
            102,
            KernelRuleApplyResult::error(
                r#"xdp: xdp dataplane outbound bridge support requires experimental feature "bridge_xdp"; tc: resolve outbound path on "vmbr1": no forwarding database entry matched the backend MAC"#,
            ),
        ),
    ]);
    let failures = collect_kernel_owner_failures(&candidates, &results, None);
    assert_eq!(
        failures[&o],
        r#"xdp: xdp dataplane outbound bridge support requires experimental feature "bridge_xdp"; tc: resolve outbound path on "vmbr1": no forwarding database entry matched the backend MAC"#
    );
}

// TestCollectKernelOwnerFailuresSkipsRunningEntries.
#[test]
fn collect_kernel_owner_failures_skips_running_entries() {
    let o = owner(WORKER_KIND_RANGE, 2);
    let candidates = [candidate(WORKER_KIND_RANGE, 2, 201), candidate(WORKER_KIND_RANGE, 2, 202)];
    let results = KernelRuleApplyResults::from([
        (201, KernelRuleApplyResult::running(KERNEL_ENGINE_TC)),
        (202, KernelRuleApplyResult::error(r#"tc: resolve outbound path on "vmbr2": no forwarding database entry matched the backend MAC"#)),
    ]);
    let failures = collect_kernel_owner_failures(&candidates, &results, None);
    assert_eq!(failures[&o], r#"tc: resolve outbound path on "vmbr2": no forwarding database entry matched the backend MAC"#);
}

#[test]
fn collect_kernel_owner_failures_reports_missing_results_and_errors() {
    let candidates = [candidate(WORKER_KIND_RULE, 1, 11), candidate(WORKER_KIND_RANGE, 2, 21)];
    let failures = collect_kernel_owner_failures(&candidates, &KernelRuleApplyResults::new(), None);
    assert_eq!(failures[&owner(WORKER_KIND_RULE, 1)], "kernel dataplane did not report a running state");
    let failures = collect_kernel_owner_failures(&candidates, &KernelRuleApplyResults::new(), Some(&anyhow!("attach failed; attach failed")));
    assert_eq!(failures.len(), 2);
    assert_eq!(failures[&owner(WORKER_KIND_RANGE, 2)], "attach failed");
    assert_eq!(split_kernel_failure_reason("  ;  "), vec![";".to_string()]);
    assert!(split_kernel_failure_reason("   ").is_empty());
}

// TestApplyKernelPressurePolicyHoldPreservesPreviousOwners.
#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn pressure_hold_preserves_previous_owners() {
    let candidates = [candidate(WORKER_KIND_RULE, 1, 101), candidate(WORKER_KIND_RULE, 2, 102), candidate(WORKER_KIND_RANGE, 3, 103)];
    let mut rule_plans = plans(&[1, 2]);
    let mut range_plans = plans(&[3]);
    apply_kernel_pressure_policy(
        &pressure(KernelRuntimePressureLevel::Hold, "kernel dataplane pressure: hold"),
        &candidates,
        &previous(&[1]),
        &BTreeMap::new(),
        &mut rule_plans,
        &mut range_plans,
    );
    assert_eq!(engine(&rule_plans, 1), RULE_ENGINE_KERNEL, "hold pressure moved the previous rule owner");
    assert_eq!(engine(&rule_plans, 2), RULE_ENGINE_FALLBACK, "hold pressure kept the new rule owner");
    assert_eq!(engine(&range_plans, 3), RULE_ENGINE_FALLBACK, "hold pressure kept the new range owner");
    assert_eq!(rule_plans[&2].fallback_reason, "kernel dataplane pressure: hold");
}

// TestApplyKernelPressurePolicyShedFallsBackStableSubset.
#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn pressure_shed_falls_back_stable_subset() {
    let mut candidates: Vec<_> = [101, 105, 106, 107, 108, 109].iter().map(|id| candidate(WORKER_KIND_RULE, 1, *id)).collect();
    candidates.extend([candidate(WORKER_KIND_RULE, 2, 102), candidate(WORKER_KIND_RULE, 3, 103), candidate(WORKER_KIND_RULE, 4, 104)]);
    let mut rule_plans = plans(&[1, 2, 3, 4]);
    let mut range_plans = Plans::new();
    apply_kernel_pressure_policy(
        &pressure(KernelRuntimePressureLevel::Shed, "kernel dataplane pressure: shed"),
        &candidates,
        &previous(&[1, 2, 3, 4]),
        &BTreeMap::new(),
        &mut rule_plans,
        &mut range_plans,
    );
    assert_eq!(engine(&rule_plans, 1), RULE_ENGINE_KERNEL, "shed pressure moved the heavy owner");
    assert_eq!(engine(&rule_plans, 2), RULE_ENGINE_KERNEL, "shed pressure moved rule 2 before the target was met");
    for id in [3, 4] {
        assert_eq!(engine(&rule_plans, id), RULE_ENGINE_FALLBACK, "shed pressure kept rule {id}");
    }
}

// TestApplyKernelPressurePolicyShedDropsNewOwnersBeforePreviousOnes.
#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn pressure_shed_drops_new_owners_before_previous_ones() {
    let candidates = [candidate(WORKER_KIND_RULE, 1, 101), candidate(WORKER_KIND_RULE, 1, 102), candidate(WORKER_KIND_RULE, 2, 103)];
    let mut rule_plans = plans(&[1, 2]);
    let mut range_plans = Plans::new();
    apply_kernel_pressure_policy(
        &pressure(KernelRuntimePressureLevel::Shed, "kernel dataplane pressure: shed"),
        &candidates,
        &previous(&[1]),
        &BTreeMap::new(),
        &mut rule_plans,
        &mut range_plans,
    );
    assert_eq!(engine(&rule_plans, 1), RULE_ENGINE_KERNEL);
    assert_eq!(engine(&rule_plans, 2), RULE_ENGINE_FALLBACK);
}

// TestKernelPressureShedTargetEntries.
#[test]
fn kernel_pressure_shed_target_entries_is_a_quarter() {
    let info = |id, entries| KernelPressureOwnerInfo { owner: owner(WORKER_KIND_RULE, id), previous: false, entries };
    assert_eq!(kernel_pressure_shed_target_entries(&[info(1, 5), info(2, 1), info(3, 1), info(4, 1)]), 2);
    assert_eq!(kernel_pressure_shed_target_entries(&[info(1, 1)]), 1);
    assert_eq!(kernel_pressure_shed_target_entries(&[]), 0);
    assert_eq!(kernel_pressure_shed_target_entries(&[info(1, 2)]), 1);
}

// TestCollectKernelPressureOwnersAggregatesEntries.
#[test]
fn collect_kernel_pressure_owners_aggregates_entries() {
    let candidates = [candidate(WORKER_KIND_RULE, 1, 101), candidate(WORKER_KIND_RULE, 1, 102), candidate(WORKER_KIND_RANGE, 2, 201)];
    let owners = collect_kernel_pressure_owners(&candidates, &previous(&[1]), &previous(&[2]), &plans(&[1]), &plans(&[2]));
    assert_eq!(owners.len(), 2);
    assert_eq!((owners[0].owner.kind.as_str(), owners[0].entries), (WORKER_KIND_RANGE, 1));
    assert_eq!((owners[1].owner.kind.as_str(), owners[1].entries), (WORKER_KIND_RULE, 2));
}

// TestApplyKernelPressurePolicyFullFallsBackAllOwners.
#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn pressure_full_falls_back_all_owners() {
    let candidates = [candidate(WORKER_KIND_RULE, 1, 101), candidate(WORKER_KIND_RANGE, 2, 102)];
    let mut rule_plans = plans(&[1]);
    let mut range_plans = plans(&[2]);
    apply_kernel_pressure_policy(
        &pressure(KernelRuntimePressureLevel::Full, "kernel dataplane pressure: full"),
        &candidates,
        &previous(&[1]),
        &previous(&[2]),
        &mut rule_plans,
        &mut range_plans,
    );
    assert_eq!(engine(&rule_plans, 1), RULE_ENGINE_FALLBACK);
    assert_eq!(engine(&range_plans, 2), RULE_ENGINE_FALLBACK);
    // An inactive snapshot changes nothing; an active one without a level
    // holds, with the default reason.
    let mut rule_plans = plans(&[1]);
    apply_kernel_pressure_policy(&KernelRuntimePressureSnapshot::default(), &candidates, &BTreeMap::new(), &BTreeMap::new(), &mut rule_plans, &mut Plans::new());
    assert_eq!(engine(&rule_plans, 1), RULE_ENGINE_KERNEL);
    let snapshot = KernelRuntimePressureSnapshot { active: true, ..Default::default() };
    apply_kernel_pressure_policy(&snapshot, &candidates, &BTreeMap::new(), &BTreeMap::new(), &mut rule_plans, &mut Plans::new());
    assert_eq!(rule_plans[&1].fallback_reason, "kernel dataplane pressure");
}

// TestBuildKernelCandidateRulesSamplesRangeEligibilityPerProtocol.
#[test]
fn build_kernel_candidate_rules_samples_range_eligibility_per_protocol() {
    let rt = Arc::new(CountingKernelSupportRuntime::default());
    let planner = new_rule_dataplane_planner(Some(rt.clone()), RULE_ENGINE_KERNEL);
    let pr = benchmark_port_range(1, 10000, 32, "tcp+udp");
    let (candidates, _, range_plans) = build_kernel_candidate_rules(&[], &[pr.clone()], &planner, 65536);
    assert_eq!(rt.support_calls.load(Ordering::SeqCst), 2, "SupportsRule() calls");
    assert_eq!(candidates.len(), 64);
    assert_eq!(range_plans[&pr.id].effective_engine, RULE_ENGINE_KERNEL);
    // Synthetic ids from 1, ports and protocols in order, owner annotated.
    assert_eq!(candidates[0].rule.id, 1);
    assert_eq!((candidates[1].rule.in_port, candidates[1].rule.protocol.as_str(), candidates[1].rule.out_port), (10000, "udp", 30000));
    assert_eq!((candidates[63].rule.in_port, candidates[63].rule.out_port), (10031, 30031));
    assert_eq!((candidates[5].rule.kernel_log_kind.as_str(), candidates[5].rule.kernel_log_owner_id), (WORKER_KIND_RANGE, 1));
}

// TestBuildKernelCandidateRulesReservesRetainedEntriesBeforePlanning.
#[test]
fn build_kernel_candidate_rules_reserves_retained_entries_before_planning() {
    let rt = Arc::new(CountingKernelSupportRuntime::default());
    let planner = new_rule_dataplane_planner(Some(rt), RULE_ENGINE_KERNEL);
    let rule = Rule {
        id: 1,
        in_interface: "eno1".into(),
        in_ip: "192.0.2.10".into(),
        in_port: 10022,
        out_interface: "vmbr1".into(),
        out_ip: "198.51.100.10".into(),
        out_port: 22,
        protocol: "tcp".into(),
        enabled: true,
        engine_preference: RULE_ENGINE_KERNEL.into(),
        ..Default::default()
    };
    let (candidates, rule_plans, _) = build_kernel_candidate_rules_with_reserved_entries(&[rule.clone()], &[], &planner, 1, 1);
    assert!(candidates.is_empty(), "the retained entry consumes the fixed capacity");
    let plan = &rule_plans[&rule.id];
    assert_eq!(plan.effective_engine, RULE_ENGINE_FALLBACK);
    assert!(!plan.fallback_reason.is_empty());
    // Without the reservation it fits; a tcp+udp rule gets a synthetic id
    // for its second entry.
    let mut both = rule.clone();
    both.protocol = "tcp+udp".into();
    let (candidates, rule_plans, _) = build_kernel_candidate_rules(&[both], &[], &planner, 0);
    assert_eq!(rule_plans[&1].effective_engine, RULE_ENGINE_KERNEL);
    assert_eq!(candidates.iter().map(|c| (c.rule.id, c.rule.protocol.clone())).collect::<Vec<_>>(), [(1, "tcp".to_string()), (2, "udp".to_string())]);
}

// TestPortRangeTargetBounds: invalid persisted ranges never reach the
// kernel (the planning half).
#[test]
fn invalid_port_ranges_never_reach_the_kernel() {
    for (start, end, out, valid) in [
        (100, 101, 65534, true),
        (65535, 65535, 65535, true),
        (100, 101, 65535, false),
        (1, 65535, 1, true),
        (1, 65535, 2, false),
        (2, 1, 1, false),
        (-1, 1, 1, false),
        (1, i64::MAX, 65535, false),
    ] {
        let pr = PortRange {
            id: 1,
            in_ip: "127.0.0.1".into(),
            out_ip: "127.0.0.1".into(),
            protocol: "udp".into(),
            start_port: start,
            end_port: end,
            out_start_port: out,
            enabled: true,
            ..Default::default()
        };
        assert_eq!(validate_port_range_ports(&pr).is_empty(), valid, "{start}-{end} -> {out}");
        if valid {
            continue;
        }
        let rt = Arc::new(CountingKernelSupportRuntime::default());
        let (candidates, _, plans) = build_kernel_candidate_rules(&[], &[pr.clone()], &new_rule_dataplane_planner(Some(rt.clone()), RULE_ENGINE_KERNEL), 65536);
        assert!(candidates.is_empty() && rt.support_calls.load(Ordering::SeqCst) == 0 && !plans[&pr.id].fallback_reason.is_empty(), "{start}-{end}");
    }
}

#[test]
fn owner_constraints_fall_back_transparent_owners_sharing_a_backend() {
    let mut a = candidate(WORKER_KIND_RULE, 1, 11);
    let mut b = candidate(WORKER_KIND_RANGE, 2, 21);
    let mut c = candidate(WORKER_KIND_RULE, 3, 31);
    for (item, port) in [(&mut a, 80), (&mut b, 80), (&mut c, 81)] {
        item.rule.transparent = true;
        item.rule.out_ip = "192.0.2.1".into();
        item.rule.out_port = port;
        item.rule.protocol = "tcp".into();
    }
    let mut rule_plans = plans(&[1, 3]);
    let mut range_plans = plans(&[2]);
    apply_kernel_owner_constraints(&[a, b, c], &mut rule_plans, &mut range_plans);
    assert_eq!(engine(&rule_plans, 1), RULE_ENGINE_FALLBACK);
    assert_eq!(range_plans[&2].fallback_reason, KERNEL_TRANSPARENT_UNIQUE_BACKEND_REASON);
    assert_eq!(engine(&rule_plans, 3), RULE_ENGINE_KERNEL);
}

#[test]
fn synthetic_ids_and_protocol_variants() {
    let mut next = 0;
    assert_eq!(allocate_synthetic_kernel_rule_id(&mut next).unwrap(), 1);
    assert_eq!(next, 2);
    let mut next = u32::MAX as i64 + 1;
    assert_eq!(format!("{:#}", allocate_synthetic_kernel_rule_id(&mut next).unwrap_err()), "kernel dataplane synthetic rule ids exhausted uint32 range");
    assert_eq!(kernel_protocol_variants("tcp+udp"), &["tcp", "udp"]);
    assert!(kernel_protocol_variants("tcp+udp+icmp").is_empty());
    assert_eq!(merge_kernel_engine_name(" tc ", "xdp"), "mixed");
    assert_eq!(merge_kernel_engine_name("", " xdp "), "xdp");
    assert_eq!(merge_kernel_engine_name("tc", " "), "tc");
}

// TestIsTransientKernelFallbackReason.
#[test]
fn is_transient_kernel_fallback_reason_matches_go() {
    for (reason, want) in [
        (r#"xdp: xdp dataplane outbound bridge support requires experimental feature "bridge_xdp"; tc: resolve outbound path on "vmbr1": no learned IPv4 neighbor entry was found; ensure the backend has recent traffic or ARP state"#, true),
        (r#"xdp: xdp dataplane outbound bridge support requires experimental feature "bridge_xdp"; tc: resolve outbound path on "vmbr1": no forwarding database entry matched the backend MAC"#, true),
        (r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 192.0.2.10 on "eno1"; tc: skipped"#, true),
        ("kernel dataplane pressure: flows 242000/262144 (92.3%) exceeded 92% high watermark, routing new sessions back to userspace until usage drops below 85%", false),
        ("xdp: xdp dataplane currently supports only transparent rules; tc: create kernel collection: verifier rejected program", false),
    ] {
        assert_eq!(is_transient_kernel_fallback_reason(reason), want, "{reason}");
    }
}

fn fallback(reason: &str) -> RuleDataplanePlan {
    RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_FALLBACK.into(), fallback_reason: reason.into(), ..Default::default() }
}

// TestHasTransientKernelFallbacksLocked.
#[test]
fn has_transient_kernel_fallbacks_locked_follows_the_reason() {
    let mut st = PmState::default();
    st.plans.rule_plans.insert(1, fallback(r#"xdp: skip; tc: resolve outbound path on "vmbr1": no forwarding database entry matched the backend MAC"#));
    assert!(st.has_transient_kernel_fallbacks_locked());
    st.plans.rule_plans.insert(1, fallback("xdp: skip; tc: verifier rejected program"));
    assert!(!st.has_transient_kernel_fallbacks_locked());
    st.plans.rule_plans.insert(
        1,
        fallback("kernel dataplane pressure: flows 242000/262144 (92.3%) exceeded 92% high watermark, routing new sessions back to userspace until usage drops below 85%"),
    );
    assert!(!st.has_transient_kernel_fallbacks_locked(), "a pressure fallback is not transient");
    assert!(st.has_pressure_triggered_kernel_fallbacks_locked());
}

// TestSummarizeTransientKernelFallbacksLocked.
#[test]
fn summarize_transient_kernel_fallbacks_locked_counts_classes() {
    let mut st = PmState::default();
    st.plans.rule_plans.insert(1, fallback(r#"xdp: skip; tc: resolve outbound path on "vmbr1": no forwarding database entry matched the backend MAC"#));
    st.plans.rule_plans.insert(
        2,
        fallback(r#"xdp: skip; tc: resolve outbound path on "vmbr1": no learned IPv4 neighbor entry was found; ensure the backend has recent traffic or ARP state"#),
    );
    st.plans.range_plans.insert(3, fallback(r#"xdp: skip; tc: resolve outbound path on "vmbr2": no forwarding database entry matched the backend MAC"#));
    assert_eq!(st.summarize_transient_kernel_fallbacks_locked(), "rules=2 ranges=1 reasons=fdb_missing=2,neighbor_missing=1");
    assert_eq!(PmState::default().summarize_transient_kernel_fallbacks_locked(), "");
}

// An interface that comes back, or comes after the daemon: nothing else would
// look at the rule again before the next change of the rules. Until then it
// stays in its userspace worker, or without one is not forwarded at all.
#[test]
fn a_rule_that_waits_for_the_machine_is_tried_again() {
    use crate::kernel_runtime_view::count_rule_plan_fallbacks;
    use crate::procmgr_kernel_netlink::new_kernel_netlink_recovery_trigger;
    use veer_gocompat::time::GoDuration;
    let plan = |engine: &str, reason: &str| RuleDataplanePlan { effective_engine: engine.into(), fallback_reason: reason.into(), ..Default::default() };
    for (reason, waits) in [
        (r#"tc: resolve outbound interface "ppp0": Link not found"#, true),
        (r#"tc: resolve inbound interface "ppp0": Link not found"#, true),
        (r#"tc: resolve outbound nat ip on "lan0": route lookup returned no usable source IPv4"#, true),
        ("tc: kernel dataplane bridge ingress expansion produced no attachable member interfaces", true),
        (r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 198.18.0.9 on "lan0""#, true),
        ("kernel dataplane does not support mixed IPv4/IPv6 forwarding", false),
        ("kernel dataplane does not forward to an address of this host", false),
        ("the rule asks for the userspace engine", false),
        ("", false),
    ] {
        assert_eq!(waits_for_the_host(&plan(RULE_ENGINE_FALLBACK, reason)), waits, "{reason}");
    }
    let gone = plan(RULE_ENGINE_FALLBACK, r#"tc: resolve outbound interface "ppp0": Link not found"#);
    assert!(!waits_for_the_host(&RuleDataplanePlan { effective_engine: RULE_ENGINE_KERNEL.into(), ..gone.clone() }));
    assert!(!waits_for_the_host(&RuleDataplanePlan { disabled: true, ..gone.clone() }), "a rule that is switched off");

    let off = Rule { id: 1, in_ip: "192.0.2.1".into(), in_port: 80, out_ip: "198.51.100.1".into(), out_port: 80, protocol: "tcp".into(), ..Default::default() };
    let rules = [off.clone(), Rule { id: 2, enabled: true, ..off }];
    let planner = new_rule_dataplane_planner(Some(Arc::new(CountingKernelSupportRuntime::default())), RULE_ENGINE_AUTO);
    let ranges = [PortRange { enabled: false, ..benchmark_port_range(1, 10000, 2, "tcp") }, benchmark_port_range(2, 11000, 2, "tcp")];
    let (_, rule_plans, range_plans) = build_kernel_candidate_rules_with_reserved_entries(&rules, &ranges, &planner, 0, 0);
    for plans in [rule_plans, range_plans] {
        assert_eq!((plans[&1].disabled, plans[&2].disabled), (true, false));
    }

    let pm = ProcessManager { kernel_runtime: Some(Arc::new(CountingKernelSupportRuntime::default())), ..ProcessManager::bare() };
    let pending = || {
        let mut st = pm.state.lock();
        st.kernel_netlink.host_change_redistribute_at = GoTime::default();
        std::mem::take(&mut st.redistribute.redistribute_pending)
    };
    let event = |kind: &str| pm.handle_kernel_netlink_recovery_trigger(new_kernel_netlink_recovery_trigger(kind));
    event("link");
    assert!(!pending(), "no rule waits");
    let mut waiting = BTreeMap::from([(1, gone)]);
    waiting.get_mut(&1).unwrap().addr_refresh.family = crate::ip_family::IP_FAMILY_IPV4.into();
    assert_eq!(count_rule_plan_fallbacks(&waiting), (1, 1));
    {
        let mut st = pm.state.lock();
        st.plans.rule_plans = waiting;
        assert!(st.has_transient_kernel_fallbacks_locked(), "the periodic retry leaves it out");
        assert_eq!(st.summarize_transient_kernel_fallbacks_locked(), "rules=1 ranges=0 reasons=host_lookup_failed=1");
    }
    event("neighbor");
    assert!(!pending(), "a neighbour is not what it waits for");
    for kind in ["link", "addr", "netlink"] {
        event(kind);
        assert!(pending(), "{kind}");
    }
    // Every router advertisement renews IPv6 addresses.
    for (family, want) in [(crate::ip_family::IP_FAMILY_IPV6, false), (crate::ip_family::IP_FAMILY_IPV4, true)] {
        let mut trigger = new_kernel_netlink_recovery_trigger("addr");
        trigger.add_addr_family(family);
        pm.handle_kernel_netlink_recovery_trigger(trigger);
        assert_eq!(pending(), want, "{family}");
    }

    // A burst: one request covers it, and the change after that request gets
    // one of its own, 3 seconds later.
    let link = new_kernel_netlink_recovery_trigger("link");
    let mut st = pm.state.lock();
    let start = GoTime::now();
    let mut at = |ms: i64| st.redistribute_for_host_change_locked(&link, &start.add(GoDuration::from_millis(ms)));
    assert_eq!(at(0), Some(REDISTRIBUTE_RETRY_DELAY));
    assert_eq!(at(100), None);
    assert_eq!(at(300), Some(GoDuration(KERNEL_NETLINK_RETRY_DEBOUNCE.0 - GoDuration::from_millis(50).0)));
    assert_eq!(at(1000), None);
    assert_eq!(at(60_000), Some(REDISTRIBUTE_RETRY_DELAY));
}

// TestTakeKernelRetryLogLineLocked.
#[test]
fn take_kernel_retry_log_line_locked_rate_limits() {
    let mut st = PmState::default();
    let now = GoTime::unix(100, 0);
    let summary = "rules=2 ranges=0 reasons=fdb_missing=2";
    assert_eq!(
        st.take_kernel_retry_log_line_locked(summary, &now),
        "kernel dataplane retry: re-evaluating transient kernel path fallbacks (rules=2 ranges=0 reasons=fdb_missing=2)"
    );
    assert_eq!(st.take_kernel_retry_log_line_locked(summary, &now.add(veer_gocompat::time::GoDuration::MINUTE)), "");
    let later = now.add(KERNEL_FALLBACK_RETRY_LOG_EVERY + veer_gocompat::time::GoDuration::SECOND);
    assert!(!st.take_kernel_retry_log_line_locked(summary, &later).is_empty());
    assert_eq!(st.take_kernel_retry_log_line_locked("", &later), "");
    assert!(st.kernel_retry.last_kernel_retry_log.is_empty() && st.kernel_retry.kernel_retry_log_at.is_zero());
}

#[test]
fn plan_log_lines_are_taken_once_per_change() {
    let rule = Rule { id: 4, in_ip: "192.0.2.1".into(), in_port: 80, out_ip: "198.51.100.1".into(), out_port: 8080, enabled: true, ..Default::default() };
    let mut kernel = kernel_plan();
    kernel.preferred_engine = RULE_ENGINE_KERNEL.into();
    kernel.kernel_eligible = true;
    let plans = Plans::from([(4, kernel.clone())]);
    let mut state = PlanState::default();
    let lines = state.take_rule_dataplane_plan_logs(&[rule.clone()], &plans, "auto");
    assert_eq!(lines, ["kernel dataplane plan: rule=4 preferred=kernel effective=kernel eligible=true reason=\"\" in=192.0.2.1:80 out=198.51.100.1:8080 transparent=false"]);
    assert!(state.take_rule_dataplane_plan_logs(&[rule.clone()], &plans, "auto").is_empty(), "an unchanged plan is logged once");
    let mut userspace = fallback("tc: \"x\"");
    userspace.preferred_engine = "auto".into();
    let lines = state.take_rule_dataplane_plan_logs(&[rule.clone()], &Plans::from([(4, userspace)]), "auto");
    assert_eq!(
        lines,
        [format!(
            r#"kernel dataplane fallback: rule=4 default_engine=auto preferred=auto effective={RULE_ENGINE_FALLBACK} eligible=true kernel_reason="" fallback="tc: \"x\"" in=192.0.2.1:80 out=198.51.100.1:8080 transparent=false"#
        )]
    );
    assert!(state.take_rule_dataplane_plan_logs(&[], &plans, "auto").is_empty() && state.last_rule_plan_log.is_empty());
    assert_eq!(state.take_planner_summary("a".into()), Some("a".to_string()));
    assert_eq!(state.take_planner_summary("a".into()), None);
}
