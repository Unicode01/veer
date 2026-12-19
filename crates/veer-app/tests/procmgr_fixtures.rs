//! The process manager's planning and formatting against the Go daemon: the
//! cases come from the LCG of tests/gocompat/procmgr_fixture_test.go.txt,
//! which wrote tests/fixtures/procmgr/results.jsonl from the real Go
//! functions (kernel candidates with reserved entries, owner constraints,
//! the pressure policy, owner failures and fallback metadata, reason
//! classes and summaries, the retry log line, userspace assignments and
//! slots, assignment equality, status builders, plan and planner log lines,
//! current connection counts, traffic speeds, retry delays). Every line
//! must match byte for byte. The generator mirrors Go's evaluation order,
//! including loop bounds Go re-evaluates on every iteration.
//!
//! One thing differs from Go on purpose: the periodic retry also looks at
//! owners the planner turned down for a missing interface, address or route
//! (Go left them in a worker). The "reasons" family compares the summary of
//! the others only.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Result;
use veer_app::dataplane::{new_rule_dataplane_planner_with_addrs, RuleDataplanePlan, RULE_ENGINE_AUTO, RULE_ENGINE_KERNEL, RULE_ENGINE_USERSPACE};
use veer_app::egress_nat::{EGRESS_NAT_FULLY_OVERRIDDEN_REASON, EGRESS_NAT_WAITING_FOR_CHILDREN_REASON, WORKER_KIND_EGRESS_NAT};
use veer_app::kernel_runtime::{
    empty_kernel_rule_stats_snapshot, KernelRuleApplyResult, KernelRuleApplyResults, KernelRuleRuntime, KernelRuleStatsSnapshot, KernelRuleSupportRuntime,
    KERNEL_ENGINE_TC,
};
use veer_app::kernel_runtime_pressure::{KernelRuntimePressureLevel, KernelRuntimePressureSnapshot};
use veer_app::model::{EgressNAT, PortRange, Rule};
use veer_app::procmgr::{KernelCandidateOwner, PmState, ProcessManager, WORKER_KIND_RANGE, WORKER_KIND_RULE};
use veer_app::procmgr_assign::{
    build_userspace_assignments, compute_worker_counts, range_assignment_slices_equal, ranges_equal, rule_assignment_slices_equal, rules_equal,
    stable_worker_slot_for_id,
};
use veer_app::procmgr_kernel_plan::{
    append_kernel_failure_reasons, apply_kernel_owner_constraints, apply_kernel_owner_fallback_with_metadata, apply_kernel_pressure_policy,
    build_kernel_candidate_rules_with_reserved_entries, collect_kernel_owner_failures, collect_kernel_owner_fallback_metadata, count_active_kernel_candidates,
    count_enabled_ranges, count_enabled_rules, count_kernel_range_plans, count_kernel_rule_plans, filter_active_kernel_candidates, format_kernel_planner_summary,
    is_pressure_triggered_kernel_fallback_reason, is_transient_kernel_fallback_reason, kernel_pressure_shed_target_entries, merge_kernel_engine_name,
    normalize_transient_kernel_fallback_reason, split_kernel_failure_reason, KernelCandidateRule, KernelPressureOwnerInfo, Plans,
};
use veer_app::procmgr_stats::{current_conn_count_for_protocol_datagrams, current_conn_count_for_protocol_with_icmp, current_conn_protocol_stats_from_report, kernel_traffic_speed};
use veer_app::procmgr_status::{
    egress_nat_plan_has_nothing_to_apply, egress_nat_plan_is_fully_overridden, egress_nat_plan_is_unavailable, egress_nat_plan_is_waiting_for_children,
};
use veer_app::procmgr_workers::next_worker_retry_delay;
use veer_gocompat::go_json_struct;
use veer_gocompat::json::GoSlice;
use veer_gocompat::time::{GoDuration, GoTime};

/// Go `riirPMLCG`.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 11
    }

    fn pick(&mut self, n: usize) -> i64 {
        (self.next() % n as u64) as i64
    }

    fn one<'a>(&mut self, values: &[&'a str]) -> &'a str {
        values[self.pick(values.len()) as usize]
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct Line ["app.riirPMLine"] {
        f: String => "f",
        i: i64 => "i" as "int",
        o: GoSlice<String> => "o",
    }
}

const PROTOCOLS: &[&str] = &["tcp", "udp", "tcp+udp", "icmp", "", "tcp+udp+icmp"];
const ENGINE_PREFS: &[&str] = &["", "auto", "kernel", "userspace", " Kernel ", "bogus"];
const IN_IPS: &[&str] = &["192.0.2.10", "0.0.0.0", "2001:db8::1", "", "198.51.100.7"];
const OUT_IPS: &[&str] = &["203.0.113.5", "192.0.2.1", "2001:db8::2", "198.51.100.9", ""];
const IN_IFACES: &[&str] = &["eno1", "vmbr1", ""];
const OUT_IFACES: &[&str] = &["eno2", "vmbr1", ""];
const SOURCE_IPS: &[&str] = &["", "198.51.100.2", "2001:db8::9"];
const DEFAULTS: &[&str] = &["auto", "kernel", "userspace", ""];
const LIMITS: &[i64] = &[0, 1, 2, 3, 5, 8, 64];
const RESERVED: &[i64] = &[0, 0, 1, 2, 5];
const LEVELS: &[KernelRuntimePressureLevel] =
    &[KernelRuntimePressureLevel::None, KernelRuntimePressureLevel::Hold, KernelRuntimePressureLevel::Shed, KernelRuntimePressureLevel::Full];
const REASONS: &[&str] = &[
    r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 192.0.2.10 on "eno1"; tc: skipped"#,
    r#"tc: resolve outbound path on "vmbr1": no forwarding database entry matched the backend MAC"#,
    "outbound source IP is not assigned to the selected outbound interface",
    "tc: preferred source IPv6 2001:db8::1 is not assigned",
    "route lookup returned no usable source IPv4",
    "kernel dataplane pressure: flows 242000/262144 (92.3%) exceeded 92% high watermark",
    "tc: create kernel collection: verifier rejected program",
    "a; b; a",
    " ; ",
    "",
    " Something Else ",
    "xdp: \"quoted\" <reason> & more; tc: \u{fc}n\u{ef}code",
];

/// Go `riirPMSupport`.
struct Support {
    available: bool,
    reason: String,
}

impl KernelRuleRuntime for Support {
    fn available(&self) -> (bool, String) {
        (self.available, self.reason.clone())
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

impl KernelRuleSupportRuntime for Support {
    fn supports_rule(&self, rule: &Rule) -> (bool, String) {
        if rule.out_port % 7 == 3 {
            return (false, format!("fixture: out_port {} unsupported", rule.out_port));
        }
        if rule.in_port % 13 == 5 && rule.protocol == "udp" {
            return (false, r#"tc: resolve outbound path on "vmbr1": no forwarding database entry matched the backend MAC"#.to_string());
        }
        (true, String::new())
    }
}

fn rules(g: &mut Lcg, n: i64) -> Vec<Rule> {
    let mut out = Vec::new();
    let mut id = 0i64;
    for _ in 0..n {
        id += 1 + g.pick(5);
        let mut rule_id = id;
        if g.pick(20) == 0 {
            rule_id = u32::MAX as i64 + 5 + id;
        }
        out.push(Rule {
            id: rule_id,
            in_interface: g.one(IN_IFACES).into(),
            in_ip: g.one(IN_IPS).into(),
            in_port: 1000 + g.pick(9000),
            out_interface: g.one(OUT_IFACES).into(),
            out_ip: g.one(OUT_IPS).into(),
            out_source_ip: g.one(SOURCE_IPS).into(),
            out_port: 1 + g.pick(200),
            protocol: g.one(PROTOCOLS).into(),
            remark: g.one(&["", "web"]).into(),
            enabled: g.pick(5) != 0,
            transparent: g.pick(4) == 0,
            engine_preference: g.one(ENGINE_PREFS).into(),
            ..Default::default()
        });
    }
    out
}

fn ranges(g: &mut Lcg, n: i64) -> Vec<PortRange> {
    let mut out = Vec::new();
    let mut id = 0i64;
    for _ in 0..n {
        id += 1 + g.pick(4);
        let start = 1000 + g.pick(60000);
        let width = g.pick(6);
        let out_starts = [start, 65534, 30000, 0];
        out.push(PortRange {
            id,
            in_interface: g.one(IN_IFACES).into(),
            in_ip: g.one(IN_IPS).into(),
            start_port: start,
            end_port: start + width - 1,
            out_interface: g.one(OUT_IFACES).into(),
            out_ip: g.one(OUT_IPS).into(),
            out_source_ip: g.one(SOURCE_IPS).into(),
            out_start_port: out_starts[g.pick(out_starts.len()) as usize],
            protocol: g.one(PROTOCOLS).into(),
            enabled: g.pick(5) != 0,
            transparent: g.pick(4) == 0,
            ..Default::default()
        });
    }
    out
}

fn plan_string(p: &RuleDataplanePlan) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        p.preferred_engine,
        p.effective_engine,
        p.kernel_eligible,
        p.kernel_reason,
        p.fallback_reason,
        p.transient_fallback.reason_class,
        p.transient_fallback.out_interface,
        p.transient_fallback.backend_ip,
        p.transient_fallback.backend_mac,
        p.addr_refresh.out_interface,
        p.addr_refresh.family
    )
}

fn plans_lines(prefix: &str, plans: &Plans) -> Vec<String> {
    plans.iter().map(|(id, plan)| format!("{prefix} {id} {}", plan_string(plan))).collect()
}

fn candidate_lines(items: &[KernelCandidateRule]) -> Vec<String> {
    items
        .iter()
        .map(|c| {
            let r = &c.rule;
            format!(
                "c {}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
                c.owner.kind, c.owner.id, r.id, r.protocol, r.in_port, r.out_port, r.kernel_log_kind, r.kernel_log_owner_id, r.transparent, r.out_ip
            )
        })
        .collect()
}

fn previous(g: &mut Lcg, ids: &[i64]) -> BTreeMap<i64, bool> {
    let mut out = BTreeMap::new();
    for id in ids {
        if g.pick(2) == 0 {
            out.insert(*id, true);
        }
    }
    out
}

fn candidates_case(g: &mut Lcg) -> Vec<String> {
    let n = g.pick(6);
    let rules = rules(g, n);
    let n = g.pick(4);
    let ranges = ranges(g, n);
    let available = g.pick(5) != 0;
    let reason = if available { "fixture kernel ready" } else { "fixture kernel offline" };
    let rt: Arc<dyn KernelRuleRuntime> = Arc::new(Support { available, reason: reason.into() });
    let host_addrs = BTreeMap::from([("eno1".to_string(), std::collections::BTreeSet::from(["192.0.2.1".to_string()]))]);
    let planner = new_rule_dataplane_planner_with_addrs(Some(rt), g.one(DEFAULTS), host_addrs, String::new());
    let limit = LIMITS[g.pick(LIMITS.len()) as usize];
    let reserved = RESERVED[g.pick(RESERVED.len()) as usize];
    let (candidates, mut rule_plans, mut range_plans) = build_kernel_candidate_rules_with_reserved_entries(&rules, &ranges, &planner, limit, reserved);
    let mut out = vec![format!("limit={limit} reserved={reserved}")];
    out.extend(candidate_lines(&candidates));
    out.extend(plans_lines("rule", &rule_plans));
    out.extend(plans_lines("range", &range_plans));

    apply_kernel_owner_constraints(&candidates, &mut rule_plans, &mut range_plans);
    let rule_ids: Vec<i64> = rules.iter().map(|r| r.id).collect();
    let range_ids: Vec<i64> = ranges.iter().map(|r| r.id).collect();
    let level = LEVELS[g.pick(LEVELS.len()) as usize];
    let active = g.pick(2) == 0;
    let reason = g.one(&["", "kernel dataplane pressure: flows 9/10", " shed "]);
    let snapshot = KernelRuntimePressureSnapshot { level, active, reason: reason.into(), ..Default::default() };
    let prev_rules = previous(g, &rule_ids);
    let prev_ranges = previous(g, &range_ids);
    apply_kernel_pressure_policy(&snapshot, &candidates, &prev_rules, &prev_ranges, &mut rule_plans, &mut range_plans);
    out.push(format!("pressure level={} active={}", level.as_str(), active));
    out.extend(plans_lines("rule", &rule_plans));
    out.extend(plans_lines("range", &range_plans));
    let active_candidates = filter_active_kernel_candidates(&candidates, &rule_plans, &range_plans, &Plans::new());
    out.push(format!(
        "active={} count={} kernel_rules={} kernel_ranges={} enabled_rules={} enabled_ranges={}",
        active_candidates.len(),
        count_active_kernel_candidates(&candidates, &rule_plans, &range_plans, None),
        count_kernel_rule_plans(&rules, &rule_plans),
        count_kernel_range_plans(&ranges, &range_plans),
        count_enabled_rules(&rules),
        count_enabled_ranges(&ranges)
    ));
    out.extend(candidate_lines(&active_candidates).into_iter().map(|line| format!("a{}", &line[1..])));
    out
}

fn owner_pool() -> [KernelCandidateOwner; 4] {
    [
        KernelCandidateOwner { kind: WORKER_KIND_RULE.into(), id: 1 },
        KernelCandidateOwner { kind: WORKER_KIND_RULE.into(), id: 2 },
        KernelCandidateOwner { kind: WORKER_KIND_RANGE.into(), id: 3 },
        KernelCandidateOwner { kind: WORKER_KIND_EGRESS_NAT.into(), id: 4 },
    ]
}

fn failures_case(g: &mut Lcg) -> Vec<String> {
    let pool = owner_pool();
    let n = 1 + g.pick(6);
    let mut candidates = Vec::new();
    let mut results = KernelRuleApplyResults::new();
    for i in 0..n {
        let owner = pool[g.pick(pool.len()) as usize].clone();
        let rule = Rule {
            id: 100 + i,
            out_interface: g.one(&["vmbr1", "eno2", ""]).into(),
            out_ip: g.one(&["192.0.2.10", "2001:db8::5", "", "bad"]).into(),
            out_source_ip: g.one(SOURCE_IPS).into(),
            protocol: g.one(PROTOCOLS).into(),
            ..Default::default()
        };
        match g.pick(3) {
            0 => {}
            1 => {
                results.insert(rule.id, KernelRuleApplyResult::running(KERNEL_ENGINE_TC));
            }
            _ => {
                results.insert(rule.id, KernelRuleApplyResult::error(g.one(REASONS)));
            }
        }
        candidates.push(KernelCandidateRule { owner, rule });
    }
    let err = if g.pick(6) == 0 { Some(anyhow::anyhow!("{}", g.one(REASONS))) } else { None };
    let failures = collect_kernel_owner_failures(&candidates, &results, err.as_ref());
    let metadata = collect_kernel_owner_fallback_metadata(&candidates, &failures);
    let mut rule_plans = Plans::new();
    let mut range_plans = Plans::new();
    let mut egress_plans = Plans::new();
    for owner in &pool {
        let mut plan = RuleDataplanePlan { effective_engine: RULE_ENGINE_KERNEL.into(), kernel_eligible: true, ..Default::default() };
        if g.pick(4) == 0 {
            plan.fallback_reason = "earlier".into();
        }
        match owner.kind.as_str() {
            WORKER_KIND_RULE => rule_plans.insert(owner.id, plan),
            WORKER_KIND_RANGE => range_plans.insert(owner.id, plan),
            _ => egress_plans.insert(owner.id, plan),
        };
    }
    let mut out = Vec::new();
    for (owner, reason) in &failures {
        let md = metadata.get(owner).cloned().unwrap_or_default();
        out.push(format!("f {}:{}={reason}", owner.kind, owner.id));
        out.push(format!("m {}:{}={}|{}|{}|{}", owner.kind, owner.id, md.reason_class, md.out_interface, md.backend_ip, md.backend_mac));
        apply_kernel_owner_fallback_with_metadata(owner, reason, md, &mut rule_plans, &mut range_plans, &mut egress_plans);
    }
    out.push(format!("metadata={}", metadata.len()));
    out.extend(plans_lines("rule", &rule_plans));
    out.extend(plans_lines("range", &range_plans));
    out.extend(plans_lines("egress", &egress_plans));
    out
}

fn reasons_case(g: &mut Lcg, i: i64) -> Vec<String> {
    let mut reason = REASONS[i as usize % REASONS.len()].to_string();
    if i as usize >= REASONS.len() {
        let a = g.one(REASONS);
        let b = g.one(&["", "; ", " (retry) "]);
        let c = g.one(REASONS).to_uppercase();
        reason = format!("{a}{b}{c}");
    }
    let mut out = vec![format!(
        "{} {} {}",
        is_transient_kernel_fallback_reason(&reason),
        is_pressure_triggered_kernel_fallback_reason(&reason),
        normalize_transient_kernel_fallback_reason(&reason)
    )];
    out.extend(split_kernel_failure_reason(&reason));
    out.push(append_kernel_failure_reasons(vec!["a".to_string()], &reason).join("|"));
    let mut st = PmState::default();
    let mut j = 0;
    while j < g.pick(6) {
        let plan = RuleDataplanePlan {
            effective_engine: g.one(&[RULE_ENGINE_KERNEL, RULE_ENGINE_USERSPACE, ""]).into(),
            kernel_eligible: g.pick(3) != 0,
            fallback_reason: g.one(REASONS).into(),
            ..Default::default()
        };
        if g.pick(2) == 0 {
            st.plans.rule_plans.insert(j, plan);
        } else {
            st.plans.range_plans.insert(j, plan);
        }
        j += 1;
    }
    let pressure = st.has_pressure_triggered_kernel_fallbacks_locked();
    st.plans.rule_plans.retain(|_, plan| plan.kernel_eligible);
    st.plans.range_plans.retain(|_, plan| plan.kernel_eligible);
    out.push(format!(
        "summary={} transient={} pressure={pressure}",
        st.summarize_transient_kernel_fallbacks_locked(),
        st.has_transient_kernel_fallbacks_locked(),
    ));
    let mut now = GoTime::unix(1_700_000_000, 0);
    for _ in 0..4 {
        now = now.add(GoDuration::MINUTE * (g.pick(4) * 4));
        let summary = g.one(&["", "rules=1 ranges=0 reasons=fdb_missing=1", " rules=1 ranges=0 reasons=fdb_missing=1 ", "rules=0 ranges=2 reasons=neighbor_missing=2"]);
        out.push(format!("log={}", st.take_kernel_retry_log_line_locked(summary, &now)));
    }
    let a = g.one(&["", " tc", "xdp", "tc"]);
    let b = g.one(&["", "tc ", "xdp", " "]);
    out.push(format!("merge={}", merge_kernel_engine_name(a, b)));
    out
}

fn join_ids(ids: impl Iterator<Item = i64>) -> String {
    ids.map(|id| id.to_string()).collect::<Vec<_>>().join(",")
}

fn assign_case(g: &mut Lcg) -> Vec<String> {
    let mut rules = Vec::new();
    let mut ranges = Vec::new();
    let mut rule_plans = Plans::new();
    let mut range_plans = Plans::new();
    let mut id = 0i64;
    let mut i = 0;
    while i < g.pick(12) {
        id += 1 + g.pick(40);
        rules.push(Rule { id, enabled: g.pick(4) != 0, in_port: id, ..Default::default() });
        match g.pick(3) {
            0 => {
                rule_plans.insert(id, RuleDataplanePlan { effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() });
            }
            1 => {
                rule_plans.insert(id, RuleDataplanePlan { effective_engine: RULE_ENGINE_USERSPACE.into(), ..Default::default() });
            }
            _ => {}
        }
        i += 1;
    }
    id = 0;
    let mut i = 0;
    while i < g.pick(8) {
        id += 1 + g.pick(40);
        ranges.push(PortRange { id, enabled: g.pick(4) != 0, start_port: id, ..Default::default() });
        if g.pick(3) == 0 {
            range_plans.insert(id, RuleDataplanePlan { effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() });
        }
        i += 1;
    }
    let total = 1 + g.pick(12);
    let (enabled_rules, enabled_ranges, rule_assignments, range_assignments) = build_userspace_assignments(&rules, &ranges, &rule_plans, &range_plans, total);
    let mut out = vec![format!("total={total} rules={}", join_ids(enabled_rules.iter().map(|r| r.id)))];
    out.push(format!("ranges={}", join_ids(enabled_ranges.iter().map(|r| r.id))));
    for (idx, slot) in rule_assignments.iter().enumerate() {
        out.push(format!("r{idx}={}", join_ids(slot.iter().map(|r| r.id))));
    }
    for (idx, slot) in range_assignments.iter().enumerate() {
        out.push(format!("g{idx}={}", join_ids(slot.iter().map(|r| r.id))));
    }
    let (rule_count, range_count) = compute_worker_counts(g.pick(24) - 3);
    let a = g.next() as i64;
    let b = g.next() as i64;
    let slot_id = a.wrapping_sub(b);
    let slots = 1 + g.pick(16);
    out.push(format!("counts={rule_count},{range_count} slot={}", stable_worker_slot_for_id(slot_id, slots)));
    out
}

fn mutate_rule(g: &mut Lcg, mut r: Rule) -> Rule {
    match g.pick(14) {
        0 => r.id += 1,
        1 => r.in_interface.push('x'),
        2 => r.in_ip.push('1'),
        3 => r.in_port += 1,
        4 => r.out_interface.push('x'),
        5 => r.out_ip.push('1'),
        6 => r.out_source_ip.push('1'),
        7 => r.out_port += 1,
        8 => r.protocol.push('x'),
        9 => r.transparent = !r.transparent,
        10 => r.remark.push('x'),
        11 => r.tag.push('x'),
        12 => r.enabled = !r.enabled,
        _ => r.engine_preference.push('x'),
    }
    r
}

fn mutate_range(g: &mut Lcg, mut r: PortRange) -> PortRange {
    match g.pick(14) {
        0 => r.id += 1,
        1 => r.in_interface.push('x'),
        2 => r.in_ip.push('1'),
        3 => r.start_port += 1,
        4 => r.end_port += 1,
        5 => r.out_interface.push('x'),
        6 => r.out_ip.push('1'),
        7 => r.out_source_ip.push('1'),
        8 => r.out_start_port += 1,
        9 => r.protocol.push('x'),
        10 => r.transparent = !r.transparent,
        11 => r.remark.push('x'),
        12 => r.tag.push('x'),
        _ => r.enabled = !r.enabled,
    }
    r
}

fn equal_case(g: &mut Lcg) -> Vec<String> {
    let n = g.pick(4);
    let rules = rules(g, n);
    let mut other = rules.clone();
    if !other.is_empty() && g.pick(3) != 0 {
        let idx = g.pick(other.len()) as usize;
        other[idx] = mutate_rule(g, other[idx].clone());
    }
    let n = g.pick(4);
    let ranges = ranges(g, n);
    let mut other_ranges = ranges.clone();
    if !other_ranges.is_empty() && g.pick(3) != 0 {
        let idx = g.pick(other_ranges.len()) as usize;
        other_ranges[idx] = mutate_range(g, other_ranges[idx].clone());
    }
    let mut a = vec![rules.clone()];
    let mut b = vec![other.clone()];
    let mut i = 0;
    while i < g.pick(3) {
        a.push(Vec::new());
        i += 1;
    }
    let mut i = 0;
    while i < g.pick(3) {
        b.push(Vec::new());
        i += 1;
    }
    if g.pick(5) == 0 {
        b.insert(0, Vec::new());
    }
    let mut ar = vec![ranges.clone()];
    let br = vec![other_ranges.clone()];
    let mut i = 0;
    while i < g.pick(3) {
        ar.push(Vec::new());
        i += 1;
    }
    vec![format!(
        "rules={} ranges={} slices={} range_slices={}",
        rules_equal(&rules, &other),
        ranges_equal(&ranges, &other_ranges),
        rule_assignment_slices_equal(&a, &b),
        range_assignment_slices_equal(&ar, &br)
    )]
}

fn random_plan(g: &mut Lcg) -> RuleDataplanePlan {
    RuleDataplanePlan {
        preferred_engine: g.one(&[RULE_ENGINE_KERNEL, RULE_ENGINE_AUTO, RULE_ENGINE_USERSPACE]).into(),
        effective_engine: g.one(&[RULE_ENGINE_KERNEL, RULE_ENGINE_USERSPACE]).into(),
        kernel_eligible: g.pick(2) == 0,
        kernel_reason: g.one(&["", EGRESS_NAT_FULLY_OVERRIDDEN_REASON, EGRESS_NAT_WAITING_FOR_CHILDREN_REASON, "no kernel <path>", " "]).into(),
        fallback_reason: g.one(&["", "fixture fallback", " "]).into(),
        ..Default::default()
    }
}

fn status_case(g: &mut Lcg) -> Vec<String> {
    let pm = ProcessManager::bare();
    {
        let mut st = pm.state.lock();
        if g.pick(3) != 0 {
            st.plans.rule_plans.insert(1, random_plan(g));
            st.plans.range_plans.insert(2, random_plan(g));
            st.plans.egress_nat_plans.insert(3, random_plan(g));
        }
        let engine = g.one(&["", "tc", "xdp", "mixed"]);
        st.kernel.kernel_rule_engines.insert(1, engine.into());
        st.kernel.kernel_range_engines.insert(2, engine.into());
        st.kernel.kernel_egress_nat_engines.insert(3, engine.into());
        st.kernel.kernel_egress_nats.insert(3, g.pick(2) == 0);
    }
    let mut rule = rules(g, 1).remove(0);
    rule.id = 1;
    let mut pr = ranges(g, 1).remove(0);
    pr.id = 2;
    let nat = EgressNAT {
        id: 3,
        parent_interface: "vmbr0".into(),
        child_interface: g.one(&["", "tap100i0"]).into(),
        out_interface: "eno1".into(),
        protocol: g.one(PROTOCOLS).into(),
        nat_type: g.one(&["", "symmetric", "full_cone"]).into(),
        redirect_mode: g.one(&["", "prepared_l2"]).into(),
        enabled: g.pick(3) != 0,
        ..Default::default()
    };
    let status = g.one(&["running", "stopped", "error", ""]);
    let mut out = vec![
        veer_gocompat::json::marshal_string(&pm.build_rule_status(&rule, status)).unwrap(),
        veer_gocompat::json::marshal_string(&pm.build_range_status(&pr, status)).unwrap(),
        veer_gocompat::json::marshal_string(&pm.build_egress_nat_status(&nat, &pm.egress_nat_runtime_status(nat.id, nat.enabled))).unwrap(),
    ];
    if let Some(plan) = pm.state.lock().plans.egress_nat_plans.get(&3) {
        out.push(format!(
            "unavailable={} overridden={} waiting={} nothing={}",
            egress_nat_plan_is_unavailable(plan),
            egress_nat_plan_is_fully_overridden(plan),
            egress_nat_plan_is_waiting_for_children(plan),
            egress_nat_plan_has_nothing_to_apply(plan)
        ));
    }
    out
}

fn plan_log_case(g: &mut Lcg) -> Vec<String> {
    let n = 1 + g.pick(4);
    let rules = rules(g, n);
    let n = g.pick(3);
    let ranges = ranges(g, n);
    let mut st = PmState::default();
    let mut out = Vec::new();
    for round in 0..3 {
        let mut rule_plans = Plans::new();
        let mut range_plans = Plans::new();
        for r in &rules {
            if g.pick(4) != 0 {
                let mut plan = random_plan(g);
                plan.fallback_reason = g.one(REASONS).into();
                if g.pick(3) == 0 {
                    plan = RuleDataplanePlan::default();
                }
                rule_plans.insert(r.id, plan);
            }
        }
        for pr in &ranges {
            if g.pick(4) != 0 {
                range_plans.insert(pr.id, random_plan(g));
            }
        }
        let default_engine = g.one(DEFAULTS);
        let mut lines = st.plans.take_rule_dataplane_plan_logs(&rules, &rule_plans, default_engine);
        lines.extend(st.plans.take_range_dataplane_plan_logs(&ranges, &range_plans, default_engine));
        let (a, b, c, d, e, f, h) = (g.pick(3), g.pick(3), g.pick(2), g.pick(2), g.pick(2), g.pick(2), g.pick(9));
        let limit = LIMITS[g.pick(LIMITS.len()) as usize];
        let mode = g.one(&["adaptive", "fixed"]);
        let profile = g.one(&["map_profile=small", "map_profile=large total_memory_bytes=1"]);
        lines.extend(st.plans.take_planner_summary(format_kernel_planner_summary(default_engine, a, b, c, d, e, f, h, limit, mode, profile)));
        out.push(format!("round {round}"));
        out.extend(lines.into_iter().filter(|line| !line.is_empty()));
    }
    out
}

fn numbers_case(g: &mut Lcg, i: i64) -> Vec<String> {
    let protocol = g.one(&["tcp", "udp", "icmp", "udp+icmp", "tcp+udp+icmp", "", " TCP ", "sctp", "tcp+udp"]);
    let (active, nat, icmp) = (g.pick(20), g.pick(20), g.pick(20));
    let stats = current_conn_protocol_stats_from_report(active, nat, icmp);
    let next = (g.next() % 1_000_000_000_000) as i64;
    let prev = (g.next() % 1_000_000_000_000) as i64;
    let elapsed = GoDuration((g.next() % 10_000_000_000) as i64 - 1_000_000_000);
    let shed = kernel_pressure_shed_target_entries(&[
        KernelPressureOwnerInfo { entries: g.pick(30), ..Default::default() },
        KernelPressureOwnerInfo { entries: g.pick(3), ..Default::default() },
    ]);
    vec![format!(
        "{} {} {} {} {} {} {} {} {}",
        current_conn_count_for_protocol_datagrams(protocol, active, nat, icmp),
        current_conn_count_for_protocol_with_icmp(protocol, active, nat, icmp),
        stats.active_conns,
        stats.udp_nat_entries,
        stats.icmp_nat_entries,
        kernel_traffic_speed(next, prev, elapsed),
        kernel_traffic_speed(prev, next, elapsed),
        next_worker_retry_delay(i % 12 - 1).milliseconds(),
        shed
    )]
}

#[test]
fn procmgr_planning_matches_go() {
    let want = include_str!("fixtures/procmgr/results.jsonl");
    let mut lines = want.lines();
    type Case = fn(&mut Lcg, i64) -> Vec<String>;
    let families: [(&str, u64, i64, Case); 8] = [
        ("candidates", 1, 400, |g, _| candidates_case(g)),
        ("failures", 2, 300, |g, _| failures_case(g)),
        ("reasons", 3, 200, reasons_case),
        ("assign", 4, 300, |g, _| assign_case(g)),
        ("equal", 5, 300, |g, _| equal_case(g)),
        ("status", 6, 200, |g, _| status_case(g)),
        ("planlog", 7, 150, |g, _| plan_log_case(g)),
        ("numbers", 8, 300, numbers_case),
    ];
    let mut compared = 0;
    for (name, seed, count, run) in families {
        let mut g = Lcg(seed);
        for i in 0..count {
            let line = Line { f: name.into(), i, o: GoSlice::from_vec(run(&mut g, i)) };
            let got = veer_gocompat::json::marshal_string(&line).unwrap();
            let want = lines.next().expect("fewer Go results than cases");
            assert_eq!(got, want, "{name} case {i}");
            compared += 1;
        }
    }
    assert!(lines.next().is_none(), "more Go results than cases");
    assert_eq!(compared, 2150);
}
