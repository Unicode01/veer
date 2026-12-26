//! Port of the kernel planning of internal/app/procmgr.go: the kernel
//! candidate entries of rules and ranges (`buildKernelCandidateRules*`,
//! synthetic rule ids, protocol variants, the per-owner plan accumulator),
//! the owner constraints, the pressure policy and its shed targets, the
//! owner fallbacks and their transient metadata, the failure reason
//! split/append/collect, the plan counts, the plan and planner log lines,
//! the transient and pressure fallback classification and summaries and
//! the retry log line.
//!
//! Everything here is pure (no I/O); the `...Locked` functions are methods
//! on [`PmState`].

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, Result};
use veer_gocompat::fmt::quote;
use veer_gocompat::log;
use veer_gocompat::strings::to_lower;
use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::go_trim_space;
use crate::dataplane::{
    kernel_rule_family_fallback_reason_from_ips, kernel_transient_fallback_metadata_for_rule, new_rule_dataplane_planner, KernelTransientFallbackMetadata,
    RangeDataplanePlan, RuleDataplanePlan, RuleDataplanePlanner, RULE_ENGINE_AUTO, RULE_ENGINE_FALLBACK, RULE_ENGINE_KERNEL,
};
use crate::db::{db_get_ranges, db_get_rules};
use crate::edition;
use crate::egress_nat::WORKER_KIND_EGRESS_NAT;
use crate::kernel_capacity::{effective_kernel_rules_map_limit, kernel_rules_capacity_reason};
use crate::kernel_rule_id::valid_kernel_dataplane_rule_id;
use crate::kernel_runtime::KernelRuleApplyResults;
use crate::kernel_runtime_pressure::{KernelRuntimePressureLevel, KernelRuntimePressureSnapshot, KERNEL_RUNTIME_PRESSURE_SHED_FALLBACK_DIVISOR};
use crate::model::{EgressNAT, PortRange, Rule};
use crate::port_validation::validate_port_range_ports;
use crate::procmgr::{
    KernelCandidateOwner, PlanState, PmState, ProcessManager, KERNEL_FALLBACK_RETRY_LOG_EVERY, KERNEL_NETLINK_RETRY_DEBOUNCE, REDISTRIBUTE_RETRY_DELAY,
    WORKER_KIND_RANGE, WORKER_KIND_RULE,
};
use crate::procmgr_kernel_netlink::KernelNetlinkRecoveryTrigger;

type Owner = KernelCandidateOwner;
/// Go `map[int64]ruleDataplanePlan` (and `rangeDataplanePlan`, the same type).
pub type Plans = BTreeMap<i64, RuleDataplanePlan>;

/// Go's nil plan map, for the calls that pass none.
pub static NO_PLANS: Plans = BTreeMap::new();

/// Go `kernelCandidateRule`: one kernel entry and the rule, range or egress
/// NAT it belongs to.
#[derive(Debug, Clone, Default)]
pub struct KernelCandidateRule {
    pub owner: KernelCandidateOwner,
    pub rule: Rule,
}

/// Go `kernelProtocolVariants`: the single-protocol entries a protocol
/// expands to (none for one the kernel does not carry).
pub fn kernel_protocol_variants(protocol: &str) -> &'static [&'static str] {
    match protocol {
        "tcp" => &["tcp"],
        "udp" => &["udp"],
        "tcp+udp" => &["tcp", "udp"],
        _ => &[],
    }
}

/// Go `allocateSyntheticKernelRuleID`: the next free uint32 rule id.
pub fn allocate_synthetic_kernel_rule_id(next_id: &mut i64) -> Result<i64> {
    // The top of the range belongs to the egress targets.
    let limit = crate::kernel_rule_id::KERNEL_EGRESS_TARGET_RULE_ID_BASE as i64 - 1;
    if *next_id <= 0 {
        *next_id = 1;
    }
    if *next_id > limit {
        return Err(anyhow!("kernel dataplane synthetic rule ids exhausted uint32 range"));
    }
    let id = *next_id;
    *next_id += 1;
    Ok(id)
}

/// Go `annotateKernelCandidateRule`: the owner the kernel logs name.
pub fn annotate_kernel_candidate_rule(rule: &mut Rule, owner: &KernelCandidateOwner) {
    rule.kernel_log_kind = owner.kind.clone();
    rule.kernel_log_owner_id = owner.id;
}

/// Go `kernelOwnerPlanAccumulator`: one owner's plan from the plans of its
/// kernel entries.
#[derive(Debug, Clone, Default)]
pub struct KernelOwnerPlanAccumulator {
    pub plan: RuleDataplanePlan,
    pub initialized: bool,
    pub all_kernel: bool,
    pub all_eligible: bool,
}

/// Go `newKernelOwnerPlanAccumulator`.
pub fn new_kernel_owner_plan_accumulator(preferred: &str) -> KernelOwnerPlanAccumulator {
    KernelOwnerPlanAccumulator {
        plan: RuleDataplanePlan { preferred_engine: preferred.to_string(), effective_engine: RULE_ENGINE_FALLBACK.into(), ..Default::default() },
        initialized: false,
        all_kernel: true,
        all_eligible: true,
    }
}

impl KernelOwnerPlanAccumulator {
    /// Go `Add`.
    pub fn add(&mut self, item: &RuleDataplanePlan) {
        self.initialized = true;
        if self.plan.addr_refresh.out_interface.is_empty() && !item.addr_refresh.out_interface.is_empty() {
            self.plan.addr_refresh = item.addr_refresh.clone();
        }
        if !item.kernel_eligible {
            self.all_eligible = false;
            if self.plan.kernel_reason.is_empty() {
                self.plan.kernel_reason = item.kernel_reason.clone();
            }
        }
        if item.effective_engine != RULE_ENGINE_KERNEL {
            self.all_kernel = false;
            if self.plan.fallback_reason.is_empty() && !item.fallback_reason.is_empty() {
                self.plan.fallback_reason = item.fallback_reason.clone();
                self.plan.transient_fallback = item.transient_fallback.clone();
            }
        }
    }

    /// Go `Result`.
    pub fn result(&self) -> RuleDataplanePlan {
        let mut plan = self.plan.clone();
        if !self.initialized {
            return plan;
        }
        plan.kernel_eligible = self.all_eligible;
        if self.all_kernel {
            plan.effective_engine = RULE_ENGINE_KERNEL.into();
        }
        plan
    }
}

/// Go `kernelRuleFamilyFallbackCache`: the address family reason by
/// (in IP, out IP, transparent), computed once per distinct key.
#[derive(Default)]
pub struct KernelRuleFamilyFallbackCache {
    by_key: BTreeMap<(String, String, bool), String>,
}

impl KernelRuleFamilyFallbackCache {
    /// Go `Reason`.
    pub fn reason(&mut self, in_ip: &str, out_ip: &str, transparent: bool) -> String {
        let key = (in_ip.to_string(), out_ip.to_string(), transparent);
        if let Some(reason) = self.by_key.get(&key) {
            return reason.clone();
        }
        let reason = kernel_rule_family_fallback_reason_from_ips(in_ip, out_ip, transparent);
        self.by_key.insert(key, reason.clone());
        reason
    }
}

/// Go `sampleKernelRangePlan`: a range's plan from one sample entry per
/// protocol (its first port).
pub fn sample_kernel_range_plan(pr: &PortRange, variants: &[&str], planner: &RuleDataplanePlanner, preferred: &str, kernel_reason: &str) -> RangeDataplanePlan {
    let mut acc = new_kernel_owner_plan_accumulator(preferred);
    let base = Rule {
        id: 1,
        in_interface: pr.in_interface.clone(),
        in_ip: pr.in_ip.clone(),
        in_port: pr.start_port,
        out_interface: pr.out_interface.clone(),
        out_ip: pr.out_ip.clone(),
        out_source_ip: pr.out_source_ip.clone(),
        out_port: pr.out_start_port,
        remark: pr.remark.clone(),
        tag: pr.tag.clone(),
        enabled: pr.enabled,
        transparent: pr.transparent,
        engine_preference: RULE_ENGINE_AUTO.into(),
        ..Default::default()
    };
    for proto in variants {
        let mut item = base.clone();
        item.protocol = (*proto).to_string();
        acc.add(&planner.plan_with_preferred_and_kernel_reason(&item, preferred, kernel_reason));
    }
    acc.result()
}

/// Go `kernelOwnerEffectiveEngine` ("" for an owner without a plan).
pub fn kernel_owner_effective_engine(owner: &Owner, rule_plans: &Plans, range_plans: &Plans, egress_nat_plans: &Plans) -> String {
    let plans = if owner.kind == WORKER_KIND_RULE {
        rule_plans
    } else if owner.kind == WORKER_KIND_EGRESS_NAT {
        egress_nat_plans
    } else {
        range_plans
    };
    plans.get(&owner.id).map(|plan| plan.effective_engine.clone()).unwrap_or_default()
}

fn owner_is_kernel(owner: &Owner, rule_plans: &Plans, range_plans: &Plans, egress_nat_plans: &Plans) -> bool {
    let plans = if owner.kind == WORKER_KIND_RULE {
        rule_plans
    } else if owner.kind == WORKER_KIND_EGRESS_NAT {
        egress_nat_plans
    } else {
        range_plans
    };
    plans.get(&owner.id).is_some_and(|plan| plan.effective_engine == RULE_ENGINE_KERNEL)
}

/// Go `applyKernelOwnerFallback`.
pub fn apply_kernel_owner_fallback(owner: &Owner, reason: &str, rule_plans: &mut Plans, range_plans: &mut Plans, egress_nat_plans: Option<&mut Plans>) {
    apply_kernel_owner_fallback_with_optional_metadata(owner, reason, KernelTransientFallbackMetadata::default(), rule_plans, range_plans, egress_nat_plans)
}

/// Go `applyKernelOwnerFallbackWithMetadata`: the owner falls back to
/// userspace; the first reason (and its metadata) sticks.
pub fn apply_kernel_owner_fallback_with_metadata(
    owner: &Owner,
    reason: &str,
    metadata: KernelTransientFallbackMetadata,
    rule_plans: &mut Plans,
    range_plans: &mut Plans,
    egress_nat_plans: &mut Plans,
) {
    apply_kernel_owner_fallback_with_optional_metadata(owner, reason, metadata, rule_plans, range_plans, Some(egress_nat_plans))
}

/// The body of both: Go passed a nil egress NAT map where no egress NAT
/// owner can occur (it would have panicked writing to it); `None` skips
/// such an owner.
fn apply_kernel_owner_fallback_with_optional_metadata(
    owner: &Owner,
    reason: &str,
    metadata: KernelTransientFallbackMetadata,
    rule_plans: &mut Plans,
    range_plans: &mut Plans,
    egress_nat_plans: Option<&mut Plans>,
) {
    let plans = if owner.kind == WORKER_KIND_RULE {
        rule_plans
    } else if owner.kind == WORKER_KIND_EGRESS_NAT {
        match egress_nat_plans {
            Some(plans) => plans,
            None => return,
        }
    } else {
        range_plans
    };
    let plan = plans.entry(owner.id).or_default();
    plan.effective_engine = RULE_ENGINE_FALLBACK.into();
    if plan.fallback_reason.is_empty() {
        plan.fallback_reason = reason.to_string();
        plan.transient_fallback = metadata;
    }
}

/// Go `kernelPressureOwnerInfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelPressureOwnerInfo {
    pub owner: Owner,
    pub previous: bool,
    pub entries: i64,
}

/// Go `applyKernelPressurePolicy`: under hold pressure new owners fall
/// back; under shed pressure new owners and then the newest previous ones
/// until the shed target, keeping at least one previous owner; under full
/// pressure every owner.
///
/// Without userspace forwarding every owner stays: one that left would not
/// be forwarded at all, while in the kernel only new connections suffer from
/// a full table.
pub fn apply_kernel_pressure_policy(
    snapshot: &KernelRuntimePressureSnapshot,
    candidates: &[KernelCandidateRule],
    previous_kernel_rules: &BTreeMap<i64, bool>,
    previous_kernel_ranges: &BTreeMap<i64, bool>,
    rule_plans: &mut Plans,
    range_plans: &mut Plans,
) {
    let level = snapshot.level();
    if !edition::USERSPACE_FORWARD || !level.active() {
        return;
    }
    let owners = collect_kernel_pressure_owners(candidates, previous_kernel_rules, previous_kernel_ranges, rule_plans, range_plans);
    if owners.is_empty() {
        return;
    }
    let mut reason = go_trim_space(&snapshot.reason).to_string();
    if reason.is_empty() {
        reason = "kernel dataplane pressure".to_string();
    }
    match level {
        KernelRuntimePressureLevel::Hold => {
            for item in owners.iter().filter(|item| !item.previous) {
                apply_kernel_owner_fallback(&item.owner, &reason, rule_plans, range_plans, None);
            }
        }
        KernelRuntimePressureLevel::Shed => {
            let target_fallback_entries = kernel_pressure_shed_target_entries(&owners);
            let mut fallback_entries = 0;
            let mut previous_owners = Vec::with_capacity(owners.len());
            for item in &owners {
                if item.previous {
                    previous_owners.push(item);
                    continue;
                }
                apply_kernel_owner_fallback(&item.owner, &reason, rule_plans, range_plans, None);
                fallback_entries += item.entries;
            }
            let mut remaining_previous = previous_owners.len();
            let must_keep_previous = usize::from(remaining_previous > 0);
            for item in previous_owners.iter().rev() {
                if fallback_entries >= target_fallback_entries || remaining_previous <= must_keep_previous {
                    break;
                }
                apply_kernel_owner_fallback(&item.owner, &reason, rule_plans, range_plans, None);
                fallback_entries += item.entries;
                remaining_previous -= 1;
            }
        }
        KernelRuntimePressureLevel::Full => {
            for item in &owners {
                apply_kernel_owner_fallback(&item.owner, &reason, rule_plans, range_plans, None);
            }
        }
        KernelRuntimePressureLevel::None => {}
    }
}

/// Go `collectKernelPressureOwners`: the kernel owners with their entry
/// counts, sorted by kind and id.
pub fn collect_kernel_pressure_owners(
    candidates: &[KernelCandidateRule],
    previous_kernel_rules: &BTreeMap<i64, bool>,
    previous_kernel_ranges: &BTreeMap<i64, bool>,
    rule_plans: &Plans,
    range_plans: &Plans,
) -> Vec<KernelPressureOwnerInfo> {
    let mut by_owner: BTreeMap<&Owner, KernelPressureOwnerInfo> = BTreeMap::new();
    for candidate in candidates {
        if !owner_is_kernel(&candidate.owner, rule_plans, range_plans, &NO_PLANS) {
            continue;
        }
        by_owner
            .entry(&candidate.owner)
            .or_insert_with(|| KernelPressureOwnerInfo {
                owner: candidate.owner.clone(),
                previous: is_previous_kernel_owner(&candidate.owner, previous_kernel_rules, previous_kernel_ranges),
                entries: 0,
            })
            .entries += 1;
    }
    by_owner.into_values().collect()
}

/// Go `isPreviousKernelOwner`.
pub fn is_previous_kernel_owner(owner: &Owner, previous_kernel_rules: &BTreeMap<i64, bool>, previous_kernel_ranges: &BTreeMap<i64, bool>) -> bool {
    let previous = if owner.kind == WORKER_KIND_RULE { previous_kernel_rules } else { previous_kernel_ranges };
    previous.get(&owner.id).copied().unwrap_or(false)
}

/// Go `kernelPressureShedTargetEntries`: a quarter of the entries, at
/// least one, never all.
pub fn kernel_pressure_shed_target_entries(owners: &[KernelPressureOwnerInfo]) -> i64 {
    let total_entries: i64 = owners.iter().map(|item| item.entries).sum();
    if total_entries <= 1 {
        return total_entries;
    }
    let fallback_entries = total_entries / KERNEL_RUNTIME_PRESSURE_SHED_FALLBACK_DIVISOR;
    if fallback_entries < 1 {
        return 1;
    }
    if fallback_entries >= total_entries {
        return total_entries - 1;
    }
    fallback_entries
}

/// Go `buildKernelCandidateRules`.
pub fn build_kernel_candidate_rules(
    rules: &[Rule],
    ranges: &[PortRange],
    planner: &RuleDataplanePlanner,
    configured_kernel_rules_map_limit: i64,
) -> (Vec<KernelCandidateRule>, Plans, Plans) {
    build_kernel_candidate_rules_with_reserved_entries(rules, ranges, planner, configured_kernel_rules_map_limit, 0)
}

/// Go `buildKernelCandidateRulesWithReservedEntries`: the kernel entries of
/// the enabled rules and ranges whose plan is the kernel, in order, with
/// the plans of every rule and range. Rules keep their id for the first
/// protocol; other entries get synthetic ids above the largest rule id.
/// An owner that would push the entries (after `initial_reserved_kernel_entries`)
/// over the rules map limit falls back whole.
pub fn build_kernel_candidate_rules_with_reserved_entries(
    rules: &[Rule],
    ranges: &[PortRange],
    planner: &RuleDataplanePlanner,
    configured_kernel_rules_map_limit: i64,
    initial_reserved_kernel_entries: i64,
) -> (Vec<KernelCandidateRule>, Plans, Plans) {
    // One set of interface lookups for the whole pass, not one per rule.
    #[cfg(target_os = "linux")]
    let _support_scope = crate::kernel_runtime_linux::kernel_support_scope();
    let mut rule_plans = Plans::new();
    let mut range_plans = Plans::new();
    let mut family_fallback_cache = KernelRuleFamilyFallbackCache::default();

    let mut max_rule_id = 0i64;
    let mut rule_candidate_capacity = 0usize;
    for rule in rules {
        if valid_kernel_dataplane_rule_id(rule.id) && rule.id > max_rule_id {
            max_rule_id = rule.id;
        }
        if rule.enabled {
            rule_candidate_capacity += kernel_protocol_variants(&rule.protocol).len();
        }
    }
    let mut next_synthetic_id = max_rule_id + 1;
    let mut candidates: Vec<KernelCandidateRule> = Vec::with_capacity(rule_candidate_capacity);
    let mut reserved_kernel_entries = initial_reserved_kernel_entries.max(0);

    for rule in rules {
        let owner = Owner { kind: WORKER_KIND_RULE.into(), id: rule.id };
        let preferred = planner.resolve_preferred_engine(&rule.engine_preference);
        let kernel_reason = family_fallback_cache.reason(&rule.in_ip, &rule.out_ip, rule.transparent);
        let variants = kernel_protocol_variants(&rule.protocol);
        if variants.is_empty() {
            rule_plans.insert(rule.id, planner.plan_with_preferred_and_kernel_reason(rule, &preferred, &kernel_reason));
            continue;
        }

        let mut entry_candidates: Vec<KernelCandidateRule> = Vec::with_capacity(2);
        let mut acc = new_kernel_owner_plan_accumulator(&preferred);
        for (idx, proto) in variants.iter().enumerate() {
            let mut item = rule.clone();
            item.protocol = (*proto).to_string();
            if idx > 0 || !valid_kernel_dataplane_rule_id(item.id) {
                match allocate_synthetic_kernel_rule_id(&mut next_synthetic_id) {
                    Ok(id) => item.id = id,
                    Err(err) => {
                        acc.add(&RuleDataplanePlan {
                            preferred_engine: preferred.clone(),
                            effective_engine: RULE_ENGINE_FALLBACK.into(),
                            fallback_reason: format!("{err:#}"),
                            ..Default::default()
                        });
                        continue;
                    }
                }
            }
            annotate_kernel_candidate_rule(&mut item, &owner);
            acc.add(&planner.plan_with_preferred_and_kernel_reason(&item, &preferred, &kernel_reason));
            entry_candidates.push(KernelCandidateRule { owner: owner.clone(), rule: item });
        }

        let mut plan = acc.result();
        if rule.enabled && plan.effective_engine == RULE_ENGINE_KERNEL {
            let needed_entries = entry_candidates.len() as i64;
            let requested_entries = reserved_kernel_entries + needed_entries;
            if requested_entries > effective_kernel_rules_map_limit(configured_kernel_rules_map_limit, requested_entries) {
                plan.effective_engine = RULE_ENGINE_FALLBACK.into();
                if plan.fallback_reason.is_empty() {
                    plan.fallback_reason = kernel_rules_capacity_reason(configured_kernel_rules_map_limit, requested_entries);
                }
            } else {
                candidates.append(&mut entry_candidates);
                reserved_kernel_entries += needed_entries;
            }
        }
        rule_plans.insert(rule.id, plan);
    }
    for rule in rules.iter().filter(|rule| !rule.enabled) {
        rule_plans.entry(rule.id).or_default().disabled = true;
    }

    let range_preferred = planner.resolve_preferred_engine("");
    for pr in ranges {
        let invalid = validate_port_range_ports(pr);
        if !invalid.is_empty() {
            range_plans.insert(
                pr.id,
                RangeDataplanePlan {
                    preferred_engine: range_preferred.clone(),
                    effective_engine: RULE_ENGINE_FALLBACK.into(),
                    fallback_reason: invalid.to_string(),
                    ..Default::default()
                },
            );
            continue;
        }
        let owner = Owner { kind: WORKER_KIND_RANGE.into(), id: pr.id };
        let kernel_reason = family_fallback_cache.reason(&pr.in_ip, &pr.out_ip, pr.transparent);
        let variants = kernel_protocol_variants(&pr.protocol);
        if variants.is_empty() {
            range_plans.insert(
                pr.id,
                RangeDataplanePlan {
                    preferred_engine: range_preferred.clone(),
                    effective_engine: RULE_ENGINE_FALLBACK.into(),
                    fallback_reason: "kernel dataplane currently supports only single-protocol TCP/UDP rules".into(),
                    ..Default::default()
                },
            );
            continue;
        }

        let total_entries = (pr.end_port - pr.start_port + 1) * variants.len() as i64;
        let requested_entries = reserved_kernel_entries + total_entries;
        let mut plan = sample_kernel_range_plan(pr, variants, planner, &range_preferred, &kernel_reason);
        if pr.enabled && requested_entries > effective_kernel_rules_map_limit(configured_kernel_rules_map_limit, requested_entries) {
            if plan.effective_engine == RULE_ENGINE_KERNEL {
                plan.effective_engine = RULE_ENGINE_FALLBACK.into();
                if plan.fallback_reason.is_empty() {
                    plan.fallback_reason = kernel_rules_capacity_reason(configured_kernel_rules_map_limit, requested_entries);
                }
            }
            range_plans.insert(pr.id, plan);
            continue;
        }
        let kernel = plan.effective_engine == RULE_ENGINE_KERNEL;
        range_plans.insert(pr.id, plan);
        if !pr.enabled || !kernel {
            continue;
        }
        candidates.reserve(total_entries.max(0) as usize);
        let candidate_start = candidates.len();
        let mut all_expanded = true;
        let base = Rule {
            in_interface: pr.in_interface.clone(),
            in_ip: pr.in_ip.clone(),
            out_interface: pr.out_interface.clone(),
            out_ip: pr.out_ip.clone(),
            out_source_ip: pr.out_source_ip.clone(),
            remark: pr.remark.clone(),
            tag: pr.tag.clone(),
            enabled: pr.enabled,
            transparent: pr.transparent,
            engine_preference: RULE_ENGINE_AUTO.into(),
            kernel_log_kind: owner.kind.clone(),
            kernel_log_owner_id: owner.id,
            ..Default::default()
        };
        for port in pr.start_port..=pr.end_port {
            let out_port = pr.out_start_port + (port - pr.start_port);
            for proto in variants {
                let Ok(id) = allocate_synthetic_kernel_rule_id(&mut next_synthetic_id) else {
                    all_expanded = false;
                    continue;
                };
                let mut item = base.clone();
                item.id = id;
                item.in_port = port;
                item.out_port = out_port;
                item.protocol = (*proto).to_string();
                candidates.push(KernelCandidateRule { owner: owner.clone(), rule: item });
            }
        }
        if all_expanded {
            reserved_kernel_entries += (candidates.len() - candidate_start) as i64;
            continue;
        }
        let plan = range_plans.get_mut(&pr.id).expect("inserted above");
        plan.effective_engine = RULE_ENGINE_FALLBACK.into();
        if plan.fallback_reason.is_empty() {
            plan.fallback_reason = "kernel dataplane synthetic rule expansion failed".into();
        }
        candidates.truncate(candidate_start);
    }
    for pr in ranges.iter().filter(|pr| !pr.enabled) {
        range_plans.entry(pr.id).or_default().disabled = true;
    }

    (candidates, rule_plans, range_plans)
}

/// Go's reason when transparent owners share a backend.
pub const KERNEL_TRANSPARENT_UNIQUE_BACKEND_REASON: &str = "transparent kernel dataplane requires a unique backend endpoint per active protocol binding";

/// Go `applyKernelOwnerConstraints`: transparent kernel owners that share
/// a backend (out IP, out port, protocol) all fall back.
pub fn apply_kernel_owner_constraints(candidates: &[KernelCandidateRule], rule_plans: &mut Plans, range_plans: &mut Plans) {
    let mut grouped: BTreeMap<(&str, i64, &str), BTreeSet<&Owner>> = BTreeMap::new();
    for candidate in candidates {
        if !owner_is_kernel(&candidate.owner, rule_plans, range_plans, &NO_PLANS) || !candidate.rule.transparent {
            continue;
        }
        grouped
            .entry((candidate.rule.out_ip.as_str(), candidate.rule.out_port, candidate.rule.protocol.as_str()))
            .or_default()
            .insert(&candidate.owner);
    }
    let conflicting: BTreeSet<Owner> = grouped.into_values().filter(|owners| owners.len() >= 2).flatten().cloned().collect();
    for owner in &conflicting {
        apply_kernel_owner_fallback(owner, KERNEL_TRANSPARENT_UNIQUE_BACKEND_REASON, rule_plans, range_plans, None);
    }
}

/// Go `countActiveKernelCandidates`.
pub fn count_active_kernel_candidates(candidates: &[KernelCandidateRule], rule_plans: &Plans, range_plans: &Plans, egress_nat_plans: Option<&Plans>) -> i64 {
    let egress = egress_nat_plans.unwrap_or(&NO_PLANS);
    candidates.iter().filter(|candidate| owner_is_kernel(&candidate.owner, rule_plans, range_plans, egress)).count() as i64
}

/// Go `filterActiveKernelCandidates` (and `...Into`): the entries whose
/// owner's plan is the kernel.
pub fn filter_active_kernel_candidates(candidates: &[KernelCandidateRule], rule_plans: &Plans, range_plans: &Plans, egress_nat_plans: &Plans) -> Vec<KernelCandidateRule> {
    candidates.iter().filter(|candidate| owner_is_kernel(&candidate.owner, rule_plans, range_plans, egress_nat_plans)).cloned().collect()
}

/// Go `kernelCandidateRules` (and `...Into`).
pub fn kernel_candidate_rules(candidates: &[KernelCandidateRule]) -> Vec<Rule> {
    candidates.iter().map(|candidate| candidate.rule.clone()).collect()
}

/// Go `splitKernelFailureReason`: the "; "-separated parts, trimmed.
pub fn split_kernel_failure_reason(reason: &str) -> Vec<String> {
    let reason = go_trim_space(reason);
    if reason.is_empty() {
        return Vec::new();
    }
    let out: Vec<String> = reason.split("; ").map(go_trim_space).filter(|part| !part.is_empty()).map(str::to_string).collect();
    if out.is_empty() {
        return vec![reason.to_string()];
    }
    out
}

/// Go `appendKernelFailureReasons`: the parts of `reason` not in `dst` yet.
pub fn append_kernel_failure_reasons(mut dst: Vec<String>, reason: &str) -> Vec<String> {
    for part in split_kernel_failure_reason(reason) {
        if !dst.contains(&part) {
            dst.push(part);
        }
    }
    dst
}

/// Go `collectKernelOwnerFailures`: the owners whose entries did not all
/// run, with their deduplicated reasons; with `err` every owner fails with
/// it.
pub fn collect_kernel_owner_failures(candidates: &[KernelCandidateRule], results: &KernelRuleApplyResults, err: Option<&anyhow::Error>) -> BTreeMap<Owner, String> {
    let mut reasons_by_owner: BTreeMap<Owner, Vec<String>> = BTreeMap::new();
    match err {
        Some(err) => {
            let text = format!("{err:#}");
            for candidate in candidates {
                let reasons = reasons_by_owner.entry(candidate.owner.clone()).or_default();
                *reasons = append_kernel_failure_reasons(std::mem::take(reasons), &text);
            }
        }
        None => {
            for candidate in candidates {
                let result = results.get(&candidate.rule.id);
                if result.is_some_and(|result| result.running) {
                    continue;
                }
                let reason = match result {
                    Some(result) if !result.error.is_empty() => result.error.as_str(),
                    _ => "kernel dataplane did not report a running state",
                };
                let reasons = reasons_by_owner.entry(candidate.owner.clone()).or_default();
                *reasons = append_kernel_failure_reasons(std::mem::take(reasons), reason);
            }
        }
    }
    reasons_by_owner.into_iter().filter(|(_, reasons)| !reasons.is_empty()).map(|(owner, reasons)| (owner, reasons.join("; "))).collect()
}

/// Go `collectKernelOwnerFallbackMetadata`: the transient metadata of each
/// failed owner, from its first entry.
pub fn collect_kernel_owner_fallback_metadata(candidates: &[KernelCandidateRule], reasons: &BTreeMap<Owner, String>) -> BTreeMap<Owner, KernelTransientFallbackMetadata> {
    let mut out = BTreeMap::new();
    if candidates.is_empty() || reasons.is_empty() {
        return out;
    }
    let mut owner_rules: BTreeMap<&Owner, &Rule> = BTreeMap::new();
    for candidate in candidates {
        if reasons.contains_key(&candidate.owner) {
            owner_rules.entry(&candidate.owner).or_insert(&candidate.rule);
        }
    }
    for (owner, reason) in reasons {
        let Some(rule) = owner_rules.get(owner) else { continue };
        let metadata = kernel_transient_fallback_metadata_for_rule(rule, reason);
        if metadata.reason_class.is_empty() {
            continue;
        }
        out.insert(owner.clone(), metadata);
    }
    out
}

/// Go `countEnabledRules`.
pub fn count_enabled_rules(rules: &[Rule]) -> i64 {
    rules.iter().filter(|rule| rule.enabled).count() as i64
}

/// Go `countEnabledRanges`.
pub fn count_enabled_ranges(ranges: &[PortRange]) -> i64 {
    ranges.iter().filter(|pr| pr.enabled).count() as i64
}

/// Go `countEnabledEgressNATs`.
pub fn count_enabled_egress_nats(items: &[EgressNAT]) -> i64 {
    items.iter().filter(|item| item.enabled).count() as i64
}

fn plan_is_kernel(plans: &Plans, id: i64) -> bool {
    plans.get(&id).is_some_and(|plan| plan.effective_engine == RULE_ENGINE_KERNEL)
}

/// Go `countKernelRulePlans`.
pub fn count_kernel_rule_plans(rules: &[Rule], plans: &Plans) -> i64 {
    rules.iter().filter(|rule| rule.enabled && plan_is_kernel(plans, rule.id)).count() as i64
}

/// Go `countKernelRangePlans`.
pub fn count_kernel_range_plans(ranges: &[PortRange], plans: &Plans) -> i64 {
    ranges.iter().filter(|pr| pr.enabled && plan_is_kernel(plans, pr.id)).count() as i64
}

/// Go `countKernelEgressNATPlans`.
pub fn count_kernel_egress_nat_plans(items: &[EgressNAT], plans: &Plans) -> i64 {
    items.iter().filter(|item| item.enabled && plan_is_kernel(plans, item.id)).count() as i64
}

fn plan_should_log(plan: &RuleDataplanePlan) -> bool {
    plan.effective_engine == RULE_ENGINE_KERNEL || plan.kernel_eligible || !plan.kernel_reason.is_empty() || !plan.fallback_reason.is_empty()
}

/// Go `formatRangeDataplanePlanLog` ("" when the range needs no line).
pub fn format_range_dataplane_plan_log(pr: &PortRange, plan: &RangeDataplanePlan, default_engine: &str) -> String {
    if !plan_should_log(plan) {
        return String::new();
    }
    if plan.effective_engine == RULE_ENGINE_KERNEL {
        return format!(
            "kernel dataplane range plan: range={} preferred={} effective={} eligible={} reason={} in={}:{}-{} out={}:{} transparent={}",
            pr.id,
            plan.preferred_engine,
            plan.effective_engine,
            plan.kernel_eligible,
            quote(&plan.kernel_reason),
            pr.in_ip,
            pr.start_port,
            pr.end_port,
            pr.out_ip,
            pr.out_start_port,
            pr.transparent
        );
    }
    format!(
        "kernel dataplane range fallback: range={} default_engine={} preferred={} effective={} eligible={} kernel_reason={} fallback={} in={}:{}-{} out={}:{} transparent={}",
        pr.id,
        default_engine,
        plan.preferred_engine,
        plan.effective_engine,
        plan.kernel_eligible,
        quote(&plan.kernel_reason),
        quote(&plan.fallback_reason),
        pr.in_ip,
        pr.start_port,
        pr.end_port,
        pr.out_ip,
        pr.out_start_port,
        pr.transparent
    )
}

/// Go `formatRuleDataplanePlanLog` ("" when the rule needs no line).
pub fn format_rule_dataplane_plan_log(rule: &Rule, plan: &RuleDataplanePlan, default_engine: &str) -> String {
    if !plan_should_log(plan) {
        return String::new();
    }
    if plan.effective_engine == RULE_ENGINE_KERNEL {
        return format!(
            "kernel dataplane plan: rule={} preferred={} effective={} eligible={} reason={} in={}:{} out={}:{} transparent={}",
            rule.id,
            plan.preferred_engine,
            plan.effective_engine,
            plan.kernel_eligible,
            quote(&plan.kernel_reason),
            rule.in_ip,
            rule.in_port,
            rule.out_ip,
            rule.out_port,
            rule.transparent
        );
    }
    format!(
        "kernel dataplane fallback: rule={} default_engine={} preferred={} effective={} eligible={} kernel_reason={} fallback={} in={}:{} out={}:{} transparent={}",
        rule.id,
        default_engine,
        plan.preferred_engine,
        plan.effective_engine,
        plan.kernel_eligible,
        quote(&plan.kernel_reason),
        quote(&plan.fallback_reason),
        rule.in_ip,
        rule.in_port,
        rule.out_ip,
        rule.out_port,
        rule.transparent
    )
}

/// Go `kernel dataplane planner summary: ...` (the format string of
/// redistributeWorkersGeneration's logPlannerSummary call).
#[allow(clippy::too_many_arguments)]
pub fn format_kernel_planner_summary(
    default_engine: &str,
    enabled_rules: i64,
    enabled_ranges: i64,
    enabled_egress_nats: i64,
    kernel_target_rules: i64,
    kernel_target_ranges: i64,
    kernel_target_egress_nats: i64,
    kernel_target_entries: i64,
    kernel_rules_map_capacity: i64,
    capacity_mode: &str,
    profile_fields: &str,
) -> String {
    format!(
        "kernel dataplane planner summary: default_engine={default_engine} enabled_rules={enabled_rules} enabled_ranges={enabled_ranges} enabled_egress_nats={enabled_egress_nats} kernel_target_rules={kernel_target_rules} kernel_target_ranges={kernel_target_ranges} kernel_target_egress_nats={kernel_target_egress_nats} kernel_target_entries={kernel_target_entries} kernel_rules_map_capacity={kernel_rules_map_capacity} capacity_mode={capacity_mode} {profile_fields}"
    )
}

impl PlanState {
    /// Go `logRuleDataplanePlans`: the plan line of every enabled rule (by
    /// id) that changed since the last call. Returns the lines to log.
    pub fn take_rule_dataplane_plan_logs(&mut self, rules: &[Rule], plans: &Plans, default_engine: &str) -> Vec<String> {
        let mut changed = Vec::new();
        if rules.is_empty() || plans.is_empty() {
            self.last_rule_plan_log = BTreeMap::new();
            return changed;
        }
        let mut ordered: Vec<&Rule> = rules.iter().filter(|rule| rule.enabled).collect();
        ordered.sort_by_key(|rule| rule.id);
        let mut next = BTreeMap::new();
        for rule in ordered {
            let Some(plan) = plans.get(&rule.id) else { continue };
            let line = format_rule_dataplane_plan_log(rule, plan, default_engine);
            if line.is_empty() {
                continue;
            }
            if self.last_rule_plan_log.get(&rule.id) != Some(&line) {
                changed.push(line.clone());
            }
            next.insert(rule.id, line);
        }
        self.last_rule_plan_log = next;
        changed
    }

    /// Go `logRangeDataplanePlans` (see [`PlanState::take_rule_dataplane_plan_logs`]).
    pub fn take_range_dataplane_plan_logs(&mut self, ranges: &[PortRange], plans: &Plans, default_engine: &str) -> Vec<String> {
        let mut changed = Vec::new();
        if ranges.is_empty() || plans.is_empty() {
            self.last_range_plan_log = BTreeMap::new();
            return changed;
        }
        let mut ordered: Vec<&PortRange> = ranges.iter().filter(|pr| pr.enabled).collect();
        ordered.sort_by_key(|pr| pr.id);
        let mut next = BTreeMap::new();
        for pr in ordered {
            let Some(plan) = plans.get(&pr.id) else { continue };
            let line = format_range_dataplane_plan_log(pr, plan, default_engine);
            if line.is_empty() {
                continue;
            }
            if self.last_range_plan_log.get(&pr.id) != Some(&line) {
                changed.push(line.clone());
            }
            next.insert(pr.id, line);
        }
        self.last_range_plan_log = next;
        changed
    }

    /// Go `logPlannerSummary`: the line when it differs from the last one.
    pub fn take_planner_summary(&mut self, line: String) -> Option<String> {
        if line == self.last_planner_summary {
            return None;
        }
        self.last_planner_summary = line.clone();
        Some(line)
    }
}

/// Logs the lines [`PlanState`]'s `take_*` returned (Go `log.Print`).
pub fn log_plan_lines(lines: &[String]) {
    for line in lines {
        log::print!("{line}");
    }
}

/// Go `isTransientKernelFallbackReason`: a reason a later netlink event or
/// retry can clear (a missing neighbour, FDB entry or source address).
pub fn is_transient_kernel_fallback_reason(reason: &str) -> bool {
    let text = to_lower(go_trim_space(reason));
    if text.is_empty() {
        return false;
    }
    let has = |needle: &str| text.contains(needle);
    has("no learned ipv4 neighbor entry was found")
        || has("requires a learned ipv4 neighbor entry")
        || has("no forwarding database entry matched the backend mac")
        || has("outbound source ip is not assigned to the selected outbound interface")
        || (has("preferred source ipv4") && has("is not assigned"))
        || (has("preferred source ipv6") && has("is not assigned"))
        || has("route lookup returned no usable source ipv4")
        || has("route lookup returned no usable source ipv6")
}

/// Go `isPressureTriggeredKernelFallbackReason`.
pub fn is_pressure_triggered_kernel_fallback_reason(reason: &str) -> bool {
    let text = to_lower(go_trim_space(reason));
    !text.is_empty() && text.contains("kernel dataplane pressure")
}

/// Go `normalizeTransientKernelFallbackReason`: the class of a fallback
/// reason the retries and summaries count by.
pub fn normalize_transient_kernel_fallback_reason(reason: &str) -> String {
    let text = to_lower(go_trim_space(reason));
    let has = |needle: &str| text.contains(needle);
    if has("no learned ipv4 neighbor entry was found") || has("requires a learned ipv4 neighbor entry") {
        return "neighbor_missing".to_string();
    }
    if has("no forwarding database entry matched the backend mac") {
        return "fdb_missing".to_string();
    }
    if has("outbound source ip is not assigned to the selected outbound interface")
        || (has("preferred source ipv4") && has("is not assigned"))
        || (has("preferred source ipv6") && has("is not assigned"))
        || has("route lookup returned no usable source ipv4")
        || has("route lookup returned no usable source ipv6")
    {
        return "source_ip_unassigned".to_string();
    }
    if has("kernel dataplane pressure") {
        return "table_pressure".to_string();
    }
    if text.is_empty() {
        return "unknown".to_string();
    }
    text
}

/// A fallback plan of an eligible owner (the plans the retries look at).
fn eligible_fallback(plan: &RuleDataplanePlan) -> bool {
    plan.effective_engine != RULE_ENGINE_KERNEL && plan.kernel_eligible
}

/// Whether the kernel does not carry the owner because of the machine's
/// state - an interface, address or route that can come later, or come back -
/// rather than because of the rule. A userspace worker carries it meanwhile;
/// without userspace forwarding, nothing does.
pub fn waits_for_the_host(plan: &RuleDataplanePlan) -> bool {
    if plan.disabled || plan.effective_engine == RULE_ENGINE_KERNEL {
        return false;
    }
    let text = to_lower(go_trim_space(&plan.fallback_reason));
    // The contexts of prepare_kernel_rule's lookups.
    ["resolve inbound ", "resolve outbound ", "resolve reply interfaces", "no attachable member interfaces"].iter().any(|lookup| text.contains(lookup))
        || is_transient_kernel_fallback_reason(&text)
}

impl PmState {
    /// Go `hasTransientKernelFallbacksLocked`.
    pub fn has_transient_kernel_fallbacks_locked(&self) -> bool {
        let plans = &self.plans;
        plans.rule_plans.values().chain(plans.range_plans.values()).any(waits_for_the_host)
    }

    /// When to distribute the rules again after a change of the machine's
    /// interfaces or addresses (`trigger`) at `now`: None without an owner
    /// that waits for one ([`waits_for_the_host`]), or when a request that
    /// will see the change is due already. At most every 3 seconds, and a
    /// burst's last change is not lost.
    pub fn redistribute_for_host_change_locked(&mut self, trigger: &KernelNetlinkRecoveryTrigger, now: &GoTime) -> Option<GoDuration> {
        let links = trigger.has_source("link") || trigger.has_source("netlink");
        if !links && !trigger.has_source("addr") {
            return None;
        }
        // Every router advertisement renews IPv6 addresses: no news for a
        // rule between IPv4 addresses.
        let concerns = |plan: &RuleDataplanePlan| waits_for_the_host(plan) && (links || trigger.matches_addr_family(&plan.addr_refresh.family));
        if !self.plans.rule_plans.values().chain(self.plans.range_plans.values()).any(concerns) {
            return None;
        }
        let last = &self.kernel_netlink.host_change_redistribute_at;
        let mut due = now.add(REDISTRIBUTE_RETRY_DELAY);
        if !last.is_zero() {
            if now.before(last) {
                return None;
            }
            let earliest = last.add(KERNEL_NETLINK_RETRY_DEBOUNCE);
            if due.before(&earliest) {
                due = earliest;
            }
        }
        let delay = due.sub(now);
        self.kernel_netlink.host_change_redistribute_at = due;
        Some(delay)
    }

    /// Go `hasPressureTriggeredKernelFallbacksLocked`.
    pub fn has_pressure_triggered_kernel_fallbacks_locked(&self) -> bool {
        let plans = &self.plans;
        plans
            .rule_plans
            .values()
            .chain(plans.range_plans.values())
            .any(|plan| eligible_fallback(plan) && is_pressure_triggered_kernel_fallback_reason(&plan.fallback_reason))
    }

    /// Go `summarizeTransientKernelFallbacksLocked`:
    /// `rules=N ranges=M reasons=class=count,...` ("" without any).
    pub fn summarize_transient_kernel_fallbacks_locked(&self) -> String {
        summarize_transient_kernel_fallback_plans(&self.plans.rule_plans, &self.plans.range_plans)
    }

    /// Go `takeKernelRetryLogLineLocked`: the retry line for `summary`
    /// unless the same one was logged less than 10 minutes ago.
    pub fn take_kernel_retry_log_line_locked(&mut self, summary: &str, now: &GoTime) -> String {
        let summary = go_trim_space(summary);
        let retry = &mut self.kernel_retry;
        if summary.is_empty() {
            retry.last_kernel_retry_log.clear();
            retry.kernel_retry_log_at = GoTime::default();
            return String::new();
        }
        if summary == retry.last_kernel_retry_log && !retry.kernel_retry_log_at.is_zero() && now.sub(&retry.kernel_retry_log_at) < KERNEL_FALLBACK_RETRY_LOG_EVERY {
            return String::new();
        }
        retry.last_kernel_retry_log = summary.to_string();
        retry.kernel_retry_log_at = now.clone();
        format!("kernel dataplane retry: re-evaluating transient kernel path fallbacks ({summary})")
    }
}

impl ProcessManager {
    /// Whether distributing the rules again can put an owner that waits for
    /// the machine ([`waits_for_the_host`]) into the kernel. The periodic
    /// retry asks first: a distribution looks at everything else too and
    /// starts the traffic rates over, every 30 seconds for as long as, say,
    /// an interface stays away. It blocks (store, netlink).
    pub fn kernel_may_take_a_waiting_owner(&self) -> bool {
        let (Some(runtime), Some(db)) = (self.kernel_runtime.clone(), self.db.as_ref()) else { return true };
        let (rule_ids, range_ids) = {
            let st = self.state.lock();
            let waiting = |plans: &Plans| plans.iter().filter(|(_, plan)| waits_for_the_host(plan)).map(|(id, plan)| (*id, plan.kernel_eligible)).collect::<BTreeMap<i64, bool>>();
            (waiting(&st.plans.rule_plans), waiting(&st.plans.range_plans))
        };
        // The planner takes these: what failed is the kernel's own attempt,
        // and only another one tells.
        if rule_ids.values().chain(range_ids.values()).any(|eligible| *eligible) {
            return true;
        }
        let (Ok(mut rules), Ok(mut ranges)) = (db_get_rules(db), db_get_ranges(db)) else { return true };
        rules.retain(|rule| rule_ids.contains_key(&rule.id));
        ranges.retain(|range| range_ids.contains_key(&range.id));
        if rules.len() < rule_ids.len() || ranges.len() < range_ids.len() {
            // A plugin's rule: it is not in the store.
            return true;
        }
        let (default_engine, limit) = self.cfg.as_deref().map_or((RULE_ENGINE_AUTO, 0), |cfg| (cfg.default_engine.as_str(), cfg.kernel_rules_map_limit));
        let planner = new_rule_dataplane_planner(Some(runtime), default_engine);
        let (_, rule_plans, range_plans) = build_kernel_candidate_rules(&rules, &ranges, &planner, limit);
        rule_plans.values().chain(range_plans.values()).any(|plan| !plan.disabled && plan.effective_engine == RULE_ENGINE_KERNEL)
    }
}

/// The body of [`PmState::summarize_transient_kernel_fallbacks_locked`].
pub fn summarize_transient_kernel_fallback_plans(rule_plans: &Plans, range_plans: &Plans) -> String {
    let mut reason_counts: BTreeMap<String, i64> = BTreeMap::new();
    let mut count = |plans: &Plans| {
        let mut n = 0i64;
        for plan in plans.values() {
            if !waits_for_the_host(plan) {
                continue;
            }
            n += 1;
            let reason = if is_transient_kernel_fallback_reason(&plan.fallback_reason) {
                normalize_transient_kernel_fallback_reason(&plan.fallback_reason)
            } else {
                "host_lookup_failed".to_string()
            };
            *reason_counts.entry(reason).or_default() += 1;
        }
        n
    };
    let rule_count = count(rule_plans);
    let range_count = count(range_plans);
    if rule_count == 0 && range_count == 0 {
        return String::new();
    }
    // Go sorted the "reason=count" strings.
    let mut reasons: Vec<String> = reason_counts.into_iter().map(|(reason, count)| format!("{reason}={count}")).collect();
    reasons.sort();
    format!("rules={rule_count} ranges={range_count} reasons={}", reasons.join(","))
}

/// Go `mergeKernelEngineName`: one engine name, or "mixed".
pub fn merge_kernel_engine_name(current: &str, next: &str) -> String {
    let (current, next) = (go_trim_space(current), go_trim_space(next));
    if current.is_empty() {
        return next.to_string();
    }
    if next.is_empty() || current == next {
        return current.to_string();
    }
    "mixed".to_string()
}

#[cfg(test)]
mod tests;
