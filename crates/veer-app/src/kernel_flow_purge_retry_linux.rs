//! Port of internal/app/kernel_flow_purge_retry_linux.go: the flows of
//! rules a reconcile replaces, purged now, deferred for a grace period, or
//! retried after a failed purge.
//!
//! Some rules leave the dataplane only for a moment. A drain removes every
//! rule at once, and an egress NAT whose exit loses its address is replaced
//! by a drop guard until the address returns. Their flows stay for
//! [`KERNEL_DEFERRED_FLOW_GRACE`] so that a rule coming back unchanged keeps
//! its connections; a rule that comes back with a different contract, or
//! not at all, has its flows purged.
//!
//! State: [`KernelDeferredFlowRules`] and [`KernelFlowPurgeRetryState`] are
//! fields of the runtime's locked state (Go's `rt.deferredFlows`,
//! `rt.flowPurgeRetry`, under `rt.mu`). The XDP runtime's methods of the Go
//! file (`expireDeferredFlowRulesLocked`, `pendingFlowPurgesForHandoffLocked`,
//! `retryPendingFlowPurgesLocked` on `xdpKernelRuleRuntime`) go with that
//! type in kernel_runtime_xdp_linux.rs; they reuse the generic pieces here.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};
use veer_sys::netlink;

use crate::kernel_runtime::KernelRuleStats;
use crate::kernel_runtime_linux::{
    collect_prepared_kernel_rule_flow_purge_targets, kernel_rule_match_key_for, kernel_runtime_map_refs_from_collection,
    merge_kernel_stats_corrections, purge_kernel_flows_for_targets, KernelFlowPurgeTarget, KernelRuleMatchKey, PreparedKernelRule,
    TcRuntimeState, KERNEL_RULE_FLAG_DROP,
};
use crate::kernel_dualstack_maps_linux::prepared_kernel_rule_flow_revision;
use crate::kernel_runtime_occupancy_linux::sync_kernel_occupancy_map_from_collection_exact;
use crate::kernel_tc_flow_cache_linux::{settle_kernel_tc_flow_cache, KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME};

/// Go `kernelDeferredFlowGrace`.
pub const KERNEL_DEFERRED_FLOW_GRACE: GoDuration = GoDuration::from_secs(30);

/// Go `kernelDeferredFlowRule[T]`.
#[derive(Debug, Clone, Default)]
pub struct KernelDeferredFlowRule<T> {
    pub rule: T,
    pub at: GoTime,
}

/// Go `kernelDeferredFlowRules[T]`: rules that left the dataplane but whose
/// flows were kept. They are part of the next reconcile's purge baseline;
/// without them the flows of a rule that returns changed, or never
/// returns, would only leave by idle timeout.
#[derive(Debug, Clone)]
pub struct KernelDeferredFlowRules<T> {
    pub items: Vec<KernelDeferredFlowRule<T>>,
}

impl<T> Default for KernelDeferredFlowRules<T> {
    fn default() -> Self {
        KernelDeferredFlowRules { items: Vec::new() }
    }
}

impl<T: Clone> KernelDeferredFlowRules<T> {
    /// Go `record`.
    pub fn record(&mut self, rules: Vec<T>, now: &GoTime) {
        self.items.extend(rules.into_iter().map(|rule| KernelDeferredFlowRule { rule, at: now.clone() }));
    }

    /// Go `rules`.
    pub fn rules(&self) -> Vec<T> {
        self.items.iter().map(|item| item.rule.clone()).collect()
    }

    /// Go `baseline`: the rules whose flows may still be in the maps, the
    /// deferred rules followed by `current`.
    pub fn baseline(&self, current: &[T]) -> Vec<T> {
        let mut out = self.rules();
        out.extend_from_slice(current);
        out
    }

    /// Go `expire`: removes the rules whose grace ran out and returns them.
    pub fn expire(&mut self, now: &GoTime) -> Vec<T> {
        let mut expired = Vec::new();
        self.items.retain(|item| {
            if now.sub(&item.at) >= KERNEL_DEFERRED_FLOW_GRACE {
                expired.push(item.rule.clone());
                false
            } else {
                true
            }
        });
        expired
    }

    /// Go `replace`.
    pub fn replace(&mut self, items: Vec<KernelDeferredFlowRule<T>>) {
        self.items = items;
    }

    /// Go `reset`.
    pub fn reset(&mut self) {
        self.items.clear();
    }
}

/// Go `kernelFlowPurgePlan`: what a reconcile does with the flows of the
/// rules it replaces, purge targets now and rules whose purge waits for the
/// grace.
#[derive(Debug, Clone, Default)]
pub struct KernelFlowPurgePlan {
    pub targets: BTreeSet<KernelFlowPurgeTarget>,
    pub deferred: Vec<KernelDeferredFlowRule<PreparedKernelRule>>,
}

/// Go `kernelGuardedRuleKey`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelGuardedRuleKey {
    pub match_key: KernelRuleMatchKey,
    pub rule_id: i64,
}

/// Go `planPreparedKernelRuleFlowPurge`: decides what happens to the flows
/// of the deferred and current rules when `next` replaces them. An egress
/// NAT whose exit lost its address becomes a drop guard; the flows of its
/// last working contract stay for the grace. Deferral needs every interface
/// the flows are keyed on to still exist.
pub fn plan_prepared_kernel_rule_flow_purge(
    deferred: &[KernelDeferredFlowRule<PreparedKernelRule>],
    current: &[PreparedKernelRule],
    next: &[PreparedKernelRule],
    now: &GoTime,
    link_exists: &dyn Fn(i64) -> bool,
) -> KernelFlowPurgePlan {
    let mut candidates: Vec<KernelDeferredFlowRule<PreparedKernelRule>> = deferred.to_vec();
    candidates.extend(current.iter().map(|item| KernelDeferredFlowRule { rule: item.clone(), at: now.clone() }));
    let base: Vec<PreparedKernelRule> = candidates.iter().map(|candidate| candidate.rule.clone()).collect();
    let mut plan = KernelFlowPurgePlan { targets: collect_prepared_kernel_rule_flow_purge_targets(&base, next), deferred: Vec::new() };
    if plan.targets.is_empty() {
        return plan;
    }
    let guarded = guarded_prepared_kernel_rules(next);
    if guarded.is_empty() {
        return plan;
    }
    for candidate in candidates {
        let item = &candidate.rule;
        if item.value.flags & KERNEL_RULE_FLAG_DROP != 0 || now.sub(&candidate.at) >= KERNEL_DEFERRED_FLOW_GRACE {
            continue;
        }
        if !guarded.contains(&KernelGuardedRuleKey { match_key: kernel_rule_match_key_for(&item.rule), rule_id: item.rule.id }) {
            continue;
        }
        let revision = match prepared_kernel_rule_flow_revision(item) {
            Ok(revision) if revision != 0 => revision,
            _ => continue,
        };
        let target = KernelFlowPurgeTarget { rule_id: item.rule.id as u32, rule_revision: revision, if_index: 0 };
        if !plan.targets.contains(&target) || !prepared_kernel_rule_flow_links_exist(item, Some(link_exists)) {
            continue;
        }
        plan.targets.remove(&target);
        plan.deferred.push(candidate);
    }
    plan
}

/// Go `guardedPreparedKernelRules`: the rules `next` prepares only as drop
/// guards.
pub fn guarded_prepared_kernel_rules(next: &[PreparedKernelRule]) -> BTreeSet<KernelGuardedRuleKey> {
    let key = |item: &PreparedKernelRule| KernelGuardedRuleKey { match_key: kernel_rule_match_key_for(&item.rule), rule_id: item.rule.id };
    let mut guarded: BTreeSet<KernelGuardedRuleKey> =
        next.iter().filter(|item| item.value.flags & KERNEL_RULE_FLAG_DROP != 0).map(key).collect();
    if guarded.is_empty() {
        return guarded;
    }
    for item in next.iter().filter(|item| item.value.flags & KERNEL_RULE_FLAG_DROP == 0) {
        guarded.remove(&key(item));
    }
    guarded
}

/// Go `preparedKernelRuleFlowLinksExist`.
pub fn prepared_kernel_rule_flow_links_exist(item: &PreparedKernelRule, link_exists: Option<&dyn Fn(i64) -> bool>) -> bool {
    let Some(link_exists) = link_exists else { return false };
    [item.in_if_index, item.out_if_index].iter().chain(&item.reply_if_indexes).all(|&ifindex| ifindex <= 0 || link_exists(ifindex))
}

/// Go `kernelLinkIndexExists`.
pub fn kernel_link_index_exists(ifindex: i64) -> bool {
    netlink::link_by_index(ifindex as i32).is_ok()
}

/// Go `kernelLinkIndexGone`: no interface has ifindex. Only a definite
/// "not found" counts: a lookup that fails for another reason leaves the
/// interface treated as present.
pub fn kernel_link_index_gone(ifindex: i64) -> bool {
    if ifindex <= 0 {
        return false;
    }
    match netlink::link_by_index(ifindex as i32) {
        Ok(_) => false,
        Err(err) => netlink::is_link_not_found(&err),
    }
}

impl TcRuntimeState {
    /// Go `expireDeferredFlowRulesLocked`.
    pub fn expire_deferred_flow_rules_locked(&mut self, now: &GoTime) {
        let expired = self.deferred_flows.expire(now);
        let targets = collect_prepared_kernel_rule_flow_purge_targets(&expired, &[]);
        if !targets.is_empty() {
            self.flow_purge_retry.add(&targets);
            log::printf!(
                "kernel dataplane maintenance: rules did not return within {}, purging flows for {} flow purge target(s)",
                KERNEL_DEFERRED_FLOW_GRACE,
                targets.len()
            );
        }
    }

    /// Go `pendingFlowPurgesForHandoffLocked`: hands the deferred rules to a
    /// hot-restart successor as ordinary purges (the successor does not
    /// inherit the grace).
    pub fn pending_flow_purges_for_handoff_locked(&self) -> BTreeSet<KernelFlowPurgeTarget> {
        let pending = self.flow_purge_retry.snapshot();
        merge_kernel_flow_purge_targets(pending, &collect_prepared_kernel_rule_flow_purge_targets(&self.deferred_flows.rules(), &[]))
    }

    /// Go `retryPendingFlowPurgesLocked`: the count stands with the error.
    pub fn retry_pending_flow_purges_locked(&mut self) -> (i64, Result<()>) {
        let Some(coll) = self.coll.clone() else { return (0, Ok(())) };
        if self.flow_purge_retry.targets.is_empty() {
            return (0, Ok(()));
        }
        let refs = kernel_runtime_map_refs_from_collection(Some(&coll));
        let (corrections, deleted, purge_result) =
            self.flow_purge_retry.run(None, &mut |targets| purge_kernel_flows_for_targets(&refs, targets, false));
        if deleted > 0 {
            settle_kernel_tc_flow_cache(coll.maps.get(KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME));
        }
        merge_kernel_stats_corrections(&mut self.stats_correction, &corrections);
        let mut errs = Vec::new();
        let purge_failed = purge_result.is_err();
        if let Err(err) = purge_result {
            errs.push(err);
        }
        if deleted > 0 || purge_failed {
            if let Err(err) = sync_kernel_occupancy_map_from_collection_exact(&coll, true) {
                errs.push(err);
            }
        }
        if errs.is_empty() {
            return (deleted, Ok(()));
        }
        let joined = errs.iter().map(|err| format!("{err:#}")).collect::<Vec<_>>().join("\n");
        (deleted, Err(anyhow::anyhow!("retry pending tc flow purge: {joined}")))
    }
}

/// Go `mergeKernelFlowPurgeTargets`.
pub fn merge_kernel_flow_purge_targets(
    mut into: BTreeSet<KernelFlowPurgeTarget>,
    from: &BTreeSet<KernelFlowPurgeTarget>,
) -> BTreeSet<KernelFlowPurgeTarget> {
    into.extend(from.iter().copied());
    into
}

/// The purge a [`KernelFlowPurgeRetryState`] runs (Go `kernelFlowPurgeFunc`):
/// stats corrections, entries deleted and the error, which the counts stand
/// with.
pub type KernelFlowPurgeFn<'f> = dyn FnMut(&BTreeSet<KernelFlowPurgeTarget>) -> (BTreeMap<u32, KernelRuleStats>, i64, Result<()>) + 'f;

/// Go `kernelFlowPurgeRetryState`: purge targets that still have to run.
#[derive(Debug, Clone, Default)]
pub struct KernelFlowPurgeRetryState {
    pub targets: BTreeSet<KernelFlowPurgeTarget>,
}

impl KernelFlowPurgeRetryState {
    /// Go `add`: a rule wildcard covers every revision of its rule and a
    /// whole revision covers its interface-scoped targets.
    pub fn add(&mut self, targets: &BTreeSet<KernelFlowPurgeTarget>) {
        for target in targets {
            if target.rule_id == 0 {
                continue;
            }
            let wildcard = KernelFlowPurgeTarget { rule_id: target.rule_id, ..Default::default() };
            if target.rule_revision != 0 && self.targets.contains(&wildcard) {
                continue;
            }
            if target.if_index != 0 {
                let full_revision = KernelFlowPurgeTarget { rule_id: target.rule_id, rule_revision: target.rule_revision, if_index: 0 };
                if self.targets.contains(&full_revision) {
                    continue;
                }
            }
            self.targets.retain(|pending| {
                pending.rule_id != target.rule_id
                    || !(target.rule_revision == 0 || (target.if_index == 0 && pending.rule_revision == target.rule_revision))
            });
            self.targets.insert(*target);
        }
    }

    /// Go `snapshot`.
    pub fn snapshot(&self) -> BTreeSet<KernelFlowPurgeTarget> {
        self.targets.clone()
    }

    /// Go `run`: adds `new_targets` and purges every pending target; the
    /// targets stay pending when the purge fails.
    pub fn run(
        &mut self,
        new_targets: Option<&BTreeSet<KernelFlowPurgeTarget>>,
        purge: &mut KernelFlowPurgeFn<'_>,
    ) -> (BTreeMap<u32, KernelRuleStats>, i64, Result<()>) {
        if let Some(new_targets) = new_targets {
            self.add(new_targets);
        }
        let targets = self.snapshot();
        if targets.is_empty() {
            return (BTreeMap::new(), 0, Ok(()));
        }
        let (corrections, deleted, result) = purge(&targets);
        if result.is_ok() {
            for target in &targets {
                self.targets.remove(target);
            }
        }
        (corrections, deleted, result)
    }

    /// Go `reset`.
    pub fn reset(&mut self) {
        self.targets.clear();
    }
}

#[cfg(test)]
mod tests {
    //! kernel_flow_purge_retry_linux_test.go (the hot-restart metadata
    //! tests belong to group 3b-5's kernel_runtime_hotrestart_linux.rs).
    use anyhow::anyhow;

    use super::*;
    use crate::kernel_runtime_linux::{TcRuleKeyV4, TcRuleValueV4, KERNEL_RULE_FLAG_EGRESS_NAT, KERNEL_RULE_FLAG_FULL_NAT};
    use crate::model::Rule;

    fn target(rule_id: u32, rule_revision: u64, if_index: u32) -> KernelFlowPurgeTarget {
        KernelFlowPurgeTarget { rule_id, rule_revision, if_index }
    }

    fn set(items: &[KernelFlowPurgeTarget]) -> BTreeSet<KernelFlowPurgeTarget> {
        items.iter().copied().collect()
    }

    // TestKernelFlowPurgeRetryStateRetainsFailedTargetsAndUnionsNewTargets.
    #[test]
    fn kernel_flow_purge_retry_state_retains_failed_targets_and_unions_new_targets() {
        let (first, second) = (target(41, 1001, 55), target(42, 1002, 66));
        let mut state = KernelFlowPurgeRetryState::default();
        let mut calls = 0;
        let (corrections, deleted, result) = state.run(Some(&set(&[first])), &mut |targets| {
            calls += 1;
            assert_eq!(targets, &set(&[first]));
            (BTreeMap::from([(41, KernelRuleStats { tcp_active_conns: -1, ..Default::default() })]), 1, Err(anyhow!("partial purge")))
        });
        assert!(result.is_err());
        assert_eq!((deleted, corrections[&41].tcp_active_conns), (1, -1), "partial result retained");
        assert!(state.snapshot().contains(&first), "failed purge target was not retained");

        let (corrections, deleted, result) = state.run(Some(&set(&[second])), &mut |targets| {
            calls += 1;
            assert_eq!(targets, &set(&[first, second]), "failed and new targets");
            (BTreeMap::new(), 0, Ok(()))
        });
        result.unwrap();
        assert_eq!((deleted, corrections.len()), (0, 0));
        assert_eq!(calls, 2);
        assert!(state.snapshot().is_empty());
    }

    // TestKernelFlowPurgeRetryStateCoalescesCoveredScopedTargets.
    #[test]
    fn kernel_flow_purge_retry_state_coalesces_covered_scoped_targets() {
        let mut state = KernelFlowPurgeRetryState::default();
        state.add(&set(&[target(41, 1001, 55), target(41, 1001, 66), target(41, 1002, 77)]));
        state.add(&set(&[target(41, 1001, 0)]));
        assert_eq!(state.snapshot(), set(&[target(41, 1001, 0), target(41, 1002, 77)]));
        state.add(&set(&[target(41, 0, 0), target(41, 1003, 88)]));
        assert_eq!(state.snapshot(), set(&[target(41, 0, 0)]));
        state.add(&set(&[target(0, 5, 5)]));
        assert_eq!(state.snapshot().len(), 1, "rule 0 is never a target");
        state.reset();
        assert!(state.snapshot().is_empty());
    }

    fn at(secs: i64) -> GoTime {
        GoTime::unix(secs, 0)
    }

    // TestKernelDeferredFlowRulesExpireEachRuleAfterItsOwnGrace.
    #[test]
    fn kernel_deferred_flow_rules_expire_each_rule_after_its_own_grace() {
        let rule = |id: i64| PreparedKernelRule { rule: Rule { id, ..Default::default() }, ..Default::default() };
        let mut deferred = KernelDeferredFlowRules::<PreparedKernelRule>::default();
        assert!(deferred.baseline(&[]).is_empty());
        let start = at(100);
        assert!(deferred.expire(&start.add(GoDuration::from_secs(3600))).is_empty());
        deferred.record(vec![rule(1)], &start);
        deferred.record(vec![rule(2)], &start.add(GoDuration::from_secs(10)));
        assert!(deferred.expire(&start.add(KERNEL_DEFERRED_FLOW_GRACE - GoDuration::from_secs(1))).is_empty());
        // A later record must not extend an earlier one.
        let got = deferred.expire(&start.add(KERNEL_DEFERRED_FLOW_GRACE));
        assert_eq!(got.iter().map(|item| item.rule.id).collect::<Vec<_>>(), vec![1]);
        let baseline = deferred.baseline(&[rule(3)]);
        assert_eq!(baseline.iter().map(|item| item.rule.id).collect::<Vec<_>>(), vec![2, 3]);
        deferred.reset();
        assert_eq!(deferred.baseline(&[rule(3)]).len(), 1);
        assert!(deferred.expire(&start.add(GoDuration::from_secs(3600))).is_empty());
    }

    fn working_and_guard() -> (PreparedKernelRule, PreparedKernelRule) {
        let rule = Rule {
            id: 81,
            in_interface: "lan0".into(),
            out_interface: "wan0".into(),
            protocol: "tcp".into(),
            kernel_mode: "egress_nat".into(),
            ..Default::default()
        };
        let working = PreparedKernelRule {
            rule: rule.clone(),
            in_if_index: 10,
            out_if_index: 3,
            reply_if_indexes: vec![3],
            key: TcRuleKeyV4 { if_index: 10, proto: 6, ..Default::default() },
            value: TcRuleValueV4 {
                rule_id: 81,
                flags: KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT,
                out_if_index: 3,
                nat_addr: 5,
                ..Default::default()
            },
            ..Default::default()
        };
        let guard = PreparedKernelRule {
            rule,
            in_if_index: 10,
            out_if_index: 10,
            key: working.key,
            value: TcRuleValueV4 {
                rule_id: 81,
                flags: KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT | KERNEL_RULE_FLAG_DROP,
                out_if_index: 10,
                ..Default::default()
            },
            ..Default::default()
        };
        (working, guard)
    }

    // TestEgressNATGuardDefersFlowPurgeUntilTheExitReturnsOrTheGraceEnds.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-5): kernel_rule_match_key_for is a stub"]
    fn egress_nat_guard_defers_flow_purge_until_the_exit_returns_or_the_grace_ends() {
        let (working, guard) = working_and_guard();
        let working_target = target(81, prepared_kernel_rule_flow_revision(&working).unwrap(), 0);
        let all_links = |_: i64| true;
        let start = at(1000);
        let plan = plan_prepared_kernel_rule_flow_purge(&[], &[working.clone()], &[guard.clone()], &start, &all_links);
        assert!(plan.targets.is_empty() && plan.deferred.len() == 1 && plan.deferred[0].rule.value.nat_addr == 5 && plan.deferred[0].at == start);
        let later = plan_prepared_kernel_rule_flow_purge(&plan.deferred, &[guard.clone()], &[guard.clone()], &start.add(GoDuration::from_secs(10)), &all_links);
        assert!(later.targets.is_empty() && later.deferred.len() == 1 && later.deferred[0].at == start);
        let back = plan_prepared_kernel_rule_flow_purge(&later.deferred, &[guard.clone()], &[working.clone()], &start.add(GoDuration::from_secs(20)), &all_links);
        assert!(back.targets.is_empty() && back.deferred.is_empty());
        let mut changed = working.clone();
        changed.value.nat_addr = 6;
        let moved = plan_prepared_kernel_rule_flow_purge(&later.deferred, &[guard.clone()], &[changed], &start.add(GoDuration::from_secs(20)), &all_links);
        assert_eq!(moved.targets, set(&[working_target]));
        assert!(moved.deferred.is_empty());
        let removed = plan_prepared_kernel_rule_flow_purge(&later.deferred, &[guard.clone()], &[], &start.add(GoDuration::from_secs(20)), &all_links);
        assert_eq!(removed.targets, set(&[working_target]));
        let expired = plan_prepared_kernel_rule_flow_purge(&later.deferred, &[guard.clone()], &[guard.clone()], &start.add(KERNEL_DEFERRED_FLOW_GRACE), &all_links);
        assert_eq!(expired.targets, set(&[working_target]));
        assert!(expired.deferred.is_empty());
        let exit_gone = |ifindex: i64| ifindex != 3;
        let gone = plan_prepared_kernel_rule_flow_purge(&[], &[working.clone()], &[guard.clone()], &start, &exit_gone);
        assert_eq!(gone.targets, set(&[working_target]));
        assert!(gone.deferred.is_empty());
        let mut other_guard = guard;
        other_guard.rule.id = 82;
        other_guard.value.rule_id = 82;
        let other = plan_prepared_kernel_rule_flow_purge(&[], &[working], &[other_guard], &start, &all_links);
        assert_eq!(other.targets, set(&[working_target]));
    }

    // TestKernelHandoffPurgesDeferredRules.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-5): collect_prepared_kernel_rule_flow_purge_targets reaches the kernel_rule_match_key_for stub"]
    fn kernel_handoff_purges_deferred_rules() {
        let deferred = PreparedKernelRule {
            rule: Rule { id: 95, protocol: "tcp".into(), ..Default::default() },
            key: TcRuleKeyV4 { if_index: 10, proto: 6, ..Default::default() },
            value: TcRuleValueV4 {
                rule_id: 95,
                flags: KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT,
                out_if_index: 3,
                nat_addr: 5,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut st = TcRuntimeState::default();
        let pending = target(96, 7, 0);
        st.flow_purge_retry.add(&set(&[pending]));
        st.deferred_flows.record(vec![deferred.clone()], &at(1));
        let got = st.pending_flow_purges_for_handoff_locked();
        assert_eq!(got, set(&[pending, target(95, prepared_kernel_rule_flow_revision(&deferred).unwrap(), 0)]));
    }

    #[test]
    fn flow_links_exist_needs_every_positive_index() {
        let item = PreparedKernelRule { in_if_index: 2, out_if_index: 0, reply_if_indexes: vec![4, -1], ..Default::default() };
        assert!(prepared_kernel_rule_flow_links_exist(&item, Some(&|ifindex| ifindex == 2 || ifindex == 4)));
        assert!(!prepared_kernel_rule_flow_links_exist(&item, Some(&|ifindex| ifindex == 2)));
        assert!(!prepared_kernel_rule_flow_links_exist(&item, None));
        assert!(!kernel_link_index_gone(0));
        assert_eq!(merge_kernel_flow_purge_targets(set(&[target(1, 0, 0)]), &set(&[target(2, 0, 0)])).len(), 2);
    }
}
