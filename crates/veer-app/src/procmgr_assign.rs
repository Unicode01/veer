//! Port of the userspace worker assignment of internal/app/procmgr.go: the
//! worker counts and stable slots (`computeWorkerCounts`,
//! `stableWorkerSlotForID`, `buildUserspaceAssignments`), the config
//! equality the slots compare (`rulesEqual`, `sameUserspaceRuleConfig`,
//! the assignment slice equality and trim), the snapshot merges and stats
//! retention, the kernel-to-userspace hand-off warmup
//! (`prewarmKernelToUserspaceHandoffs`, `waitForUserspaceWorkers`,
//! `preserveKernelOwnersOnWarmupTimeout`), applying assignments to the
//! slots (`applyRuleAssignments*`, `applyRangeAssignments*`,
//! `updateSharedProxy`) and the transparent routing switch
//! (`updateTransparentRouting`).
//!
//! The slot of an item and the worker counts are contracts: an adopted
//! worker is matched to its slot by (kind, index) across a hot restart
//! (netservices.md §1.3).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};

use crate::controlplane_reconcile::advance_worker_generation_locked;
use crate::dataplane::RULE_ENGINE_KERNEL;
use crate::edition;
use crate::kernel_runtime::KernelRuleRuntime;
use crate::model::{PortRange, RangeStatsReport, Rule, RuleStatsReport, Site};
use crate::procmgr::{ProcessManager, WorkerInfo, WorkerState, KERNEL_USERSPACE_WARMUP_POLL, KERNEL_USERSPACE_WARMUP_TIMEOUT, WORKER_KIND_RANGE, WORKER_KIND_RULE, WORKER_KIND_SHARED};
use crate::procmgr_kernel_plan::{KernelCandidateRule, Plans};
use crate::procmgr_workers::{kill_worker_info, reset_worker_retry_state};
use crate::runtime_support::{cleanup_transparent_routing, ensure_transparent_routing};
use crate::userspace_hotrestart::restore_preserved_worker;
use crate::userspace_listen_scope::{new_userspace_listen_scope, release_userspace_listen_interfaces};

/// Go `computeWorkerCounts`: one rule worker, one range worker and the
/// shared proxy, the rest alternating rule, range, rule...
pub fn compute_worker_counts(total: i64) -> (i64, i64) {
    let total = total.max(3);
    let remaining = (total - 3).max(0);
    (1 + (remaining + 1) / 2, 1 + remaining / 2)
}

/// Go `runtime.NumCPU()`: the CPUs of the process's affinity mask.
pub fn num_cpu() -> i64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(set) = rustix::thread::sched_getaffinity(None) {
            let count = set.count();
            if count > 0 {
                return count as i64;
            }
        }
    }
    std::thread::available_parallelism().map_or(1, |n| n.get() as i64)
}

/// Go `stableWorkerSlotForID`: MurmurHash3 fmix64 of the id, modulo the
/// slot count.
pub fn stable_worker_slot_for_id(id: i64, slots: i64) -> i64 {
    if slots <= 1 {
        return 0;
    }
    let mut u = id as u64;
    u ^= u >> 33;
    u = u.wrapping_mul(0xff51afd7ed558ccd);
    u ^= u >> 33;
    u = u.wrapping_mul(0xc4ceb9fe1a85ec53);
    u ^= u >> 33;
    (u % slots as u64) as i64
}

/// The userspace workers that `total_workers` (config `max_workers`) asks
/// for: the CPU count for 0, and never less than one each for the rules, the
/// ranges and the shared proxy.
pub fn userspace_worker_total(total_workers: i64) -> i64 {
    let total = if total_workers > 0 { total_workers } else { num_cpu() };
    total.max(3)
}

/// Go `buildUserspaceAssignments`: the enabled rules and ranges the kernel
/// does not carry (by id), and their slots. A kind without items gets no
/// slots. `total_workers <= 0` uses the CPU count. Without userspace
/// forwarding nothing is assigned, whatever the kernel leaves.
pub fn build_userspace_assignments(
    rules: &[Rule],
    ranges: &[PortRange],
    rule_plans: &Plans,
    range_plans: &Plans,
    total_workers: i64,
) -> (Vec<Rule>, Vec<PortRange>, Vec<Vec<Rule>>, Vec<Vec<PortRange>>) {
    if !edition::USERSPACE_FORWARD {
        return Default::default();
    }
    let is_kernel = |plans: &Plans, id: i64| plans.get(&id).is_some_and(|plan| plan.effective_engine == RULE_ENGINE_KERNEL);
    let mut enabled_rules: Vec<Rule> = rules.iter().filter(|r| r.enabled && !is_kernel(rule_plans, r.id)).cloned().collect();
    enabled_rules.sort_by_key(|r| r.id);
    let mut enabled_ranges: Vec<PortRange> = ranges.iter().filter(|r| r.enabled && !is_kernel(range_plans, r.id)).cloned().collect();
    enabled_ranges.sort_by_key(|r| r.id);

    let (mut rule_count, mut range_count) = compute_worker_counts(userspace_worker_total(total_workers));
    if enabled_rules.is_empty() {
        rule_count = 0;
    }
    if enabled_ranges.is_empty() {
        range_count = 0;
    }

    let mut rule_assignments: Vec<Vec<Rule>> = vec![Vec::new(); rule_count as usize];
    for r in &enabled_rules {
        rule_assignments[stable_worker_slot_for_id(r.id, rule_count) as usize].push(r.clone());
    }
    for slot in &mut rule_assignments {
        slot.sort_by_key(|r| r.id);
    }
    let mut range_assignments: Vec<Vec<PortRange>> = vec![Vec::new(); range_count as usize];
    for pr in &enabled_ranges {
        range_assignments[stable_worker_slot_for_id(pr.id, range_count) as usize].push(pr.clone());
    }
    for slot in &mut range_assignments {
        slot.sort_by_key(|pr| pr.id);
    }
    (enabled_rules, enabled_ranges, rule_assignments, range_assignments)
}

/// Go `sameUserspaceRuleConfig`: the fields that make a listener; remark,
/// tag, enabled and engine changes do not rebind.
pub fn same_userspace_rule_config(a: &Rule, b: &Rule) -> bool {
    a.id == b.id
        && a.in_interface == b.in_interface
        && a.in_ip == b.in_ip
        && a.in_port == b.in_port
        && a.out_interface == b.out_interface
        && a.out_ip == b.out_ip
        && a.out_source_ip == b.out_source_ip
        && a.out_port == b.out_port
        && a.protocol == b.protocol
        && a.transparent == b.transparent
}

/// Go `sameUserspaceRangeConfig`.
pub fn same_userspace_range_config(a: &PortRange, b: &PortRange) -> bool {
    a.id == b.id
        && a.in_interface == b.in_interface
        && a.in_ip == b.in_ip
        && a.start_port == b.start_port
        && a.end_port == b.end_port
        && a.out_interface == b.out_interface
        && a.out_ip == b.out_ip
        && a.out_source_ip == b.out_source_ip
        && a.out_start_port == b.out_start_port
        && a.protocol == b.protocol
        && a.transparent == b.transparent
}

/// Go `rulesEqual`.
pub fn rules_equal(a: &[Rule], b: &[Rule]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_userspace_rule_config(a, b))
}

/// Go `rangesEqual`.
pub fn ranges_equal(a: &[PortRange], b: &[PortRange]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_userspace_range_config(a, b))
}

/// Go `trimTrailingEmptyRuleAssignments` (and the range one).
pub fn trim_trailing_empty_assignments<T>(assignments: &[Vec<T>]) -> &[Vec<T>] {
    let mut end = assignments.len();
    while end > 0 && assignments[end - 1].is_empty() {
        end -= 1;
    }
    &assignments[..end]
}

/// Go `ruleAssignmentSlicesEqual`: equal after dropping trailing empty
/// slots.
pub fn rule_assignment_slices_equal(a: &[Vec<Rule>], b: &[Vec<Rule>]) -> bool {
    let (a, b) = (trim_trailing_empty_assignments(a), trim_trailing_empty_assignments(b));
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| rules_equal(a, b))
}

/// Go `rangeAssignmentSlicesEqual`.
pub fn range_assignment_slices_equal(a: &[Vec<PortRange>], b: &[Vec<PortRange>]) -> bool {
    let (a, b) = (trim_trailing_empty_assignments(a), trim_trailing_empty_assignments(b));
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| ranges_equal(a, b))
}

/// Go `sitesEqual` (Go compared the structs).
pub fn sites_equal(a: &[Site], b: &[Site]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_site(a, b))
}

fn same_site(a: &Site, b: &Site) -> bool {
    a.id == b.id
        && a.domain == b.domain
        && a.listen_ip == b.listen_ip
        && a.listen_iface == b.listen_iface
        && a.backend_ip == b.backend_ip
        && a.backend_source_ip == b.backend_source_ip
        && a.backend_http == b.backend_http
        && a.backend_https == b.backend_https
        && a.quic == b.quic
        && a.tag == b.tag
        && a.enabled == b.enabled
        && a.transparent == b.transparent
}

/// Go `mergeRuleSnapshotsByID`: `primary`, then the rules of `fallback`
/// with other ids.
pub fn merge_rule_snapshots_by_id(primary: &[Rule], fallback: &[Rule]) -> Vec<Rule> {
    if primary.is_empty() {
        return fallback.to_vec();
    }
    let mut out = primary.to_vec();
    let mut seen: BTreeSet<i64> = out.iter().map(|r| r.id).collect();
    for rule in fallback {
        if seen.insert(rule.id) {
            out.push(rule.clone());
        }
    }
    out
}

/// Go `mergeRangeSnapshotsByID`.
pub fn merge_range_snapshots_by_id(primary: &[PortRange], fallback: &[PortRange]) -> Vec<PortRange> {
    if primary.is_empty() {
        return fallback.to_vec();
    }
    let mut out = primary.to_vec();
    let mut seen: BTreeSet<i64> = out.iter().map(|r| r.id).collect();
    for pr in fallback {
        if seen.insert(pr.id) {
            out.push(pr.clone());
        }
    }
    out
}

/// Go `retainRuleStatsReports`: the stats of the given rules.
pub fn retain_rule_stats_reports(current: &BTreeMap<i64, RuleStatsReport>, rules: &[Rule]) -> BTreeMap<i64, RuleStatsReport> {
    rules.iter().filter_map(|r| current.get(&r.id).map(|s| (r.id, s.clone()))).collect()
}

/// Go `retainRangeStatsReports`.
pub fn retain_range_stats_reports(current: &BTreeMap<i64, RangeStatsReport>, ranges: &[PortRange]) -> BTreeMap<i64, RangeStatsReport> {
    ranges.iter().filter_map(|r| current.get(&r.id).map(|s| (r.id, s.clone()))).collect()
}

/// Go `snapshotRuleWorkerStats`.
pub fn snapshot_rule_worker_stats(workers: &BTreeMap<i64, WorkerInfo>) -> BTreeMap<i64, RuleStatsReport> {
    workers.values().flat_map(|wi| wi.rule_stats.iter().map(|(id, s)| (*id, s.clone()))).collect()
}

/// Go `snapshotRangeWorkerStats`.
pub fn snapshot_range_worker_stats(workers: &BTreeMap<i64, WorkerInfo>) -> BTreeMap<i64, RangeStatsReport> {
    workers.values().flat_map(|wi| wi.range_stats.iter().map(|(id, s)| (*id, s.clone()))).collect()
}

/// Go `collectKernelToUserspaceRuleIDs`: enabled rules the kernel carried
/// that now go to userspace.
pub fn collect_kernel_to_userspace_rule_ids(rules: &[Rule], previous: &BTreeMap<i64, bool>, plans: &Plans) -> BTreeSet<i64> {
    rules
        .iter()
        .filter(|r| r.enabled && previous.get(&r.id).copied().unwrap_or(false))
        .filter(|r| plans.get(&r.id).is_some_and(|plan| plan.effective_engine != RULE_ENGINE_KERNEL))
        .map(|r| r.id)
        .collect()
}

/// Go `collectKernelToUserspaceRangeIDs`.
pub fn collect_kernel_to_userspace_range_ids(ranges: &[PortRange], previous: &BTreeMap<i64, bool>, plans: &Plans) -> BTreeSet<i64> {
    ranges
        .iter()
        .filter(|r| r.enabled && previous.get(&r.id).copied().unwrap_or(false))
        .filter(|r| plans.get(&r.id).is_some_and(|plan| plan.effective_engine != RULE_ENGINE_KERNEL))
        .map(|r| r.id)
        .collect()
}

/// Go `collectRuleWorkerIndexesForIDs`: the slots holding any of `ids`.
pub fn collect_rule_worker_indexes_for_ids(assignments: &[Vec<Rule>], ids: &BTreeSet<i64>) -> Vec<i64> {
    if ids.is_empty() {
        return Vec::new();
    }
    assignments.iter().enumerate().filter(|(_, rules)| rules.iter().any(|r| ids.contains(&r.id))).map(|(idx, _)| idx as i64).collect()
}

/// Go `collectRangeWorkerIndexesForIDs`.
pub fn collect_range_worker_indexes_for_ids(assignments: &[Vec<PortRange>], ids: &BTreeSet<i64>) -> Vec<i64> {
    if ids.is_empty() {
        return Vec::new();
    }
    assignments.iter().enumerate().filter(|(_, ranges)| ranges.iter().any(|r| ids.contains(&r.id))).map(|(idx, _)| idx as i64).collect()
}

/// Go `appendRetainedKernelCandidates`.
pub fn append_retained_kernel_candidates(candidates: &mut Vec<KernelCandidateRule>, existing: &mut BTreeSet<i64>, owner: &crate::procmgr::KernelCandidateOwner, retained: Vec<Rule>) {
    for rule in retained {
        existing.insert(rule.id);
        candidates.push(KernelCandidateRule { owner: owner.clone(), rule });
    }
}

/// Go `canAppendRetainedKernelCandidates`: some entries, none of whose ids
/// is taken.
pub fn can_append_retained_kernel_candidates(existing: &BTreeSet<i64>, retained: &[Rule]) -> bool {
    !retained.is_empty() && retained.iter().all(|r| !existing.contains(&r.id))
}

/// Go `preserveKernelOwnersOnWarmupTimeout`: owners moving from the kernel
/// to userspace whose workers did not come up keep their current kernel
/// entries for this round. Returns the candidates and the preserved and
/// remaining rule and range counts.
#[allow(clippy::too_many_arguments)]
pub fn preserve_kernel_owners_on_warmup_timeout(
    runtime: Option<&dyn KernelRuleRuntime>,
    rules: &[Rule],
    ranges: &[PortRange],
    mut candidates: Vec<KernelCandidateRule>,
    transition_rule_ids: &BTreeSet<i64>,
    transition_range_ids: &BTreeSet<i64>,
    rule_plans: &mut Plans,
    range_plans: &mut Plans,
) -> (Vec<KernelCandidateRule>, i64, i64, i64, i64) {
    let Some(retainer) = runtime.and_then(|rt| rt.as_handoff_retention()) else {
        return (candidates, 0, 0, transition_rule_ids.len() as i64, transition_range_ids.len() as i64);
    };
    let rule_by_id: BTreeMap<i64, &Rule> = rules.iter().map(|r| (r.id, r)).collect();
    let range_by_id: BTreeMap<i64, &PortRange> = ranges.iter().map(|r| (r.id, r)).collect();
    let mut existing: BTreeSet<i64> = candidates.iter().map(|c| c.rule.id).collect();

    let (mut preserved_rules, mut remaining_rules) = (0, 0);
    for id in transition_rule_ids {
        let Some(plan) = rule_plans.get_mut(id) else { continue };
        if plan.effective_engine == RULE_ENGINE_KERNEL {
            continue;
        }
        let Some(rule) = rule_by_id.get(id) else {
            remaining_rules += 1;
            continue;
        };
        let (retained, retainable) = retainer.retained_kernel_rule_candidates(rule);
        if !retainable || !can_append_retained_kernel_candidates(&existing, &retained) {
            remaining_rules += 1;
            continue;
        }
        plan.effective_engine = RULE_ENGINE_KERNEL.into();
        plan.fallback_reason.clear();
        let owner = crate::procmgr::KernelCandidateOwner { kind: WORKER_KIND_RULE.into(), id: *id };
        append_retained_kernel_candidates(&mut candidates, &mut existing, &owner, retained);
        preserved_rules += 1;
    }

    let (mut preserved_ranges, mut remaining_ranges) = (0, 0);
    for id in transition_range_ids {
        let Some(plan) = range_plans.get_mut(id) else { continue };
        if plan.effective_engine == RULE_ENGINE_KERNEL {
            continue;
        }
        let Some(pr) = range_by_id.get(id) else {
            remaining_ranges += 1;
            continue;
        };
        let (retained, retainable) = retainer.retained_kernel_range_candidates(pr);
        if !retainable || !can_append_retained_kernel_candidates(&existing, &retained) {
            remaining_ranges += 1;
            continue;
        }
        plan.effective_engine = RULE_ENGINE_KERNEL.into();
        plan.fallback_reason.clear();
        let owner = crate::procmgr::KernelCandidateOwner { kind: WORKER_KIND_RANGE.into(), id: *id };
        append_retained_kernel_candidates(&mut candidates, &mut existing, &owner, retained);
        preserved_ranges += 1;
    }
    (candidates, preserved_rules, preserved_ranges, remaining_rules, remaining_ranges)
}

impl ProcessManager {
    /// Go `waitForUserspaceWorkers`: every listed slot with work reports
    /// running within `timeout` (polled every 100 ms). Blocks.
    pub fn wait_for_userspace_workers(&self, rule_indexes: &[i64], range_indexes: &[i64], timeout: GoDuration) -> bool {
        if rule_indexes.is_empty() && range_indexes.is_empty() {
            return true;
        }
        let deadline = Instant::now() + timeout.to_std();
        loop {
            let ready = {
                let st = self.state.lock();
                let workers = &st.workers;
                rule_indexes.iter().all(|idx| workers.rule_workers.get(idx).is_none_or_idle_or_running(|wi| wi.rules.is_empty()))
                    && range_indexes.iter().all(|idx| workers.range_workers.get(idx).is_none_or_idle_or_running(|wi| wi.ranges.is_empty()))
            };
            if ready {
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(KERNEL_USERSPACE_WARMUP_POLL.to_std());
        }
    }

    /// Go `prewarmKernelToUserspaceHandoffs`: before owners leave the
    /// kernel, their userspace workers get the new assignments and up to
    /// 5 s to come up; owners whose workers do not keep their kernel
    /// entries (when the runtime can retain them). Blocks.
    #[allow(clippy::too_many_arguments)]
    pub fn prewarm_kernel_to_userspace_handoffs(
        &self,
        rules: &[Rule],
        ranges: &[PortRange],
        sites: &[Site],
        candidates: Vec<KernelCandidateRule>,
        rule_plans: &mut Plans,
        range_plans: &mut Plans,
    ) -> Vec<KernelCandidateRule> {
        if !edition::USERSPACE_FORWARD {
            return candidates;
        }
        let (Some(_), Some(cfg)) = (self.kernel_runtime.as_ref(), self.cfg.as_ref()) else { return candidates };
        let (previous_kernel_rules, previous_kernel_ranges) = {
            let st = self.state.lock();
            (st.kernel.kernel_rules.clone(), st.kernel.kernel_ranges.clone())
        };
        let transition_rule_ids = collect_kernel_to_userspace_rule_ids(rules, &previous_kernel_rules, rule_plans);
        let transition_range_ids = collect_kernel_to_userspace_range_ids(ranges, &previous_kernel_ranges, range_plans);
        if transition_rule_ids.is_empty() && transition_range_ids.is_empty() {
            return candidates;
        }

        let (enabled_rules, enabled_ranges, mut rule_assignments, mut range_assignments) =
            build_userspace_assignments(rules, ranges, rule_plans, range_plans, cfg.max_workers);
        release_userspace_listen_interfaces(&mut rule_assignments, &mut range_assignments, &new_userspace_listen_scope(rules, ranges, sites));
        let rule_worker_indexes = collect_rule_worker_indexes_for_ids(&rule_assignments, &transition_rule_ids);
        let range_worker_indexes = collect_range_worker_indexes_for_ids(&range_assignments, &transition_range_ids);
        if rule_worker_indexes.is_empty() && range_worker_indexes.is_empty() {
            return candidates;
        }

        self.update_transparent_routing(&enabled_rules, &enabled_ranges);
        self.apply_rule_assignments(rule_assignments);
        self.apply_range_assignments(range_assignments);
        if self.wait_for_userspace_workers(&rule_worker_indexes, &range_worker_indexes, KERNEL_USERSPACE_WARMUP_TIMEOUT) {
            log::printf!(
                "kernel to userspace handoff warmup complete: rule_workers={} range_workers={}",
                rule_worker_indexes.len(),
                range_worker_indexes.len()
            );
            return candidates;
        }
        let (candidates, preserved_rules, preserved_ranges, remaining_rules, remaining_ranges) = preserve_kernel_owners_on_warmup_timeout(
            self.kernel_runtime.as_deref(),
            rules,
            ranges,
            candidates,
            &transition_rule_ids,
            &transition_range_ids,
            rule_plans,
            range_plans,
        );
        log::printf!(
            "kernel to userspace handoff warmup timed out: rule_workers={} range_workers={} preserved_rules={preserved_rules} preserved_ranges={preserved_ranges} remaining_userspace_rules={remaining_rules} remaining_userspace_ranges={remaining_ranges}",
            rule_worker_indexes.len(),
            range_worker_indexes.len()
        );
        candidates
    }

    /// Go `applyRuleAssignments`.
    pub fn apply_rule_assignments(&self, assignments: Vec<Vec<Rule>>) {
        self.apply_rule_assignments_generation(assignments, 0)
    }

    /// Go `applyRuleAssignmentsGeneration`: the rule slots take the
    /// assignments (of `generation`; 0 for any): empty and extra slots stop,
    /// new slots claim a preserved worker or start one once ready, changed
    /// slots get their config. Blocks (stops, starts, sends).
    pub fn apply_rule_assignments_generation(&self, assignments: Vec<Vec<Rule>>, generation: u64) {
        if !edition::USERSPACE_FORWARD {
            return;
        }
        let desired = assignments.len() as i64;
        let mut to_start = BTreeSet::new();
        let mut to_stop = Vec::new();
        let mut to_update = Vec::new();
        {
            let mut st = self.state.lock();
            if generation != 0 && generation != st.reconcile.desired_generation {
                return;
            }
            st.reap_exited_workers_locked();
            let ready = st.reconcile.ready;
            let WorkerState { rule_workers, preserved_workers, .. } = &mut st.workers;
            let existing_stats = snapshot_rule_worker_stats(rule_workers);
            let extra: Vec<i64> = rule_workers.keys().copied().filter(|idx| *idx >= desired).collect();
            for idx in extra {
                to_stop.extend(rule_workers.remove(&idx));
            }
            for (idx, rules) in assignments.into_iter().enumerate() {
                let idx = idx as i64;
                if rules.is_empty() {
                    to_stop.extend(rule_workers.remove(&idx));
                    continue;
                }
                let Some(wi) = rule_workers.get_mut(&idx) else {
                    let mut wi = WorkerInfo {
                        worker_index: idx,
                        kind: WORKER_KIND_RULE.into(),
                        rule_stats: retain_rule_stats_reports(&existing_stats, &rules),
                        rules,
                        desired_generation: generation,
                        last_start: GoTime::now(),
                        ..Default::default()
                    };
                    let restored = restore_preserved_worker(preserved_workers, &mut wi);
                    rule_workers.insert(idx, wi);
                    if ready && !restored {
                        to_start.insert(idx);
                    }
                    continue;
                };
                let changed = !rules_equal(&wi.rules, &rules);
                if changed {
                    wi.rule_stats = retain_rule_stats_reports(&existing_stats, &rules);
                    wi.rules = rules;
                    wi.failed_rules = BTreeMap::new();
                    wi.running = false;
                    reset_worker_retry_state(wi);
                }
                let advanced = advance_worker_generation_locked(wi, generation, changed);
                if changed || advanced {
                    to_update.push(wi.id);
                }
                if ready && wi.process.is_none() && wi.conn.is_none() && !restore_preserved_worker(preserved_workers, wi) {
                    to_start.insert(idx);
                }
            }
        }
        for wi in &to_stop {
            kill_worker_info(wi);
        }
        for idx in to_start {
            if let Err(err) = self.start_rule_worker(idx) {
                log::printf!("start rule worker[{idx}]: {err:#}");
            }
        }
        for id in to_update {
            let _ = self.send_rule_config(id);
        }
    }

    /// Go `applyRangeAssignments`.
    pub fn apply_range_assignments(&self, assignments: Vec<Vec<PortRange>>) {
        self.apply_range_assignments_generation(assignments, 0)
    }

    /// Go `applyRangeAssignmentsGeneration` (see
    /// [`ProcessManager::apply_rule_assignments_generation`]).
    pub fn apply_range_assignments_generation(&self, assignments: Vec<Vec<PortRange>>, generation: u64) {
        if !edition::USERSPACE_FORWARD {
            return;
        }
        let desired = assignments.len() as i64;
        let mut to_start = BTreeSet::new();
        let mut to_stop = Vec::new();
        let mut to_update = Vec::new();
        {
            let mut st = self.state.lock();
            if generation != 0 && generation != st.reconcile.desired_generation {
                return;
            }
            st.reap_exited_workers_locked();
            let ready = st.reconcile.ready;
            let WorkerState { range_workers, preserved_workers, .. } = &mut st.workers;
            let existing_stats = snapshot_range_worker_stats(range_workers);
            let extra: Vec<i64> = range_workers.keys().copied().filter(|idx| *idx >= desired).collect();
            for idx in extra {
                to_stop.extend(range_workers.remove(&idx));
            }
            for (idx, ranges) in assignments.into_iter().enumerate() {
                let idx = idx as i64;
                if ranges.is_empty() {
                    to_stop.extend(range_workers.remove(&idx));
                    continue;
                }
                let Some(wi) = range_workers.get_mut(&idx) else {
                    let mut wi = WorkerInfo {
                        worker_index: idx,
                        kind: WORKER_KIND_RANGE.into(),
                        range_stats: retain_range_stats_reports(&existing_stats, &ranges),
                        ranges,
                        desired_generation: generation,
                        last_start: GoTime::now(),
                        ..Default::default()
                    };
                    let restored = restore_preserved_worker(preserved_workers, &mut wi);
                    range_workers.insert(idx, wi);
                    if ready && !restored {
                        to_start.insert(idx);
                    }
                    continue;
                };
                let changed = !ranges_equal(&wi.ranges, &ranges);
                if changed {
                    wi.range_stats = retain_range_stats_reports(&existing_stats, &ranges);
                    wi.ranges = ranges;
                    wi.failed_ranges = BTreeMap::new();
                    wi.running = false;
                    reset_worker_retry_state(wi);
                }
                let advanced = advance_worker_generation_locked(wi, generation, changed);
                if changed || advanced {
                    to_update.push(wi.id);
                }
                if ready && wi.process.is_none() && wi.conn.is_none() && !restore_preserved_worker(preserved_workers, wi) {
                    to_start.insert(idx);
                }
            }
        }
        for wi in &to_stop {
            kill_worker_info(wi);
        }
        for idx in to_start {
            if let Err(err) = self.start_range_worker(idx) {
                log::printf!("start range worker[{idx}]: {err:#}");
            }
        }
        for id in to_update {
            let _ = self.send_range_config(id);
        }
    }

    /// Go `updateSharedProxy`: the shared proxy serves the enabled sites
    /// (none: it stops). A new proxy claims a preserved worker; the monitor
    /// starts it otherwise.
    pub fn update_shared_proxy(&self, sites: Vec<Site>, generation: u64) {
        if !edition::SITES {
            return;
        }
        let enabled_sites: Vec<Site> = sites.into_iter().filter(|s| s.enabled).collect();
        let (id, should_send) = {
            let mut st = self.state.lock();
            if generation != 0 && generation != st.reconcile.desired_generation {
                return;
            }
            let WorkerState { shared_proxy, preserved_workers, .. } = &mut st.workers;
            if enabled_sites.is_empty() {
                let proxy = shared_proxy.take();
                drop(st);
                if let Some(proxy) = proxy {
                    kill_worker_info(&proxy);
                }
                return;
            }
            let Some(proxy) = shared_proxy.as_mut() else {
                let mut proxy = WorkerInfo {
                    kind: WORKER_KIND_SHARED.into(),
                    sites: enabled_sites,
                    desired_generation: generation,
                    last_start: GoTime::now(),
                    ..Default::default()
                };
                restore_preserved_worker(preserved_workers, &mut proxy);
                *shared_proxy = Some(proxy);
                return;
            };
            let changed = !sites_equal(&proxy.sites, &enabled_sites);
            if changed {
                proxy.sites = enabled_sites;
                proxy.failed_sites = BTreeMap::new();
                reset_worker_retry_state(proxy);
            }
            let advanced = advance_worker_generation_locked(proxy, generation, changed);
            if !proxy.running && proxy.conn.is_none() && proxy.process.is_none() {
                // The monitor starts it.
                return;
            }
            (proxy.id, changed || advanced)
        };
        if should_send {
            let _ = self.send_sites_config(id);
        }
    }

    /// Go `updateTransparentRouting`: the transparent routing setup exists
    /// while an enabled rule, range or site is transparent (a database error
    /// leaves it as it is). Blocks (ip commands).
    pub fn update_transparent_routing(&self, enabled_rules: &[Rule], enabled_ranges: &[PortRange]) {
        let mut need = enabled_rules.iter().any(|r| r.transparent) || enabled_ranges.iter().any(|r| r.transparent);
        if !need {
            let sites = match self.db.as_ref() {
                Some(db) => crate::db::db_get_sites(db),
                None => Err(anyhow::anyhow!("database access is required")),
            };
            match sites {
                Ok(sites) => need = sites.iter().any(|s| s.enabled && s.transparent),
                Err(err) => {
                    log::printf!("load sites for transparent check: {err:#}");
                    return;
                }
            }
        }
        if need {
            ensure_transparent_routing();
        } else {
            cleanup_transparent_routing();
        }
    }
}

/// `wi == nil || len(work) == 0 || wi.running` of waitForUserspaceWorkers.
trait SlotReady {
    fn is_none_or_idle_or_running(self, idle: impl Fn(&WorkerInfo) -> bool) -> bool;
}

impl SlotReady for Option<&WorkerInfo> {
    fn is_none_or_idle_or_running(self, idle: impl Fn(&WorkerInfo) -> bool) -> bool {
        match self {
            None => true,
            Some(wi) => idle(wi) || wi.running,
        }
    }
}

#[cfg(test)]
mod tests;
