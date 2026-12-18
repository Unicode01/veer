//! Port of the statistics of internal/app/procmgr.go: the rule, range,
//! egress NAT and site stats the API serves (`collectRuleStats`,
//! `collectRangeStats`, `collectEgressNATStats`, `collectSiteStats`), the
//! current connection counts (`collectCurrentConnStats` and its protocol
//! helpers), the kernel stats cache with its demand window, single-flight
//! refresh and traffic speeds, and the shared kernel runtime view
//! (`snapshotKernelRuntimeShared`).
//!
//! The kernel snapshots block (map walks): call them on blocking threads.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Result;
use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC;
use crate::dataplane_policy::EgressTarget;
use crate::egress_nat::{protocol_mask_from_string, PROTOCOL_MASK_ICMP, PROTOCOL_MASK_TCP, PROTOCOL_MASK_UDP, WORKER_KIND_EGRESS_NAT};
use crate::kernel_runtime::{empty_kernel_rule_stats_snapshot, kernel_runtime_reconcile_in_progress, KernelRuleStatsSnapshot};
use crate::model::{EgressNATStatsReport, KernelRuntimeResponse, RangeStatsReport, RuleStatsReport, SiteStatsReport};
use crate::procmgr::{
    KernelCandidateOwner, KernelState, Latch, PmState, ProcessManager, KERNEL_RUNTIME_SNAPSHOT_SHARE_TTL, KERNEL_STATS_DEMAND_WINDOW, KERNEL_STATS_REFRESH_INTERVAL, KERNEL_STATS_SNAPSHOT_SHARE_TTL,
    WORKER_KIND_RANGE, WORKER_KIND_RULE, WORKER_KIND_SHARED,
};

/// The sums of Go's stats aggregation (every counter, the id kept).
fn add_rule_stats(existing: &mut RuleStatsReport, s: &RuleStatsReport) {
    existing.active_conns += s.active_conns;
    existing.total_conns += s.total_conns;
    existing.rejected_conns += s.rejected_conns;
    existing.bytes_in += s.bytes_in;
    existing.bytes_out += s.bytes_out;
    existing.speed_in += s.speed_in;
    existing.speed_out += s.speed_out;
    existing.nat_table_size += s.nat_table_size;
    existing.icmp_nat_size += s.icmp_nat_size;
}

fn add_range_stats(existing: &mut RangeStatsReport, s: &RangeStatsReport) {
    existing.active_conns += s.active_conns;
    existing.total_conns += s.total_conns;
    existing.rejected_conns += s.rejected_conns;
    existing.bytes_in += s.bytes_in;
    existing.bytes_out += s.bytes_out;
    existing.speed_in += s.speed_in;
    existing.speed_out += s.speed_out;
    existing.nat_table_size += s.nat_table_size;
    existing.icmp_nat_size += s.icmp_nat_size;
}

fn merge_rule_stats(result: &mut BTreeMap<i64, RuleStatsReport>, id: i64, s: &RuleStatsReport) {
    match result.get_mut(&id) {
        Some(existing) => add_rule_stats(existing, s),
        None => {
            result.insert(id, s.clone());
        }
    }
}

fn merge_range_stats(result: &mut BTreeMap<i64, RangeStatsReport>, id: i64, s: &RangeStatsReport) {
    match result.get_mut(&id) {
        Some(existing) => add_range_stats(existing, s),
        None => {
            result.insert(id, s.clone());
        }
    }
}

/// Go `currentConnProtocolStats`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CurrentConnProtocolStats {
    pub active_conns: i64,
    pub udp_nat_entries: i64,
    pub icmp_nat_entries: i64,
}

/// Go `currentConnProtocolStatsFromReport`: the UDP share is the NAT table
/// minus its ICMP entries.
pub fn current_conn_protocol_stats_from_report(active_conns: i64, nat_table_size: i64, icmp_nat_table_size: i64) -> CurrentConnProtocolStats {
    CurrentConnProtocolStats { active_conns, udp_nat_entries: (nat_table_size - icmp_nat_table_size).max(0), icmp_nat_entries: icmp_nat_table_size }
}

/// Go `addCurrentConnProtocolStats`.
pub fn add_current_conn_protocol_stats(dst: &mut BTreeMap<i64, CurrentConnProtocolStats>, id: i64, delta: CurrentConnProtocolStats) {
    let current = dst.entry(id).or_default();
    current.active_conns += delta.active_conns;
    current.udp_nat_entries += delta.udp_nat_entries;
    current.icmp_nat_entries += delta.icmp_nat_entries;
}

/// Go `currentConnCountForProtocolWithICMP`.
pub fn current_conn_count_for_protocol_with_icmp(protocol: &str, active_conns: i64, nat_table_size: i64, icmp_nat_table_size: i64) -> i64 {
    let udp_nat_table_size = (nat_table_size - icmp_nat_table_size).max(0);
    current_conn_count_for_protocol_datagrams(protocol, active_conns, udp_nat_table_size, icmp_nat_table_size)
}

/// Go `currentConnCountForProtocolDatagrams`: the connections of the
/// protocols the owner carries (all of them for an unknown protocol).
pub fn current_conn_count_for_protocol_datagrams(protocol: &str, active_conns: i64, udp_nat_table_size: i64, icmp_nat_table_size: i64) -> i64 {
    let mask = protocol_mask_from_string(protocol);
    let has_tcp = mask & PROTOCOL_MASK_TCP != 0;
    let has_udp = mask & PROTOCOL_MASK_UDP != 0;
    let has_icmp = mask & PROTOCOL_MASK_ICMP != 0;
    let mut datagram_conns = 0;
    if has_udp {
        datagram_conns += udp_nat_table_size;
    }
    if has_icmp {
        datagram_conns += icmp_nat_table_size;
    }
    if has_tcp && (has_udp || has_icmp) {
        active_conns + datagram_conns
    } else if has_udp || has_icmp {
        datagram_conns
    } else if has_tcp {
        active_conns
    } else {
        active_conns + udp_nat_table_size + icmp_nat_table_size
    }
}

/// Go `kernelTrafficSpeed`: bytes per second over `elapsed` (0 when the
/// counter did not grow).
pub fn kernel_traffic_speed(next_bytes: i64, prev_bytes: i64, elapsed: GoDuration) -> i64 {
    if elapsed.0 <= 0 || next_bytes <= prev_bytes {
        return 0;
    }
    (((next_bytes - prev_bytes) as f64 * GoDuration::SECOND.0 as f64) / elapsed.0 as f64) as i64
}

/// Go `applyKernelRuleTrafficSpeeds`.
pub fn apply_kernel_rule_traffic_speeds(dst: &mut BTreeMap<i64, RuleStatsReport>, prev: &BTreeMap<i64, RuleStatsReport>, elapsed: GoDuration) {
    if elapsed.0 <= 0 {
        return;
    }
    for (id, current) in dst.iter_mut() {
        let previous = prev.get(id).cloned().unwrap_or_default();
        current.speed_in = kernel_traffic_speed(current.bytes_in, previous.bytes_in, elapsed);
        current.speed_out = kernel_traffic_speed(current.bytes_out, previous.bytes_out, elapsed);
    }
}

/// Go `applyKernelRangeTrafficSpeeds`.
pub fn apply_kernel_range_traffic_speeds(dst: &mut BTreeMap<i64, RangeStatsReport>, prev: &BTreeMap<i64, RangeStatsReport>, elapsed: GoDuration) {
    if elapsed.0 <= 0 {
        return;
    }
    for (id, current) in dst.iter_mut() {
        let previous = prev.get(id).cloned().unwrap_or_default();
        current.speed_in = kernel_traffic_speed(current.bytes_in, previous.bytes_in, elapsed);
        current.speed_out = kernel_traffic_speed(current.bytes_out, previous.bytes_out, elapsed);
    }
}

/// Go `applyKernelEgressNATTrafficSpeeds`.
pub fn apply_kernel_egress_nat_traffic_speeds(dst: &mut BTreeMap<i64, EgressNATStatsReport>, prev: &BTreeMap<i64, EgressNATStatsReport>, elapsed: GoDuration) {
    if elapsed.0 <= 0 {
        return;
    }
    for (id, current) in dst.iter_mut() {
        let previous = prev.get(id).cloned().unwrap_or_default();
        current.speed_in = kernel_traffic_speed(current.bytes_in, previous.bytes_in, elapsed);
        current.speed_out = kernel_traffic_speed(current.bytes_out, previous.bytes_out, elapsed);
    }
}

/// The maps of [`ProcessManager::collect_current_conn_stats`]: rules,
/// ranges, sites (active connections), egress NATs (with the egress targets
/// by kernel rule ID).
pub type CurrentConnStats = (
    BTreeMap<i64, CurrentConnProtocolStats>,
    BTreeMap<i64, CurrentConnProtocolStats>,
    BTreeMap<i64, i64>,
    BTreeMap<i64, CurrentConnProtocolStats>,
);

impl KernelState {
    /// Whether the kernel counts anything for someone: a rule, a range, an
    /// Egress NAT or an egress target.
    pub fn has_stats_owners(&self) -> bool {
        !self.kernel_rules.is_empty() || !self.kernel_ranges.is_empty() || !self.kernel_egress_nats.is_empty() || !self.egress_targets.is_empty()
    }

    /// Whom each kernel rule ID counts for: the flow owners, and each egress
    /// target as an Egress NAT whose ID is the target's rule ID.
    fn stats_owners(&self) -> BTreeMap<u32, KernelCandidateOwner> {
        let mut owners = self.kernel_flow_owners.clone();
        owners.extend(self.egress_targets.iter().map(|target| {
            let rule_id = target.rule_id();
            (rule_id, KernelCandidateOwner { kind: WORKER_KIND_EGRESS_NAT.into(), id: i64::from(rule_id) })
        }));
        owners
    }
}

impl PmState {
    /// Go `buildEmptyKernelStatsLocked`: a zero entry for every kernel
    /// owner and egress target.
    pub fn build_empty_kernel_stats_locked(&self) -> (BTreeMap<i64, RuleStatsReport>, BTreeMap<i64, RangeStatsReport>, BTreeMap<i64, EgressNATStatsReport>) {
        let k = &self.kernel;
        (
            k.kernel_rules.keys().map(|id| (*id, RuleStatsReport { rule_id: *id, ..Default::default() })).collect(),
            k.kernel_ranges.keys().map(|id| (*id, RangeStatsReport { range_id: *id, ..Default::default() })).collect(),
            k.kernel_egress_nats
                .keys()
                .copied()
                .chain(k.egress_targets.iter().map(|target| i64::from(target.rule_id())))
                .map(|id| (id, EgressNATStatsReport { egress_natid: id, ..Default::default() }))
                .collect(),
        )
    }
}

impl ProcessManager {
    /// Go `collectRuleStats`: workers, draining workers and the kernel,
    /// summed per rule.
    pub fn collect_rule_stats(&self) -> BTreeMap<i64, RuleStatsReport> {
        let (mut result, kernel) = {
            let st = self.state.lock();
            let mut result = BTreeMap::new();
            for wi in st.workers.rule_workers.values() {
                for (id, s) in &wi.rule_stats {
                    result.insert(*id, s.clone());
                }
            }
            for dw in &st.workers.draining_workers {
                for (id, s) in &dw.rule_stats {
                    merge_rule_stats(&mut result, *id, s);
                }
            }
            (result, st.kernel_stats.kernel_rule_stats.clone())
        };
        for (id, s) in &kernel {
            merge_rule_stats(&mut result, *id, s);
        }
        result
    }

    /// Go `collectRangeStats`.
    pub fn collect_range_stats(&self) -> BTreeMap<i64, RangeStatsReport> {
        let (mut result, kernel) = {
            let st = self.state.lock();
            let mut result = BTreeMap::new();
            for wi in st.workers.range_workers.values() {
                for (id, s) in &wi.range_stats {
                    result.insert(*id, s.clone());
                }
            }
            for dw in &st.workers.draining_workers {
                for (id, s) in &dw.range_stats {
                    merge_range_stats(&mut result, *id, s);
                }
            }
            (result, st.kernel_stats.kernel_range_stats.clone())
        };
        for (id, s) in &kernel {
            merge_range_stats(&mut result, *id, s);
        }
        result
    }

    /// Go `collectEgressNATStats`: the Egress NATs by ID, and the egress
    /// targets by kernel rule ID.
    pub fn collect_egress_nat_stats(&self) -> BTreeMap<i64, EgressNATStatsReport> {
        self.state.lock().kernel_stats.kernel_egress_nat_stats.clone()
    }

    /// The egress targets by kernel rule ID, the ID their entries have in
    /// [`collect_egress_nat_stats`](Self::collect_egress_nat_stats).
    pub fn egress_targets_by_rule_id(&self) -> BTreeMap<i64, EgressTarget> {
        self.state.lock().kernel.egress_targets.iter().map(|target| (i64::from(target.rule_id()), target.clone())).collect()
    }

    /// Go `collectSiteStats`: the shared proxy's, then the draining
    /// proxies' (Go's nil for none is an empty list).
    pub fn collect_site_stats(&self) -> Vec<SiteStatsReport> {
        let st = self.state.lock();
        let mut result = Vec::new();
        if let Some(proxy) = &st.workers.shared_proxy {
            result.extend(proxy.site_stats_map.iter().cloned());
        }
        for dw in st.workers.draining_workers.iter().filter(|dw| dw.kind == WORKER_KIND_SHARED) {
            result.extend(dw.site_stats_map.iter().cloned());
        }
        result
    }

    /// Go `collectCurrentConnStats`: the open connections of every rule,
    /// range, site, egress NAT and egress target, from the workers and the
    /// kernel flows.
    /// Blocks (kernel snapshot).
    pub fn collect_current_conn_stats(&self) -> Result<CurrentConnStats> {
        let mut rule_result = BTreeMap::new();
        let mut range_result = BTreeMap::new();
        let mut site_result: BTreeMap<i64, i64> = BTreeMap::new();
        let mut egress_nat_result = BTreeMap::new();
        let owner_index = {
            let st = self.state.lock();
            let from = |s_active: i64, nat: i64, icmp: i64| current_conn_protocol_stats_from_report(s_active, nat, icmp);
            for wi in st.workers.rule_workers.values() {
                for (id, s) in &wi.rule_stats {
                    add_current_conn_protocol_stats(&mut rule_result, *id, from(s.active_conns, s.nat_table_size, s.icmp_nat_size));
                }
            }
            for wi in st.workers.range_workers.values() {
                for (id, s) in &wi.range_stats {
                    add_current_conn_protocol_stats(&mut range_result, *id, from(s.active_conns, s.nat_table_size, s.icmp_nat_size));
                }
            }
            for dw in &st.workers.draining_workers {
                for (id, s) in &dw.rule_stats {
                    add_current_conn_protocol_stats(&mut rule_result, *id, from(s.active_conns, s.nat_table_size, s.icmp_nat_size));
                }
                for (id, s) in &dw.range_stats {
                    add_current_conn_protocol_stats(&mut range_result, *id, from(s.active_conns, s.nat_table_size, s.icmp_nat_size));
                }
                if dw.kind == WORKER_KIND_SHARED {
                    for s in &dw.site_stats_map {
                        *site_result.entry(s.site_id).or_default() += s.active_conns;
                    }
                }
            }
            if let Some(proxy) = &st.workers.shared_proxy {
                for s in &proxy.site_stats_map {
                    *site_result.entry(s.site_id).or_default() += s.active_conns;
                }
            }
            st.kernel.stats_owners()
        };
        if self.kernel_runtime.is_none() {
            return Ok((rule_result, range_result, site_result, egress_nat_result));
        }
        let (snapshot, _) = self.snapshot_kernel_stats_shared(GoTime::default())?;
        for (kernel_rule_id, counts) in &snapshot.by_rule_id {
            let Some(owner) = owner_index.get(kernel_rule_id) else { continue };
            let delta = CurrentConnProtocolStats { active_conns: counts.tcp_active_conns, udp_nat_entries: counts.udp_nat_entries, icmp_nat_entries: counts.icmp_nat_entries };
            match owner.kind.as_str() {
                WORKER_KIND_RULE => add_current_conn_protocol_stats(&mut rule_result, owner.id, delta),
                WORKER_KIND_RANGE => add_current_conn_protocol_stats(&mut range_result, owner.id, delta),
                WORKER_KIND_EGRESS_NAT => add_current_conn_protocol_stats(&mut egress_nat_result, owner.id, delta),
                _ => {}
            }
        }
        Ok((rule_result, range_result, site_result, egress_nat_result))
    }

    /// Go `markKernelStatsDemand`: someone reads kernel stats; the monitor
    /// refreshes them for the next 15 s.
    pub fn mark_kernel_stats_demand(&self) {
        let now = GoTime::now();
        let idle = {
            let mut st = self.state.lock();
            let ks = &mut st.kernel_stats;
            let idle = ks.kernel_stats_demand_at.is_zero() || now.sub(&ks.kernel_stats_demand_at) > KERNEL_STATS_DEMAND_WINDOW;
            ks.kernel_stats_demand_at = now;
            idle
        };
        // An idle monitor may be asleep for a while: start the refreshes.
        if idle {
            self.wake_monitor();
        }
    }

    /// Go `beginKernelStatsRefresh`: (this caller refreshes, the refresh to
    /// wait for). A refresh in flight is waited for, never doubled.
    pub fn begin_kernel_stats_refresh(&self, force: bool, now: GoTime) -> (bool, Option<Arc<Latch>>) {
        let now = if now.is_zero() { GoTime::now() } else { now };
        let mut st = self.state.lock();
        if let Some(wait) = &st.kernel_stats.kernel_stats_refresh_wait {
            return (false, Some(wait.clone()));
        }
        if !force && !st.should_refresh_kernel_stats_locked(self, &now) {
            return (false, None);
        }
        let wait = Arc::new(Latch::new());
        st.kernel_stats.kernel_stats_refresh_wait = Some(wait.clone());
        (true, Some(wait))
    }

    /// Go `endKernelStatsRefresh`.
    pub fn end_kernel_stats_refresh(&self) {
        let wait = self.state.lock().kernel_stats.kernel_stats_refresh_wait.take();
        if let Some(wait) = wait {
            wait.close();
        }
    }

    /// Go `refreshKernelStatsCacheIfNeeded`: refreshes when the demand
    /// window says so, or waits for a refresh in flight.
    pub fn refresh_kernel_stats_cache_if_needed(&self) {
        let (start, wait) = self.begin_kernel_stats_refresh(false, GoTime::now());
        if !start {
            if let Some(wait) = wait {
                wait.wait_blocking();
            }
            return;
        }
        let _end = EndKernelStatsRefresh(self);
        self.refresh_kernel_stats_cache_now();
    }

    /// Go `refreshKernelStatsCache`: refreshes now, or waits for a refresh
    /// in flight.
    pub fn refresh_kernel_stats_cache(&self) {
        let (start, wait) = self.begin_kernel_stats_refresh(true, GoTime::now());
        if !start {
            if let Some(wait) = wait {
                wait.wait_blocking();
            }
            return;
        }
        let _end = EndKernelStatsRefresh(self);
        self.refresh_kernel_stats_cache_now();
    }

    /// Go `snapshotKernelStatsShared`: the kernel stats sample and when it
    /// was taken; a sample younger than 1 s (or any sample while a
    /// reconcile holds the runtime) is shared.
    pub fn snapshot_kernel_stats_shared(&self, now: GoTime) -> Result<(KernelRuleStatsSnapshot, GoTime)> {
        let now = if now.is_zero() { GoTime::now() } else { now };
        let runtime = {
            let st = self.state.lock();
            let Some(runtime) = self.kernel_runtime.clone() else {
                return Ok((empty_kernel_rule_stats_snapshot(), now));
            };
            let ks = &st.kernel_stats;
            if !ks.kernel_stats_snapshot_at.is_zero()
                && (now.sub(&ks.kernel_stats_snapshot_at) < KERNEL_STATS_SNAPSHOT_SHARE_TTL || kernel_runtime_reconcile_in_progress(Some(runtime.as_ref())))
            {
                return Ok((ks.kernel_stats_snapshot.clone(), ks.kernel_stats_snapshot_at.clone()));
            }
            runtime
        };
        let started_at = GoTime::now();
        let snapshot = runtime.snapshot_stats();
        let duration = GoTime::since(&started_at);
        let snapshot = match snapshot {
            Ok(snapshot) => snapshot,
            Err(err) => {
                let mut st = self.state.lock();
                st.kernel_stats.kernel_stats_last_duration = duration;
                st.kernel_stats.kernel_stats_last_error = format!("{err:#}");
                return Err(err);
            }
        };
        let sampled_at = GoTime::now();
        let mut st = self.state.lock();
        st.kernel_stats.kernel_stats_snapshot = snapshot.clone();
        st.kernel_stats.kernel_stats_snapshot_at = sampled_at.clone();
        st.kernel_stats.kernel_stats_last_duration = duration;
        st.kernel_stats.kernel_stats_last_error.clear();
        Ok((snapshot, sampled_at))
    }

    /// Go `refreshKernelStatsCacheNow`: rebuilds the per-owner kernel stats
    /// (and, with the kernel_traffic experiment, bytes and speeds) from a
    /// kernel sample. Blocks.
    pub fn refresh_kernel_stats_cache_now(&self) {
        if self.kernel_runtime.is_none() {
            let mut st = self.state.lock();
            let ks = &mut st.kernel_stats;
            ks.kernel_rule_stats = BTreeMap::new();
            ks.kernel_range_stats = BTreeMap::new();
            ks.kernel_egress_nat_stats = BTreeMap::new();
            ks.kernel_stats_snapshot = empty_kernel_rule_stats_snapshot();
            ks.kernel_stats_at = GoTime::now();
            ks.kernel_stats_snapshot_at = GoTime::default();
            ks.kernel_stats_last_duration = GoDuration(0);
            ks.kernel_stats_last_error.clear();
            return;
        }
        let traffic_stats_enabled = self.cfg.as_ref().is_some_and(|cfg| cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC));
        let (owner_index, prev_rule_stats, prev_range_stats, prev_egress_nat_stats, prev_stats_at, (mut rule_stats, mut range_stats, mut egress_nat_stats)) = {
            let st = self.state.lock();
            (
                st.kernel.stats_owners(),
                st.kernel_stats.kernel_rule_stats.clone(),
                st.kernel_stats.kernel_range_stats.clone(),
                st.kernel_stats.kernel_egress_nat_stats.clone(),
                st.kernel_stats.kernel_stats_at.clone(),
                st.build_empty_kernel_stats_locked(),
            )
        };
        let (snapshot, sampled_at) = match self.snapshot_kernel_stats_shared(GoTime::default()) {
            Ok(sample) => sample,
            Err(err) => {
                self.state.lock().kernel_stats.kernel_stats_last_error = format!("{err:#}");
                log::printf!("kernel dataplane stats snapshot failed: {err:#}");
                return;
            }
        };
        // The sample these stats were built from, handed out again while a
        // reconcile runs: rebuilding would only zero the speeds.
        if !prev_stats_at.is_zero() && !sampled_at.after(&prev_stats_at) {
            return;
        }
        for (kernel_rule_id, counts) in &snapshot.by_rule_id {
            let Some(owner) = owner_index.get(kernel_rule_id) else { continue };
            let nat = counts.udp_nat_entries + counts.icmp_nat_entries;
            match owner.kind.as_str() {
                WORKER_KIND_RULE => {
                    let item = rule_stats.entry(owner.id).or_default();
                    item.rule_id = owner.id;
                    item.active_conns += counts.tcp_active_conns;
                    item.total_conns += counts.total_conns;
                    item.nat_table_size += nat;
                    item.icmp_nat_size += counts.icmp_nat_entries;
                    if traffic_stats_enabled {
                        item.bytes_in += counts.bytes_in;
                        item.bytes_out += counts.bytes_out;
                    }
                }
                WORKER_KIND_RANGE => {
                    let item = range_stats.entry(owner.id).or_default();
                    item.range_id = owner.id;
                    item.active_conns += counts.tcp_active_conns;
                    item.total_conns += counts.total_conns;
                    item.nat_table_size += nat;
                    item.icmp_nat_size += counts.icmp_nat_entries;
                    if traffic_stats_enabled {
                        item.bytes_in += counts.bytes_in;
                        item.bytes_out += counts.bytes_out;
                    }
                }
                WORKER_KIND_EGRESS_NAT => {
                    let item = egress_nat_stats.entry(owner.id).or_default();
                    item.egress_natid = owner.id;
                    item.active_conns += counts.tcp_active_conns;
                    item.total_conns += counts.total_conns;
                    item.nat_table_size += nat;
                    item.icmp_nat_size += counts.icmp_nat_entries;
                    if traffic_stats_enabled {
                        item.bytes_in += counts.bytes_in;
                        item.bytes_out += counts.bytes_out;
                    }
                }
                _ => {}
            }
        }
        if traffic_stats_enabled && !prev_stats_at.is_zero() {
            let elapsed = sampled_at.sub(&prev_stats_at);
            apply_kernel_rule_traffic_speeds(&mut rule_stats, &prev_rule_stats, elapsed);
            apply_kernel_range_traffic_speeds(&mut range_stats, &prev_range_stats, elapsed);
            apply_kernel_egress_nat_traffic_speeds(&mut egress_nat_stats, &prev_egress_nat_stats, elapsed);
        }
        let mut st = self.state.lock();
        st.kernel_stats.kernel_rule_stats = rule_stats;
        st.kernel_stats.kernel_range_stats = range_stats;
        st.kernel_stats.kernel_egress_nat_stats = egress_nat_stats;
        st.kernel_stats.kernel_stats_at = sampled_at;
    }

    /// Go `snapshotKernelRuntimeShared`: the kernel runtime view the API
    /// serves, shared for 1 s (and, once there is one, while a reconcile
    /// holds the runtime); one snapshot at a time, the others wait for it.
    /// `force` samples the maps now. Blocks.
    pub fn snapshot_kernel_runtime_shared(&self, now: GoTime, force: bool) -> KernelRuntimeResponse {
        let (mut now, mut force) = (now, force);
        loop {
            if now.is_zero() {
                now = GoTime::now();
            }
            let wait = {
                let mut st = self.state.lock();
                let ks = &st.kernel_stats;
                if !force && !ks.kernel_runtime_snapshot_at.is_zero() && now.sub(&ks.kernel_runtime_snapshot_at) < KERNEL_RUNTIME_SNAPSHOT_SHARE_TTL {
                    return ks.kernel_runtime_snapshot.clone();
                }
                // A reconcile holds the runtime's lock throughout, seconds
                // on a small machine. The view from before it beats a page
                // that hangs, even for a forced refresh.
                if !ks.kernel_runtime_snapshot_at.is_zero() && kernel_runtime_reconcile_in_progress(self.kernel_runtime.as_deref()) {
                    return ks.kernel_runtime_snapshot.clone();
                }
                if let Some(wait) = &ks.kernel_runtime_snapshot_wait {
                    Err(wait.clone())
                } else {
                    let wait = Arc::new(Latch::new());
                    st.kernel_stats.kernel_runtime_snapshot_wait = Some(wait.clone());
                    Ok(wait)
                }
            };
            match wait {
                Err(in_flight) => {
                    in_flight.wait_blocking();
                    force = false;
                    now = GoTime::default();
                    continue;
                }
                Ok(wait) => {
                    let snapshot = self.snapshot_kernel_runtime_with_force(force);
                    let completed_at = GoTime::now();
                    {
                        let mut st = self.state.lock();
                        st.kernel_stats.kernel_runtime_snapshot = snapshot.clone();
                        st.kernel_stats.kernel_runtime_snapshot_at = completed_at;
                        st.kernel_stats.kernel_runtime_snapshot_wait = None;
                    }
                    wait.close();
                    return snapshot;
                }
            }
        }
    }
}

/// Ends a stats refresh when dropped (Go's `defer pm.endKernelStatsRefresh()`).
struct EndKernelStatsRefresh<'a>(&'a ProcessManager);

impl Drop for EndKernelStatsRefresh<'_> {
    fn drop(&mut self) {
        self.0.end_kernel_stats_refresh();
    }
}

impl PmState {
    /// Go `shouldRefreshKernelStatsLocked`: there are kernel owners, someone
    /// asked for stats within 15 s and the cache is 5 s old.
    pub fn should_refresh_kernel_stats_locked(&self, pm: &ProcessManager, now: &GoTime) -> bool {
        if pm.kernel_runtime.is_none() {
            return false;
        }
        let now = if now.is_zero() { GoTime::now() } else { now.clone() };
        if !self.kernel.has_stats_owners() {
            return false;
        }
        let ks = &self.kernel_stats;
        if ks.kernel_stats_demand_at.is_zero() || now.sub(&ks.kernel_stats_demand_at) > KERNEL_STATS_DEMAND_WINDOW {
            return false;
        }
        ks.kernel_stats_at.is_zero() || now.sub(&ks.kernel_stats_at) >= KERNEL_STATS_REFRESH_INTERVAL
    }
}

#[cfg(test)]
mod tests;
