//! Port of internal/app/kernel_runtime_stats_linux.go: the traffic
//! statistics of the kernel engines (stats_v4 and the corrections user
//! space keeps against it), the live state a full maintenance pass reads
//! from the flow maps, and flow/NAT maintenance: the budgeted stale-flow
//! prune, orphan front entries, orphan NAT reservations and peers, and the
//! two-pass reclaim of shared NAT ports.
//!
//! Go's nil maps of candidates are `None`; its random map orders are
//! `HashSet`/`BTreeSet` orders (no result depends on them).
//!
//! # The batch cursor across maintenance passes
//!
//! cilium binds a `MapBatchCursor` to the `*ebpf.Map` that started it, and
//! the runtimes' `Maintain` hands every pass fresh clones of the maps. So in
//! Go a cursor that stopped mid-map at the end of a pass fails the next
//! pass ("a cursor may not be reused across maps"), which logs the batch
//! fallback once and walks the map with `NextKey` from then on.
//! veer-ebpf binds its cursor to the fd number, which a later clone may
//! reuse, so this module keeps that outcome deterministic itself: a cursor
//! left open by a call fails the next call the same way.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::sync::OnceLock;

use anyhow::{anyhow, Result};
use veer_ebpf::pod::{self, Pod};
use veer_ebpf::{Map, MapBatchCursor, MapType, UpdateFlags};
use veer_gocompat::log;

use crate::kernel_dualstack_maps_linux::{
    TcFlowKeyV6, TcFlowValueV6, TcNATPortKeyV6, TcRuleKeyV6, TcRuleValueV6, XdpFlowValueV6, XdpRuleValueV4, XDP_FLOW_VALUE_V6_SIZE,
    XDP_RULE_FLAG_BRIDGE_L2, XDP_RULE_FLAG_EGRESS_NAT, XDP_RULE_FLAG_FULL_CONE, XDP_RULE_FLAG_FULL_NAT, XDP_RULE_FLAG_PREPARED_L2,
    XDP_RULE_FLAG_TRAFFIC_STATS,
};
use crate::kernel_runtime::{empty_kernel_rule_stats_snapshot, KernelRuleStats, KernelRuleStatsSnapshot};
use crate::kernel_runtime_linux::{
    kernel_monotonic_now_ns, TcFlowKeyV4, TcFlowValueV4, TcNATPeerKeyV4, TcNATPeerKeyV6, TcNATPeerValue, TcNATPortKeyV4, TcNATPortValue,
    TcRuleKeyV4, TcRuleValueV4, XdpFlowValueV4, KERNEL_FLOW_FLAG_COUNTED, KERNEL_FLOW_FLAG_FRONT_CLOSING, KERNEL_FLOW_FLAG_FRONT_ENTRY,
    KERNEL_FLOW_FLAG_FULL_CONE, KERNEL_FLOW_FLAG_FULL_NAT, KERNEL_FLOW_FLAG_HALF_OPEN, KERNEL_FLOW_FLAG_NAT_PEER, KERNEL_FLOW_FLAG_REPLY_CLOSING,
    KERNEL_FLOW_FLAG_REPLY_SEEN, KERNEL_ICMP_FLOW_IDLE_TIMEOUT, KERNEL_NAT_PORT_DRAINING, KERNEL_NAT_PORT_EXCLUSIVE,
    KERNEL_NAT_PORT_SHARED, KERNEL_RULE_FLAG_BRIDGE_L2, KERNEL_RULE_FLAG_EGRESS_NAT, KERNEL_RULE_FLAG_FULL_CONE,
    KERNEL_RULE_FLAG_FULL_NAT, KERNEL_RULE_FLAG_PREPARED_L2, KERNEL_RULE_FLAG_TRAFFIC_STATS, KERNEL_TCP_CLOSING_GRACE_NS,
    KERNEL_TCP_FLOW_IDLE_TIMEOUT, KERNEL_TCP_HALF_CLOSED_TIMEOUT, KERNEL_TCP_HALF_OPEN_TIMEOUT, KERNEL_TCP_ORPHAN_FRONT_IDLE_TIMEOUT, KERNEL_TCP_UNREPLIED_TIMEOUT, KERNEL_UDP_FLOW_IDLE_TIMEOUT,
};
use crate::kernel_runtime_observability_linux::KernelFlowPruneMetrics;
use crate::kernel_runtime_occupancy_linux::{
    new_kernel_flow_live_state_snapshot, KernelFlowLiveStateSnapshot, KernelNATBankMaps, KernelNATBankUsage, KernelNATPeerKey,
    KernelNATPeerOwner, KernelNATPeerOwnerV4, KernelNATPeerOwnerV6, KernelNATReservationOwnerV4, KernelNATReservationOwnerV6,
};
use crate::kernel_runtime_view_linux::KernelRuntimeMapRefs;

pub const KERNEL_FLOW_MAINTENANCE_TARGET_PASSES: i64 = 8;
pub const KERNEL_FLOW_MAINTENANCE_BUDGET_MIN: i64 = 4096;
pub const KERNEL_FLOW_MAINTENANCE_BUDGET_MAX: i64 = 65536;
pub const KERNEL_FLOW_MAINTENANCE_BATCH_SIZE: i64 = 2048;

/// `unix.IPPROTO_*` as the flow keys store them.
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

const CURSOR_REUSED_ACROSS_MAPS: &str = "a cursor may not be reused across maps";

/// Go `staleKernelFlow`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct StaleKernelFlow {
    pub key: TcFlowKeyV4,
    pub value: TcFlowValueV4,
}

/// Go `staleKernelFlowV6`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct StaleKernelFlowV6 {
    pub key: TcFlowKeyV6,
    pub value: TcFlowValueV6,
}

/// Go `kernelFlowSessionIdentity`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct KernelFlowSessionIdentity {
    pub session_id: u64,
    pub proto: u8,
}

/// Go `kernelFlowPairTracker[T]`: pairs the front entries of full-NAT
/// sessions with their reply entries while a map is walked.
#[derive(Debug, Clone)]
pub struct KernelFlowPairTracker<T> {
    fronts: HashMap<KernelFlowSessionIdentity, Vec<T>>,
    replies: HashSet<KernelFlowSessionIdentity>,
}

impl<T> Default for KernelFlowPairTracker<T> {
    fn default() -> Self {
        KernelFlowPairTracker { fronts: HashMap::new(), replies: HashSet::new() }
    }
}

impl<T: Clone + Eq + Hash> KernelFlowPairTracker<T> {
    /// Go `observe`.
    pub fn observe(&mut self, identity: KernelFlowSessionIdentity, front: bool, item: T) {
        if !front {
            self.replies.insert(identity);
            self.fronts.remove(&identity);
            return;
        }
        if self.replies.contains(&identity) {
            return;
        }
        self.fronts.entry(identity).or_default().push(item);
    }

    /// Go `orphanFronts`: the fronts without a reply (None if there are
    /// none).
    pub fn orphan_fronts(&self) -> Option<HashSet<T>> {
        let mut out: Option<HashSet<T>> = None;
        for (identity, fronts) in &self.fronts {
            if self.replies.contains(identity) {
                continue;
            }
            out.get_or_insert_with(HashSet::new).extend(fronts.iter().cloned());
        }
        out
    }
}

/// Go `kernelFlowOrphanBankSnapshot`: the orphan front entries a full pass
/// found in each bank (`kernelFlowLiveStateSnapshot.OrphanFrontsByBank`).
#[derive(Debug, Clone, Default)]
pub struct KernelFlowOrphanBankSnapshot {
    pub active_v4: Option<HashSet<StaleKernelFlow>>,
    pub old_v4: Option<HashSet<StaleKernelFlow>>,
    pub active_v6: Option<HashSet<StaleKernelFlowV6>>,
    pub old_v6: Option<HashSet<StaleKernelFlowV6>>,
}

/// Go `kernelFlowValueFromXDP`: an XDP IPv4 flow entry as a TC one (MACs
/// and the flow cache record left out).
pub fn kernel_flow_value_from_xdp(value: &XdpFlowValueV4) -> TcFlowValueV4 {
    TcFlowValueV4 {
        rule_id: value.rule_id,
        front_addr: value.front_addr,
        client_addr: value.client_addr,
        nat_addr: value.nat_addr,
        in_if_index: value.in_if_index,
        front_port: value.front_port,
        client_port: value.client_port,
        nat_port: value.nat_port,
        flags: value.flags,
        last_seen_ns: value.last_seen_ns,
        front_close_seen_ns: value.front_close_seen_ns,
        rule_revision: value.rule_revision,
        session_id: value.session_id,
        ..Default::default()
    }
}

veer_ebpf::pod! {
    /// Go `kernelStatsValueV4` (struct rule_stats_value_v4, 48 bytes).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct KernelStatsValueV4 {
        pub total_conns: u64,
        pub tcp_active_conns: u64,
        pub udp_nat_entries: u64,
        pub icmp_nat_entries: u64,
        pub bytes_in: u64,
        pub bytes_out: u64,
    }
}

/// Go `kernelFlowPruneState`: where the budgeted prune of one bank (both
/// families) continues, carried from pass to pass.
#[derive(Debug, Clone, Default)]
pub struct KernelFlowPruneState {
    pub batch_cursor: MapBatchCursor,
    pub batch_cursor_v6: MapBatchCursor,
    /// A batch call stopped mid-map with `batch_cursor` (see the module
    /// documentation).
    pub batch_cursor_open: bool,
    pub batch_cursor_open_v6: bool,
    pub batch_supported: bool,
    pub batch_support_known: bool,
    pub full_cursor: TcFlowKeyV4,
    pub full_cursor_v6: TcFlowKeyV6,
    pub full_cursor_valid: bool,
    pub full_cursor_valid_v6: bool,
    keys: Vec<TcFlowKeyV4>,
    keys_v6: Vec<TcFlowKeyV6>,
    values: Vec<TcFlowValueV4>,
    xdp_values: Vec<XdpFlowValueV4>,
    values_v6: Vec<TcFlowValueV6>,
    xdp_values_v6: Vec<XdpFlowValueV6>,
    pub orphan_fronts_v4: Option<HashSet<StaleKernelFlow>>,
    pub orphan_fronts_v6: Option<HashSet<StaleKernelFlowV6>>,
}

/// Go `kernelNATPruneState`: what one maintenance pass saw to the next:
/// orphan candidates, which the next pass deletes if still orphaned, and
/// the shared ports this process marked draining, which the next pass
/// deletes if still unused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelNATPruneState {
    pub active_v4: Option<BTreeSet<KernelNATReservationOwnerV4>>,
    pub old_v4: Option<BTreeSet<KernelNATReservationOwnerV4>>,
    pub active_v6: Option<BTreeSet<KernelNATReservationOwnerV6>>,
    pub old_v6: Option<BTreeSet<KernelNATReservationOwnerV6>>,
    pub peers_active_v4: Option<BTreeSet<KernelNATPeerOwnerV4>>,
    pub peers_old_v4: Option<BTreeSet<KernelNATPeerOwnerV4>>,
    pub peers_active_v6: Option<BTreeSet<KernelNATPeerOwnerV6>>,
    pub peers_old_v6: Option<BTreeSet<KernelNATPeerOwnerV6>>,
    pub draining_active_v4: Option<BTreeSet<TcNATPortKeyV4>>,
    pub draining_old_v4: Option<BTreeSet<TcNATPortKeyV4>>,
    pub draining_active_v6: Option<BTreeSet<TcNATPortKeyV6>>,
    pub draining_old_v6: Option<BTreeSet<TcNATPortKeyV6>>,
}

impl KernelNATPruneState {
    /// Go `clone`: empty candidate sets become nil.
    pub fn clone_state(&self) -> KernelNATPruneState {
        KernelNATPruneState {
            active_v4: clone_kernel_nat_candidates(&self.active_v4),
            old_v4: clone_kernel_nat_candidates(&self.old_v4),
            active_v6: clone_kernel_nat_candidates(&self.active_v6),
            old_v6: clone_kernel_nat_candidates(&self.old_v6),
            peers_active_v4: clone_kernel_nat_candidates(&self.peers_active_v4),
            peers_old_v4: clone_kernel_nat_candidates(&self.peers_old_v4),
            peers_active_v6: clone_kernel_nat_candidates(&self.peers_active_v6),
            peers_old_v6: clone_kernel_nat_candidates(&self.peers_old_v6),
            draining_active_v4: clone_kernel_nat_candidates(&self.draining_active_v4),
            draining_old_v4: clone_kernel_nat_candidates(&self.draining_old_v4),
            draining_active_v6: clone_kernel_nat_candidates(&self.draining_active_v6),
            draining_old_v6: clone_kernel_nat_candidates(&self.draining_old_v6),
        }
    }
}

/// Go `cloneKernelNATCandidates`.
pub fn clone_kernel_nat_candidates<K: Clone + Ord>(src: &Option<BTreeSet<K>>) -> Option<BTreeSet<K>> {
    match src {
        Some(set) if !set.is_empty() => Some(set.clone()),
        _ => None,
    }
}

/// The results of [`prune_orphan_kernel_nat_banks`] (Go returns natEntries,
/// deleted, reclaimed and nextState).
#[derive(Debug, Clone, Default)]
pub struct KernelNATBankPruneResult {
    /// The mappings left: exclusive ports and peer entries.
    pub nat_entries: i64,
    /// The orphans deleted.
    pub deleted: i64,
    /// The shared ports reclaimed.
    pub reclaimed: i64,
    pub next_state: KernelNATPruneState,
}

fn wrap(err: veer_ebpf::Error, context: impl Into<String>) -> anyhow::Error {
    anyhow::Error::from(err).context(context.into())
}

/// Go `errors.Join`: the messages one per line, or Ok when there are none.
fn join_errors(errs: Vec<anyhow::Error>) -> Result<()> {
    if errs.is_empty() {
        return Ok(());
    }
    Err(anyhow!("{}", errs.iter().map(|err| format!("{err:#}")).collect::<Vec<_>>().join("\n")))
}

// ---- stats ----

/// Go `snapshotKernelStatsFromMap`: the stats of every rule with the
/// corrections applied.
pub fn snapshot_kernel_stats_from_map(stats_map: Option<&Map>, corrections: &BTreeMap<u32, KernelRuleStats>) -> Result<KernelRuleStatsSnapshot> {
    let mut snapshot = empty_kernel_rule_stats_snapshot();
    let Some(stats_map) = stats_map else { return Ok(snapshot) };
    let mut iter = stats_map.iterate();
    if kernel_map_has_per_cpu_value(stats_map.map_type()) {
        kernel_possible_cpu_count().map_err(|err| err.context("resolve possible cpu count for kernel stats"))?;
        while let Some((rule_id, values)) = iter.next_per_cpu::<u32, KernelStatsValueV4>() {
            snapshot.by_rule_id.insert(rule_id, kernel_rule_stats_from_value(&aggregate_kernel_per_cpu_stats(&values)));
        }
    } else {
        while let Some((rule_id, value)) = iter.next::<u32, KernelStatsValueV4>() {
            snapshot.by_rule_id.insert(rule_id, kernel_rule_stats_from_value(&value));
        }
    }
    if let Some(err) = iter.into_err() {
        return Err(wrap(err, "iterate kernel stats map"));
    }
    apply_kernel_stats_corrections(&mut snapshot.by_rule_id, corrections);
    Ok(snapshot)
}

/// Go `applyKernelStatsCorrections`: adds the corrections, clamped at 0.
pub fn apply_kernel_stats_corrections(dst: &mut BTreeMap<u32, KernelRuleStats>, corrections: &BTreeMap<u32, KernelRuleStats>) {
    for (&rule_id, delta) in corrections {
        let current = dst.entry(rule_id).or_default();
        current.tcp_active_conns = clamp_kernel_stat_delta(current.tcp_active_conns, delta.tcp_active_conns);
        current.udp_nat_entries = clamp_kernel_stat_delta(current.udp_nat_entries, delta.udp_nat_entries);
        current.icmp_nat_entries = clamp_kernel_stat_delta(current.icmp_nat_entries, delta.icmp_nat_entries);
        current.total_conns = clamp_kernel_stat_delta(current.total_conns, delta.total_conns);
        current.bytes_in = clamp_kernel_stat_delta(current.bytes_in, delta.bytes_in);
        current.bytes_out = clamp_kernel_stat_delta(current.bytes_out, delta.bytes_out);
    }
}

/// Go `clampKernelStatDelta`.
pub fn clamp_kernel_stat_delta(current: i64, delta: i64) -> i64 {
    let next = current.wrapping_add(delta);
    if next < 0 {
        0
    } else {
        next
    }
}

/// Go `mergeKernelStatsCorrections`.
pub fn merge_kernel_stats_corrections(dst: &mut BTreeMap<u32, KernelRuleStats>, delta: &BTreeMap<u32, KernelRuleStats>) {
    for (&rule_id, item) in delta {
        let current = dst.entry(rule_id).or_default();
        current.tcp_active_conns += item.tcp_active_conns;
        current.udp_nat_entries += item.udp_nat_entries;
        current.icmp_nat_entries += item.icmp_nat_entries;
        current.total_conns += item.total_conns;
        current.bytes_in += item.bytes_in;
        current.bytes_out += item.bytes_out;
    }
}

/// Go `snapshotKernelStatsValues`: the raw stats of every rule.
pub fn snapshot_kernel_stats_values(stats_map: Option<&Map>) -> Result<BTreeMap<u32, KernelStatsValueV4>> {
    let mut out = BTreeMap::new();
    let Some(stats_map) = stats_map else { return Ok(out) };
    let mut iter = stats_map.iterate();
    if kernel_map_has_per_cpu_value(stats_map.map_type()) {
        kernel_possible_cpu_count().map_err(|err| err.context("resolve possible cpu count for kernel stats snapshot"))?;
        while let Some((rule_id, values)) = iter.next_per_cpu::<u32, KernelStatsValueV4>() {
            out.insert(rule_id, aggregate_kernel_per_cpu_stats(&values));
        }
    } else {
        while let Some((rule_id, value)) = iter.next::<u32, KernelStatsValueV4>() {
            out.insert(rule_id, value);
        }
    }
    if let Some(err) = iter.into_err() {
        return Err(wrap(err, "iterate kernel stats map"));
    }
    Ok(out)
}

/// Go `lookupKernelStatsValue` (None for Go's not found).
pub fn lookup_kernel_stats_value(stats_map: Option<&Map>, rule_id: u32) -> Result<Option<KernelStatsValueV4>> {
    let Some(stats_map) = stats_map else { return Ok(None) };
    if kernel_map_has_per_cpu_value(stats_map.map_type()) {
        kernel_possible_cpu_count().map_err(|err| err.context("resolve possible cpu count for kernel stats lookup"))?;
        return match stats_map.lookup_per_cpu::<u32, KernelStatsValueV4>(&rule_id) {
            Ok(values) => Ok(Some(aggregate_kernel_per_cpu_stats(&values))),
            Err(err) if err.is_key_not_exist() => Ok(None),
            Err(err) => Err(wrap(err, format!("lookup kernel stats for rule {rule_id}"))),
        };
    }
    match stats_map.lookup::<u32, KernelStatsValueV4>(&rule_id) {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.is_key_not_exist() => Ok(None),
        Err(err) => Err(wrap(err, format!("lookup kernel stats for rule {rule_id}"))),
    }
}

/// Go `copyKernelStatsMap`: copies every rule's stats, between per-CPU and
/// shared layouts as needed.
pub fn copy_kernel_stats_map(dst: Option<&Map>, src: &Map) -> Result<()> {
    let Some(dst) = dst else { return Ok(()) };
    let copy_err = |rule_id: u32, err: veer_ebpf::Error| wrap(err, format!("copy kernel stats for rule {rule_id}"));
    let mut iter = src.iterate();
    let src_per_cpu = kernel_map_has_per_cpu_value(src.map_type());
    let dst_per_cpu = kernel_map_has_per_cpu_value(dst.map_type());
    if src_per_cpu || dst_per_cpu {
        let possible_cpus = kernel_possible_cpu_count().map_err(|err| err.context("resolve possible cpu count for kernel stats copy"))?;
        if src_per_cpu {
            while let Some((rule_id, values)) = iter.next_per_cpu::<u32, KernelStatsValueV4>() {
                let result =
                    if dst_per_cpu { dst.put_per_cpu(&rule_id, &values) } else { dst.put(&rule_id, &aggregate_kernel_per_cpu_stats(&values)) };
                result.map_err(|err| copy_err(rule_id, err))?;
            }
        } else {
            let mut per_cpu_value = vec![KernelStatsValueV4::default(); possible_cpus as usize];
            while let Some((rule_id, value)) = iter.next::<u32, KernelStatsValueV4>() {
                if !dst_per_cpu {
                    dst.put(&rule_id, &value).map_err(|err| copy_err(rule_id, err))?;
                    continue;
                }
                clear_kernel_stats_values(&mut per_cpu_value);
                per_cpu_value[0] = value;
                dst.put_per_cpu(&rule_id, &per_cpu_value).map_err(|err| copy_err(rule_id, err))?;
            }
        }
    } else {
        while let Some((rule_id, value)) = iter.next::<u32, KernelStatsValueV4>() {
            dst.put(&rule_id, &value).map_err(|err| copy_err(rule_id, err))?;
        }
    }
    if let Some(err) = iter.into_err() {
        return Err(wrap(err, "iterate source kernel stats map"));
    }
    Ok(())
}

// ---- live state ----

/// Go `mergeKernelLiveStateSnapshot`: adds `src`'s counts, and its NAT
/// owners where `dst` collects them.
pub fn merge_kernel_live_state_snapshot(dst: &mut KernelFlowLiveStateSnapshot, src: &KernelFlowLiveStateSnapshot) {
    dst.flow_entries += src.flow_entries;
    for (&rule_id, value) in &src.by_rule_id {
        let current = dst.by_rule_id.entry(rule_id).or_default();
        current.total_conns += value.total_conns;
        current.tcp_active_conns += value.tcp_active_conns;
        current.udp_nat_entries += value.udp_nat_entries;
        current.icmp_nat_entries += value.icmp_nat_entries;
        current.bytes_in += value.bytes_in;
        current.bytes_out += value.bytes_out;
    }
    fn extend<T: Clone + Ord>(dst: &mut Option<BTreeSet<T>>, src: &Option<BTreeSet<T>>) {
        if let (Some(dst), Some(src)) = (dst.as_mut(), src.as_ref()) {
            dst.extend(src.iter().cloned());
        }
    }
    extend(&mut dst.used_nat_v4, &src.used_nat_v4);
    extend(&mut dst.used_nat_v6, &src.used_nat_v6);
    extend(&mut dst.used_nat_peers_v4, &src.used_nat_peers_v4);
    extend(&mut dst.used_nat_peers_v6, &src.used_nat_peers_v6);
}

/// The banks of a runtime's maps, for the live-state walks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LiveBank {
    ActiveV4,
    OldV4,
    ActiveV6,
    OldV6,
}

/// Files one bank's live state under its bank (owners and orphans move;
/// the runtime snapshot keeps no aggregate owner set) and adds its counts.
fn merge_live_bank(out: &mut KernelFlowLiveStateSnapshot, bank: LiveBank, mut live: KernelFlowLiveStateSnapshot) {
    merge_kernel_live_state_snapshot(out, &live);
    match bank {
        LiveBank::ActiveV4 => {
            out.nat_by_bank.active_v4 = live.used_nat_v4.take();
            out.nat_by_bank.peers_active_v4 = live.used_nat_peers_v4.take();
            out.orphan_fronts_by_bank.active_v4 = live.orphan_fronts_v4.take();
        }
        LiveBank::OldV4 => {
            out.nat_by_bank.old_v4 = live.used_nat_v4.take();
            out.nat_by_bank.peers_old_v4 = live.used_nat_peers_v4.take();
            out.orphan_fronts_by_bank.old_v4 = live.orphan_fronts_v4.take();
        }
        LiveBank::ActiveV6 => {
            out.nat_by_bank.active_v6 = live.used_nat_v6.take();
            out.nat_by_bank.peers_active_v6 = live.used_nat_peers_v6.take();
            out.orphan_fronts_by_bank.active_v6 = live.orphan_fronts_v6.take();
        }
        LiveBank::OldV6 => {
            out.nat_by_bank.old_v6 = live.used_nat_v6.take();
            out.nat_by_bank.peers_old_v6 = live.used_nat_peers_v6.take();
            out.orphan_fronts_by_bank.old_v6 = live.orphan_fronts_v6.take();
        }
    }
}

fn snapshot_live_state_from_runtime_map_refs(refs: &KernelRuntimeMapRefs<'_>, include_nat: bool, xdp: bool) -> Result<KernelFlowLiveStateSnapshot> {
    // Runtime snapshots retain owners by bank; avoid also keeping a
    // duplicate aggregate owner set.
    let mut out = new_kernel_flow_live_state_snapshot(false);
    let v4 = |flows: &Map| {
        if xdp {
            snapshot_xdp_kernel_live_state_from_flows(refs.rules_v4, Some(flows), include_nat)
        } else {
            snapshot_kernel_live_state_from_flows(refs.rules_v4, Some(flows), include_nat)
        }
    };
    if let Some(flows) = refs.flows_v4 {
        merge_live_bank(&mut out, LiveBank::ActiveV4, v4(flows)?);
    }
    if let Some(flows) = refs.flows_old_v4 {
        merge_live_bank(&mut out, LiveBank::OldV4, v4(flows)?);
    }
    if let Some(flows) = refs.flows_v6 {
        merge_live_bank(&mut out, LiveBank::ActiveV6, snapshot_kernel_live_state_from_flows_v6(refs.rules_v6, Some(flows), include_nat)?);
    }
    if let Some(flows) = refs.flows_old_v6 {
        merge_live_bank(&mut out, LiveBank::OldV6, snapshot_kernel_live_state_from_flows_v6(refs.rules_v6, Some(flows), include_nat)?);
    }
    Ok(out)
}

/// Go `snapshotKernelLiveStateFromRuntimeMapRefs`: the live state of every
/// bank of the TC maps.
pub fn snapshot_kernel_live_state_from_runtime_map_refs(refs: &KernelRuntimeMapRefs<'_>, include_nat: bool) -> Result<KernelFlowLiveStateSnapshot> {
    snapshot_live_state_from_runtime_map_refs(refs, include_nat, false)
}

/// Go `snapshotXDPKernelLiveStateFromRuntimeMapRefs`: the same for the XDP
/// maps (IPv4 entries in the XDP layout).
pub fn snapshot_xdp_kernel_live_state_from_runtime_map_refs(refs: &KernelRuntimeMapRefs<'_>, include_nat: bool) -> Result<KernelFlowLiveStateSnapshot> {
    snapshot_live_state_from_runtime_map_refs(refs, include_nat, true)
}

fn count_live_flow(out: &mut KernelFlowLiveStateSnapshot, proto: u8, rule_id: u32) {
    let item = out.by_rule_id.entry(rule_id).or_default();
    if kernel_flow_uses_udp_accounting(proto) {
        item.udp_nat_entries += 1;
    } else if kernel_flow_uses_icmp_accounting(proto) {
        item.icmp_nat_entries += 1;
    } else {
        item.tcp_active_conns += 1;
    }
}

fn observe_live_flow_v4(
    out: &mut KernelFlowLiveStateSnapshot,
    pairs: &mut KernelFlowPairTracker<StaleKernelFlow>,
    rules_map: Option<&Map>,
    key: TcFlowKeyV4,
    value: TcFlowValueV4,
    include_nat: bool,
) {
    out.flow_entries += 1;
    if value.flags & KERNEL_FLOW_FLAG_FULL_NAT != 0 {
        pairs.observe(
            KernelFlowSessionIdentity { session_id: value.session_id, proto: key.proto },
            value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0,
            StaleKernelFlow { key, value },
        );
    }
    if include_nat {
        observe_kernel_used_nat_v4(out, rules_map, &key, &value);
    }
    if kernel_flow_counts_toward_live_gauge(&value) {
        count_live_flow(out, key.proto, value.rule_id);
    }
}

/// Go `snapshotKernelLiveStateFromFlows`: walks a TC IPv4 flow map.
pub fn snapshot_kernel_live_state_from_flows(rules_map: Option<&Map>, flows_map: Option<&Map>, include_nat: bool) -> Result<KernelFlowLiveStateSnapshot> {
    let mut out = new_kernel_flow_live_state_snapshot(include_nat);
    let Some(flows_map) = flows_map else { return Ok(out) };
    let mut pairs = KernelFlowPairTracker::default();
    let mut iter = flows_map.iterate();
    while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
        observe_live_flow_v4(&mut out, &mut pairs, rules_map, key, value, include_nat);
    }
    if let Some(err) = iter.into_err() {
        return Err(wrap(err, "iterate kernel flows map for live counts"));
    }
    out.orphan_fronts_v4 = pairs.orphan_fronts();
    Ok(out)
}

/// Go `snapshotXDPKernelLiveStateFromFlows`: walks an XDP IPv4 flow map.
pub fn snapshot_xdp_kernel_live_state_from_flows(rules_map: Option<&Map>, flows_map: Option<&Map>, include_nat: bool) -> Result<KernelFlowLiveStateSnapshot> {
    let mut out = new_kernel_flow_live_state_snapshot(include_nat);
    let Some(flows_map) = flows_map else { return Ok(out) };
    let mut pairs = KernelFlowPairTracker::default();
    let mut iter = flows_map.iterate();
    while let Some((key, raw)) = iter.next::<TcFlowKeyV4, XdpFlowValueV4>() {
        observe_live_flow_v4(&mut out, &mut pairs, rules_map, key, kernel_flow_value_from_xdp(&raw), include_nat);
    }
    if let Some(err) = iter.into_err() {
        return Err(wrap(err, "iterate xdp flows map for live counts"));
    }
    out.orphan_fronts_v4 = pairs.orphan_fronts();
    Ok(out)
}

/// Walks an IPv6 flow map of either object's layout (Go's
/// `Iterate().Next(&key, &tcFlowValueV6)` through its UnmarshalBinary).
pub fn iterate_kernel_flows_v6(flows_map: &Map, mut visit: impl FnMut(TcFlowKeyV6, TcFlowValueV6)) -> Result<()> {
    let mut iter = flows_map.iterate();
    let mut key = TcFlowKeyV6::default();
    let mut raw = vec![0u8; flows_map.value_size() as usize];
    while iter.next_raw(pod::bytes_of_mut(&mut key), &mut raw) {
        visit(key, TcFlowValueV6::unmarshal_binary(&raw)?);
    }
    match iter.into_err() {
        Some(err) => Err(err.into()),
        None => Ok(()),
    }
}

/// Go `flowsMap.Lookup(key, &tcFlowValueV6)` on a map of either layout
/// (None for ErrKeyNotExist).
pub fn lookup_kernel_flow_value_v6(flows_map: &Map, key: &TcFlowKeyV6) -> Result<Option<TcFlowValueV6>> {
    let mut raw = vec![0u8; flows_map.value_size() as usize];
    match flows_map.lookup_raw(pod::bytes_of(key), &mut raw) {
        Ok(()) => Ok(Some(TcFlowValueV6::unmarshal_binary(&raw)?)),
        Err(err) if err.is_key_not_exist() => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// Go `snapshotKernelLiveStateFromFlowsV6`.
pub fn snapshot_kernel_live_state_from_flows_v6(
    rules_map: Option<&Map>,
    flows_map: Option<&Map>,
    include_nat: bool,
) -> Result<KernelFlowLiveStateSnapshot> {
    let mut out = new_kernel_flow_live_state_snapshot(include_nat);
    let Some(flows_map) = flows_map else { return Ok(out) };
    let mut pairs = KernelFlowPairTracker::default();
    iterate_kernel_flows_v6(flows_map, |key, value| {
        out.flow_entries += 1;
        if value.flags & KERNEL_FLOW_FLAG_FULL_NAT != 0 {
            pairs.observe(
                KernelFlowSessionIdentity { session_id: value.session_id, proto: key.proto },
                value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0,
                StaleKernelFlowV6 { key, value },
            );
        }
        if include_nat {
            observe_kernel_used_nat_v6(&mut out, rules_map, &key, &value);
        }
        if kernel_flow_counts_toward_live_gauge_v6(&value) {
            count_live_flow(&mut out, key.proto, value.rule_id);
        }
    })
    .map_err(|err| err.context("iterate kernel ipv6 flows map for live counts"))?;
    out.orphan_fronts_v6 = pairs.orphan_fronts();
    Ok(out)
}

/// Go `kernelUsedNATReservation`: the exclusive NAT port a flow entry
/// holds.
pub fn kernel_used_nat_reservation(
    session_id: u64,
    rules_map: Option<&Map>,
    key: &TcFlowKeyV4,
    value: &TcFlowValueV4,
) -> Option<KernelNATReservationOwnerV4> {
    if value.flags & KERNEL_FLOW_FLAG_FULL_NAT == 0 || value.nat_addr == 0 || value.nat_port == 0 {
        return None;
    }
    let mut nat_key = TcNATPortKeyV4 { nat_addr: value.nat_addr, nat_port: value.nat_port, proto: key.proto, ..Default::default() };
    if value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY == 0 {
        nat_key.if_index = key.if_index;
        return Some(KernelNATReservationOwnerV4 { key: nat_key, session_id });
    }
    let rule_value = lookup_rule_value_for_front_flow(rules_map, key)?;
    if rule_value.out_if_index == 0 {
        return None;
    }
    nat_key.if_index = rule_value.out_if_index;
    Some(KernelNATReservationOwnerV4 { key: nat_key, session_id })
}

/// Go `kernelUsedNATReservationV6`.
pub fn kernel_used_nat_reservation_v6(
    session_id: u64,
    rules_map: Option<&Map>,
    key: &TcFlowKeyV6,
    value: &TcFlowValueV6,
) -> Option<KernelNATReservationOwnerV6> {
    if value.flags & KERNEL_FLOW_FLAG_FULL_NAT == 0 || value.nat_addr == [0u8; 16] || value.nat_port == 0 {
        return None;
    }
    let mut nat_key = TcNATPortKeyV6 { nat_addr: value.nat_addr, nat_port: value.nat_port, proto: key.proto, ..Default::default() };
    if value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY == 0 {
        nat_key.if_index = key.if_index;
        return Some(KernelNATReservationOwnerV6 { key: nat_key, session_id });
    }
    let rule_value = lookup_rule_value_for_front_flow_v6(rules_map, key)?;
    if rule_value.out_if_index == 0 {
        return None;
    }
    nat_key.if_index = rule_value.out_if_index;
    Some(KernelNATReservationOwnerV6 { key: nat_key, session_id })
}

/// Go `observeKernelUsedNATV4`: records the NAT reservation a flow entry
/// uses: the peer entry of a flow on a shared port, or the exclusive port.
pub fn observe_kernel_used_nat_v4(out: &mut KernelFlowLiveStateSnapshot, rules_map: Option<&Map>, key: &TcFlowKeyV4, value: &TcFlowValueV4) {
    if value.flags & KERNEL_FLOW_FLAG_NAT_PEER == 0 {
        if let Some(owner) = kernel_used_nat_reservation(value.session_id, rules_map, key, value) {
            out.used_nat_v4.get_or_insert_with(BTreeSet::new).insert(owner);
        }
        return;
    }
    if value.flags & KERNEL_FLOW_FLAG_FULL_NAT == 0 || value.nat_addr == 0 || value.nat_port == 0 {
        return;
    }
    let mut reply_key = *key;
    if value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0 {
        let Some(rule) = lookup_rule_value_for_front_flow(rules_map, key) else { return };
        if rule.out_if_index == 0 {
            return;
        }
        reply_key = kernel_reply_flow_key_from_front_v4(&rule, value, key.proto);
    }
    out.used_nat_peers_v4
        .get_or_insert_with(BTreeSet::new)
        .insert(KernelNATPeerOwner { key: kernel_nat_peer_key_from_reply_v4(&reply_key), session_id: value.session_id });
}

/// Go `observeKernelUsedNATV6`.
pub fn observe_kernel_used_nat_v6(out: &mut KernelFlowLiveStateSnapshot, rules_map: Option<&Map>, key: &TcFlowKeyV6, value: &TcFlowValueV6) {
    if value.flags & KERNEL_FLOW_FLAG_NAT_PEER == 0 {
        if let Some(owner) = kernel_used_nat_reservation_v6(value.session_id, rules_map, key, value) {
            out.used_nat_v6.get_or_insert_with(BTreeSet::new).insert(owner);
        }
        return;
    }
    if value.flags & KERNEL_FLOW_FLAG_FULL_NAT == 0 || value.nat_addr == [0u8; 16] || value.nat_port == 0 {
        return;
    }
    let mut reply_key = *key;
    if value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0 {
        let Some(rule) = lookup_rule_value_for_front_flow_v6(rules_map, key) else { return };
        if rule.out_if_index == 0 {
            return;
        }
        reply_key = kernel_reply_flow_key_from_front_v6(&rule, value, key.proto);
    }
    out.used_nat_peers_v6
        .get_or_insert_with(BTreeSet::new)
        .insert(KernelNATPeerOwner { key: kernel_nat_peer_key_from_reply_v6(&reply_key), session_id: value.session_id });
}

/// Go `kernelReplyFlowKeyFromFrontV4` (build_reply_flow_key_from_front):
/// the key of a NAT flow's reply entry, which names the flow's whole
/// mapping.
pub fn kernel_reply_flow_key_from_front_v4(rule: &TcRuleValueV4, front: &TcFlowValueV4, proto: u8) -> TcFlowKeyV4 {
    let mut key = TcFlowKeyV4 {
        if_index: rule.out_if_index,
        src_addr: rule.backend_addr,
        dst_addr: front.nat_addr,
        src_port: rule.backend_port,
        dst_port: front.nat_port,
        proto,
        ..Default::default()
    };
    if rule.flags & KERNEL_RULE_FLAG_EGRESS_NAT != 0 {
        key.src_addr = front.front_addr;
        key.src_port = front.front_port;
    }
    key
}

/// Go `kernelReplyFlowKeyFromFrontV6` (build_reply_flow_key_from_front_v6);
/// IPv6 NAT serves port forwards only, whose peer is the rule's backend.
pub fn kernel_reply_flow_key_from_front_v6(rule: &TcRuleValueV6, front: &TcFlowValueV6, proto: u8) -> TcFlowKeyV6 {
    TcFlowKeyV6 {
        if_index: rule.out_if_index,
        src_addr: rule.backend_addr,
        dst_addr: front.nat_addr,
        src_port: rule.backend_port,
        dst_port: front.nat_port,
        proto,
        ..Default::default()
    }
}

/// Go `kernelNATPeerKeyFromReplyV4` (build_nat_peer_key_from_reply): a
/// reply key's peer and the NAT port it reaches.
pub fn kernel_nat_peer_key_from_reply_v4(reply: &TcFlowKeyV4) -> TcNATPeerKeyV4 {
    TcNATPeerKeyV4 {
        port: TcNATPortKeyV4 { if_index: reply.if_index, nat_addr: reply.dst_addr, nat_port: reply.dst_port, proto: reply.proto, ..Default::default() },
        peer_addr: reply.src_addr,
        peer_port: reply.src_port,
        ..Default::default()
    }
}

/// Go `kernelNATPeerKeyFromReplyV6`.
pub fn kernel_nat_peer_key_from_reply_v6(reply: &TcFlowKeyV6) -> TcNATPeerKeyV6 {
    TcNATPeerKeyV6 {
        port: TcNATPortKeyV6 { if_index: reply.if_index, nat_addr: reply.dst_addr, nat_port: reply.dst_port, proto: reply.proto, ..Default::default() },
        peer_addr: reply.src_addr,
        peer_port: reply.src_port,
        ..Default::default()
    }
}

/// Go `kernelFlowCountsTowardLiveGauge`: counted entries, except the
/// front entries of full-NAT sessions (their reply entry counts).
pub fn kernel_flow_counts_toward_live_gauge(value: &TcFlowValueV4) -> bool {
    kernel_flow_counts(value.rule_id, value.flags)
}

/// Go `kernelFlowCountsTowardLiveGaugeV6`.
pub fn kernel_flow_counts_toward_live_gauge_v6(value: &TcFlowValueV6) -> bool {
    kernel_flow_counts(value.rule_id, value.flags)
}

fn kernel_flow_counts(rule_id: u32, flags: u16) -> bool {
    if rule_id == 0 || flags & KERNEL_FLOW_FLAG_COUNTED == 0 {
        return false;
    }
    !(flags & KERNEL_FLOW_FLAG_FULL_NAT != 0 && flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0)
}

/// Go `kernelFlowUsesDatagramAccounting`.
pub fn kernel_flow_uses_datagram_accounting(proto: u8) -> bool {
    proto == IPPROTO_UDP || proto == IPPROTO_ICMP
}

/// Go `kernelFlowUsesUDPAccounting`.
pub fn kernel_flow_uses_udp_accounting(proto: u8) -> bool {
    proto == IPPROTO_UDP
}

/// Go `kernelFlowUsesICMPAccounting`.
pub fn kernel_flow_uses_icmp_accounting(proto: u8) -> bool {
    proto == IPPROTO_ICMP
}

/// Go `kernelDatagramFlowIdleTimeout`.
pub fn kernel_datagram_flow_idle_timeout(proto: u8) -> u64 {
    if proto == IPPROTO_ICMP {
        KERNEL_ICMP_FLOW_IDLE_TIMEOUT
    } else {
        KERNEL_UDP_FLOW_IDLE_TIMEOUT
    }
}

// ---- orphan front entries ----

/// Go `pruneOrphanKernelFlowFrontBanks`: deletes the front entries a full
/// pass found without reply on two passes in a row. Returns the states with
/// the candidates for the next pass and the entries deleted.
pub fn prune_orphan_kernel_flow_front_banks(
    refs: &KernelRuntimeMapRefs<'_>,
    snapshot: &KernelFlowOrphanBankSnapshot,
    active_state: KernelFlowPruneState,
    old_state: KernelFlowPruneState,
) -> (KernelFlowPruneState, KernelFlowPruneState, i64, Result<()>) {
    prune_orphan_kernel_flow_front_banks_at(refs, snapshot, active_state, old_state, kernel_monotonic_now_ns())
}

fn prune_orphan_kernel_flow_front_banks_at(
    refs: &KernelRuntimeMapRefs<'_>,
    snapshot: &KernelFlowOrphanBankSnapshot,
    mut active_state: KernelFlowPruneState,
    mut old_state: KernelFlowPruneState,
    (now_ns, have_now): (u64, bool),
) -> (KernelFlowPruneState, KernelFlowPruneState, i64, Result<()>) {
    let mut deleted = 0;

    let (next, count, result) = prune_orphan_kernel_flow_fronts_v4(
        refs.rules_v4,
        refs.flows_v4,
        refs.nat_bank_v4(),
        snapshot.active_v4.as_ref(),
        active_state.orphan_fronts_v4.as_ref(),
        now_ns,
        have_now,
    );
    active_state.orphan_fronts_v4 = next;
    deleted += count;
    if let Err(err) = result {
        return (active_state, old_state, deleted, Err(err.context("prune active IPv4 orphan flow fronts")));
    }

    let (next, count, result) = prune_orphan_kernel_flow_fronts_v4(
        refs.rules_v4,
        refs.flows_old_v4,
        refs.nat_old_bank_v4(),
        snapshot.old_v4.as_ref(),
        old_state.orphan_fronts_v4.as_ref(),
        now_ns,
        have_now,
    );
    old_state.orphan_fronts_v4 = next;
    deleted += count;
    if let Err(err) = result {
        return (active_state, old_state, deleted, Err(err.context("prune old IPv4 orphan flow fronts")));
    }

    let (next, count, result) = prune_orphan_kernel_flow_fronts_v6(
        refs.rules_v6,
        refs.flows_v6,
        refs.nat_bank_v6(),
        snapshot.active_v6.as_ref(),
        active_state.orphan_fronts_v6.as_ref(),
        now_ns,
        have_now,
    );
    active_state.orphan_fronts_v6 = next;
    deleted += count;
    if let Err(err) = result {
        return (active_state, old_state, deleted, Err(err.context("prune active IPv6 orphan flow fronts")));
    }

    let (next, count, result) = prune_orphan_kernel_flow_fronts_v6(
        refs.rules_v6,
        refs.flows_old_v6,
        refs.nat_old_bank_v6(),
        snapshot.old_v6.as_ref(),
        old_state.orphan_fronts_v6.as_ref(),
        now_ns,
        have_now,
    );
    old_state.orphan_fronts_v6 = next;
    deleted += count;
    if let Err(err) = result {
        return (active_state, old_state, deleted, Err(err.context("prune old IPv6 orphan flow fronts")));
    }

    (active_state, old_state, deleted, Ok(()))
}

/// Go `pruneOrphanKernelFlowFrontsV4`.
pub fn prune_orphan_kernel_flow_fronts_v4(
    rules_map: Option<&Map>,
    flows_map: Option<&Map>,
    nat: KernelNATBankMaps<'_>,
    current: Option<&HashSet<StaleKernelFlow>>,
    previous: Option<&HashSet<StaleKernelFlow>>,
    now_ns: u64,
    have_now: bool,
) -> (Option<HashSet<StaleKernelFlow>>, i64, Result<()>) {
    let (Some(flows_map), Some(current)) = (flows_map, current) else { return (None, 0, Ok(())) };
    if current.is_empty() {
        return (None, 0, Ok(()));
    }
    let mut next = HashSet::new();
    let mut deleted = 0;
    for candidate in current {
        if !kernel_orphan_front_should_delete(&candidate.key, &candidate.value, now_ns, have_now) {
            continue;
        }
        next.insert(*candidate);
        if !previous.map(|previous| previous.contains(candidate)).unwrap_or(false) {
            continue;
        }
        let (count, keep, result) = delete_confirmed_orphan_kernel_flow_front_v4(rules_map, flows_map, nat, candidate, now_ns, have_now);
        deleted += count;
        if !keep {
            next.remove(candidate);
        }
        if let Err(err) = result {
            return (Some(next), deleted, Err(err));
        }
    }
    ((!next.is_empty()).then_some(next), deleted, Ok(()))
}

/// Go `pruneOrphanKernelFlowFrontsV6`.
pub fn prune_orphan_kernel_flow_fronts_v6(
    rules_map: Option<&Map>,
    flows_map: Option<&Map>,
    nat: KernelNATBankMaps<'_>,
    current: Option<&HashSet<StaleKernelFlowV6>>,
    previous: Option<&HashSet<StaleKernelFlowV6>>,
    now_ns: u64,
    have_now: bool,
) -> (Option<HashSet<StaleKernelFlowV6>>, i64, Result<()>) {
    let (Some(flows_map), Some(current)) = (flows_map, current) else { return (None, 0, Ok(())) };
    if current.is_empty() {
        return (None, 0, Ok(()));
    }
    let mut next = HashSet::new();
    let mut deleted = 0;
    for candidate in current {
        if !kernel_orphan_front_should_delete_v6(&candidate.key, &candidate.value, now_ns, have_now) {
            continue;
        }
        next.insert(*candidate);
        if !previous.map(|previous| previous.contains(candidate)).unwrap_or(false) {
            continue;
        }
        let (count, keep, result) = delete_confirmed_orphan_kernel_flow_front_v6(rules_map, flows_map, nat, candidate, now_ns, have_now);
        deleted += count;
        if !keep {
            next.remove(candidate);
        }
        if let Err(err) = result {
            return (Some(next), deleted, Err(err));
        }
    }
    ((!next.is_empty()).then_some(next), deleted, Ok(()))
}

/// Go `kernelOrphanFrontShouldDelete`: a full-NAT front entry that is idle
/// or would be pruned as a reply entry.
pub fn kernel_orphan_front_should_delete(key: &TcFlowKeyV4, value: &TcFlowValueV4, now_ns: u64, have_now: bool) -> bool {
    let both = KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY;
    if value.flags & both != both {
        return false;
    }
    let mut value = *value;
    value.flags &= !KERNEL_FLOW_FLAG_FRONT_ENTRY;
    if kernel_orphan_tcp_front_idle_expired(key.proto, value.flags, value.last_seen_ns, now_ns, have_now) {
        return true;
    }
    !kernel_flow_delete_reason(key, &value, now_ns, have_now).is_empty()
}

/// Go `kernelOrphanFrontShouldDeleteV6`.
pub fn kernel_orphan_front_should_delete_v6(key: &TcFlowKeyV6, value: &TcFlowValueV6, now_ns: u64, have_now: bool) -> bool {
    let both = KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY;
    if value.flags & both != both {
        return false;
    }
    let mut value = *value;
    value.flags &= !KERNEL_FLOW_FLAG_FRONT_ENTRY;
    if kernel_orphan_tcp_front_idle_expired(key.proto, value.flags, value.last_seen_ns, now_ns, have_now) {
        return true;
    }
    kernel_flow_should_delete_v6(key, &value, now_ns, have_now)
}

/// Go `kernelOrphanTCPFrontIdleExpired`.
pub fn kernel_orphan_tcp_front_idle_expired(proto: u8, flags: u16, last_seen_ns: u64, now_ns: u64, have_now: bool) -> bool {
    if proto != IPPROTO_TCP || flags & KERNEL_FLOW_FLAG_REPLY_SEEN == 0 {
        return false;
    }
    let closing = KERNEL_FLOW_FLAG_FRONT_CLOSING | KERNEL_FLOW_FLAG_REPLY_CLOSING;
    if flags & closing == closing {
        return false;
    }
    if !have_now || last_seen_ns == 0 || now_ns < last_seen_ns {
        return false;
    }
    now_ns - last_seen_ns > KERNEL_TCP_ORPHAN_FRONT_IDLE_TIMEOUT
}

/// Go `deleteConfirmedOrphanKernelFlowFrontV4`: re-reads a confirmed
/// orphan and deletes it unless its reply entry came back. Returns the
/// entries deleted and whether the candidate stays one.
pub fn delete_confirmed_orphan_kernel_flow_front_v4(
    rules_map: Option<&Map>,
    flows_map: &Map,
    nat: KernelNATBankMaps<'_>,
    candidate: &StaleKernelFlow,
    now_ns: u64,
    have_now: bool,
) -> (i64, bool, Result<()>) {
    let Some(rules_map) = rules_map else { return (0, true, Ok(())) };
    let current = match lookup_kernel_flow_value(Some(flows_map), &candidate.key) {
        Ok(current) => current,
        Err(err) => return (0, true, Err(err.context("revalidate orphan front flow"))),
    };
    let Some(current) = current else { return (0, false, Ok(())) };
    if current != candidate.value || !kernel_orphan_front_should_delete(&candidate.key, &current, now_ns, have_now) {
        return (0, false, Ok(()));
    }

    let rule = match lookup_rule_value_for_front_flow_with_error(Some(rules_map), &candidate.key) {
        Ok(rule) => rule,
        Err(err) => return (0, true, Err(err.context("resolve orphan front flow rule"))),
    };
    let Some(rule) = rule else {
        return match flows_map.delete(&candidate.key) {
            Ok(()) => (1, false, Ok(())),
            Err(err) if err.is_key_not_exist() => (0, false, Ok(())),
            Err(err) => (0, true, Err(wrap(err, "delete orphan front flow without rule"))),
        };
    };
    if rule.rule_id != current.rule_id || rule.revision != current.rule_revision || rule.out_if_index == 0 {
        return (0, true, Ok(()));
    }

    let reply_key = kernel_reply_flow_key_from_front_v4(&rule, &current, candidate.key.proto);
    match lookup_kernel_flow_value(Some(flows_map), &reply_key) {
        Err(err) => return (0, true, Err(err.context("revalidate orphan front reply flow"))),
        Ok(Some(pair)) if pair.session_id == current.session_id => return (0, false, Ok(())),
        Ok(_) => {}
    }

    match flows_map.delete(&candidate.key) {
        Ok(()) => {}
        Err(err) if err.is_key_not_exist() => return (0, false, Ok(())),
        Err(err) => return (0, true, Err(wrap(err, "delete orphan front flow"))),
    }
    release_stale_kernel_flow_nat_v4(nat, &reply_key, &current);
    (1, false, Ok(()))
}

/// Go `deleteConfirmedOrphanKernelFlowFrontV6`.
pub fn delete_confirmed_orphan_kernel_flow_front_v6(
    rules_map: Option<&Map>,
    flows_map: &Map,
    nat: KernelNATBankMaps<'_>,
    candidate: &StaleKernelFlowV6,
    now_ns: u64,
    have_now: bool,
) -> (i64, bool, Result<()>) {
    let Some(rules_map) = rules_map else { return (0, true, Ok(())) };
    let current = match lookup_kernel_flow_value_v6(flows_map, &candidate.key) {
        Ok(Some(current)) => current,
        Ok(None) => return (0, false, Ok(())),
        Err(err) => return (0, true, Err(err.context("revalidate IPv6 orphan front flow"))),
    };
    if current != candidate.value || !kernel_orphan_front_should_delete_v6(&candidate.key, &current, now_ns, have_now) {
        return (0, false, Ok(()));
    }

    let rule = match lookup_rule_value_for_front_flow_v6_with_error(Some(rules_map), &candidate.key) {
        Ok(rule) => rule,
        Err(err) => return (0, true, Err(err.context("resolve IPv6 orphan front flow rule"))),
    };
    let Some(rule) = rule else {
        return match flows_map.delete(&candidate.key) {
            Ok(()) => (1, false, Ok(())),
            Err(err) if err.is_key_not_exist() => (0, false, Ok(())),
            Err(err) => (0, true, Err(wrap(err, "delete IPv6 orphan front flow without rule"))),
        };
    };
    if rule.rule_id != current.rule_id || rule.revision != current.rule_revision || rule.out_if_index == 0 {
        return (0, true, Ok(()));
    }

    let reply_key = kernel_reply_flow_key_from_front_v6(&rule, &current, candidate.key.proto);
    match lookup_kernel_flow_value_v6(flows_map, &reply_key) {
        Ok(Some(pair)) if pair.session_id == current.session_id => return (0, false, Ok(())),
        Ok(_) => {}
        Err(err) => return (0, true, Err(err.context("revalidate IPv6 orphan front reply flow"))),
    }

    match flows_map.delete(&candidate.key) {
        Ok(()) => {}
        Err(err) if err.is_key_not_exist() => return (0, false, Ok(())),
        Err(err) => return (0, true, Err(wrap(err, "delete IPv6 orphan front flow"))),
    }
    release_stale_kernel_flow_nat_v6(nat, &reply_key, &current);
    (1, false, Ok(()))
}

// ---- stats corrections ----

/// Go `kernelLiveStatsCorrection`: the gauge deltas that bring the
/// observed stats to the live counts.
pub fn kernel_live_stats_correction(
    observed: &BTreeMap<u32, KernelStatsValueV4>,
    live: &BTreeMap<u32, KernelStatsValueV4>,
) -> BTreeMap<u32, KernelRuleStats> {
    let ids: BTreeSet<u32> = observed.keys().chain(live.keys()).copied().collect();
    let mut out = BTreeMap::new();
    for rule_id in ids {
        let observed_item = observed.get(&rule_id).copied().unwrap_or_default();
        let live_item = live.get(&rule_id).copied().unwrap_or_default();
        let delta = KernelRuleStats {
            tcp_active_conns: (live_item.tcp_active_conns as i64).wrapping_sub(observed_item.tcp_active_conns as i64),
            udp_nat_entries: (live_item.udp_nat_entries as i64).wrapping_sub(observed_item.udp_nat_entries as i64),
            icmp_nat_entries: (live_item.icmp_nat_entries as i64).wrapping_sub(observed_item.icmp_nat_entries as i64),
            ..Default::default()
        };
        if delta.tcp_active_conns == 0 && delta.udp_nat_entries == 0 && delta.icmp_nat_entries == 0 {
            continue;
        }
        out.insert(rule_id, delta);
    }
    out
}

/// Go `reconcileKernelStatsCorrectionFromRuntimeMaps`.
pub fn reconcile_kernel_stats_correction_from_runtime_maps(
    stats_map: Option<&Map>,
    refs: &KernelRuntimeMapRefs<'_>,
) -> Result<BTreeMap<u32, KernelRuleStats>> {
    let live = snapshot_kernel_live_state_from_runtime_map_refs(refs, false)?;
    reconcile_kernel_stats_correction_from_snapshot(stats_map, &live.by_rule_id)
}

/// Go `reconcileKernelStatsCorrectionFromSnapshot`.
pub fn reconcile_kernel_stats_correction_from_snapshot(
    stats_map: Option<&Map>,
    live: &BTreeMap<u32, KernelStatsValueV4>,
) -> Result<BTreeMap<u32, KernelRuleStats>> {
    let observed = snapshot_kernel_stats_values(stats_map)?;
    Ok(kernel_live_stats_correction(&observed, live))
}

/// Go `reconcileKernelStatsCorrectionFromCandidates`: the corrections of
/// the rules with live flows or a current gauge correction, reading only
/// their stats.
pub fn reconcile_kernel_stats_correction_from_candidates(
    stats_map: Option<&Map>,
    live: &BTreeMap<u32, KernelStatsValueV4>,
    current: &BTreeMap<u32, KernelRuleStats>,
) -> Result<BTreeMap<u32, KernelRuleStats>> {
    let mut candidates: BTreeSet<u32> = live.keys().copied().collect();
    for (&rule_id, correction) in current {
        if correction.tcp_active_conns == 0 && correction.udp_nat_entries == 0 && correction.icmp_nat_entries == 0 {
            continue;
        }
        candidates.insert(rule_id);
    }
    if candidates.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut observed = BTreeMap::new();
    for rule_id in candidates {
        if let Some(value) = lookup_kernel_stats_value(stats_map, rule_id)? {
            observed.insert(rule_id, value);
        }
    }
    Ok(kernel_live_stats_correction(&observed, live))
}

/// Go `syncKernelLiveStatsCorrections`: replaces the gauge parts of the
/// corrections with `exact`, keeping the counter parts.
pub fn sync_kernel_live_stats_corrections(dst: &mut BTreeMap<u32, KernelRuleStats>, exact: &BTreeMap<u32, KernelRuleStats>) {
    let mut ids: BTreeSet<u32> = dst
        .iter()
        .filter(|(_, current)| !(current.tcp_active_conns == 0 && current.udp_nat_entries == 0 && current.icmp_nat_entries == 0))
        .map(|(&rule_id, _)| rule_id)
        .collect();
    ids.extend(exact.keys().copied());
    for rule_id in ids {
        let mut current = dst.get(&rule_id).copied().unwrap_or_default();
        let next = exact.get(&rule_id).copied().unwrap_or_default();
        current.tcp_active_conns = next.tcp_active_conns;
        current.udp_nat_entries = next.udp_nat_entries;
        current.icmp_nat_entries = next.icmp_nat_entries;
        if current == KernelRuleStats::default() {
            dst.remove(&rule_id);
            continue;
        }
        dst.insert(rule_id, current);
    }
}

/// Go `kernelStatsCorrectionsEqual`: Go map semantics, where a missing
/// entry reads as zero.
pub fn kernel_stats_corrections_equal(a: &BTreeMap<u32, KernelRuleStats>, b: &BTreeMap<u32, KernelRuleStats>) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().all(|(rule_id, value)| b.get(rule_id).copied().unwrap_or_default() == *value)
}

// ---- NAT maintenance ----

/// An owner of a NAT map entry: its key and the session holding it (Go's
/// `kernelNATReservationOwnerV4/V6`).
pub trait KernelNATOwner: Copy + Ord {
    type Key: Pod + Ord;
    fn new(key: Self::Key, session_id: u64) -> Self;
    fn key(&self) -> Self::Key;
    fn session_id(&self) -> u64;
}

impl KernelNATOwner for KernelNATReservationOwnerV4 {
    type Key = TcNATPortKeyV4;
    fn new(key: TcNATPortKeyV4, session_id: u64) -> Self {
        KernelNATReservationOwnerV4 { key, session_id }
    }
    fn key(&self) -> TcNATPortKeyV4 {
        self.key
    }
    fn session_id(&self) -> u64 {
        self.session_id
    }
}

impl KernelNATOwner for KernelNATReservationOwnerV6 {
    type Key = TcNATPortKeyV6;
    fn new(key: TcNATPortKeyV6, session_id: u64) -> Self {
        KernelNATReservationOwnerV6 { key, session_id }
    }
    fn key(&self) -> TcNATPortKeyV6 {
        self.key
    }
    fn session_id(&self) -> u64 {
        self.session_id
    }
}

fn contains<T: Ord>(set: Option<&BTreeSet<T>>, item: &T) -> bool {
    set.map(|set| set.contains(item)).unwrap_or(false)
}

/// Go `pruneOrphanKernelNATReservations(V6)`: deletes the exclusive ports
/// no flow uses, each on the second pass that finds it orphaned and still
/// held by the same session. `family` is "" or "IPv6 " for the messages.
/// Returns the ports left, the deleted ones and the next pass's
/// candidates.
fn prune_orphan_kernel_nat_reservations_in<O: KernelNATOwner>(
    nat_ports_map: Option<&Map>,
    used: Option<&BTreeSet<O>>,
    previous: Option<&BTreeSet<O>>,
    family: &str,
) -> Result<(i64, i64, Option<BTreeSet<O>>)> {
    let Some(nat_ports_map) = nat_ports_map else { return Ok((0, 0, None)) };
    let mut candidates = Vec::new();
    let mut remaining = 0;
    let mut iter = nat_ports_map.iterate();
    while let Some((key, value)) = iter.next::<O::Key, TcNATPortValue>() {
        // Shared and draining ports belong to no flow; the reclaim of
        // shared ports handles them.
        if value.mode != KERNEL_NAT_PORT_EXCLUSIVE {
            continue;
        }
        let owner = O::new(key, value.session_id);
        if contains(used, &owner) {
            remaining += 1;
            continue;
        }
        candidates.push(owner);
    }
    if let Some(err) = iter.into_err() {
        return Err(wrap(err, format!("iterate kernel {family}nat map")));
    }

    let mut next = BTreeSet::new();
    let mut deleted = 0;
    for owner in candidates {
        if !contains(previous, &owner) {
            next.insert(owner);
            remaining += 1;
            continue;
        }
        let current: TcNATPortValue = match nat_ports_map.lookup(&owner.key()) {
            Ok(current) => current,
            Err(err) if err.is_key_not_exist() => continue,
            Err(err) => return Err(wrap(err, format!("revalidate orphan {family}nat reservation"))),
        };
        if current.mode != KERNEL_NAT_PORT_EXCLUSIVE {
            continue;
        }
        if current.session_id != owner.session_id() {
            next.insert(O::new(owner.key(), current.session_id));
            remaining += 1;
            continue;
        }
        match nat_ports_map.delete(&owner.key()) {
            Err(err) if !err.is_key_not_exist() => return Err(wrap(err, format!("delete orphan {family}nat reservation"))),
            _ => {}
        }
        deleted += 1;
    }
    Ok((remaining, deleted, (!next.is_empty()).then_some(next)))
}

/// Go `pruneOrphanKernelNATReservations`.
pub fn prune_orphan_kernel_nat_reservations(
    nat_ports_map: Option<&Map>,
    used: Option<&BTreeSet<KernelNATReservationOwnerV4>>,
    previous: Option<&BTreeSet<KernelNATReservationOwnerV4>>,
) -> Result<(i64, i64, Option<BTreeSet<KernelNATReservationOwnerV4>>)> {
    prune_orphan_kernel_nat_reservations_in(nat_ports_map, used, previous, "")
}

/// Go `pruneOrphanKernelNATReservationsV6`.
pub fn prune_orphan_kernel_nat_reservations_v6(
    nat_ports_map: Option<&Map>,
    used: Option<&BTreeSet<KernelNATReservationOwnerV6>>,
    previous: Option<&BTreeSet<KernelNATReservationOwnerV6>>,
) -> Result<(i64, i64, Option<BTreeSet<KernelNATReservationOwnerV6>>)> {
    prune_orphan_kernel_nat_reservations_in(nat_ports_map, used, previous, "IPv6 ")
}

/// Go `pruneOrphanKernelNATBanks`: prunes what no flow uses from every NAT
/// map: the exclusive ports and the peer entries of mappings, each deleted
/// on the second pass that finds it orphaned, and the shared ports without
/// any peer entry, which it reclaims. On an error the caller keeps its
/// state (Go returns the input state).
///
/// Orphans mean the datapath lost track of an entry and are worth a log
/// line. Reclaimed shared ports are not: the datapath leaves every shared
/// port to be reclaimed here once its last mapping ends, so on a router
/// with port forwards that is a steady stream that says nothing went wrong.
pub fn prune_orphan_kernel_nat_banks(
    refs: &KernelRuntimeMapRefs<'_>,
    used: &KernelNATBankUsage,
    state: KernelNATPruneState,
) -> Result<KernelNATBankPruneResult> {
    let mut next_state = state.clone_state();
    let mut nat_entries = 0;
    let mut deleted = 0;
    let mut reclaimed = 0;

    for (m, used, slot) in [
        (refs.nat_v4, used.active_v4.as_ref(), &mut next_state.active_v4),
        (refs.nat_old_v4, used.old_v4.as_ref(), &mut next_state.old_v4),
    ] {
        let previous = slot.take();
        let (remaining, item_deleted, next) = prune_orphan_kernel_nat_reservations(m, used, previous.as_ref())?;
        *slot = next;
        nat_entries += remaining;
        deleted += item_deleted;
    }
    for (m, used, slot) in [
        (refs.nat_v6, used.active_v6.as_ref(), &mut next_state.active_v6),
        (refs.nat_old_v6, used.old_v6.as_ref(), &mut next_state.old_v6),
    ] {
        let previous = slot.take();
        let (remaining, item_deleted, next) = prune_orphan_kernel_nat_reservations_v6(m, used, previous.as_ref())?;
        *slot = next;
        nat_entries += remaining;
        deleted += item_deleted;
    }

    for (ports, peers, used, previous, draining) in [
        (refs.nat_v4, refs.nat_peers_v4, used.peers_active_v4.as_ref(), &mut next_state.peers_active_v4, &mut next_state.draining_active_v4),
        (refs.nat_old_v4, refs.nat_peers_old_v4, used.peers_old_v4.as_ref(), &mut next_state.peers_old_v4, &mut next_state.draining_old_v4),
    ] {
        let (remaining, item_deleted, item_reclaimed) = prune_kernel_nat_peer_bank(ports, peers, used, previous, draining)?;
        nat_entries += remaining;
        deleted += item_deleted;
        reclaimed += item_reclaimed;
    }
    for (ports, peers, used, previous, draining) in [
        (refs.nat_v6, refs.nat_peers_v6, used.peers_active_v6.as_ref(), &mut next_state.peers_active_v6, &mut next_state.draining_active_v6),
        (refs.nat_old_v6, refs.nat_peers_old_v6, used.peers_old_v6.as_ref(), &mut next_state.peers_old_v6, &mut next_state.draining_old_v6),
    ] {
        let (remaining, item_deleted, item_reclaimed) = prune_kernel_nat_peer_bank(ports, peers, used, previous, draining)?;
        nat_entries += remaining;
        deleted += item_deleted;
        reclaimed += item_reclaimed;
    }

    Ok(KernelNATBankPruneResult { nat_entries, deleted, reclaimed, next_state })
}

/// Go `pruneKernelNATPeerBank`: prunes one bank's orphan peer entries,
/// then reclaims its shared ports that no peer entry uses any more.
/// `previous` and `draining` hold the state of the last pass and receive
/// this pass's. Returns the peer entries left, the orphans deleted and the
/// ports reclaimed.
pub fn prune_kernel_nat_peer_bank<K>(
    ports: Option<&Map>,
    peers: Option<&Map>,
    used: Option<&BTreeSet<KernelNATPeerOwner<K>>>,
    previous: &mut Option<BTreeSet<KernelNATPeerOwner<K>>>,
    draining: &mut Option<BTreeSet<K::Class>>,
) -> Result<(i64, i64, i64)>
where
    K: KernelNATPeerKey + Pod,
    K::Class: Pod,
{
    let Some(peers) = peers else { return Ok((0, 0, 0)) };
    let (remaining, deleted, next, in_use) = prune_orphan_kernel_nat_peers(peers, used, previous.as_ref())?;
    *previous = next;
    let (reclaimed, next_draining) = reclaim_kernel_shared_nat_ports(ports, &in_use, draining.as_ref())?;
    *draining = next_draining;
    Ok((remaining, deleted, reclaimed))
}

/// Go `pruneOrphanKernelNATPeers`: deletes the peer entries no flow uses,
/// each on the second pass that finds it orphaned and still held by the
/// same session. Returns the entries left, the deleted ones, the next
/// pass's candidates and the shared ports the entries left use.
pub fn prune_orphan_kernel_nat_peers<K>(
    peers: &Map,
    used: Option<&BTreeSet<KernelNATPeerOwner<K>>>,
    previous: Option<&BTreeSet<KernelNATPeerOwner<K>>>,
) -> Result<(i64, i64, Option<BTreeSet<KernelNATPeerOwner<K>>>, BTreeSet<K::Class>)>
where
    K: KernelNATPeerKey + Pod,
{
    let mut in_use = BTreeSet::new();
    let mut candidates = Vec::new();
    let mut remaining = 0;
    let mut iter = peers.iterate();
    while let Some((key, value)) = iter.next::<K, TcNATPeerValue>() {
        let owner = KernelNATPeerOwner { key, session_id: value.session_id };
        if contains(used, &owner) {
            remaining += 1;
            in_use.insert(key.class());
            continue;
        }
        candidates.push(owner);
    }
    if let Some(err) = iter.into_err() {
        return Err(wrap(err, "iterate kernel nat peer map"));
    }

    let mut next = BTreeSet::new();
    let mut deleted = 0;
    for owner in candidates {
        if !contains(previous, &owner) {
            next.insert(owner);
            remaining += 1;
            in_use.insert(owner.key.class());
            continue;
        }
        let current: TcNATPeerValue = match peers.lookup(&owner.key) {
            Ok(current) => current,
            Err(err) if err.is_key_not_exist() => continue,
            Err(err) => return Err(wrap(err, "revalidate orphan nat peer")),
        };
        if current.session_id != owner.session_id {
            next.insert(KernelNATPeerOwner { key: owner.key, session_id: current.session_id });
            remaining += 1;
            in_use.insert(owner.key.class());
            continue;
        }
        match peers.delete(&owner.key) {
            Err(err) if !err.is_key_not_exist() => return Err(wrap(err, "delete orphan nat peer")),
            _ => {}
        }
        deleted += 1;
    }
    Ok((remaining, deleted, (!next.is_empty()).then_some(next), in_use))
}

/// Go `reclaimKernelSharedNATPorts`: frees the shared ports no peer entry
/// uses, in two passes so that the datapath never loses a port it is
/// taking. A shared port without peer entries is marked draining, which new
/// mappings skip; a mapping that read the port as shared just before
/// re-reads it after inserting its peer entry and gives the port back if it
/// is draining. A draining port this process marked on an earlier pass is
/// deleted if it is still unused, or marked shared again if a mapping
/// arrived in between. `in_use` names the shared ports with peer entries;
/// `previous` holds the ports marked on the earlier pass. Returns the ports
/// deleted and the ports marked on this pass.
pub fn reclaim_kernel_shared_nat_ports<C: Pod + Ord>(
    ports: Option<&Map>,
    in_use: &BTreeSet<C>,
    previous: Option<&BTreeSet<C>>,
) -> Result<(i64, Option<BTreeSet<C>>)> {
    let Some(ports) = ports else { return Ok((0, None)) };
    let mut changes: Vec<(C, TcNATPortValue)> = Vec::new();
    let mut iter = ports.iterate();
    while let Some((key, value)) = iter.next::<C, TcNATPortValue>() {
        if value.mode == KERNEL_NAT_PORT_SHARED || value.mode == KERNEL_NAT_PORT_DRAINING {
            changes.push((key, value));
        }
    }
    if let Some(err) = iter.into_err() {
        return Err(wrap(err, "iterate kernel nat map for shared ports"));
    }

    let mut next = BTreeSet::new();
    let mut deleted = 0;
    for (key, mut value) in changes {
        let used = in_use.contains(&key);
        if value.mode == KERNEL_NAT_PORT_SHARED && used {
            continue;
        }
        if value.mode == KERNEL_NAT_PORT_SHARED {
            value.mode = KERNEL_NAT_PORT_DRAINING;
            match ports.update(&key, &value, UpdateFlags::EXIST) {
                Err(err) if !err.is_key_not_exist() => return Err(wrap(err, "mark shared nat port draining")),
                _ => {}
            }
            next.insert(key);
            continue;
        }
        if used {
            value.mode = KERNEL_NAT_PORT_SHARED;
            match ports.update(&key, &value, UpdateFlags::EXIST) {
                Err(err) if !err.is_key_not_exist() => return Err(wrap(err, "mark draining nat port shared")),
                _ => {}
            }
            continue;
        }
        // A port marked by another process, or before a restart, waits a
        // pass as one marked now would.
        if !contains(previous, &key) {
            next.insert(key);
            continue;
        }
        match ports.delete(&key) {
            Err(err) if !err.is_key_not_exist() => return Err(wrap(err, "delete drained nat port")),
            _ => {}
        }
        deleted += 1;
    }
    Ok((deleted, (!next.is_empty()).then_some(next)))
}

// ---- small helpers ----

/// Go `kernelRuleStatsFromValue`.
pub fn kernel_rule_stats_from_value(value: &KernelStatsValueV4) -> KernelRuleStats {
    KernelRuleStats {
        tcp_active_conns: value.tcp_active_conns as i64,
        udp_nat_entries: value.udp_nat_entries as i64,
        icmp_nat_entries: value.icmp_nat_entries as i64,
        total_conns: value.total_conns as i64,
        bytes_in: value.bytes_in as i64,
        bytes_out: value.bytes_out as i64,
    }
}

/// Go `kernelPossibleCPUCount`: `ebpf.PossibleCPU`, read once (at least 1).
pub fn kernel_possible_cpu_count() -> Result<i64> {
    static CPUS: OnceLock<std::result::Result<i64, String>> = OnceLock::new();
    match CPUS.get_or_init(|| veer_ebpf::features::possible_cpu().map(|n| (n as i64).max(1)).map_err(|err| err.to_string())) {
        Ok(n) => Ok(*n),
        Err(err) => Err(anyhow!("{err}")),
    }
}

/// Go `kernelMapHasPerCPUValue`.
pub fn kernel_map_has_per_cpu_value(map_type: MapType) -> bool {
    matches!(map_type, MapType::PER_CPU_HASH | MapType::PER_CPU_ARRAY | MapType::LRU_CPU_HASH | MapType::PER_CPU_CGROUP_STORAGE)
}

/// Go `aggregateKernelPerCPUStats`: the sum over the CPUs.
pub fn aggregate_kernel_per_cpu_stats(values: &[KernelStatsValueV4]) -> KernelStatsValueV4 {
    let mut out = KernelStatsValueV4::default();
    for value in values {
        out.total_conns = out.total_conns.wrapping_add(value.total_conns);
        out.tcp_active_conns = out.tcp_active_conns.wrapping_add(value.tcp_active_conns);
        out.udp_nat_entries = out.udp_nat_entries.wrapping_add(value.udp_nat_entries);
        out.icmp_nat_entries = out.icmp_nat_entries.wrapping_add(value.icmp_nat_entries);
        out.bytes_in = out.bytes_in.wrapping_add(value.bytes_in);
        out.bytes_out = out.bytes_out.wrapping_add(value.bytes_out);
    }
    out
}

/// Go `clearKernelStatsValues`.
pub fn clear_kernel_stats_values(values: &mut [KernelStatsValueV4]) {
    values.iter_mut().for_each(|value| *value = KernelStatsValueV4::default());
}

/// Go `kernelFlowMaintenanceBudgetForCapacity`: an eighth of the capacity
/// per pass, within [4096, 65536].
pub fn kernel_flow_maintenance_budget_for_capacity(capacity: i64) -> i64 {
    if capacity <= 0 {
        return KERNEL_FLOW_MAINTENANCE_BUDGET_MIN;
    }
    let budget = (capacity + KERNEL_FLOW_MAINTENANCE_TARGET_PASSES - 1) / KERNEL_FLOW_MAINTENANCE_TARGET_PASSES;
    budget.clamp(KERNEL_FLOW_MAINTENANCE_BUDGET_MIN, KERNEL_FLOW_MAINTENANCE_BUDGET_MAX)
}

impl KernelFlowPruneState {
    /// Go `reset` (the batch support it learned stays).
    pub fn reset(&mut self) {
        self.batch_cursor = MapBatchCursor::default();
        self.batch_cursor_v6 = MapBatchCursor::default();
        self.batch_cursor_open = false;
        self.batch_cursor_open_v6 = false;
        self.full_cursor = TcFlowKeyV4::default();
        self.full_cursor_v6 = TcFlowKeyV6::default();
        self.full_cursor_valid = false;
        self.full_cursor_valid_v6 = false;
        self.keys = Vec::new();
        self.keys_v6 = Vec::new();
        self.values = Vec::new();
        self.xdp_values = Vec::new();
        self.values_v6 = Vec::new();
        self.orphan_fronts_v4 = None;
        self.orphan_fronts_v6 = None;
    }
}

fn sized<T: Default + Clone>(buffer: &mut Vec<T>, size: usize) {
    buffer.resize(size, T::default());
}

// ---- the budgeted prune ----

/// Go `pruneStaleKernelFlowsMap`: prunes up to `budget` entries of a TC
/// IPv4 flow map, in batches where the kernel has them. Returns the stats
/// corrections and metrics, which stand next to an error.
pub fn prune_stale_kernel_flows_map(
    rules_map: Option<&Map>,
    flows_map: &Map,
    nat: KernelNATBankMaps<'_>,
    state: &mut KernelFlowPruneState,
    budget: i64,
    tcp_idle_timeout_ns: u64,
) -> (BTreeMap<u32, KernelRuleStats>, KernelFlowPruneMetrics, Result<()>) {
    prune_stale_flows_v4(rules_map, flows_map, nat, Some(state), budget, tcp_idle_timeout_ns, false)
}

/// Go `pruneStaleXDPFlowsMap`: the same for an XDP IPv4 flow map.
pub fn prune_stale_xdp_flows_map(
    rules_map: Option<&Map>,
    flows_map: &Map,
    nat: KernelNATBankMaps<'_>,
    state: &mut KernelFlowPruneState,
    budget: i64,
    tcp_idle_timeout_ns: u64,
) -> (BTreeMap<u32, KernelRuleStats>, KernelFlowPruneMetrics, Result<()>) {
    prune_stale_flows_v4(rules_map, flows_map, nat, Some(state), budget, tcp_idle_timeout_ns, true)
}

/// Go `pruneStaleKernelFlowsMap(..., nil, ...)`: a full scan without state.
pub fn prune_stale_kernel_flows_map_full(
    rules_map: Option<&Map>,
    flows_map: &Map,
    nat: KernelNATBankMaps<'_>,
    budget: i64,
    tcp_idle_timeout_ns: u64,
    xdp: bool,
) -> (BTreeMap<u32, KernelRuleStats>, KernelFlowPruneMetrics, Result<()>) {
    prune_stale_flows_v4(rules_map, flows_map, nat, None, budget, tcp_idle_timeout_ns, xdp)
}

fn prune_stale_flows_v4(
    rules_map: Option<&Map>,
    flows_map: &Map,
    nat: KernelNATBankMaps<'_>,
    state: Option<&mut KernelFlowPruneState>,
    budget: i64,
    tcp_idle_timeout_ns: u64,
    xdp: bool,
) -> (BTreeMap<u32, KernelRuleStats>, KernelFlowPruneMetrics, Result<()>) {
    let (now_ns, have_now) = kernel_monotonic_now_ns();
    let budget = if budget <= 0 { KERNEL_FLOW_MAINTENANCE_BUDGET_MIN } else { budget };
    let metrics = KernelFlowPruneMetrics { budget, ..Default::default() };
    let ctx = PruneContext { rules_map, flows_map, nat, now_ns, have_now, tcp_idle_timeout_ns, xdp };
    let Some(state) = state else { return ctx.prune_full_v4(metrics) };
    if !state.batch_support_known || state.batch_supported {
        let (corrections, prune_metrics, result) = ctx.prune_batch_v4(state, metrics);
        match result {
            Ok(()) => {
                state.batch_support_known = true;
                state.batch_supported = true;
                return (corrections, prune_metrics, Ok(()));
            }
            Err(err) => {
                state.reset();
                state.batch_support_known = true;
                state.batch_supported = false;
                let engine = if xdp { "xdp" } else { "kernel" };
                log::printf!("{engine} dataplane maintenance: batch flow scan unavailable, falling back to full scan: {err:#}");
            }
        }
    }
    ctx.prune_incremental_v4(state, metrics)
}

/// The maps and clock of one prune call.
struct PruneContext<'m> {
    rules_map: Option<&'m Map>,
    flows_map: &'m Map,
    nat: KernelNATBankMaps<'m>,
    now_ns: u64,
    have_now: bool,
    tcp_idle_timeout_ns: u64,
    /// IPv4 entries in the XDP layout.
    xdp: bool,
}

type PruneResult = (BTreeMap<u32, KernelRuleStats>, KernelFlowPruneMetrics, Result<()>);

impl PruneContext<'_> {
    fn label(&self) -> &'static str {
        if self.xdp {
            "xdp"
        } else {
            "kernel"
        }
    }

    fn visit_v4(&self, key: TcFlowKeyV4, value: TcFlowValueV4, metrics: &mut KernelFlowPruneMetrics, corrections: &mut BTreeMap<u32, KernelRuleStats>) {
        if value.rule_id == 0 {
            return;
        }
        metrics.scanned += 1;
        if !kernel_flow_delete_reason_with_tcp_idle_timeout(&key, &value, self.now_ns, self.have_now, self.tcp_idle_timeout_ns).is_empty() {
            metrics.deleted += delete_stale_kernel_flow(self.rules_map, self.flows_map, self.nat, &StaleKernelFlow { key, value }, corrections);
        }
    }

    /// Go `pruneStaleKernelFlowsBatch` / `pruneStaleXDPFlowsBatch`.
    fn prune_batch_v4(&self, state: &mut KernelFlowPruneState, mut metrics: KernelFlowPruneMetrics) -> PruneResult {
        let mut corrections = BTreeMap::new();
        if state.batch_cursor_open {
            return (BTreeMap::new(), metrics, Err(anyhow!(CURSOR_REUSED_ACROSS_MAPS)));
        }
        let mut remaining = metrics.budget;
        while remaining > 0 {
            let size = remaining.min(KERNEL_FLOW_MAINTENANCE_BATCH_SIZE) as usize;
            sized(&mut state.keys, size);
            let (n, result) = if self.xdp {
                sized(&mut state.xdp_values, size);
                self.flows_map.batch_lookup(&mut state.batch_cursor, &mut state.keys, &mut state.xdp_values)
            } else {
                sized(&mut state.values, size);
                self.flows_map.batch_lookup(&mut state.batch_cursor, &mut state.keys, &mut state.values)
            };
            let at_end = match result {
                Ok(()) => false,
                Err(err) if err.is_key_not_exist() => true,
                Err(err) => {
                    state.batch_cursor_open = true;
                    return (BTreeMap::new(), metrics, Err(err.into()));
                }
            };
            if n == 0 {
                state.batch_cursor = MapBatchCursor::default();
                state.batch_cursor_open = false;
                return (corrections, metrics, Ok(()));
            }
            for i in 0..n {
                let value = if self.xdp { kernel_flow_value_from_xdp(&state.xdp_values[i]) } else { state.values[i] };
                self.visit_v4(state.keys[i], value, &mut metrics, &mut corrections);
            }
            remaining -= n as i64;
            if at_end {
                state.batch_cursor = MapBatchCursor::default();
                state.batch_cursor_open = false;
                return (corrections, metrics, Ok(()));
            }
        }
        state.batch_cursor_open = true;
        (corrections, metrics, Ok(()))
    }

    /// Go `pruneStaleKernelFlowsFullInCollection` /
    /// `pruneStaleXDPFlowsFullInCollection`.
    fn prune_full_v4(&self, mut metrics: KernelFlowPruneMetrics) -> PruneResult {
        let mut stale_flows = Vec::new();
        let mut iter = self.flows_map.iterate();
        let mut collect = |key: TcFlowKeyV4, value: TcFlowValueV4| {
            if value.rule_id == 0 {
                return;
            }
            metrics.scanned += 1;
            if !kernel_flow_delete_reason_with_tcp_idle_timeout(&key, &value, self.now_ns, self.have_now, self.tcp_idle_timeout_ns).is_empty() {
                stale_flows.push(StaleKernelFlow { key, value });
            }
        };
        if self.xdp {
            while let Some((key, raw)) = iter.next::<TcFlowKeyV4, XdpFlowValueV4>() {
                collect(key, kernel_flow_value_from_xdp(&raw));
            }
        } else {
            while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
                collect(key, value);
            }
        }
        if let Some(err) = iter.into_err() {
            return (BTreeMap::new(), metrics, Err(wrap(err, format!("iterate {} flows map", self.label()))));
        }
        let mut corrections = BTreeMap::new();
        for stale in &stale_flows {
            metrics.deleted += delete_stale_kernel_flow(self.rules_map, self.flows_map, self.nat, stale, &mut corrections);
        }
        (corrections, metrics, Ok(()))
    }

    fn lookup_v4(&self, key: &TcFlowKeyV4) -> veer_ebpf::Result<TcFlowValueV4> {
        if self.xdp {
            self.flows_map.lookup::<TcFlowKeyV4, XdpFlowValueV4>(key).map(|raw| kernel_flow_value_from_xdp(&raw))
        } else {
            self.flows_map.lookup::<TcFlowKeyV4, TcFlowValueV4>(key)
        }
    }

    /// Go `pruneStaleKernelFlowsIncrementalInCollection` /
    /// `pruneStaleXDPFlowsIncrementalInCollection`: walks `budget` keys with
    /// NextKey from where the last pass stopped.
    fn prune_incremental_v4(&self, state: &mut KernelFlowPruneState, mut metrics: KernelFlowPruneMetrics) -> PruneResult {
        if metrics.budget <= 0 {
            metrics.budget = KERNEL_FLOW_MAINTENANCE_BUDGET_MIN;
        }
        let iterate_label = format!("iterate {} flows map", self.label());
        let mut corrections = BTreeMap::new();
        let mut current = if state.full_cursor_valid {
            state.full_cursor
        } else {
            match self.flows_map.next_key::<TcFlowKeyV4>(None) {
                Ok(Some(first)) => first,
                Ok(None) => {
                    state.full_cursor_valid = false;
                    state.full_cursor = TcFlowKeyV4::default();
                    return (corrections, metrics, Ok(()));
                }
                Err(err) => return (BTreeMap::new(), metrics, Err(wrap(err, iterate_label))),
            }
        };
        let mut scanned = 0;
        while scanned < metrics.budget {
            let next = match self.flows_map.next_key::<TcFlowKeyV4>(Some(&current)) {
                Ok(next) => next,
                Err(err) => return (BTreeMap::new(), metrics, Err(wrap(err, iterate_label))),
            };
            match self.lookup_v4(&current) {
                Ok(value) => {
                    self.visit_v4(current, value, &mut metrics, &mut corrections);
                    scanned += 1;
                }
                Err(err) if err.is_key_not_exist() => {
                    let Some(next) = next else {
                        state.full_cursor_valid = false;
                        state.full_cursor = TcFlowKeyV4::default();
                        return (corrections, metrics, Ok(()));
                    };
                    current = next;
                    state.full_cursor = current;
                    state.full_cursor_valid = true;
                    continue;
                }
                Err(err) => {
                    return (BTreeMap::new(), metrics, Err(wrap(err, format!("lookup {} flow during fallback scan", self.label()))));
                }
            }
            let Some(next) = next else {
                state.full_cursor_valid = false;
                state.full_cursor = TcFlowKeyV4::default();
                return (corrections, metrics, Ok(()));
            };
            current = next;
            state.full_cursor = current;
            state.full_cursor_valid = true;
        }
        (corrections, metrics, Ok(()))
    }

    fn visit_v6(&self, key: TcFlowKeyV6, value: TcFlowValueV6, metrics: &mut KernelFlowPruneMetrics, corrections: &mut BTreeMap<u32, KernelRuleStats>) {
        if value.rule_id == 0 {
            return;
        }
        metrics.scanned += 1;
        if kernel_flow_should_delete_v6_with_tcp_idle_timeout(&key, &value, self.now_ns, self.have_now, self.tcp_idle_timeout_ns) {
            metrics.deleted += delete_stale_kernel_flow_v6(self.rules_map, self.flows_map, self.nat, &StaleKernelFlowV6 { key, value }, corrections);
        }
    }

    /// Go `pruneStaleKernelFlowsBatchV6`.
    fn prune_batch_v6(&self, state: &mut KernelFlowPruneState, mut metrics: KernelFlowPruneMetrics) -> PruneResult {
        let mut corrections = BTreeMap::new();
        if state.batch_cursor_open_v6 {
            return (BTreeMap::new(), metrics, Err(anyhow!(CURSOR_REUSED_ACROSS_MAPS)));
        }
        let mut remaining = metrics.budget;
        let xdp_layout = self.flows_map.value_size() as usize == XDP_FLOW_VALUE_V6_SIZE;
        while remaining > 0 {
            let size = remaining.min(KERNEL_FLOW_MAINTENANCE_BATCH_SIZE) as usize;
            sized(&mut state.keys_v6, size);
            sized(&mut state.values_v6, size);
            let (n, result) = if xdp_layout {
                sized(&mut state.xdp_values_v6, size);
                let (n, result) = self.flows_map.batch_lookup(&mut state.batch_cursor_v6, &mut state.keys_v6, &mut state.xdp_values_v6);
                for i in 0..n {
                    state.values_v6[i] = state.xdp_values_v6[i].tc();
                }
                (n, result)
            } else {
                self.flows_map.batch_lookup(&mut state.batch_cursor_v6, &mut state.keys_v6, &mut state.values_v6)
            };
            let at_end = match result {
                Ok(()) => false,
                Err(err) if err.is_key_not_exist() => true,
                Err(err) => {
                    state.batch_cursor_open_v6 = true;
                    return (BTreeMap::new(), metrics, Err(err.into()));
                }
            };
            if n == 0 {
                state.batch_cursor_v6 = MapBatchCursor::default();
                state.batch_cursor_open_v6 = false;
                return (corrections, metrics, Ok(()));
            }
            for i in 0..n {
                self.visit_v6(state.keys_v6[i], state.values_v6[i], &mut metrics, &mut corrections);
            }
            remaining -= n as i64;
            if at_end {
                state.batch_cursor_v6 = MapBatchCursor::default();
                state.batch_cursor_open_v6 = false;
                return (corrections, metrics, Ok(()));
            }
        }
        state.batch_cursor_open_v6 = true;
        (corrections, metrics, Ok(()))
    }

    /// Go `pruneStaleKernelFlowsV6FullInCollection`.
    fn prune_full_v6(&self, mut metrics: KernelFlowPruneMetrics) -> PruneResult {
        let mut stale_flows = Vec::new();
        let walked = iterate_kernel_flows_v6(self.flows_map, |key, value| {
            if value.rule_id == 0 {
                return;
            }
            metrics.scanned += 1;
            if kernel_flow_should_delete_v6_with_tcp_idle_timeout(&key, &value, self.now_ns, self.have_now, self.tcp_idle_timeout_ns) {
                stale_flows.push(StaleKernelFlowV6 { key, value });
            }
        });
        if let Err(err) = walked {
            return (BTreeMap::new(), metrics, Err(err.context("iterate kernel IPv6 flows map")));
        }
        let mut corrections = BTreeMap::new();
        for stale in &stale_flows {
            metrics.deleted += delete_stale_kernel_flow_v6(self.rules_map, self.flows_map, self.nat, stale, &mut corrections);
        }
        (corrections, metrics, Ok(()))
    }

    /// Go `pruneStaleKernelFlowsIncrementalV6InCollection`.
    fn prune_incremental_v6(&self, state: &mut KernelFlowPruneState, mut metrics: KernelFlowPruneMetrics) -> PruneResult {
        if metrics.budget <= 0 {
            metrics.budget = KERNEL_FLOW_MAINTENANCE_BUDGET_MIN;
        }
        let mut corrections = BTreeMap::new();
        let mut current = if state.full_cursor_valid_v6 {
            state.full_cursor_v6
        } else {
            match self.flows_map.next_key::<TcFlowKeyV6>(None) {
                Ok(Some(first)) => first,
                Ok(None) => {
                    state.full_cursor_valid_v6 = false;
                    state.full_cursor_v6 = TcFlowKeyV6::default();
                    return (corrections, metrics, Ok(()));
                }
                Err(err) => return (BTreeMap::new(), metrics, Err(wrap(err, "iterate kernel IPv6 flows map"))),
            }
        };
        let mut scanned = 0;
        while scanned < metrics.budget {
            let next = match self.flows_map.next_key::<TcFlowKeyV6>(Some(&current)) {
                Ok(next) => next,
                Err(err) => return (BTreeMap::new(), metrics, Err(wrap(err, "iterate kernel IPv6 flows map"))),
            };
            match lookup_kernel_flow_value_v6(self.flows_map, &current) {
                Ok(Some(value)) => {
                    self.visit_v6(current, value, &mut metrics, &mut corrections);
                    scanned += 1;
                }
                Ok(None) => {
                    let Some(next) = next else {
                        state.full_cursor_valid_v6 = false;
                        state.full_cursor_v6 = TcFlowKeyV6::default();
                        return (corrections, metrics, Ok(()));
                    };
                    current = next;
                    state.full_cursor_v6 = current;
                    state.full_cursor_valid_v6 = true;
                    continue;
                }
                Err(err) => return (BTreeMap::new(), metrics, Err(err.context("lookup kernel IPv6 flow during fallback scan"))),
            }
            let Some(next) = next else {
                state.full_cursor_valid_v6 = false;
                state.full_cursor_v6 = TcFlowKeyV6::default();
                return (corrections, metrics, Ok(()));
            };
            current = next;
            state.full_cursor_v6 = current;
            state.full_cursor_valid_v6 = true;
        }
        (corrections, metrics, Ok(()))
    }
}

/// Go `pruneStaleKernelFlowsV6InCollection`: prunes up to `budget` entries
/// of an IPv6 flow map of either object.
pub fn prune_stale_kernel_flows_v6_in_collection(
    rules_map: Option<&Map>,
    flows_map: &Map,
    nat: KernelNATBankMaps<'_>,
    state: &mut KernelFlowPruneState,
    budget: i64,
    tcp_idle_timeout_ns: u64,
) -> (BTreeMap<u32, KernelRuleStats>, KernelFlowPruneMetrics, Result<()>) {
    prune_stale_flows_v6(rules_map, flows_map, nat, Some(state), budget, tcp_idle_timeout_ns)
}

fn prune_stale_flows_v6(
    rules_map: Option<&Map>,
    flows_map: &Map,
    nat: KernelNATBankMaps<'_>,
    state: Option<&mut KernelFlowPruneState>,
    budget: i64,
    tcp_idle_timeout_ns: u64,
) -> PruneResult {
    let (now_ns, have_now) = kernel_monotonic_now_ns();
    let budget = if budget <= 0 { KERNEL_FLOW_MAINTENANCE_BUDGET_MIN } else { budget };
    let metrics = KernelFlowPruneMetrics { budget, ..Default::default() };
    let ctx = PruneContext { rules_map, flows_map, nat, now_ns, have_now, tcp_idle_timeout_ns, xdp: false };
    let Some(state) = state else { return ctx.prune_full_v6(metrics) };
    if !state.batch_support_known || state.batch_supported {
        let (corrections, prune_metrics, result) = ctx.prune_batch_v6(state, metrics);
        match result {
            Ok(()) => {
                state.batch_support_known = true;
                state.batch_supported = true;
                return (corrections, prune_metrics, Ok(()));
            }
            Err(err) => {
                state.batch_cursor_v6 = MapBatchCursor::default();
                state.batch_cursor_open_v6 = false;
                state.full_cursor_v6 = TcFlowKeyV6::default();
                state.full_cursor_valid_v6 = false;
                state.keys_v6 = Vec::new();
                state.values_v6 = Vec::new();
                state.batch_support_known = true;
                state.batch_supported = false;
                log::printf!("kernel dataplane maintenance: batch IPv6 flow scan unavailable, falling back to full scan: {err:#}");
            }
        }
    }
    ctx.prune_incremental_v6(state, metrics)
}

// ---- delete reasons ----

/// Go `kernelFlowShouldDelete`.
pub fn kernel_flow_should_delete(key: &TcFlowKeyV4, value: &TcFlowValueV4, now_ns: u64, have_now: bool) -> bool {
    !kernel_flow_delete_reason(key, value, now_ns, have_now).is_empty()
}

/// Go `kernelFlowDeleteReason`.
pub fn kernel_flow_delete_reason(key: &TcFlowKeyV4, value: &TcFlowValueV4, now_ns: u64, have_now: bool) -> &'static str {
    kernel_flow_delete_reason_with_tcp_idle_timeout(key, value, now_ns, have_now, KERNEL_TCP_FLOW_IDLE_TIMEOUT)
}

/// Go `kernelFlowDeleteReasonWithTCPIdleTimeout`: why maintenance deletes
/// an entry, or "" to keep it.
pub fn kernel_flow_delete_reason_with_tcp_idle_timeout(
    key: &TcFlowKeyV4,
    value: &TcFlowValueV4,
    now_ns: u64,
    have_now: bool,
    tcp_idle_timeout_ns: u64,
) -> &'static str {
    let flags = value.flags;
    if flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0 && flags & KERNEL_FLOW_FLAG_FULL_NAT == 0 {
        return "front_entry_without_fullnat";
    }
    if flags & KERNEL_FLOW_FLAG_FULL_NAT != 0 && (value.nat_addr == 0 || value.nat_port == 0) {
        return "fullnat_missing_nat";
    }
    let both = KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY;
    if flags & both == both {
        return "";
    }
    if !have_now {
        return "";
    }
    if value.last_seen_ns == 0 {
        return "invalid_last_seen";
    }
    // now_ns is sampled before scanning the map. Packets can refresh this
    // entry after that sample, so a newer timestamp is live, not corrupt.
    if now_ns < value.last_seen_ns {
        return "";
    }
    let age_ns = now_ns - value.last_seen_ns;
    if kernel_flow_uses_datagram_accounting(key.proto) {
        return if age_ns > kernel_datagram_flow_idle_timeout(key.proto) { "datagram_idle_timeout" } else { "" };
    }
    if flags & KERNEL_FLOW_FLAG_REPLY_SEEN == 0 {
        return if age_ns > KERNEL_TCP_UNREPLIED_TIMEOUT { "tcp_unreplied_timeout" } else { "" };
    }
    let closing = KERNEL_FLOW_FLAG_FRONT_CLOSING | KERNEL_FLOW_FLAG_REPLY_CLOSING;
    if flags & KERNEL_FLOW_FLAG_FRONT_CLOSING != 0 && flags & KERNEL_FLOW_FLAG_FULL_CONE != 0 {
        // One of the connections that share the mapping has ended; the port
        // stays for the others while they have traffic. The client's mark may
        // be all that is left of an end too: what it sends between the two
        // FINs takes the first one off (update_full_cone_close_v4). A FIN
        // from outside says nothing by itself, since anybody can send one.
        let quiet = if flags & closing == closing { KERNEL_TCP_HALF_OPEN_TIMEOUT } else { KERNEL_TCP_HALF_CLOSED_TIMEOUT };
        if age_ns > quiet {
            return "tcp_full_cone_closed";
        }
    } else if flags & closing == closing {
        let close_seen_ns = if value.front_close_seen_ns == 0 { value.last_seen_ns } else { value.front_close_seen_ns };
        if now_ns >= close_seen_ns && now_ns - close_seen_ns > KERNEL_TCP_CLOSING_GRACE_NS {
            return "tcp_closing_grace_expired";
        }
        return "";
    }
    let tcp_idle_timeout_ns = if tcp_idle_timeout_ns == 0 { KERNEL_TCP_FLOW_IDLE_TIMEOUT } else { tcp_idle_timeout_ns };
    if flags & KERNEL_FLOW_FLAG_HALF_OPEN != 0 && age_ns > KERNEL_TCP_HALF_OPEN_TIMEOUT {
        return "tcp_half_open_timeout";
    }
    if age_ns > tcp_idle_timeout_ns {
        return "tcp_idle_timeout";
    }
    ""
}

/// Go `kernelFlowShouldDeleteV6`.
pub fn kernel_flow_should_delete_v6(key: &TcFlowKeyV6, value: &TcFlowValueV6, now_ns: u64, have_now: bool) -> bool {
    kernel_flow_should_delete_v6_with_tcp_idle_timeout(key, value, now_ns, have_now, KERNEL_TCP_FLOW_IDLE_TIMEOUT)
}

/// Go `kernelFlowShouldDeleteV6WithTCPIdleTimeout`.
pub fn kernel_flow_should_delete_v6_with_tcp_idle_timeout(
    key: &TcFlowKeyV6,
    value: &TcFlowValueV6,
    now_ns: u64,
    have_now: bool,
    tcp_idle_timeout_ns: u64,
) -> bool {
    let flags = value.flags;
    if flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0 && flags & KERNEL_FLOW_FLAG_FULL_NAT == 0 {
        return true;
    }
    if flags & KERNEL_FLOW_FLAG_FULL_NAT != 0 && (value.nat_addr == [0u8; 16] || value.nat_port == 0) {
        return true;
    }
    let both = KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY;
    if flags & both == both || !have_now {
        return false;
    }
    if value.last_seen_ns == 0 {
        return true;
    }
    if now_ns < value.last_seen_ns {
        return false;
    }
    let age_ns = now_ns - value.last_seen_ns;
    if kernel_flow_uses_datagram_accounting(key.proto) {
        return age_ns > kernel_datagram_flow_idle_timeout(key.proto);
    }
    if flags & KERNEL_FLOW_FLAG_REPLY_SEEN == 0 {
        return age_ns > KERNEL_TCP_UNREPLIED_TIMEOUT;
    }
    let closing = KERNEL_FLOW_FLAG_FRONT_CLOSING | KERNEL_FLOW_FLAG_REPLY_CLOSING;
    if flags & closing == closing {
        let close_seen_ns = if value.front_close_seen_ns == 0 { value.last_seen_ns } else { value.front_close_seen_ns };
        return now_ns >= close_seen_ns && now_ns - close_seen_ns > KERNEL_TCP_CLOSING_GRACE_NS;
    }
    let tcp_idle_timeout_ns = if tcp_idle_timeout_ns == 0 { KERNEL_TCP_FLOW_IDLE_TIMEOUT } else { tcp_idle_timeout_ns };
    age_ns > tcp_idle_timeout_ns || flags & KERNEL_FLOW_FLAG_HALF_OPEN != 0 && age_ns > KERNEL_TCP_HALF_OPEN_TIMEOUT
}

// ---- deleting a flow session ----

/// Go `deleteStaleKernelFlow`.
pub fn delete_stale_kernel_flow(
    _rules_map: Option<&Map>,
    flows_map: &Map,
    nat: KernelNATBankMaps<'_>,
    stale: &StaleKernelFlow,
    corrections: &mut BTreeMap<u32, KernelRuleStats>,
) -> i64 {
    delete_kernel_flow_session(flows_map, nat, stale, corrections, true)
}

/// Go `deleteKernelFlowSession`: logs the error and returns the count.
pub fn delete_kernel_flow_session(
    flows_map: &Map,
    nat: KernelNATBankMaps<'_>,
    stale: &StaleKernelFlow,
    corrections: &mut BTreeMap<u32, KernelRuleStats>,
    require_exact_value: bool,
) -> i64 {
    let (deleted, result) = delete_kernel_flow_session_with_error(flows_map, nat, stale, corrections, require_exact_value);
    if let Err(err) = result {
        let key = &stale.key;
        log::printf!(
            "kernel dataplane maintenance: delete stale flow session failed: proto={} ifindex={} src={} dst={} sport={} dport={} err={err:#}",
            key.proto,
            key.if_index,
            key.src_addr,
            key.dst_addr,
            key.src_port,
            key.dst_port
        );
    }
    deleted
}

fn count_deleted_flow(corrections: &mut BTreeMap<u32, KernelRuleStats>, rule_id: u32, proto: u8) {
    let item = corrections.entry(rule_id).or_default();
    if kernel_flow_uses_udp_accounting(proto) {
        item.udp_nat_entries -= 1;
    } else if kernel_flow_uses_icmp_accounting(proto) {
        item.icmp_nat_entries -= 1;
    } else {
        item.tcp_active_conns -= 1;
    }
}

/// Go `deleteKernelFlowSessionWithError`: deletes a flow entry that still
/// belongs to the same rule revision and session, its paired front entry
/// and its NAT reservation, and records the stats correction. The count
/// stands next to the error.
pub fn delete_kernel_flow_session_with_error(
    flows_map: &Map,
    nat: KernelNATBankMaps<'_>,
    stale: &StaleKernelFlow,
    corrections: &mut BTreeMap<u32, KernelRuleStats>,
    require_exact_value: bool,
) -> (i64, Result<()>) {
    let current = match lookup_kernel_flow_value(Some(flows_map), &stale.key) {
        Ok(current) => current,
        Err(err) => return (0, Err(err.context("revalidate stale flow"))),
    };
    let Some(current) = current else { return (0, Ok(())) };
    if current.rule_id != stale.value.rule_id || current.rule_revision != stale.value.rule_revision || current.session_id != stale.value.session_id {
        return (0, Ok(()));
    }
    if require_exact_value && current != stale.value {
        return (0, Ok(()));
    }
    match flows_map.delete(&stale.key) {
        Ok(()) => {}
        Err(err) if err.is_key_not_exist() => return (0, Ok(())),
        Err(err) => return (0, Err(wrap(err, "delete stale flow"))),
    }

    let mut deleted = 1;
    if current.flags & KERNEL_FLOW_FLAG_COUNTED != 0 {
        count_deleted_flow(corrections, current.rule_id, stale.key.proto);
    }
    if current.flags & KERNEL_FLOW_FLAG_FULL_NAT == 0 {
        return (deleted, Ok(()));
    }

    let mut delete_errs = Vec::new();
    if current.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY == 0 {
        let mut front_key = TcFlowKeyV4 {
            if_index: current.in_if_index,
            src_addr: current.client_addr,
            dst_addr: current.front_addr,
            src_port: current.client_port,
            dst_port: current.front_port,
            proto: stale.key.proto,
            ..Default::default()
        };
        if current.flags & KERNEL_FLOW_FLAG_FULL_CONE != 0 {
            front_key.dst_addr = 0;
            front_key.dst_port = 0;
        }
        match lookup_kernel_flow_value(Some(flows_map), &front_key) {
            Err(err) => delete_errs.push(err.context("lookup stale front flow")),
            Ok(Some(pair)) if pair.session_id == current.session_id => match flows_map.delete(&front_key) {
                Ok(()) => deleted += 1,
                Err(err) if err.is_key_not_exist() => {}
                Err(err) => delete_errs.push(wrap(err, "delete stale front flow")),
            },
            Ok(_) => {}
        }
        release_stale_kernel_flow_nat_v4(nat, &stale.key, &current);
    }
    (deleted, join_errors(delete_errs))
}

/// Go `deleteStaleKernelFlowV6`.
pub fn delete_stale_kernel_flow_v6(
    _rules_map: Option<&Map>,
    flows_map: &Map,
    nat: KernelNATBankMaps<'_>,
    stale: &StaleKernelFlowV6,
    corrections: &mut BTreeMap<u32, KernelRuleStats>,
) -> i64 {
    delete_kernel_flow_session_v6(flows_map, nat, stale, corrections, true)
}

/// Go `deleteKernelFlowSessionV6`.
pub fn delete_kernel_flow_session_v6(
    flows_map: &Map,
    nat: KernelNATBankMaps<'_>,
    stale: &StaleKernelFlowV6,
    corrections: &mut BTreeMap<u32, KernelRuleStats>,
    require_exact_value: bool,
) -> i64 {
    let (deleted, result) = delete_kernel_flow_session_v6_with_error(flows_map, nat, stale, corrections, require_exact_value);
    if let Err(err) = result {
        let key = &stale.key;
        log::printf!(
            "kernel dataplane maintenance: delete stale IPv6 flow session failed: proto={} ifindex={} sport={} dport={} err={err:#}",
            key.proto,
            key.if_index,
            key.src_port,
            key.dst_port
        );
    }
    deleted
}

/// Go `deleteKernelFlowSessionV6WithError`.
pub fn delete_kernel_flow_session_v6_with_error(
    flows_map: &Map,
    nat: KernelNATBankMaps<'_>,
    stale: &StaleKernelFlowV6,
    corrections: &mut BTreeMap<u32, KernelRuleStats>,
    require_exact_value: bool,
) -> (i64, Result<()>) {
    let current = match lookup_kernel_flow_value_v6(flows_map, &stale.key) {
        Ok(Some(current)) => current,
        Ok(None) => return (0, Ok(())),
        Err(err) => return (0, Err(err.context("revalidate stale IPv6 flow"))),
    };
    if current.rule_id != stale.value.rule_id || current.rule_revision != stale.value.rule_revision || current.session_id != stale.value.session_id {
        return (0, Ok(()));
    }
    if require_exact_value && current != stale.value {
        return (0, Ok(()));
    }
    match flows_map.delete(&stale.key) {
        Ok(()) => {}
        Err(err) if err.is_key_not_exist() => return (0, Ok(())),
        Err(err) => return (0, Err(wrap(err, "delete stale IPv6 flow"))),
    }

    let mut deleted = 1;
    if current.flags & KERNEL_FLOW_FLAG_COUNTED != 0 {
        count_deleted_flow(corrections, current.rule_id, stale.key.proto);
    }
    if current.flags & KERNEL_FLOW_FLAG_FULL_NAT == 0 {
        return (deleted, Ok(()));
    }

    let mut delete_errs = Vec::new();
    if current.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY == 0 {
        let mut front_key = TcFlowKeyV6 {
            if_index: current.in_if_index,
            src_addr: current.client_addr,
            dst_addr: current.front_addr,
            src_port: current.client_port,
            dst_port: current.front_port,
            proto: stale.key.proto,
            ..Default::default()
        };
        if current.flags & KERNEL_FLOW_FLAG_FULL_CONE != 0 {
            front_key.dst_addr = [0u8; 16];
            front_key.dst_port = 0;
        }
        match lookup_kernel_flow_value_v6(flows_map, &front_key) {
            Err(err) => delete_errs.push(err.context("lookup stale IPv6 front flow")),
            Ok(Some(pair)) if pair.session_id == current.session_id => match flows_map.delete(&front_key) {
                Ok(()) => deleted += 1,
                Err(err) if err.is_key_not_exist() => {}
                Err(err) => delete_errs.push(wrap(err, "delete stale IPv6 front flow")),
            },
            Ok(_) => {}
        }
        release_stale_kernel_flow_nat_v6(nat, &stale.key, &current);
    }
    (deleted, join_errors(delete_errs))
}

// ---- lookups ----

/// Go `lookupKernelFlowValue`: an IPv4 flow entry of either object's
/// layout as a TC value (None when it does not exist).
pub fn lookup_kernel_flow_value(flows_map: Option<&Map>, key: &TcFlowKeyV4) -> Result<Option<TcFlowValueV4>> {
    let Some(flows_map) = flows_map else { return Ok(None) };
    let result = if flows_map.value_size() as usize == std::mem::size_of::<XdpFlowValueV4>() {
        flows_map.lookup::<TcFlowKeyV4, XdpFlowValueV4>(key).map(|raw| kernel_flow_value_from_xdp(&raw))
    } else {
        flows_map.lookup::<TcFlowKeyV4, TcFlowValueV4>(key)
    };
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.is_key_not_exist() => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// Go `lookupRuleValueForFrontFlow`: the rule a front entry matched (errors
/// read as not found).
pub fn lookup_rule_value_for_front_flow(rules_map: Option<&Map>, front_key: &TcFlowKeyV4) -> Option<TcRuleValueV4> {
    lookup_rule_value_for_front_flow_with_error(rules_map, front_key).ok().flatten()
}

/// Go `lookupRuleValueForFrontFlowWithError`: the exact rule, then the
/// address wildcard, then the port wildcard.
pub fn lookup_rule_value_for_front_flow_with_error(rules_map: Option<&Map>, front_key: &TcFlowKeyV4) -> Result<Option<TcRuleValueV4>> {
    if rules_map.is_none() {
        return Ok(None);
    }
    let mut rule_key = TcRuleKeyV4 {
        if_index: front_key.if_index,
        dst_addr: front_key.dst_addr,
        dst_port: front_key.dst_port,
        proto: front_key.proto,
        ..Default::default()
    };
    if let Some(value) = lookup_kernel_rule_value_v4(rules_map, &rule_key)? {
        return Ok(Some(value));
    }
    rule_key.dst_addr = 0;
    if let Some(value) = lookup_kernel_rule_value_v4(rules_map, &rule_key)? {
        return Ok(Some(value));
    }
    rule_key.dst_port = 0;
    lookup_kernel_rule_value_v4(rules_map, &rule_key)
}

/// Go `lookupRuleValueForFrontFlowV6`.
pub fn lookup_rule_value_for_front_flow_v6(rules_map: Option<&Map>, front_key: &TcFlowKeyV6) -> Option<TcRuleValueV6> {
    lookup_rule_value_for_front_flow_v6_with_error(rules_map, front_key).ok().flatten()
}

/// Go `lookupRuleValueForFrontFlowV6WithError`: exact, any address, any
/// port, then both wildcards.
pub fn lookup_rule_value_for_front_flow_v6_with_error(rules_map: Option<&Map>, front_key: &TcFlowKeyV6) -> Result<Option<TcRuleValueV6>> {
    if rules_map.is_none() {
        return Ok(None);
    }
    let mut rule_key = TcRuleKeyV6 {
        if_index: front_key.if_index,
        dst_addr: front_key.dst_addr,
        dst_port: front_key.dst_port,
        proto: front_key.proto,
        ..Default::default()
    };
    if let Some(value) = lookup_kernel_rule_value_v6(rules_map, &rule_key)? {
        return Ok(Some(value));
    }
    rule_key.dst_addr = [0u8; 16];
    if let Some(value) = lookup_kernel_rule_value_v6(rules_map, &rule_key)? {
        return Ok(Some(value));
    }
    rule_key.dst_addr = front_key.dst_addr;
    rule_key.dst_port = 0;
    if let Some(value) = lookup_kernel_rule_value_v6(rules_map, &rule_key)? {
        return Ok(Some(value));
    }
    rule_key.dst_addr = [0u8; 16];
    lookup_kernel_rule_value_v6(rules_map, &rule_key)
}

/// Go `lookupKernelRuleValueV4`: a TC rule value, or an XDP one translated.
pub fn lookup_kernel_rule_value_v4(rules_map: Option<&Map>, key: &TcRuleKeyV4) -> Result<Option<TcRuleValueV4>> {
    let Some(rules_map) = rules_map else { return Ok(None) };
    if rules_map.value_size() as usize == std::mem::size_of::<XdpRuleValueV4>() {
        return match rules_map.lookup::<TcRuleKeyV4, XdpRuleValueV4>(key) {
            Ok(raw) => Ok(Some(TcRuleValueV4 {
                rule_id: raw.rule_id,
                backend_addr: raw.backend_addr,
                backend_port: raw.backend_port,
                flags: normalize_xdp_kernel_rule_flags(raw.flags),
                out_if_index: raw.out_if_index,
                nat_addr: raw.nat_addr,
                src_mac: raw.src_mac,
                dst_mac: raw.dst_mac,
                revision: raw.revision,
                ..Default::default()
            })),
            Err(err) if err.is_key_not_exist() => Ok(None),
            Err(err) => Err(err.into()),
        };
    }
    match rules_map.lookup::<TcRuleKeyV4, TcRuleValueV4>(key) {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.is_key_not_exist() => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// Go `lookupKernelRuleValueV6`. TC and XDP IPv6 rule values intentionally
/// share a binary layout; the orphan cleanup only consumes their common
/// identity and address fields.
pub fn lookup_kernel_rule_value_v6(rules_map: Option<&Map>, key: &TcRuleKeyV6) -> Result<Option<TcRuleValueV6>> {
    let Some(rules_map) = rules_map else { return Ok(None) };
    match rules_map.lookup::<TcRuleKeyV6, TcRuleValueV6>(key) {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.is_key_not_exist() => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// Go `normalizeXDPKernelRuleFlags`: XDP rule flags as TC rule flags.
pub fn normalize_xdp_kernel_rule_flags(flags: u16) -> u16 {
    let mut normalized = 0;
    for (xdp, tc) in [
        (XDP_RULE_FLAG_FULL_NAT, KERNEL_RULE_FLAG_FULL_NAT),
        (XDP_RULE_FLAG_BRIDGE_L2, KERNEL_RULE_FLAG_BRIDGE_L2),
        (XDP_RULE_FLAG_TRAFFIC_STATS, KERNEL_RULE_FLAG_TRAFFIC_STATS),
        (XDP_RULE_FLAG_EGRESS_NAT, KERNEL_RULE_FLAG_EGRESS_NAT),
        (XDP_RULE_FLAG_FULL_CONE, KERNEL_RULE_FLAG_FULL_CONE),
        (XDP_RULE_FLAG_PREPARED_L2, KERNEL_RULE_FLAG_PREPARED_L2),
    ] {
        if flags & xdp != 0 {
            normalized |= tc;
        }
    }
    normalized
}

// ---- releasing NAT state ----

/// Go `deleteStaleKernelNATReservation`: deletes an exclusive port the
/// session still holds.
pub fn delete_stale_kernel_nat_reservation(nat_ports_map: Option<&Map>, nat_key: &TcNATPortKeyV4, session_id: u64) {
    let Some(nat_ports_map) = nat_ports_map else { return };
    if nat_key.nat_addr == 0 || nat_key.nat_port == 0 {
        return;
    }
    match nat_ports_map.lookup::<TcNATPortKeyV4, TcNATPortValue>(nat_key) {
        Ok(current) if current.session_id == session_id => {}
        _ => return,
    }
    if let Err(err) = nat_ports_map.delete(nat_key) {
        if !err.is_key_not_exist() {
            log::printf!(
                "kernel dataplane maintenance: delete stale nat reservation failed: proto={} ifindex={} nat_addr={} nat_port={} err={}",
                nat_key.proto,
                nat_key.if_index,
                nat_key.nat_addr,
                nat_key.nat_port,
                err
            );
        }
    }
}

/// Go `deleteStaleKernelNATReservationV6`.
pub fn delete_stale_kernel_nat_reservation_v6(nat_ports_map: Option<&Map>, nat_key: &TcNATPortKeyV6, session_id: u64) {
    let Some(nat_ports_map) = nat_ports_map else { return };
    if nat_key.nat_addr == [0u8; 16] || nat_key.nat_port == 0 {
        return;
    }
    match nat_ports_map.lookup::<TcNATPortKeyV6, TcNATPortValue>(nat_key) {
        Ok(current) if current.session_id == session_id => {}
        _ => return,
    }
    if let Err(err) = nat_ports_map.delete(nat_key) {
        if !err.is_key_not_exist() {
            log::printf!(
                "kernel dataplane maintenance: delete stale IPv6 nat reservation failed: proto={} ifindex={} nat_port={} err={}",
                nat_key.proto,
                nat_key.if_index,
                nat_key.nat_port,
                err
            );
        }
    }
}

/// Go `releaseStaleKernelFlowNATV4`: releases the NAT reservation of a flow
/// user space deleted, whose reply entry `reply_key` names: the peer entry
/// of a flow on a shared port, whose port stays shared until the reclaim,
/// or the exclusive port.
pub fn release_stale_kernel_flow_nat_v4(nat: KernelNATBankMaps<'_>, reply_key: &TcFlowKeyV4, value: &TcFlowValueV4) {
    if value.flags & KERNEL_FLOW_FLAG_NAT_PEER == 0 {
        let nat_key =
            TcNATPortKeyV4 { if_index: reply_key.if_index, nat_addr: value.nat_addr, nat_port: value.nat_port, proto: reply_key.proto, ..Default::default() };
        delete_stale_kernel_nat_reservation(nat.ports, &nat_key, value.session_id);
        return;
    }
    if value.nat_addr == 0 || value.nat_port == 0 {
        return;
    }
    let key = kernel_nat_peer_key_from_reply_v4(reply_key);
    delete_stale_kernel_nat_peer(nat.peers, &key, value.session_id, || go_peer_key_v4(&key));
}

/// Go `releaseStaleKernelFlowNATV6`.
pub fn release_stale_kernel_flow_nat_v6(nat: KernelNATBankMaps<'_>, reply_key: &TcFlowKeyV6, value: &TcFlowValueV6) {
    if value.flags & KERNEL_FLOW_FLAG_NAT_PEER == 0 {
        let nat_key =
            TcNATPortKeyV6 { if_index: reply_key.if_index, nat_addr: value.nat_addr, nat_port: value.nat_port, proto: reply_key.proto, ..Default::default() };
        delete_stale_kernel_nat_reservation_v6(nat.ports, &nat_key, value.session_id);
        return;
    }
    if value.nat_addr == [0u8; 16] || value.nat_port == 0 {
        return;
    }
    let key = kernel_nat_peer_key_from_reply_v6(reply_key);
    delete_stale_kernel_nat_peer(nat.peers, &key, value.session_id, || go_peer_key_v6(&key));
}

/// Go `deleteStaleKernelNATPeer`: deletes a peer entry the session still
/// holds; `describe` renders the key for the log line (Go's `%+v`).
pub fn delete_stale_kernel_nat_peer<K: Pod>(peers: Option<&Map>, key: &K, session_id: u64, describe: impl FnOnce() -> String) {
    let Some(peers) = peers else { return };
    match peers.lookup::<K, TcNATPeerValue>(key) {
        Ok(current) if current.session_id == session_id => {}
        _ => return,
    }
    if let Err(err) = peers.delete(key) {
        if !err.is_key_not_exist() {
            log::printf!("kernel dataplane maintenance: delete stale nat peer failed: {} err={}", describe(), err);
        }
    }
}

fn go_bytes(bytes: &[u8]) -> String {
    format!("[{}]", bytes.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(" "))
}

/// Go's `%+v` of a `tcNATPeerKeyV4`.
fn go_peer_key_v4(key: &TcNATPeerKeyV4) -> String {
    format!(
        "{{Port:{{IfIndex:{} NATAddr:{} NATPort:{} Proto:{} Pad:{}}} PeerAddr:{} PeerPort:{} Pad:{}}}",
        key.port.if_index,
        key.port.nat_addr,
        key.port.nat_port,
        key.port.proto,
        key.port.pad,
        key.peer_addr,
        key.peer_port,
        go_bytes(&key.pad)
    )
}

/// Go's `%+v` of a `tcNATPeerKeyV6`.
fn go_peer_key_v6(key: &TcNATPeerKeyV6) -> String {
    format!(
        "{{Port:{{IfIndex:{} NATAddr:{} NATPort:{} Proto:{} Pad:{}}} PeerAddr:{} PeerPort:{} Pad:{}}}",
        key.port.if_index,
        go_bytes(&key.port.nat_addr),
        key.port.nat_port,
        key.port.proto,
        key.port.pad,
        go_bytes(&key.peer_addr),
        key.peer_port,
        go_bytes(&key.pad)
    )
}

#[cfg(test)]
mod tests;
