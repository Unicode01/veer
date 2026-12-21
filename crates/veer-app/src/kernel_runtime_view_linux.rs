//! Port of internal/app/kernel_runtime_view_linux.go: the map references
//! of a kernel runtime and their snapshots, the map entry counts (cached,
//! detailed and exact), capacities, attachment observation and health, and
//! the TC engine's `KernelEngineRuntimeView`.
//!
//! The XDP runtime's methods of the Go file (`snapshotRuntimeViewWithForce`,
//! `currentRuntimeMapCounts*`, `invalidate/updateRuntimeMapCountCache`)
//! are on its type in kernel_runtime_xdp_linux.rs; they are thin over the shared pieces
//! here ([`current_runtime_map_counts_with_force`],
//! [`finish_kernel_runtime_view_maps`], [`count_xdp_kernel_runtime_map_entry_details`],
//! [`describe_xdp_attachments`], [`xdp_attachment_mode`],
//! [`xdp_attachments_healthy`]).
//!
//! # Map references
//!
//! Go's `kernelRuntimeMapRefs` holds `*ebpf.Map` pointers into a
//! collection or a snapshot; [`KernelRuntimeMapRefs`] borrows them. Go
//! compared refs by pointer (`kernelRuntimeMapRefsEqual`); here
//! [`KernelRuntimeMapRefIds`] are the addresses of the maps, compared only
//! while the collection they came from is alive (callers hold its `Arc`),
//! so an address cannot be reused in between. A snapshot
//! ([`KernelRuntimeMapSnapshot`]) owns second handles of the maps (Go's
//! `Map.Clone`) and the ids of its source.
//!
//! The batch counters allocate their buffers per call instead of Go's
//! `sync.Pool`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{anyhow, Result};
use veer_ebpf::netlink as tcnl;
use veer_ebpf::pod::Pod;
use veer_ebpf::{Collection, Map, MapBatchCursor, MapType};
use veer_gocompat::time::{GoDuration, GoTime};
use veer_sys::netlink;

use crate::config::go_trim_space;
use crate::gosync::Mutex;
use crate::kernel_capacity::{
    kernel_ipv6_maps_are_placeholders, kernel_ipv6_maps_sized, kernel_ipv6_maps_wanted, kernel_map_is_placeholder, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4,
    KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6,
};
use crate::kernel_dualstack_maps_linux::{
    TcFlowKeyV6, TcFlowValueV6, TcNATPortKeyV6, TcRuleKeyV6, TcRuleValueV6, XdpFlowValueV6, XdpRuleValueV4, XdpRuleValueV6,
    KERNEL_FLOWS_MAP_NAME_V4, KERNEL_FLOWS_MAP_NAME_V6, KERNEL_NAT_PEERS_MAP_NAME_V4, KERNEL_NAT_PEERS_MAP_NAME_V6,
    KERNEL_NAT_PORTS_MAP_NAME_V4, KERNEL_NAT_PORTS_MAP_NAME_V6, KERNEL_RULES_MAP_NAME_V4, KERNEL_RULES_MAP_NAME_V6,
    XDP_FLOW_VALUE_V6_SIZE,
};
use crate::kernel_map_abi_linux::KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME;
use crate::kernel_runtime::KERNEL_ENGINE_TC;
use crate::kernel_runtime_linux::{
    desired_kernel_attachment_plans_for_rule_sets, kernel_attachment_programs_for_prepared_rules, kernel_prepared_rules_include_ipv6, kernel_program_id,
    prepared_kernel_rules_need_egress_nat_auto_map_floors, tc_effective_old_flow_migration_flags_from_runtime_map_refs,
    tc_old_flow_migration_flags_from_runtime_map_refs, KernelAttachment, KernelAttachmentKey, KernelAttachmentPlan, KernelAttachmentPrograms,
    KernelAttachmentRuleSets, KernelRuntimePressureState, KernelTCAttachmentProgramMode, LinuxKernelRuleRuntime, PreparedKernelRule, TcFlowKeyV4, TcFlowValueV4,
    TcNATPeerKeyV4, TcNATPeerKeyV6, TcNATPeerValue, TcNATPortKeyV4, TcNATPortValue, TcRuleKeyV4, TcRuleValueV4, TcRuntimeState,
    XdpFlowValueV4, KERNEL_DIAG_MAP_NAME, KERNEL_FORWARD_FILTER_HANDLE, KERNEL_FORWARD_FILTER_HANDLE_V6, KERNEL_FORWARD_FILTER_PRIO,
    KERNEL_FORWARD_FILTER_PRIO_V6, KERNEL_FORWARD_PROGRAM_NAME, KERNEL_NAT_PORT_EXCLUSIVE, KERNEL_OCCUPANCY_MAP_NAME,
    KERNEL_REPLY_FILTER_HANDLE, KERNEL_REPLY_FILTER_HANDLE_V6, KERNEL_REPLY_FILTER_PRIO, KERNEL_REPLY_FILTER_PRIO_V6,
    KERNEL_REPLY_PROGRAM_NAME, KERNEL_STATS_MAP_NAME, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, KERNEL_TC_FLOWS_OLD_MAP_NAME_V6,
    KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6,
    KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, TC_FLOW_MIGRATION_FLAG_V4_OLD, TC_FLOW_MIGRATION_FLAG_V6_OLD,
};
use crate::kernel_runtime_observability_linux::apply_kernel_runtime_observability_view;
use crate::kernel_runtime_occupancy_linux::snapshot_kernel_runtime_occupancy_entries;
use crate::kernel_runtime_view::KernelEngineRuntimeViewer;
use crate::kernel_tc_flow_cache_linux::{KERNEL_FLOW_CACHE_FILTER_HANDLE, KERNEL_FLOW_CACHE_FILTER_PRIO};
use crate::kernel_tc_tcx_linux::observe_kernel_tcx_attachments;
use crate::model::KernelEngineRuntimeView;

pub use pending::*;

pub const KERNEL_RUNTIME_MAP_COUNT_CACHE_TTL: GoDuration = GoDuration::from_secs(2);
pub const KERNEL_RUNTIME_MAP_DETAIL_CACHE_TTL: GoDuration = GoDuration::from_secs(10);
pub const KERNEL_RUNTIME_INTERFACE_LABEL_CACHE_TTL: GoDuration = GoDuration::from_secs(30);
pub const KERNEL_RUNTIME_INTERFACE_CACHE_PRUNE_EVERY: u64 = 64;
pub const KERNEL_RUNTIME_MAP_COUNT_BATCH_SIZE: usize = 4096;
/// The first batch of a batched walk; each batch that comes back full
/// makes the next one four times larger, up to
/// [`KERNEL_RUNTIME_MAP_COUNT_BATCH_SIZE`]. The maintenance pass counts a
/// dozen maps every ten seconds and most of them are empty or small: at
/// 4096 entries the key and value buffers were up to 700 KB each, which
/// the allocator mapped, the vec filled and the pass unmapped again, 56
/// times a pass.
pub const KERNEL_RUNTIME_MAP_COUNT_FIRST_BATCH: usize = 64;

/// Go `kernelRuntimeMapEngine`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum KernelRuntimeMapEngine {
    #[default]
    Unknown,
    TC,
    XDP,
}

/// Go `kernelRuntimeMapCountSnapshot`: the cached entry counts of a
/// runtime's maps. NAT entries are mappings: exclusive nat_ports entries
/// and NAT peer entries; `nat_peer_entries` counts the latter,
/// `nat_shared_ports` the ports they share.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelRuntimeMapCountSnapshot {
    pub sampled_at: GoTime,
    pub detail_sampled_at: GoTime,
    pub rules_entries: i64,
    pub rules_entries_v4: i64,
    pub rules_entries_v6: i64,
    pub flows_entries: i64,
    pub flows_entries_v4: i64,
    pub flows_entries_v6: i64,
    pub nat_entries: i64,
    pub nat_entries_v4: i64,
    pub nat_entries_v6: i64,
    pub nat_peer_entries: i64,
    pub nat_shared_ports: i64,
    /// Every entry of the active nat_ports maps: the exclusive ports and
    /// the shared ones, whether a mapping still uses them or not (see
    /// `kernel_nat_ports_crowded`).
    pub nat_ports_map_entries_v4: i64,
    pub nat_ports_map_entries_v6: i64,
}

impl KernelRuntimeMapCountSnapshot {
    /// Go `fresh`.
    pub fn fresh(&self, now: &GoTime) -> bool {
        !self.sampled_at.is_zero() && now.sub(&self.sampled_at) < KERNEL_RUNTIME_MAP_COUNT_CACHE_TTL
    }

    /// Go `detailsFresh`.
    pub fn details_fresh(&self, now: &GoTime) -> bool {
        !self.detail_sampled_at.is_zero() && now.sub(&self.detail_sampled_at) < KERNEL_RUNTIME_MAP_DETAIL_CACHE_TTL
    }
}

/// Go `kernelRuntimeMapRefs`: the maps of a runtime that the counts,
/// capacities and maintenance read, borrowed from a collection or a
/// snapshot.
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelRuntimeMapRefs<'a> {
    pub engine: KernelRuntimeMapEngine,
    pub rules_v4: Option<&'a Map>,
    pub rules_v6: Option<&'a Map>,
    pub flows_v4: Option<&'a Map>,
    pub flows_v6: Option<&'a Map>,
    pub flows_old_v4: Option<&'a Map>,
    pub flows_old_v6: Option<&'a Map>,
    pub nat_v4: Option<&'a Map>,
    pub nat_v6: Option<&'a Map>,
    pub nat_old_v4: Option<&'a Map>,
    pub nat_old_v6: Option<&'a Map>,
    pub nat_peers_v4: Option<&'a Map>,
    pub nat_peers_v6: Option<&'a Map>,
    pub nat_peers_old_v4: Option<&'a Map>,
    pub nat_peers_old_v6: Option<&'a Map>,
    pub occupancy: Option<&'a Map>,
    pub tc_flow_migration_state: Option<&'a Map>,
    pub xdp_flow_migration_state: Option<&'a Map>,
}

/// The identity of a [`KernelRuntimeMapRefs`] (Go compared the pointers):
/// the engine and the address of each map (0 for none).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct KernelRuntimeMapRefIds {
    pub engine: KernelRuntimeMapEngine,
    pub maps: [usize; 17],
}

fn map_id(m: Option<&Map>) -> usize {
    m.map(|m| m as *const Map as usize).unwrap_or(0)
}

impl<'a> KernelRuntimeMapRefs<'a> {
    fn all(&self) -> [Option<&'a Map>; 17] {
        [
            self.rules_v4,
            self.rules_v6,
            self.flows_v4,
            self.flows_v6,
            self.flows_old_v4,
            self.flows_old_v6,
            self.nat_v4,
            self.nat_v6,
            self.nat_old_v4,
            self.nat_old_v6,
            self.nat_peers_v4,
            self.nat_peers_v6,
            self.nat_peers_old_v4,
            self.nat_peers_old_v6,
            self.occupancy,
            self.tc_flow_migration_state,
            self.xdp_flow_migration_state,
        ]
    }

    /// The identity of these refs.
    pub fn ids(&self) -> KernelRuntimeMapRefIds {
        KernelRuntimeMapRefIds { engine: self.engine, maps: self.all().map(map_id) }
    }

    /// Go `hasRules`.
    pub fn has_rules(&self) -> bool {
        self.rules_v4.is_some() || self.rules_v6.is_some()
    }

    /// Go `hasFlows`.
    pub fn has_flows(&self) -> bool {
        self.flows_v4.is_some() || self.flows_v6.is_some() || self.flows_old_v4.is_some() || self.flows_old_v6.is_some()
    }

    /// Go `hasNAT`.
    pub fn has_nat(&self) -> bool {
        [
            self.nat_v4,
            self.nat_v6,
            self.nat_old_v4,
            self.nat_old_v6,
            self.nat_peers_v4,
            self.nat_peers_v6,
            self.nat_peers_old_v4,
            self.nat_peers_old_v6,
        ]
        .iter()
        .any(Option::is_some)
    }

    /// The refs without the IPv6 maps while those are the placeholders of
    /// a runtime without IPv6 rules (crate::kernel_capacity::kernel_ipv6_maps_are_placeholders):
    /// the counts, the maintenance walks, the pressure, the stats
    /// corrections and the flow purges then leave them out, and the
    /// maintenance budget goes to the IPv4 banks. rules_v6 goes only while
    /// it is a placeholder too.
    pub fn without_ipv6_placeholders(mut self) -> Self {
        let cap = |m: Option<&Map>| m.map(Map::max_entries);
        let others = [cap(self.flows_old_v6), cap(self.nat_v6), cap(self.nat_old_v6), cap(self.nat_peers_v6), cap(self.nat_peers_old_v6)];
        if !kernel_ipv6_maps_are_placeholders(cap(self.flows_v4), cap(self.flows_v6), &others) {
            return self;
        }
        if cap(self.rules_v6).is_some_and(kernel_map_is_placeholder) {
            self.rules_v6 = None;
        }
        self.flows_v6 = None;
        self.flows_old_v6 = None;
        self.nat_v6 = None;
        self.nat_old_v6 = None;
        self.nat_peers_v6 = None;
        self.nat_peers_old_v6 = None;
        self
    }

    /// Go `migrationEngine`: the engine, else the one whose migration
    /// state map is the only one present.
    pub fn migration_engine(&self) -> KernelRuntimeMapEngine {
        if self.engine != KernelRuntimeMapEngine::Unknown {
            return self.engine;
        }
        match (self.tc_flow_migration_state.is_some(), self.xdp_flow_migration_state.is_some()) {
            (true, false) => KernelRuntimeMapEngine::TC,
            (false, true) => KernelRuntimeMapEngine::XDP,
            _ => KernelRuntimeMapEngine::Unknown,
        }
    }
}

/// Go `kernelRuntimeMapRefsEqual`: the same maps (by identity) and engine.
pub fn kernel_runtime_map_refs_equal(a: &KernelRuntimeMapRefs<'_>, b: &KernelRuntimeMapRefs<'_>) -> bool {
    a.ids() == b.ids()
}

/// Second handles of a runtime's maps (Go's cloned `kernelRuntimeMapRefs`).
#[derive(Debug, Default)]
pub struct KernelRuntimeMapClones {
    pub engine: KernelRuntimeMapEngine,
    pub maps: [Option<Map>; 17],
}

impl KernelRuntimeMapClones {
    /// The clones as refs.
    pub fn refs(&self) -> KernelRuntimeMapRefs<'_> {
        let m = |i: usize| self.maps[i].as_ref();
        KernelRuntimeMapRefs {
            engine: self.engine,
            rules_v4: m(0),
            rules_v6: m(1),
            flows_v4: m(2),
            flows_v6: m(3),
            flows_old_v4: m(4),
            flows_old_v6: m(5),
            nat_v4: m(6),
            nat_v6: m(7),
            nat_old_v4: m(8),
            nat_old_v6: m(9),
            nat_peers_v4: m(10),
            nat_peers_v6: m(11),
            nat_peers_old_v4: m(12),
            nat_peers_old_v6: m(13),
            occupancy: m(14),
            tc_flow_migration_state: m(15),
            xdp_flow_migration_state: m(16),
        }
    }
}

/// Go `kernelRuntimeMapSnapshot`: second handles of a runtime's maps, so
/// that long walks run without the runtime's lock while a reconcile may
/// close the collection. Dropping it is Go's `Close`.
#[derive(Debug, Default)]
pub struct KernelRuntimeMapSnapshot {
    /// The identity of the refs the snapshot was taken from (Go `source`).
    pub source: KernelRuntimeMapRefIds,
    pub clones: KernelRuntimeMapClones,
    pub stats: Option<Map>,
    pub diag: Option<Map>,
}

impl KernelRuntimeMapSnapshot {
    /// Go `snapshot.refs`.
    pub fn refs(&self) -> KernelRuntimeMapRefs<'_> {
        self.clones.refs()
    }

    /// Go `snapshot.stats`.
    pub fn stats(&self) -> Option<&Map> {
        self.stats.as_ref()
    }

    /// Go `snapshot.diag`.
    pub fn diag(&self) -> Option<&Map> {
        self.diag.as_ref()
    }
}

/// Go `cloneKernelRuntimeMap`.
pub fn clone_kernel_runtime_map(m: Option<&Map>, label: &str) -> Result<Option<Map>> {
    let Some(m) = m else { return Ok(None) };
    m.try_clone().map(Some).map_err(|err| anyhow::Error::from(err).context(format!("clone {label}")))
}

/// The labels Go's `cloneKernelRuntimeMapRefs` names each map by, in the
/// order of [`KernelRuntimeMapRefs::all`].
const KERNEL_RUNTIME_MAP_CLONE_LABELS: [&str; 17] = [
    KERNEL_RULES_MAP_NAME_V4,
    KERNEL_RULES_MAP_NAME_V6,
    KERNEL_FLOWS_MAP_NAME_V4,
    KERNEL_FLOWS_MAP_NAME_V6,
    KERNEL_TC_FLOWS_OLD_MAP_NAME_V4,
    KERNEL_TC_FLOWS_OLD_MAP_NAME_V6,
    KERNEL_NAT_PORTS_MAP_NAME_V4,
    KERNEL_NAT_PORTS_MAP_NAME_V6,
    KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
    KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
    KERNEL_NAT_PEERS_MAP_NAME_V4,
    KERNEL_NAT_PEERS_MAP_NAME_V6,
    KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4,
    KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6,
    KERNEL_OCCUPANCY_MAP_NAME,
    KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME,
    KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME,
];

/// Go `cloneKernelRuntimeMapRefs` (the clones made before an error close
/// with it).
pub fn clone_kernel_runtime_map_refs(refs: &KernelRuntimeMapRefs<'_>) -> Result<KernelRuntimeMapClones> {
    let mut clones = KernelRuntimeMapClones { engine: refs.engine, ..Default::default() };
    for (i, m) in refs.all().into_iter().enumerate() {
        clones.maps[i] = clone_kernel_runtime_map(m, KERNEL_RUNTIME_MAP_CLONE_LABELS[i])?;
    }
    Ok(clones)
}

/// Go `snapshotKernelRuntimeMaps`: second handles of the collection's
/// runtime maps, and of its stats and diag maps when asked.
pub fn snapshot_kernel_runtime_maps(coll: Option<&Collection>, clone_stats: bool, clone_diag: bool) -> Result<KernelRuntimeMapSnapshot> {
    let source = kernel_runtime_map_refs_from_collection(coll);
    let mut snapshot = KernelRuntimeMapSnapshot { source: source.ids(), clones: clone_kernel_runtime_map_refs(&source)?, ..Default::default() };
    if clone_stats {
        snapshot.stats = clone_kernel_runtime_map(snapshot_collection_map(coll, KERNEL_STATS_MAP_NAME), KERNEL_STATS_MAP_NAME)?;
    }
    if clone_diag {
        snapshot.diag = clone_kernel_runtime_map(snapshot_collection_map(coll, KERNEL_DIAG_MAP_NAME), KERNEL_DIAG_MAP_NAME)?;
    }
    Ok(snapshot)
}

/// Go `snapshotCollectionMap`.
pub fn snapshot_collection_map<'a>(coll: Option<&'a Collection>, name: &str) -> Option<&'a Map> {
    coll?.maps.get(name)
}

// ---- the TC engine's view ----

impl LinuxKernelRuleRuntime {
    /// Go `(*linuxKernelRuleRuntime).snapshotRuntimeViewWithForce`.
    pub fn snapshot_runtime_view_with_force(&self, force: bool) -> KernelEngineRuntimeView {
        let now = GoTime::now();
        self.ensure_availability_initialized();
        let mut st = self.state.lock();
        let (available, reason) = st.current_availability_locked_with_force(&now, force);
        let runtime_available = st.available;
        let runtime_available_reason = st.available_reason.clone();
        let pressure = st.pressure_state.clone();
        let actual = st.current_map_capacities_locked();
        let counts = st.current_runtime_map_counts_locked_with_force(&now, force);
        let conf = st.conf.clone();
        let ipv6_wanted = kernel_ipv6_maps_wanted(conf.kernel_ipv6_maps, kernel_prepared_rules_include_ipv6(&st.prepared_rules));
        let degraded = tc_kernel_runtime_degraded_state(
            st.prepared_rules.len() as i64,
            &actual,
            &counts,
            conf.rules_map_limit,
            conf.flows_map_limit,
            conf.nat_map_limit,
            prepared_kernel_rules_need_egress_nat_auto_map_floors(&st.prepared_rules),
            ipv6_wanted,
            &st.degraded_source,
        );
        let memory_hold = kernel_runtime_degraded_memory_hold(st.coll.as_deref(), &actual, &degraded, true);
        st.observability.update_degraded(degraded.active, &now);
        let obs = st.observability.snapshot();

        let mut view = KernelEngineRuntimeView {
            name: KERNEL_ENGINE_TC.to_string(),
            available,
            available_reason: reason,
            degraded: degraded.active,
            degraded_reason: kernel_runtime_degraded_reason_with_memory(degraded.reason, memory_hold.as_ref()),
            map_growth_memory_pressure: memory_hold.is_some(),
            loaded: st.coll.is_some(),
            ipv6_maps: st.coll.as_deref().and_then(kernel_collection_ipv6_maps_sized).unwrap_or(false),
            ipv6_maps_growth_ready: kernel_runtime_ipv6_maps_growth_ready(st.coll.as_deref(), &actual, ipv6_wanted),
            map_growth_backoff: kernel_map_growth_waits(st.map_growth_retry_at.as_ref(), &now),
            active_entries: st.prepared_rules.len() as i64,
            attachments: st.attachments.len() as i64,
            rules_map_capacity: actual.rules,
            flows_map_capacity: actual.flows,
            nat_map_capacity: actual.nat_ports,
            nat_port_min: conf.nat_port_min,
            nat_port_max: conf.nat_port_max,
            last_reconcile_mode: st.last_reconcile_mode.clone(),
            traffic_stats: conf.enable_traffic_stats,
            flow_cache: conf.enable_flow_cache,
            flow_cache_disabled_by: conf.flow_cache_disabled_by.clone(),
            diagnostics: conf.enable_diagnostics,
            diagnostics_verbose: conf.enable_diag_verbose,
            tcp_established_idle_timeout_mode: st.tcp_idle_timeout.mode().to_string(),
            tcp_established_idle_timeout_seconds: st.tcp_idle_timeout.effective_timeout_seconds(),
            tcp_established_idle_timeout_auto_tier: st.tcp_idle_timeout.auto_tier_name().to_string(),
            ..Default::default()
        };
        apply_kernel_runtime_pressure_view(&mut view, &pressure);
        apply_kernel_runtime_observability_view(&mut view, &obs);
        let attachments = st.attachments.clone();
        let coll = st.coll.clone();
        let mode = st.attachment_mode;
        let attachment_rule_sets = effective_kernel_attachment_rule_sets(&st.prepared_rules, &st.attachment_rule_sets);
        let expected_attachments = {
            let mut programs = kernel_attachment_programs_for_prepared_rules(
                coll.as_deref(),
                &st.prepared_rules,
                mode,
                mode == KernelTCAttachmentProgramMode::PipelineV4,
            );
            if let Some(coll) = coll.as_deref() {
                st.complete_attachment_programs(&mut programs, coll);
            }
            expected_kernel_attachments(&desired_kernel_attachment_plans_for_rule_sets(&attachment_rule_sets, &programs))
        };
        let map_snapshot = snapshot_kernel_runtime_maps(coll.as_deref(), false, true);
        drop(st);

        view.attachments = attachments.len() as i64;
        view.attachment_summary = describe_kernel_attachments(&attachments);
        view.attachment_mode = tc_attachment_mode(&attachments, mode);
        view.attachment_api = tc_attachment_api(&attachments).to_string();
        view.attachments_healthy = if !attachment_rule_sets.has_targets() {
            true
        } else {
            kernel_expected_attachments_healthy(
                &expected_attachments,
                attachments.len(),
                &kernel_attachment_observations(&kernel_attachment_keys(&expected_attachments), &attachments),
            )
        };
        {
            let mut st = self.state.lock();
            st.observability.observe_attachments_healthy(view.attachments_healthy, &now);
            apply_kernel_runtime_observability_view(&mut view, &st.observability.snapshot());
        }

        finish_kernel_runtime_view_maps(
            &mut view,
            &now,
            force,
            counts,
            &map_snapshot,
            true,
            &pressure,
            runtime_available,
            &runtime_available_reason,
            |now, refs, counts| count_tc_kernel_runtime_map_entry_details(now, refs, counts, true),
            |source, counts| self.update_runtime_map_count_cache(source, counts),
        );
        // `coll` kept the source maps alive until the cache update compared
        // their identity.
        drop(coll);
        view
    }

    /// Go `(*linuxKernelRuleRuntime).updateRuntimeMapCountCache`: stores
    /// counts sampled from `source` unless the collection changed
    /// meanwhile.
    pub fn update_runtime_map_count_cache(&self, source: &KernelRuntimeMapRefIds, counts: &KernelRuntimeMapCountSnapshot) {
        let mut st = self.state.lock();
        if *source == kernel_runtime_map_refs_from_collection(st.coll.as_deref()).ids() {
            st.runtime_map_counts = counts.clone();
        }
    }
}

impl KernelEngineRuntimeViewer for LinuxKernelRuleRuntime {
    fn snapshot_runtime_view_with_force(&self, force: bool) -> KernelEngineRuntimeView {
        LinuxKernelRuleRuntime::snapshot_runtime_view_with_force(self, force)
    }
}

/// The part of Go's `snapshotRuntimeViewWithForce` both engines run after
/// releasing their lock: the cached counts, then (when the map snapshot
/// worked) detailed counts if the cached details are stale, the per-family
/// breakdown, the diagnostics and, when forced, pressure and availability
/// from the fresh sample. `count_details` is the engine's detail counter,
/// `update_cache` its `updateRuntimeMapCountCache`.
#[allow(clippy::too_many_arguments)]
pub fn finish_kernel_runtime_view_maps(
    view: &mut KernelEngineRuntimeView,
    now: &GoTime,
    force: bool,
    mut counts: KernelRuntimeMapCountSnapshot,
    map_snapshot: &Result<KernelRuntimeMapSnapshot>,
    include_nat: bool,
    pressure: &KernelRuntimePressureState,
    runtime_available: bool,
    runtime_available_reason: &str,
    count_details: impl FnOnce(&GoTime, &KernelRuntimeMapRefs<'_>, KernelRuntimeMapCountSnapshot) -> KernelRuntimeMapCountSnapshot,
    update_cache: impl FnOnce(&KernelRuntimeMapRefIds, &KernelRuntimeMapCountSnapshot),
) {
    apply_kernel_runtime_map_counts(view, &counts, include_nat);
    match map_snapshot {
        Ok(snapshot) => {
            let refs = snapshot.refs();
            if !counts.details_fresh(now) {
                counts = count_details(now, &refs, counts);
                update_cache(&snapshot.source, &counts);
            }
            apply_kernel_runtime_map_counts(view, &counts, include_nat);
            apply_kernel_runtime_map_breakdown(view, &refs, &counts, include_nat);
            apply_kernel_runtime_diag_view(view, &snapshot_kernel_runtime_diag_from_map(snapshot.diag()));
            if force {
                let forced = kernel_runtime_pressure_state_for_runtime_view(&kernel_runtime_pressure_level(pressure), &refs, &counts, include_nat);
                override_kernel_runtime_pressure_view(view, &forced);
                override_kernel_runtime_availability_view(view, runtime_available, runtime_available_reason, &forced);
            }
        }
        Err(err) => {
            if go_trim_space(&view.diag_snapshot_error).is_empty() {
                view.diag_snapshot_error = format!("{err:#}");
            }
        }
    }
}

/// Go `applyKernelRuntimePressureView`.
pub fn apply_kernel_runtime_pressure_view(view: &mut KernelEngineRuntimeView, pressure: &KernelRuntimePressureState) {
    let level = kernel_runtime_pressure_level(pressure);
    if !level.active() {
        return;
    }
    view.pressure_active = true;
    view.pressure_level = level.as_str().to_string();
    view.pressure_reason = kernel_runtime_pressure_reason(pressure);
}

/// Go `overrideKernelRuntimePressureView`.
pub fn override_kernel_runtime_pressure_view(view: &mut KernelEngineRuntimeView, pressure: &KernelRuntimePressureState) {
    view.pressure_active = false;
    view.pressure_level = String::new();
    view.pressure_reason = String::new();
    apply_kernel_runtime_pressure_view(view, pressure);
}

/// Go `overrideKernelRuntimeAvailabilityView`: the runtime's availability,
/// blocked while the maps are full.
pub fn override_kernel_runtime_availability_view(
    view: &mut KernelEngineRuntimeView,
    runtime_available: bool,
    runtime_reason: &str,
    pressure: &KernelRuntimePressureState,
) {
    view.available = runtime_available;
    view.available_reason = runtime_reason.to_string();
    if runtime_available && kernel_runtime_pressure_level(pressure).blocks_kernel_availability() {
        view.available = false;
        view.available_reason = kernel_runtime_pressure_reason(pressure);
    }
}

/// Go `kernelRuntimePressureStateForRuntimeView`.
pub fn kernel_runtime_pressure_state_for_runtime_view(
    previous_level: &KernelRuntimePressureLevel,
    refs: &KernelRuntimeMapRefs<'_>,
    counts: &KernelRuntimeMapCountSnapshot,
    include_nat: bool,
) -> KernelRuntimePressureState {
    build_kernel_runtime_pressure_state_from_detailed_counts(previous_level, refs, counts, include_nat)
}

/// Go `preparedKernelInterfaceRuleSets`: the rules by ingress interface
/// (forward) and by out interface (reply).
pub fn prepared_kernel_interface_rule_sets(prepared: &[PreparedKernelRule]) -> (BTreeMap<i64, Vec<i64>>, BTreeMap<i64, Vec<i64>>) {
    let mut forward_if_rules: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    let mut reply_if_rules: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    for item in prepared {
        forward_if_rules.entry(item.in_if_index).or_default().push(item.rule.id);
        reply_if_rules.entry(item.out_if_index).or_default().push(item.rule.id);
    }
    (forward_if_rules, reply_if_rules)
}

/// Go `effectiveKernelAttachmentRuleSets`: the stored sets, else the sets
/// the prepared rules give. Sets whose only targets vanished still
/// describe the attachments; the prepared rules would name those
/// interfaces again.
pub fn effective_kernel_attachment_rule_sets(prepared: &[PreparedKernelRule], stored: &KernelAttachmentRuleSets) -> KernelAttachmentRuleSets {
    if stored.has_targets() || !stored.vanished.is_empty() {
        return stored.clone();
    }
    let (forward_if_rules, reply_if_rules) = prepared_kernel_interface_rule_sets(prepared);
    kernel_attachment_rule_sets_for_prepared(&forward_if_rules, &reply_if_rules)
}

/// Go `describeKernelAttachments`: "iface(idx)/program" labels, sorted.
pub fn describe_kernel_attachments(attachments: &[KernelAttachment]) -> String {
    if attachments.is_empty() {
        return "none".to_string();
    }
    let mut labels: Vec<String> = attachments
        .iter()
        .filter_map(|att| att.key())
        .map(|key| format!("{}/{}", kernel_runtime_interface_label(key.link_index), kernel_attachment_program_label(key.handle, key.priority)))
        .collect();
    if labels.is_empty() {
        return format!("{} attachment(s)", attachments.len());
    }
    labels.sort();
    labels.join(", ")
}

/// Go `describeXDPAttachments`.
pub fn describe_xdp_attachments(attachments: &[XdpAttachment]) -> String {
    if attachments.is_empty() {
        return "none".to_string();
    }
    let mut labels: Vec<String> =
        attachments.iter().map(|att| format!("{}({})", kernel_runtime_interface_label(att.ifindex), xdp_attach_flags_label(att.flags))).collect();
    labels.sort();
    labels.join(", ")
}

/// Go `xdpAttachmentMode`: "driver", "generic" or "mixed".
pub fn xdp_attachment_mode(attachments: &[XdpAttachment]) -> String {
    if attachments.is_empty() {
        return String::new();
    }
    let mut has_driver = false;
    let mut has_generic = false;
    for att in attachments {
        match att.flags {
            tcnl::XDP_FLAGS_DRV_MODE => has_driver = true,
            tcnl::XDP_FLAGS_SKB_MODE => has_generic = true,
            _ => return "mixed".to_string(),
        }
    }
    match (has_driver, has_generic) {
        (true, true) => "mixed",
        (true, false) => "driver",
        (false, true) => "generic",
        (false, false) => "",
    }
    .to_string()
}

/// Go `tcAttachmentAPI`: how the core programs are attached, "tcx" or
/// "cls_bpf".
pub fn tc_attachment_api(attachments: &[KernelAttachment]) -> &'static str {
    match attachments.iter().find_map(|att| att.key()) {
        Some(key) if key.tcx => "tcx",
        Some(_) => "cls_bpf",
        None => "",
    }
}

/// Go `tcAttachmentMode`.
pub fn tc_attachment_mode(attachments: &[KernelAttachment], mode: KernelTCAttachmentProgramMode) -> String {
    if attachments.is_empty() {
        return String::new();
    }
    match mode {
        KernelTCAttachmentProgramMode::Legacy | KernelTCAttachmentProgramMode::DispatchV4 => mode.as_str().to_string(),
        _ => String::new(),
    }
}

// ---- interface labels ----

/// Go `kernelRuntimeInterfaceLabelCacheEntry`.
#[derive(Debug, Clone)]
pub struct KernelRuntimeInterfaceLabelCacheEntry {
    pub label: String,
    pub sampled_at: GoTime,
}

/// Go `kernelRuntimeInterfaceLabelCache` (a `sync.Map`).
pub static KERNEL_RUNTIME_INTERFACE_LABEL_CACHE: Mutex<BTreeMap<i64, KernelRuntimeInterfaceLabelCacheEntry>> = Mutex::new(BTreeMap::new());
static KERNEL_RUNTIME_INTERFACE_LABEL_CACHE_STORES: AtomicU64 = AtomicU64::new(0);

/// Go `kernelRuntimeInterfaceLabel`: "name(index)", cached for 30 s, or
/// "ifindex=N" when the interface is gone.
pub fn kernel_runtime_interface_label(ifindex: i64) -> String {
    if ifindex <= 0 {
        return format!("ifindex={ifindex}");
    }
    let now = GoTime::now();
    if let Some(entry) = KERNEL_RUNTIME_INTERFACE_LABEL_CACHE.lock().get(&ifindex) {
        if now.sub(&entry.sampled_at) < KERNEL_RUNTIME_INTERFACE_LABEL_CACHE_TTL {
            return entry.label.clone();
        }
    }
    let link = match netlink::link_by_index(ifindex as i32) {
        Ok(link) => link,
        Err(_) => {
            KERNEL_RUNTIME_INTERFACE_LABEL_CACHE.lock().remove(&ifindex);
            return format!("ifindex={ifindex}");
        }
    };
    let label = format!("{}({ifindex})", link.attrs().name);
    KERNEL_RUNTIME_INTERFACE_LABEL_CACHE
        .lock()
        .insert(ifindex, KernelRuntimeInterfaceLabelCacheEntry { label: label.clone(), sampled_at: now.clone() });
    if (KERNEL_RUNTIME_INTERFACE_LABEL_CACHE_STORES.fetch_add(1, Ordering::SeqCst) + 1) % KERNEL_RUNTIME_INTERFACE_CACHE_PRUNE_EVERY == 0 {
        prune_kernel_runtime_interface_label_cache(&now);
    }
    label
}

/// Go `pruneKernelRuntimeInterfaceLabelCache`: drops the expired labels.
pub fn prune_kernel_runtime_interface_label_cache(now: &GoTime) {
    KERNEL_RUNTIME_INTERFACE_LABEL_CACHE.lock().retain(|_, entry| now.sub(&entry.sampled_at) < KERNEL_RUNTIME_INTERFACE_LABEL_CACHE_TTL);
}

/// Go `kernelAttachmentProgramLabel`: the core program a filter position
/// holds.
pub fn kernel_attachment_program_label(handle: u32, priority: u16) -> String {
    let h = |minor: u16| tcnl::make_handle(0, minor);
    if handle == h(KERNEL_FLOW_CACHE_FILTER_HANDLE) && priority == KERNEL_FLOW_CACHE_FILTER_PRIO {
        "flow_cache".to_string()
    } else if handle == h(crate::kernel_nptv6_linux::KERNEL_NPTV6_FILTER_HANDLE) && priority == crate::kernel_nptv6_linux::KERNEL_NPTV6_FILTER_PRIO {
        "nptv6".to_string()
    } else if handle == h(crate::kernel_local_listener_linux::KERNEL_LOCAL_LISTENER_FILTER_HANDLE)
        && priority == crate::kernel_local_listener_linux::KERNEL_LOCAL_LISTENER_FILTER_PRIO
    {
        "local_listener_reply".to_string()
    } else if handle == h(KERNEL_FORWARD_FILTER_HANDLE) || priority == KERNEL_FORWARD_FILTER_PRIO {
        "forward".to_string()
    } else if handle == h(KERNEL_FORWARD_FILTER_HANDLE_V6) || priority == KERNEL_FORWARD_FILTER_PRIO_V6 {
        "forward_v6".to_string()
    } else if handle == h(KERNEL_REPLY_FILTER_HANDLE) || priority == KERNEL_REPLY_FILTER_PRIO {
        "reply".to_string()
    } else if handle == h(KERNEL_REPLY_FILTER_HANDLE_V6) || priority == KERNEL_REPLY_FILTER_PRIO_V6 {
        "reply_v6".to_string()
    } else {
        format!("handle={handle}")
    }
}

// ---- attachment health ----

/// Go `kernelAttachmentExpectation`: the program a position should run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelAttachmentExpectation {
    pub key: KernelAttachmentKey,
    pub name: String,
    pub program_id: i64,
}

/// Go `kernelAttachmentObservation`: what the kernel runs at a position.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelAttachmentObservation {
    pub present: bool,
    pub is_bpf: bool,
    pub name: String,
    pub program_id: i64,
    pub direct_action: bool,
}

/// Go `expectedKernelAttachmentIdentity`.
pub fn expected_kernel_attachment_identity(name: &str, prog: Option<&veer_ebpf::Program>) -> KernelAttachmentExpectation {
    KernelAttachmentExpectation { name: name.to_string(), program_id: kernel_program_id(prog) as i64, ..Default::default() }
}

/// Go `kernelAttachmentExpectationForPlan`.
pub fn kernel_attachment_expectation_for_plan(plan: &KernelAttachmentPlan<'_>) -> KernelAttachmentExpectation {
    let mut item = expected_kernel_attachment_identity(plan.name, plan.prog);
    item.key = plan.key;
    item
}

/// Go `expectedKernelAttachments`.
pub fn expected_kernel_attachments(plans: &[KernelAttachmentPlan<'_>]) -> Vec<KernelAttachmentExpectation> {
    plans.iter().map(kernel_attachment_expectation_for_plan).collect()
}

/// Go `kernelAttachmentKeys`.
pub fn kernel_attachment_keys(expected: &[KernelAttachmentExpectation]) -> Vec<KernelAttachmentKey> {
    expected.iter().map(|item| item.key).collect()
}

/// Go `expectedKernelAttachmentsForRuleSets`: the expectations of the
/// plans for `sets`. `complete` is the runtime's
/// `completeAttachmentPrograms` (called with a collection only).
pub fn expected_kernel_attachments_for_rule_sets(
    coll: Option<&Collection>,
    prepared: &[PreparedKernelRule],
    sets: &KernelAttachmentRuleSets,
    mode: KernelTCAttachmentProgramMode,
    complete: &dyn Fn(&mut KernelAttachmentPrograms<'_>, &Collection),
) -> Vec<KernelAttachmentExpectation> {
    let mut programs = kernel_attachment_programs_for_prepared_rules(coll, prepared, mode, mode == KernelTCAttachmentProgramMode::PipelineV4);
    if let Some(coll) = coll {
        complete(&mut programs, coll);
    }
    expected_kernel_attachments(&desired_kernel_attachment_plans_for_rule_sets(sets, &programs))
}

/// Go `kernelAttachmentObservationMatchesExpectation`: present, BPF,
/// direct action, and the same program by id and name where both are
/// known.
pub fn kernel_attachment_observation_matches_expectation(observed: &KernelAttachmentObservation, expected: &KernelAttachmentExpectation) -> bool {
    if !observed.present || !observed.is_bpf || !observed.direct_action {
        return false;
    }
    if expected.program_id > 0 && observed.program_id > 0 && observed.program_id != expected.program_id {
        return false;
    }
    let (expected_name, observed_name) = (go_trim_space(&expected.name), go_trim_space(&observed.name));
    if !expected_name.is_empty() && !observed_name.is_empty() && observed.name != expected.name {
        return false;
    }
    true
}

/// Go `kernelExpectedAttachmentsHealthy`.
pub fn kernel_expected_attachments_healthy(
    expected: &[KernelAttachmentExpectation],
    attachment_count: usize,
    observed: &BTreeMap<KernelAttachmentKey, KernelAttachmentObservation>,
) -> bool {
    if expected.len() > attachment_count {
        return false;
    }
    let missing = KernelAttachmentObservation::default();
    expected.iter().all(|item| kernel_attachment_observation_matches_expectation(observed.get(&item.key).unwrap_or(&missing), item))
}

/// Go `kernelAttachmentObservations`: reads the attached state of the
/// positions in `keys`. A tcx position is identified through the link of
/// its attachment; cls_bpf positions through a filter dump per interface
/// and parent.
pub fn kernel_attachment_observations(
    keys: &[KernelAttachmentKey],
    attachments: &[KernelAttachment],
) -> BTreeMap<KernelAttachmentKey, KernelAttachmentObservation> {
    let mut observed = BTreeMap::new();
    if keys.is_empty() {
        return observed;
    }
    for (key, program_id) in observe_kernel_tcx_attachments(keys, attachments) {
        observed.insert(
            key,
            KernelAttachmentObservation { present: true, is_bpf: true, program_id: program_id as i64, direct_action: true, ..Default::default() },
        );
    }

    let mut grouped: BTreeMap<(i64, u32), BTreeSet<KernelAttachmentKey>> = BTreeMap::new();
    for key in keys.iter().filter(|key| !key.tcx) {
        grouped.entry((key.link_index, key.parent)).or_default().insert(*key);
    }
    for ((link_index, parent), expected) in grouped {
        let Ok(filters) = tcnl::filter_list(link_index as i32, parent) else { continue };
        for filter in filters {
            let key = KernelAttachmentKey {
                link_index: filter.link_index as i64,
                parent: filter.parent,
                priority: filter.priority,
                handle: filter.handle,
                tcx: false,
            };
            if !expected.contains(&key) {
                continue;
            }
            let mut item = KernelAttachmentObservation { present: true, ..Default::default() };
            if let Some(bpf) = &filter.bpf {
                item.is_bpf = true;
                item.name = go_trim_space(&bpf.name).to_string();
                item.program_id = bpf.id as i64;
                item.direct_action = bpf.direct_action;
            }
            observed.insert(key, item);
        }
    }
    observed
}

/// Go `kernelAttachmentsHealthyForRuleSets`.
pub fn kernel_attachments_healthy_for_rule_sets(
    sets: &KernelAttachmentRuleSets,
    attachments: &[KernelAttachment],
    programs: &KernelAttachmentPrograms<'_>,
) -> bool {
    let expected = expected_kernel_attachments(&desired_kernel_attachment_plans_for_rule_sets(sets, programs));
    kernel_expected_attachments_healthy(&expected, attachments.len(), &kernel_attachment_observations(&kernel_attachment_keys(&expected), attachments))
}

/// Go `xdpAttachmentsHealthy`: every attachment is on a required interface
/// and still runs the program.
pub fn xdp_attachments_healthy(required_if_indices: &[i64], attachments: &[XdpAttachment], program_id: u32) -> bool {
    if required_if_indices.len() > attachments.len() {
        return false;
    }
    let required: BTreeSet<i64> = required_if_indices.iter().copied().collect();
    attachments.iter().all(|att| required.contains(&att.ifindex) && xdp_attachment_exists(att, program_id))
}

// ---- counting entries ----

/// Go `kernelRuntimeBatchLookupSupport`: whether batch lookups work, by
/// map type, learned once per process.
static KERNEL_RUNTIME_BATCH_LOOKUP_SUPPORT: Mutex<BTreeMap<u32, bool>> = Mutex::new(BTreeMap::new());

/// Go `kernelRuntimeBatchLookupSupportForType`: (supported, known).
pub fn kernel_runtime_batch_lookup_support_for_type(map_type: MapType) -> (bool, bool) {
    match KERNEL_RUNTIME_BATCH_LOOKUP_SUPPORT.lock().get(&map_type.0) {
        Some(&supported) => (supported, true),
        None => (false, false),
    }
}

fn store_batch_lookup_support(map_type: MapType, supported: bool) {
    KERNEL_RUNTIME_BATCH_LOOKUP_SUPPORT.lock().insert(map_type.0, supported);
}

/// Go `countTCRuleMapEntries` and its siblings: walks a map with typed
/// entries (the walk fails on a layout mismatch, as Go's decode did).
fn count_iterate<K: Pod, V: Pod>(m: Option<&Map>) -> Result<i64> {
    let Some(m) = m else { return Ok(0) };
    let mut iter = m.iterate();
    let mut count = 0;
    while iter.next::<K, V>().is_some() {
        count += 1;
    }
    match iter.into_err() {
        Some(err) => Err(err.into()),
        None => Ok(count),
    }
}

// The rule counters run on every pressure sample (each maintenance pass).
// Go walked the rule maps one key at a time, two syscalls per rule; they
// are hash maps, so a batch count reads them in one or a few calls and
// walks only where the kernel has no batch lookup.

/// Go `countTCRuleMapEntries`.
pub fn count_tc_rule_map_entries(m: Option<&Map>) -> Result<i64> {
    count_kernel_runtime_map_entries_exact::<TcRuleKeyV4, TcRuleValueV4>(m)
}

/// Go `countTCRuleMapEntriesV6`.
pub fn count_tc_rule_map_entries_v6(m: Option<&Map>) -> Result<i64> {
    count_kernel_runtime_map_entries_exact::<TcRuleKeyV6, TcRuleValueV6>(m)
}

/// Go `countXDPRuleMapEntries`.
pub fn count_xdp_rule_map_entries(m: Option<&Map>) -> Result<i64> {
    count_kernel_runtime_map_entries_exact::<TcRuleKeyV4, XdpRuleValueV4>(m)
}

/// Go `countXDPRuleMapEntriesV6`.
pub fn count_xdp_rule_map_entries_v6(m: Option<&Map>) -> Result<i64> {
    count_kernel_runtime_map_entries_exact::<TcRuleKeyV6, XdpRuleValueV6>(m)
}

/// Go `visitKernelRuntimeMapValuesBatch`: counts a map's entries in
/// batches and passes each value to `visit`. Returns (count, supported,
/// result); supported is false when the kernel has no batch lookup for the
/// map.
fn visit_kernel_runtime_map_values_batch<K: Pod, V: Pod>(m: &Map, visit: impl FnMut(&V)) -> (i64, bool, Result<()>) {
    visit_kernel_runtime_map_values_batch_from::<K, V>(m, KERNEL_RUNTIME_MAP_COUNT_FIRST_BATCH, visit)
}

/// [`visit_kernel_runtime_map_values_batch`] from a first batch of `first`
/// entries.
fn visit_kernel_runtime_map_values_batch_from<K: Pod, V: Pod>(m: &Map, first: usize, mut visit: impl FnMut(&V)) -> (i64, bool, Result<()>) {
    let mut cursor = MapBatchCursor::default();
    let mut size = first.clamp(1, KERNEL_RUNTIME_MAP_COUNT_BATCH_SIZE);
    let mut keys = vec![veer_ebpf::pod::zeroed::<K>(); size];
    let mut values = vec![veer_ebpf::pod::zeroed::<V>(); size];
    let mut count = 0;
    loop {
        let (n, result) = m.batch_lookup(&mut cursor, &mut keys, &mut values);
        let at_end = match result {
            Ok(()) => false,
            Err(err) if err.is_key_not_exist() => true,
            // A hash bucket holds more entries than the batch: the kernel
            // copied none and left the cursor on that bucket, so a larger
            // batch takes it from there.
            Err(err) if n == 0 && err.raw_os_error() == Some(veer_ebpf::error::libc_errno::ENOSPC) && size < KERNEL_RUNTIME_MAP_COUNT_BATCH_SIZE => {
                size = (size * 4).min(KERNEL_RUNTIME_MAP_COUNT_BATCH_SIZE);
                keys.resize(size, veer_ebpf::pod::zeroed::<K>());
                values.resize(size, veer_ebpf::pod::zeroed::<V>());
                continue;
            }
            Err(err) => {
                if count == 0 && err.is_not_supported() {
                    return (0, false, Ok(()));
                }
                return (0, true, Err(err.into()));
            }
        };
        count += n as i64;
        values[..n].iter().for_each(&mut visit);
        if n == 0 || at_end {
            return (count, true, Ok(()));
        }
        if n == size && size < KERNEL_RUNTIME_MAP_COUNT_BATCH_SIZE {
            size = (size * 4).min(KERNEL_RUNTIME_MAP_COUNT_BATCH_SIZE);
            keys.resize(size, veer_ebpf::pod::zeroed::<K>());
            values.resize(size, veer_ebpf::pod::zeroed::<V>());
        }
    }
}

/// Go `countKernelRuntimeMapEntriesBatch`.
fn count_kernel_runtime_map_entries_batch<K: Pod, V: Pod>(m: &Map) -> (i64, bool, Result<()>) {
    visit_kernel_runtime_map_values_batch::<K, V>(m, |_| {})
}

/// Go's batch-then-iterate counters (`countXDPFlowMapEntries`,
/// `countKernelFlowMapEntries(V6)`, `countKernelRuntimeMapEntriesExact`):
/// a batch count where the map type supports it, else a walk. `iterate`
/// is the walk; `what` names the map in the combined error. Go's flow
/// counters took a batch call the kernel did not support for a count of
/// 0; here every counter falls back to the walk then.
fn count_batch_then_iterate(
    m: &Map,
    batch: impl FnOnce(&Map) -> (i64, bool, Result<()>),
    iterate: impl FnOnce(&Map) -> Result<i64>,
    what: &str,
) -> Result<i64> {
    let mut batch_err = None;
    let (supported, known) = kernel_runtime_batch_lookup_support_for_type(m.map_type());
    if !known || supported {
        let (count, supported, result) = batch(m);
        match result {
            Ok(()) if supported => {
                store_batch_lookup_support(m.map_type(), true);
                return Ok(count);
            }
            Ok(()) => store_batch_lookup_support(m.map_type(), false),
            Err(err) => batch_err = Some(err),
        }
    }
    match iterate(m) {
        Ok(count) => Ok(count),
        Err(err) => match batch_err {
            Some(batch_err) => Err(anyhow!("count {what} entries: batch lookup failed: {batch_err:#}; iterate fallback failed: {err:#}")),
            None => Err(err),
        },
    }
}

/// Go `countXDPFlowMapEntries`.
pub fn count_xdp_flow_map_entries(m: &Map) -> Result<i64> {
    count_batch_then_iterate(
        m,
        count_kernel_runtime_map_entries_batch::<TcFlowKeyV4, XdpFlowValueV4>,
        |m| count_iterate::<TcFlowKeyV4, XdpFlowValueV4>(Some(m)),
        "xdp flow map",
    )
}

/// Go `countKernelFlowMapEntries`.
pub fn count_kernel_flow_map_entries(m: &Map) -> Result<i64> {
    count_batch_then_iterate(
        m,
        count_kernel_runtime_map_entries_batch::<TcFlowKeyV4, TcFlowValueV4>,
        |m| count_iterate::<TcFlowKeyV4, TcFlowValueV4>(Some(m)),
        "kernel flow map",
    )
}

/// Adds the live flows of a TC IPv4 flow map to `out` by terminal-table
/// index: the entries that carry a terminal and count toward the rules'
/// live connections (docs/DEVICES.md 7.4). A batch walk where the kernel
/// has batch lookups, else a key-by-key walk.
pub fn count_tc_flows_by_terminal(m: &Map, out: &mut BTreeMap<u32, u64>) -> Result<()> {
    fn note(out: &mut BTreeMap<u32, u64>, value: &TcFlowValueV4) {
        if value.terminal != 0 && crate::kernel_runtime_stats_linux::kernel_flow_counts_toward_live_gauge(value) {
            *out.entry(value.terminal).or_default() += 1;
        }
    }
    let mut batch_err = None;
    let (supported, known) = kernel_runtime_batch_lookup_support_for_type(m.map_type());
    if !known || supported {
        let mut counted = BTreeMap::new();
        let (_, supported, result) = visit_kernel_runtime_map_values_batch::<TcFlowKeyV4, TcFlowValueV4>(m, |value| note(&mut counted, value));
        match result {
            Ok(()) if supported => {
                store_batch_lookup_support(m.map_type(), true);
                for (terminal, count) in counted {
                    *out.entry(terminal).or_default() += count;
                }
                return Ok(());
            }
            Ok(()) => store_batch_lookup_support(m.map_type(), false),
            Err(err) => batch_err = Some(err),
        }
    }
    let mut counted = BTreeMap::new();
    let mut iter = m.iterate();
    while let Some((_, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
        note(&mut counted, &value);
    }
    if let Some(err) = iter.into_err() {
        return Err(match batch_err {
            Some(batch_err) => anyhow!("count flows by terminal: batch lookup failed: {batch_err:#}; iterate fallback failed: {err:#}"),
            None => anyhow::Error::from(err).context("count flows by terminal"),
        });
    }
    for (terminal, count) in counted {
        *out.entry(terminal).or_default() += count;
    }
    Ok(())
}

/// Go `countKernelFlowMapEntriesV6`: IPv6 flows of either object's layout.
pub fn count_kernel_flow_map_entries_v6(m: &Map) -> Result<i64> {
    count_batch_then_iterate(
        m,
        |m| {
            if m.value_size() as usize == XDP_FLOW_VALUE_V6_SIZE {
                count_kernel_runtime_map_entries_batch::<TcFlowKeyV6, XdpFlowValueV6>(m)
            } else {
                count_kernel_runtime_map_entries_batch::<TcFlowKeyV6, TcFlowValueV6>(m)
            }
        },
        |m| {
            let mut count = 0;
            crate::kernel_runtime_stats_linux::iterate_kernel_flows_v6(m, |_, _| count += 1)?;
            Ok(count)
        },
        "kernel ipv6 flow map",
    )
}

/// Go `kernelNATPortModeCounts`: a nat_ports map's entries, exclusive
/// ones and shared ones (draining included).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelNATPortModeCounts {
    pub exclusive: i64,
    pub shared: i64,
}

/// Go `countKernelNATPortModes`.
pub fn count_kernel_nat_port_modes<K: Pod>(m: Option<&Map>) -> Result<KernelNATPortModeCounts> {
    let mut counts = KernelNATPortModeCounts::default();
    let Some(m) = m else { return Ok(counts) };
    let visit = |counts: &mut KernelNATPortModeCounts, value: &TcNATPortValue| {
        if value.mode == KERNEL_NAT_PORT_EXCLUSIVE {
            counts.exclusive += 1;
        } else {
            counts.shared += 1;
        }
    };
    let mut batch_err = None;
    let (supported, known) = kernel_runtime_batch_lookup_support_for_type(m.map_type());
    if !known || supported {
        let (_, supported, result) = visit_kernel_runtime_map_values_batch::<K, TcNATPortValue>(m, |value| visit(&mut counts, value));
        match result {
            Ok(()) if supported => {
                store_batch_lookup_support(m.map_type(), true);
                return Ok(counts);
            }
            Ok(()) => store_batch_lookup_support(m.map_type(), false),
            Err(err) => batch_err = Some(err),
        }
        counts = KernelNATPortModeCounts::default();
    }
    let mut iter = m.iterate();
    while let Some((_, value)) = iter.next::<K, TcNATPortValue>() {
        visit(&mut counts, &value);
    }
    if let Some(err) = iter.into_err() {
        return Err(match batch_err {
            Some(batch_err) => anyhow!("count kernel nat map entries: batch lookup failed: {batch_err:#}; iterate fallback failed: {err}"),
            None => err.into(),
        });
    }
    Ok(counts)
}

/// Go `countKernelNATMapEntries`: the NAT mappings a nat_ports map holds,
/// its exclusive entries. Its shared and draining entries are ports that
/// the mappings in the NAT peer maps use.
pub fn count_kernel_nat_map_entries(m: Option<&Map>) -> Result<i64> {
    Ok(count_kernel_nat_port_modes::<TcNATPortKeyV4>(m)?.exclusive)
}

/// Go `countKernelNATMapEntriesV6`.
pub fn count_kernel_nat_map_entries_v6(m: Option<&Map>) -> Result<i64> {
    Ok(count_kernel_nat_port_modes::<TcNATPortKeyV6>(m)?.exclusive)
}

/// Go `countKernelRuntimeMapEntriesExact`.
pub fn count_kernel_runtime_map_entries_exact<K: Pod, V: Pod>(m: Option<&Map>) -> Result<i64> {
    let Some(m) = m else { return Ok(0) };
    count_batch_then_iterate(m, count_kernel_runtime_map_entries_batch::<K, V>, |m| count_iterate::<K, V>(Some(m)), "kernel map")
}

/// Go `kernelNATFamilyCounts`: what the NAT maps of one address family
/// hold, over both banks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelNATFamilyCounts {
    pub mappings: i64,
    pub peers: i64,
    pub shared_ports: i64,
    /// Every entry of the active bank's nat_ports map (not in Go).
    pub active_ports: i64,
}

/// Go `countKernelNATFamily`: `ports` and `peers` hold the active bank's
/// map first.
pub fn count_kernel_nat_family<K: Pod, PK: Pod>(ports: &[Option<&Map>], peers: &[Option<&Map>]) -> Result<KernelNATFamilyCounts> {
    let mut out = KernelNATFamilyCounts::default();
    for (bank, &m) in ports.iter().enumerate() {
        let counts = count_kernel_nat_port_modes::<K>(m)?;
        out.mappings += counts.exclusive;
        out.shared_ports += counts.shared;
        if bank == 0 {
            out.active_ports = counts.exclusive + counts.shared;
        }
    }
    for &m in peers {
        let count = count_kernel_runtime_map_entries_exact::<PK, TcNATPeerValue>(m)?;
        out.mappings += count;
        out.peers += count;
    }
    Ok(out)
}

/// Go `countKernelRuntimeNATFamilies`: the IPv4 and IPv6 NAT counts.
pub fn count_kernel_runtime_nat_families(refs: &KernelRuntimeMapRefs<'_>) -> Result<(KernelNATFamilyCounts, KernelNATFamilyCounts)> {
    let v4 = count_kernel_nat_family::<TcNATPortKeyV4, TcNATPeerKeyV4>(&[refs.nat_v4, refs.nat_old_v4], &[refs.nat_peers_v4, refs.nat_peers_old_v4])?;
    let v6 = count_kernel_nat_family::<TcNATPortKeyV6, TcNATPeerKeyV6>(&[refs.nat_v6, refs.nat_old_v6], &[refs.nat_peers_v6, refs.nat_peers_old_v6])?;
    Ok((v4, v6))
}

/// Go `countKernelRuntimeNATEntryDetails`: fills a detail sample's NAT
/// counts, or leaves them as cached and returns false when a map cannot be
/// read.
pub fn count_kernel_runtime_nat_entry_details(refs: &KernelRuntimeMapRefs<'_>, counts: &mut KernelRuntimeMapCountSnapshot) -> bool {
    let Ok((v4, v6)) = count_kernel_runtime_nat_families(refs) else { return false };
    counts.nat_entries_v4 = v4.mappings;
    counts.nat_entries_v6 = v6.mappings;
    counts.nat_peer_entries = v4.peers + v6.peers;
    counts.nat_shared_ports = v4.shared_ports + v6.shared_ports;
    counts.nat_ports_map_entries_v4 = v4.active_ports;
    counts.nat_ports_map_entries_v6 = v6.active_ports;
    if refs.has_nat() {
        counts.nat_entries = v4.mappings + v6.mappings;
    }
    true
}

/// Go `lookupKernelFlowMigrationStateFlags`: (flags, found). A missing
/// entry is flags 0 of a present map; an error comes with Go's
/// `found == true`.
pub fn lookup_kernel_flow_migration_state_flags(m: Option<&Map>) -> Result<(u32, bool)> {
    let Some(m) = m else { return Ok((0, false)) };
    match m.lookup::<u32, u32>(&0) {
        Ok(flags) => Ok((flags, true)),
        Err(err) if err.is_key_not_exist() => Ok((0, true)),
        Err(err) => Err(err.into()),
    }
}

/// Go `kernelRuntimeMapTotalCapacity`.
pub fn kernel_runtime_map_total_capacity(maps: &[Option<&Map>]) -> i64 {
    maps.iter().flatten().map(|m| m.max_entries() as i64).sum()
}

/// Go `kernelRuntimeRuleMapCapacity`.
pub fn kernel_runtime_rule_map_capacity(refs: &KernelRuntimeMapRefs<'_>) -> i64 {
    kernel_runtime_map_total_capacity(&[refs.rules_v4, refs.rules_v6])
}

/// Go `kernelRuntimeTCOldFlowMigrationFlags`: the TC old-bank flags, 0 if
/// they cannot be read.
pub fn kernel_runtime_tc_old_flow_migration_flags(refs: &KernelRuntimeMapRefs<'_>) -> u32 {
    tc_effective_old_flow_migration_flags_from_runtime_map_refs(refs)
        .or_else(|_| tc_old_flow_migration_flags_from_runtime_map_refs(refs))
        .unwrap_or(0)
}

/// Go `kernelRuntimeXDPOldFlowMigrationFlags`.
pub fn kernel_runtime_xdp_old_flow_migration_flags(refs: &KernelRuntimeMapRefs<'_>) -> u32 {
    xdp_effective_old_flow_migration_flags_from_runtime_map_refs(refs)
        .or_else(|_| xdp_old_flow_migration_flags_from_runtime_map_refs(refs))
        .unwrap_or(0)
}

/// Go `kernelRuntimeOldFlowMigrationFlags`: (tc flags, xdp flags).
pub fn kernel_runtime_old_flow_migration_flags(refs: &KernelRuntimeMapRefs<'_>) -> (u32, u32) {
    match refs.migration_engine() {
        KernelRuntimeMapEngine::TC => (kernel_runtime_tc_old_flow_migration_flags(refs), 0),
        KernelRuntimeMapEngine::XDP => (0, kernel_runtime_xdp_old_flow_migration_flags(refs)),
        KernelRuntimeMapEngine::Unknown => (kernel_runtime_tc_old_flow_migration_flags(refs), kernel_runtime_xdp_old_flow_migration_flags(refs)),
    }
}

fn old_bank_capacity_breakdown(refs: &KernelRuntimeMapRefs<'_>, maps: [Option<&Map>; 4]) -> (i64, i64, i64, i64) {
    let (tc_flags, xdp_flags) = kernel_runtime_old_flow_migration_flags(refs);
    let [active_v4, old_v4, active_v6, old_v6] = maps;
    let old_v4_capacity = if tc_flags & TC_FLOW_MIGRATION_FLAG_V4_OLD != 0 || xdp_flags & XDP_FLOW_MIGRATION_FLAG_V4_OLD != 0 {
        kernel_runtime_map_capacity(old_v4)
    } else {
        0
    };
    let old_v6_capacity = if tc_flags & TC_FLOW_MIGRATION_FLAG_V6_OLD != 0 || xdp_flags & XDP_FLOW_MIGRATION_FLAG_V6_OLD != 0 {
        kernel_runtime_map_capacity(old_v6)
    } else {
        0
    };
    (kernel_runtime_map_capacity(active_v4), old_v4_capacity, kernel_runtime_map_capacity(active_v6), old_v6_capacity)
}

/// Go `kernelRuntimeFlowMapCapacityBreakdown`: (active v4, old v4, active
/// v6, old v6); an old bank counts only while it holds migrating flows.
pub fn kernel_runtime_flow_map_capacity_breakdown(refs: &KernelRuntimeMapRefs<'_>) -> (i64, i64, i64, i64) {
    old_bank_capacity_breakdown(refs, [refs.flows_v4, refs.flows_old_v4, refs.flows_v6, refs.flows_old_v6])
}

/// Go `kernelRuntimeFlowMapCapacities`: (v4, v6).
pub fn kernel_runtime_flow_map_capacities(refs: &KernelRuntimeMapRefs<'_>) -> (i64, i64) {
    let (active_v4, old_v4, active_v6, old_v6) = kernel_runtime_flow_map_capacity_breakdown(refs);
    (active_v4 + old_v4, active_v6 + old_v6)
}

/// Go `kernelRuntimeNATMapCapacityBreakdown`.
pub fn kernel_runtime_nat_map_capacity_breakdown(refs: &KernelRuntimeMapRefs<'_>) -> (i64, i64, i64, i64) {
    old_bank_capacity_breakdown(refs, [refs.nat_v4, refs.nat_old_v4, refs.nat_v6, refs.nat_old_v6])
}

/// Go `kernelRuntimeNATMapCapacities`.
pub fn kernel_runtime_nat_map_capacities(refs: &KernelRuntimeMapRefs<'_>) -> (i64, i64) {
    let (active_v4, old_v4, active_v6, old_v6) = kernel_runtime_nat_map_capacity_breakdown(refs);
    (active_v4 + old_v4, active_v6 + old_v6)
}

/// Go `kernelRuntimeFlowMapCapacity`.
pub fn kernel_runtime_flow_map_capacity(refs: &KernelRuntimeMapRefs<'_>) -> i64 {
    let (v4, v6) = kernel_runtime_flow_map_capacities(refs);
    v4 + v6
}

/// Go `kernelRuntimeNATMapCapacity`.
pub fn kernel_runtime_nat_map_capacity(refs: &KernelRuntimeMapRefs<'_>) -> i64 {
    let (v4, v6) = kernel_runtime_nat_map_capacities(refs);
    v4 + v6
}

/// Go `kernelRuntimeMapCapacity`.
pub fn kernel_runtime_map_capacity(m: Option<&Map>) -> i64 {
    m.map(|m| m.max_entries() as i64).unwrap_or(0)
}

/// Go `firstNonNilMap`.
pub fn first_non_nil_map<'a>(maps: &[Option<&'a Map>]) -> Option<&'a Map> {
    maps.iter().flatten().next().copied()
}

/// Go `countKernelRuntimeFlowEntriesExact`: every flow entry of both banks
/// and families.
pub fn count_kernel_runtime_flow_entries_exact(refs: &KernelRuntimeMapRefs<'_>) -> Result<i64> {
    let mut total = 0;
    if let Some(m) = refs.flows_v4 {
        total += count_kernel_runtime_flow_entries_exact_v4(m)?;
    }
    if let Some(m) = refs.flows_v6 {
        total += count_kernel_flow_map_entries_v6(m)?;
    }
    if let Some(m) = refs.flows_old_v4 {
        total += count_kernel_runtime_flow_entries_exact_v4(m)?;
    }
    if let Some(m) = refs.flows_old_v6 {
        total += count_kernel_flow_map_entries_v6(m)?;
    }
    Ok(total)
}

/// Go `countKernelRuntimeFlowEntriesExactV4`: an IPv4 flow map of either
/// layout.
pub fn count_kernel_runtime_flow_entries_exact_v4(m: &Map) -> Result<i64> {
    let kernel_err = match count_kernel_flow_map_entries(m) {
        Ok(count) => return Ok(count),
        Err(err) => err,
    };
    match count_xdp_flow_map_entries(m) {
        Ok(count) => Ok(count),
        Err(xdp_err) => Err(anyhow!("count runtime ipv4 flow map entries: tc decode failed: {kernel_err:#}; xdp decode failed: {xdp_err:#}")),
    }
}

/// Go `countKernelRuntimeNATEntriesExact`: the NAT mappings of every bank
/// and family, exclusive nat_ports entries and NAT peer entries.
pub fn count_kernel_runtime_nat_entries_exact(refs: &KernelRuntimeMapRefs<'_>) -> Result<i64> {
    let (v4, v6) = count_kernel_runtime_nat_families(refs)?;
    Ok(v4.mappings + v6.mappings)
}

/// Shared part of the detail counters: the flow counts of both families.
/// Returns whether every flow map could be counted.
fn count_flow_entry_details(
    refs: &KernelRuntimeMapRefs<'_>,
    counts: &mut KernelRuntimeMapCountSnapshot,
    count_v4: impl Fn(&Map) -> Result<i64>,
) -> bool {
    let mut flows_exact = true;
    match refs.flows_v4 {
        None => counts.flows_entries_v4 = 0,
        Some(m) => match count_v4(m) {
            Ok(count) => counts.flows_entries_v4 = count,
            Err(_) => flows_exact = false,
        },
    }
    if let Some(m) = refs.flows_old_v4 {
        match count_v4(m) {
            Ok(count) => counts.flows_entries_v4 += count,
            Err(_) => flows_exact = false,
        }
    }
    let mut flows_total = counts.flows_entries_v4;
    match refs.flows_v6 {
        None => counts.flows_entries_v6 = 0,
        Some(m) => match count_kernel_flow_map_entries_v6(m) {
            Ok(count) => counts.flows_entries_v6 = count,
            Err(_) => flows_exact = false,
        },
    }
    if let Some(m) = refs.flows_old_v6 {
        match count_kernel_flow_map_entries_v6(m) {
            Ok(count) => counts.flows_entries_v6 += count,
            Err(_) => flows_exact = false,
        }
    }
    flows_total += counts.flows_entries_v6;
    if refs.has_flows() && flows_exact {
        counts.flows_entries = flows_total;
    }
    flows_exact
}

/// Go `countTCKernelRuntimeMapEntryDetails`: the per-family counts of the
/// TC maps; the sample counts as detailed only when every map was read.
pub fn count_tc_kernel_runtime_map_entry_details(
    now: &GoTime,
    refs: &KernelRuntimeMapRefs<'_>,
    cached: KernelRuntimeMapCountSnapshot,
    include_nat: bool,
) -> KernelRuntimeMapCountSnapshot {
    let mut counts = cached;
    let mut exact = true;

    let mut rules_total = 0;
    match refs.rules_v4 {
        None => counts.rules_entries_v4 = 0,
        Some(m) => match count_tc_rule_map_entries(Some(m)) {
            Ok(count) => {
                counts.rules_entries_v4 = count;
                rules_total += count;
            }
            Err(_) => exact = false,
        },
    }
    match refs.rules_v6 {
        None => counts.rules_entries_v6 = 0,
        Some(m) => match count_tc_rule_map_entries_v6(Some(m)) {
            Ok(count) => {
                counts.rules_entries_v6 = count;
                rules_total += count;
            }
            Err(_) => exact = false,
        },
    }
    if refs.has_rules() && exact {
        counts.rules_entries = rules_total;
    }

    if !count_flow_entry_details(refs, &mut counts, count_kernel_flow_map_entries) {
        exact = false;
    }

    if include_nat {
        if !count_kernel_runtime_nat_entry_details(refs, &mut counts) {
            exact = false;
        }
    } else {
        counts.nat_entries = 0;
        counts.nat_entries_v4 = 0;
        counts.nat_entries_v6 = 0;
        counts.nat_peer_entries = 0;
        counts.nat_shared_ports = 0;
        counts.nat_ports_map_entries_v4 = 0;
        counts.nat_ports_map_entries_v6 = 0;
    }

    if exact {
        counts.detail_sampled_at = now.clone();
    }
    counts
}

/// Go `countXDPKernelRuntimeMapEntryDetails`: the same for the XDP maps.
pub fn count_xdp_kernel_runtime_map_entry_details(
    now: &GoTime,
    refs: &KernelRuntimeMapRefs<'_>,
    cached: KernelRuntimeMapCountSnapshot,
) -> KernelRuntimeMapCountSnapshot {
    let mut counts = cached;
    let mut exact = true;

    match refs.rules_v4 {
        None => counts.rules_entries_v4 = 0,
        Some(m) => match count_xdp_rule_map_entries(Some(m)) {
            Ok(count) => counts.rules_entries_v4 = count,
            Err(_) => exact = false,
        },
    }
    match refs.rules_v6 {
        None => counts.rules_entries_v6 = 0,
        Some(m) => match count_xdp_rule_map_entries_v6(Some(m)) {
            Ok(count) => counts.rules_entries_v6 = count,
            Err(_) => exact = false,
        },
    }
    if exact {
        counts.rules_entries = counts.rules_entries_v4 + counts.rules_entries_v6;
    }

    if !count_flow_entry_details(refs, &mut counts, count_xdp_flow_map_entries) {
        exact = false;
    }
    if !count_kernel_runtime_nat_entry_details(refs, &mut counts) {
        exact = false;
    }

    if exact {
        counts.detail_sampled_at = now.clone();
    }
    counts
}

/// Go `kernelRuntimeMapEngineFromCollection`.
pub fn kernel_runtime_map_engine_from_collection(coll: Option<&Collection>) -> KernelRuntimeMapEngine {
    let Some(coll) = coll else { return KernelRuntimeMapEngine::Unknown };
    kernel_runtime_map_engine_from_names(&|name| coll.maps.contains_key(name), &|name| coll.programs.contains_key(name))
}

/// The rule of [`kernel_runtime_map_engine_from_collection`] over which
/// maps and programs a collection has: the migration state map of one
/// engine only, else the programs of one engine only.
pub fn kernel_runtime_map_engine_from_names(has_map: &dyn Fn(&str) -> bool, has_program: &dyn Fn(&str) -> bool) -> KernelRuntimeMapEngine {
    let has_tc_state = has_map(KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME);
    let has_xdp_state = has_map(KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME);
    match (has_tc_state, has_xdp_state) {
        (true, false) => return KernelRuntimeMapEngine::TC,
        (false, true) => return KernelRuntimeMapEngine::XDP,
        (true, true) => return KernelRuntimeMapEngine::Unknown,
        (false, false) => {}
    }
    let has_tc_programs = has_program(KERNEL_FORWARD_PROGRAM_NAME) || has_program(KERNEL_REPLY_PROGRAM_NAME);
    let has_xdp_programs = has_program(KERNEL_XDP_PROGRAM_NAME);
    match (has_tc_programs, has_xdp_programs) {
        (true, false) => KernelRuntimeMapEngine::TC,
        (false, true) => KernelRuntimeMapEngine::XDP,
        _ => KernelRuntimeMapEngine::Unknown,
    }
}

/// Go `kernelRuntimeMapRefsFromCollection`, without the IPv6 maps while
/// they are placeholders ([`KernelRuntimeMapRefs::without_ipv6_placeholders`]).
pub fn kernel_runtime_map_refs_from_collection(coll: Option<&Collection>) -> KernelRuntimeMapRefs<'_> {
    let Some(c) = coll else { return KernelRuntimeMapRefs::default() };
    let m = |name: &str| c.maps.get(name);
    let refs = KernelRuntimeMapRefs {
        engine: kernel_runtime_map_engine_from_collection(coll),
        rules_v4: m(KERNEL_RULES_MAP_NAME_V4),
        rules_v6: m(KERNEL_RULES_MAP_NAME_V6),
        flows_v4: m(KERNEL_FLOWS_MAP_NAME_V4),
        flows_v6: m(KERNEL_FLOWS_MAP_NAME_V6),
        flows_old_v4: first_non_nil_map(&[m(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4), m(KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4)]),
        flows_old_v6: first_non_nil_map(&[m(KERNEL_TC_FLOWS_OLD_MAP_NAME_V6), m(KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6)]),
        nat_v4: m(KERNEL_NAT_PORTS_MAP_NAME_V4),
        nat_v6: m(KERNEL_NAT_PORTS_MAP_NAME_V6),
        nat_old_v4: m(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4),
        nat_old_v6: m(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6),
        nat_peers_v4: m(KERNEL_NAT_PEERS_MAP_NAME_V4),
        nat_peers_v6: m(KERNEL_NAT_PEERS_MAP_NAME_V6),
        nat_peers_old_v4: m(KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4),
        nat_peers_old_v6: m(KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6),
        occupancy: m(KERNEL_OCCUPANCY_MAP_NAME),
        tc_flow_migration_state: m(KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME),
        xdp_flow_migration_state: m(KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME),
    };
    refs.without_ipv6_placeholders()
}

/// Whether the collection's IPv6 rule, flow and NAT maps are sized for
/// IPv6 rules (crate::kernel_capacity::kernel_ipv6_maps_sized); None for an
/// object without IPv6 maps.
pub fn kernel_collection_ipv6_maps_sized(coll: &Collection) -> Option<bool> {
    let cap = |name: &str| coll.maps.get(name).map(Map::max_entries);
    kernel_ipv6_maps_sized(cap(KERNEL_RULES_MAP_NAME_V6), cap(KERNEL_FLOWS_MAP_NAME_V6), cap(KERNEL_NAT_PORTS_MAP_NAME_V4), cap(KERNEL_NAT_PORTS_MAP_NAME_V6))
}

// ---- the runtime's cached counts ----

/// Go `currentRuntimeMapCountsLockedWithForce` of both runtimes: the
/// cached counts, sampled again when stale or forced (rules from the
/// prepared count).
pub fn current_runtime_map_counts_with_force(
    cache: &mut KernelRuntimeMapCountSnapshot,
    coll: Option<&Collection>,
    prepared_entries: i64,
    now: &GoTime,
    force: bool,
) -> KernelRuntimeMapCountSnapshot {
    let now = if now.is_zero() { GoTime::now() } else { now.clone() };
    let mut counts = cache.clone();
    if force || !counts.fresh(&now) {
        counts = count_kernel_runtime_map_entries(&now, &kernel_runtime_map_refs_from_collection(coll), counts, None, prepared_entries, true);
        *cache = counts.clone();
    }
    counts
}

impl TcRuntimeState {
    /// Go `currentRuntimeMapCountsLocked`.
    pub fn current_runtime_map_counts_locked(&mut self, now: &GoTime) -> KernelRuntimeMapCountSnapshot {
        self.current_runtime_map_counts_locked_with_force(now, false)
    }

    /// Go `currentRuntimeMapCountsLockedWithForce`.
    pub fn current_runtime_map_counts_locked_with_force(&mut self, now: &GoTime, force: bool) -> KernelRuntimeMapCountSnapshot {
        let coll = self.coll.clone();
        let prepared = self.prepared_rules.len() as i64;
        current_runtime_map_counts_with_force(&mut self.runtime_map_counts, coll.as_deref(), prepared, now, force)
    }

    /// Go `invalidateRuntimeMapCountCacheLocked`.
    pub fn invalidate_runtime_map_count_cache_locked(&mut self) {
        self.runtime_map_counts = KernelRuntimeMapCountSnapshot::default();
    }
}

/// Go `kernelRuntimeRuleCounter`.
pub type KernelRuntimeRuleCounter<'f> = &'f dyn Fn(&KernelRuntimeMapRefs<'_>, i64) -> Result<i64>;

/// Go `countKernelRuntimeMapEntries`: a quick sample of the counts (rules
/// from the counter or the hint, flows and NAT from the occupancy
/// counters, else exact counts), keeping the cached value of a count that
/// cannot be read.
pub fn count_kernel_runtime_map_entries(
    now: &GoTime,
    refs: &KernelRuntimeMapRefs<'_>,
    cached: KernelRuntimeMapCountSnapshot,
    count_rules: Option<KernelRuntimeRuleCounter<'_>>,
    rules_entries_hint: i64,
    include_nat: bool,
) -> KernelRuntimeMapCountSnapshot {
    let mut counts = cached;
    counts.sampled_at = now.clone();

    if !refs.has_rules() {
        counts.rules_entries = 0;
    } else if let Some(count_rules) = count_rules {
        if let Ok(count) = count_rules(refs, rules_entries_hint) {
            counts.rules_entries = count;
        }
    } else {
        counts.rules_entries = rules_entries_hint.max(0);
    }

    if !refs.has_flows() {
        counts.flows_entries = 0;
    } else {
        let mut used_occupancy = false;
        if refs.occupancy.is_some() {
            if let Ok((flow_entries, nat_entries)) = snapshot_kernel_runtime_occupancy_entries(refs, include_nat) {
                counts.flows_entries = flow_entries;
                counts.nat_entries = if include_nat { nat_entries } else { 0 };
                used_occupancy = true;
            }
        }
        if !used_occupancy {
            if let Ok(count) = count_kernel_runtime_flow_entries_exact(refs) {
                counts.flows_entries = count;
            }
            if include_nat {
                if !refs.has_nat() {
                    counts.nat_entries = 0;
                } else if let Ok(count) = count_kernel_runtime_nat_entries_exact(refs) {
                    counts.nat_entries = count;
                }
            } else {
                counts.nat_entries = 0;
            }
        }
    }

    if !refs.has_flows() && include_nat {
        if !refs.has_nat() {
            counts.nat_entries = 0;
        } else if let Ok(count) = count_kernel_runtime_nat_entries_exact(refs) {
            counts.nat_entries = count;
        }
    } else if !include_nat {
        counts.nat_entries = 0;
    }
    counts
}

/// Go `applyKernelRuntimeMapCounts`.
pub fn apply_kernel_runtime_map_counts(view: &mut KernelEngineRuntimeView, counts: &KernelRuntimeMapCountSnapshot, include_nat: bool) {
    view.rules_map_entries = counts.rules_entries;
    view.flows_map_entries = counts.flows_entries;
    if include_nat {
        view.nat_map_entries = counts.nat_entries;
    }
}

/// Go `applyKernelRuntimeMapBreakdown`: the per-family entries and
/// capacities.
pub fn apply_kernel_runtime_map_breakdown(
    view: &mut KernelEngineRuntimeView,
    refs: &KernelRuntimeMapRefs<'_>,
    counts: &KernelRuntimeMapCountSnapshot,
    include_nat: bool,
) {
    view.rules_map_entries_v4 = counts.rules_entries_v4;
    view.rules_map_capacity_v4 = kernel_runtime_map_capacity(refs.rules_v4);
    view.rules_map_entries_v6 = counts.rules_entries_v6;
    view.rules_map_capacity_v6 = kernel_runtime_map_capacity(refs.rules_v6);
    view.flows_map_entries_v4 = counts.flows_entries_v4;
    view.flows_map_entries_v6 = counts.flows_entries_v6;
    (view.flows_map_capacity_v4, view.flows_map_old_capacity_v4, view.flows_map_capacity_v6, view.flows_map_old_capacity_v6) =
        kernel_runtime_flow_map_capacity_breakdown(refs);
    if include_nat {
        view.nat_map_entries_v4 = counts.nat_entries_v4;
        view.nat_map_entries_v6 = counts.nat_entries_v6;
        view.nat_map_peer_entries = counts.nat_peer_entries;
        view.nat_map_shared_ports = counts.nat_shared_ports;
        (view.nat_map_capacity_v4, view.nat_map_old_capacity_v4, view.nat_map_capacity_v6, view.nat_map_old_capacity_v6) =
            kernel_runtime_nat_map_capacity_breakdown(refs);
    }
}

/// Items of other groups' files this module uses.
#[allow(unused_variables)]
pub mod pending {
    // ---- 3b-4: kernel_runtime_xdp_linux.go (ported; re-exported here) ----

    pub use crate::kernel_runtime_xdp_linux::{
        xdp_attach_flags_label, xdp_attachment_exists, xdp_effective_old_flow_migration_flags_from_runtime_map_refs,
        xdp_old_flow_migration_flags_from_runtime_map_refs, XdpAttachment, KERNEL_XDP_PROGRAM_NAME, XDP_FLOW_MIGRATION_FLAG_V4_OLD,
        XDP_FLOW_MIGRATION_FLAG_V6_OLD,
    };

    // ---- 3b-5: pressure, degraded state, diagnostics (ported; re-exported here) ----

    pub use crate::kernel_runtime_degraded_linux::{
        kernel_map_growth_waits, kernel_runtime_degraded_memory_hold, kernel_runtime_degraded_reason_with_memory, kernel_runtime_ipv6_maps_growth_ready,
        tc_kernel_runtime_degraded_state, KernelRuntimeDegradedState,
    };
    pub use crate::kernel_runtime_diag_linux::{apply_kernel_runtime_diag_view, snapshot_kernel_runtime_diag_from_map, KernelRuntimeDiagSnapshot};
    pub use crate::kernel_runtime_pressure::KernelRuntimePressureLevel;
    pub use crate::kernel_runtime_pressure_linux::{
        build_kernel_runtime_pressure_state_from_detailed_counts, kernel_runtime_pressure_level, kernel_runtime_pressure_reason,
    };

    // ---- 3c-9: kernel_plugin_pipeline_linux.go ----

    pub use crate::kernel_runtime_linux::kernel_attachment_rule_sets_for_prepared;
}

#[cfg(test)]
mod tests;
