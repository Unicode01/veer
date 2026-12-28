//! Port of internal/app/kernel_runtime_xdp_linux.go: the XDP engine runtime
//! (`xdpKernelRuleRuntime`), its map mirrors, rule preparation, collection
//! validation, attachment and the generic-mode offload guard. The XDP
//! runtime's methods that Go keeps in other files go with the type here:
//! kernel_flow_purge_retry_linux.go's `expireDeferredFlowRulesLocked`,
//! `pendingFlowPurgesForHandoffLocked` and `retryPendingFlowPurgesLocked`,
//! and kernel_runtime_view_linux.go's `snapshotRuntimeViewWithForce`,
//! `currentRuntimeMapCounts*`, `invalidateRuntimeMapCountCacheLocked` and
//! `updateRuntimeMapCountCache` (over the shared pieces of
//! kernel_runtime_view_linux.rs and kernel_flow_purge_retry_linux.rs).
//!
//! # State and locking
//!
//! As the TC runtime (kernel_runtime_linux.rs): [`XdpKernelRuleRuntime`] is
//! the shared object; it holds what Go reads without `mu` (the settings
//! fixed at construction, [`XdpRuntimeConf`], the availability `Once`, the
//! reconcile gate and the bridge neighbour keepalive), and
//! [`XdpKernelRuleRuntime::state`] is `mu` with every field it guards
//! ([`XdpRuntimeState`]). Go's `...Locked` methods are methods on
//! `XdpRuntimeState`. The collection is `Option<Arc<Collection>>`; dropping
//! the last `Arc` is Go's `coll.Close()`, and Go's map-ref comparisons are
//! `Arc::ptr_eq`. The memlock raise is the process-wide
//! [`ensure_memlock`].
//!
//! Functions of other groups' files are stubs in [`pending`] (each marked
//! `RIIR-NEEDS(<group>)`); small ones the code here needs to be testable
//! are faithful copies.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Once};

use anyhow::{anyhow, Result};
use veer_ebpf::collection::kernel_verifier_log_lines;
use veer_ebpf::hotrestart::{self, names};
use veer_ebpf::netlink as tcnl;
use veer_ebpf::{AttachType, Collection, CollectionOptions, CollectionSpec, Map, MapDescriptor, MapType, Program};
use veer_gocompat::fmt::quote;
use veer_gocompat::log;
use veer_gocompat::strings::{equal_fold, to_lower};
use veer_gocompat::time::GoTime;
use veer_sys::netlink::{self, Link};
use veer_sys::{goip, nlretry};

use crate::config::{go_trim_space, EXPERIMENTAL_FEATURE_BRIDGE_XDP, EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC};
use crate::gosync::Mutex;
use crate::ip_family::{canonical_ip_literal, ip_literal_family, IP_FAMILY_IPV4, IP_FAMILY_IPV6};
use crate::kernel_bridge_neighbor_keepalive_linux::BridgeNeighborKeepalive;
use crate::kernel_capacity::{
    apply_kernel_map_capacities, kernel_flow_maintenance_family_budgets, kernel_flows_map_capacity_mode, kernel_ipv6_maps_wanted,
    kernel_map_is_placeholder, kernel_map_reusable_with_capacity, kernel_nat_map_capacity_mode, kernel_rules_map_capacity_mode,
    KernelMapCapacities,
};
use crate::kernel_dualstack_maps_linux::{
    assign_prepared_xdp_kernel_rule_revision, compare_kernel_prepared_addr, normalized_kernel_prepared_rule_family,
    prepared_xdp_kernel_rule_flow_revision, TcRuleKeyV6, KERNEL_FLOWS_MAP_NAME_V4, KERNEL_FLOWS_MAP_NAME_V6, KERNEL_NAT_PEERS_MAP_NAME_V4,
    KERNEL_NAT_PEERS_MAP_NAME_V6, KERNEL_NAT_PORTS_MAP_NAME_V4, KERNEL_NAT_PORTS_MAP_NAME_V6, KERNEL_RULES_MAP_NAME_V4, KERNEL_RULES_MAP_NAME_V6,
};
use crate::kernel_flow_purge_retry_linux::{
    kernel_link_index_gone, merge_kernel_flow_purge_targets, KernelDeferredFlowRules, KernelFlowPurgeRetryState, KERNEL_DEFERRED_FLOW_GRACE,
};
use crate::kernel_local_nets_linux::{kernel_egress_nat_local_inventory_parts, sync_kernel_egress_nat_local_maps};
use crate::kernel_map_abi_linux::{validate_present_kernel_map_abi_contracts, xdp_kernel_map_abi_contracts};
use crate::kernel_nat_port_window_linux::effective_kernel_nat_port_window;
use crate::kernel_old_banks_linux::KernelOldBanks;
use crate::kernel_prepared_rule::{build_kernel_prepared_forward_rule_spec, kernel_prepared_addr_from_ipv4_uint32, KernelPreparedAddr, KernelPreparedRuleSpec};
use crate::kernel_runtime::{
    KernelReconcileGate, KernelReconcileProgressRuntime, KernelRuleApplyResult, KernelRuleApplyResults, KernelRuleRuntime, KernelRuleStats,
    KernelRuleStatsSnapshot, KernelRuleSupportRuntime, KERNEL_ENGINE_XDP,
};
use crate::kernel_runtime_capability_linux::xdp_kernel_runtime_capability_unavailable_reason;
use crate::kernel_runtime_linux::{
    build_kernel_egress_nat_local_inventory, clear_kernel_runtime_metadata, ensure_memlock, index_kernel_rules_by_match_key,
    is_kernel_egress_nat_rule, is_kernel_hot_restart_incompatible, is_key_not_exist, kernel_egress_protocol_supported,
    kernel_hot_restart_incompatibility_reason, kernel_memlock_status, kernel_protocol_supported, kernel_release, kernel_rule_match_key_for,
    kernel_rule_protocol, kernel_runtime_needs_map_growth, kernel_verifier_bug_detected, match_desired_kernel_rule,
    normalize_egress_nat_redirect_mode, normalize_egress_nat_type, parse_kernel_inbound_ipv4_uint32, purge_kernel_flows_for_targets,
    read_kernel_hot_restart_flow_purge_targets, resolve_kernel_egress_snat_ipv4, resolve_kernel_snat_ipv4, resolve_kernel_snat_ipv6,
    should_reuse_kernel_rule_after_prepare_failure, sync_kernel_local_mac_map, sync_kernel_nat_config_map, update_kernel_map_entries,
    write_kernel_hot_restart_metadata, write_kernel_runtime_metadata, KernelAdaptiveMaintenanceState,
    KernelEgressNATLocalInventory, KernelFlowPurgeTarget, KernelHotRestartMapState, KernelLocalMACValue, KernelRuleMatchKey,
    KernelRuntimePressureState, TcRuleKeyV4, EGRESS_NAT_REDIRECT_MODE_PREPARED_L2, EGRESS_NAT_TYPE_FULL_CONE, KERNEL_LOCAL_IPV4_MAP_NAME,
    KERNEL_LOCAL_MAC_MAP_NAME, KERNEL_LOCAL_NETS_MAP_NAME, KERNEL_NAT_CONFIG_MAP_NAME, KERNEL_OCCUPANCY_MAP_NAME,
    KERNEL_ORPHAN_NAT_PRUNE_LOG_EVERY, KERNEL_RUNTIME_DEGRADED_SOURCE_HOT_RESTART, KERNEL_RUNTIME_DEGRADED_SOURCE_LIVE_PRESERVE,
    KERNEL_RUNTIME_DEGRADED_SOURCE_NONE, KERNEL_STATS_MAP_NAME, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6,
    KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
};
use crate::kernel_runtime_log::{
    kernel_rule_log_label, log_kernel_line_set_delta, log_kernel_line_set_once, KernelCountLogState, KernelSkipLogger, KernelStateLogger,
};
use crate::kernel_runtime_observability_linux::{
    apply_kernel_runtime_observability_view, KernelFlowPruneMetrics, KernelReconcileMetrics, KernelRuntimeObservabilityState,
};
use crate::kernel_runtime_occupancy_linux::{sync_kernel_occupancy_map_for_runtime_refs, sync_kernel_occupancy_map_from_collection_exact};
use crate::kernel_runtime_stats_linux::{
    copy_kernel_stats_map, kernel_flow_maintenance_budget_for_capacity, kernel_stats_corrections_equal, merge_kernel_stats_corrections,
    prune_orphan_kernel_flow_front_banks, prune_orphan_kernel_nat_banks, prune_stale_kernel_flows_v6_in_collection, prune_stale_xdp_flows_map,
    reconcile_kernel_stats_correction_from_candidates, reconcile_kernel_stats_correction_from_runtime_maps,
    snapshot_kernel_stats_from_map, snapshot_xdp_kernel_live_state_from_runtime_map_refs, sync_kernel_live_stats_corrections,
    KernelFlowPruneState, KernelNATPruneState,
};
use crate::kernel_runtime_view::KernelEngineRuntimeViewer;
use crate::kernel_runtime_view_linux::{
    apply_kernel_runtime_pressure_view, clone_kernel_runtime_map, count_kernel_flow_map_entries_v6, count_kernel_runtime_nat_entries_exact,
    count_xdp_flow_map_entries, count_xdp_kernel_runtime_map_entry_details, current_runtime_map_counts_with_force,
    describe_xdp_attachments, finish_kernel_runtime_view_maps, kernel_collection_ipv6_maps_sized, kernel_runtime_flow_map_capacity,
    kernel_runtime_map_refs_from_collection,
    kernel_runtime_nat_map_capacity, kernel_runtime_rule_map_capacity, lookup_kernel_flow_migration_state_flags, snapshot_collection_map,
    snapshot_kernel_runtime_maps, xdp_attachment_mode, xdp_attachments_healthy, KernelRuntimeMapCountSnapshot, KernelRuntimeMapRefIds,
    KernelRuntimeMapRefs,
};
use crate::kernel_runtime_xdp_bridge_linux::{
    egress_nat_ingress_local_mac, resolve_xdp_bridge_target, resolve_xdp_inbound_links, XdpBridgeTarget,
};
use crate::kernel_runtime_xdp_route_linux::{resolve_xdp_direct_target, validate_xdp_direct_target};
use crate::kernel_tcp_idle_timeout_linux::{log_kernel_tcp_idle_timeout_transition, new_kernel_tcp_idle_timeout_state, KernelTCPIdleTimeoutState};
use crate::model::{Config, KernelEngineRuntimeView, Rule};
use crate::port_validation::valid_forward_ports;

pub use pending::*;

// ---- names and constants ----

pub const KERNEL_XDP_PROGRAM_NAME: &str = "forward_xdp";
pub const KERNEL_XDP_PROGRAM_V4_NAME: &str = "forward_xdp_v4";
pub const KERNEL_XDP_PROGRAM_V6_NAME: &str = "forward_xdp_v6";
pub const KERNEL_XDP_PROGRAM_V4_TRANSPARENT_NAME: &str = "forward_xdp_v4_transparent";
pub const KERNEL_XDP_PROGRAM_V4_FULL_NAT_FORWARD_NAME: &str = "forward_xdp_v4_fullnat_forward";
pub const KERNEL_XDP_PROGRAM_V4_FULL_NAT_REPLY_NAME: &str = "forward_xdp_v4_fullnat_reply";
pub const KERNEL_XDP_PROGRAM_V6_FULL_NAT_FORWARD_NAME: &str = "forward_xdp_v6_fullnat_forward";
pub const KERNEL_XDP_PROGRAM_V6_FULL_NAT_REPLY_NAME: &str = "forward_xdp_v6_fullnat_reply";
pub const KERNEL_XDP_REDIRECT_MAP_NAME: &str = "xdp_redirect_map";
pub const KERNEL_XDP_PROGRAM_CHAIN_MAP_NAME: &str = names::XDP_PROG_CHAIN;
pub const KERNEL_XDP_FIB_SCRATCH_MAP_NAME: &str = "xdp_fib_scratch";
pub const KERNEL_XDP_FLOW_SCRATCH_V4_MAP_NAME: &str = "xdp_flow_scratch_v4";
pub const KERNEL_XDP_FLOW_AUX_SCRATCH_V4_MAP_NAME: &str = "xdp_flow_aux_scratch_v4";
pub const KERNEL_XDP_FLOW_SCRATCH_V6_MAP_NAME: &str = "xdp_flow_scratch_v6";
pub const KERNEL_XDP_FLOW_AUX_SCRATCH_V6_MAP_NAME: &str = "xdp_flow_aux_scratch_v6";
pub const KERNEL_XDP_DISPATCH_SCRATCH_V4_MAP_NAME: &str = "xdp_dispatch_scratch_v4";
pub const KERNEL_XDP_DISPATCH_SCRATCH_V6_MAP_NAME: &str = "xdp_dispatch_scratch_v6";
pub const KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4: &str = names::FLOWS_OLD_V4;
pub const KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6: &str = names::FLOWS_OLD_V6;
pub const KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME: &str = "xdp_flow_migration_state";
pub const XDP_PROGRAM_CHAIN_INDEX_V4: u32 = 0;
pub const XDP_PROGRAM_CHAIN_INDEX_V6: u32 = 1;
pub const XDP_PROGRAM_CHAIN_INDEX_V4_TRANSPARENT: u32 = 2;
pub const XDP_PROGRAM_CHAIN_INDEX_V4_FULL_NAT_FORWARD: u32 = 3;
pub const XDP_PROGRAM_CHAIN_INDEX_V4_FULL_NAT_REPLY: u32 = 4;
pub const XDP_PROGRAM_CHAIN_INDEX_V6_FULL_NAT_FORWARD: u32 = 5;
pub const XDP_PROGRAM_CHAIN_INDEX_V6_FULL_NAT_REPLY: u32 = 6;

/// The XDP rule flags (forward-xdp-bpf.c; a different bit layout from the
/// TC flags).
pub const XDP_RULE_FLAG_FULL_NAT: u16 = 0x1;
pub const XDP_RULE_FLAG_BRIDGE_L2: u16 = 0x2;
pub const XDP_RULE_FLAG_BRIDGE_INGRESS_L2: u16 = 0x4;
pub const XDP_RULE_FLAG_TRAFFIC_STATS: u16 = 0x8;
pub const XDP_RULE_FLAG_PREPARED_L2: u16 = 0x10;
pub const XDP_RULE_FLAG_EGRESS_NAT: u16 = 0x20;
pub const XDP_RULE_FLAG_FULL_CONE: u16 = 0x40;

pub const XDP_VETH_NAT_REDIRECT_MIN_KERNEL_MAJOR: i64 = 5;
pub const XDP_VETH_NAT_REDIRECT_MIN_KERNEL_MINOR: i64 = 11;

pub const XDP_FLOW_MIGRATION_FLAG_V4_OLD: u32 = hotrestart::FLOW_MIGRATION_FLAG_V4_OLD;
pub const XDP_FLOW_MIGRATION_FLAG_V6_OLD: u32 = hotrestart::FLOW_MIGRATION_FLAG_V6_OLD;

/// Go `xdpGenericUnsafeOffloadFeatures`: the offloads generic XDP on a
/// veth must not see (GRO'd or segmented skbs).
pub const XDP_GENERIC_UNSAFE_OFFLOAD_FEATURES: &[&str] = &["rx", "tx", "sg", "tso", "gso", "gro", "lro", "ufo"];

/// Why egress NAT does not take the XDP engine while the terminal table is
/// on (docs/DEVICES.md 3.5).
pub const XDP_EGRESS_NAT_DEVICE_TABLE_REASON: &str =
    "xdp dataplane egress nat takeover is off while device_table is enabled: the device table runs on the tc engine";

/// The same while the handshake times are on.
pub const XDP_EGRESS_NAT_TCP_LATENCY_REASON: &str =
    "xdp dataplane egress nat takeover is off while tcp_latency is enabled: handshakes are timed on the tc engine";

/// Go `xdpPrepareOptions`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XdpPrepareOptions {
    pub enable_bridge: bool,
    pub enable_traffic_stats: bool,
    /// The TC object carries the terminal table (config `device_table`),
    /// which this engine does not have: egress NAT entries stay on TC.
    pub device_table: bool,
    /// The same for the handshake times (config `tcp_latency`).
    pub tcp_latency: bool,
}

// ---- map mirrors (docs/riir/dataplane.md 2.3) ----

veer_ebpf::pod! {
    /// Go `xdpRuleValueV4` (struct rule_value_v4 of the xdp object, 40
    /// bytes).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct XdpRuleValueV4 {
        pub rule_id: u32,
        pub backend_addr: u32,
        pub backend_port: u16,
        pub flags: u16,
        pub out_if_index: u32,
        pub nat_addr: u32,
        pub src_mac: [u8; 6],
        pub dst_mac: [u8; 6],
        pub revision: u64,
    }
}

veer_ebpf::pod! {
    /// Go `xdpRuleValueV6` (struct rule_value_v6 of the xdp object, 64
    /// bytes, the TC layout).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct XdpRuleValueV6 {
        pub rule_id: u32,
        pub backend_addr: [u8; 16],
        pub backend_port: u16,
        pub flags: u16,
        pub out_if_index: u32,
        pub nat_addr: [u8; 16],
        pub src_mac: [u8; 6],
        pub dst_mac: [u8; 6],
        pub revision: u64,
    }
}

veer_ebpf::pod! {
    /// Go `xdpFlowValueV4` (struct flow_value_v4 of the xdp object, 72
    /// bytes: the MACs live in the flow).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct XdpFlowValueV4 {
        pub rule_id: u32,
        pub front_addr: u32,
        pub client_addr: u32,
        pub nat_addr: u32,
        pub in_if_index: u32,
        pub front_port: u16,
        pub client_port: u16,
        pub nat_port: u16,
        pub flags: u16,
        pub front_mac: [u8; 6],
        pub client_mac: [u8; 6],
        pub last_seen_ns: u64,
        pub front_close_seen_ns: u64,
        pub rule_revision: u64,
        pub session_id: u64,
    }
}

/// Go `preparedXDPKernelRule`: one rule key of a rule on one inbound link.
#[derive(Debug, Clone, Default)]
pub struct PreparedXDPKernelRule {
    pub rule: Rule,
    pub in_if_index: i64,
    pub out_if_index: i64,
    pub ingress_mac: [u8; 6],
    pub spec: KernelPreparedRuleSpec,
    pub key_v4: TcRuleKeyV4,
    pub value_v4: XdpRuleValueV4,
    pub key_v6: TcRuleKeyV6,
    pub value_v6: XdpRuleValueV6,
}

/// Go `xdpCollectionPieces`: the programs and maps of a loaded xdp
/// collection, borrowed from it.
#[derive(Debug, Clone, Copy, Default)]
pub struct XdpCollectionPieces<'a> {
    pub prog: Option<&'a Program>,
    pub prog_v4: Option<&'a Program>,
    pub prog_v6: Option<&'a Program>,
    pub prog_v4_transparent: Option<&'a Program>,
    pub prog_v4_full_nat_forward: Option<&'a Program>,
    pub prog_v4_full_nat_reply: Option<&'a Program>,
    pub prog_v6_full_nat_forward: Option<&'a Program>,
    pub prog_v6_full_nat_reply: Option<&'a Program>,
    pub redirect_map: Option<&'a Map>,
    pub prog_chain: Option<&'a Map>,
    pub rules_v4: Option<&'a Map>,
    pub rules_v6: Option<&'a Map>,
    pub flows_v4: Option<&'a Map>,
    pub flows_v6: Option<&'a Map>,
    pub flows_old_v4: Option<&'a Map>,
    pub flows_old_v6: Option<&'a Map>,
    pub nat_v4: Option<&'a Map>,
    pub nat_v6: Option<&'a Map>,
    pub nat_config_v4: Option<&'a Map>,
    pub nat_old_v4: Option<&'a Map>,
    pub nat_old_v6: Option<&'a Map>,
    pub flow_migration_state: Option<&'a Map>,
    pub local_ipv4s: Option<&'a Map>,
    pub local_nets: Option<&'a Map>,
    pub local_macs: Option<&'a Map>,
}

/// Go `preparedXDPKernelRuleBatches`.
#[derive(Debug, Clone, Default)]
pub struct PreparedXDPKernelRuleBatches {
    pub v4_keys: Vec<TcRuleKeyV4>,
    pub v4_values: Vec<XdpRuleValueV4>,
    pub v6_keys: Vec<TcRuleKeyV6>,
    pub v6_values: Vec<XdpRuleValueV6>,
}

static EMBEDDED_FORWARD_XDP_OBJECT_ALIGNED: &crate::kernel_runtime_linux::AlignedObject<[u8]> =
    &crate::kernel_runtime_linux::AlignedObject { _align: [], bytes: *include_bytes!(concat!(env!("OUT_DIR"), "/forward-xdp-bpf.o")) };

/// Go `embeddedForwardXDPObject` (`//go:embed ebpf/forward-xdp-bpf.o`); see
/// build.rs. Empty when the object was missing at build time.
pub static EMBEDDED_FORWARD_XDP_OBJECT: crate::embedded_object::EmbeddedObject =
    crate::embedded_object::EmbeddedObject::new(&EMBEDDED_FORWARD_XDP_OBJECT_ALIGNED.bytes, crate::embedded_object::EBPF_OBJECTS_GZIP);

/// Go `xdpAttachment`: the program attached to an interface in a mode
/// (`XDP_FLAGS_DRV_MODE` or `XDP_FLAGS_SKB_MODE`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XdpAttachment {
    pub ifindex: i64,
    pub flags: u32,
}

// ---- the runtime ----

/// The settings `newXDPKernelRuleRuntime` fixes for the life of a runtime.
#[derive(Debug, Clone, Default)]
pub struct XdpRuntimeConf {
    pub prepare_options: XdpPrepareOptions,
    pub allow_generic_attach: bool,
    pub rules_map_limit: i64,
    pub flows_map_limit: i64,
    pub nat_map_limit: i64,
    pub nat_port_min: i64,
    pub nat_port_max: i64,
    /// Config `kernel_ipv6_maps` (see TcRuntimeConf::kernel_ipv6_maps).
    pub kernel_ipv6_maps: bool,
}

/// The fields of Go's `xdpKernelRuleRuntime` that `mu` guards. Go methods
/// named `...Locked` are methods on this type.
#[derive(Default)]
pub struct XdpRuntimeState {
    /// The fixed settings (Go read them from `rt` under `mu` too).
    pub conf: Arc<XdpRuntimeConf>,
    pub available: bool,
    pub available_reason: String,
    pub rules_map_capacity: i64,
    pub flows_map_capacity: i64,
    pub nat_map_capacity: i64,
    pub coll: Option<Arc<Collection>>,
    pub attachments: Vec<XdpAttachment>,
    pub prepared_rules: Vec<PreparedXDPKernelRule>,
    pub program_id: u32,
    pub last_skip_log: BTreeSet<String>,
    pub last_bridge_log: BTreeSet<String>,
    pub last_reconcile_mode: String,
    pub degraded_source: String,
    /// Set when a rebuild that was only to grow the maps fell short: no
    /// such rebuild before this time (not in Go).
    pub map_growth_retry_at: Option<GoTime>,
    pub state_log: KernelStateLogger,
    pub vanished_link_log: KernelStateLogger,
    pub pressure_state: KernelRuntimePressureState,
    pub tcp_idle_timeout: KernelTCPIdleTimeoutState,
    pub observability: KernelRuntimeObservabilityState,
    pub maintenance_state: KernelAdaptiveMaintenanceState,
    pub orphan_nat_prune_log: KernelCountLogState,
    pub stats_correction: BTreeMap<u32, KernelRuleStats>,
    pub flow_purge_retry: KernelFlowPurgeRetryState,
    pub deferred_flows: KernelDeferredFlowRules<PreparedXDPKernelRule>,
    pub flow_prune_state: KernelFlowPruneState,
    pub old_flow_prune_state: KernelFlowPruneState,
    pub old_banks: KernelOldBanks,
    pub nat_prune_state: KernelNATPruneState,
    pub runtime_map_counts: KernelRuntimeMapCountSnapshot,
}

/// Go `xdpKernelRuleRuntime`, the XDP engine.
pub struct XdpKernelRuleRuntime {
    pub conf: Arc<XdpRuntimeConf>,
    available_once: Once,
    pub reconciling: KernelReconcileGate,
    /// Locks itself; Go ran it outside `mu`.
    pub bridge_neighbors: BridgeNeighborKeepalive,
    /// Go `mu` and the fields it guards.
    pub state: Mutex<XdpRuntimeState>,
}

/// Go `newXDPKernelRuleRuntime`.
pub fn new_xdp_kernel_rule_runtime(cfg: Option<&Config>) -> XdpKernelRuleRuntime {
    let mut conf = XdpRuntimeConf { allow_generic_attach: cfg.map(|cfg| cfg.xdp_generic_enabled()).unwrap_or(true), ..Default::default() };
    let (mut nat_port_min, mut nat_port_max) = (0, 0);
    let mut tcp_idle_timeout_seconds = 0;
    if let Some(cfg) = cfg {
        conf.prepare_options.enable_bridge = cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_BRIDGE_XDP);
        conf.prepare_options.enable_traffic_stats = cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC);
        conf.prepare_options.device_table = cfg.device_table;
        conf.prepare_options.tcp_latency = cfg.tcp_latency;
        conf.kernel_ipv6_maps = cfg.kernel_ipv6_maps;
        conf.rules_map_limit = cfg.kernel_rules_map_limit;
        conf.flows_map_limit = cfg.kernel_flows_map_limit;
        conf.nat_map_limit = cfg.kernel_nat_map_limit;
        (nat_port_min, nat_port_max) = (cfg.kernel_nat_port_min, cfg.kernel_nat_port_max);
        tcp_idle_timeout_seconds = cfg.kernel_tcp_established_idle_timeout_seconds;
    }
    (conf.nat_port_min, conf.nat_port_max) = effective_kernel_nat_port_window(KERNEL_ENGINE_XDP, nat_port_min, nat_port_max);
    let conf = Arc::new(conf);
    let state = XdpRuntimeState {
        conf: conf.clone(),
        tcp_idle_timeout: new_kernel_tcp_idle_timeout_state(tcp_idle_timeout_seconds),
        ..Default::default()
    };
    XdpKernelRuleRuntime {
        conf,
        available_once: Once::new(),
        reconciling: KernelReconcileGate::default(),
        bridge_neighbors: BridgeNeighborKeepalive::default(),
        state: Mutex::new(state),
    }
}

/// Go `log.Printf` of a line already formatted.
fn log_line(line: &str) {
    log::output(line);
}

/// Go's `%v` of a `[]int`: `[1 2 3]`.
fn go_ints(values: &[i64]) -> String {
    format!("[{}]", values.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(" "))
}

fn same_collection(a: &Option<Arc<Collection>>, b: &Option<Arc<Collection>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

fn coll_map<'a>(coll: &'a Collection, name: &str) -> Option<&'a Map> {
    coll.maps.get(name)
}

/// Go `errors.Join` of two errors, as text.
fn join_errors(errs: Vec<anyhow::Error>) -> Option<anyhow::Error> {
    if errs.is_empty() {
        return None;
    }
    Some(anyhow!("{}", errs.iter().map(|err| format!("{err:#}")).collect::<Vec<_>>().join("\n")))
}

impl XdpKernelRuleRuntime {
    /// Go `ensureAvailabilityInitialized`.
    pub fn ensure_availability_initialized(&self) {
        self.available_once.call_once(|| {
            let (available, reason) = self.initial_availability();
            let mut st = self.state.lock();
            st.available = available;
            st.available_reason = reason;
        });
    }

    fn initial_availability(&self) -> (bool, String) {
        let conf = &self.conf;
        let reason = xdp_kernel_runtime_capability_unavailable_reason(conf.allow_generic_attach);
        if !reason.is_empty() {
            log::printf!("xdp dataplane unavailable: {reason}");
            return (false, reason);
        }
        let spec = match load_embedded_xdp_collection_spec(conf.prepare_options.enable_traffic_stats) {
            Ok(spec) => spec,
            Err(err) => {
                let reason = format!("{err:#}");
                log::printf!("kernel dataplane unavailable: {reason}");
                return (false, reason);
            }
        };
        if let Err(err) = validate_xdp_collection_spec(Some(&spec)) {
            let reason = format!("{err:#}");
            log::printf!("kernel dataplane unavailable: {reason}");
            return (false, reason);
        }
        if let Some(err) = ensure_memlock() {
            let reason =
                format!("embedded xdp eBPF object available; memlock auto-raise unavailable: {err} ({})", kernel_memlock_status());
            log::printf!("kernel dataplane warning: {reason}");
            return (true, reason);
        }
        let mut reason = "embedded xdp eBPF object available".to_string();
        if conf.prepare_options.enable_bridge {
            reason.push_str("; bridge_xdp experimental path enabled");
        }
        if !conf.allow_generic_attach {
            reason.push_str("; generic/mixed attachment disabled by xdp_generic=false");
        }
        if conf.prepare_options.enable_traffic_stats {
            reason.push_str("; kernel_traffic_stats experimental path enabled");
        }
        (true, reason)
    }

    /// Go `Reconcile`. The error is Go's: a drain that could not clear the
    /// maps.
    pub fn reconcile_rules(&self, rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        let _reconciling = self.reconciling.begin();
        let mut st = self.state.lock();
        if st.coll.is_none() && hotrestart::state_exists(KERNEL_ENGINE_XDP) {
            let targets = read_kernel_hot_restart_flow_purge_targets(KERNEL_ENGINE_XDP);
            st.flow_purge_retry.add(&targets);
        }
        let started_at = GoTime::now();
        let mut metrics = KernelReconcileMetrics { request_entries: rules.len() as i64, ..Default::default() };
        let (results, err) = st.reconcile_locked(rules, &mut metrics);
        st.observability.record_reconcile(&started_at, GoTime::since(&started_at), &metrics, err.as_ref(), &results);
        match err {
            Some(err) => Err(err),
            None => Ok(results),
        }
    }

    /// Go `attachedLinkIndexes`: the interfaces the program is attached to.
    pub fn attached_link_indexes(&self) -> Vec<i64> {
        let st = self.state.lock();
        st.attachments.iter().map(|att| att.ifindex).collect()
    }

    /// Go `yieldToXDPPluginHooks`: detaches the engine from every interface.
    /// Draining (`Reconcile(nil)`) keeps the program attached so existing
    /// connections keep their XDP flows, but an XDP plugin dispatcher cannot
    /// attach where another XDP program sits: when plugin hooks pin the core
    /// to TC, the engine must let go of the interfaces instead. Its
    /// connections continue on the TC engine where it can serve them.
    pub fn yield_to_xdp_plugin_hooks(&self) {
        let mut st = self.state.lock();
        if st.coll.is_none() && st.attachments.is_empty() {
            return;
        }
        st.state_log.log("xdp dataplane: detaching so XDP plugin hooks can attach; the core runs on TC".into());
        st.cleanup_locked();
    }

    /// Go `Maintain`.
    pub fn maintain_runtime(&self) -> Result<()> {
        let started_at = GoTime::now();
        self.bridge_neighbors.maybe_run(&started_at, &|| self.attached_link_indexes());
        let mut st = self.state.lock();
        st.expire_deferred_flow_rules_locked(&started_at);
        let (pending_flow_purge_deleted, pending_flow_purge) = st.retry_pending_flow_purges_locked();
        if let Err(err) = pending_flow_purge {
            let metrics = KernelFlowPruneMetrics { deleted: pending_flow_purge_deleted, ..Default::default() };
            st.observability.record_maintain(&started_at, GoTime::since(&started_at), &metrics, Some(&err));
            return Err(err);
        }
        let mut scan_all = st.pressure_state.wants_full_maintenance();
        if st.tcp_idle_timeout.auto() {
            let pressure = st.refresh_pressure_locked(&started_at);
            let previous_timeout = st.tcp_idle_timeout.clone();
            if st.tcp_idle_timeout.observe_flow_usage(pressure.flows_entries, pressure.flows_capacity) {
                log_kernel_tcp_idle_timeout_transition(KERNEL_ENGINE_XDP, &previous_timeout, &st.tcp_idle_timeout);
            }
            scan_all = pressure.wants_full_maintenance();
        }
        let tcp_idle_timeout_ns = st.tcp_idle_timeout.effective_timeout_ns();
        let run_full = st.maintenance_state.should_run_full(scan_all);
        let source = st.coll.clone();
        let map_snapshot = match snapshot_kernel_runtime_maps(source.as_deref(), run_full, false) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                st.observability.record_maintain(&started_at, GoTime::since(&started_at), &KernelFlowPruneMetrics::default(), Some(&err));
                return Err(err);
            }
        };
        let refs = map_snapshot.refs();
        let (v4_budget, v6_budget) = st.flow_maintenance_budgets_locked(&refs);
        let mut flow_prune_state = st.flow_prune_state.clone();
        let mut old_flow_prune_state = st.old_flow_prune_state.clone();
        let mut nat_prune_state = st.nat_prune_state.clone();
        let old_banks = st.old_banks;
        let mut stats_correction = st.stats_correction.clone();
        drop(st);

        let split_family_budget = |total: i64, primary_present: bool, old_present: bool| -> (i64, i64) {
            match (primary_present, old_present) {
                (true, true) => {
                    let primary = (total / 2).max(1);
                    (primary, total - primary)
                }
                (true, false) => (total, 0),
                (false, true) => (0, total),
                (false, false) => (0, 0),
            }
        };
        // An old bank out of use holds no flow and takes no budget.
        let flows_old_v4 = refs.flows_old_v4.filter(|_| old_banks.in_use(XDP_FLOW_MIGRATION_FLAG_V4_OLD));
        let flows_old_v6 = refs.flows_old_v6.filter(|_| old_banks.in_use(XDP_FLOW_MIGRATION_FLAG_V6_OLD));
        let (v4_active_budget, v4_old_budget) = split_family_budget(v4_budget, refs.flows_v4.is_some(), flows_old_v4.is_some());
        let (v6_active_budget, v6_old_budget) = split_family_budget(v6_budget, refs.flows_v6.is_some(), flows_old_v6.is_some());
        let mut corrections: BTreeMap<u32, KernelRuleStats> = BTreeMap::new();
        let mut prune_metrics = KernelFlowPruneMetrics { deleted: pending_flow_purge_deleted, ..Default::default() };
        let mut full_success = true;
        let mut drift_detected = false;

        let maintain_err: Option<anyhow::Error> = 'done: {
            let banks = [
                (refs.flows_v4, refs.nat_bank_v4(), false, v4_active_budget, false),
                (flows_old_v4, refs.nat_old_bank_v4(), true, v4_old_budget, false),
                (refs.flows_v6, refs.nat_bank_v6(), false, v6_active_budget, true),
                (flows_old_v6, refs.nat_old_bank_v6(), true, v6_old_budget, true),
            ];
            for (flows_map, nat, old, budget, v6) in banks {
                let Some(flows_map) = flows_map else { continue };
                let state = if old { &mut old_flow_prune_state } else { &mut flow_prune_state };
                let (bank_corrections, bank_metrics, result) = if v6 {
                    prune_stale_kernel_flows_v6_in_collection(refs.rules_v6, flows_map, nat, state, budget, tcp_idle_timeout_ns)
                } else {
                    prune_stale_xdp_flows_map(refs.rules_v4, flows_map, nat, state, budget, tcp_idle_timeout_ns)
                };
                prune_metrics.budget += bank_metrics.budget;
                prune_metrics.scanned += bank_metrics.scanned;
                prune_metrics.deleted += bank_metrics.deleted;
                if let Err(err) = result {
                    break 'done Some(err);
                }
                merge_kernel_stats_corrections(&mut corrections, &bank_corrections);
            }
            merge_kernel_stats_corrections(&mut stats_correction, &corrections);
            if run_full && (refs.has_flows() || refs.has_nat() || map_snapshot.stats().is_some()) {
                match snapshot_xdp_kernel_live_state_from_runtime_map_refs(&refs, true) {
                    Err(live_err) => {
                        full_success = false;
                        log::printf!("xdp dataplane maintenance: snapshot live xdp flow state failed: {live_err:#}");
                    }
                    Ok(live) => {
                        match reconcile_kernel_stats_correction_from_candidates(map_snapshot.stats(), &live.by_rule_id, &stats_correction) {
                            Err(correction_err) => {
                                full_success = false;
                                log::printf!("xdp dataplane maintenance: reconcile xdp stats correction failed: {correction_err:#}");
                            }
                            Ok(exact) => {
                                drift_detected = !kernel_stats_corrections_equal(&stats_correction, &exact);
                                sync_kernel_live_stats_corrections(&mut stats_correction, &exact);
                            }
                        }
                        let (next_flow_prune_state, next_old_flow_prune_state, orphan_flow_deleted, orphan_flow_result) =
                            prune_orphan_kernel_flow_front_banks(
                                &refs,
                                &live.orphan_fronts_by_bank,
                                std::mem::take(&mut flow_prune_state),
                                std::mem::take(&mut old_flow_prune_state),
                            );
                        flow_prune_state = next_flow_prune_state;
                        old_flow_prune_state = next_old_flow_prune_state;
                        prune_metrics.deleted += orphan_flow_deleted;
                        match orphan_flow_result {
                            Err(orphan_flow_err) => {
                                full_success = false;
                                log::printf!("xdp dataplane maintenance: prune orphan xdp flow fronts failed: {orphan_flow_err:#}");
                            }
                            Ok(()) if orphan_flow_deleted > 0 => {
                                drift_detected = true;
                                log::printf!("xdp dataplane maintenance: pruned {orphan_flow_deleted} orphan xdp flow front(s)");
                            }
                            Ok(()) => {}
                        }
                        // Reclaimed shared ports are routine: neither drift nor news.
                        let (mut nat_entries, mut deleted) = (0, 0);
                        match prune_orphan_kernel_nat_banks(&refs, &live.nat_by_bank, nat_prune_state.clone()) {
                            Err(nat_err) => {
                                full_success = false;
                                log::printf!("xdp dataplane maintenance: prune orphan xdp nat reservations failed: {nat_err:#}");
                            }
                            Ok(pruned) => {
                                (nat_entries, deleted) = (pruned.nat_entries, pruned.deleted);
                                nat_prune_state = pruned.next_state;
                            }
                        }
                        if full_success {
                            if deleted > 0 {
                                drift_detected = true;
                            }
                            let observed = self.state.lock().orphan_nat_prune_log.observe(
                                deleted,
                                std::time::Instant::now(),
                                KERNEL_ORPHAN_NAT_PRUNE_LOG_EVERY.to_std(),
                            );
                            if let Some(total) = observed {
                                log::printf!("xdp dataplane maintenance: pruned {total} orphan xdp nat reservation(s)");
                            }
                        }
                        if full_success {
                            let flow_entries = (live.flow_entries - orphan_flow_deleted).max(0);
                            if let Err(sync_err) = sync_kernel_occupancy_map_for_runtime_refs(&refs, flow_entries, nat_entries) {
                                full_success = false;
                                log::printf!("xdp dataplane maintenance: sync xdp occupancy counters failed: {sync_err:#}");
                            }
                        }
                    }
                }
            }
            None
        };

        let duration = GoTime::since(&started_at);
        let mut st = self.state.lock();
        if !same_collection(&source, &st.coll) {
            return match maintain_err {
                Some(err) => Err(err),
                None => Ok(()),
            };
        }
        st.observability.record_maintain(&started_at, duration, &prune_metrics, maintain_err.as_ref());
        if let Some(err) = maintain_err {
            return Err(err);
        }
        st.flow_prune_state = flow_prune_state;
        st.old_flow_prune_state = old_flow_prune_state;
        st.nat_prune_state = nat_prune_state;
        st.stats_correction = stats_correction;
        if let Some(coll) = &source {
            st.old_banks.settle(coll, KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME, "xdp dataplane");
        }
        if run_full {
            st.maintenance_state.observe_full(scan_all, full_success, drift_detected);
        }
        st.invalidate_runtime_map_count_cache_locked();
        st.invalidate_pressure_state_locked();
        Ok(())
    }

    /// Go `(*xdpKernelRuleRuntime).snapshotRuntimeViewWithForce`
    /// (kernel_runtime_view_linux.go).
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
        let coll = st.coll.clone();
        let (counts, use_nat_maps) = xdp_runtime_nat_state_for_decision(
            &st.prepared_rules,
            &kernel_runtime_map_refs_from_collection(coll.as_deref()),
            counts,
            "xdp dataplane runtime view",
        );
        let conf = st.conf.clone();
        let ipv6_wanted = kernel_ipv6_maps_wanted(conf.kernel_ipv6_maps, prepared_xdp_kernel_rules_include_ipv6(&st.prepared_rules));
        let degraded = xdp_kernel_runtime_degraded_state(
            st.prepared_rules.len() as i64,
            &actual,
            &counts,
            conf.rules_map_limit,
            conf.flows_map_limit,
            conf.nat_map_limit,
            use_nat_maps,
            ipv6_wanted,
            &st.degraded_source,
        );
        let memory_hold = kernel_runtime_degraded_memory_hold(coll.as_deref(), &actual, &degraded, use_nat_maps);
        st.observability.update_degraded(degraded.active, &now);
        let obs = st.observability.snapshot();

        let mut view = KernelEngineRuntimeView {
            name: KERNEL_ENGINE_XDP.to_string(),
            available,
            available_reason: reason,
            degraded: degraded.active,
            degraded_reason: kernel_runtime_degraded_reason_with_memory(degraded.reason, memory_hold.as_ref()),
            map_growth_memory_pressure: memory_hold.is_some(),
            loaded: coll.is_some(),
            ipv6_maps: coll.as_deref().and_then(kernel_collection_ipv6_maps_sized).unwrap_or(false),
            ipv6_maps_growth_ready: kernel_runtime_ipv6_maps_growth_ready(coll.as_deref(), &actual, ipv6_wanted),
            map_growth_backoff: kernel_map_growth_waits(st.map_growth_retry_at.as_ref(), &now),
            active_entries: st.prepared_rules.len() as i64,
            attachments: st.attachments.len() as i64,
            rules_map_capacity: actual.rules,
            flows_map_capacity: actual.flows,
            last_reconcile_mode: st.last_reconcile_mode.clone(),
            traffic_stats: conf.prepare_options.enable_traffic_stats,
            tcp_established_idle_timeout_mode: st.tcp_idle_timeout.mode().to_string(),
            tcp_established_idle_timeout_seconds: st.tcp_idle_timeout.effective_timeout_seconds(),
            tcp_established_idle_timeout_auto_tier: st.tcp_idle_timeout.auto_tier_name().to_string(),
            ..Default::default()
        };
        if use_nat_maps {
            view.nat_map_capacity = actual.nat_ports;
            (view.nat_port_min, view.nat_port_max) = (conf.nat_port_min, conf.nat_port_max);
        }
        apply_kernel_runtime_pressure_view(&mut view, &pressure);
        apply_kernel_runtime_observability_view(&mut view, &obs);
        let prepared_rules = st.prepared_rules.clone();
        let attachments = st.attachments.clone();
        let program_id = st.program_id;
        let map_snapshot = snapshot_kernel_runtime_maps(coll.as_deref(), false, true);
        drop(st);

        view.attachments = attachments.len() as i64;
        view.attachment_summary = describe_xdp_attachments(&attachments);
        view.attachment_mode = xdp_attachment_mode(&attachments);
        let required_if_indices = collect_xdp_interfaces(&prepared_rules);
        view.attachments_healthy = prepared_rules.is_empty() || xdp_attachments_healthy(&required_if_indices, &attachments, program_id);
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
            use_nat_maps,
            &pressure,
            runtime_available,
            &runtime_available_reason,
            count_xdp_kernel_runtime_map_entry_details,
            |source, counts| self.update_runtime_map_count_cache(source, counts),
        );
        // `coll` kept the source maps alive until the cache update compared
        // their identity.
        drop(coll);
        view
    }

    /// Go `(*xdpKernelRuleRuntime).updateRuntimeMapCountCache`: stores counts
    /// sampled from `source` unless the collection changed meanwhile.
    pub fn update_runtime_map_count_cache(&self, source: &KernelRuntimeMapRefIds, counts: &KernelRuntimeMapCountSnapshot) {
        let mut st = self.state.lock();
        if *source == kernel_runtime_map_refs_from_collection(st.coll.as_deref()).ids() {
            st.runtime_map_counts = counts.clone();
        }
    }
}

impl KernelRuleRuntime for XdpKernelRuleRuntime {
    fn available(&self) -> (bool, String) {
        self.ensure_availability_initialized();
        let mut st = self.state.lock();
        st.current_availability_locked(&GoTime::now())
    }

    fn forwarding_link_indexes(&self) -> Vec<i64> {
        self.attached_link_indexes()
    }

    fn reconcile(&self, rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        self.reconcile_rules(rules)
    }

    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        let st = self.state.lock();
        let stats_map = clone_kernel_runtime_map(snapshot_collection_map(st.coll.as_deref(), KERNEL_STATS_MAP_NAME), KERNEL_STATS_MAP_NAME);
        let corrections = st.stats_correction.clone();
        drop(st);
        let stats_map = stats_map?;
        snapshot_kernel_stats_from_map(stats_map.as_ref(), &corrections)
    }

    fn maintain(&self) -> Result<()> {
        self.maintain_runtime()
    }

    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        let st = self.state.lock();
        st.prepared_rules.iter().map(|item| (item.rule.id, KERNEL_ENGINE_XDP.to_string())).collect()
    }

    fn close(&self) -> Result<()> {
        let mut st = self.state.lock();
        if st.prepare_hot_restart_locked() {
            return Ok(());
        }
        st.cleanup_locked();
        Ok(())
    }

    fn as_reconcile_progress(&self) -> Option<&dyn KernelReconcileProgressRuntime> {
        Some(self)
    }

    /// The impl is in kernel_policy_linux.rs.
    fn as_policy(&self) -> Option<&dyn crate::dataplane_policy::KernelPolicyRuntime> {
        Some(self)
    }

    fn as_engine_view(&self) -> Option<&dyn KernelEngineRuntimeViewer> {
        Some(self)
    }

    fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
        Some(self)
    }

    /// The impl is in kernel_runtime_handoff_linux.rs.
    fn as_handoff_retention(&self) -> Option<&dyn crate::kernel_runtime::KernelHandoffRetentionRuntime> {
        Some(self)
    }

    /// The impl is in kernel_runtime_handoff_linux.rs.
    fn as_rule_id_snapshot(&self) -> Option<&dyn crate::kernel_runtime::KernelRuleIdSnapshotRuntime> {
        Some(self)
    }

    /// The impl is in kernel_runtime_pressure_linux.rs.
    fn as_pressure_aware(&self) -> Option<&dyn crate::kernel_runtime_pressure::KernelPressureAwareRuntime> {
        Some(self)
    }

    /// The impl is in kernel_runtime_recovery_linux.rs.
    fn as_attachment_health(&self) -> Option<&dyn crate::kernel_runtime_recovery::KernelAttachmentHealthRuntime> {
        Some(self)
    }

    /// The impl is in kernel_runtime_recovery_linux.rs.
    fn as_attachment_heal(&self) -> Option<&dyn crate::kernel_runtime_recovery::KernelAttachmentHealRuntime> {
        Some(self)
    }

    fn as_xdp_plugin_yielder(&self) -> Option<&dyn crate::kernel_runtime::KernelXDPPluginYielder> {
        Some(self)
    }

    fn loaded_engine_collections(&self) -> Vec<(String, Arc<Collection>)> {
        // A reconcile holds the lock for seconds; other holders only briefly.
        if self.reconciling.active() {
            return Vec::new();
        }
        let coll = self.state.lock().coll.clone();
        coll.map(|coll| (KERNEL_ENGINE_XDP.to_string(), coll)).into_iter().collect()
    }
}

impl crate::kernel_runtime::KernelXDPPluginYielder for XdpKernelRuleRuntime {
    /// Go `yieldToXDPPluginHooks`.
    fn yield_to_xdp_plugin_hooks(&self) {
        XdpKernelRuleRuntime::yield_to_xdp_plugin_hooks(self);
    }
}

impl KernelReconcileProgressRuntime for XdpKernelRuleRuntime {
    fn reconcile_in_progress(&self) -> bool {
        self.reconciling.active()
    }
}

impl KernelRuleSupportRuntime for XdpKernelRuleRuntime {
    /// Go `SupportsRule`.
    fn supports_rule(&self, rule: &Rule) -> (bool, String) {
        match prepare_xdp_kernel_rule(rule, &self.conf.prepare_options) {
            Ok(_) => (true, String::new()),
            Err(err) => (false, format!("{err:#}")),
        }
    }
}

impl KernelEngineRuntimeViewer for XdpKernelRuleRuntime {
    fn snapshot_runtime_view_with_force(&self, force: bool) -> KernelEngineRuntimeView {
        XdpKernelRuleRuntime::snapshot_runtime_view_with_force(self, force)
    }
}

/// Where a rebuild's too-small stats map comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OldStatsSource {
    /// The current collection's stats_v4.
    Live,
    /// The hot-restart state's `old_stats_map`.
    HotRestart,
}

/// What a rebuild carries over and the capacities it ends with (Go's
/// locals of the rebuild part of `Reconcile`).
struct XdpRebuildPlan {
    /// The maps a live-preserving rebuild takes from the current
    /// collection: (name in the new collection, name in the current one).
    live_replacements: Vec<(&'static str, &'static str)>,
    old_stats: Option<OldStatsSource>,
    desired_capacities: KernelMapCapacities,
    actual_capacities: KernelMapCapacities,
    flow_migration_flags: u32,
    use_nat_maps: bool,
}

/// What a reconcile prepared (Go's five results of `prepareXDPKernelRules`).
#[derive(Debug, Clone, Default)]
pub struct PreparedXDPKernelRules {
    pub prepared: Vec<PreparedXDPKernelRule>,
    pub forward_if_rules: BTreeMap<i64, Vec<i64>>,
    pub reply_if_rules: BTreeMap<i64, Vec<i64>>,
    pub results: KernelRuleApplyResults,
    pub skip_lines: BTreeSet<String>,
}

/// Go's `cleanupStaleXDPKernelHotRestartState()` with its fallback: when
/// the cleanup fails, only the pinned state is dropped.
fn cleanup_stale_xdp_hot_restart_state_or_clear() {
    if let Err(cleanup_err) = cleanup_stale_xdp_kernel_hot_restart_state() {
        log::printf!("xdp dataplane hot restart: cleanup stale xdp state failed, discarding pinned state only: {cleanup_err:#}");
        hotrestart::clear_state(KERNEL_ENGINE_XDP);
    }
}

impl XdpRuntimeState {
    /// The failure path the rebuild steps share: keep the rules the current
    /// collection still serves, else log `log` and fail every rule with
    /// `msg`.
    fn fail_reconcile_locked(&mut self, mut results: KernelRuleApplyResults, rules: &[Rule], msg: &str, log: Option<String>) -> KernelRuleApplyResults {
        if self.apply_retained_rules_on_failure_locked(&mut results, rules, msg) {
            return results;
        }
        if let Some(log) = log {
            log_line(&log);
        }
        for rule in rules {
            results.insert(rule.id, KernelRuleApplyResult::error(msg));
        }
        results
    }

    /// The body of Go `Reconcile` under `mu`. The error is the one Go
    /// returns (with the results).
    pub fn reconcile_locked(&mut self, rules: &[Rule], metrics: &mut KernelReconcileMetrics) -> (KernelRuleApplyResults, Option<anyhow::Error>) {
        let conf = self.conf.clone();
        let mut results = KernelRuleApplyResults::new();
        if self.coll.is_none() && !hotrestart::state_exists(KERNEL_ENGINE_XDP) {
            if let Err(err) = cleanup_orphan_xdp_kernel_runtime_state() {
                log::printf!("xdp dataplane startup cleanup: xdp orphan cleanup failed: {err:#}");
            }
        }
        if rules.is_empty() {
            if let Err(err) = self.clear_active_rules_locked_preserve_flows() {
                self.cleanup_locked();
                return (results, Some(err));
            }
            return (results, None);
        }

        let prepare_started_at = GoTime::now();
        let prep = prepare_xdp_kernel_rules(rules, &conf.prepare_options, &self.prepared_rules, self.coll.is_some());
        metrics.prepare_duration = GoTime::since(&prepare_started_at);
        metrics.prepared_entries = prep.prepared.len() as i64;
        self.last_skip_log = log_kernel_line_set_once(&self.last_skip_log, &prep.skip_lines);
        results.extend(prep.results);
        let prepared = prep.prepared;
        if prepared.is_empty() {
            self.state_log.log("xdp dataplane reconcile: no entries passed xdp preparation".into());
            self.last_bridge_log = log_kernel_line_set_delta(&self.last_bridge_log, &BTreeSet::new());
            if let Err(err) = self.clear_active_rules_locked_preserve_flows() {
                self.cleanup_locked();
                for rule in rules {
                    results.insert(rule.id, KernelRuleApplyResult::error(format!("{err:#}")));
                }
            }
            return (results, None);
        }

        // Rules held through interface inventory jitter can name an
        // interface that is gone; nothing is attached there (see
        // withoutGoneLinks).
        let (required_if_indices, vanished_if_indices) = without_gone_xdp_links(&collect_xdp_interfaces(&prepared), &kernel_link_index_gone);
        self.log_vanished_xdp_links_locked(&vanished_if_indices);
        let unchanged = self.same_prepared_rules_locked(&prepared, &required_if_indices);
        let (desired_local, local_ipv4_err) = match build_kernel_egress_nat_local_inventory(rules) {
            Ok(inventory) => (inventory, None),
            Err(err) => (KernelEgressNATLocalInventory::default(), Some(err)),
        };
        let desired_local_macs = build_xdp_kernel_local_mac_map(&prepared);
        // An unchanged entry set is steady unless a rebuild now gives the
        // maps the capacity the engine wants. Go returned as steady first,
        // so the rebuild its idle self-heal asked for never ran. Not while
        // the local inventory cannot be built: that rebuild would fail.
        let grow_maps = unchanged && local_ipv4_err.is_none() && self.begin_map_growth_rebuild_locked(&prepared);
        let same_prepared = unchanged && !grow_maps;
        if let (Some(err), false) = (&local_ipv4_err, same_prepared) {
            let msg = format!("build xdp egress nat local IPv4 inventory: {err:#}");
            let results = self.fail_reconcile_locked(results, rules, &msg, Some(format!("xdp dataplane reconcile: {msg}")));
            return (results, None);
        }
        if same_prepared {
            if let Some(coll) = self.coll.clone() {
                if let Some(err) = &local_ipv4_err {
                    log::printf!("xdp dataplane reconcile: keep current local IPv4 bypass inventory after refresh failure: {err:#}");
                } else {
                    match lookup_xdp_collection_pieces(Some(&coll)) {
                        Err(err) => log::printf!("xdp dataplane reconcile: refresh local IPv4 bypass inventory skipped: {err:#}"),
                        Ok(pieces) if pieces.local_ipv4s.is_none() => {
                            if !kernel_egress_nat_local_inventory_parts(&desired_local).0.is_empty() {
                                log::printf!(
                                    "xdp dataplane reconcile: refresh local IPv4 bypass inventory skipped: embedded xdp eBPF object is missing map {}",
                                    quote(KERNEL_LOCAL_IPV4_MAP_NAME)
                                );
                            }
                        }
                        Ok(pieces) => {
                            if let Err(err) = sync_kernel_egress_nat_local_maps(pieces.local_ipv4s, pieces.local_nets, &desired_local) {
                                log::printf!("xdp dataplane reconcile: refresh local IPv4 bypass inventory failed: {err:#}");
                            }
                        }
                    }
                }
                match lookup_xdp_collection_pieces(Some(&coll)) {
                    Err(err) => log::printf!("xdp dataplane reconcile: refresh local MAC guard map skipped: {err:#}"),
                    Ok(pieces) => {
                        if let Err(err) = sync_kernel_local_mac_map(pieces.local_macs, Some(&desired_local_macs)) {
                            log::printf!("xdp dataplane reconcile: refresh local MAC guard map failed: {err:#}");
                        }
                    }
                }
            }
            self.last_reconcile_mode = "steady".into();
            metrics.applied_entries = prepared.len() as i64;
            self.state_log.log(format!("xdp dataplane reconcile: entry set unchanged, keeping {} active kernel entry(s)", prepared.len()));
            for rule in rules {
                if results.get(&rule.id).map(|current| !current.error.is_empty()).unwrap_or(false) {
                    continue;
                }
                results.insert(rule.id, KernelRuleApplyResult::running(KERNEL_ENGINE_XDP));
            }
            return (results, None);
        }

        let mut spec = match load_embedded_xdp_collection_spec(conf.prepare_options.enable_traffic_stats) {
            Ok(spec) => spec,
            Err(err) => {
                let msg = format!("{err:#}");
                let log = format!("xdp dataplane reconcile: load embedded object failed: {msg}");
                return (self.fail_reconcile_locked(results, rules, &msg, Some(log)), None);
            }
        };
        if let Err(err) = validate_xdp_collection_spec(Some(&spec)) {
            let msg = format!("{err:#}");
            let log = format!("xdp dataplane reconcile: object validation failed: {msg}");
            return (self.fail_reconcile_locked(results, rules, &msg, Some(log)), None);
        }
        let (current_counts, use_nat_maps) = self.rebuild_counts_locked(&prepared);
        let current_nat_entries = current_counts.nat_entries;
        let capacities_for = |counts: &KernelRuntimeMapCountSnapshot| self.unheld_map_capacities_locked(&prepared, counts, use_nat_maps);
        let mut desired_capacities = capacities_for(&current_counts);
        if self.coll.is_none() {
            desired_capacities = kernel_hot_restart_map_capacities(KERNEL_ENGINE_XDP, desired_capacities, &hotrestart::spec_layout_fits(&spec), &capacities_for);
        }
        // A growth the memory does not give waits (not in Go).
        let desired_capacities = kernel_runtime_rebuild_map_capacities(
            "xdp dataplane reconcile",
            self.coll.as_deref(),
            &self.current_map_capacities_locked(),
            desired_capacities,
            use_nat_maps,
            &spec,
        );
        let desired_capacities = match apply_kernel_map_capacities(&mut spec, &desired_capacities, use_nat_maps).map(|()| desired_capacities) {
            Ok(capacities) => capacities,
            Err(err) => {
                let msg = format!("{err:#}");
                let log = format!("xdp dataplane reconcile: map capacity setup failed: {msg}");
                return (self.fail_reconcile_locked(results, rules, &msg, Some(log)), None);
            }
        };
        let plan = XdpRebuildPlan {
            live_replacements: Vec::new(),
            old_stats: None,
            desired_capacities,
            actual_capacities: desired_capacities,
            flow_migration_flags: 0,
            use_nat_maps,
        };
        let results = self.reconcile_rebuild_locked(
            rules,
            &prepared,
            spec,
            plan,
            current_nat_entries,
            required_if_indices,
            vanished_if_indices,
            &desired_local,
            &desired_local_macs,
            results,
            metrics,
        );
        if grow_maps {
            self.end_map_growth_rebuild_locked(&prepared);
        } else {
            // A rebuild for other reasons: growth is judged afresh.
            self.map_growth_retry_at = None;
        }
        (results, None)
    }

    /// The collection rebuild of Go `Reconcile`: a new collection from the
    /// embedded spec, carrying over the flow/NAT maps (live preserve) or
    /// adopting a predecessor's (hot restart), then the map contents, the
    /// attachments, the flow purge and the switch to the new collection.
    #[allow(clippy::too_many_arguments)]
    fn reconcile_rebuild_locked(
        &mut self,
        rules: &[Rule],
        prepared: &[PreparedXDPKernelRule],
        spec: CollectionSpec,
        mut plan: XdpRebuildPlan,
        current_nat_entries: i64,
        required_if_indices: Vec<i64>,
        mut vanished_if_indices: Vec<i64>,
        desired_local: &KernelEgressNATLocalInventory,
        desired_local_macs: &BTreeMap<u32, KernelLocalMACValue>,
        results: KernelRuleApplyResults,
        metrics: &mut KernelReconcileMetrics,
    ) -> KernelRuleApplyResults {
        let conf = self.conf.clone();
        let desired_capacities = plan.desired_capacities;
        let prefer_fresh_map_growth = self.should_prefer_fresh_map_growth_locked(&desired_capacities);
        if prefer_fresh_map_growth {
            log::printf!(
                "xdp dataplane reconcile: flow maps are idle and below desired capacity, rebuilding xdp collection to clear degraded state"
            );
        }

        let memlock_err = ensure_memlock();
        if let Some(err) = memlock_err {
            log::printf!("xdp dataplane reconcile: memlock auto-raise unavailable: {err} ({}); continuing with current limit", kernel_memlock_status());
        }
        if self.rules_map_capacity != desired_capacities.rules
            || self.flows_map_capacity != desired_capacities.flows
            || self.nat_map_capacity != desired_capacities.nat_ports
        {
            if plan.use_nat_maps {
                log::printf!(
                    "xdp dataplane reconcile: rules/stats={}({}) flows={}({}) nat={}({}) requested_entries={}",
                    desired_capacities.rules,
                    kernel_rules_map_capacity_mode(conf.rules_map_limit),
                    desired_capacities.flows,
                    kernel_flows_map_capacity_mode(conf.flows_map_limit),
                    desired_capacities.nat_ports,
                    kernel_nat_map_capacity_mode(conf.nat_map_limit),
                    prepared.len()
                );
            } else {
                log::printf!(
                    "xdp dataplane reconcile: rules/stats={}({}) flows={}({}) requested_entries={}",
                    desired_capacities.rules,
                    kernel_rules_map_capacity_mode(conf.rules_map_limit),
                    desired_capacities.flows,
                    kernel_flows_map_capacity_mode(conf.flows_map_limit),
                    prepared.len()
                );
            }
        }

        let old_coll = self.coll.clone();
        let mut hot_restart_state: Option<KernelHotRestartMapState> = None;
        if let Some(old) = old_coll.as_deref() {
            if !prefer_fresh_map_growth {
                let existing_migration_flags = match xdp_old_flow_migration_flags_from_runtime_map_refs(&kernel_runtime_map_refs_from_collection(Some(old)))
                {
                    Ok(flags) => flags,
                    Err(flow_state_err) => {
                        let msg = format!("inspect xdp old-bank flow state: {flow_state_err:#}");
                        let log = format!("xdp dataplane reconcile: {msg}");
                        return self.fail_reconcile_locked(results, rules, &msg, Some(log));
                    }
                };
                let present = |name: &str| coll_map(old, name).is_some();
                let replace = |plan: &mut XdpRebuildPlan, target: &'static str, source: &'static str| {
                    if present(source) {
                        plan.live_replacements.push((target, source));
                    }
                };
                if existing_migration_flags != 0 {
                    // IPv6 placeholders while IPv6 rules now need sized maps
                    // take the free old IPv6 bank (see the TC engine).
                    let grow_v6 = desired_capacities.ipv6
                        && existing_migration_flags & XDP_FLOW_MIGRATION_FLAG_V6_OLD == 0
                        && coll_map(old, KERNEL_FLOWS_MAP_NAME_V6).is_some_and(|m| kernel_map_is_placeholder(m.max_entries()));
                    for name in [KERNEL_FLOWS_MAP_NAME_V4, KERNEL_FLOWS_MAP_NAME_V6] {
                        let v6 = name == KERNEL_FLOWS_MAP_NAME_V6;
                        if v6 && grow_v6 {
                            continue;
                        }
                        if let Some(flows_map) = coll_map(old, name) {
                            plan.live_replacements.push((name, name));
                            let flow_capacity = flows_map.max_entries() as i64;
                            if flow_capacity < plan.actual_capacities.flows && !(v6 && kernel_map_is_placeholder(flows_map.max_entries())) {
                                plan.actual_capacities.flows = flow_capacity;
                            }
                        }
                    }
                    if existing_migration_flags & XDP_FLOW_MIGRATION_FLAG_V4_OLD != 0 {
                        replace(&mut plan, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4);
                        if current_nat_entries > 0 {
                            replace(&mut plan, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4);
                            replace(&mut plan, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4);
                        }
                    }
                    if existing_migration_flags & XDP_FLOW_MIGRATION_FLAG_V6_OLD != 0 {
                        replace(&mut plan, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6);
                        if current_nat_entries > 0 {
                            replace(&mut plan, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6);
                            replace(&mut plan, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6);
                        }
                    }
                    if current_nat_entries > 0 {
                        for name in [KERNEL_NAT_PORTS_MAP_NAME_V4, KERNEL_NAT_PORTS_MAP_NAME_V6] {
                            let v6 = name == KERNEL_NAT_PORTS_MAP_NAME_V6;
                            if v6 && grow_v6 {
                                continue;
                            }
                            if let Some(nat_map) = coll_map(old, name) {
                                plan.live_replacements.push((name, name));
                                let nat_capacity = nat_map.max_entries() as i64;
                                if nat_capacity < plan.actual_capacities.nat_ports && !(v6 && kernel_map_is_placeholder(nat_map.max_entries())) {
                                    plan.actual_capacities.nat_ports = nat_capacity;
                                }
                            }
                        }
                        replace(&mut plan, KERNEL_NAT_PEERS_MAP_NAME_V4, KERNEL_NAT_PEERS_MAP_NAME_V4);
                        if !grow_v6 {
                            replace(&mut plan, KERNEL_NAT_PEERS_MAP_NAME_V6, KERNEL_NAT_PEERS_MAP_NAME_V6);
                        }
                    }
                    plan.flow_migration_flags = existing_migration_flags;
                    if grow_v6 {
                        replace(&mut plan, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6, KERNEL_FLOWS_MAP_NAME_V6);
                        if current_nat_entries > 0 {
                            replace(&mut plan, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, KERNEL_NAT_PORTS_MAP_NAME_V6);
                            replace(&mut plan, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6, KERNEL_NAT_PEERS_MAP_NAME_V6);
                        }
                        plan.flow_migration_flags |= XDP_FLOW_MIGRATION_FLAG_V6_OLD;
                        log::printf!("xdp dataplane reconcile: sizing the IPv6 maps for IPv6 rules while the IPv4 banks drain");
                    }
                    if plan.actual_capacities.flows < desired_capacities.flows {
                        log::printf!(
                            "xdp dataplane reconcile: preserving active/old flow banks while migration is still draining; active flow map capacity={} remains below desired={}",
                            plan.actual_capacities.flows,
                            desired_capacities.flows
                        );
                    }
                    if plan.use_nat_maps && plan.actual_capacities.nat_ports > 0 && plan.actual_capacities.nat_ports < desired_capacities.nat_ports {
                        log::printf!(
                            "xdp dataplane reconcile: preserving active/old nat banks while migration is still draining; active nat map capacity={} remains below desired={}",
                            plan.actual_capacities.nat_ports,
                            desired_capacities.nat_ports
                        );
                    }
                } else {
                    // The active maps stay or become the old bank (see the
                    // TC engine). NAT maps without an entry do not decide:
                    // they stay when they fit, for what the old programs
                    // still add until they are replaced, else the new
                    // collection has its own.
                    let fits = hotrestart::spec_fits(&spec);
                    for banks in &hotrestart::FAMILY_BANKS {
                        let active = &banks.active;
                        let flows = coll_map(old, active.flows);
                        if flows.is_none() {
                            continue;
                        }
                        let nat_maps = [active.nat_ports, active.nat_peers].map(|name| (name, coll_map(old, name)));
                        let nat_stays = plan.use_nat_maps && hotrestart::bank_stays(&nat_maps, &fits);
                        let stays = hotrestart::bank_stays(&[(active.flows, flows)], &fits) && (nat_stays || current_nat_entries == 0);
                        let names = if stays { active } else { &banks.old };
                        replace(&mut plan, names.flows, active.flows);
                        let take_nat = if stays { nat_stays } else { current_nat_entries > 0 };
                        if take_nat {
                            replace(&mut plan, names.nat_ports, active.nat_ports);
                            replace(&mut plan, names.nat_peers, active.nat_peers);
                        }
                        if !stays {
                            plan.flow_migration_flags |= banks.old_flag;
                        }
                    }
                }
            }
            if let Some(stats_map) = coll_map(old, KERNEL_STATS_MAP_NAME) {
                if kernel_map_reusable_with_capacity(Some(stats_map), desired_capacities.rules) {
                    plan.live_replacements.push((KERNEL_STATS_MAP_NAME, KERNEL_STATS_MAP_NAME));
                } else {
                    plan.old_stats = Some(OldStatsSource::Live);
                    log::printf!(
                        "xdp dataplane reconcile: recreating {} map with capacity={} (existing={} too small)",
                        KERNEL_STATS_MAP_NAME,
                        desired_capacities.rules,
                        stats_map.max_entries()
                    );
                }
            }
        } else {
            match kernel_xdp_hot_restart_object_hash(conf.prepare_options.enable_traffic_stats) {
                Err(hash_err) => {
                    log::printf!(
                        "xdp dataplane hot restart: xdp handoff unavailable because current object fingerprint could not be calculated; falling back to fresh maps (cold restart): {hash_err:#}"
                    );
                    cleanup_stale_xdp_hot_restart_state_or_clear();
                }
                Ok(object_hash) => {
                    let options = kernel_xdp_hot_restart_validation_options(&object_hash, conf.prepare_options.enable_traffic_stats);
                    match load_xdp_kernel_hot_restart_state(&desired_capacities, &options, &hotrestart::spec_fits(&spec)) {
                        Err(err) => {
                            if is_kernel_hot_restart_incompatible(&err) {
                                log::printf!(
                                    "xdp dataplane hot restart: preserved xdp handoff is incompatible, abandoning handoff and falling back to fresh maps (cold restart): {}",
                                    kernel_hot_restart_incompatibility_reason(&err)
                                );
                            } else {
                                log::printf!("xdp dataplane hot restart: load xdp state failed, cleaning stale hot restart state: {err:#}");
                            }
                            cleanup_stale_xdp_hot_restart_state_or_clear();
                        }
                        Ok(None) => {}
                        Ok(Some(mut state)) => {
                            if let Err(err) = validate_kernel_hot_restart_map_replacements(&spec, &state.replacements, hotrestart::FLEXIBLE_CAPACITY_MAPS) {
                                log::printf!(
                                    "xdp dataplane hot restart: preserved xdp maps are incompatible, abandoning handoff and falling back to fresh maps (cold restart): {}",
                                    kernel_hot_restart_incompatibility_reason(&err)
                                );
                                state.close();
                                cleanup_stale_xdp_hot_restart_state_or_clear();
                            } else {
                                if state.old_stats_map.is_some() {
                                    plan.old_stats = Some(OldStatsSource::HotRestart);
                                }
                                plan.actual_capacities = state.actual_capacities;
                                plan.flow_migration_flags = state.xdp_flow_migration_flags;
                                if KERNEL_NAT_MAP_NAMES.iter().any(|name| state.replacements.contains_key(*name)) {
                                    plan.use_nat_maps = true;
                                }
                                if plan.actual_capacities.flows < desired_capacities.flows {
                                    log::printf!(
                                        "xdp dataplane hot restart: preserving pinned active/old flow banks while migration is still draining; active flow map capacity={} remains below desired={}",
                                        plan.actual_capacities.flows,
                                        desired_capacities.flows
                                    );
                                }
                                if plan.use_nat_maps
                                    && plan.actual_capacities.nat_ports > 0
                                    && plan.actual_capacities.nat_ports < desired_capacities.nat_ports
                                {
                                    log::printf!(
                                        "xdp dataplane hot restart: preserving pinned active/old nat banks while migration is still draining; active nat map capacity={} remains below desired={}",
                                        plan.actual_capacities.nat_ports,
                                        desired_capacities.nat_ports
                                    );
                                }
                                if let Some(old_stats) = &state.old_stats_map {
                                    log::printf!(
                                        "xdp dataplane hot restart: recreating {} map with capacity={} (pinned={} too small)",
                                        KERNEL_STATS_MAP_NAME,
                                        desired_capacities.rules,
                                        old_stats.max_entries()
                                    );
                                }
                                log::printf!(
                                    "xdp dataplane hot restart: adopting pinned xdp maps={} from {}",
                                    state.replacement_map_names().join(","),
                                    hotrestart::engine_dir(KERNEL_ENGINE_XDP).display()
                                );
                                hot_restart_state = Some(state);
                            }
                        }
                    }
                }
            }
        }

        let mut load = {
            let replacements: HashMap<String, &Map> = match hot_restart_state.as_ref() {
                Some(state) => state.replacements.iter().map(|(name, m)| (name.clone(), m)).collect(),
                None => plan
                    .live_replacements
                    .iter()
                    .filter_map(|(target, source)| old_coll.as_deref().and_then(|old| coll_map(old, source)).map(|m| (target.to_string(), m)))
                    .collect(),
            };
            if !replacements.is_empty() {
                let preserved: BTreeMap<String, MapDescriptor> = replacements.iter().map(|(name, m)| (name.clone(), m.descriptor())).collect();
                hotrestart::spec_with_replacement_capacities(&spec, &preserved)
                    .map_err(|err| err.context("prepare xdp collection replacement maps"))
                    .and_then(|load_spec| Collection::new_with_options(&load_spec, &CollectionOptions::kernel(replacements)))
            } else {
                Collection::new_with_options(&spec, &CollectionOptions::kernel(HashMap::new()))
            }
        };
        if let (Err(err), true) = (&load, hot_restart_state.is_some()) {
            log::printf!(
                "xdp dataplane hot restart: xdp handoff failed during collection load, abandoning handoff and falling back to fresh maps (cold restart): {err}"
            );
            if let Some(mut state) = hot_restart_state.take() {
                state.close();
            }
            plan.old_stats = None;
            plan.actual_capacities = desired_capacities;
            plan.flow_migration_flags = 0;
            cleanup_stale_xdp_hot_restart_state_or_clear();
            load = Collection::new_with_options(&spec, &CollectionOptions::kernel(HashMap::new()));
        }
        let coll = match load {
            Ok(coll) => Arc::new(coll),
            Err(err) => {
                for line in kernel_verifier_log_lines(&err) {
                    log_line(&line);
                }
                let msg = kernel_program_load_error("xdp", &err, memlock_err);
                let mut results = results;
                if self.apply_retained_rules_on_failure_locked(&mut results, rules, &msg) {
                    return results;
                }
                self.disable_locked(&kernel_program_unavailable_reason("xdp", &err));
                self.cleanup_locked();
                log::printf!("xdp dataplane reconcile: collection load failed: {msg}");
                for rule in rules {
                    results.insert(rule.id, KernelRuleApplyResult::error(msg.clone()));
                }
                return results;
            }
        };

        let pieces = match lookup_xdp_collection_pieces(Some(&coll)) {
            Ok(pieces) => pieces,
            Err(err) => {
                let msg = format!("{err:#}");
                let log = format!("xdp dataplane reconcile: object lookup failed: {msg}");
                return self.fail_reconcile_locked(results, rules, &msg, Some(log));
            }
        };
        let install = XdpInstall {
            rules,
            prepared,
            plan: &plan,
            required_if_indices: &required_if_indices,
            desired_local,
            desired_local_macs,
            old_coll: old_coll.as_deref(),
        };
        self.rebuild_install_locked(&install, &coll, &pieces, &mut vanished_if_indices, results, metrics, &mut hot_restart_state)
    }

    /// The rebuild steps after the new collection loaded.
    #[allow(clippy::too_many_arguments)]
    fn rebuild_install_locked(
        &mut self,
        install: &XdpInstall<'_>,
        coll: &Arc<Collection>,
        pieces: &XdpCollectionPieces<'_>,
        vanished_if_indices: &mut Vec<i64>,
        mut results: KernelRuleApplyResults,
        metrics: &mut KernelReconcileMetrics,
        hot_restart_state: &mut Option<KernelHotRestartMapState>,
    ) -> KernelRuleApplyResults {
        let (rules, prepared, plan) = (install.rules, install.prepared, install.plan);
        if let Err(err) = configure_xdp_program_chain(pieces) {
            let msg = format!("configure xdp program chain: {err:#}");
            let log = format!("xdp dataplane program chain setup failed: {err:#}");
            return self.fail_reconcile_locked(results, rules, &msg, Some(log));
        }
        if let Err(err) = configure_xdp_flow_migration_state(pieces, plan.flow_migration_flags) {
            let msg = format!("configure xdp flow migration state: {err:#}");
            let log = format!("xdp dataplane flow migration state setup failed: {err:#}");
            return self.fail_reconcile_locked(results, rules, &msg, Some(log));
        }
        if let Some(source) = plan.old_stats {
            let mut hot_restart_stats = None;
            let old_stats_map = match source {
                OldStatsSource::Live => install.old_coll.and_then(|old| coll_map(old, KERNEL_STATS_MAP_NAME)),
                OldStatsSource::HotRestart => {
                    hot_restart_stats = hot_restart_state.as_mut().and_then(|state| state.old_stats_map.take());
                    hot_restart_stats.as_ref()
                }
            };
            if let Some(old_stats_map) = old_stats_map {
                if let Err(err) = copy_kernel_stats_map(coll_map(coll, KERNEL_STATS_MAP_NAME), old_stats_map) {
                    log::printf!("xdp dataplane reconcile: copy {KERNEL_STATS_MAP_NAME} contents failed: {err:#}");
                    self.stats_correction = BTreeMap::new();
                }
            }
            // The pinned stats map closes here (Go oldStatsMap.Close()).
            drop(hot_restart_stats);
        }
        let mut hot_restart_stats_correction = BTreeMap::new();
        if hot_restart_state.is_some() {
            match reconcile_kernel_stats_correction_from_runtime_maps(
                coll_map(coll, KERNEL_STATS_MAP_NAME),
                &kernel_runtime_map_refs_from_collection(Some(coll)),
            ) {
                Err(err) => log::printf!("xdp dataplane hot restart: reconcile xdp stats against flows failed: {err:#}"),
                Ok(correction) => hot_restart_stats_correction = correction,
            }
        }
        if let Err(err) = sync_kernel_occupancy_map_from_collection_exact(coll, plan.use_nat_maps) {
            log::printf!("xdp dataplane reconcile: sync xdp occupancy counters failed before attach: {err:#}");
        }
        if let Err(err) = sync_kernel_nat_config_map(pieces.nat_config_v4, self.conf.nat_port_min, self.conf.nat_port_max, 0) {
            let msg = format!("sync xdp nat config map: {err:#}");
            let log = format!("xdp dataplane nat config map sync failed: {err:#}");
            return self.fail_reconcile_locked(results, rules, &msg, Some(log));
        }
        if pieces.local_ipv4s.is_some() {
            if let Err(err) = sync_kernel_egress_nat_local_maps(pieces.local_ipv4s, pieces.local_nets, install.desired_local) {
                let msg = format!("sync xdp local IPv4 bypass map: {err:#}");
                let log = format!("xdp dataplane local IPv4 bypass map sync failed: {err:#}");
                return self.fail_reconcile_locked(results, rules, &msg, Some(log));
            }
        } else if !kernel_egress_nat_local_inventory_parts(install.desired_local).0.is_empty() {
            let msg = format!("embedded xdp eBPF object is missing map {}; rebuild the xdp eBPF object", quote(KERNEL_LOCAL_IPV4_MAP_NAME));
            let log = format!("xdp dataplane local IPv4 bypass map sync failed: {msg}");
            return self.fail_reconcile_locked(results, rules, &msg, Some(log));
        }
        if let Err(err) = sync_kernel_local_mac_map(pieces.local_macs, Some(install.desired_local_macs)) {
            let msg = format!("sync xdp local MAC guard map: {err:#}");
            let log = format!("xdp dataplane local MAC guard map sync failed: {err:#}");
            return self.fail_reconcile_locked(results, rules, &msg, Some(log));
        }
        if let Err(err) = sync_xdp_redirect_map(pieces.redirect_map, install.required_if_indices) {
            let msg = format!("sync xdp redirect map: {err:#}");
            let log = format!("xdp dataplane redirect map sync failed: {err:#}");
            return self.fail_reconcile_locked(results, rules, &msg, Some(log));
        }
        if let Err(err) = sync_prepared_xdp_kernel_rule_maps(pieces, prepared) {
            let msg = format!("sync xdp rule maps: {err:#}");
            let log = format!("xdp dataplane rule map sync failed: {err:#}");
            return self.fail_reconcile_locked(results, rules, &msg, Some(log));
        }

        let Some(prog) = pieces.prog else {
            return self.fail_reconcile_locked(results, rules, "xdp object is missing required program or maps", None);
        };
        let program_id = kernel_program_id(Some(prog));
        let old_attachments = self.attachments.clone();
        let old_prog = xdp_collection_program(install.old_coll);
        let generic_offload_guard = xdp_prepared_rules_need_generic_offload_guard(prepared);
        let mut new_attachments: Vec<XdpAttachment> = Vec::with_capacity(install.required_if_indices.len());
        let attach_started_at = GoTime::now();
        for &ifindex in install.required_if_indices {
            let att = match self.attach_program_locked(ifindex, prog, old_prog, &old_attachments, generic_offload_guard) {
                Ok(att) => att,
                Err(_) if kernel_link_index_gone(ifindex) => {
                    // The interface went away after the targets were checked.
                    vanished_if_indices.push(ifindex);
                    self.log_vanished_xdp_links_locked(vanished_if_indices);
                    continue;
                }
                Err(err) => {
                    self.discard_attachments_locked(&new_attachments);
                    let msg = format!("attach xdp program on ifindex {ifindex}: {err:#}");
                    let log = format!("xdp dataplane attach failed: ifindex={ifindex} err={err:#}");
                    return self.fail_reconcile_locked(results, rules, &msg, Some(log));
                }
            };
            new_attachments.push(att);
        }
        metrics.attach_duration = GoTime::since(&attach_started_at);
        metrics.attaches = new_attachments.len() as i64;

        if new_attachments.is_empty() && vanished_if_indices.is_empty() {
            return self.fail_reconcile_locked(results, rules, "xdp dataplane did not attach to any interface", None);
        }

        for item in prepared {
            if results.get(&item.rule.id).map(|current| !current.error.is_empty()).unwrap_or(false) {
                continue;
            }
            results.insert(item.rule.id, KernelRuleApplyResult::running(KERNEL_ENGINE_XDP));
        }
        let flow_purge_targets = collect_prepared_xdp_kernel_rule_flow_purge_targets(&self.deferred_flows.baseline(&self.prepared_rules), prepared);
        self.flow_purge_retry.add(&flow_purge_targets);
        let flow_purge_attempt = self.flow_purge_retry.snapshot();
        let mut purge_corrections = BTreeMap::new();
        let mut purged_flows = 0;
        if !flow_purge_attempt.is_empty() {
            let flow_purge_started_at = GoTime::now();
            let refs = kernel_runtime_map_refs_from_collection(Some(coll));
            let (corrections, deleted, purge) =
                self.flow_purge_retry.run(None, &mut |targets| purge_kernel_flows_for_targets(&refs, targets, true));
            purge_corrections = corrections;
            purged_flows = deleted;
            metrics.flow_purge_duration = GoTime::since(&flow_purge_started_at);
            if let Err(err) = &purge {
                log::printf!(
                    "xdp dataplane reconcile: purge stale xdp flow state after rebuild incomplete; retry queued for {} target(s): {err:#}",
                    flow_purge_attempt.len()
                );
            }
            if purged_flows > 0 || purge.is_err() {
                if let Err(sync_err) = sync_kernel_occupancy_map_from_collection_exact(coll, plan.use_nat_maps) {
                    log::printf!("xdp dataplane reconcile: resync xdp occupancy counters after rebuild purge failed: {sync_err:#}");
                }
            }
        }
        metrics.applied_entries = prepared.len() as i64;
        metrics.upserts = prepared.len() as i64;
        metrics.flow_purge_deleted = purged_flows;
        metrics.detaches = xdp_attachment_delete_count(&old_attachments, &new_attachments);

        self.state_log.log(format!(
            "xdp dataplane reconcile: applied {}/{} kernel entry(s) attachments={} mode={}",
            prepared.len(),
            rules.len(),
            new_attachments.len(),
            describe_xdp_attachment_modes(&new_attachments)
        ));
        self.last_bridge_log = log_kernel_line_set_delta(&self.last_bridge_log, &snapshot_prepared_xdp_bridge_entries(prepared));
        self.delete_stale_attachments_locked(&old_attachments, &new_attachments);
        self.coll = Some(coll.clone());
        self.attachments = new_attachments;
        self.prepared_rules = clone_prepared_xdp_kernel_rules(prepared);
        self.deferred_flows.reset();
        self.program_id = program_id;
        self.rules_map_capacity = plan.actual_capacities.rules;
        self.flows_map_capacity = plan.actual_capacities.flows;
        self.nat_map_capacity = plan.actual_capacities.nat_ports;
        // Kept IPv6 placeholders show in the loaded maps, not in the plan.
        let actual = KernelMapCapacities { ipv6: kernel_collection_ipv6_maps_sized(coll).unwrap_or(true), ..plan.actual_capacities };
        let needs_growth = kernel_runtime_needs_map_growth(&actual, &plan.desired_capacities, plan.use_nat_maps);
        self.degraded_source = if hot_restart_state.is_some() && needs_growth {
            KERNEL_RUNTIME_DEGRADED_SOURCE_HOT_RESTART.to_string()
        } else if needs_growth {
            KERNEL_RUNTIME_DEGRADED_SOURCE_LIVE_PRESERVE.to_string()
        } else {
            KERNEL_RUNTIME_DEGRADED_SOURCE_NONE.to_string()
        };
        self.flow_prune_state.reset();
        self.old_flow_prune_state.reset();
        self.old_banks = KernelOldBanks::loaded(plan.flow_migration_flags);
        self.nat_prune_state = KernelNATPruneState::default();
        self.last_reconcile_mode = "rebuild".into();
        self.maintenance_state.request_full();
        self.invalidate_runtime_map_count_cache_locked();
        self.invalidate_pressure_state_locked();
        if hot_restart_state.is_some() {
            self.stats_correction = hot_restart_stats_correction;
        }
        if purged_flows > 0 {
            merge_kernel_stats_corrections(&mut self.stats_correction, &purge_corrections);
            log::printf!(
                "xdp dataplane reconcile: purged {purged_flows} stale xdp flow entry(s) for {} changed rule revision(s)",
                flow_purge_attempt.len()
            );
        }
        if let Err(err) = write_kernel_runtime_metadata(KERNEL_ENGINE_XDP, &self.runtime_metadata()) {
            log::printf!("xdp dataplane runtime metadata: write xdp runtime metadata failed: {err:#}");
        }
        if hot_restart_state.is_some() {
            hotrestart::clear_state(KERNEL_ENGINE_XDP);
        }
        results
    }

    /// Go `prepareHotRestartLocked`: leaves the attachments in place and
    /// pins what a successor adopts. True when the close is done (handed
    /// off, or cleaned up after a failed handoff).
    pub fn prepare_hot_restart_locked(&mut self) -> bool {
        if !hotrestart::requested() {
            return false;
        }
        let Some(coll) = self.coll.clone() else { return false };
        if self.attachments.is_empty() {
            return false;
        }
        let enable_traffic_stats = self.conf.prepare_options.enable_traffic_stats;
        let object_hash = match kernel_xdp_hot_restart_object_hash(enable_traffic_stats) {
            Ok(hash) => hash,
            Err(err) => {
                log::printf!("xdp dataplane hot restart: fingerprint xdp object failed, falling back to full cleanup: {err:#}");
                self.cleanup_locked();
                return true;
            }
        };
        let refs = kernel_runtime_map_refs_from_collection(Some(&coll));
        let existing_migration_flags = match xdp_old_flow_migration_flags_from_runtime_map_refs(&refs) {
            Ok(flags) => flags,
            Err(err) => {
                log::printf!("xdp dataplane hot restart: inspect old-bank flow state failed, falling back to full cleanup: {err:#}");
                self.cleanup_locked();
                return true;
            }
        };
        let current_counts = self.current_runtime_map_counts_locked(&GoTime::now());
        let current_nat_entries = xdp_exact_nat_entries_for_preservation(&refs, current_counts.nat_entries, "xdp dataplane hot restart");
        let skip_stats = hotrestart::skip_stats_requested();
        if skip_stats {
            log::printf!("xdp dataplane hot restart: preserving flow map without {KERNEL_STATS_MAP_NAME} as requested");
        }
        // Pins go through second handles: a pin needs no more than the fd.
        let preserved =
            hotrestart::xdp_preserved_map_names(|name| coll.maps.contains_key(name), existing_migration_flags, current_nat_entries > 0, skip_stats);
        let pinned_maps = preserved
            .iter()
            .filter_map(|name| coll.maps.get(*name).map(|m| (*name, m)))
            .map(|(name, m)| m.try_clone().map(|m| (name, m)).map_err(anyhow::Error::from))
            .collect::<Result<Vec<_>>>()
            .and_then(|mut maps| {
                let mut refs: Vec<(&str, &mut Map)> = maps.iter_mut().map(|(name, m)| (*name, m)).collect();
                hotrestart::pin_maps(KERNEL_ENGINE_XDP, &mut refs).map_err(anyhow::Error::from)
            });
        if let Err(err) = pinned_maps {
            log::printf!("xdp dataplane hot restart: preserve xdp maps failed, falling back to full cleanup: {err:#}");
            self.cleanup_locked();
            return true;
        }
        // The IPv4/IPv6 split and every NAT path are tail calls. The
        // collection is closed below, and without the pin the kernel would
        // then empty xdp_prog_chain while the attachments wait for the
        // successor.
        let tail_calls = match coll.maps.get(KERNEL_XDP_PROGRAM_CHAIN_MAP_NAME) {
            None => Ok(()),
            Some(m) => m.try_clone().and_then(|mut m| hotrestart::pin_tail_calls(KERNEL_ENGINE_XDP, KERNEL_XDP_PROGRAM_CHAIN_MAP_NAME, &mut m)),
        };
        if let Err(err) = tail_calls {
            hotrestart::clear_state(KERNEL_ENGINE_XDP);
            log::printf!("xdp dataplane hot restart: preserve xdp tail-call chain failed, falling back to full cleanup: {err}");
            self.cleanup_locked();
            return true;
        }
        let meta = self.hot_restart_metadata_with_rule_state(kernel_hot_restart_xdp_metadata_for_hot_restart(
            &self.attachments,
            &object_hash,
            enable_traffic_stats,
        ));
        if let Err(err) = write_kernel_hot_restart_metadata(KERNEL_ENGINE_XDP, &meta) {
            hotrestart::clear_state(KERNEL_ENGINE_XDP);
            log::printf!("xdp dataplane hot restart: write xdp metadata failed, falling back to full cleanup: {err:#}");
            self.cleanup_locked();
            return true;
        }
        log::printf!(
            "xdp dataplane hot restart: preserved xdp session state at {}, leaving {} attachment(s) active for successor",
            hotrestart::engine_dir(KERNEL_ENGINE_XDP).display(),
            self.attachments.len()
        );
        self.reset_runtime_bookkeeping_locked();
        self.coll = None;
        true
    }

    /// The bookkeeping both `prepareHotRestartLocked` and `cleanupLocked`
    /// reset.
    fn reset_runtime_bookkeeping_locked(&mut self) {
        self.attachments = Vec::new();
        self.prepared_rules = Vec::new();
        self.program_id = 0;
        self.rules_map_capacity = 0;
        self.flows_map_capacity = 0;
        self.nat_map_capacity = 0;
        self.last_reconcile_mode = String::new();
        self.degraded_source = KERNEL_RUNTIME_DEGRADED_SOURCE_NONE.to_string();
        self.stats_correction = BTreeMap::new();
        self.flow_purge_retry.reset();
        self.deferred_flows.reset();
        self.flow_prune_state = KernelFlowPruneState::default();
        self.old_flow_prune_state = KernelFlowPruneState::default();
        self.old_banks = KernelOldBanks::default();
        self.maintenance_state.reset();
        self.invalidate_runtime_map_count_cache_locked();
        self.invalidate_pressure_state_locked();
    }

    /// Go `cleanupLocked`: detaches every interface and closes the
    /// collection.
    pub fn cleanup_locked(&mut self) {
        for att in self.attachments.iter().rev() {
            if let Err(err) = detach_xdp_attachment(att) {
                log::printf!(
                    "xdp dataplane cleanup: detach ifindex={} mode={} failed: {err:#}",
                    att.ifindex,
                    xdp_attach_flags_label(att.flags)
                );
            }
        }
        clear_kernel_runtime_metadata(KERNEL_ENGINE_XDP);
        self.reset_runtime_bookkeeping_locked();
        self.coll = None;
    }

    /// Go `applyRetainedRulesOnFailureLocked`.
    pub fn apply_retained_rules_on_failure_locked(&mut self, results: &mut KernelRuleApplyResults, rules: &[Rule], reason: &str) -> bool {
        let retained = match self.retain_matching_rules_locked(rules) {
            Ok(retained) => retained,
            Err(err) => {
                log::printf!("xdp dataplane reconcile: failed to retain active xdp rules after rebuild failure: {err:#}");
                self.cleanup_locked();
                return false;
            }
        };
        if retained.is_empty() {
            return false;
        }
        log::printf!("xdp dataplane reconcile: rebuild failed, preserving {} active xdp rule(s): {reason}", retained.len());
        for rule in rules {
            if retained.contains(&rule.id) {
                results.insert(rule.id, KernelRuleApplyResult::running(KERNEL_ENGINE_XDP));
                continue;
            }
            if results.get(&rule.id).map(|current| current.running).unwrap_or(false) {
                continue;
            }
            results.insert(rule.id, KernelRuleApplyResult::error(reason));
        }
        true
    }

    /// Go `retainMatchingRulesLocked`: keeps the prepared rules the desired
    /// rules still match and deletes the others' rule keys.
    pub fn retain_matching_rules_locked(&mut self, rules: &[Rule]) -> Result<BTreeSet<i64>> {
        let mut retained = BTreeSet::new();
        let Some(coll) = self.coll.clone() else { return Ok(retained) };
        if self.prepared_rules.is_empty() {
            return Ok(retained);
        }
        let pieces = lookup_xdp_collection_pieces(Some(&coll))?;
        let desired_by_key = index_kernel_rules_by_match_key(rules);
        let mut kept = Vec::with_capacity(self.prepared_rules.len());
        for item in &self.prepared_rules {
            if let Some(desired) = match_desired_kernel_rule(&desired_by_key, &item.rule) {
                kept.push(item.clone());
                retained.insert(desired.id);
                continue;
            }
            if let Err(err) = delete_prepared_xdp_kernel_rule_map_entry(&pieces, item) {
                if !is_key_not_exist(&err) {
                    return Err(err.context(format!("delete stale preserved xdp rule {}", item.rule.id)));
                }
            }
        }
        self.prepared_rules = kept;
        let refs = kernel_runtime_map_refs_from_collection(Some(&coll));
        self.rules_map_capacity = kernel_runtime_rule_map_capacity(&refs);
        self.flows_map_capacity = kernel_runtime_flow_map_capacity(&refs);
        self.nat_map_capacity = kernel_runtime_nat_map_capacity(&refs);
        self.flow_prune_state.reset();
        self.old_flow_prune_state.reset();
        self.nat_prune_state = KernelNATPruneState::default();
        self.maintenance_state.request_full();
        self.invalidate_runtime_map_count_cache_locked();
        self.invalidate_pressure_state_locked();
        Ok(retained)
    }

    /// Go `clearActiveRulesLockedPreserveFlows`: the "cleared" reconcile.
    /// Rule keys go, flows stay (deferred), attachments stay.
    pub fn clear_active_rules_locked_preserve_flows(&mut self) -> Result<()> {
        let Some(coll) = self.coll.clone() else {
            if !hotrestart::state_exists(KERNEL_ENGINE_XDP) {
                cleanup_orphan_xdp_kernel_runtime_state().map_err(|err| err.context("cleanup xdp orphan runtime state"))?;
            }
            cleanup_stale_xdp_kernel_hot_restart_state().map_err(|err| err.context("cleanup stale xdp hot restart state"))?;
            self.cleanup_locked();
            return Ok(());
        };
        let pieces = lookup_xdp_collection_pieces(Some(&coll))?;
        for item in &self.prepared_rules {
            delete_prepared_xdp_kernel_rule_map_entry(&pieces, item).map_err(|err| err.context("clear xdp rule key during drain"))?;
        }
        if pieces.local_ipv4s.is_some() {
            sync_kernel_egress_nat_local_maps(pieces.local_ipv4s, pieces.local_nets, &KernelEgressNATLocalInventory::default())
                .map_err(|err| err.context("clear xdp local IPv4 bypass map during drain"))?;
        }
        sync_kernel_local_mac_map(pieces.local_macs, None).map_err(|err| err.context("clear xdp local MAC guard map during drain"))?;
        let drained = clone_prepared_xdp_kernel_rules(&self.prepared_rules);
        self.deferred_flows.record(drained, &GoTime::now());
        self.prepared_rules = Vec::new();
        let refs = kernel_runtime_map_refs_from_collection(Some(&coll));
        self.rules_map_capacity = kernel_runtime_rule_map_capacity(&refs);
        self.flows_map_capacity = kernel_runtime_flow_map_capacity(&refs);
        self.nat_map_capacity = kernel_runtime_nat_map_capacity(&refs);
        self.last_reconcile_mode = "cleared".into();
        self.degraded_source = KERNEL_RUNTIME_DEGRADED_SOURCE_NONE.to_string();
        self.maintenance_state.reset();
        self.invalidate_runtime_map_count_cache_locked();
        self.invalidate_pressure_state_locked();
        if !self.attachments.is_empty() {
            if let Err(err) = write_kernel_runtime_metadata(KERNEL_ENGINE_XDP, &self.runtime_metadata()) {
                log::printf!("xdp dataplane runtime metadata: refresh xdp runtime metadata failed after rule drain: {err:#}");
            }
        }
        self.state_log.log("xdp dataplane reconcile: drained active rules, preserving flows for existing connections".into());
        Ok(())
    }

    /// Go `flowMaintenanceBudgetLocked`.
    pub fn flow_maintenance_budget_locked(&self) -> i64 {
        if let Some(coll) = self.coll.as_deref() {
            let total_capacity = kernel_runtime_flow_map_capacity(&kernel_runtime_map_refs_from_collection(Some(coll)));
            if total_capacity > 0 {
                return kernel_flow_maintenance_budget_for_capacity(total_capacity);
            }
        }
        kernel_flow_maintenance_budget_for_capacity(self.flows_map_capacity)
    }

    /// Go `flowMaintenanceBudgetsLocked`: the budget split between the
    /// families that have flow maps (IPv6 placeholders are not in `refs`).
    pub fn flow_maintenance_budgets_locked(&self, refs: &KernelRuntimeMapRefs<'_>) -> (i64, i64) {
        let base_budget = self.flow_maintenance_budget_locked();
        let have_v4 = refs.flows_v4.is_some() || refs.flows_old_v4.is_some();
        let have_v6 = refs.flows_v6.is_some() || refs.flows_old_v6.is_some();
        kernel_flow_maintenance_family_budgets(base_budget, have_v4, have_v6)
    }

    /// Go `disableLocked`.
    pub fn disable_locked(&mut self, reason: &str) {
        if go_trim_space(reason).is_empty() {
            return;
        }
        self.available = false;
        self.available_reason = reason.to_string();
    }

    /// Go `samePreparedRulesLocked`: the "steady" check.
    pub fn same_prepared_rules_locked(&self, next: &[PreparedXDPKernelRule], required_if_indices: &[i64]) -> bool {
        if self.coll.is_none() || self.attachments.is_empty() {
            return false;
        }
        if self.prepared_rules.len() != next.len() {
            return false;
        }
        if self.prepared_rules.iter().zip(next).any(|(current, next)| !same_prepared_xdp_kernel_rule_dataplane(current, next)) {
            return false;
        }
        self.attachments_healthy_locked(required_if_indices)
    }

    /// Go `attachmentsHealthyLocked`.
    pub fn attachments_healthy_locked(&self, required_if_indices: &[i64]) -> bool {
        xdp_attachments_healthy(required_if_indices, &self.attachments, self.program_id)
    }

    /// Go `attachProgramLocked`: attaches `prog` to the interface in the
    /// first mode of the attach order that works; when the interface holds
    /// the previous program in a mode the order no longer allows, detaches
    /// it, retries and rolls back on failure.
    pub fn attach_program_locked(
        &mut self,
        ifindex: i64,
        prog: &Program,
        old_prog: Option<&Program>,
        old_attachments: &[XdpAttachment],
        generic_offload_guard: bool,
    ) -> Result<XdpAttachment> {
        let link = netlink::link_by_index(ifindex as i32).map_err(|err| err.context(format!("resolve interface by index {ifindex}")))?;
        let order = xdp_attach_order(&link, old_attachments, self.conf.allow_generic_attach);
        let mut errs: Vec<String> = Vec::new();
        for &flags in &order {
            match netlink::link_set_xdp_fd_with_flags(&link, prog.fd(), flags) {
                Ok(()) => {
                    if let Err(err) = self.ensure_generic_attachment_safe_locked(&link, ifindex, flags, generic_offload_guard) {
                        let _ = netlink::link_set_xdp_fd_with_flags(&link, -1, flags);
                        errs.push(format!("{}={err:#}", xdp_attach_flags_label(flags)));
                        continue;
                    }
                    if !errs.is_empty() {
                        self.state_log.log(format!(
                            "xdp dataplane attach: {} attached in {} mode after fallback ({})",
                            xdp_interface_label(ifindex),
                            xdp_attach_flags_label(flags),
                            errs.join("; ")
                        ));
                    }
                    return Ok(XdpAttachment { ifindex, flags });
                }
                Err(err) => errs.push(format!("{}={err:#}", xdp_attach_flags_label(flags))),
            }
        }
        if let (Some(stale), Some(old_prog)) = (xdp_mode_switch_attachment(old_attachments, ifindex, &order), old_prog) {
            match detach_xdp_attachment(&stale) {
                Err(err) => errs.push(format!("detach existing {}={err:#}", xdp_attach_flags_label(stale.flags))),
                Ok(()) => {
                    let mut switch_errs: Vec<String> = Vec::with_capacity(order.len());
                    for &flags in &order {
                        match netlink::link_set_xdp_fd_with_flags(&link, prog.fd(), flags) {
                            Ok(()) => {
                                if let Err(err) = self.ensure_generic_attachment_safe_locked(&link, ifindex, flags, generic_offload_guard) {
                                    let _ = netlink::link_set_xdp_fd_with_flags(&link, -1, flags);
                                    switch_errs.push(format!("retry {}={err:#}", xdp_attach_flags_label(flags)));
                                    continue;
                                }
                                if !errs.is_empty() || !switch_errs.is_empty() {
                                    let details: Vec<String> = errs.iter().chain(switch_errs.iter()).cloned().collect();
                                    self.state_log.log(format!(
                                        "xdp dataplane attach: {} switched from {} to {} after retry ({})",
                                        xdp_interface_label(ifindex),
                                        xdp_attach_flags_label(stale.flags),
                                        xdp_attach_flags_label(flags),
                                        details.join("; ")
                                    ));
                                }
                                return Ok(XdpAttachment { ifindex, flags });
                            }
                            Err(err) => switch_errs.push(format!("retry {}={err:#}", xdp_attach_flags_label(flags))),
                        }
                    }
                    match netlink::link_set_xdp_fd_with_flags(&link, old_prog.fd(), stale.flags) {
                        Err(rollback_err) => errs.push(format!(
                            "mode switch retry failed ({}); rollback {}={rollback_err:#}",
                            switch_errs.join("; "),
                            xdp_attach_flags_label(stale.flags)
                        )),
                        Ok(()) => errs.push(format!(
                            "mode switch retry failed ({}); rolled back to {}",
                            switch_errs.join("; "),
                            xdp_attach_flags_label(stale.flags)
                        )),
                    }
                }
            }
        }
        if !self.conf.allow_generic_attach {
            errs.push(format!("generic skipped: {}", xdp_generic_attachment_disabled_reason()));
        }
        Err(anyhow!("{}", errs.join("; ")))
    }

    /// Go `ensureGenericAttachmentSafeLocked`: a generic attachment on a
    /// veth with TCP rules turns the unsafe offloads off.
    pub fn ensure_generic_attachment_safe_locked(&mut self, link: &Link, ifindex: i64, flags: u32, guard: bool) -> Result<()> {
        if !guard || flags != tcnl::XDP_FLAGS_SKB_MODE {
            return Ok(());
        }
        if !xdp_generic_offload_guard_applies(link) {
            return Ok(());
        }
        let summary = disable_xdp_generic_unsafe_offloads(link)?;
        if !summary.is_empty() {
            self.state_log.log(format!(
                "xdp dataplane attach: {} generic mode disabled unsafe offloads ({summary})",
                xdp_interface_label(ifindex)
            ));
        }
        Ok(())
    }

    /// Go `discardAttachmentsLocked`.
    pub fn discard_attachments_locked(&self, attachments: &[XdpAttachment]) {
        for att in attachments.iter().rev() {
            if let Err(err) = detach_xdp_attachment(att) {
                log::printf!(
                    "xdp dataplane discard: detach ifindex={} mode={} failed: {err:#}",
                    att.ifindex,
                    xdp_attach_flags_label(att.flags)
                );
            }
        }
    }

    /// Go `deleteStaleAttachmentsLocked`: detaches the old attachments on
    /// interfaces the new set no longer uses.
    pub fn delete_stale_attachments_locked(&self, old_attachments: &[XdpAttachment], new_attachments: &[XdpAttachment]) {
        let new_if_indices: BTreeSet<i64> = new_attachments.iter().map(|att| att.ifindex).collect();
        for att in old_attachments {
            if new_if_indices.contains(&att.ifindex) {
                continue;
            }
            if let Err(err) = detach_xdp_attachment(att) {
                log::printf!(
                    "xdp dataplane detach stale ifindex={} mode={} failed: {err:#}",
                    att.ifindex,
                    xdp_attach_flags_label(att.flags)
                );
            }
        }
    }

    /// Go `logVanishedXDPLinksLocked`: logs the interfaces whose attachment
    /// is skipped because they are gone, once per change of that set.
    pub fn log_vanished_xdp_links_locked(&mut self, vanished: &[i64]) {
        if vanished.is_empty() {
            self.vanished_link_log.reset();
            return;
        }
        let mut sorted = vanished.to_vec();
        sorted.sort_unstable();
        self.vanished_link_log.log(format!(
            "xdp dataplane reconcile: skipping xdp attachment on interface(s) that no longer exist, ifindex {}; their entries stay until the interface inventory drops them",
            go_ints(&sorted)
        ));
    }

    // ---- kernel_flow_purge_retry_linux.go ----

    /// Go `expireDeferredFlowRulesLocked`.
    pub fn expire_deferred_flow_rules_locked(&mut self, now: &GoTime) {
        let expired = self.deferred_flows.expire(now);
        let targets = collect_prepared_xdp_kernel_rule_flow_purge_targets(&expired, &[]);
        if !targets.is_empty() {
            self.flow_purge_retry.add(&targets);
            log::printf!(
                "xdp dataplane maintenance: rules did not return within {}, purging flows for {} flow purge target(s)",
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
        merge_kernel_flow_purge_targets(pending, &collect_prepared_xdp_kernel_rule_flow_purge_targets(&self.deferred_flows.rules(), &[]))
    }

    /// Go `retryPendingFlowPurgesLocked`: the count stands with the error.
    pub fn retry_pending_flow_purges_locked(&mut self) -> (i64, Result<()>) {
        let Some(coll) = self.coll.clone() else { return (0, Ok(())) };
        if self.flow_purge_retry.targets.is_empty() {
            return (0, Ok(()));
        }
        let refs = kernel_runtime_map_refs_from_collection(Some(&coll));
        let (corrections, deleted, purge_result) =
            self.flow_purge_retry.run(None, &mut |targets| purge_kernel_flows_for_targets(&refs, targets, true));
        merge_kernel_stats_corrections(&mut self.stats_correction, &corrections);
        let mut errs = Vec::new();
        let purge_failed = purge_result.is_err();
        if let Err(err) = purge_result {
            errs.push(err);
        }
        if deleted > 0 || purge_failed {
            if let Err(err) = sync_kernel_occupancy_map_from_collection_exact(&coll, refs.has_nat()) {
                errs.push(err);
            }
        }
        match join_errors(errs) {
            None => (deleted, Ok(())),
            Some(err) => (deleted, Err(anyhow!("retry pending xdp flow purge: {err:#}"))),
        }
    }

    // ---- kernel_runtime_view_linux.go ----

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

/// The inputs of the rebuild steps after the collection loaded.
struct XdpInstall<'a> {
    rules: &'a [Rule],
    prepared: &'a [PreparedXDPKernelRule],
    plan: &'a XdpRebuildPlan,
    required_if_indices: &'a [i64],
    desired_local: &'a KernelEgressNATLocalInventory,
    desired_local_macs: &'a BTreeMap<u32, KernelLocalMACValue>,
    old_coll: Option<&'a Collection>,
}

/// Go `xdpGenericOffloadGuardApplies`.
pub fn xdp_generic_offload_guard_applies(link: &Link) -> bool {
    xdp_link_is_veth(link)
}

// ---- the object ----

/// Go `loadEmbeddedXDPCollectionSpec`.
pub fn load_embedded_xdp_collection_spec(enable_traffic_stats: bool) -> Result<CollectionSpec> {
    load_xdp_collection_spec_from_bytes(&EMBEDDED_FORWARD_XDP_OBJECT.get(), enable_traffic_stats)
}

/// The body of [`load_embedded_xdp_collection_spec`] for given bytes.
pub fn load_xdp_collection_spec_from_bytes(object: &[u8], enable_traffic_stats: bool) -> Result<CollectionSpec> {
    if object.is_empty() {
        return Err(anyhow!("embedded xdp eBPF object is empty; build {KERNEL_XDP_OBJECT_NAME} before compiling"));
    }
    let mut spec = CollectionSpec::from_bytes(object).map_err(|err| anyhow::Error::from(err).context("load embedded xdp eBPF object"))?;
    crate::kernel_load_settings_linux::set_kernel_load_settings(&mut spec, crate::kernel_load_settings_linux::KernelLoadSettings::traffic_stats(enable_traffic_stats))
        .map_err(|err| err.context("embedded xdp eBPF object"))?;
    Ok(spec)
}

/// Go `validateXDPCollectionSpec`: every program and map the runtime uses,
/// hash flow/NAT banks, and the map ABIs the Go mirrors encode.
pub fn validate_xdp_collection_spec(spec: Option<&CollectionSpec>) -> Result<()> {
    let Some(spec) = spec else { return Err(anyhow!("embedded xdp eBPF object is missing")) };
    for name in [
        KERNEL_XDP_PROGRAM_NAME,
        KERNEL_XDP_PROGRAM_V4_NAME,
        KERNEL_XDP_PROGRAM_V6_NAME,
        KERNEL_XDP_PROGRAM_V4_TRANSPARENT_NAME,
        KERNEL_XDP_PROGRAM_V4_FULL_NAT_FORWARD_NAME,
        KERNEL_XDP_PROGRAM_V4_FULL_NAT_REPLY_NAME,
        KERNEL_XDP_PROGRAM_V6_FULL_NAT_FORWARD_NAME,
        KERNEL_XDP_PROGRAM_V6_FULL_NAT_REPLY_NAME,
    ] {
        if !spec.programs.contains_key(name) {
            return Err(anyhow!("embedded xdp eBPF object is missing program {}", quote(name)));
        }
    }
    let missing = |name: &str| anyhow!("embedded xdp eBPF object is missing map {}", quote(name));
    for name in [
        KERNEL_RULES_MAP_NAME_V4,
        KERNEL_FLOWS_MAP_NAME_V4,
        KERNEL_NAT_PORTS_MAP_NAME_V4,
        KERNEL_NAT_CONFIG_MAP_NAME,
        KERNEL_STATS_MAP_NAME,
        KERNEL_OCCUPANCY_MAP_NAME,
        KERNEL_LOCAL_MAC_MAP_NAME,
        KERNEL_XDP_REDIRECT_MAP_NAME,
        KERNEL_XDP_PROGRAM_CHAIN_MAP_NAME,
        KERNEL_XDP_FIB_SCRATCH_MAP_NAME,
        KERNEL_XDP_FLOW_SCRATCH_V4_MAP_NAME,
        KERNEL_XDP_FLOW_AUX_SCRATCH_V4_MAP_NAME,
        KERNEL_XDP_FLOW_SCRATCH_V6_MAP_NAME,
        KERNEL_XDP_FLOW_AUX_SCRATCH_V6_MAP_NAME,
        KERNEL_XDP_DISPATCH_SCRATCH_V4_MAP_NAME,
        KERNEL_XDP_DISPATCH_SCRATCH_V6_MAP_NAME,
        KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME,
        KERNEL_RULES_MAP_NAME_V6,
        KERNEL_FLOWS_MAP_NAME_V6,
        KERNEL_NAT_PORTS_MAP_NAME_V6,
        KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4,
        KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
        KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6,
        KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
    ] {
        if !spec.maps.contains_key(name) {
            return Err(missing(name));
        }
    }
    for name in [
        KERNEL_FLOWS_MAP_NAME_V4,
        KERNEL_NAT_PORTS_MAP_NAME_V4,
        KERNEL_FLOWS_MAP_NAME_V6,
        KERNEL_NAT_PORTS_MAP_NAME_V6,
        KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4,
        KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
        KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6,
        KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
        KERNEL_NAT_PEERS_MAP_NAME_V4,
        KERNEL_NAT_PEERS_MAP_NAME_V6,
        KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4,
        KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6,
    ] {
        let Some(map_spec) = spec.maps.get(name) else { return Err(missing(name)) };
        if map_spec.map_type != MapType::HASH {
            return Err(anyhow!("embedded xdp eBPF object map {} has type {}, want {}", quote(name), map_spec.map_type, MapType::HASH));
        }
    }
    validate_present_kernel_map_abi_contracts(spec, "xdp", &xdp_kernel_map_abi_contracts())
}

/// Go `lookupXDPCollectionPieces`.
pub fn lookup_xdp_collection_pieces(coll: Option<&Collection>) -> Result<XdpCollectionPieces<'_>> {
    let Some(coll) = coll else { return Err(anyhow!("xdp object is missing")) };
    let prog = |name: &str| coll.programs.get(name);
    let m = |name: &str| coll.maps.get(name);
    let pieces = XdpCollectionPieces {
        prog: prog(KERNEL_XDP_PROGRAM_NAME),
        prog_v4: prog(KERNEL_XDP_PROGRAM_V4_NAME),
        prog_v6: prog(KERNEL_XDP_PROGRAM_V6_NAME),
        prog_v4_transparent: prog(KERNEL_XDP_PROGRAM_V4_TRANSPARENT_NAME),
        prog_v4_full_nat_forward: prog(KERNEL_XDP_PROGRAM_V4_FULL_NAT_FORWARD_NAME),
        prog_v4_full_nat_reply: prog(KERNEL_XDP_PROGRAM_V4_FULL_NAT_REPLY_NAME),
        prog_v6_full_nat_forward: prog(KERNEL_XDP_PROGRAM_V6_FULL_NAT_FORWARD_NAME),
        prog_v6_full_nat_reply: prog(KERNEL_XDP_PROGRAM_V6_FULL_NAT_REPLY_NAME),
        redirect_map: m(KERNEL_XDP_REDIRECT_MAP_NAME),
        prog_chain: m(KERNEL_XDP_PROGRAM_CHAIN_MAP_NAME),
        rules_v4: m(KERNEL_RULES_MAP_NAME_V4),
        rules_v6: m(KERNEL_RULES_MAP_NAME_V6),
        flows_v4: m(KERNEL_FLOWS_MAP_NAME_V4),
        flows_v6: m(KERNEL_FLOWS_MAP_NAME_V6),
        flows_old_v4: m(KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4),
        flows_old_v6: m(KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6),
        nat_v4: m(KERNEL_NAT_PORTS_MAP_NAME_V4),
        nat_v6: m(KERNEL_NAT_PORTS_MAP_NAME_V6),
        nat_config_v4: m(KERNEL_NAT_CONFIG_MAP_NAME),
        nat_old_v4: m(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4),
        nat_old_v6: m(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6),
        flow_migration_state: m(KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME),
        local_ipv4s: m(KERNEL_LOCAL_IPV4_MAP_NAME),
        local_nets: m(KERNEL_LOCAL_NETS_MAP_NAME),
        local_macs: m(KERNEL_LOCAL_MAC_MAP_NAME),
    };
    let required_programs = [
        pieces.prog,
        pieces.prog_v4,
        pieces.prog_v6,
        pieces.prog_v4_transparent,
        pieces.prog_v4_full_nat_forward,
        pieces.prog_v4_full_nat_reply,
        pieces.prog_v6_full_nat_forward,
        pieces.prog_v6_full_nat_reply,
    ];
    let required_maps = [
        pieces.redirect_map,
        pieces.prog_chain,
        pieces.rules_v4,
        pieces.flows_v4,
        pieces.nat_v4,
        pieces.nat_config_v4,
        pieces.flows_old_v4,
        pieces.nat_old_v4,
        pieces.flow_migration_state,
        pieces.local_macs,
    ];
    if required_programs.iter().any(Option::is_none) || required_maps.iter().any(Option::is_none) {
        return Err(anyhow!("xdp object is missing required program or maps"));
    }
    if [pieces.rules_v6, pieces.flows_v6, pieces.nat_v6, pieces.flows_old_v6, pieces.nat_old_v6].iter().any(Option::is_none) {
        return Err(anyhow!("xdp object has incomplete IPv6 map set"));
    }
    Ok(pieces)
}

/// Go `configureXDPProgramChain`: installs the tail-call targets of the
/// entry program.
pub fn configure_xdp_program_chain(pieces: &XdpCollectionPieces<'_>) -> Result<()> {
    let (
        Some(chain),
        Some(v4),
        Some(v6),
        Some(v4_transparent),
        Some(v4_full_nat_forward),
        Some(v4_full_nat_reply),
        Some(v6_full_nat_forward),
        Some(v6_full_nat_reply),
    ) = (
        pieces.prog_chain,
        pieces.prog_v4,
        pieces.prog_v6,
        pieces.prog_v4_transparent,
        pieces.prog_v4_full_nat_forward,
        pieces.prog_v4_full_nat_reply,
        pieces.prog_v6_full_nat_forward,
        pieces.prog_v6_full_nat_reply,
    )
    else {
        return Err(anyhow!("xdp object is missing program chain pieces"));
    };
    for (index, prog, label) in [
        (XDP_PROGRAM_CHAIN_INDEX_V4, v4, "IPv4"),
        (XDP_PROGRAM_CHAIN_INDEX_V6, v6, "IPv6"),
        (XDP_PROGRAM_CHAIN_INDEX_V4_TRANSPARENT, v4_transparent, "IPv4 transparent"),
        (XDP_PROGRAM_CHAIN_INDEX_V4_FULL_NAT_FORWARD, v4_full_nat_forward, "IPv4 full-nat forward"),
        (XDP_PROGRAM_CHAIN_INDEX_V4_FULL_NAT_REPLY, v4_full_nat_reply, "IPv4 full-nat reply"),
        (XDP_PROGRAM_CHAIN_INDEX_V6_FULL_NAT_FORWARD, v6_full_nat_forward, "IPv6 full-nat forward"),
        (XDP_PROGRAM_CHAIN_INDEX_V6_FULL_NAT_REPLY, v6_full_nat_reply, "IPv6 full-nat reply"),
    ] {
        chain
            .put_fd(index, prog.fd())
            .map_err(|err| anyhow::Error::from(err).context(format!("install xdp {label} tail-call target")))?;
    }
    Ok(())
}

/// Go `configureXDPFlowMigrationState`.
pub fn configure_xdp_flow_migration_state(pieces: &XdpCollectionPieces<'_>, flags: u32) -> Result<()> {
    let Some(state) = pieces.flow_migration_state else {
        return Err(anyhow!("xdp object is missing flow migration state map"));
    };
    state.put(&0u32, &flags).map_err(|err| anyhow::Error::from(err).context("update xdp flow migration state"))
}

/// Go `xdpEffectiveOldFlowMigrationFlagsFromRuntimeMapRefs`: the flags the
/// migration state map holds, else the old banks that hold flows.
pub fn xdp_effective_old_flow_migration_flags_from_runtime_map_refs(refs: &KernelRuntimeMapRefs<'_>) -> Result<u32> {
    let (flags, ok) =
        lookup_kernel_flow_migration_state_flags(refs.xdp_flow_migration_state).map_err(|err| err.context("lookup xdp flow migration state"))?;
    if ok {
        return Ok(flags & (XDP_FLOW_MIGRATION_FLAG_V4_OLD | XDP_FLOW_MIGRATION_FLAG_V6_OLD));
    }
    xdp_old_flow_migration_flags_from_runtime_map_refs(refs)
}

/// Go `xdpOldFlowMigrationFlagsFromCollection`.
pub fn xdp_old_flow_migration_flags_from_collection(coll: Option<&Collection>) -> Result<u32> {
    let Some(coll) = coll else { return Ok(0) };
    let refs = KernelRuntimeMapRefs {
        flows_old_v4: coll_map(coll, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4),
        flows_old_v6: coll_map(coll, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6),
        ..Default::default()
    };
    xdp_old_flow_migration_flags_from_runtime_map_refs(&refs)
}

/// Go `xdpOldFlowMigrationFlagsFromRuntimeMapRefs`: the old banks that hold
/// flows.
pub fn xdp_old_flow_migration_flags_from_runtime_map_refs(refs: &KernelRuntimeMapRefs<'_>) -> Result<u32> {
    let mut flags = 0;
    if let Some(old) = refs.flows_old_v4 {
        if count_xdp_flow_map_entries(old).map_err(|err| err.context("count old xdp IPv4 flows"))? > 0 {
            flags |= XDP_FLOW_MIGRATION_FLAG_V4_OLD;
        }
    }
    if let Some(old) = refs.flows_old_v6 {
        if count_kernel_flow_map_entries_v6(old).map_err(|err| err.context("count old xdp IPv6 flows"))? > 0 {
            flags |= XDP_FLOW_MIGRATION_FLAG_V6_OLD;
        }
    }
    Ok(flags)
}

// ---- prepared rules ----

/// Go `xdpPreparedRuleFamily`.
pub fn xdp_prepared_rule_family(item: &PreparedXDPKernelRule) -> &'static str {
    if !item.spec.family.is_empty() {
        return normalized_kernel_prepared_rule_family(&item.spec.family);
    }
    let family = ip_literal_family(&item.rule.in_ip);
    if !family.is_empty() {
        return normalized_kernel_prepared_rule_family(family);
    }
    let family = ip_literal_family(&item.rule.out_ip);
    if !family.is_empty() {
        return normalized_kernel_prepared_rule_family(family);
    }
    IP_FAMILY_IPV4
}

/// The flags of an item's family.
fn xdp_prepared_rule_flags(item: &PreparedXDPKernelRule) -> u16 {
    if xdp_prepared_rule_family(item) == IP_FAMILY_IPV6 {
        item.value_v6.flags
    } else {
        item.value_v4.flags
    }
}

/// Go `preparedXDPKernelRulesNeedNATMap`: whether any rule reserves NAT
/// ports: every full NAT port forward and egress NAT rule, IPv4 or IPv6.
/// Full cone rules hold their ports exclusively, the others share them
/// through the NAT peer maps.
pub fn prepared_xdp_kernel_rules_need_nat_map(prepared: &[PreparedXDPKernelRule]) -> bool {
    prepared.iter().any(|item| xdp_prepared_rule_flags(item) & (XDP_RULE_FLAG_FULL_NAT | XDP_RULE_FLAG_FULL_CONE) != 0)
}

/// Go `xdpPreparedRulesNeedGenericOffloadGuard`: TCP rules need the
/// generic-mode offload guard.
pub fn xdp_prepared_rules_need_generic_offload_guard(prepared: &[PreparedXDPKernelRule]) -> bool {
    const IPPROTO_TCP: u8 = 6;
    prepared.iter().any(|item| kernel_rule_protocol(&item.rule.protocol) == IPPROTO_TCP)
}

/// Go `preparedXDPKernelRuleNeedsLocalMACGuard`.
pub fn prepared_xdp_kernel_rule_needs_local_mac_guard(item: &PreparedXDPKernelRule) -> bool {
    if is_kernel_egress_nat_rule(&item.rule) {
        return false;
    }
    item.spec.dst_addr.is_zero()
}

/// Go `buildXDPKernelLocalMACMap`: the inbound MACs of wildcard-address
/// rules, by inbound interface.
pub fn build_xdp_kernel_local_mac_map(prepared: &[PreparedXDPKernelRule]) -> BTreeMap<u32, KernelLocalMACValue> {
    let mut out = BTreeMap::new();
    for item in prepared {
        if !prepared_xdp_kernel_rule_needs_local_mac_guard(item) || item.in_if_index <= 0 {
            continue;
        }
        if item.ingress_mac == [0; 6] {
            continue;
        }
        out.insert(item.in_if_index as u32, KernelLocalMACValue { mac: item.ingress_mac, ..Default::default() });
    }
    out
}

/// Go `xdpRuntimeNATStateForDecision`: the counts with the exact NAT entry
/// count when the cache has none, and whether the NAT maps are in use.
pub fn xdp_runtime_nat_state_for_decision(
    prepared: &[PreparedXDPKernelRule],
    refs: &KernelRuntimeMapRefs<'_>,
    mut counts: KernelRuntimeMapCountSnapshot,
    context: &str,
) -> (KernelRuntimeMapCountSnapshot, bool) {
    counts.nat_entries = xdp_exact_nat_entries_for_preservation(refs, counts.nat_entries, context);
    let use_nat_maps = prepared_xdp_kernel_rules_need_nat_map(prepared) || counts.nat_entries > 0;
    (counts, use_nat_maps)
}

/// Go `xdpExactNATEntriesForPreservation`: the cached NAT entry count, or
/// the exact count when the cache has none.
pub fn xdp_exact_nat_entries_for_preservation(refs: &KernelRuntimeMapRefs<'_>, fallback: i64, context: &str) -> i64 {
    if fallback > 0 {
        return fallback;
    }
    match count_kernel_runtime_nat_entries_exact(refs) {
        Err(err) => {
            log::printf!("{context}: exact nat entry count failed, using cached nat count={fallback}: {err:#}");
            fallback
        }
        Ok(count) => {
            if count > fallback {
                log::printf!("{context}: nat entry cache stale, preserving exact nat state entries={count}");
            }
            count
        }
    }
}

/// Whether the prepared XDP rules hold an IPv6 rule.
pub fn prepared_xdp_kernel_rules_include_ipv6(prepared: &[PreparedXDPKernelRule]) -> bool {
    prepared.iter().any(|item| xdp_prepared_rule_family(item) == IP_FAMILY_IPV6)
}

/// Go `buildPreparedXDPKernelRuleBatches`.
pub fn build_prepared_xdp_kernel_rule_batches(prepared: &[PreparedXDPKernelRule]) -> Result<PreparedXDPKernelRuleBatches> {
    let mut batches = PreparedXDPKernelRuleBatches::default();
    for item in prepared {
        if xdp_prepared_rule_family(item) == IP_FAMILY_IPV6 {
            batches.v6_keys.push(item.key_v6);
            batches.v6_values.push(item.value_v6);
        } else {
            batches.v4_keys.push(item.key_v4);
            batches.v4_values.push(item.value_v4);
        }
    }
    Ok(batches)
}

/// Go `syncPreparedXDPKernelRuleMaps`.
pub fn sync_prepared_xdp_kernel_rule_maps(pieces: &XdpCollectionPieces<'_>, prepared: &[PreparedXDPKernelRule]) -> Result<()> {
    let batches = build_prepared_xdp_kernel_rule_batches(prepared)?;
    update_kernel_map_entries(pieces.rules_v4, &batches.v4_keys, &batches.v4_values).map_err(|err| err.context("update IPv4 xdp rule map"))?;
    update_kernel_map_entries(pieces.rules_v6, &batches.v6_keys, &batches.v6_values).map_err(|err| err.context("update IPv6 xdp rule map"))?;
    Ok(())
}

/// Go `syncXDPRedirectMap`: the devmap holds `ifindex -> ifindex` for every
/// required interface and nothing else.
pub fn sync_xdp_redirect_map(m: Option<&Map>, required_if_indices: &[i64]) -> Result<()> {
    let Some(m) = m else { return Err(anyhow!("xdp redirect map is nil")) };
    let desired: BTreeMap<u32, u32> =
        required_if_indices.iter().filter(|&&ifindex| ifindex > 0).map(|&ifindex| (ifindex as u32, ifindex as u32)).collect();
    let mut existing: BTreeMap<u32, u32> = BTreeMap::new();
    let mut iter = m.iterate();
    while let Some((key, value)) = iter.next::<u32, u32>() {
        existing.insert(key, value);
    }
    if let Some(err) = iter.into_err() {
        return Err(anyhow::Error::from(err).context("iterate xdp redirect map"));
    }
    for (&ifindex, &target) in &desired {
        if existing.get(&ifindex) == Some(&target) {
            existing.remove(&ifindex);
            continue;
        }
        m.put(&ifindex, &target)
            .map_err(|err| anyhow::Error::from(err).context(format!("update xdp redirect map entry {ifindex}=>{target}")))?;
        existing.remove(&ifindex);
    }
    for ifindex in existing.keys() {
        if let Err(err) = m.delete(ifindex) {
            if !err.is_key_not_exist() {
                return Err(anyhow::Error::from(err).context(format!("delete stale xdp redirect map entry {ifindex}")));
            }
        }
    }
    Ok(())
}

/// Go `deletePreparedXDPKernelRuleMapEntry`: a missing key is fine.
pub fn delete_prepared_xdp_kernel_rule_map_entry(pieces: &XdpCollectionPieces<'_>, item: &PreparedXDPKernelRule) -> Result<()> {
    let result = if xdp_prepared_rule_family(item) == IP_FAMILY_IPV6 {
        let Some(m) = pieces.rules_v6 else { return Err(anyhow!("xdp object has incomplete IPv6 map set")) };
        crate::kernel_runtime_linux::delete_kernel_map_entry(m, &item.key_v6)
    } else {
        let Some(m) = pieces.rules_v4 else { return Err(anyhow!("xdp object is missing required program or maps")) };
        crate::kernel_runtime_linux::delete_kernel_map_entry(m, &item.key_v4)
    };
    result.map_err(anyhow::Error::from)
}

/// Go `withoutGoneXDPLinks`: splits ifindexes into the interfaces that
/// still exist and those that are gone.
pub fn without_gone_xdp_links(ifindexes: &[i64], gone: &dyn Fn(i64) -> bool) -> (Vec<i64>, Vec<i64>) {
    let mut kept = Vec::with_capacity(ifindexes.len());
    let mut vanished = Vec::new();
    for &ifindex in ifindexes {
        if gone(ifindex) {
            vanished.push(ifindex);
            continue;
        }
        kept.push(ifindex);
    }
    (kept, vanished)
}

/// Go `collectXDPInterfaces`: every inbound and outbound interface, sorted.
pub fn collect_xdp_interfaces(prepared: &[PreparedXDPKernelRule]) -> Vec<i64> {
    let seen: BTreeSet<i64> = prepared.iter().flat_map(|item| [item.in_if_index, item.out_if_index]).collect();
    seen.into_iter().collect()
}

/// Go `xdpGenericAttachmentDisabledReason`.
pub fn xdp_generic_attachment_disabled_reason() -> String {
    "xdp dataplane generic/mixed attachment is disabled by xdp_generic=false".to_string()
}

/// Go `xdpAttachOrder`: the modes to try, driver first; generic first on
/// veth and bridge ports, and on interfaces already attached in generic
/// mode; driver only when generic attachment is disabled.
pub fn xdp_attach_order(link: &Link, old_attachments: &[XdpAttachment], allow_generic: bool) -> Vec<u32> {
    if !allow_generic {
        return vec![tcnl::XDP_FLAGS_DRV_MODE];
    }
    let preferred = if xdp_prefer_generic_attach(link) {
        vec![tcnl::XDP_FLAGS_SKB_MODE, tcnl::XDP_FLAGS_DRV_MODE]
    } else {
        vec![tcnl::XDP_FLAGS_DRV_MODE, tcnl::XDP_FLAGS_SKB_MODE]
    };
    let ifindex = link.attrs().index as i64;
    for att in old_attachments {
        if att.ifindex != ifindex {
            continue;
        }
        if att.flags == tcnl::XDP_FLAGS_DRV_MODE {
            return preferred;
        }
        if att.flags == tcnl::XDP_FLAGS_SKB_MODE {
            return vec![tcnl::XDP_FLAGS_SKB_MODE, tcnl::XDP_FLAGS_DRV_MODE];
        }
    }
    preferred
}

/// Go `xdpCollectionProgram`.
pub fn xdp_collection_program(coll: Option<&Collection>) -> Option<&Program> {
    coll?.programs.get(KERNEL_XDP_PROGRAM_NAME)
}

/// Go `xdpModeSwitchAttachment`: the old attachment of the interface when
/// its mode is not in the attach order.
pub fn xdp_mode_switch_attachment(old_attachments: &[XdpAttachment], ifindex: i64, attach_order: &[u32]) -> Option<XdpAttachment> {
    let att = old_attachments.iter().find(|att| att.ifindex == ifindex)?;
    if attach_order.iter().any(|&flags| xdp_attach_mode_equal(att.flags, flags)) {
        return None;
    }
    Some(*att)
}

/// Go `xdpAttachModeEqual`.
pub fn xdp_attach_mode_equal(a: u32, b: u32) -> bool {
    let mode_mask = tcnl::XDP_FLAGS_DRV_MODE | tcnl::XDP_FLAGS_SKB_MODE;
    a & mode_mask == b & mode_mask
}

/// Go `xdpPreferGenericAttach`: veth native XDP devmap redirects are still
/// inconsistent across kernels; prefer skb mode when available so direct
/// NAT test topologies remain viable. Bridge ports too.
pub fn xdp_prefer_generic_attach(link: &Link) -> bool {
    if equal_fold(go_trim_space(&link.link_type()), "veth") {
        return true;
    }
    link.attrs().master_index > 0
}

// ---- the generic-mode offload guard ----

/// Go `xdpGenericOffloadTarget`: an interface, in a named network
/// namespace when `namespace` is set.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct XdpGenericOffloadTarget {
    pub namespace: String,
    pub if_name: String,
}

impl XdpGenericOffloadTarget {
    /// Go `label`.
    pub fn label(&self) -> String {
        if !self.namespace.is_empty() {
            return format!("{}/{}", self.namespace, self.if_name);
        }
        self.if_name.clone()
    }
}

/// Go `disableXDPGenericUnsafeOffloads`: turns the unsafe offloads off on
/// the interface and, for a veth, its peer. The summary names what changed.
pub fn disable_xdp_generic_unsafe_offloads(link: &Link) -> Result<String> {
    if go_trim_space(&link.attrs().name).is_empty() {
        return Err(anyhow!("generic xdp offload guard: empty interface name"));
    }
    if veer_sys::cmdexec::look_path("ethtool").is_none() {
        return Err(anyhow!("generic xdp offload guard requires ethtool: exec: \"ethtool\": executable file not found in $PATH"));
    }
    let targets = xdp_generic_offload_targets(link)?;
    let mut summaries = Vec::with_capacity(targets.len());
    for target in &targets {
        let summary = disable_xdp_generic_unsafe_offloads_on_target(target)?;
        if !summary.is_empty() {
            summaries.push(format!("{}: {summary}", target.label()));
        }
    }
    if summaries.is_empty() {
        return Err(anyhow!("generic xdp offload guard did not update any interface"));
    }
    Ok(summaries.join("; "))
}

/// Go `xdpGenericOffloadTargets`: the interface, and a veth's peer.
pub fn xdp_generic_offload_targets(link: &Link) -> Result<Vec<XdpGenericOffloadTarget>> {
    let name = go_trim_space(&link.attrs().name);
    if name.is_empty() {
        return Err(anyhow!("generic xdp offload guard: empty interface name"));
    }
    let mut targets = vec![XdpGenericOffloadTarget { namespace: String::new(), if_name: name.to_string() }];
    if !xdp_link_is_veth(link) {
        return Ok(targets);
    }
    targets.extend(xdp_veth_peer_offload_targets(link)?);
    Ok(targets)
}

/// Go `xdpVethPeerOffloadTargets`: a veth's peer, here or in a named
/// network namespace.
pub fn xdp_veth_peer_offload_targets(link: &Link) -> Result<Vec<XdpGenericOffloadTarget>> {
    let attrs = link.attrs();
    let peer_index = netlink::veth_peer_index(link).map_err(|err| err.context(format!("resolve veth peer for {}", attrs.name)))?;
    if peer_index <= 0 {
        return Err(anyhow!("resolve veth peer for {}: invalid peer ifindex {peer_index}", attrs.name));
    }
    // The peer's ifindex counts in the peer's namespace. When the peer lives
    // elsewhere (IFLA_LINK_NETNSID set), looking the index up here finds an
    // unrelated interface: a namespace's first veth and the host's uplink
    // are both often ifindex 2, and the uplink lost its offloads that way.
    if attrs.net_ns_id < 0 {
        if let Ok(peer) = netlink::link_by_index(peer_index) {
            return Ok(vec![XdpGenericOffloadTarget { namespace: String::new(), if_name: peer.attrs().name.clone() }]);
        }
    }
    let targets = xdp_find_named_netns_veth_peers(peer_index as i64, attrs.index as i64)?;
    if targets.is_empty() {
        return Err(anyhow!(
            "generic xdp offload guard: veth peer ifindex {peer_index} for {} is not visible in the current or named network namespaces; use tc or disable peer offloads manually",
            attrs.name
        ));
    }
    Ok(targets)
}

/// Go `xdpFindNamedNetnsVethPeers`: finds, in the named network namespaces,
/// the veth with index `peer_index` whose own peer is `own_index`: the
/// index alone matches an interface in nearly every namespace.
pub fn xdp_find_named_netns_veth_peers(peer_index: i64, own_index: i64) -> Result<Vec<XdpGenericOffloadTarget>> {
    let entries = match std::fs::read_dir("/var/run/netns") {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(anyhow!("list named network namespaces: open /var/run/netns: {}", veer_sys::errno::errno_text(err.raw_os_error().unwrap_or(0)))),
    };
    let mut names: Vec<String> = entries.filter_map(|entry| entry.ok()).map(|entry| entry.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    let mut targets = Vec::with_capacity(1);
    for name in names {
        let name = go_trim_space(&name).to_string();
        if name.is_empty() {
            continue;
        }
        let Ok(ns) = netlink::netns::get_from_name(&name) else { continue };
        let Ok(handle) = netlink::Handle::new_at(&ns) else { continue };
        drop(ns);
        let Ok(links) = handle.link_list() else { continue };
        for link in links {
            if link.attrs().index as i64 != peer_index {
                continue;
            }
            if link.link_type() != "veth" || link.attrs().parent_index as i64 != own_index {
                continue;
            }
            targets.push(XdpGenericOffloadTarget { namespace: name.clone(), if_name: link.attrs().name.clone() });
        }
    }
    targets.sort();
    Ok(targets)
}

/// Go `disableXDPGenericUnsafeOffloadsOnTarget`: `ethtool -K <if> <feature>
/// off` for every unsafe offload (through `ip netns exec` in a named
/// namespace); offloads the device does not have are skipped.
pub fn disable_xdp_generic_unsafe_offloads_on_target(target: &XdpGenericOffloadTarget) -> Result<String> {
    let name = go_trim_space(&target.if_name);
    if name.is_empty() {
        return Err(anyhow!("generic xdp offload guard: empty interface name"));
    }
    let mut applied = Vec::with_capacity(XDP_GENERIC_UNSAFE_OFFLOAD_FEATURES.len());
    let mut skipped = Vec::with_capacity(2);
    for &feature in XDP_GENERIC_UNSAFE_OFFLOAD_FEATURES {
        let mut args: Vec<String> = vec!["-K".into(), name.to_string(), feature.into(), "off".into()];
        let program = if target.namespace.is_empty() {
            "ethtool"
        } else {
            let mut netns_args: Vec<String> = vec!["netns".into(), "exec".into(), target.namespace.clone(), "ethtool".into()];
            netns_args.extend(args);
            args = netns_args;
            "ip"
        };
        let veer_sys::cmdexec::CommandResult { output, error } = veer_sys::cmdexec::combined_output(program, &args);
        let Some(error) = error.map(|err| format!("{err:#}")) else {
            applied.push(feature);
            continue;
        };
        let mut text = go_trim_space(&String::from_utf8_lossy(&output)).to_string();
        if text.is_empty() {
            text = error;
        }
        if xdp_generic_offload_feature_unsupported(&text) {
            skipped.push(feature);
            continue;
        }
        return Err(anyhow!("disable {feature} on {}: {text}", target.label()));
    }
    if applied.is_empty() {
        return Err(anyhow!("generic xdp offload guard could not disable any unsafe offload on {}", target.label()));
    }
    let mut summary = applied.join(",");
    if !skipped.is_empty() {
        summary.push_str(&format!("; skipped unsupported {}", skipped.join(",")));
    }
    Ok(summary)
}

/// Go `xdpGenericOffloadFeatureUnsupported`: ethtool's answers for a
/// feature the device does not have or cannot change.
pub fn xdp_generic_offload_feature_unsupported(text: &str) -> bool {
    let lower = to_lower(text);
    lower.contains("could not change any device features")
        || lower.contains("not supported")
        || lower.contains("operation not supported")
        || lower.contains("no change")
}

/// Go `xdpAttachFlagsLabel`.
pub fn xdp_attach_flags_label(flags: u32) -> String {
    match flags {
        tcnl::XDP_FLAGS_DRV_MODE => "driver".to_string(),
        tcnl::XDP_FLAGS_SKB_MODE => "generic".to_string(),
        _ => format!("flags={flags}"),
    }
}

/// Go `describeXDPAttachmentModes`: the one mode, or each mode's count.
pub fn describe_xdp_attachment_modes(attachments: &[XdpAttachment]) -> String {
    if attachments.is_empty() {
        return "none".to_string();
    }
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    for att in attachments {
        *counts.entry(xdp_attach_flags_label(att.flags)).or_default() += 1;
    }
    if counts.len() == 1 {
        return counts.into_keys().next().unwrap_or_default();
    }
    let mut labels: Vec<String> = counts.iter().map(|(label, count)| format!("{label}={count}")).collect();
    labels.sort();
    labels.join(", ")
}

/// Go `xdpAttachmentExists`: the interface holds an XDP program in the
/// attachment's mode, and it is `program_id` (unless 0).
pub fn xdp_attachment_exists(att: &XdpAttachment, program_id: u32) -> bool {
    let Ok(link) = netlink::link_by_index(att.ifindex as i32) else { return false };
    let Some(xdp) = link.attrs().xdp.filter(|xdp| xdp.attached) else { return false };
    let mode_mask = tcnl::XDP_FLAGS_DRV_MODE | tcnl::XDP_FLAGS_SKB_MODE;
    let mut observed_mode = xdp.flags & mode_mask;
    if observed_mode == 0 {
        observed_mode = match xdp.attach_mode {
            netlink::link::XDP_ATTACHED_DRV => tcnl::XDP_FLAGS_DRV_MODE,
            netlink::link::XDP_ATTACHED_SKB => tcnl::XDP_FLAGS_SKB_MODE,
            _ => 0,
        };
    }
    if observed_mode != att.flags & mode_mask {
        return false;
    }
    if program_id == 0 || xdp.prog_id == program_id {
        return true;
    }
    xdp_query_program_attached(att.ifindex, program_id)
}

/// Go `xdpQueryProgramAttached`: BPF_PROG_QUERY lists the program on the
/// interface.
pub fn xdp_query_program_attached(ifindex: i64, program_id: u32) -> bool {
    if ifindex <= 0 || program_id == 0 {
        return false;
    }
    match veer_ebpf::link::query_programs(ifindex as i32, AttachType::XDP) {
        Ok(result) => result.programs.iter().any(|prog| prog.id == program_id),
        Err(_) => false,
    }
}

/// Go `detachXDPAttachment`.
pub fn detach_xdp_attachment(att: &XdpAttachment) -> Result<()> {
    let link = netlink::link_by_index(att.ifindex as i32)?;
    netlink::link_set_xdp_fd_with_flags(&link, -1, att.flags)
}

/// Go `bpfProgInfoHead`: the start of struct bpf_prog_info, type then id.
#[repr(C)]
#[derive(Debug, Default)]
struct BpfProgInfoHead {
    prog_type: u32,
    id: u32,
}

/// Go `kernelProgramID`: a loaded program's kernel ID. `Program::info`
/// copies everything the kernel holds about the program, its translated
/// instructions included; attachment health asks for the IDs of every
/// attachment each pass, so this reads just the first eight bytes of
/// bpf_prog_info and keeps `Program::info` as the fallback.
pub fn kernel_program_id(prog: Option<&Program>) -> u32 {
    let Some(prog) = prog else { return 0 };
    let fd = prog.fd();
    if fd >= 0 {
        let mut head = BpfProgInfoHead::default();
        if veer_ebpf::sys::obj_info(fd, &mut head).is_ok() && head.id != 0 {
            let _ = head.prog_type;
            return head.id;
        }
    }
    match prog.info() {
        Ok(info) => info.id().unwrap_or(0),
        Err(_) => 0,
    }
}

/// Go `kernelProgramLoadError`: the reconcile error of a failed collection
/// load, with hints for the usual causes.
pub fn kernel_program_load_error(engine: &str, err: &veer_ebpf::Error, memlock_err: Option<&veer_ebpf::Error>) -> String {
    let mut msg = format!("create {engine} kernel collection: {err}");
    let err_text = to_lower(&err.to_string());
    if err_text.contains("operation not permitted") {
        msg.push_str(&format!("; check service capabilities CAP_BPF/CAP_NET_ADMIN/CAP_PERFMON and memlock limit ({})", kernel_memlock_status()));
        if let Some(memlock_err) = memlock_err {
            msg.push_str(&format!("; memlock auto-raise unavailable: {memlock_err}"));
        }
    }
    if err_text.contains("prohibited for !root") {
        msg.push_str("; kernel treated the loader as unprivileged, CAP_PERFMON or CAP_SYS_ADMIN may be missing");
    }
    if err_text.contains("hit verifier bug") {
        msg.push_str(&format!("; kernel verifier bug detected on {}, upgrade to a kernel with the verifier fix", kernel_release()));
    }
    msg
}

/// Go `kernelProgramUnavailableReason`: the reason a failed load disables
/// the engine ("" when it does not).
pub fn kernel_program_unavailable_reason(engine: &str, err: &veer_ebpf::Error) -> String {
    if kernel_verifier_bug_detected(err) {
        return format!("kernel verifier bug on {} blocked {engine} eBPF program load", kernel_release());
    }
    if err.verifier().is_some() {
        return format!("kernel verifier rejected the {engine} eBPF program on {}", kernel_release());
    }
    let err_text = to_lower(&err.to_string());
    if err_text.contains("prohibited for !root") || err_text.contains("operation not permitted") || err_text.contains("permission denied") {
        return format!("kernel {engine} eBPF load is unavailable in the current service context on {}", kernel_release());
    }
    String::new()
}

/// Go `prepareXDPKernelRules`: the prepared entries of every rule that
/// passes, sorted; a rule that fails reuses its previous entries when the
/// failure is transient.
pub fn prepare_xdp_kernel_rules(
    rules: &[Rule],
    opts: &XdpPrepareOptions,
    previous: &[PreparedXDPKernelRule],
    allow_transient_reuse: bool,
) -> PreparedXDPKernelRules {
    let mut out = PreparedXDPKernelRules::default();
    let mut skip_logger = KernelSkipLogger::new("xdp");
    let previous_by_key = group_prepared_xdp_kernel_rules_by_match_key(previous);
    let mut accepted: Vec<(&Rule, Vec<PreparedXDPKernelRule>)> = Vec::with_capacity(rules.len());
    let mut refused: Vec<&Rule> = Vec::new();
    for rule in rules {
        let prepared = prepare_xdp_kernel_rule(rule, opts).map(|items| (items, true)).or_else(|err| {
            let reused = reusable_prepared_xdp_kernel_rules(rule, &err, &previous_by_key, allow_transient_reuse);
            reused.map(|items| (items, false)).ok_or(err)
        });
        // A reused entry keeps the revision it has.
        let prepared = prepared.and_then(|(mut items, fresh)| {
            if fresh {
                items.iter_mut().try_for_each(assign_prepared_xdp_kernel_rule_revision)?;
            }
            Ok(items)
        });
        match prepared {
            Ok(items) => accepted.push((rule, items)),
            Err(err) => {
                let text = format!("{err:#}");
                skip_logger.add(rule, &text);
                out.results.insert(rule.id, KernelRuleApplyResult::error(text));
                refused.push(rule);
            }
        }
    }
    let elsewhere = TransparentBackends::of(refused);
    for (rule, items) in accepted {
        if elsewhere.meet(rule) {
            skip_logger.add(rule, XDP_EGRESS_NAT_TRANSPARENT_FORWARD_REASON);
            out.results.insert(rule.id, KernelRuleApplyResult::error(XDP_EGRESS_NAT_TRANSPARENT_FORWARD_REASON));
            continue;
        }
        for item in &items {
            out.forward_if_rules.entry(item.in_if_index).or_default().push(rule.id);
            out.reply_if_rules.entry(item.out_if_index).or_default().push(rule.id);
        }
        out.prepared.extend(items);
    }
    sort_prepared_xdp_kernel_rules(&mut out.prepared);
    out.skip_lines = skip_logger.snapshot();
    out
}

/// Go `groupPreparedXDPKernelRulesByMatchKey`.
pub fn group_prepared_xdp_kernel_rules_by_match_key(items: &[PreparedXDPKernelRule]) -> BTreeMap<KernelRuleMatchKey, Vec<PreparedXDPKernelRule>> {
    let mut grouped: BTreeMap<KernelRuleMatchKey, Vec<PreparedXDPKernelRule>> = BTreeMap::new();
    for item in items {
        grouped.entry(kernel_rule_match_key_for(&item.rule)).or_default().push(item.clone());
    }
    grouped
}

/// Go `collectPreparedXDPKernelRuleFlowPurgeTargets`: the revisions of the
/// old rules whose group changed its flow continuity.
pub fn collect_prepared_xdp_kernel_rule_flow_purge_targets(
    old_items: &[PreparedXDPKernelRule],
    next_items: &[PreparedXDPKernelRule],
) -> BTreeSet<KernelFlowPurgeTarget> {
    let mut targets = BTreeSet::new();
    if old_items.is_empty() {
        return targets;
    }
    let old_by_key = group_prepared_xdp_kernel_rules_by_match_key(old_items);
    let next_by_key = group_prepared_xdp_kernel_rules_by_match_key(next_items);
    let empty = Vec::new();
    for (key, old_group) in &old_by_key {
        let next_group = next_by_key.get(key).unwrap_or(&empty);
        if prepared_xdp_kernel_rule_groups_equal_by(old_group, next_group, &same_prepared_xdp_kernel_rule_flow_continuity) {
            continue;
        }
        for item in old_group {
            if item.rule.id <= 0 || item.rule.id > u32::MAX as i64 {
                continue;
            }
            let revision = match prepared_xdp_kernel_rule_flow_revision(item) {
                Ok(revision) if revision != 0 => revision,
                _ => continue,
            };
            targets.insert(KernelFlowPurgeTarget { rule_id: item.rule.id as u32, rule_revision: revision, if_index: 0 });
        }
    }
    targets
}

/// Go `preparedXDPKernelRuleGroupsEqualBy`: the groups pair up one to one
/// under `equal`.
pub fn prepared_xdp_kernel_rule_groups_equal_by(
    a: &[PreparedXDPKernelRule],
    b: &[PreparedXDPKernelRule],
    equal: &dyn Fn(&PreparedXDPKernelRule, &PreparedXDPKernelRule) -> bool,
) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut matched = vec![false; b.len()];
    for left in a {
        let Some(i) = b.iter().enumerate().position(|(i, right)| !matched[i] && equal(left, right)) else {
            return false;
        };
        matched[i] = true;
    }
    true
}

/// Why the XDP engine leaves an Egress NAT to TC: see
/// [`TransparentBackends`].
pub const XDP_EGRESS_NAT_TRANSPARENT_FORWARD_REASON: &str =
    "xdp dataplane leaves the egress nat of an interface to tc while a transparent port forward to a backend there does not run on xdp";

/// The interfaces the replies of transparent forwards' backends come in on,
/// each with the protocol, for forwards another engine runs. Such a reply
/// carries the visitor's address, and an Egress NAT that does not know the
/// forward's connection takes it for one of the backend's own. (XDP has no
/// Egress NAT on bridges and their ports, so the names decide.)
pub struct TransparentBackends(BTreeSet<(String, String)>);

impl TransparentBackends {
    pub fn of<'a>(forwards: impl IntoIterator<Item = &'a Rule>) -> TransparentBackends {
        let forwards = forwards.into_iter().filter(|rule| rule.transparent && !is_kernel_egress_nat_rule(rule) && !rule.out_ip.contains(':'));
        TransparentBackends(forwards.flat_map(|rule| interface_protocols(&rule.out_interface, rule)).collect())
    }

    /// Whether this Egress NAT meets such replies.
    pub fn meet(&self, nat: &Rule) -> bool {
        is_kernel_egress_nat_rule(nat) && interface_protocols(&nat.in_interface, nat).any(|item| self.0.contains(&item))
    }
}

fn interface_protocols<'a>(interface: &'a str, rule: &'a Rule) -> impl Iterator<Item = (String, String)> + 'a {
    rule.protocol.split('+').map(|protocol| (interface.trim().to_string(), protocol.trim().to_ascii_lowercase()))
}

/// Go `reusablePreparedXDPKernelRules`: the previous entries of a rule
/// whose preparation failed transiently.
pub fn reusable_prepared_xdp_kernel_rules(
    rule: &Rule,
    err: &anyhow::Error,
    previous_by_key: &BTreeMap<KernelRuleMatchKey, Vec<PreparedXDPKernelRule>>,
    allow_transient_reuse: bool,
) -> Option<Vec<PreparedXDPKernelRule>> {
    if previous_by_key.is_empty() {
        return None;
    }
    let items = previous_by_key.get(&kernel_rule_match_key_for(rule))?;
    let first = items.first()?;
    if !should_reuse_kernel_rule_after_prepare_failure(rule, &first.rule, &format!("{err:#}"), allow_transient_reuse) {
        return None;
    }
    Some(clone_prepared_xdp_kernel_rules(items))
}

/// Go `prepareXDPKernelRule` / `prepareXDPKernelRuleRef`: the map entries
/// of one rule, one per inbound link.
pub fn prepare_xdp_kernel_rule(rule: &Rule, opts: &XdpPrepareOptions) -> Result<Vec<PreparedXDPKernelRule>> {
    let egress = is_kernel_egress_nat_rule(rule);
    if !egress && !valid_forward_ports(rule.in_port, rule.out_port) {
        return Err(anyhow!("ports must be between 1 and 65535"));
    }
    if rule.id <= 0 || rule.id > u32::MAX as i64 {
        return Err(anyhow!("xdp dataplane requires a rule id in uint32 range"));
    }
    let in_link =
        nlretry::link_by_name(&rule.in_interface).map_err(|err| err.context(format!("resolve inbound interface {}", quote(&rule.in_interface))))?;
    let out_link = nlretry::link_by_name(&rule.out_interface)
        .map_err(|err| err.context(format!("resolve outbound interface {}", quote(&rule.out_interface))))?;
    if egress {
        return prepare_xdp_egress_nat_rule(rule, opts, &in_link, &out_link);
    }
    if !kernel_protocol_supported(&rule.protocol) {
        return Err(anyhow!("xdp dataplane currently supports only single-protocol TCP/UDP rules"));
    }
    if !rule.transparent {
        let reason = xdp_veth_nat_redirect_guard_reason(&in_link, &out_link);
        if !reason.is_empty() {
            return Err(anyhow!("{reason}"));
        }
    }

    let spec = build_kernel_prepared_forward_rule_spec(
        rule,
        Some(&mut |family: &str| -> Result<Option<IpAddr>> {
            if rule.transparent {
                return Ok(None);
            }
            let context = || format!("resolve outbound source ip on {}", quote(&rule.out_interface));
            if family == IP_FAMILY_IPV6 {
                let nat_ip = resolve_kernel_snat_ipv6(&out_link, &rule.out_ip, &rule.out_source_ip).map_err(|err| err.context(context()))?;
                return Ok(Some(nat_ip));
            }
            let nat_addr = resolve_kernel_snat_ipv4(&out_link, &rule.out_ip, &rule.out_source_ip).map_err(|err| err.context(context()))?;
            Ok(Some(IpAddr::V4(std::net::Ipv4Addr::from(nat_addr))))
        }),
    )?;

    let mut value_v4 = XdpRuleValueV4 { rule_id: rule.id as u32, backend_port: rule.out_port as u16, ..Default::default() };
    let mut value_v6 = XdpRuleValueV6 { rule_id: rule.id as u32, backend_port: rule.out_port as u16, ..Default::default() };
    if spec.family == IP_FAMILY_IPV6 {
        value_v6.backend_addr = spec.backend_addr.0;
        if !rule.transparent {
            value_v6.flags |= XDP_RULE_FLAG_FULL_NAT;
            value_v6.nat_addr = spec.nat_addr.0;
        }
    } else {
        value_v4.backend_addr = spec.backend_addr.ipv4_uint32().map_err(|err| err.context("prepare outbound IPv4 address"))?;
        if !rule.transparent {
            let nat_addr = spec.nat_addr.ipv4_uint32().map_err(|err| err.context("prepare outbound source IPv4 address"))?;
            value_v4.flags |= XDP_RULE_FLAG_FULL_NAT;
            value_v4.nat_addr = nat_addr;
        }
    }
    if opts.enable_traffic_stats {
        value_v4.flags |= XDP_RULE_FLAG_TRAFFIC_STATS;
        value_v6.flags |= XDP_RULE_FLAG_TRAFFIC_STATS;
    }

    let out_type = out_link.link_type();
    let apply_target = |value_v4: &mut XdpRuleValueV4, value_v6: &mut XdpRuleValueV6, target: &XdpBridgeTarget, flag: u16| {
        value_v4.flags |= flag;
        value_v4.src_mac = target.src_mac;
        value_v4.dst_mac = target.dst_mac;
        value_v6.flags |= flag;
        value_v6.src_mac = target.src_mac;
        value_v6.dst_mac = target.dst_mac;
    };
    let out_if_index = if xdp_link_type_allowed(&out_type) {
        if spec.family == IP_FAMILY_IPV6 && !xdp_prepared_l2_link_type_allowed(&out_type) {
            return Err(anyhow!("xdp dataplane IPv6 currently supports only veth outbound interfaces"));
        }
        if xdp_prepared_l2_link_type_allowed(&out_type) {
            let target = resolve_xdp_direct_target(&out_link, rule, &spec.family)?;
            apply_target(&mut value_v4, &mut value_v6, &target, XDP_RULE_FLAG_PREPARED_L2);
            target.out_if_index
        } else {
            validate_xdp_direct_target(&out_link, rule, &spec.family)?;
            out_link.attrs().index as i64
        }
    } else {
        let target = resolve_xdp_bridge_target(&out_link, rule, opts)?;
        apply_target(&mut value_v4, &mut value_v6, &target, XDP_RULE_FLAG_BRIDGE_L2);
        target.out_if_index
    };
    value_v4.out_if_index = out_if_index as u32;
    value_v6.out_if_index = out_if_index as u32;

    let in_links = resolve_xdp_inbound_links(&in_link, rule, opts)?;
    let mut prepared = Vec::with_capacity(in_links.len());
    for current_in_link in &in_links {
        let index = current_in_link.attrs().index;
        let mut item = PreparedXDPKernelRule {
            rule: rule.clone(),
            in_if_index: index as i64,
            out_if_index,
            spec: spec.clone(),
            ..Default::default()
        };
        if spec.dst_addr.is_zero() {
            item.ingress_mac = egress_nat_ingress_local_mac(current_in_link);
        }
        if spec.family == IP_FAMILY_IPV6 {
            item.key_v6 = TcRuleKeyV6 {
                if_index: index as u32,
                dst_addr: spec.dst_addr.0,
                dst_port: rule.in_port as u16,
                proto: kernel_rule_protocol(&rule.protocol),
                pad: 0,
            };
            item.value_v6 = value_v6;
        } else {
            let in_addr = spec.dst_addr.ipv4_uint32().map_err(|err| err.context("prepare inbound IPv4 address"))?;
            item.key_v4 = TcRuleKeyV4 {
                if_index: index as u32,
                dst_addr: in_addr,
                dst_port: rule.in_port as u16,
                proto: kernel_rule_protocol(&rule.protocol),
                pad: 0,
            };
            item.value_v4 = value_v4;
        }
        prepared.push(item);
    }
    if prepared.is_empty() {
        return Err(anyhow!("xdp dataplane bridge ingress expansion produced no attachable member interfaces"));
    }
    Ok(prepared)
}

/// Go `prepareXDPEgressNATRule`: the wildcard selector of an egress NAT
/// takeover on every inbound link. Egress NAT destinations are dynamic, so
/// the redirect stays on the FIB path and the program resolves the next
/// hop per packet.
pub fn prepare_xdp_egress_nat_rule(rule: &Rule, opts: &XdpPrepareOptions, in_link: &Link, out_link: &Link) -> Result<Vec<PreparedXDPKernelRule>> {
    if opts.device_table {
        return Err(anyhow!("{XDP_EGRESS_NAT_DEVICE_TABLE_REASON}"));
    }
    if opts.tcp_latency {
        return Err(anyhow!("{XDP_EGRESS_NAT_TCP_LATENCY_REASON}"));
    }
    let in_addr = parse_kernel_inbound_ipv4_uint32(&rule.in_ip).map_err(|err| err.context(format!("parse inbound ip {}", quote(&rule.in_ip))))?;
    if in_addr != 0 {
        return Err(anyhow!("xdp dataplane egress nat takeover requires wildcard inbound IPv4 0.0.0.0"));
    }
    if rule.in_port != 0 || rule.out_port != 0 {
        return Err(anyhow!("xdp dataplane egress nat takeover requires wildcard inbound port/identifier matching"));
    }
    if rule.transparent {
        return Err(anyhow!("xdp dataplane egress nat takeover does not support transparent mode"));
    }
    if normalize_egress_nat_redirect_mode(&rule.kernel_redirect_mode) == EGRESS_NAT_REDIRECT_MODE_PREPARED_L2 {
        return Err(anyhow!("xdp dataplane egress nat takeover does not support prepared_l2 redirect handoff; use tc"));
    }
    if !kernel_egress_protocol_supported(&rule.protocol) {
        return Err(anyhow!("xdp dataplane currently supports only single-protocol TCP/UDP/ICMP egress nat rules"));
    }
    let nat_type = normalize_egress_nat_type(&rule.kernel_nat_type);
    if nat_type != EGRESS_NAT_TYPE_SYMMETRIC && nat_type != EGRESS_NAT_TYPE_FULL_CONE {
        return Err(anyhow!("xdp dataplane currently supports only symmetric or full-cone egress nat takeover"));
    }
    if out_link.attrs().index <= 0 {
        return Err(anyhow!("resolve outbound interface {}: invalid link", quote(&rule.out_interface)));
    }
    if !xdp_link_type_allowed(&out_link.link_type()) {
        return Err(anyhow!(
            "xdp dataplane egress nat takeover currently supports only native-capable outbound interfaces (device/veth); got {}",
            quote(&out_link.link_type())
        ));
    }
    let reason = xdp_unsupported_egress_nat_inbound_reason(in_link);
    if !reason.is_empty() {
        return Err(anyhow!("{reason}"));
    }
    let reason = xdp_veth_nat_redirect_guard_reason(in_link, out_link);
    if !reason.is_empty() {
        return Err(anyhow!("{reason}"));
    }

    let in_links = resolve_xdp_inbound_links(in_link, rule, opts)?;
    let nat_addr = resolve_kernel_egress_snat_ipv4(out_link, &rule.out_source_ip)
        .map_err(|err| err.context(format!("resolve outbound nat ip on {}", quote(&rule.out_interface))))?;

    let mut flags = XDP_RULE_FLAG_FULL_NAT | XDP_RULE_FLAG_EGRESS_NAT;
    if nat_type == EGRESS_NAT_TYPE_FULL_CONE {
        flags |= XDP_RULE_FLAG_FULL_CONE;
    }
    if opts.enable_traffic_stats {
        flags |= XDP_RULE_FLAG_TRAFFIC_STATS;
    }
    let out_if_index = out_link.attrs().index as i64;
    let spec = KernelPreparedRuleSpec { family: IP_FAMILY_IPV4.to_string(), nat_addr: kernel_prepared_addr_from_ipv4_uint32(nat_addr), ..Default::default() };
    let mut prepared = Vec::with_capacity(in_links.len());
    for current_in_link in &in_links {
        let index = current_in_link.attrs().index;
        let ingress_local_mac = egress_nat_ingress_local_mac(current_in_link);
        prepared.push(PreparedXDPKernelRule {
            rule: rule.clone(),
            in_if_index: index as i64,
            out_if_index,
            spec: spec.clone(),
            key_v4: TcRuleKeyV4 { if_index: index as u32, dst_addr: 0, dst_port: 0, proto: kernel_rule_protocol(&rule.protocol), pad: 0 },
            value_v4: XdpRuleValueV4 {
                rule_id: rule.id as u32,
                flags,
                out_if_index: out_if_index as u32,
                nat_addr,
                src_mac: ingress_local_mac,
                dst_mac: [0; 6],
                ..Default::default()
            },
            ..Default::default()
        });
    }
    if prepared.is_empty() {
        return Err(anyhow!("xdp dataplane bridge ingress expansion produced no attachable member interfaces"));
    }
    Ok(prepared)
}

/// Go `xdpUnsupportedEgressNATInboundReason`: bridge ports are TC's.
pub fn xdp_unsupported_egress_nat_inbound_reason(in_link: &Link) -> String {
    if in_link.attrs().master_index > 0 {
        return "xdp dataplane egress nat takeover does not support bridge-enslaved inbound interfaces; use tc for managed-network bridge members"
            .to_string();
    }
    String::new()
}

/// Go `xdpVethNATRedirectGuardReason`: NAT redirects over veth need kernel
/// 5.11.
pub fn xdp_veth_nat_redirect_guard_reason(in_link: &Link, out_link: &Link) -> String {
    if !xdp_link_is_veth(in_link) && !xdp_link_is_veth(out_link) {
        return String::new();
    }
    xdp_veth_nat_redirect_guard_reason_for_release(&kernel_release())
}

/// Go `xdpVethNATRedirectGuardReasonForRelease`.
pub fn xdp_veth_nat_redirect_guard_reason_for_release(release: &str) -> String {
    let Some((major, minor)) = parse_kernel_release_major_minor(release) else { return String::new() };
    if major > XDP_VETH_NAT_REDIRECT_MIN_KERNEL_MAJOR || (major == XDP_VETH_NAT_REDIRECT_MIN_KERNEL_MAJOR && minor >= XDP_VETH_NAT_REDIRECT_MIN_KERNEL_MINOR) {
        return String::new();
    }
    format!(
        "xdp dataplane nat redirect over veth is disabled on {release}; use tc or upgrade to kernel {XDP_VETH_NAT_REDIRECT_MIN_KERNEL_MAJOR}.{XDP_VETH_NAT_REDIRECT_MIN_KERNEL_MINOR}+"
    )
}

/// Go `parseKernelReleaseMajorMinor`: "5.10.0-39-amd64" is (5, 10).
pub fn parse_kernel_release_major_minor(release: &str) -> Option<(i64, i64)> {
    let release = go_trim_space(release);
    let first_dot = release.find('.')?;
    if first_dot == 0 {
        return None;
    }
    let major = go_atoi(&release[..first_dot])?;
    let rest = &release[first_dot + 1..];
    let minor_digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if minor_digits == 0 {
        return None;
    }
    let minor = go_atoi(&rest[..minor_digits])?;
    Some((major, minor))
}

/// Go `strconv.Atoi`: an optional sign and decimal digits, in range.
fn go_atoi(s: &str) -> Option<i64> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Go `xdpLinkIsVeth`.
pub fn xdp_link_is_veth(link: &Link) -> bool {
    equal_fold(go_trim_space(&link.link_type()), "veth")
}

/// Go `xdpLinkTypeAllowed`: the interface kinds with native XDP.
pub fn xdp_link_type_allowed(link_type: &str) -> bool {
    matches!(to_lower(go_trim_space(link_type)).as_str(), "device" | "veth")
}

/// Go `xdpPreparedL2LinkTypeAllowed`.
pub fn xdp_prepared_l2_link_type_allowed(link_type: &str) -> bool {
    equal_fold(go_trim_space(link_type), "veth")
}

/// Go `clonePreparedXDPKernelRules`.
pub fn clone_prepared_xdp_kernel_rules(src: &[PreparedXDPKernelRule]) -> Vec<PreparedXDPKernelRule> {
    src.to_vec()
}

/// Go `sortPreparedXDPKernelRules`' order.
fn compare_prepared_xdp_kernel_rules(a: &PreparedXDPKernelRule, b: &PreparedXDPKernelRule) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let a_family = xdp_prepared_rule_family(a);
    let mut order = a
        .in_if_index
        .cmp(&b.in_if_index)
        .then(a.out_if_index.cmp(&b.out_if_index))
        .then_with(|| a_family.cmp(xdp_prepared_rule_family(b)))
        .then_with(|| compare_kernel_prepared_addr(&a.spec.dst_addr, &b.spec.dst_addr))
        .then(a.rule.in_port.cmp(&b.rule.in_port))
        .then_with(|| kernel_rule_protocol(&a.rule.protocol).cmp(&kernel_rule_protocol(&b.rule.protocol)))
        .then_with(|| compare_kernel_prepared_addr(&a.spec.backend_addr, &b.spec.backend_addr))
        .then(a.rule.out_port.cmp(&b.rule.out_port));
    if order != Ordering::Equal {
        return order;
    }
    order = if a_family == IP_FAMILY_IPV6 {
        let (x, y) = (&a.value_v6, &b.value_v6);
        x.flags
            .cmp(&y.flags)
            .then(x.out_if_index.cmp(&y.out_if_index))
            .then_with(|| compare_kernel_prepared_addr(&KernelPreparedAddr(x.nat_addr), &KernelPreparedAddr(y.nat_addr)))
            .then(x.src_mac.cmp(&y.src_mac))
            .then(x.dst_mac.cmp(&y.dst_mac))
    } else {
        let (x, y) = (&a.value_v4, &b.value_v4);
        x.flags
            .cmp(&y.flags)
            .then(x.out_if_index.cmp(&y.out_if_index))
            .then(x.nat_addr.cmp(&y.nat_addr))
            .then(x.src_mac.cmp(&y.src_mac))
            .then(x.dst_mac.cmp(&y.dst_mac))
    };
    order.then(a.ingress_mac.cmp(&b.ingress_mac)).then(a.rule.id.cmp(&b.rule.id))
}

/// Go `sortPreparedXDPKernelRules`.
pub fn sort_prepared_xdp_kernel_rules(items: &mut [PreparedXDPKernelRule]) {
    items.sort_by(compare_prepared_xdp_kernel_rules);
}

/// Go `snapshotPreparedXDPBridgeEntries`: one log line per rule with an L2
/// plan.
pub fn snapshot_prepared_xdp_bridge_entries(prepared: &[PreparedXDPKernelRule]) -> BTreeSet<String> {
    let mut lines = BTreeSet::new();
    for item in prepared {
        let family = xdp_prepared_rule_family(item);
        let (flags, src_mac, dst_mac, backend_port) = if family == IP_FAMILY_IPV6 {
            (item.value_v6.flags, item.value_v6.src_mac, item.value_v6.dst_mac, item.value_v6.backend_port)
        } else {
            (item.value_v4.flags, item.value_v4.src_mac, item.value_v4.dst_mac, item.value_v4.backend_port)
        };
        if flags & (XDP_RULE_FLAG_BRIDGE_L2 | XDP_RULE_FLAG_BRIDGE_INGRESS_L2 | XDP_RULE_FLAG_PREPARED_L2) == 0 {
            continue;
        }
        lines.insert(format!(
            "xdp dataplane {} l2 plan: in_if={} out_if={} ingress_bridge={} egress_bridge={} prepared_l2={} backend={}:{} src_mac={} dst_mac={}",
            kernel_rule_log_label(&item.rule),
            xdp_interface_label(item.in_if_index),
            xdp_interface_label(item.out_if_index),
            flags & XDP_RULE_FLAG_BRIDGE_INGRESS_L2 != 0,
            flags & XDP_RULE_FLAG_BRIDGE_L2 != 0,
            flags & XDP_RULE_FLAG_PREPARED_L2 != 0,
            format_xdp_prepared_addr(&item.spec.backend_addr, family),
            backend_port,
            format_xdp_mac(&src_mac),
            format_xdp_mac(&dst_mac)
        ));
    }
    lines
}

/// Go `formatXDPPreparedAddr`.
pub fn format_xdp_prepared_addr(addr: &KernelPreparedAddr, family: &str) -> String {
    let ip = if family == IP_FAMILY_IPV6 {
        IpAddr::from(addr.0)
    } else {
        IpAddr::from([addr.0[12], addr.0[13], addr.0[14], addr.0[15]])
    };
    canonical_ip_literal(Some(&ip))
}

/// Go `xdpInterfaceLabel`: "name(index)", or "ifindex=N" when unknown.
pub fn xdp_interface_label(ifindex: i64) -> String {
    if ifindex <= 0 {
        return format!("ifindex={ifindex}");
    }
    match netlink::link_by_index(ifindex as i32) {
        Ok(link) => format!("{}({ifindex})", link.attrs().name),
        Err(_) => format!("ifindex={ifindex}"),
    }
}

/// Go `formatXDPMAC`.
pub fn format_xdp_mac(mac: &[u8; 6]) -> String {
    goip::hardware_addr_string(mac)
}

/// Items of other groups' files this module uses. Each names the group that
/// owns it (`RIIR-NEEDS`); small ones are faithful copies so the code here
/// can be tested, the others `todo!()` stubs.
#[allow(unused_variables, clippy::too_many_arguments)]
pub mod pending {
    // ======== 3b-7: egress_nat.go (ported; re-exported here) ========

    pub use crate::egress_nat::EGRESS_NAT_TYPE_SYMMETRIC;

    // ======== 3b-5: hot restart, retry, degraded, pressure, recovery (ported; re-exported here) ========

    pub use crate::kernel_runtime_degraded_linux::{
        kernel_map_growth_waits, kernel_runtime_degraded_memory_hold, kernel_runtime_degraded_reason_with_memory, kernel_runtime_ipv6_maps_growth_ready,
        kernel_runtime_rebuild_map_capacities, xdp_kernel_runtime_degraded_state,
    };
    pub use crate::kernel_runtime_hotrestart_linux::{
        cleanup_orphan_xdp_kernel_runtime_state, cleanup_stale_xdp_kernel_hot_restart_state, kernel_hot_restart_xdp_metadata_for_hot_restart,
        kernel_hot_restart_map_capacities, kernel_xdp_hot_restart_object_hash, kernel_xdp_hot_restart_validation_options,
        load_xdp_kernel_hot_restart_state, validate_kernel_hot_restart_map_replacements, KERNEL_NAT_MAP_NAMES, KERNEL_XDP_OBJECT_NAME,
    };
    pub use crate::kernel_runtime_recovery_linux::xdp_attachment_delete_count;
    pub use crate::kernel_runtime_retry::{same_prepared_xdp_kernel_rule_dataplane, same_prepared_xdp_kernel_rule_flow_continuity};
}

#[cfg(test)]
mod tests;
