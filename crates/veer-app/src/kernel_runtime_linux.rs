//! Port of internal/app/kernel_runtime_linux.go: the TC engine runtime
//! (`linuxKernelRuleRuntime`), the TC map mirrors, rule preparation, the
//! rule/parent/local-address map syncs, attachment plans, collection
//! validation and the targeted flow purge.
//!
//! # State and locking
//!
//! Go's `linuxKernelRuleRuntime` has one mutex, `mu`, held for whole
//! reconciles, the bookkeeping part of `Maintain` and every view. Here:
//!
//! - [`LinuxKernelRuleRuntime`] is the shared object (`Arc`, implements
//!   [`KernelRuleRuntime`]). It holds what Go reads without `mu`: the
//!   settings fixed at construction ([`TcRuntimeConf`]), the availability
//!   `Once`, the reconcile gate, the bridge neighbour keepalive (it locks
//!   itself) and `last_plugin_snapshot` (Go's `atomic.Pointer`).
//! - [`LinuxKernelRuleRuntime::state`] is `mu` with every field it guards
//!   inside ([`TcRuntimeState`]), plus the fixed settings again
//!   (`state.conf`), so that Go's `...Locked` methods (here and in the
//!   other kernel files) are methods on `TcRuntimeState` called with the
//!   guard.
//! - Go's `rt.coll *ebpf.Collection` is `Option<Arc<Collection>>`: code that
//!   works on the current collection takes an `Arc` clone and borrows from
//!   it while it also changes the state, and Go's pointer comparisons
//!   (`rt.coll == coll`, the map refs `Maintain` compares) are
//!   `Arc::ptr_eq`. Dropping the last `Arc` is Go's `coll.Close()`.
//!   Maps and programs are pinned through `try_clone`d handles (pins do not
//!   need the collection's own fd).
//! - The memlock raise is process-wide here (`ensure_memlock`), done once,
//!   as cilium's `rlimit.RemoveMemlock` is.
//! - `Maintain` runs the map walks without the lock on a snapshot of the
//!   maps and drops its result when the collection changed meanwhile, as
//!   in Go.
//!
//! Functions of other groups' files are `todo!()` stubs in [`pending`]
//! (each marked `RIIR-NEEDS(<group>)`). Where Go only wrapped code that is
//! already in veer-ebpf (hot-restart paths, pins and map lists, the
//! load-setting fold, the coarse clock, chain setup, load errors), this
//! module calls veer-ebpf directly.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Once, OnceLock};

use anyhow::{anyhow, Result};
use veer_ebpf::collection::{kernel_collection_load_error, kernel_verifier_log_lines};
use veer_ebpf::hotrestart::{self, names};
use veer_ebpf::netlink as tcnl;
use veer_ebpf::{Collection, CollectionOptions, CollectionSpec, Map, MapType, Pod, Program};
use veer_gocompat::fmt::quote;
use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};
use veer_sys::netlink::{self, Link};
use veer_sys::nlretry;

use crate::config::{
    go_trim_space, EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG, EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG_VERBOSE,
    EXPERIMENTAL_FEATURE_KERNEL_TC_LEGACY_ATTACH, EXPERIMENTAL_FEATURE_KERNEL_TC_PREPARED_L2,
    EXPERIMENTAL_FEATURE_KERNEL_TC_REDIRECT_NEIGH_FAST, EXPERIMENTAL_FEATURE_KERNEL_TC_REPLY_L2_CACHE,
    EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC,
};
use crate::gosync::Mutex;
use crate::ip_family::{
    ipv4_bytes_to_uint32, normalize_kernel_family_ip, normalize_kernel_nat_port_range, parse_kernel_explicit_ip,
    parse_kernel_inbound_ip, select_kernel_auto_source_ip, split_kernel_usable_source_ips, IP_FAMILY_IPV4, IP_FAMILY_IPV6,
};
use crate::kernel_capacity::{normalize_kernel_flows_map_limit, normalize_kernel_nat_map_limit};
use crate::kernel_runtime::{
    KernelReconcileGate, KernelReconcileProgressRuntime, KernelRuleApplyResult,
    KernelRuleApplyResults, KernelRuleRuntime, KernelRuleRuntimeWithPluginCatalog, KernelRuleStats, KernelRuleStatsSnapshot,
    KernelRuleSupportRuntime, KERNEL_ENGINE_TC,
};
use crate::kernel_runtime_log::{log_kernel_line_set_once, KernelCountLogState, KernelSkipLogger, KernelStateLogger};
use crate::model::{Config, PluginCatalog, PluginRuntimeState, Rule};
use crate::port_validation::valid_forward_ports;

pub use pending::*;

// ---- names and constants ----

pub const KERNEL_FORWARD_PROGRAM_NAME: &str = "forward_ingress";
pub const KERNEL_REPLY_PROGRAM_NAME: &str = "reply_ingress";
pub const KERNEL_FORWARD_PROGRAM_NAME_V6: &str = "forward_ingress_v6";
pub const KERNEL_REPLY_PROGRAM_NAME_V6: &str = "reply_ingress_v6";
pub const KERNEL_FORWARD_DISPATCH_PROGRAM_NAME: &str = "forward_ingress_dispatch";
pub const KERNEL_FORWARD_PIPELINE_PROGRAM_NAME: &str = "forward_ingress_pipeline";
pub const KERNEL_FORWARD_EGRESS_PIPELINE_PROGRAM_NAME: &str = "forward_egress_pipeline";
pub const KERNEL_FORWARD_PIPELINE_PROGRAM_NAME_V6: &str = "forward_ingress_v6_pipeline";
pub const KERNEL_FORWARD_EGRESS_PIPELINE_PROGRAM_NAME_V6: &str = "forward_egress_v6_pipeline";
pub const KERNEL_FORWARD_CORE_PROGRAM_NAME: &str = "forward_ingress_v4_core";
pub const KERNEL_FORWARD_PLUGIN_CONTINUE_PROGRAM_NAME: &str = "forward_ingress_v4_plugin_continue";
pub const KERNEL_FORWARD_PLUGIN_POST_LOOKUP_PROGRAM_NAME: &str = "forward_ingress_v4_plugin_post_lookup_continue";
pub const KERNEL_FORWARD_PLUGIN_POST_APPLY_PROGRAM_NAME: &str = "forward_ingress_v4_plugin_post_apply_continue";
pub const KERNEL_FORWARD_TRANSPARENT_PROGRAM_NAME: &str = "forward_ingress_v4_transparent";
pub const KERNEL_FORWARD_FULL_NAT_PROGRAM_NAME: &str = "forward_ingress_v4_fullnat";
pub const KERNEL_FORWARD_FULL_NAT_EXISTING_PROGRAM_NAME: &str = "forward_ingress_v4_fullnat_existing";
pub const KERNEL_FORWARD_FULL_NAT_NEW_PROGRAM_NAME: &str = "forward_ingress_v4_fullnat_new";
pub const KERNEL_FORWARD_EGRESS_NAT_PROGRAM_NAME: &str = "forward_ingress_v4_egress_nat";
pub const KERNEL_REPLY_DISPATCH_PROGRAM_NAME: &str = "reply_ingress_dispatch";
pub const KERNEL_REPLY_PIPELINE_PROGRAM_NAME: &str = "reply_ingress_pipeline";
pub const KERNEL_REPLY_EGRESS_PIPELINE_PROGRAM_NAME: &str = "reply_egress_pipeline";
pub const KERNEL_REPLY_PIPELINE_PROGRAM_NAME_V6: &str = "reply_ingress_v6_pipeline";
pub const KERNEL_REPLY_EGRESS_PIPELINE_PROGRAM_NAME_V6: &str = "reply_egress_v6_pipeline";
pub const KERNEL_REPLY_CORE_PROGRAM_NAME: &str = "reply_ingress_v4_core";
pub const KERNEL_REPLY_PLUGIN_CONTINUE_PROGRAM_NAME: &str = "reply_ingress_v4_plugin_continue";
pub const KERNEL_REPLY_PLUGIN_POST_REPLY_PROGRAM_NAME: &str = "reply_ingress_v4_plugin_post_reply_continue";
pub const KERNEL_REPLY_PLUGIN_POST_APPLY_PROGRAM_NAME: &str = "reply_ingress_v4_plugin_post_apply_continue";
pub const KERNEL_REPLY_TRANSPARENT_PROGRAM_NAME: &str = "reply_ingress_v4_transparent";
pub const KERNEL_REPLY_FULL_NAT_PROGRAM_NAME: &str = "reply_ingress_v4_fullnat";
pub const KERNEL_RULES_MAP_NAME: &str = names::RULES_V4;
pub const KERNEL_FLOWS_MAP_NAME: &str = names::FLOWS_V4;
pub const KERNEL_NAT_PORTS_MAP_NAME: &str = names::NAT_PORTS_V4;
pub const KERNEL_IF_PARENT_MAP_NAME: &str = "if_parent_v4";
pub const KERNEL_LOCAL_IPV4_MAP_NAME: &str = "local_ipv4s_v4";
pub const KERNEL_LOCAL_NETS_MAP_NAME: &str = "local_nets_v4";
pub const KERNEL_LOCAL_MAC_MAP_NAME: &str = "local_macs";
pub const KERNEL_NAT_CONFIG_MAP_NAME: &str = "nat_config_v4";
pub const KERNEL_STATS_MAP_NAME: &str = names::STATS_V4;
pub const KERNEL_DIAG_MAP_NAME: &str = "diag_v4";
pub const KERNEL_OCCUPANCY_MAP_NAME: &str = "occupancy_v4";
pub const KERNEL_TC_PROGRAM_CHAIN_MAP_NAME: &str = "tc_prog_chain_v4";
pub const KERNEL_TC_PLUGIN_HOOKS_MAP_NAME: &str = "tc_plugin_hooks_v4";
pub const KERNEL_TC_PLUGIN_CONFIG_MAP_NAME: &str = "tc_plugin_config_v4";
pub const KERNEL_TC_PLUGIN_INTERFACES_MAP_NAME: &str = "tc_plugin_interfaces_v4";
pub const KERNEL_TC_DISPATCH_SCRATCH_MAP_NAME: &str = "tc_dispatch_scratch_v4";
pub const KERNEL_TC_DISPATCH_SCRATCH_MAP_NAME_V6: &str = "tc_dispatch_scratch_v6";
pub const KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME: &str = "tc_plugin_ctx_v4";
pub const KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME_V6: &str = "tc_plugin_ctx_v6";
pub const KERNEL_TC_PLUGIN_METRICS_MAP_NAME: &str = "tc_plugin_metrics";
pub const KERNEL_TC_PACKET_METADATA_BINDINGS_MAP_NAME: &str = "tc_packet_meta_bindings_v1";
pub const KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V4: &str = "tc_packet_meta_generation_v4";
pub const KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V6: &str = "tc_packet_meta_generation_v6";
pub const KERNEL_TC_PACKET_METADATA_MAP_NAME_V4: &str = "tc_packet_meta_v4";
pub const KERNEL_TC_PACKET_METADATA_MAP_NAME_V6: &str = "tc_packet_meta_v6";
pub const KERNEL_TC_FLOWS_OLD_MAP_NAME_V4: &str = names::FLOWS_OLD_V4;
pub const KERNEL_TC_FLOWS_OLD_MAP_NAME_V6: &str = names::FLOWS_OLD_V6;
pub const KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4: &str = names::NAT_PORTS_OLD_V4;
pub const KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6: &str = names::NAT_PORTS_OLD_V6;
pub const KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4: &str = names::NAT_PEERS_OLD_V4;
pub const KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6: &str = names::NAT_PEERS_OLD_V6;
pub const KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME: &str = names::TC_FLOW_MIGRATION_STATE;
pub const KERNEL_REPLY_FILTER_PRIO: u16 = 10;
pub const KERNEL_REPLY_FILTER_PRIO_V6: u16 = 11;
pub const KERNEL_FORWARD_FILTER_PRIO: u16 = 20;
pub const KERNEL_FORWARD_FILTER_PRIO_V6: u16 = 21;
pub const KERNEL_FORWARD_FILTER_HANDLE: u16 = 10;
pub const KERNEL_FORWARD_FILTER_HANDLE_V6: u16 = 11;
pub const KERNEL_REPLY_FILTER_HANDLE: u16 = 20;
pub const KERNEL_REPLY_FILTER_HANDLE_V6: u16 = 21;
pub const KERNEL_VERIFIER_LOG_SIZE: u32 = veer_ebpf::collection::KERNEL_VERIFIER_LOG_SIZE;
pub const KERNEL_TCP_CLOSING_GRACE_NS: u64 = 15 * 1_000_000_000;
pub const KERNEL_TCP_UNREPLIED_TIMEOUT: u64 = 30 * 1_000_000_000;
pub const KERNEL_TCP_ORPHAN_FRONT_IDLE_TIMEOUT: u64 = 10 * 60 * 1_000_000_000;
pub const KERNEL_TCP_FLOW_IDLE_TIMEOUT: u64 = 24 * 60 * 60 * 1_000_000_000;
pub const KERNEL_ICMP_FLOW_IDLE_TIMEOUT: u64 = 30 * 1_000_000_000;
pub const KERNEL_UDP_FLOW_IDLE_TIMEOUT: u64 = 300 * 1_000_000_000;
pub const KERNEL_ORPHAN_NAT_PRUNE_LOG_EVERY: GoDuration = GoDuration::from_secs(10 * 60);
pub const TC_PROGRAM_CHAIN_INDEX_V4_TRANSPARENT: u32 = 0;
pub const TC_PROGRAM_CHAIN_INDEX_V4_FULL_NAT_FORWARD: u32 = 1;
pub const TC_PROGRAM_CHAIN_INDEX_V4_EGRESS_NAT_FORWARD: u32 = 2;
pub const TC_PROGRAM_CHAIN_INDEX_V4_REPLY_TRANSPARENT: u32 = 3;
pub const TC_PROGRAM_CHAIN_INDEX_V4_REPLY_FULL_NAT: u32 = 4;
pub const TC_PROGRAM_CHAIN_INDEX_V4_FULL_NAT_EXISTING: u32 = 5;
pub const TC_PROGRAM_CHAIN_INDEX_V4_FULL_NAT_NEW: u32 = 6;
pub const TC_PROGRAM_CHAIN_INDEX_V4_FORWARD_CORE: u32 = 7;
pub const TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_CONTINUE: u32 = 8;
pub const TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_POST_LOOKUP: u32 = 9;
pub const TC_PROGRAM_CHAIN_INDEX_V4_REPLY_CORE: u32 = 26;
pub const TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_PRE_REPLY: u32 = 27;
pub const TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_POST_REPLY: u32 = 28;
pub const TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_POST_APPLY: u32 = 77;
pub const TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_REPLY_POST_APPLY: u32 = 78;
pub const TC_PROGRAM_CHAIN_V4_MAX_ENTRIES: u32 = PLUGIN_TC_PIPELINE_PROGRAM_ARRAY_ENTRIES;
// Plugin hooks live in tc_plugin_hooks_v4, not in the shared chain above:
// slot = bank*TC_PLUGIN_HOOK_BANK_SLOTS + stage base + position. Slots
// 10-25, 29-76 and 79-110 of the shared chain held hooks under ABI v2 and
// stay reserved so the plugin-visible layout does not change.
pub const TC_PLUGIN_HOOK_STAGE_CAPACITY: u32 = PLUGIN_TC_PIPELINE_STAGE_HOOK_CAPACITY;
pub const TC_PLUGIN_HOOK_SLOT_PRE_FORWARD: u32 = 0;
pub const TC_PLUGIN_HOOK_SLOT_POST_LOOKUP: u32 = TC_PLUGIN_HOOK_STAGE_CAPACITY;
pub const TC_PLUGIN_HOOK_SLOT_POST_APPLY: u32 = 2 * TC_PLUGIN_HOOK_STAGE_CAPACITY;
pub const TC_PLUGIN_HOOK_SLOT_PRE_REPLY: u32 = 3 * TC_PLUGIN_HOOK_STAGE_CAPACITY;
pub const TC_PLUGIN_HOOK_SLOT_POST_REPLY: u32 = 4 * TC_PLUGIN_HOOK_STAGE_CAPACITY;
pub const TC_PLUGIN_HOOK_SLOT_REPLY_APPLY: u32 = 5 * TC_PLUGIN_HOOK_STAGE_CAPACITY;
pub const TC_PLUGIN_HOOK_BANK_SLOTS: u32 = 6 * TC_PLUGIN_HOOK_STAGE_CAPACITY;
pub const TC_PLUGIN_HOOK_SLOTS: u32 = 2 * TC_PLUGIN_HOOK_BANK_SLOTS;
pub const TC_PLUGIN_METRIC_STAGE_WIDTH: u32 = TC_PLUGIN_HOOK_STAGE_CAPACITY;
pub const TC_PLUGIN_METRIC_PRE_FORWARD_BASE: u32 = TC_PLUGIN_HOOK_SLOT_PRE_FORWARD;
pub const TC_PLUGIN_METRIC_POST_LOOKUP_BASE: u32 = TC_PLUGIN_HOOK_SLOT_POST_LOOKUP;
pub const TC_PLUGIN_METRIC_POST_APPLY_BASE: u32 = TC_PLUGIN_HOOK_SLOT_POST_APPLY;
pub const TC_PLUGIN_METRIC_PRE_REPLY_BASE: u32 = TC_PLUGIN_HOOK_SLOT_PRE_REPLY;
pub const TC_PLUGIN_METRIC_POST_REPLY_BASE: u32 = TC_PLUGIN_HOOK_SLOT_POST_REPLY;
pub const TC_PLUGIN_METRIC_REPLY_APPLY_BASE: u32 = TC_PLUGIN_HOOK_SLOT_REPLY_APPLY;
pub const TC_PLUGIN_METRIC_MAX_ENTRIES: u32 = TC_PLUGIN_HOOK_BANK_SLOTS;

pub const KERNEL_FLOW_FLAG_FRONT_CLOSING: u16 = 0x1;
pub const KERNEL_FLOW_FLAG_REPLY_SEEN: u16 = 0x2;
pub const KERNEL_FLOW_FLAG_FULL_NAT: u16 = 0x4;
pub const KERNEL_FLOW_FLAG_FRONT_ENTRY: u16 = 0x8;
pub const KERNEL_FLOW_FLAG_EGRESS_NAT: u16 = 0x10;
pub const KERNEL_FLOW_FLAG_COUNTED: u16 = 0x20;
pub const KERNEL_FLOW_FLAG_FULL_CONE: u16 = 0x80;
pub const KERNEL_FLOW_FLAG_REPLY_CLOSING: u16 = 0x100;
/// Marks a flow that holds its NAT port shared, through an entry in
/// nat_peers_v4/v6; any other NAT flow holds an exclusive nat_ports entry.
pub const KERNEL_FLOW_FLAG_NAT_PEER: u16 = 0x200;

/// `tcNATPortValue.Mode`: how a nat_ports entry holds its port. An exclusive
/// port serves one mapping, the entry's session (full cone, and every entry
/// made before ports were shared). A shared one serves one mapping per
/// peer, each a nat_peers entry, and belongs to no session. Maintenance
/// marks a shared port without mappings draining, so that no new mapping
/// takes it, and deletes it if it is still unused a pass later.
pub const KERNEL_NAT_PORT_EXCLUSIVE: u32 = 0;
pub const KERNEL_NAT_PORT_SHARED: u32 = 1;
pub const KERNEL_NAT_PORT_DRAINING: u32 = 2;

pub const KERNEL_RULE_FLAG_FULL_NAT: u16 = 0x1;
pub const KERNEL_RULE_FLAG_BRIDGE_L2: u16 = 0x2;
pub const KERNEL_RULE_FLAG_TRAFFIC_STATS: u16 = 0x4;
pub const KERNEL_RULE_FLAG_EGRESS_NAT: u16 = 0x8;
pub const KERNEL_RULE_FLAG_PASSTHROUGH: u16 = 0x10;
pub const KERNEL_RULE_FLAG_FULL_CONE: u16 = 0x20;
pub const KERNEL_RULE_FLAG_PREPARED_L2: u16 = 0x40;
pub const KERNEL_RULE_FLAG_DROP: u16 = 0x80;

pub const TC_FLOW_MIGRATION_FLAG_V4_OLD: u32 = hotrestart::FLOW_MIGRATION_FLAG_V4_OLD;
pub const TC_FLOW_MIGRATION_FLAG_V6_OLD: u32 = hotrestart::FLOW_MIGRATION_FLAG_V6_OLD;

pub const KERNEL_NAT_CONFIG_FLAG_TC_REDIRECT_NEIGH_FAST: u32 = 0x1;
pub const KERNEL_NAT_CONFIG_FLAG_TC_REPLY_L2_CACHE: u32 = 0x2;

/// Go `kernelTCAttachmentProgramMode`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KernelTCAttachmentProgramMode {
    #[default]
    Legacy,
    DispatchV4,
    PipelineV4,
}

impl KernelTCAttachmentProgramMode {
    /// The Go string value ("legacy", "dispatch_v4", "pipeline_v4").
    pub fn as_str(self) -> &'static str {
        match self {
            KernelTCAttachmentProgramMode::Legacy => "legacy",
            KernelTCAttachmentProgramMode::DispatchV4 => "dispatch_v4",
            KernelTCAttachmentProgramMode::PipelineV4 => "pipeline_v4",
        }
    }
}

/// Embedded bytes aligned for the ELF parser, which rejects a 64-bit ELF
/// header that is not 8-byte aligned (`include_bytes!` data has no
/// alignment).
#[repr(C)]
pub struct AlignedObject<Bytes: ?Sized> {
    _align: [u64; 0],
    pub bytes: Bytes,
}

static EMBEDDED_FORWARD_TC_OBJECT_ALIGNED: &AlignedObject<[u8]> =
    &AlignedObject { _align: [], bytes: *include_bytes!(concat!(env!("OUT_DIR"), "/forward-tc-bpf.o")) };

/// Go `embeddedForwardTCObject` (`//go:embed ebpf/forward-tc-bpf.o`); see
/// build.rs. Empty when the object was missing at build time.
pub static EMBEDDED_FORWARD_TC_OBJECT: &[u8] = &EMBEDDED_FORWARD_TC_OBJECT_ALIGNED.bytes;

// ---- map mirrors (docs/riir/dataplane.md 2.3) ----

veer_ebpf::pod! {
    /// Go `tcRuleKeyV4` (struct rule_key_v4, 12 bytes).
    #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct TcRuleKeyV4 {
        pub if_index: u32,
        pub dst_addr: u32,
        pub dst_port: u16,
        pub proto: u8,
        pub pad: u8,
    }
}

veer_ebpf::pod! {
    /// Go `tcRuleValueV4` (struct rule_value_v4, 56 bytes).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct TcRuleValueV4 {
        pub rule_id: u32,
        pub backend_addr: u32,
        pub backend_port: u16,
        pub flags: u16,
        pub out_if_index: u32,
        pub nat_addr: u32,
        pub src_mac: [u8; 6],
        pub dst_mac: [u8; 6],
        pub egress_src_mac: [u8; 6],
        pub egress_dst_mac: [u8; 6],
        /// Set in hairpin_v4 entries only: the forward's inbound interface,
        /// whose own guests reach it without hairpin.
        pub hairpin_in_if_index: u32,
        pub revision: u64,
    }
}

veer_ebpf::pod! {
    /// Go `kernelLocalMACValue` (struct local_mac_value, 8 bytes).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct KernelLocalMACValue {
        pub mac: [u8; 6],
        pub pad: [u8; 2],
    }
}

veer_ebpf::pod! {
    /// Go `tcFlowKeyV4` (struct flow_key_v4, 20 bytes).
    #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct TcFlowKeyV4 {
        pub if_index: u32,
        pub src_addr: u32,
        pub dst_addr: u32,
        pub src_port: u16,
        pub dst_port: u16,
        pub proto: u8,
        pub pad: [u8; 3],
    }
}

veer_ebpf::pod! {
    /// Go `tcFlowFastV4` (struct flow_fast_v4, 40 bytes): the flow cache's
    /// record of how the core last sent this direction of the flow. Only the
    /// BPF programs read it; user space copies it along with the entry.
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct TcFlowFastV4 {
        pub stamp: u32,
        pub out_if_index: u32,
        pub in_if_index: u32,
        pub dst_addr: u32,
        pub max_len: u16,
        pub dmac: [u8; 6],
        pub smac: [u8; 6],
        pub in_dmac: [u8; 6],
        /// DstPort and DstAddr name the backend in a port forward's front
        /// record.
        pub dst_port: u16,
        pub pad: [u8; 2],
    }
}

veer_ebpf::pod! {
    /// Go `tcFlowValueV4` (struct flow_value_v4, 104 bytes).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct TcFlowValueV4 {
        pub rule_id: u32,
        pub front_addr: u32,
        pub client_addr: u32,
        pub nat_addr: u32,
        pub in_if_index: u32,
        pub front_port: u16,
        pub client_port: u16,
        pub nat_port: u16,
        pub flags: u16,
        pub pad: u32,
        pub last_seen_ns: u64,
        pub front_close_seen_ns: u64,
        pub rule_revision: u64,
        pub session_id: u64,
        pub fast: TcFlowFastV4,
    }
}

veer_ebpf::pod! {
    /// Go `tcNATPortValue` (struct nat_port_value_v4/v6, 16 bytes).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct TcNATPortValue {
        pub rule_id: u32,
        pub mode: u32,
        pub session_id: u64,
    }
}

veer_ebpf::pod! {
    /// Go `tcNATPortKeyV4` (struct nat_port_key_v4, 12 bytes).
    #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct TcNATPortKeyV4 {
        pub if_index: u32,
        pub nat_addr: u32,
        pub nat_port: u16,
        pub proto: u8,
        pub pad: u8,
    }
}

veer_ebpf::pod! {
    /// Go `tcNATPeerKeyV4` (struct nat_peer_key_v4, 20 bytes): one mapping on
    /// a shared NAT port, the port's nat_ports key and the peer it talks to
    /// (an egress NAT flow's destination, a port forward's backend).
    #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct TcNATPeerKeyV4 {
        pub port: TcNATPortKeyV4,
        pub peer_addr: u32,
        pub peer_port: u16,
        pub pad: [u8; 2],
    }
}

veer_ebpf::pod! {
    /// Go `tcNATPeerKeyV6` (struct nat_peer_key_v6, 44 bytes).
    #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct TcNATPeerKeyV6 {
        pub port: TcNATPortKeyV6,
        pub peer_addr: [u8; 16],
        pub peer_port: u16,
        pub pad: [u8; 2],
    }
}

veer_ebpf::pod! {
    /// Go `tcNATPeerValue` (struct nat_peer_value, 16 bytes).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct TcNATPeerValue {
        pub rule_id: u32,
        pub pad: u32,
        pub session_id: u64,
    }
}

veer_ebpf::pod! {
    /// Go `tcNATConfigValueV4` (struct kernel_nat_config_value_v4, 16
    /// bytes); `pad0` carries the KERNEL_NAT_CONFIG_FLAG_* bits.
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct TcNATConfigValueV4 {
        pub port_min: u32,
        pub port_max: u32,
        pub pad0: u32,
        pub pad1: u32,
    }
}

// ---- attachments, plans, prepared rules ----

/// Go `kernelAttachment`: one core program position, a cls_bpf filter, or
/// a tcx link when the runtime attaches through tcx.
#[derive(Debug, Clone, Default)]
pub struct KernelAttachment {
    pub filter: Option<tcnl::BpfFilter>,
    pub tcx: Option<Arc<KernelTCXAttachment>>,
}

/// Go `kernelAttachmentKey`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelAttachmentKey {
    pub link_index: i64,
    pub parent: u32,
    pub priority: u16,
    pub handle: u32,
    /// tcx positions are ordered by priority and handle like the cls_bpf
    /// filters they replace, but never match a filter with the same values.
    pub tcx: bool,
}

impl KernelAttachment {
    /// Go `key()`.
    pub fn key(&self) -> Option<KernelAttachmentKey> {
        if let Some(filter) = &self.filter {
            return Some(kernel_attachment_key_for_filter(filter));
        }
        self.tcx.as_ref().map(|tcx| tcx.key)
    }
}

/// Go `kernelRuleMapEntry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelRuleMapEntry {
    pub key: TcRuleKeyV4,
    pub value: TcRuleValueV4,
}

/// Go `kernelRuleMapDiff`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelRuleMapDiff {
    pub upserts: Vec<KernelRuleMapEntry>,
    pub deletes: Vec<TcRuleKeyV4>,
}

/// Go `kernelRuleMapSnapshot`.
#[derive(Debug, Clone, Copy)]
pub struct KernelRuleMapSnapshot {
    pub key: TcRuleKeyV4,
    pub value: TcRuleValueV4,
    pub exists: bool,
}

/// Go `kernelRuleMapEntryV6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelRuleMapEntryV6 {
    pub key: TcRuleKeyV6,
    pub value: TcRuleValueV6,
}

/// Go `kernelRuleMapDiffV6`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelRuleMapDiffV6 {
    pub upserts: Vec<KernelRuleMapEntryV6>,
    pub deletes: Vec<TcRuleKeyV6>,
}

/// Go `kernelRuleMapSnapshotV6`.
#[derive(Debug, Clone, Copy)]
pub struct KernelRuleMapSnapshotV6 {
    pub key: TcRuleKeyV6,
    pub value: TcRuleValueV6,
    pub exists: bool,
}

/// Go `kernelDualStackRuleMapDiff`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelDualStackRuleMapDiff {
    pub v4: KernelRuleMapDiff,
    pub v6: KernelRuleMapDiffV6,
}

/// Go `kernelCollectionPieces`: the programs and maps of a loaded TC
/// collection, borrowed from it.
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelCollectionPieces<'a> {
    pub flow_cache_state: Option<&'a Map>,
    pub forward_prog: Option<&'a Program>,
    pub reply_prog: Option<&'a Program>,
    pub forward_prog_v6: Option<&'a Program>,
    pub reply_prog_v6: Option<&'a Program>,
    pub forward_dispatch_prog: Option<&'a Program>,
    pub forward_pipeline_prog: Option<&'a Program>,
    pub forward_egress_pipeline_prog: Option<&'a Program>,
    pub forward_pipeline_prog_v6: Option<&'a Program>,
    pub forward_egress_pipeline_prog_v6: Option<&'a Program>,
    pub forward_core_prog: Option<&'a Program>,
    pub forward_plugin_continue_prog: Option<&'a Program>,
    pub forward_plugin_post_lookup_prog: Option<&'a Program>,
    pub forward_plugin_post_apply_prog: Option<&'a Program>,
    pub forward_transparent_prog: Option<&'a Program>,
    pub forward_full_nat_prog: Option<&'a Program>,
    pub forward_full_nat_existing_prog: Option<&'a Program>,
    pub forward_full_nat_new_prog: Option<&'a Program>,
    pub forward_egress_nat_prog: Option<&'a Program>,
    pub reply_dispatch_prog: Option<&'a Program>,
    pub reply_pipeline_prog: Option<&'a Program>,
    pub reply_egress_pipeline_prog: Option<&'a Program>,
    pub reply_pipeline_prog_v6: Option<&'a Program>,
    pub reply_egress_pipeline_prog_v6: Option<&'a Program>,
    pub reply_core_prog: Option<&'a Program>,
    pub reply_plugin_continue_prog: Option<&'a Program>,
    pub reply_plugin_post_reply_prog: Option<&'a Program>,
    pub reply_plugin_post_apply_prog: Option<&'a Program>,
    pub reply_transparent_prog: Option<&'a Program>,
    pub reply_full_nat_prog: Option<&'a Program>,
    pub prog_chain_v4: Option<&'a Map>,
    pub icmp_error_chain_v4: Option<&'a Map>,
    pub icmp_error_forward_prog: Option<&'a Program>,
    pub icmp_error_reply_prog: Option<&'a Program>,
    pub fragment_chain_v4: Option<&'a Map>,
    pub fragment_forward_prog: Option<&'a Program>,
    pub fragment_reply_prog: Option<&'a Program>,
    pub egress_nat_new_chain_v4: Option<&'a Map>,
    pub forward_egress_nat_new_prog: Option<&'a Program>,
    pub plugin_hooks_v4: Option<&'a Map>,
    pub plugin_config_v4: Option<&'a Map>,
    pub plugin_interfaces_v4: Option<&'a Map>,
    pub dispatch_scratch_v4: Option<&'a Map>,
    pub dispatch_scratch_v6: Option<&'a Map>,
    pub plugin_ctx_v4: Option<&'a Map>,
    pub plugin_ctx_v6: Option<&'a Map>,
    pub plugin_metrics: Option<&'a Map>,
    pub packet_metadata_generation_v4: Option<&'a Map>,
    pub packet_metadata_generation_v6: Option<&'a Map>,
    pub packet_metadata_v4: Option<&'a Map>,
    pub packet_metadata_v6: Option<&'a Map>,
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
    pub flow_migration_state: Option<&'a Map>,
    pub local_macs: Option<&'a Map>,
}

/// Go `kernelAttachmentPrograms`.
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelAttachmentPrograms<'a> {
    pub forward_prog: Option<&'a Program>,
    pub reply_prog: Option<&'a Program>,
    pub forward_egress_prog: Option<&'a Program>,
    pub reply_egress_prog: Option<&'a Program>,
    pub forward_egress_prog_v6: Option<&'a Program>,
    pub reply_egress_prog_v6: Option<&'a Program>,
    pub forward_prog_v6: Option<&'a Program>,
    pub reply_prog_v6: Option<&'a Program>,
    pub mode: KernelTCAttachmentProgramMode,
    /// The programs attach through tcx.
    pub tcx: bool,
}

/// Go `kernelAttachmentPlan`.
#[derive(Debug, Clone, Copy)]
pub struct KernelAttachmentPlan<'a> {
    pub key: KernelAttachmentKey,
    pub ifindex: i64,
    pub priority: u16,
    pub handle_minor: u16,
    pub name: &'static str,
    pub prog: Option<&'a Program>,
    pub reply: bool,
    pub attach: u32,
}

/// Go `preparedKernelRule`.
#[derive(Debug, Clone, Default)]
pub struct PreparedKernelRule {
    pub rule: Rule,
    pub in_if_index: i64,
    pub out_if_index: i64,
    pub reply_if_indexes: Vec<i64>,
    pub reply_if_parents: Vec<KernelIfParentMapping>,
    pub ingress_mac: [u8; 6],
    pub spec: KernelPreparedRuleSpec,
    pub key: TcRuleKeyV4,
    pub value: TcRuleValueV4,
}

/// Go `kernelIfParentMapping`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelIfParentMapping {
    pub ifindex: i64,
    pub parent_if_index: i64,
}

/// Go `preparedKernelPath`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PreparedKernelPath {
    pub out_if_index: i64,
    pub flags: u16,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
}

/// Go `cachedKernelLink`. The error is kept as its text (Go kept the
/// error value; callers only print it).
#[derive(Debug, Clone, Default)]
pub struct CachedKernelLink {
    pub link: Option<Link>,
    pub err: Option<String>,
}

/// Go `cachedKernelSNAT`.
#[derive(Debug, Clone, Default)]
pub struct CachedKernelSNAT {
    pub addr: u32,
    pub err: Option<String>,
}

/// Go `cachedKernelSNATIP`.
#[derive(Debug, Clone, Default)]
pub struct CachedKernelSNATIP {
    pub addr: Option<IpAddr>,
    pub err: Option<String>,
}

/// Go `cachedKernelPath`.
#[derive(Debug, Clone, Default)]
pub struct CachedKernelPath {
    pub path: PreparedKernelPath,
    pub err: Option<String>,
}

/// Go `kernelPrepareContext`: caches the link, source-address and out-path
/// lookups of one preparation pass. Go also accepted a nil context (no
/// cache); here callers pass a fresh one.
#[derive(Debug, Clone, Default)]
pub struct KernelPrepareContext {
    pub enable_traffic_stats: bool,
    pub enable_prepared_l2: bool,
    pub enable_reply_l2_cache: bool,
    pub links: HashMap<String, CachedKernelLink>,
    pub snat_addrs: HashMap<String, CachedKernelSNAT>,
    pub snat_ips: HashMap<String, CachedKernelSNATIP>,
    pub out_paths: HashMap<String, CachedKernelPath>,
    /// Overrides the out path of a rule; see `KernelBridgePathHold`.
    pub held_paths: BTreeMap<i64, PreparedKernelPath>,
}

fn cached<T: Clone>(value: &T, err: &Option<String>) -> Result<T> {
    match err {
        Some(err) => Err(anyhow!("{err}")),
        None => Ok(value.clone()),
    }
}

fn err_text<T>(result: &Result<T>) -> Option<String> {
    result.as_ref().err().map(|err| format!("{err:#}"))
}

/// Go `newKernelPrepareContext`.
pub fn new_kernel_prepare_context(enable_traffic_stats: bool, enable_prepared_l2: bool, enable_reply_l2_cache: bool) -> KernelPrepareContext {
    KernelPrepareContext { enable_traffic_stats, enable_prepared_l2, enable_reply_l2_cache, ..Default::default() }
}

impl KernelPrepareContext {
    /// Go `linkByName`.
    pub fn link_by_name(&mut self, name: &str) -> Result<Link> {
        if let Some(item) = self.links.get(name) {
            return match &item.err {
                Some(err) => Err(anyhow!("{err}")),
                None => item.link.clone().ok_or_else(|| anyhow!("invalid link")),
            };
        }
        let result = nlretry::link_by_name(name);
        self.links.insert(name.to_string(), CachedKernelLink { link: result.as_ref().ok().cloned(), err: err_text(&result) });
        result
    }

    /// Go `resolveSNATIPv4`.
    pub fn resolve_snat_ipv4(&mut self, link: &Link, backend_ip: &str, preferred_ip: &str) -> Result<u32> {
        let key = format!("{}|{}|{}", link.attrs().index, go_trim_space(backend_ip), go_trim_space(preferred_ip));
        if let Some(item) = self.snat_addrs.get(&key) {
            return cached(&item.addr, &item.err);
        }
        let result = resolve_kernel_snat_ipv4(link, backend_ip, preferred_ip);
        self.snat_addrs.insert(key, CachedKernelSNAT { addr: *result.as_ref().unwrap_or(&0), err: err_text(&result) });
        result
    }

    /// Go `resolveEgressSNATIPv4`.
    pub fn resolve_egress_snat_ipv4(&mut self, link: &Link, preferred_ip: &str) -> Result<u32> {
        let key = format!("egress|{}|{}", link.attrs().index, go_trim_space(preferred_ip));
        if let Some(item) = self.snat_addrs.get(&key) {
            return cached(&item.addr, &item.err);
        }
        let result = resolve_kernel_egress_snat_ipv4(link, preferred_ip);
        self.snat_addrs.insert(key, CachedKernelSNAT { addr: *result.as_ref().unwrap_or(&0), err: err_text(&result) });
        result
    }

    /// Go `resolveSNATIPv6`.
    pub fn resolve_snat_ipv6(&mut self, link: &Link, backend_ip: &str, preferred_ip: &str) -> Result<IpAddr> {
        let key = format!("v6|{}|{}|{}", link.attrs().index, go_trim_space(backend_ip), go_trim_space(preferred_ip));
        if let Some(item) = self.snat_ips.get(&key) {
            return match (&item.err, item.addr) {
                (Some(err), _) => Err(anyhow!("{err}")),
                (None, Some(addr)) => Ok(addr),
                (None, None) => Err(anyhow!("invalid outbound interface")),
            };
        }
        let result = resolve_kernel_snat_ipv6(link, backend_ip, preferred_ip);
        self.snat_ips.insert(key, CachedKernelSNATIP { addr: result.as_ref().ok().copied(), err: err_text(&result) });
        result
    }

    /// Go `resolveOutboundPath`.
    pub fn resolve_outbound_path(&mut self, out_link: &Link, rule: &Rule, family: &str) -> Result<PreparedKernelPath> {
        let key = format!("{}|{}|{}", out_link.attrs().index, go_trim_space(&rule.out_ip), family);
        if let Some(item) = self.out_paths.get(&key) {
            return cached(&item.path, &item.err);
        }
        let mut path = PreparedKernelPath { out_if_index: out_link.attrs().index as i64, ..Default::default() };
        let mut err = None;
        if is_xdp_bridge_link(out_link) {
            match resolve_tc_outbound_path(out_link, rule) {
                Ok(resolved) => path = resolved,
                Err(e) => err = Some(format!("{e:#}")),
            }
        } else if self.enable_prepared_l2 {
            if let Ok(target) = resolve_xdp_direct_target(out_link, rule, family) {
                path.out_if_index = target.out_if_index;
                path.flags |= KERNEL_RULE_FLAG_PREPARED_L2;
                path.src_mac = target.src_mac;
                path.dst_mac = target.dst_mac;
            }
        }
        self.out_paths.insert(key, CachedKernelPath { path, err: err.clone() });
        cached(&path, &err)
    }
}

// ---- the runtime ----

/// The settings `newTCKernelRuleRuntime` fixes for the life of a runtime.
#[derive(Debug, Clone, Default)]
pub struct TcRuntimeConf {
    pub cfg: Option<Arc<Config>>,
    pub rules_map_limit: i64,
    pub flows_map_limit: i64,
    pub nat_map_limit: i64,
    pub nat_port_min: i64,
    pub nat_port_max: i64,
    pub enable_traffic_stats: bool,
    pub enable_diagnostics: bool,
    pub enable_diag_verbose: bool,
    pub enable_redirect_neigh_fast: bool,
    pub enable_prepared_l2: bool,
    pub enable_reply_l2_cache: bool,
    pub plugin_pipeline_enabled: bool,
    /// The attach API stays fixed for the life of the runtime, so
    /// reconciles never mix filters and links for one position.
    pub tcx_allowed: bool,
    pub enable_flow_cache: bool,
    /// See `kernel_tc_flow_cache_disabled_by`.
    pub flow_cache_disabled_by: String,
}

impl TcRuntimeConf {
    /// Go `useTCX`: whether the core programs attach through tcx.
    pub fn use_tcx(&self) -> bool {
        self.tcx_allowed && kernel_tcx_supported()
    }

    /// Go `natConfigFlags`.
    pub fn nat_config_flags(&self) -> u32 {
        let mut flags = 0;
        if self.enable_redirect_neigh_fast {
            flags |= KERNEL_NAT_CONFIG_FLAG_TC_REDIRECT_NEIGH_FAST;
        }
        if self.enable_reply_l2_cache {
            flags |= KERNEL_NAT_CONFIG_FLAG_TC_REPLY_L2_CACHE;
        }
        flags
    }
}

/// The fields of Go's `linuxKernelRuleRuntime` that `mu` guards. Go
/// methods named `...Locked` are methods on this type.
#[derive(Default)]
pub struct TcRuntimeState {
    /// The fixed settings (Go read them from `rt` under `mu` too).
    pub conf: Arc<TcRuntimeConf>,
    pub available: bool,
    pub available_reason: String,
    pub rules_map_capacity: i64,
    pub flows_map_capacity: i64,
    pub nat_map_capacity: i64,
    pub coll: Option<Arc<Collection>>,
    pub attachments: Vec<KernelAttachment>,
    pub prepared_rules: Vec<PreparedKernelRule>,
    pub attachment_rule_sets: KernelAttachmentRuleSets,
    pub attachment_mode: KernelTCAttachmentProgramMode,
    pub last_skip_log: BTreeSet<String>,
    pub last_reconcile_mode: String,
    pub degraded_source: String,
    pub state_log: KernelStateLogger,
    pub vanished_link_log: KernelStateLogger,
    pub hairpin_log: KernelStateLogger,
    pub pressure_state: KernelRuntimePressureState,
    pub tcp_idle_timeout: KernelTCPIdleTimeoutState,
    pub observability: KernelRuntimeObservabilityState,
    pub maintenance_state: KernelAdaptiveMaintenanceState,
    pub orphan_nat_prune_log: KernelCountLogState,
    pub stats_correction: BTreeMap<u32, KernelRuleStats>,
    pub flow_purge_retry: KernelFlowPurgeRetryState,
    pub deferred_flows: KernelDeferredFlowRules<PreparedKernelRule>,
    pub path_holds: KernelFlowRevisionSet,
    pub path_hold_released: bool,
    pub last_path_hold_log: BTreeSet<String>,
    pub flow_prune_state: KernelFlowPruneState,
    pub old_flow_prune_state: KernelFlowPruneState,
    pub nat_prune_state: KernelNATPruneState,
    pub runtime_map_counts: KernelRuntimeMapCountSnapshot,
    pub plugin_pipeline_active: bool,
    pub plugin_pipeline_loaded: Vec<LoadedPluginObjectRef>,
    pub plugin_pipeline_desired: Vec<KernelPluginPipelineDesiredPlugin>,
    pub plugin_pipeline_fingerprint: String,
    pub plugin_pipeline_prog_chain: Option<Map>,
    pub plugin_pipeline_bank_switched_at: GoTime,
    pub plugin_runtime_snapshot: PluginRuntimeSnapshot,
}

/// Go `linuxKernelRuleRuntime`, the TC engine.
pub struct LinuxKernelRuleRuntime {
    pub conf: Arc<TcRuntimeConf>,
    available_once: Once,
    pub reconciling: KernelReconcileGate,
    /// Locks itself; Go ran it outside `mu`.
    pub bridge_neighbors: BridgeNeighborKeepalive,
    /// Go `lastPluginSnapshot` (an `atomic.Pointer`): the plugin state the
    /// last plugin view saw, served while a reconcile holds the lock.
    pub last_plugin_snapshot: Mutex<Option<Arc<PluginRuntimeSnapshot>>>,
    /// Go `mu` and the fields it guards.
    pub state: Mutex<TcRuntimeState>,
}

/// Go `newTCKernelRuleRuntime`.
pub fn new_tc_kernel_rule_runtime(cfg: Option<&Config>) -> LinuxKernelRuleRuntime {
    let mut conf = TcRuntimeConf { cfg: cfg.map(|cfg| Arc::new(cfg.clone())), ..Default::default() };
    let (mut nat_port_min, mut nat_port_max) = (0, 0);
    let enable_flow_cache = cfg.map(|cfg| cfg.kernel_tc_flow_cache_enabled()).unwrap_or(true);
    let mut tcp_idle_timeout_seconds = 0;
    let mut force_legacy_attach = false;
    if let Some(cfg) = cfg {
        conf.rules_map_limit = cfg.kernel_rules_map_limit;
        conf.flows_map_limit = cfg.kernel_flows_map_limit;
        conf.nat_map_limit = cfg.kernel_nat_map_limit;
        (nat_port_min, nat_port_max) = (cfg.kernel_nat_port_min, cfg.kernel_nat_port_max);
        conf.enable_traffic_stats = cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC);
        conf.enable_diagnostics = cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG);
        conf.enable_diag_verbose = cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG_VERBOSE);
        conf.enable_redirect_neigh_fast = cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_KERNEL_TC_REDIRECT_NEIGH_FAST);
        conf.enable_prepared_l2 = cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_KERNEL_TC_PREPARED_L2);
        conf.enable_reply_l2_cache = cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_KERNEL_TC_REPLY_L2_CACHE);
        conf.plugin_pipeline_enabled = cfg.plugins_enabled() && cfg.plugins_dataplane_enabled();
        tcp_idle_timeout_seconds = cfg.kernel_tcp_established_idle_timeout_seconds;
        force_legacy_attach = cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_KERNEL_TC_LEGACY_ATTACH);
    }
    if conf.enable_diag_verbose {
        conf.enable_diagnostics = true;
    }
    (conf.nat_port_min, conf.nat_port_max) = effective_kernel_nat_port_window(KERNEL_ENGINE_TC, nat_port_min, nat_port_max);
    if enable_flow_cache {
        conf.flow_cache_disabled_by = kernel_tc_flow_cache_disabled_by(conf.enable_reply_l2_cache, conf.enable_redirect_neigh_fast);
    }
    conf.tcx_allowed = !force_legacy_attach;
    conf.enable_flow_cache = enable_flow_cache && conf.flow_cache_disabled_by.is_empty();
    let conf = Arc::new(conf);
    let state = TcRuntimeState {
        conf: conf.clone(),
        attachment_mode: KernelTCAttachmentProgramMode::Legacy,
        tcp_idle_timeout: new_kernel_tcp_idle_timeout_state(tcp_idle_timeout_seconds),
        ..Default::default()
    };
    LinuxKernelRuleRuntime {
        conf,
        available_once: Once::new(),
        reconciling: KernelReconcileGate::default(),
        bridge_neighbors: BridgeNeighborKeepalive::default(),
        last_plugin_snapshot: Mutex::new(None),
        state: Mutex::new(state),
    }
}

/// Go `newKernelRuleRuntime` (kernel_runtime_linux.go): the engines of the
/// configured order.
pub fn new_kernel_rule_runtime(cfg: Option<&Config>) -> Arc<dyn KernelRuleRuntime> {
    match cfg {
        None => new_ordered_kernel_rule_runtime(&[], None),
        Some(cfg) => new_ordered_kernel_rule_runtime(&cfg.kernel_engine_order, Some(cfg)),
    }
}

/// Go `ensureMemlock`: `rlimit.RemoveMemlock()` once (process-wide here;
/// the limit is a process property).
pub fn ensure_memlock() -> Option<&'static veer_ebpf::Error> {
    static MEMLOCK: OnceLock<veer_ebpf::Result<()>> = OnceLock::new();
    MEMLOCK.get_or_init(veer_ebpf::features::remove_memlock).as_ref().err()
}

/// Go `log.Printf` of a line already formatted.
fn log_line(line: &str) {
    log::output(line);
}

/// Go's `%v` of a `[]int64`: `[1 2 3]`.
fn go_ints(values: &[i64]) -> String {
    format!("[{}]", values.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(" "))
}

/// Go `errors.Is(err, ebpf.ErrKeyNotExist)` on an error chain.
pub fn is_key_not_exist(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.downcast_ref::<veer_ebpf::Error>().map(|e| e.is_key_not_exist()).unwrap_or(false))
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

impl LinuxKernelRuleRuntime {
    /// Go `useTCX`.
    pub fn use_tcx(&self) -> bool {
        self.conf.use_tcx()
    }

    /// Go `natConfigFlags`.
    pub fn nat_config_flags(&self) -> u32 {
        self.conf.nat_config_flags()
    }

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
        let reason = tc_kernel_runtime_capability_unavailable_reason();
        if !reason.is_empty() {
            log::printf!("kernel dataplane unavailable: {reason}");
            return (false, reason);
        }
        let spec = match load_embedded_kernel_collection_spec(self.conf.enable_traffic_stats) {
            Ok(spec) => spec,
            Err(err) => {
                let reason = format!("{err:#}");
                log::printf!("kernel dataplane unavailable: {reason}");
                return (false, reason);
            }
        };
        if let Err(err) = validate_kernel_collection_spec(Some(&spec)) {
            let reason = format!("{err:#}");
            log::printf!("kernel dataplane unavailable: {reason}");
            return (false, reason);
        }
        if let Some(err) = ensure_memlock() {
            let reason =
                format!("embedded tc eBPF object available; memlock auto-raise unavailable: {err} ({})", kernel_memlock_status());
            log::printf!("kernel dataplane warning: {reason}");
            return (true, reason);
        }
        let conf = &self.conf;
        let mut reason = "embedded tc eBPF object available".to_string();
        if conf.enable_traffic_stats {
            reason.push_str("; kernel_traffic_stats experimental path enabled");
        }
        if conf.enable_diagnostics {
            reason.push_str("; kernel_tc_diag experimental path enabled");
        }
        if conf.enable_diag_verbose {
            reason.push_str("; kernel_tc_diag_verbose experimental path enabled");
        }
        if conf.enable_redirect_neigh_fast {
            reason.push_str("; kernel_tc_redirect_neigh_fast experimental path enabled");
        }
        if conf.enable_prepared_l2 {
            reason.push_str("; kernel_tc_prepared_l2 experimental path enabled");
        }
        if conf.enable_reply_l2_cache {
            reason.push_str("; kernel_tc_reply_l2_cache experimental path enabled");
        }
        if conf.enable_flow_cache {
            reason.push_str("; kernel_tc_flow_cache enabled");
        } else if !conf.flow_cache_disabled_by.is_empty() {
            reason.push_str(&format!("; kernel_tc_flow_cache off while {} is enabled", conf.flow_cache_disabled_by));
        }
        (true, reason)
    }

    /// Go `reconcileWithPluginCatalog`.
    pub fn reconcile_with_plugin_catalog_override(&self, rules: &[Rule], plugin_catalog_override: Option<&PluginCatalog>) -> KernelRuleApplyResults {
        let _reconciling = self.reconciling.begin();
        let mut st = self.state.lock();
        if st.coll.is_none() && hotrestart::state_exists(KERNEL_ENGINE_TC) {
            let targets = read_kernel_hot_restart_flow_purge_targets(KERNEL_ENGINE_TC);
            st.flow_purge_retry.add(&targets);
        }
        let started_at = GoTime::now();
        let mut metrics = KernelReconcileMetrics { request_entries: rules.len() as i64, ..Default::default() };
        let results = st.reconcile_locked(rules, plugin_catalog_override, &mut metrics);
        st.observability.record_reconcile(&started_at, GoTime::since(&started_at), &metrics, None, &results);
        results
    }

    /// Go `attachedLinkIndexes`: the interfaces the programs are attached
    /// to.
    pub fn attached_link_indexes(&self) -> Vec<i64> {
        let st = self.state.lock();
        st.attachments.iter().filter_map(|att| att.key()).map(|key| key.link_index).collect()
    }

    /// Go `Maintain`.
    pub fn maintain_runtime(&self) -> Result<()> {
        let started_at = GoTime::now();
        self.bridge_neighbors.maybe_run(&started_at, &|| self.attached_link_indexes());
        let mut st = self.state.lock();
        st.expire_deferred_flow_rules_locked(&started_at);
        st.check_bridge_path_holds_locked();
        let (pending_flow_purge_deleted, pending_flow_purge) = st.retry_pending_flow_purges_locked();
        if let Err(err) = pending_flow_purge {
            let metrics = KernelFlowPruneMetrics { deleted: pending_flow_purge_deleted, ..Default::default() };
            st.observability.record_maintain(&started_at, GoTime::since(&started_at), &metrics, Some(&err));
            return Err(err);
        }
        let mut pressure_active = st.pressure_state.active;
        if st.tcp_idle_timeout.auto() {
            let pressure = st.refresh_pressure_locked(&started_at);
            let previous_timeout = st.tcp_idle_timeout.clone();
            if st.tcp_idle_timeout.observe_flow_usage(pressure.flows_entries, pressure.flows_capacity) {
                log_kernel_tcp_idle_timeout_transition(KERNEL_ENGINE_TC, &previous_timeout, &st.tcp_idle_timeout);
            }
            pressure_active = pressure.active;
        }
        let tcp_idle_timeout_ns = st.tcp_idle_timeout.effective_timeout_ns();
        let run_full = st.maintenance_state.should_run_full(pressure_active);
        let source = st.coll.clone();
        let map_snapshot = match snapshot_kernel_runtime_maps(source.as_deref(), run_full, false) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                st.observability.record_maintain(&started_at, GoTime::since(&started_at), &KernelFlowPruneMetrics::default(), Some(&err));
                return Err(err);
            }
        };
        let base_budget = st.flow_maintenance_budget_locked();
        let mut flow_prune_state = st.flow_prune_state.clone();
        let mut old_flow_prune_state = st.old_flow_prune_state.clone();
        let mut nat_prune_state = st.nat_prune_state.clone();
        let mut stats_correction = st.stats_correction.clone();
        drop(st);

        let refs = map_snapshot.refs();
        let have_v4 = refs.flows_v4.is_some() || refs.flows_old_v4.is_some();
        let have_v6 = refs.flows_v6.is_some() || refs.flows_old_v6.is_some();
        let (mut v4_budget, mut v6_budget) = (base_budget, 0);
        if have_v4 && have_v6 {
            v4_budget = (base_budget / 2).max(1);
            v6_budget = base_budget - v4_budget;
        } else if have_v6 {
            v4_budget = 0;
            v6_budget = base_budget;
        }
        let split_bank_budget = |total: i64, active_present: bool, old_present: bool| -> (i64, i64) {
            match (active_present, old_present) {
                (true, true) => {
                    let active = (total / 2).max(1);
                    (active, total - active)
                }
                (true, false) => (total, 0),
                (false, true) => (0, total),
                (false, false) => (0, 0),
            }
        };
        let (v4_active_budget, v4_old_budget) = split_bank_budget(v4_budget, refs.flows_v4.is_some(), refs.flows_old_v4.is_some());
        let (v6_active_budget, v6_old_budget) = split_bank_budget(v6_budget, refs.flows_v6.is_some(), refs.flows_old_v6.is_some());
        let mut corrections: BTreeMap<u32, KernelRuleStats> = BTreeMap::new();
        let mut prune_metrics = KernelFlowPruneMetrics { deleted: pending_flow_purge_deleted, ..Default::default() };
        let mut full_success = true;
        let mut drift_detected = false;

        let maintain_err: Option<anyhow::Error> = 'done: {
            let banks: [(Option<&Map>, Option<&Map>, KernelNATBankMaps<'_>, bool, i64, bool); 4] = [
                (refs.rules_v4, refs.flows_v4, refs.nat_bank_v4(), false, v4_active_budget, false),
                (refs.rules_v4, refs.flows_old_v4, refs.nat_old_bank_v4(), true, v4_old_budget, false),
                (refs.rules_v6, refs.flows_v6, refs.nat_bank_v6(), false, v6_active_budget, true),
                (refs.rules_v6, refs.flows_old_v6, refs.nat_old_bank_v6(), true, v6_old_budget, true),
            ];
            for (rules_map, flows_map, nat, old, budget, v6) in banks {
                let Some(flows_map) = flows_map else { continue };
                let state = if old { &mut old_flow_prune_state } else { &mut flow_prune_state };
                let (bank_corrections, bank_metrics, result) = if v6 {
                    prune_stale_kernel_flows_v6_in_collection(rules_map, flows_map, nat, state, budget, tcp_idle_timeout_ns)
                } else {
                    prune_stale_kernel_flows_map(rules_map, flows_map, nat, state, budget, tcp_idle_timeout_ns)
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
                match snapshot_kernel_live_state_from_runtime_map_refs(&refs, true) {
                    Err(live_err) => {
                        full_success = false;
                        log::printf!("kernel dataplane maintenance: snapshot live tc flow state failed: {live_err:#}");
                    }
                    Ok(live) => {
                        match reconcile_kernel_stats_correction_from_candidates(map_snapshot.stats(), &live.by_rule_id, &stats_correction) {
                            Err(correction_err) => {
                                full_success = false;
                                log::printf!("kernel dataplane maintenance: reconcile tc stats correction failed: {correction_err:#}");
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
                                log::printf!("kernel dataplane maintenance: prune orphan tc flow fronts failed: {orphan_flow_err:#}");
                            }
                            Ok(()) if orphan_flow_deleted > 0 => {
                                drift_detected = true;
                                log::printf!("kernel dataplane maintenance: pruned {orphan_flow_deleted} orphan tc flow front(s)");
                            }
                            Ok(()) => {}
                        }
                        // Reclaimed shared ports are routine: neither drift nor news.
                        let (mut nat_entries, mut deleted) = (0, 0);
                        match prune_orphan_kernel_nat_banks(&refs, &live.nat_by_bank, nat_prune_state.clone()) {
                            Err(nat_err) => {
                                full_success = false;
                                log::printf!("kernel dataplane maintenance: prune orphan tc nat reservations failed: {nat_err:#}");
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
                                log::printf!("kernel dataplane maintenance: pruned {total} orphan tc nat reservation(s)");
                            }
                        }
                        if full_success {
                            let flow_entries = (live.flow_entries - orphan_flow_deleted).max(0);
                            if let Err(sync_err) = sync_kernel_occupancy_map_for_runtime_refs(&refs, flow_entries, nat_entries) {
                                full_success = false;
                                log::printf!("kernel dataplane maintenance: sync tc occupancy counters failed: {sync_err:#}");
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
        if run_full {
            st.maintenance_state.observe_full(pressure_active, full_success, drift_detected);
        }
        st.invalidate_runtime_map_count_cache_locked();
        st.invalidate_pressure_state_locked();
        Ok(())
    }
}

impl KernelRuleRuntime for LinuxKernelRuleRuntime {
    fn available(&self) -> (bool, String) {
        self.ensure_availability_initialized();
        let mut st = self.state.lock();
        st.current_availability_locked(&GoTime::now())
    }

    fn reconcile(&self, rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        Ok(self.reconcile_with_plugin_catalog_override(rules, None))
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
        st.prepared_rules.iter().map(|item| (item.rule.id, KERNEL_ENGINE_TC.to_string())).collect()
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

    fn as_with_plugin_catalog(&self) -> Option<&dyn KernelRuleRuntimeWithPluginCatalog> {
        Some(self)
    }

    fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
        Some(self)
    }
}

impl KernelReconcileProgressRuntime for LinuxKernelRuleRuntime {
    fn reconcile_in_progress(&self) -> bool {
        self.reconciling.active()
    }
}

impl KernelRuleRuntimeWithPluginCatalog for LinuxKernelRuleRuntime {
    fn reconcile_with_plugin_catalog(&self, rules: &[Rule], catalog: &PluginCatalog) -> Result<KernelRuleApplyResults> {
        Ok(self.reconcile_with_plugin_catalog_override(rules, Some(catalog)))
    }
}

impl KernelRuleSupportRuntime for LinuxKernelRuleRuntime {
    fn supports_rule(&self, rule: &Rule) -> (bool, String) {
        let conf = &self.conf;
        let mut ctx = new_kernel_prepare_context(conf.enable_traffic_stats, conf.enable_prepared_l2, conf.enable_reply_l2_cache);
        let prepared = match prepare_kernel_rule(&mut ctx, rule) {
            Ok(prepared) => prepared,
            Err(err) => return (false, format!("{err:#}")),
        };
        if kernel_prepared_rules_include_ipv6(&prepared) {
            let spec = match load_embedded_kernel_collection_spec(conf.enable_traffic_stats) {
                Ok(spec) => spec,
                Err(err) => return (false, format!("{err:#}")),
            };
            if let Err(err) = validate_kernel_collection_spec(Some(&spec)) {
                return (false, format!("{err:#}"));
            }
            if !kernel_collection_spec_supports_ipv6(Some(&spec)) {
                return (false, KERNEL_MISSING_IPV6_MAPS.to_string());
            }
        }
        (true, String::new())
    }
}

const KERNEL_MISSING_IPV6_MAPS: &str = "kernel dataplane embedded object is missing IPv6 tc maps; rebuild the tc eBPF object";

/// Where a rebuild's too-small stats map comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OldStatsSource {
    /// The current collection's stats_v4.
    Live,
    /// The hot-restart state's `old_stats_map`.
    HotRestart,
}

/// What a reconcile prepared (Go's six results of
/// `prepareKernelRulesHoldingPaths`).
#[derive(Debug, Clone, Default)]
pub struct PreparedKernelRules {
    pub prepared: Vec<PreparedKernelRule>,
    pub forward_if_rules: BTreeMap<i64, Vec<i64>>,
    pub reply_if_rules: BTreeMap<i64, Vec<i64>>,
    pub parent_if_map: BTreeMap<u32, u32>,
    pub results: KernelRuleApplyResults,
    pub skip_lines: BTreeSet<String>,
}

/// The inputs of the rebuild steps after the collection loaded.
struct RebuildPlan<'p> {
    rules: &'p [Rule],
    prepared: &'p [PreparedKernelRule],
    attachment_rule_sets: KernelAttachmentRuleSets,
    parent_if_map: &'p BTreeMap<u32, u32>,
    desired_local: &'p KernelEgressNATLocalInventory,
    desired_local_macs: &'p BTreeMap<u32, KernelLocalMACValue>,
    plugin_catalog: &'p PluginCatalog,
    plugin_desired: &'p [KernelPluginPipelineDesiredPlugin],
    plugin_states: &'p BTreeMap<String, PluginRuntimeState>,
    plugin_only_pipeline: bool,
    flow_purge_plan: &'p KernelFlowPurgePlan,
    desired_capacities: KernelMapCapacities,
    actual_capacities: KernelMapCapacities,
    tc_flow_migration_flags: u32,
    old_stats: Option<OldStatsSource>,
}

impl TcRuntimeState {
    /// Go `logVanishedAttachLinksLocked`: logs the interfaces whose hooks
    /// are skipped because they are gone, once per change of that set.
    pub fn log_vanished_attach_links_locked(&mut self, sets: &KernelAttachmentRuleSets) {
        let summary = sets.vanished_summary();
        if summary.is_empty() {
            self.vanished_link_log.reset();
            return;
        }
        self.vanished_link_log.log(format!(
            "kernel dataplane reconcile: skipping tc hooks on interface(s) that no longer exist, ifindex {summary}; their entries stay until the interface inventory drops them"
        ));
    }

    /// The failure path the rebuild steps share: keep the rules the current
    /// collection still serves, else log `log` and fail every rule with
    /// `msg`.
    fn fail_reconcile_locked(&mut self, mut results: KernelRuleApplyResults, rules: &[Rule], msg: &str, log: String) -> KernelRuleApplyResults {
        if self.apply_retained_rules_on_failure_locked(&mut results, rules, msg) {
            return results;
        }
        log_line(&log);
        for rule in rules {
            results.insert(rule.id, KernelRuleApplyResult::error(msg));
        }
        results
    }

    /// The body of Go `reconcileWithPluginCatalog` under `mu`.
    pub fn reconcile_locked(
        &mut self,
        rules: &[Rule],
        plugin_catalog_override: Option<&PluginCatalog>,
        metrics: &mut KernelReconcileMetrics,
    ) -> KernelRuleApplyResults {
        let mut results = KernelRuleApplyResults::new();
        if self.coll.is_none() && !hotrestart::state_exists(KERNEL_ENGINE_TC) {
            if let Err(err) = cleanup_orphan_tc_kernel_runtime_state() {
                log::printf!("kernel dataplane startup cleanup: tc orphan cleanup failed: {err:#}");
            }
        }

        let conf = self.conf.clone();
        let mut plugin_catalog = PluginCatalog::default();
        let mut plugin_desired: Vec<KernelPluginPipelineDesiredPlugin> = Vec::new();
        let mut plugin_states: BTreeMap<String, PluginRuntimeState> = BTreeMap::new();
        let mut plugin_attachment_targets = KernelAttachmentRuleSets::default();
        if conf.plugin_pipeline_enabled {
            match plugin_catalog_override {
                Some(catalog) => {
                    plugin_catalog = catalog.clone();
                    ensure_plugin_catalog_control_registration(&mut plugin_catalog, conf.cfg.as_deref());
                }
                None => plugin_catalog = load_plugin_catalog_with_control_registration(conf.cfg.as_deref()),
            }
            (plugin_desired, plugin_states) = build_kernel_plugin_pipeline_desired_for_runtime(&plugin_catalog, conf.cfg.as_deref());
        } else {
            self.plugin_pipeline_active = false;
        }

        let prepare_started_at = GoTime::now();
        let mut path_hold = self.new_bridge_path_hold_locked();
        let mut prep = prepare_kernel_rules_holding_paths(
            rules,
            &self.prepared_rules,
            self.coll.is_some(),
            conf.enable_traffic_stats,
            conf.enable_prepared_l2,
            conf.enable_reply_l2_cache,
            Some(&mut path_hold),
        );
        self.path_holds = path_hold.held_revisions();
        self.last_path_hold_log = log_kernel_path_holds(&self.last_path_hold_log, &path_hold);
        let flow_purge_plan = plan_prepared_kernel_rule_flow_purge(
            &self.deferred_flows.items,
            &self.prepared_rules,
            &prep.prepared,
            &GoTime::now(),
            &kernel_link_index_exists,
        );
        for item in &flow_purge_plan.deferred {
            // Keep the reply hook of a deferred rule: replies that still
            // reach its flows are delivered instead of being reset by the
            // host stack.
            record_prepared_kernel_reply_targets(&mut prep.reply_if_rules, &mut prep.parent_if_map, &item.rule, item.rule.rule.id);
        }
        let mut attachment_rule_sets = kernel_attachment_rule_sets_for_prepared(&prep.forward_if_rules, &prep.reply_if_rules);
        metrics.prepare_duration = GoTime::since(&prepare_started_at);
        metrics.prepared_entries = prep.prepared.len() as i64;
        self.last_skip_log = log_kernel_line_set_once(&self.last_skip_log, &prep.skip_lines);
        for (id, result) in &prep.results {
            results.insert(*id, result.clone());
        }
        let prepared = std::mem::take(&mut prep.prepared);
        if prepared.is_empty() {
            plugin_desired = kernel_plugin_pipeline_filter_no_rule_plugins(plugin_desired);
        }
        if conf.plugin_pipeline_enabled {
            if let Some((preserved, preserved_states)) =
                self.plugin_pipeline_desired_for_catalog_failure(&plugin_catalog, &plugin_desired, &plugin_states)
            {
                plugin_desired = preserved;
                plugin_states = preserved_states;
                if prepared.is_empty() {
                    plugin_desired = kernel_plugin_pipeline_filter_no_rule_plugins(plugin_desired);
                }
            }
            (plugin_desired, plugin_states, plugin_attachment_targets) =
                kernel_plugin_pipeline_resolve_explicit_attach_targets(plugin_desired, plugin_states);
            self.plugin_pipeline_active = kernel_plugin_pipeline_desired_has_hooks(&plugin_desired);
        }
        merge_kernel_plugin_pipeline_attachment_rule_sets(&mut attachment_rule_sets, &plugin_attachment_targets);
        attachment_rule_sets = attachment_rule_sets.without_gone_links(&kernel_link_index_gone);
        self.log_vanished_attach_links_locked(&attachment_rule_sets);
        let plugin_only_pipeline = prepared.is_empty() && self.plugin_pipeline_active && attachment_rule_sets.has_targets();
        if prepared.is_empty() {
            if plugin_only_pipeline {
                self.state_log.log("kernel dataplane reconcile: no prepared rules, using explicit plugin pipeline attachment(s)".into());
            } else if let Some(coll) = self.coll.clone() {
                match lookup_kernel_collection_pieces(Some(&coll)) {
                    Ok(pieces) => {
                        self.reconcile_plugin_pipeline_locked(
                            &plugin_catalog,
                            &pieces,
                            &[],
                            &plugin_states,
                            KernelPluginPipelineCoreConfig::default(),
                        );
                    }
                    Err(err) => log::printf!("kernel dataplane reconcile: clear plugin pipeline failed: {err:#}"),
                }
            }
            if !plugin_only_pipeline {
                self.state_log.log("kernel dataplane reconcile: no entries passed kernel preparation".into());
                self.plugin_pipeline_active = false;
                if let Err(err) = self.clear_active_rules_locked_preserve_flows() {
                    self.cleanup_locked();
                    for rule in rules {
                        results.insert(rule.id, KernelRuleApplyResult::error(format!("{err:#}")));
                    }
                }
                return results;
            }
            // Continue into the normal collection/attachment path with empty
            // rule maps.
        }
        let same_prepared = self.same_prepared_rules_locked(&prepared, &attachment_rule_sets);
        let (desired_local, local_ipv4_err) = match build_kernel_egress_nat_local_inventory(rules) {
            Ok(inventory) => (inventory, None),
            Err(err) => (KernelEgressNATLocalInventory::default(), Some(err)),
        };
        let desired_local_macs = build_kernel_local_mac_map(&prepared);
        if let (Some(err), false) = (&local_ipv4_err, same_prepared) {
            let msg = format!("build kernel egress nat local IPv4 inventory: {err:#}");
            return self.fail_reconcile_locked(results, rules, &msg, format!("kernel dataplane reconcile: {msg}"));
        }
        let core = KernelPluginPipelineCoreConfig { forward: !prepared.is_empty(), reply: !prepared.is_empty() };
        if same_prepared {
            if let Some(coll) = self.coll.clone() {
                if let Some(err) = &local_ipv4_err {
                    log::printf!("kernel dataplane reconcile: keep current local IPv4 bypass inventory after refresh failure: {err:#}");
                } else if let Err(err) = sync_kernel_egress_nat_local_maps(
                    coll_map(&coll, KERNEL_LOCAL_IPV4_MAP_NAME),
                    coll_map(&coll, KERNEL_LOCAL_NETS_MAP_NAME),
                    &desired_local,
                ) {
                    log::printf!("kernel dataplane reconcile: refresh local IPv4 bypass inventory failed: {err:#}");
                }
                if let Err(err) = sync_kernel_local_mac_map(coll_map(&coll, KERNEL_LOCAL_MAC_MAP_NAME), Some(&desired_local_macs)) {
                    log::printf!("kernel dataplane reconcile: refresh local MAC guard map failed: {err:#}");
                }
                match lookup_kernel_collection_pieces(Some(&coll)) {
                    Ok(pieces) => {
                        self.reconcile_plugin_pipeline_locked(&plugin_catalog, &pieces, &plugin_desired, &plugin_states, core);
                    }
                    Err(err) => {
                        if self.plugin_pipeline_active {
                            log::printf!("kernel dataplane reconcile: refresh plugin pipeline failed: {err:#}");
                        }
                    }
                }
            }
            self.last_reconcile_mode = "steady".into();
            metrics.applied_entries = prepared.len() as i64;
            self.state_log
                .log(format!("kernel dataplane reconcile: entry set unchanged, keeping {} active kernel entry(s)", prepared.len()));
            for rule in rules {
                if results.get(&rule.id).map(|current| !current.error.is_empty()).unwrap_or(false) {
                    continue;
                }
                results.insert(rule.id, KernelRuleApplyResult::running(KERNEL_ENGINE_TC));
            }
            return results;
        }

        let (rules_map_limit, flows_map_limit, nat_map_limit) = tc_kernel_runtime_configured_map_limits(
            conf.rules_map_limit,
            conf.flows_map_limit,
            conf.nat_map_limit,
            prepared_kernel_rules_need_egress_nat_auto_map_floors(&prepared),
        );
        let current_counts = self.current_runtime_map_counts_locked(&GoTime::now());
        let adaptive_flows = normalize_kernel_flows_map_limit(conf.flows_map_limit) == 0;
        let adaptive_nat = normalize_kernel_nat_map_limit(conf.nat_map_limit) == 0;
        let desired_capacities = desired_kernel_map_capacities_with_occupancy(
            rules_map_limit,
            flows_map_limit,
            nat_map_limit,
            prepared.len() as i64,
            &current_counts,
            true,
            adaptive_flows,
            adaptive_nat,
        );
        let prefer_fresh_map_growth = self.should_prefer_fresh_map_growth_locked(&desired_capacities);
        if prefer_fresh_map_growth {
            log::printf!(
                "kernel dataplane reconcile: flows/nat maps are idle and below desired capacity, rebuilding tc collection to clear degraded state"
            );
        }
        if self.can_reconcile_in_place_locked(&desired_capacities) && !prefer_fresh_map_growth {
            let in_place = self.reconcile_in_place_locked(
                &prepared,
                attachment_rule_sets.clone(),
                &prep.parent_if_map,
                &desired_local,
                &desired_local_macs,
                &plugin_catalog,
                &plugin_desired,
                &plugin_states,
                plugin_only_pipeline,
                &flow_purge_plan,
                &mut results,
                Some(&mut *metrics),
            );
            match in_place {
                Ok(()) => return results,
                Err(err) => {
                    log::printf!("kernel dataplane reconcile: in-place update unavailable, falling back to collection rebuild: {err:#}")
                }
            }
        }

        let plan = RebuildPlan {
            rules,
            prepared: &prepared,
            attachment_rule_sets,
            parent_if_map: &prep.parent_if_map,
            desired_local: &desired_local,
            desired_local_macs: &desired_local_macs,
            plugin_catalog: &plugin_catalog,
            plugin_desired: &plugin_desired,
            plugin_states: &plugin_states,
            plugin_only_pipeline,
            flow_purge_plan: &flow_purge_plan,
            desired_capacities,
            actual_capacities: desired_capacities,
            tc_flow_migration_flags: 0,
            old_stats: None,
        };
        // Every way out lets go of the preserved maps the layout copies
        // read.
        let mut hot_restart_state: Option<KernelHotRestartMapState> = None;
        let results = self.reconcile_rebuild_locked(
            plan,
            (rules_map_limit, flows_map_limit, nat_map_limit),
            &current_counts,
            results,
            metrics,
            &mut hot_restart_state,
        );
        if let Some(state) = hot_restart_state.as_mut() {
            state.close_layout_copies();
        }
        results
    }

    /// The collection rebuild of Go `reconcileWithPluginCatalog`: a new
    /// collection from the embedded spec, carrying over the flow/NAT maps
    /// (live preserve) or adopting a predecessor's (hot restart).
    fn reconcile_rebuild_locked(
        &mut self,
        mut plan: RebuildPlan<'_>,
        limits: (i64, i64, i64),
        current_counts: &KernelRuntimeMapCountSnapshot,
        results: KernelRuleApplyResults,
        metrics: &mut KernelReconcileMetrics,
        hot_restart_state: &mut Option<KernelHotRestartMapState>,
    ) -> KernelRuleApplyResults {
        let conf = self.conf.clone();
        let rules = plan.rules;
        let mut spec = match load_embedded_kernel_collection_spec(conf.enable_traffic_stats) {
            Ok(spec) => spec,
            Err(err) => {
                let msg = format!("{err:#}");
                return self.fail_reconcile_locked(results, rules, &msg, format!("kernel dataplane reconcile: load embedded object failed: {msg}"));
            }
        };
        if let Err(err) = validate_kernel_collection_spec(Some(&spec)) {
            let msg = format!("{err:#}");
            return self.fail_reconcile_locked(results, rules, &msg, format!("kernel dataplane reconcile: object validation failed: {msg}"));
        }
        if kernel_prepared_rules_include_ipv6(plan.prepared) && !kernel_collection_spec_supports_ipv6(Some(&spec)) {
            let msg = KERNEL_MISSING_IPV6_MAPS;
            return self.fail_reconcile_locked(results, rules, msg, format!("kernel dataplane reconcile: object validation failed: {msg}"));
        }
        let (rules_map_limit, flows_map_limit, nat_map_limit) = limits;
        let desired_capacities = match apply_kernel_map_capacities_with_occupancy(
            &mut spec,
            rules_map_limit,
            flows_map_limit,
            nat_map_limit,
            plan.prepared.len() as i64,
            current_counts,
            true,
            normalize_kernel_flows_map_limit(conf.flows_map_limit) == 0,
            normalize_kernel_nat_map_limit(conf.nat_map_limit) == 0,
        ) {
            Ok(capacities) => capacities,
            Err(err) => {
                let msg = format!("{err:#}");
                return self.fail_reconcile_locked(results, rules, &msg, format!("kernel dataplane reconcile: map capacity setup failed: {msg}"));
            }
        };
        plan.desired_capacities = desired_capacities;
        plan.actual_capacities = desired_capacities;
        let memlock_err = ensure_memlock();
        if let Some(err) = memlock_err {
            log::printf!(
                "kernel dataplane reconcile: memlock auto-raise unavailable: {err} ({}); continuing with current limit",
                kernel_memlock_status()
            );
        }
        if self.rules_map_capacity != desired_capacities.rules
            || self.flows_map_capacity != desired_capacities.flows
            || self.nat_map_capacity != desired_capacities.nat_ports
        {
            log::printf!(
                "kernel dataplane reconcile: rules/stats={}({}) flows={}({}) nat={}({}) requested_entries={}",
                desired_capacities.rules,
                kernel_rules_map_capacity_mode(conf.rules_map_limit),
                desired_capacities.flows,
                kernel_flows_map_capacity_mode(conf.flows_map_limit),
                desired_capacities.nat_ports,
                kernel_nat_map_capacity_mode(conf.nat_map_limit),
                plan.prepared.len()
            );
        }

        // The maps a live-preserving rebuild carries over: (name in the new
        // collection, name in the current one).
        let old_coll = self.coll.clone();
        let mut live_replacements: Vec<(&'static str, &'static str)> = Vec::new();
        if let Some(old) = old_coll.as_deref() {
            let existing_migration_flags = match tc_old_flow_migration_flags_from_runtime_map_refs(&kernel_runtime_map_refs_from_collection(Some(old))) {
                Ok(flags) => flags,
                Err(flow_state_err) => {
                    let msg = format!("inspect tc old-bank flow state: {flow_state_err:#}");
                    return self.fail_reconcile_locked(results, rules, &msg, format!("kernel dataplane reconcile: {msg}"));
                }
            };
            if existing_migration_flags != 0 {
                for (name, is_flow) in [
                    (KERNEL_FLOWS_MAP_NAME, true),
                    (names::FLOWS_V6, true),
                    (KERNEL_NAT_PORTS_MAP_NAME, false),
                    (names::NAT_PORTS_V6, false),
                    (names::NAT_PEERS_V4, false),
                    (names::NAT_PEERS_V6, false),
                ] {
                    let Some(m) = coll_map(old, name) else { continue };
                    live_replacements.push((name, name));
                    let capacity = m.max_entries() as i64;
                    if is_flow && capacity < plan.actual_capacities.flows {
                        plan.actual_capacities.flows = capacity;
                    }
                    if !is_flow && capacity < plan.actual_capacities.nat_ports {
                        plan.actual_capacities.nat_ports = capacity;
                    }
                }
                if existing_migration_flags & TC_FLOW_MIGRATION_FLAG_V4_OLD != 0 {
                    for name in [KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4] {
                        if coll_map(old, name).is_some() {
                            live_replacements.push((name, name));
                        }
                    }
                }
                if existing_migration_flags & TC_FLOW_MIGRATION_FLAG_V6_OLD != 0 {
                    for name in [KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6] {
                        if coll_map(old, name).is_some() {
                            live_replacements.push((name, name));
                        }
                    }
                }
                plan.tc_flow_migration_flags = existing_migration_flags;
                if plan.actual_capacities.flows < desired_capacities.flows {
                    log::printf!(
                        "kernel dataplane reconcile: preserving active/old tc flow banks while migration is still draining; active flow map capacity={} remains below desired={}",
                        plan.actual_capacities.flows,
                        desired_capacities.flows
                    );
                }
                if plan.actual_capacities.nat_ports < desired_capacities.nat_ports {
                    log::printf!(
                        "kernel dataplane reconcile: preserving active/old tc nat banks while migration is still draining; active nat map capacity={} remains below desired={}",
                        plan.actual_capacities.nat_ports,
                        desired_capacities.nat_ports
                    );
                }
            } else {
                if coll_map(old, KERNEL_FLOWS_MAP_NAME).is_some() {
                    live_replacements.push((KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, KERNEL_FLOWS_MAP_NAME));
                    plan.tc_flow_migration_flags |= TC_FLOW_MIGRATION_FLAG_V4_OLD;
                }
                if coll_map(old, KERNEL_NAT_PORTS_MAP_NAME).is_some() {
                    live_replacements.push((KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, KERNEL_NAT_PORTS_MAP_NAME));
                }
                if coll_map(old, names::NAT_PEERS_V4).is_some() {
                    live_replacements.push((KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4, names::NAT_PEERS_V4));
                }
                if coll_map(old, names::FLOWS_V6).is_some() && coll_map(old, names::NAT_PORTS_V6).is_some() {
                    live_replacements.push((KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, names::FLOWS_V6));
                    live_replacements.push((KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, names::NAT_PORTS_V6));
                    if coll_map(old, names::NAT_PEERS_V6).is_some() {
                        live_replacements.push((KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6, names::NAT_PEERS_V6));
                    }
                    plan.tc_flow_migration_flags |= TC_FLOW_MIGRATION_FLAG_V6_OLD;
                }
            }
            if let Some(stats_map) = coll_map(old, KERNEL_STATS_MAP_NAME) {
                if kernel_map_reusable_with_capacity(Some(stats_map), desired_capacities.rules) {
                    live_replacements.push((KERNEL_STATS_MAP_NAME, KERNEL_STATS_MAP_NAME));
                } else {
                    plan.old_stats = Some(OldStatsSource::Live);
                    log::printf!(
                        "kernel dataplane reconcile: recreating {} map with capacity={} (existing={} too small)",
                        KERNEL_STATS_MAP_NAME,
                        desired_capacities.rules,
                        stats_map.max_entries()
                    );
                }
            }
        } else {
            match kernel_tc_hot_restart_object_hash(conf.enable_traffic_stats) {
                Err(hash_err) => {
                    log::printf!(
                        "kernel dataplane hot restart: tc handoff unavailable because current object fingerprint could not be calculated; falling back to fresh maps (cold restart): {hash_err:#}"
                    );
                    cleanup_stale_tc_hot_restart_state_or_clear();
                }
                Ok(object_hash) => {
                    let options = kernel_tc_hot_restart_validation_options(&object_hash, conf.enable_traffic_stats);
                    match load_tc_kernel_hot_restart_state(&desired_capacities, &options) {
                        Err(err) => {
                            if is_kernel_hot_restart_incompatible(&err) {
                                log::printf!(
                                    "kernel dataplane hot restart: preserved tc handoff is incompatible, abandoning handoff and falling back to fresh maps (cold restart): {}",
                                    kernel_hot_restart_incompatibility_reason(&err)
                                );
                            } else {
                                log::printf!("kernel dataplane hot restart: load tc state failed, cleaning stale hot restart state: {err:#}");
                            }
                            cleanup_stale_tc_hot_restart_state_or_clear();
                        }
                        Ok(None) => {}
                        Ok(Some(mut state)) => {
                            if let Err(err) = state.plan_layout_copies(&spec, hotrestart::FLEXIBLE_CAPACITY_MAPS, &hotrestart::tc_layout_rule) {
                                log::printf!(
                                    "kernel dataplane hot restart: preserved tc maps are incompatible, abandoning handoff and falling back to fresh maps (cold restart): {}",
                                    kernel_hot_restart_incompatibility_reason(&err)
                                );
                                state.close();
                                cleanup_stale_tc_hot_restart_state_or_clear();
                            } else {
                                if state.old_stats_map.is_some() {
                                    plan.old_stats = Some(OldStatsSource::HotRestart);
                                }
                                plan.actual_capacities = state.actual_capacities;
                                plan.tc_flow_migration_flags = state.tc_flow_migration_flags;
                                if plan.actual_capacities.flows < desired_capacities.flows {
                                    log::printf!(
                                        "kernel dataplane hot restart: preserving pinned active/old tc flow banks while migration is still draining; active flow map capacity={} remains below desired={}",
                                        plan.actual_capacities.flows,
                                        desired_capacities.flows
                                    );
                                }
                                if plan.actual_capacities.nat_ports < desired_capacities.nat_ports {
                                    log::printf!(
                                        "kernel dataplane hot restart: preserving pinned active/old tc nat banks while migration is still draining; active nat map capacity={} remains below desired={}",
                                        plan.actual_capacities.nat_ports,
                                        desired_capacities.nat_ports
                                    );
                                }
                                if let Some(old_stats) = &state.old_stats_map {
                                    log::printf!(
                                        "kernel dataplane hot restart: recreating {} map with capacity={} (pinned={} too small)",
                                        KERNEL_STATS_MAP_NAME,
                                        desired_capacities.rules,
                                        old_stats.max_entries()
                                    );
                                }
                                log::printf!(
                                    "kernel dataplane hot restart: adopting pinned tc maps={} from {}",
                                    state.replacement_map_names().join(","),
                                    hotrestart::engine_dir(KERNEL_ENGINE_TC).display()
                                );
                                for copy in &state.layout_copies {
                                    log::printf!(
                                        "kernel dataplane hot restart: copying a pinned tc map into {} instead: its {}-byte values grew to {}, and the appended fields start zeroed",
                                        copy.name,
                                        copy.from_value_size,
                                        copy.to_value_size
                                    );
                                }
                                *hot_restart_state = Some(state);
                            }
                        }
                    }
                }
            }
        }

        let mut load = {
            let replacements: HashMap<String, &Map> = match hot_restart_state.as_ref() {
                Some(state) => state.replacements.iter().map(|(name, m)| (name.clone(), m)).collect(),
                None => live_replacements
                    .iter()
                    .filter_map(|(target, source)| old_coll.as_deref().and_then(|old| coll_map(old, source)).map(|m| (target.to_string(), m)))
                    .collect(),
            };
            let capacity_sources: BTreeMap<String, veer_ebpf::MapDescriptor> = match hot_restart_state.as_ref() {
                Some(state) => state.capacity_sources(&replacements),
                None => replacements.iter().map(|(name, m)| (name.clone(), m.descriptor())).collect(),
            };
            if !capacity_sources.is_empty() {
                hotrestart::spec_with_replacement_capacities(&spec, &capacity_sources)
                    .map_err(|err| err.context("prepare tc collection replacement maps"))
                    .and_then(|load_spec| Collection::new_with_options(&load_spec, &CollectionOptions::kernel(replacements)))
            } else {
                Collection::new_with_options(&spec, &CollectionOptions::kernel(HashMap::new()))
            }
        };
        if let (Ok(coll), Some(state)) = (&load, hot_restart_state.as_mut()) {
            if !state.layout_copies.is_empty() {
                // The predecessor's programs still run on the pinned maps;
                // catch_up_layouts applies what they change until the
                // successor attaches.
                match state.copy_layouts(&coll.maps) {
                    Err(copy_err) => {
                        load = Err(veer_ebpf::Error::msg(format!("copy pinned tc maps into the new layout: {copy_err:#}")));
                    }
                    Ok(copied) => log::printf!("kernel dataplane hot restart: copied pinned tc maps: {}", copied.join(", ")),
                }
            }
        }
        if let (Err(err), true) = (&load, hot_restart_state.is_some()) {
            log::printf!(
                "kernel dataplane hot restart: tc handoff failed during collection load, abandoning handoff and falling back to fresh maps (cold restart): {err}"
            );
            if let Some(mut state) = hot_restart_state.take() {
                state.close();
            }
            plan.old_stats = None;
            plan.actual_capacities = desired_capacities;
            plan.tc_flow_migration_flags = 0;
            cleanup_stale_tc_hot_restart_state_or_clear();
            load = Collection::new_with_options(&spec, &CollectionOptions::kernel(HashMap::new()));
        }
        let coll = match load {
            Ok(coll) => Arc::new(coll),
            Err(err) => {
                for line in kernel_verifier_log_lines(&err) {
                    log_line(&line);
                }
                let msg = kernel_collection_load_error(&err, memlock_err, &kernel_memlock_status(), &kernel_release());
                let mut results = results;
                if self.apply_retained_rules_on_failure_locked(&mut results, rules, &msg) {
                    return results;
                }
                self.disable_locked(&kernel_runtime_unavailable_reason(&err));
                self.cleanup_locked();
                log::printf!("kernel dataplane reconcile: collection load failed: {msg}");
                for rule in rules {
                    results.insert(rule.id, KernelRuleApplyResult::error(msg.clone()));
                }
                return results;
            }
        };

        let pieces = match lookup_kernel_collection_pieces(Some(&coll)) {
            Ok(pieces) => pieces,
            Err(err) => {
                let msg = format!("{err:#}");
                drop(coll);
                return self.fail_reconcile_locked(results, rules, &msg, format!("kernel dataplane reconcile: object lookup failed: {msg}"));
            }
        };
        let restore = match self.preserve_plugin_pipeline_for_rebuild_locked() {
            Ok(restore) => restore,
            Err(err) => {
                let msg = format!("{err:#}");
                let mut results = results;
                if self.apply_retained_rules_on_failure_locked(&mut results, rules, &msg) {
                    return results;
                }
                for rule in rules {
                    results.insert(rule.id, KernelRuleApplyResult::error(msg.clone()));
                }
                return results;
            }
        };
        let results = self.rebuild_install_locked(&plan, &coll, &pieces, old_coll.as_deref(), results, metrics, hot_restart_state);
        let committed = self.coll.as_ref().map(|current| Arc::ptr_eq(current, &coll)).unwrap_or(false);
        restore.finish(self, committed);
        results
    }

    /// The rebuild steps after the new collection loaded: chains, map
    /// contents, attachments, flow purge and the switch to the new
    /// collection.
    #[allow(clippy::too_many_arguments)]
    fn rebuild_install_locked(
        &mut self,
        plan: &RebuildPlan<'_>,
        coll: &Arc<Collection>,
        pieces: &KernelCollectionPieces<'_>,
        old_coll: Option<&Collection>,
        mut results: KernelRuleApplyResults,
        metrics: &mut KernelReconcileMetrics,
        hot_restart_state: &mut Option<KernelHotRestartMapState>,
    ) -> KernelRuleApplyResults {
        let rules = plan.rules;
        let prepared = plan.prepared;
        let core = KernelPluginPipelineCoreConfig { forward: !prepared.is_empty(), reply: !prepared.is_empty() };
        self.reconcile_plugin_pipeline_locked(plan.plugin_catalog, pieces, plan.plugin_desired, plan.plugin_states, core);
        if plan.plugin_only_pipeline && !self.plugin_pipeline_active {
            self.state_log.log(
                "kernel dataplane reconcile: explicit plugin pipeline attachment skipped because no plugin programs are active".into(),
            );
            return results;
        }
        let mut attachment_programs = match configure_kernel_attachment_programs(coll, pieces, prepared, self.plugin_pipeline_active) {
            Ok(programs) => programs,
            Err(err) => {
                let msg = format!("{err:#}");
                return self.fail_reconcile_locked(results, rules, &msg, format!("kernel dataplane reconcile: {msg}"));
            }
        };
        self.complete_attachment_programs(&mut attachment_programs, coll);
        if let Err(err) = configure_tc_flow_migration_state(pieces, plan.tc_flow_migration_flags) {
            let msg = format!("configure tc flow migration state: {err:#}");
            return self.fail_reconcile_locked(results, rules, &msg, format!("kernel dataplane flow migration state setup failed: {err:#}"));
        }
        if let Some(source) = plan.old_stats {
            let mut hot_restart_stats = None;
            let old_stats_map = match source {
                OldStatsSource::Live => old_coll.and_then(|old| coll_map(old, KERNEL_STATS_MAP_NAME)),
                OldStatsSource::HotRestart => {
                    hot_restart_stats = hot_restart_state.as_mut().and_then(|state| state.old_stats_map.take());
                    hot_restart_stats.as_ref()
                }
            };
            if let Some(old_stats_map) = old_stats_map {
                if let Err(err) = copy_kernel_stats_map(coll_map(coll, KERNEL_STATS_MAP_NAME), old_stats_map) {
                    log::printf!("kernel dataplane reconcile: copy {KERNEL_STATS_MAP_NAME} contents failed: {err:#}");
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
                Err(err) => log::printf!("kernel dataplane hot restart: reconcile tc stats against flows failed: {err:#}"),
                Ok(correction) => hot_restart_stats_correction = correction,
            }
        }
        if let Err(err) = sync_kernel_occupancy_map_from_collection_exact(coll, true) {
            log::printf!("kernel dataplane reconcile: sync tc occupancy counters failed before attach: {err:#}");
        }
        if let Err(err) = configure_kernel_tc_flow_cache(coll_map(coll, KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME), self.conf.enable_flow_cache) {
            log::printf!("kernel dataplane reconcile: configure tc flow cache failed, leaving it off: {err:#}");
        }
        if let Err(err) = sync_kernel_nat_config_map(
            coll_map(coll, KERNEL_NAT_CONFIG_MAP_NAME),
            self.conf.nat_port_min,
            self.conf.nat_port_max,
            self.conf.nat_config_flags(),
        ) {
            let msg = format!("sync kernel nat config map: {err:#}");
            return self.fail_reconcile_locked(results, rules, &msg, format!("kernel dataplane nat config map sync failed: {err:#}"));
        }
        if let Err(err) = sync_prepared_kernel_rule_maps(pieces, prepared) {
            let msg = format!("sync kernel rule maps: {err:#}");
            return self.fail_reconcile_locked(results, rules, &msg, format!("kernel dataplane rule map sync failed: {err:#}"));
        }
        if let Err(err) = sync_kernel_if_parent_map(coll_map(coll, KERNEL_IF_PARENT_MAP_NAME), Some(plan.parent_if_map)) {
            let msg = format!("sync kernel reply parent map: {err:#}");
            return self.fail_reconcile_locked(results, rules, &msg, format!("kernel dataplane reply parent map sync failed: {err:#}"));
        }
        self.sync_kernel_hairpin_locked(coll, prepared);
        // The hints map starts out unknown, which makes every lookup, so a
        // failure here leaves the programs correct.
        if let Err(err) = narrow_kernel_tc_ifindex_hints(coll, prepared) {
            log::printf!("kernel dataplane reconcile: sync tc ifindex hints failed: {err:#}");
        }
        if let Err(err) = sync_kernel_egress_nat_local_maps(
            coll_map(coll, KERNEL_LOCAL_IPV4_MAP_NAME),
            coll_map(coll, KERNEL_LOCAL_NETS_MAP_NAME),
            plan.desired_local,
        ) {
            let msg = format!("sync kernel local IPv4 bypass map: {err:#}");
            return self.fail_reconcile_locked(results, rules, &msg, format!("kernel dataplane local IPv4 bypass map sync failed: {err:#}"));
        }
        if let Err(err) = sync_kernel_local_mac_map(coll_map(coll, KERNEL_LOCAL_MAC_MAP_NAME), Some(plan.desired_local_macs)) {
            let msg = format!("sync kernel local MAC guard map: {err:#}");
            return self.fail_reconcile_locked(results, rules, &msg, format!("kernel dataplane local MAC guard map sync failed: {err:#}"));
        }
        let mut hot_restart_flow_aliases: Option<TcHotRestartTransparentFlowAliases> = None;
        if let Some(state) = hot_restart_state.as_mut() {
            match stage_tc_hot_restart_transparent_flow_aliases(coll, prepared, &state.predecessor_attachments) {
                Err(err) => {
                    state.close();
                    let msg = format!("stage legacy transparent flow keys for tc hot restart: {err:#}");
                    log::printf!("kernel dataplane hot restart: {msg}");
                    for rule in rules {
                        results.insert(rule.id, KernelRuleApplyResult::error(msg.clone()));
                    }
                    return results;
                }
                Ok(aliases) => {
                    if !aliases.items.is_empty() {
                        log::printf!(
                            "kernel dataplane hot restart: staged {} legacy transparent flow alias(es) for bridge-path handoff",
                            aliases.items.len()
                        );
                    }
                    hot_restart_flow_aliases = Some(aliases);
                }
            }
        }
        let mut old_attachments = self.attachments.clone();
        if let Some(state) = hot_restart_state.as_ref() {
            old_attachments.extend(state.predecessor_attachments.iter().cloned());
        }
        let mut forward_ready: BTreeMap<i64, bool> = BTreeMap::new();
        let mut reply_ready: BTreeMap<i64, bool> = BTreeMap::new();
        let mut attachment_rule_sets = plan.attachment_rule_sets.clone();
        let attachment_plans = desired_kernel_attachment_plans_for_rule_sets(&attachment_rule_sets, &attachment_programs);
        let mut new_attachments: Vec<KernelAttachment> = Vec::with_capacity(attachment_plans.len());
        let mut attach_failure = String::new();
        let attach_started_at = GoTime::now();

        for plan_item in &attachment_plans {
            if attachment_rule_sets.vanished.contains(&plan_item.ifindex) {
                continue;
            }
            let rule_ids = attachment_rule_sets.rules(plan_item.reply, plan_item.attach).get(&plan_item.ifindex).cloned().unwrap_or_default();
            if let Err(err) = self.attach_program_locked(&mut new_attachments, plan_item, &old_attachments) {
                if kernel_link_index_gone(plan_item.ifindex) {
                    // The interface went away after the targets were checked.
                    attachment_rule_sets = attachment_rule_sets.without_links(&BTreeSet::from([plan_item.ifindex]));
                    self.log_vanished_attach_links_locked(&attachment_rule_sets);
                    continue;
                }
                log::printf!(
                    "kernel dataplane attach failed: program={} ifindex={} rules={} err={err:#}",
                    plan_item.name,
                    plan_item.ifindex,
                    go_ints(&rule_ids)
                );
                let mut label = if plan_item.reply { "reply".to_string() } else { "forward".to_string() };
                if plan_item.attach == KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS {
                    label.push_str(" egress");
                }
                let msg = format!("attach {label} program on ifindex {}: {err:#}", plan_item.ifindex);
                for id in &rule_ids {
                    results.insert(*id, KernelRuleApplyResult::error(msg.clone()));
                }
                if attach_failure.is_empty() {
                    attach_failure = msg;
                }
                break;
            }
            if plan_item.attach != KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS {
                continue;
            }
            if plan_item.reply {
                reply_ready.insert(plan_item.ifindex, true);
            } else {
                forward_ready.insert(plan_item.ifindex, true);
            }
        }
        metrics.attach_duration = GoTime::since(&attach_started_at);
        metrics.attaches = new_attachments.len() as i64;

        if !attach_failure.is_empty() {
            if let Some(aliases) = hot_restart_flow_aliases.as_mut() {
                if let Err(err) = aliases.rollback() {
                    log::printf!("kernel dataplane hot restart: rollback transparent flow aliases after attach failure: {err:#}");
                }
            }
            self.discard_attachments_locked(&new_attachments);
            self.cleanup_plugin_pipeline_locked();
            if self.apply_retained_rules_on_failure_locked(&mut results, rules, &attach_failure) {
                return results;
            }
            for rule in rules {
                if results.get(&rule.id).map(|current| !current.error.is_empty()).unwrap_or(false) {
                    continue;
                }
                results.insert(rule.id, KernelRuleApplyResult::error(attach_failure.clone()));
            }
            return results;
        }

        attachment_rule_sets.mark_vanished_ready(&mut forward_ready, &mut reply_ready);
        let running_any = mark_running_prepared_rules(prepared, &forward_ready, &reply_ready, &mut results);

        if !running_any && !plan.plugin_only_pipeline {
            if let Some(aliases) = hot_restart_flow_aliases.as_mut() {
                if let Err(err) = aliases.rollback() {
                    log::printf!("kernel dataplane hot restart: rollback transparent flow aliases after incomplete handoff: {err:#}");
                }
            }
            self.state_log.log("kernel dataplane reconcile: no rules reached running state".into());
            // cleanup_locked only knows the previous positions; a tcx link
            // created in this pass would otherwise stay attached.
            delete_stale_attachments(&new_attachments, &self.attachments);
            self.cleanup_locked();
            return results;
        }
        if let Some(state) = hot_restart_state.as_mut() {
            if !state.layout_copies.is_empty() {
                let (caught_up, catch_up_err) = state.catch_up_layouts(&coll.maps);
                if let Some(err) = catch_up_err {
                    log::printf!("kernel dataplane hot restart: bring copied tc maps up to date after attach: {err:#}");
                }
                if !caught_up.is_empty() {
                    log::printf!("kernel dataplane hot restart: brought copied tc maps up to date after attach: {}", caught_up.join(", "));
                }
            }
        }
        if let Some(aliases) = hot_restart_flow_aliases.as_mut() {
            let (finalized, finalize_err) = aliases.finalize();
            if let Some(err) = finalize_err {
                log::printf!("kernel dataplane hot restart: finalize legacy transparent flow keys after handoff: {err:#}");
            }
            if finalized > 0 {
                log::printf!("kernel dataplane hot restart: canonicalized {finalized} legacy transparent flow key(s) after bridge-path handoff");
            }
            if let Err(sync_err) = sync_kernel_occupancy_map_from_collection_exact(coll, true) {
                log::printf!("kernel dataplane hot restart: resync tc occupancy after transparent flow key handoff failed: {sync_err:#}");
            }
        }

        self.flow_purge_retry.add(&plan.flow_purge_plan.targets);
        let flow_purge_attempt = self.flow_purge_retry.snapshot();
        let mut purge_corrections = BTreeMap::new();
        let mut purged_flows = 0;
        if !flow_purge_attempt.is_empty() {
            let flow_purge_started_at = GoTime::now();
            let refs = kernel_runtime_map_refs_from_collection(Some(coll));
            let (corrections, deleted, purge) =
                self.flow_purge_retry.run(None, &mut |targets| purge_kernel_flows_for_targets(&refs, targets, false));
            purge_corrections = corrections;
            purged_flows = deleted;
            metrics.flow_purge_duration = GoTime::since(&flow_purge_started_at);
            if let Err(err) = &purge {
                log::printf!(
                    "kernel dataplane reconcile: purge stale tc flow state after rebuild incomplete; retry queued for {} target(s): {err:#}",
                    flow_purge_attempt.len()
                );
            }
            if purged_flows > 0 || purge.is_err() {
                if let Err(sync_err) = sync_kernel_occupancy_map_from_collection_exact(coll, true) {
                    log::printf!("kernel dataplane reconcile: resync tc occupancy counters after rebuild purge failed: {sync_err:#}");
                }
            }
        }
        metrics.applied_entries = prepared.len() as i64;
        metrics.upserts = prepared.len() as i64;
        metrics.flow_purge_deleted = purged_flows;

        if plan.plugin_only_pipeline {
            self.state_log.log(format!(
                "kernel dataplane reconcile: applied explicit plugin pipeline on {} attachment target(s)",
                attachment_plans.len()
            ));
        } else {
            self.state_log.log(format!("kernel dataplane reconcile: applied {}/{} kernel entry(s)", prepared.len(), rules.len()));
        }
        metrics.detaches = kernel_attachment_delete_count(&old_attachments, &new_attachments) as i64;
        delete_stale_attachments(&old_attachments, &new_attachments);
        self.coll = Some(coll.clone());
        self.attachments = new_attachments;
        self.prepared_rules = clone_prepared_kernel_rules(prepared);
        self.deferred_flows.replace(plan.flow_purge_plan.deferred.clone());
        self.attachment_rule_sets = attachment_rule_sets;
        self.attachment_mode = attachment_programs.mode;
        self.rules_map_capacity = plan.actual_capacities.rules;
        self.flows_map_capacity = plan.actual_capacities.flows;
        self.nat_map_capacity = plan.actual_capacities.nat_ports;
        let needs_growth = kernel_runtime_needs_map_growth(&plan.actual_capacities, &plan.desired_capacities, true);
        self.degraded_source = if hot_restart_state.is_some() && needs_growth {
            KERNEL_RUNTIME_DEGRADED_SOURCE_HOT_RESTART.to_string()
        } else if needs_growth {
            KERNEL_RUNTIME_DEGRADED_SOURCE_LIVE_PRESERVE.to_string()
        } else {
            KERNEL_RUNTIME_DEGRADED_SOURCE_NONE.to_string()
        };
        self.flow_prune_state.reset();
        self.old_flow_prune_state.reset();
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
                "kernel dataplane reconcile: purged {purged_flows} stale tc flow entry(s) for {} flow purge target(s)",
                flow_purge_attempt.len()
            );
        }
        if let Err(err) = write_kernel_runtime_metadata(KERNEL_ENGINE_TC, &self.runtime_metadata()) {
            log::printf!("kernel dataplane runtime metadata: write tc runtime metadata failed: {err:#}");
        }
        if hot_restart_state.is_some() {
            hotrestart::clear_state(KERNEL_ENGINE_TC);
        }
        results
    }
}

/// Go's `cleanupStaleTCKernelHotRestartState()` with its fallback: when the
/// cleanup fails, only the pinned state is dropped.
fn cleanup_stale_tc_hot_restart_state_or_clear() {
    if let Err(cleanup_err) = cleanup_stale_tc_kernel_hot_restart_state() {
        log::printf!("kernel dataplane hot restart: cleanup stale tc state failed, discarding pinned state only: {cleanup_err:#}");
        hotrestart::clear_state(KERNEL_ENGINE_TC);
    }
}

/// The running check both reconcile paths end with: a rule runs when its
/// inbound interface has a forward hook and its outbound interface a reply
/// hook. Reports whether any did.
fn mark_running_prepared_rules(
    prepared: &[PreparedKernelRule],
    forward_ready: &BTreeMap<i64, bool>,
    reply_ready: &BTreeMap<i64, bool>,
    results: &mut KernelRuleApplyResults,
) -> bool {
    let mut running_any = false;
    for item in prepared {
        if results.get(&item.rule.id).map(|current| !current.error.is_empty()).unwrap_or(false) {
            continue;
        }
        if !forward_ready.get(&item.in_if_index).copied().unwrap_or(false) {
            results.insert(item.rule.id, KernelRuleApplyResult::error("kernel forward hook is not attached"));
            continue;
        }
        if !reply_ready.get(&item.out_if_index).copied().unwrap_or(false) {
            results.insert(item.rule.id, KernelRuleApplyResult::error("kernel reply hook is not attached"));
            continue;
        }
        results.insert(item.rule.id, KernelRuleApplyResult::running(KERNEL_ENGINE_TC));
        running_any = true;
    }
    running_any
}

/// Runs `f` when dropped (Go `defer`).
struct Defer<F: FnMut()>(F);

impl<F: FnMut()> Drop for Defer<F> {
    fn drop(&mut self) {
        (self.0)()
    }
}

impl TcRuntimeState {
    /// Go `reconcileInPlaceLocked`: applies the rule diff to the current
    /// collection, attaching only the positions that are missing or
    /// unhealthy.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_in_place_locked(
        &mut self,
        prepared: &[PreparedKernelRule],
        mut attachment_rule_sets: KernelAttachmentRuleSets,
        parent_if_map: &BTreeMap<u32, u32>,
        local: &KernelEgressNATLocalInventory,
        local_macs: &BTreeMap<u32, KernelLocalMACValue>,
        plugin_catalog: &PluginCatalog,
        plugin_desired: &[KernelPluginPipelineDesiredPlugin],
        plugin_states: &BTreeMap<String, PluginRuntimeState>,
        plugin_only_pipeline: bool,
        flow_purge_plan: &KernelFlowPurgePlan,
        results: &mut KernelRuleApplyResults,
        metrics: Option<&mut KernelReconcileMetrics>,
    ) -> Result<()> {
        let coll = self.coll.clone().ok_or_else(|| anyhow!("kernel object is missing"))?;
        let pieces = lookup_kernel_collection_pieces(Some(&coll))?;
        // Rules, parents, local addresses and flows may change below; no
        // entry the flow cache recorded from the old state may outlive the
        // change.
        invalidate_kernel_tc_flow_cache(pieces.flow_cache_state);
        let flow_cache_state = pieces.flow_cache_state;
        let _settle = Defer(move || settle_kernel_tc_flow_cache(flow_cache_state));
        let core = KernelPluginPipelineCoreConfig { forward: !prepared.is_empty(), reply: !prepared.is_empty() };
        self.reconcile_plugin_pipeline_locked(plugin_catalog, &pieces, plugin_desired, plugin_states, core);
        if plugin_only_pipeline && !self.plugin_pipeline_active {
            return Err(anyhow!("explicit plugin pipeline attachment skipped because no plugin programs are active"));
        }
        let mut attachment_reset =
            prepared_kernel_rules_need_attachment_reset_for_mode(&self.prepared_rules, prepared, self.plugin_pipeline_active);
        let mut attachment_programs = configure_kernel_attachment_programs(&coll, &pieces, prepared, self.plugin_pipeline_active)?;
        self.complete_attachment_programs(&mut attachment_programs, &coll);

        let diff = diff_prepared_kernel_rules(&self.prepared_rules, prepared)?;
        let plans = desired_kernel_attachment_plans_for_rule_sets(&attachment_rule_sets, &attachment_programs);
        if plugin_only_pipeline {
            attachment_reset = true;
        }
        let mut current_attachments: BTreeMap<KernelAttachmentKey, KernelAttachment> = BTreeMap::new();
        for att in &self.attachments {
            if let Some(key) = att.key() {
                current_attachments.insert(key, att.clone());
            }
        }
        let mut planned_keys = Vec::with_capacity(plans.len());
        let mut expected_attachments: BTreeMap<KernelAttachmentKey, KernelAttachmentExpectation> = BTreeMap::new();
        for plan in &plans {
            planned_keys.push(plan.key);
            expected_attachments.insert(plan.key, kernel_attachment_expectation_for_plan(plan));
        }
        let observed_attachments = kernel_attachment_observations(&planned_keys, &self.attachments);

        let mut new_attachments: Vec<KernelAttachment> = Vec::with_capacity(plans.len());
        let mut created_attachments: Vec<KernelAttachment> = Vec::with_capacity(plans.len());
        let mut forward_ready: BTreeMap<i64, bool> = BTreeMap::new();
        let mut reply_ready: BTreeMap<i64, bool> = BTreeMap::new();
        let attach_started_at = GoTime::now();

        for plan in &plans {
            if attachment_rule_sets.vanished.contains(&plan.ifindex) {
                continue;
            }
            let healthy = match (current_attachments.get(&plan.key), observed_attachments.get(&plan.key), expected_attachments.get(&plan.key)) {
                (Some(current), observed, Some(expected)) => {
                    let observed = observed.cloned().unwrap_or_default();
                    kernel_attachment_observation_matches_expectation(&observed, expected).then(|| current.clone())
                }
                _ => None,
            };
            if let Some(current) = healthy {
                new_attachments.push(current);
            } else {
                if let Err(err) = self.attach_program_locked(&mut created_attachments, plan, &self.attachments) {
                    if kernel_link_index_gone(plan.ifindex) {
                        // The interface went away after the targets were
                        // checked.
                        attachment_rule_sets = attachment_rule_sets.without_links(&BTreeSet::from([plan.ifindex]));
                        self.log_vanished_attach_links_locked(&attachment_rule_sets);
                        continue;
                    }
                    self.discard_attachments_locked(&created_attachments);
                    return Err(err.context(format!("attach {} on ifindex {}", plan.name, plan.ifindex)));
                }
                new_attachments.push(created_attachments.last().cloned().expect("attach_program_locked appends"));
            }
            if plan.attach != KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS {
                continue;
            }
            if plan.reply {
                reply_ready.insert(plan.ifindex, true);
            } else {
                forward_ready.insert(plan.ifindex, true);
            }
        }
        let attach_duration = GoTime::since(&attach_started_at);

        let fail = |state: &TcRuntimeState, created: &[KernelAttachment], err: anyhow::Error| -> Result<()> {
            state.discard_attachments_locked(created);
            Err(err)
        };
        if !local.empty() {
            if let Err(err) = sync_kernel_egress_nat_local_maps(
                coll_map(&coll, KERNEL_LOCAL_IPV4_MAP_NAME),
                coll_map(&coll, KERNEL_LOCAL_NETS_MAP_NAME),
                local,
            ) {
                return fail(self, &created_attachments, err.context("sync kernel local IPv4 bypass map"));
            }
        }
        if !local_macs.is_empty() {
            if let Err(err) = sync_kernel_local_mac_map(coll_map(&coll, KERNEL_LOCAL_MAC_MAP_NAME), Some(local_macs)) {
                return fail(self, &created_attachments, err.context("sync kernel local MAC guard map"));
            }
        }
        if let Err(err) = sync_kernel_nat_config_map(
            coll_map(&coll, KERNEL_NAT_CONFIG_MAP_NAME),
            self.conf.nat_port_min,
            self.conf.nat_port_max,
            self.conf.nat_config_flags(),
        ) {
            return fail(self, &created_attachments, err.context("sync kernel nat config map"));
        }
        if let Err(err) = widen_kernel_tc_ifindex_hints(&coll, &self.prepared_rules, prepared, parent_if_map) {
            return fail(self, &created_attachments, err.context("widen tc ifindex hints"));
        }
        if let Err(err) = apply_kernel_dual_stack_rule_map_diff(&pieces, &diff) {
            return fail(self, &created_attachments, err);
        }
        if let Err(err) = sync_kernel_if_parent_map(coll_map(&coll, KERNEL_IF_PARENT_MAP_NAME), Some(parent_if_map)) {
            return fail(self, &created_attachments, err.context("sync kernel reply parent map"));
        }
        self.sync_kernel_hairpin_locked(&coll, prepared);
        if let Err(err) = narrow_kernel_tc_ifindex_hints(&coll, prepared) {
            log::printf!("kernel dataplane reconcile: narrow tc ifindex hints failed: {err:#}");
        }
        if local.empty() {
            if let Err(err) = sync_kernel_egress_nat_local_maps(
                coll_map(&coll, KERNEL_LOCAL_IPV4_MAP_NAME),
                coll_map(&coll, KERNEL_LOCAL_NETS_MAP_NAME),
                &KernelEgressNATLocalInventory::default(),
            ) {
                return fail(self, &created_attachments, err.context("sync kernel local IPv4 bypass map"));
            }
        }
        if local_macs.is_empty() {
            if let Err(err) = sync_kernel_local_mac_map(coll_map(&coll, KERNEL_LOCAL_MAC_MAP_NAME), None) {
                return fail(self, &created_attachments, err.context("sync kernel local MAC guard map"));
            }
        }

        let old_attachments = self.attachments.clone();
        let final_attachments = if attachment_reset {
            new_attachments.clone()
        } else {
            without_unplanned_flow_cache(&merge_kernel_attachments(&old_attachments, &new_attachments), &new_attachments)
        };
        let detached_attachments = kernel_attachment_delete_count(&old_attachments, &final_attachments);
        let preserved_attachments = final_attachments.len() as i64 - new_attachments.len() as i64;

        attachment_rule_sets.mark_vanished_ready(&mut forward_ready, &mut reply_ready);
        let running_any = mark_running_prepared_rules(prepared, &forward_ready, &reply_ready, results);
        if !running_any && !plugin_only_pipeline {
            return fail(self, &created_attachments, anyhow!("no rules reached running state after in-place update"));
        }

        let actual_capacities = self.current_map_capacities_locked();
        self.attachments = final_attachments.clone();
        self.prepared_rules = clone_prepared_kernel_rules(prepared);
        self.deferred_flows.replace(flow_purge_plan.deferred.clone());
        self.attachment_rule_sets = attachment_rule_sets.clone();
        self.attachment_mode = attachment_programs.mode;
        self.rules_map_capacity = actual_capacities.rules;
        self.flows_map_capacity = actual_capacities.flows;
        self.nat_map_capacity = actual_capacities.nat_ports;
        let (_, flows_map_limit, nat_map_limit) = tc_kernel_runtime_configured_map_limits(
            self.conf.rules_map_limit,
            self.conf.flows_map_limit,
            self.conf.nat_map_limit,
            prepared_kernel_rules_need_egress_nat_auto_map_floors(prepared),
        );
        let current_counts = self.current_runtime_map_counts_locked(&GoTime::now());
        let desired_capacities = desired_kernel_map_capacities_with_occupancy(
            self.conf.rules_map_limit,
            flows_map_limit,
            nat_map_limit,
            prepared.len() as i64,
            &current_counts,
            true,
            normalize_kernel_flows_map_limit(self.conf.flows_map_limit) == 0,
            normalize_kernel_nat_map_limit(self.conf.nat_map_limit) == 0,
        );
        self.degraded_source = if kernel_runtime_needs_map_growth(&actual_capacities, &desired_capacities, true) {
            KERNEL_RUNTIME_DEGRADED_SOURCE_LIVE_PRESERVE.to_string()
        } else {
            KERNEL_RUNTIME_DEGRADED_SOURCE_NONE.to_string()
        };
        self.flow_prune_state.reset();
        self.nat_prune_state = KernelNATPruneState::default();
        self.last_reconcile_mode = "in_place".into();
        self.maintenance_state.request_full();
        self.invalidate_runtime_map_count_cache_locked();
        self.invalidate_pressure_state_locked();
        self.flow_purge_retry.add(&flow_purge_plan.targets);
        let flow_purge_attempt = self.flow_purge_retry.snapshot();
        let mut flow_purge_deleted = 0;
        let mut flow_purge_duration = GoDuration::default();
        if !flow_purge_attempt.is_empty() {
            let flow_purge_started_at = GoTime::now();
            let refs = kernel_runtime_map_refs_from_collection(Some(&coll));
            let (corrections, deleted, purge) =
                self.flow_purge_retry.run(None, &mut |targets| purge_kernel_flows_for_targets(&refs, targets, false));
            flow_purge_duration = GoTime::since(&flow_purge_started_at);
            if deleted > 0 {
                flow_purge_deleted = deleted;
                merge_kernel_stats_corrections(&mut self.stats_correction, &corrections);
                log::printf!(
                    "kernel dataplane reconcile: purged {deleted} stale tc flow entry(s) for {} flow purge target(s)",
                    flow_purge_attempt.len()
                );
            }
            if let Err(err) = &purge {
                log::printf!(
                    "kernel dataplane reconcile: purge stale tc flow state after in-place update incomplete; retry queued for {} target(s): {err:#}",
                    flow_purge_attempt.len()
                );
            }
            if deleted > 0 || purge.is_err() {
                if let Err(sync_err) = sync_kernel_occupancy_map_from_collection_exact(&coll, true) {
                    log::printf!("kernel dataplane reconcile: resync tc occupancy counters after in-place purge failed: {sync_err:#}");
                }
            }
        }
        if let Some(metrics) = metrics {
            metrics.applied_entries = prepared.len() as i64;
            metrics.upserts = kernel_dual_stack_rule_map_diff_upsert_count(&diff) as i64;
            metrics.deletes = kernel_dual_stack_rule_map_diff_delete_count(&diff) as i64;
            metrics.attaches = created_attachments.len() as i64;
            metrics.detaches = detached_attachments as i64;
            metrics.preserved = preserved_attachments;
            metrics.flow_purge_deleted = flow_purge_deleted;
            metrics.attach_duration = attach_duration;
            metrics.flow_purge_duration = flow_purge_duration;
        }
        if let Err(err) = write_kernel_runtime_metadata(KERNEL_ENGINE_TC, &self.runtime_metadata()) {
            log::printf!("kernel dataplane runtime metadata: write tc runtime metadata failed after in-place update: {err:#}");
        }
        if detached_attachments > 0 {
            delete_stale_attachments(&old_attachments, &final_attachments);
            if attachment_reset {
                log::printf!("kernel dataplane reconcile: detached {detached_attachments} stale tc attachment(s) after egress attachment reset");
            } else {
                log::printf!("kernel dataplane reconcile: detached {detached_attachments} tc flow cache attachment(s) no longer planned");
            }
        }
        self.state_log.log(format!(
            "kernel dataplane reconcile: updated {} active kernel entry(s) in-place (upsert={} delete={} attach={} detach={} preserve={})",
            prepared.len(),
            kernel_dual_stack_rule_map_diff_upsert_count(&diff),
            kernel_dual_stack_rule_map_diff_delete_count(&diff),
            created_attachments.len(),
            detached_attachments,
            preserved_attachments
        ));
        Ok(())
    }

    /// Go `disableLocked`.
    pub fn disable_locked(&mut self, reason: &str) {
        if go_trim_space(reason).is_empty() {
            return;
        }
        self.available = false;
        self.available_reason = reason.to_string();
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
        let object_hash = match kernel_tc_hot_restart_object_hash(self.conf.enable_traffic_stats) {
            Ok(hash) => hash,
            Err(err) => {
                log::printf!("kernel dataplane hot restart: fingerprint tc object failed, falling back to full cleanup: {err:#}");
                self.cleanup_locked();
                return true;
            }
        };
        let existing_migration_flags = match tc_old_flow_migration_flags_from_runtime_map_refs(&kernel_runtime_map_refs_from_collection(Some(&coll))) {
            Ok(flags) => flags,
            Err(err) => {
                log::printf!("kernel dataplane hot restart: inspect tc old-bank flow state failed, falling back to full cleanup: {err:#}");
                self.cleanup_locked();
                return true;
            }
        };
        let skip_stats = hotrestart::skip_stats_requested();
        if skip_stats {
            log::printf!("kernel dataplane hot restart: preserving tc flow/nat maps without {KERNEL_STATS_MAP_NAME} as requested");
        }
        // Pins go through second handles: a pin needs no more than the fd.
        let preserved = hotrestart::tc_preserved_map_names(|name| coll.maps.contains_key(name), existing_migration_flags, skip_stats);
        let pinned_maps = preserved
            .iter()
            .map(|name| coll.maps[*name].try_clone().map(|m| (*name, m)).map_err(anyhow::Error::from))
            .collect::<Result<Vec<_>>>()
            .and_then(|mut maps| {
                let mut refs: Vec<(&str, &mut Map)> = maps.iter_mut().map(|(name, m)| (*name, m)).collect();
                hotrestart::pin_maps(KERNEL_ENGINE_TC, &mut refs).map_err(anyhow::Error::from)
            });
        if let Err(err) = pinned_maps {
            log::printf!("kernel dataplane hot restart: preserve tc maps failed, falling back to full cleanup: {err:#}");
            self.cleanup_locked();
            return true;
        }
        // Full NAT, egress NAT and its new flows, every plugin stage, the
        // ICMP error translators and the later-fragment programs are tail
        // calls. Without the pins the kernel empties tc_prog_chain_v4,
        // tc_egress_nat_new_chain_v4, tc_plugin_hooks_v4,
        // tc_icmp_error_chain_v4 and tc_fragment_chain_v4 when this process
        // exits, and the filters left for the successor pass those packets
        // unprocessed.
        let mut tail_calls = Ok(());
        for name in [
            KERNEL_TC_PROGRAM_CHAIN_MAP_NAME,
            KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME,
            KERNEL_TC_PLUGIN_HOOKS_MAP_NAME,
            KERNEL_TC_ICMP_ERROR_CHAIN_MAP_NAME,
            KERNEL_TC_FRAGMENT_CHAIN_MAP_NAME,
        ] {
            let Some(m) = coll.maps.get(name) else { continue };
            tail_calls = m.try_clone().and_then(|mut m| hotrestart::pin_tail_calls(KERNEL_ENGINE_TC, name, &mut m));
            if tail_calls.is_err() {
                break;
            }
        }
        if let Err(err) = tail_calls {
            hotrestart::clear_state(KERNEL_ENGINE_TC);
            log::printf!("kernel dataplane hot restart: preserve tc tail-call chain failed, falling back to full cleanup: {err}");
            self.cleanup_locked();
            return true;
        }
        if matches!(self.attachment_mode, KernelTCAttachmentProgramMode::DispatchV4 | KernelTCAttachmentProgramMode::PipelineV4) {
            let mut names = vec![
                KERNEL_FORWARD_TRANSPARENT_PROGRAM_NAME,
                KERNEL_FORWARD_FULL_NAT_PROGRAM_NAME,
                KERNEL_FORWARD_FULL_NAT_EXISTING_PROGRAM_NAME,
                KERNEL_FORWARD_FULL_NAT_NEW_PROGRAM_NAME,
                KERNEL_FORWARD_EGRESS_NAT_PROGRAM_NAME,
                KERNEL_FORWARD_EGRESS_NAT_NEW_PROGRAM_NAME,
                KERNEL_REPLY_TRANSPARENT_PROGRAM_NAME,
                KERNEL_REPLY_FULL_NAT_PROGRAM_NAME,
            ];
            if self.attachment_mode == KernelTCAttachmentProgramMode::PipelineV4 {
                names.extend([
                    KERNEL_FORWARD_CORE_PROGRAM_NAME,
                    KERNEL_FORWARD_PLUGIN_CONTINUE_PROGRAM_NAME,
                    KERNEL_FORWARD_PLUGIN_POST_LOOKUP_PROGRAM_NAME,
                ]);
            }
            let pinned_programs = names
                .iter()
                .filter_map(|name| coll.programs.get(*name).map(|prog| (*name, prog)))
                .map(|(name, prog)| prog.try_clone().map(|prog| (name, prog)))
                .collect::<veer_ebpf::Result<Vec<_>>>()
                .and_then(|mut programs| {
                    let mut refs: Vec<(&str, &mut Program)> = programs.iter_mut().map(|(name, prog)| (*name, prog)).collect();
                    hotrestart::pin_programs(KERNEL_ENGINE_TC, &mut refs)
                });
            if let Err(err) = pinned_programs {
                hotrestart::clear_state(KERNEL_ENGINE_TC);
                log::printf!("kernel dataplane hot restart: preserve tc tail-call programs failed, falling back to full cleanup: {err}");
                self.cleanup_locked();
                return true;
            }
        }
        if let Err(err) = pin_kernel_tcx_attachments(&self.attachments) {
            hotrestart::clear_state(KERNEL_ENGINE_TC);
            log::printf!("kernel dataplane hot restart: preserve tcx links failed, falling back to full cleanup: {err:#}");
            self.cleanup_locked();
            return true;
        }
        let meta = self.hot_restart_metadata_with_rule_state(kernel_hot_restart_tc_metadata_for_hot_restart(
            &self.attachments,
            &object_hash,
            self.conf.enable_traffic_stats,
        ));
        if let Err(err) = write_kernel_hot_restart_metadata(KERNEL_ENGINE_TC, &meta) {
            hotrestart::clear_state(KERNEL_ENGINE_TC);
            log::printf!("kernel dataplane hot restart: write tc metadata failed, falling back to full cleanup: {err:#}");
            self.cleanup_locked();
            return true;
        }
        log::printf!(
            "kernel dataplane hot restart: preserved tc session state at {}, leaving {} attachment(s) active for successor",
            hotrestart::engine_dir(KERNEL_ENGINE_TC).display(),
            self.attachments.len()
        );
        self.reset_runtime_bookkeeping_locked();
        // Keep the predecessor collection alive until process exit so
        // attached tc filters retain all program and map references
        // throughout the handoff window before the successor finishes
        // attaching.
        true
    }

    /// The bookkeeping both `prepareHotRestartLocked` and `cleanupLocked`
    /// reset.
    fn reset_runtime_bookkeeping_locked(&mut self) {
        self.attachments = Vec::new();
        self.prepared_rules = Vec::new();
        self.attachment_rule_sets = KernelAttachmentRuleSets::default();
        self.rules_map_capacity = 0;
        self.flows_map_capacity = 0;
        self.nat_map_capacity = 0;
        self.attachment_mode = KernelTCAttachmentProgramMode::Legacy;
        self.last_reconcile_mode = String::new();
        self.degraded_source = KERNEL_RUNTIME_DEGRADED_SOURCE_NONE.to_string();
        self.stats_correction = BTreeMap::new();
        self.flow_purge_retry.reset();
        self.deferred_flows.reset();
        self.path_holds = KernelFlowRevisionSet::default();
        self.flow_prune_state = KernelFlowPruneState::default();
        self.old_flow_prune_state = KernelFlowPruneState::default();
        self.maintenance_state.reset();
        self.invalidate_runtime_map_count_cache_locked();
        self.invalidate_pressure_state_locked();
    }

    /// Go `cleanupLocked`: detaches every position and closes the
    /// collection.
    pub fn cleanup_locked(&mut self) {
        for att in self.attachments.iter().rev() {
            delete_kernel_attachment(att);
        }
        self.cleanup_plugin_pipeline_locked();
        clear_kernel_runtime_metadata(KERNEL_ENGINE_TC);
        self.reset_runtime_bookkeeping_locked();
        self.coll = None;
    }

    /// Go `applyRetainedRulesOnFailureLocked`.
    pub fn apply_retained_rules_on_failure_locked(&mut self, results: &mut KernelRuleApplyResults, rules: &[Rule], reason: &str) -> bool {
        let retained = match self.retain_matching_rules_locked(rules) {
            Ok(retained) => retained,
            Err(err) => {
                log::printf!("kernel dataplane reconcile: failed to retain active kernel rules after rebuild failure: {err:#}");
                self.cleanup_locked();
                return false;
            }
        };
        if retained.is_empty() {
            return false;
        }
        log::printf!("kernel dataplane reconcile: rebuild failed, preserving {} active tc rule(s): {reason}", retained.len());
        for rule in rules {
            if retained.contains(&rule.id) {
                results.insert(rule.id, KernelRuleApplyResult::running(KERNEL_ENGINE_TC));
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
        let pieces = lookup_kernel_collection_pieces(Some(&coll))?;
        let desired_by_key = index_kernel_rules_by_match_key(rules);
        let mut kept = Vec::with_capacity(self.prepared_rules.len());
        for item in &self.prepared_rules {
            if let Some(desired) = match_desired_kernel_rule(&desired_by_key, &item.rule) {
                kept.push(item.clone());
                retained.insert(desired.id);
                continue;
            }
            if let Err(err) = delete_prepared_kernel_rule_map_entry(&pieces, item) {
                if !is_key_not_exist(&err) {
                    return Err(err.context(format!("delete stale preserved kernel rule {}", item.rule.id)));
                }
            }
        }
        if let Err(err) = narrow_kernel_tc_ifindex_hints(&coll, &kept) {
            log::printf!("kernel dataplane reconcile: narrow tc ifindex hints after retaining rules failed: {err:#}");
        }
        self.prepared_rules = kept;
        let capacities = self.current_map_capacities_locked();
        self.rules_map_capacity = capacities.rules;
        self.flows_map_capacity = capacities.flows;
        self.nat_map_capacity = capacities.nat_ports;
        self.flow_prune_state.reset();
        self.old_flow_prune_state.reset();
        self.nat_prune_state = KernelNATPruneState::default();
        self.maintenance_state.request_full();
        self.invalidate_pressure_state_locked();
        Ok(retained)
    }

    /// Go `flowMaintenanceBudgetLocked`.
    pub fn flow_maintenance_budget_locked(&self) -> i64 {
        if let Some(coll) = self.coll.as_deref() {
            let total_capacity = kernel_runtime_flow_map_capacity(&kernel_runtime_map_refs_from_collection(Some(coll)));
            if total_capacity > 0 {
                return kernel_flow_maintenance_budget_for_capacity(total_capacity);
            }
        }
        let capacities = self.current_map_capacities_locked();
        if capacities.flows > 0 {
            return kernel_flow_maintenance_budget_for_capacity(capacities.flows);
        }
        kernel_flow_maintenance_budget_for_capacity(self.flows_map_capacity)
    }

    /// Go `currentMapCapacitiesLocked`.
    pub fn current_map_capacities_locked(&self) -> KernelMapCapacities {
        let mut capacities =
            KernelMapCapacities { rules: self.rules_map_capacity, flows: self.flows_map_capacity, nat_ports: self.nat_map_capacity };
        let Some(coll) = self.coll.as_deref() else { return capacities };
        if let Some(m) = coll_map(coll, KERNEL_RULES_MAP_NAME) {
            capacities.rules = m.max_entries() as i64;
        }
        if let Some(m) = coll_map(coll, KERNEL_FLOWS_MAP_NAME) {
            capacities.flows = m.max_entries() as i64;
        }
        if let Some(m) = coll_map(coll, KERNEL_NAT_PORTS_MAP_NAME) {
            capacities.nat_ports = m.max_entries() as i64;
        }
        capacities
    }

    /// Go `canReconcileInPlaceLocked`.
    pub fn can_reconcile_in_place_locked(&self, desired: &KernelMapCapacities) -> bool {
        let Some(coll) = self.coll.as_deref() else { return false };
        if coll.program(KERNEL_FORWARD_PROGRAM_NAME).is_none() || coll.program(KERNEL_REPLY_PROGRAM_NAME).is_none() {
            return false;
        }
        if kernel_prepared_rules_include_ipv6(&self.prepared_rules)
            && (coll.program(KERNEL_FORWARD_PROGRAM_NAME_V6).is_none() || coll.program(KERNEL_REPLY_PROGRAM_NAME_V6).is_none())
        {
            return false;
        }
        let rules_map = coll_map(coll, KERNEL_RULES_MAP_NAME);
        let stats_map = coll_map(coll, KERNEL_STATS_MAP_NAME);
        if rules_map.is_none()
            || coll_map(coll, KERNEL_FLOWS_MAP_NAME).is_none()
            || coll_map(coll, KERNEL_NAT_PORTS_MAP_NAME).is_none()
            || stats_map.is_none()
        {
            return false;
        }
        kernel_map_reusable_with_capacity(rules_map, desired.rules) && kernel_map_reusable_with_capacity(stats_map, desired.rules)
    }

    /// Go `clearActiveRulesLockedPreserveFlows`: the "cleared" reconcile.
    /// Rule keys go, flows stay (deferred), attachments stay.
    pub fn clear_active_rules_locked_preserve_flows(&mut self) -> Result<()> {
        let Some(coll) = self.coll.clone() else {
            if !hotrestart::state_exists(KERNEL_ENGINE_TC) {
                cleanup_orphan_tc_kernel_runtime_state().map_err(|err| err.context("cleanup tc orphan runtime state"))?;
            }
            cleanup_stale_tc_kernel_hot_restart_state().map_err(|err| err.context("cleanup stale tc hot restart state"))?;
            self.cleanup_locked();
            return Ok(());
        };
        let pieces = lookup_kernel_collection_pieces(Some(&coll))?;
        for item in &self.prepared_rules {
            delete_prepared_kernel_rule_map_entry(&pieces, item).map_err(|err| err.context("clear kernel rule key during drain"))?;
        }
        if let Err(err) = narrow_kernel_tc_ifindex_hints(&coll, &[]) {
            log::printf!("kernel dataplane reconcile: narrow tc ifindex hints during drain failed: {err:#}");
        }
        sync_kernel_egress_nat_local_maps(
            coll_map(&coll, KERNEL_LOCAL_IPV4_MAP_NAME),
            coll_map(&coll, KERNEL_LOCAL_NETS_MAP_NAME),
            &KernelEgressNATLocalInventory::default(),
        )
        .map_err(|err| err.context("clear kernel local IPv4 bypass map during drain"))?;
        sync_kernel_local_mac_map(coll_map(&coll, KERNEL_LOCAL_MAC_MAP_NAME), None)
            .map_err(|err| err.context("clear kernel local MAC guard map during drain"))?;
        let drained = clone_prepared_kernel_rules(&self.prepared_rules);
        self.deferred_flows.record(drained, &GoTime::now());
        self.prepared_rules = Vec::new();
        if self.cleanup_idle_plugin_pipeline_runtime_locked("rule drain") {
            return Ok(());
        }
        let capacities = self.current_map_capacities_locked();
        self.rules_map_capacity = capacities.rules;
        self.flows_map_capacity = capacities.flows;
        self.nat_map_capacity = capacities.nat_ports;
        self.last_reconcile_mode = "cleared".into();
        self.degraded_source = KERNEL_RUNTIME_DEGRADED_SOURCE_NONE.to_string();
        self.maintenance_state.reset();
        self.old_flow_prune_state.reset();
        self.nat_prune_state = KernelNATPruneState::default();
        self.invalidate_runtime_map_count_cache_locked();
        self.invalidate_pressure_state_locked();
        if !self.attachments.is_empty() {
            if let Err(err) = write_kernel_runtime_metadata(KERNEL_ENGINE_TC, &self.runtime_metadata()) {
                log::printf!("kernel dataplane runtime metadata: refresh tc runtime metadata failed after rule drain: {err:#}");
            }
        }
        self.state_log.log("kernel dataplane reconcile: drained active rules, preserving flows for existing connections".into());
        Ok(())
    }

    /// Go `samePreparedRulesLocked`: the "steady" check.
    pub fn same_prepared_rules_locked(&self, next: &[PreparedKernelRule], attachment_rule_sets: &KernelAttachmentRuleSets) -> bool {
        if self.coll.is_none() || self.attachments.is_empty() {
            return false;
        }
        if self.attachment_mode != desired_kernel_tc_attachment_program_mode(next, self.plugin_pipeline_active) {
            return false;
        }
        if self.prepared_rules.len() != next.len() {
            return false;
        }
        if self.prepared_rules.iter().zip(next).any(|(current, next)| !same_prepared_kernel_rule_dataplane(current, next)) {
            return false;
        }
        // Health only proves the next targets are attached. A target that
        // went away, such as a deleted plugin boundary, must still replace
        // the stored set; otherwise self-heal keeps reattaching to an
        // ifindex that is gone.
        let current = effective_kernel_attachment_rule_sets(&self.prepared_rules, &self.attachment_rule_sets);
        if !current.same_targets(attachment_rule_sets) {
            return false;
        }
        self.attachments_healthy_locked(attachment_rule_sets)
    }

    /// Go `attachmentsHealthyLocked`.
    pub fn attachments_healthy_locked(&self, attachment_rule_sets: &KernelAttachmentRuleSets) -> bool {
        let Some(coll) = self.coll.clone() else { return false };
        let mut programs = kernel_attachment_programs_for_prepared_rules(
            Some(&coll),
            &self.prepared_rules,
            self.attachment_mode,
            self.plugin_pipeline_active,
        );
        self.complete_attachment_programs(&mut programs, &coll);
        kernel_attachments_healthy_for_rule_sets(attachment_rule_sets, &self.attachments, &programs)
    }

    /// Go `discardAttachmentsLocked`: undoes the attachments of a failed
    /// pass. A cls_bpf slot that existed before gets its previous filter
    /// back; a tcx position that existed before gets its previous program
    /// back; the others are removed.
    pub fn discard_attachments_locked(&self, attachments: &[KernelAttachment]) {
        // FilterReplace may have replaced a live slot before another
        // interface disappears. Restore that slot atomically instead of
        // deleting its only filter and leaving unrelated traffic on the host
        // forwarding path.
        let mut update = PluginDirectTCUpdate::default();
        for att in &self.attachments {
            if let Some(filter) = &att.filter {
                update.previous.insert(plugin_tc_filter_slot(filter), filter.clone());
            }
        }
        for att in attachments {
            if let Some(filter) = &att.filter {
                update.installed.push(filter.clone());
            }
        }
        if let Err(err) = update.rollback() {
            log::printf!("kernel dataplane rollback: restore tc attachments failed: {err:#}");
        }
        // A tcx position that existed before gets its previous program
        // back; one this attempt created is detached.
        let mut previous_tcx: BTreeMap<KernelAttachmentKey, Arc<KernelTCXAttachment>> = BTreeMap::new();
        for att in &self.attachments {
            if let Some(tcx) = &att.tcx {
                previous_tcx.insert(tcx.key, tcx.clone());
            }
        }
        for att in attachments.iter().rev() {
            let Some(installed) = &att.tcx else { continue };
            {
                let slot = installed.slot.lock();
                let Some(link) = slot.link.as_ref() else { continue };
                if let Some(previous) = previous_tcx.get(&installed.key) {
                    if let Some(prog) = &previous.prog {
                        if let Err(err) = link.update(prog) {
                            log::printf!(
                                "kernel dataplane rollback: restore tcx link of {} on ifindex {} failed: {err}",
                                previous.name,
                                installed.key.link_index
                            );
                        }
                        continue;
                    }
                }
            }
            detach_kernel_tcx_slot(&installed.slot);
        }
    }

    /// Go `deleteStaleAttachmentsLocked`.
    pub fn delete_stale_attachments_locked(&self, old_attachments: &[KernelAttachment], new_attachments: &[KernelAttachment]) {
        delete_stale_attachments(old_attachments, new_attachments);
    }

    /// Go `attachProgramLocked`: puts plan.prog into the position of plan.
    /// `live` holds attachments that may already own the position; those
    /// attached earlier in the same pass come from `dst`.
    pub fn attach_program_locked(&self, dst: &mut Vec<KernelAttachment>, plan: &KernelAttachmentPlan<'_>, live: &[KernelAttachment]) -> Result<()> {
        let Some(prog) = plan.prog else {
            return Err(anyhow!("tc program {} is unavailable", quote(plan.name)));
        };
        if plan.key.tcx {
            let att = attach_kernel_tcx(plan, &[dst.as_slice(), live])?;
            dst.push(att);
            return Ok(());
        }
        ensure_clsact_qdisc(plan.ifindex)?;
        let filter = tcnl::BpfFilter {
            link_index: plan.ifindex as i32,
            handle: tcnl::make_handle(0, plan.handle_minor),
            parent: plan.key.parent,
            priority: plan.priority,
            protocol: tcnl::ETH_P_ALL,
            fd: prog.fd(),
            name: plan.name.to_string(),
            id: kernel_program_id(Some(prog)),
            direct_action: true,
            ..Default::default()
        };
        tcnl::filter_replace(&filter)?;
        dst.push(KernelAttachment { filter: Some(filter), tcx: None });
        Ok(())
    }
}

/// Go `kernelAttachmentKeyForFilter`.
pub fn kernel_attachment_key_for_filter(filter: &tcnl::BpfFilter) -> KernelAttachmentKey {
    KernelAttachmentKey {
        link_index: filter.link_index as i64,
        parent: filter.parent,
        priority: filter.priority,
        handle: filter.handle,
        tcx: false,
    }
}

/// Go `kernelAttachmentDeleteCount`.
pub fn kernel_attachment_delete_count(old_attachments: &[KernelAttachment], new_attachments: &[KernelAttachment]) -> usize {
    if old_attachments.is_empty() {
        return 0;
    }
    let new_keys = kernel_attachment_key_set(new_attachments);
    old_attachments.iter().filter_map(|att| att.key()).filter(|key| !new_keys.contains(key)).count()
}

/// Go `kernelAttachmentKeySet`.
pub fn kernel_attachment_key_set(attachments: &[KernelAttachment]) -> BTreeSet<KernelAttachmentKey> {
    attachments.iter().filter_map(|att| att.key()).collect()
}

/// Go `deleteStaleAttachmentsLocked` (it reads no runtime state): deletes
/// the positions of `old_attachments` that `new_attachments` lacks.
pub fn delete_stale_attachments(old_attachments: &[KernelAttachment], new_attachments: &[KernelAttachment]) {
    let new_keys = kernel_attachment_key_set(new_attachments);
    for att in old_attachments {
        let Some(key) = att.key() else { continue };
        if new_keys.contains(&key) {
            continue;
        }
        delete_kernel_attachment(att);
    }
}

/// Go `deleteKernelAttachment`.
pub fn delete_kernel_attachment(att: &KernelAttachment) {
    if let Some(filter) = &att.filter {
        let _ = tcnl::filter_del(filter);
    }
    if let Some(tcx) = &att.tcx {
        detach_kernel_tcx_slot(&tcx.slot);
    }
}

/// Go `mergeKernelAttachments`: the new attachments, then the old ones at
/// other positions.
pub fn merge_kernel_attachments(old_attachments: &[KernelAttachment], new_attachments: &[KernelAttachment]) -> Vec<KernelAttachment> {
    if old_attachments.is_empty() {
        return new_attachments.to_vec();
    }
    let mut out = Vec::with_capacity(old_attachments.len() + new_attachments.len());
    let mut seen = BTreeSet::new();
    for att in new_attachments {
        let Some(key) = att.key() else { continue };
        seen.insert(key);
        out.push(att.clone());
    }
    for att in old_attachments {
        let Some(key) = att.key() else { continue };
        if seen.insert(key) {
            out.push(att.clone());
        }
    }
    out
}

/// Go `ensureClsactQdisc`.
pub fn ensure_clsact_qdisc(ifindex: i64) -> Result<()> {
    tcnl::qdisc_replace(&tcnl::Qdisc::clsact(ifindex as i32))?;
    Ok(())
}

// ---- attachment plans ----

/// Go `desiredKernelAttachmentPlansForRuleSets`: a v4 (and, with a v6
/// program, a v6) position for every target, sorted by (ifindex, parent,
/// priority, handle).
pub fn desired_kernel_attachment_plans_for_rule_sets<'a>(
    sets: &KernelAttachmentRuleSets,
    programs: &KernelAttachmentPrograms<'a>,
) -> Vec<KernelAttachmentPlan<'a>> {
    let target_count = sets.forward_ingress.len() + sets.reply_ingress.len() + sets.forward_egress.len() + sets.reply_egress.len();
    let mut plans: Vec<KernelAttachmentPlan<'a>> = Vec::with_capacity(target_count * 2);
    let tcx = programs.tcx;
    let mut append_plans =
        |targets: &BTreeMap<i64, Vec<i64>>, reply: bool, attach: u32, prog: Option<&'a Program>, prog_v6: Option<&'a Program>| {
            let mut parent = tcnl::HANDLE_MIN_INGRESS;
            let (mut priority, mut priority_v6) = (KERNEL_FORWARD_FILTER_PRIO, KERNEL_FORWARD_FILTER_PRIO_V6);
            let (mut handle, mut handle_v6) = (KERNEL_FORWARD_FILTER_HANDLE, KERNEL_FORWARD_FILTER_HANDLE_V6);
            let (mut name, mut name_v6) = (KERNEL_FORWARD_PROGRAM_NAME, KERNEL_FORWARD_PROGRAM_NAME_V6);
            if attach == KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS {
                parent = tcnl::HANDLE_MIN_EGRESS;
                name = KERNEL_FORWARD_EGRESS_PIPELINE_PROGRAM_NAME;
                name_v6 = KERNEL_FORWARD_EGRESS_PIPELINE_PROGRAM_NAME_V6;
            }
            if reply {
                (priority, priority_v6) = (KERNEL_REPLY_FILTER_PRIO, KERNEL_REPLY_FILTER_PRIO_V6);
                (handle, handle_v6) = (KERNEL_REPLY_FILTER_HANDLE, KERNEL_REPLY_FILTER_HANDLE_V6);
                (name, name_v6) = (KERNEL_REPLY_PROGRAM_NAME, KERNEL_REPLY_PROGRAM_NAME_V6);
                if attach == KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS {
                    name = KERNEL_REPLY_EGRESS_PIPELINE_PROGRAM_NAME;
                    name_v6 = KERNEL_REPLY_EGRESS_PIPELINE_PROGRAM_NAME_V6;
                }
            }
            for &ifindex in targets.keys() {
                plans.push(KernelAttachmentPlan {
                    key: KernelAttachmentKey { link_index: ifindex, parent, priority, handle: tcnl::make_handle(0, handle), tcx },
                    ifindex,
                    priority,
                    handle_minor: handle,
                    name,
                    prog,
                    reply,
                    attach,
                });
                if prog_v6.is_some() {
                    plans.push(KernelAttachmentPlan {
                        key: KernelAttachmentKey {
                            link_index: ifindex,
                            parent,
                            priority: priority_v6,
                            handle: tcnl::make_handle(0, handle_v6),
                            tcx,
                        },
                        ifindex,
                        priority: priority_v6,
                        handle_minor: handle_v6,
                        name: name_v6,
                        prog: prog_v6,
                        reply,
                        attach,
                    });
                }
            }
        };
    append_plans(&sets.forward_ingress, false, KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS, programs.forward_prog, programs.forward_prog_v6);
    append_plans(&sets.reply_ingress, true, KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS, programs.reply_prog, programs.reply_prog_v6);
    append_plans(&sets.forward_egress, false, KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS, programs.forward_egress_prog, programs.forward_egress_prog_v6);
    append_plans(&sets.reply_egress, true, KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS, programs.reply_egress_prog, programs.reply_egress_prog_v6);
    plans.sort_by(|a, b| {
        a.ifindex
            .cmp(&b.ifindex)
            .then(a.key.parent.cmp(&b.key.parent))
            .then(a.priority.cmp(&b.priority))
            .then(a.key.handle.cmp(&b.key.handle))
    });
    plans
}

// ---- rule map diffs ----

/// Go `diffPreparedKernelRules`.
pub fn diff_prepared_kernel_rules(old_items: &[PreparedKernelRule], next_items: &[PreparedKernelRule]) -> Result<KernelDualStackRuleMapDiff> {
    let v4 = diff_prepared_kernel_rules_v4(old_items, next_items)?;
    let v6 = diff_prepared_kernel_rules_v6(old_items, next_items)?;
    Ok(KernelDualStackRuleMapDiff { v4, v6 })
}

fn encode_v4_for_diff(item: &PreparedKernelRule) -> Result<(TcRuleKeyV4, TcRuleValueV4)> {
    encode_prepared_kernel_rule_v4(item).map_err(|err| err.context(format!("encode IPv4 prepared kernel rule {} for diff", item.rule.id)))
}

fn encode_v6_for_diff(item: &PreparedKernelRule) -> Result<(TcRuleKeyV6, TcRuleValueV6)> {
    encode_prepared_kernel_rule_v6(item).map_err(|err| err.context(format!("encode IPv6 prepared kernel rule {} for diff", item.rule.id)))
}

/// Go `diffPreparedKernelRulesV4`.
pub fn diff_prepared_kernel_rules_v4(old_items: &[PreparedKernelRule], next_items: &[PreparedKernelRule]) -> Result<KernelRuleMapDiff> {
    let is_v4 = |item: &PreparedKernelRule| kernel_prepared_rule_family(item) == IP_FAMILY_IPV4;
    let filtered_old = filter_prepared_kernel_rules(old_items, Some(&is_v4));
    let filtered_next = filter_prepared_kernel_rules(next_items, Some(&is_v4));
    let mut old_by_key: HashMap<TcRuleKeyV4, TcRuleValueV4> = HashMap::new();
    let mut next_by_key: HashMap<TcRuleKeyV4, TcRuleValueV4> = HashMap::new();
    for item in &filtered_old {
        let (key, value) = encode_v4_for_diff(item)?;
        old_by_key.insert(key, value);
    }
    for item in &filtered_next {
        let (key, value) = encode_v4_for_diff(item)?;
        next_by_key.insert(key, value);
    }
    let mut diff = KernelRuleMapDiff { upserts: Vec::with_capacity(filtered_next.len()), deletes: Vec::with_capacity(filtered_old.len()) };
    for item in &filtered_next {
        let (key, value) = encode_v4_for_diff(item)?;
        if old_by_key.get(&key) == Some(&value) {
            continue;
        }
        diff.upserts.push(KernelRuleMapEntry { key, value });
        old_by_key.remove(&key);
    }
    for item in &filtered_old {
        let (key, _) = encode_v4_for_diff(item)?;
        if next_by_key.contains_key(&key) {
            continue;
        }
        diff.deletes.push(key);
    }
    Ok(diff)
}

/// Go `diffPreparedKernelRulesV6`.
pub fn diff_prepared_kernel_rules_v6(old_items: &[PreparedKernelRule], next_items: &[PreparedKernelRule]) -> Result<KernelRuleMapDiffV6> {
    let is_v6 = |item: &PreparedKernelRule| kernel_prepared_rule_family(item) == IP_FAMILY_IPV6;
    let filtered_old = filter_prepared_kernel_rules(old_items, Some(&is_v6));
    let filtered_next = filter_prepared_kernel_rules(next_items, Some(&is_v6));
    let mut old_by_key: HashMap<TcRuleKeyV6, TcRuleValueV6> = HashMap::new();
    let mut next_by_key: HashMap<TcRuleKeyV6, TcRuleValueV6> = HashMap::new();
    for item in &filtered_old {
        let (key, value) = encode_v6_for_diff(item)?;
        old_by_key.insert(key, value);
    }
    for item in &filtered_next {
        let (key, value) = encode_v6_for_diff(item)?;
        next_by_key.insert(key, value);
    }
    let mut diff = KernelRuleMapDiffV6 { upserts: Vec::with_capacity(filtered_next.len()), deletes: Vec::with_capacity(filtered_old.len()) };
    for item in &filtered_next {
        let (key, value) = encode_v6_for_diff(item)?;
        if old_by_key.get(&key) == Some(&value) {
            continue;
        }
        diff.upserts.push(KernelRuleMapEntryV6 { key, value });
        old_by_key.remove(&key);
    }
    for item in &filtered_old {
        let (key, _) = encode_v6_for_diff(item)?;
        if next_by_key.contains_key(&key) {
            continue;
        }
        diff.deletes.push(key);
    }
    Ok(diff)
}

/// Go `kernelDualStackRuleMapDiffUpsertCount`.
pub fn kernel_dual_stack_rule_map_diff_upsert_count(diff: &KernelDualStackRuleMapDiff) -> usize {
    diff.v4.upserts.len() + diff.v6.upserts.len()
}

/// Go `kernelDualStackRuleMapDiffDeleteCount`.
pub fn kernel_dual_stack_rule_map_diff_delete_count(diff: &KernelDualStackRuleMapDiff) -> usize {
    diff.v4.deletes.len() + diff.v6.deletes.len()
}

// ---- flow purge targets ----

/// Go `kernelFlowPurgeTarget`: the flows of a rule revision, on one
/// interface when IfIndex is set; RuleRevision 0 means every revision.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelFlowPurgeTarget {
    pub rule_id: u32,
    pub rule_revision: u64,
    pub if_index: u32,
}

/// Go `collectPreparedKernelRuleFlowPurgeIDs` (empty for Go's nil).
pub fn collect_prepared_kernel_rule_flow_purge_ids(old_items: &[PreparedKernelRule], next_items: &[PreparedKernelRule]) -> BTreeSet<u32> {
    collect_prepared_kernel_rule_flow_purge_targets(old_items, next_items).iter().map(|target| target.rule_id).collect()
}

/// Go `collectPreparedKernelRuleFlowPurgeTargets` (empty for Go's nil).
pub fn collect_prepared_kernel_rule_flow_purge_targets(
    old_items: &[PreparedKernelRule],
    next_items: &[PreparedKernelRule],
) -> BTreeSet<KernelFlowPurgeTarget> {
    let mut targets = BTreeSet::new();
    if old_items.is_empty() {
        return targets;
    }
    let old_by_key = index_prepared_kernel_rules_by_match_key(old_items);
    let next_by_key = index_prepared_kernel_rules_by_match_key(next_items);
    let empty = Vec::new();
    for (key, old_group) in &old_by_key {
        let next_group = next_by_key.get(key).unwrap_or(&empty);
        let mut used = vec![false; next_group.len()];
        for item in old_group {
            if item.rule.id <= 0 || item.rule.id > u32::MAX as i64 {
                continue;
            }
            // A drop guard drops before any flow lookup, so it never owns
            // flows.
            if item.value.flags & KERNEL_RULE_FLAG_DROP != 0 {
                continue;
            }
            let revision = match prepared_kernel_rule_flow_revision(item) {
                Ok(revision) if revision != 0 => revision,
                _ => continue,
            };
            let mut matched: Option<usize> = None;
            for (idx, next) in next_group.iter().enumerate() {
                if used[idx] || !same_prepared_kernel_rule_flow_contract(item, next) {
                    continue;
                }
                if same_prepared_kernel_rule_flow_continuity(item, next) {
                    matched = Some(idx);
                    break;
                }
                if matched.is_none() {
                    matched = Some(idx);
                }
            }
            if let Some(idx) = matched {
                used[idx] = true;
                let next = &next_group[idx];
                if same_prepared_kernel_rule_flow_continuity(item, next) {
                    continue;
                }
                let stale_if_indexes = stale_prepared_kernel_rule_reply_if_indexes(item, next);
                if !stale_if_indexes.is_empty() {
                    for ifindex in stale_if_indexes {
                        targets.insert(KernelFlowPurgeTarget { rule_id: item.rule.id as u32, rule_revision: revision, if_index: ifindex });
                    }
                    continue;
                }
            }
            targets.insert(KernelFlowPurgeTarget { rule_id: item.rule.id as u32, rule_revision: revision, if_index: 0 });
        }
    }
    targets
}

/// Go `samePreparedKernelRuleFlowContract`.
pub fn same_prepared_kernel_rule_flow_contract(a: &PreparedKernelRule, b: &PreparedKernelRule) -> bool {
    if a.rule.id != b.rule.id {
        return false;
    }
    match (prepared_kernel_rule_flow_revision(a), prepared_kernel_rule_flow_revision(b)) {
        (Ok(left), Ok(right)) => left != 0 && left == right,
        _ => false,
    }
}

/// Go `stalePreparedKernelRuleReplyIfIndexes` (empty for Go's nil).
pub fn stale_prepared_kernel_rule_reply_if_indexes(previous: &PreparedKernelRule, next: &PreparedKernelRule) -> BTreeSet<u32> {
    let mut stale = BTreeSet::new();
    let next_indexes: BTreeSet<i64> = next.reply_if_indexes.iter().copied().filter(|ifindex| *ifindex > 0).collect();
    for &ifindex in &previous.reply_if_indexes {
        if ifindex <= 0 || ifindex > u32::MAX as i64 {
            continue;
        }
        if !next_indexes.contains(&ifindex) {
            stale.insert(ifindex as u32);
        }
    }
    let next_parents: BTreeSet<KernelIfParentMapping> = next.reply_if_parents.iter().copied().collect();
    for mapping in &previous.reply_if_parents {
        if mapping.ifindex <= 0 || mapping.ifindex > u32::MAX as i64 {
            continue;
        }
        if !next_parents.contains(mapping) {
            stale.insert(mapping.ifindex as u32);
        }
    }
    stale
}

/// Go `preparedKernelRulesNeedAttachmentReset`.
pub fn prepared_kernel_rules_need_attachment_reset(old_items: &[PreparedKernelRule], next_items: &[PreparedKernelRule]) -> bool {
    prepared_kernel_rules_need_attachment_reset_for_mode(old_items, next_items, false)
}

/// Go `preparedKernelRulesNeedAttachmentResetForMode`.
pub fn prepared_kernel_rules_need_attachment_reset_for_mode(
    old_items: &[PreparedKernelRule],
    next_items: &[PreparedKernelRule],
    force_dispatch_v4: bool,
) -> bool {
    if prepared_kernel_rules_use_dispatch_v4(old_items, force_dispatch_v4) != prepared_kernel_rules_use_dispatch_v4(next_items, force_dispatch_v4) {
        return true;
    }
    !prepared_kernel_rule_sets_equal_by_match_key(
        &filter_prepared_kernel_rules(old_items, Some(&is_prepared_kernel_egress_rule)),
        &filter_prepared_kernel_rules(next_items, Some(&is_prepared_kernel_egress_rule)),
        Some(&same_prepared_kernel_rule_dataplane_ignoring_rule_id),
    )
}

/// Go `indexPreparedKernelRulesByMatchKey`.
pub fn index_prepared_kernel_rules_by_match_key(items: &[PreparedKernelRule]) -> BTreeMap<KernelRuleMatchKey, Vec<PreparedKernelRule>> {
    let mut index: BTreeMap<KernelRuleMatchKey, Vec<PreparedKernelRule>> = BTreeMap::new();
    for item in items {
        index.entry(kernel_rule_match_key_for(&item.rule)).or_default().push(item.clone());
    }
    index
}

/// Go `filterPreparedKernelRules` (None keeps every item).
pub fn filter_prepared_kernel_rules(items: &[PreparedKernelRule], keep: Option<&dyn Fn(&PreparedKernelRule) -> bool>) -> Vec<PreparedKernelRule> {
    items.iter().filter(|item| keep.map(|keep| keep(item)).unwrap_or(true)).cloned().collect()
}

/// Go `isPreparedKernelEgressRule`.
pub fn is_prepared_kernel_egress_rule(item: &PreparedKernelRule) -> bool {
    is_kernel_egress_nat_rule(&item.rule) || is_kernel_egress_nat_passthrough_rule(&item.rule)
}

/// Go `preparedKernelRulesNeedDispatchV4`: any IPv4 full-NAT or egress NAT
/// entry.
pub fn prepared_kernel_rules_need_dispatch_v4(items: &[PreparedKernelRule]) -> bool {
    items.iter().any(|item| {
        kernel_prepared_rule_family(item) == IP_FAMILY_IPV4 && item.value.flags & (KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT) != 0
    })
}

/// Go `preparedKernelRulesUseDispatchV4`.
pub fn prepared_kernel_rules_use_dispatch_v4(items: &[PreparedKernelRule], force_dispatch_v4: bool) -> bool {
    force_dispatch_v4 || prepared_kernel_rules_need_dispatch_v4(items)
}

/// Go `preparedKernelRuleSetsEqualByMatchKey`.
pub fn prepared_kernel_rule_sets_equal_by_match_key(
    old_items: &[PreparedKernelRule],
    next_items: &[PreparedKernelRule],
    equal: Option<&dyn Fn(&PreparedKernelRule, &PreparedKernelRule) -> bool>,
) -> bool {
    let old_by_key = index_prepared_kernel_rules_by_match_key(old_items);
    let next_by_key = index_prepared_kernel_rules_by_match_key(next_items);
    if old_by_key.len() != next_by_key.len() {
        return false;
    }
    let empty = Vec::new();
    old_by_key.iter().all(|(key, old_group)| prepared_kernel_rule_groups_equal_by(old_group, next_by_key.get(key).unwrap_or(&empty), equal))
}

/// Go `preparedKernelRuleGroupsEqualBy` (None compares with
/// `same_prepared_kernel_rule_dataplane`).
pub fn prepared_kernel_rule_groups_equal_by(
    a: &[PreparedKernelRule],
    b: &[PreparedKernelRule],
    equal: Option<&dyn Fn(&PreparedKernelRule, &PreparedKernelRule) -> bool>,
) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if a.is_empty() {
        return true;
    }
    let equal = equal.unwrap_or(&same_prepared_kernel_rule_dataplane);
    let mut used = vec![false; b.len()];
    for old_item in a {
        let Some(idx) = (0..b.len()).find(|&idx| !used[idx] && equal(old_item, &b[idx])) else { return false };
        used[idx] = true;
    }
    true
}

// ---- targeted flow purge ----

/// Go `purgeKernelFlowsForRuleIDs`.
pub fn purge_kernel_flows_for_rule_ids(refs: &KernelRuntimeMapRefs<'_>, rule_ids: &BTreeSet<u32>) -> (BTreeMap<u32, KernelRuleStats>, i64, Result<()>) {
    if rule_ids.is_empty() {
        return (BTreeMap::new(), 0, Ok(()));
    }
    let targets: BTreeSet<KernelFlowPurgeTarget> =
        rule_ids.iter().map(|&rule_id| KernelFlowPurgeTarget { rule_id, ..Default::default() }).collect();
    purge_kernel_flows_for_targets(refs, &targets, false)
}

/// Go `errors.Join`: the messages one per line, or Ok when there are none.
fn join_errors(errs: Vec<anyhow::Error>) -> Result<()> {
    if errs.is_empty() {
        return Ok(());
    }
    Err(anyhow!("{}", errs.iter().map(|err| format!("{err:#}")).collect::<Vec<_>>().join("\n")))
}

/// Go `purgeKernelFlowsForTargets`: deletes the flows of every target in
/// both banks of both families. Returns the stats corrections, the number
/// of entries deleted and the joined errors (the counts stand even when
/// some deletes failed).
pub fn purge_kernel_flows_for_targets(
    refs: &KernelRuntimeMapRefs<'_>,
    targets: &BTreeSet<KernelFlowPurgeTarget>,
    xdp: bool,
) -> (BTreeMap<u32, KernelRuleStats>, i64, Result<()>) {
    let mut corrections = BTreeMap::new();
    if targets.is_empty() {
        return (corrections, 0, Ok(()));
    }
    let mut deleted = 0;
    let mut purge_errs = Vec::new();
    for (flows, nat) in [(refs.flows_v4, refs.nat_bank_v4()), (refs.flows_old_v4, refs.nat_old_bank_v4())] {
        let (item_corrections, item_deleted, result) = purge_kernel_flows_for_targets_v4(flows, nat, targets, xdp);
        merge_kernel_stats_corrections(&mut corrections, &item_corrections);
        deleted += item_deleted;
        if let Err(err) = result {
            purge_errs.push(err);
        }
    }
    for (flows, nat) in [(refs.flows_v6, refs.nat_bank_v6()), (refs.flows_old_v6, refs.nat_old_bank_v6())] {
        let (item_corrections, item_deleted, result) = purge_kernel_flows_for_targets_v6(flows, nat, targets);
        merge_kernel_stats_corrections(&mut corrections, &item_corrections);
        deleted += item_deleted;
        if let Err(err) = result {
            purge_errs.push(err);
        }
    }
    (corrections, deleted, join_errors(purge_errs))
}

/// Go `kernelFlowMatchesPurgeTargets`.
pub fn kernel_flow_matches_purge_targets(ifindex: u32, value: &TcFlowValueV4, targets: &BTreeSet<KernelFlowPurgeTarget>) -> bool {
    targets.contains(&KernelFlowPurgeTarget { rule_id: value.rule_id, rule_revision: value.rule_revision, if_index: ifindex })
        || targets.contains(&KernelFlowPurgeTarget { rule_id: value.rule_id, rule_revision: value.rule_revision, if_index: 0 })
        || targets.contains(&KernelFlowPurgeTarget { rule_id: value.rule_id, rule_revision: 0, if_index: 0 })
}

/// Go `kernelFlowPurgeSessionIdentity`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelFlowPurgeSessionIdentity {
    pub rule_id: u32,
    pub rule_revision: u64,
    pub session_id: u64,
    pub proto: u8,
}

/// Go `kernelFlowPurgeSessionIdentityFor`: full-NAT flows with a session
/// pair their front and reply entries by it.
pub fn kernel_flow_purge_session_identity_for(proto: u8, value: &TcFlowValueV4) -> Option<KernelFlowPurgeSessionIdentity> {
    if value.flags & KERNEL_FLOW_FLAG_FULL_NAT == 0 || value.session_id == 0 {
        return None;
    }
    Some(KernelFlowPurgeSessionIdentity { rule_id: value.rule_id, rule_revision: value.rule_revision, session_id: value.session_id, proto })
}

/// Go `kernelFlowMatchesInterfaceScopedPurgeTarget`.
pub fn kernel_flow_matches_interface_scoped_purge_target(ifindex: u32, value: &TcFlowValueV4, targets: &BTreeSet<KernelFlowPurgeTarget>) -> bool {
    if ifindex == 0 || value.rule_id == 0 || value.rule_revision == 0 {
        return false;
    }
    if targets.contains(&KernelFlowPurgeTarget { rule_id: value.rule_id, rule_revision: 0, if_index: 0 }) {
        return false;
    }
    if targets.contains(&KernelFlowPurgeTarget { rule_id: value.rule_id, rule_revision: value.rule_revision, if_index: 0 }) {
        return false;
    }
    targets.contains(&KernelFlowPurgeTarget { rule_id: value.rule_id, rule_revision: value.rule_revision, if_index: ifindex })
}

/// Reads every IPv4 flow of a TC or XDP flow map as a TC value.
fn iterate_flows_v4(flows_map: &Map, xdp: bool, mut visit: impl FnMut(TcFlowKeyV4, TcFlowValueV4)) -> Option<veer_ebpf::Error> {
    let mut iter = flows_map.iterate();
    if xdp {
        while let Some((key, raw)) = iter.next::<TcFlowKeyV4, XdpFlowValueV4>() {
            visit(key, kernel_flow_value_from_xdp(&raw));
        }
    } else {
        while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
            visit(key, value);
        }
    }
    iter.into_err()
}

/// Go `purgeKernelFlowsForTargetsV4`.
pub fn purge_kernel_flows_for_targets_v4(
    flows_map: Option<&Map>,
    nat: KernelNATBankMaps<'_>,
    targets: &BTreeSet<KernelFlowPurgeTarget>,
    xdp: bool,
) -> (BTreeMap<u32, KernelRuleStats>, i64, Result<()>) {
    let mut corrections = BTreeMap::new();
    let Some(flows_map) = flows_map else { return (corrections, 0, Ok(())) };
    if targets.is_empty() {
        return (corrections, 0, Ok(()));
    }
    let mut stale: Vec<StaleKernelFlow> = Vec::new();
    let mut matched_sessions: BTreeSet<KernelFlowPurgeSessionIdentity> = BTreeSet::new();
    let iter_err = iterate_flows_v4(flows_map, xdp, |key, value| {
        if kernel_flow_matches_purge_targets(key.if_index, &value, targets) {
            if kernel_flow_matches_interface_scoped_purge_target(key.if_index, &value, targets) {
                if let Some(identity) = kernel_flow_purge_session_identity_for(key.proto, &value) {
                    matched_sessions.insert(identity);
                }
            }
            stale.push(StaleKernelFlow { key, value });
        }
    });
    if let Some(err) = iter_err {
        return (BTreeMap::new(), 0, Err(anyhow::Error::from(err).context("iterate kernel IPv4 flows map for targeted purge")));
    }
    if !matched_sessions.is_empty() {
        let iter_err = iterate_flows_v4(flows_map, xdp, |key, value| {
            if kernel_flow_matches_purge_targets(key.if_index, &value, targets) {
                return;
            }
            if let Some(identity) = kernel_flow_purge_session_identity_for(key.proto, &value) {
                if matched_sessions.contains(&identity) {
                    stale.push(StaleKernelFlow { key, value });
                }
            }
        });
        if let Some(err) = iter_err {
            return (BTreeMap::new(), 0, Err(anyhow::Error::from(err).context("iterate kernel IPv4 flows map for scoped session purge")));
        }
    }
    let mut deleted = 0;
    let mut delete_errs = Vec::new();
    for item in order_kernel_flow_purge_candidates(stale) {
        let (item_deleted, result) = delete_kernel_flow_session_with_error(flows_map, nat, &item, &mut corrections, false);
        deleted += item_deleted;
        if let Err(err) = result {
            delete_errs.push(err);
        }
    }
    (corrections, deleted, join_errors(delete_errs))
}

/// Reads every IPv6 flow of a TC (168-byte) or XDP (112-byte) flow map as
/// a TC value (Go's tcFlowValueV6.UnmarshalBinary).
fn iterate_flows_v6(flows_map: &Map, mut visit: impl FnMut(TcFlowKeyV6, TcFlowValueV6)) -> Option<anyhow::Error> {
    let mut iter = flows_map.iterate();
    let mut key = TcFlowKeyV6::default();
    let mut raw = vec![0u8; flows_map.value_size() as usize];
    while iter.next_raw(veer_ebpf::pod::bytes_of_mut(&mut key), &mut raw) {
        match TcFlowValueV6::unmarshal_binary(&raw) {
            Ok(value) => visit(key, value),
            Err(err) => return Some(err),
        }
    }
    iter.into_err().map(anyhow::Error::from)
}

/// The fields of an IPv6 flow the purge targets look at, as a TC IPv4
/// value.
fn purge_view_v6(value: &TcFlowValueV6) -> TcFlowValueV4 {
    TcFlowValueV4 {
        rule_id: value.rule_id,
        flags: value.flags,
        rule_revision: value.rule_revision,
        session_id: value.session_id,
        ..Default::default()
    }
}

/// Go `purgeKernelFlowsForTargetsV6`.
pub fn purge_kernel_flows_for_targets_v6(
    flows_map: Option<&Map>,
    nat: KernelNATBankMaps<'_>,
    targets: &BTreeSet<KernelFlowPurgeTarget>,
) -> (BTreeMap<u32, KernelRuleStats>, i64, Result<()>) {
    let mut corrections = BTreeMap::new();
    let Some(flows_map) = flows_map else { return (corrections, 0, Ok(())) };
    if targets.is_empty() {
        return (corrections, 0, Ok(()));
    }
    let mut stale: Vec<StaleKernelFlowV6> = Vec::new();
    let mut matched_sessions: BTreeSet<KernelFlowPurgeSessionIdentity> = BTreeSet::new();
    let iter_err = iterate_flows_v6(flows_map, |key, value| {
        let value_v4 = purge_view_v6(&value);
        if kernel_flow_matches_purge_targets(key.if_index, &value_v4, targets) {
            stale.push(StaleKernelFlowV6 { key, value });
            if kernel_flow_matches_interface_scoped_purge_target(key.if_index, &value_v4, targets) {
                if let Some(identity) = kernel_flow_purge_session_identity_for(key.proto, &value_v4) {
                    matched_sessions.insert(identity);
                }
            }
        }
    });
    if let Some(err) = iter_err {
        return (BTreeMap::new(), 0, Err(err.context("iterate kernel IPv6 flows map for targeted purge")));
    }
    if !matched_sessions.is_empty() {
        let iter_err = iterate_flows_v6(flows_map, |key, value| {
            let value_v4 = purge_view_v6(&value);
            if kernel_flow_matches_purge_targets(key.if_index, &value_v4, targets) {
                return;
            }
            if let Some(identity) = kernel_flow_purge_session_identity_for(key.proto, &value_v4) {
                if matched_sessions.contains(&identity) {
                    stale.push(StaleKernelFlowV6 { key, value });
                }
            }
        });
        if let Some(err) = iter_err {
            return (BTreeMap::new(), 0, Err(err.context("iterate kernel IPv6 flows map for scoped session purge")));
        }
    }
    let mut deleted = 0;
    let mut delete_errs = Vec::new();
    // Reply entries first, then fronts, as for IPv4.
    for front in [false, true] {
        for item in stale.iter().filter(|item| (item.value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0) == front) {
            let (item_deleted, result) = delete_kernel_flow_session_v6_with_error(flows_map, nat, item, &mut corrections, false);
            deleted += item_deleted;
            if let Err(err) = result {
                delete_errs.push(err);
            }
        }
    }
    (corrections, deleted, join_errors(delete_errs))
}

/// Go `orderKernelFlowPurgeCandidates`: reply entries before front entries.
pub fn order_kernel_flow_purge_candidates(stale: Vec<StaleKernelFlow>) -> Vec<StaleKernelFlow> {
    if stale.len() < 2 {
        return stale;
    }
    let (fronts, replies): (Vec<_>, Vec<_>) = stale.into_iter().partition(|item| item.value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0);
    replies.into_iter().chain(fronts).collect()
}

// ---- the embedded object and its pieces ----

/// Go `loadEmbeddedKernelCollectionSpec`: the embedded object with the
/// load-time setting and, where the kernel has it, the coarse clock.
pub fn load_embedded_kernel_collection_spec(enable_traffic_stats: bool) -> Result<CollectionSpec> {
    load_kernel_collection_spec_from_bytes(EMBEDDED_FORWARD_TC_OBJECT, enable_traffic_stats)
}

/// `loadEmbeddedKernelCollectionSpec` for the given object bytes (tests
/// load the object from disk).
pub fn load_kernel_collection_spec_from_bytes(object: &[u8], enable_traffic_stats: bool) -> Result<CollectionSpec> {
    if object.is_empty() {
        return Err(anyhow!("embedded tc eBPF object is empty; build {KERNEL_TC_OBJECT_NAME} before compiling"));
    }
    let mut spec =
        CollectionSpec::from_bytes(object).map_err(|err| anyhow::Error::from(err).context("load embedded tc eBPF object"))?;
    spec.set_kernel_load_settings(enable_traffic_stats).map_err(|err| anyhow::Error::from(err).context("embedded tc eBPF object"))?;
    if kernel_coarse_clock_supported() {
        spec.use_coarse_clock();
    }
    Ok(spec)
}

/// Go `kernelCoarseClockSupported` (kernel_tc_clock_linux.go, group 3b-2;
/// a probe over veer-ebpf, probed once): the kernel has
/// bpf_ktime_get_coarse_ns for tc programs (5.11+).
pub fn kernel_coarse_clock_supported() -> bool {
    const FN_KTIME_GET_COARSE_NS: i32 = 160;
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        veer_ebpf::features::have_program_helper(veer_ebpf::ProgramType::SCHED_CLS, FN_KTIME_GET_COARSE_NS).is_ok()
    })
}

/// Go `kernelCollectionSpecSupportsIPv6`.
pub fn kernel_collection_spec_supports_ipv6(spec: Option<&CollectionSpec>) -> bool {
    let Some(spec) = spec else { return false };
    spec.maps.contains_key(names::RULES_V6) && spec.maps.contains_key(names::FLOWS_V6) && spec.maps.contains_key(names::NAT_PORTS_V6)
}

/// Go `kernelPreparedRulesIncludeIPv6`.
pub fn kernel_prepared_rules_include_ipv6(items: &[PreparedKernelRule]) -> bool {
    items.iter().any(|item| kernel_prepared_rule_family(item) == IP_FAMILY_IPV6)
}

/// Go `kernelAttachmentProgramsForPreparedRules`.
pub fn kernel_attachment_programs_for_prepared_rules<'a>(
    coll: Option<&'a Collection>,
    prepared: &[PreparedKernelRule],
    mut mode: KernelTCAttachmentProgramMode,
    force_dispatch_v4: bool,
) -> KernelAttachmentPrograms<'a> {
    let legacy = KernelAttachmentPrograms { mode: KernelTCAttachmentProgramMode::Legacy, ..Default::default() };
    let Ok(pieces) = lookup_kernel_collection_pieces(coll) else { return legacy };
    if matches!(mode, KernelTCAttachmentProgramMode::DispatchV4 | KernelTCAttachmentProgramMode::PipelineV4)
        && !prepared_kernel_rules_use_dispatch_v4(prepared, force_dispatch_v4)
    {
        mode = KernelTCAttachmentProgramMode::Legacy;
    }
    kernel_attachment_programs_from_pieces(&pieces, kernel_prepared_rules_include_ipv6(prepared), mode)
}

/// Go `kernelAttachmentProgramsFromPieces`.
pub fn kernel_attachment_programs_from_pieces<'a>(
    pieces: &KernelCollectionPieces<'a>,
    include_ipv6: bool,
    mode: KernelTCAttachmentProgramMode,
) -> KernelAttachmentPrograms<'a> {
    let mut programs = KernelAttachmentPrograms {
        forward_prog: pieces.forward_prog,
        reply_prog: pieces.reply_prog,
        mode: KernelTCAttachmentProgramMode::Legacy,
        ..Default::default()
    };
    if include_ipv6 {
        programs.forward_prog_v6 = pieces.forward_prog_v6;
        programs.reply_prog_v6 = pieces.reply_prog_v6;
    }
    if mode == KernelTCAttachmentProgramMode::DispatchV4 && kernel_collection_pieces_support_dispatch_v4(pieces) {
        programs.forward_prog = pieces.forward_dispatch_prog;
        programs.reply_prog = pieces.reply_dispatch_prog;
        programs.mode = KernelTCAttachmentProgramMode::DispatchV4;
    }
    if mode == KernelTCAttachmentProgramMode::PipelineV4 && kernel_collection_pieces_support_plugin_pipeline_v4(pieces) {
        programs.forward_prog = pieces.forward_pipeline_prog;
        programs.reply_prog = pieces.reply_pipeline_prog;
        programs.forward_egress_prog = pieces.forward_egress_pipeline_prog;
        programs.reply_egress_prog = pieces.reply_egress_pipeline_prog;
        programs.forward_prog_v6 = pieces.forward_pipeline_prog_v6;
        programs.reply_prog_v6 = pieces.reply_pipeline_prog_v6;
        programs.forward_egress_prog_v6 = pieces.forward_egress_pipeline_prog_v6;
        programs.reply_egress_prog_v6 = pieces.reply_egress_pipeline_prog_v6;
        programs.mode = KernelTCAttachmentProgramMode::PipelineV4;
    }
    programs
}

/// Go `kernelCollectionPiecesSupportDispatchV4`.
pub fn kernel_collection_pieces_support_dispatch_v4(pieces: &KernelCollectionPieces<'_>) -> bool {
    pieces.forward_dispatch_prog.is_some()
        && pieces.forward_transparent_prog.is_some()
        && pieces.forward_full_nat_prog.is_some()
        && pieces.forward_egress_nat_prog.is_some()
        && pieces.reply_dispatch_prog.is_some()
        && pieces.reply_transparent_prog.is_some()
        && pieces.reply_full_nat_prog.is_some()
        && pieces.prog_chain_v4.is_some()
}

/// Go `kernelCollectionPiecesSupportPluginPipelineV4`.
pub fn kernel_collection_pieces_support_plugin_pipeline_v4(pieces: &KernelCollectionPieces<'_>) -> bool {
    let programs = [
        pieces.forward_pipeline_prog,
        pieces.forward_egress_pipeline_prog,
        pieces.forward_pipeline_prog_v6,
        pieces.forward_egress_pipeline_prog_v6,
        pieces.forward_core_prog,
        pieces.forward_plugin_continue_prog,
        pieces.forward_plugin_post_lookup_prog,
        pieces.forward_plugin_post_apply_prog,
        pieces.reply_pipeline_prog,
        pieces.reply_egress_pipeline_prog,
        pieces.reply_pipeline_prog_v6,
        pieces.reply_egress_pipeline_prog_v6,
        pieces.reply_core_prog,
        pieces.reply_plugin_continue_prog,
        pieces.reply_plugin_post_reply_prog,
        pieces.reply_plugin_post_apply_prog,
    ];
    let maps = [
        pieces.dispatch_scratch_v4,
        pieces.dispatch_scratch_v6,
        pieces.plugin_hooks_v4,
        pieces.plugin_config_v4,
        pieces.plugin_interfaces_v4,
        pieces.plugin_ctx_v4,
        pieces.plugin_ctx_v6,
        pieces.plugin_metrics,
        pieces.packet_metadata_generation_v4,
        pieces.packet_metadata_generation_v6,
        pieces.packet_metadata_v4,
        pieces.packet_metadata_v6,
    ];
    kernel_collection_pieces_support_dispatch_v4(pieces) && programs.iter().all(Option::is_some) && maps.iter().all(Option::is_some)
}

/// Go `kernelCollectionPiecesSupportFullNATSplitV4`.
pub fn kernel_collection_pieces_support_full_nat_split_v4(pieces: &KernelCollectionPieces<'_>) -> bool {
    pieces.forward_full_nat_existing_prog.is_some() && pieces.forward_full_nat_new_prog.is_some()
}

/// Go `configureTCKernelProgramChain`: the tail-call targets of
/// tc_prog_chain_v4 (with the plugin pipeline slots when it is on) and of
/// the egress NAT, ICMP error and fragment chains. The installs are
/// veer-ebpf's `chains::configure_tc`.
pub fn configure_tc_kernel_program_chain(coll: &Collection, pieces: &KernelCollectionPieces<'_>, plugin_pipeline: bool) -> Result<()> {
    if !kernel_collection_pieces_support_dispatch_v4(pieces) {
        return Err(anyhow!("tc object is missing IPv4 dispatcher chain pieces"));
    }
    if plugin_pipeline && !kernel_collection_pieces_support_plugin_pipeline_v4(pieces) {
        return Err(anyhow!("tc object is missing IPv4 plugin pipeline pieces"));
    }
    veer_ebpf::chains::configure_tc(coll, plugin_pipeline)?;
    Ok(())
}

/// Go `configureTCFlowMigrationState`.
pub fn configure_tc_flow_migration_state(pieces: &KernelCollectionPieces<'_>, flags: u32) -> Result<()> {
    let Some(state) = pieces.flow_migration_state else {
        return Err(anyhow!("kernel object is missing tc flow migration state map"));
    };
    state.put(&0u32, &flags).map_err(|err| anyhow::Error::from(err).context("update tc flow migration state"))
}

/// Go `tcEffectiveOldFlowMigrationFlagsFromRuntimeMapRefs`: the flags the
/// state map holds, else what the old banks hold.
pub fn tc_effective_old_flow_migration_flags_from_runtime_map_refs(refs: &KernelRuntimeMapRefs<'_>) -> Result<u32> {
    let (flags, ok) =
        lookup_kernel_flow_migration_state_flags(refs.tc_flow_migration_state).map_err(|err| err.context("lookup tc flow migration state"))?;
    if ok {
        return Ok(flags & (TC_FLOW_MIGRATION_FLAG_V4_OLD | TC_FLOW_MIGRATION_FLAG_V6_OLD));
    }
    tc_old_flow_migration_flags_from_runtime_map_refs(refs)
}

/// Go `tcOldFlowMigrationFlagsFromRuntimeMapRefs`: a flag for each old bank
/// that holds flows.
pub fn tc_old_flow_migration_flags_from_runtime_map_refs(refs: &KernelRuntimeMapRefs<'_>) -> Result<u32> {
    let mut flags = 0;
    if let Some(old) = refs.flows_old_v4 {
        let count = count_kernel_flow_map_entries(old).map_err(|err| err.context("count old tc IPv4 flows"))?;
        if count > 0 {
            flags |= TC_FLOW_MIGRATION_FLAG_V4_OLD;
        }
    }
    if let Some(old) = refs.flows_old_v6 {
        let count = count_kernel_flow_map_entries_v6(old).map_err(|err| err.context("count old tc IPv6 flows"))?;
        if count > 0 {
            flags |= TC_FLOW_MIGRATION_FLAG_V6_OLD;
        }
    }
    Ok(flags)
}

/// Go `configureKernelAttachmentPrograms`: the attach programs for the
/// prepared rules, with the dispatcher chains installed when they need
/// them.
pub fn configure_kernel_attachment_programs<'a>(
    coll: &'a Collection,
    pieces: &KernelCollectionPieces<'a>,
    prepared: &[PreparedKernelRule],
    force_dispatch_v4: bool,
) -> Result<KernelAttachmentPrograms<'a>> {
    let include_ipv6 = kernel_prepared_rules_include_ipv6(prepared);
    let programs = kernel_attachment_programs_from_pieces(pieces, include_ipv6, KernelTCAttachmentProgramMode::Legacy);
    if !prepared_kernel_rules_use_dispatch_v4(prepared, force_dispatch_v4) {
        return Ok(programs);
    }
    if !kernel_collection_pieces_support_dispatch_v4(pieces) {
        return Err(anyhow!(
            "tc IPv4 dispatcher setup required for full-nat/egress/plugin pipeline rules, but dispatcher chain pieces are unavailable"
        ));
    }
    if force_dispatch_v4 && !kernel_collection_pieces_support_plugin_pipeline_v4(pieces) {
        return Err(anyhow!("tc IPv4 plugin pipeline setup required, but plugin pipeline pieces are unavailable"));
    }
    configure_tc_kernel_program_chain(coll, pieces, force_dispatch_v4).map_err(|err| err.context("tc IPv4 dispatcher setup failed"))?;
    let mode = if force_dispatch_v4 { KernelTCAttachmentProgramMode::PipelineV4 } else { KernelTCAttachmentProgramMode::DispatchV4 };
    Ok(kernel_attachment_programs_from_pieces(pieces, include_ipv6, mode))
}

/// Go `validateKernelCollectionSpec`: the programs and maps the runtime
/// needs, as complete sets, and the map ABI contracts.
pub fn validate_kernel_collection_spec(spec: Option<&CollectionSpec>) -> Result<()> {
    let Some(spec) = spec else { return Err(anyhow!("embedded tc eBPF object is missing")) };
    let has_prog = |name: &str| spec.programs.contains_key(name);
    let has_map = |name: &str| spec.maps.contains_key(name);
    for name in [KERNEL_FORWARD_PROGRAM_NAME, KERNEL_REPLY_PROGRAM_NAME] {
        if !has_prog(name) {
            return Err(anyhow!("embedded tc eBPF object is missing program {}", quote(name)));
        }
    }
    for name in [
        KERNEL_RULES_MAP_NAME,
        KERNEL_FLOWS_MAP_NAME,
        KERNEL_NAT_PORTS_MAP_NAME,
        KERNEL_IF_PARENT_MAP_NAME,
        KERNEL_LOCAL_IPV4_MAP_NAME,
        KERNEL_LOCAL_MAC_MAP_NAME,
        KERNEL_NAT_CONFIG_MAP_NAME,
        KERNEL_STATS_MAP_NAME,
        KERNEL_OCCUPANCY_MAP_NAME,
        KERNEL_TC_FLOWS_OLD_MAP_NAME_V4,
        KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
        KERNEL_TC_FLOWS_OLD_MAP_NAME_V6,
        KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
        names::NAT_PEERS_V4,
        KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4,
        KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6,
        KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME,
    ] {
        if !has_map(name) {
            return Err(anyhow!("embedded tc eBPF object is missing map {}", quote(name)));
        }
    }
    let dispatch_programs = [
        KERNEL_FORWARD_DISPATCH_PROGRAM_NAME,
        KERNEL_FORWARD_PIPELINE_PROGRAM_NAME,
        KERNEL_FORWARD_EGRESS_PIPELINE_PROGRAM_NAME,
        KERNEL_FORWARD_PIPELINE_PROGRAM_NAME_V6,
        KERNEL_FORWARD_EGRESS_PIPELINE_PROGRAM_NAME_V6,
        KERNEL_FORWARD_CORE_PROGRAM_NAME,
        KERNEL_FORWARD_PLUGIN_CONTINUE_PROGRAM_NAME,
        KERNEL_FORWARD_PLUGIN_POST_LOOKUP_PROGRAM_NAME,
        KERNEL_FORWARD_PLUGIN_POST_APPLY_PROGRAM_NAME,
        KERNEL_REPLY_PIPELINE_PROGRAM_NAME,
        KERNEL_REPLY_EGRESS_PIPELINE_PROGRAM_NAME,
        KERNEL_REPLY_PIPELINE_PROGRAM_NAME_V6,
        KERNEL_REPLY_EGRESS_PIPELINE_PROGRAM_NAME_V6,
        KERNEL_REPLY_CORE_PROGRAM_NAME,
        KERNEL_REPLY_PLUGIN_CONTINUE_PROGRAM_NAME,
        KERNEL_REPLY_PLUGIN_POST_REPLY_PROGRAM_NAME,
        KERNEL_REPLY_PLUGIN_POST_APPLY_PROGRAM_NAME,
        KERNEL_FORWARD_TRANSPARENT_PROGRAM_NAME,
        KERNEL_FORWARD_FULL_NAT_PROGRAM_NAME,
        KERNEL_FORWARD_FULL_NAT_EXISTING_PROGRAM_NAME,
        KERNEL_FORWARD_FULL_NAT_NEW_PROGRAM_NAME,
        KERNEL_FORWARD_EGRESS_NAT_PROGRAM_NAME,
        KERNEL_REPLY_DISPATCH_PROGRAM_NAME,
        KERNEL_REPLY_TRANSPARENT_PROGRAM_NAME,
        KERNEL_REPLY_FULL_NAT_PROGRAM_NAME,
    ];
    let dispatch_maps = [
        KERNEL_TC_PROGRAM_CHAIN_MAP_NAME,
        KERNEL_TC_DISPATCH_SCRATCH_MAP_NAME,
        KERNEL_TC_DISPATCH_SCRATCH_MAP_NAME_V6,
        KERNEL_TC_PLUGIN_CONFIG_MAP_NAME,
        KERNEL_TC_PLUGIN_INTERFACES_MAP_NAME,
        KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME,
        KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME_V6,
        KERNEL_TC_PLUGIN_METRICS_MAP_NAME,
        KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V4,
        KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V6,
        KERNEL_TC_PACKET_METADATA_MAP_NAME_V4,
        KERNEL_TC_PACKET_METADATA_MAP_NAME_V6,
    ];
    if dispatch_programs.iter().any(|name| has_prog(name)) || dispatch_maps.iter().any(|name| has_map(name)) {
        for name in [
            KERNEL_FORWARD_DISPATCH_PROGRAM_NAME,
            KERNEL_FORWARD_TRANSPARENT_PROGRAM_NAME,
            KERNEL_FORWARD_FULL_NAT_PROGRAM_NAME,
            KERNEL_FORWARD_EGRESS_NAT_PROGRAM_NAME,
            KERNEL_FORWARD_EGRESS_NAT_NEW_PROGRAM_NAME,
            KERNEL_REPLY_DISPATCH_PROGRAM_NAME,
            KERNEL_REPLY_TRANSPARENT_PROGRAM_NAME,
            KERNEL_REPLY_FULL_NAT_PROGRAM_NAME,
        ] {
            if !has_prog(name) {
                return Err(anyhow!("embedded tc eBPF object has incomplete IPv4 dispatcher set: missing program {}", quote(name)));
            }
        }
        for name in [KERNEL_TC_PROGRAM_CHAIN_MAP_NAME, KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME] {
            if !has_map(name) {
                return Err(anyhow!("embedded tc eBPF object has incomplete IPv4 dispatcher set: missing map {}", quote(name)));
            }
        }
        let chain = &spec.maps[KERNEL_TC_PROGRAM_CHAIN_MAP_NAME];
        if chain.map_type != MapType::PROGRAM_ARRAY || chain.max_entries < TC_PROGRAM_CHAIN_V4_MAX_ENTRIES {
            return Err(anyhow!(
                "embedded tc eBPF object has incompatible map {}: type={} max_entries={}, want program array with at least {} entries",
                quote(KERNEL_TC_PROGRAM_CHAIN_MAP_NAME),
                chain.map_type,
                chain.max_entries,
                TC_PROGRAM_CHAIN_V4_MAX_ENTRIES
            ));
        }
    }
    let pipeline_programs = &dispatch_programs[1..17];
    let pipeline_maps = [
        KERNEL_TC_PLUGIN_CONFIG_MAP_NAME,
        KERNEL_TC_DISPATCH_SCRATCH_MAP_NAME,
        KERNEL_TC_DISPATCH_SCRATCH_MAP_NAME_V6,
        KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME,
        KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME_V6,
        KERNEL_TC_PLUGIN_INTERFACES_MAP_NAME,
        KERNEL_TC_PLUGIN_METRICS_MAP_NAME,
        KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V4,
        KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V6,
        KERNEL_TC_PACKET_METADATA_MAP_NAME_V4,
        KERNEL_TC_PACKET_METADATA_MAP_NAME_V6,
    ];
    if pipeline_programs.iter().any(|name| has_prog(name)) || pipeline_maps.iter().any(|name| has_map(name)) {
        for name in pipeline_programs {
            if !has_prog(name) {
                return Err(anyhow!("embedded tc eBPF object has incomplete plugin pipeline set: missing program {}", quote(name)));
            }
        }
        match spec.maps.get(KERNEL_TC_PLUGIN_HOOKS_MAP_NAME) {
            Some(hooks) if hooks.map_type == MapType::PROGRAM_ARRAY && hooks.max_entries >= TC_PLUGIN_HOOK_SLOTS => {}
            _ => {
                return Err(anyhow!(
                    "embedded tc eBPF object needs program array {} with {} hook slots",
                    quote(KERNEL_TC_PLUGIN_HOOKS_MAP_NAME),
                    TC_PLUGIN_HOOK_SLOTS
                ))
            }
        }
        match spec.maps.get(KERNEL_TC_PLUGIN_CONFIG_MAP_NAME) {
            None => {
                return Err(anyhow!(
                    "embedded tc eBPF object has incomplete IPv4 plugin pipeline set: missing map {}",
                    quote(KERNEL_TC_PLUGIN_CONFIG_MAP_NAME)
                ))
            }
            Some(config) if config.max_entries < KERNEL_TC_PLUGIN_CONFIG_ENTRIES => {
                return Err(anyhow!(
                    "embedded tc eBPF object map {} has {} entries, want header plus two banks ({})",
                    quote(KERNEL_TC_PLUGIN_CONFIG_MAP_NAME),
                    config.max_entries,
                    KERNEL_TC_PLUGIN_CONFIG_ENTRIES
                ))
            }
            Some(_) => {}
        }
        for (name, label) in [
            (KERNEL_TC_DISPATCH_SCRATCH_MAP_NAME, "plugin pipeline"),
            (KERNEL_TC_DISPATCH_SCRATCH_MAP_NAME_V6, "plugin pipeline"),
            (KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME, "IPv4 plugin pipeline"),
            (KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME_V6, "plugin pipeline"),
        ] {
            if !has_map(name) {
                return Err(anyhow!("embedded tc eBPF object has incomplete {label} set: missing map {}", quote(name)));
            }
        }
        for (names_list, value_size, min_entries) in [
            ([KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V4, KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V6], 8, 1),
            ([KERNEL_TC_PACKET_METADATA_MAP_NAME_V4, KERNEL_TC_PACKET_METADATA_MAP_NAME_V6], 80, PLUGIN_PACKET_METADATA_NAMESPACE_LIMIT),
        ] {
            for name in names_list {
                let Some(m) = spec.maps.get(name) else {
                    return Err(anyhow!("embedded tc eBPF object has incomplete plugin pipeline set: missing map {}", quote(name)));
                };
                if m.map_type != MapType::PER_CPU_ARRAY || m.key_size != 4 || m.value_size != value_size || m.max_entries < min_entries {
                    return Err(anyhow!(
                        "embedded tc eBPF object has incompatible map {}: type={} key_size={} value_size={} max_entries={}",
                        quote(name),
                        m.map_type,
                        m.key_size,
                        m.value_size,
                        m.max_entries
                    ));
                }
            }
        }
        if !has_map(KERNEL_TC_PLUGIN_INTERFACES_MAP_NAME) {
            return Err(anyhow!(
                "embedded tc eBPF object has incomplete plugin pipeline set: missing map {}",
                quote(KERNEL_TC_PLUGIN_INTERFACES_MAP_NAME)
            ));
        }
        let Some(metrics) = spec.maps.get(KERNEL_TC_PLUGIN_METRICS_MAP_NAME) else {
            return Err(anyhow!(
                "embedded tc eBPF object has incomplete plugin pipeline set: missing map {}",
                quote(KERNEL_TC_PLUGIN_METRICS_MAP_NAME)
            ));
        };
        if metrics.map_type != MapType::PER_CPU_ARRAY || metrics.max_entries < TC_PLUGIN_METRIC_MAX_ENTRIES || metrics.value_size != 64 {
            return Err(anyhow!(
                "embedded tc eBPF object has incompatible map {}: type={} value_size={} max_entries={}, want per-CPU array with 64-byte values and at least {} entries",
                quote(KERNEL_TC_PLUGIN_METRICS_MAP_NAME),
                metrics.map_type,
                metrics.value_size,
                metrics.max_entries,
                TC_PLUGIN_METRIC_MAX_ENTRIES
            ));
        }
    }
    if has_prog(KERNEL_FORWARD_FULL_NAT_EXISTING_PROGRAM_NAME) || has_prog(KERNEL_FORWARD_FULL_NAT_NEW_PROGRAM_NAME) {
        for name in [KERNEL_FORWARD_FULL_NAT_EXISTING_PROGRAM_NAME, KERNEL_FORWARD_FULL_NAT_NEW_PROGRAM_NAME] {
            if !has_prog(name) {
                return Err(anyhow!("embedded tc eBPF object has incomplete IPv4 full-nat split set: missing program {}", quote(name)));
            }
        }
    }
    let (has_rules_v6, has_flows_v6, has_nat_v6) = (has_map(names::RULES_V6), has_map(names::FLOWS_V6), has_map(names::NAT_PORTS_V6));
    if has_rules_v6 || has_flows_v6 || has_nat_v6 {
        for (present, name) in [(has_rules_v6, names::RULES_V6), (has_flows_v6, names::FLOWS_V6), (has_nat_v6, names::NAT_PORTS_V6)] {
            if !present {
                return Err(anyhow!("embedded tc eBPF object has incomplete IPv6 map set: missing map {}", quote(name)));
            }
        }
        for name in [KERNEL_FORWARD_PROGRAM_NAME_V6, KERNEL_REPLY_PROGRAM_NAME_V6] {
            if !has_prog(name) {
                return Err(anyhow!("embedded tc eBPF object is missing program {}", quote(name)));
            }
        }
    }
    validate_present_kernel_map_abi_contracts(spec, "tc", &tc_kernel_map_abi_contracts())
}

/// Go `lookupKernelCollectionPieces`: the collection's programs and maps,
/// checked for complete sets.
pub fn lookup_kernel_collection_pieces(coll: Option<&Collection>) -> Result<KernelCollectionPieces<'_>> {
    let Some(coll) = coll else { return Err(anyhow!("kernel object is missing")) };
    let prog = |name: &str| coll.programs.get(name);
    let map = |name: &str| coll.maps.get(name);
    let pieces = KernelCollectionPieces {
        flow_cache_state: map(KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME),
        forward_prog: prog(KERNEL_FORWARD_PROGRAM_NAME),
        reply_prog: prog(KERNEL_REPLY_PROGRAM_NAME),
        forward_prog_v6: prog(KERNEL_FORWARD_PROGRAM_NAME_V6),
        reply_prog_v6: prog(KERNEL_REPLY_PROGRAM_NAME_V6),
        forward_dispatch_prog: prog(KERNEL_FORWARD_DISPATCH_PROGRAM_NAME),
        forward_pipeline_prog: prog(KERNEL_FORWARD_PIPELINE_PROGRAM_NAME),
        forward_egress_pipeline_prog: prog(KERNEL_FORWARD_EGRESS_PIPELINE_PROGRAM_NAME),
        forward_pipeline_prog_v6: prog(KERNEL_FORWARD_PIPELINE_PROGRAM_NAME_V6),
        forward_egress_pipeline_prog_v6: prog(KERNEL_FORWARD_EGRESS_PIPELINE_PROGRAM_NAME_V6),
        forward_core_prog: prog(KERNEL_FORWARD_CORE_PROGRAM_NAME),
        forward_plugin_continue_prog: prog(KERNEL_FORWARD_PLUGIN_CONTINUE_PROGRAM_NAME),
        forward_plugin_post_lookup_prog: prog(KERNEL_FORWARD_PLUGIN_POST_LOOKUP_PROGRAM_NAME),
        forward_plugin_post_apply_prog: prog(KERNEL_FORWARD_PLUGIN_POST_APPLY_PROGRAM_NAME),
        forward_transparent_prog: prog(KERNEL_FORWARD_TRANSPARENT_PROGRAM_NAME),
        forward_full_nat_prog: prog(KERNEL_FORWARD_FULL_NAT_PROGRAM_NAME),
        forward_full_nat_existing_prog: prog(KERNEL_FORWARD_FULL_NAT_EXISTING_PROGRAM_NAME),
        forward_full_nat_new_prog: prog(KERNEL_FORWARD_FULL_NAT_NEW_PROGRAM_NAME),
        forward_egress_nat_prog: prog(KERNEL_FORWARD_EGRESS_NAT_PROGRAM_NAME),
        reply_dispatch_prog: prog(KERNEL_REPLY_DISPATCH_PROGRAM_NAME),
        reply_pipeline_prog: prog(KERNEL_REPLY_PIPELINE_PROGRAM_NAME),
        reply_egress_pipeline_prog: prog(KERNEL_REPLY_EGRESS_PIPELINE_PROGRAM_NAME),
        reply_pipeline_prog_v6: prog(KERNEL_REPLY_PIPELINE_PROGRAM_NAME_V6),
        reply_egress_pipeline_prog_v6: prog(KERNEL_REPLY_EGRESS_PIPELINE_PROGRAM_NAME_V6),
        reply_core_prog: prog(KERNEL_REPLY_CORE_PROGRAM_NAME),
        reply_plugin_continue_prog: prog(KERNEL_REPLY_PLUGIN_CONTINUE_PROGRAM_NAME),
        reply_plugin_post_reply_prog: prog(KERNEL_REPLY_PLUGIN_POST_REPLY_PROGRAM_NAME),
        reply_plugin_post_apply_prog: prog(KERNEL_REPLY_PLUGIN_POST_APPLY_PROGRAM_NAME),
        reply_transparent_prog: prog(KERNEL_REPLY_TRANSPARENT_PROGRAM_NAME),
        reply_full_nat_prog: prog(KERNEL_REPLY_FULL_NAT_PROGRAM_NAME),
        prog_chain_v4: map(KERNEL_TC_PROGRAM_CHAIN_MAP_NAME),
        icmp_error_chain_v4: map(KERNEL_TC_ICMP_ERROR_CHAIN_MAP_NAME),
        icmp_error_forward_prog: prog(KERNEL_ICMP_ERROR_FORWARD_PROGRAM_NAME),
        icmp_error_reply_prog: prog(KERNEL_ICMP_ERROR_REPLY_PROGRAM_NAME),
        fragment_chain_v4: map(KERNEL_TC_FRAGMENT_CHAIN_MAP_NAME),
        fragment_forward_prog: prog(KERNEL_FRAGMENT_FORWARD_PROGRAM_NAME),
        fragment_reply_prog: prog(KERNEL_FRAGMENT_REPLY_PROGRAM_NAME),
        egress_nat_new_chain_v4: map(KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME),
        forward_egress_nat_new_prog: prog(KERNEL_FORWARD_EGRESS_NAT_NEW_PROGRAM_NAME),
        plugin_hooks_v4: map(KERNEL_TC_PLUGIN_HOOKS_MAP_NAME),
        plugin_config_v4: map(KERNEL_TC_PLUGIN_CONFIG_MAP_NAME),
        plugin_interfaces_v4: map(KERNEL_TC_PLUGIN_INTERFACES_MAP_NAME),
        dispatch_scratch_v4: map(KERNEL_TC_DISPATCH_SCRATCH_MAP_NAME),
        dispatch_scratch_v6: map(KERNEL_TC_DISPATCH_SCRATCH_MAP_NAME_V6),
        plugin_ctx_v4: map(KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME),
        plugin_ctx_v6: map(KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME_V6),
        plugin_metrics: map(KERNEL_TC_PLUGIN_METRICS_MAP_NAME),
        packet_metadata_generation_v4: map(KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V4),
        packet_metadata_generation_v6: map(KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V6),
        packet_metadata_v4: map(KERNEL_TC_PACKET_METADATA_MAP_NAME_V4),
        packet_metadata_v6: map(KERNEL_TC_PACKET_METADATA_MAP_NAME_V6),
        rules_v4: map(names::RULES_V4),
        rules_v6: map(names::RULES_V6),
        flows_v4: map(names::FLOWS_V4),
        flows_v6: map(names::FLOWS_V6),
        flows_old_v4: map(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4),
        flows_old_v6: map(KERNEL_TC_FLOWS_OLD_MAP_NAME_V6),
        nat_v4: map(names::NAT_PORTS_V4),
        nat_v6: map(names::NAT_PORTS_V6),
        nat_old_v4: map(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4),
        nat_old_v6: map(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6),
        flow_migration_state: map(KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME),
        local_macs: map(KERNEL_LOCAL_MAC_MAP_NAME),
    };
    if pieces.forward_prog.is_none()
        || pieces.reply_prog.is_none()
        || pieces.rules_v4.is_none()
        || pieces.flows_v4.is_none()
        || pieces.flows_old_v4.is_none()
        || pieces.nat_v4.is_none()
        || pieces.nat_old_v4.is_none()
        || pieces.flow_migration_state.is_none()
        || pieces.local_macs.is_none()
    {
        return Err(anyhow!("kernel object is missing required programs or maps"));
    }
    let any_program = |programs: &[Option<&Program>]| programs.iter().any(Option::is_some);
    let any_map = |maps: &[Option<&Map>]| maps.iter().any(Option::is_some);
    let has_any_dispatch_v4 = any_program(&[
        pieces.forward_dispatch_prog,
        pieces.forward_pipeline_prog,
        pieces.forward_egress_pipeline_prog,
        pieces.forward_core_prog,
        pieces.forward_plugin_continue_prog,
        pieces.forward_plugin_post_lookup_prog,
        pieces.forward_plugin_post_apply_prog,
        pieces.reply_pipeline_prog,
        pieces.reply_egress_pipeline_prog,
        pieces.reply_core_prog,
        pieces.reply_plugin_continue_prog,
        pieces.reply_plugin_post_reply_prog,
        pieces.reply_plugin_post_apply_prog,
        pieces.forward_transparent_prog,
        pieces.forward_full_nat_prog,
        pieces.forward_full_nat_existing_prog,
        pieces.forward_full_nat_new_prog,
        pieces.forward_egress_nat_prog,
        pieces.reply_dispatch_prog,
        pieces.reply_transparent_prog,
        pieces.reply_full_nat_prog,
    ]) || any_map(&[
        pieces.prog_chain_v4,
        pieces.dispatch_scratch_v4,
        pieces.plugin_config_v4,
        pieces.plugin_interfaces_v4,
        pieces.plugin_ctx_v4,
        pieces.plugin_ctx_v6,
        pieces.plugin_metrics,
        pieces.packet_metadata_generation_v4,
        pieces.packet_metadata_generation_v6,
        pieces.packet_metadata_v4,
        pieces.packet_metadata_v6,
    ]);
    if has_any_dispatch_v4 && !kernel_collection_pieces_support_dispatch_v4(&pieces) {
        return Err(anyhow!("kernel object has incomplete IPv4 dispatcher set"));
    }
    let has_any_plugin_pipeline_v4 = any_program(&[
        pieces.forward_pipeline_prog,
        pieces.forward_egress_pipeline_prog,
        pieces.forward_pipeline_prog_v6,
        pieces.forward_egress_pipeline_prog_v6,
        pieces.forward_core_prog,
        pieces.forward_plugin_continue_prog,
        pieces.forward_plugin_post_lookup_prog,
        pieces.forward_plugin_post_apply_prog,
        pieces.reply_pipeline_prog,
        pieces.reply_egress_pipeline_prog,
        pieces.reply_pipeline_prog_v6,
        pieces.reply_egress_pipeline_prog_v6,
        pieces.reply_core_prog,
        pieces.reply_plugin_continue_prog,
        pieces.reply_plugin_post_reply_prog,
        pieces.reply_plugin_post_apply_prog,
    ]) || any_map(&[
        pieces.plugin_config_v4,
        pieces.plugin_interfaces_v4,
        pieces.dispatch_scratch_v4,
        pieces.dispatch_scratch_v6,
        pieces.plugin_ctx_v4,
        pieces.plugin_ctx_v6,
        pieces.plugin_metrics,
        pieces.packet_metadata_generation_v4,
        pieces.packet_metadata_generation_v6,
        pieces.packet_metadata_v4,
        pieces.packet_metadata_v6,
    ]);
    if has_any_plugin_pipeline_v4 && !kernel_collection_pieces_support_plugin_pipeline_v4(&pieces) {
        return Err(anyhow!("kernel object has incomplete plugin pipeline set"));
    }
    if (pieces.forward_full_nat_existing_prog.is_some() || pieces.forward_full_nat_new_prog.is_some())
        && !kernel_collection_pieces_support_full_nat_split_v4(&pieces)
    {
        return Err(anyhow!("kernel object has incomplete IPv4 full-nat split set"));
    }
    let has_any_v6 = pieces.rules_v6.is_some() || pieces.flows_v6.is_some() || pieces.nat_v6.is_some();
    if has_any_v6 {
        if pieces.rules_v6.is_none()
            || pieces.flows_v6.is_none()
            || pieces.nat_v6.is_none()
            || pieces.flows_old_v6.is_none()
            || pieces.nat_old_v6.is_none()
        {
            return Err(anyhow!("kernel object has incomplete IPv6 map set"));
        }
        if pieces.forward_prog_v6.is_none() || pieces.reply_prog_v6.is_none() {
            return Err(anyhow!("kernel object has incomplete IPv6 program set"));
        }
    } else if pieces.flows_old_v6.is_none() || pieces.nat_old_v6.is_none() {
        return Err(anyhow!("kernel object is missing required IPv6 old-bank maps"));
    }
    Ok(pieces)
}

// ---- rule preparation ----

fn wrap(context: String) -> impl FnOnce(anyhow::Error) -> anyhow::Error {
    move |err| err.context(context)
}

/// Go `prepareKernelRule` / `prepareKernelRuleRef`: the map entries of one
/// rule, one per inbound link (a bridge expands to its member ports).
pub fn prepare_kernel_rule(ctx: &mut KernelPrepareContext, rule: &Rule) -> Result<Vec<PreparedKernelRule>> {
    let egress_passthrough = is_kernel_egress_nat_passthrough_rule(rule);
    let egress = is_kernel_egress_nat_rule(rule);
    if !egress_passthrough && !egress && !valid_forward_ports(rule.in_port, rule.out_port) {
        return Err(anyhow!("ports must be between 1 and 65535"));
    }
    let in_link = ctx.link_by_name(&rule.in_interface).map_err(wrap(format!("resolve inbound interface {}", quote(&rule.in_interface))))?;
    if rule.kernel_unavailable && egress {
        return prepare_kernel_egress_nat_drop_rule(rule, &in_link);
    }
    let out_link =
        ctx.link_by_name(&rule.out_interface).map_err(wrap(format!("resolve outbound interface {}", quote(&rule.out_interface))))?;
    if rule.id <= 0 || rule.id > u32::MAX as i64 {
        return Err(anyhow!("kernel dataplane requires a rule id in uint32 range"));
    }
    if egress_passthrough || egress {
        if !kernel_egress_protocol_supported(&rule.protocol) {
            return Err(anyhow!("kernel dataplane currently supports only single-protocol TCP/UDP/ICMP egress nat rules"));
        }
    } else if !kernel_protocol_supported(&rule.protocol) {
        return Err(anyhow!("kernel dataplane currently supports only single-protocol TCP/UDP rules"));
    }
    if egress_passthrough {
        return prepare_kernel_egress_nat_passthrough_rule(ctx, rule, &in_link, &out_link);
    }
    if egress {
        return prepare_kernel_egress_nat_rule(ctx, rule, &in_link, &out_link);
    }

    let spec = build_kernel_prepared_forward_rule_spec(rule, &mut |family: &str| -> Result<Option<IpAddr>> {
        if rule.transparent {
            return Ok(None);
        }
        let context = format!("resolve outbound nat ip on {}", quote(&rule.out_interface));
        if family == IP_FAMILY_IPV6 {
            let nat_ip = ctx.resolve_snat_ipv6(&out_link, &rule.out_ip, &rule.out_source_ip).map_err(wrap(context))?;
            return Ok(Some(nat_ip));
        }
        let nat_addr = ctx.resolve_snat_ipv4(&out_link, &rule.out_ip, &rule.out_source_ip).map_err(wrap(context))?;
        Ok(Some(IpAddr::V4(std::net::Ipv4Addr::from(nat_addr))))
    })?;
    let in_links =
        resolve_tc_inbound_links(&in_link).map_err(wrap(format!("resolve inbound kernel interfaces for {}", quote(&rule.in_interface))))?;
    let mut path = ctx
        .resolve_outbound_path(&out_link, rule, &spec.family)
        .map_err(wrap(format!("resolve outbound path on {}", quote(&rule.out_interface))))?;
    if let Some(held) = ctx.held_paths.get(&rule.id) {
        path = *held;
    }
    let (reply_if_indexes, reply_if_parents) = resolve_tc_reply_attachments(&out_link, path.out_if_index)
        .map_err(wrap(format!("resolve reply interfaces on {}", quote(&rule.out_interface))))?;
    if !rule.transparent {
        path.flags |= KERNEL_RULE_FLAG_FULL_NAT;
    }
    if ctx.enable_traffic_stats {
        path.flags |= KERNEL_RULE_FLAG_TRAFFIC_STATS;
    }

    let (in_addr, out_addr, nat_addr) = if spec.family == IP_FAMILY_IPV6 {
        (0, 0, 0)
    } else {
        let in_addr = spec.dst_addr.ipv4_uint32().map_err(wrap("prepare inbound IPv4 address".into()))?;
        let out_addr = spec.backend_addr.ipv4_uint32().map_err(wrap("prepare outbound IPv4 address".into()))?;
        let nat_addr = if rule.transparent {
            0
        } else {
            spec.nat_addr.ipv4_uint32().map_err(wrap("prepare outbound nat IPv4 address".into()))?
        };
        (in_addr, out_addr, nat_addr)
    };
    let mut prepared = Vec::with_capacity(in_links.len());
    for current_in_link in &in_links {
        let ingress_mac = if spec.dst_addr.is_zero() { egress_nat_ingress_local_mac(current_in_link) } else { [0; 6] };
        let mut item_reply_if_parents = reply_if_parents.clone();
        if let Some(mapping) = resolve_tc_bridge_parent_mapping(current_in_link) {
            item_reply_if_parents.push(mapping);
        }
        let index = current_in_link.attrs().index;
        prepared.push(PreparedKernelRule {
            rule: rule.clone(),
            in_if_index: index as i64,
            out_if_index: path.out_if_index,
            reply_if_indexes: reply_if_indexes.clone(),
            reply_if_parents: item_reply_if_parents,
            ingress_mac,
            spec: spec.clone(),
            key: TcRuleKeyV4 {
                if_index: index as u32,
                dst_addr: in_addr,
                dst_port: rule.in_port as u16,
                proto: kernel_rule_protocol(&rule.protocol),
                pad: 0,
            },
            value: TcRuleValueV4 {
                rule_id: rule.id as u32,
                backend_addr: out_addr,
                backend_port: rule.out_port as u16,
                flags: path.flags,
                out_if_index: path.out_if_index as u32,
                nat_addr,
                src_mac: path.src_mac,
                dst_mac: path.dst_mac,
                ..Default::default()
            },
        });
    }
    if prepared.is_empty() {
        return Err(anyhow!("kernel dataplane bridge ingress expansion produced no attachable member interfaces"));
    }
    Ok(prepared)
}

/// Go `prepareKernelEgressNATRule`: the wildcard selector of an egress NAT
/// takeover on every inbound link.
pub fn prepare_kernel_egress_nat_rule(ctx: &mut KernelPrepareContext, rule: &Rule, in_link: &Link, out_link: &Link) -> Result<Vec<PreparedKernelRule>> {
    let in_addr = parse_kernel_inbound_ipv4_uint32(&rule.in_ip).map_err(wrap(format!("parse inbound ip {}", quote(&rule.in_ip))))?;
    if in_addr != 0 {
        return Err(anyhow!("egress nat takeover requires wildcard inbound IPv4 0.0.0.0"));
    }
    if rule.in_port != 0 || rule.out_port != 0 {
        return Err(anyhow!("egress nat takeover requires wildcard inbound port/identifier matching"));
    }
    if rule.transparent {
        return Err(anyhow!("egress nat takeover does not support transparent mode"));
    }
    if out_link.attrs().index <= 0 {
        return Err(anyhow!("resolve outbound interface {}: invalid link", quote(&rule.out_interface)));
    }
    let in_links =
        resolve_tc_inbound_links(in_link).map_err(wrap(format!("resolve inbound kernel interfaces for {}", quote(&rule.in_interface))))?;
    let nat_addr = ctx
        .resolve_egress_snat_ipv4(out_link, &rule.out_source_ip)
        .map_err(wrap(format!("resolve outbound nat ip on {}", quote(&rule.out_interface))))?;
    let out_index = out_link.attrs().index as i64;
    let (reply_if_indexes, reply_if_parents) = resolve_tc_reply_attachments(out_link, out_index)
        .map_err(wrap(format!("resolve reply interfaces on {}", quote(&rule.out_interface))))?;

    let mut flags = KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT;
    if normalize_egress_nat_type(&rule.kernel_nat_type) == EGRESS_NAT_TYPE_FULL_CONE {
        flags |= KERNEL_RULE_FLAG_FULL_CONE;
    }
    if ctx.enable_traffic_stats {
        flags |= KERNEL_RULE_FLAG_TRAFFIC_STATS;
    }
    let mut egress_src_mac = [0u8; 6];
    let mut egress_dst_mac = [0u8; 6];
    let redirect_mode = normalize_egress_nat_redirect_mode(&rule.kernel_redirect_mode);
    if redirect_mode == EGRESS_NAT_REDIRECT_MODE_PREPARED_L2 {
        (egress_src_mac, egress_dst_mac) = resolve_kernel_egress_nat_prepared_l2_redirect(out_link)
            .map_err(wrap(format!("resolve egress nat prepared_l2 redirect on {}", quote(&rule.out_interface))))?;
        flags |= KERNEL_RULE_FLAG_PREPARED_L2;
    } else if redirect_mode.is_empty() {
        if let Some(mac) = kernel_egress_nat_exit_without_arp(out_link) {
            (egress_src_mac, egress_dst_mac) = (mac, mac);
            flags |= KERNEL_RULE_FLAG_PREPARED_L2;
        }
    }

    let mut prepared = Vec::with_capacity(in_links.len());
    for current_in_link in &in_links {
        let mut item_reply_if_parents = reply_if_parents.clone();
        if let Some(mapping) = resolve_tc_bridge_parent_mapping(current_in_link) {
            item_reply_if_parents.push(mapping);
        }
        let ingress_local_mac = egress_nat_ingress_local_mac(current_in_link);
        let index = current_in_link.attrs().index;
        prepared.push(PreparedKernelRule {
            rule: rule.clone(),
            in_if_index: index as i64,
            out_if_index: out_index,
            reply_if_indexes: reply_if_indexes.clone(),
            reply_if_parents: item_reply_if_parents,
            spec: KernelPreparedRuleSpec {
                family: IP_FAMILY_IPV4.to_string(),
                nat_addr: kernel_prepared_addr_from_ipv4_uint32(nat_addr),
                ..Default::default()
            },
            key: TcRuleKeyV4 { if_index: index as u32, dst_addr: 0, dst_port: 0, proto: kernel_rule_protocol(&rule.protocol), pad: 0 },
            value: TcRuleValueV4 {
                rule_id: rule.id as u32,
                flags,
                out_if_index: out_index as u32,
                nat_addr,
                src_mac: ingress_local_mac,
                egress_src_mac,
                egress_dst_mac,
                ..Default::default()
            },
            ..Default::default()
        });
    }
    if prepared.is_empty() {
        return Err(anyhow!("kernel dataplane bridge ingress expansion produced no attachable member interfaces"));
    }
    Ok(prepared)
}

/// Go `prepareKernelEgressNATDropRule`: the drop guard that keeps an egress
/// NAT selector whose exit is gone from falling through to the host route.
pub fn prepare_kernel_egress_nat_drop_rule(rule: &Rule, in_link: &Link) -> Result<Vec<PreparedKernelRule>> {
    if rule.id <= 0
        || rule.id > u32::MAX as i64
        || !kernel_egress_protocol_supported(&rule.protocol)
        || rule.in_port != 0
        || rule.out_port != 0
        || rule.transparent
    {
        return Err(anyhow!("invalid egress NAT drop selector"));
    }
    let in_links = resolve_tc_inbound_links(in_link)?;
    let mut prepared = Vec::with_capacity(in_links.len());
    for current in &in_links {
        let index = current.attrs().index;
        if index <= 0 {
            continue;
        }
        prepared.push(PreparedKernelRule {
            rule: rule.clone(),
            in_if_index: index as i64,
            out_if_index: index as i64,
            spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV4.to_string(), ..Default::default() },
            key: TcRuleKeyV4 { if_index: index as u32, proto: kernel_rule_protocol(&rule.protocol), ..Default::default() },
            value: TcRuleValueV4 {
                rule_id: rule.id as u32,
                flags: KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT | KERNEL_RULE_FLAG_DROP,
                out_if_index: index as u32,
                src_mac: egress_nat_ingress_local_mac(current),
                ..Default::default()
            },
            ..Default::default()
        });
    }
    if prepared.is_empty() {
        return Err(anyhow!("egress NAT drop selector has no attachable ingress"));
    }
    Ok(prepared)
}

/// Go `prepareKernelEgressNATPassthroughRule`: the guard that lets traffic
/// to a specific local address pass an egress NAT takeover.
pub fn prepare_kernel_egress_nat_passthrough_rule(
    _ctx: &mut KernelPrepareContext,
    rule: &Rule,
    in_link: &Link,
    out_link: &Link,
) -> Result<Vec<PreparedKernelRule>> {
    let in_addr = parse_kernel_inbound_ipv4_uint32(&rule.in_ip).map_err(wrap(format!("parse inbound ip {}", quote(&rule.in_ip))))?;
    if in_addr == 0 {
        return Err(anyhow!("egress nat passthrough guard requires a specific inbound IPv4 address"));
    }
    if rule.in_port != 0 || rule.out_port != 0 {
        return Err(anyhow!("egress nat passthrough guard requires wildcard inbound port/identifier matching"));
    }
    if rule.transparent {
        return Err(anyhow!("egress nat passthrough guard does not support transparent mode"));
    }
    if in_link.attrs().index <= 0 {
        return Err(anyhow!("resolve inbound interface {}: invalid link", quote(&rule.in_interface)));
    }
    if out_link.attrs().index <= 0 {
        return Err(anyhow!("resolve outbound interface {}: invalid link", quote(&rule.out_interface)));
    }
    let out_index = out_link.attrs().index as i64;
    let (reply_if_indexes, reply_if_parents) = resolve_tc_reply_attachments(out_link, out_index)
        .map_err(wrap(format!("resolve reply interfaces on {}", quote(&rule.out_interface))))?;
    let mut item_reply_if_parents = reply_if_parents;
    if let Some(mapping) = resolve_tc_bridge_parent_mapping(in_link) {
        item_reply_if_parents.push(mapping);
    }
    let in_index = in_link.attrs().index;
    Ok(vec![PreparedKernelRule {
        rule: rule.clone(),
        in_if_index: in_index as i64,
        out_if_index: out_index,
        reply_if_indexes,
        reply_if_parents: item_reply_if_parents,
        spec: KernelPreparedRuleSpec {
            family: IP_FAMILY_IPV4.to_string(),
            dst_addr: kernel_prepared_addr_from_ipv4_uint32(in_addr),
            ..Default::default()
        },
        key: TcRuleKeyV4 { if_index: in_index as u32, dst_addr: in_addr, dst_port: 0, proto: kernel_rule_protocol(&rule.protocol), pad: 0 },
        value: TcRuleValueV4 { rule_id: rule.id as u32, flags: KERNEL_RULE_FLAG_PASSTHROUGH, out_if_index: out_index as u32, ..Default::default() },
        ..Default::default()
    }])
}

/// Go `prepareKernelRules`.
pub fn prepare_kernel_rules(
    rules: &[Rule],
    previous: &[PreparedKernelRule],
    allow_transient_reuse: bool,
    enable_traffic_stats: bool,
    enable_prepared_l2: bool,
    enable_reply_l2_cache: bool,
) -> PreparedKernelRules {
    prepare_kernel_rules_holding_paths(rules, previous, allow_transient_reuse, enable_traffic_stats, enable_prepared_l2, enable_reply_l2_cache, None)
}

/// Go `prepareKernelRulesHoldingPaths`: every rule's entries, with the
/// forward and reply targets, the reply parent map, the per-rule failures
/// and the skip log lines. A rule that fails to prepare keeps its previous
/// entries when the failure looks transient; `path_hold` keeps rules on
/// the out path their live sessions use.
pub fn prepare_kernel_rules_holding_paths(
    rules: &[Rule],
    previous: &[PreparedKernelRule],
    allow_transient_reuse: bool,
    enable_traffic_stats: bool,
    enable_prepared_l2: bool,
    enable_reply_l2_cache: bool,
    mut path_hold: Option<&mut KernelBridgePathHold>,
) -> PreparedKernelRules {
    let mut out = PreparedKernelRules::default();
    let mut skip_logger = KernelSkipLogger::new("kernel");
    let mut prepare_ctx = new_kernel_prepare_context(enable_traffic_stats, enable_prepared_l2, enable_reply_l2_cache);
    let previous_by_key = group_prepared_kernel_rules_by_match_key(previous);

    for rule in rules {
        let mut prepared = prepare_kernel_rule(&mut prepare_ctx, rule);
        if prepared.is_err() && is_kernel_egress_nat_rule(rule) {
            // The boundary can disappear after preflight. Close that race
            // without removing the LAN selector and exposing the host's
            // default route.
            let mut guard = rule.clone();
            guard.kernel_unavailable = true;
            prepared = prepare_kernel_rule(&mut prepare_ctx, &guard);
        }
        let mut items = match prepared {
            Ok(items) => items,
            Err(err) => {
                if let Some(reused) = reusable_prepared_kernel_rules(rule, &err, &previous_by_key, allow_transient_reuse) {
                    for item in &reused {
                        out.forward_if_rules.entry(item.in_if_index).or_default().push(rule.id);
                        record_prepared_kernel_reply_targets(&mut out.reply_if_rules, &mut out.parent_if_map, item, rule.id);
                    }
                    out.prepared.extend(reused);
                    continue;
                }
                let text = format!("{err:#}");
                skip_logger.add(rule, &text);
                out.results.insert(rule.id, KernelRuleApplyResult::error(text));
                continue;
            }
        };
        if let Err(revision_err) = items.iter_mut().try_for_each(assign_prepared_kernel_rule_revision) {
            let text = format!("{revision_err:#}");
            skip_logger.add(rule, &text);
            out.results.insert(rule.id, KernelRuleApplyResult::error(text));
            continue;
        }
        if let Some(hold) = path_hold.as_deref_mut() {
            if let Some(held) = hold.apply(&mut prepare_ctx, rule, &items, &previous_by_key) {
                items = held;
            }
        }
        for item in &items {
            out.forward_if_rules.entry(item.in_if_index).or_default().push(rule.id);
            record_prepared_kernel_reply_targets(&mut out.reply_if_rules, &mut out.parent_if_map, item, rule.id);
        }
        out.prepared.extend(items);
    }

    sort_prepared_kernel_rules(&mut out.prepared);
    out.skip_lines = skip_logger.snapshot();
    out
}

/// Go `recordPreparedKernelReplyTargets`.
pub fn record_prepared_kernel_reply_targets(
    reply_if_rules: &mut BTreeMap<i64, Vec<i64>>,
    parent_if_map: &mut BTreeMap<u32, u32>,
    item: &PreparedKernelRule,
    rule_id: i64,
) {
    let fallback = [item.out_if_index];
    let reply_if_indexes: &[i64] =
        if item.reply_if_indexes.is_empty() && item.out_if_index > 0 { &fallback } else { &item.reply_if_indexes };
    for &ifindex in reply_if_indexes {
        if ifindex <= 0 {
            continue;
        }
        reply_if_rules.entry(ifindex).or_default().push(rule_id);
    }
    for mapping in &item.reply_if_parents {
        if mapping.ifindex <= 0 || mapping.parent_if_index <= 0 {
            continue;
        }
        parent_if_map.insert(mapping.ifindex as u32, mapping.parent_if_index as u32);
    }
}

/// Go `groupPreparedKernelRulesByMatchKey`.
pub fn group_prepared_kernel_rules_by_match_key(items: &[PreparedKernelRule]) -> BTreeMap<KernelRuleMatchKey, Vec<PreparedKernelRule>> {
    index_prepared_kernel_rules_by_match_key(items)
}

/// Go `reusablePreparedKernelRules`.
pub fn reusable_prepared_kernel_rules(
    rule: &Rule,
    err: &anyhow::Error,
    previous_by_key: &BTreeMap<KernelRuleMatchKey, Vec<PreparedKernelRule>>,
    allow_transient_reuse: bool,
) -> Option<Vec<PreparedKernelRule>> {
    if previous_by_key.is_empty() {
        return None;
    }
    let items = previous_by_key.get(&kernel_rule_match_key_for(rule))?;
    let first = items.first()?;
    if !should_reuse_kernel_rule_after_prepare_failure(rule, &first.rule, &format!("{err:#}"), allow_transient_reuse) {
        return None;
    }
    Some(clone_prepared_kernel_rules(items))
}

/// Go `desiredKernelTCAttachmentProgramMode`.
pub fn desired_kernel_tc_attachment_program_mode(prepared: &[PreparedKernelRule], plugin_pipeline_active: bool) -> KernelTCAttachmentProgramMode {
    if !prepared_kernel_rules_use_dispatch_v4(prepared, plugin_pipeline_active) {
        return KernelTCAttachmentProgramMode::Legacy;
    }
    if plugin_pipeline_active {
        return KernelTCAttachmentProgramMode::PipelineV4;
    }
    KernelTCAttachmentProgramMode::DispatchV4
}

/// Go `clonePreparedKernelRules`.
pub fn clone_prepared_kernel_rules(src: &[PreparedKernelRule]) -> Vec<PreparedKernelRule> {
    src.to_vec()
}

/// Go `sortPreparedKernelRules`.
pub fn sort_prepared_kernel_rules(items: &mut [PreparedKernelRule]) {
    items.sort_by(|a, b| {
        a.key
            .if_index
            .cmp(&b.key.if_index)
            .then_with(|| kernel_prepared_rule_family(a).cmp(&kernel_prepared_rule_family(b)))
            .then_with(|| compare_kernel_prepared_addr(&a.spec.dst_addr, &b.spec.dst_addr))
            .then(a.key.dst_port.cmp(&b.key.dst_port))
            .then(a.key.proto.cmp(&b.key.proto))
            .then_with(|| compare_kernel_prepared_addr(&a.spec.backend_addr, &b.spec.backend_addr))
            .then(a.value.backend_port.cmp(&b.value.backend_port))
            .then(a.value.flags.cmp(&b.value.flags))
            .then(a.value.out_if_index.cmp(&b.value.out_if_index))
            .then_with(|| compare_kernel_prepared_addr(&a.spec.nat_addr, &b.spec.nat_addr))
            .then(a.ingress_mac.cmp(&b.ingress_mac))
            .then(a.rule.id.cmp(&b.rule.id))
    });
}

/// Go `preparedKernelRuleNeedsLocalMACGuard`.
pub fn prepared_kernel_rule_needs_local_mac_guard(item: &PreparedKernelRule) -> bool {
    if is_kernel_egress_nat_rule(&item.rule) || is_kernel_egress_nat_passthrough_rule(&item.rule) {
        return false;
    }
    item.spec.dst_addr.is_zero()
}

/// Go `buildKernelLocalMACMap`: inbound ifindex -> MAC for wildcard-address
/// forwards.
pub fn build_kernel_local_mac_map(prepared: &[PreparedKernelRule]) -> BTreeMap<u32, KernelLocalMACValue> {
    let mut out = BTreeMap::new();
    for item in prepared {
        if !prepared_kernel_rule_needs_local_mac_guard(item) || item.in_if_index <= 0 {
            continue;
        }
        if item.ingress_mac == [0; 6] {
            continue;
        }
        out.insert(item.in_if_index as u32, KernelLocalMACValue { mac: item.ingress_mac, pad: [0; 2] });
    }
    out
}

// ---- map contents ----

/// Go `updateKernelMapEntries`: batched updates of 4096, one by one when
/// the batch fails.
pub fn update_kernel_map_entries<K: Pod, V: Pod>(m: Option<&Map>, keys: &[K], values: &[V]) -> Result<()> {
    let Some(m) = m else { return Err(anyhow!("kernel map is nil")) };
    if keys.len() != values.len() {
        return Err(anyhow!("kernel map batch update requires the same number of keys and values"));
    }
    if keys.is_empty() {
        return Ok(());
    }
    const BATCH_SIZE: usize = 4096;
    if batch_update_kernel_map_entries(m, keys, values, BATCH_SIZE).is_ok() {
        return Ok(());
    }
    for (i, (key, value)) in keys.iter().zip(values).enumerate() {
        m.put(key, value).map_err(|err| anyhow::Error::from(err).context(format!("fallback map update[{i}]")))?;
    }
    Ok(())
}

/// Go `batchUpdateKernelMapEntries`.
pub fn batch_update_kernel_map_entries<K: Pod, V: Pod>(m: &Map, keys: &[K], values: &[V], batch_size: usize) -> veer_ebpf::Result<()> {
    let batch_size = if batch_size == 0 { keys.len().max(1) } else { batch_size };
    for (keys, values) in keys.chunks(batch_size).zip(values.chunks(batch_size)) {
        m.batch_update(keys, values, veer_ebpf::UpdateFlags::ANY)?;
    }
    Ok(())
}

/// Reads a whole map of plain keys and values (Go's Iterate loops).
fn read_kernel_map<K: Pod + Ord, V: Pod>(m: &Map) -> veer_ebpf::Result<BTreeMap<K, V>> {
    let mut existing = BTreeMap::new();
    let mut iter = m.iterate();
    while let Some((key, value)) = iter.next::<K, V>() {
        existing.insert(key, value);
    }
    match iter.into_err() {
        Some(err) => Err(err),
        None => Ok(existing),
    }
}

/// Makes a map hold exactly `desired` (Go's sync loops: update what
/// differs, then delete what is left).
fn sync_kernel_map<K: Pod + Ord + std::fmt::Display, V: Pod + PartialEq>(
    m: &Map,
    desired: &BTreeMap<K, V>,
    iterate_label: &str,
    update_label: &dyn Fn(&K, &V) -> String,
    delete_label: &str,
) -> Result<()> {
    let mut existing: BTreeMap<K, V> = read_kernel_map(m).map_err(|err| anyhow::Error::from(err).context(format!("iterate {iterate_label}")))?;
    for (key, value) in desired {
        if existing.get(key) == Some(value) {
            existing.remove(key);
            continue;
        }
        m.put(key, value).map_err(|err| anyhow::Error::from(err).context(update_label(key, value)))?;
        existing.remove(key);
    }
    for key in existing.keys() {
        if let Err(err) = m.delete(key) {
            if !err.is_key_not_exist() {
                return Err(anyhow::Error::from(err).context(format!("delete stale {delete_label} {key}")));
            }
        }
    }
    Ok(())
}

/// Go `syncKernelIfParentMap`.
pub fn sync_kernel_if_parent_map(m: Option<&Map>, desired: Option<&BTreeMap<u32, u32>>) -> Result<()> {
    let Some(m) = m else { return Err(anyhow!("kernel reply parent map is nil")) };
    let empty = BTreeMap::new();
    sync_kernel_map(
        m,
        desired.unwrap_or(&empty),
        "kernel reply parent map",
        &|child, parent| format!("update reply parent map entry {child}->{parent}"),
        "reply parent map entry",
    )
}

/// Go `syncKernelLocalIPv4Map`.
pub fn sync_kernel_local_ipv4_map(m: Option<&Map>, desired: Option<&BTreeMap<u32, u8>>) -> Result<()> {
    let Some(m) = m else { return Err(anyhow!("kernel local IPv4 map is nil")) };
    let empty = BTreeMap::new();
    sync_kernel_map(
        m,
        desired.unwrap_or(&empty),
        "kernel local IPv4 map",
        &|addr, _| format!("update local IPv4 map entry {addr}"),
        "local IPv4 map entry",
    )
}

/// Go `syncKernelLocalMACMap`.
pub fn sync_kernel_local_mac_map(m: Option<&Map>, desired: Option<&BTreeMap<u32, KernelLocalMACValue>>) -> Result<()> {
    let Some(m) = m else { return Err(anyhow!("kernel local MAC map is nil")) };
    let empty = BTreeMap::new();
    sync_kernel_map(
        m,
        desired.unwrap_or(&empty),
        "kernel local MAC map",
        &|ifindex, _| format!("update local MAC map entry {ifindex}"),
        "local MAC map entry",
    )
}

/// Go `preparedKernelRuleBatches`.
#[derive(Debug, Clone, Default)]
pub struct PreparedKernelRuleBatches {
    pub v4_keys: Vec<TcRuleKeyV4>,
    pub v4_values: Vec<TcRuleValueV4>,
    pub v6_keys: Vec<TcRuleKeyV6>,
    pub v6_values: Vec<TcRuleValueV6>,
}

/// Go `buildPreparedKernelRuleBatches`.
pub fn build_prepared_kernel_rule_batches(prepared: &[PreparedKernelRule]) -> Result<PreparedKernelRuleBatches> {
    let mut batches = PreparedKernelRuleBatches::default();
    for item in prepared {
        if kernel_prepared_rule_family(item) == IP_FAMILY_IPV6 {
            let (key, value) =
                encode_prepared_kernel_rule_v6(item).map_err(wrap(format!("encode IPv6 prepared kernel rule {}", item.rule.id)))?;
            batches.v6_keys.push(key);
            batches.v6_values.push(value);
        } else {
            let (key, value) =
                encode_prepared_kernel_rule_v4(item).map_err(wrap(format!("encode IPv4 prepared kernel rule {}", item.rule.id)))?;
            batches.v4_keys.push(key);
            batches.v4_values.push(value);
        }
    }
    Ok(batches)
}

/// Go `syncPreparedKernelRuleMaps`: writes every prepared entry.
pub fn sync_prepared_kernel_rule_maps(pieces: &KernelCollectionPieces<'_>, prepared: &[PreparedKernelRule]) -> Result<()> {
    let batches = build_prepared_kernel_rule_batches(prepared)?;
    update_kernel_map_entries(pieces.rules_v4, &batches.v4_keys, &batches.v4_values).map_err(wrap("update IPv4 kernel rule map".into()))?;
    if batches.v6_keys.is_empty() {
        return Ok(());
    }
    if pieces.rules_v6.is_none() {
        return Err(anyhow!("kernel object is missing IPv6 rules map"));
    }
    update_kernel_map_entries(pieces.rules_v6, &batches.v6_keys, &batches.v6_values).map_err(wrap("update IPv6 kernel rule map".into()))
}

/// Go `deletePreparedKernelRuleMapEntry`.
pub fn delete_prepared_kernel_rule_map_entry(pieces: &KernelCollectionPieces<'_>, item: &PreparedKernelRule) -> Result<()> {
    if kernel_prepared_rule_family(item) == IP_FAMILY_IPV6 {
        let Some(rules_v6) = pieces.rules_v6 else { return Err(anyhow!("kernel object is missing IPv6 rules map")) };
        let (key, _) =
            encode_prepared_kernel_rule_v6(item).map_err(wrap(format!("encode IPv6 prepared kernel rule {} for delete", item.rule.id)))?;
        return delete_kernel_map_entry(rules_v6, &key).map_err(anyhow::Error::from);
    }
    let Some(rules_v4) = pieces.rules_v4 else { return Err(anyhow!("kernel map is nil")) };
    let (key, _) =
        encode_prepared_kernel_rule_v4(item).map_err(wrap(format!("encode IPv4 prepared kernel rule {} for delete", item.rule.id)))?;
    delete_kernel_map_entry(rules_v4, &key).map_err(anyhow::Error::from)
}

/// Go `applyKernelRuleMapDiff` and `applyKernelRuleMapDiffV6`: the upserts
/// and deletes, rolled back to the entries' previous values when one fails.
fn apply_rule_map_diff<K: Pod + Ord, V: Pod>(
    m: &Map,
    upserts: &[(K, V)],
    deletes: &[K],
    family: &str,
) -> Result<()> {
    let mut snapshots: Vec<(K, Option<V>)> = Vec::with_capacity(upserts.len() + deletes.len());
    let mut seen = BTreeSet::new();
    for key in upserts.iter().map(|(key, _)| key).chain(deletes) {
        if !seen.insert(*key) {
            continue;
        }
        match m.lookup::<K, V>(key) {
            Ok(value) => snapshots.push((*key, Some(value))),
            Err(err) if err.is_key_not_exist() => snapshots.push((*key, None)),
            Err(err) => return Err(anyhow::Error::from(err).context(format!("lookup {family}rule key before in-place update"))),
        }
    }
    let rollback = || {
        for (key, value) in snapshots.iter().rev() {
            match value {
                Some(value) => {
                    let _ = m.put(key, value);
                }
                None => {
                    let _ = delete_kernel_map_entry(m, key);
                }
            }
        }
    };
    for (key, value) in upserts {
        if let Err(err) = m.put(key, value) {
            rollback();
            return Err(anyhow::Error::from(err).context(format!("upsert {family}kernel rule key during in-place update")));
        }
    }
    for key in deletes {
        if let Err(err) = delete_kernel_map_entry(m, key) {
            rollback();
            return Err(anyhow::Error::from(err).context(format!("delete stale {family}kernel rule key during in-place update")));
        }
    }
    Ok(())
}

/// Go `applyKernelRuleMapDiff`.
pub fn apply_kernel_rule_map_diff(m: Option<&Map>, diff: &KernelRuleMapDiff) -> Result<()> {
    let Some(m) = m else { return Err(anyhow!("kernel map is nil")) };
    if diff.upserts.is_empty() && diff.deletes.is_empty() {
        return Ok(());
    }
    let upserts: Vec<(TcRuleKeyV4, TcRuleValueV4)> = diff.upserts.iter().map(|entry| (entry.key, entry.value)).collect();
    apply_rule_map_diff(m, &upserts, &diff.deletes, "")
}

/// Go `applyKernelRuleMapDiffV6`.
pub fn apply_kernel_rule_map_diff_v6(m: Option<&Map>, diff: &KernelRuleMapDiffV6) -> Result<()> {
    if diff.upserts.is_empty() && diff.deletes.is_empty() {
        return Ok(());
    }
    let Some(m) = m else { return Err(anyhow!("kernel IPv6 rule map is nil")) };
    let upserts: Vec<(TcRuleKeyV6, TcRuleValueV6)> = diff.upserts.iter().map(|entry| (entry.key, entry.value)).collect();
    apply_rule_map_diff(m, &upserts, &diff.deletes, "IPv6 ")
}

/// Go `applyKernelDualStackRuleMapDiff`.
pub fn apply_kernel_dual_stack_rule_map_diff(pieces: &KernelCollectionPieces<'_>, diff: &KernelDualStackRuleMapDiff) -> Result<()> {
    apply_kernel_rule_map_diff(pieces.rules_v4, &diff.v4)?;
    apply_kernel_rule_map_diff_v6(pieces.rules_v6, &diff.v6)
}

/// Go `deleteKernelMapEntry`: a missing key is fine.
pub fn delete_kernel_map_entry<K: Pod>(m: &Map, key: &K) -> veer_ebpf::Result<()> {
    match m.delete(key) {
        Err(err) if !err.is_key_not_exist() => Err(err),
        _ => Ok(()),
    }
}

/// Go `syncKernelNATConfigMap`: the NAT port window and the
/// KERNEL_NAT_CONFIG_FLAG_* bits (in `pad0`).
pub fn sync_kernel_nat_config_map(m: Option<&Map>, port_min: i64, port_max: i64, flags: u32) -> Result<()> {
    let Some(m) = m else { return Ok(()) };
    let (port_min, port_max) = normalize_kernel_nat_port_range(port_min, port_max)?;
    let value = TcNATConfigValueV4 { port_min: port_min as u32, port_max: port_max as u32, pad0: flags, pad1: 0 };
    m.put(&0u32, &value).map_err(|err| anyhow::Error::from(err).context("sync kernel nat config map"))
}

// ---- protocols, clocks, addresses ----

/// Go `kernelMonotonicNowNS`: CLOCK_MONOTONIC in nanoseconds, the clock the
/// programs stamp flows with.
pub fn kernel_monotonic_now_ns() -> (u64, bool) {
    let ts = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    (ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64, true)
}

/// Go `kernelRuleProtocol`: TCP unless "udp" or "icmp".
pub fn kernel_rule_protocol(protocol: &str) -> u8 {
    match go_trim_space(protocol).to_lowercase().as_str() {
        "udp" => 17,
        "icmp" => 1,
        _ => 6,
    }
}

/// Go `kernelEgressProtocolSupported`.
pub fn kernel_egress_protocol_supported(protocol: &str) -> bool {
    matches!(go_trim_space(protocol).to_lowercase().as_str(), "tcp" | "udp" | "icmp")
}

/// Go `kernelProtocolSupported`.
pub fn kernel_protocol_supported(protocol: &str) -> bool {
    matches!(go_trim_space(protocol).to_lowercase().as_str(), "tcp" | "udp")
}

/// Go `parseKernelInboundIPv4Uint32`: 0 for the wildcard.
pub fn parse_kernel_inbound_ipv4_uint32(text: &str) -> Result<u32> {
    let (ip, wildcard) = parse_kernel_inbound_ip(text, IP_FAMILY_IPV4)?;
    if wildcard {
        return Ok(0);
    }
    Ok(ipv4_bytes_to_uint32(Some(&ip)))
}

fn link_addrs(link: &Link, family: i32) -> Result<Vec<IpAddr>> {
    Ok(nlretry::addr_list(Some(link), family)?.iter().filter_map(|addr| addr.ip()).collect())
}

/// Go `resolveKernelSNATIPv4`: the preferred source when it is assigned,
/// else the route's source towards the backend, else the interface's
/// automatic choice.
pub fn resolve_kernel_snat_ipv4(link: &Link, backend_ip: &str, preferred_ip: &str) -> Result<u32> {
    let preferred_ip = go_trim_space(preferred_ip);
    if !preferred_ip.is_empty() {
        let ip4 = match parse_kernel_explicit_ip(preferred_ip, IP_FAMILY_IPV4) {
            Ok(ip) => ip,
            Err(err) => {
                if format!("{err:#}").contains("must be an explicit IPv4 address") {
                    return Err(anyhow!("preferred source IPv4 {} must be a specific non-loopback address", quote(preferred_ip)));
                }
                return Err(anyhow!("invalid IPv4 address {}", quote(preferred_ip)));
            }
        };
        if veer_sys::goip::is_loopback(&ip4) || veer_sys::goip::is_unspecified(&ip4) {
            return Err(anyhow!("preferred source IPv4 {} must be a specific non-loopback address", quote(preferred_ip)));
        }
        for addr in link_addrs(link, netlink::AF_INET)? {
            if let Some(current) = veer_sys::goip::to4(&addr) {
                if veer_sys::goip::ip_equal(&IpAddr::V4(current), &ip4) {
                    return Ok(ipv4_bytes_to_uint32(Some(&ip4)));
                }
            }
        }
        return Err(anyhow!("preferred source IPv4 {} is not assigned", quote(preferred_ip)));
    }
    let Some(backend_ipv4) = veer_sys::goip::parse_ip(go_trim_space(backend_ip)).and_then(|ip| veer_sys::goip::to4(&ip)) else {
        return Err(anyhow!("invalid backend IPv4 address {}", quote(backend_ip)));
    };
    if let Ok(route_source) = resolve_kernel_route_source_ipv4(link, &IpAddr::V4(backend_ipv4)) {
        return Ok(ipv4_bytes_to_uint32(Some(&route_source)));
    }
    let all_addrs = link_addrs(link, netlink::AF_INET)?;
    let (usable, link_local) = split_kernel_usable_source_ips(&all_addrs, IP_FAMILY_IPV4);
    let selected = select_kernel_auto_source_ip(&link.attrs().name, IP_FAMILY_IPV4, &usable, &link_local)?;
    Ok(ipv4_bytes_to_uint32(Some(&selected)))
}

/// Go `resolveKernelEgressSNATIPv4`.
pub fn resolve_kernel_egress_snat_ipv4(link: &Link, preferred_ip: &str) -> Result<u32> {
    if !go_trim_space(preferred_ip).is_empty() {
        return resolve_kernel_snat_ipv4(link, "0.0.0.0", preferred_ip);
    }
    let all_addrs = link_addrs(link, netlink::AF_INET)?;
    let (usable, link_local) = split_kernel_usable_source_ips(&all_addrs, IP_FAMILY_IPV4);
    let selected = select_kernel_auto_source_ip(&link.attrs().name, IP_FAMILY_IPV4, &usable, &link_local)?;
    Ok(ipv4_bytes_to_uint32(Some(&selected)))
}

/// Go `resolveKernelSNATIPv6`.
pub fn resolve_kernel_snat_ipv6(link: &Link, backend_ip: &str, preferred_ip: &str) -> Result<IpAddr> {
    let preferred_ip = go_trim_space(preferred_ip);
    if !preferred_ip.is_empty() {
        let ip6 = match parse_kernel_explicit_ip(preferred_ip, IP_FAMILY_IPV6) {
            Ok(ip) => ip,
            Err(err) => {
                if format!("{err:#}").contains("must be an explicit IPv6 address") {
                    return Err(anyhow!("preferred source IPv6 {} must be a specific non-loopback address", quote(preferred_ip)));
                }
                return Err(anyhow!("invalid IPv6 address {}", quote(preferred_ip)));
            }
        };
        if veer_sys::goip::is_loopback(&ip6) || veer_sys::goip::is_unspecified(&ip6) {
            return Err(anyhow!("preferred source IPv6 {} must be a specific non-loopback address", quote(preferred_ip)));
        }
        for addr in link_addrs(link, netlink::AF_INET6)? {
            if let Some(current) = normalize_kernel_family_ip(Some(&addr), IP_FAMILY_IPV6) {
                if veer_sys::goip::ip_equal(&current, &ip6) {
                    return Ok(ip6);
                }
            }
        }
        return Err(anyhow!("preferred source IPv6 {} is not assigned", quote(preferred_ip)));
    }
    let backend_ipv6 = parse_kernel_explicit_ip(backend_ip, IP_FAMILY_IPV6).map_err(|_| anyhow!("invalid backend IPv6 address {}", quote(backend_ip)))?;
    if let Ok(route_source) = resolve_kernel_route_source_ipv6(link, &backend_ipv6) {
        return Ok(route_source);
    }
    let all_addrs = link_addrs(link, netlink::AF_INET6)?;
    let (usable, link_local) = split_kernel_usable_source_ips(&all_addrs, IP_FAMILY_IPV6);
    select_kernel_auto_source_ip(&link.attrs().name, IP_FAMILY_IPV6, &usable, &link_local)
}

fn route_get_on_link(link: &Link, destination: &IpAddr) -> Result<Vec<netlink::Route>> {
    let options = netlink::RouteGetOptions { oif_index: link.attrs().index, ..Default::default() };
    let routes = netlink::route_get_with_options(destination, Some(&options))?;
    if routes.is_empty() {
        return Err(anyhow!("no matching route"));
    }
    Ok(routes)
}

/// Go `resolveKernelRouteSourceIPv6`.
pub fn resolve_kernel_route_source_ipv6(link: &Link, backend_ip: &IpAddr) -> Result<IpAddr> {
    let Some(backend_ip) = normalize_kernel_family_ip(Some(backend_ip), IP_FAMILY_IPV6) else {
        return Err(anyhow!("invalid backend IPv6 address"));
    };
    for route in route_get_on_link(link, &backend_ip)? {
        if route.link_index != 0 && route.link_index != link.attrs().index {
            continue;
        }
        let Some(src) = normalize_kernel_family_ip(route.src.as_ref(), IP_FAMILY_IPV6) else { continue };
        if veer_sys::goip::is_loopback(&src) || veer_sys::goip::is_unspecified(&src) {
            continue;
        }
        return Ok(src);
    }
    Err(anyhow!("route lookup returned no usable source IPv6"))
}

/// Go `resolveKernelRouteSourceIPv4`.
pub fn resolve_kernel_route_source_ipv4(link: &Link, backend_ip: &IpAddr) -> Result<IpAddr> {
    if veer_sys::goip::to4(backend_ip).is_none() {
        return Err(anyhow!("invalid backend IPv4 address"));
    }
    for route in route_get_on_link(link, backend_ip)? {
        if route.link_index != 0 && route.link_index != link.attrs().index {
            continue;
        }
        let Some(src) = route.src.as_ref().and_then(veer_sys::goip::to4).map(IpAddr::V4) else { continue };
        if veer_sys::goip::is_loopback(&src) || veer_sys::goip::is_unspecified(&src) {
            continue;
        }
        return Ok(src);
    }
    Err(anyhow!("route lookup returned no usable source IPv4"))
}

/// Go `net.HardwareAddr.String()`.
fn hardware_addr_string(mac: &[u8]) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// Go `resolveKernelTransientFallbackBackendMAC`: for a forward that fell
/// back because the bridge had no FDB entry, the backend's MAC from the
/// bridge's neighbour table.
pub fn resolve_kernel_transient_fallback_backend_mac(rule: &Rule, reason_class: &str) -> String {
    if reason_class != "fdb_missing" || go_trim_space(&rule.out_interface).is_empty() {
        return String::new();
    }
    let Some(backend_ip) = veer_sys::goip::parse_ip(go_trim_space(&rule.out_ip)).and_then(|ip| veer_sys::goip::to4(&ip)) else {
        return String::new();
    };
    let Ok(link) = nlretry::link_by_name(go_trim_space(&rule.out_interface)) else { return String::new() };
    if !is_xdp_bridge_link(&link) {
        return String::new();
    }
    match lookup_bridge_neighbor_mac(link.attrs().index as i64, &IpAddr::V4(backend_ip)) {
        Ok(mac) if is_valid_hardware_addr(&mac) => normalize_kernel_transient_fallback_backend_mac(&hardware_addr_string(&mac)),
        _ => String::new(),
    }
}

// ---- kernel environment ----

/// Go `kernelRelease`: uname's release, "unknown-kernel" when empty.
pub fn kernel_release() -> String {
    let uname = rustix::system::uname();
    let release = uname.release().to_string_lossy().into_owned();
    if release.is_empty() {
        return "unknown-kernel".to_string();
    }
    release
}

/// Go `kernelVerifierBugDetected`.
pub fn kernel_verifier_bug_detected(err: &veer_ebpf::Error) -> bool {
    err.to_string().to_lowercase().contains("hit verifier bug")
}

/// Go `kernelRuntimeUnavailableReason`: the reason a failed load disables
/// the engine ("" when it does not).
pub fn kernel_runtime_unavailable_reason(err: &veer_ebpf::Error) -> String {
    if kernel_verifier_bug_detected(err) {
        return format!("kernel verifier bug on {} blocked tc eBPF program load", kernel_release());
    }
    if err.verifier().is_some() {
        return format!("kernel verifier rejected the tc eBPF program on {}", kernel_release());
    }
    let text = err.to_string().to_lowercase();
    if text.contains("prohibited for !root") || text.contains("operation not permitted") || text.contains("permission denied") {
        return format!("kernel tc eBPF load is unavailable in the current service context on {}", kernel_release());
    }
    String::new()
}

/// Go `kernelMemlockStatus`.
pub fn kernel_memlock_status() -> String {
    let limit = rustix::process::getrlimit(rustix::process::Resource::Memlock);
    format!("memlock_cur={} memlock_max={}", format_kernel_rlimit(limit.current), format_kernel_rlimit(limit.maximum))
}

/// Go `formatKernelRlimit` (None is RLIM_INFINITY).
pub fn format_kernel_rlimit(value: Option<u64>) -> String {
    match value {
        None => "infinity".to_string(),
        Some(value) => value.to_string(),
    }
}

/// Private copy of `kernelMapReusableWithCapacity` (Go wraps
/// kernelcap.MapReusableWithCapacity; the capacity file is group 3b-2's).
fn kernel_map_reusable_with_capacity(m: Option<&Map>, desired_limit: i64) -> bool {
    veer_ebpf::capacity::map_reusable_with_capacity(m.map(Map::max_entries), desired_limit)
}

/// Go `kernelRulesMapCapacityMode` and friends: thin wrappers over
/// kernelcap.
fn kernel_rules_map_capacity_mode(limit: i64) -> &'static str {
    veer_sys::kernelcap::capacity::rules_map_capacity_mode(limit)
}

fn kernel_flows_map_capacity_mode(limit: i64) -> &'static str {
    veer_sys::kernelcap::capacity::flows_map_capacity_mode(limit)
}

fn kernel_nat_map_capacity_mode(limit: i64) -> &'static str {
    veer_sys::kernelcap::capacity::nat_map_capacity_mode(limit)
}

/// Items of other groups' files this module uses. Data types the code here
/// reads are faithful copies of the Go types; the others are placeholders;
/// functions and methods are `todo!()` stubs. Each names the group that
/// owns it (`RIIR-NEEDS`); the coordinator moves the real ones in and
/// deletes these. The signatures are a proposal: change them with the
/// callers here when the real item needs something else.
#[allow(unused_variables, clippy::too_many_arguments)]
pub mod pending {
    use std::cmp::Ordering;
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::net::IpAddr;
    use std::sync::Arc;

    use anyhow::Result;
    use veer_ebpf::hotrestart::LayoutRule;
    use veer_ebpf::layout_copy::LayoutCopy;
    use veer_ebpf::netlink::BpfFilter;
    use veer_ebpf::{Collection, CollectionSpec, Map, MapDescriptor, Program};
    use veer_gocompat::time::{GoDuration, GoTime};
    use veer_sys::netlink::Link;

    use super::{
        KernelAttachment, KernelAttachmentKey, KernelAttachmentPlan, KernelAttachmentPrograms, KernelCollectionPieces,
        KernelFlowPurgeTarget, KernelIfParentMapping, PreparedKernelPath, PreparedKernelRule, TcFlowKeyV4, TcFlowValueV4,
        TcRuleKeyV4, TcRuleValueV4, TcRuntimeState,
    };
    use crate::gosync::Mutex;
    use crate::kernel_runtime::{KernelRuleApplyResults, KernelRuleRuntime, KernelRuleStats};
    use crate::model::{Config, PluginCatalog, PluginRuntimeState, Rule};

    // ======== 3c-3: plugin_runtime.go ========

    /// RIIR-NEEDS(3c-3): plugin_runtime.go `pluginTCPipelineProgramArrayEntries`.
    pub const PLUGIN_TC_PIPELINE_PROGRAM_ARRAY_ENTRIES: u32 = 111;
    /// RIIR-NEEDS(3c-3): plugin_runtime.go `pluginTCPipelineStageHookCapacity`.
    pub const PLUGIN_TC_PIPELINE_STAGE_HOOK_CAPACITY: u32 = 32;
    /// RIIR-NEEDS(3c-3): plugin_runtime.go `pluginPacketMetadataNamespaceLimit`.
    pub const PLUGIN_PACKET_METADATA_NAMESPACE_LIMIT: u32 = 32;

    // ======== 3c-9: kernel_plugin_pipeline_linux.go ========

    /// RIIR-NEEDS(3c-9): `kernelPluginPipelineAttachIngress`.
    pub const KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS: u32 = 0;
    /// RIIR-NEEDS(3c-9): `kernelPluginPipelineAttachEgress`.
    pub const KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS: u32 = 1;
    /// RIIR-NEEDS(3c-9): `kernelTCPluginConfigEntries` (header plus two banks).
    pub const KERNEL_TC_PLUGIN_CONFIG_ENTRIES: u32 = 3;

    /// RIIR-NEEDS(3c-9): `kernelAttachmentRuleSets` (faithful fields).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct KernelAttachmentRuleSets {
        pub forward_ingress: BTreeMap<i64, Vec<i64>>,
        pub reply_ingress: BTreeMap<i64, Vec<i64>>,
        pub forward_egress: BTreeMap<i64, Vec<i64>>,
        pub reply_egress: BTreeMap<i64, Vec<i64>>,
        /// The interfaces where a plugin hook runs on ingress.
        pub plugin_ingress_hooked: BTreeSet<i64>,
        /// A plugin hook runs on every interface.
        pub plugin_ingress_hooked_all: bool,
        /// The interfaces taken out of the sets because they no longer exist.
        pub vanished: BTreeSet<i64>,
    }

    impl KernelAttachmentRuleSets {
        /// RIIR-NEEDS(3c-9): `withoutGoneLinks`.
        pub fn without_gone_links(&self, gone: &dyn Fn(i64) -> bool) -> KernelAttachmentRuleSets {
            todo!("RIIR-NEEDS(3c-9): KernelAttachmentRuleSets::without_gone_links")
        }
        /// RIIR-NEEDS(3c-9): `withoutLinks`.
        pub fn without_links(&self, links: &BTreeSet<i64>) -> KernelAttachmentRuleSets {
            todo!("RIIR-NEEDS(3c-9): KernelAttachmentRuleSets::without_links")
        }
        /// RIIR-NEEDS(3c-9): `vanishedSummary`.
        pub fn vanished_summary(&self) -> String {
            todo!("RIIR-NEEDS(3c-9): KernelAttachmentRuleSets::vanished_summary")
        }
        /// RIIR-NEEDS(3c-9): `hasTargets`.
        pub fn has_targets(&self) -> bool {
            todo!("RIIR-NEEDS(3c-9): KernelAttachmentRuleSets::has_targets")
        }
        /// RIIR-NEEDS(3c-9): `markVanishedReady` (it fills the ready maps).
        pub fn mark_vanished_ready(&self, forward_ready: &mut BTreeMap<i64, bool>, reply_ready: &mut BTreeMap<i64, bool>) {
            todo!("RIIR-NEEDS(3c-9): KernelAttachmentRuleSets::mark_vanished_ready")
        }
        /// RIIR-NEEDS(3c-9): `sameTargets`.
        pub fn same_targets(&self, other: &KernelAttachmentRuleSets) -> bool {
            todo!("RIIR-NEEDS(3c-9): KernelAttachmentRuleSets::same_targets")
        }
        /// RIIR-NEEDS(3c-9): `rules(reply, attach)`.
        pub fn rules(&self, reply: bool, attach: u32) -> &BTreeMap<i64, Vec<i64>> {
            todo!("RIIR-NEEDS(3c-9): KernelAttachmentRuleSets::rules")
        }
    }

    /// RIIR-NEEDS(3c-9): `kernelPluginPipelineDesiredPlugin` (plugin, hooks,
    /// warnings).
    #[derive(Debug, Clone, Default)]
    pub struct KernelPluginPipelineDesiredPlugin {}

    /// RIIR-NEEDS(3c-9): `kernelPluginPipelineCoreConfig` (faithful).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct KernelPluginPipelineCoreConfig {
        pub forward: bool,
        pub reply: bool,
    }

    /// RIIR-NEEDS(3c-9): what `preservePluginPipelineForRebuildLocked`
    /// keeps (Go returns a `func(committed bool)` closing over the runtime).
    #[derive(Debug, Default)]
    pub struct KernelPluginPipelineRebuildRestore {}

    impl KernelPluginPipelineRebuildRestore {
        /// RIIR-NEEDS(3c-9): the returned func: `committed` is whether the
        /// rebuild installed its collection.
        pub fn finish(self, state: &mut TcRuntimeState, committed: bool) {
            todo!("RIIR-NEEDS(3c-9): KernelPluginPipelineRebuildRestore::finish")
        }
    }

    /// RIIR-NEEDS(3c-9): `kernelAttachmentRuleSetsForPrepared`.
    pub fn kernel_attachment_rule_sets_for_prepared(forward: &BTreeMap<i64, Vec<i64>>, reply: &BTreeMap<i64, Vec<i64>>) -> KernelAttachmentRuleSets {
        todo!("RIIR-NEEDS(3c-9): kernel_attachment_rule_sets_for_prepared")
    }

    /// RIIR-NEEDS(3c-9): `buildKernelPluginPipelineDesiredForRuntime`.
    pub fn build_kernel_plugin_pipeline_desired_for_runtime(
        catalog: &PluginCatalog,
        cfg: Option<&Config>,
    ) -> (Vec<KernelPluginPipelineDesiredPlugin>, BTreeMap<String, PluginRuntimeState>) {
        todo!("RIIR-NEEDS(3c-9): build_kernel_plugin_pipeline_desired_for_runtime")
    }

    /// RIIR-NEEDS(3c-9): `kernelPluginPipelineFilterNoRulePlugins`.
    pub fn kernel_plugin_pipeline_filter_no_rule_plugins(desired: Vec<KernelPluginPipelineDesiredPlugin>) -> Vec<KernelPluginPipelineDesiredPlugin> {
        todo!("RIIR-NEEDS(3c-9): kernel_plugin_pipeline_filter_no_rule_plugins")
    }

    /// RIIR-NEEDS(3c-9): `kernelPluginPipelineResolveExplicitAttachTargets`.
    pub fn kernel_plugin_pipeline_resolve_explicit_attach_targets(
        desired: Vec<KernelPluginPipelineDesiredPlugin>,
        states: BTreeMap<String, PluginRuntimeState>,
    ) -> (Vec<KernelPluginPipelineDesiredPlugin>, BTreeMap<String, PluginRuntimeState>, KernelAttachmentRuleSets) {
        todo!("RIIR-NEEDS(3c-9): kernel_plugin_pipeline_resolve_explicit_attach_targets")
    }

    /// RIIR-NEEDS(3c-9): `kernelPluginPipelineDesiredHasHooks`.
    pub fn kernel_plugin_pipeline_desired_has_hooks(desired: &[KernelPluginPipelineDesiredPlugin]) -> bool {
        todo!("RIIR-NEEDS(3c-9): kernel_plugin_pipeline_desired_has_hooks")
    }

    /// RIIR-NEEDS(3c-9): `mergeKernelPluginPipelineAttachmentRuleSets`.
    pub fn merge_kernel_plugin_pipeline_attachment_rule_sets(dst: &mut KernelAttachmentRuleSets, src: &KernelAttachmentRuleSets) {
        todo!("RIIR-NEEDS(3c-9): merge_kernel_plugin_pipeline_attachment_rule_sets")
    }

    impl TcRuntimeState {
        /// RIIR-NEEDS(3c-9): `cleanupIdlePluginPipelineRuntimeLocked`.
        pub fn cleanup_idle_plugin_pipeline_runtime_locked(&mut self, reason: &str) -> bool {
            todo!("RIIR-NEEDS(3c-9): cleanup_idle_plugin_pipeline_runtime_locked")
        }
        /// RIIR-NEEDS(3c-9): `cleanupPluginPipelineLocked`.
        pub fn cleanup_plugin_pipeline_locked(&mut self) {
            todo!("RIIR-NEEDS(3c-9): cleanup_plugin_pipeline_locked")
        }
        /// RIIR-NEEDS(3c-9): `pluginPipelineDesiredForCatalogFailure` (Go's
        /// third result is the `Some`).
        pub fn plugin_pipeline_desired_for_catalog_failure(
            &self,
            catalog: &PluginCatalog,
            current: &[KernelPluginPipelineDesiredPlugin],
            states: &BTreeMap<String, PluginRuntimeState>,
        ) -> Option<(Vec<KernelPluginPipelineDesiredPlugin>, BTreeMap<String, PluginRuntimeState>)> {
            todo!("RIIR-NEEDS(3c-9): plugin_pipeline_desired_for_catalog_failure")
        }
        /// RIIR-NEEDS(3c-9): `reconcilePluginPipelineLocked`.
        pub fn reconcile_plugin_pipeline_locked(
            &mut self,
            catalog: &PluginCatalog,
            pieces: &KernelCollectionPieces<'_>,
            desired: &[KernelPluginPipelineDesiredPlugin],
            states: &BTreeMap<String, PluginRuntimeState>,
            core: KernelPluginPipelineCoreConfig,
        ) -> PluginRuntimeSnapshot {
            todo!("RIIR-NEEDS(3c-9): reconcile_plugin_pipeline_locked")
        }
        /// RIIR-NEEDS(3c-9): `preservePluginPipelineForRebuildLocked`.
        pub fn preserve_plugin_pipeline_for_rebuild_locked(&mut self) -> Result<KernelPluginPipelineRebuildRestore> {
            todo!("RIIR-NEEDS(3c-9): preserve_plugin_pipeline_for_rebuild_locked")
        }
    }

    // ======== 3c-10: plugin_dataplane*.go ========

    /// RIIR-NEEDS(3c-10): plugin_dataplane.go `pluginRuntimeSnapshot`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginRuntimeSnapshot {}

    /// RIIR-NEEDS(3c-10): plugin_dataplane_linux.go `loadedPluginObjectRef`.
    #[derive(Debug, Default)]
    pub struct LoadedPluginObjectRef {}

    /// RIIR-NEEDS(3c-10): plugin_dataplane_reconcile_linux.go `pluginTCSlot`
    /// (faithful).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct PluginTCSlot {
        pub index: i64,
        pub parent: u32,
        pub priority: u16,
        pub handle: u32,
    }

    /// RIIR-NEEDS(3c-10): plugin_dataplane_reconcile_linux.go
    /// `pluginDirectTCUpdate` (the fields the core rollback fills; `next`
    /// left out).
    #[derive(Debug, Clone, Default)]
    pub struct PluginDirectTCUpdate {
        pub previous: BTreeMap<PluginTCSlot, BpfFilter>,
        pub installed: Vec<BpfFilter>,
    }

    impl PluginDirectTCUpdate {
        /// RIIR-NEEDS(3c-10): `rollback`.
        pub fn rollback(&mut self) -> Result<()> {
            todo!("RIIR-NEEDS(3c-10): PluginDirectTCUpdate::rollback")
        }
    }

    /// RIIR-NEEDS(3c-10): `pluginTCFilterSlot`.
    pub fn plugin_tc_filter_slot(filter: &BpfFilter) -> PluginTCSlot {
        todo!("RIIR-NEEDS(3c-10): plugin_tc_filter_slot")
    }

    /// RIIR-NEEDS(3c-10): plugin_dataplane.go `ensurePluginCatalogControlRegistration`.
    pub fn ensure_plugin_catalog_control_registration(catalog: &mut PluginCatalog, cfg: Option<&Config>) {
        todo!("RIIR-NEEDS(3c-10): ensure_plugin_catalog_control_registration")
    }

    /// RIIR-NEEDS(3c-10): plugin_dataplane.go `loadPluginCatalogWithControlRegistration`.
    pub fn load_plugin_catalog_with_control_registration(cfg: Option<&Config>) -> PluginCatalog {
        todo!("RIIR-NEEDS(3c-10): load_plugin_catalog_with_control_registration")
    }

    // ======== 3b-7: egress_nat.go ========

    /// RIIR-NEEDS(3b-7): `egressNATTypeFullCone`.
    pub const EGRESS_NAT_TYPE_FULL_CONE: &str = "full_cone";
    /// RIIR-NEEDS(3b-7): `egressNATRedirectModePreparedL2`.
    pub const EGRESS_NAT_REDIRECT_MODE_PREPARED_L2: &str = "prepared_l2";

    /// RIIR-NEEDS(3b-7): `kernelEgressNATLocalInventory` (Addrs, Networks).
    #[derive(Debug, Clone, Default)]
    pub struct KernelEgressNATLocalInventory {}

    impl KernelEgressNATLocalInventory {
        /// RIIR-NEEDS(3b-7): `empty`.
        pub fn empty(&self) -> bool {
            todo!("RIIR-NEEDS(3b-7): KernelEgressNATLocalInventory::empty")
        }
    }

    /// RIIR-NEEDS(3b-7): `buildKernelEgressNATLocalInventory`.
    pub fn build_kernel_egress_nat_local_inventory(rules: &[Rule]) -> Result<KernelEgressNATLocalInventory> {
        todo!("RIIR-NEEDS(3b-7): build_kernel_egress_nat_local_inventory")
    }

    /// RIIR-NEEDS(3b-7): `isKernelEgressNATRule`.
    pub fn is_kernel_egress_nat_rule(rule: &Rule) -> bool {
        todo!("RIIR-NEEDS(3b-7): is_kernel_egress_nat_rule")
    }

    /// RIIR-NEEDS(3b-7): `isKernelEgressNATPassthroughRule`.
    pub fn is_kernel_egress_nat_passthrough_rule(rule: &Rule) -> bool {
        todo!("RIIR-NEEDS(3b-7): is_kernel_egress_nat_passthrough_rule")
    }

    /// RIIR-NEEDS(3b-7): `normalizeEgressNATType`.
    pub fn normalize_egress_nat_type(nat_type: &str) -> String {
        todo!("RIIR-NEEDS(3b-7): normalize_egress_nat_type")
    }

    /// RIIR-NEEDS(3b-7): `normalizeEgressNATRedirectMode`.
    pub fn normalize_egress_nat_redirect_mode(mode: &str) -> String {
        todo!("RIIR-NEEDS(3b-7): normalize_egress_nat_redirect_mode")
    }

    // ======== 3b-6: dataplane.go ========

    /// RIIR-NEEDS(3b-6): `normalizeKernelTransientFallbackBackendMAC`.
    pub fn normalize_kernel_transient_fallback_backend_mac(value: &str) -> String {
        todo!("RIIR-NEEDS(3b-6): normalize_kernel_transient_fallback_backend_mac")
    }

    // ======== 3b-5: hot restart, retry, degraded, pressure, recovery, chain ========

    /// RIIR-NEEDS(3b-5): kernel_runtime_hotrestart_linux.go `kernelTCObjectName`.
    pub const KERNEL_TC_OBJECT_NAME: &str = "internal/app/ebpf/forward-tc-bpf.o";
    /// RIIR-NEEDS(3b-5): kernel_runtime_degraded_linux.go `kernelRuntimeDegradedSourceNone`.
    pub const KERNEL_RUNTIME_DEGRADED_SOURCE_NONE: &str = "";
    /// RIIR-NEEDS(3b-5): `kernelRuntimeDegradedSourceHotRestart`.
    pub const KERNEL_RUNTIME_DEGRADED_SOURCE_HOT_RESTART: &str = "hot_restart";
    /// RIIR-NEEDS(3b-5): `kernelRuntimeDegradedSourceLivePreserve`.
    pub const KERNEL_RUNTIME_DEGRADED_SOURCE_LIVE_PRESERVE: &str = "live_preserve";

    /// RIIR-NEEDS(3b-5): kernel_runtime_chain_linux.go `newOrderedKernelRuleRuntime`.
    pub fn new_ordered_kernel_rule_runtime(order: &[String], cfg: Option<&Config>) -> Arc<dyn KernelRuleRuntime> {
        todo!("RIIR-NEEDS(3b-5): new_ordered_kernel_rule_runtime")
    }

    /// RIIR-NEEDS(3b-5): kernel_runtime_pressure_linux.go `kernelRuntimePressureState`
    /// (the fields the TC runtime reads; Go also has sampledAt, level,
    /// reason, NAT counts and sampleEvery).
    #[derive(Debug, Clone, Default)]
    pub struct KernelRuntimePressureState {
        pub active: bool,
        pub flows_entries: i64,
        pub flows_capacity: i64,
    }

    /// RIIR-NEEDS(3b-5): kernel_runtime_recovery.go `kernelAdaptiveMaintenanceState`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelAdaptiveMaintenanceState {}

    impl KernelAdaptiveMaintenanceState {
        /// RIIR-NEEDS(3b-5): `shouldRunFull`.
        pub fn should_run_full(&mut self, pressure_active: bool) -> bool {
            todo!("RIIR-NEEDS(3b-5): KernelAdaptiveMaintenanceState::should_run_full")
        }
        /// RIIR-NEEDS(3b-5): `observeFull`.
        pub fn observe_full(&mut self, pressure_active: bool, success: bool, drift_detected: bool) {
            todo!("RIIR-NEEDS(3b-5): KernelAdaptiveMaintenanceState::observe_full")
        }
        /// RIIR-NEEDS(3b-5): `requestFull`.
        pub fn request_full(&mut self) {
            todo!("RIIR-NEEDS(3b-5): KernelAdaptiveMaintenanceState::request_full")
        }
        /// RIIR-NEEDS(3b-5): `reset`.
        pub fn reset(&mut self) {
            todo!("RIIR-NEEDS(3b-5): KernelAdaptiveMaintenanceState::reset")
        }
    }

    /// RIIR-NEEDS(3b-5): kernel_runtime_hotrestart_linux.go `kernelHotRestartMetadata`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelHotRestartMetadata {}

    /// RIIR-NEEDS(3b-5): `kernelHotRestartValidationOptions`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelHotRestartValidationOptions {}

    /// RIIR-NEEDS(3b-5): `kernelHotRestartMapState` (faithful fields; the
    /// layout copies are veer-ebpf's).
    #[derive(Debug, Default)]
    pub struct KernelHotRestartMapState {
        /// MapReplacements, by the successor's map name.
        pub replacements: BTreeMap<String, Map>,
        pub layout_copies: Vec<LayoutCopy>,
        pub actual_capacities: KernelMapCapacities,
        pub old_stats_map: Option<Map>,
        pub predecessor_attachments: Vec<KernelAttachment>,
        pub tc_flow_migration_flags: u32,
        pub xdp_flow_migration_flags: u32,
    }

    impl KernelHotRestartMapState {
        /// RIIR-NEEDS(3b-5): `planLayoutCopies`.
        pub fn plan_layout_copies(&mut self, spec: &CollectionSpec, flexible: &[&str], rules: &dyn Fn(&str) -> Option<LayoutRule>) -> Result<()> {
            todo!("RIIR-NEEDS(3b-5): KernelHotRestartMapState::plan_layout_copies")
        }
        /// RIIR-NEEDS(3b-5): `capacitySources` (the maps whose capacity the
        /// successor's maps take, as descriptors).
        pub fn capacity_sources(&self, replacements: &HashMap<String, &Map>) -> BTreeMap<String, MapDescriptor> {
            todo!("RIIR-NEEDS(3b-5): KernelHotRestartMapState::capacity_sources")
        }
        /// RIIR-NEEDS(3b-5): `copyLayouts`.
        pub fn copy_layouts(&mut self, maps: &BTreeMap<String, Map>) -> Result<Vec<String>> {
            todo!("RIIR-NEEDS(3b-5): KernelHotRestartMapState::copy_layouts")
        }
        /// RIIR-NEEDS(3b-5): `catchUpLayouts` (Go returns both).
        pub fn catch_up_layouts(&mut self, maps: &BTreeMap<String, Map>) -> (Vec<String>, Option<anyhow::Error>) {
            todo!("RIIR-NEEDS(3b-5): KernelHotRestartMapState::catch_up_layouts")
        }
        /// RIIR-NEEDS(3b-5): `closeLayoutCopies`.
        pub fn close_layout_copies(&mut self) {
            todo!("RIIR-NEEDS(3b-5): KernelHotRestartMapState::close_layout_copies")
        }
        /// RIIR-NEEDS(3b-5): `replacementMapNames`.
        pub fn replacement_map_names(&self) -> Vec<String> {
            todo!("RIIR-NEEDS(3b-5): KernelHotRestartMapState::replacement_map_names")
        }
        /// RIIR-NEEDS(3b-5): `close`.
        pub fn close(&mut self) {
            todo!("RIIR-NEEDS(3b-5): KernelHotRestartMapState::close")
        }
    }

    /// RIIR-NEEDS(3b-5): `kernelHotRestartTCMetadataForHotRestart`.
    pub fn kernel_hot_restart_tc_metadata_for_hot_restart(
        attachments: &[KernelAttachment],
        object_hash: &str,
        enable_traffic_stats: bool,
    ) -> KernelHotRestartMetadata {
        todo!("RIIR-NEEDS(3b-5): kernel_hot_restart_tc_metadata_for_hot_restart")
    }

    /// RIIR-NEEDS(3b-5): `writeKernelRuntimeMetadata`.
    pub fn write_kernel_runtime_metadata(engine: &str, meta: &KernelHotRestartMetadata) -> Result<()> {
        todo!("RIIR-NEEDS(3b-5): write_kernel_runtime_metadata")
    }

    /// RIIR-NEEDS(3b-5): `writeKernelHotRestartMetadata`.
    pub fn write_kernel_hot_restart_metadata(engine: &str, meta: &KernelHotRestartMetadata) -> Result<()> {
        todo!("RIIR-NEEDS(3b-5): write_kernel_hot_restart_metadata")
    }

    /// RIIR-NEEDS(3b-5): `clearKernelRuntimeMetadata`.
    pub fn clear_kernel_runtime_metadata(engine: &str) {
        todo!("RIIR-NEEDS(3b-5): clear_kernel_runtime_metadata")
    }

    /// RIIR-NEEDS(3b-5): `readKernelHotRestartFlowPurgeTargets`.
    pub fn read_kernel_hot_restart_flow_purge_targets(engine: &str) -> BTreeSet<KernelFlowPurgeTarget> {
        todo!("RIIR-NEEDS(3b-5): read_kernel_hot_restart_flow_purge_targets")
    }

    /// RIIR-NEEDS(3b-5): `cleanupOrphanTCKernelRuntimeState`.
    pub fn cleanup_orphan_tc_kernel_runtime_state() -> Result<()> {
        todo!("RIIR-NEEDS(3b-5): cleanup_orphan_tc_kernel_runtime_state")
    }

    /// RIIR-NEEDS(3b-5): `cleanupStaleTCKernelHotRestartState`.
    pub fn cleanup_stale_tc_kernel_hot_restart_state() -> Result<()> {
        todo!("RIIR-NEEDS(3b-5): cleanup_stale_tc_kernel_hot_restart_state")
    }

    /// RIIR-NEEDS(3b-5): `kernelTCHotRestartObjectHash`.
    pub fn kernel_tc_hot_restart_object_hash(enable_traffic_stats: bool) -> Result<String> {
        todo!("RIIR-NEEDS(3b-5): kernel_tc_hot_restart_object_hash")
    }

    /// RIIR-NEEDS(3b-5): `kernelTCHotRestartValidationOptions`.
    pub fn kernel_tc_hot_restart_validation_options(object_hash: &str, enable_traffic_stats: bool) -> KernelHotRestartValidationOptions {
        todo!("RIIR-NEEDS(3b-5): kernel_tc_hot_restart_validation_options")
    }

    /// RIIR-NEEDS(3b-5): `loadTCKernelHotRestartState`.
    pub fn load_tc_kernel_hot_restart_state(
        desired: &KernelMapCapacities,
        opts: &KernelHotRestartValidationOptions,
    ) -> Result<Option<KernelHotRestartMapState>> {
        todo!("RIIR-NEEDS(3b-5): load_tc_kernel_hot_restart_state")
    }

    /// RIIR-NEEDS(3b-5): `isKernelHotRestartIncompatible`.
    pub fn is_kernel_hot_restart_incompatible(err: &anyhow::Error) -> bool {
        todo!("RIIR-NEEDS(3b-5): is_kernel_hot_restart_incompatible")
    }

    /// RIIR-NEEDS(3b-5): `kernelHotRestartIncompatibilityReason`.
    pub fn kernel_hot_restart_incompatibility_reason(err: &anyhow::Error) -> String {
        todo!("RIIR-NEEDS(3b-5): kernel_hot_restart_incompatibility_reason")
    }

    /// RIIR-NEEDS(3b-5): kernel_runtime_degraded_linux.go `kernelRuntimeNeedsMapGrowth`.
    pub fn kernel_runtime_needs_map_growth(actual: &KernelMapCapacities, desired: &KernelMapCapacities, include_nat: bool) -> bool {
        todo!("RIIR-NEEDS(3b-5): kernel_runtime_needs_map_growth")
    }

    /// RIIR-NEEDS(3b-5): `preparedKernelRulesNeedEgressNATAutoMapFloors`.
    pub fn prepared_kernel_rules_need_egress_nat_auto_map_floors(prepared: &[PreparedKernelRule]) -> bool {
        todo!("RIIR-NEEDS(3b-5): prepared_kernel_rules_need_egress_nat_auto_map_floors")
    }

    /// RIIR-NEEDS(3b-5): `tcKernelRuntimeConfiguredMapLimits`.
    pub fn tc_kernel_runtime_configured_map_limits(rules: i64, flows: i64, nat: i64, use_egress_nat_auto_floors: bool) -> (i64, i64, i64) {
        todo!("RIIR-NEEDS(3b-5): tc_kernel_runtime_configured_map_limits")
    }

    /// RIIR-NEEDS(3b-5): kernel_runtime_retry.go `kernelRuleMatchKey`.
    #[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct KernelRuleMatchKey {}

    /// RIIR-NEEDS(3b-5): `kernelRuleMatchKeyFor`.
    pub fn kernel_rule_match_key_for(rule: &Rule) -> KernelRuleMatchKey {
        todo!("RIIR-NEEDS(3b-5): kernel_rule_match_key_for")
    }

    /// RIIR-NEEDS(3b-5): `indexKernelRulesByMatchKey`.
    pub fn index_kernel_rules_by_match_key(rules: &[Rule]) -> BTreeMap<KernelRuleMatchKey, Rule> {
        todo!("RIIR-NEEDS(3b-5): index_kernel_rules_by_match_key")
    }

    /// RIIR-NEEDS(3b-5): `matchDesiredKernelRule`.
    pub fn match_desired_kernel_rule(desired_by_key: &BTreeMap<KernelRuleMatchKey, Rule>, current: &Rule) -> Option<Rule> {
        todo!("RIIR-NEEDS(3b-5): match_desired_kernel_rule")
    }

    /// RIIR-NEEDS(3b-5): `samePreparedKernelRuleDataplane`.
    pub fn same_prepared_kernel_rule_dataplane(a: &PreparedKernelRule, b: &PreparedKernelRule) -> bool {
        todo!("RIIR-NEEDS(3b-5): same_prepared_kernel_rule_dataplane")
    }

    /// RIIR-NEEDS(3b-5): `samePreparedKernelRuleDataplaneIgnoringRuleID`.
    pub fn same_prepared_kernel_rule_dataplane_ignoring_rule_id(a: &PreparedKernelRule, b: &PreparedKernelRule) -> bool {
        todo!("RIIR-NEEDS(3b-5): same_prepared_kernel_rule_dataplane_ignoring_rule_id")
    }

    /// RIIR-NEEDS(3b-5): `samePreparedKernelRuleFlowContinuity`.
    pub fn same_prepared_kernel_rule_flow_continuity(a: &PreparedKernelRule, b: &PreparedKernelRule) -> bool {
        todo!("RIIR-NEEDS(3b-5): same_prepared_kernel_rule_flow_continuity")
    }

    /// RIIR-NEEDS(3b-5): `shouldReuseKernelRuleAfterPrepareFailure`.
    pub fn should_reuse_kernel_rule_after_prepare_failure(rule: &Rule, previous_rule: &Rule, reason: &str, allow_transient_reuse: bool) -> bool {
        todo!("RIIR-NEEDS(3b-5): should_reuse_kernel_rule_after_prepare_failure")
    }

    impl TcRuntimeState {
        /// RIIR-NEEDS(3b-5): kernel_runtime_pressure_linux.go `currentAvailabilityLocked`.
        pub fn current_availability_locked(&mut self, now: &GoTime) -> (bool, String) {
            todo!("RIIR-NEEDS(3b-5): current_availability_locked")
        }
        /// RIIR-NEEDS(3b-5): `refreshPressureLocked`.
        pub fn refresh_pressure_locked(&mut self, now: &GoTime) -> KernelRuntimePressureState {
            todo!("RIIR-NEEDS(3b-5): refresh_pressure_locked")
        }
        /// RIIR-NEEDS(3b-5): `invalidatePressureStateLocked`.
        pub fn invalidate_pressure_state_locked(&mut self) {
            todo!("RIIR-NEEDS(3b-5): invalidate_pressure_state_locked")
        }
        /// RIIR-NEEDS(3b-5): kernel_runtime_degraded_linux.go `shouldPreferFreshMapGrowthLocked`.
        pub fn should_prefer_fresh_map_growth_locked(&self, desired: &KernelMapCapacities) -> bool {
            todo!("RIIR-NEEDS(3b-5): should_prefer_fresh_map_growth_locked")
        }
        /// RIIR-NEEDS(3b-5): kernel_runtime_hotrestart_linux.go `runtimeMetadata`.
        pub fn runtime_metadata(&self) -> KernelHotRestartMetadata {
            todo!("RIIR-NEEDS(3b-5): runtime_metadata")
        }
        /// RIIR-NEEDS(3b-5): kernel_runtime_handoff_linux.go `hotRestartMetadataWithRuleState`.
        pub fn hot_restart_metadata_with_rule_state(&self, meta: KernelHotRestartMetadata) -> KernelHotRestartMetadata {
            todo!("RIIR-NEEDS(3b-5): hot_restart_metadata_with_rule_state")
        }
    }

    // ======== 3b-4: XDP files ========

    veer_ebpf::pod! {
        /// RIIR-NEEDS(3b-4): kernel_runtime_xdp_linux.go `xdpFlowValueV4`
        /// (faithful; struct flow_value_v4 of the XDP object, 72 bytes).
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

    /// RIIR-NEEDS(3b-4): kernel_runtime_xdp_bridge_linux.go `xdpBridgeTarget`
    /// (faithful).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct XdpBridgeTarget {
        pub out_if_index: i64,
        pub src_mac: [u8; 6],
        pub dst_mac: [u8; 6],
    }

    /// RIIR-NEEDS(3b-4): kernel_runtime_xdp_route_linux.go `resolveXDPDirectTarget`.
    pub fn resolve_xdp_direct_target(out_link: &Link, rule: &Rule, family: &str) -> Result<XdpBridgeTarget> {
        todo!("RIIR-NEEDS(3b-4): resolve_xdp_direct_target")
    }

    /// RIIR-NEEDS(3b-4): `isXDPBridgeLink`.
    pub fn is_xdp_bridge_link(link: &Link) -> bool {
        todo!("RIIR-NEEDS(3b-4): is_xdp_bridge_link")
    }

    /// RIIR-NEEDS(3b-4): `egressNATIngressLocalMAC`.
    pub fn egress_nat_ingress_local_mac(link: &Link) -> [u8; 6] {
        todo!("RIIR-NEEDS(3b-4): egress_nat_ingress_local_mac")
    }

    /// RIIR-NEEDS(3b-4): `lookupBridgeNeighborMAC`.
    pub fn lookup_bridge_neighbor_mac(bridge_index: i64, backend_ip: &IpAddr) -> Result<Vec<u8>> {
        todo!("RIIR-NEEDS(3b-4): lookup_bridge_neighbor_mac")
    }

    /// RIIR-NEEDS(3b-4): `isValidHardwareAddr`.
    pub fn is_valid_hardware_addr(hw: &[u8]) -> bool {
        todo!("RIIR-NEEDS(3b-4): is_valid_hardware_addr")
    }

    /// RIIR-NEEDS(3b-4): kernel_runtime_xdp_linux.go `kernelProgramID`.
    pub fn kernel_program_id(prog: Option<&Program>) -> u32 {
        todo!("RIIR-NEEDS(3b-4): kernel_program_id")
    }

    // ======== 3b-3: stats, views, observability ========

    /// RIIR-NEEDS(3b-3): kernel_runtime_observability_linux.go `kernelReconcileMetrics` (faithful).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct KernelReconcileMetrics {
        pub request_entries: i64,
        pub prepared_entries: i64,
        pub applied_entries: i64,
        pub upserts: i64,
        pub deletes: i64,
        pub attaches: i64,
        pub detaches: i64,
        pub preserved: i64,
        pub flow_purge_deleted: i64,
        pub prepare_duration: GoDuration,
        pub attach_duration: GoDuration,
        pub flow_purge_duration: GoDuration,
    }

    /// RIIR-NEEDS(3b-3): `kernelFlowPruneMetrics` (faithful).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct KernelFlowPruneMetrics {
        pub budget: i64,
        pub scanned: i64,
        pub deleted: i64,
    }

    /// RIIR-NEEDS(3b-3): `kernelRuntimeObservabilityState`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelRuntimeObservabilityState {}

    impl KernelRuntimeObservabilityState {
        /// RIIR-NEEDS(3b-3): `recordReconcile`.
        pub fn record_reconcile(
            &mut self,
            start: &GoTime,
            duration: GoDuration,
            metrics: &KernelReconcileMetrics,
            err: Option<&anyhow::Error>,
            results: &KernelRuleApplyResults,
        ) {
            todo!("RIIR-NEEDS(3b-3): KernelRuntimeObservabilityState::record_reconcile")
        }
        /// RIIR-NEEDS(3b-3): `recordMaintain`.
        pub fn record_maintain(&mut self, start: &GoTime, duration: GoDuration, prune: &KernelFlowPruneMetrics, err: Option<&anyhow::Error>) {
            todo!("RIIR-NEEDS(3b-3): KernelRuntimeObservabilityState::record_maintain")
        }
    }

    /// RIIR-NEEDS(3b-3): kernel_runtime_view_linux.go `kernelRuntimeMapEngine`.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct KernelRuntimeMapEngine {}

    /// RIIR-NEEDS(3b-3): `kernelRuntimeMapRefs` (faithful; the maps are
    /// borrowed from a collection or a snapshot).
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

    impl<'a> KernelRuntimeMapRefs<'a> {
        /// RIIR-NEEDS(3b-3): `hasFlows`.
        pub fn has_flows(&self) -> bool {
            todo!("RIIR-NEEDS(3b-3): KernelRuntimeMapRefs::has_flows")
        }
        /// RIIR-NEEDS(3b-3): `hasNAT`.
        pub fn has_nat(&self) -> bool {
            todo!("RIIR-NEEDS(3b-3): KernelRuntimeMapRefs::has_nat")
        }
        /// RIIR-NEEDS(3b-2): kernel_runtime_occupancy_linux.go `natBankV4`.
        pub fn nat_bank_v4(&self) -> KernelNATBankMaps<'a> {
            todo!("RIIR-NEEDS(3b-2): KernelRuntimeMapRefs::nat_bank_v4")
        }
        /// RIIR-NEEDS(3b-2): `natOldBankV4`.
        pub fn nat_old_bank_v4(&self) -> KernelNATBankMaps<'a> {
            todo!("RIIR-NEEDS(3b-2): KernelRuntimeMapRefs::nat_old_bank_v4")
        }
        /// RIIR-NEEDS(3b-2): `natBankV6`.
        pub fn nat_bank_v6(&self) -> KernelNATBankMaps<'a> {
            todo!("RIIR-NEEDS(3b-2): KernelRuntimeMapRefs::nat_bank_v6")
        }
        /// RIIR-NEEDS(3b-2): `natOldBankV6`.
        pub fn nat_old_bank_v6(&self) -> KernelNATBankMaps<'a> {
            todo!("RIIR-NEEDS(3b-2): KernelRuntimeMapRefs::nat_old_bank_v6")
        }
    }

    /// RIIR-NEEDS(3b-3): `kernelRuntimeMapSnapshot` (Go: source, refs,
    /// stats, diag; it owns second handles of the maps).
    #[derive(Debug, Default)]
    pub struct KernelRuntimeMapSnapshot {}

    impl KernelRuntimeMapSnapshot {
        /// RIIR-NEEDS(3b-3): the snapshot's `refs`.
        pub fn refs(&self) -> KernelRuntimeMapRefs<'_> {
            todo!("RIIR-NEEDS(3b-3): KernelRuntimeMapSnapshot::refs")
        }
        /// RIIR-NEEDS(3b-3): the snapshot's `stats`.
        pub fn stats(&self) -> Option<&Map> {
            todo!("RIIR-NEEDS(3b-3): KernelRuntimeMapSnapshot::stats")
        }
    }

    /// RIIR-NEEDS(3b-3): `kernelRuntimeMapCountSnapshot`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelRuntimeMapCountSnapshot {}

    /// RIIR-NEEDS(3b-3): kernel_runtime_stats_linux.go `kernelFlowPruneState`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelFlowPruneState {}

    impl KernelFlowPruneState {
        /// RIIR-NEEDS(3b-3): `reset`.
        pub fn reset(&mut self) {
            todo!("RIIR-NEEDS(3b-3): KernelFlowPruneState::reset")
        }
    }

    /// RIIR-NEEDS(3b-3): `kernelNATPruneState`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelNATPruneState {}

    /// RIIR-NEEDS(3b-3): `kernelStatsValueV4`.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct KernelStatsValueV4 {}

    /// RIIR-NEEDS(3b-3): the type of `kernelFlowLiveStateSnapshot.OrphanFrontsByBank`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelOrphanFrontsByBank {}

    /// RIIR-NEEDS(3b-3): `kernelNATBankUsage`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelNATBankUsage {}

    /// RIIR-NEEDS(3b-3): `kernelFlowLiveStateSnapshot` (the fields
    /// Maintain reads).
    #[derive(Debug, Clone, Default)]
    pub struct KernelFlowLiveStateSnapshot {
        pub by_rule_id: BTreeMap<u32, KernelStatsValueV4>,
        pub orphan_fronts_by_bank: KernelOrphanFrontsByBank,
        pub nat_by_bank: KernelNATBankUsage,
        pub flow_entries: i64,
    }

    /// RIIR-NEEDS(3b-3): the results of `pruneOrphanKernelNATBanks`
    /// (Go: natEntries, deleted, a third count, nextState).
    #[derive(Debug, Clone, Default)]
    pub struct KernelNATBankPruneResult {
        pub nat_entries: i64,
        pub deleted: i64,
        pub reclaimed: i64,
        pub next_state: KernelNATPruneState,
    }

    /// RIIR-NEEDS(3b-3): `staleKernelFlow` (faithful).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct StaleKernelFlow {
        pub key: TcFlowKeyV4,
        pub value: TcFlowValueV4,
    }

    /// RIIR-NEEDS(3b-3): `staleKernelFlowV6` (faithful).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct StaleKernelFlowV6 {
        pub key: TcFlowKeyV6,
        pub value: TcFlowValueV6,
    }

    /// RIIR-NEEDS(3b-3): kernel_runtime_view_linux.go `kernelAttachmentExpectation`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelAttachmentExpectation {}

    /// RIIR-NEEDS(3b-3): `kernelAttachmentObservation`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelAttachmentObservation {}

    /// RIIR-NEEDS(3b-3): `kernelRuntimeMapRefsFromCollection`.
    pub fn kernel_runtime_map_refs_from_collection(coll: Option<&Collection>) -> KernelRuntimeMapRefs<'_> {
        todo!("RIIR-NEEDS(3b-3): kernel_runtime_map_refs_from_collection")
    }

    /// RIIR-NEEDS(3b-3): `snapshotKernelRuntimeMaps`.
    pub fn snapshot_kernel_runtime_maps(coll: Option<&Collection>, clone_stats: bool, clone_diag: bool) -> Result<KernelRuntimeMapSnapshot> {
        todo!("RIIR-NEEDS(3b-3): snapshot_kernel_runtime_maps")
    }

    /// RIIR-NEEDS(3b-3): `snapshotCollectionMap`.
    pub fn snapshot_collection_map<'a>(coll: Option<&'a Collection>, name: &str) -> Option<&'a Map> {
        todo!("RIIR-NEEDS(3b-3): snapshot_collection_map")
    }

    /// RIIR-NEEDS(3b-3): `cloneKernelRuntimeMap`.
    pub fn clone_kernel_runtime_map(m: Option<&Map>, label: &str) -> Result<Option<Map>> {
        todo!("RIIR-NEEDS(3b-3): clone_kernel_runtime_map")
    }

    /// RIIR-NEEDS(3b-3): `snapshotKernelStatsFromMap`.
    pub fn snapshot_kernel_stats_from_map(
        stats_map: Option<&Map>,
        corrections: &BTreeMap<u32, KernelRuleStats>,
    ) -> Result<crate::kernel_runtime::KernelRuleStatsSnapshot> {
        todo!("RIIR-NEEDS(3b-3): snapshot_kernel_stats_from_map")
    }

    /// RIIR-NEEDS(3b-3): `mergeKernelStatsCorrections`.
    pub fn merge_kernel_stats_corrections(dst: &mut BTreeMap<u32, KernelRuleStats>, delta: &BTreeMap<u32, KernelRuleStats>) {
        todo!("RIIR-NEEDS(3b-3): merge_kernel_stats_corrections")
    }

    /// RIIR-NEEDS(3b-3): `kernelStatsCorrectionsEqual`.
    pub fn kernel_stats_corrections_equal(a: &BTreeMap<u32, KernelRuleStats>, b: &BTreeMap<u32, KernelRuleStats>) -> bool {
        todo!("RIIR-NEEDS(3b-3): kernel_stats_corrections_equal")
    }

    /// RIIR-NEEDS(3b-3): `syncKernelLiveStatsCorrections`.
    pub fn sync_kernel_live_stats_corrections(dst: &mut BTreeMap<u32, KernelRuleStats>, exact: &BTreeMap<u32, KernelRuleStats>) {
        todo!("RIIR-NEEDS(3b-3): sync_kernel_live_stats_corrections")
    }

    /// RIIR-NEEDS(3b-3): `reconcileKernelStatsCorrectionFromCandidates`.
    pub fn reconcile_kernel_stats_correction_from_candidates(
        stats_map: Option<&Map>,
        live: &BTreeMap<u32, KernelStatsValueV4>,
        current: &BTreeMap<u32, KernelRuleStats>,
    ) -> Result<BTreeMap<u32, KernelRuleStats>> {
        todo!("RIIR-NEEDS(3b-3): reconcile_kernel_stats_correction_from_candidates")
    }

    /// RIIR-NEEDS(3b-3): `reconcileKernelStatsCorrectionFromRuntimeMaps`.
    pub fn reconcile_kernel_stats_correction_from_runtime_maps(
        stats_map: Option<&Map>,
        refs: &KernelRuntimeMapRefs<'_>,
    ) -> Result<BTreeMap<u32, KernelRuleStats>> {
        todo!("RIIR-NEEDS(3b-3): reconcile_kernel_stats_correction_from_runtime_maps")
    }

    /// RIIR-NEEDS(3b-3): `copyKernelStatsMap`.
    pub fn copy_kernel_stats_map(dst: Option<&Map>, src: &Map) -> Result<()> {
        todo!("RIIR-NEEDS(3b-3): copy_kernel_stats_map")
    }

    /// RIIR-NEEDS(3b-3): `pruneStaleKernelFlowsMap` (corrections and
    /// metrics stand with the error).
    pub fn prune_stale_kernel_flows_map(
        rules_map: Option<&Map>,
        flows_map: &Map,
        nat: KernelNATBankMaps<'_>,
        state: &mut KernelFlowPruneState,
        budget: i64,
        tcp_idle_timeout_ns: u64,
    ) -> (BTreeMap<u32, KernelRuleStats>, KernelFlowPruneMetrics, Result<()>) {
        todo!("RIIR-NEEDS(3b-3): prune_stale_kernel_flows_map")
    }

    /// RIIR-NEEDS(3b-3): `pruneStaleKernelFlowsV6InCollection`.
    pub fn prune_stale_kernel_flows_v6_in_collection(
        rules_map: Option<&Map>,
        flows_map: &Map,
        nat: KernelNATBankMaps<'_>,
        state: &mut KernelFlowPruneState,
        budget: i64,
        tcp_idle_timeout_ns: u64,
    ) -> (BTreeMap<u32, KernelRuleStats>, KernelFlowPruneMetrics, Result<()>) {
        todo!("RIIR-NEEDS(3b-3): prune_stale_kernel_flows_v6_in_collection")
    }

    /// RIIR-NEEDS(3b-3): `pruneOrphanKernelFlowFrontBanks`.
    pub fn prune_orphan_kernel_flow_front_banks(
        refs: &KernelRuntimeMapRefs<'_>,
        orphans: &KernelOrphanFrontsByBank,
        flow_prune_state: KernelFlowPruneState,
        old_flow_prune_state: KernelFlowPruneState,
    ) -> (KernelFlowPruneState, KernelFlowPruneState, i64, Result<()>) {
        todo!("RIIR-NEEDS(3b-3): prune_orphan_kernel_flow_front_banks")
    }

    /// RIIR-NEEDS(3b-3): `pruneOrphanKernelNATBanks`.
    pub fn prune_orphan_kernel_nat_banks(
        refs: &KernelRuntimeMapRefs<'_>,
        used: &KernelNATBankUsage,
        state: KernelNATPruneState,
    ) -> Result<KernelNATBankPruneResult> {
        todo!("RIIR-NEEDS(3b-3): prune_orphan_kernel_nat_banks")
    }

    /// RIIR-NEEDS(3b-3): `snapshotKernelLiveStateFromRuntimeMapRefs`.
    pub fn snapshot_kernel_live_state_from_runtime_map_refs(refs: &KernelRuntimeMapRefs<'_>, include_nat: bool) -> Result<KernelFlowLiveStateSnapshot> {
        todo!("RIIR-NEEDS(3b-3): snapshot_kernel_live_state_from_runtime_map_refs")
    }

    /// RIIR-NEEDS(3b-3): `deleteKernelFlowSessionWithError` (the count
    /// stands with the error).
    pub fn delete_kernel_flow_session_with_error(
        flows_map: &Map,
        nat: KernelNATBankMaps<'_>,
        stale: &StaleKernelFlow,
        corrections: &mut BTreeMap<u32, KernelRuleStats>,
        require_exact_value: bool,
    ) -> (i64, Result<()>) {
        todo!("RIIR-NEEDS(3b-3): delete_kernel_flow_session_with_error")
    }

    /// RIIR-NEEDS(3b-3): `deleteKernelFlowSessionV6WithError`.
    pub fn delete_kernel_flow_session_v6_with_error(
        flows_map: &Map,
        nat: KernelNATBankMaps<'_>,
        stale: &StaleKernelFlowV6,
        corrections: &mut BTreeMap<u32, KernelRuleStats>,
        require_exact_value: bool,
    ) -> (i64, Result<()>) {
        todo!("RIIR-NEEDS(3b-3): delete_kernel_flow_session_v6_with_error")
    }

    /// RIIR-NEEDS(3b-3): `kernelFlowValueFromXDP`.
    pub fn kernel_flow_value_from_xdp(value: &XdpFlowValueV4) -> TcFlowValueV4 {
        todo!("RIIR-NEEDS(3b-3): kernel_flow_value_from_xdp")
    }

    /// RIIR-NEEDS(3b-3): `kernelFlowMaintenanceBudgetForCapacity`.
    pub fn kernel_flow_maintenance_budget_for_capacity(capacity: i64) -> i64 {
        todo!("RIIR-NEEDS(3b-3): kernel_flow_maintenance_budget_for_capacity")
    }

    /// RIIR-NEEDS(3b-3): `kernelRuntimeFlowMapCapacity`.
    pub fn kernel_runtime_flow_map_capacity(refs: &KernelRuntimeMapRefs<'_>) -> i64 {
        todo!("RIIR-NEEDS(3b-3): kernel_runtime_flow_map_capacity")
    }

    /// RIIR-NEEDS(3b-3): `lookupKernelFlowMigrationStateFlags` (flags, found).
    pub fn lookup_kernel_flow_migration_state_flags(m: Option<&Map>) -> Result<(u32, bool)> {
        todo!("RIIR-NEEDS(3b-3): lookup_kernel_flow_migration_state_flags")
    }

    /// RIIR-NEEDS(3b-3): `countKernelFlowMapEntries`.
    pub fn count_kernel_flow_map_entries(m: &Map) -> Result<i64> {
        todo!("RIIR-NEEDS(3b-3): count_kernel_flow_map_entries")
    }

    /// RIIR-NEEDS(3b-3): `countKernelFlowMapEntriesV6`.
    pub fn count_kernel_flow_map_entries_v6(m: &Map) -> Result<i64> {
        todo!("RIIR-NEEDS(3b-3): count_kernel_flow_map_entries_v6")
    }

    /// RIIR-NEEDS(3b-3): `effectiveKernelAttachmentRuleSets`.
    pub fn effective_kernel_attachment_rule_sets(prepared: &[PreparedKernelRule], stored: &KernelAttachmentRuleSets) -> KernelAttachmentRuleSets {
        todo!("RIIR-NEEDS(3b-3): effective_kernel_attachment_rule_sets")
    }

    /// RIIR-NEEDS(3b-3): `kernelAttachmentExpectationForPlan`.
    pub fn kernel_attachment_expectation_for_plan(plan: &KernelAttachmentPlan<'_>) -> KernelAttachmentExpectation {
        todo!("RIIR-NEEDS(3b-3): kernel_attachment_expectation_for_plan")
    }

    /// RIIR-NEEDS(3b-3): `kernelAttachmentObservations`.
    pub fn kernel_attachment_observations(
        keys: &[KernelAttachmentKey],
        attachments: &[KernelAttachment],
    ) -> BTreeMap<KernelAttachmentKey, KernelAttachmentObservation> {
        todo!("RIIR-NEEDS(3b-3): kernel_attachment_observations")
    }

    /// RIIR-NEEDS(3b-3): `kernelAttachmentObservationMatchesExpectation`.
    pub fn kernel_attachment_observation_matches_expectation(observed: &KernelAttachmentObservation, expected: &KernelAttachmentExpectation) -> bool {
        todo!("RIIR-NEEDS(3b-3): kernel_attachment_observation_matches_expectation")
    }

    /// RIIR-NEEDS(3b-3): `kernelAttachmentsHealthyForRuleSets`.
    pub fn kernel_attachments_healthy_for_rule_sets(
        sets: &KernelAttachmentRuleSets,
        attachments: &[KernelAttachment],
        programs: &KernelAttachmentPrograms<'_>,
    ) -> bool {
        todo!("RIIR-NEEDS(3b-3): kernel_attachments_healthy_for_rule_sets")
    }

    impl TcRuntimeState {
        /// RIIR-NEEDS(3b-3): `currentRuntimeMapCountsLocked`.
        pub fn current_runtime_map_counts_locked(&mut self, now: &GoTime) -> KernelRuntimeMapCountSnapshot {
            todo!("RIIR-NEEDS(3b-3): current_runtime_map_counts_locked")
        }
        /// RIIR-NEEDS(3b-3): `invalidateRuntimeMapCountCacheLocked`.
        pub fn invalidate_runtime_map_count_cache_locked(&mut self) {
            todo!("RIIR-NEEDS(3b-3): invalidate_runtime_map_count_cache_locked")
        }
    }

    // ======== 3b-2: kernel helpers ========

    /// RIIR-NEEDS(3b-2): kernel_tc_flow_cache_linux.go `kernelTCFlowCacheStateMapName`.
    pub const KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME: &str = "tc_flow_cache_state_v4";
    /// RIIR-NEEDS(3b-2): kernel_tc_icmp_error_linux.go `kernelTCICMPErrorChainMapName`.
    pub const KERNEL_TC_ICMP_ERROR_CHAIN_MAP_NAME: &str = "tc_icmp_error_chain_v4";
    /// RIIR-NEEDS(3b-2): `kernelICMPErrorForwardProgramName`.
    pub const KERNEL_ICMP_ERROR_FORWARD_PROGRAM_NAME: &str = "icmp_error_forward_v4";
    /// RIIR-NEEDS(3b-2): `kernelICMPErrorReplyProgramName`.
    pub const KERNEL_ICMP_ERROR_REPLY_PROGRAM_NAME: &str = "icmp_error_reply_v4";
    /// RIIR-NEEDS(3b-2): kernel_tc_fragment_linux.go `kernelTCFragmentChainMapName`.
    pub const KERNEL_TC_FRAGMENT_CHAIN_MAP_NAME: &str = "tc_fragment_chain_v4";
    /// RIIR-NEEDS(3b-2): `kernelFragmentForwardProgramName`.
    pub const KERNEL_FRAGMENT_FORWARD_PROGRAM_NAME: &str = "fragment_forward_v4";
    /// RIIR-NEEDS(3b-2): `kernelFragmentReplyProgramName`.
    pub const KERNEL_FRAGMENT_REPLY_PROGRAM_NAME: &str = "fragment_reply_v4";
    /// RIIR-NEEDS(3b-2): kernel_tc_egress_nat_new_linux.go `kernelTCEgressNATNewChainMapName`.
    pub const KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME: &str = "tc_egress_nat_new_chain_v4";
    /// RIIR-NEEDS(3b-2): `kernelForwardEgressNATNewProgramName`.
    pub const KERNEL_FORWARD_EGRESS_NAT_NEW_PROGRAM_NAME: &str = "forward_ingress_v4_egress_nat_new";

    /// RIIR-NEEDS(3b-2): kernel_capacity_linux.go `kernelMapCapacities`
    /// (Go aliases kernelcap.MapCapacities).
    pub type KernelMapCapacities = veer_sys::kernelcap::capacity::MapCapacities;

    veer_ebpf::pod! {
        /// RIIR-NEEDS(3b-2): kernel_dualstack_maps_linux.go `tcRuleKeyV6` (faithful, 24 bytes).
        #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct TcRuleKeyV6 {
            pub if_index: u32,
            pub dst_addr: [u8; 16],
            pub dst_port: u16,
            pub proto: u8,
            pub pad: u8,
        }
    }

    veer_ebpf::pod! {
        /// RIIR-NEEDS(3b-2): `tcRuleValueV6` (faithful, 64 bytes).
        #[derive(Debug, PartialEq, Eq, Hash)]
        pub struct TcRuleValueV6 {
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
        /// RIIR-NEEDS(3b-2): `tcFlowKeyV6` (faithful, 44 bytes).
        #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct TcFlowKeyV6 {
            pub if_index: u32,
            pub src_addr: [u8; 16],
            pub dst_addr: [u8; 16],
            pub src_port: u16,
            pub dst_port: u16,
            pub proto: u8,
            pub pad: [u8; 3],
        }
    }

    veer_ebpf::pod! {
        /// RIIR-NEEDS(3b-2): `tcFlowFastV6` (faithful, 56 bytes).
        #[derive(Debug, PartialEq, Eq, Hash)]
        pub struct TcFlowFastV6 {
            pub stamp: u32,
            pub out_if_index: u32,
            pub in_if_index: u32,
            pub max_len: u16,
            pub dst_port: u16,
            pub dmac: [u8; 6],
            pub smac: [u8; 6],
            pub in_dmac: [u8; 6],
            pub pad: [u8; 2],
            pub dst_addr: [u8; 16],
            pub pad2: u32,
        }
    }

    veer_ebpf::pod! {
        /// RIIR-NEEDS(3b-2): `tcFlowValueV6` (faithful, 168 bytes).
        #[derive(Debug, PartialEq, Eq, Hash)]
        pub struct TcFlowValueV6 {
            pub rule_id: u32,
            pub front_addr: [u8; 16],
            pub client_addr: [u8; 16],
            pub nat_addr: [u8; 16],
            pub in_if_index: u32,
            pub front_port: u16,
            pub client_port: u16,
            pub nat_port: u16,
            pub flags: u16,
            pub front_mac: [u8; 6],
            pub client_mac: [u8; 6],
            pub pad: u32,
            pub last_seen_ns: u64,
            pub front_close_seen_ns: u64,
            pub rule_revision: u64,
            pub session_id: u64,
            pub fast: TcFlowFastV6,
        }
    }

    impl TcFlowValueV6 {
        /// RIIR-NEEDS(3b-2): `UnmarshalBinary`: a 168-byte TC or 112-byte
        /// XDP entry.
        pub fn unmarshal_binary(data: &[u8]) -> Result<TcFlowValueV6> {
            todo!("RIIR-NEEDS(3b-2): TcFlowValueV6::unmarshal_binary")
        }
    }

    veer_ebpf::pod! {
        /// RIIR-NEEDS(3b-2): `tcNATPortKeyV6` (faithful, 24 bytes).
        #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct TcNATPortKeyV6 {
            pub if_index: u32,
            pub nat_addr: [u8; 16],
            pub nat_port: u16,
            pub proto: u8,
            pub pad: u8,
        }
    }

    /// RIIR-NEEDS(3b-2): kernel_prepared_rule.go `kernelPreparedAddr`
    /// (Go `[16]byte`; IPv4 in the last four bytes).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct KernelPreparedAddr(pub [u8; 16]);

    impl KernelPreparedAddr {
        /// RIIR-NEEDS(3b-2): `isZero`.
        pub fn is_zero(&self) -> bool {
            todo!("RIIR-NEEDS(3b-2): KernelPreparedAddr::is_zero")
        }
        /// RIIR-NEEDS(3b-2): `ipv4Uint32`.
        pub fn ipv4_uint32(&self) -> Result<u32> {
            todo!("RIIR-NEEDS(3b-2): KernelPreparedAddr::ipv4_uint32")
        }
    }

    /// RIIR-NEEDS(3b-2): `kernelPreparedRuleSpec` (faithful).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct KernelPreparedRuleSpec {
        pub family: String,
        pub dst_addr: KernelPreparedAddr,
        pub backend_addr: KernelPreparedAddr,
        pub nat_addr: KernelPreparedAddr,
    }

    /// RIIR-NEEDS(3b-2): `kernelPreparedAddrFromIPv4Uint32`.
    pub fn kernel_prepared_addr_from_ipv4_uint32(value: u32) -> KernelPreparedAddr {
        todo!("RIIR-NEEDS(3b-2): kernel_prepared_addr_from_ipv4_uint32")
    }

    /// RIIR-NEEDS(3b-2): `buildKernelPreparedForwardRuleSpec` (`resolve_nat`
    /// returns Go's nil IP as None).
    pub fn build_kernel_prepared_forward_rule_spec(
        rule: &Rule,
        resolve_nat: &mut dyn FnMut(&str) -> Result<Option<IpAddr>>,
    ) -> Result<KernelPreparedRuleSpec> {
        todo!("RIIR-NEEDS(3b-2): build_kernel_prepared_forward_rule_spec")
    }

    /// RIIR-NEEDS(3b-2): kernel_dualstack_maps_linux.go `kernelPreparedRuleFamily`.
    pub fn kernel_prepared_rule_family(item: &PreparedKernelRule) -> &'static str {
        todo!("RIIR-NEEDS(3b-2): kernel_prepared_rule_family")
    }

    /// RIIR-NEEDS(3b-2): `encodePreparedKernelRuleV4`.
    pub fn encode_prepared_kernel_rule_v4(item: &PreparedKernelRule) -> Result<(TcRuleKeyV4, TcRuleValueV4)> {
        todo!("RIIR-NEEDS(3b-2): encode_prepared_kernel_rule_v4")
    }

    /// RIIR-NEEDS(3b-2): `encodePreparedKernelRuleV6`.
    pub fn encode_prepared_kernel_rule_v6(item: &PreparedKernelRule) -> Result<(TcRuleKeyV6, TcRuleValueV6)> {
        todo!("RIIR-NEEDS(3b-2): encode_prepared_kernel_rule_v6")
    }

    /// RIIR-NEEDS(3b-2): `assignPreparedKernelRuleRevision`.
    pub fn assign_prepared_kernel_rule_revision(item: &mut PreparedKernelRule) -> Result<()> {
        todo!("RIIR-NEEDS(3b-2): assign_prepared_kernel_rule_revision")
    }

    /// RIIR-NEEDS(3b-2): `preparedKernelRuleFlowRevision`.
    pub fn prepared_kernel_rule_flow_revision(item: &PreparedKernelRule) -> Result<u64> {
        todo!("RIIR-NEEDS(3b-2): prepared_kernel_rule_flow_revision")
    }

    /// RIIR-NEEDS(3b-2): `compareKernelPreparedAddr`.
    pub fn compare_kernel_prepared_addr(a: &KernelPreparedAddr, b: &KernelPreparedAddr) -> Ordering {
        todo!("RIIR-NEEDS(3b-2): compare_kernel_prepared_addr")
    }

    /// RIIR-NEEDS(3b-2): kernel_map_abi_linux.go `kernelMapABIContract`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelMapABIContract {}

    /// RIIR-NEEDS(3b-2): `validatePresentKernelMapABIContracts`.
    pub fn validate_present_kernel_map_abi_contracts(spec: &CollectionSpec, object_label: &str, contracts: &[KernelMapABIContract]) -> Result<()> {
        todo!("RIIR-NEEDS(3b-2): validate_present_kernel_map_abi_contracts")
    }

    /// RIIR-NEEDS(3b-2): `tcKernelMapABIContracts`.
    pub fn tc_kernel_map_abi_contracts() -> Vec<KernelMapABIContract> {
        todo!("RIIR-NEEDS(3b-2): tc_kernel_map_abi_contracts")
    }

    /// RIIR-NEEDS(3b-2): kernel_runtime_capability_linux.go `tcKernelRuntimeCapabilityUnavailableReason`.
    pub fn tc_kernel_runtime_capability_unavailable_reason() -> String {
        todo!("RIIR-NEEDS(3b-2): tc_kernel_runtime_capability_unavailable_reason")
    }

    /// RIIR-NEEDS(3b-2): kernel_nat_port_window_linux.go `effectiveKernelNATPortWindow`.
    pub fn effective_kernel_nat_port_window(engine: &str, configured_min: i64, configured_max: i64) -> (i64, i64) {
        todo!("RIIR-NEEDS(3b-2): effective_kernel_nat_port_window")
    }

    /// RIIR-NEEDS(3b-2): kernel_capacity_linux.go `desiredKernelMapCapacitiesWithOccupancy`.
    pub fn desired_kernel_map_capacities_with_occupancy(
        rules_configured_limit: i64,
        flows_configured_limit: i64,
        nat_configured_limit: i64,
        requested_entries: i64,
        counts: &KernelRuntimeMapCountSnapshot,
        include_nat: bool,
        adaptive_flows: bool,
        adaptive_nat: bool,
    ) -> KernelMapCapacities {
        todo!("RIIR-NEEDS(3b-2): desired_kernel_map_capacities_with_occupancy")
    }

    /// RIIR-NEEDS(3b-2): `applyKernelMapCapacitiesWithOccupancy`.
    pub fn apply_kernel_map_capacities_with_occupancy(
        spec: &mut CollectionSpec,
        rules_configured_limit: i64,
        flows_configured_limit: i64,
        nat_configured_limit: i64,
        requested_entries: i64,
        counts: &KernelRuntimeMapCountSnapshot,
        include_nat: bool,
        adaptive_flows: bool,
        adaptive_nat: bool,
    ) -> Result<KernelMapCapacities> {
        todo!("RIIR-NEEDS(3b-2): apply_kernel_map_capacities_with_occupancy")
    }

    /// RIIR-NEEDS(3b-2): kernel_runtime_occupancy_linux.go `kernelNATBankMaps` (faithful).
    #[derive(Debug, Clone, Copy, Default)]
    pub struct KernelNATBankMaps<'a> {
        pub ports: Option<&'a Map>,
        pub peers: Option<&'a Map>,
    }

    /// RIIR-NEEDS(3b-2): `syncKernelOccupancyMapForRuntimeRefs`.
    pub fn sync_kernel_occupancy_map_for_runtime_refs(refs: &KernelRuntimeMapRefs<'_>, flows_entries: i64, nat_entries: i64) -> Result<()> {
        todo!("RIIR-NEEDS(3b-2): sync_kernel_occupancy_map_for_runtime_refs")
    }

    /// RIIR-NEEDS(3b-2): `syncKernelOccupancyMapFromCollectionExact`.
    pub fn sync_kernel_occupancy_map_from_collection_exact(coll: &Collection, include_nat: bool) -> Result<()> {
        todo!("RIIR-NEEDS(3b-2): sync_kernel_occupancy_map_from_collection_exact")
    }

    /// RIIR-NEEDS(3b-2): kernel_local_nets_linux.go `syncKernelEgressNATLocalMaps`.
    pub fn sync_kernel_egress_nat_local_maps(addrs: Option<&Map>, nets: Option<&Map>, inv: &KernelEgressNATLocalInventory) -> Result<()> {
        todo!("RIIR-NEEDS(3b-2): sync_kernel_egress_nat_local_maps")
    }

    /// RIIR-NEEDS(3b-2): kernel_runtime_tc_bridge_linux.go `resolveTCBridgeParentMapping`.
    pub fn resolve_tc_bridge_parent_mapping(link: &Link) -> Option<KernelIfParentMapping> {
        todo!("RIIR-NEEDS(3b-2): resolve_tc_bridge_parent_mapping")
    }

    /// RIIR-NEEDS(3b-2): `resolveTCInboundLinks`.
    pub fn resolve_tc_inbound_links(in_link: &Link) -> Result<Vec<Link>> {
        todo!("RIIR-NEEDS(3b-2): resolve_tc_inbound_links")
    }

    /// RIIR-NEEDS(3b-2): `resolveTCOutboundPath`.
    pub fn resolve_tc_outbound_path(out_link: &Link, rule: &Rule) -> Result<PreparedKernelPath> {
        todo!("RIIR-NEEDS(3b-2): resolve_tc_outbound_path")
    }

    /// RIIR-NEEDS(3b-2): `resolveTCReplyAttachments`.
    pub fn resolve_tc_reply_attachments(out_link: &Link, out_if_index: i64) -> Result<(Vec<i64>, Vec<KernelIfParentMapping>)> {
        todo!("RIIR-NEEDS(3b-2): resolve_tc_reply_attachments")
    }

    /// RIIR-NEEDS(3b-2): kernel_egress_nat_redirect_linux.go `resolveKernelEgressNATPreparedL2Redirect`.
    pub fn resolve_kernel_egress_nat_prepared_l2_redirect(out_link: &Link) -> Result<([u8; 6], [u8; 6])> {
        todo!("RIIR-NEEDS(3b-2): resolve_kernel_egress_nat_prepared_l2_redirect")
    }

    /// RIIR-NEEDS(3b-2): `kernelEgressNATExitWithoutARP`.
    pub fn kernel_egress_nat_exit_without_arp(out_link: &Link) -> Option<[u8; 6]> {
        todo!("RIIR-NEEDS(3b-2): kernel_egress_nat_exit_without_arp")
    }

    /// RIIR-NEEDS(3b-2): kernel_tcp_idle_timeout_linux.go `kernelTCPIdleTimeoutState`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelTCPIdleTimeoutState {}

    impl KernelTCPIdleTimeoutState {
        /// RIIR-NEEDS(3b-2): `auto`.
        pub fn auto(&self) -> bool {
            todo!("RIIR-NEEDS(3b-2): KernelTCPIdleTimeoutState::auto")
        }
        /// RIIR-NEEDS(3b-2): `observeFlowUsage`.
        pub fn observe_flow_usage(&mut self, entries: i64, capacity: i64) -> bool {
            todo!("RIIR-NEEDS(3b-2): KernelTCPIdleTimeoutState::observe_flow_usage")
        }
        /// RIIR-NEEDS(3b-2): `effectiveTimeoutNS`.
        pub fn effective_timeout_ns(&self) -> u64 {
            todo!("RIIR-NEEDS(3b-2): KernelTCPIdleTimeoutState::effective_timeout_ns")
        }
    }

    /// RIIR-NEEDS(3b-2): `newKernelTCPIdleTimeoutState`.
    pub fn new_kernel_tcp_idle_timeout_state(configured_seconds: i64) -> KernelTCPIdleTimeoutState {
        todo!("RIIR-NEEDS(3b-2): new_kernel_tcp_idle_timeout_state")
    }

    /// RIIR-NEEDS(3b-2): `logKernelTCPIdleTimeoutTransition`.
    pub fn log_kernel_tcp_idle_timeout_transition(engine: &str, previous: &KernelTCPIdleTimeoutState, next: &KernelTCPIdleTimeoutState) {
        todo!("RIIR-NEEDS(3b-2): log_kernel_tcp_idle_timeout_transition")
    }

    /// RIIR-NEEDS(3b-2): kernel_tc_flow_cache_linux.go `kernelTCFlowCacheDisabledBy`.
    pub fn kernel_tc_flow_cache_disabled_by(reply_l2_cache: bool, redirect_neigh_fast: bool) -> String {
        todo!("RIIR-NEEDS(3b-2): kernel_tc_flow_cache_disabled_by")
    }

    /// RIIR-NEEDS(3b-2): `configureKernelTCFlowCache`.
    pub fn configure_kernel_tc_flow_cache(m: Option<&Map>, enabled: bool) -> Result<()> {
        todo!("RIIR-NEEDS(3b-2): configure_kernel_tc_flow_cache")
    }

    /// RIIR-NEEDS(3b-2): `invalidateKernelTCFlowCache`.
    pub fn invalidate_kernel_tc_flow_cache(m: Option<&Map>) -> bool {
        todo!("RIIR-NEEDS(3b-2): invalidate_kernel_tc_flow_cache")
    }

    /// RIIR-NEEDS(3b-2): `settleKernelTCFlowCache`.
    pub fn settle_kernel_tc_flow_cache(m: Option<&Map>) {
        todo!("RIIR-NEEDS(3b-2): settle_kernel_tc_flow_cache")
    }

    /// RIIR-NEEDS(3b-2): `withoutUnplannedFlowCache`.
    pub fn without_unplanned_flow_cache(attachments: &[KernelAttachment], planned: &[KernelAttachment]) -> Vec<KernelAttachment> {
        todo!("RIIR-NEEDS(3b-2): without_unplanned_flow_cache")
    }

    /// RIIR-NEEDS(3b-2): kernel_tc_ifindex_hints_linux.go `narrowKernelTCIfindexHints`.
    pub fn narrow_kernel_tc_ifindex_hints(coll: &Collection, prepared: &[PreparedKernelRule]) -> Result<()> {
        todo!("RIIR-NEEDS(3b-2): narrow_kernel_tc_ifindex_hints")
    }

    /// RIIR-NEEDS(3b-2): `widenKernelTCIfindexHints`.
    pub fn widen_kernel_tc_ifindex_hints(
        coll: &Collection,
        current: &[PreparedKernelRule],
        next: &[PreparedKernelRule],
        next_parents: &BTreeMap<u32, u32>,
    ) -> Result<()> {
        todo!("RIIR-NEEDS(3b-2): widen_kernel_tc_ifindex_hints")
    }

    /// RIIR-NEEDS(3b-2): kernel_tc_tcx_linux.go `kernelTCXSlot` (faithful;
    /// shared by the attachments of one position, as Go's pointer is).
    #[derive(Debug, Default)]
    pub struct KernelTCXSlot {
        pub link: Option<veer_ebpf::link::Link>,
        pub link_id: u32,
    }

    /// RIIR-NEEDS(3b-2): `kernelTCXAttachment` (faithful; `prog` is a
    /// second handle of the program the attachment put into the slot, None
    /// for a slot adopted from a hot-restart predecessor).
    #[derive(Debug, Default)]
    pub struct KernelTCXAttachment {
        pub key: KernelAttachmentKey,
        pub name: String,
        pub prog: Option<Program>,
        pub slot: Arc<Mutex<KernelTCXSlot>>,
    }

    /// RIIR-NEEDS(3b-2): `attachKernelTCX` (Go's variadic `live`).
    pub fn attach_kernel_tcx(plan: &KernelAttachmentPlan<'_>, live: &[&[KernelAttachment]]) -> Result<KernelAttachment> {
        todo!("RIIR-NEEDS(3b-2): attach_kernel_tcx")
    }

    /// RIIR-NEEDS(3b-2): `detachKernelTCXSlot`.
    pub fn detach_kernel_tcx_slot(slot: &Arc<Mutex<KernelTCXSlot>>) {
        todo!("RIIR-NEEDS(3b-2): detach_kernel_tcx_slot")
    }

    /// RIIR-NEEDS(3b-2): `kernelTCXSupported`.
    pub fn kernel_tcx_supported() -> bool {
        todo!("RIIR-NEEDS(3b-2): kernel_tcx_supported")
    }

    /// RIIR-NEEDS(3b-2): `pinKernelTCXAttachments`.
    pub fn pin_kernel_tcx_attachments(attachments: &[KernelAttachment]) -> Result<()> {
        todo!("RIIR-NEEDS(3b-2): pin_kernel_tcx_attachments")
    }

    /// RIIR-NEEDS(3b-2): kernel_flow_purge_retry_linux.go `kernelLinkIndexExists`.
    pub fn kernel_link_index_exists(ifindex: i64) -> bool {
        todo!("RIIR-NEEDS(3b-2): kernel_link_index_exists")
    }

    /// RIIR-NEEDS(3b-2): `kernelLinkIndexGone`.
    pub fn kernel_link_index_gone(ifindex: i64) -> bool {
        todo!("RIIR-NEEDS(3b-2): kernel_link_index_gone")
    }

    /// RIIR-NEEDS(3b-2): `kernelDeferredFlowRule` (faithful).
    #[derive(Debug, Clone, Default)]
    pub struct KernelDeferredFlowRule<T> {
        pub rule: T,
        pub at: GoTime,
    }

    /// RIIR-NEEDS(3b-2): `kernelDeferredFlowRules` (faithful field).
    #[derive(Debug, Clone)]
    pub struct KernelDeferredFlowRules<T> {
        pub items: Vec<KernelDeferredFlowRule<T>>,
    }

    impl<T> Default for KernelDeferredFlowRules<T> {
        fn default() -> Self {
            KernelDeferredFlowRules { items: Vec::new() }
        }
    }

    impl<T> KernelDeferredFlowRules<T> {
        /// RIIR-NEEDS(3b-2): `record`.
        pub fn record(&mut self, rules: Vec<T>, now: &GoTime) {
            todo!("RIIR-NEEDS(3b-2): KernelDeferredFlowRules::record")
        }
        /// RIIR-NEEDS(3b-2): `replace`.
        pub fn replace(&mut self, items: Vec<KernelDeferredFlowRule<T>>) {
            todo!("RIIR-NEEDS(3b-2): KernelDeferredFlowRules::replace")
        }
        /// RIIR-NEEDS(3b-2): `reset`.
        pub fn reset(&mut self) {
            todo!("RIIR-NEEDS(3b-2): KernelDeferredFlowRules::reset")
        }
    }

    /// RIIR-NEEDS(3b-2): `kernelFlowPurgePlan` (faithful).
    #[derive(Debug, Clone, Default)]
    pub struct KernelFlowPurgePlan {
        pub targets: BTreeSet<KernelFlowPurgeTarget>,
        pub deferred: Vec<KernelDeferredFlowRule<PreparedKernelRule>>,
    }

    /// RIIR-NEEDS(3b-2): `planPreparedKernelRuleFlowPurge`.
    pub fn plan_prepared_kernel_rule_flow_purge(
        deferred: &[KernelDeferredFlowRule<PreparedKernelRule>],
        current: &[PreparedKernelRule],
        next: &[PreparedKernelRule],
        now: &GoTime,
        link_exists: &dyn Fn(i64) -> bool,
    ) -> KernelFlowPurgePlan {
        todo!("RIIR-NEEDS(3b-2): plan_prepared_kernel_rule_flow_purge")
    }

    /// The purge a `KernelFlowPurgeRetryState` runs (Go `kernelFlowPurgeFunc`).
    pub type KernelFlowPurgeFn<'f> =
        dyn FnMut(&BTreeSet<KernelFlowPurgeTarget>) -> (BTreeMap<u32, KernelRuleStats>, i64, Result<()>) + 'f;

    /// RIIR-NEEDS(3b-2): `kernelFlowPurgeRetryState`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelFlowPurgeRetryState {}

    impl KernelFlowPurgeRetryState {
        /// RIIR-NEEDS(3b-2): `add`.
        pub fn add(&mut self, targets: &BTreeSet<KernelFlowPurgeTarget>) {
            todo!("RIIR-NEEDS(3b-2): KernelFlowPurgeRetryState::add")
        }
        /// RIIR-NEEDS(3b-2): `snapshot`.
        pub fn snapshot(&self) -> BTreeSet<KernelFlowPurgeTarget> {
            todo!("RIIR-NEEDS(3b-2): KernelFlowPurgeRetryState::snapshot")
        }
        /// RIIR-NEEDS(3b-2): `run`.
        pub fn run(
            &mut self,
            new_targets: Option<&BTreeSet<KernelFlowPurgeTarget>>,
            purge: &mut KernelFlowPurgeFn<'_>,
        ) -> (BTreeMap<u32, KernelRuleStats>, i64, Result<()>) {
            todo!("RIIR-NEEDS(3b-2): KernelFlowPurgeRetryState::run")
        }
        /// RIIR-NEEDS(3b-2): `reset`.
        pub fn reset(&mut self) {
            todo!("RIIR-NEEDS(3b-2): KernelFlowPurgeRetryState::reset")
        }
    }

    /// RIIR-NEEDS(3b-2): kernel_bridge_path_hold_linux.go `kernelFlowRevisionSet`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelFlowRevisionSet {}

    /// RIIR-NEEDS(3b-2): `kernelBridgePathHold`.
    #[derive(Default)]
    pub struct KernelBridgePathHold {}

    impl KernelBridgePathHold {
        /// RIIR-NEEDS(3b-2): `apply` (Go's second result is the `Some`).
        pub fn apply(
            &mut self,
            ctx: &mut super::KernelPrepareContext,
            rule: &Rule,
            items: &[PreparedKernelRule],
            previous_by_key: &BTreeMap<KernelRuleMatchKey, Vec<PreparedKernelRule>>,
        ) -> Option<Vec<PreparedKernelRule>> {
            todo!("RIIR-NEEDS(3b-2): KernelBridgePathHold::apply")
        }
        /// RIIR-NEEDS(3b-2): `heldRevisions`.
        pub fn held_revisions(&self) -> KernelFlowRevisionSet {
            todo!("RIIR-NEEDS(3b-2): KernelBridgePathHold::held_revisions")
        }
    }

    /// RIIR-NEEDS(3b-2): `logKernelPathHolds`.
    pub fn log_kernel_path_holds(previous: &BTreeSet<String>, hold: &KernelBridgePathHold) -> BTreeSet<String> {
        todo!("RIIR-NEEDS(3b-2): log_kernel_path_holds")
    }

    /// RIIR-NEEDS(3b-2): kernel_bridge_neighbor_keepalive_linux.go
    /// `bridgeNeighborKeepalive` (locks itself).
    #[derive(Debug, Default)]
    pub struct BridgeNeighborKeepalive {}

    impl BridgeNeighborKeepalive {
        /// RIIR-NEEDS(3b-2): `maybeRun` (`link_indexes` runs only when due).
        pub fn maybe_run(&self, now: &GoTime, link_indexes: &dyn Fn() -> Vec<i64>) {
            todo!("RIIR-NEEDS(3b-2): BridgeNeighborKeepalive::maybe_run")
        }
    }

    /// RIIR-NEEDS(3b-2): kernel_runtime_tc_flow_handoff_linux.go `tcHotRestartTransparentFlowAlias`.
    #[derive(Debug, Clone, Default)]
    pub struct TcHotRestartTransparentFlowAlias {}

    /// RIIR-NEEDS(3b-2): `tcHotRestartTransparentFlowAliases`.
    #[derive(Debug, Clone, Default)]
    pub struct TcHotRestartTransparentFlowAliases {
        pub items: Vec<TcHotRestartTransparentFlowAlias>,
    }

    impl TcHotRestartTransparentFlowAliases {
        /// RIIR-NEEDS(3b-2): `rollback`.
        pub fn rollback(&mut self) -> Result<()> {
            todo!("RIIR-NEEDS(3b-2): TcHotRestartTransparentFlowAliases::rollback")
        }
        /// RIIR-NEEDS(3b-2): `finalize` (Go returns both).
        pub fn finalize(&mut self) -> (i64, Option<anyhow::Error>) {
            todo!("RIIR-NEEDS(3b-2): TcHotRestartTransparentFlowAliases::finalize")
        }
    }

    /// RIIR-NEEDS(3b-2): `stageTCHotRestartTransparentFlowAliases`.
    pub fn stage_tc_hot_restart_transparent_flow_aliases(
        coll: &Collection,
        prepared: &[PreparedKernelRule],
        predecessor_attachments: &[KernelAttachment],
    ) -> Result<TcHotRestartTransparentFlowAliases> {
        todo!("RIIR-NEEDS(3b-2): stage_tc_hot_restart_transparent_flow_aliases")
    }

    impl TcRuntimeState {
        /// RIIR-NEEDS(3b-2): kernel_flow_purge_retry_linux.go `expireDeferredFlowRulesLocked`.
        pub fn expire_deferred_flow_rules_locked(&mut self, now: &GoTime) {
            todo!("RIIR-NEEDS(3b-2): expire_deferred_flow_rules_locked")
        }
        /// RIIR-NEEDS(3b-2): `retryPendingFlowPurgesLocked` (the count
        /// stands with the error).
        pub fn retry_pending_flow_purges_locked(&mut self) -> (i64, Result<()>) {
            todo!("RIIR-NEEDS(3b-2): retry_pending_flow_purges_locked")
        }
        /// RIIR-NEEDS(3b-2): kernel_bridge_path_hold_linux.go `newBridgePathHoldLocked`.
        pub fn new_bridge_path_hold_locked(&self) -> KernelBridgePathHold {
            todo!("RIIR-NEEDS(3b-2): new_bridge_path_hold_locked")
        }
        /// RIIR-NEEDS(3b-2): `checkBridgePathHoldsLocked`.
        pub fn check_bridge_path_holds_locked(&mut self) {
            todo!("RIIR-NEEDS(3b-2): check_bridge_path_holds_locked")
        }
        /// RIIR-NEEDS(3b-2): kernel_hairpin_linux.go `syncKernelHairpinLocked`.
        pub fn sync_kernel_hairpin_locked(&mut self, coll: &Collection, prepared: &[PreparedKernelRule]) {
            todo!("RIIR-NEEDS(3b-2): sync_kernel_hairpin_locked")
        }
        /// RIIR-NEEDS(3b-2): kernel_tc_flow_cache_linux.go `completeAttachmentPrograms`
        /// (Go sets `programs.tcx = rt.useTCX()`).
        pub fn complete_attachment_programs(&self, programs: &mut KernelAttachmentPrograms<'_>, coll: &Collection) {
            todo!("RIIR-NEEDS(3b-2): complete_attachment_programs")
        }
    }
}

/// Tests of kernel_runtime_linux.go's functions, ported from the Go test
/// files that hold them (kernel_runtime_collection_linux_test.go,
/// kernel_runtime_stats_test.go, kernel_runtime_nat_config_linux_test.go,
/// kernel_tc_tcx_linux_test.go, kernel_prepared_rule_test.go,
/// kernel_port_validation_linux_test.go, kernel_egress_drop_linux_test.go,
/// kernel_runtime_retry_test.go).
///
/// Tests named `root_*` need root and a private network namespace and are
/// `#[ignore]`d; run them on the test box with `--ignored root_`. Tests
/// ignored with a `RIIR-NEEDS(<group>)` reason reach a stub of that group.
#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use veer_ebpf::asm::Instruction;
    use veer_ebpf::spec::{MapSection, MapSpec};
    use veer_ebpf::{AttachType, Collection, MapType, PinType, Program, ProgramSpec, ProgramType};

    use super::*;

    fn target(rule_id: u32, rule_revision: u64, if_index: u32) -> KernelFlowPurgeTarget {
        KernelFlowPurgeTarget { rule_id, rule_revision, if_index }
    }

    fn targets(items: &[KernelFlowPurgeTarget]) -> BTreeSet<KernelFlowPurgeTarget> {
        items.iter().copied().collect()
    }

    #[test]
    fn map_mirrors_match_the_c_layouts() {
        use std::mem::size_of;
        assert_eq!(size_of::<TcRuleKeyV4>(), 12);
        assert_eq!(size_of::<TcRuleValueV4>(), 56);
        assert_eq!(size_of::<KernelLocalMACValue>(), 8);
        assert_eq!(size_of::<TcFlowKeyV4>(), 20);
        assert_eq!(size_of::<TcFlowFastV4>(), 40);
        assert_eq!(size_of::<TcFlowValueV4>(), 104);
        assert_eq!(size_of::<TcNATPortValue>(), 16);
        assert_eq!(size_of::<TcNATPortKeyV4>(), 12);
        assert_eq!(size_of::<TcNATPeerKeyV4>(), 20);
        assert_eq!(size_of::<TcNATPeerKeyV6>(), 44);
        assert_eq!(size_of::<TcNATPeerValue>(), 16);
        assert_eq!(size_of::<TcNATConfigValueV4>(), 16);
        // The other groups' mirrors this module uses.
        assert_eq!(size_of::<TcRuleKeyV6>(), 24);
        assert_eq!(size_of::<TcRuleValueV6>(), 64);
        assert_eq!(size_of::<TcFlowKeyV6>(), 44);
        assert_eq!(size_of::<TcFlowValueV6>(), 168);
        assert_eq!(size_of::<TcNATPortKeyV6>(), 24);
        assert_eq!(size_of::<XdpFlowValueV4>(), 72);
        // Field offsets the BPF side relies on.
        let value = TcFlowValueV4 { last_seen_ns: 1, ..Default::default() };
        assert_eq!(&veer_ebpf::pod::bytes_of(&value)[32..40], &1u64.to_ne_bytes());
        let config = TcNATConfigValueV4 { pad0: 3, ..Default::default() };
        assert_eq!(&veer_ebpf::pod::bytes_of(&config)[8..12], &3u32.to_ne_bytes());
    }

    // kernel_runtime_stats_test.go TestKernelFlowMatchesPurgeTargetsScopesInterfaceAndRevision.
    #[test]
    fn kernel_flow_matches_purge_targets_scopes_interface_and_revision() {
        let (rule_id, revision) = (62u32, 6201u64);
        let value = TcFlowValueV4 { rule_id, rule_revision: revision, ..Default::default() };
        let cases = [
            ("scoped_match", 66, targets(&[target(rule_id, revision, 66)]), true),
            ("different_interface", 3, targets(&[target(rule_id, revision, 66)]), false),
            ("different_revision", 66, targets(&[target(rule_id, revision + 1, 66)]), false),
            ("full_revision", 3, targets(&[target(rule_id, revision, 0)]), true),
            ("rule_wildcard", 3, targets(&[target(rule_id, 0, 0)]), true),
        ];
        for (name, ifindex, targets, want) in cases {
            assert_eq!(kernel_flow_matches_purge_targets(ifindex, &value, &targets), want, "{name}");
        }
    }

    // TestKernelFlowMatchesInterfaceScopedPurgeTargetRejectsCoveredAndInvalidTargets.
    #[test]
    fn kernel_flow_matches_interface_scoped_purge_target_rejects_covered_and_invalid_targets() {
        let (rule_id, revision, ifindex) = (63u32, 6301u64, 66u32);
        let value = TcFlowValueV4 { rule_id, rule_revision: revision, session_id: 63001, ..Default::default() };
        let cases = [
            ("uncovered_scoped_target", ifindex, value, targets(&[target(rule_id, revision, ifindex)]), true),
            ("covered_by_revision", ifindex, value, targets(&[target(rule_id, revision, ifindex), target(rule_id, revision, 0)]), false),
            ("covered_by_rule", ifindex, value, targets(&[target(rule_id, revision, ifindex), target(rule_id, 0, 0)]), false),
            ("different_interface", ifindex + 1, value, targets(&[target(rule_id, revision, ifindex)]), false),
            ("zero_revision", ifindex, TcFlowValueV4 { rule_id, ..Default::default() }, targets(&[target(rule_id, 0, ifindex)]), false),
        ];
        for (name, key_if, value, targets, want) in cases {
            assert_eq!(kernel_flow_matches_interface_scoped_purge_target(key_if, &value, &targets), want, "{name}");
        }
    }

    // TestKernelFlowPurgeSessionIdentityRequiresFullNATAndNonzeroSession.
    #[test]
    fn kernel_flow_purge_session_identity_requires_full_nat_and_nonzero_session() {
        let mut base = TcFlowValueV4 { rule_id: 64, rule_revision: 6401, session_id: 64001, ..Default::default() };
        assert!(kernel_flow_purge_session_identity_for(6, &base).is_none(), "transparent flow unexpectedly produced a paired purge identity");
        base.flags = KERNEL_FLOW_FLAG_FULL_NAT;
        base.session_id = 0;
        assert!(kernel_flow_purge_session_identity_for(6, &base).is_none(), "zero-session full-NAT flow unexpectedly produced a paired purge identity");
        base.session_id = 64001;
        let identity = kernel_flow_purge_session_identity_for(6, &base).expect("full-NAT flow did not produce a paired purge identity");
        assert_eq!(identity, KernelFlowPurgeSessionIdentity { rule_id: 64, rule_revision: 6401, session_id: 64001, proto: 6 });
    }

    #[test]
    fn purge_candidates_put_reply_entries_before_fronts() {
        let flow = |rule_id: u32, front: bool| StaleKernelFlow {
            key: TcFlowKeyV4::default(),
            value: TcFlowValueV4 { rule_id, flags: if front { KERNEL_FLOW_FLAG_FRONT_ENTRY } else { 0 }, ..Default::default() },
        };
        let ordered = order_kernel_flow_purge_candidates(vec![flow(1, true), flow(2, false), flow(3, true), flow(4, false)]);
        assert_eq!(ordered.iter().map(|item| item.value.rule_id).collect::<Vec<_>>(), vec![2, 4, 1, 3]);
        assert_eq!(order_kernel_flow_purge_candidates(vec![flow(9, true)]).len(), 1);
    }

    // kernel_tc_tcx_linux_test.go TestDesiredKernelAttachmentPlansFollowTheAttachAPI.
    #[test]
    fn desired_kernel_attachment_plans_follow_the_attach_api() {
        let sets = KernelAttachmentRuleSets {
            forward_ingress: BTreeMap::from([(3, vec![1])]),
            reply_ingress: BTreeMap::from([(4, vec![1])]),
            ..Default::default()
        };
        for (name, mode, tcx, want) in [
            ("dispatch with tcx", KernelTCAttachmentProgramMode::DispatchV4, true, true),
            ("legacy with tcx", KernelTCAttachmentProgramMode::Legacy, true, true),
            ("plugin pipeline", KernelTCAttachmentProgramMode::PipelineV4, true, true),
            ("cls_bpf", KernelTCAttachmentProgramMode::DispatchV4, false, false),
        ] {
            let plans = desired_kernel_attachment_plans_for_rule_sets(&sets, &KernelAttachmentPrograms { mode, tcx, ..Default::default() });
            assert_eq!(plans.len(), 2, "{name}: plans");
            for plan in &plans {
                assert_eq!(plan.key.tcx, want, "{name}: plan {} key.tcx", plan.name);
            }
        }
    }

    #[test]
    fn attachment_plans_follow_the_go_positions() {
        let sets = KernelAttachmentRuleSets {
            forward_ingress: BTreeMap::from([(7, vec![1]), (3, vec![2])]),
            reply_ingress: BTreeMap::from([(3, vec![1, 2])]),
            forward_egress: BTreeMap::from([(3, vec![])]),
            reply_egress: BTreeMap::from([(3, vec![])]),
            ..Default::default()
        };
        let plans = desired_kernel_attachment_plans_for_rule_sets(&sets, &KernelAttachmentPrograms::default());
        let got: Vec<(i64, u32, u16, u32, &str, bool, u32)> = plans
            .iter()
            .map(|p| (p.ifindex, p.key.parent, p.priority, p.key.handle, p.name, p.reply, p.attach))
            .collect();
        let (ingress, egress) = (tcnl::HANDLE_MIN_INGRESS, tcnl::HANDLE_MIN_EGRESS);
        assert_eq!(
            got,
            vec![
                (3, ingress, 10, 20, "reply_ingress", true, 0),
                (3, ingress, 20, 10, "forward_ingress", false, 0),
                (3, egress, 10, 20, "reply_egress_pipeline", true, 1),
                (3, egress, 20, 10, "forward_egress_pipeline", false, 1),
                (7, ingress, 20, 10, "forward_ingress", false, 0),
            ]
        );
        // No IPv6 position without an IPv6 program; handle_minor follows the
        // position.
        assert!(plans.iter().all(|p| p.handle_minor as u32 == p.key.handle && p.prog.is_none()));
    }

    // TestKernelAttachmentKeysKeepTCXAndFilterPositionsApart.
    #[test]
    fn kernel_attachment_keys_keep_tcx_and_filter_positions_apart() {
        let filter = KernelAttachment {
            filter: Some(tcnl::BpfFilter {
                link_index: 3,
                parent: tcnl::HANDLE_MIN_INGRESS,
                priority: KERNEL_REPLY_FILTER_PRIO,
                handle: tcnl::make_handle(0, KERNEL_REPLY_FILTER_HANDLE),
                ..Default::default()
            }),
            tcx: None,
        };
        let filter_key = filter.key().expect("filter key");
        assert!(!filter_key.tcx);
        let tcx_key = KernelAttachmentKey { tcx: true, ..filter_key };
        let tcx = KernelAttachment { filter: None, tcx: Some(Arc::new(KernelTCXAttachment { key: tcx_key, ..Default::default() })) };
        // A cls_bpf predecessor handed over to a tcx runtime: the filter is
        // stale although the tcx link uses the same numbers.
        assert_eq!(kernel_attachment_delete_count(&[filter.clone()], &[tcx.clone()]), 1);
        assert_eq!(merge_kernel_attachments(&[filter], &[tcx]).len(), 2);
        assert!(KernelAttachment::default().key().is_none(), "empty attachment has a key");
    }

    #[test]
    fn merge_keeps_new_attachments_first_and_old_ones_at_other_positions() {
        let att = |link_index: i32, handle: u16, name: &str| KernelAttachment {
            filter: Some(tcnl::BpfFilter { link_index, handle: tcnl::make_handle(0, handle), name: name.into(), ..Default::default() }),
            tcx: None,
        };
        let old = vec![att(1, 10, "old-a"), att(2, 10, "old-b")];
        let new = vec![att(2, 10, "new-b"), att(3, 10, "new-c")];
        let merged = merge_kernel_attachments(&old, &new);
        let names: Vec<&str> = merged.iter().map(|a| a.filter.as_ref().unwrap().name.as_str()).collect();
        assert_eq!(names, vec!["new-b", "new-c", "old-a"]);
        assert_eq!(kernel_attachment_delete_count(&old, &new), 1);
        assert_eq!(kernel_attachment_delete_count(&[], &new), 0);
        assert_eq!(merge_kernel_attachments(&[], &new).len(), 2);
    }

    #[test]
    fn stale_reply_interfaces_are_the_removed_and_reparented_ones() {
        let rule = |indexes: &[i64], parents: &[(i64, i64)]| PreparedKernelRule {
            reply_if_indexes: indexes.to_vec(),
            reply_if_parents: parents.iter().map(|&(ifindex, parent_if_index)| KernelIfParentMapping { ifindex, parent_if_index }).collect(),
            ..Default::default()
        };
        let previous = rule(&[3, 4, 0, -1], &[(5, 9), (6, 9)]);
        let next = rule(&[4, 7], &[(5, 9), (6, 10)]);
        assert_eq!(stale_prepared_kernel_rule_reply_if_indexes(&previous, &next), BTreeSet::from([3, 6]));
        assert!(stale_prepared_kernel_rule_reply_if_indexes(&next, &next).is_empty());
    }

    #[test]
    fn reply_targets_fall_back_to_the_out_interface() {
        let mut reply = BTreeMap::new();
        let mut parents = BTreeMap::new();
        let item = PreparedKernelRule { out_if_index: 8, ..Default::default() };
        record_prepared_kernel_reply_targets(&mut reply, &mut parents, &item, 5);
        let bridged = PreparedKernelRule {
            out_if_index: 8,
            reply_if_indexes: vec![11, 0, 12],
            reply_if_parents: vec![
                KernelIfParentMapping { ifindex: 11, parent_if_index: 8 },
                KernelIfParentMapping { ifindex: 12, parent_if_index: 0 },
            ],
            ..Default::default()
        };
        record_prepared_kernel_reply_targets(&mut reply, &mut parents, &bridged, 6);
        assert_eq!(reply, BTreeMap::from([(8, vec![5]), (11, vec![6]), (12, vec![6])]));
        assert_eq!(parents, BTreeMap::from([(11, 8)]));
    }

    #[test]
    fn attachment_program_mode_follows_dispatch_need() {
        assert_eq!(desired_kernel_tc_attachment_program_mode(&[], false), KernelTCAttachmentProgramMode::Legacy);
        assert_eq!(desired_kernel_tc_attachment_program_mode(&[], true), KernelTCAttachmentProgramMode::PipelineV4);
        assert_eq!(KernelTCAttachmentProgramMode::DispatchV4.as_str(), "dispatch_v4");
        assert_eq!(KernelTCAttachmentProgramMode::default().as_str(), "legacy");
    }

    #[test]
    fn protocols_and_inbound_addresses_follow_go() {
        assert_eq!((kernel_rule_protocol(" UDP "), kernel_rule_protocol("icmp"), kernel_rule_protocol("tcp+udp")), (17, 1, 6));
        assert!(kernel_egress_protocol_supported("ICMP") && !kernel_egress_protocol_supported("tcp+udp"));
        assert!(kernel_protocol_supported(" tcp") && !kernel_protocol_supported("icmp"));
        assert_eq!(parse_kernel_inbound_ipv4_uint32("192.0.2.1").unwrap(), 0xc000_0201);
        assert_eq!(parse_kernel_inbound_ipv4_uint32("0.0.0.0").unwrap(), 0);
        assert!(parse_kernel_inbound_ipv4_uint32("2001:db8::1").is_err());
    }

    // kernel_runtime_nat_config_linux_test.go, the flags part of
    // TestNewTCKernelRuleRuntimeEnables*.
    #[test]
    fn nat_config_flags_follow_the_experimental_features() {
        let conf = |neigh_fast: bool, reply_l2: bool| TcRuntimeConf {
            enable_redirect_neigh_fast: neigh_fast,
            enable_reply_l2_cache: reply_l2,
            ..Default::default()
        };
        assert_eq!(conf(false, false).nat_config_flags(), 0);
        assert_eq!(conf(true, false).nat_config_flags(), KERNEL_NAT_CONFIG_FLAG_TC_REDIRECT_NEIGH_FAST);
        assert_eq!(conf(false, true).nat_config_flags(), KERNEL_NAT_CONFIG_FLAG_TC_REPLY_L2_CACHE);
        assert_eq!(conf(true, true).nat_config_flags(), 0x3);
    }

    #[test]
    fn kernel_environment_helpers() {
        assert_eq!(format_kernel_rlimit(None), "infinity");
        assert_eq!(format_kernel_rlimit(Some(65536)), "65536");
        let status = kernel_memlock_status();
        assert!(status.starts_with("memlock_cur=") && status.contains(" memlock_max="), "{status}");
        assert!(!kernel_release().is_empty());
        let (first, ok) = kernel_monotonic_now_ns();
        assert!(ok && first > 0 && kernel_monotonic_now_ns().0 >= first);
        let bug = veer_ebpf::Error::msg("load program: Hit Verifier Bug in check_cfg");
        assert!(kernel_verifier_bug_detected(&bug));
        assert!(kernel_runtime_unavailable_reason(&bug).starts_with("kernel verifier bug on "));
        let eperm = veer_ebpf::Error::msg("map create: operation not permitted");
        assert!(kernel_runtime_unavailable_reason(&eperm).starts_with("kernel tc eBPF load is unavailable in the current service context on "));
        assert_eq!(kernel_runtime_unavailable_reason(&veer_ebpf::Error::msg("something else")), "");
        assert_eq!(go_ints(&[1, 22, 3]), "[1 22 3]");
        assert_eq!(go_ints(&[]), "[]");
        assert!(join_errors(Vec::new()).is_ok());
        let joined = join_errors(vec![anyhow!("a"), anyhow!("b").context("c")]).unwrap_err();
        assert_eq!(format!("{joined:#}"), "a\nc: b");
    }

    #[test]
    fn an_empty_embedded_object_reports_like_go() {
        let err = load_kernel_collection_spec_from_bytes(&[], false).unwrap_err();
        assert_eq!(format!("{err:#}"), "embedded tc eBPF object is empty; build internal/app/ebpf/forward-tc-bpf.o before compiling");
    }

    #[test]
    fn prepare_context_serves_cached_lookups() {
        let mut ctx = new_kernel_prepare_context(true, false, false);
        assert!(ctx.enable_traffic_stats && !ctx.enable_prepared_l2);
        let mut attrs = netlink::LinkAttrs::new();
        attrs.name = "eno2".into();
        attrs.index = 2;
        let link = Link::new(attrs, netlink::LinkKind::Device);
        ctx.links.insert("eno2".into(), CachedKernelLink { link: Some(link.clone()), err: None });
        ctx.links.insert("gone0".into(), CachedKernelLink { link: None, err: Some("Link not found".into()) });
        assert_eq!(ctx.link_by_name("eno2").unwrap().attrs().index, 2);
        assert_eq!(format!("{:#}", ctx.link_by_name("gone0").unwrap_err()), "Link not found");
        ctx.snat_addrs.insert("2|192.0.2.20|".into(), CachedKernelSNAT { addr: 0xc633_6401, err: None });
        assert_eq!(ctx.resolve_snat_ipv4(&link, " 192.0.2.20 ", "").unwrap(), 0xc633_6401);
        ctx.snat_addrs.insert("egress|2|".into(), CachedKernelSNAT { addr: 0, err: Some("no usable address".into()) });
        assert_eq!(format!("{:#}", ctx.resolve_egress_snat_ipv4(&link, "").unwrap_err()), "no usable address");
        let v6: IpAddr = "2001:db8::30".parse().unwrap();
        ctx.snat_ips.insert("v6|2|2001:db8::20|2001:db8::30".into(), CachedKernelSNATIP { addr: Some(v6), err: None });
        assert_eq!(ctx.resolve_snat_ipv6(&link, "2001:db8::20", "2001:db8::30").unwrap(), v6);
        let path = PreparedKernelPath { out_if_index: 9, flags: KERNEL_RULE_FLAG_PREPARED_L2, ..Default::default() };
        ctx.out_paths.insert("2|192.0.2.20|ipv4".into(), CachedKernelPath { path, err: None });
        let rule = Rule { out_ip: "192.0.2.20".into(), ..Default::default() };
        assert_eq!(ctx.resolve_outbound_path(&link, &rule, "ipv4").unwrap(), path);
    }

    // ---- collection specs (the embedded object) ----

    fn embedded_spec() -> Option<CollectionSpec> {
        if EMBEDDED_FORWARD_TC_OBJECT.is_empty() {
            eprintln!("skipped: forward-tc-bpf.o was not embedded");
            return None;
        }
        Some(CollectionSpec::from_bytes(EMBEDDED_FORWARD_TC_OBJECT).expect("parse the embedded tc object"))
    }

    fn empty_map_spec(name: &str) -> MapSpec {
        MapSpec {
            name: name.into(),
            map_type: MapType::UNSPECIFIED,
            key_size: 0,
            value_size: 0,
            max_entries: 0,
            flags: 0,
            pinning: PinType::NONE,
            contents: None,
            section: MapSection::Maps,
        }
    }

    /// A spec holding the named programs and maps only, like Go's
    /// `&ebpf.CollectionSpec{...}` literals of empty specs.
    fn spec_with(programs: &[&str], maps: &[&str]) -> Option<CollectionSpec> {
        let mut spec = embedded_spec()?;
        let template = spec.programs.values().next().expect("the object has programs").clone();
        spec.programs.clear();
        spec.maps.clear();
        for name in programs {
            let mut prog = template.clone();
            prog.name = name.to_string();
            spec.programs.insert(name.to_string(), prog);
        }
        for name in maps {
            spec.maps.insert(name.to_string(), empty_map_spec(name));
        }
        Some(spec)
    }

    const BASE_SPEC_MAPS: &[&str] = &[
        names::RULES_V4,
        names::FLOWS_V4,
        names::NAT_PORTS_V4,
        KERNEL_TC_FLOWS_OLD_MAP_NAME_V4,
        KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
        KERNEL_TC_FLOWS_OLD_MAP_NAME_V6,
        KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
        names::NAT_PEERS_V4,
        KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4,
        KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6,
        KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME,
        KERNEL_IF_PARENT_MAP_NAME,
        KERNEL_LOCAL_IPV4_MAP_NAME,
        KERNEL_LOCAL_MAC_MAP_NAME,
        KERNEL_NAT_CONFIG_MAP_NAME,
        KERNEL_STATS_MAP_NAME,
        KERNEL_OCCUPANCY_MAP_NAME,
    ];

    fn base_maps_with(extra: &[&'static str]) -> Vec<&'static str> {
        BASE_SPEC_MAPS.iter().copied().chain(extra.iter().copied()).collect()
    }

    // TestLoadEmbeddedKernelCollectionSpecValidates, without the final
    // validation (see the ignored test below).
    #[test]
    fn embedded_spec_has_the_abi_v2_layout() {
        for enable_traffic_stats in [false, true] {
            let Some(_) = embedded_spec() else { return };
            let spec = load_embedded_kernel_collection_spec(enable_traffic_stats).expect("load the embedded spec");
            let chain = &spec.maps[KERNEL_TC_PROGRAM_CHAIN_MAP_NAME];
            assert!(chain.map_type == MapType::PROGRAM_ARRAY && chain.max_entries == TC_PROGRAM_CHAIN_V4_MAX_ENTRIES, "{chain:?}");
            for name in [
                KERNEL_FORWARD_PIPELINE_PROGRAM_NAME_V6,
                KERNEL_FORWARD_EGRESS_PIPELINE_PROGRAM_NAME_V6,
                KERNEL_REPLY_PIPELINE_PROGRAM_NAME_V6,
                KERNEL_REPLY_EGRESS_PIPELINE_PROGRAM_NAME_V6,
            ] {
                assert!(spec.programs.contains_key(name), "embedded tc object (stats={enable_traffic_stats}) is missing ABI v2 program {name:?}");
            }
            assert!(spec.maps.contains_key(KERNEL_TC_DISPATCH_SCRATCH_MAP_NAME_V6) && spec.maps.contains_key(KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME_V6));
            let metrics = &spec.maps[KERNEL_TC_PLUGIN_METRICS_MAP_NAME];
            assert!(
                metrics.map_type == MapType::PER_CPU_ARRAY && metrics.max_entries == TC_PLUGIN_METRIC_MAX_ENTRIES && metrics.value_size == 64,
                "{metrics:?}"
            );
            assert!(kernel_collection_spec_supports_ipv6(Some(&spec)));
            let value = spec.variable_value(veer_ebpf::fold::TRAFFIC_STATS_VARIABLE).expect("the load-time setting");
            assert_eq!(value, &(enable_traffic_stats as u32).to_ne_bytes());
        }
    }

    #[test]
    #[ignore = "RIIR-NEEDS(3b-2): validate_present_kernel_map_abi_contracts is a stub"]
    fn load_embedded_kernel_collection_spec_validates() {
        for enable_traffic_stats in [false, true] {
            let Some(_) = embedded_spec() else { return };
            let spec = load_embedded_kernel_collection_spec(enable_traffic_stats).unwrap();
            validate_kernel_collection_spec(Some(&spec)).unwrap();
        }
    }

    #[test]
    #[ignore = "RIIR-NEEDS(3b-2): validate_present_kernel_map_abi_contracts is a stub (and Go's setPresentKernelMapABISizesForTest)"]
    fn validate_kernel_collection_spec_allows_missing_ipv6_maps() {
        let Some(spec) = spec_with(&[KERNEL_FORWARD_PROGRAM_NAME, KERNEL_REPLY_PROGRAM_NAME], BASE_SPEC_MAPS) else { return };
        validate_kernel_collection_spec(Some(&spec)).unwrap();
    }

    // TestValidateKernelCollectionSpecRejectsIncompleteIPv6MapSet.
    #[test]
    fn validate_kernel_collection_spec_rejects_incomplete_ipv6_map_set() {
        let maps = base_maps_with(&[names::RULES_V6, names::FLOWS_V6]);
        let Some(spec) = spec_with(&[KERNEL_FORWARD_PROGRAM_NAME, KERNEL_REPLY_PROGRAM_NAME], &maps) else { return };
        let err = validate_kernel_collection_spec(Some(&spec)).unwrap_err();
        assert_eq!(format!("{err:#}"), "embedded tc eBPF object has incomplete IPv6 map set: missing map \"nat_ports_v6\"");
    }

    // TestValidateKernelCollectionSpecRejectsMissingIPv6Programs.
    #[test]
    fn validate_kernel_collection_spec_rejects_missing_ipv6_programs() {
        let maps = base_maps_with(&[names::RULES_V6, names::FLOWS_V6, names::NAT_PORTS_V6]);
        let Some(spec) = spec_with(&[KERNEL_FORWARD_PROGRAM_NAME, KERNEL_REPLY_PROGRAM_NAME], &maps) else { return };
        let err = validate_kernel_collection_spec(Some(&spec)).unwrap_err();
        assert_eq!(format!("{err:#}"), "embedded tc eBPF object is missing program \"forward_ingress_v6\"");
    }

    // TestValidateKernelCollectionSpecRejectsIncompleteIPv4DispatcherSet.
    #[test]
    fn validate_kernel_collection_spec_rejects_incomplete_ipv4_dispatcher_set() {
        let maps = base_maps_with(&[KERNEL_TC_PROGRAM_CHAIN_MAP_NAME]);
        let programs = [KERNEL_FORWARD_PROGRAM_NAME, KERNEL_REPLY_PROGRAM_NAME, KERNEL_FORWARD_DISPATCH_PROGRAM_NAME];
        let Some(spec) = spec_with(&programs, &maps) else { return };
        let err = validate_kernel_collection_spec(Some(&spec)).unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "embedded tc eBPF object has incomplete IPv4 dispatcher set: missing program \"forward_ingress_v4_transparent\""
        );
    }

    // TestValidateKernelCollectionSpecRejectsIncompleteIPv4FullNATSplitSet.
    #[test]
    fn validate_kernel_collection_spec_rejects_incomplete_ipv4_full_nat_split_set() {
        let maps = base_maps_with(&[KERNEL_TC_PROGRAM_CHAIN_MAP_NAME, KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME]);
        let programs = [
            KERNEL_FORWARD_PROGRAM_NAME,
            KERNEL_REPLY_PROGRAM_NAME,
            KERNEL_FORWARD_DISPATCH_PROGRAM_NAME,
            KERNEL_FORWARD_TRANSPARENT_PROGRAM_NAME,
            KERNEL_FORWARD_FULL_NAT_PROGRAM_NAME,
            KERNEL_FORWARD_FULL_NAT_EXISTING_PROGRAM_NAME,
            KERNEL_FORWARD_EGRESS_NAT_PROGRAM_NAME,
            KERNEL_FORWARD_EGRESS_NAT_NEW_PROGRAM_NAME,
            KERNEL_REPLY_DISPATCH_PROGRAM_NAME,
            KERNEL_REPLY_TRANSPARENT_PROGRAM_NAME,
            KERNEL_REPLY_FULL_NAT_PROGRAM_NAME,
        ];
        let Some(mut spec) = spec_with(&programs, &maps) else { return };
        let chain = spec.maps.get_mut(KERNEL_TC_PROGRAM_CHAIN_MAP_NAME).unwrap();
        chain.map_type = MapType::PROGRAM_ARRAY;
        chain.max_entries = TC_PROGRAM_CHAIN_V4_MAX_ENTRIES;
        let err = validate_kernel_collection_spec(Some(&spec)).unwrap_err();
        assert!(format!("{err:#}").contains("full-nat split"), "{err:#}");
        // A chain too small for the plugin ABI is refused first.
        spec.maps.get_mut(KERNEL_TC_PROGRAM_CHAIN_MAP_NAME).unwrap().max_entries = 8;
        let err = validate_kernel_collection_spec(Some(&spec)).unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "embedded tc eBPF object has incompatible map \"tc_prog_chain_v4\": type=ProgramArray max_entries=8, want program array with at least 111 entries"
        );
    }

    #[test]
    fn validate_kernel_collection_spec_names_the_first_missing_piece() {
        assert_eq!(format!("{:#}", validate_kernel_collection_spec(None).unwrap_err()), "embedded tc eBPF object is missing");
        let Some(spec) = spec_with(&[KERNEL_FORWARD_PROGRAM_NAME], BASE_SPEC_MAPS) else { return };
        assert_eq!(
            format!("{:#}", validate_kernel_collection_spec(Some(&spec)).unwrap_err()),
            "embedded tc eBPF object is missing program \"reply_ingress\""
        );
        let maps: Vec<&str> = BASE_SPEC_MAPS.iter().copied().filter(|name| *name != KERNEL_OCCUPANCY_MAP_NAME).collect();
        let Some(spec) = spec_with(&[KERNEL_FORWARD_PROGRAM_NAME, KERNEL_REPLY_PROGRAM_NAME], &maps) else { return };
        assert_eq!(
            format!("{:#}", validate_kernel_collection_spec(Some(&spec)).unwrap_err()),
            "embedded tc eBPF object is missing map \"occupancy_v4\""
        );
    }

    // TestKernelCollectionSpecSupportsIPv6.
    #[test]
    fn kernel_collection_spec_supports_ipv6_needs_the_whole_map_set() {
        let Some(mut spec) = spec_with(&[], &[names::RULES_V6, names::FLOWS_V6, names::NAT_PORTS_V6]) else { return };
        assert!(kernel_collection_spec_supports_ipv6(Some(&spec)));
        spec.maps.remove(names::NAT_PORTS_V6);
        assert!(!kernel_collection_spec_supports_ipv6(Some(&spec)));
        assert!(!kernel_collection_spec_supports_ipv6(None));
    }

    // ---- stub-blocked ports (they run once the named groups land) ----

    // kernel_port_validation_linux_test.go TestKernelPreparersRejectPortTruncation (TC half).
    #[test]
    #[ignore = "RIIR-NEEDS(3b-7): is_kernel_egress_nat_rule is a stub"]
    fn kernel_preparers_reject_port_truncation() {
        for (in_port, out_port) in [(0, 22), (22, 0), (65536, 22), (22, 65536), (-1, 22)] {
            let rule = Rule { id: 1, in_ip: "127.0.0.1".into(), out_ip: "127.0.0.1".into(), in_port, out_port, protocol: "tcp".into(), ..Default::default() };
            let err = prepare_kernel_rule(&mut KernelPrepareContext::default(), &rule).unwrap_err();
            assert_eq!(format!("{err:#}"), "ports must be between 1 and 65535", "TC ports ({in_port}, {out_port})");
        }
    }

    // kernel_prepared_rule_test.go TestPrepareKernelRuleWildcardFullNATLocalMACGuard.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-2, 3b-4, 3b-7): prepare_kernel_rule reaches their stubs"]
    fn prepare_kernel_rule_wildcard_full_nat_local_mac_guard() {
        let mut ctx = new_kernel_prepare_context(false, false, false);
        let ingress_mac = [0x02, 0, 0, 0, 0, 0x10];
        let device = |name: &str, index: i32, mac: Option<[u8; 6]>| {
            let mut attrs = netlink::LinkAttrs::new();
            attrs.name = name.into();
            attrs.index = index;
            attrs.hardware_addr = mac.map(|mac| mac.to_vec());
            Link::new(attrs, netlink::LinkKind::Device)
        };
        ctx.links.insert("lan0".into(), CachedKernelLink { link: Some(device("lan0", 1, Some(ingress_mac))), err: None });
        ctx.links.insert("wan0".into(), CachedKernelLink { link: Some(device("wan0", 2, None)), err: None });
        ctx.snat_addrs.insert("2|192.0.2.20|".into(), CachedKernelSNAT { addr: 0xc633_6401, err: None });
        let rule = Rule {
            id: 2,
            in_interface: "lan0".into(),
            in_ip: "0.0.0.0".into(),
            in_port: 443,
            out_interface: "wan0".into(),
            out_ip: "192.0.2.20".into(),
            out_port: 8443,
            protocol: "tcp".into(),
            ..Default::default()
        };
        let items = prepare_kernel_rule(&mut ctx, &rule).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].ingress_mac, ingress_mac);
        assert_eq!(build_kernel_local_mac_map(&items)[&1].mac, ingress_mac);
    }

    // kernel_egress_drop_linux_test.go TestEgressNATPreparationGuardsExitLostAfterPreflight.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-2, 3b-5, 3b-7): prepare_kernel_rules reaches their stubs (and Go's buildEgressNATSyntheticRule)"]
    fn egress_nat_preparation_guards_exit_lost_after_preflight() {
        let rule = Rule {
            id: 7,
            in_interface: "lo".into(),
            in_ip: "0.0.0.0".into(),
            out_interface: "missing-vpn".into(),
            protocol: "udp".into(),
            kernel_log_kind: "egress_nat".into(),
            ..Default::default()
        };
        let out = prepare_kernel_rules(&[rule], &[], false, false, true, false);
        assert_eq!((out.prepared.len(), out.forward_if_rules.len(), out.reply_if_rules.len(), out.results.len()), (1, 1, 1, 0));
        assert!(out.prepared[0].value.flags & KERNEL_RULE_FLAG_DROP != 0, "missing exit did not produce a drop selector");
    }

    // kernel_runtime_nat_config_linux_test.go TestNewTCKernelRuleRuntimeEnablesRedirectNeighFast & co.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-2): new_tc_kernel_rule_runtime reaches effective_kernel_nat_port_window and new_kernel_tcp_idle_timeout_state"]
    fn new_tc_kernel_rule_runtime_enables_experimental_paths() {
        let mut cfg = Config::default();
        cfg.experimental.insert(crate::config::EXPERIMENTAL_FEATURE_KERNEL_TC_REDIRECT_NEIGH_FAST.into(), true);
        cfg.experimental.insert(crate::config::EXPERIMENTAL_FEATURE_KERNEL_TC_PREPARED_L2.into(), true);
        let rt = new_tc_kernel_rule_runtime(Some(&cfg));
        assert!(rt.conf.enable_redirect_neigh_fast && rt.conf.enable_prepared_l2 && !rt.conf.enable_reply_l2_cache);
        assert_eq!(rt.nat_config_flags(), KERNEL_NAT_CONFIG_FLAG_TC_REDIRECT_NEIGH_FAST);
        assert!(!rt.conf.enable_flow_cache, "the flow cache stays off while redirect-neigh-fast is on");
    }

    fn v4_rule(id: i64, key: TcRuleKeyV4, value: TcRuleValueV4) -> PreparedKernelRule {
        PreparedKernelRule { rule: Rule { id, ..Default::default() }, key, value, ..Default::default() }
    }

    // kernel_runtime_retry_test.go TestDiffPreparedKernelRulesIgnoresMetadataOnlyChanges.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-2): kernel_prepared_rule_family and encode_prepared_kernel_rule_v4 are stubs"]
    fn diff_prepared_kernel_rules_ignores_metadata_only_changes() {
        let mut base = v4_rule(
            21,
            TcRuleKeyV4 { if_index: 2, dst_addr: 1, dst_port: 20022, proto: 6, pad: 0 },
            TcRuleValueV4 { rule_id: 21, backend_addr: 2, backend_port: 22, out_if_index: 3, ..Default::default() },
        );
        base.rule = Rule {
            id: 21,
            in_interface: "vmbr0".into(),
            in_ip: "198.51.100.10".into(),
            in_port: 20022,
            out_interface: "vmbr1".into(),
            out_ip: "192.0.2.6".into(),
            out_port: 22,
            protocol: "tcp".into(),
            transparent: true,
            remark: "before".into(),
            ..Default::default()
        };
        (base.in_if_index, base.out_if_index) = (2, 3);
        let mut next = base.clone();
        next.rule.remark = "after".into();
        next.rule.tag = "after".into();
        let diff = diff_prepared_kernel_rules(&[base], &[next]).unwrap();
        assert_eq!(kernel_dual_stack_rule_map_diff_upsert_count(&diff), 0);
        assert_eq!(kernel_dual_stack_rule_map_diff_delete_count(&diff), 0);
    }

    // TestDiffPreparedKernelRulesDetectsUpsertsAndDeletes.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-2): kernel_prepared_rule_family and encode_prepared_kernel_rule_v4 are stubs"]
    fn diff_prepared_kernel_rules_detects_upserts_and_deletes() {
        let key = |if_index, dst_port, proto| TcRuleKeyV4 { if_index, dst_addr: 1, dst_port, proto, pad: 0 };
        let value = |rule_id, backend_addr, backend_port| TcRuleValueV4 { rule_id, backend_addr, backend_port, ..Default::default() };
        let old_a = v4_rule(31, key(2, 20022, 6), value(31, 11, 22));
        let old_b = v4_rule(32, key(2, 20023, 6), value(32, 12, 22));
        let mut next_a = old_a.clone();
        next_a.value.backend_port = 2222;
        let next_c = v4_rule(33, key(3, 30022, 17), value(33, 13, 53));
        let diff = diff_prepared_kernel_rules(&[old_a, old_b.clone()], &[next_a.clone(), next_c.clone()]).unwrap();
        assert_eq!(kernel_dual_stack_rule_map_diff_upsert_count(&diff), 2);
        assert_eq!(kernel_dual_stack_rule_map_diff_delete_count(&diff), 1);
        let upserts: BTreeMap<TcRuleKeyV4, TcRuleValueV4> = diff.v4.upserts.iter().map(|entry| (entry.key, entry.value)).collect();
        assert_eq!(upserts[&next_a.key].backend_port, 2222);
        assert_eq!(upserts[&next_c.key].rule_id, 33);
        assert_eq!(diff.v4.deletes[0], old_b.key);
    }

    // TestPreparedKernelRulesNeedAttachmentResetWhenDispatchRequirementChanges.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-2, 3b-5, 3b-7): kernel_prepared_rule_family, the match keys and the egress NAT checks are stubs"]
    fn prepared_kernel_rules_need_attachment_reset_when_dispatch_requirement_changes() {
        let mut transparent = v4_rule(
            81,
            TcRuleKeyV4 { if_index: 2, dst_addr: 1, dst_port: 10001, proto: 6, pad: 0 },
            TcRuleValueV4 { rule_id: 81, backend_addr: 2, backend_port: 80, out_if_index: 3, ..Default::default() },
        );
        transparent.rule = Rule { id: 81, protocol: "tcp".into(), transparent: true, ..Default::default() };
        transparent.spec.family = IP_FAMILY_IPV4.into();
        let mut full_nat = transparent.clone();
        full_nat.rule.id = 82;
        full_nat.rule.transparent = false;
        full_nat.value.rule_id = 82;
        full_nat.value.flags = KERNEL_RULE_FLAG_FULL_NAT;
        full_nat.value.nat_addr = 7;
        assert!(prepared_kernel_rules_need_attachment_reset(&[transparent.clone()], &[full_nat.clone()]));
        assert!(prepared_kernel_rules_need_attachment_reset(&[full_nat.clone()], &[transparent]));
        assert!(!prepared_kernel_rules_need_attachment_reset(&[full_nat.clone()], &[full_nat]));
    }

    // kernel_runtime_collection_linux_test.go TestKernelAttachmentProgramsForPreparedRules*.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-2): kernel_prepared_rule_family is a stub; needs root"]
    fn kernel_attachment_programs_for_prepared_rules_follow_family_and_mode() {
        let dispatch = [
            KERNEL_FORWARD_DISPATCH_PROGRAM_NAME,
            KERNEL_FORWARD_TRANSPARENT_PROGRAM_NAME,
            KERNEL_FORWARD_FULL_NAT_PROGRAM_NAME,
            KERNEL_FORWARD_EGRESS_NAT_PROGRAM_NAME,
            KERNEL_REPLY_DISPATCH_PROGRAM_NAME,
            KERNEL_REPLY_TRANSPARENT_PROGRAM_NAME,
            KERNEL_REPLY_FULL_NAT_PROGRAM_NAME,
        ];
        let mut programs = vec![KERNEL_FORWARD_PROGRAM_NAME, KERNEL_REPLY_PROGRAM_NAME, KERNEL_FORWARD_PROGRAM_NAME_V6, KERNEL_REPLY_PROGRAM_NAME_V6];
        programs.extend(dispatch);
        let v6_maps = [names::RULES_V6, names::FLOWS_V6, names::NAT_PORTS_V6, KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6];
        let maps: Vec<&str> = BASE_COLL_MAPS.iter().chain(&v6_maps).chain(&[KERNEL_TC_PROGRAM_CHAIN_MAP_NAME]).copied().collect();
        let coll = collection_with(&programs, &maps);
        let rule = |id: i64, family: &str, transparent: bool, flags: u16| PreparedKernelRule {
            rule: Rule { id, transparent, ..Default::default() },
            spec: KernelPreparedRuleSpec { family: family.into(), ..Default::default() },
            value: TcRuleValueV4 { flags, ..Default::default() },
            ..Default::default()
        };
        let name = |prog: Option<&Program>| prog.map(|p| p.name().to_string());

        // SkipsIPv6ProgramsForIPv4PreparedRules.
        let got = kernel_attachment_programs_for_prepared_rules(Some(&coll), &[rule(1, IP_FAMILY_IPV4, false, 0)], KernelTCAttachmentProgramMode::Legacy, false);
        assert_eq!(name(got.forward_prog).as_deref(), Some(KERNEL_FORWARD_PROGRAM_NAME));
        assert!(got.forward_prog_v6.is_none() && got.reply_prog_v6.is_none());
        // IncludesIPv6ProgramsWhenNeeded.
        let got = kernel_attachment_programs_for_prepared_rules(Some(&coll), &[rule(1, IP_FAMILY_IPV6, false, 0)], KernelTCAttachmentProgramMode::Legacy, false);
        assert_eq!(name(got.reply_prog_v6).as_deref(), Some(KERNEL_REPLY_PROGRAM_NAME_V6));
        // UsesIPv4DispatcherWhenEnabled.
        let full_nat = rule(1, IP_FAMILY_IPV4, false, KERNEL_RULE_FLAG_FULL_NAT);
        let got = kernel_attachment_programs_for_prepared_rules(Some(&coll), &[full_nat], KernelTCAttachmentProgramMode::DispatchV4, false);
        assert_eq!(name(got.forward_prog).as_deref(), Some(KERNEL_FORWARD_DISPATCH_PROGRAM_NAME));
        assert_eq!(got.mode, KernelTCAttachmentProgramMode::DispatchV4);
        // KeepsTransparentIPv4OnLegacyPrograms.
        let got = kernel_attachment_programs_for_prepared_rules(Some(&coll), &[rule(1, IP_FAMILY_IPV4, true, 0)], KernelTCAttachmentProgramMode::DispatchV4, false);
        assert_eq!(name(got.forward_prog).as_deref(), Some(KERNEL_FORWARD_PROGRAM_NAME));
        assert_eq!(got.mode, KernelTCAttachmentProgramMode::Legacy);
    }

    // ---- root: real maps and the embedded collection ----

    fn map(name: &str, map_type: MapType, key: u32, value: u32, max: u32) -> Map {
        let _ = veer_ebpf::features::remove_memlock();
        Map::new(&MapSpec { map_type, key_size: key, value_size: value, max_entries: max, ..empty_map_spec(name) }).expect("create map")
    }

    // kernel_runtime_nat_config_linux_test.go TestSyncKernelNATConfigMapStores{,Combined}Flags.
    #[test]
    #[ignore = "needs root"]
    fn root_sync_kernel_nat_config_map_stores_flags() {
        for flags in [KERNEL_NAT_CONFIG_FLAG_TC_REDIRECT_NEIGH_FAST, KERNEL_NAT_CONFIG_FLAG_TC_REDIRECT_NEIGH_FAST | KERNEL_NAT_CONFIG_FLAG_TC_REPLY_L2_CACHE] {
            let m = map(KERNEL_NAT_CONFIG_MAP_NAME, MapType::ARRAY, 4, 16, 1);
            sync_kernel_nat_config_map(Some(&m), 20000, 40000, flags).unwrap();
            let got: TcNATConfigValueV4 = m.lookup(&0u32).unwrap();
            assert_eq!((got.port_min, got.port_max, got.pad0, got.pad1), (20000, 40000, flags, 0));
        }
        assert!(sync_kernel_nat_config_map(None, 1, 2, 0).is_ok(), "a missing map is not an error");
        let m = map(KERNEL_NAT_CONFIG_MAP_NAME, MapType::ARRAY, 4, 16, 1);
        assert!(sync_kernel_nat_config_map(Some(&m), 30000, 20000, 0).is_err(), "an inverted range is refused");
    }

    #[test]
    #[ignore = "needs root"]
    fn root_sync_maps_hold_exactly_the_desired_entries() {
        let parents = map(KERNEL_IF_PARENT_MAP_NAME, MapType::HASH, 4, 4, 16);
        parents.put(&9u32, &1u32).unwrap();
        parents.put(&10u32, &2u32).unwrap();
        sync_kernel_if_parent_map(Some(&parents), Some(&BTreeMap::from([(10, 3), (11, 3)]))).unwrap();
        assert_eq!(read_kernel_map::<u32, u32>(&parents).unwrap(), BTreeMap::from([(10, 3), (11, 3)]));
        sync_kernel_if_parent_map(Some(&parents), None).unwrap();
        assert!(read_kernel_map::<u32, u32>(&parents).unwrap().is_empty());
        assert_eq!(format!("{:#}", sync_kernel_if_parent_map(None, None).unwrap_err()), "kernel reply parent map is nil");

        let local = map(KERNEL_LOCAL_IPV4_MAP_NAME, MapType::HASH, 4, 1, 16);
        local.put(&5u32, &1u8).unwrap();
        sync_kernel_local_ipv4_map(Some(&local), Some(&BTreeMap::from([(6, 1), (7, 0)]))).unwrap();
        assert_eq!(read_kernel_map::<u32, u8>(&local).unwrap(), BTreeMap::from([(6, 1), (7, 0)]));

        let macs = map(KERNEL_LOCAL_MAC_MAP_NAME, MapType::HASH, 4, 8, 16);
        let mac = KernelLocalMACValue { mac: [2, 0, 0, 0, 0, 1], pad: [0; 2] };
        sync_kernel_local_mac_map(Some(&macs), Some(&BTreeMap::from([(4, mac)]))).unwrap();
        assert_eq!(read_kernel_map::<u32, KernelLocalMACValue>(&macs).unwrap(), BTreeMap::from([(4, mac)]));
        sync_kernel_local_mac_map(Some(&macs), None).unwrap();
        assert!(read_kernel_map::<u32, KernelLocalMACValue>(&macs).unwrap().is_empty());
    }

    #[test]
    #[ignore = "needs root"]
    fn root_rule_map_diff_applies_and_rolls_back() {
        let key = |n: u32| TcRuleKeyV4 { if_index: n, dst_port: 80, proto: 6, ..Default::default() };
        let value = |n: u32| TcRuleValueV4 { rule_id: n, revision: n as u64, ..Default::default() };
        let rules = map(names::RULES_V4, MapType::HASH, 12, 56, 2);
        rules.put(&key(1), &value(1)).unwrap();
        let diff = KernelRuleMapDiff { upserts: vec![KernelRuleMapEntry { key: key(2), value: value(2) }], deletes: vec![key(1), key(9)] };
        apply_kernel_rule_map_diff(Some(&rules), &diff).unwrap();
        assert_eq!(read_kernel_map::<TcRuleKeyV4, TcRuleValueV4>(&rules).unwrap(), BTreeMap::from([(key(2), value(2))]));
        // The third key does not fit: the change is rolled back.
        rules.put(&key(1), &value(1)).unwrap();
        let diff = KernelRuleMapDiff {
            upserts: vec![KernelRuleMapEntry { key: key(2), value: value(20) }, KernelRuleMapEntry { key: key(3), value: value(3) }],
            deletes: vec![],
        };
        let err = apply_kernel_rule_map_diff(Some(&rules), &diff).unwrap_err();
        assert!(format!("{err:#}").starts_with("upsert kernel rule key during in-place update: "), "{err:#}");
        assert_eq!(read_kernel_map::<TcRuleKeyV4, TcRuleValueV4>(&rules).unwrap(), BTreeMap::from([(key(1), value(1)), (key(2), value(2))]));
        assert!(apply_kernel_rule_map_diff(None, &KernelRuleMapDiff::default()).is_err());
        assert!(apply_kernel_rule_map_diff_v6(None, &KernelRuleMapDiffV6::default()).is_ok());
    }

    #[test]
    #[ignore = "needs root"]
    fn root_update_kernel_map_entries_batches() {
        let m = map("t_batch", MapType::HASH, 4, 8, 64);
        let keys: Vec<u32> = (0..40).collect();
        let values: Vec<u64> = keys.iter().map(|k| *k as u64 * 7).collect();
        update_kernel_map_entries(Some(&m), &keys, &values).unwrap();
        assert_eq!(read_kernel_map::<u32, u64>(&m).unwrap().len(), 40);
        batch_update_kernel_map_entries(&m, &keys[..5], &values[..5], 2).unwrap();
        assert_eq!(
            format!("{:#}", update_kernel_map_entries(Some(&m), &keys[..2], &values[..1]).unwrap_err()),
            "kernel map batch update requires the same number of keys and values"
        );
        assert_eq!(format!("{:#}", update_kernel_map_entries::<u32, u64>(None, &[], &[]).unwrap_err()), "kernel map is nil");
        assert!(delete_kernel_map_entry(&m, &999u32).is_ok(), "a missing key is not an error");
    }

    fn dummy_program(name: &str) -> Program {
        let spec = ProgramSpec::new(name, ProgramType::SCHED_CLS, AttachType::NONE, vec![Instruction::mov64_imm(0, 0), Instruction::exit()], "GPL");
        Program::new(&spec).expect("load a dummy program")
    }

    /// A collection of dummy programs and small maps under the given names
    /// (Go's `&ebpf.Collection{...}` literals).
    fn collection_with(programs: &[&str], maps: &[&str]) -> Collection {
        let _ = veer_ebpf::features::remove_memlock();
        let mut coll = Collection::default();
        for name in programs {
            coll.programs.insert(name.to_string(), dummy_program(name));
        }
        for name in maps {
            coll.maps.insert(name.to_string(), map(name, MapType::ARRAY, 4, 4, 1));
        }
        coll
    }

    const BASE_COLL_MAPS: &[&str] = &[
        names::RULES_V4,
        names::FLOWS_V4,
        names::NAT_PORTS_V4,
        KERNEL_TC_FLOWS_OLD_MAP_NAME_V4,
        KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
        KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME,
        KERNEL_LOCAL_MAC_MAP_NAME,
    ];

    // TestLookupKernelCollectionPieces{AllowsOptionalIPv6Maps,RejectsIncompleteIPv6Maps,
    // RejectsIncompleteIPv6Programs,RejectsIncompleteIPv4DispatcherSet}.
    #[test]
    #[ignore = "needs root"]
    fn root_lookup_kernel_collection_pieces_checks_complete_sets() {
        let v6_maps = [names::RULES_V6, names::FLOWS_V6, names::NAT_PORTS_V6, KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6];
        let all_maps: Vec<&str> = BASE_COLL_MAPS.iter().chain(&v6_maps).copied().collect();
        let all_programs = [KERNEL_FORWARD_PROGRAM_NAME, KERNEL_REPLY_PROGRAM_NAME, KERNEL_FORWARD_PROGRAM_NAME_V6, KERNEL_REPLY_PROGRAM_NAME_V6];
        let coll = collection_with(&all_programs, &all_maps);
        let pieces = lookup_kernel_collection_pieces(Some(&coll)).unwrap();
        assert!(pieces.rules_v4.is_some() && pieces.rules_v6.is_some() && pieces.flows_v6.is_some() && pieces.nat_v6.is_some());
        assert!(pieces.forward_prog_v6.is_some() && pieces.reply_prog_v6.is_some());

        let incomplete_maps = [names::RULES_V6, KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6];
        let maps: Vec<&str> = BASE_COLL_MAPS.iter().chain(&incomplete_maps).copied().collect();
        let coll = collection_with(&[KERNEL_FORWARD_PROGRAM_NAME, KERNEL_REPLY_PROGRAM_NAME], &maps);
        assert_eq!(format!("{:#}", lookup_kernel_collection_pieces(Some(&coll)).unwrap_err()), "kernel object has incomplete IPv6 map set");

        let coll = collection_with(&all_programs[..3], &all_maps);
        assert_eq!(format!("{:#}", lookup_kernel_collection_pieces(Some(&coll)).unwrap_err()), "kernel object has incomplete IPv6 program set");

        let maps: Vec<&str> = BASE_COLL_MAPS
            .iter()
            .chain(&[KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, KERNEL_TC_PROGRAM_CHAIN_MAP_NAME])
            .copied()
            .collect();
        let coll = collection_with(&[KERNEL_FORWARD_PROGRAM_NAME, KERNEL_REPLY_PROGRAM_NAME, KERNEL_FORWARD_DISPATCH_PROGRAM_NAME], &maps);
        assert_eq!(format!("{:#}", lookup_kernel_collection_pieces(Some(&coll)).unwrap_err()), "kernel object has incomplete IPv4 dispatcher set");

        let coll = collection_with(&[KERNEL_FORWARD_PROGRAM_NAME], BASE_COLL_MAPS);
        assert_eq!(format!("{:#}", lookup_kernel_collection_pieces(Some(&coll)).unwrap_err()), "kernel object is missing required programs or maps");
        assert_eq!(format!("{:#}", lookup_kernel_collection_pieces(None).unwrap_err()), "kernel object is missing");
    }

    /// The embedded object loaded with small maps, as
    /// TestLoadEmbeddedKernelCollectionsSmoke sizes them.
    fn load_embedded_smoke_collection() -> Option<Collection> {
        embedded_spec()?;
        let _ = veer_ebpf::features::remove_memlock();
        let mut spec = load_embedded_kernel_collection_spec(false).expect("load the embedded spec");
        veer_ebpf::capacity::apply_map_capacities(
            &mut spec,
            veer_ebpf::capacity::MapCapacities::SMOKE,
            true,
            &veer_ebpf::capacity::MapNames::kernel(),
        )
        .expect("size the maps");
        match Collection::new_with_options(&spec, &CollectionOptions::kernel(HashMap::new())) {
            Ok(coll) => Some(coll),
            Err(err) => {
                for line in kernel_verifier_log_lines(&err) {
                    eprintln!("{line}");
                }
                panic!("{}", kernel_collection_load_error(&err, ensure_memlock(), &kernel_memlock_status(), &kernel_release()));
            }
        }
    }

    // The runtime's view of the real object: pieces, attach programs per
    // mode, the dispatcher chains and the migration state.
    #[test]
    #[ignore = "needs root"]
    fn root_embedded_collection_pieces_programs_and_chains() {
        let Some(coll) = load_embedded_smoke_collection() else { return };
        let pieces = lookup_kernel_collection_pieces(Some(&coll)).unwrap();
        assert!(kernel_collection_pieces_support_dispatch_v4(&pieces));
        assert!(kernel_collection_pieces_support_plugin_pipeline_v4(&pieces));
        assert!(kernel_collection_pieces_support_full_nat_split_v4(&pieces));

        let legacy = kernel_attachment_programs_from_pieces(&pieces, true, KernelTCAttachmentProgramMode::Legacy);
        assert_eq!(legacy.mode, KernelTCAttachmentProgramMode::Legacy);
        assert_eq!(legacy.forward_prog.unwrap().name(), KERNEL_FORWARD_PROGRAM_NAME);
        assert_eq!(legacy.reply_prog_v6.unwrap().name(), KERNEL_REPLY_PROGRAM_NAME_V6);
        let v4_only = kernel_attachment_programs_from_pieces(&pieces, false, KernelTCAttachmentProgramMode::DispatchV4);
        assert_eq!(v4_only.mode, KernelTCAttachmentProgramMode::DispatchV4);
        assert_eq!(v4_only.forward_prog.unwrap().name(), KERNEL_FORWARD_DISPATCH_PROGRAM_NAME);
        assert!(v4_only.forward_prog_v6.is_none() && v4_only.forward_egress_prog.is_none());

        // No rules: legacy programs, no chain setup.
        let none = configure_kernel_attachment_programs(&coll, &pieces, &[], false).unwrap();
        assert_eq!(none.mode, KernelTCAttachmentProgramMode::Legacy);
        // The plugin pipeline forces the dispatcher and installs the chains.
        let pipeline = configure_kernel_attachment_programs(&coll, &pieces, &[], true).unwrap();
        assert_eq!(pipeline.mode, KernelTCAttachmentProgramMode::PipelineV4);
        assert_eq!(pipeline.forward_egress_prog_v6.unwrap().name(), KERNEL_FORWARD_EGRESS_PIPELINE_PROGRAM_NAME_V6);
        let chain = pieces.prog_chain_v4.unwrap();
        for (slot, program) in [(TC_PROGRAM_CHAIN_INDEX_V4_TRANSPARENT, KERNEL_FORWARD_TRANSPARENT_PROGRAM_NAME), (TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_POST_APPLY, KERNEL_FORWARD_PLUGIN_POST_APPLY_PROGRAM_NAME)] {
            let id: u32 = chain.lookup(&slot).unwrap();
            assert_eq!(id, coll.programs[program].id().unwrap(), "slot {slot}");
        }
        assert!(chain.lookup::<u32, u32>(&10).unwrap_err().is_key_not_exist(), "reserved slots stay empty");

        configure_tc_flow_migration_state(&pieces, TC_FLOW_MIGRATION_FLAG_V4_OLD | TC_FLOW_MIGRATION_FLAG_V6_OLD).unwrap();
        assert_eq!(pieces.flow_migration_state.unwrap().lookup::<u32, u32>(&0).unwrap(), 3);
        assert_eq!(
            format!("{:#}", configure_tc_flow_migration_state(&KernelCollectionPieces::default(), 1).unwrap_err()),
            "kernel object is missing tc flow migration state map"
        );

        // Plans carry the programs and the IPv6 positions.
        let sets = KernelAttachmentRuleSets { forward_ingress: BTreeMap::from([(1, vec![7])]), ..Default::default() };
        let plans = desired_kernel_attachment_plans_for_rule_sets(&sets, &legacy);
        let got: Vec<(&str, u16, u32)> = plans.iter().map(|p| (p.prog.unwrap().name(), p.priority, p.key.handle)).collect();
        assert_eq!(got, vec![(KERNEL_FORWARD_PROGRAM_NAME, 20, 10), (KERNEL_FORWARD_PROGRAM_NAME_V6, 21, 11)]);
    }
}
