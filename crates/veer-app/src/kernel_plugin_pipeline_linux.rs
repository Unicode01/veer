//! Port of internal/app/kernel_plugin_pipeline_linux.go: the TC plugin
//! pipeline of the core engine. Plugin hooks of the TC engine are loaded
//! from their objects and chained into the core programs through the
//! host-private `tc_plugin_hooks_v4` prog array (two banks, six stages of
//! 32 slots), with per-bank configs in `tc_plugin_config_v4` and per
//! interface/attach masks in `tc_plugin_interfaces_v4`; the
//! plugin-visible `tc_prog_chain_v4` keeps the ABI 2 continue slots.
//!
//! The runtime state is the TC engine's (`TcRuntimeState`, Go's
//! `linuxKernelRuleRuntime` under `mu`); Go's `...Locked` methods are
//! methods on it. Go's `*ebpf.Program` into a plugin collection is a
//! [`PluginProgramHandle`] (the collection and the program's name), and
//! Go's comparison of the chain map pointer is a comparison of its kernel
//! map ID.
//!
//! Items of group 3c-10 (loaded objects, packet metadata, the map handoff
//! registry, snapshot helpers) are faithful copies in [`pending`].

pub mod pending;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Weak};
use std::time::Duration;

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_ebpf::{Collection, CollectionOptions, CollectionSpec, Map, MapSpec, MapType};
use veer_gocompat::fmt::quote;
use veer_gocompat::json::GoSlice;
use veer_gocompat::log;
use veer_gocompat::time::GoTime;

use crate::config::go_trim_space;
use crate::kernel_runtime::KERNEL_ENGINE_TC;
use crate::kernel_runtime_linux::{
    configure_tc_kernel_program_chain, delete_kernel_map_entry, ensure_memlock,
    ensure_plugin_catalog_control_registration, kernel_collection_pieces_support_plugin_pipeline_v4, lookup_kernel_collection_pieces,
    KernelCollectionPieces, LinuxKernelRuleRuntime, TcRuntimeState, KERNEL_TC_PACKET_METADATA_BINDINGS_MAP_NAME,
    KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V4, KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V6, KERNEL_TC_PACKET_METADATA_MAP_NAME_V4,
    KERNEL_TC_PACKET_METADATA_MAP_NAME_V6, KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME, KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME_V6,
    KERNEL_TC_PLUGIN_METRICS_MAP_NAME, KERNEL_TC_POLICY_MAP_NAME, KERNEL_TC_PROGRAM_CHAIN_MAP_NAME, TC_PLUGIN_HOOK_BANK_SLOTS, TC_PLUGIN_HOOK_SLOT_POST_APPLY,
    TC_PLUGIN_HOOK_SLOT_POST_LOOKUP, TC_PLUGIN_HOOK_SLOT_POST_REPLY, TC_PLUGIN_HOOK_SLOT_PRE_FORWARD, TC_PLUGIN_HOOK_SLOT_PRE_REPLY,
    TC_PLUGIN_HOOK_SLOT_REPLY_APPLY, TC_PLUGIN_HOOK_STAGE_CAPACITY, TC_PLUGIN_METRIC_MAX_ENTRIES, TC_PLUGIN_METRIC_POST_APPLY_BASE,
    TC_PLUGIN_METRIC_POST_LOOKUP_BASE, TC_PLUGIN_METRIC_POST_REPLY_BASE, TC_PLUGIN_METRIC_PRE_FORWARD_BASE, TC_PLUGIN_METRIC_PRE_REPLY_BASE,
    TC_PLUGIN_METRIC_REPLY_APPLY_BASE, TC_PLUGIN_METRIC_STAGE_WIDTH, TC_PROGRAM_CHAIN_V4_MAX_ENTRIES,
};
use crate::kernel_runtime_stats_linux::kernel_possible_cpu_count;
use crate::kernel_runtime_view_linux::{count_kernel_runtime_flow_entries_exact, count_kernel_runtime_nat_entries_exact, kernel_runtime_map_refs_from_collection};
use crate::kernel_tc_flow_cache_linux::settle_kernel_tc_flow_cache;
use crate::model::{
    Config, LoadedPlugin, PluginAttachmentMetrics, PluginAttachmentState, PluginCatalog, PluginObject, PluginObjectStateMap,
    PluginPacketMetrics, PluginRuntimeState,
};
use crate::plugin_hook_capacity::{
    admit_plugin_hooks_by_capacity, normalize_plugin_hook_capacity_interfaces, PluginHookCapacityHook, PluginHookCapacityLimits,
    PluginHookCapacityPlugin,
};
use crate::plugin_hook_order::{plugin_hook_order_key, resolve_plugin_hook_order, PluginHookOrderNode};
use crate::plugin_manifest::{valid_plugin_hook_context, PLUGIN_HOOK_FLOW_CACHE_NEW_FLOWS, PLUGIN_HOOK_POLICY_ACCOUNTING, PLUGIN_HOOK_POLICY_EGRESS};
use crate::plugin_object::{load_verified_plugin_object_collection_spec, parse_plugin_program_ref, plugin_object_program_by_ref, resolve_plugin_object_real_path};
use crate::plugin_runtime::{
    external_plugin_runtime_state, BUILTIN_PLUGIN_PIPELINE_ID, PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4, PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V6,
    PLUGIN_OBJECT_MAP_MIGRATE, PLUGIN_OBJECT_MAP_PRESERVE, PLUGIN_OBJECT_MAP_RESET, PLUGIN_OBJECT_STATUS_VERIFIED,
    PLUGIN_PIPELINE_CORE_PRIORITY, PLUGIN_PIPELINE_DIRECTION_FORWARD, PLUGIN_PIPELINE_DIRECTION_REPLY, PLUGIN_PIPELINE_STAGE_POST_APPLY,
    PLUGIN_PIPELINE_STAGE_POST_LOOKUP, PLUGIN_PIPELINE_STAGE_POST_REPLY, PLUGIN_PIPELINE_STAGE_PRE_FORWARD, PLUGIN_PIPELINE_STAGE_PRE_REPLY,
    PLUGIN_PIPELINE_STAGE_REPLY_APPLY, PLUGIN_RUNTIME_MODE_DATAPLANE, PLUGIN_STATUS_ACTIVE, PLUGIN_STATUS_DISABLED, PLUGIN_STATUS_ERROR,
    PLUGIN_TC_PIPELINE_DIRECTION_HOOK_LIMIT, PLUGIN_TC_PIPELINE_STAGE_HOOK_LIMIT,
};
use crate::plugin_state_map_migration::plugin_state_map_migration_rollback_allowed;
use crate::plugin_state_map_migration_linux::{
    complete_plugin_ebpf_state_migrations, pending_plugin_ebpf_state_migrations, plan_plugin_object_state_migrations, PluginObjectMigrationRef,
};
use crate::model::PluginEBPFStateMigration;

pub use pending::{
    clone_plugin_runtime_snapshot, join_plugin_runtime_text, kernel_plugin_object_metadata_bindings, kernel_plugin_object_metadata_key,
    kernel_plugin_packet_metadata_bindings, plugin_dataplane_stability_allowed, plugin_packet_metadata_bindings_for_state, plugin_program_for_attach,
    plugin_runtime_error_state, sorted_plugin_attachment_states, unique_loaded_plugin_object_refs, KernelPluginPacketMetadataBinding,
    LoadedPluginObject, LoadedPluginObjectRef, PluginProgramHandle, PluginRuntimeSnapshot,
};
use pending::{
    apply_kernel_plugin_packet_metadata_bindings, load_plugin_object_with_handoff, plugin_object_stepped_back_from, plugin_versions,
    populate_kernel_plugin_packet_metadata_bindings, refresh_plugin_object_versions, snapshot_plugins_mut,
    validate_kernel_plugin_packet_metadata_object_spec, PluginObjectCandidate,
};

// ---- names and layout ----

pub const KERNEL_PLUGIN_PIPELINE_INTERFACE: &str = BUILTIN_PLUGIN_PIPELINE_ID;
pub const KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD: &str = PLUGIN_PIPELINE_DIRECTION_FORWARD;
pub const KERNEL_PLUGIN_PIPELINE_STAGE_REPLY: &str = PLUGIN_PIPELINE_DIRECTION_REPLY;
pub const KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD: &str = PLUGIN_PIPELINE_STAGE_PRE_FORWARD;
pub const KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP: &str = PLUGIN_PIPELINE_STAGE_POST_LOOKUP;
pub const KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY: &str = PLUGIN_PIPELINE_STAGE_POST_APPLY;
pub const KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY: &str = PLUGIN_PIPELINE_STAGE_PRE_REPLY;
pub const KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY: &str = PLUGIN_PIPELINE_STAGE_POST_REPLY;
pub const KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY: &str = PLUGIN_PIPELINE_STAGE_REPLY_APPLY;
/// Go `kernelPluginPipelineUpdateGrace`: how long a packet may still run
/// the chain it started on after a bank switch.
pub const KERNEL_PLUGIN_PIPELINE_UPDATE_GRACE: Duration = Duration::from_millis(25);
pub const KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS: u32 = 0;
pub const KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS: u32 = 1;

/// tc_plugin_config_v4 layout: key 0 is the header (active_bank plus a
/// userspace mirror), keys 1 and 2 are the per-bank configs.
pub const KERNEL_TC_PLUGIN_CONFIG_HEADER_KEY: u32 = 0;
pub const KERNEL_TC_PLUGIN_CONFIG_BANK_BASE_KEY: u32 = 1;
pub const KERNEL_TC_PLUGIN_CONFIG_ENTRIES: u32 = 3;

veer_ebpf::pod! {
    /// Go `kernelTCPluginConfigV4` (struct tc_plugin_config_v4, 128 bytes).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct KernelTCPluginConfigV4 {
        pub pre_forward_count: u32,
        pub post_lookup_count: u32,
        pub pre_reply_count: u32,
        pub post_reply_count: u32,
        pub forward_core_enable: u32,
        pub reply_core_enable: u32,
        pub active_bank: u32,
        pub pre_forward_global_mask: u32,
        pub post_lookup_global_mask: u32,
        pub pre_reply_global_mask: u32,
        pub post_reply_global_mask: u32,
        pub egress_pre_forward_global_mask: u32,
        pub egress_post_lookup_global_mask: u32,
        pub egress_pre_reply_global_mask: u32,
        pub egress_post_reply_global_mask: u32,
        pub post_apply_count: u32,
        pub post_reply_apply_count: u32,
        pub post_apply_global_mask: u32,
        pub post_reply_apply_global_mask: u32,
        pub egress_post_apply_global_mask: u32,
        pub egress_reply_apply_global_mask: u32,
        pub pre_forward_metadata_mask: u32,
        pub post_lookup_metadata_mask: u32,
        pub post_apply_metadata_mask: u32,
        pub pre_reply_metadata_mask: u32,
        pub post_reply_metadata_mask: u32,
        pub reply_apply_metadata_mask: u32,
        pub pre_forward_policy_mask: u32,
        pub pre_forward_egress_mask: u32,
        pub pre_reply_policy_mask: u32,
        pub post_reply_policy_mask: u32,
        /// The pre_forward positions whose hook declares
        /// `flow_cache: "new_flows"`: those hooks do not keep the flow
        /// cache off. Not in Go.
        pub pre_forward_new_flows_mask: u32,
    }
}

veer_ebpf::pod! {
    /// Go `kernelTCPluginMetricValue` (per CPU, 64 bytes).
    #[derive(Debug, PartialEq, Eq)]
    pub struct KernelTCPluginMetricValue {
        pub packets_v4: u64,
        pub bytes_v4: u64,
        pub continued_v4: u64,
        pub tail_call_misses_v4: u64,
        pub packets_v6: u64,
        pub bytes_v6: u64,
        pub continued_v6: u64,
        pub tail_call_misses_v6: u64,
    }
}

veer_ebpf::pod! {
    /// Go `kernelTCPluginInterfaceKeyV4` (12 bytes).
    #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct KernelTCPluginInterfaceKeyV4 {
        pub if_index: u32,
        pub bank: u32,
        pub attach: u32,
    }
}

veer_ebpf::pod! {
    /// Go `kernelTCPluginInterfaceValueV4` (24 bytes).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct KernelTCPluginInterfaceValueV4 {
        pub pre_forward_mask: u32,
        pub post_lookup_mask: u32,
        pub pre_reply_mask: u32,
        pub post_reply_mask: u32,
        pub post_apply_mask: u32,
        pub reply_apply_mask: u32,
    }
}

/// Go `kernelPluginPipelineInterfaceScope`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelPluginPipelineInterfaceScope {
    pub if_index: u32,
    pub attach: u32,
}

/// Go `kernelPluginPipelineInterfaceMasks`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelPluginPipelineInterfaceMasks {
    pub global_by_attach: BTreeMap<u32, KernelTCPluginInterfaceValueV4>,
    pub by_interface: BTreeMap<KernelPluginPipelineInterfaceScope, KernelTCPluginInterfaceValueV4>,
}

/// Go `kernelPluginPipelineCoreConfig`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelPluginPipelineCoreConfig {
    pub forward: bool,
    pub reply: bool,
}

// ---- attachment targets ----

/// Go `kernelAttachmentRuleSets`: the rules (by ID) behind each interface
/// in each direction and attach point. Go told nil target maps from empty
/// ones; nothing reads the difference, so they are plain maps here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelAttachmentRuleSets {
    pub forward_ingress: BTreeMap<i64, Vec<i64>>,
    pub reply_ingress: BTreeMap<i64, Vec<i64>>,
    pub forward_egress: BTreeMap<i64, Vec<i64>>,
    pub reply_egress: BTreeMap<i64, Vec<i64>>,
    /// The interfaces where a plugin hook runs on ingress; the core records
    /// no flow cache entry for packets entering them.
    pub plugin_ingress_hooked: BTreeSet<i64>,
    /// A plugin hook runs on ingress of every interface.
    pub plugin_ingress_hooked_all: bool,
    /// The interfaces taken out of the sets because they no longer exist;
    /// see [`KernelAttachmentRuleSets::without_gone_links`].
    pub vanished: BTreeSet<i64>,
    /// The exits of IPv6 egress targets in mode "nptv6", which run the
    /// NPTv6 programs on both hooks: whether each has a link-layer header.
    pub nptv6: BTreeMap<i64, bool>,
}

impl KernelAttachmentRuleSets {
    /// Go `withoutGoneLinks`: moves the targets on interfaces that no longer
    /// exist into `vanished`. A rule held through interface inventory
    /// jitter can still name one, such as the tap of a guest that was just
    /// destroyed: no hook can be attached there and no packet arrives on
    /// it, so the reconcile skips it instead of failing.
    pub fn without_gone_links(&self, gone: &dyn Fn(i64) -> bool) -> KernelAttachmentRuleSets {
        let mut checked: BTreeMap<i64, bool> = BTreeMap::new();
        let mut links: BTreeSet<i64> = BTreeSet::new();
        for targets in [&self.forward_ingress, &self.reply_ingress, &self.forward_egress, &self.reply_egress, &self.nptv6_targets()] {
            for ifindex in targets.keys() {
                if checked.contains_key(ifindex) {
                    continue;
                }
                let is_gone = gone(*ifindex);
                checked.insert(*ifindex, is_gone);
                if is_gone {
                    links.insert(*ifindex);
                }
            }
        }
        self.without_links(&links)
    }

    /// Go `withoutLinks`: the sets without the targets on `links`, which
    /// join `vanished`.
    pub fn without_links(&self, links: &BTreeSet<i64>) -> KernelAttachmentRuleSets {
        if links.is_empty() {
            return self.clone();
        }
        let without = |src: &BTreeMap<i64, Vec<i64>>| -> BTreeMap<i64, Vec<i64>> {
            src.iter().filter(|(ifindex, _)| !links.contains(ifindex)).map(|(ifindex, ids)| (*ifindex, ids.clone())).collect()
        };
        KernelAttachmentRuleSets {
            forward_ingress: without(&self.forward_ingress),
            reply_ingress: without(&self.reply_ingress),
            forward_egress: without(&self.forward_egress),
            reply_egress: without(&self.reply_egress),
            plugin_ingress_hooked: self.plugin_ingress_hooked.iter().filter(|ifindex| !links.contains(ifindex)).copied().collect(),
            plugin_ingress_hooked_all: self.plugin_ingress_hooked_all,
            vanished: self.vanished.iter().chain(links.iter()).copied().collect(),
            nptv6: self.nptv6.iter().filter(|(ifindex, _)| !links.contains(ifindex)).map(|(ifindex, l2)| (*ifindex, *l2)).collect(),
        }
    }

    /// The NPTv6 exits in the shape of the other sets (no rules).
    fn nptv6_targets(&self) -> BTreeMap<i64, Vec<i64>> {
        self.nptv6.keys().map(|ifindex| (*ifindex, Vec::new())).collect()
    }

    /// Go `markVanishedReady`: the hooks on vanished interfaces count as
    /// attached; their rules wait there for the interface inventory.
    pub fn mark_vanished_ready(&self, forward_ready: &mut BTreeMap<i64, bool>, reply_ready: &mut BTreeMap<i64, bool>) {
        for ifindex in &self.vanished {
            forward_ready.insert(*ifindex, true);
            reply_ready.insert(*ifindex, true);
        }
    }

    /// Go `vanishedSummary`: the vanished interfaces as Go prints a
    /// `[]int` ("[3 7]"), or "" for none.
    pub fn vanished_summary(&self) -> String {
        if self.vanished.is_empty() {
            return String::new();
        }
        format!("[{}]", self.vanished.iter().map(i64::to_string).collect::<Vec<_>>().join(" "))
    }

    /// Go `hasTargets`.
    pub fn has_targets(&self) -> bool {
        !self.forward_ingress.is_empty() || !self.reply_ingress.is_empty() || !self.forward_egress.is_empty() || !self.reply_egress.is_empty()
    }

    /// Go `sameTargets`: the same interfaces in every direction (rule IDs
    /// do not change which TC hooks exist).
    pub fn same_targets(&self, other: &KernelAttachmentRuleSets) -> bool {
        same_kernel_attach_target_interfaces(&self.forward_ingress, &other.forward_ingress)
            && same_kernel_attach_target_interfaces(&self.reply_ingress, &other.reply_ingress)
            && same_kernel_attach_target_interfaces(&self.forward_egress, &other.forward_egress)
            && same_kernel_attach_target_interfaces(&self.reply_egress, &other.reply_egress)
            && self.nptv6 == other.nptv6
    }

    /// Go `rules(reply, attach)`.
    pub fn rules(&self, reply: bool, attach: u32) -> &BTreeMap<i64, Vec<i64>> {
        match (reply, attach == KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS) {
            (true, true) => &self.reply_egress,
            (true, false) => &self.reply_ingress,
            (false, true) => &self.forward_egress,
            (false, false) => &self.forward_ingress,
        }
    }
}

fn same_kernel_attach_target_interfaces(a: &BTreeMap<i64, Vec<i64>>, b: &BTreeMap<i64, Vec<i64>>) -> bool {
    a.len() == b.len() && a.keys().all(|ifindex| b.contains_key(ifindex))
}

/// Go `kernelAttachmentRuleSetsForPrepared`.
pub fn kernel_attachment_rule_sets_for_prepared(forward: &BTreeMap<i64, Vec<i64>>, reply: &BTreeMap<i64, Vec<i64>>) -> KernelAttachmentRuleSets {
    KernelAttachmentRuleSets { forward_ingress: forward.clone(), reply_ingress: reply.clone(), ..Default::default() }
}

/// Go `mergeKernelPluginPipelineAttachmentRuleSets`.
pub fn merge_kernel_plugin_pipeline_attachment_rule_sets(dst: &mut KernelAttachmentRuleSets, src: &KernelAttachmentRuleSets) {
    merge_kernel_plugin_pipeline_attach_rule_sets(&mut dst.forward_ingress, &src.forward_ingress);
    merge_kernel_plugin_pipeline_attach_rule_sets(&mut dst.reply_ingress, &src.reply_ingress);
    merge_kernel_plugin_pipeline_attach_rule_sets(&mut dst.forward_egress, &src.forward_egress);
    merge_kernel_plugin_pipeline_attach_rule_sets(&mut dst.reply_egress, &src.reply_egress);
    dst.plugin_ingress_hooked.extend(src.plugin_ingress_hooked.iter().copied());
    dst.plugin_ingress_hooked_all = dst.plugin_ingress_hooked_all || src.plugin_ingress_hooked_all;
}

/// Go `mergeKernelPluginPipelineAttachRuleSets`.
pub fn merge_kernel_plugin_pipeline_attach_rule_sets(dst: &mut BTreeMap<i64, Vec<i64>>, src: &BTreeMap<i64, Vec<i64>>) {
    for (ifindex, rule_ids) in src {
        dst.entry(*ifindex).or_default().extend(rule_ids.iter().copied());
    }
}

/// Go `boolToKernelPluginConfigFlag`.
pub fn bool_to_kernel_plugin_config_flag(value: bool) -> u32 {
    u32::from(value)
}

// ---- plans ----

/// Go `kernelPluginPipelineDesiredPlugin`.
#[derive(Debug, Clone, Default)]
pub struct KernelPluginPipelineDesiredPlugin {
    pub plugin: LoadedPlugin,
    pub hooks: Vec<KernelPluginPipelineHookPlan>,
    pub warnings: Vec<String>,
    /// The interfaces of the hooks left out because none of theirs exists.
    /// Not in Go.
    pub waiting: Vec<String>,
}

/// Go `kernelPluginPipelineHookPlan`.
#[derive(Debug, Clone, Default)]
pub struct KernelPluginPipelineHookPlan {
    pub plugin_id: String,
    pub hook_id: String,
    pub object_id: String,
    pub object_path: String,
    pub object_sha256: String,
    pub object_state_maps: Vec<PluginObjectStateMap>,
    /// The object's maps nothing uses yet, loaded as placeholders. Not in Go.
    pub idle_maps: Vec<String>,
    pub program_ref: String,
    pub program_section: String,
    pub stage: String,
    pub attach: String,
    pub mode: String,
    pub context: Vec<String>,
    pub interfaces: Vec<String>,
    pub interface_indexes: Vec<u32>,
    pub priority: i64,
    pub before: Vec<String>,
    pub after: Vec<String>,
    pub order: i64,
    pub packet_metadata: Vec<KernelPluginPacketMetadataBinding>,
    /// The hook's policy declaration (dataplane.policy.v1), sorted:
    /// "accounting", "egress".
    pub policy: Vec<String>,
    /// The hook's flow cache declaration: "" or "new_flows" (the hook
    /// needs only the packets the flow cache does not serve). Not in Go.
    pub flow_cache: String,
}

impl KernelPluginPipelineHookPlan {
    pub(crate) fn object_candidate<'a>(&'a self, plugin_version: &'a str) -> PluginObjectCandidate<'a> {
        PluginObjectCandidate { plugin_id: &self.plugin_id, object_id: &self.object_id, plugin_version, state_maps: &self.object_state_maps }
    }

    /// Whether the hook may write the policy record at all.
    pub fn writes_policy(&self) -> bool {
        !self.policy.is_empty()
    }

    /// Whether the hook may choose the packet's egress target.
    pub fn selects_egress(&self) -> bool {
        self.policy.iter().any(|item| item == PLUGIN_HOOK_POLICY_EGRESS)
    }

    /// Whether the hook needs only the packets the flow cache does not
    /// serve, so it does not keep the cache off for its interfaces.
    pub fn flow_cache_new_flows(&self) -> bool {
        self.flow_cache == PLUGIN_HOOK_FLOW_CACHE_NEW_FLOWS
    }
}

/// Go `loadedKernelPluginPipelineProgram`.
#[derive(Debug, Clone)]
pub struct LoadedKernelPluginPipelineProgram {
    pub plan: KernelPluginPipelineHookPlan,
    pub prog: PluginProgramHandle,
}

// ---- snapshots and metrics ----

impl LinuxKernelRuleRuntime {
    /// Go `PluginSnapshot`: the plugin pipeline state. While a reconcile
    /// holds the lock it returns the state the last call saw, rather than
    /// waiting for the reconcile to finish.
    pub fn plugin_snapshot(&self) -> PluginRuntimeSnapshot {
        let st = match self.state.try_lock() {
            Some(st) => st,
            None => {
                if self.reconciling.active() {
                    if let Some(last) = self.last_plugin_snapshot.lock().clone() {
                        return clone_plugin_runtime_snapshot(&last);
                    }
                }
                self.state.lock()
            }
        };
        let mut snapshot = clone_plugin_runtime_snapshot(&st.plugin_runtime_snapshot);
        if let Some(coll) = st.coll.as_ref() {
            populate_kernel_plugin_metrics(&mut snapshot, coll.maps.get(KERNEL_TC_PLUGIN_METRICS_MAP_NAME));
        }
        drop(st);
        *self.last_plugin_snapshot.lock() = Some(Arc::new(clone_plugin_runtime_snapshot(&snapshot)));
        snapshot
    }

    /// Go `ReconcilePlugins`: the plugin pipeline for `catalog`, bootstrapping
    /// the core attachments first when explicit plugin interfaces need them.
    pub fn reconcile_plugins(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
        let mut catalog = catalog.clone();
        ensure_plugin_catalog_control_registration(&mut catalog, self.conf.cfg.as_deref());
        let (mut desired, states) = build_kernel_plugin_pipeline_desired_for_runtime(&catalog, self.conf.cfg.as_deref());
        let no_prepared_rules = self.state.lock().prepared_rules.is_empty();
        if no_prepared_rules {
            desired = kernel_plugin_pipeline_filter_no_rule_plugins(desired);
        }
        let wanted = kernel_plugin_pipeline_explicit_interfaces(&desired);
        let (desired, states, attachment_targets) = kernel_plugin_pipeline_resolve_explicit_attach_targets(desired, states);
        if self.conf.plugin_pipeline_enabled && kernel_plugin_pipeline_desired_has_hooks(&desired) && attachment_targets.has_targets() {
            let _ = self.reconcile_with_plugin_catalog_override(&[], Some(&catalog));
        }

        let mut st = self.state.lock();
        st.plugin_pipeline_waiting =
            if self.conf.plugin_pipeline_enabled { kernel_plugin_pipeline_left_out_interfaces(wanted, &desired) } else { Vec::new() };
        st.plugin_pipeline_active = self.conf.plugin_pipeline_enabled && kernel_plugin_pipeline_desired_has_hooks(&desired);
        if !st.plugin_pipeline_active {
            if let Err(err) = st.clear_plugin_pipeline_programs_from_collection_locked() {
                log::printf!("kernel plugin pipeline cleanup: clear inactive tc chain failed: {err:#}");
            }
            if !st.cleanup_idle_plugin_pipeline_runtime_locked("inactive plugin catalog") {
                st.cleanup_plugin_pipeline_locked();
            }
            st.plugin_runtime_snapshot = kernel_plugin_pipeline_inactive_snapshot(&catalog, &states);
            return clone_plugin_runtime_snapshot(&st.plugin_runtime_snapshot);
        }
        let Some(coll) = st.coll.clone() else {
            st.cleanup_plugin_pipeline_locked();
            st.plugin_runtime_snapshot = kernel_plugin_pipeline_unavailable_snapshot(&catalog, "no active tc kernel pipeline is loaded");
            return clone_plugin_runtime_snapshot(&st.plugin_runtime_snapshot);
        };
        let pieces = match lookup_kernel_collection_pieces(Some(&coll)) {
            Ok(pieces) => pieces,
            Err(err) => {
                if let Err(clear_err) = st.clear_plugin_pipeline_programs_from_collection_locked() {
                    log::printf!("kernel plugin pipeline cleanup: clear unavailable tc chain failed: {clear_err:#}");
                }
                if !st.cleanup_idle_plugin_pipeline_runtime_locked("unavailable plugin pipeline") {
                    st.cleanup_plugin_pipeline_locked();
                }
                st.plugin_runtime_snapshot = kernel_plugin_pipeline_unavailable_snapshot(&catalog, &format!("{err:#}"));
                return clone_plugin_runtime_snapshot(&st.plugin_runtime_snapshot);
            }
        };
        let core = KernelPluginPipelineCoreConfig { forward: !no_prepared_rules, reply: !no_prepared_rules };
        st.reconcile_plugin_pipeline_locked(&catalog, &coll, &pieces, &desired, &states, core)
    }
}

/// Go `populateKernelPluginMetrics`: the per-CPU counters of every TC
/// attachment, summed.
pub fn populate_kernel_plugin_metrics(snapshot: &mut PluginRuntimeSnapshot, metrics_map: Option<&Map>) {
    let Some(metrics_map) = metrics_map else { return };
    let Some(plugins) = snapshot.plugins.as_mut().filter(|plugins| !plugins.is_empty()) else { return };
    if kernel_possible_cpu_count().is_err() {
        return;
    }
    let mut cache: BTreeMap<u32, KernelTCPluginMetricValue> = BTreeMap::new();
    for state in plugins.values_mut() {
        for attachment in state.attachments.iter_mut() {
            let Some(key) = kernel_plugin_metric_key(attachment) else { continue };
            let value = match cache.get(&key) {
                Some(value) => *value,
                None => {
                    let Ok(per_cpu) = metrics_map.lookup_per_cpu::<u32, KernelTCPluginMetricValue>(&key) else { continue };
                    let value = aggregate_kernel_plugin_metric_values(&per_cpu);
                    cache.insert(key, value);
                    value
                }
            };
            attachment.metrics = Some(Box::new(plugin_attachment_metrics_from_kernel(&value, &attachment.mode)));
        }
    }
}

/// Go `kernelPluginMetricKey`: the tc_plugin_metrics key of an attachment.
pub fn kernel_plugin_metric_key(attachment: &PluginAttachmentState) -> Option<u32> {
    let (metric_base, chain_base) = match attachment.stage.as_str() {
        KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD => (TC_PLUGIN_METRIC_PRE_FORWARD_BASE, TC_PLUGIN_HOOK_SLOT_PRE_FORWARD),
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP => (TC_PLUGIN_METRIC_POST_LOOKUP_BASE, TC_PLUGIN_HOOK_SLOT_POST_LOOKUP),
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY => (TC_PLUGIN_METRIC_POST_APPLY_BASE, TC_PLUGIN_HOOK_SLOT_POST_APPLY),
        KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY => (TC_PLUGIN_METRIC_PRE_REPLY_BASE, TC_PLUGIN_HOOK_SLOT_PRE_REPLY),
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY => (TC_PLUGIN_METRIC_POST_REPLY_BASE, TC_PLUGIN_HOOK_SLOT_POST_REPLY),
        KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY => (TC_PLUGIN_METRIC_REPLY_APPLY_BASE, TC_PLUGIN_HOOK_SLOT_REPLY_APPLY),
        _ => return None,
    };
    let index = attachment.chain_slot - chain_base as i64;
    if index < 0 || index >= TC_PLUGIN_METRIC_STAGE_WIDTH as i64 {
        return None;
    }
    Some(metric_base + index as u32)
}

/// Go `aggregateKernelPluginMetricValues`.
pub fn aggregate_kernel_plugin_metric_values(values: &[KernelTCPluginMetricValue]) -> KernelTCPluginMetricValue {
    let mut total = KernelTCPluginMetricValue::default();
    for value in values {
        total.packets_v4 = total.packets_v4.wrapping_add(value.packets_v4);
        total.bytes_v4 = total.bytes_v4.wrapping_add(value.bytes_v4);
        total.continued_v4 = total.continued_v4.wrapping_add(value.continued_v4);
        total.tail_call_misses_v4 = total.tail_call_misses_v4.wrapping_add(value.tail_call_misses_v4);
        total.packets_v6 = total.packets_v6.wrapping_add(value.packets_v6);
        total.bytes_v6 = total.bytes_v6.wrapping_add(value.bytes_v6);
        total.continued_v6 = total.continued_v6.wrapping_add(value.continued_v6);
        total.tail_call_misses_v6 = total.tail_call_misses_v6.wrapping_add(value.tail_call_misses_v6);
    }
    total
}

/// Go `pluginAttachmentMetricsFromKernel`.
pub fn plugin_attachment_metrics_from_kernel(value: &KernelTCPluginMetricValue, mode: &str) -> PluginAttachmentMetrics {
    let drop_mode = go_trim_space(mode).eq_ignore_ascii_case("drop");
    PluginAttachmentMetrics {
        total: plugin_packet_metrics(
            value.packets_v4.wrapping_add(value.packets_v6),
            value.bytes_v4.wrapping_add(value.bytes_v6),
            value.continued_v4.wrapping_add(value.continued_v6),
            value.tail_call_misses_v4.wrapping_add(value.tail_call_misses_v6),
            drop_mode,
        ),
        i_pv4: plugin_packet_metrics(value.packets_v4, value.bytes_v4, value.continued_v4, value.tail_call_misses_v4, drop_mode),
        i_pv6: plugin_packet_metrics(value.packets_v6, value.bytes_v6, value.continued_v6, value.tail_call_misses_v6, drop_mode),
    }
}

/// Go `pluginPacketMetrics`: the packets that ended in the hook are those
/// neither continued nor lost to a tail-call miss.
pub fn plugin_packet_metrics(packets: u64, bytes: u64, continued: u64, misses: u64, drop_mode: bool) -> PluginPacketMetrics {
    let terminal = packets.saturating_sub(continued).saturating_sub(misses);
    PluginPacketMetrics {
        packets,
        bytes,
        continued_packets: continued,
        tail_call_misses: misses,
        terminal_packets: terminal,
        dropped_packets: if drop_mode { terminal } else { 0 },
    }
}

/// The kernel ID of a map (Go compared the `*ebpf.Map` pointers of the
/// chain); 0 for none.
fn kernel_map_identity(m: Option<&Map>) -> u32 {
    m.and_then(|m| m.id().ok()).unwrap_or(0)
}

// ---- the reconcile ----

impl TcRuntimeState {
    /// clear_kernel_plugin_pipeline_programs, skipped when this hook map
    /// was cleared already and nothing was installed since: a dataplane
    /// reconcile without plugin hooks (every rule change) otherwise wrote
    /// the config and deleted all 384 hook slots each time (Go did).
    fn clear_kernel_plugin_pipeline_once_locked(&mut self, pieces: &KernelCollectionPieces<'_>) -> Result<()> {
        let hooks = kernel_map_identity(pieces.plugin_hooks_v4);
        if hooks != 0 && hooks == self.plugin_pipeline_cleared_on {
            return Ok(());
        }
        clear_kernel_plugin_pipeline_programs(pieces)?;
        self.plugin_pipeline_cleared_on = hooks;
        Ok(())
    }

    /// Go `reconcilePluginPipelineLocked`: loads the desired hooks, fills
    /// the inactive bank and switches to it; keeps the previous chain when
    /// an update fails and the previous chain is still compatible.
    pub fn reconcile_plugin_pipeline_locked(
        &mut self,
        catalog: &PluginCatalog,
        coll: &Collection,
        pieces: &KernelCollectionPieces<'_>,
        desired: &[KernelPluginPipelineDesiredPlugin],
        states: &BTreeMap<String, PluginRuntimeState>,
        core: KernelPluginPipelineCoreConfig,
    ) -> PluginRuntimeSnapshot {
        if let Some(snapshot) = self.preserve_plugin_pipeline_catalog_failure_locked(catalog, pieces, desired) {
            return snapshot;
        }
        let mut states = states.clone();
        self.plugin_pipeline_active = self.conf.plugin_pipeline_enabled && kernel_plugin_pipeline_desired_has_hooks(desired);
        if !self.plugin_pipeline_active {
            if let Err(err) = self.clear_kernel_plugin_pipeline_once_locked(pieces) {
                log::printf!("kernel plugin pipeline cleanup: clear inactive tc chain failed: {err:#}");
            }
            if !self.cleanup_idle_plugin_pipeline_runtime_locked("inactive plugin pipeline") {
                self.cleanup_plugin_pipeline_locked();
            }
            self.plugin_runtime_snapshot = kernel_plugin_pipeline_inactive_snapshot(catalog, &states);
            return clone_plugin_runtime_snapshot(&self.plugin_runtime_snapshot);
        }
        if !kernel_collection_pieces_support_plugin_pipeline_v4(pieces) {
            self.cleanup_plugin_pipeline_locked();
            self.plugin_runtime_snapshot = kernel_plugin_pipeline_unavailable_snapshot(catalog, "tc object does not expose the plugin pipeline");
            return clone_plugin_runtime_snapshot(&self.plugin_runtime_snapshot);
        }
        if let Err(err) = configure_tc_kernel_program_chain(coll, pieces, true) {
            self.cleanup_plugin_pipeline_locked();
            self.plugin_runtime_snapshot = kernel_plugin_pipeline_unavailable_snapshot(catalog, &format!("{err:#}"));
            return clone_plugin_runtime_snapshot(&self.plugin_runtime_snapshot);
        }

        let chain = kernel_map_identity(pieces.prog_chain_v4);
        let fingerprint = kernel_plugin_pipeline_fingerprint(desired, &states, core);
        if fingerprint == self.plugin_pipeline_fingerprint && self.plugin_pipeline_prog_chain == chain && !self.plugin_pipeline_loaded.is_empty() {
            refresh_plugin_object_versions(&mut self.plugin_pipeline_loaded, &plugin_versions(desired.iter().map(|item| &item.plugin)));
            // The same hooks, but maybe another set of missing interfaces.
            self.plugin_pipeline_desired = desired.to_vec();
            self.plugin_runtime_snapshot = clone_plugin_runtime_snapshot(&self.plugin_pipeline_applied);
            return clone_plugin_runtime_snapshot(&self.plugin_runtime_snapshot);
        }

        let (loaded, programs, load_states, load_err) = self.load_kernel_plugin_pipeline_programs(desired, pieces);
        states.extend(load_states);
        if let Some(load_err) = load_err {
            drop(programs);
            drop(loaded);
            return self.preserve_plugin_pipeline_update_failure_locked(catalog, pieces, desired, states, format!("load plugin pipeline: {load_err}"));
        }
        if programs.is_empty() {
            drop(loaded);
            if let Err(err) = self.clear_kernel_plugin_pipeline_once_locked(pieces) {
                log::printf!("kernel plugin pipeline cleanup: clear empty tc chain failed: {err:#}");
            }
            let old_loaded = std::mem::take(&mut self.plugin_pipeline_loaded);
            self.plugin_pipeline_desired = Vec::new();
            self.plugin_pipeline_fingerprint = String::new();
            self.plugin_pipeline_prog_chain = chain;
            self.plugin_pipeline_bank_switched_at = GoTime::default();
            self.plugin_pipeline_active = false;
            drop(old_loaded);
            let _ = self.cleanup_idle_plugin_pipeline_runtime_locked("empty plugin pipeline");
            self.plugin_runtime_snapshot = kernel_plugin_pipeline_inactive_snapshot(catalog, &states);
            return clone_plugin_runtime_snapshot(&self.plugin_runtime_snapshot);
        }
        if self.plugin_pipeline_prog_chain == chain && !self.plugin_pipeline_bank_switched_at.is_zero() {
            let elapsed = GoTime::since(&self.plugin_pipeline_bank_switched_at).to_std();
            if let Some(remaining) = KERNEL_PLUGIN_PIPELINE_UPDATE_GRACE.checked_sub(elapsed).filter(|d| !d.is_zero()) {
                std::thread::sleep(remaining);
            }
        }
        self.plugin_pipeline_cleared_on = 0;
        let active_bank = match install_kernel_plugin_pipeline_programs(pieces, &programs, core) {
            Ok(bank) => bank,
            Err(err) => {
                drop(programs);
                drop(loaded);
                return self.preserve_plugin_pipeline_update_failure_locked(catalog, pieces, desired, states, format!("install plugin pipeline: {err:#}"));
            }
        };
        drop(programs);

        let old_loaded = std::mem::replace(&mut self.plugin_pipeline_loaded, loaded);
        if !old_loaded.is_empty() {
            std::thread::sleep(KERNEL_PLUGIN_PIPELINE_UPDATE_GRACE);
            if let Err(err) = clear_kernel_plugin_pipeline_bank(pieces, active_bank ^ 1) {
                log::printf!("kernel plugin pipeline cleanup: clear inactive bank {} failed: {err:#}", active_bank ^ 1);
            }
        }
        self.plugin_pipeline_desired = desired.to_vec();
        self.plugin_pipeline_fingerprint = fingerprint;
        self.plugin_pipeline_prog_chain = chain;
        self.plugin_pipeline_bank_switched_at = GoTime::now();
        self.plugin_runtime_snapshot = PluginRuntimeSnapshot { plugins: Some(states), surfaces: None };
        self.plugin_pipeline_applied = clone_plugin_runtime_snapshot(&self.plugin_runtime_snapshot);
        drop(old_loaded);
        clone_plugin_runtime_snapshot(&self.plugin_runtime_snapshot)
    }

    /// Go `preservePluginPipelineCatalogFailureLocked`: a catalog reload
    /// that broke a running plugin keeps its chain, with the error.
    fn preserve_plugin_pipeline_catalog_failure_locked(
        &mut self,
        catalog: &PluginCatalog,
        pieces: &KernelCollectionPieces<'_>,
        desired: &[KernelPluginPipelineDesiredPlugin],
    ) -> Option<PluginRuntimeSnapshot> {
        if self.plugin_pipeline_prog_chain != kernel_map_identity(pieces.prog_chain_v4) || self.plugin_pipeline_loaded.is_empty() {
            return None;
        }
        let failures = loaded_plugin_catalog_failures(&self.plugin_pipeline_loaded, catalog, &desired_plugin_ids(desired), None)?;
        let mut snapshot = clone_plugin_runtime_snapshot(&self.plugin_pipeline_applied);
        let plugins = snapshot_plugins_mut(&mut snapshot);
        for (plugin_id, message) in failures {
            let state = plugins.entry(plugin_id).or_default();
            state.error = message;
            if !go_trim_space(&state.reason).is_empty() {
                state.reason.push_str("; ");
            }
            state.reason.push_str("plugin catalog update failed; previous chain preserved");
        }
        self.plugin_pipeline_active = true;
        self.plugin_runtime_snapshot = snapshot.clone();
        Some(clone_plugin_runtime_snapshot(&snapshot))
    }

    /// Go `preservePluginPipelineUpdateFailureLocked`.
    fn preserve_plugin_pipeline_update_failure_locked(
        &mut self,
        catalog: &PluginCatalog,
        pieces: &KernelCollectionPieces<'_>,
        desired: &[KernelPluginPipelineDesiredPlugin],
        mut states: BTreeMap<String, PluginRuntimeState>,
        mut message: String,
    ) -> PluginRuntimeSnapshot {
        if self.plugin_pipeline_prog_chain == kernel_map_identity(pieces.prog_chain_v4)
            && !self.plugin_pipeline_loaded.is_empty()
            && kernel_plugin_pipeline_can_preserve_loaded_plugins(&self.plugin_pipeline_loaded, desired)
        {
            let mut snapshot = clone_plugin_runtime_snapshot(&self.plugin_pipeline_applied);
            let plugins = snapshot_plugins_mut(&mut snapshot);
            for item in desired {
                let state = plugins.entry(item.plugin.id().to_string()).or_default();
                state.error = message.clone();
                if !go_trim_space(&state.reason).is_empty() {
                    state.reason.push_str("; ");
                }
                state.reason.push_str("plugin pipeline update failed; previous chain preserved");
            }
            self.plugin_pipeline_active = true;
            self.plugin_runtime_snapshot = snapshot.clone();
            return clone_plugin_runtime_snapshot(&snapshot);
        }

        if let Err(err) = clear_kernel_plugin_pipeline_programs(pieces) {
            message.push_str(&format!("; clear unusable plugin chain: {err:#}"));
        }
        self.plugin_pipeline_loaded = Vec::new();
        self.plugin_pipeline_desired = Vec::new();
        self.plugin_pipeline_fingerprint = String::new();
        self.plugin_pipeline_prog_chain = kernel_map_identity(pieces.prog_chain_v4);
        self.plugin_pipeline_bank_switched_at = GoTime::default();
        self.plugin_pipeline_active = false;
        for item in desired {
            let mut state = plugin_runtime_error_state(&message);
            state.reason = "plugin pipeline update failed; no previous compatible chain was retained".to_string();
            states.insert(item.plugin.id().to_string(), state);
        }
        let states = kernel_plugin_pipeline_error_all(catalog, &message, states);
        self.plugin_runtime_snapshot = PluginRuntimeSnapshot { plugins: Some(states), surfaces: None };
        clone_plugin_runtime_snapshot(&self.plugin_runtime_snapshot)
    }

    /// Go `pluginPipelineDesiredForCatalogFailure`: when a catalog reload
    /// broke a plugin whose chain runs, the previous desired plugins (to
    /// keep that chain), with the failures in the states.
    pub fn plugin_pipeline_desired_for_catalog_failure(
        &self,
        catalog: &PluginCatalog,
        current: &[KernelPluginPipelineDesiredPlugin],
        states: &BTreeMap<String, PluginRuntimeState>,
    ) -> Option<(Vec<KernelPluginPipelineDesiredPlugin>, BTreeMap<String, PluginRuntimeState>)> {
        if self.plugin_pipeline_loaded.is_empty() || self.plugin_pipeline_desired.is_empty() {
            return None;
        }
        let failures = loaded_plugin_catalog_failures(&self.plugin_pipeline_loaded, catalog, &desired_plugin_ids(current), Some(states))?;
        let mut states = states.clone();
        for (plugin_id, message) in failures {
            let state = states.entry(plugin_id).or_default();
            state.error = message;
            state.reason = "plugin catalog update failed; previous chain is being retained".to_string();
        }
        Some((self.plugin_pipeline_desired.clone(), states))
    }

    /// Go `loadKernelPluginPipelinePrograms`: the objects and programs of
    /// every desired hook, the states of the plugins that loaded or failed,
    /// and the failures ("plugin: error; ...") when any plugin failed.
    #[allow(clippy::type_complexity)]
    fn load_kernel_plugin_pipeline_programs(
        &self,
        desired: &[KernelPluginPipelineDesiredPlugin],
        pieces: &KernelCollectionPieces<'_>,
    ) -> (Vec<LoadedPluginObjectRef>, Vec<LoadedKernelPluginPipelineProgram>, BTreeMap<String, PluginRuntimeState>, Option<String>) {
        let mut states = BTreeMap::new();
        if desired.is_empty() {
            return (Vec::new(), Vec::new(), states, None);
        }
        let _ = ensure_memlock();

        let mut object_cache: BTreeMap<String, LoadedPluginObject> = BTreeMap::new();
        let object_needs_context = kernel_plugin_pipeline_object_context_needs(desired);
        let object_needs_policy = kernel_plugin_pipeline_object_policy_needs(desired);
        let object_metadata = kernel_plugin_object_metadata_bindings(desired);
        let mut failed_plugins: BTreeMap<String, String> = BTreeMap::new();
        let mut programs: Vec<LoadedKernelPluginPipelineProgram> = Vec::new();
        for item in desired {
            for plan in &item.hooks {
                let candidate = plan.object_candidate(&item.plugin.plugin_manifest__version);
                let needs_plugin_ctx = object_needs_context.get(&plan.object_path).copied().unwrap_or(false);
                let needs_policy = object_needs_policy.get(&plan.object_path).copied().unwrap_or(false);
                let metadata_bindings =
                    object_metadata.get(&kernel_plugin_object_metadata_key(&plan.plugin_id, &plan.object_id, &plan.object_path)).cloned().unwrap_or_default();
                let (previous, unchanged) = previous_kernel_plugin_pipeline_object(&self.plugin_pipeline_loaded, plan);
                let object = load_plugin_object_with_handoff(&candidate, previous, unchanged, &mut |previous, unchanged| {
                    load_plugin_object_for_pipeline(
                        &mut object_cache,
                        &plan.plugin_id,
                        &plan.object_id,
                        &plan.object_path,
                        &plan.object_sha256,
                        pieces,
                        needs_plugin_ctx,
                        needs_policy,
                        &metadata_bindings,
                        &plan.object_state_maps,
                        &plan.idle_maps,
                        previous,
                        unchanged,
                    )
                });
                let object = match object {
                    Ok(object) => object,
                    Err(err) => {
                        failed_plugins.insert(plan.plugin_id.clone(), format!("{err:#}"));
                        break;
                    }
                };
                match plugin_program_for_attach(&object, &plan.program_section, &plan.program_ref) {
                    Ok(prog) => programs.push(LoadedKernelPluginPipelineProgram { plan: plan.clone(), prog }),
                    Err(err) => {
                        failed_plugins.insert(plan.plugin_id.clone(), format!("{err:#}"));
                        break;
                    }
                }
            }
        }
        programs.sort_by(|a, b| kernel_plugin_pipeline_cmp(&a.plan, &b.plan));
        if !failed_plugins.is_empty() {
            programs.retain(|item| !failed_plugins.contains_key(&item.plan.plugin_id));
            for (plugin_id, message) in &failed_plugins {
                states.insert(plugin_id.clone(), plugin_runtime_error_state(message));
            }
        }

        let mut count_by_plugin: BTreeMap<String, i64> = BTreeMap::new();
        let mut attachments_by_plugin: BTreeMap<String, Vec<PluginAttachmentState>> = BTreeMap::new();
        let mut stage_index: BTreeMap<&str, u32> = BTreeMap::new();
        for item in &programs {
            let base = kernel_plugin_pipeline_stage_slot_base(&item.plan.stage).unwrap_or(0);
            let index = stage_index.entry(item.plan.stage.as_str()).or_insert(0);
            let slot = base + *index;
            *index += 1;
            *count_by_plugin.entry(item.plan.plugin_id.clone()).or_default() += 1;
            attachments_by_plugin.entry(item.plan.plugin_id.clone()).or_default().push(PluginAttachmentState {
                hook_id: item.plan.hook_id.clone(),
                engine: KERNEL_ENGINE_TC.to_string(),
                attach: item.plan.attach.clone(),
                stage: item.plan.stage.clone(),
                interface: KERNEL_PLUGIN_PIPELINE_INTERFACE.to_string(),
                program: format!("{}:{}", item.plan.object_id, item.plan.program_ref),
                mode: item.plan.mode.clone(),
                context: go_slice(&item.plan.context),
                priority: item.plan.priority,
                before: go_slice(&item.plan.before),
                after: go_slice(&item.plan.after),
                order: item.plan.order,
                packet_metadata: plugin_packet_metadata_bindings_for_state(&item.plan.packet_metadata),
                policy: go_slice(&item.plan.policy),
                flow_cache: item.plan.flow_cache.clone(),
                chain_slot: slot as i64,
                status: "chained".to_string(),
                ..Default::default()
            });
        }
        for item in desired {
            if failed_plugins.contains_key(item.plugin.id()) {
                continue;
            }
            let count = count_by_plugin.get(item.plugin.id()).copied().unwrap_or(0);
            if count == 0 {
                continue;
            }
            states.insert(
                item.plugin.id().to_string(),
                PluginRuntimeState {
                    mode: PLUGIN_RUNTIME_MODE_DATAPLANE.to_string(),
                    attachable: true,
                    attached: true,
                    attachment_count: count,
                    attachments: sorted_plugin_attachment_states(attachments_by_plugin.get(item.plugin.id()).map(Vec::as_slice).unwrap_or(&[])),
                    reason: item.warnings.join("; "),
                    ..Default::default()
                },
            );
        }

        let versions = plugin_versions(desired.iter().map(|item| &item.plugin));
        let mut refs = Vec::with_capacity(object_cache.len());
        for item in &programs {
            let metadata_bindings =
                object_metadata.get(&kernel_plugin_object_metadata_key(&item.plan.plugin_id, &item.plan.object_id, &item.plan.object_path)).cloned().unwrap_or_default();
            let cache_key = kernel_plugin_pipeline_object_load_key(
                &item.plan.plugin_id,
                &item.plan.object_id,
                &item.plan.object_path,
                object_needs_context.get(&item.plan.object_path).copied().unwrap_or(false),
                object_needs_policy.get(&item.plan.object_path).copied().unwrap_or(false),
                &metadata_bindings,
            );
            let Some(object) = object_cache.get(&cache_key) else { continue };
            let Some(coll) = object.coll.clone() else { continue };
            let version = versions.get(item.plan.plugin_id.as_str()).map(|version| version.to_string()).unwrap_or_default();
            let previous = previous_kernel_plugin_pipeline_object(&self.plugin_pipeline_loaded, &item.plan).0;
            refs.push(LoadedPluginObjectRef {
                plugin_id: item.plan.plugin_id.clone(),
                stepped_back_from: plugin_object_stepped_back_from(&version, previous),
                plugin_version: version,
                object_id: item.plan.object_id.clone(),
                object_path: item.plan.object_path.clone(),
                object_sha256: item.plan.object_sha256.clone(),
                state_maps: item.plan.object_state_maps.clone(),
                idle_maps: item.plan.idle_maps.clone(),
                migrations: object.migrations.clone(),
                spec: Some(object.spec.clone()),
                coll: Some(coll),
            });
        }
        let refs = unique_loaded_plugin_object_refs(refs);
        // Go cleanupUnusedPluginObjectCollections: the cache's collections
        // that no ref uses close with the cache.
        drop(object_cache);
        if !failed_plugins.is_empty() {
            let failures: Vec<String> = failed_plugins.iter().map(|(id, message)| format!("{id}: {message}")).collect();
            return (refs, programs, states, Some(failures.join("; ")));
        }
        (refs, programs, states, None)
    }

    /// Go `clearPluginPipelineProgramsFromCollectionLocked`.
    pub fn clear_plugin_pipeline_programs_from_collection_locked(&self) -> Result<()> {
        let Some(coll) = self.coll.as_ref() else { return Ok(()) };
        let pieces = lookup_kernel_collection_pieces(Some(coll))?;
        clear_kernel_plugin_pipeline_programs(&pieces)
    }

    /// Go `cleanupIdlePluginPipelineRuntimeLocked`: detaches the whole TC
    /// runtime when it serves no rule and holds no flow or NAT entry.
    pub fn cleanup_idle_plugin_pipeline_runtime_locked(&mut self, reason: &str) -> bool {
        let Some(coll) = self.coll.clone() else { return false };
        if !self.prepared_rules.is_empty() {
            return false;
        }
        let refs = kernel_runtime_map_refs_from_collection(Some(&coll));
        let flows = match count_kernel_runtime_flow_entries_exact(&refs) {
            Ok(flows) => flows,
            Err(err) => {
                log::printf!("kernel plugin pipeline cleanup: preserve tc runtime after {reason} because flow count failed: {err:#}");
                return false;
            }
        };
        let nat = match count_kernel_runtime_nat_entries_exact(&refs) {
            Ok(nat) => nat,
            Err(err) => {
                log::printf!("kernel plugin pipeline cleanup: preserve tc runtime after {reason} because nat count failed: {err:#}");
                return false;
            }
        };
        if flows > 0 || nat > 0 {
            log::printf!("kernel plugin pipeline cleanup: preserve tc runtime after {reason} with active flow/nat entries={flows}/{nat}");
            return false;
        }
        drop(coll);
        self.cleanup_locked();
        self.state_log.log(format!("kernel plugin pipeline cleanup: detached idle tc runtime after {reason}"));
        true
    }

    /// Go `cleanupPluginPipelineLocked`.
    pub fn cleanup_plugin_pipeline_locked(&mut self) {
        self.plugin_pipeline_loaded = Vec::new();
        self.plugin_pipeline_desired = Vec::new();
        self.plugin_pipeline_fingerprint = String::new();
        self.plugin_pipeline_prog_chain = 0;
        self.plugin_pipeline_bank_switched_at = GoTime::default();
        self.plugin_pipeline_active = false;
        self.plugin_runtime_snapshot = PluginRuntimeSnapshot::default();
        self.plugin_pipeline_applied = PluginRuntimeSnapshot::default();
    }

    /// Go `preservePluginPipelineForRebuildLocked`: independent handles of
    /// the plugin collections (every map and program cloned), kept until
    /// the replacement core attached. The reconcile closes the previous
    /// plugin collections, so keeping only the current references could not
    /// restore map access after a failed core rebuild.
    pub fn preserve_plugin_pipeline_for_rebuild_locked(&mut self) -> Result<KernelPluginPipelineRebuildRestore> {
        let Some(previous_core) = self.coll.as_ref() else { return Ok(KernelPluginPipelineRebuildRestore::default()) };
        if self.plugin_pipeline_loaded.is_empty() {
            return Ok(KernelPluginPipelineRebuildRestore::default());
        }
        let mut collections: Vec<(*const Collection, Arc<Collection>)> = Vec::new();
        let mut loaded = Vec::with_capacity(self.plugin_pipeline_loaded.len());
        for item in &self.plugin_pipeline_loaded {
            let mut copy = item.clone();
            if let Some(coll) = item.coll.as_ref() {
                let ptr = Arc::as_ptr(coll);
                if let Some((_, cloned)) = collections.iter().find(|(known, _)| *known == ptr) {
                    copy.coll = Some(cloned.clone());
                } else {
                    let mut cloned = Collection::default();
                    for (name, m) in &coll.maps {
                        let m = m.try_clone().map_err(|err| anyhow!("retain plugin map {name} for core rebuild: {err}"))?;
                        cloned.maps.insert(name.clone(), m);
                    }
                    for (name, prog) in &coll.programs {
                        let prog = prog.try_clone().map_err(|err| anyhow!("retain plugin program {name} for core rebuild: {err}"))?;
                        cloned.programs.insert(name.clone(), prog);
                    }
                    let cloned = Arc::new(cloned);
                    collections.push((ptr, cloned.clone()));
                    copy.coll = Some(cloned);
                }
            }
            loaded.push(copy);
        }
        Ok(KernelPluginPipelineRebuildRestore {
            previous: Some(KernelPluginPipelineSaved {
                core: Arc::downgrade(previous_core),
                loaded,
                active: self.plugin_pipeline_active,
                desired: self.plugin_pipeline_desired.clone(),
                fingerprint: self.plugin_pipeline_fingerprint.clone(),
                prog_chain: self.plugin_pipeline_prog_chain,
                bank_switched_at: self.plugin_pipeline_bank_switched_at.clone(),
                snapshot: self.plugin_runtime_snapshot.clone(),
                applied: self.plugin_pipeline_applied.clone(),
            }),
        })
    }
}

/// What `preservePluginPipelineForRebuildLocked` keeps.
#[derive(Debug)]
struct KernelPluginPipelineSaved {
    core: Weak<Collection>,
    loaded: Vec<LoadedPluginObjectRef>,
    active: bool,
    desired: Vec<KernelPluginPipelineDesiredPlugin>,
    fingerprint: String,
    prog_chain: u32,
    bank_switched_at: GoTime,
    snapshot: PluginRuntimeSnapshot,
    applied: PluginRuntimeSnapshot,
}

/// Go's returned `func(committed bool)` of
/// `preservePluginPipelineForRebuildLocked` (empty when there was nothing
/// to keep).
#[derive(Debug, Default)]
pub struct KernelPluginPipelineRebuildRestore {
    previous: Option<KernelPluginPipelineSaved>,
}

impl KernelPluginPipelineRebuildRestore {
    /// `committed` is whether the rebuild installed its collection. A
    /// committed rebuild, or one that changed the core collection anyway
    /// (a full cleanup must not resurrect a disabled or empty runtime),
    /// drops the kept handles; otherwise they come back.
    pub fn finish(self, state: &mut TcRuntimeState, committed: bool) {
        let Some(previous) = self.previous else { return };
        let same_core = state.coll.as_ref().is_some_and(|current| Weak::ptr_eq(&previous.core, &Arc::downgrade(current)));
        if committed || !same_core {
            return;
        }
        state.cleanup_plugin_pipeline_locked();
        state.plugin_pipeline_loaded = previous.loaded;
        state.plugin_pipeline_active = previous.active;
        state.plugin_pipeline_desired = previous.desired;
        state.plugin_pipeline_fingerprint = previous.fingerprint;
        state.plugin_pipeline_prog_chain = previous.prog_chain;
        state.plugin_pipeline_bank_switched_at = previous.bank_switched_at;
        state.plugin_runtime_snapshot = previous.snapshot;
        state.plugin_pipeline_applied = previous.applied;
    }

    /// Whether anything was kept (tests).
    pub fn holds_previous(&self) -> bool {
        self.previous.is_some()
    }
}

fn desired_plugin_ids(desired: &[KernelPluginPipelineDesiredPlugin]) -> BTreeSet<String> {
    desired.iter().map(|item| item.plugin.id().to_string()).collect()
}

/// The shared check of Go's `preservePluginPipelineCatalogFailureLocked`
/// and `pluginPipelineDesiredForCatalogFailure`: the loaded plugins the
/// catalog broke (by ID, with the message), or `None` when the previous
/// chain should not be kept (a loaded plugin is gone, disabled, or just no
/// longer desired, or nothing failed). With `states`, a plugin no longer
/// desired because of a state error counts as failed with that error.
fn loaded_plugin_catalog_failures(
    loaded: &[LoadedPluginObjectRef],
    catalog: &PluginCatalog,
    desired_ids: &BTreeSet<String>,
    states: Option<&BTreeMap<String, PluginRuntimeState>>,
) -> Option<BTreeMap<String, String>> {
    let catalog_by_id: BTreeMap<&str, &LoadedPlugin> = catalog.plugins.iter().map(|plugin| (plugin.id(), plugin)).collect();
    let loaded_ids: BTreeSet<&str> = loaded.iter().map(|item| item.plugin_id.as_str()).collect();
    let mut failures = BTreeMap::new();
    for plugin_id in loaded_ids {
        let plugin = catalog_by_id.get(plugin_id)?;
        if !plugin.enabled || plugin.status == PLUGIN_STATUS_DISABLED {
            return None;
        }
        if plugin.status == PLUGIN_STATUS_ERROR {
            let mut message = go_trim_space(&plugin.error).to_string();
            if message.is_empty() {
                message = "plugin catalog reload failed".to_string();
            }
            failures.insert(plugin_id.to_string(), message);
            continue;
        }
        if !desired_ids.contains(plugin_id) {
            match states.and_then(|states| states.get(plugin_id)).filter(|state| !state.error.is_empty()) {
                Some(state) => {
                    failures.insert(plugin_id.to_string(), state.error.clone());
                    continue;
                }
                None => return None,
            }
        }
    }
    if failures.is_empty() {
        return None;
    }
    Some(failures)
}

/// Go `kernelPluginPipelineCanPreserveLoadedPlugins`: every loaded plugin is
/// still desired.
pub fn kernel_plugin_pipeline_can_preserve_loaded_plugins(loaded: &[LoadedPluginObjectRef], desired: &[KernelPluginPipelineDesiredPlugin]) -> bool {
    let desired_ids = desired_plugin_ids(desired);
    !loaded.is_empty() && loaded.iter().all(|item| desired_ids.contains(&item.plugin_id))
}

/// Go `kernelPluginPipelineDesiredHasHooks`.
pub fn kernel_plugin_pipeline_desired_has_hooks(desired: &[KernelPluginPipelineDesiredPlugin]) -> bool {
    desired.iter().any(|item| !item.hooks.is_empty())
}

/// Go `kernelPluginPipelineHookHasExplicitInterfaces`.
pub fn kernel_plugin_pipeline_hook_has_explicit_interfaces(plan: &KernelPluginPipelineHookPlan) -> bool {
    !plan.interfaces.is_empty()
}

/// Go `kernelPluginPipelineHasAttachmentTargets`.
pub fn kernel_plugin_pipeline_has_attachment_targets(forward_if_rules: &BTreeMap<i64, Vec<i64>>, reply_if_rules: &BTreeMap<i64, Vec<i64>>) -> bool {
    !forward_if_rules.is_empty() || !reply_if_rules.is_empty()
}

/// Go `kernelPluginPipelineFilterNoRulePlugins`: without rules only hooks
/// on explicit interfaces can run.
pub fn kernel_plugin_pipeline_filter_no_rule_plugins(desired: Vec<KernelPluginPipelineDesiredPlugin>) -> Vec<KernelPluginPipelineDesiredPlugin> {
    desired
        .into_iter()
        .filter_map(|mut item| {
            item.hooks.retain(kernel_plugin_pipeline_hook_runnable_without_rules);
            (!item.hooks.is_empty()).then_some(item)
        })
        .collect()
}

/// Go `kernelPluginPipelineHookRunnableWithoutRules`.
pub fn kernel_plugin_pipeline_hook_runnable_without_rules(plan: &KernelPluginPipelineHookPlan) -> bool {
    kernel_plugin_pipeline_hook_has_explicit_interfaces(plan) && kernel_plugin_pipeline_stage_rank(&plan.stage) <= 5
}

/// Go `net.InterfaceByName(name).Index` with Go's error texts.
fn go_net_interface_index_by_name(name: &str) -> Result<i64> {
    if name.is_empty() {
        return Err(anyhow!("route ip+net: invalid network interface name"));
    }
    match veer_sys::netlink::link_by_name(name) {
        Ok(link) => Ok(link.attrs().index as i64),
        Err(err) if veer_sys::netlink::is_link_not_found(&err) => Err(anyhow!("route ip+net: no such network interface")),
        Err(err) => Err(anyhow!("route ip+net: {err:#}")),
    }
}

/// Go `kernelPluginPipelineResolveExplicitAttachTargets`: resolves the
/// hooks' interfaces to ifindexes and the core attachment targets they
/// need. One missing interface does not disable the hook on the others;
/// a hook with none left is dropped, never widened to every interface; a
/// plugin with no hook left fails with the resolution errors.
pub fn kernel_plugin_pipeline_resolve_explicit_attach_targets(
    desired: Vec<KernelPluginPipelineDesiredPlugin>,
    mut states: BTreeMap<String, PluginRuntimeState>,
) -> (Vec<KernelPluginPipelineDesiredPlugin>, BTreeMap<String, PluginRuntimeState>, KernelAttachmentRuleSets) {
    let (desired, targets) = kernel_plugin_pipeline_resolve_explicit_attach_targets_with(desired, &mut states, &go_net_interface_index_by_name);
    (desired, states, targets)
}

/// [`kernel_plugin_pipeline_resolve_explicit_attach_targets`] with the
/// interface lookup given (tests resolve names without the kernel).
pub fn kernel_plugin_pipeline_resolve_explicit_attach_targets_with(
    desired: Vec<KernelPluginPipelineDesiredPlugin>,
    states: &mut BTreeMap<String, PluginRuntimeState>,
    resolve: &dyn Fn(&str) -> Result<i64>,
) -> (Vec<KernelPluginPipelineDesiredPlugin>, KernelAttachmentRuleSets) {
    let mut targets = KernelAttachmentRuleSets::default();
    let mut filtered = Vec::with_capacity(desired.len());
    for original in desired {
        let mut item =
            KernelPluginPipelineDesiredPlugin { plugin: original.plugin, hooks: Vec::new(), warnings: original.warnings, waiting: original.waiting };
        let mut item_targets = KernelAttachmentRuleSets::default();
        let mut resolution_errors: Vec<String> = Vec::new();
        for mut hook in original.hooks {
            hook.interface_indexes = Vec::new();
            if hook.interfaces.is_empty() {
                if kernel_plugin_pipeline_plan_attach_directions(&hook.attach).contains(&KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS) {
                    item_targets.plugin_ingress_hooked_all = true;
                }
                item.hooks.push(hook);
                continue;
            }
            let mut seen_indexes: BTreeSet<u32> = BTreeSet::new();
            for name in hook.interfaces.clone() {
                let index = match resolve(&name) {
                    Ok(index) => index,
                    Err(err) => {
                        resolution_errors.push(format!("hook {} interface {}: {err:#}", hook.hook_id, quote(&name)));
                        continue;
                    }
                };
                if seen_indexes.insert(index as u32) {
                    hook.interface_indexes.push(index as u32);
                }
                for attach in kernel_plugin_pipeline_plan_attach_directions(&hook.attach) {
                    if attach == KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS {
                        item_targets.plugin_ingress_hooked.insert(index);
                    }
                    let egress = attach == KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS;
                    match hook.stage.as_str() {
                        KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD | KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP | KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY => {
                            let set = if egress { &mut item_targets.forward_egress } else { &mut item_targets.forward_ingress };
                            set.insert(index, Vec::new());
                        }
                        KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY | KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY | KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY => {
                            let set = if egress { &mut item_targets.reply_egress } else { &mut item_targets.reply_ingress };
                            set.insert(index, Vec::new());
                        }
                        _ => {}
                    }
                }
            }
            if !hook.interface_indexes.is_empty() {
                item.hooks.push(hook);
            } else {
                item.waiting.extend(hook.interfaces);
            }
        }
        if item.hooks.is_empty() {
            states.insert(item.plugin.id().to_string(), plugin_runtime_error_state(&resolution_errors.join("; ")));
            continue;
        }
        item.warnings.extend(resolution_errors);
        merge_kernel_plugin_pipeline_attachment_rule_sets(&mut targets, &item_targets);
        filtered.push(item);
    }
    (filtered, targets)
}

/// The interfaces each hook names, with the ifindexes it runs on; none for
/// the hooks that wait for theirs (not in Go).
pub fn kernel_plugin_pipeline_named_interfaces(desired: &[KernelPluginPipelineDesiredPlugin]) -> Vec<(Vec<String>, Vec<u32>)> {
    let mut out = Vec::new();
    for item in desired {
        out.extend(item.hooks.iter().map(|hook| (hook.interfaces.clone(), hook.interface_indexes.clone())));
        out.push((item.waiting.clone(), Vec::new()));
    }
    out
}

/// The interfaces the hooks of each plugin name.
pub fn kernel_plugin_pipeline_explicit_interfaces(desired: &[KernelPluginPipelineDesiredPlugin]) -> BTreeMap<String, Vec<String>> {
    desired.iter().map(|item| (item.plugin.id().to_string(), item.hooks.iter().flat_map(|hook| hook.interfaces.clone()).collect())).collect()
}

/// Of the interfaces `wanted`, those of the plugins that are not in
/// `resolved` because none of theirs exists: a plugin that runs keeps its
/// own list ([`KernelPluginPipelineDesiredPlugin::waiting`]).
pub fn kernel_plugin_pipeline_left_out_interfaces(mut wanted: BTreeMap<String, Vec<String>>, resolved: &[KernelPluginPipelineDesiredPlugin]) -> Vec<String> {
    for item in resolved {
        wanted.remove(item.plugin.id());
    }
    wanted.into_values().flatten().collect()
}

/// The interfaces of the hooks that were resolved to an ifindex which is
/// `gone` by now, with those the other hooks of the same plugin wait for.
pub fn kernel_plugin_pipeline_vanished_interfaces(desired: &[KernelPluginPipelineDesiredPlugin], gone: &dyn Fn(i64) -> bool) -> Vec<String> {
    let mut out = Vec::new();
    for item in desired {
        let vanished = item.hooks.iter().filter(|hook| hook.interface_indexes.iter().any(|index| gone(i64::from(*index))));
        let names: Vec<String> = vanished.flat_map(|hook| hook.interfaces.clone()).collect();
        if !names.is_empty() {
            out.extend(names);
            out.extend(item.waiting.iter().cloned());
        }
    }
    out
}

/// Go `kernelPluginPipelineResolveExplicitAttachRuleSets`: the
/// ingress-only result shape of older callers.
#[allow(clippy::type_complexity)]
pub fn kernel_plugin_pipeline_resolve_explicit_attach_rule_sets(
    desired: Vec<KernelPluginPipelineDesiredPlugin>,
    states: BTreeMap<String, PluginRuntimeState>,
) -> (Vec<KernelPluginPipelineDesiredPlugin>, BTreeMap<String, PluginRuntimeState>, BTreeMap<i64, Vec<i64>>, BTreeMap<i64, Vec<i64>>) {
    let (desired, states, targets) = kernel_plugin_pipeline_resolve_explicit_attach_targets(desired, states);
    (desired, states, targets.forward_ingress, targets.reply_ingress)
}

// ---- stages, context and order ----

/// Go `kernelPluginPipelineNormalizeStage`: the physical stage of a hook
/// (`forward`/`reply` map around the core by priority), whether the stage
/// is one of the TC pipeline's, or the priority collision.
pub fn kernel_plugin_pipeline_normalize_stage(stage: &str, priority: i64) -> (String, bool, Option<anyhow::Error>) {
    match stage {
        KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD
        | KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP
        | KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY
        | KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY
        | KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY
        | KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY => (stage.to_string(), true, None),
        KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD => {
            if priority < PLUGIN_PIPELINE_CORE_PRIORITY {
                return (KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD.to_string(), true, None);
            }
            if priority > PLUGIN_PIPELINE_CORE_PRIORITY {
                return (KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP.to_string(), true, None);
            }
            (String::new(), true, Some(anyhow!("stage=forward priority={priority} collides with Veer Core priority {PLUGIN_PIPELINE_CORE_PRIORITY}; use a lower priority for pre-core hooks or a higher priority for next-core hooks")))
        }
        KERNEL_PLUGIN_PIPELINE_STAGE_REPLY => {
            if priority < PLUGIN_PIPELINE_CORE_PRIORITY {
                return (KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY.to_string(), true, None);
            }
            if priority > PLUGIN_PIPELINE_CORE_PRIORITY {
                return (KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY.to_string(), true, None);
            }
            (String::new(), true, Some(anyhow!("stage=reply priority={priority} collides with Veer Reply Core priority {PLUGIN_PIPELINE_CORE_PRIORITY}; use a lower priority for pre-core hooks or a higher priority for next-core hooks")))
        }
        _ => (String::new(), false, None),
    }
}

/// Go `kernelPluginPipelineStageRank` (99 for anything else).
pub fn kernel_plugin_pipeline_stage_rank(stage: &str) -> i64 {
    match stage {
        KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD => 0,
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP => 1,
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY => 2,
        KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY => 3,
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY => 4,
        KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY => 5,
        _ => 99,
    }
}

/// Go `effectiveKernelPluginPipelineHookContext`: the hook's contexts,
/// normalized and sorted; post-core stages always get both plugin contexts,
/// pre-core stages may not ask for them.
pub fn effective_kernel_plugin_pipeline_hook_context(values: &[String], stage: &str) -> Result<Vec<String>> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out: Vec<String> = Vec::with_capacity(values.len() + 1);
    let add = |value: &str, seen: &mut BTreeSet<String>, out: &mut Vec<String>| {
        let value = go_trim_space(value).to_lowercase();
        if value.is_empty() || !seen.insert(value.clone()) {
            return;
        }
        out.push(value);
    };
    for value in values {
        if !valid_plugin_hook_context(value) {
            return Err(anyhow!("unsupported context {}", quote(value)));
        }
        add(value, &mut seen, &mut out);
    }
    if stage == KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP
        || stage == KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY
        || stage == KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY
        || stage == KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY
    {
        add(PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4, &mut seen, &mut out);
        add(PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V6, &mut seen, &mut out);
    } else if seen.contains(PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4) {
        return Err(anyhow!("context {} is only available after Veer Core lookup", quote(PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4)));
    } else if seen.contains(PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V6) {
        return Err(anyhow!("context {} is only available after Veer Core lookup", quote(PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V6)));
    }
    out.sort();
    Ok(out)
}

/// Go `kernelPluginPipelineHookNeedsContext`.
pub fn kernel_plugin_pipeline_hook_needs_context(plan: &KernelPluginPipelineHookPlan, context_name: &str) -> bool {
    plan.context.iter().any(|item| item == context_name)
}

/// Go `kernelPluginPipelineObjectCacheKey`.
pub fn kernel_plugin_pipeline_object_cache_key(object_path: &str, needs_plugin_ctx: bool) -> String {
    if needs_plugin_ctx {
        return format!("{object_path}\x00{PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4}+{PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V6}");
    }
    format!("{object_path}\x00")
}

/// Go `kernelPluginPipelineObjectCacheKeyWithMetadata`: objects with
/// packet metadata bindings load once per plugin, object and bindings.
pub fn kernel_plugin_pipeline_object_cache_key_with_metadata(
    plugin_id: &str,
    object_id: &str,
    object_path: &str,
    needs_plugin_ctx: bool,
    bindings: &[KernelPluginPacketMetadataBinding],
) -> String {
    let key = kernel_plugin_pipeline_object_cache_key(object_path, needs_plugin_ctx);
    if bindings.is_empty() {
        return key;
    }
    let payload = veer_gocompat::json::marshal(&bindings.to_vec()).unwrap_or_default();
    format!("{key}\x00metadata:{plugin_id}/{object_id}:{}", hex_lower(&Sha256::digest(&payload)))
}

/// The key an object loads under: the metadata key, apart for an object
/// whose hooks write the policy record (it loads with the core's record
/// map). The loader and the list of loaded objects both use it.
pub fn kernel_plugin_pipeline_object_load_key(
    plugin_id: &str,
    object_id: &str,
    object_path: &str,
    needs_plugin_ctx: bool,
    needs_policy: bool,
    bindings: &[KernelPluginPacketMetadataBinding],
) -> String {
    let mut key = kernel_plugin_pipeline_object_cache_key_with_metadata(plugin_id, object_id, object_path, needs_plugin_ctx, bindings);
    if needs_policy {
        key.push_str("\x00policy");
    }
    key
}

fn hex_lower(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Go `kernelPluginPipelineLess` as an ordering: stage, order, priority,
/// plugin, hook.
pub fn kernel_plugin_pipeline_cmp(a: &KernelPluginPipelineHookPlan, b: &KernelPluginPipelineHookPlan) -> std::cmp::Ordering {
    (kernel_plugin_pipeline_stage_rank(&a.stage), a.order, a.priority, &a.plugin_id, &a.hook_id).cmp(&(
        kernel_plugin_pipeline_stage_rank(&b.stage),
        b.order,
        b.priority,
        &b.plugin_id,
        &b.hook_id,
    ))
}

/// Go `kernelPluginPipelineLess`.
pub fn kernel_plugin_pipeline_less(a: &KernelPluginPipelineHookPlan, b: &KernelPluginPipelineHookPlan) -> bool {
    kernel_plugin_pipeline_cmp(a, b) == std::cmp::Ordering::Less
}

/// Go `applyKernelPluginPipelineOrdering`: resolves before/after into
/// each hook's order and sorts the hooks; plugins with invalid ordering
/// fail and the rest are ordered again without them.
pub fn apply_kernel_plugin_pipeline_ordering(
    mut desired: Vec<KernelPluginPipelineDesiredPlugin>,
    mut states: BTreeMap<String, PluginRuntimeState>,
) -> (Vec<KernelPluginPipelineDesiredPlugin>, BTreeMap<String, PluginRuntimeState>) {
    while !desired.is_empty() {
        let nodes: Vec<PluginHookOrderNode> = desired
            .iter()
            .flat_map(|item| item.hooks.iter())
            .map(|hook| PluginHookOrderNode {
                plugin_id: hook.plugin_id.clone(),
                hook_id: hook.hook_id.clone(),
                stage: hook.stage.clone(),
                priority: hook.priority,
                before: hook.before.clone(),
                after: hook.after.clone(),
            })
            .collect();
        let (order, invalid) = resolve_plugin_hook_order(&nodes);
        let invalid = invalid.unwrap_or_default();
        if invalid.is_empty() {
            let order = order.unwrap_or_default();
            for item in desired.iter_mut() {
                for hook in item.hooks.iter_mut() {
                    hook.order = order.get(&plugin_hook_order_key(&hook.plugin_id, &hook.hook_id)).copied().unwrap_or(0);
                }
                item.hooks.sort_by(kernel_plugin_pipeline_cmp);
            }
            return (desired, states);
        }
        let before = desired.len();
        let mut filtered = Vec::with_capacity(desired.len());
        for item in desired {
            match invalid.get(item.plugin.id()) {
                Some(message) => {
                    states.insert(item.plugin.id().to_string(), plugin_runtime_error_state(message));
                }
                None => filtered.push(item),
            }
        }
        if filtered.len() == before {
            return (filtered, states);
        }
        desired = filtered;
    }
    (desired, states)
}

/// Go `buildKernelPluginPipelineDesired` (no stability gate).
pub fn build_kernel_plugin_pipeline_desired(catalog: &PluginCatalog) -> (Vec<KernelPluginPipelineDesiredPlugin>, BTreeMap<String, PluginRuntimeState>) {
    build_kernel_plugin_pipeline_desired_with_config(catalog, None, false)
}

/// Go `buildKernelPluginPipelineDesiredForRuntime`.
pub fn build_kernel_plugin_pipeline_desired_for_runtime(
    catalog: &PluginCatalog,
    cfg: Option<&Config>,
) -> (Vec<KernelPluginPipelineDesiredPlugin>, BTreeMap<String, PluginRuntimeState>) {
    build_kernel_plugin_pipeline_desired_with_config(catalog, cfg, true)
}

/// Go `buildKernelPluginPipelineDesiredWithConfig`: the TC hooks of the
/// active plugins, admitted by metadata, order and capacity, sorted by
/// their first hook.
pub fn build_kernel_plugin_pipeline_desired_with_config(
    catalog: &PluginCatalog,
    _cfg: Option<&Config>,
    enforce_stability: bool,
) -> (Vec<KernelPluginPipelineDesiredPlugin>, BTreeMap<String, PluginRuntimeState>) {
    let mut states = BTreeMap::new();
    let mut desired = Vec::with_capacity(catalog.plugins.len());
    for plugin in catalog.plugins.iter() {
        if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE || !plugin_has_hook_engine(plugin, KERNEL_ENGINE_TC) {
            continue;
        }
        if enforce_stability {
            let (ok, reason) = plugin_dataplane_stability_allowed(plugin);
            if !ok {
                let mut state = external_plugin_runtime_state();
                state.reason = reason;
                states.insert(plugin.id().to_string(), state);
                continue;
            }
        }
        let (item, state) = build_kernel_plugin_pipeline_desired_plugin(plugin);
        if item.hooks.is_empty() || !state.error.is_empty() {
            states.insert(plugin.id().to_string(), state);
            continue;
        }
        desired.push(item);
    }
    let (mut desired, states) = admit_kernel_plugin_pipeline_desired(desired, states);
    desired.sort_by(|a, b| kernel_plugin_pipeline_cmp(&a.hooks[0], &b.hooks[0]));
    (desired, states)
}

/// Go `admitKernelPluginPipelineDesired`: resolves metadata bindings and
/// hook order, then admits plugins against the hook capacity. A plugin
/// that does not fit is rejected on its own; the others are re-ordered
/// without it, since their before/after or metadata references may have
/// pointed at it.
pub fn admit_kernel_plugin_pipeline_desired(
    desired: Vec<KernelPluginPipelineDesiredPlugin>,
    states: BTreeMap<String, PluginRuntimeState>,
) -> (Vec<KernelPluginPipelineDesiredPlugin>, BTreeMap<String, PluginRuntimeState>) {
    let (mut desired, mut states) = (desired, states);
    loop {
        (desired, states) = apply_kernel_plugin_packet_metadata_bindings(desired, states);
        (desired, states) = apply_kernel_plugin_pipeline_ordering(desired, states);
        if desired.is_empty() {
            return (desired, states);
        }
        desired.sort_by(|a, b| kernel_plugin_pipeline_cmp(&a.hooks[0], &b.hooks[0]));
        let candidates: Vec<PluginHookCapacityPlugin> = desired.iter().map(kernel_plugin_pipeline_capacity_plugin).collect();
        let rejected = admit_plugin_hooks_by_capacity(
            &candidates,
            &PluginHookCapacityLimits {
                engine: KERNEL_ENGINE_TC.to_string(),
                stage_capacity: TC_PLUGIN_HOOK_STAGE_CAPACITY as i64,
                interface_stage: PLUGIN_TC_PIPELINE_STAGE_HOOK_LIMIT,
                interface_group: PLUGIN_TC_PIPELINE_DIRECTION_HOOK_LIMIT,
            },
        );
        if rejected.is_empty() {
            return (desired, states);
        }
        let mut kept = Vec::with_capacity(desired.len());
        for item in desired {
            match rejected.get(item.plugin.id()) {
                Some(message) => {
                    states.insert(item.plugin.id().to_string(), plugin_runtime_error_state(message));
                }
                None => kept.push(item),
            }
        }
        desired = kept;
    }
}

/// Go `kernelPluginPipelineCapacityPlugin`.
pub fn kernel_plugin_pipeline_capacity_plugin(item: &KernelPluginPipelineDesiredPlugin) -> PluginHookCapacityPlugin {
    PluginHookCapacityPlugin {
        id: item.plugin.id().to_string(),
        running: item.plugin.runtime.attached,
        hooks: item
            .hooks
            .iter()
            .map(|hook| {
                let group = match hook.stage.as_str() {
                    KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY | KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY | KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY => {
                        PLUGIN_PIPELINE_DIRECTION_REPLY
                    }
                    _ => PLUGIN_PIPELINE_DIRECTION_FORWARD,
                };
                PluginHookCapacityHook {
                    hook_id: hook.hook_id.clone(),
                    stage: hook.stage.clone(),
                    group: group.to_string(),
                    attaches: kernel_plugin_pipeline_plan_attach_directions(&hook.attach)
                        .into_iter()
                        .map(|attach| if attach == KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS { "egress" } else { "ingress" }.to_string())
                        .collect(),
                    interfaces: normalize_plugin_hook_capacity_interfaces(&hook.interfaces),
                }
            })
            .collect(),
    }
}

/// Go `kernelPluginPipelineCatalogHasRuntimeHooks`: some active plugin
/// declares a hook the TC pipeline would run.
pub fn kernel_plugin_pipeline_catalog_has_runtime_hooks(catalog: &PluginCatalog, cfg: Option<&Config>) -> bool {
    let Some(cfg) = cfg else { return false };
    if !cfg.plugins_enabled() || !cfg.plugins_dataplane_enabled() {
        return false;
    }
    for plugin in catalog.plugins.iter() {
        if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE || !plugin_dataplane_stability_allowed(plugin).0 {
            continue;
        }
        for hook in plugin.hooks.iter() {
            let (stage, supported, err) = kernel_plugin_pipeline_normalize_stage(&hook.stage, hook.priority);
            if hook.engine == KERNEL_ENGINE_TC && supported && err.is_none() && !stage.is_empty() && hook.attach != "none" && hook.mode != "control" {
                return true;
            }
        }
    }
    false
}

/// Go `pluginHasHookEngine` (kernel_plugin_xdp_linux.go): a hook of the
/// engine that is not a control hook (and attaches, except netfilter).
pub fn plugin_has_hook_engine(plugin: &LoadedPlugin, engine: &str) -> bool {
    plugin
        .hooks
        .iter()
        .any(|hook| hook.engine == engine && hook.mode != "control" && (engine == crate::plugin_runtime::PLUGIN_ENGINE_NETFILTER || hook.attach != "none"))
}

/// The verified objects of a plugin by ID and by path (Go's
/// `objects[object.ID]` and `objects[object.Path]`).
pub fn verified_plugin_objects(plugin: &LoadedPlugin) -> BTreeMap<String, &PluginObject> {
    let mut objects = BTreeMap::new();
    for object in plugin.objects.iter() {
        if object.status != PLUGIN_OBJECT_STATUS_VERIFIED {
            continue;
        }
        objects.insert(object.id.clone(), object);
        objects.insert(object.path.clone(), object);
    }
    objects
}

/// Go `buildKernelPluginPipelineDesiredPlugin`: the plugin's TC hook plans,
/// or its state (an error, or "no supported hook" with the warnings).
pub fn build_kernel_plugin_pipeline_desired_plugin(plugin: &LoadedPlugin) -> (KernelPluginPipelineDesiredPlugin, PluginRuntimeState) {
    let mut item = KernelPluginPipelineDesiredPlugin { plugin: plugin.clone(), ..Default::default() };
    let objects = verified_plugin_objects(plugin);
    for hook in plugin.hooks.iter() {
        if hook.engine != KERNEL_ENGINE_TC {
            continue;
        }
        let (stage, supported, err) = kernel_plugin_pipeline_normalize_stage(&hook.stage, hook.priority);
        if let Some(err) = err {
            return (item, plugin_runtime_error_state(&format!("hook {}: {err:#}", hook.id)));
        }
        if !supported {
            item.warnings.push(format!(
                "hook {} skipped: use stage=forward or stage=reply with priority below or above Veer Core priority {PLUGIN_PIPELINE_CORE_PRIORITY}",
                hook.id
            ));
            continue;
        }
        let context = match effective_kernel_plugin_pipeline_hook_context(&hook.context, &stage) {
            Ok(context) => context,
            Err(err) => return (item, plugin_runtime_error_state(&format!("hook {}: {err:#}", hook.id))),
        };
        if hook.attach == "none" {
            item.warnings.push(format!("hook {} skipped: attach=none is not on the Veer tc pipeline", hook.id));
            continue;
        }
        if hook.mode == "control" {
            item.warnings.push(format!("hook {} skipped: control mode cannot run in the tc pipeline", hook.id));
            continue;
        }
        let Some((object_ref, program_ref)) = parse_plugin_program_ref(&hook.program) else {
            return (item, plugin_runtime_error_state("program must use object:program for tc pipeline hooks"));
        };
        let Some(object) = objects.get(&object_ref) else {
            return (item, plugin_runtime_error_state(&format!("hook {} references missing object {}", hook.id, quote(&object_ref))));
        };
        let Some(program) = plugin_object_program_by_ref(object, &program_ref) else {
            return (
                item,
                plugin_runtime_error_state(&format!("hook {} references missing program {} in object {}", hook.id, quote(&program_ref), quote(&object_ref))),
            );
        };
        if program.r#type != KERNEL_ENGINE_TC {
            return (
                item,
                plugin_runtime_error_state(&format!("hook {} program {} type = {}, want tc", hook.id, quote(&program_ref), quote(&program.r#type))),
            );
        }
        let real_path = match resolve_plugin_object_real_path(plugin, object) {
            Ok(path) => path,
            Err(err) => return (item, plugin_runtime_error_state(&format!("hook {} object path: {err:#}", hook.id))),
        };
        let attach = if hook.attach.is_empty() { "ingress".to_string() } else { hook.attach.clone() };
        if let Err(err) = validate_kernel_plugin_pipeline_hook_policy(&hook.policy, &stage, &attach) {
            return (item, plugin_runtime_error_state(&format!("hook {}: {err:#}", hook.id)));
        }
        if let Err(err) = validate_kernel_plugin_pipeline_hook_flow_cache(&hook.flow_cache, &stage, &attach) {
            return (item, plugin_runtime_error_state(&format!("hook {}: {err:#}", hook.id)));
        }
        item.hooks.push(KernelPluginPipelineHookPlan {
            plugin_id: plugin.id().to_string(),
            hook_id: hook.id.clone(),
            object_id: object.id.clone(),
            object_path: real_path,
            object_sha256: object.resolved_sha256.clone(),
            object_state_maps: object.state_maps.to_vec(),
            idle_maps: hook.idle_maps.clone(),
            program_ref,
            program_section: program.section.clone(),
            stage,
            attach,
            mode: hook.mode.clone(),
            context,
            interfaces: hook.interfaces.to_vec(),
            interface_indexes: Vec::new(),
            priority: hook.priority,
            before: hook.before.to_vec(),
            after: hook.after.to_vec(),
            order: 0,
            packet_metadata: kernel_plugin_packet_metadata_bindings(&hook.packet_metadata),
            policy: hook.policy.to_vec(),
            flow_cache: hook.flow_cache.clone(),
        });
    }
    if item.hooks.is_empty() {
        let mut state = external_plugin_runtime_state();
        state.reason = format!(
            "no supported tc pipeline hook is declared; use stage=forward or stage=reply with priority below or above Veer Core priority {PLUGIN_PIPELINE_CORE_PRIORITY}"
        );
        if !item.warnings.is_empty() {
            state.reason.push_str(": ");
            state.reason.push_str(&item.warnings.join("; "));
        }
        return (item, state);
    }
    item.hooks.sort_by(kernel_plugin_pipeline_cmp);
    (item, PluginRuntimeState::default())
}

// ---- loading ----

/// The stages a policy declaration (dataplane.policy.v1) works on: the core
/// reads the record after the pre_forward chain (egress and accounting) and
/// after the post_reply chain (accounting from pre_reply and post_reply).
pub fn validate_kernel_plugin_pipeline_hook_policy(policy: &[String], stage: &str, attach: &str) -> Result<()> {
    for item in policy {
        let ok = match item.as_str() {
            PLUGIN_HOOK_POLICY_EGRESS => stage == KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD && attach != "egress",
            PLUGIN_HOOK_POLICY_ACCOUNTING => matches!(
                stage,
                KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD | KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY | KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY
            ),
            _ => false,
        };
        if !ok {
            return Err(match item.as_str() {
                PLUGIN_HOOK_POLICY_EGRESS => anyhow!(
                    "policy egress needs a forward hook before Veer Core (priority below {PLUGIN_PIPELINE_CORE_PRIORITY}) on ingress, got stage {stage} attach {attach}"
                ),
                PLUGIN_HOOK_POLICY_ACCOUNTING => {
                    anyhow!("policy accounting needs a forward hook before Veer Core or a reply hook around it, got stage {stage}")
                }
                _ => anyhow!("unknown policy {}", quote(item)),
            });
        }
    }
    Ok(())
}

/// Where a hook may declare `flow_cache: "new_flows"`: the core skips its
/// flow cache record only for hooks before it on the forward path, so the
/// hook must run in pre_forward and on ingress (`attach` ingress or both).
pub fn validate_kernel_plugin_pipeline_hook_flow_cache(flow_cache: &str, stage: &str, attach: &str) -> Result<()> {
    match flow_cache {
        "" => Ok(()),
        PLUGIN_HOOK_FLOW_CACHE_NEW_FLOWS => {
            if stage == KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD && attach != "egress" {
                Ok(())
            } else {
                Err(anyhow!(
                    "flow_cache new_flows needs a forward hook before Veer Core (priority below {PLUGIN_PIPELINE_CORE_PRIORITY}) on ingress, got stage {stage} attach {attach}"
                ))
            }
        }
        _ => Err(anyhow!("unknown flow_cache {}", quote(flow_cache))),
    }
}

/// The object paths whose hooks write the policy record: those objects get
/// the core's tc_policy_v1 in place of their own.
pub fn kernel_plugin_pipeline_object_policy_needs(desired: &[KernelPluginPipelineDesiredPlugin]) -> BTreeMap<String, bool> {
    let mut out: BTreeMap<String, bool> = BTreeMap::new();
    for hook in desired.iter().flat_map(|item| item.hooks.iter()) {
        *out.entry(hook.object_path.clone()).or_insert(false) |= hook.writes_policy();
    }
    out
}

/// Go `kernelPluginPipelineObjectContextNeeds`: whether some hook of each
/// object needs the plugin contexts.
pub fn kernel_plugin_pipeline_object_context_needs(desired: &[KernelPluginPipelineDesiredPlugin]) -> BTreeMap<String, bool> {
    let mut out: BTreeMap<String, bool> = BTreeMap::new();
    for hook in desired.iter().flat_map(|item| item.hooks.iter()) {
        if kernel_plugin_pipeline_hook_needs_context(hook, PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4)
            || kernel_plugin_pipeline_hook_needs_context(hook, PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V6)
        {
            out.insert(hook.object_path.clone(), true);
        } else {
            out.entry(hook.object_path.clone()).or_insert(false);
        }
    }
    out
}

/// Go `previousKernelPluginPipelineObject`: the loaded object of the same
/// plugin and object ID, and whether it is unchanged (same verified hash
/// and state map contracts).
pub fn previous_kernel_plugin_pipeline_object<'a>(
    refs: &'a [LoadedPluginObjectRef],
    plan: &KernelPluginPipelineHookPlan,
) -> (Option<&'a LoadedPluginObjectRef>, bool) {
    let hash = go_trim_space(&plan.object_sha256).to_lowercase();
    for item in refs {
        if item.plugin_id != plan.plugin_id || item.object_id != plan.object_id || item.coll.is_none() {
            continue;
        }
        let unchanged = !hash.is_empty()
            && go_trim_space(&item.object_sha256).to_lowercase() == hash
            && crate::plugin_manifest::plugin_object_state_maps_equal(&item.state_maps, &plan.object_state_maps);
        return (Some(item), unchanged);
    }
    (None, false)
}

/// Go `pluginPipelineMapReplacements`: the host-shared maps, plus the maps
/// kept from the previous object: all of them when it is unchanged, the
/// preserved state maps of a compatible contract otherwise. A map that
/// becomes idle or stops being so (`idle`, see [`shrink_idle_plugin_maps`])
/// is made anew in its other size.
pub fn plugin_pipeline_map_replacements<'a>(
    spec: &CollectionSpec,
    shared: HashMap<String, &'a Map>,
    state_maps: &[PluginObjectStateMap],
    idle: &[String],
    previous: Option<&'a LoadedPluginObjectRef>,
    unchanged: bool,
) -> Result<HashMap<String, &'a Map>> {
    let mut replacements = shared;
    let Some(previous) = previous else { return Ok(replacements) };
    let Some(previous_coll) = previous.coll.as_deref() else { return Ok(replacements) };
    if !unchanged {
        return plugin_pipeline_versioned_map_replacements(spec, replacements, state_maps, idle, previous, previous_coll);
    }
    let names: Vec<&String> = previous_coll.maps.keys().filter(|name| !replacements.contains_key(name.as_str())).collect();
    for name in names {
        let old_map = &previous_coll.maps[name];
        let Some(next_spec) = spec.maps.get(name) else {
            return Err(anyhow!("preserve plugin map {}: map is missing from the unchanged object", quote(name)));
        };
        if resized_idle_plugin_map(name, idle, previous, next_spec, old_map) {
            continue;
        }
        next_spec.compatible(&old_map.descriptor()).map_err(|err| anyhow!("preserve plugin map {}: {err}", quote(name)))?;
        replacements.insert(name.clone(), old_map);
    }
    Ok(replacements)
}

/// Gives the maps a hook binding lists in `idle_maps` one entry each, so
/// that a feature nobody turned on takes no memory. Only maps that start out
/// empty, and none that the host shares with the object.
pub fn shrink_idle_plugin_maps(spec: &mut CollectionSpec, shared: &HashMap<String, &Map>, idle: &[String]) {
    for name in idle.iter().filter(|name| !shared.contains_key(name.as_str())) {
        if let Some(map) = spec.maps.get_mut(name) {
            if [MapType::HASH, MapType::LRU_HASH, MapType::PER_CPU_HASH, MapType::LPM_TRIE].contains(&map.map_type) {
                map.max_entries = 1;
            }
        }
    }
}

/// Whether the loaded map is the placeholder of one in use now, or the
/// other way round.
fn resized_idle_plugin_map(name: &String, idle: &[String], previous: &LoadedPluginObjectRef, next: &MapSpec, old: &Map) -> bool {
    (idle.contains(name) || previous.idle_maps.contains(name)) && old.max_entries() != next.max_entries
}

/// Go `pluginPipelineVersionedMapReplacements`.
fn plugin_pipeline_versioned_map_replacements<'a>(
    spec: &CollectionSpec,
    mut replacements: HashMap<String, &'a Map>,
    state_maps: &[PluginObjectStateMap],
    idle: &[String],
    previous: &LoadedPluginObjectRef,
    previous_coll: &'a Collection,
) -> Result<HashMap<String, &'a Map>> {
    let previous_contracts: BTreeMap<String, PluginObjectStateMap> =
        previous.state_maps.iter().map(|contract| (contract.name.clone(), contract.clone())).collect();
    let next_contracts: BTreeMap<String, PluginObjectStateMap> = state_maps.iter().map(|contract| (contract.name.clone(), contract.clone())).collect();
    for (name, old_contract) in &previous_contracts {
        if old_contract.policy != PLUGIN_OBJECT_MAP_PRESERVE && old_contract.policy != PLUGIN_OBJECT_MAP_MIGRATE {
            continue;
        }
        let Some(next_contract) = next_contracts.get(name) else {
            if plugin_state_map_migration_rollback_allowed(old_contract, &previous_contracts, &next_contracts) {
                continue;
            }
            return Err(anyhow!(
                "preserved state map {} was removed from the object contract; declare policy=reset to acknowledge state loss",
                quote(name)
            ));
        };
        if next_contract.policy == PLUGIN_OBJECT_MAP_RESET {
            continue;
        }
        if next_contract.schema_version != old_contract.schema_version {
            if next_contract.policy == PLUGIN_OBJECT_MAP_MIGRATE {
                continue;
            }
            return Err(anyhow!(
                "preserved state map {} schema changed from {} to {}; declare policy=reset or keep a compatible schema version",
                quote(name),
                old_contract.schema_version,
                next_contract.schema_version
            ));
        }
        let (Some(old_map), Some(next_spec)) = (previous_coll.maps.get(name), spec.maps.get(name)) else {
            return Err(anyhow!("preserve state map {}: map is missing from an object version", quote(name)));
        };
        if resized_idle_plugin_map(name, idle, previous, next_spec, old_map) {
            continue;
        }
        next_spec
            .compatible(&old_map.descriptor())
            .map_err(|err| anyhow!("preserve state map {} schema version {}: {err}", quote(name), next_contract.schema_version))?;
        replacements.insert(name.clone(), old_map);
    }
    Ok(replacements)
}

/// Go `loadPluginObjectForPipeline`: loads (once per cache key) a plugin
/// object with the core's shared maps (the chain, the plugin contexts, the
/// packet metadata maps) and the maps kept from its previous generation.
#[allow(clippy::too_many_arguments)]
pub fn load_plugin_object_for_pipeline(
    cache: &mut BTreeMap<String, LoadedPluginObject>,
    plugin_id: &str,
    object_id: &str,
    object_path: &str,
    expected_sha256: &str,
    pieces: &KernelCollectionPieces<'_>,
    needs_plugin_ctx: bool,
    needs_policy: bool,
    metadata_bindings: &[KernelPluginPacketMetadataBinding],
    state_maps: &[PluginObjectStateMap],
    idle_maps: &[String],
    previous: Option<&LoadedPluginObjectRef>,
    unchanged: bool,
) -> Result<LoadedPluginObject> {
    let Some(prog_chain) = pieces.prog_chain_v4 else {
        return Err(anyhow!("tc program chain map is unavailable"));
    };
    let missing_ctx = |spec: &CollectionSpec| {
        needs_plugin_ctx && (!spec.maps.contains_key(KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME) || !spec.maps.contains_key(KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME_V6))
    };
    let ctx_error = || {
        anyhow!(
            "plugin object {object_path} must declare shared maps {} and {} for context-aware pipeline hooks",
            quote(KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME),
            quote(KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME_V6)
        )
    };
    let cache_key = kernel_plugin_pipeline_object_load_key(plugin_id, object_id, object_path, needs_plugin_ctx, needs_policy, metadata_bindings);
    if let Some(object) = cache.get(&cache_key) {
        if missing_ctx(&object.spec) {
            return Err(ctx_error());
        }
        return Ok(object.clone());
    }
    let mut spec = load_verified_plugin_object_collection_spec(object_path, expected_sha256)
        .map_err(|err| anyhow!("load plugin object spec {object_path}: {err:#}"))?;
    let Some(chain_spec) = spec.maps.get(KERNEL_TC_PROGRAM_CHAIN_MAP_NAME) else {
        return Err(anyhow!(
            "plugin object {object_path} must declare shared map {} for Veer pipeline chaining",
            quote(KERNEL_TC_PROGRAM_CHAIN_MAP_NAME)
        ));
    };
    if chain_spec.map_type != MapType::PROGRAM_ARRAY || chain_spec.max_entries < TC_PROGRAM_CHAIN_V4_MAX_ENTRIES {
        return Err(anyhow!(
            "plugin object {object_path} declares incompatible shared map {}: type={} max_entries={}, want program array with at least {TC_PROGRAM_CHAIN_V4_MAX_ENTRIES} entries",
            quote(KERNEL_TC_PROGRAM_CHAIN_MAP_NAME),
            chain_spec.map_type,
            chain_spec.max_entries
        ));
    }
    if missing_ctx(&spec) {
        return Err(ctx_error());
    }
    if !metadata_bindings.is_empty() {
        validate_kernel_plugin_packet_metadata_object_spec(Some(&spec), object_path)?;
        if pieces.packet_metadata_generation_v4.is_none()
            || pieces.packet_metadata_generation_v6.is_none()
            || pieces.packet_metadata_v4.is_none()
            || pieces.packet_metadata_v6.is_none()
        {
            return Err(anyhow!("tc packet metadata maps are unavailable"));
        }
    }
    let mut shared: HashMap<String, &Map> = HashMap::new();
    shared.insert(KERNEL_TC_PROGRAM_CHAIN_MAP_NAME.to_string(), prog_chain);
    if needs_policy {
        let Some(policy) = pieces.policy else {
            return Err(anyhow!("tc policy map is unavailable"));
        };
        validate_kernel_plugin_policy_object_spec(&spec, object_path)?;
        shared.insert(KERNEL_TC_POLICY_MAP_NAME.to_string(), policy);
    }
    if needs_plugin_ctx {
        let (Some(ctx_v4), Some(ctx_v6)) = (pieces.plugin_ctx_v4, pieces.plugin_ctx_v6) else {
            return Err(anyhow!("tc plugin context maps are unavailable"));
        };
        shared.insert(KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME.to_string(), ctx_v4);
        shared.insert(KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME_V6.to_string(), ctx_v6);
    }
    if !metadata_bindings.is_empty() {
        for (name, m) in [
            (KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V4, pieces.packet_metadata_generation_v4),
            (KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V6, pieces.packet_metadata_generation_v6),
            (KERNEL_TC_PACKET_METADATA_MAP_NAME_V4, pieces.packet_metadata_v4),
            (KERNEL_TC_PACKET_METADATA_MAP_NAME_V6, pieces.packet_metadata_v6),
        ] {
            if let Some(m) = m {
                shared.insert(name.to_string(), m);
            }
        }
    }
    shrink_idle_plugin_maps(&mut spec, &shared, idle_maps);
    let mut replacements =
        plugin_pipeline_map_replacements(&spec, shared, state_maps, idle_maps, previous, unchanged).map_err(|err| anyhow!("load plugin object {object_path}: {err:#}"))?;
    let migrations = plan_plugin_object_state_migrations(plugin_id, object_id, state_maps, previous.map(|p| p as &dyn PluginObjectMigrationRef))
        .map_err(|err| anyhow!("load plugin object {object_path}: {err:#}"))?;
    replacements.remove(KERNEL_TC_PACKET_METADATA_BINDINGS_MAP_NAME);
    let coll = match Collection::new_with_options(&spec, &CollectionOptions::kernel(replacements)) {
        Ok(coll) => coll,
        Err(err) => {
            log_kernel_verifier_details(&err);
            return Err(anyhow!("load plugin object {object_path}: {err}"));
        }
    };
    if !metadata_bindings.is_empty() {
        populate_kernel_plugin_packet_metadata_bindings(coll.maps.get(KERNEL_TC_PACKET_METADATA_BINDINGS_MAP_NAME), metadata_bindings)
            .map_err(|err| anyhow!("load plugin object {object_path} packet metadata bindings: {err:#}"))?;
    }
    let object = LoadedPluginObject { path: object_path.to_string(), spec: Arc::new(spec), coll: Some(Arc::new(coll)), migrations };
    cache.insert(cache_key, object.clone());
    Ok(object)
}

/// sizeof(struct tc_policy_v1).
pub const KERNEL_TC_POLICY_VALUE_SIZE: u32 = 16;

/// A hook that declares a policy must write the core's record, so its object
/// declares tc_policy_v1 the way VEER_DECLARE_POLICY does.
pub fn validate_kernel_plugin_policy_object_spec(spec: &CollectionSpec, object_path: &str) -> Result<()> {
    let Some(map) = spec.maps.get(KERNEL_TC_POLICY_MAP_NAME) else {
        return Err(anyhow!(
            "plugin object {object_path} must declare shared map {} (VEER_DECLARE_POLICY) for hooks that declare a policy",
            quote(KERNEL_TC_POLICY_MAP_NAME)
        ));
    };
    if map.map_type != MapType::PER_CPU_ARRAY || map.key_size != 4 || map.value_size != KERNEL_TC_POLICY_VALUE_SIZE || map.max_entries != 1 {
        return Err(anyhow!(
            "plugin object {object_path} declares incompatible shared map {}: type={} key={} value={} max_entries={}, want per-CPU array 4/{KERNEL_TC_POLICY_VALUE_SIZE}/1",
            quote(KERNEL_TC_POLICY_MAP_NAME),
            map.map_type,
            map.key_size,
            map.value_size,
            map.max_entries
        ));
    }
    Ok(())
}

/// Go `logKernelVerifierDetails`.
pub fn log_kernel_verifier_details(err: &veer_ebpf::Error) {
    for line in veer_ebpf::collection::kernel_verifier_log_lines(err) {
        log::output(&line);
    }
}

// ---- installing ----

const STAGES: [&str; 6] = [
    KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD,
    KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP,
    KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY,
    KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY,
    KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY,
    KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY,
];

/// Go `installKernelPluginPipelinePrograms`: fills the inactive bank
/// (hooks, interface masks, config) and switches to it; returns the bank.
pub fn install_kernel_plugin_pipeline_programs(
    pieces: &KernelCollectionPieces<'_>,
    programs: &[LoadedKernelPluginPipelineProgram],
    core: KernelPluginPipelineCoreConfig,
) -> Result<u32> {
    let mut by_stage: BTreeMap<&str, Vec<&LoadedKernelPluginPipelineProgram>> = STAGES.iter().map(|stage| (*stage, Vec::new())).collect();
    for item in programs {
        match by_stage.get_mut(item.plan.stage.as_str()) {
            Some(list) => list.push(item),
            None => return Err(anyhow!("unsupported plugin stage {}", quote(&item.plan.stage))),
        }
    }
    for stage in STAGES {
        let count = by_stage[stage].len();
        if count > TC_PLUGIN_HOOK_STAGE_CAPACITY as usize {
            return Err(anyhow!("too many {stage} plugin programs: {count} > host capacity {TC_PLUGIN_HOOK_STAGE_CAPACITY}"));
        }
    }
    let (Some(_), Some(hooks), Some(config), Some(interfaces), Some(metrics)) =
        (pieces.prog_chain_v4, pieces.plugin_hooks_v4, pieces.plugin_config_v4, pieces.plugin_interfaces_v4, pieces.plugin_metrics)
    else {
        return Err(anyhow!("tc plugin pipeline maps are incomplete"));
    };

    let current: KernelTCPluginConfigV4 = config.lookup(&0u32).map_err(|err| anyhow!("lookup tc plugin config: {err}"))?;
    let inactive_bank = (current.active_bank & 1) ^ 1;
    let masks = build_kernel_plugin_pipeline_interface_masks(programs)?;
    // Admission already enforced this from hook interface names. The masks
    // are what the packet path actually walks, so check them too before a
    // chain that could overrun the tail-call budget goes live.
    validate_kernel_plugin_pipeline_interface_depth(&masks)?;
    clear_kernel_plugin_pipeline_interface_bank(Some(interfaces), inactive_bank)?;

    for stage in STAGES {
        let items = &by_stage[stage];
        let base = kernel_plugin_pipeline_bank_stage_base(inactive_bank, stage)?;
        for (i, item) in items.iter().enumerate() {
            let fd = item.prog.fd();
            if fd < 0 {
                return Err(anyhow!("{stage} plugin program at index {i} is nil"));
            }
            let slot = base + i as u32;
            hooks
                .put_fd(slot, fd)
                .map_err(|err| anyhow!("install plugin {} hook {} at slot {slot}: {err}", item.plan.plugin_id, item.plan.hook_id))?;
        }
        for i in items.len() as u32..TC_PLUGIN_HOOK_STAGE_CAPACITY {
            delete_kernel_map_entry(hooks, &(base + i)).map_err(|err| anyhow!("clear stale {stage} plugin slot {}: {err}", base + i))?;
        }
    }
    for (scope, value) in &masks.by_interface {
        let key = KernelTCPluginInterfaceKeyV4 { if_index: scope.if_index, bank: inactive_bank, attach: scope.attach };
        interfaces.put(&key, value).map_err(|err| {
            anyhow!("sync tc plugin interface {} attach {} bank {inactive_bank}: {err}", scope.if_index, scope.attach)
        })?;
    }
    let ingress = masks.global_by_attach.get(&KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS).copied().unwrap_or_default();
    let egress = masks.global_by_attach.get(&KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS).copied().unwrap_or_default();
    let count = |stage: &str| by_stage[stage].len() as u32;
    let metadata = |stage: &str| kernel_plugin_stage_metadata_mask(&by_stage[stage]);
    let mut next = KernelTCPluginConfigV4 {
        pre_forward_count: count(KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD),
        post_lookup_count: count(KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP),
        pre_reply_count: count(KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY),
        post_reply_count: count(KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY),
        forward_core_enable: bool_to_kernel_plugin_config_flag(core.forward),
        reply_core_enable: bool_to_kernel_plugin_config_flag(core.reply),
        active_bank: inactive_bank,
        pre_forward_global_mask: ingress.pre_forward_mask,
        post_lookup_global_mask: ingress.post_lookup_mask,
        pre_reply_global_mask: ingress.pre_reply_mask,
        post_reply_global_mask: ingress.post_reply_mask,
        egress_pre_forward_global_mask: egress.pre_forward_mask,
        egress_post_lookup_global_mask: egress.post_lookup_mask,
        egress_pre_reply_global_mask: egress.pre_reply_mask,
        egress_post_reply_global_mask: egress.post_reply_mask,
        post_apply_count: count(KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY),
        post_reply_apply_count: count(KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY),
        post_apply_global_mask: ingress.post_apply_mask,
        post_reply_apply_global_mask: ingress.reply_apply_mask,
        egress_post_apply_global_mask: egress.post_apply_mask,
        egress_reply_apply_global_mask: egress.reply_apply_mask,
        pre_forward_metadata_mask: metadata(KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD),
        post_lookup_metadata_mask: metadata(KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP),
        post_apply_metadata_mask: metadata(KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY),
        pre_reply_metadata_mask: metadata(KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY),
        post_reply_metadata_mask: metadata(KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY),
        reply_apply_metadata_mask: metadata(KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY),
        ..Default::default()
    };
    let plans_of = |stage: &str| -> Vec<&KernelPluginPipelineHookPlan> { by_stage[stage].iter().map(|item| &item.plan).collect() };
    set_kernel_plugin_config_plan_masks(
        &mut next,
        &plans_of(KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD),
        &plans_of(KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY),
        &plans_of(KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY),
    );
    clear_kernel_plugin_metrics(Some(metrics)).map_err(|err| anyhow!("reset tc plugin metrics before chain switch: {err:#}"))?;
    // Discard flow cache entries recorded for interfaces that gain hooks
    // (or whose hooks stop being new_flows hooks), including those a packet
    // still reading the old config records.
    struct Settle<'a>(Option<&'a Map>);
    impl Drop for Settle<'_> {
        fn drop(&mut self) {
            settle_kernel_tc_flow_cache(self.0);
        }
    }
    let _settle = Settle(pieces.flow_cache_state);
    sync_kernel_plugin_config_v4(Some(config), next)?;
    if let Err(err) = clear_kernel_plugin_metrics(Some(metrics)) {
        log::printf!("kernel plugin pipeline metrics: reset after chain switch failed: {err:#}");
    }
    Ok(inactive_bank)
}

/// Go `kernelPluginStageMetadataMask`: the stage positions whose hook has
/// packet metadata bindings.
pub fn kernel_plugin_stage_metadata_mask(items: &[&LoadedKernelPluginPipelineProgram]) -> u32 {
    kernel_plugin_stage_mask(items, |plan| !plan.packet_metadata.is_empty())
}

/// The stage positions whose hook plan passes `test`.
pub fn kernel_plugin_stage_mask(items: &[&LoadedKernelPluginPipelineProgram], test: impl Fn(&KernelPluginPipelineHookPlan) -> bool) -> u32 {
    kernel_plugin_plan_stage_mask(items.iter().map(|item| &item.plan), test)
}

/// [`kernel_plugin_stage_mask`] over the plans of a stage, in stage order.
pub fn kernel_plugin_plan_stage_mask<'a>(
    plans: impl IntoIterator<Item = &'a KernelPluginPipelineHookPlan>,
    test: impl Fn(&KernelPluginPipelineHookPlan) -> bool,
) -> u32 {
    plans.into_iter().take(32).enumerate().filter(|(_, plan)| test(plan)).fold(0u32, |mask, (index, _)| mask | (1u32 << index))
}

/// The config masks that follow from the hooks' declarations: the policy
/// record (dataplane.policy.v1) and the pre_forward hooks that do not keep
/// the flow cache off. Each list holds a stage's plans in stage order.
pub fn set_kernel_plugin_config_plan_masks(
    config: &mut KernelTCPluginConfigV4,
    pre_forward: &[&KernelPluginPipelineHookPlan],
    pre_reply: &[&KernelPluginPipelineHookPlan],
    post_reply: &[&KernelPluginPipelineHookPlan],
) {
    config.pre_forward_policy_mask = kernel_plugin_plan_stage_mask(pre_forward.iter().copied(), |plan| plan.writes_policy());
    config.pre_forward_egress_mask = kernel_plugin_plan_stage_mask(pre_forward.iter().copied(), |plan| plan.selects_egress());
    config.pre_reply_policy_mask = kernel_plugin_plan_stage_mask(pre_reply.iter().copied(), |plan| plan.writes_policy());
    config.post_reply_policy_mask = kernel_plugin_plan_stage_mask(post_reply.iter().copied(), |plan| plan.writes_policy());
    config.pre_forward_new_flows_mask = kernel_plugin_plan_stage_mask(pre_forward.iter().copied(), |plan| plan.flow_cache_new_flows());
}

/// Go `buildKernelPluginPipelineInterfaceMasks`: per attach point the
/// stage bits of the hooks on every interface, and per interface and
/// attach point those of the scoped hooks.
pub fn build_kernel_plugin_pipeline_interface_masks(programs: &[LoadedKernelPluginPipelineProgram]) -> Result<KernelPluginPipelineInterfaceMasks> {
    let plans: Vec<&KernelPluginPipelineHookPlan> = programs.iter().map(|item| &item.plan).collect();
    build_kernel_plugin_pipeline_interface_masks_for_plans(&plans)
}

/// [`build_kernel_plugin_pipeline_interface_masks`] over the plans alone.
pub fn build_kernel_plugin_pipeline_interface_masks_for_plans(plans: &[&KernelPluginPipelineHookPlan]) -> Result<KernelPluginPipelineInterfaceMasks> {
    let mut result = KernelPluginPipelineInterfaceMasks::default();
    let mut stage_indexes: BTreeMap<&str, u32> = BTreeMap::new();
    for plan in plans {
        let index = stage_indexes.get(plan.stage.as_str()).copied().unwrap_or(0);
        if index >= 32 {
            return Err(anyhow!("plugin stage {} exceeds interface mask width", plan.stage));
        }
        stage_indexes.insert(plan.stage.as_str(), index + 1);
        let bit = 1u32 << index;
        if !plan.interfaces.is_empty() && plan.interface_indexes.is_empty() {
            return Err(anyhow!("plugin {} hook {} has unresolved interfaces", plan.plugin_id, plan.hook_id));
        }
        for attach in kernel_plugin_pipeline_plan_attach_directions(&plan.attach) {
            if plan.interface_indexes.is_empty() {
                set_kernel_plugin_pipeline_stage_mask(result.global_by_attach.entry(attach).or_default(), &plan.stage, bit);
                continue;
            }
            for ifindex in &plan.interface_indexes {
                if *ifindex == 0 {
                    return Err(anyhow!("plugin {} hook {} resolved invalid ifindex 0", plan.plugin_id, plan.hook_id));
                }
                let scope = KernelPluginPipelineInterfaceScope { if_index: *ifindex, attach };
                set_kernel_plugin_pipeline_stage_mask(result.by_interface.entry(scope).or_default(), &plan.stage, bit);
            }
        }
    }
    Ok(result)
}

/// Go `validateKernelPluginPipelineInterfaceDepth`: the hooks one packet
/// would walk on each interface and attach direction against the
/// tail-call budget. Go checked the scopes in map order; this checks the
/// global scopes, then the interfaces, in ascending order.
pub fn validate_kernel_plugin_pipeline_interface_depth(masks: &KernelPluginPipelineInterfaceMasks) -> Result<()> {
    let check = |label: &str, value: &KernelTCPluginInterfaceValueV4| -> Result<()> {
        for (name, mask) in [
            (KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, value.pre_forward_mask),
            (KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP, value.post_lookup_mask),
            (KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY, value.post_apply_mask),
            (KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY, value.pre_reply_mask),
            (KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY, value.post_reply_mask),
            (KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY, value.reply_apply_mask),
        ] {
            let count = mask.count_ones() as i64;
            if count > PLUGIN_TC_PIPELINE_STAGE_HOOK_LIMIT {
                return Err(anyhow!("{label} runs {count} {name} hooks per packet, limit {PLUGIN_TC_PIPELINE_STAGE_HOOK_LIMIT}"));
            }
        }
        let forward = (value.pre_forward_mask.count_ones() + value.post_lookup_mask.count_ones() + value.post_apply_mask.count_ones()) as i64;
        let reply = (value.pre_reply_mask.count_ones() + value.post_reply_mask.count_ones() + value.reply_apply_mask.count_ones()) as i64;
        if forward > PLUGIN_TC_PIPELINE_DIRECTION_HOOK_LIMIT || reply > PLUGIN_TC_PIPELINE_DIRECTION_HOOK_LIMIT {
            return Err(anyhow!(
                "{label} runs {forward} forward and {reply} reply hooks per packet, limit {PLUGIN_TC_PIPELINE_DIRECTION_HOOK_LIMIT} per direction"
            ));
        }
        Ok(())
    };
    let merge = |left: &KernelTCPluginInterfaceValueV4, right: &KernelTCPluginInterfaceValueV4| KernelTCPluginInterfaceValueV4 {
        pre_forward_mask: left.pre_forward_mask | right.pre_forward_mask,
        post_lookup_mask: left.post_lookup_mask | right.post_lookup_mask,
        pre_reply_mask: left.pre_reply_mask | right.pre_reply_mask,
        post_reply_mask: left.post_reply_mask | right.post_reply_mask,
        post_apply_mask: left.post_apply_mask | right.post_apply_mask,
        reply_apply_mask: left.reply_apply_mask | right.reply_apply_mask,
    };
    for (attach, global) in &masks.global_by_attach {
        check(&format!("tc attach {attach} on every interface"), global)?;
    }
    for (scope, scoped) in &masks.by_interface {
        let global = masks.global_by_attach.get(&scope.attach).copied().unwrap_or_default();
        check(&format!("tc attach {} on ifindex {}", scope.attach, scope.if_index), &merge(&global, scoped))?;
    }
    Ok(())
}

/// Go `kernelPluginPipelinePlanAttachDirections`.
pub fn kernel_plugin_pipeline_plan_attach_directions(attach: &str) -> Vec<u32> {
    match attach {
        "egress" => vec![KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS],
        "both" => vec![KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS, KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS],
        _ => vec![KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS],
    }
}

/// Go `setKernelPluginPipelineStageMask`.
pub fn set_kernel_plugin_pipeline_stage_mask(value: &mut KernelTCPluginInterfaceValueV4, stage: &str, bit: u32) {
    match stage {
        KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD => value.pre_forward_mask |= bit,
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP => value.post_lookup_mask |= bit,
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY => value.post_apply_mask |= bit,
        KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY => value.pre_reply_mask |= bit,
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY => value.post_reply_mask |= bit,
        KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY => value.reply_apply_mask |= bit,
        _ => {}
    }
}

/// Go `kernelPluginPipelineBankStageBase`: the first tc_plugin_hooks_v4
/// slot of `stage` in `bank`. It mirrors tc_plugin_hook_slot() in
/// forward-tc-bpf.c.
pub fn kernel_plugin_pipeline_bank_stage_base(bank: u32, stage: &str) -> Result<u32> {
    Ok((bank & 1) * TC_PLUGIN_HOOK_BANK_SLOTS + kernel_plugin_pipeline_stage_slot_base(stage)?)
}

/// Go `kernelPluginPipelineStageSlotBase`.
pub fn kernel_plugin_pipeline_stage_slot_base(stage: &str) -> Result<u32> {
    match stage {
        KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD => Ok(TC_PLUGIN_HOOK_SLOT_PRE_FORWARD),
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP => Ok(TC_PLUGIN_HOOK_SLOT_POST_LOOKUP),
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY => Ok(TC_PLUGIN_HOOK_SLOT_POST_APPLY),
        KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY => Ok(TC_PLUGIN_HOOK_SLOT_PRE_REPLY),
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY => Ok(TC_PLUGIN_HOOK_SLOT_POST_REPLY),
        KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY => Ok(TC_PLUGIN_HOOK_SLOT_REPLY_APPLY),
        _ => Err(anyhow!("unsupported plugin stage {}", quote(stage))),
    }
}

/// Go `clearKernelPluginPipelineInterfaceBank`.
pub fn clear_kernel_plugin_pipeline_interface_bank(m: Option<&Map>, bank: u32) -> Result<()> {
    let Some(m) = m else { return Err(anyhow!("tc plugin interface map is nil")) };
    let mut keys = Vec::new();
    let mut iterator = m.iterate();
    while let Some((key, _value)) = iterator.next::<KernelTCPluginInterfaceKeyV4, KernelTCPluginInterfaceValueV4>() {
        if key.bank & 1 == bank & 1 {
            keys.push(key);
        }
    }
    if let Some(err) = iterator.err() {
        return Err(anyhow!("iterate tc plugin interfaces: {err}"));
    }
    for key in keys {
        delete_kernel_map_entry(m, &key).map_err(|err| anyhow!("delete tc plugin interface {} bank {}: {err}", key.if_index, key.bank))?;
    }
    Ok(())
}

/// Go `clearKernelPluginPipelineBank`.
pub fn clear_kernel_plugin_pipeline_bank(pieces: &KernelCollectionPieces<'_>, bank: u32) -> Result<()> {
    let mut errs: Vec<String> = Vec::new();
    match pieces.plugin_hooks_v4 {
        None => errs.push("tc plugin hook map is nil".to_string()),
        Some(hooks) => {
            let base = (bank & 1) * TC_PLUGIN_HOOK_BANK_SLOTS;
            for slot in base..base + TC_PLUGIN_HOOK_BANK_SLOTS {
                if let Err(err) = delete_kernel_map_entry(hooks, &slot) {
                    errs.push(format!("delete tc plugin hook slot {slot}: {err}"));
                }
            }
        }
    }
    if let Some(interfaces) = pieces.plugin_interfaces_v4 {
        if let Err(err) = clear_kernel_plugin_pipeline_interface_bank(Some(interfaces), bank) {
            errs.push(format!("{err:#}"));
        }
    }
    if !errs.is_empty() {
        return Err(anyhow!("{}", errs.join("; ")));
    }
    Ok(())
}

/// Go `clearKernelPluginPipelinePrograms`: switches to an empty config,
/// waits for packets on the old chain when it ran hooks, and clears both
/// banks.
pub fn clear_kernel_plugin_pipeline_programs(pieces: &KernelCollectionPieces<'_>) -> Result<()> {
    let mut errs: Vec<String> = Vec::new();
    let mut current = KernelTCPluginConfigV4::default();
    let mut had_active_chain = false;
    if let Some(config) = pieces.plugin_config_v4 {
        match config.lookup::<u32, KernelTCPluginConfigV4>(&0) {
            Err(err) => errs.push(format!("lookup tc plugin config: {err}")),
            Ok(value) => {
                current = value;
                had_active_chain = current.pre_forward_count > 0
                    || current.post_lookup_count > 0
                    || current.post_apply_count > 0
                    || current.pre_reply_count > 0
                    || current.post_reply_count > 0
                    || current.post_reply_apply_count > 0;
            }
        }
    }
    let empty = KernelTCPluginConfigV4 { active_bank: (current.active_bank & 1) ^ 1, ..Default::default() };
    if let Err(err) = sync_kernel_plugin_config_v4(pieces.plugin_config_v4, empty) {
        errs.push(format!("{err:#}"));
    }
    if had_active_chain {
        std::thread::sleep(KERNEL_PLUGIN_PIPELINE_UPDATE_GRACE);
    }
    for bank in 0..2u32 {
        if let Err(err) = clear_kernel_plugin_pipeline_bank(pieces, bank) {
            errs.push(format!("{err:#}"));
        }
    }
    if !errs.is_empty() {
        return Err(anyhow!("{}", errs.join("; ")));
    }
    Ok(())
}

/// Go `syncKernelPluginConfigV4`: the packet path reads only active_bank
/// from key 0 and takes everything else from the bank entry, so the bank
/// entry is complete before the header flips. Key 0 keeps a full mirror
/// for userspace readers.
pub fn sync_kernel_plugin_config_v4(m: Option<&Map>, mut value: KernelTCPluginConfigV4) -> Result<()> {
    let Some(m) = m else {
        if value == KernelTCPluginConfigV4::default() {
            return Ok(());
        }
        return Err(anyhow!("tc plugin config map is nil"));
    };
    value.active_bank &= 1;
    let bank_key = KERNEL_TC_PLUGIN_CONFIG_BANK_BASE_KEY + value.active_bank;
    m.put(&bank_key, &value).map_err(|err| anyhow!("sync tc plugin config bank {}: {err}", value.active_bank))?;
    m.put(&KERNEL_TC_PLUGIN_CONFIG_HEADER_KEY, &value).map_err(|err| anyhow!("sync tc plugin config: {err}"))?;
    Ok(())
}

/// Go `clearKernelPluginMetrics`.
pub fn clear_kernel_plugin_metrics(m: Option<&Map>) -> Result<()> {
    let Some(m) = m else { return Err(anyhow!("tc plugin metrics map is nil")) };
    let possible = kernel_possible_cpu_count()?;
    let zero = vec![KernelTCPluginMetricValue::default(); possible as usize];
    for key in 0..TC_PLUGIN_METRIC_MAX_ENTRIES {
        m.put_per_cpu(&key, &zero).map_err(|err| anyhow!("clear metric key {key}: {err}"))?;
    }
    Ok(())
}

// ---- snapshots ----

/// Go `kernelPluginPipelineManifestOnlySnapshot`: every active external
/// plugin in its default (registered) state.
pub fn kernel_plugin_pipeline_manifest_only_snapshot(catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
    let states = catalog
        .plugins
        .iter()
        .filter(|plugin| !plugin.builtin && plugin.status == PLUGIN_STATUS_ACTIVE)
        .map(|plugin| (plugin.id().to_string(), external_plugin_runtime_state()))
        .collect();
    PluginRuntimeSnapshot { plugins: Some(states), surfaces: None }
}

/// Go `kernelPluginPipelineInactiveSnapshot`.
pub fn kernel_plugin_pipeline_inactive_snapshot(catalog: &PluginCatalog, states: &BTreeMap<String, PluginRuntimeState>) -> PluginRuntimeSnapshot {
    if states.is_empty() {
        return kernel_plugin_pipeline_manifest_only_snapshot(catalog);
    }
    let out = catalog
        .plugins
        .iter()
        .filter(|plugin| !plugin.builtin && plugin.status == PLUGIN_STATUS_ACTIVE)
        .map(|plugin| (plugin.id().to_string(), states.get(plugin.id()).cloned().unwrap_or_else(external_plugin_runtime_state)))
        .collect();
    PluginRuntimeSnapshot { plugins: Some(out), surfaces: None }
}

/// Go `kernelPluginPipelineUnavailableSnapshot`.
pub fn kernel_plugin_pipeline_unavailable_snapshot(catalog: &PluginCatalog, reason: &str) -> PluginRuntimeSnapshot {
    let states = catalog
        .plugins
        .iter()
        .filter(|plugin| !plugin.builtin && plugin.status == PLUGIN_STATUS_ACTIVE)
        .map(|plugin| {
            let mut state = plugin_runtime_error_state(reason);
            state.reason = "tc plugin pipeline is unavailable".to_string();
            (plugin.id().to_string(), state)
        })
        .collect();
    PluginRuntimeSnapshot { plugins: Some(states), surfaces: None }
}

/// Go `kernelPluginPipelineErrorAll`: the message for every active plugin
/// without a state.
pub fn kernel_plugin_pipeline_error_all(
    catalog: &PluginCatalog,
    message: &str,
    mut states: BTreeMap<String, PluginRuntimeState>,
) -> BTreeMap<String, PluginRuntimeState> {
    for plugin in catalog.plugins.iter() {
        if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE {
            continue;
        }
        states.entry(plugin.id().to_string()).or_insert_with(|| plugin_runtime_error_state(message));
    }
    states
}

veer_gocompat::go_json_struct! {
    /// The hook entry of Go `kernelPluginPipelineFingerprint`.
    #[derive(Debug, Clone, Default)]
    struct FingerprintHook ["struct"] {
        plugin_id: String => "plugin_id",
        hook_id: String => "hook_id",
        object_id: String => "object_id",
        object_path: String => "object_path",
        object_sha256: String => "object_sha256" [omitempty],
        object_state_maps: Vec<PluginObjectStateMap> => "object_state_maps" [omitempty],
        idle_maps: Vec<String> => "idle_maps" [omitempty],
        program_ref: String => "program_ref",
        program_section: String => "program_section",
        stage: String => "stage",
        mode: String => "mode",
        context: Vec<String> => "context" [omitempty],
        interfaces: Vec<String> => "interfaces" [omitempty],
        interface_indexes: Vec<u32> => "interface_indexes" [omitempty],
        priority: i64 => "priority" as "int",
        before: Vec<String> => "before" [omitempty],
        after: Vec<String> => "after" [omitempty],
        order: i64 => "order" as "int",
        packet_metadata: Vec<KernelPluginPacketMetadataBinding> => "packet_metadata" [omitempty],
        policy: Vec<String> => "policy" [omitempty],
        flow_cache: String => "flow_cache" [omitempty],
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct FingerprintState ["struct"] {
        id: String => "id",
        mode: String => "mode",
        reason: String => "reason" [omitempty],
        error: String => "error" [omitempty],
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct FingerprintCore ["struct"] {
        forward: bool => "forward",
        reply: bool => "reply",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct FingerprintPayload ["struct"] {
        hooks: GoSlice<FingerprintHook> => "hooks",
        states: Vec<FingerprintState> => "states" [omitempty],
        core: FingerprintCore => "core",
    }
}

/// Go `kernelPluginPipelineFingerprint`: sha256 of the JSON of what the
/// chain is built from (hooks with resolved interfaces, plugin states,
/// core config).
pub fn kernel_plugin_pipeline_fingerprint(
    items: &[KernelPluginPipelineDesiredPlugin],
    states: &BTreeMap<String, PluginRuntimeState>,
    core: KernelPluginPipelineCoreConfig,
) -> String {
    let mut payload = FingerprintPayload { core: FingerprintCore { forward: core.forward, reply: core.reply }, ..Default::default() };
    for hook in items.iter().flat_map(|item| item.hooks.iter()) {
        let mut interfaces = hook.interfaces.clone();
        interfaces.sort();
        let mut interface_indexes = hook.interface_indexes.clone();
        interface_indexes.sort();
        payload.hooks.push(FingerprintHook {
            plugin_id: hook.plugin_id.clone(),
            hook_id: hook.hook_id.clone(),
            object_id: hook.object_id.clone(),
            object_path: kernel_plugin_pipeline_fingerprint_object_path(hook),
            object_sha256: hook.object_sha256.clone(),
            object_state_maps: hook.object_state_maps.clone(),
            idle_maps: hook.idle_maps.clone(),
            program_ref: hook.program_ref.clone(),
            program_section: hook.program_section.clone(),
            stage: hook.stage.clone(),
            mode: hook.mode.clone(),
            context: hook.context.clone(),
            interfaces,
            interface_indexes,
            priority: hook.priority,
            before: hook.before.clone(),
            after: hook.after.clone(),
            order: hook.order,
            packet_metadata: hook.packet_metadata.clone(),
            policy: hook.policy.clone(),
            flow_cache: hook.flow_cache.clone(),
        });
    }
    for (id, state) in states {
        payload.states.push(FingerprintState { id: id.clone(), mode: state.mode.clone(), reason: state.reason.clone(), error: state.error.clone() });
    }
    // Sorted in place: a plan without hooks keeps Go's nil slice ("hooks":null).
    payload.hooks.sort_by(|a, b| {
        (kernel_plugin_pipeline_stage_rank(&a.stage), a.order, &a.plugin_id, &a.hook_id).cmp(&(
            kernel_plugin_pipeline_stage_rank(&b.stage),
            b.order,
            &b.plugin_id,
            &b.hook_id,
        ))
    });
    let data = veer_gocompat::json::marshal(&payload).unwrap_or_default();
    hex_lower(&Sha256::digest(&data))
}

/// Go `kernelPluginPipelineFingerprintObjectPath`: the path only for an
/// object without a verified hash (the content hash identifies it across
/// catalog snapshots).
pub fn kernel_plugin_pipeline_fingerprint_object_path(hook: &KernelPluginPipelineHookPlan) -> String {
    if !go_trim_space(&hook.object_sha256).is_empty() {
        return String::new();
    }
    hook.object_path.clone()
}

fn go_slice(values: &[String]) -> GoSlice<String> {
    GoSlice::from_vec(values.to_vec())
}

// ---- interfaces of other modules ----

impl crate::plugin_state_map_migration::PluginEBPFStateMigrationRuntime for LinuxKernelRuleRuntime {
    /// Go `PendingPluginEBPFStateMigrations` (plugin_state_map_migration_linux.go).
    fn pending_plugin_ebpf_state_migrations(&self) -> Vec<PluginEBPFStateMigration> {
        pending_plugin_ebpf_state_migrations(&self.state.lock().plugin_pipeline_loaded)
    }
    /// Go `CompletePluginEBPFStateMigrations`.
    fn complete_plugin_ebpf_state_migrations(&self, completed: &[PluginEBPFStateMigration]) {
        complete_plugin_ebpf_state_migrations(&mut self.state.lock().plugin_pipeline_loaded, completed)
    }
}

impl crate::kernel_runtime_chain_linux::PluginPipelineRuntime for LinuxKernelRuleRuntime {
    fn reconcile_plugins(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
        LinuxKernelRuleRuntime::reconcile_plugins(self, catalog)
    }
    fn plugin_snapshot(&self) -> PluginRuntimeSnapshot {
        LinuxKernelRuleRuntime::plugin_snapshot(self)
    }
}

impl LinuxKernelRuleRuntime {
    /// Go `pluginObjectRefs` (plugin_map_handoff_linux.go): copies of the
    /// loaded plugin objects.
    pub fn plugin_object_refs(&self) -> Vec<LoadedPluginObjectRef> {
        self.state.lock().plugin_pipeline_loaded.clone()
    }
}

#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod fixture_tests;
