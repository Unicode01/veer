//! Port of internal/app/kernel_plugin_xdp_linux.go: XDP plugin hooks run
//! by an embedded dispatcher (ebpf/plugin-xdp-dispatcher-bpf.o) attached
//! ahead of the core. Hooks live in the dispatcher's `xdp_plugin_hooks`
//! table at `bank*32 + position`; `xdp_plugin_config` key 0 is the header
//! the packet path reads for active_bank (plus a userspace mirror), keys
//! 1 and 2 are the per-bank configs; `xdp_plugin_interfaces` holds the
//! per-interface masks of each bank. The plugin-visible `xdp_prog_chain`
//! keeps its 24-entry layout and only holds the continue slot.
//!
//! A hot restart leaves the dispatcher attached (its chain and hook tables
//! pinned, the attachments in the handoff metadata) and the successor
//! swaps in its own dispatcher with XDP_FLAGS_REPLACE (Linux 5.7+), so no
//! packet skips the chain; the TC fallback and egress positions are
//! handed over the same way (kernel_plugin_xdp_tc_fallback_linux.rs).
//!
//! State: Go's `mu` and the fields it guards are [`XdpPluginState`] in a
//! mutex; the dispatcher collection is an `Arc` so that a reconcile can
//! work on it while it also changes the state.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_ebpf::netlink::{XDP_FLAGS_DRV_MODE, XDP_FLAGS_SKB_MODE, XDP_FLAGS_UPDATE_IF_NOEXIST};
use veer_ebpf::{Collection, CollectionOptions, CollectionSpec, Map, MapType, Program, ProgramType};
use veer_gocompat::fmt::quote;
use veer_gocompat::json::GoSlice;
use veer_gocompat::log;
use veer_sys::netlink;

use crate::config::{go_trim_space, EXPERIMENTAL_FEATURE_XDP_PLUGIN_NO_TC_FALLBACK};
use crate::gosync::Mutex;
use crate::kernel_plugin_pipeline_linux::{
    clone_plugin_runtime_snapshot, join_plugin_runtime_text, kernel_plugin_pipeline_manifest_only_snapshot, log_kernel_verifier_details,
    plugin_dataplane_stability_allowed, plugin_has_hook_engine, plugin_packet_metrics, plugin_pipeline_map_replacements, plugin_program_for_attach,
    plugin_runtime_error_state, shrink_idle_plugin_maps, sorted_plugin_attachment_states, verified_plugin_objects, LoadedPluginObject, LoadedPluginObjectRef,
    PluginProgramHandle, PluginRuntimeSnapshot, KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD,
    KERNEL_PLUGIN_PIPELINE_UPDATE_GRACE,
};
use crate::kernel_plugin_pipeline_linux::pending::{
    cleanup_loaded_plugin_object_cache, load_plugin_object_with_handoff, plugin_object_stepped_back_from, plugin_versions, refresh_plugin_object_versions,
    snapshot_plugins_mut, PluginObjectCandidate,
};
use crate::kernel_plugin_xdp_tc_fallback_linux::{
    detach_kernel_xdp_plugin_tc_fallback_metadata, detach_kernel_xdp_plugin_tc_fallbacks, detach_stale_kernel_xdp_plugin_tc_fallbacks,
    kernel_xdp_plugin_tc_egress_count, kernel_xdp_plugin_tc_egress_expected, kernel_xdp_plugin_tc_egress_plans, kernel_xdp_plugin_tc_fallback_candidates,
    kernel_xdp_plugin_tc_fallback_exclusions, kernel_xdp_plugin_tc_fallback_hook_key, kernel_xdp_plugin_tc_fallback_hook_set,
    kernel_xdp_plugin_tc_fallback_interfaces, kernel_xdp_plugin_tc_fallback_key_from_metadata, kernel_xdp_plugin_tc_fallback_metadata,
    kernel_xdp_plugin_tc_fallback_position_key, kernel_xdp_plugin_tc_fallbacks_present, load_kernel_xdp_plugin_tc_fallback_predecessor,
    pin_kernel_xdp_plugin_tc_fallbacks, KernelXDPPluginTCFallback, KernelXDPPluginTCFallbackPlan, KernelXDPPluginTCFallbackSplit,
    KERNEL_XDP_PLUGIN_TC_FALLBACK_MODE,
};
use crate::kernel_runtime::KERNEL_ENGINE_XDP;
use crate::kernel_runtime_hotrestart_linux::{
    clear_kernel_hot_restart_state, clear_kernel_runtime_metadata, kernel_hot_restart_requested, kernel_metadata_not_exist,
    kernel_metadata_owner_alive, read_kernel_hot_restart_metadata, read_kernel_runtime_metadata, write_kernel_hot_restart_metadata,
    write_kernel_runtime_metadata, KERNEL_HOT_RESTART_METADATA_FORMAT_VERSION,
};
use crate::kernel_runtime_linux::{delete_kernel_map_entry, kernel_release, AlignedObject, KernelAttachmentKey};
use crate::kernel_runtime_stats_linux::kernel_possible_cpu_count;
use crate::kernel_runtime_xdp_linux::{
    kernel_program_id, parse_kernel_release_major_minor, xdp_attach_flags_label, xdp_attachment_exists, xdp_generic_attachment_disabled_reason,
    xdp_interface_label, XdpAttachment,
};
use crate::model::{
    Config, KernelHotRestartMetadata, KernelHotRestartTCAttachment, KernelHotRestartXDPAttachment, LoadedPlugin, PluginAttachmentMetrics,
    PluginAttachmentState, PluginCatalog, PluginEBPFStateMigration, PluginObjectProgram, PluginObjectStateMap, PluginRuntimeState,
};
use crate::plugin_control_net_linux::{plugin_control_net_link_by_index, plugin_control_net_link_by_name};
use crate::plugin_hook_capacity::{admit_plugin_hooks_by_capacity, normalize_plugin_hook_capacity_interfaces, PluginHookCapacityHook, PluginHookCapacityLimits, PluginHookCapacityPlugin};
use crate::plugin_hook_order::{plugin_hook_order_key, resolve_plugin_hook_order, PluginHookOrderNode};
use crate::plugin_object::{
    load_verified_plugin_object_collection_spec, parse_plugin_program_ref, plugin_hook_tc_egress_program, plugin_hook_tc_fallback_program,
    plugin_object_program_by_ref, resolve_plugin_object_real_path,
};
use crate::plugin_runtime::{
    external_plugin_runtime_state, PLUGIN_PIPELINE_CORE_PRIORITY, PLUGIN_RUNTIME_MODE_DATAPLANE, PLUGIN_STATUS_ACTIVE, PLUGIN_STATUS_DISABLED,
    PLUGIN_STATUS_ERROR, PLUGIN_XDP_PIPELINE_HOOK_CAPACITY, PLUGIN_XDP_PIPELINE_HOOK_LIMIT, PLUGIN_XDP_PIPELINE_PROGRAM_ARRAY_ENTRIES,
};
use crate::plugin_state_map_migration_linux::{
    complete_plugin_ebpf_state_migrations, pending_plugin_ebpf_state_migrations, plan_plugin_object_state_migrations, PluginObjectMigrationRef,
};

// ---- names and layout ----

pub const KERNEL_XDP_PLUGIN_RUNTIME_ENGINE: &str = "xdp-plugin";
pub const KERNEL_XDP_PLUGIN_PROGRAM_CHAIN_MAP_NAME: &str = "xdp_prog_chain";
pub const KERNEL_XDP_PLUGIN_CONFIG_MAP_NAME: &str = "xdp_plugin_config";
pub const KERNEL_XDP_PLUGIN_INTERFACES_MAP_NAME: &str = "xdp_plugin_interfaces";
pub const KERNEL_XDP_PLUGIN_SCRATCH_MAP_NAME: &str = "xdp_plugin_scratch";
pub const KERNEL_XDP_PLUGIN_METRICS_MAP_NAME: &str = "xdp_plugin_metrics";
pub const KERNEL_XDP_PLUGIN_DISPATCHER_PROGRAM_NAME: &str = "veer_xdp_plugin_dispatch";
pub const KERNEL_XDP_PLUGIN_CONTINUE_PROGRAM_NAME: &str = "veer_xdp_plugin_continue";
pub const KERNEL_XDP_PLUGIN_CONTINUE_SLOT: u32 = 7;
pub const KERNEL_XDP_PLUGIN_HOOKS_MAP_NAME: &str = "xdp_plugin_hooks";
/// Hooks live in the dispatcher's own xdp_plugin_hooks table at
/// `bank*KERNEL_XDP_PLUGIN_MAX_HOOKS + position`.
pub const KERNEL_XDP_PLUGIN_MAX_HOOKS: u32 = PLUGIN_XDP_PIPELINE_HOOK_CAPACITY as u32;
/// How many times a reconcile starts over because an interface went away
/// under it.
const KERNEL_XDP_PLUGIN_GONE_INTERFACE_RETRIES: usize = 2;
pub const KERNEL_XDP_PLUGIN_BANK0_BASE: u32 = 0;
pub const KERNEL_XDP_PLUGIN_BANK1_BASE: u32 = KERNEL_XDP_PLUGIN_MAX_HOOKS;
pub const KERNEL_XDP_PLUGIN_HOOK_SLOTS: u32 = 2 * KERNEL_XDP_PLUGIN_MAX_HOOKS;
pub const KERNEL_XDP_PLUGIN_PROGRAM_CHAIN_MAX_ENTRIES: u32 = PLUGIN_XDP_PIPELINE_PROGRAM_ARRAY_ENTRIES as u32;
pub const KERNEL_XDP_PLUGIN_CONFIG_HEADER_KEY: u32 = 0;
pub const KERNEL_XDP_PLUGIN_CONFIG_BANK_BASE_KEY: u32 = 1;
pub const KERNEL_XDP_PLUGIN_CONFIG_ENTRIES: u32 = 3;
/// XDP_FLAGS_REPLACE with IFLA_XDP_EXPECTED_FD arrived in Linux 5.7.
/// Without it a successor cannot take over a dispatcher atomically, so
/// hot restart falls back to detaching it.
pub const KERNEL_XDP_PLUGIN_REPLACE_MIN_MAJOR: i64 = 5;
pub const KERNEL_XDP_PLUGIN_REPLACE_MIN_MINOR: i64 = 7;

static EMBEDDED_PLUGIN_XDP_DISPATCHER_OBJECT_ALIGNED: &AlignedObject<[u8]> =
    &AlignedObject { _align: [], bytes: *include_bytes!(concat!(env!("OUT_DIR"), "/plugin-xdp-dispatcher-bpf.o")) };

/// Go `embeddedPluginXDPDispatcherObject` (`//go:embed
/// ebpf/plugin-xdp-dispatcher-bpf.o`); see build.rs. Empty when the object
/// was missing at build time.
pub static EMBEDDED_PLUGIN_XDP_DISPATCHER_OBJECT: crate::embedded_object::EmbeddedObject =
    crate::embedded_object::EmbeddedObject::new(&EMBEDDED_PLUGIN_XDP_DISPATCHER_OBJECT_ALIGNED.bytes, crate::embedded_object::EBPF_OBJECTS_GZIP);

veer_ebpf::pod! {
    /// Go `kernelXDPPluginConfig` (16 bytes).
    #[derive(Debug, PartialEq, Eq)]
    pub struct KernelXDPPluginConfig {
        pub count: u32,
        pub active_bank: u32,
        pub global_mask: u32,
        pub generation: u32,
    }
}

veer_ebpf::pod! {
    /// Go `kernelXDPPluginInterfaceKey` (8 bytes).
    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct KernelXDPPluginInterfaceKey {
        pub if_index: u32,
        pub bank: u32,
    }
}

veer_ebpf::pod! {
    /// Go `kernelXDPPluginInterfaceValue`.
    #[derive(Debug, PartialEq, Eq)]
    pub struct KernelXDPPluginInterfaceValue {
        pub mask: u32,
    }
}

veer_ebpf::pod! {
    /// Go `kernelXDPPluginMetricValue` (per CPU, 32 bytes).
    #[derive(Debug, PartialEq, Eq)]
    pub struct KernelXDPPluginMetricValue {
        pub packets: u64,
        pub bytes: u64,
        pub continued: u64,
        pub tail_call_misses: u64,
    }
}

/// Go `kernelXDPPluginPieces`: the dispatcher's programs and maps.
#[derive(Clone, Copy)]
pub struct KernelXDPPluginPieces<'a> {
    pub dispatcher: &'a Program,
    pub continuation: &'a Program,
    pub prog_chain: &'a Map,
    pub hooks: &'a Map,
    pub config: &'a Map,
    pub interfaces: &'a Map,
    pub metrics: &'a Map,
}

veer_gocompat::go_json_struct! {
    /// Go `kernelXDPPluginHookPlan`.
    #[derive(Debug, Clone, Default)]
    pub struct KernelXDPPluginHookPlan ["app.kernelXDPPluginHookPlan"] {
        pub plugin_id: String => "plugin_id",
        pub hook_id: String => "hook_id",
        pub object_id: String => "object_id",
        pub object_path: String => "object_path",
        pub object_sha256: String => "object_sha256" [omitempty],
        pub object_state_maps: Vec<PluginObjectStateMap> => "object_state_maps" [omitempty],
        /// The object's maps nothing uses yet, loaded as placeholders. Not
        /// in Go.
        pub idle_maps: Vec<String> => "idle_maps" [omitempty],
        pub program_ref: String => "program_ref",
        pub program_section: String => "program_section",
        pub tc_fallback_ref: String => "tc_fallback_ref" [omitempty],
        pub tc_fallback_sect: String => "tc_fallback_section" [omitempty],
        pub tc_egress_ref: String => "tc_egress_ref" [omitempty],
        pub tc_egress_sect: String => "tc_egress_section" [omitempty],
        pub stage: String => "stage",
        pub mode: String => "mode",
        pub interfaces: GoSlice<String> => "interfaces",
        pub interface_indexes: GoSlice<u32> => "interface_indexes",
        pub priority: i64 => "priority" as "int",
        pub before: Vec<String> => "before" [omitempty],
        pub after: Vec<String> => "after" [omitempty],
        pub order: i64 => "order" as "int",
    }
}

/// Go `kernelXDPPluginDesiredPlugin`.
#[derive(Debug, Clone, Default)]
pub struct KernelXDPPluginDesiredPlugin {
    pub plugin: LoadedPlugin,
    pub hooks: Vec<KernelXDPPluginHookPlan>,
    pub warnings: Vec<String>,
    /// The interfaces its hooks name that do not exist. Not in Go.
    pub waiting: Vec<String>,
}

/// Go `loadedKernelXDPPluginProgram`: a hook's XDP program, its
/// tc_fallback and its tc_egress program (from the same collection).
#[derive(Debug, Clone)]
pub struct LoadedKernelXDPPluginProgram {
    pub plan: KernelXDPPluginHookPlan,
    pub prog: Option<PluginProgramHandle>,
    pub tc_prog: Option<PluginProgramHandle>,
    pub egress_prog: Option<PluginProgramHandle>,
}

/// The fields of Go's `kernelXDPPluginPipelineRuntime` that `mu` guards.
#[derive(Debug, Default)]
pub struct XdpPluginState {
    pub dispatcher: Option<Arc<Collection>>,
    pub attachments: Vec<XdpAttachment>,
    /// The hooks' tc programs where native XDP is missing, and their
    /// tc_egress programs.
    pub tc_fallbacks: Vec<KernelXDPPluginTCFallback>,
    pub program_id: u32,
    pub loaded: Vec<LoadedPluginObjectRef>,
    pub desired: Vec<KernelXDPPluginDesiredPlugin>,
    pub fingerprint: String,
    pub active_bank: u32,
    pub snapshot: PluginRuntimeSnapshot,
    /// The states of the running chain, without the error of an update that
    /// failed since (not in Go).
    pub applied: PluginRuntimeSnapshot,
    pub orphan_checked: bool,
    /// A predecessor dispatcher left attached by a hot restart. It keeps
    /// running the old chain until this process replaces it in place.
    pub handoff: Option<KernelHotRestartMetadata>,
    /// This process left its own dispatcher attached for a successor and
    /// must not touch it again before exit.
    pub handed_off: bool,
    pub predecessor_log: String,
}

/// Go `kernelXDPPluginPipelineRuntime`.
#[derive(Debug, Default)]
pub struct KernelXDPPluginPipelineRuntime {
    pub cfg: Option<Arc<Config>>,
    pub state: Mutex<XdpPluginState>,
}

/// Go `newKernelXDPPluginPipelineRuntime`.
pub fn new_kernel_xdp_plugin_pipeline_runtime(cfg: Option<Arc<Config>>) -> KernelXDPPluginPipelineRuntime {
    KernelXDPPluginPipelineRuntime { cfg, state: Mutex::new(XdpPluginState::default()) }
}

impl KernelXDPPluginPipelineRuntime {
    /// Go `enabled`.
    pub fn enabled(&self) -> bool {
        self.cfg.as_ref().is_some_and(|cfg| cfg.plugins_enabled() && cfg.plugins_dataplane_enabled())
    }

    fn allow_generic(&self) -> bool {
        self.cfg.as_ref().map(|cfg| cfg.xdp_generic_enabled()).unwrap_or(true)
    }

    /// Go `Reconcile`.
    pub fn reconcile(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
        self.reconcile_with(catalog, &plugin_hook_link)
    }

    /// [`Self::reconcile`] with the interface lookup given, as for
    /// [`build_kernel_xdp_plugin_desired_with`]. An interface that is gone
    /// by the time the dispatcher is to go on it does not keep the others
    /// from the update (not in Go): the pass starts over without it.
    pub fn reconcile_with(&self, catalog: &PluginCatalog, lookup: &dyn Fn(&str) -> Result<(i64, String)>) -> PluginRuntimeSnapshot {
        let mut st = self.state.lock();
        for _ in 0..KERNEL_XDP_PLUGIN_GONE_INTERFACE_RETRIES {
            if let Some(snapshot) = self.reconcile_locked(&mut st, catalog, lookup, true) {
                return snapshot;
            }
        }
        self.reconcile_locked(&mut st, catalog, lookup, false).unwrap_or_default()
    }

    /// One pass; None when it is worth another one, which only a pass that
    /// `may_retry` says.
    fn reconcile_locked(
        &self,
        st: &mut XdpPluginState,
        catalog: &PluginCatalog,
        lookup: &dyn Fn(&str) -> Result<(i64, String)>,
        may_retry: bool,
    ) -> Option<PluginRuntimeSnapshot> {
        if st.handed_off {
            return Some(clone_plugin_runtime_snapshot(&st.snapshot));
        }
        if !self.enabled() {
            st.release_predecessor_locked();
            if let Err(err) = st.cleanup_locked() {
                log::printf!("xdp plugin pipeline cleanup while disabled: {err:#}");
            }
            st.snapshot = kernel_plugin_pipeline_manifest_only_snapshot(catalog);
            return Some(clone_plugin_runtime_snapshot(&st.snapshot));
        }

        let (desired, mut states) = build_kernel_xdp_plugin_desired_with(catalog, lookup);
        if let Some(preserved) = st.preserve_catalog_failure_locked(catalog, &desired, &states) {
            st.snapshot = preserved;
            return Some(clone_plugin_runtime_snapshot(&st.snapshot));
        }
        let fingerprint = kernel_xdp_plugin_fingerprint(&desired, &states);
        if fingerprint == st.fingerprint && st.dispatcher.is_some() && st.attachments_healthy_locked(&desired) {
            refresh_plugin_object_versions(&mut st.loaded, &plugin_versions(desired.iter().map(|item| &item.plugin)));
            st.snapshot = clone_plugin_runtime_snapshot(&st.applied);
            let mut snapshot = clone_plugin_runtime_snapshot(&st.snapshot);
            if let Some(dispatcher) = st.dispatcher.as_ref() {
                populate_kernel_xdp_plugin_metrics(&mut snapshot, dispatcher.maps.get(KERNEL_XDP_PLUGIN_METRICS_MAP_NAME));
            }
            return Some(snapshot);
        }

        if desired.is_empty() {
            st.release_predecessor_locked();
            if let Err(err) = st.cleanup_locked() {
                let message = format!("{err:#}");
                for state in states.values_mut() {
                    state.error = join_plugin_runtime_text(&[&state.error, &message]);
                    state.reason = join_plugin_runtime_text(&[&state.reason, "xdp plugin pipeline cleanup failed"]);
                }
            }
            st.fingerprint = fingerprint;
            st.snapshot = complete_kernel_plugin_snapshot(catalog, states);
            return Some(clone_plugin_runtime_snapshot(&st.snapshot));
        }

        if !st.orphan_checked {
            if let Err(err) = st.recover_predecessor_locked() {
                st.snapshot = st.failure_snapshot(catalog, &desired, states, &err.context("recover xdp plugin runtime"));
                return Some(clone_plugin_runtime_snapshot(&st.snapshot));
            }
            st.orphan_checked = true;
        }

        let (dispatcher, created_dispatcher) = match st.dispatcher.clone() {
            Some(dispatcher) => (dispatcher, false),
            None => match load_kernel_xdp_plugin_dispatcher() {
                Ok(dispatcher) => (Arc::new(dispatcher), true),
                Err(err) => {
                    st.snapshot = st.failure_snapshot(catalog, &desired, states, &err);
                    return Some(clone_plugin_runtime_snapshot(&st.snapshot));
                }
            },
        };
        let pieces = match kernel_xdp_plugin_collection_pieces(Some(&dispatcher)) {
            Ok(pieces) => pieces,
            Err(err) => {
                st.snapshot = st.failure_snapshot(catalog, &desired, states, &err);
                return Some(clone_plugin_runtime_snapshot(&st.snapshot));
            }
        };

        let (loaded, programs, load_states, load_err) = st.load_programs_locked(&desired, &pieces);
        states.extend(load_states);
        if let Some(err) = load_err {
            drop(programs);
            drop(loaded);
            st.snapshot = st.failure_snapshot(catalog, &desired, states, &err);
            return Some(clone_plugin_runtime_snapshot(&st.snapshot));
        }

        let desired_if_indexes = collect_kernel_xdp_plugin_interfaces(&programs);
        let program_id = kernel_program_id(Some(pieces.dispatcher));

        // Nothing reaches a freshly loaded dispatcher yet, so fill its chain
        // before attaching it. The first packet it sees, including one taken
        // over from a hot-restart predecessor, then already runs the
        // complete chain.
        let mut bank = 0u32;
        let mut installed = false;
        if created_dispatcher {
            match install_kernel_xdp_plugin_programs(&pieces, &programs, &BTreeMap::new()) {
                Ok(next) => bank = next,
                Err(err) => {
                    st.snapshot = st.failure_snapshot(catalog, &desired, states, &err);
                    return Some(clone_plugin_runtime_snapshot(&st.snapshot));
                }
            }
            installed = true;
        }

        let mut handoff = match st.open_handoff_locked() {
            Ok(handoff) => handoff,
            Err(err) => {
                st.snapshot = st.failure_snapshot(catalog, &desired, states, &err);
                return Some(clone_plugin_runtime_snapshot(&st.snapshot));
            }
        };

        let fallback_candidates = if self.cfg.as_ref().is_some_and(|cfg| cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_XDP_PLUGIN_NO_TC_FALLBACK)) {
            BTreeMap::new()
        } else {
            kernel_xdp_plugin_tc_fallback_candidates(&programs)
        };
        let attached = st.reconcile_attachments_locked(&desired_if_indexes, pieces.dispatcher, program_id, handoff.as_mut(), &fallback_candidates, self.allow_generic());
        let (new_attachments, added_attachments, adopted_attachments, mut fallback_plans, mut result) = attached;
        let mut new_fallbacks = Vec::new();
        let mut added_fallbacks = Vec::new();
        if result.is_ok() {
            // Egress positions go in with the ingress ones: a hook that keeps
            // state about what leaves (a firewall's connections) must never
            // run at ingress without them.
            fallback_plans.extend(kernel_xdp_plugin_tc_egress_plans(&programs));
            let tcx = crate::kernel_plugin_xdp_tc_fallback_linux::kernel_xdp_plugin_tc_fallback_use_tcx(self.cfg.as_deref());
            let (next, added, err) = st.reconcile_tc_fallbacks_locked(&fallback_plans, handoff.as_mut(), tcx);
            new_fallbacks = next;
            added_fallbacks = added;
            if let Err(err) = err {
                let (_, detach_err) = detach_kernel_xdp_plugin_tc_fallbacks(&added_fallbacks);
                result = Err(join_errors(Some(err), [detach_err.err()]));
            }
        }
        if let Err(err) = result {
            let restore_err = handoff.as_mut().map(|h| h.restore(&adopted_attachments, pieces.dispatcher)).unwrap_or(Ok(()));
            let detach_err = st.rollback_added_attachments_locked(&added_attachments, program_id, &dispatcher, created_dispatcher);
            let rolled_back = restore_err.is_ok() && detach_err.is_ok();
            let err = join_errors(Some(err), [restore_err.err(), detach_err.err()]);
            drop(loaded);
            drop(handoff);
            if may_retry && rolled_back && desired_if_indexes.iter().any(|ifindex| crate::kernel_flow_purge_retry_linux::kernel_link_index_gone(*ifindex)) {
                log::printf!("xdp plugin pipeline: an interface went away before its hooks were attached, starting over without it: {err:#}");
                return None;
            }
            st.snapshot = st.failure_snapshot(catalog, &desired, states, &err);
            return Some(clone_plugin_runtime_snapshot(&st.snapshot));
        }

        // Hooks that run their tc fallback on an interface where the
        // dispatcher also runs leave its mask there. A fresh dispatcher ran
        // them as well until now: the tc positions went in first, so they
        // ran twice for a moment but were never skipped.
        let exclude = kernel_xdp_plugin_tc_fallback_exclusions(&new_attachments, &new_fallbacks);
        if !installed || !exclude.is_empty() {
            match install_kernel_xdp_plugin_programs(&pieces, &programs, &exclude) {
                Ok(next) => bank = next,
                Err(err) => {
                    let (_, fallback_err) = detach_kernel_xdp_plugin_tc_fallbacks(&added_fallbacks);
                    let detach_err = st.rollback_added_attachments_locked(&added_attachments, program_id, &dispatcher, created_dispatcher);
                    let err = join_errors(Some(err), [fallback_err.err(), detach_err.err()]);
                    drop(loaded);
                    drop(handoff);
                    st.snapshot = st.failure_snapshot(catalog, &desired, states, &err);
                    return Some(clone_plugin_runtime_snapshot(&st.snapshot));
                }
            }
        }
        if let Some(mut handoff) = handoff.take() {
            if let Err(err) = handoff.finish() {
                log::printf!("xdp plugin pipeline hot restart: {err:#}");
            }
            st.handoff = None;
        }

        let attachments_by_plugin = kernel_xdp_plugin_attachment_states(&programs, bank, &new_attachments, &new_fallbacks);
        for item in &desired {
            let attachments = sorted_plugin_attachment_states(attachments_by_plugin.get(item.plugin.id()).map(Vec::as_slice).unwrap_or(&[]));
            states.insert(
                item.plugin.id().to_string(),
                PluginRuntimeState {
                    mode: PLUGIN_RUNTIME_MODE_DATAPLANE.to_string(),
                    attachable: true,
                    attached: !attachments.is_empty(),
                    attachment_count: attachments.len() as i64,
                    attachments,
                    reason: item.warnings.join("; "),
                    ..Default::default()
                },
            );
        }
        drop(programs);

        let old_loaded = std::mem::replace(&mut st.loaded, loaded);
        let old_attachments = std::mem::replace(&mut st.attachments, new_attachments.clone());
        let old_fallbacks = std::mem::replace(&mut st.tc_fallbacks, new_fallbacks.clone());
        let old_bank = st.active_bank;
        st.dispatcher = Some(dispatcher.clone());
        st.desired = desired.clone();
        st.program_id = program_id;
        st.active_bank = bank;
        st.fingerprint = fingerprint;
        st.snapshot = complete_kernel_plugin_snapshot(catalog, states.clone());
        st.applied = clone_plugin_runtime_snapshot(&st.snapshot);

        if !old_loaded.is_empty() || old_bank != bank {
            std::thread::sleep(KERNEL_PLUGIN_PIPELINE_UPDATE_GRACE);
        }
        if old_bank != bank {
            if let Err(err) = clear_kernel_xdp_plugin_bank(&pieces, old_bank) {
                log::printf!("xdp plugin pipeline cleanup inactive bank {old_bank}: {err:#}");
            }
        }
        drop(old_loaded);
        let (pending, detach_err) = detach_stale_owned_xdp_plugin_attachments(&old_attachments, &new_attachments, program_id);
        st.attachments.extend(pending);
        let (pending_fallbacks, fallback_err) = detach_stale_kernel_xdp_plugin_tc_fallbacks(&old_fallbacks, &new_fallbacks);
        st.tc_fallbacks.extend(pending_fallbacks);
        if detach_err.is_err() || fallback_err.is_err() {
            let err = join_errors(None, [detach_err.err(), fallback_err.err()]);
            st.fingerprint = String::new();
            st.snapshot = st.failure_snapshot(catalog, &desired, states, &err);
        }
        if let Err(err) = write_xdp_plugin_runtime_metadata(&st.attachments, &st.tc_fallbacks, program_id) {
            log::printf!("xdp plugin pipeline metadata: {err:#}");
        }

        let mut snapshot = clone_plugin_runtime_snapshot(&st.snapshot);
        populate_kernel_xdp_plugin_metrics(&mut snapshot, Some(pieces.metrics));
        Some(snapshot)
    }

    /// Go `Snapshot`.
    pub fn snapshot(&self) -> PluginRuntimeSnapshot {
        let st = self.state.lock();
        let mut snapshot = clone_plugin_runtime_snapshot(&st.snapshot);
        if let Some(dispatcher) = st.dispatcher.as_ref() {
            populate_kernel_xdp_plugin_metrics(&mut snapshot, dispatcher.maps.get(KERNEL_XDP_PLUGIN_METRICS_MAP_NAME));
        }
        snapshot
    }

    /// Go `Close`: hands the dispatcher off for a hot restart when one is
    /// requested and possible, else detaches everything.
    pub fn close(&self) -> Result<()> {
        let mut st = self.state.lock();
        if st.handed_off || st.prepare_hot_restart_locked() {
            return Ok(());
        }
        st.cleanup_locked()
    }

    /// Go `Maintain`.
    pub fn maintain(&self) -> Result<()> {
        let mut st = self.state.lock();
        if st.handed_off {
            return Ok(());
        }
        if !self.enabled() {
            // A disabled plugin system never reconciles a catalog, so release
            // a predecessor's dispatcher here instead of leaving it attached.
            st.release_predecessor_locked();
            return Ok(());
        }
        if st.dispatcher.is_none() || st.desired.is_empty() {
            return Ok(());
        }
        let desired = st.desired.clone();
        if !st.attachments_healthy_locked(&desired) {
            return Err(anyhow!("xdp plugin dispatcher attachment disappeared; awaiting dataplane reconcile"));
        }
        Ok(())
    }

    /// Where the hooks run (not in Go): on the interfaces whose dispatcher or
    /// tc position is still there.
    pub fn hook_links(&self) -> crate::kernel_runtime::PluginHookLinks {
        let mut links = crate::kernel_runtime::PluginHookLinks::default();
        let mut hooks: Vec<(Vec<String>, Vec<u32>)> = Vec::new();
        let (attachments, program_id, tc_fallbacks) = {
            let st = self.state.lock();
            if st.handed_off || st.dispatcher.is_none() {
                return links;
            }
            for item in &st.desired {
                hooks.extend(item.hooks.iter().map(|hook| (hook.interfaces.to_vec(), hook.interface_indexes.to_vec())));
                hooks.push((item.waiting.clone(), Vec::new()));
            }
            (st.attachments.clone(), st.program_id, kernel_xdp_plugin_tc_fallback_interfaces(&st.tc_fallbacks))
        };
        let present = |index: i64| {
            tc_fallbacks.contains(&index) || attachments.iter().any(|att| att.ifindex == index && xdp_attachment_exists(att, program_id))
        };
        for (names, indexes) in &hooks {
            links.add(names, |index| indexes.contains(&(index as u32)) && present(index), plugin_hook_link_index);
        }
        links
    }

    /// Go `pluginObjectRefs` (plugin_map_handoff_linux.go).
    pub fn plugin_object_refs(&self) -> Vec<LoadedPluginObjectRef> {
        self.state.lock().loaded.clone()
    }
}

impl crate::plugin_state_map_migration::PluginEBPFStateMigrationRuntime for KernelXDPPluginPipelineRuntime {
    /// Go `PendingPluginEBPFStateMigrations` (plugin_state_map_migration_linux.go).
    fn pending_plugin_ebpf_state_migrations(&self) -> Vec<PluginEBPFStateMigration> {
        pending_plugin_ebpf_state_migrations(&self.state.lock().loaded)
    }
    /// Go `CompletePluginEBPFStateMigrations`.
    fn complete_plugin_ebpf_state_migrations(&self, completed: &[PluginEBPFStateMigration]) {
        complete_plugin_ebpf_state_migrations(&mut self.state.lock().loaded, completed)
    }
}

/// Go's `errors.Join` of an error and others (nils dropped): one error
/// whose text joins the parts with newlines.
pub fn join_errors(first: Option<anyhow::Error>, rest: impl IntoIterator<Item = Option<anyhow::Error>>) -> anyhow::Error {
    let parts: Vec<String> = first.into_iter().chain(rest.into_iter().flatten()).map(|err| format!("{err:#}")).collect();
    anyhow!("{}", parts.join("\n"))
}

/// Go `errors.Join(errs...)` as a result: Ok when every part is nil.
pub fn join_error_list(errs: Vec<anyhow::Error>) -> Result<()> {
    if errs.is_empty() {
        return Ok(());
    }
    Err(join_errors(None, errs.into_iter().map(Some)))
}

impl XdpPluginState {
    /// Go `failureSnapshot`: keeps the previous chain's states (with the
    /// error) when the update has the same hook topology, else clears the
    /// previous chain and fails every desired plugin.
    fn failure_snapshot(
        &mut self,
        catalog: &PluginCatalog,
        desired: &[KernelXDPPluginDesiredPlugin],
        mut states: BTreeMap<String, PluginRuntimeState>,
        failure: &anyhow::Error,
    ) -> PluginRuntimeSnapshot {
        let mut message = format!("{failure:#}");
        if message.is_empty() {
            message = "xdp plugin pipeline failed".to_string();
        }
        let has_snapshot = self.applied.plugins.as_ref().is_some_and(|plugins| !plugins.is_empty());
        if self.dispatcher.is_some() && !self.loaded.is_empty() && has_snapshot && kernel_xdp_plugin_can_preserve_desired(&self.desired, desired) {
            let mut preserved = clone_plugin_runtime_snapshot(&self.applied);
            let plugins = snapshot_plugins_mut(&mut preserved);
            for item in desired {
                let state = plugins.entry(item.plugin.id().to_string()).or_default();
                state.reason = join_plugin_runtime_text(&[&state.reason, "xdp plugin update failed; previous chain preserved"]);
                state.error = join_plugin_runtime_text(&[&state.error, &message]);
            }
            return preserved;
        }
        if self.dispatcher.is_some() || !self.loaded.is_empty() || !self.attachments.is_empty() {
            if let Err(err) = self.cleanup_locked() {
                message = join_plugin_runtime_text(&[&message, &format!("clear incompatible previous xdp plugin chain: {err:#}")]);
            }
        }
        for item in desired {
            let mut state = plugin_runtime_error_state(&message);
            state.reason = "xdp plugin pipeline failed".to_string();
            states.insert(item.plugin.id().to_string(), state);
        }
        complete_kernel_plugin_snapshot(catalog, states)
    }

    /// Go `preserveCatalogFailureLocked`: a catalog reload that broke a
    /// running plugin keeps the previous chain, with the error.
    fn preserve_catalog_failure_locked(
        &self,
        catalog: &PluginCatalog,
        desired: &[KernelXDPPluginDesiredPlugin],
        states: &BTreeMap<String, PluginRuntimeState>,
    ) -> Option<PluginRuntimeSnapshot> {
        if self.loaded.is_empty() || self.desired.is_empty() || self.applied.plugins.as_ref().is_none_or(|plugins| plugins.is_empty()) {
            return None;
        }
        let desired_ids: BTreeSet<&str> = desired.iter().map(|item| item.plugin.id()).collect();
        let catalog_by_id: BTreeMap<&str, &LoadedPlugin> = catalog.plugins.iter().map(|plugin| (plugin.id(), plugin)).collect();
        let mut failures: BTreeMap<String, String> = BTreeMap::new();
        for old in &self.desired {
            let plugin = catalog_by_id.get(old.plugin.id())?;
            if plugin.status == PLUGIN_STATUS_DISABLED {
                return None;
            }
            if desired_ids.contains(old.plugin.id()) {
                continue;
            }
            if let Some(state) = states.get(old.plugin.id()).filter(|state| !state.error.is_empty()) {
                failures.insert(old.plugin.id().to_string(), state.error.clone());
                continue;
            }
            if plugin.status == PLUGIN_STATUS_ERROR {
                let mut message = go_trim_space(&plugin.error).to_string();
                if message.is_empty() {
                    message = "plugin catalog reload failed".to_string();
                }
                failures.insert(old.plugin.id().to_string(), message);
                continue;
            }
            return None;
        }
        if failures.is_empty() {
            return None;
        }
        let mut preserved = clone_plugin_runtime_snapshot(&self.applied);
        let plugins = snapshot_plugins_mut(&mut preserved);
        for (plugin_id, message) in failures {
            let state = plugins.entry(plugin_id).or_default();
            state.reason = join_plugin_runtime_text(&[&state.reason, "xdp plugin catalog update failed; previous chain preserved"]);
            state.error = join_plugin_runtime_text(&[&state.error, &message]);
        }
        Some(preserved)
    }

    /// Go `loadProgramsLocked`: each hook's programs, each object loaded
    /// once per plugin and path (with the previous generation's maps), in
    /// hook order.
    #[allow(clippy::type_complexity)]
    fn load_programs_locked(
        &self,
        desired: &[KernelXDPPluginDesiredPlugin],
        pieces: &KernelXDPPluginPieces<'_>,
    ) -> (Vec<LoadedPluginObjectRef>, Vec<LoadedKernelXDPPluginProgram>, BTreeMap<String, PluginRuntimeState>, Option<anyhow::Error>) {
        let states = BTreeMap::new();
        let mut plans: Vec<KernelXDPPluginHookPlan> = desired.iter().flat_map(|item| item.hooks.iter().cloned()).collect();
        plans.sort_by(kernel_xdp_plugin_hook_cmp);
        if plans.len() > KERNEL_XDP_PLUGIN_MAX_HOOKS as usize {
            return (Vec::new(), Vec::new(), states, Some(anyhow!("too many xdp plugin hooks: {} > {KERNEL_XDP_PLUGIN_MAX_HOOKS}", plans.len())));
        }
        let mut cache: BTreeMap<String, LoadedPluginObject> = BTreeMap::new();
        let mut refs = Vec::with_capacity(plans.len());
        let mut ref_seen: BTreeSet<String> = BTreeSet::new();
        let mut programs = Vec::with_capacity(plans.len());
        let versions = plugin_versions(desired.iter().map(|item| &item.plugin));
        for plan in plans {
            let plugin_version = versions.get(plan.plugin_id.as_str()).copied().unwrap_or_default();
            let cache_key = format!("{}\x00{}", plan.plugin_id, plan.object_path);
            let object = match cache.get(&cache_key) {
                Some(object) => object.clone(),
                None => {
                    let (previous, unchanged) = previous_kernel_xdp_plugin_object(&self.loaded, &plan);
                    let candidate = PluginObjectCandidate {
                        plugin_id: &plan.plugin_id,
                        object_id: &plan.object_id,
                        plugin_version,
                        state_maps: &plan.object_state_maps,
                    };
                    let loaded = load_plugin_object_with_handoff(&candidate, previous, unchanged, &mut |previous, unchanged| {
                        load_kernel_xdp_plugin_object(&plan, pieces, previous, unchanged)
                    });
                    match loaded {
                        Ok(object) => {
                            cache.insert(cache_key, object.clone());
                            object
                        }
                        Err(err) => {
                            cleanup_loaded_plugin_object_cache(&mut cache);
                            return (Vec::new(), Vec::new(), states, Some(anyhow!("load plugin {} object {}: {err:#}", plan.plugin_id, plan.object_id)));
                        }
                    }
                }
            };
            let prog = match plugin_program_for_attach(&object, &plan.program_section, &plan.program_ref) {
                Ok(prog) => prog,
                Err(err) => {
                    cleanup_loaded_plugin_object_cache(&mut cache);
                    return (Vec::new(), Vec::new(), states, Some(anyhow!("load plugin {} hook {}: {err:#}", plan.plugin_id, plan.hook_id)));
                }
            };
            let mut loaded_program = LoadedKernelXDPPluginProgram { plan: plan.clone(), prog: Some(prog), tc_prog: None, egress_prog: None };
            if !plan.tc_fallback_ref.is_empty() {
                match plugin_program_for_attach(&object, &plan.tc_fallback_sect, &plan.tc_fallback_ref) {
                    Ok(prog) => loaded_program.tc_prog = Some(prog),
                    Err(err) => {
                        cleanup_loaded_plugin_object_cache(&mut cache);
                        return (Vec::new(), Vec::new(), states, Some(anyhow!("load plugin {} hook {} tc fallback: {err:#}", plan.plugin_id, plan.hook_id)));
                    }
                }
            }
            if !plan.tc_egress_ref.is_empty() {
                match plugin_program_for_attach(&object, &plan.tc_egress_sect, &plan.tc_egress_ref) {
                    Ok(prog) => loaded_program.egress_prog = Some(prog),
                    Err(err) => {
                        cleanup_loaded_plugin_object_cache(&mut cache);
                        return (
                            Vec::new(),
                            Vec::new(),
                            states,
                            Some(anyhow!("load plugin {} hook {} tc egress program: {err:#}", plan.plugin_id, plan.hook_id)),
                        );
                    }
                }
            }
            programs.push(loaded_program);
            let ref_key = format!("{}\x00{}\x00{}", plan.plugin_id, plan.object_id, plan.object_path);
            if ref_seen.insert(ref_key) {
                refs.push(LoadedPluginObjectRef {
                    plugin_id: plan.plugin_id.clone(),
                    plugin_version: plugin_version.to_string(),
                    stepped_back_from: plugin_object_stepped_back_from(plugin_version, previous_kernel_xdp_plugin_object(&self.loaded, &plan).0),
                    object_id: plan.object_id.clone(),
                    object_path: plan.object_path.clone(),
                    object_sha256: plan.object_sha256.clone(),
                    state_maps: plan.object_state_maps.clone(),
                    idle_maps: plan.idle_maps.clone(),
                    migrations: object.migrations.clone(),
                    spec: Some(object.spec.clone()),
                    coll: object.coll.clone(),
                });
            }
        }
        (refs, programs, states, None)
    }

    /// Go `reconcileAttachmentsLocked`: every attachment of the dispatcher,
    /// the ones it attached from scratch, the ones it took over from a
    /// hot-restart predecessor, the tc fallbacks to run, and the result.
    /// Callers roll back the second set by detaching and the third by
    /// restoring the predecessor.
    ///
    /// An interface whose hooks all have a tc fallback tries driver mode
    /// only and runs every hook at TC where that fails; one that already
    /// runs them there keeps them without a new attempt. One with a split
    /// (hooks without a fallback first, then hooks with one) tries driver
    /// mode and then generic mode as usual; in generic mode the tail of the
    /// chain runs at TC instead, beside the dispatcher.
    #[allow(clippy::type_complexity)]
    fn reconcile_attachments_locked(
        &self,
        desired: &[i64],
        prog: &Program,
        program_id: u32,
        mut handoff: Option<&mut KernelXDPPluginHandoff>,
        fallbacks: &BTreeMap<i64, KernelXDPPluginTCFallbackSplit>,
        allow_generic: bool,
    ) -> (Vec<XdpAttachment>, Vec<XdpAttachment>, Vec<XdpAttachment>, Vec<KernelXDPPluginTCFallbackPlan>, Result<()>) {
        let old_by_index: BTreeMap<i64, XdpAttachment> = self.attachments.iter().map(|att| (att.ifindex, *att)).collect();
        let running_fallbacks = kernel_xdp_plugin_tc_fallback_interfaces(&self.tc_fallbacks);
        let mut result: Vec<XdpAttachment> = Vec::with_capacity(desired.len());
        let mut added: Vec<XdpAttachment> = Vec::with_capacity(desired.len());
        let mut adopted: Vec<XdpAttachment> = Vec::new();
        let mut tc: Vec<KernelXDPPluginTCFallbackPlan> = Vec::new();
        let run_at_tc = |tc: &mut Vec<KernelXDPPluginTCFallbackPlan>, ifindex: i64| {
            tc.push(KernelXDPPluginTCFallbackPlan {
                ifindex,
                egress: false,
                programs: fallbacks.get(&ifindex).map(|split| split.tc.clone()).unwrap_or_default(),
            });
        };
        // A dispatcher in generic mode leaves a split's tail to the tc
        // fallbacks.
        let settle = |result: &mut Vec<XdpAttachment>, tc: &mut Vec<KernelXDPPluginTCFallbackPlan>, att: XdpAttachment| {
            result.push(att);
            if fallbacks.get(&att.ifindex).is_some_and(|split| split.in_xdp > 0) && att.flags == XDP_FLAGS_SKB_MODE {
                run_at_tc(tc, att.ifindex);
            }
        };
        for &ifindex in desired {
            let split = fallbacks.get(&ifindex);
            let only_tc = split.is_some_and(|split| split.in_xdp == 0);
            let interface_generic = allow_generic && !only_tc;
            if let Some(old) = old_by_index.get(&ifindex) {
                if xdp_attachment_exists(old, self.program_id) && (interface_generic || old.flags != XDP_FLAGS_SKB_MODE) {
                    settle(&mut result, &mut tc, *old);
                    continue;
                }
            }
            if running_fallbacks.contains(&ifindex) && only_tc {
                run_at_tc(&mut tc, ifindex);
                continue;
            }
            // A predecessor's generic dispatcher on such an interface keeps
            // running until the tc fallbacks are in place; finish detaches it
            // then.
            let predecessor_flags = handoff.as_deref().and_then(|h| h.predecessor_flags(ifindex));
            if !(predecessor_flags.is_some() && only_tc && predecessor_flags == Some(XDP_FLAGS_SKB_MODE)) {
                if let Some(h) = handoff.as_deref_mut() {
                    match h.adopt(ifindex, prog, interface_generic) {
                        Err(err) => {
                            let err = anyhow!("take over xdp plugin dispatcher on {}: {err:#}", xdp_interface_label(ifindex));
                            return (result, added, adopted, tc, Err(err));
                        }
                        Ok(Some(att)) => {
                            settle(&mut result, &mut tc, att);
                            adopted.push(att);
                            continue;
                        }
                        Ok(None) => {}
                    }
                }
            }
            match attach_kernel_xdp_plugin_dispatcher(ifindex, Some(prog), interface_generic) {
                Ok(att) => {
                    settle(&mut result, &mut tc, att);
                    added.push(att);
                }
                Err(err) => {
                    if only_tc {
                        log::printf!(
                            "xdp plugin pipeline: {} has no native XDP ({err:#}); running the hooks' tc fallbacks ahead of the core",
                            xdp_interface_label(ifindex)
                        );
                        run_at_tc(&mut tc, ifindex);
                        continue;
                    }
                    let err = anyhow!("attach xdp plugin dispatcher on {}: {err:#}", xdp_interface_label(ifindex));
                    return (result, added, adopted, tc, Err(err));
                }
            }
        }
        if (result.is_empty() && tc.is_empty()) || program_id == 0 {
            return (result, added, adopted, tc, Err(anyhow!("xdp plugin dispatcher did not establish a verifiable attachment")));
        }
        (result, added, adopted, tc, Ok(()))
    }

    /// Go `attachmentsHealthyLocked`: every desired interface is served by
    /// a live dispatcher attachment or its tc fallbacks, and every egress
    /// position is in place.
    pub(crate) fn attachments_healthy_locked(&self, desired: &[KernelXDPPluginDesiredPlugin]) -> bool {
        let wanted: BTreeSet<i64> =
            desired.iter().flat_map(|plugin| plugin.hooks.iter()).flat_map(|hook| hook.interface_indexes.iter()).map(|ifindex| *ifindex as i64).collect();
        if self.program_id == 0 {
            return false;
        }
        let mut covered = kernel_xdp_plugin_tc_fallback_interfaces(&self.tc_fallbacks);
        covered.extend(self.attachments.iter().map(|att| att.ifindex));
        if covered != wanted {
            return false;
        }
        if !self.attachments.iter().all(|att| xdp_attachment_exists(att, self.program_id)) {
            return false;
        }
        if kernel_xdp_plugin_tc_egress_count(&self.tc_fallbacks) != kernel_xdp_plugin_tc_egress_expected(desired) {
            return false;
        }
        kernel_xdp_plugin_tc_fallbacks_present(&self.tc_fallbacks)
    }

    /// Go `cleanupLocked`: switches the dispatcher to an empty chain,
    /// detaches every attachment and tc position, and closes everything.
    pub fn cleanup_locked(&mut self) -> Result<()> {
        let mut failures: Vec<String> = Vec::new();
        // Runtime metadata on disk belongs to whoever attached a dispatcher.
        // With nothing of our own it may still describe a predecessor that
        // release_predecessor_locked could not recover, so leave it in place.
        let owned = self.dispatcher.is_some() || !self.attachments.is_empty() || !self.tc_fallbacks.is_empty() || !self.loaded.is_empty();
        if let Some(dispatcher) = self.dispatcher.clone() {
            match kernel_xdp_plugin_collection_pieces(Some(&dispatcher)) {
                Err(err) => failures.push(format!("{err:#}")),
                Ok(pieces) => {
                    match pieces.config.lookup::<u32, KernelXDPPluginConfig>(&0) {
                        Err(err) => failures.push(format!("lookup xdp plugin config: {err}")),
                        Ok(current) => {
                            let empty = KernelXDPPluginConfig {
                                active_bank: (current.active_bank & 1) ^ 1,
                                generation: current.generation.wrapping_add(1),
                                ..Default::default()
                            };
                            match sync_kernel_xdp_plugin_config(Some(pieces.config), empty) {
                                Err(err) => failures.push(format!("disable xdp plugin chain: {err:#}")),
                                Ok(()) if current.count > 0 => std::thread::sleep(KERNEL_PLUGIN_PIPELINE_UPDATE_GRACE),
                                Ok(()) => {}
                            }
                        }
                    }
                    for bank in 0..2u32 {
                        if let Err(err) = clear_kernel_xdp_plugin_bank(&pieces, bank) {
                            failures.push(format!("{err:#}"));
                        }
                    }
                }
            }
        }
        let (pending_fallbacks, fallback_err) = detach_kernel_xdp_plugin_tc_fallbacks(&self.tc_fallbacks);
        self.tc_fallbacks = pending_fallbacks;
        let (pending, detach_err) = detach_owned_xdp_plugin_attachments(&self.attachments, self.program_id);
        self.attachments = pending.clone();
        if fallback_err.is_err() || detach_err.is_err() {
            failures.push(format!("{:#}", join_errors(None, [fallback_err.err(), detach_err.err()])));
            if let Err(err) = write_xdp_plugin_runtime_metadata(&pending, &self.tc_fallbacks, self.program_id) {
                failures.push(format!("{err:#}"));
            }
            self.fingerprint = String::new();
            return Err(anyhow!("{}", failures.join("; ")));
        }
        self.loaded = Vec::new();
        self.dispatcher = None;
        if owned {
            clear_kernel_runtime_metadata(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE);
        }
        self.attachments = Vec::new();
        self.tc_fallbacks = Vec::new();
        self.program_id = 0;
        self.desired = Vec::new();
        self.fingerprint = String::new();
        self.active_bank = 0;
        self.snapshot = PluginRuntimeSnapshot::default();
        self.applied = PluginRuntimeSnapshot::default();
        if !failures.is_empty() {
            return Err(anyhow!("{}", failures.join("; ")));
        }
        Ok(())
    }

    /// Go `prepareHotRestartLocked`: leaves the dispatcher attached so the
    /// plugin chain keeps running while the service restarts. The successor
    /// swaps in its own dispatcher with XDP_FLAGS_REPLACE, so no packet
    /// skips the chain.
    fn prepare_hot_restart_locked(&mut self) -> bool {
        if !kernel_hot_restart_requested() || self.dispatcher.is_none() || (self.attachments.is_empty() && self.tc_fallbacks.is_empty()) || self.program_id == 0 {
            return false;
        }
        let release = kernel_release();
        if !kernel_supports_xdp_plugin_replace(&release) {
            log::printf!(
                "xdp plugin pipeline hot restart: kernel {} cannot replace an xdp program atomically; detaching the dispatcher instead",
                quote(&release)
            );
            return false;
        }
        let dispatcher = self.dispatcher.clone().expect("checked above");
        let pieces = match kernel_xdp_plugin_collection_pieces(Some(&dispatcher)) {
            Ok(pieces) => pieces,
            Err(err) => {
                log::printf!("xdp plugin pipeline hot restart: {err:#}; detaching the dispatcher instead");
                return false;
            }
        };
        clear_kernel_hot_restart_state(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE);
        // The kernel empties a prog array once no fd or pin refers to it.
        // The pins keep the continuation and every plugin program in place
        // after this process exits.
        let pinned = (|| -> Result<()> {
            let mut chain = pieces.prog_chain.try_clone()?;
            let mut hooks = pieces.hooks.try_clone()?;
            veer_ebpf::hotrestart::pin_maps(
                KERNEL_XDP_PLUGIN_RUNTIME_ENGINE,
                &mut [(KERNEL_XDP_PLUGIN_PROGRAM_CHAIN_MAP_NAME, &mut chain), (KERNEL_XDP_PLUGIN_HOOKS_MAP_NAME, &mut hooks)],
            )?;
            Ok(())
        })();
        if let Err(err) = pinned {
            log::printf!("xdp plugin pipeline hot restart: pin plugin chain: {err:#}; detaching the dispatcher instead");
            clear_kernel_hot_restart_state(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE);
            return false;
        }
        if let Err(err) = pin_kernel_xdp_plugin_tc_fallbacks(&self.tc_fallbacks) {
            log::printf!("xdp plugin pipeline hot restart: {err:#}; detaching the dispatcher instead");
            clear_kernel_hot_restart_state(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE);
            return false;
        }
        let meta = KernelHotRestartMetadata {
            format_version: KERNEL_HOT_RESTART_METADATA_FORMAT_VERSION,
            engine: KERNEL_XDP_PLUGIN_RUNTIME_ENGINE.to_string(),
            xdp_attachments: self
                .attachments
                .iter()
                .map(|att| KernelHotRestartXDPAttachment { ifindex: att.ifindex, flags: att.flags as i64, program_id: self.program_id })
                .collect(),
            tc_attachments: GoSlice::from_vec(kernel_xdp_plugin_tc_fallback_metadata(&self.tc_fallbacks)),
            ..Default::default()
        };
        if let Err(err) = write_kernel_hot_restart_metadata(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE, &meta) {
            log::printf!("xdp plugin pipeline hot restart: write handoff metadata: {err:#}; detaching the dispatcher instead");
            clear_kernel_hot_restart_state(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE);
            return false;
        }
        log::printf!(
            "xdp plugin pipeline hot restart: leaving {} dispatcher attachment(s), {} tc fallback(s) and the plugin chain active for successor",
            self.attachments.len(),
            self.tc_fallbacks.len()
        );
        // The runtime metadata stays on disk on purpose: a successor that
        // predates the handoff then detaches this dispatcher as a crashed
        // owner's, which is the old cold behaviour. Collections stay open
        // until the process exits.
        self.handed_off = true;
        true
    }

    /// Go `recoverPredecessorLocked`: runs once before this process
    /// attaches its first dispatcher. A dispatcher left by a hot restart is
    /// kept for an in-place takeover; one left by a crashed owner is
    /// detached.
    fn recover_predecessor_locked(&mut self) -> Result<()> {
        if let Some(handoff) = read_xdp_plugin_hot_restart_handoff()? {
            // The predecessor kept its runtime metadata only for older
            // successors.
            clear_kernel_runtime_metadata(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE);
            self.handoff = Some(handoff);
            return Ok(());
        }
        cleanup_orphan_xdp_plugin_runtime_state()
    }

    /// Go `releasePredecessorLocked`: detaches whatever a predecessor left
    /// attached once this process is not going to run any XDP plugin hook
    /// itself.
    fn release_predecessor_locked(&mut self) {
        if !self.orphan_checked {
            if let Err(err) = self.recover_predecessor_locked() {
                self.log_predecessor_once(format!("xdp plugin pipeline: recover predecessor dispatcher: {err:#}"));
                return;
            }
            self.orphan_checked = true;
        }
        let Some(handoff) = self.handoff.clone() else { return };
        if let Err(err) = detach_xdp_plugin_handoff(&handoff) {
            self.log_predecessor_once(format!("xdp plugin pipeline hot restart: detach predecessor dispatcher: {err:#}"));
            return;
        }
        log::printf!(
            "xdp plugin pipeline hot restart: no xdp plugin hook remains; detached {} predecessor attachment(s)",
            handoff.xdp_attachments.len() + handoff.tc_attachments.len()
        );
        clear_kernel_hot_restart_state(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE);
        self.handoff = None;
    }

    /// Go `logPredecessorOnce`.
    fn log_predecessor_once(&mut self, message: String) {
        if message == self.predecessor_log {
            return;
        }
        log::output(&message);
        self.predecessor_log = message;
    }

    /// Go `openHandoffLocked`: the takeover state of the predecessor's
    /// dispatcher (its program held open), or `None` without a handoff.
    fn open_handoff_locked(&self) -> Result<Option<KernelXDPPluginHandoff>> {
        let Some(meta) = self.handoff.as_ref() else { return Ok(None) };
        let mut h = KernelXDPPluginHandoff::default();
        for item in meta.tc_attachments.iter() {
            if let Some(key) = kernel_xdp_plugin_tc_fallback_key_from_metadata(item) {
                h.tc_fallbacks.insert(key);
            }
        }
        let mut program_id = 0u32;
        for item in meta.xdp_attachments.iter() {
            h.by_index.insert(item.ifindex, item.clone());
            if program_id == 0 {
                program_id = item.program_id;
            }
        }
        if program_id == 0 {
            return Ok(Some(h));
        }
        match Program::from_id(program_id) {
            Ok(prog) => h.predecessor = Some(prog),
            // Every predecessor attachment is already gone.
            Err(err) if err.raw_os_error() == Some(libc_enoent()) => {}
            Err(err) => return Err(anyhow!("open predecessor xdp plugin dispatcher {program_id}: {err}")),
        }
        Ok(Some(h))
    }

    /// Go `rollbackAddedAttachmentsLocked`.
    fn rollback_added_attachments_locked(&mut self, added: &[XdpAttachment], program_id: u32, dispatcher: &Arc<Collection>, _created: bool) -> Result<()> {
        let (pending, err) = detach_owned_xdp_plugin_attachments(added, program_id);
        if !pending.is_empty() {
            self.dispatcher = Some(dispatcher.clone());
            self.program_id = program_id;
            self.attachments.extend(pending);
            self.fingerprint = String::new();
            let write = write_xdp_plugin_runtime_metadata(&self.attachments, &self.tc_fallbacks, program_id);
            return join_error_list(err.err().into_iter().chain(write.err()).collect());
        }
        // A created dispatcher closes with the caller's last reference.
        err
    }
}

/// `ENOENT` (Linux).
fn libc_enoent() -> i32 {
    2
}

const ENODEV: i32 = 19;
const EEXIST: i32 = 17;

/// Go `kernelXDPPluginCanPreserveDesired`: the same hooks in the same
/// places, so the previous chain is still what the catalog asks for.
///
/// Go wanted the same ifindexes too, and dropped the chain from every
/// interface when one that was made again could not be attached. The names
/// have to be the same, those that do not exist included: the previous
/// chain then runs only where the catalog wants it.
pub fn kernel_xdp_plugin_can_preserve_desired(current: &[KernelXDPPluginDesiredPlugin], next: &[KernelXDPPluginDesiredPlugin]) -> bool {
    let waiting = |desired: &[KernelXDPPluginDesiredPlugin]| -> BTreeSet<(String, String)> {
        desired.iter().flat_map(|item| item.waiting.iter().map(|name| (item.plugin.id().to_string(), name.clone()))).collect()
    };
    let (current_waiting, next_waiting) = (waiting(current), waiting(next));
    let names = |desired: &[KernelXDPPluginDesiredPlugin], waiting: &BTreeSet<(String, String)>| -> BTreeSet<(String, String)> {
        let hooks = desired.iter().flat_map(|item| item.hooks.iter());
        hooks.flat_map(|hook| hook.interfaces.iter().map(|name| (hook.plugin_id.clone(), name.clone()))).chain(waiting.iter().cloned()).collect()
    };
    if names(current, &current_waiting) != names(next, &next_waiting) {
        return false;
    }
    // Every interface of one hook is on the other, or does not exist there.
    let covers = |hook: &KernelXDPPluginHookPlan, other: &KernelXDPPluginHookPlan, waiting: &BTreeSet<(String, String)>| {
        other.interfaces.iter().all(|name| hook.interfaces.contains(name) || waiting.contains(&(hook.plugin_id.clone(), name.clone())))
    };
    let current_hooks = flatten_kernel_xdp_plugin_hooks(current);
    let next_hooks = flatten_kernel_xdp_plugin_hooks(next);
    if current_hooks.is_empty() || current_hooks.len() != next_hooks.len() {
        return false;
    }
    current_hooks.iter().zip(next_hooks.iter()).all(|(left, right)| {
        left.plugin_id == right.plugin_id
            && left.hook_id == right.hook_id
            && left.object_id == right.object_id
            && left.idle_maps == right.idle_maps
            && left.tc_fallback_ref == right.tc_fallback_ref
            && left.tc_egress_ref == right.tc_egress_ref
            && left.stage == right.stage
            && left.priority == right.priority
            && left.order == right.order
            && left.mode == right.mode
            && left.before == right.before
            && left.after == right.after
            && covers(left, right, &current_waiting)
            && covers(right, left, &next_waiting)
    })
}

/// Go `flattenKernelXDPPluginHooks`.
pub fn flatten_kernel_xdp_plugin_hooks(values: &[KernelXDPPluginDesiredPlugin]) -> Vec<KernelXDPPluginHookPlan> {
    let mut out: Vec<KernelXDPPluginHookPlan> = values.iter().flat_map(|item| item.hooks.iter().cloned()).collect();
    out.sort_by(kernel_xdp_plugin_hook_cmp);
    out
}

/// Go `completeKernelPluginSnapshot`: the manifest-only states with
/// `states` over them.
pub fn complete_kernel_plugin_snapshot(catalog: &PluginCatalog, states: BTreeMap<String, PluginRuntimeState>) -> PluginRuntimeSnapshot {
    let mut result = kernel_plugin_pipeline_manifest_only_snapshot(catalog);
    snapshot_plugins_mut(&mut result).extend(states);
    result
}

// ---- plans ----

/// Go `buildKernelXDPPluginDesired`: the XDP hooks of the active plugins,
/// ordered, and admitted by capacity. A plugin that does not fit is
/// rejected on its own; the rest are ordered again without it, since
/// their before/after constraints may name it.
pub fn build_kernel_xdp_plugin_desired(catalog: &PluginCatalog, _cfg: Option<&Config>) -> (Vec<KernelXDPPluginDesiredPlugin>, BTreeMap<String, PluginRuntimeState>) {
    build_kernel_xdp_plugin_desired_with(catalog, &plugin_hook_link)
}

/// The ifindex and the name of an interface a hook names.
fn plugin_hook_link(name: &str) -> Result<(i64, String)> {
    plugin_control_net_link_by_name(name).map(|link| (link.attrs().index as i64, link.attrs().name.clone()))
}

/// The ifindex of an interface a hook names, None when it cannot be found
/// now.
pub fn plugin_hook_link_index(name: &str) -> Option<i64> {
    plugin_hook_link(name).ok().map(|(index, _)| index).filter(|index| *index > 0)
}

/// [`build_kernel_xdp_plugin_desired`] with the interface lookup given
/// (index and name of a link), so tests can resolve names without links.
pub fn build_kernel_xdp_plugin_desired_with(
    catalog: &PluginCatalog,
    lookup: &dyn Fn(&str) -> Result<(i64, String)>,
) -> (Vec<KernelXDPPluginDesiredPlugin>, BTreeMap<String, PluginRuntimeState>) {
    let mut states = BTreeMap::new();
    let mut desired = Vec::with_capacity(catalog.plugins.len());
    for plugin in catalog.plugins.iter() {
        if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE || !plugin_has_hook_engine(plugin, KERNEL_ENGINE_XDP) {
            continue;
        }
        let (ok, reason) = plugin_dataplane_stability_allowed(plugin);
        if !ok {
            let mut state = external_plugin_runtime_state();
            state.reason = reason;
            states.insert(plugin.id().to_string(), state);
            continue;
        }
        let (item, state) = build_kernel_xdp_plugin_desired_plugin_with(plugin, lookup);
        if item.hooks.is_empty() || !state.error.is_empty() {
            states.insert(plugin.id().to_string(), state);
            continue;
        }
        desired.push(item);
    }
    loop {
        (desired, states) = apply_kernel_xdp_plugin_ordering(desired, states);
        desired.sort_by(|a, b| kernel_xdp_plugin_hook_cmp(&a.hooks[0], &b.hooks[0]));
        let candidates: Vec<PluginHookCapacityPlugin> = desired
            .iter()
            .map(|item| PluginHookCapacityPlugin {
                id: item.plugin.id().to_string(),
                running: item.plugin.runtime.attached,
                hooks: item
                    .hooks
                    .iter()
                    .map(|hook| PluginHookCapacityHook {
                        hook_id: hook.hook_id.clone(),
                        stage: hook.stage.clone(),
                        group: KERNEL_ENGINE_XDP.to_string(),
                        attaches: vec!["ingress".to_string()],
                        interfaces: normalize_plugin_hook_capacity_interfaces(&hook.interfaces),
                    })
                    .collect(),
            })
            .collect();
        let rejected = admit_plugin_hooks_by_capacity(
            &candidates,
            &PluginHookCapacityLimits {
                engine: KERNEL_ENGINE_XDP.to_string(),
                stage_capacity: KERNEL_XDP_PLUGIN_MAX_HOOKS as i64,
                interface_stage: PLUGIN_XDP_PIPELINE_HOOK_LIMIT,
                interface_group: PLUGIN_XDP_PIPELINE_HOOK_LIMIT,
            },
        );
        if rejected.is_empty() {
            return (desired, states);
        }
        desired.retain(|item| match rejected.get(item.plugin.id()) {
            Some(message) => {
                states.insert(item.plugin.id().to_string(), plugin_runtime_error_state(message));
                false
            }
            None => true,
        });
    }
}

/// Go `buildKernelXDPPluginDesiredPlugin`.
pub fn build_kernel_xdp_plugin_desired_plugin(plugin: &LoadedPlugin) -> (KernelXDPPluginDesiredPlugin, PluginRuntimeState) {
    build_kernel_xdp_plugin_desired_plugin_with(plugin, &plugin_hook_link)
}

fn build_kernel_xdp_plugin_desired_plugin_with(
    plugin: &LoadedPlugin,
    lookup: &dyn Fn(&str) -> Result<(i64, String)>,
) -> (KernelXDPPluginDesiredPlugin, PluginRuntimeState) {
    let mut item = KernelXDPPluginDesiredPlugin { plugin: plugin.clone(), ..Default::default() };
    let objects = verified_plugin_objects(plugin);
    let mut resolution_errors: Vec<String> = Vec::new();
    for hook in plugin.hooks.iter() {
        if hook.engine != KERNEL_ENGINE_XDP {
            continue;
        }
        let stage = match normalize_kernel_xdp_plugin_stage(&hook.stage, hook.priority) {
            Ok(stage) => stage,
            Err(err) => return (item, plugin_runtime_error_state(&format!("hook {}: {err:#}", hook.id))),
        };
        let mut attach = go_trim_space(&hook.attach).to_lowercase();
        if attach.is_empty() {
            attach = "ingress".to_string();
        }
        if attach != "ingress" {
            return (item, plugin_runtime_error_state(&format!("hook {}: xdp plugins support ingress attach only", hook.id)));
        }
        if !hook.context.is_empty() {
            return (item, plugin_runtime_error_state(&format!("hook {}: tc context is unavailable before the xdp dispatcher", hook.id)));
        }
        if hook.interfaces.is_empty() {
            return (item, plugin_runtime_error_state(&format!("hook {}: interfaces is required for xdp plugins", hook.id)));
        }
        let Some((object_ref, program_ref)) = parse_plugin_program_ref(&hook.program) else {
            return (item, plugin_runtime_error_state("program must use object:program for xdp pipeline hooks"));
        };
        let Some(object) = objects.get(&object_ref).copied() else {
            return (item, plugin_runtime_error_state(&format!("hook {} references missing object {}", hook.id, quote(&object_ref))));
        };
        let Some(program) = plugin_object_program_by_ref(object, &program_ref) else {
            return (
                item,
                plugin_runtime_error_state(&format!("hook {} references missing program {} in object {}", hook.id, quote(&program_ref), quote(&object_ref))),
            );
        };
        if program.r#type != KERNEL_ENGINE_XDP {
            return (
                item,
                plugin_runtime_error_state(&format!("hook {} program {} type = {}, want xdp", hook.id, quote(&program_ref), quote(&program.r#type))),
            );
        }
        let mut fallback = PluginObjectProgram::default();
        let mut egress = PluginObjectProgram::default();
        if !hook.tc_fallback.is_empty() {
            match plugin_hook_tc_fallback_program(hook, object, &objects) {
                Ok(program) => fallback = program,
                Err(err) => return (item, plugin_runtime_error_state(&format!("hook {}: {err:#}", hook.id))),
            }
        }
        if !hook.tc_egress.is_empty() {
            match plugin_hook_tc_egress_program(hook, object, &objects) {
                Ok(program) => egress = program,
                Err(err) => return (item, plugin_runtime_error_state(&format!("hook {}: {err:#}", hook.id))),
            }
        }
        let real_path = match resolve_plugin_object_real_path(plugin, object) {
            Ok(path) => path,
            Err(err) => return (item, plugin_runtime_error_state(&format!("hook {} object path: {err:#}", hook.id))),
        };
        let mut if_indexes: Vec<u32> = Vec::with_capacity(hook.interfaces.len());
        let mut interfaces: Vec<String> = Vec::with_capacity(hook.interfaces.len());
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        for name in hook.interfaces.iter() {
            let resolved = lookup(name).and_then(|(index, name)| if index <= 0 { Err(anyhow!("invalid link identity")) } else { Ok((index, name)) });
            let (index, link_name) = match resolved {
                Ok(resolved) => resolved,
                Err(err) => {
                    // Same rule as the TC pipeline: one missing interface must
                    // not switch the hook off on the interfaces that do exist.
                    // The next link event reconciles it back in.
                    resolution_errors.push(format!("hook {} interface {}: {err:#}", hook.id, quote(name)));
                    item.waiting.push(name.clone());
                    continue;
                }
            };
            if !seen.insert(index as u32) {
                continue;
            }
            interfaces.push(link_name);
            if_indexes.push(index as u32);
        }
        if if_indexes.is_empty() {
            // An entirely missing explicit binding is omitted, never widened.
            continue;
        }
        item.hooks.push(KernelXDPPluginHookPlan {
            plugin_id: plugin.id().to_string(),
            hook_id: hook.id.clone(),
            object_id: object.id.clone(),
            object_path: real_path,
            object_sha256: object.resolved_sha256.clone(),
            object_state_maps: object.state_maps.to_vec(),
            idle_maps: hook.idle_maps.clone(),
            program_ref,
            program_section: program.section.clone(),
            tc_fallback_ref: fallback.id,
            tc_fallback_sect: fallback.section,
            tc_egress_ref: egress.id,
            tc_egress_sect: egress.section,
            stage,
            mode: hook.mode.clone(),
            interfaces: GoSlice::from_vec(interfaces),
            interface_indexes: GoSlice::from_vec(if_indexes),
            priority: hook.priority,
            before: hook.before.to_vec(),
            after: hook.after.to_vec(),
            order: 0,
        });
    }
    if item.hooks.is_empty() {
        if !resolution_errors.is_empty() {
            return (item, plugin_runtime_error_state(&resolution_errors.join("; ")));
        }
        let mut state = external_plugin_runtime_state();
        state.reason = "no supported xdp pipeline hook is declared".to_string();
        return (item, state);
    }
    item.warnings.extend(resolution_errors);
    item.hooks.sort_by(kernel_xdp_plugin_hook_cmp);
    (item, PluginRuntimeState::default())
}

/// Go `normalizeKernelXDPPluginStage`: XDP hooks run before the core only.
pub fn normalize_kernel_xdp_plugin_stage(stage: &str, priority: i64) -> Result<String> {
    let stage = go_trim_space(stage).to_lowercase();
    match stage.as_str() {
        KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD => Ok(KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD.to_string()),
        KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD => {
            if priority >= PLUGIN_PIPELINE_CORE_PRIORITY {
                return Err(anyhow!("stage=forward priority={priority} is not before Veer Core priority {PLUGIN_PIPELINE_CORE_PRIORITY}"));
            }
            Ok(KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD.to_string())
        }
        _ => Err(anyhow!("xdp plugins support stage=pre_forward or pre-core stage=forward only")),
    }
}

/// Go `kernelXDPPluginHookLess` as an ordering: order, priority, plugin,
/// hook.
pub fn kernel_xdp_plugin_hook_cmp(left: &KernelXDPPluginHookPlan, right: &KernelXDPPluginHookPlan) -> std::cmp::Ordering {
    (left.order, left.priority, &left.plugin_id, &left.hook_id).cmp(&(right.order, right.priority, &right.plugin_id, &right.hook_id))
}

/// Go `applyKernelXDPPluginOrdering`.
pub fn apply_kernel_xdp_plugin_ordering(
    mut desired: Vec<KernelXDPPluginDesiredPlugin>,
    mut states: BTreeMap<String, PluginRuntimeState>,
) -> (Vec<KernelXDPPluginDesiredPlugin>, BTreeMap<String, PluginRuntimeState>) {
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
                item.hooks.sort_by(kernel_xdp_plugin_hook_cmp);
            }
            return (desired, states);
        }
        let before = desired.len();
        desired.retain(|item| match invalid.get(item.plugin.id()) {
            Some(message) => {
                states.insert(item.plugin.id().to_string(), plugin_runtime_error_state(message));
                false
            }
            None => true,
        });
        if desired.len() == before {
            break;
        }
    }
    (desired, states)
}

/// Go `kernelXDPPluginCatalogHasRuntimeHooks`: some active plugin declares
/// an XDP hook the dispatcher would run.
pub fn kernel_xdp_plugin_catalog_has_runtime_hooks(catalog: &PluginCatalog, cfg: Option<&Config>) -> bool {
    // Without the XDP plugin pipeline no hook runs at XDP (the plugins
    // that have them are refused).
    if !crate::edition::XDP {
        return false;
    }
    let Some(cfg) = cfg else { return false };
    if !cfg.plugins_enabled() || !cfg.plugins_dataplane_enabled() {
        return false;
    }
    for plugin in catalog.plugins.iter() {
        if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE || !plugin_has_hook_engine(plugin, KERNEL_ENGINE_XDP) {
            continue;
        }
        if !plugin_dataplane_stability_allowed(plugin).0 {
            continue;
        }
        for hook in plugin.hooks.iter() {
            if hook.engine != KERNEL_ENGINE_XDP || hook.interfaces.is_empty() {
                continue;
            }
            if normalize_kernel_xdp_plugin_stage(&hook.stage, hook.priority).is_ok() {
                let attach = go_trim_space(&hook.attach).to_lowercase();
                if attach.is_empty() || attach == "ingress" {
                    return true;
                }
            }
        }
    }
    false
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct XdpFingerprintPlugin ["struct"] {
        id: String => "id",
        hooks: Vec<KernelXDPPluginHookPlan> => "hooks",
        warnings: Vec<String> => "warnings" [omitempty],
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct XdpFingerprintState ["struct"] {
        id: String => "id",
        reason: String => "reason" [omitempty],
        error: String => "error" [omitempty],
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct XdpFingerprintPayload ["struct"] {
        plugins: Vec<XdpFingerprintPlugin> => "plugins",
        states: Vec<XdpFingerprintState> => "states" [omitempty],
    }
}

/// Go `kernelXDPPluginFingerprint`. Not in Go: a verified object counts by
/// its content alone, as every plugin update moves the whole catalog.
pub fn kernel_xdp_plugin_fingerprint(desired: &[KernelXDPPluginDesiredPlugin], states: &BTreeMap<String, PluginRuntimeState>) -> String {
    let hooks = |item: &KernelXDPPluginDesiredPlugin| {
        let mut hooks = item.hooks.clone();
        for hook in hooks.iter_mut().filter(|hook| !go_trim_space(&hook.object_sha256).is_empty()) {
            hook.object_path.clear();
        }
        hooks
    };
    let payload = XdpFingerprintPayload {
        plugins: desired
            .iter()
            .map(|item| XdpFingerprintPlugin { id: item.plugin.id().to_string(), hooks: hooks(item), warnings: item.warnings.clone() })
            .collect(),
        states: states.iter().map(|(id, state)| XdpFingerprintState { id: id.clone(), reason: state.reason.clone(), error: state.error.clone() }).collect(),
    };
    hash_plugin_runtime_source(&veer_gocompat::json::marshal(&payload).unwrap_or_default())
}

/// Go `hashPluginRuntimeSource`: sha256 hex.
pub fn hash_plugin_runtime_source(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

// ---- the dispatcher ----

/// Go `loadKernelXDPPluginDispatcher`: the embedded dispatcher loaded,
/// its continuation in the chain.
pub fn load_kernel_xdp_plugin_dispatcher() -> Result<Collection> {
    if EMBEDDED_PLUGIN_XDP_DISPATCHER_OBJECT.is_empty() {
        return Err(anyhow!("embedded xdp plugin dispatcher object is empty"));
    }
    if let Some(err) = crate::kernel_runtime_linux::ensure_memlock() {
        log::printf!("xdp plugin pipeline: remove memlock limit: {err}");
    }
    let spec = CollectionSpec::from_bytes(&EMBEDDED_PLUGIN_XDP_DISPATCHER_OBJECT.get()).map_err(|err| anyhow!("load embedded xdp plugin dispatcher: {err}"))?;
    validate_kernel_xdp_plugin_dispatcher_spec(Some(&spec))?;
    let coll = match Collection::new_with_options(&spec, &CollectionOptions::kernel(Default::default())) {
        Ok(coll) => coll,
        Err(err) => {
            log_kernel_verifier_details(&err);
            return Err(anyhow!("load xdp plugin dispatcher into kernel: {err}"));
        }
    };
    {
        let pieces = kernel_xdp_plugin_collection_pieces(Some(&coll))?;
        pieces
            .prog_chain
            .put_fd(KERNEL_XDP_PLUGIN_CONTINUE_SLOT, pieces.continuation.fd())
            .map_err(|err| anyhow!("install xdp plugin continuation: {err}"))?;
    }
    Ok(coll)
}

/// Go `validateKernelXDPPluginDispatcherSpec`.
pub fn validate_kernel_xdp_plugin_dispatcher_spec(spec: Option<&CollectionSpec>) -> Result<()> {
    let Some(spec) = spec else { return Err(anyhow!("xdp plugin dispatcher collection spec is nil")) };
    for name in [KERNEL_XDP_PLUGIN_DISPATCHER_PROGRAM_NAME, KERNEL_XDP_PLUGIN_CONTINUE_PROGRAM_NAME] {
        if spec.programs.get(name).is_none_or(|program| program.program_type != ProgramType::XDP) {
            return Err(anyhow!("xdp plugin dispatcher program {} is missing or has incompatible type", quote(name)));
        }
    }
    let checks: [(&str, MapType, u32, u32, u32); 6] = [
        (KERNEL_XDP_PLUGIN_PROGRAM_CHAIN_MAP_NAME, MapType::PROGRAM_ARRAY, 4, 4, KERNEL_XDP_PLUGIN_PROGRAM_CHAIN_MAX_ENTRIES),
        (KERNEL_XDP_PLUGIN_HOOKS_MAP_NAME, MapType::PROGRAM_ARRAY, 4, 4, KERNEL_XDP_PLUGIN_HOOK_SLOTS),
        (KERNEL_XDP_PLUGIN_CONFIG_MAP_NAME, MapType::ARRAY, 4, 16, KERNEL_XDP_PLUGIN_CONFIG_ENTRIES),
        (KERNEL_XDP_PLUGIN_INTERFACES_MAP_NAME, MapType::HASH, 8, 4, 1),
        (KERNEL_XDP_PLUGIN_SCRATCH_MAP_NAME, MapType::PER_CPU_ARRAY, 4, 16, 1),
        (KERNEL_XDP_PLUGIN_METRICS_MAP_NAME, MapType::PER_CPU_ARRAY, 4, 32, KERNEL_XDP_PLUGIN_MAX_HOOKS),
    ];
    for (name, map_type, key_size, value_size, min_entries) in checks {
        let Some(m) = spec.maps.get(name) else {
            return Err(anyhow!("xdp plugin dispatcher map {} is missing", quote(name)));
        };
        if m.map_type != map_type || m.key_size != key_size || m.value_size != value_size || m.max_entries < min_entries {
            return Err(anyhow!(
                "xdp plugin dispatcher map {} is incompatible: type={} key={} value={} entries={}",
                quote(name),
                m.map_type,
                m.key_size,
                m.value_size,
                m.max_entries
            ));
        }
    }
    Ok(())
}

/// Go `kernelXDPPluginCollectionPieces`.
pub fn kernel_xdp_plugin_collection_pieces(coll: Option<&Collection>) -> Result<KernelXDPPluginPieces<'_>> {
    let Some(coll) = coll else { return Err(anyhow!("xdp plugin dispatcher collection is nil")) };
    let pieces = (
        coll.programs.get(KERNEL_XDP_PLUGIN_DISPATCHER_PROGRAM_NAME),
        coll.programs.get(KERNEL_XDP_PLUGIN_CONTINUE_PROGRAM_NAME),
        coll.maps.get(KERNEL_XDP_PLUGIN_PROGRAM_CHAIN_MAP_NAME),
        coll.maps.get(KERNEL_XDP_PLUGIN_HOOKS_MAP_NAME),
        coll.maps.get(KERNEL_XDP_PLUGIN_CONFIG_MAP_NAME),
        coll.maps.get(KERNEL_XDP_PLUGIN_INTERFACES_MAP_NAME),
        coll.maps.get(KERNEL_XDP_PLUGIN_METRICS_MAP_NAME),
    );
    let (Some(dispatcher), Some(continuation), Some(prog_chain), Some(hooks), Some(config), Some(interfaces), Some(metrics)) = pieces else {
        return Err(anyhow!("xdp plugin dispatcher collection is incomplete"));
    };
    Ok(KernelXDPPluginPieces { dispatcher, continuation, prog_chain, hooks, config, interfaces, metrics })
}

/// Go `previousKernelXDPPluginObject`: the loaded object of the same plugin
/// and object ID, unchanged when hash and state contracts match. Go also
/// compared the path, which every plugin update changes: the state maps were
/// lost with it.
pub fn previous_kernel_xdp_plugin_object<'a>(refs: &'a [LoadedPluginObjectRef], plan: &KernelXDPPluginHookPlan) -> (Option<&'a LoadedPluginObjectRef>, bool) {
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

/// Go `loadKernelXDPPluginObject`: the object with the dispatcher's chain
/// and the maps kept from its previous generation.
pub fn load_kernel_xdp_plugin_object(
    plan: &KernelXDPPluginHookPlan,
    pieces: &KernelXDPPluginPieces<'_>,
    previous: Option<&LoadedPluginObjectRef>,
    unchanged: bool,
) -> Result<LoadedPluginObject> {
    let mut spec = load_verified_plugin_object_collection_spec(&plan.object_path, &plan.object_sha256)?;
    if spec
        .maps
        .get(KERNEL_XDP_PLUGIN_PROGRAM_CHAIN_MAP_NAME)
        .is_none_or(|chain| chain.map_type != MapType::PROGRAM_ARRAY || chain.max_entries < KERNEL_XDP_PLUGIN_PROGRAM_CHAIN_MAX_ENTRIES)
    {
        return Err(anyhow!(
            "object must declare shared map {} as a program array with at least {KERNEL_XDP_PLUGIN_PROGRAM_CHAIN_MAX_ENTRIES} entries",
            quote(KERNEL_XDP_PLUGIN_PROGRAM_CHAIN_MAP_NAME)
        ));
    }
    let shared = [(KERNEL_XDP_PLUGIN_PROGRAM_CHAIN_MAP_NAME.to_string(), pieces.prog_chain)].into_iter().collect();
    shrink_idle_plugin_maps(&mut spec, &shared, &plan.idle_maps);
    let replacements = plugin_pipeline_map_replacements(&spec, shared, &plan.object_state_maps, &plan.idle_maps, previous, unchanged)?;
    let migrations =
        plan_plugin_object_state_migrations(&plan.plugin_id, &plan.object_id, &plan.object_state_maps, previous.map(|p| p as &dyn PluginObjectMigrationRef))?;
    let coll = match Collection::new_with_options(&spec, &CollectionOptions::kernel(replacements)) {
        Ok(coll) => coll,
        Err(err) => {
            log_kernel_verifier_details(&err);
            return Err(err.into());
        }
    };
    Ok(LoadedPluginObject { path: plan.object_path.clone(), spec: Arc::new(spec), coll: Some(Arc::new(coll)), migrations })
}

/// Go `collectKernelXDPPluginInterfaces`: the interfaces of every hook,
/// sorted.
pub fn collect_kernel_xdp_plugin_interfaces(programs: &[LoadedKernelXDPPluginProgram]) -> Vec<i64> {
    let seen: BTreeSet<i64> =
        programs.iter().flat_map(|item| item.plan.interface_indexes.iter()).filter(|ifindex| **ifindex > 0).map(|ifindex| *ifindex as i64).collect();
    seen.into_iter().collect()
}

/// Go `attachKernelXDPPluginDispatcher`: driver mode first, generic mode
/// next where allowed; an interface that already runs another XDP program
/// is left alone.
pub fn attach_kernel_xdp_plugin_dispatcher(ifindex: i64, prog: Option<&Program>, allow_generic: bool) -> Result<XdpAttachment> {
    let Some(prog) = prog else { return Err(anyhow!("dispatcher program is nil")) };
    let link = plugin_control_net_link_by_index(ifindex as i32)?;
    if let Some(xdp) = link.attrs().xdp.as_ref().filter(|xdp| xdp.attached) {
        return Err(anyhow!("interface already has xdp program id {}; Veer will not replace it", xdp.prog_id));
    }
    let mut failures: Vec<String> = Vec::new();
    for mode in xdp_plugin_attach_order(allow_generic) {
        match netlink::link_set_xdp_fd_with_flags(&link, prog.fd(), mode | XDP_FLAGS_UPDATE_IF_NOEXIST) {
            Ok(()) => return Ok(XdpAttachment { ifindex, flags: mode }),
            Err(err) => failures.push(format!("{}={err:#}", xdp_attach_flags_label(mode))),
        }
    }
    if !allow_generic {
        failures.push(format!("generic skipped: {}", xdp_generic_attachment_disabled_reason()));
    }
    Err(anyhow!("{}", failures.join("; ")))
}

/// Go `xdpPluginAttachOrder`: driver mode first on every interface, and
/// generic mode where the driver has none. The core XDP engine prefers
/// generic mode on veth and bridge ports for the sake of its devmap
/// redirects; plugin hooks run ahead of TC and mostly drop or pass, and
/// driver mode skips the skb allocation wherever the NIC supports it.
pub fn xdp_plugin_attach_order(allow_generic: bool) -> Vec<u32> {
    if !allow_generic {
        return vec![XDP_FLAGS_DRV_MODE];
    }
    vec![XDP_FLAGS_DRV_MODE, XDP_FLAGS_SKB_MODE]
}

/// Go `installKernelXDPPluginPrograms`: fills the inactive bank and
/// switches to it. `exclude` names, per interface, the hooks that run their
/// tc fallback there instead (`kernelXDPPluginTCFallbackHookKey`); the
/// dispatcher skips them.
pub fn install_kernel_xdp_plugin_programs(
    pieces: &KernelXDPPluginPieces<'_>,
    programs: &[LoadedKernelXDPPluginProgram],
    exclude: &BTreeMap<u32, BTreeSet<String>>,
) -> Result<u32> {
    if programs.is_empty() || programs.len() > KERNEL_XDP_PLUGIN_MAX_HOOKS as usize {
        return Err(anyhow!("xdp plugin program count {} is outside 1..{KERNEL_XDP_PLUGIN_MAX_HOOKS}", programs.len()));
    }
    let current: KernelXDPPluginConfig = pieces.config.lookup(&0u32).map_err(|err| anyhow!("lookup xdp plugin config: {err}"))?;
    let inactive = (current.active_bank & 1) ^ 1;
    let result = (|| -> Result<()> {
        clear_kernel_xdp_plugin_bank(pieces, inactive)?;
        let base = kernel_xdp_plugin_bank_base(inactive);
        let mut interface_masks: BTreeMap<u32, u32> = BTreeMap::new();
        for (i, item) in programs.iter().enumerate() {
            let fd = item.prog.as_ref().map(PluginProgramHandle::fd).unwrap_or(-1);
            if fd < 0 {
                return Err(anyhow!("xdp plugin program {i} is nil"));
            }
            let slot = base + i as u32;
            pieces
                .hooks
                .put_fd(slot, fd)
                .map_err(|err| anyhow!("install xdp plugin {}/{} at slot {slot}: {err}", item.plan.plugin_id, item.plan.hook_id))?;
            let bit = 1u32 << i;
            let hook_key = kernel_xdp_plugin_tc_fallback_hook_key(&item.plan.plugin_id, &item.plan.hook_id);
            for ifindex in item.plan.interface_indexes.iter() {
                if exclude.get(ifindex).is_some_and(|hooks| hooks.contains(&hook_key)) {
                    continue;
                }
                *interface_masks.entry(*ifindex).or_default() |= bit;
            }
        }
        for (ifindex, mask) in &interface_masks {
            // Two tail calls per hook: more than this on one interface would
            // run out of the kernel's tail-call budget mid-chain.
            let count = mask.count_ones() as i64;
            if count > PLUGIN_XDP_PIPELINE_HOOK_LIMIT {
                return Err(anyhow!(
                    "xdp plugin hooks on {}: {count} exceed the per-interface limit {PLUGIN_XDP_PIPELINE_HOOK_LIMIT}",
                    xdp_interface_label(*ifindex as i64)
                ));
            }
        }
        for (ifindex, mask) in &interface_masks {
            let key = KernelXDPPluginInterfaceKey { if_index: *ifindex, bank: inactive };
            pieces
                .interfaces
                .put(&key, &KernelXDPPluginInterfaceValue { mask: *mask })
                .map_err(|err| anyhow!("sync xdp plugin interface {ifindex} bank {inactive}: {err}"))?;
        }
        clear_kernel_xdp_plugin_metrics(Some(pieces.metrics)).map_err(|err| anyhow!("reset xdp plugin metrics: {err:#}"))?;
        Ok(())
    })();
    if let Err(err) = result {
        let _ = clear_kernel_xdp_plugin_bank(pieces, inactive);
        return Err(err);
    }
    let next = KernelXDPPluginConfig { count: programs.len() as u32, active_bank: inactive, global_mask: 0, generation: current.generation.wrapping_add(1) };
    if let Err(err) = sync_kernel_xdp_plugin_config(Some(pieces.config), next) {
        let _ = clear_kernel_xdp_plugin_bank(pieces, inactive);
        return Err(err);
    }
    Ok(inactive)
}

/// Go `syncKernelXDPPluginConfig`: publishes `value` as the active chain.
/// The bank entry is complete before the header flips, so a packet that
/// reads the new active_bank also reads that bank's own count and masks.
pub fn sync_kernel_xdp_plugin_config(m: Option<&Map>, mut value: KernelXDPPluginConfig) -> Result<()> {
    let Some(m) = m else { return Err(anyhow!("xdp plugin config map is nil")) };
    value.active_bank &= 1;
    m.put(&(KERNEL_XDP_PLUGIN_CONFIG_BANK_BASE_KEY + value.active_bank), &value)
        .map_err(|err| anyhow!("sync xdp plugin config bank {}: {err}", value.active_bank))?;
    m.put(&KERNEL_XDP_PLUGIN_CONFIG_HEADER_KEY, &value).map_err(|err| anyhow!("switch xdp plugin chain bank: {err}"))?;
    Ok(())
}

/// Go `kernelXDPPluginBankBase`.
pub fn kernel_xdp_plugin_bank_base(bank: u32) -> u32 {
    if bank & 1 == 0 {
        KERNEL_XDP_PLUGIN_BANK0_BASE
    } else {
        KERNEL_XDP_PLUGIN_BANK1_BASE
    }
}

/// Go `clearKernelXDPPluginBank`.
pub fn clear_kernel_xdp_plugin_bank(pieces: &KernelXDPPluginPieces<'_>, bank: u32) -> Result<()> {
    let mut failures: Vec<String> = Vec::new();
    let base = kernel_xdp_plugin_bank_base(bank);
    for i in 0..KERNEL_XDP_PLUGIN_MAX_HOOKS {
        if let Err(err) = delete_kernel_map_entry(pieces.hooks, &(base + i)) {
            failures.push(format!("clear xdp plugin slot {}: {err}", base + i));
        }
    }
    let mut keys = Vec::new();
    let mut iterator = pieces.interfaces.iterate();
    while let Some((key, _)) = iterator.next::<KernelXDPPluginInterfaceKey, KernelXDPPluginInterfaceValue>() {
        if key.bank & 1 == bank & 1 {
            keys.push(key);
        }
    }
    if let Some(err) = iterator.err() {
        failures.push(format!("iterate xdp plugin interfaces: {err}"));
    }
    for key in keys {
        if let Err(err) = delete_kernel_map_entry(pieces.interfaces, &key) {
            failures.push(format!("clear xdp plugin interface {} bank {}: {err}", key.if_index, key.bank));
        }
    }
    if !failures.is_empty() {
        return Err(anyhow!("{}", failures.join("; ")));
    }
    Ok(())
}

/// Go `clearKernelXDPPluginMetrics`.
pub fn clear_kernel_xdp_plugin_metrics(metrics: Option<&Map>) -> Result<()> {
    let Some(metrics) = metrics else { return Err(anyhow!("xdp plugin metrics map is nil")) };
    let possible = kernel_possible_cpu_count()?;
    let zero = vec![KernelXDPPluginMetricValue::default(); possible as usize];
    for i in 0..KERNEL_XDP_PLUGIN_MAX_HOOKS {
        metrics.put_per_cpu(&i, &zero)?;
    }
    Ok(())
}

/// Go `kernelXDPPluginAttachmentStates`: every hook on every interface the
/// dispatcher serves, with the mode the dispatcher really attached in
/// there (or "tc" where the hook runs its tc fallback), and one egress
/// attachment per tc_egress position.
pub fn kernel_xdp_plugin_attachment_states(
    programs: &[LoadedKernelXDPPluginProgram],
    bank: u32,
    attachments: &[XdpAttachment],
    fallbacks: &[KernelXDPPluginTCFallback],
) -> BTreeMap<String, Vec<PluginAttachmentState>> {
    let mut result: BTreeMap<String, Vec<PluginAttachmentState>> = BTreeMap::new();
    let base = kernel_xdp_plugin_bank_base(bank);
    let modes: BTreeMap<i64, String> = attachments.iter().map(|att| (att.ifindex, xdp_plugin_attachment_mode_label(att.flags))).collect();
    let at_tc = kernel_xdp_plugin_tc_fallback_hook_set(fallbacks);
    for (index, item) in programs.iter().enumerate() {
        for (i, ifindex) in item.plan.interface_indexes.iter().enumerate() {
            let mut name = item.plan.interfaces.get(i).cloned().unwrap_or_default();
            if name.is_empty() {
                name = xdp_interface_label(*ifindex as i64);
            }
            let mut mode = modes.get(&(*ifindex as i64)).cloned().unwrap_or_default();
            if at_tc.contains(&kernel_xdp_plugin_tc_fallback_position_key(&item.plan.plugin_id, &item.plan.hook_id, *ifindex as i64)) {
                mode = KERNEL_XDP_PLUGIN_TC_FALLBACK_MODE.to_string();
            }
            result.entry(item.plan.plugin_id.clone()).or_default().push(PluginAttachmentState {
                hook_id: item.plan.hook_id.clone(),
                engine: KERNEL_ENGINE_XDP.to_string(),
                attach: "ingress".to_string(),
                stage: item.plan.stage.clone(),
                interface: name,
                program: format!("{}:{}", item.plan.object_id, item.plan.program_ref),
                mode: item.plan.mode.clone(),
                priority: item.plan.priority,
                before: GoSlice::from_vec(item.plan.before.clone()),
                after: GoSlice::from_vec(item.plan.after.clone()),
                order: item.plan.order,
                chain_slot: (base + index as u32) as i64,
                xdp_mode: mode,
                status: "attached".to_string(),
                ..Default::default()
            });
        }
    }
    // tc_egress programs: one more attachment per interface, at egress.
    let by_hook: BTreeMap<String, &LoadedKernelXDPPluginProgram> =
        programs.iter().map(|item| (kernel_xdp_plugin_tc_fallback_hook_key(&item.plan.plugin_id, &item.plan.hook_id), item)).collect();
    for position in fallbacks {
        if !position.egress() {
            continue;
        }
        let Some(item) = by_hook.get(&kernel_xdp_plugin_tc_fallback_hook_key(&position.plugin_id, &position.hook_id)) else { continue };
        let mut name = String::new();
        for (i, ifindex) in item.plan.interface_indexes.iter().enumerate() {
            if *ifindex as i64 == position.key.link_index {
                if let Some(interface) = item.plan.interfaces.get(i) {
                    name = interface.clone();
                }
            }
        }
        if name.is_empty() {
            name = xdp_interface_label(position.key.link_index);
        }
        result.entry(item.plan.plugin_id.clone()).or_default().push(PluginAttachmentState {
            hook_id: item.plan.hook_id.clone(),
            engine: KERNEL_ENGINE_XDP.to_string(),
            attach: "egress".to_string(),
            stage: item.plan.stage.clone(),
            interface: name,
            program: format!("{}:{}", item.plan.object_id, item.plan.tc_egress_ref),
            mode: "observe".to_string(),
            priority: item.plan.priority,
            order: item.plan.order,
            xdp_mode: KERNEL_XDP_PLUGIN_TC_FALLBACK_MODE.to_string(),
            status: "attached".to_string(),
            ..Default::default()
        });
    }
    result
}

/// Go `xdpPluginAttachmentModeLabel`: "driver", "generic", or "".
pub fn xdp_plugin_attachment_mode_label(flags: u32) -> String {
    match flags {
        XDP_FLAGS_DRV_MODE => "driver".to_string(),
        XDP_FLAGS_SKB_MODE => "generic".to_string(),
        _ => String::new(),
    }
}

/// Go `populateKernelXDPPluginMetrics`.
pub fn populate_kernel_xdp_plugin_metrics(snapshot: &mut PluginRuntimeSnapshot, metrics: Option<&Map>) {
    let Some(metrics) = metrics else { return };
    let Some(plugins) = snapshot.plugins.as_mut().filter(|plugins| !plugins.is_empty()) else { return };
    if kernel_possible_cpu_count().is_err() {
        return;
    }
    let mut cache: BTreeMap<u32, KernelXDPPluginMetricValue> = BTreeMap::new();
    for state in plugins.values_mut() {
        for attachment in state.attachments.iter_mut() {
            if attachment.engine != KERNEL_ENGINE_XDP {
                continue;
            }
            let Some(index) = kernel_xdp_plugin_metric_index(attachment.chain_slot) else { continue };
            let value = match cache.get(&index) {
                Some(value) => *value,
                None => {
                    let Ok(per_cpu) = metrics.lookup_per_cpu::<u32, KernelXDPPluginMetricValue>(&index) else { continue };
                    let mut value = KernelXDPPluginMetricValue::default();
                    for current in &per_cpu {
                        value.packets = value.packets.wrapping_add(current.packets);
                        value.bytes = value.bytes.wrapping_add(current.bytes);
                        value.continued = value.continued.wrapping_add(current.continued);
                        value.tail_call_misses = value.tail_call_misses.wrapping_add(current.tail_call_misses);
                    }
                    cache.insert(index, value);
                    value
                }
            };
            let total = plugin_packet_metrics(value.packets, value.bytes, value.continued, value.tail_call_misses, attachment.mode == "drop");
            attachment.metrics = Some(Box::new(PluginAttachmentMetrics { total, ..Default::default() }));
        }
    }
}

/// Go `kernelXDPPluginMetricIndex`: the metrics key of a hook slot.
pub fn kernel_xdp_plugin_metric_index(slot: i64) -> Option<u32> {
    for base in [KERNEL_XDP_PLUGIN_BANK0_BASE as i64, KERNEL_XDP_PLUGIN_BANK1_BASE as i64] {
        if slot >= base && slot < base + KERNEL_XDP_PLUGIN_MAX_HOOKS as i64 {
            return Some((slot - base) as u32);
        }
    }
    None
}

/// Go `detachOwnedXDPPluginAttachment`: detaches only while `program_id`
/// is the attached program, as one kernel operation (EXPECTED_FD). A
/// check-then-unconditional-detach could remove a replacement installed
/// between the two syscalls. A missing interface or a different owner
/// means the attachment is gone already.
pub fn detach_owned_xdp_plugin_attachment(att: &XdpAttachment, program_id: u32) -> Result<()> {
    if program_id == 0 {
        return Err(anyhow!("cannot detach xdp attachment without a program identity"));
    }
    let expected = match Program::from_id(program_id) {
        Ok(expected) => expected,
        Err(err) if err.raw_os_error() == Some(libc_enoent()) => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    match veer_ebpf::netlink::xdp_replace(att.ifindex as i32, -1, expected.fd(), att.flags) {
        Ok(()) => Ok(()),
        Err(err) if matches!(err.raw_os_error(), Some(code) if code == ENODEV || code == libc_enoent() || code == EEXIST) => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Go `kernelSupportsXDPPluginReplace`: Linux 5.7 or later.
pub fn kernel_supports_xdp_plugin_replace(release: &str) -> bool {
    let Some((major, minor)) = parse_kernel_release_major_minor(release) else { return false };
    major > KERNEL_XDP_PLUGIN_REPLACE_MIN_MAJOR || (major == KERNEL_XDP_PLUGIN_REPLACE_MIN_MAJOR && minor >= KERNEL_XDP_PLUGIN_REPLACE_MIN_MINOR)
}

/// Go `readXDPPluginHotRestartHandoff`: a predecessor's handoff metadata
/// with something to take over, or `None`.
pub fn read_xdp_plugin_hot_restart_handoff() -> Result<Option<KernelHotRestartMetadata>> {
    let meta = match read_kernel_hot_restart_metadata(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE) {
        Ok(meta) => meta,
        Err(err) if kernel_metadata_not_exist(&err) => {
            // A pin without metadata cannot be matched to any attachment.
            clear_kernel_hot_restart_state(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE);
            return Ok(None);
        }
        Err(err) => return Err(err.context("read xdp plugin hot restart metadata")),
    };
    if meta.engine != KERNEL_XDP_PLUGIN_RUNTIME_ENGINE {
        return Err(anyhow!("xdp plugin hot restart metadata has unexpected engine {}", quote(&meta.engine)));
    }
    if kernel_metadata_owner_alive(&meta) {
        return Err(anyhow!("xdp plugin hot restart predecessor pid {} is still running", meta.owner_pid));
    }
    if meta.xdp_attachments.is_empty() && meta.tc_attachments.is_empty() {
        clear_kernel_hot_restart_state(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE);
        return Ok(None);
    }
    Ok(Some(meta))
}

/// Go `kernelXDPPluginHandoff`: one takeover attempt of a predecessor
/// dispatcher. It holds the old program open so a failed attempt can put
/// it back even after its last attachment was replaced.
#[derive(Debug, Default)]
pub struct KernelXDPPluginHandoff {
    pub by_index: BTreeMap<i64, KernelHotRestartXDPAttachment>,
    pub predecessor: Option<Program>,
    pub adopted: BTreeSet<i64>,
    /// The predecessor's tc positions; a successor that runs the same
    /// position swaps its program in place.
    pub tc_fallbacks: BTreeSet<KernelAttachmentKey>,
    pub tc_adopted: BTreeSet<KernelAttachmentKey>,
}

impl KernelXDPPluginHandoff {
    /// Go `adopt`: swaps the predecessor's dispatcher on `ifindex` for
    /// `prog` in one netlink operation; `None` when the interface has
    /// nothing to take over, and the caller then attaches normally.
    pub fn adopt(&mut self, ifindex: i64, prog: &Program, allow_generic: bool) -> Result<Option<XdpAttachment>> {
        let Some(predecessor) = self.predecessor.as_ref() else { return Ok(None) };
        let Some(old) = self.by_index.get(&ifindex).cloned() else { return Ok(None) };
        if old.flags as u32 == XDP_FLAGS_SKB_MODE && !allow_generic {
            // Generic mode is no longer allowed, so this interface cannot keep
            // the predecessor's mode. Detach it and let the caller attach in
            // driver mode.
            detach_owned_xdp_plugin_attachment(&XdpAttachment { ifindex, flags: old.flags as u32 }, old.program_id)?;
            return Ok(None);
        }
        match veer_ebpf::netlink::xdp_replace(ifindex as i32, prog.fd(), predecessor.fd(), old.flags as u32) {
            Ok(()) => {}
            // The predecessor is no longer attached there.
            Err(err) if matches!(err.raw_os_error(), Some(code) if code == EEXIST || code == ENODEV) => return Ok(None),
            Err(err) => return Err(err.into()),
        }
        self.adopted.insert(ifindex);
        Ok(Some(XdpAttachment { ifindex, flags: old.flags as u32 }))
    }

    /// Go `predecessorFlags`: the attach mode of the predecessor's
    /// dispatcher on `ifindex`, if it left one there.
    pub fn predecessor_flags(&self, ifindex: i64) -> Option<u32> {
        self.predecessor.as_ref()?;
        self.by_index.get(&ifindex).map(|old| old.flags as u32)
    }

    /// Go `adoptTCFallback`: opens the predecessor's tc position `key`, if
    /// it left one. The caller swaps its program in place.
    pub fn adopt_tc_fallback(&mut self, key: &KernelAttachmentKey) -> Option<KernelXDPPluginTCFallback> {
        if !self.tc_fallbacks.contains(key) {
            return None;
        }
        let position = load_kernel_xdp_plugin_tc_fallback_predecessor(key)?;
        self.tc_adopted.insert(*key);
        Some(position)
    }

    /// Go `restore`: puts the predecessor back where a later step of the
    /// same update failed, so the old chain keeps running instead of no
    /// chain.
    pub fn restore(&mut self, adopted: &[XdpAttachment], prog: &Program) -> Result<()> {
        let Some(predecessor) = self.predecessor.as_ref() else { return Ok(()) };
        let mut failures = Vec::new();
        for att in adopted {
            if let Err(err) = veer_ebpf::netlink::xdp_replace(att.ifindex as i32, predecessor.fd(), prog.fd(), att.flags) {
                failures.push(anyhow!("restore predecessor xdp plugin dispatcher on {}: {err}", xdp_interface_label(att.ifindex)));
                continue;
            }
            self.adopted.remove(&att.ifindex);
        }
        join_error_list(failures)
    }

    /// Go `finish`: detaches the predecessor from interfaces that were not
    /// taken over and drops the pinned chain, which frees the old
    /// programs.
    pub fn finish(&mut self) -> Result<()> {
        let mut failures = Vec::new();
        if self.predecessor.is_some() {
            for (ifindex, old) in &self.by_index {
                if self.adopted.contains(ifindex) {
                    continue;
                }
                if let Err(err) = detach_owned_xdp_plugin_attachment(&XdpAttachment { ifindex: *ifindex, flags: old.flags as u32 }, old.program_id) {
                    failures.push(anyhow!("detach predecessor xdp plugin dispatcher from ifindex {ifindex}: {err:#}"));
                }
            }
        }
        let stale: Vec<KernelHotRestartTCAttachment> = self
            .tc_fallbacks
            .iter()
            .filter(|key| !self.tc_adopted.contains(key))
            .map(|key| KernelHotRestartTCAttachment { link_index: key.link_index, parent: key.parent, priority: key.priority, handle: key.handle, tcx: key.tcx })
            .collect();
        if let Err(err) = detach_kernel_xdp_plugin_tc_fallback_metadata(&stale) {
            failures.push(err);
        }
        clear_kernel_hot_restart_state(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE);
        log::printf!(
            "xdp plugin pipeline hot restart: took over {} predecessor attachment(s) and {} tc fallback(s) in place",
            self.adopted.len(),
            self.tc_adopted.len()
        );
        join_error_list(failures)
    }
}

/// Go `detachOwnedXDPPluginAttachments`: in reverse order; the ones that
/// could not be detached are returned.
pub fn detach_owned_xdp_plugin_attachments(attachments: &[XdpAttachment], program_id: u32) -> (Vec<XdpAttachment>, Result<()>) {
    let mut pending = Vec::new();
    let mut failures = Vec::new();
    for att in attachments.iter().rev() {
        if let Err(err) = detach_owned_xdp_plugin_attachment(att, program_id) {
            pending.push(*att);
            failures.push(anyhow!("detach xdp plugin from ifindex {}: {err:#}", att.ifindex));
        }
    }
    (pending, join_error_list(failures))
}

/// Go `detachStaleOwnedXDPPluginAttachments`.
pub fn detach_stale_owned_xdp_plugin_attachments(old: &[XdpAttachment], next: &[XdpAttachment], program_id: u32) -> (Vec<XdpAttachment>, Result<()>) {
    let stale: Vec<XdpAttachment> = old.iter().filter(|att| !next.contains(att)).copied().collect();
    detach_owned_xdp_plugin_attachments(&stale, program_id)
}

/// Go `writeXDPPluginRuntimeMetadata`.
pub fn write_xdp_plugin_runtime_metadata(attachments: &[XdpAttachment], fallbacks: &[KernelXDPPluginTCFallback], program_id: u32) -> Result<()> {
    let meta = KernelHotRestartMetadata {
        format_version: KERNEL_HOT_RESTART_METADATA_FORMAT_VERSION,
        engine: KERNEL_XDP_PLUGIN_RUNTIME_ENGINE.to_string(),
        xdp_attachments: attachments.iter().map(|att| KernelHotRestartXDPAttachment { ifindex: att.ifindex, flags: att.flags as i64, program_id }).collect(),
        tc_attachments: GoSlice::from_vec(kernel_xdp_plugin_tc_fallback_metadata(fallbacks)),
        ..Default::default()
    };
    write_kernel_runtime_metadata(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE, &meta)
}

/// Detaches what a predecessor's dispatcher handed over: its XDP
/// attachments (only while they still run its program) and its TC
/// positions.
fn detach_xdp_plugin_handoff(handoff: &KernelHotRestartMetadata) -> Result<()> {
    let mut failures: Vec<anyhow::Error> = Vec::new();
    for item in handoff.xdp_attachments.iter() {
        if let Err(err) = detach_owned_xdp_plugin_attachment(&XdpAttachment { ifindex: item.ifindex, flags: item.flags as u32 }, item.program_id) {
            failures.push(anyhow!("ifindex {}: {err:#}", item.ifindex));
        }
    }
    if let Err(err) = detach_kernel_xdp_plugin_tc_fallback_metadata(&handoff.tc_attachments) {
        failures.push(err);
    }
    join_error_list(failures)
}

/// For a process without the XDP plugin pipeline (a build without the
/// `xdp` feature): detaches what a predecessor's dispatcher handed over,
/// or what a crashed owner left, and drops its state, as the pipeline does
/// once no XDP hook remains. Returns how many attachments were let go.
pub fn release_xdp_plugin_leftovers() -> Result<usize> {
    let Some(handoff) = read_xdp_plugin_hot_restart_handoff()? else {
        cleanup_orphan_xdp_plugin_runtime_state()?;
        return Ok(0);
    };
    clear_kernel_runtime_metadata(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE);
    detach_xdp_plugin_handoff(&handoff)?;
    clear_kernel_hot_restart_state(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE);
    Ok(handoff.xdp_attachments.len() + handoff.tc_attachments.len())
}

/// Go `cleanupOrphanXDPPluginRuntimeState`: detaches what a crashed
/// owner's metadata records.
pub fn cleanup_orphan_xdp_plugin_runtime_state() -> Result<()> {
    let meta = match read_kernel_runtime_metadata(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE) {
        Ok(meta) => meta,
        Err(err) if kernel_metadata_not_exist(&err) => {
            clear_kernel_runtime_metadata(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE);
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    if meta.engine != KERNEL_XDP_PLUGIN_RUNTIME_ENGINE {
        return Err(anyhow!("xdp plugin runtime metadata has unexpected engine {}", quote(&meta.engine)));
    }
    if kernel_metadata_owner_alive(&meta) {
        return Err(anyhow!("another Veer process still owns the xdp plugin dispatcher"));
    }
    let mut failures = Vec::new();
    for item in meta.xdp_attachments.iter() {
        let att = XdpAttachment { ifindex: item.ifindex, flags: item.flags as u32 };
        if let Err(err) = detach_owned_xdp_plugin_attachment(&att, item.program_id) {
            failures.push(anyhow!("detach orphan xdp plugin from ifindex {}: {err:#}", item.ifindex));
        }
    }
    // The tcx links of a process that is gone went with it; only cls_bpf
    // filters outlive their owner.
    let filters: Vec<KernelHotRestartTCAttachment> = meta.tc_attachments.iter().filter(|item| !item.tcx).cloned().collect();
    if let Err(err) = detach_kernel_xdp_plugin_tc_fallback_metadata(&filters) {
        failures.push(err);
    }
    join_error_list(failures)?;
    clear_kernel_runtime_metadata(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE);
    Ok(())
}

#[cfg(test)]
pub(crate) mod live_tests;
#[cfg(test)]
pub(crate) mod tests;
