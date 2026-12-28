//! Port of internal/app/kernel_runtime_hotrestart_linux.go: what a TC or
//! XDP runtime hands to the next process on a hot restart (the metadata
//! file, its validation, the orphan and stale-state cleanups) and what a
//! successor adopts from it.
//!
//! The pin paths, the environment, the preserved-map lists, the adoption
//! rules (which pinned map becomes which successor map), the map-by-map
//! check and the pins themselves are veer-ebpf's `hotrestart` module (and
//! its `layout_copy`); this module keeps Go's names for them and adds the
//! app side: `meta.json` as Go's `kernelHotRestartMetadata` (the generated
//! [`KernelHotRestartMetadata`], written with Go's encoding/json rules so a
//! Go successor reads what a Rust predecessor wrote and the other way
//! round), the owner identity, the candidate rules and pending flow purges
//! a successor needs for flow continuity, and the cleanups.
//!
//! Go's `*kernelHotRestartIncompatibleError` is veer-ebpf's
//! `Error::HotRestartIncompatible`, found in an anyhow chain by
//! [`is_kernel_hot_restart_incompatible`].

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::os::fd::RawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_ebpf::hotrestart::{self, LayoutRule, MapFits, MapSource, TcPosition};
use veer_ebpf::layout_copy::LayoutCopy;
use veer_ebpf::netlink as tcnl;
use veer_ebpf::{CollectionSpec, Map, MapDescriptor};
use veer_gocompat::json::{self, GoSlice};
use veer_gocompat::log;
use veer_gocompat::os::PathError;

use crate::config::go_trim_space;
use crate::kernel_capacity::KernelMapCapacities;
use crate::kernel_dualstack_maps_linux::{KERNEL_NAT_PEERS_MAP_NAME_V4, KERNEL_NAT_PEERS_MAP_NAME_V6, KERNEL_NAT_PORTS_MAP_NAME_V4, KERNEL_NAT_PORTS_MAP_NAME_V6};
use crate::kernel_load_settings_linux::{kernel_load_settings_tag, KernelLoadSettings};
use crate::kernel_rule_id::valid_kernel_dataplane_rule_id;
use crate::kernel_runtime::{KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};
use crate::kernel_runtime_linux::{
    KernelAttachment, KernelFlowPurgeTarget, TcRuntimeState, EMBEDDED_FORWARD_TC_OBJECT, KERNEL_STATS_MAP_NAME, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4,
    KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
};
use crate::kernel_runtime_log::{kernel_rule_log_kind, kernel_rule_log_owner_id};
use crate::kernel_runtime_view_linux::{
    count_kernel_runtime_flow_entries_exact, count_kernel_runtime_nat_entries_exact, kernel_runtime_map_refs_by_name, KernelRuntimeMapCountSnapshot,
    KernelRuntimeMapEngine,
};
use crate::kernel_tc_tcx_linux::{close_kernel_tcx_attachments, detach_kernel_tcx_predecessor_links, load_kernel_tcx_predecessor_attachment};
use crate::kernel_runtime_xdp_linux::{detach_xdp_attachment, XdpAttachment, XdpRuntimeState, EMBEDDED_FORWARD_XDP_OBJECT};
use crate::model::{KernelHotRestartCandidateRule, KernelHotRestartFlowPurgeDescriptor, KernelHotRestartMetadata, KernelHotRestartTCAttachment, KernelHotRestartXDPAttachment, Rule};
use crate::runtime_env::preferred_environment_value;

/// Go `veerHotRestartMarkerEnv`.
pub const VEER_HOT_RESTART_MARKER_ENV: &str = "VEER_HOT_RESTART_MARKER";
/// Go `veerBPFStateDirEnv`.
pub const VEER_BPF_STATE_DIR_ENV: &str = "VEER_BPF_STATE_DIR";
/// Go `veerRuntimeStateDirEnv`.
pub const VEER_RUNTIME_STATE_DIR_ENV: &str = "VEER_RUNTIME_STATE_DIR";
/// Go `forwardHotRestartMarkerEnv`.
pub const FORWARD_HOT_RESTART_MARKER_ENV: &str = "FORWARD_HOT_RESTART_MARKER";
/// Go `forwardBPFStateDirEnv`.
pub const FORWARD_BPF_STATE_DIR_ENV: &str = "FORWARD_BPF_STATE_DIR";
/// Go `forwardRuntimeStateDirEnv`.
pub const FORWARD_RUNTIME_STATE_DIR_ENV: &str = "FORWARD_RUNTIME_STATE_DIR";
/// Go `defaultForwardBPFStateDir`.
pub const DEFAULT_FORWARD_BPF_STATE_DIR: &str = hotrestart::DEFAULT_BPF_STATE_DIR;
/// Go `hotRestartSkipStatsSuffix`.
pub const HOT_RESTART_SKIP_STATS_SUFFIX: &str = hotrestart::SKIP_STATS_SUFFIX;
/// Go `kernelHotRestartMetadataFormatVersion` (strict: object hash).
pub const KERNEL_HOT_RESTART_METADATA_FORMAT_VERSION: i64 = hotrestart::METADATA_FORMAT_VERSION;
/// Go `kernelHotRestartMetadataFormatVersionABI` (compat token).
pub const KERNEL_HOT_RESTART_METADATA_FORMAT_VERSION_ABI: i64 = hotrestart::METADATA_FORMAT_VERSION_ABI;
/// Go `kernelHotRestartCompatModeABI`.
pub const KERNEL_HOT_RESTART_COMPAT_MODE_ABI: &str = hotrestart::COMPAT_MODE_ABI;
/// Go `kernelTCObjectName`.
pub const KERNEL_TC_OBJECT_NAME: &str = "internal/app/ebpf/forward-tc-bpf.o";
/// Go `kernelXDPObjectName`.
pub const KERNEL_XDP_OBJECT_NAME: &str = "internal/app/ebpf/forward-xdp-bpf.o";

/// Go `kernelNATMapNames`: every NAT map a runtime can hold, the port
/// classes and the mappings on shared ports, of both banks.
pub const KERNEL_NAT_MAP_NAMES: &[&str] = &[
    KERNEL_NAT_PORTS_MAP_NAME_V4,
    KERNEL_NAT_PORTS_MAP_NAME_V6,
    KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
    KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
    KERNEL_NAT_PEERS_MAP_NAME_V4,
    KERNEL_NAT_PEERS_MAP_NAME_V6,
    KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4,
    KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6,
];

// ---- incompatibility errors ----

/// Go `newKernelHotRestartIncompatibleError`: preserved state a successor
/// cannot adopt.
pub fn new_kernel_hot_restart_incompatible_error(reason: impl Into<String>) -> anyhow::Error {
    anyhow::Error::from(veer_ebpf::Error::HotRestartIncompatible(reason.into()))
}

/// The veer-ebpf hot-restart incompatibility in an error chain, if any.
fn find_incompatibility(err: &anyhow::Error) -> Option<&veer_ebpf::Error> {
    err.chain().filter_map(|e| e.downcast_ref::<veer_ebpf::Error>()).find(|e| e.is_hot_restart_incompatible())
}

/// Go `isKernelHotRestartIncompatible`.
pub fn is_kernel_hot_restart_incompatible(err: &anyhow::Error) -> bool {
    find_incompatibility(err).is_some()
}

/// Go `kernelHotRestartIncompatibilityReason`: the incompatibility's own
/// reason, without the context around it; the whole error otherwise.
pub fn kernel_hot_restart_incompatibility_reason(err: &anyhow::Error) -> String {
    match find_incompatibility(err) {
        Some(e) => e.root().to_string(),
        None => format!("{err:#}"),
    }
}

// ---- the adopted map state ----

/// Go `kernelHotRestartMapState`: what a successor adopts, built by
/// veer-ebpf's `build_tc_state`/`build_xdp_state`.
#[derive(Debug, Default)]
pub struct KernelHotRestartMapState {
    /// MapReplacements, by the successor's map name.
    pub replacements: BTreeMap<String, Map>,
    /// Preserved maps the successor copies into its own maps of a grown
    /// value layout instead of adopting them (kernelTCMapLayoutRules).
    pub layout_copies: Vec<LayoutCopy>,
    /// The preserved layout of each copied map, by successor name: the
    /// capacity its map takes (Go read it from `copy.source`).
    pub layout_copy_sources: BTreeMap<String, MapDescriptor>,
    pub actual_capacities: KernelMapCapacities,
    pub old_stats_map: Option<Map>,
    pub predecessor_attachments: Vec<KernelAttachment>,
    pub tc_flow_migration_flags: u32,
    pub xdp_flow_migration_flags: u32,
}

impl KernelHotRestartMapState {
    /// The app state of veer-ebpf's adoption decision.
    pub fn from_map_state(state: hotrestart::MapState) -> KernelHotRestartMapState {
        KernelHotRestartMapState {
            replacements: state.replacements,
            actual_capacities: KernelMapCapacities {
                rules: state.actual.rules,
                flows: state.actual.flows,
                nat_ports: state.actual.nat_ports,
                ipv6: state.actual.ipv6,
            },
            old_stats_map: state.old_stats_map,
            tc_flow_migration_flags: state.tc_flow_migration_flags,
            xdp_flow_migration_flags: state.xdp_flow_migration_flags,
            ..Default::default()
        }
    }

    /// The descriptors of the replacements.
    pub fn replacement_descriptors(&self) -> BTreeMap<String, MapDescriptor> {
        self.replacements.iter().map(|(name, m)| (name.clone(), m.descriptor())).collect()
    }

    /// Go `planLayoutCopies`: checks every preserved map as
    /// `validateKernelHotRestartMapReplacements` does, and moves the maps
    /// the layout rules let the successor copy out of the replacements,
    /// into `layout_copies`.
    pub fn plan_layout_copies(&mut self, spec: &CollectionSpec, flexible: &[&str], rules: &dyn Fn(&str) -> Option<LayoutRule>) -> Result<()> {
        let mut comparisons = hotrestart::compare_replacements(spec, &self.replacement_descriptors(), flexible, rules);
        if let Some(err) = comparisons.iter_mut().find_map(|comparison| comparison.error.take()) {
            return Err(err.into());
        }
        for comparison in comparisons {
            if !comparison.copied {
                continue;
            }
            let (Some(actual), Some(desired), Some(rule)) = (comparison.actual, comparison.desired, rules(&comparison.name)) else { continue };
            let Some(source) = self.replacements.remove(&comparison.name) else { continue };
            self.layout_copy_sources.insert(comparison.name.clone(), actual);
            self.layout_copies.push(LayoutCopy::new(&comparison.name, source, rule, actual, desired));
        }
        Ok(())
    }

    /// Go `capacitySources`: the preserved maps whose capacity the
    /// successor's maps take, the adopted ones and the copied ones, as
    /// descriptors.
    pub fn capacity_sources(&self, replacements: &HashMap<String, &Map>) -> BTreeMap<String, MapDescriptor> {
        let mut sources: BTreeMap<String, MapDescriptor> = replacements.iter().map(|(name, m)| (name.clone(), m.descriptor())).collect();
        for (name, descriptor) in &self.layout_copy_sources {
            sources.insert(name.clone(), *descriptor);
        }
        sources
    }

    /// Go `copyLayouts`: the first pass of every layout copy into the
    /// successor's collection.
    pub fn copy_layouts(&mut self, maps: &BTreeMap<String, Map>) -> Result<Vec<String>> {
        let mut done = Vec::new();
        for copy in &mut self.layout_copies {
            let result = copy.copy_into(maps)?;
            done.push(format!("{} ({} entries, {}-byte values into {})", copy.name, result.copied, copy.from_value_size, copy.to_value_size));
        }
        Ok(done)
    }

    /// Go `catchUpLayouts`: the second pass of every layout copy, then the
    /// preserved maps go. Go returns both the done list and the joined
    /// errors.
    pub fn catch_up_layouts(&mut self, maps: &BTreeMap<String, Map>) -> (Vec<String>, Option<anyhow::Error>) {
        let mut done = Vec::new();
        let mut errs = Vec::new();
        for copy in &self.layout_copies {
            match copy.catch_up(maps) {
                Ok(result) => {
                    if result.added + result.updated + result.deleted > 0 {
                        done.push(format!("{} ({} added, {} updated, {} closed)", copy.name, result.added, result.updated, result.deleted));
                    }
                }
                Err(err) => errs.push(err.to_string()),
            }
        }
        self.close_layout_copies();
        // errors.Join: one message per line.
        let err = if errs.is_empty() { None } else { Some(anyhow!("{}", errs.join("\n"))) };
        (done, err)
    }

    /// Go `closeLayoutCopies`.
    pub fn close_layout_copies(&mut self) {
        for copy in &mut self.layout_copies {
            copy.close();
        }
    }

    /// Go `replacementMapNames`: sorted.
    pub fn replacement_map_names(&self) -> Vec<String> {
        self.replacements.keys().cloned().collect()
    }

    /// Go `close`: releases the predecessor's tcx links (without detaching
    /// them) and every preserved map.
    pub fn close(&mut self) {
        close_kernel_tcx_attachments(&self.predecessor_attachments);
        self.replacements.clear();
        self.old_stats_map = None;
        self.close_layout_copies();
    }
}

/// Go `kernelHotRestartValidationOptions`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelHotRestartValidationOptions {
    pub engine: String,
    pub object_hash: String,
    pub compat_token: String,
}

// ---- metadata ----

/// Go `kernelHotRestartTCMetadata`: the TC positions a successor replaces
/// in place.
pub fn kernel_hot_restart_tc_metadata(attachments: &[KernelAttachment], object_hash: &str) -> KernelHotRestartMetadata {
    let tc_attachments = attachments
        .iter()
        .filter_map(|att| att.key())
        .map(|key| KernelHotRestartTCAttachment { link_index: key.link_index, parent: key.parent, priority: key.priority, handle: key.handle, tcx: key.tcx })
        .collect();
    KernelHotRestartMetadata {
        format_version: KERNEL_HOT_RESTART_METADATA_FORMAT_VERSION,
        engine: KERNEL_ENGINE_TC.to_string(),
        object_hash: go_trim_space(object_hash).to_string(),
        tc_attachments: GoSlice::from_vec(tc_attachments),
        ..Default::default()
    }
}

/// The veer-ebpf position of a metadata TC attachment.
pub fn kernel_hot_restart_tc_position(item: &KernelHotRestartTCAttachment) -> TcPosition {
    TcPosition { link_index: item.link_index as i32, parent: item.parent, priority: item.priority, handle: item.handle, tcx: item.tcx }
}

/// The BpfFilter of a cls_bpf position.
fn kernel_hot_restart_filter(item: &KernelHotRestartTCAttachment) -> tcnl::BpfFilter {
    tcnl::BpfFilter {
        link_index: item.link_index as i32,
        parent: item.parent,
        priority: item.priority,
        handle: item.handle,
        protocol: tcnl::ETH_P_ALL,
        ..Default::default()
    }
}

/// Go `kernelAttachmentsFromHotRestartMetadata`: the predecessor's
/// positions; tcx positions open the links it pinned.
pub fn kernel_attachments_from_hot_restart_metadata(items: &[KernelHotRestartTCAttachment]) -> Vec<KernelAttachment> {
    let mut attachments = Vec::with_capacity(items.len());
    for item in items {
        if item.link_index <= 0 || item.parent == 0 || item.priority == 0 || item.handle == 0 {
            continue;
        }
        if item.tcx {
            if let Some(att) = load_kernel_tcx_predecessor_attachment(&kernel_hot_restart_tc_position(item)) {
                attachments.push(att);
            }
            continue;
        }
        attachments.push(KernelAttachment { filter: Some(kernel_hot_restart_filter(item)), tcx: None });
    }
    attachments
}

/// Go `kernelHotRestartXDPMetadata`.
pub fn kernel_hot_restart_xdp_metadata(attachments: &[XdpAttachment], object_hash: &str) -> KernelHotRestartMetadata {
    let xdp_attachments = attachments
        .iter()
        .map(|att| KernelHotRestartXDPAttachment { ifindex: att.ifindex, flags: att.flags as i64, program_id: 0 })
        .collect();
    KernelHotRestartMetadata {
        format_version: KERNEL_HOT_RESTART_METADATA_FORMAT_VERSION,
        engine: KERNEL_ENGINE_XDP.to_string(),
        object_hash: go_trim_space(object_hash).to_string(),
        xdp_attachments: GoSlice::from_vec(xdp_attachments),
        ..Default::default()
    }
}

/// Go `kernelTCHotRestartCompatToken`.
pub fn kernel_tc_hot_restart_compat_token(enable_traffic_stats: bool) -> &'static str {
    hotrestart::tc_compat_token(enable_traffic_stats)
}

/// Go `kernelXDPHotRestartCompatToken`.
pub fn kernel_xdp_hot_restart_compat_token(enable_traffic_stats: bool) -> &'static str {
    hotrestart::xdp_compat_token(enable_traffic_stats)
}

/// Go `kernelTCHotRestartValidationOptions`.
pub fn kernel_tc_hot_restart_validation_options(object_hash: &str, enable_traffic_stats: bool) -> KernelHotRestartValidationOptions {
    KernelHotRestartValidationOptions {
        engine: KERNEL_ENGINE_TC.to_string(),
        object_hash: go_trim_space(object_hash).to_string(),
        compat_token: kernel_tc_hot_restart_compat_token(enable_traffic_stats).to_string(),
    }
}

/// Go `kernelXDPHotRestartValidationOptions`.
pub fn kernel_xdp_hot_restart_validation_options(object_hash: &str, enable_traffic_stats: bool) -> KernelHotRestartValidationOptions {
    KernelHotRestartValidationOptions {
        engine: KERNEL_ENGINE_XDP.to_string(),
        object_hash: go_trim_space(object_hash).to_string(),
        compat_token: kernel_xdp_hot_restart_compat_token(enable_traffic_stats).to_string(),
    }
}

/// Go `kernelHotRestartMetadataWithABI`: format 2, ABI compat mode.
pub fn kernel_hot_restart_metadata_with_abi(mut meta: KernelHotRestartMetadata, compat_token: &str) -> KernelHotRestartMetadata {
    meta.format_version = KERNEL_HOT_RESTART_METADATA_FORMAT_VERSION_ABI;
    meta.compat_mode = KERNEL_HOT_RESTART_COMPAT_MODE_ABI.to_string();
    meta.compat_token = go_trim_space(compat_token).to_string();
    meta
}

/// Go `kernelHotRestartTCMetadataForHotRestart`.
pub fn kernel_hot_restart_tc_metadata_for_hot_restart(attachments: &[KernelAttachment], object_hash: &str, enable_traffic_stats: bool) -> KernelHotRestartMetadata {
    kernel_hot_restart_metadata_with_abi(kernel_hot_restart_tc_metadata(attachments, object_hash), kernel_tc_hot_restart_compat_token(enable_traffic_stats))
}

/// Go `kernelHotRestartXDPMetadataForHotRestart`.
pub fn kernel_hot_restart_xdp_metadata_for_hot_restart(attachments: &[XdpAttachment], object_hash: &str, enable_traffic_stats: bool) -> KernelHotRestartMetadata {
    kernel_hot_restart_metadata_with_abi(kernel_hot_restart_xdp_metadata(attachments, object_hash), kernel_xdp_hot_restart_compat_token(enable_traffic_stats))
}

impl TcRuntimeState {
    /// Go `runtimeMetadata`: describes the running TC runtime, with the
    /// compat token a hot restart would hand over, so `veer hot-restart
    /// check` can compare it with the token of the binary about to start.
    pub fn runtime_metadata(&self) -> KernelHotRestartMetadata {
        kernel_hot_restart_metadata_with_abi(
            kernel_hot_restart_tc_metadata(&self.attachments, ""),
            kernel_tc_hot_restart_compat_token(self.conf.enable_traffic_stats),
        )
    }
}

impl XdpRuntimeState {
    /// Go `runtimeMetadata`: the XDP counterpart of the TC runtime's.
    pub fn runtime_metadata(&self) -> KernelHotRestartMetadata {
        kernel_hot_restart_metadata_with_abi(
            kernel_hot_restart_xdp_metadata(&self.attachments, ""),
            kernel_xdp_hot_restart_compat_token(self.conf.prepare_options.enable_traffic_stats),
        )
    }
}

/// Go `kernelHotRestartMetadataWithRuleState`: the candidate rules (by rule
/// ID, the first of an ID wins) and the pending flow purges, both sorted.
pub fn kernel_hot_restart_metadata_with_rule_state(
    mut meta: KernelHotRestartMetadata,
    rules: &[Rule],
    pending: &BTreeSet<KernelFlowPurgeTarget>,
) -> KernelHotRestartMetadata {
    let mut by_id: BTreeMap<u32, KernelHotRestartCandidateRule> = BTreeMap::new();
    for rule in rules {
        if !valid_kernel_dataplane_rule_id(rule.id) {
            continue;
        }
        let id = rule.id as u32;
        by_id.entry(id).or_insert_with(|| KernelHotRestartCandidateRule {
            rule_id: id,
            owner_kind: kernel_rule_log_kind(rule),
            owner_id: kernel_rule_log_owner_id(rule),
            owner_key: go_trim_space(&rule.kernel_owner_key).to_string(),
            in_interface: rule.in_interface.clone(),
            in_ip: rule.in_ip.clone(),
            in_port: rule.in_port,
            out_interface: rule.out_interface.clone(),
            out_ip: rule.out_ip.clone(),
            out_source_ip: rule.out_source_ip.clone(),
            out_port: rule.out_port,
            protocol: rule.protocol.clone(),
            transparent: rule.transparent,
            kernel_mode: rule.kernel_mode.clone(),
            kernel_nat_type: rule.kernel_nat_type.clone(),
            kernel_redirect_mode: rule.kernel_redirect_mode.clone(),
        });
    }
    meta.candidate_rules = GoSlice::from_vec(by_id.into_values().collect());
    // The set iterates in (rule_id, rule_revision, if_index) order, Go's
    // sort order.
    meta.pending_flow_purges = GoSlice::from_vec(
        pending
            .iter()
            .filter(|target| target.rule_id != 0)
            .map(|target| KernelHotRestartFlowPurgeDescriptor { rule_id: target.rule_id, rule_revision: target.rule_revision, if_index: target.if_index })
            .collect(),
    );
    meta
}

/// Go `kernelCandidateRulesFromHotRestartMetadata`: the predecessor's rules
/// as candidates for rule ID stabilization.
pub fn kernel_candidate_rules_from_hot_restart_metadata(meta: &KernelHotRestartMetadata) -> Vec<Rule> {
    let mut out = Vec::with_capacity(meta.candidate_rules.len());
    let mut seen = BTreeSet::new();
    for item in meta.candidate_rules.iter() {
        if item.rule_id == 0 || go_trim_space(&item.owner_kind).is_empty() || go_trim_space(&item.protocol).is_empty() {
            continue;
        }
        if !seen.insert(item.rule_id) {
            continue;
        }
        out.push(Rule {
            id: item.rule_id as i64,
            in_interface: item.in_interface.clone(),
            in_ip: item.in_ip.clone(),
            in_port: item.in_port,
            out_interface: item.out_interface.clone(),
            out_ip: item.out_ip.clone(),
            out_source_ip: item.out_source_ip.clone(),
            out_port: item.out_port,
            protocol: item.protocol.clone(),
            enabled: true,
            transparent: item.transparent,
            kernel_log_kind: go_trim_space(&item.owner_kind).to_string(),
            kernel_log_owner_id: item.owner_id,
            kernel_owner_key: go_trim_space(&item.owner_key).to_string(),
            kernel_mode: item.kernel_mode.clone(),
            kernel_nat_type: item.kernel_nat_type.clone(),
            kernel_redirect_mode: item.kernel_redirect_mode.clone(),
            ..Default::default()
        });
    }
    out
}

/// Go `kernelFlowPurgeTargetsFromHotRestartMetadata` (empty for Go's nil).
pub fn kernel_flow_purge_targets_from_hot_restart_metadata(meta: &KernelHotRestartMetadata) -> BTreeSet<KernelFlowPurgeTarget> {
    meta.pending_flow_purges
        .iter()
        .filter(|item| item.rule_id != 0)
        .map(|item| KernelFlowPurgeTarget { rule_id: item.rule_id, rule_revision: item.rule_revision, if_index: item.if_index })
        .collect()
}

// ---- object hash and validation ----

/// Go `kernelHotRestartObjectHash`: identifies the programs an object gives
/// with the given load-time settings.
pub fn kernel_hot_restart_object_hash(object_bytes: &[u8], object_name: &str, settings_tag: &str) -> Result<String> {
    if object_bytes.is_empty() {
        return Err(anyhow!("embedded eBPF object {} is empty", go_trim_space(object_name)));
    }
    let mut hash = Sha256::new();
    hash.update(object_bytes);
    hash.update([0u8]);
    hash.update(settings_tag.as_bytes());
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Go `kernelTCHotRestartObjectHash`. Every load-time setting enters it
/// (the terminal table included), while only traffic statistics enter the
/// compat token: the terminal table leaves the flow layout as it is.
pub fn kernel_tc_hot_restart_object_hash(settings: KernelLoadSettings) -> Result<String> {
    kernel_hot_restart_object_hash(&EMBEDDED_FORWARD_TC_OBJECT.get(), KERNEL_TC_OBJECT_NAME, &kernel_load_settings_tag(settings))
}

/// Go `kernelXDPHotRestartObjectHash`.
pub fn kernel_xdp_hot_restart_object_hash(enable_traffic_stats: bool) -> Result<String> {
    kernel_hot_restart_object_hash(&EMBEDDED_FORWARD_XDP_OBJECT.get(), KERNEL_XDP_OBJECT_NAME, &kernel_load_settings_tag(KernelLoadSettings::traffic_stats(enable_traffic_stats)))
}

/// The fields of the metadata veer-ebpf's validation reads.
fn loader_metadata(meta: &KernelHotRestartMetadata) -> hotrestart::Metadata {
    hotrestart::Metadata {
        format_version: meta.format_version,
        engine: meta.engine.clone(),
        object_hash: meta.object_hash.clone(),
        compat_mode: meta.compat_mode.clone(),
        compat_token: meta.compat_token.clone(),
        owner_pid: meta.owner_pid,
        owner_start_ticks: meta.owner_start_ticks,
        ..Default::default()
    }
}

/// Go `validateKernelHotRestartMetadata` (strict, no compat token).
pub fn validate_kernel_hot_restart_metadata(meta: &KernelHotRestartMetadata, engine: &str, object_hash: &str) -> Result<()> {
    validate_kernel_hot_restart_metadata_with_options(
        meta,
        &KernelHotRestartValidationOptions { engine: engine.to_string(), object_hash: object_hash.to_string(), compat_token: String::new() },
    )
}

/// Go `validateKernelHotRestartMetadataWithOptions`: format 1 (or 2
/// without a compat mode) compares object hashes, format 2 with the ABI
/// mode compat tokens; anything else is incompatible.
pub fn validate_kernel_hot_restart_metadata_with_options(meta: &KernelHotRestartMetadata, opts: &KernelHotRestartValidationOptions) -> Result<()> {
    hotrestart::validate_metadata(&loader_metadata(meta), &opts.engine, &opts.object_hash, &opts.compat_token).map_err(anyhow::Error::from)
}

// ---- marker and paths ----

/// Go `kernelHotRestartMarkerPath`.
pub fn kernel_hot_restart_marker_path() -> String {
    preferred_environment_value(VEER_HOT_RESTART_MARKER_ENV, FORWARD_HOT_RESTART_MARKER_ENV)
}

/// Go `kernelHotRestartRequested`: the marker file exists.
pub fn kernel_hot_restart_requested() -> bool {
    hotrestart::requested()
}

/// Go `kernelHotRestartSkipStatsMarkerPath`.
pub fn kernel_hot_restart_skip_stats_marker_path() -> String {
    let path = kernel_hot_restart_marker_path();
    if path.is_empty() {
        return String::new();
    }
    format!("{path}{HOT_RESTART_SKIP_STATS_SUFFIX}")
}

/// Go `kernelHotRestartSkipStatsRequested`.
pub fn kernel_hot_restart_skip_stats_requested() -> bool {
    hotrestart::skip_stats_requested()
}

/// Go `kernelMetadataStateRoot`: the JSON metadata root.
pub fn kernel_metadata_state_root() -> PathBuf {
    hotrestart::metadata_root()
}

/// Go `kernelHotRestartEngineDir`: `<bpffs>/hot-restart/<engine>`.
pub fn kernel_hot_restart_engine_dir(engine: &str) -> PathBuf {
    hotrestart::engine_dir(engine)
}

/// Go `kernelHotRestartStateExists`.
pub fn kernel_hot_restart_state_exists(engine: &str) -> bool {
    hotrestart::state_exists(engine)
}

/// Go `kernelHotRestartPinPath`.
pub fn kernel_hot_restart_pin_path(engine: &str, map_name: &str) -> PathBuf {
    hotrestart::pin_path(engine, map_name)
}

/// Go `kernelHotRestartMetadataPath`.
pub fn kernel_hot_restart_metadata_path(engine: &str) -> PathBuf {
    hotrestart::metadata_path(engine)
}

/// Go `kernelHotRestartMetadataDir`.
pub fn kernel_hot_restart_metadata_dir(engine: &str) -> PathBuf {
    parent_dir(&kernel_hot_restart_metadata_path(engine))
}

/// Go `kernelRuntimeStateDir`.
pub fn kernel_runtime_state_dir(engine: &str) -> PathBuf {
    parent_dir(&kernel_runtime_metadata_path(engine))
}

/// Go `kernelRuntimeMetadataPath`.
pub fn kernel_runtime_metadata_path(engine: &str) -> PathBuf {
    hotrestart::runtime_metadata_path(engine)
}

fn parent_dir(path: &Path) -> PathBuf {
    path.parent().map(Path::to_path_buf).unwrap_or_default()
}

/// Go `clearKernelHotRestartState`: drops the pins and the metadata.
pub fn clear_kernel_hot_restart_state(engine: &str) {
    hotrestart::clear_state(engine);
}

/// Go `clearKernelRuntimeMetadata`.
pub fn clear_kernel_runtime_metadata(engine: &str) {
    let _ = std::fs::remove_dir_all(kernel_runtime_state_dir(engine));
}

// ---- metadata files ----

/// Go `os.IsNotExist(err)` of a metadata read.
pub fn kernel_metadata_not_exist(err: &anyhow::Error) -> bool {
    err.chain().filter_map(|e| e.downcast_ref::<PathError>()).any(PathError::is_not_exist)
}

/// Go's `*os.PathError` of a metadata file operation, kept typed so
/// callers can test `os.IsNotExist`.
fn file_error(op: &str, path: &Path, err: std::io::Error) -> anyhow::Error {
    anyhow::Error::new(PathError::new(op, &path.to_string_lossy(), err))
}

/// Go `os.MkdirAll(dir, 0o755)`.
fn mkdir_all(dir: &Path) -> Result<()> {
    veer_gocompat::os::mkdir_all(&dir.to_string_lossy(), 0o755).map_err(anyhow::Error::new)
}

/// Go `os.WriteFile(path, data, 0o644)`.
fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(path)
        .map_err(|err| file_error("open", path, err))?;
    file.write_all(data).map_err(|err| file_error("write", path, err))
}

/// Writes metadata like Go's `writeKernel*Metadata`: owner filled in,
/// `json.Marshal`, no trailing newline. Not in Go: a file that already
/// holds these bytes is left alone. The runtime metadata is written after
/// every reconcile, so every rule change, and it rarely changes; the state
/// directory is under the install directory, on disk.
fn write_metadata(dir: &Path, path: &Path, meta: &KernelHotRestartMetadata, what: &str) -> Result<()> {
    mkdir_all(dir).map_err(|err| err.context(format!("create {what} metadata dir {}", veer_gocompat::fmt::quote(&dir.to_string_lossy()))))?;
    let meta = populate_kernel_metadata_owner(meta.clone());
    let data = json::marshal(&meta).map_err(|err| anyhow!("marshal {what} metadata: {err}"))?;
    if std::fs::read(path).is_ok_and(|current| current == data) {
        return Ok(());
    }
    write_file(path, &data).map_err(|err| err.context(format!("write {what} metadata")))
}

/// Go `writeKernelHotRestartMetadata`.
pub fn write_kernel_hot_restart_metadata(engine: &str, meta: &KernelHotRestartMetadata) -> Result<()> {
    write_metadata(&kernel_hot_restart_metadata_dir(engine), &kernel_hot_restart_metadata_path(engine), meta, "hot restart")
}

/// Go `writeKernelRuntimeMetadata`.
pub fn write_kernel_runtime_metadata(engine: &str, meta: &KernelHotRestartMetadata) -> Result<()> {
    write_metadata(&kernel_runtime_state_dir(engine), &kernel_runtime_metadata_path(engine), meta, "runtime")
}

/// Go's `json.Unmarshal` of a metadata file (unknown fields ignored).
pub fn parse_kernel_hot_restart_metadata(data: &[u8]) -> Result<KernelHotRestartMetadata> {
    let mut meta = KernelHotRestartMetadata::default();
    json::unmarshal(data, &mut meta).map_err(|err| anyhow!("{err}"))?;
    Ok(meta)
}

fn read_metadata(path: &Path) -> Result<KernelHotRestartMetadata> {
    let data = std::fs::read(path).map_err(|err| file_error("open", path, err))?;
    parse_kernel_hot_restart_metadata(&data)
}

/// Go `readKernelHotRestartMetadata`.
pub fn read_kernel_hot_restart_metadata(engine: &str) -> Result<KernelHotRestartMetadata> {
    read_metadata(&kernel_hot_restart_metadata_path(engine))
}

/// Go `readKernelRuntimeMetadata`.
pub fn read_kernel_runtime_metadata(engine: &str) -> Result<KernelHotRestartMetadata> {
    read_metadata(&kernel_runtime_metadata_path(engine))
}

/// Go `readKernelHotRestartCandidateRules`.
pub fn read_kernel_hot_restart_candidate_rules(engine: &str) -> Vec<Rule> {
    match read_kernel_hot_restart_metadata(engine) {
        Ok(meta) if veer_gocompat::strings::equal_fold(go_trim_space(&meta.engine), go_trim_space(engine)) => {
            kernel_candidate_rules_from_hot_restart_metadata(&meta)
        }
        _ => Vec::new(),
    }
}

/// Go `readKernelHotRestartFlowPurgeTargets`.
pub fn read_kernel_hot_restart_flow_purge_targets(engine: &str) -> BTreeSet<KernelFlowPurgeTarget> {
    match read_kernel_hot_restart_metadata(engine) {
        Ok(meta) if veer_gocompat::strings::equal_fold(go_trim_space(&meta.engine), go_trim_space(engine)) => {
            kernel_flow_purge_targets_from_hot_restart_metadata(&meta)
        }
        _ => BTreeSet::new(),
    }
}

/// Go `populateKernelMetadataOwner`: this process and its start time.
pub fn populate_kernel_metadata_owner(mut meta: KernelHotRestartMetadata) -> KernelHotRestartMetadata {
    meta.owner_pid = std::process::id() as i64;
    if let Ok(ticks) = kernel_process_start_ticks(meta.owner_pid) {
        meta.owner_start_ticks = ticks;
    }
    meta
}

/// Go `kernelProcessStartTicks`: field 22 of `/proc/<pid>/stat`, counted
/// after the comm field.
pub fn kernel_process_start_ticks(pid: i64) -> Result<u64> {
    if pid <= 0 {
        return Err(anyhow!("invalid pid {pid}"));
    }
    let path = format!("/proc/{pid}/stat");
    let data = std::fs::read(&path).map_err(|err| file_error("open", Path::new(&path), err))?;
    parse_kernel_process_start_ticks(pid, &String::from_utf8_lossy(&data))
}

/// The parse of [`kernel_process_start_ticks`].
pub fn parse_kernel_process_start_ticks(pid: i64, stat: &str) -> Result<u64> {
    let text = go_trim_space(stat);
    let Some(end) = text.rfind(')') else { return Err(anyhow!("parse /proc/{pid}/stat: malformed comm field")) };
    if end + 2 > text.len() {
        return Err(anyhow!("parse /proc/{pid}/stat: malformed comm field"));
    }
    let fields: Vec<&str> = text[end + 2..].split_whitespace().collect();
    if fields.len() <= 19 {
        return Err(anyhow!("parse /proc/{pid}/stat: missing start time field"));
    }
    veer_gocompat::strconv::parse_uint(fields[19], 10, 64).map_err(|err| anyhow!("parse /proc/{pid}/stat start time: {err}"))
}

/// Go `kernelMetadataOwnerAlive`: the recorded owner still runs (same pid
/// and start time).
pub fn kernel_metadata_owner_alive(meta: &KernelHotRestartMetadata) -> bool {
    if meta.owner_pid <= 0 {
        return false;
    }
    match kernel_process_start_ticks(meta.owner_pid) {
        Err(_) => false,
        Ok(current) => meta.owner_start_ticks == 0 || current == meta.owner_start_ticks,
    }
}

// ---- cleanups ----

/// Go `cleanupOrphanTCKernelRuntimeState`: when the recorded owner is gone,
/// deletes its cls_bpf positions (its tcx links went with it) and the
/// metadata.
pub fn cleanup_orphan_tc_kernel_runtime_state() -> Result<()> {
    let meta = match read_kernel_runtime_metadata(KERNEL_ENGINE_TC) {
        Ok(meta) => meta,
        Err(err) if kernel_metadata_not_exist(&err) => {
            clear_kernel_runtime_metadata(KERNEL_ENGINE_TC);
            return Ok(());
        }
        Err(err) => return Err(err.context("read tc runtime metadata")),
    };
    if kernel_metadata_owner_alive(&meta) {
        return Ok(());
    }
    for att in meta.tc_attachments.iter().filter(|att| !att.tcx) {
        let _ = tcnl::filter_del(&kernel_hot_restart_filter(att));
    }
    clear_kernel_runtime_metadata(KERNEL_ENGINE_TC);
    Ok(())
}

/// Go `cleanupOrphanXDPKernelRuntimeState`.
pub fn cleanup_orphan_xdp_kernel_runtime_state() -> Result<()> {
    let meta = match read_kernel_runtime_metadata(KERNEL_ENGINE_XDP) {
        Ok(meta) => meta,
        Err(err) if kernel_metadata_not_exist(&err) => {
            clear_kernel_runtime_metadata(KERNEL_ENGINE_XDP);
            return Ok(());
        }
        Err(err) => return Err(err.context("read xdp runtime metadata")),
    };
    if kernel_metadata_owner_alive(&meta) {
        return Ok(());
    }
    for att in meta.xdp_attachments.iter() {
        let _ = detach_xdp_attachment(&XdpAttachment { ifindex: att.ifindex, flags: att.flags as u32 });
    }
    clear_kernel_runtime_metadata(KERNEL_ENGINE_XDP);
    Ok(())
}

/// Go `cleanupStaleTCKernelHotRestartState`: detaches a handoff nobody
/// takes (tcx links from their pins, cls_bpf filters) and drops it.
pub fn cleanup_stale_tc_kernel_hot_restart_state() -> Result<()> {
    let meta = match read_kernel_hot_restart_metadata(KERNEL_ENGINE_TC) {
        Ok(meta) => meta,
        Err(err) if kernel_metadata_not_exist(&err) => {
            clear_kernel_hot_restart_state(KERNEL_ENGINE_TC);
            return Ok(());
        }
        Err(err) => return Err(err.context("read tc hot restart metadata")),
    };
    let positions: Vec<TcPosition> = meta.tc_attachments.iter().map(kernel_hot_restart_tc_position).collect();
    detach_kernel_tcx_predecessor_links(&positions);
    for att in meta.tc_attachments.iter().filter(|att| !att.tcx) {
        let _ = tcnl::filter_del(&kernel_hot_restart_filter(att));
    }
    clear_kernel_hot_restart_state(KERNEL_ENGINE_TC);
    Ok(())
}

/// For a process that runs no XDP engine (`kernel_engine_order` without
/// xdp, or a build without the `xdp` feature): detaches the XDP programs a
/// predecessor handed over or a crashed owner left, and drops their state,
/// so no XDP program keeps forwarding with maps nobody updates.
pub fn release_xdp_engine_leftovers() {
    if kernel_hot_restart_state_exists(KERNEL_ENGINE_XDP) {
        match cleanup_stale_xdp_kernel_hot_restart_state() {
            Ok(()) => log::printf!("xdp dataplane hot restart: this process runs no xdp engine; detached the predecessor's xdp programs"),
            Err(err) => log::printf!("xdp dataplane hot restart: this process runs no xdp engine; detach the predecessor's xdp programs: {err:#}"),
        }
    }
    if let Err(err) = cleanup_orphan_xdp_kernel_runtime_state() {
        log::printf!("xdp dataplane startup cleanup: xdp orphan cleanup failed: {err:#}");
    }
}

/// Go `cleanupStaleXDPKernelHotRestartState`.
pub fn cleanup_stale_xdp_kernel_hot_restart_state() -> Result<()> {
    let meta = match read_kernel_hot_restart_metadata(KERNEL_ENGINE_XDP) {
        Ok(meta) => meta,
        Err(err) if kernel_metadata_not_exist(&err) => {
            clear_kernel_hot_restart_state(KERNEL_ENGINE_XDP);
            return Ok(());
        }
        Err(err) => return Err(err.context("read xdp hot restart metadata")),
    };
    for att in meta.xdp_attachments.iter() {
        let _ = detach_xdp_attachment(&XdpAttachment { ifindex: att.ifindex, flags: att.flags as u32 });
    }
    clear_kernel_hot_restart_state(KERNEL_ENGINE_XDP);
    Ok(())
}

// ---- maps ----

/// Go `loadPinnedKernelMap`: None when nothing is pinned at the path.
pub fn load_pinned_kernel_map(path: &str) -> Result<Option<Map>> {
    if go_trim_space(path).is_empty() {
        return Ok(None);
    }
    match std::fs::metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(file_error("stat", Path::new(path), err)),
        Ok(_) => {}
    }
    Ok(Some(Map::load_pinned(path)?))
}

/// Go `kernelHotRestartMapDescriptorFromMap`: the kernel's view of the map.
pub fn kernel_hot_restart_map_descriptor_from_map(m: Option<&Map>) -> Result<MapDescriptor> {
    let m = m.ok_or_else(|| anyhow!("map is missing"))?;
    let info = m.info()?;
    Ok(MapDescriptor { map_type: info.map_type, key_size: info.key_size, value_size: info.value_size, max_entries: info.max_entries, flags: info.flags })
}

/// Go `validateKernelHotRestartMapCompatibility` (Go's name argument is
/// unused).
pub fn validate_kernel_hot_restart_map_compatibility(_name: &str, actual: &MapDescriptor, desired: &MapDescriptor, allow_smaller_capacity: bool) -> Result<()> {
    hotrestart::validate_map_compatibility(actual, desired, allow_smaller_capacity).map_err(anyhow::Error::from)
}

/// Go `validateKernelHotRestartMapReplacements`: every preserved map must
/// fit the spec, smaller capacities allowed for the flexible ones.
pub fn validate_kernel_hot_restart_map_replacements(spec: &CollectionSpec, replacements: &BTreeMap<String, Map>, flexible: &[&str]) -> Result<()> {
    let preserved: BTreeMap<String, MapDescriptor> = replacements.iter().map(|(name, m)| (name.clone(), m.descriptor())).collect();
    for comparison in hotrestart::compare_replacements(spec, &preserved, flexible, |_| None) {
        if let Some(err) = comparison.error {
            return Err(err.into());
        }
    }
    Ok(())
}

/// Go `compareKernelHotRestartMapReplacements`: every preserved map, in
/// name order, against the successor's spec.
pub fn compare_kernel_hot_restart_map_replacements(
    spec: &CollectionSpec,
    replacements: &BTreeMap<String, Map>,
    flexible: &[&str],
    rules: &dyn Fn(&str) -> Option<LayoutRule>,
) -> Vec<hotrestart::Comparison> {
    let preserved: BTreeMap<String, MapDescriptor> = replacements.iter().map(|(name, m)| (name.clone(), m.descriptor())).collect();
    hotrestart::compare_replacements(spec, &preserved, flexible, rules)
}

/// Go `kernelCollectionSpecWithReplacementMapCapacities`: a copy of the
/// spec with every adopted map at its preserved size.
pub fn kernel_collection_spec_with_replacement_map_capacities(spec: &CollectionSpec, replacements: &BTreeMap<String, Map>) -> Result<CollectionSpec> {
    let preserved: BTreeMap<String, MapDescriptor> = replacements.iter().map(|(name, m)| (name.clone(), m.descriptor())).collect();
    hotrestart::spec_with_replacement_capacities(spec, &preserved).map_err(anyhow::Error::from)
}

/// Go `pinnedKernelHotRestartMapSource`.
pub fn pinned_kernel_hot_restart_map_source(engine: &str) -> hotrestart::PinnedSource {
    hotrestart::PinnedSource::new(engine)
}

/// Go `trackKernelHotRestartMapSource`: remembers the name each map was
/// preserved under (by the fd of the map a load returned), since the
/// successor may adopt it under another.
pub struct TrackedKernelHotRestartMapSource<'a> {
    pub source: &'a dyn MapSource,
    pub origins: RefCell<HashMap<RawFd, String>>,
}

impl<'a> TrackedKernelHotRestartMapSource<'a> {
    pub fn new(source: &'a dyn MapSource) -> Self {
        TrackedKernelHotRestartMapSource { source, origins: RefCell::new(HashMap::new()) }
    }

    /// The name the map was preserved under ("" when it was not loaded
    /// through this source).
    pub fn origin(&self, m: &Map) -> String {
        self.origins.borrow().get(&m.fd()).cloned().unwrap_or_default()
    }
}

impl MapSource for TrackedKernelHotRestartMapSource<'_> {
    fn load(&self, name: &str) -> veer_ebpf::Result<Option<Map>> {
        let m = self.source.load(name)?;
        if let Some(m) = &m {
            self.origins.borrow_mut().insert(m.fd(), name.to_string());
        }
        Ok(m)
    }

    fn exists(&self, name: &str) -> veer_ebpf::Result<bool> {
        self.source.exists(name)
    }
}

/// The capacities as veer-ebpf takes them.
fn loader_capacities(c: &KernelMapCapacities) -> veer_ebpf::capacity::MapCapacities {
    veer_ebpf::capacity::MapCapacities { rules: c.rules, flows: c.flows, nat_ports: c.nat_ports, ipv6: c.ipv6 }
}

/// Go `buildTCKernelHotRestartMapState` (veer-ebpf's `build_tc_state`).
/// `fits`: the maps the successor would create itself, which it takes over
/// under their own names (not in Go).
pub fn build_tc_kernel_hot_restart_map_state(
    desired: &KernelMapCapacities,
    source: &dyn MapSource,
    skip_stats: bool,
    fits: MapFits<'_>,
) -> Result<Option<KernelHotRestartMapState>> {
    Ok(hotrestart::build_tc_state(loader_capacities(desired), source, skip_stats, fits)?.map(KernelHotRestartMapState::from_map_state))
}

/// Go `buildXDPKernelHotRestartMapState` (veer-ebpf's `build_xdp_state`);
/// `fits` as in [`build_tc_kernel_hot_restart_map_state`].
pub fn build_xdp_kernel_hot_restart_map_state(
    desired: &KernelMapCapacities,
    source: &dyn MapSource,
    skip_stats: bool,
    fits: MapFits<'_>,
) -> Result<Option<KernelHotRestartMapState>> {
    Ok(hotrestart::build_xdp_state(loader_capacities(desired), source, skip_stats, fits)?.map(KernelHotRestartMapState::from_map_state))
}

/// The capacities a successor gives its maps. It has no maps to count, so
/// `desired` is what the engine wants without a connection. When the maps
/// its predecessor left are larger, and the engine would give maps with
/// their connections (`for_counts`) just that size, they grew under load
/// and still need it: the successor then wants that size too, and keeps
/// them. Otherwise the busiest engines would go back to small maps at every
/// hot restart, with all their connections in the old bank. Maps it could
/// not keep (`fits` goes by their layout) are no reason for that size: they
/// stay beside the new ones, which then start small and grow when needed,
/// if the memory is there. Not in Go.
pub fn kernel_hot_restart_map_capacities(
    engine: &str,
    desired: KernelMapCapacities,
    fits: MapFits<'_>,
    for_counts: &dyn Fn(&KernelRuntimeMapCountSnapshot) -> KernelMapCapacities,
) -> KernelMapCapacities {
    if !kernel_hot_restart_state_exists(engine) {
        return desired;
    }
    let source = pinned_kernel_hot_restart_map_source(engine);
    // The flow and NAT maps of both banks and families.
    let maps: BTreeMap<&str, Map> =
        hotrestart::FLEXIBLE_CAPACITY_MAPS.iter().filter_map(|name| Some((*name, source.load(name).ok().flatten()?))).collect();
    let capacity = |name: &str| maps.get(name).map(|m| m.max_entries() as i64);
    let active = &hotrestart::FAMILY_BANKS[0].active;
    let (flows, nat) = (capacity(active.flows).unwrap_or(0), capacity(active.nat_ports));
    if flows <= desired.flows && nat.unwrap_or(0) <= desired.nat_ports {
        return desired;
    }
    let refs = kernel_runtime_map_refs_by_name(KernelRuntimeMapEngine::Unknown, &|name| maps.get(name));
    let (Ok(flows_entries), Ok(nat_entries)) = (count_kernel_runtime_flow_entries_exact(&refs), count_kernel_runtime_nat_entries_exact(&refs)) else {
        return desired;
    };
    let grown = for_counts(&KernelRuntimeMapCountSnapshot { flows_entries, nat_entries, ..Default::default() });
    let same_size = grown.flows == flows && nat.is_none_or(|nat| nat == grown.nat_ports);
    if same_size && hotrestart::preserved_bank_stays(active, &|name| maps.get(name), fits) {
        grown
    } else {
        desired
    }
}

/// Go `loadTCKernelHotRestartState`: the pinned TC handoff, validated; None
/// when there is none. `fits` as in
/// [`build_tc_kernel_hot_restart_map_state`].
pub fn load_tc_kernel_hot_restart_state(
    desired: &KernelMapCapacities,
    opts: &KernelHotRestartValidationOptions,
    fits: MapFits<'_>,
) -> Result<Option<KernelHotRestartMapState>> {
    if !kernel_hot_restart_state_exists(KERNEL_ENGINE_TC) {
        return Ok(None);
    }
    let meta = read_kernel_hot_restart_metadata(KERNEL_ENGINE_TC).map_err(|err| err.context("read tc hot restart metadata"))?;
    validate_kernel_hot_restart_metadata_with_options(&meta, opts).map_err(|err| err.context("validate tc hot restart metadata"))?;
    let skip_stats = kernel_hot_restart_skip_stats_requested();
    let Some(mut state) = build_tc_kernel_hot_restart_map_state(desired, &pinned_kernel_hot_restart_map_source(KERNEL_ENGINE_TC), skip_stats, fits)? else {
        return Ok(None);
    };
    state.predecessor_attachments = kernel_attachments_from_hot_restart_metadata(meta.tc_attachments.as_slice());
    if skip_stats {
        log::printf!(
            "kernel dataplane hot restart: skipping preserved {KERNEL_STATS_MAP_NAME} map for tc; counters will rebuild from live flow state"
        );
    }
    Ok(Some(state))
}

/// Go `loadXDPKernelHotRestartState`; `fits` as in
/// [`load_tc_kernel_hot_restart_state`].
pub fn load_xdp_kernel_hot_restart_state(
    desired: &KernelMapCapacities,
    opts: &KernelHotRestartValidationOptions,
    fits: MapFits<'_>,
) -> Result<Option<KernelHotRestartMapState>> {
    if !kernel_hot_restart_state_exists(KERNEL_ENGINE_XDP) {
        return Ok(None);
    }
    let meta = read_kernel_hot_restart_metadata(KERNEL_ENGINE_XDP).map_err(|err| err.context("read xdp hot restart metadata"))?;
    validate_kernel_hot_restart_metadata_with_options(&meta, opts).map_err(|err| err.context("validate xdp hot restart metadata"))?;
    let skip_stats = kernel_hot_restart_skip_stats_requested();
    let Some(state) = build_xdp_kernel_hot_restart_map_state(desired, &pinned_kernel_hot_restart_map_source(KERNEL_ENGINE_XDP), skip_stats, fits)? else {
        return Ok(None);
    };
    if skip_stats {
        log::printf!("xdp dataplane hot restart: skipping preserved {KERNEL_STATS_MAP_NAME} map; counters will rebuild from live flow state");
    }
    Ok(Some(state))
}

#[cfg(test)]
pub(crate) mod tests;
