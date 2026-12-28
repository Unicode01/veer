//! The loader side of the hot-restart handoff (internal/app
//! kernel_runtime_hotrestart_linux.go, kernel_tc_tcx_linux.go pins): where
//! a predecessor pins its maps, tail-call holders, programs and tcx links;
//! the successor's metadata check; which pinned maps a TC or XDP successor
//! adopts under which names (without an old bank in use, an active bank
//! stays where it is when the successor would create the same maps, else it
//! becomes the `*_old_*` bank); and the map-by-map check against the
//! successor's spec, with the flexible-capacity and layout-copy rules.
//!
//! Paths, names and rules are the Go daemon's, so a Rust successor adopts
//! what a Go predecessor pinned and the other way round. The app keeps the
//! orchestration (when to pin, metadata writing, attach handoff).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::err;
use crate::error::{Error, Result};
use crate::spec::{CollectionSpec, MapDescriptor, MapSpec, BPF_F_NO_PREALLOC};
use crate::types::MapType;

pub const ENGINE_TC: &str = "tc";
pub const ENGINE_XDP: &str = "xdp";
pub const ENGINE_XDP_PLUGIN: &str = "xdp-plugin";
pub const ENGINE_PLUGIN_MAPS: &str = "plugin-maps";
/// tcFlowMigrationFlagV4Old / xdpFlowMigrationFlagV4Old.
pub const FLOW_MIGRATION_FLAG_V4_OLD: u32 = 0x1;
/// tcFlowMigrationFlagV6Old / xdpFlowMigrationFlagV6Old.
pub const FLOW_MIGRATION_FLAG_V6_OLD: u32 = 0x2;
pub const METADATA_FORMAT_VERSION: i64 = 1;
pub const METADATA_FORMAT_VERSION_ABI: i64 = 2;
pub const COMPAT_MODE_ABI: &str = "abi";
pub const DEFAULT_BPF_STATE_DIR: &str = "/sys/fs/bpf/forward";
pub const SKIP_STATS_SUFFIX: &str = ".skip-stats";

/// Map names of the core objects (kernel_runtime_linux.go constants).
pub mod names {
    pub const RULES_V4: &str = "rules_v4";
    pub const RULES_V6: &str = "rules_v6";
    pub const STATS_V4: &str = "stats_v4";
    pub const FLOWS_V4: &str = "flows_v4";
    pub const FLOWS_V6: &str = "flows_v6";
    pub const FLOWS_OLD_V4: &str = "flows_old_v4";
    pub const FLOWS_OLD_V6: &str = "flows_old_v6";
    pub const NAT_PORTS_V4: &str = "nat_ports_v4";
    pub const NAT_PORTS_V6: &str = "nat_ports_v6";
    pub const NAT_PORTS_OLD_V4: &str = "nat_ports_old_v4";
    pub const NAT_PORTS_OLD_V6: &str = "nat_ports_old_v6";
    pub const NAT_PEERS_V4: &str = "nat_peers_v4";
    pub const NAT_PEERS_V6: &str = "nat_peers_v6";
    pub const NAT_PEERS_OLD_V4: &str = "nat_peers_old_v4";
    pub const NAT_PEERS_OLD_V6: &str = "nat_peers_old_v6";
    pub const TC_FLOW_MIGRATION_STATE: &str = "tc_flow_migration_state";
    /// Prog arrays a TC predecessor pins under tail-calls/.
    pub const TC_TAIL_CALL_MAPS: &[&str] =
        &["tc_prog_chain_v4", "tc_egress_nat_new_chain_v4", "tc_plugin_hooks_v4", "tc_icmp_error_chain_v4", "tc_fragment_chain_v4"];
    pub const XDP_PROG_CHAIN: &str = "xdp_prog_chain";
    pub const XDP_PLUGIN_HOOKS: &str = "xdp_plugin_hooks";
    /// The terminal table of the TC object (docs/DEVICES.md). A hot restart
    /// never preserves it: the successor programs its own.
    pub const TERMINAL_IDS: &str = "terminal_ids";
    pub const TERMINALS: &str = "terminals";
    pub const TERMINAL_STATS: &str = "terminal_stats";
    pub const TCP_LATENCY: &str = "tcp_latency_v4";
    /// The next hops of the experimental reply path, programs only; never
    /// preserved.
    pub const REPLY_L2_CACHE_V4: &str = "reply_l2_cache_v4";
}

use names::*;

fn incompatible(reason: String) -> Error {
    Error::HotRestartIncompatible(reason)
}

/// preferredEnvironmentValue: the VEER_ variable wins whenever it is set,
/// even empty; values are trimmed.
pub fn preferred_env(primary: &str, legacy: &str) -> String {
    match std::env::var(primary) {
        Ok(value) => value.trim().to_string(),
        Err(_) => std::env::var(legacy).unwrap_or_default().trim().to_string(),
    }
}

/// kernelHotRestartMarkerPath.
pub fn marker_path() -> String {
    preferred_env("VEER_HOT_RESTART_MARKER", "FORWARD_HOT_RESTART_MARKER")
}

/// kernelHotRestartRequested: the marker file exists.
pub fn requested() -> bool {
    let marker = marker_path();
    !marker.is_empty() && Path::new(&marker).exists()
}

/// kernelHotRestartSkipStatsRequested.
pub fn skip_stats_requested() -> bool {
    let marker = marker_path();
    !marker.is_empty() && Path::new(&format!("{marker}{SKIP_STATS_SUFFIX}")).exists()
}

/// kernelHotRestartStateRoot: VEER_BPF_STATE_DIR or /sys/fs/bpf/forward.
pub fn state_root() -> PathBuf {
    let path = preferred_env("VEER_BPF_STATE_DIR", "FORWARD_BPF_STATE_DIR");
    PathBuf::from(if path.is_empty() { DEFAULT_BPF_STATE_DIR.to_string() } else { path })
}

/// kernelMetadataStateRoot.
pub fn metadata_root() -> PathBuf {
    let path = preferred_env("VEER_RUNTIME_STATE_DIR", "FORWARD_RUNTIME_STATE_DIR");
    if !path.is_empty() {
        return PathBuf::from(path);
    }
    let marker = marker_path();
    if !marker.is_empty() {
        return Path::new(&marker).parent().unwrap_or(Path::new("/")).join(".kernel-state");
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join(".kernel-state");
        }
    }
    std::env::temp_dir().join("forward-kernel-state")
}

fn engine_name(engine: &str) -> String {
    engine.trim().to_lowercase()
}

/// kernelHotRestartEngineDir: `<bpffs>/hot-restart/<engine>`.
pub fn engine_dir(engine: &str) -> PathBuf {
    state_root().join("hot-restart").join(engine_name(engine))
}

/// kernelHotRestartPinPath: a preserved map.
pub fn pin_path(engine: &str, map: &str) -> PathBuf {
    engine_dir(engine).join(map)
}

/// The prog-array pin of pinKernelHotRestartTailCalls.
pub fn tail_call_pin_path(engine: &str, map: &str) -> PathBuf {
    engine_dir(engine).join("tail-calls").join(map)
}

/// kernelHotRestartProgramPinPath (the name is lowercased).
pub fn program_pin_path(engine: &str, program: &str) -> PathBuf {
    engine_dir(engine).join("programs").join(program.trim().to_lowercase())
}

/// A TC position: (ifindex, parent, priority, handle) and whether it is a
/// tcx link (kernelAttachmentKey / kernelHotRestartTCAttachment).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TcPosition {
    pub link_index: i32,
    pub parent: u32,
    pub priority: u16,
    pub handle: u32,
    pub tcx: bool,
}

/// kernelHotRestartTCXLinkPinPath: `tc/tcx-links/<ifindex>-<parent %x>-<prio>-<handle %x>`.
pub fn tcx_link_pin_path(position: &TcPosition) -> PathBuf {
    engine_dir(ENGINE_TC)
        .join("tcx-links")
        .join(format!("{}-{:x}-{}-{:x}", position.link_index, position.parent, position.priority, position.handle))
}

/// kernelHotRestartMetadataPath: `<state>/hot-restart/<engine>/meta.json`.
pub fn metadata_path(engine: &str) -> PathBuf {
    metadata_root().join("hot-restart").join(engine_name(engine)).join("meta.json")
}

/// kernelRuntimeMetadataPath: `<state>/runtime/<engine>/meta.json`.
pub fn runtime_metadata_path(engine: &str) -> PathBuf {
    metadata_root().join("runtime").join(engine_name(engine)).join("meta.json")
}

/// kernelHotRestartStateExists: the engine directory has entries.
pub fn state_exists(engine: &str) -> bool {
    std::fs::read_dir(engine_dir(engine)).map(|mut d| d.next().is_some()).unwrap_or(false)
}

/// clearKernelHotRestartState: drops the pins and the metadata. Removing a
/// tcx link pin is safe once the successor holds the link's fd.
pub fn clear_state(engine: &str) {
    let _ = std::fs::remove_dir_all(engine_dir(engine));
    if let Some(dir) = metadata_path(engine).parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// kernelTCHotRestartCompatToken.
pub fn tc_compat_token(traffic_stats: bool) -> &'static str {
    if traffic_stats {
        "tc:traffic_stats:v1"
    } else {
        "tc:base:v1"
    }
}

/// kernelXDPHotRestartCompatToken.
pub fn xdp_compat_token(traffic_stats: bool) -> &'static str {
    if traffic_stats {
        "xdp:traffic_stats:v5"
    } else {
        "xdp:base:v5"
    }
}

/// An XDP attachment of the metadata (kernelHotRestartXDPAttachment).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XdpAttachment {
    pub ifindex: i32,
    pub flags: i64,
    pub program_id: u32,
}

/// The fields of kernelHotRestartMetadata the loader side reads. The app
/// writes the full metadata with its JSON types.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Metadata {
    pub format_version: i64,
    pub engine: String,
    pub object_hash: String,
    pub compat_mode: String,
    pub compat_token: String,
    pub owner_pid: i64,
    pub owner_start_ticks: u64,
    pub tc_attachments: Vec<TcPosition>,
    pub xdp_attachments: Vec<XdpAttachment>,
}

/// Parses meta.json (encoding/json rules: unknown fields ignored).
pub fn parse_metadata(data: &[u8]) -> Result<Metadata> {
    let value: Value = serde_json::from_slice(data).map_err(|e| err!("{e}"))?;
    let text = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or("").to_string();
    let num = |item: &Value, key: &str| item.get(key).and_then(Value::as_i64).unwrap_or(0);
    let mut meta = Metadata {
        format_version: num(&value, "format_version"),
        engine: text("engine"),
        object_hash: text("object_hash"),
        compat_mode: text("compat_mode"),
        compat_token: text("compat_token"),
        owner_pid: num(&value, "owner_pid"),
        owner_start_ticks: value.get("owner_start_ticks").and_then(Value::as_u64).unwrap_or(0),
        ..Metadata::default()
    };
    for item in value.get("tc_attachments").and_then(Value::as_array).into_iter().flatten() {
        meta.tc_attachments.push(TcPosition {
            link_index: num(item, "link_index") as i32,
            parent: num(item, "parent") as u32,
            priority: num(item, "priority") as u16,
            handle: num(item, "handle") as u32,
            tcx: item.get("tcx").and_then(Value::as_bool).unwrap_or(false),
        });
    }
    for item in value.get("xdp_attachments").and_then(Value::as_array).into_iter().flatten() {
        meta.xdp_attachments.push(XdpAttachment {
            ifindex: num(item, "ifindex") as i32,
            flags: num(item, "flags"),
            program_id: num(item, "program_id") as u32,
        });
    }
    Ok(meta)
}

/// readKernelHotRestartMetadata.
pub fn read_metadata(engine: &str) -> Result<Metadata> {
    let path = metadata_path(engine);
    let data = std::fs::read(&path).map_err(|e| Error::from(e).context(format!("read {}", path.display())))?;
    parse_metadata(&data).map_err(|e| e.context(format!("parse {}", path.display())))
}

/// validateKernelHotRestartMetadataWithOptions: strict mode (format 1, or 2
/// without a compat mode) compares object hashes, ABI mode compat tokens.
pub fn validate_metadata(meta: &Metadata, engine: &str, object_hash: &str, compat_token: &str) -> Result<()> {
    let engine = engine.trim();
    let object_hash = object_hash.trim();
    let compat_token = compat_token.trim();
    if meta.engine.trim() != engine {
        return Err(incompatible(format!("metadata engine={:?} but current runtime expects {engine:?}", meta.engine)));
    }
    let strict = || -> Result<()> {
        if meta.object_hash.trim().is_empty() {
            return Err(incompatible("metadata object hash is missing".into()));
        }
        if object_hash.is_empty() {
            return Err(incompatible("current object hash is missing".into()));
        }
        if meta.object_hash.trim() != object_hash {
            return Err(incompatible(format!("metadata object hash={} but current runtime expects {object_hash}", meta.object_hash)));
        }
        Ok(())
    };
    match meta.format_version {
        METADATA_FORMAT_VERSION => strict(),
        METADATA_FORMAT_VERSION_ABI => {
            if meta.compat_mode.trim().is_empty() {
                return strict();
            }
            if meta.compat_mode.trim() != COMPAT_MODE_ABI {
                return Err(incompatible(format!("metadata compat mode={:?} is unsupported", meta.compat_mode)));
            }
            if meta.compat_token.trim().is_empty() {
                return Err(incompatible("metadata compat token is missing".into()));
            }
            if compat_token.is_empty() {
                return Err(incompatible("current compat token is missing".into()));
            }
            if meta.compat_token.trim() != compat_token {
                return Err(incompatible(format!("metadata compat token={} but current runtime expects {compat_token}", meta.compat_token)));
            }
            Ok(())
        }
        other => Err(incompatible(format!("metadata format={other} but current runtime expects {METADATA_FORMAT_VERSION}"))),
    }
}

/// kernelTCHotRestartPreservedMapNames: the maps a TC runtime pins.
pub fn tc_preserved_map_names(present: impl Fn(&str) -> bool, migration_flags: u32, skip_stats: bool) -> Vec<&'static str> {
    let mut out = vec![FLOWS_V4, NAT_PORTS_V4];
    let add = |out: &mut Vec<&'static str>, names: &[&'static str]| {
        for name in names {
            if present(name) {
                out.push(name);
            }
        }
    };
    add(&mut out, &[NAT_PEERS_V4, FLOWS_V6, NAT_PORTS_V6, NAT_PEERS_V6]);
    if migration_flags & FLOW_MIGRATION_FLAG_V4_OLD != 0 {
        add(&mut out, &[FLOWS_OLD_V4, NAT_PORTS_OLD_V4, NAT_PEERS_OLD_V4]);
    }
    if migration_flags & FLOW_MIGRATION_FLAG_V6_OLD != 0 {
        add(&mut out, &[FLOWS_OLD_V6, NAT_PORTS_OLD_V6, NAT_PEERS_OLD_V6]);
    }
    if !skip_stats {
        out.push(STATS_V4);
    }
    out
}

/// kernelXDPHotRestartPreservedMapNames; `keep_nat` when any NAT map holds
/// entries.
pub fn xdp_preserved_map_names(present: impl Fn(&str) -> bool, migration_flags: u32, keep_nat: bool, skip_stats: bool) -> Vec<&'static str> {
    let mut out = vec![FLOWS_V4];
    let add = |out: &mut Vec<&'static str>, names: &[&'static str]| {
        for name in names {
            if present(name) {
                out.push(name);
            }
        }
    };
    add(&mut out, &[FLOWS_V6]);
    if keep_nat {
        out.push(NAT_PORTS_V4);
        add(&mut out, &[NAT_PEERS_V4, NAT_PORTS_V6, NAT_PEERS_V6]);
    }
    if migration_flags & FLOW_MIGRATION_FLAG_V4_OLD != 0 {
        out.push(FLOWS_OLD_V4);
        if keep_nat {
            out.push(NAT_PORTS_OLD_V4);
            add(&mut out, &[NAT_PEERS_OLD_V4]);
        }
    }
    if migration_flags & FLOW_MIGRATION_FLAG_V6_OLD != 0 {
        out.push(FLOWS_OLD_V6);
        if keep_nat {
            add(&mut out, &[NAT_PORTS_OLD_V6, NAT_PEERS_OLD_V6]);
        }
    }
    if !skip_stats {
        out.push(STATS_V4);
    }
    out
}

/// kernelTCHotRestartFlexibleCapacityMaps (the XDP list has the same
/// names): adopted at their preserved size even when the successor wants
/// them larger.
pub const FLEXIBLE_CAPACITY_MAPS: &[&str] = &[
    FLOWS_V4,
    FLOWS_V6,
    NAT_PORTS_V4,
    NAT_PORTS_V6,
    NAT_PEERS_V4,
    NAT_PEERS_V6,
    FLOWS_OLD_V4,
    FLOWS_OLD_V6,
    NAT_PORTS_OLD_V4,
    NAT_PORTS_OLD_V6,
    NAT_PEERS_OLD_V4,
    NAT_PEERS_OLD_V6,
];

/// The maps of one bank of an address family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BankMaps {
    pub flows: &'static str,
    pub nat_ports: &'static str,
    pub nat_peers: &'static str,
}

/// An address family's active bank, and the old bank those maps become when
/// a new collection does not keep them ([`bank_stays`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FamilyBanks {
    pub active: BankMaps,
    pub old: BankMaps,
    /// The migration flag of the old bank.
    pub old_flag: u32,
}

pub const FAMILY_BANKS: [FamilyBanks; 2] = [
    FamilyBanks {
        active: BankMaps { flows: FLOWS_V4, nat_ports: NAT_PORTS_V4, nat_peers: NAT_PEERS_V4 },
        old: BankMaps { flows: FLOWS_OLD_V4, nat_ports: NAT_PORTS_OLD_V4, nat_peers: NAT_PEERS_OLD_V4 },
        old_flag: FLOW_MIGRATION_FLAG_V4_OLD,
    },
    FamilyBanks {
        active: BankMaps { flows: FLOWS_V6, nat_ports: NAT_PORTS_V6, nat_peers: NAT_PEERS_V6 },
        old: BankMaps { flows: FLOWS_OLD_V6, nat_ports: NAT_PORTS_OLD_V6, nat_peers: NAT_PEERS_OLD_V6 },
        old_flag: FLOW_MIGRATION_FLAG_V6_OLD,
    },
];

/// Whether a loaded map is the one a new collection would create under this
/// name. Not in Go, where an active bank always became the old one.
pub type MapFits<'a> = &'a dyn Fn(&str, &MapDescriptor) -> bool;

/// The [`MapFits`] of a collection made from `spec` as it stands, with the
/// capacities and allocation flags the engine gave it.
pub fn spec_fits(spec: &CollectionSpec) -> impl Fn(&str, &MapDescriptor) -> bool + '_ {
    |name, actual| spec.maps.get(name).is_some_and(|map| map.descriptor() == *actual)
}

/// The [`MapFits`] that goes by the layout of the maps in `spec` alone, for
/// who does not know the capacities the engine will ask for.
pub fn spec_layout_fits(spec: &CollectionSpec) -> impl Fn(&str, &MapDescriptor) -> bool + '_ {
    |name, actual| {
        spec.maps.get(name).is_some_and(|map| {
            let map = map.descriptor();
            let flags = layout_flags(map.flags) | actual.flags & ALLOCATION_FLAGS;
            MapDescriptor { max_entries: actual.max_entries, flags, ..map } == *actual
        })
    }
}

/// How full a map may be, in percent, for its bank to stay: beyond that a
/// new active bank gives new connections room, as it always did. The
/// adaptive capacities leave the same room (veer_sys::kernelcap,
/// ADAPTIVE_MAP_TARGET_USAGE_PCT).
pub const KEPT_BANK_MAX_USAGE_PCT: u64 = 75;

/// kernelMapLayoutRule: older value sizes that are a prefix of the current
/// layout, and the successor's maps holding entries under the same keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutRule {
    pub prefixes: &'static [u32],
    pub banks: &'static [&'static str],
}

/// kernelTCMapLayoutRules: the flow maps whose value grew by appended
/// zero-means-unset fields (flow cache records).
pub fn tc_layout_rule(name: &str) -> Option<LayoutRule> {
    match name {
        FLOWS_V4 | FLOWS_OLD_V4 => Some(LayoutRule { prefixes: &[64], banks: &[FLOWS_V4, FLOWS_OLD_V4] }),
        FLOWS_V6 | FLOWS_OLD_V6 => Some(LayoutRule { prefixes: &[112], banks: &[FLOWS_V6, FLOWS_OLD_V6] }),
        _ => None,
    }
}

/// The map flags that only choose how the kernel allocates a hash map's
/// elements: up front, or as they are inserted (BPF_F_NO_PREALLOC). The
/// programs use both alike, so a successor adopts a preserved map either
/// way and loads it with the flag it has
/// ([`spec_with_replacement_capacities`]). Not in Go.
pub const ALLOCATION_FLAGS: u32 = BPF_F_NO_PREALLOC;

/// A map's flags without [`ALLOCATION_FLAGS`].
pub fn layout_flags(flags: u32) -> u32 {
    flags & !ALLOCATION_FLAGS
}

impl LayoutRule {
    /// rule.copies: a preserved map with the actual layout may be copied,
    /// zero-extended, into a map of the desired layout.
    pub fn copies(&self, actual: &MapDescriptor, desired: &MapDescriptor) -> bool {
        if actual.value_size >= desired.value_size || !self.prefixes.contains(&actual.value_size) {
            return false;
        }
        if actual.map_type.has_per_cpu_value() {
            return false;
        }
        actual.map_type == desired.map_type && actual.key_size == desired.key_size && layout_flags(actual.flags) == layout_flags(desired.flags)
    }
}

/// validateKernelHotRestartMapCompatibility. The flags compare without
/// [`ALLOCATION_FLAGS`] (not in Go).
pub fn validate_map_compatibility(actual: &MapDescriptor, desired: &MapDescriptor, allow_smaller_capacity: bool) -> Result<()> {
    if actual.map_type != desired.map_type {
        return Err(incompatible(format!("type={} but current object expects {}", actual.map_type, desired.map_type)));
    }
    if actual.key_size != desired.key_size {
        return Err(incompatible(format!("key_size={} but current object expects {}", actual.key_size, desired.key_size)));
    }
    if actual.value_size != desired.value_size {
        return Err(incompatible(format!("value_size={} but current object expects {}", actual.value_size, desired.value_size)));
    }
    if layout_flags(actual.flags) != layout_flags(desired.flags) {
        return Err(incompatible(format!("flags={:#x} but current object expects {:#x}", actual.flags, desired.flags)));
    }
    if actual.max_entries < desired.max_entries && !allow_smaller_capacity {
        return Err(incompatible(format!(
            "max_entries={} but current object expects at least {}",
            actual.max_entries, desired.max_entries
        )));
    }
    Ok(())
}

/// kernelHotRestartMapComparison.
#[derive(Debug)]
pub struct Comparison {
    pub name: String,
    pub actual: Option<MapDescriptor>,
    pub desired: Option<MapDescriptor>,
    /// The successor copies the map into its grown layout instead of
    /// adopting it.
    pub copied: bool,
    pub error: Option<Error>,
}

/// compareKernelHotRestartMapReplacement for one preserved map (actual
/// descriptor) against the successor's spec.
pub fn compare_map(
    spec: &CollectionSpec,
    name: &str,
    actual: MapDescriptor,
    allow_smaller_capacity: bool,
    rule: Option<LayoutRule>,
) -> Comparison {
    let mut comparison = Comparison { name: name.to_string(), actual: None, desired: None, copied: false, error: None };
    let Some(current) = spec.maps.get(name) else {
        comparison.error = Some(incompatible(format!("map {name:?} is preserved but missing from current object")));
        return comparison;
    };
    let desired = current.descriptor();
    comparison.actual = Some(actual);
    comparison.desired = Some(desired);
    let copied = rule.map(|r| r.copies(&actual, &desired)).unwrap_or(false);
    let mut check = desired;
    if copied {
        check.value_size = actual.value_size;
    }
    match validate_map_compatibility(&actual, &check, allow_smaller_capacity) {
        Ok(()) => comparison.copied = copied,
        Err(err) => comparison.error = Some(err.context(format!("map {name:?} incompatible"))),
    }
    comparison
}

/// compareKernelHotRestartMapReplacements: every preserved map, in name
/// order. `layout_rules` returns the copy rule of a map (None: adopt only).
pub fn compare_replacements(
    spec: &CollectionSpec,
    preserved: &BTreeMap<String, MapDescriptor>,
    flexible: &[&str],
    layout_rules: impl Fn(&str) -> Option<LayoutRule>,
) -> Vec<Comparison> {
    preserved
        .iter()
        .map(|(name, actual)| compare_map(spec, name, *actual, flexible.contains(&name.as_str()), layout_rules(name)))
        .collect()
}

/// Gives a spec the max_entries and the [`ALLOCATION_FLAGS`] of the preserved
/// map that stands in for it: the loader takes a replacement only for a spec
/// with its size and flags.
pub fn size_like_preserved(spec: &mut MapSpec, actual: &MapDescriptor) {
    spec.max_entries = actual.max_entries;
    spec.flags = layout_flags(spec.flags) | (actual.flags & ALLOCATION_FLAGS);
}

/// kernelCollectionSpecWithReplacementMapCapacities: every adopted (or
/// copied) map's spec is [sized like the preserved map](size_like_preserved).
pub fn spec_with_replacement_capacities(spec: &CollectionSpec, preserved: &BTreeMap<String, MapDescriptor>) -> Result<CollectionSpec> {
    let mut load_spec = spec.clone();
    for (name, actual) in preserved {
        let current = load_spec
            .maps
            .get_mut(name)
            .ok_or_else(|| incompatible(format!("map {name:?} is preserved but missing from current object")))?;
        size_like_preserved(current, actual);
    }
    Ok(load_spec)
}

/// kernelMapHasPerCPUValue.
pub fn map_has_per_cpu_value(map_type: MapType) -> bool {
    map_type.has_per_cpu_value()
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{BTreeMap, HashMap};
    use std::path::Path;

    use super::*;
    use crate::capacity::MapCapacities;
    use crate::link::Link;
    use crate::map::Map;
    use crate::program::Program;

    /// kernelHotRestartMapSource: where a successor finds the preserved
    /// maps (the pins; `hot-restart check` reads a live daemon instead).
    pub trait MapSource {
        /// The named map; None when it was not preserved.
        fn load(&self, name: &str) -> Result<Option<Map>>;
        /// Whether the named map was preserved, without opening it.
        fn exists(&self, name: &str) -> Result<bool>;
    }

    /// pinnedKernelHotRestartMapSource.
    pub struct PinnedSource {
        pub engine: String,
    }

    impl PinnedSource {
        pub fn new(engine: &str) -> PinnedSource {
            PinnedSource { engine: engine.to_string() }
        }
    }

    impl MapSource for PinnedSource {
        fn load(&self, name: &str) -> Result<Option<Map>> {
            let path = pin_path(&self.engine, name);
            if !path.exists() {
                return Ok(None);
            }
            Map::load_pinned(&path.to_string_lossy()).map(Some)
        }

        fn exists(&self, name: &str) -> Result<bool> {
            Ok(pin_path(&self.engine, name).exists())
        }
    }

    /// Maps by name, for tests and `hot-restart check` of a live daemon.
    impl MapSource for HashMap<String, Map> {
        fn load(&self, name: &str) -> Result<Option<Map>> {
            self.get(name).map(Map::try_clone).transpose()
        }

        fn exists(&self, name: &str) -> Result<bool> {
            Ok(self.contains_key(name))
        }
    }

    /// kernelHotRestartMapState: what a successor adopts.
    #[derive(Debug, Default)]
    pub struct MapState {
        /// MapReplacements, by the successor's map name.
        pub replacements: BTreeMap<String, Map>,
        /// The capacities after adoption (smaller when an adopted bank is).
        pub actual: MapCapacities,
        /// A preserved stats map too small to adopt: copied after load.
        pub old_stats_map: Option<Map>,
        pub tc_flow_migration_flags: u32,
        pub xdp_flow_migration_flags: u32,
    }

    impl MapState {
        /// The descriptors of the replacements, for compare_replacements.
        pub fn descriptors(&self) -> BTreeMap<String, MapDescriptor> {
            self.replacements.iter().map(|(name, map)| (name.clone(), map.descriptor())).collect()
        }

        /// The replacements as CollectionOptions.map_replacements takes them.
        pub fn replacement_refs(&self) -> HashMap<String, &Map> {
            self.replacements.iter().map(|(name, map)| (name.clone(), map)).collect()
        }
    }

    fn capacity(map: Option<&Map>) -> i64 {
        map.map(|m| m.max_entries() as i64).unwrap_or(0)
    }

    /// An IPv6 map a predecessor ran without IPv6 rules: one entry.
    fn ipv6_placeholder(map: Option<&Map>) -> bool {
        map.is_some_and(|m| m.max_entries() <= crate::capacity::OLD_BANK_PLACEHOLDER_ENTRIES)
    }

    /// `current`, lowered to the smallest capacity of the kept banks; the
    /// IPv6 banks count only when they are not placeholders.
    fn smallest_bank(current: i64, v4: &[Option<&Map>], v6: &[Option<&Map>]) -> i64 {
        let kept = v4.iter().copied().chain(v6.iter().copied().filter(|m| !ipv6_placeholder(*m)));
        kept.map(capacity).filter(|c| *c > 0).fold(current, i64::min)
    }

    /// Whether every given map that exists holds no entry.
    fn all_empty(maps: &[Option<&Map>]) -> Result<bool> {
        for m in maps.iter().flatten() {
            if m.next_key_bytes(None).map_err(|e| e.context(format!("read {}", m.name())))?.is_some() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether these maps of one family's active bank stay the active bank
    /// of the next collection: each is there, is the map that collection
    /// would create (`fits`), and has room left
    /// ([`KEPT_BANK_MAX_USAGE_PCT`]). The connections then stay on the fast
    /// path and no second set of maps is made; the programs of both
    /// collections use the same maps until the last one is replaced. A map
    /// that cannot be read does not stay. Not in Go.
    pub fn bank_stays(maps: &[(&str, Option<&Map>)], fits: MapFits<'_>) -> bool {
        let has_room = |map: &Map| map.holds_more_than(map.max_entries() as u64 * KEPT_BANK_MAX_USAGE_PCT / 100).is_ok_and(|full| !full);
        maps.iter().all(|(name, map)| map.is_some_and(|map| fits(name, &map.descriptor())))
            && maps.iter().all(|(_, map)| map.is_some_and(has_room))
    }

    /// [`bank_stays`] for the maps of a bank that a predecessor preserved,
    /// as `find` has them. An XDP predecessor preserves its NAT maps only
    /// while they hold entries, so they count only when there.
    pub fn preserved_bank_stays<'a>(bank: &BankMaps, find: &dyn Fn(&str) -> Option<&'a Map>, fits: MapFits<'_>) -> bool {
        let mut names = vec![bank.flows];
        if find(bank.nat_ports).is_some() {
            names.extend([bank.nat_ports, bank.nat_peers]);
        }
        let maps: Vec<(&str, Option<&Map>)> = names.into_iter().map(|name| (name, find(name))).collect();
        bank_stays(&maps, fits)
    }

    /// Places a family's preserved active maps while no old bank is in use:
    /// under their own names when the bank stays, else as the successor's
    /// old bank, whose flag it returns.
    fn place_active_bank(
        banks: &FamilyBanks,
        fits: MapFits<'_>,
        pinned: &mut BTreeMap<&'static str, Map>,
        peers: &mut BTreeMap<&'static str, Map>,
        replacements: &mut BTreeMap<String, Map>,
    ) -> u32 {
        let active = &banks.active;
        let Some(flows) = pinned.remove(active.flows) else { return 0 };
        let nat_ports = pinned.remove(active.nat_ports);
        let nat_peers = if nat_ports.is_some() { peers.remove(active.nat_peers) } else { None };
        let found = [(active.flows, Some(&flows)), (active.nat_ports, nat_ports.as_ref()), (active.nat_peers, nat_peers.as_ref())];
        let stays = preserved_bank_stays(active, &|name| found.iter().find(|(found, _)| *found == name)?.1, fits);
        let names = if stays { active } else { &banks.old };
        for (name, map) in [(names.flows, Some(flows)), (names.nat_ports, nat_ports), (names.nat_peers, nat_peers)] {
            if let Some(map) = map {
                replacements.insert(name.to_string(), map);
            }
        }
        if stays {
            0
        } else {
            banks.old_flag
        }
    }

    /// The active IPv6 banks a successor does not adopt as they are, while
    /// the predecessor's old IPv6 bank holds nothing (`old_v6` false).
    /// Without IPv6 maps wanted (`desired.ipv6` false) and nothing in them,
    /// the successor takes its own placeholders instead, so an upgrade
    /// frees large empty maps without a cold restart. With IPv6 maps wanted
    /// and the predecessor's one-entry placeholders, while its IPv4 banks
    /// still drain (`draining`), they move to the old IPv6 bank as an
    /// active bank that does not fit does when nothing drains, and the
    /// successor's active IPv6 banks start empty at full size. True when
    /// the placeholders moved.
    fn settle_active_ipv6_banks(
        desired: MapCapacities,
        old_v6: bool,
        draining: bool,
        pinned: &mut BTreeMap<&'static str, Map>,
        peers: &mut BTreeMap<&'static str, Map>,
        state: &mut MapState,
    ) -> Result<bool> {
        if old_v6 || !pinned.contains_key(FLOWS_V6) {
            return Ok(false);
        }
        if !desired.ipv6 {
            if all_empty(&[pinned.get(FLOWS_V6), pinned.get(NAT_PORTS_V6), peers.get(NAT_PEERS_V6)])? {
                pinned.remove(FLOWS_V6);
                pinned.remove(NAT_PORTS_V6);
                peers.remove(NAT_PEERS_V6);
                state.replacements.remove(NAT_PEERS_V6);
            }
            return Ok(false);
        }
        if !draining || !ipv6_placeholder(pinned.get(FLOWS_V6)) {
            return Ok(false);
        }
        if let Some(flows) = pinned.remove(FLOWS_V6) {
            state.replacements.insert(FLOWS_OLD_V6.into(), flows);
        }
        if let Some(nat) = pinned.remove(NAT_PORTS_V6) {
            state.replacements.insert(NAT_PORTS_OLD_V6.into(), nat);
        }
        state.replacements.remove(NAT_PEERS_V6);
        if let Some(peer) = peers.remove(NAT_PEERS_V6) {
            state.replacements.insert(NAT_PEERS_OLD_V6.into(), peer);
        }
        Ok(true)
    }

    /// loadKernelHotRestartNATPeerMaps: the peer maps follow their bank's
    /// nat_ports map and do not decide completeness.
    fn load_peers(source: &dyn MapSource, state: &mut MapState) -> Result<BTreeMap<&'static str, Map>> {
        let mut peers = BTreeMap::new();
        for name in [NAT_PEERS_V4, NAT_PEERS_V6, NAT_PEERS_OLD_V4, NAT_PEERS_OLD_V6] {
            if let Some(map) = source.load(name).map_err(|e| e.context(format!("load {name}")))? {
                state.replacements.insert(name.to_string(), map.try_clone()?);
                peers.insert(name, map);
            }
        }
        Ok(peers)
    }

    fn load_stats(source: &dyn MapSource, state: &mut MapState, desired: MapCapacities, skip_stats: bool, engine: &str) -> Result<bool> {
        if !skip_stats {
            if let Some(stats) = source.load(STATS_V4).map_err(|e| e.context(format!("load pinned {engine} stats map")))? {
                if stats.max_entries() as i64 >= desired.rules {
                    state.replacements.insert(STATS_V4.to_string(), stats);
                } else {
                    state.old_stats_map = Some(stats);
                }
                return Ok(true);
            }
            return Ok(false);
        }
        source.exists(STATS_V4).map_err(|e| e.context(format!("stat pinned {engine} stats map")))
    }

    /// buildTCKernelHotRestartMapState. None: nothing was preserved; a
    /// HotRestartIncompatible error: the successor starts with fresh maps.
    /// `fits`: the maps the successor would create itself (`desired` are
    /// their capacities).
    pub fn build_tc_state(desired: MapCapacities, source: &dyn MapSource, skip_stats: bool, fits: MapFits<'_>) -> Result<Option<MapState>> {
        let mut state = MapState { actual: desired, ..MapState::default() };
        let mut loaded_any = false;
        let mut pinned: BTreeMap<&'static str, Map> = BTreeMap::new();
        for (name, label) in [
            (FLOWS_V4, "flows"),
            (FLOWS_V6, "IPv6 flows"),
            (NAT_PORTS_V4, "nat"),
            (NAT_PORTS_V6, "IPv6 nat"),
            (FLOWS_OLD_V4, "old IPv4 flows"),
            (FLOWS_OLD_V6, "old IPv6 flows"),
            (NAT_PORTS_OLD_V4, "old IPv4 nat"),
            (NAT_PORTS_OLD_V6, "old IPv6 nat"),
        ] {
            if let Some(map) = source.load(name).map_err(|e| e.context(format!("load pinned tc {label} map")))? {
                loaded_any = true;
                pinned.insert(name, map);
            }
        }
        let mut peers = load_peers(source, &mut state).map_err(|e| e.context("load pinned tc nat peer maps"))?;
        loaded_any |= load_stats(source, &mut state, desired, skip_stats, "tc")?;
        if !loaded_any {
            return Ok(None);
        }
        let have = |name: &str| pinned.contains_key(name);
        let (flows_v4, nat_v4, flows_v6, nat_v6) = (have(FLOWS_V4), have(NAT_PORTS_V4), have(FLOWS_V6), have(NAT_PORTS_V6));
        let (old_flows_v4, old_nat_v4, old_flows_v6, old_nat_v6) =
            (have(FLOWS_OLD_V4), have(NAT_PORTS_OLD_V4), have(FLOWS_OLD_V6), have(NAT_PORTS_OLD_V6));
        if flows_v6 != nat_v6 {
            return Err(incompatible(format!("preserved tc IPv6 map set is incomplete: flows_v6={flows_v6} nat_v6={nat_v6}")));
        }
        if old_flows_v4 != old_nat_v4 {
            return Err(incompatible(format!(
                "preserved tc old IPv4 map set is incomplete: flows_old_v4={old_flows_v4} nat_old_v4={old_nat_v4}"
            )));
        }
        if old_flows_v6 != old_nat_v6 {
            return Err(incompatible(format!(
                "preserved tc old IPv6 map set is incomplete: flows_old_v6={old_flows_v6} nat_old_v6={old_nat_v6}"
            )));
        }
        if !flows_v4 || !nat_v4 {
            return Err(incompatible(format!("preserved tc active map set is incomplete: flows={flows_v4} nat={nat_v4}")));
        }
        if old_flows_v4 {
            state.tc_flow_migration_flags |= FLOW_MIGRATION_FLAG_V4_OLD;
        }
        if old_flows_v6 {
            state.tc_flow_migration_flags |= FLOW_MIGRATION_FLAG_V6_OLD;
        }
        let draining = state.tc_flow_migration_flags != 0;
        if settle_active_ipv6_banks(desired, old_flows_v6, draining, &mut pinned, &mut peers, &mut state)? {
            state.tc_flow_migration_flags |= FLOW_MIGRATION_FLAG_V6_OLD;
        }
        if !draining {
            // A family's active maps stay, or become the successor's old
            // bank while its active one starts empty.
            for name in [NAT_PEERS_V4, NAT_PEERS_V6, NAT_PEERS_OLD_V4, NAT_PEERS_OLD_V6] {
                state.replacements.remove(name);
            }
            for banks in &FAMILY_BANKS {
                state.tc_flow_migration_flags |= place_active_bank(banks, fits, &mut pinned, &mut peers, &mut state.replacements);
            }
            // Unused peer maps close here.
        } else {
            // Kept IPv6 placeholders are not a smaller bank: `actual.ipv6`
            // says the successor runs without sized IPv6 maps.
            if ipv6_placeholder(pinned.get(FLOWS_V6)) {
                state.actual.ipv6 = false;
            }
            state.actual.flows = smallest_bank(state.actual.flows, &[pinned.get(FLOWS_V4)], &[pinned.get(FLOWS_V6)]);
            state.actual.nat_ports = smallest_bank(
                state.actual.nat_ports,
                &[pinned.get(NAT_PORTS_V4), peers.get(NAT_PEERS_V4)],
                &[pinned.get(NAT_PORTS_V6), peers.get(NAT_PEERS_V6)],
            );
            for (name, map) in pinned {
                state.replacements.insert(name.to_string(), map);
            }
        }
        let have_stats = skip_stats || state.old_stats_map.is_some() || state.replacements.contains_key(STATS_V4);
        if !have_stats {
            return Err(incompatible(format!(
                "preserved tc map set is incomplete: flows={flows_v4} nat={nat_v4} stats={have_stats}"
            )));
        }
        Ok(Some(state))
    }

    /// buildXDPKernelHotRestartMapState; `fits` as in [`build_tc_state`].
    pub fn build_xdp_state(desired: MapCapacities, source: &dyn MapSource, skip_stats: bool, fits: MapFits<'_>) -> Result<Option<MapState>> {
        let mut state = MapState { actual: desired, ..MapState::default() };
        let mut loaded_any = false;
        let mut pinned: BTreeMap<&'static str, Map> = BTreeMap::new();
        for (name, label) in [
            (FLOWS_V4, "flows"),
            (FLOWS_V6, "IPv6 flows"),
            (FLOWS_OLD_V4, "old IPv4 flows"),
            (FLOWS_OLD_V6, "old IPv6 flows"),
            (NAT_PORTS_V4, "nat"),
            (NAT_PORTS_V6, "IPv6 nat"),
            (NAT_PORTS_OLD_V4, "old IPv4 nat"),
            (NAT_PORTS_OLD_V6, "old IPv6 nat"),
        ] {
            if let Some(map) = source.load(name).map_err(|e| e.context(format!("load pinned xdp {label} map")))? {
                loaded_any = true;
                pinned.insert(name, map);
            }
        }
        let have = |name: &str| pinned.contains_key(name);
        let (flows_v4, flows_v6, old_flows_v4, old_flows_v6) = (have(FLOWS_V4), have(FLOWS_V6), have(FLOWS_OLD_V4), have(FLOWS_OLD_V6));
        let (nat_v4, nat_v6, old_nat_v4, old_nat_v6) = (have(NAT_PORTS_V4), have(NAT_PORTS_V6), have(NAT_PORTS_OLD_V4), have(NAT_PORTS_OLD_V6));
        if old_flows_v4 {
            state.xdp_flow_migration_flags |= FLOW_MIGRATION_FLAG_V4_OLD;
        }
        if old_flows_v6 {
            state.xdp_flow_migration_flags |= FLOW_MIGRATION_FLAG_V6_OLD;
        }
        let mut peers = load_peers(source, &mut state).map_err(|e| e.context("load pinned xdp nat peer maps"))?;
        if old_nat_v4 && !old_flows_v4 {
            return Err(incompatible("preserved xdp old IPv4 nat map is present without old IPv4 flow bank".into()));
        }
        if old_nat_v6 && !old_flows_v6 {
            return Err(incompatible("preserved xdp old IPv6 nat map is present without old IPv6 flow bank".into()));
        }
        if nat_v4 && !flows_v4 {
            return Err(incompatible("preserved xdp active IPv4 nat map is present without active IPv4 flow bank".into()));
        }
        if nat_v6 && !flows_v6 {
            return Err(incompatible("preserved xdp active IPv6 nat map is present without active IPv6 flow bank".into()));
        }
        if old_flows_v4 && !flows_v4 {
            return Err(incompatible("preserved xdp old IPv4 flow bank is missing active IPv4 flow bank".into()));
        }
        if old_flows_v6 && !flows_v6 {
            return Err(incompatible("preserved xdp old IPv6 flow bank is missing active IPv6 flow bank".into()));
        }
        let draining = state.xdp_flow_migration_flags != 0;
        if settle_active_ipv6_banks(desired, old_flows_v6, draining, &mut pinned, &mut peers, &mut state)? {
            state.xdp_flow_migration_flags |= FLOW_MIGRATION_FLAG_V6_OLD;
        }
        if !draining {
            for name in [NAT_PEERS_V4, NAT_PEERS_V6, NAT_PEERS_OLD_V4, NAT_PEERS_OLD_V6] {
                state.replacements.remove(name);
            }
            for banks in &FAMILY_BANKS {
                state.xdp_flow_migration_flags |= place_active_bank(banks, fits, &mut pinned, &mut peers, &mut state.replacements);
            }
        } else {
            if ipv6_placeholder(pinned.get(FLOWS_V6)) {
                state.actual.ipv6 = false;
            }
            state.actual.flows = smallest_bank(state.actual.flows, &[pinned.get(FLOWS_V4)], &[pinned.get(FLOWS_V6)]);
            state.actual.nat_ports = smallest_bank(state.actual.nat_ports, &[pinned.get(NAT_PORTS_V4)], &[pinned.get(NAT_PORTS_V6)]);
            for (name, map) in pinned {
                state.replacements.insert(name.to_string(), map);
            }
        }
        loaded_any |= load_stats(source, &mut state, desired, skip_stats, "xdp")?;
        if !loaded_any {
            return Ok(None);
        }
        let have_flows = flows_v4 || flows_v6;
        if (old_flows_v4 || old_flows_v6) && !have_flows {
            return Err(incompatible("preserved xdp old-bank flow maps are missing active flow maps".into()));
        }
        let have_stats = skip_stats || state.old_stats_map.is_some() || state.replacements.contains_key(STATS_V4);
        if !have_flows || !have_stats {
            return Err(incompatible(format!("preserved xdp map set is incomplete: flows={have_flows} stats={have_stats}")));
        }
        Ok(Some(state))
    }

    fn mkdir(dir: &Path, what: &str) -> Result<()> {
        std::fs::create_dir_all(dir).map_err(|e| Error::from(e).context(format!("create hot restart {what} {:?}", dir.display().to_string())))
    }

    /// pinKernelHotRestartMaps: pins each map at `<engine>/<name>`, replacing
    /// a stale pin; on failure removes the pins made so far.
    pub fn pin_maps(engine: &str, maps: &mut [(&str, &mut Map)]) -> Result<()> {
        mkdir(&engine_dir(engine), "state dir")?;
        let mut pinned = Vec::new();
        for (name, map) in maps.iter_mut() {
            let path = pin_path(engine, name).to_string_lossy().into_owned();
            let _ = std::fs::remove_file(&path);
            // A map adopted from a pin remembers it; pin anew.
            map.forget_pin();
            if let Err(err) = map.pin(&path) {
                for p in &pinned {
                    let _ = std::fs::remove_file(p);
                }
                return Err(err.context(format!("pin {name} map at {path:?}")));
            }
            pinned.push(path);
        }
        Ok(())
    }

    /// pinKernelHotRestartTailCalls: keeps a prog array populated after this
    /// process exits (the kernel empties it when the last fd or pin goes).
    pub fn pin_tail_calls(engine: &str, name: &str, map: &mut Map) -> Result<()> {
        let dir = engine_dir(engine).join("tail-calls");
        mkdir(&dir, "tail-call dir")?;
        let path = dir.join(name).to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&path);
        map.forget_pin();
        map.pin(&path).map_err(|e| e.context(format!("pin {name} tail-call map at {path:?}")))
    }

    /// pinKernelHotRestartPrograms.
    pub fn pin_programs(engine: &str, programs: &mut [(&str, &mut Program)]) -> Result<()> {
        mkdir(&engine_dir(engine).join("programs"), "program dir")?;
        let mut pinned = Vec::new();
        for (name, prog) in programs.iter_mut() {
            let path = program_pin_path(engine, name).to_string_lossy().into_owned();
            let _ = std::fs::remove_file(&path);
            if let Err(err) = prog.pin(&path) {
                for p in &pinned {
                    let _ = std::fs::remove_file(p);
                }
                return Err(err.context(format!("pin {name} program at {path:?}")));
            }
            pinned.push(path);
        }
        Ok(())
    }

    /// pinKernelTCXAttachments: keeps tcx links attached after exit; the
    /// successor opens the pins and updates the links in place.
    pub fn pin_tcx_links(links: &mut [(TcPosition, &mut Link)]) -> Result<()> {
        let mut created = false;
        for (position, link) in links.iter_mut() {
            let path = tcx_link_pin_path(position);
            if !created {
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir).map_err(|e| Error::from(e).context("create tcx link pin dir"))?;
                }
                created = true;
            }
            // A link adopted from a pin remembers that path, and Pin returns
            // early for the path a link remembers.
            let _ = link.unpin();
            let path = path.to_string_lossy().into_owned();
            let _ = std::fs::remove_file(&path);
            link.pin(&path).map_err(|e| e.context(format!("pin tcx link on ifindex {}", position.link_index)))?;
        }
        Ok(())
    }

    /// loadKernelTCXPredecessorAttachment: the predecessor's pinned tcx
    /// link at a position, if any.
    pub fn load_tcx_predecessor_link(position: &TcPosition) -> Result<Option<Link>> {
        let path = tcx_link_pin_path(position);
        if !path.exists() {
            return Ok(None);
        }
        Link::load_pinned(&path.to_string_lossy()).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_validation_follows_go() {
        let meta = parse_metadata(
            br#"{"format_version":2,"engine":"tc","compat_mode":"abi","compat_token":"tc:base:v1","owner_pid":12,
                "tc_attachments":[{"link_index":7,"parent":4294967282,"priority":20,"handle":10,"tcx":true}],"extra":1}"#,
        )
        .unwrap();
        assert_eq!(meta.tc_attachments, vec![TcPosition { link_index: 7, parent: 0xFFFF_FFF2, priority: 20, handle: 10, tcx: true }]);
        assert!(validate_metadata(&meta, "tc", "", tc_compat_token(false)).is_ok());
        let err = validate_metadata(&meta, "tc", "", tc_compat_token(true)).unwrap_err();
        assert!(err.is_hot_restart_incompatible());
        assert_eq!(err.to_string(), "metadata compat token=tc:base:v1 but current runtime expects tc:traffic_stats:v1");
        let err = validate_metadata(&meta, "xdp", "", "").unwrap_err();
        assert_eq!(err.to_string(), "metadata engine=\"tc\" but current runtime expects \"xdp\"");
        let strict = Metadata { format_version: 1, engine: "xdp".into(), object_hash: "ab".into(), ..Metadata::default() };
        assert!(validate_metadata(&strict, "xdp", "ab", "").is_ok());
        assert!(validate_metadata(&strict, "xdp", "cd", "").is_err());
        let unknown = Metadata { format_version: 3, engine: "tc".into(), ..Metadata::default() };
        assert_eq!(validate_metadata(&unknown, "tc", "", "").unwrap_err().to_string(), "metadata format=3 but current runtime expects 1");
    }

    #[test]
    fn preserved_names_follow_go() {
        let all = |_: &str| true;
        assert_eq!(
            tc_preserved_map_names(all, 0, false),
            vec!["flows_v4", "nat_ports_v4", "nat_peers_v4", "flows_v6", "nat_ports_v6", "nat_peers_v6", "stats_v4"]
        );
        assert_eq!(tc_preserved_map_names(|n| n == "flows_old_v4", 1, true), vec!["flows_v4", "nat_ports_v4", "flows_old_v4"]);
        assert_eq!(xdp_preserved_map_names(all, 0, false, true), vec!["flows_v4", "flows_v6"]);
        assert_eq!(
            xdp_preserved_map_names(all, 3, true, false),
            vec![
                "flows_v4",
                "flows_v6",
                "nat_ports_v4",
                "nat_peers_v4",
                "nat_ports_v6",
                "nat_peers_v6",
                "flows_old_v4",
                "nat_ports_old_v4",
                "nat_peers_old_v4",
                "flows_old_v6",
                "nat_ports_old_v6",
                "nat_peers_old_v6",
                "stats_v4"
            ]
        );
    }

    #[test]
    fn layout_rules_and_compatibility() {
        let d = |value_size, max_entries| MapDescriptor { map_type: MapType::HASH, key_size: 20, value_size, max_entries, flags: 0 };
        let rule = tc_layout_rule("flows_old_v4").unwrap();
        assert!(rule.copies(&d(64, 10), &d(104, 20)));
        assert!(!rule.copies(&d(72, 10), &d(104, 20)));
        assert!(!rule.copies(&d(104, 10), &d(104, 20)));
        let percpu = MapDescriptor { map_type: MapType::PER_CPU_HASH, ..d(64, 1) };
        assert!(!rule.copies(&percpu, &MapDescriptor { map_type: MapType::PER_CPU_HASH, ..d(104, 1) }));
        assert!(tc_layout_rule("stats_v4").is_none());
        let err = validate_map_compatibility(&d(104, 10), &d(104, 20), false).unwrap_err();
        assert_eq!(err.to_string(), "max_entries=10 but current object expects at least 20");
        assert!(validate_map_compatibility(&d(104, 10), &d(104, 20), true).is_ok());
        let err = validate_map_compatibility(&MapDescriptor { flags: 2, ..d(104, 1) }, &d(104, 1), true).unwrap_err();
        assert_eq!(err.to_string(), "flags=0x2 but current object expects 0x0");
        // Preallocated or not, the same map to the programs: adopted, and
        // copied into a grown layout, both ways.
        let no_prealloc = |value_size, max_entries| MapDescriptor { flags: ALLOCATION_FLAGS, ..d(value_size, max_entries) };
        assert!(validate_map_compatibility(&no_prealloc(104, 10), &d(104, 10), false).is_ok());
        assert!(validate_map_compatibility(&d(104, 10), &no_prealloc(104, 10), false).is_ok());
        assert!(validate_map_compatibility(&MapDescriptor { flags: 3, ..d(104, 1) }, &d(104, 1), true).is_err());
        assert!(rule.copies(&d(64, 10), &no_prealloc(104, 20)) && rule.copies(&no_prealloc(64, 10), &d(104, 20)));
    }

    fn hash_map(name: &str, flags: u32) -> crate::spec::MapSpec {
        crate::spec::MapSpec {
            name: name.into(),
            map_type: MapType::HASH,
            key_size: 20,
            value_size: 104,
            max_entries: 4096,
            flags,
            pinning: crate::types::PinType::NONE,
            contents: None,
            section: crate::spec::MapSection::Maps,
        }
    }

    #[test]
    fn a_map_fits_the_spec_that_would_create_it() {
        let spec = CollectionSpec::of_maps([hash_map("flows_v4", ALLOCATION_FLAGS)]);
        let own = spec.maps["flows_v4"].descriptor();
        let (fits, layout_fits) = (spec_fits(&spec), spec_layout_fits(&spec));
        assert!(fits("flows_v4", &own) && layout_fits("flows_v4", &own));
        // Another capacity or allocation is another map of the same layout.
        for other in [MapDescriptor { max_entries: 8192, ..own }, MapDescriptor { flags: 0, ..own }] {
            assert!(!fits("flows_v4", &other), "{other:?}");
            assert!(layout_fits("flows_v4", &other), "{other:?}");
        }
        let strangers = [
            MapDescriptor { value_size: 72, ..own },
            MapDescriptor { key_size: 24, ..own },
            MapDescriptor { map_type: MapType::LRU_HASH, ..own },
            MapDescriptor { flags: own.flags | 2, ..own },
        ];
        for other in strangers {
            assert!(!fits("flows_v4", &other) && !layout_fits("flows_v4", &other), "{other:?}");
        }
        assert!(!fits("flows_v6", &own) && !layout_fits("flows_v6", &own), "a name the spec lacks");
    }

    #[test]
    fn replacement_specs_take_the_preserved_size_and_allocation() {
        let spec = CollectionSpec::of_maps([hash_map("flows_v4", ALLOCATION_FLAGS), hash_map("nat_ports_v4", 0)]);
        let preserved: BTreeMap<String, MapDescriptor> = [
            ("flows_v4".to_string(), MapDescriptor { map_type: MapType::HASH, key_size: 20, value_size: 104, max_entries: 65536, flags: 0 }),
            ("nat_ports_v4".to_string(), MapDescriptor { map_type: MapType::HASH, key_size: 20, value_size: 104, max_entries: 8, flags: ALLOCATION_FLAGS }),
        ]
        .into();
        let load = spec_with_replacement_capacities(&spec, &preserved).unwrap();
        for (name, actual) in &preserved {
            let m = &load.maps[name];
            assert_eq!((m.max_entries, m.flags), (actual.max_entries, actual.flags), "{name}");
            assert!(m.compatible(actual).is_ok(), "{name}: the loader takes the preserved map");
        }
        assert_eq!(spec.maps["flows_v4"].flags, ALLOCATION_FLAGS, "the spec itself is left as it is");
    }

    #[test]
    fn pin_paths_follow_go() {
        std::env::set_var("VEER_BPF_STATE_DIR", "/sys/fs/bpf/test");
        let position = TcPosition { link_index: 7, parent: 0xFFFF_FFF2, priority: 20, handle: 10, tcx: true };
        assert_eq!(tcx_link_pin_path(&position), PathBuf::from("/sys/fs/bpf/test/hot-restart/tc/tcx-links/7-fffffff2-20-a"));
        assert_eq!(pin_path(" TC ", "flows_v4"), PathBuf::from("/sys/fs/bpf/test/hot-restart/tc/flows_v4"));
        assert_eq!(program_pin_path("tc", "Forward_X"), PathBuf::from("/sys/fs/bpf/test/hot-restart/tc/programs/forward_x"));
        assert_eq!(tail_call_pin_path("xdp", "xdp_prog_chain"), PathBuf::from("/sys/fs/bpf/test/hot-restart/xdp/tail-calls/xdp_prog_chain"));
        std::env::remove_var("VEER_BPF_STATE_DIR");
    }
}
