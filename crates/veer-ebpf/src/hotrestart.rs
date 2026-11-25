//! Hot restart adoption, ported from kernel_runtime_hotrestart_linux.go:
//! where a predecessor pins its maps, how its metadata is checked, which
//! pinned TC maps a successor adopts under which names
//! (buildTCKernelHotRestartMapState), and the per-map check
//! (compareKernelHotRestartMapReplacements).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::capacity::MapCapacities;
use crate::collection::{MapHandle, MapSpec};

use crate::error::{Context, Error, Result};

pub const ENGINE_TC: &str = "tc";
pub const ENGINE_XDP: &str = "xdp";
pub const TC_FLOW_MIGRATION_FLAG_V4_OLD: u32 = 0x1;
pub const TC_FLOW_MIGRATION_FLAG_V6_OLD: u32 = 0x2;
const FORMAT_VERSION: i64 = 1;
const FORMAT_VERSION_ABI: i64 = 2;
const COMPAT_MODE_ABI: &str = "abi";

fn preferred_env(primary: &str, legacy: &str) -> String {
    match std::env::var(primary) {
        Ok(value) => value.trim().to_string(),
        Err(_) => std::env::var(legacy).unwrap_or_default().trim().to_string(),
    }
}

fn marker_path() -> String {
    preferred_env("VEER_HOT_RESTART_MARKER", "FORWARD_HOT_RESTART_MARKER")
}

/// kernelHotRestartStateRoot: VEER_BPF_STATE_DIR or /sys/fs/bpf/forward.
pub fn state_root() -> PathBuf {
    let path = preferred_env("VEER_BPF_STATE_DIR", "FORWARD_BPF_STATE_DIR");
    if path.is_empty() {
        PathBuf::from("/sys/fs/bpf/forward")
    } else {
        PathBuf::from(path)
    }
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

pub fn engine_dir(engine: &str) -> PathBuf {
    state_root().join("hot-restart").join(engine.trim().to_lowercase())
}

pub fn pin_path(engine: &str, map: &str) -> PathBuf {
    engine_dir(engine).join(map)
}

pub fn metadata_path(engine: &str) -> PathBuf {
    metadata_root().join("hot-restart").join(engine.trim().to_lowercase()).join("meta.json")
}

/// kernelHotRestartStateExists: the engine directory has entries.
pub fn state_exists(engine: &str) -> bool {
    std::fs::read_dir(engine_dir(engine)).map(|mut d| d.next().is_some()).unwrap_or(false)
}

/// kernelHotRestartSkipStatsRequested.
pub fn skip_stats_requested() -> bool {
    let marker = marker_path();
    !marker.is_empty() && Path::new(&format!("{marker}.skip-stats")).exists()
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

/// A cls_bpf filter or tcx link a predecessor left attached.
#[derive(Clone, Debug)]
pub struct TcAttachment {
    pub link_index: i32,
    pub parent: u32,
    pub priority: u16,
    pub handle: u32,
    pub tcx: bool,
}

/// The fields of kernelHotRestartMetadata the successor checks.
#[derive(Clone, Debug)]
pub struct Metadata {
    pub format_version: i64,
    pub engine: String,
    pub object_hash: String,
    pub compat_mode: String,
    pub compat_token: String,
    pub owner_pid: i64,
    pub tc_attachments: Vec<TcAttachment>,
}

pub fn read_metadata(engine: &str) -> Result<Metadata> {
    let path = metadata_path(engine);
    let data = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
    let value: Value = serde_json::from_slice(&data).with_context(|| format!("parse {}", path.display()))?;
    let text = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or("").to_string();
    let mut tc_attachments = Vec::new();
    if let Some(items) = value.get("tc_attachments").and_then(Value::as_array) {
        for item in items {
            let num = |key: &str| item.get(key).and_then(Value::as_i64).unwrap_or(0);
            tc_attachments.push(TcAttachment {
                link_index: num("link_index") as i32,
                parent: num("parent") as u32,
                priority: num("priority") as u16,
                handle: num("handle") as u32,
                tcx: item.get("tcx").and_then(Value::as_bool).unwrap_or(false),
            });
        }
    }
    Ok(Metadata {
        format_version: value.get("format_version").and_then(Value::as_i64).unwrap_or(0),
        engine: text("engine"),
        object_hash: text("object_hash"),
        compat_mode: text("compat_mode"),
        compat_token: text("compat_token"),
        owner_pid: value.get("owner_pid").and_then(Value::as_i64).unwrap_or(0),
        tc_attachments,
    })
}

/// A kernelHotRestartIncompatibleError: the successor starts fresh.
pub fn incompatible(reason: String) -> Error {
    Error(format!("incompatible: {reason}"))
}

/// validateKernelHotRestartMetadataWithOptions. `object_hash` is the
/// successor's (strict mode); ABI mode compares compat tokens.
pub fn validate_metadata(meta: &Metadata, engine: &str, object_hash: &str, compat_token: &str) -> Result<()> {
    if meta.engine.trim() != engine {
        return Err(incompatible(format!("metadata engine={:?} but current runtime expects {engine:?}", meta.engine)));
    }
    let strict = |meta: &Metadata| -> Result<()> {
        if meta.object_hash.trim().is_empty() {
            return Err(incompatible("metadata object hash is missing".into()));
        }
        if object_hash.trim().is_empty() {
            return Err(incompatible("current object hash is missing".into()));
        }
        if meta.object_hash.trim() != object_hash.trim() {
            return Err(incompatible(format!(
                "metadata object hash={} but current runtime expects {object_hash}",
                meta.object_hash
            )));
        }
        Ok(())
    };
    match meta.format_version {
        FORMAT_VERSION => strict(meta),
        FORMAT_VERSION_ABI => {
            if meta.compat_mode.trim().is_empty() {
                return strict(meta);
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
                return Err(incompatible(format!(
                    "metadata compat token={} but current runtime expects {compat_token}",
                    meta.compat_token
                )));
            }
            Ok(())
        }
        other => Err(incompatible(format!("metadata format={other} but current runtime expects {FORMAT_VERSION}"))),
    }
}

/// The maps a successor adopts, under the names it adopts them as.
pub struct MapState {
    pub replacements: BTreeMap<String, MapHandle>,
    /// Pinned path of each replacement, by successor name.
    pub sources: BTreeMap<String, PathBuf>,
    pub actual: MapCapacities,
    pub old_stats_map: Option<MapHandle>,
    pub tc_flow_migration_flags: u32,
}

/// loadPinnedKernelMap: None when nothing is pinned there.
fn load_pinned(dir: &Path, name: &str) -> Result<Option<(MapHandle, PathBuf)>> {
    let path = dir.join(name);
    if !path.exists() {
        return Ok(None);
    }
    let handle = MapHandle::open_pinned(name, &path.to_string_lossy()).with_context(|| format!("load pinned {}", path.display()))?;
    Ok(Some((handle, path)))
}

/// buildTCKernelHotRestartMapState over the pins in `dir`. None means
/// nothing was preserved.
pub fn build_tc_state(desired: MapCapacities, dir: &Path, skip_stats: bool) -> Result<Option<MapState>> {
    let mut state = MapState {
        replacements: BTreeMap::new(),
        sources: BTreeMap::new(),
        actual: desired,
        old_stats_map: None,
        tc_flow_migration_flags: 0,
    };
    let mut loaded_any = false;
    let mut pinned: BTreeMap<&str, (MapHandle, PathBuf)> = BTreeMap::new();
    for name in [
        "flows_v4",
        "flows_v6",
        "nat_ports_v4",
        "nat_ports_v6",
        "flows_old_v4",
        "flows_old_v6",
        "nat_ports_old_v4",
        "nat_ports_old_v6",
    ] {
        if let Some(found) = load_pinned(dir, name)? {
            loaded_any = true;
            pinned.insert(name, found);
        }
    }
    // loadKernelHotRestartNATPeerMaps: they follow their bank and do not
    // decide completeness.
    let mut peers: BTreeMap<&str, (MapHandle, PathBuf)> = BTreeMap::new();
    for name in ["nat_peers_v4", "nat_peers_v6", "nat_peers_old_v4", "nat_peers_old_v6"] {
        if let Some(found) = load_pinned(dir, name)? {
            peers.insert(name, found);
        }
    }
    if !skip_stats {
        if let Some((stats, path)) = load_pinned(dir, "stats_v4")? {
            loaded_any = true;
            if stats.max_entries as u64 >= desired.rules as u64 {
                state.sources.insert("stats_v4".into(), path);
                state.replacements.insert("stats_v4".into(), stats);
            } else {
                state.old_stats_map = Some(stats);
            }
        }
    } else if dir.join("stats_v4").exists() {
        loaded_any = true;
    }
    if !loaded_any {
        return Ok(None);
    }
    let have = |name: &str| pinned.contains_key(name);
    let (active_flows_v4, active_nat_v4) = (have("flows_v4"), have("nat_ports_v4"));
    let (active_flows_v6, active_nat_v6) = (have("flows_v6"), have("nat_ports_v6"));
    let (old_flows_v4, old_nat_v4) = (have("flows_old_v4"), have("nat_ports_old_v4"));
    let (old_flows_v6, old_nat_v6) = (have("flows_old_v6"), have("nat_ports_old_v6"));
    if active_flows_v6 != active_nat_v6 {
        return Err(incompatible(format!(
            "preserved tc IPv6 map set is incomplete: flows_v6={active_flows_v6} nat_v6={active_nat_v6}"
        )));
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
    if !active_flows_v4 || !active_nat_v4 {
        return Err(incompatible(format!(
            "preserved tc active map set is incomplete: flows={active_flows_v4} nat={active_nat_v4}"
        )));
    }
    if old_flows_v4 {
        state.tc_flow_migration_flags |= TC_FLOW_MIGRATION_FLAG_V4_OLD;
    }
    if old_flows_v6 {
        state.tc_flow_migration_flags |= TC_FLOW_MIGRATION_FLAG_V6_OLD;
    }
    let adopt = |state: &mut MapState, as_name: &str, (handle, path): (MapHandle, PathBuf)| {
        state.sources.insert(as_name.to_string(), path);
        state.replacements.insert(as_name.to_string(), handle);
    };
    if state.tc_flow_migration_flags == 0 {
        // The predecessor's active banks become the successor's old banks;
        // the successor starts its active banks empty.
        let flows_v4 = pinned.remove("flows_v4");
        let nat_v4 = pinned.remove("nat_ports_v4");
        if let (Some(flows), Some(nat)) = (flows_v4, nat_v4) {
            adopt(&mut state, "flows_old_v4", flows);
            adopt(&mut state, "nat_ports_old_v4", nat);
            if let Some(peer) = peers.remove("nat_peers_v4") {
                adopt(&mut state, "nat_peers_old_v4", peer);
            }
            state.tc_flow_migration_flags |= TC_FLOW_MIGRATION_FLAG_V4_OLD;
        }
        let flows_v6 = pinned.remove("flows_v6");
        let nat_v6 = pinned.remove("nat_ports_v6");
        if let (Some(flows), Some(nat)) = (flows_v6, nat_v6) {
            adopt(&mut state, "flows_old_v6", flows);
            adopt(&mut state, "nat_ports_old_v6", nat);
            if let Some(peer) = peers.remove("nat_peers_v6") {
                adopt(&mut state, "nat_peers_old_v6", peer);
            }
            state.tc_flow_migration_flags |= TC_FLOW_MIGRATION_FLAG_V6_OLD;
        }
        // Unused peer maps are closed (dropped).
    } else {
        for name in ["flows_v4", "flows_v6"] {
            if let Some((m, _)) = pinned.get(name) {
                if m.max_entries > 0 && m.max_entries < state.actual.flows {
                    state.actual.flows = m.max_entries;
                }
            }
        }
        for name in ["nat_ports_v4", "nat_ports_v6"] {
            if let Some((m, _)) = pinned.get(name) {
                if m.max_entries > 0 && m.max_entries < state.actual.nat_ports {
                    state.actual.nat_ports = m.max_entries;
                }
            }
        }
        for name in ["nat_peers_v4", "nat_peers_v6"] {
            if let Some((m, _)) = peers.get(name) {
                if m.max_entries > 0 && m.max_entries < state.actual.nat_ports {
                    state.actual.nat_ports = m.max_entries;
                }
            }
        }
        for (name, found) in std::mem::take(&mut pinned) {
            adopt(&mut state, name, found);
        }
        for (name, found) in std::mem::take(&mut peers) {
            adopt(&mut state, name, found);
        }
    }
    let have_stats = skip_stats || state.old_stats_map.is_some() || state.replacements.contains_key("stats_v4");
    if state.tc_flow_migration_flags == 0 {
        return Err(incompatible("preserved tc map set is incomplete: no flow/nat maps available for migration".into()));
    }
    if !have_stats {
        return Err(incompatible(format!(
            "preserved tc map set is incomplete: flows={active_flows_v4} nat={active_nat_v4} stats={have_stats}"
        )));
    }
    Ok(Some(state))
}

/// kernelTCHotRestartFlexibleCapacityMaps.
pub const TC_FLEXIBLE_CAPACITY_MAPS: &[&str] = &[
    "flows_v4",
    "flows_v6",
    "nat_ports_v4",
    "nat_ports_v6",
    "nat_peers_v4",
    "nat_peers_v6",
    "flows_old_v4",
    "flows_old_v6",
    "nat_ports_old_v4",
    "nat_ports_old_v6",
    "nat_peers_old_v4",
    "nat_peers_old_v6",
];

/// kernelTCMapLayoutRules: value sizes a successor copies into its grown
/// flow layout instead of adopting.
fn tc_layout_prefixes(name: &str) -> &'static [u32] {
    match name {
        "flows_v4" | "flows_old_v4" => &[64],
        "flows_v6" | "flows_old_v6" => &[112],
        _ => &[],
    }
}

const PERCPU_TYPES: &[u32] = &[
    crate::sys::BPF_MAP_TYPE_PERCPU_HASH,
    crate::sys::BPF_MAP_TYPE_PERCPU_ARRAY,
    crate::sys::BPF_MAP_TYPE_LRU_PERCPU_HASH,
];

/// kernelHotRestartMapDescriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
}

/// kernelHotRestartMapComparison.
#[derive(Clone, Debug)]
pub struct Comparison {
    pub name: String,
    pub actual: Option<Descriptor>,
    pub desired: Option<Descriptor>,
    pub copied: bool,
    pub error: Option<String>,
}

/// compareKernelHotRestartMapReplacements over every replacement, in name
/// order. `specs` are the successor object's maps before the replacement
/// capacities are applied.
pub fn compare_replacements(
    specs: &BTreeMap<String, MapSpec>,
    replacements: &BTreeMap<String, MapHandle>,
    flexible: &[&str],
) -> Vec<Comparison> {
    let mut out = Vec::new();
    for (name, map) in replacements {
        let mut comparison = Comparison { name: name.clone(), actual: None, desired: None, copied: false, error: None };
        let Some(spec) = specs.get(name) else {
            comparison.error = Some(format!("incompatible: map {name:?} is preserved but missing from current object"));
            out.push(comparison);
            continue;
        };
        let actual = Descriptor {
            map_type: map.map_type,
            key_size: map.key_size,
            value_size: map.value_size,
            max_entries: map.max_entries,
            flags: map.flags,
        };
        let desired = Descriptor {
            map_type: spec.map_type,
            key_size: spec.key_size,
            value_size: spec.value_size,
            max_entries: spec.max_entries,
            flags: spec.flags,
        };
        comparison.actual = Some(actual);
        comparison.desired = Some(desired);
        let copied = actual.value_size < desired.value_size
            && tc_layout_prefixes(name).contains(&actual.value_size)
            && !PERCPU_TYPES.contains(&actual.map_type)
            && actual.map_type == desired.map_type
            && actual.key_size == desired.key_size
            && actual.flags == desired.flags;
        let mut check = desired;
        if copied {
            check.value_size = actual.value_size;
        }
        let allow_smaller = flexible.contains(&name.as_str());
        let error = if actual.map_type != check.map_type {
            Some(format!("type={} but current object expects {}", actual.map_type, check.map_type))
        } else if actual.key_size != check.key_size {
            Some(format!("key_size={} but current object expects {}", actual.key_size, check.key_size))
        } else if actual.value_size != check.value_size {
            Some(format!("value_size={} but current object expects {}", actual.value_size, check.value_size))
        } else if actual.flags != check.flags {
            Some(format!("flags={:#x} but current object expects {:#x}", actual.flags, check.flags))
        } else if actual.max_entries < check.max_entries && !allow_smaller {
            Some(format!(
                "max_entries={} but current object expects at least {}",
                actual.max_entries, check.max_entries
            ))
        } else {
            None
        };
        comparison.error = error.map(|e| format!("map {name:?} incompatible: incompatible: {e}"));
        comparison.copied = copied;
        out.push(comparison);
    }
    out
}
