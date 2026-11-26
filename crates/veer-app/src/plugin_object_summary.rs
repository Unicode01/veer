//! Port of internal/app/plugin_object_summary.go: what the catalog reads
//! from a plugin's eBPF object (its programs and the memory its maps need),
//! kept by content hash so a catalog read parses each object once.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use anyhow::{anyhow, Result};
use veer_ebpf::{CollectionSpec, MapSpec, MapType, PinType};

use crate::model::{PluginObjectProgram, PluginObjectResourceUsage, PluginObjectStateMap, PluginResourceLimits};
use crate::plugin_manifest::pending::{PLUGIN_OBJECT_MAP_MIGRATE, PLUGIN_OBJECT_MAP_PRESERVE, PLUGIN_OBJECT_MAX_SIZE};
use crate::plugin_manifest::trim_lower;
use crate::plugin_object::{plugin_object_map_type_supports_state_preservation, plugin_object_programs_from_spec, sha256_hex};
use crate::plugin_paths::read_bounded_regular_file_at_path;

/// Go `pluginObjectSpecSummary`.
#[derive(Debug, Clone, Default)]
pub struct PluginObjectSpecSummary {
    pub program_count: i64,
    pub map_count: i64,
    /// The discovered programs, sorted by section.
    pub programs: Vec<PluginObjectProgram>,
    /// Instructions per program, sorted by program name.
    pub instructions: Vec<(String, i64)>,
    /// Maps sorted by name, with their memory estimate.
    pub maps: Vec<PluginObjectMapSummary>,
}

/// Go `pluginObjectMapSummary`.
#[derive(Debug, Clone, Default)]
pub struct PluginObjectMapSummary {
    pub name: String,
    pub present: bool,
    pub map_type: MapType,
    pub bytes: u64,
    pub err: Option<String>,
}

/// Go `summarizePluginObjectSpec`.
pub fn summarize_plugin_object_spec(spec: &CollectionSpec) -> PluginObjectSpecSummary {
    let cpus = pending::plugin_object_cpus();
    // The spec's maps are sorted by name already (Go sorts its map's keys).
    let maps = spec
        .maps
        .iter()
        .map(|(name, map_spec)| {
            let (bytes, err) = match pending::estimate_plugin_map_memory(Some(map_spec), cpus, 0) {
                Ok(bytes) => (bytes, None),
                Err(err) => (0, Some(format!("{err:#}"))),
            };
            PluginObjectMapSummary { name: name.clone(), present: true, map_type: map_spec.map_type, bytes, err }
        })
        .collect();
    PluginObjectSpecSummary {
        program_count: spec.programs.len() as i64,
        map_count: spec.maps.len() as i64,
        programs: plugin_object_programs_from_spec(spec),
        instructions: spec.programs.iter().map(|(name, program)| (name.clone(), program.instruction_count() as i64)).collect(),
        maps,
    }
}

impl PluginObjectSpecSummary {
    /// Go `resourceUsage`: checks the object against limits and adds up
    /// its usage.
    pub fn resource_usage(&self, limits: &PluginResourceLimits) -> Result<PluginObjectResourceUsage> {
        let mut usage = PluginObjectResourceUsage { programs: self.program_count, maps: self.map_count, ..Default::default() };
        for (name, instructions) in &self.instructions {
            if *instructions > limits.instructions_per_program {
                return Err(anyhow!(
                    "program {} instructions = {instructions} exceeds per-program limit {}",
                    veer_gocompat::fmt::quote(name),
                    limits.instructions_per_program
                ));
            }
            if !pending::safe_add_uint64(&mut usage.instructions, *instructions as u64) {
                return Err(anyhow!("program instruction count overflow"));
            }
        }
        for item in &self.maps {
            if let Some(err) = &item.err {
                return Err(anyhow!("map {}: {err}", veer_gocompat::fmt::quote(&item.name)));
            }
            if item.bytes > limits.map_memory_bytes {
                return Err(anyhow!(
                    "map {} estimated memory = {} bytes exceeds per-map limit {}",
                    veer_gocompat::fmt::quote(&item.name),
                    item.bytes,
                    limits.map_memory_bytes
                ));
            }
            if !pending::safe_add_uint64(&mut usage.estimated_map_memory_bytes, item.bytes) {
                return Err(anyhow!("map memory estimate overflow"));
            }
        }
        Ok(usage)
    }

    /// Go `validateStateMaps`: preserved and migrated state maps exist in
    /// the object with a type whose state can be kept.
    pub fn validate_state_maps(&self, contracts: &[PluginObjectStateMap]) -> Result<()> {
        for contract in contracts {
            if contract.policy != PLUGIN_OBJECT_MAP_PRESERVE && contract.policy != PLUGIN_OBJECT_MAP_MIGRATE {
                continue;
            }
            let found = self.maps.binary_search_by(|item| item.name.as_str().cmp(contract.name.as_str()));
            let Some(item) = found.ok().map(|index| &self.maps[index]).filter(|item| item.present) else {
                return Err(anyhow!("state map {} with policy {} is not present in the object", veer_gocompat::fmt::quote(&contract.name), contract.policy));
            };
            if !plugin_object_map_type_supports_state_preservation(item.map_type) {
                return Err(anyhow!(
                    "state map {} with policy {} uses unsupported map type {}",
                    veer_gocompat::fmt::quote(&contract.name),
                    contract.policy,
                    item.map_type
                ));
            }
        }
        Ok(())
    }
}

/// Go `pluginObjectSummaryLimit`: past it the memo starts over.
pub const PLUGIN_OBJECT_SUMMARY_LIMIT: usize = 64;

fn plugin_object_summaries() -> &'static Mutex<HashMap<String, Arc<PluginObjectSpecSummary>>> {
    static SUMMARIES: OnceLock<Mutex<HashMap<String, Arc<PluginObjectSpecSummary>>>> = OnceLock::new();
    SUMMARIES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Go `loadVerifiedPluginObjectSpecSummary`: reads the object, checks it
/// still has the verified hash and returns its summary, parsing it only
/// the first time these contents are seen.
pub fn load_verified_plugin_object_spec_summary(object_path: &str, expected_sha256: &str) -> Result<Arc<PluginObjectSpecSummary>> {
    let expected = trim_lower(expected_sha256);
    if expected.is_empty() {
        return Err(anyhow!("verified sha256 is required"));
    }
    let (data, _) = read_bounded_regular_file_at_path(object_path, PLUGIN_OBJECT_MAX_SIZE, true)?;
    let got = sha256_hex(&data);
    if got != expected {
        return Err(anyhow!("sha256 changed after catalog verification: got {got}, want {expected}"));
    }
    if let Some(summary) = plugin_object_summaries().lock().unwrap_or_else(PoisonError::into_inner).get(&got) {
        return Ok(summary.clone());
    }
    let spec = CollectionSpec::from_bytes(&data).map_err(|err| anyhow!("{err:#}"))?;
    let summary = Arc::new(summarize_plugin_object_spec(&spec));
    let mut summaries = plugin_object_summaries().lock().unwrap_or_else(PoisonError::into_inner);
    if summaries.len() >= PLUGIN_OBJECT_SUMMARY_LIMIT {
        summaries.clear();
    }
    summaries.insert(got, summary.clone());
    Ok(summary)
}

/// Items of plugin_resource_limits.go (group 3c-8) the summary needs.
pub mod pending {
    use super::*;

    /// RIIR-NEEDS(3c-8): plugin_resource_limits.go `pluginObjectCPUs`
    /// (faithful; Go's runtime.NumCPU is the process's CPU affinity count,
    /// here std's available parallelism).
    pub fn plugin_object_cpus() -> i64 {
        #[allow(unused_mut)]
        let mut cpus = std::thread::available_parallelism().map_or(1, |n| n.get()) as i64;
        #[cfg(target_os = "linux")]
        if let Ok(possible) = veer_ebpf::features::possible_cpu() {
            cpus = cpus.max(possible as i64);
        }
        cpus.max(1)
    }

    /// RIIR-NEEDS(3c-8): plugin_resource_limits.go `estimatePluginMapMemory`
    /// (faithful, except that veer-ebpf's MapSpec has no InnerMap: the
    /// inner map of a map-of-maps is not added, RIIR-NEEDS(veer-ebpf)).
    pub fn estimate_plugin_map_memory(spec: Option<&MapSpec>, cpus: i64, depth: i64) -> Result<u64> {
        let Some(spec) = spec else {
            return Err(anyhow!("map spec is nil"));
        };
        if depth > 1 {
            return Err(anyhow!("nested map depth exceeds one"));
        }
        if spec.max_entries == 0 {
            return Err(anyhow!("max_entries must be positive"));
        }
        if spec.pinning != PinType::NONE {
            return Err(anyhow!("map pinning is not managed by the plugin runtime"));
        }
        let entries = spec.max_entries as u64;
        let key = align_plugin_map_bytes(spec.key_size as u64);
        let value = align_plugin_map_bytes(spec.value_size as u64);
        let cpus = cpus as u64;
        let mut entry_bytes = match spec.map_type {
            MapType::RING_BUF | MapType::USER_RINGBUF => return Ok(entries),
            MapType::ARENA | MapType::STRUCT_OPS_MAP => {
                return Err(anyhow!("map type {} is not supported for external plugins", spec.map_type));
            }
            MapType::ARRAY
            | MapType::PROGRAM_ARRAY
            | MapType::PERF_EVENT_ARRAY
            | MapType::CGROUP_ARRAY
            | MapType::ARRAY_OF_MAPS
            | MapType::DEV_MAP
            | MapType::CPU_MAP
            | MapType::XSK_MAP
            | MapType::REUSEPORT_SOCK_ARRAY => value,
            MapType::HASH | MapType::LRU_HASH | MapType::LRU_CPU_HASH | MapType::LPM_TRIE | MapType::HASH_OF_MAPS | MapType::DEV_MAP_HASH | MapType::SOCK_HASH => {
                key.wrapping_add(value).wrapping_add(32)
            }
            MapType::PER_CPU_HASH => key.wrapping_add(value.wrapping_mul(cpus)).wrapping_add(32),
            MapType::PER_CPU_ARRAY => value.wrapping_mul(cpus),
            MapType::QUEUE
            | MapType::STACK
            | MapType::BLOOM_FILTER
            | MapType::STACK_TRACE
            | MapType::SOCK_MAP
            | MapType::CGROUP_STORAGE
            | MapType::PER_CPU_CGROUP_STORAGE
            | MapType::SK_STORAGE
            | MapType::INODE_STORAGE
            | MapType::TASK_STORAGE
            | MapType::CGRP_STORAGE => key.wrapping_add(value).wrapping_add(32),
            other => return Err(anyhow!("map type {other} is not supported for external plugins")),
        };
        if entry_bytes == 0 {
            entry_bytes = 8;
        }
        let Some(bytes) = safe_mul_uint64(entries, entry_bytes) else {
            return Err(anyhow!("memory estimate overflow"));
        };
        // Include map metadata and allocator slack.
        let overhead = 4096u64;
        if bytes > u64::MAX - overhead {
            return Err(anyhow!("memory estimate overflow"));
        }
        Ok(bytes + overhead)
    }

    /// RIIR-NEEDS(3c-8): `alignPluginMapBytes` (faithful).
    pub fn align_plugin_map_bytes(value: u64) -> u64 {
        if value == 0 {
            return 0;
        }
        (value + 7) & !7
    }

    /// RIIR-NEEDS(3c-8): `safeMulUint64` (faithful).
    pub fn safe_mul_uint64(a: u64, b: u64) -> Option<u64> {
        if a == 0 || b == 0 {
            return Some(0);
        }
        a.checked_mul(b)
    }

    /// RIIR-NEEDS(3c-8): `safeAddUint64` (faithful).
    pub fn safe_add_uint64(target: &mut u64, value: u64) -> bool {
        match target.checked_add(value) {
            Some(sum) => {
                *target = sum;
                true
            }
            None => false,
        }
    }
}
