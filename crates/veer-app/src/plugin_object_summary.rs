//! Port of internal/app/plugin_object_summary.go: what the catalog reads
//! from a plugin's eBPF object (its programs and the memory its maps need),
//! kept by content hash so a catalog read parses each object once.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use anyhow::{anyhow, Result};
use veer_ebpf::{CollectionSpec, MapType};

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

/// Items of plugin_resource_limits.go (3c-8) the summary needs.
pub mod pending {
    pub use crate::plugin_resource_limits::{align_plugin_map_bytes, estimate_plugin_map_memory, plugin_object_cpus, safe_add_uint64, safe_mul_uint64};
}
