//! Port of internal/app/plugin_state_map_migration.go: eBPF state maps
//! carried across object generations. A `migrate` state map of a new
//! object is filled from a preserved map of the previous one by the
//! plugin's `onEBPFStateMigrate` handler, in bounded batches (each scans a
//! page of the source with `ebpf.mapScan` and writes the target with
//! `ebpf.mapTransaction`) until it reports `done`.
//!
//! The batch protocol (`ebpf_migration` context, `{done,cursor,processed}`
//! results, limits and error texts) is the plugins' contract. The planning
//! and bookkeeping of the kernel runtimes is in
//! plugin_state_map_migration_linux.rs.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::json::{self, GoValue};

use crate::config::go_trim_space;
use crate::model::{PluginCatalog, PluginEBPFStateMigration, PluginEBPFStateMigrationJSONResult, PluginEBPFStateMigrationResult, PluginObjectStateMap};
use crate::plugin_control_runtime::pending::{PluginRuntimeSnapshot, PLUGIN_CONTROL_MAP_SCAN_MAX_BYTES, PLUGIN_CONTROL_MAP_SCAN_MAX_ENTRIES};
use crate::plugin_control_runtime::{decode_plugin_control_hex_bytes, PluginControlEBPFStateMigrationEvent, PluginControlEvent, PluginControlManager};
use crate::plugin_manifest::pending::{PLUGIN_OBJECT_MAP_MIGRATE, PLUGIN_OBJECT_MAP_PRESERVE};
use crate::plugin_runtime::PLUGIN_STATUS_ACTIVE;

pub const PLUGIN_EBPF_STATE_MIGRATION_PROTOCOL_VERSION: i64 = 1;
pub const PLUGIN_EBPF_STATE_MIGRATION_MAX_BATCHES: i64 = 65536;
pub const PLUGIN_EBPF_STATE_MIGRATION_MAX_DURATION: Duration = Duration::from_secs(5 * 60);

impl PluginEBPFStateMigration {
    /// Go `PluginEBPFStateMigration.key`.
    pub fn key(&self) -> String {
        format!("{}\x00{}\x00{}\x00{}", self.plugin_id, self.object_id, self.source_map, self.target_map)
    }
}

/// Go `pluginStateMapMigrationRollbackAllowed`: whether going back from the
/// object with the `migrated` map to one with `next`'s contracts keeps the
/// source map's state usable (it is preserved on both sides with the same
/// schema, older than the migrated one).
pub fn plugin_state_map_migration_rollback_allowed(
    migrated: &PluginObjectStateMap,
    previous: &BTreeMap<String, PluginObjectStateMap>,
    next: &BTreeMap<String, PluginObjectStateMap>,
) -> bool {
    if migrated.policy != PLUGIN_OBJECT_MAP_MIGRATE || migrated.migrate_from.is_empty() {
        return false;
    }
    let (Some(previous_source), Some(next_source)) = (previous.get(&migrated.migrate_from), next.get(&migrated.migrate_from)) else { return false };
    previous_source.policy == PLUGIN_OBJECT_MAP_PRESERVE
        && next_source.policy == PLUGIN_OBJECT_MAP_PRESERVE
        && previous_source.schema_version == next_source.schema_version
        && previous_source.schema_version < migrated.schema_version
}

/// Go `pluginControlEBPFStateMigrator`: the control runtime, as the
/// dataplane reconcile runs the pending migrations.
pub trait PluginControlEBPFStateMigrator {
    fn apply_plugin_ebpf_state_migrations(
        &self,
        catalog: &PluginCatalog,
        snapshot: &PluginRuntimeSnapshot,
        migrations: &[PluginEBPFStateMigration],
    ) -> (Vec<PluginEBPFStateMigration>, Option<BTreeMap<String, anyhow::Error>>);
}

/// Go `pluginEBPFStateMigrationRuntime`: a kernel runtime with loaded
/// objects whose migrations are pending.
pub trait PluginEBPFStateMigrationRuntime {
    fn pending_plugin_ebpf_state_migrations(&self) -> Vec<PluginEBPFStateMigration>;
    fn complete_plugin_ebpf_state_migrations(&self, completed: &[PluginEBPFStateMigration]);
}

impl PluginControlManager {
    /// Go `ApplyPluginEBPFStateMigrations`: the migrations in key order, one
    /// plugin's stopping at its first failure; the completed ones and the
    /// failures by plugin (None when there are none).
    pub fn apply_plugin_ebpf_state_migrations(
        &self,
        catalog: &PluginCatalog,
        snapshot: &PluginRuntimeSnapshot,
        migrations: &[PluginEBPFStateMigration],
    ) -> (Vec<PluginEBPFStateMigration>, Option<BTreeMap<String, anyhow::Error>>) {
        if migrations.is_empty() {
            return (Vec::new(), None);
        }
        let plugins: BTreeMap<&str, &crate::model::LoadedPlugin> = catalog.plugins.iter().map(|plugin| (plugin.id(), plugin)).collect();
        let mut ordered = migrations.to_vec();
        ordered.sort_by_key(PluginEBPFStateMigration::key);
        let mut completed = Vec::with_capacity(ordered.len());
        let mut failures: BTreeMap<String, anyhow::Error> = BTreeMap::new();
        for migration in ordered {
            if failures.contains_key(&migration.plugin_id) {
                continue;
            }
            let Some(plugin) = plugins.get(migration.plugin_id.as_str()).filter(|plugin| plugin.status == PLUGIN_STATUS_ACTIVE) else {
                failures.insert(migration.plugin_id.clone(), anyhow!("plugin is not active for eBPF state migration"));
                continue;
            };
            if !snapshot.state_for(plugin.id()).is_some_and(|state| state.error.is_empty() && state.attached) {
                failures.insert(migration.plugin_id.clone(), anyhow!("plugin dataplane is not attached for eBPF state migration"));
                continue;
            }
            if let Err(err) = self.apply_plugin_ebpf_state_migration(plugin, &migration) {
                failures.insert(
                    migration.plugin_id.clone(),
                    anyhow!("object {} map {} -> {}: {err:#}", migration.object_id, migration.source_map, migration.target_map),
                );
                continue;
            }
            completed.push(migration);
        }
        (completed, if failures.is_empty() { None } else { Some(failures) })
    }

    /// Go `applyPluginEBPFStateMigration`: batches of `onEBPFStateMigrate`
    /// until done, each making progress with a new cursor, within 65536
    /// batches and five minutes.
    pub fn apply_plugin_ebpf_state_migration(&self, plugin: &crate::model::LoadedPlugin, migration: &PluginEBPFStateMigration) -> Result<()> {
        let started = Instant::now();
        let mut cursor = String::new();
        for batch in 1..=PLUGIN_EBPF_STATE_MIGRATION_MAX_BATCHES {
            if started.elapsed() >= PLUGIN_EBPF_STATE_MIGRATION_MAX_DURATION {
                return Err(anyhow!("migration exceeded {}", veer_gocompat::time::GoDuration::from_std(PLUGIN_EBPF_STATE_MIGRATION_MAX_DURATION).go_string()));
            }
            let event = PluginControlEBPFStateMigrationEvent {
                migration: migration.clone(),
                protocol_version: PLUGIN_EBPF_STATE_MIGRATION_PROTOCOL_VERSION,
                batch,
                cursor: cursor.clone(),
                max_entries: PLUGIN_CONTROL_MAP_SCAN_MAX_ENTRIES,
                max_bytes: PLUGIN_CONTROL_MAP_SCAN_MAX_BYTES,
            };
            let result =
                self.run_plugin_control_result(plugin, PluginControlEvent { ebpf_migration: Some(event), ..PluginControlEvent::kind("ebpf_state_migrate") }, false)?;
            let progress = normalize_plugin_ebpf_state_migration_result(&result.value).map_err(|err| anyhow!("batch {batch}: {err:#}"))?;
            if progress.done {
                return Ok(());
            }
            if progress.processed < 1 {
                return Err(anyhow!("batch {batch} made no progress"));
            }
            if progress.cursor == cursor {
                return Err(anyhow!("batch {batch} returned an unchanged cursor"));
            }
            cursor = progress.cursor;
        }
        Err(anyhow!("migration exceeded {PLUGIN_EBPF_STATE_MIGRATION_MAX_BATCHES} batches"))
    }
}

impl PluginControlEBPFStateMigrator for PluginControlManager {
    fn apply_plugin_ebpf_state_migrations(
        &self,
        catalog: &PluginCatalog,
        snapshot: &PluginRuntimeSnapshot,
        migrations: &[PluginEBPFStateMigration],
    ) -> (Vec<PluginEBPFStateMigration>, Option<BTreeMap<String, anyhow::Error>>) {
        PluginControlManager::apply_plugin_ebpf_state_migrations(self, catalog, snapshot, migrations)
    }
}

/// Go `normalizePluginEBPFStateMigrationResult`: a handler's result (Go also
/// takes the typed result as it is; its JSON decodes to the same).
pub fn normalize_plugin_ebpf_state_migration_result(value: &GoValue) -> Result<PluginEBPFStateMigrationResult> {
    let data = json::marshal(value).map_err(|err| anyhow!("encode migration progress: {err}"))?;
    decode_plugin_ebpf_state_migration_result(&data)
}

/// Go `decodePluginEBPFStateMigrationResult`.
pub fn decode_plugin_ebpf_state_migration_result(data: &[u8]) -> Result<PluginEBPFStateMigrationResult> {
    let mut raw = PluginEBPFStateMigrationJSONResult::default();
    json::unmarshal(data, &mut raw).map_err(|err| anyhow!("decode migration progress: {err}"))?;
    let Some(done) = raw.done.as_deref().copied() else { return Err(anyhow!("migration progress must include done")) };
    validate_plugin_ebpf_state_migration_result(PluginEBPFStateMigrationResult { done, cursor: raw.cursor, processed: raw.processed }, true)
}

/// Go `validatePluginEBPFStateMigrationResult`: the cursor normalized to
/// lower-case hex (at most one scan page of bytes), empty exactly when
/// done, and progress reported for an incomplete batch.
pub fn validate_plugin_ebpf_state_migration_result(mut result: PluginEBPFStateMigrationResult, require_processed: bool) -> Result<PluginEBPFStateMigrationResult> {
    result.cursor = go_trim_space(&veer_gocompat::strings::to_lower(&result.cursor)).to_string();
    if result.processed < 0 || result.processed > PLUGIN_CONTROL_MAP_SCAN_MAX_ENTRIES {
        return Err(anyhow!("processed must be between 0 and {PLUGIN_CONTROL_MAP_SCAN_MAX_ENTRIES}"));
    }
    if !result.cursor.is_empty() {
        let cursor = decode_plugin_control_hex_bytes(&result.cursor).map_err(|err| anyhow!("cursor: {err:#}"))?;
        if cursor.len() as i64 > PLUGIN_CONTROL_MAP_SCAN_MAX_BYTES {
            return Err(anyhow!("cursor exceeds {PLUGIN_CONTROL_MAP_SCAN_MAX_BYTES} bytes"));
        }
        result.cursor = cursor.iter().map(|b| format!("{b:02x}")).collect();
    }
    if result.done {
        if !result.cursor.is_empty() {
            return Err(anyhow!("completed migration must return an empty cursor"));
        }
        return Ok(result);
    }
    if result.cursor.is_empty() {
        return Err(anyhow!("incomplete migration must return a cursor"));
    }
    if require_processed && result.processed == 0 {
        return Err(anyhow!("incomplete migration must report processed entries"));
    }
    Ok(result)
}

#[cfg(test)]
mod tests;
