//! Port of internal/app/plugin_state_map_migration_linux.go: which state
//! maps of a newly loaded object need a migration from the previous
//! generation, and the pending-migration bookkeeping of the loaded
//! objects.
//!
//! Go ran these over `loadedPluginObjectRef` (plugin_dataplane_linux.go,
//! 3c-10) and attached `PendingPluginEBPFStateMigrations` /
//! `CompletePluginEBPFStateMigrations` to the TC, XDP and netfilter plugin
//! runtimes (3c-9, 3c-10). Here they work on any object reference through
//! [`PluginObjectMigrationRef`]; those runtimes implement
//! [`crate::plugin_state_map_migration::PluginEBPFStateMigrationRuntime`]
//! with [`pending_plugin_ebpf_state_migrations`] and
//! [`complete_plugin_ebpf_state_migrations`] under their locks.

use std::collections::{BTreeMap, HashSet};

use anyhow::{anyhow, Result};

use crate::model::{PluginEBPFStateMigration, PluginObjectStateMap};
use crate::plugin_manifest::pending::{PLUGIN_OBJECT_MAP_MIGRATE, PLUGIN_OBJECT_MAP_PRESERVE};

/// What the planning and bookkeeping read of a loaded plugin object (Go
/// `loadedPluginObjectRef`).
pub trait PluginObjectMigrationRef {
    /// Go `StateMaps`: the object's state map contracts.
    fn state_maps(&self) -> &[PluginObjectStateMap];
    /// Go `Migrations`: its pending migrations.
    fn migrations(&self) -> &[PluginEBPFStateMigration];
    fn migrations_mut(&mut self) -> &mut Vec<PluginEBPFStateMigration>;
    /// Go `coll != nil`: the object is loaded.
    fn loaded(&self) -> bool;
    /// Go `coll.Maps[name] != nil`.
    fn has_loaded_map(&self, name: &str) -> bool;
}

/// Go `planPluginObjectStateMigrations`: the migrations the `next`
/// contracts ask for against the `previous` generation of the object
/// (none without a loaded previous one), or why they cannot run.
pub fn plan_plugin_object_state_migrations(
    plugin_id: &str,
    object_id: &str,
    next: &[PluginObjectStateMap],
    previous: Option<&dyn PluginObjectMigrationRef>,
) -> Result<Vec<PluginEBPFStateMigration>> {
    let Some(previous) = previous.filter(|previous| previous.loaded()) else { return Ok(Vec::new()) };
    let previous_contracts: BTreeMap<&str, &PluginObjectStateMap> = previous.state_maps().iter().map(|contract| (contract.name.as_str(), contract)).collect();
    let next_contracts: BTreeMap<&str, &PluginObjectStateMap> = next.iter().map(|contract| (contract.name.as_str(), contract)).collect();
    let quote = veer_gocompat::fmt::quote;
    let mut migrations = Vec::new();
    for target in next {
        if target.policy != PLUGIN_OBJECT_MAP_MIGRATE {
            continue;
        }
        if previous_contracts.get(target.name.as_str()).is_some_and(|current| current.schema_version == target.schema_version) {
            continue;
        }
        let Some(source) = previous_contracts.get(target.migrate_from.as_str()).filter(|source| source.schema_version >= 1) else {
            return Err(anyhow!(
                "state map {} migration source {} schema is unavailable in the previous object",
                quote(&target.name),
                quote(&target.migrate_from)
            ));
        };
        if !next_contracts
            .get(target.migrate_from.as_str())
            .is_some_and(|next_source| next_source.policy == PLUGIN_OBJECT_MAP_PRESERVE && next_source.schema_version == source.schema_version)
        {
            return Err(anyhow!(
                "state map {} migration source {} must preserve previous schema version {}",
                quote(&target.name),
                quote(&target.migrate_from),
                source.schema_version
            ));
        }
        if source.schema_version >= target.schema_version {
            return Err(anyhow!(
                "state map {} target schema version {} must exceed source {} version {}",
                quote(&target.name),
                target.schema_version,
                quote(&target.migrate_from),
                source.schema_version
            ));
        }
        if !previous.has_loaded_map(&target.migrate_from) {
            return Err(anyhow!("state map {} migration source {} is not loaded", quote(&target.name), quote(&target.migrate_from)));
        }
        migrations.push(PluginEBPFStateMigration {
            plugin_id: plugin_id.to_string(),
            object_id: object_id.to_string(),
            source_map: target.migrate_from.clone(),
            target_map: target.name.clone(),
            from_schema_version: source.schema_version,
            to_schema_version: target.schema_version,
        });
    }
    Ok(migrations)
}

/// Go `pendingPluginEBPFStateMigrations`: the objects' pending migrations,
/// each once, in object order.
pub fn pending_plugin_ebpf_state_migrations<R: PluginObjectMigrationRef>(refs: &[R]) -> Vec<PluginEBPFStateMigration> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for item in refs {
        for migration in item.migrations() {
            if seen.insert(migration.key()) {
                out.push(migration.clone());
            }
        }
    }
    out
}

/// Go `completePluginEBPFStateMigrations`: drops the completed migrations
/// from every object.
pub fn complete_plugin_ebpf_state_migrations<R: PluginObjectMigrationRef>(refs: &mut [R], completed: &[PluginEBPFStateMigration]) {
    if completed.is_empty() {
        return;
    }
    let done: HashSet<String> = completed.iter().map(PluginEBPFStateMigration::key).collect();
    for item in refs.iter_mut() {
        item.migrations_mut().retain(|migration| !done.contains(&migration.key()));
    }
}

#[cfg(test)]
mod tests {
    //! The planning rules (Go covers them through the kernel loader tests,
    //! which are 3c-9/3c-10's).

    use super::*;

    #[derive(Default)]
    struct Object {
        state_maps: Vec<PluginObjectStateMap>,
        migrations: Vec<PluginEBPFStateMigration>,
        loaded: bool,
        maps: Vec<&'static str>,
    }

    impl PluginObjectMigrationRef for Object {
        fn state_maps(&self) -> &[PluginObjectStateMap] {
            &self.state_maps
        }
        fn migrations(&self) -> &[PluginEBPFStateMigration] {
            &self.migrations
        }
        fn migrations_mut(&mut self) -> &mut Vec<PluginEBPFStateMigration> {
            &mut self.migrations
        }
        fn loaded(&self) -> bool {
            self.loaded
        }
        fn has_loaded_map(&self, name: &str) -> bool {
            self.maps.contains(&name)
        }
    }

    fn contract(name: &str, policy: &str, schema_version: i64, migrate_from: &str) -> PluginObjectStateMap {
        PluginObjectStateMap { name: name.into(), policy: policy.into(), schema_version, migrate_from: migrate_from.into() }
    }

    fn previous() -> Object {
        Object { state_maps: vec![contract("sessions_v1", PLUGIN_OBJECT_MAP_PRESERVE, 1, "")], loaded: true, maps: vec!["sessions_v1"], ..Default::default() }
    }

    #[test]
    fn plans_a_migration_from_the_preserved_source() {
        let next = [contract("sessions_v1", PLUGIN_OBJECT_MAP_PRESERVE, 1, ""), contract("sessions_v2", PLUGIN_OBJECT_MAP_MIGRATE, 2, "sessions_v1")];
        let previous = previous();
        let plan = plan_plugin_object_state_migrations("p", "o", &next, Some(&previous)).unwrap();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].key(), "p\x00o\x00sessions_v1\x00sessions_v2");
        assert_eq!((plan[0].from_schema_version, plan[0].to_schema_version), (1, 2));
        assert!(plan_plugin_object_state_migrations("p", "o", &next, None).unwrap().is_empty());
        let unloaded = Object { loaded: false, ..previous };
        assert!(plan_plugin_object_state_migrations("p", "o", &next, Some(&unloaded)).unwrap().is_empty());
    }

    #[test]
    fn rejects_unusable_sources() {
        let migrate = contract("sessions_v2", PLUGIN_OBJECT_MAP_MIGRATE, 2, "sessions_v1");
        let previous = previous();
        let cases: Vec<(Vec<PluginObjectStateMap>, &str)> = vec![
            (vec![contract("sessions_v2", PLUGIN_OBJECT_MAP_MIGRATE, 2, "other")], r#"state map "sessions_v2" migration source "other" schema is unavailable in the previous object"#),
            (vec![migrate.clone()], r#"state map "sessions_v2" migration source "sessions_v1" must preserve previous schema version 1"#),
            (
                vec![contract("sessions_v1", PLUGIN_OBJECT_MAP_PRESERVE, 1, ""), contract("sessions_v2", PLUGIN_OBJECT_MAP_MIGRATE, 1, "sessions_v1")],
                r#"state map "sessions_v2" target schema version 1 must exceed source "sessions_v1" version 1"#,
            ),
        ];
        for (next, want) in cases {
            let err = plan_plugin_object_state_migrations("p", "o", &next, Some(&previous)).unwrap_err();
            assert_eq!(format!("{err:#}"), want);
        }
        let without_map = Object { maps: Vec::new(), ..previous };
        let err = plan_plugin_object_state_migrations("p", "o", &[contract("sessions_v1", PLUGIN_OBJECT_MAP_PRESERVE, 1, ""), migrate], Some(&without_map)).unwrap_err();
        assert_eq!(format!("{err:#}"), r#"state map "sessions_v2" migration source "sessions_v1" is not loaded"#);
    }

    #[test]
    fn pending_and_complete_dedupe_by_key() {
        let migration = |target: &str| PluginEBPFStateMigration { plugin_id: "p".into(), source_map: "a".into(), target_map: target.into(), ..Default::default() };
        let mut refs = vec![
            Object { migrations: vec![migration("b"), migration("c")], ..Default::default() },
            Object { migrations: vec![migration("b")], ..Default::default() },
        ];
        let pending: Vec<String> = pending_plugin_ebpf_state_migrations(&refs).iter().map(|m| m.target_map.clone()).collect();
        assert_eq!(pending, vec!["b", "c"]);
        complete_plugin_ebpf_state_migrations(&mut refs, &[migration("b")]);
        let pending: Vec<String> = pending_plugin_ebpf_state_migrations(&refs).iter().map(|m| m.target_map.clone()).collect();
        assert_eq!(pending, vec!["c"]);
        assert!(refs[1].migrations.is_empty());
    }
}
