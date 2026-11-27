//! Group 3c-8 against the Go daemon: tests/fixtures/plugin_resources/
//! cases.json holds generated cases, results.jsonl what Go makes of each,
//! from tests/gocompat/plugin_resources_fixture_test.go.txt (made on Linux;
//! the cases marked linux_only hold Unix paths and are compared only
//! there).
//!
//! A "pure" case runs one function of the ownership, limits, migration,
//! eBPF state migration, backup or restore modules on its input. A "steps"
//! case runs store functions one after another on a fresh test database
//! seeded with the case's rows, each step as its plugin (claims, releases,
//! views, the owned-resource cleanup with the recording admin, migration
//! staging, commit, rollback and recovery). Every value, error text, admin
//! call and the tables at the end (times written by SQL now masked) must
//! match Go byte for byte.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Result;
use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, GoSlice, GoValue, RawJson, Unmarshal};
use veer_store::{Db, PluginOwnedResource, PluginRecord, PluginResourceMigration, PluginResourceSchemaState, RuleStore};

use super::*;
use crate::model::{
    Config, LoadedPlugin, PluginAction, PluginCatalog, PluginControlNetAddrRequest, PluginControlNetNeighRequest, PluginControlNetNeighState,
    PluginControlNetRouteRequest, PluginControlNetRouteState, PluginControlNetRuleRequest, PluginControlNetRuleState, PluginHook,
    PluginNetTransactionLinkIdentity, PluginObject, PluginObjectResourceUsage, PluginObjectStateMap, PluginOwnedLinkClaim, PluginOwnedRouteLinkIdentity,
    PluginResource, PluginResourceLimitConfig, PluginResourceUsage, PluginStateBackupManifest, PluginStateRestoreJournal,
};
use crate::plugin_control_net::test_support::PluginControlNetAdminTest;
use crate::plugin_control_net::{PluginControlNetAdmin, PluginControlNetLinkInfo};
use crate::plugin_control_runtime::test_support::{open_test_db, TestDb};
use crate::plugin_control_runtime::PluginControlHost;
use crate::plugin_resource_limits::{
    enforce_plugin_catalog_global_resource_limits, estimate_plugin_map_memory, normalize_plugin_resource_limit_config, plugin_host_resource_limits_from_config,
    plugin_resource_limits_from_config, validate_plugin_aggregate_object_limits, validate_plugin_surface_definition_limits,
};
use crate::plugin_resource_migration::{
    commit_plugin_resource_migration_transaction, export_resource_migration_result, plugin_resource_migration_output_from_stored,
    recover_pending_plugin_resource_migrations, rollback_plugin_resource_migration_transaction, stage_plugin_resource_migration, PluginResourceMigrationOutputRecord,
    PluginResourceMigrationResult,
};
use crate::plugin_resource_schema::normalize_plugin_resource_schema;
use crate::plugin_state_backup::pending::normalize_plugin_package_entry_name;
use crate::plugin_state_map_migration::{decode_plugin_ebpf_state_migration_result, plugin_state_map_migration_rollback_allowed};
use crate::plugin_state_restore::{new_plugin_state_restore_journal, validate_plugin_state_restore_journal, validate_plugin_state_backup_manifest};

const CASES: &[u8] = include_bytes!("../../tests/fixtures/plugin_resources/cases.json");
const RESULTS: &str = include_str!("../../tests/fixtures/plugin_resources/results.jsonl");
const SEED_TIME: &str = "2026-01-01T00:00:00Z";

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Owned ["app.riirResOwned"] {
        plugin_id: String => "plugin_id",
        resource_type: String => "resource_type",
        resource_key: String => "resource_key",
        metadata_json: String => "metadata_json",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Record ["app.riirResRecord"] {
        id: i64 => "id",
        plugin_id: String => "plugin_id",
        resource_id: String => "resource_id",
        record_key: String => "record_key",
        data_json: String => "data_json",
        enabled: bool => "enabled",
        revision: i64 => "revision",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Schema ["app.riirResSchema"] {
        plugin_id: String => "plugin_id",
        resource_id: String => "resource_id",
        schema_version: i64 => "schema_version" as "int",
        schema_digest: String => "schema_digest",
        status: String => "status",
        transaction_id: String => "transaction_id",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Status ["app.riirResStatus"] {
        plugin_id: String => "plugin_id",
        target_type: String => "target_type",
        target_id: String => "target_id",
        status: String => "status",
        revision: i64 => "revision",
        applied_revision: i64 => "applied_revision",
        last_error: String => "last_error",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Migration ["app.riirResMigration"] {
        transaction_id: String => "transaction_id",
        plugin_id: String => "plugin_id",
        resource_id: String => "resource_id",
        previous_schema_exists: bool => "previous_schema_exists",
        previous_schema_version: i64 => "previous_schema_version" as "int",
        previous_schema_digest: String => "previous_schema_digest",
        records_json: String => "records_json",
        runtime_status_json: String => "runtime_status_json",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Link ["app.riirResLink"] {
        name: String => "name",
        if_index: i64 => "ifindex" as "int",
        kind: String => "kind",
        mac: String => "mac",
        mtu: i64 => "mtu" as "int",
        up: bool => "up",
        master_name: String => "master",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Step ["app.riirResStep"] {
        plugin: String => "plugin",
        op: String => "op",
        input: RawJson => "input",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Case ["app.riirResCase"] {
        name: String => "name",
        op: String => "op",
        input: RawJson => "input" [omitempty],
        steps: GoSlice<Step> => "steps" [omitempty],
        owned: GoSlice<Owned> => "owned" [omitempty],
        records: GoSlice<Record> => "records" [omitempty],
        schemas: GoSlice<Schema> => "schemas" [omitempty],
        statuses: GoSlice<Status> => "statuses" [omitempty],
        migrations: GoSlice<Migration> => "migrations" [omitempty],
        links: GoSlice<Link> => "links" [omitempty],
        linux_only: bool => "linux_only" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct StepResult ["app.riirResStepResult"] {
        value: RawJson => "value" [omitempty],
        error: String => "error" [omitempty],
        calls: GoSlice<String> => "calls" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CaseResult ["app.riirResResult"] {
        name: String => "name",
        value: RawJson => "value" [omitempty],
        error: String => "error" [omitempty],
        steps: GoSlice<StepResult> => "steps" [omitempty],
        state: RawJson => "state" [omitempty],
    }
}

fn decode<T: Unmarshal + Default>(raw: &RawJson) -> Result<T> {
    let data = if raw.is_nil() { b"null".as_slice() } else { raw.as_bytes() };
    Ok(json::from_slice(data)?)
}

fn object<const N: usize>(entries: [(&str, GoValue); N]) -> GoValue {
    GoValue::Object(entries.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

fn text(value: &str) -> GoValue {
    GoValue::String(value.to_string())
}

fn err_text(err: Option<&anyhow::Error>) -> GoValue {
    text(&err.map(|err| format!("{err:#}")).unwrap_or_default())
}

fn refs(refs: &[PluginOwnedResourceRef]) -> GoValue {
    GoValue::Array(refs.iter().map(|item| text(&format!("{}={}", item.resource_type, item.resource_key))).collect())
}

/// Go `riirResMask`.
fn mask(value: &str) -> String {
    if value.is_empty() || value == SEED_TIME || value.starts_with("2025-") {
        value.to_string()
    } else {
        "*".to_string()
    }
}

/// Go `riirResEncode`.
fn encode(value: Result<Option<GoValue>>) -> (RawJson, String) {
    match value {
        Err(err) => (RawJson::nil(), format!("{err:#}")),
        Ok(None) => (RawJson::nil(), String::new()),
        Ok(Some(value)) => match json::marshal(&value) {
            Ok(data) => (RawJson::new(data), String::new()),
            Err(err) => (RawJson::nil(), format!("marshal result: {err}")),
        },
    }
}

fn link_info(link: &Link) -> PluginControlNetLinkInfo {
    PluginControlNetLinkInfo {
        name: link.name.clone(),
        if_index: link.if_index,
        kind: link.kind.clone(),
        mac: link.mac.clone(),
        mtu: link.mtu,
        up: link.up,
        master_name: link.master_name.clone(),
        ..Default::default()
    }
}

fn limits_config(cfg: &PluginResourceLimitConfig) -> Config {
    Config { plugins_resource_limits: cfg.clone(), ..Default::default() }
}

fn seed(db: &Db, case: &Case) {
    for item in case.owned.iter() {
        veer_store::add_plugin_owned_resource(
            db,
            &PluginOwnedResource {
                plugin_id: item.plugin_id.clone(),
                resource_type: item.resource_type.clone(),
                resource_key: item.resource_key.clone(),
                metadata_json: item.metadata_json.clone(),
                ..Default::default()
            },
        )
        .unwrap();
    }
    for item in case.records.iter() {
        veer_store::add_plugin_record_exact(
            db,
            &PluginRecord {
                id: item.id,
                plugin_id: item.plugin_id.clone(),
                resource_id: item.resource_id.clone(),
                record_key: item.record_key.clone(),
                data_json: item.data_json.clone(),
                enabled: item.enabled,
                revision: item.revision,
                created_at: SEED_TIME.into(),
                updated_at: SEED_TIME.into(),
            },
        )
        .unwrap();
    }
    for item in case.schemas.iter() {
        veer_store::upsert_plugin_resource_schema_state(
            db,
            PluginResourceSchemaState {
                plugin_id: item.plugin_id.clone(),
                resource_id: item.resource_id.clone(),
                schema_version: item.schema_version,
                schema_digest: item.schema_digest.clone(),
                status: item.status.clone(),
                transaction_id: item.transaction_id.clone(),
                ..Default::default()
            },
        )
        .unwrap();
    }
    for item in case.statuses.iter() {
        RuleStore::exec(
            db,
            "INSERT INTO plugin_runtime_status (plugin_id, target_type, target_id, status, revision, applied_revision, last_error, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            &[&item.plugin_id, &item.target_type, &item.target_id, &item.status, &item.revision, &item.applied_revision, &item.last_error, &SEED_TIME],
        )
        .unwrap();
    }
    for item in case.migrations.iter() {
        veer_store::add_plugin_resource_migration(
            db,
            &PluginResourceMigration {
                transaction_id: item.transaction_id.clone(),
                plugin_id: item.plugin_id.clone(),
                resource_id: item.resource_id.clone(),
                previous_schema_exists: item.previous_schema_exists,
                previous_schema_version: item.previous_schema_version,
                previous_schema_digest: item.previous_schema_digest.clone(),
                records_json: item.records_json.clone(),
                runtime_status_json: item.runtime_status_json.clone(),
                ..Default::default()
            },
        )
        .unwrap();
    }
}

/// Go `riirResDump`.
fn dump(db: &Db) -> RawJson {
    let owned: Vec<Owned> = veer_store::get_plugin_owned_resources(db, "")
        .unwrap()
        .into_iter()
        .map(|item| Owned { plugin_id: item.plugin_id, resource_type: item.resource_type, resource_key: item.resource_key, metadata_json: item.metadata_json })
        .collect();
    let records: Vec<GoValue> = veer_store::get_all_plugin_records(db)
        .unwrap()
        .into_iter()
        .map(|item| {
            object([
                ("id", GoValue::Int(item.id)),
                ("plugin_id", text(&item.plugin_id)),
                ("resource_id", text(&item.resource_id)),
                ("record_key", text(&item.record_key)),
                ("data_json", text(&item.data_json)),
                ("enabled", GoValue::Bool(item.enabled)),
                ("revision", GoValue::Int(item.revision)),
                ("created_at", text(&mask(&item.created_at))),
                ("updated_at", text(&mask(&item.updated_at))),
            ])
        })
        .collect();
    let schemas = veer_store::query_rows(
        db,
        "SELECT plugin_id, resource_id, schema_version, schema_digest, status, transaction_id FROM plugin_resource_schemas ORDER BY id",
        &[],
        |row| {
            Ok(object([
                ("plugin_id", text(&row.string(0)?)),
                ("resource_id", text(&row.string(1)?)),
                ("schema_version", GoValue::Int(row.int64(2)?)),
                ("schema_digest", text(&row.string(3)?)),
                ("status", text(&row.string(4)?)),
                ("transaction_id", text(&row.string(5)?)),
            ]))
        },
    )
    .unwrap();
    let migrations: Vec<GoValue> = veer_store::get_plugin_resource_migrations(db, "")
        .unwrap()
        .into_iter()
        .map(|item| {
            object([
                ("transaction_id", text(&item.transaction_id)),
                ("plugin_id", text(&item.plugin_id)),
                ("resource_id", text(&item.resource_id)),
                ("previous_schema_exists", GoValue::Bool(item.previous_schema_exists)),
                ("previous_schema_version", GoValue::Int(item.previous_schema_version)),
                ("previous_schema_digest", text(&item.previous_schema_digest)),
                ("records_json", text(&item.records_json)),
                ("runtime_status_json", text(&item.runtime_status_json)),
            ])
        })
        .collect();
    let statuses = veer_store::query_rows(
        db,
        "SELECT plugin_id, target_type, target_id, status, revision, applied_revision, last_error, updated_at FROM plugin_runtime_status ORDER BY id",
        &[],
        |row| {
            Ok(object([
                ("plugin_id", text(&row.string(0)?)),
                ("target_type", text(&row.string(1)?)),
                ("target_id", text(&row.string(2)?)),
                ("status", text(&row.string(3)?)),
                ("revision", GoValue::Int(row.int64(4)?)),
                ("applied_revision", GoValue::Int(row.int64(5)?)),
                ("last_error", text(&row.string(6)?)),
                ("updated_at", text(&mask(&row.string(7)?))),
            ]))
        },
    )
    .unwrap();
    let state = object([
        ("owned", GoValue::dynamic(GoSlice::from(owned))),
        ("records", GoValue::Array(records)),
        ("schemas", GoValue::Array(schemas)),
        ("migrations", GoValue::Array(migrations)),
        ("statuses", GoValue::Array(statuses)),
    ]);
    RawJson::new(json::marshal(&state).unwrap())
}

// ---- the pure cases ----

go_json_struct! {
    #[derive(Debug, Default)]
    struct GenerationSpec ["app.riirResGeneration"] {
        previous: String => "previous",
        next: String => "next",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct MapSpecInput ["app.riirResMapSpec"] {
        map_type: u32 => "type",
        key_size: u32 => "key_size",
        value_size: u32 => "value_size",
        max_entries: u32 => "max_entries",
        pinned: bool => "pinned",
        cpus: i64 => "cpus" as "int",
        depth: i64 => "depth" as "int",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct AggregateSpec ["app.riirResAggregate"] {
        objects: GoSlice<PluginObjectResourceUsage> => "objects",
        limits: PluginResourceLimitConfig => "limits",
        counts: GoSlice<i64> => "counts",
        usage: Option<Box<PluginResourceUsage>> => "usage",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct GlobalPlugin ["app.riirResGlobalPlugin"] {
        id: String => "id",
        builtin: bool => "builtin",
        status: String => "status",
        bytes: Option<Box<i64>> => "bytes",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct GlobalSpec ["app.riirResGlobal"] {
        limit_mb: i64 => "limit_mb" as "int",
        plugins: GoSlice<GlobalPlugin> => "plugins",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct MigrationResultSpec ["app.riirResMigrationResult"] {
        value: RawJson => "value",
        resource: Option<Box<PluginResource>> => "resource",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct RollbackSpec ["app.riirResRollback"] {
        migrated: PluginObjectStateMap => "migrated",
        previous: BTreeMap<String, PluginObjectStateMap> => "previous",
        next: BTreeMap<String, PluginObjectStateMap> => "next",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct JournalSpec ["app.riirResJournal"] {
        journal: Option<Box<PluginStateRestoreJournal>> => "journal",
        database: String => "database",
        plugins_root: String => "plugins_root",
        id: String => "id",
        digest: String => "digest",
        stage: String => "stage",
    }
}

fn run_pure(op: &str, raw: &RawJson) -> Result<Option<GoValue>> {
    Ok(Some(match op {
        "generation_changed" => {
            let spec: GenerationSpec = decode(raw)?;
            GoValue::Bool(plugin_owned_resource_generation_changed(&spec.previous, spec.next.as_bytes()))
        }
        "dependencies" => {
            let spec: Owned = decode(raw)?;
            let item = PluginOwnedResource {
                plugin_id: spec.plugin_id,
                resource_type: spec.resource_type,
                resource_key: spec.resource_key,
                metadata_json: spec.metadata_json,
                ..Default::default()
            };
            let (dependencies, namespace) = plugin_owned_resource_dependencies(&item);
            object([("refs", refs(&dependencies)), ("namespace", text(&namespace)), ("priority", GoValue::Int(plugin_owned_resource_cleanup_priority(&item)))])
        }
        "limit_config" => {
            let cfg: PluginResourceLimitConfig = decode(raw)?;
            let normalized = normalize_plugin_resource_limit_config(cfg.clone())?;
            let config = limits_config(&cfg);
            let host = plugin_host_resource_limits_from_config(Some(&config));
            object([
                ("config", GoValue::dynamic(normalized)),
                ("limits", GoValue::dynamic(plugin_resource_limits_from_config(Some(&config)))),
                (
                    "host",
                    object([
                        ("memory", GoValue::Int(host.memory_bytes)),
                        ("global_memory", GoValue::Int(host.global_memory_bytes)),
                        ("process_rss", GoValue::Uint(host.process_rss_bytes)),
                        ("pids", GoValue::Int(host.pids)),
                        ("global_pids", GoValue::Int(host.global_pids)),
                        ("cpu", GoValue::Int(host.cpu_percent)),
                    ]),
                ),
            ])
        }
        "map_memory" => {
            let spec: MapSpecInput = decode(raw)?;
            let map = veer_ebpf::MapSpec {
                name: String::new(),
                map_type: veer_ebpf::MapType(spec.map_type),
                key_size: spec.key_size,
                value_size: spec.value_size,
                max_entries: spec.max_entries,
                flags: 0,
                pinning: if spec.pinned { veer_ebpf::PinType(1) } else { veer_ebpf::PinType::NONE },
                contents: None,
                section: veer_ebpf::spec::MapSection::Maps,
            };
            GoValue::Uint(estimate_plugin_map_memory(Some(&map), spec.cpus, spec.depth)?)
        }
        "aggregate_limits" => {
            let mut spec: AggregateSpec = decode(raw)?;
            let mut plugin = LoadedPlugin {
                resource_limits: plugin_resource_limits_from_config(Some(&limits_config(&spec.limits))),
                resource_usage: spec.usage.take(),
                ..Default::default()
            };
            plugin.objects = spec
                .objects
                .iter()
                .enumerate()
                .map(|(i, usage)| PluginObject { id: format!("o{i}"), resource_usage: Some(Box::new(usage.clone())), ..Default::default() })
                .collect::<Vec<_>>()
                .into();
            let count = |i: usize| spec.counts.get(i).copied().unwrap_or(0);
            plugin.resources = (0..count(0)).map(|i| PluginResource { id: format!("r{i}"), ..Default::default() }).collect::<Vec<_>>().into();
            plugin.hooks = (0..count(1)).map(|i| PluginHook { id: format!("h{i}"), ..Default::default() }).collect::<Vec<_>>().into();
            plugin.actions = (0..count(2)).map(|i| PluginAction { id: format!("a{i}"), ..Default::default() }).collect::<Vec<_>>().into();
            validate_plugin_surface_definition_limits(&mut plugin)?;
            validate_plugin_aggregate_object_limits(&mut plugin)?;
            match plugin.resource_usage {
                Some(usage) => GoValue::dynamic(*usage),
                None => GoValue::Nil,
            }
        }
        "global_limits" => {
            let spec: GlobalSpec = decode(raw)?;
            let mut catalog = PluginCatalog::default();
            let cfg = PluginResourceLimitConfig { global_map_memory_mb: spec.limit_mb, plugin_map_memory_mb: 1, map_memory_mb: 1, ..Default::default() };
            catalog.runtime.resource_limits = plugin_resource_limits_from_config(Some(&limits_config(&cfg)));
            let plugins: Vec<LoadedPlugin> = spec
                .plugins
                .iter()
                .map(|item| LoadedPlugin {
                    plugin_manifest_id: item.id.clone(),
                    builtin: item.builtin,
                    status: item.status.clone(),
                    asset_base_path: format!("/plugins/{}", item.id),
                    resource_usage: item.bytes.as_ref().map(|bytes| Box::new(PluginResourceUsage { estimated_map_memory_bytes: **bytes as u64, ..Default::default() })),
                    ..Default::default()
                })
                .collect();
            catalog.plugins = plugins.into();
            enforce_plugin_catalog_global_resource_limits(&mut catalog);
            let out: Vec<GoValue> = catalog
                .plugins
                .iter()
                .map(|plugin| {
                    object([
                        ("id", text(plugin.id())),
                        ("status", text(&plugin.status)),
                        ("error", text(&plugin.error)),
                        ("asset_base_path", text(&plugin.asset_base_path)),
                        ("runtime", GoValue::dynamic(plugin.runtime.clone())),
                    ])
                })
                .collect();
            object([("plugins", GoValue::Array(out)), ("used", GoValue::Uint(catalog.runtime.resource_usage.estimated_map_memory_bytes))])
        }
        "migration_result" => {
            let mut spec: MigrationResultSpec = decode(raw)?;
            if let Some(resource) = spec.resource.as_deref_mut() {
                normalize_plugin_resource_schema(resource)?;
            }
            let value = if spec.value.is_nil() {
                veer_gocompat::hostvalue::Value::Undefined
            } else {
                let decoded: GoValue = json::from_slice(spec.value.as_bytes())?;
                veer_gocompat::hostvalue::to_value(decoded)
            };
            let result = export_resource_migration_result(&value, spec.resource.as_deref())?;
            GoValue::Array(
                result
                    .records
                    .iter()
                    .map(|record| object([("key", text(&record.key)), ("data_json", text(&record.data_json)), ("enabled", GoValue::Bool(record.enabled))]))
                    .collect(),
            )
        }
        "ebpf_progress" => {
            let data: String = decode(raw)?;
            GoValue::dynamic(decode_plugin_ebpf_state_migration_result(data.as_bytes())?)
        }
        "rollback_allowed" => {
            let spec: RollbackSpec = decode(raw)?;
            GoValue::Bool(plugin_state_map_migration_rollback_allowed(&spec.migrated, &spec.previous, &spec.next))
        }
        "entry_name" => {
            let name: String = decode(raw)?;
            text(&normalize_plugin_package_entry_name(&name)?)
        }
        "backup_manifest" => {
            let manifest: PluginStateBackupManifest = decode(raw)?;
            let files = validate_plugin_state_backup_manifest(&manifest)?;
            GoValue::Array(files.keys().map(|name| text(name)).collect())
        }
        "restore_journal" => {
            let spec: JournalSpec = decode(raw)?;
            match spec.journal {
                None => {
                    let mut fresh =
                        new_plugin_state_restore_journal(&spec.id, &spec.digest, &spec.database, &spec.plugins_root, &spec.stage, &format!("{}/payload", spec.stage));
                    fresh.created_at = SEED_TIME.into();
                    GoValue::dynamic(fresh)
                }
                Some(journal) => {
                    validate_plugin_state_restore_journal(&journal, &spec.database, &spec.plugins_root)?;
                    text("ok")
                }
            }
        }
        other => return Err(anyhow::anyhow!("unknown op {other}")),
    }))
}

// ---- the store steps ----

go_json_struct! {
    #[derive(Debug, Default)]
    struct RouteSpec ["app.riirResRoute"] {
        request: PluginControlNetRouteRequest => "request",
        present: bool => "present",
        original: GoSlice<PluginControlNetRouteState> => "original",
        identities: GoSlice<PluginOwnedRouteLinkIdentity> => "identities",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct RuleSpec ["app.riirResRule"] {
        request: PluginControlNetRuleRequest => "request",
        present: bool => "present",
        original: GoSlice<PluginControlNetRuleState> => "original",
        links: GoSlice<PluginNetTransactionLinkIdentity> => "links",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct NeighSpec ["app.riirResNeigh"] {
        request: PluginControlNetNeighRequest => "request",
        present: bool => "present",
        original: GoSlice<PluginControlNetNeighState> => "original",
        dev_if_index: i64 => "dev_ifindex" as "int",
        links: GoSlice<PluginNetTransactionLinkIdentity> => "links",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct LinkMutationSpec ["app.riirResLinkMutation"] {
        link: Link => "link",
        originals: BTreeMap<String, GoValue> => "originals",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct AddressSpec ["app.riirResAddress"] {
        link: Link => "link",
        request: PluginControlNetAddrRequest => "request",
        original_present: bool => "original_present",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct ResourceClaimSpec ["app.riirResClaim"] {
        resource_type: String => "type",
        key: String => "key",
        metadata: RawJson => "metadata",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct ReleaseSpec ["app.riirResRelease"] {
        kind: String => "kind",
        namespace: String => "namespace",
        interface: String => "interface",
        property: String => "property",
        desired: GoValue => "desired",
        address: PluginControlNetAddrRequest => "address",
        route: PluginControlNetRouteRequest => "route",
        rule: PluginControlNetRuleRequest => "rule",
        neigh: PluginControlNetNeighRequest => "neigh",
        present: bool => "present",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct OutputRecord ["app.pluginResourceMigrationOutputRecord"] {
        key: String => "Key",
        data_json: String => "DataJSON",
        enabled: bool => "Enabled",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct StageSpec ["app.riirResStage"] {
        transaction: String => "transaction",
        resource: PluginResource => "resource",
        output: GoSlice<OutputRecord> => "output",
        keep: bool => "keep",
        stale_state: bool => "stale_state",
    }
}

fn mask_times(value: &mut GoValue) {
    if let GoValue::Array(items) = value {
        for item in items {
            if let GoValue::Object(fields) = item {
                for key in ["created_at", "updated_at"] {
                    if let Some(GoValue::String(time)) = fields.get_mut(key) {
                        *time = mask(time);
                    }
                }
            }
        }
    }
}

fn run_step(db: &TestDb, case: &Case, step: &Step) -> (Result<Option<GoValue>>, Vec<String>) {
    let host = PluginControlHost::new_unbound(LoadedPlugin { plugin_manifest_id: step.plugin.clone(), ..Default::default() });
    host.set_db(Some(db.db.clone()));
    let raw = &step.input;
    if step.op == "cleanup" {
        let links: Vec<PluginControlNetLinkInfo> = case.links.iter().map(link_info).collect();
        let recording = Arc::new(PluginControlNetAdminTest::with_links(&links));
        let admin: Arc<dyn PluginControlNetAdmin> = recording.clone();
        let result = cleanup_plugin_owned_resources(Some(&db.db), Some(&admin), &step.plugin).map(|_| None);
        return (result, recording.calls());
    }
    let result = (|| -> Result<Option<GoValue>> {
        Ok(match step.op.as_str() {
            "claim_route" => {
                let spec: RouteSpec = decode(raw)?;
                let nothing = host.plugin_route_claim_writes_nothing(&spec.request, spec.present, &spec.original, &spec.identities);
                let (previous, fresh, tracked) = host.claim_plugin_route_mutation(&spec.request, spec.present, &spec.original, &spec.identities)?;
                Some(object([
                    ("writes_nothing", GoValue::Bool(*nothing.as_ref().unwrap_or(&false))),
                    ("writes_nothing_error", err_text(nothing.as_ref().err())),
                    ("previous", GoValue::dynamic(previous)),
                    ("fresh", GoValue::Bool(fresh)),
                    ("tracked", GoValue::Bool(tracked)),
                ]))
            }
            "claim_rule" => {
                let spec: RuleSpec = decode(raw)?;
                let nothing = host.plugin_rule_claim_writes_nothing(&spec.request, spec.present, &spec.original, &spec.links);
                let (previous, fresh) = host.claim_plugin_rule_mutation(&spec.request, spec.present, &spec.original, &spec.links)?;
                Some(object([
                    ("writes_nothing", GoValue::Bool(*nothing.as_ref().unwrap_or(&false))),
                    ("writes_nothing_error", err_text(nothing.as_ref().err())),
                    ("previous", GoValue::dynamic(previous)),
                    ("fresh", GoValue::Bool(fresh)),
                ]))
            }
            "claim_neigh" => {
                let spec: NeighSpec = decode(raw)?;
                let nothing = host.plugin_neigh_claim_writes_nothing(&spec.request, spec.present, &spec.original, spec.dev_if_index, &spec.links);
                let (previous, fresh, tracked) = host.claim_plugin_neigh_mutation(&spec.request, spec.present, &spec.original, spec.dev_if_index, &spec.links)?;
                Some(object([
                    ("writes_nothing", GoValue::Bool(*nothing.as_ref().unwrap_or(&false))),
                    ("writes_nothing_error", err_text(nothing.as_ref().err())),
                    ("previous", GoValue::dynamic(previous)),
                    ("fresh", GoValue::Bool(fresh)),
                    ("tracked", GoValue::Bool(tracked)),
                ]))
            }
            "claim_link_mutations" => {
                let spec: LinkMutationSpec = decode(raw)?;
                Some(refs(&host.claim_plugin_link_mutations(&link_info(&spec.link), &spec.originals, "net.link.set")?))
            }
            "claim_address" => {
                let spec: AddressSpec = decode(raw)?;
                let mut info = link_info(&spec.link);
                info.master_name = String::new();
                let (claimed, normalized) = host.claim_plugin_address_mutation(&info, &spec.request, spec.original_present, "net.addr.replace")?;
                Some(object([("refs", refs(&claimed)), ("request", GoValue::dynamic(normalized))]))
            }
            "claim_links" => {
                let claims: GoSlice<PluginOwnedLinkClaim> = decode(raw)?;
                host.claim_plugin_owned_links(claims.iter().cloned().collect())?;
                None
            }
            "claim_resources" => {
                let spec: GoSlice<ResourceClaimSpec> = decode(raw)?;
                let mut claims = Vec::new();
                for item in spec.iter() {
                    let metadata: GoValue = decode(&item.metadata)?;
                    claims.push(PluginOwnedResourceClaim {
                        resource_type: item.resource_type.clone(),
                        resource_key: item.key.clone(),
                        metadata: String::from_utf8(json::marshal(&metadata)?)?,
                    });
                }
                Some(refs(&host.claim_plugin_owned_resources(&claims)?))
            }
            "release" => {
                let spec: ReleaseSpec = decode(raw)?;
                match spec.kind.as_str() {
                    "link" => host.release_restored_plugin_link_lease(&spec.namespace, &spec.interface, &spec.property, &spec.desired)?,
                    "address" => host.release_restored_plugin_address_lease(&spec.address, spec.present)?,
                    "route" => host.release_restored_plugin_route_lease(&spec.route, spec.present)?,
                    "rule" => host.release_restored_plugin_rule_lease(&spec.rule, spec.present)?,
                    "neigh" => host.release_restored_plugin_neigh_lease(&spec.neigh, spec.present)?,
                    "owned_link" => host.release_plugin_owned_link(&spec.namespace, &spec.interface)?,
                    "internal" => host.set_plugin_owned_link_internal(&spec.namespace, &spec.interface, spec.present)?,
                    "refs" => release_plugin_owned_resource_refs(Some(&db.db), &step.plugin, &[PluginOwnedResourceRef::new(&spec.property, &spec.interface)])?,
                    other => return Err(anyhow::anyhow!("unknown release kind {other}")),
                }
                None
            }
            "views" => {
                let mut links = plugin_owned_links(Some(&db.db), &step.plugin)?;
                mask_times(&mut links);
                let leases = plugin_owned_resource_lease_states_by_plugin(&db.db, &[step.plugin.clone(), "other".to_string()])?;
                let masked: BTreeMap<String, GoValue> = leases
                    .into_iter()
                    .map(|(id, items)| {
                        let items = items.iter().map(|lease| object([("type", text(&lease.r#type)), ("key", text(&lease.key))])).collect();
                        (id, GoValue::Array(items))
                    })
                    .collect();
                let views = plugin_owned_resource_views(Some(&db.db), &step.plugin);
                let views_error = err_text(views.as_ref().err());
                let mut views = views.unwrap_or(GoValue::Nil);
                mask_times(&mut views);
                Some(object([("links", links), ("views", views), ("views_error", views_error), ("leases", GoValue::Object(masked))]))
            }
            "stage_migration" => {
                let mut spec: StageSpec = decode(raw)?;
                normalize_plugin_resource_schema(&mut spec.resource)?;
                let plugin = LoadedPlugin { plugin_manifest_id: step.plugin.clone(), ..Default::default() };
                let mut previous_state = veer_store::plugin_resource_schema_state_or_nil(&db.db, &step.plugin, &spec.resource.id)?;
                if spec.stale_state {
                    previous_state = Some(PluginResourceSchemaState {
                        plugin_id: step.plugin.clone(),
                        resource_id: spec.resource.id.clone(),
                        schema_version: 99,
                        ..Default::default()
                    });
                }
                let previous_records = veer_store::get_plugin_records(&db.db, &step.plugin, &spec.resource.id)?;
                let output = if spec.keep {
                    plugin_resource_migration_output_from_stored(&previous_records)
                } else {
                    spec.output
                        .iter()
                        .map(|record| PluginResourceMigrationOutputRecord { key: record.key.clone(), data_json: record.data_json.clone(), enabled: record.enabled })
                        .collect()
                };
                stage_plugin_resource_migration(
                    &db.db,
                    &spec.transaction,
                    &plugin,
                    &spec.resource,
                    previous_state.as_ref(),
                    &previous_records,
                    &PluginResourceMigrationResult { records: output },
                    None,
                )?;
                None
            }
            "commit_migration" => {
                let transaction: String = decode(raw)?;
                commit_plugin_resource_migration_transaction(&db.db, &transaction)?;
                None
            }
            "rollback_migration" => {
                let transaction: String = decode(raw)?;
                rollback_plugin_resource_migration_transaction(&db.db, &transaction)?;
                None
            }
            "recover_migrations" => {
                recover_pending_plugin_resource_migrations(&db.db)?;
                None
            }
            other => return Err(anyhow::anyhow!("unknown op {other}")),
        })
    })();
    (result, Vec::new())
}

fn run_case(case: &Case) -> CaseResult {
    let mut result = CaseResult { name: case.name.clone(), ..Default::default() };
    if case.op != "steps" {
        (result.value, result.error) = encode(run_pure(&case.op, &case.input));
        return result;
    }
    let db = open_test_db();
    seed(&db.db, case);
    let mut steps = Vec::new();
    for step in case.steps.iter() {
        let (value, calls) = run_step(&db, case, step);
        let (value, error) = encode(value);
        steps.push(StepResult { value, error, calls: calls.into() });
    }
    result.steps = steps.into();
    result.state = dump(&db.db);
    result
}

#[test]
fn plugin_resources_match_go() {
    set_plugin_ownership_boot_id_for_test(Some("riir-boot"));
    let cases: Vec<Case> = json::from_slice(CASES).expect("decode cases.json");
    let expected: Vec<&str> = RESULTS.lines().filter(|line| !line.trim().is_empty()).collect();
    assert_eq!(cases.len(), expected.len(), "cases.json and results.jsonl differ in length");
    let (mut compared, mut skipped) = (0, 0);
    let mut failures = Vec::new();
    for (case, want) in cases.iter().zip(expected) {
        if case.linux_only && !cfg!(target_os = "linux") {
            skipped += 1;
            continue;
        }
        compared += 1;
        let got = String::from_utf8(json::marshal(&run_case(case)).unwrap()).unwrap();
        if got != want {
            failures.push(format!("{}:\n  go:   {want}\n  rust: {got}", case.name));
        }
    }
    set_plugin_ownership_boot_id_for_test(None);
    assert!(failures.is_empty(), "{} of {compared} cases differ from Go ({skipped} linux-only skipped):\n{}", failures.len(), failures.join("\n"));
    assert!(compared > 200, "only {compared} cases compared");
}
