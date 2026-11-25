//! Port of internal/store/db_plugin_resource_schemas.go.

use std::fmt;

use anyhow::Result;

use crate::db::bool_to_int;
use crate::db_plugin_records::{add_plugin_record, PLUGIN_NOW_SQL};
use crate::sql::{is_no_rows, query_row, query_rows, GoRow, RuleStore};
use crate::types::{PluginRecord, PluginResourceMigration, PluginResourceSchemaState};

/// Go `ErrPluginResourceMigrationPending`. `scope` carries the
/// `plugin/resource` that Go appends with `fmt.Errorf("%w: %s/%s", ...)`;
/// `None` is the bare sentinel.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ErrPluginResourceMigrationPending {
    pub scope: Option<String>,
}

impl fmt::Display for ErrPluginResourceMigrationPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("plugin resource migration is pending")?;
        if let Some(scope) = &self.scope {
            write!(f, ": {scope}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ErrPluginResourceMigrationPending {}

/// Go `errors.Is(err, ErrPluginResourceMigrationPending)`.
pub fn is_plugin_resource_migration_pending(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.is::<ErrPluginResourceMigrationPending>())
}

const PLUGIN_RESOURCE_SCHEMA_COLUMNS: &str = "id, plugin_id, resource_id, schema_version, schema_digest, status, transaction_id, updated_at";
const PLUGIN_RESOURCE_MIGRATION_COLUMNS: &str = "id, transaction_id, plugin_id, resource_id, previous_schema_exists, previous_schema_version, previous_schema_digest, records_json, runtime_status_json, created_at";

fn scan_plugin_resource_schema_state(row: &GoRow<'_>) -> Result<PluginResourceSchemaState> {
    Ok(PluginResourceSchemaState {
        id: row.int64(0)?,
        plugin_id: row.string(1)?,
        resource_id: row.string(2)?,
        schema_version: row.int(3)?,
        schema_digest: row.string(4)?,
        status: row.string(5)?,
        transaction_id: row.string(6)?,
        updated_at: row.string(7)?,
    })
}

fn scan_plugin_resource_migration(row: &GoRow<'_>) -> Result<PluginResourceMigration> {
    Ok(PluginResourceMigration {
        id: row.int64(0)?,
        transaction_id: row.string(1)?,
        plugin_id: row.string(2)?,
        resource_id: row.string(3)?,
        previous_schema_exists: row.int(4)? != 0,
        previous_schema_version: row.int(5)?,
        previous_schema_digest: row.string(6)?,
        records_json: row.string(7)?,
        runtime_status_json: row.string(8)?,
        created_at: row.string(9)?,
    })
}

/// Go `PluginResourceSchemaStateOrNil`.
pub fn plugin_resource_schema_state_or_nil(
    db: &dyn RuleStore,
    plugin_id: &str,
    resource_id: &str,
) -> Result<Option<PluginResourceSchemaState>> {
    match query_row(
        db,
        &format!(
            "SELECT {PLUGIN_RESOURCE_SCHEMA_COLUMNS} FROM plugin_resource_schemas WHERE plugin_id = ? AND resource_id = ?"
        ),
        &[&plugin_id, &resource_id],
        scan_plugin_resource_schema_state,
    ) {
        Ok(state) => Ok(Some(state)),
        Err(err) if is_no_rows(&err) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Go `UpsertPluginResourceSchemaState` (empty status becomes `active`).
/// Needs `ux_plugin_resource_schemas_scope`.
pub fn upsert_plugin_resource_schema_state(db: &dyn RuleStore, mut state: PluginResourceSchemaState) -> Result<()> {
    if state.status.is_empty() {
        state.status = "active".to_string();
    }
    db.exec(
        &format!(
            "INSERT INTO plugin_resource_schemas (plugin_id, resource_id, schema_version, schema_digest, status, transaction_id, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, {PLUGIN_NOW_SQL})
		 ON CONFLICT(plugin_id, resource_id) DO UPDATE SET
		   schema_version = excluded.schema_version,
		   schema_digest = excluded.schema_digest,
		   status = excluded.status,
		   transaction_id = excluded.transaction_id,
		   updated_at = {PLUGIN_NOW_SQL}"
        ),
        &[
            &state.plugin_id,
            &state.resource_id,
            &state.schema_version,
            &state.schema_digest,
            &state.status,
            &state.transaction_id,
        ],
    )?;
    Ok(())
}

/// Go `DeletePluginResourceSchemaState`.
pub fn delete_plugin_resource_schema_state(db: &dyn RuleStore, plugin_id: &str, resource_id: &str) -> Result<()> {
    db.exec(
        "DELETE FROM plugin_resource_schemas WHERE plugin_id = ? AND resource_id = ?",
        &[&plugin_id, &resource_id],
    )?;
    Ok(())
}

/// Go `EnsurePluginResourceMutationAllowed`.
pub fn ensure_plugin_resource_mutation_allowed(db: &dyn RuleStore, plugin_id: &str, resource_id: &str) -> Result<()> {
    ensure_plugin_resource_mutation_allowed_for_transaction(db, plugin_id, resource_id, "")
}

/// Go `EnsurePluginResourceMutationAllowedForTransaction`: a schema row that
/// is not `active` or carries a transaction blocks writes, unless it is
/// `pending` under `transaction_id`.
pub fn ensure_plugin_resource_mutation_allowed_for_transaction(
    db: &dyn RuleStore,
    plugin_id: &str,
    resource_id: &str,
    transaction_id: &str,
) -> Result<()> {
    let state = plugin_resource_schema_state_or_nil(db, plugin_id, resource_id)?;
    if let Some(state) = state {
        if state.status != "active" || !state.transaction_id.is_empty() {
            if !transaction_id.is_empty() && state.status == "pending" && state.transaction_id == transaction_id {
                return Ok(());
            }
            return Err(ErrPluginResourceMigrationPending {
                scope: Some(format!("{plugin_id}/{resource_id}")),
            }
            .into());
        }
    }
    Ok(())
}

/// Go `AddPluginResourceMigration` (`created_at` is SQL-now).
pub fn add_plugin_resource_migration(db: &dyn RuleStore, migration: &PluginResourceMigration) -> Result<()> {
    db.exec(
        &format!(
            "INSERT INTO plugin_resource_migrations
		 (transaction_id, plugin_id, resource_id, previous_schema_exists, previous_schema_version, previous_schema_digest, records_json, runtime_status_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, {PLUGIN_NOW_SQL})"
        ),
        &[
            &migration.transaction_id,
            &migration.plugin_id,
            &migration.resource_id,
            &bool_to_int(migration.previous_schema_exists),
            &migration.previous_schema_version,
            &migration.previous_schema_digest,
            &migration.records_json,
            &migration.runtime_status_json,
        ],
    )?;
    Ok(())
}

/// Go `GetPluginResourceMigrations`: all, or one transaction's, by id.
/// Always a non-nil slice.
pub fn get_plugin_resource_migrations(db: &dyn RuleStore, transaction_id: &str) -> Result<Vec<PluginResourceMigration>> {
    let mut query = format!("SELECT {PLUGIN_RESOURCE_MIGRATION_COLUMNS} FROM plugin_resource_migrations");
    if !transaction_id.is_empty() {
        query.push_str(" WHERE transaction_id = ?");
    }
    query.push_str(" ORDER BY id ASC");
    if transaction_id.is_empty() {
        query_rows(db, &query, &[], scan_plugin_resource_migration)
    } else {
        query_rows(db, &query, &[&transaction_id], scan_plugin_resource_migration)
    }
}

/// Go `DeletePluginResourceMigrations`.
pub fn delete_plugin_resource_migrations(db: &dyn RuleStore, transaction_id: &str) -> Result<()> {
    db.exec(
        "DELETE FROM plugin_resource_migrations WHERE transaction_id = ?",
        &[&transaction_id],
    )?;
    Ok(())
}

/// Go `DeletePluginRecordsForResource`.
pub fn delete_plugin_records_for_resource(db: &dyn RuleStore, plugin_id: &str, resource_id: &str) -> Result<()> {
    db.exec(
        "DELETE FROM plugin_records WHERE plugin_id = ? AND resource_id = ?",
        &[&plugin_id, &resource_id],
    )?;
    Ok(())
}

/// Go `AddPluginRecordExact`: re-inserts a record with its old id,
/// revision and timestamps; an id <= 0 inserts it as new.
pub fn add_plugin_record_exact(db: &dyn RuleStore, item: &PluginRecord) -> Result<()> {
    if item.id <= 0 {
        add_plugin_record(db, item)?;
        return Ok(());
    }
    db.exec(
        "INSERT INTO plugin_records
		 (id, plugin_id, resource_id, record_key, data_json, enabled, revision, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            &item.id,
            &item.plugin_id,
            &item.resource_id,
            &item.record_key,
            &item.data_json,
            &bool_to_int(item.enabled),
            &item.revision,
            &item.created_at,
            &item.updated_at,
        ],
    )?;
    Ok(())
}
