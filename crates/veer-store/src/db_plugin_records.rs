//! Port of internal/store/db_plugin_records.go (plugin records, plugin data
//! purge, storage accounting, runtime status).

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use anyhow::Result;
use rusqlite::types::Value;

use crate::db::{
    arg_refs, bool_to_int, db_sql_placeholders, db_string_args, normalize_non_empty_string_values,
    DB_BY_ID_QUERY_CHUNK_SIZE,
};
use crate::db_plugin_operations::PLUGIN_OPERATION_ACCOUNTING_OVERHEAD_BYTES;
use crate::db_plugin_states::PLUGIN_STATE_GENERATION;
use crate::sql::{is_no_rows, query_row, query_rows, Db, ErrNoRows, ExecResult, GoRow, RuleStore};
use crate::types::{PluginRecord, PluginRuntimeStatus};

const PLUGIN_RECORD_ACCOUNTING_OVERHEAD_BYTES: i64 = 64;

/// Go `PluginRecordStorageUsage`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PluginRecordStorageUsage {
    pub records: i64,
    pub bytes: i64,
}

/// Go `DeletePluginData`: in one transaction, refuses while the plugin has
/// pending network transactions, then deletes its event deliveries (as
/// target or source), operations, owned resources, resource migrations,
/// schemas, runtime status, records and state. Logs and audit stay.
pub fn delete_plugin_data(db: Option<&Db>, plugin_id: &str) -> Result<()> {
    let Some(db) = db else {
        anyhow::bail!("plugin data store is unavailable");
    };
    let tx = db.begin()?;
    let pending = query_row(
        &tx,
        "SELECT COUNT(*) FROM plugin_net_transactions WHERE plugin_id = ?",
        &[&plugin_id],
        |row| row.int(0),
    )?;
    if pending != 0 {
        anyhow::bail!("plugin network recovery is pending; recover owned resources before purging plugin data");
    }
    tx.exec(
        "DELETE FROM plugin_event_deliveries WHERE plugin_id = ? OR source_plugin = ?",
        &[&plugin_id, &plugin_id],
    )?;
    for table in [
        "plugin_operations",
        "plugin_owned_resources",
        "plugin_resource_migrations",
        "plugin_resource_schemas",
        "plugin_runtime_status",
        "plugin_records",
        "plugin_states",
    ] {
        tx.exec(&format!("DELETE FROM {table} WHERE plugin_id = ?"), &[&plugin_id])?;
    }
    let result = tx.commit();
    PLUGIN_STATE_GENERATION.fetch_add(1, Ordering::SeqCst);
    result
}

const PLUGIN_RECORD_COLUMNS: &str = "id, plugin_id, resource_id, record_key, data_json, enabled, revision, created_at, updated_at";
const PLUGIN_RUNTIME_STATUS_COLUMNS: &str = "id, plugin_id, target_type, target_id, status, revision, applied_revision, last_error, updated_at";
/// SQL timestamp: always milliseconds, e.g. `2026-11-25T10:20:30.123Z`.
pub(crate) const PLUGIN_NOW_SQL: &str = "strftime('%Y-%m-%dT%H:%M:%fZ','now')";

pub(crate) fn scan_plugin_record(row: &GoRow<'_>) -> Result<PluginRecord> {
    Ok(PluginRecord {
        id: row.int64(0)?,
        plugin_id: row.string(1)?,
        resource_id: row.string(2)?,
        record_key: row.string(3)?,
        data_json: row.string(4)?,
        enabled: row.int(5)? != 0,
        revision: row.int64(6)?,
        created_at: row.string(7)?,
        updated_at: row.string(8)?,
    })
}

fn scan_plugin_runtime_status(row: &GoRow<'_>) -> Result<PluginRuntimeStatus> {
    Ok(PluginRuntimeStatus {
        id: row.int64(0)?,
        plugin_id: row.string(1)?,
        target_type: row.string(2)?,
        target_id: row.string(3)?,
        status: row.string(4)?,
        revision: row.int64(5)?,
        applied_revision: row.int64(6)?,
        last_error: row.string(7)?,
        updated_at: row.string(8)?,
    })
}

/// `RowsAffected() == 0` is `sql.ErrNoRows`.
pub(crate) fn require_affected(result: ExecResult) -> Result<()> {
    if result.rows_affected == 0 {
        return Err(ErrNoRows.into());
    }
    Ok(())
}

/// Go `AddPluginRecord`: revision 1, both timestamps SQL-now. Returns the
/// new id.
pub fn add_plugin_record(db: &dyn RuleStore, item: &PluginRecord) -> Result<i64> {
    let res = db.exec(
        &format!(
            "INSERT INTO plugin_records (plugin_id, resource_id, record_key, data_json, enabled, revision, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, 1, {PLUGIN_NOW_SQL}, {PLUGIN_NOW_SQL})"
        ),
        &[
            &item.plugin_id,
            &item.resource_id,
            &item.record_key,
            &item.data_json,
            &bool_to_int(item.enabled),
        ],
    )?;
    Ok(res.last_insert_id)
}

/// Go `UpdatePluginRecord`: bumps revision and `updated_at`; no row is
/// `ErrNoRows`.
pub fn update_plugin_record(db: &dyn RuleStore, item: &PluginRecord) -> Result<()> {
    let res = db.exec(
        &format!(
            "UPDATE plugin_records
		 SET data_json = ?, enabled = ?, revision = revision + 1, updated_at = {PLUGIN_NOW_SQL}
		 WHERE plugin_id = ? AND resource_id = ? AND record_key = ?"
        ),
        &[
            &item.data_json,
            &bool_to_int(item.enabled),
            &item.plugin_id,
            &item.resource_id,
            &item.record_key,
        ],
    )?;
    require_affected(res)
}

/// Go `RewritePluginRecordData`: `data_json` only (revision and
/// `updated_at` stay); no row is `ErrNoRows`.
pub fn rewrite_plugin_record_data(db: &dyn RuleStore, id: i64, data_json: &str) -> Result<()> {
    let res = db.exec("UPDATE plugin_records SET data_json = ? WHERE id = ?", &[&data_json, &id])?;
    require_affected(res)
}

/// Go `DeletePluginRecord`; no row is `ErrNoRows`.
pub fn delete_plugin_record(db: &dyn RuleStore, plugin_id: &str, resource_id: &str, record_key: &str) -> Result<()> {
    let res = db.exec(
        "DELETE FROM plugin_records WHERE plugin_id = ? AND resource_id = ? AND record_key = ?",
        &[&plugin_id, &resource_id, &record_key],
    )?;
    require_affected(res)
}

/// Go `GetPluginRecord`; a missing record is `ErrNoRows`.
pub fn get_plugin_record(db: &dyn RuleStore, plugin_id: &str, resource_id: &str, record_key: &str) -> Result<PluginRecord> {
    query_row(
        db,
        &format!(
            "SELECT {PLUGIN_RECORD_COLUMNS} FROM plugin_records WHERE plugin_id = ? AND resource_id = ? AND record_key = ?"
        ),
        &[&plugin_id, &resource_id, &record_key],
        scan_plugin_record,
    )
}

/// Go `GetPluginRecords`, by id. Go returns a nil slice when there are no
/// rows.
pub fn get_plugin_records(db: &dyn RuleStore, plugin_id: &str, resource_id: &str) -> Result<Vec<PluginRecord>> {
    query_rows(
        db,
        &format!(
            "SELECT {PLUGIN_RECORD_COLUMNS} FROM plugin_records WHERE plugin_id = ? AND resource_id = ? ORDER BY id ASC"
        ),
        &[&plugin_id, &resource_id],
        scan_plugin_record,
    )
}

/// Go `GetPluginRecordsPage`. Go returns a nil slice when there are no rows.
pub fn get_plugin_records_page(
    db: &dyn RuleStore,
    plugin_id: &str,
    resource_id: &str,
    limit: i64,
    offset: i64,
) -> Result<Vec<PluginRecord>> {
    query_rows(
        db,
        &format!(
            "SELECT {PLUGIN_RECORD_COLUMNS} FROM plugin_records WHERE plugin_id = ? AND resource_id = ? ORDER BY id ASC LIMIT ? OFFSET ?"
        ),
        &[&plugin_id, &resource_id, &limit, &offset],
        scan_plugin_record,
    )
}

/// Go `GetPluginRecordsByResource`. Go returns a nil slice when there are
/// no rows.
pub fn get_plugin_records_by_resource(db: &dyn RuleStore, resource_id: &str) -> Result<Vec<PluginRecord>> {
    query_rows(
        db,
        &format!(
            "SELECT {PLUGIN_RECORD_COLUMNS} FROM plugin_records WHERE resource_id = ? ORDER BY plugin_id ASC, id ASC"
        ),
        &[&resource_id],
        scan_plugin_record,
    )
}

/// Go `GetPluginRecordsByPluginIDs`: every normalized plugin id gets an
/// entry (an empty, non-nil slice when it has no records).
pub fn get_plugin_records_by_plugin_ids(
    db: &dyn RuleStore,
    plugin_ids: &[String],
    resource_id: &str,
) -> Result<BTreeMap<String, Vec<PluginRecord>>> {
    let plugin_ids = normalize_non_empty_string_values(plugin_ids);
    let mut out: BTreeMap<String, Vec<PluginRecord>> =
        plugin_ids.iter().map(|id| (id.clone(), Vec::new())).collect();
    for chunk in plugin_ids.chunks(DB_BY_ID_QUERY_CHUNK_SIZE) {
        let mut args = db_string_args(chunk);
        args.push(Value::Text(resource_id.to_string()));
        db.query(
            &format!(
                "SELECT {PLUGIN_RECORD_COLUMNS} FROM plugin_records
			 WHERE plugin_id IN ({}) AND resource_id = ?
			 ORDER BY plugin_id ASC, id ASC",
                db_sql_placeholders(chunk.len())
            ),
            &arg_refs(&args),
            &mut |row| {
                let item = scan_plugin_record(row)?;
                out.entry(item.plugin_id.clone()).or_default().push(item);
                Ok(true)
            },
        )?;
    }
    Ok(out)
}

/// Go `GetAllPluginRecords`, by id. Always a non-nil slice.
pub fn get_all_plugin_records(db: &dyn RuleStore) -> Result<Vec<PluginRecord>> {
    query_rows(
        db,
        &format!("SELECT {PLUGIN_RECORD_COLUMNS} FROM plugin_records ORDER BY id ASC"),
        &[],
        scan_plugin_record,
    )
}

/// Go `CountPluginRecords`.
pub fn count_plugin_records(db: &dyn RuleStore, plugin_id: &str, resource_id: &str) -> Result<i64> {
    query_row(
        db,
        "SELECT COUNT(*) FROM plugin_records WHERE plugin_id = ? AND resource_id = ?",
        &[&plugin_id, &resource_id],
        |row| row.int(0),
    )
}

/// Go `GetPluginRecordStorageUsage`: records plus operations of one plugin.
pub fn get_plugin_record_storage_usage(db: &dyn RuleStore, plugin_id: &str) -> Result<PluginRecordStorageUsage> {
    get_plugin_record_storage_usage_where(db, " WHERE plugin_id = ?", &[Value::Text(plugin_id.to_string())])
}

/// Go `GetGlobalPluginRecordStorageUsage`.
pub fn get_global_plugin_record_storage_usage(db: &dyn RuleStore) -> Result<PluginRecordStorageUsage> {
    get_plugin_record_storage_usage_where(db, "", &[])
}

const RECORD_USAGE_BY_PLUGIN_SQL: &str = "SELECT plugin_id, COUNT(*), COALESCE(SUM(
				length(CAST(plugin_id AS BLOB)) +
				length(CAST(resource_id AS BLOB)) +
				length(CAST(record_key AS BLOB)) +
				length(CAST(data_json AS BLOB)) + ?
			), 0) FROM plugin_records GROUP BY plugin_id";

const OPERATION_USAGE_BY_PLUGIN_SQL: &str = "SELECT plugin_id, COUNT(*), COALESCE(SUM(
				length(CAST(operation_id AS BLOB)) + length(CAST(operation_key AS BLOB)) +
				length(CAST(kind AS BLOB)) + length(CAST(phase AS BLOB)) +
				length(CAST(input_json AS BLOB)) + length(CAST(state_json AS BLOB)) +
				length(CAST(result_json AS BLOB)) + length(CAST(error_json AS BLOB)) + ?
			), 0) FROM plugin_operations GROUP BY plugin_id";

/// Go `GetPluginRecordStorageUsages`: per-plugin and global usage of
/// records plus operations, in two grouped queries.
pub fn get_plugin_record_storage_usages(
    db: &dyn RuleStore,
) -> Result<(BTreeMap<String, PluginRecordStorageUsage>, PluginRecordStorageUsage)> {
    let mut by_plugin: BTreeMap<String, PluginRecordStorageUsage> = BTreeMap::new();
    let mut global = PluginRecordStorageUsage::default();
    for (query, overhead) in [
        (RECORD_USAGE_BY_PLUGIN_SQL, PLUGIN_RECORD_ACCOUNTING_OVERHEAD_BYTES),
        (OPERATION_USAGE_BY_PLUGIN_SQL, PLUGIN_OPERATION_ACCOUNTING_OVERHEAD_BYTES),
    ] {
        db.query(query, &[&overhead], &mut |row| {
            let plugin_id = row.string(0)?;
            let usage = PluginRecordStorageUsage { records: row.int(1)?, bytes: row.int64(2)? };
            let current = by_plugin.entry(plugin_id).or_default();
            current.records += usage.records;
            current.bytes += usage.bytes;
            global.records += usage.records;
            global.bytes += usage.bytes;
            Ok(true)
        })?;
    }
    Ok((by_plugin, global))
}

fn get_plugin_record_storage_usage_where(
    db: &dyn RuleStore,
    where_: &str,
    args: &[Value],
) -> Result<PluginRecordStorageUsage> {
    let record_query = format!(
        "SELECT COUNT(*), COALESCE(SUM(
		length(CAST(plugin_id AS BLOB)) +
		length(CAST(resource_id AS BLOB)) +
		length(CAST(record_key AS BLOB)) +
		length(CAST(data_json AS BLOB)) + ?
	), 0) FROM plugin_records{where_}"
    );
    let mut record_args = vec![Value::Integer(PLUGIN_RECORD_ACCOUNTING_OVERHEAD_BYTES)];
    record_args.extend_from_slice(args);
    let mut usage = query_row(db, &record_query, &arg_refs(&record_args), |row| {
        Ok(PluginRecordStorageUsage { records: row.int(0)?, bytes: row.int64(1)? })
    })?;

    let operation_query = format!(
        "SELECT COUNT(*), COALESCE(SUM(
		length(CAST(operation_id AS BLOB)) + length(CAST(operation_key AS BLOB)) +
		length(CAST(kind AS BLOB)) + length(CAST(phase AS BLOB)) +
		length(CAST(input_json AS BLOB)) + length(CAST(state_json AS BLOB)) +
		length(CAST(result_json AS BLOB)) + length(CAST(error_json AS BLOB)) + ?
	), 0) FROM plugin_operations{where_}"
    );
    let mut operation_args = vec![Value::Integer(PLUGIN_OPERATION_ACCOUNTING_OVERHEAD_BYTES)];
    operation_args.extend_from_slice(args);
    let (operation_records, operation_bytes) =
        query_row(db, &operation_query, &arg_refs(&operation_args), |row| Ok((row.int(0)?, row.int64(1)?)))?;
    usage.records += operation_records;
    usage.bytes += operation_bytes;
    Ok(usage)
}

/// Go `PluginRecordStorageBytes`: byte lengths of the four text columns
/// plus 64.
pub fn plugin_record_storage_bytes(item: &PluginRecord) -> i64 {
    (item.plugin_id.len() + item.resource_id.len() + item.record_key.len() + item.data_json.len()) as i64
        + PLUGIN_RECORD_ACCOUNTING_OVERHEAD_BYTES
}

/// Go `BumpPluginResourcePending`.
pub fn bump_plugin_resource_pending(db: &dyn RuleStore, plugin_id: &str, resource_id: &str) -> Result<()> {
    upsert_plugin_runtime_status(
        db,
        PluginRuntimeStatus {
            plugin_id: plugin_id.to_string(),
            target_type: "resource".to_string(),
            target_id: resource_id.to_string(),
            status: "pending".to_string(),
            last_error: String::new(),
            ..PluginRuntimeStatus::default()
        },
    )
}

/// Go `UpsertPluginRuntimeStatus`: inserts with revision 1; on conflict
/// bumps the revision and replaces `applied_revision` only when the new one
/// is positive. Needs `ux_plugin_runtime_status_target`.
pub fn upsert_plugin_runtime_status(db: &dyn RuleStore, mut item: PluginRuntimeStatus) -> Result<()> {
    if item.status.is_empty() {
        item.status = "idle".to_string();
    }
    db.exec(
        &format!(
            "INSERT INTO plugin_runtime_status (plugin_id, target_type, target_id, status, revision, applied_revision, last_error, updated_at)
		 VALUES (?, ?, ?, ?, 1, ?, ?, {PLUGIN_NOW_SQL})
		 ON CONFLICT(plugin_id, target_type, target_id) DO UPDATE SET
		   status = excluded.status,
		   revision = plugin_runtime_status.revision + 1,
		   applied_revision = CASE
		     WHEN excluded.applied_revision > 0 THEN excluded.applied_revision
		     ELSE plugin_runtime_status.applied_revision
		   END,
		   last_error = excluded.last_error,
		   updated_at = {PLUGIN_NOW_SQL}"
        ),
        &[
            &item.plugin_id,
            &item.target_type,
            &item.target_id,
            &item.status,
            &item.applied_revision,
            &item.last_error,
        ],
    )?;
    Ok(())
}

/// Go `MarkPluginRuntimeError`: status `error`, revision not bumped.
pub fn mark_plugin_runtime_error(
    db: &dyn RuleStore,
    plugin_id: &str,
    target_type: &str,
    target_id: &str,
    message: &str,
) -> Result<()> {
    db.exec(
        &format!(
            "INSERT INTO plugin_runtime_status (plugin_id, target_type, target_id, status, revision, applied_revision, last_error, updated_at)
		 VALUES (?, ?, ?, 'error', 1, 0, ?, {PLUGIN_NOW_SQL})
		 ON CONFLICT(plugin_id, target_type, target_id) DO UPDATE SET
		   status = 'error',
		   last_error = excluded.last_error,
		   updated_at = {PLUGIN_NOW_SQL}"
        ),
        &[&plugin_id, &target_type, &target_id, &message],
    )?;
    Ok(())
}

/// Go `MarkPluginRuntimeApplied`; no row is `ErrNoRows`.
pub fn mark_plugin_runtime_applied(
    db: &dyn RuleStore,
    plugin_id: &str,
    target_type: &str,
    target_id: &str,
    applied_revision: i64,
) -> Result<()> {
    let res = db.exec(
        &format!(
            "UPDATE plugin_runtime_status
		 SET status = 'applied', applied_revision = ?, last_error = '', updated_at = {PLUGIN_NOW_SQL}
		 WHERE plugin_id = ? AND target_type = ? AND target_id = ?"
        ),
        &[&applied_revision, &plugin_id, &target_type, &target_id],
    )?;
    require_affected(res)
}

/// Go `GetPluginRuntimeStatus`; a missing row is `ErrNoRows`.
pub fn get_plugin_runtime_status(
    db: &dyn RuleStore,
    plugin_id: &str,
    target_type: &str,
    target_id: &str,
) -> Result<PluginRuntimeStatus> {
    query_row(
        db,
        &format!(
            "SELECT {PLUGIN_RUNTIME_STATUS_COLUMNS} FROM plugin_runtime_status WHERE plugin_id = ? AND target_type = ? AND target_id = ?"
        ),
        &[&plugin_id, &target_type, &target_id],
        scan_plugin_runtime_status,
    )
}

/// Go `GetPluginRuntimeStatuses`, by target type and id. Go returns a nil
/// slice when there are no rows.
pub fn get_plugin_runtime_statuses(db: &dyn RuleStore, plugin_id: &str) -> Result<Vec<PluginRuntimeStatus>> {
    query_rows(
        db,
        &format!(
            "SELECT {PLUGIN_RUNTIME_STATUS_COLUMNS} FROM plugin_runtime_status WHERE plugin_id = ? ORDER BY target_type ASC, target_id ASC"
        ),
        &[&plugin_id],
        scan_plugin_runtime_status,
    )
}

/// Go `DeletePluginRuntimeStatus`; no row is `ErrNoRows`.
pub fn delete_plugin_runtime_status(db: &dyn RuleStore, plugin_id: &str, target_type: &str, target_id: &str) -> Result<()> {
    let res = db.exec(
        "DELETE FROM plugin_runtime_status WHERE plugin_id = ? AND target_type = ? AND target_id = ?",
        &[&plugin_id, &target_type, &target_id],
    )?;
    require_affected(res)
}

/// Go `RestorePluginRuntimeStatus`: deletes the target's row and inserts
/// the given one with its old id (two statements). `None` is Go's nil.
pub fn restore_plugin_runtime_status(db: &dyn RuleStore, item: Option<&PluginRuntimeStatus>) -> Result<()> {
    let Some(item) = item else {
        anyhow::bail!("plugin runtime status is required");
    };
    db.exec(
        "DELETE FROM plugin_runtime_status WHERE plugin_id = ? AND target_type = ? AND target_id = ?",
        &[&item.plugin_id, &item.target_type, &item.target_id],
    )?;
    db.exec(
        "INSERT INTO plugin_runtime_status
		 (id, plugin_id, target_type, target_id, status, revision, applied_revision, last_error, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            &item.id,
            &item.plugin_id,
            &item.target_type,
            &item.target_id,
            &item.status,
            &item.revision,
            &item.applied_revision,
            &item.last_error,
            &item.updated_at,
        ],
    )?;
    Ok(())
}

/// Go `DeletePluginRuntimeStatusIfExists`.
pub fn delete_plugin_runtime_status_if_exists(
    db: &dyn RuleStore,
    plugin_id: &str,
    target_type: &str,
    target_id: &str,
) -> Result<()> {
    db.exec(
        "DELETE FROM plugin_runtime_status WHERE plugin_id = ? AND target_type = ? AND target_id = ?",
        &[&plugin_id, &target_type, &target_id],
    )?;
    Ok(())
}

/// Go `PluginRuntimeStatusOrNil`.
pub fn plugin_runtime_status_or_nil(
    db: &dyn RuleStore,
    plugin_id: &str,
    target_type: &str,
    target_id: &str,
) -> Result<Option<PluginRuntimeStatus>> {
    match get_plugin_runtime_status(db, plugin_id, target_type, target_id) {
        Ok(item) => Ok(Some(item)),
        Err(err) if is_no_rows(&err) => Ok(None),
        Err(err) => Err(err),
    }
}
