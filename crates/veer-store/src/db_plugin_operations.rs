//! Port of internal/store/db_plugin_operations.go.

use std::collections::BTreeMap;

use anyhow::Result;
use rusqlite::types::Value;

use crate::db::{arg_refs, db_sql_placeholders, db_string_args, normalize_non_empty_string_values, DB_BY_ID_QUERY_CHUNK_SIZE};
use crate::db_plugin_records::{require_affected, PLUGIN_NOW_SQL};
use crate::sql::{is_no_rows, query_row, query_rows, ExecResult, GoRow, RuleStore};
use crate::types::{PluginOperation, PluginOperationSummary};

pub(crate) const PLUGIN_OPERATION_ACCOUNTING_OVERHEAD_BYTES: i64 = 128;

const PLUGIN_OPERATION_COLUMNS: &str = "id, operation_id, plugin_id, operation_key, kind, status, phase,
	input_json, state_json, result_json, error_json, attempts, revision, next_attempt_unix_ms, created_at, updated_at";

fn scan_plugin_operation(row: &GoRow<'_>) -> Result<PluginOperation> {
    Ok(PluginOperation {
        id: row.int64(0)?,
        operation_id: row.string(1)?,
        plugin_id: row.string(2)?,
        operation_key: row.string(3)?,
        kind: row.string(4)?,
        status: row.string(5)?,
        phase: row.string(6)?,
        input_json: row.string(7)?,
        state_json: row.string(8)?,
        result_json: row.string(9)?,
        error_json: row.string(10)?,
        attempts: row.int(11)?,
        revision: row.int64(12)?,
        next_attempt_unix_ms: row.int64(13)?,
        created_at: row.string(14)?,
        updated_at: row.string(15)?,
    })
}

/// Go `AddPluginOperation`: revision 1, timestamps SQL-now.
pub fn add_plugin_operation(db: &dyn RuleStore, item: &PluginOperation) -> Result<()> {
    db.exec(
        &format!(
            "INSERT INTO plugin_operations
		 (operation_id, plugin_id, operation_key, kind, status, phase, input_json, state_json,
		  result_json, error_json, attempts, revision, next_attempt_unix_ms, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, {PLUGIN_NOW_SQL}, {PLUGIN_NOW_SQL})"
        ),
        &[
            &item.operation_id,
            &item.plugin_id,
            &item.operation_key,
            &item.kind,
            &item.status,
            &item.phase,
            &item.input_json,
            &item.state_json,
            &item.result_json,
            &item.error_json,
            &item.attempts,
            &item.next_attempt_unix_ms,
        ],
    )?;
    Ok(())
}

fn operation_or_nil(result: Result<PluginOperation>) -> Result<Option<PluginOperation>> {
    match result {
        Ok(item) => Ok(Some(item)),
        Err(err) if is_no_rows(&err) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Go `PluginOperationByID`.
pub fn plugin_operation_by_id(db: &dyn RuleStore, plugin_id: &str, operation_id: &str) -> Result<Option<PluginOperation>> {
    operation_or_nil(query_row(
        db,
        &format!("SELECT {PLUGIN_OPERATION_COLUMNS} FROM plugin_operations WHERE plugin_id = ? AND operation_id = ?"),
        &[&plugin_id, &operation_id],
        scan_plugin_operation,
    ))
}

/// Go `PluginOperationByKey`.
pub fn plugin_operation_by_key(db: &dyn RuleStore, plugin_id: &str, operation_key: &str) -> Result<Option<PluginOperation>> {
    operation_or_nil(query_row(
        db,
        &format!("SELECT {PLUGIN_OPERATION_COLUMNS} FROM plugin_operations WHERE plugin_id = ? AND operation_key = ?"),
        &[&plugin_id, &operation_key],
        scan_plugin_operation,
    ))
}

/// Go `GetPluginOperations`: optional kind and status filters, by id.
/// Always a non-nil slice.
pub fn get_plugin_operations(
    db: &dyn RuleStore,
    plugin_id: &str,
    kind: &str,
    status: &str,
    limit: i64,
) -> Result<Vec<PluginOperation>> {
    query_rows(
        db,
        &format!(
            "SELECT {PLUGIN_OPERATION_COLUMNS} FROM plugin_operations
		 WHERE plugin_id = ? AND (? = '' OR kind = ?) AND (? = '' OR status = ?)
		 ORDER BY id ASC LIMIT ?"
        ),
        &[&plugin_id, &kind, &kind, &status, &status, &limit],
        scan_plugin_operation,
    )
}

/// Go `GetAllPluginOperations`, by id. Always a non-nil slice.
pub fn get_all_plugin_operations(db: &dyn RuleStore) -> Result<Vec<PluginOperation>> {
    query_rows(
        db,
        &format!("SELECT {PLUGIN_OPERATION_COLUMNS} FROM plugin_operations ORDER BY id ASC"),
        &[],
        scan_plugin_operation,
    )
}

/// Go `CountPluginOperations`.
pub fn count_plugin_operations(db: &dyn RuleStore, plugin_id: &str) -> Result<i64> {
    query_row(db, "SELECT COUNT(*) FROM plugin_operations WHERE plugin_id = ?", &[&plugin_id], |row| row.int(0))
}

/// Go `PluginOperationStatusCounts`.
pub fn plugin_operation_status_counts(db: &dyn RuleStore, plugin_id: &str) -> Result<BTreeMap<String, i64>> {
    let mut out = BTreeMap::new();
    db.query(
        "SELECT status, COUNT(*) FROM plugin_operations WHERE plugin_id = ? GROUP BY status",
        &[&plugin_id],
        &mut |row| {
            let status = row.string(0)?;
            let count = row.int(1)?;
            out.insert(status, count);
            Ok(true)
        },
    )?;
    Ok(out)
}

/// Go `CountResumablePluginOperations`: pending, running, or retry_wait
/// that is due.
pub fn count_resumable_plugin_operations(db: &dyn RuleStore, plugin_id: &str, now_unix_ms: i64) -> Result<i64> {
    query_row(
        db,
        "SELECT COUNT(*) FROM plugin_operations
		 WHERE plugin_id = ? AND (status IN ('pending', 'running') OR (status = 'retry_wait' AND next_attempt_unix_ms <= ?))",
        &[&plugin_id, &now_unix_ms],
        |row| row.int(0),
    )
}

/// Go `PluginOperationStorageBytes`.
pub fn plugin_operation_storage_bytes(db: &dyn RuleStore, plugin_id: &str) -> Result<i64> {
    query_row(
        db,
        "SELECT COALESCE(SUM(
		length(CAST(operation_id AS BLOB)) + length(CAST(operation_key AS BLOB)) +
		length(CAST(kind AS BLOB)) + length(CAST(phase AS BLOB)) +
		length(CAST(input_json AS BLOB)) + length(CAST(state_json AS BLOB)) +
		length(CAST(result_json AS BLOB)) + length(CAST(error_json AS BLOB)) + ?
	), 0) FROM plugin_operations WHERE plugin_id = ?",
        &[&PLUGIN_OPERATION_ACCOUNTING_OVERHEAD_BYTES, &plugin_id],
        |row| row.int64(0),
    )
}

/// Go `PluginOperationSummaries`: every normalized plugin id gets an entry
/// (zero with an empty `by_status` when it has no operations).
pub fn plugin_operation_summaries(
    db: &dyn RuleStore,
    plugin_ids: &[String],
    now_unix_ms: i64,
) -> Result<BTreeMap<String, PluginOperationSummary>> {
    let plugin_ids = normalize_non_empty_string_values(plugin_ids);
    let mut out: BTreeMap<String, PluginOperationSummary> =
        plugin_ids.iter().map(|id| (id.clone(), PluginOperationSummary::default())).collect();
    for chunk in plugin_ids.chunks(DB_BY_ID_QUERY_CHUNK_SIZE) {
        let mut args = vec![
            Value::Integer(now_unix_ms),
            Value::Integer(PLUGIN_OPERATION_ACCOUNTING_OVERHEAD_BYTES),
        ];
        args.extend(db_string_args(chunk));
        db.query(
            &format!(
                "SELECT plugin_id, status, COUNT(*),
			COALESCE(SUM(CASE WHEN status IN ('pending', 'running') OR
				(status = 'retry_wait' AND next_attempt_unix_ms <= ?) THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(
				length(CAST(operation_id AS BLOB)) + length(CAST(operation_key AS BLOB)) +
				length(CAST(kind AS BLOB)) + length(CAST(phase AS BLOB)) +
				length(CAST(input_json AS BLOB)) + length(CAST(state_json AS BLOB)) +
				length(CAST(result_json AS BLOB)) + length(CAST(error_json AS BLOB)) + ?
			), 0)
			FROM plugin_operations
			WHERE plugin_id IN ({})
			GROUP BY plugin_id, status",
                db_sql_placeholders(chunk.len())
            ),
            &arg_refs(&args),
            &mut |row| {
                let plugin_id = row.string(0)?;
                let status = row.string(1)?;
                let count = row.int(2)?;
                let resumable = row.int(3)?;
                let bytes = row.int64(4)?;
                let summary = out.entry(plugin_id).or_default();
                summary.total += count;
                summary.resumable += resumable;
                summary.bytes += bytes;
                *summary.by_status.entry(status).or_default() += count;
                Ok(true)
            },
        )?;
    }
    Ok(out)
}

/// Go `PluginOperationStoredBytes`: byte lengths of the accounted columns
/// plus 128.
pub fn plugin_operation_stored_bytes(item: &PluginOperation) -> i64 {
    (item.operation_id.len()
        + item.operation_key.len()
        + item.kind.len()
        + item.phase.len()
        + item.input_json.len()
        + item.state_json.len()
        + item.result_json.len()
        + item.error_json.len()) as i64
        + PLUGIN_OPERATION_ACCOUNTING_OVERHEAD_BYTES
}

/// Go `ClaimPluginOperation`: compare-and-swap on `revision`; a lost race
/// or an operation that is not claimable is `ErrNoRows`.
pub fn claim_plugin_operation(
    db: &dyn RuleStore,
    plugin_id: &str,
    operation_id: &str,
    error_json: &str,
    expected_revision: i64,
    now_unix_ms: i64,
) -> Result<()> {
    let result = db.exec(
        &format!(
            "UPDATE plugin_operations
		 SET status = 'running', attempts = attempts + 1, revision = revision + 1,
		     next_attempt_unix_ms = 0, error_json = ?, updated_at = {PLUGIN_NOW_SQL}
		 WHERE plugin_id = ? AND operation_id = ? AND revision = ?
		   AND (status IN ('pending', 'running') OR (status = 'retry_wait' AND next_attempt_unix_ms <= ?))"
        ),
        &[&error_json, &plugin_id, &operation_id, &expected_revision, &now_unix_ms],
    );
    require_plugin_operation_mutation(result)
}

/// Go `CheckpointPluginOperation`.
pub fn checkpoint_plugin_operation(db: &dyn RuleStore, item: &PluginOperation, expected_revision: i64) -> Result<()> {
    let result = db.exec(
        &format!(
            "UPDATE plugin_operations
		 SET status = 'running', phase = ?, state_json = ?, revision = revision + 1, updated_at = {PLUGIN_NOW_SQL}
		 WHERE plugin_id = ? AND operation_id = ? AND revision = ? AND status = 'running'"
        ),
        &[&item.phase, &item.state_json, &item.plugin_id, &item.operation_id, &expected_revision],
    );
    require_plugin_operation_mutation(result)
}

/// Go `TransitionPluginOperation`.
pub fn transition_plugin_operation(db: &dyn RuleStore, item: &PluginOperation, expected_revision: i64) -> Result<()> {
    let result = db.exec(
        &format!(
            "UPDATE plugin_operations
		 SET status = ?, phase = ?, state_json = ?, result_json = ?, error_json = ?,
		     next_attempt_unix_ms = ?, revision = revision + 1, updated_at = {PLUGIN_NOW_SQL}
		 WHERE plugin_id = ? AND operation_id = ? AND revision = ? AND status = 'running'"
        ),
        &[
            &item.status,
            &item.phase,
            &item.state_json,
            &item.result_json,
            &item.error_json,
            &item.next_attempt_unix_ms,
            &item.plugin_id,
            &item.operation_id,
            &expected_revision,
        ],
    );
    require_plugin_operation_mutation(result)
}

/// Go `RestartPluginOperation`: only from a terminal status.
pub fn restart_plugin_operation(db: &dyn RuleStore, item: &PluginOperation, expected_revision: i64) -> Result<()> {
    let result = db.exec(
        &format!(
            "UPDATE plugin_operations
		 SET kind = ?, status = 'pending', phase = '', input_json = ?, state_json = ?,
		     result_json = ?, error_json = ?, attempts = 0,
		     next_attempt_unix_ms = 0, revision = revision + 1, updated_at = {PLUGIN_NOW_SQL}
		 WHERE plugin_id = ? AND operation_id = ? AND revision = ?
		   AND status IN ('completed', 'failed', 'cancelled')"
        ),
        &[
            &item.kind,
            &item.input_json,
            &item.state_json,
            &item.result_json,
            &item.error_json,
            &item.plugin_id,
            &item.operation_id,
            &expected_revision,
        ],
    );
    require_plugin_operation_mutation(result)
}

/// Go `DeletePluginOperation`: only in a terminal status.
pub fn delete_plugin_operation(db: &dyn RuleStore, plugin_id: &str, operation_id: &str) -> Result<()> {
    let result = db.exec(
        "DELETE FROM plugin_operations
		 WHERE plugin_id = ? AND operation_id = ? AND status IN ('completed', 'failed', 'cancelled')",
        &[&plugin_id, &operation_id],
    );
    require_plugin_operation_mutation(result)
}

/// Go `RewritePluginOperationPayloads`: the four JSON columns only, by id.
pub fn rewrite_plugin_operation_payloads(db: &dyn RuleStore, item: &PluginOperation) -> Result<()> {
    let result = db.exec(
        "UPDATE plugin_operations SET input_json = ?, state_json = ?, result_json = ?, error_json = ? WHERE id = ?",
        &[&item.input_json, &item.state_json, &item.result_json, &item.error_json, &item.id],
    );
    require_plugin_operation_mutation(result)
}

fn require_plugin_operation_mutation(result: Result<ExecResult>) -> Result<()> {
    require_affected(result?)
}
