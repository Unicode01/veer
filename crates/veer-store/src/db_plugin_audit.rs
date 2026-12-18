//! Port of internal/store/db_plugin_audit.go.

use anyhow::Result;

use crate::db_plugin_records::PLUGIN_NOW_SQL;
use crate::sql::{query_rows, RuleStore};
use crate::types::PluginAuditLog;
use crate::sql::Value;

use crate::db::arg_refs;

#[cfg(feature = "store-sqlite")]
const PLUGIN_AUDIT_LOG_RETENTION: i64 = 10000;
/// The file store keeps its rows in memory.
#[cfg(not(feature = "store-sqlite"))]
const PLUGIN_AUDIT_LOG_RETENTION: i64 = 1000;

/// Go `AddPluginAuditLog`: insert, then trim to the newest 10000 rows (two
/// autocommit statements). A nil store (`None`) is a no-op.
pub fn add_plugin_audit_log(db: Option<&dyn RuleStore>, mut item: PluginAuditLog) -> Result<()> {
    let Some(db) = db else { return Ok(()) };
    if item.actor.is_empty() {
        item.actor = "system".to_string();
    }
    if item.details_json.is_empty() {
        item.details_json = "{}".to_string();
    }
    db.exec(
        &format!(
            "INSERT INTO plugin_audit_logs (plugin_id, operation, actor, outcome, details_json, created_at)
		 VALUES (?, ?, ?, ?, ?, {PLUGIN_NOW_SQL})"
        ),
        &[&item.plugin_id, &item.operation, &item.actor, &item.outcome, &item.details_json],
    )?;
    db.exec(
        "DELETE FROM plugin_audit_logs
		 WHERE id <= COALESCE((SELECT id FROM plugin_audit_logs ORDER BY id DESC LIMIT 1 OFFSET ?), 0)",
        &[&PLUGIN_AUDIT_LOG_RETENTION],
    )?;
    Ok(())
}

/// Go `GetPluginAuditLogs`: newest first, `limit` in 1..=500, optional
/// plugin and `id < before_id` filters. Always a non-nil slice.
pub fn get_plugin_audit_logs(
    db: &dyn RuleStore,
    plugin_id: &str,
    limit: i64,
    before_id: i64,
) -> Result<Vec<PluginAuditLog>> {
    if limit <= 0 || limit > 500 {
        anyhow::bail!("plugin audit limit must be between 1 and 500");
    }
    let mut query = "SELECT id, plugin_id, operation, actor, outcome, details_json, created_at FROM plugin_audit_logs WHERE 1 = 1".to_string();
    let mut args: Vec<Value> = Vec::with_capacity(3);
    if !plugin_id.is_empty() {
        query.push_str(" AND plugin_id = ?");
        args.push(Value::Text(plugin_id.to_string()));
    }
    if before_id > 0 {
        query.push_str(" AND id < ?");
        args.push(Value::Integer(before_id));
    }
    query.push_str(" ORDER BY id DESC LIMIT ?");
    args.push(Value::Integer(limit));
    query_rows(db, &query, &arg_refs(&args), |row| {
        Ok(PluginAuditLog {
            id: row.int64(0)?,
            plugin_id: row.string(1)?,
            operation: row.string(2)?,
            actor: row.string(3)?,
            outcome: row.string(4)?,
            details_json: row.string(5)?,
            created_at: row.string(6)?,
        })
    })
}
