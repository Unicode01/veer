//! Port of internal/store/db_plugin_logs.go.

use std::collections::BTreeSet;

use anyhow::Result;
use crate::sql::Value;

use crate::db::arg_refs;
use crate::goshim;
use crate::sql::{query_row, query_rows, RuleStore};
use crate::types::PluginLog;

#[cfg(feature = "store-sqlite")]
const PLUGIN_LOG_RETENTION_PER_PLUGIN: i64 = 5000;
#[cfg(feature = "store-sqlite")]
const PLUGIN_LOG_RETENTION_GLOBAL: i64 = 50000;
/// The file store keeps its rows in memory: fewer of them on the small
/// devices it is for.
#[cfg(not(feature = "store-sqlite"))]
const PLUGIN_LOG_RETENTION_PER_PLUGIN: i64 = 500;
#[cfg(not(feature = "store-sqlite"))]
const PLUGIN_LOG_RETENTION_GLOBAL: i64 = 4000;

/// Go `AddPluginLogs`: one multi-row insert (empty `fields_json` becomes
/// `{}`, empty `created_at` becomes now in RFC3339Nano UTC), then trims
/// every touched plugin to its newest 5000 rows and the table to its newest
/// 50000 (500 and 4000 in the file store). A nil store (`None`) or no items
/// is a no-op.
pub fn add_plugin_logs(db: Option<&dyn RuleStore>, items: &[PluginLog]) -> Result<()> {
    let Some(db) = db else { return Ok(()) };
    if items.is_empty() {
        return Ok(());
    }
    let mut query =
        String::from("INSERT INTO plugin_logs (plugin_id, level, message, fields_json, event, worker, created_at) VALUES ");
    let mut args: Vec<Value> = Vec::with_capacity(items.len() * 7);
    // Go walks a map here, in random order; any order trims the same rows.
    let mut plugin_ids: BTreeSet<String> = BTreeSet::new();
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            query.push(',');
        }
        query.push_str("(?, ?, ?, ?, ?, ?, ?)");
        let fields_json = if item.fields_json.is_empty() { "{}".to_string() } else { item.fields_json.clone() };
        let created_at = if item.created_at.is_empty() {
            goshim::rfc3339_nano_utc_now()
        } else {
            item.created_at.clone()
        };
        args.extend([
            Value::Text(item.plugin_id.clone()),
            Value::Text(item.level.clone()),
            Value::Text(item.message.clone()),
            Value::Text(fields_json),
            Value::Text(item.event.clone()),
            Value::Text(item.worker.clone()),
            Value::Text(created_at),
        ]);
        plugin_ids.insert(item.plugin_id.clone());
    }
    db.exec(&query, &arg_refs(&args))?;
    for plugin_id in &plugin_ids {
        db.exec(
            "DELETE FROM plugin_logs
			 WHERE plugin_id = ? AND id <= COALESCE((
				 SELECT id FROM plugin_logs WHERE plugin_id = ? ORDER BY id DESC LIMIT 1 OFFSET ?
			 ), 0)",
            &[plugin_id, plugin_id, &PLUGIN_LOG_RETENTION_PER_PLUGIN],
        )?;
    }
    db.exec(
        "DELETE FROM plugin_logs
		 WHERE id <= COALESCE((SELECT id FROM plugin_logs ORDER BY id DESC LIMIT 1 OFFSET ?), 0)",
        &[&PLUGIN_LOG_RETENTION_GLOBAL],
    )?;
    Ok(())
}

/// Go `GetPluginLogs`: newest first, `limit` in 1..=500, optional level
/// and `id < before_id`. A nil store (`None`) gives an empty list.
pub fn get_plugin_logs(
    db: Option<&dyn RuleStore>,
    plugin_id: &str,
    level: &str,
    limit: i64,
    before_id: i64,
) -> Result<Vec<PluginLog>> {
    let Some(db) = db else { return Ok(Vec::new()) };
    if limit <= 0 || limit > 500 {
        anyhow::bail!("plugin log limit must be between 1 and 500");
    }
    let mut query = String::from(
        "SELECT id, plugin_id, level, message, fields_json, event, worker, created_at
		FROM plugin_logs WHERE plugin_id = ?",
    );
    let mut args: Vec<Value> = vec![Value::Text(plugin_id.to_string())];
    if !level.is_empty() {
        query.push_str(" AND level = ?");
        args.push(Value::Text(level.to_string()));
    }
    if before_id > 0 {
        query.push_str(" AND id < ?");
        args.push(Value::Integer(before_id));
    }
    query.push_str(" ORDER BY id DESC LIMIT ?");
    args.push(Value::Integer(limit));
    query_rows(db, &query, &arg_refs(&args), |row| {
        Ok(PluginLog {
            id: row.int64(0)?,
            plugin_id: row.string(1)?,
            level: row.string(2)?,
            message: row.string(3)?,
            fields_json: row.string(4)?,
            event: row.string(5)?,
            worker: row.string(6)?,
            created_at: row.string(7)?,
        })
    })
}

/// Go `CountPluginLogs`. A nil store (`None`) counts 0.
pub fn count_plugin_logs(db: Option<&dyn RuleStore>, plugin_id: &str) -> Result<u64> {
    let Some(db) = db else { return Ok(0) };
    query_row(db, "SELECT COUNT(*) FROM plugin_logs WHERE plugin_id = ?", &[&plugin_id], |row| {
        row.uint64(0)
    })
}
