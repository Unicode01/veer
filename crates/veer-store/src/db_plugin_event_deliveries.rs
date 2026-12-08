//! Port of internal/store/db_plugin_event_deliveries.go.
//!
//! The functions Go guards with `if db == nil` take an `Option`: `None` is
//! Go's nil store and gives the same error.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use rusqlite::types::Value;

use crate::db::arg_refs;
use crate::db_plugin_records::PLUGIN_NOW_SQL;
use crate::goshim;
use crate::sql::{is_no_rows, query_row, query_rows, Db, GoRow, GoText, RuleStore};

pub const PLUGIN_EVENT_DELIVERY_PENDING: &str = "pending";
pub const PLUGIN_EVENT_DELIVERY_DEAD: &str = "dead";

/// Go `PluginEventDelivery`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginEventDelivery {
    pub id: i64,
    pub delivery_id: String,
    pub plugin_id: String,
    pub subscription_id: String,
    pub topic: String,
    pub sequence: u64,
    pub published_at: String,
    pub source_plugin: String,
    pub target_plugin: String,
    pub resource_id: String,
    pub schema_version: i64,
    pub payload_json: String,
    pub attempts: i64,
    pub max_attempts: i64,
    pub next_attempt_unix_ms: i64,
    pub status: String,
    pub last_error: String,
    pub created_at: String,
    pub updated_at: String,
}

const PLUGIN_EVENT_DELIVERY_COLUMNS: &str = "id, delivery_id, plugin_id, subscription_id, topic, sequence,
	published_at, source_plugin, target_plugin, resource_id, schema_version, payload_json,
	attempts, max_attempts, next_attempt_unix_ms, status, last_error, created_at, updated_at";

fn unavailable() -> anyhow::Error {
    anyhow::anyhow!("plugin event delivery store is unavailable")
}

/// Go `CreatePluginEventDeliveries`: validates every delivery, then in one
/// transaction checks the global and per-plugin quotas (dead letters
/// count) and inserts them as `pending`.
pub fn create_plugin_event_deliveries(
    db: Option<&Db>,
    deliveries: &[PluginEventDelivery],
    per_plugin_limit: i64,
    global_limit: i64,
) -> Result<()> {
    let Some(db) = db else { return Err(unavailable()) };
    if deliveries.is_empty() {
        return Ok(());
    }
    if per_plugin_limit < 1 || global_limit < per_plugin_limit {
        anyhow::bail!("plugin event delivery limits are invalid");
    }
    // Go counts in a map and walks it in random order; this is one of them.
    let mut counts: BTreeMap<&str, i64> = BTreeMap::new();
    for (i, delivery) in deliveries.iter().enumerate() {
        validate_plugin_event_delivery(delivery).with_context(|| format!("plugin event delivery {i}"))?;
        *counts.entry(delivery.plugin_id.as_str()).or_default() += 1;
    }

    let tx = db.begin()?;
    let global_count = query_row(&tx, "SELECT COUNT(*) FROM plugin_event_deliveries", &[], |row| row.int(0))?;
    if global_count + deliveries.len() as i64 > global_limit {
        anyhow::bail!("global durable event record limit {global_limit} reached");
    }
    for (plugin_id, addition) in &counts {
        let current = query_row(
            &tx,
            "SELECT COUNT(*) FROM plugin_event_deliveries WHERE plugin_id = ?",
            &[plugin_id],
            |row| row.int(0),
        )?;
        if current + addition > per_plugin_limit {
            anyhow::bail!("plugin {plugin_id} durable event record limit {per_plugin_limit} reached");
        }
    }
    for item in deliveries {
        // Validated above: the sequence fits in an int64.
        let sequence = item.sequence as i64;
        tx.exec(
            &format!(
                "INSERT INTO plugin_event_deliveries
			 (delivery_id, plugin_id, subscription_id, topic, sequence, published_at, source_plugin,
			  target_plugin, resource_id, schema_version, payload_json, attempts, max_attempts,
			  next_attempt_unix_ms, status, last_error, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, '', {PLUGIN_NOW_SQL}, {PLUGIN_NOW_SQL})"
            ),
            &[
                &item.delivery_id,
                &item.plugin_id,
                &item.subscription_id,
                &item.topic,
                &sequence,
                &item.published_at,
                &item.source_plugin,
                &item.target_plugin,
                &item.resource_id,
                &item.schema_version,
                &item.payload_json,
                &item.max_attempts,
                &item.next_attempt_unix_ms,
                &PLUGIN_EVENT_DELIVERY_PENDING,
            ],
        )?;
    }
    tx.commit()
}

/// Go `GetDuePluginEventDeliveries`: pending deliveries of one
/// subscription due at `now_unix_ms`, by id.
pub fn get_due_plugin_event_deliveries(
    db: Option<&dyn RuleStore>,
    plugin_id: &str,
    subscription_id: &str,
    now_unix_ms: i64,
    limit: i64,
) -> Result<Vec<PluginEventDelivery>> {
    let Some(db) = db else { return Err(unavailable()) };
    if limit < 1 {
        return Ok(Vec::new());
    }
    query_rows(
        db,
        &format!(
            "SELECT {PLUGIN_EVENT_DELIVERY_COLUMNS}
		   FROM plugin_event_deliveries
		  WHERE plugin_id = ? AND subscription_id = ? AND status = ? AND next_attempt_unix_ms <= ?
		  ORDER BY id ASC LIMIT ?"
        ),
        &[
            &plugin_id,
            &subscription_id,
            &PLUGIN_EVENT_DELIVERY_PENDING,
            &now_unix_ms,
            &limit,
        ],
        scan_plugin_event_delivery,
    )
}

/// Go `NextPluginEventDeliveryTime`: the earliest `next_attempt_unix_ms`
/// of the subscription's pending deliveries, `None` when there is none.
pub fn next_plugin_event_delivery_time(
    db: &dyn RuleStore,
    plugin_id: &str,
    subscription_id: &str,
) -> Result<Option<i64>> {
    match query_row(
        db,
        "SELECT next_attempt_unix_ms FROM plugin_event_deliveries
		WHERE plugin_id = ? AND subscription_id = ? AND status = ?
		ORDER BY next_attempt_unix_ms, id LIMIT 1",
        &[&plugin_id, &subscription_id, &PLUGIN_EVENT_DELIVERY_PENDING],
        |row| row.int64(0),
    ) {
        Ok(next) => Ok(Some(next)),
        Err(err) if is_no_rows(&err) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Go `GetPluginEventDelivery`; a missing delivery is `ErrNoRows`.
pub fn get_plugin_event_delivery(
    db: Option<&dyn RuleStore>,
    plugin_id: &str,
    delivery_id: &str,
) -> Result<PluginEventDelivery> {
    let Some(db) = db else { return Err(unavailable()) };
    query_row(
        db,
        &format!(
            "SELECT {PLUGIN_EVENT_DELIVERY_COLUMNS} FROM plugin_event_deliveries WHERE plugin_id = ? AND delivery_id = ?"
        ),
        &[&plugin_id, &delivery_id],
        scan_plugin_event_delivery,
    )
}

/// Go `GetDeadPluginEventDeliveries`: newest dead letters of one plugin.
pub fn get_dead_plugin_event_deliveries(
    db: Option<&dyn RuleStore>,
    plugin_id: &str,
    limit: i64,
) -> Result<Vec<PluginEventDelivery>> {
    let Some(db) = db else { return Err(unavailable()) };
    if limit < 1 {
        return Ok(Vec::new());
    }
    query_rows(
        db,
        &format!(
            "SELECT {PLUGIN_EVENT_DELIVERY_COLUMNS}
		   FROM plugin_event_deliveries
		  WHERE plugin_id = ? AND status = ? ORDER BY id DESC LIMIT ?"
        ),
        &[&plugin_id, &PLUGIN_EVENT_DELIVERY_DEAD, &limit],
        scan_plugin_event_delivery,
    )
}

/// Go `ListDeadPluginEventDeliveries`: newest dead letters, optionally of
/// one plugin (lower-cased, trimmed) and older than `before_id`.
pub fn list_dead_plugin_event_deliveries(
    db: Option<&dyn RuleStore>,
    plugin_id: &str,
    before_id: i64,
    limit: i64,
) -> Result<Vec<PluginEventDelivery>> {
    let Some(db) = db else { return Err(unavailable()) };
    if limit < 1 {
        return Ok(Vec::new());
    }
    let mut query = format!("SELECT {PLUGIN_EVENT_DELIVERY_COLUMNS} FROM plugin_event_deliveries WHERE status = ?");
    let mut args = vec![Value::Text(PLUGIN_EVENT_DELIVERY_DEAD.to_string())];
    let plugin_id = goshim::to_lower(plugin_id);
    let plugin_id = plugin_id.trim();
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
    query_rows(db, &query, &arg_refs(&args), scan_plugin_event_delivery)
}

/// Go `DeletePluginEventDelivery`: whether a row was deleted.
pub fn delete_plugin_event_delivery(db: Option<&dyn RuleStore>, plugin_id: &str, delivery_id: &str) -> Result<bool> {
    let Some(db) = db else { return Err(unavailable()) };
    let res = db.exec(
        "DELETE FROM plugin_event_deliveries WHERE plugin_id = ? AND delivery_id = ?",
        &[&plugin_id, &delivery_id],
    )?;
    Ok(res.rows_affected > 0)
}

/// Go `DeleteDeadPluginEventDelivery`: deletes only a dead letter.
pub fn delete_dead_plugin_event_delivery(
    db: Option<&dyn RuleStore>,
    plugin_id: &str,
    delivery_id: &str,
) -> Result<bool> {
    let Some(db) = db else { return Err(unavailable()) };
    let res = db.exec(
        "DELETE FROM plugin_event_deliveries WHERE plugin_id = ? AND delivery_id = ? AND status = ?",
        &[&plugin_id, &delivery_id, &PLUGIN_EVENT_DELIVERY_DEAD],
    )?;
    Ok(res.rows_affected > 0)
}

/// Go `MarkPluginEventDeliveryFailure`: records an attempt on a pending
/// delivery (or dead-letters it). `last_error` is trimmed and cut to 4096
/// bytes, possibly inside a UTF-8 sequence, as Go does.
pub fn mark_plugin_event_delivery_failure(
    db: Option<&dyn RuleStore>,
    plugin_id: &str,
    delivery_id: &str,
    attempts: i64,
    next_attempt_unix_ms: i64,
    dead: bool,
    last_error: &str,
) -> Result<()> {
    let Some(db) = db else { return Err(unavailable()) };
    let status = if dead { PLUGIN_EVENT_DELIVERY_DEAD } else { PLUGIN_EVENT_DELIVERY_PENDING };
    let mut last_error = last_error.trim().as_bytes();
    if last_error.len() > 4096 {
        last_error = &last_error[..4096];
    }
    let res = db.exec(
        &format!(
            "UPDATE plugin_event_deliveries
		    SET attempts = ?, next_attempt_unix_ms = ?, status = ?, last_error = ?, updated_at = {PLUGIN_NOW_SQL}
		  WHERE plugin_id = ? AND delivery_id = ? AND status = ?"
        ),
        &[
            &attempts,
            &next_attempt_unix_ms,
            &status,
            &GoText(last_error),
            &plugin_id,
            &delivery_id,
            &PLUGIN_EVENT_DELIVERY_PENDING,
        ],
    )?;
    if res.rows_affected != 1 {
        anyhow::bail!("plugin event delivery {delivery_id} is no longer pending");
    }
    Ok(())
}

/// Go `RetryDeadPluginEventDelivery`: moves a dead letter back to pending
/// with zero attempts, due at `now_unix_ms`.
pub fn retry_dead_plugin_event_delivery(
    db: Option<&dyn RuleStore>,
    plugin_id: &str,
    delivery_id: &str,
    now_unix_ms: i64,
) -> Result<PluginEventDelivery> {
    let mut item = get_plugin_event_delivery(db, plugin_id, delivery_id)?;
    let Some(db) = db else { return Err(unavailable()) };
    if item.status != PLUGIN_EVENT_DELIVERY_DEAD {
        anyhow::bail!("plugin event delivery {delivery_id} is not dead-lettered");
    }
    let res = db.exec(
        &format!(
            "UPDATE plugin_event_deliveries
		    SET attempts = 0, next_attempt_unix_ms = ?, status = ?, last_error = '', updated_at = {PLUGIN_NOW_SQL}
		  WHERE plugin_id = ? AND delivery_id = ? AND status = ?"
        ),
        &[
            &now_unix_ms,
            &PLUGIN_EVENT_DELIVERY_PENDING,
            &plugin_id,
            &delivery_id,
            &PLUGIN_EVENT_DELIVERY_DEAD,
        ],
    )?;
    if res.rows_affected != 1 {
        anyhow::bail!("plugin event delivery {delivery_id} changed while retrying");
    }
    item.attempts = 0;
    item.next_attempt_unix_ms = now_unix_ms;
    item.status = PLUGIN_EVENT_DELIVERY_PENDING.to_string();
    item.last_error = String::new();
    Ok(item)
}

/// Go `CountPluginEventDeliveries`: by plugin and status, optionally one
/// subscription.
pub fn count_plugin_event_deliveries(
    db: Option<&dyn RuleStore>,
    plugin_id: &str,
    subscription_id: &str,
    status: &str,
) -> Result<i64> {
    let Some(db) = db else { return Err(unavailable()) };
    let mut query = String::from("SELECT COUNT(*) FROM plugin_event_deliveries WHERE plugin_id = ? AND status = ?");
    let mut args = vec![Value::Text(plugin_id.to_string()), Value::Text(status.to_string())];
    if !subscription_id.is_empty() {
        query.push_str(" AND subscription_id = ?");
        args.push(Value::Text(subscription_id.to_string()));
    }
    query_row(db, &query, &arg_refs(&args), |row| row.int64(0))
}

/// Go `validatePluginEventDelivery`.
fn validate_plugin_event_delivery(item: &PluginEventDelivery) -> Result<()> {
    if item.delivery_id.len() != 32 || !item.delivery_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        anyhow::bail!("delivery id is invalid");
    }
    if item.plugin_id.trim().is_empty() || item.subscription_id.trim().is_empty() {
        anyhow::bail!("identity is invalid");
    }
    if item.topic.trim().is_empty() || item.published_at.trim().is_empty() {
        anyhow::bail!("event metadata is incomplete");
    }
    if item.sequence > i64::MAX as u64 || item.schema_version < 1 || item.max_attempts < 1 || item.next_attempt_unix_ms < 0 {
        anyhow::bail!("delivery policy is invalid");
    }
    if !goshim::json_valid(item.payload_json.as_bytes()) {
        anyhow::bail!("payload is invalid JSON");
    }
    Ok(())
}

fn scan_plugin_event_delivery(row: &GoRow<'_>) -> Result<PluginEventDelivery> {
    let mut item = PluginEventDelivery {
        id: row.int64(0)?,
        delivery_id: row.string(1)?,
        plugin_id: row.string(2)?,
        subscription_id: row.string(3)?,
        topic: row.string(4)?,
        ..PluginEventDelivery::default()
    };
    let sequence = row.int64(5)?;
    item.published_at = row.string(6)?;
    item.source_plugin = row.string(7)?;
    item.target_plugin = row.string(8)?;
    item.resource_id = row.string(9)?;
    item.schema_version = row.int(10)?;
    item.payload_json = row.string(11)?;
    item.attempts = row.int(12)?;
    item.max_attempts = row.int(13)?;
    item.next_attempt_unix_ms = row.int64(14)?;
    item.status = row.string(15)?;
    item.last_error = row.string(16)?;
    item.created_at = row.string(17)?;
    item.updated_at = row.string(18)?;
    if sequence < 0 {
        anyhow::bail!("plugin event delivery sequence is invalid");
    }
    item.sequence = sequence as u64;
    Ok(item)
}
