//! Port of internal/store/db_plugin_net_transactions.go.

use anyhow::Result;

use crate::db_plugin_records::{require_affected, PLUGIN_NOW_SQL};
use crate::sql::{is_no_rows, query_row, query_rows, GoRow, RuleStore};
use crate::types::PluginNetTransaction;

const PLUGIN_NET_TRANSACTION_COLUMNS: &str = "id, transaction_id, plugin_id, kind, state_json, started_count, created_at, updated_at";

fn scan_plugin_net_transaction(row: &GoRow<'_>) -> Result<PluginNetTransaction> {
    Ok(PluginNetTransaction {
        id: row.int64(0)?,
        transaction_id: row.string(1)?,
        plugin_id: row.string(2)?,
        kind: row.string(3)?,
        state_json: row.string(4)?,
        started_count: row.int(5)?,
        created_at: row.string(6)?,
        updated_at: row.string(7)?,
    })
}

/// Go `AddPluginNetTransaction` (timestamps SQL-now).
pub fn add_plugin_net_transaction(db: &dyn RuleStore, item: &PluginNetTransaction) -> Result<()> {
    db.exec(
        &format!(
            "INSERT INTO plugin_net_transactions (transaction_id, plugin_id, kind, state_json, started_count, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, {PLUGIN_NOW_SQL}, {PLUGIN_NOW_SQL})"
        ),
        &[
            &item.transaction_id,
            &item.plugin_id,
            &item.kind,
            &item.state_json,
            &item.started_count,
        ],
    )?;
    Ok(())
}

/// Go `UpdatePluginNetTransactionStarted`; no row is `ErrNoRows`.
pub fn update_plugin_net_transaction_started(db: &dyn RuleStore, transaction_id: &str, started_count: i64) -> Result<()> {
    let res = db.exec(
        &format!(
            "UPDATE plugin_net_transactions SET started_count = ?, updated_at = {PLUGIN_NOW_SQL} WHERE transaction_id = ?"
        ),
        &[&started_count, &transaction_id],
    )?;
    require_affected(res)
}

/// Go `UpdatePluginNetTransactionState`; no row is `ErrNoRows`.
pub fn update_plugin_net_transaction_state(db: &dyn RuleStore, transaction_id: &str, state_json: &str) -> Result<()> {
    let res = db.exec(
        &format!(
            "UPDATE plugin_net_transactions SET state_json = ?, updated_at = {PLUGIN_NOW_SQL} WHERE transaction_id = ?"
        ),
        &[&state_json, &transaction_id],
    )?;
    require_affected(res)
}

/// Go `GetPluginNetTransactions`, by id. Always a non-nil slice.
pub fn get_plugin_net_transactions(db: &dyn RuleStore) -> Result<Vec<PluginNetTransaction>> {
    query_rows(
        db,
        &format!("SELECT {PLUGIN_NET_TRANSACTION_COLUMNS} FROM plugin_net_transactions ORDER BY id ASC"),
        &[],
        scan_plugin_net_transaction,
    )
}

/// Go `PluginNetTransactionOrNil`.
pub fn plugin_net_transaction_or_nil(db: &dyn RuleStore, transaction_id: &str) -> Result<Option<PluginNetTransaction>> {
    match query_row(
        db,
        &format!("SELECT {PLUGIN_NET_TRANSACTION_COLUMNS} FROM plugin_net_transactions WHERE transaction_id = ?"),
        &[&transaction_id],
        scan_plugin_net_transaction,
    ) {
        Ok(item) => Ok(Some(item)),
        Err(err) if is_no_rows(&err) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Go `DeletePluginNetTransaction`; no row is `ErrNoRows`.
pub fn delete_plugin_net_transaction(db: &dyn RuleStore, transaction_id: &str) -> Result<()> {
    let res = db.exec(
        "DELETE FROM plugin_net_transactions WHERE transaction_id = ?",
        &[&transaction_id],
    )?;
    require_affected(res)
}
