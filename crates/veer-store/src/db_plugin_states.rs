//! Port of internal/store/db_plugin_states.go.

use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Result;

use crate::db::bool_to_int;
use crate::db_plugin_records::PLUGIN_NOW_SQL;
use crate::sql::{is_no_rows, query_row, query_rows, GoRow, RuleStore};
use crate::types::PluginState;

const PLUGIN_STATE_COLUMNS: &str = "id, plugin_id, enabled, updated_at";

/// Counts writes to plugin_states, so a reader can keep a plugin's enabled
/// state and look it up again only after a write.
pub(crate) static PLUGIN_STATE_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Go `PluginStateGeneration`: the plugin_states write count. Read it
/// before the state it guards: a write after that read makes the cached
/// state stale.
pub fn plugin_state_generation() -> u64 {
    PLUGIN_STATE_GENERATION.load(Ordering::SeqCst)
}

fn scan_plugin_state(row: &GoRow<'_>) -> Result<PluginState> {
    Ok(PluginState {
        id: row.int64(0)?,
        plugin_id: row.string(1)?,
        enabled: row.int(2)? != 0,
        updated_at: row.string(3)?,
    })
}

/// Go `SetPluginEnabled`: upsert on `plugin_id` (needs
/// `ux_plugin_states_plugin`). Bumps the generation even when it fails.
pub fn set_plugin_enabled(db: &dyn RuleStore, plugin_id: &str, enabled: bool) -> Result<()> {
    let result = db.exec(
        &format!(
            "INSERT INTO plugin_states (plugin_id, enabled, updated_at)
		 VALUES (?, ?, {PLUGIN_NOW_SQL})
		 ON CONFLICT(plugin_id) DO UPDATE SET
		   enabled = excluded.enabled,
		   updated_at = {PLUGIN_NOW_SQL}"
        ),
        &[&plugin_id, &bool_to_int(enabled)],
    );
    PLUGIN_STATE_GENERATION.fetch_add(1, Ordering::SeqCst);
    result.map(drop)
}

/// Go `GetPluginState`; a missing plugin is `ErrNoRows`.
pub fn get_plugin_state(db: &dyn RuleStore, plugin_id: &str) -> Result<PluginState> {
    query_row(
        db,
        &format!("SELECT {PLUGIN_STATE_COLUMNS} FROM plugin_states WHERE plugin_id = ?"),
        &[&plugin_id],
        scan_plugin_state,
    )
}

/// Go `PluginStateOrNil`.
pub fn plugin_state_or_nil(db: &dyn RuleStore, plugin_id: &str) -> Result<Option<PluginState>> {
    match get_plugin_state(db, plugin_id) {
        Ok(item) => Ok(Some(item)),
        // Go compares `err == sql.ErrNoRows` directly; the error is never
        // wrapped here, so errors.Is semantics are the same.
        Err(err) if is_no_rows(&err) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Go `GetPluginStates`, ordered by plugin id. Go returns a nil slice when
/// there are no rows.
pub fn get_plugin_states(db: &dyn RuleStore) -> Result<Vec<PluginState>> {
    query_rows(
        db,
        &format!("SELECT {PLUGIN_STATE_COLUMNS} FROM plugin_states ORDER BY plugin_id ASC"),
        &[],
        scan_plugin_state,
    )
}
