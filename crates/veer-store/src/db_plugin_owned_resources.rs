//! Port of internal/store/db_plugin_owned_resources.go.

use std::collections::BTreeMap;

use anyhow::Result;

use crate::db::{arg_refs, db_sql_placeholders, db_string_args, normalize_non_empty_string_values, DB_BY_ID_QUERY_CHUNK_SIZE};
use crate::db_plugin_records::{require_affected, PLUGIN_NOW_SQL};
use crate::sql::{is_no_rows, query_row, query_rows, GoRow, RuleStore};
use crate::types::PluginOwnedResource;

const PLUGIN_OWNED_RESOURCE_COLUMNS: &str = "id, plugin_id, resource_type, resource_key, metadata_json, created_at, updated_at";

fn scan_plugin_owned_resource(row: &GoRow<'_>) -> Result<PluginOwnedResource> {
    Ok(PluginOwnedResource {
        id: row.int64(0)?,
        plugin_id: row.string(1)?,
        resource_type: row.string(2)?,
        resource_key: row.string(3)?,
        metadata_json: row.string(4)?,
        created_at: row.string(5)?,
        updated_at: row.string(6)?,
    })
}

/// Go `PluginOwnedResourceOrNil`.
pub fn plugin_owned_resource_or_nil(
    db: &dyn RuleStore,
    resource_type: &str,
    resource_key: &str,
) -> Result<Option<PluginOwnedResource>> {
    match query_row(
        db,
        &format!(
            "SELECT {PLUGIN_OWNED_RESOURCE_COLUMNS} FROM plugin_owned_resources WHERE resource_type = ? AND resource_key = ?"
        ),
        &[&resource_type, &resource_key],
        scan_plugin_owned_resource,
    ) {
        Ok(item) => Ok(Some(item)),
        Err(err) if is_no_rows(&err) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Go `AddPluginOwnedResource` (timestamps SQL-now).
pub fn add_plugin_owned_resource(db: &dyn RuleStore, item: &PluginOwnedResource) -> Result<()> {
    db.exec(
        &format!(
            "INSERT INTO plugin_owned_resources (plugin_id, resource_type, resource_key, metadata_json, created_at, updated_at)
		 VALUES (?, ?, ?, ?, {PLUGIN_NOW_SQL}, {PLUGIN_NOW_SQL})"
        ),
        &[&item.plugin_id, &item.resource_type, &item.resource_key, &item.metadata_json],
    )?;
    Ok(())
}

/// Go `UpdatePluginOwnedResource`; no row is `ErrNoRows`.
pub fn update_plugin_owned_resource(
    db: &dyn RuleStore,
    plugin_id: &str,
    resource_type: &str,
    resource_key: &str,
    metadata_json: &str,
) -> Result<()> {
    let res = db.exec(
        &format!(
            "UPDATE plugin_owned_resources
		    SET metadata_json = ?, updated_at = {PLUGIN_NOW_SQL}
		  WHERE plugin_id = ? AND resource_type = ? AND resource_key = ?"
        ),
        &[&metadata_json, &plugin_id, &resource_type, &resource_key],
    )?;
    require_affected(res)
}

/// Go `GetPluginOwnedResources`: all, or one plugin's, by id. Always a
/// non-nil slice.
pub fn get_plugin_owned_resources(db: &dyn RuleStore, plugin_id: &str) -> Result<Vec<PluginOwnedResource>> {
    let mut query = format!("SELECT {PLUGIN_OWNED_RESOURCE_COLUMNS} FROM plugin_owned_resources");
    if !plugin_id.is_empty() {
        query.push_str(" WHERE plugin_id = ?");
    }
    query.push_str(" ORDER BY id ASC");
    if plugin_id.is_empty() {
        query_rows(db, &query, &[], scan_plugin_owned_resource)
    } else {
        query_rows(db, &query, &[&plugin_id], scan_plugin_owned_resource)
    }
}

/// Go `GetPluginOwnedResourcesByPluginIDs`: every normalized plugin id gets
/// an entry (empty, non-nil when it owns nothing).
pub fn get_plugin_owned_resources_by_plugin_ids(
    db: &dyn RuleStore,
    plugin_ids: &[String],
) -> Result<BTreeMap<String, Vec<PluginOwnedResource>>> {
    let plugin_ids = normalize_non_empty_string_values(plugin_ids);
    let mut out: BTreeMap<String, Vec<PluginOwnedResource>> =
        plugin_ids.iter().map(|id| (id.clone(), Vec::new())).collect();
    for chunk in plugin_ids.chunks(DB_BY_ID_QUERY_CHUNK_SIZE) {
        let args = db_string_args(chunk);
        db.query(
            &format!(
                "SELECT {PLUGIN_OWNED_RESOURCE_COLUMNS} FROM plugin_owned_resources WHERE plugin_id IN ({}) ORDER BY plugin_id, id ASC",
                db_sql_placeholders(chunk.len())
            ),
            &arg_refs(&args),
            &mut |row| {
                let item = scan_plugin_owned_resource(row)?;
                out.entry(item.plugin_id.clone()).or_default().push(item);
                Ok(true)
            },
        )?;
    }
    Ok(out)
}

/// Go `DeletePluginOwnedResource`; no row is `ErrNoRows`.
pub fn delete_plugin_owned_resource(
    db: &dyn RuleStore,
    plugin_id: &str,
    resource_type: &str,
    resource_key: &str,
) -> Result<()> {
    let res = db.exec(
        "DELETE FROM plugin_owned_resources WHERE plugin_id = ? AND resource_type = ? AND resource_key = ?",
        &[&plugin_id, &resource_type, &resource_key],
    )?;
    require_affected(res)
}
