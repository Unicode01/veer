//! Port of internal/store/db_ranges.go. List queries: Go returns a nil
//! slice when there are no rows, except `GetEnabledRangesByIDs` with no
//! usable id (empty, non-nil).

use std::collections::BTreeMap;

use anyhow::Result;
use rusqlite::types::Value;

use crate::db::{
    arg_refs, bool_to_int, db_int64_args, db_sql_placeholders, normalize_positive_int64_values,
    query_protocol_map_by_ids, DB_BY_ID_QUERY_CHUNK_SIZE,
};
use crate::sql::{query_row, query_rows, GoRow, RuleStore};
use crate::types::PortRange;

const RANGE_COLUMNS: &str = "id, in_interface, in_ip, start_port, end_port, out_interface, out_ip, out_source_ip, out_start_port, protocol, remark, tag, enabled, transparent";

fn scan_port_range(row: &GoRow<'_>) -> Result<PortRange> {
    Ok(PortRange {
        id: row.int64(0)?,
        in_interface: row.string(1)?,
        in_ip: row.string(2)?,
        start_port: row.int(3)?,
        end_port: row.int(4)?,
        out_interface: row.string(5)?,
        out_ip: row.string(6)?,
        out_source_ip: row.string(7)?,
        out_start_port: row.int(8)?,
        protocol: row.string(9)?,
        remark: row.string(10)?,
        tag: row.string(11)?,
        enabled: row.int(12)? != 0,
        transparent: row.int(13)? != 0,
    })
}

/// Go `AddRange`; returns the new id.
pub fn add_range(db: &dyn RuleStore, r: &PortRange) -> Result<i64> {
    let res = db.exec(
        "INSERT INTO ranges (in_interface, in_ip, start_port, end_port, out_interface, out_ip, out_source_ip, out_start_port, protocol, remark, tag, enabled, transparent)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            &r.in_interface,
            &r.in_ip,
            &r.start_port,
            &r.end_port,
            &r.out_interface,
            &r.out_ip,
            &r.out_source_ip,
            &r.out_start_port,
            &r.protocol,
            &r.remark,
            &r.tag,
            &bool_to_int(r.enabled),
            &bool_to_int(r.transparent),
        ],
    )?;
    Ok(res.last_insert_id)
}

/// Go `UpdateRange`.
pub fn update_range(db: &dyn RuleStore, r: &PortRange) -> Result<()> {
    db.exec(
        "UPDATE ranges SET in_interface=?, in_ip=?, start_port=?, end_port=?, out_interface=?, out_ip=?, out_source_ip=?, out_start_port=?, protocol=?, remark=?, tag=?, enabled=?, transparent=? WHERE id=?",
        &[
            &r.in_interface,
            &r.in_ip,
            &r.start_port,
            &r.end_port,
            &r.out_interface,
            &r.out_ip,
            &r.out_source_ip,
            &r.out_start_port,
            &r.protocol,
            &r.remark,
            &r.tag,
            &bool_to_int(r.enabled),
            &bool_to_int(r.transparent),
            &r.id,
        ],
    )?;
    Ok(())
}

/// Go `DeleteRange`.
pub fn delete_range(db: &dyn RuleStore, id: i64) -> Result<()> {
    db.exec("DELETE FROM ranges WHERE id = ?", &[&id])?;
    Ok(())
}

/// Go `GetRanges`.
pub fn get_ranges(db: &dyn RuleStore) -> Result<Vec<PortRange>> {
    query_ranges(db, &format!("SELECT {RANGE_COLUMNS} FROM ranges"), &[])
}

/// Go `GetEnabledRanges`.
pub fn get_enabled_ranges(db: &dyn RuleStore) -> Result<Vec<PortRange>> {
    query_ranges(db, &format!("SELECT {RANGE_COLUMNS} FROM ranges WHERE enabled = 1"), &[])
}

/// Go `GetEnabledRangesByIDs` (one query, no chunking).
pub fn get_enabled_ranges_by_ids(db: &dyn RuleStore, ids: &[i64]) -> Result<Vec<PortRange>> {
    let normalized = normalize_positive_int64_values(ids);
    if normalized.is_empty() {
        return Ok(Vec::new());
    }
    let query = format!(
        "SELECT {RANGE_COLUMNS} FROM ranges WHERE enabled = 1 AND id IN ({})",
        db_sql_placeholders(normalized.len())
    );
    query_ranges(db, &query, &db_int64_args(&normalized))
}

fn query_ranges(db: &dyn RuleStore, query: &str, args: &[Value]) -> Result<Vec<PortRange>> {
    query_rows(db, query, &arg_refs(args), scan_port_range)
}

/// Go `GetRange`; a missing id is `ErrNoRows`.
pub fn get_range(db: &dyn RuleStore, id: i64) -> Result<PortRange> {
    query_row(db, &format!("SELECT {RANGE_COLUMNS} FROM ranges WHERE id = ?"), &[&id], scan_port_range)
}

/// Go `GetRangeMetaByIDs`: id, protocol and remark only.
pub fn get_range_meta_by_ids(db: &dyn RuleStore, ids: &[i64]) -> Result<BTreeMap<i64, PortRange>> {
    let normalized = normalize_positive_int64_values(ids);
    let mut result = BTreeMap::new();
    for chunk in normalized.chunks(DB_BY_ID_QUERY_CHUNK_SIZE) {
        let args = db_int64_args(chunk);
        db.query(
            &format!(
                "SELECT id, protocol, remark FROM ranges WHERE id IN ({})",
                db_sql_placeholders(chunk.len())
            ),
            &arg_refs(&args),
            &mut |row| {
                let item = PortRange {
                    id: row.int64(0)?,
                    protocol: row.string(1)?,
                    remark: row.string(2)?,
                    ..PortRange::default()
                };
                result.insert(item.id, item);
                Ok(true)
            },
        )?;
    }
    Ok(result)
}

/// Go `GetRangeProtocolMapByIDs`.
pub fn get_range_protocol_map_by_ids(db: &dyn RuleStore, ids: &[i64]) -> Result<BTreeMap<i64, String>> {
    query_protocol_map_by_ids(db, "SELECT id, protocol FROM ranges WHERE id IN (%s)", ids, |p| p.to_string())
}

/// Go `SetRangeEnabled`.
pub fn set_range_enabled(db: &dyn RuleStore, id: i64, enabled: bool) -> Result<()> {
    db.exec("UPDATE ranges SET enabled=? WHERE id=?", &[&bool_to_int(enabled), &id])?;
    Ok(())
}
