//! Port of internal/store/db_egress_nat.go. List queries: Go returns a nil
//! slice when there are no rows; `GetEgressNATsByIDs` always returns a
//! non-nil slice.

use std::collections::BTreeMap;

use anyhow::Result;

use crate::db::{
    arg_refs, bool_to_int, db_int64_args, db_sql_placeholders, normalize_positive_int64_values,
    query_protocol_map_by_ids, DB_BY_ID_QUERY_CHUNK_SIZE,
};
use crate::sql::{query_row, query_rows, GoRow, RuleStore};
use crate::types::EgressNAT;

const EGRESS_NAT_COLUMNS: &str = "id, parent_interface, child_interface, out_interface, out_source_ip, protocol, nat_type, enabled";

fn scan_egress_nat(row: &GoRow<'_>) -> Result<EgressNAT> {
    Ok(EgressNAT {
        id: row.int64(0)?,
        parent_interface: row.string(1)?,
        child_interface: row.string(2)?,
        out_interface: row.string(3)?,
        out_source_ip: row.string(4)?,
        protocol: row.string(5)?,
        nat_type: row.string(6)?,
        enabled: row.int(7)? != 0,
    })
}

/// Go `AddEgressNAT`; returns the new id.
pub fn add_egress_nat(db: &dyn RuleStore, item: &EgressNAT) -> Result<i64> {
    let res = db.exec(
        "INSERT INTO egress_nats (parent_interface, child_interface, out_interface, out_source_ip, protocol, nat_type, enabled)
		 VALUES (?, ?, ?, ?, ?, ?, ?)",
        &[
            &item.parent_interface,
            &item.child_interface,
            &item.out_interface,
            &item.out_source_ip,
            &item.protocol,
            &item.nat_type,
            &bool_to_int(item.enabled),
        ],
    )?;
    Ok(res.last_insert_id)
}

/// Go `UpdateEgressNAT`.
pub fn update_egress_nat(db: &dyn RuleStore, item: &EgressNAT) -> Result<()> {
    db.exec(
        "UPDATE egress_nats SET parent_interface=?, child_interface=?, out_interface=?, out_source_ip=?, protocol=?, nat_type=?, enabled=? WHERE id=?",
        &[
            &item.parent_interface,
            &item.child_interface,
            &item.out_interface,
            &item.out_source_ip,
            &item.protocol,
            &item.nat_type,
            &bool_to_int(item.enabled),
            &item.id,
        ],
    )?;
    Ok(())
}

/// Go `DeleteEgressNAT`.
pub fn delete_egress_nat(db: &dyn RuleStore, id: i64) -> Result<()> {
    db.exec("DELETE FROM egress_nats WHERE id = ?", &[&id])?;
    Ok(())
}

/// Go `GetEgressNATs`.
pub fn get_egress_nats(db: &dyn RuleStore) -> Result<Vec<EgressNAT>> {
    query_rows(db, &format!("SELECT {EGRESS_NAT_COLUMNS} FROM egress_nats"), &[], scan_egress_nat)
}

/// Go `GetEnabledEgressNATs`.
pub fn get_enabled_egress_nats(db: &dyn RuleStore) -> Result<Vec<EgressNAT>> {
    query_rows(
        db,
        &format!("SELECT {EGRESS_NAT_COLUMNS} FROM egress_nats WHERE enabled = 1"),
        &[],
        scan_egress_nat,
    )
}

/// Go `GetEgressNATsByIDs` (chunks of 500).
pub fn get_egress_nats_by_ids(db: &dyn RuleStore, ids: &[i64]) -> Result<Vec<EgressNAT>> {
    let normalized = normalize_positive_int64_values(ids);
    let mut items = Vec::with_capacity(normalized.len());
    for chunk in normalized.chunks(DB_BY_ID_QUERY_CHUNK_SIZE) {
        let query = format!(
            "SELECT {EGRESS_NAT_COLUMNS} FROM egress_nats WHERE id IN ({})",
            db_sql_placeholders(chunk.len())
        );
        let args = db_int64_args(chunk);
        items.extend(query_rows(db, &query, &arg_refs(&args), scan_egress_nat)?);
    }
    Ok(items)
}

/// Go `GetEgressNAT`; a missing id is `ErrNoRows`.
pub fn get_egress_nat(db: &dyn RuleStore, id: i64) -> Result<EgressNAT> {
    query_row(
        db,
        &format!("SELECT {EGRESS_NAT_COLUMNS} FROM egress_nats WHERE id = ?"),
        &[&id],
        scan_egress_nat,
    )
}

/// Go `GetEgressNATProtocolMapByIDs`.
pub fn get_egress_nat_protocol_map_by_ids(db: &dyn RuleStore, ids: &[i64]) -> Result<BTreeMap<i64, String>> {
    query_protocol_map_by_ids(db, "SELECT id, protocol FROM egress_nats WHERE id IN (%s)", ids, |p| p.to_string())
}

/// Go `SetEgressNATEnabled`.
pub fn set_egress_nat_enabled(db: &dyn RuleStore, id: i64, enabled: bool) -> Result<()> {
    db.exec("UPDATE egress_nats SET enabled=? WHERE id=?", &[&bool_to_int(enabled), &id])?;
    Ok(())
}
