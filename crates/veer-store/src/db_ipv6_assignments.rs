//! Port of internal/store/db_ipv6_assignments.go. List queries: Go returns
//! a nil slice when there are no rows.

use anyhow::Result;

use crate::db::bool_to_int;
use crate::sql::{query_row, query_rows, GoRow, RuleStore};
use crate::types::IPv6Assignment;

const IPV6_ASSIGNMENT_COLUMNS: &str = "id, parent_interface, target_interface, parent_prefix, assigned_prefix, address, prefix_len, remark, enabled";

fn scan_ipv6_assignment(row: &GoRow<'_>) -> Result<IPv6Assignment> {
    Ok(IPv6Assignment {
        id: row.int64(0)?,
        parent_interface: row.string(1)?,
        target_interface: row.string(2)?,
        parent_prefix: row.string(3)?,
        assigned_prefix: row.string(4)?,
        address: row.string(5)?,
        prefix_len: row.int(6)?,
        remark: row.string(7)?,
        enabled: row.int(8)? != 0,
    })
}

/// Go `AddIPv6Assignment`; returns the new id.
pub fn add_ipv6_assignment(db: &dyn RuleStore, item: &IPv6Assignment) -> Result<i64> {
    let res = db.exec(
        "INSERT INTO ipv6_assignments (parent_interface, target_interface, parent_prefix, assigned_prefix, address, prefix_len, remark, enabled)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            &item.parent_interface,
            &item.target_interface,
            &item.parent_prefix,
            &item.assigned_prefix,
            &item.address,
            &item.prefix_len,
            &item.remark,
            &bool_to_int(item.enabled),
        ],
    )?;
    Ok(res.last_insert_id)
}

/// Go `UpdateIPv6Assignment`.
pub fn update_ipv6_assignment(db: &dyn RuleStore, item: &IPv6Assignment) -> Result<()> {
    db.exec(
        "UPDATE ipv6_assignments
		 SET parent_interface=?, target_interface=?, parent_prefix=?, assigned_prefix=?, address=?, prefix_len=?, remark=?, enabled=?
		 WHERE id=?",
        &[
            &item.parent_interface,
            &item.target_interface,
            &item.parent_prefix,
            &item.assigned_prefix,
            &item.address,
            &item.prefix_len,
            &item.remark,
            &bool_to_int(item.enabled),
            &item.id,
        ],
    )?;
    Ok(())
}

/// Go `DeleteIPv6Assignment`.
pub fn delete_ipv6_assignment(db: &dyn RuleStore, id: i64) -> Result<()> {
    db.exec("DELETE FROM ipv6_assignments WHERE id = ?", &[&id])?;
    Ok(())
}

/// Go `GetIPv6Assignments`.
pub fn get_ipv6_assignments(db: &dyn RuleStore) -> Result<Vec<IPv6Assignment>> {
    query_rows(
        db,
        &format!("SELECT {IPV6_ASSIGNMENT_COLUMNS} FROM ipv6_assignments"),
        &[],
        scan_ipv6_assignment,
    )
}

/// Go `GetEnabledIPv6Assignments`.
pub fn get_enabled_ipv6_assignments(db: &dyn RuleStore) -> Result<Vec<IPv6Assignment>> {
    query_rows(
        db,
        &format!("SELECT {IPV6_ASSIGNMENT_COLUMNS} FROM ipv6_assignments WHERE enabled = 1"),
        &[],
        scan_ipv6_assignment,
    )
}

/// Go `GetIPv6Assignment`; a missing id is `ErrNoRows`.
pub fn get_ipv6_assignment(db: &dyn RuleStore, id: i64) -> Result<IPv6Assignment> {
    query_row(
        db,
        &format!("SELECT {IPV6_ASSIGNMENT_COLUMNS} FROM ipv6_assignments WHERE id = ?"),
        &[&id],
        scan_ipv6_assignment,
    )
}
