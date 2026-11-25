//! Port of internal/store/db_managed_networks.go. List queries: Go returns
//! a nil slice when there are no rows, except the `...ByIDs` variants with
//! no usable id (empty, non-nil). `GetManagedNetworkReservationCounts`
//! returns a nil map when there is nothing to count.

use std::collections::BTreeMap;

use anyhow::Result;
use rusqlite::types::Value;

use crate::db::{arg_refs, bool_to_int, db_int64_args, db_sql_placeholders, normalize_positive_int64_values};
use crate::sql::{query_row, query_rows, GoRow, RuleStore};
use crate::types::{ManagedNetwork, ManagedNetworkReservation};

const MANAGED_NETWORK_COLUMNS: &str = "id, name, bridge_mode, bridge, bridge_mtu, bridge_vlan_aware, uplink_interface, ipv4_enabled, ipv4_cidr, ipv4_gateway, ipv4_pool_start, ipv4_pool_end, ipv4_dns_servers, ipv6_enabled, ipv6_parent_interface, ipv6_parent_prefix, ipv6_assignment_mode, auto_egress_nat, remark, enabled";

fn scan_managed_network(row: &GoRow<'_>) -> Result<ManagedNetwork> {
    Ok(ManagedNetwork {
        id: row.int64(0)?,
        name: row.string(1)?,
        bridge_mode: row.string(2)?,
        bridge: row.string(3)?,
        bridge_mtu: row.int(4)?,
        bridge_vlan_aware: row.int(5)? != 0,
        uplink_interface: row.string(6)?,
        ipv4_enabled: row.int(7)? != 0,
        ipv4_cidr: row.string(8)?,
        ipv4_gateway: row.string(9)?,
        ipv4_pool_start: row.string(10)?,
        ipv4_pool_end: row.string(11)?,
        ipv4_dns_servers: row.string(12)?,
        ipv6_enabled: row.int(13)? != 0,
        ipv6_parent_interface: row.string(14)?,
        ipv6_parent_prefix: row.string(15)?,
        ipv6_assignment_mode: row.string(16)?,
        auto_egress_nat: row.int(17)? != 0,
        remark: row.string(18)?,
        enabled: row.int(19)? != 0,
    })
}

/// Go `AddManagedNetwork`; returns the new id.
pub fn add_managed_network(db: &dyn RuleStore, item: &ManagedNetwork) -> Result<i64> {
    let res = db.exec(
        "INSERT INTO managed_networks (name, bridge_mode, bridge, bridge_mtu, bridge_vlan_aware, uplink_interface, ipv4_enabled, ipv4_cidr, ipv4_gateway, ipv4_pool_start, ipv4_pool_end, ipv4_dns_servers, ipv6_enabled, ipv6_parent_interface, ipv6_parent_prefix, ipv6_assignment_mode, auto_egress_nat, remark, enabled)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            &item.name,
            &item.bridge_mode,
            &item.bridge,
            &item.bridge_mtu,
            &bool_to_int(item.bridge_vlan_aware),
            &item.uplink_interface,
            &bool_to_int(item.ipv4_enabled),
            &item.ipv4_cidr,
            &item.ipv4_gateway,
            &item.ipv4_pool_start,
            &item.ipv4_pool_end,
            &item.ipv4_dns_servers,
            &bool_to_int(item.ipv6_enabled),
            &item.ipv6_parent_interface,
            &item.ipv6_parent_prefix,
            &item.ipv6_assignment_mode,
            &bool_to_int(item.auto_egress_nat),
            &item.remark,
            &bool_to_int(item.enabled),
        ],
    )?;
    Ok(res.last_insert_id)
}

/// Go `UpdateManagedNetwork`.
pub fn update_managed_network(db: &dyn RuleStore, item: &ManagedNetwork) -> Result<()> {
    db.exec(
        "UPDATE managed_networks
		 SET name=?, bridge_mode=?, bridge=?, bridge_mtu=?, bridge_vlan_aware=?, uplink_interface=?, ipv4_enabled=?, ipv4_cidr=?, ipv4_gateway=?, ipv4_pool_start=?, ipv4_pool_end=?, ipv4_dns_servers=?, ipv6_enabled=?, ipv6_parent_interface=?, ipv6_parent_prefix=?, ipv6_assignment_mode=?, auto_egress_nat=?, remark=?, enabled=?
		 WHERE id=?",
        &[
            &item.name,
            &item.bridge_mode,
            &item.bridge,
            &item.bridge_mtu,
            &bool_to_int(item.bridge_vlan_aware),
            &item.uplink_interface,
            &bool_to_int(item.ipv4_enabled),
            &item.ipv4_cidr,
            &item.ipv4_gateway,
            &item.ipv4_pool_start,
            &item.ipv4_pool_end,
            &item.ipv4_dns_servers,
            &bool_to_int(item.ipv6_enabled),
            &item.ipv6_parent_interface,
            &item.ipv6_parent_prefix,
            &item.ipv6_assignment_mode,
            &bool_to_int(item.auto_egress_nat),
            &item.remark,
            &bool_to_int(item.enabled),
            &item.id,
        ],
    )?;
    Ok(())
}

/// Go `DeleteManagedNetwork`: deletes the reservations first, then the
/// network, as two statements with no transaction of their own.
pub fn delete_managed_network(db: &dyn RuleStore, id: i64) -> Result<()> {
    delete_managed_network_reservations_by_managed_network_id(db, id)?;
    db.exec("DELETE FROM managed_networks WHERE id = ?", &[&id])?;
    Ok(())
}

/// Go `GetManagedNetworks`.
pub fn get_managed_networks(db: &dyn RuleStore) -> Result<Vec<ManagedNetwork>> {
    query_managed_networks(db, &format!("SELECT {MANAGED_NETWORK_COLUMNS} FROM managed_networks"), &[])
}

/// Go `GetEnabledManagedNetworks`.
pub fn get_enabled_managed_networks(db: &dyn RuleStore) -> Result<Vec<ManagedNetwork>> {
    query_managed_networks(
        db,
        &format!("SELECT {MANAGED_NETWORK_COLUMNS} FROM managed_networks WHERE enabled = 1"),
        &[],
    )
}

/// Go `GetManagedNetworksByIDs` (one query, no chunking).
pub fn get_managed_networks_by_ids(db: &dyn RuleStore, ids: &[i64]) -> Result<Vec<ManagedNetwork>> {
    let normalized = normalize_positive_int64_values(ids);
    if normalized.is_empty() {
        return Ok(Vec::new());
    }
    let query = format!(
        "SELECT {MANAGED_NETWORK_COLUMNS} FROM managed_networks WHERE id IN ({})",
        db_sql_placeholders(normalized.len())
    );
    query_managed_networks(db, &query, &db_int64_args(&normalized))
}

fn query_managed_networks(db: &dyn RuleStore, query: &str, args: &[Value]) -> Result<Vec<ManagedNetwork>> {
    query_rows(db, query, &arg_refs(args), scan_managed_network)
}

/// Go `GetManagedNetwork`; a missing id is `ErrNoRows`.
pub fn get_managed_network(db: &dyn RuleStore, id: i64) -> Result<ManagedNetwork> {
    query_row(
        db,
        &format!("SELECT {MANAGED_NETWORK_COLUMNS} FROM managed_networks WHERE id = ?"),
        &[&id],
        scan_managed_network,
    )
}

/// Go `SetManagedNetworkEnabled`.
pub fn set_managed_network_enabled(db: &dyn RuleStore, id: i64, enabled: bool) -> Result<()> {
    db.exec("UPDATE managed_networks SET enabled=? WHERE id=?", &[&bool_to_int(enabled), &id])?;
    Ok(())
}

const MANAGED_NETWORK_RESERVATION_COLUMNS: &str = "id, managed_network_id, mac_address, ipv4_address, remark";

fn scan_managed_network_reservation(row: &GoRow<'_>) -> Result<ManagedNetworkReservation> {
    Ok(ManagedNetworkReservation {
        id: row.int64(0)?,
        managed_network_id: row.int64(1)?,
        mac_address: row.string(2)?,
        ipv4_address: row.string(3)?,
        remark: row.string(4)?,
    })
}

/// Go `AddManagedNetworkReservation`; returns the new id.
pub fn add_managed_network_reservation(db: &dyn RuleStore, item: &ManagedNetworkReservation) -> Result<i64> {
    let res = db.exec(
        "INSERT INTO managed_network_reservations (managed_network_id, mac_address, ipv4_address, remark)
		 VALUES (?, ?, ?, ?)",
        &[&item.managed_network_id, &item.mac_address, &item.ipv4_address, &item.remark],
    )?;
    Ok(res.last_insert_id)
}

/// Go `UpdateManagedNetworkReservation`.
pub fn update_managed_network_reservation(db: &dyn RuleStore, item: &ManagedNetworkReservation) -> Result<()> {
    db.exec(
        "UPDATE managed_network_reservations
		 SET managed_network_id=?, mac_address=?, ipv4_address=?, remark=?
		 WHERE id=?",
        &[
            &item.managed_network_id,
            &item.mac_address,
            &item.ipv4_address,
            &item.remark,
            &item.id,
        ],
    )?;
    Ok(())
}

/// Go `DeleteManagedNetworkReservation`.
pub fn delete_managed_network_reservation(db: &dyn RuleStore, id: i64) -> Result<()> {
    db.exec("DELETE FROM managed_network_reservations WHERE id = ?", &[&id])?;
    Ok(())
}

/// Go `DeleteManagedNetworkReservationsByManagedNetworkID`.
pub fn delete_managed_network_reservations_by_managed_network_id(
    db: &dyn RuleStore,
    managed_network_id: i64,
) -> Result<()> {
    db.exec(
        "DELETE FROM managed_network_reservations WHERE managed_network_id = ?",
        &[&managed_network_id],
    )?;
    Ok(())
}

/// Go `GetManagedNetworkReservations`.
pub fn get_managed_network_reservations(db: &dyn RuleStore) -> Result<Vec<ManagedNetworkReservation>> {
    query_rows(
        db,
        &format!("SELECT {MANAGED_NETWORK_RESERVATION_COLUMNS} FROM managed_network_reservations"),
        &[],
        scan_managed_network_reservation,
    )
}

/// Go `GetManagedNetworkReservationsByManagedNetworkIDs` (one query).
pub fn get_managed_network_reservations_by_managed_network_ids(
    db: &dyn RuleStore,
    managed_network_ids: &[i64],
) -> Result<Vec<ManagedNetworkReservation>> {
    let normalized = normalize_positive_int64_values(managed_network_ids);
    if normalized.is_empty() {
        return Ok(Vec::new());
    }
    let query = format!(
        "SELECT {MANAGED_NETWORK_RESERVATION_COLUMNS} FROM managed_network_reservations WHERE managed_network_id IN ({})",
        db_sql_placeholders(normalized.len())
    );
    let args = db_int64_args(&normalized);
    query_rows(db, &query, &arg_refs(&args), scan_managed_network_reservation)
}

/// Go `GetManagedNetworkReservationCounts`: reservations per positive
/// network id.
pub fn get_managed_network_reservation_counts(db: &dyn RuleStore) -> Result<BTreeMap<i64, i64>> {
    let mut out = BTreeMap::new();
    db.query(
        "SELECT managed_network_id, COUNT(*) FROM managed_network_reservations WHERE managed_network_id > 0 GROUP BY managed_network_id",
        &[],
        &mut |row| {
            let managed_network_id = row.int64(0)?;
            let count = row.int(1)?;
            if managed_network_id > 0 {
                out.insert(managed_network_id, count);
            }
            Ok(true)
        },
    )?;
    Ok(out)
}

/// Go `GetManagedNetworkReservationsByManagedNetworkID`.
pub fn get_managed_network_reservations_by_managed_network_id(
    db: &dyn RuleStore,
    managed_network_id: i64,
) -> Result<Vec<ManagedNetworkReservation>> {
    query_rows(
        db,
        &format!(
            "SELECT {MANAGED_NETWORK_RESERVATION_COLUMNS} FROM managed_network_reservations WHERE managed_network_id = ?"
        ),
        &[&managed_network_id],
        scan_managed_network_reservation,
    )
}

/// Go `GetManagedNetworkReservation`; a missing id is `ErrNoRows`.
pub fn get_managed_network_reservation(db: &dyn RuleStore, id: i64) -> Result<ManagedNetworkReservation> {
    query_row(
        db,
        &format!("SELECT {MANAGED_NETWORK_RESERVATION_COLUMNS} FROM managed_network_reservations WHERE id = ?"),
        &[&id],
        scan_managed_network_reservation,
    )
}
