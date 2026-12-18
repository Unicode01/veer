//! Port of internal/app/db.go: the app's typed wrappers over internal/store
//! (veer-store). Every function blocks (a write can wait up to the 5 s busy
//! timeout); call them from async code through `spawn_blocking`.
//!
//! Go returns `(*T, error)` from the single-row lookups; here they return
//! `Result<T>` and a missing row stays `ErrNoRows` (check it with
//! `veer_store::is_no_rows`). Go's `map[int64]T` results are `BTreeMap`s.

use std::collections::BTreeMap;

use anyhow::Result;
use veer_store::{self as store, Db};

pub use veer_store::ConstraintIndexDefinition as DbConstraintIndexDefinition;
pub use veer_store::RuleStore as SqlRuleStore;
pub use veer_store::{SCHEMA, SCHEMA_CONSTRAINT_INDEXES, SCHEMA_INDEXES};

use crate::api::RuleFilter;
use crate::dataplane::normalize_rule_engine_preference;
use crate::edition;
use crate::model::{EgressNAT, IPv6Assignment, ManagedNetwork, ManagedNetworkReservation, PortRange, Rule, Site};
use pending::{
    hydrate_ipv6_assignment_compatibility_fields, normalize_egress_nat_protocol, normalize_egress_nat_type,
    normalize_managed_network,
};

pub const DB_BUSY_TIMEOUT_MILLIS: i64 = 5000;
pub const DB_TX_LOCK_MODE: &str = "immediate";
pub const DB_BY_ID_QUERY_CHUNK_SIZE: usize = 500;
pub const DB_CONSTRAINT_INDEX_SITES_HTTP_DOMAIN_ENABLED: &str = store::CONSTRAINT_INDEX_SITES_HTTP_DOMAIN_ENABLED;
pub const DB_CONSTRAINT_INDEX_SITES_HTTPS_DOMAIN_ENABLED: &str = store::CONSTRAINT_INDEX_SITES_HTTPS_DOMAIN_ENABLED;
pub const DB_CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_MAC: &str =
    store::CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_MAC;
pub const DB_CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_IPV4: &str =
    store::CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_IPV4;

pub fn init_db(path: &str) -> Result<Db> {
    store::init_db(path)
}

#[cfg(feature = "store-sqlite")]
pub fn ensure_table(db: &Db, table: &str, columns: &[(&str, &str)]) -> Result<()> {
    store::ensure_table(db, table, columns)
}

#[cfg(feature = "store-sqlite")]
pub fn ensure_constraint_indexes(db: &Db, indexes: &[DbConstraintIndexDefinition]) -> Result<()> {
    store::ensure_constraint_indexes(db, indexes)
}

pub fn db_index_exists(db: &Db, name: &str) -> Result<bool> {
    store::db_index_exists(db, name)
}

pub fn sqlite_unique_constraint_index_name(err: &anyhow::Error) -> String {
    store::sqlite_unique_constraint_index_name(err)
}

// ---- conversions between the app types and the store's ----

pub fn to_store_rule(r: &Rule) -> store::Rule {
    store::Rule {
        id: r.id,
        in_interface: r.in_interface.clone(),
        in_ip: r.in_ip.clone(),
        in_port: r.in_port,
        out_interface: r.out_interface.clone(),
        out_ip: r.out_ip.clone(),
        out_source_ip: r.out_source_ip.clone(),
        out_port: r.out_port,
        protocol: r.protocol.clone(),
        remark: r.remark.clone(),
        tag: r.tag.clone(),
        enabled: r.enabled,
        transparent: r.transparent,
        engine_preference: normalize_rule_engine_preference(&r.engine_preference),
    }
}

pub fn from_store_rule(item: store::Rule) -> Rule {
    Rule {
        id: item.id,
        in_interface: item.in_interface,
        in_ip: item.in_ip,
        in_port: item.in_port,
        out_interface: item.out_interface,
        out_ip: item.out_ip,
        out_source_ip: item.out_source_ip,
        out_port: item.out_port,
        protocol: item.protocol,
        remark: item.remark,
        tag: item.tag,
        enabled: item.enabled,
        transparent: item.transparent,
        engine_preference: normalize_rule_engine_preference(&item.engine_preference),
        ..Default::default()
    }
}

pub fn from_store_rule_slice(items: Vec<store::Rule>) -> Vec<Rule> {
    items.into_iter().map(from_store_rule).collect()
}

pub fn from_store_rule_map(items: BTreeMap<i64, store::Rule>) -> BTreeMap<i64, Rule> {
    items.into_iter().map(|(id, item)| (id, from_store_rule(item))).collect()
}

pub fn to_store_site(item: &Site) -> store::Site {
    store::Site {
        id: item.id,
        domain: item.domain.clone(),
        listen_ip: item.listen_ip.clone(),
        listen_iface: item.listen_iface.clone(),
        backend_ip: item.backend_ip.clone(),
        backend_source_ip: item.backend_source_ip.clone(),
        backend_http: item.backend_http,
        backend_https: item.backend_https,
        quic: item.quic,
        tag: item.tag.clone(),
        enabled: item.enabled,
        transparent: item.transparent,
    }
}

pub fn from_store_site(item: store::Site) -> Site {
    Site {
        id: item.id,
        domain: item.domain,
        listen_ip: item.listen_ip,
        listen_iface: item.listen_iface,
        backend_ip: item.backend_ip,
        backend_source_ip: item.backend_source_ip,
        backend_http: item.backend_http,
        backend_https: item.backend_https,
        quic: item.quic,
        tag: item.tag,
        enabled: item.enabled,
        transparent: item.transparent,
    }
}

pub fn from_store_site_slice(items: Vec<store::Site>) -> Vec<Site> {
    items.into_iter().map(from_store_site).collect()
}

pub fn to_store_port_range(item: &PortRange) -> store::PortRange {
    store::PortRange {
        id: item.id,
        in_interface: item.in_interface.clone(),
        in_ip: item.in_ip.clone(),
        start_port: item.start_port,
        end_port: item.end_port,
        out_interface: item.out_interface.clone(),
        out_ip: item.out_ip.clone(),
        out_source_ip: item.out_source_ip.clone(),
        out_start_port: item.out_start_port,
        protocol: item.protocol.clone(),
        remark: item.remark.clone(),
        tag: item.tag.clone(),
        enabled: item.enabled,
        transparent: item.transparent,
    }
}

pub fn from_store_port_range(item: store::PortRange) -> PortRange {
    PortRange {
        id: item.id,
        in_interface: item.in_interface,
        in_ip: item.in_ip,
        start_port: item.start_port,
        end_port: item.end_port,
        out_interface: item.out_interface,
        out_ip: item.out_ip,
        out_source_ip: item.out_source_ip,
        out_start_port: item.out_start_port,
        protocol: item.protocol,
        remark: item.remark,
        tag: item.tag,
        enabled: item.enabled,
        transparent: item.transparent,
    }
}

pub fn from_store_port_range_slice(items: Vec<store::PortRange>) -> Vec<PortRange> {
    items.into_iter().map(from_store_port_range).collect()
}

pub fn from_store_port_range_map(items: BTreeMap<i64, store::PortRange>) -> BTreeMap<i64, PortRange> {
    items.into_iter().map(|(id, item)| (id, from_store_port_range(item))).collect()
}

pub fn to_store_egress_nat(item: &EgressNAT) -> store::EgressNAT {
    store::EgressNAT {
        id: item.id,
        parent_interface: item.parent_interface.clone(),
        child_interface: item.child_interface.clone(),
        out_interface: item.out_interface.clone(),
        out_source_ip: item.out_source_ip.clone(),
        protocol: normalize_egress_nat_protocol(&item.protocol),
        nat_type: normalize_egress_nat_type(&item.nat_type),
        enabled: item.enabled,
    }
}

pub fn from_store_egress_nat(item: store::EgressNAT) -> EgressNAT {
    EgressNAT {
        id: item.id,
        parent_interface: item.parent_interface,
        child_interface: item.child_interface,
        out_interface: item.out_interface,
        out_source_ip: item.out_source_ip,
        protocol: normalize_egress_nat_protocol(&item.protocol),
        nat_type: normalize_egress_nat_type(&item.nat_type),
        enabled: item.enabled,
        ..Default::default()
    }
}

pub fn from_store_egress_nat_slice(items: Vec<store::EgressNAT>) -> Vec<EgressNAT> {
    items.into_iter().map(from_store_egress_nat).collect()
}

pub fn normalize_protocol_map(values: BTreeMap<i64, String>, normalize: impl Fn(&str) -> String) -> BTreeMap<i64, String> {
    values.into_iter().map(|(id, value)| (id, normalize(&value))).collect()
}

pub fn to_store_ipv6_assignment(item: &IPv6Assignment) -> store::IPv6Assignment {
    let mut item = item.clone();
    hydrate_ipv6_assignment_compatibility_fields(&mut item);
    store::IPv6Assignment {
        id: item.id,
        parent_interface: item.parent_interface,
        target_interface: item.target_interface,
        parent_prefix: item.parent_prefix,
        assigned_prefix: item.assigned_prefix,
        address: item.address,
        prefix_len: item.prefix_len,
        remark: item.remark,
        enabled: item.enabled,
    }
}

pub fn from_store_ipv6_assignment(item: store::IPv6Assignment) -> IPv6Assignment {
    let mut out = IPv6Assignment {
        id: item.id,
        parent_interface: item.parent_interface,
        target_interface: item.target_interface,
        parent_prefix: item.parent_prefix,
        assigned_prefix: item.assigned_prefix,
        address: item.address,
        prefix_len: item.prefix_len,
        remark: item.remark,
        enabled: item.enabled,
        ..Default::default()
    };
    hydrate_ipv6_assignment_compatibility_fields(&mut out);
    out
}

pub fn from_store_ipv6_assignment_slice(items: Vec<store::IPv6Assignment>) -> Vec<IPv6Assignment> {
    items.into_iter().map(from_store_ipv6_assignment).collect()
}

pub fn to_store_managed_network(item: &ManagedNetwork) -> store::ManagedNetwork {
    let item = normalize_managed_network(item.clone());
    store::ManagedNetwork {
        id: item.id,
        name: item.name,
        bridge_mode: item.bridge_mode,
        bridge: item.bridge,
        bridge_mtu: item.bridge_mtu,
        bridge_vlan_aware: item.bridge_vlan_aware,
        uplink_interface: item.uplink_interface,
        ipv4_enabled: item.i_pv4_enabled,
        ipv4_cidr: item.i_pv4_cidr,
        ipv4_gateway: item.i_pv4_gateway,
        ipv4_pool_start: item.i_pv4_pool_start,
        ipv4_pool_end: item.i_pv4_pool_end,
        ipv4_dns_servers: item.i_pv4_dns_servers,
        ipv6_enabled: item.i_pv6_enabled,
        ipv6_parent_interface: item.i_pv6_parent_interface,
        ipv6_parent_prefix: item.i_pv6_parent_prefix,
        ipv6_assignment_mode: item.i_pv6_assignment_mode,
        auto_egress_nat: item.auto_egress_nat,
        remark: item.remark,
        enabled: item.enabled,
    }
}

pub fn from_store_managed_network(item: store::ManagedNetwork) -> ManagedNetwork {
    normalize_managed_network(ManagedNetwork {
        id: item.id,
        name: item.name,
        bridge_mode: item.bridge_mode,
        bridge: item.bridge,
        bridge_mtu: item.bridge_mtu,
        bridge_vlan_aware: item.bridge_vlan_aware,
        uplink_interface: item.uplink_interface,
        i_pv4_enabled: item.ipv4_enabled,
        i_pv4_cidr: item.ipv4_cidr,
        i_pv4_gateway: item.ipv4_gateway,
        i_pv4_pool_start: item.ipv4_pool_start,
        i_pv4_pool_end: item.ipv4_pool_end,
        i_pv4_dns_servers: item.ipv4_dns_servers,
        i_pv6_enabled: item.ipv6_enabled,
        i_pv6_parent_interface: item.ipv6_parent_interface,
        i_pv6_parent_prefix: item.ipv6_parent_prefix,
        i_pv6_assignment_mode: item.ipv6_assignment_mode,
        auto_egress_nat: item.auto_egress_nat,
        remark: item.remark,
        enabled: item.enabled,
        ..Default::default()
    })
}

pub fn from_store_managed_network_slice(items: Vec<store::ManagedNetwork>) -> Vec<ManagedNetwork> {
    items.into_iter().map(from_store_managed_network).collect()
}

pub fn to_store_managed_network_reservation(item: &ManagedNetworkReservation) -> store::ManagedNetworkReservation {
    store::ManagedNetworkReservation {
        id: item.id,
        managed_network_id: item.managed_network_id,
        mac_address: item.mac_address.clone(),
        ipv4_address: item.i_pv4_address.clone(),
        remark: item.remark.clone(),
    }
}

pub fn from_store_managed_network_reservation(item: store::ManagedNetworkReservation) -> ManagedNetworkReservation {
    ManagedNetworkReservation {
        id: item.id,
        managed_network_id: item.managed_network_id,
        mac_address: item.mac_address,
        i_pv4_address: item.ipv4_address,
        remark: item.remark,
    }
}

pub fn from_store_managed_network_reservation_slice(items: Vec<store::ManagedNetworkReservation>) -> Vec<ManagedNetworkReservation> {
    items.into_iter().map(from_store_managed_network_reservation).collect()
}

// ---- rules ----

pub fn db_add_rule(db: &dyn SqlRuleStore, r: &Rule) -> Result<i64> {
    store::add_rule(db, &to_store_rule(r))
}

pub fn db_update_rule(db: &dyn SqlRuleStore, r: &Rule) -> Result<()> {
    store::update_rule(db, &to_store_rule(r))
}

pub fn db_delete_rule(db: &dyn SqlRuleStore, id: i64) -> Result<()> {
    store::delete_rule(db, id)
}

pub fn db_get_rules(db: &dyn SqlRuleStore) -> Result<Vec<Rule>> {
    Ok(from_store_rule_slice(store::get_rules(db)?))
}

pub fn db_get_enabled_rules(db: &dyn SqlRuleStore) -> Result<Vec<Rule>> {
    Ok(from_store_rule_slice(store::get_enabled_rules(db)?))
}

pub fn db_get_rules_by_ids(db: &dyn SqlRuleStore, ids: &[i64]) -> Result<Vec<Rule>> {
    Ok(from_store_rule_slice(store::get_rules_by_ids(db, ids)?))
}

/// Go `dbGetRulesFiltered`. Go copies api.go's `ruleFilter` field by field
/// into `store.RuleFilter`; the two are the same type here.
pub fn db_get_rules_filtered(db: &dyn SqlRuleStore, filters: &RuleFilter) -> Result<Vec<Rule>> {
    Ok(from_store_rule_slice(store::get_rules_filtered(db, filters)?))
}

pub fn db_get_enabled_rules_by_ids(db: &dyn SqlRuleStore, ids: &[i64]) -> Result<Vec<Rule>> {
    Ok(from_store_rule_slice(store::get_enabled_rules_by_ids(db, ids)?))
}

pub fn db_get_rule(db: &dyn SqlRuleStore, id: i64) -> Result<Rule> {
    Ok(from_store_rule(store::get_rule(db, id)?))
}

pub fn db_get_rule_meta_by_ids(db: &dyn SqlRuleStore, ids: &[i64]) -> Result<BTreeMap<i64, Rule>> {
    Ok(from_store_rule_map(store::get_rule_meta_by_ids(db, ids)?))
}

pub fn db_get_rule_protocol_map_by_ids(db: &dyn SqlRuleStore, ids: &[i64]) -> Result<BTreeMap<i64, String>> {
    store::get_rule_protocol_map_by_ids(db, ids)
}

// ---- sites ----

pub fn db_add_site(db: &dyn SqlRuleStore, s: &Site) -> Result<i64> {
    store::add_site(db, &to_store_site(s))
}

pub fn db_update_site(db: &dyn SqlRuleStore, s: &Site) -> Result<()> {
    store::update_site(db, &to_store_site(s))
}

pub fn db_delete_site(db: &dyn SqlRuleStore, id: i64) -> Result<()> {
    store::delete_site(db, id)
}

// A build without the sites reads none: what a full build stored stays in the
// database, but takes no ports from the rules and starts no proxy.

pub fn db_get_sites(db: &dyn SqlRuleStore) -> Result<Vec<Site>> {
    if !edition::SITES {
        return Ok(Vec::new());
    }
    Ok(from_store_site_slice(store::get_sites(db)?))
}

pub fn db_get_enabled_sites(db: &dyn SqlRuleStore) -> Result<Vec<Site>> {
    if !edition::SITES {
        return Ok(Vec::new());
    }
    Ok(from_store_site_slice(store::get_enabled_sites(db)?))
}

pub fn db_count_enabled_sites(db: &dyn SqlRuleStore) -> Result<i64> {
    if !edition::SITES {
        return Ok(0);
    }
    db_count_stored_enabled_sites(db)
}

/// The enabled sites in the database, served by this build or not.
pub fn db_count_stored_enabled_sites(db: &dyn SqlRuleStore) -> Result<i64> {
    store::count_enabled_sites(db)
}

pub fn db_get_site(db: &dyn SqlRuleStore, id: i64) -> Result<Site> {
    Ok(from_store_site(store::get_site(db, id)?))
}

// ---- port ranges ----

pub fn db_add_range(db: &dyn SqlRuleStore, r: &PortRange) -> Result<i64> {
    store::add_range(db, &to_store_port_range(r))
}

pub fn db_update_range(db: &dyn SqlRuleStore, r: &PortRange) -> Result<()> {
    store::update_range(db, &to_store_port_range(r))
}

pub fn db_delete_range(db: &dyn SqlRuleStore, id: i64) -> Result<()> {
    store::delete_range(db, id)
}

pub fn db_get_ranges(db: &dyn SqlRuleStore) -> Result<Vec<PortRange>> {
    Ok(from_store_port_range_slice(store::get_ranges(db)?))
}

pub fn db_get_enabled_ranges(db: &dyn SqlRuleStore) -> Result<Vec<PortRange>> {
    Ok(from_store_port_range_slice(store::get_enabled_ranges(db)?))
}

pub fn db_get_enabled_ranges_by_ids(db: &dyn SqlRuleStore, ids: &[i64]) -> Result<Vec<PortRange>> {
    Ok(from_store_port_range_slice(store::get_enabled_ranges_by_ids(db, ids)?))
}

pub fn db_get_range(db: &dyn SqlRuleStore, id: i64) -> Result<PortRange> {
    Ok(from_store_port_range(store::get_range(db, id)?))
}

pub fn db_get_range_meta_by_ids(db: &dyn SqlRuleStore, ids: &[i64]) -> Result<BTreeMap<i64, PortRange>> {
    Ok(from_store_port_range_map(store::get_range_meta_by_ids(db, ids)?))
}

pub fn db_get_range_protocol_map_by_ids(db: &dyn SqlRuleStore, ids: &[i64]) -> Result<BTreeMap<i64, String>> {
    store::get_range_protocol_map_by_ids(db, ids)
}

// ---- egress NAT ----

pub fn db_add_egress_nat(db: &dyn SqlRuleStore, item: &EgressNAT) -> Result<i64> {
    store::add_egress_nat(db, &to_store_egress_nat(item))
}

pub fn db_update_egress_nat(db: &dyn SqlRuleStore, item: &EgressNAT) -> Result<()> {
    store::update_egress_nat(db, &to_store_egress_nat(item))
}

pub fn db_delete_egress_nat(db: &dyn SqlRuleStore, id: i64) -> Result<()> {
    store::delete_egress_nat(db, id)
}

pub fn db_get_egress_nats(db: &dyn SqlRuleStore) -> Result<Vec<EgressNAT>> {
    Ok(from_store_egress_nat_slice(store::get_egress_nats(db)?))
}

pub fn db_get_enabled_egress_nats(db: &dyn SqlRuleStore) -> Result<Vec<EgressNAT>> {
    Ok(from_store_egress_nat_slice(store::get_enabled_egress_nats(db)?))
}

pub fn db_get_egress_nats_by_ids(db: &dyn SqlRuleStore, ids: &[i64]) -> Result<Vec<EgressNAT>> {
    Ok(from_store_egress_nat_slice(store::get_egress_nats_by_ids(db, ids)?))
}

pub fn db_get_egress_nat(db: &dyn SqlRuleStore, id: i64) -> Result<EgressNAT> {
    Ok(from_store_egress_nat(store::get_egress_nat(db, id)?))
}

pub fn db_get_egress_nat_protocol_map_by_ids(db: &dyn SqlRuleStore, ids: &[i64]) -> Result<BTreeMap<i64, String>> {
    let values = store::get_egress_nat_protocol_map_by_ids(db, ids)?;
    Ok(normalize_protocol_map(values, normalize_egress_nat_protocol))
}

// ---- enabled flags ----

pub fn db_set_egress_nat_enabled(db: &dyn SqlRuleStore, id: i64, enabled: bool) -> Result<()> {
    store::set_egress_nat_enabled(db, id, enabled)
}

pub fn db_set_rule_enabled(db: &dyn SqlRuleStore, id: i64, enabled: bool) -> Result<()> {
    store::set_rule_enabled(db, id, enabled)
}

pub fn db_set_site_enabled(db: &dyn SqlRuleStore, id: i64, enabled: bool) -> Result<()> {
    store::set_site_enabled(db, id, enabled)
}

pub fn db_set_range_enabled(db: &dyn SqlRuleStore, id: i64, enabled: bool) -> Result<()> {
    store::set_range_enabled(db, id, enabled)
}

pub fn db_set_managed_network_enabled(db: &dyn SqlRuleStore, id: i64, enabled: bool) -> Result<()> {
    store::set_managed_network_enabled(db, id, enabled)
}

// ---- IPv6 assignments ----

pub fn db_add_ipv6_assignment(db: &dyn SqlRuleStore, item: &IPv6Assignment) -> Result<i64> {
    store::add_ipv6_assignment(db, &to_store_ipv6_assignment(item))
}

pub fn db_update_ipv6_assignment(db: &dyn SqlRuleStore, item: &IPv6Assignment) -> Result<()> {
    store::update_ipv6_assignment(db, &to_store_ipv6_assignment(item))
}

pub fn db_delete_ipv6_assignment(db: &dyn SqlRuleStore, id: i64) -> Result<()> {
    store::delete_ipv6_assignment(db, id)
}

pub fn db_get_ipv6_assignments(db: &dyn SqlRuleStore) -> Result<Vec<IPv6Assignment>> {
    Ok(from_store_ipv6_assignment_slice(store::get_ipv6_assignments(db)?))
}

pub fn db_get_enabled_ipv6_assignments(db: &dyn SqlRuleStore) -> Result<Vec<IPv6Assignment>> {
    Ok(from_store_ipv6_assignment_slice(store::get_enabled_ipv6_assignments(db)?))
}

pub fn db_get_ipv6_assignment(db: &dyn SqlRuleStore, id: i64) -> Result<IPv6Assignment> {
    Ok(from_store_ipv6_assignment(store::get_ipv6_assignment(db, id)?))
}

// ---- managed networks ----

pub fn db_add_managed_network(db: &dyn SqlRuleStore, item: &ManagedNetwork) -> Result<i64> {
    store::add_managed_network(db, &to_store_managed_network(item))
}

pub fn db_update_managed_network(db: &dyn SqlRuleStore, item: &ManagedNetwork) -> Result<()> {
    store::update_managed_network(db, &to_store_managed_network(item))
}

pub fn db_delete_managed_network(db: &dyn SqlRuleStore, id: i64) -> Result<()> {
    store::delete_managed_network(db, id)
}

pub fn db_get_managed_networks(db: &dyn SqlRuleStore) -> Result<Vec<ManagedNetwork>> {
    Ok(from_store_managed_network_slice(store::get_managed_networks(db)?))
}

pub fn db_get_enabled_managed_networks(db: &dyn SqlRuleStore) -> Result<Vec<ManagedNetwork>> {
    Ok(from_store_managed_network_slice(store::get_enabled_managed_networks(db)?))
}

pub fn db_get_managed_networks_by_ids(db: &dyn SqlRuleStore, ids: &[i64]) -> Result<Vec<ManagedNetwork>> {
    Ok(from_store_managed_network_slice(store::get_managed_networks_by_ids(db, ids)?))
}

pub fn db_get_managed_network(db: &dyn SqlRuleStore, id: i64) -> Result<ManagedNetwork> {
    Ok(from_store_managed_network(store::get_managed_network(db, id)?))
}

// ---- managed network reservations ----

pub fn db_add_managed_network_reservation(db: &dyn SqlRuleStore, item: &ManagedNetworkReservation) -> Result<i64> {
    store::add_managed_network_reservation(db, &to_store_managed_network_reservation(item))
}

pub fn db_update_managed_network_reservation(db: &dyn SqlRuleStore, item: &ManagedNetworkReservation) -> Result<()> {
    store::update_managed_network_reservation(db, &to_store_managed_network_reservation(item))
}

pub fn db_delete_managed_network_reservation(db: &dyn SqlRuleStore, id: i64) -> Result<()> {
    store::delete_managed_network_reservation(db, id)
}

pub fn db_get_managed_network_reservations(db: &dyn SqlRuleStore) -> Result<Vec<ManagedNetworkReservation>> {
    Ok(from_store_managed_network_reservation_slice(store::get_managed_network_reservations(db)?))
}

pub fn db_get_managed_network_reservations_by_managed_network_ids(
    db: &dyn SqlRuleStore,
    managed_network_ids: &[i64],
) -> Result<Vec<ManagedNetworkReservation>> {
    Ok(from_store_managed_network_reservation_slice(store::get_managed_network_reservations_by_managed_network_ids(
        db,
        managed_network_ids,
    )?))
}

pub fn db_get_managed_network_reservation_counts(db: &dyn SqlRuleStore) -> Result<BTreeMap<i64, i64>> {
    store::get_managed_network_reservation_counts(db)
}

pub fn db_get_managed_network_reservations_by_managed_network_id(
    db: &dyn SqlRuleStore,
    managed_network_id: i64,
) -> Result<Vec<ManagedNetworkReservation>> {
    Ok(from_store_managed_network_reservation_slice(store::get_managed_network_reservations_by_managed_network_id(
        db,
        managed_network_id,
    )?))
}

pub fn db_get_managed_network_reservation(db: &dyn SqlRuleStore, id: i64) -> Result<ManagedNetworkReservation> {
    Ok(from_store_managed_network_reservation(store::get_managed_network_reservation(db, id)?))
}

/// Functions of later groups this module calls; the coordinator replaces
/// these stubs with the real ports at merge.
pub(crate) mod pending {
    pub use crate::egress_nat::{normalize_egress_nat_protocol, normalize_egress_nat_type};
    pub use crate::ipv6_assignment::hydrate_ipv6_assignment_compatibility_fields;
    /// api_managed_networks.go `normalizeManagedNetwork`.
    pub use crate::api::managed_networks::normalize_managed_network;
}

/// Go's `openTestDB` (rule_source_ip_test.go) for the crate's unit tests:
/// `initDB` on a file in a directory removed when the guard drops.
#[cfg(test)]
pub(crate) mod test_support {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use veer_store::Db;

    /// A directory removed when dropped, like Go's `t.TempDir()`.
    pub struct TempDir(pub PathBuf);

    impl TempDir {
        pub fn new() -> TempDir {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or_default();
            let dir = std::env::temp_dir().join(format!("veer-app-test-{}-{nanos}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            TempDir(dir)
        }

        pub fn join(&self, name: &str) -> String {
            self.0.join(name).to_string_lossy().into_owned()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
            // A plugins directory's package and binary state lives next to
            // it (`<dir>.veer-state`), outside the directory: it goes too.
            let mut state = self.0.clone().into_os_string();
            state.push(crate::plugin_package_types::PLUGIN_PACKAGE_STATE_SUFFIX);
            let _ = std::fs::remove_dir_all(state);
        }
    }

    /// The database and the directory holding it; keep both alive.
    pub struct TestDb {
        pub db: Db,
        _dir: TempDir,
    }

    impl std::ops::Deref for TestDb {
        type Target = Db;
        fn deref(&self) -> &Db {
            &self.db
        }
    }

    impl Drop for TestDb {
        fn drop(&mut self) {
            let _ = self.db.close();
        }
    }

    pub fn open_test_db() -> TestDb {
        let dir = TempDir::new();
        let db = super::init_db(&dir.join("forward-test.db")).expect("init db");
        TestDb { db, _dir: dir }
    }
}

#[cfg(test)]
mod tests {
    //! Ports of db_query_test.go and db_constraints_test.go. The two
    //! constraint-issue tests (siteConstraintIssuesFromDBError,
    //! managedNetworkReservationConstraintIssuesFromDBError) and
    //! TestHandleListRulesCombinesDBAndRuntimeFilters test API code and move
    //! with it (groups 3d-2/3d-3).

    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use veer_store::{ExecResult, GoRow, RuleStore};

    use super::test_support::open_test_db;
    use super::*;

    /// Go `countingRuleStore`: counts successful queries.
    struct CountingRuleStore<'a> {
        db: &'a Db,
        query_calls: AtomicUsize,
    }

    impl RuleStore for CountingRuleStore<'_> {
        fn exec(&self, query: &str, args: &[&dyn ToSql]) -> Result<ExecResult> {
            self.db.exec(query, args)
        }

        fn query(
            &self,
            query: &str,
            args: &[&dyn ToSql],
            each: &mut dyn FnMut(&GoRow<'_>) -> Result<bool>,
        ) -> Result<()> {
            let result = self.db.query(query, args, each);
            if result.is_ok() {
                self.query_calls.fetch_add(1, Ordering::SeqCst);
            }
            result
        }
    }

    use veer_store::ToSql;

    fn index_names(db: &Db) -> BTreeSet<String> {
        let mut got = BTreeSet::new();
        db.query("SELECT name FROM sqlite_master WHERE type = 'index'", &[], &mut |row| {
            got.insert(row.string(0)?);
            Ok(true)
        })
        .expect("query indexes");
        got
    }

    #[test]
    fn init_db_creates_all_defined_indexes() {
        let db = open_test_db();
        let got = index_names(&db);
        for index in SCHEMA_INDEXES {
            assert!(got.contains(index.name), "missing index {:?}", index.name);
        }
    }

    #[test]
    fn init_db_creates_constraint_indexes_on_clean_database() {
        let db = open_test_db();
        let got = index_names(&db);
        for index in SCHEMA_CONSTRAINT_INDEXES {
            assert!(got.contains(index.name), "missing constraint index {:?}", index.name);
        }
    }

    #[cfg(feature = "store-sqlite")]
    #[test]
    fn ensure_constraint_indexes_skips_dirty_duplicate_data() {
        // Go openSchemaOnlyTestDB: the tables without any index.
        let dir = super::test_support::TempDir::new();
        let db = Db::open(&(dir.join("forward-schema-only.db") + "?_pragma=journal_mode(WAL)"));
        for (table, cols) in SCHEMA {
            ensure_table(&db, table, cols).unwrap_or_else(|e| panic!("ensureTable({table}) error = {e:#}"));
        }

        db.exec("INSERT INTO sites(domain, enabled, backend_http) VALUES ('Example.com', 1, 8080), ('example.com', 1, 8081)", &[])
            .expect("seed duplicate sites");
        db.exec(
            "INSERT INTO managed_network_reservations(managed_network_id, mac_address, ipv4_address) VALUES (1, 'AA:BB:CC:DD:EE:FF', '192.0.2.10'), (1, 'aa:bb:cc:dd:ee:ff', '192.0.2.11')",
            &[],
        )
        .expect("seed duplicate reservations");

        ensure_constraint_indexes(&db, SCHEMA_CONSTRAINT_INDEXES).expect("ensureConstraintIndexes()");

        assert!(!db_index_exists(&db, DB_CONSTRAINT_INDEX_SITES_HTTP_DOMAIN_ENABLED).unwrap(), "HTTP domain index must be skipped");
        assert!(
            !db_index_exists(&db, DB_CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_MAC).unwrap(),
            "reservation MAC index must be skipped"
        );
        assert!(db_index_exists(&db, DB_CONSTRAINT_INDEX_SITES_HTTPS_DOMAIN_ENABLED).unwrap(), "HTTPS domain index must exist");
        assert!(
            db_index_exists(&db, DB_CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_IPV4).unwrap(),
            "reservation IPv4 index must exist"
        );
        let _ = db.close();
    }

    /// The first half of TestSiteConstraintIssuesFromDBErrorMapsUniqueIndexConflict:
    /// the unique index rejects a second enabled site for the same domain and
    /// names itself in the error.
    #[test]
    fn site_unique_index_rejects_duplicate_domain() {
        let db = open_test_db();
        let site = |ip: &str, port: i64, domain: &str| Site {
            domain: domain.into(),
            listen_ip: "0.0.0.0".into(),
            backend_ip: ip.into(),
            backend_http: port,
            enabled: true,
            ..Default::default()
        };
        db_add_site(&*db, &site("192.0.2.10", 8080, "Example.com")).expect("seed site");
        let tx = db.begin().expect("db.Begin()");
        let err = db_add_site(&tx, &site("192.0.2.11", 8081, "example.com")).expect_err("want unique constraint failure");
        assert_eq!(sqlite_unique_constraint_index_name(&err), DB_CONSTRAINT_INDEX_SITES_HTTP_DOMAIN_ENABLED);
    }

    #[test]
    fn db_get_rules_filtered_applies_exact_sql_filters() {
        let db = open_test_db();
        let base = |protocol: &str, enabled: bool| Rule {
            in_interface: "wan0".into(),
            in_ip: "198.51.100.10".into(),
            in_port: 443,
            out_interface: "lan0".into(),
            out_ip: "203.0.113.10".into(),
            out_source_ip: "203.0.113.1".into(),
            out_port: 8443,
            protocol: protocol.into(),
            tag: "prod".into(),
            enabled,
            ..Default::default()
        };
        let mut matching = base("TCP", true);
        matching.remark = "primary".into();
        let match_id = db_add_rule(&*db, &matching).expect("add matching rule");
        let others = [
            base("udp", true),
            base("tcp", false),
            Rule {
                in_interface: "wan1".into(),
                in_ip: "198.51.100.11".into(),
                in_port: 80,
                out_interface: "lan1".into(),
                out_ip: "203.0.113.11".into(),
                out_source_ip: "203.0.113.2".into(),
                out_port: 8080,
                protocol: "tcp".into(),
                tag: "stage".into(),
                enabled: true,
                transparent: true,
                ..Default::default()
            },
        ];
        for rule in &others {
            db_add_rule(&*db, rule).expect("add non-matching rule");
        }

        let rules = db_get_rules_filtered(
            &*db,
            &RuleFilter {
                ids: [match_id].into(),
                tags: ["prod".to_string()].into(),
                protocols: ["tcp".to_string()].into(),
                enabled: Some(true),
                transparent: Some(false),
                in_interface: "wan0".into(),
                out_interface: "lan0".into(),
                in_ip: "198.51.100.10".into(),
                out_ip: "203.0.113.10".into(),
                out_source_ip: "203.0.113.1".into(),
                in_port: 443,
                out_port: 8443,
                ..Default::default()
            },
        )
        .expect("dbGetRulesFiltered()");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, match_id);
    }

    fn add_rules(db: &Db, n: usize, in_ip: &str, in_base: i64, out_ip: &str, out_base: i64, protocol: &str, remark: &str) -> Vec<i64> {
        (0..n)
            .map(|i| {
                let rule = Rule {
                    in_ip: in_ip.into(),
                    in_port: in_base + i as i64,
                    out_ip: out_ip.into(),
                    out_port: out_base + i as i64,
                    protocol: protocol.into(),
                    remark: remark.into(),
                    enabled: true,
                    ..Default::default()
                };
                db_add_rule(db, &rule).unwrap_or_else(|e| panic!("add rule {i}: {e:#}"))
            })
            .collect()
    }

    #[test]
    fn db_get_rule_protocol_map_by_ids_batches_large_input() {
        let db = open_test_db();
        let ids = add_rules(&db, DB_BY_ID_QUERY_CHUNK_SIZE + 25, "198.51.100.10", 10000, "203.0.113.10", 20000, "tcp", "");
        let counting = CountingRuleStore { db: &db, query_calls: AtomicUsize::new(0) };
        let protocols = db_get_rule_protocol_map_by_ids(&counting, &ids).expect("dbGetRuleProtocolMapByIDs()");
        assert_eq!(protocols.len(), ids.len());
        assert!(counting.query_calls.load(Ordering::SeqCst) >= 2, "want >= 2 queries for a batched lookup");
    }

    #[test]
    fn db_get_rule_meta_by_ids_batches_large_input() {
        let db = open_test_db();
        let ids =
            add_rules(&db, DB_BY_ID_QUERY_CHUNK_SIZE + 25, "198.51.100.20", 11000, "203.0.113.20", 21000, "udp", "batched-meta");
        let counting = CountingRuleStore { db: &db, query_calls: AtomicUsize::new(0) };
        let meta = db_get_rule_meta_by_ids(&counting, &ids).expect("dbGetRuleMetaByIDs()");
        assert_eq!(meta.len(), ids.len());
        assert!(counting.query_calls.load(Ordering::SeqCst) >= 2, "want >= 2 queries for a batched meta lookup");
    }

    #[test]
    fn db_get_egress_nats_by_ids_batches_large_input() {
        let db = open_test_db();
        let ids: Vec<i64> = (0..DB_BY_ID_QUERY_CHUNK_SIZE + 25)
            .map(|i| {
                let item = EgressNAT {
                    parent_interface: "vmbr1".into(),
                    out_interface: "vmbr0".into(),
                    out_source_ip: "198.51.100.30".into(),
                    protocol: "tcp+udp".into(),
                    enabled: true,
                    ..Default::default()
                };
                db_add_egress_nat(&*db, &item).unwrap_or_else(|e| panic!("add egress nat {i}: {e:#}"))
            })
            .collect();
        let counting = CountingRuleStore { db: &db, query_calls: AtomicUsize::new(0) };
        let items = db_get_egress_nats_by_ids(&counting, &ids).expect("dbGetEgressNATsByIDs()");
        assert_eq!(items.len(), ids.len());
        assert!(counting.query_calls.load(Ordering::SeqCst) >= 2, "want >= 2 queries for a batched egress nat lookup");
    }

    #[test]
    fn rule_round_trip_normalizes_the_engine_preference() {
        let db = open_test_db();
        let rule = Rule {
            in_ip: "198.51.100.1".into(),
            in_port: 10022,
            out_ip: "203.0.113.10".into(),
            out_port: 22,
            protocol: "tcp".into(),
            engine_preference: " KERNEL ".into(),
            enabled: true,
            ..Default::default()
        };
        let id = db_add_rule(&*db, &rule).unwrap();
        let got = db_get_rule(&*db, id).unwrap();
        assert_eq!(got.engine_preference, "kernel");
        let err = db_get_rule(&*db, id + 100).unwrap_err();
        assert!(veer_store::is_no_rows(&err));
    }
}
