//! Port of internal/app/plugin_dhcpv4_plan.go: the `dhcpv4_plans` plugin
//! resource, compiled into managed networks that serve DHCPv4 on an
//! existing bridge (with their reservations).

use std::collections::{BTreeMap, HashSet};

use anyhow::{anyhow, Result};
use veer_gocompat::hash::Fnv64a;
use veer_gocompat::json::{self, GoSlice};
use veer_store::{PluginRecord, RuleStore};

use crate::config::go_trim_space;
use crate::managed_network_runtime::pending::{normalize_managed_network, MANAGED_NETWORK_BRIDGE_MODE_EXISTING};
use crate::model::{Config, LoadedPlugin, ManagedNetwork, ManagedNetworkReservation, PluginCatalog, PluginResource};
use crate::plugin_runtime::PLUGIN_STATUS_ACTIVE;

/// Go `pluginDHCPv4PlansResourceID`.
pub const PLUGIN_DHCPV4_PLANS_RESOURCE_ID: &str = "dhcpv4_plans";

veer_gocompat::go_json_struct! {
    /// Go `pluginDHCPv4Plan`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginDHCPv4Plan ["app.pluginDHCPv4Plan"] {
        pub bridge: String => "bridge",
        pub ipv4_cidr: String => "ipv4_cidr",
        pub gateway: String => "gateway",
        pub pool_start: String => "pool_start",
        pub pool_end: String => "pool_end",
        pub dns_servers: GoSlice<String> => "dns_servers",
        pub reservations: GoSlice<PluginDHCPv4PlanReservation> => "reservations" [omitempty],
        pub remark: String => "remark",
        pub enabled: bool => "enabled",
    }
}

veer_gocompat::go_json_struct! {
    /// Go `pluginDHCPv4PlanReservation`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginDHCPv4PlanReservation ["app.pluginDHCPv4PlanReservation"] {
        pub mac_address: String => "mac_address",
        pub ipv4_address: String => "ipv4_address",
        pub remark: String => "remark" [omitempty],
    }
}

/// Go `loadActivePluginDHCPv4PlanRecordsWithCatalog`.
pub fn load_active_plugin_dhcpv4_plan_records_with_catalog(db: &dyn RuleStore, cfg: Option<&Config>, catalog: Option<&PluginCatalog>) -> Result<Vec<PluginRecord>> {
    if !plugin_dhcpv4_plans_enabled(cfg) {
        return Ok(Vec::new());
    }
    crate::plugin_dataplane::load_active_plugin_core_resource_records(db, cfg, catalog, PLUGIN_DHCPV4_PLANS_RESOURCE_ID, plugin_dhcpv4_plans_resource_active)
}

/// Go `compilePluginDHCPv4PlansWithWarnings`.
pub fn compile_plugin_dhcpv4_plans_with_warnings(records: &[PluginRecord], existing: &[ManagedNetwork]) -> (Vec<ManagedNetwork>, Vec<String>) {
    let (networks, _, warnings) = compile_plugin_dhcpv4_plans_and_reservations_with_warnings(records, existing);
    (networks, warnings)
}

/// Go `compilePluginDHCPv4PlansAndReservationsWithWarnings`: the plans in
/// (plugin, key) order; a bridge serves at most one network.
pub fn compile_plugin_dhcpv4_plans_and_reservations_with_warnings(
    records: &[PluginRecord],
    existing: &[ManagedNetwork],
) -> (Vec<ManagedNetwork>, Vec<ManagedNetworkReservation>, Vec<String>) {
    if records.is_empty() {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    let mut used_ids: HashSet<i64> = HashSet::new();
    let mut used_bridges: BTreeMap<String, String> = BTreeMap::new();
    for item in existing {
        used_ids.insert(item.id);
        let item = normalize_managed_network(item.clone());
        if item.enabled && item.i_pv4_enabled && !item.bridge.is_empty() {
            used_bridges.insert(item.bridge.clone(), format!("managed network #{}", item.id));
        }
    }
    let mut sorted = records.to_vec();
    sorted.sort_by(|a, b| (&a.plugin_id, &a.record_key).cmp(&(&b.plugin_id, &b.record_key)));
    let (mut out, mut reservations, mut warnings) = (Vec::new(), Vec::new(), Vec::new());
    for record in &sorted {
        let (item, item_reservations, warning) = plugin_dhcpv4_plan_record_to_item(record, &used_ids, &used_bridges);
        if !warning.is_empty() {
            warnings.push(warning);
        }
        if item.id == 0 {
            continue;
        }
        used_ids.insert(item.id);
        used_bridges.insert(item.bridge.clone(), format!("plugin {}/{}", record.plugin_id, record.record_key));
        out.push(item);
        reservations.extend(item_reservations);
    }
    (out, reservations, warnings)
}

/// Go `pluginDHCPv4PlanRecordToItem`: the network and its reservations,
/// or a warning (an empty network for a skipped record).
pub fn plugin_dhcpv4_plan_record_to_item(
    record: &PluginRecord,
    used_ids: &HashSet<i64>,
    used_bridges: &BTreeMap<String, String>,
) -> (ManagedNetwork, Vec<ManagedNetworkReservation>, String) {
    let plugin_id = go_trim_space(&record.plugin_id);
    let key = go_trim_space(&record.record_key);
    let scope = format!("plugin {plugin_id}/{key}");
    let skip = |message: String| (ManagedNetwork::default(), Vec::new(), format!("{scope}: skip dhcpv4 plan: {message}"));
    if !record.enabled {
        return (ManagedNetwork::default(), Vec::new(), String::new());
    }
    let mut plan = PluginDHCPv4Plan::default();
    if let Err(err) = json::unmarshal(record.data_json.as_bytes(), &mut plan) {
        return skip(format!("{err:#}"));
    }
    if !plan.enabled {
        return (ManagedNetwork::default(), Vec::new(), String::new());
    }
    let bridge = go_trim_space(&plan.bridge).to_string();
    if let Err(err) = crate::plugin_control_net::validate_plugin_control_interface_name(&bridge, "bridge") {
        return skip(format!("{err:#}"));
    }
    if let Some(owner) = used_bridges.get(&bridge).filter(|owner| !owner.is_empty()) {
        return skip(format!("bridge {bridge} is already served by {owner}"));
    }
    let id = plugin_dhcpv4_synthetic_id(plugin_id, key);
    if used_ids.contains(&id) {
        return skip("synthetic id collision".to_string());
    }
    let dns_servers: Vec<&str> = plan.dns_servers.iter().map(|value| go_trim_space(value)).filter(|value| !value.is_empty()).collect();
    let mut item = ManagedNetwork {
        id,
        name: scope.clone(),
        bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_EXISTING.to_string(),
        bridge,
        i_pv4_enabled: true,
        i_pv4_cidr: go_trim_space(&plan.ipv4_cidr).to_string(),
        i_pv4_gateway: go_trim_space(&plan.gateway).to_string(),
        i_pv4_pool_start: go_trim_space(&plan.pool_start).to_string(),
        i_pv4_pool_end: go_trim_space(&plan.pool_end).to_string(),
        i_pv4_dns_servers: dns_servers.join(","),
        remark: go_trim_space(&plan.remark).to_string(),
        enabled: true,
        skip_i_pv4_address_management: true,
        ..Default::default()
    };
    let compiled = match crate::managed_network_runtime::build_managed_network_ipv4_plan(&item, &[]) {
        Ok(compiled) => compiled,
        Err(err) => return skip(format!("{err:#}")),
    };
    if compiled.dhcpv4.dns_servers.len() > 8 {
        return skip("dns_servers cannot contain more than 8 addresses".to_string());
    }
    item.i_pv4_cidr = compiled.address_spec.cidr.clone();
    item.i_pv4_gateway = compiled.dhcpv4.gateway.clone();
    item.i_pv4_pool_start = compiled.dhcpv4.pool_start.clone();
    item.i_pv4_pool_end = compiled.dhcpv4.pool_end.clone();
    item.i_pv4_dns_servers = compiled.dhcpv4.dns_servers.join(",");
    match compile_plugin_dhcpv4_reservations(plugin_id, key, item.id, &compiled.address_spec.cidr, &plan.reservations) {
        Ok(reservations) => (item, reservations, String::new()),
        Err(err) => skip(format!("{err:#}")),
    }
}

/// Go `compilePluginDHCPv4Reservations`: the plan's reservations checked
/// against its subnet, in (address, MAC) order.
pub fn compile_plugin_dhcpv4_reservations(
    plugin_id: &str,
    key: &str,
    managed_network_id: i64,
    cidr: &str,
    items: &[PluginDHCPv4PlanReservation],
) -> Result<Vec<ManagedNetworkReservation>> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let Ok((_, server_ip, subnet)) = crate::managed_network_runtime::normalize_managed_network_ipv4_cidr(cidr) else {
        return Err(anyhow!("cannot validate reservations against ipv4_cidr"));
    };
    let (mut seen_macs, mut seen_ips) = (HashSet::new(), HashSet::new());
    let mut out = Vec::with_capacity(items.len());
    for (index, raw) in items.iter().enumerate() {
        let mac_address = pending::normalize_managed_network_reservation_mac_address(&raw.mac_address)
            .map_err(|err| anyhow!("reservations[{index}].mac_address {err:#}"))?;
        if seen_macs.contains(&mac_address) {
            return Err(anyhow!("reservations[{index}].mac_address duplicates {mac_address}"));
        }
        let ipv4_address = crate::managed_network_runtime::normalize_managed_network_ipv4_literal(&raw.ipv4_address)
            .map_err(|err| anyhow!("reservations[{index}].ipv4_address {err:#}"))?;
        let ip = crate::ip_family::parse_ip_literal(&ipv4_address).filter(|ip| veer_sys::goip::to4(ip).is_some());
        if !ip.as_ref().is_some_and(|ip| subnet.contains(ip)) {
            return Err(anyhow!("reservations[{index}].ipv4_address must stay inside ipv4_cidr"));
        }
        if ipv4_address == server_ip {
            return Err(anyhow!("reservations[{index}].ipv4_address must not use the gateway address"));
        }
        if crate::managed_network_runtime::is_managed_network_ipv4_reserved_host(ip.as_ref(), &subnet) {
            return Err(anyhow!("reservations[{index}].ipv4_address must use a usable host address"));
        }
        if seen_ips.contains(&ipv4_address) {
            return Err(anyhow!("reservations[{index}].ipv4_address duplicates {ipv4_address}"));
        }
        seen_macs.insert(mac_address.clone());
        seen_ips.insert(ipv4_address.clone());
        out.push(ManagedNetworkReservation {
            id: plugin_dhcpv4_synthetic_id(plugin_id, &format!("{key}:reservation:{mac_address}")),
            managed_network_id,
            mac_address,
            i_pv4_address: ipv4_address,
            remark: go_trim_space(&raw.remark).to_string(),
            ..Default::default()
        });
    }
    out.sort_by(|a, b| (&a.i_pv4_address, &a.mac_address).cmp(&(&b.i_pv4_address, &b.mac_address)));
    Ok(out)
}

/// Go `pluginDHCPv4PlansEnabled`.
pub fn plugin_dhcpv4_plans_enabled(cfg: Option<&Config>) -> bool {
    cfg.is_some_and(Config::plugins_enabled)
}

/// Go `pluginDHCPv4PlansResourceActive`.
pub fn plugin_dhcpv4_plans_resource_active(plugin: &LoadedPlugin, cfg: Option<&Config>) -> bool {
    plugin.status == PLUGIN_STATUS_ACTIVE
        && plugin_has_dhcpv4_plans_resource(plugin)
        && crate::plugin_egress_nat_plan::plugin_core_resource_stability_allowed(plugin, cfg)
}

/// Go `pluginHasDHCPv4PlansResource`.
pub fn plugin_has_dhcpv4_plans_resource(plugin: &LoadedPlugin) -> bool {
    plugin.resources.iter().any(|resource| resource.id == PLUGIN_DHCPV4_PLANS_RESOURCE_ID)
}

/// Go `pluginResourceAffectsCoreDHCPv4`.
pub fn plugin_resource_affects_core_dhcpv4(resource: &PluginResource) -> bool {
    resource.id == PLUGIN_DHCPV4_PLANS_RESOURCE_ID
}

/// Go `pluginDHCPv4SyntheticID`: a negative ID from FNV-1a 64 of the
/// plugin and key.
pub fn plugin_dhcpv4_synthetic_id(plugin_id: &str, key: &str) -> i64 {
    plugin_synthetic_id("plugin_dhcpv4", plugin_id, key)
}

/// The hash Go's `pluginDHCPv4SyntheticID` and `pluginEgressNATSyntheticID`
/// share: FNV-1a 64 of `kind`, NUL, the trimmed plugin ID, NUL, the
/// trimmed key; 62 bits, at least 1, negated.
pub fn plugin_synthetic_id(kind: &str, plugin_id: &str, key: &str) -> i64 {
    let mut h = Fnv64a::new();
    h.write(kind.as_bytes());
    h.write(&[0]);
    h.write(go_trim_space(plugin_id).as_bytes());
    h.write(&[0]);
    h.write(go_trim_space(key).as_bytes());
    let id = (h.sum64() & 0x3fff_ffff_ffff_ffff) as i64;
    -(if id == 0 { 1 } else { id })
}

/// Items of other groups' files this module uses.
pub mod pending {
    use anyhow::{anyhow, Result};

    /// RIIR-NEEDS(3d-3): api_managed_network_reservations.go
    /// `normalizeManagedNetworkReservationMACAddress` (faithful): an
    /// Ethernet MAC in Go's lower-case colon form.
    pub fn normalize_managed_network_reservation_mac_address(value: &str) -> Result<String> {
        match veer_sys::goip::parse_mac(crate::config::go_trim_space(value)) {
            Some(hw) if hw.len() == 6 => Ok(hw.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")),
            _ => Err(anyhow!("must be a valid Ethernet MAC address")),
        }
    }
}

#[cfg(test)]
mod tests;
