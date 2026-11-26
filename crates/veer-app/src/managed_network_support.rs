//! Port of internal/app/managed_network_support.go: the app's entry points
//! into veer-managednet (repair, persist bridge, Proxmox guest configs,
//! reservation candidates) with their test hooks, and the conversions
//! between the app's and managednet's types.
//!
//! The host calls block (netlink, /etc/network, /etc/pve).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use anyhow::Result;
use veer_managednet::{CandidateDiscoveryOptions, LoadInterfaceInfosFn, LoadPVEConfigsFn, RepairLinkOps, RepairOptions};
use veer_sys::netlink::{Link, Neigh};

use crate::db::{db_get_enabled_managed_networks, db_get_managed_network_reservations_by_managed_network_ids, SqlRuleStore};
use crate::gosync::{Mutex, MutexGuard, RwLock};
use crate::host_network::InterfaceInfo;
use crate::model::{ManagedNetwork, ManagedNetworkReservation, ManagedNetworkReservationCandidate};

pub use pending::*;

pub const MANAGED_NETWORK_RESERVATION_CANDIDATE_STATUS_AVAILABLE: &str = veer_managednet::RESERVATION_CANDIDATE_STATUS_AVAILABLE;
pub const MANAGED_NETWORK_RESERVATION_CANDIDATE_STATUS_RESERVED: &str = veer_managednet::RESERVATION_CANDIDATE_STATUS_RESERVED;
pub const MANAGED_NETWORK_RESERVATION_CANDIDATE_STATUS_UNAVAILABLE: &str = veer_managednet::RESERVATION_CANDIDATE_STATUS_UNAVAILABLE;
pub const MANAGED_NETWORK_RESERVATION_CANDIDATE_IPV4_CHOICES_LIMIT: usize = veer_managednet::RESERVATION_CANDIDATE_IPV4_CHOICES_LIMIT;

pub type ManagedNetworkPVEBridgeBinding = veer_managednet::PVEBridgeBinding;
pub type ManagedNetworkRepairResult = veer_managednet::RepairResult;
pub type ManagedNetworkPVEGuestNIC = veer_managednet::PVEGuestNIC;
pub type ManagedNetworkDiscoveredMAC = veer_managednet::DiscoveredMAC;
pub type ManagedNetworkPersistBridgeResult = veer_managednet::PersistBridgeResult;
pub type ManagedNetworkPersistBridgeIssue = veer_managednet::PersistBridgeIssue;
pub type ManagedNetworkPersistedBridgeSpec = veer_managednet::PersistedBridgeSpec;
pub use veer_managednet::RepairLinkOps as ManagedNetworkRepairLinkOps;

pub const MANAGED_NETWORK_HOST_INTERFACES_CONFIG_PATH: &str = veer_managednet::MANAGED_NETWORK_HOST_INTERFACES_CONFIG_PATH;

/// Go `repairManagedNetworkHostStateForTests`.
pub type RepairManagedNetworkHostStateHook = Arc<dyn Fn(&[ManagedNetwork]) -> (ManagedNetworkRepairResult, Result<()>) + Send + Sync>;
/// Go `loadManagedNetworkReservationCandidatesForTests`.
pub type LoadManagedNetworkReservationCandidatesHook =
    Arc<dyn Fn(&[ManagedNetwork], &[ManagedNetworkReservation]) -> Result<Vec<ManagedNetworkReservationCandidate>> + Send + Sync>;
/// Go `persistManagedNetworkBridgeForTests`.
pub type PersistManagedNetworkBridgeHook = Arc<dyn Fn(&ManagedNetwork) -> Result<ManagedNetworkPersistBridgeResult> + Send + Sync>;

/// Go's package-level test hooks of this file; process-wide, like the Go
/// variables. Tests that set one hold [`managed_network_test_hook_guard`].
#[derive(Default, Clone)]
pub struct ManagedNetworkTestHooks {
    pub repair_managed_network_host_state: Option<RepairManagedNetworkHostStateHook>,
    pub load_managed_network_pve_configs: Option<LoadPVEConfigsFn>,
    pub managed_network_repair_link_ops: Option<Arc<dyn RepairLinkOps>>,
    pub load_managed_network_reservation_candidates: Option<LoadManagedNetworkReservationCandidatesHook>,
    pub persist_managed_network_bridge: Option<PersistManagedNetworkBridgeHook>,
}

static MANAGED_NETWORK_TEST_HOOKS: RwLock<Option<ManagedNetworkTestHooks>> = RwLock::new(None);
static MANAGED_NETWORK_TEST_HOOK_LOCK: Mutex<()> = Mutex::new(());

/// Replaces (or clears, `None`) every hook of this file.
pub fn set_managed_network_test_hooks(hooks: Option<ManagedNetworkTestHooks>) {
    *MANAGED_NETWORK_TEST_HOOKS.write() = hooks;
}

/// Serializes the tests that set the hooks.
pub fn managed_network_test_hook_guard() -> MutexGuard<'static, ()> {
    MANAGED_NETWORK_TEST_HOOK_LOCK.lock()
}

fn hooks() -> ManagedNetworkTestHooks {
    MANAGED_NETWORK_TEST_HOOKS.read().clone().unwrap_or_default()
}

fn repair_options() -> RepairOptions {
    let hooks = hooks();
    RepairOptions { load_pve_configs: hooks.load_managed_network_pve_configs, link_ops: hooks.managed_network_repair_link_ops }
}

/// Go `repairManagedNetworkHostStateWithHook`.
pub fn repair_managed_network_host_state_with_hook(items: &[ManagedNetwork]) -> (ManagedNetworkRepairResult, Result<()>) {
    if let Some(hook) = hooks().repair_managed_network_host_state {
        return hook(items);
    }
    repair_managed_network_host_state(items)
}

/// Go `repairManagedNetworkHostState`: re-creates or raises the bridges and
/// re-attaches Proxmox guest links (the result and the error together, as
/// Go returns them).
pub fn repair_managed_network_host_state(items: &[ManagedNetwork]) -> (ManagedNetworkRepairResult, Result<()>) {
    veer_managednet::repair_host_state(&to_managed_net_managed_networks(items), &repair_options())
}

/// Go `summarizeManagedNetworkRepairResult`.
pub fn summarize_managed_network_repair_result(result: &ManagedNetworkRepairResult) -> String {
    veer_managednet::summarize_repair_result(result)
}

/// Go `persistManagedNetworkBridgeWithHook`.
pub fn persist_managed_network_bridge_with_hook(item: &ManagedNetwork) -> Result<ManagedNetworkPersistBridgeResult> {
    if let Some(hook) = hooks().persist_managed_network_bridge {
        return hook(item);
    }
    persist_managed_network_bridge(item)
}

/// Go `persistManagedNetworkBridge`.
pub fn persist_managed_network_bridge(item: &ManagedNetwork) -> Result<ManagedNetworkPersistBridgeResult> {
    veer_managednet::persist_bridge(&to_managed_net_managed_network(item))
}

/// Go `buildManagedNetworkPersistedBridgeBlock`.
pub fn build_managed_network_persisted_bridge_block(spec: &ManagedNetworkPersistedBridgeSpec) -> Result<String, ManagedNetworkPersistBridgeIssue> {
    veer_managednet::build_persisted_bridge_block(spec)
}

/// Go `managedNetworkInterfacesDirectivePaths`.
pub fn managed_network_interfaces_directive_paths(base_path: &str, content: &str) -> Vec<String> {
    veer_managednet::interfaces_directive_paths(base_path, content)
}

/// Go `appendManagedNetworkBridgeBlock`.
pub fn append_managed_network_bridge_block(content: &str, spec: &ManagedNetworkPersistedBridgeSpec) -> Result<(String, bool), ManagedNetworkPersistBridgeIssue> {
    veer_managednet::append_bridge_block(content, spec)
}

/// Go `managedNetworkRepairResultInterfaceNames`.
pub fn managed_network_repair_result_interface_names(result: &ManagedNetworkRepairResult) -> Vec<String> {
    veer_managednet::repair_result_interface_names(result)
}

/// Go `parseManagedNetworkPVEBridgeBindings`.
pub fn parse_managed_network_pve_bridge_bindings(vmid: &str, content: &str) -> Vec<ManagedNetworkPVEBridgeBinding> {
    veer_managednet::parse_pve_bridge_bindings(vmid, content)
}

/// Go `buildManagedNetworkRepairInterfaceParentMap`.
pub fn build_managed_network_repair_interface_parent_map(infos: &[InterfaceInfo]) -> HashMap<String, String> {
    veer_managednet::build_repair_interface_parent_map(&to_managed_net_interface_infos(infos))
}

/// Go `buildManagedNetworkRepairIssueMap` (reads the Proxmox configs; a
/// read failure gives no bindings).
pub fn build_managed_network_repair_issue_map(items: &[ManagedNetwork], iface_parent_by_name: &HashMap<String, String>) -> BTreeMap<i64, Vec<String>> {
    let bindings = load_managed_network_pve_bridge_bindings().unwrap_or_default();
    veer_managednet::build_repair_issue_map(&to_managed_net_managed_networks(items), iface_parent_by_name, &bindings)
}

/// Go `detectManagedNetworkDetachedPVEGuestLink`.
pub fn detect_managed_network_detached_pve_guest_link(binding: &ManagedNetworkPVEBridgeBinding, bridge: &str, iface_parent_by_name: &HashMap<String, String>) -> (bool, String) {
    veer_managednet::detect_detached_pve_guest_link(binding, bridge, iface_parent_by_name)
}

/// Go `managedNetworkPVEGuestLinkCandidates`.
pub fn managed_network_pve_guest_link_candidates(binding: &ManagedNetworkPVEBridgeBinding) -> Vec<String> {
    veer_managednet::pve_guest_link_candidates(binding)
}

/// Go `loadManagedNetworkPVEBridgeBindings`.
pub fn load_managed_network_pve_bridge_bindings() -> Result<Vec<ManagedNetworkPVEBridgeBinding>> {
    veer_managednet::load_pve_bridge_bindings(&RepairOptions { load_pve_configs: hooks().load_managed_network_pve_configs, link_ops: None })
}

/// Go `loadManagedNetworkPVEConfigsFromGlobs`.
pub fn load_managed_network_pve_configs_from_globs(patterns: &[&str]) -> Result<HashMap<String, String>> {
    veer_managednet::load_pve_configs_from_globs(patterns)
}

/// Go `repairManagedNetworkPVEBridgeLinks`.
pub fn repair_managed_network_pve_bridge_links(
    networks: &BTreeMap<String, ManagedNetwork>,
    bindings: &[ManagedNetworkPVEBridgeBinding],
    ops: &dyn RepairLinkOps,
) -> (ManagedNetworkRepairResult, Result<()>) {
    veer_managednet::repair_pve_bridge_links(&to_managed_net_network_map(networks), bindings, ops)
}

/// Go `ensureManagedNetworkGuestLinkAttached`.
pub fn ensure_managed_network_guest_link_attached(link: &mut Link, bridge: &Link, ops: &dyn RepairLinkOps) -> Result<bool> {
    veer_managednet::ensure_guest_link_attached(link, bridge, ops)
}

/// Go `loadManagedNetworkReservationCandidates`: the candidates of the
/// enabled networks (blocks: store, netlink, /etc/pve).
pub fn load_managed_network_reservation_candidates(db: &dyn SqlRuleStore) -> Result<Vec<ManagedNetworkReservationCandidate>> {
    let networks = db_get_enabled_managed_networks(db)?;
    if networks.is_empty() {
        return Ok(Vec::new());
    }
    let network_ids: Vec<i64> = networks.iter().map(|network| network.id).collect();
    let reservations = db_get_managed_network_reservations_by_managed_network_ids(db, &network_ids)?;
    if let Some(hook) = hooks().load_managed_network_reservation_candidates {
        return hook(&networks, &reservations);
    }
    discover_managed_network_reservation_candidates(&networks, &reservations)
}

/// Go `discoverManagedNetworkReservationCandidates`.
pub fn discover_managed_network_reservation_candidates(
    networks: &[ManagedNetwork],
    reservations: &[ManagedNetworkReservation],
) -> Result<Vec<ManagedNetworkReservationCandidate>> {
    let load: LoadInterfaceInfosFn = Arc::new(load_managed_net_preview_interface_infos);
    let items = veer_managednet::discover_reservation_candidates(
        &to_managed_net_managed_networks(networks),
        &to_managed_net_managed_network_reservations(reservations),
        &CandidateDiscoveryOptions {
            load_interface_infos: Some(load),
            repair_options: RepairOptions { load_pve_configs: hooks().load_managed_network_pve_configs, link_ops: None },
        },
    )?;
    Ok(from_managed_net_reservation_candidates(&items))
}

/// Go `buildManagedNetworkReservationCandidates`.
pub fn build_managed_network_reservation_candidates(
    networks: &[ManagedNetwork],
    reservations: &[ManagedNetworkReservation],
    discovered: &[ManagedNetworkDiscoveredMAC],
) -> Vec<ManagedNetworkReservationCandidate> {
    build_managed_network_reservation_candidates_with_infos(networks, reservations, discovered, &[])
}

/// Go `buildManagedNetworkReservationCandidatesWithInfos`.
pub fn build_managed_network_reservation_candidates_with_infos(
    networks: &[ManagedNetwork],
    reservations: &[ManagedNetworkReservation],
    discovered: &[ManagedNetworkDiscoveredMAC],
    infos: &[InterfaceInfo],
) -> Vec<ManagedNetworkReservationCandidate> {
    from_managed_net_reservation_candidates(&veer_managednet::build_reservation_candidates_with_infos(
        &to_managed_net_managed_networks(networks),
        &to_managed_net_managed_network_reservations(reservations),
        discovered,
        &to_managed_net_interface_infos(infos),
    ))
}

/// Go `dedupeManagedNetworkDiscoveredMACs`.
pub fn dedupe_managed_network_discovered_macs(items: &[ManagedNetworkDiscoveredMAC]) -> Vec<ManagedNetworkDiscoveredMAC> {
    veer_managednet::dedupe_discovered_macs(items)
}

/// Go `parseManagedNetworkPVEGuestNICs`.
pub fn parse_managed_network_pve_guest_nics(vmid: &str, content: &str) -> Vec<ManagedNetworkPVEGuestNIC> {
    veer_managednet::parse_pve_guest_nics(vmid, content)
}

/// Go `enrichManagedNetworkDiscoveredMACsWithPVEGuestNICs`.
pub fn enrich_managed_network_discovered_macs_with_pve_guest_nics(
    items: &[ManagedNetworkDiscoveredMAC],
    nics: &[ManagedNetworkPVEGuestNIC],
) -> Vec<ManagedNetworkDiscoveredMAC> {
    veer_managednet::enrich_discovered_macs_with_pve_guest_nics(items, nics)
}

/// Go `collectManagedNetworkObservedIPv4sForNetwork`.
pub fn collect_managed_network_observed_ipv4s_for_network(
    network: &ManagedNetwork,
    bridge_index: i32,
    member_indexes: &HashSet<i32>,
    host_macs: &HashSet<String>,
    interested_macs: &HashSet<String>,
    neighbors: &[Neigh],
) -> HashMap<String, Vec<String>> {
    veer_managednet::collect_observed_ipv4s_for_network(&to_managed_net_managed_network(network), bridge_index, member_indexes, host_macs, interested_macs, neighbors)
}

/// Go `normalizeManagedNetworkReservationCandidateMAC`.
pub fn normalize_managed_network_reservation_candidate_mac(hw: &[u8]) -> String {
    veer_managednet::normalize_reservation_candidate_mac(hw)
}

/// Go `loadManagedNetPreviewInterfaceInfos`.
pub fn load_managed_net_preview_interface_infos() -> Result<Vec<veer_managednet::InterfaceInfo>> {
    Ok(to_managed_net_interface_infos(&load_managed_network_preview_interface_infos()?))
}

/// Go `toManagedNetManagedNetwork` (without `skipIPv4AddressManagement`,
/// as Go's).
pub fn to_managed_net_managed_network(item: &ManagedNetwork) -> veer_managednet::ManagedNetwork {
    veer_managednet::ManagedNetwork {
        id: item.id,
        name: item.name.clone(),
        bridge_mode: item.bridge_mode.clone(),
        bridge: item.bridge.clone(),
        bridge_mtu: item.bridge_mtu,
        bridge_vlan_aware: item.bridge_vlan_aware,
        uplink_interface: item.uplink_interface.clone(),
        ipv4_enabled: item.i_pv4_enabled,
        ipv4_cidr: item.i_pv4_cidr.clone(),
        ipv4_gateway: item.i_pv4_gateway.clone(),
        ipv4_pool_start: item.i_pv4_pool_start.clone(),
        ipv4_pool_end: item.i_pv4_pool_end.clone(),
        ipv4_dns_servers: item.i_pv4_dns_servers.clone(),
        ipv6_enabled: item.i_pv6_enabled,
        ipv6_parent_interface: item.i_pv6_parent_interface.clone(),
        ipv6_parent_prefix: item.i_pv6_parent_prefix.clone(),
        ipv6_assignment_mode: item.i_pv6_assignment_mode.clone(),
        auto_egress_nat: item.auto_egress_nat,
        remark: item.remark.clone(),
        enabled: item.enabled,
        skip_ipv4_address_management: false,
    }
}

/// Go `toManagedNetManagedNetworks`.
pub fn to_managed_net_managed_networks(items: &[ManagedNetwork]) -> Vec<veer_managednet::ManagedNetwork> {
    items.iter().map(to_managed_net_managed_network).collect()
}

/// Go `toManagedNetManagedNetworkReservations`.
pub fn to_managed_net_managed_network_reservations(items: &[ManagedNetworkReservation]) -> Vec<veer_managednet::ManagedNetworkReservation> {
    items
        .iter()
        .map(|item| veer_managednet::ManagedNetworkReservation {
            id: item.id,
            managed_network_id: item.managed_network_id,
            mac_address: item.mac_address.clone(),
            ipv4_address: item.i_pv4_address.clone(),
            remark: item.remark.clone(),
        })
        .collect()
}

/// Go `toManagedNetInterfaceInfos`: name, addresses, parent and kind.
pub fn to_managed_net_interface_infos(items: &[InterfaceInfo]) -> Vec<veer_managednet::InterfaceInfo> {
    items
        .iter()
        .map(|item| veer_managednet::InterfaceInfo {
            name: item.name.clone(),
            addrs: item.addrs.clone(),
            parent: item.parent.clone(),
            kind: item.kind.clone(),
            ..Default::default()
        })
        .collect()
}

/// Go `toManagedNetNetworkMap`.
pub fn to_managed_net_network_map(items: &BTreeMap<String, ManagedNetwork>) -> BTreeMap<String, veer_managednet::ManagedNetwork> {
    items.iter().map(|(key, item)| (key.clone(), to_managed_net_managed_network(item))).collect()
}

/// Go `fromManagedNetReservationCandidates`.
pub fn from_managed_net_reservation_candidates(items: &[veer_managednet::ReservationCandidate]) -> Vec<ManagedNetworkReservationCandidate> {
    items.iter().map(from_managed_net_reservation_candidate).collect()
}

/// Go `fromManagedNetReservationCandidate`.
pub fn from_managed_net_reservation_candidate(item: &veer_managednet::ReservationCandidate) -> ManagedNetworkReservationCandidate {
    ManagedNetworkReservationCandidate {
        managed_network_id: item.managed_network_id,
        managed_network_name: item.managed_network_name.clone(),
        managed_network_bridge: item.managed_network_bridge.clone(),
        pvevmid: item.pve_vmid.clone(),
        pve_guest_name: item.pve_guest_name.clone(),
        pve_guest_nic: item.pve_guest_nic.clone(),
        child_interface: item.child_interface.clone(),
        mac_address: item.mac_address.clone(),
        suggested_i_pv4: item.suggested_ipv4.clone(),
        // Go copies with append([]string(nil), ...): nil when empty.
        i_pv4_candidates: veer_gocompat::json::GoSlice::appended(item.ipv4_candidates.clone()),
        suggested_remark: item.suggested_remark.clone(),
        status: item.status.clone(),
        status_message: item.status_message.clone(),
        existing_reservation_id: item.existing_reservation_id,
        existing_reservation_i_pv4: item.existing_reservation_ipv4.clone(),
        existing_reservation_remark: item.existing_reservation_remark.clone(),
    }
}

/// Items of other groups' files this module uses.
pub mod pending {
    use std::sync::Arc;

    use anyhow::Result;

    use crate::gosync::RwLock;
    use crate::host_network::{load_interface_infos, InterfaceInfo};

    /// RIIR-NEEDS(3d-3): api_managed_networks.go
    /// `loadInterfaceInfosForManagedNetworkPreviewTests` (faithful).
    pub static LOAD_INTERFACE_INFOS_FOR_MANAGED_NETWORK_PREVIEW_TESTS: RwLock<Option<Arc<dyn Fn() -> Result<Vec<InterfaceInfo>> + Send + Sync>>> = RwLock::new(None);

    /// RIIR-NEEDS(3d-3): api_managed_networks.go
    /// `loadManagedNetworkPreviewInterfaceInfos` (faithful).
    pub fn load_managed_network_preview_interface_infos() -> Result<Vec<InterfaceInfo>> {
        let hook = LOAD_INTERFACE_INFOS_FOR_MANAGED_NETWORK_PREVIEW_TESTS.read().clone();
        match hook {
            Some(load) => load(),
            None => load_interface_infos(),
        }
    }
}

#[cfg(test)]
mod tests;
