//! Port of internal/managednet/{addr_reload,persist_bridge,repair,reservation_candidates}_other.go:
//! the non-Linux stubs, so the workspace builds and the portable tests run
//! everywhere.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{anyhow, Result};

use crate::nltypes::{Link, Neigh, NlResult};
use crate::types::{
    CandidateDiscoveryOptions, DiscoveredMAC, InterfaceInfo, ManagedNetwork, ManagedNetworkReservation, PVEBridgeBinding, PVEGuestNIC, PersistBridgeResult, RepairLinkOps, RepairOptions,
    RepairResult, ReservationCandidate,
};

pub fn can_skip_addr_reload(_managed_networks: &[ManagedNetwork], _reservations: &[ManagedNetworkReservation]) -> bool {
    true
}

pub fn persist_bridge(_item: &ManagedNetwork) -> Result<PersistBridgeResult> {
    Err(anyhow!("managed network bridge persistence is supported only on linux hosts"))
}

pub fn repair_host_state(_items: &[ManagedNetwork], _opts: &RepairOptions) -> (RepairResult, Result<()>) {
    (RepairResult::default(), Ok(()))
}

pub fn load_pve_bridge_bindings(_opts: &RepairOptions) -> Result<Vec<PVEBridgeBinding>> {
    Ok(Vec::new())
}

pub fn load_pve_guest_nics(_opts: &RepairOptions) -> Result<Vec<PVEGuestNIC>> {
    Ok(Vec::new())
}

pub fn load_pve_configs_from_globs(_patterns: &[&str]) -> Result<HashMap<String, String>> {
    Ok(HashMap::new())
}

pub fn repair_pve_bridge_links(_networks: &BTreeMap<String, ManagedNetwork>, _bindings: &[PVEBridgeBinding], _ops: &dyn RepairLinkOps) -> (RepairResult, Result<()>) {
    (RepairResult::default(), Ok(()))
}

pub fn ensure_guest_link_attached(_link: &mut Link, _bridge: &Link, _ops: &dyn RepairLinkOps) -> NlResult<bool> {
    Ok(false)
}

pub fn discover_reservation_candidates(_networks: &[ManagedNetwork], _reservations: &[ManagedNetworkReservation], _opts: &CandidateDiscoveryOptions) -> Result<Vec<ReservationCandidate>> {
    Ok(Vec::new())
}

pub fn discover_reservation_fdb_macs(_networks: &[ManagedNetwork], _infos: &[InterfaceInfo]) -> Result<Vec<DiscoveredMAC>> {
    Ok(Vec::new())
}

pub fn discover_reservation_observed_ipv4s(_discovered: &[DiscoveredMAC], _networks: &[ManagedNetwork]) -> Result<HashMap<String, Vec<String>>> {
    Ok(HashMap::new())
}

pub fn collect_observed_ipv4s_for_network(
    _network: &ManagedNetwork,
    _bridge_index: i32,
    _member_indexes: &HashSet<i32>,
    _host_macs: &HashSet<String>,
    _interested_macs: &HashSet<String>,
    _neighbors: &[Neigh],
) -> HashMap<String, Vec<String>> {
    HashMap::new()
}
