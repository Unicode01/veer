//! Port of internal/managednet/{addr_reload,persist_bridge,repair,reservation_candidates}_other.go:
//! the non-Linux stubs, so the workspace builds and the portable tests run
//! on the Windows host.

use std::collections::HashMap;

use anyhow::{anyhow, Result};

use crate::types::{
    CandidateDiscoveryOptions, DiscoveredMAC, InterfaceInfo, ManagedNetwork, ManagedNetworkReservation, PersistBridgeResult, RepairOptions, RepairResult, ReservationCandidate,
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

pub fn discover_reservation_candidates(_networks: &[ManagedNetwork], _reservations: &[ManagedNetworkReservation], _opts: &CandidateDiscoveryOptions) -> Result<Vec<ReservationCandidate>> {
    Ok(Vec::new())
}

pub fn discover_reservation_fdb_macs(_networks: &[ManagedNetwork], _infos: &[InterfaceInfo]) -> Result<Vec<DiscoveredMAC>> {
    Ok(Vec::new())
}

pub fn discover_reservation_observed_ipv4s(_discovered: &[DiscoveredMAC], _networks: &[ManagedNetwork]) -> Result<HashMap<String, Vec<String>>> {
    Ok(HashMap::new())
}
