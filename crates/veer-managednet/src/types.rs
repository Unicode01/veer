//! Port of internal/managednet/types.go.

use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::gocompat::{self, HardwareAddr};
use crate::nltypes::{Link, NlResult};

pub const BRIDGE_MODE_CREATE: &str = "create";
pub const BRIDGE_MODE_EXISTING: &str = "existing";
pub const MANAGED_NETWORK_HOST_INTERFACES_CONFIG_PATH: &str = "/etc/network/interfaces";

pub const RESERVATION_CANDIDATE_STATUS_AVAILABLE: &str = "available";
pub const RESERVATION_CANDIDATE_STATUS_RESERVED: &str = "reserved";
pub const RESERVATION_CANDIDATE_STATUS_UNAVAILABLE: &str = "unavailable";
pub const RESERVATION_CANDIDATE_IPV4_CHOICES_LIMIT: i64 = 5;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManagedNetwork {
    pub id: i64,
    pub name: String,
    pub bridge_mode: String,
    pub bridge: String,
    pub bridge_mtu: i64,
    pub bridge_vlan_aware: bool,
    pub uplink_interface: String,
    pub ipv4_enabled: bool,
    pub ipv4_cidr: String,
    pub ipv4_gateway: String,
    pub ipv4_pool_start: String,
    pub ipv4_pool_end: String,
    pub ipv4_dns_servers: String,
    pub ipv6_enabled: bool,
    pub ipv6_parent_interface: String,
    pub ipv6_parent_prefix: String,
    pub ipv6_assignment_mode: String,
    pub auto_egress_nat: bool,
    pub remark: String,
    pub enabled: bool,
    pub skip_ipv4_address_management: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManagedNetworkReservation {
    pub id: i64,
    pub managed_network_id: i64,
    pub mac_address: String,
    pub ipv4_address: String,
    pub remark: String,
}

/// Go `netinfo.InterfaceInfo` (the fields this package reads).
// RIIR-NEEDS: veer_sys::netinfo::InterfaceInfo; replace this copy with a
// re-export once veer-sys has it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    pub addrs: Vec<String>,
    pub parent: String,
    pub kind: String,
    pub ipv4_networks: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReservationCandidate {
    pub managed_network_id: i64,
    pub managed_network_name: String,
    pub managed_network_bridge: String,
    pub pve_vmid: String,
    pub pve_guest_name: String,
    pub pve_guest_nic: String,
    pub child_interface: String,
    pub mac_address: String,
    pub suggested_ipv4: String,
    /// Go `[]string`: `None` is Go's nil slice.
    pub ipv4_candidates: Option<Vec<String>>,
    pub suggested_remark: String,
    pub status: String,
    pub status_message: String,
    pub existing_reservation_id: i64,
    pub existing_reservation_ipv4: String,
    pub existing_reservation_remark: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepairResult {
    pub bridges: Vec<String>,
    pub guest_links: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PVEBridgeBinding {
    pub vmid: String,
    pub slot: String,
    pub bridge: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PVEGuestNIC {
    pub vmid: String,
    pub guest_name: String,
    pub slot: String,
    pub config_key: String,
    pub bridge: String,
    pub mac_address: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveredMAC {
    pub managed_network_id: i64,
    pub child_interface: String,
    pub mac_address: String,
    /// Go `[]string`: `None` is Go's nil slice.
    pub observed_ipv4s: Option<Vec<String>>,
    pub pve_vmid: String,
    pub pve_guest_name: String,
    pub pve_guest_nic: String,
}

/// The JSON body of `POST /api/managed-networks/persist-bridge`.
// RIIR-NEEDS: encode with veer_gocompat::json; the serde attributes mirror
// the Go tags (`omitempty` on the last three).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistBridgeResult {
    pub status: String,
    pub bridge: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interfaces_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub backup_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

/// A request problem the API answers with 400 (Go `PersistBridgeIssue`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistBridgeIssue {
    pub field: String,
    pub message: String,
}

impl std::fmt::Display for PersistBridgeIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(gocompat::trim_space(&self.message))
    }
}

impl std::error::Error for PersistBridgeIssue {}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistedBridgeSpec {
    pub name: String,
    pub bridge_mtu: i64,
    pub bridge_vlan_aware: bool,
    pub hardware_addr: HardwareAddr,
}

/// Go `RepairLinkOps`: the link calls of the guest-link repair, so tests can
/// fake them. Like Go's pointers, the calls may update the link they get.
pub trait RepairLinkOps: Send + Sync {
    fn link_by_name(&self, name: &str) -> NlResult<Link>;
    fn link_by_index(&self, index: i32) -> NlResult<Link>;
    fn link_set_no_master(&self, link: &mut Link) -> NlResult<()>;
    fn link_set_master(&self, link: &mut Link, master: &Link) -> NlResult<()>;
    fn link_set_up(&self, link: &mut Link) -> NlResult<()>;
}

pub type LoadPVEConfigsFn = Arc<dyn Fn() -> anyhow::Result<HashMap<String, String>> + Send + Sync>;
pub type LoadInterfaceInfosFn = Arc<dyn Fn() -> anyhow::Result<Vec<InterfaceInfo>> + Send + Sync>;

/// Go `RepairOptions`.
#[derive(Clone, Default)]
pub struct RepairOptions {
    pub load_pve_configs: Option<LoadPVEConfigsFn>,
    pub link_ops: Option<Arc<dyn RepairLinkOps>>,
}

/// Go `CandidateDiscoveryOptions`.
#[derive(Clone, Default)]
pub struct CandidateDiscoveryOptions {
    pub load_interface_infos: Option<LoadInterfaceInfosFn>,
    pub repair_options: RepairOptions,
}

pub(crate) fn normalize_managed_network(mut item: ManagedNetwork) -> ManagedNetwork {
    item.name = gocompat::trim_space(&item.name).to_string();
    item.bridge_mode = normalize_managed_network_bridge_mode(&item.bridge_mode);
    item.bridge = gocompat::trim_space(&item.bridge).to_string();
    item.uplink_interface = gocompat::trim_space(&item.uplink_interface).to_string();
    item.ipv4_cidr = gocompat::trim_space(&item.ipv4_cidr).to_string();
    item.ipv4_gateway = gocompat::trim_space(&item.ipv4_gateway).to_string();
    item.ipv4_pool_start = gocompat::trim_space(&item.ipv4_pool_start).to_string();
    item.ipv4_pool_end = gocompat::trim_space(&item.ipv4_pool_end).to_string();
    item.ipv4_dns_servers = gocompat::trim_space(&item.ipv4_dns_servers).to_string();
    item.ipv6_parent_interface = gocompat::trim_space(&item.ipv6_parent_interface).to_string();
    item.ipv6_parent_prefix = gocompat::trim_space(&item.ipv6_parent_prefix).to_string();
    item.remark = gocompat::trim_space(&item.remark).to_string();
    if item.bridge_mode == BRIDGE_MODE_EXISTING {
        item.bridge_mtu = 0;
        item.bridge_vlan_aware = false;
    }
    item
}

pub(crate) fn normalize_managed_network_bridge_mode(value: &str) -> String {
    let lowered = gocompat::to_lower(gocompat::trim_space(value));
    match lowered.as_str() {
        "" | BRIDGE_MODE_CREATE => BRIDGE_MODE_CREATE.to_string(),
        BRIDGE_MODE_EXISTING => BRIDGE_MODE_EXISTING.to_string(),
        _ => lowered,
    }
}
