//! Port of internal/managednet/types.go.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Result;
use veer_sys::netlink::Link;

pub use veer_model::managednet::PersistBridgeResult;
pub use veer_model::netinfo::InterfaceInfo;

pub const BRIDGE_MODE_CREATE: &str = "create";
pub const BRIDGE_MODE_EXISTING: &str = "existing";
pub const MANAGED_NETWORK_HOST_INTERFACES_CONFIG_PATH: &str = "/etc/network/interfaces";

pub const RESERVATION_CANDIDATE_STATUS_AVAILABLE: &str = "available";
pub const RESERVATION_CANDIDATE_STATUS_RESERVED: &str = "reserved";
pub const RESERVATION_CANDIDATE_STATUS_UNAVAILABLE: &str = "unavailable";
pub const RESERVATION_CANDIDATE_IPV4_CHOICES_LIMIT: usize = 5;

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
    pub ipv4_candidates: Vec<String>,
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
    /// The VLAN tag, 0 for none.
    pub tag: u16,
    /// Proxmox VE puts a firewall bridge between the guest and the bridge.
    pub firewall: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PVEGuestNIC {
    pub vmid: String,
    pub guest_name: String,
    pub slot: String,
    pub config_key: String,
    pub bridge: String,
    pub mac_address: String,
    pub tag: u16,
    pub firewall: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveredMAC {
    pub managed_network_id: i64,
    pub child_interface: String,
    pub mac_address: String,
    pub observed_ipv4s: Vec<String>,
    pub pve_vmid: String,
    pub pve_guest_name: String,
    pub pve_guest_nic: String,
}

/// A request problem the API answers with 400 (Go `PersistBridgeIssue`);
/// find it in an error chain with `downcast_ref`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistBridgeIssue {
    pub field: String,
    pub message: String,
}

impl std::fmt::Display for PersistBridgeIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message.trim())
    }
}

impl std::error::Error for PersistBridgeIssue {}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistedBridgeSpec {
    pub name: String,
    pub bridge_mtu: i64,
    pub bridge_vlan_aware: bool,
    /// Go `net.HardwareAddr`.
    pub hardware_addr: Vec<u8>,
}

/// Go `RepairLinkOps`: the link calls of the guest-link repair, so tests can
/// fake them. As with Go's pointers, a call may update the link it gets.
pub trait RepairLinkOps: Send + Sync {
    fn link_by_name(&self, name: &str) -> Result<Link>;
    fn link_by_index(&self, index: i32) -> Result<Link>;
    fn link_set_no_master(&self, link: &mut Link) -> Result<()>;
    fn link_set_master(&self, link: &mut Link, master: &Link) -> Result<()>;
    fn link_set_up(&self, link: &mut Link) -> Result<()>;
}

pub type LoadPVEConfigsFn = Arc<dyn Fn() -> Result<HashMap<String, String>> + Send + Sync>;
pub type LoadInterfaceInfosFn = Arc<dyn Fn() -> Result<Vec<InterfaceInfo>> + Send + Sync>;

/// Go `RepairOptions`: test hooks; `None` uses the host.
#[derive(Clone, Default)]
pub struct RepairOptions {
    pub load_pve_configs: Option<LoadPVEConfigsFn>,
    pub link_ops: Option<Arc<dyn RepairLinkOps>>,
    /// Whether Proxmox VE runs its nftables firewall.
    pub pve_nftables_firewall: Option<bool>,
}

/// Go `CandidateDiscoveryOptions`.
#[derive(Clone, Default)]
pub struct CandidateDiscoveryOptions {
    pub load_interface_infos: Option<LoadInterfaceInfosFn>,
    pub repair_options: RepairOptions,
}

/// Go `normalizeManagedNetwork`: trims the text fields, normalizes the
/// bridge mode and drops MTU/VLAN settings of an existing bridge.
pub(crate) fn normalize_managed_network(item: &ManagedNetwork) -> ManagedNetwork {
    let mut item = item.clone();
    for field in [
        &mut item.name,
        &mut item.bridge,
        &mut item.uplink_interface,
        &mut item.ipv4_cidr,
        &mut item.ipv4_gateway,
        &mut item.ipv4_pool_start,
        &mut item.ipv4_pool_end,
        &mut item.ipv4_dns_servers,
        &mut item.ipv6_parent_interface,
        &mut item.ipv6_parent_prefix,
        &mut item.remark,
    ] {
        *field = field.trim().to_string();
    }
    item.bridge_mode = normalize_managed_network_bridge_mode(&item.bridge_mode);
    if item.bridge_mode == BRIDGE_MODE_EXISTING {
        item.bridge_mtu = 0;
        item.bridge_vlan_aware = false;
    }
    item
}

/// Go `normalizeManagedNetworkBridgeMode`: "" is `create`; other values are
/// lower-cased and kept (and later rejected or treated as not-create).
pub(crate) fn normalize_managed_network_bridge_mode(value: &str) -> String {
    let lowered = veer_gocompat::strings::to_lower(value.trim());
    if lowered.is_empty() {
        BRIDGE_MODE_CREATE.to_string()
    } else {
        lowered
    }
}

/// Go `normalizeManagedNetworkReservation`.
pub(crate) fn normalize_managed_network_reservation(item: &ManagedNetworkReservation) -> ManagedNetworkReservation {
    ManagedNetworkReservation {
        mac_address: item.mac_address.trim().to_string(),
        ipv4_address: item.ipv4_address.trim().to_string(),
        remark: item.remark.trim().to_string(),
        ..item.clone()
    }
}
