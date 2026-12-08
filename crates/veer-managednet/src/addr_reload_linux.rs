//! Port of internal/managednet/addr_reload_linux.go.

use veer_sys::nlretry;

use crate::reservation_ipv4::normalize_managed_network_ipv4_cidr;
use crate::runtime_linux::{ipv4_addr_from_cidr, linux_has_ipv4_address};
use crate::types::{normalize_managed_network, ManagedNetwork, ManagedNetworkReservation};

/// Go `CanSkipAddrReload`: true when every enabled IPv4 network's gateway
/// address is on its bridge; any failure means "reload".
pub fn can_skip_addr_reload(managed_networks: &[ManagedNetwork], _reservations: &[ManagedNetworkReservation]) -> bool {
    managed_networks.iter().map(normalize_managed_network).filter(|n| n.enabled && n.ipv4_enabled).all(|network| {
        let Ok((server_cidr, _, _)) = normalize_managed_network_ipv4_cidr(&network.ipv4_cidr) else {
            return false;
        };
        if network.bridge.is_empty() {
            return false;
        }
        let Ok(link) = nlretry::link_by_name(&network.bridge) else {
            return false;
        };
        if link.attrs.index <= 0 {
            return false;
        }
        ipv4_addr_from_cidr(&server_cidr).is_ok_and(|addr| linux_has_ipv4_address(&link, &addr).unwrap_or(false))
    })
}
