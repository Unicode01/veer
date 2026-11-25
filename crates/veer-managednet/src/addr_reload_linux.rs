//! Port of internal/managednet/addr_reload_linux.go.

use crate::nl;
use crate::reservation_ipv4::normalize_managed_network_ipv4_cidr;
use crate::runtime_linux::{ipv4_addr_from_cidr, linux_managed_network_has_ipv4_address};
use crate::types::{normalize_managed_network, ManagedNetwork, ManagedNetworkReservation};

/// Go `CanSkipAddrReload`: true when every enabled IPv4 network's gateway
/// address is on its bridge (any failure means "reload").
pub fn can_skip_addr_reload(managed_networks: &[ManagedNetwork], _reservations: &[ManagedNetworkReservation]) -> bool {
    for network in managed_networks {
        let network = normalize_managed_network(network.clone());
        if !network.enabled || !network.ipv4_enabled {
            continue;
        }
        let Ok((server_cidr, _, _)) = normalize_managed_network_ipv4_cidr(&network.ipv4_cidr) else {
            return false;
        };
        let interface_name = crate::gocompat::trim_space(&network.bridge);
        if interface_name.is_empty() {
            return false;
        }
        let Ok(link) = nl::link_by_name(interface_name) else {
            return false;
        };
        if link.index <= 0 {
            return false;
        }
        let Ok(addr) = ipv4_addr_from_cidr(&server_cidr) else {
            return false;
        };
        match linux_managed_network_has_ipv4_address(&link, &addr) {
            Ok(true) => {}
            _ => return false,
        }
    }
    true
}
