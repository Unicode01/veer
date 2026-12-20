//! Port of internal/netservice: the network services Veer runs itself on
//! raw packet sockets — the DHCPv4 server of managed bridges, router
//! advertisements and DHCPv6 for IPv6 assignments — and the runtime that
//! applies IPv6 assignment plans.
//!
//! What goes on the wire is a contract (docs/riir/netservices.md 7.4, 8.3,
//! 8.4): frames are byte-identical to the Go version's for the same input,
//! checked against Go-generated fixtures in tests/fixtures/. The public
//! names below include the test exports of Go's wire_linux.go.

// The servers that use most of the wire code are Linux-only.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

mod dhcpv4;
mod dhcpv4_helpers;
mod dhcpv6;
mod guest_port;
mod iface_events;
mod ipv6_runtime;
mod packet;
mod router_advertisement;
mod types;

#[cfg(target_os = "linux")]
mod iface_lookup;
#[cfg(target_os = "linux")]
mod ipv6_manager;
#[cfg(target_os = "linux")]
mod runner;
#[cfg(target_os = "linux")]
mod service_waker;
#[cfg(target_os = "linux")]
mod stop_signal;
#[cfg(target_os = "linux")]
mod sys;

pub use dhcpv4::{
    build_dhcpv4_option, parse_dhcpv4_frame, parse_dhcpv4_host_name, parse_dhcpv4_message, DHCPv4Frame, DHCPv4LeaseRecord, DHCPv4Message,
    DHCPV4_BOOT_REPLY, DHCPV4_MAX_HOST_NAME_BYTES, DHCPV4_OPTION_HOST_NAME,
    DHCPV4_CLIENT_PORT, DHCPV4_HW_TYPE_ETHERNET, DHCPV4_MAGIC_COOKIE, DHCPV4_MESSAGE_ACK, DHCPV4_MESSAGE_DISCOVER,
    DHCPV4_MESSAGE_INFORM, DHCPV4_MESSAGE_NAK, DHCPV4_MESSAGE_OFFER, DHCPV4_MESSAGE_REQUEST, DHCPV4_MIN_MESSAGE_SIZE, DHCPV4_OPTION_CLIENT_ID,
    DHCPV4_OPTION_END, DHCPV4_OPTION_MESSAGE_TYPE, DHCPV4_OPTION_REQUESTED_IP, DHCPV4_OPTION_SERVER_ID,
    DHCPV4_SERVER_PORT, IPV4_PROTOCOL_UDP,
};
pub use dhcpv6::{
    build_dhcpv6_duid, build_dhcpv6_option, parse_dhcpv6_message, DHCPv6Message, DHCPV6_ALL_SERVERS_AND_RELAYS,
    DHCPV6_CLIENT_PORT, DHCPV6_MESSAGE_ADVERTISE, DHCPV6_MESSAGE_REPLY, DHCPV6_MESSAGE_REQUEST, DHCPV6_MESSAGE_SOLICIT,
    DHCPV6_OPTION_CLIENT_ID, DHCPV6_OPTION_IAADDR, DHCPV6_OPTION_IANA, DHCPV6_OPTION_SERVER_ID, DHCPV6_SERVER_PORT,
};
pub use guest_port::{is_pve_firewall_bridge, pve_firewall_uplink};
pub use iface_events::{note_interface_change, set_interface_events_available};
pub use ipv6_runtime::{
    IPv6AddressSpec, IPv6AssignmentNetOps, IPv6AssignmentPlan, IPv6AssignmentPlanIssue, IPv6AssignmentRuntime,
    IPv6AssignmentRuntimeStats, IPv6ProxySpec, IPv6RejectRouteSpec, IPv6RouteSpec,
};
pub use packet::{
    assemble_filter, build_packet_socket_equality_filter, run_filter, BpfInstruction, PacketSocketEqualityCheck,
    SockFilter,
};
pub use router_advertisement::{build_ipv6_source_lla_option, IPV6_RA_HOP_LIMIT};
pub use types::{
    DHCPv4Config, DHCPv4Reservation, DHCPv4RuntimeState, DHCPv6Config, IPv6RuntimeCounter, InterfaceInfo, NetInterface,
    RAConfig, RAPrefixLifetime, MAX_DHCPV4_POOL_ADDRESSES,
};

#[cfg(target_os = "linux")]
pub use dhcpv4::DHCPv4Manager;
#[cfg(target_os = "linux")]
pub use guest_port::{bridge_behind_port, note_guest_port, set_guest_gateways};
#[cfg(target_os = "linux")]
pub use ipv6_manager::IPv6Manager;
#[cfg(target_os = "linux")]
pub use packet::open_packet_listener_socket;

/// Go `Htons`.
pub fn htons(value: u16) -> u16 {
    value.rotate_left(8)
}

#[cfg(test)]
mod tests;
