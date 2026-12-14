//! Port of internal/managednet: managed networks (bridges, the gateway
//! address, forwarding sysctls, the DHCPv4 server per bridge), reservation
//! candidates, Proxmox guest-link repair, the managed IPv6 allocator and the
//! ifupdown block written by "persist bridge".
//!
//! Module map (Go file -> Rust module):
//! - types.go -> `types`; helpers.go, ip_helpers.go -> `helpers`
//! - ipv6_allocator.go -> `ipv6_allocator`
//! - persist_bridge.go -> `persist_bridge`; persist_bridge_linux.go -> `persist_bridge_linux`
//! - pve.go -> `pve`; repair.go -> `repair`
//! - repair_linux.go -> `repair_links` (PVE configs, guest-link reattach;
//!   portable) and `repair_linux` (bridges, host ops)
//! - reservation_candidates.go -> `reservation_candidates` (also
//!   `CollectObservedIPv4sForNetwork`); reservation_candidates_linux.go ->
//!   `reservation_candidates_linux`
//! - reservation_ipv4.go -> `reservation_ipv4`
//! - runtime.go -> `runtime`; runtime_linux.go -> `runtime_linux`
//! - addr_reload_linux.go -> `addr_reload_linux`
//! - *_other.go -> `other`
//!
//! The calls that touch the host (netlink, sysctls, /etc/network) block;
//! call them from `spawn_blocking` in async code.

mod gostd;
mod helpers;
pub mod ipv6_allocator;
pub mod persist_bridge;
pub mod pve;
pub mod repair;
pub mod repair_links;
pub mod reservation_candidates;
mod reservation_ipv4;
pub mod runtime;
pub mod types;

#[cfg(target_os = "linux")]
mod addr_reload_linux;
#[cfg(target_os = "linux")]
mod persist_bridge_linux;
#[cfg(target_os = "linux")]
mod repair_linux;
#[cfg(target_os = "linux")]
mod reservation_candidates_linux;
#[cfg(target_os = "linux")]
mod runtime_linux;

#[cfg(not(target_os = "linux"))]
mod other;

pub use ipv6_allocator::{
    allocate_delegated_ipv6_prefix, allocate_ipv6_prefix, allocate_single_ipv6, ipv6_prefix_overlaps_any, IPv6PrefixIndex, IPV6_ASSIGNMENT_MODE_PREFIX_64, IPV6_ASSIGNMENT_MODE_SINGLE_128,
};
pub use persist_bridge::{append_bridge_block, build_persisted_bridge_block, interfaces_directive_paths};
pub use pve::{enrich_discovered_macs_with_pve_guest_nics, parse_pve_guest_nics};
pub use repair::{
    build_repair_interface_parent_map, build_repair_issue_map, detect_detached_pve_guest_link, parse_pve_bridge_bindings, pve_guest_link_candidates, repair_result_interface_names,
    summarize_repair_result,
};
pub use repair_links::{ensure_guest_link_attached, load_pve_bridge_bindings, load_pve_configs_from_globs, load_pve_guest_nics, repair_pve_bridge_links};
pub use reservation_candidates::{
    attach_discovered_mac_observed_ipv4s, build_reservation_candidates, build_reservation_candidates_with_infos, collect_observed_ipv4s_for_network, dedupe_discovered_macs,
    normalize_reservation_candidate_mac,
};
pub use runtime::{
    build_ipv4_plan, interface_spec_for_item, is_reserved_ipv4_host, normalize_ipv4_cidr, normalize_ipv4_gateway, normalize_ipv4_literal, DHCPv4Config, DHCPv4LeaseRecord, DHCPv4Reservation,
    DHCPv4RuntimeState, IPv4AddressSpec, IPv4Plan, IPv4Runtime, InterfaceSpec, NetOps, PreserveStateOnClose, Runtime, RuntimeStatus, MAX_DHCPV4_POOL_ADDRESSES,
};
pub use types::*;

#[cfg(target_os = "linux")]
pub use addr_reload_linux::can_skip_addr_reload;
#[cfg(target_os = "linux")]
pub use persist_bridge_linux::{persist_bridge, persist_bridge_at};
#[cfg(target_os = "linux")]
pub use repair_linux::{repair_host_state, LinuxRepairLinkOps};
#[cfg(target_os = "linux")]
pub use reservation_candidates_linux::{discover_reservation_candidates, discover_reservation_fdb_macs, discover_reservation_observed_ipv4s};
#[cfg(target_os = "linux")]
pub use runtime_linux::new_linux_net_ops;

#[cfg(not(target_os = "linux"))]
pub use other::*;

#[cfg(test)]
mod go_fixture_tests;

#[cfg(all(test, target_os = "linux"))]
mod linux_tests;
