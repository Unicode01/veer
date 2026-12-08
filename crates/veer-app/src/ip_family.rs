//! Port of internal/app/ip_family.go: thin wrappers over internal/netutil
//! (veer_sys::netutil).

use std::net::IpAddr;

use anyhow::Result;
use veer_sys::netutil;

pub use veer_sys::netutil::{
    FAMILY_IPV4 as IP_FAMILY_IPV4, FAMILY_IPV6 as IP_FAMILY_IPV6, KERNEL_DEFAULT_NAT_PORT_MAX, KERNEL_DEFAULT_NAT_PORT_MIN,
    KERNEL_MAXIMUM_ALLOWED_NAT_PORT, KERNEL_MINIMUM_ALLOWED_NAT_PORT,
};

/// Go `ipLiteralPairInfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpLiteralPairInfo {
    pub first_family: String,
    pub second_family: String,
}

impl IpLiteralPairInfo {
    pub fn mixed_family(&self) -> bool {
        !self.first_family.is_empty() && !self.second_family.is_empty() && self.first_family != self.second_family
    }

    pub fn uses_ipv6(&self) -> bool {
        self.first_family == IP_FAMILY_IPV6 || self.second_family == IP_FAMILY_IPV6
    }
}

pub fn normalize_ip_literal(value: &str) -> Result<String> {
    netutil::normalize_ip_literal(value)
}

pub fn parse_ip_literal(value: &str) -> Option<IpAddr> {
    netutil::parse_ip_literal(value)
}

pub fn canonical_ip_literal(ip: Option<&IpAddr>) -> String {
    netutil::canonical_ip_literal(ip)
}

pub fn ip_literal_family(value: &str) -> &'static str {
    netutil::ip_literal_family(value)
}

pub fn ip_literal_is_wildcard(value: &str) -> bool {
    netutil::ip_literal_is_wildcard(value)
}

pub fn analyze_ip_literal_pair(a: &str, b: &str) -> IpLiteralPairInfo {
    let info = netutil::analyze_ip_literal_pair(a, b);
    IpLiteralPairInfo { first_family: info.first_family.to_string(), second_family: info.second_family.to_string() }
}

pub fn ip_literal_pair_is_pure_ipv4(a: &str, b: &str) -> bool {
    netutil::ip_literal_pair_is_pure_ipv4(a, b)
}

pub fn is_visible_interface_ip(ip: Option<&IpAddr>) -> bool {
    netutil::is_visible_interface_ip(ip)
}

pub fn tcp_listen_network_for_ip(bind_ip: &str) -> &'static str {
    netutil::tcp_listen_network_for_ip(bind_ip)
}

pub fn tcp_listen_network_for_addr(addr: &str) -> &'static str {
    netutil::tcp_listen_network_for_addr(addr)
}

pub fn udp_listen_network_for_ip(bind_ip: &str) -> &'static str {
    netutil::udp_listen_network_for_ip(bind_ip)
}

pub fn ipv4_bytes_to_uint32(ip: Option<&IpAddr>) -> u32 {
    netutil::ipv4_bytes_to_uint32(ip)
}

pub fn kernel_family_label(family: &str) -> &'static str {
    netutil::kernel_family_label(family)
}

pub fn normalize_kernel_family_ip(ip: Option<&IpAddr>, family: &str) -> Option<IpAddr> {
    netutil::normalize_kernel_family_ip(ip, family)
}

pub fn parse_kernel_explicit_ip(text: &str, family: &str) -> Result<IpAddr> {
    netutil::parse_kernel_explicit_ip(text, family)
}

pub fn parse_kernel_inbound_ip(text: &str, family: &str) -> Result<(IpAddr, bool)> {
    netutil::parse_kernel_inbound_ip(text, family)
}

pub fn split_kernel_usable_source_ips(addrs: &[IpAddr], family: &str) -> (Vec<IpAddr>, Vec<IpAddr>) {
    netutil::split_kernel_usable_source_ips(addrs, family)
}

pub fn select_kernel_auto_source_ip(iface_name: &str, family: &str, usable: &[IpAddr], link_local: &[IpAddr]) -> Result<IpAddr> {
    netutil::select_kernel_auto_source_ip(iface_name, family, usable, link_local)
}

pub fn normalize_kernel_nat_port_range(port_min: i64, port_max: i64) -> Result<(i64, i64)> {
    netutil::normalize_kernel_nat_port_range(port_min, port_max)
}

pub fn effective_kernel_nat_port_range(port_min: i64, port_max: i64) -> (i64, i64) {
    netutil::effective_kernel_nat_port_range(port_min, port_max)
}
