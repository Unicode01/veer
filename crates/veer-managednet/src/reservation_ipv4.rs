//! Port of internal/managednet/reservation_ipv4.go.

use anyhow::{anyhow, Result};

use crate::gocompat::{self, IPMask, IPNet, IP};
use crate::helpers::{canonical_ip_literal, parse_ip_literal};
use crate::runtime::MAX_DHCPV4_POOL_ADDRESSES;
use crate::types::ManagedNetwork;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReservationIPv4Plan {
    pub pool_start: String,
    pub pool_end: String,
    pub server_ip: String,
    pub subnet: IPNet,
}

pub(crate) fn build_reservation_ipv4_plan(network: &ManagedNetwork) -> Result<ReservationIPv4Plan> {
    let (_, server_ip, subnet) = normalize_managed_network_ipv4_cidr(&network.ipv4_cidr)?;
    normalize_managed_network_ipv4_gateway(&network.ipv4_gateway, &server_ip)?;
    let (pool_start, pool_end) = normalize_managed_network_ipv4_pool(&network.ipv4_pool_start, &network.ipv4_pool_end, &server_ip, Some(&subnet))?;
    Ok(ReservationIPv4Plan { pool_start, pool_end, server_ip, subnet })
}

/// Go `normalizeManagedNetworkIPv4CIDR`: (server CIDR, server IP, subnet).
pub(crate) fn normalize_managed_network_ipv4_cidr(value: &str) -> Result<(String, String, IPNet)> {
    let text = gocompat::trim_space(value);
    if text.is_empty() {
        return Err(anyhow!("ipv4_cidr is required"));
    }
    let invalid = || anyhow!("ipv4_cidr must be a valid IPv4 CIDR");
    let (ip, prefix) = gocompat::parse_cidr(text).ok_or_else(invalid)?;
    let ip4 = ip.to4().ok_or_else(invalid)?;
    let network_ip = prefix.ip.mask(&prefix.mask).to4().ok_or_else(invalid)?;
    let (_, bits) = prefix.mask.size();
    if bits != 32 {
        return Err(invalid());
    }
    let server_ip = canonical_ip_literal(&ip4);
    if is_managed_network_ipv4_reserved_host(&ip4, &network_ip, &prefix.mask) {
        return Err(anyhow!("ipv4_cidr must use a usable host address"));
    }
    let server_cidr = IPNet { ip: ip4, mask: prefix.mask.clone() }.go_string();
    Ok((server_cidr, server_ip, IPNet { ip: network_ip, mask: prefix.mask }))
}

pub(crate) fn normalize_managed_network_ipv4_gateway(value: &str, server_ip: &str) -> Result<String> {
    let server_ip = gocompat::trim_space(server_ip);
    if server_ip.is_empty() {
        return Err(anyhow!("gateway is unavailable"));
    }
    let value = gocompat::trim_space(value);
    if value.is_empty() {
        return Ok(server_ip.to_string());
    }
    let normalized = normalize_managed_network_ipv4_literal(value).map_err(|err| anyhow!("ipv4_gateway {err:#}"))?;
    if normalized != server_ip {
        return Err(anyhow!("ipv4_gateway must match the host address in ipv4_cidr"));
    }
    Ok(normalized)
}

pub(crate) fn normalize_managed_network_ipv4_pool(start_value: &str, end_value: &str, server_ip: &str, subnet: Option<&IPNet>) -> Result<(String, String)> {
    let Some(subnet) = subnet else {
        return Err(anyhow!("ipv4 pool requires a valid subnet"));
    };
    let (default_start, default_end) = derive_managed_network_ipv4_pool(server_ip, subnet)?;
    let mut start = gocompat::trim_space(start_value).to_string();
    let mut end = gocompat::trim_space(end_value).to_string();
    if start.is_empty() {
        start = default_start;
    }
    if end.is_empty() {
        end = default_end;
    }

    let start_ip = normalize_managed_network_ipv4_literal(&start).map_err(|err| anyhow!("ipv4_pool_start {err:#}"))?;
    let end_ip = normalize_managed_network_ipv4_literal(&end).map_err(|err| anyhow!("ipv4_pool_end {err:#}"))?;
    if !subnet.contains(&parse_ip_literal(&start_ip)) || !subnet.contains(&parse_ip_literal(&end_ip)) {
        return Err(anyhow!("ipv4_pool_start and ipv4_pool_end must stay inside ipv4_cidr"));
    }
    if compare_managed_network_ipv4(&start_ip, &end_ip) > 0 {
        return Err(anyhow!("ipv4_pool_start must be less than or equal to ipv4_pool_end"));
    }
    let pool_size = managed_network_ipv4_literal_to_u32(&end_ip) as u64 - managed_network_ipv4_literal_to_u32(&start_ip) as u64 + 1;
    if pool_size > MAX_DHCPV4_POOL_ADDRESSES {
        return Err(anyhow!("ipv4 pool cannot contain more than {} addresses", MAX_DHCPV4_POOL_ADDRESSES));
    }
    if start_ip == server_ip || end_ip == server_ip || ip_range_contains_managed_network_ipv4(&start_ip, &end_ip, server_ip) {
        return Err(anyhow!("ipv4 pool must not include the gateway address"));
    }
    let subnet_ip4 = subnet.ip.to4().unwrap_or_default();
    let start4 = parse_ip_literal(&start_ip).to4().unwrap_or_default();
    let end4 = parse_ip_literal(&end_ip).to4().unwrap_or_default();
    if is_managed_network_ipv4_reserved_host(&start4, &subnet_ip4, &subnet.mask) || is_managed_network_ipv4_reserved_host(&end4, &subnet_ip4, &subnet.mask) {
        return Err(anyhow!("ipv4 pool must use usable host addresses"));
    }
    Ok((start_ip, end_ip))
}

pub(crate) fn derive_managed_network_ipv4_pool(server_ip: &str, subnet: &IPNet) -> Result<(String, String)> {
    let no_room = || anyhow!("ipv4_cidr does not leave room for a dhcp pool");
    let (mut start, mut end) = managed_network_ipv4_host_range(subnet).ok_or_else(no_room)?;
    let server = managed_network_ipv4_to_u32(&parse_ip_literal(server_ip));
    if start == server {
        start = start.wrapping_add(1);
    }
    if end == server {
        end = end.wrapping_sub(1);
    }
    if server > start && server < end {
        start = server + 1;
    }
    if start > end {
        return Err(no_room());
    }
    Ok((u32_to_ipv4(start).go_string(), u32_to_ipv4(end).go_string()))
}

fn managed_network_ipv4_host_range(subnet: &IPNet) -> Option<(u32, u32)> {
    if subnet.ip.is_nil() {
        return None;
    }
    let (ones, bits) = subnet.mask.size();
    if bits != 32 || ones >= 31 {
        return None;
    }
    let network = managed_network_ipv4_to_u32(&subnet.ip);
    let mask = managed_network_ipv4_to_u32(&IP(subnet.mask.0.clone()));
    let broadcast = network | !mask;
    let start = network.wrapping_add(1);
    let end = broadcast.wrapping_sub(1);
    if start <= end {
        Some((start, end))
    } else {
        None
    }
}

pub(crate) fn normalize_managed_network_ipv4_literal(value: &str) -> Result<String> {
    let ip = parse_ip_literal(value);
    let Some(ip4) = ip.to4() else {
        return Err(anyhow!("must be a valid IPv4 address"));
    };
    if ip4.is_unspecified() {
        return Err(anyhow!("must be a specific IPv4 address"));
    }
    Ok(ip4.go_string())
}

/// Go `isManagedNetworkIPv4ReservedHost`: the network address, or the
/// broadcast address of a /30 or larger subnet. Anything that is not IPv4
/// counts as reserved.
pub(crate) fn is_managed_network_ipv4_reserved_host(ip: &IP, network: &IP, mask: &IPMask) -> bool {
    let (Some(ip4), Some(network4), Some(mask4)) = (ip.to4(), network.to4(), IP(mask.0.clone()).to4()) else {
        return true;
    };
    let (ones, bits) = mask.size();
    if bits != 32 {
        return true;
    }
    let network_value = managed_network_ipv4_to_u32(&network4);
    let ip_value = managed_network_ipv4_to_u32(&ip4);
    if ip_value == network_value {
        return true;
    }
    if ones <= 30 {
        let broadcast = network_value | !managed_network_ipv4_to_u32(&mask4);
        if ip_value == broadcast {
            return true;
        }
    }
    false
}

pub(crate) fn compare_managed_network_ipv4(a: &str, b: &str) -> i32 {
    let a_value = managed_network_ipv4_literal_to_u32(a);
    let b_value = managed_network_ipv4_literal_to_u32(b);
    match a_value.cmp(&b_value) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Greater => 1,
        std::cmp::Ordering::Equal => 0,
    }
}

fn ip_range_contains_managed_network_ipv4(start: &str, end: &str, value: &str) -> bool {
    let start_value = managed_network_ipv4_literal_to_u32(start);
    let end_value = managed_network_ipv4_literal_to_u32(end);
    let current = managed_network_ipv4_literal_to_u32(value);
    current >= start_value && current <= end_value
}

pub(crate) fn managed_network_ipv4_literal_to_u32(text: &str) -> u32 {
    managed_network_ipv4_to_u32(&parse_ip_literal(text))
}

pub(crate) fn managed_network_ipv4_to_u32(ip: &IP) -> u32 {
    match ip.to4() {
        Some(ip4) => u32::from_be_bytes([ip4.0[0], ip4.0[1], ip4.0[2], ip4.0[3]]),
        None => 0,
    }
}

pub(crate) fn u32_to_ipv4(value: u32) -> IP {
    let b = value.to_be_bytes();
    IP::v4(b[0], b[1], b[2], b[3])
}
