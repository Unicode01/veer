//! Port of internal/managednet/reservation_ipv4.go: validation of a managed
//! network's IPv4 settings and the DHCP pool derived from them.

use std::net::{IpAddr, Ipv4Addr};

use anyhow::{anyhow, Result};
use veer_netservice::MAX_DHCPV4_POOL_ADDRESSES;
use veer_sys::goip::{self, IpNet};
use veer_sys::netutil::parse_ip_literal;

use crate::types::ManagedNetwork;

/// The validated IPv4 settings of a network (Go `reservationIPv4Plan`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReservationIPv4Plan {
    pub pool_start: Ipv4Addr,
    pub pool_end: Ipv4Addr,
    pub server_ip: Ipv4Addr,
    pub subnet: Subnet,
}

/// An IPv4 subnet: network address and prefix length (< 33).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Subnet {
    pub network: u32,
    pub prefix_len: u8,
}

impl Subnet {
    fn mask(&self) -> u32 {
        if self.prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix_len as u32)
        }
    }

    pub(crate) fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == self.network & self.mask()
    }

    /// Go `isManagedNetworkIPv4ReservedHost`: the network address, or the
    /// broadcast address of a /30 or larger subnet.
    pub(crate) fn is_reserved_host(&self, ip: Ipv4Addr) -> bool {
        let ip = u32::from(ip);
        ip == self.network || (self.prefix_len <= 30 && ip == self.network | !self.mask())
    }

    pub(crate) fn ipnet(&self) -> IpNet {
        IpNet::new(IpAddr::V4(Ipv4Addr::from(self.network)), self.prefix_len)
    }
}

pub(crate) fn build_reservation_ipv4_plan(network: &ManagedNetwork) -> Result<ReservationIPv4Plan> {
    let (_, server_ip, subnet) = normalize_managed_network_ipv4_cidr(&network.ipv4_cidr)?;
    normalize_managed_network_ipv4_gateway(&network.ipv4_gateway, server_ip)?;
    let (pool_start, pool_end) = normalize_managed_network_ipv4_pool(&network.ipv4_pool_start, &network.ipv4_pool_end, server_ip, subnet)?;
    Ok(ReservationIPv4Plan { pool_start, pool_end, server_ip, subnet })
}

/// Go `normalizeManagedNetworkIPv4CIDR`: the server address with its prefix
/// (`192.0.2.1/24`), the server address and the subnet. The address must be
/// a usable host of an IPv4 subnet.
pub(crate) fn normalize_managed_network_ipv4_cidr(value: &str) -> Result<(String, Ipv4Addr, Subnet)> {
    let text = value.trim();
    if text.is_empty() {
        return Err(anyhow!("ipv4_cidr is required"));
    }
    let invalid = || anyhow!("ipv4_cidr must be a valid IPv4 CIDR");
    let (ip, prefix) = goip::parse_cidr(text).map_err(|_| invalid())?;
    let ip4 = goip::to4(&ip).ok_or_else(invalid)?;
    // An IPv4-mapped IPv6 CIDR has a 128-bit mask.
    let IpAddr::V4(network) = prefix.ip else {
        return Err(invalid());
    };
    let subnet = Subnet { network: u32::from(network), prefix_len: prefix.prefix_len };
    if subnet.is_reserved_host(ip4) {
        return Err(anyhow!("ipv4_cidr must use a usable host address"));
    }
    Ok((format!("{ip4}/{}", prefix.prefix_len), ip4, subnet))
}

/// Go `normalizeManagedNetworkIPv4Gateway`: empty means the server address;
/// anything else must be that address.
pub(crate) fn normalize_managed_network_ipv4_gateway(value: &str, server_ip: Ipv4Addr) -> Result<Ipv4Addr> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(server_ip);
    }
    let normalized = normalize_managed_network_ipv4_literal(value).map_err(|err| anyhow!("ipv4_gateway {err:#}"))?;
    if normalized != server_ip {
        return Err(anyhow!("ipv4_gateway must match the host address in ipv4_cidr"));
    }
    Ok(normalized)
}

/// Go `normalizeManagedNetworkIPv4Pool`: empty ends default to the larger
/// side of the subnet's hosts around the server address (above it when the
/// server sits inside).
pub(crate) fn normalize_managed_network_ipv4_pool(start_value: &str, end_value: &str, server_ip: Ipv4Addr, subnet: Subnet) -> Result<(Ipv4Addr, Ipv4Addr)> {
    let (default_start, default_end) = derive_managed_network_ipv4_pool(server_ip, subnet)?;
    let start = match start_value.trim() {
        "" => default_start,
        text => normalize_managed_network_ipv4_literal(text).map_err(|err| anyhow!("ipv4_pool_start {err:#}"))?,
    };
    let end = match end_value.trim() {
        "" => default_end,
        text => normalize_managed_network_ipv4_literal(text).map_err(|err| anyhow!("ipv4_pool_end {err:#}"))?,
    };
    if !subnet.contains(start) || !subnet.contains(end) {
        return Err(anyhow!("ipv4_pool_start and ipv4_pool_end must stay inside ipv4_cidr"));
    }
    if start > end {
        return Err(anyhow!("ipv4_pool_start must be less than or equal to ipv4_pool_end"));
    }
    if (u32::from(end) - u32::from(start)) as u64 + 1 > MAX_DHCPV4_POOL_ADDRESSES as u64 {
        return Err(anyhow!("ipv4 pool cannot contain more than {} addresses", MAX_DHCPV4_POOL_ADDRESSES));
    }
    if start <= server_ip && server_ip <= end {
        return Err(anyhow!("ipv4 pool must not include the gateway address"));
    }
    if subnet.is_reserved_host(start) || subnet.is_reserved_host(end) {
        return Err(anyhow!("ipv4 pool must use usable host addresses"));
    }
    Ok((start, end))
}

/// Go `deriveManagedNetworkIPv4Pool`.
fn derive_managed_network_ipv4_pool(server_ip: Ipv4Addr, subnet: Subnet) -> Result<(Ipv4Addr, Ipv4Addr)> {
    let no_room = || anyhow!("ipv4_cidr does not leave room for a dhcp pool");
    if subnet.prefix_len >= 31 {
        return Err(no_room());
    }
    let network = subnet.network & subnet.mask();
    let (mut start, mut end) = (network + 1, (network | !subnet.mask()) - 1);
    let server = u32::from(server_ip);
    if start == server {
        start += 1;
    }
    if end == server {
        end -= 1;
    }
    if server > start && server < end {
        start = server + 1;
    }
    if start > end {
        return Err(no_room());
    }
    Ok((Ipv4Addr::from(start), Ipv4Addr::from(end)))
}

/// Go `normalizeManagedNetworkIPv4Literal`: a specific IPv4 address (an
/// IPv4-mapped IPv6 literal counts, as in Go).
pub(crate) fn normalize_managed_network_ipv4_literal(value: &str) -> Result<Ipv4Addr> {
    let Some(ip4) = parse_ip_literal(value).as_ref().and_then(goip::to4) else {
        return Err(anyhow!("must be a valid IPv4 address"));
    };
    if ip4.is_unspecified() {
        return Err(anyhow!("must be a specific IPv4 address"));
    }
    Ok(ip4)
}

/// The IPv4 address of a literal, if it is one (Go
/// `parseIPLiteral(text).To4()`).
pub(crate) fn ipv4_of_literal(value: &str) -> Option<Ipv4Addr> {
    parse_ip_literal(value).as_ref().and_then(goip::to4)
}
