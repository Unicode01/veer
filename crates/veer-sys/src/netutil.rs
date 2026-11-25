//! Port of internal/netutil (ip.go, ipv6_prefix.go, kernel.go, nat.go).
//!
//! Go's `net.IP` is an `Option<IpAddr>` / `IpAddr` here and `*net.IPNet` an
//! `Option<IpNet>`; see [`crate::goip`] for how the 4- and 16-byte forms map.

use std::net::IpAddr;

use anyhow::{anyhow, Result};

use crate::goip::{self, IpNet};

pub const FAMILY_IPV4: &str = "ipv4";
pub const FAMILY_IPV6: &str = "ipv6";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IPLiteralPairInfo {
    pub first_family: String,
    pub second_family: String,
}

impl IPLiteralPairInfo {
    pub fn mixed_family(&self) -> bool {
        !self.first_family.is_empty() && !self.second_family.is_empty() && self.first_family != self.second_family
    }

    pub fn uses_ipv6(&self) -> bool {
        self.first_family == FAMILY_IPV6 || self.second_family == FAMILY_IPV6
    }
}

/// Go `strings.TrimSpace` (ASCII and Unicode white space).
fn trim_space(s: &str) -> &str {
    s.trim()
}

pub fn normalize_ip_literal(value: &str) -> Result<String> {
    match parse_ip_literal(value) {
        Some(ip) => Ok(canonical_ip_literal(Some(&ip))),
        None => Err(anyhow!("must be a valid IP address")),
    }
}

pub fn parse_ip_literal(value: &str) -> Option<IpAddr> {
    let text = trim_space(value);
    if text.is_empty() {
        return None;
    }
    goip::parse_ip(text)
}

/// Go `netip.ParseAddr` of the trimmed value: the address with its zone.
pub fn parse_ip_literal_addr(value: &str) -> Option<(IpAddr, String)> {
    let text = trim_space(value);
    if text.is_empty() {
        return None;
    }
    goip::parse_addr(text).ok()
}

pub fn canonical_ip_literal(ip: Option<&IpAddr>) -> String {
    match ip {
        None => String::new(),
        Some(ip) => goip::ip_string(ip),
    }
}

/// Go `IPLiteralFamilyFromAddr`: IPv4 for IPv4 and IPv4-mapped addresses.
pub fn ip_literal_family_from_addr(addr: &IpAddr) -> &'static str {
    match addr {
        IpAddr::V4(_) => FAMILY_IPV4,
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => FAMILY_IPV4,
        IpAddr::V6(_) => FAMILY_IPV6,
    }
}

pub fn ip_literal_family(value: &str) -> &'static str {
    match parse_ip_literal_addr(value) {
        Some((addr, _)) => ip_literal_family_from_addr(&addr),
        None => "",
    }
}

pub fn ip_literal_is_wildcard(value: &str) -> bool {
    match parse_ip_literal_addr(value) {
        Some((IpAddr::V4(v4), _)) => v4.is_unspecified(),
        Some((IpAddr::V6(v6), _)) => v6.is_unspecified(),
        None => false,
    }
}

pub fn analyze_ip_literal_pair(a: &str, b: &str) -> IPLiteralPairInfo {
    let mut info = IPLiteralPairInfo::default();
    if let Some((addr, _)) = parse_ip_literal_addr(a) {
        info.first_family = ip_literal_family_from_addr(&addr).to_string();
    }
    if let Some((addr, _)) = parse_ip_literal_addr(b) {
        info.second_family = ip_literal_family_from_addr(&addr).to_string();
    }
    info
}

pub fn ip_literal_pair_is_pure_ipv4(a: &str, b: &str) -> bool {
    ip_literal_family(a) == FAMILY_IPV4 && ip_literal_family(b) == FAMILY_IPV4
}

pub fn is_visible_interface_ip(ip: Option<&IpAddr>) -> bool {
    let Some(ip) = ip else {
        return false;
    };
    if goip::is_unspecified(ip) || goip::is_multicast(ip) {
        return false;
    }
    if goip::to4(ip).is_none() && goip::is_link_local_unicast(ip) {
        return false;
    }
    true
}

pub fn tcp_listen_network_for_ip(bind_ip: &str) -> &'static str {
    match ip_literal_family(bind_ip) {
        FAMILY_IPV6 => "tcp6",
        FAMILY_IPV4 => "tcp4",
        _ => "tcp",
    }
}

/// Go `net.SplitHostPort`: the host and port of "host:port", "[host]:port".
pub fn split_host_port(hostport: &str) -> Result<(String, String)> {
    let missing_port = || anyhow!("address {hostport}: missing port in address");
    let too_many = || anyhow!("address {hostport}: too many colons in address");
    let i = hostport.rfind(':').ok_or_else(missing_port)?;
    let (host, j, k);
    if hostport.starts_with('[') {
        let end = hostport.find(']').ok_or_else(|| anyhow!("address {hostport}: missing ']' in address"))?;
        if end + 1 == hostport.len() {
            return Err(missing_port());
        } else if end + 1 != i {
            if hostport.as_bytes()[end + 1] == b':' {
                return Err(too_many());
            }
            return Err(anyhow!("address {hostport}: missing port in address"));
        }
        host = &hostport[1..end];
        j = 1;
        k = end + 1;
    } else {
        host = &hostport[..i];
        if host.contains(':') {
            return Err(too_many());
        }
        j = 0;
        k = 0;
    }
    if hostport[j..].contains('[') {
        return Err(anyhow!("address {hostport}: unexpected '[' in address"));
    }
    if hostport[k..].contains(']') {
        return Err(anyhow!("address {hostport}: unexpected ']' in address"));
    }
    Ok((host.to_string(), hostport[i + 1..].to_string()))
}

pub fn tcp_listen_network_for_addr(addr: &str) -> &'static str {
    match split_host_port(addr) {
        Ok((host, _)) => tcp_listen_network_for_ip(&host),
        Err(_) => "tcp",
    }
}

pub fn udp_listen_network_for_ip(bind_ip: &str) -> &'static str {
    match ip_literal_family(bind_ip) {
        FAMILY_IPV6 => "udp6",
        FAMILY_IPV4 => "udp4",
        _ => "udp",
    }
}

pub fn udp_network_for_ip(ip: Option<&IpAddr>) -> &'static str {
    match ip {
        None => "udp",
        Some(ip) if goip::to4(ip).is_some() => "udp4",
        Some(_) => "udp6",
    }
}

pub fn ipv4_bytes_to_uint32(ip: Option<&IpAddr>) -> u32 {
    match ip.and_then(goip::to4) {
        Some(v4) => u32::from_be_bytes(v4.octets()),
        None => 0,
    }
}

// ---- ipv6_prefix.go ----

/// Validates and canonicalizes an IPv6 CIDR prefix.
pub fn normalize_ipv6_prefix(value: &str) -> Result<(String, IpNet)> {
    let text = trim_space(value);
    if text.is_empty() {
        return Err(anyhow!("is required"));
    }
    let invalid = || anyhow!("must be a valid IPv6 CIDR prefix");
    let (ip, prefix) = goip::parse_cidr(text).map_err(|_| invalid())?;
    if goip::to4(&ip).is_some() {
        return Err(invalid());
    }
    let ip16 = IpAddr::from(goip::to16(&ip));
    let masked = goip::mask_bytes(&goip::ip_bytes(&ip16), &prefix.mask()).ok_or_else(invalid)?;
    let net_ip = goip::ip_from_bytes(&masked).ok_or_else(invalid)?;
    if goip::to4(&net_ip).is_some() {
        return Err(invalid());
    }
    let prefix = IpNet::new(net_ip, prefix.prefix_len);
    Ok((prefix.to_string(), prefix))
}

pub fn ipv6_prefix_contains(parent: Option<&IpNet>, child: Option<&IpNet>) -> bool {
    let (Some(parent), Some(child)) = (parent, child) else {
        return false;
    };
    let (parent_ones, parent_bits) = parent.size();
    let (child_ones, child_bits) = child.size();
    if parent_ones < 0 || child_ones < 0 || parent_bits != 128 || child_bits != 128 || child_ones < parent_ones {
        return false;
    }
    match child.masked_ip() {
        Some(child_ip) => parent.contains(&child_ip),
        None => false,
    }
}

pub fn ipv6_prefixes_overlap(a: Option<&IpNet>, b: Option<&IpNet>) -> bool {
    let (Some(a), Some(b)) = (a, b) else {
        return false;
    };
    let (a_ones, a_bits) = a.size();
    let (b_ones, b_bits) = b.size();
    if a_ones < 0 || b_ones < 0 || a_bits != 128 || b_bits != 128 {
        return false;
    }
    let contains = |net: &IpNet, ip: Option<IpAddr>| ip.is_some_and(|ip| net.contains(&ip));
    contains(a, b.masked_ip()) || contains(b, a.masked_ip())
}

pub fn clone_ip_net(prefix: Option<&IpNet>) -> Option<IpNet> {
    prefix.copied()
}

/// Keeps the assigned subnet/host bits while replacing the parent bits with
/// the current parent prefix.
pub fn rebase_ipv6_prefix_within_parent(stored_parent: Option<&IpNet>, current_parent: Option<&IpNet>, assigned: Option<&IpNet>) -> Result<IpNet> {
    let (Some(stored_parent), Some(current_parent), Some(assigned)) = (stored_parent, current_parent, assigned) else {
        return Err(anyhow!("stored parent, current parent, and assigned prefix are required"));
    };
    let (stored_ones, stored_bits) = stored_parent.size();
    let (current_ones, current_bits) = current_parent.size();
    let (assigned_ones, assigned_bits) = assigned.size();
    if stored_ones < 0 || current_ones < 0 || assigned_ones < 0 || stored_bits != 128 || current_bits != 128 || assigned_bits != 128 {
        return Err(anyhow!("all prefixes must be valid IPv6 prefixes"));
    }
    if stored_ones != current_ones {
        return Err(anyhow!("parent prefix length changed from /{stored_ones} to /{current_ones}"));
    }
    if assigned_ones < stored_ones {
        return Err(anyhow!("assigned prefix {assigned} is shorter than parent prefix {stored_parent}"));
    }
    let current_ip = current_parent.masked_ip().map(|ip| goip::to16(&ip));
    let Some(current_ip) = current_ip else {
        return Err(anyhow!("current parent prefix {current_parent} must use a valid IPv6 address"));
    };
    let assigned_ip = assigned.masked_ip().map(|ip| goip::to16(&ip));
    let Some(assigned_ip) = assigned_ip else {
        return Err(anyhow!("assigned prefix {assigned} must use a valid IPv6 address"));
    };
    let mut ip = current_ip;
    for bit_pos in stored_ones..assigned_ones {
        set_ipv6_bit(&mut ip, bit_pos, ipv6_bit_is_set(&assigned_ip, bit_pos));
    }
    let masked = goip::mask_bytes(&ip, &goip::cidr_mask(assigned_ones, 128).expect("valid mask")).expect("16-byte mask");
    let ip = goip::ip_from_bytes(&masked).expect("16 bytes");
    // The result keeps the assigned prefix's mask (16 bytes).
    Ok(IpNet::new(ip, assigned.prefix_len))
}

pub fn ipv6_bit_is_set(ip: &[u8; 16], bit_pos: i32) -> bool {
    if !(0..128).contains(&bit_pos) {
        return false;
    }
    let byte_index = (bit_pos / 8) as usize;
    let bit_index = 7 - (bit_pos % 8);
    ip[byte_index] & (1 << bit_index) != 0
}

pub fn set_ipv6_bit(ip: &mut [u8; 16], bit_pos: i32, on: bool) {
    if !(0..128).contains(&bit_pos) {
        return;
    }
    let byte_index = (bit_pos / 8) as usize;
    let bit_index = 7 - (bit_pos % 8);
    if on {
        ip[byte_index] |= 1 << bit_index;
    } else {
        ip[byte_index] &= !(1 << bit_index);
    }
}

// ---- kernel.go ----

pub fn kernel_family_label(family: &str) -> &'static str {
    match family {
        FAMILY_IPV6 => "IPv6",
        _ => "IPv4",
    }
}

/// Go `NormalizeKernelFamilyIP`: the IPv4 form for IPv4, the 16-byte form of
/// a non-IPv4 address for IPv6.
pub fn normalize_kernel_family_ip(ip: Option<&IpAddr>, family: &str) -> Option<IpAddr> {
    let ip = ip?;
    match family {
        FAMILY_IPV6 => {
            if goip::to4(ip).is_some() {
                return None;
            }
            Some(IpAddr::from(goip::to16(ip)))
        }
        _ => goip::to4(ip).map(IpAddr::V4),
    }
}

pub fn zero_kernel_family_ip(family: &str) -> IpAddr {
    match family {
        FAMILY_IPV6 => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        // Go's net.IPv4zero is the 16-byte form of 0.0.0.0.
        _ => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
    }
}

pub fn parse_kernel_explicit_ip(text: &str, family: &str) -> Result<IpAddr> {
    let label = kernel_family_label(family);
    let ip = goip::parse_ip(text).ok_or_else(|| anyhow!("invalid {label} address"))?;
    let ip = normalize_kernel_family_ip(Some(&ip), family).ok_or_else(|| anyhow!("invalid {label} address"))?;
    if goip::is_unspecified(&ip) {
        return Err(anyhow!("must be an explicit {label} address"));
    }
    Ok(ip)
}

/// Go `ParseKernelInboundIP`: the address and whether it is the wildcard.
pub fn parse_kernel_inbound_ip(text: &str, family: &str) -> Result<(IpAddr, bool)> {
    let label = kernel_family_label(family);
    let ip = goip::parse_ip(text).ok_or_else(|| anyhow!("invalid {label} address"))?;
    let ip = normalize_kernel_family_ip(Some(&ip), family).ok_or_else(|| anyhow!("invalid {label} address"))?;
    if goip::is_unspecified(&ip) {
        return Ok((zero_kernel_family_ip(family), true));
    }
    Ok((ip, false))
}

/// Go `SplitKernelUsableSourceIPs`: the usable and the link-local addresses
/// of `family`, each without duplicates, in order. `None` for no input.
pub fn split_kernel_usable_source_ips(addrs: &[IpAddr], family: &str) -> (Vec<IpAddr>, Vec<IpAddr>) {
    let mut usable = Vec::with_capacity(addrs.len());
    let mut link_local = Vec::with_capacity(addrs.len());
    let mut seen_usable = std::collections::HashSet::new();
    let mut seen_link_local = std::collections::HashSet::new();
    for raw in addrs {
        let Some(ip) = normalize_kernel_family_ip(Some(raw), family) else {
            continue;
        };
        if goip::is_loopback(&ip) || goip::is_unspecified(&ip) {
            continue;
        }
        let key = canonical_ip_literal(Some(&ip));
        if goip::is_link_local_unicast(&ip) {
            if seen_link_local.insert(key) {
                link_local.push(ip);
            }
            continue;
        }
        if seen_usable.insert(key) {
            usable.push(ip);
        }
    }
    (usable, link_local)
}

pub fn select_kernel_auto_source_ip(iface_name: &str, family: &str, usable: &[IpAddr], link_local: &[IpAddr]) -> Result<IpAddr> {
    let label = kernel_family_label(family);
    if usable.len() == 1 {
        return Ok(usable[0]);
    }
    if usable.len() > 1 {
        return Err(anyhow!(
            "auto outbound source {label} on {:?} is ambiguous ({} {label} addresses assigned); set out_source_ip explicitly",
            iface_name,
            usable.len()
        ));
    }
    if link_local.len() == 1 {
        return Ok(link_local[0]);
    }
    if link_local.len() > 1 {
        return Err(anyhow!(
            "auto outbound source {label} on {:?} is ambiguous ({} link-local {label} addresses assigned); set out_source_ip explicitly",
            iface_name,
            link_local.len()
        ));
    }
    Err(anyhow!("no {label} address is assigned"))
}

// ---- nat.go ----

pub const KERNEL_DEFAULT_NAT_PORT_MIN: i64 = 20000;
pub const KERNEL_DEFAULT_NAT_PORT_MAX: i64 = 65535;
pub const KERNEL_MINIMUM_ALLOWED_NAT_PORT: i64 = 1024;
pub const KERNEL_MAXIMUM_ALLOWED_NAT_PORT: i64 = 65535;

pub fn normalize_kernel_nat_port_range(port_min: i64, port_max: i64) -> Result<(i64, i64)> {
    let port_min = if port_min <= 0 { KERNEL_DEFAULT_NAT_PORT_MIN } else { port_min };
    let port_max = if port_max <= 0 { KERNEL_DEFAULT_NAT_PORT_MAX } else { port_max };
    let allowed = KERNEL_MINIMUM_ALLOWED_NAT_PORT..=KERNEL_MAXIMUM_ALLOWED_NAT_PORT;
    if !allowed.contains(&port_min) {
        return Err(anyhow!("kernel_nat_port_min must be within {KERNEL_MINIMUM_ALLOWED_NAT_PORT}-{KERNEL_MAXIMUM_ALLOWED_NAT_PORT}"));
    }
    if !allowed.contains(&port_max) {
        return Err(anyhow!("kernel_nat_port_max must be within {KERNEL_MINIMUM_ALLOWED_NAT_PORT}-{KERNEL_MAXIMUM_ALLOWED_NAT_PORT}"));
    }
    if port_min > port_max {
        return Err(anyhow!("kernel_nat_port_min must be less than or equal to kernel_nat_port_max"));
    }
    Ok((port_min, port_max))
}

pub fn effective_kernel_nat_port_range(port_min: i64, port_max: i64) -> (i64, i64) {
    normalize_kernel_nat_port_range(port_min, port_max).unwrap_or((KERNEL_DEFAULT_NAT_PORT_MIN, KERNEL_DEFAULT_NAT_PORT_MAX))
}

/// Returns the ports of the NAT pool [pool_min, pool_max] that the host's own
/// connections do not take: the pool less the ephemeral range the kernel
/// picks local ports from. Of the two parts the overlap can leave, the larger
/// wins, the lower one on a tie. A pool entirely inside the ephemeral range
/// is kept as configured, and `shared` then reports that it still overlaps.
/// An unknown ephemeral range (ephemeral_min <= 0) leaves the pool.
pub fn kernel_nat_port_window(pool_min: i64, pool_max: i64, ephemeral_min: i64, ephemeral_max: i64) -> (i64, i64, bool) {
    if ephemeral_min <= 0 || ephemeral_max < ephemeral_min || pool_max < ephemeral_min || pool_min > ephemeral_max {
        return (pool_min, pool_max, false);
    }
    let below = ephemeral_min - pool_min;
    let above = pool_max - ephemeral_max;
    if below <= 0 && above <= 0 {
        (pool_min, pool_max, true)
    } else if below >= above {
        (pool_min, ephemeral_min - 1, false)
    } else {
        (ephemeral_max + 1, pool_max, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn must_ipv6_prefix(text: &str) -> IpNet {
        normalize_ipv6_prefix(text).unwrap_or_else(|err| panic!("NormalizeIPv6Prefix({text:?}) error = {err}")).1
    }

    #[test]
    fn normalize_ipv6_prefix_canonicalizes() {
        let (text, prefix) = normalize_ipv6_prefix(" 2001:db8:1::1234/64 ").unwrap();
        assert_eq!(text, "2001:db8:1::/64");
        assert_eq!(prefix.to_string(), text);
        assert!(normalize_ipv6_prefix("192.0.2.0/24").is_err());
        assert_eq!(normalize_ipv6_prefix(" ").unwrap_err().to_string(), "is required");
    }

    #[test]
    fn ipv6_prefix_relations() {
        let parent = must_ipv6_prefix("2001:db8:1::/48");
        let child = must_ipv6_prefix("2001:db8:1:42::/64");
        let outside = must_ipv6_prefix("2001:db9::/48");
        assert!(ipv6_prefix_contains(Some(&parent), Some(&child)));
        assert!(!ipv6_prefix_contains(Some(&child), Some(&parent)));
        assert!(ipv6_prefixes_overlap(Some(&parent), Some(&child)));
        assert!(!ipv6_prefixes_overlap(Some(&parent), Some(&outside)));
    }

    #[test]
    fn rebase_ipv6_prefix_within_parent_keeps_subnet_bits() {
        let stored = must_ipv6_prefix("2001:db8:1000::/48");
        let current = must_ipv6_prefix("2001:db8:2000::/48");
        let assigned = must_ipv6_prefix("2001:db8:1000:42::/64");
        let rebased = rebase_ipv6_prefix_within_parent(Some(&stored), Some(&current), Some(&assigned)).unwrap();
        assert_eq!(rebased.to_string(), "2001:db8:2000:42::/64");
    }

    #[test]
    fn kernel_nat_port_window_skips_the_host_ephemeral_range() {
        for (name, pool_min, pool_max, eph_min, eph_max, want_min, want_max, want_shared) in [
            ("default", 20000, 65535, 32768, 60999, 20000, 32767, false),
            ("upper part larger", 30000, 65535, 32768, 40000, 40001, 65535, false),
            ("tie keeps the lower part", 1100, 1300, 1150, 1250, 1100, 1149, false),
            ("pool below the range", 20000, 30000, 32768, 60999, 20000, 30000, false),
            ("pool above the range", 61000, 65535, 32768, 60999, 61000, 65535, false),
            ("pool inside the range", 40000, 50000, 32768, 60999, 40000, 50000, true),
            ("pool equals the range", 32768, 60999, 32768, 60999, 32768, 60999, true),
            ("range unknown", 20000, 65535, 0, 0, 20000, 65535, false),
            ("range inverted", 20000, 65535, 50000, 40000, 20000, 65535, false),
        ] {
            assert_eq!(kernel_nat_port_window(pool_min, pool_max, eph_min, eph_max), (want_min, want_max, want_shared), "{name}");
        }
    }

    #[test]
    fn literal_helpers_follow_go() {
        assert_eq!(normalize_ip_literal(" ::ffff:10.0.0.1 ").unwrap(), "10.0.0.1");
        assert_eq!(normalize_ip_literal("x").unwrap_err().to_string(), "must be a valid IP address");
        assert_eq!(ip_literal_family("fe80::1%eth0"), FAMILY_IPV6);
        assert_eq!(ip_literal_family("::ffff:1.2.3.4"), FAMILY_IPV4);
        assert!(ip_literal_is_wildcard("::"));
        assert_eq!(tcp_listen_network_for_addr("[::1]:80"), "tcp6");
        assert_eq!(tcp_listen_network_for_addr("1.2.3.4:80"), "tcp4");
        assert_eq!(tcp_listen_network_for_addr(":80"), "tcp");
        assert_eq!(tcp_listen_network_for_addr("nonsense"), "tcp");
        assert!(analyze_ip_literal_pair("1.2.3.4", "::1").mixed_family());
        assert_eq!(ipv4_bytes_to_uint32(Some(&"1.2.3.4".parse().unwrap())), 0x01020304);
        let (usable, link_local) = split_kernel_usable_source_ips(
            &["10.0.0.1".parse().unwrap(), "fe80::1".parse().unwrap(), "2001:db8::1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            FAMILY_IPV6,
        );
        assert_eq!(usable.len(), 1);
        assert_eq!(link_local.len(), 1);
        assert_eq!(
            select_kernel_auto_source_ip("eth0", FAMILY_IPV4, &[], &[]).unwrap_err().to_string(),
            "no IPv4 address is assigned"
        );
        assert_eq!(
            select_kernel_auto_source_ip("eth0", FAMILY_IPV4, &["10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap()], &[]).unwrap_err().to_string(),
            "auto outbound source IPv4 on \"eth0\" is ambiguous (2 IPv4 addresses assigned); set out_source_ip explicitly"
        );
        assert_eq!(effective_kernel_nat_port_range(0, 0), (20000, 65535));
        assert_eq!(
            normalize_kernel_nat_port_range(100, 0).unwrap_err().to_string(),
            "kernel_nat_port_min must be within 1024-65535"
        );
    }
}
