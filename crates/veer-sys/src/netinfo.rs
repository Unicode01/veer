//! Port of internal/netinfo (helpers.go, host_network_{linux,other}.go,
//! interface_inventory_{linux,other}.go): the interface inventory of the
//! panel's `/api/interfaces` and `/api/host-network`. The JSON types are
//! generated in `veer_model::netinfo`.

// The helpers serve the Linux inventory (and the portable tests).
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::net::IpAddr;

use veer_gocompat::json::GoSlice;
pub use veer_model::netinfo::{HostInterfaceAddress, HostNetworkInterface, InterfaceInfo};

use crate::goip::{self, IpNet};

const IP_FAMILY_IPV4: &str = "ipv4";
const IP_FAMILY_IPV6: &str = "ipv6";

fn is_visible_interface_ip(ip: &IpAddr) -> bool {
    if goip::is_unspecified(ip) || goip::is_multicast(ip) {
        return false;
    }
    !(goip::to4(ip).is_none() && goip::is_link_local_unicast(ip))
}

fn ip_family_for_ip(ip: &IpAddr) -> &'static str {
    if goip::to4(ip).is_some() {
        IP_FAMILY_IPV4
    } else {
        IP_FAMILY_IPV6
    }
}

/// Go `normalizeHostInterfaceAddress(ip, ipNet)`: the address in its
/// canonical form with the network it belongs to; `None` for addresses the
/// panel does not show.
fn normalize_host_interface_address(ipnet: Option<&IpNet>) -> Option<HostInterfaceAddress> {
    let ipnet = ipnet?;
    let ip = goip::canonical(&ipnet.ip);
    if !is_visible_interface_ip(&ip) {
        return None;
    }
    let (ones, bits) = ipnet.size();
    if bits <= 0 {
        return None;
    }
    // The mask in the address's own (canonical) length: a 16-byte mask on an
    // IPv4-mapped address keeps its last 32 bits, as Go's IP.Mask does.
    let (ones_in_form, form_bits) = match (&ip, bits) {
        (IpAddr::V4(_), 128) => (ones - 96, 32),
        _ => (ones, bits),
    };
    if ones_in_form < 0 {
        return None;
    }
    let network = goip::ip_mask(&ip, ones_in_form, form_bits)?;
    Some(HostInterfaceAddress {
        family: ip_family_for_ip(&ip).to_string(),
        ip: goip::ip_string(&ip),
        cidr: IpNet::new(network, ones_in_form as u8).to_string(),
        prefix_len: ones as i64,
    })
}

fn sort_host_interface_addresses(items: &mut [HostInterfaceAddress]) {
    items.sort_by(|a, b| (&a.family, &a.ip, &a.cidr, a.prefix_len).cmp(&(&b.family, &b.ip, &b.cidr, b.prefix_len)));
}

fn go_slice<T>(items: Vec<T>) -> GoSlice<T> {
    if items.is_empty() {
        GoSlice(None)
    } else {
        GoSlice(Some(items))
    }
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{HashMap, HashSet};

    use anyhow::Result;

    use super::*;
    use crate::netlink::{self, route, Route};
    use crate::nlretry;

    /// Go `LoadHostNetworkInterfaces`: every named link with its parent,
    /// visible addresses and whether a main-table default route uses it,
    /// sorted by name. The address and route dumps are best effort.
    pub fn load_host_network_interfaces() -> Result<Vec<HostNetworkInterface>> {
        let links = nlretry::link_list()?;
        let name_by_index: HashMap<i32, String> =
            links.iter().filter(|l| !l.attrs.name.trim().is_empty()).map(|l| (l.attrs.index, l.attrs.name.clone())).collect();
        let default_v4 = load_host_default_route_link_indexes(netlink::AF_INET);
        let default_v6 = load_host_default_route_link_indexes(netlink::AF_INET6);
        // One dump for every link's addresses, not one per link.
        let addrs_by_index = nlretry::addrs_by_link_index(netlink::AF_UNSPEC).ok();

        let mut result = Vec::with_capacity(links.len());
        for link in &links {
            let attrs = &link.attrs;
            if attrs.name.trim().is_empty() {
                continue;
            }
            let mut item = HostNetworkInterface {
                name: attrs.name.clone(),
                kind: link.link_type().trim().to_string(),
                default_i_pv4_route: default_v4.contains(&attrs.index),
                default_i_pv6_route: default_v6.contains(&attrs.index),
                ..Default::default()
            };
            item.parent = parent_name(&name_by_index, attrs.master_index, attrs.parent_index);
            let mut addresses = Vec::new();
            if let Some(by_index) = &addrs_by_index {
                let mut seen = HashSet::new();
                for addr in by_index.get(&attrs.index).map(Vec::as_slice).unwrap_or_default() {
                    let Some(address) = normalize_host_interface_address(addr.ipnet.as_ref()) else {
                        continue;
                    };
                    if seen.insert(format!("{}|{}", address.cidr, address.ip)) {
                        addresses.push(address);
                    }
                }
            }
            sort_host_interface_addresses(&mut addresses);
            item.addresses = go_slice(addresses);
            result.push(item);
        }
        result.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(result)
    }

    fn parent_name(name_by_index: &HashMap<i32, String>, master: i32, parent: i32) -> String {
        let index = if master > 0 { master } else { parent };
        if index > 0 {
            name_by_index.get(&index).cloned().unwrap_or_default()
        } else {
            String::new()
        }
    }

    /// The links a main-table default route of `family` goes out through
    /// (empty when the dump fails).
    fn load_host_default_route_link_indexes(family: i32) -> HashSet<i32> {
        match nlretry::route_list_filtered(family, Some(&Route::default()), 0) {
            Ok(routes) => collect_host_default_route_link_indexes(&routes),
            Err(_) => HashSet::new(),
        }
    }

    pub(crate) fn collect_host_default_route_link_indexes(routes: &[Route]) -> HashSet<i32> {
        let mut out = HashSet::new();
        for r in routes {
            if !(r.table == 0 || r.table == route::RT_TABLE_MAIN) || !host_route_is_default(r) {
                continue;
            }
            if r.link_index > 0 {
                out.insert(r.link_index);
            }
            for nh in &r.multi_path {
                if nh.link_index > 0 {
                    out.insert(nh.link_index);
                }
            }
        }
        out
    }

    fn host_route_is_default(r: &Route) -> bool {
        match &r.dst {
            None => true,
            Some(dst) => {
                let (ones, bits) = dst.size();
                ones == 0 && bits > 0 && goip::is_unspecified(&dst.ip)
            }
        }
    }

    /// Go `LoadInterfaceInfos`: every named link with its visible addresses
    /// (and the IPv4 networks they belong to), parent and kind, sorted by
    /// name.
    pub fn load_interface_infos() -> Result<Vec<InterfaceInfo>> {
        let links = nlretry::link_list()?;
        let name_by_index: HashMap<i32, String> =
            links.iter().filter(|l| !l.attrs.name.trim().is_empty()).map(|l| (l.attrs.index, l.attrs.name.clone())).collect();
        // One dump for every link's addresses, not one per link.
        let addrs_by_index = nlretry::addrs_by_link_index(netlink::AF_UNSPEC).ok();

        let mut result = Vec::with_capacity(links.len());
        for link in &links {
            let attrs = &link.attrs;
            if attrs.name.trim().is_empty() {
                continue;
            }
            let mut info = InterfaceInfo { name: attrs.name.clone(), kind: link.link_type().trim().to_string(), ..Default::default() };
            info.parent = parent_name(&name_by_index, attrs.master_index, attrs.parent_index);
            let (mut addrs, mut networks) = (Vec::new(), Vec::new());
            if let Some(by_index) = &addrs_by_index {
                let (mut seen, mut seen_networks) = (HashSet::new(), HashSet::new());
                for addr in by_index.get(&attrs.index).map(Vec::as_slice).unwrap_or_default() {
                    let Some(ip) = addr.ip() else {
                        continue;
                    };
                    if !is_visible_interface_ip(&ip) {
                        continue;
                    }
                    if let Some(address) = normalize_host_interface_address(addr.ipnet.as_ref()) {
                        if address.family == IP_FAMILY_IPV4 && seen_networks.insert(address.cidr.clone()) {
                            networks.push(address.cidr);
                        }
                    }
                    let text = goip::ip_string(&ip);
                    if seen.insert(text.clone()) {
                        addrs.push(text);
                    }
                }
            }
            addrs.sort();
            networks.sort();
            info.addrs = go_slice(addrs);
            info.i_pv4_networks = go_slice(networks);
            result.push(info);
        }
        result.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(result)
    }
}

/// Go `LoadHostNetworkInterfaces` off Linux. Go lists `net.Interfaces()`;
/// the Rust port has no interface API off Linux (the daemon only runs
/// there), so the list is empty.
#[cfg(not(target_os = "linux"))]
pub fn load_host_network_interfaces() -> anyhow::Result<Vec<HostNetworkInterface>> {
    Ok(Vec::new())
}

/// Go `LoadInterfaceInfos` off Linux: empty, see
/// [`load_host_network_interfaces`].
#[cfg(not(target_os = "linux"))]
pub fn load_interface_infos() -> anyhow::Result<Vec<InterfaceInfo>> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str, prefix: u8) -> IpNet {
        IpNet::new(s.parse().unwrap(), prefix)
    }

    #[test]
    fn addresses_normalize_like_go() {
        let a = normalize_host_interface_address(Some(&net("192.0.2.77", 24))).unwrap();
        assert_eq!((a.family.as_str(), a.ip.as_str(), a.cidr.as_str(), a.prefix_len), ("ipv4", "192.0.2.77", "192.0.2.0/24", 24));
        let a = normalize_host_interface_address(Some(&net("2001:db8::5", 64))).unwrap();
        assert_eq!((a.family.as_str(), a.cidr.as_str()), ("ipv6", "2001:db8::/64"));
        // IPv6 link-local, unspecified and multicast addresses are hidden;
        // IPv4 link-local ones are not.
        assert!(normalize_host_interface_address(Some(&net("fe80::1", 64))).is_none());
        assert!(normalize_host_interface_address(Some(&net("0.0.0.0", 0))).is_none());
        assert!(normalize_host_interface_address(Some(&net("ff02::1", 128))).is_none());
        assert!(normalize_host_interface_address(Some(&net("169.254.1.1", 16))).is_some());
        assert!(normalize_host_interface_address(None).is_none());
        // An IPv4-mapped address reads as IPv4.
        let a = normalize_host_interface_address(Some(&net("::ffff:10.0.0.9", 120))).unwrap();
        assert_eq!((a.family.as_str(), a.ip.as_str(), a.cidr.as_str(), a.prefix_len), ("ipv4", "10.0.0.9", "10.0.0.0/24", 120));
    }

    #[test]
    fn addresses_sort_by_family_then_ip() {
        let mut items = vec![
            normalize_host_interface_address(Some(&net("2001:db8::1", 64))).unwrap(),
            normalize_host_interface_address(Some(&net("192.0.2.9", 24))).unwrap(),
            normalize_host_interface_address(Some(&net("192.0.2.10", 24))).unwrap(),
        ];
        sort_host_interface_addresses(&mut items);
        let ips: Vec<&str> = items.iter().map(|a| a.ip.as_str()).collect();
        assert_eq!(ips, vec!["192.0.2.10", "192.0.2.9", "2001:db8::1"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn default_routes_mark_their_links() {
        use crate::netlink::{NexthopInfo, Route};
        let routes = vec![
            Route { table: 254, link_index: 2, dst: Some(net("0.0.0.0", 0)), ..Default::default() },
            Route { table: 254, link_index: 3, dst: Some(net("10.0.0.0", 8)), ..Default::default() },
            Route { table: 100, link_index: 4, dst: None, ..Default::default() },
            Route {
                table: 0,
                dst: Some(net("::", 0)),
                multi_path: vec![NexthopInfo { link_index: 5, ..Default::default() }, NexthopInfo { link_index: 0, ..Default::default() }],
                ..Default::default()
            },
        ];
        let mut got: Vec<i32> = linux::collect_host_default_route_link_indexes(&routes).into_iter().collect();
        got.sort();
        assert_eq!(got, vec![2, 5]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "reads the host's links (works unprivileged); run on the test box"]
    fn inventories_read_the_host() {
        let hosts = load_host_network_interfaces().unwrap();
        let infos = load_interface_infos().unwrap();
        assert!(hosts.iter().any(|h| h.name == "lo"));
        let lo = infos.iter().find(|i| i.name == "lo").unwrap();
        assert!(lo.addrs.0.as_ref().is_some_and(|a| a.contains(&"127.0.0.1".to_string())));
        assert_eq!(lo.i_pv4_networks.0.as_deref(), Some(&["127.0.0.0/8".to_string()][..]));
        assert_eq!(hosts.len(), infos.len());
    }
}
