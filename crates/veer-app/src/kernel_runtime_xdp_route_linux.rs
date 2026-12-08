//! Port of internal/app/kernel_runtime_xdp_route_linux.go: the direct
//! (non-bridge) egress of an XDP rule. The backend's route must leave
//! through the rule's out interface and its next hop must have a learned
//! neighbour entry; on veth outbound interfaces the MACs are prepared in
//! the rule (prepared L2), elsewhere the program resolves them through the
//! FIB.

use std::net::IpAddr;

use anyhow::{anyhow, Result};
use veer_gocompat::fmt::quote;
use veer_sys::netlink::{self, Link, Route, RouteGetOptions};
use veer_sys::{goip, nlretry};

use crate::config::go_trim_space;
use crate::ip_family::{kernel_family_label, normalize_kernel_family_ip, IP_FAMILY_IPV6};
use crate::kernel_runtime_xdp_bridge_linux::{hardware_addr_to_array, is_valid_hardware_addr, XdpBridgeTarget};
use crate::kernel_runtime_xdp_linux::xdp_interface_label;
use crate::model::Rule;

/// The route lookup both Go functions start with: the backend address of
/// the family and the route the kernel picks for it on the out interface,
/// with its next hop.
fn resolve_xdp_next_hop(out_link: &Link, rule: &Rule, family: &str) -> Result<IpAddr> {
    let parsed = goip::parse_ip(go_trim_space(&rule.out_ip));
    let Some(backend_ip) = normalize_kernel_family_ip(parsed.as_ref(), family) else {
        return Err(anyhow!("xdp dataplane requires an explicit outbound {} address", kernel_family_label(family)));
    };
    let out_index = out_link.attrs().index;
    let options = RouteGetOptions { oif_index: out_index, ..Default::default() };
    let routes = netlink::route_get_with_options(&backend_ip, Some(&options)).map_err(|err| {
        err.context(format!("xdp dataplane requires a resolved route to {} on {}", goip::ip_string(&backend_ip), quote(&rule.out_interface)))
    })?;
    if routes.is_empty() {
        return Err(anyhow!(
            "xdp dataplane requires a resolved route to {} on {}",
            goip::ip_string(&backend_ip),
            quote(&rule.out_interface)
        ));
    }
    let Some(selected) = routes.iter().find(|route: &&Route| route.link_index == 0 || route.link_index == out_index) else {
        return Err(anyhow!(
            "xdp dataplane route to {} resolved to {} instead of selected outbound interface {}",
            goip::ip_string(&backend_ip),
            xdp_interface_label(routes[0].link_index as i64),
            quote(&rule.out_interface)
        ));
    };
    if let Some(gw) = normalize_kernel_family_ip(selected.gw.as_ref(), family) {
        if !goip::is_unspecified(&gw) {
            return Ok(gw);
        }
    }
    Ok(backend_ip)
}

/// Go `validateXDPDirectTarget`: the route and neighbour checks of a
/// FIB-redirected egress.
pub fn validate_xdp_direct_target(out_link: &Link, rule: &Rule, family: &str) -> Result<()> {
    let next_hop = resolve_xdp_next_hop(out_link, rule, family)?;
    validate_xdp_neighbor(out_link.attrs().index as i64, Some(&next_hop), &rule.out_interface, family)
}

/// Go `resolveXDPDirectTarget`: the prepared-L2 target of a veth egress,
/// the out interface's MAC to the next hop's.
pub fn resolve_xdp_direct_target(out_link: &Link, rule: &Rule, family: &str) -> Result<XdpBridgeTarget> {
    let next_hop = resolve_xdp_next_hop(out_link, rule, family)?;
    let attrs = out_link.attrs();
    let neighbor_mac = resolve_xdp_neighbor_mac(attrs.index as i64, Some(&next_hop), &rule.out_interface, family)?;
    let src_mac = attrs.hardware_addr.as_deref().unwrap_or_default();
    if !is_valid_hardware_addr(src_mac) {
        return Err(anyhow!("xdp dataplane could not determine a valid source MAC on {}", quote(&rule.out_interface)));
    }
    Ok(XdpBridgeTarget {
        out_if_index: attrs.index as i64,
        src_mac: hardware_addr_to_array(src_mac),
        dst_mac: hardware_addr_to_array(&neighbor_mac),
    })
}

/// Go `validateXDPNeighbor`.
pub fn validate_xdp_neighbor(ifindex: i64, ip: Option<&IpAddr>, if_name: &str, family: &str) -> Result<()> {
    resolve_xdp_neighbor_mac(ifindex, ip, if_name, family).map(|_| ())
}

/// Go `resolveXDPNeighborMAC`: the MAC of the first learned neighbour entry
/// of `ip` on the interface. Go's nil IP is `None`.
pub fn resolve_xdp_neighbor_mac(ifindex: i64, ip: Option<&IpAddr>, if_name: &str, family: &str) -> Result<Vec<u8>> {
    if ifindex <= 0 {
        return Err(anyhow!("xdp dataplane cannot resolve the outbound interface index"));
    }
    let Some(ip) = normalize_kernel_family_ip(ip, family) else {
        return Err(anyhow!("xdp dataplane requires a {} neighbor on {}", kernel_family_label(family), quote(if_name)));
    };
    let af = if family == IP_FAMILY_IPV6 { netlink::AF_INET6 } else { netlink::AF_INET };
    let neighbors = nlretry::neigh_list(ifindex as i32, af)
        .map_err(|err| err.context(format!("xdp dataplane cannot inspect {} neighbors on {}", kernel_family_label(family), quote(if_name))))?;
    for neigh in &neighbors {
        let Some(neigh_ip) = neigh.ip.as_ref() else { continue };
        if !goip::ip_equal(neigh_ip, &ip) {
            continue;
        }
        let mac = neigh.hardware_addr.as_deref().unwrap_or_default();
        if !is_valid_hardware_addr(mac) {
            continue;
        }
        return Ok(mac.to_vec());
    }
    Err(anyhow!(
        "xdp dataplane requires a learned {} neighbor entry for {} on {}",
        kernel_family_label(family),
        goip::ip_string(&ip),
        quote(if_name)
    ))
}

#[cfg(test)]
mod tests {
    //! The checks of this file that need no interface (Go has no unit
    //! tests for it; the root tests of kernel_runtime_xdp_linux cover the
    //! lookups on a veth pair).
    use super::*;
    use crate::ip_family::IP_FAMILY_IPV4;

    #[test]
    fn direct_targets_need_an_explicit_backend_of_the_family() {
        let link = Link::new(netlink::LinkAttrs::new(), netlink::LinkKind::Veth(Default::default()));
        let rule = |out_ip: &str| Rule { out_ip: out_ip.into(), out_interface: "veth0".into(), ..Default::default() };
        assert_eq!(
            format!("{:#}", resolve_xdp_direct_target(&link, &rule(""), IP_FAMILY_IPV4).unwrap_err()),
            "xdp dataplane requires an explicit outbound IPv4 address"
        );
        assert_eq!(
            format!("{:#}", validate_xdp_direct_target(&link, &rule("192.0.2.1"), IP_FAMILY_IPV6).unwrap_err()),
            "xdp dataplane requires an explicit outbound IPv6 address"
        );
    }

    #[test]
    fn neighbor_lookups_need_an_interface_and_an_address() {
        assert_eq!(
            format!("{:#}", resolve_xdp_neighbor_mac(0, None, "eth0", IP_FAMILY_IPV4).unwrap_err()),
            "xdp dataplane cannot resolve the outbound interface index"
        );
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            format!("{:#}", validate_xdp_neighbor(3, Some(&v6), "eth0", IP_FAMILY_IPV4).unwrap_err()),
            "xdp dataplane requires a IPv4 neighbor on \"eth0\""
        );
    }
}
