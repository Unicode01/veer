//! Port of internal/app/kernel_runtime_xdp_bridge_linux.go: the inbound
//! links of an XDP rule, the bridge egress target of the experimental
//! `bridge_xdp` path, and the bridge neighbour, forwarding-database and MAC
//! helpers the TC engine shares (kernel_runtime_tc_bridge_linux.rs calls
//! them).

use std::collections::BTreeSet;
use std::net::IpAddr;

use anyhow::{anyhow, Result};
use veer_gocompat::fmt::quote;
use veer_gocompat::strings::equal_fold;
use veer_sys::netlink::{self, Link, Ndmsg, Neigh};
use veer_sys::{goip, nlretry};

use crate::config::{go_trim_space, EXPERIMENTAL_FEATURE_BRIDGE_XDP};
use crate::kernel_runtime_tc_bridge_linux::list_tc_bridge_member_indexes;
use crate::kernel_runtime_xdp_linux::{xdp_link_type_allowed, XdpPrepareOptions};
use crate::model::Rule;

/// Go `xdpBridgeTarget`: where a rule's packets leave and the MACs they
/// are rewritten with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XdpBridgeTarget {
    pub out_if_index: i64,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
}

/// Go `bridgeNeighborTarget`: a backend's MAC and, when the neighbour entry
/// names a bridge port, that port.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BridgeNeighborTarget {
    /// Go `net.HardwareAddr` (empty for nil).
    pub mac: Vec<u8>,
    pub link_index: i64,
}

/// Go `net.HardwareAddr.String()`.
pub fn hardware_addr_string(mac: &[u8]) -> String {
    goip::hardware_addr_string(mac)
}

/// Go `resolveXDPInboundLinks`: the links an XDP rule attaches to on the
/// inbound side. Bridges are refused (the bridge ingress path is TC only).
pub fn resolve_xdp_inbound_links(in_link: &Link, _rule: &Rule, opts: &XdpPrepareOptions) -> Result<Vec<Link>> {
    if xdp_link_type_allowed(&in_link.link_type()) {
        return Ok(vec![in_link.clone()]);
    }
    if !is_xdp_bridge_link(in_link) {
        return Err(anyhow!(
            "xdp dataplane currently supports only native-capable inbound interfaces (device/veth); got {}",
            quote(&in_link.link_type())
        ));
    }
    if !opts.enable_bridge {
        return Err(anyhow!("xdp dataplane inbound bridge support requires experimental feature {}", quote(EXPERIMENTAL_FEATURE_BRIDGE_XDP)));
    }
    Err(anyhow!("xdp dataplane inbound bridge interfaces are not supported on the current kernel path; use tc for bridge ingress rules"))
}

/// Go `resolveXDPBridgeTarget`: the member port a bridge learned for the
/// backend, with the MACs to send it with.
pub fn resolve_xdp_bridge_target(out_link: &Link, rule: &Rule, opts: &XdpPrepareOptions) -> Result<XdpBridgeTarget> {
    if !opts.enable_bridge {
        return Err(anyhow!("xdp dataplane outbound bridge support requires experimental feature {}", quote(EXPERIMENTAL_FEATURE_BRIDGE_XDP)));
    }
    if !is_xdp_bridge_link(out_link) {
        return Err(anyhow!(
            "xdp dataplane currently supports only native-capable outbound interfaces (device/veth); got {}",
            quote(&out_link.link_type())
        ));
    }
    let Some(backend_ip) = goip::parse_ip(go_trim_space(&rule.out_ip)).and_then(|ip| goip::to4(&ip)) else {
        return Err(anyhow!("xdp bridge dataplane requires an explicit outbound IPv4 address"));
    };
    let backend_ip = IpAddr::V4(backend_ip);
    let bridge_index = out_link.attrs().index as i64;
    let neighbor_target = lookup_bridge_neighbor_target(bridge_index, &backend_ip).map_err(|err| {
        err.context(format!("resolve bridge neighbor for {} on {}", goip::ip_string(&backend_ip), quote(&rule.out_interface)))
    })?;
    let backend_mac = neighbor_target.mac.clone();
    let member_link = resolve_bridge_member_link(bridge_index, &neighbor_target, &backend_mac).map_err(|err| {
        err.context(format!("resolve bridge forwarding port for {} on {}", hardware_addr_string(&backend_mac), quote(&rule.out_interface)))
    })?;
    let Some(member_link) = member_link else {
        return Err(anyhow!("bridge forwarding database returned an invalid member link"));
    };
    if equal_fold(go_trim_space(&member_link.link_type()), "bridge") {
        return Err(anyhow!(
            "bridge forwarding database resolved nested bridge member {}, which is not supported",
            quote(&member_link.attrs().name)
        ));
    }
    if !xdp_link_type_allowed(&member_link.link_type()) {
        return Err(anyhow!(
            "xdp bridge egress currently supports only device/veth bridge members; resolved {} ({})",
            quote(&member_link.attrs().name),
            member_link.link_type()
        ));
    }
    let src_mac = select_bridge_source_mac(Some(out_link), Some(&member_link))?;
    Ok(XdpBridgeTarget { out_if_index: member_link.attrs().index as i64, src_mac, dst_mac: hardware_addr_to_array(&backend_mac) })
}

/// Go `lookupBridgeNeighborMAC`.
pub fn lookup_bridge_neighbor_mac(bridge_index: i64, backend_ip: &IpAddr) -> Result<Vec<u8>> {
    Ok(lookup_bridge_neighbor_target(bridge_index, backend_ip)?.mac)
}

/// Go `lookupBridgeNeighborTarget`: the backend's IPv4 neighbour entry on
/// the bridge or one of its ports, else anywhere on the host.
pub fn lookup_bridge_neighbor_target(bridge_index: i64, backend_ip: &IpAddr) -> Result<BridgeNeighborTarget> {
    let member_indexes = list_tc_bridge_member_indexes(bridge_index)?;
    let neighbors = nlretry::neigh_list(bridge_index as i32, netlink::AF_INET)?;
    if let Some(target) = match_bridge_neighbor_target(&neighbors, bridge_index, Some(&member_indexes), backend_ip) {
        return Ok(target);
    }
    let neighbors = nlretry::neigh_list(0, netlink::AF_INET)?;
    if let Some(target) = match_bridge_neighbor_target(&neighbors, bridge_index, Some(&member_indexes), backend_ip) {
        return Ok(target);
    }
    Err(anyhow!("no learned IPv4 neighbor entry was found; ensure the backend has recent traffic or ARP state"))
}

/// Go `matchBridgeNeighborTarget`: the first neighbour entry of the
/// backend on the bridge (or a member) with a valid MAC. Go's nil member
/// set is `None`.
pub fn match_bridge_neighbor_target(
    neighbors: &[Neigh],
    bridge_index: i64,
    member_indexes: Option<&BTreeSet<i64>>,
    backend_ip: &IpAddr,
) -> Option<BridgeNeighborTarget> {
    for neigh in neighbors {
        let Some(ip) = neigh.ip.as_ref() else { continue };
        if !goip::ip_equal(ip, backend_ip) {
            continue;
        }
        let link_index = neigh.link_index as i64;
        if link_index != bridge_index && neigh.master_index as i64 != bridge_index {
            let member = member_indexes.map(|members| members.contains(&link_index)).unwrap_or(false);
            if !member {
                continue;
            }
        }
        let mac = neigh.hardware_addr.as_deref().unwrap_or_default();
        if !is_valid_hardware_addr(mac) {
            continue;
        }
        let target_link = if link_index > 0 && link_index != bridge_index { link_index } else { 0 };
        return Some(BridgeNeighborTarget { mac: mac.to_vec(), link_index: target_link });
    }
    None
}

/// Go `resolveBridgeMemberLink`: the port the neighbour entry named, when
/// it is still a port of the bridge, else the forwarding database's port
/// for the MAC. Go's nil link is `None`.
pub fn resolve_bridge_member_link(bridge_index: i64, target: &BridgeNeighborTarget, backend_mac: &[u8]) -> Result<Option<Link>> {
    if target.link_index > 0 {
        if let Ok(link) = netlink::link_by_index(target.link_index as i32) {
            if link.attrs().master_index as i64 == bridge_index {
                return Ok(Some(link));
            }
        }
    }
    lookup_bridge_fdb_port(bridge_index, backend_mac).map(Some)
}

/// Go `lookupBridgeFDBPort`: the bridge port whose forwarding database
/// entry holds the MAC.
pub fn lookup_bridge_fdb_port(bridge_index: i64, backend_mac: &[u8]) -> Result<Link> {
    let entries = netlink::neigh_list_execute(Ndmsg { family: netlink::AF_BRIDGE as u8, ..Default::default() })?;
    for entry in &entries {
        if entry.hardware_addr.as_deref().unwrap_or_default() != backend_mac {
            continue;
        }
        if entry.flags & netlink::neigh::NTF_SELF != 0 {
            continue;
        }
        let Ok(link) = netlink::link_by_index(entry.link_index) else { continue };
        if link.attrs().master_index as i64 != bridge_index && entry.master_index as i64 != bridge_index {
            continue;
        }
        return Ok(link);
    }
    Err(anyhow!("no forwarding database entry matched the backend MAC"))
}

/// Go `selectBridgeSourceMAC`: the bridge's MAC, else the member's.
pub fn select_bridge_source_mac(bridge_link: Option<&Link>, member_link: Option<&Link>) -> Result<[u8; 6]> {
    for link in [bridge_link, member_link].into_iter().flatten() {
        let mac = link.attrs().hardware_addr.as_deref().unwrap_or_default();
        if is_valid_hardware_addr(mac) {
            return Ok(hardware_addr_to_array(mac));
        }
    }
    Err(anyhow!("bridge dataplane could not determine a valid source MAC address"))
}

/// Go `egressNATIngressLocalMAC`: the MAC packets arriving on the link are
/// addressed to, the bridge's for a bridge port (zero when none is valid).
pub fn egress_nat_ingress_local_mac(link: &Link) -> [u8; 6] {
    let attrs = link.attrs();
    if attrs.master_index > 0 {
        if let Ok(parent) = netlink::link_by_index(attrs.master_index) {
            let mac = parent.attrs().hardware_addr.as_deref().unwrap_or_default();
            if is_valid_hardware_addr(mac) {
                return hardware_addr_to_array(mac);
            }
        }
    }
    let mac = attrs.hardware_addr.as_deref().unwrap_or_default();
    if is_valid_hardware_addr(mac) {
        return hardware_addr_to_array(mac);
    }
    [0; 6]
}

/// Go `hardwareAddrToArray`: the first six bytes (zero when shorter).
pub fn hardware_addr_to_array(hw: &[u8]) -> [u8; 6] {
    let mut out = [0u8; 6];
    if hw.len() >= out.len() {
        out.copy_from_slice(&hw[..6]);
    }
    out
}

/// Go `isValidHardwareAddr`: at least six bytes, not all zero.
pub fn is_valid_hardware_addr(hw: &[u8]) -> bool {
    hw.len() >= 6 && hw[..6].iter().any(|&b| b != 0)
}

/// Go `isXDPBridgeLink`.
pub fn is_xdp_bridge_link(link: &Link) -> bool {
    equal_fold(go_trim_space(&link.link_type()), "bridge")
}

#[cfg(test)]
mod tests {
    //! kernel_runtime_tc_bridge_test.go TestMatchBridgeNeighborTarget and
    //! the helpers of this file.
    use super::*;

    fn neigh(link_index: i32, master_index: i32, mac: &[u8]) -> Neigh {
        Neigh {
            ip: Some("198.51.100.20".parse().unwrap()),
            link_index,
            master_index,
            hardware_addr: Some(mac.to_vec()),
            ..Default::default()
        }
    }

    // TestMatchBridgeNeighborTarget.
    #[test]
    fn match_bridge_neighbor_target_follows_go() {
        let backend_ip: IpAddr = "198.51.100.20".parse().unwrap();
        let backend_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

        // prefers bridge slave neighbor link index
        let target = match_bridge_neighbor_target(&[neigh(17, 12, &backend_mac)], 12, None, &backend_ip).expect("found");
        assert_eq!(target.link_index, 17);
        assert_eq!(hardware_addr_string(&target.mac), hardware_addr_string(&backend_mac));
        assert_eq!(hardware_addr_string(&target.mac), "02:aa:bb:cc:dd:ee");

        // keeps bridge master neighbor without member index
        let target = match_bridge_neighbor_target(&[neigh(12, 0, &backend_mac)], 12, None, &backend_ip).expect("found");
        assert_eq!(target.link_index, 0);

        // accepts bridge member neighbor without master index
        let members = BTreeSet::from([17]);
        let target = match_bridge_neighbor_target(&[neigh(17, 0, &backend_mac)], 12, Some(&members), &backend_ip).expect("found");
        assert_eq!(target.link_index, 17);

        // a neighbour elsewhere, with a zero MAC or another address is skipped
        assert!(match_bridge_neighbor_target(&[neigh(17, 0, &backend_mac)], 12, None, &backend_ip).is_none());
        assert!(match_bridge_neighbor_target(&[neigh(12, 0, &[0; 6])], 12, None, &backend_ip).is_none());
        let other: IpAddr = "198.51.100.21".parse().unwrap();
        assert!(match_bridge_neighbor_target(&[neigh(12, 0, &backend_mac)], 12, None, &other).is_none());
        // an IPv4-mapped form of the address matches, as net.IP.Equal does
        let mapped: IpAddr = "::ffff:198.51.100.20".parse().unwrap();
        assert!(match_bridge_neighbor_target(&[neigh(12, 0, &backend_mac)], 12, None, &mapped).is_some());
    }

    #[test]
    fn hardware_addr_helpers_follow_go() {
        assert!(!is_valid_hardware_addr(&[]));
        assert!(!is_valid_hardware_addr(&[1, 2, 3, 4, 5]));
        assert!(!is_valid_hardware_addr(&[0; 6]));
        assert!(is_valid_hardware_addr(&[0, 0, 0, 0, 0, 1]));
        assert!(!is_valid_hardware_addr(&[0, 0, 0, 0, 0, 0, 7]), "only the first six bytes count");
        assert_eq!(hardware_addr_to_array(&[1, 2, 3, 4, 5]), [0; 6]);
        assert_eq!(hardware_addr_to_array(&[1, 2, 3, 4, 5, 6, 7, 8]), [1, 2, 3, 4, 5, 6]);
        assert_eq!(hardware_addr_string(&[]), "");
    }

    #[test]
    fn bridge_link_detection_and_source_macs() {
        let link = |kind: netlink::LinkKind, mac: Option<Vec<u8>>| {
            let mut attrs = netlink::LinkAttrs::new();
            attrs.hardware_addr = mac;
            Link::new(attrs, kind)
        };
        let bridge = link(netlink::LinkKind::Bridge(Default::default()), Some(vec![0; 6]));
        let member = link(netlink::LinkKind::Device, Some(vec![2, 0, 0, 0, 0, 9]));
        assert!(is_xdp_bridge_link(&bridge));
        assert!(!is_xdp_bridge_link(&member));
        assert!(is_xdp_bridge_link(&link(netlink::LinkKind::Generic(" Bridge ".into()), None)));
        assert_eq!(select_bridge_source_mac(Some(&bridge), Some(&member)).unwrap(), [2, 0, 0, 0, 0, 9]);
        assert_eq!(select_bridge_source_mac(Some(&member), None).unwrap(), [2, 0, 0, 0, 0, 9]);
        assert_eq!(
            format!("{:#}", select_bridge_source_mac(Some(&bridge), None).unwrap_err()),
            "bridge dataplane could not determine a valid source MAC address"
        );
        assert_eq!(egress_nat_ingress_local_mac(&member), [2, 0, 0, 0, 0, 9]);
        assert_eq!(egress_nat_ingress_local_mac(&bridge), [0; 6]);
    }

    #[test]
    fn inbound_links_refuse_bridges_and_other_kinds() {
        let link = |kind| Link::new(netlink::LinkAttrs::new(), kind);
        let rule = Rule::default();
        let off = XdpPrepareOptions::default();
        let on = XdpPrepareOptions { enable_bridge: true, ..Default::default() };
        assert_eq!(resolve_xdp_inbound_links(&link(netlink::LinkKind::Device), &rule, &off).unwrap().len(), 1);
        assert_eq!(resolve_xdp_inbound_links(&link(netlink::LinkKind::Veth(Default::default())), &rule, &off).unwrap().len(), 1);
        let err = |kind, opts| format!("{:#}", resolve_xdp_inbound_links(&link(kind), &rule, opts).unwrap_err());
        assert_eq!(
            err(netlink::LinkKind::Dummy, &off),
            "xdp dataplane currently supports only native-capable inbound interfaces (device/veth); got \"dummy\""
        );
        assert_eq!(
            err(netlink::LinkKind::Bridge(Default::default()), &off),
            "xdp dataplane inbound bridge support requires experimental feature \"bridge_xdp\""
        );
        assert_eq!(
            err(netlink::LinkKind::Bridge(Default::default()), &on),
            "xdp dataplane inbound bridge interfaces are not supported on the current kernel path; use tc for bridge ingress rules"
        );
        let out = |kind, opts| format!("{:#}", resolve_xdp_bridge_target(&link(kind), &rule, opts).unwrap_err());
        assert_eq!(
            out(netlink::LinkKind::Bridge(Default::default()), &off),
            "xdp dataplane outbound bridge support requires experimental feature \"bridge_xdp\""
        );
        assert_eq!(
            out(netlink::LinkKind::Dummy, &on),
            "xdp dataplane currently supports only native-capable outbound interfaces (device/veth); got \"dummy\""
        );
        assert_eq!(out(netlink::LinkKind::Bridge(Default::default()), &on), "xdp bridge dataplane requires an explicit outbound IPv4 address");
    }
}
