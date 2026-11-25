//! Port of internal/app/kernel_runtime_tc_bridge_linux.go: how the TC
//! engine reaches a backend behind a bridge (through the bridge, or
//! straight through the member port the bridge learned for it), the reply
//! interfaces of a bridge and the bridge-port parent mappings.
//!
//! The neighbour and FDB lookups are group 3b-4's
//! (kernel_runtime_xdp_bridge_linux.go); this module's `pending` holds
//! their stubs.

use std::collections::BTreeSet;
use std::net::IpAddr;

use anyhow::{anyhow, Result};
use veer_gocompat::fmt::quote;
use veer_sys::netlink::{self, Link, Route, RouteGetOptions};
use veer_sys::{goip, nlretry};

use crate::kernel_runtime_linux::{is_xdp_bridge_link, KernelIfParentMapping, PreparedKernelPath, KERNEL_RULE_FLAG_BRIDGE_L2};
use crate::model::Rule;

pub use pending::*;

/// Go `tcBridgeTarget`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcBridgeTarget {
    pub out_if_index: i64,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
}

/// Go `resolveTCInboundLinks`.
pub fn resolve_tc_inbound_links(in_link: &Link) -> Result<Vec<Link>> {
    Ok(vec![in_link.clone()])
}

/// Go `resolveTCBridgeTarget`: the member port the bridge learned for the
/// backend, with the MACs to send it with.
pub fn resolve_tc_bridge_target(out_link: &Link, rule: &Rule) -> Result<TcBridgeTarget> {
    if !is_xdp_bridge_link(out_link) {
        return Err(anyhow!("kernel dataplane outbound bridge resolution requires a bridge interface"));
    }
    let Some(backend_ip) = goip::parse_ip(&rule.out_ip).and_then(|ip| goip::to4(&ip)) else {
        return Err(anyhow!("kernel dataplane bridge egress requires an explicit outbound IPv4 address"));
    };
    let bridge_index = out_link.attrs().index as i64;
    let neighbor_target = lookup_bridge_neighbor_target(bridge_index, &IpAddr::V4(backend_ip))?;
    let backend_mac = neighbor_target.mac.clone();
    let member_link = resolve_bridge_member_link(bridge_index, &neighbor_target, &backend_mac)?;
    let Some(member_link) = member_link else {
        return Err(anyhow!("bridge forwarding database returned an invalid member link"));
    };
    let src_mac = select_bridge_source_mac(Some(out_link), Some(&member_link))?;
    Ok(TcBridgeTarget { out_if_index: member_link.attrs().index as i64, src_mac, dst_mac: hardware_addr_to_array(&backend_mac) })
}

/// Go `resolveTCOutboundPath`: the out path of a rule; for a backend
/// directly on a bridge, the member port the bridge learned for it when it
/// can be resolved.
pub fn resolve_tc_outbound_path(out_link: &Link, rule: &Rule) -> Result<PreparedKernelPath> {
    let mut path = PreparedKernelPath { out_if_index: out_link.attrs().index as i64, ..Default::default() };
    if !is_xdp_bridge_link(out_link) {
        return Ok(path);
    }
    if !is_tc_bridge_direct_target(out_link, &rule.out_ip)? {
        return Ok(path);
    }
    let target = match resolve_tc_bridge_target(out_link, rule) {
        Ok(target) => target,
        Err(err) if should_fallback_tc_bridge_fast_path(&err) => return Ok(path),
        Err(err) => return Err(err),
    };
    path.out_if_index = target.out_if_index;
    path.flags |= KERNEL_RULE_FLAG_BRIDGE_L2;
    path.src_mac = target.src_mac;
    path.dst_mac = target.dst_mac;
    Ok(path)
}

/// Go `shouldFallbackTCBridgeFastPath`: the member path is optional; these
/// failures keep the bridge path. Go matched on the error text.
pub fn should_fallback_tc_bridge_fast_path(err: &anyhow::Error) -> bool {
    let text = format!("{err:#}").trim().to_lowercase();
    if text.is_empty() {
        return false;
    }
    [
        "no learned ipv4 neighbor entry was found",
        "no forwarding database entry matched the backend mac",
        "bridge forwarding database returned an invalid member link",
        "bridge dataplane could not determine a valid source mac address",
        "nested bridge member",
        "supports only device/veth bridge members",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

/// Go `isTCBridgeDirectTarget`: the backend is on the bridge's own network
/// (no gateway in between).
pub fn is_tc_bridge_direct_target(out_link: &Link, backend_ip: &str) -> Result<bool> {
    let Some(ip4) = goip::parse_ip(backend_ip.trim()).and_then(|ip| goip::to4(&ip)) else {
        return Err(anyhow!("kernel dataplane requires an explicit outbound IPv4 address"));
    };
    let attrs = out_link.attrs();
    let options = RouteGetOptions { oif_index: attrs.index, ..Default::default() };
    let routes = netlink::route_get_with_options(&IpAddr::V4(ip4), Some(&options))
        .map_err(|err| err.context(format!("resolve outbound bridge route to {ip4} on {}", quote(&attrs.name))))?;
    if routes.is_empty() {
        return Err(anyhow!("resolve outbound bridge route to {ip4} on {}: no matching route", quote(&attrs.name)));
    }
    let member_indexes = list_tc_bridge_member_indexes(attrs.index as i64)
        .map_err(|err| err.context(format!("resolve outbound bridge members for {}", quote(&attrs.name))))?;
    let (matched, direct) = classify_tc_bridge_routes_with_members(&routes, attrs.index as i64, Some(&member_indexes));
    Ok(matched && direct)
}

/// Go `classifyTCBridgeRoutes`.
pub fn classify_tc_bridge_routes(routes: &[Route], out_if_index: i64) -> (bool, bool) {
    classify_tc_bridge_routes_with_members(routes, out_if_index, None)
}

/// Go `classifyTCBridgeRoutesWithMembers`: (matched, direct) of the first
/// route on the bridge or one of its members.
pub fn classify_tc_bridge_routes_with_members(routes: &[Route], out_if_index: i64, member_indexes: Option<&BTreeSet<i64>>) -> (bool, bool) {
    for route in routes {
        let link_index = route.link_index as i64;
        if link_index != 0 && link_index != out_if_index && !member_indexes.is_some_and(|members| members.contains(&link_index)) {
            continue;
        }
        if let Some(gw) = route.gw.as_ref().and_then(goip::to4) {
            if !gw.is_unspecified() {
                return (true, false);
            }
        }
        return (true, true);
    }
    (false, false)
}

/// Go `listTCBridgeMemberIndexes`.
pub fn list_tc_bridge_member_indexes(bridge_index: i64) -> Result<BTreeSet<i64>> {
    Ok(list_tc_bridge_member_links(bridge_index)?.iter().map(|link| link.attrs().index as i64).collect())
}

/// Go `listTCBridgeMemberLinks`: the ports of a bridge, by index then name.
pub fn list_tc_bridge_member_links(bridge_index: i64) -> Result<Vec<Link>> {
    let mut members: Vec<Link> = nlretry::link_list()?.into_iter().filter(|link| link.attrs().master_index as i64 == bridge_index).collect();
    members.sort_by(|a, b| a.attrs().index.cmp(&b.attrs().index).then_with(|| a.attrs().name.cmp(&b.attrs().name)));
    Ok(members)
}

/// Go `resolveTCReplyAttachments`: the interfaces replies of a rule arrive
/// on, and the bridge-port parent mappings among them.
pub fn resolve_tc_reply_attachments(out_link: &Link, out_if_index: i64) -> Result<(Vec<i64>, Vec<KernelIfParentMapping>)> {
    if out_if_index <= 0 {
        return Err(anyhow!("kernel dataplane cannot resolve reply interfaces"));
    }
    let mut reply_if_indexes = vec![out_if_index];
    if !is_xdp_bridge_link(out_link) {
        return Ok((reply_if_indexes, Vec::new()));
    }
    let bridge_index = out_link.attrs().index as i64;
    if out_if_index != bridge_index {
        return Ok((reply_if_indexes, vec![KernelIfParentMapping { ifindex: out_if_index, parent_if_index: bridge_index }]));
    }
    let members = list_tc_bridge_member_links(bridge_index)?;
    let mut parents = Vec::with_capacity(members.len());
    let mut seen = BTreeSet::from([out_if_index]);
    for link in members {
        let index = link.attrs().index as i64;
        if index <= 0 || !seen.insert(index) {
            continue;
        }
        reply_if_indexes.push(index);
        parents.push(KernelIfParentMapping { ifindex: index, parent_if_index: out_if_index });
    }
    reply_if_indexes.sort_unstable();
    Ok((reply_if_indexes, parents))
}

/// Go `resolveTCBridgeParentMapping`: a bridge port and its bridge.
pub fn resolve_tc_bridge_parent_mapping(link: &Link) -> Option<KernelIfParentMapping> {
    let attrs = link.attrs();
    if attrs.index <= 0 || attrs.master_index <= 0 {
        return None;
    }
    let parent = netlink::link_by_index(attrs.master_index).ok()?;
    if !is_xdp_bridge_link(&parent) {
        return None;
    }
    Some(KernelIfParentMapping { ifindex: attrs.index as i64, parent_if_index: parent.attrs().index as i64 })
}

/// Items of other groups' files this module and the other bridge modules
/// use: the bridge neighbour and FDB lookups of the XDP engine.
#[allow(unused_variables)]
pub mod pending {
    use std::net::IpAddr;

    use anyhow::Result;
    use veer_sys::netlink::Link;

    /// RIIR-NEEDS(3b-4): kernel_runtime_xdp_bridge_linux.go `bridgeNeighborTarget` (faithful).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct BridgeNeighborTarget {
        /// Go `net.HardwareAddr` (empty for nil).
        pub mac: Vec<u8>,
        pub link_index: i64,
    }

    /// RIIR-NEEDS(3b-4): `lookupBridgeNeighborTarget`.
    pub fn lookup_bridge_neighbor_target(bridge_index: i64, backend_ip: &IpAddr) -> Result<BridgeNeighborTarget> {
        todo!("RIIR-NEEDS(3b-4): lookup_bridge_neighbor_target")
    }

    /// RIIR-NEEDS(3b-4): `resolveBridgeMemberLink` (Go's nil link is None).
    pub fn resolve_bridge_member_link(bridge_index: i64, target: &BridgeNeighborTarget, backend_mac: &[u8]) -> Result<Option<Link>> {
        todo!("RIIR-NEEDS(3b-4): resolve_bridge_member_link")
    }

    /// RIIR-NEEDS(3b-4): `selectBridgeSourceMAC`.
    pub fn select_bridge_source_mac(bridge_link: Option<&Link>, member_link: Option<&Link>) -> Result<[u8; 6]> {
        todo!("RIIR-NEEDS(3b-4): select_bridge_source_mac")
    }

    /// RIIR-NEEDS(3b-4): `hardwareAddrToArray`.
    pub fn hardware_addr_to_array(hw: &[u8]) -> [u8; 6] {
        todo!("RIIR-NEEDS(3b-4): hardware_addr_to_array")
    }
}

#[cfg(test)]
mod tests {
    //! kernel_runtime_tc_bridge_test.go (TestMatchBridgeNeighborTarget
    //! tests group 3b-4's matchBridgeNeighborTarget and moves with it).
    use super::*;

    fn route(link_index: i32, gw: Option<&str>) -> Route {
        Route { link_index, gw: gw.map(|gw| gw.parse().unwrap()), ..Default::default() }
    }

    // TestClassifyTCBridgeRoutes.
    #[test]
    fn classify_tc_bridge_routes_follows_go() {
        assert_eq!(classify_tc_bridge_routes(&[route(12, None)], 12), (true, true), "direct on-link route uses bridge-direct path");
        assert_eq!(classify_tc_bridge_routes(&[route(12, Some("192.0.2.1"))], 12), (true, false), "gateway route keeps normal routed path");
        assert_eq!(classify_tc_bridge_routes(&[route(77, None)], 12), (false, false), "routes on other interfaces are ignored");
        assert_eq!(classify_tc_bridge_routes(&[route(0, None)], 12), (true, true), "link index zero is accepted as route match");
        assert_eq!(
            classify_tc_bridge_routes_with_members(&[route(77, None)], 12, Some(&BTreeSet::from([77]))),
            (true, true),
            "bridge member route is accepted as direct match"
        );
        assert_eq!(classify_tc_bridge_routes(&[route(12, Some("0.0.0.0"))], 12), (true, true), "an unspecified gateway is no gateway");
    }

    // TestShouldFallbackTCBridgeFastPath.
    #[test]
    fn should_fallback_tc_bridge_fast_path_follows_go() {
        for (name, text, want) in [
            ("neighbor missing", "no learned IPv4 neighbor entry was found; ensure the backend has recent traffic or ARP state", true),
            ("fdb missing", "no forwarding database entry matched the backend MAC", true),
            ("nested bridge member", "bridge forwarding database resolved nested bridge member \"tap0\", which is not supported", true),
            ("invalid ip stays hard failure", "kernel dataplane bridge egress requires an explicit outbound IPv4 address", false),
        ] {
            assert_eq!(should_fallback_tc_bridge_fast_path(&anyhow!("{text}")), want, "{name}");
        }
    }

    // TestResolveTCReplyAttachmentsKeepsBridgeParentForDirectMember.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-4): is_xdp_bridge_link is a stub"]
    fn resolve_tc_reply_attachments_keeps_bridge_parent_for_direct_member() {
        let mut attrs = netlink::LinkAttrs::new();
        attrs.index = 12;
        attrs.name = "vmbr0".into();
        let bridge = Link::new(attrs, netlink::LinkKind::Bridge(Default::default()));
        let (ifindexes, parents) = resolve_tc_reply_attachments(&bridge, 77).unwrap();
        assert_eq!(ifindexes, vec![77]);
        assert_eq!(parents, vec![KernelIfParentMapping { ifindex: 77, parent_if_index: 12 }]);
    }

    #[test]
    fn reply_attachments_need_an_out_interface() {
        let link = Link::new(netlink::LinkAttrs::new(), netlink::LinkKind::Device);
        assert_eq!(format!("{:#}", resolve_tc_reply_attachments(&link, 0).unwrap_err()), "kernel dataplane cannot resolve reply interfaces");
        assert_eq!(resolve_tc_inbound_links(&link).unwrap().len(), 1);
    }
}
