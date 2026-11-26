//! Port of internal/app/userspace_listen_scope.go,
//! userspace_listen_scope_linux.go and userspace_listen_scope_other.go:
//! which user-space listeners keep their inbound interface
//! (SO_BINDTODEVICE).
//!
//! A user space listener on a specific address does not need its inbound
//! interface to tell its traffic apart: the address does that. Bound to the
//! interface (SO_BINDTODEVICE) it refuses connections that reach the address
//! through any other interface, which shuts out guests behind egress NAT
//! reaching the host's public address (hairpin), routed networks and VPN
//! clients. Such listeners are therefore handed to the workers and the shared
//! proxy without their interface, which is what an empty interface means to
//! them.
//!
//! The binding stays where the kernel needs it: on listeners for a wildcard
//! address, which it limits to their interface, and on a listener whose port
//! another listener on a different interface also uses for an overlapping
//! address. The kernel tells those two apart only by their interfaces; without
//! the binding one of them could not bind at all. Every enabled rule, range
//! and site counts, whatever engine runs it, so the decision does not change
//! when a rule moves between the kernel and user space.
//!
//! It also stays on a secondary uplink: an interface with a default route of
//! its own that loses to another one, as a second WAN with a higher metric
//! does. Its answers leave by its interface only because the socket is bound
//! there; unbound they would follow the better default route out of the wrong
//! uplink, with this uplink's address, and never arrive.
//!
//! The secondary uplink lookups dump routes over netlink: build and use a
//! scope on a blocking thread.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use crate::gosync::{Mutex, RwLock};
use crate::ip_family::{ip_literal_family, ip_literal_is_wildcard};
use crate::model::{PortRange, Rule, Site};
pub use pending::{port_ranges_overlap, rule_ips_overlap, rule_protocol_mask};

/// Go `userspaceListenerFootprint`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserspaceListenerFootprint {
    pub iface: String,
    pub ip: String,
    pub start_port: i64,
    pub end_port: i64,
    pub protocol_mask: i64,
}

/// Go `collectUserspaceListenerFootprints`.
pub fn collect_userspace_listener_footprints(rules: &[Rule], ranges: &[PortRange], sites: &[Site]) -> Vec<UserspaceListenerFootprint> {
    let mut footprints = Vec::with_capacity(rules.len() + ranges.len() + 2 * sites.len());
    for rule in rules.iter().filter(|r| r.enabled) {
        footprints.push(UserspaceListenerFootprint {
            iface: rule.in_interface.clone(),
            ip: rule.in_ip.clone(),
            start_port: rule.in_port,
            end_port: rule.in_port,
            protocol_mask: rule_protocol_mask(&rule.protocol),
        });
    }
    for pr in ranges.iter().filter(|pr| pr.enabled) {
        footprints.push(UserspaceListenerFootprint {
            iface: pr.in_interface.clone(),
            ip: pr.in_ip.clone(),
            start_port: pr.start_port,
            end_port: pr.end_port,
            protocol_mask: rule_protocol_mask(&pr.protocol),
        });
    }
    let tcp = rule_protocol_mask("tcp");
    let udp = rule_protocol_mask("udp");
    for site in sites.iter().filter(|s| s.enabled) {
        // Without a listen address the proxy listens on both families.
        let listen_ips: Vec<&str> = if site.listen_ip.is_empty() { vec!["0.0.0.0", "::"] } else { vec![site.listen_ip.as_str()] };
        for listen_ip in listen_ips {
            let footprint = |port: i64, mask: i64| UserspaceListenerFootprint {
                iface: site.listen_iface.clone(),
                ip: listen_ip.to_string(),
                start_port: port,
                end_port: port,
                protocol_mask: mask,
            };
            footprints.push(footprint(80, tcp));
            footprints.push(footprint(443, tcp));
            if site.quic {
                footprints.push(footprint(443, udp));
            }
        }
    }
    footprints
}

/// Go `userspaceListenerNeedsInterface`: whether a listener on `ip`, ports
/// `start_port..=end_port` and the protocols in `mask` must stay bound to
/// `iface`.
pub fn userspace_listener_needs_interface(iface: &str, ip: &str, start_port: i64, end_port: i64, mask: i64, footprints: &[UserspaceListenerFootprint]) -> bool {
    if iface.is_empty() {
        return false;
    }
    if ip_literal_family(ip).is_empty() || ip_literal_is_wildcard(ip) {
        return true;
    }
    footprints.iter().any(|other| {
        !other.iface.is_empty()
            && other.iface != iface
            && other.protocol_mask & mask != 0
            && port_ranges_overlap(start_port, end_port, other.start_port, other.end_port)
            && rule_ips_overlap(ip, &other.ip)
    })
}

/// Go `userspaceUplinkRoutes`: per address family, the indexes of the
/// interfaces with a default route of their own, listed when first needed.
/// Listing them means dumping every route of every table, which on a host
/// with a full BGP feed takes long, so a scope does it at most once per
/// family.
#[derive(Debug, Default)]
pub struct UserspaceUplinkRoutes {
    default_links: Option<BTreeMap<i32, BTreeMap<i32, bool>>>,
}

impl UserspaceUplinkRoutes {
    /// Go `hasDefault`: whether the interface with `index` has a default
    /// route in `family`, listing the family's default routes with `list`
    /// on first use.
    pub fn has_default(&mut self, family: i32, index: i32, list: impl FnOnce(i32) -> BTreeMap<i32, bool>) -> bool {
        let links = self.default_links.get_or_insert_with(BTreeMap::new).entry(family).or_insert_with(|| list(family));
        links.get(&index).copied().unwrap_or(false)
    }
}

/// Go's `userspaceSecondaryUplinkLookup` variable: whether `iface` is a
/// secondary uplink for answers from `ip`, reading the routing tables
/// through the scope's routes. Tests replace it.
pub type SecondaryUplinkLookup = Arc<dyn Fn(&mut UserspaceUplinkRoutes, &str, &str) -> bool + Send + Sync>;

static SECONDARY_UPLINK_LOOKUP: OnceLock<RwLock<SecondaryUplinkLookup>> = OnceLock::new();

fn secondary_uplink_slot() -> &'static RwLock<SecondaryUplinkLookup> {
    SECONDARY_UPLINK_LOOKUP.get_or_init(|| RwLock::new(Arc::new(lookup_userspace_secondary_uplink)))
}

/// The current `userspaceSecondaryUplinkLookup`.
pub fn userspace_secondary_uplink_lookup() -> SecondaryUplinkLookup {
    secondary_uplink_slot().read().clone()
}

/// Replaces `userspaceSecondaryUplinkLookup` (tests).
pub fn set_userspace_secondary_uplink_lookup(lookup: SecondaryUplinkLookup) {
    *secondary_uplink_slot().write() = lookup;
}

/// Go `userspaceListenScope`: decides which listeners keep their interface,
/// looking each interface and address up at most once. One scope serves
/// one reconcile: the rules, ranges and sites it applies. (Go mutates it
/// through a pointer; here its caches sit behind a lock, so callers share
/// it by reference.)
pub struct UserspaceListenScope {
    pub footprints: Vec<UserspaceListenerFootprint>,
    caches: Mutex<ScopeCaches>,
    lookup: SecondaryUplinkLookup,
}

#[derive(Default)]
struct ScopeCaches {
    secondary: BTreeMap<(String, String), bool>,
    routes: UserspaceUplinkRoutes,
}

impl std::fmt::Debug for UserspaceListenScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserspaceListenScope").field("footprints", &self.footprints).field("secondary", &self.caches.lock().secondary).finish()
    }
}

/// Go `newUserspaceListenScope`.
pub fn new_userspace_listen_scope(rules: &[Rule], ranges: &[PortRange], sites: &[Site]) -> UserspaceListenScope {
    new_userspace_listen_scope_with(rules, ranges, sites, userspace_secondary_uplink_lookup())
}

/// [`new_userspace_listen_scope`] with its own secondary uplink lookup.
pub fn new_userspace_listen_scope_with(rules: &[Rule], ranges: &[PortRange], sites: &[Site], lookup: SecondaryUplinkLookup) -> UserspaceListenScope {
    UserspaceListenScope { footprints: collect_userspace_listener_footprints(rules, ranges, sites), caches: Mutex::new(ScopeCaches::default()), lookup }
}

impl UserspaceListenScope {
    /// Go `needsInterface`.
    pub fn needs_interface(&self, iface: &str, ip: &str, start_port: i64, end_port: i64, mask: i64) -> bool {
        if iface.is_empty() {
            return false;
        }
        if userspace_listener_needs_interface(iface, ip, start_port, end_port, mask, &self.footprints) {
            return true;
        }
        let key = (iface.to_string(), ip.to_string());
        let mut caches = self.caches.lock();
        if let Some(secondary) = caches.secondary.get(&key) {
            return *secondary;
        }
        let secondary = (self.lookup)(&mut caches.routes, iface, ip);
        caches.secondary.insert(key, secondary);
        secondary
    }
}

/// Go `releaseSharedSiteListenInterfaces`: the sites for the shared proxy,
/// without their listen interface where none of their listeners (TCP 80
/// and 443, UDP 443 with QUIC) needs it. The proxy routes by host name
/// alone, so the interface only scopes the listeners. `scope` must cover
/// these sites.
pub fn release_shared_site_listen_interfaces(sites: &[Site], scope: &UserspaceListenScope) -> Vec<Site> {
    let mut out = sites.to_vec();
    let tcp = rule_protocol_mask("tcp");
    for site in &mut out {
        let mut https = tcp;
        if site.quic {
            https |= rule_protocol_mask("udp");
        }
        if scope.needs_interface(&site.listen_iface, &site.listen_ip, 80, 80, tcp) || scope.needs_interface(&site.listen_iface, &site.listen_ip, 443, 443, https) {
            continue;
        }
        site.listen_iface = String::new();
    }
    out
}

/// Go `releaseUserspaceListenInterfaces`: clears the inbound interface of
/// the rules and ranges assigned to workers whose listeners can do without
/// it. `scope` must cover the rules and ranges the assignments were built
/// from.
pub fn release_userspace_listen_interfaces(rule_assignments: &mut [Vec<Rule>], range_assignments: &mut [Vec<PortRange>], scope: &UserspaceListenScope) {
    for rule in rule_assignments.iter_mut().flatten() {
        if !scope.needs_interface(&rule.in_interface, &rule.in_ip, rule.in_port, rule.in_port, rule_protocol_mask(&rule.protocol)) {
            rule.in_interface = String::new();
        }
    }
    for pr in range_assignments.iter_mut().flatten() {
        if !scope.needs_interface(&pr.in_interface, &pr.in_ip, pr.start_port, pr.end_port, rule_protocol_mask(&pr.protocol)) {
            pr.in_interface = String::new();
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    use veer_sys::goip;
    use veer_sys::netlink::{self, route::RT_FILTER_TABLE, Route, RouteGetOptions, FAMILY_V4, FAMILY_V6};
    use veer_sys::nlretry;

    use super::UserspaceUplinkRoutes;

    const RT_TABLE_UNSPEC: i32 = 0;
    const RTN_UNICAST: i32 = 1;

    /// Go `userspaceUplinkProbe`: "the internet" in the route lookups;
    /// nothing is sent to it.
    fn uplink_probe(family: i32) -> IpAddr {
        if family == FAMILY_V6 {
            "2606:4700:4700::1111".parse().expect("literal")
        } else {
            IpAddr::from([1, 1, 1, 1])
        }
    }

    /// Go `lookupUserspaceSecondaryUplink`: whether `iface` has a default
    /// route of its own, in any table, while the routing decision for an
    /// answer from `ip` to the internet leaves by another interface.
    pub fn lookup_userspace_secondary_uplink(routes: &mut UserspaceUplinkRoutes, iface: &str, ip: &str) -> bool {
        let Some(addr) = goip::parse_ip(ip) else { return false };
        let Ok(link) = nlretry::link_by_name(iface) else { return false };
        let index = link.attrs().index;
        let family = if goip::to4(&addr).is_some() { FAMILY_V4 } else { FAMILY_V6 };
        if !routes.has_default(family, index, list_userspace_default_route_links) {
            return false;
        }
        let options = RouteGetOptions { src_addr: Some(addr), ..Default::default() };
        match netlink::route_get_with_options(&uplink_probe(family), Some(&options)) {
            Ok(best) if !best.is_empty() => best[0].link_index != index,
            // It has a default route but answers from ip have none: keep
            // the binding, which is what made them leave by it.
            _ => true,
        }
    }

    /// Go `listUserspaceDefaultRouteLinks`: the indexes of the interfaces
    /// with a unicast default route in any table of `family`, multipath
    /// next hops included; none when the routes cannot be listed.
    pub fn list_userspace_default_route_links(family: i32) -> BTreeMap<i32, bool> {
        let mut links = BTreeMap::new();
        let filter = Route { table: RT_TABLE_UNSPEC, ..Default::default() };
        let Ok(routes) = nlretry::route_list_filtered(family, Some(&filter), RT_FILTER_TABLE) else { return links };
        for route in routes {
            if route.ty != RTN_UNICAST || !is_default_route_dst(route.dst.as_ref()) {
                continue;
            }
            if route.link_index > 0 {
                links.insert(route.link_index, true);
            }
            for hop in &route.multi_path {
                if hop.link_index > 0 {
                    links.insert(hop.link_index, true);
                }
            }
        }
        links
    }

    /// Go `isDefaultRouteDst`.
    pub fn is_default_route_dst(dst: Option<&goip::IpNet>) -> bool {
        match dst {
            None => true,
            Some(dst) => dst.size().0 == 0,
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{is_default_route_dst, list_userspace_default_route_links, lookup_userspace_secondary_uplink};

/// Go `lookupUserspaceSecondaryUplink` on other systems: never.
#[cfg(not(target_os = "linux"))]
pub fn lookup_userspace_secondary_uplink(_routes: &mut UserspaceUplinkRoutes, _iface: &str, _ip: &str) -> bool {
    false
}

/// Functions of other groups' files this module uses.
pub mod pending {
    use crate::ip_family::{ip_literal_family, ip_literal_is_wildcard};

    pub use crate::panel_relay::pending::rule_protocol_mask;

    /// RIIR-NEEDS(3d-2): api_validation.go `portRangesOverlap` (faithful).
    pub fn port_ranges_overlap(a_start: i64, a_end: i64, b_start: i64, b_end: i64) -> bool {
        a_start <= b_end && b_start <= a_end
    }

    /// RIIR-NEEDS(3d-2): api.go `ruleIPsOverlap` (faithful).
    pub fn rule_ips_overlap(a: &str, b: &str) -> bool {
        let a_family = ip_literal_family(a);
        let b_family = ip_literal_family(b);
        if a_family.is_empty() || b_family.is_empty() || a_family != b_family {
            return false;
        }
        ip_literal_is_wildcard(a) || ip_literal_is_wildcard(b) || a == b
    }
}

#[cfg(test)]
mod tests;
