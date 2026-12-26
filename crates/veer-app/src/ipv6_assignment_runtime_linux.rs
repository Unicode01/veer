//! Port of internal/app/ipv6_assignment_runtime_linux.go: the host side of
//! the IPv6 assignment runtime (routes to the target or its bridge, the
//! gateway address, reject routes, proxy NDP, the IPv6 sysctls, and router
//! advertisements and DHCPv6 through veer-netservice's `IPv6Manager`).
//!
//! Every call blocks (netlink, sysctl files).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::filepath;
use veer_gocompat::fmt::quote;
use veer_gocompat::log;
use veer_gocompat::os::path_error;
use veer_netservice::{bridge_behind_port, IPv6Manager};
use veer_sys::goip::{self, IpNet};
use veer_sys::netlink::{self, addr as nladdr, neigh as nlneigh, route as nlroute, Addr, Link, Neigh, Route};
use veer_sys::nlretry;

use crate::config::go_trim_space;
use crate::gosync::Mutex;
use crate::ip_family::parse_ip_literal;
use crate::ipv6_assignment_runtime::{
    ipv6_assignment_route_key, new_managed_ipv6_assignment_runtime, Ipv6AssignmentAddressSpec, Ipv6AssignmentClosePreserver, Ipv6AssignmentDhcpv6Config,
    Ipv6AssignmentNetOps, Ipv6AssignmentNetOpsExt, Ipv6AssignmentProxySpec, Ipv6AssignmentRaConfig, Ipv6AssignmentRejectRouteSpec, Ipv6AssignmentRouteSpec,
    Ipv6AssignmentRouteSweepScope, Ipv6AssignmentRouteSweeper, Ipv6AssignmentRuntime, Ipv6AssignmentRuntimeCounter,
};
use crate::kernel_runtime_hotrestart_linux::{kernel_hot_restart_marker_path, FORWARD_HOT_RESTART_MARKER_ENV, VEER_HOT_RESTART_MARKER_ENV};

const ENOENT: i32 = 2;
const ESRCH: i32 = 3;
const EADDRNOTAVAIL: i32 = 99;

/// Go `newIPv6AssignmentRuntime`; none without the `managed-net` feature.
pub fn new_ipv6_assignment_runtime() -> Option<Arc<dyn Ipv6AssignmentRuntime>> {
    if !crate::edition::MANAGED_NET {
        return None;
    }
    Some(Arc::new(new_managed_ipv6_assignment_runtime(Arc::new(new_linux_ipv6_assignment_net_ops()))))
}

/// Go `linuxIPv6AssignmentNetOps`.
pub struct LinuxIpv6AssignmentNetOps {
    pub services: IPv6Manager,
    /// The link each route went to (the bridge behind it when the target is
    /// a bridge port). Once a guest's tap is gone its name no longer
    /// resolves, and only this tells where its route still is.
    route_links: Mutex<BTreeMap<Ipv6AssignmentRouteSpec, i32>>,
}

/// Go `newLinuxIPv6AssignmentNetOps`.
pub fn new_linux_ipv6_assignment_net_ops() -> LinuxIpv6AssignmentNetOps {
    LinuxIpv6AssignmentNetOps { services: IPv6Manager::new(), route_links: Mutex::new(BTreeMap::new()) }
}

impl LinuxIpv6AssignmentNetOps {
    fn remember_route_link(&self, spec: &Ipv6AssignmentRouteSpec, link_index: i32) {
        let mut links = self.route_links.lock();
        if link_index > 0 {
            links.insert(spec.clone(), link_index);
        } else {
            links.remove(spec);
        }
    }

    fn remembered_route_link(&self, spec: &Ipv6AssignmentRouteSpec) -> i32 {
        self.route_links.lock().get(spec).copied().unwrap_or(0)
    }

    /// Whether the kernel route of spec's prefix on this link belongs to
    /// another target as well: guests of one bridge share it, so an
    /// assignment that moved from one of them to another keeps its route.
    fn route_has_another_target(&self, spec: &Ipv6AssignmentRouteSpec, link_index: i32) -> bool {
        let key = |spec: &Ipv6AssignmentRouteSpec| goip::parse_cidr(go_trim_space(&spec.prefix)).map(|(_, prefix)| ipv6_assignment_route_key(Some(&prefix))).ok();
        let prefix = key(spec);
        self.route_links.lock().iter().any(|(other, link)| *link == link_index && other != spec && key(other) == prefix)
    }

    /// Go `deleteOrphanIPv6AssignmentRoute`: removes the route of spec after
    /// its target interface disappeared: on the link it was installed on
    /// when that is known, otherwise any route this runtime would have
    /// installed for exactly that prefix (static, unicast, main table, no
    /// gateway).
    fn delete_orphan_ipv6_assignment_route(&self, spec: &Ipv6AssignmentRouteSpec) -> Result<()> {
        let Ok((_, prefix)) = goip::parse_cidr(go_trim_space(&spec.prefix)) else { return Ok(()) };
        if goip::to4(&prefix.ip).is_some() {
            return Ok(());
        }
        let link_index = self.remembered_route_link(spec);
        let filter = Route { dst: Some(prefix), table: nlroute::RT_TABLE_MAIN, ..Default::default() };
        let routes = nlretry::route_list_filtered(netlink::AF_INET6, Some(&filter), nlroute::RT_FILTER_DST | nlroute::RT_FILTER_TABLE)?;
        let mut failures = Vec::new();
        let (ones, bits) = prefix.size();
        for route in &routes {
            if !is_ipv6_assignment_route(route, &prefix, ones, bits) || (link_index > 0 && route.link_index != link_index) {
                continue;
            }
            if self.route_has_another_target(spec, route.link_index) {
                continue;
            }
            if let Err(err) = netlink::route_del(route) {
                if !netlink::errno_is(&err, ESRCH) {
                    failures.push(format!("{err:#}"));
                    continue;
                }
            }
            log::printf!("ipv6 assignment runtime: removed route {} (its target {} is gone)", spec.prefix, spec.target_interface);
        }
        if !failures.is_empty() {
            return Err(anyhow!("{}", failures.join("\n")));
        }
        self.remember_route_link(spec, 0);
        Ok(())
    }
}

/// Go `isIPv6AssignmentRoute`: whether route has the shape of the routes
/// this runtime installs (see [`linux_ipv6_assignment_route_from_spec`]),
/// with a destination inside parent and the prefix length want_ones/want_bits.
pub fn is_ipv6_assignment_route(route: &Route, parent: &IpNet, want_ones: i32, want_bits: i32) -> bool {
    let Some(dst) = &route.dst else { return false };
    if goip::to4(&dst.ip).is_some() || route.gw.is_some() || route.link_index <= 0 {
        return false;
    }
    if route.protocol != nlroute::RTPROT_STATIC || (route.ty != 0 && route.ty != nlroute::RTN_UNICAST) {
        return false;
    }
    if route.table != 0 && route.table != nlroute::RT_TABLE_MAIN {
        return false;
    }
    let (ones, bits) = dst.size();
    ones == want_ones && bits == want_bits && parent.contains(&dst.ip)
}

impl Ipv6AssignmentClosePreserver for LinuxIpv6AssignmentNetOps {
    /// Go `PreserveIPv6AssignmentStateOnClose`: only with the hot-restart
    /// marker present.
    fn preserve_ipv6_assignment_state_on_close(&self) -> bool {
        let marker_path = kernel_hot_restart_marker_path();
        if go_trim_space(&marker_path).is_empty() {
            log::printf!(
                "ipv6 assignment runtime: hot restart preserve disabled on close ({VEER_HOT_RESTART_MARKER_ENV}/{FORWARD_HOT_RESTART_MARKER_ENV} is not set)"
            );
            return false;
        }
        if let Err(err) = std::fs::metadata(&marker_path) {
            if err.kind() == std::io::ErrorKind::NotFound {
                log::printf!("ipv6 assignment runtime: hot restart preserve disabled on close (marker {marker_path} is not present)");
            } else {
                log::printf!("ipv6 assignment runtime: hot restart preserve disabled on close ({})", path_error("stat", &marker_path, &err));
            }
            return false;
        }
        true
    }
}

impl Ipv6AssignmentRouteSweeper for LinuxIpv6AssignmentNetOps {
    /// Go `SweepIPv6AssignmentRoutes`: removes assignment routes no
    /// assignment uses any more from each scope's bridge (left by a
    /// predecessor across a hot restart, or by an older version when a
    /// guest was destroyed).
    fn sweep_ipv6_assignment_routes(&self, scopes: &[Ipv6AssignmentRouteSweepScope], keep: &BTreeSet<String>) -> Result<()> {
        let mut failures = Vec::new();
        for scope in scopes {
            let link = match nlretry::link_by_name(&scope.bridge) {
                Ok(link) => link,
                Err(err) => {
                    if !netlink::is_link_not_found(&err) {
                        failures.push(format!("{}: {err:#}", scope.bridge));
                    }
                    continue;
                }
            };
            let routes = match nlretry::route_list(Some(&link), netlink::AF_INET6) {
                Ok(routes) => routes,
                Err(err) => {
                    failures.push(format!("list routes on {}: {err:#}", scope.bridge));
                    continue;
                }
            };
            for route in &routes {
                if !is_ipv6_assignment_route(route, &scope.parent_prefix, scope.prefix_len as i32, 128) {
                    continue;
                }
                let key = ipv6_assignment_route_key(route.dst.as_ref());
                if keep.contains(&key) {
                    continue;
                }
                if let Err(err) = netlink::route_del(route) {
                    if !netlink::errno_is(&err, ESRCH) {
                        failures.push(format!("remove {key} from {}: {err:#}", scope.bridge));
                        continue;
                    }
                }
                log::printf!("ipv6 assignment runtime: removed stale route {key} dev {} (no assignment uses it)", scope.bridge);
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(anyhow!("{}", failures.join("\n")))
        }
    }
}

impl Ipv6AssignmentNetOpsExt for LinuxIpv6AssignmentNetOps {
    fn as_close_preserver(&self) -> Option<&dyn Ipv6AssignmentClosePreserver> {
        Some(self)
    }

    fn as_route_sweeper(&self) -> Option<&dyn Ipv6AssignmentRouteSweeper> {
        Some(self)
    }
}

impl Ipv6AssignmentNetOps for LinuxIpv6AssignmentNetOps {
    fn ensure_ipv6_forwarding_enabled(&self) -> Result<()> {
        write_linux_ipv6_sysctl(&filepath::join(&["/proc/sys/net/ipv6/conf/all", "forwarding"]), "1\n")?;
        write_linux_ipv6_sysctl(&filepath::join(&["/proc/sys/net/ipv6/conf/default", "forwarding"]), "1\n")
    }

    /// Also enables forwarding on the bridge behind the interface, if any.
    fn ensure_ipv6_forwarding_enabled_on_interface(&self, interface_name: &str) -> Result<()> {
        let interface_name = go_trim_space(interface_name);
        if interface_name.is_empty() {
            return Err(anyhow!("interface is required"));
        }
        write_linux_ipv6_sysctl(&filepath::join(&["/proc/sys/net/ipv6/conf", interface_name, "forwarding"]), "1\n")?;
        let Ok(link) = nlretry::link_by_name(interface_name) else { return Ok(()) };
        match bridge_behind_port(&link) {
            Ok(Some(bridge)) if !go_trim_space(&bridge.attrs.name).is_empty() => {
                write_linux_ipv6_sysctl(&filepath::join(&["/proc/sys/net/ipv6/conf", &bridge.attrs.name, "forwarding"]), "1\n")
            }
            _ => Ok(()),
        }
    }

    fn ensure_ipv6_accept_ra_enabled(&self, interface_name: &str) -> Result<()> {
        let interface_name = go_trim_space(interface_name);
        if interface_name.is_empty() {
            return Err(anyhow!("interface is required"));
        }
        write_linux_ipv6_sysctl(&filepath::join(&["/proc/sys/net/ipv6/conf", interface_name, "accept_ra"]), "2\n")
    }

    fn ensure_ipv6_proxy_ndp_enabled(&self, parent_interface: &str) -> Result<()> {
        let parent_interface = go_trim_space(parent_interface);
        if parent_interface.is_empty() {
            return Err(anyhow!("parent interface is required"));
        }
        write_linux_ipv6_sysctl(&filepath::join(&["/proc/sys/net/ipv6/conf/all", "proxy_ndp"]), "1\n")?;
        write_linux_ipv6_sysctl(&filepath::join(&["/proc/sys/net/ipv6/conf", parent_interface, "proxy_ndp"]), "1\n")
    }

    fn ensure_ipv6_route(&self, spec: &Ipv6AssignmentRouteSpec) -> Result<()> {
        let route = match linux_ipv6_assignment_route_from_spec(spec) {
            Ok(route) => route,
            Err(err) => {
                if netlink::is_link_not_found(&err) {
                    // The target interface is gone, so the route it had on
                    // its bridge leads nowhere.
                    if let Err(cleanup_err) = self.delete_orphan_ipv6_assignment_route(spec) {
                        log::printf!("ipv6 assignment runtime: remove route {} of missing {}: {cleanup_err:#}", spec.prefix, spec.target_interface);
                    }
                }
                return Err(err);
            }
        };
        netlink::route_replace(&route)?;
        let previous = self.remembered_route_link(spec);
        if previous > 0 && previous != route.link_index {
            // The target moved to another bridge: drop the route on the old one.
            let stale = Route { link_index: previous, ..route.clone() };
            if let Err(err) = netlink::route_del(&stale) {
                if !netlink::errno_is(&err, ESRCH) {
                    log::printf!("ipv6 assignment runtime: remove route {} from its previous link {previous}: {err:#}", spec.prefix);
                }
            }
        }
        self.remember_route_link(spec, route.link_index);
        Ok(())
    }

    fn delete_ipv6_route(&self, spec: &Ipv6AssignmentRouteSpec) -> Result<()> {
        let previous = self.remembered_route_link(spec);
        let mut route = match linux_ipv6_assignment_route_from_spec(spec) {
            Ok(route) => route,
            // A destroyed guest's tap, or the firewall bridge of one being
            // destroyed: its route stays on the bridge it was a port of
            // until removed here.
            Err(err) if previous > 0 || netlink::is_link_not_found(&err) => return self.delete_orphan_ipv6_assignment_route(spec),
            Err(err) => return Err(err),
        };
        if previous > 0 {
            route.link_index = previous;
        }
        if self.route_has_another_target(spec, route.link_index) {
            self.remember_route_link(spec, 0);
            return Ok(());
        }
        if let Err(err) = netlink::route_del(&route) {
            if netlink::errno_is(&err, ESRCH) {
                self.remember_route_link(spec, 0);
                return Ok(());
            }
            return Err(err);
        }
        self.remember_route_link(spec, 0);
        Ok(())
    }

    fn ensure_ipv6_address(&self, spec: &Ipv6AssignmentAddressSpec) -> Result<()> {
        let (link, mut addr) = linux_ipv6_assignment_address_from_spec(spec)?;
        netlink::addr_replace(Some(&link), &mut addr)
    }

    fn delete_ipv6_address(&self, spec: &Ipv6AssignmentAddressSpec) -> Result<()> {
        let (link, mut addr) = match linux_ipv6_assignment_address_from_spec(spec) {
            Ok(parts) => parts,
            Err(err) if netlink::is_link_not_found(&err) => return Ok(()),
            Err(err) => return Err(err),
        };
        match netlink::addr_del(Some(&link), &mut addr) {
            Err(err) if !netlink::errno_is(&err, EADDRNOTAVAIL) && !netlink::errno_is(&err, ENOENT) => Err(err),
            _ => Ok(()),
        }
    }

    fn ensure_ipv6_reject_route(&self, spec: &Ipv6AssignmentRejectRouteSpec) -> Result<()> {
        netlink::route_replace(&linux_ipv6_assignment_reject_route_from_spec(spec)?)
    }

    fn delete_ipv6_reject_route(&self, spec: &Ipv6AssignmentRejectRouteSpec) -> Result<()> {
        let route = linux_ipv6_assignment_reject_route_from_spec(spec)?;
        match netlink::route_del(&route) {
            Err(err) if !netlink::errno_is(&err, ESRCH) => Err(err),
            _ => Ok(()),
        }
    }

    fn ensure_ipv6_proxy(&self, spec: &Ipv6AssignmentProxySpec) -> Result<()> {
        netlink::neigh_set(&linux_ipv6_assignment_proxy_from_spec(spec)?)
    }

    fn delete_ipv6_proxy(&self, spec: &Ipv6AssignmentProxySpec) -> Result<()> {
        let neigh = match linux_ipv6_assignment_proxy_from_spec(spec) {
            Ok(neigh) => neigh,
            Err(err) if netlink::is_link_not_found(&err) => return Ok(()),
            Err(err) => return Err(err),
        };
        match netlink::neigh_del(&neigh) {
            Err(err) if !netlink::errno_is(&err, ESRCH) => Err(err),
            _ => Ok(()),
        }
    }

    fn ensure_ipv6_ra(&self, config: &Ipv6AssignmentRaConfig) -> Result<()> {
        self.services.ensure_ra(config)
    }

    fn delete_ipv6_ra(&self, target_interface: &str) -> Result<()> {
        self.services.delete_ra(target_interface)
    }

    fn ensure_ipv6_dhcpv6(&self, config: &Ipv6AssignmentDhcpv6Config) -> Result<()> {
        self.services.ensure_dhcpv6(config)
    }

    fn delete_ipv6_dhcpv6(&self, target_interface: &str) -> Result<()> {
        self.services.delete_dhcpv6(target_interface)
    }

    fn snapshot_ipv6_assignment_counters(&self) -> std::collections::HashMap<String, Ipv6AssignmentRuntimeCounter> {
        self.services.snapshot()
    }

    /// Go `IPv6InterfaceGone`: whether no interface is named name (the tap
    /// of a destroyed guest); a lookup failing for another reason does not
    /// count.
    fn ipv6_interface_gone(&self, name: &str) -> Option<bool> {
        let name = go_trim_space(name);
        if name.is_empty() {
            return Some(false);
        }
        Some(nlretry::link_by_name(name).err().is_some_and(|err| netlink::is_link_not_found(&err)))
    }
}

/// Go `linuxIPv6AssignmentRouteFromSpec`: a static route of the assigned
/// prefix to the target, or to the bridge behind it when the target is a
/// bridge port.
pub fn linux_ipv6_assignment_route_from_spec(spec: &Ipv6AssignmentRouteSpec) -> Result<Route> {
    let prefix_text = go_trim_space(&spec.prefix);
    if prefix_text.is_empty() {
        return Err(anyhow!("assigned prefix is required"));
    }
    let prefix = match goip::parse_cidr(prefix_text) {
        Ok((_, prefix)) if goip::to4(&prefix.ip).is_none() => prefix,
        _ => return Err(anyhow!("invalid ipv6 route prefix {}", quote(prefix_text))),
    };
    let target_interface = go_trim_space(&spec.target_interface);
    if target_interface.is_empty() {
        return Err(anyhow!("target interface is required"));
    }
    let link = resolve_ipv6_assignment_route_link(target_interface)?;
    if link.attrs.index <= 0 {
        return Err(anyhow!("target interface {} is unavailable", quote(target_interface)));
    }
    Ok(Route { link_index: link.attrs.index, dst: Some(prefix), family: netlink::AF_INET6, protocol: nlroute::RTPROT_STATIC, ..Default::default() })
}

/// Go `linuxIPv6AssignmentAddressFromSpec`: the gateway address with
/// `IFA_F_NOPREFIXROUTE`.
pub fn linux_ipv6_assignment_address_from_spec(spec: &Ipv6AssignmentAddressSpec) -> Result<(Link, Addr)> {
    let target_interface = go_trim_space(&spec.target_interface);
    if target_interface.is_empty() {
        return Err(anyhow!("target interface is required"));
    }
    let link = nlretry::link_by_name(target_interface)?;
    let mut addr = match netlink::parse_addr(go_trim_space(&spec.cidr)) {
        Ok(addr) if addr.ipnet.is_some_and(|net| goip::to4(&net.ip).is_none()) => addr,
        _ => return Err(anyhow!("invalid ipv6 gateway cidr {}", quote(&spec.cidr))),
    };
    addr.flags |= nladdr::IFA_F_NOPREFIXROUTE;
    Ok((link, addr))
}

/// Go `linuxIPv6AssignmentRejectRouteFromSpec`: an unreachable route of
/// the prefix on lo with the lowest priority.
pub fn linux_ipv6_assignment_reject_route_from_spec(spec: &Ipv6AssignmentRejectRouteSpec) -> Result<Route> {
    let prefix_text = go_trim_space(&spec.prefix);
    let prefix = match goip::parse_cidr(prefix_text) {
        Ok((_, prefix)) if goip::to4(&prefix.ip).is_none() => prefix,
        _ => return Err(anyhow!("invalid ipv6 reject prefix {}", quote(prefix_text))),
    };
    let loopback = nlretry::link_by_name("lo").map_err(|err| anyhow!("resolve loopback interface: {err:#}"))?;
    Ok(Route {
        link_index: loopback.attrs.index,
        dst: Some(prefix),
        family: netlink::AF_INET6,
        table: nlroute::RT_TABLE_MAIN,
        protocol: nlroute::RTPROT_STATIC,
        priority: i32::MAX,
        ty: nlroute::RTN_UNREACHABLE,
        ..Default::default()
    })
}

/// Go `resolveIPv6AssignmentRouteLink`: the target, or the bridge it is a
/// port of. Go stopped at the first master, which for a guest behind
/// Proxmox VE's firewall is a bridge without IPv6.
pub fn resolve_ipv6_assignment_route_link(target_interface: &str) -> Result<Link> {
    let link = nlretry::link_by_name(target_interface)?;
    if link.attrs.index <= 0 {
        return Err(anyhow!("target interface {} is unavailable", quote(target_interface)));
    }
    match bridge_behind_port(&link)? {
        None => Ok(link),
        Some(bridge) if bridge.attrs.index > 0 => Ok(bridge),
        Some(_) => Err(anyhow!("master interface for {} is unavailable", quote(target_interface))),
    }
}

/// Go `linuxIPv6AssignmentProxyFromSpec`: a permanent proxy NDP entry on
/// the parent.
pub fn linux_ipv6_assignment_proxy_from_spec(spec: &Ipv6AssignmentProxySpec) -> Result<Neigh> {
    let parent_interface = go_trim_space(&spec.parent_interface);
    if parent_interface.is_empty() {
        return Err(anyhow!("parent interface is required"));
    }
    let address = match parse_ip_literal(&spec.address) {
        Some(address) if goip::to4(&address).is_none() => address,
        _ => return Err(anyhow!("invalid ipv6 proxy address {}", quote(&spec.address))),
    };
    let link = nlretry::link_by_name(parent_interface)?;
    if link.attrs.index <= 0 {
        return Err(anyhow!("parent interface {} is unavailable", quote(parent_interface)));
    }
    Ok(Neigh {
        link_index: link.attrs.index,
        family: netlink::AF_INET6,
        ip: Some(std::net::IpAddr::from(goip::to16(&address))),
        state: nlneigh::NUD_PERMANENT,
        flags: nlneigh::NTF_PROXY,
        ..Default::default()
    })
}

/// Go `writeLinuxIPv6Sysctl`: writes value unless the trimmed current
/// value already equals it.
pub fn write_linux_ipv6_sysctl(path: &str, value: &str) -> Result<()> {
    if std::fs::read_to_string(path).is_ok_and(|current| go_trim_space(&current) == go_trim_space(value)) {
        return Ok(());
    }
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(path)
        .map_err(|err| anyhow!("{}", path_error("open", path, &err)))?;
    file.write_all(value.as_bytes()).map_err(|err| anyhow!("{}", path_error("write", path, &err)))
}

#[cfg(test)]
mod tests;
