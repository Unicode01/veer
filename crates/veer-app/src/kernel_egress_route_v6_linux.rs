//! IPv6 egress targets in route mode (docs/EGRESS-IPV6.md, option A). The
//! TC core marks an IPv6 packet whose pre_forward hooks chose a target with
//! `ipv6.mode` "route" (egress_targets_v6 holds each such target's mark),
//! and the kernel routes it by policy routing:
//!
//! - priority 5200: `fwmark 0x76650000/0xffff0000 lookup main
//!   suppress_prefixlength 0`, the main table without its default routes:
//!   traffic for this host's networks and every more specific route keeps
//!   its way;
//! - priority 5201, one per target: `fwmark <mark> lookup <table>`, whose
//!   table holds the default route by the target's exit and, under it, an
//!   unreachable default. A target that is down, or whose route the kernel
//!   removed with its exit, drops what it would carry with an ICMPv6
//!   unreachable and never falls back to the main routing.
//!
//! The kernel resolves the next hop's neighbour, checks the exit's MTU and
//! answers Packet Too Big. The core does one map lookup per packet that
//! chose a target and nothing on interfaces without policy hooks. Both
//! priorities sit below the per-WAN rules of wan_core (10000 and up).
//!
//! The rules and tables outlive a hot restart; the successor writes them
//! again. A stop without a hot restart removes them.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};

use anyhow::{anyhow, Result};
use veer_ebpf::Map;
use veer_sys::goip::IpNet;
use veer_sys::netlink::link::{IFF_NOARP, IFF_POINTOPOINT, IFF_UP};
use veer_sys::netlink::route::{RTN_UNICAST, RTN_UNREACHABLE, RTPROT_STATIC, RT_FILTER_TABLE, RT_TABLE_LOCAL, RT_TABLE_MAIN, RT_TABLE_UNSPEC};
use veer_sys::netlink::{self, Link, Route, Rule, AF_INET6};
use veer_sys::nlretry;

use crate::dataplane_policy::{
    egress_target_id_for_ipv6_table, egress_target_ipv6_mark, egress_target_ipv6_table, EgressTarget, EgressTargetIpv6Status,
    EGRESS_TARGET_IPV6_MARK_BASE, EGRESS_TARGET_IPV6_MARK_MASK, EGRESS_TARGET_STATUS_DOWN, EGRESS_TARGET_STATUS_RUNNING,
};

/// The rule that keeps the main table's specific routes for marked packets.
pub const EGRESS_ROUTE_V6_RULE_PRIORITY_LOCAL: i32 = 5200;
/// The rules that send each target's packets to its table.
pub const EGRESS_ROUTE_V6_RULE_PRIORITY_TARGET: i32 = 5201;
/// The metric of a target's default route.
const EGRESS_ROUTE_V6_METRIC: i32 = 1;
/// The metric of the unreachable default under it.
const EGRESS_ROUTE_V6_FALLBACK_METRIC: i32 = i32::MAX;
/// The map of the marks (forward-tc-bpf.c).
pub const KERNEL_TC_EGRESS_TARGETS_MAP_NAME_V6: &str = "egress_targets_v6";

/// The IPv6 side of a target in route mode as a reconcile or a refresh
/// prepared it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreparedEgressRouteV6 {
    /// The exit, 0 while the target is down.
    pub out_ifindex: i32,
    /// The next hop; None for an exit without neighbours.
    pub gateway: Option<Ipv6Addr>,
    /// Whether the exit's frames carry an Ethernet header (which NPTv6
    /// programs the exit needs).
    pub l2: bool,
    /// Why the target is down; empty while it runs.
    pub error: String,
}

impl PreparedEgressRouteV6 {
    pub fn up(&self) -> bool {
        self.out_ifindex > 0 && self.error.is_empty()
    }

    pub fn down(error: String) -> PreparedEgressRouteV6 {
        PreparedEgressRouteV6 { out_ifindex: 0, gateway: None, l2: false, error }
    }

    pub fn status(&self) -> EgressTargetIpv6Status {
        EgressTargetIpv6Status {
            out_ifindex: if self.up() { self.out_ifindex as u32 } else { 0 },
            gateway: self.gateway.map(|gw| gw.to_string()).unwrap_or_default(),
            status: if self.up() { EGRESS_TARGET_STATUS_RUNNING } else { EGRESS_TARGET_STATUS_DOWN }.to_string(),
            error: self.error.clone(),
        }
    }

    /// The line a refresh logs for the target.
    pub fn describe(&self, egress_id: u32, out_interface: &str) -> String {
        match (self.up(), self.gateway) {
            (true, Some(gateway)) => format!("egress target {egress_id}: IPv6 routed by {out_interface:?} via {gateway}"),
            (true, None) => format!("egress target {egress_id}: IPv6 routed by {out_interface:?}"),
            (false, _) => format!("egress target {egress_id}: IPv6 down: {}", self.error),
        }
    }
}

/// The IPv6 routes of every table, read once for the targets a reconcile
/// or a refresh prepares (and only when one of them routes IPv6).
#[derive(Debug, Default)]
pub struct EgressRouteV6Routes {
    routes: Option<std::result::Result<Vec<Route>, String>>,
}

impl EgressRouteV6Routes {
    fn get(&mut self) -> std::result::Result<&[Route], String> {
        let routes = self.routes.get_or_insert_with(|| list_ipv6_routes_of_every_table().map_err(|err| format!("{err:#}")));
        match routes {
            Ok(routes) => Ok(routes),
            Err(err) => Err(err.clone()),
        }
    }
}

fn list_ipv6_routes_of_every_table() -> Result<Vec<Route>> {
    let filter = Route { table: RT_TABLE_UNSPEC, ..Default::default() };
    nlretry::route_list_filtered(AF_INET6, Some(&filter), RT_FILTER_TABLE).map_err(|err| err.context("list IPv6 routes"))
}

fn is_default_route(route: &Route) -> bool {
    route.dst.is_none_or(|dst| dst.prefix_len == 0)
}

/// Whether `table` is one of the targets' tables.
pub fn is_egress_route_v6_table(table: i32) -> bool {
    table > 0 && egress_target_id_for_ipv6_table(table as u32).is_some()
}

/// The next hop of the IPv6 default route that leaves by `ifindex`, from
/// any table but the targets' own and the local one: the lowest metric,
/// the main table first among equals. `Some(None)` is a route without a
/// gateway.
pub fn egress_route_v6_default_next_hop(routes: &[Route], ifindex: i32) -> Option<Option<Ipv6Addr>> {
    let v6 = |gw: Option<IpAddr>| match gw {
        Some(IpAddr::V6(gw)) => Some(gw),
        _ => None,
    };
    let mut best: Option<((i32, bool), Option<Ipv6Addr>)> = None;
    for route in routes {
        if !is_default_route(route) || (route.ty != 0 && route.ty != RTN_UNICAST) {
            continue;
        }
        let table = if route.table == 0 { RT_TABLE_MAIN } else { route.table };
        if table == RT_TABLE_LOCAL || is_egress_route_v6_table(table) {
            continue;
        }
        let gateway = if route.link_index == ifindex {
            v6(route.gw)
        } else if let Some(hop) = route.multi_path.iter().find(|hop| hop.link_index == ifindex) {
            v6(hop.gw)
        } else {
            continue;
        };
        // The lowest metric; main first among equal ones.
        let rank = (route.priority, table != RT_TABLE_MAIN);
        if best.as_ref().is_none_or(|(current, _)| rank < *current) {
            best = Some((rank, gateway));
        }
    }
    best.map(|(_, gateway)| gateway)
}

/// Whether IPv6 reaches every peer of the link without a neighbour
/// lookup: point-to-point links (TUN, PPP, WireGuard) and Ethernet without
/// ARP, whose frames go to the link's own address (a VPN core's exit).
pub fn egress_route_v6_link_without_neighbours(link: &Link) -> bool {
    let attrs = link.attrs();
    let encap = attrs.encap_type.trim().to_ascii_lowercase();
    attrs.raw_flags & (IFF_NOARP | IFF_POINTOPOINT) != 0 || (!encap.is_empty() && encap != "ether")
}

/// Whether the link's frames carry an Ethernet header: not TUN, PPP or
/// WireGuard.
pub fn egress_route_v6_link_has_l2(link: &Link) -> bool {
    let encap = link.attrs().encap_type.trim().to_ascii_lowercase();
    encap.is_empty() || encap == "ether"
}

/// Prepares the IPv6 side of a target in route mode.
pub fn prepare_egress_route_v6(target: &EgressTarget, routes: &mut EgressRouteV6Routes) -> PreparedEgressRouteV6 {
    let link = match nlretry::link_by_name(&target.out_interface) {
        Ok(link) if link.attrs().index > 0 => link,
        Ok(_) => return PreparedEgressRouteV6::down(format!("resolve outbound interface {:?}: invalid link", target.out_interface)),
        Err(err) => return PreparedEgressRouteV6::down(format!("resolve outbound interface {:?}: {err:#}", target.out_interface)),
    };
    if link.attrs().raw_flags & IFF_UP == 0 {
        return PreparedEgressRouteV6::down(format!("outbound interface {:?} is down", target.out_interface));
    }
    let ifindex = link.attrs().index;
    let l2 = egress_route_v6_link_has_l2(&link);
    let routes = match routes.get() {
        Ok(routes) => routes,
        Err(err) => return PreparedEgressRouteV6::down(err),
    };
    match egress_route_v6_default_next_hop(routes, ifindex) {
        Some(gateway) => PreparedEgressRouteV6 { out_ifindex: ifindex, gateway, l2, error: String::new() },
        None if egress_route_v6_link_without_neighbours(&link) => PreparedEgressRouteV6 { out_ifindex: ifindex, gateway: None, l2, error: String::new() },
        None => PreparedEgressRouteV6::down(format!("no IPv6 default route leaves by {:?}", target.out_interface)),
    }
}

/// The routes table `egress_id` should hold: the default by the exit of a
/// target that is up, and always the unreachable default under it.
pub fn egress_route_v6_table_routes(egress_id: u32, prepared: &PreparedEgressRouteV6) -> Vec<Route> {
    let table = egress_target_ipv6_table(egress_id) as i32;
    let default_dst = Some(IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0));
    let mut routes = Vec::with_capacity(2);
    if prepared.up() {
        routes.push(Route {
            family: AF_INET6,
            table,
            dst: default_dst,
            gw: prepared.gateway.map(IpAddr::V6),
            link_index: prepared.out_ifindex,
            priority: EGRESS_ROUTE_V6_METRIC,
            protocol: RTPROT_STATIC,
            ty: RTN_UNICAST,
            ..Default::default()
        });
    }
    routes.push(Route {
        family: AF_INET6,
        table,
        dst: default_dst,
        priority: EGRESS_ROUTE_V6_FALLBACK_METRIC,
        protocol: RTPROT_STATIC,
        ty: RTN_UNREACHABLE,
        ..Default::default()
    });
    routes
}

/// Whether a route of a target's table is one the table should hold.
fn same_table_route(have: &Route, want: &Route) -> bool {
    let gw = |route: &Route| route.gw.filter(|gw| !gw.is_unspecified());
    is_default_route(have)
        && have.table == want.table
        && have.priority == want.priority
        && have.ty == want.ty
        && (want.ty == RTN_UNREACHABLE || (have.link_index == want.link_index && gw(have) == gw(want) && have.multi_path.is_empty()))
}

/// The policy rules the targets need: the shared rule for the main table's
/// specific routes and one per target, as (priority, mark, mask, table).
pub fn egress_route_v6_rules(egress_ids: &BTreeSet<u32>) -> BTreeSet<(i32, u32, u32, i32)> {
    let mut rules = BTreeSet::new();
    if egress_ids.is_empty() {
        return rules;
    }
    rules.insert((EGRESS_ROUTE_V6_RULE_PRIORITY_LOCAL, EGRESS_TARGET_IPV6_MARK_BASE, EGRESS_TARGET_IPV6_MARK_MASK, RT_TABLE_MAIN));
    for &egress_id in egress_ids {
        rules.insert((EGRESS_ROUTE_V6_RULE_PRIORITY_TARGET, egress_target_ipv6_mark(egress_id), u32::MAX, egress_target_ipv6_table(egress_id) as i32));
    }
    rules
}

/// Whether a policy rule is one of the targets': at their priorities with
/// a mark in their range.
fn is_egress_route_v6_rule(rule: &Rule) -> bool {
    (rule.priority == EGRESS_ROUTE_V6_RULE_PRIORITY_LOCAL || rule.priority == EGRESS_ROUTE_V6_RULE_PRIORITY_TARGET)
        && rule.mark & EGRESS_TARGET_IPV6_MARK_MASK == EGRESS_TARGET_IPV6_MARK_BASE
}

fn rule_key(rule: &Rule) -> (i32, u32, u32, i32) {
    (rule.priority, rule.mark, rule.mask.unwrap_or(u32::MAX), rule.table)
}

fn new_rule((priority, mark, mask, table): (i32, u32, u32, i32)) -> Rule {
    let mut rule = Rule::new();
    rule.family = AF_INET6;
    rule.priority = priority;
    rule.mark = mark;
    rule.mask = Some(mask);
    rule.table = table;
    if priority == EGRESS_ROUTE_V6_RULE_PRIORITY_LOCAL {
        rule.suppress_prefixlen = 0;
    }
    rule
}

fn errno_is(err: &anyhow::Error, code: rustix::io::Errno) -> bool {
    netlink::errno_is(err, code.raw_os_error())
}

/// Writes the targets' marks into egress_targets_v6 and deletes the others.
fn sync_marks(map: &Map, desired: &BTreeMap<u32, u32>, write: bool) -> Result<()> {
    let mut stale = Vec::new();
    let mut iter = map.iterate();
    while let Some((key, _)) = iter.next::<u32, u32>() {
        if !desired.contains_key(&key) {
            stale.push(key);
        }
    }
    if let Some(err) = iter.into_err() {
        return Err(anyhow!("iterate {KERNEL_TC_EGRESS_TARGETS_MAP_NAME_V6}: {err}"));
    }
    for egress_id in stale {
        if let Err(err) = map.delete(&egress_id) {
            if !err.is_key_not_exist() {
                return Err(anyhow!("delete IPv6 egress target {egress_id}: {err}"));
            }
        }
    }
    if !write {
        return Ok(());
    }
    for (egress_id, mark) in desired {
        if matches!(map.lookup::<u32, u32>(egress_id), Ok(current) if current == *mark) {
            continue;
        }
        map.put(egress_id, mark).map_err(|err| anyhow!("write IPv6 egress target {egress_id}: {err}"))?;
    }
    Ok(())
}

/// Deletes a route of a targets' table, ignoring one that is gone.
fn delete_table_route(route: &Route) -> Result<()> {
    match netlink::route_del(route) {
        Err(err) if !errno_is(&err, rustix::io::Errno::SRCH) && !errno_is(&err, rustix::io::Errno::NOENT) => Err(err),
        _ => Ok(()),
    }
}

/// Makes the kernel route the targets' IPv6 packets as `prepared` has them
/// (egress_id and its prepared side, for the targets in route mode) and
/// removes what other targets left: marks, tables and rules. The order
/// keeps it fail-closed: a target's mark is written only after its table
/// holds the unreachable default and its rule exists, and is removed
/// before them. A target whose default route the kernel refuses is marked
/// down with the error (its packets meet the unreachable default).
pub fn sync_kernel_egress_routes_v6(map: Option<&Map>, prepared: &mut BTreeMap<u32, PreparedEgressRouteV6>) -> Result<()> {
    let desired_marks: BTreeMap<u32, u32> = prepared.keys().map(|&id| (id, egress_target_ipv6_mark(id))).collect();
    match map {
        Some(map) => sync_marks(map, &desired_marks, false)?,
        None if !prepared.is_empty() => return Err(anyhow!("kernel object is missing map {KERNEL_TC_EGRESS_TARGETS_MAP_NAME_V6}")),
        None => {}
    }
    let mut errors = Vec::new();
    let routes = list_ipv6_routes_of_every_table()?;
    // The targets' tables.
    let mut held: BTreeMap<i32, Vec<&Route>> = BTreeMap::new();
    for route in &routes {
        if is_egress_route_v6_table(route.table) {
            held.entry(route.table).or_default().push(route);
        }
    }
    let mut tables_ok = BTreeSet::new();
    for (&egress_id, item) in prepared.iter_mut() {
        let want = egress_route_v6_table_routes(egress_id, item);
        let table = egress_target_ipv6_table(egress_id) as i32;
        let have = held.remove(&table).unwrap_or_default();
        let mut fallback = true;
        // A replace takes the place of the route of the same metric, which
        // must not be deleted afterwards: a delete without a gateway
        // matches the new route as well.
        let mut replaced = BTreeSet::new();
        // The unreachable default first, so the table never goes empty.
        for route in want.iter().rev() {
            if have.iter().any(|current| same_table_route(current, route)) {
                continue;
            }
            match netlink::route_replace(route) {
                Ok(()) => {
                    replaced.insert(route.priority);
                }
                Err(err) if route.ty == RTN_UNREACHABLE => {
                    errors.push(format!("table {table}: write the unreachable default: {err:#}"));
                    fallback = false;
                }
                Err(err) => *item = PreparedEgressRouteV6::down(format!("write the default route of table {table}: {err:#}")),
            }
        }
        for current in have {
            if want.iter().any(|route| same_table_route(current, route)) || replaced.contains(&current.priority) {
                continue;
            }
            if let Err(err) = delete_table_route(current) {
                errors.push(format!("table {table}: delete a stale route: {err:#}"));
            }
        }
        if fallback {
            tables_ok.insert(egress_id);
        }
    }
    // Rules: the wanted ones of the targets whose table holds its
    // unreachable default, and none other in the targets' range.
    let wanted = egress_route_v6_rules(&tables_ok);
    let rules = nlretry::rule_list(AF_INET6).map_err(|err| err.context("list IPv6 rules"))?;
    let mut present = BTreeSet::new();
    for rule in rules.iter().filter(|rule| is_egress_route_v6_rule(rule)) {
        let key = rule_key(rule);
        let shared_ok = rule.priority != EGRESS_ROUTE_V6_RULE_PRIORITY_LOCAL || rule.suppress_prefixlen == 0;
        if wanted.contains(&key) && shared_ok && present.insert(key) {
            continue;
        }
        if let Err(err) = netlink::rule_del(rule) {
            if !errno_is(&err, rustix::io::Errno::NOENT) {
                errors.push(format!("delete IPv6 rule priority {} mark {:#x}: {err:#}", rule.priority, rule.mark));
            }
        }
    }
    let mut routed = BTreeSet::new();
    for key in &wanted {
        if !present.contains(key) {
            if let Err(err) = netlink::rule_add(&new_rule(*key)) {
                if !errno_is(&err, rustix::io::Errno::EXIST) {
                    errors.push(format!("add IPv6 rule priority {} mark {:#x}: {err:#}", key.0, key.1));
                    continue;
                }
            }
        }
        if key.0 == EGRESS_ROUTE_V6_RULE_PRIORITY_TARGET {
            routed.insert(key.1 & !EGRESS_TARGET_IPV6_MARK_MASK);
        }
    }
    // The tables of targets that are gone.
    for (table, routes) in held {
        for route in routes {
            if let Err(err) = delete_table_route(route) {
                errors.push(format!("table {table}: delete a route of a removed target: {err:#}"));
            }
        }
    }
    if let Some(map) = map {
        let marks: BTreeMap<u32, u32> = desired_marks.into_iter().filter(|(id, _)| routed.contains(id)).collect();
        sync_marks(map, &marks, true)?;
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(anyhow!("{}", errors.join("; ")))
    }
}

/// Removes every rule and table of the targets (a stop without a hot
/// restart; the programs that set the marks are gone).
pub fn remove_kernel_egress_routes_v6() -> Result<()> {
    sync_kernel_egress_routes_v6(None, &mut BTreeMap::new())
}

#[cfg(test)]
mod root_tests;
#[cfg(test)]
mod tests;
