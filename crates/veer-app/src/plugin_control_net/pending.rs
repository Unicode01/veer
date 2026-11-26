//! Items of later groups' Go files the net host methods call, by their Go
//! names. Each is marked with its owner:
//!
//! - "faithful": a copy of the Go code (pure functions and small store
//!   reads) the argument checks and the read paths need; the owner replaces
//!   it with a `pub use` of its real item;
//! - "faithful when empty": Go's behaviour when there is nothing to do (no
//!   journal row, no lease row, nothing to claim), a `todo!` otherwise;
//! - "stub": `todo!` with the owner's `RIIR-NEEDS`; the host catches the
//!   panic as Go's recover and the plugin gets an error.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::json::{self, GoMap, GoSlice, GoValue, Unmarshal};
use veer_store::{Db, PluginNetTransaction, PluginOwnedResource, RuleStore};

use super::{
    normalize_plugin_control_unicast_mac, validate_plugin_control_interface_name, PluginControlNetAdmin, PluginControlNetLinkInfo,
    PLUGIN_CONTROL_NET_MAX_ROUTE_NEXTHOPS,
};
use crate::config::go_trim_space;
use crate::model::{
    PluginControlNetAddrRequest, PluginControlNetNamespaceIdentity, PluginControlNetNamespaceInfo, PluginControlNetNeighRequest,
    PluginControlNetNeighState, PluginControlNetRouteNexthop, PluginControlNetRouteRequest, PluginControlNetRouteState, PluginControlNetRuleRequest,
    PluginControlNetRuleState, PluginNetLeaseSnapshot, PluginNetTransactionEntry, PluginNetTransactionLinkIdentity, PluginOwnedAddressMutation,
    PluginOwnedLinkClaim, PluginOwnedLinkMutation, PluginOwnedNeighMutation, PluginOwnedRouteLinkIdentity, PluginOwnedRouteMutation,
    PluginOwnedRuleMutation,
};
use crate::plugin_control::normalize_plugin_control_namespace;
use crate::plugin_control_net_scope::normalize_plugin_control_request_namespace;
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost, GO_NIL_DEREFERENCE};

pub use crate::interface_visibility::pending::{plugin_owned_link_identity_matches, plugin_ownership_boot_id};
pub use crate::plugin_control_runtime::pending::require_namespace_access;

// ======== plugin_control_netns.go (3c-7) ========

/// Go `pluginControlNetworkProvider` (RIIR-NEEDS(3c-7)): the part of the
/// interface the net host methods call.
pub trait PluginControlNetworkProvider: Send + Sync {
    /// Go `NamespaceLookup`.
    fn namespace_lookup(&self, name: &str) -> Result<(PluginControlNetNamespaceInfo, bool)>;
}

/// Go `networkProviderOrThrow` (RIIR-NEEDS(3c-7), faithful): the admin,
/// which serves the provider through
/// [`PluginControlNetAdmin::network_provider`].
pub fn network_provider_or_throw(host: &PluginControlHost, permission: &str, operation: &str) -> HostResult<Arc<dyn PluginControlNetAdmin>> {
    host.require_permission(permission)?;
    match host.net_admin().filter(|admin| admin.network_provider().is_some()) {
        Some(admin) => Ok(admin),
        None => throwf!("{operation}: network provider is unavailable on this platform"),
    }
}

/// Go `pluginControlNamespaceIdentityEqual` (RIIR-NEEDS(3c-7), faithful).
pub fn plugin_control_namespace_identity_equal(left: &PluginControlNetNamespaceIdentity, right: &PluginControlNetNamespaceIdentity) -> bool {
    left.device == right.device && left.inode == right.inode
}

// ======== plugin_ipv6_assignment_plan.go (3c-10) ========

/// Go `pluginIPv6SubnetByIndex` (RIIR-NEEDS(3c-10), faithful): the subnet
/// as Go's `(*net.IPNet).String()` prints it.
pub fn plugin_ipv6_subnet_by_index(parent: &veer_sys::goip::IpNet, prefix_len: i64, index: u64) -> Result<String> {
    use std::net::{IpAddr, Ipv6Addr};
    if veer_sys::goip::to4(&parent.ip).is_some() {
        return Err(anyhow!("parent_prefix must be IPv6"));
    }
    let (parent_len, bits) = parent.size();
    let parent_len = parent_len as i64;
    if parent_len < 0 || bits != 128 || prefix_len < parent_len || prefix_len > 128 {
        return Err(anyhow!("assigned_prefix_length must be between /{parent_len} and /128"));
    }
    let extra_bits = prefix_len - parent_len;
    if extra_bits > 64 {
        return Err(anyhow!("assigned subnet selection wider than 64 bits is not supported"));
    }
    if extra_bits == 0 && index != 0 {
        return Err(anyhow!("subnet_index must be zero when prefix lengths are equal"));
    }
    if extra_bits > 0 && extra_bits < 64 && index >= 1u64 << extra_bits {
        return Err(anyhow!("subnet_index {index} exceeds /{prefix_len} capacity"));
    }
    let masked = parent.masked_ip().unwrap_or(parent.ip);
    let mut ip = veer_sys::goip::to16(&masked);
    for offset in 0..extra_bits {
        if index & (1u64 << (extra_bits - 1 - offset)) == 0 {
            continue;
        }
        let bit = (parent_len + offset) as usize;
        ip[bit / 8] |= 1 << (7 - bit % 8);
    }
    let subnet = veer_sys::goip::IpNet::new(IpAddr::V6(Ipv6Addr::from(ip)), prefix_len as u8);
    let masked = subnet.masked_ip().unwrap_or(subnet.ip);
    Ok(veer_sys::goip::IpNet::new(masked, prefix_len as u8).to_string())
}

// ======== plugin_resource_ownership.go (3c-8) ========

pub use crate::interface_visibility::pending::PLUGIN_OWNED_RESOURCE_TYPE_LINK;
pub const PLUGIN_OWNED_RESOURCE_TYPE_LINK_STATE: &str = "net.link.state";
pub const PLUGIN_OWNED_RESOURCE_TYPE_LINK_OFFLOAD: &str = "net.link.offload";
pub const PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS: &str = "net.addr";
pub const PLUGIN_OWNED_RESOURCE_TYPE_ROUTE: &str = "net.route";
pub const PLUGIN_OWNED_RESOURCE_TYPE_RULE: &str = "net.rule";
pub const PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR: &str = "net.neigh";
pub const PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP: &str = "net.tuntap";
pub const PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE: &str = "net.namespace";

/// Go `pluginOwnedResourceRef` (RIIR-NEEDS(3c-8), faithful). Ordered by
/// type, then key, as the lock order sorts them.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PluginOwnedResourceRef {
    pub resource_type: String,
    pub resource_key: String,
}

impl PluginOwnedResourceRef {
    pub fn new(resource_type: &str, resource_key: &str) -> PluginOwnedResourceRef {
        PluginOwnedResourceRef { resource_type: resource_type.to_string(), resource_key: resource_key.to_string() }
    }
}

/// Go `pluginLinkMutationSnapshot` (RIIR-NEEDS(3c-8), faithful).
#[derive(Debug, Clone, Default)]
pub struct PluginLinkMutationSnapshot {
    pub info: PluginControlNetLinkInfo,
    pub present: bool,
    pub originals: BTreeMap<String, GoValue>,
}

/// Go `pluginControlNetScopedResourceKey` (RIIR-NEEDS(3c-8), faithful).
pub fn plugin_control_net_scoped_resource_key(namespace: &str, key: &str) -> String {
    let namespace = normalize_plugin_control_namespace(namespace);
    let key = go_trim_space(key);
    if namespace == "host" {
        return key.to_string();
    }
    format!("{namespace}/{key}")
}

/// Go `validPluginOwnedResourceType` (RIIR-NEEDS(3c-8), faithful).
pub fn valid_plugin_owned_resource_type(value: &str) -> bool {
    matches!(
        value,
        PLUGIN_OWNED_RESOURCE_TYPE_LINK
            | PLUGIN_OWNED_RESOURCE_TYPE_LINK_STATE
            | PLUGIN_OWNED_RESOURCE_TYPE_LINK_OFFLOAD
            | PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS
            | PLUGIN_OWNED_RESOURCE_TYPE_ROUTE
            | PLUGIN_OWNED_RESOURCE_TYPE_RULE
            | PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR
            | PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP
            | PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE
    )
}

fn parse_ip(value: &str) -> Option<std::net::IpAddr> {
    veer_sys::goip::parse_ip(value)
}

fn is_ipv4(ip: &std::net::IpAddr) -> bool {
    veer_sys::goip::to4(ip).is_some()
}

/// Go `normalizePluginControlAddressRequest` (RIIR-NEEDS(3c-8), faithful).
pub fn normalize_plugin_control_address_request(req: &PluginControlNetAddrRequest) -> Result<PluginControlNetAddrRequest> {
    let mut req = req.clone();
    req.namespace = normalize_plugin_control_request_namespace(&req.namespace)?;
    req.interface = go_trim_space(&req.interface).to_string();
    let (ip, network) = veer_sys::goip::parse_cidr(go_trim_space(&req.cidr)).map_err(|err| anyhow!("cidr: {err}"))?;
    req.cidr = veer_sys::goip::IpNet::new(ip, network.prefix_len).to_string();
    Ok(req)
}

/// Go `pluginControlNetRouteLeaseKey` (RIIR-NEEDS(3c-8), faithful).
pub fn plugin_control_net_route_lease_key(req: &PluginControlNetRouteRequest) -> String {
    let req = normalize_plugin_control_route_request(req);
    plugin_control_net_scoped_resource_key(&req.namespace, &format!("{}|{}|{}", req.dst, req.table, req.metric))
}

fn nexthop_sort_key(nexthop: &PluginControlNetRouteNexthop) -> String {
    format!("{}\x00{}\x00{:03}\x00{}", nexthop.dev, nexthop.gateway, nexthop.weight, nexthop.onlink)
}

/// Go `normalizePluginControlRouteRequest` (RIIR-NEEDS(3c-8), faithful).
pub fn normalize_plugin_control_route_request(req: &PluginControlNetRouteRequest) -> PluginControlNetRouteRequest {
    let mut req = req.clone();
    req.namespace = normalize_plugin_control_namespace(&req.namespace);
    req.dev = go_trim_space(&req.dev).to_string();
    req.gateway = normalize_plugin_control_route_ip(&req.gateway);
    req.src = normalize_plugin_control_route_ip(&req.src);
    if req.table == 0 {
        req.table = 254;
    }
    if !req.nexthops.is_empty() {
        let mut nexthops: Vec<PluginControlNetRouteNexthop> = req.nexthops.iter().cloned().collect();
        for nexthop in nexthops.iter_mut() {
            nexthop.dev = go_trim_space(&nexthop.dev).to_string();
            nexthop.gateway = normalize_plugin_control_route_ip(&nexthop.gateway);
            if nexthop.weight == 0 {
                nexthop.weight = 1;
            }
        }
        // Go sort.Slice (not stable); equal keys are equal entries.
        nexthops.sort_by_key(nexthop_sort_key);
        req.nexthops = GoSlice::from_vec(nexthops);
    }
    let mut dst = go_trim_space(&veer_gocompat::strings::to_lower(&req.dst)).to_string();
    if dst.is_empty() || dst == "default" || dst == "0.0.0.0/0" || dst == "::/0" {
        dst = "0.0.0.0/0".to_string();
        if go_trim_space(&req.dst) == "::/0" || plugin_control_net_route_ip_family_hint(&req) == 6 {
            dst = "::/0".to_string();
        }
    } else if dst.contains('/') {
        if let Ok((_, network)) = veer_sys::goip::parse_cidr(&dst) {
            dst = network.to_string();
        }
    } else if let Some(ip) = parse_ip(&dst) {
        let text = veer_sys::goip::ip_string(&ip);
        dst = if is_ipv4(&ip) { format!("{text}/32") } else { format!("{text}/128") };
    }
    req.dst = dst;
    req
}

/// Go `normalizePluginControlRouteIP` (RIIR-NEEDS(3c-8), faithful).
pub fn normalize_plugin_control_route_ip(value: &str) -> String {
    let value = go_trim_space(value);
    match parse_ip(value) {
        Some(ip) => veer_sys::goip::ip_string(&ip),
        None => value.to_string(),
    }
}

/// Go `pluginControlNetRouteIPFamilyHint` (RIIR-NEEDS(3c-8), faithful).
pub fn plugin_control_net_route_ip_family_hint(req: &PluginControlNetRouteRequest) -> i64 {
    let mut values: Vec<&str> = vec![&req.gateway, &req.src];
    values.extend(req.nexthops.iter().map(|nexthop| nexthop.gateway.as_str()));
    for value in values {
        if let Some(ip) = parse_ip(go_trim_space(value)) {
            return if is_ipv4(&ip) { 4 } else { 6 };
        }
    }
    0
}

/// Go `validatePluginControlRouteRequest` (RIIR-NEEDS(3c-8), faithful).
pub fn validate_plugin_control_route_request(req: &PluginControlNetRouteRequest) -> Result<PluginControlNetRouteRequest> {
    if go_trim_space(&req.dst).is_empty() {
        return Err(anyhow!("dst is required"));
    }
    let mut req = req.clone();
    req.namespace = normalize_plugin_control_request_namespace(&req.namespace)?;
    let req = normalize_plugin_control_route_request(&req);
    if req.table < 0 || req.table > 0x7fff_ffff {
        return Err(anyhow!("table out of range"));
    }
    if req.metric < 0 || req.metric > 0x7fff_ffff {
        return Err(anyhow!("metric out of range"));
    }
    if req.scope < 0 || req.scope > 255 {
        return Err(anyhow!("scope out of range"));
    }
    if req.nexthops.len() > PLUGIN_CONTROL_NET_MAX_ROUTE_NEXTHOPS {
        return Err(anyhow!("nexthops count exceeds {PLUGIN_CONTROL_NET_MAX_ROUTE_NEXTHOPS}"));
    }
    if !req.nexthops.is_empty() {
        if !req.dev.is_empty() || !req.gateway.is_empty() {
            return Err(anyhow!("dev and gateway cannot be combined with nexthops"));
        }
    } else {
        validate_plugin_control_interface_name(&req.dev, "dev")?;
    }
    let (_, destination) = veer_sys::goip::parse_cidr(&req.dst).map_err(|err| anyhow!("dst: {err}"))?;
    let family = if is_ipv4(&destination.ip) { 4 } else { 6 };
    validate_plugin_control_route_family_ip("gateway", &req.gateway, family)?;
    validate_plugin_control_route_family_ip("src", &req.src, family)?;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (index, nexthop) in req.nexthops.iter().enumerate() {
        validate_plugin_control_interface_name(&nexthop.dev, &format!("nexthops[{index}].dev"))?;
        if nexthop.weight < 1 || nexthop.weight > 256 {
            return Err(anyhow!("nexthops[{index}].weight must be between 1 and 256"));
        }
        validate_plugin_control_route_family_ip(&format!("nexthops[{index}].gateway"), &nexthop.gateway, family)?;
        if nexthop.onlink && nexthop.gateway.is_empty() {
            return Err(anyhow!("nexthops[{index}].onlink requires gateway"));
        }
        if !seen.insert(format!("{}\x00{}", nexthop.dev, nexthop.gateway)) {
            return Err(anyhow!("nexthops[{index}] duplicates dev/gateway {}/{}", nexthop.dev, nexthop.gateway));
        }
    }
    Ok(req)
}

/// Go `validatePluginControlRouteFamilyIP` (RIIR-NEEDS(3c-8), faithful).
pub fn validate_plugin_control_route_family_ip(field: &str, value: &str, family: i64) -> Result<()> {
    if value.is_empty() {
        return Ok(());
    }
    let Some(ip) = parse_ip(value) else { return Err(anyhow!("{field} must be an IP address")) };
    if (family == 4) != is_ipv4(&ip) {
        return Err(anyhow!("{field} does not match destination address family"));
    }
    Ok(())
}

/// Go `pluginControlNetRouteInterfaces` (RIIR-NEEDS(3c-8), faithful):
/// sorted and unique.
pub fn plugin_control_net_route_interfaces(req: &PluginControlNetRouteRequest) -> Vec<String> {
    let req = normalize_plugin_control_route_request(req);
    let mut seen: BTreeSet<String> = BTreeSet::new();
    if !req.dev.is_empty() {
        seen.insert(req.dev.clone());
    }
    for nexthop in req.nexthops.iter() {
        if !nexthop.dev.is_empty() {
            seen.insert(nexthop.dev.clone());
        }
    }
    seen.into_iter().collect()
}

/// Go `pluginControlNetRuleLeaseKey` (RIIR-NEEDS(3c-8), faithful).
pub fn plugin_control_net_rule_lease_key(req: &PluginControlNetRuleRequest) -> String {
    // Go ignores the error and keys the partly normalized request.
    let req = normalize_plugin_control_rule_request_partial(req).0;
    plugin_control_net_scoped_resource_key(
        &req.namespace,
        &format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            req.family, req.priority, req.table, req.src, req.dst, req.mark, req.mask, req.has_mask, req.iif, req.oif, req.invert
        ),
    )
}

/// Go `normalizePluginControlRuleRequest` (RIIR-NEEDS(3c-8), faithful).
pub fn normalize_plugin_control_rule_request(req: &PluginControlNetRuleRequest) -> Result<PluginControlNetRuleRequest> {
    let (req, err) = normalize_plugin_control_rule_request_partial(req);
    match err {
        Some(err) => Err(err),
        None => Ok(req),
    }
}

/// Go's `normalizePluginControlRuleRequest` with the request as far as it
/// got when it failed (Go returns both).
fn normalize_plugin_control_rule_request_partial(req: &PluginControlNetRuleRequest) -> (PluginControlNetRuleRequest, Option<anyhow::Error>) {
    let mut req = req.clone();
    match normalize_plugin_control_request_namespace(&req.namespace) {
        Ok(namespace) => req.namespace = namespace,
        Err(err) => {
            // Go assigns the "" the failing call returns.
            req.namespace = String::new();
            return (req, Some(err));
        }
    }
    req.family = go_trim_space(&veer_gocompat::strings::to_lower(&req.family)).to_string();
    match req.family.as_str() {
        "4" | "inet" => req.family = "ipv4".into(),
        "6" | "inet6" => req.family = "ipv6".into(),
        _ => {}
    }
    for field in ["src", "dst"] {
        let value = if field == "src" { req.src.clone() } else { req.dst.clone() };
        let (prefix, family, err) = normalize_plugin_control_rule_prefix(field, &value, &req.family);
        if field == "src" {
            req.src = prefix;
        } else {
            req.dst = prefix;
        }
        req.family = family;
        if let Some(err) = err {
            return (req, Some(err));
        }
    }
    if req.family != "ipv4" && req.family != "ipv6" {
        return (req, Some(anyhow!("family must be ipv4 or ipv6")));
    }
    req.iif = go_trim_space(&req.iif).to_string();
    req.oif = go_trim_space(&req.oif).to_string();
    if !req.has_mask || req.mask == u32::MAX {
        req.has_mask = false;
        req.mask = 0;
    }
    (req, None)
}

/// Go `normalizePluginControlRulePrefix` (RIIR-NEEDS(3c-8), faithful).
fn normalize_plugin_control_rule_prefix(field: &str, value: &str, family: &str) -> (String, String, Option<anyhow::Error>) {
    let value = go_trim_space(value);
    if value.is_empty() || veer_gocompat::strings::equal_fold(value, "all") {
        return (String::new(), family.to_string(), None);
    }
    let (ip, network) = match veer_sys::goip::parse_cidr(value) {
        Ok(parsed) => parsed,
        Err(err) => return (String::new(), family.to_string(), Some(anyhow!("{field}: {err}"))),
    };
    let prefix_family = if is_ipv4(&ip) { "ipv4" } else { "ipv6" };
    let family = if family.is_empty() {
        prefix_family.to_string()
    } else if family != prefix_family {
        return (String::new(), family.to_string(), Some(anyhow!("{field} does not match family {family}")));
    } else {
        family.to_string()
    };
    (network.to_string(), family, None)
}

/// Go `pluginControlNetNeighLeaseKey` (RIIR-NEEDS(3c-8), faithful).
pub fn plugin_control_net_neigh_lease_key(req: &PluginControlNetNeighRequest) -> String {
    let req = normalize_plugin_control_neigh_request_partial(req, false).0;
    plugin_control_net_scoped_resource_key(&req.namespace, &format!("{}|{}|{}", req.interface, req.ip, req.vlan))
}

/// Go `normalizePluginControlNeighRequest` (RIIR-NEEDS(3c-8), faithful).
pub fn normalize_plugin_control_neigh_request(req: &PluginControlNetNeighRequest, require_mac: bool) -> Result<PluginControlNetNeighRequest> {
    let (req, err) = normalize_plugin_control_neigh_request_partial(req, require_mac);
    match err {
        Some(err) => Err(err),
        None => Ok(req),
    }
}

fn normalize_plugin_control_neigh_request_partial(req: &PluginControlNetNeighRequest, require_mac: bool) -> (PluginControlNetNeighRequest, Option<anyhow::Error>) {
    let mut req = req.clone();
    match normalize_plugin_control_request_namespace(&req.namespace) {
        Ok(namespace) => req.namespace = namespace,
        Err(err) => {
            req.namespace = String::new();
            return (req, Some(err));
        }
    }
    req.interface = go_trim_space(&req.interface).to_string();
    let Some(ip) = parse_ip(go_trim_space(&req.ip)) else { return (req, Some(anyhow!("ip is invalid"))) };
    req.ip = veer_sys::goip::ip_string(&ip);
    req.state = go_trim_space(&veer_gocompat::strings::to_lower(&req.state)).to_string();
    if req.state.is_empty() {
        req.state = "permanent".into();
    }
    if req.state != "permanent" && req.state != "noarp" {
        return (req, Some(anyhow!("state must be permanent or noarp")));
    }
    if req.vlan < 0 || req.vlan > 4094 {
        return (req, Some(anyhow!("vlan must be between 0 and 4094")));
    }
    if go_trim_space(&req.mac).is_empty() {
        if require_mac {
            return (req, Some(anyhow!("mac is required")));
        }
        return (req, None);
    }
    match normalize_plugin_control_unicast_mac(&req.mac) {
        Ok(mac) => req.mac = mac,
        Err(err) => return (req, Some(err)),
    }
    (req, None)
}

fn rule_requests_equal(left: &PluginControlNetRuleRequest, right: &PluginControlNetRuleRequest) -> bool {
    left.namespace == right.namespace
        && left.family == right.family
        && left.priority == right.priority
        && left.table == right.table
        && left.src == right.src
        && left.dst == right.dst
        && left.mark == right.mark
        && left.mask == right.mask
        && left.has_mask == right.has_mask
        && left.iif == right.iif
        && left.oif == right.oif
        && left.invert == right.invert
}

fn neigh_requests_equal(left: &PluginControlNetNeighRequest, right: &PluginControlNetNeighRequest) -> bool {
    left.expected_if_index == right.expected_if_index
        && left.namespace == right.namespace
        && left.interface == right.interface
        && left.ip == right.ip
        && left.mac == right.mac
        && left.state == right.state
        && left.vlan == right.vlan
}

/// Go `pluginControlRuleRequestMatchesState` (RIIR-NEEDS(3c-8), faithful).
pub fn plugin_control_rule_request_matches_state(req: &PluginControlNetRuleRequest, state: &PluginControlNetRuleState) -> bool {
    let Ok(req) = normalize_plugin_control_rule_request(req) else { return false };
    matches!(normalize_plugin_control_rule_request(&state.request), Ok(want) if rule_requests_equal(&req, &want))
}

/// Go `pluginControlNeighRequestMatchesState` (RIIR-NEEDS(3c-8), faithful).
pub fn plugin_control_neigh_request_matches_state(req: &PluginControlNetNeighRequest, state: &PluginControlNetNeighState) -> bool {
    let Ok(req) = normalize_plugin_control_neigh_request(req, true) else { return false };
    let Ok(mut want) = normalize_plugin_control_neigh_request(&state.request, true) else { return false };
    want.namespace = req.namespace.clone();
    want.expected_if_index = req.expected_if_index;
    neigh_requests_equal(&req, &want)
}

/// Go `pluginControlRouteRequestMatchesState` (RIIR-NEEDS(3c-8), faithful).
pub fn plugin_control_route_request_matches_state(req: &PluginControlNetRouteRequest, state: &PluginControlNetRouteState) -> bool {
    let Ok(req) = validate_plugin_control_route_request(req) else { return false };
    let Ok(want) = plugin_control_net_route_request_for_state(state) else { return false };
    if req.dst != want.dst
        || req.dev != want.dev
        || req.gateway != want.gateway
        || req.src != want.src
        || req.table != want.table
        || req.metric != want.metric
        || req.scope != want.scope
        || req.nexthops.len() != want.nexthops.len()
    {
        return false;
    }
    req.nexthops.iter().zip(want.nexthops.iter()).all(|(left, right)| {
        left.gateway == right.gateway && left.dev == right.dev && left.weight == right.weight && left.onlink == right.onlink
    })
}

/// Go `pluginControlNetRouteRequestForState` (RIIR-NEEDS(3c-8), faithful).
pub fn plugin_control_net_route_request_for_state(state: &PluginControlNetRouteState) -> Result<PluginControlNetRouteRequest> {
    if !state.nexthops.is_empty() && (!state.dev.is_empty() || !state.gateway.is_empty() || state.dev_if_index != 0) {
        return Err(anyhow!("multipath route state contains single-path fields"));
    }
    let mut nexthops = Vec::with_capacity(state.nexthops.len());
    for (index, nexthop) in state.nexthops.iter().enumerate() {
        if nexthop.weight < 1 || nexthop.weight > 256 {
            return Err(anyhow!("nexthops[{index}].weight is invalid"));
        }
        nexthops.push(PluginControlNetRouteNexthop {
            gateway: nexthop.gateway.clone(),
            dev: nexthop.dev.clone(),
            weight: nexthop.weight,
            onlink: nexthop.onlink,
        });
    }
    let request = PluginControlNetRouteRequest {
        namespace: state.namespace.clone(),
        dst: state.dst.clone(),
        dev: state.dev.clone(),
        gateway: state.gateway.clone(),
        src: state.src.clone(),
        table: state.table,
        metric: state.metric,
        scope: state.scope,
        nexthops: GoSlice::from_vec(nexthops),
        expected_link_indices: GoMap::nil(),
    };
    validate_plugin_control_route_request(&request)
}

/// Go `clonePluginControlNetRouteStates` (RIIR-NEEDS(3c-8), faithful).
pub fn clone_plugin_control_net_route_states(states: &[PluginControlNetRouteState]) -> Vec<PluginControlNetRouteState> {
    states.to_vec()
}

/// Go `pluginOwnedLinkForRestore` (RIIR-NEEDS(3c-8), faithful).
pub fn plugin_owned_link_for_restore(admin: &dyn PluginControlNetAdmin, name: &str) -> Result<(PluginControlNetLinkInfo, bool)> {
    admin.link_lookup(name)
}

/// Go `releasePluginOwnedResourceRefs` (RIIR-NEEDS(3c-8), faithful).
pub fn release_plugin_owned_resource_refs(db: Option<&dyn RuleStore>, plugin_id: &str, refs: &[PluginOwnedResourceRef]) -> Result<()> {
    if refs.is_empty() {
        return Ok(());
    }
    let Some(db) = db else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
    let mut failures: Vec<String> = Vec::new();
    for item in refs {
        if let Err(err) = veer_store::delete_plugin_owned_resource(db, plugin_id, &item.resource_type, &item.resource_key) {
            if !veer_store::is_no_rows(&err) {
                failures.push(format!("{}/{}: {err:#}", item.resource_type, item.resource_key));
            }
        }
    }
    if !failures.is_empty() {
        return Err(anyhow!("release plugin resource claims: {}", failures.join("; ")));
    }
    Ok(())
}

/// The store a host method passes on (Go: `h.db`, possibly nil).
pub fn as_store(db: &Option<Db>) -> Option<&dyn RuleStore> {
    db.as_ref().map(|db| db as &dyn RuleStore)
}

/// Go `pluginOwnedResourceViews` (RIIR-NEEDS(3c-8), faithful when the
/// plugin owns nothing).
pub fn plugin_owned_resource_views(db: Option<&Db>, plugin_id: &str) -> Result<GoValue> {
    let Some(db) = db else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
    let items = veer_store::get_plugin_owned_resources(db, plugin_id)?;
    if items.is_empty() {
        return Ok(GoValue::Array(Vec::new()));
    }
    todo!("RIIR-NEEDS(3c-8): plugin_owned_resource_views")
}

/// Go `pluginOwnedLinks` (RIIR-NEEDS(3c-8), faithful when the plugin owns
/// nothing).
pub fn plugin_owned_links(db: Option<&Db>, plugin_id: &str) -> Result<GoValue> {
    let Some(db) = db else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
    let items = veer_store::get_plugin_owned_resources(db, plugin_id)?;
    if !items.iter().any(|item| item.resource_type == PLUGIN_OWNED_RESOURCE_TYPE_LINK) {
        return Ok(GoValue::Array(Vec::new()));
    }
    todo!("RIIR-NEEDS(3c-8): plugin_owned_links")
}

/// Go `pluginOwnedResourceDependencies` (RIIR-NEEDS(3c-8), stub).
pub fn plugin_owned_resource_dependencies(item: &PluginOwnedResource) -> (Vec<PluginOwnedResourceRef>, String) {
    todo!("RIIR-NEEDS(3c-8): plugin_owned_resource_dependencies of {}/{}", item.resource_type, item.resource_key)
}

/// Go `restorePluginOwnedResource` (RIIR-NEEDS(3c-8), stub).
pub fn restore_plugin_owned_resource(admin: &dyn PluginControlNetAdmin, item: &PluginOwnedResource) -> Result<()> {
    let _ = admin;
    todo!("RIIR-NEEDS(3c-8): restore_plugin_owned_resource of {}/{}", item.resource_type, item.resource_key)
}

fn decode_metadata<T: Unmarshal + Default>(metadata: &str) -> Result<T> {
    let mut out = T::default();
    json::unmarshal(metadata.as_bytes(), &mut out).map_err(|err| anyhow!("{err}"))?;
    Ok(out)
}

impl PluginControlHost {
    fn ownership_db(&self) -> Option<Db> {
        self.db()
    }

    /// Go `pluginControlNamespaceIdentity` (RIIR-NEEDS(3c-8), faithful).
    pub fn plugin_control_namespace_identity(&self, namespace: &str) -> Result<PluginControlNetNamespaceIdentity> {
        let namespace = normalize_plugin_control_namespace(namespace);
        if namespace == "host" {
            return Ok(PluginControlNetNamespaceIdentity::default());
        }
        let admin = self.net_admin();
        let Some(provider) = admin.as_deref().and_then(|admin| admin.network_provider()) else {
            return Err(anyhow!("network namespace provider is unavailable"));
        };
        let (info, present) = provider.namespace_lookup(&namespace)?;
        if !present {
            return Err(anyhow!("namespace {namespace} does not exist"));
        }
        Ok(info.identity)
    }

    /// Go `requirePluginLinkOwnershipAvailable` (RIIR-NEEDS(3c-8), faithful).
    pub fn require_plugin_link_ownership_available(&self, namespace: &str, name: &str, api: &str) -> HostResult<()> {
        let Some(db) = self.ownership_db() else { throwf!("{api}: plugin ownership store is unavailable") };
        let key = plugin_control_net_scoped_resource_key(namespace, name);
        match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key) {
            Err(err) => throwf!("{api}: inspect link ownership: {err:#}"),
            Ok(Some(owned)) if owned.plugin_id != self.plugin().id() => throwf!("{api}: link {name} is owned by plugin {}", owned.plugin_id),
            Ok(_) => Ok(()),
        }
    }

    /// Go `requirePluginLinkDeleteOwnership` (RIIR-NEEDS(3c-8), faithful).
    pub fn require_plugin_link_delete_ownership(&self, namespace: &str, name: &str, api: &str) -> HostResult<bool> {
        let Some(db) = self.ownership_db() else { throwf!("{api}: plugin ownership store is unavailable") };
        let key = plugin_control_net_scoped_resource_key(namespace, name);
        match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key) {
            Err(err) => throwf!("{api}: inspect link ownership: {err:#}"),
            Ok(None) => Ok(false),
            Ok(Some(owned)) if owned.plugin_id != self.plugin().id() => throwf!("{api}: link {name} is owned by plugin {}", owned.plugin_id),
            Ok(Some(_)) => Ok(true),
        }
    }

    /// Go `pluginOwnedLinkState` (RIIR-NEEDS(3c-8), faithful).
    pub fn plugin_owned_link_state(&self, namespace: &str, name: &str, api: &str) -> Result<bool> {
        let Some(db) = self.ownership_db() else { return Err(anyhow!("{api}: plugin ownership store is unavailable")) };
        let key = plugin_control_net_scoped_resource_key(namespace, name);
        match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key) {
            Err(err) => Err(anyhow!("{api}: inspect link ownership: {err:#}")),
            Ok(None) => Ok(false),
            Ok(Some(owned)) if owned.plugin_id != self.plugin().id() => Err(anyhow!("{api}: link {name} is owned by plugin {}", owned.plugin_id)),
            Ok(Some(_)) => Ok(true),
        }
    }

    /// Go `releasePluginOwnedLink` (RIIR-NEEDS(3c-8), faithful).
    pub fn release_plugin_owned_link(&self, namespace: &str, name: &str) -> Result<()> {
        let Some(db) = self.ownership_db() else { return Err(anyhow!("plugin ownership store is unavailable")) };
        let key = plugin_control_net_scoped_resource_key(namespace, name);
        let Some(owned) = veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key)? else { return Ok(()) };
        if owned.plugin_id != self.plugin().id() {
            return Err(anyhow!("link {name} is owned by plugin {}", owned.plugin_id));
        }
        if let Err(err) = veer_store::delete_plugin_owned_resource(&db, self.plugin().id(), PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key) {
            if !veer_store::is_no_rows(&err) {
                return Err(err);
            }
        }
        Ok(())
    }

    /// Go `setPluginOwnedLinkInternal` (RIIR-NEEDS(3c-8), faithful).
    pub fn set_plugin_owned_link_internal(&self, namespace: &str, name: &str, internal: bool) -> Result<()> {
        let Some(db) = self.ownership_db() else { return Ok(()) };
        let key = plugin_control_net_scoped_resource_key(&normalize_plugin_control_namespace(namespace), name);
        let owned = veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key)?;
        let Some(owned) = owned.filter(|owned| owned.plugin_id == self.plugin().id()) else { return Ok(()) };
        let mut claim: PluginOwnedLinkClaim = decode_metadata(&owned.metadata_json).map_err(|err| anyhow!("decode link ownership {name}: {err:#}"))?;
        if claim.internal == internal {
            return Ok(());
        }
        claim.internal = internal;
        let metadata = String::from_utf8(json::marshal(&claim).map_err(|err| anyhow!("{err}"))?).expect("JSON is UTF-8");
        veer_store::update_plugin_owned_resource(&db, self.plugin().id(), PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key, &metadata)
    }

    /// Go `claimPluginOwnedLinks` (RIIR-NEEDS(3c-8), stub).
    pub fn claim_plugin_owned_links(&self, claims: Vec<PluginOwnedLinkClaim>) -> Result<()> {
        todo!("RIIR-NEEDS(3c-8): claim_plugin_owned_links ({} claims)", claims.len())
    }

    /// Go `claimPluginLinkMutations` (RIIR-NEEDS(3c-8), faithful when there
    /// is nothing to claim).
    pub fn claim_plugin_link_mutations(&self, info: &PluginControlNetLinkInfo, originals: &BTreeMap<String, GoValue>, api: &str) -> Result<Vec<PluginOwnedResourceRef>> {
        let namespace = normalize_plugin_control_namespace(&info.namespace);
        let owned = self.plugin_owned_link_state(&namespace, &info.name, api)?;
        if owned || originals.is_empty() {
            return Ok(Vec::new());
        }
        todo!("RIIR-NEEDS(3c-8): claim_plugin_link_mutations of {} on {}", originals.keys().cloned().collect::<Vec<_>>().join(","), info.name)
    }

    /// Go `preparePluginEnsureLinkMutation` (RIIR-NEEDS(3c-8), faithful; the
    /// claim it makes is [`claim_plugin_link_mutations`](Self::claim_plugin_link_mutations)).
    pub fn prepare_plugin_ensure_link_mutation(
        &self,
        admin: &dyn PluginControlNetAdmin,
        name: &str,
        mtu: i64,
        up: bool,
        api: &str,
    ) -> Result<(PluginLinkMutationSnapshot, Vec<PluginOwnedResourceRef>)> {
        let (info, present) = plugin_owned_link_for_restore(admin, name)?;
        let mut snapshot = PluginLinkMutationSnapshot { info, present, originals: BTreeMap::new() };
        if !present {
            return Ok((snapshot, Vec::new()));
        }
        if mtu > 0 && snapshot.info.mtu != mtu {
            snapshot.originals.insert("mtu".into(), GoValue::Int(snapshot.info.mtu));
        }
        if up && !snapshot.info.up {
            snapshot.originals.insert("up".into(), GoValue::Bool(snapshot.info.up));
        }
        let refs = self.claim_plugin_link_mutations(&snapshot.info, &snapshot.originals, api)?;
        Ok((snapshot, refs))
    }

    /// Go `rollbackPluginLinkOperation` (RIIR-NEEDS(3c-8), faithful when
    /// there is nothing to restore).
    fn rollback_plugin_link_operation(&self, admin: &dyn PluginControlNetAdmin, info: &PluginControlNetLinkInfo, originals: &BTreeMap<String, GoValue>) -> Result<()> {
        let (current, present) = admin.link_lookup(&info.name)?;
        if !present {
            return Ok(());
        }
        if !plugin_owned_link_identity_matches(&current, info.if_index, &info.kind, &info.mac) {
            return Ok(());
        }
        if originals.is_empty() {
            return Ok(());
        }
        todo!("RIIR-NEEDS(3c-8): restore_plugin_owned_link_mutation of {} on {}", originals.keys().cloned().collect::<Vec<_>>().join(","), info.name)
    }

    /// Go `rollbackNewPluginResourceClaims` (RIIR-NEEDS(3c-8), faithful when
    /// there is nothing to restore).
    pub fn rollback_new_plugin_resource_claims(
        &self,
        admin: &dyn PluginControlNetAdmin,
        info: &PluginControlNetLinkInfo,
        originals: &BTreeMap<String, GoValue>,
        refs: &[PluginOwnedResourceRef],
    ) -> Result<()> {
        if let Err(err) = self.rollback_plugin_link_operation(admin, info, originals) {
            return Err(anyhow!("rollback plugin network mutation: {err:#}"));
        }
        if let Err(err) = release_plugin_owned_resource_refs(as_store(&self.ownership_db()), self.plugin().id(), refs) {
            return Err(anyhow!("rollback plugin network mutation: {err:#}"));
        }
        Ok(())
    }

    /// Go `rollbackPluginLinkSnapshots` (RIIR-NEEDS(3c-8), faithful when
    /// there is nothing to restore).
    pub fn rollback_plugin_link_snapshots(&self, admin: &dyn PluginControlNetAdmin, snapshots: &[PluginLinkMutationSnapshot], refs: &[PluginOwnedResourceRef]) -> Result<()> {
        let mut failures: Vec<String> = Vec::new();
        for snapshot in snapshots.iter().filter(|snapshot| snapshot.present) {
            if let Err(err) = self.rollback_plugin_link_operation(admin, &snapshot.info, &snapshot.originals) {
                failures.push(format!("{}: {err:#}", snapshot.info.name));
            }
        }
        if failures.is_empty() {
            if let Err(err) = release_plugin_owned_resource_refs(as_store(&self.ownership_db()), self.plugin().id(), refs) {
                failures.push(format!("{err:#}"));
            }
        }
        if !failures.is_empty() {
            return Err(anyhow!("rollback plugin link changes: {}", failures.join("; ")));
        }
        Ok(())
    }

    /// Go `claimPluginAddressMutation` (RIIR-NEEDS(3c-8), faithful when the
    /// plugin owns the link).
    pub fn claim_plugin_address_mutation(
        &self,
        info: &PluginControlNetLinkInfo,
        req: &PluginControlNetAddrRequest,
        original_present: bool,
        api: &str,
    ) -> Result<(Vec<PluginOwnedResourceRef>, PluginControlNetAddrRequest)> {
        let mut req = req.clone();
        req.namespace = normalize_plugin_control_namespace(&req.namespace);
        let owned = self.plugin_owned_link_state(&req.namespace, &info.name, api)?;
        let normalized = normalize_plugin_control_address_request(&req)?;
        if owned {
            return Ok((Vec::new(), normalized));
        }
        todo!("RIIR-NEEDS(3c-8): claim_plugin_address_mutation of {} (original_present={original_present})", normalized.cidr)
    }

    /// Go `rollbackPluginAddressOperation` (RIIR-NEEDS(3c-8), faithful).
    pub fn rollback_plugin_address_operation(
        &self,
        admin: &dyn PluginControlNetAdmin,
        req: &PluginControlNetAddrRequest,
        original_present: bool,
        refs: &[PluginOwnedResourceRef],
    ) -> Result<()> {
        if original_present {
            admin.addr_replace(req)?;
        } else {
            admin.addr_delete(req)?;
        }
        release_plugin_owned_resource_refs(as_store(&self.ownership_db()), self.plugin().id(), refs)
    }

    /// Go `releaseRestoredPluginLinkLease` (RIIR-NEEDS(3c-8), faithful).
    pub fn release_restored_plugin_link_lease(&self, namespace: &str, interface_name: &str, property: &str, desired: &GoValue) -> Result<()> {
        let resource_type = if property.starts_with("offload.") { PLUGIN_OWNED_RESOURCE_TYPE_LINK_OFFLOAD } else { PLUGIN_OWNED_RESOURCE_TYPE_LINK_STATE };
        let key = plugin_control_net_scoped_resource_key(namespace, &format!("{interface_name}/{property}"));
        let Some(db) = self.ownership_db() else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
        let owned = veer_store::plugin_owned_resource_or_nil(&db, resource_type, &key)?;
        let Some(owned) = owned.filter(|owned| owned.plugin_id == self.plugin().id()) else { return Ok(()) };
        let metadata: PluginOwnedLinkMutation = decode_metadata(&owned.metadata_json)?;
        let raw = json::marshal(desired).map_err(|err| anyhow!("{err}"))?;
        if go_trim_bytes(metadata.original.as_bytes()) != raw.as_slice() {
            return Ok(());
        }
        self.delete_plugin_owned_lease(resource_type, &key)
    }

    /// Go `releaseRestoredPluginAddressLease` (RIIR-NEEDS(3c-8), faithful).
    pub fn release_restored_plugin_address_lease(&self, req: &PluginControlNetAddrRequest, present: bool) -> Result<()> {
        let req = normalize_plugin_control_address_request(req)?;
        let key = plugin_control_net_scoped_resource_key(&req.namespace, &format!("{}/{}", req.interface, req.cidr));
        let Some(db) = self.ownership_db() else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
        let owned = veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS, &key)?;
        let Some(owned) = owned.filter(|owned| owned.plugin_id == self.plugin().id()) else { return Ok(()) };
        let metadata: PluginOwnedAddressMutation = decode_metadata(&owned.metadata_json)?;
        if metadata.original_present != present {
            return Ok(());
        }
        self.delete_plugin_owned_lease(PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS, &key)
    }

    /// Go `releaseRestoredPluginRouteLease` (RIIR-NEEDS(3c-8), faithful).
    pub fn release_restored_plugin_route_lease(&self, req: &PluginControlNetRouteRequest, present: bool) -> Result<()> {
        let Some(db) = self.ownership_db() else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
        let owned = veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, &plugin_control_net_route_lease_key(req))?;
        let Some(owned) = owned.filter(|owned| owned.plugin_id == self.plugin().id()) else { return Ok(()) };
        let metadata: PluginOwnedRouteMutation = decode_metadata(&owned.metadata_json)?;
        let restored = if !present {
            metadata.original.is_empty()
        } else {
            metadata.original.len() == 1 && plugin_control_route_request_matches_state(req, &metadata.original[0])
        };
        if !restored {
            return Ok(());
        }
        self.delete_plugin_owned_lease(PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, &owned.resource_key)
    }

    /// Go `releaseRestoredPluginRuleLease` (RIIR-NEEDS(3c-8), faithful).
    pub fn release_restored_plugin_rule_lease(&self, req: &PluginControlNetRuleRequest, present: bool) -> Result<()> {
        let Some(db) = self.ownership_db() else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
        let owned = veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_RULE, &plugin_control_net_rule_lease_key(req))?;
        let Some(owned) = owned.filter(|owned| owned.plugin_id == self.plugin().id()) else { return Ok(()) };
        let metadata: PluginOwnedRuleMutation = decode_metadata(&owned.metadata_json)?;
        let restored = if !present {
            metadata.original.is_empty()
        } else {
            metadata.original.len() == 1 && plugin_control_rule_request_matches_state(req, &metadata.original[0])
        };
        if !restored {
            return Ok(());
        }
        self.delete_plugin_owned_lease(PLUGIN_OWNED_RESOURCE_TYPE_RULE, &owned.resource_key)
    }

    /// Go `releaseRestoredPluginNeighLease` (RIIR-NEEDS(3c-8), faithful).
    pub fn release_restored_plugin_neigh_lease(&self, req: &PluginControlNetNeighRequest, present: bool) -> Result<()> {
        let Some(db) = self.ownership_db() else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
        let owned = veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR, &plugin_control_net_neigh_lease_key(req))?;
        let Some(owned) = owned.filter(|owned| owned.plugin_id == self.plugin().id()) else { return Ok(()) };
        let metadata: PluginOwnedNeighMutation = decode_metadata(&owned.metadata_json)?;
        let restored = if !present {
            metadata.original.is_empty()
        } else {
            metadata.original.len() == 1 && plugin_control_neigh_request_matches_state(req, &metadata.original[0])
        };
        if !restored {
            return Ok(());
        }
        self.delete_plugin_owned_lease(PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR, &owned.resource_key)
    }

    /// Go `deletePluginOwnedLease` (RIIR-NEEDS(3c-8), faithful).
    fn delete_plugin_owned_lease(&self, resource_type: &str, key: &str) -> Result<()> {
        let Some(db) = self.ownership_db() else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
        match veer_store::delete_plugin_owned_resource(&db, self.plugin().id(), resource_type, key) {
            Err(err) if !veer_store::is_no_rows(&err) => Err(err),
            _ => Ok(()),
        }
    }

    /// Go `claimPluginRouteMutation` (RIIR-NEEDS(3c-8), stub).
    pub fn claim_plugin_route_mutation(
        &self,
        req: &PluginControlNetRouteRequest,
        current_present: bool,
        original: &[PluginControlNetRouteState],
        identities: &[PluginOwnedRouteLinkIdentity],
    ) -> Result<()> {
        let _ = (current_present, original, identities);
        todo!("RIIR-NEEDS(3c-8): claim_plugin_route_mutation of {}", plugin_control_net_route_lease_key(req))
    }

    /// Go `claimPluginRuleMutation` (RIIR-NEEDS(3c-8), stub).
    pub fn claim_plugin_rule_mutation(
        &self,
        req: &PluginControlNetRuleRequest,
        current_present: bool,
        original: &[PluginControlNetRuleState],
        links: &[PluginNetTransactionLinkIdentity],
    ) -> Result<()> {
        let _ = (current_present, original, links);
        todo!("RIIR-NEEDS(3c-8): claim_plugin_rule_mutation of {}", plugin_control_net_rule_lease_key(req))
    }

    /// Go `claimPluginNeighMutation` (RIIR-NEEDS(3c-8), stub).
    pub fn claim_plugin_neigh_mutation(
        &self,
        req: &PluginControlNetNeighRequest,
        current_present: bool,
        original: &[PluginControlNetNeighState],
        dev_if_index: i64,
        links: &[PluginNetTransactionLinkIdentity],
    ) -> Result<()> {
        let _ = (current_present, original, dev_if_index, links);
        todo!("RIIR-NEEDS(3c-8): claim_plugin_neigh_mutation of {}", plugin_control_net_neigh_lease_key(req))
    }

    /// Go `pluginRouteClaimWritesNothing` (RIIR-NEEDS(3c-8), stub).
    pub fn plugin_route_claim_writes_nothing(
        &self,
        req: &PluginControlNetRouteRequest,
        current_present: bool,
        original: &[PluginControlNetRouteState],
        identities: &[PluginOwnedRouteLinkIdentity],
    ) -> Result<bool> {
        let _ = (current_present, original, identities);
        todo!("RIIR-NEEDS(3c-8): plugin_route_claim_writes_nothing of {}", plugin_control_net_route_lease_key(req))
    }

    /// Go `pluginRuleClaimWritesNothing` (RIIR-NEEDS(3c-8), stub).
    pub fn plugin_rule_claim_writes_nothing(
        &self,
        req: &PluginControlNetRuleRequest,
        current_present: bool,
        original: &[PluginControlNetRuleState],
        links: &[PluginNetTransactionLinkIdentity],
    ) -> Result<bool> {
        let _ = (current_present, original, links);
        todo!("RIIR-NEEDS(3c-8): plugin_rule_claim_writes_nothing of {}", plugin_control_net_rule_lease_key(req))
    }

    /// Go `pluginNeighClaimWritesNothing` (RIIR-NEEDS(3c-8), stub).
    pub fn plugin_neigh_claim_writes_nothing(
        &self,
        req: &PluginControlNetNeighRequest,
        current_present: bool,
        original: &[PluginControlNetNeighState],
        dev_if_index: i64,
        links: &[PluginNetTransactionLinkIdentity],
    ) -> Result<bool> {
        let _ = (current_present, original, dev_if_index, links);
        todo!("RIIR-NEEDS(3c-8): plugin_neigh_claim_writes_nothing of {}", plugin_control_net_neigh_lease_key(req))
    }

    // ---- plugin_control_net_journal.go (3c-7) ----

    /// Go `validatePluginNetTransactionLinks` (RIIR-NEEDS(3c-7), stub).
    pub fn validate_plugin_net_transaction_links(&self, namespace_id: &PluginControlNetNamespaceIdentity, namespace: &str, links: &[PluginNetTransactionLinkIdentity]) -> Result<()> {
        let _ = (namespace_id, links);
        todo!("RIIR-NEEDS(3c-7): validate_plugin_net_transaction_links in {namespace}")
    }
}

/// Go `bytes.TrimSpace`.
fn go_trim_bytes(data: &[u8]) -> &[u8] {
    let is_space = |b: &u8| matches!(*b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let start = data.iter().position(|b| !is_space(b)).unwrap_or(data.len());
    let end = data.iter().rposition(|b| !is_space(b)).map(|i| i + 1).unwrap_or(start);
    &data[start..end.max(start)]
}

// ======== plugin_control_net_journal.go (3c-7) ========

/// Go `pluginNetTransactionEntryNamespace` (RIIR-NEEDS(3c-7), faithful).
pub fn plugin_net_transaction_entry_namespace(entry: &PluginNetTransactionEntry) -> String {
    if let Some(req) = &entry.route_request {
        return req.namespace.clone();
    }
    if let Some(req) = &entry.rule_request {
        return req.namespace.clone();
    }
    if let Some(req) = &entry.neigh_request {
        return req.namespace.clone();
    }
    "host".to_string()
}

/// Go `pluginNetTransactionInterfaceNames` (RIIR-NEEDS(3c-7), faithful).
pub fn plugin_net_transaction_interface_names(entry: &PluginNetTransactionEntry) -> Vec<String> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut add = |name: &str| {
        if !name.is_empty() {
            names.insert(name.to_string());
        }
    };
    if let Some(req) = &entry.route_request {
        for name in plugin_control_net_route_interfaces(req) {
            add(&name);
        }
    }
    if let Some(req) = &entry.rule_request {
        add(&req.iif);
        add(&req.oif);
    }
    if let Some(req) = &entry.neigh_request {
        add(&req.interface);
    }
    names.into_iter().collect()
}

/// Go `pluginNetTransactionLinkRefs` (RIIR-NEEDS(3c-7), faithful).
pub fn plugin_net_transaction_link_refs(entry: &PluginNetTransactionEntry) -> Vec<PluginOwnedResourceRef> {
    let namespace = plugin_net_transaction_entry_namespace(entry);
    let mut refs = Vec::new();
    if namespace != "host" {
        refs.push(PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &namespace));
    }
    for name in plugin_net_transaction_interface_names(entry) {
        refs.push(PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_LINK, &plugin_control_net_scoped_resource_key(&namespace, &name)));
    }
    refs
}

/// Go `capturePluginNetTransactionLinks` (RIIR-NEEDS(3c-7), faithful).
pub fn capture_plugin_net_transaction_links(admin: &dyn PluginControlNetAdmin, entry: &PluginNetTransactionEntry) -> Result<Vec<PluginNetTransactionLinkIdentity>> {
    let ordered = plugin_net_transaction_interface_names(entry);
    let mut links = Vec::with_capacity(ordered.len());
    for name in ordered {
        let link = admin.link_get(&name).map_err(|err| anyhow!("inspect transaction interface {name}: {err:#}"))?;
        links.push(PluginNetTransactionLinkIdentity { name, if_index: link.if_index, kind: link.kind, mac: link.mac });
    }
    Ok(links)
}

/// Go `pluginNetTransactionLinkIndices` (RIIR-NEEDS(3c-7), faithful).
pub fn plugin_net_transaction_link_indices(links: &[PluginNetTransactionLinkIdentity]) -> GoMap<String, i64> {
    let mut indices = GoMap::new();
    for link in links {
        indices.insert(link.name.clone(), link.if_index);
    }
    indices
}

/// Go `capturePluginNetLeaseSnapshot` (RIIR-NEEDS(3c-7), faithful): the
/// lease row before a transaction, its metadata decoded into `metadata`.
pub fn capture_plugin_net_lease_snapshot<T: Unmarshal>(
    db: Option<&Db>,
    plugin_id: &str,
    resource_type: &str,
    resource_key: &str,
    metadata: &mut T,
) -> Result<PluginNetLeaseSnapshot> {
    let Some(db) = db else { return Err(anyhow!("plugin ownership store is unavailable")) };
    let Some(owned) = veer_store::plugin_owned_resource_or_nil(db, resource_type, resource_key)? else {
        return Ok(PluginNetLeaseSnapshot::default());
    };
    if owned.plugin_id != plugin_id {
        return Err(anyhow!("{resource_type} slot {resource_key} is owned by plugin {}", owned.plugin_id));
    }
    if let Err(err) = json::unmarshal(owned.metadata_json.as_bytes(), metadata) {
        return Err(anyhow!("decode {resource_type} ownership metadata: {err}"));
    }
    Ok(PluginNetLeaseSnapshot { exists: true, plugin_id: owned.plugin_id, metadata_json: owned.metadata_json })
}

/// Go `recoverPluginNetTransactionsForResources` (RIIR-NEEDS(3c-7),
/// faithful when the journal is empty).
pub fn recover_plugin_net_transactions_for_resources(
    db: Option<&Db>,
    admin: Option<&dyn PluginControlNetAdmin>,
    refs: &[PluginOwnedResourceRef],
    plugin_id: &str,
) -> Result<()> {
    let Some(db) = db else { return Ok(()) };
    let _recovery = crate::plugin_control_net_locks::lock_plugin_net_resources(Some(db), &[PluginOwnedResourceRef::new("net-recovery", "journals")]);
    let records = veer_store::get_plugin_net_transactions(db)?;
    if records.is_empty() {
        return Ok(());
    }
    let _ = (admin, refs, plugin_id);
    todo!("RIIR-NEEDS(3c-7): recover_plugin_net_transactions_for_resources ({} journals)", records.len())
}

/// Go `checkPendingPluginNetResources` (RIIR-NEEDS(3c-7), faithful when no
/// journal has started).
pub fn check_pending_plugin_net_resources(db: Option<&Db>, plugin_id: &str, refs: &[PluginOwnedResourceRef]) -> Result<()> {
    let Some(db) = db else { return Err(anyhow!("plugin ownership store is unavailable")) };
    let records = veer_store::get_plugin_net_transactions(db)?;
    if records.iter().all(|record| record.started_count == 0) {
        return Ok(());
    }
    let _ = (plugin_id, refs);
    todo!("RIIR-NEEDS(3c-7): check_pending_plugin_net_resources ({} journals)", records.len())
}

/// Go `beginPluginRouteNetTransaction` (RIIR-NEEDS(3c-7), stub).
pub fn begin_plugin_route_net_transaction(db: Option<&Db>, plugin_id: &str, items: &[crate::plugin_control_net_batch::PluginControlNetRouteBatchItem]) -> Result<PluginNetTransaction> {
    let _ = db;
    todo!("RIIR-NEEDS(3c-7): begin_plugin_route_net_transaction for {plugin_id} ({} items)", items.len())
}

/// Go `beginPluginRuleNetTransaction` (RIIR-NEEDS(3c-7), stub).
pub fn begin_plugin_rule_net_transaction(db: Option<&Db>, plugin_id: &str, items: &[crate::plugin_control_net_batch::PluginControlNetRuleBatchItem]) -> Result<PluginNetTransaction> {
    let _ = db;
    todo!("RIIR-NEEDS(3c-7): begin_plugin_rule_net_transaction for {plugin_id} ({} items)", items.len())
}

/// Go `beginPluginNeighNetTransaction` (RIIR-NEEDS(3c-7), stub).
pub fn begin_plugin_neigh_net_transaction(db: Option<&Db>, plugin_id: &str, items: &[crate::plugin_control_net_batch::PluginControlNetNeighBatchItem]) -> Result<PluginNetTransaction> {
    let _ = db;
    todo!("RIIR-NEEDS(3c-7): begin_plugin_neigh_net_transaction for {plugin_id} ({} items)", items.len())
}

/// Go `markPluginNetTransactionStarted` (RIIR-NEEDS(3c-7), stub).
pub fn mark_plugin_net_transaction_started(db: Option<&Db>, record: &mut PluginNetTransaction, count: i64) -> Result<()> {
    let _ = db;
    todo!("RIIR-NEEDS(3c-7): mark_plugin_net_transaction_started {} at {count}", record.transaction_id)
}

/// Go `completePluginNetTransaction` (RIIR-NEEDS(3c-7), stub).
pub fn complete_plugin_net_transaction(db: Option<&Db>, record: &PluginNetTransaction) -> Result<()> {
    let _ = db;
    todo!("RIIR-NEEDS(3c-7): complete_plugin_net_transaction {}", record.transaction_id)
}

/// Go `rollbackPendingPluginNetTransactionLocked` (RIIR-NEEDS(3c-7), stub).
pub fn rollback_pending_plugin_net_transaction_locked(db: Option<&Db>, admin: Option<&dyn PluginControlNetAdmin>, record: &PluginNetTransaction) -> Result<()> {
    let _ = (db, admin);
    todo!("RIIR-NEEDS(3c-7): rollback_pending_plugin_net_transaction_locked {}", record.transaction_id)
}
