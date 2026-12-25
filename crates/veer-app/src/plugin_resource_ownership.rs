//! Port of internal/app/plugin_resource_ownership.go: the ownership ledger
//! of the network resources plugins create or change (`plugin_owned_resources`
//! rows, "leases"): link claims, the original values of changed links,
//! addresses, routes, rules and neighbours, their restore when a lease is
//! released or the plugin goes away, and the cleanup order.
//!
//! The rows are a contract with the Go daemon (a lease Go wrote must be
//! restored by Rust and the other way round): the keys
//! (`plugin_control_net_*_lease_key`) and the metadata JSON (the generated
//! `PluginOwned*` types, Go `json.Marshal`) are Go's byte for byte.
//!
//! Every function here reads or writes the store (blocking) and the net
//! admin (netlink, blocking); host methods call them from their VM thread.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, GoMap, GoSlice, GoValue, RawJson, Unmarshal};
use veer_store::{Db, PluginOwnedResource, RuleStore};

use crate::config::go_trim_space;
use crate::model::{
    LoadedPlugin, PluginControlNetAddrRequest, PluginControlNetNamespaceIdentity, PluginControlNetNeighRequest, PluginControlNetNeighState,
    PluginControlNetRouteNexthop, PluginControlNetRouteRequest, PluginControlNetRouteState, PluginControlNetRuleRequest, PluginControlNetRuleState,
    PluginNetTransactionLinkIdentity, PluginOwnedAddressMutation, PluginOwnedLinkClaim, PluginOwnedLinkMutation, PluginOwnedNamespaceClaim,
    PluginOwnedNeighMutation, PluginOwnedRouteLinkIdentity, PluginOwnedRouteMutation, PluginOwnedRuleMutation, PluginOwnedTunTapClaim,
    PluginResourceLeaseState,
};
use crate::plugin_control::normalize_plugin_control_namespace;
use crate::plugin_control_net::{
    normalize_plugin_control_unicast_mac, validate_plugin_control_interface_name, PluginControlNetAdmin, PluginControlNetGSORequest,
    PluginControlNetLinkInfo, PluginControlNetMasterRequest, PluginControlNetOffloadRequest, PLUGIN_CONTROL_NET_MAX_ROUTE_NEXTHOPS,
};
use crate::plugin_control_net_journal::{check_pending_plugin_net_resources, plugin_net_recoverable_route_states, recover_plugin_net_transactions_for_resources};
use crate::plugin_control_net_locks::lock_plugin_net_resources;
use crate::plugin_control_net_scope::{normalize_plugin_control_request_namespace, plugin_control_net_admin_in_namespace};
use crate::plugin_control_netns::{plugin_control_namespace_identity_equal, PluginControlNetTunTapCloseRequest};
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost, PluginControlManager, GO_NIL_DEREFERENCE};

pub const PLUGIN_OWNED_RESOURCE_TYPE_LINK: &str = "net.link";
pub const PLUGIN_OWNED_RESOURCE_TYPE_LINK_STATE: &str = "net.link.state";
pub const PLUGIN_OWNED_RESOURCE_TYPE_LINK_OFFLOAD: &str = "net.link.offload";
/// The root qdisc a plugin set on a link (`net.qdisc.replace`): a link
/// mutation of the property `qdisc` whose original is the kernel's default.
pub const PLUGIN_OWNED_RESOURCE_TYPE_LINK_QDISC: &str = "net.link.qdisc";
pub const PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS: &str = "net.addr";
pub const PLUGIN_OWNED_RESOURCE_TYPE_ROUTE: &str = "net.route";
pub const PLUGIN_OWNED_RESOURCE_TYPE_RULE: &str = "net.rule";
pub const PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR: &str = "net.neigh";
pub const PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP: &str = "net.tuntap";
pub const PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE: &str = "net.namespace";

/// Go `pluginOwnedResourceClaim`. Go keeps the metadata as `any` and
/// marshals it when it stores the claim; here it is that JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginOwnedResourceClaim {
    pub resource_type: String,
    pub resource_key: String,
    pub metadata: String,
}

/// Go `pluginOwnedResourceRef`. Ordered by type, then key, as the lock order
/// sorts them.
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

/// Go `pluginLinkMutationSnapshot`.
#[derive(Debug, Clone, Default)]
pub struct PluginLinkMutationSnapshot {
    pub info: PluginControlNetLinkInfo,
    pub present: bool,
    pub originals: BTreeMap<String, GoValue>,
}

// ======== boot id ========

#[cfg(test)]
thread_local! {
    static TEST_BOOT_ID: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Go `pluginOwnershipBootID`: read once from
/// /proc/sys/kernel/random/boot_id (empty when unreadable or odd). Go tests
/// replace the variable; here [`set_plugin_ownership_boot_id_for_test`]
/// replaces it for the calling thread.
pub fn plugin_ownership_boot_id() -> String {
    #[cfg(test)]
    if let Some(value) = TEST_BOOT_ID.with(|value| value.borrow().clone()) {
        return value;
    }
    static BOOT_ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BOOT_ID.get_or_init(read_plugin_ownership_boot_id).clone()
}

/// Go `readPluginOwnershipBootID`.
fn read_plugin_ownership_boot_id() -> String {
    let Ok(raw) = std::fs::read("/proc/sys/kernel/random/boot_id") else { return String::new() };
    let raw = String::from_utf8_lossy(&raw);
    let value = go_trim_space(&raw);
    if value.len() > 128 || value.contains(['\0', '\r', '\n']) {
        return String::new();
    }
    value.to_string()
}

/// Replaces the boot id this thread sees (Go tests assign
/// `pluginOwnershipBootID`); `None` restores the real one.
#[cfg(test)]
pub fn set_plugin_ownership_boot_id_for_test(value: Option<&str>) {
    TEST_BOOT_ID.with(|current| *current.borrow_mut() = value.map(str::to_string));
}

// ======== keys and small helpers ========

/// Go `pluginControlNetScopedResourceKey`.
pub fn plugin_control_net_scoped_resource_key(namespace: &str, key: &str) -> String {
    let namespace = normalize_plugin_control_namespace(namespace);
    let key = go_trim_space(key);
    if namespace == "host" {
        return key.to_string();
    }
    format!("{namespace}/{key}")
}

/// Go `validPluginOwnedResourceType`.
pub fn valid_plugin_owned_resource_type(value: &str) -> bool {
    matches!(
        value,
        PLUGIN_OWNED_RESOURCE_TYPE_LINK
            | PLUGIN_OWNED_RESOURCE_TYPE_LINK_STATE
            | PLUGIN_OWNED_RESOURCE_TYPE_LINK_OFFLOAD
            | PLUGIN_OWNED_RESOURCE_TYPE_LINK_QDISC
            | PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS
            | PLUGIN_OWNED_RESOURCE_TYPE_ROUTE
            | PLUGIN_OWNED_RESOURCE_TYPE_RULE
            | PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR
            | PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP
            | PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE
    )
}

/// The lease type of a link property: offloads and the root qdisc have
/// their own, the other properties share the link-state one.
pub fn plugin_link_mutation_resource_type(property: &str) -> &'static str {
    if property.starts_with("offload.") {
        PLUGIN_OWNED_RESOURCE_TYPE_LINK_OFFLOAD
    } else if property == "qdisc" {
        PLUGIN_OWNED_RESOURCE_TYPE_LINK_QDISC
    } else {
        PLUGIN_OWNED_RESOURCE_TYPE_LINK_STATE
    }
}

/// Whose qdisc lease a link has ([`PluginControlHost::plugin_link_qdisc_lease`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginLinkQdiscLease {
    None,
    /// This plugin's, on the link as it is now.
    Mine,
    /// This plugin's, taken on a link since replaced (or in another boot
    /// or namespace instance): it covers nothing.
    MineStale,
    /// Another plugin's.
    Other(String),
}

/// Who created a link ([`PluginControlHost::plugin_link_owner`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginLinkOwner {
    /// No plugin: a link of the host or of the administrator.
    Unowned,
    /// This plugin.
    Mine,
    /// Another plugin.
    Other(String),
}

/// The store a host method passes on (Go: `h.db`, possibly nil).
pub fn as_store(db: &Option<Db>) -> Option<&dyn RuleStore> {
    db.as_ref().map(|db| db as &dyn RuleStore)
}

fn marshal_text<T: json::Marshal + ?Sized>(value: &T) -> Result<String> {
    let data = json::marshal(value).map_err(|err| anyhow!("{err}"))?;
    Ok(String::from_utf8(data).expect("encoding/json output is UTF-8"))
}

fn decode_metadata<T: Unmarshal + Default>(metadata: &str) -> Result<T> {
    let mut out = T::default();
    json::unmarshal(metadata.as_bytes(), &mut out).map_err(|err| anyhow!("{err}"))?;
    Ok(out)
}

fn delete_ignoring_no_rows(db: &dyn RuleStore, plugin_id: &str, resource_type: &str, key: &str) -> Result<()> {
    match veer_store::delete_plugin_owned_resource(db, plugin_id, resource_type, key) {
        Err(err) if !veer_store::is_no_rows(&err) => Err(err),
        _ => Ok(()),
    }
}

fn parse_ip(value: &str) -> Option<std::net::IpAddr> {
    veer_sys::goip::parse_ip(value)
}

fn is_ipv4(ip: &std::net::IpAddr) -> bool {
    veer_sys::goip::to4(ip).is_some()
}

/// Go `bytes.TrimSpace`.
fn go_trim_bytes(data: &[u8]) -> &[u8] {
    let is_space = |b: &u8| matches!(*b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let start = data.iter().position(|b| !is_space(b)).unwrap_or(data.len());
    let end = data.iter().rposition(|b| !is_space(b)).map(|i| i + 1).unwrap_or(start);
    &data[start..end.max(start)]
}

// ======== generation ========

go_json_struct! {
    /// The fields of a claim's metadata that say which device generation it
    /// belongs to (Go's local `generation` type).
    #[derive(Debug, Clone, Default)]
    struct PluginOwnedResourceGeneration ["app.generation"] {
        boot_id: String => "boot_id",
        namespace: String => "namespace",
        namespace_identity: PluginControlNetNamespaceIdentity => "namespace_identity",
        if_index: i64 => "ifindex" as "int",
        original_if_index: i64 => "original_ifindex" as "int",
        dev_if_index: i64 => "dev_ifindex" as "int",
        kind: String => "kind",
        original_kind: String => "original_kind",
        mac: String => "mac",
        original_mac: String => "original_mac",
        link_identities: GoSlice<PluginOwnedRouteLinkIdentity> => "link_identities",
    }
}

/// Go `pluginOwnedResourceGenerationChanged`: whether `next` describes a
/// different device (boot, namespace, ifindex, kind, MAC or route links)
/// than the stored `previous`; undecodable metadata counts as unchanged.
pub fn plugin_owned_resource_generation_changed(previous: &str, next: &[u8]) -> bool {
    let mut old = PluginOwnedResourceGeneration::default();
    let mut new = PluginOwnedResourceGeneration::default();
    if json::unmarshal(previous.as_bytes(), &mut old).is_err() || json::unmarshal(next, &mut new).is_err() {
        return false;
    }
    if !old.boot_id.is_empty() && !new.boot_id.is_empty() && old.boot_id != new.boot_id {
        return true;
    }
    if normalize_plugin_control_namespace(&old.namespace) != normalize_plugin_control_namespace(&new.namespace) {
        return true;
    }
    let set = |identity: &PluginControlNetNamespaceIdentity| identity.device != 0 || identity.inode != 0;
    if set(&old.namespace_identity) && set(&new.namespace_identity) && !plugin_control_namespace_identity_equal(&old.namespace_identity, &new.namespace_identity) {
        return true;
    }
    let if_index = |g: &PluginOwnedResourceGeneration| {
        if g.if_index != 0 {
            g.if_index
        } else if g.original_if_index != 0 {
            g.original_if_index
        } else {
            g.dev_if_index
        }
    };
    let (old_if_index, new_if_index) = (if_index(&old), if_index(&new));
    if old_if_index > 0 && new_if_index > 0 && old_if_index != new_if_index {
        return true;
    }
    let first = |a: &str, b: &str| if a.is_empty() { b.to_string() } else { a.to_string() };
    let (old_kind, new_kind) = (first(&old.kind, &old.original_kind), first(&new.kind, &new.original_kind));
    if !old_kind.is_empty() && !new_kind.is_empty() && old_kind != new_kind {
        return true;
    }
    let (old_mac, new_mac) = (first(&old.mac, &old.original_mac), first(&new.mac, &new.original_mac));
    if !old_mac.is_empty() && !new_mac.is_empty() && !veer_gocompat::strings::equal_fold(&old_mac, &new_mac) {
        return true;
    }
    if old.link_identities.len() != new.link_identities.len() {
        return true;
    }
    for (old, current) in old.link_identities.iter().zip(new.link_identities.iter()) {
        if old.dev != current.dev
            || old.if_index != current.if_index
            || (!old.kind.is_empty() && !current.kind.is_empty() && old.kind != current.kind)
            || (!old.mac.is_empty() && !current.mac.is_empty() && !veer_gocompat::strings::equal_fold(&old.mac, &current.mac))
        {
            return true;
        }
    }
    false
}

/// Go `releasePluginOwnedResourceRefs`. Go dereferences a nil store only
/// when there is a ref to release.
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

// ======== request normalization and lease keys ========

/// Go `normalizePluginControlAddressRequest`.
pub fn normalize_plugin_control_address_request(req: &PluginControlNetAddrRequest) -> Result<PluginControlNetAddrRequest> {
    let mut req = req.clone();
    req.namespace = normalize_plugin_control_request_namespace(&req.namespace)?;
    req.interface = go_trim_space(&req.interface).to_string();
    let (ip, network) = veer_sys::goip::parse_cidr(go_trim_space(&req.cidr)).map_err(|err| anyhow!("cidr: {err}"))?;
    req.cidr = veer_sys::goip::IpNet::new(ip, network.prefix_len).to_string();
    Ok(req)
}

/// Go `pluginControlNetRouteLeaseKey`.
pub fn plugin_control_net_route_lease_key(req: &PluginControlNetRouteRequest) -> String {
    let req = normalize_plugin_control_route_request(req);
    plugin_control_net_scoped_resource_key(&req.namespace, &format!("{}|{}|{}", req.dst, req.table, req.metric))
}

fn nexthop_sort_key(nexthop: &PluginControlNetRouteNexthop) -> String {
    format!("{}\x00{}\x00{:03}\x00{}", nexthop.dev, nexthop.gateway, nexthop.weight, nexthop.onlink)
}

/// Go `normalizePluginControlRouteRequest`.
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

/// Go `normalizePluginControlRouteIP`.
pub fn normalize_plugin_control_route_ip(value: &str) -> String {
    let value = go_trim_space(value);
    match parse_ip(value) {
        Some(ip) => veer_sys::goip::ip_string(&ip),
        None => value.to_string(),
    }
}

/// Go `pluginControlNetRouteIPFamilyHint`.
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

/// Go `validatePluginControlRouteRequest`.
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

/// Go `validatePluginControlRouteFamilyIP`.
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

/// Go `pluginControlNetRouteInterfaces`: sorted and unique.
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

/// Go `pluginControlNetRuleLeaseKey`.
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

/// Go `normalizePluginControlRuleRequest`.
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

/// Go `normalizePluginControlRulePrefix`.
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
    // The kernel keeps no prefix that covers every address, and gives such a
    // rule back without one: it would never be found again.
    let prefix = if network.prefix_len == 0 { String::new() } else { network.to_string() };
    (prefix, family, None)
}

/// Go `pluginControlNetNeighLeaseKey`.
pub fn plugin_control_net_neigh_lease_key(req: &PluginControlNetNeighRequest) -> String {
    let req = normalize_plugin_control_neigh_request_partial(req, false).0;
    plugin_control_net_scoped_resource_key(&req.namespace, &format!("{}|{}|{}", req.interface, req.ip, req.vlan))
}

/// Go `normalizePluginControlNeighRequest`.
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

/// Go `pluginControlRuleRequestMatchesState`.
pub fn plugin_control_rule_request_matches_state(req: &PluginControlNetRuleRequest, state: &PluginControlNetRuleState) -> bool {
    let Ok(req) = normalize_plugin_control_rule_request(req) else { return false };
    matches!(normalize_plugin_control_rule_request(&state.request), Ok(want) if rule_requests_equal(&req, &want))
}

/// Go `pluginControlNeighRequestMatchesState`. A snapshot is taken of the
/// request's own slot and leaves the namespace and the ifindex guard a
/// transaction sets empty: they are not part of the entry.
pub fn plugin_control_neigh_request_matches_state(req: &PluginControlNetNeighRequest, state: &PluginControlNetNeighState) -> bool {
    let Ok(req) = normalize_plugin_control_neigh_request(req, true) else { return false };
    let Ok(mut want) = normalize_plugin_control_neigh_request(&state.request, true) else { return false };
    want.namespace = req.namespace.clone();
    want.expected_if_index = req.expected_if_index;
    neigh_requests_equal(&req, &want)
}

/// Go `pluginControlRouteRequestMatchesState`.
pub fn plugin_control_route_request_matches_state(req: &PluginControlNetRouteRequest, state: &PluginControlNetRouteState) -> bool {
    let Ok(req) = validate_plugin_control_route_request(req) else { return false };
    let Ok(want) = plugin_control_net_route_request_for_state(state) else { return false };
    if req.dst != want.dst
        || req.dev != want.dev
        || req.gateway != want.gateway
        || req.src != want.src
        || req.table != want.table
        || plugin_control_route_kernel_metric_scope(&req) != plugin_control_route_kernel_metric_scope(&want)
        || req.nexthops.len() != want.nexthops.len()
    {
        return false;
    }
    req.nexthops.iter().zip(want.nexthops.iter()).all(|(left, right)| {
        left.gateway == right.gateway && left.dev == right.dev && left.weight == right.weight && left.onlink == right.onlink
    })
}

/// The metric and scope the kernel keeps for a route request: an IPv6 route
/// asked for with metric 0 is kept at 1024, and every IPv6 route at universe
/// scope. Go compared the requested values, so an IPv6 route installed with
/// metric 0 or a link scope never matched its own state.
pub fn plugin_control_route_kernel_metric_scope(req: &PluginControlNetRouteRequest) -> (i64, i64) {
    if req.dst.contains(':') {
        return (if req.metric == 0 { 1024 } else { req.metric }, 0);
    }
    (req.metric, req.scope)
}

/// Go `pluginControlNetRouteRequestForState`.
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

/// Go `clonePluginControlNetRouteStates` (nil for none).
pub fn clone_plugin_control_net_route_states(states: &[PluginControlNetRouteState]) -> GoSlice<PluginControlNetRouteState> {
    GoSlice::appended(states.to_vec())
}

// ======== lease plans ========

/// Go `pluginOwnedLeasePlan`: the lease row a claim leaves behind;
/// `existing` is the row it read (None when it inserts one) and `metadata`
/// what it stores.
#[derive(Debug, Clone, Default)]
pub struct PluginOwnedLeasePlan<T> {
    pub key: String,
    pub existing: Option<PluginOwnedResource>,
    pub previous: T,
    pub fresh: bool,
    pub metadata: String,
}

impl<T> PluginOwnedLeasePlan<T> {
    /// Go `unchanged`: storing the plan writes nothing.
    pub fn unchanged(&self) -> bool {
        self.existing.as_ref().is_some_and(|existing| existing.metadata_json == self.metadata)
    }
}

/// Go `normalizePluginOwnedRouteLinkIdentities`.
pub fn normalize_plugin_owned_route_link_identities(
    req: &PluginControlNetRouteRequest,
    identities: &[PluginOwnedRouteLinkIdentity],
) -> Result<Vec<PluginOwnedRouteLinkIdentity>> {
    let want = plugin_control_net_route_interfaces(req);
    let mut out = identities.to_vec();
    for identity in out.iter_mut() {
        identity.dev = go_trim_space(&identity.dev).to_string();
        if identity.if_index < 1 {
            return Err(anyhow!("route interface {} has invalid ifindex", identity.dev));
        }
    }
    // Go sort.Slice by dev; equal devs are rejected below.
    out.sort_by(|a, b| a.dev.cmp(&b.dev));
    if out.len() != want.len() {
        return Err(anyhow!("route interface identity count does not match request"));
    }
    for index in 0..want.len() {
        if out[index].dev != want[index] {
            return Err(anyhow!("route interface identity {} does not match request interface {}", out[index].dev, want[index]));
        }
        if index > 0 && out[index - 1].dev == out[index].dev {
            return Err(anyhow!("duplicate route interface identity {}", out[index].dev));
        }
    }
    Ok(out)
}

/// Go `pluginOwnedRouteLegacyIfIndex`.
pub fn plugin_owned_route_legacy_if_index(req: &PluginControlNetRouteRequest, identities: &[PluginOwnedRouteLinkIdentity]) -> i64 {
    if identities.len() == 1 && !req.dev.is_empty() && identities[0].dev == req.dev {
        return identities[0].if_index;
    }
    0
}

/// Go `pluginOwnedIdentitiesFromTransactionLinks` (nil for none).
pub fn plugin_owned_identities_from_transaction_links(links: &[PluginNetTransactionLinkIdentity]) -> GoSlice<PluginOwnedRouteLinkIdentity> {
    GoSlice::appended(
        links
            .iter()
            .map(|link| PluginOwnedRouteLinkIdentity { dev: link.name.clone(), if_index: link.if_index, kind: link.kind.clone(), mac: link.mac.clone() })
            .collect(),
    )
}

/// The lease restored: absent for a delete, the one original entry for a
/// replace. Go `pluginOwnedRouteLeaseRestored`.
pub fn plugin_owned_route_lease_restored(req: &PluginControlNetRouteRequest, present: bool, original: &[PluginControlNetRouteState]) -> bool {
    if !present {
        return original.is_empty();
    }
    original.len() == 1 && plugin_control_route_request_matches_state(req, &original[0])
}

/// Go `pluginOwnedRuleLeaseRestored`.
pub fn plugin_owned_rule_lease_restored(req: &PluginControlNetRuleRequest, present: bool, original: &[PluginControlNetRuleState]) -> bool {
    if !present {
        return original.is_empty();
    }
    original.len() == 1 && plugin_control_rule_request_matches_state(req, &original[0])
}

/// Go `pluginOwnedNeighLeaseRestored`.
pub fn plugin_owned_neigh_lease_restored(req: &PluginControlNetNeighRequest, present: bool, original: &[PluginControlNetNeighState]) -> bool {
    if !present {
        return original.is_empty();
    }
    original.len() == 1 && plugin_control_neigh_request_matches_state(req, &original[0])
}

/// The plan of one lease: the existing row (owned by `plugin_id` or an
/// error), the stored previous generation (or `candidate` when there is
/// none or it belongs to another device generation), and the metadata the
/// claim stores (`with_current` applied to the previous one). Go repeats
/// this for routes, rules and neighbours.
fn plan_plugin_owned_lease<T: json::Marshal + Unmarshal + Default + Clone>(
    q: &dyn RuleStore,
    plugin_id: &str,
    resource_type: &str,
    key: String,
    candidate: T,
    slot: &str,
    with_current: impl FnOnce(&mut T),
) -> Result<PluginOwnedLeasePlan<T>> {
    let existing = veer_store::plugin_owned_resource_or_nil(q, resource_type, &key)?;
    let mut plan = PluginOwnedLeasePlan { key, fresh: existing.is_none(), existing, previous: T::default(), metadata: String::new() };
    match &plan.existing {
        Some(existing) => {
            if existing.plugin_id != plugin_id {
                return Err(anyhow!("{slot} slot {} is owned by plugin {}", plan.key, existing.plugin_id));
            }
            plan.previous = decode_metadata(&existing.metadata_json).map_err(|err| anyhow!("decode {slot} ownership metadata: {err:#}"))?;
            let candidate_json = marshal_text(&candidate)?;
            if plugin_owned_resource_generation_changed(&existing.metadata_json, candidate_json.as_bytes()) {
                plan.previous = candidate;
                plan.fresh = true;
            }
        }
        None => plan.previous = candidate,
    }
    let mut next = plan.previous.clone();
    with_current(&mut next);
    plan.metadata = marshal_text(&next)?;
    Ok(plan)
}

// ======== host claims ========

impl PluginControlHost {
    /// Go `pluginControlNamespaceIdentity`.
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

    /// Go `requirePluginLinkOwnershipAvailable`.
    pub fn require_plugin_link_ownership_available(&self, namespace: &str, name: &str, api: &str) -> HostResult<()> {
        let Some(db) = self.db() else { throwf!("{api}: plugin ownership store is unavailable") };
        let key = plugin_control_net_scoped_resource_key(namespace, name);
        match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key) {
            Err(err) => throwf!("{api}: inspect link ownership: {err:#}"),
            Ok(Some(owned)) if owned.plugin_id != self.plugin().id() => throwf!("{api}: link {name} is owned by plugin {}", owned.plugin_id),
            Ok(_) => Ok(()),
        }
    }

    /// Go `requirePluginLinkDeleteOwnership`.
    pub fn require_plugin_link_delete_ownership(&self, namespace: &str, name: &str, api: &str) -> HostResult<bool> {
        let Some(db) = self.db() else { throwf!("{api}: plugin ownership store is unavailable") };
        let key = plugin_control_net_scoped_resource_key(namespace, name);
        match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key) {
            Err(err) => throwf!("{api}: inspect link ownership: {err:#}"),
            Ok(None) => Ok(false),
            Ok(Some(owned)) if owned.plugin_id != self.plugin().id() => throwf!("{api}: link {name} is owned by plugin {}", owned.plugin_id),
            Ok(Some(_)) => Ok(true),
        }
    }

    /// Go `pluginOwnedLinkState`.
    pub fn plugin_owned_link_state(&self, namespace: &str, name: &str, api: &str) -> Result<bool> {
        let Some(db) = self.db() else { return Err(anyhow!("{api}: plugin ownership store is unavailable")) };
        let key = plugin_control_net_scoped_resource_key(namespace, name);
        match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key) {
            Err(err) => Err(anyhow!("{api}: inspect link ownership: {err:#}")),
            Ok(None) => Ok(false),
            Ok(Some(owned)) if owned.plugin_id != self.plugin().id() => Err(anyhow!("{api}: link {name} is owned by plugin {}", owned.plugin_id)),
            Ok(Some(_)) => Ok(true),
        }
    }

    /// Which plugin created the link, without refusing another plugin's
    /// (the root qdisc lease is independent of who created the link).
    pub fn plugin_link_owner(&self, namespace: &str, name: &str) -> Result<PluginLinkOwner> {
        let Some(db) = self.db() else { return Err(anyhow!("plugin ownership store is unavailable")) };
        let key = plugin_control_net_scoped_resource_key(namespace, name);
        match veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key) {
            Err(err) => Err(anyhow!("inspect link ownership: {err:#}")),
            Ok(None) => Ok(PluginLinkOwner::Unowned),
            Ok(Some(owned)) if owned.plugin_id == self.plugin().id() => Ok(PluginLinkOwner::Mine),
            Ok(Some(owned)) => Ok(PluginLinkOwner::Other(owned.plugin_id)),
        }
    }

    /// Go `claimPluginOwnedResources`: stores the claims in one store
    /// transaction (duplicates once) and returns the ones it inserted or
    /// moved to a new device generation; a slot of another plugin fails all.
    pub fn claim_plugin_owned_resources(&self, claims: &[PluginOwnedResourceClaim]) -> Result<Vec<PluginOwnedResourceRef>> {
        let Some(db) = self.db() else { return Err(anyhow!("plugin ownership store is unavailable")) };
        if claims.is_empty() {
            return Ok(Vec::new());
        }
        let plugin_id = self.plugin().id().to_string();
        let tx = db.begin()?;
        let mut newly_claimed: Vec<PluginOwnedResourceRef> = Vec::with_capacity(claims.len());
        let mut seen: HashSet<(String, String)> = HashSet::with_capacity(claims.len());
        for claim in claims {
            if !seen.insert((claim.resource_type.clone(), claim.resource_key.clone())) {
                continue;
            }
            match veer_store::plugin_owned_resource_or_nil(&tx, &claim.resource_type, &claim.resource_key)? {
                Some(existing) => {
                    if existing.plugin_id != plugin_id {
                        return Err(anyhow!("{} {} is owned by plugin {}", claim.resource_type, claim.resource_key, existing.plugin_id));
                    }
                    if plugin_owned_resource_generation_changed(&existing.metadata_json, claim.metadata.as_bytes()) {
                        veer_store::update_plugin_owned_resource(&tx, &plugin_id, &claim.resource_type, &claim.resource_key, &claim.metadata)?;
                        newly_claimed.push(PluginOwnedResourceRef::new(&claim.resource_type, &claim.resource_key));
                    }
                }
                None => {
                    veer_store::add_plugin_owned_resource(
                        &tx,
                        &PluginOwnedResource {
                            plugin_id: plugin_id.clone(),
                            resource_type: claim.resource_type.clone(),
                            resource_key: claim.resource_key.clone(),
                            metadata_json: claim.metadata.clone(),
                            ..Default::default()
                        },
                    )?;
                    newly_claimed.push(PluginOwnedResourceRef::new(&claim.resource_type, &claim.resource_key));
                }
            }
        }
        tx.commit()?;
        Ok(newly_claimed)
    }

    /// Go `claimPluginOwnedLinks`: the links' claims with the boot id and
    /// namespace identity, then every claim's metadata rewritten (released
    /// again when that fails).
    pub fn claim_plugin_owned_links(&self, mut claims: Vec<PluginOwnedLinkClaim>) -> Result<()> {
        let mut resources: Vec<PluginOwnedResourceClaim> = Vec::with_capacity(claims.len());
        for claim in claims.iter_mut() {
            claim.boot_id = plugin_ownership_boot_id();
            claim.namespace = normalize_plugin_control_namespace(&claim.namespace);
            claim.namespace_identity = self.plugin_control_namespace_identity(&claim.namespace)?;
            resources.push(PluginOwnedResourceClaim {
                resource_type: PLUGIN_OWNED_RESOURCE_TYPE_LINK.to_string(),
                resource_key: plugin_control_net_scoped_resource_key(&claim.namespace, &claim.name),
                metadata: marshal_text(claim)?,
            });
        }
        let newly_claimed = self.claim_plugin_owned_resources(&resources)?;
        let db = self.db();
        let plugin_id = self.plugin().id().to_string();
        for claim in &claims {
            let result = marshal_text(claim).and_then(|metadata| match &db {
                Some(db) => veer_store::update_plugin_owned_resource(
                    db,
                    &plugin_id,
                    PLUGIN_OWNED_RESOURCE_TYPE_LINK,
                    &plugin_control_net_scoped_resource_key(&claim.namespace, &claim.name),
                    &metadata,
                ),
                None => Err(anyhow!("{GO_NIL_DEREFERENCE}")),
            });
            if let Err(err) = result {
                let _ = release_plugin_owned_resource_refs(as_store(&db), &plugin_id, &newly_claimed);
                return Err(err);
            }
        }
        Ok(())
    }

    /// Go `setPluginOwnedLinkInternal`: visibility is metadata on an
    /// existing claim, so a link this plugin does not own (or any link,
    /// without an ownership store) is never marked.
    pub fn set_plugin_owned_link_internal(&self, namespace: &str, name: &str, internal: bool) -> Result<()> {
        let Some(db) = self.db() else { return Ok(()) };
        let key = plugin_control_net_scoped_resource_key(&normalize_plugin_control_namespace(namespace), name);
        let owned = veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key)?;
        let Some(owned) = owned.filter(|owned| owned.plugin_id == self.plugin().id()) else { return Ok(()) };
        let mut claim: PluginOwnedLinkClaim = decode_metadata(&owned.metadata_json).map_err(|err| anyhow!("decode link ownership {name}: {err:#}"))?;
        if claim.internal == internal {
            return Ok(());
        }
        claim.internal = internal;
        let metadata = marshal_text(&claim)?;
        veer_store::update_plugin_owned_resource(&db, self.plugin().id(), PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key, &metadata)
    }

    /// Go `releasePluginOwnedLink`.
    pub fn release_plugin_owned_link(&self, namespace: &str, name: &str) -> Result<()> {
        let Some(db) = self.db() else { return Err(anyhow!("plugin ownership store is unavailable")) };
        let key = plugin_control_net_scoped_resource_key(namespace, name);
        let Some(owned) = veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key)? else { return Ok(()) };
        if owned.plugin_id != self.plugin().id() {
            return Err(anyhow!("link {name} is owned by plugin {}", owned.plugin_id));
        }
        delete_ignoring_no_rows(&db, self.plugin().id(), PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key)
    }

    /// Go `claimPluginLinkMutations`: the original values of the link
    /// properties a mutation changes, one lease each (none for a link the
    /// plugin owns).
    pub fn claim_plugin_link_mutations(&self, info: &PluginControlNetLinkInfo, originals: &BTreeMap<String, GoValue>, api: &str) -> Result<Vec<PluginOwnedResourceRef>> {
        let namespace = normalize_plugin_control_namespace(&info.namespace);
        let owned = self.plugin_owned_link_state(&namespace, &info.name, api)?;
        if owned {
            return Ok(Vec::new());
        }
        self.claim_plugin_link_mutation_leases(info, originals)
    }

    /// The leases of [`Self::claim_plugin_link_mutations`] without its
    /// ownership check: the caller decided the link may be changed (the
    /// root qdisc of another plugin's link, `net.qdisc.replace`).
    pub fn claim_plugin_link_mutation_leases(&self, info: &PluginControlNetLinkInfo, originals: &BTreeMap<String, GoValue>) -> Result<Vec<PluginOwnedResourceRef>> {
        let namespace = normalize_plugin_control_namespace(&info.namespace);
        if originals.is_empty() {
            return Ok(Vec::new());
        }
        let namespace_identity = self.plugin_control_namespace_identity(&namespace)?;
        let mut claims: Vec<PluginOwnedResourceClaim> = Vec::with_capacity(originals.len());
        // BTreeMap iterates in Go's sort.Strings order.
        for (property, value) in originals {
            let original = json::marshal(value).map_err(|err| anyhow!("{err}"))?;
            let resource_type = plugin_link_mutation_resource_type(property);
            let metadata = PluginOwnedLinkMutation {
                version: 1,
                boot_id: plugin_ownership_boot_id(),
                namespace: namespace.clone(),
                namespace_identity: namespace_identity.clone(),
                interface: info.name.clone(),
                property: property.clone(),
                original: RawJson::new(original),
                original_if_index: info.if_index,
                original_kind: info.kind.clone(),
                original_mac: info.mac.clone(),
            };
            claims.push(PluginOwnedResourceClaim {
                resource_type: resource_type.to_string(),
                resource_key: plugin_control_net_scoped_resource_key(&namespace, &format!("{}/{property}", info.name)),
                metadata: marshal_text(&metadata)?,
            });
        }
        self.claim_plugin_owned_resources(&claims)
    }

    /// The qdisc lease of `interface` and whose it is. A lease of this
    /// plugin is checked against the link as it is now (boot, namespace
    /// instance, ifindex, kind and MAC, as a new claim would be).
    pub fn plugin_link_qdisc_lease(&self, admin: &dyn PluginControlNetAdmin, namespace: &str, interface: &str) -> Result<PluginLinkQdiscLease> {
        let Some(db) = self.db() else { return Err(anyhow!("plugin ownership store is unavailable")) };
        let namespace = normalize_plugin_control_namespace(namespace);
        let key = plugin_control_net_scoped_resource_key(&namespace, &format!("{interface}/qdisc"));
        let Some(owned) = veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_LINK_QDISC, &key)? else {
            return Ok(PluginLinkQdiscLease::None);
        };
        if owned.plugin_id != self.plugin().id() {
            return Ok(PluginLinkQdiscLease::Other(owned.plugin_id));
        }
        let (info, present) = admin.link_lookup(interface)?;
        if !present {
            return Ok(PluginLinkQdiscLease::MineStale);
        }
        let now = PluginOwnedLinkMutation {
            version: 1,
            boot_id: plugin_ownership_boot_id(),
            namespace: namespace.clone(),
            namespace_identity: self.plugin_control_namespace_identity(&namespace)?,
            interface: interface.to_string(),
            property: "qdisc".into(),
            original: RawJson::new(b"\"default\"".to_vec()),
            original_if_index: info.if_index,
            original_kind: info.kind.clone(),
            original_mac: info.mac.clone(),
        };
        if plugin_owned_resource_generation_changed(&owned.metadata_json, marshal_text(&now)?.as_bytes()) {
            return Ok(PluginLinkQdiscLease::MineStale);
        }
        Ok(PluginLinkQdiscLease::Mine)
    }

    /// Go `preparePluginEnsureLinkMutation`.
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
        // Go returns the snapshot with the claim's error.
        let refs = self.claim_plugin_link_mutations(&snapshot.info, &snapshot.originals, api)?;
        Ok((snapshot, refs))
    }

    /// Go `claimPluginAddressMutation`.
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
        let namespace_identity = self.plugin_control_namespace_identity(&normalized.namespace)?;
        let metadata = PluginOwnedAddressMutation {
            version: 1,
            boot_id: plugin_ownership_boot_id(),
            namespace_identity,
            request: normalized.clone(),
            original_present,
            original_if_index: info.if_index,
            original_kind: info.kind.clone(),
            original_mac: info.mac.clone(),
        };
        let refs = self.claim_plugin_owned_resources(&[PluginOwnedResourceClaim {
            resource_type: PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS.to_string(),
            resource_key: plugin_control_net_scoped_resource_key(&normalized.namespace, &format!("{}/{}", normalized.interface, normalized.cidr)),
            metadata: marshal_text(&metadata)?,
        }])?;
        Ok((refs, normalized))
    }

    /// Go `commitPluginOwnedLease`: stores a planned lease in the claim's
    /// transaction.
    fn commit_plugin_owned_lease(&self, tx: &dyn RuleStore, resource_type: &str, key: &str, existing: Option<&PluginOwnedResource>, metadata: &str) -> Result<()> {
        match existing {
            None => veer_store::add_plugin_owned_resource(
                tx,
                &PluginOwnedResource {
                    plugin_id: self.plugin().id().to_string(),
                    resource_type: resource_type.to_string(),
                    resource_key: key.to_string(),
                    metadata_json: metadata.to_string(),
                    ..Default::default()
                },
            ),
            Some(existing) if existing.metadata_json != metadata => veer_store::update_plugin_owned_resource(tx, self.plugin().id(), resource_type, key, metadata),
            Some(_) => Ok(()),
        }
    }

    /// Go `preparePluginRouteClaim`: the validated request and identities;
    /// `untracked` when the plugin owns every interface the route names, so
    /// the route takes no lease of its own.
    fn prepare_plugin_route_claim(
        &self,
        req: &PluginControlNetRouteRequest,
        identities: &[PluginOwnedRouteLinkIdentity],
    ) -> Result<(PluginControlNetRouteRequest, Vec<PluginOwnedRouteLinkIdentity>, bool)> {
        let req = validate_plugin_control_route_request(req)?;
        let identities = normalize_plugin_owned_route_link_identities(&req, identities)?;
        let mut all_owned = !identities.is_empty();
        for identity in &identities {
            if !self.plugin_owned_link_state(&req.namespace, &identity.dev, "net.route")? {
                all_owned = false;
            }
        }
        Ok((req, identities, all_owned))
    }

    /// Go `planPluginRouteLease`: reads a route's lease through `q` and works
    /// out what a claim stores; it writes nothing.
    pub fn plan_plugin_route_lease(
        &self,
        q: &dyn RuleStore,
        req: &PluginControlNetRouteRequest,
        current_present: bool,
        original: &[PluginControlNetRouteState],
        identities: &[PluginOwnedRouteLinkIdentity],
        namespace_identity: &PluginControlNetNamespaceIdentity,
    ) -> Result<PluginOwnedLeasePlan<PluginOwnedRouteMutation>> {
        let candidate = PluginOwnedRouteMutation {
            version: 1,
            boot_id: plugin_ownership_boot_id(),
            namespace_identity: namespace_identity.clone(),
            original: clone_plugin_control_net_route_states(original),
            dev_if_index: plugin_owned_route_legacy_if_index(req, identities),
            link_identities: GoSlice::appended(identities.to_vec()),
            ..Default::default()
        };
        plan_plugin_owned_lease(q, self.plugin().id(), PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, plugin_control_net_route_lease_key(req), candidate, "route", |next| {
            next.current = req.clone();
            next.current_present = current_present;
        })
    }

    /// Go `claimPluginRouteMutation`: the stored previous generation, whether
    /// the lease is fresh, and whether it is tracked at all.
    pub fn claim_plugin_route_mutation(
        &self,
        req: &PluginControlNetRouteRequest,
        current_present: bool,
        original: &[PluginControlNetRouteState],
        identities: &[PluginOwnedRouteLinkIdentity],
    ) -> Result<(PluginOwnedRouteMutation, bool, bool)> {
        let Some(db) = self.db() else { return Err(anyhow!("plugin ownership store is unavailable")) };
        let (req, identities, untracked) = self.prepare_plugin_route_claim(req, identities)?;
        if untracked {
            return Ok((PluginOwnedRouteMutation::default(), false, false));
        }
        let namespace_identity = self.plugin_control_namespace_identity(&req.namespace)?;
        let tx = db.begin()?;
        let plan = self.plan_plugin_route_lease(&tx, &req, current_present, original, &identities, &namespace_identity)?;
        self.commit_plugin_owned_lease(&tx, PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, &plan.key, plan.existing.as_ref(), &plan.metadata)?;
        tx.commit()?;
        Ok((plan.previous, plan.fresh, true))
    }

    /// Go `pluginRouteClaimWritesNothing`: whether claiming the route, then
    /// releasing its lease as a transaction does afterwards, leaves the store
    /// as it is.
    pub fn plugin_route_claim_writes_nothing(
        &self,
        req: &PluginControlNetRouteRequest,
        current_present: bool,
        original: &[PluginControlNetRouteState],
        identities: &[PluginOwnedRouteLinkIdentity],
    ) -> Result<bool> {
        let Some(db) = self.db() else { return Ok(false) };
        let (claimed, identities, untracked) = self.prepare_plugin_route_claim(req, identities)?;
        if !untracked {
            let namespace_identity = self.plugin_control_namespace_identity(&claimed.namespace)?;
            let plan = self.plan_plugin_route_lease(&db, &claimed, current_present, original, &identities, &namespace_identity)?;
            if plan.existing.is_none() {
                // The claim inserts a lease; the release drops it again when
                // the slot already held what the plugin asks for.
                return Ok(plugin_owned_route_lease_restored(req, current_present, &plan.previous.original));
            }
            if !plan.unchanged() {
                return Ok(false);
            }
        }
        let release = self.plugin_route_lease_to_release(req, current_present)?;
        Ok(release.is_none())
    }

    /// Go `claimPluginRuleMutation`: the stored previous generation and
    /// whether the lease is fresh.
    pub fn claim_plugin_rule_mutation(
        &self,
        req: &PluginControlNetRuleRequest,
        current_present: bool,
        original: &[PluginControlNetRuleState],
        links: &[PluginNetTransactionLinkIdentity],
    ) -> Result<(PluginOwnedRuleMutation, bool)> {
        let Some(db) = self.db() else { return Err(anyhow!("plugin ownership store is unavailable")) };
        let req = normalize_plugin_control_rule_request(req)?;
        let namespace_identity = self.plugin_control_namespace_identity(&req.namespace)?;
        let tx = db.begin()?;
        let plan = self.plan_plugin_rule_lease(&tx, &req, current_present, original, &namespace_identity, links)?;
        self.commit_plugin_owned_lease(&tx, PLUGIN_OWNED_RESOURCE_TYPE_RULE, &plan.key, plan.existing.as_ref(), &plan.metadata)?;
        tx.commit()?;
        Ok((plan.previous, plan.fresh))
    }

    /// Go `planPluginRuleLease`.
    pub fn plan_plugin_rule_lease(
        &self,
        q: &dyn RuleStore,
        req: &PluginControlNetRuleRequest,
        current_present: bool,
        original: &[PluginControlNetRuleState],
        namespace_identity: &PluginControlNetNamespaceIdentity,
        links: &[PluginNetTransactionLinkIdentity],
    ) -> Result<PluginOwnedLeasePlan<PluginOwnedRuleMutation>> {
        let candidate = PluginOwnedRuleMutation {
            version: 1,
            boot_id: plugin_ownership_boot_id(),
            namespace_identity: namespace_identity.clone(),
            link_identities: plugin_owned_identities_from_transaction_links(links),
            original: GoSlice::appended(original.to_vec()),
            ..Default::default()
        };
        plan_plugin_owned_lease(q, self.plugin().id(), PLUGIN_OWNED_RESOURCE_TYPE_RULE, plugin_control_net_rule_lease_key(req), candidate, "policy rule", |next| {
            next.current = req.clone();
            next.current_present = current_present;
        })
    }

    /// Go `pluginRuleClaimWritesNothing`.
    pub fn plugin_rule_claim_writes_nothing(
        &self,
        req: &PluginControlNetRuleRequest,
        current_present: bool,
        original: &[PluginControlNetRuleState],
        links: &[PluginNetTransactionLinkIdentity],
    ) -> Result<bool> {
        let Some(db) = self.db() else { return Ok(false) };
        let claimed = normalize_plugin_control_rule_request(req)?;
        let namespace_identity = self.plugin_control_namespace_identity(&claimed.namespace)?;
        let plan = self.plan_plugin_rule_lease(&db, &claimed, current_present, original, &namespace_identity, links)?;
        if plan.existing.is_none() {
            return Ok(plugin_owned_rule_lease_restored(req, current_present, &plan.previous.original));
        }
        if !plan.unchanged() {
            return Ok(false);
        }
        let release = self.plugin_rule_lease_to_release(req, current_present)?;
        Ok(release.is_none())
    }

    /// Go `claimPluginNeighMutation`: the stored previous generation,
    /// whether the lease is fresh, and whether it is tracked at all (not for
    /// a link the plugin owns).
    pub fn claim_plugin_neigh_mutation(
        &self,
        req: &PluginControlNetNeighRequest,
        current_present: bool,
        original: &[PluginControlNetNeighState],
        dev_if_index: i64,
        links: &[PluginNetTransactionLinkIdentity],
    ) -> Result<(PluginOwnedNeighMutation, bool, bool)> {
        let Some(db) = self.db() else { return Err(anyhow!("plugin ownership store is unavailable")) };
        let req = normalize_plugin_control_neigh_request(req, current_present)?;
        if self.plugin_owned_link_state(&req.namespace, &req.interface, "net.neigh")? {
            return Ok((PluginOwnedNeighMutation::default(), false, false));
        }
        let namespace_identity = self.plugin_control_namespace_identity(&req.namespace)?;
        let tx = db.begin()?;
        let plan = self.plan_plugin_neigh_lease(&tx, &req, current_present, original, dev_if_index, &namespace_identity, links)?;
        self.commit_plugin_owned_lease(&tx, PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR, &plan.key, plan.existing.as_ref(), &plan.metadata)?;
        tx.commit()?;
        Ok((plan.previous, plan.fresh, true))
    }

    /// Go `planPluginNeighLease`.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_plugin_neigh_lease(
        &self,
        q: &dyn RuleStore,
        req: &PluginControlNetNeighRequest,
        current_present: bool,
        original: &[PluginControlNetNeighState],
        dev_if_index: i64,
        namespace_identity: &PluginControlNetNamespaceIdentity,
        links: &[PluginNetTransactionLinkIdentity],
    ) -> Result<PluginOwnedLeasePlan<PluginOwnedNeighMutation>> {
        let candidate = PluginOwnedNeighMutation {
            version: 1,
            boot_id: plugin_ownership_boot_id(),
            namespace_identity: namespace_identity.clone(),
            link_identities: plugin_owned_identities_from_transaction_links(links),
            original: GoSlice::appended(original.to_vec()),
            dev_if_index,
            ..Default::default()
        };
        plan_plugin_owned_lease(q, self.plugin().id(), PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR, plugin_control_net_neigh_lease_key(req), candidate, "neighbor", |next| {
            next.current = req.clone();
            next.current_present = current_present;
        })
    }

    /// Go `pluginNeighClaimWritesNothing`.
    pub fn plugin_neigh_claim_writes_nothing(
        &self,
        req: &PluginControlNetNeighRequest,
        current_present: bool,
        original: &[PluginControlNetNeighState],
        dev_if_index: i64,
        links: &[PluginNetTransactionLinkIdentity],
    ) -> Result<bool> {
        let Some(db) = self.db() else { return Ok(false) };
        let claimed = normalize_plugin_control_neigh_request(req, current_present)?;
        if !self.plugin_owned_link_state(&claimed.namespace, &claimed.interface, "net.neigh")? {
            let namespace_identity = self.plugin_control_namespace_identity(&claimed.namespace)?;
            let plan = self.plan_plugin_neigh_lease(&db, &claimed, current_present, original, dev_if_index, &namespace_identity, links)?;
            if plan.existing.is_none() {
                return Ok(plugin_owned_neigh_lease_restored(req, current_present, &plan.previous.original));
            }
            if !plan.unchanged() {
                return Ok(false);
            }
        }
        let release = self.plugin_neigh_lease_to_release(req, current_present)?;
        Ok(release.is_none())
    }

    /// Go `rollbackNewPluginResourceClaims`.
    pub fn rollback_new_plugin_resource_claims(
        &self,
        admin: &dyn PluginControlNetAdmin,
        info: &PluginControlNetLinkInfo,
        originals: &BTreeMap<String, GoValue>,
        refs: &[PluginOwnedResourceRef],
    ) -> Result<()> {
        if let Err(err) = rollback_plugin_link_operation(admin, info, originals) {
            return Err(anyhow!("rollback plugin network mutation: {err:#}"));
        }
        if let Err(err) = release_plugin_owned_resource_refs(as_store(&self.db()), self.plugin().id(), refs) {
            return Err(anyhow!("rollback plugin network mutation: {err:#}"));
        }
        Ok(())
    }

    /// Go `rollbackPluginLinkSnapshots`.
    pub fn rollback_plugin_link_snapshots(&self, admin: &dyn PluginControlNetAdmin, snapshots: &[PluginLinkMutationSnapshot], refs: &[PluginOwnedResourceRef]) -> Result<()> {
        let mut failures: Vec<String> = Vec::new();
        for snapshot in snapshots.iter().filter(|snapshot| snapshot.present) {
            if let Err(err) = rollback_plugin_link_operation(admin, &snapshot.info, &snapshot.originals) {
                failures.push(format!("{}: {err:#}", snapshot.info.name));
            }
        }
        if failures.is_empty() {
            if let Err(err) = release_plugin_owned_resource_refs(as_store(&self.db()), self.plugin().id(), refs) {
                failures.push(format!("{err:#}"));
            }
        }
        if !failures.is_empty() {
            return Err(anyhow!("rollback plugin link changes: {}", failures.join("; ")));
        }
        Ok(())
    }

    /// Go `rollbackPluginAddressOperation`.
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
        release_plugin_owned_resource_refs(as_store(&self.db()), self.plugin().id(), refs)
    }

    /// Go `releaseRestoredPluginLinkLease`: drops a link-state lease once the
    /// property is back to its original value.
    pub fn release_restored_plugin_link_lease(&self, namespace: &str, interface_name: &str, property: &str, desired: &GoValue) -> Result<()> {
        let resource_type = plugin_link_mutation_resource_type(property);
        let key = plugin_control_net_scoped_resource_key(namespace, &format!("{interface_name}/{property}"));
        let Some(db) = self.db() else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
        let owned = veer_store::plugin_owned_resource_or_nil(&db, resource_type, &key)?;
        let Some(owned) = owned.filter(|owned| owned.plugin_id == self.plugin().id()) else { return Ok(()) };
        let metadata: PluginOwnedLinkMutation = decode_metadata(&owned.metadata_json)?;
        let raw = json::marshal(desired).map_err(|err| anyhow!("{err}"))?;
        if go_trim_bytes(metadata.original.as_bytes()) != raw.as_slice() {
            return Ok(());
        }
        delete_ignoring_no_rows(&db, self.plugin().id(), resource_type, &key)
    }

    /// Go `releaseRestoredPluginAddressLease`.
    pub fn release_restored_plugin_address_lease(&self, req: &PluginControlNetAddrRequest, present: bool) -> Result<()> {
        let req = normalize_plugin_control_address_request(req)?;
        let key = plugin_control_net_scoped_resource_key(&req.namespace, &format!("{}/{}", req.interface, req.cidr));
        let Some(db) = self.db() else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
        let owned = veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS, &key)?;
        let Some(owned) = owned.filter(|owned| owned.plugin_id == self.plugin().id()) else { return Ok(()) };
        let metadata: PluginOwnedAddressMutation = decode_metadata(&owned.metadata_json)?;
        if metadata.original_present != present {
            return Ok(());
        }
        delete_ignoring_no_rows(&db, self.plugin().id(), PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS, &key)
    }

    /// Go `pluginRouteLeaseToRelease`: the route lease a transaction drops
    /// once the route is back to the state it had before the plugin claimed
    /// it, or None when the lease stays.
    pub fn plugin_route_lease_to_release(&self, req: &PluginControlNetRouteRequest, present: bool) -> Result<Option<PluginOwnedResource>> {
        let Some(db) = self.db() else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
        let owned = veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, &plugin_control_net_route_lease_key(req))?;
        let Some(owned) = owned.filter(|owned| owned.plugin_id == self.plugin().id()) else { return Ok(None) };
        let metadata: PluginOwnedRouteMutation = decode_metadata(&owned.metadata_json)?;
        if !plugin_owned_route_lease_restored(req, present, &metadata.original) {
            return Ok(None);
        }
        Ok(Some(owned))
    }

    /// Go `releaseRestoredPluginRouteLease`.
    pub fn release_restored_plugin_route_lease(&self, req: &PluginControlNetRouteRequest, present: bool) -> Result<()> {
        match self.plugin_route_lease_to_release(req, present)? {
            Some(owned) => self.delete_plugin_owned_lease(PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, &owned.resource_key),
            None => Ok(()),
        }
    }

    /// Go `pluginRuleLeaseToRelease`.
    pub fn plugin_rule_lease_to_release(&self, req: &PluginControlNetRuleRequest, present: bool) -> Result<Option<PluginOwnedResource>> {
        let Some(db) = self.db() else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
        let owned = veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_RULE, &plugin_control_net_rule_lease_key(req))?;
        let Some(owned) = owned.filter(|owned| owned.plugin_id == self.plugin().id()) else { return Ok(None) };
        let metadata: PluginOwnedRuleMutation = decode_metadata(&owned.metadata_json)?;
        if !plugin_owned_rule_lease_restored(req, present, &metadata.original) {
            return Ok(None);
        }
        Ok(Some(owned))
    }

    /// Go `releaseRestoredPluginRuleLease`.
    pub fn release_restored_plugin_rule_lease(&self, req: &PluginControlNetRuleRequest, present: bool) -> Result<()> {
        match self.plugin_rule_lease_to_release(req, present)? {
            Some(owned) => self.delete_plugin_owned_lease(PLUGIN_OWNED_RESOURCE_TYPE_RULE, &owned.resource_key),
            None => Ok(()),
        }
    }

    /// Go `pluginNeighLeaseToRelease`.
    pub fn plugin_neigh_lease_to_release(&self, req: &PluginControlNetNeighRequest, present: bool) -> Result<Option<PluginOwnedResource>> {
        let Some(db) = self.db() else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
        let owned = veer_store::plugin_owned_resource_or_nil(&db, PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR, &plugin_control_net_neigh_lease_key(req))?;
        let Some(owned) = owned.filter(|owned| owned.plugin_id == self.plugin().id()) else { return Ok(None) };
        let metadata: PluginOwnedNeighMutation = decode_metadata(&owned.metadata_json)?;
        if !plugin_owned_neigh_lease_restored(req, present, &metadata.original) {
            return Ok(None);
        }
        Ok(Some(owned))
    }

    /// Go `releaseRestoredPluginNeighLease`.
    pub fn release_restored_plugin_neigh_lease(&self, req: &PluginControlNetNeighRequest, present: bool) -> Result<()> {
        match self.plugin_neigh_lease_to_release(req, present)? {
            Some(owned) => self.delete_plugin_owned_lease(PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR, &owned.resource_key),
            None => Ok(()),
        }
    }

    /// Go `deletePluginOwnedLease`.
    pub fn delete_plugin_owned_lease(&self, resource_type: &str, key: &str) -> Result<()> {
        let Some(db) = self.db() else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
        delete_ignoring_no_rows(&db, self.plugin().id(), resource_type, key)
    }
}

/// Go `rollbackPluginLinkOperation`: restores the original values of a
/// mutation on the link it changed (not on a replacement).
pub fn rollback_plugin_link_operation(admin: &dyn PluginControlNetAdmin, info: &PluginControlNetLinkInfo, originals: &BTreeMap<String, GoValue>) -> Result<()> {
    let (current, present) = admin.link_lookup(&info.name)?;
    if !present {
        return Ok(());
    }
    if !plugin_owned_link_identity_matches(&current, info.if_index, &info.kind, &info.mac) {
        return Ok(());
    }
    let mut failures: Vec<String> = Vec::new();
    for (property, value) in originals {
        let result = json::marshal(value).map_err(|err| anyhow!("{err}")).and_then(|original| {
            restore_plugin_owned_link_mutation(
                admin,
                &PluginOwnedLinkMutation { interface: info.name.clone(), property: property.clone(), original: RawJson::new(original), ..Default::default() },
            )
        });
        if let Err(err) = result {
            failures.push(format!("{property}: {err:#}"));
        }
    }
    if !failures.is_empty() {
        return Err(anyhow!("restore link state: {}", failures.join("; ")));
    }
    Ok(())
}

// ======== views ========

/// Go `json.Unmarshal(data, &map[string]any)` into a nil map: the object,
/// or nil (null) when the data is not one.
fn decode_metadata_map(data: &str) -> GoValue {
    let mut metadata: GoMap<String, GoValue> = GoMap::nil();
    if json::unmarshal(data.as_bytes(), &mut metadata).is_err() && metadata.is_empty() {
        return GoValue::Nil;
    }
    if metadata.is_nil() {
        return GoValue::Nil;
    }
    GoValue::Object(metadata.into_map())
}

/// Go `pluginOwnedLinks`: the plugin's link claims for `net.link.owned()`.
pub fn plugin_owned_links(db: Option<&Db>, plugin_id: &str) -> Result<GoValue> {
    let Some(db) = db else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
    let items = veer_store::get_plugin_owned_resources(db, plugin_id)?;
    let mut out: Vec<GoValue> = Vec::with_capacity(items.len());
    for item in items {
        if item.resource_type != PLUGIN_OWNED_RESOURCE_TYPE_LINK {
            continue;
        }
        let metadata = decode_metadata_map(&item.metadata_json);
        let mut name = item.resource_key.clone();
        if let Some(GoValue::String(value)) = metadata.get("name") {
            if !go_trim_space(value).is_empty() {
                name = value.clone();
            }
        }
        let mut namespace = "host".to_string();
        if let Some(GoValue::String(value)) = metadata.get("namespace") {
            namespace = normalize_plugin_control_namespace(value);
        }
        out.push(GoValue::Object(BTreeMap::from([
            ("name".to_string(), GoValue::String(name)),
            ("namespace".to_string(), GoValue::String(namespace)),
            ("key".to_string(), GoValue::String(item.resource_key)),
            ("type".to_string(), GoValue::String(item.resource_type)),
            ("metadata".to_string(), metadata),
            ("created_at".to_string(), GoValue::String(item.created_at)),
            ("updated_at".to_string(), GoValue::String(item.updated_at)),
        ])));
    }
    Ok(GoValue::Array(out))
}

/// Go `pluginOwnedResourceViews`: every lease of the plugin for
/// `net.lease.list()`; metadata that is not a JSON object is an error.
pub fn plugin_owned_resource_views(db: Option<&Db>, plugin_id: &str) -> Result<GoValue> {
    let Some(db) = db else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
    let items = veer_store::get_plugin_owned_resources(db, plugin_id)?;
    let mut out: Vec<GoValue> = Vec::with_capacity(items.len());
    for item in items {
        let mut metadata: GoMap<String, GoValue> = GoMap::nil();
        json::unmarshal(item.metadata_json.as_bytes(), &mut metadata).map_err(|err| anyhow!("{err}"))?;
        let metadata = if metadata.is_nil() { GoValue::Nil } else { GoValue::Object(metadata.into_map()) };
        out.push(GoValue::Object(BTreeMap::from([
            ("type".to_string(), GoValue::String(item.resource_type)),
            ("key".to_string(), GoValue::String(item.resource_key)),
            ("metadata".to_string(), metadata),
            ("created_at".to_string(), GoValue::String(item.created_at)),
            ("updated_at".to_string(), GoValue::String(item.updated_at)),
        ])));
    }
    Ok(GoValue::Array(out))
}

/// Go `pluginOwnedResourceLeaseStatesByPlugin`: the lease summaries of the
/// runtime snapshot (`runtime.leases`).
pub fn plugin_owned_resource_lease_states_by_plugin(db: &dyn RuleStore, plugin_ids: &[String]) -> Result<BTreeMap<String, Vec<PluginResourceLeaseState>>> {
    let items_by_plugin = veer_store::get_plugin_owned_resources_by_plugin_ids(db, plugin_ids)?;
    Ok(items_by_plugin
        .into_iter()
        .map(|(plugin_id, items)| {
            let leases = items
                .into_iter()
                .map(|item| PluginResourceLeaseState { r#type: item.resource_type, key: item.resource_key, created_at: item.created_at, updated_at: item.updated_at })
                .collect();
            (plugin_id, leases)
        })
        .collect())
}

// ======== cleanup ========

/// Go `cleanupPluginOwnedLinks`.
pub fn cleanup_plugin_owned_links(db: Option<&Db>, admin: Option<&Arc<dyn PluginControlNetAdmin>>, plugin_id: &str) -> Result<()> {
    cleanup_plugin_owned_resources(db, admin, plugin_id)
}

/// Go `cleanupPluginOwnedResources`: finishes the plugin's pending net
/// transactions, then restores and forgets every lease of the plugin in
/// dependency order (TUN/TAP devices, rules and neighbours, routes,
/// addresses, masters, other link state, links by kind, namespaces). A
/// lease whose restore fails stays for a later retry and blocks the links
/// and namespace it depends on.
pub fn cleanup_plugin_owned_resources(db: Option<&Db>, admin: Option<&Arc<dyn PluginControlNetAdmin>>, plugin_id: &str) -> Result<()> {
    let (Some(db), Some(admin)) = (db, admin) else { return Ok(()) };
    if go_trim_space(plugin_id).is_empty() {
        return Ok(());
    }
    let mut failures: Vec<String> = Vec::new();
    if let Err(err) = recover_plugin_net_transactions_for_resources(Some(db), Some(admin), &[], plugin_id) {
        failures.push(format!("{err:#}"));
    }
    let mut items = veer_store::get_plugin_owned_resources(db, plugin_id)?;
    // Go sort.SliceStable.
    items.sort_by_key(plugin_owned_resource_cleanup_priority);
    let mut blocked_links: HashSet<PluginOwnedResourceRef> = HashSet::new();
    let mut blocked_namespaces: HashSet<String> = HashSet::new();
    for mut item in items {
        let item_ref = PluginOwnedResourceRef::new(&item.resource_type, &item.resource_key);
        let (dependencies, namespace, current, guard) = loop {
            let (dependencies, namespace) = plugin_owned_resource_dependencies(&item);
            let mut refs = vec![item_ref.clone()];
            refs.extend(dependencies.iter().cloned());
            let guard = lock_plugin_net_resources(Some(db), &refs);
            let current = veer_store::plugin_owned_resource_or_nil(db, &item.resource_type, &item.resource_key);
            if let Ok(Some(current)) = &current {
                if current.plugin_id == plugin_id && current.metadata_json != item.metadata_json {
                    // The same plugin may have moved this slot to another
                    // interface while cleanup waited. Acquire the updated
                    // dependency set first.
                    drop(guard);
                    item = current.clone();
                    continue;
                }
            }
            break (dependencies, namespace, current, guard);
        };
        let mut inspect_err = match current {
            Err(err) => Some(err),
            Ok(None) => {
                drop(guard);
                continue;
            }
            Ok(Some(current)) if current.plugin_id != plugin_id => {
                drop(guard);
                continue;
            }
            Ok(Some(current)) => {
                item = current;
                None
            }
        };
        if inspect_err.is_none()
            && ((item.resource_type == PLUGIN_OWNED_RESOURCE_TYPE_LINK && blocked_links.contains(&item_ref))
                || (item.resource_type == PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP
                    && blocked_links.contains(&PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_LINK, &item.resource_key)))
                || (item.resource_type == PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE && blocked_namespaces.contains(&item.resource_key)))
        {
            inspect_err = Some(anyhow!("dependent resource cleanup is still pending"));
        }
        if inspect_err.is_none() {
            inspect_err = check_pending_plugin_net_resources(Some(db), plugin_id, std::slice::from_ref(&item_ref)).err();
        }
        if inspect_err.is_none() {
            inspect_err = restore_plugin_owned_resource(admin, &item).err();
        }
        if let Some(err) = inspect_err {
            blocked_links.extend(dependencies.iter().cloned());
            blocked_namespaces.insert(namespace);
            drop(guard);
            failures.push(format!("{}: {err:#}", item.resource_key));
            continue;
        }
        if let Err(err) = delete_ignoring_no_rows(db, plugin_id, &item.resource_type, &item.resource_key) {
            blocked_links.extend(dependencies.iter().cloned());
            blocked_namespaces.insert(namespace);
            failures.push(format!("{} ledger: {err:#}", item.resource_key));
        }
        drop(guard);
    }
    if !failures.is_empty() {
        return Err(anyhow!("owned resource cleanup failed: {}", failures.join("; ")));
    }
    Ok(())
}

go_json_struct! {
    /// The interface and namespace fields of any lease's metadata (Go's
    /// anonymous struct in `pluginOwnedResourceDependencies`).
    #[derive(Debug, Clone, Default)]
    struct PluginOwnedResourceDependencyRequest ["app.request"] {
        namespace: String => "namespace",
        interface: String => "interface",
    }
}

go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct PluginOwnedResourceDependencyCurrent ["app.current"] {
        namespace: String => "namespace",
        dev: String => "dev",
        interface: String => "interface",
        iif: String => "iif",
        oif: String => "oif",
        nexthops: GoSlice<PluginControlNetRouteNexthop> => "nexthops",
    }
}

go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct PluginOwnedResourceDependencyMetadata ["app.metadata"] {
        namespace: String => "namespace",
        name: String => "name",
        interface: String => "interface",
        parent: String => "parent",
        peer: String => "peer",
        property: String => "property",
        original: RawJson => "original",
        request: PluginOwnedResourceDependencyRequest => "request",
        current: PluginOwnedResourceDependencyCurrent => "current",
    }
}

/// Go `pluginOwnedResourceDependencies`: the namespace and links a lease
/// depends on (locked with it, and blocked when its restore fails), and its
/// namespace.
pub fn plugin_owned_resource_dependencies(item: &PluginOwnedResource) -> (Vec<PluginOwnedResourceRef>, String) {
    let mut metadata = PluginOwnedResourceDependencyMetadata::default();
    if json::unmarshal(item.metadata_json.as_bytes(), &mut metadata).is_err() {
        return (Vec::new(), String::new());
    }
    let mut namespace = metadata.namespace.clone();
    if namespace.is_empty() {
        namespace = metadata.request.namespace.clone();
    }
    if namespace.is_empty() {
        namespace = metadata.current.namespace.clone();
    }
    let namespace = normalize_plugin_control_namespace(&namespace);
    let mut names: Vec<String> = vec![
        metadata.name.clone(),
        metadata.interface.clone(),
        metadata.parent.clone(),
        metadata.peer.clone(),
        metadata.request.interface.clone(),
        metadata.current.dev.clone(),
        metadata.current.interface.clone(),
        metadata.current.iif.clone(),
        metadata.current.oif.clone(),
    ];
    names.extend(metadata.current.nexthops.iter().map(|hop| hop.dev.clone()));
    if metadata.property == "master" {
        let mut master = String::new();
        if json::unmarshal(metadata.original.as_bytes(), &mut master).is_ok() {
            names.push(master);
        }
    }
    let mut refs: Vec<PluginOwnedResourceRef> = Vec::new();
    if namespace != "host" {
        refs.push(PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &namespace));
    }
    for name in names.iter().filter(|name| !name.is_empty()) {
        refs.push(PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_LINK, &plugin_control_net_scoped_resource_key(&namespace, name)));
    }
    (refs, namespace)
}

go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct PluginOwnedResourceBootGeneration ["app.generation"] {
        boot_id: String => "boot_id",
    }
}

/// Go `restorePluginOwnedResource`: undoes one lease on the device it was
/// taken on (a lease of another boot, a replaced namespace or a replaced
/// link is dropped without touching anything).
pub fn restore_plugin_owned_resource(admin: &Arc<dyn PluginControlNetAdmin>, item: &PluginOwnedResource) -> Result<()> {
    let generation: PluginOwnedResourceBootGeneration = decode_metadata(&item.metadata_json)?;
    let boot_id = plugin_ownership_boot_id();
    if !generation.boot_id.is_empty() && !boot_id.is_empty() && generation.boot_id != boot_id {
        return Ok(());
    }
    match item.resource_type.as_str() {
        PLUGIN_OWNED_RESOURCE_TYPE_LINK => {
            let metadata: PluginOwnedLinkClaim = decode_metadata(&item.metadata_json)?;
            let (Some(scoped), true) = plugin_control_net_admin_for_owned_namespace(admin, &metadata.namespace, &metadata.namespace_identity)? else {
                return Ok(());
            };
            let (current, present) = plugin_owned_link_for_restore(scoped.as_ref(), &metadata.name)?;
            if !present || !plugin_owned_link_identity_matches(&current, metadata.if_index, &metadata.kind, &metadata.mac) {
                return Ok(());
            }
            scoped.link_delete(&metadata.name)
        }
        PLUGIN_OWNED_RESOURCE_TYPE_LINK_STATE | PLUGIN_OWNED_RESOURCE_TYPE_LINK_OFFLOAD | PLUGIN_OWNED_RESOURCE_TYPE_LINK_QDISC => {
            let metadata: PluginOwnedLinkMutation = decode_metadata(&item.metadata_json)?;
            let (Some(scoped), true) = plugin_control_net_admin_for_owned_namespace(admin, &metadata.namespace, &metadata.namespace_identity)? else {
                return Ok(());
            };
            let (current, present) = plugin_owned_link_for_restore(scoped.as_ref(), &metadata.interface)?;
            if !present || !plugin_owned_link_identity_matches(&current, metadata.original_if_index, &metadata.original_kind, &metadata.original_mac) {
                return Ok(());
            }
            restore_plugin_owned_link_mutation(scoped.as_ref(), &metadata)
        }
        PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS => {
            let mut metadata: PluginOwnedAddressMutation = decode_metadata(&item.metadata_json)?;
            let (Some(scoped), true) = plugin_control_net_admin_for_owned_namespace(admin, &metadata.request.namespace, &metadata.namespace_identity)? else {
                return Ok(());
            };
            let (current, present) = plugin_owned_link_for_restore(scoped.as_ref(), &metadata.request.interface)?;
            if !present || !plugin_owned_link_identity_matches(&current, metadata.original_if_index, &metadata.original_kind, &metadata.original_mac) {
                return Ok(());
            }
            metadata.request.expected_if_index = metadata.original_if_index;
            if metadata.original_present {
                return scoped.addr_replace(&metadata.request);
            }
            scoped.addr_delete(&metadata.request)
        }
        PLUGIN_OWNED_RESOURCE_TYPE_ROUTE => {
            let metadata: PluginOwnedRouteMutation = decode_metadata(&item.metadata_json)?;
            let (Some(scoped), true) = plugin_control_net_admin_for_owned_namespace(admin, &metadata.current.namespace, &metadata.namespace_identity)? else {
                return Ok(());
            };
            restore_plugin_owned_route_mutation(scoped.as_ref(), metadata)
        }
        PLUGIN_OWNED_RESOURCE_TYPE_RULE => {
            let metadata: PluginOwnedRuleMutation = decode_metadata(&item.metadata_json)?;
            let (Some(scoped), true) = plugin_control_net_admin_for_owned_namespace(admin, &metadata.current.namespace, &metadata.namespace_identity)? else {
                return Ok(());
            };
            restore_plugin_owned_rule_mutation(scoped.as_ref(), &metadata)
        }
        PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR => {
            let metadata: PluginOwnedNeighMutation = decode_metadata(&item.metadata_json)?;
            let (Some(scoped), true) = plugin_control_net_admin_for_owned_namespace(admin, &metadata.current.namespace, &metadata.namespace_identity)? else {
                return Ok(());
            };
            restore_plugin_owned_neigh_mutation(scoped.as_ref(), metadata)
        }
        PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP => {
            let Some(provider) = admin.network_provider() else { return Err(anyhow!("TUN/TAP provider is unavailable")) };
            let metadata: PluginOwnedTunTapClaim = decode_metadata(&item.metadata_json)?;
            provider.tuntap_close(
                &item.plugin_id,
                &PluginControlNetTunTapCloseRequest { name: metadata.name, namespace: metadata.namespace, if_index: metadata.if_index },
            )
        }
        PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE => {
            let Some(provider) = admin.network_provider() else { return Err(anyhow!("network namespace provider is unavailable")) };
            let metadata: PluginOwnedNamespaceClaim = decode_metadata(&item.metadata_json)?;
            provider.namespace_delete(&metadata.name, &metadata.identity)
        }
        other => Err(anyhow!("unsupported owned resource type {}", veer_gocompat::fmt::quote(other))),
    }
}

/// Go `pluginControlNetAdminForOwnedNamespace`: the admin of `namespace`
/// while it is the one with the `expected` identity (any, when the identity
/// is unset); `(None, false)` when it is gone or replaced.
pub fn plugin_control_net_admin_for_owned_namespace(
    admin: &Arc<dyn PluginControlNetAdmin>,
    namespace: &str,
    expected: &PluginControlNetNamespaceIdentity,
) -> Result<(Option<Arc<dyn PluginControlNetAdmin>>, bool)> {
    let namespace = normalize_plugin_control_namespace(namespace);
    if namespace == "host" {
        return Ok((Some(admin.clone()), true));
    }
    let Some(provider) = admin.network_provider() else { return Err(anyhow!("network namespace provider is unavailable")) };
    let (info, present) = provider.namespace_lookup(&namespace)?;
    if !present {
        return Ok((None, false));
    }
    if (expected.device != 0 || expected.inode != 0) && !plugin_control_namespace_identity_equal(&info.identity, expected) {
        return Ok((None, false));
    }
    let scoped = plugin_control_net_admin_in_namespace(admin.clone(), &namespace)?;
    Ok((Some(scoped), true))
}

fn unmarshal_original<T: Unmarshal + Default>(original: &RawJson) -> Result<T> {
    let mut value = T::default();
    json::unmarshal(original.as_bytes(), &mut value).map_err(|err| anyhow!("{err}"))?;
    Ok(value)
}

/// Go `restorePluginOwnedLinkMutation`: sets one link property back to the
/// recorded original value.
pub fn restore_plugin_owned_link_mutation(admin: &dyn PluginControlNetAdmin, metadata: &PluginOwnedLinkMutation) -> Result<()> {
    match metadata.property.as_str() {
        "master" => {
            let master: String = unmarshal_original(&metadata.original)?;
            if master.is_empty() {
                admin.link_clear_master(&metadata.interface)?;
                return Ok(());
            }
            admin.link_set_master(&PluginControlNetMasterRequest { link: metadata.interface.clone(), master, up: false, ..Default::default() })?;
            Ok(())
        }
        "up" => admin.link_set_up(&metadata.interface, unmarshal_original(&metadata.original)?),
        "mtu" => {
            let value: i64 = unmarshal_original_as_int(&metadata.original)?;
            admin.link_set_mtu(&metadata.interface, value)
        }
        "arp" => {
            admin.link_set_arp(&metadata.interface, unmarshal_original(&metadata.original)?)?;
            Ok(())
        }
        "promiscuous" => {
            admin.link_set_promiscuous(&metadata.interface, unmarshal_original(&metadata.original)?)?;
            Ok(())
        }
        // The original is always the kernel's default root.
        "qdisc" => crate::plugin_control_net_qdisc::restore_plugin_control_net_qdisc(admin, &metadata.interface),
        "gso" => {
            let mut value: PluginControlNetGSORequest = unmarshal_original(&metadata.original)?;
            value.interface = metadata.interface.clone();
            admin.link_set_gso(&value)?;
            Ok(())
        }
        property => {
            if let Some(feature) = property.strip_prefix("offload.") {
                let value: bool = unmarshal_original(&metadata.original)?;
                return admin.link_set_offloads(&PluginControlNetOffloadRequest {
                    interface: metadata.interface.clone(),
                    features: BTreeMap::from([(feature.to_string(), value)]),
                    ..Default::default()
                });
            }
            Err(anyhow!("unsupported link mutation property {}", veer_gocompat::fmt::quote(property)))
        }
    }
}

/// Go `json.Unmarshal(original, &value int)`.
fn unmarshal_original_as_int(original: &RawJson) -> Result<i64> {
    let mut value = 0i64;
    json::unmarshal_as(original.as_bytes(), &mut value, "int").map_err(|err| anyhow!("{err}"))?;
    Ok(value)
}

/// Go `restorePluginOwnedRouteMutation`: removes the plugin's route and puts
/// the recorded originals back, unless one of the route's links was
/// replaced.
pub fn restore_plugin_owned_route_mutation(admin: &dyn PluginControlNetAdmin, mut metadata: PluginOwnedRouteMutation) -> Result<()> {
    if !metadata.link_identities.is_empty() {
        for identity in metadata.link_identities.iter() {
            let (current, present) = plugin_owned_link_for_restore(admin, &identity.dev)?;
            if !present || !plugin_owned_link_identity_matches(&current, identity.if_index, &identity.kind, &identity.mac) {
                return Ok(());
            }
        }
    } else if !metadata.current.dev.is_empty() && metadata.dev_if_index > 0 {
        let (current, present) = plugin_owned_link_for_restore(admin, &metadata.current.dev)?;
        if !present || current.if_index != metadata.dev_if_index {
            return Ok(());
        }
    }
    let mut indices: GoMap<String, i64> = GoMap::new();
    for identity in metadata.link_identities.iter() {
        indices.insert(identity.dev.clone(), identity.if_index);
    }
    metadata.current.expected_link_indices = indices;
    if metadata.current_present {
        admin.route_delete(&metadata.current)?;
    }
    let originals = plugin_net_recoverable_route_states(admin, &metadata.original)?;
    admin.route_restore(&originals)
}

/// Go `restorePluginOwnedRuleMutation`. Policy rules are keyed by selectors
/// including interface names. Unlike routes, Linux keeps these rules after
/// the interface disappears. Remove the exact owned selector but never
/// resurrect it on a replacement link.
pub fn restore_plugin_owned_rule_mutation(admin: &dyn PluginControlNetAdmin, metadata: &PluginOwnedRuleMutation) -> Result<()> {
    let changed = plugin_owned_route_links_changed(admin, &metadata.link_identities)?;
    if metadata.current_present {
        admin.rule_delete(&metadata.current)?;
    }
    if changed {
        return Ok(());
    }
    admin.rule_restore(&metadata.original)
}

/// Go `restorePluginOwnedNeighMutation`.
pub fn restore_plugin_owned_neigh_mutation(admin: &dyn PluginControlNetAdmin, mut metadata: PluginOwnedNeighMutation) -> Result<()> {
    if !metadata.link_identities.is_empty() {
        if plugin_owned_route_links_changed(admin, &metadata.link_identities)? {
            return Ok(());
        }
    } else if !metadata.current.interface.is_empty() && metadata.dev_if_index > 0 {
        let (current, present) = plugin_owned_link_for_restore(admin, &metadata.current.interface)?;
        if !present || current.if_index != metadata.dev_if_index {
            return Ok(());
        }
    }
    metadata.current.expected_if_index = metadata.dev_if_index;
    if metadata.current_present {
        admin.neigh_delete(&metadata.current)?;
    }
    admin.neigh_restore(&metadata.original)
}

/// Go `pluginOwnedRouteLinksChanged`: whether any recorded link is gone or
/// replaced.
pub fn plugin_owned_route_links_changed(admin: &dyn PluginControlNetAdmin, identities: &[PluginOwnedRouteLinkIdentity]) -> Result<bool> {
    for identity in identities {
        let (current, present) = admin.link_lookup(&identity.dev)?;
        if !present || !plugin_owned_link_identity_matches(&current, identity.if_index, &identity.kind, &identity.mac) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Go `pluginOwnedLinkForRestore`.
pub fn plugin_owned_link_for_restore(admin: &dyn PluginControlNetAdmin, name: &str) -> Result<(PluginControlNetLinkInfo, bool)> {
    admin.link_lookup(name)
}

/// Go `pluginOwnedLinkIdentityMatches`: the recorded ifindex, kind and MAC
/// (each only when both sides know it).
pub fn plugin_owned_link_identity_matches(info: &PluginControlNetLinkInfo, if_index: i64, kind: &str, mac: &str) -> bool {
    if if_index > 0 && info.if_index != if_index {
        return false;
    }
    if !kind.is_empty() && !info.kind.is_empty() && info.kind != kind {
        return false;
    }
    if !mac.is_empty() && !info.mac.is_empty() && !veer_gocompat::strings::equal_fold(&info.mac, mac) {
        return false;
    }
    true
}

/// Go `pluginOwnedLinkCleanupPriority`: links that sit on others first.
pub fn plugin_owned_link_cleanup_priority(item: &PluginOwnedResource) -> i64 {
    let mut metadata = PluginOwnedLinkClaim::default();
    let _ = json::unmarshal(item.metadata_json.as_bytes(), &mut metadata);
    match metadata.kind.as_str() {
        "macvlan" | "vlan" | "veth" => 0,
        "dummy" => 1,
        "bridge" | "vrf" => 2,
        _ => 1,
    }
}

/// Go `pluginOwnedResourceCleanupPriority`.
pub fn plugin_owned_resource_cleanup_priority(item: &PluginOwnedResource) -> i64 {
    match item.resource_type.as_str() {
        PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP => -1,
        PLUGIN_OWNED_RESOURCE_TYPE_RULE | PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR => 0,
        PLUGIN_OWNED_RESOURCE_TYPE_ROUTE => 1,
        PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS => 2,
        PLUGIN_OWNED_RESOURCE_TYPE_LINK_STATE => {
            let mut metadata = PluginOwnedLinkMutation::default();
            let _ = json::unmarshal(item.metadata_json.as_bytes(), &mut metadata);
            if metadata.property == "master" {
                3
            } else {
                4
            }
        }
        PLUGIN_OWNED_RESOURCE_TYPE_LINK_OFFLOAD | PLUGIN_OWNED_RESOURCE_TYPE_LINK_QDISC => 4,
        PLUGIN_OWNED_RESOURCE_TYPE_LINK => 10 + plugin_owned_link_cleanup_priority(item),
        PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE => 30,
        _ => 5,
    }
}

impl PluginControlManager {
    /// Go `cleanupInactivePluginOwnedResources`: the leases of every plugin
    /// no longer active are restored, by plugin id; the failures by plugin
    /// (`ownership` when the ledger cannot be read).
    pub fn cleanup_inactive_plugin_owned_resources(&self, active: &BTreeMap<String, LoadedPlugin>) -> Vec<(String, anyhow::Error)> {
        let Some(db) = self.db.as_ref() else { return Vec::new() };
        let Some(admin) = self.ext.net_admin.lock().clone() else { return Vec::new() };
        let items = match veer_store::get_plugin_owned_resources(db, "") {
            Ok(items) => items,
            Err(err) => return vec![("ownership".to_string(), err)],
        };
        let owners: BTreeSet<String> = items.into_iter().map(|item| item.plugin_id).filter(|id| !active.contains_key(id)).collect();
        let mut failures = Vec::new();
        for id in owners {
            if let Err(err) = cleanup_plugin_owned_resources(Some(db), Some(&admin), &id) {
                failures.push((id, err));
            }
        }
        failures
    }
}

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod fixture_tests;
