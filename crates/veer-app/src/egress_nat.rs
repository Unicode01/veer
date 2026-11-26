//! Port of internal/app/egress_nat.go: the egress NAT protocol masks and
//! normalizers, the interface snapshot the NATs are resolved against, the
//! parent/child scopes and protocol subsets, the local inventory the kernel
//! egress NAT leaves to the host, and the synthetic kernel rules (kernel
//! candidates) each NAT becomes.
//!
//! Go's `map[netip.Prefix]bool` of local networks keys by
//! [`KernelEgressNATLocalNetwork`] (a masked IPv4 prefix); Go's sentinel
//! `errEgressNATNoChildInterfaces` is [`EgressNATNoChildInterfaces`], found
//! with `downcast_ref` in the error chain.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::strings::{equal_fold, to_lower};
use veer_sys::goip;

use crate::config::go_trim_space;
use crate::dataplane::{normalize_kernel_transient_fallback_interface, RuleDataplanePlan, RuleDataplanePlanner, RULE_ENGINE_KERNEL, RULE_ENGINE_USERSPACE};
use crate::gosync::{Mutex, MutexGuard, RwLock};
use crate::host_network::{build_interface_info_map, load_interface_infos, InterfaceInfo};
use crate::ip_family::ipv4_bytes_to_uint32;
use crate::kernel_capacity::{effective_kernel_rules_map_limit, kernel_rules_capacity_reason};
use crate::kernel_rule_id::pending::KernelCandidateRule;
use crate::model::{EgressNAT, Rule};
use crate::procmgr::KernelCandidateOwner;

pub use pending::*;

pub const WORKER_KIND_EGRESS_NAT: &str = "egress_nat";
pub const KERNEL_MODE_EGRESS_NAT: &str = "egress_nat";
pub const KERNEL_MODE_EGRESS_NAT_PASSTHROUGH: &str = "egress_nat_passthrough";
pub const EGRESS_NAT_TYPE_SYMMETRIC: &str = "symmetric";
pub const EGRESS_NAT_TYPE_FULL_CONE: &str = "full_cone";
pub const EGRESS_NAT_REDIRECT_MODE_PREPARED_L2: &str = "prepared_l2";
pub const EGRESS_NAT_FULLY_OVERRIDDEN_REASON: &str = "all eligible child interfaces and protocols are covered by more specific egress nat rules";
/// Marks a NAT whose parent has no child interface to take over yet, such
/// as a managed bridge before its first guest: nothing to apply, which is
/// an idle state and not a failure.
pub const EGRESS_NAT_WAITING_FOR_CHILDREN_REASON: &str = "waiting for child interfaces: parent_interface has none to take over yet";

pub const PROTOCOL_MASK_TCP: i64 = 1;
pub const PROTOCOL_MASK_UDP: i64 = 2;
pub const PROTOCOL_MASK_ICMP: i64 = 4;

/// A replacement for the interface inventory (Go
/// `loadInterfaceInfosForEgressNATTests`).
pub type EgressNATInterfaceInfosLoader = Arc<dyn Fn() -> Result<Vec<InterfaceInfo>> + Send + Sync>;

static LOAD_INTERFACE_INFOS_FOR_EGRESS_NAT_TESTS: RwLock<Option<EgressNATInterfaceInfosLoader>> = RwLock::new(None);
static EGRESS_NAT_TEST_HOOK_LOCK: Mutex<()> = Mutex::new(());

/// Sets or clears (`None`) the inventory test hook; process-wide like the
/// Go variable. Tests that set it hold [`egress_nat_test_hook_guard`].
pub fn set_load_interface_infos_for_egress_nat_tests(loader: Option<EgressNATInterfaceInfosLoader>) {
    *LOAD_INTERFACE_INFOS_FOR_EGRESS_NAT_TESTS.write() = loader;
}

/// Serializes the tests that set the inventory hook (Go tests that set it
/// do not run in parallel).
pub fn egress_nat_test_hook_guard() -> MutexGuard<'static, ()> {
    EGRESS_NAT_TEST_HOOK_LOCK.lock()
}

/// Go `egressNATInterfaceSnapshot`. The error is shared so the snapshot
/// stays cloneable.
#[derive(Debug, Clone, Default)]
pub struct EgressNATInterfaceSnapshot {
    pub infos: Vec<InterfaceInfo>,
    pub iface_by_name: BTreeMap<String, InterfaceInfo>,
    pub err: Option<Arc<anyhow::Error>>,
}

/// Go `errEgressNATNoChildInterfaces`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressNATNoChildInterfaces;

impl fmt::Display for EgressNATNoChildInterfaces {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("parent_interface has no eligible child interfaces for egress nat takeover")
    }
}

impl std::error::Error for EgressNATNoChildInterfaces {}

/// Go `protocolMaskFromString`: the mask of a `+ , / |`/space separated
/// list of tcp, udp and icmp; 0 when empty or when any name is unknown.
pub fn protocol_mask_from_string(protocol: &str) -> i64 {
    let text = to_lower(go_trim_space(protocol));
    if text.is_empty() {
        return 0;
    }
    let fields: Vec<&str> = text.split(|r: char| matches!(r, '+' | ',' | '/' | '|' | ' ' | '\t' | '\n' | '\r')).filter(|f| !f.is_empty()).collect();
    if fields.is_empty() {
        return 0;
    }
    let mut mask = 0;
    for field in fields {
        match go_trim_space(field) {
            "tcp" => mask |= PROTOCOL_MASK_TCP,
            "udp" => mask |= PROTOCOL_MASK_UDP,
            "icmp" => mask |= PROTOCOL_MASK_ICMP,
            _ => return 0,
        }
    }
    mask
}

/// Go `protocolNamesFromMask`.
pub fn protocol_names_from_mask(mask: i64) -> Vec<String> {
    let mut out = Vec::with_capacity(3);
    if mask & PROTOCOL_MASK_TCP != 0 {
        out.push("tcp".to_string());
    }
    if mask & PROTOCOL_MASK_UDP != 0 {
        out.push("udp".to_string());
    }
    if mask & PROTOCOL_MASK_ICMP != 0 {
        out.push("icmp".to_string());
    }
    out
}

/// Go `canonicalProtocolString`.
pub fn canonical_protocol_string(mask: i64) -> String {
    protocol_names_from_mask(mask).join("+")
}

/// Go `normalizeEgressNATProtocol`.
pub fn normalize_egress_nat_protocol(protocol: &str) -> String {
    let mask = protocol_mask_from_string(protocol);
    if mask != 0 {
        return canonical_protocol_string(mask);
    }
    if go_trim_space(protocol).is_empty() {
        return "tcp+udp".to_string();
    }
    to_lower(go_trim_space(protocol))
}

/// Go `normalizeEgressNATType`.
pub fn normalize_egress_nat_type(nat_type: &str) -> String {
    let lowered = to_lower(go_trim_space(nat_type));
    match lowered.as_str() {
        "" | EGRESS_NAT_TYPE_SYMMETRIC => EGRESS_NAT_TYPE_SYMMETRIC.to_string(),
        EGRESS_NAT_TYPE_FULL_CONE => EGRESS_NAT_TYPE_FULL_CONE.to_string(),
        _ => lowered,
    }
}

/// Go `isValidEgressNATType`.
pub fn is_valid_egress_nat_type(nat_type: &str) -> bool {
    matches!(normalize_egress_nat_type(nat_type).as_str(), EGRESS_NAT_TYPE_SYMMETRIC | EGRESS_NAT_TYPE_FULL_CONE)
}

/// Go `normalizeEgressNATRedirectMode`.
pub fn normalize_egress_nat_redirect_mode(mode: &str) -> String {
    let lowered = to_lower(go_trim_space(mode));
    match lowered.as_str() {
        "" | "auto" => String::new(),
        EGRESS_NAT_REDIRECT_MODE_PREPARED_L2 | "raw_l2" | "vtap" => EGRESS_NAT_REDIRECT_MODE_PREPARED_L2.to_string(),
        _ => lowered,
    }
}

/// Go `isValidEgressNATRedirectMode`.
pub fn is_valid_egress_nat_redirect_mode(mode: &str) -> bool {
    matches!(normalize_egress_nat_redirect_mode(mode).as_str(), "" | EGRESS_NAT_REDIRECT_MODE_PREPARED_L2)
}

/// Go `expandEgressNATProtocols`.
pub fn expand_egress_nat_protocols(protocol: &str) -> Vec<String> {
    protocol_names_from_mask(protocol_mask_from_string(protocol))
}

/// Go `isValidEgressNATProtocol`.
pub fn is_valid_egress_nat_protocol(protocol: &str) -> bool {
    protocol_mask_from_string(protocol) != 0
}

/// Go `isKernelEgressNATRule`.
pub fn is_kernel_egress_nat_rule(rule: &Rule) -> bool {
    rule.kernel_mode == KERNEL_MODE_EGRESS_NAT
}

/// Go `isKernelEgressNATPassthroughRule`.
pub fn is_kernel_egress_nat_passthrough_rule(rule: &Rule) -> bool {
    rule.kernel_mode == KERNEL_MODE_EGRESS_NAT_PASSTHROUGH
}

/// Go `loadEgressNATInterfaceInfos`: the test hook when set, else the host
/// inventory (netlink: it blocks).
pub fn load_egress_nat_interface_infos() -> Result<Vec<InterfaceInfo>> {
    let hook = LOAD_INTERFACE_INFOS_FOR_EGRESS_NAT_TESTS.read().clone();
    match hook {
        Some(load) => load(),
        None => load_interface_infos(),
    }
}

/// Go `newEgressNATInterfaceSnapshot`: with an error, the snapshot carries
/// only the error.
pub fn new_egress_nat_interface_snapshot(infos: Vec<InterfaceInfo>, err: Option<Arc<anyhow::Error>>) -> EgressNATInterfaceSnapshot {
    if err.is_some() {
        return EgressNATInterfaceSnapshot { err, ..Default::default() };
    }
    let iface_by_name = build_interface_info_map(&infos);
    EgressNATInterfaceSnapshot { infos, iface_by_name, err: None }
}

/// Go `loadEgressNATInterfaceSnapshot` (blocks).
pub fn load_egress_nat_interface_snapshot() -> EgressNATInterfaceSnapshot {
    match load_egress_nat_interface_infos() {
        Ok(infos) => new_egress_nat_interface_snapshot(infos, None),
        Err(err) => new_egress_nat_interface_snapshot(Vec::new(), Some(Arc::new(err))),
    }
}

/// Go `normalizeEgressNATScope`: a parent naming a single target that has
/// a parent itself becomes that parent with the target as child.
pub fn normalize_egress_nat_scope(mut item: EgressNAT, iface_by_name: &BTreeMap<String, InterfaceInfo>) -> EgressNAT {
    item.parent_interface = go_trim_space(&item.parent_interface).to_string();
    item.child_interface = go_trim_space(&item.child_interface).to_string();
    if !item.child_interface.is_empty() {
        return item;
    }
    let Some(info) = iface_by_name.get(&item.parent_interface) else {
        return item;
    };
    if !is_egress_nat_single_target_interface(info) || go_trim_space(&info.parent).is_empty() {
        return item;
    }
    item.parent_interface = go_trim_space(&info.parent).to_string();
    item.child_interface = go_trim_space(&info.name).to_string();
    item
}

/// Go `normalizeEgressNATItems`.
pub fn normalize_egress_nat_items(items: &[EgressNAT], infos: &[InterfaceInfo]) -> Vec<EgressNAT> {
    if items.is_empty() {
        return Vec::new();
    }
    let iface_by_name = build_interface_info_map(infos);
    items.iter().map(|item| normalize_egress_nat_scope(item.clone(), &iface_by_name)).collect()
}

/// Go `normalizeEgressNATItemsWithSnapshot`: unchanged when the snapshot
/// failed.
pub fn normalize_egress_nat_items_with_snapshot(items: Vec<EgressNAT>, snapshot: &EgressNATInterfaceSnapshot) -> Vec<EgressNAT> {
    if snapshot.err.is_some() {
        return items;
    }
    normalize_egress_nat_items(&items, &snapshot.infos)
}

/// Go `compileEgressNATSubsets`: each parent-scope NAT records the
/// protocols its enabled children override (`subset_overrides`). Child
/// overrides are compiled before retained/retry owners are filtered: an
/// enabled child reserves its protocols even when its interface or exit is
/// missing, so a failed selected exit never falls back to the parent's.
pub fn compile_egress_nat_subsets(items: Vec<EgressNAT>, snapshot: &EgressNATInterfaceSnapshot) -> Vec<EgressNAT> {
    let items = normalize_egress_nat_items_with_snapshot(items, snapshot);
    if items.is_empty() {
        return items;
    }
    let mut by_parent: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    for item in &items {
        if !item.enabled || item.child_interface.is_empty() {
            continue;
        }
        *by_parent.entry(item.parent_interface.clone()).or_default().entry(item.child_interface.clone()).or_default() |=
            protocol_mask_from_string(&normalize_egress_nat_protocol(&item.protocol));
    }
    let mut out = items.clone();
    for (i, item) in items.iter().enumerate() {
        if !item.child_interface.is_empty() {
            out[i].subset_overrides = Default::default();
            continue;
        }
        // Keep a projection made from the complete plan when this call only
        // gets the owners left after transient retention or retry filtering.
        let children = by_parent.get(&item.parent_interface);
        if item.subset_overrides.is_empty() && children.map_or(true, BTreeMap::is_empty) {
            continue;
        }
        let mut overrides: BTreeMap<String, i64> = item.subset_overrides.iter().map(|(k, v)| (k.clone(), *v)).collect();
        for (name, mask) in children.into_iter().flatten() {
            *overrides.entry(name.clone()).or_default() |= mask;
        }
        out[i].subset_overrides = overrides.into();
    }
    out
}

/// Go `egressNATTargetProtocolMask`.
pub fn egress_nat_target_protocol_mask(item: &EgressNAT, target: &str) -> i64 {
    protocol_mask_from_string(&normalize_egress_nat_protocol(&item.protocol)) & !item.subset_overrides.get(target).copied().unwrap_or(0)
}

/// Go `egressNATTargetProtocolEnabled`.
pub fn egress_nat_target_protocol_enabled(item: &EgressNAT, target: &str, protocol: &str) -> bool {
    egress_nat_target_protocol_mask(item, target) & protocol_mask_from_string(protocol) != 0
}

/// Go `normalizeEgressNATItemsWithCurrentInterfaces` (blocks).
pub fn normalize_egress_nat_items_with_current_interfaces(items: Vec<EgressNAT>) -> Vec<EgressNAT> {
    normalize_egress_nat_items_with_snapshot(items, &load_egress_nat_interface_snapshot())
}

/// Go `egressNATUsesSingleTargetParent`.
pub fn egress_nat_uses_single_target_parent(item: &EgressNAT, iface_by_name: &BTreeMap<String, InterfaceInfo>) -> bool {
    if !go_trim_space(&item.child_interface).is_empty() {
        return false;
    }
    iface_by_name.get(go_trim_space(&item.parent_interface)).is_some_and(is_egress_nat_single_target_interface)
}

/// Go `collectDynamicEgressNATParents` (blocks).
pub fn collect_dynamic_egress_nat_parents(items: &[EgressNAT]) -> BTreeSet<String> {
    collect_dynamic_egress_nat_parents_with_snapshot(items, &load_egress_nat_interface_snapshot())
}

/// Go `collectDynamicEgressNATParentsWithSnapshot`: the (normalized,
/// lower-cased) parents of the enabled NATs.
pub fn collect_dynamic_egress_nat_parents_with_snapshot(items: &[EgressNAT], snapshot: &EgressNATInterfaceSnapshot) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for item in items {
        if !item.enabled {
            continue;
        }
        let parent = if snapshot.err.is_none() {
            normalize_egress_nat_scope(item.clone(), &snapshot.iface_by_name).parent_interface
        } else {
            item.parent_interface.clone()
        };
        let parent = normalize_kernel_transient_fallback_interface(&parent);
        if !parent.is_empty() {
            out.insert(parent);
        }
    }
    out
}

/// Go `isEgressNATAttachableChild`. A physical device enslaved to a bridge
/// is a valid ingress target; the single-target check treats devices with
/// a parent as bridge scopes, so it runs on a copy without the parent.
pub fn is_egress_nat_attachable_child(info: &InterfaceInfo) -> bool {
    if go_trim_space(&info.parent).is_empty() {
        return false;
    }
    let mut info = info.clone();
    info.parent = String::new();
    is_egress_nat_single_target_interface(&info)
}

/// Go `isEgressNATSingleTargetInterface`.
pub fn is_egress_nat_single_target_interface(info: &InterfaceInfo) -> bool {
    let name = go_trim_space(&info.name);
    if name.is_empty() {
        return false;
    }
    match to_lower(go_trim_space(&info.kind)).as_str() {
        "bridge" => false,
        "device" => !equal_fold(name, "lo") && go_trim_space(&info.parent).is_empty(),
        _ => true,
    }
}

/// Go `resolveEgressNATTargetInterfaces`: the interfaces the NAT takes
/// over, sorted by name.
pub fn resolve_egress_nat_target_interfaces(item: &EgressNAT, infos: &[InterfaceInfo]) -> Result<Vec<InterfaceInfo>> {
    let iface_by_name = build_interface_info_map(infos);
    let item = normalize_egress_nat_scope(item.clone(), &iface_by_name);
    let parent_name = go_trim_space(&item.parent_interface);
    if parent_name.is_empty() {
        return Err(anyhow!("parent_interface is required"));
    }
    let Some(parent_info) = iface_by_name.get(parent_name) else {
        return Err(anyhow!("parent_interface does not exist on this host"));
    };
    let child_name = go_trim_space(&item.child_interface);
    if !child_name.is_empty() {
        let Some(child_info) = iface_by_name.get(child_name) else {
            return Err(anyhow!("child_interface does not exist on this host"));
        };
        if go_trim_space(&child_info.parent) != parent_name {
            return Err(anyhow!("child_interface is not attached to the selected parent_interface"));
        }
        return Ok(vec![child_info.clone()]);
    }
    if is_egress_nat_single_target_interface(parent_info) {
        return Ok(vec![parent_info.clone()]);
    }
    let out_name = go_trim_space(&item.out_interface);
    let mut targets: Vec<InterfaceInfo> = infos
        .iter()
        .filter(|info| go_trim_space(&info.parent) == parent_name && is_egress_nat_attachable_child(info))
        .filter(|info| out_name.is_empty() || !equal_fold(go_trim_space(&info.name), out_name))
        .cloned()
        .collect();
    targets.sort_by(|a, b| a.name.cmp(&b.name));
    if targets.is_empty() {
        return Err(anyhow::Error::new(EgressNATNoChildInterfaces));
    }
    Ok(targets)
}

/// Go `listEgressNATBypassIPv4s`: the host's IPv4 addresses (no loopback
/// or unspecified), deduplicated and sorted.
pub fn list_egress_nat_bypass_ipv4s(infos: &[InterfaceInfo]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for info in infos {
        for addr in info.addrs.iter() {
            let Some(ip4) = goip::parse_ip(go_trim_space(addr)).as_ref().and_then(goip::to4) else {
                continue;
            };
            if ip4.is_loopback() || ip4.is_unspecified() {
                continue;
            }
            seen.insert(ip4.to_string());
        }
    }
    // Go sorts the strings; a BTreeSet of strings iterates in that order.
    seen.into_iter().collect()
}

/// Go `parseEgressNATIPv4Uint32`.
pub fn parse_egress_nat_ipv4_uint32(text: &str) -> Result<u32> {
    let ip = goip::parse_ip(go_trim_space(text));
    match ip.as_ref().and_then(goip::to4) {
        Some(v4) => Ok(ipv4_bytes_to_uint32(Some(&IpAddr::V4(v4)))),
        None => Err(anyhow!("invalid IPv4 address")),
    }
}

/// A key of [`KernelEgressNATLocalInventory::networks`]: Go's masked IPv4
/// `netip.Prefix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelEgressNATLocalNetwork {
    pub addr: Ipv4Addr,
    pub bits: u8,
}

impl KernelEgressNATLocalNetwork {
    /// Go `netip.ParsePrefix(text).Masked()` of an IPv4 prefix; `None` for
    /// anything else (IPv6, bad syntax).
    pub fn parse_ipv4(text: &str) -> Option<KernelEgressNATLocalNetwork> {
        let (addr, bits) = text.split_once('/')?;
        let addr: Ipv4Addr = addr.parse().ok()?;
        // netip rejects signs and leading zeros in the length.
        if bits.is_empty() || !bits.bytes().all(|b| b.is_ascii_digit()) || (bits.len() > 1 && bits.starts_with('0')) {
            return None;
        }
        let bits: u8 = bits.parse().ok()?;
        if bits > 32 {
            return None;
        }
        let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits as u32) };
        Some(KernelEgressNATLocalNetwork { addr: Ipv4Addr::from(u32::from(addr) & mask), bits })
    }
}

impl fmt::Display for KernelEgressNATLocalNetwork {
    /// Go `netip.Prefix.String()`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

/// Go `kernelEgressNATLocalInventory`: what the kernel egress NAT leaves to
/// the host: packets for its own addresses (`addrs`, host-order values of
/// [`parse_egress_nat_ipv4_uint32`]), and packets for the networks directly
/// connected to its interfaces (`networks`: true where the kernel routes
/// them untranslated, false for the networks of egress NAT uplinks). The
/// most specific network wins, so an uplink's network inside a larger LAN
/// network is still translated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelEgressNATLocalInventory {
    pub addrs: BTreeMap<u32, u8>,
    pub networks: BTreeMap<KernelEgressNATLocalNetwork, bool>,
}

impl KernelEgressNATLocalInventory {
    /// Go `empty`.
    pub fn empty(&self) -> bool {
        self.addrs.is_empty() && self.networks.is_empty()
    }
}

/// The inventory as kernel_local_nets_linux.rs writes it to the maps: the
/// addresses, and the networks keyed by its `KernelLocalNetPrefix` (Go
/// reads `inv.Addrs`/`inv.Networks` directly).
#[cfg(target_os = "linux")]
pub fn kernel_egress_nat_local_inventory_parts(
    inv: &KernelEgressNATLocalInventory,
) -> (BTreeMap<u32, u8>, BTreeMap<crate::kernel_local_nets_linux::KernelLocalNetPrefix, bool>) {
    let networks = inv
        .networks
        .iter()
        .map(|(prefix, routed)| (crate::kernel_local_nets_linux::KernelLocalNetPrefix::new(IpAddr::V4(prefix.addr), prefix.bits), *routed))
        .collect();
    (inv.addrs.clone(), networks)
}

/// Go `buildKernelEgressNATLocalInventory` (blocks).
pub fn build_kernel_egress_nat_local_inventory(rules: &[Rule]) -> Result<KernelEgressNATLocalInventory> {
    build_kernel_egress_nat_local_inventory_with_snapshot(rules, &load_egress_nat_interface_snapshot())
}

/// Go `buildKernelEgressNATLocalInventoryWithSnapshot`.
pub fn build_kernel_egress_nat_local_inventory_with_snapshot(rules: &[Rule], snapshot: &EgressNATInterfaceSnapshot) -> Result<KernelEgressNATLocalInventory> {
    let uplinks: BTreeSet<String> = rules.iter().filter(|rule| is_kernel_egress_nat_rule(rule)).map(|rule| go_trim_space(&rule.out_interface).to_string()).collect();
    if uplinks.is_empty() {
        return Ok(KernelEgressNATLocalInventory::default());
    }
    if let Some(err) = &snapshot.err {
        return Err(anyhow!("{err:#}"));
    }
    let addresses = list_egress_nat_bypass_ipv4s(&snapshot.infos);
    let mut inv = KernelEgressNATLocalInventory { addrs: BTreeMap::new(), networks: list_egress_nat_local_networks(&snapshot.infos, &uplinks) };
    for addr in addresses {
        let value = parse_egress_nat_ipv4_uint32(&addr).map_err(|err| anyhow!("parse local IPv4 {}: {err:#}", veer_gocompat::fmt::quote(&addr)))?;
        inv.addrs.insert(value, 1);
    }
    Ok(inv)
}

/// Go `listEgressNATLocalNetworks`: each IPv4 network directly connected
/// to an interface, mapped to whether egress NAT leaves it to the kernel:
/// true unless the interface is an egress NAT uplink, or the bridge or
/// parent link of one (an uplink may be a port or VLAN of the device
/// holding the address). A network on both kinds of interface stays
/// translated. Host routes (/32) and loopback networks are left out.
pub fn list_egress_nat_local_networks(infos: &[InterfaceInfo], uplinks: &BTreeSet<String>) -> BTreeMap<KernelEgressNATLocalNetwork, bool> {
    let mut is_uplink: BTreeSet<String> = BTreeSet::new();
    for info in infos {
        if !uplinks.contains(&info.name) {
            continue;
        }
        is_uplink.insert(info.name.clone());
        let parent = go_trim_space(&info.parent);
        if !parent.is_empty() {
            is_uplink.insert(parent.to_string());
        }
    }
    let mut out = BTreeMap::new();
    for info in infos {
        for text in info.i_pv4_networks.iter() {
            let Some(prefix) = KernelEgressNATLocalNetwork::parse_ipv4(go_trim_space(text)) else {
                continue;
            };
            if prefix.bits >= 32 || prefix.addr.is_loopback() {
                continue;
            }
            let mut routed = !is_uplink.contains(&info.name);
            if let Some(current) = out.get(&prefix) {
                routed = routed && *current;
            }
            out.insert(prefix, routed);
        }
    }
    out
}

/// Go `buildEgressNATSyntheticRule`.
pub fn build_egress_nat_synthetic_rule(item: &EgressNAT, child_interface: &str, id: i64, proto: &str) -> Rule {
    Rule {
        id,
        in_interface: go_trim_space(child_interface).to_string(),
        in_ip: "0.0.0.0".into(),
        in_port: 0,
        out_interface: item.out_interface.clone(),
        out_ip: "0.0.0.0".into(),
        out_source_ip: item.out_source_ip.clone(),
        out_port: 0,
        protocol: proto.to_string(),
        enabled: item.enabled,
        transparent: false,
        engine_preference: RULE_ENGINE_KERNEL.into(),
        kernel_mode: KERNEL_MODE_EGRESS_NAT.into(),
        kernel_nat_type: normalize_egress_nat_type(&item.nat_type),
        kernel_redirect_mode: normalize_egress_nat_redirect_mode(&item.redirect_mode),
        ..Default::default()
    }
}

/// Go `activeOwnerRulesMatchEgressNAT`: whether the kernel rules a NAT
/// owns now are exactly the ones it would get (every target and protocol
/// its subsets leave it, nothing else).
pub fn active_owner_rules_match_egress_nat(items: &[Rule], item: &EgressNAT) -> bool {
    let variants = expand_egress_nat_protocols(&item.protocol);
    if !item.enabled || items.is_empty() || variants.is_empty() {
        return false;
    }
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut protocols_by_target: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let out_interface = go_trim_space(&item.out_interface);
    let out_source_ip = go_trim_space(&item.out_source_ip);
    let nat_type = normalize_egress_nat_type(&item.nat_type);
    let redirect_mode = normalize_egress_nat_redirect_mode(&item.redirect_mode);
    for rule in items {
        if !variants.contains(&rule.protocol) || go_trim_space(&rule.in_interface).is_empty() {
            return false;
        }
        if !egress_nat_target_protocol_enabled(item, &rule.in_interface, &rule.protocol) {
            return false;
        }
        if rule.in_ip != "0.0.0.0"
            || rule.in_port != 0
            || rule.out_interface != out_interface
            || rule.out_ip != "0.0.0.0"
            || rule.out_source_ip != out_source_ip
            || rule.out_port != 0
            || rule.transparent
            || rule.kernel_mode != KERNEL_MODE_EGRESS_NAT
            || rule.kernel_nat_type != nat_type
            || rule.kernel_redirect_mode != redirect_mode
        {
            return false;
        }
        let target = go_trim_space(&rule.in_interface).to_string();
        if !seen.insert((target.clone(), rule.protocol.clone())) {
            return false;
        }
        protocols_by_target.entry(target).or_default().insert(rule.protocol.clone());
    }
    protocols_by_target.iter().all(|(target, protocols)| {
        let mask = protocols.iter().fold(0, |mask, protocol| mask | protocol_mask_from_string(protocol));
        mask == egress_nat_target_protocol_mask(item, target)
    })
}

/// Go `buildEgressNATKernelCandidates` (blocks: reads the inventory).
pub fn build_egress_nat_kernel_candidates(
    items: &[EgressNAT],
    planner: &RuleDataplanePlanner,
    configured_kernel_rules_map_limit: i64,
    reserved_kernel_entries: i64,
    next_synthetic_id: &mut i64,
) -> (Vec<KernelCandidateRule>, BTreeMap<i64, RuleDataplanePlan>) {
    build_egress_nat_kernel_candidates_with_snapshot(
        items,
        planner,
        configured_kernel_rules_map_limit,
        reserved_kernel_entries,
        next_synthetic_id,
        &load_egress_nat_interface_snapshot(),
    )
}

/// Go `enabledEgressNATIDs`.
pub fn enabled_egress_nat_ids(items: &[EgressNAT]) -> BTreeMap<i64, bool> {
    items.iter().filter(|item| item.enabled).map(|item| (item.id, true)).collect()
}

fn userspace_plan(reason: String) -> RuleDataplanePlan {
    RuleDataplanePlan { preferred_engine: RULE_ENGINE_KERNEL.into(), effective_engine: RULE_ENGINE_USERSPACE.into(), fallback_reason: reason, ..Default::default() }
}

fn idle_kernel_plan(reason: &str) -> RuleDataplanePlan {
    RuleDataplanePlan {
        preferred_engine: RULE_ENGINE_KERNEL.into(),
        effective_engine: RULE_ENGINE_KERNEL.into(),
        kernel_eligible: true,
        kernel_reason: reason.to_string(),
        ..Default::default()
    }
}

/// Go `buildEgressNATKernelCandidatesWithSnapshot`: the synthetic kernel
/// rules (one per target interface and protocol the NAT's subsets leave
/// it) and each NAT's plan. A NAT whose rules cannot all go to the kernel
/// keeps its rules as drop guards while the kernel is available (its
/// configured exit must not fall back to the host's default route); one
/// that does not fit the rules map falls back to user space.
pub fn build_egress_nat_kernel_candidates_with_snapshot(
    items: &[EgressNAT],
    planner: &RuleDataplanePlanner,
    configured_kernel_rules_map_limit: i64,
    reserved_kernel_entries: i64,
    next_synthetic_id: &mut i64,
    snapshot: &EgressNATInterfaceSnapshot,
) -> (Vec<KernelCandidateRule>, BTreeMap<i64, RuleDataplanePlan>) {
    let items = compile_egress_nat_subsets(items.to_vec(), snapshot);
    let mut plans = BTreeMap::new();
    let mut candidates: Vec<KernelCandidateRule> = Vec::with_capacity(items.len() * 2);
    let mut reserved_kernel_entries = reserved_kernel_entries;

    for item in &items {
        let owner = KernelCandidateOwner { kind: WORKER_KIND_EGRESS_NAT.into(), id: item.id };
        let protocols = expand_egress_nat_protocols(&item.protocol);
        if protocols.is_empty() {
            plans.insert(item.id, userspace_plan("protocol must include one or more of tcp, udp, icmp".into()));
            continue;
        }
        let mut acc = new_kernel_owner_plan_accumulator(RULE_ENGINE_KERNEL);
        if let Some(err) = &snapshot.err {
            plans.insert(item.id, userspace_plan(format!("{err:#}")));
            continue;
        }
        let target_infos = match resolve_egress_nat_target_interfaces(item, &snapshot.infos) {
            Ok(targets) => targets,
            Err(err) if item.enabled && err.downcast_ref::<EgressNATNoChildInterfaces>().is_some() => {
                plans.insert(item.id, idle_kernel_plan(EGRESS_NAT_WAITING_FOR_CHILDREN_REASON));
                continue;
            }
            Err(err) => {
                plans.insert(item.id, userspace_plan(format!("{err:#}")));
                continue;
            }
        };

        if item.enabled {
            candidates.reserve(target_infos.len() * protocols.len());
        }
        let candidate_start = candidates.len();
        let mut selected_protocols = 0;
        for target in &target_infos {
            for proto in &protocols {
                if !egress_nat_target_protocol_enabled(item, &target.name, proto) {
                    continue;
                }
                selected_protocols += 1;
                let id = match allocate_synthetic_kernel_rule_id(next_synthetic_id) {
                    Ok(id) => id,
                    Err(err) => {
                        acc.add(&userspace_plan(format!("{err:#}")));
                        continue;
                    }
                };
                let mut rule = build_egress_nat_synthetic_rule(item, &target.name, id, proto);
                annotate_kernel_candidate_rule(&mut rule, &owner);
                acc.add(&planner.plan_with_preferred_and_kernel_reason(&rule, RULE_ENGINE_KERNEL, ""));
                if item.enabled {
                    candidates.push(KernelCandidateRule { owner: owner.clone(), rule });
                }
            }
        }
        if selected_protocols == 0 && item.enabled {
            plans.insert(item.id, idle_kernel_plan(EGRESS_NAT_FULLY_OVERRIDDEN_REASON));
            continue;
        }

        let mut plan = acc.result();
        // An unavailable configured exit must not fall through to the host's
        // default route. Manual NATs do not carry a plugin redirect mode, so
        // every enabled NAT keeps its ingress/protocol selectors as drop
        // guards.
        if item.enabled && !plan.kernel_eligible && planner.kernel_available {
            for candidate in &mut candidates[candidate_start..] {
                candidate.rule.kernel_unavailable = true;
            }
            plan.effective_engine = RULE_ENGINE_KERNEL.into();
        }
        if item.enabled && plan.effective_engine == RULE_ENGINE_KERNEL {
            let needed_entries = (candidates.len() - candidate_start) as i64;
            let requested_entries = reserved_kernel_entries + needed_entries;
            if requested_entries > effective_kernel_rules_map_limit(configured_kernel_rules_map_limit, requested_entries) {
                plan.effective_engine = RULE_ENGINE_USERSPACE.into();
                if plan.fallback_reason.is_empty() {
                    plan.fallback_reason = kernel_rules_capacity_reason(configured_kernel_rules_map_limit, requested_entries);
                }
            } else {
                reserved_kernel_entries += needed_entries;
                plans.insert(item.id, plan);
                continue;
            }
        }
        candidates.truncate(candidate_start);
        plans.insert(item.id, plan);
    }
    (candidates, plans)
}

/// Items of other groups' files this module uses.
pub mod pending {
    use anyhow::{anyhow, Result};

    use crate::dataplane::{RuleDataplanePlan, RULE_ENGINE_KERNEL, RULE_ENGINE_USERSPACE};
    use crate::model::Rule;
    use crate::procmgr::KernelCandidateOwner;

    /// RIIR-NEEDS(3d-1): procmgr.go `allocateSyntheticKernelRuleID`
    /// (faithful).
    pub fn allocate_synthetic_kernel_rule_id(next_id: &mut i64) -> Result<i64> {
        let limit = u32::MAX as i64;
        if *next_id <= 0 {
            *next_id = 1;
        }
        if *next_id > limit {
            return Err(anyhow!("kernel dataplane synthetic rule ids exhausted uint32 range"));
        }
        let id = *next_id;
        *next_id += 1;
        Ok(id)
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `annotateKernelCandidateRule`
    /// (faithful).
    pub fn annotate_kernel_candidate_rule(rule: &mut Rule, owner: &KernelCandidateOwner) {
        rule.kernel_log_kind = owner.kind.clone();
        rule.kernel_log_owner_id = owner.id;
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `kernelOwnerPlanAccumulator`
    /// (faithful): one owner's plan from the plans of its kernel entries.
    #[derive(Debug, Clone, Default)]
    pub struct KernelOwnerPlanAccumulator {
        pub plan: RuleDataplanePlan,
        pub initialized: bool,
        pub all_kernel: bool,
        pub all_eligible: bool,
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `newKernelOwnerPlanAccumulator`
    /// (faithful).
    pub fn new_kernel_owner_plan_accumulator(preferred: &str) -> KernelOwnerPlanAccumulator {
        KernelOwnerPlanAccumulator {
            plan: RuleDataplanePlan { preferred_engine: preferred.to_string(), effective_engine: RULE_ENGINE_USERSPACE.into(), ..Default::default() },
            initialized: false,
            all_kernel: true,
            all_eligible: true,
        }
    }

    impl KernelOwnerPlanAccumulator {
        /// Go `Add` (faithful).
        pub fn add(&mut self, item: &RuleDataplanePlan) {
            self.initialized = true;
            if self.plan.addr_refresh.out_interface.is_empty() && !item.addr_refresh.out_interface.is_empty() {
                self.plan.addr_refresh = item.addr_refresh.clone();
            }
            if !item.kernel_eligible {
                self.all_eligible = false;
                if self.plan.kernel_reason.is_empty() {
                    self.plan.kernel_reason = item.kernel_reason.clone();
                }
            }
            if item.effective_engine != RULE_ENGINE_KERNEL {
                self.all_kernel = false;
                if self.plan.fallback_reason.is_empty() && !item.fallback_reason.is_empty() {
                    self.plan.fallback_reason = item.fallback_reason.clone();
                    self.plan.transient_fallback = item.transient_fallback.clone();
                }
            }
        }

        /// Go `Result` (faithful).
        pub fn result(&self) -> RuleDataplanePlan {
            let mut plan = self.plan.clone();
            if !self.initialized {
                return plan;
            }
            plan.kernel_eligible = self.all_eligible;
            if self.all_kernel {
                plan.effective_engine = RULE_ENGINE_KERNEL.into();
            }
            plan
        }
    }
}

#[cfg(test)]
mod tests;
