//! Port of internal/app/managed_network_runtime.go: the managed network
//! runtime adapter over veer-managednet's IPv4 runtime, and the compiler
//! that turns managed networks into IPv6 assignments (one per guest-facing
//! child of the bridge) and automatic egress NATs.
//!
//! Go's `*net.IPNet` is `veer_sys::goip::IpNet`; Go's
//! `map[string]struct{}` is a `BTreeSet`. The allocation seed and the
//! synthetic IDs are FNV-1a 64 of Go's bytes, so guests keep their IPv6
//! addresses across the rewrite.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Result;
use veer_gocompat::hash::Fnv64a;
use veer_gocompat::strings::{equal_fold, to_lower};
use veer_managednet::{IPv4Runtime, IPv6PrefixIndex, Runtime as _};
use veer_sys::goip::IpNet;

use crate::config::go_trim_space;
use crate::egress_nat::{
    is_egress_nat_attachable_child, normalize_egress_nat_protocol, normalize_egress_nat_scope, EGRESS_NAT_TYPE_SYMMETRIC,
};
use crate::host_network::{build_interface_info_map, HostNetworkInterface, InterfaceInfo};
use crate::ipv6_assignment::{hydrate_ipv6_assignment_compatibility_fields, normalize_ipv6_prefix, select_current_ipv6_parent_prefix};
use crate::model::{EgressNAT, IPv6Assignment, ManagedNetwork, ManagedNetworkReservation};

pub use pending::*;

pub type ManagedNetworkRuntimeStatus = veer_managednet::RuntimeStatus;
pub type ManagedNetworkIPv4AddressSpec = veer_managednet::IPv4AddressSpec;
pub type ManagedNetworkDHCPv4Config = veer_managednet::DHCPv4Config;
pub type ManagedNetworkInterfaceSpec = veer_managednet::InterfaceSpec;
pub type ManagedNetworkDHCPv4RuntimeState = veer_managednet::DHCPv4RuntimeState;
pub type ManagedNetworkIPv4Plan = veer_managednet::IPv4Plan;
pub use veer_managednet::NetOps as ManagedNetworkNetOps;

/// Go `managedNetworkRuntime`. The calls block (netlink, sysctls, DHCPv4
/// servers).
pub trait ManagedNetworkRuntime: Send + Sync {
    fn reconcile(&self, items: &[ManagedNetwork], reservations: &[ManagedNetworkReservation]) -> Result<()>;
    fn snapshot_status(&self) -> BTreeMap<i64, ManagedNetworkRuntimeStatus>;
    fn close(&self) -> Result<()>;
}

/// Go `managedNetworkRuntimeAdapter`.
pub struct ManagedNetworkRuntimeAdapter {
    pub inner: Option<IPv4Runtime>,
}

/// Go `newManagedIPv4NetworkRuntime`: the IPv4 runtime with the hot-restart
/// preserve check.
pub fn new_managed_ipv4_network_runtime(ops: Option<Arc<dyn ManagedNetworkNetOps>>) -> ManagedNetworkRuntimeAdapter {
    ManagedNetworkRuntimeAdapter { inner: IPv4Runtime::new(ops, Some(Box::new(managed_network_preserve_state_on_close))) }
}

impl ManagedNetworkRuntime for ManagedNetworkRuntimeAdapter {
    fn reconcile(&self, items: &[ManagedNetwork], reservations: &[ManagedNetworkReservation]) -> Result<()> {
        match &self.inner {
            Some(inner) => inner.reconcile(&to_managednet_managed_networks(items), &to_managednet_managed_network_reservations(reservations)),
            None => Ok(()),
        }
    }

    fn snapshot_status(&self) -> BTreeMap<i64, ManagedNetworkRuntimeStatus> {
        match &self.inner {
            Some(inner) => inner.snapshot_status().into_iter().collect(),
            None => BTreeMap::new(),
        }
    }

    fn close(&self) -> Result<()> {
        match &self.inner {
            Some(inner) => inner.close(),
            None => Ok(()),
        }
    }
}

/// Go `managedNetworkPreserveStateOnClose` (managed_network_runtime_linux.go,
/// kernel_runtime_other.go).
#[cfg(target_os = "linux")]
pub use crate::managed_network_runtime_linux::managed_network_preserve_state_on_close;
#[cfg(not(target_os = "linux"))]
pub use crate::kernel_runtime::managed_network_preserve_state_on_close;

/// Go `buildManagedNetworkIPv4Plan`.
pub fn build_managed_network_ipv4_plan(item: &ManagedNetwork, reservations: &[ManagedNetworkReservation]) -> Result<ManagedNetworkIPv4Plan> {
    veer_managednet::build_ipv4_plan(&to_managednet_managed_network(item), &to_managednet_managed_network_reservations(reservations))
}

/// Go `normalizeManagedNetworkIPv4CIDR`.
pub fn normalize_managed_network_ipv4_cidr(value: &str) -> Result<(String, String, IpNet)> {
    veer_managednet::normalize_ipv4_cidr(value)
}

/// Go `normalizeManagedNetworkIPv4Gateway`.
pub fn normalize_managed_network_ipv4_gateway(value: &str, server_ip: &str) -> Result<String> {
    veer_managednet::normalize_ipv4_gateway(value, server_ip)
}

/// Go `normalizeManagedNetworkIPv4Literal`.
pub fn normalize_managed_network_ipv4_literal(value: &str) -> Result<String> {
    veer_managednet::normalize_ipv4_literal(value)
}

/// Go `isManagedNetworkIPv4ReservedHost`.
pub fn is_managed_network_ipv4_reserved_host(ip: Option<&IpAddr>, subnet: &IpNet) -> bool {
    veer_managednet::is_reserved_ipv4_host(ip, subnet)
}

/// Go `toManagednetManagedNetwork` (the runtime's conversion: it carries
/// `skipIPv4AddressManagement`).
pub fn to_managednet_managed_network(item: &ManagedNetwork) -> veer_managednet::ManagedNetwork {
    let mut out = crate::managed_network_support::to_managed_net_managed_network(item);
    out.skip_ipv4_address_management = item.skip_i_pv4_address_management;
    out
}

/// Go `toManagednetManagedNetworks`.
pub fn to_managednet_managed_networks(items: &[ManagedNetwork]) -> Vec<veer_managednet::ManagedNetwork> {
    items.iter().map(to_managednet_managed_network).collect()
}

/// Go `toManagednetManagedNetworkReservations`.
pub fn to_managednet_managed_network_reservations(items: &[ManagedNetworkReservation]) -> Vec<veer_managednet::ManagedNetworkReservation> {
    crate::managed_network_support::to_managed_net_managed_network_reservations(items)
}

/// Go `managedNetworkRuntimeCompilation`.
#[derive(Debug, Clone, Default)]
pub struct ManagedNetworkRuntimeCompilation {
    pub ipv6_assignments: Vec<IPv6Assignment>,
    pub egress_nats: Vec<EgressNAT>,
    pub redistribute_ifaces: BTreeSet<String>,
    pub previews: BTreeMap<i64, ManagedNetworkRuntimePreview>,
    pub warnings: Vec<String>,
}

/// Go `managedNetworkRuntimePreview`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManagedNetworkRuntimePreview {
    pub child_interfaces: Vec<String>,
    pub generated_ipv6_assignment_count: i64,
    pub generated_ipv6_assignment_ids: Vec<i64>,
    pub generated_egress_nat: bool,
    pub warnings: Vec<String>,
}

/// Go `managedNetworkExplicitIPv6Target`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManagedNetworkExplicitIPv6Target {
    pub id: i64,
    pub assigned_prefix: String,
}

/// Go `managedNetworkChildTarget`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManagedNetworkChildTarget {
    pub child_name: String,
    pub target_name: String,
}

/// Go `managedNetworkInterfaceInventory`: the bridge ports, each with the
/// guest-facing interface its IPv6 assignment goes to.
#[derive(Debug, Clone, Default)]
pub struct ManagedNetworkInterfaceInventory {
    pub infos: Vec<InterfaceInfo>,
    pub iface_by_name: Option<BTreeMap<String, InterfaceInfo>>,
    pub child_targets_by_bridge: BTreeMap<String, Vec<ManagedNetworkChildTarget>>,
    pub dedupe_targets_by_bridge: BTreeSet<String>,
}

impl ManagedNetworkInterfaceInventory {
    /// Go `ifaceMap`: built on first use.
    pub fn iface_map(&mut self) -> &BTreeMap<String, InterfaceInfo> {
        let infos = &self.infos;
        self.iface_by_name.get_or_insert_with(|| build_interface_info_map(infos))
    }
}

/// Go `managedNetworkUsedIPv6PrefixIndex`.
#[derive(Debug, Clone)]
pub struct ManagedNetworkUsedIPv6PrefixIndex {
    pub inner: IPv6PrefixIndex,
}

/// Go `compileManagedNetworkRuntime`.
pub fn compile_managed_network_runtime(
    managed_networks: &[ManagedNetwork],
    explicit_ipv6: &[IPv6Assignment],
    explicit_egress_nats: &[EgressNAT],
    infos: &[InterfaceInfo],
) -> ManagedNetworkRuntimeCompilation {
    if managed_networks.is_empty() {
        return ManagedNetworkRuntimeCompilation::default();
    }
    let inventory = build_managed_network_interface_inventory(infos, managed_network_needs_interface_info_map(managed_networks));
    compile_managed_network_runtime_with_inventory(managed_networks, explicit_ipv6, explicit_egress_nats, inventory)
}

/// Go `compileManagedNetworkRuntimeWithInventory`: networks in ID order;
/// IPv6 prefixes never overlap any explicit assignment or one allocated
/// before; a child claimed by an explicit assignment or an earlier network
/// is skipped with a warning.
pub fn compile_managed_network_runtime_with_inventory(
    managed_networks: &[ManagedNetwork],
    explicit_ipv6: &[IPv6Assignment],
    explicit_egress_nats: &[EgressNAT],
    mut inventory: ManagedNetworkInterfaceInventory,
) -> ManagedNetworkRuntimeCompilation {
    if managed_networks.is_empty() {
        return ManagedNetworkRuntimeCompilation::default();
    }
    let explicit_targets = collect_explicit_managed_network_ipv6_targets(explicit_ipv6);
    let mut used_prefixes = collect_managed_network_used_ipv6_prefixes(explicit_ipv6);
    let redistribute_ifaces = collect_managed_network_redistribute_interfaces(managed_networks);
    let mut networks = managed_networks.to_vec();
    networks.sort_by_key(|network| network.id);
    let networks: Vec<ManagedNetwork> = networks.into_iter().map(normalize_managed_network).collect();

    let mut estimated_single128 = 0;
    let mut estimated_prefix64 = 0;
    for network in networks.iter().filter(|n| n.enabled && n.i_pv6_enabled) {
        let count = count_managed_network_ipv6_targets_from_inventory(&network.bridge, &network.uplink_interface, &inventory);
        match network.i_pv6_assignment_mode.as_str() {
            MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128 => estimated_single128 += count,
            MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64 => estimated_prefix64 += count,
            _ => {}
        }
    }

    // One shared index per mode, built on first use; prefixes allocated
    // under one mode are added to the other's.
    let mut single128_index: Option<ManagedNetworkUsedIPv6PrefixIndex> = None;
    let mut prefix64_index: Option<ManagedNetworkUsedIPv6PrefixIndex> = None;

    let mut compiled = ManagedNetworkRuntimeCompilation { redistribute_ifaces, ..Default::default() };
    let mut claimed_targets: BTreeSet<String> = BTreeSet::new();
    let mut active_egress_nats: Vec<EgressNAT> = explicit_egress_nats.to_vec();

    for network in &networks {
        let child_names = collect_managed_network_ipv6_target_names_from_inventory(&network.bridge, &network.uplink_interface, &inventory);
        let mut preview = ManagedNetworkRuntimePreview { child_interfaces: child_names.clone(), ..Default::default() };
        if !network.enabled {
            compiled.previews.insert(network.id, preview);
            continue;
        }
        if network.i_pv6_enabled {
            let mode = network.i_pv6_assignment_mode.as_str();
            // Take this mode's index (built on first use); it goes back below.
            let mut index = match mode {
                MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128 => Some(
                    single128_index.take().unwrap_or_else(|| new_managed_network_used_ipv6_prefix_index_with_capacity(mode, &used_prefixes, estimated_single128)),
                ),
                MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64 => Some(
                    prefix64_index.take().unwrap_or_else(|| new_managed_network_used_ipv6_prefix_index_with_capacity(mode, &used_prefixes, estimated_prefix64)),
                ),
                _ => None,
            };
            let (parent_interface, parent_prefix_text, parent_prefix, mut warnings) = prepare_managed_network_ipv6_parent(network);
            let (assignments, more_warnings, allocated) = build_managed_network_ipv6_assignments_prepared(
                network,
                &child_names,
                &parent_interface,
                &parent_prefix_text,
                parent_prefix.as_ref(),
                explicit_targets.as_ref(),
                &mut claimed_targets,
                &used_prefixes,
                index.as_mut(),
            );
            // Write the index this network used back to its slot.
            match mode {
                MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128 => single128_index = index,
                MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64 => prefix64_index = index,
                _ => {}
            }
            warnings.extend(more_warnings);
            preview.generated_ipv6_assignment_count = assignments.len() as i64;
            preview.generated_ipv6_assignment_ids = assignments.iter().map(|a| a.id).collect();
            compiled.ipv6_assignments.extend(assignments);
            compiled.warnings.extend(warnings.iter().cloned());
            preview.warnings = warnings;
            for prefix in &allocated {
                if mode != MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128 {
                    if let Some(index) = single128_index.as_mut() {
                        index.add(prefix);
                    }
                }
                if mode != MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64 {
                    if let Some(index) = prefix64_index.as_mut() {
                        index.add(prefix);
                    }
                }
            }
            used_prefixes.extend(allocated);
        }
        if network.auto_egress_nat {
            let (item, warning) = build_managed_network_auto_egress_nat(network, inventory.iface_map(), &active_egress_nats);
            if !warning.is_empty() {
                compiled.warnings.push(warning.clone());
                preview.warnings.push(warning);
            }
            if item.id != 0 {
                compiled.egress_nats.push(item.clone());
                active_egress_nats.push(item);
                preview.generated_egress_nat = true;
            }
        }
        compiled.previews.insert(network.id, preview);
    }
    compiled
}

/// Go `managedNetworkNeedsInterfaceInfoMap`.
pub fn managed_network_needs_interface_info_map(items: &[ManagedNetwork]) -> bool {
    items.iter().any(|item| item.auto_egress_nat)
}

/// Go `buildManagedNetworkInterfaceInventory`.
pub fn build_managed_network_interface_inventory(infos: &[InterfaceInfo], prebuild_iface_by_name: bool) -> ManagedNetworkInterfaceInventory {
    let mut inventory = ManagedNetworkInterfaceInventory { infos: infos.to_vec(), ..Default::default() };
    if infos.is_empty() {
        return inventory;
    }
    if prebuild_iface_by_name {
        inventory.iface_map();
    }
    let mut child_targets_by_bridge: BTreeMap<String, Vec<ManagedNetworkChildTarget>> = BTreeMap::new();
    let mut dedupe = BTreeSet::new();
    for info in infos {
        let bridge = go_trim_space(&info.parent);
        if bridge.is_empty() || !is_egress_nat_attachable_child(info) {
            continue;
        }
        let child_name = go_trim_space(&info.name).to_string();
        if child_name.is_empty() {
            continue;
        }
        let mut target_name = child_name.clone();
        if managed_network_port_may_resolve_to_tap(&child_name) {
            target_name = resolve_managed_network_ipv6_target_name(info, inventory.iface_map());
        }
        if target_name != child_name {
            dedupe.insert(bridge.to_string());
        }
        child_targets_by_bridge.entry(bridge.to_string()).or_default().push(ManagedNetworkChildTarget { child_name, target_name });
    }
    for entries in child_targets_by_bridge.values_mut() {
        // Go's slices.SortFunc is not stable; equal names keep any order.
        entries.sort_by(|a, b| a.child_name.cmp(&b.child_name));
    }
    inventory.child_targets_by_bridge = child_targets_by_bridge;
    inventory.dedupe_targets_by_bridge = dedupe;
    inventory
}

/// Go `managedNetworkPortMayResolveToTap`.
pub fn managed_network_port_may_resolve_to_tap(name: &str) -> bool {
    name.starts_with("fwpr") || name.starts_with("fwln")
}

/// Go `collectManagedNetworkRedistributeInterfaces`: the bridges, uplinks
/// and IPv6 parents of the enabled networks.
pub fn collect_managed_network_redistribute_interfaces(items: &[ManagedNetwork]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for item in items {
        let item = normalize_managed_network(item.clone());
        if !item.enabled {
            continue;
        }
        for name in [&item.bridge, &item.uplink_interface, &item.i_pv6_parent_interface] {
            let name = go_trim_space(name);
            if !name.is_empty() {
                out.insert(name.to_string());
            }
        }
    }
    out
}

fn is_uplink(entry: &ManagedNetworkChildTarget, uplink: &str) -> bool {
    !uplink.is_empty() && equal_fold(&entry.child_name, uplink)
}

/// Go `collectManagedNetworkIPv6TargetNamesFromInventory`: the targets of
/// the bridge's children (not the uplink), deduplicated when Proxmox
/// firewall ports resolve to their tap.
pub fn collect_managed_network_ipv6_target_names_from_inventory(bridge: &str, uplink: &str, inventory: &ManagedNetworkInterfaceInventory) -> Vec<String> {
    let (bridge, uplink) = (go_trim_space(bridge), go_trim_space(uplink));
    if bridge.is_empty() {
        return Vec::new();
    }
    let Some(entries) = inventory.child_targets_by_bridge.get(bridge) else { return Vec::new() };
    let dedupe = inventory.dedupe_targets_by_bridge.contains(bridge);
    let mut names: Vec<String> = Vec::with_capacity(entries.len());
    let mut seen = BTreeSet::new();
    for entry in entries {
        if is_uplink(entry, uplink) {
            continue;
        }
        if dedupe && !seen.insert(entry.target_name.clone()) {
            continue;
        }
        names.push(entry.target_name.clone());
    }
    names
}

/// Go `countManagedNetworkIPv6TargetsFromInventory`.
pub fn count_managed_network_ipv6_targets_from_inventory(bridge: &str, uplink: &str, inventory: &ManagedNetworkInterfaceInventory) -> i64 {
    let bridge = go_trim_space(bridge);
    if bridge.is_empty() {
        return 0;
    }
    count_managed_network_ipv6_targets_from_entries(
        inventory.child_targets_by_bridge.get(bridge).map(Vec::as_slice).unwrap_or_default(),
        go_trim_space(uplink),
        inventory.dedupe_targets_by_bridge.contains(bridge),
    )
}

/// Go `countManagedNetworkIPv6TargetsFromEntries`.
pub fn count_managed_network_ipv6_targets_from_entries(entries: &[ManagedNetworkChildTarget], uplink: &str, dedupe: bool) -> i64 {
    let mut seen = BTreeSet::new();
    entries.iter().filter(|entry| !is_uplink(entry, uplink) && (!dedupe || seen.insert(entry.target_name.clone()))).count() as i64
}

/// Go `resolveManagedNetworkIPv6TargetName`: a Proxmox firewall port
/// resolves to the guest's tap (or LXC veth) when that exists and faces
/// the guest.
pub fn resolve_managed_network_ipv6_target_name(child: &InterfaceInfo, iface_by_name: &BTreeMap<String, InterfaceInfo>) -> String {
    let name = go_trim_space(&child.name).to_string();
    if name.is_empty() || iface_by_name.is_empty() {
        return name;
    }
    let Some((vmid, slot)) = parse_managed_network_proxmox_guest_port(&name) else { return name };
    for candidate in [format!("tap{vmid}i{slot}"), format!("veth{vmid}i{slot}")] {
        let Some(target) = iface_by_name.get(&candidate) else { continue };
        if go_trim_space(&target.name).is_empty() || !is_managed_network_ipv6_guest_facing_interface(target) {
            continue;
        }
        return go_trim_space(&target.name).to_string();
    }
    name
}

/// Go `parseManagedNetworkProxmoxGuestPort`: the VM id and slot of
/// `tap<vmid>i<slot>`, `veth<vmid>i<slot>`, `fwpr<vmid>p<slot>` and
/// `fwln<vmid>i<slot>`.
pub fn parse_managed_network_proxmox_guest_port(name: &str) -> Option<(String, String)> {
    let name = go_trim_space(name);
    let (prefix_len, separator) = if name.starts_with("tap") {
        (3, b'i')
    } else if name.starts_with("veth") {
        (4, b'i')
    } else if name.starts_with("fwpr") {
        (4, b'p')
    } else if name.starts_with("fwln") {
        (4, b'i')
    } else {
        return None;
    };
    let bytes = name.as_bytes();
    let mut vmid_end = prefix_len;
    while vmid_end < bytes.len() && bytes[vmid_end].is_ascii_digit() {
        vmid_end += 1;
    }
    if vmid_end == prefix_len || vmid_end >= bytes.len() || bytes[vmid_end] != separator {
        return None;
    }
    let slot_start = vmid_end + 1;
    if slot_start >= bytes.len() || !bytes[slot_start..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some((name[prefix_len..vmid_end].to_string(), name[slot_start..].to_string()))
}

/// Go `isManagedNetworkIPv6GuestFacingInterface`: a `tap*`/`veth*` that is
/// not a bridge or plain device.
pub fn is_managed_network_ipv6_guest_facing_interface(info: &InterfaceInfo) -> bool {
    let name = go_trim_space(&info.name);
    if name.is_empty() {
        return false;
    }
    if matches!(to_lower(go_trim_space(&info.kind)).as_str(), "bridge" | "device") {
        return false;
    }
    let lower = to_lower(name);
    lower.starts_with("tap") || lower.starts_with("veth")
}

/// Go `collectExplicitManagedNetworkIPv6Targets`: the enabled explicit
/// assignments by target, sorted by ID then prefix.
pub fn collect_explicit_managed_network_ipv6_targets(items: &[IPv6Assignment]) -> Option<BTreeMap<String, Vec<ManagedNetworkExplicitIPv6Target>>> {
    let mut out: BTreeMap<String, Vec<ManagedNetworkExplicitIPv6Target>> = BTreeMap::new();
    for item in items.iter().filter(|item| item.enabled) {
        let mut item = item.clone();
        hydrate_ipv6_assignment_compatibility_fields(&mut item);
        let target = go_trim_space(&item.target_interface);
        if target.is_empty() {
            continue;
        }
        out.entry(target.to_string())
            .or_default()
            .push(ManagedNetworkExplicitIPv6Target { id: item.id, assigned_prefix: go_trim_space(&item.assigned_prefix).to_string() });
    }
    if out.is_empty() {
        return None;
    }
    for targets in out.values_mut() {
        targets.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.assigned_prefix.cmp(&b.assigned_prefix)));
    }
    Some(out)
}

/// Go `collectManagedNetworkUsedIPv6Prefixes`: the assigned prefixes of
/// the enabled explicit assignments.
pub fn collect_managed_network_used_ipv6_prefixes(items: &[IPv6Assignment]) -> Vec<IpNet> {
    let mut out = Vec::with_capacity(items.len());
    for item in items.iter().filter(|item| item.enabled) {
        let mut item = item.clone();
        hydrate_ipv6_assignment_compatibility_fields(&mut item);
        if go_trim_space(&item.assigned_prefix).is_empty() {
            continue;
        }
        if let Ok((_, prefix)) = normalize_ipv6_prefix(&item.assigned_prefix) {
            out.push(prefix);
        }
    }
    out
}

/// Go `buildManagedNetworkIPv6Assignments`.
pub fn build_managed_network_ipv6_assignments(
    network: &ManagedNetwork,
    child_names: &[String],
    explicit_targets: Option<&BTreeMap<String, Vec<ManagedNetworkExplicitIPv6Target>>>,
    claimed_targets: &mut BTreeSet<String>,
    used_prefixes: &[IpNet],
) -> (Vec<IPv6Assignment>, Vec<String>) {
    let (assignments, warnings, _) = build_managed_network_ipv6_assignments_detailed(network, child_names, explicit_targets, claimed_targets, used_prefixes, None);
    (assignments, warnings)
}

/// Go `buildManagedNetworkIPv6AssignmentsDetailed`.
pub fn build_managed_network_ipv6_assignments_detailed(
    network: &ManagedNetwork,
    child_names: &[String],
    explicit_targets: Option<&BTreeMap<String, Vec<ManagedNetworkExplicitIPv6Target>>>,
    claimed_targets: &mut BTreeSet<String>,
    used_prefixes: &[IpNet],
    used_prefix_index: Option<&mut ManagedNetworkUsedIPv6PrefixIndex>,
) -> (Vec<IPv6Assignment>, Vec<String>, Vec<IpNet>) {
    let (parent_interface, parent_prefix_text, parent_prefix, mut warnings) = prepare_managed_network_ipv6_parent(network);
    let (assignments, more, allocated) = build_managed_network_ipv6_assignments_prepared(
        network,
        child_names,
        &parent_interface,
        &parent_prefix_text,
        parent_prefix.as_ref(),
        explicit_targets,
        claimed_targets,
        used_prefixes,
        used_prefix_index,
    );
    warnings.extend(more);
    (assignments, warnings, allocated)
}

/// Go `prepareManagedNetworkIPv6Parent`: the parent interface, the
/// normalized parent prefix and its network, or the warning why not.
pub fn prepare_managed_network_ipv6_parent(network: &ManagedNetwork) -> (String, String, Option<IpNet>, Vec<String>) {
    let parent_prefix_text = go_trim_space(&network.i_pv6_parent_prefix);
    let parent_interface = go_trim_space(&network.i_pv6_parent_interface).to_string();
    if parent_interface.is_empty() {
        return (
            String::new(),
            String::new(),
            None,
            vec![format!("managed network #{} ({}): ipv6 enabled but ipv6_parent_interface is empty", network.id, network.name)],
        );
    }
    if parent_prefix_text.is_empty() {
        return (
            parent_interface,
            String::new(),
            None,
            vec![format!("managed network #{} ({}): ipv6 enabled but ipv6_parent_prefix is empty", network.id, network.name)],
        );
    }
    match normalize_ipv6_prefix(parent_prefix_text) {
        Ok((text, prefix)) => (parent_interface, text, Some(prefix), Vec::new()),
        Err(err) => (
            parent_interface,
            String::new(),
            None,
            vec![format!("managed network #{} ({}): invalid ipv6_parent_prefix: {err:#}", network.id, network.name)],
        ),
    }
}

/// Go `resolveManagedNetworkIPv6ParentForCurrentHost`: the parent prefix
/// as the host has it now.
pub fn resolve_managed_network_ipv6_parent_for_current_host(network: &ManagedNetwork, iface_by_name: &BTreeMap<String, HostNetworkInterface>) -> (String, Vec<String>) {
    let (parent_interface, parent_prefix_text, parent_prefix, mut warnings) = prepare_managed_network_ipv6_parent(network);
    let Some(parent_prefix) = parent_prefix else { return (parent_prefix_text, warnings) };
    if parent_interface.is_empty() || iface_by_name.is_empty() {
        return (parent_prefix_text, warnings);
    }
    let Some(iface) = iface_by_name.get(&parent_interface) else {
        warnings.push(format!("managed network #{} ({}): ipv6 parent interface {parent_interface} is not present on this host", network.id, network.name));
        return (parent_prefix_text, warnings);
    };
    match select_current_ipv6_parent_prefix(iface, Some(&parent_prefix)) {
        Ok((current, _)) => (current, warnings),
        Err(err) => {
            warnings.push(format!(
                "managed network #{} ({}): resolve current ipv6_parent_prefix on {parent_interface}: {err:#}",
                network.id, network.name
            ));
            (parent_prefix_text, warnings)
        }
    }
}

/// Go `buildManagedNetworkIPv6AssignmentsPrepared`.
#[allow(clippy::too_many_arguments)]
pub fn build_managed_network_ipv6_assignments_prepared(
    network: &ManagedNetwork,
    child_names: &[String],
    parent_interface: &str,
    parent_prefix_text: &str,
    parent_prefix: Option<&IpNet>,
    explicit_targets: Option<&BTreeMap<String, Vec<ManagedNetworkExplicitIPv6Target>>>,
    claimed_targets: &mut BTreeSet<String>,
    used_prefixes: &[IpNet],
    used_prefix_index: Option<&mut ManagedNetworkUsedIPv6PrefixIndex>,
) -> (Vec<IPv6Assignment>, Vec<String>, Vec<IpNet>) {
    let Some(parent_prefix) = parent_prefix.filter(|_| !parent_interface.is_empty()) else {
        return (Vec::new(), Vec::new(), Vec::new());
    };
    let mut own_index;
    let index = match used_prefix_index {
        Some(index) => index,
        None => {
            own_index = new_managed_network_used_ipv6_prefix_index(&network.i_pv6_assignment_mode, used_prefixes);
            &mut own_index
        }
    };
    let mut used: Vec<IpNet> = used_prefixes.to_vec();
    let mut assignments = Vec::with_capacity(child_names.len());
    let mut allocated = Vec::with_capacity(child_names.len());
    let mut warnings = Vec::new();
    for child_name in child_names {
        let child_name = go_trim_space(child_name);
        if child_name.is_empty() {
            continue;
        }
        if let Some(targets) = explicit_targets.and_then(|t| t.get(child_name)).filter(|t| !t.is_empty()) {
            warnings.push(managed_network_explicit_ipv6_target_warning(network, child_name, targets));
            continue;
        }
        if claimed_targets.contains(child_name) {
            warnings.push(format!(
                "managed network #{} ({}): skip child {child_name} because it is already claimed by another managed network",
                network.id, network.name
            ));
            continue;
        }
        let (assigned_prefix, assigned_net) = match allocate_managed_network_ipv6_prefix(network, child_name, parent_prefix, &used, Some(index)) {
            Ok(result) => result,
            Err(err) => {
                warnings.push(format!("managed network #{} ({}): skip child {child_name}: {err:#}", network.id, network.name));
                continue;
            }
        };
        let prefix_len = match network.i_pv6_assignment_mode.as_str() {
            MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128 => 128,
            MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64 => 64,
            _ => assigned_net.size().0 as i64,
        };
        assignments.push(IPv6Assignment {
            id: managed_network_synthetic_id("ipv6", network.id, child_name),
            parent_interface: parent_interface.to_string(),
            target_interface: child_name.to_string(),
            parent_prefix: parent_prefix_text.to_string(),
            address: managed_network_prefix_address(&assigned_prefix),
            assigned_prefix,
            prefix_len,
            remark: build_managed_network_ipv6_remark(network, child_name),
            enabled: true,
            ..Default::default()
        });
        allocated.push(assigned_net);
        used.push(assigned_net);
        index.add(&assigned_net);
        claimed_targets.insert(child_name.to_string());
    }
    (assignments, warnings, allocated)
}

/// Go `managedNetworkExplicitIPv6TargetWarning`.
pub fn managed_network_explicit_ipv6_target_warning(network: &ManagedNetwork, child_name: &str, targets: &[ManagedNetworkExplicitIPv6Target]) -> String {
    if targets.is_empty() {
        return format!(
            "managed network #{} ({}): skip child {child_name} because an explicit ipv6 assignment already targets this interface",
            network.id, network.name
        );
    }
    let parts: Vec<String> = targets
        .iter()
        .map(|target| {
            let prefix = go_trim_space(&target.assigned_prefix);
            if prefix.is_empty() {
                format!("#{}", target.id)
            } else {
                format!("#{} ({prefix})", target.id)
            }
        })
        .collect();
    let (label, verb) = if parts.len() > 1 { ("assignments", "target") } else { ("assignment", "targets") };
    format!(
        "managed network #{} ({}): skip child {child_name} because explicit ipv6 {label} {} already {verb} this interface",
        network.id,
        network.name,
        parts.join(", ")
    )
}

/// Go `buildManagedNetworkIPv6Remark`.
pub fn build_managed_network_ipv6_remark(network: &ManagedNetwork, child_name: &str) -> String {
    let name = go_trim_space(&network.name);
    if name.is_empty() {
        return format!("managed network {}", go_trim_space(child_name));
    }
    format!("{name} / {}", go_trim_space(child_name))
}

/// Go `managedNetworkPrefixAddress`: the text before the last '/'.
pub fn managed_network_prefix_address(prefix_text: &str) -> String {
    match prefix_text.rfind('/') {
        Some(idx) if idx > 0 => prefix_text[..idx].to_string(),
        _ => prefix_text.to_string(),
    }
}

/// Go `managedNetworkIPv6PrefixOverlaps`.
pub fn managed_network_ipv6_prefix_overlaps(prefix: Option<&IpNet>, used: &[IpNet]) -> bool {
    veer_managednet::ipv6_prefix_overlaps_any(prefix, used)
}

/// Go `newManagedNetworkUsedIPv6PrefixIndex`.
pub fn new_managed_network_used_ipv6_prefix_index(mode: &str, used: &[IpNet]) -> ManagedNetworkUsedIPv6PrefixIndex {
    ManagedNetworkUsedIPv6PrefixIndex { inner: IPv6PrefixIndex::new(mode, used) }
}

/// Go `newManagedNetworkUsedIPv6PrefixIndexWithCapacity`.
pub fn new_managed_network_used_ipv6_prefix_index_with_capacity(mode: &str, used: &[IpNet], additional_exact: i64) -> ManagedNetworkUsedIPv6PrefixIndex {
    ManagedNetworkUsedIPv6PrefixIndex { inner: IPv6PrefixIndex::with_capacity(mode, used, additional_exact.max(0) as usize) }
}

impl ManagedNetworkUsedIPv6PrefixIndex {
    /// Go `add`.
    pub fn add(&mut self, prefix: &IpNet) {
        self.inner.add(prefix);
    }

    /// Go `overlaps`.
    pub fn overlaps(&self, prefix: &IpNet, used: &[IpNet]) -> bool {
        self.inner.overlaps(prefix, used)
    }
}

/// Go `allocateManagedNetworkIPv6Prefix`: the first prefix probed from the
/// child's seed that overlaps nothing used.
pub fn allocate_managed_network_ipv6_prefix(
    network: &ManagedNetwork,
    child_name: &str,
    parent_prefix: &IpNet,
    used_prefixes: &[IpNet],
    used_prefix_index: Option<&ManagedNetworkUsedIPv6PrefixIndex>,
) -> Result<(String, IpNet)> {
    veer_managednet::allocate_ipv6_prefix(
        &network.i_pv6_assignment_mode,
        Some(parent_prefix),
        managed_network_hash(network.id, child_name),
        used_prefixes,
        used_prefix_index.map(|index| &index.inner),
    )
}

/// Go `allocateManagedNetworkSingleIPv6`.
pub fn allocate_managed_network_single_ipv6(parent_prefix: Option<&IpNet>, hash_value: u64) -> Result<(String, IpNet)> {
    veer_managednet::allocate_single_ipv6(parent_prefix, hash_value)
}

/// Go `buildManagedNetworkAutoEgressNAT`: the network's automatic egress
/// NAT (bridge to uplink, tcp+udp+icmp, symmetric), unless it overlaps an
/// enabled one; the item has ID 0 when skipped, with the warning why.
pub fn build_managed_network_auto_egress_nat(network: &ManagedNetwork, iface_by_name: &BTreeMap<String, InterfaceInfo>, existing: &[EgressNAT]) -> (EgressNAT, String) {
    let bridge = go_trim_space(&network.bridge);
    let uplink = go_trim_space(&network.uplink_interface);
    if bridge.is_empty() {
        return (EgressNAT::default(), format!("managed network #{} ({}): auto egress nat enabled but bridge is empty", network.id, network.name));
    }
    if uplink.is_empty() {
        return (EgressNAT::default(), format!("managed network #{} ({}): auto egress nat enabled but uplink_interface is empty", network.id, network.name));
    }
    let item = EgressNAT {
        id: managed_network_synthetic_id("egress_nat", network.id, bridge),
        parent_interface: bridge.to_string(),
        out_interface: uplink.to_string(),
        protocol: "tcp+udp+icmp".into(),
        nat_type: EGRESS_NAT_TYPE_SYMMETRIC.into(),
        enabled: true,
        ..Default::default()
    };
    let item = normalize_egress_nat_scope(item, iface_by_name);
    for current in existing.iter().filter(|current| current.enabled) {
        let current = normalize_egress_nat_scope(current.clone(), iface_by_name);
        if !rule_protocols_overlap(&item.protocol, &normalize_egress_nat_protocol(&current.protocol)) || !egress_nat_scopes_conflict(&item, &current, iface_by_name) {
            continue;
        }
        return (
            EgressNAT::default(),
            format!("managed network #{} ({}): skip auto egress nat because it overlaps egress nat #{}", network.id, network.name, current.id),
        );
    }
    (item, String::new())
}

/// Go `managedNetworkSyntheticID`: a negative ID from the network and key.
pub fn managed_network_synthetic_id(kind: &str, network_id: i64, key: &str) -> i64 {
    let value = managed_network_hash(network_id, &format!("{kind}:{}", go_trim_space(key)));
    let mut id = (value & 0x3fff_ffff_ffff_ffff) as i64;
    if id == 0 {
        id = network_id + 1;
    }
    -id
}

/// Go `managedNetworkHash`: FNV-1a 64 of the decimal ID, a NUL and the
/// trimmed key.
pub fn managed_network_hash(network_id: i64, key: &str) -> u64 {
    let mut h = Fnv64a::new();
    h.write(network_id.to_string().as_bytes());
    h.write(&[0]);
    h.write(go_trim_space(key).as_bytes());
    h.sum64()
}

/// Items of other groups' files this module uses.
pub mod pending {
    use std::collections::BTreeMap;

    use crate::config::go_trim_space;
    use crate::egress_nat::{normalize_egress_nat_scope, protocol_mask_from_string};
    use crate::host_network::InterfaceInfo;
    use crate::model::{EgressNAT, ManagedNetwork};
    use veer_gocompat::strings::to_lower;

    /// RIIR-NEEDS(3d-3): api_managed_networks.go
    /// `managedNetworkBridgeModeCreate` (faithful).
    pub const MANAGED_NETWORK_BRIDGE_MODE_CREATE: &str = veer_managednet::BRIDGE_MODE_CREATE;
    /// RIIR-NEEDS(3d-3): `managedNetworkBridgeModeExisting` (faithful).
    pub const MANAGED_NETWORK_BRIDGE_MODE_EXISTING: &str = veer_managednet::BRIDGE_MODE_EXISTING;
    /// RIIR-NEEDS(3d-3): `managedNetworkIPv6AssignmentModeSingle128` (faithful).
    pub const MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128: &str = veer_managednet::IPV6_ASSIGNMENT_MODE_SINGLE_128;
    /// RIIR-NEEDS(3d-3): `managedNetworkIPv6AssignmentModePrefix64` (faithful).
    pub const MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64: &str = veer_managednet::IPV6_ASSIGNMENT_MODE_PREFIX_64;

    /// RIIR-NEEDS(3d-3): api_managed_networks.go `normalizeManagedNetwork`
    /// (faithful).
    pub fn normalize_managed_network(mut item: ManagedNetwork) -> ManagedNetwork {
        for field in [
            &mut item.name,
            &mut item.bridge,
            &mut item.uplink_interface,
            &mut item.i_pv4_cidr,
            &mut item.i_pv4_gateway,
            &mut item.i_pv4_pool_start,
            &mut item.i_pv4_pool_end,
            &mut item.i_pv4_dns_servers,
            &mut item.i_pv6_parent_interface,
            &mut item.i_pv6_parent_prefix,
            &mut item.remark,
        ] {
            *field = go_trim_space(field).to_string();
        }
        item.bridge_mode = normalize_managed_network_bridge_mode(&item.bridge_mode);
        item.i_pv6_assignment_mode = normalize_managed_network_ipv6_assignment_mode(&item.i_pv6_assignment_mode);
        if item.bridge_mode == MANAGED_NETWORK_BRIDGE_MODE_EXISTING {
            item.bridge_mtu = 0;
            item.bridge_vlan_aware = false;
        }
        item
    }

    /// RIIR-NEEDS(3d-3): `normalizeManagedNetworkBridgeMode` (faithful).
    pub fn normalize_managed_network_bridge_mode(value: &str) -> String {
        let lowered = to_lower(go_trim_space(value));
        match lowered.as_str() {
            "" | MANAGED_NETWORK_BRIDGE_MODE_CREATE => MANAGED_NETWORK_BRIDGE_MODE_CREATE.to_string(),
            MANAGED_NETWORK_BRIDGE_MODE_EXISTING => MANAGED_NETWORK_BRIDGE_MODE_EXISTING.to_string(),
            _ => lowered,
        }
    }

    /// RIIR-NEEDS(3d-3): `normalizeManagedNetworkIPv6AssignmentMode` (faithful).
    pub fn normalize_managed_network_ipv6_assignment_mode(value: &str) -> String {
        let lowered = to_lower(go_trim_space(value));
        match lowered.as_str() {
            "" | "single" | "single_ip" | "single_128" | "ip_128" => MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128.to_string(),
            "prefix" | "prefix64" | "prefix_64" => MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64.to_string(),
            _ => lowered,
        }
    }

    /// RIIR-NEEDS(3d-2): api.go `ruleProtocolsOverlap` (faithful).
    pub fn rule_protocols_overlap(a: &str, b: &str) -> bool {
        protocol_mask_from_string(a) & protocol_mask_from_string(b) != 0
    }

    /// RIIR-NEEDS(3d-2): api_validation.go `egressNATScopeDescriptor`
    /// (faithful).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct EgressNATScopeDescriptor {
        pub parent: String,
        pub target: String,
        pub wildcard: bool,
    }

    /// RIIR-NEEDS(3d-2): `describeEgressNATScope` (faithful).
    pub fn describe_egress_nat_scope(item: &EgressNAT, iface_by_name: &BTreeMap<String, InterfaceInfo>) -> EgressNATScopeDescriptor {
        let item = normalize_egress_nat_scope(item.clone(), iface_by_name);
        let parent = go_trim_space(&item.parent_interface).to_string();
        let child = go_trim_space(&item.child_interface).to_string();
        if !child.is_empty() {
            return EgressNATScopeDescriptor { parent, target: child, wildcard: false };
        }
        EgressNATScopeDescriptor { parent, target: String::new(), wildcard: true }
    }

    /// RIIR-NEEDS(3d-2): `egressNATScopesOverlap` (faithful).
    pub fn egress_nat_scopes_overlap(a: &EgressNAT, b: &EgressNAT, iface_by_name: &BTreeMap<String, InterfaceInfo>) -> bool {
        let (scope_a, scope_b) = (describe_egress_nat_scope(a, iface_by_name), describe_egress_nat_scope(b, iface_by_name));
        if scope_a.parent.is_empty() || scope_b.parent.is_empty() {
            return false;
        }
        if scope_a.wildcard || scope_b.wildcard {
            return scope_a.parent == scope_b.parent;
        }
        !scope_a.target.is_empty() && scope_a.target == scope_b.target
    }

    /// RIIR-NEEDS(3d-2): `egressNATScopesConflict` (faithful): a child
    /// scope overrides its parent's default for the selected protocols;
    /// equal scopes stay ambiguous.
    pub fn egress_nat_scopes_conflict(a: &EgressNAT, b: &EgressNAT, iface_by_name: &BTreeMap<String, InterfaceInfo>) -> bool {
        if !egress_nat_scopes_overlap(a, b, iface_by_name) {
            return false;
        }
        let (scope_a, scope_b) = (describe_egress_nat_scope(a, iface_by_name), describe_egress_nat_scope(b, iface_by_name));
        scope_a.wildcard == scope_b.wildcard || scope_a.parent != scope_b.parent
    }
}

#[cfg(test)]
mod tests;
