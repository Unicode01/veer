//! Port of internal/app/ipv6_assignment_runtime.go: the IPv6 assignment
//! runtime of the daemon (plans built from the assignments, applied by
//! veer-netservice's `IPv6AssignmentRuntime`), the stale route sweep of
//! managed bridges, and the ProcessManager's views of the IPv6 and managed
//! network runtimes.
//!
//! Go's optional interfaces on the runtime (`ipv6AssignmentDormantTargetReporter`,
//! `ipv6AssignmentStaleRouteSweeper`) are `as_*` accessors of
//! [`Ipv6AssignmentRuntime`]; those on the net ops
//! (`ipv6AssignmentClosePreserver`, `ipv6AssignmentRouteSweeper`) are
//! accessors of [`Ipv6AssignmentNetOpsExt`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use veer_gocompat::time::GoTime;
use veer_netservice::{IPv6AssignmentPlan, IPv6AssignmentPlanIssue, IPv6AssignmentRuntime as NetserviceIpv6AssignmentRuntime};
use veer_sys::goip::{self, IpNet};

use crate::config::go_trim_space;
use crate::host_network::{build_host_network_interface_map, HostNetworkInterface};
use crate::ip_family::canonical_ip_literal;
use crate::ipv6_assignment::{
    classify_ipv6_assignment_intent, hydrate_ipv6_assignment_compatibility_fields, ipv6_prefix_contains_prefix, load_ipv6_assignment_host_network_interfaces,
    normalize_ipv6_assignment_requested_prefix, normalize_ipv6_prefix, resolve_ipv6_assignment_for_current_host, Ipv6AssignmentIntent,
    IPV6_ASSIGNMENT_ADDRESSING_SLAAC_RECOMMENDED, IPV6_ASSIGNMENT_INTENT_SINGLE_ADDRESS,
};
use crate::managed_network_runtime::{
    normalize_managed_network_ipv6_assignment_mode, parse_managed_network_proxmox_guest_port, prepare_managed_network_ipv6_parent, ManagedNetworkRuntimeStatus,
    MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64,
};
use crate::model::{IPv6Assignment, ManagedNetwork};
use crate::procmgr::ProcessManager;

pub type Ipv6AssignmentRuntimeStats = veer_netservice::IPv6AssignmentRuntimeStats;
pub type Ipv6AssignmentRuntimeCounter = veer_netservice::IPv6RuntimeCounter;
pub type Ipv6AssignmentRouteSpec = veer_netservice::IPv6RouteSpec;
pub type Ipv6AssignmentAddressSpec = veer_netservice::IPv6AddressSpec;
pub type Ipv6AssignmentRejectRouteSpec = veer_netservice::IPv6RejectRouteSpec;
pub type Ipv6AssignmentProxySpec = veer_netservice::IPv6ProxySpec;
pub type Ipv6AssignmentRaConfig = veer_netservice::RAConfig;
pub type Ipv6AssignmentDhcpv6Config = veer_netservice::DHCPv6Config;
pub use veer_netservice::IPv6AssignmentNetOps as Ipv6AssignmentNetOps;

/// Go `ipv6AssignmentRuntime`. The calls block (netlink, sysctls).
pub trait Ipv6AssignmentRuntime: Send + Sync {
    fn reconcile(&self, items: &[IPv6Assignment]) -> Result<()>;
    fn snapshot_stats(&self) -> BTreeMap<i64, Ipv6AssignmentRuntimeStats>;
    fn close(&self) -> Result<()>;
    /// Go's `ipv6AssignmentDormantTargetReporter` assertion.
    fn as_dormant_target_reporter(&self) -> Option<&dyn Ipv6AssignmentDormantTargetReporter> {
        None
    }
    /// Go's `ipv6AssignmentStaleRouteSweeper` assertion.
    fn as_stale_route_sweeper(&self) -> Option<&dyn Ipv6AssignmentStaleRouteSweeper> {
        None
    }
}

/// Go `ipv6AssignmentRuntimePlan`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ipv6AssignmentRuntimePlan {
    pub id: i64,
    pub parent_interface: String,
    pub target_interface: String,
    pub parent_prefix: String,
    pub assigned_prefix: String,
    pub proxy_address: String,
    pub intent: Ipv6AssignmentIntent,
    pub needs_forwarding: bool,
    pub needs_proxy_ndp: bool,
    pub needs_ra_dvertise: bool,
    pub parent_prefix_net: Option<IpNet>,
    pub assigned_prefix_net: Option<IpNet>,
    pub gateway_cidr: String,
    pub reject_prefix: String,
    pub dns_servers: Vec<String>,
    /// Bound the advertised lifetimes of the assigned prefix; zero when
    /// unlimited.
    pub prefix_preferred_until: GoTime,
    pub prefix_valid_until: GoTime,
}

/// Go `ipv6AssignmentClosePreserver`.
pub trait Ipv6AssignmentClosePreserver {
    fn preserve_ipv6_assignment_state_on_close(&self) -> bool;
}

/// Go `ipv6AssignmentRouteSweepScope`: where only Veer puts assignment
/// routes: static routes of one prefix length inside a managed network's
/// IPv6 parent prefix, on that network's bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6AssignmentRouteSweepScope {
    pub bridge: String,
    pub parent_prefix: IpNet,
    pub prefix_len: i64,
}

/// Go `ipv6AssignmentRouteSweeper`.
pub trait Ipv6AssignmentRouteSweeper {
    fn sweep_ipv6_assignment_routes(&self, scopes: &[Ipv6AssignmentRouteSweepScope], keep: &BTreeSet<String>) -> Result<()>;
}

/// Go `ipv6AssignmentStaleRouteSweeper`: a runtime that can remove
/// assignment routes nothing uses, including ones it never installed.
pub trait Ipv6AssignmentStaleRouteSweeper {
    fn sweep_stale_routes(&self, networks: &[ManagedNetwork], items: &[IPv6Assignment]) -> Result<()>;
}

/// Go `ipv6AssignmentDormantTargetReporter`: a runtime that leaves an
/// assignment dormant while its target interface is gone and can tell when
/// the target is back (the tap of a restarted guest): the assignment then
/// needs a reconcile although the effective state did not change.
pub trait Ipv6AssignmentDormantTargetReporter {
    fn returned_dormant_targets(&self) -> Vec<String>;
}

/// The net ops of [`ManagedIpv6AssignmentRuntime`] with Go's optional
/// interfaces on them.
pub trait Ipv6AssignmentNetOpsExt: Ipv6AssignmentNetOps {
    fn as_close_preserver(&self) -> Option<&dyn Ipv6AssignmentClosePreserver> {
        None
    }
    fn as_route_sweeper(&self) -> Option<&dyn Ipv6AssignmentRouteSweeper> {
        None
    }
}

/// Go `ipv6AssignmentRouteKey`: the masked prefix with its length.
pub fn ipv6_assignment_route_key(prefix: Option<&IpNet>) -> String {
    let Some(prefix) = prefix else { return String::new() };
    let masked = prefix.masked_ip().map(|ip| goip::ip_string(&ip)).unwrap_or_else(|| "<nil>".to_string());
    format!("{masked}/{}", prefix.size().0)
}

/// Go `managedNetworkIPv6RouteSweepScopes`: the bridges of enabled managed
/// networks with IPv6, with the parent prefix and the length of the
/// prefixes they hand out.
pub fn managed_network_ipv6_route_sweep_scopes(networks: &[ManagedNetwork]) -> Vec<Ipv6AssignmentRouteSweepScope> {
    let mut scopes = Vec::with_capacity(networks.len());
    for network in networks {
        let bridge = go_trim_space(&network.bridge);
        if !network.enabled || !network.i_pv6_enabled || bridge.is_empty() {
            continue;
        }
        let (_, _, parent, _) = prepare_managed_network_ipv6_parent(network);
        let Some(parent) = parent else { continue };
        let prefix_len = if normalize_managed_network_ipv6_assignment_mode(&network.i_pv6_assignment_mode) == MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64 { 64 } else { 128 };
        if parent.size().0 as i64 >= prefix_len {
            continue;
        }
        scopes.push(Ipv6AssignmentRouteSweepScope { bridge: bridge.to_string(), parent_prefix: parent, prefix_len });
    }
    scopes
}

/// Go `ipv6AssignmentRoutePrefixesInUse`: the route key of every enabled
/// assignment, including those that fail to plan right now (a transient
/// resolution error must not cost a guest its route).
pub fn ipv6_assignment_route_prefixes_in_use(items: &[IPv6Assignment]) -> BTreeSet<String> {
    let mut keep = BTreeSet::new();
    for item in items {
        if !item.enabled {
            continue;
        }
        let mut item = item.clone();
        hydrate_ipv6_assignment_compatibility_fields(&mut item);
        if let (Ok((_, prefix)), _) = normalize_ipv6_assignment_requested_prefix(&item) {
            keep.insert(ipv6_assignment_route_key(Some(&prefix)));
        }
    }
    keep
}

/// Go `managedIPv6AssignmentRuntime`.
pub struct ManagedIpv6AssignmentRuntime {
    pub ops: Arc<dyn Ipv6AssignmentNetOpsExt>,
    pub inner: NetserviceIpv6AssignmentRuntime,
}

/// Go `newManagedIPv6AssignmentRuntime`.
pub fn new_managed_ipv6_assignment_runtime<T: Ipv6AssignmentNetOpsExt + 'static>(ops: Arc<T>) -> ManagedIpv6AssignmentRuntime {
    let inner = NetserviceIpv6AssignmentRuntime::new(ops.clone());
    ManagedIpv6AssignmentRuntime { ops, inner }
}

/// Go `time.Time` as netservice's optional deadline: zero is `None`.
pub fn go_time_to_system_time(t: &GoTime) -> Option<SystemTime> {
    if t.is_zero() {
        return None;
    }
    let nanos = t.unix_nano();
    if nanos >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_nanos(nanos as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_nanos(nanos.unsigned_abs()))
    }
}

/// Go `buildIPv6AssignmentRuntimePlan`.
pub fn build_ipv6_assignment_runtime_plan(item: &IPv6Assignment) -> Result<Ipv6AssignmentRuntimePlan> {
    let mut item = item.clone();
    hydrate_ipv6_assignment_compatibility_fields(&mut item);
    if item.parent_interface.is_empty() {
        return Err(anyhow!("assignment #{} missing parent interface", item.id));
    }
    if item.target_interface.is_empty() {
        return Err(anyhow!("assignment #{} missing target interface", item.id));
    }
    let (parent_prefix, parent_net) = normalize_ipv6_prefix(&item.parent_prefix).map_err(|err| anyhow!("assignment #{} invalid parent_prefix: {err:#}", item.id))?;
    let (assigned_prefix, assigned_net) =
        normalize_ipv6_assignment_requested_prefix(&item).0.map_err(|err| anyhow!("assignment #{} invalid assigned prefix: {err:#}", item.id))?;
    if !ipv6_prefix_contains_prefix(Some(&parent_net), Some(&assigned_net)) {
        return Err(anyhow!("assignment #{} assigned prefix {assigned_prefix} is outside parent prefix {parent_prefix}", item.id));
    }
    let intent = classify_ipv6_assignment_intent(Some(&assigned_net));
    let needs_proxy_ndp = intent.kind == IPV6_ASSIGNMENT_INTENT_SINGLE_ADDRESS;
    let needs_ra_dvertise = intent.addressing == IPV6_ASSIGNMENT_ADDRESSING_SLAAC_RECOMMENDED;
    let mut plan = Ipv6AssignmentRuntimePlan {
        id: item.id,
        parent_interface: item.parent_interface.clone(),
        target_interface: item.target_interface.clone(),
        parent_prefix,
        assigned_prefix,
        proxy_address: String::new(),
        intent,
        needs_forwarding: true,
        needs_proxy_ndp,
        needs_ra_dvertise,
        parent_prefix_net: Some(parent_net),
        assigned_prefix_net: Some(assigned_net),
        gateway_cidr: go_trim_space(&item.gateway_cidr).to_string(),
        reject_prefix: go_trim_space(&item.reject_prefix).to_string(),
        dns_servers: item.dns_servers.as_slice().to_vec(),
        prefix_preferred_until: item.prefix_preferred_until.clone(),
        prefix_valid_until: item.prefix_valid_until.clone(),
    };
    if plan.needs_proxy_ndp {
        plan.proxy_address = canonical_ip_literal(Some(&assigned_net.ip));
    }
    Ok(plan)
}

impl Ipv6AssignmentRuntime for ManagedIpv6AssignmentRuntime {
    /// Go `Reconcile`: resolves every enabled assignment against the current
    /// host prefixes and applies the plans; an assignment that cannot be
    /// planned becomes an issue of its own.
    fn reconcile(&self, items: &[IPv6Assignment]) -> Result<()> {
        let mut host_iface_by_name: BTreeMap<String, HostNetworkInterface> = BTreeMap::new();
        if items.iter().any(|item| item.enabled && !item.upstream_routed) {
            let host_ifaces = load_ipv6_assignment_host_network_interfaces().map_err(|err| anyhow!("load host interfaces for ipv6 resolution: {err:#}"))?;
            host_iface_by_name = build_host_network_interface_map(&host_ifaces);
        }
        let mut plans = Vec::with_capacity(items.len());
        let mut issues = Vec::new();
        for item in items.iter().filter(|item| item.enabled) {
            let resolved = match resolve_ipv6_assignment_for_current_host(item.clone(), &host_iface_by_name) {
                Ok((resolved, _)) => resolved,
                Err(err) => {
                    issues.push(IPv6AssignmentPlanIssue {
                        id: item.id,
                        summary: format!("assignment #{} resolve current parent prefix: {err:#}", item.id),
                        detail: format!("resolve current parent prefix: {err:#}"),
                    });
                    continue;
                }
            };
            let plan = match build_ipv6_assignment_runtime_plan(&resolved) {
                Ok(plan) => plan,
                Err(err) => {
                    issues.push(IPv6AssignmentPlanIssue { id: item.id, summary: format!("{err:#}"), detail: format!("{err:#}") });
                    continue;
                }
            };
            let assigned_address = plan.assigned_prefix_net.as_ref().map(|net| canonical_ip_literal(Some(&net.ip))).unwrap_or_default();
            plans.push(IPv6AssignmentPlan {
                id: plan.id,
                parent_interface: plan.parent_interface,
                target_interface: plan.target_interface,
                parent_prefix: plan.parent_prefix,
                assigned_prefix: plan.assigned_prefix,
                proxy_address: plan.proxy_address,
                gateway_cidr: plan.gateway_cidr,
                reject_prefix: plan.reject_prefix,
                dns_servers: plan.dns_servers,
                prefix_preferred_until: go_time_to_system_time(&plan.prefix_preferred_until),
                prefix_valid_until: go_time_to_system_time(&plan.prefix_valid_until),
                needs_forwarding: plan.needs_forwarding,
                needs_proxy_ndp: plan.needs_proxy_ndp,
                needs_ra: plan.needs_ra_dvertise,
                is_single_address: plan.intent.kind == IPV6_ASSIGNMENT_INTENT_SINGLE_ADDRESS,
                assigned_address,
            });
        }
        self.inner.reconcile(&plans, &issues)
    }

    fn snapshot_stats(&self) -> BTreeMap<i64, Ipv6AssignmentRuntimeStats> {
        self.inner.snapshot_stats().into_iter().collect()
    }

    /// Go `Close`: keeps the applied state for a hot restart when the ops
    /// say so.
    fn close(&self) -> Result<()> {
        let preserve = self.ops.as_close_preserver().is_some_and(|p| p.preserve_ipv6_assignment_state_on_close());
        self.inner.close(preserve)
    }

    fn as_dormant_target_reporter(&self) -> Option<&dyn Ipv6AssignmentDormantTargetReporter> {
        Some(self)
    }

    fn as_stale_route_sweeper(&self) -> Option<&dyn Ipv6AssignmentStaleRouteSweeper> {
        Some(self)
    }
}

impl Ipv6AssignmentDormantTargetReporter for ManagedIpv6AssignmentRuntime {
    fn returned_dormant_targets(&self) -> Vec<String> {
        self.inner.returned_dormant_targets()
    }
}

impl Ipv6AssignmentStaleRouteSweeper for ManagedIpv6AssignmentRuntime {
    /// Go `SweepStaleRoutes`: removes routes on managed network bridges that
    /// look like assignment routes but belong to no current assignment.
    fn sweep_stale_routes(&self, networks: &[ManagedNetwork], items: &[IPv6Assignment]) -> Result<()> {
        let Some(sweeper) = self.ops.as_route_sweeper() else { return Ok(()) };
        let scopes = managed_network_ipv6_route_sweep_scopes(networks);
        if scopes.is_empty() {
            return Ok(());
        }
        sweeper.sweep_ipv6_assignment_routes(&scopes, &ipv6_assignment_route_prefixes_in_use(items))
    }
}

/// Go `collectIPv6AssignmentInterfaceNames`: the parent and target names of
/// the enabled assignments, and how many are enabled.
pub fn collect_ipv6_assignment_interface_names(items: &[IPv6Assignment]) -> (BTreeSet<String>, i64) {
    let mut names = BTreeSet::new();
    let mut count = 0;
    for item in items.iter().filter(|item| item.enabled) {
        count += 1;
        for name in [&item.parent_interface, &item.target_interface] {
            let name = go_trim_space(name);
            if !name.is_empty() {
                names.insert(name.to_string());
            }
        }
    }
    (names, count)
}

/// Go `sortAndDedupeStrings`: trimmed, non-empty, unique, sorted.
pub fn sort_and_dedupe_strings(items: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = items.iter().map(|item| go_trim_space(item).to_string()).filter(|item| !item.is_empty()).collect();
    set.into_iter().collect()
}

/// Go `isManagedNetworkDynamicGuestLink`: a Proxmox guest port name or any
/// `tap*`.
pub fn is_managed_network_dynamic_guest_link(name: &str) -> bool {
    let name = go_trim_space(name);
    if name.is_empty() {
        return false;
    }
    parse_managed_network_proxmox_guest_port(name).is_some() || veer_gocompat::strings::to_lower(name).starts_with("tap")
}

impl ProcessManager {
    /// Go `shouldRedistributeIPv6AssignmentsForInterface`.
    pub fn should_redistribute_ipv6_assignments_for_interface(&self, name: &str) -> bool {
        let st = self.state.lock();
        if !st.managed.ipv6_assignments_configured {
            return false;
        }
        let name = go_trim_space(name);
        if is_managed_network_dynamic_guest_link(name) {
            return true;
        }
        if name.is_empty() || st.managed.ipv6_assignment_interfaces.is_empty() {
            return true;
        }
        st.managed.ipv6_assignment_interfaces.contains(name)
    }

    /// Go `snapshotIPv6AssignmentRuntimeStats` (blocks briefly: the runtime
    /// reads its services' counters).
    pub fn snapshot_ipv6_assignment_runtime_stats(&self) -> BTreeMap<i64, Ipv6AssignmentRuntimeStats> {
        match &self.ipv6_runtime {
            Some(rt) => rt.snapshot_stats(),
            None => BTreeMap::new(),
        }
    }

    /// Go `snapshotManagedNetworkRuntimeStatus`.
    pub fn snapshot_managed_network_runtime_status(&self) -> BTreeMap<i64, ManagedNetworkRuntimeStatus> {
        match &self.managed_network_runtime {
            Some(rt) => rt.snapshot_status(),
            None => BTreeMap::new(),
        }
    }
}

#[cfg(test)]
mod tests;
