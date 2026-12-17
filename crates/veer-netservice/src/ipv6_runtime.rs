//! Port of internal/netservice/ipv6_runtime.go: applies the IPv6 assignment
//! plans (routes, gateway addresses, reject routes, proxy NDP, forwarding,
//! router advertisements, DHCPv6) through `IPv6AssignmentNetOps` and keeps
//! what it applied so it can remove what is no longer planned.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use anyhow::anyhow;

use crate::dhcpv4_helpers::{dedupe_strings, sort_and_dedupe_strings};
use crate::types::{DHCPv6Config, IPv6RuntimeCounter, RAConfig, RAPrefixLifetime};

/// Go `IPv6AssignmentRuntimeStats`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IPv6AssignmentRuntimeStats {
    pub ra_advertisement_count: u64,
    pub dhcpv6_reply_count: u64,
    pub runtime_status: String,
    pub runtime_detail: String,
}

/// Go `IPv6AssignmentPlan`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IPv6AssignmentPlan {
    pub id: i64,
    pub parent_interface: String,
    pub target_interface: String,
    pub parent_prefix: String,
    pub assigned_prefix: String,
    pub assigned_address: String,
    pub proxy_address: String,
    pub gateway_cidr: String,
    pub reject_prefix: String,
    pub dns_servers: Vec<String>,
    /// When the delegation `assigned_prefix` comes from stops being
    /// preferred and valid; `None` when unknown or unlimited. Router
    /// advertisements of the prefix keep within them.
    pub prefix_preferred_until: Option<SystemTime>,
    pub prefix_valid_until: Option<SystemTime>,
    pub needs_forwarding: bool,
    pub needs_proxy_ndp: bool,
    pub needs_ra: bool,
    pub is_single_address: bool,
}

/// Go `IPv6AssignmentPlanIssue`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IPv6AssignmentPlanIssue {
    pub id: i64,
    pub summary: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IPv6RouteSpec {
    pub prefix: String,
    pub target_interface: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IPv6AddressSpec {
    pub target_interface: String,
    pub cidr: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IPv6RejectRouteSpec {
    pub prefix: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IPv6ProxySpec {
    pub parent_interface: String,
    pub address: String,
}

/// Go `IPv6AssignmentNetOps` (plus `IPv6InterfaceGoneProber`). The calls
/// block (netlink, sysctl files).
pub trait IPv6AssignmentNetOps: Send + Sync {
    fn ensure_ipv6_forwarding_enabled(&self) -> anyhow::Result<()>;
    fn ensure_ipv6_forwarding_enabled_on_interface(&self, interface_name: &str) -> anyhow::Result<()>;
    fn ensure_ipv6_accept_ra_enabled(&self, interface_name: &str) -> anyhow::Result<()>;
    fn ensure_ipv6_proxy_ndp_enabled(&self, parent_interface: &str) -> anyhow::Result<()>;
    fn ensure_ipv6_route(&self, spec: &IPv6RouteSpec) -> anyhow::Result<()>;
    fn delete_ipv6_route(&self, spec: &IPv6RouteSpec) -> anyhow::Result<()>;
    fn ensure_ipv6_address(&self, spec: &IPv6AddressSpec) -> anyhow::Result<()>;
    fn delete_ipv6_address(&self, spec: &IPv6AddressSpec) -> anyhow::Result<()>;
    fn ensure_ipv6_reject_route(&self, spec: &IPv6RejectRouteSpec) -> anyhow::Result<()>;
    fn delete_ipv6_reject_route(&self, spec: &IPv6RejectRouteSpec) -> anyhow::Result<()>;
    fn ensure_ipv6_proxy(&self, spec: &IPv6ProxySpec) -> anyhow::Result<()>;
    fn delete_ipv6_proxy(&self, spec: &IPv6ProxySpec) -> anyhow::Result<()>;
    fn ensure_ipv6_ra(&self, config: &RAConfig) -> anyhow::Result<()>;
    fn delete_ipv6_ra(&self, target_interface: &str) -> anyhow::Result<()>;
    fn ensure_ipv6_dhcpv6(&self, config: &DHCPv6Config) -> anyhow::Result<()>;
    fn delete_ipv6_dhcpv6(&self, target_interface: &str) -> anyhow::Result<()>;
    fn snapshot_ipv6_assignment_counters(&self) -> HashMap<String, IPv6RuntimeCounter>;

    /// Go `IPv6InterfaceGoneProber.IPv6InterfaceGone`: whether no interface
    /// is named name (only a definite "not found" counts); `None` when these
    /// ops cannot tell.
    fn ipv6_interface_gone(&self, _name: &str) -> Option<bool> {
        None
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct EntryState {
    parent_interface: String,
    target_interface: String,
    advertises_ra: bool,
    serves_dhcpv6: bool,
    /// The target interface no longer exists while the assignment is still
    /// planned; see `reconcile`.
    target_gone: bool,
}

#[derive(Default)]
struct Applied {
    routes: BTreeSet<IPv6RouteSpec>,
    addresses: BTreeSet<IPv6AddressSpec>,
    reject_routes: BTreeSet<IPv6RejectRouteSpec>,
    proxies: BTreeSet<IPv6ProxySpec>,
    advertisements: BTreeMap<String, RAConfig>,
    dhcpv6: BTreeMap<String, DHCPv6Config>,
    states: BTreeMap<i64, EntryState>,
    errors: BTreeMap<i64, Vec<String>>,
}

/// Go `IPv6AssignmentRuntime`.
pub struct IPv6AssignmentRuntime {
    ops: Arc<dyn IPv6AssignmentNetOps>,
    applied: Mutex<Applied>,
}

fn append_error(store: &mut BTreeMap<i64, Vec<String>>, id: i64, text: &str) {
    let text = text.trim();
    if id != 0 && !text.is_empty() {
        store.entry(id).or_default().push(text.to_string());
    }
}

fn append_error_matching(
    store: &mut BTreeMap<i64, Vec<String>>,
    states: &BTreeMap<i64, EntryState>,
    text: &str,
    matches: impl Fn(&EntryState) -> bool,
) {
    for (id, state) in states {
        if matches(state) {
            append_error(store, *id, text);
        }
    }
}

/// The reconcile's memo of which interfaces are gone.
struct GoneCache<'a> {
    ops: &'a dyn IPv6AssignmentNetOps,
    seen: HashMap<String, bool>,
}

impl GoneCache<'_> {
    /// Answers from the first check unless recheck is set: after a failure
    /// the interface may have disappeared in between.
    fn gone(&mut self, name: &str, recheck: bool) -> bool {
        if name.trim().is_empty() {
            return false;
        }
        if let Some(&gone) = self.seen.get(name) {
            if gone || !recheck {
                return gone;
            }
        }
        let Some(gone) = self.ops.ipv6_interface_gone(name) else {
            return false;
        };
        self.seen.insert(name.to_string(), gone);
        gone
    }
}

impl IPv6AssignmentRuntime {
    pub fn new(ops: Arc<dyn IPv6AssignmentNetOps>) -> Self {
        IPv6AssignmentRuntime { ops, applied: Mutex::new(Applied::default()) }
    }

    fn lock(&self) -> MutexGuard<'_, Applied> {
        self.applied.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Go `Reconcile`: applies plans, removes what earlier reconciles applied
    /// and is no longer planned, and records per-assignment errors. An
    /// assignment whose target interface is gone (a destroyed guest's tap
    /// the inventory still holds) goes dormant instead of failing: its
    /// route, proxy and services are removed like an unplanned one's.
    pub fn reconcile(&self, plans: &[IPv6AssignmentPlan], plan_issues: &[IPv6AssignmentPlanIssue]) -> anyhow::Result<()> {
        let mut applied = self.lock();
        let ops = self.ops.as_ref();

        let mut routes = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        let mut reject_routes = BTreeSet::new();
        let mut proxies = BTreeSet::new();
        let mut advertisements: BTreeMap<String, RAConfig> = BTreeMap::new();
        let mut dhcpv6: BTreeMap<String, DHCPv6Config> = BTreeMap::new();
        let mut states: BTreeMap<i64, EntryState> = BTreeMap::new();
        let mut errors: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        let mut errs: Vec<String> = Vec::new();
        for issue in plan_issues {
            let summary = issue.summary.trim();
            if !summary.is_empty() {
                errs.push(summary.to_string());
            }
            append_error(&mut errors, issue.id, &issue.detail);
        }

        let mut gone = GoneCache { ops, seen: HashMap::new() };
        let mut target_interfaces: HashSet<String> = HashSet::new();
        let mut needs_forwarding = false;
        let mut forwarding_interfaces: BTreeSet<String> = BTreeSet::new();
        let mut parent_interfaces: BTreeSet<String> = BTreeSet::new();
        for plan in plans {
            if plan.id == 0 {
                continue;
            }
            if gone.gone(&plan.target_interface, false) {
                states.insert(
                    plan.id,
                    EntryState {
                        parent_interface: plan.parent_interface.clone(),
                        target_interface: plan.target_interface.clone(),
                        target_gone: true,
                        ..Default::default()
                    },
                );
                continue;
            }
            if !plan.target_interface.is_empty() {
                target_interfaces.insert(plan.target_interface.clone());
            }
            if plan.needs_forwarding {
                needs_forwarding = true;
                if !plan.parent_interface.is_empty() {
                    parent_interfaces.insert(plan.parent_interface.clone());
                    forwarding_interfaces.insert(plan.parent_interface.clone());
                }
                if !plan.target_interface.is_empty() {
                    forwarding_interfaces.insert(plan.target_interface.clone());
                }
            }
            states.insert(
                plan.id,
                EntryState {
                    parent_interface: plan.parent_interface.clone(),
                    target_interface: plan.target_interface.clone(),
                    advertises_ra: plan.needs_ra || plan.is_single_address,
                    serves_dhcpv6: plan.is_single_address,
                    target_gone: false,
                },
            );
            let mark_gone = |states: &mut BTreeMap<i64, EntryState>| {
                if let Some(state) = states.get_mut(&plan.id) {
                    state.target_gone = true;
                }
            };
            if !plan.gateway_cidr.is_empty() {
                let spec = IPv6AddressSpec { target_interface: plan.target_interface.clone(), cidr: plan.gateway_cidr.clone() };
                if let Err(err) = ops.ensure_ipv6_address(&spec) {
                    if gone.gone(&spec.target_interface, true) {
                        mark_gone(&mut states);
                    } else {
                        let detail = format!("gateway address {} on {}: {err:#}", spec.cidr, spec.target_interface);
                        errs.push(format!("assignment #{} {detail}", plan.id));
                        append_error(&mut errors, plan.id, &detail);
                    }
                }
                addresses.insert(spec);
            }
            let route = IPv6RouteSpec { prefix: plan.assigned_prefix.clone(), target_interface: plan.target_interface.clone() };
            if let Err(err) = ops.ensure_ipv6_route(&route) {
                if gone.gone(&route.target_interface, true) {
                    mark_gone(&mut states);
                } else {
                    let detail = format!("route {} via {}: {err:#}", route.prefix, route.target_interface);
                    errs.push(format!("assignment #{} {detail}", plan.id));
                    append_error(&mut errors, plan.id, &detail);
                }
            }
            routes.insert(route);
            if !plan.reject_prefix.is_empty() {
                let reject = IPv6RejectRouteSpec { prefix: plan.reject_prefix.clone() };
                if let Err(err) = ops.ensure_ipv6_reject_route(&reject) {
                    let detail = format!("reject unassigned prefix {}: {err:#}", reject.prefix);
                    errs.push(format!("assignment #{} {detail}", plan.id));
                    append_error(&mut errors, plan.id, &detail);
                }
                reject_routes.insert(reject);
            }
            if plan.needs_ra {
                let cfg = advertisements.entry(plan.target_interface.clone()).or_default();
                cfg.target_interface = plan.target_interface.clone();
                cfg.prefixes.push(plan.assigned_prefix.clone());
                if plan.prefix_preferred_until.is_some() || plan.prefix_valid_until.is_some() {
                    cfg.prefix_lifetimes.insert(
                        plan.assigned_prefix.trim().to_string(),
                        RAPrefixLifetime { preferred_until: plan.prefix_preferred_until, valid_until: plan.prefix_valid_until },
                    );
                }
            }
            if !plan.dns_servers.is_empty() {
                let cfg = advertisements.entry(plan.target_interface.clone()).or_default();
                cfg.target_interface = plan.target_interface.clone();
                cfg.dns_servers.extend(plan.dns_servers.iter().cloned());
            }
            if plan.is_single_address {
                let ra = advertisements.entry(plan.target_interface.clone()).or_default();
                ra.target_interface = plan.target_interface.clone();
                ra.routes.push(plan.parent_prefix.clone());
                let dhcp = dhcpv6.entry(plan.target_interface.clone()).or_default();
                dhcp.target_interface = plan.target_interface.clone();
                dhcp.addresses.push(plan.assigned_address.clone());
                dhcp.dns_servers.extend(plan.dns_servers.iter().cloned());
            }
            if !plan.needs_proxy_ndp {
                continue;
            }
            if let Err(err) = ops.ensure_ipv6_proxy_ndp_enabled(&plan.parent_interface) {
                let detail = format!("enable proxy_ndp on {}: {err:#}", plan.parent_interface);
                errs.push(format!("assignment #{} {detail}", plan.id));
                append_error(&mut errors, plan.id, &detail);
            }
            let proxy = IPv6ProxySpec { parent_interface: plan.parent_interface.clone(), address: plan.proxy_address.clone() };
            if let Err(err) = ops.ensure_ipv6_proxy(&proxy) {
                let detail = format!("proxy ndp {} on {}: {err:#}", proxy.address, proxy.parent_interface);
                errs.push(format!("assignment #{} {detail}", plan.id));
                append_error(&mut errors, plan.id, &detail);
            }
            proxies.insert(proxy);
        }

        if needs_forwarding {
            if let Err(err) = ops.ensure_ipv6_forwarding_enabled() {
                let msg = format!("enable ipv6 forwarding: {err:#}");
                errs.push(msg.clone());
                for id in states.keys() {
                    append_error(&mut errors, *id, &msg);
                }
            }
        }
        // A target that disappeared after its assignment was applied above
        // only fails the steps that follow; those are skipped for it.
        let target_gone_now = |name: &str, states: &mut BTreeMap<i64, EntryState>, gone: &mut GoneCache| {
            if !target_interfaces.contains(name) || !gone.gone(name, true) {
                return false;
            }
            for state in states.values_mut().filter(|state| state.target_interface == name) {
                state.target_gone = true;
            }
            true
        };
        for name in &forwarding_interfaces {
            if let Err(err) = ops.ensure_ipv6_forwarding_enabled_on_interface(name) {
                if !target_gone_now(name, &mut states, &mut gone) {
                    let msg = format!("enable ipv6 forwarding on {name}: {err:#}");
                    errs.push(msg.clone());
                    append_error_matching(&mut errors, &states, &msg, |s| s.parent_interface == *name || s.target_interface == *name);
                }
            }
        }
        for parent in &parent_interfaces {
            if let Err(err) = ops.ensure_ipv6_accept_ra_enabled(parent) {
                let msg = format!("enable ipv6 accept_ra on {parent}: {err:#}");
                errs.push(msg.clone());
                append_error_matching(&mut errors, &states, &msg, |s| s.parent_interface == *parent);
            }
        }
        for (target, cfg) in dhcpv6.iter_mut() {
            cfg.addresses = sort_and_dedupe_strings(&cfg.addresses);
            // DNS servers stay in the order the plans give them: clients
            // ask the first one first.
            cfg.dns_servers = dedupe_strings(&cfg.dns_servers);
            let ra = advertisements.entry(target.clone()).or_default();
            ra.target_interface = target.clone();
            ra.managed = true;
        }
        for (target, cfg) in &advertisements {
            let mut cfg = cfg.clone();
            cfg.prefixes = sort_and_dedupe_strings(&cfg.prefixes);
            cfg.routes = sort_and_dedupe_strings(&cfg.routes);
            cfg.dns_servers = dedupe_strings(&cfg.dns_servers);
            if let Err(err) = ops.ensure_ipv6_ra(&cfg) {
                if !target_gone_now(target, &mut states, &mut gone) {
                    let msg = format!("advertise ipv6 on {target}: {err:#}");
                    errs.push(msg.clone());
                    append_error_matching(&mut errors, &states, &msg, |s| s.target_interface == *target && s.advertises_ra);
                }
            }
        }
        for (target, cfg) in &dhcpv6 {
            if let Err(err) = ops.ensure_ipv6_dhcpv6(cfg) {
                if !target_gone_now(target, &mut states, &mut gone) {
                    let msg = format!("serve dhcpv6 on {target}: {err:#}");
                    errs.push(msg.clone());
                    append_error_matching(&mut errors, &states, &msg, |s| s.target_interface == *target && s.serves_dhcpv6);
                }
            }
        }

        for route in &applied.routes {
            if !routes.contains(route) {
                if let Err(err) = ops.delete_ipv6_route(route) {
                    errs.push(format!("remove ipv6 route {} via {}: {err:#}", route.prefix, route.target_interface));
                    routes.insert(route.clone());
                }
            }
        }
        for reject in &applied.reject_routes {
            if !reject_routes.contains(reject) {
                if let Err(err) = ops.delete_ipv6_reject_route(reject) {
                    errs.push(format!("remove ipv6 reject route {}: {err:#}", reject.prefix));
                    reject_routes.insert(reject.clone());
                }
            }
        }
        for address in &applied.addresses {
            if !addresses.contains(address) {
                if let Err(err) = ops.delete_ipv6_address(address) {
                    errs.push(format!("remove ipv6 gateway address {} on {}: {err:#}", address.cidr, address.target_interface));
                    addresses.insert(address.clone());
                }
            }
        }
        for proxy in &applied.proxies {
            if !proxies.contains(proxy) {
                if let Err(err) = ops.delete_ipv6_proxy(proxy) {
                    errs.push(format!("remove proxy ndp {} on {}: {err:#}", proxy.address, proxy.parent_interface));
                    proxies.insert(proxy.clone());
                }
            }
        }
        for (target, cfg) in &applied.advertisements {
            if !advertisements.contains_key(target) {
                if let Err(err) = ops.delete_ipv6_ra(target) {
                    errs.push(format!("remove router advertisement on {target}: {err:#}"));
                    advertisements.insert(target.clone(), cfg.clone());
                }
            }
        }
        for (target, cfg) in &applied.dhcpv6 {
            if !dhcpv6.contains_key(target) {
                if let Err(err) = ops.delete_ipv6_dhcpv6(target) {
                    errs.push(format!("remove dhcpv6 on {target}: {err:#}"));
                    dhcpv6.insert(target.clone(), cfg.clone());
                }
            }
        }

        *applied = Applied { routes, addresses, reject_routes, proxies, advertisements, dhcpv6, states, errors };
        if errs.is_empty() {
            return Ok(());
        }
        Err(anyhow!("{}", errs.join("; ")))
    }

    /// Go `DormantTargets`: the target interfaces of the assignments the
    /// last reconcile left dormant because the interface was gone, sorted.
    pub fn dormant_targets(&self) -> Vec<String> {
        let applied = self.lock();
        let targets: Vec<String> =
            applied.states.values().filter(|state| state.target_gone).map(|state| state.target_interface.clone()).collect();
        sort_and_dedupe_strings(&targets)
    }

    /// Go `ReturnedDormantTargets`: the dormant targets that exist again,
    /// such as the tap of a restarted guest. They need another reconcile.
    pub fn returned_dormant_targets(&self) -> Vec<String> {
        self.dormant_targets()
            .into_iter()
            .filter(|target| self.ops.ipv6_interface_gone(target) == Some(false))
            .collect()
    }

    /// Go `SnapshotStats`: per assignment, the counters and the status of
    /// its services.
    pub fn snapshot_stats(&self) -> HashMap<i64, IPv6AssignmentRuntimeStats> {
        let (states, errors) = {
            let applied = self.lock();
            (applied.states.clone(), applied.errors.clone())
        };
        if states.is_empty() && errors.is_empty() {
            return HashMap::new();
        }
        let counters = self.ops.snapshot_ipv6_assignment_counters();
        let ids: BTreeSet<i64> = states.keys().chain(errors.keys()).copied().collect();
        let mut stats = HashMap::with_capacity(ids.len());
        for id in ids {
            let state = states.get(&id).cloned().unwrap_or_default();
            let counter = counters.get(&state.target_interface).cloned().unwrap_or_default();
            let id_errors = errors.get(&id).cloned().unwrap_or_default();
            let mut stat = IPv6AssignmentRuntimeStats::default();
            let mut details = id_errors.clone();
            let mut component_statuses = Vec::with_capacity(2);
            if state.advertises_ra {
                stat.ra_advertisement_count = counter.ra_advertisement_count;
                if !counter.ra_status_detail.trim().is_empty() {
                    details.push(format!("router advertisement: {}", counter.ra_status_detail));
                }
                component_statuses.push(counter.ra_status.trim().to_string());
            }
            if state.serves_dhcpv6 {
                stat.dhcpv6_reply_count = counter.dhcpv6_reply_count;
                if !counter.dhcpv6_status_detail.trim().is_empty() {
                    details.push(format!("dhcpv6: {}", counter.dhcpv6_status_detail));
                }
                component_statuses.push(counter.dhcpv6_status.trim().to_string());
            }
            stat.runtime_status = if !id_errors.is_empty() {
                "error".into()
            } else if state.target_gone {
                details.push(format!(
                    "target interface {} is gone; the assignment is removed once the interface inventory drops it",
                    state.target_interface
                ));
                "draining".into()
            } else if component_statuses.is_empty() {
                details.push("route/proxy only".into());
                "running".into()
            } else if component_statuses.iter().any(|s| s == "error") {
                "error".into()
            } else if component_statuses.iter().any(|s| s == "draining" || s.is_empty()) {
                "draining".into()
            } else {
                "running".into()
            };
            stat.runtime_detail = sort_and_dedupe_strings(&details).join("; ");
            stats.insert(id, stat);
        }
        stats
    }

    /// Go `Close`: with preserve (a hot restart) everything is left in
    /// place; otherwise every applied item is removed.
    pub fn close(&self, preserve: bool) -> anyhow::Result<()> {
        let mut applied = self.lock();
        if preserve {
            veer_gocompat::log::printf!(
                "ipv6 assignment runtime: preserving applied state for hot restart (routes={} addresses={} reject_routes={} proxies={} ra={} dhcpv6={})",
                applied.routes.len(),
                applied.addresses.len(),
                applied.reject_routes.len(),
                applied.proxies.len(),
                applied.advertisements.len(),
                applied.dhcpv6.len()
            );
            *applied = Applied::default();
            return Ok(());
        }
        let ops = self.ops.as_ref();
        let mut errs = Vec::new();
        for proxy in &applied.proxies {
            if let Err(err) = ops.delete_ipv6_proxy(proxy) {
                errs.push(format!("remove proxy ndp {} on {}: {err:#}", proxy.address, proxy.parent_interface));
            }
        }
        for route in &applied.routes {
            if let Err(err) = ops.delete_ipv6_route(route) {
                errs.push(format!("remove ipv6 route {} via {}: {err:#}", route.prefix, route.target_interface));
            }
        }
        for reject in &applied.reject_routes {
            if let Err(err) = ops.delete_ipv6_reject_route(reject) {
                errs.push(format!("remove ipv6 reject route {}: {err:#}", reject.prefix));
            }
        }
        for address in &applied.addresses {
            if let Err(err) = ops.delete_ipv6_address(address) {
                errs.push(format!("remove ipv6 gateway address {} on {}: {err:#}", address.cidr, address.target_interface));
            }
        }
        for target in applied.advertisements.keys() {
            if let Err(err) = ops.delete_ipv6_ra(target) {
                errs.push(format!("remove router advertisement on {target}: {err:#}"));
            }
        }
        for target in applied.dhcpv6.keys() {
            if let Err(err) = ops.delete_ipv6_dhcpv6(target) {
                errs.push(format!("remove dhcpv6 on {target}: {err:#}"));
            }
        }
        *applied = Applied::default();
        if errs.is_empty() {
            return Ok(());
        }
        Err(anyhow!("{}", errs.join("; ")))
    }
}
