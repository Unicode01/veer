//! The egress NAT normalizers, subsets, target resolution, kernel
//! candidates and local inventory; the IPv6 assignment normalization,
//! validation, rebasing and runtime plans; and the managed network
//! compiler (generated IPv6 assignments and auto egress NATs), reload
//! fingerprint and summaries, against the Go daemon: the cases come from
//! the LCG of tests/gocompat/network_plans_fixture_test.go.txt, which wrote
//! tests/fixtures/network_plans/results.jsonl from the real Go functions.
//! Every line must match byte for byte.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Result;
use veer_app::dataplane::{new_rule_dataplane_planner_with_addrs, HostInterfaceAddrs, RuleDataplanePlan, RULE_ENGINE_KERNEL};
use veer_app::egress_nat::*;
use veer_app::host_network::{build_host_network_interface_map, build_interface_info_map, HostInterfaceAddress, HostNetworkInterface, InterfaceInfo};
use veer_app::ip_family::{IP_FAMILY_IPV4, IP_FAMILY_IPV6};
use veer_app::ipv6_assignment::*;
use veer_app::ipv6_assignment_runtime::{build_ipv6_assignment_runtime_plan, ipv6_assignment_route_key, ipv6_assignment_route_prefixes_in_use, managed_network_ipv6_route_sweep_scopes};
use veer_app::kernel_runtime::{empty_kernel_rule_stats_snapshot, KernelRuleApplyResults, KernelRuleRuntime, KernelRuleStatsSnapshot, KernelRuleSupportRuntime};
use veer_app::managed_network_runtime::{compile_managed_network_runtime, managed_network_hash, managed_network_synthetic_id};
use veer_app::model::{EgressNAT, IPv6Assignment, ManagedNetwork, ManagedNetworkReservation, Rule};
use veer_app::procmgr_managed_network_reload::{
    build_managed_network_runtime_reload_fingerprint, collect_managed_network_runtime_touched_interfaces, summarize_managed_network_runtime_reload,
};
use veer_gocompat::json::{GoSlice, GoValue};
use veer_gocompat::time::GoTime;

/// Go `riir3b7LCG`.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 11
    }

    fn pick(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn one<'a>(&mut self, values: &[&'a str]) -> &'a str {
        values[self.pick(values.len())]
    }

    fn some<'a>(&mut self, values: &[&'a str]) -> Vec<&'a str> {
        values.iter().copied().filter(|_| self.pick(3) == 0).collect()
    }
}

const PROTOCOLS: &[&str] = &["tcp", "udp", "icmp", " TCP+udp ", "tcp, icmp", "udp|tcp", "tcp+sctp", "", "+", "icmp/udp", "udp tcp\ticmp", "tcp+udp+icmp", "gre"];
const NAT_TYPES: &[&str] = &["", "symmetric", "full_cone", "FULL_CONE", " Symmetric ", "port_restricted"];
const REDIRECT_MODES: &[&str] = &["", "auto", "vtap", "raw_l2", "prepared_l2", " VTAP ", "other"];
const NAMES: &[&str] = &[
    "vmbr0", "vmbr1", "tap100i0", "tap101i0", "fwpr100p0", "fwln100i0", "veth100i0", "veth200i0", "eno1", "eth0", "wg0", "lo", "veervpn1", " tap102i0 ", "tap7",
];
const KINDS: &[&str] = &["bridge", "device", "tuntap", "veth", "wireguard", "dummy", "", "Bridge", "DEVICE"];
const PARENTS: &[&str] = &["", "", "vmbr0", "vmbr1", " vmbr0 ", "eno1"];
const ADDRS: &[&str] = &["192.0.2.1", "10.0.0.1", "127.0.0.1", "::1", "2001:db8::1", "bad", "0.0.0.0", "198.51.100.10", " 10.0.0.1 ", "::ffff:192.0.2.9"];
const NETWORKS: &[&str] = &["10.0.0.0/24", "10.0.0.1/24", "192.168.0.0/16", "10.0.0.5/32", "127.0.0.0/8", "2001:db8::/64", "bad", "10.20.0.0/24", "10.0.0.0/8", " 192.0.2.0/24 "];
const SOURCES: &[&str] = &["", "198.51.100.10"];

const V6_PARENTS: &[&str] = &["2001:db8::/48", "2001:db8:1::/64", "2001:db8::/64", "fd00::/48", "bad", "2001:db8::1/48", "", " 2001:db8::/48 ", "10.0.0.0/8", "2001:db8::/127"];
const V6_ASSIGNED: &[&str] = &[
    "2001:db8::10/128", "2001:db8:0:1::/64", "2001:db8:1::5/128", "2001:db8::/48", "", "bad", "fd00::1/128", "2001:db8:0:1::/56", "2001:db9::10/128", " 2001:DB8::20/128 ",
];
const V6_ADDRESSES: &[&str] = &["", "2001:db8::10", "2001:db8::10/128", "::1", "10.0.0.1", "2001:db8:0:2::", "fd00::5", "::"];
const V6_PREFIX_LENS: &[i64] = &[0, 64, 128, 129, -1, 48];
const V6_IFACES: &[&str] = &["vmbr0", "eno1", "", " eno1 ", "tap100i0", "tap101i0", "missing"];
const V6_HOST_CIDRS: &[&str] = &["2001:db8::/48", "2001:db9::/48", "fd00::/48", "fd01::/48", "2001:db8:1::/64", "2001:db8::/64", "192.0.2.0/24"];
const V6_HOST_IPS: &[&str] = &["2001:db8::1", "2001:db8::10", "fd00::1", "192.0.2.1"];
const V6_MODES: &[&str] = &["", "single_128", "prefix_64", "prefix", "SINGLE", "bogus"];
const BRIDGE_MODES: &[&str] = &["", "create", "existing", "EXISTING", "weird"];
const IPV4_CIDRS: &[&str] = &["192.0.2.1/24", "10.0.0.1/24", "bad", "", "192.0.2.0/24"];
const DNS: &[&str] = &["", "1.1.1.1", "1.1.1.1, 8.8.8.8", "2001:db8::53"];
const MN_CHILDREN: &[&str] = &["tap100i0", "fwpr100p0", "fwln100i0", "veth100i0", "tap101i0", "veth200i0", "eth0", "eno1", "fwpr101p1", "tap101i1"];
const MN_CHILD_KINDS: &[&str] = &["tuntap", "veth", "device", "bridge", ""];

/// Go `r7Runtime`.
struct R7Runtime {
    available: bool,
}

impl KernelRuleRuntime for R7Runtime {
    fn available(&self) -> (bool, String) {
        if self.available {
            (true, String::new())
        } else {
            (false, "kernel dataplane is unavailable for the fixture".into())
        }
    }
    fn reconcile(&self, _rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        Ok(BTreeMap::new())
    }
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        Ok(empty_kernel_rule_stats_snapshot())
    }
    fn maintain(&self) -> Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        BTreeMap::new()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
    fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
        Some(self)
    }
}

impl KernelRuleSupportRuntime for R7Runtime {
    fn supports_rule(&self, rule: &Rule) -> (bool, String) {
        if rule.out_interface == "wg0" {
            return (false, "selected exit is unavailable".into());
        }
        (true, String::new())
    }
}

macro_rules! obj {
    ($($k:expr => $v:expr),* $(,)?) => {
        GoValue::Object(BTreeMap::from([$(($k.to_string(), GoValue::from($v))),*]))
    };
}

fn int(v: i64) -> GoValue {
    GoValue::Int(v)
}

fn strs<S: AsRef<str>>(items: &[S]) -> GoValue {
    GoValue::Array(items.iter().map(|s| GoValue::from(s.as_ref())).collect())
}

fn errs<T>(r: &Result<T>) -> String {
    match r {
        Ok(_) => String::new(),
        Err(err) => format!("{err:#}"),
    }
}

fn ss(v: &[&str]) -> GoSlice<String> {
    GoSlice::from_vec(v.iter().map(|s| s.to_string()).collect())
}

fn info(name: &str, kind: &str, parent: &str, addrs: Vec<&str>, networks: Vec<&str>) -> InterfaceInfo {
    InterfaceInfo { name: name.into(), kind: kind.into(), parent: parent.into(), addrs: ss(&addrs), i_pv4_networks: ss(&networks) }
}

/// Go `r7TopologyInfos`.
fn topology_infos(g: &mut Lcg) -> Vec<InterfaceInfo> {
    let mut out = Vec::new();
    let a = g.some(ADDRS);
    let n = g.some(NETWORKS);
    out.push(info("vmbr0", "bridge", "", a, n));
    let a = g.some(ADDRS);
    let n = g.some(NETWORKS);
    out.push(info("vmbr1", "bridge", "", a, n));
    out.push(info("lo", "device", "", vec!["127.0.0.1"], vec!["127.0.0.0/8"]));
    for name in g.some(&["tap100i0", "tap101i0", "fwpr100p0", "fwln100i0", "veth100i0", "eth0"]) {
        let kind = g.one(&["tuntap", "veth", "device", "tuntap"]);
        let parent = g.one(&["vmbr0", "vmbr1", "vmbr0", ""]);
        out.push(info(name, kind, parent, vec![], vec![]));
    }
    let parent = g.one(&["", "vmbr0"]);
    let a = g.some(ADDRS);
    let n = g.some(NETWORKS);
    out.push(info("eno1", "device", parent, a, n));
    if g.pick(2) == 0 {
        out.push(info("wg0", "wireguard", "", vec!["10.77.0.1"], vec!["10.77.0.0/24"]));
    }
    out
}

/// Go `r7Infos`.
fn infos(g: &mut Lcg) -> Vec<InterfaceInfo> {
    if g.pick(8) != 0 {
        return topology_infos(g);
    }
    let n = g.pick(7) + 1;
    (0..n)
        .map(|_| {
            let name = g.one(NAMES);
            let kind = g.one(KINDS);
            let parent = g.one(PARENTS);
            let a = g.some(ADDRS);
            let n = g.some(NETWORKS);
            info(name, kind, parent, a, n)
        })
        .collect()
}

fn info_out(info: &InterfaceInfo) -> GoValue {
    obj! {"name" => info.name.as_str(), "kind" => info.kind.as_str(), "parent" => info.parent.as_str()}
}

/// Go `r7EgressNAT`.
fn egress_nat(g: &mut Lcg) -> EgressNAT {
    if g.pick(5) != 0 {
        let mut item = EgressNAT {
            id: g.pick(5) as i64 + 1,
            parent_interface: g.one(&["vmbr0", "vmbr1", "vmbr0", "tap100i0", " vmbr0 "]).into(),
            out_interface: g.one(&["eno1", "wg0", "eno1"]).into(),
            out_source_ip: g.one(SOURCES).into(),
            protocol: g.one(&["tcp+udp+icmp", "tcp", "udp", "", "icmp", "tcp+icmp"]).into(),
            nat_type: g.one(NAT_TYPES).into(),
            redirect_mode: g.one(REDIRECT_MODES).into(),
            enabled: g.pick(5) != 0,
            ..Default::default()
        };
        if g.pick(3) == 0 {
            item.child_interface = g.one(&["tap100i0", "tap101i0", "fwln100i0", "eth0", "missing0"]).into();
        }
        return item;
    }
    let mut item = EgressNAT {
        id: g.pick(5) as i64 + 1,
        parent_interface: g.one(NAMES).into(),
        out_interface: g.one(NAMES).into(),
        out_source_ip: g.one(SOURCES).into(),
        protocol: g.one(PROTOCOLS).into(),
        nat_type: g.one(NAT_TYPES).into(),
        redirect_mode: g.one(REDIRECT_MODES).into(),
        enabled: g.pick(4) != 0,
        ..Default::default()
    };
    if g.pick(2) == 0 {
        item.child_interface = g.one(NAMES).into();
    }
    item
}

fn nat_out(item: &EgressNAT) -> GoValue {
    let overrides: BTreeMap<String, GoValue> = item.subset_overrides.iter().map(|(k, v)| (k.clone(), int(*v))).collect();
    obj! {
        "id" => int(item.id), "parent" => item.parent_interface.as_str(), "child" => item.child_interface.as_str(),
        "out" => item.out_interface.as_str(), "source" => item.out_source_ip.as_str(), "protocol" => item.protocol.as_str(),
        "nat_type" => item.nat_type.as_str(), "redirect" => item.redirect_mode.as_str(), "enabled" => item.enabled,
        "overrides" => GoValue::Object(overrides),
    }
}

fn plan_out(plan: &RuleDataplanePlan) -> GoValue {
    let t = &plan.transient_fallback;
    obj! {
        "preferred" => plan.preferred_engine.as_str(), "effective" => plan.effective_engine.as_str(), "eligible" => plan.kernel_eligible,
        "kernel_reason" => plan.kernel_reason.as_str(), "fallback" => plan.fallback_reason.as_str(),
        "transient" => strs(&[&t.reason_class, &t.out_interface, &t.backend_ip, &t.backend_mac]),
        "refresh" => strs(&[&plan.addr_refresh.out_interface, &plan.addr_refresh.family]),
    }
}

fn rule_out(rule: &Rule) -> GoValue {
    obj! {
        "id" => int(rule.id), "in" => rule.in_interface.as_str(), "in_ip" => rule.in_ip.as_str(), "out" => rule.out_interface.as_str(),
        "out_ip" => rule.out_ip.as_str(), "source" => rule.out_source_ip.as_str(), "protocol" => rule.protocol.as_str(), "enabled" => rule.enabled,
        "engine" => rule.engine_preference.as_str(), "mode" => rule.kernel_mode.as_str(), "nat_type" => rule.kernel_nat_type.as_str(),
        "redirect" => rule.kernel_redirect_mode.as_str(), "unavailable" => rule.kernel_unavailable, "log_kind" => rule.kernel_log_kind.as_str(),
        "log_owner" => int(rule.kernel_log_owner_id),
    }
}

/// Go `r7ProtocolCase`.
fn protocol_case(g: &mut Lcg) -> GoValue {
    let mut protocol = g.one(PROTOCOLS).to_string();
    if g.pick(3) == 0 {
        let a = g.one(PROTOCOLS);
        let sep = g.one(&["+", ",", " ", "/"]);
        let b = g.one(PROTOCOLS);
        protocol = format!("{a}{sep}{b}");
    }
    let nat_type = g.one(NAT_TYPES);
    let mode = g.one(REDIRECT_MODES);
    obj! {
        "kind" => "protocol", "protocol" => protocol.as_str(), "mask" => int(protocol_mask_from_string(&protocol)),
        "names" => strs(&protocol_names_from_mask(protocol_mask_from_string(&protocol))), "normalized" => normalize_egress_nat_protocol(&protocol),
        "valid" => is_valid_egress_nat_protocol(&protocol), "nat_type" => nat_type, "nat_type_normalized" => normalize_egress_nat_type(nat_type),
        "nat_type_valid" => is_valid_egress_nat_type(nat_type), "mode" => mode, "mode_normalized" => normalize_egress_nat_redirect_mode(mode),
        "mode_valid" => is_valid_egress_nat_redirect_mode(mode),
    }
}

/// Go `r7EgressCase`.
fn egress_case(g: &mut Lcg) -> GoValue {
    let infos = infos(g);
    let n = g.pick(4) + 1;
    let items: Vec<EgressNAT> = (0..n).map(|_| egress_nat(g)).collect();
    let mut snapshot = new_egress_nat_interface_snapshot(infos.clone(), None);
    let failed = g.pick(8) == 0;
    if failed {
        snapshot = new_egress_nat_interface_snapshot(Vec::new(), Some(Arc::new(anyhow::anyhow!("netlink dump interrupted"))));
    }
    let limit = [0i64, 2, 5][g.pick(3)];
    let reserved = [0i64, 1, 3][g.pick(3)];
    // The top of the range the synthetic IDs may take: the Go fixtures used
    // u32::MAX, which now belongs to the egress targets (outputs shifted).
    let mut next_id = [1i64, 0, 4294901759][g.pick(3)];
    let runtime: Arc<dyn KernelRuleRuntime> = Arc::new(R7Runtime { available: g.pick(5) != 0 });
    let planner = new_rule_dataplane_planner_with_addrs(Some(runtime), RULE_ENGINE_KERNEL, HostInterfaceAddrs::new(), String::new());

    let compiled = compile_egress_nat_subsets(items.clone(), &snapshot);
    let iface_by_name = build_interface_info_map(&infos);
    let targets: Vec<GoValue> = items
        .iter()
        .map(|item| {
            let resolved = resolve_egress_nat_target_interfaces(item, &infos);
            let names: Vec<String> = resolved.as_ref().map(|r| r.iter().map(|i| i.name.clone()).collect()).unwrap_or_default();
            let scope = normalize_egress_nat_scope(item.clone(), &iface_by_name);
            obj! {"names" => strs(&names), "err" => errs(&resolved), "parent" => scope.parent_interface, "child" => scope.child_interface}
        })
        .collect();
    let parents: Vec<String> = collect_dynamic_egress_nat_parents_with_snapshot(&items, &snapshot).into_iter().collect();
    let (candidates, plans) = build_egress_nat_kernel_candidates_with_snapshot(&items, &planner, limit, reserved, &mut next_id, &snapshot);
    let candidates_out: Vec<GoValue> = candidates
        .iter()
        .map(|c| obj! {"owner" => GoValue::Array(vec![GoValue::from(c.owner.kind.as_str()), int(c.owner.id)]), "rule" => rule_out(&c.rule)})
        .collect();
    let plans_out: BTreeMap<String, GoValue> = plans.iter().map(|(id, plan)| (id.to_string(), plan_out(plan))).collect();
    let matches: Vec<GoValue> = compiled
        .iter()
        .map(|item| {
            let rules: Vec<Rule> = candidates.iter().filter(|c| c.owner.id == item.id).map(|c| c.rule.clone()).collect();
            GoValue::Bool(active_owner_rules_match_egress_nat(&rules, item))
        })
        .collect();
    let mut rules: Vec<Rule> = candidates.iter().map(|c| c.rule.clone()).collect();
    if g.pick(2) == 0 {
        rules.push(Rule { id: 99, out_interface: g.one(NAMES).into(), kernel_mode: KERNEL_MODE_EGRESS_NAT.into(), ..Default::default() });
    }
    let inv = build_kernel_egress_nat_local_inventory_with_snapshot(&rules, &snapshot);
    let (inv_value, inv_err) = match &inv {
        Ok(inv) => (inv.clone(), String::new()),
        Err(err) => (KernelEgressNATLocalInventory::default(), format!("{err:#}")),
    };
    let mut addrs: Vec<String> = inv_value.addrs.keys().map(|v| v.to_string()).collect();
    addrs.sort();
    let networks: BTreeMap<String, GoValue> = inv_value.networks.iter().map(|(p, routed)| (p.to_string(), GoValue::Bool(*routed))).collect();
    obj! {
        "kind" => "egress", "infos" => GoValue::Array(infos.iter().map(info_out).collect()), "items" => GoValue::Array(items.iter().map(nat_out).collect()),
        "failed" => failed, "limit" => int(limit), "reserved" => int(reserved),
        "compiled" => GoValue::Array(compiled.iter().map(nat_out).collect()), "targets" => GoValue::Array(targets), "dynamic_parents" => strs(&parents),
        "candidates" => GoValue::Array(candidates_out), "plans" => GoValue::Object(plans_out), "next_id" => int(next_id), "matches" => GoValue::Array(matches),
        "bypass" => strs(&list_egress_nat_bypass_ipv4s(&infos)), "local_addrs" => strs(&addrs), "local_networks" => GoValue::Object(networks),
        "local_err" => inv_err, "local_empty" => inv_value.empty(),
    }
}

/// Go `r7Assignment`.
fn assignment(g: &mut Lcg) -> IPv6Assignment {
    if g.pick(3) != 0 {
        let parent = g.one(&["2001:db8::/48", "fd00::/48", "2001:db8:1::/64"]);
        let assigned: &[&str] = match parent {
            "2001:db8::/48" => &["2001:db8::10/128", "2001:db8:0:1::/64", "2001:db8:0:100::/56", "2001:db8::ffff/128"],
            "fd00::/48" => &["fd00::1/128", "fd00:0:0:7::/64"],
            _ => &["2001:db8:1::5/128", "2001:db8:1::/64", "2001:db8:1::40/122"],
        };
        let mut item = IPv6Assignment {
            id: g.pick(4) as i64 + 1,
            parent_interface: g.one(&["eno1", "vmbr0"]).into(),
            target_interface: g.one(&["tap100i0", "tap101i0"]).into(),
            parent_prefix: parent.into(),
            assigned_prefix: g.one(assigned).into(),
            enabled: g.pick(5) != 0,
            ..Default::default()
        };
        if g.pick(4) == 0 {
            item.address = item.assigned_prefix[..item.assigned_prefix.len() - 4].to_string();
            item.assigned_prefix = String::new();
        }
        return item;
    }
    let mut item = IPv6Assignment {
        id: g.pick(4) as i64,
        parent_interface: g.one(V6_IFACES).into(),
        target_interface: g.one(V6_IFACES).into(),
        parent_prefix: g.one(V6_PARENTS).into(),
        remark: g.one(&["", " lab "]).into(),
        enabled: g.pick(4) != 0,
        upstream_routed: g.pick(6) == 0,
        ..Default::default()
    };
    if g.pick(3) != 0 {
        item.assigned_prefix = g.one(V6_ASSIGNED).into();
    }
    if g.pick(2) == 0 {
        item.address = g.one(V6_ADDRESSES).into();
        item.prefix_len = V6_PREFIX_LENS[g.pick(V6_PREFIX_LENS.len())];
    }
    if g.pick(4) == 0 {
        item.gateway_cidr = " 2001:db8::1/48 ".into();
        item.reject_prefix = "2001:db8::/48".into();
        item.dns_servers = ss(&["2001:db8::53"]);
        item.prefix_preferred_until = GoTime::unix(1700000000 + g.pick(1000) as i64, 0);
    }
    item
}

fn assignment_out(item: &IPv6Assignment) -> GoValue {
    obj! {
        "id" => int(item.id), "parent" => item.parent_interface.as_str(), "target" => item.target_interface.as_str(),
        "parent_prefix" => item.parent_prefix.as_str(), "assigned" => item.assigned_prefix.as_str(), "address" => item.address.as_str(),
        "prefix_len" => int(item.prefix_len), "remark" => item.remark.as_str(), "enabled" => item.enabled,
    }
}

/// Go `r7HostIfaces`.
fn host_ifaces(g: &mut Lcg) -> Vec<HostNetworkInterface> {
    let mut out = Vec::new();
    for name in ["vmbr0", "eno1", "tap100i0"] {
        if g.pick(4) == 0 {
            continue;
        }
        let mut iface = HostNetworkInterface { name: name.into(), ..Default::default() };
        for cidr in g.some(V6_HOST_CIDRS) {
            let family = if cidr == "192.0.2.0/24" { IP_FAMILY_IPV4 } else { IP_FAMILY_IPV6 };
            let ip = g.one(V6_HOST_IPS);
            iface.addresses.push(HostInterfaceAddress { family: family.into(), cidr: cidr.into(), ip: ip.into(), prefix_len: 0 });
        }
        out.push(iface);
    }
    out
}

fn unix_milli_or_zero(t: &GoTime) -> i64 {
    if t.is_zero() {
        0
    } else {
        t.unix_milli()
    }
}

/// Go `r7IPv6Case`.
fn ipv6_case(g: &mut Lcg) -> GoValue {
    let item = assignment(g);
    let hosts = host_ifaces(g);
    let iface_by_name = build_host_network_interface_map(&hosts);
    let count = g.pick(3);
    let existing: Vec<IPv6Assignment> = (0..count).map(|_| assignment(g)).collect();

    let mut hydrated = item.clone();
    hydrate_ipv6_assignment_compatibility_fields(&mut hydrated);
    let (requested, field) = normalize_ipv6_assignment_requested_prefix(&item);
    let prefix = requested.as_ref().ok().map(|(_, p)| *p);
    let normalized = requested.as_ref().map(|(n, _)| n.clone()).unwrap_or_default();
    let intent = classify_ipv6_assignment_intent(prefix.as_ref());
    let require_id = g.pick(2) == 0;
    let (validated, issues) = normalize_and_validate_ipv6_assignment(item.clone(), "update", require_id, &iface_by_name, &hosts, &existing);
    let issues_out: Vec<GoValue> = issues
        .iter()
        .map(|i| GoValue::Array(vec![GoValue::from(i.scope.as_str()), int(i.index), int(i.id), GoValue::from(i.field.as_str()), GoValue::from(i.message.as_str())]))
        .collect();
    let resolved = resolve_ipv6_assignment_for_current_host(item.clone(), &iface_by_name);
    let (resolved_item, changed, resolve_err) = match &resolved {
        Ok((it, changed)) => (it.clone(), *changed, String::new()),
        // Go returns the item as resolved so far with the error.
        Err(err) => (resolved_on_error(&item), false, format!("{err:#}")),
    };
    let all: Vec<IPv6Assignment> = std::iter::once(item.clone()).chain(existing.iter().cloned()).collect();
    let (resolved_all, warnings) = resolve_ipv6_assignments_for_current_host(&all, &iface_by_name);
    let plan = build_ipv6_assignment_runtime_plan(&item);
    let p = plan.as_ref().ok().cloned().unwrap_or_default();
    let plan_out = obj! {
        "id" => int(p.id), "parent" => p.parent_interface.as_str(), "target" => p.target_interface.as_str(), "parent_prefix" => p.parent_prefix.as_str(),
        "assigned" => p.assigned_prefix.as_str(), "proxy" => p.proxy_address.as_str(),
        "intent" => GoValue::Array(vec![GoValue::from(p.intent.kind.as_str()), GoValue::from(p.intent.addressing.as_str()), int(p.intent.prefix_len)]),
        "forwarding" => p.needs_forwarding, "proxy_ndp" => p.needs_proxy_ndp, "ra" => p.needs_ra_dvertise, "gateway" => p.gateway_cidr.as_str(),
        "reject" => p.reject_prefix.as_str(), "dns" => strs(&p.dns_servers), "preferred_ms" => int(unix_milli_or_zero(&p.prefix_preferred_until)),
    };
    let (mut selected, mut select_err) = (String::new(), String::new());
    if let Some(parent) = iface_by_name.get(&item.parent_interface).filter(|p| !p.name.is_empty()) {
        if let Ok((_, stored)) = normalize_ipv6_prefix(&item.parent_prefix) {
            match select_current_ipv6_parent_prefix(parent, Some(&stored)) {
                Ok((text, _)) => selected = text,
                Err(err) => select_err = format!("{err:#}"),
            }
        }
    }
    let in_use: Vec<String> = ipv6_assignment_route_prefixes_in_use(&all).into_iter().collect();
    obj! {
        "kind" => "ipv6", "item" => assignment_out(&item), "hydrated" => assignment_out(&hydrated),
        "requested" => GoValue::Array(vec![GoValue::from(normalized), GoValue::from(field), GoValue::from(errs(&requested))]),
        "route_key" => ipv6_assignment_route_key(prefix.as_ref()),
        "intent" => GoValue::Array(vec![GoValue::from(intent.kind.as_str()), GoValue::from(intent.addressing.as_str()), int(intent.prefix_len)]),
        "validated" => assignment_out(&validated), "issues" => GoValue::Array(issues_out),
        "resolved" => assignment_out(&resolved_item), "changed" => changed, "resolve_err" => resolve_err,
        "resolved_all" => GoValue::Array(resolved_all.iter().map(assignment_out).collect()), "warnings" => strs(&warnings),
        "plan" => plan_out, "plan_err" => errs(&plan), "selected" => selected, "select_err" => select_err, "in_use" => strs(&in_use),
    }
}

/// What Go's `resolveIPv6AssignmentForCurrentHost` returns with an error:
/// the hydrated item (its errors come after the hydration, before any
/// change).
fn resolved_on_error(item: &IPv6Assignment) -> IPv6Assignment {
    let mut out = item.clone();
    hydrate_ipv6_assignment_compatibility_fields(&mut out);
    out
}

/// Go `r7ManagedInfos`.
fn managed_infos(g: &mut Lcg) -> Vec<InterfaceInfo> {
    let mut out = vec![info("vmbr0", "bridge", "", vec![], vec![]), info("vmbr1", "bridge", "", vec![], vec![])];
    for name in g.some(MN_CHILDREN) {
        let kind = g.one(MN_CHILD_KINDS);
        let parent = g.one(&["vmbr0", "vmbr1", "", "vmbr0"]);
        let addrs = g.some(&["192.0.2.1", "10.0.0.1"]);
        out.push(InterfaceInfo { name: name.into(), kind: kind.into(), parent: parent.into(), addrs: ss(&addrs), ..Default::default() });
    }
    for name in g.some(&["tap100i0", "veth100i0", "tap101i1"]) {
        let kind = g.one(MN_CHILD_KINDS);
        out.push(InterfaceInfo { name: name.into(), kind: kind.into(), ..Default::default() });
    }
    out
}

/// Go `r7ManagedNetwork`.
fn managed_network(g: &mut Lcg) -> ManagedNetwork {
    let parents: Vec<&str> = ["2001:db8::/48", "2001:db8:1::/64", "fd00::/48", "2001:db8::/56"].iter().copied().chain(V6_PARENTS.iter().copied()).collect();
    ManagedNetwork {
        id: g.pick(4) as i64 + 1,
        name: g.one(&["lab", "", " prod "]).into(),
        bridge_mode: g.one(BRIDGE_MODES).into(),
        bridge: g.one(&["vmbr0", "vmbr1", "", " vmbr0 "]).into(),
        bridge_mtu: [0i64, 1500][g.pick(2)],
        bridge_vlan_aware: g.pick(3) == 0,
        uplink_interface: g.one(&["eno1", "", "eth0", "tap100i0"]).into(),
        i_pv4_enabled: g.pick(2) == 0,
        i_pv4_cidr: g.one(IPV4_CIDRS).into(),
        i_pv4_pool_start: g.one(&["", "192.0.2.10"]).into(),
        i_pv4_pool_end: g.one(&["", "192.0.2.20"]).into(),
        i_pv4_dns_servers: g.one(DNS).into(),
        i_pv6_enabled: g.pick(3) != 0,
        i_pv6_parent_interface: g.one(&["eno1", "eno1", "", "vmbr0"]).into(),
        i_pv6_parent_prefix: g.one(&parents).into(),
        i_pv6_assignment_mode: g.one(V6_MODES).into(),
        auto_egress_nat: g.pick(2) == 0,
        enabled: g.pick(5) != 0,
        skip_i_pv4_address_management: g.pick(4) == 0,
        ..Default::default()
    }
}

/// Go `r7ManagedCase`.
fn managed_case(g: &mut Lcg) -> GoValue {
    let infos = managed_infos(g);
    let count = g.pick(3) + 1;
    let networks: Vec<ManagedNetwork> = (0..count).map(|_| managed_network(g)).collect();
    let mut explicit_ipv6 = Vec::new();
    for _ in 0..g.pick(3) {
        let mut item = IPv6Assignment {
            id: g.pick(5) as i64 + 1,
            parent_interface: "eno1".into(),
            target_interface: g.one(MN_CHILDREN).into(),
            parent_prefix: "2001:db8::/48".into(),
            enabled: g.pick(4) != 0,
            ..Default::default()
        };
        item.assigned_prefix = g.one(&["2001:db8::10/128", "2001:db8:0:5::/64", "", "bad"]).into();
        explicit_ipv6.push(item);
    }
    let mut explicit_nats = Vec::new();
    for _ in 0..g.pick(3) {
        explicit_nats.push(EgressNAT {
            id: g.pick(5) as i64 + 1,
            parent_interface: g.one(&["vmbr0", "vmbr1", "tap100i0"]).into(),
            child_interface: g.one(&["", "tap100i0", "eth0"]).into(),
            out_interface: "eno1".into(),
            protocol: g.one(PROTOCOLS).into(),
            enabled: g.pick(4) != 0,
            ..Default::default()
        });
    }
    let mut reservations = Vec::new();
    let mut i = g.pick(3) as i64;
    while i > 0 {
        reservations.push(ManagedNetworkReservation {
            id: i,
            managed_network_id: g.pick(4) as i64,
            mac_address: g.one(&["02:00:00:00:00:01", " 02:00:00:00:00:02 "]).into(),
            i_pv4_address: g.one(&["192.0.2.15", "192.0.2.99", ""]).into(),
            ..Default::default()
        });
        i -= 1;
    }

    let compiled = compile_managed_network_runtime(&networks, &explicit_ipv6, &explicit_nats, &infos);
    let previews: BTreeMap<String, GoValue> = compiled
        .previews
        .iter()
        .map(|(id, p)| {
            (
                id.to_string(),
                obj! {
                    "children" => strs(&p.child_interfaces), "count" => int(p.generated_ipv6_assignment_count),
                    "ids" => GoValue::Array(p.generated_ipv6_assignment_ids.iter().map(|id| int(*id)).collect()),
                    "egress_nat" => p.generated_egress_nat, "warnings" => strs(&p.warnings),
                },
            )
        })
        .collect();
    let scopes: Vec<GoValue> = managed_network_ipv6_route_sweep_scopes(&networks)
        .iter()
        .map(|s| GoValue::Array(vec![GoValue::from(s.bridge.as_str()), GoValue::from(s.parent_prefix.to_string()), int(s.prefix_len)]))
        .collect();
    let effective_ipv6: Vec<IPv6Assignment> = explicit_ipv6.iter().chain(compiled.ipv6_assignments.iter()).cloned().collect();
    let effective_nats: Vec<EgressNAT> = explicit_nats.iter().chain(compiled.egress_nats.iter()).cloned().collect();
    let networks_out: Vec<GoValue> =
        networks.iter().map(|n| obj! {"id" => int(n.id), "bridge" => n.bridge.as_str(), "mode" => n.i_pv6_assignment_mode.as_str()}).collect();
    let redistribute: Vec<String> = compiled.redistribute_ifaces.iter().cloned().collect();
    obj! {
        "kind" => "managed", "networks" => GoValue::Array(networks_out),
        "ipv6" => GoValue::Array(compiled.ipv6_assignments.iter().map(assignment_out).collect()),
        "egress_nats" => GoValue::Array(compiled.egress_nats.iter().map(nat_out).collect()), "redistribute" => strs(&redistribute),
        "previews" => GoValue::Object(previews), "warnings" => strs(&compiled.warnings), "scopes" => GoValue::Array(scopes),
        "fingerprint" => build_managed_network_runtime_reload_fingerprint(&networks, &reservations, &effective_ipv6, &effective_nats, &infos),
        "summary" => summarize_managed_network_runtime_reload(&networks, &reservations, &effective_ipv6, &compiled.egress_nats),
        "touched" => strs(&collect_managed_network_runtime_touched_interfaces(&networks, &effective_ipv6, &compiled)),
        "synthetic" => GoValue::Array(vec![
            int(managed_network_synthetic_id("ipv6", networks[0].id, "tap100i0")),
            int(managed_network_synthetic_id("egress_nat", networks[0].id, " vmbr0 ")),
            GoValue::Uint(managed_network_hash(networks[0].id, "tap100i0")),
        ]),
    }
}

#[test]
fn network_plans_match_go() {
    let want = include_str!("fixtures/network_plans/results.jsonl");
    let mut g = Lcg(20261126);
    let mut lines = want.lines();
    let mut mismatches = Vec::new();
    for i in 0..1200 {
        let mut line = match i % 4 {
            0 => protocol_case(&mut g),
            1 => egress_case(&mut g),
            2 => ipv6_case(&mut g),
            _ => managed_case(&mut g),
        };
        if let GoValue::Object(map) = &mut line {
            map.insert("case".into(), int(i));
        }
        let got = String::from_utf8(veer_gocompat::json::marshal(&line).unwrap()).unwrap();
        let want_line = lines.next().unwrap_or_default();
        if got != want_line && mismatches.len() < 5 {
            mismatches.push(format!("case {i}:\n got: {got}\nwant: {want_line}"));
        }
    }
    assert!(lines.next().is_none(), "fixture has more lines than cases");
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n\n"));
}
