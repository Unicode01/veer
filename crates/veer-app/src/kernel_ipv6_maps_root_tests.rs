//! Root tests of `kernel_ipv6_maps` (the IPv6 maps on demand) on the
//! forwarding topology of the plugin pipeline tests: a TC runtime of the
//! test process whose only rule is IPv4 runs with one-entry IPv6 maps and
//! forwards IPv4; an IPv6 rule added later sizes the maps through a rebuild
//! and its traffic flows, while an IPv4 TCP connection opened before keeps
//! working; an IPv6 rule that arrives while the IPv4 banks of an earlier
//! rebuild still drain sizes the IPv6 maps and leaves the IPv4 banks alone;
//! with the setting on the maps are sized from the start.
//!
//! `#[ignore]`d: run them on the test box inside the wrapper of
//! docs/riir/CONVENTIONS.md section 6, one at a time (`--test-threads=1`).

use std::sync::Arc;
use std::time::Duration;

use crate::core_dataplane_test_support::start_tc_rule_mutation_steady_client_with_duration;
use crate::dataplane::RULE_ENGINE_KERNEL;
use crate::dataplane_perf_test_support::*;
use crate::kernel_dualstack_maps_linux::{
    KERNEL_FLOWS_MAP_NAME_V4, KERNEL_FLOWS_MAP_NAME_V6, KERNEL_NAT_PEERS_MAP_NAME_V6, KERNEL_NAT_PORTS_MAP_NAME_V6, KERNEL_RULES_MAP_NAME_V6,
};
use crate::kernel_runtime::{KernelRuleApplyResults, KernelRuleRuntime, KERNEL_ENGINE_TC};
use crate::kernel_runtime_linux::{
    KERNEL_RULES_MAP_NAME, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
};
use crate::model::{Config, Rule};

const IPV6_MAPS: [&str; 4] = [KERNEL_RULES_MAP_NAME_V6, KERNEL_FLOWS_MAP_NAME_V6, KERNEL_NAT_PORTS_MAP_NAME_V6, KERNEL_NAT_PEERS_MAP_NAME_V6];

pub(crate) fn ipv4_rule(t: &DataplanePerfTopology) -> Rule {
    Rule {
        id: 1,
        in_interface: t.client_host_if.clone(),
        in_ip: DATAPLANE_PERF_FRONT_ADDR.into(),
        in_port: DATAPLANE_PERF_FRONT_PORT,
        out_interface: t.backend_host_if.clone(),
        out_ip: DATAPLANE_PERF_BACKEND_ADDR.into(),
        out_source_ip: DATAPLANE_PERF_BACKEND_HOST.into(),
        out_port: DATAPLANE_PERF_BACKEND_PORT,
        protocol: "tcp".into(),
        enabled: true,
        engine_preference: RULE_ENGINE_KERNEL.into(),
        ..Default::default()
    }
}

fn ipv6_rule(t: &DataplanePerfTopology) -> Rule {
    Rule {
        id: 2,
        in_interface: t.client_host_if.clone(),
        in_ip: TC_IPV6_INTEGRATION_FRONT_ADDR.into(),
        in_port: TC_IPV6_INTEGRATION_FRONT_PORT,
        out_interface: t.backend_host_if.clone(),
        out_ip: TC_IPV6_INTEGRATION_BACKEND_ADDR.into(),
        out_source_ip: TC_IPV6_INTEGRATION_BACKEND_HOST.into(),
        out_port: TC_IPV6_INTEGRATION_BACKEND_PORT,
        protocol: "tcp".into(),
        enabled: true,
        engine_preference: RULE_ENGINE_KERNEL.into(),
        ..Default::default()
    }
}

fn assert_running(results: &KernelRuleApplyResults, rules: &[Rule], context: &str) {
    for rule in rules {
        let result = results.get(&rule.id).cloned().unwrap_or_default();
        assert!(result.running && result.engine == KERNEL_ENGINE_TC && result.error.is_empty(), "{context}: rule {} = {result:?}, want running tc", rule.id);
    }
}

pub(crate) fn reconcile(rt: &Tc, rules: &[Rule], context: &str) {
    let results = rt.reconcile(rules).unwrap_or_else(|err| panic!("{context}: Reconcile() error = {err:#}"));
    assert_running(&results, rules, context);
}

/// The capacities of the IPv6 rule, flow and NAT maps, in IPV6_MAPS order.
fn ipv6_map_sizes(rt: &Tc) -> Vec<u32> {
    let coll = rt.coll();
    IPV6_MAPS.iter().map(|name| coll.maps.get(*name).unwrap_or_else(|| panic!("tc map {name} is missing")).max_entries()).collect()
}

/// One IPv4 exchange through the IPv4 rule.
pub(crate) fn ipv4_probe(t: &DataplanePerfTopology, context: &str) {
    let observed = run_xdp_fullnat_integration_probe(t, "tcp", DATAPLANE_PERF_FRONT_PORT, DATAPLANE_PERF_BACKEND_PORT);
    assert_eq!(observed, DATAPLANE_PERF_BACKEND_HOST, "{context}: IPv4 full-NAT backend observed source");
}

pub(crate) fn topology() -> DataplanePerfTopology {
    let t = setup_dataplane_perf_topology();
    seed_dataplane_perf_neighbors(&t);
    seed_tc_ipv6_integration_neighbors(&t);
    t
}

// The setting off (the default): placeholders while only IPv4 rules run,
// sized maps without a restart once an IPv6 rule arrives, and an IPv4
// connection opened before that keeps working across the rebuild.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_ipv6_maps_are_placeholders_until_an_ipv6_rule_sizes_them_live() {
    let t = topology();
    let rt = Tc::new(&Config::default());
    let v4 = ipv4_rule(&t);
    let v6 = ipv6_rule(&t);
    reconcile(&rt, std::slice::from_ref(&v4), "IPv4 only");
    assert_eq!(ipv6_map_sizes(&rt), vec![1; 4], "IPv6 maps without IPv6 rules: {IPV6_MAPS:?}");
    assert!(rt.coll().maps[KERNEL_FLOWS_MAP_NAME_V4].max_entries() > 1, "flows_v4 is sized");
    let view = rt.snapshot_runtime_view_with_force(true);
    assert!(view.loaded && !view.ipv6_maps, "view = {view:?}, want loaded with ipv6_maps false");
    ipv4_probe(&t, "IPv4 only");

    // An IPv4 connection that stays open while the IPv6 rule arrives.
    let target = format!("{DATAPLANE_PERF_FRONT_ADDR}:{DATAPLANE_PERF_FRONT_PORT}");
    let backend = start_dataplane_perf_backend(&t);
    let client = start_tc_rule_mutation_steady_client_with_duration(&t.client_ns, &target, Duration::from_secs(6));
    client.wait_ready();
    std::thread::sleep(Duration::from_secs(1));

    let flows_v4 = map_id(&rt, KERNEL_FLOWS_MAP_NAME_V4);
    reconcile(&rt, &[v4.clone(), v6.clone()], "IPv4 and IPv6");
    assert_eq!(map_id(&rt, KERNEL_FLOWS_MAP_NAME_V4), flows_v4, "the IPv4 maps, whose size stays, go on");
    let sizes = ipv6_map_sizes(&rt);
    assert!(sizes.iter().all(|size| *size > 1), "IPv6 maps with an IPv6 rule: {IPV6_MAPS:?} = {sizes:?}, want sized");
    let view = rt.snapshot_runtime_view_with_force(true);
    assert!(view.ipv6_maps, "view = {view:?}, want ipv6_maps true");
    assert_eq!(view.last_reconcile_mode, "rebuild", "the first IPv6 rule rebuilds");
    if let Err(err) = run_tc_ipv6_integration_probe_ports(&t, "tcp", TC_IPV6_INTEGRATION_FRONT_PORT, TC_IPV6_INTEGRATION_BACKEND_PORT) {
        panic!("IPv6 full-NAT traffic after the IPv6 maps were sized failed: {err}");
    }
    if let Err(err) = client.wait() {
        panic!("the IPv4 connection opened before the IPv6 rule broke: {err}\nbackend logs:\n{}", backend.logs());
    }
    // The probe listens where the backend did.
    drop(backend);
    ipv4_probe(&t, "IPv4 and IPv6");
}

/// The kernel id of a map of the runtime's collection.
fn map_id(rt: &Tc, name: &str) -> u32 {
    let coll = rt.coll();
    coll.maps.get(name).unwrap_or_else(|| panic!("tc map {name} is missing")).id().unwrap_or_else(|err| panic!("id of tc map {name}: {err:#}"))
}

// An IPv6 rule that arrives while the IPv4 banks of an earlier rebuild
// still drain: the IPv6 placeholders take the free old IPv6 bank, the
// IPv6 maps are sized in the same rebuild, and both IPv4 banks stay the
// maps they were, so the IPv4 connection in the old bank keeps working.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_ipv6_maps_are_sized_while_the_ipv4_banks_drain() {
    let t = topology();
    let rt = Tc::new(&Config::default());
    let v4 = ipv4_rule(&t);
    let v4_other = Rule { id: 3, in_port: DATAPLANE_PERF_FRONT_PORT + 1, ..ipv4_rule(&t) };
    let v6 = ipv6_rule(&t);
    reconcile(&rt, std::slice::from_ref(&v4), "IPv4 only");
    assert_eq!(ipv6_map_sizes(&rt), vec![1; 4], "IPv6 maps without IPv6 rules: {IPV6_MAPS:?}");

    // An IPv4 connection whose flow moves to the old IPv4 bank below and
    // stays there.
    let target = format!("{DATAPLANE_PERF_FRONT_ADDR}:{DATAPLANE_PERF_FRONT_PORT}");
    let backend = start_dataplane_perf_backend(&t);
    let client = start_tc_rule_mutation_steady_client_with_duration(&t.client_ns, &target, Duration::from_secs(30));
    client.wait_ready();
    std::thread::sleep(Duration::from_secs(1));

    // A rules map that must grow rebuilds the collection. Its flow maps have
    // another size, so the active IPv4 banks become old banks that drain;
    // the IPv6 maps stay placeholders.
    let rules_capacity = rt.coll().maps[KERNEL_RULES_MAP_NAME].max_entries() as i64;
    let flows_capacity = rt.coll().maps[KERNEL_FLOWS_MAP_NAME_V4].max_entries() as i64;
    {
        let mut st = rt.0.state.lock();
        let mut conf = (*st.conf).clone();
        conf.rules_map_limit = rules_capacity * 2;
        conf.flows_map_limit = flows_capacity / 2;
        st.conf = Arc::new(conf);
    }
    reconcile(&rt, &[v4.clone(), v4_other.clone()], "two IPv4 rules, larger rules map");
    let view = rt.snapshot_runtime_view_with_force(true);
    assert_eq!(view.last_reconcile_mode, "rebuild", "a larger rules map rebuilds: view = {view:?}");
    assert!(rt.coll().maps[KERNEL_RULES_MAP_NAME].max_entries() as i64 > rules_capacity, "rules_v4 grew");
    assert_eq!(ipv6_map_sizes(&rt), vec![1; 4], "IPv6 maps after an IPv4 rebuild: {IPV6_MAPS:?}");
    assert!(!view.ipv6_maps && !view.degraded, "view = {view:?}, want placeholders and not degraded");
    let (flows_v4, flows_old_v4) = (map_id(&rt, KERNEL_FLOWS_MAP_NAME_V4), map_id(&rt, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4));
    assert_eq!(rt.coll().maps[KERNEL_TC_FLOWS_OLD_MAP_NAME_V4].max_entries() as i64, flows_capacity, "the IPv4 connection's maps are the old bank");
    let placeholder_v6 = map_id(&rt, KERNEL_FLOWS_MAP_NAME_V6);
    std::thread::sleep(Duration::from_secs(1));

    reconcile(&rt, &[v4.clone(), v4_other.clone(), v6.clone()], "IPv4 and IPv6 while the IPv4 banks drain");
    let sizes = ipv6_map_sizes(&rt);
    assert!(sizes.iter().all(|size| *size > 1), "IPv6 maps with an IPv6 rule: {IPV6_MAPS:?} = {sizes:?}, want sized");
    let view = rt.snapshot_runtime_view_with_force(true);
    assert!(view.ipv6_maps && !view.degraded && !view.ipv6_maps_growth_ready, "view = {view:?}, want sized IPv6 maps and not degraded");
    assert_eq!(view.last_reconcile_mode, "rebuild");
    assert_eq!(
        (map_id(&rt, KERNEL_FLOWS_MAP_NAME_V4), map_id(&rt, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4)),
        (flows_v4, flows_old_v4),
        "the IPv4 banks stay the maps they were while the old bank drains"
    );
    assert_eq!(map_id(&rt, KERNEL_TC_FLOWS_OLD_MAP_NAME_V6), placeholder_v6, "the IPv6 placeholder moved to the old IPv6 bank");
    assert_eq!(rt.coll().maps[KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6].max_entries(), 1, "the old IPv6 NAT bank is the placeholder");
    if let Err(err) = run_tc_ipv6_integration_probe_ports(&t, "tcp", TC_IPV6_INTEGRATION_FRONT_PORT, TC_IPV6_INTEGRATION_BACKEND_PORT) {
        panic!("IPv6 full-NAT traffic after the IPv6 maps were sized failed: {err}");
    }
    if let Err(err) = client.wait() {
        panic!("the IPv4 connection in the old IPv4 bank broke: {err}\nbackend logs:\n{}", backend.logs());
    }
    // The probe listens where the backend did.
    drop(backend);
    ipv4_probe(&t, "IPv4 and IPv6 while the IPv4 banks drain");
}

// The setting on: the IPv6 maps are sized with only IPv4 rules, and IPv4
// traffic flows.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_kernel_ipv6_maps_on_sizes_the_ipv6_maps_from_the_start() {
    let t = topology();
    let rt = Tc::new(&Config { kernel_ipv6_maps: true, ..Default::default() });
    reconcile(&rt, &[ipv4_rule(&t)], "IPv4 only, kernel_ipv6_maps on");
    let sizes = ipv6_map_sizes(&rt);
    assert!(sizes.iter().all(|size| *size > 1), "IPv6 maps with kernel_ipv6_maps on: {IPV6_MAPS:?} = {sizes:?}, want sized");
    let view = rt.snapshot_runtime_view_with_force(true);
    assert!(view.ipv6_maps, "view = {view:?}, want ipv6_maps true");
    ipv4_probe(&t, "kernel_ipv6_maps on");
}
