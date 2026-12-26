//! Root tests of the map growth of an unchanged entry set: a TC runtime of
//! the test process whose flow and NAT maps are smaller than its
//! configuration wants (as after a hot restart that kept a predecessor's
//! maps) and hold nothing rebuilds with maps of the wanted size at the next
//! reconcile, the one the monitor asks for; it keeps its maps while a flow
//! is in them; a growth that fails is not tried again at once; and a growth
//! the available memory would not hold waits for it. With maps that
//! allocate per entry, a runtime starts at the largest sizes, and one over
//! preallocated maps grows into such maps.
//!
//! `#[ignore]`d: run them on the test box inside the wrapper of
//! docs/riir/CONVENTIONS.md section 6, one at a time (`--test-threads=1`).

use std::sync::Arc;
use std::time::Duration;

use veer_gocompat::time::GoTime;

use crate::core_dataplane_test_support::start_tc_rule_mutation_steady_client_with_duration;
use crate::dataplane_perf_test_support::*;
use crate::kernel_capacity::{with_kernel_adaptive_map_profile_for_test, with_kernel_available_memory_for_test, KernelAdaptiveMapProfile};
use crate::kernel_dualstack_maps_linux::{KERNEL_FLOWS_MAP_NAME_V4, KERNEL_NAT_PEERS_MAP_NAME_V4, KERNEL_NAT_PORTS_MAP_NAME_V4};
use crate::kernel_ipv6_maps_root_tests::{ipv4_probe, ipv4_rule, reconcile, topology};
use crate::kernel_runtime_degraded_linux::kernel_runtime_idle_degraded_rebuild_reason;
use crate::model::{Config, KernelEngineRuntimeView, Rule};

const SMALL: i64 = 4096;
const LARGE: i64 = 16384;
/// More buckets than a hash map may have: the kernel refuses it (E2BIG)
/// before it allocates anything.
const REFUSED: i64 = 1 << 30;

fn small_maps() -> Config {
    Config { kernel_flows_map_limit: SMALL, kernel_nat_map_limit: SMALL, ..Default::default() }
}

/// The configured flow and NAT limits of the running runtime, as a
/// successor with a larger configuration has them over adopted maps.
fn set_limits(rt: &Tc, limit: i64) {
    let mut st = rt.0.state.lock();
    let mut conf = (*st.conf).clone();
    conf.flows_map_limit = limit;
    conf.nat_map_limit = limit;
    st.conf = Arc::new(conf);
}

/// The capacities of the active IPv4 flow and NAT maps.
fn capacities(rt: &Tc) -> (i64, i64) {
    let coll = rt.coll();
    (coll.maps[KERNEL_FLOWS_MAP_NAME_V4].max_entries() as i64, coll.maps[KERNEL_NAT_PORTS_MAP_NAME_V4].max_entries() as i64)
}

fn view(rt: &Tc) -> KernelEngineRuntimeView {
    rt.snapshot_runtime_view_with_force(true)
}

// No flow in any bank: the reconcile of the unchanged entry set rebuilds
// with maps of the wanted size, and the one after it is steady.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_idle_tc_runtime_grows_its_maps_with_an_unchanged_entry_set() {
    let t = topology();
    let rt = Tc::new(&small_maps());
    let rules = [ipv4_rule(&t)];
    reconcile(&rt, &rules, "small maps");
    assert_eq!(capacities(&rt), (SMALL, SMALL), "flow and NAT maps as configured");
    reconcile(&rt, &rules, "small maps, again");
    let before = view(&rt);
    assert!(before.last_reconcile_mode == "steady" && !before.degraded, "view = {before:?}, want steady and not degraded");

    set_limits(&rt, LARGE);
    let degraded = view(&rt);
    assert!(degraded.degraded, "view = {degraded:?}, want degraded with maps below the limits");
    let reason = kernel_runtime_idle_degraded_rebuild_reason(&degraded);
    assert!(reason.contains("idle and eligible for fresh map growth"), "the monitor's reason = {reason:?}; view = {degraded:?}");

    reconcile(&rt, &rules, "larger limits, same entries");
    let grown = view(&rt);
    assert_eq!(grown.last_reconcile_mode, "rebuild", "view = {grown:?}");
    assert_eq!(capacities(&rt), (LARGE, LARGE), "flow and NAT maps after the rebuild");
    assert!(!grown.degraded && !grown.map_growth_backoff, "view = {grown:?}, want not degraded and no wait");
    assert_eq!(kernel_runtime_idle_degraded_rebuild_reason(&grown), "");
    ipv4_probe(&t, "after the growth");

    reconcile(&rt, &rules, "after the growth");
    assert_eq!(view(&rt).last_reconcile_mode, "steady");
    assert_eq!(capacities(&rt), (LARGE, LARGE));
}

// A connection in the maps: the unchanged entry set stays steady on the
// smaller maps, and the connection goes on.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_tc_runtime_with_a_flow_keeps_its_maps_with_an_unchanged_entry_set() {
    let t = topology();
    let rt = Tc::new(&small_maps());
    let rules = [ipv4_rule(&t)];
    reconcile(&rt, &rules, "small maps");

    let target = format!("{DATAPLANE_PERF_FRONT_ADDR}:{DATAPLANE_PERF_FRONT_PORT}");
    let backend = start_dataplane_perf_backend(&t);
    let client = start_tc_rule_mutation_steady_client_with_duration(&t.client_ns, &target, Duration::from_secs(6));
    client.wait_ready();
    std::thread::sleep(Duration::from_secs(1));

    set_limits(&rt, LARGE);
    reconcile(&rt, &rules, "larger limits with a connection open");
    let busy = view(&rt);
    assert_eq!(busy.last_reconcile_mode, "steady", "view = {busy:?}");
    assert_eq!(capacities(&rt), (SMALL, SMALL), "the maps that hold the connection stay");
    assert!(busy.degraded && !busy.map_growth_backoff, "view = {busy:?}, want degraded and no wait");
    if let Err(err) = client.wait() {
        panic!("the connection open across the reconcile failed: {err}");
    }
    drop(backend);
}

// A growth the kernel refuses: the entries keep running on the maps they
// have, the next reconciles of the unchanged set are steady instead of
// loading the programs again, the monitor is given no reason, and a
// changed entry set still rebuilds.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_tc_runtime_waits_after_a_map_growth_that_failed() {
    // As if the memory held the larger maps: the growth gets to the
    // kernel, which refuses it.
    with_kernel_available_memory_for_test(1 << 50, || {
        let t = topology();
        let rt = Tc::new(&small_maps());
        let rules = [ipv4_rule(&t)];
        reconcile(&rt, &rules, "small maps");

        set_limits(&rt, REFUSED);
        reconcile(&rt, &rules, "limits the kernel refuses");
        let waiting = view(&rt);
        assert_eq!(capacities(&rt), (SMALL, SMALL), "the maps of the collection that keeps running");
        assert!(waiting.degraded && waiting.map_growth_backoff, "view = {waiting:?}, want degraded and waiting");
        assert_eq!(kernel_runtime_idle_degraded_rebuild_reason(&waiting), "", "no reason for the monitor while the runtime waits");
        let retry_at = rt.0.state.lock().map_growth_retry_at.clone().expect("a retry time");
        assert!(GoTime::now().before(&retry_at), "the retry time is ahead");

        // Limits the kernel takes, but the wait is not over.
        set_limits(&rt, LARGE);
        reconcile(&rt, &rules, "sane limits while waiting");
        assert_eq!(view(&rt).last_reconcile_mode, "steady");
        assert_eq!(capacities(&rt), (SMALL, SMALL), "no rebuild while waiting");
        assert_eq!(rt.0.state.lock().map_growth_retry_at.clone().map(|at| at.unix_nano()), Some(retry_at.unix_nano()), "the wait is not extended");

        // A changed entry set rebuilds as always, and with nothing in the maps
        // it takes fresh ones of the wanted size.
        let other = Rule { id: 3, in_port: DATAPLANE_PERF_FRONT_PORT + 1, ..ipv4_rule(&t) };
        let both = [rules[0].clone(), other];
        reconcile(&rt, &both, "a second rule while waiting");
        let after = view(&rt);
        assert!(!after.degraded && !after.map_growth_backoff, "view = {after:?}, want not degraded and no wait");
        assert_eq!(capacities(&rt), (LARGE, LARGE), "flow and NAT maps after the changed entry set");
        ipv4_probe(&t, "after the changed entry set");
    });
}

// Too little memory available for the larger maps: the unchanged entry set
// stays steady on the maps it has, the view says why and the monitor is
// given no reason; a changed entry set keeps the size too. Once the memory
// is there, the monitor's reason is back and the maps grow.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_tc_runtime_map_growth_waits_for_memory() {
    let t = topology();
    let rt = Tc::new(&small_maps());
    let rules = [ipv4_rule(&t)];
    reconcile(&rt, &rules, "small maps");
    set_limits(&rt, LARGE);

    let other = Rule { id: 3, in_port: DATAPLANE_PERF_FRONT_PORT + 1, ..ipv4_rule(&t) };
    let both = [rules[0].clone(), other];
    with_kernel_available_memory_for_test(16 << 20, || {
        reconcile(&rt, &rules, "larger limits, little memory");
        let short = view(&rt);
        assert_eq!(short.last_reconcile_mode, "steady", "view = {short:?}");
        assert_eq!(capacities(&rt), (SMALL, SMALL), "the maps keep their size");
        assert!(short.degraded && short.map_growth_memory_pressure && !short.map_growth_backoff, "view = {short:?}");
        assert!(short.degraded_reason.contains("growth waits for memory: the larger flow and NAT maps need"), "reason = {:?}", short.degraded_reason);
        assert_eq!(kernel_runtime_idle_degraded_rebuild_reason(&short), "", "no reason for the monitor");

        // A changed entry set keeps the size too. (No probe here: its flow
        // would keep the maps from growing below.)
        reconcile(&rt, &both, "a second rule, little memory");
        let changed = view(&rt);
        assert_eq!(capacities(&rt), (SMALL, SMALL), "the maps keep their size");
        assert!(changed.map_growth_memory_pressure && changed.active_entries == 2, "view = {changed:?}");
    });

    with_kernel_available_memory_for_test(64 << 30, || {
        let ready = view(&rt);
        assert!(ready.degraded && !ready.map_growth_memory_pressure, "view = {ready:?}");
        let reason = kernel_runtime_idle_degraded_rebuild_reason(&ready);
        assert!(reason.contains("idle and eligible for fresh map growth"), "the monitor's reason = {reason:?}");
        reconcile(&rt, &both, "the memory is there");
        assert_eq!(capacities(&rt), (LARGE, LARGE), "flow and NAT maps after the growth");
        let grown = view(&rt);
        assert!(!grown.degraded && !grown.map_growth_memory_pressure, "view = {grown:?}");
        ipv4_probe(&t, "after the growth");
    });
}

/// Whether each active IPv4 flow and NAT map allocates per entry
/// (BPF_F_NO_PREALLOC).
fn per_entry(rt: &Tc) -> Vec<(&'static str, bool)> {
    let coll = rt.coll();
    [KERNEL_FLOWS_MAP_NAME_V4, KERNEL_NAT_PORTS_MAP_NAME_V4, KERNEL_NAT_PEERS_MAP_NAME_V4]
        .into_iter()
        .map(|name| (name, coll.maps[name].flags() & veer_sys::kernelcap::capacity::BPF_F_NO_PREALLOC != 0))
        .collect()
}

// Maps that allocate per entry (Linux 6.6 and later): a runtime over
// preallocated maps at the tier's base, as a successor that adopted a
// predecessor's, grows into maps at the tier's largest sizes that allocate
// per entry at the next reconcile while idle, and forwards over them; a new
// runtime starts with such maps at once and is steady. Not in Go.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_tc_runtime_with_on_demand_maps_starts_at_the_largest_size() {
    let t = topology();
    let rules = [ipv4_rule(&t)];
    let tier = KernelAdaptiveMapProfile {
        flows_base_limit: SMALL,
        nat_base_limit: SMALL / 2,
        egress_nat_auto_floor: SMALL,
        flows_adaptive_max_limit: LARGE,
        nat_adaptive_max_limit: LARGE,
        ..Default::default()
    };
    let on_demand = KernelAdaptiveMapProfile { on_demand: true, ..tier };
    let rt = with_kernel_adaptive_map_profile_for_test(tier, || {
        let rt = Tc::new(&Config::default());
        reconcile(&rt, &rules, "preallocated maps");
        assert_eq!(capacities(&rt), (SMALL, SMALL / 2), "the tier's bases");
        assert!(per_entry(&rt).iter().all(|(_, on)| !on), "preallocated: {:?}", per_entry(&rt));
        rt
    });
    with_kernel_adaptive_map_profile_for_test(on_demand, || {
        let degraded = view(&rt);
        let reason = kernel_runtime_idle_degraded_rebuild_reason(&degraded);
        assert!(reason.contains("idle and eligible for fresh map growth"), "the monitor's reason = {reason:?}; view = {degraded:?}");
        reconcile(&rt, &rules, "on demand, same entries");
        let grown = view(&rt);
        assert_eq!(grown.last_reconcile_mode, "rebuild", "view = {grown:?}");
        assert_eq!(capacities(&rt), (LARGE, LARGE / 2), "the largest sizes");
        assert!(per_entry(&rt).iter().all(|(_, on)| *on), "per entry: {:?}", per_entry(&rt));
        assert!(!grown.degraded, "view = {grown:?}");
        ipv4_probe(&t, "over maps that allocate per entry");
        // A connection's flows take entries while it is open (a closed
        // one's are gone).
        let target = format!("{DATAPLANE_PERF_FRONT_ADDR}:{DATAPLANE_PERF_FRONT_PORT}");
        let backend = start_dataplane_perf_backend(&t);
        let client = start_tc_rule_mutation_steady_client_with_duration(&t.client_ns, &target, Duration::from_secs(4));
        client.wait_ready();
        std::thread::sleep(Duration::from_secs(1));
        let busy = view(&rt);
        assert!(busy.flows_map_entries > 0 && busy.diag_map_alloc_fail == 0, "the open connection's flows are in the map: {busy:?}");
        if let Err(err) = client.wait() {
            panic!("the connection over maps that allocate per entry failed: {err}");
        }
        drop(backend);
        drop(rt);

        let fresh = Tc::new(&Config::default());
        reconcile(&fresh, &rules, "a new runtime on demand");
        assert_eq!(capacities(&fresh), (LARGE, LARGE / 2), "the largest sizes at once");
        assert!(per_entry(&fresh).iter().all(|(_, on)| *on), "per entry: {:?}", per_entry(&fresh));
        reconcile(&fresh, &rules, "a new runtime on demand, again");
        let steady = view(&fresh);
        assert!(steady.last_reconcile_mode == "steady" && !steady.degraded, "view = {steady:?}");
        assert_eq!(kernel_runtime_idle_degraded_rebuild_reason(&steady), "");
        ipv4_probe(&t, "a new runtime on demand");
    });
}
