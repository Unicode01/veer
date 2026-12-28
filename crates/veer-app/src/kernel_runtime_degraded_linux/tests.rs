//! kernel_runtime_degraded_linux_test.go. The desired capacities follow the
//! adaptive map profile, so the cases run under the default profile.
//!
//! Tests named `root_*` create BPF maps: they need root and are `#[ignore]`d.

use veer_ebpf::spec::MapSection;
use veer_ebpf::{Map, MapSpec, MapType, PinType};

use super::*;
use crate::kernel_capacity::{default_kernel_adaptive_map_profile, kernel_adaptive_egress_nat_auto_map_floor, with_kernel_adaptive_map_profile_for_test};
use crate::kernel_runtime_linux::{TcFlowKeyV4, TcFlowValueV4, TcNATPortKeyV4, TcNATPortValue};
use crate::kernel_runtime::{KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};

fn caps(rules: i64, flows: i64, nat_ports: i64) -> KernelMapCapacities {
    KernelMapCapacities { rules, flows, nat_ports, ipv6: true }
}

fn default_profile<R>(f: impl FnOnce() -> R) -> R {
    with_kernel_adaptive_map_profile_for_test(default_kernel_adaptive_map_profile(), f)
}

// TestTCKernelRuntimeDegradedState and TestTCKernelRuntimeDegradedStateMentionsHotRestart.
#[test]
fn tc_kernel_runtime_degraded_state_names_both_maps_and_the_hot_restart() {
    default_profile(|| {
        let state = tc_kernel_runtime_degraded_state(
            40000,
            &caps(65536, 131072, 65536),
            &KernelRuntimeMapCountSnapshot::default(),
            0,
            0,
            0,
            false,
            true,
            KERNEL_RUNTIME_DEGRADED_SOURCE_HOT_RESTART,
        );
        assert!(state.active);
        assert!(state.reason.contains(KERNEL_FLOWS_MAP_NAME) && state.reason.contains(KERNEL_NAT_PORTS_MAP_NAME), "{}", state.reason);
        assert!(state.reason.contains("hot restart") && state.reason.contains("cold restart"), "{}", state.reason);
        assert!(state.reason.starts_with("degraded: flows_v4 capacity=131072 below desired="), "{}", state.reason);
    });
}

// TestKernelRuntimeDegradedStateSkipsZeroPreparedEntries.
#[test]
fn kernel_runtime_degraded_state_skips_zero_prepared_entries() {
    default_profile(|| {
        let state = tc_kernel_runtime_degraded_state(
            0,
            &caps(16384, 65536, 65536),
            &KernelRuntimeMapCountSnapshot::default(),
            0,
            0,
            0,
            false,
            true,
            KERNEL_RUNTIME_DEGRADED_SOURCE_NONE,
        );
        assert_eq!(state, KernelRuntimeDegradedState::default());
    });
}

// TestXDPKernelRuntimeDegradedStateIgnoresSatisfiedCapacity.
#[test]
fn xdp_kernel_runtime_degraded_state_ignores_satisfied_capacity() {
    default_profile(|| {
        let state = xdp_kernel_runtime_degraded_state(
            16384,
            &caps(16384, 262144, 0),
            &KernelRuntimeMapCountSnapshot::default(),
            0,
            0,
            0,
            false,
            true,
            KERNEL_RUNTIME_DEGRADED_SOURCE_NONE,
        );
        assert!(!state.active, "{state:?}");
    });
}

// TestTCKernelRuntimeDegradedStateUsesEgressNATAutoMapFloor.
#[test]
fn tc_kernel_runtime_degraded_state_uses_egress_nat_auto_map_floor() {
    default_profile(|| {
        let auto_floor = kernel_adaptive_egress_nat_auto_map_floor();
        let actual = (auto_floor / 2).max(1);
        let state = tc_kernel_runtime_degraded_state(
            128,
            &caps(16384, actual, actual / 2),
            &KernelRuntimeMapCountSnapshot::default(),
            0,
            0,
            0,
            true,
            true,
            KERNEL_RUNTIME_DEGRADED_SOURCE_NONE,
        );
        assert!(state.active, "auto floor={auto_floor} raises the desired capacity above actual={actual}");
        assert!(state.reason.contains(KERNEL_FLOWS_MAP_NAME) && state.reason.contains(KERNEL_NAT_PORTS_MAP_NAME), "{}", state.reason);
        assert!(state.reason.ends_with("restart is required to apply larger preserved maps without breaking active sessions"));
    });
}

// NAT maps of half the flow map are what the engine wants; the maps of a
// version that made both the same size, adopted by a hot restart, are more.
// Not in Go.
#[test]
fn nat_maps_of_half_the_flow_map_are_not_degraded() {
    default_profile(|| {
        let floor = kernel_adaptive_egress_nat_auto_map_floor();
        let counts = KernelRuntimeMapCountSnapshot::default();
        for egress_nat in [false, true] {
            for nat in [floor / 2, floor] {
                let state =
                    tc_kernel_runtime_degraded_state(128, &caps(16384, floor, nat), &counts, 0, 0, 0, egress_nat, true, KERNEL_RUNTIME_DEGRADED_SOURCE_HOT_RESTART);
                assert_eq!(state, KernelRuntimeDegradedState::default(), "egress nat {egress_nat}, nat_ports capacity {nat}");
            }
            let state =
                tc_kernel_runtime_degraded_state(128, &caps(16384, floor, floor / 2 - 1), &counts, 0, 0, 0, egress_nat, true, KERNEL_RUNTIME_DEGRADED_SOURCE_HOT_RESTART);
            assert!(state.active && !state.reason.contains(KERNEL_FLOWS_MAP_NAME), "{state:?}");
        }
    });
}

// TestTCKernelRuntimeDegradedStateUsesLiveOccupancyForAdaptiveGrowth.
#[test]
fn tc_kernel_runtime_degraded_state_uses_live_occupancy_for_adaptive_growth() {
    default_profile(|| {
        let counts = KernelRuntimeMapCountSnapshot { flows_entries: 200000, nat_entries: 200000, ..Default::default() };
        let state =
            tc_kernel_runtime_degraded_state(8, &caps(16384, 262144, 262144), &counts, 0, 0, 0, false, true, KERNEL_RUNTIME_DEGRADED_SOURCE_LIVE_PRESERVE);
        assert!(state.active);
        assert!(state.reason.contains("desired=524288"), "{}", state.reason);
        assert!(state.reason.contains("live updates kept smaller flow maps"), "{}", state.reason);
    });
}

// A configured limit is what a rebuild gives the map: it does not grow with
// the entries, with egress NAT or without (Go grew it whenever the egress
// NAT floors were in use). No configured limit: the floors, and growth.
#[test]
fn tc_kernel_runtime_degraded_state_keeps_configured_limits_with_egress_nat() {
    default_profile(|| {
        let counts = KernelRuntimeMapCountSnapshot { flows_entries: 6, nat_entries: 3, ..Default::default() };
        let actual = caps(16384, 8192, 8192);
        let configured = tc_kernel_runtime_degraded_state(1, &actual, &counts, 0, 8192, 8192, true, true, KERNEL_RUNTIME_DEGRADED_SOURCE_HOT_RESTART);
        assert!(!configured.active, "{configured:?}");
        let larger = tc_kernel_runtime_degraded_state(1, &actual, &counts, 0, 32768, 32768, true, true, KERNEL_RUNTIME_DEGRADED_SOURCE_HOT_RESTART);
        assert!(
            larger.active
                && larger.reason.starts_with("degraded: flows_v4 capacity=8192 below desired=32768, nat_ports_v4 capacity=8192 below desired=32768;"),
            "{}",
            larger.reason
        );
        let busy = KernelRuntimeMapCountSnapshot { flows_entries: 200000, nat_entries: 200000, ..Default::default() };
        let unset =
            tc_kernel_runtime_degraded_state(1, &caps(16384, 262144, 262144), &busy, 0, 0, 0, true, true, KERNEL_RUNTIME_DEGRADED_SOURCE_LIVE_PRESERVE);
        assert!(unset.active && unset.reason.contains("desired=524288"), "{}", unset.reason);
    });
}

// TestKernelRuntimeCanGrowMapsWhenIdle.
#[test]
fn kernel_runtime_can_grow_maps_when_idle_follows_go() {
    let actual = caps(16384, 131072, 131072);
    let desired = caps(16384, 262144, 262144);
    assert!(kernel_runtime_can_grow_maps_when_idle(&actual, &desired, &KernelRuntimeMapCountSnapshot::default(), true));
    let flows = KernelRuntimeMapCountSnapshot { flows_entries: 1, ..Default::default() };
    assert!(!kernel_runtime_can_grow_maps_when_idle(&actual, &desired, &flows, true));
    let nat = KernelRuntimeMapCountSnapshot { nat_entries: 1, ..Default::default() };
    assert!(!kernel_runtime_can_grow_maps_when_idle(&actual, &desired, &nat, true));
    assert!(!kernel_runtime_can_grow_maps_when_idle(&caps(16384, 262144, 1), &desired, &flows, true), "only the NAT maps are to grow (Go: true)");
    assert!(kernel_runtime_can_grow_maps_when_idle(&caps(1, 131072, 1), &desired, &nat, false), "NAT ignored without NAT maps");
    assert!(!kernel_runtime_can_grow_maps_when_idle(&desired, &desired, &KernelRuntimeMapCountSnapshot::default(), true), "nothing to grow");
    assert!(kernel_runtime_needs_map_growth(&actual, &desired, true));
    assert!(!kernel_runtime_needs_map_growth(&caps(0, 0, 0), &desired, true), "unknown capacities never need growth");
}

// The first IPv6 rule on an engine with IPv6 placeholders: the growth
// machinery sees the IPv6 maps below their desired size.
#[test]
fn ipv6_placeholders_need_growth_when_ipv6_rules_want_maps() {
    let placeholders = KernelMapCapacities { ipv6: false, ..caps(16384, 262144, 262144) };
    let sized = caps(16384, 262144, 262144);
    let unwanted = KernelMapCapacities { ipv6: false, ..sized };
    assert!(kernel_runtime_needs_map_growth(&placeholders, &sized, true));
    assert_eq!(kernel_runtime_map_growth_details(&placeholders, &sized, true), vec!["flows_v6 capacity=1 below desired=262144".to_string()]);
    assert!(!kernel_runtime_needs_map_growth(&placeholders, &unwanted, true), "no IPv6 rule: placeholders are what is wanted");
    assert!(!kernel_runtime_needs_map_growth(&sized, &unwanted, true), "sized maps are never shrunk in place");
    assert!(!kernel_runtime_needs_map_growth(&KernelMapCapacities { ipv6: false, ..caps(0, 0, 0) }, &sized, true), "unknown capacities");
    // Fresh maps only while idle: IPv4 flows or NAT entries keep them.
    let idle = KernelRuntimeMapCountSnapshot::default();
    assert!(kernel_runtime_can_grow_maps_when_idle(&placeholders, &sized, &idle, true));
    let flows = KernelRuntimeMapCountSnapshot { flows_entries: 1, ..Default::default() };
    assert!(!kernel_runtime_can_grow_maps_when_idle(&placeholders, &sized, &flows, true));
    let nat = KernelRuntimeMapCountSnapshot { nat_entries: 1, ..Default::default() };
    assert!(!kernel_runtime_can_grow_maps_when_idle(&placeholders, &sized, &nat, true));
    assert!(kernel_runtime_can_grow_maps_when_idle(&placeholders, &sized, &nat, false), "NAT ignored without NAT maps");
    // The degraded state names the IPv6 map, only while IPv6 maps are wanted.
    default_profile(|| {
        let actual = KernelMapCapacities { ipv6: false, ..caps(16384, 262144, 262144) };
        let counts = KernelRuntimeMapCountSnapshot::default();
        let wanted = tc_kernel_runtime_degraded_state(8, &actual, &counts, 0, 0, 0, false, true, KERNEL_RUNTIME_DEGRADED_SOURCE_LIVE_PRESERVE);
        assert!(wanted.active && wanted.reason.starts_with("degraded: flows_v6 capacity=1 below desired=262144;"), "{}", wanted.reason);
        let unwanted = tc_kernel_runtime_degraded_state(8, &actual, &counts, 0, 0, 0, false, false, KERNEL_RUNTIME_DEGRADED_SOURCE_LIVE_PRESERVE);
        assert!(!unwanted.active, "{unwanted:?}");
        let xdp = xdp_kernel_runtime_degraded_state(8, &actual, &counts, 0, 0, 0, false, true, KERNEL_RUNTIME_DEGRADED_SOURCE_NONE);
        assert!(xdp.active && xdp.reason.contains("flows_v6"), "{}", xdp.reason);
    });
}

// TestKernelRuntimeIdleDegradedRebuildReason.
#[test]
fn kernel_runtime_idle_degraded_rebuild_reason_follows_go() {
    let mut view =
        KernelEngineRuntimeView { name: KERNEL_ENGINE_TC.into(), loaded: true, active_entries: 8, degraded: true, ..Default::default() };
    assert_eq!(kernel_runtime_idle_degraded_rebuild_reason(&view), "tc degraded runtime is idle and eligible for fresh map growth");
    view.nat_map_entries = 3;
    assert_eq!(kernel_runtime_idle_degraded_rebuild_reason(&view), "");
    let view = KernelEngineRuntimeView {
        name: KERNEL_ENGINE_XDP.into(),
        loaded: true,
        active_entries: 8,
        degraded: true,
        nat_map_entries: 3,
        ..Default::default()
    };
    assert_eq!(kernel_runtime_idle_degraded_rebuild_reason(&view), "");
    let view = KernelEngineRuntimeView { pressure_active: true, ..view };
    assert_eq!(kernel_runtime_idle_degraded_rebuild_reason(&view), "");
}

// Placeholder IPv6 maps that can be sized do not wait for idle IPv4 banks.
#[test]
fn kernel_runtime_idle_degraded_rebuild_reason_sizes_ipv6_maps_with_busy_ipv4_banks() {
    let view = KernelEngineRuntimeView {
        name: KERNEL_ENGINE_TC.into(),
        loaded: true,
        active_entries: 8,
        degraded: true,
        flows_map_entries: 4096,
        nat_map_entries: 4096,
        ipv6_maps_growth_ready: true,
        ..Default::default()
    };
    assert_eq!(kernel_runtime_idle_degraded_rebuild_reason(&view), "tc degraded runtime's old IPv6 bank is empty and its IPv6 maps can be sized");
    assert_eq!(kernel_runtime_idle_degraded_rebuild_reason(&KernelEngineRuntimeView { ipv6_maps_growth_ready: false, ..view.clone() }), "");
    assert_eq!(kernel_runtime_idle_degraded_rebuild_reason(&KernelEngineRuntimeView { pressure_active: true, ..view.clone() }), "");
    assert_eq!(kernel_runtime_idle_degraded_rebuild_reason(&KernelEngineRuntimeView { degraded: false, ..view }), "");
}

// A rebuild that fell short is waited out: no reason for the monitor.
#[test]
fn kernel_runtime_idle_degraded_rebuild_reason_waits_after_a_growth_that_fell_short() {
    let idle =
        KernelEngineRuntimeView { name: KERNEL_ENGINE_TC.into(), loaded: true, active_entries: 8, degraded: true, ..Default::default() };
    assert_ne!(kernel_runtime_idle_degraded_rebuild_reason(&idle), "");
    assert_eq!(kernel_runtime_idle_degraded_rebuild_reason(&KernelEngineRuntimeView { map_growth_backoff: true, ..idle }), "");
    let ipv6 = KernelEngineRuntimeView {
        name: KERNEL_ENGINE_XDP.into(),
        loaded: true,
        active_entries: 8,
        degraded: true,
        flows_map_entries: 16,
        ipv6_maps_growth_ready: true,
        ..Default::default()
    };
    assert_ne!(kernel_runtime_idle_degraded_rebuild_reason(&ipv6), "");
    assert_eq!(kernel_runtime_idle_degraded_rebuild_reason(&KernelEngineRuntimeView { map_growth_backoff: true, ..ipv6 }), "");
}

#[test]
fn kernel_map_growth_waits_until_the_retry_time() {
    let now = GoTime::now();
    assert!(!kernel_map_growth_waits(None, &now));
    assert!(kernel_map_growth_waits(Some(&now.add(KERNEL_MAP_GROWTH_RETRY_DELAY)), &now));
    assert!(!kernel_map_growth_waits(Some(&now), &now), "the retry time itself is not waited for");
    assert!(!kernel_map_growth_waits(Some(&now.add(GoDuration::from_secs(-1))), &now));
}

#[test]
fn configured_map_limits_take_the_egress_nat_floors() {
    default_profile(|| {
        let floor = kernel_adaptive_egress_nat_auto_map_floor();
        assert_eq!(tc_kernel_runtime_configured_map_limits(1, 0, 0, false), (1, 0, 0));
        assert_eq!(tc_kernel_runtime_configured_map_limits(1, 0, 0, true), (1, floor, floor / 2));
    });
    assert!(!prepared_kernel_rules_need_egress_nat_auto_map_floors(&[]));
}

fn new_map(name: &str, key_size: u32, value_size: u32) -> Map {
    let _ = veer_ebpf::features::remove_memlock();
    Map::new(&MapSpec {
        name: name.into(),
        map_type: MapType::HASH,
        key_size,
        value_size,
        max_entries: 16,
        flags: 0,
        pinning: PinType::NONE,
        contents: None,
        section: MapSection::Maps,
    })
    .expect("create map")
}

// TestKernelRuntimeCountsForIdleGrowthDecisionUsesExactCountsWhenCacheIsZero.
#[test]
#[ignore = "needs root"]
fn root_kernel_runtime_counts_for_idle_growth_decision_uses_exact_counts_when_cache_is_zero() {
    let size = |n: usize| n as u32;
    let flows = new_map(KERNEL_FLOWS_MAP_NAME, size(std::mem::size_of::<TcFlowKeyV4>()), size(std::mem::size_of::<TcFlowValueV4>()));
    let nat = new_map(KERNEL_NAT_PORTS_MAP_NAME, size(std::mem::size_of::<TcNATPortKeyV4>()), size(std::mem::size_of::<TcNATPortValue>()));
    flows.put(&TcFlowKeyV4 { if_index: 1, ..Default::default() }, &TcFlowValueV4 { rule_id: 1, ..Default::default() }).unwrap();
    nat.put(&TcNATPortKeyV4 { if_index: 1, ..Default::default() }, &TcNATPortValue { rule_id: 1, session_id: 1, ..Default::default() }).unwrap();
    let refs = KernelRuntimeMapRefs { flows_v4: Some(&flows), nat_v4: Some(&nat), ..Default::default() };
    let got = kernel_runtime_counts_for_idle_growth_decision(&refs, KernelRuntimeMapCountSnapshot::default(), true, "test");
    assert_eq!((got.flows_entries, got.nat_entries), (1, 1));
}
