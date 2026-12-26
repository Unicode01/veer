//! kernel_runtime_pressure_levels_linux_test.go, and the sampling cadence
//! and texts of kernel_runtime_pressure_linux.go.
//!
//! Tests named `root_*` create BPF maps: they need root and are `#[ignore]`d.

use std::collections::BTreeMap;
use std::sync::Arc;

use veer_ebpf::spec::MapSection;
use veer_ebpf::{Collection, Map, MapSpec, MapType, PinType};

use super::*;
use crate::kernel_runtime_linux::{
    new_tc_kernel_rule_runtime, PreparedKernelRule, TcFlowKeyV4, TcFlowValueV4, TcNATPortKeyV4, TcNATPortValue, KERNEL_FLOWS_MAP_NAME,
    KERNEL_NAT_PORTS_MAP_NAME, KERNEL_NAT_PORT_SHARED, KERNEL_OCCUPANCY_MAP_NAME,
};
use crate::kernel_runtime_occupancy_linux::KernelOccupancyValueV4;
use crate::kernel_runtime_xdp_linux::{new_xdp_kernel_rule_runtime, PreparedXDPKernelRule, XdpFlowValueV4};
use crate::model::Rule;

#[test]
fn detail_counts_are_exact_only_at_their_own_sample() {
    let now = GoTime::now();
    let mut counts = KernelRuntimeMapCountSnapshot::default();
    assert!(!detail_counts_exact_at(&counts, &now), "never sampled");
    assert!(!detail_counts_exact_at(&counts, &GoTime::default()), "a zero time is no sample");
    counts.detail_sampled_at = now.clone();
    assert!(detail_counts_exact_at(&counts, &now));
    let later = now.add(GoDuration::from_millis(1));
    assert!(!detail_counts_exact_at(&counts, &later), "an earlier sample is a cached one");
}

// TestBuildKernelRuntimePressureStateLevels.
#[test]
fn build_kernel_runtime_pressure_state_levels() {
    use KernelRuntimePressureLevel::*;
    let cases: &[(&str, KernelRuntimePressureLevel, i64, KernelRuntimePressureLevel, &str)] = &[
        ("below hold watermark stays clear", None, 91, None, ""),
        ("hold watermark keeps existing owners", None, 92, Hold, "keeping existing kernel owners"),
        ("shed watermark drops subset", None, 96, Shed, "shedding a subset of kernel owners"),
        ("full watermark routes all owners out", None, 99, Full, "routing all kernel owners to userspace"),
        ("active pressure holds until release watermark", Shed, 90, Hold, "keeping existing kernel owners"),
        ("pressure clears below release watermark", Hold, 84, None, ""),
    ];
    for (name, previous, flows, want_level, want_text) in cases {
        let state = build_kernel_runtime_pressure_state(previous, *flows, 100, 0, 0, false);
        assert_eq!(state.level, *want_level, "{name}");
        if *want_level == None {
            assert!(!state.active, "{name}");
            continue;
        }
        assert!(state.active, "{name}");
        assert!(state.reason.contains(want_text), "{name}: {}", state.reason);
    }
    let full = build_kernel_runtime_pressure_state(&None, 99, 100, 0, 0, false);
    assert_eq!(
        full.reason,
        "kernel dataplane pressure: flows 99/100 (99.0%) exceeded 99% saturation watermark, routing all kernel owners to userspace until usage drops below 85%"
    );
}

// TestBuildKernelRuntimePressureStateUsesNATPressure.
#[test]
fn build_kernel_runtime_pressure_state_uses_nat_pressure() {
    let state = build_kernel_runtime_pressure_state(&KernelRuntimePressureLevel::None, 8, 100, 96, 100, true);
    assert_eq!(state.level, KernelRuntimePressureLevel::Shed);
    assert!(state.active);
    assert!(state.reason.contains("nat "), "{}", state.reason);
    assert!(state.reason.contains("shedding a subset of kernel owners"), "{}", state.reason);
    assert_eq!((state.flows_entries, state.flows_capacity, state.nat_entries, state.nat_capacity), (8, 100, 96, 100));
}

#[test]
fn pressure_arithmetic_and_texts_follow_go() {
    assert_eq!(kernel_runtime_pressure_threshold(0, 92), 0);
    assert_eq!(kernel_runtime_pressure_threshold(1, 92), 1);
    assert_eq!(kernel_runtime_pressure_threshold(100, 92), 92);
    assert_eq!(kernel_runtime_pressure_threshold(101, 92), 93);
    assert_eq!(kernel_runtime_pressure_usage(5, 0), "5/0");
    assert_eq!(kernel_runtime_pressure_usage(1, 3), "1/3 (33.3%)");
    assert_eq!(kernel_runtime_pressure_usage(1, 8), "1/8 (12.5%)");
    assert_eq!(kernel_runtime_pressure_usage(1, 16), "1/16 (6.2%)", "Go rounds the exact binary value half to even");
    let state = KernelRuntimePressureState { flows_entries: 3, flows_capacity: 4, ..Default::default() };
    assert_eq!(kernel_runtime_pressure_state_summary(&state), "level=none flows=3/4 (75.0%)");
    let state = KernelRuntimePressureState { level: KernelRuntimePressureLevel::Shed, nat_entries: 1, nat_capacity: 2, ..state };
    assert_eq!(kernel_runtime_pressure_state_summary(&state), "level=shed flows=3/4 (75.0%) nat=1/2 (50.0%)");
    assert_eq!(kernel_runtime_pressure_usage_sample_text(&KernelRuntimePressureUsageSample { label: " ".into(), entries: 1, capacity: 2 }), "1/2 (50.0%)");
    assert_eq!(kernel_runtime_pressure_reason_for(KernelRuntimePressureLevel::None, "x"), "");
    assert_eq!(max_kernel_runtime_pressure_level(KernelRuntimePressureLevel::Full, KernelRuntimePressureLevel::Hold), KernelRuntimePressureLevel::Full);
    assert_eq!(kernel_runtime_pressure_level_for_usage(0, 10, &KernelRuntimePressureLevel::Full), KernelRuntimePressureLevel::None);
}

#[test]
fn pressure_samples_space_by_headroom() {
    let at = |sec: i64| GoTime::unix(1000 + sec, 0);
    let sample = |sec, flows, nat| KernelRuntimePressureState {
        sampled_at: at(sec),
        flows_entries: flows,
        flows_capacity: 1000,
        nat_entries: nat,
        nat_capacity: 1000,
        ..Default::default()
    };
    let first = sample(0, 10, 0);
    // No earlier sample: a quarter-free map waits the idle TTL.
    assert_eq!(kernel_runtime_pressure_sample_every(&KernelRuntimePressureState::default(), &first), KERNEL_RUNTIME_PRESSURE_IDLE_SAMPLE_TTL);
    // A quarter full: the short TTL.
    assert_eq!(kernel_runtime_pressure_sample_every(&first, &sample(5, 250, 0)), KERNEL_RUNTIME_PRESSURE_SAMPLE_TTL);
    // Slow growth stays idle; growth that would reach the hold watermark
    // within four idle intervals does not.
    assert_eq!(kernel_runtime_pressure_sample_every(&first, &sample(5, 11, 0)), KERNEL_RUNTIME_PRESSURE_IDLE_SAMPLE_TTL);
    assert_eq!(kernel_runtime_pressure_sample_every(&first, &sample(5, 200, 0)), KERNEL_RUNTIME_PRESSURE_SAMPLE_TTL);
    assert_eq!(kernel_runtime_pressure_sample_every(&first, &sample(5, 10, 200)), KERNEL_RUNTIME_PRESSURE_SAMPLE_TTL);
    // Active pressure samples often.
    let active = KernelRuntimePressureState { active: true, ..sample(5, 10, 0) };
    assert_eq!(kernel_runtime_pressure_sample_every(&first, &active), KERNEL_RUNTIME_PRESSURE_SAMPLE_TTL);
    assert_eq!(KernelRuntimePressureState::default().trusted_for(), KERNEL_RUNTIME_PRESSURE_SAMPLE_TTL);
    assert_eq!(KernelRuntimePressureState { sample_every: GoDuration::from_secs(20), ..Default::default() }.trusted_for(), GoDuration::from_secs(20));
}

/// Unused shared ports make the maintenance pass scan all maps from half
/// full on, without being pressure.
#[test]
fn crowded_nat_ports_want_full_maintenance() {
    assert!(!kernel_nat_ports_crowded(32768, 16383));
    assert!(kernel_nat_ports_crowded(32768, 16384));
    assert!(!kernel_nat_ports_crowded(1, 1), "the placeholder of an engine without NAT");
    assert!(!KernelRuntimePressureState::default().wants_full_maintenance());
    let crowded = KernelRuntimePressureState { nat_ports_crowded: true, ..Default::default() };
    assert!(crowded.wants_full_maintenance() && !crowded.active);
    assert!(KernelRuntimePressureState { active: true, ..Default::default() }.wants_full_maintenance());
}

#[test]
fn unloaded_runtimes_report_no_pressure() {
    let rt = new_tc_kernel_rule_runtime(None);
    {
        let mut st = rt.state.lock();
        st.available = true;
        st.available_reason = "ready".into();
        assert_eq!(st.current_availability_locked(&GoTime::now()), (true, "ready".to_string()));
        st.available = false;
        st.available_reason = "down".into();
        assert_eq!(st.current_availability_locked(&GoTime::now()), (false, "down".to_string()));
    }
    let snapshot = rt.pressure_snapshot();
    assert_eq!((snapshot.engine.as_str(), snapshot.active, snapshot.assigned_entries), ("tc", false, 0));
    let xdp = new_xdp_kernel_rule_runtime(None);
    assert_eq!(xdp.pressure_snapshot().engine, "xdp");
}

fn new_map(name: &str, map_type: MapType, key_size: u32, value_size: u32, max_entries: u32) -> Map {
    let _ = veer_ebpf::features::remove_memlock();
    Map::new(&MapSpec {
        name: name.into(),
        map_type,
        key_size,
        value_size,
        max_entries,
        flags: 0,
        pinning: PinType::NONE,
        contents: None,
        section: MapSection::Maps,
    })
    .expect("create map")
}

fn size<T>() -> u32 {
    std::mem::size_of::<T>() as u32
}

fn collection(maps: Vec<(&str, Map)>) -> Arc<Collection> {
    Arc::new(Collection { maps: maps.into_iter().map(|(name, m)| (name.to_string(), m)).collect::<BTreeMap<_, _>>(), programs: BTreeMap::new(), btf: None })
}

// TestTCKernelRuntimePressureUsesExactCountsWhenOccupancyIsZero.
#[test]
#[ignore = "needs root"]
fn root_tc_kernel_runtime_pressure_uses_exact_counts_when_occupancy_is_zero() {
    let occupancy = new_map(KERNEL_OCCUPANCY_MAP_NAME, MapType::ARRAY, 4, size::<KernelOccupancyValueV4>(), 1);
    let flows = new_map(KERNEL_FLOWS_MAP_NAME, MapType::HASH, size::<TcFlowKeyV4>(), size::<TcFlowValueV4>(), 1);
    let nat = new_map(KERNEL_NAT_PORTS_MAP_NAME, MapType::HASH, size::<TcNATPortKeyV4>(), size::<TcNATPortValue>(), 1);
    flows.put(&TcFlowKeyV4 { if_index: 1, ..Default::default() }, &TcFlowValueV4 { rule_id: 1, ..Default::default() }).unwrap();
    nat.put(&TcNATPortKeyV4 { if_index: 1, ..Default::default() }, &TcNATPortValue { rule_id: 1, session_id: 1, ..Default::default() }).unwrap();

    let rt = new_tc_kernel_rule_runtime(None);
    let mut st = rt.state.lock();
    st.available = true;
    st.coll = Some(collection(vec![(KERNEL_OCCUPANCY_MAP_NAME, occupancy), (KERNEL_FLOWS_MAP_NAME, flows), (KERNEL_NAT_PORTS_MAP_NAME, nat)]));
    st.prepared_rules = vec![PreparedKernelRule { rule: Rule { id: 1, ..Default::default() }, ..Default::default() }];
    st.flows_map_capacity = 1;
    st.nat_map_capacity = 1;
    let state = st.refresh_pressure_locked(&GoTime::now());
    assert_eq!(state.level, KernelRuntimePressureLevel::Full);
    assert_eq!((state.flows_entries, state.nat_entries), (1, 1));
    // A fresh sample is reused; the availability is blocked while full.
    let (available, reason) = st.current_availability_locked(&GoTime::now());
    assert!(!available && reason.contains("saturation watermark"), "{reason}");
    st.coll = None;
}

/// Shared ports whose mappings have ended fill the NAT port map without
/// being NAT entries: no pressure, but the sample asks for full passes.
#[test]
#[ignore = "needs root"]
fn root_tc_unused_shared_ports_crowd_the_nat_port_map() {
    for (shared, want) in [(7u16, false), (8, true)] {
        let flows = new_map(KERNEL_FLOWS_MAP_NAME, MapType::HASH, size::<TcFlowKeyV4>(), size::<TcFlowValueV4>(), 32);
        let nat = new_map(KERNEL_NAT_PORTS_MAP_NAME, MapType::HASH, size::<TcNATPortKeyV4>(), size::<TcNATPortValue>(), 16);
        for port in 0..shared {
            let key = TcNATPortKeyV4 { if_index: 1, nat_port: 20000 + port, ..Default::default() };
            nat.put(&key, &TcNATPortValue { rule_id: 1, mode: KERNEL_NAT_PORT_SHARED, ..Default::default() }).unwrap();
        }
        let rt = new_tc_kernel_rule_runtime(None);
        let mut st = rt.state.lock();
        st.available = true;
        st.coll = Some(collection(vec![(KERNEL_FLOWS_MAP_NAME, flows), (KERNEL_NAT_PORTS_MAP_NAME, nat)]));
        st.prepared_rules = vec![PreparedKernelRule { rule: Rule { id: 1, ..Default::default() }, ..Default::default() }];
        let state = st.refresh_pressure_locked(&GoTime::now());
        assert_eq!((state.active, state.nat_entries, state.nat_capacity), (false, 0, 16), "{shared}");
        assert_eq!((state.nat_ports_crowded, state.wants_full_maintenance()), (want, want), "{shared}");
        st.coll = None;
    }
}

// TestXDPKernelRuntimePressureUsesExactFlowCountsWhenOccupancyIsZero.
#[test]
#[ignore = "needs root"]
fn root_xdp_kernel_runtime_pressure_uses_exact_flow_counts_when_occupancy_is_zero() {
    let occupancy = new_map(KERNEL_OCCUPANCY_MAP_NAME, MapType::ARRAY, 4, size::<KernelOccupancyValueV4>(), 1);
    let flows = new_map(KERNEL_FLOWS_MAP_NAME, MapType::HASH, size::<TcFlowKeyV4>(), size::<XdpFlowValueV4>(), 1);
    flows.put(&TcFlowKeyV4 { if_index: 1, ..Default::default() }, &XdpFlowValueV4 { rule_id: 1, ..Default::default() }).unwrap();

    let rt = new_xdp_kernel_rule_runtime(None);
    let mut st = rt.state.lock();
    st.available = true;
    st.coll = Some(collection(vec![(KERNEL_OCCUPANCY_MAP_NAME, occupancy), (KERNEL_FLOWS_MAP_NAME, flows)]));
    st.prepared_rules = vec![PreparedXDPKernelRule { rule: Rule { id: 1, ..Default::default() }, ..Default::default() }];
    st.flows_map_capacity = 1;
    let state = st.refresh_pressure_locked(&GoTime::now());
    assert_eq!(state.level, KernelRuntimePressureLevel::Full);
    assert_eq!(state.flows_entries, 1);
    st.coll = None;
}
