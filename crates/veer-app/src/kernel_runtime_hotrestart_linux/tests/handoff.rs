//! A runtime's hot-restart close (prepareHotRestartLocked) with the real
//! objects, what it leaves behind, `veer hot-restart check` on the live and
//! on the pinned state, and a successor's adoption down to the collection
//! load. The attachments are positions on `lo` that were never made (the
//! handoff does not touch them); the runtimes' reconcile paths reach other
//! groups' stubs (3b-7 egress NAT inventory, 3c-9 attachment rule sets), so
//! the state is set up by hand.

use std::collections::HashMap;
use std::sync::Arc;

use veer_ebpf::{Collection, CollectionOptions};

use super::*;
use crate::hot_restart_check::{new_hot_restart_engine_checks, HotRestartLiveDaemons};
use crate::hot_restart_cli::{HOT_RESTART_SOURCE_PINNED, HOT_RESTART_SOURCE_RUNNING, HOT_RESTART_VERDICT_HOT};
use crate::kernel_runtime_linux::{
    load_embedded_kernel_collection_spec, new_tc_kernel_rule_runtime, KernelTCAttachmentProgramMode, PreparedKernelRule,
    KERNEL_FORWARD_FILTER_HANDLE, KERNEL_FORWARD_FILTER_PRIO, KERNEL_FORWARD_TRANSPARENT_PROGRAM_NAME,
};
use crate::kernel_runtime_xdp_linux::{load_embedded_xdp_collection_spec, new_xdp_kernel_rule_runtime, PreparedXDPKernelRule, XDP_FLOW_MIGRATION_FLAG_V6_OLD};

use veer_ebpf::capacity::MapCapacities;

fn smoke_spec(spec: CollectionSpec) -> CollectionSpec {
    sized_spec(spec, MapCapacities::SMOKE.flows)
}

/// The smoke capacities with this many flows.
fn sized_spec(mut spec: CollectionSpec, flows: i64) -> CollectionSpec {
    let capacities = MapCapacities { flows, ..MapCapacities::SMOKE };
    veer_ebpf::capacity::apply_map_capacities(&mut spec, capacities, true, &veer_ebpf::capacity::MapNames::kernel()).expect("size the maps");
    spec
}

/// The private bpffs and state dirs, and a marker file that requests the
/// hot restart.
fn handoff_env(test: &str) -> Option<(HotRestartTestEnv, String)> {
    let bpf = test_bpf_state_root(test)?;
    let state = temp_dir(&format!("{test}-state"));
    let env = HotRestartTestEnv::new(&bpf, &state);
    let marker = format!("{state}/.hot-restart-kernel");
    std::fs::write(&marker, b"").unwrap();
    std::env::set_var(VEER_HOT_RESTART_MARKER_ENV, &marker);
    Some((env, marker))
}

fn flow_key() -> TcFlowKeyV4 {
    TcFlowKeyV4 { if_index: 1, src_addr: 0x0a000001, dst_addr: 0x0a000002, src_port: 40000, dst_port: 22, proto: 6, pad: [0; 3] }
}

#[test]
#[ignore = "needs root"]
fn root_tc_runtime_hands_off_its_maps_and_a_successor_adopts_them() {
    let _lock = ENV_LOCK.lock();
    if EMBEDDED_FORWARD_TC_OBJECT.is_empty() {
        return;
    }
    let Some((_env, _marker)) = handoff_env("tc-handoff") else { return };
    let _ = veer_ebpf::features::remove_memlock();
    let spec = smoke_spec(load_embedded_kernel_collection_spec(false).unwrap());
    let coll = Arc::new(Collection::new_with_options(&spec, &CollectionOptions::kernel(HashMap::new())).expect("load the tc object"));
    let flow = TcFlowValueV4 { rule_id: 7, nat_port: 20001, ..Default::default() };
    coll.maps[KERNEL_FLOWS_MAP_NAME].put(&flow_key(), &flow).unwrap();

    let rt = new_tc_kernel_rule_runtime(None);
    let mut st = rt.state.lock();
    st.coll = Some(coll.clone());
    st.attachment_mode = KernelTCAttachmentProgramMode::DispatchV4;
    st.attachments = vec![KernelAttachment {
        filter: Some(tcnl::BpfFilter {
            link_index: 1,
            parent: tcnl::HANDLE_MIN_INGRESS,
            priority: KERNEL_FORWARD_FILTER_PRIO,
            handle: tcnl::make_handle(0, KERNEL_FORWARD_FILTER_HANDLE),
            protocol: tcnl::ETH_P_ALL,
            ..Default::default()
        }),
        tcx: None,
    }];
    st.prepared_rules = vec![PreparedKernelRule {
        rule: Rule { id: 7, in_interface: "lo".into(), in_port: 2222, out_port: 22, protocol: "tcp".into(), ..Default::default() },
        ..Default::default()
    }];
    st.flow_purge_retry.add(&[KernelFlowPurgeTarget { rule_id: 5, rule_revision: 9, if_index: 0 }].into());

    // The running daemon: `hot-restart check` finds this process's maps
    // through its program fds.
    write_kernel_runtime_metadata(KERNEL_ENGINE_TC, &st.runtime_metadata()).unwrap();
    let checks = new_hot_restart_engine_checks(Default::default(), false).unwrap();
    let mut daemons = HotRestartLiveDaemons::default();
    let live = checks[0].run(&mut |pid| daemons.discover(pid));
    assert_eq!((live.source.as_str(), live.verdict.as_str()), (HOT_RESTART_SOURCE_RUNNING, HOT_RESTART_VERDICT_HOT), "{live:?}");
    // A successor with the terminal table switched on adopts the same maps.
    let with_table = crate::kernel_load_settings_linux::KernelLoadSettings { terminals: true, ..Default::default() };
    let checks_with_table = new_hot_restart_engine_checks(with_table, false).unwrap();
    let live_with_table = checks_with_table[0].run(&mut |pid| daemons.discover(pid));
    assert_eq!(live_with_table.verdict, HOT_RESTART_VERDICT_HOT, "{live_with_table:?}");
    let flows = live.maps.iter().find(|m| m.name == KERNEL_FLOWS_MAP_NAME).expect("flows_v4 stays the active bank");
    assert!(flows.compatible && flows.from.is_empty(), "{flows:?}");
    drop(daemons);

    // The close with the marker hands off.
    assert!(st.prepare_hot_restart_locked(), "the hot-restart close is done");
    assert!(st.attachments.is_empty() && st.prepared_rules.is_empty());
    let engine_dir = kernel_hot_restart_engine_dir(KERNEL_ENGINE_TC);
    for name in [KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, KERNEL_STATS_MAP_NAME] {
        assert!(engine_dir.join(name).exists(), "{name} is pinned");
    }
    for name in hotrestart::names::TC_TAIL_CALL_MAPS {
        assert!(engine_dir.join("tail-calls").join(name).exists(), "tail-call map {name} is pinned");
    }
    assert!(engine_dir.join("programs").join(KERNEL_FORWARD_TRANSPARENT_PROGRAM_NAME).exists());
    let meta = read_kernel_hot_restart_metadata(KERNEL_ENGINE_TC).unwrap();
    assert_eq!((meta.format_version, meta.compat_mode.as_str(), meta.compat_token.as_str()), (2, "abi", "tc:base:v1"));
    assert_eq!(meta.object_hash, kernel_tc_hot_restart_object_hash(Default::default()).unwrap());
    assert_eq!(meta.owner_pid, std::process::id() as i64);
    assert_eq!(meta.tc_attachments.len(), 1);
    assert_eq!(meta.candidate_rules.as_slice()[0].rule_id, 7);
    assert_eq!(meta.pending_flow_purges.as_slice()[0].rule_id, 5);
    st.coll = None;
    drop(st);
    drop(rt);
    drop(coll);

    // `hot-restart check` on the pinned handoff.
    clear_kernel_runtime_metadata(KERNEL_ENGINE_TC);
    let pinned = checks[0].run(&mut |_| panic!("no daemon runs"));
    assert_eq!((pinned.source.as_str(), pinned.verdict.as_str()), (HOT_RESTART_SOURCE_PINNED, HOT_RESTART_VERDICT_HOT), "{pinned:?}");

    // A successor that wants the same maps goes on with the predecessor's
    // active banks; one that wants more flows adopts them as its old banks.
    // Both find the flow.
    assert_eq!(
        read_kernel_hot_restart_flow_purge_targets(KERNEL_ENGINE_TC),
        [KernelFlowPurgeTarget { rule_id: 5, rule_revision: 9, if_index: 0 }].into()
    );
    let same = KernelMapCapacities { rules: 64, flows: 128, nat_ports: 64, ipv6: true };
    let old_banks = TC_FLOW_MIGRATION_FLAG_V4_OLD | TC_FLOW_MIGRATION_FLAG_V6_OLD;
    for (desired, flags, holder, empty) in [
        (same, 0, KERNEL_FLOWS_MAP_NAME, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4),
        (KernelMapCapacities { flows: 256, ..same }, old_banks, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, KERNEL_FLOWS_MAP_NAME),
    ] {
        let spec = sized_spec(load_embedded_kernel_collection_spec(false).unwrap(), desired.flows);
        let mut state = load_tc_kernel_hot_restart_state(&desired, &kernel_tc_hot_restart_validation_options("other", false), &hotrestart::spec_fits(&spec))
            .unwrap()
            .expect("a handoff");
        assert_eq!(state.tc_flow_migration_flags, flags, "{desired:?}");
        assert_eq!(state.predecessor_attachments.len(), 1);
        state.plan_layout_copies(&spec, hotrestart::FLEXIBLE_CAPACITY_MAPS, &hotrestart::tc_layout_rule).unwrap();
        assert!(state.layout_copies.is_empty(), "the same layout is adopted, not copied");
        let replacements: HashMap<String, &Map> = state.replacements.iter().map(|(name, m)| (name.clone(), m)).collect();
        let load_spec = hotrestart::spec_with_replacement_capacities(&spec, &state.capacity_sources(&replacements)).unwrap();
        let successor = Collection::new_with_options(&load_spec, &CollectionOptions::kernel(replacements)).expect("load with the adopted maps");
        let adopted: TcFlowValueV4 = successor.maps[holder].lookup(&flow_key()).unwrap();
        assert_eq!((adopted.rule_id, adopted.nat_port), (7, 20001), "{desired:?}");
        assert!(successor.maps[empty].lookup::<TcFlowKeyV4, TcFlowValueV4>(&flow_key()).unwrap_err().is_key_not_exist(), "{desired:?}");
        assert_eq!(successor.maps[KERNEL_FLOWS_MAP_NAME].max_entries() as i64, desired.flows);
        assert_eq!(successor.maps[KERNEL_TC_FLOWS_OLD_MAP_NAME_V4].max_entries(), if flags == 0 { 1 } else { 128 }, "{desired:?}");
        drop(successor);
        state.close();
    }

    // Dropping the handoff detaches the (never made) filter and clears the
    // state.
    cleanup_stale_tc_kernel_hot_restart_state().unwrap();
    assert!(!kernel_hot_restart_state_exists(KERNEL_ENGINE_TC));
    assert!(!kernel_hot_restart_metadata_path(KERNEL_ENGINE_TC).exists());
}

#[test]
#[ignore = "needs root"]
fn root_xdp_runtime_hands_off_its_maps_and_a_successor_adopts_them() {
    let _lock = ENV_LOCK.lock();
    if EMBEDDED_FORWARD_XDP_OBJECT.is_empty() {
        return;
    }
    let Some((_env, _marker)) = handoff_env("xdp-handoff") else { return };
    let _ = veer_ebpf::features::remove_memlock();
    let spec = smoke_spec(load_embedded_xdp_collection_spec(false).unwrap());
    let coll = Arc::new(Collection::new_with_options(&spec, &CollectionOptions::kernel(HashMap::new())).expect("load the xdp object"));
    let flow = XdpFlowValueV4 { rule_id: 3, nat_port: 20002, ..Default::default() };
    coll.maps[KERNEL_FLOWS_MAP_NAME].put(&flow_key(), &flow).unwrap();

    let rt = new_xdp_kernel_rule_runtime(None);
    let mut st = rt.state.lock();
    st.coll = Some(coll.clone());
    st.attachments = vec![XdpAttachment { ifindex: 1, flags: 2 }];
    st.prepared_rules = vec![PreparedXDPKernelRule { rule: Rule { id: 3, protocol: "tcp".into(), ..Default::default() }, ..Default::default() }];
    assert!(st.prepare_hot_restart_locked());
    assert!(st.coll.is_none(), "the XDP predecessor closes its collection");
    drop(st);
    drop(coll);

    let engine_dir = kernel_hot_restart_engine_dir(KERNEL_ENGINE_XDP);
    assert!(engine_dir.join(KERNEL_FLOWS_MAP_NAME).exists() && engine_dir.join(KERNEL_STATS_MAP_NAME).exists());
    assert!(!engine_dir.join(KERNEL_NAT_PORTS_MAP_NAME).exists(), "no NAT entries, no NAT maps");
    assert!(engine_dir.join("tail-calls").join(hotrestart::names::XDP_PROG_CHAIN).exists());
    let meta = read_kernel_hot_restart_metadata(KERNEL_ENGINE_XDP).unwrap();
    assert_eq!((meta.engine.as_str(), meta.compat_token.as_str()), (KERNEL_ENGINE_XDP, "xdp:base:v5"));
    assert_eq!(meta.xdp_attachments.as_slice()[0].ifindex, 1);
    assert_eq!(meta.candidate_rules.as_slice()[0].rule_id, 3);

    let checks = new_hot_restart_engine_checks(Default::default(), false).unwrap();
    let pinned = checks[1].run(&mut |_| panic!("no daemon runs"));
    assert_eq!((pinned.source.as_str(), pinned.verdict.as_str()), (HOT_RESTART_SOURCE_PINNED, HOT_RESTART_VERDICT_HOT), "{pinned:?}");

    // Both active banks (flows_v6 is pinned whenever the object has it) stay
    // for a successor that wants the same maps, else they become old banks.
    let same = KernelMapCapacities { rules: 64, flows: 128, nat_ports: 0, ipv6: true };
    let old_banks = XDP_FLOW_MIGRATION_FLAG_V4_OLD | XDP_FLOW_MIGRATION_FLAG_V6_OLD;
    for (desired, flags, holder) in
        [(same, 0, KERNEL_FLOWS_MAP_NAME), (KernelMapCapacities { flows: 256, ..same }, old_banks, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4)]
    {
        let spec = sized_spec(load_embedded_xdp_collection_spec(false).unwrap(), desired.flows);
        let mut state = load_xdp_kernel_hot_restart_state(&desired, &kernel_xdp_hot_restart_validation_options("other", false), &hotrestart::spec_fits(&spec))
            .unwrap()
            .expect("a handoff");
        assert_eq!(state.xdp_flow_migration_flags, flags, "{desired:?}");
        validate_kernel_hot_restart_map_replacements(&spec, &state.replacements, hotrestart::FLEXIBLE_CAPACITY_MAPS).unwrap();
        let replacements: HashMap<String, &Map> = state.replacements.iter().map(|(name, m)| (name.clone(), m)).collect();
        let load_spec = hotrestart::spec_with_replacement_capacities(&spec, &state.capacity_sources(&replacements)).unwrap();
        let successor = Collection::new_with_options(&load_spec, &CollectionOptions::kernel(replacements)).expect("load with the adopted maps");
        let adopted: XdpFlowValueV4 = successor.maps[holder].lookup(&flow_key()).unwrap();
        assert_eq!((adopted.rule_id, adopted.nat_port), (3, 20002), "{desired:?}");
        drop(successor);
        state.close();
    }

    cleanup_stale_xdp_kernel_hot_restart_state().unwrap();
    assert!(!kernel_hot_restart_state_exists(KERNEL_ENGINE_XDP));
}

/// The Rust half of the Go/Rust hot-restart round trip
/// (tests/gocompat/hotrestart_interop_test.go.txt has the driver): with
/// RIIR_HR_INTEROP=rust-adopt it takes over the handoff a Go predecessor
/// left; with rust-pin it closes a real TC collection for a hot restart and
/// leaves the handoff for the Go successor. Uses the state directories the
/// environment names (FORWARD_BPF_STATE_DIR, FORWARD_RUNTIME_STATE_DIR).
#[test]
#[ignore = "needs root and the Go interop driver"]
fn root_hot_restart_interop_with_go() {
    let Ok(phase) = std::env::var("RIIR_HR_INTEROP") else { return };
    let _lock = ENV_LOCK.lock();
    let _ = veer_ebpf::features::remove_memlock();
    let spec = smoke_spec(load_embedded_kernel_collection_spec(false).unwrap());
    let hash = kernel_tc_hot_restart_object_hash(Default::default()).unwrap();
    match phase.as_str() {
        "rust-adopt" => {
            let meta = read_kernel_hot_restart_metadata(KERNEL_ENGINE_TC).unwrap();
            assert_ne!(meta.owner_pid, std::process::id() as i64, "the Go predecessor's metadata");
            assert_eq!((meta.format_version, meta.compat_token.as_str(), meta.object_hash.as_str()), (2, "tc:base:v1", hash.as_str()));
            let candidates = read_kernel_hot_restart_candidate_rules(KERNEL_ENGINE_TC);
            assert_eq!(candidates.len(), 1);
            assert_eq!((candidates[0].id, candidates[0].kernel_log_kind.as_str(), candidates[0].kernel_log_owner_id), (7, "range", 4));
            assert_eq!(
                read_kernel_hot_restart_flow_purge_targets(KERNEL_ENGINE_TC),
                [KernelFlowPurgeTarget { rule_id: 6, rule_revision: 11, if_index: 2 }].into()
            );
            let desired = KernelMapCapacities { rules: 64, flows: 128, nat_ports: 64, ipv6: true };
            let mut state = load_tc_kernel_hot_restart_state(&desired, &kernel_tc_hot_restart_validation_options(&hash, false), &hotrestart::spec_fits(&spec))
                .unwrap()
                .expect("the Go handoff");
            assert_eq!(state.tc_flow_migration_flags, TC_FLOW_MIGRATION_FLAG_V4_OLD);
            state.plan_layout_copies(&spec, hotrestart::FLEXIBLE_CAPACITY_MAPS, &hotrestart::tc_layout_rule).unwrap();
            let replacements: HashMap<String, &Map> = state.replacements.iter().map(|(name, m)| (name.clone(), m)).collect();
            let load_spec = hotrestart::spec_with_replacement_capacities(&spec, &state.capacity_sources(&replacements)).unwrap();
            let successor = Collection::new_with_options(&load_spec, &CollectionOptions::kernel(replacements)).expect("load with the Go maps");
            let adopted: TcFlowValueV4 = successor.maps[KERNEL_TC_FLOWS_OLD_MAP_NAME_V4].lookup(&flow_key()).unwrap();
            assert_eq!((adopted.rule_id, adopted.nat_port), (7, 20001));
            drop(successor);
            state.close();
            cleanup_stale_tc_kernel_hot_restart_state().unwrap();
            assert!(!kernel_hot_restart_state_exists(KERNEL_ENGINE_TC));
        }
        "rust-pin" => {
            let coll = Arc::new(Collection::new_with_options(&spec, &CollectionOptions::kernel(HashMap::new())).expect("load the tc object"));
            coll.maps[KERNEL_FLOWS_MAP_NAME].put(&flow_key(), &TcFlowValueV4 { rule_id: 9, nat_port: 20009, ..Default::default() }).unwrap();
            let rt = new_tc_kernel_rule_runtime(None);
            let mut st = rt.state.lock();
            st.coll = Some(coll);
            st.attachments = vec![KernelAttachment {
                filter: Some(tcnl::BpfFilter {
                    link_index: 1,
                    parent: tcnl::HANDLE_MIN_INGRESS,
                    priority: KERNEL_FORWARD_FILTER_PRIO,
                    handle: tcnl::make_handle(0, KERNEL_FORWARD_FILTER_HANDLE),
                    protocol: tcnl::ETH_P_ALL,
                    ..Default::default()
                }),
                tcx: None,
            }];
            st.prepared_rules = vec![PreparedKernelRule { rule: Rule { id: 9, protocol: "tcp".into(), ..Default::default() }, ..Default::default() }];
            st.flow_purge_retry.add(&[KernelFlowPurgeTarget { rule_id: 8, rule_revision: 12, if_index: 3 }].into());
            let marker = format!("{}/.hot-restart-kernel", std::env::var("FORWARD_RUNTIME_STATE_DIR").unwrap());
            std::fs::write(&marker, b"").unwrap();
            std::env::set_var(VEER_HOT_RESTART_MARKER_ENV, &marker);
            assert!(st.prepare_hot_restart_locked(), "the hot-restart close");
            std::env::remove_var(VEER_HOT_RESTART_MARKER_ENV);
            let _ = std::fs::remove_file(&marker);
            assert!(kernel_hot_restart_state_exists(KERNEL_ENGINE_TC));
        }
        other => panic!("unknown phase {other:?}"),
    }
}
