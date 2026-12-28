//! hot_restart_check_linux_test.go (TestKernelRuntimeMetadataRecordsCompatToken
//! is with the metadata tests in kernel_runtime_hotrestart_linux).
//!
//! Tests named `root_*` create BPF maps: they need root and are
//! `#[ignore]`d; run them on the test box with `--ignored root_` and
//! VEER_TEST_BPFFS naming a private bpffs.

use std::collections::BTreeMap;
use std::rc::Rc;

use veer_ebpf::hotrestart;
use veer_ebpf::spec::MapSection;
use veer_ebpf::{CollectionSpec, Map, MapSpec, MapType, PinType};

use super::*;
use crate::hot_restart_cli::*;
use crate::kernel_dualstack_maps_linux::{
    KERNEL_FLOWS_MAP_NAME_V4, KERNEL_FLOWS_MAP_NAME_V6, KERNEL_NAT_PEERS_MAP_NAME_V4, KERNEL_NAT_PEERS_MAP_NAME_V6, KERNEL_NAT_PORTS_MAP_NAME_V4,
    KERNEL_NAT_PORTS_MAP_NAME_V6,
};
use crate::kernel_runtime::KERNEL_ENGINE_TC;
use crate::kernel_runtime_hotrestart_linux::tests::{HotRestartTestEnv, ENV_LOCK};
use crate::kernel_runtime_hotrestart_linux::{
    is_kernel_hot_restart_incompatible, kernel_hot_restart_incompatibility_reason, kernel_hot_restart_metadata_with_abi,
    kernel_hot_restart_state_exists, kernel_hot_restart_tc_metadata, kernel_tc_hot_restart_compat_token,
    kernel_tc_hot_restart_validation_options, validate_kernel_hot_restart_map_replacements, write_kernel_hot_restart_metadata,
    write_kernel_runtime_metadata, KernelHotRestartMapState, KERNEL_HOT_RESTART_METADATA_FORMAT_VERSION,
};
use crate::kernel_runtime_linux::{
    KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, KERNEL_STATS_MAP_NAME, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, KERNEL_TC_FLOWS_OLD_MAP_NAME_V6,
    KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
    KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, TC_FLOW_MIGRATION_FLAG_V4_OLD, TC_FLOW_MIGRATION_FLAG_V6_OLD,
};
use crate::kernel_runtime_map_layout_copy_linux::kernel_tc_map_layout_rule;
use crate::kernel_runtime_xdp_linux::{KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6, XDP_FLOW_MIGRATION_FLAG_V4_OLD, XDP_FLOW_MIGRATION_FLAG_V6_OLD};
use crate::model::{HotRestartMapReport, KernelHotRestartMetadata, KernelHotRestartTCAttachment};

fn temp_dir(test: &str) -> String {
    let base = std::env::var("TMPDIR").unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().into_owned());
    let dir = format!("{base}/veer-hot-restart-check-{test}-{}", std::process::id());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// TestKernelTCHotRestartPreservedMapNames.
#[test]
fn kernel_tc_hot_restart_preserved_map_names_follow_go() {
    let present = |names: &'static [&'static str]| move |name: &str| names.contains(&name);
    let got = hotrestart::tc_preserved_map_names(present(&[KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, KERNEL_STATS_MAP_NAME]), 0, false);
    assert_eq!(got, vec![KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, KERNEL_STATS_MAP_NAME], "ipv4 only");
    let got = hotrestart::tc_preserved_map_names(
        present(&[
            KERNEL_FLOWS_MAP_NAME,
            KERNEL_NAT_PORTS_MAP_NAME,
            KERNEL_FLOWS_MAP_NAME_V6,
            KERNEL_NAT_PORTS_MAP_NAME_V6,
            KERNEL_TC_FLOWS_OLD_MAP_NAME_V4,
            KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
            KERNEL_TC_FLOWS_OLD_MAP_NAME_V6,
            KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
        ]),
        TC_FLOW_MIGRATION_FLAG_V4_OLD,
        true,
    );
    assert_eq!(
        got,
        vec![
            KERNEL_FLOWS_MAP_NAME,
            KERNEL_NAT_PORTS_MAP_NAME,
            KERNEL_FLOWS_MAP_NAME_V6,
            KERNEL_NAT_PORTS_MAP_NAME_V6,
            KERNEL_TC_FLOWS_OLD_MAP_NAME_V4,
            KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4
        ],
        "draining ipv4 old bank without stats"
    );
    let got = hotrestart::tc_preserved_map_names(present(&[KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME]), TC_FLOW_MIGRATION_FLAG_V6_OLD, false);
    assert_eq!(got, vec![KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, KERNEL_STATS_MAP_NAME], "flag without old maps");
}

// TestKernelXDPHotRestartPreservedMapNames.
#[test]
fn kernel_xdp_hot_restart_preserved_map_names_follow_go() {
    let all = |_: &str| true;
    let no_old_v6_nat = |name: &str| name != KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6;
    assert_eq!(hotrestart::xdp_preserved_map_names(all, 0, false, false), vec![KERNEL_FLOWS_MAP_NAME, KERNEL_FLOWS_MAP_NAME_V6, KERNEL_STATS_MAP_NAME]);
    let got = hotrestart::xdp_preserved_map_names(no_old_v6_nat, XDP_FLOW_MIGRATION_FLAG_V4_OLD | XDP_FLOW_MIGRATION_FLAG_V6_OLD, true, false);
    assert_eq!(
        got,
        vec![
            KERNEL_FLOWS_MAP_NAME,
            KERNEL_FLOWS_MAP_NAME_V6,
            KERNEL_NAT_PORTS_MAP_NAME,
            KERNEL_NAT_PEERS_MAP_NAME_V4,
            KERNEL_NAT_PORTS_MAP_NAME_V6,
            KERNEL_NAT_PEERS_MAP_NAME_V6,
            KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4,
            KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
            KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4,
            KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6,
            KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6,
            KERNEL_STATS_MAP_NAME
        ]
    );
}

fn live(id: u32, name: &str, key_size: u32) -> HotRestartLiveMap {
    HotRestartLiveMap { id, name: name.into(), key_size, m: None }
}

fn ids(resolved: &BTreeMap<String, &HotRestartLiveMap>) -> BTreeMap<String, u32> {
    resolved.iter().map(|(name, item)| (name.clone(), item.id)).collect()
}

fn want(items: &[(&str, u32)]) -> BTreeMap<String, u32> {
    items.iter().map(|(name, id)| (name.to_string(), *id)).collect()
}

// TestResolveHotRestartLiveMapsTellsOldNATBanksApart.
#[test]
fn resolve_hot_restart_live_maps_tells_old_nat_banks_apart() {
    let candidates = vec![
        live(1, KERNEL_FLOWS_MAP_NAME, 16),
        live(2, KERNEL_NAT_PORTS_MAP_NAME_V4, 8),
        live(3, KERNEL_NAT_PORTS_MAP_NAME_V6, 20),
        live(4, "nat_ports_old_v", 20),
        live(5, "nat_ports_old_v", 8),
        live(6, "unrelated_map", 4),
        live(7, KERNEL_NAT_PEERS_MAP_NAME_V4, 20),
        live(8, KERNEL_NAT_PEERS_MAP_NAME_V6, 44),
        live(9, "nat_peers_old_v", 44),
        live(10, "nat_peers_old_v", 20),
    ];
    let resolved = resolve_hot_restart_live_maps(&candidates).unwrap();
    assert_eq!(
        ids(&resolved),
        want(&[
            (KERNEL_FLOWS_MAP_NAME, 1),
            (KERNEL_NAT_PORTS_MAP_NAME_V4, 2),
            (KERNEL_NAT_PORTS_MAP_NAME_V6, 3),
            (KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, 5),
            (KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, 4),
            (KERNEL_NAT_PEERS_MAP_NAME_V4, 7),
            (KERNEL_NAT_PEERS_MAP_NAME_V6, 8),
            (KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4, 10),
            (KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6, 9),
        ])
    );
}

// TestResolveHotRestartLiveMapsAfterHandoff.
#[test]
fn resolve_hot_restart_live_maps_after_handoff() {
    let candidates = vec![
        live(10, KERNEL_FLOWS_MAP_NAME, 16),
        live(31, KERNEL_FLOWS_MAP_NAME, 16),
        live(11, KERNEL_NAT_PORTS_MAP_NAME_V4, 8),
        live(32, KERNEL_NAT_PORTS_MAP_NAME_V4, 8),
        live(33, KERNEL_NAT_PORTS_MAP_NAME_V6, 20),
        live(34, "nat_ports_old_v", 20),
        live(35, KERNEL_FLOWS_MAP_NAME_V6, 40),
        live(36, KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, 40),
        live(12, KERNEL_STATS_MAP_NAME, 4),
    ];
    let resolved = resolve_hot_restart_live_maps(&candidates).unwrap();
    assert_eq!(
        ids(&resolved),
        want(&[
            (KERNEL_FLOWS_MAP_NAME, 31),
            (KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, 10),
            (KERNEL_NAT_PORTS_MAP_NAME_V4, 32),
            (KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, 11),
            (KERNEL_NAT_PORTS_MAP_NAME_V6, 33),
            (KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, 34),
            (KERNEL_FLOWS_MAP_NAME_V6, 35),
            (KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, 36),
            (KERNEL_STATS_MAP_NAME, 12),
        ])
    );
}

// TestResolveHotRestartLiveMapsRejectsAmbiguousMaps.
#[test]
fn resolve_hot_restart_live_maps_rejects_ambiguous_maps() {
    let err = |items: Vec<HotRestartLiveMap>| format!("{:#}", resolve_hot_restart_live_maps(&items).unwrap_err());
    assert!(err(vec![live(1, KERNEL_FLOWS_MAP_NAME, 0), live(2, KERNEL_FLOWS_MAP_NAME, 0), live(3, KERNEL_FLOWS_MAP_NAME, 0)])
        .contains("3 maps for the flows_v4 bank pair"));
    assert!(err(vec![live(1, KERNEL_STATS_MAP_NAME, 0), live(2, KERNEL_STATS_MAP_NAME, 0)]).contains("2 maps named \"stats_v4\""));
    assert!(err(vec![live(1, KERNEL_NAT_PORTS_MAP_NAME_V4, 8), live(2, "nat_ports_old_v", 20)]).contains("matches 0 active banks"));
    assert!(err(vec![live(1, KERNEL_NAT_PORTS_MAP_NAME_V4, 8), live(2, KERNEL_NAT_PORTS_MAP_NAME_V6, 8), live(3, "nat_ports_old_v", 8)])
        .contains("matches 2 active banks"));
    // Without IPv6 maps the IPv4 old bank is still found.
    let candidates = vec![live(1, KERNEL_NAT_PORTS_MAP_NAME_V4, 8), live(2, "nat_ports_old_v", 8)];
    let resolved = resolve_hot_restart_live_maps(&candidates).unwrap();
    assert_eq!(resolved[KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4].id, 2);
    assert_eq!(bpf_obj_name(KERNEL_FLOWS_MAP_NAME_V4), "flows_v4");
    assert_eq!(bpf_obj_name(KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6), "nat_peers_old_v");
}

// TestParseFDInfoProgramID.
#[test]
fn parse_fd_info_program_id_follows_go() {
    assert_eq!(parse_fd_info_program_id("pos:\t0\nflags:\t02000002\nprog_type:\t3\nprog_jited:\t1\nprog_id:\t812\n"), Some(812));
    assert_eq!(parse_fd_info_program_id("link_type:\ttcx\nlink_id:\t9\nprog_tag:\tabc\nprog_id:\t77\nifindex:\t3\n"), Some(77));
    assert_eq!(parse_fd_info_program_id("map_type:\t1\nkey_size:\t16\nvalue_size:\t104\nmap_id:\t40\n"), None);
    assert_eq!(parse_fd_info_program_id("prog_id:\tnope\n"), None);
    assert_eq!(parse_fd_info_program_id("prog_id:\t0\n"), None);
}

// TestHotRestartCheckTrafficStatsReadsConfigWithoutTouchingIt.
#[test]
fn hot_restart_check_traffic_stats_reads_config_without_touching_it() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("traffic-stats");
    let path = format!("{dir}/config.json");
    std::fs::write(&path, br#"{"experimental_features":{"kernel_traffic_stats":true}}"#).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(hot_restart_check_traffic_stats(&path).unwrap(), (true, true));
    std::fs::write(&path, br#"{"device_table":true}"#).unwrap();
    let (settings, found) = hot_restart_check_settings(&path).unwrap();
    assert!(found && settings.terminals && !settings.traffic_stats, "{settings:?}");
    std::fs::write(&path, br#"{"experimental_features":{"kernel_traffic_stats":true}}"#).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o644, "the check left the mode unchanged");
    assert_eq!(hot_restart_check_traffic_stats(&format!("{dir}/missing.json")).unwrap(), (false, false));
    std::fs::write(&path, b"{").unwrap();
    let err = hot_restart_check_traffic_stats(&path).unwrap_err();
    assert!(format!("{err:#}").starts_with(&format!("parse config {path}: ")), "{err:#}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn never_discover() -> impl FnMut(i64) -> anyhow::Result<Rc<HotRestartLiveMaps>> {
    |_| panic!("discover called")
}

// TestHotRestartEngineCheckWithoutStateIsNothingPinned.
#[test]
fn hot_restart_engine_check_without_state_is_nothing_pinned() {
    let _lock = ENV_LOCK.lock();
    let _env = HotRestartTestEnv::new(&temp_dir("none-bpf"), &temp_dir("none-state"));
    let report = HotRestartEngineCheck { engine: KERNEL_ENGINE_TC.into(), ..Default::default() }.run(&mut never_discover());
    assert_eq!((report.source.as_str(), report.verdict.as_str()), (HOT_RESTART_SOURCE_NONE, HOT_RESTART_VERDICT_NONE));
    assert_eq!(report.reason, "no running tc dataplane and no pinned handoff");
}

// TestHotRestartEngineCheckRunningWithoutAttachmentsIsNothingPinned.
#[test]
fn hot_restart_engine_check_running_without_attachments_is_nothing_pinned() {
    let _lock = ENV_LOCK.lock();
    let _env = HotRestartTestEnv::new(&temp_dir("idle-bpf"), &temp_dir("idle-state"));
    let rt = crate::kernel_runtime_linux::new_tc_kernel_rule_runtime(None);
    write_kernel_runtime_metadata(KERNEL_ENGINE_TC, &rt.state.lock().runtime_metadata()).unwrap();
    let report = HotRestartEngineCheck { engine: KERNEL_ENGINE_TC.into(), ..Default::default() }.run(&mut never_discover());
    assert_eq!(report.source, HOT_RESTART_SOURCE_RUNNING);
    assert_eq!(report.pid, std::process::id() as i64);
    assert_eq!(report.verdict, HOT_RESTART_VERDICT_NONE);
}

#[test]
fn inspect_hot_restart_needs_root() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let err = inspect_hot_restart(&HotRestartCheckOptions::default()).unwrap_err();
    assert_eq!(format!("{err:#}"), "run as root: the check reads the daemon's BPF maps");
}

/// Go `hotRestartCheckTestSpec`: a TC object whose flow maps hold values of
/// `flow_value_size` bytes.
fn check_test_spec(flow_value_size: u32) -> CollectionSpec {
    let mut spec = crate::kernel_runtime_hotrestart_linux::tests::empty_spec().expect("the embedded tc object");
    let mut add = |name: &str, key_size: u32, value_size: u32| {
        spec.maps.insert(
            name.to_string(),
            MapSpec {
                name: name.into(),
                map_type: MapType::HASH,
                key_size,
                value_size,
                max_entries: 4096,
                flags: 0,
                pinning: PinType::NONE,
                contents: None,
                section: MapSection::Maps,
            },
        );
    };
    for name in [KERNEL_FLOWS_MAP_NAME, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4] {
        add(name, 16, flow_value_size);
    }
    for name in [KERNEL_NAT_PORTS_MAP_NAME, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4] {
        add(name, 8, 8);
    }
    add(KERNEL_STATS_MAP_NAME, 4, 32);
    spec
}

/// Go `newHotRestartCheckTestMaps`: the maps a TC runtime without IPv6 or
/// a draining migration preserves, smaller than the object asks for.
fn check_test_maps(flow_value_size: u32) -> BTreeMap<String, Map> {
    create_check_test_maps(&check_test_spec(flow_value_size))
}

fn create_check_test_maps(spec: &CollectionSpec) -> BTreeMap<String, Map> {
    let _ = veer_ebpf::features::remove_memlock();
    spec.maps
        .iter()
        .map(|(name, spec)| {
            let mut spec = spec.clone();
            spec.max_entries = 64;
            (name.clone(), Map::new(&spec).expect("create map"))
        })
        .collect()
}

fn take(maps: &BTreeMap<String, Map>, names: &[&str]) -> BTreeMap<String, Map> {
    names.iter().map(|name| (name.to_string(), maps[*name].try_clone().unwrap())).collect()
}

// TestCompareKernelHotRestartMapReplacementsReportsEveryMap.
#[test]
#[ignore = "needs root"]
fn root_compare_kernel_hot_restart_map_replacements_reports_every_map() {
    let maps = check_test_maps(48);
    let replacements = take(&maps, &[KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, KERNEL_STATS_MAP_NAME]);
    let spec = check_test_spec(104);
    let comparisons = crate::kernel_runtime_hotrestart_linux::compare_kernel_hot_restart_map_replacements(
        &spec,
        &replacements,
        hotrestart::FLEXIBLE_CAPACITY_MAPS,
        &kernel_tc_map_layout_rule,
    );
    assert_eq!(comparisons.len(), 3);
    let mut it = comparisons.into_iter();
    let (flows, nat, stats) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
    assert_eq!(flows.name, KERNEL_FLOWS_MAP_NAME);
    assert!(!flows.copied);
    assert_eq!(kernel_hot_restart_incompatibility_reason(&flows.error.unwrap().into()), "value_size=48 but current object expects 104");
    assert_eq!((flows.actual.unwrap().value_size, flows.desired.unwrap().value_size), (48, 104));
    assert_eq!(nat.name, KERNEL_NAT_PORTS_MAP_NAME);
    assert!(nat.error.is_none(), "a smaller NAT bank is adopted");
    assert_eq!(stats.name, KERNEL_STATS_MAP_NAME);
    assert_eq!(kernel_hot_restart_incompatibility_reason(&stats.error.unwrap().into()), "max_entries=64 but current object expects at least 4096");

    let err = validate_kernel_hot_restart_map_replacements(&spec, &replacements, hotrestart::FLEXIBLE_CAPACITY_MAPS).unwrap_err();
    assert!(is_kernel_hot_restart_incompatible(&err));
    assert_eq!(format!("{err:#}"), "map \"flows_v4\" incompatible: value_size=48 but current object expects 104");
}

// TestPlanLayoutCopiesMovesListedPrefixesOutOfReplacements.
#[test]
#[ignore = "needs root"]
fn root_plan_layout_copies_moves_listed_prefixes_out_of_replacements() {
    let maps = check_test_maps(64);
    let spec = check_test_spec(104);
    let mut state = KernelHotRestartMapState::default();
    state.replacements.insert(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4.into(), maps[KERNEL_FLOWS_MAP_NAME].try_clone().unwrap());
    state.replacements.insert(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4.into(), maps[KERNEL_NAT_PORTS_MAP_NAME].try_clone().unwrap());
    state.plan_layout_copies(&spec, hotrestart::FLEXIBLE_CAPACITY_MAPS, &kernel_tc_map_layout_rule).unwrap();
    assert!(!state.replacements.contains_key(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4) && state.replacements.contains_key(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4));
    assert_eq!(state.layout_copies.len(), 1);
    let copy = &state.layout_copies[0];
    assert_eq!((copy.name.as_str(), copy.from_value_size, copy.to_value_size), (KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, 64, 104));
    let replacements: std::collections::HashMap<String, &Map> = state.replacements.iter().map(|(name, m)| (name.clone(), m)).collect();
    let sources = state.capacity_sources(&replacements);
    assert_eq!(sources[KERNEL_TC_FLOWS_OLD_MAP_NAME_V4].max_entries, 64);
    assert_eq!(sources[KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4].max_entries, 64);
    assert_eq!(sources[KERNEL_TC_FLOWS_OLD_MAP_NAME_V4].value_size, 64, "the copy's source layout");

    // Without a rule, the same map set is cold and the state unchanged.
    let mut state = KernelHotRestartMapState::default();
    state.replacements.insert(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4.into(), maps[KERNEL_FLOWS_MAP_NAME].try_clone().unwrap());
    let err = state.plan_layout_copies(&spec, hotrestart::FLEXIBLE_CAPACITY_MAPS, &|_| None).unwrap_err();
    assert!(is_kernel_hot_restart_incompatible(&err));
    assert!(state.layout_copies.is_empty() && state.replacements.contains_key(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4));
}

// TestKernelMapHasEntriesIgnoresValueLayout.
#[test]
#[ignore = "needs root"]
fn root_kernel_map_has_entries_ignores_value_layout() {
    let _ = veer_ebpf::features::remove_memlock();
    let m = Map::new(&MapSpec {
        name: "has_entries".into(),
        map_type: MapType::HASH,
        key_size: 12,
        value_size: 104,
        max_entries: 4,
        flags: 0,
        pinning: PinType::NONE,
        contents: None,
        section: MapSection::Maps,
    })
    .unwrap();
    assert!(!kernel_map_has_entries(Some(&m)).unwrap());
    m.put_raw(&[0u8; 12], &[0u8; 104]).unwrap();
    assert!(kernel_map_has_entries(Some(&m)).unwrap());
    assert!(!kernel_map_has_entries(None).unwrap());
}

/// Go `runLiveHotRestartCheck`: the TC check against a fake running daemon
/// whose programs use `maps`.
fn run_live_check(spec: CollectionSpec, maps: &BTreeMap<String, Map>, recorded_token: &str) -> crate::model::HotRestartEngineReport {
    let _lock = ENV_LOCK.lock();
    let _env = HotRestartTestEnv::new(&temp_dir("live-bpf"), &temp_dir("live-state"));
    let mut meta = KernelHotRestartMetadata {
        format_version: KERNEL_HOT_RESTART_METADATA_FORMAT_VERSION,
        engine: KERNEL_ENGINE_TC.into(),
        tc_attachments: veer_gocompat::json::GoSlice::from_vec(vec![KernelHotRestartTCAttachment { link_index: 1, parent: 1, priority: 1, handle: 1, tcx: false }]),
        ..Default::default()
    };
    if !recorded_token.is_empty() {
        meta = kernel_hot_restart_metadata_with_abi(meta, recorded_token);
    }
    write_kernel_runtime_metadata(KERNEL_ENGINE_TC, &meta).unwrap();
    let mut live = HotRestartLiveMaps::default();
    for (name, m) in maps {
        live.by_engine.entry(KERNEL_ENGINE_TC.to_string()).or_default().push(HotRestartLiveMap {
            id: 0,
            name: bpf_obj_name(name).to_string(),
            key_size: m.key_size(),
            m: Some(m.try_clone().unwrap()),
        });
    }
    let live = Rc::new(live);
    let check = HotRestartEngineCheck {
        engine: KERNEL_ENGINE_TC.into(),
        spec: Some(spec),
        opts: kernel_tc_hot_restart_validation_options("new-object", false),
        skip_stats: false,
    };
    check.run(&mut |pid| {
        assert_eq!(pid, std::process::id() as i64, "discover pid is the metadata owner");
        Ok(live.clone())
    })
}

fn report_map<'a>(report: &'a crate::model::HotRestartEngineReport, name: &str) -> &'a HotRestartMapReport {
    report.maps.iter().find(|item| item.name == name).unwrap_or_else(|| panic!("no {name} in {:?}", report.maps))
}

// TestHotRestartEngineCheckLiveSameLayoutIsHot.
#[test]
#[ignore = "needs root"]
fn root_hot_restart_engine_check_live_same_layout_is_hot() {
    let report = run_live_check(check_test_spec(104), &check_test_maps(104), kernel_tc_hot_restart_compat_token(false));
    assert_eq!((report.source.as_str(), report.verdict.as_str()), (HOT_RESTART_SOURCE_RUNNING, HOT_RESTART_VERDICT_HOT), "{report:?}");
    // Without a draining migration a predecessor that keeps no NAT peers
    // has its active banks adopted as old banks.
    let flows = report_map(&report, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4);
    assert!(flows.from == KERNEL_FLOWS_MAP_NAME && flows.compatible && flows.preserved.as_ref().unwrap().max_entries == 64, "{flows:?}");
    let stats = report_map(&report, KERNEL_STATS_MAP_NAME);
    assert!(stats.compatible && stats.from.is_empty(), "capacity does not decide: {stats:?}");
    assert_eq!(report.maps.len(), 3);
}

// Not in Go: active banks of this version's layout go on under their own
// names, whatever their capacity.
#[test]
#[ignore = "needs root"]
fn root_hot_restart_engine_check_live_banks_of_this_version_keep_their_names() {
    let mut spec = check_test_spec(104);
    for name in [KERNEL_NAT_PEERS_MAP_NAME_V4, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4] {
        let peers = MapSpec { name: name.into(), key_size: 20, ..spec.maps[KERNEL_NAT_PORTS_MAP_NAME].clone() };
        spec.maps.insert(name.into(), peers);
    }
    let maps = create_check_test_maps(&spec);
    let report = run_live_check(spec, &maps, kernel_tc_hot_restart_compat_token(false));
    assert_eq!(report.verdict, HOT_RESTART_VERDICT_HOT, "{report:?}");
    let names: Vec<&str> = report.maps.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, [KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PEERS_MAP_NAME_V4, KERNEL_NAT_PORTS_MAP_NAME, KERNEL_STATS_MAP_NAME]);
    assert!(report.maps.iter().all(|m| m.compatible && m.from.is_empty()), "{report:?}");
}

// Not in Go: from Linux 6.6 on the daemon's flow and NAT maps allocate per
// entry, and the object's do not say so. The successor adopts them all the
// same, either way round.
#[test]
#[ignore = "needs root"]
fn root_hot_restart_engine_check_live_maps_that_allocate_per_entry_are_hot() {
    let per_entry = |mut spec: CollectionSpec| {
        for name in [KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME] {
            spec.maps.get_mut(name).unwrap().flags |= hotrestart::ALLOCATION_FLAGS;
        }
        spec
    };
    for (daemon, object) in [(per_entry(check_test_spec(104)), check_test_spec(104)), (check_test_spec(104), per_entry(check_test_spec(104)))] {
        let report = run_live_check(object, &create_check_test_maps(&daemon), kernel_tc_hot_restart_compat_token(false));
        assert_eq!((report.verdict.as_str(), report.maps.len()), (HOT_RESTART_VERDICT_HOT, 3), "{report:?}");
        assert!(report.maps.iter().all(|m| m.compatible && !m.copied && m.reason.is_empty()), "{report:?}");
    }
    // Any other flag still counts.
    let mut other = check_test_spec(104);
    other.maps.get_mut(KERNEL_FLOWS_MAP_NAME).unwrap().flags = 1 << 7; // BPF_F_RDONLY_PROG
    let report = run_live_check(check_test_spec(104), &create_check_test_maps(&other), kernel_tc_hot_restart_compat_token(false));
    assert_eq!(report.verdict, HOT_RESTART_VERDICT_COLD, "{report:?}");
}

// TestHotRestartEngineCheckLiveListedValueGrowthIsCopied.
#[test]
#[ignore = "needs root"]
fn root_hot_restart_engine_check_live_listed_value_growth_is_copied() {
    let report = run_live_check(check_test_spec(104), &check_test_maps(64), kernel_tc_hot_restart_compat_token(false));
    assert_eq!(report.verdict, HOT_RESTART_VERDICT_HOT, "{report:?}");
    let flows = report_map(&report, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4);
    assert!(flows.compatible && flows.copied && flows.from == KERNEL_FLOWS_MAP_NAME, "{flows:?}");
    assert_eq!((flows.preserved.as_ref().unwrap().value_size, flows.current.as_ref().unwrap().value_size), (64, 104));
    let nat = report_map(&report, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4);
    assert!(nat.compatible && !nat.copied);
}

// TestHotRestartEngineCheckLiveUnlistedValueGrowthIsCold.
#[test]
#[ignore = "needs root"]
fn root_hot_restart_engine_check_live_unlisted_value_growth_is_cold() {
    let report = run_live_check(check_test_spec(104), &check_test_maps(48), "");
    assert_eq!(report.verdict, HOT_RESTART_VERDICT_COLD);
    assert!(report.reason.contains(&format!("{KERNEL_TC_FLOWS_OLD_MAP_NAME_V4} cannot be adopted")), "{}", report.reason);
    let flows = report_map(&report, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4);
    assert!(!flows.compatible && !flows.copied && flows.reason == "value_size=48 but current object expects 104", "{flows:?}");
    assert!(report_map(&report, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4).compatible);
    assert!(report.notes.first().is_some_and(|note| note.contains("does not record its compat token")), "{:?}", report.notes);
}

// TestHotRestartEngineCheckLiveTrafficStatsToggleIsCold.
#[test]
#[ignore = "needs root"]
fn root_hot_restart_engine_check_live_traffic_stats_toggle_is_cold() {
    let report = run_live_check(check_test_spec(104), &check_test_maps(104), kernel_tc_hot_restart_compat_token(true));
    assert_eq!(report.verdict, HOT_RESTART_VERDICT_COLD);
    assert_eq!(
        report.reason,
        format!("metadata compat token={} but current runtime expects {}", kernel_tc_hot_restart_compat_token(true), kernel_tc_hot_restart_compat_token(false))
    );
}

// TestHotRestartEngineCheckReadsPinnedHandoff.
#[test]
#[ignore = "needs root"]
fn root_hot_restart_engine_check_reads_pinned_handoff() {
    let Ok(bpffs) = std::env::var("VEER_TEST_BPFFS") else { return };
    let _lock = ENV_LOCK.lock();
    let bpf = format!("{bpffs}/veer-hot-restart-check-{}", std::process::id());
    std::fs::create_dir_all(&bpf).unwrap();
    let _env = HotRestartTestEnv::new(&bpf, &temp_dir("pinned-state"));
    let maps = check_test_maps(48);
    let mut pinned = take(&maps, &[KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, KERNEL_STATS_MAP_NAME]);
    let mut refs: Vec<(&str, &mut Map)> = pinned.iter_mut().map(|(name, m)| (name.as_str(), m)).collect();
    hotrestart::pin_maps(KERNEL_ENGINE_TC, &mut refs).unwrap();
    let meta = kernel_hot_restart_metadata_with_abi(kernel_hot_restart_tc_metadata(&[], "old-object"), kernel_tc_hot_restart_compat_token(false));
    write_kernel_hot_restart_metadata(KERNEL_ENGINE_TC, &meta).unwrap();
    let mut check = HotRestartEngineCheck {
        engine: KERNEL_ENGINE_TC.into(),
        spec: Some(check_test_spec(48)),
        opts: kernel_tc_hot_restart_validation_options("new-object", false),
        skip_stats: false,
    };
    let report = check.run(&mut never_discover());
    assert_eq!((report.source.as_str(), report.verdict.as_str()), (HOT_RESTART_SOURCE_PINNED, HOT_RESTART_VERDICT_HOT), "{report:?}");
    check.spec = Some(check_test_spec(104));
    assert_eq!(check.run(&mut never_discover()).verdict, HOT_RESTART_VERDICT_COLD);
    assert!(kernel_hot_restart_state_exists(KERNEL_ENGINE_TC), "the check left the pinned handoff in place");
}
