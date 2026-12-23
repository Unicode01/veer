//! plugin_map_handoff_linux_test.go. The handoff cases need kernel maps
//! and a private bpffs (`root_*`, `#[ignore]`d; run on the test box inside
//! the wrapper with VEER_TEST_BPFFS set).

use std::collections::HashMap;

use veer_ebpf::spec::{MapSection, MapSpec};
use veer_ebpf::{CollectionSpec, MapType, PinType};

use super::*;
use crate::kernel_runtime_hotrestart_linux::tests::{temp_dir, test_bpf_state_root, HotRestartTestEnv, ENV_LOCK};
use crate::kernel_runtime_hotrestart_linux::VEER_HOT_RESTART_MARKER_ENV;
use crate::plugin_runtime::PLUGIN_OBJECT_MAP_RESET;

fn hash_spec(name: &str) -> MapSpec {
    MapSpec {
        name: name.into(),
        map_type: MapType::HASH,
        key_size: 4,
        value_size: 4,
        max_entries: 16,
        flags: 0,
        pinning: PinType::NONE,
        contents: None,
        section: MapSection::Maps,
    }
}

fn contract(name: &str, policy: &str, schema_version: i64) -> PluginObjectStateMap {
    PluginObjectStateMap { name: name.into(), policy: policy.into(), schema_version, ..Default::default() }
}

/// Go `pluginMapHandoffTestRef`: a firewall object whose state maps are
/// fresh hash maps.
fn test_ref(contracts: Vec<PluginObjectStateMap>) -> LoadedPluginObjectRef {
    let _ = veer_ebpf::features::remove_memlock();
    let mut coll = Collection::default();
    for item in &contracts {
        coll.maps.insert(item.name.clone(), Map::new(&hash_spec(&item.name)).expect("create map"));
    }
    LoadedPluginObjectRef {
        plugin_id: "firewall".into(),
        object_id: "firewall".into(),
        object_sha256: "aa".into(),
        state_maps: contracts,
        coll: Some(Arc::new(coll)),
        ..Default::default()
    }
}

fn candidate<'a>(plugin_version: &'a str, state_maps: &'a [PluginObjectStateMap]) -> PluginObjectCandidate<'a> {
    PluginObjectCandidate { plugin_id: "firewall", object_id: "firewall", plugin_version, state_maps }
}

fn loaded_object() -> LoadedPluginObject {
    LoadedPluginObject { path: String::new(), spec: Arc::new(empty_spec()), coll: None, migrations: Vec::new() }
}

fn test_pin(map_name: &str) -> String {
    plugin_map_handoff_pin_name("firewall", "firewall", map_name).unwrap()
}

/// The registry reset and the hot-restart state dirs of one test.
struct HandoffEnv {
    _env: HotRestartTestEnv,
    _lock: crate::gosync::MutexGuard<'static, ()>,
}

impl Drop for HandoffEnv {
    fn drop(&mut self) {
        reset_plugin_map_handoff_for_test();
        clear_kernel_hot_restart_state(PLUGIN_MAP_HANDOFF_ENGINE);
    }
}

fn handoff_env(test: &str) -> Option<HandoffEnv> {
    let lock = ENV_LOCK.lock();
    let bpf = test_bpf_state_root(test)?;
    let env = HotRestartTestEnv::new(&bpf, &temp_dir(&format!("{test}-state")));
    reset_plugin_map_handoff_for_test();
    Some(HandoffEnv { _env: env, _lock: lock })
}

// TestPluginMapHandoffPinNames: unique where joined names would not be,
// within the pattern for the longest IDs a manifest allows.
#[test]
fn plugin_map_handoff_pin_names() {
    let a = plugin_map_handoff_pin_name("a--b", "c", "m").unwrap();
    let b = plugin_map_handoff_pin_name("a", "b--c", "m").unwrap();
    assert_ne!(a, b, "plugin a--b object c and plugin a object b--c share a pin");
    let long = "p".repeat(64);
    let pin = plugin_map_handoff_pin_name(&long, &"o".repeat(64), "fw_rate_limit_state_v6").unwrap();
    assert!(plugin_map_handoff_name_valid(&pin), "pin for 64-character IDs = {pin}");
    assert_eq!(plugin_map_handoff_pin_name(&long, &"o".repeat(64), "fw_rate_limit_state_v6").unwrap(), pin, "pin name not stable");
    for (p, o, m) in [("", "o", "m"), ("p", "", "m"), ("p", "o", "")] {
        assert!(plugin_map_handoff_pin_name(p, o, m).is_err(), "pin name for {p:?}/{o:?}/{m:?} accepted");
    }
}

// Not in Go: an older version of a plugin takes over the state maps it knows
// and lets go of the others; an update still has to say what it drops.
#[test]
fn a_step_back_keeps_the_state_maps_both_versions_know() {
    let newer = vec![
        contract("clients", PLUGIN_OBJECT_MAP_PRESERVE, 1),
        contract("links", PLUGIN_OBJECT_MAP_PRESERVE, 1),
        contract("sessions", PLUGIN_OBJECT_MAP_PRESERVE, 2),
        contract("ifaces", PLUGIN_OBJECT_MAP_RESET, 0),
    ];
    let older = [
        contract("clients", PLUGIN_OBJECT_MAP_PRESERVE, 1),
        contract("sessions", PLUGIN_OBJECT_MAP_PRESERVE, 1),
        contract("ifaces", PLUGIN_OBJECT_MAP_PRESERVE, 1),
    ];
    let loaded = |version: &str| LoadedPluginObjectRef { plugin_version: version.into(), state_maps: newer.clone(), coll: Some(Arc::new(Collection::default())), ..Default::default() };
    let seen = |previous: &str, next: &str, unchanged: bool| {
        let mut calls = Vec::new();
        load_plugin_object_with_handoff(&candidate(next, &older), Some(&loaded(previous)), unchanged, &mut |previous, unchanged| {
            calls.push((previous.unwrap().state_maps.iter().map(|map| map.name.clone()).collect::<Vec<_>>().join(" "), unchanged));
            Ok(loaded_object())
        })
        .unwrap();
        calls
    };
    let all = "clients links sessions ifaces".to_string();
    assert_eq!(seen("0.24.1", "0.24.0", false), [("clients ifaces".to_string(), false)]);
    for (previous, next) in [("0.24.1", "0.24.1"), ("0.24.1", "0.25.0"), ("0.9.0", "0.10.0"), ("", "0.24.0"), ("0.24.1", "")] {
        assert_eq!(seen(previous, next, false), [(all.clone(), false)], "{previous} -> {next}");
    }
    assert_eq!(seen("0.24.1", "0.24.0", true), [(all.clone(), true)], "the same object keeps everything");

    // What is left does not fit either: the older version starts afresh.
    let mut calls = Vec::new();
    let object = load_plugin_object_with_handoff(&candidate("0.24.0", &older), Some(&loaded("0.24.1")), false, &mut |previous, _| {
        calls.push(previous.is_some());
        if previous.is_some() {
            return Err(anyhow!("max_entries differ"));
        }
        Ok(loaded_object())
    });
    assert!(object.is_ok() && calls == [true, false], "calls = {calls:?}");
}

// Not in Go: when a step back fails after its objects loaded, the newer
// version comes back over the older one. It cannot declare what the older
// one adds or numbers differently either.
#[test]
fn a_step_back_can_be_undone() {
    let older = vec![contract("clients", PLUGIN_OBJECT_MAP_PRESERVE, 1), contract("ifaces", PLUGIN_OBJECT_MAP_PRESERVE, 1), contract("sessions", PLUGIN_OBJECT_MAP_PRESERVE, 1)];
    let newer = [contract("clients", PLUGIN_OBJECT_MAP_PRESERVE, 1), contract("sessions", PLUGIN_OBJECT_MAP_PRESERVE, 2)];
    let loaded = |version: &str, from: &str| LoadedPluginObjectRef {
        plugin_version: version.into(),
        stepped_back_from: from.into(),
        state_maps: older.clone(),
        coll: Some(Arc::new(Collection::default())),
        ..Default::default()
    };
    let seen = |previous: &LoadedPluginObjectRef, next: &str| {
        let mut seen = String::new();
        load_plugin_object_with_handoff(&candidate(next, &newer), Some(previous), false, &mut |previous, _| {
            seen = previous.unwrap().state_maps.iter().map(|map| map.name.clone()).collect::<Vec<_>>().join(" ");
            Ok(loaded_object())
        })
        .unwrap();
        seen
    };
    assert_eq!(seen(&loaded("1.0.0", "3.0.0"), "3.0.0"), "clients");
    assert_eq!(seen(&loaded("1.0.0", "3.0.0"), "2.0.0"), "clients", "anything up to it is still a way back");
    assert_eq!(seen(&loaded("1.0.0", "3.0.0"), "3.0.1"), "clients ifaces sessions", "a real update says what it drops");
    assert_eq!(seen(&loaded("1.0.0", ""), "3.0.0"), "clients ifaces sessions");

    // Which version a loaded object stepped back from.
    let from = |version: &str, previous: Option<LoadedPluginObjectRef>| plugin_object_stepped_back_from(version, previous.as_ref());
    assert_eq!(from("1.0.0", None), "");
    assert_eq!(from("1.0.0", Some(loaded("3.0.0", ""))), "3.0.0");
    assert_eq!(from("1.0.0", Some(loaded("2.0.0", "3.0.0"))), "3.0.0", "two steps back");
    assert_eq!(from("1.0.0", Some(loaded("1.0.0", "3.0.0"))), "3.0.0", "the same version loaded again");
    assert_eq!(from("3.0.0", Some(loaded("1.0.0", "3.0.0"))), "");
    assert_eq!(from("1.0.0", Some(loaded("", ""))), "");

    // An update to the same object, which is not loaded again.
    let mut refs = [("fw", "2.0.0", ""), ("fw", "2.0.0", ""), ("dns", "1.0.0", "1.5.0"), ("gone", "1.0.0", "")]
        .map(|(id, version, from)| LoadedPluginObjectRef { plugin_id: id.into(), ..loaded(version, from) });
    let mut refresh = |fw: &str, dns: &str| {
        refresh_plugin_object_versions(&mut refs, &BTreeMap::from([("fw", fw), ("dns", dns)]));
        refs.each_ref().map(|item| format!("{} < {}", item.plugin_version, item.stepped_back_from))
    };
    assert_eq!(refresh("2.1.0", "1.0.0"), ["2.1.0 < ", "2.1.0 < ", "1.0.0 < 1.5.0", "1.0.0 < "]);
    assert_eq!(refresh("1.5.0", "1.5.0"), ["1.5.0 < 2.1.0", "1.5.0 < 2.1.0", "1.5.0 < ", "1.0.0 < "]);
}

#[test]
#[ignore = "needs root (creates kernel maps)"]
fn root_a_step_back_reuses_the_maps_both_versions_know() {
    let newer = vec![contract("clients", PLUGIN_OBJECT_MAP_PRESERVE, 1), contract("links", PLUGIN_OBJECT_MAP_PRESERVE, 1)];
    let older = [contract("clients", PLUGIN_OBJECT_MAP_PRESERVE, 1)];
    let mut spec = empty_spec();
    spec.maps.insert("clients".into(), hash_spec("clients"));
    let mut kept = |version: &str| {
        let previous = LoadedPluginObjectRef { plugin_version: "0.24.1".into(), ..test_ref(newer.clone()) };
        let mut kept = Vec::new();
        load_plugin_object_with_handoff(&candidate(version, &older), Some(&previous), false, &mut |previous, unchanged| {
            let maps = crate::kernel_plugin_pipeline_linux::plugin_pipeline_map_replacements(&spec, HashMap::new(), &older, &[], previous, unchanged)?;
            kept = maps.iter().map(|(name, map)| (name.clone(), map.id().unwrap() == previous.unwrap().map(name).unwrap().id().unwrap())).collect();
            Ok(loaded_object())
        })
        .map(|_| kept)
    };
    assert_eq!(kept("0.24.0").unwrap(), [("clients".to_string(), true)]);
    let err = format!("{:#}", kept("0.25.0").unwrap_err());
    assert!(err.contains("declare policy=reset"), "{err}");
}

// TestPluginMapHandoffKeepsPreservedMaps: only maps the contract keeps are
// pinned; the successor sees them with their contents as the previous
// object, a schema it cannot keep falls back to empty maps, and the release
// removes every pin.
#[test]
#[ignore = "needs root and VEER_TEST_BPFFS"]
fn root_plugin_map_handoff_keeps_preserved_maps() {
    let Some(_env) = handoff_env("handoff-keeps") else { return };
    let contracts = vec![contract("kept", PLUGIN_OBJECT_MAP_PRESERVE, 1), contract("dropped", PLUGIN_OBJECT_MAP_RESET, 0)];
    let reference = test_ref(contracts.clone());
    reference.map("kept").unwrap().put(&1u32, &7u32).unwrap();
    let reference = LoadedPluginObjectRef { idle_maps: vec!["kept".into()], ..reference };
    hand_off_plugin_state_maps(std::slice::from_ref(&reference)).expect("hand off");
    let dir = kernel_hot_restart_engine_dir(PLUGIN_MAP_HANDOFF_ENGINE);
    assert!(dir.join(test_pin("kept")).exists(), "kept map not pinned");
    assert!(!dir.join(test_pin("dropped")).exists(), "reset map pinned");
    // The predecessor exits: only the pin holds the map now.
    drop(reference);

    let previous = plugin_map_handoff_previous("firewall", "firewall").expect("previous object");
    assert!(previous.map("kept").is_some() && previous.map("dropped").is_none());
    assert_eq!(previous.map("kept").unwrap().lookup::<u32, u32>(&1).unwrap(), 7);
    assert_eq!(previous.idle_maps, ["kept"], "the successor knows which maps are placeholders");
    assert!(plugin_map_handoff_previous("firewall", "other").is_none(), "an object that handed nothing off got a previous object");

    let mut spec = empty_spec();
    spec.maps.insert("kept".into(), hash_spec("kept"));
    spec.maps.insert("dropped".into(), hash_spec("dropped"));
    let replacements = crate::kernel_plugin_pipeline_linux::plugin_pipeline_map_replacements(&spec, HashMap::new(), &contracts, &[], Some(&previous), false)
        .expect("map replacements");
    assert!(replacements.contains_key("kept") && !replacements.contains_key("dropped"), "replacements = {:?}", replacements.keys());

    // A schema the new object cannot keep: it loads with empty maps.
    let mut calls = Vec::new();
    let migrated = [contract("kept", PLUGIN_OBJECT_MAP_PRESERVE, 2)];
    let object = load_plugin_object_with_handoff(&candidate("", &migrated), None, false, &mut |previous, unchanged| {
        calls.push(previous.is_some());
        if let Some(previous) = previous {
            crate::kernel_plugin_pipeline_linux::plugin_pipeline_map_replacements(&spec, HashMap::new(), &migrated, &[], Some(previous), unchanged)?;
        }
        Ok(loaded_object())
    });
    assert!(object.is_ok() && calls == [true, false], "fallback load: calls = {calls:?}");

    release_plugin_map_handoff();
    assert!(!dir.exists(), "handoff pins left after release");
    assert!(!kernel_hot_restart_metadata_path(PLUGIN_MAP_HANDOFF_ENGINE).exists(), "handoff metadata left after release");
    assert!(plugin_map_handoff_previous("firewall", "firewall").is_none(), "previous object offered after release");
}

// Not in Go: the successor of a hot restart may run an older plugin than its
// predecessor did.
#[test]
#[ignore = "needs root and VEER_TEST_BPFFS"]
fn root_plugin_map_handoff_knows_a_step_back() {
    let Some(_env) = handoff_env("handoff-step-back") else { return };
    let newer = vec![contract("kept", PLUGIN_OBJECT_MAP_PRESERVE, 1), contract("dropped", PLUGIN_OBJECT_MAP_PRESERVE, 1)];
    let reference = LoadedPluginObjectRef { plugin_version: "2.0.0".into(), ..test_ref(newer) };
    reference.map("kept").unwrap().put(&1u32, &7u32).unwrap();
    hand_off_plugin_state_maps(std::slice::from_ref(&reference)).expect("hand off");
    drop(reference);

    let older = [contract("kept", PLUGIN_OBJECT_MAP_PRESERVE, 1)];
    let mut spec = empty_spec();
    spec.maps.insert("kept".into(), hash_spec("kept"));
    let mut load = |version: &str| {
        let mut calls = Vec::new();
        load_plugin_object_with_handoff(&candidate(version, &older), None, false, &mut |previous, unchanged| {
            calls.push(previous.is_some());
            let maps = crate::kernel_plugin_pipeline_linux::plugin_pipeline_map_replacements(&spec, HashMap::new(), &older, &[], previous, unchanged)?;
            assert!(previous.is_none() || maps["kept"].lookup::<u32, u32>(&1).unwrap() == 7);
            Ok(loaded_object())
        })
        .unwrap();
        calls
    };
    assert_eq!(load("2.0.1"), [true, false], "an update has to say what it drops");
    assert_eq!(load("1.0.0"), [true], "the older version keeps the map it knows");
}

// TestPluginMapHandoffSkipsMapsThatDoNotMatchTheirRecord.
#[test]
#[ignore = "needs root and VEER_TEST_BPFFS"]
fn root_plugin_map_handoff_skips_maps_that_do_not_match_their_record() {
    let Some(_env) = handoff_env("handoff-mismatch") else { return };
    let reference = test_ref(vec![contract("kept", PLUGIN_OBJECT_MAP_PRESERVE, 1)]);
    hand_off_plugin_state_maps(std::slice::from_ref(&reference)).expect("hand off");
    drop(reference);
    let mut meta = read_plugin_map_handoff_metadata().expect("read metadata").expect("decode metadata");
    meta.objects[0].maps[0].descriptor.max_entries = 32;
    write_plugin_map_handoff_metadata(&mut meta).expect("write metadata");
    assert!(plugin_map_handoff_previous("firewall", "firewall").is_none(), "a map that does not match its record was offered");
}

// TestPluginMapHandoffNeedsHotRestart: pins only for a hot restart, from
// the objects the runtimes report.
#[test]
#[ignore = "needs root and VEER_TEST_BPFFS"]
fn root_plugin_map_handoff_needs_hot_restart() {
    let Some(_env) = handoff_env("handoff-needs") else { return };
    let marker_dir = temp_dir("handoff-marker");
    let _remove_marker_dir = crate::kernel_plugin_xdp_linux::tests::root::Defer(|| {
        let _ = std::fs::remove_dir_all(&marker_dir);
    });
    let marker = format!("{marker_dir}/hot-restart");
    std::env::set_var(VEER_HOT_RESTART_MARKER_ENV, &marker);
    let source = crate::kernel_plugin_xdp_linux::new_kernel_xdp_plugin_pipeline_runtime(None);
    source.state.lock().loaded = vec![test_ref(vec![contract("kept", PLUGIN_OBJECT_MAP_PRESERVE, 1)])];
    let ordered = crate::kernel_runtime_chain_linux::OrderedKernelRuleRuntime {
        xdp_plugins: Some(Arc::new(source)),
        ..crate::kernel_runtime_chain_linux::OrderedKernelRuleRuntime::with_entries(Vec::new())
    };
    let disabled = crate::plugin_dataplane::DisabledPluginDataplaneRuntime;
    hand_off_plugin_state_maps_for_hot_restart(Some(&ordered), Some(&disabled)).expect("hand off without a hot restart");
    assert!(!kernel_hot_restart_engine_dir(PLUGIN_MAP_HANDOFF_ENGINE).exists(), "pins written without a hot restart");
    std::fs::write(&marker, b"1").unwrap();
    hand_off_plugin_state_maps_for_hot_restart(Some(&ordered), Some(&disabled)).expect("hand off for a hot restart");
    assert!(kernel_hot_restart_engine_dir(PLUGIN_MAP_HANDOFF_ENGINE).join(test_pin("kept")).exists(), "map not pinned for a hot restart");
    std::env::remove_var(VEER_HOT_RESTART_MARKER_ENV);
}

// The pin name and metadata shape Go reads (the format both daemons share).
#[test]
fn plugin_map_handoff_metadata_encodes_like_go() {
    let meta = PluginMapHandoffMetadata {
        format_version: 1,
        owner_pid: 42,
        owner_start_ticks: 0,
        objects: vec![PluginMapHandoffObject {
            plugin_id: "firewall".into(),
            plugin_version: String::new(),
            object_id: "firewall".into(),
            object_sha256: String::new(),
            state_maps: vec![contract("kept", PLUGIN_OBJECT_MAP_PRESERVE, 1)].into(),
            idle_maps: Vec::new(),
            maps: vec![PluginMapHandoffMap {
                name: "kept".into(),
                pin: test_pin("kept"),
                descriptor: KernelHotRestartMapDescriptor { r#type: 1, key_size: 4, value_size: 4, max_entries: 16, flags: 0 },
            }]
            .into(),
        }]
        .into(),
    };
    assert_eq!(
        json::marshal_string(&meta).unwrap(),
        format!(
            r#"{{"format_version":1,"owner_pid":42,"objects":[{{"plugin_id":"firewall","object_id":"firewall","state_maps":[{{"name":"kept","policy":"preserve","schema_version":1}}],"maps":[{{"name":"kept","pin":"{}","descriptor":{{"Type":1,"KeySize":4,"ValueSize":4,"MaxEntries":16,"Flags":0}}}}]}}]}}"#,
            test_pin("kept")
        )
    );
}

/// An empty collection spec (the embedded object with its maps and
/// programs removed; the spec has no public constructor).
fn empty_spec() -> CollectionSpec {
    let mut spec = CollectionSpec::from_bytes(&crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT.get()).expect("parse the embedded tc object");
    spec.maps.clear();
    spec.programs.clear();
    spec
}
