//! plugin_dataplane_reconcile_linux_test.go: the direct TC updates on real
//! links (TestPluginDirectTCIncrementalReconcile) and the retirement that
//! keeps what it could not remove (TestPluginDirectTCCleanupRetainsFailures).
//! `root_*` tests are `#[ignore]`d: run them on the test box inside the
//! wrapper of docs/riir/CONVENTIONS.md section 6 (the first needs clang).
//!
//! Go built its test collection from a `CollectionSpec` literal; veer-ebpf
//! builds specs only from ELF, so the Rust test compiles the same object
//! (a one-entry array map and two programs that return 0) with clang.
// RIIR-NEEDS(veer-ebpf): a CollectionSpec built from map and program specs
// (Go's literal) would spare this test clang.

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use anyhow::anyhow;
use veer_ebpf::netlink::{self as tcnl, BpfFilter};
use veer_ebpf::{Collection, CollectionSpec, Map, MapSpec, MapType, PinType};

use super::*;
use crate::dataplane_perf_test_support::{compile_bpf_object_from_source, run_dataplane_perf_cmd};
use crate::db::test_support::TempDir;
use crate::model::{LoadedPlugin, PluginManifest};
use crate::plugin_dataplane_linux::{assign_plugin_tc_filter_ids, plugin_tc_filter_exists, PluginProgramHandle};

/// Go's spec: map `counts` (array, 4/8/1) and the programs `observe`
/// (tc/ingress) and `alternate` (tc/alternate), each `r0 = 0; exit`.
const RECONCILE_TEST_SOURCE: &str = r#"
#define SEC(name) __attribute__((section(name), used))
struct bpf_map_def { unsigned int type, key_size, value_size, max_entries, map_flags; };
struct bpf_map_def SEC("maps") counts = {2, 4, 8, 1, 0};
struct __sk_buff;
SEC("tc/ingress") int observe(struct __sk_buff *skb) { return 0; }
SEC("tc/alternate") int alternate(struct __sk_buff *skb) { return 0; }
char _license[] SEC("license") = "GPL";
"#;

/// A dummy link deleted when dropped (Go's `newLink` and its cleanup).
struct DummyLink {
    name: String,
    index: i64,
}

impl Drop for DummyLink {
    fn drop(&mut self) {
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.name]);
    }
}

fn new_link(suffix: i32) -> DummyLink {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or_default();
    let name = format!("vpt{:x}{suffix}", nanos & 0xffffff);
    let ok = |args: &[&str]| {
        let output = std::process::Command::new("ip").args(args).output().expect("run ip");
        assert!(output.status.success(), "ip {}: {}", args.join(" "), String::from_utf8_lossy(&output.stderr));
    };
    ok(&["link", "add", &name, "type", "dummy"]);
    let mut link = DummyLink { index: 0, name };
    ok(&["link", "set", &link.name, "up"]);
    link.index = veer_sys::netlink::link_by_name(&link.name).unwrap_or_else(|err| panic!("{}: {err:#}", link.name)).attrs().index as i64;
    link
}

/// The runtime state closed when dropped (Go's `t.Cleanup(rt.Close)`).
struct State(DirectTcState);

impl Drop for State {
    fn drop(&mut self) {
        let _ = self.0.cleanup_locked();
    }
}

// TestPluginDirectTCIncrementalReconcile: a reconcile repairs or replaces
// only the attachments it has to, keeps the maps of unchanged objects,
// rolls a failed replacement back, and keeps one plugin's failure from the
// others.
#[test]
#[ignore = "root: needs clang and dummy links in the wrapper's namespace"]
fn root_plugin_direct_tc_incremental_reconcile() {
    veer_ebpf::features::remove_memlock().expect("remove memlock");
    let dir = TempDir::new();
    let source = dir.0.join("reconcile.bpf.c");
    let object = dir.0.join("reconcile.o");
    std::fs::write(&source, RECONCILE_TEST_SOURCE).expect("write the test source");
    if !compile_bpf_object_from_source(&source, &object) {
        return;
    }
    let first = new_link(1);
    let second = new_link(2);
    let mut rt = State(DirectTcState::default());
    let new_plugin = |rt: &mut State, id: &str| -> PluginDataplaneDesiredPlugin {
        let spec = CollectionSpec::from_file(&object.to_string_lossy()).unwrap_or_else(|err| panic!("load the test spec: {err}"));
        let coll = Collection::new(&spec).unwrap_or_else(|err| panic!("load the test collection: {err}"));
        rt.0.loaded.insert(
            id.to_string(),
            LoadedPluginDataplane {
                objects: vec![LoadedPluginObjectRef {
                    plugin_id: id.into(),
                    object_id: "observer".into(),
                    object_sha256: id.into(),
                    coll: Some(Arc::new(coll)),
                    spec: Some(Arc::new(spec)),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        let mut plugin = LoadedPlugin::default();
        plugin.set_manifest(PluginManifest { id: id.into(), ..Default::default() });
        PluginDataplaneDesiredPlugin {
            plugin,
            attachments: vec![PluginTCAttachPlan {
                plugin_id: id.into(),
                hook_id: "observe".into(),
                object_id: "observer".into(),
                object_path: format!("{id}.o"),
                object_sha256: id.into(),
                program_ref: "observe".into(),
                program_section: "tc/ingress".into(),
                interface: first.name.clone(),
                if_index: first.index,
                attach: "ingress".into(),
                mode: "observe".into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    };
    let mut a = new_plugin(&mut rt, "a");
    let b = new_plugin(&mut rt, "b");
    let reconcile = |rt: &mut State, items: &[&PluginDataplaneDesiredPlugin]| -> PluginRuntimeSnapshot {
        let mut items: Vec<PluginDataplaneDesiredPlugin> = items.iter().map(|item| (*item).clone()).collect();
        assign_plugin_tc_filter_ids(&mut items).unwrap_or_else(|err| panic!("assignPluginTCFilterIDs: {err:#}"));
        rt.0.reconcile_direct_tc_plans(items, BTreeMap::new())
    };
    let error = |snapshot: &PluginRuntimeSnapshot, id: &str| snapshot.state_for(id).map(|state| state.error).unwrap_or_default();
    let assert_healthy = |rt: &State, snapshot: &PluginRuntimeSnapshot, stage: &str| {
        for (id, state) in snapshot.plugins.iter().flatten() {
            assert!(state.error.is_empty(), "{stage}: {id}: {}", state.error);
        }
        assert!(rt.0.loaded_attachments_healthy_locked(), "{stage}: TC attachment not healthy");
    };
    let filter = |rt: &State, id: &str| -> Arc<BpfFilter> { rt.0.loaded[id].filters[0].clone() };

    let snapshot = reconcile(&mut rt, &[&a, &b]);
    assert_healthy(&rt, &snapshot, "first reconcile");
    let old_a = filter(&rt, "a");
    let mut old_b = filter(&rt, "b");
    let counts_of = |rt: &State| -> Option<u32> { rt.0.loaded["a"].objects[0].map("counts").and_then(|m| m.id().ok()) };
    let counts_id = counts_of(&rt).expect("the counts map");
    rt.0.loaded["a"].objects[0].map("counts").unwrap().put(&0u32, &73u64).expect("put counts");
    let assert_state = |rt: &State, stage: &str| {
        assert_eq!(counts_of(rt), Some(counts_id), "{stage}: unmodified map was replaced");
        let value: u64 = rt.0.loaded["a"].objects[0].map("counts").unwrap().lookup(&0u32).unwrap_or_else(|err| panic!("{stage}: lookup counts: {err}"));
        assert_eq!(value, 73, "{stage}: map state");
    };

    // missing_filter_only_repairs_affected_attachment
    tcnl::filter_del(&old_b).expect("delete b's filter");
    let snapshot = reconcile(&mut rt, &[&a, &b]);
    assert_healthy(&rt, &snapshot, "missing filter");
    assert!(Arc::ptr_eq(&filter(&rt, "a"), &old_a) && filter(&rt, "b").id == old_b.id, "missing filter: unrelated filter or program replaced");
    assert_state(&rt, "missing filter");

    // interface_change_preserves_other_plugin_and_maps
    old_b = filter(&rt, "b");
    a.attachments[0].interface = second.name.clone();
    a.attachments[0].if_index = second.index;
    let snapshot = reconcile(&mut rt, &[&a, &b]);
    assert_healthy(&rt, &snapshot, "interface change");
    assert!(!plugin_tc_filter_exists(&old_a) && Arc::ptr_eq(&filter(&rt, "b"), &old_b), "interface move affected unrelated filter or retained old attachment");
    assert_eq!(filter(&rt, "a").id, old_a.id, "interface move reloaded program");
    assert_state(&rt, "interface change");

    // replacement_rollback_restores_old_program
    {
        let old = filter(&rt, "a");
        let plan = rt.0.loaded["a"].plans[0].clone();
        let coll = rt.0.loaded["a"].objects[0].coll.clone().expect("a's collection");
        let candidate = Arc::new(new_plugin_tc_filter(&plan, &PluginProgramHandle { coll, name: "alternate".into() }));
        install_plugin_tc_filter(&plan, &candidate).unwrap_or_else(|err| panic!("install the candidate: {err:#}"));
        let mut update = PluginDirectTCUpdate { previous: [(plugin_tc_filter_slot(&old), old.clone())].into_iter().collect(), installed: vec![candidate.clone()], ..Default::default() };
        update.rollback().unwrap_or_else(|err| panic!("rollback: {err:#}"));
        assert!(plugin_tc_filter_exists(&old) && !plugin_tc_filter_exists(&candidate), "rollback did not restore original program");
        assert_state(&rt, "rollback");
    }

    // attach_failure_isolated_to_failed_plugin
    {
        let mut changed_a = a.clone();
        changed_a.attachments[0].program_ref = "alternate".into();
        changed_a.attachments[0].program_section = "tc/alternate".into();
        let mut bad_b = b.clone();
        bad_b.attachments[0].if_index = 1 << 30;
        let before_a = filter(&rt, "a").id;
        let snapshot = reconcile(&mut rt, &[&changed_a, &bad_b]);
        assert!(error(&snapshot, "a").is_empty() && filter(&rt, "a").id != before_a, "failed plugin prevented healthy program update: {}", error(&snapshot, "a"));
        assert!(!error(&snapshot, "b").is_empty(), "attachment failure hidden");
        assert!(plugin_tc_filter_exists(&filter(&rt, "a")) && plugin_tc_filter_exists(&old_b), "failed candidate removed live filters");
        let filters = crate::plugin_dataplane_linux::plugin_tc_filter_list(second.index as i32, tcnl::HANDLE_MIN_INGRESS);
        assert!(filters.as_ref().is_ok_and(|filters| filters.len() == 1), "rollback left extra filters: {:?}", filters.map(|filters| filters.len()));
        let snapshot = reconcile(&mut rt, &[&a, &b]);
        assert_healthy(&rt, &snapshot, "attach failure repaired");
        assert_state(&rt, "attach failure");
    }

    // prepare_failure_does_not_block_other_plugin_repair
    let mut bad = a.clone();
    bad.attachments[0].object_sha256 = "changed".into();
    bad.attachments[0].object_path = "/nonexistent/veer-plugin-audit.o".into();
    {
        old_b = filter(&rt, "b");
        tcnl::filter_del(&old_b).expect("delete b's filter");
        let snapshot = reconcile(&mut rt, &[&bad, &b]);
        assert!(
            !error(&snapshot, "a").is_empty() && error(&snapshot, "b").is_empty() && plugin_tc_filter_exists(&filter(&rt, "b")),
            "unrelated failed prepare blocked filter repair"
        );
        old_b = filter(&rt, "b");
        assert_state(&rt, "prepare failure repair");
    }

    // prepare_failure_preserves_live_runtime_and_allows_removal
    let snapshot = reconcile(&mut rt, &[&bad, &b]);
    assert!(!error(&snapshot, "a").is_empty() && plugin_tc_filter_exists(&old_b), "prepare failure changed live runtime");
    assert_state(&rt, "prepare failure");
    let snapshot = reconcile(&mut rt, &[&bad]);
    assert!(!error(&snapshot, "a").is_empty() && !plugin_tc_filter_exists(&old_b), "unrelated load failure prevented explicit plugin removal");
    assert_state(&rt, "removal");
    let snapshot = reconcile(&mut rt, &[&a]);
    assert_healthy(&rt, &snapshot, "final reconcile");
}

fn state_map() -> Map {
    let _ = veer_ebpf::features::remove_memlock();
    Map::new(&MapSpec {
        name: String::new(),
        map_type: MapType::HASH,
        key_size: 4,
        value_size: 8,
        max_entries: 1,
        flags: 0,
        pinning: PinType::NONE,
        contents: None,
        section: veer_ebpf::spec::MapSection::Maps,
    })
    .expect("create eBPF map")
}

// TestPluginDirectTCCleanupRetainsFailures: a filter whose removal fails
// keeps its generation, and the maps its objects hold, for the retry; the
// generations that went away release theirs. Go checked the map
// descriptors; here a collection is released when nothing holds it any
// more (its maps close with it).
#[test]
#[ignore = "root: creates kernel maps"]
fn root_plugin_direct_tc_cleanup_retains_failures() {
    let collection = || {
        let mut coll = Collection::default();
        coll.maps.insert("state".into(), state_map());
        Arc::new(coll)
    };
    let (shared, unrelated) = (collection(), collection());
    let (shared_weak, unrelated_weak): (Weak<Collection>, Weak<Collection>) = (Arc::downgrade(&shared), Arc::downgrade(&unrelated));
    let bad = Arc::new(BpfFilter { link_index: 1, handle: 1, ..Default::default() });
    let good = Arc::new(BpfFilter { link_index: 2, handle: 2, ..Default::default() });
    let generation = |filter: &Arc<BpfFilter>, coll: Arc<Collection>| LoadedPluginDataplane {
        filters: vec![filter.clone()],
        objects: vec![LoadedPluginObjectRef { coll: Some(coll), ..Default::default() }],
        ..Default::default()
    };
    let old = BTreeMap::from([("bad".to_string(), generation(&bad, shared)), ("good".to_string(), generation(&good, unrelated))]);
    let mut calls = 0;
    let (remaining, result) = retire_plugin_tc_generation_with_remove(&old, None, &mut |filter| {
        calls += 1;
        if filter.link_index == bad.link_index {
            Err(anyhow!("injected detach failure"))
        } else {
            Ok(())
        }
    });
    drop(old);
    assert!(
        result.is_err() && calls == 2 && remaining.len() == 1 && remaining.get("bad").is_some_and(|left| Arc::ptr_eq(&left.filters[0], &bad)),
        "cleanup tracking lost: {remaining:?} {result:?}"
    );
    assert!(shared_weak.upgrade().is_some(), "failed attachment lost its map FD");
    assert!(unrelated_weak.upgrade().is_none(), "unrelated successful cleanup leaked its map FD");

    let (left, result) = retire_plugin_tc_generation_with_remove(&remaining, None, &mut |_| Ok(()));
    drop(remaining);
    assert!(result.is_ok() && left.is_empty() && shared_weak.upgrade().is_none(), "retry did not release failed generation");
}
