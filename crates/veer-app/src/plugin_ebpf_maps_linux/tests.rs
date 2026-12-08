//! plugin_ebpf_maps_linux_test.go: transactions, scans and ring reads over
//! real kernel maps (`root_*`, `#[ignore]`d; run on the test box inside the
//! wrapper).

use std::sync::Arc;

use veer_ebpf::spec::{MapSection, MapSpec};
use veer_ebpf::{Collection, PinType};

use super::*;

/// Go `newPluginMapAPITestMap`.
fn new_map(name: &str, map_type: MapType, key_size: u32, value_size: u32, max_entries: u32) -> Map {
    let _ = veer_ebpf::features::remove_memlock();
    Map::new(&MapSpec { name: name.into(), map_type, key_size, value_size, max_entries, flags: 0, pinning: PinType::NONE, contents: None, section: MapSection::Maps })
        .expect("create map")
}

fn refs(plugin_id: &str, object_id: &str, maps: Vec<(&str, Map)>) -> Vec<LoadedPluginObjectRef> {
    let mut coll = Collection::default();
    for (name, m) in maps {
        coll.maps.insert(name.to_string(), m);
    }
    vec![LoadedPluginObjectRef { plugin_id: plugin_id.into(), object_id: object_id.into(), coll: Some(Arc::new(coll)), ..Default::default() }]
}

fn u32le(value: u32) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

fn u64le(value: u64) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

fn put(object: &str, map_name: &str, key: Vec<u8>, value: Vec<u8>) -> PluginEBPFMapMutation {
    PluginEBPFMapMutation { operation: PLUGIN_EBPF_MAP_MUTATION_PUT.into(), object_id: object.into(), map_name: map_name.into(), key, value }
}

fn map<'a>(refs: &'a [LoadedPluginObjectRef], name: &str) -> &'a Map {
    refs[0].map(name).unwrap()
}

fn value(m: &Map, key: &[u8]) -> Option<Vec<u8>> {
    m.lookup_bytes(key).unwrap()
}

// TestPluginMapTransactionLinuxCommitsGenerationSelector.
#[test]
#[ignore = "needs root (creates kernel maps)"]
fn root_plugin_map_transaction_commits_generation_selector() {
    let refs = refs(
        "tx_plugin",
        "dataplane",
        vec![("config", new_map("veer_plugin_tx_config", MapType::HASH, 4, 8, 4)), ("selector", new_map("veer_plugin_tx_selector", MapType::ARRAY, 4, 4, 1))],
    );
    map(&refs, "config").put_raw(&u32le(1), &u64le(10)).unwrap();
    let request = PluginEBPFMapTransactionRequest {
        operations: vec![put("dataplane", "config", u32le(1), u64le(20)), put("dataplane", "config", u32le(2), u64le(30))],
        commit: Some(put("dataplane", "selector", u32le(0), u32le(1))),
    };
    transact_plugin_maps_in_refs(&refs, "tx_plugin", &request).unwrap();
    assert_eq!(value(map(&refs, "config"), &u32le(1)), Some(u64le(20)));
    assert_eq!(value(map(&refs, "config"), &u32le(2)), Some(u64le(30)));
    assert_eq!(value(map(&refs, "selector"), &u32le(0)), Some(u32le(1)));
}

// TestPluginMapTransactionLinuxRollsBackMutationFailure.
#[test]
#[ignore = "needs root (creates kernel maps)"]
fn root_plugin_map_transaction_rolls_back_mutation_failure() {
    let refs = refs("tx_plugin", "dataplane", vec![("config", new_map("veer_plugin_tx_full", MapType::HASH, 4, 8, 1))]);
    map(&refs, "config").put_raw(&u32le(1), &u64le(10)).unwrap();
    let request = PluginEBPFMapTransactionRequest {
        operations: vec![put("dataplane", "config", u32le(1), u64le(20)), put("dataplane", "config", u32le(2), u64le(30))],
        commit: None,
    };
    let err = transact_plugin_maps_in_refs(&refs, "tx_plugin", &request).unwrap_err();
    assert!(format!("{err:#}").contains("operation 1 failed"), "err = {err:#}");
    assert_eq!(value(map(&refs, "config"), &u32le(1)), Some(u64le(10)));
    assert_eq!(value(map(&refs, "config"), &u32le(2)), None);
}

// TestPluginMapTransactionLinuxRollsBackFailedCommit.
#[test]
#[ignore = "needs root (creates kernel maps)"]
fn root_plugin_map_transaction_rolls_back_failed_commit() {
    let refs = refs(
        "tx_plugin",
        "dataplane",
        vec![("config", new_map("veer_plugin_tx_data", MapType::HASH, 4, 8, 2)), ("selector", new_map("veer_plugin_tx_commit", MapType::HASH, 4, 4, 1))],
    );
    map(&refs, "config").put_raw(&u32le(1), &u64le(10)).unwrap();
    map(&refs, "selector").put_raw(&u32le(0), &u32le(0)).unwrap();
    let request = PluginEBPFMapTransactionRequest {
        operations: vec![put("dataplane", "config", u32le(1), u64le(20))],
        commit: Some(put("dataplane", "selector", u32le(1), u32le(1))),
    };
    let err = transact_plugin_maps_in_refs(&refs, "tx_plugin", &request).unwrap_err();
    assert!(format!("{err:#}").contains("operation 1 failed"), "err = {err:#}");
    assert_eq!(value(map(&refs, "config"), &u32le(1)), Some(u64le(10)));
    assert_eq!(value(map(&refs, "selector"), &u32le(0)), Some(u32le(0)));
    assert_eq!(value(map(&refs, "selector"), &u32le(1)), None);
}

// TestPluginMapTransactionLinuxRejectsAliasedDuplicateSlot.
#[test]
#[ignore = "needs root (creates kernel maps)"]
fn root_plugin_map_transaction_rejects_aliased_duplicate_slot() {
    let refs = refs("tx_plugin", "dataplane", vec![("config", new_map("veer_plugin_tx_alias", MapType::HASH, 4, 8, 2))]);
    map(&refs, "config").put_raw(&u32le(1), &u64le(10)).unwrap();
    let request = PluginEBPFMapTransactionRequest {
        operations: vec![put("", "config", u32le(1), u64le(20)), put("dataplane", "config", u32le(1), u64le(30))],
        commit: None,
    };
    let err = transact_plugin_maps_in_refs(&refs, "tx_plugin", &request).unwrap_err();
    assert!(format!("{err:#}").contains("duplicate slot"), "err = {err:#}");
    assert_eq!(value(map(&refs, "config"), &u32le(1)), Some(u64le(10)));
}

// TestPluginMapScanLinuxPaginatesKernelMap.
#[test]
#[ignore = "needs root (creates kernel maps)"]
fn root_plugin_map_scan_paginates_kernel_map() {
    let refs = refs("scan_plugin", "stats", vec![("stats", new_map("veer_plugin_scan_test", MapType::HASH, 4, 8, 8))]);
    for (key, v) in [(1u32, 101u64), (2, 102), (3, 103)] {
        map(&refs, "stats").put_raw(&u32le(key), &u64le(v)).unwrap();
    }
    let mut request = PluginEBPFMapScanRequest { cursor: Vec::new(), limit: 2, max_bytes: 128 };
    let first = scan_plugin_map_in_refs(&refs, "scan_plugin", "stats", "stats", &request).unwrap();
    assert!(first.entries.len() == 2 && !first.done && first.cursor.len() == 4, "first page = {first:?}");
    request.cursor = first.cursor.clone();
    let second = scan_plugin_map_in_refs(&refs, "scan_plugin", "stats", "stats", &request).unwrap();
    assert!(second.entries.len() == 1 && second.done && second.cursor.is_empty(), "second page = {second:?}");
    let seen: HashSet<Vec<u8>> = first.entries.iter().chain(&second.entries).map(|entry| entry.key.clone()).collect();
    assert_eq!(seen.len(), 3);
    assert!(first.entries.iter().chain(&second.entries).all(|entry| entry.value.len() == 8));
}

// TestPluginRingReadLinuxTimesOutWithoutRecords.
#[test]
#[ignore = "needs root (creates kernel maps)"]
fn root_plugin_ring_read_times_out_without_records() {
    let m = new_map("veer_plugin_ring_test", MapType::RING_BUF, 0, 0, 4096);
    let result = read_plugin_ring_buffer(&m, "events", &PluginEBPFRingReadRequest { max_records: 4, max_bytes: 4096, timeout_ms: 10, wake: None }).unwrap();
    assert!(result.timed_out && result.records.is_empty() && result.bytes == 0, "result = {result:?}");
}

// A subscription read waits for records or its stop latch, not the timeout.
#[test]
#[ignore = "needs root (creates kernel maps)"]
fn root_plugin_ring_read_wakes_on_stop() {
    let m = new_map("veer_plugin_ring_wake", MapType::RING_BUF, 0, 0, 4096);
    let stop = Arc::new(crate::procmgr::Latch::new());
    let request = PluginEBPFRingReadRequest { max_records: 4, max_bytes: 4096, timeout_ms: 15_000, wake: Some(stop.clone()) };
    let closer = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            stop.close();
        })
    };
    let started = std::time::Instant::now();
    let result = read_plugin_ring_buffer(&m, "events", &request).unwrap();
    closer.join().unwrap();
    assert!(result.timed_out && result.records.is_empty(), "result = {result:?}");
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "stop did not wake the read: {:?}", started.elapsed());
    // A closed latch ends the next read at once.
    let started = std::time::Instant::now();
    let result = read_plugin_ring_buffer(&m, "events", &request).unwrap();
    assert!(result.timed_out && started.elapsed() < std::time::Duration::from_secs(1), "closed latch read took {:?}", started.elapsed());
}

// TestPluginRingReadLinuxRejectsNonRingMap.
#[test]
#[ignore = "needs root (creates kernel maps)"]
fn root_plugin_ring_read_rejects_non_ring_map() {
    let m = new_map("veer_plugin_not_ring", MapType::HASH, 4, 8, 1);
    assert!(read_plugin_ring_buffer(&m, "events", &PluginEBPFRingReadRequest { max_records: 1, max_bytes: 64, timeout_ms: 1, wake: None }).is_err());
}

// TestPluginMapTransactionLinuxRejectsLRUBeforeMutation.
#[test]
#[ignore = "needs root (creates kernel maps)"]
fn root_plugin_map_transaction_rejects_lru_before_mutation() {
    for kind in [MapType::LRU_HASH, MapType::LRU_CPU_HASH] {
        let lru = new_map("", kind, 4, 8, 1);
        if kind == MapType::LRU_CPU_HASH {
            let cpus = veer_ebpf::features::possible_cpu().unwrap();
            lru.put_per_cpu_bytes(&u32le(1), &vec![u64le(17); cpus]).unwrap();
        } else {
            lru.put_raw(&u32le(1), &u64le(17)).unwrap();
        }
        let ordinary = new_map("", MapType::HASH, 4, 8, 1);
        ordinary.put_raw(&u32le(1), &u64le(17)).unwrap();
        let refs = refs("lru", "obj", vec![("ordinary", ordinary), ("lru", lru)]);
        let request = PluginEBPFMapTransactionRequest { operations: vec![put("obj", "ordinary", u32le(1), u64le(99)), put("obj", "lru", u32le(2), u64le(99))], commit: None };
        let err = transact_plugin_maps_in_refs(&refs, "lru", &request).unwrap_err();
        assert!(format!("{err:#}").contains("does not support transactional raw values"), "{kind}: err = {err:#}");
        assert_eq!(value(map(&refs, "ordinary"), &u32le(1)), Some(u64le(17)), "{kind}: ordinary map changed");
        let lru = map(&refs, "lru");
        if kind == MapType::LRU_CPU_HASH {
            let cpus = veer_ebpf::features::possible_cpu().unwrap();
            assert_eq!(get_plugin_map_value_raw_per_cpu(lru, &u32le(1), cpus), vec![u64le(17); cpus], "{kind}: lru values changed");
        } else {
            assert_eq!(value(lru, &u32le(1)), Some(u64le(17)), "{kind}: lru value changed");
        }
        assert_eq!(lru.next_key_bytes(Some(&u32le(1))).unwrap(), None, "{kind}: lru gained a key");
    }
}

fn get_plugin_map_value_raw_per_cpu(m: &Map, key: &[u8], cpus: usize) -> Vec<Vec<u8>> {
    let raw = m.lookup_bytes(key).unwrap().unwrap();
    let stride = (m.value_size() as usize + 7) & !7;
    (0..cpus).map(|cpu| raw[cpu * stride..cpu * stride + m.value_size() as usize].to_vec()).collect()
}

// The not-loaded errors and the checks before any kernel call.
#[test]
fn find_plugin_loaded_map_reports_not_loaded_targets() {
    let refs: Vec<LoadedPluginObjectRef> = Vec::new();
    let err = find_plugin_loaded_map(&refs, " Plugin ", "Obj", "m").unwrap_err();
    assert!(crate::plugin_runtime_update::is_plugin_runtime_target_not_loaded(&err));
    assert_eq!(format!("{err:#}"), "plugin runtime target is not loaded: plugin plugin object obj map m");
    let err = find_plugin_loaded_map(&refs, "", "o", "m").unwrap_err();
    assert_eq!(format!("{err:#}"), "plugin runtime target is not loaded");
    let empty = PluginEBPFMapTransactionRequest::default();
    assert_eq!(
        format!("{:#}", transact_plugin_maps_in_refs(&refs, "p", &empty).unwrap_err()),
        "map transaction operation count must be between 1 and 256"
    );
    let bad_commit = PluginEBPFMapTransactionRequest {
        operations: vec![put("o", "m", u32le(1), u64le(1))],
        commit: Some(PluginEBPFMapMutation { operation: PLUGIN_EBPF_MAP_MUTATION_DELETE.into(), ..Default::default() }),
    };
    assert_eq!(format!("{:#}", transact_plugin_maps_in_refs(&refs, "p", &bad_commit).unwrap_err()), "map transaction commit must be a put operation");
    assert!(plugin_map_supports_transaction(MapType::LPM_TRIE) && !plugin_map_supports_transaction(MapType::LRU_HASH));
}
