//! The fdinfo parser, the view built from descriptors, the accuracy by
//! kernel version, the CPU block, the 5 s reuse and the API handler.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use veer_gocompat::json;

use super::*;
use crate::gohttp::{Request, ResponseWriter};
use crate::procmgr::ProcessManager;

// /proc/<pid>/fdinfo of a hash map on 5.10 (no map_extra yet).
const MAP_5_10: &str = "pos:\t0\nflags:\t02000002\nmnt_id:\t15\nmap_type:\t1\nkey_size:\t16\nvalue_size:\t64\nmax_entries:\t131072\nmap_flags:\t0x1\nmemlock:\t11542528\nmap_id:\t42\nfrozen:\t0\n";
// A program array on 6.12: map_extra, ino, and the owner program lines.
const MAP_6_12: &str = "pos:\t0\nflags:\t02000002\nmnt_id:\t16\nino:\t2071\nmap_type:\t3\nkey_size:\t4\nvalue_size:\t4\nmax_entries:\t33\nmap_flags:\t0x0\nmap_extra:\t0x0\nmemlock:\t584\nmap_id:\t77\nfrozen:\t0\nowner_prog_type:\t3\nowner_jited:\t1\n";
// A TC program on 5.10.
const PROG_5_10: &str = "pos:\t0\nflags:\t02000002\nmnt_id:\t15\nprog_type:\t3\nprog_jited:\t1\nprog_tag:\t9c5e4d7aa1b2c3d4\nmemlock:\t12288\nprog_id:\t310\nrun_time_ns:\t0\nrun_cnt:\t0\n";
// The same on 6.12, with run statistics counted (bpf_stats_enabled=1).
const PROG_6_12: &str = "pos:\t0\nflags:\t02000002\nmnt_id:\t16\nino:\t2072\nprog_type:\t3\nprog_jited:\t1\nprog_tag:\t9c5e4d7aa1b2c3d4\nmemlock:\t16384\nprog_id:\t311\nrun_time_ns:\t123456789\nrun_cnt:\t4242\nrecursion_misses:\t0\nverified_insns:\t5012\n";
// A BPF link on 5.10 (no memlock, but a prog_id).
const LINK_5_10: &str = "pos:\t0\nflags:\t02000000\nmnt_id:\t15\nlink_type:\tnetns\nlink_id:\t5\nprog_tag:\t9c5e4d7aa1b2c3d4\nprog_id:\t310\nnetns_ino:\t4026531992\nattach_type:\t17\n";
// A tcx link on 6.12.
const LINK_6_12: &str = "pos:\t0\nflags:\t02000000\nmnt_id:\t16\nino:\t2073\nlink_type:\ttcx\nlink_id:\t9\nprog_tag:\t9c5e4d7aa1b2c3d4\nprog_id:\t311\nifindex:\t4\nattach_type:\t46\n";
// A pipe.
const PIPE: &str = "pos:\t0\nflags:\t02000000\nmnt_id:\t14\nino:\t98765\n";

#[test]
fn fdinfo_of_maps_programs_and_links() {
    assert_eq!(
        parse_bpf_fdinfo(MAP_5_10),
        Some(BpfFdInfo::Map(BpfMapFdInfo { id: 42, map_type: 1, key_size: 16, value_size: 64, max_entries: 131072, memlock: 11542528 }))
    );
    assert_eq!(parse_bpf_fdinfo(MAP_6_12), Some(BpfFdInfo::Map(BpfMapFdInfo { id: 77, map_type: 3, key_size: 4, value_size: 4, max_entries: 33, memlock: 584 })));
    assert_eq!(parse_bpf_fdinfo(PROG_5_10), Some(BpfFdInfo::Program(BpfProgFdInfo { id: 310, prog_type: 3, memlock: 12288, run_time_ns: 0, run_cnt: 0 })));
    assert_eq!(
        parse_bpf_fdinfo(PROG_6_12),
        Some(BpfFdInfo::Program(BpfProgFdInfo { id: 311, prog_type: 3, memlock: 16384, run_time_ns: 123456789, run_cnt: 4242 }))
    );
    assert_eq!(parse_bpf_fdinfo(LINK_5_10), None, "a link names its program but is not one");
    assert_eq!(parse_bpf_fdinfo(LINK_6_12), None);
    assert_eq!(parse_bpf_fdinfo(PIPE), None);
    assert_eq!(parse_bpf_fdinfo(""), None);
    assert_eq!(parse_bpf_fdinfo("prog_type:\t3\nmemlock:\t4096\n"), None, "a program without an id");
    assert_eq!(parse_bpf_fdinfo("prog_id:\t3\n"), None, "a prog_id without memlock");
}

#[test]
fn accuracy_follows_the_kernel_version() {
    for (release, want) in [
        ("6.12.0-1-amd64", KERNEL_MEMORY_ACCURACY_USAGE),
        ("6.4.0", KERNEL_MEMORY_ACCURACY_USAGE),
        ("7.0.0-1019-azure", KERNEL_MEMORY_ACCURACY_USAGE),
        ("6.3.13-generic", KERNEL_MEMORY_ACCURACY_FOOTPRINT),
        ("5.15.0-25-generic", KERNEL_MEMORY_ACCURACY_FOOTPRINT),
        ("5.10.0-28-amd64", KERNEL_MEMORY_ACCURACY_FOOTPRINT),
        ("unknown-kernel", KERNEL_MEMORY_ACCURACY_FOOTPRINT),
        ("", KERNEL_MEMORY_ACCURACY_FOOTPRINT),
    ] {
        assert_eq!(kernel_memory_accuracy(release), want, "{release}");
    }
    assert_eq!(kernel_release_version("6.12.0-1-amd64"), Some((6, 12)));
    assert_eq!(kernel_release_version("5.15"), Some((5, 15)));
    assert_eq!(kernel_release_version("6"), None);
}

#[test]
fn jit_images_count_whole_pages() {
    assert_eq!(jited_bytes(0), 0);
    assert_eq!(jited_bytes(1), 4096);
    assert_eq!(jited_bytes(4096), 4096);
    assert_eq!(jited_bytes(4097), 8192);
}

fn sample(fd: i32, text: &str, name: &str, jited_len: u32) -> BpfFdSample {
    BpfFdSample { fd, info: parse_bpf_fdinfo(text), name: name.into(), jited_len }
}

fn samples() -> Vec<BpfFdSample> {
    vec![
        sample(10, MAP_6_12, "tc_prog_chain", 0),
        sample(11, MAP_5_10, "flows_v4", 0),
        // A second descriptor of flows_v4, the one the engine holds.
        sample(12, MAP_5_10, "flows_v4", 0),
        sample(13, PROG_5_10, "tc_entry", 1000),
        sample(14, PROG_6_12, "tc_main", 5000),
        // A second descriptor of tc_main.
        sample(15, PROG_6_12, "tc_main", 5000),
        // Something else seen on the way (closed during the pass).
        BpfFdSample { fd: 16, ..Default::default() },
    ]
}

fn context(release: &str, stats: Option<bool>) -> KernelMemoryContext {
    KernelMemoryContext {
        kernel_release: release.into(),
        owners: HashMap::from([(12, "tc".to_string()), (14, "tc".to_string())]),
        bpf_stats_enabled: stats,
        sampled_at_ns: 987_654_321,
        scanned_fds: 40,
    }
}

#[test]
fn the_view_counts_each_object_once_with_its_owner_and_the_totals() {
    let view = build_kernel_memory_response(&samples(), &context("6.12.0-1-amd64", Some(false)));
    assert_eq!(view.accuracy, "usage");
    assert_eq!(view.kernel_release, "6.12.0-1-amd64");
    assert_eq!(view.scanned_fds, 40);
    assert_eq!(view.map_count, 2);
    assert_eq!(view.map_bytes, 11542528 + 584);
    let maps: Vec<(&str, u32, &str, u64, &str)> = view.maps.iter().map(|m| (m.name.as_str(), m.id, m.map_type.as_str(), m.bytes, m.owner.as_str())).collect();
    assert_eq!(maps, vec![("flows_v4", 42, "Hash", 11542528, "tc"), ("tc_prog_chain", 77, "ProgramArray", 584, "")], "largest first, the owner of any descriptor");
    let flows = &view.maps[0];
    assert_eq!((flows.key_size, flows.value_size, flows.max_entries), (16, 64, 131072));
    assert_eq!(view.program_count, 2);
    assert_eq!(view.program_translated_bytes, 12288 + 16384);
    assert_eq!(view.program_jited_bytes, 4096 + 8192);
    assert_eq!(view.program_bytes, 12288 + 16384 + 4096 + 8192);
    assert_eq!(view.total_bytes, view.map_bytes + view.program_bytes);
}

#[test]
fn the_accuracy_on_an_older_kernel_is_footprint() {
    let view = build_kernel_memory_response(&samples(), &context("5.15.0-203-generic", None));
    assert_eq!(view.accuracy, "footprint");
}

#[test]
fn the_cpu_block_follows_the_kernel_statistic() {
    // Off: the flag and no numbers, even where the counters hold old values.
    let off = build_kernel_memory_response(&samples(), &context("6.12.0", Some(false)));
    assert_eq!(off.cpu, Some(KernelMemoryCpu::default()));
    let text = String::from_utf8(json::marshal(&off).unwrap()).unwrap();
    assert!(text.contains(r#""cpu":{"bpf_stats_enabled":false}"#), "{text}");

    // On: the sums over the programs, each once.
    let on = build_kernel_memory_response(&samples(), &context("6.12.0", Some(true)));
    assert_eq!(on.cpu, Some(KernelMemoryCpu { bpf_stats_enabled: true, run_time_ns: 123456789, run_count: 4242, sampled_at_ns: 987_654_321 }));

    // Unreadable (a kernel without the sysctl): no block.
    let unknown = build_kernel_memory_response(&samples(), &context("6.12.0", None));
    assert_eq!(unknown.cpu, None);
    let text = String::from_utf8(json::marshal(&unknown).unwrap()).unwrap();
    assert!(!text.contains("cpu"), "{text}");

    assert_eq!(parse_bpf_stats_enabled("0\n"), Some(false));
    assert_eq!(parse_bpf_stats_enabled("1\n"), Some(true));
    assert_eq!(parse_bpf_stats_enabled(""), None);
    assert_eq!(parse_bpf_stats_enabled("x"), None);
}

#[test]
fn no_data_serializes_as_an_empty_object() {
    let empty = build_kernel_memory_response(&[], &KernelMemoryContext::default());
    assert_eq!(String::from_utf8(json::marshal(&empty).unwrap()).unwrap(), "{}");
    assert_eq!(String::from_utf8(json::marshal(&KernelMemoryResponse::default()).unwrap()).unwrap(), "{}");
}

#[test]
fn the_response_shape() {
    let view = build_kernel_memory_response(&samples(), &context("6.12.0-1-amd64", Some(true)));
    let text = String::from_utf8(json::marshal(&view).unwrap()).unwrap();
    let want = concat!(
        r#"{"kernel_release":"6.12.0-1-amd64","accuracy":"usage","total_bytes":11584072,"map_count":2,"map_bytes":11543112,"#,
        r#""program_count":2,"program_bytes":40960,"program_translated_bytes":28672,"program_jited_bytes":12288,"scanned_fds":40,"#,
        r#""maps":[{"name":"flows_v4","id":42,"type":"Hash","key_size":16,"value_size":64,"max_entries":131072,"bytes":11542528,"owner":"tc"},"#,
        r#"{"name":"tc_prog_chain","id":77,"type":"ProgramArray","key_size":4,"value_size":4,"max_entries":33,"bytes":584}],"#,
        r#""cpu":{"bpf_stats_enabled":true,"run_time_ns":123456789,"run_count":4242,"sampled_at_ns":987654321}}"#
    );
    assert_eq!(text, want);
}

#[test]
fn a_view_is_reused_for_five_seconds() {
    let cache = KernelMemoryCache::default();
    let calls = Cell::new(0);
    let collect = || {
        calls.set(calls.get() + 1);
        KernelMemoryResponse { map_count: calls.get(), ..Default::default() }
    };
    let start = Instant::now();
    assert_eq!(cache.get_or_collect(start, collect).map_count, 1);
    assert_eq!(cache.get_or_collect(start + Duration::from_millis(4900), collect).map_count, 1, "reused");
    assert_eq!(calls.get(), 1);
    assert_eq!(cache.get_or_collect(start + KERNEL_MEMORY_SHARE_TTL, collect).map_count, 2, "taken again after 5 s");
    assert_eq!(cache.get_or_collect(start + Duration::from_millis(9900), collect).map_count, 2);
    assert_eq!(calls.get(), 2);
}

fn get_kernel_memory(pm: Option<&Arc<ProcessManager>>) -> ResponseWriter {
    let mut r = Request::new("GET", "/api/kernel/memory", Vec::new());
    let mut w = ResponseWriter::for_request(&r);
    crate::api::workers::handle_kernel_memory(&mut w, &mut r, pm);
    w
}

#[test]
fn the_handler_serves_the_shared_view() {
    let pm = Arc::new(ProcessManager::bare());
    let view = build_kernel_memory_response(&samples(), &context("6.12.0-1-amd64", Some(false)));
    // A view taken just now is what the handler serves, not a new scan.
    let held = view.clone();
    pm.kernel_memory.get_or_collect(Instant::now(), move || held);
    let w = get_kernel_memory(Some(&pm));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let body = w.body_string();
    assert_eq!(body.trim_end(), String::from_utf8(json::marshal(&view).unwrap()).unwrap());
    assert!(body.contains(r#""accuracy":"usage""#) && body.contains(r#""owner":"tc""#), "{body}");

    // Without a manager: an empty object.
    let w = get_kernel_memory(None);
    assert_eq!((w.code(), w.body_string().trim_end()), (200, "{}"));
}

#[cfg(not(target_os = "linux"))]
#[test]
fn hosts_without_ebpf_have_no_data() {
    let pm = Arc::new(ProcessManager::bare());
    assert_eq!(pm.snapshot_kernel_memory(), KernelMemoryResponse::default());
    assert_eq!(get_kernel_memory(Some(&pm)).body_string().trim_end(), "{}");
}
