//! The descriptor pass on Linux: object names, a pass over the test
//! process, and (root, `#[ignore]`d) the view of a loaded TC runtime.

use super::*;

#[test]
fn object_names_stop_at_the_first_nul() {
    assert_eq!(object_name(b"flows_v4\0\0\0\0\0\0\0\0"), "flows_v4");
    assert_eq!(object_name(b"0123456789abcdef"), "0123456789abcdef");
    assert_eq!(object_name(&[0; 16]), "");
}

// Without root the test process has no BPF objects; the pass still counts
// its descriptors and fails nothing.
#[test]
fn a_pass_over_the_test_process_does_not_fail() {
    let view = collect_kernel_memory(None);
    assert!(view.scanned_fds > 0, "{view:?}");
    let mut ids: Vec<u32> = view.maps.iter().map(|map| map.id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), view.maps.len(), "each map once: {view:?}");
}

// A TC runtime of the test process with one IPv4 rule on the forwarding
// topology of the plugin pipeline tests: its maps are listed once each with
// the tc owner and non-zero bytes, flows_v4 among the largest, and its
// programs have translated and machine code bytes. Prints the cost of one
// pass. Run it on the test box inside the wrapper of
// docs/riir/CONVENTIONS.md section 6 (`--test-threads=1`).
#[test]
#[ignore = "root: loads a TC runtime on the wrapper's forwarding topology"]
fn root_kernel_memory_lists_the_tc_engine_objects() {
    use crate::dataplane::RULE_ENGINE_KERNEL;
    use crate::dataplane_perf_test_support::*;
    use crate::kernel_dualstack_maps_linux::KERNEL_FLOWS_MAP_NAME_V4;
    use crate::kernel_runtime::KERNEL_ENGINE_TC;
    use crate::model::{Config, Rule};

    let t = setup_dataplane_perf_topology();
    seed_dataplane_perf_neighbors(&t);
    let rt = Tc::new(&Config::default());
    let rule = Rule {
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
    };
    let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    let result = results.get(&rule.id).cloned().unwrap_or_default();
    assert!(result.running && result.engine == KERNEL_ENGINE_TC, "rule 1 = {result:?}, want running tc");

    let engine: &dyn KernelRuleRuntime = &rt.0;
    let view = collect_kernel_memory(Some(engine));

    let mut ids: Vec<u32> = view.maps.iter().map(|map| map.id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), view.maps.len(), "each map id once");
    let coll = rt.coll();
    for (name, map) in &coll.maps {
        let id = map.id().unwrap_or_else(|err| panic!("id of tc map {name}: {err:#}"));
        let listed = view.maps.iter().find(|item| item.id == id).unwrap_or_else(|| panic!("tc map {name} (id {id}) is not listed"));
        assert_eq!(listed.owner, KERNEL_ENGINE_TC, "owner of {name}: {listed:?}");
        // Where the kernel reports usage (6.4 on), an LPM trie takes
        // nothing while it is empty.
        assert!(listed.bytes > 0 || listed.map_type == "LPMTrie", "bytes of {name}: {listed:?}");
        assert_eq!(listed.max_entries, map.max_entries(), "{name}");
    }
    let largest: Vec<&str> = view.maps.iter().take(5).map(|map| map.name.as_str()).collect();
    assert!(largest.contains(&KERNEL_FLOWS_MAP_NAME_V4), "the largest maps {largest:?} lack {KERNEL_FLOWS_MAP_NAME_V4}");
    assert!(view.program_count > 0 && view.program_translated_bytes > 0 && view.program_jited_bytes > 0, "programs: {view:?}");
    assert_eq!(view.map_bytes, view.maps.iter().map(|map| map.bytes).sum::<u64>());
    assert_eq!(view.total_bytes, view.map_bytes + view.program_bytes);
    assert!(view.accuracy == "usage" || view.accuracy == "footprint", "{}", view.accuracy);
    assert!(view.cpu.is_some(), "kernel.bpf_stats_enabled is readable");

    // The cost of one pass, as the API pays it every 5 s at most.
    let passes = 20;
    let mut times: Vec<std::time::Duration> = (0..passes)
        .map(|_| {
            let start = std::time::Instant::now();
            let _ = collect_kernel_memory(Some(engine));
            start.elapsed()
        })
        .collect();
    times.sort_unstable();
    eprintln!(
        "kernel memory: {} fds scanned, {} maps ({} bytes), {} programs ({} translated + {} machine code bytes), accuracy {}; one pass median {:?}, max {:?}",
        view.scanned_fds,
        view.map_count,
        view.map_bytes,
        view.program_count,
        view.program_translated_bytes,
        view.program_jited_bytes,
        view.accuracy,
        times[passes / 2],
        times[passes - 1]
    );
}
