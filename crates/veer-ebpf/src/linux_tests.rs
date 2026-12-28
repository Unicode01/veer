//! Kernel tests of the map, program, link, netlink, ring buffer, layout
//! copy and hot-restart code. They need root and a bpffs; the netlink and
//! link tests attach to `lo` and must run in a throwaway network namespace:
//!
//!   unshare --net sh -c 'ip link set lo up; ./veer_ebpf-*.test --ignored --test-threads 1'
//!
//! VEER_TEST_BPFFS names a bpffs directory for pins (default /sys/fs/bpf).

use std::collections::{BTreeMap, HashMap};

use crate::asm::{Instruction, OP_LD_IMM64, PSEUDO_MAP_FD};
use crate::capacity::MapCapacities;
use crate::collection::{Collection, CollectionOptions};
use crate::hotrestart::{self, names::*, PinnedSource};
use crate::layout_copy::LayoutCopy;
use crate::link::{self, Anchor, TcxOptions};
use crate::map::{Map, MapBatchCursor, UpdateFlags};
use crate::netlink::{self, BpfFilter, Qdisc};
use crate::program::Program;
use crate::ringbuf;
use crate::spec::{CollectionSpec, MapSection, MapSpec, ProgramSpec, BPF_F_NO_PREALLOC};
use crate::types::{AttachType, MapType, PinType, ProgramType};
use crate::{features, sys};

fn spec(name: &str, map_type: MapType, key: u32, value: u32, max: u32) -> MapSpec {
    MapSpec {
        name: name.into(),
        map_type,
        key_size: key,
        value_size: value,
        max_entries: max,
        flags: if map_type == MapType::LPM_TRIE { BPF_F_NO_PREALLOC } else { 0 },
        pinning: PinType::NONE,
        contents: None,
        section: MapSection::Maps,
    }
}

fn bpffs() -> String {
    let base = std::env::var("VEER_TEST_BPFFS").unwrap_or_else(|_| "/sys/fs/bpf".into());
    let dir = format!("{base}/veer-ebpf-test-{}", std::process::id());
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
#[ignore = "needs root"]
fn map_operations_follow_cilium() {
    let _ = features::remove_memlock();
    let m = Map::new(&spec("t_hash", MapType::HASH, 4, 8, 16)).unwrap();
    assert_eq!(m.name(), "t_hash");
    assert!(m.lookup::<u32, u64>(&1).unwrap_err().to_string() == "lookup: key does not exist");
    m.put(&1u32, &10u64).unwrap();
    assert_eq!(m.lookup::<u32, u64>(&1).unwrap(), 10);
    let err = m.update(&1u32, &11u64, UpdateFlags::NO_EXIST).unwrap_err();
    assert!(err.is_key_exist(), "{err}");
    assert_eq!(err.to_string(), "update: key already exists");
    assert!(m.update(&2u32, &20u64, UpdateFlags::EXIST).unwrap_err().is_key_not_exist());
    m.update(&2u32, &20u64, UpdateFlags::NO_EXIST).unwrap();
    assert_eq!(m.lookup_bytes(&3u32.to_ne_bytes()).unwrap(), None);
    // Iterate and NextKey.
    let mut seen = BTreeMap::new();
    let mut iter = m.iterate();
    while let Some((k, v)) = iter.next::<u32, u64>() {
        seen.insert(k, v);
    }
    assert!(iter.err().is_none());
    assert_eq!(seen, BTreeMap::from([(1, 10), (2, 20)]));
    let first = m.next_key::<u32>(None).unwrap().unwrap();
    let second = m.next_key(Some(&first)).unwrap().unwrap();
    assert_eq!(m.next_key(Some(&second)).unwrap(), None);
    assert!(m.delete(&3u32).unwrap_err().is_key_not_exist());
    assert_eq!(m.lookup_and_delete::<u32, u64>(&1).unwrap(), 10);
    m.delete(&2u32).unwrap();
    assert!(!m.holds_more_than(0).unwrap(), "an empty map");
    // Batch update, lookup with a cursor, delete.
    let keys: Vec<u32> = (0..10).collect();
    let values: Vec<u64> = keys.iter().map(|k| *k as u64 * 3).collect();
    assert_eq!(m.batch_update(&keys, &values, UpdateFlags::ANY).unwrap(), 10);
    let mut cursor = MapBatchCursor::default();
    let mut got = BTreeMap::new();
    loop {
        let mut k = [0u32; 4];
        let mut v = [0u64; 4];
        let (n, result) = m.batch_lookup(&mut cursor, &mut k, &mut v);
        for i in 0..n {
            got.insert(k[i], v[i]);
        }
        match result {
            Ok(()) => continue,
            Err(e) if e.is_key_not_exist() => break,
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(got.len(), 10);
    assert_eq!(got[&7], 21);
    let other = Map::new(&spec("t_other", MapType::HASH, 4, 8, 4)).unwrap();
    let mut k = [0u32; 2];
    let mut v = [0u64; 2];
    assert!(other.batch_lookup(&mut cursor, &mut k, &mut v).1.is_err(), "a cursor may not be reused across maps");
    assert_eq!(m.batch_delete(&keys[..5]).unwrap(), 5);
    assert_eq!(m.keys().unwrap().len(), 5);
    // Info, clone, freeze.
    let info = m.info().unwrap();
    assert_eq!((info.map_type, info.key_size, info.value_size, info.max_entries, info.name.as_str()), (MapType::HASH, 4, 8, 16, "t_hash"));
    let clone = m.try_clone().unwrap();
    assert_eq!(clone.id().unwrap(), m.id().unwrap());
    let frozen = Map::new(&spec("t_frozen", MapType::ARRAY, 4, 4, 1)).unwrap();
    frozen.freeze().unwrap();
    assert!(frozen.put(&0u32, &1u32).is_err());
    // A data section map gets its contents and .rodata is frozen.
    let mut rodata = spec(".rodata", MapType::ARRAY, 4, 8, 1);
    rodata.section = MapSection::Rodata;
    rodata.contents = Some(vec![1, 2, 3, 4, 5, 6, 7, 8]);
    let ro = Map::new(&rodata).unwrap();
    assert_eq!(ro.lookup::<u32, u64>(&0).unwrap(), u64::from_ne_bytes([1, 2, 3, 4, 5, 6, 7, 8]));
    assert!(ro.put(&0u32, &0u64).is_err());
}

#[test]
#[ignore = "needs root"]
fn per_cpu_values_and_pins() {
    let _ = features::remove_memlock();
    let cpus = sys::possible_cpus().unwrap();
    let mut m = Map::new(&spec("t_percpu", MapType::PER_CPU_HASH, 4, 12, 8)).unwrap();
    assert_eq!(m.full_value_size(), 16 * cpus);
    let values: Vec<[u32; 3]> = (0..cpus as u32).map(|c| [c, c + 1, c + 2]).collect();
    m.put_per_cpu(&5u32, &values).unwrap();
    assert_eq!(m.lookup_per_cpu::<u32, [u32; 3]>(&5).unwrap(), values);
    assert!(m.lookup::<u32, [u32; 3]>(&5).is_err(), "a plain lookup of a per-CPU map is refused");
    let raw = m.lookup_bytes(&5u32.to_ne_bytes()).unwrap().unwrap();
    assert_eq!(raw.len(), 16 * cpus);
    let mut iter = m.iterate();
    let (k, vs) = iter.next_per_cpu::<u32, [u32; 3]>().unwrap();
    assert_eq!((k, vs.len()), (5, cpus));
    let array = Map::new(&spec("t_pcarray", MapType::PER_CPU_ARRAY, 4, 8, 2)).unwrap();
    array.put_per_cpu_bytes(&1u32.to_ne_bytes(), &vec![vec![9u8; 8]; cpus]).unwrap();
    assert_eq!(array.lookup_per_cpu::<u32, u64>(&1).unwrap(), vec![u64::from_ne_bytes([9; 8]); cpus]);
    // Pin, IsPinned, LoadPinnedMap, Unpin.
    let dir = bpffs();
    let path = format!("{dir}/percpu");
    m.pin(&path).unwrap();
    assert!(m.is_pinned());
    m.pin(&path).unwrap(); // the remembered path: a no-op
    let loaded = Map::load_pinned(&path).unwrap();
    assert!(loaded.is_pinned());
    assert_eq!(loaded.id().unwrap(), m.id().unwrap());
    let moved = format!("{dir}/percpu-moved");
    m.pin(&moved).unwrap();
    assert!(!std::path::Path::new(&path).exists() && std::path::Path::new(&moved).exists());
    m.unpin().unwrap();
    assert!(!m.is_pinned() && !std::path::Path::new(&moved).exists());
    let err = Map::load_pinned(&path).unwrap_err();
    assert!(err.is_not_exist(), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

fn ringbuf_program(map: &Map) -> ProgramSpec {
    // *(u64 *)(r10 - 8) = 0x1122334455667788; r1 = map; r2 = r10 - 8;
    // r3 = 8; r4 = 0; call bpf_ringbuf_output; r0 = 0; exit
    let insns = vec![
        Instruction::new(OP_LD_IMM64, 1, 0, 0, 0x55667788),
        Instruction::new(0, 0, 0, 0, 0x11223344),
        Instruction::new(0x7b, 10, 1, -8, 0),
        Instruction::new(OP_LD_IMM64, 1, PSEUDO_MAP_FD, 0, map.fd()),
        Instruction::new(0, 0, 0, 0, 0),
        Instruction::new(0xbf, 2, 10, 0, 0),
        Instruction::new(0x07, 2, 0, 0, -8),
        Instruction::mov64_imm(3, 8),
        Instruction::mov64_imm(4, 0),
        Instruction::call(130),
        Instruction::mov64_imm(0, 0),
        Instruction::exit(),
    ];
    ProgramSpec::new("rb_writer", ProgramType::SCHED_CLS, AttachType::NONE, insns, "GPL")
}

#[test]
#[ignore = "needs root"]
fn programs_and_ring_buffer() {
    let _ = features::remove_memlock();
    let ring = Map::new(&spec("t_ring", MapType::RING_BUF, 0, 0, 4096)).unwrap();
    // A spec program with a raw fd is not a collection reference: load it
    // through the raw path.
    let spec = ringbuf_program(&ring);
    let attrs = crate::program::LoadAttrs {
        name: &spec.name,
        program_type: spec.program_type,
        expected_attach_type: 0,
        prog_flags: 0,
        kernel_version: 0,
        license: "GPL",
        instructions: &spec.instructions,
        btf_fd: None,
        func_info: &[],
        line_info: &[],
        fd_array: &[],
    };
    let (fd, _) = crate::program::load(&attrs, &Default::default()).unwrap();
    let prog = Program::from_fd(fd).unwrap();
    assert_eq!(prog.program_type(), ProgramType::SCHED_CLS);
    let mut reader = ringbuf::Reader::new(&ring).unwrap();
    reader.set_deadline(Some(std::time::Instant::now()));
    assert!(reader.read().unwrap_err().is_deadline_exceeded());
    for _ in 0..2 {
        let (ret, _) = prog.test(&[0u8; 64]).unwrap();
        assert_eq!(ret, 0);
    }
    reader.set_deadline(Some(std::time::Instant::now() + std::time::Duration::from_secs(1)));
    let record = reader.read().unwrap();
    assert_eq!(record.raw_sample, 0x1122334455667788u64.to_ne_bytes());
    assert_eq!(record.remaining, 16);
    assert_eq!(reader.read().unwrap().remaining, 0);
    // A verifier rejection carries the log (cilium's retry with a log).
    let bad = ProgramSpec::new("bad", ProgramType::SCHED_CLS, AttachType::NONE, vec![Instruction::exit()], "GPL");
    let err = Program::new(&bad).unwrap_err();
    let v = err.verifier().expect("a verifier error");
    assert!(v.log.iter().any(|l| l.contains("R0 !read_ok")), "{:?}", v.log);
    assert!(err.to_string().starts_with("load program: permission denied") || err.to_string().starts_with("load program: invalid argument"), "{err}");
    // Info, pin, from_id.
    let info = prog.info().unwrap();
    assert_eq!(info.name, "rb_writer");
    assert_eq!(info.tag.len(), 16);
    let again = Program::from_id(info.id().unwrap()).unwrap();
    assert_eq!(again.info().unwrap().tag, info.tag);
}

/// RunOptions.context reaches the program: a TC program and an XDP program
/// that return their context's ingress_ifindex.
#[test]
#[ignore = "needs root; XDP runs on the namespace's lo"]
fn test_run_passes_the_context() {
    use crate::asm::OP_LDX_MEM_W;
    use crate::program::RunOptions;
    let _ = features::remove_memlock();
    let frame = [0u8; 64];
    // struct __sk_buff: ingress_ifindex at 36 (192 bytes in all).
    let tc = Program::new(&ProgramSpec::new(
        "ctx_tc",
        ProgramType::SCHED_CLS,
        AttachType::NONE,
        vec![Instruction::new(OP_LDX_MEM_W, 0, 1, 36, 0), Instruction::exit()],
        "GPL",
    ))
    .unwrap();
    let mut skb = [0u8; 192];
    skb[36..40].copy_from_slice(&7u32.to_ne_bytes());
    let run = |prog: &Program, context: Option<&[u8]>| prog.run(&RunOptions { data: &frame, context, ..Default::default() }).unwrap().retval;
    assert_eq!(run(&tc, Some(&skb)), 7);
    assert_eq!(run(&tc, None), 0);
    // struct xdp_md: data_end at 4 (the frame's length), ingress_ifindex at
    // 12; the kernel looks the interface up, so it is lo (1).
    let xdp = Program::new(&ProgramSpec::new(
        "ctx_xdp",
        ProgramType::XDP,
        AttachType::NONE,
        vec![Instruction::new(OP_LDX_MEM_W, 0, 1, 12, 0), Instruction::exit()],
        "GPL",
    ))
    .unwrap();
    let mut md = [0u8; 24];
    md[4..8].copy_from_slice(&(frame.len() as u32).to_ne_bytes());
    md[12..16].copy_from_slice(&1u32.to_ne_bytes());
    assert_eq!(run(&xdp, Some(&md)), 1);
    md[12..16].copy_from_slice(&0x7fff_fff0u32.to_ne_bytes());
    let err = xdp.run(&RunOptions { data: &frame, context: Some(&md), ..Default::default() }).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ENODEV), "{err}");
}

#[test]
#[ignore = "needs root"]
fn layout_copy_two_passes() {
    let _ = features::remove_memlock();
    let source = Map::new(&spec("t_src", MapType::HASH, 4, 8, 64)).unwrap();
    for k in 0..4u32 {
        source.put(&k, &[k as u8; 8]).unwrap();
    }
    let mut maps = BTreeMap::new();
    maps.insert("flows_v4".to_string(), Map::new(&spec("flows_v4", MapType::HASH, 4, 16, 64)).unwrap());
    maps.insert("flows_old_v4".to_string(), Map::new(&spec("flows_old_v4", MapType::HASH, 4, 16, 64)).unwrap());
    let rule = hotrestart::tc_layout_rule("flows_old_v4").map(|r| hotrestart::LayoutRule { prefixes: &[8], banks: r.banks }).unwrap();
    let mut copy = LayoutCopy::new("flows_old_v4", source.try_clone().unwrap(), rule, source.descriptor(), maps["flows_old_v4"].descriptor());
    assert_eq!(copy.copy_into(&maps).unwrap().copied, 4);
    let dst = &maps["flows_old_v4"];
    let mut expect = [0u8; 16];
    expect[..8].copy_from_slice(&[2; 8]);
    assert_eq!(dst.lookup::<u32, [u8; 16]>(&2).unwrap(), expect);
    // Between the passes: the predecessor changes key 0, adds 10 and 11,
    // closes 1 and 2; the successor changes key 2 and creates 11 in the
    // active bank.
    source.put(&0u32, &[7u8; 8]).unwrap();
    source.put(&10u32, &[10u8; 8]).unwrap();
    source.put(&11u32, &[11u8; 8]).unwrap();
    source.delete(&1u32).unwrap();
    source.delete(&2u32).unwrap();
    dst.put(&2u32, &[9u8; 16]).unwrap();
    maps["flows_v4"].put(&11u32, &[1u8; 16]).unwrap();
    let result = copy.catch_up(&maps).unwrap();
    assert_eq!((result.added, result.updated, result.deleted), (1, 1, 1));
    let mut seven = [0u8; 16];
    seven[..8].copy_from_slice(&[7; 8]);
    assert_eq!(dst.lookup::<u32, [u8; 16]>(&0).unwrap(), seven);
    assert!(dst.lookup::<u32, [u8; 16]>(&1).unwrap_err().is_key_not_exist());
    assert_eq!(dst.lookup::<u32, [u8; 16]>(&2).unwrap(), [9u8; 16], "the successor's change wins");
    assert!(dst.lookup::<u32, [u8; 16]>(&11).unwrap_err().is_key_not_exist(), "a key the successor owns in a bank stays its own");
    assert!(dst.lookup::<u32, [u8; 16]>(&10).is_ok());
    copy.close();
}

/// The key and value sizes the tests give a map of the engines.
fn flow_map_sizes(name: &str) -> (u32, u32) {
    match name {
        n if n.starts_with("flows") => (20, 104),
        n if n.starts_with("nat_ports") => (12, 16),
        n if n.starts_with("nat_peers") => (20, 16),
        _ => (4, 48),
    }
}

fn flow_maps(source: &mut HashMap<String, Map>, names: &[&str], max: u32) {
    for name in names {
        let (key, value) = flow_map_sizes(name);
        let map_type = if *name == STATS_V4 { MapType::PER_CPU_HASH } else { MapType::HASH };
        source.insert(name.to_string(), Map::new(&spec(name, map_type, key, value, max)).unwrap());
    }
}

#[test]
#[ignore = "needs root"]
fn hot_restart_states_follow_go() {
    let _ = features::remove_memlock();
    let desired = MapCapacities { rules: 64, flows: 128, nat_ports: 64, ipv6: true };
    // No old bank: active banks become the successor's old banks.
    let mut source = HashMap::new();
    flow_maps(&mut source, &[FLOWS_V4, NAT_PORTS_V4, NAT_PEERS_V4, FLOWS_V6, NAT_PORTS_V6, STATS_V4], 100);
    let state = hotrestart::build_tc_state(desired, &source, false, &|_, _| false).unwrap().unwrap();
    assert_eq!(state.tc_flow_migration_flags, 0x3);
    assert_eq!(
        state.replacements.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["flows_old_v4", "flows_old_v6", "nat_peers_old_v4", "nat_ports_old_v4", "nat_ports_old_v6", "stats_v4"]
    );
    assert_eq!(state.replacements["flows_old_v4"].id().unwrap(), source[FLOWS_V4].id().unwrap());
    // With an old bank: both banks keep their names; capacities shrink.
    let mut source = HashMap::new();
    flow_maps(&mut source, &[FLOWS_V4, NAT_PORTS_V4, FLOWS_OLD_V4, NAT_PORTS_OLD_V4], 100);
    flow_maps(&mut source, &[STATS_V4], 10);
    let state = hotrestart::build_tc_state(desired, &source, false, &|_, _| false).unwrap().unwrap();
    assert_eq!(state.tc_flow_migration_flags, 0x1);
    assert_eq!((state.actual.flows, state.actual.nat_ports), (100, 64));
    assert!(state.old_stats_map.is_some(), "a stats map below the rules capacity is copied, not adopted");
    // Incomplete sets are incompatible.
    let mut source = HashMap::new();
    flow_maps(&mut source, &[FLOWS_V4, STATS_V4], 100);
    let err = hotrestart::build_tc_state(desired, &source, false, &|_, _| false).unwrap_err();
    assert!(err.is_hot_restart_incompatible());
    assert_eq!(err.to_string(), "preserved tc active map set is incomplete: flows=true nat=false");
    assert!(hotrestart::build_tc_state(desired, &HashMap::new(), false, &|_, _| false).unwrap().is_none());
    // XDP: NAT maps follow their flows into the old bank.
    let mut source = HashMap::new();
    flow_maps(&mut source, &[FLOWS_V4, NAT_PORTS_V4, STATS_V4], 100);
    let state = hotrestart::build_xdp_state(desired, &source, false, &|_, _| false).unwrap().unwrap();
    assert_eq!(state.xdp_flow_migration_flags, 0x1);
    assert_eq!(state.replacements.keys().map(String::as_str).collect::<Vec<_>>(), vec!["flows_old_v4", "nat_ports_old_v4", "stats_v4"]);
    let mut source = HashMap::new();
    flow_maps(&mut source, &[NAT_PORTS_V4, STATS_V4], 100);
    let err = hotrestart::build_xdp_state(desired, &source, false, &|_, _| false).unwrap_err();
    assert_eq!(err.to_string(), "preserved xdp active IPv4 nat map is present without active IPv4 flow bank");
    let mut source = HashMap::new();
    flow_maps(&mut source, &[FLOWS_V4], 100);
    assert!(hotrestart::build_xdp_state(desired, &source, true, &|_, _| false).unwrap().is_some(), "skip-stats needs no stats map");
}

/// Without an old bank in use, a family's active maps keep their names when
/// they are the maps the successor would create and at most three quarters
/// full; else they become its old bank.
#[test]
#[ignore = "needs root"]
fn hot_restart_keeps_an_active_bank_that_fits() {
    let _ = features::remove_memlock();
    const V4: [&str; 3] = [FLOWS_V4, NAT_PORTS_V4, NAT_PEERS_V4];
    const V4_OLD: [&str; 3] = [FLOWS_OLD_V4, NAT_PORTS_OLD_V4, NAT_PEERS_OLD_V4];
    const V6: [&str; 3] = [FLOWS_V6, NAT_PORTS_V6, NAT_PEERS_V6];
    let desired = MapCapacities { rules: 64, flows: 100, nat_ports: 100, ipv6: true };
    let wanted: Vec<&str> = V4.into_iter().chain(V6).collect();
    // The successor's own spec, all maps at 100 entries.
    let spec_with = |change: &dyn Fn(&mut MapSpec)| {
        CollectionSpec::of_maps(wanted.iter().map(|name| {
            let (key, value) = flow_map_sizes(name);
            let mut map = spec(name, MapType::HASH, key, value, 100);
            change(&mut map);
            map
        }))
    };
    let own = spec_with(&|_| {});
    type Build = fn(MapCapacities, &dyn hotrestart::MapSource, bool, hotrestart::MapFits<'_>) -> crate::Result<Option<hotrestart::MapState>>;
    let engines: [(&str, Build, fn(&hotrestart::MapState) -> u32); 2] = [
        ("tc", hotrestart::build_tc_state, |state| state.tc_flow_migration_flags),
        ("xdp", hotrestart::build_xdp_state, |state| state.xdp_flow_migration_flags),
    ];
    let fill = |map: &Map, entries: u32| {
        for i in 0..entries {
            let mut key = vec![0u8; map.key_size() as usize];
            key[..4].copy_from_slice(&i.to_ne_bytes());
            map.put_raw(&key, &vec![0u8; map.value_size() as usize]).unwrap();
        }
    };
    let names = |state: &hotrestart::MapState| state.replacements.keys().cloned().collect::<Vec<String>>();
    for (engine, build, flags) in engines {
        let run = |source: &HashMap<String, Map>, spec: &CollectionSpec| {
            let state = build(desired, source, true, &hotrestart::spec_fits(spec)).unwrap().unwrap();
            (flags(&state), state)
        };
        // Both families fit: nothing becomes an old bank, the maps are the
        // predecessor's, the peers among them.
        let mut source = HashMap::new();
        flow_maps(&mut source, &wanted, 100);
        fill(&source[FLOWS_V4], 75);
        fill(&source[NAT_PEERS_V4], 75);
        let (got, state) = run(&source, &own);
        assert_eq!(got, 0, "{engine}: at three quarters");
        assert_eq!(names(&state).iter().map(String::as_str).collect::<Vec<_>>(), [FLOWS_V4, FLOWS_V6, NAT_PEERS_V4, NAT_PEERS_V6, NAT_PORTS_V4, NAT_PORTS_V6]);
        for name in &wanted {
            assert_eq!(state.replacements[*name].id().unwrap(), source[*name].id().unwrap(), "{engine}: {name}");
        }
        assert_eq!((state.actual.flows, state.actual.nat_ports), (100, 100), "{engine}");
        // One entry more in any of a family's maps: its bank drains, the
        // other family's stays.
        for map in V4 {
            let mut source = HashMap::new();
            flow_maps(&mut source, &wanted, 100);
            fill(&source[map], 76);
            assert!(source[map].holds_more_than(75).unwrap() && !source[map].holds_more_than(76).unwrap());
            let (got, state) = run(&source, &own);
            assert_eq!(got, hotrestart::FLOW_MIGRATION_FLAG_V4_OLD, "{engine}: {map} over three quarters");
            for (active, old) in V4.into_iter().zip(V4_OLD) {
                assert_eq!(state.replacements[old].id().unwrap(), source[active].id().unwrap(), "{engine}: {map}: {active}");
                assert!(!state.replacements.contains_key(active), "{engine}: {map}: {active}");
            }
            for name in V6 {
                assert_eq!(state.replacements[name].id().unwrap(), source[name].id().unwrap(), "{engine}: {map}: {name}");
            }
        }
        // Another capacity, allocation or layout of one map.
        let mut source = HashMap::new();
        flow_maps(&mut source, &wanted, 100);
        for (what, change) in [
            ("capacity", (|map| map.max_entries = 200) as fn(&mut MapSpec)),
            ("allocation", |map| map.flags = BPF_F_NO_PREALLOC),
            ("layout", |map| map.value_size += 8),
        ] {
            for name in V4 {
                let other = spec_with(&|map| {
                    if map.name == name {
                        change(map);
                    }
                });
                assert_eq!(run(&source, &other).0, hotrestart::FLOW_MIGRATION_FLAG_V4_OLD, "{engine}: other {what} of {name}");
            }
        }
        // NAT ports without their peers, as an older predecessor leaves them.
        source.remove(NAT_PEERS_V4);
        let (got, state) = run(&source, &own);
        assert_eq!(got, hotrestart::FLOW_MIGRATION_FLAG_V4_OLD, "{engine}: no peers");
        assert!(state.replacements.contains_key(NAT_PORTS_OLD_V4) && !state.replacements.contains_key(NAT_PEERS_OLD_V4), "{engine}: {:?}", names(&state));
    }
    // An XDP predecessor leaves its NAT maps out while they are empty.
    let mut source = HashMap::new();
    flow_maps(&mut source, &[FLOWS_V4], 100);
    let state = hotrestart::build_xdp_state(desired, &source, true, &hotrestart::spec_fits(&own)).unwrap().unwrap();
    assert_eq!((state.xdp_flow_migration_flags, names(&state)), (0, vec![FLOWS_V4.to_string()]));
}

#[test]
#[ignore = "needs root"]
fn hot_restart_pins_round_trip() {
    let _ = features::remove_memlock();
    let dir = bpffs();
    std::env::set_var("VEER_BPF_STATE_DIR", &dir);
    let mut source = HashMap::new();
    flow_maps(&mut source, &[FLOWS_V4, NAT_PORTS_V4, STATS_V4], 100);
    let mut maps: Vec<(String, Map)> = source.into_iter().collect();
    let ids: BTreeMap<String, u32> = maps.iter().map(|(n, m)| (n.clone(), m.id().unwrap())).collect();
    let mut refs: Vec<(&str, &mut Map)> = maps.iter_mut().map(|(n, m)| (n.as_str(), m)).collect();
    hotrestart::pin_maps("tc", &mut refs).unwrap();
    // Pinning again (a stale pin) replaces it.
    hotrestart::pin_maps("tc", &mut refs).unwrap();
    drop(maps);
    let state = hotrestart::build_tc_state(MapCapacities { rules: 64, flows: 128, nat_ports: 64, ipv6: true }, &PinnedSource::new("tc"), false, &|_, _| false)
        .unwrap()
        .unwrap();
    assert_eq!(state.replacements["flows_old_v4"].id().unwrap(), ids["flows_v4"]);
    assert_eq!(state.replacements["stats_v4"].id().unwrap(), ids["stats_v4"]);
    let mut chain = Map::new(&spec("tc_prog_chain_v4", MapType::PROGRAM_ARRAY, 4, 4, 4)).unwrap();
    hotrestart::pin_tail_calls("tc", "tc_prog_chain_v4", &mut chain).unwrap();
    assert!(hotrestart::tail_call_pin_path("tc", "tc_prog_chain_v4").exists());
    hotrestart::clear_state("tc");
    assert!(!hotrestart::state_exists("tc"));
    std::env::remove_var("VEER_BPF_STATE_DIR");
    let _ = std::fs::remove_dir_all(&dir);
}

fn tc_program(name: &str, ret: i32) -> Program {
    Program::new(&ProgramSpec::new(name, ProgramType::SCHED_CLS, AttachType::NONE, vec![Instruction::mov64_imm(0, ret), Instruction::exit()], "GPL"))
        .unwrap()
}

#[test]
#[ignore = "needs root in a throwaway netns"]
fn tc_attach_on_loopback() {
    let _ = features::remove_memlock();
    let lo = netlink::ifindex("lo").unwrap();
    // cls_bpf: clsact, FilterReplace twice at one position, FilterList, FilterDel.
    netlink::qdisc_replace(&Qdisc::clsact(lo)).unwrap();
    let a = tc_program("prog_a", 0);
    let b = tc_program("prog_b", 0);
    let mut filter = BpfFilter {
        link_index: lo,
        handle: netlink::make_handle(0, 10),
        parent: netlink::HANDLE_MIN_INGRESS,
        priority: 20,
        protocol: netlink::ETH_P_ALL,
        fd: a.fd(),
        name: "forward_ingress".into(),
        direct_action: true,
        ..BpfFilter::default()
    };
    netlink::filter_replace(&filter).unwrap();
    filter.fd = b.fd();
    netlink::filter_replace(&filter).unwrap();
    // The dump has the filter but not the classifier head (handle 0, no
    // options), as vishvananda's FilterList returns it.
    let listed = netlink::filter_list(lo, netlink::HANDLE_MIN_INGRESS).unwrap();
    assert_eq!(listed.iter().map(|f| f.handle).collect::<Vec<_>>(), vec![10]);
    let at = listed.iter().find(|f| f.handle == 10).unwrap();
    let bpf = at.bpf.clone().unwrap();
    assert_eq!((at.priority, at.handle, at.protocol, at.kind.as_str()), (20, 10, netlink::ETH_P_ALL, "bpf"));
    assert_eq!((bpf.name.as_str(), bpf.id, bpf.direct_action), ("forward_ingress", b.id().unwrap(), true));
    netlink::filter_del(&filter).unwrap();
    assert!(netlink::filter_list(lo, netlink::HANDLE_MIN_INGRESS).unwrap().is_empty());
    assert!(netlink::qdisc_list(lo).unwrap().iter().any(|q| q.kind == "clsact"));
    netlink::qdisc_del(&Qdisc::clsact(lo)).unwrap();
    // tcx: anchors, query order, update, detach.
    let first = link::attach_tcx(&TcxOptions { interface: lo, program: &a, attach: AttachType::TCX_INGRESS, anchor: None, expected_revision: 0 }).unwrap();
    let before = link::attach_tcx(&TcxOptions {
        interface: lo,
        program: &b,
        attach: AttachType::TCX_INGRESS,
        anchor: Some(Anchor::BeforeLinkById(first.id().unwrap())),
        expected_revision: 0,
    })
    .unwrap();
    // A program can be on a hook once: the third link runs a third program.
    let c = tc_program("prog_c", 0);
    let after = link::attach_tcx(&TcxOptions {
        interface: lo,
        program: &c,
        attach: AttachType::TCX_INGRESS,
        anchor: Some(Anchor::AfterLinkById(first.id().unwrap())),
        expected_revision: 0,
    })
    .unwrap();
    let query = link::query_programs(lo, AttachType::TCX_INGRESS).unwrap();
    let order: Vec<u32> = query.programs.iter().filter_map(|p| p.link_id()).collect();
    assert_eq!(order, vec![before.id().unwrap(), first.id().unwrap(), after.id().unwrap()]);
    let d = tc_program("prog_d", 0);
    first.update(&d).unwrap();
    assert_eq!(first.info().unwrap().program, d.id().unwrap());
    let tcx = first.info().unwrap().tcx().unwrap();
    assert_eq!((tcx.ifindex, tcx.attach_type), (lo as u32, AttachType::TCX_INGRESS));
    first.detach().unwrap();
    drop(before);
    drop(after);
    assert_eq!(link::query_programs(lo, AttachType::TCX_INGRESS).unwrap().programs.len(), 0, "closing unpinned links detaches them");
    let err = link::attach_tcx(&TcxOptions { interface: i32::MAX, program: &a, attach: AttachType::TCX_INGRESS, anchor: None, expected_revision: 0 })
        .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ENODEV), "{err}");
    // XDP generic on lo: attach, query, replace with expected fd.
    let xa = Program::new(&ProgramSpec::new("xdp_a", ProgramType::XDP, AttachType::XDP, vec![Instruction::mov64_imm(0, 2), Instruction::exit()], "GPL"))
        .unwrap();
    let xb = Program::new(&ProgramSpec::new("xdp_b", ProgramType::XDP, AttachType::XDP, vec![Instruction::mov64_imm(0, 2), Instruction::exit()], "GPL"))
        .unwrap();
    netlink::link_set_xdp_fd_with_flags(lo, xa.fd(), netlink::XDP_FLAGS_SKB_MODE | netlink::XDP_FLAGS_UPDATE_IF_NOEXIST).unwrap();
    let state = netlink::link_xdp(lo).unwrap();
    assert_eq!((state.attached, state.attach_mode, state.prog_id), (true, netlink::XDP_ATTACHED_SKB, xa.id().unwrap()));
    let err = netlink::xdp_replace(lo, xb.fd(), xb.fd(), netlink::XDP_FLAGS_SKB_MODE).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EEXIST));
    netlink::xdp_replace(lo, xb.fd(), xa.fd(), netlink::XDP_FLAGS_SKB_MODE).unwrap();
    assert_eq!(netlink::link_xdp(lo).unwrap().prog_id, xb.id().unwrap());
    netlink::link_set_xdp_fd_with_flags(lo, -1, netlink::XDP_FLAGS_SKB_MODE).unwrap();
    assert!(!netlink::link_xdp(lo).unwrap().attached);
}

#[test]
#[ignore = "needs root and VEER_TEST_OBJECTS"]
fn collection_replacements_and_options() {
    let _ = features::remove_memlock();
    let dir = std::env::var("VEER_TEST_OBJECTS").unwrap_or_else(|_| "internal/app/ebpf".into());
    let Ok(data) = std::fs::read(format!("{dir}/plugin-xdp-dispatcher-bpf.o")) else { return };
    let mut spec = crate::spec::CollectionSpec::from_bytes(&data).unwrap();
    let name = "xdp_plugin_hooks".to_string();
    let existing = Map::new(&spec.maps[&name]).unwrap();
    let mut replacements = HashMap::new();
    replacements.insert(name.clone(), &existing);
    let coll = Collection::new_with_options(&spec, &CollectionOptions::kernel(replacements)).unwrap();
    assert_eq!(coll.maps[&name].id().unwrap(), existing.id().unwrap());
    let users = coll.programs.values().filter(|p| p.info().unwrap().map_ids().unwrap().contains(&existing.id().unwrap())).count();
    assert!(users > 0, "a program uses the replacement");
    spec.maps.get_mut(&name).unwrap().max_entries += 1;
    let mut replacements = HashMap::new();
    replacements.insert(name.clone(), &existing);
    let err = Collection::new_with_options(&spec, &CollectionOptions::kernel(replacements)).unwrap_err();
    assert!(err.is_map_incompatible(), "{err}");
    assert!(err.to_string().starts_with("using replacement map xdp_plugin_hooks: MaxEntries: 64 changed to 65"), "{err}");
    let mut replacements = HashMap::new();
    replacements.insert("nope".to_string(), &existing);
    let err = Collection::new_with_options(&spec, &CollectionOptions::kernel(replacements)).unwrap_err();
    assert_eq!(err.to_string(), "replacement map nope not found in CollectionSpec");
}
