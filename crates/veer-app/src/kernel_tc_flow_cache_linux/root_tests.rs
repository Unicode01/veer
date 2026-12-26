//! The root cases of kernel_tc_flow_cache_prog_linux_test.go (the
//! dispatchers' flow cache under BPF_PROG_TEST_RUN),
//! kernel_tc_flow_cache_linux_test.go (established egress NAT and port
//! forward connections served from their fast-path records, a plugin-hooked
//! interface kept out) and kernel_tc_flow_cache_plugin_reload_linux_test.go
//! (a hook added mid-stream), with Go's helpers of those files
//! (`openIPv4TCPFlowCounter`, `flowFastTCPRecords`,
//! `moveEgressNATUplinkIntoBridge`, `logPortForwardFlowCacheState`).
//! `#[ignore]`d `root_*` tests: run them on the test box inside the wrapper
//! of docs/riir/CONVENTIONS.md section 6, one at a time
//! (`--test-threads=1`); the hook cases need clang (VEER_TEST_PLUGINS_DIR
//! names a plugins directory with packet_observer).
//!
//! The packet counter differs from Go's in one respect: Go read the
//! socket's PACKET_STATISTICS (frames the filter passed, including those a
//! full queue dropped), which needs a getsockopt veer-app cannot make
//! without `unsafe`; this one reads every frame on a thread, with a receive
//! buffer large enough (32 MiB, SO_RCVBUFFORCE) that none is dropped, and
//! applies the interface and filter checks to each frame itself. A filter
//! that takes nothing marks the start and the end of the count, so it
//! covers the frames queued between them, as Go's did.
// RIIR-NEEDS(veer-sys): PACKET_STATISTICS (and a sockaddr_ll bind) on a
// packet socket would let the counter work as Go's did.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nix::sys::socket::{LinkAddr, SockaddrLike};
use veer_ebpf::netlink::HANDLE_MIN_INGRESS;
use veer_ebpf::Map;

use super::prog_test_support::*;
use super::*;
use crate::config::EXPERIMENTAL_FEATURE_KERNEL_TC_LEGACY_ATTACH;
use crate::core_dataplane_test_support::*;
use crate::dataplane::RULE_ENGINE_KERNEL;
use crate::dataplane_perf_test_support::*;
use crate::db::test_support::TempDir;
use crate::egress_nat::{build_egress_nat_synthetic_rule, EGRESS_NAT_TYPE_FULL_CONE, EGRESS_NAT_TYPE_SYMMETRIC};
use crate::kernel_dualstack_maps_linux::{
    TcFlowFastV6, TcFlowKeyV6, TcFlowValueV6, TcRuleKeyV6, TcRuleValueV6, KERNEL_FLOWS_MAP_NAME_V4, KERNEL_FLOWS_MAP_NAME_V6, KERNEL_RULES_MAP_NAME_V6,
};
use crate::kernel_runtime::{KernelRuleApplyResults, KernelRuleRuntime, KERNEL_ENGINE_TC};
use crate::kernel_runtime_diag_linux::{aggregate_kernel_per_cpu_diag, KernelDiagValueV4};
use crate::kernel_runtime_linux::{
    KernelLocalMACValue, KernelTCAttachmentProgramMode, TcFlowFastV4, TcFlowKeyV4, TcFlowValueV4, TcRuleKeyV4, TcRuleValueV4, KERNEL_DIAG_MAP_NAME,
    KERNEL_FLOW_FLAG_EGRESS_NAT, KERNEL_FLOW_FLAG_FRONT_ENTRY, KERNEL_FLOW_FLAG_FULL_CONE, KERNEL_FLOW_FLAG_FULL_NAT, KERNEL_FLOW_FLAG_REPLY_CLOSING,
    KERNEL_FORWARD_DISPATCH_PROGRAM_NAME, KERNEL_FORWARD_PROGRAM_NAME, KERNEL_FORWARD_PROGRAM_NAME_V6, KERNEL_IF_PARENT_MAP_NAME, KERNEL_LOCAL_MAC_MAP_NAME,
    KERNEL_REPLY_DISPATCH_PROGRAM_NAME, KERNEL_REPLY_PROGRAM_NAME_V6, KERNEL_RULES_MAP_NAME, KERNEL_RULE_FLAG_BRIDGE_L2, KERNEL_RULE_FLAG_FULL_NAT,
    KERNEL_RULE_FLAG_PASSTHROUGH, KERNEL_RULE_FLAG_TRAFFIC_STATS, KERNEL_STATS_MAP_NAME,
};
use crate::kernel_runtime_stats_linux::KernelStatsValueV4;
use crate::kernel_tc_ifindex_hints_linux::{
    KERNEL_TC_IFINDEX_HINTS_MAP_NAME, KERNEL_TC_IFINDEX_HINT_FRONT, KERNEL_TC_IFINDEX_HINT_KNOWN, KERNEL_TC_IFINDEX_HINT_RULE_ANY,
    KERNEL_TC_IFINDEX_HINT_RULE_ANY_ADDR, KERNEL_TC_IFINDEX_HINT_RULE_EXACT, KERNEL_TC_IFINDEX_HINT_TRANSPARENT,
};
use crate::model::{Config, EgressNAT, Rule};

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

fn h(ip: Ipv4Addr) -> u32 {
    ipv4_to_host_order_for_test(ip)
}

fn map<'a>(coll: &'a veer_ebpf::Collection, name: &str) -> Option<&'a Map> {
    coll.maps.get(name)
}

// ---- kernel_tc_flow_cache_prog_linux_test.go ----

/// A case's change to the flow entry before the run (Go `mutate`).
type Mutate = Box<dyn Fn(&mut TcFlowValueV4, u64)>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    EgressNAT,
    PortForward,
    Transparent,
}

struct Case {
    name: &'static str,
    kind: Kind,
    reply: bool,
    full_cone: bool,
    dst_mac: Option<[u8; 6]>,
    key_if: u32,
    parent_of: Vec<(u32, u32)>,
    hints: u32,
    mutate: Option<Mutate>,
    hit: bool,
}

impl Case {
    fn new(name: &'static str, kind: Kind, reply: bool, key_if: u32, hit: bool) -> Case {
        Case { name, kind, reply, full_cone: false, dst_mac: None, key_if, parent_of: Vec::new(), hints: 0, mutate: None, hit }
    }
}

// TestTCFlowCacheServesOnlyMatchingPackets: the dispatchers send a packet
// straight from its flow entry's fast-path record only when the packet
// arrives like the recorded one did: same port and destination MAC, a
// current record (window and generation), a length the next hop takes and,
// for a full-cone front entry, the recorded destination. A reply entering a
// bridge port finds its entry under the port's parent. Everything else goes
// on to the full dispatcher.
#[test]
#[ignore = "root: loads the embedded tc object's dispatchers"]
fn root_tc_flow_cache_serves_only_matching_packets() {
    let Some(coll) = load_tc_programs_for_test(&[KERNEL_FORWARD_DISPATCH_PROGRAM_NAME, KERNEL_REPLY_DISPATCH_PROGRAM_NAME]) else { return };
    let forward_prog = &coll.programs[KERNEL_FORWARD_DISPATCH_PROGRAM_NAME];
    let reply_prog = &coll.programs[KERNEL_REPLY_DISPATCH_PROGRAM_NAME];
    let (flows, state, parents, diag, hints) = (
        map(&coll, KERNEL_FLOWS_MAP_NAME_V4),
        map(&coll, KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME),
        map(&coll, KERNEL_IF_PARENT_MAP_NAME),
        map(&coll, KERNEL_DIAG_MAP_NAME),
        map(&coll, KERNEL_TC_IFINDEX_HINTS_MAP_NAME),
    );
    let (Some(flows), Some(state), Some(parents), Some(diag), Some(hints)) = (flows, state, parents, diag, hints) else {
        panic!("dispatcher maps: flows={} state={} parent={} diag={} hints={}", flows.is_some(), state.is_some(), parents.is_some(), diag.is_some(), hints.is_some());
    };
    // BPF_PROG_TEST_RUN runs on the loopback device unless told otherwise.
    const ARRIVAL: u32 = 1;
    const PARENT: u32 = 9;
    const GENERATION: u32 = 3;
    state.put(&0u32, &TcFlowCacheStateV4 { generation: GENERATION, enabled: 1 }).expect("write cache state");
    let router_mac = [0x02, 0, 0, 0, 0, 0xaa];
    let other_mac = [0x02, 0, 0, 0, 0, 0xbb];
    let next_hop_mac = [0x02, 0, 0, 0, 0, 0xcc];
    let out_mac = [0x02, 0, 0, 0, 0, 0xdd];
    let client = Ipv4Addr::new(192, 0, 2, 10);
    // For port forwards, remote is the front address the client connects to.
    let remote = Ipv4Addr::new(198, 51, 100, 7);
    let nat_addr = Ipv4Addr::new(203, 0, 113, 1);
    let backend = Ipv4Addr::new(10, 0, 0, 5);
    let (client_port, remote_port, nat_port, backend_port) = (51000u16, 443u16, 40000u16, 8443u16);
    // Entries are stamped a little in the past: the BPF clock can read
    // behind user space's monotonic clock, and the window check, rightly,
    // does not trust a last_seen_ns from its future.
    const RECENTLY: u64 = 200_000_000;
    let restamp = |generation: u32, ago: u64| -> Mutate {
        Box::new(move |v: &mut TcFlowValueV4, now: u64| {
            v.last_seen_ns = now - ago;
            v.fast.stamp = flow_fast_stamp_for_test(v.last_seen_ns, generation);
        })
    };
    let mutate = |f: fn(&mut TcFlowValueV4)| -> Option<Mutate> { Some(Box::new(move |v: &mut TcFlowValueV4, _: u64| f(v))) };
    use Kind::*;
    let cases = vec![
        Case::new("reply", EgressNAT, true, ARRIVAL, true),
        Case { parent_of: vec![(ARRIVAL, PARENT)], ..Case::new("reply under the port's parent", EgressNAT, true, PARENT, true) },
        Case { parent_of: vec![(ARRIVAL, PARENT)], mutate: mutate(|v| v.fast.in_if_index = 4), ..Case::new("reply from another port", EgressNAT, true, PARENT, false) },
        Case { dst_mac: Some(other_mac), ..Case::new("reply for another MAC", EgressNAT, true, ARRIVAL, false) },
        Case { mutate: Some(restamp(GENERATION, 2_000_000_000)), ..Case::new("reply after the window", EgressNAT, true, ARRIVAL, false) },
        Case { mutate: Some(restamp(GENERATION - 1, RECENTLY)), ..Case::new("reply under a stale generation", EgressNAT, true, ARRIVAL, false) },
        Case { mutate: mutate(|v| v.fast.stamp = 0), ..Case::new("reply while the record is written", EgressNAT, true, ARRIVAL, false) },
        Case { mutate: mutate(|v| v.flags |= KERNEL_FLOW_FLAG_REPLY_CLOSING), ..Case::new("reply of a closing flow", EgressNAT, true, ARRIVAL, false) },
        Case { mutate: mutate(|v| v.fast.max_len = 59), ..Case::new("reply too long for the next hop", EgressNAT, true, ARRIVAL, false) },
        Case::new("forward", EgressNAT, false, ARRIVAL, true),
        Case { dst_mac: Some(other_mac), ..Case::new("forward for another MAC", EgressNAT, false, ARRIVAL, false) },
        Case { mutate: mutate(|v| v.client_port = 51000 + 1), ..Case::new("forward of another session", EgressNAT, false, ARRIVAL, false) },
        Case { full_cone: true, ..Case::new("full-cone forward", EgressNAT, false, ARRIVAL, true) },
        Case { full_cone: true, mutate: mutate(|v| v.fast.dst_addr += 1), ..Case::new("full-cone forward to another destination", EgressNAT, false, ARRIVAL, false) },
        Case {
            full_cone: true,
            hints: KERNEL_TC_IFINDEX_HINT_KNOWN | KERNEL_TC_IFINDEX_HINT_RULE_ANY,
            ..Case::new("full-cone forward on an interface without full-cone rules", EgressNAT, false, ARRIVAL, false)
        },
        Case::new("port forward", PortForward, false, ARRIVAL, true),
        Case { dst_mac: Some(other_mac), ..Case::new("port forward for another MAC", PortForward, false, ARRIVAL, false) },
        Case::new("port forward reply", PortForward, true, ARRIVAL, true),
        Case { mutate: Some(restamp(GENERATION - 1, RECENTLY)), ..Case::new("port forward reply under a stale generation", PortForward, true, ARRIVAL, false) },
        Case::new("transparent reply", Transparent, true, ARRIVAL, true),
        Case { parent_of: vec![(ARRIVAL, PARENT)], ..Case::new("transparent reply under the port's parent", Transparent, true, PARENT, true) },
        Case { mutate: mutate(|v| v.flags |= KERNEL_FLOW_FLAG_REPLY_CLOSING), ..Case::new("transparent reply of a closing flow", Transparent, true, ARRIVAL, false) },
        Case { mutate: mutate(|v| v.client_port = 51000 + 1), ..Case::new("transparent reply to another client", Transparent, true, ARRIVAL, false) },
    ];
    for tc in cases {
        let name = tc.name;
        let now = monotonic_now_ns_for_test();
        let seen = now - RECENTLY;
        let mut value = TcFlowValueV4 {
            client_addr: h(client),
            client_port,
            front_addr: h(remote),
            front_port: remote_port,
            nat_addr: h(nat_addr),
            nat_port,
            flags: KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_EGRESS_NAT,
            last_seen_ns: seen,
            session_id: 77,
            fast: TcFlowFastV4 {
                stamp: flow_fast_stamp_for_test(seen, GENERATION),
                out_if_index: 42,
                in_if_index: ARRIVAL,
                max_len: 1500,
                dmac: next_hop_mac,
                smac: out_mac,
                in_dmac: router_mac,
                ..Default::default()
            },
            ..Default::default()
        };
        let dst_mac = tc.dst_mac.unwrap_or(router_mac);
        match tc.kind {
            PortForward => value.flags = KERNEL_FLOW_FLAG_FULL_NAT,
            Transparent => {
                value.flags = 0;
                (value.nat_addr, value.nat_port) = (0, 0);
            }
            EgressNAT => {}
        }
        // Where the reply comes from: the remote host, or a port forward's backend.
        let (reply_src, reply_src_port) = if tc.kind != EgressNAT { (backend, backend_port) } else { (remote, remote_port) };
        let key_of = |src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16| TcFlowKeyV4 {
            if_index: tc.key_if,
            src_addr: h(src),
            dst_addr: h(dst),
            src_port,
            dst_port,
            proto: IPPROTO_UDP,
            pad: [0; 3],
        };
        let (key, frame) = if tc.reply && tc.kind == Transparent {
            value.in_if_index = 7;
            (key_of(backend, client, backend_port, client_port), flow_cache_test_frame(dst_mac, backend, client, backend_port, client_port))
        } else if tc.reply {
            value.in_if_index = 7;
            (key_of(reply_src, nat_addr, reply_src_port, nat_port), flow_cache_test_frame(dst_mac, reply_src, nat_addr, reply_src_port, nat_port))
        } else {
            value.flags |= KERNEL_FLOW_FLAG_FRONT_ENTRY;
            value.in_if_index = ARRIVAL;
            let mut key = key_of(client, remote, client_port, remote_port);
            if tc.full_cone {
                value.flags |= KERNEL_FLOW_FLAG_FULL_CONE;
                value.fast.dst_addr = h(remote);
                (key.dst_addr, key.dst_port) = (0, 0);
            }
            if tc.kind == PortForward {
                (value.fast.dst_addr, value.fast.dst_port) = (h(backend), backend_port);
            }
            (key, flow_cache_test_frame(dst_mac, client, remote, client_port, remote_port))
        };
        if let Some(mutate) = &tc.mutate {
            mutate(&mut value, now);
        }
        flows.put(&key, &value).unwrap_or_else(|err| panic!("{name}: write flow entry: {err}"));
        for (child, parent) in &tc.parent_of {
            parents.put(child, parent).unwrap_or_else(|err| panic!("{name}: write parent mapping: {err}"));
        }
        hints.put(&ARRIVAL, &tc.hints).unwrap_or_else(|err| panic!("{name}: write interface hints: {err}"));

        let prog = if tc.reply { reply_prog } else { forward_prog };
        let before = flow_cache_hits_for_test(diag);
        let (ret, out) = run_program_for_test(prog, &frame);
        let hits = flow_cache_hits_for_test(diag) - before;
        // Go's per-case cleanups.
        let _ = flows.delete(&key);
        for (child, _) in &tc.parent_of {
            let _ = parents.delete(child);
        }
        let _ = hints.put(&ARRIVAL, &0u32);

        // The reply program passes on what is no reply: a packet whose
        // connection it does not know, and the other direction of a
        // full-NAT connection, whose entry it finds under the same key.
        if !tc.reply {
            let entry = flows.put(&key, &value);
            let known = run_program_for_test(reply_prog, &frame);
            let _ = flows.delete(&key);
            entry.unwrap_or_else(|err| panic!("{name}: write flow entry again: {err}"));
            for (what, (ret, out)) in [("in the other direction", known), ("of no connection", run_program_for_test(reply_prog, &frame))] {
                assert!(ret == TC_ACT_UNSPEC && out == frame, "{name}: packet {what} through the reply program: returned {}, changed {}", ret as i32, out != frame);
            }
            assert_eq!(flow_cache_hits_for_test(diag) - before, hits, "{name}: flow cache hits of the reply program");
        }

        if !tc.hit {
            assert_eq!(hits, 0, "{name}: flow cache served a packet its record does not describe (returned {})", ret as i32);
            // The forward dispatcher finds no rule for it and passes it on untouched.
            if !tc.reply {
                assert!(ret == TC_ACT_UNSPEC && out == frame, "{name}: declined forward packet: returned {}, changed {}", ret as i32, out != frame);
            }
            continue;
        }
        assert!(hits == 1 && ret == TC_ACT_REDIRECT, "{name}: returned {} with {hits} flow cache hits, want a redirect from the record", ret as i32);
        assert!(out[0..6] == next_hop_mac && out[6..12] == out_mac, "{name}: MACs = {:02x?} -> {:02x?}, want {out_mac:02x?} -> {next_hop_mac:02x?}", &out[6..12], &out[0..6]);
        let (mut want_src, mut want_src_port, mut want_dst, mut want_dst_port) = (nat_addr, nat_port, remote, remote_port);
        if tc.kind == PortForward {
            (want_dst, want_dst_port) = (backend, backend_port);
        }
        if tc.reply {
            // Every reply leaves from the address the client sent to.
            (want_src, want_src_port, want_dst, want_dst_port) = (remote, remote_port, client, client_port);
        }
        assert_eq!(Ipv4Addr::new(out[26], out[27], out[28], out[29]), want_src, "{name}: source");
        assert_eq!(u16::from_be_bytes([out[34], out[35]]), want_src_port, "{name}: source port");
        assert_eq!(Ipv4Addr::new(out[30], out[31], out[32], out[33]), want_dst, "{name}: destination");
        assert_eq!(u16::from_be_bytes([out[36], out[37]]), want_dst_port, "{name}: destination port");
        assert_eq!(u16::from_be_bytes([out[24], out[25]]), ipv4_header_checksum_for_test(&out[14..34]), "{name}: IPv4 checksum");
    }
}

type MutateV6 = Box<dyn Fn(&mut TcFlowValueV6, u64)>;

// TestTCFlowCacheV6ServesOnlyMatchingPackets: the IPv6 programs serve port
// forwards from their records too: a forward packet translated to the
// backend its record names, a reply back to the client from the address it
// sent to. A packet the record does not describe goes on to the full path.
#[test]
#[ignore = "root: loads the embedded tc object's IPv6 programs"]
fn root_tc_flow_cache_v6_serves_only_matching_packets() {
    let Some(coll) = load_tc_programs_for_test(&[KERNEL_FORWARD_PROGRAM_NAME_V6, KERNEL_REPLY_PROGRAM_NAME_V6]) else { return };
    let forward_prog = &coll.programs[KERNEL_FORWARD_PROGRAM_NAME_V6];
    let reply_prog = &coll.programs[KERNEL_REPLY_PROGRAM_NAME_V6];
    let (flows, state, diag) = (map(&coll, KERNEL_FLOWS_MAP_NAME_V6), map(&coll, KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME), map(&coll, KERNEL_DIAG_MAP_NAME));
    let (Some(flows), Some(state), Some(diag)) = (flows, state, diag) else {
        panic!("IPv6 program maps: flows={} state={} diag={}", flows.is_some(), state.is_some(), diag.is_some());
    };
    const ARRIVAL: u32 = 1;
    const GENERATION: u32 = 5;
    state.put(&0u32, &TcFlowCacheStateV4 { generation: GENERATION, enabled: 1 }).expect("write cache state");
    let router_mac = [0x02, 0, 0, 0, 0, 0xaa];
    let other_mac = [0x02, 0, 0, 0, 0, 0xbb];
    let next_hop_mac = [0x02, 0, 0, 0, 0, 0xcc];
    let out_mac = [0x02, 0, 0, 0, 0, 0xdd];
    let client: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let front: Ipv6Addr = "2001:db8:2::1".parse().unwrap();
    let nat_addr: Ipv6Addr = "2001:db8:3::1".parse().unwrap();
    let backend: Ipv6Addr = "2001:db8:4::5".parse().unwrap();
    let (client_port, front_port, nat_port, backend_port) = (51000u16, 443u16, 40000u16, 8443u16);
    const RECENTLY: u64 = 200_000_000;
    let boxed = |f: fn(&mut TcFlowValueV6, u64)| -> Option<MutateV6> { Some(Box::new(f)) };
    let cases: Vec<(&str, bool, Option<[u8; 6]>, Option<MutateV6>, bool)> = vec![
        ("forward", false, None, None, true),
        ("forward for another MAC", false, Some(other_mac), None, false),
        (
            "forward under a stale generation",
            false,
            None,
            boxed(|v, now| {
                v.last_seen_ns = now - RECENTLY;
                v.fast.stamp = flow_fast_stamp_for_test(v.last_seen_ns, GENERATION - 1);
            }),
            false,
        ),
        (
            "forward after the window",
            false,
            None,
            boxed(|v, now| {
                v.last_seen_ns = now - 2_000_000_000;
                v.fast.stamp = flow_fast_stamp_for_test(v.last_seen_ns, GENERATION);
            }),
            false,
        ),
        ("forward too long for the next hop", false, None, boxed(|v, _| v.fast.max_len = 60), false),
        ("reply", true, None, None, true),
        ("reply of a closing flow", true, None, boxed(|v, _| v.flags |= KERNEL_FLOW_FLAG_REPLY_CLOSING), false),
        ("reply from another port", true, None, boxed(|v, _| v.fast.in_if_index = 4), false),
    ];
    for (name, reply, dst_mac, mutate, hit) in cases {
        let now = monotonic_now_ns_for_test();
        let seen = now - RECENTLY;
        let mut value = TcFlowValueV6 {
            client_addr: client.octets(),
            client_port,
            front_addr: front.octets(),
            front_port,
            nat_addr: nat_addr.octets(),
            nat_port,
            flags: KERNEL_FLOW_FLAG_FULL_NAT,
            last_seen_ns: seen,
            session_id: 77,
            fast: TcFlowFastV6 {
                stamp: flow_fast_stamp_for_test(seen, GENERATION),
                out_if_index: 42,
                in_if_index: ARRIVAL,
                max_len: 1500,
                dmac: next_hop_mac,
                smac: out_mac,
                in_dmac: router_mac,
                ..Default::default()
            },
            ..Default::default()
        };
        let dst_mac = dst_mac.unwrap_or(router_mac);
        let key_of = |src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16| TcFlowKeyV6 {
            if_index: ARRIVAL,
            src_addr: src.octets(),
            dst_addr: dst.octets(),
            src_port,
            dst_port,
            proto: IPPROTO_UDP,
            pad: [0; 3],
        };
        let (key, frame) = if reply {
            value.in_if_index = 7;
            (key_of(backend, nat_addr, backend_port, nat_port), flow_cache_test_frame_v6(dst_mac, backend, nat_addr, backend_port, nat_port))
        } else {
            value.flags |= KERNEL_FLOW_FLAG_FRONT_ENTRY;
            value.in_if_index = ARRIVAL;
            (value.fast.dst_addr, value.fast.dst_port) = (backend.octets(), backend_port);
            (key_of(client, front, client_port, front_port), flow_cache_test_frame_v6(dst_mac, client, front, client_port, front_port))
        };
        if let Some(mutate) = &mutate {
            mutate(&mut value, now);
        }
        flows.put(&key, &value).unwrap_or_else(|err| panic!("{name}: write flow entry: {err}"));
        let prog = if reply { reply_prog } else { forward_prog };
        let before = flow_cache_hits_for_test(diag);
        let (ret, out) = run_program_for_test(prog, &frame);
        let hits = flow_cache_hits_for_test(diag) - before;
        // As in the IPv4 test: the reply program passes on what is no reply.
        if !reply {
            let (ret, out) = run_program_for_test(reply_prog, &frame);
            assert!(ret == TC_ACT_UNSPEC && out == frame, "{name}: forward packet through the reply program: returned {}, changed {}", ret as i32, out != frame);
            assert_eq!(flow_cache_hits_for_test(diag) - before, hits, "{name}: flow cache hits of the reply program");
        }
        let _ = flows.delete(&key);
        if !hit {
            assert_eq!(hits, 0, "{name}: flow cache served a packet its record does not describe (returned {})", ret as i32);
            continue;
        }
        assert!(hits == 1 && ret == TC_ACT_REDIRECT, "{name}: returned {} with {hits} flow cache hits, want a redirect from the record", ret as i32);
        assert!(out[0..6] == next_hop_mac && out[6..12] == out_mac, "{name}: MACs = {:02x?} -> {:02x?}, want {out_mac:02x?} -> {next_hop_mac:02x?}", &out[6..12], &out[0..6]);
        let (want_src, want_src_port, want_dst, want_dst_port) = if reply { (front, front_port, client, client_port) } else { (nat_addr, nat_port, backend, backend_port) };
        let addr = |bytes: &[u8]| Ipv6Addr::from(<[u8; 16]>::try_from(bytes).unwrap());
        assert_eq!(addr(&out[22..38]), want_src, "{name}: source");
        assert_eq!(addr(&out[38..54]), want_dst, "{name}: destination");
        assert_eq!(u16::from_be_bytes([out[54], out[55]]), want_src_port, "{name}: source port");
        assert_eq!(u16::from_be_bytes([out[56], out[57]]), want_dst_port, "{name}: destination port");
    }
}

veer_ebpf::pod! {
    /// struct tc_l2_key_v4.
    #[derive(Debug, PartialEq, Eq, Hash)]
    struct TcL2KeyV4 {
        if_index: u32,
        src_addr: u32,
        dst_addr: u32,
    }
}

veer_ebpf::pod! {
    /// struct tc_l2_value_v4.
    #[derive(Debug, PartialEq, Eq, Hash)]
    struct TcL2ValueV4 {
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        out_if_index: u32,
        max_len: u32,
        pad: u32,
        confirmed_ns: u64,
    }
}

/// What a transparent forward's packet meets.
struct TransparentSetup {
    hints: u32,
    rule_key: TcRuleKeyV4,
    rule: Option<TcRuleValueV4>,
    flow_key: TcFlowKeyV4,
    flow: Option<TcFlowValueV4>,
    /// tc_l2_cache_v4's entry toward the backend.
    hop: Option<TcL2ValueV4>,
    local_mac: Option<[u8; 6]>,
    parent_of_out: Option<u32>,
    now: u64,
}

/// A case's change to the setup the fast path serves.
type TransparentChange<'a> = Box<dyn Fn(&mut TransparentSetup) + 'a>;

// A transparent port forward's packet toward the backend leaves from the fast
// path when its rule names a flow inside the fast-path window that this
// client opened through this front address and interface, and the next hop is
// the rule's own or one the FIB confirmed within a window. Everything else
// goes on to the full dispatcher, except a packet no rule can take, which is
// passed on untouched at once. The fast path leaves the flow's one entry,
// which the replies are recorded in, as it was. The same holds for the program
// attached when every IPv4 rule is transparent.
#[test]
#[ignore = "root: loads the embedded tc object's dispatchers"]
fn root_tc_flow_cache_serves_transparent_forward_packets() {
    for program in [KERNEL_FORWARD_DISPATCH_PROGRAM_NAME, KERNEL_FORWARD_PROGRAM_NAME] {
        tc_flow_cache_serves_transparent_forward_packets(program);
    }
}

fn tc_flow_cache_serves_transparent_forward_packets(program: &str) {
    let Some(coll) = load_tc_programs_with_stats_for_test(true, &[program]) else { return };
    let prog = &coll.programs[program];
    let the = |name: &str| map(&coll, name).unwrap_or_else(|| panic!("{program} uses no {name} map"));
    let (flows, rules, hints, diag) = (the(KERNEL_FLOWS_MAP_NAME_V4), the(KERNEL_RULES_MAP_NAME), the(KERNEL_TC_IFINDEX_HINTS_MAP_NAME), the(KERNEL_DIAG_MAP_NAME));
    let (hops, local_macs, parents, stats) = (the("tc_l2_cache_v4"), the(KERNEL_LOCAL_MAC_MAP_NAME), the(KERNEL_IF_PARENT_MAP_NAME), the(KERNEL_STATS_MAP_NAME));
    the(KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME).put(&0u32, &TcFlowCacheStateV4 { generation: 3, enabled: 1 }).expect("write cache state");
    // BPF_PROG_TEST_RUN runs on the loopback device unless told otherwise.
    const ARRIVAL: u32 = 1;
    const OUT: u32 = 42;
    const BRIDGE: u32 = 9;
    const RULE_ID: u32 = 7;
    const RECENTLY: u64 = 200_000_000;
    const LONG_AGO: u64 = 2_000_000_000;
    let router_mac = [0x02, 0, 0, 0, 0, 0xaa];
    let other_mac = [0x02, 0, 0, 0, 0, 0xbb];
    let (rule_dst_mac, rule_src_mac) = ([0x02, 0, 0, 0, 0, 0xcc], [0x02, 0, 0, 0, 0, 0xdd]);
    let (hop_dst_mac, hop_src_mac) = ([0x02, 0, 0, 0, 0, 0xee], [0x02, 0, 0, 0, 0, 0xef]);
    let client = Ipv4Addr::new(192, 0, 2, 10);
    let front = Ipv4Addr::new(198, 51, 100, 7);
    let backend = Ipv4Addr::new(10, 0, 0, 5);
    let (client_port, front_port, backend_port) = (51000u16, 443u16, 8443u16);
    let exact = KERNEL_TC_IFINDEX_HINT_KNOWN | KERNEL_TC_IFINDEX_HINT_RULE_EXACT | KERNEL_TC_IFINDEX_HINT_TRANSPARENT;
    let any_addr = KERNEL_TC_IFINDEX_HINT_KNOWN | KERNEL_TC_IFINDEX_HINT_RULE_ANY_ADDR | KERNEL_TC_IFINDEX_HINT_TRANSPARENT;

    // The two ways a rule can differ: its next hop comes from the FIB (and
    // it counts no traffic), or it takes any address of the interface.
    fn rule(s: &mut TransparentSetup) -> &mut TcRuleValueV4 {
        s.rule.as_mut().expect("a rule")
    }
    fn flow(s: &mut TransparentSetup) -> &mut TcFlowValueV4 {
        s.flow.as_mut().expect("a flow")
    }
    let from_fib = |s: &mut TransparentSetup, confirmed_ago: u64, max_len: u32| {
        rule(s).flags = 0;
        s.hop = Some(TcL2ValueV4 { dst_mac: hop_dst_mac, src_mac: hop_src_mac, out_if_index: OUT, max_len, pad: 0, confirmed_ns: s.now - confirmed_ago });
    };
    let any_address = |s: &mut TransparentSetup, local_mac: [u8; 6]| {
        s.hints = any_addr;
        s.rule_key.dst_addr = 0;
        s.local_mac = Some(local_mac);
    };
    let rule_macs = Some((rule_dst_mac, rule_src_mac));
    let hop_macs = Some((hop_dst_mac, hop_src_mac));
    // The MACs a served packet leaves with; None: not served.
    let cases: Vec<(&str, TransparentChange<'_>, Option<([u8; 6], [u8; 6])>)> = vec![
        ("the rule names the next hop", Box::new(|_| {}), rule_macs),
        ("beside full NAT rules", Box::new(|s| s.hints |= KERNEL_TC_IFINDEX_HINT_FRONT), rule_macs),
        ("an any-address rule", Box::new(|s| any_address(s, router_mac)), rule_macs),
        (
            "an any-address rule, beside an exact one",
            Box::new(|s| {
                any_address(s, router_mac);
                s.hints |= exact;
            }),
            rule_macs,
        ),
        (
            "a flow under the out interface's bridge",
            Box::new(|s| {
                s.parent_of_out = Some(BRIDGE);
                s.flow_key.if_index = BRIDGE;
            }),
            rule_macs,
        ),
        ("a next hop the FIB confirmed", Box::new(|s| from_fib(s, RECENTLY, 1500)), hop_macs),
        ("a next hop confirmed too long ago", Box::new(|s| from_fib(s, LONG_AGO, 1500)), None),
        ("a next hop never confirmed", Box::new(|s| {
                let now = s.now;
                from_fib(s, now, 1500)
            }), None),
        ("a packet too long for the next hop", Box::new(|s| from_fib(s, RECENTLY, 59)), None),
        ("no next hop yet", Box::new(|s| rule(s).flags = 0), None),
        ("an any-address rule and another MAC", Box::new(|s| any_address(s, other_mac)), None),
        (
            "an interface without transparent rules",
            Box::new(|s| s.hints = KERNEL_TC_IFINDEX_HINT_KNOWN | KERNEL_TC_IFINDEX_HINT_RULE_EXACT | KERNEL_TC_IFINDEX_HINT_FRONT),
            None,
        ),
        ("no flow yet", Box::new(|s| s.flow = None), None),
        ("a flow after its window", Box::new(|s| flow(s).last_seen_ns -= LONG_AGO), None),
        ("a closing flow", Box::new(|s| flow(s).flags |= KERNEL_FLOW_FLAG_REPLY_CLOSING), None),
        ("another rule's flow", Box::new(|s| flow(s).rule_id += 1), None),
        ("a flow through another front port", Box::new(|s| flow(s).front_port += 1), None),
        ("a flow through another front address", Box::new(|s| flow(s).front_addr += 1), None),
        ("a flow from another interface", Box::new(|s| flow(s).in_if_index += 1), None),
        ("a full NAT flow under the key", Box::new(|s| flow(s).flags |= KERNEL_FLOW_FLAG_FULL_NAT), None),
        ("a passthrough rule", Box::new(|s| rule(s).flags = KERNEL_RULE_FLAG_PASSTHROUGH), None),
        ("a full NAT rule", Box::new(|s| rule(s).flags |= KERNEL_RULE_FLAG_FULL_NAT), None),
        ("no rule", Box::new(|s| s.rule = None), None),
        (
            "no rule, beside an any-address one",
            Box::new(|s| {
                s.hints |= any_addr;
                s.rule = None;
            }),
            None,
        ),
        (
            "no rule for the port, beside one for the whole interface",
            Box::new(|s| {
                s.hints |= KERNEL_TC_IFINDEX_HINT_RULE_ANY;
                s.rule = None;
            }),
            None,
        ),
    ];
    let mut failures = Vec::new();
    for (name, change, want) in &cases {
        let now = monotonic_now_ns_for_test();
        let mut s = TransparentSetup {
            hints: exact,
            rule_key: TcRuleKeyV4 { if_index: ARRIVAL, dst_addr: h(front), dst_port: front_port, proto: IPPROTO_UDP, pad: 0 },
            rule: Some(TcRuleValueV4 {
                rule_id: RULE_ID,
                backend_addr: h(backend),
                backend_port,
                flags: KERNEL_RULE_FLAG_BRIDGE_L2 | KERNEL_RULE_FLAG_TRAFFIC_STATS,
                out_if_index: OUT,
                src_mac: rule_src_mac,
                dst_mac: rule_dst_mac,
                revision: 1,
                ..Default::default()
            }),
            flow_key: TcFlowKeyV4 {
                if_index: OUT,
                src_addr: h(backend),
                dst_addr: h(client),
                src_port: backend_port,
                dst_port: client_port,
                proto: IPPROTO_UDP,
                pad: [0; 3],
            },
            flow: Some(TcFlowValueV4 {
                rule_id: RULE_ID,
                front_addr: h(front),
                front_port,
                client_addr: h(client),
                client_port,
                in_if_index: ARRIVAL,
                last_seen_ns: now - RECENTLY,
                rule_revision: 1,
                session_id: 77,
                ..Default::default()
            }),
            hop: None,
            local_mac: None,
            parent_of_out: None,
            now,
        };
        change(&mut s);
        let hop_key = TcL2KeyV4 { if_index: OUT, src_addr: h(client), dst_addr: h(backend) };
        hints.put(&ARRIVAL, &s.hints).expect("write interface hints");
        if let Some(rule) = &s.rule {
            rules.put(&s.rule_key, rule).expect("write rule");
        }
        if let Some(flow) = &s.flow {
            flows.put(&s.flow_key, flow).expect("write flow entry");
        }
        if let Some(hop) = &s.hop {
            hops.put(&hop_key, hop).expect("write next hop");
        }
        if let Some(mac) = s.local_mac {
            local_macs.put(&ARRIVAL, &KernelLocalMACValue { mac, pad: [0; 2] }).expect("write local MAC");
        }
        if let Some(parent) = s.parent_of_out {
            parents.put(&OUT, &parent).expect("write parent mapping");
        }
        let frame = flow_cache_test_frame(router_mac, client, front, client_port, front_port);
        let bytes_in = || -> u64 {
            stats.lookup_per_cpu::<u32, KernelStatsValueV4>(&RULE_ID).map(|values| values.iter().map(|value| value.bytes_in).sum()).unwrap_or(0)
        };
        let (hits_before, bytes_before) = (flow_cache_hits_for_test(diag), bytes_in());
        let (ret, out) = run_program_for_test(prog, &frame);
        let (hits, counted) = (flow_cache_hits_for_test(diag) - hits_before, bytes_in() - bytes_before);
        let entry = flows.lookup::<TcFlowKeyV4, TcFlowValueV4>(&s.flow_key).ok();
        // Every case starts from empty maps; the core may have made a flow
        // under another key.
        for key in flows.keys().expect("list flow entries") {
            let _ = flows.delete_raw(&key);
        }
        let _ = rules.delete(&s.rule_key);
        let _ = hops.delete(&hop_key);
        let _ = local_macs.delete(&ARRIVAL);
        let _ = parents.delete(&OUT);
        let _ = hints.put(&ARRIVAL, &0u32);

        let mut check = |ok: bool, what: String| {
            if !ok {
                failures.push(format!("{name}: {what}"));
            }
        };
        let Some((dst_mac, src_mac)) = want else {
            check(hits == 0, format!("{hits} flow cache hits (returned {})", ret as i32));
            if s.rule.is_none() {
                check(ret == TC_ACT_UNSPEC && out == frame, format!("returned {}, changed {}", ret as i32, out != frame));
            }
            continue;
        };
        check(hits == 1 && ret == TC_ACT_REDIRECT, format!("returned {} with {hits} flow cache hits, want a redirect from the fast path", ret as i32));
        check(out[0..6] == *dst_mac && out[6..12] == *src_mac, format!("MACs = {:02x?} -> {:02x?}, want {src_mac:02x?} -> {dst_mac:02x?}", &out[6..12], &out[0..6]));
        let source = (Ipv4Addr::new(out[26], out[27], out[28], out[29]), u16::from_be_bytes([out[34], out[35]]));
        let destination = (Ipv4Addr::new(out[30], out[31], out[32], out[33]), u16::from_be_bytes([out[36], out[37]]));
        check((source, destination) == ((client, client_port), (backend, backend_port)), format!("{source:?} -> {destination:?}"));
        check(u16::from_be_bytes([out[24], out[25]]) == ipv4_header_checksum_for_test(&out[14..34]), "IPv4 checksum".into());
        check(entry == s.flow, format!("the flow's entry changed: {entry:?}, was {:?}", s.flow));
        let counts = s.rule.is_some_and(|rule| rule.flags & KERNEL_RULE_FLAG_TRAFFIC_STATS != 0);
        let want_bytes = if counts { (frame.len() - 42) as u64 } else { 0 };
        check(counted == want_bytes, format!("counted {counted} bytes of traffic, want {want_bytes}"));
    }
    assert!(failures.is_empty(), "{program}:\n{}", failures.join("\n"));
}

// A full NAT forward whose rule names its next hop (the member port its
// bridge learned the backend on) is recorded with that hop: the first packet
// inside the window takes the full path and records, the next one leaves from
// the record, both the same way, and a packet after the window takes the full
// path again. For IPv4 and IPv6 alike.
#[test]
#[ignore = "root: loads the embedded tc object's forward programs"]
fn root_tc_flow_cache_records_the_next_hop_a_rule_names() {
    const ARRIVAL: u32 = 1;
    const OUT: u32 = 42;
    const RECENTLY: u64 = 200_000_000;
    const LONG_AGO: u64 = 2_000_000_000;
    let router_mac = [0x02, 0, 0, 0, 0, 0xaa];
    let (dst_mac, src_mac) = ([0x02, 0, 0, 0, 0, 0xcc], [0x02, 0, 0, 0, 0, 0xdd]);
    let (client_port, front_port, nat_port, backend_port) = (51000u16, 443u16, 40000u16, 8443u16);
    let rule_flags = KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_BRIDGE_L2;
    let state = TcFlowCacheStateV4 { generation: 3, enabled: 1 };
    // Two packets inside the window, then one after it.
    let exchange = |family: &str, prog: &veer_ebpf::Program, diag: &Map, frame: &[u8], expire: &dyn Fn()| {
        let mut outputs = Vec::new();
        for (step, want_hits) in [("the packet that records", 0), ("the next packet", 1), ("a packet after the window", 0)] {
            if outputs.len() == 2 {
                expire();
            }
            let before = flow_cache_hits_for_test(diag);
            let (ret, out) = run_program_for_test(prog, frame);
            let hits = flow_cache_hits_for_test(diag) - before;
            assert!(ret == TC_ACT_REDIRECT && hits == want_hits, "{family}, {step}: returned {} with {hits} flow cache hits, want {want_hits}", ret as i32);
            assert!(out[0..6] == dst_mac && out[6..12] == src_mac, "{family}, {step}: MACs {:02x?} -> {:02x?}", &out[6..12], &out[0..6]);
            outputs.push(out);
        }
        assert_eq!(outputs[0], outputs[1], "{family}: the record sends as the full path does");
        assert_eq!(outputs[0], outputs[2], "{family}: the full path after the window");
    };

    let Some(coll) = load_tc_programs_for_test(&[KERNEL_FORWARD_DISPATCH_PROGRAM_NAME]) else { return };
    let the = |name: &str| map(&coll, name).unwrap_or_else(|| panic!("the dispatcher uses no {name} map"));
    the(KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME).put(&0u32, &state).expect("write cache state");
    let (client, front) = (Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(198, 51, 100, 7));
    let (nat_addr, backend) = (Ipv4Addr::new(203, 0, 113, 1), Ipv4Addr::new(10, 0, 0, 5));
    let rule = TcRuleValueV4 {
        rule_id: 7,
        backend_addr: h(backend),
        backend_port,
        flags: rule_flags,
        out_if_index: OUT,
        nat_addr: h(nat_addr),
        src_mac,
        dst_mac,
        revision: 1,
        ..Default::default()
    };
    let rule_key = TcRuleKeyV4 { if_index: ARRIVAL, dst_addr: h(front), dst_port: front_port, proto: IPPROTO_UDP, pad: 0 };
    the(KERNEL_RULES_MAP_NAME).put(&rule_key, &rule).expect("write rule");
    let flows = the(KERNEL_FLOWS_MAP_NAME_V4);
    let key = |if_index: u32, src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16| TcFlowKeyV4 {
        if_index,
        src_addr: h(src),
        dst_addr: h(dst),
        src_port,
        dst_port,
        proto: IPPROTO_UDP,
        pad: [0; 3],
    };
    let front_key = key(ARRIVAL, client, front, client_port, front_port);
    let reply_key = key(OUT, backend, nat_addr, backend_port, nat_port);
    let put_flow = |ago: u64| {
        let reply = TcFlowValueV4 {
            rule_id: 7,
            front_addr: h(front),
            front_port,
            client_addr: h(client),
            client_port,
            nat_addr: h(nat_addr),
            nat_port,
            in_if_index: ARRIVAL,
            flags: KERNEL_FLOW_FLAG_FULL_NAT,
            last_seen_ns: monotonic_now_ns_for_test() - ago,
            rule_revision: 1,
            session_id: 77,
            ..Default::default()
        };
        flows.put(&reply_key, &reply).expect("write reply entry");
        // The front entry keeps the record it holds.
        let fast = flows.lookup::<TcFlowKeyV4, TcFlowValueV4>(&front_key).map(|front| front.fast).unwrap_or_default();
        flows.put(&front_key, &TcFlowValueV4 { flags: reply.flags | KERNEL_FLOW_FLAG_FRONT_ENTRY, fast, ..reply }).expect("write front entry");
    };
    put_flow(RECENTLY);
    let frame = flow_cache_test_frame(router_mac, client, front, client_port, front_port);
    exchange("IPv4", &coll.programs[KERNEL_FORWARD_DISPATCH_PROGRAM_NAME], the(KERNEL_DIAG_MAP_NAME), &frame, &|| put_flow(LONG_AGO));

    let Some(coll) = load_tc_programs_for_test(&[KERNEL_FORWARD_PROGRAM_NAME_V6]) else { return };
    let the = |name: &str| map(&coll, name).unwrap_or_else(|| panic!("the IPv6 program uses no {name} map"));
    the(KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME).put(&0u32, &state).expect("write cache state");
    let addr = |text: &str| text.parse::<Ipv6Addr>().unwrap();
    let (client, front, nat_addr, backend) = (addr("2001:db8:1::10"), addr("2001:db8:2::1"), addr("2001:db8:3::1"), addr("2001:db8:4::5"));
    let rule = TcRuleValueV6 {
        rule_id: 7,
        backend_addr: backend.octets(),
        backend_port,
        flags: rule_flags,
        out_if_index: OUT,
        nat_addr: nat_addr.octets(),
        src_mac,
        dst_mac,
        revision: 1,
    };
    let rule_key = TcRuleKeyV6 { if_index: ARRIVAL, dst_addr: front.octets(), dst_port: front_port, proto: IPPROTO_UDP, pad: 0 };
    the(KERNEL_RULES_MAP_NAME_V6).put(&rule_key, &rule).expect("write rule");
    let flows = the(KERNEL_FLOWS_MAP_NAME_V6);
    let key = |if_index: u32, src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16| TcFlowKeyV6 {
        if_index,
        src_addr: src.octets(),
        dst_addr: dst.octets(),
        src_port,
        dst_port,
        proto: IPPROTO_UDP,
        pad: [0; 3],
    };
    let front_key = key(ARRIVAL, client, front, client_port, front_port);
    let reply_key = key(OUT, backend, nat_addr, backend_port, nat_port);
    let put_flow = |ago: u64| {
        let reply = TcFlowValueV6 {
            rule_id: 7,
            front_addr: front.octets(),
            front_port,
            client_addr: client.octets(),
            client_port,
            nat_addr: nat_addr.octets(),
            nat_port,
            in_if_index: ARRIVAL,
            flags: KERNEL_FLOW_FLAG_FULL_NAT,
            last_seen_ns: monotonic_now_ns_for_test() - ago,
            rule_revision: 1,
            session_id: 77,
            ..Default::default()
        };
        flows.put(&reply_key, &reply).expect("write reply entry");
        let fast = flows.lookup::<TcFlowKeyV6, TcFlowValueV6>(&front_key).map(|front| front.fast).unwrap_or_default();
        flows.put(&front_key, &TcFlowValueV6 { flags: reply.flags | KERNEL_FLOW_FLAG_FRONT_ENTRY, fast, ..reply }).expect("write front entry");
    };
    put_flow(RECENTLY);
    let frame = flow_cache_test_frame_v6(router_mac, client, front, client_port, front_port);
    exchange("IPv6", &coll.programs[KERNEL_FORWARD_PROGRAM_NAME_V6], the(KERNEL_DIAG_MAP_NAME), &frame, &|| put_flow(LONG_AGO));
}

// ---- the integration helpers ----

/// Go `ipv4TCPFlowCounter`: counts the frames of one direction of an IPv4
/// TCP flow entering an interface. The interface's rx_packets would also
/// count ARP and IPv6 neighbour, router and MLD frames, which no IPv4 hook
/// sees.
struct Ipv4TcpFlowCounter {
    sock: Arc<OwnedFd>,
    wake: Option<OwnedFd>,
    handle: Option<JoinHandle<Result<u64, String>>>,
}

/// The classic BPF program that takes no frame (`ret #0`).
fn reject_all_filter() -> [socket2::SockFilter; 1] {
    [socket2::SockFilter::new(0x06, 0, 0, 0)]
}

/// Go `openIPv4TCPFlowCounter`: starts counting the IPv4 TCP frames from
/// `src` to `dst` that enter `if_name`, on a packet socket bound to every
/// protocol: those see each frame before the TC ingress hook, so they also
/// count the frames that TC redirects.
///
/// Go opened the socket with protocol 0 (it receives nothing until the
/// bind names ETH_P_ALL); veer-app binds with the interface's address from
/// getifaddrs, whose protocol 0 keeps the socket's, so the socket is opened
/// with ETH_P_ALL behind a filter that takes nothing, bound, emptied, and
/// only then given the flow's filter: the count starts there. [`close`]
/// puts the empty filter back, so the frames counted are those queued
/// before it, as Go's PACKET_STATISTICS read counted those received before
/// it.
///
/// [`close`]: Ipv4TcpFlowCounter::close
fn open_ipv4_tcp_flow_counter(if_name: &str, src: &str, dst: &str) -> Ipv4TcpFlowCounter {
    use rustix::event::{PollFd, PollFlags, Timespec};
    use veer_netservice::{assemble_filter, build_packet_socket_equality_filter, run_filter, PacketSocketEqualityCheck};
    let src: Ipv4Addr = src.parse().unwrap_or_else(|_| panic!("flow {src} -> {dst} is not IPv4"));
    let dst: Ipv4Addr = dst.parse().unwrap_or_else(|_| panic!("flow {src} -> {dst} is not IPv4"));
    let program = build_packet_socket_equality_filter(&[
        PacketSocketEqualityCheck { offset: 12, size: 2, value: 0x0800 },
        PacketSocketEqualityCheck { offset: 14 + 9, size: 1, value: IPPROTO_TCP as u32 },
        PacketSocketEqualityCheck { offset: 14 + 12, size: 4, value: u32::from(src) },
        PacketSocketEqualityCheck { offset: 14 + 16, size: 4, value: u32::from(dst) },
    ]);
    let raw = assemble_filter(&program).unwrap_or_else(|err| panic!("assemble packet filter: {err:#}"));
    let filter: Vec<socket2::SockFilter> = raw.iter().map(|f| socket2::SockFilter::new(f.code, f.jt, f.jf, f.k)).collect();
    let ifindex = veer_sys::netlink::link_by_name(if_name).unwrap_or_else(|err| panic!("resolve {if_name}: {err:#}")).attrs().index as usize;
    // The interface's link-layer address to bind to: veer-app builds no
    // sockaddr_ll itself.
    let address: LinkAddr = nix::ifaddrs::getifaddrs()
        .unwrap_or_else(|err| panic!("getifaddrs: {err}"))
        .filter_map(|entry| entry.address.and_then(|address| address.as_link_addr().copied()))
        .find(|address| address.ifindex() == ifindex)
        .unwrap_or_else(|| panic!("{if_name} has no link-layer address to bind to"));
    let protocol = std::num::NonZeroU32::new(0x0003u16.to_be() as u32).map(rustix::net::Protocol::from_raw);
    let fd = rustix::net::socket_with(rustix::net::AddressFamily::PACKET, rustix::net::SocketType::RAW, rustix::net::SocketFlags::CLOEXEC, protocol)
        .unwrap_or_else(|err| panic!("open packet socket: {err}"));
    socket2::SockRef::from(&fd).attach_filter(&reject_all_filter()).unwrap_or_else(|err| panic!("attach packet filter: {err}"));
    if rustix::net::sockopt::set_socket_recv_buffer_size_force(&fd, 32 << 20).is_err() {
        let _ = rustix::net::sockopt::set_socket_recv_buffer_size(&fd, 32 << 20);
    }
    nix::sys::socket::bind(fd.as_raw_fd(), &address as &dyn SockaddrLike).unwrap_or_else(|err| panic!("bind packet socket to {if_name}: {err}"));
    // What came before the empty filter, from any interface, is no count.
    let mut buf = [0u8; 256];
    loop {
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        match rustix::event::poll(&mut fds, Some(&Timespec { tv_sec: 0, tv_nsec: 0 })) {
            Ok(0) => break,
            Ok(_) => {
                let _ = nix::sys::socket::recvfrom::<LinkAddr>(fd.as_raw_fd(), &mut buf);
            }
            Err(rustix::io::Errno::INTR) => {}
            Err(err) => panic!("poll packet socket: {err}"),
        }
    }
    socket2::SockRef::from(&fd).attach_filter(&filter).unwrap_or_else(|err| panic!("attach packet filter: {err}"));
    let sock = Arc::new(fd);
    let (wake_read, wake_write) = rustix::pipe::pipe().unwrap_or_else(|err| panic!("pipe: {err}"));
    let thread_sock = sock.clone();
    let handle = std::thread::spawn(move || -> Result<u64, String> {
        let fd = &*thread_sock;
        let mut count = 0u64;
        let mut buf = [0u8; 256];
        loop {
            let (frame, woken) = {
                let mut fds = [PollFd::new(fd, PollFlags::IN), PollFd::new(&wake_read, PollFlags::IN)];
                match rustix::event::poll(&mut fds, None) {
                    Ok(_) => (fds[0].revents().contains(PollFlags::IN), !fds[1].revents().is_empty()),
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(err) => return Err(format!("poll: {err}")),
                }
            };
            // The frames queued before close count, also once it woke us.
            if !frame {
                if woken {
                    return Ok(count);
                }
                continue;
            }
            let (n, from) = match nix::sys::socket::recvfrom::<LinkAddr>(fd.as_raw_fd(), &mut buf) {
                Ok(read) => read,
                Err(nix::errno::Errno::EINTR) | Err(nix::errno::Errno::EAGAIN) => continue,
                Err(err) => return Err(format!("read packet socket: {err}")),
            };
            if from.is_some_and(|from| from.ifindex() == ifindex) && run_filter(&program, &buf[..n.min(buf.len())]) != 0 {
                count += 1;
            }
        }
    });
    Ipv4TcpFlowCounter { sock, wake: Some(wake_write), handle: Some(handle) }
}

impl Ipv4TcpFlowCounter {
    /// Ends the count: no frame is queued after this.
    fn stop(&mut self) {
        let _ = socket2::SockRef::from(&*self.sock).attach_filter(&reject_all_filter());
        if let Some(wake) = self.wake.take() {
            let _ = rustix::io::write(&wake, &[1]);
        }
    }

    /// Go `close`: stops the count and returns the frames counted.
    fn close(mut self) -> u64 {
        self.stop();
        self.handle.take().unwrap().join().unwrap_or_else(|_| Err("packet counter panicked".into())).unwrap_or_else(|err| panic!("{err}"))
    }
}

impl Drop for Ipv4TcpFlowCounter {
    fn drop(&mut self) {
        self.stop();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Go `flowFastTCPRecords`: per key ifindex of the TCP flow entries that
/// hold a fast-path record, the arrival ifindex each record was made for.
/// Retired records carry no stamp.
fn flow_fast_tcp_records(m: &Map) -> BTreeMap<u32, Vec<u32>> {
    let mut records: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut iter = m.iterate();
    while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
        if key.proto == IPPROTO_TCP && value.fast.stamp != 0 {
            records.entry(key.if_index).or_default().push(value.fast.in_if_index);
        }
    }
    if let Some(err) = iter.into_err() {
        panic!("read flow entries: {err}");
    }
    records
}

fn count(records: &BTreeMap<u32, Vec<u32>>, ifindex: u32) -> usize {
    records.get(&ifindex).map(Vec::len).unwrap_or(0)
}

fn link_index(name: &str) -> u32 {
    veer_sys::netlink::link_by_name(name).unwrap_or_else(|err| panic!("resolve {name}: {err:#}")).attrs().index as u32
}

/// Go's skip when a command is missing.
fn require_commands(commands: &[&str]) -> bool {
    for command in commands {
        if veer_sys::cmdexec::look_path(command).is_none() {
            eprintln!("skipped: {command} command is required");
            return false;
        }
    }
    true
}

fn assert_running_tc(results: &KernelRuleApplyResults, id: i64, context: &str) {
    let result = results.get(&id).cloned().unwrap_or_default();
    assert!(result.running && result.engine == KERNEL_ENGINE_TC && result.error.is_empty(), "{context} = {result:?}, want running tc");
}

/// The bridge of Go `moveEgressNATUplinkIntoBridge`, deleted when dropped.
struct UplinkBridge(String);

impl Drop for UplinkBridge {
    fn drop(&mut self) {
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.0]);
    }
}

/// Go `moveEgressNATUplinkIntoBridge`: makes the uplink a port of a new
/// bridge that takes over its address and neighbours.
fn move_egress_nat_uplink_into_bridge(t: &EgressNATIntegrationTopology) -> UplinkBridge {
    let bridge = UplinkBridge(truncate_if_name(format!("fwub{}", std::process::id() % 100000)));
    let name = bridge.0.as_str();
    run_dataplane_perf_cmd(&["ip", "link", "del", name]);
    let backend_peer_mac = must_read_dataplane_perf_netns_mac(&t.backend_ns, &t.backend_ns_if);
    must_run_dataplane_perf_cmd(&["ip", "link", "add", name, "type", "bridge"]);
    must_run_dataplane_perf_cmd(&["ip", "addr", "del", &format!("{EGRESS_NAT_UPLINK_ADDR}/24"), "dev", &t.uplink_host_if]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.uplink_host_if, "master", name]);
    must_run_dataplane_perf_cmd(&["ip", "addr", "add", &format!("{EGRESS_NAT_UPLINK_ADDR}/24"), "dev", name]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", name, "up"]);
    must_run_dataplane_perf_cmd(&["ip", "route", "replace", &format!("{EGRESS_NAT_BACKEND_ADDR}/32"), "dev", name, "src", EGRESS_NAT_UPLINK_ADDR]);
    must_run_dataplane_perf_cmd(&["ip", "neigh", "replace", EGRESS_NAT_BACKEND_ADDR, "lladdr", &backend_peer_mac, "dev", name, "nud", "permanent"]);
    let bridge_mac = must_read_host_interface_mac(name);
    must_run_dataplane_perf_cmd(&[
        "ip", "netns", "exec", &t.backend_ns, "ip", "neigh", "replace", EGRESS_NAT_UPLINK_ADDR, "lladdr", &bridge_mac, "dev", &t.backend_ns_if, "nud", "permanent",
    ]);
    bridge
}

fn egress_nat_rule(t: &EgressNATIntegrationTopology, out_interface: &str, nat_type: &str) -> Rule {
    build_egress_nat_synthetic_rule(
        &EgressNAT {
            id: 1,
            parent_interface: t.bridge_if.clone(),
            out_interface: out_interface.to_string(),
            out_source_ip: EGRESS_NAT_UPLINK_ADDR.into(),
            protocol: "tcp".into(),
            nat_type: nat_type.into(),
            enabled: true,
            ..Default::default()
        },
        &t.child_host_if,
        1,
        "tcp",
    )
}

fn flow_cache_config() -> Config {
    Config { kernel_tc_flow_cache_setting: Some(Box::new(true)), ..Default::default() }
}

/// Polls `check` every 10 ms until it holds or `timeout` passes.
fn wait_until(timeout: Duration, mut check: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if check() {
            return true;
        }
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

// ---- kernel_tc_flow_cache_linux_test.go ----

// TestEgressNATTCFlowCacheServesEstablishedTCP: with the flow cache on,
// established egress NAT packets in both directions leave straight from
// their flow entries' fast-path records, and a closing connection retires
// the records. With the uplink in a bridge, replies enter a port and their
// entry is keyed by the bridge, so the record names the port the packets
// arrive on.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_flow_cache_serves_established_tcp() {
    if !require_commands(&["ip"]) {
        return;
    }
    for nat_type in [EGRESS_NAT_TYPE_SYMMETRIC, EGRESS_NAT_TYPE_FULL_CONE] {
        for bridged in [false, true] {
            eprintln!("=== {nat_type}{}", if bridged { "/bridged-uplink" } else { "" });
            egress_nat_tc_flow_cache_serves_established_tcp(nat_type, bridged);
        }
    }
}

fn egress_nat_tc_flow_cache_serves_established_tcp(nat_type: &str, bridged: bool) {
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let bridge = bridged.then(|| move_egress_nat_uplink_into_bridge(&topology));
    let out_interface = bridge.as_ref().map(|bridge| bridge.0.clone()).unwrap_or_else(|| topology.uplink_host_if.clone());

    let rt = Tc::new(&flow_cache_config());
    let rule = egress_nat_rule(&topology, &out_interface, nat_type);
    let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    assert_running_tc(&results, rule.id, "egress NAT result");
    let coll = rt.coll();
    let (Some(flows), Some(diag), Some(forward_prog), Some(reply_prog)) = (
        map(&coll, KERNEL_FLOWS_MAP_NAME_V4),
        map(&coll, KERNEL_DIAG_MAP_NAME),
        coll.programs.get(KERNEL_FORWARD_DISPATCH_PROGRAM_NAME),
        coll.programs.get(KERNEL_REPLY_DISPATCH_PROGRAM_NAME),
    ) else {
        panic!("flow map, diag map or dispatch programs are unavailable");
    };
    let child = link_index(&topology.child_host_if);
    let uplink = link_index(&topology.uplink_host_if);
    // The reply entry is keyed by the rule's out interface, also when
    // replies enter one of its ports.
    let out = link_index(&out_interface);
    let _stats = match veer_ebpf::sys::enable_run_stats() {
        Ok(fd) => fd,
        Err(err) => {
            eprintln!("skipped: BPF run statistics are unavailable: {err}");
            return;
        }
    };

    let stream = start_egress_nat_tc_stream(&topology, 240);
    if !wait_until(Duration::from_secs(3), || {
        let records = flow_fast_tcp_records(flows);
        count(&records, child) > 0 && count(&records, out) > 0
    }) {
        panic!(
            "fast-path records per key ifindex = {:?}, want both {} and {out_interface}\n{}",
            flow_fast_tcp_records(flows),
            topology.child_host_if,
            stream.logs()
        );
    }
    let records = flow_fast_tcp_records(flows);
    for arrival in records.get(&out).cloned().unwrap_or_default() {
        assert_eq!(arrival, uplink, "reply records under {out_interface} name arrivals {:?}, want {}={uplink}", records.get(&out), topology.uplink_host_if);
    }

    let runs = || -> (u64, u64, u64) {
        let stats = |prog: &veer_ebpf::Program| prog.stats().unwrap_or_else(|err| panic!("read program statistics: {err}")).run_count;
        (flow_cache_hits_for_test(diag), stats(forward_prog), stats(reply_prog))
    };
    // The stream's packets in both directions, counted where they enter the
    // router: the client's at the child, the backend's at the uplink port.
    let sent = open_ipv4_tcp_flow_counter(&topology.child_host_if, EGRESS_NAT_CLIENT_ADDR, EGRESS_NAT_BACKEND_ADDR);
    let replied = open_ipv4_tcp_flow_counter(&topology.uplink_host_if, EGRESS_NAT_BACKEND_ADDR, EGRESS_NAT_UPLINK_ADDR);
    let (hits_before, forward_before, reply_before) = runs();
    std::thread::sleep(Duration::from_secs(1));
    let (hits_after, forward_after, reply_after) = runs();
    let packets = sent.close() + replied.close();
    let hits = hits_after - hits_before;
    eprintln!(
        "within one second the stream sent {packets} packets, {hits} left from fast-path records; the forward dispatcher ran {} times, the reply dispatcher {}",
        forward_after - forward_before,
        reply_after - reply_before
    );
    // Each direction still takes the full path for the first packet of a
    // window and the next one, which records; everything else must leave
    // from the records.
    assert!(!(packets < 50 || hits > packets || hits * 3 < packets * 2), "{hits} of {packets} stream packets left from fast-path records, want most of them");

    stream.wait();

    // FIN and RST go through the full path, which retires both records.
    if !wait_until(Duration::from_secs(3), || flow_fast_tcp_records(flows).is_empty()) {
        panic!("fast-path records outlived the connection: {:?}", flow_fast_tcp_records(flows));
    }
}

// TestEgressNATTCFlowCacheSkipsPluginHookedInterface: a plugin hook on an
// interface's ingress keeps that interface out of the flow cache, so the
// hook sees every packet: no record for packets entering it. The other
// direction, without hooks, is still recorded.
#[test]
#[ignore = "root: needs clang, the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_flow_cache_skips_plugin_hooked_interface() {
    if !require_commands(&["ip"]) {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);

    let plugins_root = TempDir::new();
    let plugin_dir = copy_packet_observer_plugin(&plugins_root.0);
    // The bridge serves no rule: the core runs there only for the hook.
    set_pipeline_attach_interfaces(&plugin_dir, &[&topology.child_host_if, &topology.bridge_if]);
    if !compile_bpf_object_from_source(&plugin_dir.join("packet_observer.bpf.c"), &plugin_dir.join("packet_observer.o")) {
        return;
    }
    let cfg = Config { kernel_tc_flow_cache_setting: Some(Box::new(true)), ..pipeline_cfg(&plugins_root.0) };
    let rt = Tc::new(&cfg);
    let rule = egress_nat_rule(&topology, &topology.uplink_host_if, EGRESS_NAT_TYPE_SYMMETRIC);
    let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    assert_running_tc(&results, rule.id, "egress NAT result");
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachmentMode; plugin snapshot = {:?}", rt.plugin_snapshot());
    let coll = rt.coll();
    let flows = map(&coll, KERNEL_FLOWS_MAP_NAME_V4).expect("flow map is unavailable");
    let child = link_index(&topology.child_host_if);
    let uplink = link_index(&topology.uplink_host_if);
    let bridge = link_index(&topology.bridge_if);
    let mut core_on = BTreeSet::new();
    for att in rt.attachments() {
        let Some(key) = att.key() else { continue };
        if key.parent != HANDLE_MIN_INGRESS {
            continue;
        }
        assert!(!key.is_flow_cache(), "a flow cache program is attached: {key:?}");
        core_on.insert(key.link_index as u32);
    }
    for (index, name) in [(bridge, &topology.bridge_if), (child, &topology.child_host_if), (uplink, &topology.uplink_host_if)] {
        assert!(core_on.contains(&index), "core attached on ingress of ifindexes {core_on:?}, want {name} too");
    }

    let stream = start_egress_nat_tc_stream(&topology, 240);
    let hooked = || {
        let n = count(&flow_fast_tcp_records(flows), child);
        assert_eq!(n, 0, "flow cache recorded {n} entries for {}, whose ingress runs a plugin hook", topology.child_host_if);
    };
    if !wait_until(Duration::from_secs(3), || {
        hooked();
        count(&flow_fast_tcp_records(flows), uplink) > 0
    }) {
        panic!(
            "fast-path records per key ifindex = {:?}, want the reply direction on {} recorded\n{}",
            flow_fast_tcp_records(flows),
            topology.uplink_host_if,
            stream.logs()
        );
    }
    // Established traffic keeps entering the hooked interface without a
    // record appearing for it.
    std::thread::sleep(Duration::from_millis(500));
    hooked();
    stream.wait();
}

/// Go `logPortForwardFlowCacheState`: the attachment mode, the cache state,
/// the TCP flow entries and the next hops the full paths kept.
fn log_port_forward_flow_cache_state(rt: &Tc) {
    let coll = rt.coll();
    eprintln!("attachment mode {:?}", rt.mode().as_str());
    if let Some(state) = map(&coll, KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME).and_then(|m| m.lookup::<u32, TcFlowCacheStateV4>(&0).ok()) {
        eprintln!("cache state {state:?}");
    }
    if let Some(flows) = map(&coll, KERNEL_FLOWS_MAP_NAME_V4) {
        let mut iter = flows.iterate();
        while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
            if key.proto == IPPROTO_TCP {
                eprintln!("flow {key:?} flags={:#x} last_seen={} fast={:?}", value.flags, value.last_seen_ns, value.fast);
            }
        }
    }
    if let Some(l2) = map(&coll, "tc_l2_cache_v4") {
        eprintln!("tc_l2_cache_v4 entries {}", l2.keys().map(|keys| keys.len()).unwrap_or(0));
    }
    if let Some(values) = map(&coll, KERNEL_DIAG_MAP_NAME).and_then(|m| m.lookup_per_cpu::<u32, KernelDiagValueV4>(&0).ok()) {
        eprintln!("diag {:?}", aggregate_kernel_per_cpu_diag(&values));
    }
}

// TestPortForwardTCFlowCacheServesEstablishedTCP: port forwards in the flow
// cache. With full NAT, the packets of an established connection leave from
// fast-path records in both directions, the forward ones translated to the
// backend their record names. With a transparent rule only the replies have
// records: its flow entry is keyed by the reply, and a forward packet leaves
// from the fast path by its rule and that entry. The records go with the
// connection.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_port_forward_tc_flow_cache_serves_established_tcp() {
    if !require_commands(&["ip"]) {
        return;
    }
    for transparent in [false, true] {
        eprintln!("=== {}", if transparent { "transparent" } else { "fullnat" });
        port_forward_tc_flow_cache_serves_established_tcp(transparent);
    }
}

fn port_forward_tc_flow_cache_serves_established_tcp(transparent: bool) {
    let topology = setup_dataplane_perf_topology();
    seed_dataplane_perf_neighbors(&topology);
    let backend = start_dataplane_perf_backend(&topology);

    let rt = Tc::new(&flow_cache_config());
    let rule = Rule {
        id: 1,
        in_interface: topology.client_host_if.clone(),
        in_ip: DATAPLANE_PERF_FRONT_ADDR.into(),
        in_port: DATAPLANE_PERF_FRONT_PORT,
        out_interface: topology.backend_host_if.clone(),
        out_ip: DATAPLANE_PERF_BACKEND_ADDR.into(),
        out_port: DATAPLANE_PERF_BACKEND_PORT,
        protocol: "tcp".into(),
        transparent,
        enabled: true,
        engine_preference: RULE_ENGINE_KERNEL.into(),
        ..Default::default()
    };
    let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    assert_running_tc(&results, rule.id, "port forward result");
    let coll = rt.coll();
    let (Some(flows), Some(diag)) = (map(&coll, KERNEL_FLOWS_MAP_NAME_V4), map(&coll, KERNEL_DIAG_MAP_NAME)) else {
        panic!("flow or diag map is unavailable");
    };
    let front = link_index(&topology.client_host_if);
    let back = link_index(&topology.backend_host_if);

    let target = format!("{DATAPLANE_PERF_FRONT_ADDR}:{DATAPLANE_PERF_FRONT_PORT}");
    let client = start_tc_rule_mutation_steady_client_with_duration(&topology.client_ns, &target, Duration::from_secs(3));
    client.wait_ready();

    // A full-NAT forward record sits in the front entry, keyed by the
    // interface packets enter; every reply record in the entry keyed by the
    // backend's interface.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let records = flow_fast_tcp_records(flows);
        if count(&records, back) > 0 && (transparent || count(&records, front) > 0) {
            assert!(!(transparent && count(&records, front) > 0), "a transparent rule recorded entries keyed by {}: {records:?}", topology.client_host_if);
            break;
        }
        if Instant::now() > deadline {
            log_port_forward_flow_cache_state(&rt);
            panic!(
                "fast-path records per key ifindex = {records:?}, want {}={back} and, with full NAT, {}={front}\nbackend logs:\n{}",
                topology.backend_host_if,
                topology.client_host_if,
                backend.logs()
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    // The replies leave the backend for the NAT address with full NAT, for
    // the client itself with a transparent rule.
    let reply_dst = if transparent { DATAPLANE_PERF_CLIENT_ADDR } else { DATAPLANE_PERF_BACKEND_HOST };
    let sent = open_ipv4_tcp_flow_counter(&topology.client_host_if, DATAPLANE_PERF_CLIENT_ADDR, DATAPLANE_PERF_FRONT_ADDR);
    let replied = open_ipv4_tcp_flow_counter(&topology.backend_host_if, DATAPLANE_PERF_BACKEND_ADDR, reply_dst);
    let hits_before = flow_cache_hits_for_test(diag);
    std::thread::sleep(Duration::from_secs(1));
    let hits = flow_cache_hits_for_test(diag) - hits_before;
    let (forward_packets, reply_packets) = (sent.close(), replied.close());
    eprintln!("within one second {forward_packets} forward and {reply_packets} reply packets entered, {hits} left from the fast path");
    // Each direction still takes the full path for the first packet of a
    // window and the next one, which records or asks the FIB again. One
    // direction alone cannot reach two thirds of both.
    let served = forward_packets + reply_packets;
    assert!(
        !(served < 50 || hits > served || hits * 3 < served * 2),
        "{hits} packets left from the fast path, want most of the {served} (forward {forward_packets}, reply {reply_packets})"
    );

    if let Err(err) = client.wait() {
        panic!("steady client failed: {err}");
    }
    if !wait_until(Duration::from_secs(3), || flow_fast_tcp_records(flows).is_empty()) {
        panic!("fast-path records outlived the connection: {:?}", flow_fast_tcp_records(flows));
    }
}

// ---- kernel_tc_flow_cache_plugin_reload_linux_test.go ----

// TestEgressNATTCFlowCacheYieldsToHookAddedMidStream: a plugin hook that
// appears on an interface while its flows are cached must see every later
// packet entering it: the reload retires the records made for it, and none
// are made while the hook stays. Once the hook goes away again, the cache
// returns. Covers a hook scoped to the interface and a global one, and
// cls_bpf filters as well as tcx links.
#[test]
#[ignore = "root: needs clang, the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_flow_cache_yields_to_hook_added_mid_stream() {
    if !require_commands(&["ip"]) {
        return;
    }
    for (name, global, legacy_attach) in [
        ("scoped", false, false),
        ("global", true, false),
        // Kernels with tcx otherwise never detach a cls_bpf filter here.
        ("scoped-cls_bpf", false, true),
    ] {
        eprintln!("=== {name}");
        if !egress_nat_tc_flow_cache_yields_to_hook_added_mid_stream(global, legacy_attach) {
            return;
        }
    }
}

/// One case; false when clang is missing (the skip).
fn egress_nat_tc_flow_cache_yields_to_hook_added_mid_stream(global: bool, legacy_attach: bool) -> bool {
    // 360 cycles of 25 ms: the stream outlives both reloads.
    const STREAM_CYCLES: u32 = 360;
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);

    let plugins_root = TempDir::new();
    let plugin_dir = copy_packet_observer_plugin(&plugins_root.0);
    // The bridge serves no rule, so a hook there leaves the rule's
    // interfaces to the cache while keeping the plugin pipeline up.
    set_pipeline_attach_interfaces(&plugin_dir, &[&topology.bridge_if]);
    if !compile_bpf_object_from_source(&plugin_dir.join("packet_observer.bpf.c"), &plugin_dir.join("packet_observer.o")) {
        return false;
    }
    let mut cfg = Config { kernel_tc_flow_cache_setting: Some(Box::new(true)), ..pipeline_cfg(&plugins_root.0) };
    cfg.experimental.insert(EXPERIMENTAL_FEATURE_KERNEL_TC_LEGACY_ATTACH.to_string(), legacy_attach);
    let rt = Tc::new(&cfg);
    let rule = egress_nat_rule(&topology, &topology.uplink_host_if, EGRESS_NAT_TYPE_SYMMETRIC);
    let reconcile = |stage: &str| {
        let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile({stage}) error = {err:#}"));
        assert_running_tc(&results, rule.id, &format!("egress NAT result after {stage}"));
    };
    reconcile("initial");
    let coll = rt.coll();
    let (Some(flows), Some(state_map)) = (map(&coll, KERNEL_FLOWS_MAP_NAME_V4), map(&coll, KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME)) else {
        panic!("flow map or flow cache state is unavailable");
    };
    let child = link_index(&topology.child_host_if);
    // No reload attaches a program of its own for the cache, on any hook.
    let expect_no_cache_program = |stage: &str| {
        for att in rt.attachments() {
            if let Some(key) = att.key() {
                assert!(!key.is_flow_cache(), "{stage}: a flow cache program is attached at {key:?}");
            }
        }
    };
    // The child's front entries whose fast-path record is current: an
    // invalidation only bumps the generation, which leaves the old records
    // in place but unusable.
    let child_records = || -> usize {
        let state: TcFlowCacheStateV4 = state_map.lookup(&0u32).unwrap_or_else(|err| panic!("read flow cache state: {err}"));
        let mut current = 0;
        let mut iter = flows.iterate();
        while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
            if key.if_index == child && key.proto == IPPROTO_TCP && value.fast.stamp == flow_fast_stamp_for_test(value.last_seen_ns, state.generation) {
                current += 1;
            }
        }
        if let Some(err) = iter.into_err() {
            panic!("read flow entries: {err}");
        }
        current
    };
    let wait_for_child_records = |stage: &str, stream: &EgressNATTCStream| {
        if !wait_until(Duration::from_secs(3), || child_records() != 0) {
            panic!("{stage}: no current fast-path record for {}\n{}", topology.child_host_if, stream.logs());
        }
    };
    expect_no_cache_program("before the hook");

    let stream = start_egress_nat_tc_stream(&topology, STREAM_CYCLES);
    wait_for_child_records("before the hook", &stream);

    if global {
        set_pipeline_attach_interfaces(&plugin_dir, &[]);
    } else {
        set_pipeline_attach_interfaces(&plugin_dir, &[&topology.child_host_if]);
    }
    reconcile("adding the hook");
    expect_no_cache_program("after adding the hook");
    // The second invalidation runs one grace period after the reload.
    std::thread::sleep(2 * KERNEL_PLUGIN_PIPELINE_UPDATE_GRACE);
    let hook_packets = || -> u64 {
        let state = rt.state_for("packet_observer").expect("packet_observer has no runtime state");
        state
            .attachments
            .iter()
            .filter(|attachment| attachment.program == "packet_observer:tc_pre_forward")
            .filter_map(|attachment| attachment.metrics.as_ref())
            .map(|metrics| metrics.i_pv4.packets)
            .sum()
    };
    let hook_before = hook_packets();
    // The counter starts after the hook's count is read, and is read before
    // the hook's count is read again, so it covers no packet the hook could
    // not have counted.
    let forwarded = open_ipv4_tcp_flow_counter(&topology.child_host_if, EGRESS_NAT_CLIENT_ADDR, EGRESS_NAT_BACKEND_ADDR);
    let deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < deadline {
        let n = child_records();
        assert_eq!(n, 0, "flow cache holds {n} current records for {} after a hook was added there", topology.child_host_if);
        std::thread::sleep(Duration::from_millis(20));
    }
    let received = forwarded.close();
    let hook_seen = hook_packets() - hook_before;
    eprintln!("in one second with the hook, {} received {received} forwarded IPv4 packets and the hook saw {hook_seen} IPv4 packets", topology.child_host_if);
    // Every forwarded packet entering the interface passes the hook.
    assert!(
        !(received < 20 || hook_seen < received),
        "hook saw {hook_seen} IPv4 packets while {} received {received} forwarded IPv4 packets, want the hook to see all of them",
        topology.child_host_if
    );

    set_pipeline_attach_interfaces(&plugin_dir, &[&topology.bridge_if]);
    reconcile("removing the hook");
    expect_no_cache_program("after removing the hook");
    wait_for_child_records("after the hook was removed", &stream);
    stream.wait();
    true
}

// ---- hooks that only need new flows (flow_cache: "new_flows") ----

/// The packets the packet_observer hook ran on (IPv4, every slot of its
/// one program), from the plugin metrics map.
fn packet_observer_hook_packets(rt: &Tc) -> u64 {
    let state = rt.state_for("packet_observer").expect("packet_observer has no runtime state");
    state
        .attachments
        .iter()
        .filter(|attachment| attachment.program == "packet_observer:tc_pre_forward")
        .filter_map(|attachment| attachment.metrics.as_ref())
        .map(|metrics| metrics.i_pv4.packets)
        .sum()
}

// A pre_forward hook that declares flow_cache "new_flows" leaves its
// interface in the flow cache: an established egress NAT connection gets
// its fast-path records in both directions and most packets leave from
// them, as on an interface without hooks
// (root_egress_nat_tc_flow_cache_serves_established_tcp). The hook still
// runs, on the packets the cache does not serve: far fewer than the flow
// carries. The hook is scoped to the child alone, so its count (per slot,
// over every interface it runs on) compares with the packets entering the
// child.
#[test]
#[ignore = "root: needs clang, the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_flow_cache_serves_an_interface_with_a_new_flows_hook() {
    if !require_commands(&["ip"]) {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);

    let plugins_root = TempDir::new();
    let plugin_dir = copy_packet_observer_plugin(&plugins_root.0);
    set_pipeline_attach_interfaces(&plugin_dir, &[&topology.child_host_if]);
    set_pipeline_attach_flow_cache(&plugin_dir, Some("new_flows"));
    if !compile_bpf_object_from_source(&plugin_dir.join("packet_observer.bpf.c"), &plugin_dir.join("packet_observer.o")) {
        return;
    }
    let cfg = Config { kernel_tc_flow_cache_setting: Some(Box::new(true)), ..pipeline_cfg(&plugins_root.0) };
    let rt = Tc::new(&cfg);
    let rule = egress_nat_rule(&topology, &topology.uplink_host_if, EGRESS_NAT_TYPE_SYMMETRIC);
    let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    assert_running_tc(&results, rule.id, "egress NAT result");
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachmentMode; plugin snapshot = {:?}", rt.plugin_snapshot());
    let state = rt.state_for("packet_observer").expect("packet_observer has no runtime state");
    assert!(
        state.attachments.iter().any(|attachment| attachment.flow_cache == "new_flows"),
        "packet_observer attachments = {:?}, want the hook shown with flow_cache new_flows",
        state.attachments
    );
    let coll = rt.coll();
    let (Some(flows), Some(diag)) = (map(&coll, KERNEL_FLOWS_MAP_NAME_V4), map(&coll, KERNEL_DIAG_MAP_NAME)) else {
        panic!("flow or diag map is unavailable");
    };
    let child = link_index(&topology.child_host_if);
    let uplink = link_index(&topology.uplink_host_if);

    let stream = start_egress_nat_tc_stream(&topology, 240);
    if !wait_until(Duration::from_secs(3), || {
        let records = flow_fast_tcp_records(flows);
        count(&records, child) > 0 && count(&records, uplink) > 0
    }) {
        panic!(
            "fast-path records per key ifindex = {:?}, want both {} (new_flows hook) and {}\n{}",
            flow_fast_tcp_records(flows),
            topology.child_host_if,
            topology.uplink_host_if,
            stream.logs()
        );
    }

    let hook_before = packet_observer_hook_packets(&rt);
    let sent = open_ipv4_tcp_flow_counter(&topology.child_host_if, EGRESS_NAT_CLIENT_ADDR, EGRESS_NAT_BACKEND_ADDR);
    let replied = open_ipv4_tcp_flow_counter(&topology.uplink_host_if, EGRESS_NAT_BACKEND_ADDR, EGRESS_NAT_UPLINK_ADDR);
    let hits_before = flow_cache_hits_for_test(diag);
    std::thread::sleep(Duration::from_secs(1));
    let hits = flow_cache_hits_for_test(diag) - hits_before;
    let (forward_packets, reply_packets) = (sent.close(), replied.close());
    let hook_total = packet_observer_hook_packets(&rt);
    let hook_seen = hook_total - hook_before;
    let packets = forward_packets + reply_packets;
    eprintln!(
        "within one second the stream sent {forward_packets} forward and {reply_packets} reply packets, {hits} left from fast-path records; the new_flows hook saw {hook_seen} ({hook_total} since the chain was installed)"
    );
    // The bounds of root_egress_nat_tc_flow_cache_serves_established_tcp:
    // each direction takes the full path for the first packet of a window
    // and the next one, which records; everything else leaves from the
    // records.
    assert!(!(packets < 50 || hits > packets || hits * 3 < packets * 2), "{hits} of {packets} stream packets left from fast-path records, want most of them");
    // The hook ran (at least on the connection's SYN, which never takes the
    // cache) and, within the second, on those few full-path packets only:
    // the hook's window is the counters' and more, so the bound holds
    // however the two reads fall.
    assert!(hook_total >= 1, "the new_flows hook never ran");
    assert!(
        forward_packets >= 20 && hook_seen * 2 < forward_packets,
        "the new_flows hook saw {hook_seen} packets while {} received {forward_packets} forwarded packets, want fewer than half",
        topology.child_host_if
    );

    stream.wait();
    if !wait_until(Duration::from_secs(3), || flow_fast_tcp_records(flows).is_empty()) {
        panic!("fast-path records outlived the connection: {:?}", flow_fast_tcp_records(flows));
    }
}

// The cache stays off for an interface where any hook needs every packet:
// a new_flows hook next to a plain one on the same interface still leaves
// no record for packets entering it (the assertions of
// root_egress_nat_tc_flow_cache_skips_plugin_hooked_interface).
#[test]
#[ignore = "root: needs clang, the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_flow_cache_stays_off_next_to_a_hook_that_needs_every_packet() {
    if !require_commands(&["ip"]) {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);

    let plugins_root = TempDir::new();
    let plugin_dir = copy_packet_observer_plugin(&plugins_root.0);
    set_pipeline_attach_interfaces(&plugin_dir, &[&topology.child_host_if, &topology.bridge_if]);
    set_pipeline_attach_flow_cache(&plugin_dir, Some("new_flows"));
    // A second entry for the same program and interfaces, without the
    // declaration, after the first one in the stage.
    edit_pipeline_attach(&plugin_dir, |entries| {
        let Some(mut every) = entries.first().cloned() else { return false };
        let Some(object) = every.as_object_mut() else { return false };
        object.insert("id".into(), serde_json::json!("observe-every"));
        object.insert("priority".into(), serde_json::json!(20));
        object.remove("flow_cache");
        entries.push(every);
        true
    });
    if !compile_bpf_object_from_source(&plugin_dir.join("packet_observer.bpf.c"), &plugin_dir.join("packet_observer.o")) {
        return;
    }
    let cfg = Config { kernel_tc_flow_cache_setting: Some(Box::new(true)), ..pipeline_cfg(&plugins_root.0) };
    let rt = Tc::new(&cfg);
    let rule = egress_nat_rule(&topology, &topology.uplink_host_if, EGRESS_NAT_TYPE_SYMMETRIC);
    let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    assert_running_tc(&results, rule.id, "egress NAT result");
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachmentMode; plugin snapshot = {:?}", rt.plugin_snapshot());
    let state = rt.state_for("packet_observer").expect("packet_observer has no runtime state");
    let chained: Vec<(&str, &str)> = state.attachments.iter().map(|attachment| (attachment.hook_id.as_str(), attachment.flow_cache.as_str())).collect();
    assert!(
        chained.contains(&("observe-ingress", "new_flows")) && chained.contains(&("observe-every", "")),
        "packet_observer attachments (hook, flow_cache) = {chained:?}, want both hooks"
    );
    let coll = rt.coll();
    let flows = map(&coll, KERNEL_FLOWS_MAP_NAME_V4).expect("flow map is unavailable");
    let child = link_index(&topology.child_host_if);
    let uplink = link_index(&topology.uplink_host_if);

    let stream = start_egress_nat_tc_stream(&topology, 240);
    let hooked = || {
        let n = count(&flow_fast_tcp_records(flows), child);
        assert_eq!(n, 0, "flow cache recorded {n} entries for {}, where a hook that needs every packet runs", topology.child_host_if);
    };
    if !wait_until(Duration::from_secs(3), || {
        hooked();
        count(&flow_fast_tcp_records(flows), uplink) > 0
    }) {
        panic!(
            "fast-path records per key ifindex = {:?}, want the reply direction on {} recorded\n{}",
            flow_fast_tcp_records(flows),
            topology.uplink_host_if,
            stream.logs()
        );
    }
    std::thread::sleep(Duration::from_millis(500));
    hooked();
    stream.wait();
}

// A hook that stops declaring new_flows takes its interface out of the
// cache mid-stream: the reload settles the cache, so the records made for
// the interface go stale at once and none are made while the hook stays
// plain, and the hook sees every later packet entering it (the assertions
// of root_egress_nat_tc_flow_cache_yields_to_hook_added_mid_stream).
// Declaring it again brings the cache back.
#[test]
#[ignore = "root: needs clang, the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_flow_cache_yields_when_a_new_flows_hook_turns_plain() {
    if !require_commands(&["ip"]) {
        return;
    }
    // 360 cycles of 25 ms: the stream outlives both reloads.
    const STREAM_CYCLES: u32 = 360;
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);

    let plugins_root = TempDir::new();
    let plugin_dir = copy_packet_observer_plugin(&plugins_root.0);
    set_pipeline_attach_interfaces(&plugin_dir, &[&topology.child_host_if]);
    set_pipeline_attach_flow_cache(&plugin_dir, Some("new_flows"));
    if !compile_bpf_object_from_source(&plugin_dir.join("packet_observer.bpf.c"), &plugin_dir.join("packet_observer.o")) {
        return;
    }
    let cfg = Config { kernel_tc_flow_cache_setting: Some(Box::new(true)), ..pipeline_cfg(&plugins_root.0) };
    let rt = Tc::new(&cfg);
    let rule = egress_nat_rule(&topology, &topology.uplink_host_if, EGRESS_NAT_TYPE_SYMMETRIC);
    let reconcile = |stage: &str| {
        let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile({stage}) error = {err:#}"));
        assert_running_tc(&results, rule.id, &format!("egress NAT result after {stage}"));
    };
    reconcile("initial");
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachmentMode; plugin snapshot = {:?}", rt.plugin_snapshot());
    let coll = rt.coll();
    let (Some(flows), Some(state_map)) = (map(&coll, KERNEL_FLOWS_MAP_NAME_V4), map(&coll, KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME)) else {
        panic!("flow map or flow cache state is unavailable");
    };
    let child = link_index(&topology.child_host_if);
    // The child's front entries whose fast-path record is current: an
    // invalidation only bumps the generation.
    let child_records = || -> usize {
        let state: TcFlowCacheStateV4 = state_map.lookup(&0u32).unwrap_or_else(|err| panic!("read flow cache state: {err}"));
        let mut current = 0;
        let mut iter = flows.iterate();
        while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
            if key.if_index == child && key.proto == IPPROTO_TCP && value.fast.stamp == flow_fast_stamp_for_test(value.last_seen_ns, state.generation) {
                current += 1;
            }
        }
        if let Some(err) = iter.into_err() {
            panic!("read flow entries: {err}");
        }
        current
    };
    let wait_for_child_records = |stage: &str, stream: &EgressNATTCStream| {
        if !wait_until(Duration::from_secs(3), || child_records() != 0) {
            panic!("{stage}: no current fast-path record for {}\n{}", topology.child_host_if, stream.logs());
        }
    };

    let stream = start_egress_nat_tc_stream(&topology, STREAM_CYCLES);
    wait_for_child_records("with the new_flows hook", &stream);

    set_pipeline_attach_flow_cache(&plugin_dir, None);
    reconcile("the hook turning plain");
    // The second invalidation runs one grace period after the reload.
    std::thread::sleep(2 * KERNEL_PLUGIN_PIPELINE_UPDATE_GRACE);
    let hook_before = packet_observer_hook_packets(&rt);
    // The counter starts after the hook's count is read, and is read before
    // the hook's count is read again, so it covers no packet the hook could
    // not have counted.
    let forwarded = open_ipv4_tcp_flow_counter(&topology.child_host_if, EGRESS_NAT_CLIENT_ADDR, EGRESS_NAT_BACKEND_ADDR);
    let deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < deadline {
        let n = child_records();
        assert_eq!(n, 0, "flow cache holds {n} current records for {} after its hook turned plain", topology.child_host_if);
        std::thread::sleep(Duration::from_millis(20));
    }
    let received = forwarded.close();
    let hook_seen = packet_observer_hook_packets(&rt) - hook_before;
    eprintln!("in one second with the plain hook, {} received {received} forwarded IPv4 packets and the hook saw {hook_seen} IPv4 packets", topology.child_host_if);
    assert!(
        !(received < 20 || hook_seen < received),
        "hook saw {hook_seen} IPv4 packets while {} received {received} forwarded IPv4 packets, want the hook to see all of them",
        topology.child_host_if
    );

    set_pipeline_attach_flow_cache(&plugin_dir, Some("new_flows"));
    reconcile("the hook declaring new_flows again");
    wait_for_child_records("after the hook declared new_flows again", &stream);
    stream.wait();
}

// ---- the member ports of a bridge (kernel_tc_bridge_ports_linux.rs) ----

/// Per key ifindex of the TCP flow entries that hold a fast-path record,
/// the interface each record sends on.
fn flow_fast_tcp_out_interfaces(m: &Map) -> BTreeMap<u32, BTreeSet<u32>> {
    let mut out: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    let mut iter = m.iterate();
    while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
        if key.proto == IPPROTO_TCP && value.fast.stamp != 0 {
            out.entry(key.if_index).or_default().insert(value.fast.out_if_index);
        }
    }
    if let Some(err) = iter.into_err() {
        panic!("read flow entries: {err}");
    }
    out
}

// The replies of an egress NAT flow go to a guest behind the LAN bridge,
// which is what the FIB names for it. Their fast-path record names the
// member port the bridge learned the guest on, for as long as a packet sent
// there misses nothing the bridge would have done: a bridge that starts
// filtering VLANs gets its packets back at once, and the port is used again
// when it stops. With the veer_kfuncs module loaded the kernel resolves the
// VLAN filtering bridge instead, and the replies stay on the port.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_egress_nat_tc_flow_cache_sends_replies_straight_to_the_bridge_port() {
    use crate::kernel_tc_bridge_ports_linux::{bridge_fdb_entry, TcBridgePortKey, KERNEL_TC_BRIDGE_PORTS_MAP_NAME};
    if !require_commands(&["ip", "bridge"]) {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    // The dataplane takes the client's packets at the port, so the bridge
    // only learns the client from what else it sends; the test does not
    // wait for that.
    let client_mac = must_read_dataplane_perf_netns_mac(&topology.client_ns, &topology.client_ns_if);
    must_run_dataplane_perf_cmd(&["bridge", "fdb", "replace", &client_mac, "dev", &topology.child_host_if, "master", "static"]);
    let client_mac: [u8; 6] = client_mac
        .split(':')
        .map(|byte| u8::from_str_radix(byte, 16).unwrap())
        .collect::<Vec<u8>>()
        .try_into()
        .unwrap_or_else(|_| panic!("client MAC {client_mac:?}"));

    let rt = Tc::new(&flow_cache_config());
    let rule = egress_nat_rule(&topology, &topology.uplink_host_if, EGRESS_NAT_TYPE_SYMMETRIC);
    let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    assert_running_tc(&results, rule.id, "egress NAT result");
    let coll = rt.coll();
    let (Some(flows), Some(ports)) = (map(&coll, KERNEL_FLOWS_MAP_NAME_V4), map(&coll, KERNEL_TC_BRIDGE_PORTS_MAP_NAME)) else {
        panic!("flow map or bridge port map is unavailable");
    };
    let bridge = link_index(&topology.bridge_if);
    let child = link_index(&topology.child_host_if);
    let uplink = link_index(&topology.uplink_host_if);
    let key = TcBridgePortKey::new(bridge as i32, client_mac);
    let port_of_client = || ports.lookup::<TcBridgePortKey, u32>(&key).ok();
    assert_eq!(port_of_client(), Some(child), "the reconcile mirrors the client's forwarding database entry");

    // Replies are keyed by the uplink they arrive on.
    let reply_out = |want: u32| {
        wait_until(Duration::from_secs(4), || flow_fast_tcp_out_interfaces(flows).get(&uplink) == Some(&BTreeSet::from([want])))
    };
    // Five changes of interface, each within a fast-path window, inside
    // the helpers' ten seconds.
    let stream = start_egress_nat_tc_stream(&topology, 320);
    assert!(
        reply_out(child),
        "reply records send on {:?}, want the port {}={child} (bridge {}={bridge})\n{}",
        flow_fast_tcp_out_interfaces(flows),
        topology.child_host_if,
        topology.bridge_if,
        stream.logs()
    );

    // The bridge starts filtering VLANs: its packets must pass it again,
    // unless the kernel resolves it.
    let kfunc = crate::kernel_runtime_linux::kernel_bridge_kfunc_available();
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &topology.bridge_if, "type", "bridge", "vlan_filtering", "1"]);
    rt.note_bridge_link(bridge as i32, false, 0, true);
    assert_eq!(port_of_client(), None, "a VLAN filtering bridge is not mirrored");
    let filtering_out = if kfunc { child } else { bridge };
    assert!(
        reply_out(filtering_out),
        "reply records send on {:?}, want {filtering_out} once the bridge {bridge} filters VLANs (bridge path kfunc: {kfunc})",
        flow_fast_tcp_out_interfaces(flows)
    );

    must_run_dataplane_perf_cmd(&["ip", "link", "set", &topology.bridge_if, "type", "bridge", "vlan_filtering", "0"]);
    rt.note_bridge_link(bridge as i32, false, 0, true);
    assert_eq!(port_of_client(), Some(child), "the bridge is mirrored again");
    assert!(reply_out(child), "reply records send on {:?}, want the port {child} again", flow_fast_tcp_out_interfaces(flows));

    // The forwarding database events: a forgotten station is reached
    // through the bridge when its records' window ends, a learned one
    // through its port.
    let entry = veer_sys::netlink::Neigh {
        link_index: child as i32,
        family: veer_sys::netlink::AF_BRIDGE,
        state: veer_sys::netlink::neigh::NUD_REACHABLE,
        flags: veer_sys::netlink::neigh::NTF_MASTER,
        hardware_addr: Some(client_mac.to_vec()),
        master_index: bridge as i32,
        ..Default::default()
    };
    let entry = bridge_fdb_entry(&entry).expect("a station's entry");
    rt.note_bridge_fdb(true, &entry);
    assert_eq!(port_of_client(), None, "a deleted entry leaves the map");
    assert!(reply_out(bridge), "reply records send on {:?}, want the bridge {bridge} for a station it forgot", flow_fast_tcp_out_interfaces(flows));
    rt.note_bridge_fdb(false, &entry);
    assert_eq!(port_of_client(), Some(child), "a learned entry enters the map");
    assert!(reply_out(child), "reply records send on {:?}, want the port {child} for a station it learned", flow_fast_tcp_out_interfaces(flows));

    // Whatever the records named, the stream got through.
    stream.wait();
}

// ---- the bridge path kfunc (docs/KERNEL.md) ----

/// The bridge path kfunc's root tests need the matching veer_kfuncs module
/// loaded (VEER_RUN_KFUNCS_TESTS=1).
fn bridge_kfunc_loaded() -> bool {
    if std::env::var("VEER_RUN_KFUNCS_TESTS").as_deref() != Ok("1") {
        eprintln!("skipped: set VEER_RUN_KFUNCS_TESTS=1 with the matching veer_kfuncs module loaded");
        return false;
    }
    let status = crate::kernel_module_status::optional_kernel_module_bridge_feature_status();
    assert!(status.available, "the bridge path kfunc is unavailable: {status:?}");
    true
}

fn parse_mac(mac: &str) -> [u8; 6] {
    mac.split(':')
        .map(|byte| u8::from_str_radix(byte, 16).unwrap_or_else(|_| panic!("MAC {mac:?}")))
        .collect::<Vec<u8>>()
        .try_into()
        .unwrap_or_else(|_| panic!("MAC {mac:?}"))
}

/// The (out interface, VLAN tag) of the TCP fast-path records, by the
/// interface they are keyed by.
fn flow_fast_tcp_hops(m: &Map) -> BTreeMap<u32, BTreeSet<(u32, u16)>> {
    let mut out: BTreeMap<u32, BTreeSet<(u32, u16)>> = BTreeMap::new();
    let mut iter = m.iterate();
    while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
        if key.proto == IPPROTO_TCP && value.fast.stamp != 0 {
            out.entry(key.if_index).or_default().insert((value.fast.out_if_index, value.fast.vlan));
        }
    }
    if let Some(err) = iter.into_err() {
        panic!("read flow entries: {err}");
    }
    out
}

fn bridge_port_state(name: &str) -> Option<u8> {
    veer_sys::netlink::link_by_name(name).ok().and_then(|link| link.attrs().bridge_port_state)
}

/// The forwarding database event the netlink monitor passes on for a
/// station on `port`.
fn bridge_station_event(port: &str, bridge: &str, mac: [u8; 6], vlan: i32) -> crate::kernel_runtime::BridgeFdbEntry {
    let entry = veer_sys::netlink::Neigh {
        link_index: link_index(port) as i32,
        family: veer_sys::netlink::AF_BRIDGE,
        state: veer_sys::netlink::neigh::NUD_NOARP,
        flags: veer_sys::netlink::neigh::NTF_MASTER,
        hardware_addr: Some(mac.to_vec()),
        master_index: link_index(bridge) as i32,
        vlan,
        ..Default::default()
    };
    crate::kernel_tc_bridge_ports_linux::bridge_fdb_entry(&entry).expect("a station's entry")
}

/// One second of an egress NAT exchange's replies toward a client behind
/// a bridge.
struct BridgedReplySample {
    /// Packets toward the client entering the uplink.
    replies: u64,
    /// Packets the bridge device (and a VLAN device on it) sent.
    bridge_tx: u64,
    /// Packets each member port sent, in the order asked for.
    port_tx: Vec<u64>,
}

impl std::fmt::Display for BridgedReplySample {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} replies, the bridge sent {} and the ports {:?}", self.replies, self.bridge_tx, self.port_tx)
    }
}

fn sample_bridged_replies(uplink: &str, bridges: &[&str], ports: &[&str]) -> BridgedReplySample {
    let replies = open_ipv4_tcp_flow_counter(uplink, EGRESS_NAT_BACKEND_ADDR, EGRESS_NAT_UPLINK_ADDR);
    let bridge_tx = || bridges.iter().map(|name| link_tx_packets(name)).sum::<u64>();
    let port_tx = || ports.iter().map(|name| link_tx_packets(name)).collect::<Vec<u64>>();
    let (bridge_before, ports_before) = (bridge_tx(), port_tx());
    std::thread::sleep(Duration::from_secs(1));
    BridgedReplySample {
        bridge_tx: bridge_tx() - bridge_before,
        port_tx: port_tx().iter().zip(ports_before).map(|(after, before)| after - before).collect(),
        replies: replies.close(),
    }
}

const BRIDGE_KFUNC_ECHO_PORT: u16 = 19020;

// With the veer_kfuncs module the kernel resolves the next hops behind a
// VLAN filtering, spanning tree bridge (dev_fill_forward_path): an egress
// NAT exchange's replies leave from the member port with the tag the port
// wants (none for its untagged PVID), and only from a port in the
// forwarding state. A port still learning is not used, nor one the
// spanning tree blocks (a loop of two ports); a station that moves takes
// its replies to the new port, and a port disabled by hand stops sending,
// each within a second, while the bridge stays resolved by the kernel. The
// ports learn nothing: the kernel moves even a static entry to the port it
// learns a MAC on, and the test has no netlink monitor to follow that.
// (Without the spanning tree the kernel puts a port set to blocking back
// to forwarding at once; disabled stays.)
#[test]
#[ignore = "root: the matching veer_kfuncs module loaded (VEER_RUN_KFUNCS_TESTS=1); the egress NAT topology"]
fn root_bridge_kfunc_follows_vlan_filtering_and_spanning_tree_ports() {
    use crate::kernel_tc_bridge_ports_linux::{
        TcBridgePortKey, KERNEL_TC_BRIDGE_LINKS_MAP_NAME, KERNEL_TC_BRIDGE_PORTS_MAP_NAME, TC_BRIDGE_LINK_PORT, TC_BRIDGE_LINK_RESOLVE,
    };
    if !require_commands(&["ip", "bridge"]) || !bridge_kfunc_loaded() {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let (br, p1) = (topology.bridge_if.clone(), topology.child_host_if.clone());
    // A second port into the client's namespace, whose interface there has
    // the client's MAC: a station that moves.
    let p2 = truncate_if_name(format!("{p1}b"));
    let p2_peer = truncate_if_name(format!("{}b", topology.client_ns_if));
    let _p2_cleanup = scopeguard_link(&p2);
    let client_mac = must_read_dataplane_perf_netns_mac(&topology.client_ns, &topology.client_ns_if);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &br, "type", "bridge", "vlan_filtering", "1", "stp_state", "1", "forward_delay", "200"]);
    must_run_dataplane_perf_cmd(&["bridge", "link", "set", "dev", &p1, "learning", "off"]);
    must_run_dataplane_perf_cmd(&["bridge", "fdb", "replace", &client_mac, "dev", &p1, "master", "static", "vlan", "1"]);
    let client = parse_mac(&client_mac);
    assert!(
        wait_until(Duration::from_secs(10), || bridge_port_state(&p1) == Some(veer_sys::netlink::link::BR_STATE_FORWARDING)),
        "{p1} did not reach the forwarding state: {:?}",
        bridge_port_state(&p1)
    );
    let backend = start_tcp_echo_backend(&topology.backend_ns, &format!("{EGRESS_NAT_BACKEND_ADDR}:{BRIDGE_KFUNC_ECHO_PORT}"));
    let target = format!("{EGRESS_NAT_BACKEND_ADDR}:{BRIDGE_KFUNC_ECHO_PORT}");

    let rt = Tc::new(&flow_cache_config());
    let rule = egress_nat_rule(&topology, &topology.uplink_host_if, EGRESS_NAT_TYPE_SYMMETRIC);
    let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    assert_running_tc(&results, rule.id, "egress NAT result");
    let coll = rt.coll();
    let (Some(flows), Some(ports), Some(links), Some(diag)) = (
        map(&coll, KERNEL_FLOWS_MAP_NAME_V4),
        map(&coll, KERNEL_TC_BRIDGE_PORTS_MAP_NAME),
        map(&coll, KERNEL_TC_BRIDGE_LINKS_MAP_NAME),
        map(&coll, KERNEL_DIAG_MAP_NAME),
    ) else {
        panic!("flow, bridge port, bridge link or diag map is unavailable");
    };
    let (bridge, port1, uplink) = (link_index(&br), link_index(&p1), link_index(&topology.uplink_host_if));
    let role = |ifindex: u32| links.lookup::<u32, u32>(&ifindex).ok();
    assert_eq!(role(bridge), Some(TC_BRIDGE_LINK_RESOLVE), "the kernel resolves the bridge");
    assert_eq!(role(port1), Some(TC_BRIDGE_LINK_PORT), "a forwarding port may be sent on");
    assert_eq!(ports.lookup::<TcBridgePortKey, u32>(&TcBridgePortKey::new(bridge as i32, client)).ok(), None, "the bridge's stations are not mirrored");
    let replies_out = |want: u32, within: Duration| -> Option<Duration> {
        let started = Instant::now();
        wait_until(within, || flow_fast_tcp_hops(flows).get(&uplink) == Some(&BTreeSet::from([(want, 0)]))).then(|| started.elapsed())
    };
    let mut failures = Vec::new();

    // Replies leave from the port, untagged.
    let exchange = start_tc_rule_mutation_steady_client_with_duration(&topology.client_ns, &target, Duration::from_secs(4));
    exchange.wait_ready();
    assert!(
        replies_out(port1, Duration::from_secs(2)).is_some(),
        "reply records send on {:?}, want the port {p1}={port1} untagged",
        flow_fast_tcp_hops(flows)
    );
    let hits_before = flow_cache_hits_for_test(diag);
    let sample = sample_bridged_replies(&topology.uplink_host_if, &[&br], &[&p1]);
    let hits = flow_cache_hits_for_test(diag) - hits_before;
    eprintln!("spanning tree + VLAN filtering, PVID untagged: {sample}; {hits} fast-path hits");
    if sample.replies < 50 || sample.bridge_tx * 10 > sample.replies || sample.port_tx[0] * 10 < sample.replies * 9 {
        failures.push(format!("PVID untagged: {sample}; want the replies sent by the port"));
    }
    exchange.wait().unwrap_or_else(|err| panic!("steady client failed: {err}\nbackend logs:\n{}", backend.logs()));

    // A new port is not used while the spanning tree has it learning.
    must_run_dataplane_perf_cmd(&["ip", "link", "add", &p2, "type", "veth", "peer", "name", &p2_peer]);
    // The port's own IPv6 (router solicitations, MLD reports) would count as
    // packets the bridge sent on it once it is blocked.
    std::fs::write(format!("/proc/sys/net/ipv6/conf/{p2}/disable_ipv6"), "1").unwrap_or_else(|err| panic!("disable IPv6 on {p2}: {err}"));
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &p2_peer, "netns", &topology.client_ns]);
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &topology.client_ns, "ip", "link", "set", &p2_peer, "address", &client_mac, "up"]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &p2, "master", &br]);
    must_run_dataplane_perf_cmd(&["bridge", "link", "set", "dev", &p2, "learning", "off"]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &p2, "up"]);
    let port2 = link_index(&p2);
    rt.note_bridge_link(port2 as i32, false, bridge as i32, false);
    assert_ne!(bridge_port_state(&p2), Some(veer_sys::netlink::link::BR_STATE_FORWARDING), "{p2} forwards at once");
    assert_eq!(role(port2), None, "a port the spanning tree has not opened yet is not sent on");
    assert!(wait_until(Duration::from_secs(10), || bridge_port_state(&p2) == Some(veer_sys::netlink::link::BR_STATE_FORWARDING)), "{p2} did not reach the forwarding state");
    rt.note_bridge_link(port2 as i32, false, bridge as i32, false);
    assert_eq!(role(port2), Some(TC_BRIDGE_LINK_PORT), "a port the spanning tree opened is sent on");

    // A loop of two ports: the spanning tree blocks one of them.
    let (loop_a, loop_b) = (truncate_if_name(format!("{p1}la")), truncate_if_name(format!("{p1}lb")));
    let _loop_cleanup = scopeguard_link(&loop_a);
    must_run_dataplane_perf_cmd(&["ip", "link", "add", &loop_a, "type", "veth", "peer", "name", &loop_b]);
    for end in [&loop_a, &loop_b] {
        must_run_dataplane_perf_cmd(&["ip", "link", "set", end, "master", &br, "up"]);
    }
    let settled = || {
        let mut states = [bridge_port_state(&loop_a), bridge_port_state(&loop_b)];
        states.sort();
        states == [Some(veer_sys::netlink::link::BR_STATE_FORWARDING), Some(veer_sys::netlink::link::BR_STATE_BLOCKING)]
    };
    assert!(
        wait_until(Duration::from_secs(15), settled),
        "the loop did not settle into a forwarding and a blocking port: {:?} {:?}",
        bridge_port_state(&loop_a),
        bridge_port_state(&loop_b)
    );
    for end in [&loop_a, &loop_b] {
        rt.note_bridge_link(link_index(end) as i32, false, bridge as i32, false);
    }
    for end in [&loop_a, &loop_b] {
        let want = (bridge_port_state(end) == Some(veer_sys::netlink::link::BR_STATE_FORWARDING)).then_some(TC_BRIDGE_LINK_PORT);
        assert_eq!(role(link_index(end)), want, "{end} in state {:?}", bridge_port_state(end));
    }
    let loop_ends = [link_index(&loop_a), link_index(&loop_b)];
    drop(_loop_cleanup);
    for end in loop_ends {
        rt.note_bridge_link(end as i32, true, bridge as i32, false);
    }
    assert!(loop_ends.iter().all(|end| role(*end).is_none()), "the loop's ports left tc_bridge_links");

    // The station moves to the new port.
    let exchange = start_tc_rule_mutation_steady_client_with_duration(&topology.client_ns, &target, Duration::from_secs(4));
    exchange.wait_ready();
    assert!(replies_out(port1, Duration::from_secs(2)).is_some(), "reply records send on {:?} before the move", flow_fast_tcp_hops(flows));
    must_run_dataplane_perf_cmd(&["bridge", "fdb", "replace", &client_mac, "dev", &p2, "master", "static", "vlan", "1"]);
    rt.note_bridge_fdb(false, &bridge_station_event(&p2, &br, client, 1));
    match replies_out(port2, Duration::from_secs(1)) {
        Some(took) => eprintln!("station moved: replies on the new port after {took:?}"),
        None => failures.push(format!("station moved: reply records send on {:?} after 1 s, want the port {p2}={port2}", flow_fast_tcp_hops(flows))),
    }
    let sample = sample_bridged_replies(&topology.uplink_host_if, &[&br], &[&p1, &p2]);
    eprintln!("station moved: {sample}");
    if sample.replies < 50 || sample.bridge_tx * 10 > sample.replies || sample.port_tx[0] > 3 || sample.port_tx[1] * 10 < sample.replies * 9 {
        failures.push(format!("station moved: {sample}; want the replies sent by {p2}"));
    }
    exchange.wait().unwrap_or_else(|err| panic!("steady client failed after the move: {err}\nbackend logs:\n{}", backend.logs()));

    // Without the spanning tree a port can be disabled by hand: the bridge
    // stays resolved by the kernel, the disabled port is not sent on.
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &br, "type", "bridge", "stp_state", "0"]);
    rt.note_bridge_link(bridge as i32, false, 0, true);
    assert_eq!(role(bridge), Some(TC_BRIDGE_LINK_RESOLVE), "a VLAN filtering bridge without the spanning tree");
    let exchange = start_tc_rule_mutation_steady_client_with_duration(&topology.client_ns, &target, Duration::from_secs(3));
    exchange.wait_ready();
    assert!(replies_out(port2, Duration::from_secs(2)).is_some(), "reply records send on {:?} before the block", flow_fast_tcp_hops(flows));
    must_run_dataplane_perf_cmd(&["bridge", "link", "set", "dev", &p2, "state", "0"]);
    let blocked_at = Instant::now();
    rt.note_bridge_link(port2 as i32, false, bridge as i32, false);
    assert_eq!(bridge_port_state(&p2), Some(veer_sys::netlink::link::BR_STATE_DISABLED));
    assert_eq!(role(port2), None, "a disabled port is not sent on");
    let named = |hops: &BTreeMap<u32, BTreeSet<(u32, u16)>>| hops.get(&uplink).is_some_and(|hops| hops.iter().any(|(out, _)| *out == port2));
    if !wait_until(Duration::from_secs(1), || !named(&flow_fast_tcp_hops(flows))) {
        failures.push(format!("blocked: reply records still send on {p2} after 1 s: {:?}", flow_fast_tcp_hops(flows)));
    }
    std::thread::sleep(Duration::from_millis(1000).saturating_sub(blocked_at.elapsed()));
    let blocked_tx = link_tx_packets(&p2);
    std::thread::sleep(Duration::from_secs(1));
    let blocked_tx = link_tx_packets(&p2) - blocked_tx;
    eprintln!("blocked: {p2} sent {blocked_tx} packets in the second after the first");
    if blocked_tx != 0 {
        failures.push(format!("blocked: {p2} sent {blocked_tx} packets a second after it was blocked"));
    }
    // The exchange stalls with its replies dropped at the blocked port.
    drop(exchange);
    // The station back on the first port: replies follow it.
    must_run_dataplane_perf_cmd(&["bridge", "fdb", "replace", &client_mac, "dev", &p1, "master", "static", "vlan", "1"]);
    rt.note_bridge_fdb(false, &bridge_station_event(&p1, &br, client, 1));
    let exchange = start_tc_rule_mutation_steady_client_with_duration(&topology.client_ns, &target, Duration::from_secs(3));
    exchange.wait_ready();
    if replies_out(port1, Duration::from_secs(2)).is_none() {
        failures.push(format!("station back: reply records send on {:?}, want the port {p1}={port1}", flow_fast_tcp_hops(flows)));
    }
    exchange.wait().unwrap_or_else(|err| panic!("steady client failed with the station back: {err}\nbackend logs:\n{}", backend.logs()));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Deletes a link when dropped.
struct LinkCleanup(String);

impl Drop for LinkCleanup {
    fn drop(&mut self) {
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.0]);
    }
}

fn scopeguard_link(name: &str) -> LinkCleanup {
    run_dataplane_perf_cmd(&["ip", "link", "del", name]);
    LinkCleanup(name.to_string())
}

// A client on VLAN 7 behind a VLAN filtering bridge, the router's address
// on an 802.1Q device on the bridge: the replies of its egress NAT exchange
// leave from the member port tagged 7, past both the VLAN device and the
// bridge.
#[test]
#[ignore = "root: the matching veer_kfuncs module loaded (VEER_RUN_KFUNCS_TESTS=1); the egress NAT topology"]
fn root_bridge_kfunc_tags_replies_for_a_vlan_device_on_the_bridge() {
    use crate::kernel_tc_bridge_ports_linux::{KERNEL_TC_BRIDGE_LINKS_MAP_NAME, TC_BRIDGE_LINK_PORT, TC_BRIDGE_LINK_RESOLVE};
    if !require_commands(&["ip", "bridge"]) || !bridge_kfunc_loaded() {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    let (br, p1) = (topology.bridge_if.clone(), topology.child_host_if.clone());
    let vlan_if = truncate_if_name(format!("{br}v"));
    let _vlan_cleanup = scopeguard_link(&vlan_if);
    let client_vlan_if = truncate_if_name(format!("{}v", topology.client_ns_if));
    let client_mac = must_read_dataplane_perf_netns_mac(&topology.client_ns, &topology.client_ns_if);
    // The client moves onto VLAN 7.
    let ns = |args: &[&str]| {
        let mut cmd = vec!["ip", "netns", "exec", topology.client_ns.as_str()];
        cmd.extend_from_slice(args);
        must_run_dataplane_perf_cmd(&cmd);
    };
    let client_cidr = format!("{EGRESS_NAT_CLIENT_ADDR}/24");
    ns(&["ip", "addr", "del", &client_cidr, "dev", &topology.client_ns_if]);
    ns(&["ip", "link", "add", "link", &topology.client_ns_if, "name", &client_vlan_if, "type", "vlan", "id", "7"]);
    ns(&["ip", "addr", "add", &client_cidr, "dev", &client_vlan_if]);
    ns(&["ip", "link", "set", &client_vlan_if, "up"]);
    ns(&["ip", "route", "replace", "default", "via", EGRESS_NAT_BRIDGE_ADDR, "dev", &client_vlan_if]);
    // The bridge carries VLAN 7 tagged to the port and to itself; the
    // router's address is on the VLAN device.
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &br, "type", "bridge", "vlan_filtering", "1"]);
    must_run_dataplane_perf_cmd(&["bridge", "vlan", "add", "dev", &p1, "vid", "7"]);
    must_run_dataplane_perf_cmd(&["bridge", "vlan", "add", "dev", &br, "vid", "7", "self"]);
    must_run_dataplane_perf_cmd(&["ip", "addr", "del", &format!("{EGRESS_NAT_BRIDGE_ADDR}/24"), "dev", &br]);
    must_run_dataplane_perf_cmd(&["ip", "link", "add", "link", &br, "name", &vlan_if, "type", "vlan", "id", "7"]);
    must_run_dataplane_perf_cmd(&["ip", "addr", "add", &format!("{EGRESS_NAT_BRIDGE_ADDR}/24"), "dev", &vlan_if]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &vlan_if, "up"]);
    must_run_dataplane_perf_cmd(&["bridge", "fdb", "replace", &client_mac, "dev", &p1, "master", "static", "vlan", "7"]);
    let vlan_mac = must_read_host_interface_mac(&vlan_if);
    ns(&["ip", "neigh", "replace", EGRESS_NAT_BRIDGE_ADDR, "lladdr", &vlan_mac, "dev", &client_vlan_if, "nud", "permanent"]);
    must_run_dataplane_perf_cmd(&["ip", "route", "replace", &format!("{EGRESS_NAT_CLIENT_ADDR}/32"), "dev", &vlan_if, "src", EGRESS_NAT_BRIDGE_ADDR]);
    must_run_dataplane_perf_cmd(&["ip", "neigh", "replace", EGRESS_NAT_CLIENT_ADDR, "lladdr", &client_mac, "dev", &vlan_if, "nud", "permanent"]);
    let uplink_mac = must_read_host_interface_mac(&topology.uplink_host_if);
    let backend_mac = must_read_dataplane_perf_netns_mac(&topology.backend_ns, &topology.backend_ns_if);
    must_run_dataplane_perf_cmd(&["ip", "neigh", "replace", EGRESS_NAT_BACKEND_ADDR, "lladdr", &backend_mac, "dev", &topology.uplink_host_if, "nud", "permanent"]);
    must_run_dataplane_perf_cmd(&[
        "ip", "netns", "exec", &topology.backend_ns, "ip", "neigh", "replace", EGRESS_NAT_UPLINK_ADDR, "lladdr", &uplink_mac, "dev", &topology.backend_ns_if, "nud", "permanent",
    ]);
    let backend = start_tcp_echo_backend(&topology.backend_ns, &format!("{EGRESS_NAT_BACKEND_ADDR}:{BRIDGE_KFUNC_ECHO_PORT}"));

    let rt = Tc::new(&flow_cache_config());
    // The client's packets arrive on the VLAN device.
    let rule = build_egress_nat_synthetic_rule(
        &EgressNAT {
            id: 1,
            parent_interface: vlan_if.clone(),
            out_interface: topology.uplink_host_if.clone(),
            out_source_ip: EGRESS_NAT_UPLINK_ADDR.into(),
            protocol: "tcp".into(),
            nat_type: EGRESS_NAT_TYPE_SYMMETRIC.into(),
            enabled: true,
            ..Default::default()
        },
        &vlan_if,
        1,
        "tcp",
    );
    let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    assert_running_tc(&results, rule.id, "egress NAT result");
    let coll = rt.coll();
    let (Some(flows), Some(links)) = (map(&coll, KERNEL_FLOWS_MAP_NAME_V4), map(&coll, KERNEL_TC_BRIDGE_LINKS_MAP_NAME)) else {
        panic!("flow or bridge link map is unavailable");
    };
    let (vlan_index, port1, uplink) = (link_index(&vlan_if), link_index(&p1), link_index(&topology.uplink_host_if));
    let role = |ifindex: u32| links.lookup::<u32, u32>(&ifindex).ok();
    assert_eq!(role(vlan_index), Some(TC_BRIDGE_LINK_RESOLVE), "the kernel resolves the VLAN device");
    assert_eq!(role(port1), Some(TC_BRIDGE_LINK_PORT));

    let target = format!("{EGRESS_NAT_BACKEND_ADDR}:{BRIDGE_KFUNC_ECHO_PORT}");
    let exchange = start_tc_rule_mutation_steady_client_with_duration(&topology.client_ns, &target, Duration::from_secs(4));
    exchange.wait_ready();
    assert!(
        wait_until(Duration::from_secs(2), || flow_fast_tcp_hops(flows).get(&uplink) == Some(&BTreeSet::from([(port1, 7)]))),
        "reply records send on {:?}, want the port {p1}={port1} tagged 7",
        flow_fast_tcp_hops(flows)
    );
    let sample = sample_bridged_replies(&topology.uplink_host_if, &[&br, &vlan_if], &[&p1]);
    eprintln!("VLAN device on the bridge, tagged 7: {sample}");
    // The client only answers what arrives tagged 7 on its VLAN device.
    exchange.wait().unwrap_or_else(|err| panic!("steady client failed: {err}\nbackend logs:\n{}", backend.logs()));
    assert!(
        sample.replies >= 50 && sample.bridge_tx * 10 <= sample.replies && sample.port_tx[0] * 10 >= sample.replies * 9,
        "{sample}; want the replies sent by the port"
    );
}

// ---- port forwards to a backend behind a bridge (docs/README.md) ----

const PORT_FORWARD_BRIDGE_FRONT_PORT: i64 = 18090;
const PORT_FORWARD_BRIDGE_BACKEND_PORT: i64 = 19010;

fn link_tx_packets(name: &str) -> u64 {
    let link = veer_sys::netlink::link_by_name(name).unwrap_or_else(|err| panic!("resolve {name}: {err:#}"));
    link.attrs().statistics.unwrap_or_else(|| panic!("{name} has no statistics")).tx_packets
}

/// One second of a port forward's traffic toward a backend behind a bridge.
struct BridgedForwardSample {
    /// Packets toward the backend entering the uplink.
    forward: u64,
    /// Packets the bridge device sent (its transmit path, which a packet
    /// sent straight to the port skips).
    bridge_tx: u64,
    /// Packets the member port sent.
    port_tx: u64,
    /// Packets that left from the fast path, both directions.
    hits: u64,
    /// Fast-path records keyed by the uplink: the forward direction's.
    forward_records: usize,
}

impl std::fmt::Display for BridgedForwardSample {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} packets toward the guest, the bridge sent {} and the port {}; {} of both directions left from the fast path; {} forward records",
            self.forward, self.bridge_tx, self.port_tx, self.hits, self.forward_records
        )
    }
}

// A port forward toward a guest behind the LAN bridge sends the guest's
// packets through the member port the bridge learned it on, not through
// the bridge, for full NAT and transparent rules alike. A rule applied
// while the bridge knows the guest names the port itself (its member path,
// KERNEL_RULE_FLAG_BRIDGE_L2); one applied before keeps the bridge as its
// out interface (its bridge path) until it is applied again. Each case
// counts, over one second of a steady exchange, the packets toward the
// guest that went through the bridge's transmit path and those the port
// sent. The fast path serves both directions in every case.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_port_forward_sends_straight_to_the_bridge_port() {
    if !require_commands(&["ip", "bridge"]) {
        return;
    }
    let mut failures = Vec::new();
    for transparent in [false, true] {
        for member_path in [true, false] {
            let case = format!("{} rule on its {} path", if transparent { "transparent" } else { "full NAT" }, if member_path { "member" } else { "bridge" });
            let sample = port_forward_to_bridged_guest(transparent, member_path);
            eprintln!("{case}: {sample}");
            // Each fast-path window's first packets take the full path,
            // which sends through the bridge on a bridge path.
            if sample.forward < 50 || sample.bridge_tx * 10 > sample.forward || sample.port_tx * 10 < sample.forward * 9 {
                failures.push(format!("{case}: {sample}; want the packets toward the guest sent by the port, not the bridge"));
            }
            // The exchange answers each packet with one: more hits than one
            // direction has packets come from both.
            if sample.hits * 3 < sample.forward * 4 {
                failures.push(format!("{case}: {sample}; want most packets of both directions served by the fast path"));
            }
            if (sample.forward_records > 0) == transparent {
                failures.push(format!("{case}: {sample}; want forward records with full NAT and none with a transparent rule"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn port_forward_to_bridged_guest(transparent: bool, member_path: bool) -> BridgedForwardSample {
    use crate::kernel_tc_bridge_ports_linux::bridge_fdb_entry;
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    // A host keeps its neighbour entry for a guest on the bridge, and the
    // bridge's forwarding database names the port. The port learns nothing
    // by itself, so only the static entry the test adds says where the
    // guest is.
    run_dataplane_perf_cmd(&["ip", "neigh", "del", EGRESS_NAT_CLIENT_ADDR, "dev", &topology.child_host_if]);
    must_run_dataplane_perf_cmd(&["bridge", "link", "set", "dev", &topology.child_host_if, "learning", "off"]);
    let guest_mac = must_read_dataplane_perf_netns_mac(&topology.client_ns, &topology.client_ns_if);
    run_dataplane_perf_cmd(&["bridge", "fdb", "del", &guest_mac, "dev", &topology.child_host_if, "master"]);
    let learn = || must_run_dataplane_perf_cmd(&["bridge", "fdb", "replace", &guest_mac, "dev", &topology.child_host_if, "master", "static"]);
    if member_path {
        learn();
    }
    let backend = start_tcp_echo_backend(&topology.client_ns, &format!("{EGRESS_NAT_CLIENT_ADDR}:{PORT_FORWARD_BRIDGE_BACKEND_PORT}"));

    let rt = Tc::new(&flow_cache_config());
    let rule = Rule {
        id: 1,
        in_interface: topology.uplink_host_if.clone(),
        in_ip: EGRESS_NAT_UPLINK_ADDR.into(),
        in_port: PORT_FORWARD_BRIDGE_FRONT_PORT,
        out_interface: topology.bridge_if.clone(),
        out_ip: EGRESS_NAT_CLIENT_ADDR.into(),
        out_port: PORT_FORWARD_BRIDGE_BACKEND_PORT,
        protocol: "tcp".into(),
        transparent,
        enabled: true,
        engine_preference: RULE_ENGINE_KERNEL.into(),
        ..Default::default()
    };
    let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    assert_running_tc(&results, rule.id, "port forward result");
    if !member_path {
        // The bridge learns the guest after the rule was applied: the
        // daemon's forwarding database event, as the netlink monitor
        // passes it on.
        learn();
        let entry = veer_sys::netlink::Neigh {
            link_index: link_index(&topology.child_host_if) as i32,
            family: veer_sys::netlink::AF_BRIDGE,
            state: veer_sys::netlink::neigh::NUD_NOARP,
            flags: veer_sys::netlink::neigh::NTF_MASTER,
            hardware_addr: Some(guest_mac.split(':').map(|byte| u8::from_str_radix(byte, 16).unwrap()).collect()),
            master_index: link_index(&topology.bridge_if) as i32,
            ..Default::default()
        };
        rt.note_bridge_fdb(false, &bridge_fdb_entry(&entry).expect("the guest's entry"));
    }
    let coll = rt.coll();
    let (Some(flows), Some(diag)) = (map(&coll, KERNEL_FLOWS_MAP_NAME_V4), map(&coll, KERNEL_DIAG_MAP_NAME)) else {
        panic!("flow or diag map is unavailable");
    };

    let target = format!("{EGRESS_NAT_UPLINK_ADDR}:{PORT_FORWARD_BRIDGE_FRONT_PORT}");
    let client = start_tc_rule_mutation_steady_client_with_duration(&topology.backend_ns, &target, Duration::from_secs(3));
    client.wait_ready();
    // The first window's records.
    std::thread::sleep(Duration::from_millis(300));

    let forward = open_ipv4_tcp_flow_counter(&topology.uplink_host_if, EGRESS_NAT_BACKEND_ADDR, EGRESS_NAT_UPLINK_ADDR);
    let (bridge_before, port_before, hits_before) = (link_tx_packets(&topology.bridge_if), link_tx_packets(&topology.child_host_if), flow_cache_hits_for_test(diag));
    std::thread::sleep(Duration::from_secs(1));
    let sample = BridgedForwardSample {
        bridge_tx: link_tx_packets(&topology.bridge_if) - bridge_before,
        port_tx: link_tx_packets(&topology.child_host_if) - port_before,
        hits: flow_cache_hits_for_test(diag) - hits_before,
        forward: forward.close(),
        forward_records: count(&flow_fast_tcp_records(flows), link_index(&topology.uplink_host_if)),
    };
    if let Err(err) = client.wait() {
        panic!("steady client failed: {err}\nbackend logs:\n{}", backend.logs());
    }
    sample
}

// Both directions of a transparent forward share one flow entry, and the
// packets of either renew its window; each must still follow its own next
// hop's neighbour within a window. A client sends 200 datagrams a second, all
// answered, so after most windows its packet comes first: the replies then
// find the window renewed and have to ask the FIB again all the same.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_transparent_forward_next_hops_follow_neighbour_changes() {
    use std::net::UdpSocket;
    use std::sync::atomic::{AtomicBool, Ordering};

    if !require_commands(&["ip"]) {
        return;
    }
    let topology = setup_dataplane_perf_topology();
    seed_dataplane_perf_neighbors(&topology);
    let rt = Tc::new(&flow_cache_config());
    let rule = Rule {
        id: 1,
        in_interface: topology.client_host_if.clone(),
        in_ip: DATAPLANE_PERF_FRONT_ADDR.into(),
        in_port: DATAPLANE_PERF_FRONT_PORT,
        out_interface: topology.backend_host_if.clone(),
        out_ip: DATAPLANE_PERF_BACKEND_ADDR.into(),
        out_port: DATAPLANE_PERF_BACKEND_PORT,
        protocol: "udp".into(),
        transparent: true,
        enabled: true,
        engine_preference: RULE_ENGINE_KERNEL.into(),
        ..Default::default()
    };
    let results = rt.reconcile(std::slice::from_ref(&rule)).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    assert_running_tc(&results, rule.id, "port forward result");
    let coll = rt.coll();
    let hops = map(&coll, "tc_l2_cache_v4").expect("the next-hop cache");

    let stop = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + Duration::from_secs(30);
    let stopped = stop.clone();
    let echo = spawn_in_named_netns(&topology.backend_ns, move || {
        let sock = UdpSocket::bind((DATAPLANE_PERF_BACKEND_ADDR, DATAPLANE_PERF_BACKEND_PORT as u16)).expect("echo socket");
        sock.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let mut buf = [0u8; 256];
        while !stopped.load(Ordering::Relaxed) && Instant::now() < deadline {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                let _ = sock.send_to(&buf[..n], from);
            }
        }
    });
    let stopped = stop.clone();
    let client = spawn_in_named_netns(&topology.client_ns, move || {
        let sock = UdpSocket::bind("0.0.0.0:0").expect("client socket");
        sock.connect((DATAPLANE_PERF_FRONT_ADDR, DATAPLANE_PERF_FRONT_PORT as u16)).expect("connect");
        sock.set_nonblocking(true).unwrap();
        let (mut buf, mut answers) = ([0u8; 256], 0u64);
        while !stopped.load(Ordering::Relaxed) && Instant::now() < deadline {
            let _ = sock.send(b"veer");
            std::thread::sleep(Duration::from_millis(5));
            while sock.recv(&mut buf).is_ok() {
                answers += 1;
            }
        }
        answers
    });

    // Polls the cache until its hops toward an address all lead to `mac`.
    let follows = |what: &str, dst: &str, mac: [u8; 6]| -> Result<(), String> {
        let dst = h(dst.parse().unwrap());
        let started = Instant::now();
        loop {
            let mut seen = Vec::new();
            let mut iter = hops.iterate();
            while let Some((key, value)) = iter.next::<TcL2KeyV4, TcL2ValueV4>() {
                if key.dst_addr == dst {
                    seen.push(value);
                }
            }
            if !seen.is_empty() && seen.iter().all(|hop| hop.dst_mac == mac) {
                eprintln!("{what}: after {:?}", started.elapsed());
                return Ok(());
            }
            if started.elapsed() > Duration::from_millis(2500) {
                return Err(format!("{what}: {seen:02x?}, want {mac:02x?}"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let mut failures = Vec::new();
    for (direction, addr, dev, ns, ns_if) in [
        ("replies to the client", DATAPLANE_PERF_CLIENT_ADDR, &topology.client_host_if, &topology.client_ns, &topology.client_ns_if),
        ("packets to the backend", DATAPLANE_PERF_BACKEND_ADDR, &topology.backend_host_if, &topology.backend_ns, &topology.backend_ns_if),
    ] {
        let mac = must_read_dataplane_perf_netns_mac(ns, ns_if);
        let moved = "02:00:5e:10:20:30".to_string();
        for (what, neighbour, set) in [("the first next hop", &mac, false), ("the moved neighbour", &moved, true), ("the neighbour moved back", &mac, true)] {
            if set {
                must_run_dataplane_perf_cmd(&["ip", "neigh", "replace", addr, "lladdr", neighbour, "dev", dev, "nud", "permanent"]);
            }
            if let Err(err) = follows(&format!("{direction}, {what}"), addr, parse_mac(neighbour)) {
                failures.push(err);
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    let answers = client.join().expect("client");
    echo.join().expect("echo");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(answers > 100, "the client got {answers} answers");
}
