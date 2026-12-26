use std::collections::BTreeMap;
use std::sync::{Arc, Mutex as StdMutex};

use super::*;
use crate::db::test_support::open_test_db;

/// Map operations in the order they happened.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    State(u32, u32, u64),
    Id([u8; 6], u32),
    DeleteId([u8; 6]),
    ClearStats(u32),
}

#[derive(Default)]
struct FakeMapsState {
    ops: Vec<Op>,
    stats: BTreeMap<u32, DeviceCounters>,
    states: BTreeMap<u32, TerminalStateValue>,
}

#[derive(Clone, Default)]
struct FakeMaps(Arc<StdMutex<FakeMapsState>>);

impl FakeMaps {
    fn ops(&self) -> Vec<Op> {
        std::mem::take(&mut self.0.lock().unwrap().ops)
    }

    fn set_stats(&self, index: u32, counters: DeviceCounters) {
        self.0.lock().unwrap().stats.insert(index, counters);
    }

    fn state(&self, index: u32) -> TerminalStateValue {
        self.0.lock().unwrap().states.get(&index).copied().unwrap_or_default()
    }
}

impl TerminalMaps for FakeMaps {
    fn write_state(&self, index: u32, value: &TerminalStateValue) -> Result<()> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::State(index, value.flags, value.limit[TERMINAL_DOWN].cost_q16));
        st.states.insert(index, *value);
        Ok(())
    }
    fn write_id(&self, mac: &[u8; 6], index: u32) -> Result<()> {
        self.0.lock().unwrap().ops.push(Op::Id(*mac, index));
        Ok(())
    }
    fn delete_id(&self, mac: &[u8; 6]) -> Result<()> {
        self.0.lock().unwrap().ops.push(Op::DeleteId(*mac));
        Ok(())
    }
    fn clear_stats(&self, index: u32) -> Result<()> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::ClearStats(index));
        st.stats.remove(&index);
        Ok(())
    }
    fn read_stats(&self, index: u32) -> Result<DeviceCounters> {
        Ok(self.0.lock().unwrap().stats.get(&index).copied().unwrap_or_default())
    }
}

/// One LAN interface `br-lan` (ifindex 7) with the given neighbours, and
/// the interfaces that pace.
#[derive(Default)]
struct FakeNetwork {
    neighbours: Vec<DeviceNeighbour>,
    fq: Vec<&'static str>,
}

impl DeviceNetwork for FakeNetwork {
    fn paces(&self, names: &[String], outputs: &[HookOutput]) -> bool {
        let leaves_by = |name: &String| outputs.iter().find(|o| o.interface == *name).map_or(name.clone(), |o| o.output.clone());
        !names.is_empty() && names.iter().all(|name| self.fq.contains(&leaves_by(name).as_str()))
    }
    fn link_index(&self, name: &str) -> Option<i32> {
        (name == "br-lan").then_some(7)
    }
    fn neighbours(&self, ifindex: i32) -> Vec<DeviceNeighbour> {
        if ifindex == 7 {
            self.neighbours.clone()
        } else {
            Vec::new()
        }
    }
}

fn mac(n: u8) -> [u8; 6] {
    [0x02, 0, 0, 0, 0, n]
}

fn table(capacity: u32, reserve: usize) -> (DeviceTable, FakeMaps) {
    let table = DeviceTable::with_capacity(true, None, capacity, reserve);
    let maps = FakeMaps::default();
    let attached = maps.clone();
    assert!(table.attach_maps(vec![1, 2, 3], move || Ok(Box::new(attached))).unwrap());
    table.set_lan_interfaces(&["br-lan".into()], &FakeNetwork::default(), 1);
    (table, maps)
}

#[test]
fn limit_maths() {
    assert_eq!(limit_cost_q16(0), 0);
    assert_eq!(limit_cost_q16(10_000), 52_428_800);
    assert_eq!(limit_cost_q16(8_000_000), 65_536);
    assert_eq!(limit_burst_ns(0), 0);
    // 10 Mbit/s: 400 ms is more than 64 KiB (52.4 ms).
    assert_eq!(limit_burst_ns(10_000), 400_000_000);
    assert_eq!(limit_burst_ns(100_000), 400_000_000);
    // 1 Mbit/s: 64 KiB takes 524.288 ms, more than 400 ms.
    assert_eq!(limit_burst_ns(1_000), 524_288_000);
    assert_eq!(limit_burst_ns(1), 524_288_000_000);
    let state = DevicePolicy { upload_kbps: 0, download_kbps: 10_000, blocked: true }.state(&DevicePacing::default());
    assert_eq!(state.flags, TERMINAL_FLAG_BLOCKED);
    assert_eq!(state.limit[TERMINAL_UP], TerminalLimit::default());
    assert_eq!(state.limit[TERMINAL_DOWN], TerminalLimit { cost_q16: 52_428_800, burst_ns: 400_000_000, tat_ns: 0 });
    // Paced: 50 ms at 10 Mbit/s (more than 16 KiB, 13.1 ms), 16 KiB at
    // 1 Mbit/s (131.072 ms).
    assert_eq!(pace_horizon_ns(0), 0);
    assert_eq!(pace_horizon_ns(10_000), 50_000_000);
    assert_eq!(pace_horizon_ns(1_000), 131_072_000);
    assert_eq!(std::mem::size_of::<TerminalIdKey>(), 8);
    assert_eq!(std::mem::size_of::<TerminalStateValue>(), 56);
    assert_eq!(std::mem::size_of::<TerminalStatsValue>(), 48);
}

#[test]
fn paced_directions_flag_their_limits_and_wait_instead_of_bursting() {
    let both = DevicePacing { available: true, fq: [true, true] };
    let policy = DevicePolicy { upload_kbps: 10_000, download_kbps: 1_000, blocked: false };
    let state = policy.state(&both);
    assert_eq!(state.flags, TERMINAL_FLAG_PACE_UP | TERMINAL_FLAG_PACE_UP << TERMINAL_DOWN);
    assert_eq!(TERMINAL_FLAG_PACE_UP << TERMINAL_DOWN, 0x4);
    assert_eq!(state.limit[TERMINAL_UP], TerminalLimit { cost_q16: 52_428_800, burst_ns: 50_000_000, tat_ns: 0 });
    assert_eq!(state.limit[TERMINAL_DOWN].burst_ns, 131_072_000);
    // Only the paced direction, only with a limit, only when available.
    let down = DevicePacing { available: true, fq: [false, true] };
    let state = DevicePolicy { upload_kbps: 10_000, download_kbps: 10_000, blocked: true }.state(&down);
    assert_eq!(state.flags, TERMINAL_FLAG_BLOCKED | TERMINAL_FLAG_PACE_UP << TERMINAL_DOWN);
    assert_eq!((state.limit[TERMINAL_UP].burst_ns, state.limit[TERMINAL_DOWN].burst_ns), (400_000_000, 50_000_000));
    assert_eq!(DevicePolicy { download_kbps: 10_000, ..Default::default() }.state(&DevicePacing { available: true, fq: [true, false] }).flags, 0);
    assert_eq!(policy.state(&DevicePacing { available: false, fq: [true, true] }), policy.state(&DevicePacing::default()));
    assert_eq!(both.to_json(), serde_json::json!({"available": true, "upload": true, "download": true}));
    assert_eq!(DevicePacing { available: false, fq: [true, true] }.to_json(), serde_json::json!({"available": false, "upload": false, "download": false}));
}

#[test]
fn fq_at_the_root_or_on_every_queue_of_mq_paces() {
    let link = |name: &str, ifindex: i32, master: i32, bridge: bool| PaceLink { name: name.into(), ifindex, master, bridge, ..Default::default() };
    let vlan = |name: &str, ifindex: i32, lower: i32| PaceLink { name: name.into(), ifindex, lower, ..Default::default() };
    let qdisc = |ifindex: i32, handle: u32, parent: u32, kind: &str| PaceQdisc { ifindex, handle, parent, kind: kind.into() };
    let links = [
        link("wan0", 2, 0, false),
        link("eth1", 3, 0, false),
        link("eth2", 4, 0, false),
        link("br-lan", 10, 0, true),
        link("lan0", 11, 10, false),
        link("lan1", 12, 10, false),
        link("br-empty", 20, 0, true),
        link("br-mixed", 30, 0, true),
        link("lan2", 31, 30, false),
        link("lan3", 32, 30, false),
        vlan("wan0.100", 40, 2),
        vlan("wan0.100.7", 41, 40),
        vlan("eth2.5", 42, 4),
        vlan("wan0.200", 43, 2),
        vlan("gone0.9", 44, 99),
    ];
    let root = 0xffff_ffff;
    let qdiscs = [
        qdisc(2, 0x8001_0000, root, "fq"),
        qdisc(2, 0xffff_0000, 0xffff_fff1, "clsact"),
        // mq: every queue has fq.
        qdisc(3, 0x8002_0000, root, "mq"),
        qdisc(3, 0x8003_0000, 0x8002_0001, "fq"),
        qdisc(3, 0x8004_0000, 0x8002_0002, "fq"),
        qdisc(3, 0xffff_0000, 0xffff_fff1, "clsact"),
        // mq: one queue has fq_codel.
        qdisc(4, 0x8005_0000, root, "mq"),
        qdisc(4, 0x8006_0000, 0x8005_0001, "fq"),
        qdisc(4, 0x8007_0000, 0x8005_0002, "fq_codel"),
        qdisc(10, 0, root, "noqueue"),
        qdisc(11, 0x10_0000, root, "fq"),
        qdisc(12, 0x11_0000, root, "fq"),
        qdisc(31, 0x12_0000, root, "fq"),
        qdisc(32, 0x13_0000, root, "fq_codel"),
        qdisc(40, 0, root, "noqueue"),
        qdisc(43, 0x14_0000, root, "pfifo_fast"),
    ];
    let paces = |name: &str| interface_paces(name, &links, &qdiscs);
    assert!(paces("wan0"));
    assert!(paces("eth1"), "mq with fq on every queue");
    assert!(!paces("eth2"), "mq with one queue without fq");
    assert!(paces("br-lan"), "a bridge whose ports all have fq");
    assert!(!paces("br-empty"), "a bridge without ports");
    assert!(!paces("br-mixed"), "a bridge with a port without fq");
    assert!(!paces("lan3"));
    assert!(!paces("gone0"));
    assert!(!paces(""), "an egress NAT without an interface leaves by the route");
    assert!(paces("wan0.100"), "a VLAN (noqueue) on a link with fq");
    assert!(paces("wan0.100.7"), "a VLAN on that VLAN (no root listed)");
    assert!(!paces("eth2.5"), "a VLAN on a link without fq on every queue");
    assert!(!paces("wan0.200"), "a VLAN with a queue of its own that is not fq");
    assert!(!paces("gone0.9"), "a VLAN whose link is gone");
    // An mq without queues listed does not pace.
    assert!(!interface_paces("eth1", &links, &qdiscs[2..3]));
}

#[test]
fn a_session_paces_by_the_interface_its_hook_sends_to() {
    let link = |name: &str, ifindex: i32, peer: i32| PaceLink { name: name.into(), ifindex, peer, ..Default::default() };
    let qdisc = |ifindex: i32, kind: &str| PaceQdisc { ifindex, handle: 0x8001_0000 * u32::from(kind != "noqueue"), parent: 0xffff_ffff, kind: kind.into() };
    let output = |interface: &str, output: &str, egress: bool| HookOutput { interface: interface.into(), output: output.into(), egress };
    let base = [
        link("eth0", 2, 0),
        PaceLink { name: "eth0.7".into(), ifindex: 3, lower: 2, ..Default::default() },
        // A session's veth boundary (ppp-l is the side egress NAT names), a
        // veerwan boundary, a guest's veth whose peer lives in another
        // namespace under the number of ppp-p.
        link("ppp-l", 10, 11),
        link("ppp-p", 11, 10),
        link("veerwan0", 12, 0),
        link("guest", 13, 11),
    ];
    let paces = |name: &str, outputs: &[HookOutput], qdiscs: &[PaceQdisc]| {
        let mut links = base.to_vec();
        follow_hook_outputs(&mut links, outputs);
        interface_paces(name, &links, qdiscs)
    };
    let fq = [qdisc(2, "fq"), qdisc(10, "noqueue"), qdisc(12, "noqueue"), qdisc(13, "noqueue")];
    let session = [output("ppp-p", "eth0", false), output("veerwan0", "eth0.7", true)];
    assert!(!paces("ppp-l", &[], &fq), "nothing says where the frames go");
    assert!(paces("ppp-l", &session, &fq), "the hook at the other end sends by eth0");
    assert!(paces("veerwan0", &session, &fq), "a session on a VLAN of eth0");
    assert!(!paces("guest", &session, &fq), "a veth that only shares the number");
    assert!(!paces("ppp-l", &session, &[qdisc(2, "cake"), qdisc(10, "noqueue")]), "cake sends at once");
    // The veth's own qdisc comes before the hook at its peer; an egress
    // hook takes the frames before the qdisc of its interface.
    assert!(paces("ppp-l", &session, &[qdisc(2, "cake"), qdisc(10, "fq")]));
    assert!(!paces("ppp-l", &session, &[qdisc(2, "fq"), qdisc(10, "pfifo_fast")]));
    assert!(!paces("veerwan0", &session, &[qdisc(2, "cake"), qdisc(12, "fq")]));
    assert!(paces("veerwan0", &session, &[qdisc(2, "fq"), qdisc(12, "pfifo_fast")]));
    // The named interface is gone.
    assert!(!paces("ppp-l", &[output("ppp-p", "eth9", false)], &fq));
}

#[test]
fn a_dialled_session_turns_pacing_on() {
    let (table, _maps) = table(8, 2);
    let net = FakeNetwork { fq: vec!["eth0"], ..Default::default() };
    table.set_pacing_interfaces(true, [vec!["ppp0".to_string()], vec!["br-lan".to_string()]], &net);
    assert_eq!(table.pacing().fq, [false, false]);
    let session = vec![HookOutput { interface: "ppp0".into(), output: "eth0".into(), egress: true }];
    table.set_hook_outputs(session, &net);
    assert_eq!(table.pacing().fq, [true, false]);
    // It stays with the next set of interfaces and ends with the session.
    table.set_pacing_interfaces(true, [vec!["ppp0".to_string()], vec!["eth0".to_string()]], &net);
    assert_eq!(table.pacing().fq, [true, true]);
    table.set_hook_outputs(Vec::new(), &net);
    assert_eq!(table.pacing().fq, [false, true]);
}

#[test]
fn a_pacing_change_rewrites_the_devices_with_a_limit() {
    let (table, maps) = table(8, 2);
    let net = FakeNetwork { fq: vec!["wan0"], ..Default::default() };
    table.put_policy(&net, "02:00:00:00:00:01", DevicePolicy { upload_kbps: 10_000, download_kbps: 10_000, blocked: false }, 2).unwrap();
    table.put_policy(&net, "02:00:00:00:00:02", DevicePolicy { blocked: true, ..Default::default() }, 2).unwrap();
    table.note_neighbour(7, mac(3), 2);
    maps.ops();
    let names = || [vec!["wan0".to_string()], vec!["br-lan".to_string()]];
    // Not available: nothing paces, nothing is written.
    table.set_pacing_interfaces(false, names(), &net);
    assert_eq!(table.pacing(), DevicePacing { available: false, fq: [false, false] });
    assert_eq!(maps.ops(), vec![]);
    // Upload leaves by wan0, which has fq: the limited device's state is
    // written again with the upload flag and the horizon.
    table.set_pacing_interfaces(true, names(), &net);
    assert_eq!(table.pacing(), DevicePacing { available: true, fq: [true, false] });
    assert_eq!(maps.ops(), vec![Op::State(1, TERMINAL_FLAG_PACE_UP, 52_428_800)]);
    assert_eq!(maps.state(1).limit[TERMINAL_UP].burst_ns, 50_000_000);
    assert_eq!(maps.state(1).limit[TERMINAL_DOWN].burst_ns, 400_000_000);
    // The same again writes nothing; a new device gets the flag at once.
    table.set_pacing_interfaces(true, names(), &net);
    assert_eq!(maps.ops(), vec![]);
    table.put_policy(&net, "02:00:00:00:00:04", DevicePolicy { upload_kbps: 1_000, ..Default::default() }, 3).unwrap();
    assert!(maps.ops().contains(&Op::State(4, TERMINAL_FLAG_PACE_UP, 0)));
    // br-lan gets fq on its ports: a refresh paces downloads too.
    let net = FakeNetwork { fq: vec!["wan0", "br-lan"], ..Default::default() };
    table.refresh_pacing(&net);
    assert_eq!(table.pacing().fq, [true, true]);
    let down = TERMINAL_FLAG_PACE_UP << TERMINAL_DOWN;
    assert_eq!(maps.ops(), vec![Op::State(1, TERMINAL_FLAG_PACE_UP | down, 52_428_800), Op::State(4, TERMINAL_FLAG_PACE_UP, 0)]);
    // A blocked device without a limit keeps its state; fq gone from wan0.
    table.refresh_pacing(&FakeNetwork { fq: vec!["br-lan"], ..Default::default() });
    assert_eq!(maps.ops(), vec![Op::State(1, down, 52_428_800), Op::State(4, 0, 0)]);
    assert_eq!(maps.state(2).flags, TERMINAL_FLAG_BLOCKED);
    let list = table.list(&net, 4).unwrap();
    assert_eq!(list.to_json()["pacing"], serde_json::json!({"available": true, "upload": false, "download": true}));
    // A table that is off neither paces nor writes.
    let off = DeviceTable::with_capacity(false, None, 8, 2);
    off.set_pacing_interfaces(true, names(), &net);
    assert_eq!(off.pacing(), DevicePacing::default());
}

#[test]
fn device_refs_and_policy_bodies() {
    assert_eq!(parse_device_ref("AA-bb-CC-dd-EE-f0").unwrap(), DeviceRef::Mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xf0]));
    assert_eq!(parse_device_ref("aa:bb:cc:dd:ee:f0").unwrap(), DeviceRef::Mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xf0]));
    assert_eq!(parse_device_ref("192.168.1.50").unwrap(), DeviceRef::Ip("192.168.1.50".parse().unwrap()));
    assert_eq!(parse_device_ref("fe80::1").unwrap(), DeviceRef::Ip("fe80::1".parse().unwrap()));
    for bad in ["01:00:5e:00:00:01", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:fg", "aabbccddeeff", "nope", "aa:bb-cc:dd:ee:ff"] {
        assert_eq!(parse_device_ref(bad).unwrap_err().status(), 400, "{bad}");
    }
    assert_eq!(format_mac(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f]), "aa:bb:cc:dd:ee:0f");
    let body = serde_json::json!({"download_kbps": 10000, "blocked": true});
    assert_eq!(parse_policy_body(&body).unwrap(), DevicePolicy { upload_kbps: 0, download_kbps: 10_000, blocked: true });
    assert_eq!(parse_policy_body(&serde_json::json!({})).unwrap(), DevicePolicy::default());
    assert_eq!(parse_policy_body(&serde_json::json!({"upload_kbps": 10_000_000})).unwrap().upload_kbps, 10_000_000);
    for bad in [
        serde_json::json!({"upload_kbps": 10_000_001}),
        serde_json::json!({"upload_kbps": -1}),
        serde_json::json!({"download_kbps": 1.5}),
        serde_json::json!({"download_kbps": "10"}),
        serde_json::json!({"blocked": 1}),
        serde_json::json!([]),
    ] {
        assert_eq!(parse_policy_body(&bad).unwrap_err().status(), 400, "{bad}");
    }
    assert_eq!(neighbour_device_mac(2, 0x02, Some(&mac(1))), Some(mac(1)));
    assert_eq!(neighbour_device_mac(10, 0x80, Some(&mac(1))), Some(mac(1)));
    assert_eq!(neighbour_device_mac(2, NUD_INCOMPLETE, Some(&mac(1))), None);
    assert_eq!(neighbour_device_mac(2, NUD_FAILED, Some(&mac(1))), None);
    assert_eq!(neighbour_device_mac(7, 0x02, Some(&mac(1))), None, "bridge fdb entries are no neighbours");
    assert_eq!(neighbour_device_mac(2, 0x02, Some(&[1, 2, 3, 4, 5, 6])), None, "multicast");
    assert_eq!(neighbour_device_mac(2, 0x02, Some(&[0, 1])), None);
    assert_eq!(neighbour_device_mac(2, 0x02, None), None);
}

#[test]
fn registration_writes_state_before_id_and_known_devices_cost_nothing() {
    let (table, maps) = table(8, 1);
    table.note_neighbour(7, mac(1), 10);
    assert_eq!(maps.ops(), vec![Op::ClearStats(1), Op::State(1, 0, 0), Op::Id(mac(1), 1)]);
    table.note_neighbour(7, mac(1), 20);
    assert!(maps.ops().is_empty(), "a known device is a memory update");
    table.note_neighbour(9, mac(2), 20);
    assert!(maps.ops().is_empty(), "not a LAN interface");
    let list = table.list(&NoDeviceNetwork, 0).unwrap();
    assert_eq!(list.devices.len(), 1);
    assert_eq!(list.devices[0].last_seen, format_unix(20));
    assert_eq!(list.devices[0].first_seen, format_unix(10));
}

#[test]
fn allocation_uses_fresh_indices_first_and_recycled_ones_last() {
    // Four indices, one recycled index kept queued.
    let (table, maps) = table(4, 1);
    for n in 1..=4 {
        table.note_neighbour(7, mac(n), n as i64);
    }
    assert_eq!(table.snapshot_indices().values().copied().collect::<Vec<_>>(), vec![1, 2, 3, 4]);
    let net = FakeNetwork::default();
    table.put_policy(&net, &format_mac(&mac(1)), DevicePolicy { blocked: true, ..Default::default() }, 5).unwrap();
    maps.ops();
    // Full: the two least recently seen devices without a policy (2, 3)
    // go, id first; the earlier recycled index (2) is used.
    table.note_neighbour(7, mac(5), 6);
    assert_eq!(
        maps.ops(),
        vec![
            Op::DeleteId(mac(2)),
            Op::State(2, 0, 0),
            Op::ClearStats(2),
            Op::DeleteId(mac(3)),
            Op::State(3, 0, 0),
            Op::ClearStats(3),
            Op::ClearStats(2),
            Op::State(2, 0, 0),
            Op::Id(mac(5), 2),
        ]
    );
    // Index 3 stays queued; the next new device recycles 4 and takes 3, so
    // the index recycled last is used last.
    table.note_neighbour(7, mac(6), 7);
    let indices = table.snapshot_indices();
    assert_eq!(indices.get(&mac(6)), Some(&3));
    assert_eq!(indices.get(&mac(4)), None);
    assert_eq!(indices.get(&mac(1)), Some(&1), "a device with a policy is never recycled");
}

#[test]
fn a_table_full_of_policy_devices_refuses() {
    let (table, _maps) = table(2, 1);
    let net = FakeNetwork::default();
    let blocked = DevicePolicy { blocked: true, ..Default::default() };
    table.put_policy(&net, &format_mac(&mac(1)), blocked, 1).unwrap();
    table.put_policy(&net, &format_mac(&mac(2)), blocked, 1).unwrap();
    assert_eq!(table.put_policy(&net, &format_mac(&mac(3)), blocked, 1).unwrap_err(), DeviceTableError::Full);
    assert_eq!(DeviceTableError::Full.status(), 507);
    table.note_neighbour(7, mac(4), 2);
    assert_eq!(table.snapshot_indices().len(), 2, "a neighbour does not get in either");
    // A device with a policy changes it in place.
    table.put_policy(&net, &format_mac(&mac(2)), DevicePolicy { download_kbps: 1, ..Default::default() }, 3).unwrap();
}

#[test]
fn a_policy_write_says_when_it_blocked_a_device() {
    // docs/DEVICES.md 8.2: only a change from not blocked to blocked
    // evicts; the flag is in the dataplane by then.
    let (table, maps) = table(8, 1);
    let net = FakeNetwork::default();
    let device = format_mac(&mac(1));
    let limit = DevicePolicy { upload_kbps: 1000, ..Default::default() };
    let block = DevicePolicy { blocked: true, upload_kbps: 1000, ..Default::default() };
    let (_, blocked) = table.put_policy_change(&net, &device, limit, 1).unwrap();
    assert!(!blocked, "a limit alone");
    maps.ops();
    let (view, blocked) = table.put_policy_change(&net, &device, block, 2).unwrap();
    assert!(blocked && view.policy.blocked);
    assert_eq!(maps.ops(), vec![Op::State(1, TERMINAL_FLAG_BLOCKED, 0)]);
    assert_eq!(maps.state(1).limit[TERMINAL_UP].cost_q16, limit_cost_q16(1000), "the limit stays with the block");
    assert!(!table.put_policy_change(&net, &device, block, 3).unwrap().1, "already blocked");
    assert!(!table.put_policy_change(&net, &device, DevicePolicy { blocked: true, ..Default::default() }, 4).unwrap().1, "a new limit on a blocked device");
    assert!(!table.put_policy_change(&net, &device, limit, 5).unwrap().1, "an unblock");
    assert!(table.put_policy_change(&net, &device, block, 6).unwrap().1, "blocked again");
    // A device the table did not hold yet, registered blocked.
    assert!(table.put_policy_change(&net, &format_mac(&mac(2)), block, 7).unwrap().1);
    assert!(!table.put_policy_change(&net, &format_mac(&mac(3)), limit, 7).unwrap().1);
    // The answer carries `evicted` only when set.
    let mut json_view = view.clone();
    assert!(json_view.to_json().get("evicted").is_none());
    json_view.evicted = Some(4);
    assert_eq!(json_view.to_json()["evicted"], serde_json::json!(4));
}

#[test]
fn policies_resolve_ips_write_state_and_reset_the_limit() {
    let (table, maps) = table(8, 1);
    let net = FakeNetwork { neighbours: vec![DeviceNeighbour { mac: mac(9), ip: Some("192.168.1.50".parse().unwrap()) }], ..Default::default() };
    let view = table.put_policy(&net, "192.168.1.50", DevicePolicy { download_kbps: 10_000, ..Default::default() }, 5).unwrap();
    assert_eq!(view.mac, mac(9));
    assert_eq!((view.interface.as_str(), view.addresses.clone()), ("br-lan", vec!["192.168.1.50".to_string()]));
    assert_eq!(view.policy.download_kbps, 10_000);
    assert_eq!(maps.ops(), vec![Op::ClearStats(1), Op::State(1, 0, 52_428_800), Op::Id(mac(9), 1)]);
    assert_eq!(table.put_policy(&net, "192.168.1.51", DevicePolicy::default(), 5).unwrap_err().status(), 404);
    // A change writes the whole state again, tat_ns 0.
    let view = table.put_policy(&net, "02:00:00:00:00:09", DevicePolicy { blocked: true, ..Default::default() }, 6).unwrap();
    assert!(view.policy.blocked && view.policy.download_kbps == 0, "the body replaces the policy");
    assert_eq!(maps.ops(), vec![Op::State(1, TERMINAL_FLAG_BLOCKED, 0)]);
    let view = table.delete_policy(&net, "02-00-00-00-00-09").unwrap();
    assert_eq!(view.policy, DevicePolicy::default());
    assert_eq!(maps.state(1), TerminalStateValue::default());
    assert_eq!(table.delete_policy(&net, "02:00:00:00:00:0a").unwrap_err().status(), 404);
    assert_eq!(table.delete_policy(&net, "nope").unwrap_err().status(), 400);
}

#[test]
fn counters_add_the_stored_base_and_move_last_seen() {
    let table = DeviceTable::with_capacity(true, None, 8, 1);
    table.load(&[DeviceRecord {
        mac: "02:00:00:00:00:01".into(),
        device_index: 5,
        download_kbps: 10_000,
        upload_bytes: 100,
        download_dropped: 3,
        first_seen: "2026-12-13T02:10:00Z".into(),
        last_seen: "2026-12-13T03:41:07Z".into(),
        ..Default::default()
    }]);
    let maps = FakeMaps::default();
    let attached = maps.clone();
    table.attach_maps(vec![1], move || Ok(Box::new(attached))).unwrap();
    // The stored device is programmed at its stored index; its counters are
    // not cleared (flows a hot restart kept count into them).
    assert_eq!(maps.ops(), vec![Op::State(5, 0, 52_428_800), Op::Id(mac(1), 5)]);
    assert!(!table.attach_maps(vec![1], || panic!("same maps")).unwrap());
    maps.set_stats(5, DeviceCounters { bytes: [10, 20], packets: [1, 2], dropped: [0, 1] });
    let now = GoTime::parse(RFC3339, "2026-12-13T04:00:00Z").unwrap().unix_sec();
    let list = table.list(&NoDeviceNetwork, now).unwrap();
    let device = &list.devices[0];
    assert_eq!(device.counters, DeviceCounters { bytes: [110, 20], packets: [1, 2], dropped: [0, 4] });
    assert_eq!((device.first_seen.as_str(), device.last_seen.as_str()), ("2026-12-13T02:10:00Z", "2026-12-13T04:00:00Z"));
    assert_eq!(list.to_json()["devices"][0]["download_dropped"], 4);
    assert_eq!(list.to_json()["capacity"], 4095);
    // Unmoved counters leave last_seen alone.
    let list = table.list(&NoDeviceNetwork, now + 60).unwrap();
    assert_eq!(list.devices[0].last_seen, "2026-12-13T04:00:00Z");
    // Other maps: the old counters become the base.
    let other = FakeMaps::default();
    let attached = other.clone();
    assert!(table.attach_maps(vec![2], move || Ok(Box::new(attached))).unwrap());
    let list = table.list(&NoDeviceNetwork, now).unwrap();
    assert_eq!(list.devices[0].counters.bytes, [110, 20]);
}

#[test]
fn load_keeps_indices_and_reindexes_broken_policy_rows() {
    let table = DeviceTable::with_capacity(true, None, 4, 1);
    let row = |mac: &str, index: i64, blocked: bool| DeviceRecord { mac: mac.into(), device_index: index, blocked, ..Default::default() };
    table.load(&[
        row("02:00:00:00:00:01", 2, false),
        row("02:00:00:00:00:02", 2, true),
        row("02:00:00:00:00:03", 9, false),
        row("01:00:00:00:00:04", 3, false),
        row("bad", 3, true),
    ]);
    let indices = table.snapshot_indices();
    assert_eq!(indices.get(&mac(1)), Some(&2));
    assert_eq!(indices.get(&mac(2)), Some(&1), "a policy row whose index was taken gets a fresh one");
    assert_eq!(indices.len(), 2);
    table.set_lan_interfaces(&["br-lan".into()], &FakeNetwork::default(), 1);
    table.note_neighbour(7, mac(7), 2);
    assert_eq!(table.snapshot_indices().get(&mac(7)), Some(&3), "fresh indices skip loaded ones");
}

#[test]
fn persistence_round_trip() {
    let db = open_test_db();
    let table = DeviceTable::with_capacity(true, Some(db.db.clone()), 8, 1);
    let maps = FakeMaps::default();
    let attached = maps.clone();
    table.attach_maps(vec![1], move || Ok(Box::new(attached))).unwrap();
    table.set_lan_interfaces(&["br-lan".into()], &FakeNetwork::default(), 1);
    table.note_neighbour(7, mac(1), 1_765_592_000);
    let net = FakeNetwork::default();
    table.put_policy(&net, &format_mac(&mac(2)), DevicePolicy { upload_kbps: 500, ..Default::default() }, 1_765_592_100).unwrap();
    // A policy change writes its row at once; the neighbour-only device
    // waits for the stop.
    let stored = veer_store::get_devices(&db.db).unwrap();
    assert_eq!(stored.iter().map(|r| r.mac.as_str()).collect::<Vec<_>>(), vec!["02:00:00:00:00:02"]);
    assert_eq!(stored[0].upload_kbps, 500);
    maps.set_stats(1, DeviceCounters { bytes: [7, 8], packets: [1, 1], dropped: [0, 0] });
    table.save().unwrap();
    let stored = veer_store::get_devices(&db.db).unwrap();
    assert_eq!(stored.len(), 2);
    assert_eq!((stored[0].device_index, stored[0].upload_bytes, stored[0].download_bytes), (1, 7, 8));

    let next = DeviceTable::with_capacity(true, Some(db.db.clone()), 8, 1);
    next.load_from_store().unwrap();
    let list = next.list(&NoDeviceNetwork, 0).unwrap();
    assert_eq!(list.devices.len(), 2);
    assert_eq!(list.devices[0].counters.bytes, [7, 8]);
    assert_eq!(list.devices[1].policy.upload_kbps, 500);
    assert_eq!(next.snapshot_indices(), table.snapshot_indices());

    // Off: the stored devices, and writes are refused.
    let off = DeviceTable::new(false, Some(db.db.clone()));
    let list = off.list(&NoDeviceNetwork, 0).unwrap();
    assert!(!list.enabled);
    assert_eq!(list.devices.len(), 2);
    assert_eq!(list.devices[1].policy.upload_kbps, 500);
    assert_eq!(off.put_policy(&net, &format_mac(&mac(1)), DevicePolicy::default(), 0).unwrap_err(), DeviceTableError::Disabled);
    assert_eq!(off.delete_policy(&net, &format_mac(&mac(1))).unwrap_err().status(), 409);
    assert_eq!(off.put_policy(&net, "nope", DevicePolicy::default(), 0).unwrap_err().status(), 400);
    off.save().unwrap();
    assert_eq!(veer_store::get_devices(&db.db).unwrap().len(), 2, "an off table writes nothing");
}

#[test]
fn policies_set_before_the_maps_exist_are_programmed_on_attach() {
    let table = DeviceTable::with_capacity(true, None, 8, 1);
    table.put_policy(&NoDeviceNetwork, &format_mac(&mac(3)), DevicePolicy { blocked: true, ..Default::default() }, 1).unwrap();
    let maps = FakeMaps::default();
    let attached = maps.clone();
    table.attach_maps(vec![1], move || Ok(Box::new(attached))).unwrap();
    assert_eq!(maps.ops(), vec![Op::State(1, TERMINAL_FLAG_BLOCKED, 0), Op::Id(mac(3), 1)]);
}

#[test]
fn remove_takes_the_record_out_of_the_maps_and_the_store() {
    // docs/DEVICES.md 9: id first, then state and counters, like a
    // recycle; the index waits behind the reserve; the store row goes.
    let db = open_test_db();
    let table = DeviceTable::with_capacity(true, Some(db.db.clone()), 8, 1);
    let maps = FakeMaps::default();
    let attached = maps.clone();
    table.attach_maps(vec![1], move || Ok(Box::new(attached))).unwrap();
    table.set_lan_interfaces(&["br-lan".into()], &FakeNetwork::default(), 1);
    let net = FakeNetwork::default();
    for n in 1..=3 {
        table.put_policy(&net, &format_mac(&mac(n)), DevicePolicy { upload_kbps: 500, ..Default::default() }, 10).unwrap();
    }
    table.delete_policy(&net, &format_mac(&mac(1))).unwrap();
    table.delete_policy(&net, &format_mac(&mac(2))).unwrap();
    maps.set_stats(1, DeviceCounters { bytes: [7, 8], packets: [1, 1], dropped: [0, 0] });
    maps.ops();
    // A device with a policy and one the table does not know stay out.
    let removal = table.remove(&[mac(1), mac(3), mac(9)]).unwrap();
    assert_eq!(removal.removed, vec![mac(1)]);
    assert_eq!(removal.to_json(), serde_json::json!({"removed": ["02:00:00:00:00:01"], "count": 1}));
    assert_eq!(maps.ops(), vec![Op::DeleteId(mac(1)), Op::State(1, 0, 0), Op::ClearStats(1)]);
    assert_eq!(table.snapshot_indices().keys().copied().collect::<Vec<_>>(), vec![mac(2), mac(3)]);
    let stored: Vec<String> = veer_store::get_devices(&db.db).unwrap().into_iter().map(|r| r.mac).collect();
    assert_eq!(stored, vec!["02:00:00:00:00:02", "02:00:00:00:00:03"]);
    // Fresh indices first; the removed one is used after them.
    for n in 4..=9 {
        table.note_neighbour(7, mac(n), 20);
    }
    assert_eq!(table.snapshot_indices().get(&mac(9)), Some(&1));
    // A device that comes back is a new one: no old counters.
    table.note_neighbour(7, mac(1), 30);
    let list = table.list(&NoDeviceNetwork, 30).unwrap();
    let back = list.devices.iter().find(|view| view.mac == mac(1)).unwrap();
    assert_eq!((back.counters.bytes, back.first_seen.as_str()), ([0, 0], "1970-01-01T00:00:30Z"));

    // Off: the store's rows only, a stored policy kept.
    let off = DeviceTable::new(false, Some(db.db.clone()));
    let removal = off.remove(&[mac(2), mac(3), mac(7)]).unwrap();
    assert_eq!(removal.removed, vec![mac(2)]);
    let stored: Vec<String> = veer_store::get_devices(&db.db).unwrap().into_iter().map(|r| r.mac).collect();
    assert_eq!(stored, vec!["02:00:00:00:00:03"]);
    assert_eq!(off.remove(&[]).unwrap(), DeviceRemoval::default());
}
