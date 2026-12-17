use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::*;
use crate::device_table::{removal_refusal, view_last_seen, DeviceCleanupView, DeviceCounters, DeviceLease, DevicePolicy, DeviceReservation, DEVICE_SOURCE_LEASE, DEVICE_SOURCE_TABLE};
use crate::managed_network_runtime::{ManagedNetworkDHCPv4Config, ManagedNetworkDHCPv4LeaseRecord};
use veer_managednet::DHCPv4Reservation;

const A: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
const B: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0b];
const C: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0c];
const D: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0d];

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn neighbour(mac: [u8; 6], addr: &str) -> DeviceNeighbour {
    DeviceNeighbour { mac, ip: Some(ip(addr)) }
}

fn lan(name: &str, ifindex: i32, bridge: bool, neighbours: Vec<DeviceNeighbour>) -> LanNeighbours {
    LanNeighbours { interface: name.into(), ifindex, bridge, neighbours }
}

fn lease(bridge: &str, mac: [u8; 6], addr: &str, hostname: &str, expires_at: i64) -> ManagedNetworkDHCPv4LeaseRecord {
    ManagedNetworkDHCPv4LeaseRecord {
        bridge: bridge.into(),
        client_key: mac.to_vec(),
        mac: format_mac(&mac),
        ip: addr.into(),
        hostname: hostname.into(),
        expires_at,
    }
}

fn config(bridge: &str, reservations: &[([u8; 6], &str, &str)]) -> ManagedNetworkDHCPv4Config {
    ManagedNetworkDHCPv4Config {
        bridge: bridge.into(),
        reservations: reservations
            .iter()
            .map(|(mac, addr, remark)| DHCPv4Reservation { mac_address: format_mac(mac).to_uppercase(), ipv4_address: addr.to_string(), remark: remark.to_string() })
            .collect(),
        ..Default::default()
    }
}

fn table_row(mac: [u8; 6], rx_bytes: u64) -> DeviceView {
    DeviceView {
        mac,
        counters: DeviceCounters { bytes: [rx_bytes, 0], ..Default::default() },
        policy: DevicePolicy { blocked: true, ..Default::default() },
        first_seen: "2026-12-01T00:00:00Z".into(),
        last_seen: "2026-12-02T00:00:00Z".into(),
        sources: vec![DEVICE_SOURCE_TABLE],
        ..Default::default()
    }
}

fn fdb(mac: [u8; 6], port_index: i32, master_index: i32, updated: u32) -> FdbEntry {
    FdbEntry { mac, port_index, master_index, permanent: false, self_entry: false, updated }
}

#[derive(Default)]
struct Inputs {
    table: Vec<DeviceView>,
    lan: Vec<LanNeighbours>,
    leases: Vec<ManagedNetworkDHCPv4LeaseRecord>,
    configs: Vec<ManagedNetworkDHCPv4Config>,
    fdb: Vec<FdbEntry>,
    names: BTreeMap<i32, String>,
}

impl Inputs {
    fn merge(&self) -> Vec<DeviceView> {
        merge_inventory(&InventoryInputs {
            table: &self.table,
            lan: &self.lan,
            leases: &self.leases,
            configs: &self.configs,
            fdb: &self.fdb,
            names: &self.names,
        })
    }
}

fn one(views: &[DeviceView], mac: [u8; 6]) -> &DeviceView {
    let found: Vec<&DeviceView> = views.iter().filter(|view| view.mac == mac).collect();
    assert_eq!(found.len(), 1, "{} in {views:?}", format_mac(&mac));
    found[0]
}

#[test]
fn a_table_only_device_keeps_its_counters_and_is_offline() {
    let views = Inputs { table: vec![table_row(A, 7)], ..Default::default() }.merge();
    assert_eq!(views.len(), 1);
    let view = &views[0];
    assert_eq!(view.counters.bytes[0], 7);
    assert!(view.policy.blocked);
    assert_eq!(view.first_seen, "2026-12-01T00:00:00Z");
    assert!(!view.online && view.interface.is_empty() && view.addresses.is_empty() && view.port.is_empty());
    assert_eq!(view.sources, vec!["table"]);
}

#[test]
fn a_neighbour_only_device_is_online_with_zero_counters() {
    let views = Inputs { lan: vec![lan("br-lan", 5, false, vec![neighbour(A, "192.168.1.9")])], ..Default::default() }.merge();
    let view = one(&views, A);
    assert!(view.online);
    assert_eq!(view.interface, "br-lan");
    assert_eq!(view.addresses, vec!["192.168.1.9"]);
    assert_eq!(view.counters, DeviceCounters::default());
    assert_eq!(view.policy, DevicePolicy::default());
    assert!(view.first_seen.is_empty() && view.last_seen.is_empty());
    assert_eq!(view.sources, vec!["neighbour"]);
}

#[test]
fn a_lease_only_device_is_offline_with_its_lease() {
    let views = Inputs { leases: vec![lease("br-lan", A, "192.168.1.50", "phone", 1_800_000_000)], ..Default::default() }.merge();
    let view = one(&views, A);
    assert!(!view.online && view.interface.is_empty() && view.addresses.is_empty());
    assert_eq!(view.lease, Some(DeviceLease { interface: "br-lan".into(), address: "192.168.1.50".into(), expires_at: 1_800_000_000 }));
    assert_eq!(view.hostname, "phone");
    assert_eq!(view.reservation, None);
    assert_eq!(view.sources, vec!["lease"]);
}

#[test]
fn a_reservation_only_device_is_offline_with_its_reservation() {
    let views = Inputs { configs: vec![config("br-lan", &[(A, " 192.168.1.20 ", "printer")])], ..Default::default() }.merge();
    let view = one(&views, A);
    assert!(!view.online);
    assert_eq!(view.reservation, Some(DeviceReservation { interface: "br-lan".into(), address: "192.168.1.20".into(), remark: "printer".into() }));
    assert_eq!(view.lease, None);
    assert!(view.hostname.is_empty());
    assert_eq!(view.sources, vec!["reservation"]);
}

#[test]
fn all_four_sources_merge_into_one_device() {
    let views = Inputs {
        table: vec![table_row(A, 9)],
        lan: vec![lan("br-lan", 5, false, vec![neighbour(A, "192.168.1.50")])],
        leases: vec![lease("br-lan", A, "192.168.1.50", "laptop", 1_800_000_000)],
        configs: vec![config("br-lan", &[(A, "192.168.1.50", "mine")])],
        ..Default::default()
    }
    .merge();
    assert_eq!(views.len(), 1);
    let view = &views[0];
    assert_eq!(view.sources, vec!["table", "neighbour", "lease", "reservation"]);
    assert_eq!(view.counters.bytes[0], 9);
    assert!(view.online);
    assert_eq!(view.hostname, "laptop");
    assert!(view.lease.is_some() && view.reservation.is_some());
}

#[test]
fn addresses_list_ipv4_first_then_ipv6_each_sorted() {
    let views = Inputs {
        lan: vec![lan(
            "br-lan",
            5,
            false,
            vec![
                neighbour(A, "fe80::1"),
                neighbour(A, "2001:db8::20"),
                neighbour(A, "192.168.1.9"),
                neighbour(A, "2001:db8::3"),
                DeviceNeighbour { mac: A, ip: None },
            ],
        )],
        ..Default::default()
    }
    .merge();
    assert_eq!(one(&views, A).addresses, vec!["192.168.1.9", "2001:db8::3", "2001:db8::20", "fe80::1"]);
}

#[test]
fn a_device_on_two_interfaces_takes_the_first_by_name() {
    let views = Inputs {
        lan: vec![lan("lan2", 7, false, vec![neighbour(A, "10.0.2.9")]), lan("lan1", 6, false, vec![neighbour(A, "10.0.1.9")])],
        ..Default::default()
    }
    .merge();
    let view = one(&views, A);
    assert_eq!(view.interface, "lan1");
    assert_eq!(view.addresses, vec!["10.0.1.9", "10.0.2.9"]);
}

#[test]
fn of_two_leases_the_current_interface_wins_else_the_latest() {
    let leases = vec![lease("br-a", A, "10.0.1.5", "on-a", 1_800_000_100), lease("br-b", A, "10.0.2.5", "on-b", 1_800_000_000)];
    // Online on br-b: its lease, though it expires first.
    let views = Inputs { lan: vec![lan("br-b", 5, false, vec![neighbour(A, "10.0.2.5")])], leases: leases.clone(), ..Default::default() }.merge();
    let view = one(&views, A);
    assert_eq!(view.lease.as_ref().map(|l| l.interface.as_str()), Some("br-b"));
    assert_eq!(view.hostname, "on-b");
    // Offline: the lease expiring last.
    let views = Inputs { leases, ..Default::default() }.merge();
    let view = one(&views, A);
    assert_eq!(view.lease.as_ref().map(|l| l.interface.as_str()), Some("br-a"));
    assert_eq!(view.hostname, "on-a");
}

#[test]
fn of_two_reservations_the_current_interface_wins_else_the_first_bridge() {
    let configs = vec![config("br-b", &[(A, "10.0.2.7", "b")]), config("br-a", &[(A, "10.0.1.7", "a")])];
    let views = Inputs { lan: vec![lan("br-b", 5, false, vec![neighbour(A, "10.0.2.7")])], configs: configs.clone(), ..Default::default() }.merge();
    assert_eq!(one(&views, A).reservation.as_ref().map(|r| r.remark.as_str()), Some("b"));
    let views = Inputs { configs, ..Default::default() }.merge();
    assert_eq!(one(&views, A).reservation.as_ref().map(|r| r.remark.as_str()), Some("a"));
}

#[test]
fn the_host_name_falls_back_to_another_lease() {
    let views = Inputs {
        lan: vec![lan("br-b", 5, false, vec![neighbour(A, "10.0.2.5")])],
        leases: vec![
            lease("br-a", A, "10.0.1.5", "old", 1_800_000_000),
            lease("br-c", A, "10.0.3.5", "newer", 1_800_000_200),
            lease("br-d", A, "10.0.4.5", "", 1_800_000_300),
            lease("br-b", A, "10.0.2.5", "", 1_800_000_100),
        ],
        ..Default::default()
    }
    .merge();
    let view = one(&views, A);
    assert_eq!(view.lease.as_ref().map(|l| l.interface.as_str()), Some("br-b"));
    assert_eq!(view.hostname, "newer");
}

#[test]
fn the_port_is_the_learned_member_port_of_the_bridge() {
    let names: BTreeMap<i32, String> = [(5, "br-lan"), (6, "eth1"), (7, "eth2"), (8, "eth3"), (9, "other")].into_iter().map(|(i, n)| (i, n.to_string())).collect();
    let views = Inputs {
        lan: vec![lan("br-lan", 5, true, vec![neighbour(A, "192.168.1.9")])],
        fdb: vec![
            // The bridge's own and static entries, a device's own filter,
            // another bridge's entry: none counts.
            FdbEntry { permanent: true, ..fdb(A, 6, 5, 0) },
            FdbEntry { self_entry: true, ..fdb(A, 7, 0, 0) },
            FdbEntry { self_entry: true, ..fdb(A, 7, 5, 0) },
            fdb(A, 9, 4, 0),
            fdb(A, 7, 5, 300),
            fdb(A, 8, 5, 20),
            fdb(B, 6, 5, 0),
        ],
        names,
        ..Default::default()
    }
    .merge();
    assert_eq!(one(&views, A).port, "eth3");
}

#[test]
fn the_port_is_empty_off_a_bridge_or_without_a_learned_entry() {
    let names: BTreeMap<i32, String> = [(5, "eth1".to_string()), (6, "eth9".to_string())].into_iter().collect();
    let views = Inputs {
        lan: vec![lan("eth1", 5, false, vec![neighbour(A, "10.0.0.9")]), lan("br-x", 7, true, vec![neighbour(B, "10.1.0.9")])],
        fdb: vec![fdb(A, 6, 5, 0), FdbEntry { permanent: true, ..fdb(B, 6, 7, 0) }],
        names,
        ..Default::default()
    }
    .merge();
    assert!(one(&views, A).port.is_empty());
    assert!(one(&views, B).port.is_empty());
}

#[test]
fn multicast_and_zero_macs_are_ignored() {
    let multicast = [0x01, 0x00, 0x5e, 0, 0, 1];
    let zero = [0u8; 6];
    let views = Inputs {
        table: vec![table_row(multicast, 1)],
        lan: vec![lan("br-lan", 5, false, vec![neighbour(zero, "10.0.0.1"), neighbour(multicast, "10.0.0.2"), neighbour(A, "10.0.0.3")])],
        leases: vec![lease("br-lan", zero, "10.0.0.4", "", 1_800_000_000), ManagedNetworkDHCPv4LeaseRecord { mac: "bogus".into(), ..lease("br-lan", B, "10.0.0.5", "", 1) }],
        configs: vec![config("br-lan", &[(multicast, "10.0.0.6", "")])],
        ..Default::default()
    }
    .merge();
    assert_eq!(views.iter().map(|v| v.mac).collect::<Vec<_>>(), vec![A]);
}

#[test]
fn devices_are_sorted_by_mac() {
    let views = Inputs {
        table: vec![table_row(D, 1)],
        lan: vec![lan("br-lan", 5, false, vec![neighbour(C, "10.0.0.3")])],
        leases: vec![lease("br-lan", B, "10.0.0.2", "", 1_800_000_000)],
        configs: vec![config("br-lan", &[(A, "10.0.0.1", "")])],
        ..Default::default()
    }
    .merge();
    assert_eq!(views.iter().map(|v| v.mac).collect::<Vec<_>>(), vec![A, B, C, D]);
}

#[test]
fn counted_connections_serve_five_seconds_and_a_failed_count_is_not_kept() {
    let state = DeviceInventoryState::default();
    let start = Instant::now();
    let mut calls = 0;
    let mut count = |value: Option<u64>| {
        calls += 1;
        value.map(|value| BTreeMap::from([(1u32, value)]))
    };
    assert_eq!(state.connections(start, || count(None)), None);
    let (at, first) = state.connections(start, || count(Some(4))).expect("counted");
    assert_eq!(first, BTreeMap::from([(1, 4)]));
    assert!(at > 0);
    let again = state.connections(start + Duration::from_millis(4_900), || count(Some(5))).expect("kept");
    assert_eq!(again, (at, BTreeMap::from([(1, 4)])));
    let fresh = state.connections(start + INVENTORY_CONNECTIONS_TTL, || count(Some(6))).expect("recounted");
    assert_eq!(fresh.1, BTreeMap::from([(1, 6)]));
    assert_eq!(calls, 3);
}

#[test]
fn the_list_json_has_the_sample_times() {
    let list = DeviceList { enabled: true, devices: vec![DeviceView { mac: A, connections: Some(2), ..Default::default() }, DeviceView { mac: B, ..Default::default() }], sampled_at_ms: 1_700_000_000_123, ..Default::default() };
    let json = list.to_json();
    assert_eq!(json["sampled_at_ms"], 1_700_000_000_123i64);
    assert!(json.get("connections_sampled_at_ms").is_none());
    assert_eq!(json["devices"][0]["connections"], 2);
    assert!(json["devices"][1].get("connections").is_none());
    assert!(json.get("cleanup").is_none(), "only the daemon's list carries the cleanup");
    let json = DeviceList { connections_sampled_at_ms: 1_700_000_000_456, cleanup: Some(DeviceCleanupView { auto_cleanup_days: 30, removable: 2 }), ..list }.to_json();
    assert_eq!(json["connections_sampled_at_ms"], 1_700_000_000_456i64);
    assert_eq!(json["cleanup"], serde_json::json!({"auto_cleanup_days": 30, "removable": 2}));
}

#[test]
fn a_record_is_removable_only_offline_without_a_policy_or_a_reservation() {
    // docs/DEVICES.md 9.1, in the order the API reports the reasons.
    let base = DeviceView { mac: A, sources: vec![DEVICE_SOURCE_TABLE], ..Default::default() };
    assert_eq!(removal_refusal(&base), None);
    assert_eq!(base.to_json()["removable"], false, "a view says so only once the inventory decided");
    let refused = |view: DeviceView| removal_refusal(&view).map(|err| (err.status(), err.message()));
    let (status, message) = refused(DeviceView { sources: vec![DEVICE_SOURCE_LEASE], ..base.clone() }).unwrap();
    assert_eq!((status, message.contains("no record")), (404, true), "{message}");
    let (status, message) = refused(DeviceView { online: true, policy: DevicePolicy { blocked: true, ..Default::default() }, ..base.clone() }).unwrap();
    assert_eq!((status, message.contains("is online")), (409, true), "{message}");
    let (status, message) = refused(DeviceView { policy: DevicePolicy { download_kbps: 1000, ..Default::default() }, ..base.clone() }).unwrap();
    assert_eq!((status, message.contains("clear its policy")), (409, true), "{message}");
    let reservation = Some(DeviceReservation { interface: "br-lan".into(), address: "192.168.1.20".into(), remark: String::new() });
    let (status, message) = refused(DeviceView { reservation, ..base.clone() }).unwrap();
    assert_eq!((status, message.contains("reservation on br-lan")), (409, true), "{message}");
    // A lease does not keep the record: the device stays listed until it expires.
    assert_eq!(refused(DeviceView { lease: Some(DeviceLease::default()), sources: vec![DEVICE_SOURCE_TABLE, DEVICE_SOURCE_LEASE], ..base.clone() }), None);
    // Last seen, else first seen, else never.
    assert_eq!(view_last_seen(&DeviceView { last_seen: "2026-12-13T03:41:07Z".into(), first_seen: "2026-12-01T00:00:00Z".into(), ..base.clone() }), 1_797_133_267);
    assert_eq!(view_last_seen(&DeviceView { first_seen: "2026-12-01T00:00:00Z".into(), ..base.clone() }), 1_796_083_200);
    assert_eq!(view_last_seen(&base), 0);
}

#[test]
fn the_json_has_the_inventory_fields() {
    let view = DeviceView {
        mac: A,
        interface: "br-lan".into(),
        port: "eth1".into(),
        online: true,
        hostname: "laptop".into(),
        lease: Some(DeviceLease { interface: "br-lan".into(), address: "192.168.1.50".into(), expires_at: 1_800_000_000 }),
        sources: vec!["neighbour", "lease"],
        ..Default::default()
    };
    let json = view.to_json();
    assert_eq!(json["port"], "eth1");
    assert_eq!(json["online"], true);
    assert_eq!(json["hostname"], "laptop");
    assert_eq!(json["sources"], serde_json::json!(["neighbour", "lease"]));
    assert_eq!(json["lease"], serde_json::json!({"interface": "br-lan", "address": "192.168.1.50", "expires_at": "2027-01-15T08:00:00Z"}));
    assert!(json.get("reservation").is_none());
    let json = DeviceView { mac: A, ..Default::default() }.to_json();
    assert_eq!(json["port"], "");
    assert_eq!(json["hostname"], "");
    assert!(json.get("lease").is_none() && json.get("reservation").is_none());
}

#[test]
fn lan_names_join_the_egress_parents_and_the_dhcp_bridges() {
    let names = inventory_lan_names(&["br-lan".into(), " ".into(), "eth2".into()], &[config("br-guest", &[]), config("br-lan", &[])]);
    assert_eq!(names, vec!["br-guest", "br-lan", "eth2"]);
}

#[test]
fn stale_neighbours_are_confirmed_at_most_every_30_seconds() {
    let state = DeviceInventoryState::default();
    let t0 = Instant::now();
    assert!(state.take_confirm(t0));
    assert!(!state.take_confirm(t0 + Duration::from_secs(29)));
    assert!(state.take_confirm(t0 + Duration::from_secs(30)));
    assert!(!state.take_confirm(t0 + Duration::from_secs(31)));
}

// ---- collect_inventory over a fake host ----

#[derive(Default)]
struct FakeHost {
    links: Vec<InventoryLink>,
    neighbours: BTreeMap<i32, Vec<DeviceNeighbour>>,
    fdb: Vec<FdbEntry>,
    reads: crate::gosync::Mutex<Vec<String>>,
}

impl FakeHost {
    fn reads(&self) -> Vec<String> {
        std::mem::take(&mut *self.reads.lock())
    }
}

impl InventoryHost for FakeHost {
    fn links(&self) -> Vec<InventoryLink> {
        self.reads.lock().push("links".into());
        self.links.clone()
    }
    fn neighbours(&self, ifindex: i32) -> Vec<DeviceNeighbour> {
        self.reads.lock().push(format!("neigh {ifindex}"));
        self.neighbours.get(&ifindex).cloned().unwrap_or_default()
    }
    fn bridge_fdb(&self) -> Vec<FdbEntry> {
        self.reads.lock().push("fdb".into());
        self.fdb.clone()
    }
    fn confirm_stale_neighbours(&self, ifindex: i32) {
        self.reads.lock().push(format!("confirm {ifindex}"));
    }
}

impl DeviceNetwork for FakeHost {
    fn link_index(&self, name: &str) -> Option<i32> {
        self.links.iter().find(|link| link.name == name).map(|link| link.index)
    }
    fn neighbours(&self, ifindex: i32) -> Vec<DeviceNeighbour> {
        InventoryHost::neighbours(self, ifindex)
    }
}

fn host() -> FakeHost {
    FakeHost {
        links: vec![
            InventoryLink { index: 5, name: "br-lan".into(), bridge: true },
            InventoryLink { index: 6, name: "eth1".into(), bridge: false },
            InventoryLink { index: 8, name: "br-guest".into(), bridge: true },
        ],
        neighbours: [(5, vec![neighbour(A, "192.168.1.9")]), (8, vec![neighbour(B, "192.168.2.9")])].into_iter().collect(),
        fdb: vec![fdb(A, 6, 5, 3)],
        ..Default::default()
    }
}

#[test]
fn an_off_table_lists_neighbours_and_leases_with_zero_counters() {
    let host = host();
    let egress = vec!["br-lan".to_string()];
    let leases = vec![lease("br-guest", C, "192.168.2.50", "tv", 1_800_000_000)];
    let configs = vec![config("br-guest", &[])];
    let sources = InventorySources { table: None, db: None, egress_lan: &egress, leases: &leases, configs: &configs };
    let list = collect_inventory(&sources, &host, true, 100).unwrap();
    assert!(!list.enabled);
    assert_eq!(list.devices.iter().map(|v| v.mac).collect::<Vec<_>>(), vec![A, B, C]);
    let a = one(&list.devices, A);
    assert_eq!((a.interface.as_str(), a.port.as_str()), ("br-lan", "eth1"));
    assert_eq!(one(&list.devices, B).interface, "br-guest");
    assert!(list.devices.iter().all(|v| v.counters == DeviceCounters::default() && v.first_seen.is_empty()));
    assert_eq!(host.reads(), vec!["links", "confirm 5", "confirm 8", "neigh 5", "neigh 8", "fdb"].into_iter().map(String::from).collect::<Vec<_>>());
    // Without a confirmation, and nothing more read.
    collect_inventory(&sources, &host, false, 100).unwrap();
    assert_eq!(host.reads(), vec!["links", "neigh 5", "neigh 8", "fdb"].into_iter().map(String::from).collect::<Vec<_>>());
}

#[test]
fn no_lan_interface_reads_nothing_of_the_host() {
    let host = host();
    let leases = vec![lease("br-gone", C, "192.168.9.50", "", 1_800_000_000)];
    let sources = InventorySources { table: None, db: None, egress_lan: &[], leases: &leases, configs: &[] };
    let list = collect_inventory(&sources, &host, true, 100).unwrap();
    assert_eq!(list.devices.iter().map(|v| v.mac).collect::<Vec<_>>(), vec![C]);
    assert!(host.reads().is_empty());
}

#[test]
fn an_on_table_registers_neighbours_but_not_lease_only_devices() {
    let host = host();
    let table = DeviceTable::new(true, None);
    table.set_lan_interfaces(&["br-lan".to_string()], &host, 50);
    host.reads();
    let egress = vec!["br-lan".to_string()];
    let leases = vec![lease("br-lan", C, "192.168.1.50", "tv", 1_800_000_000)];
    let configs = vec![config("br-guest", &[(D, "192.168.2.20", "")])];
    let sources = InventorySources { table: Some(&table), db: None, egress_lan: &egress, leases: &leases, configs: &configs };
    let list = collect_inventory(&sources, &host, false, 100).unwrap();
    assert!(list.enabled);
    assert_eq!(list.devices.iter().map(|v| v.mac).collect::<Vec<_>>(), vec![A, B, C, D]);
    assert_eq!(one(&list.devices, A).sources, vec!["table", "neighbour"]);
    // br-guest is not the table's LAN interface: its neighbour is listed,
    // not registered.
    assert_eq!(one(&list.devices, B).sources, vec!["neighbour"]);
    assert_eq!(one(&list.devices, C).sources, vec!["lease"]);
    assert_eq!(one(&list.devices, D).sources, vec!["reservation"]);
    // The table read the neighbours the inventory had read.
    assert_eq!(host.reads(), vec!["links", "neigh 5", "neigh 8", "fdb"].into_iter().map(String::from).collect::<Vec<_>>());
    let registered = table.list(&host, 100).unwrap();
    assert_eq!(registered.devices.iter().map(|v| v.mac).collect::<Vec<_>>(), vec![A]);
}

#[test]
fn stored_leases_round_trip_their_client_key() {
    let record = ManagedNetworkDHCPv4LeaseRecord { client_key: vec![0x00, 0x01, 0xff], ..lease("br-lan", A, "192.168.1.5", "pc", 1_800_000_000) };
    let stored = stored_lease(&record);
    assert_eq!(stored.client_key, "0001ff");
    assert_eq!(lease_record(&stored), Some(record));
    assert_eq!(lease_record(&StoredDHCPv4Lease { client_key: "zz".into(), ..stored }), None);
}

/// A managed network runtime holding leases and keeping what it is handed.
#[derive(Default)]
struct LeaseRuntime {
    leases: Vec<ManagedNetworkDHCPv4LeaseRecord>,
    /// The bridges with a DHCPv4 server.
    bridges: Vec<&'static str>,
    restored: crate::gosync::Mutex<Vec<Vec<ManagedNetworkDHCPv4LeaseRecord>>>,
}

impl crate::managed_network_runtime::ManagedNetworkRuntime for LeaseRuntime {
    fn reconcile(&self, _items: &[crate::model::ManagedNetwork], _reservations: &[crate::model::ManagedNetworkReservation]) -> Result<()> {
        Ok(())
    }
    fn snapshot_status(&self) -> BTreeMap<i64, crate::managed_network_runtime::ManagedNetworkRuntimeStatus> {
        BTreeMap::new()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
    fn dhcpv4_leases(&self) -> Vec<ManagedNetworkDHCPv4LeaseRecord> {
        self.leases.clone()
    }
    fn restore_dhcpv4_leases(&self, records: Vec<ManagedNetworkDHCPv4LeaseRecord>) {
        self.restored.lock().push(records);
    }
    fn dhcpv4_configs(&self) -> Vec<ManagedNetworkDHCPv4Config> {
        self.bridges.iter().map(|bridge| ManagedNetworkDHCPv4Config { bridge: bridge.to_string(), ..Default::default() }).collect()
    }
}

#[test]
fn leases_saved_at_stop_are_handed_back_at_start() {
    use std::sync::Arc;
    let db = crate::db::test_support::open_test_db();
    let leases = vec![
        ManagedNetworkDHCPv4LeaseRecord { client_key: b"id:client-a".to_vec(), ..lease("br-lan", A, "192.168.1.50", "laptop", 1_800_000_000) },
        lease("br-guest", B, "192.168.2.50", "", 1_800_000_100),
    ];
    let old = Arc::new(LeaseRuntime { leases: leases.clone(), ..Default::default() });
    let pm = crate::procmgr::ProcessManager { db: Some(db.db.clone()), managed_network_runtime: Some(old), ..crate::procmgr::ProcessManager::bare() };
    pm.save_dhcpv4_leases().unwrap();
    assert_eq!(veer_store::get_dhcpv4_leases(&db.db).unwrap().len(), 2);

    let new = Arc::new(LeaseRuntime::default());
    let pm = crate::procmgr::ProcessManager { db: Some(db.db.clone()), managed_network_runtime: Some(new.clone()), ..crate::procmgr::ProcessManager::bare() };
    pm.restore_dhcpv4_leases();
    assert_eq!(*new.restored.lock(), vec![leases]);

    // A row whose client key is not hex is dropped; an empty store hands
    // back nothing.
    veer_store::replace_dhcpv4_leases(&db.db, &[StoredDHCPv4Lease { client_key: "xyz".into(), ..Default::default() }]).unwrap();
    let new = Arc::new(LeaseRuntime::default());
    let pm = crate::procmgr::ProcessManager { db: Some(db.db.clone()), managed_network_runtime: Some(new.clone()), ..crate::procmgr::ProcessManager::bare() };
    pm.restore_dhcpv4_leases();
    assert!(new.restored.lock().is_empty());
}

#[test]
fn saved_leases_of_a_bridge_without_a_server_stay_until_they_expire() {
    use std::sync::Arc;
    let db = crate::db::test_support::open_test_db();
    let now = crate::device_table::unix_now();
    let saved = |bridge: &str, mac: [u8; 6], ip: &str, expires_at: i64| stored_lease(&lease(bridge, mac, ip, "", expires_at));
    veer_store::replace_dhcpv4_leases(
        &db.db,
        &[
            // br-lan has a server: its own leases replace these.
            saved("br-lan", A, "192.168.1.60", now + 3600),
            // br-guest has none in this run: kept while unexpired.
            saved("br-guest", B, "192.168.2.50", now + 3600),
            saved("br-guest", C, "192.168.2.51", now - 1),
        ],
    )
    .unwrap();
    let running = lease("br-lan", A, "192.168.1.50", "laptop", now + 7200);
    let rt = Arc::new(LeaseRuntime { leases: vec![running.clone()], bridges: vec!["br-lan"], ..Default::default() });
    let pm = crate::procmgr::ProcessManager { db: Some(db.db.clone()), managed_network_runtime: Some(rt), ..crate::procmgr::ProcessManager::bare() };
    pm.save_dhcpv4_leases().unwrap();
    let rows = veer_store::get_dhcpv4_leases(&db.db).unwrap();
    assert_eq!(rows, vec![stored_lease(&running), saved("br-guest", B, "192.168.2.50", now + 3600)]);
}
