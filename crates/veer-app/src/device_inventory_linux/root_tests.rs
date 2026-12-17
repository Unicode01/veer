//! Root test of the device inventory's netlink side: a bridge with two
//! veth guests, neighbour entries the kernel made from pings (IPv4 and two
//! IPv6 addresses of one guest) and the bridge's learned forwarding
//! database, read and merged as the API does.
//!
//! `#[ignore]`d: run it on the test box inside the wrapper of
//! docs/riir/CONVENTIONS.md section 6.

use super::NetlinkInventoryHost;
use crate::dataplane_perf_test_support::*;
use crate::device_inventory::{collect_inventory, InventorySources};
use crate::device_table::{format_mac, parse_mac, unix_now};

struct Topology {
    bridge: String,
    guests: Vec<(String, String, String)>,
}

impl Topology {
    fn cleanup(&self) {
        for (ns, host_if, _) in &self.guests {
            run_dataplane_perf_cmd(&["ip", "link", "del", host_if]);
            run_dataplane_perf_cmd(&["ip", "netns", "del", ns]);
        }
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.bridge]);
    }
}

impl Drop for Topology {
    fn drop(&mut self) {
        self.cleanup();
    }
}

const BRIDGE_V4: &str = "198.18.40.1";
const BRIDGE_V6: &str = "2001:db8:40::1";
const GUEST_V4: [&str; 2] = ["198.18.40.2", "198.18.40.3"];
const GUEST_V6: [&str; 2] = ["2001:db8:40::2", "2001:db8:40::12"];

#[test]
#[ignore = "root: needs ip, ping and the wrapper's namespaces"]
fn root_device_inventory_merges_neighbours_and_the_learned_port() {
    for command in ["ip", "ping"] {
        if veer_sys::cmdexec::look_path(command).is_none() {
            eprintln!("skipped: {command} command is required");
            return;
        }
    }
    let suffix = (std::process::id() % 100000).to_string();
    let topology = Topology {
        bridge: truncate_if_name(format!("invbr{suffix}")),
        guests: (0..2)
            .map(|i| (format!("veerinv{i}{suffix}"), truncate_if_name(format!("invh{i}{suffix}")), truncate_if_name(format!("invg{i}{suffix}"))))
            .collect(),
    };
    topology.cleanup();
    let t = &topology;
    must_run_dataplane_perf_cmd(&["ip", "link", "add", &t.bridge, "type", "bridge"]);
    must_run_dataplane_perf_cmd(&["ip", "addr", "add", &format!("{BRIDGE_V4}/24"), "dev", &t.bridge]);
    must_run_dataplane_perf_cmd(&["ip", "-6", "addr", "add", &format!("{BRIDGE_V6}/64"), "dev", &t.bridge, "nodad"]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.bridge, "up"]);
    for (i, (ns, host_if, guest_if)) in t.guests.iter().enumerate() {
        must_run_dataplane_perf_cmd(&["ip", "netns", "add", ns]);
        must_run_dataplane_perf_cmd(&["ip", "link", "add", host_if, "type", "veth", "peer", "name", guest_if]);
        must_run_dataplane_perf_cmd(&["ip", "link", "set", host_if, "master", &t.bridge]);
        must_run_dataplane_perf_cmd(&["ip", "link", "set", host_if, "up"]);
        must_run_dataplane_perf_cmd(&["ip", "link", "set", guest_if, "netns", ns]);
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"]);
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "addr", "add", &format!("{}/24", GUEST_V4[i]), "dev", guest_if]);
        if i == 0 {
            for v6 in GUEST_V6 {
                must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "-6", "addr", "add", &format!("{v6}/64"), "dev", guest_if, "nodad"]);
            }
        }
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "link", "set", guest_if, "up"]);
    }
    // The host's neighbour entries and the bridge's forwarding database
    // both come from these exchanges.
    for v4 in GUEST_V4 {
        must_run_dataplane_perf_cmd(&["ping", "-c", "1", "-W", "2", v4]);
    }
    for v6 in GUEST_V6 {
        must_run_dataplane_perf_cmd(&["ping", "-6", "-c", "1", "-W", "2", v6]);
    }

    let lan = vec![t.bridge.clone()];
    let sources = InventorySources { table: None, db: None, egress_lan: &lan, leases: &[], configs: &[] };
    let list = collect_inventory(&sources, &NetlinkInventoryHost, true, unix_now()).expect("collect the inventory");
    for (i, (ns, host_if, guest_if)) in t.guests.iter().enumerate() {
        let text = must_read_dataplane_perf_netns_mac(ns, guest_if);
        let mac = parse_mac(&text).unwrap_or_else(|| panic!("guest MAC {text:?}"));
        let found: Vec<_> = list.devices.iter().filter(|device| device.mac == mac).collect();
        assert_eq!(found.len(), 1, "guest {i} ({}) is not one device: {list:?}", format_mac(&mac));
        let device = found[0];
        assert!(device.online, "guest {i}: {device:?}");
        assert_eq!(device.interface, t.bridge, "guest {i}: {device:?}");
        assert_eq!(&device.port, host_if, "guest {i}: {device:?}");
        assert!(device.sources.contains(&"neighbour"), "guest {i}: {device:?}");
        let mut want = vec![GUEST_V4[i].to_string()];
        if i == 0 {
            want.extend(GUEST_V6.iter().map(|v6| v6.to_string()));
        }
        // Link-local addresses may follow the globals: IPv4 first, then
        // IPv6 in address order, as 2001:db8:: sorts before fe80::.
        assert!(device.addresses.len() >= want.len() && device.addresses[..want.len()] == want[..], "guest {i}: addresses {:?}, want {want:?} first", device.addresses);
        assert!(device.addresses[want.len()..].iter().all(|addr| addr.starts_with("fe80:")), "guest {i}: addresses {:?}", device.addresses);
    }
}
