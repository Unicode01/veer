//! Root tests of IPv6 egress targets in route mode: a pre_forward plugin on
//! the LAN port chooses a target by the client's source address, and the
//! kernel routes the marked packets by the target's table. The topology
//! has three "ISPs" that serve the same address, each in its own
//! namespace, so the one that answers tells the exit: ISP1 behind the main
//! default route, ISP2 behind a secondary default route and ISP3 behind an
//! ARP-less exit whose frames go to its own address (as a VPN core's).
//! They cover the choice of exit, a target without IPv6 and an undeclared
//! one (main routing), the main table's specific routes and the host's own
//! addresses, a target that is down and an exit that goes down
//! (unreachable, never the main line), a moved next hop, Packet Too Big
//! from the kernel when the exit's MTU is smaller, and the removal of the
//! rules and tables when the runtime stops.
//!
//! `#[ignore]`d: run them on the test box inside the wrapper of
//! docs/riir/CONVENTIONS.md section 6, one at a time (`--test-threads=1`),
//! with clang on PATH and VEER_TEST_PLUGINS_DIR naming a plugins directory
//! that has `include/veer_plugin_helpers.h`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use veer_sys::netlink::route::RT_FILTER_TABLE;

use super::*;
use crate::dataplane_perf_test_support::*;
use crate::dataplane_policy::{EgressTarget, KernelPolicyRuntime, EGRESS_TARGET_IPV6_MODE_ROUTE};
use crate::db::test_support::TempDir;
use crate::kernel_runtime::KernelRuleRuntime;
use crate::plugin_integration_test_support::{bundled_plugins_source_dir, copy_dir_for_test};

const LAN_HOST: &str = "2001:db8:a::1";
/// The client's addresses: the low byte is the plugin's slot.
const CLIENT_PLAIN: &str = "2001:db8:a::2";
const CLIENT_ISP2: &str = "2001:db8:a::3";
const CLIENT_NOARP: &str = "2001:db8:a::4";
const CLIENT_NO_IPV6: &str = "2001:db8:a::5";
const CLIENT_DOWN: &str = "2001:db8:a::6";
const CLIENT_UNDECLARED: &str = "2001:db8:a::7";
/// What every ISP serves.
const SERVER: &str = "2001:db8:5::1";
/// What only ISP1 serves, behind a specific route of the main table.
const SPECIFIC_SERVER: &str = "2001:db8:77::1";
const PORT: u16 = 24210;
const PORT_LAN: u16 = 24211;
const PORT_UDP: u16 = 24212;

const STEER6_SOURCE: &str = r#"#include "../include/veer_plugin_helpers.h"

#define BPF_MAP_TYPE_ARRAY 2
#define STEER_SLOTS 16

struct steer_choice {
	__u32 egress_id;
	__u32 flags;
};

struct bpf_map_def SEC("maps") steer_sources = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct steer_choice),
	.max_entries = STEER_SLOTS,
};

VEER_DECLARE_PROG_CHAIN_V4();
VEER_DECLARE_POLICY();

/* The choice of the source address's low byte: every fragment of a
 * datagram gets the same one. */
SEC("tc/veer/pre_forward")
int tc_steer6(struct __sk_buff *skb)
{
	struct veer_packet pkt = {};
	struct veer_l2_info l2 = {};
	struct veer_ipv6hdr *ip;
	struct steer_choice *choice;
	__u32 key;

	if (veer_packet_from_skb(skb, &pkt) && veer_parse_l2(&pkt, &l2) && l2.protocol == VEER_ETH_P_IPV6) {
		ip = veer_ipv6_from_l2(&pkt, &l2);
		if (ip) {
			key = ip->saddr[15];
			if (key < STEER_SLOTS) {
				choice = veer_bpf_map_lookup_elem(&steer_sources, &key);
				if (choice && choice->egress_id)
					veer_policy_select_egress(choice->egress_id, (__u16)choice->flags);
			}
		}
	}
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}

char __license[] SEC("license") = "GPL";
"#;

fn require_commands(commands: &[&str]) -> bool {
    for command in commands {
        let found = std::env::var_os("PATH").is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(command).is_file()));
        if !found {
            eprintln!("skip: {command} not found");
            return false;
        }
    }
    true
}

fn ns_cmd(ns: &str, args: &[&str]) {
    let mut full = vec!["ip", "netns", "exec", ns];
    full.extend_from_slice(args);
    must_run_dataplane_perf_cmd(&full);
}

fn cmd_output(args: &[&str]) -> String {
    let output = std::process::Command::new(args[0]).args(&args[1..]).output().unwrap_or_else(|err| panic!("run {args:?}: {err}"));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Waits until `ifname` (in namespace `ns`) has no tentative address: while
/// its link-local address is in DAD, the kernel sends no Neighbour
/// Solicitation for a forwarded packet, which then waits for nothing.
fn wait_dad(ns: Option<&str>, ifname: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut args = Vec::new();
        if let Some(ns) = ns {
            args.extend(["ip", "netns", "exec", ns]);
        }
        args.extend(["ip", "-6", "addr", "show", "dev", ifname, "tentative"]);
        if cmd_output(&args).trim().is_empty() {
            return;
        }
        assert!(Instant::now() < deadline, "{ifname}: addresses still tentative");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// One ISP: a veth whose peer is the namespace, which serves SERVER on its
/// loopback and routes the LAN prefix back through the veth.
struct Isp {
    ns: String,
    host_if: String,
    ns_if: String,
}

struct Topology {
    client_ns: String,
    lan_if: String,
    client_if: String,
    isps: Vec<Isp>,
    forwarding: String,
}

impl Topology {
    fn cleanup(&self) {
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.lan_if]);
        run_dataplane_perf_cmd(&["ip", "netns", "del", &self.client_ns]);
        for isp in &self.isps {
            run_dataplane_perf_cmd(&["ip", "link", "del", &isp.host_if]);
            run_dataplane_perf_cmd(&["ip", "netns", "del", &isp.ns]);
        }
        run_dataplane_perf_cmd(&["ip", "-6", "route", "del", "2001:db8:77::/64"]);
    }

    fn setup() -> Topology {
        let sfx = (std::process::id() % 100000).to_string();
        let isp = |n: usize| Isp {
            ns: format!("fw6i{n}{sfx}"),
            host_if: truncate_if_name(format!("u6{n}h{sfx}")),
            ns_if: truncate_if_name(format!("u6{n}n{sfx}")),
        };
        let t = Topology {
            client_ns: format!("fw6c{sfx}"),
            lan_if: truncate_if_name(format!("l6h{sfx}")),
            client_if: truncate_if_name(format!("l6n{sfx}")),
            isps: vec![isp(1), isp(2), isp(3)],
            forwarding: std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding").unwrap_or_default().trim().to_string(),
        };
        t.cleanup();
        must_run_dataplane_perf_cmd(&["sysctl", "-w", "net.ipv6.conf.all.forwarding=1"]);
        // The LAN.
        must_run_dataplane_perf_cmd(&["ip", "netns", "add", &t.client_ns]);
        must_run_dataplane_perf_cmd(&["ip", "link", "add", &t.lan_if, "type", "veth", "peer", "name", &t.client_if]);
        must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.client_if, "netns", &t.client_ns]);
        must_run_dataplane_perf_cmd(&["ip", "addr", "add", &format!("{LAN_HOST}/64"), "dev", &t.lan_if, "nodad"]);
        must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.lan_if, "up"]);
        ns_cmd(&t.client_ns, &["ip", "link", "set", "lo", "up"]);
        for addr in [CLIENT_PLAIN, CLIENT_ISP2, CLIENT_NOARP, CLIENT_NO_IPV6, CLIENT_DOWN, CLIENT_UNDECLARED] {
            ns_cmd(&t.client_ns, &["ip", "addr", "add", &format!("{addr}/64"), "dev", &t.client_if, "nodad"]);
        }
        ns_cmd(&t.client_ns, &["ip", "link", "set", &t.client_if, "up"]);
        ns_cmd(&t.client_ns, &["ip", "-6", "route", "add", "default", "via", LAN_HOST, "dev", &t.client_if]);
        // ISP1 and ISP2: Ethernet lines with a next hop.
        for (n, isp) in t.isps.iter().enumerate().take(2) {
            let n = n + 1;
            must_run_dataplane_perf_cmd(&["ip", "netns", "add", &isp.ns]);
            must_run_dataplane_perf_cmd(&["ip", "link", "add", &isp.host_if, "type", "veth", "peer", "name", &isp.ns_if]);
            must_run_dataplane_perf_cmd(&["ip", "link", "set", &isp.ns_if, "netns", &isp.ns]);
            must_run_dataplane_perf_cmd(&["ip", "addr", "add", &format!("2001:db8:f{n}::1/64"), "dev", &isp.host_if, "nodad"]);
            must_run_dataplane_perf_cmd(&["ip", "link", "set", &isp.host_if, "up"]);
            ns_cmd(&isp.ns, &["ip", "link", "set", "lo", "up"]);
            ns_cmd(&isp.ns, &["ip", "addr", "add", &format!("2001:db8:f{n}::2/64"), "dev", &isp.ns_if, "nodad"]);
            ns_cmd(&isp.ns, &["ip", "addr", "add", &format!("2001:db8:f{n}::3/64"), "dev", &isp.ns_if, "nodad"]);
            ns_cmd(&isp.ns, &["ip", "link", "set", &isp.ns_if, "up"]);
            ns_cmd(&isp.ns, &["ip", "addr", "add", &format!("{SERVER}/128"), "dev", "lo"]);
            ns_cmd(&isp.ns, &["ip", "-6", "route", "add", "2001:db8:a::/64", "via", &format!("2001:db8:f{n}::1"), "dev", &isp.ns_if]);
        }
        ns_cmd(&t.isps[0].ns, &["ip", "addr", "add", &format!("{SPECIFIC_SERVER}/128"), "dev", "lo"]);
        // ISP3: an ARP-less Ethernet exit whose frames go to its own address.
        let isp3 = &t.isps[2];
        must_run_dataplane_perf_cmd(&["ip", "netns", "add", &isp3.ns]);
        must_run_dataplane_perf_cmd(&["ip", "link", "add", &isp3.host_if, "type", "veth", "peer", "name", &isp3.ns_if]);
        let mac = must_read_host_interface_mac(&isp3.host_if);
        must_run_dataplane_perf_cmd(&["ip", "link", "set", &isp3.ns_if, "address", &mac]);
        must_run_dataplane_perf_cmd(&["ip", "link", "set", &isp3.ns_if, "netns", &isp3.ns]);
        must_run_dataplane_perf_cmd(&["ip", "link", "set", &isp3.host_if, "arp", "off"]);
        must_run_dataplane_perf_cmd(&["ip", "link", "set", &isp3.host_if, "up"]);
        ns_cmd(&isp3.ns, &["ip", "link", "set", "lo", "up"]);
        ns_cmd(&isp3.ns, &["ip", "link", "set", &isp3.ns_if, "arp", "off"]);
        ns_cmd(&isp3.ns, &["ip", "link", "set", &isp3.ns_if, "up"]);
        ns_cmd(&isp3.ns, &["ip", "addr", "add", &format!("{SERVER}/128"), "dev", "lo"]);
        ns_cmd(&isp3.ns, &["ip", "-6", "route", "add", "2001:db8:a::/64", "dev", &isp3.ns_if]);
        // The host: ISP1 is the main line, ISP2 the second one; ISP1 also
        // has a specific route.
        must_run_dataplane_perf_cmd(&["ip", "-6", "route", "replace", "default", "via", "2001:db8:f1::2", "dev", &t.isps[0].host_if, "metric", "100"]);
        must_run_dataplane_perf_cmd(&["ip", "-6", "route", "replace", "default", "via", "2001:db8:f2::2", "dev", &t.isps[1].host_if, "metric", "200"]);
        must_run_dataplane_perf_cmd(&["ip", "-6", "route", "replace", "2001:db8:77::/64", "via", "2001:db8:f1::2", "dev", &t.isps[0].host_if]);
        t.wait_dad();
        t
    }

    fn wait_dad(&self) {
        wait_dad(None, &self.lan_if);
        wait_dad(Some(&self.client_ns), &self.client_if);
        for isp in &self.isps {
            wait_dad(None, &isp.host_if);
            wait_dad(Some(&isp.ns), &isp.ns_if);
        }
    }

    /// ISP2's line comes back after it went down: IPv6 drops its addresses
    /// and routes on the way.
    fn isp2_up(&self) {
        let isp2 = &self.isps[1];
        must_run_dataplane_perf_cmd(&["ip", "link", "set", &isp2.host_if, "up"]);
        must_run_dataplane_perf_cmd(&["ip", "addr", "replace", "2001:db8:f2::1/64", "dev", &isp2.host_if, "nodad"]);
        must_run_dataplane_perf_cmd(&["ip", "-6", "route", "replace", "default", "via", "2001:db8:f2::2", "dev", &isp2.host_if, "metric", "200"]);
        wait_dad(None, &isp2.host_if);
        wait_dad(Some(&isp2.ns), &isp2.ns_if);
    }
}

impl Drop for Topology {
    fn drop(&mut self) {
        self.cleanup();
        if !self.forwarding.is_empty() {
            run_dataplane_perf_cmd(&["sysctl", "-w", &format!("net.ipv6.conf.all.forwarding={}", self.forwarding)]);
        }
    }
}

fn write_steer6_plugin(plugins_root: &Path, lan_if: &str) -> bool {
    copy_dir_for_test(&bundled_plugins_source_dir().join("include"), &plugins_root.join("include"));
    let dir = plugins_root.join("steer6");
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = r#"{
  "api_version": "v1",
  "id": "steer6",
  "name": "Steer6",
  "version": "0.1.0",
  "kind": "pipeline",
  "stability": "lab",
  "control": {
    "main": "control.js",
    "permissions": ["ebpf.load", "hook.attach", "plugin.register"]
  }
}"#;
    std::fs::write(dir.join("plugin.json"), manifest).unwrap();
    let control = format!(
        r#"plugin.capabilities(['steer6', 'tc']);
ebpf.loadObject({{
  id: 'steer6',
  path: 'steer6.o',
  programs: [{{id: 'tc_steer6', section: 'tc/veer/pre_forward', type: 'tc'}}]
}});
pipeline.attach({{
  id: 'steer6-forward',
  direction: 'forward',
  priority: 20,
  program: 'steer6:tc_steer6',
  mode: 'observe',
  interfaces: [{lan_if:?}],
  policy: ['egress']
}});
"#
    );
    std::fs::write(dir.join("control.js"), control).unwrap();
    std::fs::write(dir.join("steer6.bpf.c"), STEER6_SOURCE).unwrap();
    compile_bpf_object_from_source(&dir.join("steer6.bpf.c"), &dir.join("steer6.o"))
}

fn steer(rt: &Tc, client: &str, egress_id: u32) {
    let slot = client.parse::<std::net::Ipv6Addr>().unwrap().octets()[15] as u32;
    let loaded = rt.loaded();
    let object = loaded.iter().find(|item| item.plugin_id == "steer6" && item.object_id == "steer6").expect("steer6 object loaded");
    let coll = object.coll.as_ref().expect("steer6 collection");
    let map = coll.maps.get("steer_sources").expect("steer_sources map");
    map.put(&slot, &[egress_id, 0u32]).unwrap_or_else(|err| panic!("steer {client}: {err:#}"));
}

fn route_target(egress_id: u32, out_interface: &str) -> EgressTarget {
    EgressTarget {
        egress_id,
        plugin_id: "steer6".into(),
        record_key: format!("t{egress_id}"),
        out_interface: out_interface.into(),
        ipv6_mode: EGRESS_TARGET_IPV6_MODE_ROUTE.into(),
        ..Default::default()
    }
}

fn ipv6_status(rt: &Tc, egress_id: u32) -> crate::dataplane_policy::EgressTargetIpv6Status {
    let status = rt.egress_target_statuses().into_iter().find(|status| status.target.egress_id == egress_id).expect("target status");
    status.ipv6.unwrap_or_else(|| panic!("target {egress_id}: no IPv6 side in {:?}", status.target))
}

/// The listeners of every ISP on SERVER (and ISP1's on SPECIFIC_SERVER).
struct Servers {
    listeners: Vec<TcpListener>,
    specific: TcpListener,
}

impl Servers {
    fn start(t: &Topology) -> Servers {
        let listen = |ns: &str, addr: &str| {
            let addr: SocketAddr = format!("[{addr}]:{PORT}").parse().unwrap();
            let listener = in_named_netns(ns, move || TcpListener::bind(addr)).unwrap_or_else(|err| panic!("listen in {ns}: {err}"));
            listener.set_nonblocking(true).unwrap();
            listener
        };
        Servers { listeners: t.isps.iter().map(|isp| listen(&isp.ns, SERVER)).collect(), specific: listen(&t.isps[0].ns, SPECIFIC_SERVER) }
    }

    /// The ISPs (1-based) that accepted a connection since the last call;
    /// 10 for ISP1's specific address.
    fn accepted(&self) -> BTreeSet<usize> {
        let mut seen = BTreeSet::new();
        for (index, listener) in self.listeners.iter().enumerate() {
            while listener.accept().is_ok() {
                seen.insert(index + 1);
            }
        }
        while self.specific.accept().is_ok() {
            seen.insert(10);
        }
        seen
    }
}

fn connect_from(t: &Topology, source: &str, dest: &str, port: u16) -> std::io::Result<TcpStream> {
    let source: SocketAddr = format!("[{source}]:0").parse().unwrap();
    let dest: SocketAddr = format!("[{dest}]:{port}").parse().unwrap();
    in_named_netns(&t.client_ns, move || {
        let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
        socket.bind(&source.into())?;
        socket.connect_timeout(&dest.into(), Duration::from_secs(2))?;
        Ok(socket.into())
    })
}

/// Connects from `source` to SERVER (or `dest`) and returns the ISPs that
/// accepted, or the connection's error.
fn exit_of(t: &Topology, servers: &Servers, source: &str, dest: &str) -> Result<BTreeSet<usize>, std::io::Error> {
    servers.accepted();
    let conn = connect_from(t, source, dest, PORT)?;
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut seen = servers.accepted();
    while seen.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
        seen = servers.accepted();
    }
    drop(conn);
    Ok(seen)
}

fn assert_exit(t: &Topology, servers: &Servers, source: &str, dest: &str, want: usize, context: &str) {
    match exit_of(t, servers, source, dest) {
        Ok(seen) => assert_eq!(seen, BTreeSet::from([want]), "{context}: the ISPs that accepted"),
        Err(err) => panic!("{context}: connect from {source} to {dest}: {err}"),
    }
}

/// The connection fails at once (an ICMPv6 unreachable, not a timeout) and
/// no ISP sees it.
fn assert_unreachable(t: &Topology, servers: &Servers, source: &str, context: &str) {
    let started = Instant::now();
    match exit_of(t, servers, source, SERVER) {
        Ok(seen) => panic!("{context}: connected, the ISPs that accepted: {seen:?}"),
        Err(err) => {
            assert_ne!(err.kind(), ErrorKind::TimedOut, "{context}: the connection timed out instead of failing at once");
            assert!(started.elapsed() < Duration::from_millis(1500), "{context}: failing took {:?}", started.elapsed());
            eprintln!("{context}: {err}");
        }
    }
    assert!(servers.accepted().is_empty(), "{context}: an ISP saw the connection");
}

/// The targets' policy rules as (priority, mark, mask, table).
fn our_rules() -> BTreeSet<(i32, u32, u32, i32)> {
    veer_sys::nlretry::rule_list(AF_INET6).unwrap().iter().filter(|rule| is_egress_route_v6_rule(rule)).map(rule_key).collect()
}

/// A route of a targets' table: type, link, gateway and metric.
type TableRoute = (i32, i32, Option<IpAddr>, i32);

/// The routes of the targets' tables, by table.
fn our_table_routes() -> BTreeMap<i32, Vec<TableRoute>> {
    let filter = Route { table: RT_TABLE_UNSPEC, ..Default::default() };
    let mut tables: BTreeMap<i32, Vec<TableRoute>> = BTreeMap::new();
    for route in veer_sys::nlretry::route_list_filtered(AF_INET6, Some(&filter), RT_FILTER_TABLE).unwrap() {
        if is_egress_route_v6_table(route.table) {
            let link = if route.ty == RTN_UNREACHABLE { 0 } else { route.link_index };
            tables.entry(route.table).or_default().push((route.ty, link, route.gw, route.priority));
        }
    }
    for routes in tables.values_mut() {
        routes.sort();
    }
    tables
}

fn link_index(name: &str) -> i32 {
    nlretry::link_by_name(name).unwrap().attrs().index
}

#[test]
#[ignore = "root: needs clang and the wrapper's namespaces"]
fn root_ipv6_egress_targets_route_by_their_exits_and_fail_closed() {
    if !require_commands(&["ip", "sysctl"]) {
        return;
    }
    let topology = Topology::setup();
    let t = &topology;
    let plugins_root = TempDir::new();
    if !write_steer6_plugin(&plugins_root.0, &t.lan_if) {
        return;
    }
    let (isp1, isp2, isp3) = (&t.isps[0], &t.isps[1], &t.isps[2]);
    let missing = truncate_if_name(format!("u6xh{}", std::process::id() % 100000));
    let rt = Tc::new(&pipeline_cfg(&plugins_root.0));
    let isp1_v4_only = EgressTarget { ipv6_mode: String::new(), ..route_target(4, &isp1.host_if) };
    rt.set_egress_targets(vec![route_target(2, &isp2.host_if), route_target(3, &isp3.host_if), isp1_v4_only, route_target(5, &missing)]);
    rt.reconcile(&[]).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    let state = rt.state_for("steer6");
    assert!(state.as_ref().is_some_and(|state| state.error.is_empty() && state.attached), "steer6 plugin state = {state:?}");
    steer(&rt, CLIENT_ISP2, 2);
    steer(&rt, CLIENT_NOARP, 3);
    steer(&rt, CLIENT_NO_IPV6, 4);
    steer(&rt, CLIENT_DOWN, 5);
    steer(&rt, CLIENT_UNDECLARED, 99);

    // What the dataplane made of the targets.
    let s2 = ipv6_status(&rt, 2);
    assert_eq!((s2.status.as_str(), s2.gateway.as_str(), s2.out_ifindex as i32), ("running", "2001:db8:f2::2", link_index(&isp2.host_if)), "target 2: {s2:?}");
    let s3 = ipv6_status(&rt, 3);
    assert_eq!((s3.status.as_str(), s3.gateway.as_str(), s3.out_ifindex as i32), ("running", "", link_index(&isp3.host_if)), "target 3: {s3:?}");
    let s5 = ipv6_status(&rt, 5);
    assert_eq!(s5.status, "down", "target 5: {s5:?}");
    assert!(rt.egress_target_statuses().iter().find(|status| status.target.egress_id == 4).is_some_and(|status| status.ipv6.is_none()));
    assert_eq!(
        our_rules(),
        BTreeSet::from([
            (5200, 0x7665_0000, 0xffff_0000, RT_TABLE_MAIN),
            (5201, 0x7665_0002, u32::MAX, 0x7665_0002),
            (5201, 0x7665_0003, u32::MAX, 0x7665_0003),
            (5201, 0x7665_0005, u32::MAX, 0x7665_0005),
        ])
    );
    let tables = our_table_routes();
    let unreachable = (RTN_UNREACHABLE, 0, None, i32::MAX);
    assert_eq!(tables.get(&0x7665_0002), Some(&vec![(RTN_UNICAST, link_index(&isp2.host_if), Some("2001:db8:f2::2".parse().unwrap()), 1), unreachable]));
    assert_eq!(tables.get(&0x7665_0003), Some(&vec![(RTN_UNICAST, link_index(&isp3.host_if), None, 1), unreachable]));
    assert_eq!(tables.get(&0x7665_0005), Some(&vec![unreachable]));
    let coll = rt.coll();
    let marks = coll.maps.get(KERNEL_TC_EGRESS_TARGETS_MAP_NAME_V6).expect("egress_targets_v6");
    let mut written = BTreeMap::new();
    let mut iter = marks.iterate();
    while let Some((key, value)) = iter.next::<u32, u32>() {
        written.insert(key, value);
    }
    assert_eq!(written, BTreeMap::from([(2, 0x7665_0002), (3, 0x7665_0003), (5, 0x7665_0005)]));

    // The exits.
    let servers = Servers::start(t);
    assert_exit(t, &servers, CLIENT_PLAIN, SERVER, 1, "no choice: the main routing");
    assert_exit(t, &servers, CLIENT_ISP2, SERVER, 2, "target 2");
    assert_exit(t, &servers, CLIENT_NOARP, SERVER, 3, "target 3 on the ARP-less exit");
    assert_exit(t, &servers, CLIENT_NO_IPV6, SERVER, 1, "target 4 does not route IPv6");
    assert_exit(t, &servers, CLIENT_UNDECLARED, SERVER, 1, "an undeclared target");
    assert_exit(t, &servers, CLIENT_ISP2, SPECIFIC_SERVER, 10, "target 2 keeps the main table's specific routes");
    assert_unreachable(t, &servers, CLIENT_DOWN, "target 5 (its exit does not exist)");
    // The host's own address stays local.
    let local = TcpListener::bind(format!("[{LAN_HOST}]:{PORT_LAN}")).unwrap();
    let conn = connect_from(t, CLIENT_ISP2, LAN_HOST, PORT_LAN).unwrap_or_else(|err| panic!("target 2 to the host's LAN address: {err}"));
    drop((conn, local));

    // ISP2's line goes down: the kernel takes the route out of the
    // target's table and the packets meet the unreachable default before
    // any refresh.
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &isp2.host_if, "down"]);
    assert_unreachable(t, &servers, CLIENT_ISP2, "target 2 with its exit down, before a refresh");
    let refresh = rt.refresh_egress_targets(&BTreeSet::from([isp2.host_if.clone()]));
    assert!(refresh.changed.iter().any(|line| line.contains("IPv6 down")), "refresh = {refresh:?}");
    assert_eq!(ipv6_status(&rt, 2).status, "down");
    assert_unreachable(t, &servers, CLIENT_ISP2, "target 2 down");
    t.isp2_up();
    let refresh = rt.refresh_egress_routes_v6();
    assert!(refresh.changed.iter().any(|line| line.contains("via 2001:db8:f2::2")), "refresh = {refresh:?}");
    assert_exit(t, &servers, CLIENT_ISP2, SERVER, 2, "target 2 after its exit came back");

    // The next hop moves.
    must_run_dataplane_perf_cmd(&["ip", "-6", "route", "del", "default", "via", "2001:db8:f2::2", "dev", &isp2.host_if]);
    must_run_dataplane_perf_cmd(&["ip", "-6", "route", "replace", "default", "via", "2001:db8:f2::3", "dev", &isp2.host_if, "metric", "200"]);
    let refresh = rt.refresh_egress_routes_v6();
    assert!(refresh.changed.iter().any(|line| line.contains("via 2001:db8:f2::3")), "refresh = {refresh:?}");
    assert_eq!(ipv6_status(&rt, 2).gateway, "2001:db8:f2::3");
    assert_eq!(
        our_table_routes().get(&0x7665_0002),
        Some(&vec![(RTN_UNICAST, link_index(&isp2.host_if), Some("2001:db8:f2::3".parse().unwrap()), 1), unreachable])
    );
    assert_exit(t, &servers, CLIENT_ISP2, SERVER, 2, "target 2 by its new next hop");

    // A smaller MTU on the exit: the kernel answers Packet Too Big, the
    // client fragments, and every fragment takes the target's exit.
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &isp2.host_if, "mtu", "1400"]);
    ns_cmd(&isp2.ns, &["ip", "link", "set", &isp2.ns_if, "mtu", "1400"]);
    let udp_listen = |ns: &str| {
        let addr: SocketAddr = format!("[{SERVER}]:{PORT_UDP}").parse().unwrap();
        let socket = in_named_netns(ns, move || UdpSocket::bind(addr)).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    };
    let (udp1, udp2) = (udp_listen(&isp1.ns), udp_listen(&isp2.ns));
    let source: SocketAddr = format!("[{CLIENT_ISP2}]:0").parse().unwrap();
    let client = in_named_netns(&t.client_ns, move || UdpSocket::bind(source)).unwrap();
    let dest: SocketAddr = format!("[{SERVER}]:{PORT_UDP}").parse().unwrap();
    let payload = vec![0x5au8; 1452];
    let mut got = None;
    let mut buf = vec![0u8; 4096];
    for _ in 0..20 {
        client.send_to(&payload, dest).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        if let Ok((n, _)) = udp2.recv_from(&mut buf) {
            got = Some(n);
            break;
        }
    }
    assert_eq!(got, Some(1452), "the 1452-byte datagram never reached ISP2 whole");
    assert!(udp1.recv_from(&mut buf).is_err(), "ISP1 received the datagram");
    let route = cmd_output(&["ip", "netns", "exec", &t.client_ns, "ip", "-6", "route", "get", SERVER, "from", CLIENT_ISP2]);
    assert!(route.contains("mtu 1400"), "the client learned no path MTU: {route}");

    // Without the target's IPv6 mode its packets follow the main routing,
    // and its rule and table go.
    rt.set_egress_targets(vec![
        EgressTarget { ipv6_mode: String::new(), ..route_target(2, &isp2.host_if) },
        route_target(3, &isp3.host_if),
        route_target(5, &missing),
    ]);
    rt.reconcile(&[]).unwrap();
    assert_exit(t, &servers, CLIENT_ISP2, SERVER, 1, "target 2 without IPv6");
    assert!(!our_rules().iter().any(|rule| rule.1 == 0x7665_0002));
    assert!(!our_table_routes().contains_key(&0x7665_0002));
    assert_exit(t, &servers, CLIENT_NOARP, SERVER, 3, "target 3 after the change");

    // A stop removes everything.
    drop(rt);
    assert!(our_rules().is_empty(), "rules left after the stop: {:?}", our_rules());
    assert!(our_table_routes().is_empty(), "tables left after the stop: {:?}", our_table_routes());
    assert_exit(t, &servers, CLIENT_NOARP, SERVER, 1, "after the stop: the main routing");
}

/// Removes a host link when the test ends.
struct DelLink(String);

impl Drop for DelLink {
    fn drop(&mut self) {
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.0]);
    }
}

/// Loads ip6_tunnel and, at the end, takes it out again if it was not
/// there: loading it creates a fallback ip6tnl0 in every namespace, the
/// host's too.
struct Ip6TunnelModule {
    unload: Vec<&'static str>,
    ns_tunnel: (String, String),
}

impl Ip6TunnelModule {
    fn load(ns: &str, ns_tunnel: &str) -> Ip6TunnelModule {
        let unload = ["ip6_tunnel", "tunnel6"].into_iter().filter(|name| !Path::new("/sys/module").join(name).exists()).collect();
        must_run_dataplane_perf_cmd(&["modprobe", "ip6_tunnel"]);
        Ip6TunnelModule { unload, ns_tunnel: (ns.to_string(), ns_tunnel.to_string()) }
    }
}

impl Drop for Ip6TunnelModule {
    fn drop(&mut self) {
        run_dataplane_perf_cmd(&["ip", "netns", "exec", &self.ns_tunnel.0, "ip", "link", "del", &self.ns_tunnel.1]);
        for name in &self.unload {
            run_dataplane_perf_cmd(&["rmmod", name]);
        }
    }
}

fn nptv6_target(egress_id: u32, out_interface: &str, lan_prefix: &str, prefix: &str) -> EgressTarget {
    EgressTarget {
        ipv6_mode: crate::dataplane_policy::EGRESS_TARGET_IPV6_MODE_NPTV6.into(),
        ipv6_lan_prefix: lan_prefix.into(),
        ipv6_prefix: prefix.into(),
        ..route_target(egress_id, out_interface)
    }
}

/// Where the rule of a target sends `addr` (LAN side to line side).
fn translated(target: &EgressTarget, addr: &str) -> std::net::Ipv6Addr {
    let (lan, mapped) = target.nptv6_prefixes().expect("an NPTv6 target");
    crate::nptv6::Nptv6Rule::new(&lan, &mapped).translate(addr.parse().unwrap()).expect("a translatable address")
}

/// Connects from `source` to SERVER and returns the peer address the ISP
/// listener (0-based) saw.
fn peer_seen(t: &Topology, servers: &Servers, isp: usize, source: &str) -> std::io::Result<std::net::IpAddr> {
    servers.accepted();
    let conn = connect_from(t, source, SERVER, PORT)?;
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if let Ok((_, peer)) = servers.listeners[isp].accept() {
            drop(conn);
            return Ok(peer.ip());
        }
        assert!(Instant::now() < deadline, "connected from {source}, but ISP{} accepted nothing", isp + 1);
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn nptv6_attached_links(rt: &Tc) -> BTreeMap<i64, usize> {
    let mut links = BTreeMap::new();
    for key in rt.attachments().iter().filter_map(|att| att.key()).filter(|key| key.is_nptv6()) {
        *links.entry(key.link_index).or_default() += 1;
    }
    links
}

fn nptv6_map_entries(rt: &Tc) -> usize {
    let coll = rt.coll();
    let map = coll.maps.get(crate::kernel_nptv6_linux::KERNEL_NPTV6_MAP_NAME).expect("nptv6_v1");
    let mut iter = map.iterate();
    let mut count = 0;
    while iter.next::<crate::kernel_nptv6_linux::Nptv6KeyV1, crate::kernel_nptv6_linux::Nptv6RuleV1>().is_some() {
        count += 1;
    }
    count
}

/// The programs left on a link: tcx and cls_bpf, both hooks.
fn programs_on(ifname: &str) -> usize {
    let index = link_index(ifname);
    let tcx: usize = [veer_ebpf::AttachType::TCX_INGRESS, veer_ebpf::AttachType::TCX_EGRESS]
        .into_iter()
        .map(|attach| veer_ebpf::link::query_programs(index, attach).map(|result| result.programs.len()).unwrap_or(0))
        .sum();
    let filters: usize = ["ingress", "egress"].iter().map(|hook| cmd_output(&["tc", "filter", "show", "dev", ifname, hook]).lines().count()).sum();
    tcx + filters
}

/// A connected UDP socket that sends to `dest` until the ICMPv6 error the
/// peer answers comes back as ECONNREFUSED.
fn refused(socket: &UdpSocket, context: &str) {
    socket.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let mut buf = [0u8; 64];
    for _ in 0..10 {
        let _ = socket.send(b"nptv6");
        match socket.recv(&mut buf) {
            Err(err) if err.kind() == ErrorKind::ConnectionRefused => return,
            _ => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    panic!("{context}: no port unreachable came back to the socket");
}

#[test]
#[ignore = "root: needs clang and the wrapper's namespaces"]
fn root_ipv6_egress_targets_nptv6_translate_on_their_exits() {
    if !require_commands(&["ip", "sysctl", "tc", "ping", "modprobe", "rmmod"]) {
        return;
    }
    let topology = Topology::setup();
    let t = &topology;
    let (isp1, isp2) = (&t.isps[0], &t.isps[1]);
    // ISP2 routes back only the prefix it delegated, as a line that
    // filters sources would: the LAN's own prefix gets nothing back.
    ns_cmd(&isp2.ns, &["ip", "-6", "route", "del", "2001:db8:a::/64"]);
    ns_cmd(&isp2.ns, &["ip", "-6", "route", "add", "2001:db8:b2::/56", "via", "2001:db8:f2::1", "dev", &isp2.ns_if]);
    ns_cmd(&isp2.ns, &["ip", "-6", "route", "add", "2001:db8:c2::/56", "via", "2001:db8:f2::1", "dev", &isp2.ns_if]);
    // An exit without a link-layer header: an ip6ip6 tunnel to ISP1's
    // namespace, which routes back the tunnel's prefix.
    let _module = Ip6TunnelModule::load(&isp1.ns, "t6n");
    let tunnel = truncate_if_name(format!("t6h{}", std::process::id() % 100000));
    let _tunnel = DelLink(tunnel.clone());
    must_run_dataplane_perf_cmd(&["ip", "-6", "tunnel", "add", &tunnel, "mode", "ip6ip6", "local", "2001:db8:f1::1", "remote", "2001:db8:f1::3"]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &tunnel, "up"]);
    ns_cmd(&isp1.ns, &["ip", "-6", "tunnel", "add", "t6n", "mode", "ip6ip6", "local", "2001:db8:f1::3", "remote", "2001:db8:f1::1"]);
    ns_cmd(&isp1.ns, &["ip", "link", "set", "t6n", "up"]);
    ns_cmd(&isp1.ns, &["ip", "-6", "route", "add", "2001:db8:b3::/56", "dev", "t6n"]);
    wait_dad(None, &tunnel);
    wait_dad(Some(&isp1.ns), "t6n");

    let plugins_root = TempDir::new();
    if !write_steer6_plugin(&plugins_root.0, &t.lan_if) {
        return;
    }
    let lan = "2001:db8:a::/64";
    let target2 = nptv6_target(2, &isp2.host_if, lan, "2001:db8:b2::/56");
    let target3 = nptv6_target(3, &tunnel, lan, "2001:db8:b3::/56");
    // Conflicts: the same LAN prefix to another block on ISP2's exit, and a
    // block that holds the host's address on ISP2's line.
    let overlap = nptv6_target(6, &isp2.host_if, lan, "2001:db8:d2::/56");
    let local = nptv6_target(7, &isp1.host_if, "2001:db8:a::/64", "2001:db8:f1::/56");
    let rt = Tc::new(&pipeline_cfg(&plugins_root.0));
    rt.set_egress_targets(vec![target2.clone(), target3.clone(), overlap, local]);
    rt.reconcile(&[]).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
    let state = rt.state_for("steer6");
    assert!(state.as_ref().is_some_and(|state| state.error.is_empty() && state.attached), "steer6 plugin state = {state:?}");
    steer(&rt, CLIENT_ISP2, 2);
    steer(&rt, CLIENT_NOARP, 3);

    let s2 = ipv6_status(&rt, 2);
    assert_eq!((s2.status.as_str(), s2.out_ifindex as i32), ("running", link_index(&isp2.host_if)), "target 2: {s2:?}");
    let s3 = ipv6_status(&rt, 3);
    assert_eq!((s3.status.as_str(), s3.gateway.as_str()), ("running", ""), "target 3: {s3:?}");
    let s6 = ipv6_status(&rt, 6);
    assert!(s6.status == "down" && s6.error.contains("overlap"), "target 6: {s6:?}");
    let s7 = ipv6_status(&rt, 7);
    assert!(s7.status == "down" && s7.error.contains("holds address 2001:db8:f1::1"), "target 7: {s7:?}");
    let item = rt.egress_target_statuses().into_iter().find(|status| status.target.egress_id == 2).unwrap().to_json(None);
    assert_eq!((item["ipv6"]["mode"].as_str(), item["ipv6"]["mapped_prefix"].as_str()), (Some("nptv6"), Some("2001:db8:b2::/64")), "{item}");
    // Two programs on each exit with a working target, none elsewhere, and
    // a rule each way per exit.
    assert_eq!(nptv6_attached_links(&rt), BTreeMap::from([(link_index(&isp2.host_if) as i64, 2), (link_index(&tunnel) as i64, 2)]));
    assert_eq!(nptv6_map_entries(&rt), 4);

    // TCP leaves with the line's prefix, and the replies find the client.
    let servers = Servers::start(t);
    let want2 = translated(&target2, CLIENT_ISP2);
    assert!(want2.to_string().starts_with("2001:db8:b2:"), "{want2}");
    assert_eq!(peer_seen(t, &servers, 1, CLIENT_ISP2).unwrap(), IpAddr::V6(want2), "target 2");
    let want3 = translated(&target3, CLIENT_NOARP);
    assert_eq!(peer_seen(t, &servers, 0, CLIENT_NOARP).unwrap(), IpAddr::V6(want3), "target 3 through the tunnel");
    assert_exit(t, &servers, CLIENT_PLAIN, SERVER, 1, "no choice: the main routing, untranslated");

    // UDP both ways.
    let server_addr: SocketAddr = format!("[{SERVER}]:{PORT_UDP}").parse().unwrap();
    let udp2 = in_named_netns(&isp2.ns, move || UdpSocket::bind(server_addr)).unwrap();
    udp2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let source: SocketAddr = format!("[{CLIENT_ISP2}]:0").parse().unwrap();
    let client = in_named_netns(&t.client_ns, move || UdpSocket::bind(source)).unwrap();
    client.connect(server_addr).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    client.send(b"ping").unwrap();
    let mut buf = [0u8; 64];
    let (n, peer) = udp2.recv_from(&mut buf).expect("ISP2 got the datagram");
    assert_eq!((&buf[..n], peer.ip()), (&b"ping"[..], IpAddr::V6(want2)));
    udp2.send_to(b"pong", peer).unwrap();
    let n = client.recv(&mut buf).expect("the answer came back");
    assert_eq!(&buf[..n], b"pong");

    // ICMPv6 Echo.
    let ping = std::process::Command::new("ip")
        .args(["netns", "exec", &t.client_ns, "ping", "-6", "-c", "1", "-W", "2", "-I", CLIENT_ISP2, SERVER])
        .output()
        .unwrap();
    assert!(ping.status.success(), "ping by target 2: {}", String::from_utf8_lossy(&ping.stdout));

    // ICMPv6 errors carry the packet they answer, translated too: ISP2's
    // port unreachable reaches the client's socket, and the client's
    // reaches ISP2's.
    let closed: SocketAddr = format!("[{SERVER}]:{}", PORT_UDP + 1).parse().unwrap();
    let client_closed = in_named_netns(&t.client_ns, move || {
        let socket = UdpSocket::bind(source)?;
        socket.connect(closed)?;
        Ok::<_, std::io::Error>(socket)
    })
    .unwrap();
    refused(&client_closed, "ISP2's error to the client");
    let to_client: SocketAddr = SocketAddr::new(IpAddr::V6(want2), PORT_UDP + 2);
    let server_any: SocketAddr = format!("[{SERVER}]:0").parse().unwrap();
    let isp_socket = in_named_netns(&isp2.ns, move || {
        let socket = UdpSocket::bind(server_any)?;
        socket.connect(to_client)?;
        Ok::<_, std::io::Error>(socket)
    })
    .unwrap();
    refused(&isp_socket, "the client's error to ISP2");

    // A new line prefix: the record changes and the next connection leaves
    // with it.
    let target2 = nptv6_target(2, &isp2.host_if, lan, "2001:db8:c2::/56");
    rt.set_egress_targets(vec![target2.clone(), target3.clone()]);
    rt.reconcile(&[]).unwrap();
    let want2 = translated(&target2, CLIENT_ISP2);
    assert!(want2.to_string().starts_with("2001:db8:c2:"), "{want2}");
    assert_eq!(peer_seen(t, &servers, 1, CLIENT_ISP2).unwrap(), IpAddr::V6(want2), "target 2 with its new prefix");
    assert_eq!(nptv6_map_entries(&rt), 4);

    // Route mode only: ISP2's exit loses its programs and the LAN prefix
    // gets nothing back from ISP2; the tunnel keeps translating.
    rt.set_egress_targets(vec![route_target(2, &isp2.host_if), target3.clone()]);
    rt.reconcile(&[]).unwrap();
    assert_eq!(nptv6_attached_links(&rt), BTreeMap::from([(link_index(&tunnel) as i64, 2)]));
    assert_eq!(nptv6_map_entries(&rt), 2);
    assert!(connect_from(t, CLIENT_ISP2, SERVER, PORT).is_err(), "untranslated, ISP2 has no route back");
    assert!(servers.accepted().is_empty());
    assert_eq!(peer_seen(t, &servers, 0, CLIENT_NOARP).unwrap(), IpAddr::V6(want3), "target 3 after the change");

    // An exit that appears after the reconcile: the refresh brings the
    // route up, the target waits (down) for its programs and asks for the
    // reconcile that attaches them.
    let late = truncate_if_name(format!("v6x{}", std::process::id() % 100000));
    let _late = DelLink(late.clone());
    let target8 = nptv6_target(8, &late, lan, "2001:db8:b8::/56");
    rt.set_egress_targets(vec![route_target(2, &isp2.host_if), target3.clone(), target8]);
    rt.reconcile(&[]).unwrap();
    assert_eq!(ipv6_status(&rt, 8).status, "down");
    must_run_dataplane_perf_cmd(&["ip", "link", "add", &late, "type", "veth", "peer", "name", &format!("{late}p")]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &late, "arp", "off"]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &format!("{late}p"), "up"]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &late, "up"]);
    let refresh = rt.refresh_egress_targets(&BTreeSet::from([late.clone()]));
    assert!(refresh.needs_reconcile, "refresh = {refresh:?}");
    let s8 = ipv6_status(&rt, 8);
    assert!(s8.status == "down" && s8.error.contains("waiting for the NPTv6 programs"), "target 8: {s8:?}");
    rt.reconcile(&[]).unwrap();
    assert_eq!(ipv6_status(&rt, 8).status, "running");
    assert_eq!(nptv6_attached_links(&rt), BTreeMap::from([(link_index(&tunnel) as i64, 2), (link_index(&late) as i64, 2)]));
    assert_eq!(nptv6_map_entries(&rt), 4);

    // A stop takes every program off the exits.
    drop(rt);
    assert_eq!(programs_on(&isp2.host_if), 0, "programs left on ISP2's exit");
    assert_eq!(programs_on(&tunnel), 0, "programs left on the tunnel");
    assert_eq!(programs_on(&late), 0, "programs left on the late exit");
}

/// The firewall plugin's object with its hook on `interface`, as its worker
/// declares them, in `root`.
fn firewall_plugin(root: &Path, object: &[u8], interface: &str) -> crate::model::LoadedPlugin {
    use crate::kernel_plugin_pipeline_linux::tests::{loaded_plugin, manifest, object as plugin_object};
    use crate::model::{PluginHook, PluginManifest, PluginObjectProgram};
    std::fs::write(root.join("firewall.o"), object).unwrap();
    let program = |id: &str, section: &str, kind: &str| PluginObjectProgram { id: id.into(), section: section.into(), r#type: kind.into(), ..Default::default() };
    let programs = vec![
        program("xdp_firewall", "xdp/veer/firewall", "xdp"),
        program("tc_firewall", "tc/veer/firewall", "tc"),
        program("tc_firewall_egress", "tc/veer/firewall_egress", "tc"),
    ];
    loaded_plugin(
        PluginManifest { name: "Firewall".into(), version: "1.0.0".into(), stability: "lab".into(), ..manifest("firewall") },
        vec![plugin_object("firewall", "firewall.o", &crate::plugin_object::sha256_hex(object), programs)],
        vec![PluginHook {
            id: "firewall".into(),
            engine: "xdp".into(),
            attach: "ingress".into(),
            stage: "pre_forward".into(),
            priority: 10,
            program: "firewall:xdp_firewall".into(),
            tc_fallback: "firewall:tc_firewall".into(),
            tc_egress: "firewall:tc_firewall_egress".into(),
            mode: "drop".into(),
            interfaces: vec![interface.to_string()].into(),
            ..Default::default()
        }],
        &root.to_string_lossy(),
    )
}

/// The firewall on an exit that translates prefixes: the connections it
/// records are those of the line, whose replies it lets in. Whichever of the
/// two came to the exit first, with both attach APIs, and with the
/// firewall's ingress in XDP and at TC.
#[test]
#[ignore = "root: needs clang and the wrapper's namespaces"]
fn root_ipv6_egress_targets_nptv6_replies_pass_a_firewall_on_the_exit() {
    use crate::kernel_plugin_xdp_linux::new_kernel_xdp_plugin_pipeline_runtime;
    use crate::kernel_plugin_xdp_tc_fallback_linux::tests::root::{mode_name, tcx_modes, test_catalog};
    use crate::plugin_firewall_prog_linux_tests::{firewall_object, firewall_replies_only_entries};
    if !require_commands(&["ip", "sysctl", "ping"]) {
        return;
    }
    let object = match firewall_object() {
        Ok(object) => object,
        Err(reason) => {
            eprintln!("skipped: {reason}");
            return;
        }
    };
    let topology = Topology::setup();
    let t = &topology;
    let isp2 = &t.isps[1];
    ns_cmd(&isp2.ns, &["ip", "-6", "route", "del", "2001:db8:a::/64"]);
    ns_cmd(&isp2.ns, &["ip", "-6", "route", "add", "2001:db8:b2::/56", "via", "2001:db8:f2::1", "dev", &isp2.ns_if]);
    let target = nptv6_target(2, &isp2.host_if, "2001:db8:a::/64", "2001:db8:b2::/56");
    let line = translated(&target, CLIENT_ISP2);
    let mut failures = Vec::new();
    for tcx in tcx_modes() {
        for firewall_first in [true, false] {
            let name = format!("{}, {} first", mode_name(tcx), if firewall_first { "the firewall" } else { "NPTv6" });
            // veth has no native XDP with this MTU: the ingress goes to TC.
            let mtu = if firewall_first { "1500" } else { "9000" };
            must_run_dataplane_perf_cmd(&["ip", "link", "set", &isp2.host_if, "mtu", mtu]);
            ns_cmd(&isp2.ns, &["ip", "link", "set", &isp2.ns_if, "mtu", mtu]);

            let state = TempDir::new();
            let _env = crate::kernel_plugin_xdp_linux::tests::root::EnvGuard::set(&[(
                crate::kernel_runtime_hotrestart_linux::VEER_RUNTIME_STATE_DIR_ENV,
                &*state.0.to_string_lossy(),
            )]);
            let plugins_root = TempDir::new();
            if !write_steer6_plugin(&plugins_root.0, &t.lan_if) {
                return;
            }
            let mut cfg = pipeline_cfg(&plugins_root.0);
            if !tcx {
                cfg.experimental.insert(crate::config::EXPERIMENTAL_FEATURE_KERNEL_TC_LEGACY_ATTACH.to_string(), true);
            }
            let firewall_root = TempDir::new();
            let plugin = firewall_plugin(&firewall_root.0, object, &isp2.host_if);
            let firewall = new_kernel_xdp_plugin_pipeline_runtime(Some(std::sync::Arc::new(cfg.clone())));
            let attach_firewall = || {
                let state = firewall.reconcile(&test_catalog(&plugin)).state_for(plugin.id()).unwrap_or_default();
                assert!(state.error.is_empty() && state.attachment_count == 2, "{name}: firewall state = {state:?}");
                let ingress = state.attachments.iter().find(|item| item.attach == "ingress").map(|item| item.xdp_mode.clone());
                assert_eq!(ingress.as_deref(), Some(if firewall_first { "driver" } else { "tc" }), "{name}: the firewall's ingress");
            };
            if firewall_first {
                attach_firewall();
            }
            let rt = Tc::new(&cfg);
            rt.set_egress_targets(vec![target.clone()]);
            rt.reconcile(&[]).unwrap_or_else(|err| panic!("{name}: Reconcile() error = {err:#}"));
            steer(&rt, CLIENT_ISP2, 2);
            assert_eq!(ipv6_status(&rt, 2).status, "running", "{name}: target 2");
            if !firewall_first {
                attach_firewall();
            }
            let servers = Servers::start(t);
            assert_eq!(peer_seen(t, &servers, 1, CLIENT_ISP2).unwrap(), IpAddr::V6(line), "{name}: without rules");

            for (map, key, value) in firewall_replies_only_entries() {
                let st = firewall.state.lock();
                let map = st.loaded.iter().find_map(|item| item.map(map)).unwrap_or_else(|| panic!("firewall.o has no map {map}"));
                map.put_raw(&key, &value).unwrap_or_else(|err| panic!("{name}: write the rules: {err}"));
            }
            let mut check = |what: &str, ok: bool| {
                if !ok {
                    failures.push(format!("{name}: {what}"));
                }
            };
            // What the line sends on its own does not get in...
            let to_client: SocketAddr = SocketAddr::new(IpAddr::V6(line), PORT_UDP + 3);
            let listener = in_named_netns(&t.client_ns, move || UdpSocket::bind(SocketAddr::new(CLIENT_ISP2.parse().unwrap(), PORT_UDP + 3))).unwrap();
            listener.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
            let stranger = in_named_netns(&isp2.ns, move || UdpSocket::bind(format!("[{SERVER}]:0").parse::<SocketAddr>().unwrap())).unwrap();
            stranger.send_to(b"hello", to_client).unwrap();
            let mut buf = [0u8; 64];
            check("a datagram nobody asked for is dropped", listener.recv(&mut buf).is_err());
            // ...the answers to the LAN do.
            check("TCP", peer_seen(t, &servers, 1, CLIENT_ISP2).is_ok_and(|peer| peer == IpAddr::V6(line)));
            let server_addr: SocketAddr = format!("[{SERVER}]:{PORT_UDP}").parse().unwrap();
            let server = in_named_netns(&isp2.ns, move || UdpSocket::bind(server_addr)).unwrap();
            server.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            let source: SocketAddr = format!("[{CLIENT_ISP2}]:0").parse().unwrap();
            let client = in_named_netns(&t.client_ns, move || UdpSocket::bind(source)).unwrap();
            client.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            client.send_to(b"ping", server_addr).unwrap();
            let (n, peer) = server.recv_from(&mut buf).expect("ISP2 got the datagram");
            server.send_to(&buf[..n], peer).unwrap();
            check("UDP", client.recv(&mut buf).is_ok_and(|n| &buf[..n] == b"ping"));
            let ping = std::process::Command::new("ip")
                .args(["netns", "exec", &t.client_ns, "ping", "-6", "-c", "1", "-W", "1", "-I", CLIENT_ISP2, SERVER])
                .output()
                .unwrap();
            check("ICMPv6 Echo", ping.status.success());
            // An error quotes the packet the line's side saw.
            let closed: SocketAddr = format!("[{SERVER}]:{}", PORT_UDP + 1).parse().unwrap();
            client.connect(closed).unwrap();
            client.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
            client.send(b"closed").unwrap();
            check("an ICMPv6 error", client.recv(&mut buf).is_err_and(|err| err.kind() == ErrorKind::ConnectionRefused));
            // The router's own connections by the line's address.
            let own: SocketAddr = "[2001:db8:f2::1]:0".parse().unwrap();
            let router = UdpSocket::bind(own).unwrap();
            router.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            let answered = in_named_netns(&isp2.ns, || UdpSocket::bind("[2001:db8:f2::2]:24215".parse::<SocketAddr>().unwrap())).unwrap();
            answered.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            router.send_to(b"router", "[2001:db8:f2::2]:24215".parse::<SocketAddr>().unwrap()).unwrap();
            let (n, peer) = answered.recv_from(&mut buf).expect("ISP2 got the router's datagram");
            answered.send_to(&buf[..n], peer).unwrap();
            check("the router's own UDP", router.recv(&mut buf).is_ok());
            drop(rt);
            firewall.close().unwrap();
        }
    }
    assert!(failures.is_empty(), "failed:\n  {}", failures.join("\n  "));
}
