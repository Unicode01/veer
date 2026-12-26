//! Root tests of dataplane.policy.v1 on a real forwarding topology: a TC
//! pre_forward plugin chooses an egress target per destination port, over
//! the egress NAT topology of the core tests with a second uplink. They
//! cover the target's exit and NAT address, a flow keeping its exit when
//! the choice changes, the rebind flag, fail-closed drops for a missing and
//! a failed target, a failed target keeping its flows until it recovers,
//! the purge of a removed target's flows, flow eviction by egress, client
//! MAC and address, and the accounting groups of both directions. Another
//! reads the statistics of a target through the process manager, as the
//! API does. One runs two tunnels over one uplink without a device of their
//! own, a plugin encapsulating after the core by egress target. One more runs
//! the process manager's netlink monitor over a target whose exit no
//! rule uses: the target follows that exit's address changes, loss and
//! re-creation by itself. Another gives a target's TCP to a transparent
//! listener on this host (crate::kernel_local_listener_linux).
//!
//! `#[ignore]`d: run them on the test box inside the wrapper of
//! docs/riir/CONVENTIONS.md section 6, one at a time (`--test-threads=1`),
//! with clang on PATH and VEER_TEST_PLUGINS_DIR naming a plugins directory
//! that has `include/veer_plugin_helpers.h`.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::core_dataplane_test_support::*;
use crate::dataplane_perf_test_support::*;
use crate::dataplane_policy::{
    egress_target_rule_id, parse_flow_evict_request, EgressTarget, FlowEvictResolver, KernelPolicyRuntime, EGRESS_TARGET_STATUS_DOWN, EGRESS_TARGET_STATUS_RUNNING,
};
use crate::db::test_support::TempDir;
use crate::egress_nat::{build_egress_nat_synthetic_rule, EGRESS_NAT_TYPE_SYMMETRIC, WORKER_KIND_EGRESS_NAT};
use crate::kernel_dualstack_maps_linux::KERNEL_FLOWS_MAP_NAME_V4;
use crate::kernel_local_listener_linux::{LocalConnKeyV4, LocalConnValueV4, LocalListeners};
use crate::kernel_policy_linux::NetlinkFlowEvictResolver;
use crate::kernel_runtime::{KernelRuleApplyResults, KernelRuleRuntime, KERNEL_ENGINE_TC};
use crate::kernel_runtime_linux::{KernelTCAttachmentProgramMode, TcFlowKeyV4, TcFlowValueV4, KERNEL_FLOW_FLAG_FRONT_ENTRY};
use crate::model::{EgressNAT, Rule};
use crate::plugin_integration_test_support::{bundled_plugins_source_dir, copy_dir_for_test};
use crate::procmgr::{KernelCandidateOwner, ProcessManager};

/// The ports the plugin classifies: 24100 + slot, one steer_ports entry each.
const STEER_PORT_BASE: u16 = 24100;
/// tc_policy_v1 flags.
const POLICY_F_REBIND: u32 = 0x1;
/// The second uplink.
const WAN2_HOST_ADDR: &str = "198.20.0.1";
const WAN2_PEER_ADDR: &str = "198.20.0.2";
/// The address the second uplink changes to.
const WAN2_NEW_HOST_ADDR: &str = "198.20.0.3";

const STEER_SOURCE: &str = r#"#include "../include/veer_plugin_helpers.h"

#define BPF_MAP_TYPE_ARRAY 2
#define STEER_PORT_BASE 24100
#define STEER_SLOTS 8

struct steer_choice {
	__u32 egress_id;
	__u32 flags;
	__u32 group;
	__u32 reply_group;
};

struct bpf_map_def SEC("maps") steer_ports = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct steer_choice),
	.max_entries = STEER_SLOTS,
};

VEER_DECLARE_PROG_CHAIN_V4();
VEER_DECLARE_POLICY();

/* The entry of the packet's backend port: the destination port forward, the
 * source port of a reply. */
static __always_inline struct steer_choice *steer_lookup(struct __sk_buff *skb, int reply)
{
	struct veer_packet pkt = {};
	struct veer_l2_info l2 = {};
	struct veer_l4_ports ports = {};
	struct veer_ipv4hdr *ip;
	__u32 key;

	if (!veer_packet_from_skb(skb, &pkt) || !veer_parse_l2(&pkt, &l2) || l2.protocol != VEER_ETH_P_IP)
		return 0;
	ip = veer_ipv4_from_l2(&pkt, &l2);
	if (!ip || !veer_ipv4_l4_ports(&pkt, ip, &ports))
		return 0;
	key = reply ? ports.source : ports.dest;
	if (key < STEER_PORT_BASE || key >= STEER_PORT_BASE + STEER_SLOTS)
		return 0;
	key -= STEER_PORT_BASE;
	return veer_bpf_map_lookup_elem(&steer_ports, &key);
}

SEC("tc/veer/pre_forward")
int tc_steer(struct __sk_buff *skb)
{
	struct steer_choice *choice = steer_lookup(skb, 0);

	if (choice) {
		if (choice->egress_id)
			veer_policy_select_egress(choice->egress_id, (__u16)choice->flags);
		veer_policy_account(choice->group);
	}
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}

SEC("tc/veer/pre_reply")
int tc_steer_reply(struct __sk_buff *skb)
{
	struct steer_choice *choice = steer_lookup(skb, 1);

	if (choice)
		veer_policy_account(choice->reply_group);
	veer_continue_pre_reply(skb);
	return TC_ACT_UNSPEC;
}

char __license[] SEC("license") = "GPL";
"#;

fn require_commands(commands: &[&str]) -> bool {
    for command in commands {
        if which(command).is_none() {
            eprintln!("skipped: {command} not found");
            return false;
        }
    }
    true
}

fn which(command: &str) -> Option<std::path::PathBuf> {
    std::env::var_os("PATH").and_then(|paths| std::env::split_paths(&paths).map(|dir| dir.join(command)).find(|path| path.is_file()))
}

/// The second uplink: a veth whose peer joins the backend namespace, with a
/// default route through it so an output lookup bound to it finds a next
/// hop (the main table reaches the backend through the first uplink).
struct SecondUplink {
    host_if: String,
    ns_if: String,
}

impl SecondUplink {
    fn add(t: &EgressNATIntegrationTopology) -> SecondUplink {
        let suffix = (std::process::id() % 100000).to_string();
        let wan = SecondUplink { host_if: truncate_if_name(format!("fwvb{suffix}")), ns_if: truncate_if_name(format!("fwvn{suffix}")) };
        wan.create(t);
        wan
    }

    /// The veth pair, the peer's address and the host side's address.
    fn create(&self, t: &EgressNATIntegrationTopology) {
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.host_if]);
        must_run_dataplane_perf_cmd(&["ip", "link", "add", &self.host_if, "type", "veth", "peer", "name", &self.ns_if]);
        must_run_dataplane_perf_cmd(&["ip", "link", "set", &self.ns_if, "netns", &t.backend_ns]);
        must_run_dataplane_perf_cmd(&["ip", "link", "set", &self.host_if, "up"]);
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.backend_ns, "ip", "addr", "add", &format!("{WAN2_PEER_ADDR}/24"), "dev", &self.ns_if]);
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.backend_ns, "ip", "link", "set", &self.ns_if, "up"]);
        self.address_up(t);
    }

    /// The host address, the route and both neighbours (again after the
    /// address went away).
    fn address_up(&self, t: &EgressNATIntegrationTopology) {
        self.address_up_as(t, WAN2_HOST_ADDR);
    }

    fn address_up_as(&self, t: &EgressNATIntegrationTopology, addr: &str) {
        must_run_dataplane_perf_cmd(&["ip", "addr", "replace", &format!("{addr}/24"), "dev", &self.host_if]);
        must_run_dataplane_perf_cmd(&["ip", "route", "replace", "default", "via", WAN2_PEER_ADDR, "dev", &self.host_if, "metric", "900"]);
        let host_mac = must_read_host_interface_mac(&self.host_if);
        let peer_mac = must_read_dataplane_perf_netns_mac(&t.backend_ns, &self.ns_if);
        must_run_dataplane_perf_cmd(&["ip", "neigh", "replace", WAN2_PEER_ADDR, "lladdr", &peer_mac, "dev", &self.host_if, "nud", "permanent"]);
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.backend_ns, "ip", "neigh", "replace", addr, "lladdr", &host_mac, "dev", &self.ns_if, "nud", "permanent"]);
    }

    fn address_down(&self) {
        self.address_down_as(WAN2_HOST_ADDR);
    }

    fn address_down_as(&self, addr: &str) {
        must_run_dataplane_perf_cmd(&["ip", "addr", "del", &format!("{addr}/24"), "dev", &self.host_if]);
    }

    /// The exit goes away, as a PPP link does when its session ends.
    fn delete(&self) {
        must_run_dataplane_perf_cmd(&["ip", "link", "del", &self.host_if]);
    }
}

impl Drop for SecondUplink {
    fn drop(&mut self) {
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.host_if]);
    }
}

/// The steer plugin: the classifier above on the guest's port (forward, with
/// `policy: ["egress", "accounting"]`) and on every reply attachment
/// (accounting only). With `new_flows` the forward hook declares
/// `policy: ["egress"]` and `flow_cache: "new_flows"` and there is no reply
/// hook (a global reply hook would keep the flow cache off everywhere).
fn write_steer_plugin(plugins_root: &Path, forward_if: &str, new_flows: bool) -> bool {
    copy_dir_for_test(&bundled_plugins_source_dir().join("include"), &plugins_root.join("include"));
    let dir = plugins_root.join("steer");
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = r#"{
  "api_version": "v1",
  "id": "steer",
  "name": "Steer",
  "version": "0.1.0",
  "kind": "pipeline",
  "stability": "lab",
  "control": {
    "main": "control.js",
    "permissions": ["ebpf.load", "hook.attach", "plugin.register"]
  }
}"#;
    std::fs::write(dir.join("plugin.json"), manifest).unwrap();
    let forward_declaration = if new_flows { "policy: ['egress'],\n  flow_cache: 'new_flows'" } else { "policy: ['egress', 'accounting']" };
    let reply_hook = if new_flows {
        ""
    } else {
        r#"hooks.attach({
  id: 'steer-reply',
  engine: 'tc',
  attach: 'ingress',
  stage: 'pre_reply',
  priority: 20,
  program: 'steer:tc_steer_reply',
  mode: 'observe',
  policy: ['accounting']
});
"#
    };
    let control = format!(
        r#"plugin.capabilities(['steer', 'tc']);
ebpf.loadObject({{
  id: 'steer',
  path: 'steer.o',
  programs: [
    {{id: 'tc_steer', section: 'tc/veer/pre_forward', type: 'tc'}},
    {{id: 'tc_steer_reply', section: 'tc/veer/pre_reply', type: 'tc'}}
  ]
}});
pipeline.attach({{
  id: 'steer-forward',
  direction: 'forward',
  priority: 20,
  program: 'steer:tc_steer',
  mode: 'observe',
  interfaces: [{forward_if:?}],
  {forward_declaration}
}});
{reply_hook}"#
    );
    std::fs::write(dir.join("control.js"), control).unwrap();
    std::fs::write(dir.join("steer.bpf.c"), STEER_SOURCE).unwrap();
    compile_bpf_object_from_source(&dir.join("steer.bpf.c"), &dir.join("steer.o"))
}

/// One steer_ports entry: the target the forward packets of the port
/// choose (0: none), the flags, and the forward and reply groups.
fn steer(rt: &Tc, port: u16, egress_id: u32, flags: u32, group: u32, reply_group: u32) {
    let loaded = rt.loaded();
    let object = loaded.iter().find(|item| item.plugin_id == "steer" && item.object_id == "steer").unwrap_or_else(|| {
        panic!("steer object not loaded: {:?}", loaded.iter().map(|item| (&item.plugin_id, &item.object_id)).collect::<Vec<_>>())
    });
    let coll = object.coll.as_ref().expect("steer collection");
    let map = coll.maps.get("steer_ports").expect("steer_ports map");
    let key = u32::from(port - STEER_PORT_BASE);
    map.put(&key, &[egress_id, flags, group, reply_group]).unwrap_or_else(|err| panic!("steer port {port}: {err:#}"));
}

fn egress_nat_rule(t: &EgressNATIntegrationTopology) -> Rule {
    build_egress_nat_synthetic_rule(
        &EgressNAT {
            id: 1,
            parent_interface: t.bridge_if.clone(),
            out_interface: t.uplink_host_if.clone(),
            out_source_ip: EGRESS_NAT_UPLINK_ADDR.into(),
            protocol: "tcp".into(),
            nat_type: EGRESS_NAT_TYPE_SYMMETRIC.into(),
            enabled: true,
            ..Default::default()
        },
        &t.child_host_if,
        1,
        "tcp",
    )
}

fn target(egress_id: u32, out_interface: &str) -> EgressTarget {
    EgressTarget { egress_id, plugin_id: "steer".into(), record_key: format!("t{egress_id}"), out_interface: out_interface.into(), ..Default::default() }
}

fn reconcile(rt: &Tc, rule: &Rule, targets: Vec<EgressTarget>, context: &str) {
    rt.set_egress_targets(targets);
    let results: KernelRuleApplyResults = rt.reconcile(std::slice::from_ref(rule)).unwrap_or_else(|err| panic!("{context}: Reconcile() error = {err:#}"));
    let result = results.get(&rule.id).cloned().unwrap_or_default();
    assert!(result.running && result.engine == KERNEL_ENGINE_TC && result.error.is_empty(), "{context}: rule result = {result:?}, want running tc");
}

fn status_of(rt: &Tc, egress_id: u32) -> Option<crate::dataplane_policy::EgressTargetStatus> {
    rt.egress_target_statuses().into_iter().find(|status| status.target.egress_id == egress_id)
}

/// The forward entries of the target's flows.
fn target_flows(rt: &Tc, egress_id: u32) -> usize {
    let coll = rt.coll();
    let flows = coll.maps.get(KERNEL_FLOWS_MAP_NAME_V4).expect("flows_v4");
    let rule_id = egress_target_rule_id(egress_id);
    let mut count = 0;
    let mut iter = flows.iterate();
    while let Some((_, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
        if value.rule_id == rule_id && value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0 {
            count += 1;
        }
    }
    count
}

fn backend_listen(t: &EgressNATIntegrationTopology, port: u16) -> TcpListener {
    let addr = format!("{EGRESS_NAT_BACKEND_ADDR}:{port}");
    let listener = in_named_netns(&t.backend_ns, move || TcpListener::bind(&addr)).unwrap_or_else(|err| panic!("listen on backend port {port}: {err}"));
    listener.set_nonblocking(true).unwrap();
    listener
}

fn client_connect(t: &EgressNATIntegrationTopology, port: u16, timeout: Duration) -> std::io::Result<TcpStream> {
    let addr: SocketAddr = format!("{EGRESS_NAT_BACKEND_ADDR}:{port}").parse().unwrap();
    in_named_netns(&t.client_ns, move || TcpStream::connect_timeout(&addr, timeout))
}

fn accept(listener: &TcpListener, timeout: Duration) -> Option<(TcpStream, SocketAddr)> {
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((conn, peer)) => {
                conn.set_nonblocking(false).unwrap();
                return Some((conn, peer));
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() > deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) => panic!("accept: {err}"),
        }
    }
}

/// An open connection through the router: the client end and the backend
/// end, and the source address the backend saw.
struct Conn {
    client: TcpStream,
    server: TcpStream,
    seen: SocketAddr,
}

impl Conn {
    fn open(t: &EgressNATIntegrationTopology, listener: &TcpListener, port: u16) -> Conn {
        let client = client_connect(t, port, Duration::from_secs(3)).unwrap_or_else(|err| panic!("connect to backend port {port}: {err}"));
        let (server, seen) = accept(listener, Duration::from_secs(3)).unwrap_or_else(|| panic!("backend port {port} accepted nothing"));
        Conn { client, server, seen }
    }

    /// One echo round, both directions, each read bounded by `timeout`.
    fn echo(&mut self, timeout: Duration) -> Result<(), String> {
        let mut buf = [0u8; 4];
        self.client.set_read_timeout(Some(timeout)).unwrap();
        self.server.set_read_timeout(Some(timeout)).unwrap();
        self.client.write_all(b"ping").map_err(|err| format!("client write: {err}"))?;
        self.server.read_exact(&mut buf).map_err(|err| format!("backend read: {err}"))?;
        self.server.write_all(b"pong").map_err(|err| format!("backend write: {err}"))?;
        self.client.read_exact(&mut buf).map_err(|err| format!("client read: {err}"))?;
        if &buf != b"pong" {
            return Err(format!("client read {buf:?}"));
        }
        Ok(())
    }
}

/// A connection that must not open: the router drops its SYN.
fn assert_dropped(t: &EgressNATIntegrationTopology, listener: &TcpListener, port: u16, context: &str) {
    if let Ok(conn) = client_connect(t, port, Duration::from_millis(1500)) {
        panic!("{context}: connection to port {port} opened from {:?}, want the router to drop it", conn.local_addr());
    }
    assert!(accept(listener, Duration::from_millis(100)).is_none(), "{context}: the backend accepted a connection on port {port}");
}

fn wait_until(timeout: Duration, mut check: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if check() {
            return true;
        }
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore = "root: needs clang, the egress NAT topology and the wrapper's namespaces"]
fn root_policy_egress_targets_select_exits_fail_closed_and_evict() {
    if !require_commands(&["ip"]) {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let wan2 = SecondUplink::add(&topology);
    let t = &topology;

    let plugins_root = TempDir::new();
    if !write_steer_plugin(&plugins_root.0, &t.child_host_if, false) {
        return;
    }
    let cfg = pipeline_cfg(&plugins_root.0);
    let rt = Tc::new(&cfg);
    let rule = egress_nat_rule(t);
    let missing_if = truncate_if_name(format!("fwnx{}", std::process::id() % 100000));
    // 2: the second uplink; 3: the first uplink as a target; 4: an exit
    // that does not exist.
    let targets = vec![target(2, &wan2.host_if), target(3, &t.uplink_host_if), target(4, &missing_if)];
    reconcile(&rt, &rule, targets.clone(), "initial");
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachment mode; plugin snapshot = {:?}", rt.plugin_snapshot());
    let state = rt.state_for("steer");
    assert!(
        state.as_ref().is_some_and(|state| state.error.is_empty() && state.attached),
        "steer plugin state = {state:?}; loaded objects = {:?}",
        rt.loaded().iter().map(|item| (item.plugin_id.clone(), item.object_id.clone())).collect::<Vec<_>>()
    );
    let up = status_of(&rt, 2).expect("target 2 status");
    assert_eq!((up.status.as_str(), up.nat_addr.as_str()), (EGRESS_TARGET_STATUS_RUNNING, WAN2_HOST_ADDR), "target 2 = {up:?}");
    let down = status_of(&rt, 4).expect("target 4 status");
    assert!(down.status == EGRESS_TARGET_STATUS_DOWN && !down.error.is_empty(), "target 4 = {down:?}, want down with the reason");

    // Each port's choice, on a new flow's first packet.
    let ports: Vec<u16> = (0..8).map(|slot| STEER_PORT_BASE + slot).collect();
    let listeners: Vec<TcpListener> = ports.iter().map(|&port| backend_listen(t, port)).collect();
    let listener = |port: u16| &listeners[usize::from(port - STEER_PORT_BASE)];
    let (p_default, p_wan2, p_undeclared, p_down, p_sticky, p_rebind, p_evict, p_recover) =
        (ports[0], ports[1], ports[2], ports[3], ports[4], ports[5], ports[6], ports[7]);
    steer(&rt, p_default, 0, 0, 5, 6);
    steer(&rt, p_wan2, 2, 0, 7, 8);
    steer(&rt, p_undeclared, 9, 0, 0, 0);
    steer(&rt, p_down, 4, 0, 0, 0);

    let mut conn = Conn::open(t, listener(p_default), p_default);
    assert_eq!(conn.seen.ip().to_string(), EGRESS_NAT_UPLINK_ADDR, "no choice: the matched Egress NAT's exit");
    conn.echo(Duration::from_secs(3)).unwrap();
    drop(conn);
    let mut conn = Conn::open(t, listener(p_wan2), p_wan2);
    assert_eq!(conn.seen.ip().to_string(), WAN2_HOST_ADDR, "target 2: the second uplink's address");
    conn.echo(Duration::from_secs(3)).unwrap();
    assert!(target_flows(&rt, 2) >= 1, "no flow of target 2 after a connection through it");
    drop(conn);
    // Fail closed: never the default uplink.
    assert_dropped(t, listener(p_undeclared), p_undeclared, "undeclared target 9");
    assert_dropped(t, listener(p_down), p_down, "target 4 whose exit does not exist");

    // Accounting: both directions of the two classified ports.
    let groups = rt.read_policy_accounting(Some(&[5, 6, 7, 8])).expect("read accounting");
    let group = |id: u32| groups.iter().find(|item| item.group == id).copied().unwrap_or_default();
    assert!(group(5).forward_packets > 0 && group(5).forward_bytes > 0, "group 5 = {:?}", group(5));
    assert!(group(7).forward_packets > 0, "group 7 = {:?}", group(7));
    assert!(group(6).reply_packets > 0 && group(6).reply_bytes > 0, "group 6 = {:?}", group(6));
    assert!(group(8).reply_packets > 0, "group 8 = {:?}", group(8));
    assert_eq!(group(5).reply_packets + group(6).forward_packets, 0, "groups count one direction each: {groups:?}");
    let all = rt.read_policy_accounting(None).expect("read all groups");
    assert!(all.iter().all(|item| !item.is_zero()) && all.iter().any(|item| item.group == 7), "all non-zero groups = {all:?}");

    // A flow keeps its exit when the choice changes; new flows take the new
    // choice.
    steer(&rt, p_sticky, 2, 0, 0, 0);
    let mut sticky = Conn::open(t, listener(p_sticky), p_sticky);
    assert_eq!(sticky.seen.ip().to_string(), WAN2_HOST_ADDR);
    steer(&rt, p_sticky, 3, 0, 0, 0);
    for round in 0..3 {
        sticky.echo(Duration::from_secs(3)).unwrap_or_else(|err| panic!("established flow after the choice changed, round {round}: {err}"));
    }
    let other = Conn::open(t, listener(p_sticky), p_sticky);
    assert_eq!(other.seen.ip().to_string(), EGRESS_NAT_UPLINK_ADDR, "a new flow takes the new choice (target 3, the first uplink)");
    drop(other);

    // Rebind: the choice applies to the established flow too. Its exit
    // changes, so the flow is dropped and rebuilt on the new exit, where
    // the backend does not know the connection.
    steer(&rt, p_rebind, 2, 0, 0, 0);
    let mut rebind = Conn::open(t, listener(p_rebind), p_rebind);
    rebind.echo(Duration::from_secs(3)).unwrap();
    steer(&rt, p_rebind, 3, POLICY_F_REBIND, 0, 0);
    assert!(rebind.echo(Duration::from_secs(3)).is_err(), "the connection survived a rebind to another exit");
    drop(rebind);

    // Eviction by egress and client address.
    steer(&rt, p_evict, 2, 0, 0, 0);
    let mut evicted = Conn::open(t, listener(p_evict), p_evict);
    evicted.echo(Duration::from_secs(3)).unwrap();
    let before = target_flows(&rt, 2);
    assert!(before >= 1, "no flow of target 2 to evict");
    let filter = parse_flow_evict_request(&json!({"egress_id": 2, "client_ip": EGRESS_NAT_CLIENT_ADDR}), &NetlinkFlowEvictResolver).unwrap();
    let result = rt.evict_flows(&filter).expect("evict by egress");
    assert!(result.flows >= 2 * before as i64, "evicted {} entries, want both entries of {before} flow(s)", result.flows);
    assert_eq!(target_flows(&rt, 2), 0, "flows of target 2 after eviction");
    let none = parse_flow_evict_request(&json!({"egress_id": 2}), &NetlinkFlowEvictResolver).unwrap();
    assert_eq!(rt.evict_flows(&none).expect("evict again").flows, 0, "a second eviction found entries");
    drop(evicted);

    // Eviction by the client's MAC, resolved through the neighbour table.
    let mut by_mac = Conn::open(t, listener(p_default), p_default);
    by_mac.echo(Duration::from_secs(3)).unwrap();
    let mac = must_read_dataplane_perf_netns_mac(&t.client_ns, &t.client_ns_if);
    let filter = parse_flow_evict_request(&json!({"client_mac": mac}), &NetlinkFlowEvictResolver).unwrap();
    assert!(!filter.client_prefixes.is_empty(), "client MAC {mac} resolved to no address: {filter:?}");
    assert!(rt.evict_flows(&filter).expect("evict by MAC").flows >= 2, "eviction by client MAC removed nothing");
    drop(by_mac);

    // Eviction by the interface a flow came in through, any of a list.
    let mut by_port = Conn::open(t, listener(p_default), p_default);
    by_port.echo(Duration::from_secs(3)).unwrap();
    let evict_at = |interfaces: [&str; 2]| {
        let indexes = interfaces.map(|name| NetlinkFlowEvictResolver.interface_index(name).unwrap());
        let filter = parse_flow_evict_request(&json!({"in_ifindex": indexes}), &NetlinkFlowEvictResolver).unwrap();
        rt.evict_flows(&filter).expect("evict by interfaces").flows
    };
    assert_eq!(evict_at(["lo", &t.uplink_host_if]), 0, "no flow came in there");
    assert!(evict_at(["lo", &t.child_host_if]) >= 2, "eviction by the client's interface removed nothing");
    drop(by_port);

    // A failed target keeps its flows: their packets are dropped until it
    // comes back with the same exit.
    steer(&rt, p_recover, 2, 0, 0, 0);
    let mut recover = Conn::open(t, listener(p_recover), p_recover);
    recover.echo(Duration::from_secs(3)).unwrap();
    wan2.address_down();
    reconcile(&rt, &rule, targets.clone(), "second uplink without its address");
    let failed = status_of(&rt, 2).expect("target 2 status");
    assert_eq!(failed.status, EGRESS_TARGET_STATUS_DOWN, "target 2 without an address = {failed:?}");
    assert!(target_flows(&rt, 2) >= 1, "a failed target lost its flows");
    assert!(recover.echo(Duration::from_secs(2)).is_err(), "traffic of a failed target got through");
    wan2.address_up(t);
    reconcile(&rt, &rule, targets.clone(), "second uplink back");
    assert_eq!(status_of(&rt, 2).map(|status| status.status), Some(EGRESS_TARGET_STATUS_RUNNING.to_string()));
    // TCP retransmits the lost data with backoff: allow it a few rounds.
    let mut buf = [0u8; 4];
    recover.server.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    recover.server.read_exact(&mut buf).unwrap_or_else(|err| panic!("the connection did not resume after its target recovered: {err}"));
    recover.server.write_all(b"pong").unwrap();
    recover.client.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    recover.client.read_exact(&mut buf).unwrap_or_else(|err| panic!("the reply did not come back after recovery: {err}"));
    recover.echo(Duration::from_secs(3)).unwrap();

    // A successor after a hot restart starts without the revisions and
    // checks the flows it adopted once: those of a target with the same exit
    // stay and keep working.
    {
        let mut st = rt.0.state.lock();
        st.egress_target_flows_checked = false;
        st.egress_target_revisions.clear();
    }
    let kept = target_flows(&rt, 2);
    reconcile(&rt, &rule, targets.clone(), "first reconcile after a restart");
    assert_eq!(target_flows(&rt, 2), kept, "the first check after a restart dropped flows of an unchanged target");
    recover.echo(Duration::from_secs(3)).unwrap_or_else(|err| panic!("a kept flow after the restart check: {err}"));

    // Removing a target purges its flows; choosing it afterwards drops.
    reconcile(&rt, &rule, vec![target(3, &t.uplink_host_if)], "target 2 removed");
    assert!(status_of(&rt, 2).is_none());
    assert!(wait_until(Duration::from_secs(2), || target_flows(&rt, 2) == 0), "flows of a removed target remain: {}", target_flows(&rt, 2));
    assert_dropped(t, listener(p_wan2), p_wan2, "removed target 2");
    drop(recover);
}

// A selecting hook that declares flow_cache "new_flows" (policy egress
// only, no reply hook): a new flow leaves by the chosen exit and its
// established packets leave from fast-path records. The hook sees an
// established flow again only when the cache does not serve a packet,
// about once a second (a record is good for one flow-timestamp window): a
// changed choice with the rebind flag moves a still-sending flow to the
// other exit within 3 s, and without the flag the flow stays.
#[test]
#[ignore = "root: needs clang, the egress NAT topology and the wrapper's namespaces"]
fn root_policy_egress_targets_with_a_new_flows_hook_keep_the_flow_cache() {
    use crate::kernel_runtime_linux::KERNEL_DIAG_MAP_NAME;
    use crate::kernel_tc_flow_cache_linux::prog_test_support::flow_cache_hits_for_test;
    if !require_commands(&["ip"]) {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let wan2 = SecondUplink::add(&topology);
    let t = &topology;

    let plugins_root = TempDir::new();
    if !write_steer_plugin(&plugins_root.0, &t.child_host_if, true) {
        return;
    }
    let cfg = crate::model::Config { kernel_tc_flow_cache_setting: Some(Box::new(true)), ..pipeline_cfg(&plugins_root.0) };
    let rt = Tc::new(&cfg);
    let rule = egress_nat_rule(t);
    // 2: the second uplink; 3: the first uplink as a target.
    let targets = vec![target(2, &wan2.host_if), target(3, &t.uplink_host_if)];
    reconcile(&rt, &rule, targets, "initial");
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachment mode; plugin snapshot = {:?}", rt.plugin_snapshot());
    let state = rt.state_for("steer");
    assert!(state.as_ref().is_some_and(|state| state.error.is_empty() && state.attached), "steer plugin state = {state:?}");
    let attachments = state.map(|state| state.attachments.to_vec()).unwrap_or_default();
    assert!(
        attachments.iter().any(|attachment| attachment.hook_id == "steer-forward" && attachment.flow_cache == "new_flows"),
        "steer attachments = {attachments:?}, want steer-forward with flow_cache new_flows"
    );
    let coll = rt.coll();
    let diag = coll.maps.get(KERNEL_DIAG_MAP_NAME).expect("diag map");

    let (p_wan2, p_sticky, p_rebind) = (STEER_PORT_BASE + 1, STEER_PORT_BASE + 4, STEER_PORT_BASE + 5);
    let wan2_listener = backend_listen(t, p_wan2);
    let sticky_listener = backend_listen(t, p_sticky);
    let rebind_listener = backend_listen(t, p_rebind);

    // A new flow takes the chosen exit; its established packets leave from
    // the records in both directions. 50 echo rounds carry 50 data segments
    // each way; a direction takes the full path only for the first packet
    // of a window and the next one, which records (the bounds of the flow
    // cache root tests). The reply direction alone, which enters an
    // interface without hooks, gives 50 hits: 75 needs the hooked direction
    // served as well.
    steer(&rt, p_wan2, 2, 0, 0, 0);
    let mut conn = Conn::open(t, &wan2_listener, p_wan2);
    assert_eq!(conn.seen.ip().to_string(), WAN2_HOST_ADDR, "target 2: the second uplink's address");
    let hits_before = flow_cache_hits_for_test(diag);
    for round in 0..50 {
        conn.echo(Duration::from_secs(3)).unwrap_or_else(|err| panic!("echo round {round} through target 2: {err}"));
    }
    let hits = flow_cache_hits_for_test(diag) - hits_before;
    eprintln!("50 echo rounds through target 2: {hits} packets left from fast-path records");
    assert!(hits >= 75, "{hits} packets of 50 echo rounds left from fast-path records, want at least 75 (both directions)");
    drop(conn);

    // Without the rebind flag an established flow keeps its exit, also
    // after the hook saw its packets with the new choice: 2.5 s of rounds
    // span more than two windows.
    steer(&rt, p_sticky, 2, 0, 0, 0);
    let mut sticky = Conn::open(t, &sticky_listener, p_sticky);
    assert_eq!(sticky.seen.ip().to_string(), WAN2_HOST_ADDR);
    sticky.echo(Duration::from_secs(3)).unwrap();
    steer(&rt, p_sticky, 3, 0, 0, 0);
    let until = Instant::now() + Duration::from_millis(2500);
    let mut round = 0;
    while Instant::now() < until {
        sticky.echo(Duration::from_secs(3)).unwrap_or_else(|err| panic!("established flow after the choice changed without rebind, round {round}: {err}"));
        round += 1;
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(target_flows(&rt, 3), 0, "a flow moved to target 3 without the rebind flag");
    assert!(target_flows(&rt, 2) >= 1, "the established flow of target 2 is gone");
    drop(sticky);

    // With the rebind flag the still-sending flow moves at its next packet
    // the cache does not serve: rebuilt on the first uplink, where the
    // backend does not know the connection, so an echo fails within 3 s.
    steer(&rt, p_rebind, 2, 0, 0, 0);
    let mut rebind = Conn::open(t, &rebind_listener, p_rebind);
    rebind.echo(Duration::from_secs(3)).unwrap();
    steer(&rt, p_rebind, 3, POLICY_F_REBIND, 0, 0);
    let changed = Instant::now();
    let mut moved = None;
    while changed.elapsed() < Duration::from_secs(3) {
        if rebind.echo(Duration::from_millis(300)).is_err() {
            moved = Some(changed.elapsed());
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let moved = moved.unwrap_or_else(|| panic!("the connection kept working for 3 s after a rebind to another exit"));
    eprintln!("the rebind took effect after {moved:?}");
    drop(rebind);
}

/// The outer header's addresses: the uplink's own (WAN2_HOST_ADDR) to one
/// endpoint per tunnel. The inner source addresses are the targets'.
const TUNNEL_PEERS: [(u32, &str, &str); 2] = [(2, WAN2_PEER_ADDR, "10.91.2.2"), (3, "198.20.0.12", "10.91.3.2")];

/// The classifier of another plugin: every packet gets a label, its
/// destination port.
const LABELS_SOURCE: &str = r#"#include "../include/veer_plugin_helpers.h"

struct label {
	__u32 port;
	__u32 reserved;
};

VEER_DECLARE_PROG_CHAIN_V4();
VEER_DECLARE_PACKET_METADATA();

SEC("tc/veer/pre_forward")
int tc_label(struct __sk_buff *skb)
{
	struct veer_packet_metadata_value_v1 *metadata;
	struct veer_packet pkt = {};
	struct veer_l2_info l2 = {};
	struct veer_l4_ports ports = {};
	struct veer_ipv4hdr *ip;
	struct label *label;

	if (veer_packet_from_skb(skb, &pkt) && veer_parse_l2(&pkt, &l2) && l2.protocol == VEER_ETH_P_IP) {
		ip = veer_ipv4_from_l2(&pkt, &l2);
		if (ip && veer_ipv4_l4_ports(&pkt, ip, &ports)) {
			metadata = veer_packet_metadata_write_begin_for_skb(skb, 0);
			if (metadata) {
				label = (struct label *)metadata->payload;
				label->port = ports.dest;
				label->reserved = 0;
				veer_packet_metadata_commit(metadata, sizeof(*label));
			}
		}
	}
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}

char __license[] SEC("license") = "GPL";
"#;

/// IP in IP without a tunnel device: the packets of an egress target get the
/// outer header of its tunnel after the core has translated them, and the
/// uplink takes the header off before the core looks for the flow.
const TUNNEL_SOURCE: &str = r#"#include "../include/veer_plugin_helpers.h"

#define BPF_MAP_TYPE_ARRAY 2
#define BPF_F_ADJ_ROOM_FIXED_GSO (1ULL << 0)
#define BPF_F_ADJ_ROOM_ENCAP_L3_IPV4 (1ULL << 1)
#define PROTO_IPIP 4
#define FIRST_TUNNEL 2
#define TUNNELS 2

struct label {
	__u32 port;
	__u32 reserved;
};

struct tunnel {
	__u32 local;
	__u32 peer;
	__u32 port;
	__u32 nat_addr;
	__u32 sent;
	__u32 labelled;
	__u32 received;
	__u32 replies;
};

struct bpf_map_def SEC("maps") tunnels = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tunnel),
	.max_entries = FIRST_TUNNEL + TUNNELS,
};

VEER_DECLARE_PROG_CHAIN_V4();
VEER_DECLARE_PLUGIN_CONTEXTS();
VEER_DECLARE_PACKET_METADATA();

static __always_inline struct tunnel *tunnel_of(__u32 egress_id)
{
	struct tunnel *tunnel;

	if (egress_id < FIRST_TUNNEL || egress_id >= FIRST_TUNNEL + TUNNELS)
		return 0;
	tunnel = veer_bpf_map_lookup_elem(&tunnels, &egress_id);
	return tunnel && tunnel->peer ? tunnel : 0;
}

static __always_inline int push_outer(struct __sk_buff *skb, const struct tunnel *tunnel)
{
	struct veer_ipv4hdr outer __attribute__((aligned(4))) = {};
	struct veer_packet pkt = {};
	struct veer_l2_info l2 = {};
	struct veer_ipv4hdr *ip;
	__u16 *words = (__u16 *)&outer;
	__u32 sum = 0;
	int i;

	if (!veer_packet_from_skb(skb, &pkt) || !veer_parse_l2(&pkt, &l2) || l2.vlan_depth)
		return -1;
	ip = veer_ipv4_from_l2(&pkt, &l2);
	if (!ip)
		return -1;
	outer.ver_ihl = 0x45;
	outer.tot_len = veer_htons(veer_ntohs(ip->tot_len) + sizeof(outer));
	outer.ttl = 64;
	outer.protocol = PROTO_IPIP;
	outer.saddr = tunnel->local;
	outer.daddr = tunnel->peer;
#pragma unroll
	for (i = 0; i < 10; i++)
		sum += words[i];
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	outer.check = (__u16)~sum;
	if (veer_skb_adjust_room(skb, sizeof(outer), BPF_ADJ_ROOM_MAC, BPF_F_ADJ_ROOM_ENCAP_L3_IPV4) < 0)
		return -1;
	return veer_skb_store_bytes(skb, sizeof(struct veer_ethhdr), &outer, sizeof(outer), 0);
}

SEC("tc/veer/post_apply")
int tc_encap(struct __sk_buff *skb)
{
	struct tc_plugin_ctx_v4 *ctx = veer_lookup_plugin_ctx_v4_for_skb(skb);
	struct veer_packet_metadata_value_v1 *metadata;
	struct tunnel *tunnel = 0;
	struct label *label;

	if (ctx && ctx->have_rule && ctx->final_action == TC_ACT_REDIRECT)
		tunnel = tunnel_of(veer_rule_egress_id(ctx->rule_id));
	if (tunnel) {
		tunnel->nat_addr = ctx->nat_addr;
		metadata = veer_packet_metadata_read_for_skb(skb, 0);
		label = metadata ? (struct label *)metadata->payload : 0;
		if (label && metadata->payload_len == sizeof(*label) && label->port == tunnel->port)
			__sync_fetch_and_add(&tunnel->labelled, 1);
		if (push_outer(skb, tunnel) < 0)
			return TC_ACT_SHOT;
		__sync_fetch_and_add(&tunnel->sent, 1);
	}
	veer_continue_post_apply(skb);
	return TC_ACT_UNSPEC;
}

SEC("tc/veer/pre_reply")
int tc_decap(struct __sk_buff *skb)
{
	struct veer_packet pkt = {};
	struct veer_l2_info l2 = {};
	struct veer_ipv4hdr *ip;
	struct tunnel *tunnel;
	__u32 saddr, daddr;
	int i;

	if (!veer_packet_from_skb(skb, &pkt) || !veer_parse_l2(&pkt, &l2) || l2.protocol != VEER_ETH_P_IP || l2.vlan_depth)
		goto done;
	ip = veer_ipv4_from_l2(&pkt, &l2);
	if (!ip || ip->ver_ihl != 0x45 || ip->protocol != PROTO_IPIP)
		goto done;
	saddr = ip->saddr;
	daddr = ip->daddr;
#pragma unroll
	for (i = 0; i < TUNNELS; i++) {
		tunnel = tunnel_of(FIRST_TUNNEL + i);
		if (!tunnel || tunnel->peer != saddr || tunnel->local != daddr)
			continue;
		if (veer_skb_adjust_room(skb, -(__s32)sizeof(struct veer_ipv4hdr), BPF_ADJ_ROOM_MAC, BPF_F_ADJ_ROOM_FIXED_GSO) < 0)
			return TC_ACT_SHOT;
		__sync_fetch_and_add(&tunnel->received, 1);
		break;
	}
done:
	veer_continue_pre_reply(skb);
	return TC_ACT_UNSPEC;
}

SEC("tc/veer/post_reply_apply")
int tc_replied(struct __sk_buff *skb)
{
	struct tc_plugin_ctx_v4 *ctx = veer_lookup_plugin_ctx_v4_for_skb(skb);
	struct tunnel *tunnel = 0;

	if (ctx && ctx->have_flow)
		tunnel = tunnel_of(veer_rule_egress_id(ctx->rule_id));
	if (tunnel)
		__sync_fetch_and_add(&tunnel->replies, 1);
	veer_continue_reply_apply(skb);
	return TC_ACT_UNSPEC;
}

char __license[] SEC("license") = "GPL";
"#;

/// The labelling plugin and the tunnel plugin: the first on the guest's
/// port, the second behind the core there and around the uplink's replies.
fn write_tunnel_plugins(plugins_root: &Path, forward_if: &str, uplink: &str) -> bool {
    let metadata = |access: &str| format!("packet_metadata: [{{slot: 0, namespace: 'labels/port', schema_version: 1, max_bytes: 8, access: '{access}'}}]");
    let plugins = [
        (
            "labels",
            LABELS_SOURCE,
            format!(
                r#"plugin.capabilities(['packet-metadata', 'tc']);
ebpf.loadObject({{id: 'labels', path: 'labels.o', programs: [{{id: 'tc_label', section: 'tc/veer/pre_forward', type: 'tc'}}]}});
hooks.attach({{
  id: 'label', engine: 'tc', attach: 'ingress', stage: 'pre_forward', priority: 30,
  program: 'labels:tc_label', mode: 'rewrite', interfaces: [{forward_if:?}],
  {}
}});
"#,
                metadata("read_write")
            ),
        ),
        (
            "tunnel",
            TUNNEL_SOURCE,
            format!(
                r#"plugin.capabilities(['packet-metadata', 'tc']);
ebpf.loadObject({{
  id: 'tunnel', path: 'tunnel.o',
  programs: [
    {{id: 'tc_encap', section: 'tc/veer/post_apply', type: 'tc'}},
    {{id: 'tc_decap', section: 'tc/veer/pre_reply', type: 'tc'}},
    {{id: 'tc_replied', section: 'tc/veer/post_reply_apply', type: 'tc'}}
  ]
}});
hooks.attach({{
  id: 'encap', engine: 'tc', attach: 'ingress', stage: 'post_apply', priority: 20,
  program: 'tunnel:tc_encap', mode: 'rewrite', interfaces: [{forward_if:?}],
  {}
}});
hooks.attach({{
  id: 'decap', engine: 'tc', attach: 'ingress', stage: 'pre_reply', priority: 20,
  program: 'tunnel:tc_decap', mode: 'rewrite', interfaces: [{uplink:?}]
}});
hooks.attach({{
  id: 'replied', engine: 'tc', attach: 'ingress', stage: 'post_reply_apply', priority: 20,
  program: 'tunnel:tc_replied', mode: 'observe', interfaces: [{uplink:?}]
}});
"#,
                metadata("read")
            ),
        ),
    ];
    plugins.into_iter().all(|(id, source, control)| {
        let dir = plugins_root.join(id);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = json!({"api_version": "v1", "id": id, "name": id, "version": "0.1.0", "kind": "pipeline", "stability": "lab",
            "control": {"main": "control.js", "permissions": ["ebpf.load", "hook.attach", "plugin.register"]}});
        std::fs::write(dir.join("plugin.json"), manifest.to_string()).unwrap();
        std::fs::write(dir.join("control.js"), control).unwrap();
        std::fs::write(dir.join(format!("{id}.bpf.c")), source).unwrap();
        compile_bpf_object_from_source(&dir.join(format!("{id}.bpf.c")), &dir.join(format!("{id}.o")))
    })
}

/// `struct tunnel` of TUNNEL_SOURCE.
#[derive(Clone, Copy, Debug, Default)]
struct Tunnel {
    nat_addr: u32,
    sent: u32,
    labelled: u32,
    received: u32,
    replies: u32,
}

fn with_tunnels<T>(rt: &Tc, use_map: impl FnOnce(&veer_ebpf::Map) -> T) -> T {
    let loaded = rt.loaded();
    let object = loaded.iter().find(|item| item.plugin_id == "tunnel").expect("tunnel object not loaded");
    use_map(object.coll.as_ref().expect("tunnel collection").maps.get("tunnels").expect("tunnels map"))
}

fn tunnel_state(rt: &Tc, egress_id: u32) -> Tunnel {
    let raw: [u32; 8] = with_tunnels(rt, |map| map.lookup(&egress_id)).unwrap_or_else(|err| panic!("tunnel {egress_id}: {err:#}"));
    Tunnel { nat_addr: raw[3], sent: raw[4], labelled: raw[5], received: raw[6], replies: raw[7] }
}

// Two tunnels on one uplink without a TUN or any other device of their own:
// each is an egress target whose source address is the tunnel's inner
// address on the uplink, and the rule ID of the packet's context tells the
// plugin after the core which tunnel a packet belongs to. With the flow
// cache on, the hook after the core still gets every packet, and with it the
// label another plugin's hook gave the packet before the core.
#[test]
#[ignore = "root: needs clang, ipip, the egress NAT topology and the wrapper's namespaces"]
fn root_policy_egress_targets_tunnel_without_a_device() {
    if !require_commands(&["ip"]) {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let wan2 = SecondUplink::add(&topology);
    let t = &topology;
    // The far end of both tunnels is the kernel's own ipip.
    let far = |args: &[&str]| must_run_dataplane_perf_cmd(&[&["ip", "netns", "exec", t.backend_ns.as_str(), "ip"], args].concat());
    far(&["addr", "add", &format!("{}/24", TUNNEL_PEERS[1].1), "dev", &wan2.ns_if]);
    for (id, peer, inner) in TUNNEL_PEERS {
        let name = format!("tun{id}");
        let added = std::process::Command::new("ip")
            .args(["netns", "exec", &t.backend_ns, "ip", "link", "add", &name, "type", "ipip", "local", peer, "remote", WAN2_HOST_ADDR])
            .status();
        if !added.is_ok_and(|status| status.success()) {
            eprintln!("skipped: the kernel has no ipip");
            return;
        }
        far(&["link", "set", &name, "up"]);
        far(&["route", "add", &format!("{inner}/32"), "dev", &name]);
        must_run_dataplane_perf_cmd(&["ip", "addr", "add", &format!("{inner}/32"), "dev", &wan2.host_if]);
    }

    let plugins_root = TempDir::new();
    if !write_steer_plugin(&plugins_root.0, &t.child_host_if, true) || !write_tunnel_plugins(&plugins_root.0, &t.child_host_if, &wan2.host_if) {
        return;
    }
    let cfg = crate::model::Config { kernel_tc_flow_cache_setting: Some(Box::new(true)), ..pipeline_cfg(&plugins_root.0) };
    let rt = Tc::new(&cfg);
    let targets = TUNNEL_PEERS.map(|(id, _, inner)| EgressTarget { out_source_ip: inner.into(), ..target(id, &wan2.host_if) });
    reconcile(&rt, &egress_nat_rule(t), targets.to_vec(), "initial");
    for id in ["steer", "labels", "tunnel"] {
        let state = rt.state_for(id);
        assert!(state.as_ref().is_some_and(|state| state.error.is_empty() && state.attached), "{id} = {state:?}");
    }

    let ports = [STEER_PORT_BASE + 1, STEER_PORT_BASE + 2];
    let raw = |addr: &str| u32::from_ne_bytes(addr.parse::<std::net::Ipv4Addr>().unwrap().octets());
    for ((id, peer, inner), port) in TUNNEL_PEERS.into_iter().zip(ports) {
        let status = status_of(&rt, id).expect("target status");
        assert_eq!((status.status.as_str(), status.nat_addr.as_str()), (EGRESS_TARGET_STATUS_RUNNING, inner), "target {id} = {status:?}");
        with_tunnels(&rt, |map| map.put(&id, &[raw(WAN2_HOST_ADDR), raw(peer), u32::from(port), 0, 0, 0, 0, 0])).unwrap();
        steer(&rt, port, id, 0, 0, 0);
    }
    let listeners = ports.map(|port| backend_listen(t, port));
    let mut conns: Vec<Conn> = ports.iter().zip(&listeners).map(|(&port, listener)| Conn::open(t, listener, port)).collect();
    for (conn, (id, _, inner)) in conns.iter().zip(TUNNEL_PEERS) {
        assert_eq!(conn.seen.ip().to_string(), inner, "the source address of tunnel {id}");
    }
    // Each tunnel carries its own connection only, every packet of it.
    for (n, (id, _, inner)) in TUNNEL_PEERS.into_iter().enumerate() {
        let before = TUNNEL_PEERS.map(|(id, ..)| tunnel_state(&rt, id));
        for round in 0..50 {
            conns[n].echo(Duration::from_secs(3)).unwrap_or_else(|err| panic!("echo round {round} through tunnel {id}: {err}"));
        }
        let after = TUNNEL_PEERS.map(|(id, ..)| tunnel_state(&rt, id));
        eprintln!("tunnel {id}: {:?} -> {:?}", before[n], after[n]);
        assert_eq!(after[n].nat_addr, u32::from(inner.parse::<std::net::Ipv4Addr>().unwrap()), "tunnel {id}: {:?}", after[n]);
        assert!(after[n].sent - before[n].sent >= 50 && after[n].received - before[n].received >= 50, "tunnel {id} missed packets: {:?} -> {:?}", before[n], after[n]);
        assert_eq!(after[n].labelled, after[n].sent, "tunnel {id}: packets without the other plugin's label");
        assert_eq!(after[n].replies, after[n].received, "tunnel {id}: replies the core gave another target");
        assert_eq!(after[1 - n].sent, before[1 - n].sent, "packets of tunnel {id} went through the other one");
        assert!(target_flows(&rt, id) >= 1, "no flow of target {id}");
    }
}

/// The test's TC runtime as the process manager holds it.
struct SharedTc(Arc<Tc>);

impl KernelRuleRuntime for SharedTc {
    fn available(&self) -> (bool, String) {
        KernelRuleRuntime::available(&self.0 .0)
    }
    fn reconcile(&self, rules: &[Rule]) -> anyhow::Result<KernelRuleApplyResults> {
        KernelRuleRuntime::reconcile(&self.0 .0, rules)
    }
    fn snapshot_stats(&self) -> anyhow::Result<crate::kernel_runtime::KernelRuleStatsSnapshot> {
        KernelRuleRuntime::snapshot_stats(&self.0 .0)
    }
    fn maintain(&self) -> anyhow::Result<()> {
        KernelRuleRuntime::maintain(&self.0 .0)
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        KernelRuleRuntime::snapshot_assignments(&self.0 .0)
    }
    /// The test closes the runtime (Tc's drop).
    fn close(&self) -> anyhow::Result<()> {
        Ok(())
    }
    fn as_policy(&self) -> Option<&dyn KernelPolicyRuntime> {
        Some(&self.0 .0)
    }
}

/// What the statistics routes read (crate::procmgr_stats): a steered
/// connection, its bytes and its speed are the target's, not those of the
/// Egress NAT it matched.
#[test]
#[ignore = "root: needs clang, the egress NAT topology and the wrapper's namespaces"]
fn root_policy_egress_target_statistics_reach_the_process_manager() {
    if !require_commands(&["ip"]) {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let wan2 = SecondUplink::add(&topology);
    let t = &topology;

    let plugins_root = TempDir::new();
    if !write_steer_plugin(&plugins_root.0, &t.child_host_if, false) {
        return;
    }
    let mut cfg = pipeline_cfg(&plugins_root.0);
    cfg.experimental.insert(crate::config::EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC.into(), true);
    cfg.tcp_latency = true;
    let rt = Arc::new(Tc::new(&cfg));
    let rule = egress_nat_rule(t);
    reconcile(&rt, &rule, vec![target(2, &wan2.host_if)], "initial");
    wait_for_target(&rt, 2, EGRESS_TARGET_STATUS_RUNNING, WAN2_HOST_ADDR).unwrap();

    // The owners a reconcile of the manager would leave: Egress NAT 7 on
    // the rule, and the target.
    let pm = ProcessManager { cfg: Some(Arc::new(cfg)), kernel_runtime: Some(Arc::new(SharedTc(rt.clone()))), ..ProcessManager::bare() };
    {
        let mut st = pm.state.lock();
        st.kernel.kernel_egress_nats.insert(7, true);
        st.kernel.kernel_flow_owners.insert(rule.id as u32, KernelCandidateOwner { kind: WORKER_KIND_EGRESS_NAT.into(), id: 7 });
        st.kernel.egress_targets = rt.egress_target_statuses().into_iter().map(|status| status.target).collect();
    }
    let target_id = i64::from(egress_target_rule_id(2));
    pm.refresh_kernel_stats_cache();

    let (plain, steered) = (STEER_PORT_BASE, STEER_PORT_BASE + 1);
    steer(&rt, steered, 2, 0, 0, 0);
    let listeners = [backend_listen(t, plain), backend_listen(t, steered)];
    let mut direct = Conn::open(t, &listeners[0], plain);
    let mut conns: Vec<Conn> = (0..3).map(|_| Conn::open(t, &listeners[1], steered)).collect();
    assert_eq!(direct.seen.ip().to_string(), EGRESS_NAT_UPLINK_ADDR);
    direct.echo(Duration::from_secs(3)).unwrap();
    for conn in &mut conns {
        assert_eq!(conn.seen.ip().to_string(), WAN2_HOST_ADDR);
        conn.echo(Duration::from_secs(3)).unwrap();
    }

    // The shared sample is a second old at most.
    std::thread::sleep(Duration::from_millis(1100));
    let (_, _, _, open) = pm.collect_current_conn_stats().unwrap();
    assert_eq!((open[&target_id].active_conns, open[&7].active_conns), (3, 1), "{open:?}");
    pm.refresh_kernel_stats_cache();
    let stats = pm.collect_egress_nat_stats();
    let (of_target, of_nat) = (&stats[&target_id], &stats[&7]);
    assert!(of_target.active_conns == 3 && of_target.total_conns == 3 && of_nat.active_conns == 1 && of_nat.total_conns == 1, "{stats:?}");
    assert!(of_target.bytes_in > of_nat.bytes_in && of_nat.bytes_in > 0 && of_target.bytes_out > of_nat.bytes_out && of_nat.bytes_out > 0, "{stats:?}");
    assert!(of_target.speed_in > 0 && of_target.speed_out > 0, "{stats:?}");
    let shown = pm.egress_target_status_values();
    assert_eq!((shown[0]["bytes_in"].as_i64(), shown[0]["active_flows"].as_i64()), (Some(of_target.bytes_in), Some(3)), "GET /api/egress-targets counts the same: {shown:?}");

    // GET /api/dataplane/latency: each exit has the handshakes over it.
    let latency = pm.tcp_latency_view().unwrap();
    assert_eq!(latency["enabled"], json!(true));
    let samples: BTreeMap<&str, u64> =
        latency["interfaces"].as_array().unwrap().iter().map(|item| (item["interface"].as_str().unwrap(), item["samples"].as_u64().unwrap())).collect();
    assert_eq!(samples, BTreeMap::from([(t.uplink_host_if.as_str(), 1), (wan2.host_if.as_str(), 3)]), "{latency}");
}

/// The target's state and address once it settles, or what it has at the
/// deadline.
fn wait_for_target(rt: &Tc, egress_id: u32, status: &str, nat_addr: &str) -> Result<(), String> {
    let matches = || status_of(rt, egress_id).is_some_and(|got| got.status == status && (nat_addr.is_empty() || got.nat_addr == nat_addr));
    if wait_until(Duration::from_secs(10), matches) {
        return Ok(());
    }
    Err(format!("target {egress_id} = {:?}, want {status} {nat_addr}", status_of(rt, egress_id)))
}

#[test]
#[ignore = "root: needs clang, the egress NAT topology and the wrapper's namespaces"]
fn root_policy_egress_target_follows_its_exit_through_netlink() {
    if !require_commands(&["ip"]) {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let wan2 = SecondUplink::add(&topology);
    let t = &topology;

    let plugins_root = TempDir::new();
    if !write_steer_plugin(&plugins_root.0, &t.child_host_if, false) {
        return;
    }
    let cfg = pipeline_cfg(&plugins_root.0);
    let rt = Arc::new(Tc::new(&cfg));
    let rule = egress_nat_rule(t);
    // Target 2 leaves by the second uplink, which no rule or Egress NAT
    // uses: only the target ties the dataplane to it.
    let targets = vec![target(2, &wan2.host_if)];
    reconcile(&rt, &rule, targets.clone(), "initial");
    wait_for_target(&rt, 2, EGRESS_TARGET_STATUS_RUNNING, WAN2_HOST_ADDR).unwrap();
    let ports: Vec<u16> = (0..4).map(|slot| STEER_PORT_BASE + slot).collect();
    let listeners: Vec<TcpListener> = ports.iter().map(|&port| backend_listen(t, port)).collect();
    for &port in &ports {
        steer(&rt, port, 2, 0, 0, 0);
    }
    let conn = Conn::open(t, &listeners[0], ports[0]);
    assert_eq!(conn.seen.ip().to_string(), WAN2_HOST_ADDR, "target 2 before any change");
    drop(conn);

    // The manager's netlink monitor and recovery loop, as the daemon runs
    // them; no reconcile of the test's own from here until the exit is
    // created again.
    let pm = Arc::new(ProcessManager { kernel_runtime: Some(Arc::new(SharedTc(rt.clone()))), ..ProcessManager::bare() });
    let tokio_rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    {
        let _enter = tokio_rt.enter();
        pm.start_kernel_netlink_monitor();
    }
    assert!(
        wait_until(Duration::from_secs(5), || pm.netlink_inventory_watched.load(Ordering::SeqCst)),
        "the monitor did not open its link and address subscriptions"
    );

    // The exit changes its address (a new DHCP lease): the target follows.
    wan2.address_up_as(t, WAN2_NEW_HOST_ADDR);
    wan2.address_down_as(WAN2_HOST_ADDR);
    wan2.address_up_as(t, WAN2_NEW_HOST_ADDR);
    wait_for_target(&rt, 2, EGRESS_TARGET_STATUS_RUNNING, WAN2_NEW_HOST_ADDR).unwrap_or_else(|err| panic!("after the address changed: {err}"));
    let mut conn = Conn::open(t, &listeners[1], ports[1]);
    assert_eq!(conn.seen.ip().to_string(), WAN2_NEW_HOST_ADDR, "a new flow after the address changed");
    conn.echo(Duration::from_secs(3)).unwrap();
    drop(conn);

    // The exit loses its address: the target goes down and fails closed;
    // the address comes back: it runs again.
    wan2.address_down_as(WAN2_NEW_HOST_ADDR);
    wait_for_target(&rt, 2, EGRESS_TARGET_STATUS_DOWN, "").unwrap_or_else(|err| panic!("after the address went away: {err}"));
    assert_dropped(t, &listeners[2], ports[2], "target 2 without an address");
    wan2.address_up_as(t, WAN2_NEW_HOST_ADDR);
    wait_for_target(&rt, 2, EGRESS_TARGET_STATUS_RUNNING, WAN2_NEW_HOST_ADDR).unwrap_or_else(|err| panic!("after the address came back: {err}"));
    let mut conn = Conn::open(t, &listeners[2], ports[2]);
    conn.echo(Duration::from_secs(3)).unwrap();
    drop(conn);
    assert!(!pm.state.lock().redistribute.redistribute_pending, "address changes on the exit asked for a full redistribute");

    // The exit goes away (a PPP session that ended): down at once. It is
    // created again with another ifindex: the target needs a reply hook
    // there, so it stays down and the manager asks for the full reconcile
    // that attaches one.
    wan2.delete();
    wait_for_target(&rt, 2, EGRESS_TARGET_STATUS_DOWN, "").unwrap_or_else(|err| panic!("after the exit went away: {err}"));
    wan2.create(t);
    assert!(
        wait_until(Duration::from_secs(10), || pm.state.lock().redistribute.redistribute_pending),
        "the manager did not ask for a reconcile after the exit came back; target 2 = {:?}",
        status_of(&rt, 2)
    );
    assert_eq!(status_of(&rt, 2).map(|status| status.status), Some(EGRESS_TARGET_STATUS_DOWN.to_string()), "running before its reply hook");
    assert_dropped(t, &listeners[3], ports[3], "target 2 before the reconcile");
    // The reconcile the manager's redistribute runs.
    reconcile(&rt, &rule, targets.clone(), "the reconcile after the exit came back");
    wait_for_target(&rt, 2, EGRESS_TARGET_STATUS_RUNNING, WAN2_HOST_ADDR).unwrap_or_else(|err| panic!("after the reconcile: {err}"));
    let mut conn = Conn::open(t, &listeners[3], ports[3]);
    assert_eq!(conn.seen.ip().to_string(), WAN2_HOST_ADDR, "a new flow on the re-created exit");
    conn.echo(Duration::from_secs(3)).unwrap();
    drop(conn);

    pm.stop_kernel_netlink_monitor();
    drop(pm);
    tokio_rt.shutdown_timeout(Duration::from_secs(5));
}

/// The port of the transparent listener.
const LISTENER_PORT: u16 = 24190;

/// A listener as a proxy core's transparent inbound opens it.
fn transparent_listener() -> TcpListener {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    socket.set_reuse_address(true).unwrap();
    socket.set_ip_transparent_v4(true).unwrap_or_else(|err| panic!("IP_TRANSPARENT: {err}"));
    let addr: SocketAddr = format!("127.0.0.1:{LISTENER_PORT}").parse().unwrap();
    socket.bind(&addr.into()).unwrap();
    socket.listen(128).unwrap();
    socket.set_nonblocking(true).unwrap();
    socket.into()
}

fn listener_target(egress_id: u32, out_interface: &str) -> EgressTarget {
    EgressTarget { tcp_listener_port: LISTENER_PORT, ..target(egress_id, out_interface) }
}

/// The status of the target's listener side: state, error, connections.
fn listener_side(rt: &Tc, egress_id: u32) -> (String, String, i64) {
    let side = status_of(rt, egress_id).and_then(|status| status.tcp_listener).unwrap_or_default();
    (side.status, side.error, side.active_connections)
}

/// The policy rules of the listeners' mark, as `ip rule` prints them.
fn listener_rules() -> Vec<String> {
    let output = std::process::Command::new("ip").args(["-4", "rule", "show"]).output().unwrap();
    String::from_utf8_lossy(&output.stdout).lines().filter(|line| line.contains("0x7667")).map(str::to_string).collect()
}

fn reply_filters(interface: &str) -> usize {
    let output = std::process::Command::new("tc").args(["filter", "show", "dev", interface, "egress"]).output().unwrap();
    String::from_utf8_lossy(&output.stdout).lines().filter(|line| line.contains("local_listener_reply_v4")).count()
}

fn local_conns<T>(rt: &Tc, use_map: impl FnOnce(&veer_ebpf::Map) -> T) -> T {
    let st = rt.0.state.lock();
    let table = st.local_listeners.connections();
    use_map(table.map().expect("the table of the listeners' connections"))
}

fn set_sysctl(name: &str, value: &str) {
    std::fs::write(format!("/proc/sys/net/ipv4/{name}"), value).unwrap_or_else(|err| panic!("set {name}: {err}"));
}

// A target with a listener: its new TCP connections open on the listener
// with the addresses the client used, whatever the bridge does with them,
// and strict reverse path checks do not drop them. A connection keeps its
// listener when the choice changes and when the table loses it; a closed
// listener leaves new connections to the target's interface; an eviction
// resets a connection. Without a listener nothing of it stays in the
// kernel.
#[test]
#[ignore = "root: needs clang, the egress NAT topology and the wrapper's namespaces"]
fn root_policy_egress_target_gives_tcp_to_a_local_listener() {
    if !require_commands(&["ip", "tc"]) {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let wan2 = SecondUplink::add(&topology);
    let t = &topology;
    // The strictest reverse path check there is, with the packet's mark.
    for interface in ["all", &t.bridge_if, &t.child_host_if] {
        set_sysctl(&format!("conf/{interface}/rp_filter"), "1");
    }
    set_sysctl("conf/all/src_valid_mark", "1");

    let plugins_root = TempDir::new();
    if !write_steer_plugin(&plugins_root.0, &t.child_host_if, false) {
        return;
    }
    let cfg = pipeline_cfg(&plugins_root.0);
    let rt = Tc::new(&cfg);
    // The Egress NAT on the bridge port and, as a managed network has it, on
    // the bridge itself, where the plugin's hook does not run.
    let port_rule = egress_nat_rule(t);
    let bridge_rule = Rule { id: 2, in_interface: t.bridge_if.clone(), ..port_rule.clone() };
    let apply = |targets: Vec<EgressTarget>, context: &str| {
        rt.set_egress_targets(targets);
        let results: KernelRuleApplyResults = rt.reconcile(&[port_rule.clone(), bridge_rule.clone()]).unwrap_or_else(|err| panic!("{context}: {err:#}"));
        for id in [1, 2] {
            let result = results.get(&id).cloned().unwrap_or_default();
            assert!(result.running && result.error.is_empty(), "{context}: rule {id} = {result:?}");
        }
    };
    // 2: the second uplink with a listener; 3: the first uplink without.
    let targets = vec![listener_target(2, &wan2.host_if), target(3, &t.uplink_host_if)];
    apply(targets.clone(), "initial");
    assert_eq!(listener_side(&rt, 2), (EGRESS_TARGET_STATUS_RUNNING.to_string(), String::new(), 0));
    assert_eq!(listener_rules().len(), 2, "{:?}", listener_rules());
    assert_eq!((reply_filters(&t.bridge_if), reply_filters(&t.child_host_if)), (1, 0), "the reply program is on the bridge");

    let ports: Vec<u16> = (0..4).map(|slot| STEER_PORT_BASE + slot).collect();
    let backends: Vec<TcpListener> = ports.iter().map(|&port| backend_listen(t, port)).collect();
    for &port in &ports {
        steer(&rt, port, 2, 0, 5, 6);
    }
    let proxy = transparent_listener();
    let open = |port: u16| {
        let conn = Conn::open(t, &proxy, port);
        assert_eq!(conn.server.local_addr().unwrap().to_string(), format!("{EGRESS_NAT_BACKEND_ADDR}:{port}"), "the address the client connected to");
        assert_eq!(conn.seen, conn.client.local_addr().unwrap(), "the client's own address");
        conn
    };

    let mut first = open(ports[0]);
    for _ in 0..3 {
        first.echo(Duration::from_secs(3)).unwrap();
    }
    assert_eq!(target_flows(&rt, 2), 0, "a listener's connection has no flow");
    assert_eq!(listener_side(&rt, 2).2, 1);
    let stats = KernelRuleRuntime::snapshot_stats(&rt.0).unwrap().by_rule_id.get(&egress_target_rule_id(2)).copied().unwrap_or_default();
    assert_eq!((stats.total_conns, stats.tcp_active_conns), (1, 1), "{stats:?}");
    let groups = rt.read_policy_accounting(Some(&[5, 6])).expect("read accounting");
    assert!(groups.iter().any(|group| group.group == 5 && group.forward_packets >= 5), "the client's packets: {groups:?}");
    assert!(groups.iter().all(|group| group.reply_packets == 0), "replies come from this host: {groups:?}");
    // A download as large as the segments get.
    let sent = vec![7u8; 4 << 20];
    let mut server = first.server.try_clone().unwrap();
    let mut client = first.client.try_clone().unwrap();
    let received = std::thread::scope(|scope| {
        scope.spawn(|| server.write_all(&sent).unwrap());
        let mut buf = vec![0u8; sent.len()];
        client.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        client.read_exact(&mut buf).unwrap_or_else(|err| panic!("download through the listener: {err}"));
        buf
    });
    assert!(received == sent, "the download was changed");

    // The choice changes: the connection stays, the next one leaves by the
    // new target.
    steer(&rt, ports[0], 3, 0, 0, 0);
    first.echo(Duration::from_secs(3)).unwrap_or_else(|err| panic!("after the choice changed: {err}"));
    let other = Conn::open(t, &backends[0], ports[0]);
    assert_eq!(other.seen.ip().to_string(), EGRESS_NAT_UPLINK_ADDR);
    drop(other);
    steer(&rt, ports[0], 0, 0, 0, 0);
    first.echo(Duration::from_secs(3)).unwrap_or_else(|err| panic!("without a choice: {err}"));
    steer(&rt, ports[0], 2, 0, 0, 0);

    // The table loses the connection (a restart of the daemon).
    local_conns(&rt, |map| {
        let mut iter = map.iterate();
        let mut keys = Vec::new();
        while let Some((key, _)) = iter.next::<LocalConnKeyV4, LocalConnValueV4>() {
            keys.push(key);
        }
        for key in keys {
            map.delete(&key).unwrap();
        }
    });
    assert_eq!(listener_side(&rt, 2).2, 0);
    first.echo(Duration::from_secs(3)).unwrap_or_else(|err| panic!("after the table lost the connection: {err}"));
    assert_eq!(listener_side(&rt, 2).2, 1, "the connection came back into the table");
    // Somebody else takes the routing away: the next pass puts it back.
    for args in [["ip", "rule", "del", "priority", "5203"], ["ip", "rule", "del", "priority", "5202"]] {
        must_run_dataplane_perf_cmd(&args);
    }
    must_run_dataplane_perf_cmd(&["ip", "route", "flush", "table", &crate::kernel_local_listener_linux::LOCAL_LISTENER_TABLE.to_string()]);
    assert_eq!(listener_rules().len(), 0);
    apply(targets.clone(), "the routing again");
    assert_eq!(listener_rules().len(), 2);
    first.echo(Duration::from_secs(5)).unwrap_or_else(|err| panic!("after the routing came back: {err}"));
    // As a new collection has it: loaded again, the connection goes on.
    rt.0.state.lock().local_listeners = LocalListeners::default();
    apply(targets.clone(), "loaded again");
    first.echo(Duration::from_secs(3)).unwrap_or_else(|err| panic!("after a reload: {err}"));
    assert_eq!((listener_rules().len(), reply_filters(&t.bridge_if)), (2, 1), "nothing twice");

    // An eviction ends the connection with a reset at the client's next
    // packet; the next connection opens as usual.
    let mut evicted = open(ports[1]);
    evicted.echo(Duration::from_secs(3)).unwrap();
    let filter = parse_flow_evict_request(&json!({"egress_id": 2, "client_ip": EGRESS_NAT_CLIENT_ADDR}), &NetlinkFlowEvictResolver).unwrap();
    assert_eq!(rt.evict_flows(&filter).unwrap().flows, 2, "both connections of the client");
    assert_eq!(listener_side(&rt, 2).2, 0);
    evicted.client.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    evicted.client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let ended = evicted.client.read(&mut buf);
    assert!(matches!(&ended, Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset), "after an eviction the client read {ended:?}");
    drop((first, evicted));
    let mut after = open(ports[1]);
    after.echo(Duration::from_secs(3)).unwrap();
    drop(after);

    // Nobody listens: new connections leave by the target's interface, and
    // go to the listener again when it is back.
    drop(proxy);
    let mut conn = Conn::open(t, &backends[2], ports[2]);
    assert_eq!(conn.seen.ip().to_string(), WAN2_HOST_ADDR, "without a listener the target's exit");
    conn.echo(Duration::from_secs(3)).unwrap();
    let proxy = transparent_listener();
    conn.echo(Duration::from_secs(3)).unwrap_or_else(|err| panic!("a flow while the listener is back: {err}"));
    drop(conn);
    let mut conn = Conn::open(t, &proxy, ports[3]);
    conn.echo(Duration::from_secs(3)).unwrap();
    drop(conn);

    // No target has a listener any more, seen by the process that had it and
    // by the next one.
    let without = vec![target(2, &wan2.host_if), target(3, &t.uplink_host_if)];
    apply(without.clone(), "no listener");
    assert_eq!((listener_rules().len(), reply_filters(&t.bridge_if)), (0, 0), "left behind: {:?}", listener_rules());
    apply(targets.clone(), "a listener again");
    assert_eq!((listener_rules().len(), reply_filters(&t.bridge_if)), (2, 1));
    rt.0.state.lock().local_listeners = LocalListeners::default();
    apply(without, "no listener after a restart");
    assert_eq!((listener_rules().len(), reply_filters(&t.bridge_if)), (0, 0), "left behind: {:?}", listener_rules());
    assert!(status_of(&rt, 2).unwrap().tcp_listener.is_none());
    let conn = Conn::open(t, &backends[3], ports[3]);
    assert_eq!(conn.seen.ip().to_string(), WAN2_HOST_ADDR);
    drop(conn);
    for interface in ["all", &t.bridge_if, &t.child_host_if] {
        set_sysctl(&format!("conf/{interface}/rp_filter"), "0");
    }
    set_sysctl("conf/all/src_valid_mark", "0");
}

/// Hooks that only go on, with the steering hook as many as an interface
/// may have (14): 7 before the core, 2 after the lookup, 4 after the
/// rewrite, which count the packets they see by their action.
const FULL_CHAIN_SOURCE: &str = r#"#include "../include/veer_plugin_helpers.h"

VEER_DECLARE_PROG_CHAIN_V4();
VEER_DECLARE_PLUGIN_CONTEXTS();

struct bpf_map_def SEC("maps") full_chain_actions = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = 8,
};

SEC("tc/veer/pre_forward")
int tc_pre(struct __sk_buff *skb)
{
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}

SEC("tc/veer/post_lookup")
int tc_looked_up(struct __sk_buff *skb)
{
	veer_continue_post_lookup(skb);
	return TC_ACT_UNSPEC;
}

SEC("tc/veer/post_apply")
int tc_applied(struct __sk_buff *skb)
{
	struct tc_plugin_ctx_v4 *ctx = veer_lookup_plugin_ctx_v4_for_skb(skb);
	__u32 key = ctx ? (__u32)ctx->final_action & 7 : 7;
	__u64 *count = veer_bpf_map_lookup_elem(&full_chain_actions, &key);

	if (count)
		(*count)++;
	veer_continue_post_apply(skb);
	return TC_ACT_UNSPEC;
}

char __license[] SEC("license") = "GPL";
"#;

fn write_full_chain_plugin(plugins_root: &Path, forward_if: &str) -> bool {
    let dir = plugins_root.join("full_chain");
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = r#"{
  "api_version": "v1",
  "id": "full_chain",
  "name": "Full Chain",
  "version": "0.1.0",
  "kind": "pipeline",
  "stability": "lab",
  "control": {
    "main": "control.js",
    "permissions": ["ebpf.load", "hook.attach", "plugin.register"]
  }
}"#;
    std::fs::write(dir.join("plugin.json"), manifest).unwrap();
    let mut control = String::from(
        r#"plugin.capabilities(['tc']);
ebpf.loadObject({
  id: 'chain',
  path: 'full_chain.o',
  programs: [
    {id: 'tc_pre', section: 'tc/veer/pre_forward', type: 'tc'},
    {id: 'tc_looked_up', section: 'tc/veer/post_lookup', type: 'tc'},
    {id: 'tc_applied', section: 'tc/veer/post_apply', type: 'tc'}
  ]
});
"#,
    );
    let mut attach = |id: String, at: &str, priority: i32, program: &str| {
        control.push_str(&format!(
            "hooks.attach({{id: '{id}', engine: 'tc', attach: 'ingress', {at}, priority: {priority}, program: 'chain:{program}', mode: 'observe', interfaces: [{forward_if:?}]}});\n"
        ));
    };
    (0..7).for_each(|i| attach(format!("pre-{i}"), "stage: 'pre_forward'", 30 + i, "tc_pre"));
    (0..2).for_each(|i| attach(format!("found-{i}"), "stage: 'post_lookup'", 30 + i, "tc_looked_up"));
    (0..4).for_each(|i| attach(format!("applied-{i}"), "stage: 'post_apply'", 30 + i, "tc_applied"));
    std::fs::write(dir.join("control.js"), control).unwrap();
    std::fs::write(dir.join("full_chain.bpf.c"), FULL_CHAIN_SOURCE).unwrap();
    compile_bpf_object_from_source(&dir.join("full_chain.bpf.c"), &dir.join("full_chain.o"))
}

// With as many hooks as an interface may have, a packet that a listener
// passes on to its target's interface, and one of a connection that stays
// with its listener, still reach the last hook and get their action: a run
// of BPF programs has 33 tail calls, and past them the packet goes up the
// stack half handled: a connection then opens with its second SYN, a
// second later.
#[test]
#[ignore = "root: needs clang, the egress NAT topology and the wrapper's namespaces"]
fn root_policy_local_listener_fits_a_full_chain_of_hooks() {
    if !require_commands(&["ip", "tc"]) {
        return;
    }
    let topology = setup_egress_nat_integration_topology();
    seed_egress_nat_integration_neighbor(&topology);
    let wan2 = SecondUplink::add(&topology);
    let t = &topology;
    let plugins_root = TempDir::new();
    if !write_steer_plugin(&plugins_root.0, &t.child_host_if, false) || !write_full_chain_plugin(&plugins_root.0, &t.child_host_if) {
        return;
    }
    let cfg = pipeline_cfg(&plugins_root.0);
    let catalog = crate::plugin_runtime::load_plugin_catalog(Some(&cfg));
    for plugin in &catalog.plugins {
        assert!(plugin.error.is_empty(), "{}", plugin.error);
    }
    let rt = Tc::new(&cfg);
    let rule = egress_nat_rule(t);
    reconcile(&rt, &rule, vec![listener_target(2, &wan2.host_if), target(3, &t.uplink_host_if)], "a full chain");
    let state = rt.state_for("full_chain").unwrap_or_default();
    assert!(state.attachments.len() == 13 && state.error.is_empty(), "the chain's hooks: {state:?}");
    // Packets at the hooks after the rewrite by action (redirected, left to
    // the stack): each one passes all four.
    let seen = || {
        let loaded = rt.loaded();
        let counts = crate::plugin_ebpf_maps_linux::find_plugin_loaded_map(&loaded, "full_chain", "chain", "full_chain_actions").unwrap();
        [7u32, 0].map(|action| {
            let hooks = counts.lookup_per_cpu::<u32, u64>(&action).unwrap().iter().sum::<u64>();
            assert_eq!(hooks % 4, 0, "{hooks} hooks after the rewrite saw a packet with action {action}");
            hooks / 4
        })
    };
    let ports = [STEER_PORT_BASE, STEER_PORT_BASE + 1];
    let backends = ports.map(|port| backend_listen(t, port));
    ports.iter().for_each(|&port| steer(&rt, port, 2, 0, 0, 0));

    let open = |listener: &TcpListener, port: u16| {
        let started = Instant::now();
        let conn = Conn::open(t, listener, port);
        let took = started.elapsed();
        assert!(took < Duration::from_millis(900), "port {port}: the first SYN was lost, connected after {took:?}");
        conn
    };

    // Nobody listens: from the listener's program to the one that opens
    // NAT connections.
    let mut conn = open(&backends[0], ports[0]);
    assert_eq!(conn.seen.ip().to_string(), WAN2_HOST_ADDR);
    conn.echo(Duration::from_secs(3)).unwrap();
    let [redirected, _] = seen();
    assert!(redirected >= 3, "{redirected} packets left by the target's interface");
    // The listener takes one.
    let proxy = transparent_listener();
    let mut conn = open(&proxy, ports[1]);
    conn.echo(Duration::from_secs(3)).unwrap();
    // Its client's choice changes: from the program that opens NAT
    // connections to the listener's.
    steer(&rt, ports[1], 3, 0, 0, 0);
    let [_, before] = seen();
    conn.echo(Duration::from_secs(3)).unwrap_or_else(|err| panic!("after the choice changed: {err}"));
    let [_, after] = seen();
    assert!(after > before, "{before} packets for this host, then {after}");
}
