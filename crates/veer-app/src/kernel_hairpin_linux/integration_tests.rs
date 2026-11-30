//! kernel_hairpin_integration_linux_test.go: a guest behind egress NAT
//! reaches a port forward to another guest on the same bridge through the
//! host's public address. `#[ignore]`d root test: run it on the test box
//! inside the wrapper of docs/riir/CONVENTIONS.md section 6.
//!
//! The test depends on the bridge keeping its MAC when the second guest's
//! port joins it: on a host udev gives a new bridge a fixed address
//! (MACAddressPolicy=persistent, addr_assign_type 3), but udev does not see
//! the links of the wrapper's private namespace, so there the bridge takes
//! its lowest port's MAC and changes it whenever the new port's is lower;
//! the guest, whose neighbour entry for the gateway is permanent, then sends
//! to the old address, the host answers with a reset, and Go's original
//! fails the same way (docs/riir/phase4.md section 8).

use crate::core_dataplane_test_support::*;
use crate::dataplane::RULE_ENGINE_KERNEL;
use crate::dataplane_perf_test_support::*;
use crate::egress_nat::{build_egress_nat_synthetic_rule, EGRESS_NAT_TYPE_SYMMETRIC};
use crate::kernel_runtime::KernelRuleRuntime;
use crate::model::{Config, EgressNAT, Rule};

/// Go `hairpinIntegrationServerAddr` and the ports.
const HAIRPIN_INTEGRATION_SERVER_ADDR: &str = "198.18.0.3";
const HAIRPIN_INTEGRATION_FRONT_PORT: i64 = 18080;
const HAIRPIN_INTEGRATION_SERVER_PORT: i64 = 19000;

/// The second guest of Go `setupHairpinIntegrationServer`, removed when
/// dropped.
struct HairpinIntegrationServer {
    server_ns: String,
    host_if: String,
}

impl HairpinIntegrationServer {
    fn cleanup(&self) {
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.host_if]);
        run_dataplane_perf_cmd(&["ip", "netns", "del", &self.server_ns]);
    }
}

impl Drop for HairpinIntegrationServer {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Go `setupHairpinIntegrationServer`: a second guest on the egress NAT
/// topology's bridge, in its own namespace: the backend of a port forward
/// on the uplink address that the first guest reaches by hairpin.
fn setup_hairpin_integration_server(t: &EgressNATIntegrationTopology) -> HairpinIntegrationServer {
    let suffix = (std::process::id() % 100000).to_string();
    let server = HairpinIntegrationServer { server_ns: format!("fwhs{suffix}"), host_if: truncate_if_name(format!("fwhh{suffix}")) };
    let ns_if = truncate_if_name(format!("fwhn{suffix}"));
    server.cleanup();
    let ns = server.server_ns.as_str();
    must_run_dataplane_perf_cmd(&["ip", "netns", "add", ns]);
    must_run_dataplane_perf_cmd(&["ip", "link", "add", &server.host_if, "type", "veth", "peer", "name", &ns_if]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &server.host_if, "master", &t.bridge_if]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &server.host_if, "up"]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &ns_if, "netns", ns]);
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"]);
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "addr", "add", &format!("{HAIRPIN_INTEGRATION_SERVER_ADDR}/24"), "dev", &ns_if]);
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "link", "set", &ns_if, "up"]);
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "route", "replace", "default", "via", EGRESS_NAT_BRIDGE_ADDR, "dev", &ns_if]);
    server
}

/// Go `runHairpinIntegrationProbe`: a TCP client in `client_ns` connects to
/// `target`; the source address the server in `server_ns` saw.
fn run_hairpin_integration_probe(client_ns: &str, server_ns: &str, target: &str) -> String {
    let listen = format!("{HAIRPIN_INTEGRATION_SERVER_ADDR}:{HAIRPIN_INTEGRATION_SERVER_PORT}");
    let server = start_egress_nat_backend_helper_in_namespace(server_ns, "tcp", &listen, ObservedFormat::Host, 0);
    let client_target = target.to_string();
    if let Err(err) = in_named_netns(client_ns, move || run_egress_nat_client_helper("tcp", &client_target, None, 0)) {
        panic!("client in {client_ns} to {target} failed: {err}\nserver logs:\n{}", server.logs());
    }
    server.wait()
}

// TestKernelTCHairpinReachesForwardFromGuest is the managed network case: a
// guest behind egress NAT connects to the host's public address on a port
// the host forwards to another guest on the same bridge. Without hairpin
// the host itself answers with a reset. With it the connection reaches the
// backend from the bridge's address, for transparent and non-transparent
// forwards alike, while clients outside keep seeing what the forward
// promises.
#[test]
#[ignore = "root: needs the egress NAT topology and the wrapper's namespaces"]
fn root_kernel_tc_hairpin_reaches_forward_from_guest() {
    if veer_sys::cmdexec::look_path("ip").is_none() {
        eprintln!("skipped: ip command is required");
        return;
    }
    for transparent in [true, false] {
        eprintln!("=== {}", if transparent { "transparent" } else { "fullnat" });
        let topology = setup_egress_nat_integration_topology();
        seed_egress_nat_integration_neighbor(&topology);
        // The egress NAT rule covers the guest's bridge port only, as a
        // per-guest rule does. A host has no neighbour entries on bridge
        // ports: replies to the guest must go out by the bridge.
        must_run_dataplane_perf_cmd(&["ip", "neigh", "del", EGRESS_NAT_CLIENT_ADDR, "dev", &topology.child_host_if]);
        let server = setup_hairpin_integration_server(&topology);

        let rt = Tc::new(&Config::default());
        let egress = build_egress_nat_synthetic_rule(
            &EgressNAT {
                id: 1,
                parent_interface: topology.bridge_if.clone(),
                out_interface: topology.uplink_host_if.clone(),
                out_source_ip: EGRESS_NAT_UPLINK_ADDR.into(),
                protocol: "tcp".into(),
                nat_type: EGRESS_NAT_TYPE_SYMMETRIC.into(),
                enabled: true,
                ..Default::default()
            },
            &topology.child_host_if,
            1,
            "tcp",
        );
        let forward = Rule {
            id: 2,
            in_interface: topology.uplink_host_if.clone(),
            in_ip: EGRESS_NAT_UPLINK_ADDR.into(),
            in_port: HAIRPIN_INTEGRATION_FRONT_PORT,
            out_interface: topology.bridge_if.clone(),
            out_ip: HAIRPIN_INTEGRATION_SERVER_ADDR.into(),
            out_port: HAIRPIN_INTEGRATION_SERVER_PORT,
            protocol: "tcp".into(),
            transparent,
            enabled: true,
            engine_preference: RULE_ENGINE_KERNEL.into(),
            ..Default::default()
        };
        let rules = [egress, forward];
        let results = rt.reconcile(&rules).unwrap_or_else(|err| panic!("Reconcile() error = {err:#}"));
        for rule in &rules {
            let result = results.get(&rule.id).cloned().unwrap_or_default();
            assert!(result.running && result.error.is_empty(), "rule {} result = {result:?}, want running", rule.id);
        }

        let target = format!("{EGRESS_NAT_UPLINK_ADDR}:{HAIRPIN_INTEGRATION_FRONT_PORT}");
        let got = run_hairpin_integration_probe(&topology.client_ns, &server.server_ns, &target);
        assert_eq!(got, EGRESS_NAT_BRIDGE_ADDR, "hairpin connection reached the backend from {got}, want the bridge address");

        let want_outside = if transparent { EGRESS_NAT_BACKEND_ADDR } else { EGRESS_NAT_BRIDGE_ADDR };
        let got = run_hairpin_integration_probe(&topology.backend_ns, &server.server_ns, &target);
        assert_eq!(got, want_outside, "outside connection reached the backend from {got}");

        // A second hairpin connection after the first one closed.
        let got = run_hairpin_integration_probe(&topology.client_ns, &server.server_ns, &target);
        assert_eq!(got, EGRESS_NAT_BRIDGE_ADDR, "second hairpin connection reached the backend from {got}");
    }
}
