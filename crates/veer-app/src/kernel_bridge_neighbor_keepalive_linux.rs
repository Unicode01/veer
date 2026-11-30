//! Port of internal/app/kernel_bridge_neighbor_keepalive_linux.go.
//!
//! A bridge learns which port a guest is on from the frames the guest sends
//! through it, and forgets after its ageing time (300 s by default). The
//! kernel dataplane takes a guest's IPv4 traffic at the guest's bridge port,
//! before the bridge sees it, so a guest whose traffic all goes that way is
//! forgotten although it is busy, and whatever is then sent to it through
//! the bridge floods every port.
//!
//! The keepalive has the kernel confirm the stale neighbours of the bridges
//! the dataplane is attached to or below (NTF_USE, as `ip neigh change ...
//! use`): the kernel probes each, and the answer passes the bridge, which
//! learns the guest's port again.
//!
//! State: [`BridgeNeighborKeepalive`] locks itself (Go's own `mu`); the
//! runtime runs it outside its state lock.

use std::collections::BTreeSet;
use std::time::Duration;

use veer_gocompat::time::{GoDuration, GoTime};
use veer_sys::netlink::{self, neigh, Link, Neigh};
use veer_sys::nlretry;

use crate::gosync::Mutex;
use crate::kernel_runtime_linux::is_xdp_bridge_link;

pub const BRIDGE_NEIGHBOR_KEEPALIVE_MAX_EVERY: Duration = Duration::from_secs(60);
pub const BRIDGE_NEIGHBOR_KEEPALIVE_MIN_EVERY: Duration = Duration::from_secs(1);
/// Without an ageing time to read, assume the kernel default.
pub const BRIDGE_DEFAULT_AGEING_TIME: Duration = Duration::from_secs(300);
/// At most this many neighbours are touched per bridge and pass.
pub const BRIDGE_NEIGHBOR_KEEPALIVE_LIMIT: usize = 4096;

/// Go `bridgeNeighborKeepalive`: runs the keepalive for one runtime, at
/// most once per interval.
#[derive(Debug, Default)]
pub struct BridgeNeighborKeepalive {
    next: Mutex<GoTime>,
}

impl BridgeNeighborKeepalive {
    /// Go `maybeRun`: runs the keepalive for the bridges of
    /// `link_indexes` when it is due; `link_indexes` is only called then.
    pub fn maybe_run(&self, now: &GoTime, link_indexes: &dyn Fn() -> Vec<i64>) {
        let mut next = self.next.lock();
        if now.before(&next) {
            return;
        }
        let every = refresh_bridge_neighbors(&link_indexes());
        *next = now.add(GoDuration::from_std(every));
    }
}

/// Go `bridgeNeighborKeepaliveEvery`: a quarter of the ageing time, so a
/// probe (sent some seconds after the touch) and its answer land well
/// inside it, within [1 s, 60 s].
pub fn bridge_neighbor_keepalive_every(ageing: Duration) -> Duration {
    (ageing / 4).clamp(BRIDGE_NEIGHBOR_KEEPALIVE_MIN_EVERY, BRIDGE_NEIGHBOR_KEEPALIVE_MAX_EVERY)
}

/// Go `refreshBridgeNeighbors`: confirms the stale neighbours of every
/// bridge among `link_indexes` or their masters and returns when to run
/// again.
pub fn refresh_bridge_neighbors(link_indexes: &[i64]) -> Duration {
    let mut next = BRIDGE_NEIGHBOR_KEEPALIVE_MAX_EVERY;
    for bridge in bridges_of_links(link_indexes) {
        let ageing = bridge_ageing_time(&bridge.attrs().name);
        if ageing.is_zero() {
            continue;
        }
        next = next.min(bridge_neighbor_keepalive_every(ageing));
        for family in [netlink::FAMILY_V4, netlink::FAMILY_V6] {
            touch_stale_neighbors(bridge.attrs().index, family);
        }
    }
    next
}

/// Go `bridgesOfLinks`: the bridges among `link_indexes` and the bridges
/// they are ports of, each once.
pub fn bridges_of_links(link_indexes: &[i64]) -> Vec<Link> {
    let mut seen = BTreeSet::new();
    let mut bridges = Vec::new();
    let mut add = |link: Link| {
        if is_xdp_bridge_link(&link) && seen.insert(link.attrs().index) {
            bridges.push(link);
        }
    };
    for &index in link_indexes {
        if index <= 0 {
            continue;
        }
        let Ok(link) = netlink::link_by_index(index as i32) else { continue };
        if is_xdp_bridge_link(&link) {
            add(link);
            continue;
        }
        let master = link.attrs().master_index;
        if master > 0 {
            if let Ok(parent) = netlink::link_by_index(master) {
                add(parent);
            }
        }
    }
    bridges
}

/// Go `bridgeAgeingTime`: a bridge's FDB ageing time; zero means entries
/// never age.
pub fn bridge_ageing_time(name: &str) -> Duration {
    let path = std::path::Path::new("/sys/class/net").join(name).join("bridge").join("ageing_time");
    let Ok(raw) = std::fs::read_to_string(path) else { return BRIDGE_DEFAULT_AGEING_TIME };
    match raw.trim().parse::<i64>() {
        Ok(centiseconds) if centiseconds >= 0 => Duration::from_millis(centiseconds as u64 * 10),
        _ => BRIDGE_DEFAULT_AGEING_TIME,
    }
}

/// Go `touchStaleNeighbors`: asks the kernel to confirm the stale
/// neighbours of one interface and family.
pub fn touch_stale_neighbors(link_index: i32, family: i32) {
    let Ok(neighbors) = nlretry::neigh_list(link_index, family) else { return };
    let mut touched = 0;
    for neighbor in neighbors {
        if touched >= BRIDGE_NEIGHBOR_KEEPALIVE_LIMIT {
            return;
        }
        let has_mac = neighbor.hardware_addr.as_ref().is_some_and(|hw| !hw.is_empty());
        if neighbor.state & neigh::NUD_STALE == 0 || neighbor.ip.is_none() || !has_mac {
            continue;
        }
        let touch = Neigh {
            link_index,
            family,
            state: neighbor.state,
            flags: neigh::NTF_USE | (neighbor.flags & neigh::NTF_ROUTER),
            ip: neighbor.ip,
            hardware_addr: neighbor.hardware_addr.clone(),
            ..Default::default()
        };
        let _ = netlink::neigh_set(&touch);
        touched += 1;
    }
}

#[cfg(test)]
mod tests {
    //! kernel_bridge_neighbor_keepalive_linux_test.go; the bridge
    //! integration test (TestBridgeNeighborKeepaliveKeepsGuestsLearned, a
    //! root test over the egress NAT topology of group 4e's test support)
    //! runs on the test box inside the wrapper.
    use super::*;

    // TestBridgeNeighborKeepaliveEvery.
    #[test]
    fn bridge_neighbor_keepalive_every_follows_go() {
        for (ageing, want) in [(300, 60), (120, 30), (2, 1)] {
            assert_eq!(bridge_neighbor_keepalive_every(Duration::from_secs(ageing)), Duration::from_secs(want), "ageing {ageing}s");
        }
        assert_eq!(bridge_ageing_time("veer-no-such-bridge"), BRIDGE_DEFAULT_AGEING_TIME);
    }

    // TestBridgeNeighborKeepaliveKeepsGuestsLearned: a guest that sends
    // nothing through its bridge is forgotten after the bridge's ageing
    // time. Given only a stale neighbour entry of the host for it, the
    // keepalive has it answer probes through the bridge, which learns it
    // again and keeps it. The keepalive is given the guest's port, as the
    // dataplane is attached there, and finds the bridge itself.
    #[test]
    #[ignore = "root: needs the egress NAT topology, bridge and ping, and the wrapper's namespaces"]
    fn root_bridge_neighbor_keepalive_keeps_guests_learned() {
        use std::process::Command;

        use crate::core_dataplane_test_support::*;
        use crate::dataplane_perf_test_support::*;

        for command in ["ip", "bridge", "ping"] {
            if veer_sys::cmdexec::look_path(command).is_none() {
                eprintln!("skipped: {command} command is required");
                return;
            }
        }
        let topology = setup_egress_nat_integration_topology();
        let ageing = Duration::from_secs(6);
        must_run_dataplane_perf_cmd(&["ip", "link", "set", &topology.bridge_if, "type", "bridge", "ageing_time", "600"]);
        // The guest must send nothing on its own, or it would refresh the
        // bridge without the keepalive: no ARP probes of the host, and no
        // IPv6, whose router solicitations go out every few seconds while no
        // router answers.
        let bridge_mac = must_read_host_interface_mac(&topology.bridge_if);
        must_run_dataplane_perf_cmd(&[
            "ip", "netns", "exec", &topology.client_ns, "ip", "neigh", "replace", EGRESS_NAT_BRIDGE_ADDR, "lladdr", &bridge_mac, "dev", &topology.client_ns_if, "nud", "permanent",
        ]);
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &topology.client_ns, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1"]);
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &topology.client_ns, "sysctl", "-qw", &format!("net.ipv6.conf.{}.disable_ipv6=1", topology.client_ns_if)]);
        let client_mac = must_read_dataplane_perf_netns_mac(&topology.client_ns, &topology.client_ns_if).to_lowercase();
        let port = netlink::link_by_name(&topology.child_host_if).unwrap_or_else(|err| panic!("read port {}: {err:#}", topology.child_host_if)).attrs().index as i64;
        let learned = || -> bool {
            let output = Command::new("bridge").args(["fdb", "show", "br", &topology.bridge_if]).output().expect("bridge fdb show");
            assert!(output.status.success(), "bridge fdb show: {}: {}", output.status, String::from_utf8_lossy(&output.stderr));
            String::from_utf8_lossy(&output.stdout).lines().any(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                // An entry past its ageing time is listed as stale until the
                // bridge collects it.
                fields.len() >= 3
                    && fields[0].to_lowercase() == client_mac
                    && fields[1] == "dev"
                    && fields[2] == topology.child_host_if
                    && !line.contains("permanent")
                    && !line.contains("stale")
            })
        };

        // Without the keepalive: learned from a ping, then forgotten. The
        // host's neighbour entry goes too, so that the host does not probe
        // the guest on its own either.
        must_run_dataplane_perf_cmd(&["ping", "-c", "1", "-W", "2", EGRESS_NAT_CLIENT_ADDR]);
        assert!(learned(), "bridge did not learn the guest {client_mac} from a ping");
        must_run_dataplane_perf_cmd(&["ip", "neigh", "del", EGRESS_NAT_CLIENT_ADDR, "dev", &topology.bridge_if]);
        std::thread::sleep(ageing + Duration::from_secs(3));
        assert!(!learned(), "guest {client_mac} still learned after the ageing time without traffic; the test cannot tell the keepalive apart");

        // With it, from a stale neighbour entry alone, as the host keeps for
        // a guest the dataplane serves. Quick neighbour state changes make
        // the probes come within the short ageing time; the sysctls go with
        // the test bridge.
        must_run_dataplane_perf_cmd(&["sysctl", "-qw", &format!("net.ipv4.neigh.{}.delay_first_probe_time=1", topology.bridge_if)]);
        must_run_dataplane_perf_cmd(&["sysctl", "-qw", &format!("net.ipv4.neigh.{}.base_reachable_time_ms=1000", topology.bridge_if)]);
        must_run_dataplane_perf_cmd(&["ip", "neigh", "replace", EGRESS_NAT_CLIENT_ADDR, "lladdr", &client_mac, "dev", &topology.bridge_if, "nud", "stale"]);
        let deadline = std::time::Instant::now() + 3 * ageing;
        while std::time::Instant::now() < deadline {
            refresh_bridge_neighbors(&[port]);
            std::thread::sleep(Duration::from_secs(1));
        }
        assert!(learned(), "guest {client_mac} not learned by the bridge despite the keepalive");
    }

    #[test]
    fn keepalive_runs_only_when_due() {
        let keepalive = BridgeNeighborKeepalive::default();
        let calls = std::cell::Cell::new(0);
        let start = GoTime::unix(1000, 0);
        keepalive.maybe_run(&start, &|| {
            calls.set(calls.get() + 1);
            Vec::new()
        });
        keepalive.maybe_run(&start.add(GoDuration::from_secs(59)), &|| {
            calls.set(calls.get() + 1);
            Vec::new()
        });
        assert_eq!(calls.get(), 1);
        keepalive.maybe_run(&start.add(GoDuration::from_secs(60)), &|| {
            calls.set(calls.get() + 1);
            Vec::new()
        });
        assert_eq!(calls.get(), 2);
    }
}
