//! Port of internal/netservice/ipv6_runtime_test.go.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::anyhow;

use crate::ipv6_runtime::*;
use crate::types::*;

#[derive(Default)]
struct Calls {
    forwarding_calls: usize,
    forwarding_interfaces: Vec<String>,
    accept_ra_interfaces: Vec<String>,
    proxy_ndp_interfaces: Vec<String>,
    ensure_routes: Vec<IPv6RouteSpec>,
    delete_routes: Vec<IPv6RouteSpec>,
    ensure_addresses: Vec<IPv6AddressSpec>,
    delete_addresses: Vec<IPv6AddressSpec>,
    ensure_reject_routes: Vec<IPv6RejectRouteSpec>,
    delete_reject_routes: Vec<IPv6RejectRouteSpec>,
    ensure_proxies: Vec<IPv6ProxySpec>,
    delete_proxies: Vec<IPv6ProxySpec>,
    ensure_ras: Vec<RAConfig>,
    delete_ras: Vec<String>,
    ensure_dhcpv6: Vec<DHCPv6Config>,
    delete_dhcpv6: Vec<String>,
}

/// Go `fakeIPv6RuntimeOps` and `fakeGoneIPv6RuntimeOps` in one: `gone` set
/// makes it a prober.
#[derive(Default)]
struct FakeOps {
    calls: Mutex<Calls>,
    accept_ra_errors: HashMap<String, String>,
    ensure_ra_errors: HashMap<String, String>,
    counters: HashMap<String, IPv6RuntimeCounter>,
    delete_err: Mutex<Option<String>>,
    gone: Option<Mutex<HashMap<String, bool>>>,
    route_errs: HashMap<String, String>,
    /// A target is gone once its route failed: it disappeared between the
    /// first check and the route.
    gone_on_route_err: bool,
}

impl FakeOps {
    fn calls(&self) -> MutexGuard<'_, Calls> {
        self.calls.lock().unwrap()
    }
    fn reset(&self) {
        *self.calls() = Calls::default();
    }
    fn delete_result(&self) -> anyhow::Result<()> {
        match &*self.delete_err.lock().unwrap() {
            Some(err) => Err(anyhow!("{err}")),
            None => Ok(()),
        }
    }
    fn set_gone(&self, name: &str, gone: bool) {
        self.gone.as_ref().unwrap().lock().unwrap().insert(name.into(), gone);
    }
}

fn err_of(map: &HashMap<String, String>, key: &str) -> anyhow::Result<()> {
    match map.get(key) {
        Some(err) => Err(anyhow!("{err}")),
        None => Ok(()),
    }
}

impl IPv6AssignmentNetOps for FakeOps {
    fn ensure_ipv6_forwarding_enabled(&self) -> anyhow::Result<()> {
        self.calls().forwarding_calls += 1;
        Ok(())
    }
    fn ensure_ipv6_forwarding_enabled_on_interface(&self, name: &str) -> anyhow::Result<()> {
        self.calls().forwarding_interfaces.push(name.into());
        Ok(())
    }
    fn ensure_ipv6_accept_ra_enabled(&self, name: &str) -> anyhow::Result<()> {
        self.calls().accept_ra_interfaces.push(name.into());
        err_of(&self.accept_ra_errors, name)
    }
    fn ensure_ipv6_proxy_ndp_enabled(&self, name: &str) -> anyhow::Result<()> {
        self.calls().proxy_ndp_interfaces.push(name.into());
        Ok(())
    }
    fn ensure_ipv6_route(&self, spec: &IPv6RouteSpec) -> anyhow::Result<()> {
        self.calls().ensure_routes.push(spec.clone());
        let result = err_of(&self.route_errs, &spec.target_interface);
        if result.is_err() && self.gone_on_route_err {
            self.set_gone(&spec.target_interface, true);
        }
        result
    }
    fn delete_ipv6_route(&self, spec: &IPv6RouteSpec) -> anyhow::Result<()> {
        self.calls().delete_routes.push(spec.clone());
        self.delete_result()
    }
    fn ensure_ipv6_address(&self, spec: &IPv6AddressSpec) -> anyhow::Result<()> {
        self.calls().ensure_addresses.push(spec.clone());
        Ok(())
    }
    fn delete_ipv6_address(&self, spec: &IPv6AddressSpec) -> anyhow::Result<()> {
        self.calls().delete_addresses.push(spec.clone());
        self.delete_result()
    }
    fn ensure_ipv6_reject_route(&self, spec: &IPv6RejectRouteSpec) -> anyhow::Result<()> {
        self.calls().ensure_reject_routes.push(spec.clone());
        Ok(())
    }
    fn delete_ipv6_reject_route(&self, spec: &IPv6RejectRouteSpec) -> anyhow::Result<()> {
        self.calls().delete_reject_routes.push(spec.clone());
        self.delete_result()
    }
    fn ensure_ipv6_proxy(&self, spec: &IPv6ProxySpec) -> anyhow::Result<()> {
        self.calls().ensure_proxies.push(spec.clone());
        Ok(())
    }
    fn delete_ipv6_proxy(&self, spec: &IPv6ProxySpec) -> anyhow::Result<()> {
        self.calls().delete_proxies.push(spec.clone());
        self.delete_result()
    }
    fn ensure_ipv6_ra(&self, config: &RAConfig) -> anyhow::Result<()> {
        self.calls().ensure_ras.push(config.clone());
        err_of(&self.ensure_ra_errors, &config.target_interface)
    }
    fn delete_ipv6_ra(&self, name: &str) -> anyhow::Result<()> {
        self.calls().delete_ras.push(name.into());
        self.delete_result()
    }
    fn ensure_ipv6_dhcpv6(&self, config: &DHCPv6Config) -> anyhow::Result<()> {
        self.calls().ensure_dhcpv6.push(config.clone());
        Ok(())
    }
    fn delete_ipv6_dhcpv6(&self, name: &str) -> anyhow::Result<()> {
        self.calls().delete_dhcpv6.push(name.into());
        self.delete_result()
    }
    fn snapshot_ipv6_assignment_counters(&self) -> HashMap<String, IPv6RuntimeCounter> {
        if self.gone.is_some() {
            // The gone variant reports lan1's services as running.
            let running = IPv6RuntimeCounter { ra_status: "running".into(), dhcpv6_status: "running".into(), ..Default::default() };
            return HashMap::from([("lan1".to_string(), running)]);
        }
        self.counters.clone()
    }
    fn ipv6_interface_gone(&self, name: &str) -> Option<bool> {
        Some(self.gone.as_ref()?.lock().unwrap().get(name).copied().unwrap_or(false))
    }
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn sorted(items: &[String]) -> Vec<String> {
    let mut items = items.to_vec();
    items.sort();
    items
}

fn plans() -> Vec<IPv6AssignmentPlan> {
    vec![
        IPv6AssignmentPlan {
            id: 1,
            parent_interface: "wan0".into(),
            target_interface: "lan0".into(),
            parent_prefix: "2001:db8::/64".into(),
            assigned_prefix: "2001:db8::10/128".into(),
            assigned_address: "2001:db8::10".into(),
            proxy_address: "2001:db8::10".into(),
            gateway_cidr: "2001:db8::1/64".into(),
            reject_prefix: "2001:db8::/65".into(),
            dns_servers: strings(&["2001:4860:4860::8888", "2001:4860:4860::8888"]),
            needs_forwarding: true,
            needs_proxy_ndp: true,
            is_single_address: true,
            ..Default::default()
        },
        IPv6AssignmentPlan {
            id: 2,
            parent_interface: "wan0".into(),
            target_interface: "lan0".into(),
            parent_prefix: "2001:db8::/48".into(),
            assigned_prefix: "2001:db8:0:1::/64".into(),
            dns_servers: strings(&["2001:4860:4860::8844"]),
            needs_forwarding: true,
            needs_ra: true,
            ..Default::default()
        },
    ]
}

fn plans_with_live_target() -> Vec<IPv6AssignmentPlan> {
    let mut out = plans();
    out.push(IPv6AssignmentPlan {
        id: 3,
        parent_interface: "wan1".into(),
        target_interface: "lan1".into(),
        parent_prefix: "2001:db8:2::/64".into(),
        assigned_prefix: "2001:db8:2::20/128".into(),
        assigned_address: "2001:db8:2::20".into(),
        proxy_address: "2001:db8:2::20".into(),
        needs_forwarding: true,
        needs_proxy_ndp: true,
        is_single_address: true,
        ..Default::default()
    });
    out
}

fn runtime(ops: &Arc<FakeOps>) -> IPv6AssignmentRuntime {
    IPv6AssignmentRuntime::new(ops.clone())
}

fn gone_ops() -> FakeOps {
    FakeOps { gone: Some(Mutex::new(HashMap::new())), ..Default::default() }
}

fn assert_delete_counts(ops: &FakeOps, want: [usize; 6]) {
    let c = ops.calls();
    let got = [c.delete_routes.len(), c.delete_addresses.len(), c.delete_reject_routes.len(), c.delete_proxies.len(), c.delete_ras.len(), c.delete_dhcpv6.len()];
    assert_eq!(got, want, "delete calls routes/addresses/rejects/proxies/ra/dhcpv6");
}

#[test]
fn reconcile_and_remove_state() {
    let ops = Arc::new(FakeOps::default());
    let rt = runtime(&ops);
    rt.reconcile(&plans(), &[]).unwrap();
    {
        let c = ops.calls();
        assert_eq!(c.forwarding_calls, 1);
        assert_eq!(sorted(&c.forwarding_interfaces), ["lan0", "wan0"]);
        assert_eq!((c.accept_ra_interfaces.clone(), c.proxy_ndp_interfaces.clone()), (strings(&["wan0"]), strings(&["wan0"])));
        assert_eq!(
            (c.ensure_routes.len(), c.ensure_addresses.len(), c.ensure_reject_routes.len(), c.ensure_proxies.len()),
            (2, 1, 1, 1)
        );
        assert_eq!(c.ensure_ras.len(), 1, "one merged RA config");
        let ra = &c.ensure_ras[0];
        assert!(ra.managed);
        assert_eq!(ra.prefixes, ["2001:db8:0:1::/64"]);
        assert_eq!(ra.routes, ["2001:db8::/64"]);
        // Deduplicated, in the order the plans give them.
        assert_eq!(ra.dns_servers, ["2001:4860:4860::8888", "2001:4860:4860::8844"]);
        assert_eq!(c.ensure_dhcpv6.len(), 1);
        assert_eq!(c.ensure_dhcpv6[0].addresses, ["2001:db8::10"]);
    }
    rt.reconcile(&[], &[]).unwrap();
    assert_delete_counts(&ops, [2, 1, 1, 1, 1, 1]);
    assert_eq!(ops.calls().delete_ras, ["lan0"]);
    assert_eq!(ops.calls().delete_dhcpv6, ["lan0"]);
}

#[test]
fn retries_failed_deletes() {
    let ops = Arc::new(FakeOps::default());
    let rt = runtime(&ops);
    rt.reconcile(&plans(), &[]).unwrap();
    *ops.delete_err.lock().unwrap() = Some("temporary delete failure".into());
    let err = rt.reconcile(&[], &[]).unwrap_err();
    assert!(format!("{err:#}").contains("temporary delete failure"), "{err:#}");
    assert_delete_counts(&ops, [2, 1, 1, 1, 1, 1]);
    *ops.delete_err.lock().unwrap() = None;
    rt.reconcile(&[], &[]).unwrap();
    assert_delete_counts(&ops, [4, 2, 2, 2, 2, 2]);
    rt.reconcile(&[], &[]).unwrap();
    assert_delete_counts(&ops, [4, 2, 2, 2, 2, 2]);
}

#[test]
fn applies_synthetic_negative_id() {
    let running = IPv6RuntimeCounter { ra_status: "running".into(), ..Default::default() };
    let ops = Arc::new(FakeOps { counters: HashMap::from([("lan0".to_string(), running)]), ..Default::default() });
    let rt = runtime(&ops);
    let synthetic: i64 = -42;
    let plan = IPv6AssignmentPlan {
        id: synthetic,
        parent_interface: "wan0".into(),
        target_interface: "lan0".into(),
        parent_prefix: "2001:db8::/48".into(),
        assigned_prefix: "2001:db8:0:1::/64".into(),
        needs_forwarding: true,
        needs_ra: true,
        ..Default::default()
    };
    rt.reconcile(&[plan], &[]).unwrap();
    assert_eq!(ops.calls().ensure_routes.len(), 1);
    assert_eq!(ops.calls().ensure_routes[0].prefix, "2001:db8:0:1::/64");
    assert_eq!(ops.calls().ensure_ras.len(), 1);
    assert_eq!(rt.snapshot_stats()[&synthetic].runtime_status, "running");
}

#[test]
fn scopes_errors_and_stats() {
    let counters = HashMap::from([
        (
            "lan0".to_string(),
            IPv6RuntimeCounter {
                ra_advertisement_count: 7,
                dhcpv6_reply_count: 3,
                ra_status: "running".into(),
                dhcpv6_status: "draining".into(),
                dhcpv6_status_detail: "stopping".into(),
                ..Default::default()
            },
        ),
        ("lan1".to_string(), IPv6RuntimeCounter { ra_advertisement_count: 2, ra_status: "running".into(), ..Default::default() }),
    ]);
    let ops = Arc::new(FakeOps {
        accept_ra_errors: HashMap::from([("wan0".to_string(), "accept_ra failed".to_string())]),
        ensure_ra_errors: HashMap::from([("lan0".to_string(), "ra failed".to_string())]),
        counters,
        ..Default::default()
    });
    let mut all = plans();
    all.push(IPv6AssignmentPlan {
        id: 3,
        parent_interface: "wan1".into(),
        target_interface: "lan1".into(),
        parent_prefix: "2001:db8:2::/48".into(),
        assigned_prefix: "2001:db8:2:1::/64".into(),
        needs_forwarding: true,
        needs_ra: true,
        ..Default::default()
    });
    let rt = runtime(&ops);
    let issue = IPv6AssignmentPlanIssue { id: 4, summary: "assignment #4 invalid".into(), detail: "invalid plan".into() };
    let err = format!("{:#}", rt.reconcile(&all, &[issue]).unwrap_err());
    for want in ["accept_ra failed", "advertise ipv6 on lan0", "assignment #4 invalid"] {
        assert!(err.contains(want), "{err}");
    }
    let stats = rt.snapshot_stats();
    let s1 = &stats[&1];
    assert_eq!((s1.runtime_status.as_str(), s1.ra_advertisement_count, s1.dhcpv6_reply_count), ("error", 7, 3));
    assert!(s1.runtime_detail.contains("accept_ra failed") && s1.runtime_detail.contains("ra failed"), "{}", s1.runtime_detail);
    let s3 = &stats[&3];
    assert_eq!((s3.runtime_status.as_str(), s3.ra_advertisement_count), ("running", 2));
    assert!(!s3.runtime_detail.contains("lan0"), "{}", s3.runtime_detail);
    assert_eq!((stats[&4].runtime_status.as_str(), stats[&4].runtime_detail.as_str()), ("error", "invalid plan"));
}

#[test]
fn reports_unready_and_route_only_states() {
    let ops = Arc::new(FakeOps::default());
    let rt = runtime(&ops);
    let plans = [
        IPv6AssignmentPlan { id: 1, target_interface: "lan0".into(), assigned_prefix: "2001:db8::/64".into(), needs_ra: true, ..Default::default() },
        IPv6AssignmentPlan { id: 2, target_interface: "lan1".into(), assigned_prefix: "2001:db8:1::/64".into(), ..Default::default() },
    ];
    rt.reconcile(&plans, &[]).unwrap();
    let stats = rt.snapshot_stats();
    assert_eq!(stats[&1].runtime_status, "draining", "unready advertiser");
    assert_eq!((stats[&2].runtime_status.as_str(), stats[&2].runtime_detail.as_str()), ("running", "route/proxy only"));
}

#[test]
fn close_honors_preserve() {
    let preserved_ops = Arc::new(FakeOps::default());
    let preserved = runtime(&preserved_ops);
    preserved.reconcile(&plans(), &[]).unwrap();
    preserved.close(true).unwrap();
    assert_delete_counts(&preserved_ops, [0; 6]);
    assert!(preserved.snapshot_stats().is_empty(), "preserved runtime kept its bookkeeping");

    let cleanup_ops = Arc::new(FakeOps::default());
    let cleanup = runtime(&cleanup_ops);
    cleanup.reconcile(&plans(), &[]).unwrap();
    cleanup.close(false).unwrap();
    let c = cleanup_ops.calls();
    assert_eq!((c.delete_routes.len(), c.delete_proxies.len(), c.delete_ras.len(), c.delete_dhcpv6.len()), (2, 1, 1, 1));
}

#[test]
fn leaves_assignments_of_gone_target_dormant() {
    let ops = Arc::new(gone_ops());
    let rt = runtime(&ops);
    rt.reconcile(&plans_with_live_target(), &[]).unwrap();

    ops.set_gone("lan0", true);
    ops.reset();
    rt.reconcile(&plans_with_live_target(), &[]).expect("the planned assignments on a gone target wait");
    {
        let c = ops.calls();
        assert!(c.ensure_routes.iter().all(|r| r.target_interface != "lan0"), "route re-added on a gone target");
        assert_eq!(sorted(&c.forwarding_interfaces), ["lan1", "wan1"]);
        assert_eq!(c.delete_ras, ["lan0"]);
        assert_eq!(c.delete_dhcpv6, ["lan0"]);
        assert_eq!(c.ensure_proxies.len(), 1);
        assert_eq!(c.ensure_proxies[0].address, "2001:db8:2::20");
    }
    // What the dormant assignments had is removed as for assignments that
    // went away.
    assert_delete_counts(&ops, [2, 1, 1, 1, 1, 1]);
    let stats = rt.snapshot_stats();
    for id in [1, 2] {
        assert_eq!(stats[&id].runtime_status, "draining", "{:?}", stats[&id]);
        assert!(stats[&id].runtime_detail.contains("target interface lan0 is gone"), "{:?}", stats[&id]);
    }
    assert_eq!(stats[&3].runtime_status, "running");

    // The next reconcile has nothing left to remove.
    ops.reset();
    rt.reconcile(&plans_with_live_target(), &[]).unwrap();
    assert_delete_counts(&ops, [0; 6]);
}

#[test]
fn target_gone_during_reconcile_does_not_fail() {
    let ops = Arc::new(FakeOps {
        route_errs: HashMap::from([("lan0".to_string(), "Link not found".to_string())]),
        gone_on_route_err: true,
        ..gone_ops()
    });
    let rt = runtime(&ops);
    rt.reconcile(&plans_with_live_target(), &[]).expect("a target that vanished mid-reconcile waits");
    let stats = rt.snapshot_stats();
    assert_eq!((stats[&1].runtime_status.as_str(), stats[&3].runtime_status.as_str()), ("draining", "running"));
}

#[test]
fn reports_route_failure_on_present_target() {
    let ops = Arc::new(FakeOps { route_errs: HashMap::from([("lan1".to_string(), "route rejected".to_string())]), ..gone_ops() });
    let rt = runtime(&ops);
    let err = format!("{:#}", rt.reconcile(&plans_with_live_target(), &[]).unwrap_err());
    assert!(err.contains("assignment #3 route 2001:db8:2::20/128 via lan1: route rejected"), "{err}");
    assert_eq!(rt.snapshot_stats()[&3].runtime_status, "error");
}

#[test]
fn reports_and_revives_returned_dormant_targets() {
    let ops = Arc::new(gone_ops());
    ops.set_gone("lan0", true);
    let rt = runtime(&ops);
    rt.reconcile(&plans_with_live_target(), &[]).unwrap();
    assert_eq!(rt.dormant_targets(), ["lan0"]);
    assert!(rt.returned_dormant_targets().is_empty());

    // The guest restarted: its tap is back under the same name.
    ops.set_gone("lan0", false);
    assert_eq!(rt.returned_dormant_targets(), ["lan0"]);
    ops.reset();
    rt.reconcile(&plans_with_live_target(), &[]).unwrap();
    let c = ops.calls();
    assert_eq!(c.ensure_routes.iter().filter(|r| r.target_interface == "lan0").count(), 2);
    assert_eq!(c.ensure_proxies.len(), 2);
    drop(c);
    assert!(rt.dormant_targets().is_empty());
}

#[test]
fn carries_delegation_lifetimes_to_the_ra() {
    let preferred: SystemTime = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let valid = preferred + Duration::from_secs(3600);
    let ops = Arc::new(FakeOps::default());
    let rt = runtime(&ops);
    let plans = [
        IPv6AssignmentPlan {
            id: 1,
            parent_interface: "wan0".into(),
            target_interface: "lan0".into(),
            parent_prefix: "2001:db8::/56".into(),
            assigned_prefix: "2001:db8:0:1::/64".into(),
            dns_servers: strings(&["2001:db8::53"]),
            needs_forwarding: true,
            needs_ra: true,
            prefix_preferred_until: Some(preferred),
            prefix_valid_until: Some(valid),
            ..Default::default()
        },
        IPv6AssignmentPlan {
            id: 2,
            parent_interface: "wan0".into(),
            target_interface: "lan0".into(),
            parent_prefix: "2001:db8:1::/48".into(),
            assigned_prefix: "2001:db8:1:1::/64".into(),
            needs_forwarding: true,
            needs_ra: true,
            ..Default::default()
        },
    ];
    rt.reconcile(&plans, &[]).unwrap();
    let c = ops.calls();
    assert_eq!(c.ensure_ras.len(), 1);
    let ra = &c.ensure_ras[0];
    assert_eq!(ra.dns_servers, ["2001:db8::53"]);
    assert_eq!(ra.prefix_lifetimes.len(), 1);
    assert_eq!(
        ra.prefix_lifetimes["2001:db8:0:1::/64"],
        RAPrefixLifetime { preferred_until: Some(preferred), valid_until: Some(valid) }
    );
}
