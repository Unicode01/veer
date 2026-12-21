//! Port of procmgr_managed_network_reload_test.go and
//! managed_network_runtime_pm_test.go.
//!
//! The tests with a kernel runtime use the stub incremental kernel runtime
//! of procmgr_kernel_retry_partial's tests (Go shares it within the
//! package); the ones that seed the state with procmgr.go's
//! redistributeWorkers are at the end of this file.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;
use crate::db::test_support::open_test_db;
use crate::db::{db_add_ipv6_assignment, db_add_managed_network};
use crate::egress_nat::{egress_nat_test_hook_guard, set_load_interface_infos_for_egress_nat_tests};
use crate::gosync::Mutex;
use crate::ipv6_assignment_runtime::{Ipv6AssignmentRuntime, Ipv6AssignmentRuntimeStats};
use crate::kernel_runtime::KERNEL_ENGINE_TC;
use crate::managed_network_runtime::{ManagedNetworkRuntime, ManagedNetworkRuntimePreview, ManagedNetworkRuntimeStatus, MANAGED_NETWORK_BRIDGE_MODE_CREATE};
use crate::managed_network_support::{managed_network_test_hook_guard, set_managed_network_test_hooks, ManagedNetworkRepairResult, ManagedNetworkTestHooks};
use crate::model::Config;
use crate::procmgr_kernel_retry_partial::tests::{StubIncrementalKernelRuntime, StubRuntimeError};

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| s.to_string()).collect()
}

fn strings(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

// ---- managed_network_runtime_pm_test.go ----

// TestProcessManagerShouldReloadManagedNetworkRuntimeForInterface.
#[test]
fn should_reload_managed_network_runtime_for_interface() {
    let _guards = loop_test_guards();
    let pm = ProcessManager::bare();
    {
        let mut st = pm.state.lock();
        st.managed.managed_network_interfaces = set(&["vmbr1", "eno1"]);
        st.managed.ipv6_assignments_configured = true;
        st.managed.ipv6_assignment_interfaces = set(&["vmbr0", "tap100i0"]);
    }
    assert!(pm.should_reload_managed_network_runtime_for_interface("vmbr1"));
    assert!(pm.should_reload_managed_network_runtime_for_interface("vmbr0"));
    assert!(!pm.should_reload_managed_network_runtime_for_interface("eno9"));
    for name in ["fwpr100p0", "tap200i0", "veth300i1", ""] {
        assert!(pm.should_reload_managed_network_runtime_for_interface(name), "{name:?}");
    }
    let empty = ProcessManager::bare();
    assert!(!empty.should_reload_managed_network_runtime_for_interface("tap100i0"), "nothing configured");
}

// TestRequestManagedNetworkRuntimeReloadDebounce.
#[test]
fn request_managed_network_runtime_reload_debounce() {
    let pm = ProcessManager::bare();
    pm.request_managed_network_runtime_reload(GoDuration::from_millis(50), &strings(&["vmbr1"]));
    let (first_due, first_pending, first_has) = {
        let st = pm.state.lock();
        (st.managed.managed_runtime_reload_due_at.clone(), st.managed.managed_runtime_reload_pending, st.managed.managed_runtime_reload_interfaces.contains("vmbr1"))
    };
    assert!(first_pending && first_has);
    std::thread::sleep(Duration::from_millis(10));
    pm.request_managed_network_runtime_reload(GoDuration::from_millis(50), &strings(&["tap100i0"]));
    let (second_due, second_has) = {
        let st = pm.state.lock();
        (st.managed.managed_runtime_reload_due_at.clone(), st.managed.managed_runtime_reload_interfaces.contains("tap100i0"))
    };
    assert!(second_due.after(&first_due), "trailing-edge debounce");
    assert!(second_has);
    pm.request_managed_network_runtime_reload(GoDuration(0), &[]);
    let third_due = pm.state.lock().managed.managed_runtime_reload_due_at.clone();
    assert!(!third_due.after(&second_due), "an immediate request keeps or pulls in the schedule");
}

// TestSnapshotManagedNetworkRuntimeReloadStatus.
#[test]
fn snapshot_managed_network_runtime_reload_status_reports_the_request() {
    let pm = ProcessManager::bare();
    pm.request_managed_network_runtime_reload_with_source(GoDuration::from_millis(50), "link_change", &strings(&["vmbr1", "tap100i0"]));
    let status = pm.snapshot_managed_network_runtime_reload_status();
    assert!(status.pending);
    assert_eq!(status.last_request_source, "link_change");
    assert_eq!(status.last_request_summary, "tap100i0,vmbr1");
    assert!(!status.last_requested_at.is_zero() && !status.due_at.is_zero());
    pm.state.lock().shutting_down = true;
    pm.request_managed_network_runtime_reload_with_source(GoDuration(0), "manual", &[]);
    assert_eq!(pm.snapshot_managed_network_runtime_reload_status().last_request_source, "link_change", "no requests while shutting down");
}

// TestSummarizeManagedRuntimeReloadInterfaces.
#[test]
fn summarize_managed_runtime_reload_interfaces_matches_go() {
    assert_eq!(summarize_managed_runtime_reload_interfaces(&set(&["tap100i0", "vmbr1", "eno1", "fwpr100p0"])), "eno1,fwpr100p0,tap100i0,+1");
    assert_eq!(summarize_managed_runtime_reload_interfaces(&set(&[])), "");
}

// TestUniqueManagedNetworkRuntimeInterfaceNames.
#[test]
fn unique_managed_network_runtime_interface_names_matches_go() {
    assert_eq!(unique_managed_network_runtime_interface_names(&strings(&[" vmbr1 ", "tap100i0", "vmbr1", "", "tap100i0", "eno1"])), ["vmbr1", "tap100i0", "eno1"]);
}

fn tracked_pm(managed: &[&str], ipv6: Option<&[&str]>) -> ProcessManager {
    let pm = ProcessManager::bare();
    {
        let mut st = pm.state.lock();
        st.managed.managed_network_interfaces = set(managed);
        if let Some(ipv6) = ipv6 {
            st.managed.ipv6_assignments_configured = true;
            st.managed.ipv6_assignment_interfaces = set(ipv6);
        }
    }
    pm
}

// TestRequestManagedNetworkRuntimeReloadForRelevantInterfacesQueuesTrackedInterfaces.
#[test]
fn relevant_interfaces_queue_tracked_interfaces() {
    let pm = tracked_pm(&["vmbr1"], Some(&["eno1"]));
    assert!(pm.request_managed_network_runtime_reload_for_relevant_interfaces("link_change", &strings(&["tap100i0", "vmbr1", "vmbr1"])));
    let status = pm.snapshot_managed_network_runtime_reload_status();
    assert!(status.pending);
    assert_eq!((status.last_request_source.as_str(), status.last_request_summary.as_str()), ("link_change", "tap100i0,vmbr1"));
}

// TestRequestManagedNetworkRuntimeReloadForRelevantInterfacesIgnoresUntrackedInterfaces.
#[test]
fn relevant_interfaces_ignore_untracked_interfaces() {
    let pm = tracked_pm(&["vmbr1"], None);
    assert!(!pm.request_managed_network_runtime_reload_for_relevant_interfaces("link_change", &strings(&["eno9", "eno10"])));
    assert!(!pm.snapshot_managed_network_runtime_reload_status().pending);
}

// TestRequestManagedNetworkRuntimeReloadForRelevantInterfacesIgnoresSuppressedTrackedInterfaces.
#[test]
fn relevant_interfaces_ignore_suppressed_tracked_interfaces() {
    let pm = tracked_pm(&["vmbr1"], None);
    pm.suppress_managed_network_runtime_reload_for_interfaces(GoDuration::from_secs(60), &strings(&["vmbr1", "tap100i0"]));
    assert!(!pm.request_managed_network_runtime_reload_for_relevant_interfaces("link_change", &strings(&["tap100i0", "vmbr1"])));
    assert!(!pm.snapshot_managed_network_runtime_reload_status().pending);
    pm.clear_managed_network_runtime_reload_suppression(&strings(&[" tap100i0 "]));
    assert!(pm.request_managed_network_runtime_reload_for_relevant_interfaces("link_change", &strings(&["tap100i0", "vmbr1"])));
}

// TestRequestManagedNetworkRuntimeReloadForRelevantInterfacesQueuesUnsuppressedTrackedInterfaces.
#[test]
fn relevant_interfaces_queue_unsuppressed_tracked_interfaces() {
    let pm = tracked_pm(&["vmbr1"], None);
    pm.suppress_managed_network_runtime_reload_for_interfaces(GoDuration::from_secs(60), &strings(&["vmbr1"]));
    assert!(pm.request_managed_network_runtime_reload_for_relevant_interfaces("link_change", &strings(&["tap100i0", "vmbr1"])));
    let status = pm.snapshot_managed_network_runtime_reload_status();
    assert!(status.pending);
    assert_eq!(status.last_request_summary, "tap100i0");
}

#[test]
fn relevant_interfaces_without_names_follow_the_configuration() {
    let pm = tracked_pm(&["vmbr1"], None);
    assert!(pm.request_managed_network_runtime_reload_for_relevant_interfaces("addr_change", &[]));
    assert!(!ProcessManager::bare().request_managed_network_runtime_reload_for_relevant_interfaces("addr_change", &[]));
}

// ---- procmgr_managed_network_reload_test.go: the pure helpers ----

// TestSummarizeManagedNetworkRuntimeReload.
#[test]
fn summarize_managed_network_runtime_reload_matches_go() {
    let networks = vec![
        ManagedNetwork {
            id: 1,
            name: "managed-a".into(),
            bridge: "vmbr1".into(),
            i_pv4_enabled: true,
            i_pv4_cidr: "10.0.0.254/24".into(),
            i_pv4_pool_start: "10.0.0.10".into(),
            i_pv4_pool_end: "10.0.0.20".into(),
            i_pv4_dns_servers: "1.1.1.1".into(),
            auto_egress_nat: true,
            enabled: true,
            ..Default::default()
        },
        ManagedNetwork { id: 2, name: "managed-b".into(), bridge: "vmbr2".into(), enabled: true, ..Default::default() },
        ManagedNetwork { id: 3, name: "managed-disabled".into(), bridge: "vmbr9".into(), enabled: false, ..Default::default() },
    ];
    let reservations = vec![ManagedNetworkReservation { managed_network_id: 1, mac_address: "bc:24:11:31:53:db".into(), i_pv4_address: "10.0.0.11".into(), ..Default::default() }];
    let assignment = |id: i64, parent: &str, target: &str, parent_prefix: &str, assigned: &str, enabled: bool| IPv6Assignment {
        id,
        parent_interface: parent.into(),
        target_interface: target.into(),
        parent_prefix: parent_prefix.into(),
        assigned_prefix: assigned.into(),
        enabled,
        ..Default::default()
    };
    let assignments = vec![
        assignment(10, "vmbr0", "tap100i0", "2001:db8:100::/64", "2001:db8:100::2/128", true),
        assignment(11, "vmbr0", "tap200i0", "2001:db8:200::/56", "2001:db8:200:1::/64", true),
        assignment(12, "", "tap300i0", "2001:db8:300::/64", "2001:db8:300::2/128", true),
        assignment(13, "vmbr0", "tap400i0", "2001:db8:400::/64", "2001:db8:400::2/128", false),
    ];
    let nat = |id: i64, parent: &str, enabled: bool| EgressNAT { id, parent_interface: parent.into(), enabled, ..Default::default() };
    let auto = vec![nat(-1, "vmbr1", true), nat(-2, "vmbr2", true), nat(-3, "vmbr9", false)];
    assert_eq!(
        summarize_managed_network_runtime_reload(&networks, &reservations, &assignments, &auto),
        "networks=2 bridges=vmbr1,vmbr2 dhcpv4=vmbr1 ipv6_routes=2 proxy_ndp=1 ra=tap100i0,tap200i0 dhcpv6=tap100i0 auto_egress_nat=2(vmbr1,vmbr2)"
    );
}

// TestCollectManagedNetworkRuntimeTouchedInterfaces.
#[test]
fn collect_managed_network_runtime_touched_interfaces_matches_go() {
    let compiled = ManagedNetworkRuntimeCompilation {
        previews: BTreeMap::from([(1, ManagedNetworkRuntimePreview { child_interfaces: strings(&["tap100i0", "tap100i1"]), ..Default::default() })]),
        ..Default::default()
    };
    let got = collect_managed_network_runtime_touched_interfaces(
        &[ManagedNetwork { id: 1, bridge: "vmbr1".into(), uplink_interface: "eno1".into(), i_pv6_parent_interface: "eno2".into(), enabled: true, ..Default::default() }],
        &[IPv6Assignment { id: 10, parent_interface: "eno2".into(), target_interface: "tap100i0".into(), enabled: true, ..Default::default() }],
        &compiled,
    );
    assert_eq!(got, ["vmbr1", "eno1", "eno2", "tap100i0", "tap100i1"]);
}

#[test]
fn completion_and_issue_merging_match_go() {
    assert_eq!(managed_network_runtime_reload_completion(&[]).0, "success");
    assert_eq!(managed_network_runtime_reload_completion(&strings(&[" ", ""])).0, "success");
    let (result, err) = managed_network_runtime_reload_completion(&strings(&["a: x", " a: x ", "b"]));
    assert_eq!((result.as_str(), format!("{:#}", err.unwrap()).as_str()), ("partial", "a: x; b"));
    let merged = merge_managed_network_runtime_reload_error(" first ; second;", "scope", Some(&anyhow!("third"))).unwrap();
    assert_eq!(format!("{merged:#}"), "first; second; scope: third");
    let mut issues = Vec::new();
    append_managed_network_runtime_reload_issue(&mut issues, " ", Some(&anyhow!("bare")));
    append_managed_network_runtime_reload_issue(&mut issues, "x", None);
    assert_eq!(issues, ["bare"]);

    let pm = ProcessManager::bare();
    pm.mark_managed_network_runtime_reload_started();
    pm.mark_managed_network_runtime_reload_completed(" success ", " networks=1 ", None);
    pm.note_managed_network_runtime_reload_issue("managed network auto repair", Some(&anyhow!("repair failed")));
    let status = pm.snapshot_managed_network_runtime_reload_status();
    assert_eq!((status.last_result.as_str(), status.last_error.as_str(), status.last_applied_summary.as_str()), ("partial", "managed network auto repair: repair failed", "networks=1"));
    assert!(!status.last_started_at.is_zero() && !status.last_completed_at.is_zero());
}

#[test]
fn source_labels_and_suppression_rules_match_go() {
    assert_eq!(normalize_managed_network_runtime_reload_source(" "), "manual");
    for (source, label) in [("link_change", "link change"), ("addr_change", "address change"), ("drift_check", "state drift"), ("", "manual request"), ("netlink_resubscribe", "netlink resubscribe")] {
        assert_eq!(managed_network_runtime_reload_source_label(source), label);
    }
    assert_eq!(managed_network_runtime_reload_post_apply_suppress_for("link_change"), MANAGED_NETWORK_LINK_CHANGE_SUPPRESS_FOR);
    assert_eq!(managed_network_runtime_reload_post_apply_suppress_for("addr_change"), GoDuration(0));
    assert!(managed_network_runtime_reload_source_honors_suppression("addr_change") && !managed_network_runtime_reload_source_honors_suppression("retry"));
    let pm = ProcessManager::bare();
    assert!(pm.should_auto_repair_managed_network_runtime_reload("link_change"), "no config: on");
    assert!(!pm.should_auto_repair_managed_network_runtime_reload("drift_check"));
    let off = ProcessManager { cfg: Some(Arc::new(Config { managed_network_auto_repair: Some(Box::new(false)), ..Default::default() })), ..ProcessManager::bare() };
    assert!(!off.should_auto_repair_managed_network_runtime_reload("link_change"));
}

#[test]
fn drift_check_due_follows_go() {
    let start = GoTime::unix(1000, 0);
    assert!(managed_runtime_drift_check_due(&GoTime::default(), &start, true, false));
    assert!(!managed_runtime_drift_check_due(&start, &start.add(GoDuration::from_secs(5)), false, true));
    assert!(managed_runtime_drift_check_due(&start, &start.add(GoDuration::from_secs(10)), false, false));
    assert!(!managed_runtime_drift_check_due(&start, &start.add(GoDuration::from_secs(10)), true, false));
    assert!(managed_runtime_drift_check_due(&start, &start.add(GoDuration::from_secs(10)), true, true));
    assert!(managed_runtime_drift_check_due(&start, &start.add(GoDuration::from_secs(300)), true, false));
}

#[test]
fn link_lifecycle_and_suppression_bookkeeping() {
    let pm = ProcessManager::bare();
    assert!(pm.note_managed_runtime_link_lifecycle("tap100i0", 5, 2, false), "new instance");
    assert!(!pm.note_managed_runtime_link_lifecycle(" tap100i0 ", 5, 2, false), "same instance");
    assert!(pm.note_managed_runtime_link_lifecycle("tap100i0", 6, 2, false), "recreated");
    assert!(pm.note_managed_runtime_link_lifecycle("tap100i0", 6, 3, false), "re-parented");
    assert!(pm.note_managed_runtime_link_lifecycle("tap100i0", 0, 0, true), "deleted");
    assert!(!pm.note_managed_runtime_link_lifecycle(" ", 1, 1, false));

    pm.suppress_managed_network_runtime_reload_for_interfaces(GoDuration::from_secs(60), &strings(&["vmbr1"]));
    pm.suppress_managed_network_runtime_reload_for_interfaces(GoDuration::from_secs(1), &strings(&["vmbr1"]));
    let until = pm.state.lock().managed.managed_runtime_reload_suppress_until["vmbr1"].clone();
    assert!(until.after(&GoTime::now().add(GoDuration::from_secs(50))), "a shorter suppression keeps the longer one");
    assert_eq!(pm.filter_suppressed_managed_network_runtime_interfaces(&strings(&["vmbr1", "eno1", "eno1"])), ["eno1"]);
    let now = GoTime::now();
    let mut st = pm.state.lock();
    assert_eq!(st.managed.filter_suppressed_managed_network_runtime_interface_set_locked(&set(&["vmbr1", "tap1"]), &now), set(&["tap1"]));


    drop(st);
    assert!(!pm.should_skip_managed_network_addr_reload("abc"));
    pm.state.lock().managed.managed_runtime_reload_applied_fingerprint = "abc".into();
    assert!(pm.should_skip_managed_network_addr_reload("abc") && !pm.should_skip_managed_network_addr_reload(" "));
}

#[test]
fn retry_schedule_backs_off_and_resets() {
    let pm = ProcessManager::bare();
    let err = anyhow!("partial");
    pm.schedule_managed_network_runtime_retry(Some(&err));
    assert_eq!(pm.state.lock().managed.managed_runtime_reload_retry_delay, MANAGED_NETWORK_RELOAD_RETRY_MIN);
    let status = pm.snapshot_managed_network_runtime_reload_status();
    assert!(status.pending && status.last_request_source == "retry");
    // A reload already queued is not delayed.
    pm.schedule_managed_network_runtime_retry(Some(&err));
    assert_eq!(pm.state.lock().managed.managed_runtime_reload_retry_delay, GoDuration::from_secs(10));
    for _ in 0..5 {
        pm.schedule_managed_network_runtime_retry(Some(&err));
    }
    assert_eq!(pm.state.lock().managed.managed_runtime_reload_retry_delay, MANAGED_NETWORK_RELOAD_RETRY_MAX);
    pm.schedule_managed_network_runtime_retry(None);
    assert_eq!(pm.state.lock().managed.managed_runtime_reload_retry_delay, GoDuration(0));
}

/// The time until the pending reload is due, in seconds.
fn due_in(pm: &ProcessManager) -> f64 {
    GoTime::until(&pm.state.lock().managed.managed_runtime_reload_due_at).0 as f64 / 1e9
}

// A guest that starts while a failed reload waits to be tried again must
// not wait with it: its DHCP and router solicitations go unanswered until
// the reload that takes up its new ports.
#[test]
fn a_link_change_does_not_wait_for_the_retry_of_a_failed_reload() {
    let pm = ProcessManager::bare();
    {
        let mut st = pm.state.lock();
        st.managed.managed_network_interfaces = set(&["vmbr0"]);
        st.managed.ipv6_assignments_configured = true;
    }
    let err = anyhow!("partial");
    for _ in 0..5 {
        pm.state.lock().managed.managed_runtime_reload_pending = false;
        pm.schedule_managed_network_runtime_retry(Some(&err));
    }
    assert!(due_in(&pm) > 55.0, "the retry is due in {} s", due_in(&pm));
    assert!(pm.request_managed_network_runtime_reload_for_relevant_interfaces("link_change", &strings(&["fwpr202p0", "vmbr0"])));
    assert!(due_in(&pm) <= 1.0, "the link change waits {} s", due_in(&pm));
    let status = pm.snapshot_managed_network_runtime_reload_status();
    assert_eq!((status.last_request_source.as_str(), status.last_request_summary.as_str()), ("link_change", "fwpr202p0,vmbr0"));
    // Further events are debounced as before, and the next retry goes on
    // from the backoff there was.
    std::thread::sleep(Duration::from_millis(20));
    let first = pm.state.lock().managed.managed_runtime_reload_due_at.clone();
    assert!(pm.request_managed_network_runtime_reload_for_relevant_interfaces("link_change", &strings(&["tap202i0"])));
    assert!(pm.state.lock().managed.managed_runtime_reload_due_at.after(&first));
    assert_eq!(pm.state.lock().managed.managed_runtime_reload_retry_delay, MANAGED_NETWORK_RELOAD_RETRY_MAX);
    // A retry never puts off what was asked for.
    pm.request_managed_network_runtime_reload_with_source(GoDuration::from_secs(60), "retry", &[]);
    assert!(due_in(&pm) <= 1.0 && pm.snapshot_managed_network_runtime_reload_status().last_request_source == "link_change");
}

#[test]
fn a_dropped_link_change_gives_the_retry_its_place_back() {
    let _guards = loop_test_guards();
    let pm = ProcessManager::bare();
    pm.schedule_managed_network_runtime_retry(Some(&anyhow!("partial")));
    let harness = LoopHarness::start(pm);
    harness.pm.suppress_managed_network_runtime_reload_for_interfaces(GoDuration::from_secs(60), &strings(&["vmbr1"]));
    harness.pm.request_managed_network_runtime_reload_with_source(GoDuration(0), "link_change", &strings(&["vmbr1"]));
    harness.wait_for(Duration::from_secs(2), "the retry to be queued again", |pm| {
        let status = pm.snapshot_managed_network_runtime_reload_status();
        status.pending && status.last_request_source == "retry"
    });
    assert!(due_in(&harness.pm) > 3.0 && harness.pm.snapshot_managed_network_runtime_reload_status().last_started_at.is_zero());
}

// The same through the loop, with a runtime that goes on failing.
#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn reload_loop_takes_up_a_new_guest_during_the_backoff() {
    let _guards = loop_test_guards();
    let managed = Arc::new(FakeManagedRuntime { reconcile_err: Some("still failing".into()), ..Default::default() });
    let (_db, pm) = loop_pm(auto_repair(Some(false)), managed.clone(), Arc::new(FakeIpv6Runtime::default()));
    pm.state.lock().managed.managed_runtime_reload_retry_delay = MANAGED_NETWORK_RELOAD_RETRY_MAX;
    let harness = LoopHarness::start(pm);
    harness.pm.request_managed_network_runtime_reload(GoDuration(0), &[]);
    harness.wait_for(Duration::from_secs(2), "the failed reload and its retry", |pm| {
        calls(&managed.reconcile_calls) == 1 && pm.snapshot_managed_network_runtime_reload_status().pending
    });
    assert!(due_in(&harness.pm) > 55.0);
    assert!(harness.pm.request_managed_network_runtime_reload_for_relevant_interfaces("link_change", &strings(&["fwpr202p0", "vmbr1"])));
    harness.wait_for(Duration::from_secs(4), "the reload for the new port", |_| calls(&managed.reconcile_calls) == 2);
}

#[test]
fn fingerprint_follows_the_effective_state() {
    let network = ManagedNetwork { id: 1, bridge: "vmbr1".into(), enabled: true, ..Default::default() };
    let base = build_managed_network_runtime_reload_fingerprint(&[network.clone()], &[], &[], &[], &[]);
    assert_eq!(base.len(), 64);
    assert_eq!(base, build_managed_network_runtime_reload_fingerprint(&[ManagedNetwork { name: "renamed".into(), ..network.clone() }], &[], &[], &[], &[]), "the name is not in it");
    let nat = EgressNAT { parent_interface: "vmbr1".into(), out_interface: "eno1".into(), enabled: true, ..Default::default() };
    let with_nat = build_managed_network_runtime_reload_fingerprint(&[network.clone()], &[], &[], &[nat.clone()], &[]);
    assert_ne!(base, with_nat);
    // The exit's IPv4 addresses matter for a NAT without a fixed source.
    let infos = vec![InterfaceInfo { name: "eno1".into(), addrs: veer_gocompat::json::GoSlice::from_vec(vec!["198.51.100.2".into(), "2001:db8::2".into()]), ..Default::default() }];
    assert_ne!(with_nat, build_managed_network_runtime_reload_fingerprint(&[network], &[], &[], &[nat.clone()], &infos));
    let targets = managed_network_runtime_reload_fingerprint_dynamic_source_interfaces(&[nat], &infos);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].i_pv4_addrs.as_slice(), ["198.51.100.2"]);
}

#[test]
fn applied_owner_state_and_plan_merges_match_go() {
    let owner = |kind: &str, id: i64| KernelCandidateOwner { kind: kind.into(), id };
    let candidate = |kind: &str, owner_id: i64, rule_id: i64| KernelCandidateRule { owner: owner(kind, owner_id), rule: Rule { id: rule_id, ..Default::default() } };
    let applied = build_applied_kernel_owner_state(
        &[candidate(WORKER_KIND_RULE, 1, 10), candidate(WORKER_KIND_EGRESS_NAT, -5, 11), candidate(WORKER_KIND_EGRESS_NAT, -5, 12), candidate(WORKER_KIND_RANGE, 2, 13), candidate(WORKER_KIND_RULE, 3, 0)],
        &BTreeMap::from([(10, "tc".to_string()), (11, "tc".to_string()), (12, "xdp".to_string()), (13, String::new())]),
    );
    assert_eq!(applied.rules, BTreeMap::from([(1, true)]));
    assert_eq!(applied.egress_nats, BTreeMap::from([(-5, true)]));
    assert_eq!(applied.egress_nat_engines[&-5], "mixed");
    assert!(applied.ranges.is_empty());
    assert_eq!(applied.flow_owners.len(), 3);

    let plan = |engine: &str| RuleDataplanePlan { effective_engine: engine.into(), ..Default::default() };
    let merged = merge_managed_network_reload_egress_nat_plans(&BTreeMap::from([(1, plan("kernel")), (-1, plan("kernel"))]), &BTreeMap::from([(-2, plan("userspace"))]));
    assert_eq!(merged.keys().copied().collect::<Vec<_>>(), [-2, 1]);
    assert_eq!(filter_positive_kernel_owner_ids(&BTreeMap::from([(1, true), (2, false), (-3, true)])), BTreeMap::from([(1, true)]));
    assert_eq!(filter_non_positive_kernel_owner_ids(&BTreeMap::from([(1, true), (0, true), (-3, true), (-4, false)])), BTreeMap::from([(-3, true), (0, true)]));
}

// ---- the reload loop ----

/// Go `fakeManagedNetworkRuntime` / `orderedManagedNetworkRuntime` /
/// `requeueManagedNetworkRuntime`: counts reconciles, can fail, can check
/// that the auto repair ran first, can queue another reload once.
#[derive(Default)]
struct FakeManagedRuntime {
    reconcile_calls: AtomicUsize,
    last_items: Mutex<Vec<ManagedNetwork>>,
    reconcile_err: Option<String>,
    repair_done: Option<Arc<AtomicUsize>>,
    called_before_repair: std::sync::atomic::AtomicBool,
    requeue: Mutex<Option<(std::sync::Weak<ProcessManager>, String, Vec<String>)>>,
}

impl ManagedNetworkRuntime for FakeManagedRuntime {
    fn reconcile(&self, items: &[ManagedNetwork], _reservations: &[ManagedNetworkReservation]) -> Result<()> {
        self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_items.lock() = items.to_vec();
        if let Some(done) = &self.repair_done {
            if done.load(Ordering::SeqCst) == 0 {
                self.called_before_repair.store(true, Ordering::SeqCst);
            }
        }
        if let Some((pm, source, names)) = self.requeue.lock().take() {
            if let Some(pm) = pm.upgrade() {
                pm.request_managed_network_runtime_reload_with_source(GoDuration(0), &source, &names);
            }
        }
        match &self.reconcile_err {
            Some(text) => Err(anyhow!("{text}")),
            None => Ok(()),
        }
    }
    fn snapshot_status(&self) -> BTreeMap<i64, ManagedNetworkRuntimeStatus> {
        BTreeMap::new()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

/// Go `fakeIPv6AssignmentRuntime`.
#[derive(Default)]
struct FakeIpv6Runtime {
    reconcile_calls: AtomicUsize,
    last_items: Mutex<Vec<IPv6Assignment>>,
}

impl Ipv6AssignmentRuntime for FakeIpv6Runtime {
    fn reconcile(&self, items: &[IPv6Assignment]) -> Result<()> {
        self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_items.lock() = items.to_vec();
        Ok(())
    }
    fn snapshot_stats(&self) -> BTreeMap<i64, Ipv6AssignmentRuntimeStats> {
        BTreeMap::new()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

/// The loop on its own runtime; stops it (Go `beginShutdown`) and checks
/// `managed_runtime_reload_done` when dropped.
struct LoopHarness {
    pm: Arc<ProcessManager>,
    runtime: tokio::runtime::Runtime,
}

impl LoopHarness {
    fn start(pm: ProcessManager) -> LoopHarness {
        let pm = Arc::new(pm);
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        runtime.spawn(pm.clone().managed_runtime_reload_loop());
        LoopHarness { pm, runtime }
    }

    /// Go `waitForManagedNetworkReloadCondition`.
    fn wait_for(&self, timeout: Duration, description: &str, condition: impl Fn(&ProcessManager) -> bool) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if condition(&self.pm) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for {description}");
    }
}

impl Drop for LoopHarness {
    fn drop(&mut self) {
        self.pm.state.lock().shutting_down = true;
        self.pm.shutdown.close();
        let stopped = self.pm.managed_runtime_reload_done.wait_blocking_timeout(Duration::from_secs(1));
        if !std::thread::panicking() {
            assert!(stopped, "managedRuntimeReloadDone did not close during cleanup");
        }
        let _ = &self.runtime;
    }
}

fn lab_network() -> ManagedNetwork {
    ManagedNetwork {
        name: "lab".into(),
        bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_CREATE.into(),
        bridge: "vmbr1".into(),
        i_pv4_enabled: true,
        i_pv4_cidr: "192.0.2.1/24".into(),
        i_pv4_pool_end: "192.0.2.20".into(),
        i_pv4_pool_start: "192.0.2.10".into(),
        enabled: true,
        ..Default::default()
    }
}

fn auto_repair(enabled: Option<bool>) -> Arc<Config> {
    Arc::new(Config { default_engine: crate::dataplane::RULE_ENGINE_AUTO.into(), managed_network_auto_repair: enabled.map(Box::new), ..Default::default() })
}

/// The pm of the Go loop tests: a database with the lab network and the
/// two fake runtimes.
fn loop_pm(cfg: Arc<Config>, managed: Arc<FakeManagedRuntime>, ipv6: Arc<FakeIpv6Runtime>) -> (crate::db::test_support::TestDb, ProcessManager) {
    let db = open_test_db();
    db_add_managed_network(&*db, &lab_network()).unwrap();
    let pm = ProcessManager {
        db: Some(db.db.clone()),
        cfg: Some(cfg),
        managed_network_runtime: Some(managed),
        ipv6_runtime: Some(ipv6),
        ..ProcessManager::bare()
    };
    (db, pm)
}

fn calls(counter: &AtomicUsize) -> usize {
    counter.load(Ordering::SeqCst)
}

// TestManagedRuntimeReloadLoopFallbackQueuesRedistribute.
#[test]
fn reload_loop_fallback_queues_redistribute() {
    let _guards = loop_test_guards();
    let harness = LoopHarness::start(ProcessManager::bare());
    harness.pm.request_managed_network_runtime_reload_with_source(GoDuration(0), "link_change", &strings(&["vmbr1"]));
    harness.wait_for(Duration::from_secs(2), "managed runtime reload fallback", |pm| {
        pm.snapshot_managed_network_runtime_reload_status().last_result == "fallback" && pm.state.lock().redistribute.redistribute_pending
    });
    let status = harness.pm.snapshot_managed_network_runtime_reload_status();
    assert_eq!(status.last_request_source, "link_change");
    assert_eq!(status.last_applied_summary, "");
    assert!(status.last_error.contains("requires database access"), "{}", status.last_error);
    assert!(!status.last_started_at.is_zero() && !status.last_completed_at.is_zero());
    assert!(!status.pending);
    // The link-change reload's interfaces stay suppressed for its echoes.
    assert!(harness.pm.state.lock().managed.managed_runtime_reload_suppress_until.contains_key("vmbr1"));
}

// TestManagedRuntimeReloadLoopStopsPromptlyDuringPendingDelay.
#[test]
fn reload_loop_stops_promptly_during_pending_delay() {
    let pm = Arc::new(ProcessManager::bare());
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    runtime.spawn(pm.clone().managed_runtime_reload_loop());
    pm.request_managed_network_runtime_reload(GoDuration::from_secs(600), &strings(&["vmbr1"]));
    std::thread::sleep(Duration::from_millis(20));
    pm.state.lock().shutting_down = true;
    pm.shutdown.close();
    assert!(pm.managed_runtime_reload_done.wait_blocking_timeout(Duration::from_millis(500)), "managedRuntimeReloadLoop did not stop promptly during shutdown");
    let status = pm.snapshot_managed_network_runtime_reload_status();
    assert!(status.last_started_at.is_zero() && status.last_completed_at.is_zero(), "the delayed reload ran during shutdown");
}

#[test]
fn reload_loop_drops_a_reload_whose_interfaces_are_all_suppressed() {
    let _guards = loop_test_guards();
    let harness = LoopHarness::start(ProcessManager::bare());
    harness.pm.suppress_managed_network_runtime_reload_for_interfaces(GoDuration::from_secs(60), &strings(&["vmbr1"]));
    harness.pm.request_managed_network_runtime_reload_with_source(GoDuration(0), "addr_change", &strings(&["vmbr1"]));
    harness.wait_for(Duration::from_secs(2), "the suppressed reload to be dropped", |pm| !pm.snapshot_managed_network_runtime_reload_status().pending);
    std::thread::sleep(Duration::from_millis(50));
    assert!(harness.pm.snapshot_managed_network_runtime_reload_status().last_started_at.is_zero(), "a suppressed reload ran");
}


// TestManagedRuntimeReloadLoopAppliesQueuedReload.
#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn reload_loop_applies_queued_reload() {
    let _guards = loop_test_guards();
    let (managed, ipv6) = (Arc::new(FakeManagedRuntime::default()), Arc::new(FakeIpv6Runtime::default()));
    let (_db, pm) = loop_pm(auto_repair(Some(false)), managed.clone(), ipv6.clone());
    let harness = LoopHarness::start(pm);
    harness.pm.request_managed_network_runtime_reload_with_source(GoDuration(0), "link_change", &strings(&["tap100i0", "vmbr1"]));
    harness.wait_for(Duration::from_secs(2), "managed runtime reload success", |pm| {
        pm.snapshot_managed_network_runtime_reload_status().last_result == "success" && calls(&managed.reconcile_calls) == 1 && calls(&ipv6.reconcile_calls) == 1
    });
    let status = harness.pm.snapshot_managed_network_runtime_reload_status();
    assert!(!status.pending);
    assert_eq!((status.last_request_source.as_str(), status.last_request_summary.as_str()), ("link_change", "tap100i0,vmbr1"));
    assert!(!status.last_started_at.is_zero() && !status.last_completed_at.is_zero());
    for part in ["networks=1", "bridges=vmbr1", "dhcpv4=vmbr1"] {
        assert!(status.last_applied_summary.contains(part), "{}", status.last_applied_summary);
    }
    assert!(!harness.pm.state.lock().redistribute.redistribute_pending);
    assert_eq!(managed.last_items.lock().len(), 1);
}

// TestManagedRuntimeReloadLoopLinkChangeExtendsInterfaceSuppression.
#[test]
fn reload_loop_link_change_extends_interface_suppression() {
    let _guards = loop_test_guards();
    let (managed, ipv6) = (Arc::new(FakeManagedRuntime::default()), Arc::new(FakeIpv6Runtime::default()));
    let (_db, pm) = loop_pm(auto_repair(Some(false)), managed.clone(), ipv6);
    let harness = LoopHarness::start(pm);
    harness.pm.request_managed_network_runtime_reload_with_source(GoDuration(0), "link_change", &strings(&["tap100i0", "vmbr1"]));
    harness.wait_for(Duration::from_secs(2), "managed runtime reload success with extended suppression", |pm| {
        pm.snapshot_managed_network_runtime_reload_status().last_result == "success" && calls(&managed.reconcile_calls) == 1
    });
    let min_expected = GoTime::now().add(GoDuration(MANAGED_NETWORK_LINK_CHANGE_SUPPRESS_FOR.0 - GoDuration::from_secs(2).0));
    let st = harness.pm.state.lock();
    for name in ["tap100i0", "vmbr1"] {
        assert!(st.managed.managed_runtime_reload_suppress_until[name].after(&min_expected), "{name} suppression");
    }
}

// TestManagedRuntimeReloadLoopDropsQueuedSuppressedLinkChangeReload.
#[test]
fn reload_loop_drops_queued_suppressed_link_change_reload() {
    let _guards = loop_test_guards();
    let (managed, ipv6) = (Arc::new(FakeManagedRuntime::default()), Arc::new(FakeIpv6Runtime::default()));
    let (_db, pm) = loop_pm(auto_repair(Some(false)), managed.clone(), ipv6.clone());
    let harness = LoopHarness::start(pm);
    *managed.requeue.lock() = Some((Arc::downgrade(&harness.pm), "link_change".into(), strings(&["tap100i0", "vmbr1"])));
    harness.pm.request_managed_network_runtime_reload_with_source(GoDuration(0), "link_change", &strings(&["tap100i0", "vmbr1"]));
    harness.wait_for(Duration::from_secs(2), "reload success without replaying the suppressed queued reload", |pm| {
        let status = pm.snapshot_managed_network_runtime_reload_status();
        status.last_result == "success" && calls(&managed.reconcile_calls) == 1 && !status.pending
    });
    std::thread::sleep(Duration::from_millis(200));
    assert!(!harness.pm.snapshot_managed_network_runtime_reload_status().pending);
    assert_eq!((calls(&managed.reconcile_calls), calls(&ipv6.reconcile_calls)), (1, 1));
}

// TestManagedRuntimeReloadLoopMarksPartialWhenManagedRuntimeReconcileFails.
#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn reload_loop_marks_partial_when_managed_runtime_reconcile_fails() {
    let _guards = loop_test_guards();
    let managed = Arc::new(FakeManagedRuntime { reconcile_err: Some("apply failed".into()), ..Default::default() });
    let ipv6 = Arc::new(FakeIpv6Runtime::default());
    let (_db, pm) = loop_pm(auto_repair(None), managed.clone(), ipv6.clone());
    let harness = LoopHarness::start(pm);
    harness.pm.request_managed_network_runtime_reload(GoDuration(0), &strings(&["vmbr1"]));
    harness.wait_for(Duration::from_secs(2), "managed runtime reload partial result", |pm| {
        pm.snapshot_managed_network_runtime_reload_status().last_result == "partial" && calls(&managed.reconcile_calls) == 1 && calls(&ipv6.reconcile_calls) == 1
    });
    let status = harness.pm.snapshot_managed_network_runtime_reload_status();
    assert_eq!(status.last_error, "managed network runtime reconcile: apply failed");
    assert!(!status.last_applied_summary.is_empty());
    assert!(!harness.pm.state.lock().redistribute.redistribute_pending);
}

// TestManagedRuntimeReloadLoopMarksPartialWhenInterfaceInventoryUnavailable.
#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn reload_loop_marks_partial_when_interface_inventory_unavailable() {
    let _guards = loop_test_guards();
    set_load_interface_infos_for_egress_nat_tests(Some(Arc::new(|| Err(anyhow!("inventory failed")))));
    let (managed, ipv6) = (Arc::new(FakeManagedRuntime::default()), Arc::new(FakeIpv6Runtime::default()));
    let (_db, pm) = loop_pm(auto_repair(None), managed.clone(), ipv6.clone());
    let harness = LoopHarness::start(pm);
    harness.pm.request_managed_network_runtime_reload(GoDuration(0), &strings(&["vmbr1"]));
    harness.wait_for(Duration::from_secs(2), "managed runtime reload partial inventory result", |pm| {
        pm.snapshot_managed_network_runtime_reload_status().last_result == "partial" && calls(&managed.reconcile_calls) == 1 && calls(&ipv6.reconcile_calls) == 1
    });
    set_load_interface_infos_for_egress_nat_tests(None);
    let status = harness.pm.snapshot_managed_network_runtime_reload_status();
    assert_eq!(status.last_error, "managed network interface inventory: inventory failed");
    assert!(!status.last_applied_summary.is_empty());
}

/// The repair hook of the auto-repair loop tests; counts its calls.
fn repair_hook(result: ManagedNetworkRepairResult, err: Option<&'static str>, done: Option<Arc<AtomicUsize>>) -> (Arc<AtomicUsize>, ManagedNetworkTestHooks) {
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    let hooks = ManagedNetworkTestHooks {
        repair_managed_network_host_state: Some(Arc::new(move |_items: &[ManagedNetwork]| {
            counter.fetch_add(1, Ordering::SeqCst);
            if let Some(done) = &done {
                done.fetch_add(1, Ordering::SeqCst);
            }
            (result.clone(), err.map_or(Ok(()), |text| Err(anyhow!("{text}"))))
        })),
        ..Default::default()
    };
    (count, hooks)
}

// TestManagedRuntimeReloadLoopLinkChangeAutoRepairsBeforeReload.
#[test]
fn reload_loop_link_change_auto_repairs_before_reload() {
    let _guards = loop_test_guards();
    let done = Arc::new(AtomicUsize::new(0));
    let (repairs, hooks) = repair_hook(ManagedNetworkRepairResult { bridges: strings(&["vmbr1"]), ..Default::default() }, None, Some(done.clone()));
    set_managed_network_test_hooks(Some(hooks));
    let managed = Arc::new(FakeManagedRuntime { repair_done: Some(done), ..Default::default() });
    let (_db, pm) = loop_pm(auto_repair(None), managed.clone(), Arc::new(FakeIpv6Runtime::default()));
    let harness = LoopHarness::start(pm);
    harness.pm.request_managed_network_runtime_reload_with_source(GoDuration(0), "link_change", &strings(&["vmbr1"]));
    harness.wait_for(Duration::from_secs(2), "managed runtime reload success after auto repair", |pm| {
        pm.snapshot_managed_network_runtime_reload_status().last_result == "success" && calls(&managed.reconcile_calls) == 1
    });
    set_managed_network_test_hooks(None);
    assert_eq!(calls(&repairs), 1);
    assert!(!managed.called_before_repair.load(Ordering::SeqCst), "reconciled before the auto repair completed");
}

// TestManagedRuntimeReloadLoopLinkChangeMarksPartialWhenAutoRepairFails.
#[test]
fn reload_loop_link_change_marks_partial_when_auto_repair_fails() {
    let _guards = loop_test_guards();
    let (repairs, hooks) = repair_hook(ManagedNetworkRepairResult::default(), Some("repair failed"), None);
    set_managed_network_test_hooks(Some(hooks));
    let (managed, ipv6) = (Arc::new(FakeManagedRuntime::default()), Arc::new(FakeIpv6Runtime::default()));
    let (_db, pm) = loop_pm(auto_repair(None), managed.clone(), ipv6.clone());
    let harness = LoopHarness::start(pm);
    harness.pm.request_managed_network_runtime_reload_with_source(GoDuration(0), "link_change", &strings(&["vmbr1"]));
    harness.wait_for(Duration::from_secs(2), "partial result after auto repair failure", |pm| {
        pm.snapshot_managed_network_runtime_reload_status().last_result == "partial" && calls(&managed.reconcile_calls) == 1 && calls(&ipv6.reconcile_calls) == 1
    });
    set_managed_network_test_hooks(None);
    assert_eq!(calls(&repairs), 1);
    assert_eq!(harness.pm.snapshot_managed_network_runtime_reload_status().last_error, "managed network auto repair: repair failed");
    assert!(!harness.pm.state.lock().redistribute.redistribute_pending);
}

/// TestManagedRuntimeReloadLoopLinkChangeCanDisableAutoRepair,
/// ...ManualReloadSkipsAutoRepair and ...AddrChangeSkipsAutoRepair.
fn reload_loop_skips_auto_repair(cfg: Arc<Config>, source: &str) {
    let _guards = loop_test_guards();
    let (repairs, hooks) = repair_hook(ManagedNetworkRepairResult { bridges: strings(&["vmbr1"]), ..Default::default() }, None, None);
    set_managed_network_test_hooks(Some(hooks));
    let managed = Arc::new(FakeManagedRuntime::default());
    let (_db, pm) = loop_pm(cfg, managed.clone(), Arc::new(FakeIpv6Runtime::default()));
    let harness = LoopHarness::start(pm);
    harness.pm.request_managed_network_runtime_reload_with_source(GoDuration(0), source, &strings(&["vmbr1"]));
    harness.wait_for(Duration::from_secs(2), "managed runtime reload success without auto repair", |pm| {
        pm.snapshot_managed_network_runtime_reload_status().last_result == "success" && calls(&managed.reconcile_calls) == 1
    });
    set_managed_network_test_hooks(None);
    assert_eq!(calls(&repairs), 0, "source {source:?} ran the auto repair");
}

#[test]
fn reload_loop_link_change_can_disable_auto_repair() {
    reload_loop_skips_auto_repair(auto_repair(Some(false)), "link_change");
}

#[test]
fn reload_loop_manual_reload_skips_auto_repair() {
    reload_loop_skips_auto_repair(auto_repair(None), "");
}

#[test]
fn reload_loop_addr_change_skips_auto_repair() {
    reload_loop_skips_auto_repair(auto_repair(None), "addr_change");
}

// TestManagedRuntimeReloadLoopAddrChangeSkipsUnchangedEffectiveState.
#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn reload_loop_addr_change_skips_unchanged_effective_state() {
    let _guards = loop_test_guards();
    set_managed_network_addr_reload_skip_check(Some(Arc::new(|_: &[ManagedNetwork], _: &[ManagedNetworkReservation]| true)));
    let (managed, ipv6) = (Arc::new(FakeManagedRuntime::default()), Arc::new(FakeIpv6Runtime::default()));
    let db = open_test_db();
    let mut network = lab_network();
    network.id = db_add_managed_network(&*db, &network).unwrap();
    let pm = ProcessManager {
        db: Some(db.db.clone()),
        cfg: Some(auto_repair(None)),
        managed_network_runtime: Some(managed.clone()),
        ipv6_runtime: Some(ipv6.clone()),
        ..ProcessManager::bare()
    };
    pm.state.lock().managed.managed_runtime_reload_applied_fingerprint = build_managed_network_runtime_reload_fingerprint(&[network], &[], &[], &[], &[]);
    let harness = LoopHarness::start(pm);
    harness.pm.request_managed_network_runtime_reload_with_source(GoDuration(0), "addr_change", &strings(&["eno1"]));
    harness.wait_for(Duration::from_secs(2), "address-triggered reload skip success", |pm| pm.snapshot_managed_network_runtime_reload_status().last_result == "success");
    set_managed_network_addr_reload_skip_check(None);
    let status = harness.pm.snapshot_managed_network_runtime_reload_status();
    assert_eq!((calls(&managed.reconcile_calls), calls(&ipv6.reconcile_calls)), (0, 0), "effective state is unchanged");
    assert!(status.last_applied_summary.contains("networks=1") && status.last_applied_summary.contains("bridges=vmbr1"), "{}", status.last_applied_summary);
}

// TestReloadManagedNetworkRuntimeOnlyPreservesIPv6RuntimeWhenHostInventoryFails.
#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn reload_only_preserves_ipv6_runtime_when_host_inventory_fails() {
    let _guards = loop_test_guards();
    crate::ipv6_assignment::set_load_host_network_interfaces_for_ipv6_assignment_tests(Some(Arc::new(|| Err(anyhow!("inventory unavailable")))));
    let (managed, ipv6) = (Arc::new(FakeManagedRuntime::default()), Arc::new(FakeIpv6Runtime::default()));
    let db = open_test_db();
    db_add_ipv6_assignment(
        &*db,
        &IPv6Assignment {
            parent_interface: "eno1".into(),
            target_interface: "tap100i0".into(),
            parent_prefix: "240e:390:7681:a470::/64".into(),
            assigned_prefix: "240e:390:7681:a470::10/128".into(),
            enabled: true,
            ..Default::default()
        },
    )
    .unwrap();
    let pm = ProcessManager {
        db: Some(db.db.clone()),
        cfg: Some(auto_repair(None)),
        managed_network_runtime: Some(managed),
        ipv6_runtime: Some(ipv6.clone()),
        ..ProcessManager::bare()
    };
    {
        let mut st = pm.state.lock();
        st.managed.ipv6_assignments_configured = true;
        st.managed.ipv6_assignment_interfaces = set(&["eno1", "tap100i0"]);
    }
    let result = pm.reload_managed_network_runtime_only();
    crate::ipv6_assignment::set_load_host_network_interfaces_for_ipv6_assignment_tests(None);
    result.unwrap();
    assert_eq!(calls(&ipv6.reconcile_calls), 0, "no unresolved plan applied");
    {
        let st = pm.state.lock();
        assert!(st.managed.ipv6_assignments_configured, "previous state preserved");
        assert!(st.managed.ipv6_assignment_interfaces.contains("tap100i0"), "previous interface tracking preserved");
    }
    let status = pm.snapshot_managed_network_runtime_reload_status();
    assert!(status.last_result == "partial" && status.last_error.contains("resolve ipv6 assignments"), "{status:?}");
}

/// The test hooks the reload loop reads (managed network support, IPv6
/// assignment inventory, egress NAT inventory), held in one order so the
/// loop tests do not see each other's hooks.
fn loop_test_guards() -> (crate::gosync::MutexGuard<'static, ()>, crate::gosync::MutexGuard<'static, ()>, crate::gosync::MutexGuard<'static, ()>) {
    let managed = managed_network_test_hook_guard();
    let ipv6 = crate::ipv6_assignment::ipv6_assignment_test_hook_guard();
    let egress = egress_nat_test_hook_guard();
    (managed, ipv6, egress)
}

// ---- seeded by procmgr.go's redistributeWorkers ----

// TestRedistributeWorkersSeedsManagedRuntimeReloadFingerprintForAddrChangeSkip.
#[test]
fn redistribute_seeds_managed_runtime_reload_fingerprint_for_addr_change_skip() {
    let _guards = loop_test_guards();
    set_managed_network_addr_reload_skip_check(Some(Arc::new(|_: &[ManagedNetwork], _: &[ManagedNetworkReservation]| true)));
    set_load_interface_infos_for_egress_nat_tests(Some(Arc::new(|| {
        Ok(vec![InterfaceInfo { name: "vmbr1".into(), kind: "bridge".into(), ..Default::default() }])
    })));
    let (managed, ipv6) = (Arc::new(FakeManagedRuntime::default()), Arc::new(FakeIpv6Runtime::default()));
    let db = open_test_db();
    db_add_managed_network(&*db, &lab_network()).unwrap();
    let pm = ProcessManager {
        db: Some(db.db.clone()),
        cfg: Some(auto_repair(None)),
        managed_network_runtime: Some(managed.clone()),
        ipv6_runtime: Some(ipv6.clone()),
        ..ProcessManager::bare()
    };
    pm.redistribute_workers();
    assert_eq!(calls(&managed.reconcile_calls), 1, "managed runtime reconciles after the redistribute");
    assert!(!pm.state.lock().managed.managed_runtime_reload_applied_fingerprint.is_empty(), "the redistribute seeds the reload fingerprint");
    pm.state.lock().managed.managed_runtime_reload_last_request_source = "addr_change".into();
    pm.reload_managed_network_runtime_only().unwrap();
    set_managed_network_addr_reload_skip_check(None);
    set_load_interface_infos_for_egress_nat_tests(None);
    assert_eq!(calls(&managed.reconcile_calls), 1, "the address-change reload skips after the seeded fingerprint");
}

// TestReloadManagedNetworkRuntimeOnlyAddrChangeDoesNotSkipDynamicSourceEgressRefresh.
#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn reload_addr_change_does_not_skip_dynamic_source_egress_refresh() {
    let _guards = loop_test_guards();
    let addrs = Arc::new(Mutex::new(vec!["198.51.100.10".to_string()]));
    {
        let addrs = addrs.clone();
        set_load_interface_infos_for_egress_nat_tests(Some(Arc::new(move || {
            Ok(vec![
                InterfaceInfo { name: "eno1".into(), kind: "device".into(), addrs: addrs.lock().clone().into(), ..Default::default() },
                InterfaceInfo { name: "vmbr1".into(), kind: "bridge".into(), ..Default::default() },
                InterfaceInfo { name: "tap100i0".into(), parent: "vmbr1".into(), kind: "tap".into(), ..Default::default() },
            ])
        })));
    }
    let (managed, ipv6) = (Arc::new(FakeManagedRuntime::default()), Arc::new(FakeIpv6Runtime::default()));
    let db = open_test_db();
    db_add_managed_network(
        &*db,
        &ManagedNetwork {
            name: "lab".into(),
            bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_CREATE.into(),
            bridge: "vmbr1".into(),
            uplink_interface: "eno1".into(),
            auto_egress_nat: true,
            enabled: true,
            ..Default::default()
        },
    )
    .unwrap();
    let pm = ProcessManager {
        db: Some(db.db.clone()),
        cfg: Some(auto_repair(None)),
        managed_network_runtime: Some(managed.clone()),
        ipv6_runtime: Some(ipv6.clone()),
        ..ProcessManager::bare()
    };
    pm.redistribute_workers();
    assert_eq!(calls(&managed.reconcile_calls), 1);
    let initial = pm.state.lock().managed.managed_runtime_reload_applied_fingerprint.clone();
    assert!(!initial.is_empty());
    *addrs.lock() = vec!["198.51.100.11".to_string()];
    pm.state.lock().managed.managed_runtime_reload_last_request_source = "addr_change".into();
    pm.reload_managed_network_runtime_only().unwrap();
    set_load_interface_infos_for_egress_nat_tests(None);
    assert_eq!(calls(&managed.reconcile_calls), 2, "a dynamic source address change refreshes");
    assert_ne!(pm.state.lock().managed.managed_runtime_reload_applied_fingerprint, initial, "the fingerprint follows the address");
}

// ---- with the stub incremental kernel runtime ----

/// Resets the egress NAT inventory and IPv6 host inventory hooks when
/// dropped (Go's deferred restores); declare it after the hook guards so
/// it runs while they are still held.
struct ResetHooks;

impl Drop for ResetHooks {
    fn drop(&mut self) {
        set_load_interface_infos_for_egress_nat_tests(None);
        crate::ipv6_assignment::set_load_host_network_interfaces_for_ipv6_assignment_tests(None);
    }
}

fn info(name: &str, parent: &str, kind: &str) -> InterfaceInfo {
    InterfaceInfo { name: name.into(), parent: parent.into(), kind: kind.into(), ..Default::default() }
}

/// Go's `&ProcessManager{db, cfg: {DefaultEngine: kernel, MaxWorkers: 1, KernelRulesMapLimit}, kernelRuntime}`.
fn kernel_reload_pm(db: &crate::db::test_support::TestDb, rt: &Arc<StubIncrementalKernelRuntime>, kernel_rules_map_limit: i64) -> ProcessManager {
    ProcessManager {
        db: Some(db.db.clone()),
        cfg: Some(Arc::new(Config { default_engine: RULE_ENGINE_KERNEL.into(), max_workers: 1, kernel_rules_map_limit, ..Default::default() })),
        kernel_runtime: Some(rt.clone()),
        ..ProcessManager::bare()
    }
}

/// The forward rule of the kernel reload tests, active on tc in the stub
/// and in the pm state.
fn active_kernel_rule(db: &crate::db::test_support::TestDb) -> Rule {
    let mut rule = Rule {
        in_interface: "eno1".into(),
        in_ip: "192.0.2.10".into(),
        in_port: 10001,
        out_interface: "eno2".into(),
        out_ip: "198.51.100.10".into(),
        out_port: 20001,
        protocol: "tcp".into(),
        enabled: true,
        ..Default::default()
    };
    rule.id = crate::db::db_add_rule(&**db, &rule).unwrap();
    rule.kernel_log_kind = WORKER_KIND_RULE.into();
    rule.kernel_log_owner_id = rule.id;
    rule
}

fn mark_kernel_rule_active(pm: &ProcessManager, rule: &Rule) {
    let mut st = pm.state.lock();
    st.plans.rule_plans.insert(rule.id, RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() });
    st.kernel.kernel_rules.insert(rule.id, true);
    st.kernel.kernel_rule_engines.insert(rule.id, KERNEL_ENGINE_TC.into());
    st.kernel.kernel_flow_owners.insert(rule.id as u32, KernelCandidateOwner { kind: WORKER_KIND_RULE.into(), id: rule.id });
}

fn mark_kernel_egress_nat_active(pm: &ProcessManager, nat_id: i64, rule_ids: &[i64]) {
    let mut st = pm.state.lock();
    st.kernel.kernel_egress_nats.insert(nat_id, true);
    st.kernel.kernel_egress_nat_engines.insert(nat_id, KERNEL_ENGINE_TC.into());
    for id in rule_ids {
        st.kernel.kernel_flow_owners.insert(*id as u32, KernelCandidateOwner { kind: WORKER_KIND_EGRESS_NAT.into(), id: nat_id });
    }
}

fn retained_on_tc(rt: &StubIncrementalKernelRuntime) -> Vec<Rule> {
    rt.s.lock().incremental_calls[0].retained_by_engine.get(KERNEL_ENGINE_TC).cloned().unwrap_or_default()
}

// TestReloadManagedNetworkRuntimeOnlyRetainsKernelRulesWhileRefreshingManagedAutoEgressNAT.
#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn reload_managed_network_runtime_only_retains_kernel_rules_while_refreshing_managed_auto_egress_nat() {
    let _guards = loop_test_guards();
    let _reset = ResetHooks;
    set_load_interface_infos_for_egress_nat_tests(Some(Arc::new(|| Ok(vec![info("eno1", "", "device"), info("vmbr1", "", "bridge"), info("tap100i0", "vmbr1", "tap")]))));
    let db = open_test_db();
    let rule = active_kernel_rule(&db);
    let mut network = ManagedNetwork {
        name: "managed".into(),
        bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_CREATE.into(),
        bridge: "vmbr1".into(),
        uplink_interface: "eno1".into(),
        auto_egress_nat: true,
        enabled: true,
        ..Default::default()
    };
    network.id = db_add_managed_network(&*db, &network).unwrap();
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    {
        let mut s = rt.s.lock();
        s.assignments.insert(rule.id, KERNEL_ENGINE_TC.into());
        s.retained_rules.insert(rule.id, vec![rule.clone()]);
    }
    let pm = kernel_reload_pm(&db, &rt, 0);
    mark_kernel_rule_active(&pm, &rule);

    pm.reload_managed_network_runtime_only().unwrap();
    assert_eq!(rt.s.lock().incremental_calls.len(), 1);
    let retained = retained_on_tc(&rt);
    assert!(retained.len() == 1 && retained[0].id == rule.id, "retained {retained:?}");
    let new_rules = rt.s.lock().incremental_calls[0].new_rules.clone();
    assert!(!new_rules.is_empty(), "the managed auto egress nat rules were not applied");
    for item in &new_rules {
        assert!(crate::egress_nat::is_kernel_egress_nat_rule(item), "not a kernel egress nat rule: {item:?}");
        assert!(item.in_interface == "tap100i0" && item.out_interface == "eno1", "in:{} out:{}, want tap100i0 -> eno1", item.in_interface, item.out_interface);
    }
    let synthetic_id = crate::managed_network_runtime::managed_network_synthetic_id("egress_nat", network.id, &network.bridge);
    let st = pm.state.lock();
    assert!(st.kernel.kernel_rules.get(&rule.id).copied().unwrap_or(false), "{:?}", st.kernel.kernel_rules);
    assert!(st.kernel.kernel_egress_nats.get(&synthetic_id).copied().unwrap_or(false), "the managed auto egress nat {synthetic_id} is not active: {:?}", st.kernel.kernel_egress_nats);
    assert!(st.plans.dynamic_egress_nat_parents.contains("vmbr1"), "{:?}", st.plans.dynamic_egress_nat_parents);
    for name in ["vmbr1", "tap100i0"] {
        let until = st.managed.managed_runtime_reload_suppress_until.get(name);
        assert!(until.is_some_and(|until| !until.is_zero()), "{name} suppression: {until:?}");
    }
}

// TestReconcileManagedNetworkAutoEgressNATsReturnsRetainedOnlyKernelError.
#[test]
fn reconcile_managed_network_auto_egress_nats_returns_retained_only_kernel_error() {
    let db = open_test_db();
    let rule = active_kernel_rule(&db);
    let nat_id = crate::managed_network_runtime::managed_network_synthetic_id("egress_nat", 1, "vmbr1");
    let old_egress_rule = Rule {
        id: 5001,
        in_interface: "tap100i0".into(),
        in_ip: "0.0.0.0".into(),
        out_interface: "eno1".into(),
        out_ip: "0.0.0.0".into(),
        protocol: "tcp".into(),
        enabled: true,
        kernel_mode: crate::egress_nat::KERNEL_MODE_EGRESS_NAT.into(),
        kernel_nat_type: crate::egress_nat::EGRESS_NAT_TYPE_SYMMETRIC.into(),
        kernel_log_kind: WORKER_KIND_EGRESS_NAT.into(),
        kernel_log_owner_id: nat_id,
        ..Default::default()
    };
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    {
        let mut s = rt.s.lock();
        s.assignments = BTreeMap::from([(rule.id, KERNEL_ENGINE_TC.into()), (old_egress_rule.id, KERNEL_ENGINE_TC.into())]);
        s.retained_rules.insert(rule.id, vec![rule.clone()]);
        s.incremental_err = Some("retained refresh failed".into());
    }
    let pm = kernel_reload_pm(&db, &rt, 0);
    mark_kernel_rule_active(&pm, &rule);
    mark_kernel_egress_nat_active(&pm, nat_id, &[old_egress_rule.id]);
    pm.state.lock().plans.egress_nat_plans.insert(nat_id, RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() });

    let err = pm
        .reconcile_managed_network_auto_egress_nats(&[], &[], BTreeSet::new(), &EgressNATInterfaceSnapshot::default(), &EgressNATInterfaceSnapshot::default(), None)
        .unwrap_err();
    // Go: errors.Is(err, retainedErr).
    assert!(
        err.chain().any(|cause| cause.downcast_ref::<StubRuntimeError>() == Some(&StubRuntimeError("retained refresh failed".into()))),
        "error {err:#}, want the runtime's retained refresh failure"
    );
    assert_eq!(rt.s.lock().incremental_calls.len(), 1, "no retained-only refresh attempt");
    assert!(pm.state.lock().kernel.kernel_egress_nats.get(&nat_id).copied().unwrap_or(false), "the old egress nat owner was not preserved after the failed reload");
}

// TestReconcileManagedNetworkAutoEgressNATsRetainsWholeNegativeOwnersDuringPartialInventoryJitter.
#[test]
fn reconcile_managed_network_auto_egress_nats_retains_whole_negative_owners_during_partial_inventory_jitter() {
    for (name, id) in [
        ("managed network", crate::managed_network_runtime::managed_network_synthetic_id("egress_nat", 101, "vmbr1")),
        ("plugin", crate::plugin_egress_nat_plan::plugin_egress_nat_synthetic_id("test.plugin", "nat")),
    ] {
        reconcile_managed_network_auto_egress_nats_retains_whole_negative_owner(name, id);
    }
}

fn reconcile_managed_network_auto_egress_nats_retains_whole_negative_owner(name: &str, id: i64) {
    let db = open_test_db();
    let item = EgressNAT {
        id,
        parent_interface: "vmbr1".into(),
        out_interface: "eno1".into(),
        out_source_ip: "203.0.113.50".into(),
        protocol: "tcp".into(),
        nat_type: crate::egress_nat::EGRESS_NAT_TYPE_SYMMETRIC.into(),
        enabled: true,
        ..Default::default()
    };
    let competing = EgressNAT {
        id: crate::managed_network_runtime::managed_network_synthetic_id("egress_nat", 999, "vmbr2"),
        parent_interface: "vmbr2".into(),
        child_interface: "tap200i0".into(),
        out_interface: "eno1".into(),
        out_source_ip: "203.0.113.60".into(),
        protocol: "tcp".into(),
        nat_type: crate::egress_nat::EGRESS_NAT_TYPE_SYMMETRIC.into(),
        enabled: true,
        ..Default::default()
    };
    let owner = KernelCandidateOwner { kind: WORKER_KIND_EGRESS_NAT.into(), id };
    let mut first_rule = crate::egress_nat::build_egress_nat_synthetic_rule(&item, "tap100i0", 5501, "tcp");
    let mut second_rule = crate::egress_nat::build_egress_nat_synthetic_rule(&item, "tap100i1", 5502, "tcp");
    crate::procmgr_kernel_plan::annotate_kernel_candidate_rule(&mut first_rule, &owner);
    crate::procmgr_kernel_plan::annotate_kernel_candidate_rule(&mut second_rule, &owner);
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    {
        let mut s = rt.s.lock();
        s.assignments = BTreeMap::from([(first_rule.id, KERNEL_ENGINE_TC.into()), (second_rule.id, KERNEL_ENGINE_TC.into())]);
        s.retained_egress_nats.insert(id, vec![first_rule.clone(), second_rule.clone()]);
    }
    let pm = kernel_reload_pm(&db, &rt, 2);
    pm.state.lock().plans.egress_nat_plans.insert(
        id,
        RuleDataplanePlan { preferred_engine: RULE_ENGINE_KERNEL.into(), kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() },
    );
    mark_kernel_egress_nat_active(&pm, id, &[first_rule.id, second_rule.id]);
    let raw = crate::egress_nat::new_egress_nat_interface_snapshot(
        vec![info("vmbr1", "", "bridge"), info("tap100i0", "vmbr1", "tuntap"), info("vmbr2", "", "bridge"), info("tap200i0", "vmbr2", "tuntap"), info("eno1", "", "device")],
        None,
    );
    let stable = crate::egress_nat::new_egress_nat_interface_snapshot(
        vec![
            info("vmbr1", "", "bridge"),
            info("tap100i0", "vmbr1", "tuntap"),
            info("tap100i1", "vmbr1", "tuntap"),
            info("vmbr2", "", "bridge"),
            info("tap200i0", "vmbr2", "tuntap"),
            info("eno1", "", "device"),
        ],
        None,
    );

    pm.reconcile_managed_network_auto_egress_nats(&[], &[item, competing.clone()], set(&["vmbr1", "vmbr2"]), &raw, &stable, None)
        .unwrap_or_else(|err| panic!("{name}: {err:#}"));
    assert!(pm.state.lock().kernel.kernel_egress_nats.get(&id).copied().unwrap_or(false), "{name}: the negative owner {id} was not retained");
    assert_eq!(rt.s.lock().incremental_calls.len(), 1, "{name}: retaining reconcile calls");
    let retained = retained_on_tc(&rt);
    assert_eq!(retained.len(), 2, "{name}: want both rules of the partially missing owner: {retained:?}");
    let retained_ids: BTreeSet<i64> = retained.iter().map(|rule| rule.id).collect();
    assert!(retained_ids.contains(&first_rule.id) && retained_ids.contains(&second_rule.id), "{name}: {retained_ids:?}, want {} and {}", first_rule.id, second_rule.id);
    let new_rules = rt.s.lock().incremental_calls[0].new_rules.clone();
    assert!(new_rules.is_empty(), "{name}: an attachment was fabricated for the missing tap: {new_rules:?}");
    let plan = pm.state.lock().plans.egress_nat_plans.get(&competing.id).cloned().unwrap_or_default();
    assert!(
        plan.effective_engine == crate::dataplane::RULE_ENGINE_FALLBACK && plan.fallback_reason.contains("capacity"),
        "{name}: the retained entries did not consume the fixed capacity: {plan:?}"
    );
}

// ---- IPv6 parent prefix rotation, seeded by procmgr.go's redistributeWorkers ----

/// The managed network of the IPv6 prefix rotation tests, its interface
/// inventory, and an IPv6 host inventory whose parent prefix the test
/// rotates.
fn ipv6_rotation_pm(managed: Arc<FakeManagedRuntime>, ipv6: Arc<FakeIpv6Runtime>) -> (crate::db::test_support::TestDb, ProcessManager, Arc<Mutex<String>>) {
    let db = open_test_db();
    db_add_managed_network(
        &*db,
        &ManagedNetwork {
            name: "lab".into(),
            bridge_mode: MANAGED_NETWORK_BRIDGE_MODE_CREATE.into(),
            bridge: "vmbr1".into(),
            uplink_interface: "eno1".into(),
            i_pv6_enabled: true,
            i_pv6_parent_interface: "eno1".into(),
            i_pv6_parent_prefix: "240e:390:7681:a470::/64".into(),
            i_pv6_assignment_mode: crate::managed_network_runtime::MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128.into(),
            enabled: true,
            ..Default::default()
        },
    )
    .unwrap();
    set_load_interface_infos_for_egress_nat_tests(Some(Arc::new(|| Ok(vec![info("eno1", "", "device"), info("vmbr1", "", "bridge"), info("tap100i0", "vmbr1", "tap")]))));
    let current_parent_prefix = Arc::new(Mutex::new("240e:390:7681:a470::/64".to_string()));
    {
        let prefix = current_parent_prefix.clone();
        crate::ipv6_assignment::set_load_host_network_interfaces_for_ipv6_assignment_tests(Some(Arc::new(move || {
            let prefix = prefix.lock().clone();
            Ok(vec![crate::host_network::HostNetworkInterface {
                name: "eno1".into(),
                kind: "device".into(),
                addresses: veer_gocompat::json::GoSlice::from_vec(vec![crate::host_network::HostInterfaceAddress {
                    family: crate::ip_family::IP_FAMILY_IPV6.into(),
                    ip: format!("{}1", prefix.strip_suffix("/64").unwrap_or(&prefix)),
                    cidr: prefix.clone(),
                    prefix_len: 64,
                }]),
                ..Default::default()
            }])
        })));
    }
    let pm = ProcessManager {
        db: Some(db.db.clone()),
        cfg: Some(Arc::new(Config { default_engine: crate::dataplane::RULE_ENGINE_AUTO.into(), ..Default::default() })),
        managed_network_runtime: Some(managed),
        ipv6_runtime: Some(ipv6),
        ..ProcessManager::bare()
    };
    (db, pm, current_parent_prefix)
}

// TestReloadManagedNetworkRuntimeOnlyAddrChangeDoesNotSkipIPv6ParentPrefixRotation.
#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn reload_managed_network_runtime_only_addr_change_does_not_skip_ipv6_parent_prefix_rotation() {
    let _guards = loop_test_guards();
    let _reset = ResetHooks;
    let (managed, ipv6) = (Arc::new(FakeManagedRuntime::default()), Arc::new(FakeIpv6Runtime::default()));
    let (_db, pm, current_parent_prefix) = ipv6_rotation_pm(managed.clone(), ipv6.clone());

    pm.redistribute_workers();
    assert_eq!(calls(&managed.reconcile_calls), 1, "managed runtime reconciles after the initial redistribute");
    assert_eq!(calls(&ipv6.reconcile_calls), 1, "ipv6 runtime reconciles after the initial redistribute");
    {
        let items = ipv6.last_items.lock();
        assert_eq!(items.len(), 1, "one generated ipv6 assignment: {items:?}");
        assert_eq!(items[0].parent_prefix, "240e:390:7681:a470::/64");
    }
    let initial_fingerprint = pm.state.lock().managed.managed_runtime_reload_applied_fingerprint.clone();
    assert!(!initial_fingerprint.is_empty(), "the redistribute did not initialize the fingerprint");

    *current_parent_prefix.lock() = "240e:390:7685:3770::/64".into();
    pm.state.lock().managed.managed_runtime_reload_last_request_source = "addr_change".into();
    pm.reload_managed_network_runtime_only().unwrap();
    assert_eq!(calls(&managed.reconcile_calls), 2, "managed runtime refresh after the ipv6 parent prefix rotation");
    assert_eq!(calls(&ipv6.reconcile_calls), 2, "ipv6 runtime refresh after the ipv6 parent prefix rotation");
    {
        let items = ipv6.last_items.lock();
        assert_eq!(items.len(), 1, "one generated ipv6 assignment after the reload: {items:?}");
        assert_eq!(items[0].parent_prefix, "240e:390:7685:3770::/64", "the rotated host prefix");
        assert!(items[0].assigned_prefix.starts_with("240e:390:7685:3770:"), "{} is not rebased under 240e:390:7685:3770::/64", items[0].assigned_prefix);
    }
    assert_ne!(pm.state.lock().managed.managed_runtime_reload_applied_fingerprint, initial_fingerprint, "the ipv6 parent prefix rotation did not refresh the fingerprint");
}

// TestDetectManagedNetworkRuntimeDriftQueuesReloadWhenIPv6ParentPrefixRotates.
#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn detect_managed_network_runtime_drift_queues_reload_when_ipv6_parent_prefix_rotates() {
    let _guards = loop_test_guards();
    let _reset = ResetHooks;
    let (managed, ipv6) = (Arc::new(FakeManagedRuntime::default()), Arc::new(FakeIpv6Runtime::default()));
    let (_db, pm, current_parent_prefix) = ipv6_rotation_pm(managed, ipv6);

    pm.redistribute_workers();
    {
        let st = pm.state.lock();
        assert!(!st.managed.managed_runtime_reload_applied_fingerprint.is_empty(), "the redistribute did not initialize the fingerprint");
        assert!(!st.managed.managed_runtime_reload_pending, "a reload is pending after the initial redistribute");
    }

    *current_parent_prefix.lock() = "240e:390:7685:3770::/64".into();
    pm.detect_managed_network_runtime_drift();
    assert!(pm.state.lock().managed.managed_runtime_reload_pending, "the drift detector did not queue a reload after the ipv6 parent prefix rotation");
    assert_eq!(pm.snapshot_managed_network_runtime_reload_status().last_request_source, "drift_check");
}
