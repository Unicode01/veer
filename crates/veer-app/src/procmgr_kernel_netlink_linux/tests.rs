//! Port of procmgr_kernel_netlink_linux_test.go and
//! procmgr_kernel_netlink_resubscribe_linux_test.go, with root tests of
//! the subscriptions and the link snapshot, and (3c-5)
//! TestPluginNetlinkMonitorDeliversAuthorizedRouteEvent, which runs a
//! plugin through the control runtime.

use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use veer_gocompat::json::GoValue;
use veer_sys::netlink::nl::{IfInfomsg, NlMsghdr};
use veer_sys::netlink::{self, LinkAttrs, LinkKind, Route, RouteUpdate};

use super::*;

fn field<'a>(payload: &'a GoValue, key: &str) -> Option<&'a GoValue> {
    match payload {
        GoValue::Object(map) => map.get(key),
        _ => None,
    }
}

fn text(value: Option<&GoValue>) -> &str {
    match value {
        Some(GoValue::String(s)) => s,
        _ => "",
    }
}

// TestPluginNetlinkRouteEventPayloadResolvesInterfaces.
#[test]
fn plugin_netlink_route_event_payload_resolves_interfaces() {
    let Ok(lo) = netlink::link_by_name("lo") else {
        eprintln!("loopback interface unavailable");
        return;
    };
    let payload = plugin_netlink_route_event_payload(&RouteUpdate {
        ty: RTM_NEWROUTE,
        nl_flags: 0,
        route: Route { family: AF_INET, link_index: lo.attrs.index, table: 254, priority: 10, ..Default::default() },
    });
    assert_eq!(text(field(&payload, "operation")), "update");
    assert_eq!(text(field(&payload, "destination")), "0.0.0.0/0");
    assert_eq!(text(field(&payload, "interface")), "lo");
    assert_eq!(field(&payload, "interface_resolution_complete"), Some(&GoValue::Bool(true)));
    assert_eq!(field(&payload, "interfaces"), Some(&GoValue::Array(vec![GoValue::String("lo".into())])));
    assert_eq!(field(&payload, "table"), Some(&GoValue::Int(254)));
}

// TestPluginNetlinkRouteEventPayloadFailsClosedOnUnknownInterface.
#[test]
fn plugin_netlink_route_event_payload_fails_closed_on_unknown_interface() {
    let payload = plugin_netlink_route_event_payload(&RouteUpdate {
        ty: RTM_DELROUTE,
        nl_flags: 0,
        route: Route { family: AF_INET6, link_index: 1 << 30, ..Default::default() },
    });
    assert_eq!(text(field(&payload, "operation")), "delete");
    assert_eq!(text(field(&payload, "destination")), "::/0");
    assert_eq!(field(&payload, "interface_resolution_complete"), Some(&GoValue::Bool(false)));
    assert_eq!(field(&payload, "interfaces"), Some(&GoValue::Array(Vec::new())));
    // The JSON a plugin gets: sorted keys, Go numbers.
    let json = veer_gocompat::json::marshal_string(&payload).unwrap();
    assert!(json.starts_with(r#"{"destination":"::/0","family":10,"flags":0,"ifindex":1073741824,"interface_resolution_complete":false,"interfaces":[]"#), "{json}");
}

fn link_update(ty: u16, link: Link) -> LinkUpdate {
    LinkUpdate { ifinfomsg: IfInfomsg { index: link.attrs.index, ..Default::default() }, header: NlMsghdr { ty, ..Default::default() }, link }
}

#[test]
fn link_snapshots_and_triggers_follow_go() {
    let mut attrs = LinkAttrs::new();
    attrs.index = 11;
    attrs.name = " ENO2 ".into();
    attrs.master_index = 7;
    attrs.raw_flags = netlink::link::IFF_UP | IFF_LOWER_UP;
    attrs.oper_state = netlink::LinkOperState::UP;
    let link = Link::new(attrs, LinkKind::Device);
    let (index, snapshot) = kernel_netlink_link_snapshot_from_link(&link).unwrap();
    assert_eq!(index, 11);
    assert_eq!(
        snapshot,
        KernelNetlinkLinkSnapshot { name: "eno2".into(), link_type: "device".into(), master_index: 7, admin_up: true, lower_up: true, oper_state: "up".into() }
    );
    assert!(kernel_netlink_link_snapshot_from_link(&Link::new(LinkAttrs::new(), LinkKind::Device)).is_none());

    // A member link: neighbour hints for itself, FDB hints for its master.
    let trigger = kernel_netlink_recovery_trigger_from_link_update(&link_update(RTM_NEWLINK, link.clone()));
    assert!(trigger.has_source("link"));
    assert_eq!(trigger.link_indexes, [11].into());
    assert_eq!(trigger.link_neighbor_interfaces, ["eno2".to_string()].into());
    assert_eq!(trigger.link_fdb_indexes, [7].into());
    assert!(trigger.link_fdb_interfaces.is_empty());

    let payload = plugin_netlink_link_event_payload(&link_update(RTM_DELLINK, link));
    assert_eq!(text(field(&payload, "operation")), "delete");
    assert_eq!(text(field(&payload, "oper_state")), "up");
    assert_eq!(field(&payload, "lower_up"), Some(&GoValue::Bool(true)));

    let mut neigh = netlink::Neigh { link_index: 4, master_index: 9, family: AF_BRIDGE, hardware_addr: Some(vec![2, 0, 0x5e, 0x10, 0, 0x31]), ..Default::default() };
    let fdb = kernel_netlink_recovery_trigger_from_neigh_update("fdb", &NeighUpdate { ty: 28, neigh: neigh.clone() });
    assert_eq!(fdb.link_indexes, [9].into(), "an FDB entry names its bridge");
    assert_eq!(fdb.backend_macs, ["02:00:5e:10:00:31".to_string()].into());
    neigh.ip = Some("198.51.100.31".parse().unwrap());
    let neighbor = kernel_netlink_recovery_trigger_from_neigh_update("neighbor", &NeighUpdate { ty: 28, neigh });
    assert_eq!(neighbor.link_indexes, [4].into());
    assert_eq!(neighbor.backend_ips, ["198.51.100.31".to_string()].into());

    let addr = kernel_netlink_recovery_trigger_from_addr_update(AF_INET6, &[" vmbr1 ".into(), "vmbr1".into(), "".into()]);
    assert_eq!(addr.addr_families, ["ipv6".to_string()].into());
    assert_eq!(addr.interface_names, ["vmbr1".to_string()].into());
    assert_eq!(unique_managed_network_runtime_interface_names(&[" a ".into(), "b".into(), "a".into()]), vec!["a", "b"]);
}

/// Go `fakeKernelNetlinkSubscriptions`: link feeds the test closes, the way
/// the reader closes one after a receive error; the other three are
/// unavailable.
fn fake_kernel_netlink_subscriptions(links: Vec<mpsc::Receiver<LinkUpdate>>) -> (KernelNetlinkSubscriptions, Arc<AtomicI32>) {
    let calls = Arc::new(AtomicI32::new(0));
    let feeds = std::sync::Mutex::new(links.into_iter().map(Some).collect::<Vec<_>>());
    let counter = calls.clone();
    let subscriptions = KernelNetlinkSubscriptions {
        link: Box::new(move |_| {
            let n = counter.fetch_add(1, Ordering::SeqCst) as usize;
            feeds.lock().unwrap().get_mut(n).and_then(Option::take).map(KernelNetlinkFeed::from_receiver)
        }),
        addr: Box::new(|_| None),
        neigh: Box::new(|_| None),
        route: Box::new(|_| None),
        qdisc: Box::new(|_| None),
    };
    (subscriptions, calls)
}

fn wait_until(deadline: Instant, what: &str, mut done: impl FnMut() -> bool) {
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

// TestKernelNetlinkMonitorResubscribesAnEndedSubscription.
#[test]
fn kernel_netlink_monitor_resubscribes_an_ended_subscription() {
    let (first_tx, first) = mpsc::channel(1);
    let (_second_tx, second) = mpsc::channel(1);
    let (subscriptions, calls) = fake_kernel_netlink_subscriptions(vec![first, second]);
    let pm = Arc::new(ProcessManager::bare());
    let stop = Arc::new(Latch::new());
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let task = runtime.spawn(pm.clone().run_kernel_netlink_monitor_with(stop.clone(), subscriptions));

    drop(first_tx); // the subscription ends on a receive error
    let deadline = Instant::now() + Duration::from_secs(5);
    wait_until(deadline, "the monitor did not subscribe again after its link subscription ended", || calls.load(Ordering::SeqCst) >= 2);
    // Changes made while it was down were never seen: both reconciles are due.
    wait_until(deadline, "after subscribing again no reconcile was requested", || {
        let st = pm.state.lock();
        st.redistribute.redistribute_pending && st.managed.managed_runtime_reload_pending
    });
    assert_eq!(pm.state.lock().managed.managed_runtime_reload_last_request_source, "netlink_resubscribe");
    stop.close();
    runtime.block_on(async { tokio::time::timeout(Duration::from_secs(5), task).await }).expect("the monitor did not return after stop").unwrap();
}

// TestKernelNetlinkMonitorDoesNotResubscribeWhenStopping.
#[test]
fn kernel_netlink_monitor_does_not_resubscribe_when_stopping() {
    let (first_tx, first) = mpsc::channel(1);
    let (subscriptions, calls) = fake_kernel_netlink_subscriptions(vec![first]);
    let pm = Arc::new(ProcessManager::bare());
    let stop = Arc::new(Latch::new());
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let task = runtime.spawn(pm.clone().run_kernel_netlink_monitor_with(stop.clone(), subscriptions));
    wait_until(Instant::now() + Duration::from_secs(5), "the monitor did not subscribe", || calls.load(Ordering::SeqCst) >= 1);

    // Stopping closes the subscription too; that is no reason to reopen it.
    stop.close();
    drop(first_tx);
    runtime.block_on(async { tokio::time::timeout(Duration::from_secs(5), task).await }).expect("the monitor did not return after stop").unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let st = pm.state.lock();
    assert!(!st.redistribute.redistribute_pending && !st.managed.managed_runtime_reload_pending, "stopping the monitor requested a reconcile");
    assert!(!pm.netlink_inventory_watched.load(Ordering::SeqCst));
}

#[test]
fn kernel_netlink_monitor_without_subscriptions_returns() {
    let subscriptions = KernelNetlinkSubscriptions { link: Box::new(|_| None), addr: Box::new(|_| None), neigh: Box::new(|_| None), route: Box::new(|_| None), qdisc: Box::new(|_| None) };
    let pm = Arc::new(ProcessManager::bare());
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async { tokio::time::timeout(Duration::from_secs(5), pm.clone().run_kernel_netlink_monitor_with(Arc::new(Latch::new()), subscriptions)).await }).unwrap();
}

/// A dummy link for the root tests; removed when dropped.
struct DummyLink(String);

impl DummyLink {
    fn add(name: &str) -> DummyLink {
        let mut attrs = LinkAttrs::new();
        attrs.name = name.into();
        let _ = netlink::link_del(&Link::new(attrs.clone(), LinkKind::Dummy));
        netlink::link_add(&mut Link::new(attrs, LinkKind::Dummy)).expect("add dummy");
        DummyLink(name.into())
    }

    fn link(&self) -> Link {
        netlink::link_by_name(&self.0).expect("dummy link")
    }
}

impl Drop for DummyLink {
    fn drop(&mut self) {
        if let Ok(link) = netlink::link_by_name(&self.0) {
            let _ = netlink::link_del(&link);
        }
    }
}

// The link snapshot decides which link events reach the recovery: a new
// link, a changed one and a deleted one do, a repeated one does not.
#[test]
#[ignore = "needs root and a private network namespace"]
fn root_should_handle_kernel_netlink_link_update_tracks_snapshots() {
    let dummy = DummyLink::add("vnl3b6a");
    let pm = ProcessManager::bare();
    let link = dummy.link();
    assert!(pm.should_handle_kernel_netlink_link_update(&link_update(RTM_NEWLINK, link.clone())), "a new link");
    assert!(!pm.should_handle_kernel_netlink_link_update(&link_update(RTM_NEWLINK, link.clone())), "an unchanged link");
    netlink::link_set_up(&link).unwrap();
    let up = dummy.link();
    assert!(pm.should_handle_kernel_netlink_link_update(&link_update(RTM_NEWLINK, up.clone())), "a link that came up");
    let index = up.attrs.index as i64;
    assert!(pm.state.lock().kernel_netlink.kernel_netlink_link_states[&index].admin_up);
    // An update without attributes is resolved by its index.
    let bare = LinkUpdate { ifinfomsg: IfInfomsg { index: up.attrs.index, ..Default::default() }, header: NlMsghdr { ty: RTM_NEWLINK, ..Default::default() }, link: Link::new(LinkAttrs::default(), LinkKind::Device) };
    assert!(!pm.should_handle_kernel_netlink_link_update(&bare), "the resolved link is unchanged");
    assert!(pm.should_handle_kernel_netlink_link_update(&link_update(RTM_DELLINK, up)));
    assert!(!pm.state.lock().kernel_netlink.kernel_netlink_link_states.contains_key(&index));
    // The snapshot of all links has the dummy and loopback.
    let states = snapshot_kernel_netlink_link_states().unwrap();
    assert!(states.values().any(|s| s.name == "vnl3b6a") && states.values().any(|s| s.name == "lo"));
    // Index hints resolve to names.
    let mut trigger = new_kernel_netlink_recovery_trigger("link");
    trigger.add_link_index(index);
    trigger.add_link_fdb_index(index);
    let named = normalize_kernel_netlink_recovery_trigger(trigger);
    assert_eq!(named.interface_names, ["vnl3b6a".to_string()].into());
    assert_eq!(named.link_fdb_interfaces, ["vnl3b6a".to_string()].into());
    assert_eq!(collect_ipv6_assignment_related_interface_names(Some(&dummy.link())), vec!["vnl3b6a"]);
}

// The real subscriptions open in a namespace and the monitor reports that it
// follows the inventory until it stops.
#[test]
#[ignore = "needs root and a private network namespace"]
fn root_kernel_netlink_monitor_follows_the_inventory() {
    let pm = Arc::new(ProcessManager::bare());
    let stop = Arc::new(Latch::new());
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let task = runtime.spawn(pm.clone().run_kernel_netlink_monitor(stop.clone()));
    wait_until(Instant::now() + Duration::from_secs(5), "the monitor did not open its link and address subscriptions", || {
        pm.netlink_inventory_watched.load(Ordering::SeqCst)
    });
    stop.close();
    runtime.block_on(async { tokio::time::timeout(Duration::from_secs(5), task).await }).expect("the monitor did not return after stop").unwrap();
    assert!(!pm.netlink_inventory_watched.load(Ordering::SeqCst));

    // The link subscription delivers a new link (the monitor's handlers go
    // on to the managed network reload, a 3b-7 stub, so the feed is read
    // here directly).
    let stop = Arc::new(Latch::new());
    let mut feed = (kernel_netlink_subscribe().link)(&stop).expect("link subscription");
    let dummy = DummyLink::add("vnl3b6b");
    let found = runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(update) = feed.rx.recv().await {
                if update.link.attrs.name == "vnl3b6b" {
                    return Some(update);
                }
            }
            None
        })
        .await
    });
    let update = found.expect("no event for the new link in time").expect("the subscription ended");
    assert_eq!(update.header.ty, RTM_NEWLINK);
    assert_eq!(update.link.attrs.index, dummy.link().attrs.index);
    let pm = ProcessManager::bare();
    assert!(pm.should_handle_kernel_netlink_link_update(&update));
    stop.close();
}

/// Go TestPluginNetlinkMonitorDeliversAuthorizedRouteEvent: a route on a
/// link the plugin may read reaches its `net.route` subscription with the
/// monitor's payload.
#[test]
#[ignore = "needs root and a private network namespace"]
fn root_plugin_netlink_monitor_delivers_authorized_route_event() {
    use crate::plugin_control_runtime::test_support::{
        load_plugin_catalog_with_control_registration_and_state_for_test, new_test_runtime, open_test_db, test_config,
        wait_for_plugin_record_for_test, write_plugin_control_script, write_test_plugin, TempDir,
    };
    use crate::plugin_control_runtime::{PluginControlRuntime, PLUGIN_CONTROL_KV_RESOURCE_ID};

    let name = format!("vrtevt{}", std::process::id() % 100000);
    let dummy = DummyLink::add(&name);
    netlink::link_set_up(&dummy.link()).expect("set disposable dummy link up");
    let (_, destination) = veer_sys::goip::parse_cidr("198.51.100.0/24").unwrap();
    let route = Route { link_index: dummy.link().attrs.index, dst: Some(destination), table: 49001, priority: 77, ..Default::default() };

    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "route_events",
        &format!(
            r#"{{
  "api_version": "v1",
  "id": "route_events",
  "name": "Route Events",
  "version": "1.0.0",
  "kind": "control",
  "control": {{
    "main": "control.js",
    "permissions": ["event", "kv", "net.admin", "plugin.register", "worker"],
    "net_access": [{{"interfaces":["{name}"],"operations":["link.read"]}}]
  }}
}}"#
        ),
    );
    write_plugin_control_script(
        &dir.0,
        "route_events",
        r#"
events.subscribe({id:'routes',topic:'net.route',worker:'routes'});
// The monitor's resync on (re)subscribing is not the route under test.
exports.onEvent = function (ctx) { if (ctx.event.payload.operation !== 'resync') kv.set('last_route', ctx.event.payload); };
"#,
    );
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    let snapshot = rt.reconcile_catalog(&load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db));
    let state = snapshot.state_for("route_events").expect("route event plugin state");
    assert!(state.error.is_empty(), "route event plugin reconcile state = {state:?}");

    let pm = Arc::new(ProcessManager::bare());
    let _ = pm.plugin_control_runtime.set(rt.clone() as Arc<dyn PluginControlRuntime>);
    let stop = Arc::new(Latch::new());
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let task = runtime.spawn(pm.clone().run_kernel_netlink_monitor(stop.clone()));
    std::thread::sleep(Duration::from_millis(150));
    netlink::route_replace(&route).expect("create disposable route");
    let record = wait_for_plugin_record_for_test(&db, "route_events", PLUGIN_CONTROL_KV_RESOURCE_ID, "last_route", Duration::from_secs(2));
    for want in [r#""operation":"update""#.to_string(), r#""destination":"198.51.100.0/24""#.to_string(), format!(r#""interface":"{name}""#), r#""table":49001"#.to_string()] {
        assert!(record.data_json.contains(&want), "route event data = {}, want {want}", record.data_json);
    }
    stop.close();
    runtime.block_on(async { tokio::time::timeout(Duration::from_secs(2), task).await }).expect("netlink monitor did not stop").unwrap();
    let _ = netlink::route_del(&route);
    let _ = rt.close_runtime();
}

/// IPv6 default routes of any table but local and the egress targets'
/// own refresh the targets' next hops; nothing else does.
#[test]
fn ipv6_default_routes_concern_the_egress_targets() {
    use std::net::{IpAddr, Ipv6Addr};
    use veer_sys::goip::IpNet;
    use veer_sys::netlink::route::RT_TABLE_LOCAL;

    let update = |family: i32, dst: Option<IpNet>, table: i32| RouteUpdate {
        ty: RTM_NEWROUTE,
        nl_flags: 0,
        route: Route { family, dst, table, ..Default::default() },
    };
    let v6_default = Some(IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0));
    let v6_prefix = Some(IpNet::new("2001:db8::".parse().unwrap(), 64));
    assert!(route_update_concerns_egress_targets_v6(&update(AF_INET6, None, 254)));
    assert!(route_update_concerns_egress_targets_v6(&update(AF_INET6, v6_default, 12001)));
    assert!(!route_update_concerns_egress_targets_v6(&update(AF_INET6, v6_prefix, 254)));
    assert!(!route_update_concerns_egress_targets_v6(&update(AF_INET, None, 254)));
    assert!(!route_update_concerns_egress_targets_v6(&update(AF_INET6, None, RT_TABLE_LOCAL)));
    let target_table = crate::dataplane_policy::egress_target_ipv6_table(2) as i32;
    assert!(!route_update_concerns_egress_targets_v6(&update(AF_INET6, None, target_table)));
}
