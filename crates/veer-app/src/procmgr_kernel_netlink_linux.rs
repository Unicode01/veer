//! Port of internal/app/procmgr_kernel_netlink_linux.go: the netlink
//! monitor. It follows link, address, neighbour and route changes, feeds
//! them to the kernel dataplane recovery, the managed networks, the DHCP and
//! RA servers and the plugins' `net.*` events, and opens a subscription
//! that ended (ENOBUFS after a burst) again with backoff.
//!
//! The monitor is a tokio task selecting over the five subscriptions (the
//! veer-sys readers run on threads of their own); each event's handling
//! looks links up and may take the manager's locks, so it runs on a
//! blocking thread, one event at a time as in Go. The recovery loop
//! (procmgr_kernel_netlink.rs) is a second task.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, Notify};
use veer_gocompat::json::GoValue;
use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};
use veer_sys::netlink::nl::{RTM_DELLINK, RTM_DELNEIGH, RTM_DELROUTE, RTM_NEWLINK, RTM_NEWROUTE};
use veer_sys::netlink::subscribe::{self, LinkUpdate, SubscribeOptions, Subscription};
use veer_sys::netlink::qdisc::QdiscUpdate;
use veer_sys::netlink::{self, AddrUpdate, Link, NeighUpdate, RouteUpdate, AF_BRIDGE, AF_INET, AF_INET6};

use crate::config::go_trim_space;
use crate::dataplane::normalize_kernel_transient_fallback_interface;
use crate::ip_family::{is_visible_interface_ip, IP_FAMILY_IPV4, IP_FAMILY_IPV6};
use crate::kernel_runtime_xdp_bridge_linux::{is_valid_hardware_addr, is_xdp_bridge_link};
use crate::procmgr::{Latch, ProcessManager};
use crate::procmgr_kernel_netlink::{
    apply_kernel_netlink_link_state_update, new_kernel_netlink_recovery_trigger, KernelNetlinkLinkSnapshot, KernelNetlinkRecoveryTrigger,
};

pub use pending::*;

/// IFF_LOWER_UP (the carrier).
const IFF_LOWER_UP: u32 = 0x10000;

/// Go `kernelNetlinkReceiveBuffer`: a burst of route or neighbour changes
/// (a routing feed converging, a bridge flushing its FDB) can outrun a
/// subscription's socket buffer; the kernel then fails the next receive
/// with ENOBUFS and the subscription ends. The buffer is sized for such
/// bursts, and a subscription that ends anyway is opened again.
pub const KERNEL_NETLINK_RECEIVE_BUFFER: i32 = 4 << 20;
/// Go `kernelNetlinkResubscribeMin`.
pub const KERNEL_NETLINK_RESUBSCRIBE_MIN: Duration = Duration::from_secs(1);
/// Go `kernelNetlinkResubscribeMax`.
pub const KERNEL_NETLINK_RESUBSCRIBE_MAX: Duration = Duration::from_secs(30);

/// How long a change of the IPv6 routes waits for the others of its burst
/// before the terminal table's local networks are read again.
const DEVICE_NETS_SETTLE: Duration = Duration::from_millis(500);

/// One subscription's updates; dropping it closes the subscription.
pub struct KernelNetlinkFeed<T> {
    pub rx: mpsc::Receiver<T>,
    pub subscription: Option<Subscription>,
}

impl<T> KernelNetlinkFeed<T> {
    /// A feed without a netlink subscription behind it (tests).
    pub fn from_receiver(rx: mpsc::Receiver<T>) -> KernelNetlinkFeed<T> {
        KernelNetlinkFeed { rx, subscription: None }
    }
}

type Subscribe<T> = Box<dyn Fn(&Arc<Latch>) -> Option<KernelNetlinkFeed<T>> + Send + Sync>;

/// Go `kernelNetlinkSubscriptions`: opens the monitor's subscriptions;
/// `None` means unavailable. Tests replace it. `qdisc` is not in Go: it
/// lets the bridge port mirror see shaping put on a bridge at once.
pub struct KernelNetlinkSubscriptions {
    pub link: Subscribe<LinkUpdate>,
    pub addr: Subscribe<AddrUpdate>,
    pub neigh: Subscribe<NeighUpdate>,
    pub route: Subscribe<RouteUpdate>,
    pub qdisc: Subscribe<QdiscUpdate>,
}

/// Go `kernelNetlinkErrorCallback`: logs a subscription's errors unless the
/// monitor is stopping.
fn kernel_netlink_error_callback(kind: &'static str, stop: Arc<Latch>) -> Box<dyn Fn(anyhow::Error) + Send + Sync> {
    Box::new(move |err| {
        if stop.is_closed() {
            return;
        }
        log::printf!("kernel dataplane netlink: {kind} monitor error: {err:#}");
    })
}

fn subscribe_options(kind: &'static str, stop: &Arc<Latch>) -> SubscribeOptions<'static> {
    SubscribeOptions {
        error_callback: Some(kernel_netlink_error_callback(kind, stop.clone())),
        receive_buffer_size: KERNEL_NETLINK_RECEIVE_BUFFER,
        receive_buffer_force_size: true,
        ..Default::default()
    }
}

fn open_feed<T>(
    kind: &'static str,
    capacity: usize,
    stop: &Arc<Latch>,
    open: fn(mpsc::Sender<T>, SubscribeOptions<'_>) -> anyhow::Result<Subscription>,
) -> Option<KernelNetlinkFeed<T>> {
    let (tx, rx) = mpsc::channel(capacity);
    match open(tx, subscribe_options(kind, stop)) {
        Ok(subscription) => Some(KernelNetlinkFeed { rx, subscription: Some(subscription) }),
        Err(err) => {
            log::printf!("kernel dataplane netlink: {kind} monitor unavailable: {err:#}");
            None
        }
    }
}

/// Go `kernelNetlinkSubscribe`: the real subscriptions.
pub fn kernel_netlink_subscribe() -> KernelNetlinkSubscriptions {
    KernelNetlinkSubscriptions {
        link: Box::new(|stop| open_feed("link", 16, stop, subscribe::link_subscribe_with_options)),
        addr: Box::new(|stop| open_feed("address", 16, stop, subscribe::addr_subscribe_with_options)),
        neigh: Box::new(|stop| open_feed("neighbor", 32, stop, subscribe::neigh_subscribe_with_options)),
        route: Box::new(|stop| open_feed("route", 32, stop, subscribe::route_subscribe_with_options)),
        qdisc: Box::new(|stop| open_feed("qdisc", 16, stop, subscribe::qdisc_subscribe_with_options)),
    }
}

/// The next update of a feed; never for a feed that is not open.
async fn recv_feed<T>(feed: &mut Option<KernelNetlinkFeed<T>>) -> Option<T> {
    match feed {
        Some(feed) => feed.rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Clears the inventory-watched flags when the monitor ends (Go's defer).
struct WatchedReset<'a>(&'a ProcessManager);

impl Drop for WatchedReset<'_> {
    fn drop(&mut self) {
        self.0.netlink_inventory_watched.store(false, Ordering::SeqCst);
        set_netservice_interface_events(false);
        // The drift check polls again: every 10 s, not every 5 minutes.
        self.0.wake_monitor();
    }
}

impl ProcessManager {
    /// Go `startKernelNetlinkMonitor`: snapshots the links, then starts the
    /// recovery loop, the monitor and the plugin net event monitors on the
    /// current tokio runtime. It blocks briefly (a link dump); call it on a
    /// blocking thread of the runtime. A second call does nothing.
    pub fn start_kernel_netlink_monitor(self: &Arc<Self>) {
        let link_states = match snapshot_kernel_netlink_link_states() {
            Ok(states) => states,
            Err(err) => {
                log::printf!("kernel dataplane netlink: link state snapshot unavailable: {err:#}");
                BTreeMap::new()
            }
        };
        let (stop, wake) = {
            let mut st = self.state.lock();
            if st.kernel_netlink.kernel_netlink_stop.is_some() {
                return;
            }
            let stop = Arc::new(Latch::new());
            let wake = Arc::new(Notify::new());
            st.kernel_netlink.kernel_netlink_stop = Some(stop.clone());
            st.kernel_netlink.kernel_netlink_recover_wake = Some(wake.clone());
            st.kernel_netlink.kernel_netlink_link_states = link_states;
            (stop, wake)
        };
        let runtime = tokio::runtime::Handle::current();
        runtime.spawn(self.clone().run_kernel_netlink_recovery_loop(stop.clone(), wake));
        runtime.spawn(self.clone().run_kernel_netlink_monitor(stop.clone()));
        self.start_plugin_net_event_monitors(stop);
    }

    /// Go `stopKernelNetlinkMonitor`.
    pub fn stop_kernel_netlink_monitor(&self) {
        let stop = {
            let mut st = self.state.lock();
            let netlink = &mut st.kernel_netlink;
            let stop = netlink.kernel_netlink_stop.take();
            netlink.kernel_netlink_recover_wake = None;
            netlink.kernel_netlink_recover_pending = false;
            netlink.kernel_netlink_recover_source.clear();
            netlink.kernel_netlink_recover_summary.clear();
            netlink.kernel_netlink_recover_trigger = KernelNetlinkRecoveryTrigger::default();
            netlink.kernel_netlink_recover_requested_at = GoTime::default();
            netlink.kernel_netlink_link_states = BTreeMap::new();
            stop
        };
        if let Some(stop) = stop {
            stop.close();
        }
    }

    /// Go `runKernelNetlinkMonitor` with the real subscriptions.
    pub async fn run_kernel_netlink_monitor(self: Arc<Self>, stop: Arc<Latch>) {
        self.run_kernel_netlink_monitor_with(stop, kernel_netlink_subscribe()).await
    }

    /// Go `runKernelNetlinkMonitor`: follows link, address, neighbour and
    /// route changes. A subscription that ends is opened again with
    /// backoff, and once one is back the dataplane and the managed networks
    /// are reconciled in full: changes made while it was down were never
    /// seen.
    pub async fn run_kernel_netlink_monitor_with(self: Arc<Self>, stop: Arc<Latch>, subscribe: KernelNetlinkSubscriptions) {
        let mut link = (subscribe.link)(&stop);
        let mut addr = (subscribe.addr)(&stop);
        let mut neigh = (subscribe.neigh)(&stop);
        let mut route = (subscribe.route)(&stop);
        let mut qdisc = (subscribe.qdisc)(&stop);
        if link.is_none() && addr.is_none() && neigh.is_none() && route.is_none() && qdisc.is_none() {
            return;
        }
        // Checks that would otherwise poll the interface inventory trust the
        // link and address events only while both subscriptions are open.
        let watched = |pm: &ProcessManager, ok: bool| {
            pm.netlink_inventory_watched.store(ok, Ordering::SeqCst);
            set_netservice_interface_events(ok);
            if !ok {
                pm.wake_monitor();
            }
        };
        watched(&self, link.is_some() && addr.is_some());
        let _reset = WatchedReset(&self);

        // The subscriptions that ended and wait to be opened again; one that
        // was unavailable from the start is not retried.
        let mut lost: BTreeSet<&'static str> = BTreeSet::new();
        let mut backoff = KERNEL_NETLINK_RESUBSCRIBE_MIN;
        let mut retry: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
        // The terminal table's local networks: read again once at the end of
        // the wait, beside this loop, since a reconcile can hold that up.
        let mut device_nets: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
        let mut device_nets_task: Option<tokio::task::JoinHandle<()>> = None;

        macro_rules! ended {
            ($kind:expr) => {{
                if stop.is_closed() {
                    return;
                }
                log::printf!("kernel dataplane netlink: {} monitor ended; subscribing again", $kind);
                lost.insert($kind);
                watched(&self, link.is_some() && addr.is_some());
                if retry.is_none() {
                    retry = Some(Box::pin(tokio::time::sleep(backoff)));
                }
            }};
        }

        loop {
            tokio::select! {
                _ = stop.wait() => return,
                _ = async { device_nets.as_mut().expect("refresh armed").await }, if device_nets.is_some() => {
                    device_nets = None;
                    if device_nets_task.as_ref().is_some_and(|task| !task.is_finished()) {
                        device_nets = Some(Box::pin(tokio::time::sleep(DEVICE_NETS_SETTLE)));
                    } else if let Some(runtime) = self.kernel_runtime.clone() {
                        device_nets_task = Some(tokio::task::spawn_blocking(move || runtime.refresh_device_nets_v6()));
                    }
                }
                _ = async { retry.as_mut().expect("retry armed").await }, if retry.is_some() => {
                    retry = None;
                    let mut restored = false;
                    if lost.contains("link") {
                        link = (subscribe.link)(&stop);
                        if link.is_some() {
                            lost.remove("link");
                            restored = true;
                        }
                    }
                    if lost.contains("address") {
                        addr = (subscribe.addr)(&stop);
                        if addr.is_some() {
                            lost.remove("address");
                            restored = true;
                        }
                    }
                    if lost.contains("neighbor") {
                        neigh = (subscribe.neigh)(&stop);
                        if neigh.is_some() {
                            lost.remove("neighbor");
                            restored = true;
                        }
                    }
                    if lost.contains("route") {
                        route = (subscribe.route)(&stop);
                        if route.is_some() {
                            lost.remove("route");
                            restored = true;
                        }
                    }
                    if lost.contains("qdisc") {
                        qdisc = (subscribe.qdisc)(&stop);
                        if qdisc.is_some() {
                            lost.remove("qdisc");
                            restored = true;
                        }
                    }
                    if !lost.is_empty() {
                        backoff = (backoff * 2).min(KERNEL_NETLINK_RESUBSCRIBE_MAX);
                        retry = Some(Box::pin(tokio::time::sleep(backoff)));
                    } else {
                        backoff = KERNEL_NETLINK_RESUBSCRIBE_MIN;
                    }
                    if restored {
                        log::printf!("kernel dataplane netlink: monitor subscribed again; reconciling what it missed");
                        let pm = self.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            pm.request_redistribute_workers(GoDuration(0));
                            pm.request_managed_network_runtime_reload_with_source(GoDuration(0), "netlink_resubscribe", &[]);
                            pm.note_managed_runtime_inputs_changed();
                            note_netservice_interface_change();
                            pm.publish_plugin_net_resync("netlink_resubscribe");
                        })
                        .await;
                        watched(&self, link.is_some() && addr.is_some());
                    }
                }
                update = recv_feed(&mut link), if link.is_some() => match update {
                    None => {
                        link = None;
                        ended!("link");
                    }
                    Some(update) => {
                        if update.header.ty == RTM_NEWLINK || update.header.ty == RTM_DELLINK {
                            let pm = self.clone();
                            let _ = tokio::task::spawn_blocking(move || pm.handle_kernel_netlink_link_event(update)).await;
                        }
                    }
                },
                update = recv_feed(&mut addr), if addr.is_some() => match update {
                    None => {
                        addr = None;
                        ended!("address");
                    }
                    Some(update) => {
                        let pm = self.clone();
                        let _ = tokio::task::spawn_blocking(move || pm.handle_kernel_netlink_addr_event(update)).await;
                    }
                },
                update = recv_feed(&mut neigh), if neigh.is_some() => match update {
                    None => {
                        neigh = None;
                        ended!("neighbor");
                    }
                    Some(update) => {
                        let pm = self.clone();
                        let _ = tokio::task::spawn_blocking(move || pm.handle_kernel_netlink_neigh_event(update)).await;
                    }
                },
                update = recv_feed(&mut route), if route.is_some() => match update {
                    None => {
                        route = None;
                        ended!("route");
                    }
                    Some(update) => {
                        if update.ty == RTM_NEWROUTE || update.ty == RTM_DELROUTE {
                            if device_nets.is_none() && self.enabled_device_table().is_some() && crate::kernel_device_v6_linux::device_nets_v6_route_change(&update) {
                                device_nets = Some(Box::pin(tokio::time::sleep(DEVICE_NETS_SETTLE)));
                            }
                            let pm = self.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                if route_update_concerns_egress_targets_v6(&update) {
                                    pm.refresh_kernel_egress_routes_v6();
                                }
                                pm.publish_plugin_system_event_for(PLUGIN_EVENT_TOPIC_NET_ROUTE, || plugin_netlink_route_event_payload(&update));
                            })
                            .await;
                        }
                    }
                },
                update = recv_feed(&mut qdisc), if qdisc.is_some() => match update {
                    None => {
                        qdisc = None;
                        ended!("qdisc");
                    }
                    Some(update) => {
                        // Only a root qdisc, a filter on a qdisc or fq (the
                        // queues of mq) can matter; the check reads no
                        // kernel state.
                        if update.is_root() || update.is_filter() || update.qdisc.kind == "fq" {
                            let pm = self.clone();
                            let _ = tokio::task::spawn_blocking(move || pm.handle_kernel_netlink_qdisc_event(update)).await;
                        }
                    }
                },
            }
        }
    }

    /// The link branch of Go's monitor loop. It blocks.
    fn handle_kernel_netlink_link_event(&self, update: LinkUpdate) {
        // Any link change can matter to a DHCP or RA socket, the managed
        // network fingerprint or a plugin repairing its boundary, an MTU,
        // MAC or GSO change included; only a change to the link snapshot
        // reaches the dataplane recovery.
        self.note_managed_runtime_inputs_changed();
        note_netservice_interface_change();
        self.publish_plugin_system_event_for(PLUGIN_EVENT_TOPIC_NET_LINK, || plugin_netlink_link_event_payload(&update));
        if let Some(runtime) = self.kernel_runtime.as_deref() {
            let bridge_or_vlan = matches!(update.link.kind, netlink::LinkKind::Bridge(_) | netlink::LinkKind::Vlan(_));
            runtime.note_bridge_link(update.ifinfomsg.index, update.header.ty == RTM_DELLINK, update.link.attrs.master_index, bridge_or_vlan);
        }
        // A port that joined or left a LAN bridge, or an interface that came
        // or went, can change which rate limits are paced.
        self.refresh_device_pacing();
        self.note_receive_steering_link(update.ifinfomsg.index, update.link.attrs.master_index, update.header.ty == RTM_DELLINK);
        if !self.should_handle_kernel_netlink_link_update(&update) {
            return;
        }
        self.handle_ipv6_assignment_link_update(&update);
        self.handle_kernel_netlink_recovery_trigger(kernel_netlink_recovery_trigger_from_link_update(&update));
    }

    /// A qdisc event, not in Go: the bridge port mirror makes a whole pass
    /// when a root qdisc came or went on a bridge it knows (3.5 of
    /// docs/plugins/qos/DESIGN.md), the LAN sender marks follow the shapers
    /// that read them (5.2 there), and the device table's rate limits
    /// follow fq (3.6 of docs/DEVICES.md). It blocks for that, never for a
    /// reconcile.
    fn handle_kernel_netlink_qdisc_event(&self, update: QdiscUpdate) {
        if let Some(runtime) = self.kernel_runtime.as_deref().filter(|_| update.is_root() || update.is_filter()) {
            if update.is_root() {
                runtime.note_bridge_qdisc(update.qdisc.ifindex, update.qdisc.parent);
            }
            runtime.note_shaper_classifiers();
        }
        // fq coming or going decides which rate limits are paced.
        if update.is_root() || update.qdisc.kind == "fq" {
            self.refresh_device_pacing();
        }
    }

    /// The address branch of Go's monitor loop. It blocks.
    fn handle_kernel_netlink_addr_event(&self, update: AddrUpdate) {
        // Any address change can matter to a DHCP or RA socket; only visible
        // ones reach the managed networks and plugins.
        note_netservice_interface_change();
        if !is_visible_interface_ip(Some(&update.link_address.ip)) {
            return;
        }
        self.note_managed_runtime_inputs_changed();
        self.publish_plugin_system_event_for(PLUGIN_EVENT_TOPIC_NET_ADDR, || plugin_netlink_addr_event_payload(&update));
        self.handle_ipv6_assignment_addr_update(&update);
    }

    /// The neighbour branch of Go's monitor loop. It blocks.
    fn handle_kernel_netlink_neigh_event(&self, update: NeighUpdate) {
        self.publish_plugin_system_event_for(PLUGIN_EVENT_TOPIC_NET_NEIGH, || plugin_netlink_neigh_event_payload(&update));
        if let (Some(runtime), Some(entry)) =
            (self.kernel_runtime.as_deref(), crate::kernel_tc_bridge_ports_linux::bridge_fdb_entry(&update.neigh))
        {
            runtime.note_bridge_fdb(update.ty == netlink::nl::RTM_DELNEIGH, &entry);
        }
        self.note_device_neighbour(
            update.ty == netlink::nl::RTM_DELNEIGH,
            update.neigh.link_index,
            update.neigh.family,
            update.neigh.state,
            update.neigh.hardware_addr.as_deref(),
        );
        let source = if update.neigh.family == AF_BRIDGE { "fdb" } else { "neighbor" };
        self.handle_kernel_netlink_recovery_trigger(kernel_netlink_recovery_trigger_from_neigh_update(source, &update));
    }

    /// Go `handleIPv6AssignmentLinkUpdate`: the managed networks reload for
    /// a link that changed, and a guest tap that came back is not mistaken
    /// for an echo of a reload. It blocks.
    pub fn handle_ipv6_assignment_link_update(&self, update: &LinkUpdate) {
        let deleted = update.header.ty == RTM_DELLINK;
        let mut name = go_trim_space(&update.link.attrs.name).to_string();
        let mut related_names = collect_ipv6_assignment_related_interface_names(Some(&update.link));
        if name.is_empty() && update.ifinfomsg.index > 0 && !deleted {
            if let Ok(resolved) = netlink::link_by_index(update.ifinfomsg.index) {
                name = go_trim_space(&resolved.attrs.name).to_string();
                related_names.extend(collect_ipv6_assignment_related_interface_names(Some(&resolved)));
            }
        }
        let master_index = update.link.attrs.master_index as i64;
        if crate::edition::MANAGED_NET && !deleted && master_index > 0 {
            // Not left to the reload: the guest asks for its gateway as soon
            // as it is connected.
            for bridge in related_names.iter().filter(|related| **related != name) {
                if let Err(err) = veer_netservice::note_guest_port(&name, bridge) {
                    log::printf!("managed network: firewall bridge behind {name}: {err:#}");
                }
            }
        }
        if self.note_managed_runtime_link_lifecycle(&name, update.ifinfomsg.index as i64, master_index, deleted) {
            // The interface appeared, went away or moved to another master:
            // the suppression after a reload only hides echoes of its own
            // changes, and a restarted guest's tap often comes back within
            // that window.
            self.clear_managed_network_runtime_reload_suppression(&[name.clone()]);
        }
        if !self.request_managed_network_runtime_reload_for_relevant_interfaces("link_change", &related_names) && !name.is_empty() {
            self.request_managed_network_runtime_reload_for_relevant_interfaces("link_change", &[name]);
        }
    }

    /// Go `handleIPv6AssignmentAddrUpdate`. It blocks.
    pub fn handle_ipv6_assignment_addr_update(&self, update: &AddrUpdate) {
        let mut name = String::new();
        let mut related_names = Vec::new();
        if update.link_index > 0 {
            if let Ok(link) = netlink::link_by_index(update.link_index) {
                name = go_trim_space(&link.attrs.name).to_string();
                related_names = collect_ipv6_assignment_related_interface_names(Some(&link));
            }
        }
        let family = if veer_sys::goip::to4(&update.link_address.ip).is_some() { AF_INET } else { AF_INET6 };
        self.handle_visible_interface_addr_update(family, &name, &related_names);
    }

    /// Go `handleVisibleInterfaceAddrUpdate`.
    pub fn handle_visible_interface_addr_update(&self, family: i32, name: &str, related_names: &[String]) {
        const RELOAD_SOURCE: &str = "addr_change";
        if !self.request_managed_network_runtime_reload_for_relevant_interfaces(RELOAD_SOURCE, related_names) && !name.is_empty() {
            self.request_managed_network_runtime_reload_for_relevant_interfaces(RELOAD_SOURCE, &[name.to_string()]);
        }
        let mut names = related_names.to_vec();
        names.push(name.to_string());
        self.handle_kernel_netlink_recovery_trigger(kernel_netlink_recovery_trigger_from_addr_update(family, &names));
    }

    /// Go `shouldHandleKernelNetlinkLinkUpdate`: whether the link's
    /// snapshot changed (or it appeared or went away). It may look the link
    /// up (netlink).
    pub fn should_handle_kernel_netlink_link_update(&self, update: &LinkUpdate) -> bool {
        let deleted = update.header.ty == RTM_DELLINK;
        let mut link = Some(update.link.clone());
        if update.link.attrs.index <= 0 && update.ifinfomsg.index > 0 && !deleted {
            if let Ok(resolved) = netlink::link_by_index(update.ifinfomsg.index) {
                link = Some(resolved);
            }
        }
        let parsed = link.as_ref().and_then(kernel_netlink_link_snapshot_from_link);
        let index = match &parsed {
            Some((index, _)) => *index,
            None if update.ifinfomsg.index > 0 => update.ifinfomsg.index as i64,
            None => 0,
        };
        let mut st = self.state.lock();
        let states = &mut st.kernel_netlink.kernel_netlink_link_states;
        if deleted {
            return apply_kernel_netlink_link_state_update(states, index, KernelNetlinkLinkSnapshot::default(), true);
        }
        match parsed {
            None => true,
            Some((_, snapshot)) => apply_kernel_netlink_link_state_update(states, index, snapshot, false),
        }
    }
}

/// Go `pluginNetlinkLinkEventPayload`.
pub fn plugin_netlink_link_event_payload(update: &LinkUpdate) -> GoValue {
    let mut payload: BTreeMap<String, GoValue> = BTreeMap::new();
    let operation = if update.header.ty == RTM_DELLINK { "delete" } else { "update" };
    payload.insert("operation".into(), operation.into());
    payload.insert("ifindex".into(), GoValue::Int(update.ifinfomsg.index as i64));
    let attrs = &update.link.attrs;
    payload.insert("ifindex".into(), GoValue::Int(attrs.index as i64));
    payload.insert("name".into(), attrs.name.clone().into());
    payload.insert("type".into(), update.link.link_type().into());
    payload.insert("master_index".into(), GoValue::Int(attrs.master_index as i64));
    payload.insert("parent_index".into(), GoValue::Int(attrs.parent_index as i64));
    payload.insert("admin_up".into(), GoValue::Bool(attrs.raw_flags & netlink::link::IFF_UP != 0));
    payload.insert("lower_up".into(), GoValue::Bool(attrs.raw_flags & IFF_LOWER_UP != 0));
    payload.insert("oper_state".into(), attrs.oper_state.to_string().to_lowercase().into());
    GoValue::Object(payload)
}

/// The name of the link with this index, when it can be read.
fn link_name_by_index(index: i32) -> Option<String> {
    netlink::link_by_index(index).ok().map(|link| link.attrs.name)
}

/// Go `pluginNetlinkAddrEventPayload`.
pub fn plugin_netlink_addr_event_payload(update: &AddrUpdate) -> GoValue {
    let mut payload: BTreeMap<String, GoValue> = BTreeMap::new();
    payload.insert("operation".into(), if update.new_addr { "update" } else { "delete" }.into());
    payload.insert("ifindex".into(), GoValue::Int(update.link_index as i64));
    payload.insert("address".into(), update.link_address.to_string().into());
    payload.insert("flags".into(), GoValue::Int(update.flags as i64));
    payload.insert("scope".into(), GoValue::Int(update.scope as i64));
    if let Some(name) = link_name_by_index(update.link_index) {
        payload.insert("interface".into(), name.into());
    }
    GoValue::Object(payload)
}

/// Go `pluginNetlinkNeighEventPayload`.
pub fn plugin_netlink_neigh_event_payload(update: &NeighUpdate) -> GoValue {
    let neigh = &update.neigh;
    let mut payload: BTreeMap<String, GoValue> = BTreeMap::new();
    payload.insert("operation".into(), if update.ty == RTM_DELNEIGH { "delete" } else { "update" }.into());
    payload.insert("ifindex".into(), GoValue::Int(neigh.link_index as i64));
    payload.insert("master_index".into(), GoValue::Int(neigh.master_index as i64));
    payload.insert("family".into(), GoValue::Int(neigh.family as i64));
    payload.insert("state".into(), GoValue::Int(neigh.state as i64));
    payload.insert("type".into(), GoValue::Int(update.ty as i64));
    if let Some(ip) = &neigh.ip {
        payload.insert("ip".into(), veer_sys::goip::ip_string(ip).into());
    }
    if let Some(mac) = &neigh.hardware_addr {
        payload.insert("mac".into(), veer_sys::goip::hardware_addr_string(mac).into());
    }
    if let Some(name) = link_name_by_index(neigh.link_index) {
        payload.insert("interface".into(), name.into());
    }
    GoValue::Object(payload)
}

/// Whether a route change may move the next hop of an egress target that
/// routes IPv6: an IPv6 default route of any table but the targets' own
/// and the local one (crate::kernel_egress_route_v6_linux).
pub fn route_update_concerns_egress_targets_v6(update: &RouteUpdate) -> bool {
    let route = &update.route;
    route.family == AF_INET6
        && route.dst.is_none_or(|dst| dst.prefix_len == 0)
        && route.table != veer_sys::netlink::route::RT_TABLE_LOCAL
        && !crate::kernel_egress_route_v6_linux::is_egress_route_v6_table(route.table)
}

/// Go `pluginNetlinkRouteEventPayload`: the route, with the names of the
/// interfaces it uses; `interface_resolution_complete` is false when any
/// cannot be named (plugins then treat it as unknown).
pub fn plugin_netlink_route_event_payload(update: &RouteUpdate) -> GoValue {
    let route = &update.route;
    let mut payload: BTreeMap<String, GoValue> = BTreeMap::new();
    payload.insert("operation".into(), if update.ty == RTM_DELROUTE { "delete" } else { "update" }.into());
    payload.insert("family".into(), GoValue::Int(route.family as i64));
    payload.insert("table".into(), GoValue::Int(route.table as i64));
    payload.insert("protocol".into(), GoValue::Int(route.protocol as i64));
    payload.insert("scope".into(), GoValue::Int(route.scope as i64));
    payload.insert("type".into(), GoValue::Int(route.ty as i64));
    payload.insert("priority".into(), GoValue::Int(route.priority as i64));
    payload.insert("flags".into(), GoValue::Int(route.flags as i64));
    payload.insert("nl_flags".into(), GoValue::Int(update.nl_flags as i64));
    payload.insert("tos".into(), GoValue::Int(route.tos as i64));
    match &route.dst {
        Some(dst) => {
            payload.insert("destination".into(), dst.to_string().into());
        }
        None if route.family == AF_INET => {
            payload.insert("destination".into(), "0.0.0.0/0".into());
        }
        None if route.family == AF_INET6 => {
            payload.insert("destination".into(), "::/0".into());
        }
        None => {}
    }
    if let Some(src) = &route.src {
        payload.insert("source".into(), veer_sys::goip::ip_string(src).into());
    }
    if let Some(gw) = &route.gw {
        payload.insert("gateway".into(), veer_sys::goip::ip_string(gw).into());
    }
    if route.mtu > 0 {
        payload.insert("mtu".into(), GoValue::Int(route.mtu as i64));
    }

    let mut interface_names: Vec<String> = Vec::new();
    let mut resolution_complete = true;
    let mut add_interface = |index: i32| -> String {
        if index <= 0 {
            resolution_complete = false;
            return String::new();
        }
        let name = match netlink::link_by_index(index) {
            Ok(link) if !go_trim_space(&link.attrs.name).is_empty() => go_trim_space(&link.attrs.name).to_string(),
            _ => {
                resolution_complete = false;
                return String::new();
            }
        };
        if !interface_names.contains(&name) {
            interface_names.push(name.clone());
        }
        name
    };
    if route.link_index > 0 {
        payload.insert("ifindex".into(), GoValue::Int(route.link_index as i64));
        let name = add_interface(route.link_index);
        if !name.is_empty() {
            payload.insert("interface".into(), name.into());
        }
    }
    if !route.multi_path.is_empty() {
        let mut paths = Vec::with_capacity(route.multi_path.len());
        for next_hop in &route.multi_path {
            let mut path: BTreeMap<String, GoValue> = BTreeMap::new();
            path.insert("ifindex".into(), GoValue::Int(next_hop.link_index as i64));
            path.insert("hops".into(), GoValue::Int(next_hop.hops as i64));
            path.insert("flags".into(), GoValue::Int(next_hop.flags as i64));
            let name = add_interface(next_hop.link_index);
            if !name.is_empty() {
                path.insert("interface".into(), name.into());
            }
            if let Some(gw) = &next_hop.gw {
                path.insert("gateway".into(), veer_sys::goip::ip_string(gw).into());
            }
            paths.push(GoValue::Object(path));
        }
        payload.insert("multipath".into(), GoValue::Array(paths));
    }
    if interface_names.is_empty() {
        resolution_complete = false;
    }
    payload.insert("interfaces".into(), GoValue::Array(interface_names.into_iter().map(GoValue::from).collect()));
    payload.insert("interface_resolution_complete".into(), GoValue::Bool(resolution_complete));
    GoValue::Object(payload)
}

/// Go `collectIPv6AssignmentRelatedInterfaceNames`: the link, its master
/// and its parent. It looks links up (netlink).
pub fn collect_ipv6_assignment_related_interface_names(link: Option<&Link>) -> Vec<String> {
    let Some(link) = link else { return Vec::new() };
    let mut related_names = Vec::with_capacity(3);
    let name = go_trim_space(&link.attrs.name);
    if !name.is_empty() {
        related_names.push(name.to_string());
    }
    for index in [link.attrs.master_index, link.attrs.parent_index] {
        if index > 0 {
            if let Some(name) = link_name_by_index(index) {
                let name = go_trim_space(&name);
                if !name.is_empty() {
                    related_names.push(name.to_string());
                }
            }
        }
    }
    unique_managed_network_runtime_interface_names(&related_names)
}

/// Go `kernelNetlinkRecoveryTriggerFromAddrUpdate`.
pub fn kernel_netlink_recovery_trigger_from_addr_update(family: i32, names: &[String]) -> KernelNetlinkRecoveryTrigger {
    let mut trigger = new_kernel_netlink_recovery_trigger("addr");
    if family == AF_INET {
        trigger.add_addr_family(IP_FAMILY_IPV4);
    } else if family == AF_INET6 {
        trigger.add_addr_family(IP_FAMILY_IPV6);
    }
    for name in unique_managed_network_runtime_interface_names(names) {
        trigger.add_interface_name(&name);
    }
    trigger
}

/// Go `snapshotKernelNetlinkLinkStates`. It blocks (a link dump).
pub fn snapshot_kernel_netlink_link_states() -> anyhow::Result<BTreeMap<i64, KernelNetlinkLinkSnapshot>> {
    let links = veer_sys::nlretry::link_list()?;
    Ok(links.iter().filter_map(kernel_netlink_link_snapshot_from_link).collect())
}

/// Go `kernelNetlinkLinkSnapshotFromLink`: (index, snapshot) of a link with
/// an index.
pub fn kernel_netlink_link_snapshot_from_link(link: &Link) -> Option<(i64, KernelNetlinkLinkSnapshot)> {
    let attrs = &link.attrs;
    if attrs.index <= 0 {
        return None;
    }
    Some((
        attrs.index as i64,
        KernelNetlinkLinkSnapshot {
            name: normalize_kernel_transient_fallback_interface(&attrs.name),
            link_type: go_trim_space(&link.link_type()).to_lowercase(),
            master_index: attrs.master_index as i64,
            admin_up: attrs.raw_flags & netlink::link::IFF_UP != 0,
            lower_up: attrs.raw_flags & IFF_LOWER_UP != 0,
            oper_state: go_trim_space(&attrs.oper_state.to_string()).to_lowercase(),
        },
    ))
}

/// Go `kernelNetlinkRecoveryTriggerFromLinkUpdate`.
pub fn kernel_netlink_recovery_trigger_from_link_update(update: &LinkUpdate) -> KernelNetlinkRecoveryTrigger {
    let mut trigger = new_kernel_netlink_recovery_trigger("link");
    if update.link.attrs.index > 0 || !update.link.attrs.name.is_empty() {
        apply_kernel_netlink_link_recovery_hints(&mut trigger, &update.link);
        return trigger;
    }
    if update.ifinfomsg.index > 0 {
        // Without link attributes we conservatively resolve the changed
        // index later.
        trigger.add_link_neighbor_index(update.ifinfomsg.index as i64);
        trigger.add_link_fdb_index(update.ifinfomsg.index as i64);
    }
    trigger
}

/// Go `kernelNetlinkRecoveryTriggerFromNeighUpdate`.
pub fn kernel_netlink_recovery_trigger_from_neigh_update(source: &str, update: &NeighUpdate) -> KernelNetlinkRecoveryTrigger {
    let neigh = &update.neigh;
    let mut trigger = new_kernel_netlink_recovery_trigger(source);
    let mut link_index = neigh.link_index;
    if source == "fdb" && neigh.master_index > 0 {
        link_index = neigh.master_index;
    }
    trigger.add_link_index(link_index as i64);
    if source == "neighbor" {
        if let Some(ip) = &neigh.ip {
            trigger.add_backend_ip(&veer_sys::goip::ip_string(ip));
        }
    }
    if source == "fdb" {
        if let Some(mac) = neigh.hardware_addr.as_deref().filter(|mac| is_valid_hardware_addr(mac)) {
            trigger.add_backend_mac(&veer_sys::goip::hardware_addr_string(mac));
        }
    }
    trigger
}

/// Go `normalizeKernelNetlinkRecoveryTrigger`: names for the link indexes
/// (an FDB index names its bridge). It looks links up (netlink).
pub fn normalize_kernel_netlink_recovery_trigger(trigger: KernelNetlinkRecoveryTrigger) -> KernelNetlinkRecoveryTrigger {
    if trigger.link_indexes.is_empty() && trigger.link_neighbor_indexes.is_empty() && trigger.link_fdb_indexes.is_empty() {
        return trigger;
    }
    let mut out = trigger.normalized_clone();
    let lookup = |index: i64| -> Option<Link> {
        if index <= 0 || index > i32::MAX as i64 {
            return None;
        }
        netlink::link_by_index(index as i32).ok()
    };
    for &index in &trigger.link_indexes {
        if let Some(link) = lookup(index) {
            out.add_interface_name(&link.attrs.name);
        }
    }
    for &index in &trigger.link_neighbor_indexes {
        if let Some(link) = lookup(index) {
            out.add_link_neighbor_interface(&link.attrs.name);
        }
    }
    for &index in &trigger.link_fdb_indexes {
        let Some(link) = lookup(index) else { continue };
        if is_xdp_bridge_link(&link) {
            out.add_link_fdb_interface(&link.attrs.name);
            continue;
        }
        if link.attrs.master_index > 0 {
            if let Some(master) = lookup(link.attrs.master_index as i64) {
                out.add_link_fdb_interface(&master.attrs.name);
                continue;
            }
        }
        out.add_link_fdb_interface(&link.attrs.name);
    }
    out
}

/// Go `applyKernelNetlinkLinkRecoveryHints`.
pub fn apply_kernel_netlink_link_recovery_hints(trigger: &mut KernelNetlinkRecoveryTrigger, link: &Link) {
    let attrs = &link.attrs;
    let index = attrs.index as i64;
    trigger.add_link_index(index);
    if is_xdp_bridge_link(link) {
        trigger.add_link_neighbor_interface(&attrs.name);
        trigger.add_link_neighbor_index(index);
        trigger.add_link_fdb_interface(&attrs.name);
        trigger.add_link_fdb_index(index);
        return;
    }
    trigger.add_link_neighbor_interface(&attrs.name);
    trigger.add_link_neighbor_index(index);
    if attrs.master_index > 0 {
        trigger.add_link_fdb_index(attrs.master_index as i64);
    }
}

/// Go `setNetserviceInterfaceEvents`: the DHCP and RA servers skip their
/// interface lookups while the monitor reports every link and address
/// change.
pub fn set_netservice_interface_events(available: bool) {
    veer_netservice::set_interface_events_available(available);
}

/// Go `noteNetserviceInterfaceChange`.
pub fn note_netservice_interface_change() {
    veer_netservice::note_interface_change();
}

/// Items of other groups' files this module uses.
#[allow(unused_variables)]
pub mod pending {
    pub use crate::plugin_control_events::{
        PLUGIN_EVENT_TOPIC_NET_ADDR, PLUGIN_EVENT_TOPIC_NET_LINK, PLUGIN_EVENT_TOPIC_NET_NEIGH, PLUGIN_EVENT_TOPIC_NET_ROUTE,
    };

    pub use crate::procmgr_managed_network_reload::unique_managed_network_runtime_interface_names;

}

#[cfg(test)]
mod tests;
