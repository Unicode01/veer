//! The bridge member ports the TC fast path sends on (tc_bridge_ports).
//!
//! The FIB names the bridge for a next hop behind one. A packet sent to the
//! bridge runs the bridge's transmit path, which looks the destination MAC
//! up in the forwarding database and queues the packet on the member port
//! that names. The fast path skips that trip: its record names the port,
//! which the programs take from this mirror of the forwarding databases
//! (flow_fast_out_ifindex in forward-tc-bpf.c). Fixed backends have had
//! the same shortcut for long (kernel_runtime_tc_bridge_linux.rs); this one
//! serves every next hop, the guests an egress NAT flow answers included.
//!
//! A packet sent straight to the port misses whatever the bridge itself
//! would have done to it, so a bridge is mirrored only while that is
//! nothing ([`bridge_skip_reason`]): no VLAN filtering (the bridge would
//! tag or drop per port), no spanning tree (a learned port may be blocked),
//! only the default qdisc on the bridge and nothing attached to its egress
//! (shaping, a plugin's egress hook). A port is used while it is up, is not
//! a bridge itself and carries the bridge's MTU. Bridge netfilter on the
//! bridge's output is passed over, as it is for fixed backends.
//!
//! The entries follow the forwarding database events the netlink monitor
//! delivers ([`BridgePortMirror::note_fdb`]); a whole pass over the links
//! and the databases ([`BridgePortMirror::resync`]) runs after a reconcile,
//! when a bridge or a port is no longer as the last pass found it
//! ([`BridgePortMirror::note_link`]), when a root qdisc is added to or
//! removed from a bridge ([`BridgePortMirror::note_qdisc`]), and every
//! [`BRIDGE_PORT_RESYNC_EVERY`], which is what notices a filter or a
//! program someone put on a bridge's egress. A
//! station that moved to another port, and a bridge that stopped
//! qualifying, retire the fast-path records at once
//! (settle_kernel_tc_flow_cache); an entry that only aged out does not,
//! since the port it named is still where the bridge last saw the station.
//!
//! State: [`BridgePortMirror`] locks itself. The runtime drives it outside
//! its state lock, with the collection it read under that lock, so the
//! netlink monitor never waits for a reconcile here.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use veer_ebpf::netlink as tcnl;
use veer_ebpf::{AttachType, Collection, Map};
use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};
use veer_sys::netlink::{self, neigh, Link, LinkKind, Ndmsg, Neigh};
use veer_sys::nlretry;

use crate::gosync::Mutex;
use crate::kernel_tc_flow_cache_linux::{settle_kernel_tc_flow_cache, KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME};

pub const KERNEL_TC_BRIDGE_PORTS_MAP_NAME: &str = "tc_bridge_ports";

/// errno EINVAL.
const EINVAL: i32 = 22;

/// A whole pass runs at least this often.
pub const BRIDGE_PORT_RESYNC_EVERY: Duration = Duration::from_secs(30);

veer_ebpf::pod! {
    /// struct tc_bridge_port_key (12 bytes).
    #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct TcBridgePortKey {
        pub ifindex: u32,
        pub mac: [u8; 6],
        pub pad: [u8; 2],
    }
}

impl TcBridgePortKey {
    pub fn new(bridge_index: i32, mac: [u8; 6]) -> TcBridgePortKey {
        TcBridgePortKey { ifindex: bridge_index as u32, mac, pad: [0; 2] }
    }
}

pub use crate::kernel_runtime::BridgeFdbEntry;

/// The entry a forwarding database message describes, or None for one that
/// is not a bridge's: a device's own address filter (NTF_SELF) or an
/// address that is no station's (multicast, zero, not Ethernet).
pub fn bridge_fdb_entry(entry: &Neigh) -> Option<BridgeFdbEntry> {
    if entry.family != netlink::AF_BRIDGE || entry.flags & neigh::NTF_SELF != 0 || entry.link_index <= 0 {
        return None;
    }
    let mac: [u8; 6] = entry.hardware_addr.as_deref()?.try_into().ok()?;
    if mac[0] & 1 != 0 || mac == [0; 6] {
        return None;
    }
    Some(BridgeFdbEntry {
        bridge_index: entry.master_index.max(0),
        port_index: entry.link_index,
        mac,
        forwards: entry.state & neigh::NUD_PERMANENT == 0 && entry.vlan == 0,
    })
}

/// Why a bridge's frames must keep going through the bridge, or "" when
/// one sent straight to a member port misses nothing. `egress` says what
/// sits on the bridge device's own egress ([`bridge_egress_use`]).
pub fn bridge_skip_reason(bridge: &Link, egress: &dyn Fn(i32) -> String) -> String {
    let LinkKind::Bridge(settings) = &bridge.kind else { return "not a bridge".into() };
    let attrs = bridge.attrs();
    if attrs.flags & netlink::link::FLAG_UP == 0 {
        return "the bridge is down".into();
    }
    // A kernel that does not say is taken to have the feature on.
    if settings.vlan_filtering != Some(false) {
        return "VLAN filtering".into();
    }
    if settings.stp_state != Some(0) {
        return "spanning tree".into();
    }
    egress(attrs.index)
}

/// What a packet sent on the bridge device passes on its way out, or "":
/// a qdisc other than the default, a filter or a program on its egress.
/// `qdiscs` are the qdiscs of every link, which a pass reads once.
pub fn bridge_egress_use(bridge_index: i32, qdiscs: &[tcnl::Qdisc]) -> String {
    let mut clsact = false;
    for qdisc in qdiscs.iter().filter(|qdisc| qdisc.link_index == bridge_index) {
        match qdisc.kind.as_str() {
            "noqueue" | "noop" | "ingress" => {}
            "clsact" => clsact = true,
            kind => return format!("qdisc {kind}"),
        }
    }
    if clsact {
        match tcnl::filter_list(bridge_index, tcnl::HANDLE_MIN_EGRESS) {
            Ok(filters) if filters.is_empty() => {}
            Ok(_) => return "a filter on its egress".into(),
            Err(err) => return format!("its egress filters could not be read: {err}"),
        }
    }
    match veer_ebpf::link::query_programs(bridge_index, AttachType::TCX_EGRESS) {
        Ok(query) if query.programs.is_empty() => String::new(),
        Ok(_) => "a program on its egress".into(),
        // Kernels before 6.6 have no such hook to query.
        Err(err) if err.raw_os_error() == Some(EINVAL) => String::new(),
        Err(err) => format!("its egress programs could not be read: {err}"),
    }
}

/// What a pass reads of a link. A link event that leaves it as the last
/// pass found it changes nothing here: a counter, a flag of no interest, a
/// wireless extension event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeLinkMark {
    pub master_index: i32,
    pub up: bool,
    pub mtu: i32,
    /// A bridge's VLAN filtering and spanning tree settings.
    pub bridge: Option<(Option<bool>, Option<u32>)>,
}

/// The mark of a bridge or of a link that has a master; other links are
/// of no interest to a pass.
pub fn bridge_link_mark(link: &Link) -> Option<BridgeLinkMark> {
    let attrs = link.attrs();
    let bridge = match &link.kind {
        LinkKind::Bridge(settings) => Some((settings.vlan_filtering, settings.stp_state)),
        _ => None,
    };
    (bridge.is_some() || attrs.master_index > 0).then_some(BridgeLinkMark {
        master_index: attrs.master_index,
        up: attrs.flags & netlink::link::FLAG_UP != 0,
        mtu: attrs.mtu,
        bridge,
    })
}

/// What a pass found: the ports whose stations are mirrored (port ->
/// bridge), the entries, for each bridge left out why, by name, and the
/// marks of the links it read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BridgePortPlan {
    pub ports: BTreeMap<i32, i32>,
    pub entries: BTreeMap<TcBridgePortKey, u32>,
    pub skipped: BTreeMap<String, String>,
    pub mirrored: BTreeSet<String>,
    pub marks: BTreeMap<i32, BridgeLinkMark>,
}

/// The plan for the links and forwarding database entries of a pass. At
/// most `capacity` entries are planned.
pub fn plan_bridge_ports(links: &[Link], fdb: &[Neigh], egress: &dyn Fn(i32) -> String, capacity: usize) -> BridgePortPlan {
    let mut plan = BridgePortPlan::default();
    let mut bridges: BTreeMap<i32, &Link> = BTreeMap::new();
    for link in links {
        if let Some(mark) = bridge_link_mark(link) {
            plan.marks.insert(link.attrs().index, mark);
        }
        if !matches!(link.kind, LinkKind::Bridge(_)) {
            continue;
        }
        let reason = bridge_skip_reason(link, egress);
        if reason.is_empty() {
            bridges.insert(link.attrs().index, link);
            plan.mirrored.insert(link.attrs().name.clone());
        } else {
            plan.skipped.insert(link.attrs().name.clone(), reason);
        }
    }
    for link in links {
        let attrs = link.attrs();
        let Some(bridge) = bridges.get(&attrs.master_index) else { continue };
        if attrs.flags & netlink::link::FLAG_UP != 0 && !matches!(link.kind, LinkKind::Bridge(_)) && attrs.mtu >= bridge.attrs().mtu {
            plan.ports.insert(attrs.index, attrs.master_index);
        }
    }
    for entry in fdb.iter().filter_map(bridge_fdb_entry) {
        if plan.entries.len() >= capacity {
            break;
        }
        if let Some(key) = mirrored_key(&plan.ports, &entry) {
            plan.entries.insert(key, entry.port_index as u32);
        }
    }
    plan
}

/// The key of an entry the mirror holds: one the bridge forwards, on a
/// mirrored port of the bridge the kernel named.
fn mirrored_key(ports: &BTreeMap<i32, i32>, entry: &BridgeFdbEntry) -> Option<TcBridgePortKey> {
    let bridge = *ports.get(&entry.port_index)?;
    if !entry.forwards || (entry.bridge_index != 0 && entry.bridge_index != bridge) {
        return None;
    }
    Some(TcBridgePortKey::new(bridge, entry.mac))
}

/// Whether going from `written` to `plan` leaves a fast-path record that
/// must not be used any longer: a station on another port, or an entry
/// gone because its bridge is no longer mirrored. `bridges` are the
/// bridges mirrored now.
fn plan_retires_records(written: &BTreeMap<TcBridgePortKey, u32>, plan: &BTreeMap<TcBridgePortKey, u32>, bridges: &BTreeSet<i32>) -> bool {
    written.iter().any(|(key, port)| match plan.get(key) {
        Some(planned) => planned != port,
        None => !bridges.contains(&(key.ifindex as i32)),
    })
}

/// Whether a qdisc added to or deleted from `link_index` under `parent`
/// can change what a pass decides: only a root qdisc (the bridge's own
/// egress queue, [`bridge_egress_use`]) on a link the last pass marked as
/// a bridge. Veer's own `clsact` (parent `TC_H_CLSACT`) and qdiscs on
/// ports or other links do not.
pub fn qdisc_event_starts_pass(links: &BTreeMap<i32, BridgeLinkMark>, link_index: i32, parent: u32) -> bool {
    parent == veer_sys::netlink::qdisc::TC_H_ROOT && links.get(&link_index).is_some_and(|mark| mark.bridge.is_some())
}

struct MirrorMaps {
    /// The kernel ID of `ports`, which tells a new collection's map apart.
    id: u32,
    ports: Map,
    flow_cache_state: Option<Map>,
}

#[derive(Default)]
struct MirrorState {
    maps: Option<MirrorMaps>,
    /// What the map holds.
    written: BTreeMap<TcBridgePortKey, u32>,
    /// The mirrored ports and their bridges, as the last pass found them.
    ports: BTreeMap<i32, i32>,
    /// The bridges and the links with a master, as the last pass found them.
    links: BTreeMap<i32, BridgeLinkMark>,
    /// What the last pass logged about the bridges.
    logged: (BTreeSet<String>, BTreeMap<String, String>),
    logged_full: bool,
    next_pass: GoTime,
}

/// The mirror of one TC runtime.
#[derive(Default)]
pub struct BridgePortMirror {
    state: Mutex<MirrorState>,
}

impl BridgePortMirror {
    /// A pass when one is due. `coll` is only called then.
    pub fn maintain(&self, now: &GoTime, coll: &dyn Fn() -> Option<std::sync::Arc<Collection>>) {
        if now.before(&self.state.lock().next_pass) {
            return;
        }
        self.resync(now, coll().as_deref());
    }

    /// One link event: a whole pass when the link is, or was, a bridge or
    /// a port of one and is no longer as the last pass found it. What it is
    /// now is read from the kernel, since an event may carry only a part of
    /// the link (a wireless extension event, a bridge's port notification).
    pub fn note_link(&self, now: &GoTime, link_index: i32, deleted: bool, master_index: i32, is_bridge: bool) {
        let known = {
            let st = self.state.lock();
            if st.maps.is_none() {
                return;
            }
            st.links.get(&link_index).copied()
        };
        if known.is_none() && (deleted || !(is_bridge || master_index > 0)) {
            return;
        }
        let current = if deleted { None } else { netlink::link_by_index(link_index).ok().as_ref().and_then(bridge_link_mark) };
        if current != known {
            self.resync_held(now);
        }
    }

    /// One qdisc event (`RTNLGRP_TC`): a whole pass at once when a root
    /// qdisc was added to, changed on or removed from a link the last pass
    /// saw as a bridge, so that shaping put on a bridge takes its packets
    /// back from the member ports without waiting for the next periodic
    /// pass ([`qdisc_event_starts_pass`]).
    pub fn note_qdisc(&self, now: &GoTime, link_index: i32, parent: u32) {
        let starts = {
            let st = self.state.lock();
            st.maps.is_some() && qdisc_event_starts_pass(&st.links, link_index, parent)
        };
        if starts {
            self.resync_held(now);
        }
    }

    /// A whole pass: makes the map of `coll` hold what the links and the
    /// forwarding databases say now. Without a collection, or with one
    /// whose object has no such map, the mirror lets go of what it held.
    pub fn resync(&self, now: &GoTime, coll: Option<&Collection>) {
        let mut st = self.state.lock();
        st.next_pass = now.add(GoDuration::from_std(BRIDGE_PORT_RESYNC_EVERY));
        let Some(ports_map) = coll.and_then(|coll| coll.maps.get(KERNEL_TC_BRIDGE_PORTS_MAP_NAME)) else {
            *st = MirrorState { next_pass: st.next_pass.clone(), ..Default::default() };
            return;
        };
        if let Err(err) = st.adopt_map(ports_map, coll.and_then(|coll| coll.maps.get(KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME))) {
            log::printf!("kernel dataplane bridge ports: {err:#}; next hops behind bridges are sent through the bridge");
            *st = MirrorState { next_pass: st.next_pass.clone(), ..Default::default() };
            return;
        }
        st.pass();
    }

    /// A whole pass over the map the mirror already holds, if any: the
    /// netlink monitor's, which does not wait for the runtime's lock.
    pub fn resync_held(&self, now: &GoTime) {
        let mut st = self.state.lock();
        if st.maps.is_none() {
            return;
        }
        st.next_pass = now.add(GoDuration::from_std(BRIDGE_PORT_RESYNC_EVERY));
        st.pass();
    }

    /// One forwarding database event.
    pub fn note_fdb(&self, deleted: bool, entry: &BridgeFdbEntry) {
        let mut st = self.state.lock();
        if st.maps.is_none() {
            return;
        }
        st.apply_event(deleted, entry);
    }

    /// What the map holds, for tests.
    #[cfg(test)]
    pub fn written(&self) -> BTreeMap<TcBridgePortKey, u32> {
        self.state.lock().written.clone()
    }
}

impl MirrorState {
    /// Takes handles of its own on the maps of a collection it has not
    /// seen, and reads what that map already holds.
    fn adopt_map(&mut self, ports: &Map, flow_cache_state: Option<&Map>) -> anyhow::Result<()> {
        let id = ports.id().map_err(|err| anyhow::Error::from(err).context("identify the bridge port map"))?;
        if self.maps.as_ref().is_some_and(|maps| maps.id == id) {
            return Ok(());
        }
        let mut written = BTreeMap::new();
        let mut iter = ports.iterate();
        while let Some((key, port)) = iter.next::<TcBridgePortKey, u32>() {
            written.insert(key, port);
        }
        if let Some(err) = iter.into_err() {
            return Err(anyhow::Error::from(err).context("read the bridge port map"));
        }
        let maps = MirrorMaps {
            id,
            ports: ports.try_clone().map_err(|err| anyhow::Error::from(err).context("keep the bridge port map"))?,
            flow_cache_state: flow_cache_state.and_then(|m| m.try_clone().ok()),
        };
        self.maps = Some(maps);
        self.written = written;
        self.logged_full = false;
        Ok(())
    }

    /// Reads the links and the forwarding databases and makes the map
    /// hold what they say.
    fn pass(&mut self) {
        let Some(maps) = self.maps.as_ref() else { return };
        let capacity = maps.ports.max_entries() as usize;
        let fdb = nlretry::do_retry(|| netlink::neigh_list_execute(Ndmsg { family: netlink::AF_BRIDGE as u8, ..Default::default() }));
        // One dump serves every bridge: the kernel lists the qdiscs of all
        // links whichever one is asked for.
        let qdiscs = tcnl::qdisc_list(0);
        let egress = |bridge_index: i32| match &qdiscs {
            Ok(qdiscs) => bridge_egress_use(bridge_index, qdiscs),
            Err(err) => format!("the qdiscs could not be read: {err}"),
        };
        let plan = match (nlretry::link_list(), fdb) {
            (Ok(links), Ok(fdb)) => plan_bridge_ports(&links, &fdb, &egress, capacity),
            (links, fdb) => {
                // What cannot be read cannot be trusted to still hold.
                let err = links.err().map(|err| format!("{err:#}")).or(fdb.err().map(|err| format!("{err:#}"))).unwrap_or_default();
                log::printf!("kernel dataplane bridge ports: reading the bridges failed ({err}); sending through the bridges until it works");
                BridgePortPlan::default()
            }
        };
        self.apply_plan(plan);
    }

    fn apply_plan(&mut self, plan: BridgePortPlan) {
        let Some(maps) = self.maps.as_ref() else { return };
        let bridges: BTreeSet<i32> = plan.ports.values().copied().collect();
        let retire = plan_retires_records(&self.written, &plan.entries, &bridges);
        let stale: Vec<TcBridgePortKey> = self.written.keys().filter(|key| !plan.entries.contains_key(key)).copied().collect();
        for key in stale {
            // An entry the map no longer has is as good as deleted.
            let _ = maps.ports.delete(&key);
            self.written.remove(&key);
        }
        for (key, port) in &plan.entries {
            if self.written.get(key) == Some(port) {
                continue;
            }
            match maps.ports.put(key, port) {
                Ok(()) => {
                    self.written.insert(*key, *port);
                }
                Err(err) => {
                    // Without the entry the station is reached through
                    // the bridge; an old port must not stay.
                    let _ = maps.ports.delete(key);
                    self.written.remove(key);
                    log::printf!("kernel dataplane bridge ports: update failed: {err}");
                }
            }
        }
        if retire {
            settle_kernel_tc_flow_cache(maps.flow_cache_state.as_ref());
        }
        self.ports = plan.ports;
        self.links = plan.marks;
        let logged = (plan.mirrored, plan.skipped);
        if logged != self.logged {
            for name in logged.0.difference(&self.logged.0) {
                log::printf!("kernel dataplane bridge ports: next hops behind {name} are sent straight to its member ports");
            }
            for (name, reason) in &logged.1 {
                if self.logged.1.get(name) != Some(reason) {
                    log::printf!("kernel dataplane bridge ports: next hops behind {name} are sent through the bridge: {reason}");
                }
            }
            self.logged = logged;
        }
    }

    fn apply_event(&mut self, deleted: bool, entry: &BridgeFdbEntry) {
        let Some(maps) = self.maps.as_ref() else { return };
        let key = if deleted { None } else { mirrored_key(&self.ports, entry) };
        if let Some(key) = key {
            let port = entry.port_index as u32;
            let previous = self.written.get(&key).copied();
            if previous == Some(port) {
                return;
            }
            if previous.is_none() && self.written.len() >= maps.ports.max_entries() as usize {
                if !self.logged_full {
                    self.logged_full = true;
                    log::printf!(
                        "kernel dataplane bridge ports: the table is full ({} stations); the others are reached through their bridges",
                        self.written.len()
                    );
                }
                return;
            }
            match maps.ports.put(&key, &port) {
                Ok(()) => {
                    self.written.insert(key, port);
                }
                Err(err) => {
                    let _ = maps.ports.delete(&key);
                    self.written.remove(&key);
                    log::printf!("kernel dataplane bridge ports: update failed: {err}");
                }
            }
            if previous.is_some() {
                // The station moved: records made for the old port send
                // its packets where it no longer is.
                settle_kernel_tc_flow_cache(maps.flow_cache_state.as_ref());
            }
            return;
        }
        // The entry went away, or is one the mirror does not hold. The
        // bridge it belonged to is the one the kernel named, or the one
        // of its port.
        let bridge = if entry.bridge_index != 0 { Some(entry.bridge_index) } else { self.ports.get(&entry.port_index).copied() };
        let Some(key) = bridge.map(|bridge| TcBridgePortKey::new(bridge, entry.mac)) else { return };
        let Some(written) = self.written.get(&key).copied() else { return };
        if deleted && written != entry.port_index as u32 {
            // The end of an older entry: the station is on another port.
            return;
        }
        let _ = maps.ports.delete(&key);
        self.written.remove(&key);
        if !deleted {
            // The station is now somewhere the mirror does not send to.
            settle_kernel_tc_flow_cache(maps.flow_cache_state.as_ref());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veer_sys::netlink::{Bridge, LinkAttrs};

    fn link(index: i32, name: &str, master: i32, kind: LinkKind) -> Link {
        let attrs = LinkAttrs { index, name: name.into(), master_index: master, mtu: 1500, flags: netlink::link::FLAG_UP, ..LinkAttrs::new() };
        Link::new(attrs, kind)
    }

    fn bridge(index: i32, name: &str) -> Link {
        link(index, name, 0, LinkKind::Bridge(Bridge { vlan_filtering: Some(false), stp_state: Some(0), ..Default::default() }))
    }

    fn fdb(port: i32, master: i32, mac: [u8; 6], state: i32, flags: i32) -> Neigh {
        Neigh { link_index: port, family: netlink::AF_BRIDGE, state, flags, hardware_addr: Some(mac.to_vec()), master_index: master, ..Default::default() }
    }

    const STATION: [u8; 6] = [0x52, 0x54, 0, 0, 0, 1];
    const OTHER: [u8; 6] = [0x52, 0x54, 0, 0, 0, 2];
    const MASTER: i32 = neigh::NTF_MASTER;

    fn plain(_: i32) -> String {
        String::new()
    }

    #[test]
    fn a_plain_bridge_is_mirrored_and_others_say_why() {
        let mut filtering = bridge(20, "br-vlan");
        filtering.kind = LinkKind::Bridge(Bridge { vlan_filtering: Some(true), stp_state: Some(0), ..Default::default() });
        let mut stp = bridge(30, "br-stp");
        stp.kind = LinkKind::Bridge(Bridge { vlan_filtering: Some(false), stp_state: Some(1), ..Default::default() });
        // A kernel that reports neither setting is not trusted to have them off.
        let unknown = link(40, "br-old", 0, LinkKind::Bridge(Bridge::default()));
        let mut down = bridge(50, "br-down");
        down.attrs.flags = 0;
        let links = vec![
            bridge(10, "br-lan"),
            link(11, "lan0", 10, LinkKind::Device),
            filtering,
            link(21, "v0", 20, LinkKind::Device),
            stp,
            link(31, "s0", 30, LinkKind::Device),
            unknown,
            down,
            bridge(60, "br-shaped"),
            link(61, "q0", 60, LinkKind::Device),
        ];
        let entries = vec![
            fdb(11, 10, STATION, neigh::NUD_REACHABLE, MASTER),
            fdb(21, 20, STATION, neigh::NUD_REACHABLE, MASTER),
            fdb(31, 30, STATION, neigh::NUD_REACHABLE, MASTER),
            fdb(61, 60, STATION, neigh::NUD_REACHABLE, MASTER),
        ];
        let egress = |index: i32| if index == 60 { "qdisc cake".to_string() } else { String::new() };
        let plan = plan_bridge_ports(&links, &entries, &egress, 16);
        assert_eq!(plan.entries, BTreeMap::from([(TcBridgePortKey::new(10, STATION), 11)]));
        assert_eq!(plan.ports, BTreeMap::from([(11, 10)]));
        assert_eq!(plan.mirrored, BTreeSet::from(["br-lan".to_string()]));
        let skipped: Vec<(&str, &str)> = plan.skipped.iter().map(|(name, why)| (name.as_str(), why.as_str())).collect();
        assert_eq!(
            skipped,
            [
                ("br-down", "the bridge is down"),
                ("br-old", "VLAN filtering"),
                ("br-shaped", "qdisc cake"),
                ("br-stp", "spanning tree"),
                ("br-vlan", "VLAN filtering"),
            ]
        );
    }

    #[test]
    fn bridges_and_their_ports_are_marked_by_what_a_pass_reads() {
        let links = vec![bridge(10, "br-lan"), link(11, "lan0", 10, LinkKind::Device), link(16, "wan0", 0, LinkKind::Device)];
        let plan = plan_bridge_ports(&links, &[], &plain, 16);
        assert_eq!(plan.marks.keys().copied().collect::<Vec<i32>>(), [10, 11]);
        assert_eq!(plan.marks[&10], BridgeLinkMark { master_index: 0, up: true, mtu: 1500, bridge: Some((Some(false), Some(0))) });
        assert_eq!(plan.marks[&11], BridgeLinkMark { master_index: 10, up: true, mtu: 1500, bridge: None });
        assert_eq!(bridge_link_mark(&links[2]), None);
        // Each thing a pass decides on changes the mark.
        let mut filtering = bridge(10, "br-lan");
        filtering.kind = LinkKind::Bridge(Bridge { vlan_filtering: Some(true), stp_state: Some(0), ..Default::default() });
        assert_ne!(bridge_link_mark(&filtering), Some(plan.marks[&10]));
        let mut stp = bridge(10, "br-lan");
        stp.kind = LinkKind::Bridge(Bridge { vlan_filtering: Some(false), stp_state: Some(1), ..Default::default() });
        assert_ne!(bridge_link_mark(&stp), Some(plan.marks[&10]));
        let mut port = link(11, "lan0", 10, LinkKind::Device);
        port.attrs.mtu = 1400;
        assert_ne!(bridge_link_mark(&port), Some(plan.marks[&11]));
        port.attrs.mtu = 1500;
        port.attrs.flags = 0;
        assert_ne!(bridge_link_mark(&port), Some(plan.marks[&11]));
        port.attrs.flags = netlink::link::FLAG_UP;
        port.attrs.master_index = 12;
        assert_ne!(bridge_link_mark(&port), Some(plan.marks[&11]));
        port.attrs.master_index = 10;
        port.attrs.name = "renamed0".into();
        assert_eq!(bridge_link_mark(&port), Some(plan.marks[&11]));
    }

    #[test]
    fn only_a_root_qdisc_on_a_bridge_the_last_pass_saw_starts_a_pass() {
        use veer_sys::netlink::qdisc::{TC_H_INGRESS, TC_H_ROOT};
        let links = vec![bridge(10, "br-lan"), link(11, "lan0", 10, LinkKind::Device), link(16, "wan0", 0, LinkKind::Device), bridge(30, "br-shaped")];
        // br-shaped is left out (cake on it), and is still marked as a bridge.
        let egress = |index: i32| if index == 30 { "qdisc cake".to_string() } else { String::new() };
        let marks = plan_bridge_ports(&links, &[], &egress, 16).marks;
        assert!(qdisc_event_starts_pass(&marks, 10, TC_H_ROOT), "cake added to a mirrored bridge");
        assert!(qdisc_event_starts_pass(&marks, 30, TC_H_ROOT), "cake removed from a bridge left out");
        // Veer's own clsact (and an ingress qdisc) sit under their own parent.
        const TC_H_CLSACT: u32 = TC_H_INGRESS;
        assert!(!qdisc_event_starts_pass(&marks, 10, TC_H_CLSACT));
        // A child qdisc of the bridge's root.
        assert!(!qdisc_event_starts_pass(&marks, 10, 0x8001_0001));
        // A member port, a link of no bridge, a link the last pass did not see.
        assert!(!qdisc_event_starts_pass(&marks, 11, TC_H_ROOT));
        assert!(!qdisc_event_starts_pass(&marks, 16, TC_H_ROOT));
        assert!(!qdisc_event_starts_pass(&marks, 99, TC_H_ROOT));
    }

    #[test]
    fn a_mirror_without_a_map_ignores_qdisc_events() {
        let mirror = BridgePortMirror::default();
        mirror.state.lock().links.insert(10, BridgeLinkMark { master_index: 0, up: true, mtu: 1500, bridge: Some((Some(false), Some(0))) });
        let now = GoTime::now();
        mirror.note_qdisc(&now, 10, veer_sys::netlink::qdisc::TC_H_ROOT);
        // No pass ran: a pass sets the next one 30 s out.
        assert!(mirror.state.lock().next_pass.is_zero());
    }

    #[test]
    fn only_stations_the_bridge_forwards_to_a_usable_port_are_planned() {
        let mut small = link(13, "small0", 10, LinkKind::Device);
        small.attrs.mtu = 1400;
        let mut down = link(14, "down0", 10, LinkKind::Device);
        down.attrs.flags = 0;
        let links = vec![
            bridge(10, "br-lan"),
            link(11, "lan0", 10, LinkKind::Device),
            link(12, "lan1", 10, LinkKind::Veth(Default::default())),
            small,
            down,
            // A bridge below the bridge has a forwarding database of its own.
            link(15, "br-inner", 10, LinkKind::Bridge(Bridge { vlan_filtering: Some(false), stp_state: Some(0), ..Default::default() })),
            link(16, "wan0", 0, LinkKind::Device),
        ];
        let mut tagged = fdb(11, 10, [0x52, 0x54, 0, 0, 0, 9], neigh::NUD_REACHABLE, MASTER);
        tagged.vlan = 7;
        let entries = vec![
            fdb(11, 10, STATION, neigh::NUD_REACHABLE, MASTER),
            fdb(12, 10, OTHER, neigh::NUD_STALE, MASTER),
            // A static entry forwards like a learned one.
            fdb(12, 10, [0x52, 0x54, 0, 0, 0, 3], neigh::NUD_NOARP, MASTER),
            // The port's own address, a group address, a device's own filter.
            fdb(11, 10, [0x02, 0, 0, 0, 0, 0x11], neigh::NUD_PERMANENT, MASTER),
            fdb(11, 10, [0x33, 0x33, 0, 0, 0, 1], neigh::NUD_NOARP, MASTER),
            fdb(11, 0, [0x52, 0x54, 0, 0, 0, 4], neigh::NUD_NOARP, neigh::NTF_SELF),
            tagged,
            fdb(13, 10, [0x52, 0x54, 0, 0, 0, 5], neigh::NUD_REACHABLE, MASTER),
            fdb(14, 10, [0x52, 0x54, 0, 0, 0, 6], neigh::NUD_REACHABLE, MASTER),
            fdb(15, 10, [0x52, 0x54, 0, 0, 0, 7], neigh::NUD_REACHABLE, MASTER),
            fdb(16, 0, [0x52, 0x54, 0, 0, 0, 8], neigh::NUD_REACHABLE, 0),
            // An entry that names another bridge than its port's.
            fdb(11, 99, [0x52, 0x54, 0, 0, 0, 0xa], neigh::NUD_REACHABLE, MASTER),
        ];
        let plan = plan_bridge_ports(&links, &entries, &plain, 16);
        assert_eq!(
            plan.entries,
            BTreeMap::from([
                (TcBridgePortKey::new(10, STATION), 11),
                (TcBridgePortKey::new(10, OTHER), 12),
                (TcBridgePortKey::new(10, [0x52, 0x54, 0, 0, 0, 3]), 12),
            ])
        );
        assert_eq!(plan.ports, BTreeMap::from([(11, 10), (12, 10)]));
        assert_eq!(plan_bridge_ports(&links, &entries, &plain, 2).entries.len(), 2);
    }

    #[test]
    fn records_retire_for_a_moved_station_and_a_bridge_no_longer_mirrored() {
        let key = TcBridgePortKey::new(10, STATION);
        let other = TcBridgePortKey::new(20, OTHER);
        let written = BTreeMap::from([(key, 11), (other, 21)]);
        let both = BTreeSet::from([10, 20]);
        assert!(!plan_retires_records(&written, &written, &both));
        // New stations change nothing for the records there are.
        let mut grown = written.clone();
        grown.insert(TcBridgePortKey::new(10, OTHER), 12);
        assert!(!plan_retires_records(&written, &grown, &both));
        // An entry that aged out leaves its records to the fast-path window.
        assert!(!plan_retires_records(&written, &BTreeMap::from([(key, 11)]), &both));
        assert!(plan_retires_records(&written, &BTreeMap::from([(key, 12), (other, 21)]), &both));
        assert!(plan_retires_records(&written, &BTreeMap::from([(key, 11)]), &BTreeSet::from([10])));
    }

    #[test]
    fn fdb_messages_that_are_no_stations_are_left_out() {
        let entry = bridge_fdb_entry(&fdb(11, 10, STATION, neigh::NUD_REACHABLE, MASTER)).unwrap();
        assert_eq!(entry, BridgeFdbEntry { bridge_index: 10, port_index: 11, mac: STATION, forwards: true });
        assert!(!bridge_fdb_entry(&fdb(11, 10, STATION, neigh::NUD_PERMANENT, MASTER)).unwrap().forwards);
        assert!(bridge_fdb_entry(&fdb(11, 10, STATION, neigh::NUD_REACHABLE, neigh::NTF_SELF)).is_none());
        assert!(bridge_fdb_entry(&fdb(11, 10, [0x01, 0, 0x5e, 0, 0, 1], neigh::NUD_NOARP, MASTER)).is_none());
        assert!(bridge_fdb_entry(&fdb(11, 10, [0; 6], neigh::NUD_NOARP, MASTER)).is_none());
        let mut ip_neighbour = fdb(11, 0, STATION, neigh::NUD_REACHABLE, 0);
        ip_neighbour.family = netlink::FAMILY_V4;
        assert!(bridge_fdb_entry(&ip_neighbour).is_none());
        let mut short = fdb(11, 10, STATION, neigh::NUD_REACHABLE, MASTER);
        short.hardware_addr = Some(vec![1, 2, 3]);
        assert!(bridge_fdb_entry(&short).is_none());
    }
}
