//! The device inventory (docs/DEVICES.md 6): every LAN device the router
//! knows, whether or not the terminal table is on, merged by MAC from the
//! terminal table (or the devices it stored), the neighbour tables of the
//! LAN interfaces, the DHCPv4 leases and reservations, and the bridge
//! forwarding databases.
//!
//! The list is made when someone asks for it: one neighbour dump per LAN
//! interface and family, one forwarding database dump, the leases of the
//! DHCPv4 servers. Nothing runs or is cached while nobody asks. All merge
//! rules are in [`merge_inventory`], over plain inputs; [`collect_inventory`]
//! reads them through [`InventoryHost`], which crate::device_inventory_linux
//! implements with netlink.
//!
//! The DHCPv4 leases are also kept across restarts here (docs/DEVICES.md
//! 6.6): saved when the daemon stops, handed back before the first DHCPv4
//! server is created.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::Result;
use veer_gocompat::log;
use veer_store::{Db, StoredDHCPv4Lease};

use crate::device_table::{
    format_mac, mac_is_unicast, parse_mac, DeviceLease, DeviceList, DeviceNeighbour, DeviceNetwork, DeviceReservation, DeviceTable,
    DeviceTableError, DeviceView, NoDeviceNetwork, DEVICE_SOURCE_LEASE, DEVICE_SOURCE_NEIGHBOUR, DEVICE_SOURCE_RESERVATION, DEVICE_SOURCE_TABLE,
};
use crate::gosync::Mutex;
use crate::managed_network_runtime::{ManagedNetworkDHCPv4Config, ManagedNetworkDHCPv4LeaseRecord};
use crate::plugin_package_trust::{hex_decode, hex_encode};

/// The stale neighbours of the LAN interfaces are confirmed at most this
/// often for the whole process (docs/DEVICES.md 6.4).
pub const INVENTORY_CONFIRM_EVERY: Duration = Duration::from_secs(30);

/// How long counted connections serve later lists (docs/DEVICES.md 7.4).
pub const INVENTORY_CONNECTIONS_TTL: Duration = Duration::from_secs(5);

/// How long after the daemon starts the automatic cleanup first runs
/// (docs/DEVICES.md 9.4), and how often after that. The monitor's passes
/// (at most 20 s apart) carry it: no timer of its own.
pub const DEVICE_AUTO_CLEANUP_FIRST: Duration = Duration::from_secs(10 * 60);
pub const DEVICE_AUTO_CLEANUP_EVERY: Duration = Duration::from_secs(60 * 60);

/// A link of the host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InventoryLink {
    pub index: i32,
    pub name: String,
    pub bridge: bool,
}

/// One LAN interface as read: its neighbour entries that are devices.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LanNeighbours {
    pub interface: String,
    pub ifindex: i32,
    pub bridge: bool,
    pub neighbours: Vec<DeviceNeighbour>,
}

/// One entry of a bridge forwarding database (an `AF_BRIDGE` neighbour).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FdbEntry {
    pub mac: [u8; 6],
    /// The member port (or the bridge itself, for its own addresses).
    pub port_index: i32,
    /// The bridge.
    pub master_index: i32,
    /// `NUD_PERMANENT`: a static entry, or one of the bridge's own.
    pub permanent: bool,
    /// `NTF_SELF`: a device's own address filter, not the bridge's.
    pub self_entry: bool,
    /// Clock ticks since the entry was last updated.
    pub updated: u32,
}

/// What the inventory merges.
#[derive(Clone, Copy, Debug)]
pub struct InventoryInputs<'a> {
    /// The terminal table's devices when it is on, else the stored ones:
    /// counters, policy, first and last seen.
    pub table: &'a [DeviceView],
    pub lan: &'a [LanNeighbours],
    /// The ACKed, unexpired DHCPv4 leases.
    pub leases: &'a [ManagedNetworkDHCPv4LeaseRecord],
    /// The DHCPv4 configs, for their bridges and reservations.
    pub configs: &'a [ManagedNetworkDHCPv4Config],
    pub fdb: &'a [FdbEntry],
    /// Interface names by index (the forwarding database names ports by
    /// index).
    pub names: &'a BTreeMap<i32, String>,
}

/// One device's neighbour entries.
#[derive(Default)]
struct Seen {
    interfaces: BTreeSet<String>,
    addresses: BTreeSet<IpAddr>,
}

/// The device views of docs/DEVICES.md 6.3, sorted by MAC.
pub fn merge_inventory(inputs: &InventoryInputs<'_>) -> Vec<DeviceView> {
    let unicast = |mac: Option<[u8; 6]>| mac.filter(mac_is_unicast);
    let mut macs: BTreeSet<[u8; 6]> = BTreeSet::new();

    let table: BTreeMap<[u8; 6], &DeviceView> = inputs.table.iter().filter(|view| mac_is_unicast(&view.mac)).map(|view| (view.mac, view)).collect();
    macs.extend(table.keys());

    let mut seen: BTreeMap<[u8; 6], Seen> = BTreeMap::new();
    let mut bridges: BTreeMap<&str, i32> = BTreeMap::new();
    for lan in inputs.lan {
        if lan.bridge {
            bridges.insert(lan.interface.as_str(), lan.ifindex);
        }
        for neighbour in &lan.neighbours {
            let Some(mac) = unicast(Some(neighbour.mac)) else { continue };
            let item = seen.entry(mac).or_default();
            item.interfaces.insert(lan.interface.clone());
            item.addresses.extend(neighbour.ip);
        }
    }
    macs.extend(seen.keys());

    let mut leases: BTreeMap<[u8; 6], Vec<&ManagedNetworkDHCPv4LeaseRecord>> = BTreeMap::new();
    for lease in inputs.leases {
        if let Some(mac) = unicast(parse_mac(&lease.mac)) {
            leases.entry(mac).or_default().push(lease);
        }
    }
    macs.extend(leases.keys());

    let mut reservations: BTreeMap<[u8; 6], Vec<(&str, &veer_managednet::DHCPv4Reservation)>> = BTreeMap::new();
    for config in inputs.configs {
        for reservation in &config.reservations {
            if let Some(mac) = unicast(parse_mac(&reservation.mac_address)) {
                reservations.entry(mac).or_default().push((config.bridge.as_str(), reservation));
            }
        }
    }
    macs.extend(reservations.keys());

    macs.into_iter()
        .map(|mac| {
            let mut view = match table.get(&mac) {
                Some(row) => DeviceView {
                    mac,
                    counters: row.counters,
                    policy: row.policy,
                    first_seen: row.first_seen.clone(),
                    last_seen: row.last_seen.clone(),
                    ..Default::default()
                },
                None => DeviceView { mac, ..Default::default() },
            };
            if table.contains_key(&mac) {
                view.sources.push(DEVICE_SOURCE_TABLE);
            }
            if let Some(item) = seen.get(&mac) {
                view.sources.push(DEVICE_SOURCE_NEIGHBOUR);
                view.online = true;
                view.interface = item.interfaces.iter().next().cloned().unwrap_or_default();
                // IpAddr orders IPv4 before IPv6, each by address.
                view.addresses = item.addresses.iter().map(IpAddr::to_string).collect();
                if let Some(&bridge) = bridges.get(view.interface.as_str()) {
                    view.port = learned_port(inputs.fdb, inputs.names, bridge, &mac);
                }
            }
            if let Some(items) = leases.get(&mac) {
                view.sources.push(DEVICE_SOURCE_LEASE);
                let latest = |a: &&&ManagedNetworkDHCPv4LeaseRecord, b: &&&ManagedNetworkDHCPv4LeaseRecord| {
                    a.expires_at.cmp(&b.expires_at).then_with(|| b.bridge.cmp(&a.bridge))
                };
                let chosen = items.iter().find(|lease| lease.bridge == view.interface).or_else(|| items.iter().max_by(latest));
                if let Some(lease) = chosen {
                    view.lease = Some(DeviceLease { interface: lease.bridge.clone(), address: lease.ip.clone(), expires_at: lease.expires_at });
                    view.hostname = lease.hostname.clone();
                }
                if view.hostname.is_empty() {
                    view.hostname = items.iter().filter(|lease| !lease.hostname.is_empty()).max_by(latest).map(|lease| lease.hostname.clone()).unwrap_or_default();
                }
            }
            if let Some(items) = reservations.get(&mac) {
                view.sources.push(DEVICE_SOURCE_RESERVATION);
                let chosen = items.iter().find(|(bridge, _)| *bridge == view.interface).or_else(|| items.iter().min_by(|a, b| a.0.cmp(b.0)));
                if let Some((bridge, reservation)) = chosen {
                    view.reservation = Some(DeviceReservation {
                        interface: bridge.to_string(),
                        address: reservation.ipv4_address.trim().to_string(),
                        remark: reservation.remark.clone(),
                    });
                }
            }
            view
        })
        .collect()
}

/// The member port `bridge` learned `mac` on: entries of the bridge itself
/// (permanent) and devices' own address filters (`NTF_SELF`) do not count;
/// of several, the one updated last.
fn learned_port(fdb: &[FdbEntry], names: &BTreeMap<i32, String>, bridge: i32, mac: &[u8; 6]) -> String {
    fdb.iter()
        .filter(|entry| entry.mac == *mac && entry.master_index == bridge && !entry.permanent && !entry.self_entry)
        .min_by_key(|entry| entry.updated)
        .and_then(|entry| names.get(&entry.port_index).cloned())
        .unwrap_or_default()
}

// ---- reading the inputs ----

/// The host's links, neighbour tables and bridge forwarding databases.
pub trait InventoryHost {
    fn links(&self) -> Vec<InventoryLink>;
    /// The entries of one interface that are devices (IPv4 and IPv6).
    fn neighbours(&self, ifindex: i32) -> Vec<DeviceNeighbour>;
    /// Every bridge's forwarding database, in one dump.
    fn bridge_fdb(&self) -> Vec<FdbEntry>;
    /// Has the kernel confirm the stale neighbours of one interface.
    fn confirm_stale_neighbours(&self, ifindex: i32);
}

/// A host without links (other systems).
pub struct NoInventoryHost;

impl InventoryHost for NoInventoryHost {
    fn links(&self) -> Vec<InventoryLink> {
        Vec::new()
    }

    fn neighbours(&self, _ifindex: i32) -> Vec<DeviceNeighbour> {
        Vec::new()
    }

    fn bridge_fdb(&self) -> Vec<FdbEntry> {
        Vec::new()
    }

    fn confirm_stale_neighbours(&self, _ifindex: i32) {}
}

/// The neighbours the inventory read, handed to the terminal table so that
/// it reads none again; an interface the inventory did not read is asked
/// of the host.
struct ReadNetwork<'a> {
    host: &'a dyn InventoryHost,
    links: &'a [InventoryLink],
    lan: &'a [LanNeighbours],
}

impl DeviceNetwork for ReadNetwork<'_> {
    fn link_index(&self, name: &str) -> Option<i32> {
        self.links.iter().find(|link| link.name == name).map(|link| link.index)
    }

    fn neighbours(&self, ifindex: i32) -> Vec<DeviceNeighbour> {
        match self.lan.iter().find(|lan| lan.ifindex == ifindex) {
            Some(lan) => lan.neighbours.clone(),
            None => self.host.neighbours(ifindex),
        }
    }
}

/// The inventory's LAN interfaces (docs/DEVICES.md 6.2): the terminal
/// table's (the parents of the egress NAT entries) and the bridges with a
/// DHCPv4 server, sorted.
pub fn inventory_lan_names(egress_lan: &[String], configs: &[ManagedNetworkDHCPv4Config]) -> Vec<String> {
    let names: BTreeSet<String> = egress_lan
        .iter()
        .map(String::as_str)
        .chain(configs.iter().map(|config| config.bridge.as_str()))
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .collect();
    names.into_iter().collect()
}

/// What [`collect_inventory`] reads besides the host.
pub struct InventorySources<'a> {
    /// The process's terminal table; `None` lists the devices `db` stores.
    pub table: Option<&'a DeviceTable>,
    pub db: Option<&'a Db>,
    /// The parents of the egress NAT entries the kernel runtime runs.
    pub egress_lan: &'a [String],
    pub leases: &'a [ManagedNetworkDHCPv4LeaseRecord],
    pub configs: &'a [ManagedNetworkDHCPv4Config],
}

/// `GET /api/devices`: reads the LAN interfaces' neighbours (confirming
/// the stale ones first when `confirm`), the forwarding databases when a
/// LAN interface is a bridge, and the terminal table, which registers the
/// neighbours of its own LAN interfaces as before (a device only in a
/// lease or a reservation is not registered); then merges.
pub fn collect_inventory(sources: &InventorySources<'_>, host: &dyn InventoryHost, confirm: bool, now: i64) -> Result<DeviceList, DeviceTableError> {
    let names = inventory_lan_names(sources.egress_lan, sources.configs);
    let links = if names.is_empty() { Vec::new() } else { host.links() };
    let lan_links: Vec<&InventoryLink> = links.iter().filter(|link| link.index > 0 && names.contains(&link.name)).collect();
    if confirm {
        for link in &lan_links {
            host.confirm_stale_neighbours(link.index);
        }
    }
    let lan: Vec<LanNeighbours> = lan_links
        .iter()
        .map(|link| LanNeighbours { interface: link.name.clone(), ifindex: link.index, bridge: link.bridge, neighbours: host.neighbours(link.index) })
        .collect();
    let fdb = if lan.iter().any(|item| item.bridge) { host.bridge_fdb() } else { Vec::new() };
    let interface_names: BTreeMap<i32, String> = links.iter().map(|link| (link.index, link.name.clone())).collect();

    let list = match sources.table {
        Some(table) => table.list(&ReadNetwork { host, links: &links, lan: &lan }, now)?,
        None => DeviceTable::new(false, sources.db.cloned()).list(&NoDeviceNetwork, 0)?,
    };
    let devices = merge_inventory(&InventoryInputs {
        table: &list.devices,
        lan: &lan,
        leases: sources.leases,
        configs: sources.configs,
        fdb: &fdb,
        names: &interface_names,
    });
    // The list goes on without the names if the store cannot say them.
    let mut names = sources.db.map(|db| veer_store::get_device_names(db)).transpose().unwrap_or_else(|err| {
        log::printf!("devices: read the device names: {err:#}");
        None
    });
    let devices = devices
        .into_iter()
        .map(|mut view| {
            view.name = names.as_mut().and_then(|names| names.remove(&format_mac(&view.mac))).unwrap_or_default();
            view.removable = crate::device_table::removal_refusal(&view).is_none();
            view
        })
        .collect();
    Ok(DeviceList { enabled: list.enabled, devices, sampled_at_ms: list.sampled_at_ms, pacing: list.pacing, ..Default::default() })
}

/// The process's inventory state: the egress NAT parents the last
/// reconcile gave the kernel runtime (known whether or not the terminal
/// table is on) and when stale neighbours were last confirmed.
#[derive(Debug, Default)]
pub struct DeviceInventoryState {
    egress_lan: Mutex<Vec<String>>,
    confirmed_at: Mutex<Option<Instant>>,
    /// The last count of live flows by terminal index: when, its Unix
    /// milliseconds, the counts.
    connections: Mutex<Option<CountedConnections>>,
    /// The automatic cleanup's setting once read from the store.
    auto_cleanup_days: Mutex<Option<u32>>,
    /// When the monitor runs the automatic cleanup next.
    auto_cleanup_next: Mutex<Option<Instant>>,
}

#[derive(Debug, Clone)]
struct CountedConnections {
    at: Instant,
    sampled_at_ms: i64,
    by_index: BTreeMap<u32, u64>,
}

impl DeviceInventoryState {
    pub fn set_egress_lan(&self, names: &[String]) {
        *self.egress_lan.lock() = names.to_vec();
    }

    pub fn egress_lan(&self) -> Vec<String> {
        self.egress_lan.lock().clone()
    }

    /// Whether a list made at now confirms stale neighbours: at most once
    /// per [`INVENTORY_CONFIRM_EVERY`] for the API and plugins together.
    pub fn take_confirm(&self, now: Instant) -> bool {
        let mut at = self.confirmed_at.lock();
        if at.is_some_and(|at| now.saturating_duration_since(at) < INVENTORY_CONFIRM_EVERY) {
            return false;
        }
        *at = Some(now);
        true
    }

    /// The automatic cleanup's setting, None until read from the store.
    pub fn auto_cleanup_days(&self) -> crate::gosync::MutexGuard<'_, Option<u32>> {
        self.auto_cleanup_days.lock()
    }

    /// Whether the monitor's pass at now runs the automatic cleanup: the
    /// first time [`DEVICE_AUTO_CLEANUP_FIRST`] after the first pass (the
    /// neighbour tables fill after a start), then every
    /// [`DEVICE_AUTO_CLEANUP_EVERY`].
    pub fn take_auto_cleanup(&self, now: Instant) -> bool {
        let mut next = self.auto_cleanup_next.lock();
        match *next {
            None => {
                *next = Some(now + DEVICE_AUTO_CLEANUP_FIRST);
                false
            }
            Some(at) if now >= at => {
                *next = Some(now + DEVICE_AUTO_CLEANUP_EVERY);
                true
            }
            Some(_) => false,
        }
    }

    /// The live flows by terminal index and when they were counted (Unix
    /// milliseconds): the last count while it is younger than
    /// [`INVENTORY_CONNECTIONS_TTL`], else a new one from `count`. Callers
    /// at the same time wait for one count; a failed count (None) is not
    /// kept.
    pub fn connections(&self, now: Instant, count: impl FnOnce() -> Option<BTreeMap<u32, u64>>) -> Option<(i64, BTreeMap<u32, u64>)> {
        let mut last = self.connections.lock();
        if let Some(last) = last.as_ref().filter(|last| now.saturating_duration_since(last.at) < INVENTORY_CONNECTIONS_TTL) {
            return Some((last.sampled_at_ms, last.by_index.clone()));
        }
        let by_index = count()?;
        let sampled_at_ms = crate::device_table::unix_now_ms();
        *last = Some(CountedConnections { at: now, sampled_at_ms, by_index: by_index.clone() });
        Some((sampled_at_ms, by_index))
    }
}

/// The host the inventory reads.
pub fn host_inventory() -> Box<dyn InventoryHost> {
    #[cfg(target_os = "linux")]
    {
        Box::new(crate::device_inventory_linux::NetlinkInventoryHost)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Box::new(NoInventoryHost)
    }
}

// ---- DHCPv4 leases across restarts ----

fn stored_lease(record: &ManagedNetworkDHCPv4LeaseRecord) -> StoredDHCPv4Lease {
    StoredDHCPv4Lease {
        bridge: record.bridge.clone(),
        client_key: hex_encode(&record.client_key),
        mac: record.mac.clone(),
        ip: record.ip.clone(),
        hostname: record.hostname.clone(),
        expires_at: record.expires_at,
    }
}

/// A stored lease, unless its client key is not hex.
fn lease_record(stored: &StoredDHCPv4Lease) -> Option<ManagedNetworkDHCPv4LeaseRecord> {
    Some(ManagedNetworkDHCPv4LeaseRecord {
        bridge: stored.bridge.clone(),
        client_key: hex_decode(&stored.client_key)?,
        mac: stored.mac.clone(),
        ip: stored.ip.clone(),
        hostname: stored.hostname.clone(),
        expires_at: stored.expires_at,
    })
}

impl crate::procmgr::ProcessManager {
    /// The inventory: every device, merged (docs/DEVICES.md 6.3).
    pub(crate) fn inventory_list(&self, confirm: bool) -> Result<DeviceList, DeviceTableError> {
        let (leases, configs) = match &self.managed_network_runtime {
            Some(rt) => (rt.dhcpv4_leases(), rt.dhcpv4_configs()),
            None => (Vec::new(), Vec::new()),
        };
        let egress_lan = self.device_inventory.egress_lan();
        let sources = InventorySources { table: self.device_table.as_ref(), db: self.db.as_ref(), egress_lan: &egress_lan, leases: &leases, configs: &configs };
        let confirm = confirm && self.device_inventory.take_confirm(Instant::now());
        collect_inventory(&sources, host_inventory().as_ref(), confirm, crate::device_table::unix_now())
    }

    /// A device a policy write answered with, as the inventory shows it.
    pub(crate) fn inventory_view(&self, view: DeviceView) -> DeviceView {
        match self.inventory_list(false) {
            Ok(list) => list.devices.into_iter().find(|item| item.mac == view.mac).unwrap_or(view),
            Err(err) => {
                log::printf!("device inventory: {} for {}", err.message(), format_mac(&view.mac));
                view
            }
        }
    }

    /// Writes the DHCPv4 leases to the store, replacing the saved ones (the
    /// daemon stops, its DHCPv4 servers still run). The saved leases of a
    /// bridge that has no DHCPv4 server in this run stay until they expire:
    /// a daemon stopped before its LAN's plan came back (a plugin that has
    /// not started yet) does not lose them.
    pub fn save_dhcpv4_leases(&self) -> Result<()> {
        let (Some(rt), Some(db)) = (&self.managed_network_runtime, &self.db) else { return Ok(()) };
        let mut rows: Vec<StoredDHCPv4Lease> = rt.dhcpv4_leases().iter().map(stored_lease).collect();
        let served: BTreeSet<String> = rt.dhcpv4_configs().into_iter().map(|config| config.bridge).collect();
        let now = crate::device_table::unix_now();
        match veer_store::get_dhcpv4_leases(db) {
            Ok(saved) => rows.extend(saved.into_iter().filter(|row| row.expires_at > now && !served.contains(&row.bridge))),
            Err(err) => log::printf!("dhcpv4 leases: read the saved leases: {err:#}"),
        }
        veer_store::replace_dhcpv4_leases(db, &rows)
    }

    /// Hands the saved DHCPv4 leases to the managed network runtime, which
    /// gives each bridge's to its server when it creates it. Call before
    /// anything reconciles the managed networks.
    pub fn restore_dhcpv4_leases(&self) {
        let (Some(rt), Some(db)) = (&self.managed_network_runtime, &self.db) else { return };
        match veer_store::get_dhcpv4_leases(db) {
            Ok(rows) => {
                let records: Vec<ManagedNetworkDHCPv4LeaseRecord> = rows.iter().filter_map(lease_record).collect();
                if !records.is_empty() {
                    rt.restore_dhcpv4_leases(records);
                }
            }
            Err(err) => log::printf!("dhcpv4 leases: read the saved leases: {err:#}"),
        }
    }
}

#[cfg(test)]
mod tests;
