//! IPv6 of the terminal table (docs/DEVICES.md): the core programs forward
//! no IPv6 of the LAN, the kernel does, so two programs of their own count,
//! limit and block a device's IPv6 where it passes the LAN interfaces
//! (`device_ingress_v6`, `device_egress_v6`).
//!
//! They are loaded here, beside the core's collection and on its terminal
//! maps, only while the table is on, and attached to the interfaces the
//! Egress NATs serve, a bridge for its port. What stays within the site
//! does not count: `terminal_local_nets_v6` holds the addresses of this
//! host, the networks behind the LAN interfaces and those it is on, its
//! uplinks' aside, which this module keeps in step with the routes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv6Addr};

use anyhow::{anyhow, Result};
use veer_ebpf::hotrestart::names;
use veer_ebpf::netlink as tcnl;
use veer_ebpf::{hotrestart, Collection, CollectionOptions, CollectionSpec, Map};
use veer_gocompat::log;
use veer_sys::goip::IpNet;
use veer_sys::netlink::route::{RouteUpdate, RTPROT_KERNEL, RT_FILTER_TABLE, RT_TABLE_LOCAL, RT_TABLE_MAIN};
use veer_sys::netlink::{Link, Route, AF_INET6};
use veer_sys::nlretry;

use crate::kernel_load_settings_linux::KernelLoadSettings;
use crate::kernel_local_listener_linux::egress_nat_lan_interfaces;
use crate::kernel_runtime_linux::{
    coll_map, ensure_clsact_qdisc, kernel_program_id, load_embedded_kernel_object_spec, LinuxKernelRuleRuntime, PreparedKernelRule, TcRuntimeState,
    KERNEL_RULE_FLAG_EGRESS_NAT,
};

pub const KERNEL_DEVICE_INGRESS_V6_PROGRAM_NAME: &str = "device_ingress_v6";
pub const KERNEL_DEVICE_EGRESS_V6_PROGRAM_NAME: &str = "device_egress_v6";
/// The addresses on whose side of the router a packet does not count
/// (struct terminal_local_net_key_v6 -> 1).
pub const KERNEL_TERMINAL_LOCAL_NETS_V6_MAP_NAME: &str = "terminal_local_nets_v6";
/// The position of both programs: outside 1 to 8, which plugin hooks take on
/// a kernel without tcx (one priority takes one protocol). On ingress it is
/// after the core's programs where those attach by tcx and before them where
/// they are filters too; on egress it is after the listener's (3).
pub const KERNEL_DEVICE_V6_FILTER_PRIO: u16 = 9;
pub const KERNEL_DEVICE_V6_FILTER_HANDLE: u16 = 9;

const ETH_P_IPV6: u16 = 0x86dd;
/// RTN_LOCAL and RTN_ANYCAST: the addresses this host answers for.
const RTN_LOCAL: i32 = 2;
const RTN_ANYCAST: i32 = 4;

veer_ebpf::pod! {
    /// struct terminal_local_net_key_v6 (20 bytes): an LPM trie key.
    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct TerminalLocalNetKeyV6 {
        pub prefix_len: u32,
        pub addr: [u8; 16],
    }
}

/// Where a program is attached: the interface and whether on its egress.
type Position = (i32, bool);

/// Takes what only this module loads out of the core's spec.
pub fn strip_device_v6_objects(spec: &mut CollectionSpec) {
    spec.programs.remove(KERNEL_DEVICE_INGRESS_V6_PROGRAM_NAME);
    spec.programs.remove(KERNEL_DEVICE_EGRESS_V6_PROGRAM_NAME);
    spec.maps.remove(KERNEL_TERMINAL_LOCAL_NETS_V6_MAP_NAME);
}

/// The rest of the object: the two programs and the maps they use.
pub fn device_v6_spec(spec: CollectionSpec) -> Result<CollectionSpec> {
    let spec = crate::kernel_local_listener_linux::spec_of_programs(spec, &[KERNEL_DEVICE_INGRESS_V6_PROGRAM_NAME, KERNEL_DEVICE_EGRESS_V6_PROGRAM_NAME])?;
    let key = spec.maps.get(KERNEL_TERMINAL_LOCAL_NETS_V6_MAP_NAME).map_or(0, |map| map.key_size as usize);
    if key != size_of::<TerminalLocalNetKeyV6>() {
        return Err(anyhow!("map {KERNEL_TERMINAL_LOCAL_NETS_V6_MAP_NAME} has unexpected keys of {key} bytes"));
    }
    Ok(spec)
}

/// The programs as loaded beside one core collection.
struct LoadedDeviceV6 {
    /// The core's terminal table, by the ID of its map: another table needs
    /// the programs loaded again, on its maps.
    table_id: u32,
    coll: Collection,
    filters: BTreeMap<Position, tcnl::BpfFilter>,
    /// What the local networks follow from, and what the map holds of them.
    scope: DeviceNetScope,
    nets: BTreeSet<TerminalLocalNetKeyV6>,
}

/// Whose networks are local, by interface index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceNetScope {
    /// The inbound interfaces of the Egress NATs (a bridge for its port):
    /// every network behind them.
    pub lans: BTreeSet<i32>,
    /// Their outbound ones, with the bridge or the parent of each: not even
    /// the network the interface is on. Those of the IPv6 default routes
    /// count as such too.
    pub uplinks: BTreeSet<i32>,
}

impl DeviceNetScope {
    fn of(prepared: &[PreparedKernelRule], links: &[Link]) -> DeviceNetScope {
        let mut uplinks: BTreeSet<i32> =
            prepared.iter().filter(|item| item.value.flags & KERNEL_RULE_FLAG_EGRESS_NAT != 0).map(|item| item.out_if_index as i32).filter(|ifindex| *ifindex > 0).collect();
        let below: Vec<i32> = links.iter().map(|link| link.attrs()).filter(|attrs| uplinks.contains(&attrs.index)).flat_map(|attrs| [attrs.master_index, attrs.parent_index]).collect();
        uplinks.extend(below.into_iter().filter(|ifindex| *ifindex > 0));
        DeviceNetScope { lans: egress_nat_lan_interfaces(prepared, links), uplinks }
    }
}

/// What the TC runtime keeps for the devices' IPv6.
#[derive(Default)]
pub struct DeviceV6 {
    loaded: Option<LoadedDeviceV6>,
    /// Why the devices' IPv6 is not counted, limited or blocked.
    error: String,
    /// Nothing of an earlier process is left in the kernel.
    clean: bool,
}

fn program_name(egress: bool) -> &'static str {
    if egress {
        KERNEL_DEVICE_EGRESS_V6_PROGRAM_NAME
    } else {
        KERNEL_DEVICE_INGRESS_V6_PROGRAM_NAME
    }
}

fn device_filter((ifindex, egress): Position) -> tcnl::BpfFilter {
    tcnl::BpfFilter {
        link_index: ifindex,
        handle: tcnl::make_handle(0, KERNEL_DEVICE_V6_FILTER_HANDLE),
        parent: if egress { tcnl::HANDLE_MIN_EGRESS } else { tcnl::HANDLE_MIN_INGRESS },
        priority: KERNEL_DEVICE_V6_FILTER_PRIO,
        // One for IPv6 does not see a frame with a priority tag, so the
        // ingress program looks for itself; this host sends no such frames.
        protocol: if egress { ETH_P_IPV6 } else { tcnl::ETH_P_ALL },
        fd: -1,
        name: program_name(egress).to_string(),
        direct_action: true,
        ..Default::default()
    }
}

/// Whether a filter is one of these programs'.
pub fn is_device_v6_filter(filter: &tcnl::Filter) -> bool {
    filter.priority == KERNEL_DEVICE_V6_FILTER_PRIO
        && filter.handle == tcnl::make_handle(0, KERNEL_DEVICE_V6_FILTER_HANDLE)
        && filter.bpf.as_ref().is_some_and(|bpf| bpf.name == KERNEL_DEVICE_INGRESS_V6_PROGRAM_NAME || bpf.name == KERNEL_DEVICE_EGRESS_V6_PROGRAM_NAME)
}

/// The filter of these programs at a position, by the ID of its program.
fn attached_program(position: Position) -> Result<Option<u32>> {
    let want = device_filter(position);
    let filters = tcnl::filter_list(want.link_index, want.parent)?;
    Ok(filters.iter().find(|filter| is_device_v6_filter(filter)).and_then(|filter| filter.bpf.as_ref()).map(|bpf| bpf.id))
}

impl TerminalLocalNetKeyV6 {
    fn new(addr: u128, prefix_len: u32) -> TerminalLocalNetKeyV6 {
        let addr = if prefix_len == 0 { 0 } else { addr & (u128::MAX << (128 - prefix_len)) };
        TerminalLocalNetKeyV6 { prefix_len, addr: addr.to_be_bytes() }
    }
}

fn net_key(net: &IpNet) -> Option<TerminalLocalNetKeyV6> {
    let IpAddr::V6(addr) = net.ip else { return None };
    Some(TerminalLocalNetKeyV6::new(addr.into(), u32::from(net.prefix_len).min(128)))
}

/// The networks no other one of them holds: an address in a network, such as
/// each interface's link-local one, needs no entry of its own.
fn widest_nets(nets: BTreeSet<TerminalLocalNetKeyV6>) -> BTreeSet<TerminalLocalNetKeyV6> {
    let mut out = BTreeSet::new();
    let mut lens = BTreeSet::new();
    // They come by their prefix length, the shortest first.
    for net in nets {
        let addr = u128::from_be_bytes(net.addr);
        if !lens.iter().any(|&len| out.contains(&TerminalLocalNetKeyV6::new(addr, len))) {
            lens.insert(net.prefix_len);
            out.insert(net);
        }
    }
    out
}

/// The interfaces a route leaves by.
fn route_links(route: &Route) -> impl Iterator<Item = i32> + '_ {
    route.multi_path.iter().map(|hop| hop.link_index).chain([route.link_index]).filter(|ifindex| *ifindex > 0)
}

/// The network a route of the main table leads to, but for a default route.
fn route_net(route: &Route) -> Option<IpNet> {
    route.dst.filter(|dst| dst.prefix_len > 0)
}

/// What does not count as the Internet: link-local and multicast, this
/// host's addresses (`local`, the local table's routes), the networks the
/// main table reaches by a LAN interface, those behind another router there
/// included, and the ones this host has an address in, other than its
/// uplinks'.
pub fn device_local_nets_v6(local: &[Route], main: &[Route], scope: &DeviceNetScope) -> BTreeSet<TerminalLocalNetKeyV6> {
    let fixed = [(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10), (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8)];
    let fixed = fixed.iter().map(|(addr, len)| IpNet::new(IpAddr::V6(*addr), *len));
    let host = local.iter().filter(|route| matches!(route.ty, RTN_LOCAL | RTN_ANYCAST)).filter_map(|route| route.dst);
    let uplinks: BTreeSet<i32> = main.iter().filter(|route| route_net(route).is_none()).flat_map(route_links).chain(scope.uplinks.iter().copied()).collect();
    let on_link = |route: &Route| route.protocol == RTPROT_KERNEL && route.gw.is_none() && !uplinks.contains(&route.link_index);
    let near = main.iter().filter(|route| route_links(route).any(|ifindex| scope.lans.contains(&ifindex)) || on_link(route)).filter_map(route_net);
    widest_nets(fixed.chain(host).chain(near).filter_map(|net| net_key(&net)).collect())
}

/// The interfaces where one of `attachments` (the program's ID at its
/// position) is not in its place, though the interface is there. It blocks.
fn interfaces_without(attachments: &[(Position, u32)]) -> BTreeSet<i32> {
    let lost = |(position, id): &(Position, u32)| attached_program(*position).is_ok_and(|attached| attached != Some(*id)) && veer_sys::netlink::link_by_index(position.0).is_ok();
    attachments.iter().filter(|attachment| lost(attachment)).map(|(position, _)| position.0).collect()
}

/// Reads the routes for [`device_local_nets_v6`]. It blocks.
pub fn read_device_local_nets_v6(scope: &DeviceNetScope) -> Result<BTreeSet<TerminalLocalNetKeyV6>> {
    let table = |table: i32| {
        let filter = Route { table, ..Default::default() };
        nlretry::route_list_filtered(AF_INET6, Some(&filter), RT_FILTER_TABLE).map_err(|err| err.context(format!("list IPv6 routes of table {table}")))
    };
    Ok(device_local_nets_v6(&table(RT_TABLE_LOCAL)?, &table(RT_TABLE_MAIN)?, scope))
}

/// Whether a route change may move what counts as local; a default route
/// too, which says what is an uplink.
pub fn device_nets_v6_route_change(update: &RouteUpdate) -> bool {
    let route = &update.route;
    route.family == AF_INET6
        && match route.table {
            RT_TABLE_LOCAL => matches!(route.ty, RTN_LOCAL | RTN_ANYCAST),
            RT_TABLE_MAIN => true,
            _ => false,
        }
}

impl LoadedDeviceV6 {
    fn nets_map(&self) -> Result<&Map> {
        self.coll.maps.get(KERNEL_TERMINAL_LOCAL_NETS_V6_MAP_NAME).ok_or_else(|| anyhow!("kernel object has no map {KERNEL_TERMINAL_LOCAL_NETS_V6_MAP_NAME}"))
    }

    /// Brings the map in step with `wanted`. A network it has no room for
    /// counts as the Internet; the error says so once the others are in.
    fn write_nets(&mut self, wanted: &BTreeSet<TerminalLocalNetKeyV6>) -> Result<()> {
        // The new ones first, so that what one of them takes over from others
        // stays local throughout; what found no room gets that of the old.
        let _ = self.add_nets(wanted);
        let mut failed = None;
        for key in self.nets.difference(wanted).copied().collect::<Vec<_>>() {
            match self.nets_map()?.delete(&key) {
                Err(err) if !err.is_key_not_exist() => failed = Some(anyhow!("write {KERNEL_TERMINAL_LOCAL_NETS_V6_MAP_NAME}: {err}")),
                _ => {
                    self.nets.remove(&key);
                }
            };
        }
        self.add_nets(wanted)?;
        failed.map_or(Ok(()), Err)
    }

    fn add_nets(&mut self, wanted: &BTreeSet<TerminalLocalNetKeyV6>) -> Result<()> {
        let mut failed = None;
        for key in wanted.difference(&self.nets).copied().collect::<Vec<_>>() {
            match self.nets_map()?.put(&key, &1u32) {
                Err(err) => failed = Some(anyhow!("write {KERNEL_TERMINAL_LOCAL_NETS_V6_MAP_NAME}: {err}")),
                Ok(()) => {
                    self.nets.insert(key);
                }
            }
        }
        failed.map_or(Ok(()), Err)
    }

    fn attach(&mut self, position: Position) -> Result<()> {
        let program = self.coll.require_program(program_name(position.1))?;
        let id = kernel_program_id(Some(program));
        if self.filters.get(&position).is_some_and(|filter| filter.id == id) && attached_program(position).is_ok_and(|attached| attached == Some(id)) {
            return Ok(());
        }
        let filter = tcnl::BpfFilter { fd: program.fd(), id, ..device_filter(position) };
        ensure_clsact_qdisc(i64::from(position.0))?;
        tcnl::filter_replace(&filter)?;
        self.filters.insert(position, filter);
        Ok(())
    }
}

impl DeviceV6 {
    /// Loads the programs beside `core`.
    fn load(core: &Collection, settings: KernelLoadSettings, table_id: u32) -> Result<LoadedDeviceV6> {
        let spec = device_v6_spec(load_embedded_kernel_object_spec(settings)?)?;
        let shared: HashMap<String, &Map> =
            spec.maps.iter().filter(|(_, map)| !map.is_data_section()).filter_map(|(name, _)| core.maps.get(name).map(|map| (name.clone(), map))).collect();
        let sizes: BTreeMap<String, veer_ebpf::MapDescriptor> = shared.iter().map(|(name, map)| (name.clone(), map.descriptor())).collect();
        let spec = hotrestart::spec_with_replacement_capacities(&spec, &sizes)?;
        let coll = Collection::new_with_options(&spec, &CollectionOptions::kernel(shared))?;
        Ok(LoadedDeviceV6 { table_id, coll, filters: BTreeMap::new(), scope: DeviceNetScope::default(), nets: BTreeSet::new() })
    }

    /// Counts, limits and blocks the devices' IPv6 on the LAN interfaces of
    /// the prepared rules, or takes the programs away while the table is
    /// off. A failure leaves the devices' IPv4 as it is and is logged.
    pub fn sync(&mut self, core: &Collection, settings: KernelLoadSettings, prepared: &[PreparedKernelRule]) {
        if !settings.terminals {
            self.remove();
            return;
        }
        let result = self.apply(core, settings, prepared);
        self.report(result);
    }

    fn report(&mut self, result: Result<()>) {
        let error = result.err().map_or_else(String::new, |err| format!("{err:#}"));
        if error != self.error {
            if error.is_empty() {
                log::printf!("kernel dataplane: the devices' IPv6 is counted again");
            } else {
                log::printf!("kernel dataplane: the devices' IPv6 is not counted, limited or blocked everywhere: {error}");
            }
            self.error = error;
        }
    }

    fn apply(&mut self, core: &Collection, settings: KernelLoadSettings, prepared: &[PreparedKernelRule]) -> Result<()> {
        let table_id = coll_map(core, names::TERMINAL_IDS).ok_or_else(|| anyhow!("kernel object is missing map {}", names::TERMINAL_IDS))?.id()?;
        let links = nlretry::link_list().map_err(|err| err.context("list links"))?;
        if self.loaded.as_ref().is_none_or(|loaded| loaded.table_id != table_id) {
            // The filters of the last load stay until this one's replace
            // them; they are taken over below.
            let filters = self.loaded.take().map(|loaded| loaded.filters).unwrap_or_default();
            match DeviceV6::load(core, settings, table_id) {
                Ok(loaded) => self.loaded = Some(LoadedDeviceV6 { filters, ..loaded }),
                Err(err) => {
                    remove_filters(&filters);
                    self.sweep(&links, &BTreeSet::new());
                    return Err(err.context("load the IPv6 device programs"));
                }
            }
        }
        let Some(loaded) = self.loaded.as_mut() else { return Ok(()) };
        loaded.scope = DeviceNetScope::of(prepared, &links);
        // Before the programs attach, so that nothing local counts. Without
        // any of them everything would.
        let nets = read_device_local_nets_v6(&loaded.scope).and_then(|nets| loaded.write_nets(&nets));
        if loaded.nets.is_empty() {
            return nets;
        }
        // A MAC address names a device, so a tunnel has none.
        let lans: BTreeSet<i32> = links.iter().filter(|link| has_ethernet_header(link)).map(|link| link.attrs().index).filter(|ifindex| loaded.scope.lans.contains(ifindex)).collect();
        let wanted: BTreeSet<Position> = lans.iter().flat_map(|&ifindex| [(ifindex, false), (ifindex, true)]).collect();
        let mut failed = None;
        for &position in &wanted {
            match loaded.attach(position) {
                // Gone since the links were listed.
                Err(_) if veer_sys::netlink::link_by_index(position.0).is_err() => {}
                Err(err) => failed = Some(err.context(format!("attach {} on ifindex {}", program_name(position.1), position.0))),
                Ok(()) => {}
            }
        }
        loaded.filters.retain(|position, filter| {
            let keep = wanted.contains(position);
            if !keep {
                let _ = tcnl::filter_del(filter);
            }
            keep
        });
        self.sweep(&links, &lans);
        // Where this process's program did not get its place, an earlier
        // one's may still have it.
        self.clean &= failed.is_none();
        failed.map_or(nets, Err)
    }

    /// Takes away what an earlier process left, until that worked once; on
    /// `kept` this one's programs have replaced it.
    fn sweep(&mut self, links: &[Link], kept: &BTreeSet<i32>) {
        if !self.clean {
            self.clean = remove_leftover_filters(links, kept).is_ok();
        }
    }

    /// The programs attached, by their IDs.
    fn attachments(&self) -> Vec<(Position, u32)> {
        self.loaded.iter().flat_map(|loaded| &loaded.filters).map(|(position, filter)| (*position, filter.id)).collect()
    }

    /// Whose networks the loaded programs take for local.
    pub fn net_scope(&self) -> Option<DeviceNetScope> {
        self.loaded.as_ref().map(|loaded| loaded.scope.clone())
    }

    /// Takes over the local networks read for `scope` after a route change,
    /// unless a reconcile, which reads them itself, has moved on since.
    pub fn put_nets(&mut self, scope: &DeviceNetScope, nets: Result<BTreeSet<TerminalLocalNetKeyV6>>) {
        let Some(loaded) = self.loaded.as_mut().filter(|loaded| loaded.scope == *scope) else { return };
        let result = nets.and_then(|nets| loaded.write_nets(&nets));
        // One that failed before may have failed at the programs, which the
        // next reconcile tries again.
        if self.error.is_empty() || result.is_err() {
            self.report(result);
        }
    }

    /// Takes the programs away; also what an earlier process left.
    pub fn remove(&mut self) {
        if let Some(loaded) = self.loaded.take() {
            remove_filters(&loaded.filters);
        }
        self.error.clear();
        if !self.clean {
            if let Ok(links) = nlretry::link_list() {
                self.sweep(&links, &BTreeSet::new());
            }
        }
    }
}

fn has_ethernet_header(link: &Link) -> bool {
    link.attrs().hardware_addr.as_ref().is_some_and(|mac| mac.len() == 6)
}

fn remove_filters(filters: &BTreeMap<Position, tcnl::BpfFilter>) {
    for filter in filters.values() {
        let _ = tcnl::filter_del(filter);
    }
}

/// Takes away the programs an earlier process left on interfaces other than
/// `kept`. Only one with a clsact qdisc can have them. An error leaves the
/// others to be tried all the same.
fn remove_leftover_filters(links: &[Link], kept: &BTreeSet<i32>) -> Result<()> {
    let qdiscs = nlretry::do_retry(veer_sys::netlink::qdisc_list)?;
    let mut result = Ok(());
    let clsact: BTreeSet<i32> = qdiscs.iter().filter(|qdisc| qdisc.kind == "clsact").map(|qdisc| qdisc.ifindex).collect();
    for ifindex in links.iter().map(|link| link.attrs().index).filter(|ifindex| clsact.contains(ifindex) && !kept.contains(ifindex)) {
        for position in [(ifindex, false), (ifindex, true)] {
            let removed = attached_program(position).and_then(|attached| if attached.is_some() { Ok(tcnl::filter_del(&device_filter(position))?) } else { Ok(()) });
            result = result.and(removed);
        }
    }
    result
}

impl TcRuntimeState {
    /// Brings the devices' IPv6 programs in step with the prepared rules.
    pub fn sync_device_v6_locked(&mut self, core: &Collection) {
        self.device_v6.sync(core, self.conf.load_settings(), &self.prepared_rules);
    }
}

impl LinuxKernelRuleRuntime {
    /// Attaches the devices' IPv6 programs again where something else took
    /// them away, a cleared qdisc for one. One that never got its place is
    /// left to the next reconcile.
    pub fn repair_device_v6_attachments(&self) {
        let attachments = self.state.lock().device_v6.attachments();
        if interfaces_without(&attachments).is_empty() {
            return;
        }
        let mut st = self.state.lock();
        let Some(core) = st.coll.clone() else { return };
        // A reconcile may have been first.
        let lost = interfaces_without(&st.device_v6.attachments());
        if lost.is_empty() {
            return;
        }
        st.sync_device_v6_locked(&core);
        if interfaces_without(&st.device_v6.attachments()).is_empty() {
            log::printf!("kernel dataplane self-heal: the devices' IPv6 programs were gone from ifindex {lost:?} and are attached again");
        }
    }
}

#[cfg(test)]
mod tests;
