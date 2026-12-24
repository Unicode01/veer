//! TCP of egress targets for a listener on this host (`tcp_listener_port`
//! of `egress_target_plans`, docs/PLUGIN.md): a proxy core takes the LAN's
//! connections as sockets of the kernel's TCP instead of packets from a
//! tunnel interface it runs a TCP stack for.
//!
//! The core TC programs hand TCP that chose such a target to
//! `forward_local_listener_v4`, the second place of
//! tc_egress_nat_new_chain_v4. That program, the one that counts the replies
//! (`local_listener_reply_v4`, on the egress hook of the LAN interfaces) and
//! the table of the connections are loaded here, beside the core's
//! collection and on its maps, only while a target has a listener: without
//! one the place in the chain is empty and nothing else is there. A policy
//! rule routes the mark of the packets to the local stack.
//!
//! IPv4 only; the IPv6 packets of a target go on to its interface.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_ebpf::netlink as tcnl;
use veer_ebpf::{hotrestart, Collection, CollectionOptions, CollectionSpec, Map};
use veer_gocompat::log;
use veer_sys::goip::IpNet;
use veer_sys::netlink::route::{RTPROT_STATIC, RT_FILTER_TABLE, RT_TABLE_MAIN};
use veer_sys::netlink::{self, Link, Route, Rule, AF_INET};
use veer_sys::nlretry;

use crate::dataplane_policy::{EgressTargetTcpListenerStatus, FlowEvictFilter, EGRESS_TARGET_STATUS_DOWN, EGRESS_TARGET_STATUS_RUNNING};
use crate::kernel_load_settings_linux::KernelLoadSettings;
use crate::kernel_policy_linux::PreparedEgressTarget;
use crate::kernel_tc_egress_nat_new_linux::KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME;
use crate::kernel_runtime_linux::{
    coll_map, ensure_clsact_qdisc, kernel_monotonic_now_ns, kernel_program_id, load_embedded_kernel_object_spec, PreparedKernelRule, TcRuntimeState, KERNEL_RULE_FLAG_EGRESS_NAT,
};

/// The place of the listener program in tc_egress_nat_new_chain_v4
/// (FORWARD_TC_LOCAL_LISTENER_V4).
pub const TC_LOCAL_LISTENER_CHAIN_INDEX: u32 = 1;
/// The connections the listeners took (struct local_conn_key_v4 -> struct
/// local_conn_value_v4).
pub const KERNEL_LOCAL_CONNS_MAP_NAME: &str = "local_conns_v4";
pub const KERNEL_LOCAL_LISTENER_PROGRAM_NAME: &str = "forward_local_listener_v4";
pub const KERNEL_LOCAL_LISTENER_REPLY_PROGRAM_NAME: &str = "local_listener_reply_v4";
/// The position of the reply program on the egress hook of a LAN
/// interface, next to the NPTv6 programs' (2).
pub const KERNEL_LOCAL_LISTENER_FILTER_PRIO: u16 = 3;
pub const KERNEL_LOCAL_LISTENER_FILTER_HANDLE: u16 = 3;

/// skb->mark of the packets (FORWARD_LOCAL_LISTENER_MARK).
pub const LOCAL_LISTENER_MARK: u32 = 0x7667_0000;
pub const LOCAL_LISTENER_MARK_MASK: u32 = 0xffff_0000;
/// The table that delivers every destination to the local stack.
pub const LOCAL_LISTENER_TABLE: i32 = 0x7667_0000;
/// What this host sends keeps the main table, also with the mark: reverse
/// path checks look a client's address up as if this host sent to it, with
/// the packet's mark where src_valid_mark is set.
pub const LOCAL_LISTENER_RULE_PRIORITY_OUTPUT: i32 = 5202;
pub const LOCAL_LISTENER_RULE_PRIORITY: i32 = 5203;

const RTN_LOCAL: i32 = 2;
const RT_SCOPE_HOST: u8 = 254;

/// FORWARD_LOCAL_CONN_*.
const LOCAL_CONN_EVICTED: u32 = 0x1;
const LOCAL_CONN_CLOSING: u32 = 0x2 | 0x4;
/// An entry without a packet for this long is not counted as active; the
/// table drops the oldest by itself.
const LOCAL_CONN_ACTIVE_NS: u64 = 10 * 60 * 1_000_000_000;

veer_ebpf::pod! {
    /// struct local_conn_key_v4 (12 bytes), in host byte order.
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct LocalConnKeyV4 {
        pub client_addr: u32,
        pub dst_addr: u32,
        pub client_port: u16,
        pub dst_port: u16,
    }
}

veer_ebpf::pod! {
    /// struct local_conn_value_v4 (24 bytes).
    #[derive(Debug, PartialEq, Eq)]
    pub struct LocalConnValueV4 {
        pub last_seen_ns: u64,
        pub rule_id: u32,
        pub in_ifindex: u32,
        pub terminal: u32,
        pub flags: u32,
    }
}

/// Takes what only this module loads out of the core's spec.
pub fn strip_local_listener_objects(spec: &mut CollectionSpec) {
    spec.programs.remove(KERNEL_LOCAL_LISTENER_PROGRAM_NAME);
    spec.programs.remove(KERNEL_LOCAL_LISTENER_REPLY_PROGRAM_NAME);
    spec.maps.remove(KERNEL_LOCAL_CONNS_MAP_NAME);
}

/// Only the programs `names` of the object and the maps they use.
pub fn spec_of_programs(mut spec: CollectionSpec, names: &[&str]) -> Result<CollectionSpec> {
    let mut programs = BTreeMap::new();
    let mut maps = BTreeMap::new();
    for &name in names {
        let program = spec.programs.remove(name).ok_or_else(|| anyhow!("kernel object has no program {name}"))?;
        for map in program.map_references() {
            if let Some(map_spec) = spec.maps.get(&map) {
                maps.insert(map, map_spec.clone());
            }
        }
        programs.insert(name.to_string(), program);
    }
    spec.variables.retain(|_, variable| maps.contains_key(&variable.section_name));
    spec.programs = programs;
    spec.maps = maps;
    Ok(spec)
}

/// The rest of the object: the two programs and the maps they use.
pub fn local_listener_spec(spec: CollectionSpec) -> Result<CollectionSpec> {
    let spec = spec_of_programs(spec, &[KERNEL_LOCAL_LISTENER_PROGRAM_NAME, KERNEL_LOCAL_LISTENER_REPLY_PROGRAM_NAME])?;
    let conns = spec.maps.get(KERNEL_LOCAL_CONNS_MAP_NAME).map_or((0, 0), |map| (map.key_size as usize, map.value_size as usize));
    if conns != (size_of::<LocalConnKeyV4>(), size_of::<LocalConnValueV4>()) {
        return Err(anyhow!("map {KERNEL_LOCAL_CONNS_MAP_NAME} has unexpected sizes {conns:?}"));
    }
    Ok(spec)
}

/// The programs as loaded beside one core collection.
struct LoadedLocalListener {
    /// The core's chain, by the ID of its map: another collection needs the
    /// programs loaded again, on its maps.
    chain_id: u32,
    coll: Arc<Collection>,
    /// The first program is in the chain.
    installed: bool,
    /// The LAN interfaces with the reply program.
    replies: BTreeMap<i32, tcnl::BpfFilter>,
}

/// What the TC runtime keeps for the listeners.
#[derive(Default)]
pub struct LocalListeners {
    loaded: Option<LoadedLocalListener>,
    /// Why the targets' TCP does not go to their listeners.
    error: String,
    /// Nothing of an earlier process is left in the kernel.
    clean: bool,
    /// The routing of a listener was found when it was taken away, by an
    /// earlier process unless this one loaded the programs.
    found: bool,
    /// The filters of an earlier process on interfaces without a listener's
    /// clients are gone.
    swept: bool,
}

/// The interfaces the LAN's packets pass: the inbound interfaces of the
/// Egress NATs, a bridge for its port.
pub fn egress_nat_lan_interfaces(prepared: &[PreparedKernelRule], links: &[Link]) -> BTreeSet<i32> {
    let by_index: BTreeMap<i32, &Link> = links.iter().map(|link| (link.attrs().index, link)).collect();
    let mut out = BTreeSet::new();
    for item in prepared.iter().filter(|item| item.value.flags & KERNEL_RULE_FLAG_EGRESS_NAT != 0) {
        let Some(link) = by_index.get(&(item.in_if_index as i32)) else { continue };
        let master = by_index.get(&link.attrs().master_index).filter(|master| master.link_type() == "bridge");
        out.insert(master.map_or(link.attrs().index, |master| master.attrs().index));
    }
    out
}

fn reply_filter(ifindex: i32) -> tcnl::BpfFilter {
    tcnl::BpfFilter {
        link_index: ifindex,
        handle: tcnl::make_handle(0, KERNEL_LOCAL_LISTENER_FILTER_HANDLE),
        parent: tcnl::HANDLE_MIN_EGRESS,
        priority: KERNEL_LOCAL_LISTENER_FILTER_PRIO,
        protocol: tcnl::ETH_P_ALL,
        fd: -1,
        name: KERNEL_LOCAL_LISTENER_REPLY_PROGRAM_NAME.to_string(),
        direct_action: true,
        ..Default::default()
    }
}

fn local_default_route() -> Result<Route> {
    let lo = nlretry::link_by_name("lo").map_err(|err| err.context("resolve lo"))?;
    Ok(Route {
        family: AF_INET,
        table: LOCAL_LISTENER_TABLE,
        dst: Some(IpNet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
        link_index: lo.attrs().index,
        scope: RT_SCOPE_HOST,
        protocol: RTPROT_STATIC,
        ty: RTN_LOCAL,
        ..Default::default()
    })
}

fn local_listener_rules() -> [Rule; 2] {
    let rule = |priority: i32, table: i32, iif: &str| {
        let mut rule = Rule::new();
        rule.family = AF_INET;
        rule.priority = priority;
        rule.mark = LOCAL_LISTENER_MARK;
        rule.mask = Some(LOCAL_LISTENER_MARK_MASK);
        rule.table = table;
        rule.iif_name = iif.to_string();
        rule
    };
    [rule(LOCAL_LISTENER_RULE_PRIORITY_OUTPUT, RT_TABLE_MAIN, "lo"), rule(LOCAL_LISTENER_RULE_PRIORITY, LOCAL_LISTENER_TABLE, "")]
}

fn same_rule(have: &Rule, want: &Rule) -> bool {
    have.priority == want.priority
        && have.mark == want.mark
        && have.mask.unwrap_or(u32::MAX) == want.mask.unwrap_or(u32::MAX)
        && have.table == want.table
        && have.iif_name == want.iif_name
}

fn is_local_listener_rule(rule: &Rule) -> bool {
    matches!(rule.priority, LOCAL_LISTENER_RULE_PRIORITY_OUTPUT | LOCAL_LISTENER_RULE_PRIORITY) && rule.mark & LOCAL_LISTENER_MARK_MASK == LOCAL_LISTENER_MARK
}

fn errno_is(err: &anyhow::Error, code: rustix::io::Errno) -> bool {
    netlink::errno_is(err, code.raw_os_error())
}

/// Puts the table and the rules there, whatever of them already stands.
/// Writing the route again as it is costs no event.
fn add_local_listener_routes() -> Result<()> {
    netlink::route_replace(&local_default_route()?).map_err(|err| err.context(format!("write table {LOCAL_LISTENER_TABLE}")))?;
    let present = nlretry::rule_list(AF_INET).map_err(|err| err.context("list IPv4 rules"))?;
    // The rule for this host's own packets first: without it the other one
    // would take them.
    for rule in &local_listener_rules() {
        if present.iter().any(|have| same_rule(have, rule)) {
            continue;
        }
        match netlink::rule_add(rule) {
            Err(err) if !errno_is(&err, rustix::io::Errno::EXIST) => return Err(err.context(format!("add IPv4 rule priority {}", rule.priority))),
            _ => {}
        }
    }
    Ok(())
}

/// Removes the rules and the table. Sets `found` when a rule stood, which
/// says that listeners were in use, also when it fails later.
fn remove_local_listener_routes(found: &mut bool) -> Result<()> {
    let rules = nlretry::rule_list(AF_INET).map_err(|err| err.context("list IPv4 rules"))?;
    // The one that delivers first, for the same reason as above.
    let mut ours: Vec<&Rule> = rules.iter().filter(|rule| is_local_listener_rule(rule)).collect();
    ours.sort_by_key(|rule| std::cmp::Reverse(rule.priority));
    for rule in ours {
        *found = true;
        match netlink::rule_del(rule) {
            Err(err) if !errno_is(&err, rustix::io::Errno::NOENT) => return Err(err.context(format!("delete IPv4 rule priority {}", rule.priority))),
            _ => {}
        }
    }
    let filter = Route { table: LOCAL_LISTENER_TABLE, ..Default::default() };
    let routes = nlretry::route_list_filtered(AF_INET, Some(&filter), RT_FILTER_TABLE).map_err(|err| err.context(format!("list table {LOCAL_LISTENER_TABLE}")))?;
    for route in &routes {
        match netlink::route_del(route) {
            Err(err) if !errno_is(&err, rustix::io::Errno::SRCH) && !errno_is(&err, rustix::io::Errno::NOENT) => {
                return Err(err.context(format!("delete the route of table {LOCAL_LISTENER_TABLE}")))
            }
            _ => {}
        }
    }
    Ok(())
}

/// Whether listeners take the TCP of a prepared target.
fn has_listener(item: &PreparedEgressTarget) -> bool {
    item.up() && item.target.tcp_listener_port != 0
}

impl LocalListeners {
    /// Loads the programs beside `core`.
    fn load(core: &Collection, settings: KernelLoadSettings) -> Result<LoadedLocalListener> {
        let chain = coll_map(core, KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME).ok_or_else(|| anyhow!("kernel object is missing map {KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME}"))?;
        let spec = local_listener_spec(load_embedded_kernel_object_spec(settings)?)?;
        let shared: HashMap<String, &Map> =
            spec.maps.iter().filter(|(_, map)| !map.is_data_section()).filter_map(|(name, _)| core.maps.get(name).map(|map| (name.clone(), map))).collect();
        let sizes: BTreeMap<String, veer_ebpf::MapDescriptor> = shared.iter().map(|(name, map)| (name.clone(), map.descriptor())).collect();
        let spec = hotrestart::spec_with_replacement_capacities(&spec, &sizes)?;
        let coll = Collection::new_with_options(&spec, &CollectionOptions::kernel(shared))?;
        Ok(LoadedLocalListener { chain_id: chain.id()?, coll: Arc::new(coll), installed: false, replies: BTreeMap::new() })
    }

    /// Makes the kernel hand the targets' TCP over, or takes all of it away
    /// when no target has a listener. A failure leaves the targets'
    /// interfaces in charge of their TCP and says so in their status.
    pub fn sync(&mut self, core: &Collection, settings: KernelLoadSettings, targets: &[PreparedEgressTarget], prepared: &[PreparedKernelRule]) {
        if !targets.iter().any(has_listener) {
            self.remove(Some(core));
            return;
        }
        let error = match self.apply(core, settings, prepared) {
            Ok(()) => String::new(),
            Err(err) => {
                if let Some(chain) = coll_map(core, KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME) {
                    let _ = chain.delete(&TC_LOCAL_LISTENER_CHAIN_INDEX);
                }
                if let Some(loaded) = self.loaded.as_mut() {
                    loaded.installed = false;
                }
                format!("{err:#}")
            }
        };
        if error != self.error {
            if error.is_empty() {
                log::printf!("kernel dataplane: TCP of the egress targets with a listener goes to it again");
            } else {
                log::printf!("kernel dataplane: TCP of the egress targets with a listener stays on their interfaces: {error}");
            }
            self.error = error;
        }
    }

    fn apply(&mut self, core: &Collection, settings: KernelLoadSettings, prepared: &[PreparedKernelRule]) -> Result<()> {
        self.clean = false;
        // Each time: nothing says when somebody else took a rule away.
        add_local_listener_routes()?;
        let chain_id = coll_map(core, KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME).and_then(|chain| chain.id().ok());
        if self.loaded.as_ref().is_none_or(|loaded| Some(loaded.chain_id) != chain_id) {
            // The filters of the last load stay until this one's replace
            // them; they are taken over below.
            let replies = self.loaded.take().map(|loaded| loaded.replies).unwrap_or_default();
            let mut loaded = LocalListeners::load(core, settings).map_err(|err| {
                err.context("load the listener programs (they need Linux 5.7)")
            })?;
            loaded.replies = replies;
            self.loaded = Some(loaded);
        }
        let Some(loaded) = self.loaded.as_mut() else { return Ok(()) };
        let links = nlretry::link_list().map_err(|err| err.context("list links"))?;
        let wanted = egress_nat_lan_interfaces(prepared, &links);
        let program = loaded.coll.require_program(KERNEL_LOCAL_LISTENER_REPLY_PROGRAM_NAME)?;
        let id = kernel_program_id(Some(program));
        let mut failed = None;
        for &ifindex in &wanted {
            if loaded.replies.get(&ifindex).is_some_and(|filter| filter.id == id) && reply_filter_present(ifindex, id) {
                continue;
            }
            let filter = tcnl::BpfFilter { fd: program.fd(), id, ..reply_filter(ifindex) };
            match ensure_clsact_qdisc(i64::from(ifindex)).and_then(|()| tcnl::filter_replace(&filter).map_err(anyhow::Error::from)) {
                Ok(()) => {
                    loaded.replies.insert(ifindex, filter);
                }
                // Gone since the links were listed.
                Err(_) if netlink::link_by_index(ifindex).is_err() => {}
                Err(err) => failed = Some(err.context(format!("attach {KERNEL_LOCAL_LISTENER_REPLY_PROGRAM_NAME} on ifindex {ifindex}"))),
            }
        }
        loaded.replies.retain(|ifindex, filter| {
            let keep = wanted.contains(ifindex);
            if !keep {
                let _ = tcnl::filter_del(filter);
            }
            keep
        });
        if !self.swept {
            for link in links.iter().filter(|link| !wanted.contains(&link.attrs().index)) {
                remove_leftover_reply_filter(link.attrs().index);
            }
            self.swept = true;
        }
        // Without it a device's download would escape its limit.
        if let Some(err) = failed {
            return Err(err);
        }
        if !loaded.installed {
            let chain = coll_map(core, KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME).ok_or_else(|| anyhow!("kernel object is missing map {KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME}"))?;
            let program = loaded.coll.require_program(KERNEL_LOCAL_LISTENER_PROGRAM_NAME)?;
            chain.put_fd(TC_LOCAL_LISTENER_CHAIN_INDEX, program.fd()).map_err(|err| anyhow!("install {KERNEL_LOCAL_LISTENER_PROGRAM_NAME}: {err}"))?;
            loaded.installed = true;
        }
        Ok(())
    }

    /// Takes the programs, the filters and the routing away; also what an
    /// earlier process left, once.
    pub fn remove(&mut self, core: Option<&Collection>) {
        if self.clean {
            return;
        }
        if let Some(chain) = core.and_then(|core| coll_map(core, KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME)) {
            let _ = chain.delete(&TC_LOCAL_LISTENER_CHAIN_INDEX);
        }
        // Its filters first, whatever becomes of the routing: nothing else
        // knows them.
        let loaded = self.loaded.take();
        for filter in loaded.iter().flat_map(|loaded| loaded.replies.values()) {
            let _ = tcnl::filter_del(filter);
        }
        self.error.clear();
        if let Err(err) = remove_local_listener_routes(&mut self.found) {
            log::printf!("kernel dataplane: remove the listener routing failed: {err:#}");
            return;
        }
        // An earlier process's, on interfaces only the kernel knows.
        if std::mem::take(&mut self.found) && !(loaded.is_some() && self.swept) {
            for link in nlretry::link_list().unwrap_or_default() {
                remove_leftover_reply_filter(link.attrs().index);
            }
        }
        self.clean = true;
    }

    /// How the TCP of a target with a listener goes; None without one.
    pub fn status(&self, item: &PreparedEgressTarget, active_connections: i64) -> Option<EgressTargetTcpListenerStatus> {
        if item.target.tcp_listener_port == 0 {
            return None;
        }
        let error = match (item.up(), &self.loaded) {
            (false, _) => "the target is down".to_string(),
            (true, None) if self.error.is_empty() => "waiting for the listener programs".to_string(),
            (true, _) => self.error.clone(),
        };
        let status = if error.is_empty() { EGRESS_TARGET_STATUS_RUNNING } else { EGRESS_TARGET_STATUS_DOWN };
        Some(EgressTargetTcpListenerStatus { status: status.to_string(), error, active_connections })
    }

    /// The table of the connections, to read without the runtime's lock.
    pub fn connections(&self) -> LocalConnections {
        LocalConnections(self.loaded.as_ref().map(|loaded| loaded.coll.clone()))
    }

    /// Ends the connections a `dataplane.flows.evict` filter matches: their
    /// clients get a reset with their next packet. Returns how many.
    pub fn evict(&self, filter: &FlowEvictFilter) -> Result<i64> {
        let table = self.connections();
        let Some(map) = table.map().filter(|_| !filter.matches_nothing()) else { return Ok(0) };
        let (now, _) = kernel_monotonic_now_ns();
        let mut matched = Vec::new();
        let mut iter = map.iterate();
        while let Some((key, value)) = iter.next::<LocalConnKeyV4, LocalConnValueV4>() {
            if value.flags & LOCAL_CONN_EVICTED == 0 && filter.matches_v4(value.rule_id, value.in_ifindex, key.client_addr) {
                matched.push((key, value));
            }
        }
        if let Some(err) = iter.into_err() {
            return Err(anyhow!("iterate {KERNEL_LOCAL_CONNS_MAP_NAME}: {err}"));
        }
        let mut evicted = 0;
        for (key, mut value) in matched {
            evicted += i64::from(local_conn_active(&value, now));
            value.flags |= LOCAL_CONN_EVICTED;
            if let Err(err) = map.put(&key, &value) {
                return Err(anyhow!("write {KERNEL_LOCAL_CONNS_MAP_NAME}: {err}"));
            }
        }
        Ok(evicted)
    }
}

/// The connections the listeners have, None without a listener.
pub struct LocalConnections(Option<Arc<Collection>>);

impl LocalConnections {
    pub fn map(&self) -> Option<&Map> {
        self.0.as_ref().and_then(|coll| coll.maps.get(KERNEL_LOCAL_CONNS_MAP_NAME))
    }

    /// Those that had a packet lately and are not closed.
    fn for_each_active(&self, mut each: impl FnMut(&LocalConnValueV4)) {
        let Some(map) = self.map() else { return };
        let (now, _) = kernel_monotonic_now_ns();
        let mut iter = map.iterate();
        while let Some((_, value)) = iter.next::<LocalConnKeyV4, LocalConnValueV4>() {
            if local_conn_active(&value, now) {
                each(&value);
            }
        }
    }

    /// How many by the kernel rule ID of their target.
    pub fn count_by_rule_id(&self) -> BTreeMap<u32, i64> {
        let mut out = BTreeMap::new();
        self.for_each_active(|value| *out.entry(value.rule_id).or_default() += 1);
        out
    }

    /// Adds how many each device of the terminal table has.
    pub fn add_by_terminal(&self, counts: &mut BTreeMap<u32, u64>) {
        self.for_each_active(|value| {
            if value.terminal != 0 {
                *counts.entry(value.terminal).or_default() += 1;
            }
        });
    }
}

fn local_conn_active(value: &LocalConnValueV4, now: u64) -> bool {
    value.flags & LOCAL_CONN_EVICTED == 0 && value.flags & LOCAL_CONN_CLOSING != LOCAL_CONN_CLOSING && now.saturating_sub(value.last_seen_ns) < LOCAL_CONN_ACTIVE_NS
}

/// Takes away the reply program an earlier process left on the interface.
fn remove_leftover_reply_filter(ifindex: i32) {
    if reply_filter_present(ifindex, 0) {
        let _ = tcnl::filter_del(&reply_filter(ifindex));
    }
}

/// Whether a filter is the reply program's.
pub fn is_local_listener_filter(filter: &tcnl::Filter) -> bool {
    filter.priority == KERNEL_LOCAL_LISTENER_FILTER_PRIO
        && filter.handle == tcnl::make_handle(0, KERNEL_LOCAL_LISTENER_FILTER_HANDLE)
        && filter.bpf.as_ref().is_some_and(|bpf| bpf.name == KERNEL_LOCAL_LISTENER_REPLY_PROGRAM_NAME)
}

/// Whether the interface has the reply program at its position; `id` 0
/// takes any program of that name.
fn reply_filter_present(ifindex: i32, id: u32) -> bool {
    let filters = tcnl::filter_list(ifindex, tcnl::HANDLE_MIN_EGRESS).unwrap_or_default();
    filters.iter().any(|filter| is_local_listener_filter(filter) && (id == 0 || filter.bpf.as_ref().is_some_and(|bpf| bpf.id == id)))
}

impl TcRuntimeState {
    /// Brings the listener programs in step with the prepared targets.
    pub fn sync_local_listeners_locked(&mut self, core: &Collection) {
        self.local_listeners.sync(core, self.conf.load_settings(), &self.egress_target_prepared, &self.prepared_rules);
    }
}

#[cfg(test)]
mod tests;
