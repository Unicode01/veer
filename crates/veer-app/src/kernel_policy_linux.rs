//! The TC engine's side of the plugin dataplane policy features: egress
//! targets (the egress_targets_v4 map, and for targets that route IPv6 the
//! policy routing of crate::kernel_egress_route_v6_linux), flow eviction
//! and the policy accounting groups. See crate::dataplane_policy.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use anyhow::{anyhow, Result};
use veer_ebpf::Map;
use veer_gocompat::log;

use crate::dataplane::normalize_kernel_transient_fallback_interface;
use crate::dataplane_policy::{
    egress_target_id_for_rule_id, EgressTarget, EgressTargetIpv6Status, EgressTargetRefresh, EgressTargetStatus, FlowEvictFilter, FlowEvictResult,
    KernelPolicyRuntime, PolicyAccountingGroup, EGRESS_TARGET_STATUS_DOWN, EGRESS_TARGET_STATUS_PENDING, EGRESS_TARGET_STATUS_RUNNING,
    POLICY_ACCOUNTING_GROUPS,
};
use crate::egress_nat::{normalize_egress_nat_redirect_mode, EGRESS_NAT_REDIRECT_MODE_PREPARED_L2};
use crate::kernel_dualstack_maps_linux::{kernel_rule_flow_revision_v4, TcFlowKeyV6, TcFlowValueV6};
use crate::kernel_nptv6_linux::{local_ipv6_addresses, sync_kernel_nptv6_map, KERNEL_NPTV6_MAP_NAME};
use crate::kernel_plugin_pipeline_linux::KernelAttachmentRuleSets;
use crate::kernel_egress_nat_redirect_linux::{kernel_egress_nat_exit_without_arp, resolve_kernel_egress_nat_prepared_l2_redirect};
use crate::kernel_egress_route_v6_linux::{
    prepare_egress_route_v6, remove_kernel_egress_routes_v6, sync_kernel_egress_routes_v6, EgressRouteV6Routes, PreparedEgressRouteV6,
    KERNEL_TC_EGRESS_TARGETS_MAP_NAME_V6,
};
use crate::kernel_prepared_rule::kernel_prepared_addr_from_ipv4_uint32;
use crate::kernel_runtime::KernelRuleStats;
use crate::kernel_runtime_linux::{
    iterate_flows_v4, iterate_flows_v6, new_kernel_prepare_context, order_kernel_flow_purge_candidates, KernelIfParentMapping, KernelPrepareContext,
    LinuxKernelRuleRuntime, PreparedKernelRule, TcFlowKeyV4, TcFlowValueV4, TcRuleKeyV4, TcRuleValueV4, TcRuntimeState, KERNEL_FLOW_FLAG_FRONT_ENTRY,
    KERNEL_FLOW_FLAG_FULL_NAT, KERNEL_RULE_FLAG_DROP, KERNEL_RULE_FLAG_EGRESS_NAT, KERNEL_RULE_FLAG_FULL_NAT, KERNEL_RULE_FLAG_LOCAL_TCP,
    KERNEL_RULE_FLAG_PREPARED_L2, KERNEL_RULE_FLAG_TRAFFIC_STATS, KERNEL_TC_EGRESS_TARGETS_MAP_NAME_V4, KERNEL_TC_POLICY_ACCOUNTING_MAP_NAME,
};
use crate::kernel_runtime_occupancy_linux::sync_kernel_occupancy_map_from_collection_exact;
use crate::kernel_runtime_stats_linux::{
    delete_kernel_flow_session_v6_with_error, delete_kernel_flow_session_with_error, merge_kernel_stats_corrections, StaleKernelFlow, StaleKernelFlowV6,
};
use crate::kernel_runtime_tc_bridge_linux::resolve_tc_reply_attachments;
use crate::kernel_runtime_view_linux::{kernel_runtime_map_refs_from_collection, KernelRuntimeMapRefs};
use crate::kernel_tc_flow_cache_linux::{settle_kernel_tc_flow_cache, KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME};
use crate::model::Rule;
use crate::nptv6::{plan_nptv6, Nptv6Exit, Nptv6Plan};

veer_ebpf::pod! {
    /// struct tc_policy_accounting_v1 (per CPU, 32 bytes).
    #[derive(Debug, PartialEq, Eq)]
    pub struct TcPolicyAccountingValue {
        pub forward_packets: u64,
        pub forward_bytes: u64,
        pub reply_packets: u64,
        pub reply_bytes: u64,
    }
}

/// Sums the per-CPU counters of the groups (every group with traffic when
/// `groups` is None).
pub fn read_kernel_policy_accounting(map: &Map, groups: Option<&[u32]>) -> Result<Vec<PolicyAccountingGroup>> {
    // Asked-for groups are always returned; of all groups, those with traffic.
    let skip_zero = groups.is_none();
    let all: Vec<u32>;
    let groups = match groups {
        Some(groups) => groups,
        None => {
            all = (1..POLICY_ACCOUNTING_GROUPS).collect();
            &all
        }
    };
    let mut out = Vec::new();
    for &group in groups {
        if group == 0 || group >= POLICY_ACCOUNTING_GROUPS {
            continue;
        }
        let per_cpu = map
            .lookup_per_cpu::<u32, TcPolicyAccountingValue>(&group)
            .map_err(|err| anyhow!("read policy accounting group {group}: {err}"))?;
        let mut item = PolicyAccountingGroup { group, ..Default::default() };
        for value in &per_cpu {
            item.forward_packets = item.forward_packets.wrapping_add(value.forward_packets);
            item.forward_bytes = item.forward_bytes.wrapping_add(value.forward_bytes);
            item.reply_packets = item.reply_packets.wrapping_add(value.reply_packets);
            item.reply_bytes = item.reply_bytes.wrapping_add(value.reply_bytes);
        }
        if skip_zero && item.is_zero() {
            continue;
        }
        out.push(item);
    }
    Ok(out)
}

/// The client, inbound interface and rule of an IPv4 flow entry: a front
/// entry's key is the client's own packet; a reply entry carries them in
/// its value.
fn flow_v4_identity(key: &TcFlowKeyV4, value: &TcFlowValueV4) -> (u32, u32, u32) {
    if value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0 || value.flags & KERNEL_FLOW_FLAG_FULL_NAT == 0 {
        let client = if value.client_addr != 0 { value.client_addr } else { key.src_addr };
        return (client, key.if_index, value.rule_id);
    }
    (value.client_addr, value.in_if_index, value.rule_id)
}

fn flow_v6_identity<'a>(key: &'a TcFlowKeyV6, value: &'a TcFlowValueV6) -> (&'a [u8; 16], u32, u32) {
    if value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0 || value.flags & KERNEL_FLOW_FLAG_FULL_NAT == 0 {
        let client = if value.client_addr != [0u8; 16] { &value.client_addr } else { &key.src_addr };
        return (client, key.if_index, value.rule_id);
    }
    (&value.client_addr, value.in_if_index, value.rule_id)
}

/// Deletes the IPv4 and IPv6 flows (both banks) the tests pick, with the
/// other entry of each full-NAT session and the session's NAT port or
/// peer. Returns the stats corrections, the entries deleted and the joined
/// errors.
pub fn evict_kernel_flows_where(
    refs: &KernelRuntimeMapRefs<'_>,
    xdp: bool,
    pick_v4: &dyn Fn(&TcFlowKeyV4, &TcFlowValueV4) -> bool,
    pick_v6: &dyn Fn(&TcFlowKeyV6, &TcFlowValueV6) -> bool,
) -> (BTreeMap<u32, KernelRuleStats>, i64, Result<()>) {
    let mut corrections = BTreeMap::new();
    let mut deleted = 0;
    let mut errs: Vec<String> = Vec::new();
    for (flows, nat) in [(refs.flows_v4, refs.nat_bank_v4()), (refs.flows_old_v4, refs.nat_old_bank_v4())] {
        let Some(flows) = flows else { continue };
        let mut stale: Vec<StaleKernelFlow> = Vec::new();
        let mut sessions: BTreeSet<(u64, u8)> = BTreeSet::new();
        if let Some(err) = iterate_flows_v4(flows, xdp, |key, value| {
            if value.rule_id != 0 && pick_v4(&key, &value) {
                if value.flags & KERNEL_FLOW_FLAG_FULL_NAT != 0 && value.session_id != 0 {
                    sessions.insert((value.session_id, key.proto));
                }
                stale.push(StaleKernelFlow { key, value });
            }
        }) {
            errs.push(format!("iterate IPv4 flows for eviction: {err}"));
            continue;
        }
        if !sessions.is_empty() {
            let picked: BTreeSet<TcFlowKeyV4> = stale.iter().map(|item| item.key).collect();
            if let Some(err) = iterate_flows_v4(flows, xdp, |key, value| {
                if !picked.contains(&key) && value.flags & KERNEL_FLOW_FLAG_FULL_NAT != 0 && sessions.contains(&(value.session_id, key.proto)) {
                    stale.push(StaleKernelFlow { key, value });
                }
            }) {
                errs.push(format!("iterate IPv4 flows for evicted sessions: {err}"));
            }
        }
        for item in order_kernel_flow_purge_candidates(stale) {
            let (count, result) = delete_kernel_flow_session_with_error(flows, nat, &item, &mut corrections, false);
            deleted += count;
            if let Err(err) = result {
                errs.push(format!("{err:#}"));
            }
        }
    }
    for (flows, nat) in [(refs.flows_v6, refs.nat_bank_v6()), (refs.flows_old_v6, refs.nat_old_bank_v6())] {
        let Some(flows) = flows else { continue };
        let mut stale: Vec<StaleKernelFlowV6> = Vec::new();
        let mut sessions: BTreeSet<(u64, u8)> = BTreeSet::new();
        if let Some(err) = iterate_flows_v6(flows, |key, value| {
            if value.rule_id != 0 && pick_v6(&key, &value) {
                if value.flags & KERNEL_FLOW_FLAG_FULL_NAT != 0 && value.session_id != 0 {
                    sessions.insert((value.session_id, key.proto));
                }
                stale.push(StaleKernelFlowV6 { key, value });
            }
        }) {
            errs.push(format!("iterate IPv6 flows for eviction: {err:#}"));
            continue;
        }
        if !sessions.is_empty() {
            let picked: BTreeSet<TcFlowKeyV6> = stale.iter().map(|item| item.key).collect();
            if let Some(err) = iterate_flows_v6(flows, |key, value| {
                if !picked.contains(&key) && value.flags & KERNEL_FLOW_FLAG_FULL_NAT != 0 && sessions.contains(&(value.session_id, key.proto)) {
                    stale.push(StaleKernelFlowV6 { key, value });
                }
            }) {
                errs.push(format!("iterate IPv6 flows for evicted sessions: {err:#}"));
            }
        }
        // Reply entries first: deleting one releases its NAT and front.
        for front in [false, true] {
            for item in stale.iter().filter(|item| (item.value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0) == front) {
                let (count, result) = delete_kernel_flow_session_v6_with_error(flows, nat, item, &mut corrections, false);
                deleted += count;
                if let Err(err) = result {
                    errs.push(format!("{err:#}"));
                }
            }
        }
    }
    let result = if errs.is_empty() { Ok(()) } else { Err(anyhow!("{}", errs.join("\n"))) };
    (corrections, deleted, result)
}

/// Evicts the flows a `dataplane.flows.evict` filter matches.
pub fn evict_kernel_flows_for_filter(
    refs: &KernelRuntimeMapRefs<'_>,
    xdp: bool,
    filter: &FlowEvictFilter,
) -> (BTreeMap<u32, KernelRuleStats>, i64, Result<()>) {
    if filter.matches_nothing() {
        return (BTreeMap::new(), 0, Ok(()));
    }
    evict_kernel_flows_where(
        refs,
        xdp,
        &|key, value| {
            let (client, in_ifindex, rule_id) = flow_v4_identity(key, value);
            filter.matches_v4(rule_id, in_ifindex, client)
        },
        &|key, value| {
            let (client, in_ifindex, rule_id) = flow_v6_identity(key, value);
            filter.matches_v6(rule_id, in_ifindex, client)
        },
    )
}

/// The neighbour table and links of the host's network namespace.
pub struct NetlinkFlowEvictResolver;

impl crate::dataplane_policy::FlowEvictResolver for NetlinkFlowEvictResolver {
    fn addresses_for_mac(&self, mac: &[u8; 6]) -> Result<Vec<std::net::IpAddr>> {
        let mut out = Vec::new();
        for family in [veer_sys::netlink::AF_INET, veer_sys::netlink::AF_INET6] {
            let neighbors = veer_sys::nlretry::neigh_list(0, family).map_err(|err| anyhow!("list neighbours: {err:#}"))?;
            for neigh in neighbors {
                if neigh.hardware_addr.as_deref() == Some(&mac[..]) {
                    if let Some(ip) = neigh.ip {
                        if !ip.is_unspecified() && !matches!(ip, std::net::IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80) {
                            out.push(ip);
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    fn interface_index(&self, name: &str) -> Result<u32> {
        let link = veer_sys::nlretry::link_by_name(name).map_err(|err| anyhow!("interface {name:?}: {err:#}"))?;
        Ok(link.attrs().index as u32)
    }
}

// ---- egress targets ----

/// An egress target as this reconcile prepared it.
#[derive(Debug, Clone, Default)]
pub struct PreparedEgressTarget {
    pub target: EgressTarget,
    /// The egress_targets_v4 entry.
    pub value: TcRuleValueV4,
    /// The reply side of a target that is up, for the reply attachments.
    pub reply: Option<PreparedKernelRule>,
    pub error: String,
    /// The IPv6 side of a target that routes IPv6.
    pub ipv6: Option<PreparedEgressRouteV6>,
}

impl PreparedEgressTarget {
    pub fn up(&self) -> bool {
        self.value.flags & KERNEL_RULE_FLAG_DROP == 0
    }

    pub fn status(&self) -> EgressTargetStatus {
        EgressTargetStatus {
            target: self.target.clone(),
            out_ifindex: if self.up() { self.value.out_if_index } else { 0 },
            nat_addr: if self.up() { Ipv4Addr::from(self.value.nat_addr).to_string() } else { String::new() },
            status: if self.up() { EGRESS_TARGET_STATUS_RUNNING } else { EGRESS_TARGET_STATUS_DOWN }.to_string(),
            error: self.error.clone(),
            ipv6: self.ipv6.as_ref().map(PreparedEgressRouteV6::status),
            tcp_listener: None,
        }
    }
}

/// The reply attachments of a target that is up: the exit and its reply
/// interfaces (crate::kernel_runtime_tc_bridge_linux).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressTargetReplyAttachments {
    pub if_indexes: Vec<i64>,
    pub parents: Vec<KernelIfParentMapping>,
}

impl PreparedEgressTarget {
    /// The reply attachments the target needs; None while it is down.
    pub fn reply_attachments(&self) -> Option<EgressTargetReplyAttachments> {
        if !self.up() {
            return None;
        }
        let reply = self.reply.as_ref()?;
        Some(EgressTargetReplyAttachments { if_indexes: reply.reply_if_indexes.clone(), parents: reply.reply_if_parents.clone() })
    }

    /// The line a refresh logs for the target.
    fn describe(&self) -> String {
        if self.up() {
            format!(
                "egress target {}: running on {:?} as {}",
                self.target.egress_id,
                self.target.out_interface,
                Ipv4Addr::from(self.value.nat_addr)
            )
        } else {
            format!("egress target {}: down: {}", self.target.egress_id, self.error)
        }
    }
}

/// What a netlink refresh does with a target it prepared again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressTargetRefreshStep {
    /// Nothing changed.
    Keep,
    /// The new entry replaces the current one: the target went down, came
    /// back on its reconciled attachments, or has another address.
    Apply,
    /// The target would run on reply attachments the last reconcile did not
    /// make: its replies would reach no hook. It stays as it is until a
    /// reconcile attaches them.
    AwaitReconcile,
}

pub fn egress_target_refresh_step(
    current: &PreparedEgressTarget,
    next: &PreparedEgressTarget,
    reconciled: Option<&EgressTargetReplyAttachments>,
) -> EgressTargetRefreshStep {
    if next.up() && next.reply_attachments().as_ref() != reconciled {
        return EgressTargetRefreshStep::AwaitReconcile;
    }
    if next.value == current.value && next.error == current.error {
        return EgressTargetRefreshStep::Keep;
    }
    EgressTargetRefreshStep::Apply
}

/// The exits of the targets (normalized names), each with whether every
/// target on it is running as `prepared` has it.
pub fn egress_target_exits(targets: &[EgressTarget], prepared: &[PreparedEgressTarget]) -> BTreeMap<String, bool> {
    let by_id: BTreeMap<u32, &PreparedEgressTarget> = prepared.iter().map(|item| (item.target.egress_id, item)).collect();
    let mut exits = BTreeMap::new();
    for target in targets {
        let name = normalize_kernel_transient_fallback_interface(&target.out_interface);
        if name.is_empty() {
            continue;
        }
        let running = by_id.get(&target.egress_id).is_some_and(|item| item.target == *target && item.up());
        *exits.entry(name).or_insert(true) &= running;
    }
    exits
}

/// The map entry of a target whose exit is unusable: it drops what it
/// would carry.
fn down_egress_target(target: &EgressTarget, error: String) -> PreparedEgressTarget {
    PreparedEgressTarget {
        target: target.clone(),
        value: TcRuleValueV4 {
            rule_id: target.rule_id(),
            flags: KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT | KERNEL_RULE_FLAG_DROP,
            ..Default::default()
        },
        reply: None,
        error,
        ipv6: None,
    }
}

/// Prepares a target: its IPv4 side like the exit of an Egress NAT entry
/// and, when it routes IPv6, its IPv6 side.
pub fn prepare_kernel_egress_target(ctx: &mut KernelPrepareContext, target: &EgressTarget, routes_v6: &mut EgressRouteV6Routes) -> PreparedEgressTarget {
    let mut item = prepare_kernel_egress_target_v4(ctx, target);
    if target.routes_ipv6() {
        item.ipv6 = Some(prepare_egress_route_v6(target, routes_v6));
    }
    item
}

/// Prepares a target like the exit of an Egress NAT entry: the SNAT
/// address, the L2 next hop for exits without ARP and the reply side.
fn prepare_kernel_egress_target_v4(ctx: &mut KernelPrepareContext, target: &EgressTarget) -> PreparedEgressTarget {
    let out_link = match ctx.link_by_name(&target.out_interface) {
        Ok(link) if link.attrs().index > 0 => link,
        Ok(_) => return down_egress_target(target, format!("resolve outbound interface {:?}: invalid link", target.out_interface)),
        Err(err) => return down_egress_target(target, format!("resolve outbound interface {:?}: {err:#}", target.out_interface)),
    };
    let nat_addr = match ctx.resolve_egress_snat_ipv4(&out_link, &target.out_source_ip) {
        Ok(addr) => addr,
        Err(err) => return down_egress_target(target, format!("resolve outbound nat ip on {:?}: {err:#}", target.out_interface)),
    };
    let out_index = out_link.attrs().index as i64;
    let (reply_if_indexes, reply_if_parents): (Vec<i64>, Vec<KernelIfParentMapping>) = match resolve_tc_reply_attachments(&out_link, out_index) {
        Ok(found) => found,
        Err(err) => return down_egress_target(target, format!("resolve reply interfaces on {:?}: {err:#}", target.out_interface)),
    };
    let mut flags = KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT;
    if ctx.enable_traffic_stats {
        flags |= KERNEL_RULE_FLAG_TRAFFIC_STATS;
    }
    let (mut egress_src_mac, mut egress_dst_mac) = ([0u8; 6], [0u8; 6]);
    let redirect_mode = normalize_egress_nat_redirect_mode(&target.redirect_mode);
    if redirect_mode == EGRESS_NAT_REDIRECT_MODE_PREPARED_L2 {
        match resolve_kernel_egress_nat_prepared_l2_redirect(&out_link) {
            Ok(macs) => (egress_src_mac, egress_dst_mac) = macs,
            Err(err) => return down_egress_target(target, format!("resolve prepared_l2 redirect on {:?}: {err:#}", target.out_interface)),
        }
        flags |= KERNEL_RULE_FLAG_PREPARED_L2;
    } else if redirect_mode.is_empty() {
        if let Some(mac) = kernel_egress_nat_exit_without_arp(&out_link) {
            (egress_src_mac, egress_dst_mac) = (mac, mac);
            flags |= KERNEL_RULE_FLAG_PREPARED_L2;
        }
    }
    let rule_id = target.rule_id();
    // Not in the revision: the listener takes over new connections only.
    let listener_flag = if target.tcp_listener_port != 0 { KERNEL_RULE_FLAG_LOCAL_TCP } else { 0 };
    // The contract of the target alone: no inbound key, so every Egress NAT
    // selector that picks the target shares its flows' revision.
    let revision = match kernel_rule_flow_revision_v4(&TcRuleKeyV4::default(), 0, 0, flags, out_index as u32, nat_addr) {
        Ok(revision) => revision,
        Err(err) => return down_egress_target(target, format!("egress target revision: {err:#}")),
    };
    let value = TcRuleValueV4 {
        rule_id,
        flags: flags | listener_flag,
        backend_port: target.tcp_listener_port,
        out_if_index: out_index as u32,
        nat_addr,
        egress_src_mac,
        egress_dst_mac,
        revision,
        ..Default::default()
    };
    let reply = PreparedKernelRule {
        rule: Rule {
            id: rule_id as i64,
            out_interface: target.out_interface.clone(),
            out_source_ip: target.out_source_ip.clone(),
            protocol: "tcp+udp".into(),
            ..Default::default()
        },
        in_if_index: 0,
        out_if_index: out_index,
        reply_if_indexes,
        reply_if_parents,
        spec: crate::kernel_prepared_rule::KernelPreparedRuleSpec {
            family: crate::ip_family::IP_FAMILY_IPV4.to_string(),
            nat_addr: kernel_prepared_addr_from_ipv4_uint32(nat_addr),
            ..Default::default()
        },
        value,
        ..Default::default()
    };
    PreparedEgressTarget { target: target.clone(), value, reply: Some(reply), error: String::new(), ipv6: None }
}

/// Prepares every target.
pub fn prepare_kernel_egress_targets(
    targets: &[EgressTarget],
    enable_traffic_stats: bool,
    enable_prepared_l2: bool,
    enable_reply_l2_cache: bool,
) -> Vec<PreparedEgressTarget> {
    if targets.is_empty() {
        return Vec::new();
    }
    let mut ctx = new_kernel_prepare_context(enable_traffic_stats, enable_prepared_l2, enable_reply_l2_cache);
    let mut routes_v6 = EgressRouteV6Routes::default();
    targets.iter().map(|target| prepare_kernel_egress_target(&mut ctx, target, &mut routes_v6)).collect()
}

/// The IPv6 sides of the targets that route IPv6, by egress_id.
fn prepared_egress_routes_v6(prepared: &[PreparedEgressTarget]) -> BTreeMap<u32, PreparedEgressRouteV6> {
    prepared.iter().filter_map(|item| item.ipv6.clone().map(|ipv6| (item.target.egress_id, ipv6))).collect()
}

/// Writes the prepared targets into egress_targets_v4 and deletes the
/// entries of targets that are gone.
pub fn sync_kernel_egress_targets_map(map: Option<&Map>, prepared: &[PreparedEgressTarget]) -> Result<()> {
    let Some(map) = map else {
        if prepared.is_empty() {
            return Ok(());
        }
        return Err(anyhow!("kernel object is missing map {KERNEL_TC_EGRESS_TARGETS_MAP_NAME_V4}"));
    };
    let desired: BTreeMap<u32, TcRuleValueV4> = prepared.iter().map(|item| (item.target.egress_id, item.value)).collect();
    let mut stale = Vec::new();
    let mut iter = map.iterate();
    while let Some((key, _)) = iter.next::<u32, TcRuleValueV4>() {
        if !desired.contains_key(&key) {
            stale.push(key);
        }
    }
    if let Some(err) = iter.into_err() {
        return Err(anyhow!("iterate {KERNEL_TC_EGRESS_TARGETS_MAP_NAME_V4}: {err}"));
    }
    for (egress_id, value) in &desired {
        match map.lookup::<u32, TcRuleValueV4>(egress_id) {
            Ok(current) if current == *value => continue,
            _ => {}
        }
        map.put(egress_id, value).map_err(|err| anyhow!("write egress target {egress_id}: {err}"))?;
    }
    for egress_id in stale {
        if let Err(err) = map.delete(&egress_id) {
            if !err.is_key_not_exist() {
                return Err(anyhow!("delete egress target {egress_id}: {err}"));
            }
        }
    }
    Ok(())
}

/// The flows of egress targets to drop: those of targets that are gone, and
/// those of a target that is up again with another exit. A target that is
/// down keeps its flows, whose packets it drops, so a short outage of the
/// same exit does not cut them.
pub fn egress_target_flows_to_purge(previous: &BTreeMap<u32, u64>, prepared: &[PreparedEgressTarget]) -> (BTreeSet<u32>, BTreeMap<u32, u64>) {
    let mut purge = BTreeSet::new();
    let mut next = BTreeMap::new();
    let by_id: BTreeMap<u32, &PreparedEgressTarget> = prepared.iter().map(|item| (item.target.egress_id, item)).collect();
    for (&egress_id, &revision) in previous {
        match by_id.get(&egress_id) {
            None => {
                purge.insert(egress_id);
            }
            Some(item) if item.up() && item.value.revision != revision => {
                purge.insert(egress_id);
            }
            Some(_) => {}
        }
    }
    for item in prepared {
        let revision = if item.up() { item.value.revision } else { previous.get(&item.target.egress_id).copied().unwrap_or(0) };
        if revision != 0 {
            next.insert(item.target.egress_id, revision);
        }
    }
    (purge, next)
}

/// Whether an IPv4 flow belongs to an egress target in a way the targets
/// no longer allow: a target that is gone, or one that is up with another
/// revision.
fn stale_egress_target_flow(value: &TcFlowValueV4, current: &BTreeMap<u32, (bool, u64)>) -> bool {
    let Some(egress_id) = egress_target_id_for_rule_id(value.rule_id) else { return false };
    match current.get(&egress_id) {
        None => true,
        Some(&(up, revision)) => up && value.rule_revision != revision,
    }
}

impl TcRuntimeState {
    /// Prepares the egress targets for a reconcile, adding the reply
    /// attachments of the targets that are up.
    pub fn prepare_egress_targets_locked(&mut self, reply_if_rules: &mut BTreeMap<i64, Vec<i64>>, parent_if_map: &mut BTreeMap<u32, u32>) {
        let conf = self.conf.clone();
        self.egress_target_prepared =
            prepare_kernel_egress_targets(&self.egress_targets, conf.enable_traffic_stats, conf.enable_prepared_l2, conf.enable_reply_l2_cache);
        for item in &self.egress_target_prepared {
            if let Some(reply) = &item.reply {
                crate::kernel_runtime_linux::record_prepared_kernel_reply_targets(reply_if_rules, parent_if_map, reply, reply.rule.id);
            }
        }
        self.egress_target_reconciled_replies = self
            .egress_target_prepared
            .iter()
            .filter_map(|item| item.reply_attachments().map(|reply| (item.target.egress_id, reply)))
            .collect();
        self.log_egress_target_errors_locked();
    }

    /// Logs the target errors that are new since the last time.
    fn log_egress_target_errors_locked(&mut self) {
        let lines: BTreeSet<String> = self
            .egress_target_prepared
            .iter()
            .filter(|item| !item.error.is_empty())
            .map(|item| format!("kernel dataplane egress target {}: {}", item.target.egress_id, item.error))
            .collect();
        if lines != self.egress_target_error_log {
            for line in lines.difference(&self.egress_target_error_log) {
                log::output(line);
            }
            self.egress_target_error_log = lines;
        }
    }

    /// The exits of the targets (KernelPolicyRuntime::egress_target_exits).
    pub fn egress_target_exits_locked(&self) -> BTreeMap<String, bool> {
        egress_target_exits(&self.egress_targets, &self.egress_target_prepared)
    }

    /// A netlink event on these exits: prepares their targets again and
    /// writes what changed, without a reconcile. A target that would run on
    /// reply attachments the last reconcile did not make (an exit that was
    /// created again, say) stays as it is and asks for a reconcile.
    pub fn refresh_egress_targets_locked(&mut self, exits: &BTreeSet<String>) -> EgressTargetRefresh {
        let mut refresh = EgressTargetRefresh::default();
        if exits.is_empty() || self.egress_target_prepared.is_empty() {
            return refresh;
        }
        let conf = self.conf.clone();
        let mut ctx = new_kernel_prepare_context(conf.enable_traffic_stats, conf.enable_prepared_l2, conf.enable_reply_l2_cache);
        let mut routes_v6 = EgressRouteV6Routes::default();
        let mut changed = false;
        let mut changed_v6 = false;
        for index in 0..self.egress_target_prepared.len() {
            let current = &self.egress_target_prepared[index];
            // A target the plugins changed since waits for the reconcile
            // that applies it.
            if !self.egress_targets.contains(&current.target) {
                continue;
            }
            if !exits.contains(&normalize_kernel_transient_fallback_interface(&current.target.out_interface)) {
                continue;
            }
            refresh.checked += 1;
            let next = prepare_kernel_egress_target(&mut ctx, &current.target, &mut routes_v6);
            // The IPv6 side has no reply attachments: it applies whatever
            // the IPv4 side does.
            if next.ipv6 != current.ipv6 {
                if let Some(ipv6) = &next.ipv6 {
                    refresh.changed.push(ipv6.describe(next.target.egress_id, &next.target.out_interface));
                }
                self.egress_target_prepared[index].ipv6 = next.ipv6.clone();
                changed_v6 = true;
            }
            let current = &self.egress_target_prepared[index];
            match egress_target_refresh_step(current, &next, self.egress_target_reconciled_replies.get(&current.target.egress_id)) {
                EgressTargetRefreshStep::Keep => {}
                EgressTargetRefreshStep::AwaitReconcile => refresh.needs_reconcile = true,
                EgressTargetRefreshStep::Apply => {
                    refresh.changed.push(next.describe());
                    self.egress_target_prepared[index] = next;
                    changed = true;
                }
            }
        }
        if changed {
            self.log_egress_target_errors_locked();
            refresh.needs_reconcile |= self.finish_egress_targets_locked();
        } else if changed_v6 {
            self.log_egress_target_errors_locked();
            refresh.needs_reconcile |= self.sync_egress_routes_v6_locked();
        }
        refresh
    }

    /// An IPv6 default route outside the targets' tables changed: prepares
    /// the IPv6 side of every target that routes IPv6 again (its next hop
    /// may be another) and applies what changed.
    pub fn refresh_egress_routes_v6_locked(&mut self) -> EgressTargetRefresh {
        let mut refresh = EgressTargetRefresh::default();
        let mut routes_v6 = EgressRouteV6Routes::default();
        for index in 0..self.egress_target_prepared.len() {
            let current = &self.egress_target_prepared[index];
            if current.ipv6.is_none() || !self.egress_targets.contains(&current.target) {
                continue;
            }
            refresh.checked += 1;
            let next = prepare_egress_route_v6(&current.target, &mut routes_v6);
            if current.ipv6.as_ref() != Some(&next) {
                refresh.changed.push(next.describe(current.target.egress_id, &current.target.out_interface));
                self.egress_target_prepared[index].ipv6 = Some(next);
            }
        }
        if !refresh.changed.is_empty() {
            self.log_egress_target_errors_locked();
            refresh.needs_reconcile |= self.sync_egress_routes_v6_locked();
        }
        refresh
    }

    /// Writes the IPv6 sides of the targets into the kernel: the current
    /// collection's egress_targets_v6 and nptv6_v1, the targets' tables and
    /// rules. With no target that routes IPv6 it does nothing once the
    /// kernel holds nothing of them (checked once after a start: a stop may
    /// have left them). Returns whether a target in mode "nptv6" waits for
    /// programs only a reconcile attaches.
    pub fn sync_egress_routes_v6_locked(&mut self) -> bool {
        let coll = self.coll.clone();
        let attached = self.attachment_rule_sets.nptv6.clone();
        self.sync_egress_routes_v6_with_maps_locked(
            coll.as_ref().and_then(|coll| coll.maps.get(KERNEL_TC_EGRESS_TARGETS_MAP_NAME_V6)),
            coll.as_ref().and_then(|coll| coll.maps.get(KERNEL_NPTV6_MAP_NAME)),
            Some(&attached),
        )
    }

    /// [`Self::sync_egress_routes_v6_locked`] with the maps of a collection
    /// about to attach (`attached` None: every exit will run its programs).
    /// The translations go in before the marks that send packets to them.
    pub fn sync_egress_routes_v6_with_maps_locked(&mut self, marks: Option<&Map>, nptv6: Option<&Map>, attached: Option<&BTreeMap<i64, bool>>) -> bool {
        let plan = self.plan_nptv6_locked(attached);
        if let Some(map) = nptv6 {
            if let Err(err) = sync_kernel_nptv6_map(map, &plan.entries) {
                log::printf!("kernel dataplane: sync NPTv6 entries failed: {err:#}");
                self.fail_nptv6_targets_locked(&plan, &format!("write {KERNEL_NPTV6_MAP_NAME}: {err:#}"));
            }
        } else if !plan.entries.is_empty() {
            self.fail_nptv6_targets_locked(&plan, &format!("kernel object is missing map {KERNEL_NPTV6_MAP_NAME}"));
        }
        let mut desired = prepared_egress_routes_v6(&self.egress_target_prepared);
        // A target in mode "nptv6" without its translation goes nowhere.
        for (egress_id, error) in &self.egress_target_nptv6_errors {
            if let Some(item) = desired.get_mut(egress_id) {
                *item = PreparedEgressRouteV6::down(error.clone());
            }
        }
        if desired.is_empty() && self.egress_routes_v6_clean {
            return plan.awaiting_attach;
        }
        let result = sync_kernel_egress_routes_v6(marks, &mut desired);
        self.egress_routes_v6_clean = desired.is_empty() && result.is_ok();
        if let Err(err) = result {
            log::printf!("kernel dataplane: sync IPv6 egress target routes failed: {err:#}");
        }
        // A target whose default route the kernel refused is down.
        let mut refused = false;
        for item in &mut self.egress_target_prepared {
            if self.egress_target_nptv6_errors.contains_key(&item.target.egress_id) {
                continue;
            }
            if let (Some(current), Some(synced)) = (item.ipv6.as_mut(), desired.get(&item.target.egress_id)) {
                if current != synced {
                    *current = synced.clone();
                    refused = true;
                }
            }
        }
        if refused {
            self.log_egress_target_errors_locked();
        }
        plan.awaiting_attach
    }

    /// Plans the translations of the targets in mode "nptv6" whose IPv6
    /// side is up (crate::nptv6::plan_nptv6) and keeps why the others got
    /// none, which takes their IPv6 side down. `attached`: the exits whose
    /// programs the last reconcile attached; None before an attach.
    pub fn plan_nptv6_locked(&mut self, attached: Option<&BTreeMap<i64, bool>>) -> Nptv6Plan {
        let targets: Vec<Nptv6Exit> = self
            .egress_target_prepared
            .iter()
            .filter_map(|item| {
                let (lan, mapped) = item.target.nptv6_prefixes()?;
                let ipv6 = item.ipv6.as_ref().filter(|ipv6| ipv6.up())?;
                Some(Nptv6Exit {
                    egress_id: item.target.egress_id,
                    out_interface: item.target.out_interface.clone(),
                    ifindex: ipv6.out_ifindex,
                    l2: ipv6.l2,
                    lan,
                    mapped,
                })
            })
            .collect();
        // An exit whose programs failed to attach says so and waits for
        // the next reconcile, which tries again.
        let mut failed = BTreeMap::new();
        let targets: Vec<Nptv6Exit> = targets
            .into_iter()
            .filter(|target| match self.nptv6_attach_failures.get(&i64::from(target.ifindex)) {
                Some(failure) => {
                    failed.insert(target.egress_id, failure.clone());
                    false
                }
                None => true,
            })
            .collect();
        let mut plan = Nptv6Plan::default();
        if !targets.is_empty() {
            match local_ipv6_addresses() {
                Ok(local) => plan = plan_nptv6(&targets, &local, attached),
                Err(err) => {
                    for target in &targets {
                        plan.errors.insert(target.egress_id, format!("{err:#}"));
                    }
                }
            }
        }
        plan.errors.extend(failed);
        if plan.errors != self.egress_target_nptv6_errors {
            for (egress_id, error) in &plan.errors {
                if self.egress_target_nptv6_errors.get(egress_id) != Some(error) {
                    log::printf!("kernel dataplane egress target {egress_id}: IPv6 down: {error}");
                }
            }
            self.egress_target_nptv6_errors = plan.errors.clone();
        }
        plan
    }

    /// Takes down every target the plan translates (its entries could not
    /// be written).
    fn fail_nptv6_targets_locked(&mut self, plan: &Nptv6Plan, error: &str) {
        for item in &self.egress_target_prepared {
            let Some(ipv6) = item.ipv6.as_ref() else { continue };
            if item.target.nptv6_prefixes().is_some() && plan.exits.contains_key(&i64::from(ipv6.out_ifindex)) {
                self.egress_target_nptv6_errors.entry(item.target.egress_id).or_insert_with(|| error.to_string());
            }
        }
    }

    /// An NPTv6 program could not attach on an exit: the exit leaves the
    /// sets (its other hook is skipped too) and its targets go down until
    /// the next reconcile.
    pub fn record_nptv6_attach_failure_locked(
        &mut self,
        sets: &mut KernelAttachmentRuleSets,
        plan: &crate::kernel_runtime_linux::KernelAttachmentPlan<'_>,
        err: &anyhow::Error,
    ) {
        log::printf!("kernel dataplane attach failed: program={} ifindex={} err={err:#}", plan.name, plan.ifindex);
        sets.nptv6.remove(&plan.ifindex);
        self.nptv6_attach_failures.insert(plan.ifindex, format!("attach {} on ifindex {}: {err:#}", plan.name, plan.ifindex));
    }

    /// Removes the targets' IPv6 routing (a stop without a hot restart).
    pub fn remove_egress_routes_v6_locked(&mut self) {
        if self.egress_routes_v6_clean {
            return;
        }
        match remove_kernel_egress_routes_v6() {
            Ok(()) => self.egress_routes_v6_clean = true,
            Err(err) => log::printf!("kernel dataplane: remove IPv6 egress target routes failed: {err:#}"),
        }
    }

    /// After a reconcile: the current collection's map holds the prepared
    /// targets, and the flows they no longer carry are gone. Returns whether
    /// a target in mode "nptv6" waits for programs a reconcile attaches.
    pub fn finish_egress_targets_locked(&mut self) -> bool {
        let Some(coll) = self.coll.clone() else { return false };
        let awaiting = self.sync_egress_routes_v6_locked();
        self.sync_local_listeners_locked(&coll);
        let map = coll.maps.get(KERNEL_TC_EGRESS_TARGETS_MAP_NAME_V4);
        if let Err(err) = sync_kernel_egress_targets_map(map, &self.egress_target_prepared) {
            log::printf!("kernel dataplane reconcile: sync egress targets failed: {err:#}");
            return awaiting;
        }
        let refs = kernel_runtime_map_refs_from_collection(Some(&coll));
        let (purge, next) = egress_target_flows_to_purge(&self.egress_target_revisions, &self.egress_target_prepared);
        let (corrections, deleted, result) = if !self.egress_target_flows_checked {
            // The first time after a start: flows kept across a restart may
            // belong to targets that changed meanwhile.
            let current: BTreeMap<u32, (bool, u64)> =
                self.egress_target_prepared.iter().map(|item| (item.target.egress_id, (item.up(), item.value.revision))).collect();
            evict_kernel_flows_where(&refs, false, &|_, value| stale_egress_target_flow(value, &current), &|_, _| false)
        } else if purge.is_empty() {
            (BTreeMap::new(), 0, Ok(()))
        } else {
            let rule_ids: BTreeSet<u32> = purge.iter().map(|&id| crate::dataplane_policy::egress_target_rule_id(id)).collect();
            evict_kernel_flows_where(&refs, false, &|_, value| rule_ids.contains(&value.rule_id), &|_, _| false)
        };
        merge_kernel_stats_corrections(&mut self.stats_correction, &corrections);
        if deleted > 0 {
            settle_kernel_tc_flow_cache(coll.maps.get(KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME));
            if let Err(err) = sync_kernel_occupancy_map_from_collection_exact(&coll, true) {
                log::printf!("kernel dataplane reconcile: sync tc occupancy counters after egress target purge failed: {err:#}");
            }
            self.invalidate_runtime_map_count_cache_locked();
            log::printf!("kernel dataplane reconcile: removed {deleted} flow entr(ies) of changed egress targets");
        }
        match result {
            Ok(()) => {
                self.egress_target_flows_checked = true;
                self.egress_target_revisions = next;
            }
            Err(err) => log::printf!("kernel dataplane reconcile: purge egress target flows failed: {err:#}"),
        }
        awaiting
    }

    /// Evicts flows under the lock, keeping the stats in step.
    pub fn evict_flows_locked(&mut self, filter: &FlowEvictFilter) -> Result<FlowEvictResult> {
        let Some(coll) = self.coll.clone() else { return Ok(FlowEvictResult::default()) };
        let refs = kernel_runtime_map_refs_from_collection(Some(&coll));
        let (corrections, deleted, result) = evict_kernel_flows_for_filter(&refs, false, filter);
        merge_kernel_stats_corrections(&mut self.stats_correction, &corrections);
        if deleted > 0 {
            settle_kernel_tc_flow_cache(coll.maps.get(KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME));
            if let Err(err) = sync_kernel_occupancy_map_from_collection_exact(&coll, true) {
                log::printf!("kernel dataplane: sync tc occupancy counters after flow eviction failed: {err:#}");
            }
            self.invalidate_runtime_map_count_cache_locked();
        }
        result?;
        Ok(FlowEvictResult { flows: deleted + self.local_listeners.evict(filter)? })
    }
}

impl KernelPolicyRuntime for LinuxKernelRuleRuntime {
    fn set_egress_targets(&self, targets: Vec<EgressTarget>) -> bool {
        let mut st = self.state.lock();
        if st.egress_targets == targets {
            return false;
        }
        st.egress_targets = targets;
        *self.egress_target_exits.lock() = st.egress_target_exits_locked();
        self.egress_routes_v6.store(st.egress_targets.iter().any(EgressTarget::routes_ipv6), std::sync::atomic::Ordering::Relaxed);
        true
    }

    fn egress_target_exits(&self) -> BTreeMap<String, bool> {
        self.egress_target_exits.lock().clone()
    }

    fn refresh_egress_targets(&self, exits: &BTreeSet<String>) -> EgressTargetRefresh {
        let mut st = self.state.lock();
        let refresh = st.refresh_egress_targets_locked(exits);
        *self.egress_target_exits.lock() = st.egress_target_exits_locked();
        refresh
    }

    fn routes_egress_ipv6(&self) -> bool {
        self.egress_routes_v6.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn refresh_egress_routes_v6(&self) -> EgressTargetRefresh {
        self.state.lock().refresh_egress_routes_v6_locked()
    }

    fn egress_target_statuses(&self) -> Vec<EgressTargetStatus> {
        // The table is read without the lock.
        let connections = self.state.lock().local_listeners.connections();
        let connections = connections.count_by_rule_id();
        let st = self.state.lock();
        let prepared: BTreeMap<u32, &PreparedEgressTarget> = st.egress_target_prepared.iter().map(|item| (item.target.egress_id, item)).collect();
        st.egress_targets
            .iter()
            .map(|target| match prepared.get(&target.egress_id) {
                Some(item) if item.target == *target => {
                    let mut status = item.status();
                    if let (Some(error), Some(_)) = (st.egress_target_nptv6_errors.get(&target.egress_id), status.ipv6.as_ref()) {
                        status.ipv6 = Some(EgressTargetIpv6Status::down(error.clone()));
                    }
                    status.tcp_listener = st.local_listeners.status(item, connections.get(&target.rule_id()).copied().unwrap_or(0));
                    status
                }
                _ => EgressTargetStatus { target: target.clone(), status: EGRESS_TARGET_STATUS_PENDING.to_string(), ..Default::default() },
            })
            .collect()
    }

    fn evict_flows(&self, filter: &FlowEvictFilter) -> Result<FlowEvictResult> {
        self.state.lock().evict_flows_locked(filter)
    }

    fn read_policy_accounting(&self, groups: Option<&[u32]>) -> Result<Vec<PolicyAccountingGroup>> {
        let coll = self.state.lock().coll.clone();
        let Some(coll) = coll else { return Ok(Vec::new()) };
        let Some(map) = coll.maps.get(KERNEL_TC_POLICY_ACCOUNTING_MAP_NAME) else {
            return Err(anyhow!("kernel object is missing map {KERNEL_TC_POLICY_ACCOUNTING_MAP_NAME}"));
        };
        read_kernel_policy_accounting(map, groups)
    }

    fn read_tcp_latency(&self) -> Result<Option<crate::tcp_latency::TcpLatencySnapshot>> {
        use crate::kernel_tcp_latency_linux::{read_kernel_tcp_latency, KERNEL_TCP_LATENCY_MAP_NAME};
        if !self.conf.enable_tcp_latency {
            return Ok(None);
        }
        let coll = self.state.lock().coll.clone();
        // On, with nothing forwarded in the kernel yet.
        let Some(coll) = coll else { return Ok(Some(Default::default())) };
        let map = coll.maps.get(KERNEL_TCP_LATENCY_MAP_NAME).ok_or_else(|| anyhow!("kernel object is missing map {KERNEL_TCP_LATENCY_MAP_NAME}"))?;
        read_kernel_tcp_latency(map, crate::kernel_runtime_linux::kernel_monotonic_now_ns().0).map(Some)
    }
}

#[cfg(test)]
mod root_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn prepared(egress_id: u32, up: bool, revision: u64) -> PreparedEgressTarget {
        let target = EgressTarget { egress_id, out_interface: "wan".into(), ..Default::default() };
        let mut item = if up { PreparedEgressTarget { target: target.clone(), ..Default::default() } } else { down_egress_target(&target, "down".into()) };
        if up {
            item.value.flags = KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT;
            item.value.revision = revision;
        }
        item
    }

    #[test]
    fn egress_target_flows_to_purge_keeps_flows_of_targets_that_are_down() {
        let previous = BTreeMap::from([(1, 11), (2, 22), (3, 33), (4, 44)]);
        let next_targets = vec![prepared(1, true, 11), prepared(2, true, 99), prepared(3, false, 0), prepared(5, true, 55)];
        let (purge, next) = egress_target_flows_to_purge(&previous, &next_targets);
        assert_eq!(purge, BTreeSet::from([2, 4]));
        assert_eq!(next, BTreeMap::from([(1, 11), (2, 99), (3, 33), (5, 55)]));
        // Back up with the old exit: nothing to purge.
        let (purge, _) = egress_target_flows_to_purge(&next, &[prepared(3, true, 33)]);
        assert_eq!(purge, BTreeSet::from([1, 2, 5]));
    }

    #[test]
    fn stale_egress_target_flow_checks_target_and_revision() {
        let current = BTreeMap::from([(1, (true, 11)), (2, (false, 0))]);
        let flow = |rule_id: u32, revision: u64| TcFlowValueV4 { rule_id, rule_revision: revision, ..Default::default() };
        assert!(!stale_egress_target_flow(&flow(0xffff_0001, 11), &current));
        assert!(stale_egress_target_flow(&flow(0xffff_0001, 12), &current));
        assert!(!stale_egress_target_flow(&flow(0xffff_0002, 5), &current));
        assert!(stale_egress_target_flow(&flow(0xffff_0003, 5), &current));
        assert!(!stale_egress_target_flow(&flow(42, 5), &current));
    }

    fn with_reply(mut item: PreparedEgressTarget, if_indexes: &[i64]) -> PreparedEgressTarget {
        item.reply = Some(PreparedKernelRule { reply_if_indexes: if_indexes.to_vec(), ..Default::default() });
        item
    }

    #[test]
    fn egress_target_refresh_step_brings_targets_back_only_on_reconciled_attachments() {
        let up = with_reply(prepared(1, true, 11), &[7]);
        let down = prepared(1, false, 0);
        let reconciled = up.reply_attachments();
        assert_eq!(down.reply_attachments(), None);
        // Unchanged: nothing to write.
        assert_eq!(egress_target_refresh_step(&up, &up.clone(), reconciled.as_ref()), EgressTargetRefreshStep::Keep);
        // Down (the exit lost its address or went away): applied at once.
        assert_eq!(egress_target_refresh_step(&up, &down, reconciled.as_ref()), EgressTargetRefreshStep::Apply);
        // Back on the same exit, or with another address there: applied.
        assert_eq!(egress_target_refresh_step(&down, &up, reconciled.as_ref()), EgressTargetRefreshStep::Apply);
        let readdressed = with_reply(prepared(1, true, 12), &[7]);
        assert_eq!(egress_target_refresh_step(&up, &readdressed, reconciled.as_ref()), EgressTargetRefreshStep::Apply);
        // An exit created again (another ifindex), or a target that was down
        // at the reconcile: its replies need a reconcile first.
        let recreated = with_reply(prepared(1, true, 13), &[9]);
        assert_eq!(egress_target_refresh_step(&down, &recreated, reconciled.as_ref()), EgressTargetRefreshStep::AwaitReconcile);
        assert_eq!(egress_target_refresh_step(&down, &up, None), EgressTargetRefreshStep::AwaitReconcile);
        // Still down for another reason: the new reason is applied.
        let mut other = prepared(1, false, 0);
        other.error = "another reason".into();
        assert_eq!(egress_target_refresh_step(&down, &other, None), EgressTargetRefreshStep::Apply);
        assert_eq!(egress_target_refresh_step(&down, &down.clone(), None), EgressTargetRefreshStep::Keep);
    }

    #[test]
    fn egress_target_exits_report_whether_every_target_on_an_exit_runs() {
        let target = |egress_id: u32, out: &str| EgressTarget { egress_id, out_interface: out.into(), ..Default::default() };
        let targets = vec![target(1, "wan"), target(2, " WAN2 "), target(3, "wan2"), target(4, "ppp0"), target(5, "")];
        let up = |egress_id: u32, out: &str| {
            let mut item = prepared(egress_id, true, 1);
            item.target = target(egress_id, out);
            item
        };
        let items = vec![up(1, "wan"), up(2, " WAN2 "), down_egress_target(&target(3, "wan2"), "no address".into()), up(4, "ppp1")];
        let exits = egress_target_exits(&targets, &items);
        // Target 4 was prepared for another exit: pending, not running.
        assert_eq!(exits, BTreeMap::from([("wan".to_string(), true), ("wan2".to_string(), false), ("ppp0".to_string(), false)]));
        assert!(egress_target_exits(&[], &items).is_empty());
    }
}

impl KernelPolicyRuntime for crate::kernel_runtime_xdp_linux::XdpKernelRuleRuntime {
    /// The XDP engine keeps its own flows; it has no policy hooks, so it
    /// only evicts.
    fn evict_flows(&self, filter: &FlowEvictFilter) -> Result<FlowEvictResult> {
        let mut st = self.state.lock();
        let Some(coll) = st.coll.clone() else { return Ok(FlowEvictResult::default()) };
        let refs = kernel_runtime_map_refs_from_collection(Some(&coll));
        let (corrections, deleted, result) = evict_kernel_flows_for_filter(&refs, true, filter);
        merge_kernel_stats_corrections(&mut st.stats_correction, &corrections);
        if deleted > 0 {
            if let Err(err) = sync_kernel_occupancy_map_from_collection_exact(&coll, refs.has_nat()) {
                log::printf!("xdp dataplane: sync occupancy counters after flow eviction failed: {err:#}");
            }
        }
        result.map(|()| FlowEvictResult { flows: deleted })
    }
}

impl KernelPolicyRuntime for crate::kernel_runtime_chain_linux::OrderedKernelRuleRuntime {
    fn set_egress_targets(&self, targets: Vec<EgressTarget>) -> bool {
        let mut changed = false;
        for entry in &self.entries {
            if let Some(policy) = entry.rt.as_policy() {
                changed |= policy.set_egress_targets(targets.clone());
            }
        }
        changed
    }

    fn egress_target_statuses(&self) -> Vec<EgressTargetStatus> {
        self.entries.iter().filter_map(|entry| entry.rt.as_policy()).map(|policy| policy.egress_target_statuses()).find(|items| !items.is_empty()).unwrap_or_default()
    }

    fn egress_target_exits(&self) -> BTreeMap<String, bool> {
        self.entries.iter().filter_map(|entry| entry.rt.as_policy()).map(|policy| policy.egress_target_exits()).find(|exits| !exits.is_empty()).unwrap_or_default()
    }

    fn refresh_egress_targets(&self, exits: &BTreeSet<String>) -> EgressTargetRefresh {
        let mut total = EgressTargetRefresh::default();
        for policy in self.entries.iter().filter_map(|entry| entry.rt.as_policy()) {
            total.merge(policy.refresh_egress_targets(exits));
        }
        total
    }

    fn routes_egress_ipv6(&self) -> bool {
        self.entries.iter().filter_map(|entry| entry.rt.as_policy()).any(|policy| policy.routes_egress_ipv6())
    }

    fn refresh_egress_routes_v6(&self) -> EgressTargetRefresh {
        let mut total = EgressTargetRefresh::default();
        for policy in self.entries.iter().filter_map(|entry| entry.rt.as_policy()) {
            if policy.routes_egress_ipv6() {
                total.merge(policy.refresh_egress_routes_v6());
            }
        }
        total
    }

    fn evict_flows(&self, filter: &FlowEvictFilter) -> Result<FlowEvictResult> {
        let mut total = FlowEvictResult::default();
        let mut errs = Vec::new();
        for entry in &self.entries {
            let Some(policy) = entry.rt.as_policy() else { continue };
            match policy.evict_flows(filter) {
                Ok(result) => total.flows += result.flows,
                Err(err) => errs.push(format!("{}: {err:#}", entry.name)),
            }
        }
        if errs.is_empty() {
            Ok(total)
        } else {
            Err(anyhow!("evict flows: {}", errs.join("; ")))
        }
    }

    fn read_policy_accounting(&self, groups: Option<&[u32]>) -> Result<Vec<PolicyAccountingGroup>> {
        let mut last_err = None;
        for entry in &self.entries {
            let Some(policy) = entry.rt.as_policy() else { continue };
            match policy.read_policy_accounting(groups) {
                Ok(items) => return Ok(items),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("policy accounting is unavailable")))
    }

    fn read_tcp_latency(&self) -> Result<Option<crate::tcp_latency::TcpLatencySnapshot>> {
        for policy in self.entries.iter().filter_map(|entry| entry.rt.as_policy()) {
            if let Some(snapshot) = policy.read_tcp_latency()? {
                return Ok(Some(snapshot));
            }
        }
        Ok(None)
    }
}
