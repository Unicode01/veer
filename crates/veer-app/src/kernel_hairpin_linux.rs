//! Port of internal/app/kernel_hairpin_linux.go: hairpin (NAT loopback) for
//! guests behind egress NAT reaching this host's port forwards
//! (hairpin_v4, hairpin_addrs_v4).
//!
//! State: the runtime's `hairpin_log` (Go `rt.hairpinLog`, under `rt.mu`).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, Result};
use veer_ebpf::Collection;
use veer_sys::{goip, netlink, nlretry};

use crate::ip_family::IP_FAMILY_IPV6;
use crate::kernel_runtime_linux::{
    new_kernel_prepare_context, KernelPrepareContext, PreparedKernelRule, TcRuleValueV4, TcRuntimeState, KERNEL_RULE_FLAG_DROP,
    KERNEL_RULE_FLAG_EGRESS_NAT, KERNEL_RULE_FLAG_FULL_NAT, KERNEL_RULE_FLAG_PASSTHROUGH,
};
use crate::kernel_runtime_log::{kernel_rule_log_kind, kernel_rule_log_owner_id};

// These mirror struct hairpin_key_v4, struct hairpin_addrs_v4 and
// FORWARD_TC_HAIRPIN_ADDRS in forward-tc-bpf.c.
pub const KERNEL_HAIRPIN_MAP_NAME_V4: &str = "hairpin_v4";
pub const KERNEL_HAIRPIN_ADDRS_MAP_NAME_V4: &str = "hairpin_addrs_v4";
pub const KERNEL_HAIRPIN_ADDR_SLOTS: usize = 8;

veer_ebpf::pod! {
    /// Go `tcHairpinKeyV4` (struct hairpin_key_v4, 8 bytes).
    #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct TcHairpinKeyV4 {
        pub dst_addr: u32,
        pub dst_port: u16,
        pub proto: u8,
        pub pad: u8,
    }
}

veer_ebpf::pod! {
    /// Go `tcHairpinAddrsV4` (struct hairpin_addrs_v4, 36 bytes).
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct TcHairpinAddrsV4 {
        pub count: u32,
        pub addrs: [u32; KERNEL_HAIRPIN_ADDR_SLOTS],
    }
}

/// Go `buildKernelHairpinEntries`: the forwards a guest behind egress NAT
/// can reach through an address of this host: every IPv4 port forward,
/// keyed by its inbound address, port and protocol, as a full NAT rule. A
/// transparent forward gets the source address the non-transparent one
/// would use on its outbound interface. A forward on any address of its
/// inbound interface is listed under each IPv4 address the interface has.
/// Each entry names the forward's inbound interface. Without egress NAT the
/// list is empty.
///
/// `source_of` returns the source address a non-transparent forward would
/// use, `addrs_of` an interface's IPv4 addresses, both in host order. The
/// notes name forwards left out.
pub fn build_kernel_hairpin_entries(
    prepared: &[PreparedKernelRule],
    source_of: &mut dyn FnMut(&PreparedKernelRule) -> Result<u32>,
    addrs_of: &mut dyn FnMut(i64) -> Vec<u32>,
) -> (BTreeMap<TcHairpinKeyV4, TcRuleValueV4>, Vec<String>) {
    let mut entries = BTreeMap::new();
    if !prepared.iter().any(|item| item.value.flags & KERNEL_RULE_FLAG_EGRESS_NAT != 0) {
        return (entries, Vec::new());
    }
    let mut notes = Vec::new();
    let mut noted = BTreeSet::new();
    for item in prepared {
        if item.spec.family == IP_FAMILY_IPV6
            || item.value.flags & (KERNEL_RULE_FLAG_EGRESS_NAT | KERNEL_RULE_FLAG_PASSTHROUGH | KERNEL_RULE_FLAG_DROP) != 0
        {
            continue;
        }
        let mut value = item.value;
        if value.flags & KERNEL_RULE_FLAG_FULL_NAT == 0 {
            let nat_addr = match source_of(item) {
                Ok(0) => Err(anyhow!("no IPv4 address to answer from")),
                other => other,
            };
            match nat_addr {
                Ok(nat_addr) => {
                    value.nat_addr = nat_addr;
                    value.flags |= KERNEL_RULE_FLAG_FULL_NAT;
                }
                Err(err) => {
                    if noted.insert(item.rule.id) {
                        notes.push(format!("{} {}: {err:#}", kernel_rule_log_kind(&item.rule), kernel_rule_log_owner_id(&item.rule)));
                    }
                    continue;
                }
            }
        }
        value.hairpin_in_if_index = item.in_if_index as u32;
        let addrs = if item.key.dst_addr == 0 { addrs_of(item.in_if_index) } else { vec![item.key.dst_addr] };
        for addr in addrs {
            if addr == 0 {
                continue;
            }
            let key = TcHairpinKeyV4 { dst_addr: addr, dst_port: item.key.dst_port, proto: item.key.proto, pad: 0 };
            entries.entry(key).or_insert(value);
        }
    }
    (entries, notes)
}

/// Go `kernelHairpinAddrs`: the address list hairpin_addrs_v4 gates
/// lookups with (sorted; a count above the slots means "always look up").
pub fn kernel_hairpin_addrs(entries: &BTreeMap<TcHairpinKeyV4, TcRuleValueV4>) -> TcHairpinAddrsV4 {
    let addrs: BTreeSet<u32> = entries.keys().map(|key| key.dst_addr).collect();
    let mut out = TcHairpinAddrsV4 { count: addrs.len() as u32, ..Default::default() };
    for (slot, addr) in out.addrs.iter_mut().zip(&addrs) {
        *slot = *addr;
    }
    out
}

/// Go `syncKernelHairpinMaps`: makes the hairpin maps hold `entries`. New
/// entries go in before the address list names them, and stale ones go
/// after it stops naming theirs. Objects without the maps are left alone.
pub fn sync_kernel_hairpin_maps(coll: Option<&Collection>, entries: &BTreeMap<TcHairpinKeyV4, TcRuleValueV4>) -> Result<()> {
    let Some(coll) = coll else { return Ok(()) };
    let (Some(hairpin), Some(addrs)) = (coll.maps.get(KERNEL_HAIRPIN_MAP_NAME_V4), coll.maps.get(KERNEL_HAIRPIN_ADDRS_MAP_NAME_V4)) else {
        return Ok(());
    };
    let mut stale = Vec::new();
    let mut iter = hairpin.iterate();
    while let Some((key, _)) = iter.next::<TcHairpinKeyV4, TcRuleValueV4>() {
        if !entries.contains_key(&key) {
            stale.push(key);
        }
    }
    if let Some(err) = iter.into_err() {
        return Err(anyhow::Error::from(err).context("iterate hairpin map"));
    }
    for (key, value) in entries {
        hairpin.put(key, value).map_err(|err| anyhow::Error::from(err).context("write hairpin entry"))?;
    }
    addrs.put(&0u32, &kernel_hairpin_addrs(entries)).map_err(|err| anyhow::Error::from(err).context("write hairpin addresses"))?;
    for key in stale {
        match hairpin.delete(&key) {
            Ok(()) => {}
            Err(err) if err.is_key_not_exist() => {}
            Err(err) => return Err(anyhow::Error::from(err).context("delete stale hairpin entry")),
        }
    }
    Ok(())
}

/// Go `kernelHairpinSourceOf`: resolves, through ctx, the address a
/// non-transparent forward would source NAT to on its outbound interface.
pub fn kernel_hairpin_source_of(ctx: &mut KernelPrepareContext, item: &PreparedKernelRule) -> Result<u32> {
    let out_interface = &item.rule.out_interface;
    let link = ctx
        .link_by_name(out_interface)
        .map_err(|err| err.context(format!("resolve outbound interface {}", veer_gocompat::fmt::quote(out_interface))))?;
    ctx.resolve_snat_ipv4(&link, &item.rule.out_ip, &item.rule.out_source_ip)
        .map_err(|err| err.context(format!("source address on {}", veer_gocompat::fmt::quote(out_interface))))
}

/// Go `kernelInterfaceIPv4Addrs`: the IPv4 addresses of an interface in
/// host order, or none when it cannot be read.
pub fn kernel_interface_ipv4_addrs(ifindex: i64) -> Vec<u32> {
    let Ok(link) = netlink::link_by_index(ifindex as i32) else { return Vec::new() };
    let Ok(list) = nlretry::addr_list(Some(&link), netlink::FAMILY_V4) else { return Vec::new() };
    list.iter()
        .filter_map(|addr| addr.ipnet.as_ref())
        .filter_map(|ipnet| goip::to4(&ipnet.ip))
        .map(u32::from)
        .collect()
}

impl TcRuntimeState {
    /// Go `syncKernelHairpinLocked`: brings the hairpin maps of coll in line
    /// with the prepared rules. Hairpin is best effort: a failure is logged
    /// and leaves the rest of the reconcile alone.
    pub fn sync_kernel_hairpin_locked(&mut self, coll: &Collection, prepared: &[PreparedKernelRule]) {
        let conf = self.conf.clone();
        let mut ctx = new_kernel_prepare_context(conf.enable_traffic_stats, conf.enable_prepared_l2, conf.enable_reply_l2_cache);
        let (entries, notes) =
            build_kernel_hairpin_entries(prepared, &mut |item| kernel_hairpin_source_of(&mut ctx, item), &mut kernel_interface_ipv4_addrs);
        if notes.is_empty() {
            self.hairpin_log.reset();
        } else {
            self.hairpin_log.log(format!("kernel dataplane hairpin: left out {}", notes.join("; ")));
        }
        if let Err(err) = sync_kernel_hairpin_maps(Some(coll), &entries) {
            self.hairpin_log.log(format!("kernel dataplane hairpin: {err:#}"));
        }
    }
}

#[cfg(test)]
mod tests {
    //! kernel_hairpin_linux_test.go.
    use std::net::Ipv4Addr;

    use super::*;
    use crate::ip_family::IP_FAMILY_IPV4;
    use crate::kernel_prepared_rule::KernelPreparedRuleSpec;
    use crate::kernel_runtime_linux::{TcRuleKeyV4, KERNEL_RULE_FLAG_FULL_NAT};
    use crate::kernel_tc_ifindex_hints_linux::{KernelTCIfindexHints, KERNEL_TC_IFINDEX_HINT_HAIRPIN};
    use crate::model::Rule;

    const TCP: u8 = 6;

    fn ip(text: &str) -> u32 {
        u32::from(text.parse::<Ipv4Addr>().unwrap())
    }

    fn no_source(item: &PreparedKernelRule) -> Result<u32> {
        panic!("source address resolved for full NAT forward {}", item.rule.id)
    }

    fn egress_nat_item() -> PreparedKernelRule {
        PreparedKernelRule {
            rule: Rule { id: 1, protocol: "tcp".into(), ..Default::default() },
            in_if_index: 20,
            spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV4.into(), ..Default::default() },
            key: TcRuleKeyV4 { if_index: 20, proto: TCP, ..Default::default() },
            value: TcRuleValueV4 { rule_id: 1, flags: KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT, ..Default::default() },
            ..Default::default()
        }
    }

    fn forward_item(id: i64, in_addr: &str, port: u16, flags: u16) -> PreparedKernelRule {
        PreparedKernelRule {
            rule: Rule {
                id,
                protocol: "tcp".into(),
                in_interface: "uplink0".into(),
                out_interface: "vmbr1".into(),
                out_ip: "192.0.2.11".into(),
                ..Default::default()
            },
            in_if_index: 10,
            spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV4.into(), ..Default::default() },
            key: TcRuleKeyV4 { if_index: 10, dst_addr: if in_addr.is_empty() { 0 } else { ip(in_addr) }, dst_port: port, proto: TCP, pad: 0 },
            value: TcRuleValueV4 {
                rule_id: id as u32,
                backend_addr: ip("192.0.2.11"),
                backend_port: 22,
                flags,
                out_if_index: 30,
                nat_addr: ip("192.0.2.1"),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    // TestBuildKernelHairpinEntriesListsHostForwardsForEgressNATGuests.
    #[test]
    fn build_kernel_hairpin_entries_lists_host_forwards_for_egress_nat_guests() {
        let forward = forward_item(2, "203.0.113.5", 65001, KERNEL_RULE_FLAG_FULL_NAT);
        let mut no_addrs = |_: i64| -> Vec<u32> { panic!("addresses read for a forward on a fixed address") };
        let (entries, notes) = build_kernel_hairpin_entries(&[forward.clone()], &mut no_source, &mut no_addrs);
        assert!(entries.is_empty() && notes.is_empty(), "without egress NAT no guest can hairpin");

        let passthrough = forward_item(3, "203.0.113.5", 65003, KERNEL_RULE_FLAG_PASSTHROUGH);
        let drop = forward_item(4, "203.0.113.5", 65004, KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_DROP);
        let mut ipv6 = forward_item(5, "203.0.113.5", 65005, KERNEL_RULE_FLAG_FULL_NAT);
        ipv6.spec.family = IP_FAMILY_IPV6.into();
        let (entries, notes) =
            build_kernel_hairpin_entries(&[egress_nat_item(), forward.clone(), passthrough, drop, ipv6], &mut no_source, &mut no_addrs);
        assert!(notes.is_empty(), "{notes:?}");
        let mut want_value = forward.value;
        want_value.hairpin_in_if_index = 10;
        let key = TcHairpinKeyV4 { dst_addr: ip("203.0.113.5"), dst_port: 65001, proto: TCP, pad: 0 };
        assert_eq!(entries, BTreeMap::from([(key, want_value)]));
    }

    // TestBuildKernelHairpinEntriesExpandsAnyAddressForwards.
    #[test]
    fn build_kernel_hairpin_entries_expands_any_address_forwards() {
        let forward = forward_item(2, "", 65001, KERNEL_RULE_FLAG_FULL_NAT);
        let (first, second) = (ip("203.0.113.5"), ip("203.0.113.6"));
        let mut addrs_of = |ifindex: i64| {
            assert_eq!(ifindex, 10, "addresses read for another interface than the inbound one");
            vec![first, second]
        };
        let (entries, _) = build_kernel_hairpin_entries(&[egress_nat_item(), forward], &mut no_source, &mut addrs_of);
        assert_eq!(entries.len(), 2);
        for addr in [first, second] {
            assert!(entries.contains_key(&TcHairpinKeyV4 { dst_addr: addr, dst_port: 65001, proto: TCP, pad: 0 }), "missing {addr:08x}");
        }
    }

    // TestBuildKernelHairpinEntriesSourceNATsTransparentForwards.
    #[test]
    fn build_kernel_hairpin_entries_source_nats_transparent_forwards() {
        let mut transparent = forward_item(2, "203.0.113.5", 65001, 0);
        transparent.value.nat_addr = 0;
        let mut unusable = forward_item(3, "203.0.113.5", 65002, 0);
        unusable.value.nat_addr = 0;
        let gateway = ip("192.0.2.1");
        let mut source_of = |item: &PreparedKernelRule| -> Result<u32> {
            if item.rule.id == 3 {
                return Err(anyhow!("no address on the outbound interface"));
            }
            Ok(gateway)
        };
        let mut no_addrs = |_: i64| -> Vec<u32> { Vec::new() };
        let (entries, notes) = build_kernel_hairpin_entries(&[egress_nat_item(), transparent.clone(), unusable], &mut source_of, &mut no_addrs);
        let got = entries[&TcHairpinKeyV4 { dst_addr: ip("203.0.113.5"), dst_port: 65001, proto: TCP, pad: 0 }];
        assert!(got.flags & KERNEL_RULE_FLAG_FULL_NAT != 0 && got.nat_addr == gateway, "{got:?}");
        assert_eq!((got.rule_id, got.backend_addr, got.out_if_index), (2, transparent.value.backend_addr, transparent.value.out_if_index));
        assert_eq!(entries.len(), 1);
        assert_eq!(notes, vec!["rule 3: no address on the outbound interface".to_string()]);
    }

    // TestKernelHairpinAddrsGatesOnFewAddresses.
    #[test]
    fn kernel_hairpin_addrs_gates_on_few_addresses() {
        let mut entries = BTreeMap::new();
        for i in 0..3u32 {
            for port in [1, 2] {
                entries.insert(TcHairpinKeyV4 { dst_addr: 300 - i, dst_port: port, ..Default::default() }, TcRuleValueV4::default());
            }
        }
        let got = kernel_hairpin_addrs(&entries);
        assert_eq!((got.count, got.addrs[0], got.addrs[2], got.addrs[3]), (3, 298, 300, 0));
        for i in 0..(KERNEL_HAIRPIN_ADDR_SLOTS as u32 + 2) {
            entries.insert(TcHairpinKeyV4 { dst_addr: 1000 + i, ..Default::default() }, TcRuleValueV4::default());
        }
        // More addresses than slots: the count says so.
        assert_eq!(kernel_hairpin_addrs(&entries).count, 3 + KERNEL_HAIRPIN_ADDR_SLOTS as u32 + 2);
        assert_eq!(std::mem::size_of::<TcHairpinKeyV4>(), 8);
        assert_eq!(std::mem::size_of::<TcHairpinAddrsV4>(), 36);
    }

    // TestKernelTCIfindexHintsMarkEgressNATInterfacesForHairpin.
    #[test]
    fn kernel_tc_ifindex_hints_mark_egress_nat_interfaces_for_hairpin() {
        let mut hints = KernelTCIfindexHints::default();
        hints.add_prepared_rules(&[egress_nat_item(), forward_item(2, "203.0.113.5", 65001, KERNEL_RULE_FLAG_FULL_NAT)]).unwrap();
        assert!(hints.0[&20] & KERNEL_TC_IFINDEX_HINT_HAIRPIN != 0);
        assert!(hints.0[&10] & KERNEL_TC_IFINDEX_HINT_HAIRPIN == 0);
    }
}

/// kernel_hairpin_integration_linux_test.go (group 4e).
#[cfg(test)]
mod integration_tests;
