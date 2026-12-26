//! Port of internal/app/kernel_tc_ifindex_hints_linux.go: the per-ifindex
//! hints (tc_ifindex_hints) that let the TC programs skip lookups that
//! cannot match.
//!
//! The hints may claim more than the maps hold, never less: they are
//! widened before rules or parents are added and narrowed only after the
//! maps have changed.

use std::collections::BTreeMap;

use anyhow::Result;
use veer_ebpf::{Collection, Map};

use crate::kernel_runtime_linux::{
    build_prepared_kernel_rule_batches, update_kernel_map_entries, PreparedKernelRule, KERNEL_IF_PARENT_MAP_NAME,
    KERNEL_RULE_FLAG_EGRESS_NAT, KERNEL_RULE_FLAG_FULL_CONE, KERNEL_RULE_FLAG_FULL_NAT, KERNEL_RULE_FLAG_PASSTHROUGH,
};

// These mirror FORWARD_TC_IFINDEX_HINT_* in forward-tc-bpf.c.
pub const KERNEL_TC_IFINDEX_HINTS_MAP_NAME: &str = "tc_ifindex_hints";
pub const KERNEL_TC_IFINDEX_HINT_RULE_EXACT: u32 = 0x1;
pub const KERNEL_TC_IFINDEX_HINT_RULE_ANY_ADDR: u32 = 0x2;
pub const KERNEL_TC_IFINDEX_HINT_RULE_ANY_PORT: u32 = 0x4;
pub const KERNEL_TC_IFINDEX_HINT_RULE_ANY: u32 = 0x8;
pub const KERNEL_TC_IFINDEX_HINT_RULE_V6_SHIFT: u32 = 4;
pub const KERNEL_TC_IFINDEX_HINT_HAS_PARENT: u32 = 0x100;
pub const KERNEL_TC_IFINDEX_HINT_FULL_CONE: u32 = 0x200;
pub const KERNEL_TC_IFINDEX_HINT_HAIRPIN: u32 = 0x400;
/// A transparent IPv4 port forward receives packets there.
pub const KERNEL_TC_IFINDEX_HINT_TRANSPARENT: u32 = 0x800;
/// An IPv4 rule whose flows have front entries (full NAT, egress NAT
/// included) receives packets there.
pub const KERNEL_TC_IFINDEX_HINT_FRONT: u32 = 0x1000;
pub const KERNEL_TC_IFINDEX_HINT_KNOWN: u32 = 0x8000_0000;

/// Go `kernelTCIfindexHints`: per ifindex, which rule key forms exist,
/// what kinds of IPv4 rules receive packets there (see the constants) and
/// whether a reply parent is mapped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelTCIfindexHints(pub BTreeMap<u32, u32>);

/// Go `kernelTCRuleFormHint`.
pub fn kernel_tc_rule_form_hint(any_addr: bool, any_port: bool) -> u32 {
    match (any_addr, any_port) {
        (true, true) => KERNEL_TC_IFINDEX_HINT_RULE_ANY,
        (true, false) => KERNEL_TC_IFINDEX_HINT_RULE_ANY_ADDR,
        (false, true) => KERNEL_TC_IFINDEX_HINT_RULE_ANY_PORT,
        (false, false) => KERNEL_TC_IFINDEX_HINT_RULE_EXACT,
    }
}

impl KernelTCIfindexHints {
    fn mark(&mut self, ifindex: u32, bits: u32) {
        *self.0.entry(ifindex).or_insert(0) |= bits;
    }

    /// Go `addPreparedRules`.
    pub fn add_prepared_rules(&mut self, prepared: &[PreparedKernelRule]) -> Result<()> {
        let batches = build_prepared_kernel_rule_batches(prepared)?;
        for (key, value) in batches.v4_keys.iter().zip(&batches.v4_values) {
            self.mark(key.if_index, kernel_tc_rule_form_hint(key.dst_addr == 0, key.dst_port == 0));
            if value.flags & (KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT) != 0 {
                self.mark(key.if_index, KERNEL_TC_IFINDEX_HINT_FRONT);
            } else if value.flags & KERNEL_RULE_FLAG_PASSTHROUGH == 0 {
                self.mark(key.if_index, KERNEL_TC_IFINDEX_HINT_TRANSPARENT);
            }
            if value.flags & KERNEL_RULE_FLAG_EGRESS_NAT != 0 {
                // Guests behind egress NAT may reach this host's forwards by
                // hairpin (see kernel_hairpin_linux.rs).
                self.mark(key.if_index, KERNEL_TC_IFINDEX_HINT_HAIRPIN);
                if value.flags & KERNEL_RULE_FLAG_FULL_CONE != 0 {
                    self.mark(key.if_index, KERNEL_TC_IFINDEX_HINT_FULL_CONE);
                }
            }
        }
        for key in &batches.v6_keys {
            let hint = kernel_tc_rule_form_hint(key.dst_addr == [0; 16], key.dst_port == 0) << KERNEL_TC_IFINDEX_HINT_RULE_V6_SHIFT;
            self.mark(key.if_index, hint);
        }
        Ok(())
    }

    /// Go `addParents`.
    pub fn add_parents(&mut self, parents: &BTreeMap<u32, u32>) {
        for child in parents.keys() {
            self.mark(*child, KERNEL_TC_IFINDEX_HINT_HAS_PARENT);
        }
    }
}

/// Go `buildKernelTCIfindexHints`.
pub fn build_kernel_tc_ifindex_hints(prepared: &[PreparedKernelRule], parents: &BTreeMap<u32, u32>) -> Result<KernelTCIfindexHints> {
    let mut hints = KernelTCIfindexHints::default();
    hints.add_prepared_rules(prepared)?;
    hints.add_parents(parents);
    Ok(hints)
}

/// Go `readKernelIfParentMap`.
pub fn read_kernel_if_parent_map(m: Option<&Map>) -> Result<BTreeMap<u32, u32>> {
    let mut parents = BTreeMap::new();
    let Some(m) = m else { return Ok(parents) };
    let mut iter = m.iterate();
    while let Some((child, parent)) = iter.next::<u32, u32>() {
        parents.insert(child, parent);
    }
    if let Some(err) = iter.into_err() {
        return Err(anyhow::Error::from(err).context("iterate kernel reply parent map"));
    }
    Ok(parents)
}

/// What the runtime last wrote to a hints map: the map's kernel ID and the
/// hints; every other entry the map covers holds KNOWN alone. None until a
/// sync of the whole map succeeds, and again after a failed write.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelTCIfindexHintsWritten(pub Option<(u32, KernelTCIfindexHints)>);

/// Go `syncKernelTCIfindexHintsMap`: marks every ifindex the map covers as
/// known with the given hints. Objects without the map are left alone.
/// The first sync of a map writes all of it (65536 entries); later ones
/// write only the entries whose hints change, as `written` records.
pub fn sync_kernel_tc_ifindex_hints_map(m: Option<&Map>, hints: &KernelTCIfindexHints, written: &mut KernelTCIfindexHintsWritten) -> Result<()> {
    let Some(m) = m else { return Ok(()) };
    let size = m.max_entries();
    let id = m.id().ok();
    let keys: Vec<u32> = match (id, written.0.take()) {
        (Some(id), Some((written_id, previous))) if written_id == id => {
            let mut keys: Vec<u32> = previous.0.keys().chain(hints.0.keys()).copied().filter(|i| *i < size && previous.0.get(i) != hints.0.get(i)).collect();
            keys.sort_unstable();
            keys.dedup();
            keys
        }
        _ => (0..size).collect(),
    };
    let values: Vec<u32> = keys.iter().map(|i| KERNEL_TC_IFINDEX_HINT_KNOWN | hints.0.get(i).copied().unwrap_or(0)).collect();
    update_kernel_map_entries(Some(m), &keys, &values).map_err(|err| err.context("update tc ifindex hints"))?;
    if let Some(id) = id {
        written.0 = Some((id, hints.clone()));
    }
    Ok(())
}

/// Go `widenKernelTCIfindexHints`: covers both the rules and parents the
/// collection holds now and the ones about to be written, so no lookup that
/// may match is skipped while the maps change.
pub fn widen_kernel_tc_ifindex_hints(
    coll: &Collection,
    current: &[PreparedKernelRule],
    next: &[PreparedKernelRule],
    next_parents: &BTreeMap<u32, u32>,
    written: &mut KernelTCIfindexHintsWritten,
) -> Result<()> {
    let Some(hints_map) = coll.maps.get(KERNEL_TC_IFINDEX_HINTS_MAP_NAME) else { return Ok(()) };
    let current_parents = read_kernel_if_parent_map(coll.maps.get(KERNEL_IF_PARENT_MAP_NAME))?;
    let mut hints = build_kernel_tc_ifindex_hints(current, &current_parents)?;
    hints.add_prepared_rules(next)?;
    hints.add_parents(next_parents);
    sync_kernel_tc_ifindex_hints_map(Some(hints_map), &hints, written)
}

/// Go `narrowKernelTCIfindexHints`: matches the hints to the rules the rule
/// maps already hold and to the parent map as it stands. A failure leaves
/// wider hints in place, which only costs lookups.
pub fn narrow_kernel_tc_ifindex_hints(coll: &Collection, prepared: &[PreparedKernelRule], written: &mut KernelTCIfindexHintsWritten) -> Result<()> {
    let Some(hints_map) = coll.maps.get(KERNEL_TC_IFINDEX_HINTS_MAP_NAME) else { return Ok(()) };
    let parents = read_kernel_if_parent_map(coll.maps.get(KERNEL_IF_PARENT_MAP_NAME))?;
    let hints = build_kernel_tc_ifindex_hints(prepared, &parents)?;
    sync_kernel_tc_ifindex_hints_map(Some(hints_map), &hints, written)
}

#[cfg(test)]
mod tests {
    //! kernel_tc_ifindex_hints_linux_test.go.
    use super::*;
    use crate::ip_family::{parse_ip_literal, IP_FAMILY_IPV4, IP_FAMILY_IPV6};
    use crate::kernel_prepared_rule::{kernel_prepared_addr_from_ip, KernelPreparedRuleSpec};
    use crate::kernel_runtime_linux::{TcRuleKeyV4, TcRuleValueV4};
    use crate::model::Rule;

    fn v4(id: i64, if_index: u32, dst_addr: u32, dst_port: u16, flags: u16) -> PreparedKernelRule {
        PreparedKernelRule {
            rule: Rule { id, protocol: "tcp".into(), ..Default::default() },
            spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV4.into(), ..Default::default() },
            key: TcRuleKeyV4 { if_index, dst_addr, dst_port, proto: 6, pad: 0 },
            value: TcRuleValueV4 { flags, ..Default::default() },
            ..Default::default()
        }
    }

    fn v6(id: i64, ifindex: i64, dst: &str, port: i64) -> PreparedKernelRule {
        let mut item = PreparedKernelRule {
            rule: Rule { id, protocol: "udp".into(), in_port: port, ..Default::default() },
            in_if_index: ifindex,
            spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV6.into(), ..Default::default() },
            ..Default::default()
        };
        if !dst.is_empty() {
            item.spec.dst_addr = kernel_prepared_addr_from_ip(parse_ip_literal(dst).as_ref(), IP_FAMILY_IPV6).unwrap();
        }
        item
    }

    // TestBuildKernelTCIfindexHintsCoversEveryRuleFormAndParent.
    #[test]
    fn build_kernel_tc_ifindex_hints_covers_every_rule_form_and_parent() {
        let prepared = vec![
            v4(1, 3, 0xc000_0201, 443, 0),
            v4(2, 3, 0, 0, 0),
            v4(3, 5, 0, 8080, 0),
            v4(4, 5, 0xc000_0202, 0, 0),
            v6(5, 7, "2001:db8::10", 53),
            v6(6, 7, "", 0),
            v6(7, 3, "", 53),
        ];
        let hints = build_kernel_tc_ifindex_hints(&prepared, &BTreeMap::from([(9, 5), (3, 2)])).unwrap();
        let shift = KERNEL_TC_IFINDEX_HINT_RULE_V6_SHIFT;
        let want = BTreeMap::from([
            (
                3,
                KERNEL_TC_IFINDEX_HINT_RULE_EXACT
                    | KERNEL_TC_IFINDEX_HINT_RULE_ANY
                    | KERNEL_TC_IFINDEX_HINT_TRANSPARENT
                    | KERNEL_TC_IFINDEX_HINT_RULE_ANY_ADDR << shift
                    | KERNEL_TC_IFINDEX_HINT_HAS_PARENT,
            ),
            (5, KERNEL_TC_IFINDEX_HINT_RULE_ANY_ADDR | KERNEL_TC_IFINDEX_HINT_RULE_ANY_PORT | KERNEL_TC_IFINDEX_HINT_TRANSPARENT),
            (7, (KERNEL_TC_IFINDEX_HINT_RULE_EXACT | KERNEL_TC_IFINDEX_HINT_RULE_ANY) << shift),
            (9, KERNEL_TC_IFINDEX_HINT_HAS_PARENT),
        ]);
        assert_eq!(hints.0, want);
        assert!(hints.0.values().all(|value| value & KERNEL_TC_IFINDEX_HINT_KNOWN == 0));
    }

    // TestBuildKernelTCIfindexHintsMarksFullConeEgressNAT.
    #[test]
    fn build_kernel_tc_ifindex_hints_marks_full_cone_egress_nat() {
        let udp = |id, ifindex, flags| {
            let mut item = v4(id, ifindex, 0, 0, flags);
            item.rule.protocol = "udp".into();
            item.key.proto = 17;
            item
        };
        let prepared = vec![
            udp(1, 3, KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT | KERNEL_RULE_FLAG_FULL_CONE),
            udp(2, 4, KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT),
            // Full cone means nothing without egress NAT.
            udp(3, 5, KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_FULL_CONE),
        ];
        let hints = build_kernel_tc_ifindex_hints(&prepared, &BTreeMap::new()).unwrap();
        let want = BTreeMap::from([
            (3, KERNEL_TC_IFINDEX_HINT_RULE_ANY | KERNEL_TC_IFINDEX_HINT_FRONT | KERNEL_TC_IFINDEX_HINT_FULL_CONE | KERNEL_TC_IFINDEX_HINT_HAIRPIN),
            (4, KERNEL_TC_IFINDEX_HINT_RULE_ANY | KERNEL_TC_IFINDEX_HINT_FRONT | KERNEL_TC_IFINDEX_HINT_HAIRPIN),
            (5, KERNEL_TC_IFINDEX_HINT_RULE_ANY | KERNEL_TC_IFINDEX_HINT_FRONT),
        ]);
        assert_eq!(hints.0, want);
    }

    /// Where a packet's flow entry can be, per interface: under the front
    /// key (full NAT), under the key a transparent port forward names, or
    /// both. A passthrough rule has no flows, and IPv6 rules mark neither.
    #[test]
    fn build_kernel_tc_ifindex_hints_marks_where_flows_are() {
        let exact = KERNEL_TC_IFINDEX_HINT_RULE_EXACT;
        let prepared = vec![
            v4(1, 3, 0xc000_0201, 443, 0),
            v4(2, 4, 0xc000_0201, 443, KERNEL_RULE_FLAG_FULL_NAT),
            v4(3, 5, 0xc000_0201, 443, 0),
            v4(4, 5, 0xc000_0201, 444, KERNEL_RULE_FLAG_FULL_NAT),
            v4(5, 6, 0xc000_0201, 443, KERNEL_RULE_FLAG_PASSTHROUGH),
            v6(6, 7, "2001:db8::10", 53),
            v4(7, 8, 0xc000_0201, 443, crate::kernel_runtime_linux::KERNEL_RULE_FLAG_BRIDGE_L2),
        ];
        let hints = build_kernel_tc_ifindex_hints(&prepared, &BTreeMap::new()).unwrap();
        let want = BTreeMap::from([
            (3, exact | KERNEL_TC_IFINDEX_HINT_TRANSPARENT),
            (4, exact | KERNEL_TC_IFINDEX_HINT_FRONT),
            (5, exact | KERNEL_TC_IFINDEX_HINT_TRANSPARENT | KERNEL_TC_IFINDEX_HINT_FRONT),
            (6, exact),
            (7, exact << KERNEL_TC_IFINDEX_HINT_RULE_V6_SHIFT),
            (8, exact | KERNEL_TC_IFINDEX_HINT_TRANSPARENT),
        ]);
        assert_eq!(hints.0, want);
    }

    /// The embedded tc object loaded with small maps (as 3b-1's smoke
    /// collection), or None when it was not embedded.
    fn load_embedded_test_collection() -> Option<Collection> {
        if crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT.is_empty() {
            eprintln!("skipped: forward-tc-bpf.o was not embedded");
            return None;
        }
        let _ = veer_ebpf::features::remove_memlock();
        let mut spec = crate::kernel_runtime_linux::load_embedded_kernel_collection_spec(false).expect("load the embedded spec");
        veer_ebpf::capacity::apply_map_capacities(&mut spec, veer_ebpf::capacity::MapCapacities::SMOKE, true, &veer_ebpf::capacity::MapNames::kernel())
            .expect("size the maps");
        Some(
            Collection::new_with_options(&spec, &veer_ebpf::CollectionOptions::kernel(std::collections::HashMap::new()))
                .expect("load the embedded collection"),
        )
    }

    // The helper maps and chains of this group against the real object:
    // ifindex hints (widen/narrow with the parent map), hairpin maps, the
    // ICMP error, fragment and egress NAT new-flow chains, the flow cache
    // state, the local network trie and the occupancy counters.
    #[test]
    #[ignore = "needs root"]
    fn root_embedded_collection_helper_maps() {
        use crate::kernel_hairpin_linux::{
            sync_kernel_hairpin_maps, TcHairpinAddrsV4, TcHairpinKeyV4, KERNEL_HAIRPIN_ADDRS_MAP_NAME_V4, KERNEL_HAIRPIN_MAP_NAME_V4,
        };
        use crate::kernel_local_nets_linux::{sync_kernel_local_net_map, KernelLocalNetKeyV4, KernelLocalNetPrefix};
        use crate::kernel_runtime_linux::lookup_kernel_collection_pieces;
        use crate::kernel_runtime_occupancy_linux::{sync_kernel_occupancy_map, KernelOccupancyValueV4};
        use crate::kernel_tc_flow_cache_linux::{configure_kernel_tc_flow_cache, TcFlowCacheStateV4, KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME};

        let Some(coll) = load_embedded_test_collection() else { return };
        let hints_map = &coll.maps[KERNEL_TC_IFINDEX_HINTS_MAP_NAME];
        let hint = |ifindex: u32| hints_map.lookup::<u32, u32>(&ifindex).unwrap();
        // A fresh map knows nothing; widening covers current and next rules
        // and both parent sets.
        assert_eq!(hint(3), 0);
        coll.maps[KERNEL_IF_PARENT_MAP_NAME].put(&9u32, &5u32).unwrap();
        let current = vec![v4(1, 3, 0xc000_0201, 443, 0)];
        let next = vec![v4(2, 4, 0, 0, KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT)];
        let mut written = KernelTCIfindexHintsWritten::default();
        widen_kernel_tc_ifindex_hints(&coll, &current, &next, &BTreeMap::from([(11, 4)]), &mut written).unwrap();
        assert_eq!(hint(3), KERNEL_TC_IFINDEX_HINT_KNOWN | KERNEL_TC_IFINDEX_HINT_RULE_EXACT | KERNEL_TC_IFINDEX_HINT_TRANSPARENT);
        assert_eq!(
            hint(4),
            KERNEL_TC_IFINDEX_HINT_KNOWN | KERNEL_TC_IFINDEX_HINT_RULE_ANY | KERNEL_TC_IFINDEX_HINT_FRONT | KERNEL_TC_IFINDEX_HINT_HAIRPIN
        );
        assert_eq!(hint(9), KERNEL_TC_IFINDEX_HINT_KNOWN | KERNEL_TC_IFINDEX_HINT_HAS_PARENT);
        assert_eq!(hint(11), KERNEL_TC_IFINDEX_HINT_KNOWN | KERNEL_TC_IFINDEX_HINT_HAS_PARENT);
        assert_eq!(hint(65535), KERNEL_TC_IFINDEX_HINT_KNOWN);
        narrow_kernel_tc_ifindex_hints(&coll, &next, &mut written).unwrap();
        assert_eq!(hint(3), KERNEL_TC_IFINDEX_HINT_KNOWN);
        assert_eq!(hint(11), KERNEL_TC_IFINDEX_HINT_KNOWN, "the parent map does not hold 11");
        assert_eq!(hint(9), KERNEL_TC_IFINDEX_HINT_KNOWN | KERNEL_TC_IFINDEX_HINT_HAS_PARENT);
        // Later syncs of the same map write only the entries whose hints
        // change: one cleared behind the runtime's back stays cleared...
        hints_map.put(&20u32, &0u32).unwrap();
        narrow_kernel_tc_ifindex_hints(&coll, &[], &mut written).unwrap();
        assert_eq!(hint(4), KERNEL_TC_IFINDEX_HINT_KNOWN, "the rule on 4 is gone");
        assert_eq!(hint(9), KERNEL_TC_IFINDEX_HINT_KNOWN | KERNEL_TC_IFINDEX_HINT_HAS_PARENT);
        assert_eq!(hint(20), 0, "an unchanged entry is not written again");
        // ...until there is no record of the map (a failed write, a new
        // map): then all of it again.
        narrow_kernel_tc_ifindex_hints(&coll, &[], &mut KernelTCIfindexHintsWritten::default()).unwrap();
        assert_eq!(hint(20), KERNEL_TC_IFINDEX_HINT_KNOWN);

        // Hairpin: entries first, address list, stale entries after.
        let key = |addr: u32| TcHairpinKeyV4 { dst_addr: addr, dst_port: 443, proto: 6, pad: 0 };
        let value = TcRuleValueV4 { rule_id: 7, ..Default::default() };
        sync_kernel_hairpin_maps(Some(&coll), &BTreeMap::from([(key(1), value), (key(2), value)])).unwrap();
        sync_kernel_hairpin_maps(Some(&coll), &BTreeMap::from([(key(2), value)])).unwrap();
        let hairpin = &coll.maps[KERNEL_HAIRPIN_MAP_NAME_V4];
        assert!(hairpin.lookup::<TcHairpinKeyV4, TcRuleValueV4>(&key(1)).unwrap_err().is_key_not_exist());
        assert_eq!(hairpin.lookup::<TcHairpinKeyV4, TcRuleValueV4>(&key(2)).unwrap().rule_id, 7);
        let addrs: TcHairpinAddrsV4 = coll.maps[KERNEL_HAIRPIN_ADDRS_MAP_NAME_V4].lookup(&0u32).unwrap();
        assert_eq!((addrs.count, addrs.addrs[0]), (1, 2));

        // The chains this group's files install.
        let pieces = lookup_kernel_collection_pieces(Some(&coll)).unwrap();
        crate::kernel_tc_icmp_error_linux::configure_kernel_tc_icmp_error_chain(&pieces).unwrap();
        crate::kernel_tc_fragment_linux::configure_kernel_tc_fragment_chain(&pieces).unwrap();
        crate::kernel_tc_egress_nat_new_linux::configure_kernel_tc_egress_nat_new_chain(&pieces).unwrap();
        for (map, slot, program) in [
            (pieces.icmp_error_chain_v4, 0u32, crate::kernel_tc_icmp_error_linux::KERNEL_ICMP_ERROR_FORWARD_PROGRAM_NAME),
            (pieces.icmp_error_chain_v4, 1, crate::kernel_tc_icmp_error_linux::KERNEL_ICMP_ERROR_REPLY_PROGRAM_NAME),
            (pieces.fragment_chain_v4, 0, crate::kernel_tc_fragment_linux::KERNEL_FRAGMENT_FORWARD_PROGRAM_NAME),
            (pieces.fragment_chain_v4, 1, crate::kernel_tc_fragment_linux::KERNEL_FRAGMENT_REPLY_PROGRAM_NAME),
            (pieces.egress_nat_new_chain_v4, 0, crate::kernel_tc_egress_nat_new_linux::KERNEL_FORWARD_EGRESS_NAT_NEW_PROGRAM_NAME),
        ] {
            let id: u32 = map.expect("chain map").lookup(&slot).unwrap();
            assert_eq!(id, coll.programs[program].id().unwrap(), "{program}");
        }

        // Flow cache state, local networks, occupancy.
        configure_kernel_tc_flow_cache(coll.maps.get(KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME), true, false).unwrap();
        let state: TcFlowCacheStateV4 = coll.maps[KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME].lookup(&0u32).unwrap();
        assert_eq!(state.enabled, 1);
        let nets = &coll.maps[crate::kernel_runtime_linux::KERNEL_LOCAL_NETS_MAP_NAME];
        sync_kernel_local_net_map(Some(nets), Some(&BTreeMap::from([(KernelLocalNetPrefix::parse("10.0.0.0/8").unwrap(), true)]))).unwrap();
        assert_eq!(nets.lookup::<KernelLocalNetKeyV4, u8>(&KernelLocalNetKeyV4 { prefix_len: 32, addr: [10, 1, 2, 3] }).unwrap(), 1);
        let occupancy = &coll.maps[crate::kernel_runtime_linux::KERNEL_OCCUPANCY_MAP_NAME];
        sync_kernel_occupancy_map(Some(occupancy), 5, 3, 128, 64).unwrap();
        let counts: KernelOccupancyValueV4 = occupancy.lookup(&0u32).unwrap();
        assert_eq!((counts.flow_entries, counts.nat_entries, counts.flow_capacity, counts.nat_capacity), (5, 3, 128, 64));
    }

    // TestBuildKernelTCIfindexHintsRejectsUnencodableRule.
    #[test]
    fn build_kernel_tc_ifindex_hints_rejects_unencodable_rule() {
        let bad = PreparedKernelRule {
            rule: Rule { id: 0, protocol: "tcp".into(), ..Default::default() },
            spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV6.into(), ..Default::default() },
            ..Default::default()
        };
        assert!(build_kernel_tc_ifindex_hints(&[bad], &BTreeMap::new()).is_err());
    }
}
