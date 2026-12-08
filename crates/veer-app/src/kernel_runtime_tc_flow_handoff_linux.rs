//! Port of internal/app/kernel_runtime_tc_flow_handoff_linux.go: the
//! transparent IPv4 flows a hot-restart predecessor keyed on a bridge
//! member port, aliased under the bridge (the key the successor uses) for
//! the duration of the handoff and folded into it afterwards.
//!
//! The aliases keep their own handles of the flow maps (Go kept the
//! collection's `*ebpf.Map` pointers), cloned once per map.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_ebpf::{Collection, Map, UpdateFlags};
use veer_sys::netlink;

use crate::ip_family::IP_FAMILY_IPV4;
use crate::kernel_dualstack_maps_linux::{kernel_prepared_rule_family, prepared_kernel_rule_flow_out_if_index};
use crate::kernel_runtime_linux::{
    KernelAttachment, PreparedKernelRule, TcFlowKeyV4, TcFlowValueV4, KERNEL_FLOWS_MAP_NAME, KERNEL_FLOW_FLAG_EGRESS_NAT,
    KERNEL_FLOW_FLAG_FRONT_ENTRY, KERNEL_FLOW_FLAG_FULL_NAT, KERNEL_REPLY_FILTER_HANDLE, KERNEL_REPLY_FILTER_PRIO,
    KERNEL_TC_FLOWS_OLD_MAP_NAME_V4,
};
use crate::kernel_runtime_tc_bridge_linux::resolve_tc_bridge_parent_mapping;

/// Go `tcHotRestartTransparentFlowPath`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TcHotRestartTransparentFlowPath {
    pub rule_id: u32,
    pub child_if_index: u32,
}

/// Go `tcHotRestartTransparentFlowAlias`.
#[derive(Debug, Clone)]
pub struct TcHotRestartTransparentFlowAlias {
    pub flows: Arc<Map>,
    pub map_name: String,
    pub source_key: TcFlowKeyV4,
    pub canonical_key: TcFlowKeyV4,
    pub canonical_created: bool,
}

/// Go `tcHotRestartTransparentFlowAliases`.
#[derive(Debug, Clone, Default)]
pub struct TcHotRestartTransparentFlowAliases {
    pub items: Vec<TcHotRestartTransparentFlowAlias>,
}

/// Go `tcHotRestartTransparentFlowParents`: for each transparent IPv4 rule
/// on a bridge, its member ports and the bridge.
pub fn tc_hot_restart_transparent_flow_parents(prepared: &[PreparedKernelRule]) -> BTreeMap<TcHotRestartTransparentFlowPath, u32> {
    let mut parents = BTreeMap::new();
    for item in prepared {
        if !item.rule.transparent || kernel_prepared_rule_family(item) != IP_FAMILY_IPV4 {
            continue;
        }
        let mut rule_id = item.value.rule_id;
        if rule_id == 0 && item.rule.id > 0 && item.rule.id <= u32::MAX as i64 {
            rule_id = item.rule.id as u32;
        }
        let parent_if_index = prepared_kernel_rule_flow_out_if_index(item);
        if rule_id == 0 || parent_if_index == 0 {
            continue;
        }
        for mapping in &item.reply_if_parents {
            if mapping.ifindex <= 0 || mapping.parent_if_index <= 0 || mapping.parent_if_index as u32 != parent_if_index {
                continue;
            }
            let child_if_index = mapping.ifindex as u32;
            if child_if_index == parent_if_index {
                continue;
            }
            parents.insert(TcHotRestartTransparentFlowPath { rule_id, child_if_index }, parent_if_index);
        }
    }
    parents
}

/// Go `addTCHotRestartPredecessorFlowParents`: the member ports the
/// predecessor's reply programs were attached to.
pub fn add_tc_hot_restart_predecessor_flow_parents(
    parents: &mut BTreeMap<TcHotRestartTransparentFlowPath, u32>,
    prepared: &[PreparedKernelRule],
    attachments: &[KernelAttachment],
) {
    if parents.is_empty() || attachments.is_empty() {
        return;
    }
    let mut rule_parents: BTreeMap<u32, u32> = BTreeMap::new();
    for item in prepared {
        if !item.rule.transparent || kernel_prepared_rule_family(item) != IP_FAMILY_IPV4 || item.value.rule_id == 0 {
            continue;
        }
        let parent_if_index = prepared_kernel_rule_flow_out_if_index(item);
        if parent_if_index != 0 {
            rule_parents.insert(item.value.rule_id, parent_if_index);
        }
    }
    for attachment in attachments {
        let Some(key) = attachment.key() else { continue };
        if key.priority != KERNEL_REPLY_FILTER_PRIO || key.handle != veer_ebpf::netlink::make_handle(0, KERNEL_REPLY_FILTER_HANDLE) {
            continue;
        }
        let Ok(link) = netlink::link_by_index(key.link_index as i32) else { continue };
        let Some(mapping) = resolve_tc_bridge_parent_mapping(&link) else { continue };
        for (&rule_id, &parent_if_index) in &rule_parents {
            if mapping.parent_if_index as u32 == parent_if_index {
                parents.insert(TcHotRestartTransparentFlowPath { rule_id, child_if_index: mapping.ifindex as u32 }, parent_if_index);
            }
        }
    }
}

/// Go `stageTCHotRestartTransparentFlowAliases`: the predecessor keeps
/// using member keys until the successor's hooks are attached, so both
/// forms are kept for the duration of the handoff.
pub fn stage_tc_hot_restart_transparent_flow_aliases(
    coll: &Collection,
    prepared: &[PreparedKernelRule],
    predecessor_attachments: &[KernelAttachment],
) -> Result<TcHotRestartTransparentFlowAliases> {
    let mut aliases = TcHotRestartTransparentFlowAliases::default();
    let mut parents = tc_hot_restart_transparent_flow_parents(prepared);
    add_tc_hot_restart_predecessor_flow_parents(&mut parents, prepared, predecessor_attachments);
    if parents.is_empty() {
        return Ok(aliases);
    }
    for name in [KERNEL_FLOWS_MAP_NAME, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4] {
        let Some(flows) = coll.maps.get(name) else { continue };
        let candidates = match collect_tc_hot_restart_transparent_flow_aliases(name, flows, &parents) {
            Ok(candidates) => candidates,
            Err(err) => {
                let _ = aliases.rollback();
                return Err(err);
            }
        };
        if candidates.is_empty() {
            continue;
        }
        let handle = match flows.try_clone() {
            Ok(handle) => Arc::new(handle),
            Err(err) => {
                let _ = aliases.rollback();
                return Err(anyhow::Error::from(err).context(format!("stage legacy transparent flow alias in {name}")));
            }
        };
        for mut candidate in candidates {
            match flows.lookup::<TcFlowKeyV4, TcFlowValueV4>(&candidate.canonical_key) {
                Ok(_) => {}
                Err(err) if err.is_key_not_exist() => {
                    if let Err(err) = flows.update(&candidate.canonical_key, &candidate.source_value, UpdateFlags::NO_EXIST) {
                        let _ = aliases.rollback();
                        return Err(anyhow::Error::from(err).context(format!("stage legacy transparent flow alias in {name}")));
                    }
                    candidate.canonical_created = true;
                }
                Err(err) => {
                    let _ = aliases.rollback();
                    return Err(anyhow::Error::from(err).context(format!("lookup canonical transparent flow key in {name}")));
                }
            }
            aliases.items.push(TcHotRestartTransparentFlowAlias {
                flows: handle.clone(),
                map_name: name.to_string(),
                source_key: candidate.source_key,
                canonical_key: candidate.canonical_key,
                canonical_created: candidate.canonical_created,
            });
        }
    }
    Ok(aliases)
}

/// Go `tcHotRestartTransparentFlowAliasCandidate`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcHotRestartTransparentFlowAliasCandidate {
    pub source_key: TcFlowKeyV4,
    pub canonical_key: TcFlowKeyV4,
    pub source_value: TcFlowValueV4,
    pub canonical_created: bool,
}

/// Go `collectTCHotRestartTransparentFlowAliases`: the transparent flows
/// keyed on a member port of their rule's bridge.
pub fn collect_tc_hot_restart_transparent_flow_aliases(
    map_name: &str,
    flows: &Map,
    parents: &BTreeMap<TcHotRestartTransparentFlowPath, u32>,
) -> Result<Vec<TcHotRestartTransparentFlowAliasCandidate>> {
    let mut candidates = Vec::new();
    if parents.is_empty() {
        return Ok(candidates);
    }
    let mut iter = flows.iterate();
    while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
        if value.rule_id == 0 || value.flags & (KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY | KERNEL_FLOW_FLAG_EGRESS_NAT) != 0 {
            continue;
        }
        let path = TcHotRestartTransparentFlowPath { rule_id: value.rule_id, child_if_index: key.if_index };
        let Some(&parent_if_index) = parents.get(&path) else { continue };
        if parent_if_index == 0 || parent_if_index == key.if_index {
            continue;
        }
        let canonical_key = TcFlowKeyV4 { if_index: parent_if_index, ..key };
        candidates.push(TcHotRestartTransparentFlowAliasCandidate { source_key: key, canonical_key, source_value: value, canonical_created: false });
    }
    if let Some(err) = iter.into_err() {
        return Err(anyhow::Error::from(err).context(format!("iterate {map_name} for legacy transparent flow aliases")));
    }
    Ok(candidates)
}

/// Go `mergeTCHotRestartTransparentFlowValues`: one session seen through
/// both keys keeps the newest state of each.
pub fn merge_tc_hot_restart_transparent_flow_values(canonical: &TcFlowValueV4, source: &TcFlowValueV4) -> TcFlowValueV4 {
    if canonical.session_id != source.session_id {
        return if source.last_seen_ns > canonical.last_seen_ns { *source } else { *canonical };
    }
    let mut merged = *canonical;
    merged.flags |= source.flags;
    merged.last_seen_ns = merged.last_seen_ns.max(source.last_seen_ns);
    merged.front_close_seen_ns = merged.front_close_seen_ns.max(source.front_close_seen_ns);
    merged
}

fn join(errs: Vec<anyhow::Error>) -> Option<anyhow::Error> {
    if errs.is_empty() {
        return None;
    }
    Some(anyhow!("{}", errs.iter().map(|err| format!("{err:#}")).collect::<Vec<_>>().join("\n")))
}

impl TcHotRestartTransparentFlowAliases {
    /// Go `finalize`: folds each member key into its bridge key once the
    /// successor runs. Returns the aliases finalized and the joined errors.
    pub fn finalize(&mut self) -> (i64, Option<anyhow::Error>) {
        let mut finalized = 0;
        let mut errs = Vec::new();
        for item in std::mem::take(&mut self.items) {
            let flows = &item.flows;
            let name = &item.map_name;
            let source: TcFlowValueV4 = match flows.lookup(&item.source_key) {
                Ok(source) => source,
                Err(err) if err.is_key_not_exist() => {
                    if item.canonical_created {
                        match flows.delete(&item.canonical_key) {
                            Ok(()) => {}
                            Err(err) if err.is_key_not_exist() => {}
                            Err(err) => {
                                errs.push(anyhow::Error::from(err).context(format!("delete staged alias for closed transparent flow in {name}")));
                                continue;
                            }
                        }
                        finalized += 1;
                    }
                    continue;
                }
                Err(err) => {
                    errs.push(anyhow::Error::from(err).context(format!("lookup legacy transparent flow key in {name}")));
                    continue;
                }
            };
            let delete_source = |context: &str| -> Result<()> {
                match flows.delete(&item.source_key) {
                    Ok(()) => Ok(()),
                    Err(err) if err.is_key_not_exist() => Ok(()),
                    Err(err) => Err(anyhow::Error::from(err).context(format!("{context} in {name}"))),
                }
            };
            let canonical: TcFlowValueV4 = match flows.lookup(&item.canonical_key) {
                Ok(canonical) => canonical,
                Err(err) if err.is_key_not_exist() => {
                    match delete_source("delete closed legacy transparent flow key") {
                        Ok(()) => finalized += 1,
                        Err(err) => errs.push(err),
                    }
                    continue;
                }
                Err(err) => {
                    errs.push(anyhow::Error::from(err).context(format!("lookup staged transparent flow key in {name}")));
                    continue;
                }
            };
            let merged = merge_tc_hot_restart_transparent_flow_values(&canonical, &source);
            match flows.update(&item.canonical_key, &merged, UpdateFlags::EXIST) {
                Ok(()) => {}
                Err(err) if err.is_key_not_exist() => {
                    match delete_source("delete closed legacy transparent flow key") {
                        Ok(()) => finalized += 1,
                        Err(err) => errs.push(err),
                    }
                    continue;
                }
                Err(err) => {
                    errs.push(anyhow::Error::from(err).context(format!("merge legacy transparent flow alias in {name}")));
                    continue;
                }
            }
            match delete_source("delete legacy transparent flow key") {
                Ok(()) => finalized += 1,
                Err(err) => errs.push(err),
            }
        }
        (finalized, join(errs))
    }

    /// Go `rollback`: deletes the bridge keys staging created.
    pub fn rollback(&mut self) -> Result<()> {
        let mut errs = Vec::new();
        for item in std::mem::take(&mut self.items).iter().rev() {
            if !item.canonical_created {
                continue;
            }
            match item.flows.delete(&item.canonical_key) {
                Ok(()) => {}
                Err(err) if err.is_key_not_exist() => {}
                Err(err) => errs.push(anyhow::Error::from(err).context(format!("rollback transparent flow alias in {}", item.map_name))),
            }
        }
        match join(errs) {
            None => Ok(()),
            Some(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    //! kernel_runtime_tc_flow_handoff_linux_test.go.
    use super::*;
    use crate::kernel_prepared_rule::KernelPreparedRuleSpec;
    use crate::kernel_runtime_linux::{
        KernelIfParentMapping, TcRuleValueV4, KERNEL_FLOW_FLAG_FRONT_CLOSING, KERNEL_FLOW_FLAG_REPLY_CLOSING, KERNEL_FLOW_FLAG_REPLY_SEEN,
    };
    use crate::model::Rule;

    fn transparent(id: i64, parents: &[(i64, i64)], transparent: bool) -> PreparedKernelRule {
        PreparedKernelRule {
            rule: Rule { id, transparent, ..Default::default() },
            out_if_index: 3,
            reply_if_parents: parents.iter().map(|&(ifindex, parent_if_index)| KernelIfParentMapping { ifindex, parent_if_index }).collect(),
            spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV4.into(), ..Default::default() },
            value: TcRuleValueV4 { rule_id: id as u32, out_if_index: 3, ..Default::default() },
            ..Default::default()
        }
    }

    // TestTCHotRestartTransparentFlowParents.
    #[test]
    fn tc_hot_restart_transparent_flow_parents_follow_go() {
        let prepared = vec![transparent(44, &[(55, 3), (66, 3)], true), transparent(45, &[(77, 3)], false)];
        let parents = tc_hot_restart_transparent_flow_parents(&prepared);
        assert_eq!(
            parents,
            BTreeMap::from([
                (TcHotRestartTransparentFlowPath { rule_id: 44, child_if_index: 55 }, 3),
                (TcHotRestartTransparentFlowPath { rule_id: 44, child_if_index: 66 }, 3),
            ])
        );
    }

    // TestMergeTCHotRestartTransparentFlowValues.
    #[test]
    fn merge_tc_hot_restart_transparent_flow_values_follow_go() {
        let canonical =
            TcFlowValueV4 { rule_id: 44, flags: KERNEL_FLOW_FLAG_FRONT_CLOSING, last_seen_ns: 100, front_close_seen_ns: 90, session_id: 9001, ..Default::default() };
        let source = TcFlowValueV4 {
            flags: KERNEL_FLOW_FLAG_REPLY_SEEN | KERNEL_FLOW_FLAG_REPLY_CLOSING,
            last_seen_ns: 120,
            front_close_seen_ns: 80,
            ..canonical
        };
        let merged = merge_tc_hot_restart_transparent_flow_values(&canonical, &source);
        let want_flags = KERNEL_FLOW_FLAG_FRONT_CLOSING | KERNEL_FLOW_FLAG_REPLY_SEEN | KERNEL_FLOW_FLAG_REPLY_CLOSING;
        assert_eq!((merged.flags, merged.last_seen_ns, merged.front_close_seen_ns, merged.session_id), (want_flags, 120, 90, 9001));
        let other = TcFlowValueV4 { session_id: 1, last_seen_ns: 50, ..canonical };
        assert_eq!(merge_tc_hot_restart_transparent_flow_values(&canonical, &other), canonical);
    }

    fn flows_collection() -> Collection {
        let _ = veer_ebpf::features::remove_memlock();
        let flows = Map::new(&veer_ebpf::MapSpec {
            name: "tc_flow_alias_test".into(),
            map_type: veer_ebpf::MapType::HASH,
            key_size: std::mem::size_of::<TcFlowKeyV4>() as u32,
            value_size: std::mem::size_of::<TcFlowValueV4>() as u32,
            max_entries: 16,
            flags: 0,
            pinning: veer_ebpf::PinType::NONE,
            contents: None,
            section: veer_ebpf::spec::MapSection::Maps,
        })
        .unwrap();
        let mut coll = Collection::default();
        coll.maps.insert(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4.into(), flows);
        coll
    }

    const SOURCE_KEY: TcFlowKeyV4 = TcFlowKeyV4 { if_index: 55, src_addr: 2, dst_addr: 3, src_port: 22, dst_port: 40000, proto: 6, pad: [0; 3] };

    // TestStageTCHotRestartTransparentFlowAliasesCanonicalizesLegacyMemberKey.
    #[test]
    #[ignore = "needs root"]
    fn root_stage_tc_hot_restart_transparent_flow_aliases_canonicalizes_legacy_member_key() {
        let coll = flows_collection();
        let flows = &coll.maps[KERNEL_TC_FLOWS_OLD_MAP_NAME_V4];
        let mut source_value = TcFlowValueV4 { rule_id: 44, flags: KERNEL_FLOW_FLAG_REPLY_SEEN, last_seen_ns: 100, session_id: 9001, ..Default::default() };
        flows.put(&SOURCE_KEY, &source_value).unwrap();
        let prepared = vec![transparent(44, &[(55, 3)], true)];
        let mut aliases = stage_tc_hot_restart_transparent_flow_aliases(&coll, &prepared, &[]).unwrap();
        assert_eq!(aliases.items.len(), 1);
        let canonical_key = TcFlowKeyV4 { if_index: 3, ..SOURCE_KEY };
        let mut canonical: TcFlowValueV4 = flows.lookup(&canonical_key).unwrap();
        assert_eq!(canonical.session_id, source_value.session_id);

        source_value.flags |= KERNEL_FLOW_FLAG_REPLY_CLOSING;
        source_value.last_seen_ns = 120;
        flows.put(&SOURCE_KEY, &source_value).unwrap();
        canonical.flags |= KERNEL_FLOW_FLAG_FRONT_CLOSING;
        canonical.front_close_seen_ns = 110;
        flows.put(&canonical_key, &canonical).unwrap();

        let (finalized, err) = aliases.finalize();
        assert!(err.is_none(), "{err:?}");
        assert_eq!(finalized, 1);
        assert!(flows.lookup::<TcFlowKeyV4, TcFlowValueV4>(&SOURCE_KEY).unwrap_err().is_key_not_exist());
        let canonical: TcFlowValueV4 = flows.lookup(&canonical_key).unwrap();
        let want_flags = KERNEL_FLOW_FLAG_REPLY_SEEN | KERNEL_FLOW_FLAG_REPLY_CLOSING | KERNEL_FLOW_FLAG_FRONT_CLOSING;
        assert_eq!((canonical.flags, canonical.last_seen_ns, canonical.front_close_seen_ns), (want_flags, 120, 110));
    }

    // TestFinalizeTCHotRestartTransparentFlowAliasesDoesNotReviveClosedSource.
    #[test]
    #[ignore = "needs root"]
    fn root_finalize_tc_hot_restart_transparent_flow_aliases_does_not_revive_closed_source() {
        let coll = flows_collection();
        let flows = &coll.maps[KERNEL_TC_FLOWS_OLD_MAP_NAME_V4];
        flows.put(&SOURCE_KEY, &TcFlowValueV4 { rule_id: 44, last_seen_ns: 100, session_id: 9001, ..Default::default() }).unwrap();
        let prepared = vec![transparent(44, &[(55, 3)], true)];
        let mut aliases = stage_tc_hot_restart_transparent_flow_aliases(&coll, &prepared, &[]).unwrap();
        flows.delete(&SOURCE_KEY).unwrap();
        let (finalized, err) = aliases.finalize();
        assert!(err.is_none(), "{err:?}");
        assert_eq!(finalized, 1);
        let canonical_key = TcFlowKeyV4 { if_index: 3, ..SOURCE_KEY };
        assert!(flows.lookup::<TcFlowKeyV4, TcFlowValueV4>(&canonical_key).unwrap_err().is_key_not_exist());
    }

    #[test]
    #[ignore = "needs root"]
    fn root_rollback_removes_only_staged_aliases() {
        let coll = flows_collection();
        let flows = &coll.maps[KERNEL_TC_FLOWS_OLD_MAP_NAME_V4];
        flows.put(&SOURCE_KEY, &TcFlowValueV4 { rule_id: 44, session_id: 1, ..Default::default() }).unwrap();
        let mut aliases = stage_tc_hot_restart_transparent_flow_aliases(&coll, &[transparent(44, &[(55, 3)], true)], &[]).unwrap();
        aliases.rollback().unwrap();
        assert!(aliases.items.is_empty());
        assert!(flows.lookup::<TcFlowKeyV4, TcFlowValueV4>(&TcFlowKeyV4 { if_index: 3, ..SOURCE_KEY }).unwrap_err().is_key_not_exist());
        assert!(flows.lookup::<TcFlowKeyV4, TcFlowValueV4>(&SOURCE_KEY).is_ok());
    }
}
