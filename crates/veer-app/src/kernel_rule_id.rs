//! Port of internal/app/kernel_rule_id.go: stable kernel rule IDs for the
//! kernel candidates of rules, ranges, egress NATs and plugin forwards.
//!
//! The IDs are stored in every flow entry and handed across hot restarts,
//! so the allocation (FNV-64a of the identity, linear probing) follows Go
//! bit for bit.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, Result};
use veer_gocompat::hash;

use crate::kernel_runtime::KernelRuleRuntime;
use crate::kernel_runtime_log::{kernel_rule_log_kind, kernel_rule_log_owner_id};
use crate::model::Rule;
use crate::procmgr::WORKER_KIND_RULE;

pub use pending::*;

/// Go `kernelCandidateIdentity`.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelCandidateIdentity {
    pub kind: String,
    pub owner_id: i64,
    pub owner_key: String,
    pub in_interface: String,
    pub in_ip: String,
    pub in_port: i64,
    pub out_interface: String,
    pub out_ip: String,
    pub out_source_ip: String,
    pub out_port: i64,
    pub protocol: String,
    pub transparent: bool,
    pub kernel_mode: String,
    pub kernel_nat_type: String,
    pub kernel_redirect_mode: String,
}

/// Go `validKernelDataplaneRuleID`.
pub fn valid_kernel_dataplane_rule_id(id: i64) -> bool {
    id > 0 && id <= u32::MAX as i64
}

/// The first kernel rule ID of the egress targets (dataplane.egress_targets.v1):
/// a target's rule ID is this with its egress_id in the low 16 bits.
pub const KERNEL_EGRESS_TARGET_RULE_ID_BASE: u32 = 0xffff_0000;

/// Whether a kernel rule ID belongs to the egress targets' range, which no
/// rule, range or Egress NAT entry is given.
pub fn kernel_rule_id_reserved_for_egress_targets(id: i64) -> bool {
    id >= KERNEL_EGRESS_TARGET_RULE_ID_BASE as i64 && id <= u32::MAX as i64
}

/// A kernel rule ID a candidate may hold.
fn assignable_kernel_rule_id(id: i64) -> bool {
    valid_kernel_dataplane_rule_id(id) && !kernel_rule_id_reserved_for_egress_targets(id)
}

/// Go `kernelRuleStableOwnerMatches`.
pub fn kernel_rule_stable_owner_matches(a: &Rule, b: &Rule) -> bool {
    let left = a.kernel_owner_key.trim();
    let right = b.kernel_owner_key.trim();
    if !left.is_empty() || !right.is_empty() {
        return !left.is_empty() && left == right;
    }
    kernel_rule_log_owner_id(a) == kernel_rule_log_owner_id(b)
}

/// Go `kernelCandidateIdentityFor`.
pub fn kernel_candidate_identity_for(item: &KernelCandidateRule) -> KernelCandidateIdentity {
    let owner_key = item.rule.kernel_owner_key.trim().to_string();
    let owner_id = if owner_key.is_empty() { item.owner.id } else { 0 };
    let rule = &item.rule;
    KernelCandidateIdentity {
        kind: item.owner.kind.clone(),
        owner_id,
        owner_key,
        in_interface: rule.in_interface.clone(),
        in_ip: rule.in_ip.clone(),
        in_port: rule.in_port,
        out_interface: rule.out_interface.clone(),
        out_ip: rule.out_ip.clone(),
        out_source_ip: rule.out_source_ip.clone(),
        out_port: rule.out_port,
        protocol: rule.protocol.clone(),
        transparent: rule.transparent,
        kernel_mode: rule.kernel_mode.clone(),
        kernel_nat_type: rule.kernel_nat_type.clone(),
        kernel_redirect_mode: rule.kernel_redirect_mode.clone(),
    }
}

/// Go `kernelCandidateIdentityForRule`.
pub fn kernel_candidate_identity_for_rule(rule: &Rule) -> KernelCandidateIdentity {
    kernel_candidate_identity_for(&KernelCandidateRule {
        owner: KernelCandidateOwner { kind: kernel_rule_log_kind(rule), id: kernel_rule_log_owner_id(rule) },
        rule: rule.clone(),
    })
}

/// Go `snapshotKernelCandidateRules`.
pub fn snapshot_kernel_candidate_rules(runtime: Option<&dyn KernelRuleRuntime>) -> Vec<Rule> {
    runtime.and_then(|rt| rt.as_rule_id_snapshot()).map(|snapshotter| snapshotter.snapshot_kernel_candidate_rules()).unwrap_or_default()
}

/// Go `stabilizeKernelCandidateRuleIDs`: gives every candidate a kernel
/// rule ID: the previous ID of an identical candidate, the owner's ID for
/// a primary rule candidate when free, the legacy ID when there is no
/// previous set, else a hash of the identity.
pub fn stabilize_kernel_candidate_rule_ids(candidates: &mut [KernelCandidateRule], previous: &[Rule]) -> Result<()> {
    if candidates.is_empty() {
        return Ok(());
    }
    let identities: Vec<KernelCandidateIdentity> = candidates.iter().map(kernel_candidate_identity_for).collect();
    let mut desired_by_identity: BTreeMap<&KernelCandidateIdentity, Vec<usize>> = BTreeMap::new();
    for (idx, identity) in identities.iter().enumerate() {
        desired_by_identity.entry(identity).or_default().push(idx);
    }

    let mut reserved: BTreeSet<u32> = BTreeSet::new();
    let mut previous_by_id: BTreeMap<u32, KernelCandidateIdentity> = BTreeMap::new();
    for rule in previous {
        if !assignable_kernel_rule_id(rule.id) {
            continue;
        }
        let id = rule.id as u32;
        reserved.insert(id);
        previous_by_id.entry(id).or_insert_with(|| kernel_candidate_identity_for_rule(rule));
    }
    // BTreeMap keys come sorted, as Go sorted previousIDs.
    let mut assigned = vec![false; candidates.len()];
    for (id, identity) in &previous_by_id {
        if let Some(indexes) = desired_by_identity.get(identity) {
            if let Some(&idx) = indexes.iter().find(|&&idx| !assigned[idx]) {
                candidates[idx].rule.id = *id as i64;
                assigned[idx] = true;
            }
        }
    }

    let mut primary: Vec<usize> = (0..candidates.len())
        .filter(|&idx| {
            let candidate = &candidates[idx];
            !assigned[idx]
                && candidate.owner.kind == WORKER_KIND_RULE
                && candidate.rule.kernel_owner_key.trim().is_empty()
                && candidate.rule.id == candidate.owner.id
                && assignable_kernel_rule_id(candidate.owner.id)
        })
        .collect();
    primary.sort_by_key(|&idx| candidates[idx].owner.id);
    for idx in primary {
        let id = candidates[idx].owner.id as u32;
        if !reserved.insert(id) {
            continue;
        }
        candidates[idx].rule.id = id as i64;
        assigned[idx] = true;
    }

    if previous_by_id.is_empty() {
        for (idx, candidate) in candidates.iter().enumerate() {
            if assigned[idx] || !assignable_kernel_rule_id(candidate.rule.id) {
                continue;
            }
            if reserved.insert(candidate.rule.id as u32) {
                assigned[idx] = true;
            }
        }
    }

    let mut remaining: Vec<usize> = (0..candidates.len()).filter(|&idx| !assigned[idx]).collect();
    remaining.sort_by(|&a, &b| kernel_candidate_identity_sort_key(&identities[a]).cmp(&kernel_candidate_identity_sort_key(&identities[b])));
    for idx in remaining {
        let id = allocate_stable_kernel_candidate_rule_id(&identities[idx], &reserved)?;
        reserved.insert(id);
        candidates[idx].rule.id = id as i64;
    }
    Ok(())
}

/// Go `compareKernelCandidateIdentity`.
pub fn compare_kernel_candidate_identity(a: &KernelCandidateIdentity, b: &KernelCandidateIdentity) -> std::cmp::Ordering {
    kernel_candidate_identity_sort_key(a).cmp(&kernel_candidate_identity_sort_key(b))
}

/// Go `kernelCandidateIdentitySortKey`: the 15 identity fields joined by
/// NUL (Go's `%s`, `%d` and `%t`).
pub fn kernel_candidate_identity_sort_key(identity: &KernelCandidateIdentity) -> String {
    format!(
        "{}\x00{}\x00{}\x00{}\x00{}\x00{}\x00{}\x00{}\x00{}\x00{}\x00{}\x00{}\x00{}\x00{}\x00{}",
        identity.kind,
        identity.owner_id,
        identity.owner_key,
        identity.in_interface,
        identity.in_ip,
        identity.in_port,
        identity.out_interface,
        identity.out_ip,
        identity.out_source_ip,
        identity.out_port,
        identity.protocol,
        identity.transparent,
        identity.kernel_mode,
        identity.kernel_nat_type,
        identity.kernel_redirect_mode,
    )
}

/// Go `allocateStableKernelCandidateRuleID`: FNV-64a of the sort key,
/// truncated to u32 (0 becomes 1), probing with step `(hash >> 32) | 1`.
pub fn allocate_stable_kernel_candidate_rule_id(identity: &KernelCandidateIdentity, occupied: &BTreeSet<u32>) -> Result<u32> {
    let sum = hash::fnv64a(kernel_candidate_identity_sort_key(identity).as_bytes());
    let mut id = sum as u32;
    if id == 0 {
        id = 1;
    }
    let step = ((sum >> 32) as u32) | 1;
    for _ in 0..u32::MAX as u64 {
        if !occupied.contains(&id) && id < KERNEL_EGRESS_TARGET_RULE_ID_BASE {
            return Ok(id);
        }
        id = id.wrapping_add(step);
        if id == 0 {
            id = id.wrapping_add(step);
        }
    }
    Err(anyhow!("kernel dataplane rule id space exhausted"))
}

/// Items of other groups' files this module uses.
pub mod pending {
    pub use crate::procmgr::KernelCandidateOwner;

    /// procmgr.go `kernelCandidateRule` (procmgr_kernel_plan.rs).
    pub use crate::procmgr_kernel_plan::KernelCandidateRule;
}

/// The case generator of tests/gocompat/kernel_helpers_fixture_test.go.txt
/// (Go `riirLCG`), shared by the differential tests of this group.
#[cfg(test)]
pub(crate) mod fixture_lcg {
    pub struct Lcg(pub u64);

    impl Lcg {
        pub fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            self.0 >> 11
        }

        pub fn pick(&mut self, n: u64) -> u64 {
            self.next() % n
        }

        pub fn bytes16(&mut self) -> [u8; 16] {
            let mut out = [0u8; 16];
            for b in &mut out {
                *b = self.next() as u8;
            }
            out
        }
    }

    /// The Go fixture's results, one JSON line per case.
    pub const RESULTS: &str = include_str!("../tests/fixtures/kernel_helpers/results.jsonl");
}

#[cfg(test)]
mod tests {
    //! kernel_rule_id_test.go (TestBuildEgressNATCandidates... needs group
    //! 3b-7's egress NAT candidates and moves with them), and the rule-id
    //! cases of the Go differential fixture.
    use super::fixture_lcg::{Lcg, RESULTS};

    /// Go `riirCandidateRule`, drawing in the same order.
    fn fixture_candidate(g: &mut Lcg) -> KernelCandidateRule {
        let kinds = [WORKER_KIND_RULE, crate::procmgr::WORKER_KIND_RANGE, "egress_nat"];
        let ifaces = ["vmbr0", "vmbr1", "tap100i0", "eno1"];
        let protos = ["tcp", "udp"];
        let modes = ["", "egress_nat"];
        let kind = kinds[g.pick(3) as usize];
        let owner = KernelCandidateOwner { kind: kind.into(), id: g.pick(8) as i64 - 1 };
        let mut rule = Rule {
            in_ip: "0.0.0.0".into(),
            out_ip: "192.0.2.10".into(),
            out_port: 22,
            ..Default::default()
        };
        rule.id = g.pick(12) as i64;
        rule.in_interface = ifaces[g.pick(4) as usize].into();
        rule.in_port = g.pick(4) as i64 * 1000;
        rule.out_interface = ifaces[g.pick(4) as usize].into();
        rule.protocol = protos[g.pick(2) as usize].into();
        rule.transparent = g.pick(4) == 0;
        rule.kernel_mode = modes[g.pick(2) as usize].into();
        if g.pick(6) == 0 {
            rule.kernel_owner_key = format!("plugin_forward_rule:p\x00k{}", g.pick(2));
        }
        if g.pick(3) == 0 && owner.kind == WORKER_KIND_RULE && owner.id > 0 {
            rule.id = owner.id;
        }
        rule.kernel_log_kind = owner.kind.clone();
        rule.kernel_log_owner_id = owner.id;
        KernelCandidateRule { owner, rule }
    }

    /// Advances the generator past the revision cases (they are checked in
    /// kernel_dualstack_maps_linux.rs; the draws must match Go's).
    fn skip_revision_cases(g: &mut Lcg) {
        for _ in 0..200 {
            g.pick(64);
            g.next();
            g.next();
            g.pick(3);
            g.next();
            g.next();
            g.next();
            g.pick(1000);
            g.next();
        }
        for _ in 0..100 {
            g.pick(64);
            g.bytes16();
            g.next();
            g.pick(18);
            g.bytes16();
            g.next();
            g.next();
            g.pick(1000);
            g.bytes16();
        }
    }

    // Differential test against Go's stabilizeKernelCandidateRuleIDs.
    #[test]
    fn stable_rule_ids_match_the_go_fixture() {
        let mut g = Lcg(0x5eed);
        skip_revision_cases(&mut g);
        let mut lines = Vec::new();
        for i in 0..80 {
            let previous: Vec<Rule> = (0..g.pick(5)).map(|_| fixture_candidate(&mut g).rule).collect();
            let count = g.pick(6) + 1;
            let mut candidates: Vec<KernelCandidateRule> = (0..count).map(|_| fixture_candidate(&mut g)).collect();
            let error = match stabilize_kernel_candidate_rule_ids(&mut candidates, &previous) {
                Ok(()) => String::new(),
                Err(err) => format!("{err:#}"),
            };
            let ids: Vec<String> = candidates.iter().map(|c| c.rule.id.to_string()).collect();
            lines.push(format!("{{\"kind\":\"rule_ids\",\"case\":{i},\"ids\":[{}],\"error\":{}}}", ids.join(","), veer_gocompat::fmt::quote(&error)));
        }
        let want: Vec<&str> = RESULTS.lines().filter(|line| line.contains("\"kind\":\"rule_ids\"")).collect();
        assert_eq!(lines.len(), want.len());
        for (got, want) in lines.iter().zip(want) {
            assert_eq!(got, want);
        }
    }
    use super::*;
    use crate::procmgr::WORKER_KIND_RANGE;

    const WORKER_KIND_EGRESS_NAT: &str = "egress_nat";
    const KERNEL_MODE_EGRESS_NAT: &str = "egress_nat";

    /// Go `kernelRuleIDTestCandidate` (with `annotateKernelCandidateRule`).
    fn candidate(kind: &str, owner_id: i64, rule_id: i64, in_interface: &str, in_port: i64, protocol: &str) -> KernelCandidateRule {
        let rule = Rule {
            id: rule_id,
            in_interface: in_interface.into(),
            in_ip: "0.0.0.0".into(),
            in_port,
            out_interface: "vmbr0".into(),
            out_ip: "192.0.2.10".into(),
            out_port: 22,
            protocol: protocol.into(),
            enabled: true,
            kernel_log_kind: kind.into(),
            kernel_log_owner_id: owner_id,
            ..Default::default()
        };
        KernelCandidateRule { owner: KernelCandidateOwner { kind: kind.into(), id: owner_id }, rule }
    }

    // TestStabilizeKernelCandidateRuleIDsPreservesTCPUDPVariantWhenHighRuleIsAdded.
    #[test]
    fn preserves_tcp_udp_variant_when_high_rule_is_added() {
        let previous = vec![candidate(WORKER_KIND_RULE, 10, 10, "vmbr1", 20022, "tcp").rule, candidate(WORKER_KIND_RULE, 10, 11, "vmbr1", 20022, "udp").rule];
        let mut desired = vec![
            candidate(WORKER_KIND_RULE, 5000, 5000, "vmbr2", 443, "tcp"),
            candidate(WORKER_KIND_RULE, 10, 10, "vmbr1", 20022, "tcp"),
            candidate(WORKER_KIND_RULE, 10, 5001, "vmbr1", 20022, "udp"),
        ];
        stabilize_kernel_candidate_rule_ids(&mut desired, &previous).unwrap();
        assert_eq!(desired[2].rule.id, 11);
        assert_eq!(desired[0].rule.id, 5000);
    }

    // TestStabilizeKernelCandidateRuleIDsPreservesRangePortsAcrossExpansionAndReorder.
    #[test]
    fn preserves_range_ports_across_expansion_and_reorder() {
        let previous = vec![candidate(WORKER_KIND_RANGE, 7, 40, "vmbr1", 30000, "tcp").rule, candidate(WORKER_KIND_RANGE, 7, 41, "vmbr1", 30001, "tcp").rule];
        let mut desired = vec![
            candidate(WORKER_KIND_RANGE, 7, 44, "vmbr1", 30002, "tcp"),
            candidate(WORKER_KIND_RANGE, 7, 43, "vmbr1", 30001, "tcp"),
            candidate(WORKER_KIND_RANGE, 7, 42, "vmbr1", 30000, "tcp"),
        ];
        stabilize_kernel_candidate_rule_ids(&mut desired, &previous).unwrap();
        assert_eq!(desired[1].rule.id, 41);
        assert_eq!(desired[2].rule.id, 40);
        assert!(desired[0].rule.id != 40 && desired[0].rule.id != 41);
    }

    // TestStabilizeKernelCandidateRuleIDsPreservesEgressNATWhenChildInterfaceIsAdded.
    #[test]
    fn preserves_egress_nat_when_child_interface_is_added() {
        let egress = |rule_id: i64, iface: &str| {
            let mut c = candidate(WORKER_KIND_EGRESS_NAT, -1, rule_id, iface, 0, "tcp");
            c.rule.kernel_mode = KERNEL_MODE_EGRESS_NAT.into();
            c
        };
        let previous = vec![egress(90, "tap100i0").rule];
        let mut desired = vec![egress(91, "tap101i0"), egress(92, "tap100i0")];
        stabilize_kernel_candidate_rule_ids(&mut desired, &previous).unwrap();
        assert_eq!(desired[1].rule.id, 90);
        assert_ne!(desired[0].rule.id, 90);
    }

    // TestStabilizeKernelCandidateRuleIDsMovesNewPrimaryRuleOnActiveSyntheticCollision.
    #[test]
    fn moves_new_primary_rule_on_active_synthetic_collision() {
        let previous_synthetic = candidate(WORKER_KIND_RANGE, 7, 50, "vmbr1", 31000, "tcp");
        let mut desired = vec![candidate(WORKER_KIND_RULE, 50, 50, "vmbr2", 443, "tcp"), candidate(WORKER_KIND_RANGE, 7, 51, "vmbr1", 31000, "tcp")];
        stabilize_kernel_candidate_rule_ids(&mut desired, &[previous_synthetic.rule]).unwrap();
        assert_eq!(desired[1].rule.id, 50);
        assert!(desired[0].rule.id != 50 && valid_kernel_dataplane_rule_id(desired[0].rule.id));
    }

    // TestStabilizeKernelCandidateRuleIDsUsesPluginOwnerKeyAcrossAPIRuleIDDrift.
    #[test]
    fn uses_plugin_owner_key_across_api_rule_id_drift() {
        // Go pluginForwardRuleOwnerKey("example", "record-a").
        let owner_key = "plugin_forward_rule:example\x00record-a";
        let mut previous = candidate(WORKER_KIND_RULE, 100, 600, "vmbr1", 8443, "tcp");
        previous.rule.kernel_owner_key = owner_key.into();
        let mut desired = candidate(WORKER_KIND_RULE, 200, 700, "vmbr1", 8443, "tcp");
        desired.rule.kernel_owner_key = owner_key.into();
        let mut desired = vec![desired];
        stabilize_kernel_candidate_rule_ids(&mut desired, &[previous.rule]).unwrap();
        assert_eq!(desired[0].rule.id, 600);
    }

    // TestStabilizeKernelCandidateRuleIDsPreservesLegacyAllocationWithoutSnapshot.
    #[test]
    fn preserves_legacy_allocation_without_snapshot() {
        let mut desired = vec![
            candidate(WORKER_KIND_RULE, 12, 12, "vmbr1", 443, "tcp"),
            candidate(WORKER_KIND_RULE, 12, 13, "vmbr1", 443, "udp"),
            candidate(WORKER_KIND_RANGE, 4, 14, "vmbr1", 10000, "tcp"),
        ];
        stabilize_kernel_candidate_rule_ids(&mut desired, &[]).unwrap();
        assert_eq!(desired.iter().map(|c| c.rule.id).collect::<Vec<_>>(), vec![12, 13, 14]);
    }

    /// The allocation is part of the hot-restart contract: these IDs come
    /// from the Go code (fnv64a of the sort key, truncated, probing).
    #[test]
    fn allocation_follows_go_bit_for_bit() {
        let identity = kernel_candidate_identity_for(&candidate(WORKER_KIND_RANGE, 7, 0, "vmbr1", 30002, "tcp"));
        assert_eq!(
            kernel_candidate_identity_sort_key(&identity),
            "range\x007\x00\x00vmbr1\x000.0.0.0\x0030002\x00vmbr0\x00192.0.2.10\x00\x0022\x00tcp\x00false\x00\x00\x00"
        );
        let sum = hash::fnv64a(kernel_candidate_identity_sort_key(&identity).as_bytes());
        let first = allocate_stable_kernel_candidate_rule_id(&identity, &BTreeSet::new()).unwrap();
        assert_eq!(first, if sum as u32 == 0 { 1 } else { sum as u32 });
        let second = allocate_stable_kernel_candidate_rule_id(&identity, &BTreeSet::from([first])).unwrap();
        assert_eq!(second, first.wrapping_add(((sum >> 32) as u32) | 1));
        assert!(kernel_rule_stable_owner_matches(&Rule { id: 1, ..Default::default() }, &Rule { id: 1, ..Default::default() }));
        let keyed = Rule { kernel_owner_key: " k ".into(), ..Default::default() };
        assert!(!kernel_rule_stable_owner_matches(&keyed, &Rule::default()));
        assert!(kernel_rule_stable_owner_matches(&keyed, &Rule { kernel_owner_key: "k".into(), ..Default::default() }));
        assert!(snapshot_kernel_candidate_rules(None).is_empty());
    }
}
