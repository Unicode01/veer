//! Port of internal/app/kernel_runtime_retry.go: how a reconcile matches a
//! rule to its previous kernel entry (the match key), when a rule whose
//! preparation failed keeps its previous entry, and when a prepared rule
//! keeps its dataplane or its flows.

use std::collections::BTreeMap;

use crate::config::go_trim_space;
use crate::ip_family::{IP_FAMILY_IPV4, IP_FAMILY_IPV6};
use crate::kernel_dualstack_maps_linux::{
    prepared_kernel_rule_flow_out_if_index, prepared_kernel_rule_flow_revision, prepared_xdp_kernel_rule_flow_revision,
    same_kernel_prepared_rule_spec,
};
use crate::kernel_rule_id::kernel_rule_stable_owner_matches;
use crate::kernel_runtime_linux::{KernelIfParentMapping, PreparedKernelRule};
use crate::kernel_runtime_log::{kernel_rule_log_kind, kernel_rule_log_owner_id};
use crate::kernel_runtime_recovery::is_disappearing_kernel_interface_reason;
use crate::kernel_runtime_view::is_transient_kernel_fallback_reason;
use crate::kernel_runtime_xdp_linux::{xdp_prepared_rule_family, PreparedXDPKernelRule};
use crate::model::Rule;

/// Go `kernelRuleMatchKey`: what identifies a rule's kernel entry across
/// reconciles, whatever its ID.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelRuleMatchKey {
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

/// Go `sameKernelRuleDataplaneConfig`.
pub fn same_kernel_rule_dataplane_config(a: &Rule, b: &Rule) -> bool {
    a.in_interface == b.in_interface
        && a.in_ip == b.in_ip
        && a.in_port == b.in_port
        && a.out_interface == b.out_interface
        && a.out_ip == b.out_ip
        && a.out_source_ip == b.out_source_ip
        && a.out_port == b.out_port
        && a.protocol == b.protocol
        && a.transparent == b.transparent
        && a.kernel_mode == b.kernel_mode
        && a.kernel_nat_type == b.kernel_nat_type
        && a.kernel_redirect_mode == b.kernel_redirect_mode
}

/// Go `sameKernelRuleOwnerDataplaneConfig`.
pub fn same_kernel_rule_owner_dataplane_config(a: &Rule, b: &Rule) -> bool {
    kernel_rule_log_kind(a) == kernel_rule_log_kind(b) && kernel_rule_stable_owner_matches(a, b) && same_kernel_rule_dataplane_config(a, b)
}

/// Go `kernelRuleMatchKeyFor`.
pub fn kernel_rule_match_key_for(rule: &Rule) -> KernelRuleMatchKey {
    let mut owner_id = kernel_rule_log_owner_id(rule);
    let owner_key = go_trim_space(&rule.kernel_owner_key).to_string();
    if !owner_key.is_empty() {
        owner_id = 0;
    }
    KernelRuleMatchKey {
        kind: kernel_rule_log_kind(rule),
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

/// Go `indexKernelRulesByMatchKey` (the last rule of a key wins; empty for
/// Go's nil map).
pub fn index_kernel_rules_by_match_key(rules: &[Rule]) -> BTreeMap<KernelRuleMatchKey, Rule> {
    rules.iter().map(|rule| (kernel_rule_match_key_for(rule), rule.clone())).collect()
}

/// Go `matchDesiredKernelRule`: the desired rule with the current rule's
/// key and the same owner and dataplane.
pub fn match_desired_kernel_rule(desired_by_key: &BTreeMap<KernelRuleMatchKey, Rule>, current: &Rule) -> Option<Rule> {
    let desired = desired_by_key.get(&kernel_rule_match_key_for(current))?;
    if !same_kernel_rule_owner_dataplane_config(desired, current) {
        return None;
    }
    Some(desired.clone())
}

/// Go `shouldReuseKernelRuleAfterPrepareFailure`: a rule whose preparation
/// failed for a passing reason keeps the entry it had.
pub fn should_reuse_kernel_rule_after_prepare_failure(rule: &Rule, previous_rule: &Rule, reason: &str, allow_transient_reuse: bool) -> bool {
    if !allow_transient_reuse || !same_kernel_rule_owner_dataplane_config(rule, previous_rule) {
        return false;
    }
    is_transient_kernel_fallback_reason(reason) || is_disappearing_kernel_interface_reason(reason)
}

/// Go `samePreparedKernelRuleDataplane`.
pub fn same_prepared_kernel_rule_dataplane(a: &PreparedKernelRule, b: &PreparedKernelRule) -> bool {
    same_kernel_rule_dataplane_config(&a.rule, &b.rule)
        && a.in_if_index == b.in_if_index
        && a.out_if_index == b.out_if_index
        && same_kernel_reply_if_indexes(&a.reply_if_indexes, &b.reply_if_indexes)
        && same_kernel_if_parent_mappings(&a.reply_if_parents, &b.reply_if_parents)
        && a.ingress_mac == b.ingress_mac
        && same_kernel_prepared_rule_spec(&a.spec, &b.spec)
        && a.key == b.key
        && a.value == b.value
}

/// Go `samePreparedKernelRuleDataplaneIgnoringRuleID`.
pub fn same_prepared_kernel_rule_dataplane_ignoring_rule_id(a: &PreparedKernelRule, b: &PreparedKernelRule) -> bool {
    if !same_kernel_rule_dataplane_config(&a.rule, &b.rule)
        || a.in_if_index != b.in_if_index
        || a.out_if_index != b.out_if_index
        || !same_kernel_reply_if_indexes(&a.reply_if_indexes, &b.reply_if_indexes)
        || !same_kernel_if_parent_mappings(&a.reply_if_parents, &b.reply_if_parents)
        || a.ingress_mac != b.ingress_mac
        || !same_kernel_prepared_rule_spec(&a.spec, &b.spec)
        || a.key != b.key
    {
        return false;
    }
    let mut left = a.value;
    let mut right = b.value;
    left.rule_id = 0;
    right.rule_id = 0;
    left == right
}

/// Go `samePreparedKernelRuleFlowContinuity`: the rule keeps its ID and
/// flow revision, and every reply attachment its flows use (or its bridge
/// path) is still there.
pub fn same_prepared_kernel_rule_flow_continuity(a: &PreparedKernelRule, b: &PreparedKernelRule) -> bool {
    if a.rule.id != b.rule.id {
        return false;
    }
    let (Ok(left), Ok(right)) = (prepared_kernel_rule_flow_revision(a), prepared_kernel_rule_flow_revision(b)) else { return false };
    if left == 0 || left != right {
        return false;
    }
    kernel_reply_attachments_preserve_flow_continuity(&a.reply_if_indexes, &b.reply_if_indexes, &a.reply_if_parents, &b.reply_if_parents)
        || transparent_bridge_path_preserves_flow_continuity(a, b)
}

/// Go `transparentBridgePathPreservesFlowContinuity`.
pub fn transparent_bridge_path_preserves_flow_continuity(previous: &PreparedKernelRule, next: &PreparedKernelRule) -> bool {
    if !previous.rule.transparent || !next.rule.transparent {
        return false;
    }
    let previous_parent = prepared_kernel_rule_flow_out_if_index(previous);
    let next_parent = prepared_kernel_rule_flow_out_if_index(next);
    if previous_parent == 0 || previous_parent != next_parent {
        return false;
    }
    prepared_kernel_rule_has_reply_path(previous, previous_parent) && prepared_kernel_rule_has_reply_path(next, next_parent)
}

/// Go `preparedKernelRuleHasReplyPath`.
pub fn prepared_kernel_rule_has_reply_path(item: &PreparedKernelRule, parent_if_index: u32) -> bool {
    let mut out_if_index = item.value.out_if_index;
    if out_if_index == 0 && item.out_if_index > 0 {
        out_if_index = item.out_if_index as u32;
    }
    if out_if_index == 0 || !kernel_reply_if_indexes_contain(&item.reply_if_indexes, out_if_index as i64) {
        return false;
    }
    if out_if_index == parent_if_index {
        return true;
    }
    item.reply_if_parents
        .iter()
        .any(|mapping| mapping.ifindex == out_if_index as i64 && mapping.parent_if_index == parent_if_index as i64)
}

/// Go `kernelReplyIfIndexesContain`.
pub fn kernel_reply_if_indexes_contain(items: &[i64], target: i64) -> bool {
    items.contains(&target)
}

/// Go `kernelReplyAttachmentsPreserveFlowContinuity`: adding a bridge
/// member only expands reply coverage; existing flows remain valid as long
/// as every attachment and parent mapping they used still exists.
pub fn kernel_reply_attachments_preserve_flow_continuity(
    previous_indexes: &[i64],
    next_indexes: &[i64],
    previous_parents: &[KernelIfParentMapping],
    next_parents: &[KernelIfParentMapping],
) -> bool {
    previous_indexes.iter().all(|previous| next_indexes.contains(previous)) && previous_parents.iter().all(|previous| next_parents.contains(previous))
}

/// Go `samePreparedXDPKernelRuleFlowContinuity`.
pub fn same_prepared_xdp_kernel_rule_flow_continuity(a: &PreparedXDPKernelRule, b: &PreparedXDPKernelRule) -> bool {
    if a.rule.id != b.rule.id {
        return false;
    }
    match (prepared_xdp_kernel_rule_flow_revision(a), prepared_xdp_kernel_rule_flow_revision(b)) {
        (Ok(left), Ok(right)) => left != 0 && left == right,
        _ => false,
    }
}

/// Go `sameKernelReplyIfIndexes`.
pub fn same_kernel_reply_if_indexes(a: &[i64], b: &[i64]) -> bool {
    a == b
}

/// Go `sameKernelIfParentMappings`.
pub fn same_kernel_if_parent_mappings(a: &[KernelIfParentMapping], b: &[KernelIfParentMapping]) -> bool {
    a == b
}

/// Go `samePreparedXDPKernelRuleDataplane`.
pub fn same_prepared_xdp_kernel_rule_dataplane(a: &PreparedXDPKernelRule, b: &PreparedXDPKernelRule) -> bool {
    if !same_kernel_rule_dataplane_config(&a.rule, &b.rule)
        || a.in_if_index != b.in_if_index
        || a.out_if_index != b.out_if_index
        || a.ingress_mac != b.ingress_mac
        || !same_kernel_prepared_rule_spec(&a.spec, &b.spec)
    {
        return false;
    }
    if xdp_prepared_rule_family(a) == IP_FAMILY_IPV6 {
        return xdp_prepared_rule_family(b) == IP_FAMILY_IPV6 && a.key_v6 == b.key_v6 && a.value_v6 == b.value_v6;
    }
    xdp_prepared_rule_family(b) == IP_FAMILY_IPV4 && a.key_v4 == b.key_v4 && a.value_v4 == b.value_v4
}

#[cfg(test)]
mod tests;
