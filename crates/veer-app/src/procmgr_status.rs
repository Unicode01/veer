//! Port of the status builders of internal/app/procmgr.go: the engine
//! fields of the rule, range and egress NAT statuses the API returns
//! (`buildRuleStatus`, `buildRangeStatus`, `buildEgressNATStatus`), the
//! egress NAT runtime status (`egressNATRuntimeStatus`) and its plan
//! predicates.

use crate::config::go_trim_space;
use crate::dataplane::{normalize_rule_engine_preference, RuleDataplanePlan, RULE_ENGINE_FALLBACK, RULE_ENGINE_KERNEL};
use crate::edition;
use crate::egress_nat::{EGRESS_NAT_FULLY_OVERRIDDEN_REASON, EGRESS_NAT_WAITING_FOR_CHILDREN_REASON};
use crate::model::{EgressNAT, EgressNATStatus, PortRange, PortRangeStatus, Rule, RuleStatus};
use crate::procmgr::ProcessManager;

/// Go `RuleStatus{Rule: rule, Status: status}` (the embedded rule's
/// fields).
pub fn rule_status_of(rule: &Rule, status: &str) -> RuleStatus {
    RuleStatus {
        rule_id: rule.id,
        rule__in_interface: rule.in_interface.clone(),
        rule__in_ip: rule.in_ip.clone(),
        rule__in_port: rule.in_port,
        rule__out_interface: rule.out_interface.clone(),
        rule__out_ip: rule.out_ip.clone(),
        rule__out_source_ip: rule.out_source_ip.clone(),
        rule__out_port: rule.out_port,
        rule__protocol: rule.protocol.clone(),
        rule__remark: rule.remark.clone(),
        rule__tag: rule.tag.clone(),
        rule__enabled: rule.enabled,
        rule__transparent: rule.transparent,
        rule__engine_preference: rule.engine_preference.clone(),
        status: status.to_string(),
        ..Default::default()
    }
}

/// Go `PortRangeStatus{PortRange: pr, Status: status}`.
pub fn range_status_of(pr: &PortRange, status: &str) -> PortRangeStatus {
    PortRangeStatus {
        port_range_id: pr.id,
        port_range__in_interface: pr.in_interface.clone(),
        port_range__in_ip: pr.in_ip.clone(),
        port_range__start_port: pr.start_port,
        port_range__end_port: pr.end_port,
        port_range__out_interface: pr.out_interface.clone(),
        port_range__out_ip: pr.out_ip.clone(),
        port_range__out_source_ip: pr.out_source_ip.clone(),
        port_range__out_start_port: pr.out_start_port,
        port_range__protocol: pr.protocol.clone(),
        port_range__remark: pr.remark.clone(),
        port_range__tag: pr.tag.clone(),
        port_range__enabled: pr.enabled,
        port_range__transparent: pr.transparent,
        status: status.to_string(),
        ..Default::default()
    }
}

/// Go `EgressNATStatus{EgressNAT: item, Status: status}`.
pub fn egress_nat_status_of(item: &EgressNAT, status: &str) -> EgressNATStatus {
    EgressNATStatus {
        egress_nat_id: item.id,
        egress_nat__parent_interface: item.parent_interface.clone(),
        egress_nat__child_interface: item.child_interface.clone(),
        egress_nat__out_interface: item.out_interface.clone(),
        egress_nat__out_source_ip: item.out_source_ip.clone(),
        egress_nat__protocol: item.protocol.clone(),
        egress_nat_nat_type: item.nat_type.clone(),
        egress_nat__redirect_mode: item.redirect_mode.clone(),
        egress_nat__enabled: item.enabled,
        status: status.to_string(),
        ..Default::default()
    }
}

/// The error of an enabled rule or range the kernel does not carry, in a
/// build that has nothing else to carry it; none in one with userspace
/// forwarding, whose worker has the status.
pub fn not_forwarded_error(effective_engine: &str, fallback_reason: &str) -> Option<String> {
    if edition::USERSPACE_FORWARD || effective_engine == RULE_ENGINE_KERNEL {
        return None;
    }
    Some(match go_trim_space(fallback_reason) {
        "" => "not forwarded: this build of veer has no userspace forwarding".to_string(),
        reason => format!("not forwarded: {reason} (this build of veer has no userspace forwarding)"),
    })
}

impl ProcessManager {
    /// Go `buildRuleStatus`: the rule with its status and the engine its
    /// plan chose (userspace without a plan).
    pub fn build_rule_status(&self, rule: &Rule, status: &str) -> RuleStatus {
        let mut item = rule_status_of(rule, status);
        item.effective_engine = RULE_ENGINE_FALLBACK.into();
        item.rule__engine_preference = normalize_rule_engine_preference(&item.rule__engine_preference);
        let (plan, kernel_engine) = {
            let st = self.state.lock();
            (st.plans.rule_plans.get(&rule.id).cloned(), st.kernel.kernel_rule_engines.get(&rule.id).cloned().unwrap_or_default())
        };
        let Some(plan) = plan else { return item };
        item.effective_engine = plan.effective_engine;
        item.effective_kernel_engine = kernel_engine;
        item.kernel_eligible = plan.kernel_eligible;
        item.kernel_reason = plan.kernel_reason;
        item.fallback_reason = plan.fallback_reason;
        if rule.enabled && status != "running" {
            if let Some(error) = not_forwarded_error(&item.effective_engine, &item.fallback_reason) {
                item.status = "error".into();
                item.runtime_error = error;
            }
        }
        item
    }

    /// Go `buildRangeStatus`.
    pub fn build_range_status(&self, pr: &PortRange, status: &str) -> PortRangeStatus {
        let mut item = range_status_of(pr, status);
        item.effective_engine = RULE_ENGINE_FALLBACK.into();
        let (plan, kernel_engine) = {
            let st = self.state.lock();
            (st.plans.range_plans.get(&pr.id).cloned(), st.kernel.kernel_range_engines.get(&pr.id).cloned().unwrap_or_default())
        };
        let Some(plan) = plan else { return item };
        item.effective_engine = plan.effective_engine;
        item.effective_kernel_engine = kernel_engine;
        item.kernel_eligible = plan.kernel_eligible;
        item.kernel_reason = plan.kernel_reason;
        item.fallback_reason = plan.fallback_reason;
        if pr.enabled && status != "running" {
            if let Some(error) = not_forwarded_error(&item.effective_engine, &item.fallback_reason) {
                item.status = "error".into();
                item.runtime_error = error;
            }
        }
        item
    }

    /// Go `egressNATRuntimeStatus`: stopped, overridden, idle, error or
    /// running.
    pub fn egress_nat_runtime_status(&self, id: i64, enabled: bool) -> String {
        if !enabled {
            return "stopped".into();
        }
        let (running, plan) = {
            let st = self.state.lock();
            (st.kernel.kernel_egress_nats.get(&id).copied().unwrap_or(false), st.plans.egress_nat_plans.get(&id).cloned())
        };
        if let Some(plan) = &plan {
            if egress_nat_plan_is_fully_overridden(plan) {
                return "overridden".into();
            }
            if egress_nat_plan_is_waiting_for_children(plan) {
                return "idle".into();
            }
            if egress_nat_plan_is_unavailable(plan) {
                return "error".into();
            }
        }
        if running { "running" } else { "stopped" }.into()
    }

    /// Go `buildEgressNATStatus`: egress NATs are kernel-only.
    pub fn build_egress_nat_status(&self, item: &EgressNAT, status: &str) -> EgressNATStatus {
        let mut out = egress_nat_status_of(item, status);
        out.effective_engine = RULE_ENGINE_KERNEL.into();
        let (plan, kernel_engine) = {
            let st = self.state.lock();
            (st.plans.egress_nat_plans.get(&item.id).cloned(), st.kernel.kernel_egress_nat_engines.get(&item.id).cloned().unwrap_or_default())
        };
        let Some(plan) = plan else { return out };
        out.effective_kernel_engine = kernel_engine;
        out.kernel_eligible = plan.kernel_eligible;
        out.kernel_reason = plan.kernel_reason;
        out.fallback_reason = plan.fallback_reason;
        out
    }
}

/// Go `egressNATPlanIsUnavailable`.
pub fn egress_nat_plan_is_unavailable(plan: &RuleDataplanePlan) -> bool {
    !go_trim_space(&plan.fallback_reason).is_empty() || (!plan.kernel_eligible && !go_trim_space(&plan.kernel_reason).is_empty())
}

/// Go `egressNATPlanIsFullyOverridden`.
pub fn egress_nat_plan_is_fully_overridden(plan: &RuleDataplanePlan) -> bool {
    plan.kernel_eligible && plan.effective_engine == RULE_ENGINE_KERNEL && plan.kernel_reason == EGRESS_NAT_FULLY_OVERRIDDEN_REASON && plan.fallback_reason.is_empty()
}

/// Go `egressNATPlanIsWaitingForChildren`.
pub fn egress_nat_plan_is_waiting_for_children(plan: &RuleDataplanePlan) -> bool {
    plan.kernel_eligible && plan.effective_engine == RULE_ENGINE_KERNEL && plan.kernel_reason == EGRESS_NAT_WAITING_FOR_CHILDREN_REASON && plan.fallback_reason.is_empty()
}

/// Go `egressNATPlanHasNothingToApply`: every child is covered by a more
/// specific NAT, or there is no child yet. Readiness does not wait for them.
pub fn egress_nat_plan_has_nothing_to_apply(plan: &RuleDataplanePlan) -> bool {
    egress_nat_plan_is_fully_overridden(plan) || egress_nat_plan_is_waiting_for_children(plan)
}

#[cfg(test)]
mod tests;
