//! The status builders of procmgr.go: TestBuildEgressNATStatusReportsKernelOnlyError
//! (egress_nat_test.go) and the rule and range statuses the API serves.

use super::*;
use crate::model::Rule;

// TestBuildEgressNATStatusReportsKernelOnlyError.
#[test]
fn build_egress_nat_status_reports_kernel_only_error() {
    let pm = ProcessManager::bare();
    pm.state.lock().plans.egress_nat_plans.insert(
        7,
        RuleDataplanePlan {
            preferred_engine: RULE_ENGINE_KERNEL.into(),
            effective_engine: RULE_ENGINE_FALLBACK.into(),
            kernel_eligible: true,
            fallback_reason: "parent_interface has no eligible child interfaces for egress nat takeover".into(),
            ..Default::default()
        },
    );
    let item = EgressNAT { id: 7, parent_interface: "vmbr0".into(), out_interface: "eno1".into(), enabled: true, ..Default::default() };
    let status = pm.build_egress_nat_status(&item, &pm.egress_nat_runtime_status(item.id, item.enabled));
    assert_eq!(status.status, "error");
    assert_eq!(status.effective_engine, RULE_ENGINE_KERNEL);
    assert!(!status.fallback_reason.is_empty());
    assert_eq!(pm.egress_nat_runtime_status(8, true), "stopped");
    pm.state.lock().kernel.kernel_egress_nats.insert(8, true);
    assert_eq!(pm.egress_nat_runtime_status(8, true), "running");
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn rule_and_range_statuses_carry_the_plan() {
    let pm = ProcessManager::bare();
    let rule = Rule { id: 3, in_ip: "192.0.2.1".into(), in_port: 80, protocol: "tcp".into(), engine_preference: " KERNEL ".into(), enabled: true, ..Default::default() };
    let status = pm.build_rule_status(&rule, "running");
    assert_eq!((status.effective_engine.as_str(), status.rule__engine_preference.as_str()), (RULE_ENGINE_FALLBACK, "kernel"));
    assert_eq!(
        veer_gocompat::json::marshal_string(&status).unwrap(),
        r#"{"id":3,"in_interface":"","in_ip":"192.0.2.1","in_port":80,"out_interface":"","out_ip":"","out_source_ip":"","out_port":0,"protocol":"tcp","remark":"","tag":"","enabled":true,"transparent":false,"engine_preference":"kernel","status":"running","effective_engine":"userspace","kernel_eligible":false}"#
    );
    {
        let mut st = pm.state.lock();
        st.plans.rule_plans.insert(3, RuleDataplanePlan { effective_engine: RULE_ENGINE_KERNEL.into(), kernel_eligible: true, ..Default::default() });
        st.kernel.kernel_rule_engines.insert(3, "tc".into());
        st.plans.range_plans.insert(5, RuleDataplanePlan { effective_engine: RULE_ENGINE_FALLBACK.into(), fallback_reason: "busy".into(), ..Default::default() });
    }
    let status = pm.build_rule_status(&rule, "running");
    assert_eq!((status.effective_engine.as_str(), status.effective_kernel_engine.as_str(), status.kernel_eligible), (RULE_ENGINE_KERNEL, "tc", true));
    let pr = PortRange { id: 5, start_port: 1000, end_port: 1001, ..Default::default() };
    let status = pm.build_range_status(&pr, "stopped");
    assert_eq!((status.status.as_str(), status.fallback_reason.as_str(), status.port_range__end_port), ("stopped", "busy", 1001));
}
