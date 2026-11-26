//! Port of internal/app/range_worker.go: the port range worker process
//! (`--range-worker --id N --sock S`): a range is one listener per port and
//! protocol, sharing one counter set; out port = `out_start_port + (port -
//! start_port)`. The process loop is the rule worker's engine
//! ([`crate::worker::engine`]) with the range messages.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{anyhow, Result};

use crate::model::{PortRange, Rule};
use crate::port_validation::validate_port_range_ports;
use crate::userspace_binding::{new_userspace_binding_group, userspace_listener_budget_limit, userspace_rule_protocols, UserspaceBindingGroup};
use crate::worker::engine::{run_userspace_worker, ExitOnDrain, RangeWorkerKind};
use crate::worker::{compute_binary_hash, diff_configs, ipc, run_worker_runtime, ConfigDiff, RuleStats};
pub use pending::same_userspace_range_config;

/// Go `rangeBinding`.
#[derive(Debug, Default)]
pub struct RangeBinding {
    pub pr: PortRange,
    pub group: Option<Arc<UserspaceBindingGroup>>,
}

impl RangeBinding {
    /// Go `(*rangeBinding).Stop`.
    pub async fn stop(&self) {
        if let Some(group) = &self.group {
            group.stop().await;
        }
    }
}

/// The endpoints of a range: one rule per port and protocol.
pub fn range_endpoint_rules(pr: &PortRange) -> Vec<Rule> {
    let protocols = userspace_rule_protocols(&Rule { protocol: pr.protocol.clone(), ..Default::default() });
    let mut rules = Vec::new();
    for port in pr.start_port..=pr.end_port {
        for protocol in &protocols {
            rules.push(Rule {
                id: pr.id,
                in_interface: pr.in_interface.clone(),
                in_ip: pr.in_ip.clone(),
                in_port: port,
                out_interface: pr.out_interface.clone(),
                out_ip: pr.out_ip.clone(),
                out_port: pr.out_start_port + port - pr.start_port,
                out_source_ip: pr.out_source_ip.clone(),
                transparent: pr.transparent,
                protocol: protocol.protocol.clone(),
                ..Default::default()
            });
        }
    }
    rules
}

/// Go `startRangeBindingWithDegradedState(workerIndex, pr, st)`.
pub async fn start_range_binding_with_degraded_state(_worker_index: i64, pr: &PortRange, stats: Option<Arc<RuleStats>>) -> Result<(Arc<RangeBinding>, Option<anyhow::Error>)> {
    let msg = validate_port_range_ports(pr);
    if !msg.is_empty() {
        return Err(anyhow!("invalid port range: {msg}"));
    }
    let protocols = userspace_rule_protocols(&Rule { protocol: pr.protocol.clone(), ..Default::default() }).len() as i64;
    let count = (pr.end_port - pr.start_port + 1) * protocols;
    if count > userspace_listener_budget_limit() {
        return Err(anyhow!(
            "userspace listener budget exceeded: requested {count}, process limit {}; use the kernel dataplane or a smaller range",
            userspace_listener_budget_limit()
        ));
    }
    let group = new_userspace_binding_group(range_endpoint_rules(pr), stats)?;
    let (bound, degraded) = group.status();
    if bound == 0 {
        group.stop().await;
        return Err(degraded.unwrap_or_else(|| anyhow!("%!w(<nil>)")));
    }
    Ok((Arc::new(RangeBinding { pr: pr.clone(), group: Some(group) }), degraded))
}

/// Go `startRangeBinding`.
pub async fn start_range_binding(worker_index: i64, pr: &PortRange, stats: Option<Arc<RuleStats>>) -> Result<Arc<RangeBinding>> {
    start_range_binding_with_degraded_state(worker_index, pr, stats).await.map(|(binding, _)| binding)
}

/// Go `buildRangeConfigMap`.
pub fn build_range_config_map(ranges: &[PortRange]) -> BTreeMap<i64, PortRange> {
    ranges.iter().map(|pr| (pr.id, pr.clone())).collect()
}

/// Go `diffRangeConfigs`.
pub fn diff_range_configs(current: Option<&BTreeMap<i64, PortRange>>, desired: &[PortRange]) -> ConfigDiff<PortRange> {
    diff_configs(current, desired, |pr| pr.id, same_userspace_range_config)
}

/// Go `retryUnavailableRangeBindings`.
pub fn retry_unavailable_range_bindings(
    keep_ids: &mut BTreeSet<i64>,
    mut start: Vec<PortRange>,
    mut stop_ids: Vec<i64>,
    desired: &[PortRange],
    bindings: &BTreeMap<i64, Arc<RangeBinding>>,
) -> (Vec<PortRange>, Vec<i64>) {
    for pr in desired {
        if !keep_ids.contains(&pr.id) {
            continue;
        }
        let binding = bindings.get(&pr.id);
        if let Some(group) = binding.and_then(|b| b.group.as_ref()) {
            group.repair();
            continue;
        }
        keep_ids.remove(&pr.id);
        start.push(pr.clone());
        if binding.is_some() {
            stop_ids.push(pr.id);
        }
    }
    (start, stop_ids)
}

/// Go `runRangeWorker(workerIndex, sockPath)`: the range worker process.
pub fn run_range_worker(worker_index: i64, sock_path: &str) {
    let dialer = ipc::UnixSocketDialer(sock_path.to_string());
    let hash = compute_binary_hash();
    run_worker_runtime(async move {
        let ctx = ipc::signal_context();
        run_userspace_worker::<RangeWorkerKind>(ctx, worker_index, hash, &dialer, ExitOnDrain).await;
    });
}

/// Functions of other groups' files the range worker uses.
pub mod pending {
    use crate::model::PortRange;

    /// RIIR-NEEDS(3d-1): procmgr.go `sameUserspaceRangeConfig` (faithful).
    pub fn same_userspace_range_config(a: &PortRange, b: &PortRange) -> bool {
        a.id == b.id
            && a.in_interface == b.in_interface
            && a.in_ip == b.in_ip
            && a.start_port == b.start_port
            && a.end_port == b.end_port
            && a.out_interface == b.out_interface
            && a.out_ip == b.out_ip
            && a.out_source_ip == b.out_source_ip
            && a.out_start_port == b.out_start_port
            && a.protocol == b.protocol
            && a.transparent == b.transparent
    }
}
