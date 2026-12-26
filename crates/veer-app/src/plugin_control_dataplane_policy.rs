//! The plugin host's `dataplane` API: `dataplane.flows.evict`,
//! `dataplane.accounting.read`, `dataplane.latency.read` and
//! `dataplane.egressTargets.list`
//! (crate::dataplane_policy, docs/PLUGIN.md).

use std::sync::Arc;

use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json;

use crate::dataplane_policy::{parse_accounting_groups, DataplanePolicyController, PLUGIN_PERMISSION_ACCOUNTING_READ, PLUGIN_PERMISSION_FLOW_EVICT};
use crate::plugin_control_runtime::{HostResult, PluginControlHost};

/// A serde value as a host value.
fn host_value(value: &serde_json::Value) -> HostResult<Value> {
    Ok(hv::to_value(crate::dataplane_policy::go_value_from_serde(value)))
}

impl PluginControlHost {
    fn dataplane_policy_controller(&self, api: &str) -> HostResult<Arc<dyn DataplanePolicyController>> {
        match self.state.lock().controllers.dataplane_policy.clone() {
            Some(controller) => Ok(controller),
            None => Err(hv::Exception::new(format!("{api}: dataplane policy controller is unavailable"))),
        }
    }

    /// The first argument as a serde value (`{}` when absent).
    fn dataplane_request_arg(&self, call: &FunctionCall, api: &str) -> HostResult<serde_json::Value> {
        let argument = call.argument(0);
        if argument.is_undefined() || argument.is_null() {
            return Ok(serde_json::Value::Object(Default::default()));
        }
        let raw = json::marshal(&argument.export()).map_err(|err| hv::Exception::new(format!("{api}: {err}")))?;
        serde_json::from_slice(&raw).map_err(|err| hv::Exception::new(format!("{api}: {err}")))
    }

    /// `dataplane.flows.evict(filter)`: `{flows}`.
    pub fn dataplane_flows_evict(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "dataplane.flows.evict";
        self.require_permission(PLUGIN_PERMISSION_FLOW_EVICT)?;
        let request = self.dataplane_request_arg(call, API)?;
        let controller = self.dataplane_policy_controller(API)?;
        match controller.evict_flows(&request) {
            Ok(result) => host_value(&serde_json::json!({"flows": result.flows})),
            Err(err) => Err(hv::Exception::new(format!("{API}: {err:#}"))),
        }
    }

    /// `dataplane.accounting.read({groups})`: the groups' counters.
    pub fn dataplane_accounting_read(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "dataplane.accounting.read";
        self.require_permission(PLUGIN_PERMISSION_ACCOUNTING_READ)?;
        let request = self.dataplane_request_arg(call, API)?;
        let serde_json::Value::Object(request) = request else {
            return Err(hv::Exception::new(format!("{API}: request must be an object")));
        };
        if let Some(key) = request.keys().find(|key| key.as_str() != "groups") {
            return Err(hv::Exception::new(format!("{API}: unknown field {key:?}")));
        }
        let groups = parse_accounting_groups(request.get("groups")).map_err(|err| hv::Exception::new(format!("{API}: {err:#}")))?;
        let controller = self.dataplane_policy_controller(API)?;
        match controller.read_policy_accounting(groups.as_deref()) {
            Ok(items) => host_value(&serde_json::Value::Array(items.iter().map(|item| item.to_json()).collect())),
            Err(err) => Err(hv::Exception::new(format!("{API}: {err:#}"))),
        }
    }

    /// Reading about the exits takes either permission of a plugin that
    /// works with them.
    fn require_exit_read_permission(&self) -> HostResult<()> {
        let plugin = self.plugin();
        let permission = [PLUGIN_PERMISSION_FLOW_EVICT, PLUGIN_PERMISSION_ACCOUNTING_READ]
            .into_iter()
            .find(|permission| crate::plugin_manifest::pending::plugin_control_has_permission(&plugin, permission))
            .unwrap_or(PLUGIN_PERMISSION_FLOW_EVICT);
        self.require_permission(permission)
    }

    /// `dataplane.latency.read()`: the handshake times of each exit.
    pub fn dataplane_latency_read(&self, _call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "dataplane.latency.read";
        self.require_exit_read_permission()?;
        match self.dataplane_policy_controller(API)?.read_tcp_latency() {
            Ok(view) => host_value(&view),
            Err(err) => Err(hv::Exception::new(format!("{API}: {err:#}"))),
        }
    }

    /// `dataplane.egressTargets.list()`: the egress targets and their state.
    pub fn dataplane_egress_targets_list(&self, _call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "dataplane.egressTargets.list";
        self.require_exit_read_permission()?;
        let controller = self.dataplane_policy_controller(API)?;
        host_value(&serde_json::Value::Array(controller.egress_targets()))
    }
}
