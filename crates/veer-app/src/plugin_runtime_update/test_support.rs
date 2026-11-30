//! Go's `pluginRuntimeApplyTestRuntime` (plugin_runtime_test.go): a kernel
//! runtime that applies plugin resource data and actions, for the tests of
//! the runtime update chain here, in the API and in the control runtime.

use std::collections::BTreeMap;
use std::sync::Mutex;

use anyhow::{anyhow, Result};

use crate::kernel_runtime::{
    empty_kernel_rule_stats_snapshot, KernelRuleApplyResult, KernelRuleApplyResults, KernelRuleRuntime, KernelRuleStatsSnapshot, KernelRuleSupportRuntime, KERNEL_ENGINE_TC,
};
use crate::model::{LoadedPlugin, PluginAction, PluginResource, PluginResourceRecord, Rule};
use crate::plugin_control_runtime::PluginRuntimeDataApplier;

/// One `ApplyPluginResourceData` call (Go `pluginRuntimeApplyResourceCall`).
#[derive(Debug, Clone)]
pub struct PluginRuntimeApplyResourceCall {
    pub plugin_id: String,
    pub resource_id: String,
    pub records: Vec<PluginResourceRecord>,
}

/// One `ApplyPluginAction` call (Go `pluginRuntimeApplyActionCall`; the
/// plugin and action show in failure messages).
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct PluginRuntimeApplyActionCall {
    pub plugin_id: String,
    pub action_id: String,
    pub payload: Vec<u8>,
}

/// Go `pluginRuntimeApplyTestRuntime`: records every apply call and fails
/// with the error it is given; supports no rule (`kernelSupported` false).
#[derive(Default)]
pub struct PluginRuntimeApplyTestRuntime {
    pub resource_calls: Mutex<Vec<PluginRuntimeApplyResourceCall>>,
    pub action_calls: Mutex<Vec<PluginRuntimeApplyActionCall>>,
    pub resource_err: Mutex<Option<String>>,
    pub action_err: Mutex<Option<String>>,
}

impl PluginRuntimeApplyTestRuntime {
    pub fn with_action_err(text: &str) -> PluginRuntimeApplyTestRuntime {
        PluginRuntimeApplyTestRuntime { action_err: Mutex::new(Some(text.to_string())), ..Default::default() }
    }

    pub fn resource_calls(&self) -> Vec<PluginRuntimeApplyResourceCall> {
        self.resource_calls.lock().unwrap().clone()
    }

    pub fn action_calls(&self) -> Vec<PluginRuntimeApplyActionCall> {
        self.action_calls.lock().unwrap().clone()
    }

    pub fn set_resource_err(&self, text: Option<&str>) {
        *self.resource_err.lock().unwrap() = text.map(str::to_string);
    }
}

impl KernelRuleRuntime for PluginRuntimeApplyTestRuntime {
    fn available(&self) -> (bool, String) {
        (true, String::new())
    }
    fn reconcile(&self, rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        Ok(rules.iter().map(|rule| (rule.id, KernelRuleApplyResult { running: true, engine: KERNEL_ENGINE_TC.into(), ..Default::default() })).collect())
    }
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        Ok(empty_kernel_rule_stats_snapshot())
    }
    fn maintain(&self) -> Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        BTreeMap::new()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
    fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
        Some(self)
    }
    fn as_plugin_runtime_data_applier(&self) -> Option<&dyn PluginRuntimeDataApplier> {
        Some(self)
    }
}

impl KernelRuleSupportRuntime for PluginRuntimeApplyTestRuntime {
    fn supports_rule(&self, _rule: &Rule) -> (bool, String) {
        (false, "test kernel support disabled".into())
    }
}

impl PluginRuntimeDataApplier for PluginRuntimeApplyTestRuntime {
    fn apply_plugin_resource_data(&self, plugin: &LoadedPlugin, resource: &PluginResource, records: &[PluginResourceRecord]) -> Result<()> {
        self.resource_calls.lock().unwrap().push(PluginRuntimeApplyResourceCall {
            plugin_id: plugin.id().to_string(),
            resource_id: resource.id.clone(),
            records: records.to_vec(),
        });
        match self.resource_err.lock().unwrap().clone() {
            Some(text) => Err(anyhow!("{text}")),
            None => Ok(()),
        }
    }
    fn apply_plugin_action(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()> {
        self.action_calls.lock().unwrap().push(PluginRuntimeApplyActionCall { plugin_id: plugin.id().to_string(), action_id: action.id.clone(), payload: payload.to_vec() });
        match self.action_err.lock().unwrap().clone() {
            Some(text) => Err(anyhow!("{text}")),
            None => Ok(()),
        }
    }
}
