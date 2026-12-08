//! Port of internal/app/plugin_control_metrics.go: the plugins' in-memory
//! metrics (`metrics.counter/gauge/delete/clear/list`, at most 64 names,
//! 256 series and 8 labels of 128 bytes per plugin) and their view in the
//! runtime snapshot (`runtime.metrics`).

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{anyhow, Result};
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::{GoMap, GoValue};
use veer_gocompat::time::GoTime;

use crate::config::go_trim_space;
use crate::gosync::Mutex;
use crate::model::{LoadedPlugin, PluginMetricState};
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost, PluginControlManager};
use crate::plugin_manifest::pending::plugin_control_has_permission;

pub const PLUGIN_METRIC_TYPE_COUNTER: &str = "counter";
pub const PLUGIN_METRIC_TYPE_GAUGE: &str = "gauge";
pub const PLUGIN_METRIC_MAX_NAMES_PER_PLUGIN: usize = 64;
pub const PLUGIN_METRIC_MAX_SERIES_PER_PLUGIN: usize = 256;
pub const PLUGIN_METRIC_MAX_LABELS_PER_SERIES: usize = 8;
pub const PLUGIN_METRIC_MAX_LABEL_VALUE_BYTES: usize = 128;
/// Go `pluginMetricNamePattern`.
pub const PLUGIN_METRIC_NAME_PATTERN: &str = "^[A-Za-z_][A-Za-z0-9_.-]{0,63}$";
/// Go `pluginMetricLabelKeyPattern`.
pub const PLUGIN_METRIC_LABEL_KEY_PATTERN: &str = "^[A-Za-z_][A-Za-z0-9_]{0,31}$";

/// Go `pluginMetricNamePattern.MatchString`.
pub fn plugin_metric_name_matches(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..].iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Go `pluginMetricLabelKeyPattern.MatchString`.
pub fn plugin_metric_label_key_matches(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty() && bytes.len() <= 32 && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') && bytes[1..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Go `pluginMetricSeries`.
#[derive(Debug, Clone, Default)]
pub struct PluginMetricSeries {
    pub name: String,
    pub type_name: String,
    pub value: f64,
    pub labels: BTreeMap<String, String>,
    pub updated_at: GoTime,
}

/// The metrics part of the manager: Go `metricMu` and `pluginMetrics`
/// (plugin -> series key -> series).
pub type PluginMetrics = Mutex<HashMap<String, HashMap<String, PluginMetricSeries>>>;

impl PluginControlHost {
    /// Go `metricCounter`.
    pub fn metric_counter(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("metrics")?;
        if call.arguments.is_empty() || call.arguments.len() > 3 {
            throwf!("metrics.counter: expected name, optional delta, and optional labels");
        }
        let name = metric_name_arg(&call.arguments[0], "metrics.counter")?;
        let mut delta = 1.0;
        let mut labels: Option<BTreeMap<String, String>> = None;
        if call.arguments.len() >= 2 && !call.arguments[1].is_undefined() && !call.arguments[1].is_null() {
            if plugin_metric_value_is_labels(&call.arguments[1]) {
                labels = metric_labels_arg(&call.arguments[1], "metrics.counter")?;
            } else {
                delta = metric_number_arg(&call.arguments[1], "metrics.counter")?;
            }
        }
        if call.arguments.len() == 3 {
            if plugin_metric_value_is_labels(&call.arguments[1]) {
                throwf!("metrics.counter: delta must be numeric when labels are the third argument");
            }
            labels = metric_labels_arg(&call.arguments[2], "metrics.counter")?;
        }
        if delta < 0.0 {
            throwf!("metrics.counter: delta must not be negative");
        }
        let rt = self.metric_runtime()?;
        match rt.update_plugin_metric(self.plugin().id(), &name, PLUGIN_METRIC_TYPE_COUNTER, delta, labels.as_ref(), true) {
            Ok(value) => Ok(Value::from(value)),
            Err(err) => throwf!("metrics.counter: {err:#}"),
        }
    }

    /// Go `metricGauge`.
    pub fn metric_gauge(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("metrics")?;
        if call.arguments.len() < 2 || call.arguments.len() > 3 {
            throwf!("metrics.gauge: expected name, value, and optional labels");
        }
        let name = metric_name_arg(&call.arguments[0], "metrics.gauge")?;
        let value = metric_number_arg(&call.arguments[1], "metrics.gauge")?;
        let mut labels = None;
        if call.arguments.len() == 3 {
            labels = metric_labels_arg(&call.arguments[2], "metrics.gauge")?;
        }
        let rt = self.metric_runtime()?;
        match rt.update_plugin_metric(self.plugin().id(), &name, PLUGIN_METRIC_TYPE_GAUGE, value, labels.as_ref(), false) {
            Ok(value) => Ok(Value::from(value)),
            Err(err) => throwf!("metrics.gauge: {err:#}"),
        }
    }

    /// Go `metricDelete`.
    pub fn metric_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("metrics")?;
        if call.arguments.is_empty() || call.arguments.len() > 2 {
            throwf!("metrics.delete: expected name and optional labels");
        }
        let name = metric_name_arg(&call.arguments[0], "metrics.delete")?;
        let labels_provided = call.arguments.len() == 2 && !call.arguments[1].is_undefined() && !call.arguments[1].is_null();
        let mut labels = None;
        if labels_provided {
            labels = metric_labels_arg(&call.arguments[1], "metrics.delete")?;
        }
        let rt = self.metric_runtime()?;
        Ok(Value::from(rt.delete_plugin_metric(self.plugin().id(), &name, labels.as_ref(), labels_provided) as i64))
    }

    /// Go `metricClear`.
    pub fn metric_clear(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("metrics")?;
        if !call.arguments.is_empty() {
            throwf!("metrics.clear: no arguments are accepted");
        }
        let rt = self.metric_runtime()?;
        Ok(Value::from(rt.clear_plugin_metrics(self.plugin().id()) as i64))
    }

    /// Go `metricList`.
    pub fn metric_list(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("metrics")?;
        if !call.arguments.is_empty() {
            throwf!("metrics.list: no arguments are accepted");
        }
        let rt = self.metric_runtime()?;
        let snapshot: veer_gocompat::json::GoSlice<PluginMetricState> = rt.plugin_metric_snapshot(self.plugin().id()).into();
        Ok(Value::opaque("Array", GoValue::dynamic(snapshot)))
    }

    /// Go `metricRuntime`.
    fn metric_runtime(&self) -> HostResult<std::sync::Arc<PluginControlManager>> {
        match self.runtime() {
            Some(rt) => Ok(rt),
            None => throwf!("plugin metrics runtime is unavailable"),
        }
    }
}

/// Go `metricNameArg`.
fn metric_name_arg(value: &Value, api: &str) -> HostResult<String> {
    if value.is_undefined() || value.is_null() {
        throwf!("{api}: metric name is required");
    }
    let GoValue::String(exported) = value.export() else { throwf!("{api}: metric name must be a string") };
    let name = go_trim_space(&exported).to_string();
    if !plugin_metric_name_matches(&name) {
        throwf!("{api}: metric name must match {PLUGIN_METRIC_NAME_PATTERN}");
    }
    Ok(name)
}

/// Go `metricNumberArg`.
fn metric_number_arg(value: &Value, api: &str) -> HostResult<f64> {
    match plugin_metric_number(value) {
        Some(number) if number.is_finite() => Ok(number),
        _ => throwf!("{api}: metric value must be a finite number"),
    }
}

/// Go `pluginMetricNumber`: the exported value when it is a number.
pub fn plugin_metric_number(value: &Value) -> Option<f64> {
    if value.is_undefined() || value.is_null() {
        return None;
    }
    match value.export() {
        GoValue::Float(f) => Some(f),
        GoValue::Int(i) => Some(i as f64),
        GoValue::Uint(u) => Some(u as f64),
        GoValue::Number(n) => veer_gocompat::strconv::parse_float(&n.0, 64).ok(),
        _ => None,
    }
}

/// Go `pluginMetricValueIsLabels`.
fn plugin_metric_value_is_labels(value: &Value) -> bool {
    if value.is_undefined() || value.is_null() {
        return false;
    }
    matches!(value.export(), GoValue::Object(_))
}

/// Go `metricLabelsArg`.
fn metric_labels_arg(value: &Value, api: &str) -> HostResult<Option<BTreeMap<String, String>>> {
    if value.is_undefined() || value.is_null() {
        return Ok(None);
    }
    let obj = value.to_object()?;
    if obj.class_name() != "Object" {
        throwf!("{api}: labels must be a plain object");
    }
    let keys = obj.keys();
    if keys.len() > PLUGIN_METRIC_MAX_LABELS_PER_SERIES {
        throwf!("{api}: labels exceed the limit of {PLUGIN_METRIC_MAX_LABELS_PER_SERIES}");
    }
    let mut labels = BTreeMap::new();
    for raw_key in keys {
        let key = go_trim_space(&raw_key).to_string();
        if key != raw_key || !plugin_metric_label_key_matches(&key) {
            throwf!("{api}: label name {} must match {PLUGIN_METRIC_LABEL_KEY_PATTERN}", veer_gocompat::fmt::quote(&raw_key));
        }
        let raw_value = obj.get(&raw_key).unwrap_or(Value::Undefined);
        let GoValue::String(label) = raw_value.export() else {
            throwf!("{api}: label {} value must be a string", veer_gocompat::fmt::quote(&key))
        };
        if label.len() > PLUGIN_METRIC_MAX_LABEL_VALUE_BYTES {
            throwf!(
                "{api}: label {} value must be valid UTF-8 and at most {PLUGIN_METRIC_MAX_LABEL_VALUE_BYTES} bytes",
                veer_gocompat::fmt::quote(&key)
            );
        }
        labels.insert(key, label);
    }
    Ok(Some(labels))
}

impl PluginControlManager {
    /// Go `updatePluginMetric`: adds `value` to a counter (`add`) or sets a
    /// gauge; the series' new value.
    pub fn update_plugin_metric(
        &self,
        plugin_id: &str,
        name: &str,
        type_name: &str,
        mut value: f64,
        labels: Option<&BTreeMap<String, String>>,
        add: bool,
    ) -> Result<f64> {
        if !value.is_finite() {
            return Err(anyhow!("metric value must be finite"));
        }
        let key = plugin_metric_series_key(name, labels);
        let mut metrics = self.ext.metrics.lock();
        let series = metrics.entry(plugin_id.to_string()).or_default();
        let mut current = match series.get(&key) {
            Some(current) if current.type_name != type_name => {
                return Err(anyhow!("metric {name} with these labels is already a {}", current.type_name));
            }
            Some(current) => current.clone(),
            None => {
                if series.len() >= PLUGIN_METRIC_MAX_SERIES_PER_PLUGIN {
                    return Err(anyhow!("metric series limit reached: {PLUGIN_METRIC_MAX_SERIES_PER_PLUGIN}"));
                }
                if !series.values().any(|metric| metric.name == name) && plugin_metric_name_count(series) >= PLUGIN_METRIC_MAX_NAMES_PER_PLUGIN {
                    return Err(anyhow!("metric name limit reached: {PLUGIN_METRIC_MAX_NAMES_PER_PLUGIN}"));
                }
                PluginMetricSeries { name: name.to_string(), type_name: type_name.to_string(), labels: labels.cloned().unwrap_or_default(), ..Default::default() }
            }
        };
        if add {
            value += current.value;
            if !value.is_finite() {
                return Err(anyhow!("metric value overflow"));
            }
        }
        current.value = value;
        current.updated_at = GoTime::now().utc();
        series.insert(key, current);
        Ok(value)
    }

    /// Go `deletePluginMetric`: one series (labels given) or every series
    /// of the name; how many were deleted.
    pub fn delete_plugin_metric(&self, plugin_id: &str, name: &str, labels: Option<&BTreeMap<String, String>>, labels_provided: bool) -> usize {
        let mut metrics = self.ext.metrics.lock();
        let Some(series) = metrics.get_mut(plugin_id) else { return 0 };
        let deleted = if labels_provided {
            usize::from(series.remove(&plugin_metric_series_key(name, labels)).is_some())
        } else {
            let before = series.len();
            series.retain(|_, metric| metric.name != name);
            before - series.len()
        };
        if series.is_empty() && (deleted > 0 || !labels_provided) {
            metrics.remove(plugin_id);
        }
        deleted
    }

    /// Go `clearPluginMetrics`: how many series were removed.
    pub fn clear_plugin_metrics(&self, plugin_id: &str) -> usize {
        self.ext.metrics.lock().remove(plugin_id).map(|series| series.len()).unwrap_or(0)
    }

    /// Go `clearInactivePluginMetrics`: drops the metrics of plugins no
    /// longer active or without the metrics permission.
    pub fn clear_inactive_plugin_metrics(&self, active: &BTreeMap<String, LoadedPlugin>) {
        self.ext.metrics.lock().retain(|plugin_id, _| active.get(plugin_id).is_some_and(|plugin| plugin_control_has_permission(plugin, "metrics")));
    }

    /// Go `clearAllPluginMetrics`.
    pub fn clear_all_plugin_metrics(&self) {
        self.ext.metrics.lock().clear();
    }

    /// Go `pluginMetricSnapshot`: the plugin's series sorted by name, type
    /// and labels.
    pub fn plugin_metric_snapshot(&self, plugin_id: &str) -> Vec<PluginMetricState> {
        let mut out: Vec<PluginMetricState> = {
            let metrics = self.ext.metrics.lock();
            let Some(series) = metrics.get(plugin_id) else { return Vec::new() };
            series
                .values()
                .map(|metric| PluginMetricState {
                    name: metric.name.clone(),
                    r#type: metric.type_name.clone(),
                    value: metric.value,
                    labels: clone_plugin_metric_labels(&metric.labels),
                    updated_at: if metric.updated_at.is_zero() { String::new() } else { metric.updated_at.utc().format_rfc3339_nano() },
                })
                .collect()
        };
        out.sort_by(|left, right| {
            left.name.cmp(&right.name).then_with(|| left.r#type.cmp(&right.r#type)).then_with(|| {
                let left_labels: BTreeMap<String, String> = left.labels.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                let right_labels: BTreeMap<String, String> = right.labels.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                plugin_metric_series_key(&left.name, Some(&left_labels)).cmp(&plugin_metric_series_key(&right.name, Some(&right_labels)))
            })
        });
        out
    }
}

/// Go `pluginMetricSeriesKey`: the name and the sorted labels,
/// length-prefixed so no two label sets collide.
pub fn plugin_metric_series_key(name: &str, labels: Option<&BTreeMap<String, String>>) -> String {
    let mut out = name.to_string();
    for (key, value) in labels.into_iter().flatten() {
        out.push('\0');
        out.push_str(&key.len().to_string());
        out.push(':');
        out.push_str(key);
        out.push('=');
        out.push_str(&value.len().to_string());
        out.push(':');
        out.push_str(value);
    }
    out
}

/// Go `pluginMetricNameCount`.
fn plugin_metric_name_count(series: &HashMap<String, PluginMetricSeries>) -> usize {
    series.values().map(|metric| metric.name.as_str()).collect::<HashSet<_>>().len()
}

/// Go `clonePluginMetricLabels`: nil for no labels.
fn clone_plugin_metric_labels(labels: &BTreeMap<String, String>) -> GoMap<String, String> {
    if labels.is_empty() {
        return GoMap::nil();
    }
    GoMap::from(labels.clone())
}

/// Go `metricLabelsArg`'s value check: hostvalue strings are always valid
/// UTF-8 here, so only the byte bound remains.
#[allow(dead_code)]
fn plugin_metric_label_value_valid(label: &str) -> bool {
    label.len() <= PLUGIN_METRIC_MAX_LABEL_VALUE_BYTES
}

/// `h.vm.ToValue(value)` of a metric value.
#[allow(dead_code)]
fn metric_value(value: f64) -> Value {
    hv::to_value(GoValue::Float(value))
}

#[cfg(test)]
mod tests;
