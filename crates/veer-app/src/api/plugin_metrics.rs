//! Port of internal/app/api_plugin_metrics.go: `/metrics`, the plugins'
//! runtime state in the Prometheus text format 0.0.4 (every family's HELP
//! and TYPE first, then the samples by plugin id, label keys sorted,
//! values like Go's `strconv.FormatFloat(v, 'g', -1, 64)`).

use std::collections::BTreeMap;

use veer_gocompat::fmt::format_float;
use veer_store::Db;

use super::support::Pm;
use crate::gohttp::{Request, ResponseWriter};
use crate::model::{Config, LoadedPlugin, PluginCatalog, PluginMetricState};

/// Go `handlePluginPrometheusMetrics`.
pub fn handle_plugin_prometheus_metrics(w: &mut ResponseWriter, r: &mut Request, cfg: &Config, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "GET" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let catalog = match pm {
        Some(pm) => pm.plugin_catalog_with_config(Some(cfg)),
        None => crate::plugin_dataplane::load_plugin_catalog_with_control_registration_and_state(Some(cfg), db.map(|db| db as &dyn veer_store::RuleStore)),
    };
    let payload = render_plugin_prometheus_metrics(&catalog);
    w.header().set("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
    w.header().set("Cache-Control", "no-store");
    w.write_header(200);
    let _ = w.write(&payload);
}

const FAMILIES: &[(&str, &str, &str)] = &[
    ("veer_plugin_info", "Installed plugin identity and current catalog status.", "gauge"),
    ("veer_plugin_runtime_attached", "Whether the plugin currently has an attached runtime.", "gauge"),
    ("veer_plugin_attachment_count", "Current plugin dataplane attachment count.", "gauge"),
    ("veer_plugin_control_calls_total", "Plugin control handler calls.", "counter"),
    ("veer_plugin_control_failures_total", "Plugin control handler failures.", "counter"),
    ("veer_plugin_control_rejected_total", "Plugin control calls rejected by circuit protection.", "counter"),
    ("veer_plugin_control_open_circuits", "Open plugin control circuits.", "gauge"),
    ("veer_plugin_logs_dropped_total", "Plugin log records dropped by bounded buffering.", "counter"),
    ("veer_plugin_worker_pending_requests", "Pending plugin worker requests.", "gauge"),
    ("veer_plugin_worker_pending_bytes", "Pending plugin worker payload bytes.", "gauge"),
    ("veer_plugin_worker_rejected_total", "Plugin worker requests rejected by queue limits.", "counter"),
    ("veer_plugin_event_delivered_total", "Plugin events delivered successfully.", "counter"),
    ("veer_plugin_event_dropped_total", "Volatile plugin events dropped because queues were full.", "counter"),
    ("veer_plugin_event_rejected_total", "Plugin events rejected by authorization or schema checks.", "counter"),
    ("veer_plugin_event_errors_total", "Plugin event handler delivery errors.", "counter"),
    ("veer_plugin_event_retried_total", "Durable plugin event retries scheduled.", "counter"),
    ("veer_plugin_event_durable_pending", "Durable plugin event deliveries waiting for acknowledgement.", "gauge"),
    ("veer_plugin_event_dead_letters", "Durable plugin event deliveries requiring operator action.", "gauge"),
    ("veer_plugin_operations", "Durable plugin operations by current status.", "gauge"),
    ("veer_plugin_operations_resumable", "Durable plugin operations eligible for replay.", "gauge"),
    ("veer_plugin_operation_bytes", "Encrypted durable plugin operation storage bytes.", "gauge"),
    ("veer_plugin_ring_pending_bytes", "Plugin ring-buffer payload bytes waiting for workers.", "gauge"),
    ("veer_plugin_ring_dropped_records_total", "Plugin ring-buffer records dropped by bounded queues.", "counter"),
    ("veer_plugin_ring_errors_total", "Plugin ring-buffer read and handler errors.", "counter"),
    ("veer_plugin_host_processes", "Plugin worker process count.", "gauge"),
    ("veer_plugin_host_rss_bytes", "Observed RSS of the plugin worker processes.", "gauge"),
    ("veer_plugin_host_restarts_total", "Plugin instance restarts.", "counter"),
    ("veer_plugin_database_bytes", "Plugin resource records estimated SQLite bytes.", "gauge"),
    ("veer_plugin_estimated_map_bytes", "Estimated kernel map memory admitted for the plugin.", "gauge"),
    ("veer_plugin_hook_packets_total", "Packets observed by a plugin dataplane hook.", "counter"),
    ("veer_plugin_hook_bytes_total", "Bytes observed by a plugin dataplane hook.", "counter"),
    ("veer_plugin_hook_dropped_packets_total", "Packets dropped by a plugin dataplane hook.", "counter"),
    ("veer_plugin_hook_tail_call_misses_total", "Tail-call misses at a plugin dataplane hook.", "counter"),
    ("veer_plugin_custom_metric", "Bounded metric series reported by plugin control code.", "gauge"),
];

/// Go `renderPluginPrometheusMetrics`.
pub fn render_plugin_prometheus_metrics(catalog: &PluginCatalog) -> Vec<u8> {
    let mut out = String::new();
    for (name, help, metric_type) in FAMILIES {
        plugin_prometheus_header(&mut out, name, help, metric_type);
    }
    let mut plugins: Vec<&LoadedPlugin> = catalog.plugins.iter().collect();
    // Go sort.Slice by id: catalog IDs are unique.
    plugins.sort_by(|a, b| a.id().cmp(b.id()));
    for plugin in plugins {
        let id = plugin.id().to_string();
        let base = labels(&[("plugin_id", &id)]);
        let sample = |out: &mut String, name: &str, labels: &BTreeMap<String, String>, value: f64| plugin_prometheus_sample(out, name, labels, value);
        sample(
            &mut out,
            "veer_plugin_info",
            &labels(&[
                ("plugin_id", &id),
                ("name", &plugin.plugin_manifest__name),
                ("version", &plugin.plugin_manifest__version),
                ("status", &plugin.status),
                ("stability", &plugin.plugin_manifest__stability),
            ]),
            1.0,
        );
        let runtime = &plugin.runtime;
        sample(&mut out, "veer_plugin_runtime_attached", &base, if runtime.attached { 1.0 } else { 0.0 });
        sample(&mut out, "veer_plugin_attachment_count", &base, runtime.attachment_count as f64);
        if let Some(usage) = plugin.resource_usage.as_deref() {
            sample(&mut out, "veer_plugin_database_bytes", &base, usage.database_bytes as f64);
            sample(&mut out, "veer_plugin_estimated_map_bytes", &base, usage.estimated_map_memory_bytes as f64);
        }
        if let Some(health) = runtime.control_health.as_deref() {
            sample(&mut out, "veer_plugin_control_calls_total", &base, health.calls as f64);
            sample(&mut out, "veer_plugin_control_failures_total", &base, health.failures as f64);
            sample(&mut out, "veer_plugin_control_rejected_total", &base, health.rejected as f64);
            sample(&mut out, "veer_plugin_control_open_circuits", &base, health.open_circuits as f64);
            sample(&mut out, "veer_plugin_logs_dropped_total", &base, health.dropped_logs as f64);
        }
        if let Some(queue) = runtime.worker_queue.as_deref() {
            sample(&mut out, "veer_plugin_worker_pending_requests", &base, queue.pending_requests as f64);
            sample(&mut out, "veer_plugin_worker_pending_bytes", &base, queue.pending_bytes as f64);
            sample(&mut out, "veer_plugin_worker_rejected_total", &base, queue.rejected_requests as f64);
        }
        if let Some(events) = runtime.event_bus.as_deref() {
            sample(&mut out, "veer_plugin_event_delivered_total", &base, events.delivered as f64);
            sample(&mut out, "veer_plugin_event_dropped_total", &base, events.dropped as f64);
            sample(&mut out, "veer_plugin_event_rejected_total", &base, events.rejected as f64);
            sample(&mut out, "veer_plugin_event_errors_total", &base, events.errors as f64);
            sample(&mut out, "veer_plugin_event_retried_total", &base, events.retried as f64);
            sample(&mut out, "veer_plugin_event_durable_pending", &base, events.durable_pending as f64);
            sample(&mut out, "veer_plugin_event_dead_letters", &base, events.dead_letters as f64);
        }
        if let Some(operations) = runtime.operations.as_deref() {
            sample(&mut out, "veer_plugin_operations_resumable", &base, operations.resumable as f64);
            sample(&mut out, "veer_plugin_operation_bytes", &base, operations.bytes as f64);
            for (status, count) in operations.by_status.iter() {
                sample(&mut out, "veer_plugin_operations", &labels(&[("plugin_id", &id), ("status", status)]), *count as f64);
            }
        }
        if let Some(ring) = runtime.ring_buffers.as_deref() {
            sample(&mut out, "veer_plugin_ring_pending_bytes", &base, ring.pending_bytes as f64);
            sample(&mut out, "veer_plugin_ring_dropped_records_total", &base, ring.dropped_records.wrapping_add(ring.read_dropped_records) as f64);
            sample(&mut out, "veer_plugin_ring_errors_total", &base, ring.read_errors.wrapping_add(ring.handler_errors) as f64);
        }
        if let Some(isolation) = runtime.isolation.as_deref() {
            sample(&mut out, "veer_plugin_host_processes", &base, isolation.process_count as f64);
            sample(&mut out, "veer_plugin_host_rss_bytes", &base, isolation.rss_bytes as f64);
            sample(&mut out, "veer_plugin_host_restarts_total", &base, isolation.restart_count as f64);
        }
        for attachment in runtime.attachments.iter() {
            let Some(metrics) = attachment.metrics.as_deref() else { continue };
            let hook_labels = labels(&[
                ("plugin_id", &id),
                ("hook_id", &attachment.hook_id),
                ("engine", &attachment.engine),
                ("interface", &attachment.interface),
                ("attach", &attachment.attach),
                ("stage", &attachment.stage),
            ]);
            sample(&mut out, "veer_plugin_hook_packets_total", &hook_labels, metrics.total.packets as f64);
            sample(&mut out, "veer_plugin_hook_bytes_total", &hook_labels, metrics.total.bytes as f64);
            sample(&mut out, "veer_plugin_hook_dropped_packets_total", &hook_labels, metrics.total.dropped_packets as f64);
            sample(&mut out, "veer_plugin_hook_tail_call_misses_total", &hook_labels, metrics.total.tail_call_misses as f64);
        }
        let mut metrics: Vec<&PluginMetricState> = runtime.metrics.iter().collect();
        // Go sort.Slice (not stable) by name then label key; a series is
        // unique by both, so any order of equal keys prints the same.
        metrics.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| plugin_prometheus_label_key(&a.labels).cmp(&plugin_prometheus_label_key(&b.labels))));
        for metric in metrics {
            if metric.value.is_nan() || metric.value.is_infinite() {
                continue;
            }
            let mut series = labels(&[("plugin_id", &id), ("metric", &metric.name), ("metric_type", &metric.r#type)]);
            for (key, value) in metric.labels.iter() {
                series.insert(format!("label_{}", plugin_prometheus_identifier(key)), value.clone());
            }
            sample(&mut out, "veer_plugin_custom_metric", &series, metric.value);
        }
    }
    out.into_bytes()
}

fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

/// Go `pluginPrometheusHeader`.
pub fn plugin_prometheus_header(out: &mut String, name: &str, help: &str, metric_type: &str) {
    out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {metric_type}\n"));
}

/// Go `pluginPrometheusSample`: label keys sorted (a map in Go).
pub fn plugin_prometheus_sample(out: &mut String, name: &str, labels: &BTreeMap<String, String>, value: f64) {
    out.push_str(name);
    if !labels.is_empty() {
        out.push('{');
        for (i, (key, value)) in labels.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!("{}=\"{}\"", plugin_prometheus_identifier(key), plugin_prometheus_escape_label(value)));
        }
        out.push('}');
    }
    out.push(' ');
    out.push_str(&format_float(value, b'g', -1, 64));
    out.push('\n');
}

/// Go `pluginPrometheusIdentifier`: `[A-Za-z_][A-Za-z0-9_]*`, anything
/// else `_` (per rune, so a multi-byte rune is one `_`).
pub fn plugin_prometheus_identifier(value: &str) -> String {
    let mut out = String::new();
    for (i, r) in value.chars().enumerate() {
        if r.is_ascii_alphabetic() || r == '_' || i > 0 && r.is_ascii_digit() {
            out.push(r);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        return "_".into();
    }
    out
}

/// Go `pluginPrometheusEscapeLabel`.
pub fn plugin_prometheus_escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

/// Go `pluginPrometheusLabelKey`.
pub fn plugin_prometheus_label_key(labels: &veer_gocompat::json::GoMap<String, String>) -> String {
    let mut out = String::new();
    for (key, value) in labels.iter() {
        out.push_str(key);
        out.push('=');
        out.push_str(value);
        out.push('\0');
    }
    out
}
