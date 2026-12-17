//! Port of internal/app/plugin_control_health.go: the per-handler circuit
//! breaker of a plugin's control runtime (5 consecutive failures open it
//! for 1 s, doubling to 1 min; one recovery probe at a time) and the
//! `control_health` view of the runtime state.
//!
//! Only runtime faults count as failures (a worker that crashed or
//! panicked, a timeout, a broken exchange). A handler that ran and returned
//! an error of its own ([`PluginControlHandlerError`]: a refused request,
//! an upstream that failed) shows a working runtime: it counts as a
//! completed call, so one handler's business errors never shut the
//! handler, or the plugin's other calls through it, out.

use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoSlice;
use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::go_trim_space;
use crate::model::{LoadedPlugin, PluginControlCircuitState, PluginControlHealthState};
use crate::plugin_control_lifecycle::plugin_control_event_key;
use crate::plugin_control_runtime::{PluginControlEvent, PluginControlManager, PLUGIN_CONTROL_MAX_LOG_MESSAGE_BYTES};

#[cfg(test)]
mod tests;

pub const PLUGIN_CONTROL_CIRCUIT_FAILURE_THRESHOLD: i64 = 5;
pub const PLUGIN_CONTROL_CIRCUIT_BASE_BACKOFF: GoDuration = GoDuration::from_secs(1);
pub const PLUGIN_CONTROL_CIRCUIT_MAX_BACKOFF: GoDuration = GoDuration::from_secs(60);

/// Go `pluginControlCircuitRuntime`.
#[derive(Debug, Default, Clone)]
pub struct PluginControlCircuitRuntime {
    pub plugin_id: String,
    pub key: String,
    pub calls: u64,
    pub successes: u64,
    pub failures: u64,
    pub rejected: u64,
    pub consecutive_failures: i64,
    pub open_count: i64,
    pub half_open: bool,
    pub open_until: GoTime,
    pub total_duration: GoDuration,
    pub max_duration: GoDuration,
    pub last_failure_at: GoTime,
    pub last_error: String,
}

/// Go `pluginControlInvocation`.
#[derive(Debug, Clone)]
pub struct PluginControlInvocation {
    pub plugin_id: String,
    pub key: String,
    pub started: GoTime,
    pub tracked: bool,
    pub probe: bool,
}

/// An error a plugin handler returned itself (not a runtime fault).
#[derive(Debug)]
pub struct PluginControlHandlerError(pub String);

impl std::fmt::Display for PluginControlHandlerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PluginControlHandlerError {}

/// Whether `err` is (or wraps) an error a handler returned itself.
pub fn plugin_control_handler_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.downcast_ref::<PluginControlHandlerError>().is_some())
}

fn circuit_map_key(plugin_id: &str, key: &str) -> String {
    format!("{plugin_id}\x00{key}")
}

impl PluginControlManager {
    /// Go `beginPluginControlInvocation`: refused while the handler's
    /// circuit is open or its recovery probe runs.
    pub fn begin_plugin_control_invocation(&self, plugin: &LoadedPlugin, event: &PluginControlEvent, now: GoTime) -> Result<PluginControlInvocation> {
        let mut invocation =
            PluginControlInvocation { plugin_id: plugin.id().to_string(), key: plugin_control_circuit_key(event), started: now.clone(), tracked: false, probe: false };
        if !plugin_control_circuit_tracks(event) || plugin.id().is_empty() {
            return Ok(invocation);
        }
        invocation.tracked = true;
        let mut circuits = self.ext.circuits.lock();
        let circuit = circuits
            .entry(circuit_map_key(plugin.id(), &invocation.key))
            .or_insert_with(|| PluginControlCircuitRuntime { plugin_id: plugin.id().to_string(), key: invocation.key.clone(), ..Default::default() });
        if !circuit.open_until.is_zero() {
            if now.before(&circuit.open_until) {
                circuit.rejected += 1;
                return Err(anyhow!("plugin control circuit {} is open until {}", invocation.key, circuit.open_until.utc().format_rfc3339_nano()));
            }
            if circuit.half_open {
                circuit.rejected += 1;
                return Err(anyhow!("plugin control circuit {} is waiting for its recovery probe", invocation.key));
            }
            circuit.half_open = true;
            invocation.probe = true;
        }
        circuit.calls += 1;
        Ok(invocation)
    }

    /// Go `finishPluginControlInvocation`.
    pub fn finish_plugin_control_invocation(&self, invocation: PluginControlInvocation, call_err: Option<&anyhow::Error>, now: GoTime) {
        if !invocation.tracked {
            return;
        }
        let mut duration = now.sub(&invocation.started);
        if duration.0 < 0 {
            duration = GoDuration(0);
        }
        let mut circuits = self.ext.circuits.lock();
        let Some(circuit) = circuits.get_mut(&circuit_map_key(&invocation.plugin_id, &invocation.key)) else { return };
        circuit.total_duration = GoDuration(circuit.total_duration.0 + duration.0);
        if duration > circuit.max_duration {
            circuit.max_duration = duration;
        }
        let Some(err) = call_err.filter(|err| !plugin_control_handler_error(err)) else {
            circuit.successes += 1;
            circuit.consecutive_failures = 0;
            circuit.open_count = 0;
            circuit.half_open = false;
            circuit.open_until = GoTime::default();
            circuit.last_error.clear();
            return;
        };
        circuit.failures += 1;
        circuit.consecutive_failures += 1;
        circuit.last_failure_at = now.clone();
        circuit.last_error = bounded_plugin_control_health_error(&format!("{err:#}"));
        if !invocation.probe && circuit.consecutive_failures < PLUGIN_CONTROL_CIRCUIT_FAILURE_THRESHOLD {
            return;
        }
        circuit.open_count += 1;
        circuit.half_open = false;
        circuit.open_until = now.add(plugin_control_circuit_backoff(circuit.open_count));
    }

    /// Go `pluginControlHealthSnapshot`.
    pub fn plugin_control_health_snapshot(&self, plugin_id: &str) -> PluginControlHealthState {
        let mut health = PluginControlHealthState { status: "healthy".to_string(), ..Default::default() };
        let now = GoTime::now();
        let mut degraded = false;
        let mut circuits: Vec<PluginControlCircuitState> = Vec::new();
        for circuit in self.ext.circuits.lock().values() {
            if circuit.plugin_id != plugin_id {
                continue;
            }
            let state = plugin_control_circuit_snapshot(circuit, &now);
            health.calls += state.calls;
            health.successes += state.successes;
            health.failures += state.failures;
            health.rejected += state.rejected;
            if state.status == "open" || state.status == "half_open" {
                health.open_circuits += 1;
            }
            if state.consecutive_failures > 0 {
                degraded = true;
            }
            if state.max_duration_ms > health.max_duration_ms {
                health.max_duration_ms = state.max_duration_ms;
            }
            if state.last_failure_at > health.last_failure_at {
                health.last_failure_at = state.last_failure_at.clone();
                health.last_error = state.last_error.clone();
            }
            circuits.push(state);
        }
        if health.calls > 0 {
            health.failure_rate = health.failures as f64 / health.calls as f64;
            let total: f64 = circuits.iter().map(|circuit| circuit.average_duration_ms * circuit.calls as f64).sum();
            health.average_duration_ms = total / health.calls as f64;
        }
        if health.open_circuits > 0 {
            health.status = "quarantined".to_string();
        } else if degraded {
            health.status = "degraded".to_string();
        }
        let (entries, dropped) = pending::plugin_log_counts(self, plugin_id);
        health.log_entries = entries;
        health.dropped_logs = dropped;
        circuits.sort_by(|a, b| a.key.cmp(&b.key));
        health.circuits = GoSlice::appended(circuits);
        health
    }

    /// Go `reconcilePluginControlCircuits`: the circuits of plugins no
    /// longer registered, new, or whose version or files changed are
    /// dropped.
    pub fn reconcile_plugin_control_circuits(&self, previous: Option<&BTreeMap<String, LoadedPlugin>>, current: &BTreeMap<String, LoadedPlugin>) {
        self.ext.circuits.lock().retain(|_, circuit| {
            let before = previous.and_then(|previous| previous.get(&circuit.plugin_id));
            let after = current.get(&circuit.plugin_id);
            match (before, after) {
                (Some(before), Some(after)) => {
                    before.plugin_manifest__version == after.plugin_manifest__version && before.source_fingerprint == after.source_fingerprint
                }
                _ => false,
            }
        });
    }

    /// Go `clearPluginControlCircuits`.
    pub fn clear_plugin_control_circuits(&self, plugin_id: &str) {
        self.ext.circuits.lock().retain(|_, circuit| circuit.plugin_id != plugin_id);
    }

    /// Go `clearAllPluginControlCircuits`.
    pub fn clear_all_plugin_control_circuits(&self) {
        self.ext.circuits.lock().clear();
    }
}

/// Go `pluginControlCircuitTracks`: registration, deactivation, migrations
/// and upgrade hooks do not count.
pub fn plugin_control_circuit_tracks(event: &PluginControlEvent) -> bool {
    !matches!(
        event.kind.as_str(),
        "" | "register" | "deactivate" | "resource_migrate" | "ebpf_state_migrate" | "upgrade_probe" | "upgrade_restore" | "upgrade_snapshot"
    )
}

/// Go `pluginControlCircuitKey`.
pub fn plugin_control_circuit_key(event: &PluginControlEvent) -> String {
    match event.kind.as_str() {
        "event" => {
            if let Some(bus) = &event.bus_event {
                let mut key = format!("event:{}", bus.topic);
                if !bus.subscription_id.is_empty() {
                    key.push(':');
                    key.push_str(&bus.subscription_id);
                }
                return key;
            }
        }
        "worker" => {
            if let Some(worker) = &event.worker {
                return format!("worker:{}:{}", worker.name, worker.handler);
            }
        }
        _ => {}
    }
    plugin_control_event_key(event)
}

/// Go `pluginControlCircuitBackoff`.
pub fn plugin_control_circuit_backoff(open_count: i64) -> GoDuration {
    let open_count = open_count.max(1);
    let mut delay = PLUGIN_CONTROL_CIRCUIT_BASE_BACKOFF;
    let mut i = 1;
    while i < open_count && delay < PLUGIN_CONTROL_CIRCUIT_MAX_BACKOFF {
        if delay.0 > PLUGIN_CONTROL_CIRCUIT_MAX_BACKOFF.0 / 2 {
            return PLUGIN_CONTROL_CIRCUIT_MAX_BACKOFF;
        }
        delay = GoDuration(delay.0 * 2);
        i += 1;
    }
    if delay > PLUGIN_CONTROL_CIRCUIT_MAX_BACKOFF {
        return PLUGIN_CONTROL_CIRCUIT_MAX_BACKOFF;
    }
    delay
}

/// Go `boundedPluginControlHealthError` (a cut inside a UTF-8 sequence
/// shows as Go's JSON would show it).
pub fn bounded_plugin_control_health_error(message: &str) -> String {
    let message = go_trim_space(message);
    if message.len() <= PLUGIN_CONTROL_MAX_LOG_MESSAGE_BYTES {
        return message.to_string();
    }
    format!("{}...<truncated>", String::from_utf8_lossy(&message.as_bytes()[..PLUGIN_CONTROL_MAX_LOG_MESSAGE_BYTES]))
}

fn duration_ms(d: GoDuration) -> f64 {
    d.0 as f64 / 1_000_000.0
}

/// Go `pluginControlCircuitSnapshot`.
pub fn plugin_control_circuit_snapshot(circuit: &PluginControlCircuitRuntime, now: &GoTime) -> PluginControlCircuitState {
    let mut state = PluginControlCircuitState {
        key: circuit.key.clone(),
        status: "closed".to_string(),
        calls: circuit.calls,
        successes: circuit.successes,
        failures: circuit.failures,
        rejected: circuit.rejected,
        consecutive_failures: circuit.consecutive_failures,
        max_duration_ms: duration_ms(circuit.max_duration),
        last_error: circuit.last_error.clone(),
        ..Default::default()
    };
    if circuit.calls > 0 {
        state.failure_rate = circuit.failures as f64 / circuit.calls as f64;
        state.average_duration_ms = duration_ms(circuit.total_duration) / circuit.calls as f64;
    }
    if !circuit.open_until.is_zero() {
        state.open_until = circuit.open_until.utc().format_rfc3339_nano();
        state.status = if circuit.half_open || !now.before(&circuit.open_until) { "half_open" } else { "open" }.to_string();
    }
    if !circuit.last_failure_at.is_zero() {
        state.last_failure_at = circuit.last_failure_at.utc().format_rfc3339_nano();
    }
    state
}

/// Items of other groups' Go files the health view reads.
pub mod pending {
    use super::*;

    /// Go `pluginLogState`'s entry and drop counts (plugin_control_logs.go).
    pub fn plugin_log_counts(rt: &PluginControlManager, plugin_id: &str) -> (u64, u64) {
        let state = crate::plugin_control_logs::plugin_log_state(rt, plugin_id);
        (state.entries, state.dropped)
    }
}
