//! Port of internal/app/plugin_host_runtime.go: the failure state of a
//! plugin's isolated instance (restart backoff, restart counts, the last
//! error) and the isolation view of the runtime status.

use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::go_trim_space;
use crate::model::PluginControlIsolationState;
use crate::plugin_control_runtime::{PluginControlManager, PluginControlVM};
use crate::plugin_host_protocol::PLUGIN_HOST_MAX_ERROR_BYTES;

pub const PLUGIN_HOST_RESTART_MIN_BACKOFF: Duration = Duration::from_millis(250);
pub const PLUGIN_HOST_RESTART_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Go `errPluginHostProcessExited`: a handler failure that left the
/// plugin's instance unusable (its worker exited or it panicked); the next
/// message starts a fresh instance, after the restart backoff. The value
/// carries the full text (`plugin process exited` or `plugin process
/// exited: <cause>`); its presence in a chain is Go's `errors.Is`.
#[derive(Debug, Clone)]
pub struct PluginHostProcessExited {
    pub text: String,
}

impl std::fmt::Display for PluginHostProcessExited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for PluginHostProcessExited {}

const ERR_PLUGIN_HOST_PROCESS_EXITED: &str = "plugin process exited";

/// Go `errPluginHostProcessExited` itself.
pub fn err_plugin_host_process_exited() -> anyhow::Error {
    anyhow::Error::new(PluginHostProcessExited { text: ERR_PLUGIN_HOST_PROCESS_EXITED.to_string() })
}

/// Go `pluginHostProcessError`.
pub fn plugin_host_process_error(err: Option<anyhow::Error>) -> anyhow::Error {
    match err {
        None => err_plugin_host_process_exited(),
        Some(err) if plugin_host_fatal_error(&err) => err,
        Some(err) => anyhow::Error::new(PluginHostProcessExited { text: format!("{ERR_PLUGIN_HOST_PROCESS_EXITED}: {err:#}") }),
    }
}

/// Go `pluginHostFatalError`: `errors.Is(err, errPluginHostProcessExited)`.
pub fn plugin_host_fatal_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.downcast_ref::<PluginHostProcessExited>().is_some())
}

/// Go `boundedPluginHostError`.
pub fn bounded_plugin_host_error(message: &str) -> String {
    let message = go_trim_space(message);
    if message.is_empty() {
        return "plugin host request failed".to_string();
    }
    if message.len() <= PLUGIN_HOST_MAX_ERROR_BYTES {
        return message.to_string();
    }
    format!("{}...<truncated>", String::from_utf8_lossy(&message.as_bytes()[..PLUGIN_HOST_MAX_ERROR_BYTES]))
}

/// Go `pluginHostPlatformLabel`.
pub fn plugin_host_platform_label() -> String {
    format!("{}/{}", crate::host_summary::GOOS, crate::host_summary::GOARCH)
}

/// Go `time.Duration.Round(time.Millisecond)`.
fn round_to_millisecond(d: GoDuration) -> GoDuration {
    let ns = d.0;
    let m = 1_000_000i64;
    let r = ns % m;
    if ns < 0 {
        let r = -r;
        if r + r < m {
            return GoDuration(ns + r);
        }
        return GoDuration(ns.checked_sub(m - r).unwrap_or(i64::MIN));
    }
    if r + r < m {
        return GoDuration(ns - r);
    }
    GoDuration(ns.checked_add(m - r).unwrap_or(i64::MAX))
}

impl PluginControlVM {
    /// Go `pluginHostRestartAllowed`.
    pub fn plugin_host_restart_allowed(&self, now: Instant) -> Result<()> {
        let current = self.current.lock();
        let Some((after, after_wall)) = &current.host_restart_after else { return Ok(()) };
        if now >= *after {
            return Ok(());
        }
        Err(anyhow!(
            "plugin restart backoff active for {} (until {})",
            round_to_millisecond(GoTime::until(after_wall)).go_string(),
            after_wall.utc().format_rfc3339_nano()
        ))
    }

    /// How much longer the restart backoff holds back a new instance (zero
    /// when it does not).
    pub fn plugin_host_restart_wait(&self, now: Instant) -> Duration {
        self.current.lock().host_restart_after.as_ref().map(|(after, _)| after.saturating_duration_since(now)).unwrap_or_default()
    }

    /// Go `notePluginHostStarted`.
    pub fn note_plugin_host_started(&self) {
        let mut current = self.current.lock();
        if current.host_ever_started {
            current.host_restart_count += 1;
        } else {
            current.host_ever_started = true;
        }
    }

    /// Go `notePluginHostFailure`.
    pub fn note_plugin_host_failure(&self, err: Option<&anyhow::Error>) {
        let Some(err) = err else { return };
        let mut current = self.current.lock();
        current.host_failure_count += 1;
        let shift = (current.host_failure_count - 1).min(16) as u32;
        let delay = (PLUGIN_HOST_RESTART_MIN_BACKOFF * (1u32 << shift)).min(PLUGIN_HOST_RESTART_MAX_BACKOFF);
        current.host_restart_after = Some((Instant::now() + delay, GoTime::now().add(GoDuration::from_std(delay))));
        current.host_last_error = bounded_plugin_host_error(&format!("{err:#}"));
    }

    /// Go `notePluginHostSuccess`.
    pub fn note_plugin_host_success(&self) {
        let mut current = self.current.lock();
        current.host_failure_count = 0;
        current.host_restart_after = None;
    }
}

/// Go `notePluginHostFailure` as the VM loop calls it.
pub fn note_plugin_host_failure(vm: &PluginControlVM, err: Option<&anyhow::Error>) {
    vm.note_plugin_host_failure(err);
}

/// Go `notePluginHostSuccess` as the VM loop calls it.
pub fn note_plugin_host_success(vm: &PluginControlVM) {
    vm.note_plugin_host_success();
}

impl PluginControlManager {
    /// Go `pluginHostIsolationSnapshot`: the worker processes that run a
    /// plugin's instances and how often those instances were restarted. A
    /// shared worker's memory counts for every plugin it runs.
    pub fn plugin_host_isolation_snapshot(&self, plugin_id: &str) -> PluginControlIsolationState {
        let mut state = PluginControlIsolationState { enabled: true, platform: plugin_host_platform_label(), ..Default::default() };
        let vms = {
            let st = self.mu.lock();
            let mut vms = Vec::new();
            for vm in st.control_vms.iter().flat_map(|vms| vms.values()) {
                if vm.plugin_id == plugin_id {
                    vms.push(vm.clone());
                }
            }
            for vm in st.plugin_workers.iter().flat_map(|vms| vms.values()) {
                if vm.plugin_id == plugin_id {
                    vms.push(vm.clone());
                }
            }
            vms
        };
        let pool = self.ext.native_pool.clone();
        let mut pids: Vec<i64> = Vec::new();
        let mut backoff_until = parse_plugin_host_runtime_time(&state.restart_backoff_until);
        for vm in vms {
            let current = vm.current.lock();
            state.restart_count += current.host_restart_count;
            if let Some((_, after)) = &current.host_restart_after {
                if after.after(&backoff_until) {
                    state.restart_backoff_until = after.utc().format_rfc3339_nano();
                    backoff_until = parse_plugin_host_runtime_time(&state.restart_backoff_until);
                }
            }
            if !current.host_last_error.is_empty() {
                state.last_error = current.host_last_error.clone();
            }
        }
        if let Some(pool) = pool {
            for worker in pool.snapshot() {
                if !worker.plugins.iter().any(|plugin| plugin == plugin_id) {
                    continue;
                }
                state.process_count += 1;
                if worker.pid > 0 {
                    pids.push(worker.pid);
                }
                state.rss_bytes += worker.rss_bytes;
            }
        }
        pids.sort();
        state.pids = if pids.is_empty() { veer_gocompat::json::GoSlice::nil() } else { pids.into() };
        state
    }
}

/// Go `parsePluginHostRuntimeTime` (the zero time when it does not parse).
pub fn parse_plugin_host_runtime_time(value: &str) -> GoTime {
    GoTime::parse("2006-01-02T15:04:05.999999999Z07:00", value).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_errors_wrap_once() {
        let base = plugin_host_process_error(None);
        assert_eq!(format!("{base:#}"), "plugin process exited");
        assert!(plugin_host_fatal_error(&base));
        let wrapped = plugin_host_process_error(Some(anyhow!("plugin worker shared exited")));
        assert_eq!(format!("{wrapped:#}"), "plugin process exited: plugin worker shared exited");
        let again = plugin_host_process_error(Some(wrapped));
        assert_eq!(format!("{again:#}"), "plugin process exited: plugin worker shared exited");
        let context = anyhow::Error::from(PluginHostProcessExited { text: "plugin process exited: x".into() }).context("outer");
        assert!(plugin_host_fatal_error(&context));
        assert!(!plugin_host_fatal_error(&anyhow!("plugin process exited")));
    }

    #[test]
    fn bounded_errors() {
        assert_eq!(bounded_plugin_host_error("  "), "plugin host request failed");
        assert_eq!(bounded_plugin_host_error(" x\n"), "x");
        let long = "a".repeat(PLUGIN_HOST_MAX_ERROR_BYTES + 3);
        assert_eq!(bounded_plugin_host_error(&long), format!("{}...<truncated>", "a".repeat(PLUGIN_HOST_MAX_ERROR_BYTES)));
    }

    #[test]
    fn round_like_go() {
        assert_eq!(round_to_millisecond(GoDuration(1_499_999)).0, 1_000_000);
        assert_eq!(round_to_millisecond(GoDuration(1_500_000)).0, 2_000_000);
        assert_eq!(round_to_millisecond(GoDuration(-1_500_000)).0, -2_000_000);
        assert_eq!(round_to_millisecond(GoDuration(249_600_000)).go_string(), "250ms");
    }
}
