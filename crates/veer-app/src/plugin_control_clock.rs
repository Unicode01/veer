//! Port of internal/app/plugin_control_clock.go, plugin_control_clock_linux.go
//! and plugin_control_clock_other.go: `ebpf.monotonicMs()`.

use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::GoValue;

use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost};

impl PluginControlHost {
    /// Go `ebpfMonotonicMs`: CLOCK_MONOTONIC in milliseconds, the clock
    /// `bpf_ktime_get_ns()` reads, so control code can compare it with
    /// ktime nanoseconds an eBPF program stored (divided by 1e6). The value
    /// may carry a fractional part.
    pub fn ebpf_monotonic_ms(&self, _call: &FunctionCall) -> HostResult<Value> {
        {
            let st = self.state.lock();
            if st.registration_phase {
                throwf!("ebpf.monotonicMs is unavailable during plugin registration");
            }
            if st.migration_phase {
                throwf!("ebpf.monotonicMs is unavailable during plugin resource migration");
            }
            if st.upgrade_phase {
                throwf!("ebpf.monotonicMs is unavailable during plugin upgrade snapshot/restore");
            }
        }
        match plugin_monotonic_nanoseconds() {
            Ok(nanoseconds) => Ok(hv::to_value(GoValue::Float(nanoseconds as f64 / 1e6))),
            Err(err) => throwf!("ebpf.monotonicMs: {err}"),
        }
    }
}

/// Go `pluginMonotonicNanoseconds` (plugin_control_clock_linux.go):
/// CLOCK_MONOTONIC, the clock behind `bpf_ktime_get_ns()`.
#[cfg(target_os = "linux")]
pub fn plugin_monotonic_nanoseconds() -> std::io::Result<i64> {
    let ts = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    Ok(ts.tv_sec * 1_000_000_000 + ts.tv_nsec)
}

/// Go `pluginMonotonicNanoseconds` (plugin_control_clock_other.go): no eBPF
/// clock to match off Linux; monotonic, counting from the first call (Go
/// counted from process start).
#[cfg(not(target_os = "linux"))]
pub fn plugin_monotonic_nanoseconds() -> std::io::Result<i64> {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    Ok(EPOCH.get_or_init(std::time::Instant::now).elapsed().as_nanos() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go TestPluginMonotonicMsUsesTheBPFClockDomain.
    #[test]
    fn plugin_monotonic_ms_uses_the_bpf_clock_domain() {
        let first = plugin_monotonic_nanoseconds().unwrap();
        let second = plugin_monotonic_nanoseconds().unwrap();
        assert!(first >= 0 && second >= first, "monotonic clock = {first} then {second}");
    }
}
