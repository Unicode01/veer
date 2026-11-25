//! Port of internal/app/kernel_runtime.go.
//!
//! RIIR (3a): only the engine names and engine-order normalization that
//! config loading needs are ported so far; group 3b-1 ports the rest.

use veer_gocompat::json::GoSlice;

pub const KERNEL_ENGINE_XDP: &str = "xdp";
pub const KERNEL_ENGINE_TC: &str = "tc";

pub fn default_kernel_engine_order() -> GoSlice<String> {
    GoSlice::from_vec(vec![KERNEL_ENGINE_TC.to_string()])
}

pub fn normalize_kernel_engine_order(values: &[String]) -> GoSlice<String> {
    if values.is_empty() {
        return default_kernel_engine_order();
    }
    let mut out: Vec<String> = Vec::with_capacity(values.len());
    for raw in values {
        let name = crate::config::go_trim_space(raw).to_lowercase();
        if (name == KERNEL_ENGINE_XDP || name == KERNEL_ENGINE_TC) && !out.contains(&name) {
            out.push(name);
        }
    }
    if out.is_empty() {
        return default_kernel_engine_order();
    }
    GoSlice::from_vec(out)
}
