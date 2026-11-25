//! Port of internal/app/dataplane.go.
//!
//! RIIR (3a): only the rule-engine constants and preference helpers that
//! config loading needs are ported so far; group 3b-6 ports the rest.

use crate::config::go_trim_space;

pub const RULE_ENGINE_AUTO: &str = "auto";
pub const RULE_ENGINE_USERSPACE: &str = "userspace";
pub const RULE_ENGINE_KERNEL: &str = "kernel";
pub const KERNEL_FLOWS_MAP_LIMIT: i64 = 262144;

pub fn normalize_rule_engine_preference(value: &str) -> String {
    let lowered = go_trim_space(value).to_lowercase();
    match lowered.as_str() {
        "" | RULE_ENGINE_AUTO => RULE_ENGINE_AUTO.to_string(),
        RULE_ENGINE_USERSPACE => RULE_ENGINE_USERSPACE.to_string(),
        RULE_ENGINE_KERNEL => RULE_ENGINE_KERNEL.to_string(),
        _ => lowered,
    }
}

pub fn is_valid_rule_engine_preference(value: &str) -> bool {
    matches!(
        normalize_rule_engine_preference(value).as_str(),
        RULE_ENGINE_AUTO | RULE_ENGINE_USERSPACE | RULE_ENGINE_KERNEL
    )
}
