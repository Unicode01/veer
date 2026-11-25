//! Port of internal/app/plugin_runtime.go.
//!
//! RIIR (3a): only the constants config loading needs are ported so far;
//! group 3c-3 ports the rest.

pub const DEFAULT_PLUGINS_DIR: &str = "plugins";

pub const PLUGIN_SANDBOX_LEVEL_NONE: &str = "none";
pub const PLUGIN_SANDBOX_LEVEL_MINIMAL: &str = "minimal";
pub const PLUGIN_SANDBOX_LEVEL_PARTIAL: &str = "partial";
pub const PLUGIN_SANDBOX_LEVEL_FULL: &str = "full";
