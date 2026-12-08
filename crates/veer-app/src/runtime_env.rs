//! Port of internal/app/runtime_env.go.

/// Go `preferredEnvironmentValue`: the primary variable when it is set
/// (even empty), the legacy one otherwise; trimmed.
pub fn preferred_environment_value(primary: &str, legacy: &str) -> String {
    if let Some(value) = std::env::var_os(primary) {
        return crate::config::go_trim_space(&value.to_string_lossy()).to_string();
    }
    let legacy = std::env::var_os(legacy).map(|v| v.to_string_lossy().into_owned()).unwrap_or_default();
    crate::config::go_trim_space(&legacy).to_string()
}
