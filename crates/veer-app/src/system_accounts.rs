//! Port of internal/app/system_accounts.go.
//!
//! RIIR (3a): only the helpers config loading needs are ported so far;
//! group 3d-3 ports the rest.

pub const SYSTEM_ACCOUNT_NAME_MAX_BYTES: usize = 256;

pub fn valid_system_account_name(name: &str) -> bool {
    if name.is_empty() || name.len() > SYSTEM_ACCOUNT_NAME_MAX_BYTES {
        return false;
    }
    if name.chars().any(|r| r == ':' || r == ',' || r == '/' || r.is_whitespace() || r.is_control()) {
        return false;
    }
    !name.starts_with('+') && !name.starts_with('-')
}

pub fn contains_string(values: &[String], want: &str) -> bool {
    values.iter().any(|value| value == want)
}
