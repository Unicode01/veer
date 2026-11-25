//! Port of internal/app/kernel_capacity.go (+ _linux.go).
//!
//! RIIR (3a): only the map-limit normalizers that config loading needs are
//! ported so far; they mirror internal/kernelcap's Normalize*MapLimit, which
//! the Go wrappers call. Group 3b-2 ports the rest and delegates to the
//! kernelcap port in veer-sys once it exists.

/// Go `kernelcap.NormalizeRulesMapLimit`.
pub fn normalize_kernel_rules_map_limit(limit: i64) -> i64 {
    limit.max(0)
}

/// Go `kernelcap.NormalizeFlowsMapLimit`.
pub fn normalize_kernel_flows_map_limit(limit: i64) -> i64 {
    limit.max(0)
}

/// Go `kernelcap.NormalizeNATMapLimit`.
pub fn normalize_kernel_nat_map_limit(limit: i64) -> i64 {
    limit.max(0)
}
