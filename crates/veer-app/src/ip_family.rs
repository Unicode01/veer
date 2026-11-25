//! Port of internal/app/ip_family.go.
//!
//! RIIR (3a): the NAT port range wrappers config loading needs; the rest of
//! the file follows in group 3a.

pub use veer_sys::netutil::{
    KERNEL_DEFAULT_NAT_PORT_MAX, KERNEL_DEFAULT_NAT_PORT_MIN, KERNEL_MAXIMUM_ALLOWED_NAT_PORT,
    KERNEL_MINIMUM_ALLOWED_NAT_PORT,
};

pub fn normalize_kernel_nat_port_range(port_min: i64, port_max: i64) -> anyhow::Result<(i64, i64)> {
    veer_sys::netutil::normalize_kernel_nat_port_range(port_min, port_max)
}

pub fn effective_kernel_nat_port_range(port_min: i64, port_max: i64) -> (i64, i64) {
    veer_sys::netutil::effective_kernel_nat_port_range(port_min, port_max)
}
