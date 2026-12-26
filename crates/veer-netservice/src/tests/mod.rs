//! The ported Go tests of internal/netservice and the differential tests
//! against Go-generated fixtures.

pub(crate) mod fixtures;

mod dhcpv4;
mod fuzz;
mod ipv6;
mod ipv6_runtime;

#[cfg(target_os = "linux")]
mod linux;
