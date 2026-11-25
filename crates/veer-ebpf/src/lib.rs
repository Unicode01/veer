//! Loads Veer's eBPF objects the way the Go daemon does with
//! github.com/cilium/ebpf v0.22, for the Rust rewrite (spike, see
//! docs/riir/spike-ebpf.md).
//!
//! aya-obj parses the ELF and BTF and applies relocations; everything that
//! talks to the kernel is our own: the bpf(2) commands in [`sys`] and the
//! rtnetlink messages in [`netlink`]. The parts that only rewrite bytes
//! ([`elf`], [`fold`], [`capacity`]) build and test on any host.

pub mod btf_scan;
pub mod capacity;
pub mod elf;
pub mod error;
pub mod fold;

#[cfg(target_os = "linux")]
pub mod chains;
#[cfg(target_os = "linux")]
pub mod collection;
#[cfg(target_os = "linux")]
pub mod hotrestart;
#[cfg(target_os = "linux")]
pub mod netlink;
#[cfg(target_os = "linux")]
pub mod sys;

pub use error::{Error, Result};
