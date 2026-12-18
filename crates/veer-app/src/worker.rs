//! What the user-space worker processes are made of: the rule workers
//! ([`rule`], `--worker`), the range workers (range_worker.rs,
//! `--range-worker`) and the shared proxy of the sites (shared_proxy.rs,
//! `--shared-proxy`). Port of internal/app/worker.go.
//!
//! Go's goroutines become tokio tasks on a multi-thread runtime the entry
//! point builds. The IPC client is [`ipc`]; Go's `net` listen/dial behaviour
//! is [`gonet`], which the plugin host's sockets use as well; the copy loops
//! are [`tcp_relay`]. The rule and range workers (the `userspace-forward`
//! feature) share one engine ([`engine`]).

#[cfg(feature = "userspace-forward")]
pub mod engine;
pub mod gonet;
#[cfg(any(feature = "userspace-forward", feature = "sites"))]
pub mod ipc;
#[cfg(feature = "userspace-forward")]
pub mod rule;
#[cfg(any(feature = "userspace-forward", feature = "sites"))]
mod shared;
#[cfg(any(feature = "userspace-forward", feature = "sites"))]
pub mod tcp_relay;

pub use crate::run::compute_binary_hash;
#[cfg(feature = "userspace-forward")]
pub use rule::*;
#[cfg(any(feature = "userspace-forward", feature = "sites"))]
pub use shared::*;

#[cfg(all(test, any(feature = "userspace-forward", feature = "sites")))]
pub(crate) mod test_support;
