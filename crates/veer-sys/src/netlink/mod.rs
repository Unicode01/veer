//! The netlink layer of the Rust daemon: what the Go code gets from
//! github.com/vishvananda/netlink v1.3.1, its `nl` package and
//! github.com/vishvananda/netns v0.0.5, hand-rolled so that the requests
//! carry the same bytes and replies decode to the same fields.
//!
//! The message building and parsing ([`nl`], [`link`], [`addr`], [`route`],
//! [`rule`], [`neigh`], [`genl`]) is portable and unit-tested anywhere; the
//! operations that talk to the kernel ([`Handle`] and the free functions
//! mirroring the library's package-level ones, [`subscribe`], [`netns`])
//! are Linux only.
//!
//! Errors are `anyhow::Error` whose chain holds the typed errors Go code
//! tests with `errors.Is`/`errors.As`: [`Errno`] (a `syscall.Errno`),
//! [`DumpInterrupted`] (`netlink.ErrDumpInterrupted`) and
//! [`LinkNotFoundError`]. Use [`errno_is`], [`is_dump_interrupted`] and
//! [`is_link_not_found`]. Where Go returns results together with
//! `ErrDumpInterrupted`, this layer returns the error alone: no Go caller
//! uses the partial results.

use std::fmt;
use std::net::IpAddr;

pub mod addr;
pub mod genl;
pub mod link;
pub mod neigh;
pub mod nl;
pub mod route;
pub mod rule;

#[cfg(target_os = "linux")]
mod handle;
#[cfg(target_os = "linux")]
mod ioctl;
#[cfg(target_os = "linux")]
pub mod netns;
#[cfg(target_os = "linux")]
pub mod socket;
#[cfg(target_os = "linux")]
pub mod subscribe;

#[cfg(target_os = "linux")]
pub use handle::*;

pub use addr::{parse_addr, parse_ipnet, Addr, AddrUpdate};
pub use genl::{GenlFamily, GenlMulticastGroup, GenlOp};
pub use link::{
    Bridge, Link, LinkAttrs, LinkKind, LinkOperState, LinkStatistics, LinkXdp, Macvlan, MacvlanMode, Namespace, Tuntap, Veth, Vlan,
};
pub use neigh::{Ndmsg, Neigh, NeighUpdate};
pub use route::{NexthopInfo, Route, RouteGetOptions, RouteUpdate};
pub use rule::Rule;

pub const FAMILY_ALL: i32 = 0;
pub const FAMILY_V4: i32 = 2;
pub const FAMILY_V6: i32 = 10;
pub const FAMILY_MPLS: i32 = 28;
pub const AF_UNSPEC: i32 = 0;
pub const AF_INET: i32 = 2;
pub const AF_INET6: i32 = 10;
pub const AF_BRIDGE: i32 = 7;

/// Go `netlink.MakeHandle(major, minor)`.
pub const fn make_handle(major: u16, minor: u16) -> u32 {
    (major as u32) << 16 | minor as u32
}

/// Go `nl.GetIPFamily`: IPv4 for nil, 4-byte and IPv4-mapped addresses.
pub fn get_ip_family(ip: Option<&IpAddr>) -> i32 {
    match ip {
        None => FAMILY_V4,
        Some(ip) if crate::goip::to4(ip).is_some() => FAMILY_V4,
        Some(_) => FAMILY_V6,
    }
}

/// A `syscall.Errno`, printed with Go's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Errno(pub i32);

impl fmt::Display for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::errno::errno_text(self.0))
    }
}

impl std::error::Error for Errno {}

/// Go `netlink.ErrDumpInterrupted`: NLM_F_DUMP_INTR was set in a reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DumpInterrupted;

impl fmt::Display for DumpInterrupted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("results may be incomplete or inconsistent")
    }
}

impl std::error::Error for DumpInterrupted {}

/// Go `netlink.LinkNotFoundError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkNotFoundError(pub String);

impl fmt::Display for LinkNotFoundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LinkNotFoundError {}

/// Go `errors.Is(err, syscall.Errno(code))`. `DumpInterrupted` also is
/// EINTR, as in the library.
pub fn errno_is(err: &anyhow::Error, code: i32) -> bool {
    err.chain().any(|e| {
        e.downcast_ref::<Errno>().is_some_and(|errno| errno.0 == code) || (code == 4 && e.downcast_ref::<DumpInterrupted>().is_some())
    })
}

/// The errno in `err`'s chain, if any.
pub fn errno_of(err: &anyhow::Error) -> Option<i32> {
    err.chain().find_map(|e| e.downcast_ref::<Errno>().map(|errno| errno.0))
}

/// Go `errors.Is(err, netlink.ErrDumpInterrupted)`.
pub fn is_dump_interrupted(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.downcast_ref::<DumpInterrupted>().is_some())
}

/// Go `errors.As(err, &netlink.LinkNotFoundError{})`.
pub fn is_link_not_found(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.downcast_ref::<LinkNotFoundError>().is_some())
}

#[cfg(test)]
mod tests;
