//! Ports of the small system packages under internal/, one module each.

// Wired by the coordinator while the sys agent was stopped (usage limit);
// netlink/ and the other modules are added when they are finished.
pub mod errno;
pub mod goip;
pub mod netutil;
