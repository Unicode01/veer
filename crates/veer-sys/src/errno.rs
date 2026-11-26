//! Go `syscall.Errno.Error()` texts: veer-gocompat's [`syscall`] table,
//! re-exported where the system packages always found it.
//!
//! [`syscall`]: veer_gocompat::syscall

pub use veer_gocompat::syscall::{errno_str, errno_text};
