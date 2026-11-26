//! Go error texts: veer-gocompat's `os` texts under the names the app's
//! modules call them by.

/// `(&os.PathError{..}).Error()` and the text of the OS error under an
/// `os` call (Go's errno table on Linux).
pub use veer_gocompat::os::{io_text as errno_or_io_text, path_error};
