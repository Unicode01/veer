//! Go error texts the port needs before veer-gocompat has them.
//!
//! RIIR-NEEDS: Go `*os.PathError` formatting belongs in veer-gocompat.

use std::io;

/// Go `(&os.PathError{Op: op, Path: path, Err: err}).Error()`:
/// `"<op> <path>: <errno text>"`, with Go's errno table on Linux.
pub fn path_error(op: &str, path: &str, err: &io::Error) -> String {
    format!("{op} {path}: {}", errno_or_io_text(err))
}

/// The text Go prints for the error under an `os` call: Go's errno table for
/// OS errors (Linux), the I/O error's own text otherwise.
pub fn errno_or_io_text(err: &io::Error) -> String {
    #[cfg(target_os = "linux")]
    if let Some(code) = err.raw_os_error() {
        return veer_sys::errno::errno_text(code);
    }
    err.to_string()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn path_error_reads_like_go() {
        let err = io::Error::from_raw_os_error(2);
        assert_eq!(path_error("lstat", "config.json", &err), "lstat config.json: no such file or directory");
    }
}
