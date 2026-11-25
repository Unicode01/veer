//! Errors with cilium/ebpf's distinctions.
//!
//! cilium/ebpf callers test errors with `errors.Is(err, ebpf.ErrKeyNotExist)`,
//! `errors.As(err, &*ebpf.VerifierError)` or `errors.Is(err, unix.ENOENT)`.
//! [`Error`] keeps that information: [`Error::is_key_not_exist`],
//! [`Error::verifier`], [`Error::raw_os_error`] and friends look through
//! the context layers. Its `Display` is the whole message, as Go's
//! `err.Error()` prints it (`"lookup: key does not exist"`), and
//! `source()` is `None`, so an `anyhow::Error` built from it prints the same
//! text with `{:#}`. Find it again in an anyhow chain with [`find`].

use std::error::Error as StdError;
use std::fmt;
use std::io;

/// A cilium/ebpf-style error.
#[derive(Debug)]
pub enum Error {
    /// `ebpf.ErrKeyNotExist`: "key does not exist" (the kernel said ENOENT).
    KeyNotExist,
    /// `ebpf.ErrKeyExist`: "key already exists" (EEXIST).
    KeyExist,
    /// `ebpf.ErrNotSupported`: what is not supported (empty for the bare
    /// sentinel), printed as `"<what>: not supported"`.
    NotSupported(String),
    /// `ebpf.ErrIterationAborted`: "iteration aborted".
    IterationAborted,
    /// `os.ErrDeadlineExceeded` of a ring buffer read: "i/o timeout".
    DeadlineExceeded,
    /// kernelHotRestartIncompatibleError: preserved state a successor
    /// cannot adopt (it starts cold); printed as the reason alone.
    HotRestartIncompatible(String),
    /// `ebpf.ErrMapIncompatible`, with MapSpec.Compatible's differences.
    MapIncompatible(String),
    /// `*ebpf.VerifierError`: a program or BTF the kernel rejected, with
    /// the verifier log.
    Verifier(VerifierError),
    /// A failed system call (Go's `unix.Errno`): the errno alone, printed
    /// like Go prints it.
    Errno(i32),
    /// Context around another error, like `fmt.Errorf("<context>: %w", err)`.
    Context { context: String, source: Box<Error> },
    /// A message that already spells out its source, like
    /// `fmt.Errorf("map create: %w (hint)", err)`; kind queries look
    /// through to the source.
    Hinted { text: String, source: Box<Error> },
    /// Any other error, already spelled out.
    Msg(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// An error from a message.
    pub fn msg(text: impl Into<String>) -> Error {
        Error::Msg(text.into())
    }

    /// The errno of the last failed libc call.
    pub fn last_os_error() -> Error {
        Error::from(io::Error::last_os_error())
    }

    /// Wraps the error in context, like `fmt.Errorf("<context>: %w", err)`.
    pub fn context(self, context: impl fmt::Display) -> Error {
        Error::Context { context: context.to_string(), source: Box::new(self) }
    }

    /// `fmt.Errorf("<prefix>: %w<hint>", err)`.
    pub fn with_hint(self, prefix: &str, hint: &str) -> Error {
        let text = if prefix.is_empty() { format!("{self}{hint}") } else { format!("{prefix}: {self}{hint}") };
        Error::Hinted { text, source: Box::new(self) }
    }

    /// The innermost error under the context layers.
    pub fn root(&self) -> &Error {
        let mut err = self;
        loop {
            match err {
                Error::Context { source, .. } | Error::Hinted { source, .. } => err = source,
                _ => return err,
            }
        }
    }

    /// `errors.Is(err, ebpf.ErrKeyNotExist)`.
    pub fn is_key_not_exist(&self) -> bool {
        matches!(self.root(), Error::KeyNotExist)
    }

    /// `errors.Is(err, ebpf.ErrKeyExist)`.
    pub fn is_key_exist(&self) -> bool {
        matches!(self.root(), Error::KeyExist)
    }

    /// `errors.Is(err, ebpf.ErrNotSupported)`.
    pub fn is_not_supported(&self) -> bool {
        matches!(self.root(), Error::NotSupported(_))
    }

    /// `errors.Is(err, ebpf.ErrIterationAborted)`.
    pub fn is_iteration_aborted(&self) -> bool {
        matches!(self.root(), Error::IterationAborted)
    }

    /// isKernelHotRestartIncompatible.
    pub fn is_hot_restart_incompatible(&self) -> bool {
        matches!(self.root(), Error::HotRestartIncompatible(_))
    }

    /// `errors.Is(err, os.ErrDeadlineExceeded)`.
    pub fn is_deadline_exceeded(&self) -> bool {
        matches!(self.root(), Error::DeadlineExceeded)
    }

    /// `errors.Is(err, ebpf.ErrMapIncompatible)`.
    pub fn is_map_incompatible(&self) -> bool {
        matches!(self.root(), Error::MapIncompatible(_))
    }

    /// `errors.As(err, &verr)` for `*ebpf.VerifierError`.
    pub fn verifier(&self) -> Option<&VerifierError> {
        match self.root() {
            Error::Verifier(v) => Some(v),
            _ => None,
        }
    }

    /// The errno behind the error, as `errors.Is(err, unix.EXXX)` sees it:
    /// ErrKeyNotExist is ENOENT and ErrKeyExist is EEXIST (cilium wraps
    /// both errors), a verifier error has the errno of its cause.
    pub fn raw_os_error(&self) -> Option<i32> {
        match self.root() {
            Error::Errno(errno) => Some(*errno),
            Error::KeyNotExist => Some(libc_errno::ENOENT),
            Error::KeyExist => Some(libc_errno::EEXIST),
            Error::NotSupported(_) => None,
            Error::Verifier(v) => v.errno,
            _ => None,
        }
    }

    /// `errors.Is(err, os.ErrNotExist)` for path operations (ENOENT).
    pub fn is_not_exist(&self) -> bool {
        self.raw_os_error() == Some(libc_errno::ENOENT)
    }
}

/// Errno values used without libc (the crate also builds on Windows).
pub mod libc_errno {
    pub const EPERM: i32 = 1;
    pub const ENOENT: i32 = 2;
    pub const E2BIG: i32 = 7;
    pub const EAGAIN: i32 = 11;
    pub const EACCES: i32 = 13;
    pub const EFAULT: i32 = 14;
    pub const EBUSY: i32 = 16;
    pub const EEXIST: i32 = 17;
    pub const ENODEV: i32 = 19;
    pub const EINVAL: i32 = 22;
    pub const ENOSPC: i32 = 28;
    pub const EOPNOTSUPP: i32 = 95;
    /// The kernel-internal ENOTSUPP that BPF commands return.
    pub const ENOTSUPP: i32 = 524;
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::KeyNotExist => f.write_str("key does not exist"),
            Error::KeyExist => f.write_str("key already exists"),
            Error::NotSupported(what) if what.is_empty() => f.write_str("not supported"),
            Error::NotSupported(what) => write!(f, "{what}: not supported"),
            Error::IterationAborted => f.write_str("iteration aborted"),
            Error::DeadlineExceeded => f.write_str("i/o timeout"),
            Error::HotRestartIncompatible(reason) => f.write_str(reason),
            Error::MapIncompatible(diffs) => write!(f, "{diffs}: map spec is incompatible with existing map"),
            Error::Verifier(v) => fmt::Display::fmt(v, f),
            Error::Errno(errno) => f.write_str(&errno_text(*errno)),
            Error::Context { context, source } => write!(f, "{context}: {source}"),
            Error::Hinted { text, .. } => f.write_str(text),
            Error::Msg(text) => f.write_str(text),
        }
    }
}

impl StdError for Error {}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        match err.raw_os_error() {
            Some(errno) => Error::Errno(errno),
            None => Error::Msg(err.to_string()),
        }
    }
}

/// Finds a veer-ebpf [`Error`] in a std error chain, e.g. an anyhow chain:
/// `veer_ebpf::error::find(err.as_ref())`.
pub fn find<'a>(err: &'a (dyn StdError + 'static)) -> Option<&'a Error> {
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = current {
        if let Some(found) = e.downcast_ref::<Error>() {
            return Some(found);
        }
        current = e.source();
    }
    None
}

/// `*ebpf.VerifierError`: the kernel rejected a program (or BTF); the log
/// split into lines with trailing whitespace removed.
#[derive(Debug, Clone)]
pub struct VerifierError {
    /// What failed, e.g. "load program" or "load BTF".
    pub source: String,
    /// The cause as text (an errno, or a cilium cause such as the
    /// "hit verifier bug" hint).
    pub cause: String,
    /// The errno of the cause.
    pub errno: Option<i32>,
    /// The verifier log, one entry per line.
    pub log: Vec<String>,
}

impl VerifierError {
    /// internal.ErrorWithLog: trims the C string and splits it into lines.
    pub fn with_log(source: &str, cause: String, errno: Option<i32>, log: &[u8]) -> VerifierError {
        const WHITESPACE: &[char] = &['\t', '\r', '\x0b', '\n', ' '];
        let end = log.iter().position(|&b| b == 0).unwrap_or(log.len());
        let text = String::from_utf8_lossy(&log[..end]);
        let text = text.trim_matches(WHITESPACE);
        let lines = if text.is_empty() {
            Vec::new()
        } else {
            text.split('\n').map(|line| line.trim_end_matches(WHITESPACE).to_string()).collect()
        };
        VerifierError { source: source.to_string(), cause, errno, log: lines }
    }

    /// The full log as cilium's `%+v` prints it: the summary line, then each
    /// log line indented by a tab.
    pub fn full(&self) -> String {
        let mut out = format!("{}: {}:", self.source, self.cause);
        for line in &self.log {
            out.push_str("\n\t");
            out.push_str(line);
        }
        out
    }
}

/// includePreviousLine: lines better read with the line before them.
fn include_previous_line(line: &str) -> bool {
    if line.starts_with('\t') {
        return true;
    }
    let b = line.as_bytes();
    if b.len() >= 2 && b[0] == b'R' && b[1].is_ascii_digit() {
        return true;
    }
    line.starts_with("invalid bpf_context access")
}

impl fmt::Display for VerifierError {
    /// VerifierError.Error(): the cause and the last log line (or two).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut log: &[String] = &self.log;
        if let Some(last) = log.last() {
            if last.starts_with("processed ") {
                log = &log[..log.len() - 1];
            }
        }
        write!(f, "{}: {}", self.source, self.cause)?;
        let n = log.len();
        if n == 0 {
            return Ok(());
        }
        let mut lines = &log[n - 1..];
        if n >= 2 && include_previous_line(&log[n - 1]) {
            lines = &log[n - 2..];
        }
        for line in lines {
            write!(f, ": {}", line.trim())?;
        }
        let omitted = self.log.len() - lines.len();
        if omitted > 0 {
            write!(f, " ({omitted} line(s) omitted)")?;
        }
        Ok(())
    }
}

/// Builds an [`Error::Msg`] from a format string.
#[macro_export]
macro_rules! err {
    ($($arg:tt)*) => {
        $crate::error::Error::Msg(format!($($arg)*))
    };
}

/// Adds context to an error, like `fmt.Errorf("...: %w", err)`, keeping the
/// error's kind.
pub trait Context<T> {
    fn context<C: fmt::Display>(self, context: C) -> Result<T>;
    fn with_context<C: fmt::Display, F: FnOnce() -> C>(self, f: F) -> Result<T>;
}

impl<T, E: Into<Error>> Context<T> for std::result::Result<T, E> {
    fn context<C: fmt::Display>(self, context: C) -> Result<T> {
        self.map_err(|err| err.into().context(context))
    }

    fn with_context<C: fmt::Display, F: FnOnce() -> C>(self, f: F) -> Result<T> {
        self.map_err(|err| err.into().context(f()))
    }
}

/// Go's `syscall.Errno.Error()` text on linux/amd64 (and arm64, which adds
/// 133): "operation not permitted", "errno 524" for numbers outside the
/// table.
// RIIR-NEEDS: veer_gocompat errno text (Go standard library behaviour).
pub fn errno_text(errno: i32) -> String {
    let text = match errno {
        1 => "operation not permitted",
        2 => "no such file or directory",
        3 => "no such process",
        4 => "interrupted system call",
        5 => "input/output error",
        6 => "no such device or address",
        7 => "argument list too long",
        8 => "exec format error",
        9 => "bad file descriptor",
        10 => "no child processes",
        11 => "resource temporarily unavailable",
        12 => "cannot allocate memory",
        13 => "permission denied",
        14 => "bad address",
        15 => "block device required",
        16 => "device or resource busy",
        17 => "file exists",
        18 => "invalid cross-device link",
        19 => "no such device",
        20 => "not a directory",
        21 => "is a directory",
        22 => "invalid argument",
        23 => "too many open files in system",
        24 => "too many open files",
        25 => "inappropriate ioctl for device",
        26 => "text file busy",
        27 => "file too large",
        28 => "no space left on device",
        29 => "illegal seek",
        30 => "read-only file system",
        31 => "too many links",
        32 => "broken pipe",
        33 => "numerical argument out of domain",
        34 => "numerical result out of range",
        35 => "resource deadlock avoided",
        36 => "file name too long",
        37 => "no locks available",
        38 => "function not implemented",
        39 => "directory not empty",
        40 => "too many levels of symbolic links",
        42 => "no message of desired type",
        43 => "identifier removed",
        44 => "channel number out of range",
        45 => "level 2 not synchronized",
        46 => "level 3 halted",
        47 => "level 3 reset",
        48 => "link number out of range",
        49 => "protocol driver not attached",
        50 => "no CSI structure available",
        51 => "level 2 halted",
        52 => "invalid exchange",
        53 => "invalid request descriptor",
        54 => "exchange full",
        55 => "no anode",
        56 => "invalid request code",
        57 => "invalid slot",
        59 => "bad font file format",
        60 => "device not a stream",
        61 => "no data available",
        62 => "timer expired",
        63 => "out of streams resources",
        64 => "machine is not on the network",
        65 => "package not installed",
        66 => "object is remote",
        67 => "link has been severed",
        68 => "advertise error",
        69 => "srmount error",
        70 => "communication error on send",
        71 => "protocol error",
        72 => "multihop attempted",
        73 => "RFS specific error",
        74 => "bad message",
        75 => "value too large for defined data type",
        76 => "name not unique on network",
        77 => "file descriptor in bad state",
        78 => "remote address changed",
        79 => "can not access a needed shared library",
        80 => "accessing a corrupted shared library",
        81 => ".lib section in a.out corrupted",
        82 => "attempting to link in too many shared libraries",
        83 => "cannot exec a shared library directly",
        84 => "invalid or incomplete multibyte or wide character",
        85 => "interrupted system call should be restarted",
        86 => "streams pipe error",
        87 => "too many users",
        88 => "socket operation on non-socket",
        89 => "destination address required",
        90 => "message too long",
        91 => "protocol wrong type for socket",
        92 => "protocol not available",
        93 => "protocol not supported",
        94 => "socket type not supported",
        95 => "operation not supported",
        96 => "protocol family not supported",
        97 => "address family not supported by protocol",
        98 => "address already in use",
        99 => "cannot assign requested address",
        100 => "network is down",
        101 => "network is unreachable",
        102 => "network dropped connection on reset",
        103 => "software caused connection abort",
        104 => "connection reset by peer",
        105 => "no buffer space available",
        106 => "transport endpoint is already connected",
        107 => "transport endpoint is not connected",
        108 => "cannot send after transport endpoint shutdown",
        109 => "too many references: cannot splice",
        110 => "connection timed out",
        111 => "connection refused",
        112 => "host is down",
        113 => "no route to host",
        114 => "operation already in progress",
        115 => "operation now in progress",
        116 => "stale NFS file handle",
        117 => "structure needs cleaning",
        118 => "not a XENIX named type file",
        119 => "no XENIX semaphores available",
        120 => "is a named type file",
        121 => "remote I/O error",
        122 => "disk quota exceeded",
        123 => "no medium found",
        124 => "wrong medium type",
        125 => "operation canceled",
        126 => "required key not available",
        127 => "key has expired",
        128 => "key has been revoked",
        129 => "key was rejected by service",
        130 => "owner died",
        131 => "state not recoverable",
        132 => "operation not possible due to RF-kill",
        #[cfg(target_arch = "aarch64")]
        133 => "memory page has hardware error",
        _ => return format!("errno {errno}"),
    };
    text.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_follow_cilium() {
        let err = Error::KeyNotExist.context("lookup");
        assert_eq!(err.to_string(), "lookup: key does not exist");
        assert!(err.is_key_not_exist());
        assert_eq!(err.raw_os_error(), Some(libc_errno::ENOENT));
        let err = Error::Errno(1).context("map create");
        assert_eq!(err.to_string(), "map create: operation not permitted");
        assert_eq!(Error::Errno(524).to_string(), "errno 524");
        let err = Error::MapIncompatible("MaxEntries: 1 changed to 2".into()).context("using replacement map x");
        assert_eq!(err.to_string(), "using replacement map x: MaxEntries: 1 changed to 2: map spec is incompatible with existing map");
        assert!(err.is_map_incompatible());
    }

    #[test]
    fn verifier_summary_follows_cilium() {
        let log = b"0: (b7) r0 = 0\n1: (95) exit\nR0 !read_ok\nprocessed 2 insns (limit 1000000)\n\0garbage";
        let v = VerifierError::with_log("load program", "permission denied".into(), Some(13), log);
        assert_eq!(v.log.len(), 4);
        // The processed line is dropped; "R0 ..." pulls in the line before it.
        assert_eq!(v.to_string(), "load program: permission denied: 1: (95) exit: R0 !read_ok (2 line(s) omitted)");
        let err = Error::Verifier(v).context("program x");
        assert!(err.verifier().is_some());
        assert_eq!(err.raw_os_error(), Some(13));
        let empty = VerifierError::with_log("load program", "invalid argument".into(), Some(22), b"\n\n\0");
        assert!(empty.log.is_empty());
        assert_eq!(empty.to_string(), "load program: invalid argument");
    }

    #[test]
    fn found_in_std_chains() {
        #[derive(Debug)]
        struct Outer(Error);
        impl fmt::Display for Outer {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("outer")
            }
        }
        impl StdError for Outer {
            fn source(&self) -> Option<&(dyn StdError + 'static)> {
                Some(&self.0)
            }
        }
        let outer = Outer(Error::KeyExist.context("update"));
        assert!(find(&outer).unwrap().is_key_exist());
    }
}
