//! Go `os` error values and the file helpers whose errors carry their
//! texts: `*os.PathError`, `*os.LinkError`, `*os.SyscallError`, and
//! `os.CreateTemp`, `os.MkdirTemp`, `os.MkdirAll`.
//!
//! An OS error prints with Go's errno table ([`crate::syscall`]) on Linux,
//! which is what the daemon's error texts are matched against. The error
//! types' text is the whole message, so they have no `source()` (anyhow's
//! `{:#}` would print the OS error twice); test the OS error on `.err`.

use std::fmt;
use std::fs::File;
use std::io;

/// The text Go prints for the error under an `os` call: Go's errno table
/// for an OS error on Linux; elsewhere the I/O error's own text without
/// Rust's " (os error N)" suffix and with a lowercase first letter, the way
/// Go's texts read.
pub fn io_text(err: &io::Error) -> String {
    #[cfg(target_os = "linux")]
    if let Some(code) = err.raw_os_error() {
        return crate::syscall::errno_text(code);
    }
    let text = err.to_string();
    match text.find(" (os error") {
        Some(at) => {
            let mut s = text[..at].to_string();
            if let Some(first) = s.get(..1) {
                let lower = first.to_lowercase();
                s.replace_range(..1, &lower);
            }
            s
        }
        None => text,
    }
}

/// `(&os.PathError{Op: op, Path: path, Err: err}).Error()`:
/// `"<op> <path>: <errno text>"`.
pub fn path_error(op: &str, path: &str, err: &io::Error) -> String {
    format!("{op} {path}: {}", io_text(err))
}

/// Go `*os.PathError` (`*fs.PathError`): the operation, the path and the
/// OS error in `err` (Go `errors.Is(err, fs.ErrNotExist)` is
/// [`PathError::is_not_exist`]).
#[derive(Debug)]
pub struct PathError {
    pub op: String,
    pub path: String,
    pub err: io::Error,
}

impl PathError {
    pub fn new(op: &str, path: &str, err: io::Error) -> PathError {
        PathError { op: op.to_string(), path: path.to_string(), err }
    }

    /// Go `errors.Is(err, fs.ErrNotExist)`.
    pub fn is_not_exist(&self) -> bool {
        self.err.kind() == io::ErrorKind::NotFound
    }
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&path_error(&self.op, &self.path, &self.err))
    }
}

impl std::error::Error for PathError {}

/// Go `*os.LinkError` (rename, link, symlink): `"<op> <old> <new>: <errno
/// text>"`.
#[derive(Debug)]
pub struct LinkError {
    pub op: String,
    pub old: String,
    pub new: String,
    pub err: io::Error,
}

impl LinkError {
    pub fn new(op: &str, old: &str, new: &str, err: io::Error) -> LinkError {
        LinkError { op: op.to_string(), old: old.to_string(), new: new.to_string(), err }
    }
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}: {}", self.op, self.old, self.new, io_text(&self.err))
    }
}

impl std::error::Error for LinkError {}

/// Go `*os.SyscallError` (`os.Getwd` and friends): `"<syscall>: <errno
/// text>"`.
#[derive(Debug)]
pub struct SyscallError {
    pub syscall: String,
    pub err: io::Error,
}

impl SyscallError {
    pub fn new(syscall: &str, err: io::Error) -> SyscallError {
        SyscallError { syscall: syscall.to_string(), err }
    }
}

impl fmt::Display for SyscallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.syscall, io_text(&self.err))
    }
}

impl std::error::Error for SyscallError {}

/// A process-unique pseudo-random number for temporary names (Go's
/// `os.CreateTemp`/`os.MkdirTemp` use a random uint32).
fn temp_suffix() -> u32 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
    let seed = nanos ^ ((std::process::id() as u64) << 32) ^ NEXT.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
    // splitmix64 finalizer
    let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (z ^ (z >> 31)) as u32
}

/// Go `fs.ErrExist`, whose text is "file already exists".
fn err_exist() -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, "file already exists")
}

/// Go `prefixAndSuffix`: the pattern split at its last `*` (the random
/// part goes there, or at the end without one).
fn prefix_and_suffix(pattern: &str) -> (&str, &str) {
    match pattern.rfind('*') {
        Some(i) => (&pattern[..i], &pattern[i + 1..]),
        None => (pattern, ""),
    }
}

/// Go `joinPath(dir, prefix)` of CreateTemp/MkdirTemp, with `os.TempDir()`
/// for an empty `dir`: not cleaned.
fn temp_base(dir: &str, prefix: &str) -> String {
    let dir = if dir.is_empty() { std::env::temp_dir().to_string_lossy().into_owned() } else { dir.to_string() };
    if dir.ends_with('/') {
        return format!("{dir}{prefix}");
    }
    format!("{dir}/{prefix}")
}

/// Go `os.CreateTemp(dir, pattern)`: a new 0600 file named after the
/// pattern (the random part replaces its last `*`), and its name.
pub fn create_temp(dir: &str, pattern: &str) -> Result<(File, String), PathError> {
    let (prefix, suffix) = prefix_and_suffix(pattern);
    let base = temp_base(dir, prefix);
    for _ in 0..10000 {
        let name = format!("{base}{}{suffix}", temp_suffix());
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&name) {
            Ok(file) => return Ok((file, name)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(PathError::new("open", &name, err)),
        }
    }
    Err(PathError::new("createtemp", &format!("{base}*{suffix}"), err_exist()))
}

/// Go `os.MkdirTemp(dir, pattern)`: a new 0700 directory named after the
/// pattern, and its name.
#[allow(unused_mut)]
pub fn mkdir_temp(dir: &str, pattern: &str) -> Result<String, PathError> {
    let (prefix, suffix) = prefix_and_suffix(pattern);
    let base = temp_base(dir, prefix);
    for _ in 0..10000 {
        let name = format!("{base}{}{suffix}", temp_suffix());
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&name) {
            Ok(()) => return Ok(name),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(PathError::new("mkdir", &name, err)),
        }
    }
    Err(PathError::new("mkdirtemp", &format!("{base}*{suffix}"), err_exist()))
}

/// Go `os.MkdirAll(path, mode)` (mode before the umask). Go names the
/// component that failed; this names `path`.
#[allow(unused_mut)]
pub fn mkdir_all(path: &str, mode: u32) -> Result<(), PathError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    builder.create(path).map_err(|err| PathError::new("mkdir", path, err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filepath;

    #[test]
    fn errors_read_like_go() {
        let enoent = || io::Error::from_raw_os_error(2);
        if cfg!(target_os = "linux") {
            assert_eq!(path_error("lstat", "config.json", &enoent()), "lstat config.json: no such file or directory");
            assert_eq!(LinkError::new("rename", "a", "b", enoent()).to_string(), "rename a b: no such file or directory");
            assert_eq!(SyscallError::new("getwd", enoent()).to_string(), "getwd: no such file or directory");
        }
        let err = PathError::new("open", "/x", io::Error::from(io::ErrorKind::NotFound));
        assert!(err.is_not_exist());
        assert!(std::error::Error::source(&err).is_none());
        assert_eq!(io_text(&io::Error::other("Boom")), "Boom");
    }

    #[test]
    fn temp_names_follow_the_pattern() {
        let dir = mkdir_temp("", "veer-gocompat-test-*.d").unwrap();
        let name = filepath::base(&dir);
        assert!(name.starts_with("veer-gocompat-test-") && name.ends_with(".d"), "{name}");
        let (_file, path) = create_temp(&dir, ".x.next-*").unwrap();
        assert!(filepath::base(&path).starts_with(".x.next-"), "{path}");
        assert_eq!(filepath::dir(&path), filepath::clean(&dir));
        let (_file, path) = create_temp(&dir, "plain").unwrap();
        assert!(filepath::base(&path).starts_with("plain"), "{path}");
        mkdir_all(&format!("{dir}/a/b"), 0o755).unwrap();
        assert!(std::fs::metadata(format!("{dir}/a/b")).unwrap().is_dir());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
