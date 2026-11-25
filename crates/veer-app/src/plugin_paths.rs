//! Port of internal/app/plugin_paths.go: plugin-relative path checks and
//! bounded reads of files beneath a plugin's root.
//!
//! Go opens these files through `os.Root`, which resolves every path
//! component, `..` and symlink inside the root and refuses anything that
//! leads out of it (absolute symlinks included), race-free. The port keeps
//! that guarantee with `cap_std::fs::Dir` (openat2 `RESOLVE_BENEATH` on
//! Linux 5.6+, a per-component `openat` walk before that). Error texts
//! follow Go's `*os.PathError`s (`openat <name>:
//! ...`); an escape reads `path escapes plugin root: openat <name>: path
//! escapes from parent` and is recognised by [`plugin_path_escapes_root`].

use std::fmt;
use std::fs::{File, Metadata};
use std::io::{self, Read};

use anyhow::{anyhow, Result};

use crate::config::go_trim_space;

/// Go `errPluginPathEscapesRoot`, wrapping the os.Root error that escaped.
#[derive(Debug)]
pub struct ErrPluginPathEscapesRoot {
    /// The text of the os.Root error (Go wraps it with `%v`, not `%w`).
    pub detail: String,
}

impl fmt::Display for ErrPluginPathEscapesRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "path escapes plugin root: {}", self.detail)
    }
}

impl std::error::Error for ErrPluginPathEscapesRoot {}

/// Go's `*os.PathError` from an `os.Root` call: `"<op> <path>: <err>"`.
/// The `io::Error` stays the source, so [`error_is_not_exist`] sees it.
#[derive(Debug)]
pub struct RootPathError {
    pub op: &'static str,
    pub path: String,
    pub err: io::Error,
}

impl RootPathError {
    /// Whether the os.Root walk left the root (Go `errPathEscapes`).
    pub fn escapes(&self) -> bool {
        is_root_escape(&self.err)
    }
}

impl fmt::Display for RootPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.escapes() {
            return write!(f, "{} {}: path escapes from parent", self.op, self.path);
        }
        f.write_str(&crate::goerr::path_error(self.op, &self.path, &self.err))
    }
}

impl std::error::Error for RootPathError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.err)
    }
}

/// cap-std's error for a path that leads outside the directory it was
/// resolved in (cap-primitives `errors::escape_attempt`, also what it maps
/// openat2's EXDEV to).
fn is_root_escape(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied && err.raw_os_error().is_none() && err.to_string() == "a path led outside of the filesystem"
}

pub fn normalize_plugin_relative_path(value: &str) -> Result<String> {
    let replaced = value.replace('\\', "/");
    let value = go_trim_space(&replaced);
    if value.is_empty() {
        return Ok(String::new());
    }
    let native_path = filepath::from_slash(value);
    if value.starts_with('/') || filepath::is_abs(&native_path) || !filepath::volume_name(&native_path).is_empty() {
        return Err(anyhow!("absolute paths are not allowed"));
    }
    let clean = path_clean(value);
    if clean == "." {
        return Ok(String::new());
    }
    if clean == ".." || clean.starts_with("../") {
        return Err(anyhow!("path traversal is not allowed"));
    }
    Ok(clean)
}

/// Go `pathWithinRoot`: whether target, made absolute, is root or lies
/// beneath it, lexically (symlinks are not resolved).
pub fn path_within_root(root: &str, target: &str) -> bool {
    let (Ok(clean_root), Ok(clean_target)) = (filepath::abs(root), filepath::abs(target)) else {
        return false;
    };
    let Some(rel) = filepath::rel(&clean_root, &clean_target) else {
        return false;
    };
    rel != ".." && !rel.starts_with(&format!("..{}", filepath::SEPARATOR)) && !filepath::is_abs(&rel)
}

/// Go `readPluginRootedRegularFile`: a regular file of at most `max_bytes`
/// at `relative_path` beneath `root_dir`, opened through os.Root semantics.
pub fn read_plugin_rooted_regular_file(root_dir: &str, relative_path: &str, max_bytes: i64) -> Result<(Vec<u8>, Metadata)> {
    let relative_path = normalize_plugin_relative_path(relative_path)?;
    if relative_path.is_empty() {
        return Err(anyhow!("path is required"));
    }
    let abs_root = filepath::abs(root_dir).map_err(anyhow::Error::new)?;
    let root = Root::open_root(&abs_root)?;
    let name = filepath::from_slash(&relative_path);
    let mut file = root
        .open(&name)
        .map_err(|err| normalize_plugin_root_open_error(RootPathError { op: "openat", path: name.clone(), err }))?;
    read_bounded_regular_file(&mut file, max_bytes)
}

/// Go `readBoundedRegularFileAtPath`: the file at `file_path`, opened
/// through an os.Root on its directory (a symlink there is followed only
/// while it stays in that directory). Without `allow_symlink` a symlink is
/// refused, and so is a file replaced between the check and the open.
pub fn read_bounded_regular_file_at_path(file_path: &str, max_bytes: i64, allow_symlink: bool) -> Result<(Vec<u8>, Metadata)> {
    let abs_path = filepath::abs(file_path).map_err(anyhow::Error::new)?;
    let root = Root::open_root(&filepath::dir(&abs_path))?;
    let name = filepath::base(&abs_path);
    let mut expected = None;
    if !allow_symlink {
        let (is_symlink, identity) = root.lstat(&name).map_err(|err| RootPathError { op: "lstatat", path: name.clone(), err })?;
        if is_symlink {
            return Err(anyhow!("path is a symbolic link"));
        }
        expected = Some(identity);
    }
    let mut file = root
        .open(&name)
        .map_err(|err| normalize_plugin_root_open_error(RootPathError { op: "openat", path: name.clone(), err }))?;
    if let Some(expected) = expected {
        let opened = file.metadata().map_err(|err| RootPathError { op: "stat", path: name.clone(), err })?;
        if !expected.same_file(&opened) {
            return Err(anyhow!("path changed while opening"));
        }
    }
    read_bounded_regular_file(&mut file, max_bytes)
}

/// Go `readBoundedRegularFile`: the whole of an open regular file of at
/// most `max_bytes`. (Go's nil-file case has no Rust counterpart.)
pub fn read_bounded_regular_file(file: &mut File, max_bytes: i64) -> Result<(Vec<u8>, Metadata)> {
    if max_bytes < 0 {
        return Err(anyhow!("file size limit is invalid"));
    }
    let info = file.metadata().map_err(anyhow::Error::new)?;
    if !info.is_file() {
        if info.is_dir() {
            return Err(anyhow!("path is a directory"));
        }
        return Err(anyhow!("path is not a regular file"));
    }
    if info.len() > max_bytes as u64 {
        return Err(anyhow!("file exceeds {max_bytes} bytes"));
    }
    let mut data = Vec::with_capacity(info.len() as usize);
    file.take(max_bytes as u64 + 1).read_to_end(&mut data).map_err(anyhow::Error::new)?;
    if data.len() as u64 > max_bytes as u64 {
        return Err(anyhow!("file exceeds {max_bytes} bytes"));
    }
    Ok((data, info))
}

/// Go `normalizePluginRootOpenError`: an escape becomes
/// [`ErrPluginPathEscapesRoot`]; other errors pass through.
pub fn normalize_plugin_root_open_error(err: RootPathError) -> anyhow::Error {
    if err.escapes() {
        return anyhow::Error::new(ErrPluginPathEscapesRoot { detail: err.to_string() });
    }
    anyhow::Error::new(err)
}

/// Go `pluginPathEscapesRoot` (`errors.Is(err, errPluginPathEscapesRoot)`).
pub fn plugin_path_escapes_root(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.is::<ErrPluginPathEscapesRoot>())
}

/// Go `errors.Is(err, os.ErrNotExist)` for the errors of this module (and
/// any chain carrying an `io::Error`).
pub fn error_is_not_exist(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::NotFound))
}

/// Go `*os.Root`: a directory that paths are resolved beneath.
struct Root {
    dir: cap_std::fs::Dir,
}

impl Root {
    /// Go `os.OpenRoot(dir)`.
    fn open_root(dir: &str) -> Result<Root> {
        let dir = cap_std::fs::Dir::open_ambient_dir(dir, cap_std::ambient_authority())
            .map_err(|err| anyhow::Error::new(RootPathError { op: "open", path: dir.to_string(), err }))?;
        Ok(Root { dir })
    }

    /// Go `root.Open(name)`.
    fn open(&self, name: &str) -> io::Result<File> {
        Ok(self.dir.open(name)?.into_std())
    }

    /// Go `root.Lstat(name)` of a single component: whether it is a
    /// symlink, and its identity.
    fn lstat(&self, name: &str) -> io::Result<(bool, FileIdentity)> {
        let info = self.dir.symlink_metadata(name)?;
        Ok((info.file_type().is_symlink(), FileIdentity::of(&info)))
    }
}

/// What Go's `os.SameFile` compares: device and inode on Unix.
struct FileIdentity {
    #[cfg(unix)]
    dev_ino: (u64, u64),
    // Off Unix (the daemon runs on Linux only) size and modification time
    // stand in for the file identity std does not expose there.
    #[cfg(not(unix))]
    len_modified: (u64, Option<std::time::SystemTime>),
}

impl FileIdentity {
    #[cfg(unix)]
    fn of(info: &cap_std::fs::Metadata) -> FileIdentity {
        use cap_std::fs::MetadataExt;
        FileIdentity { dev_ino: (info.dev(), info.ino()) }
    }

    #[cfg(not(unix))]
    fn of(info: &cap_std::fs::Metadata) -> FileIdentity {
        FileIdentity { len_modified: (info.len(), info.modified().ok().map(|t| t.into_std())) }
    }

    #[cfg(unix)]
    fn same_file(&self, opened: &Metadata) -> bool {
        use std::os::unix::fs::MetadataExt;
        self.dev_ino == (opened.dev(), opened.ino())
    }

    #[cfg(not(unix))]
    fn same_file(&self, opened: &Metadata) -> bool {
        self.len_modified == (opened.len(), opened.modified().ok())
    }
}

/// Go `path.Clean` (slash-separated paths).
// RIIR-NEEDS(veer-gocompat): path and path/filepath; veer-managednet keeps a
// private copy too (gostd.rs).
pub fn path_clean(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let p = path.as_bytes();
    let n = p.len();
    let rooted = p[0] == b'/';
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let (mut r, mut dotdot) = (0, 0);
    if rooted {
        out.push(b'/');
        r = 1;
        dotdot = 1;
    }
    while r < n {
        if p[r] == b'/' {
            r += 1;
        } else if p[r] == b'.' && (r + 1 == n || p[r + 1] == b'/') {
            r += 1;
        } else if p[r] == b'.' && p[r + 1] == b'.' && (r + 2 == n || p[r + 2] == b'/') {
            r += 2;
            if out.len() > dotdot {
                // Back to the previous separator (or the dotdot mark).
                let mut w = out.len() - 1;
                while w > dotdot && out[w] != b'/' {
                    w -= 1;
                }
                out.truncate(w);
            } else if !rooted {
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'/');
            }
            while r < n && p[r] != b'/' {
                out.push(p[r]);
                r += 1;
            }
        }
    }
    if out.is_empty() {
        return ".".to_string();
    }
    // Only whole components are copied, so the bytes stay valid UTF-8.
    String::from_utf8(out).expect("clean keeps UTF-8 boundaries")
}

/// Go `path/filepath` with the platform's rules: Unix ones on Unix. Off
/// Unix (portable tests only) paths are handled with `/` separators and a
/// drive-letter volume.
mod filepath {
    use std::io;

    use super::path_clean;

    pub const SEPARATOR: char = '/';

    /// Go `filepath.FromSlash`; the port keeps `/` on every platform.
    pub fn from_slash(path: &str) -> String {
        path.to_string()
    }

    #[cfg(unix)]
    pub fn volume_name(_path: &str) -> &str {
        ""
    }

    #[cfg(not(unix))]
    pub fn volume_name(path: &str) -> &str {
        let b = path.as_bytes();
        if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
            return &path[..2];
        }
        if path.starts_with("//") || path.starts_with("\\\\") {
            // A UNC volume: //host/share.
            let rest = &path[2..];
            let mut parts = rest.splitn(3, ['/', '\\']);
            let host = parts.next().unwrap_or("");
            let share = parts.next().unwrap_or("");
            return &path[..(2 + host.len() + if share.is_empty() { 0 } else { 1 + share.len() })];
        }
        ""
    }

    #[cfg(unix)]
    pub fn is_abs(path: &str) -> bool {
        path.starts_with('/')
    }

    #[cfg(not(unix))]
    pub fn is_abs(path: &str) -> bool {
        let vol = volume_name(path);
        if vol.is_empty() {
            return false;
        }
        if vol.len() > 2 {
            return true;
        }
        path[vol.len()..].starts_with(['/', '\\'])
    }

    /// Go `filepath.Clean`.
    pub fn clean(path: &str) -> String {
        let vol = volume_name(path);
        let rest = path[vol.len()..].replace('\\', "/");
        if vol.is_empty() {
            return path_clean(&rest);
        }
        let cleaned = if rest.is_empty() { String::new() } else { path_clean(&rest) };
        format!("{vol}{cleaned}")
    }

    /// Go `filepath.Abs`.
    pub fn abs(path: &str) -> io::Result<String> {
        if is_abs(path) {
            return Ok(clean(path));
        }
        let cwd = std::env::current_dir()?.to_string_lossy().replace('\\', "/");
        #[cfg(not(unix))]
        if path.starts_with(['/', '\\']) {
            // Rooted without a volume: the current drive's root.
            return Ok(clean(&format!("{}{path}", volume_name(&cwd))));
        }
        Ok(clean(&format!("{cwd}/{path}")))
    }

    /// Go `filepath.Dir`.
    pub fn dir(path: &str) -> String {
        let vol = volume_name(path);
        let rest = &path[vol.len()..];
        let i = rest.rfind(['/', '\\']).map(|i| i + 1).unwrap_or(0);
        let d = clean(&rest[..i]);
        format!("{vol}{d}")
    }

    /// Go `filepath.Base`.
    pub fn base(path: &str) -> String {
        if path.is_empty() {
            return ".".to_string();
        }
        let trimmed = path.trim_end_matches(['/', '\\']);
        if trimmed.is_empty() {
            return "/".to_string();
        }
        let trimmed = &trimmed[volume_name(trimmed).len()..];
        match trimmed.rfind(['/', '\\']) {
            Some(i) => trimmed[i + 1..].to_string(),
            None => trimmed.to_string(),
        }
    }

    #[cfg(unix)]
    fn same_word(a: &str, b: &str) -> bool {
        a == b
    }

    #[cfg(not(unix))]
    fn same_word(a: &str, b: &str) -> bool {
        veer_gocompat::strings::equal_fold(a, b)
    }

    /// Go `filepath.Rel`; `None` where Go returns an error.
    pub fn rel(basepath: &str, targpath: &str) -> Option<String> {
        let base_vol = volume_name(basepath).to_string();
        let targ_vol = volume_name(targpath).to_string();
        let base = clean(basepath);
        let targ = clean(targpath);
        if same_word(&targ, &base) {
            return Some(".".to_string());
        }
        let mut base = &base[base_vol.len()..];
        let targ = &targ[targ_vol.len()..];
        if base == "." {
            base = "";
        }
        let base_slashed = base.starts_with('/');
        let targ_slashed = targ.starts_with('/');
        if base_slashed != targ_slashed || !same_word(&base_vol, &targ_vol) {
            return None;
        }
        let (bb, tb) = (base.as_bytes(), targ.as_bytes());
        let (bl, tl) = (bb.len(), tb.len());
        let (mut b0, mut bi, mut t0, mut ti) = (0, 0, 0, 0);
        loop {
            while bi < bl && bb[bi] != b'/' {
                bi += 1;
            }
            while ti < tl && tb[ti] != b'/' {
                ti += 1;
            }
            if !same_word(&targ[t0..ti], &base[b0..bi]) {
                break;
            }
            if bi < bl {
                bi += 1;
            }
            if ti < tl {
                ti += 1;
            }
            b0 = bi;
            t0 = ti;
        }
        if &base[b0..bi] == ".." {
            return None;
        }
        if b0 != bl {
            let seps = base[b0..bl].matches('/').count();
            let mut out = String::from("..");
            for _ in 0..seps {
                out.push_str("/..");
            }
            if t0 != tl {
                out.push('/');
                out.push_str(&targ[t0..]);
            }
            return Some(out);
        }
        Some(targ[t0..].to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::test_support::TempDir;

    #[test]
    fn relative_paths_normalize_like_go() {
        let ok = [
            ("", ""),
            ("  ", ""),
            (".", ""),
            ("./", ""),
            ("control.js", "control.js"),
            (" lib\\worker.so ", "lib/worker.so"),
            ("a//b/./c/", "a/b/c"),
            ("a/../b", "b"),
            ("a/..", ""),
            ("..foo/bar", "..foo/bar"),
            ("a/b/../../c", "c"),
        ];
        for (input, want) in ok {
            assert_eq!(normalize_plugin_relative_path(input).unwrap(), want, "input {input:?}");
        }
        let errors = [
            ("/etc/passwd", "absolute paths are not allowed"),
            ("\\etc\\passwd", "absolute paths are not allowed"),
            ("..", "path traversal is not allowed"),
            ("../x", "path traversal is not allowed"),
            ("a/../../x", "path traversal is not allowed"),
            (" ..\\x", "path traversal is not allowed"),
        ];
        for (input, want) in errors {
            assert_eq!(normalize_plugin_relative_path(input).unwrap_err().to_string(), want, "input {input:?}");
        }
    }

    #[test]
    fn path_clean_matches_go() {
        let cases = [
            ("", "."),
            ("/", "/"),
            ("//", "/"),
            ("/..", "/"),
            ("/../a", "/a"),
            ("a/b/..", "a"),
            ("../../a", "../../a"),
            ("a/../..", ".."),
            ("./a/./b/", "a/b"),
            ("abc/def/../../..", ".."),
            ("/abc/def/../../..", "/"),
        ];
        for (input, want) in cases {
            assert_eq!(path_clean(input), want, "input {input:?}");
        }
    }

    #[test]
    fn within_root_is_lexical() {
        let dir = TempDir::new();
        let root = dir.join("plugins");
        let root = root.as_str();
        assert!(path_within_root(root, root));
        assert!(path_within_root(root, &format!("{root}/a/b")));
        assert!(path_within_root(root, &format!("{root}/..foo")));
        assert!(!path_within_root(root, &format!("{root}/../plugins2")));
        assert!(!path_within_root(root, &format!("{root}2")));
        assert!(!path_within_root(root, &format!("{root}/a/../..")));
        assert!(path_within_root("a", "a/b"));
        assert!(!path_within_root("a", "b"));
    }

    fn write(dir: &TempDir, rel: &str, data: &[u8]) {
        let path = dir.0.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }

    #[test]
    fn rooted_reads_stay_beneath_the_root() {
        let dir = TempDir::new();
        write(&dir, "plugin/control.js", b"exports.x = 1;");
        write(&dir, "plugin/lib/a.so", b"0123456789");
        write(&dir, "outside.txt", b"secret");
        let root = dir.join("plugin");

        let (data, info) = read_plugin_rooted_regular_file(&root, "control.js", 1024).unwrap();
        assert_eq!(data, b"exports.x = 1;");
        assert_eq!(info.len(), 14);
        assert_eq!(read_plugin_rooted_regular_file(&root, "lib/../lib/a.so", 10).unwrap().0, b"0123456789");
        assert_eq!(read_plugin_rooted_regular_file(&root, "lib/a.so", 9).unwrap_err().to_string(), "file exceeds 9 bytes");
        assert_eq!(read_plugin_rooted_regular_file(&root, "lib/a.so", -1).unwrap_err().to_string(), "file size limit is invalid");
        assert_eq!(read_plugin_rooted_regular_file(&root, "", 9).unwrap_err().to_string(), "path is required");
        assert_eq!(
            read_plugin_rooted_regular_file(&root, "../outside.txt", 1024).unwrap_err().to_string(),
            "path traversal is not allowed"
        );

        let missing = read_plugin_rooted_regular_file(&root, "missing.js", 1024).unwrap_err();
        assert!(error_is_not_exist(&missing), "{missing:#}");
        assert!(!plugin_path_escapes_root(&missing));
        #[cfg(target_os = "linux")]
        assert_eq!(missing.to_string(), "openat missing.js: no such file or directory");

        let no_root = read_plugin_rooted_regular_file(&dir.join("nope"), "x", 1).unwrap_err();
        assert!(error_is_not_exist(&no_root));
    }

    #[cfg(unix)]
    #[test]
    fn rooted_reads_refuse_symlinks_out_of_the_root() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new();
        write(&dir, "plugin/real.js", b"inside");
        write(&dir, "outside.txt", b"secret");
        let root = dir.join("plugin");
        symlink("real.js", dir.0.join("plugin/inner.js")).unwrap();
        symlink("../outside.txt", dir.0.join("plugin/escape.js")).unwrap();
        symlink(dir.0.join("plugin/real.js"), dir.0.join("plugin/absolute.js")).unwrap();
        std::fs::create_dir(dir.0.join("plugin/sub")).unwrap();
        symlink("..", dir.0.join("plugin/sub/up")).unwrap();
        symlink("../../outside.txt", dir.0.join("plugin/sub/out")).unwrap();
        symlink("../..", dir.0.join("plugin/sub/up2")).unwrap();

        assert_eq!(read_plugin_rooted_regular_file(&root, "inner.js", 64).unwrap().0, b"inside");
        assert_eq!(read_plugin_rooted_regular_file(&root, "sub/up/real.js", 64).unwrap().0, b"inside");
        // Cleaned lexically first (as Go does), so `up/..` never follows the
        // symlink: this is plugin/sub/outside.txt.
        let lexical = read_plugin_rooted_regular_file(&root, "sub/up/../outside.txt", 64).unwrap_err();
        assert!(error_is_not_exist(&lexical) && !plugin_path_escapes_root(&lexical), "{lexical:#}");
        for name in ["escape.js", "absolute.js", "sub/out", "sub/up2/outside.txt"] {
            let err = read_plugin_rooted_regular_file(&root, name, 64).unwrap_err();
            assert!(plugin_path_escapes_root(&err), "{name}: {err:#}");
            assert_eq!(err.to_string(), format!("path escapes plugin root: openat {name}: path escapes from parent"));
            let wrapped = err.context("control.main");
            assert!(plugin_path_escapes_root(&wrapped));
        }
        assert_eq!(read_plugin_rooted_regular_file(&root, "sub", 64).unwrap_err().to_string(), "path is a directory");
    }

    #[cfg(unix)]
    #[test]
    fn reads_at_a_path_check_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new();
        write(&dir, "keys/trust.json", b"{}");
        write(&dir, "other/secret.json", b"{\"k\":1}");
        symlink("trust.json", dir.0.join("keys/alias.json")).unwrap();
        symlink("../other/secret.json", dir.0.join("keys/away.json")).unwrap();

        let path = |name: &str| dir.0.join("keys").join(name).to_string_lossy().into_owned();
        assert_eq!(read_bounded_regular_file_at_path(&path("trust.json"), 16, false).unwrap().0, b"{}");
        assert_eq!(read_bounded_regular_file_at_path(&path("alias.json"), 16, false).unwrap_err().to_string(), "path is a symbolic link");
        assert_eq!(read_bounded_regular_file_at_path(&path("alias.json"), 16, true).unwrap().0, b"{}");
        let err = read_bounded_regular_file_at_path(&path("away.json"), 16, true).unwrap_err();
        assert!(plugin_path_escapes_root(&err), "{err:#}");
        let err = read_bounded_regular_file_at_path(&path("missing.json"), 16, false).unwrap_err();
        assert!(error_is_not_exist(&err));
        assert_eq!(err.to_string(), "lstatat missing.json: no such file or directory");
    }

    #[test]
    fn reads_at_a_path_bound_the_size() {
        let dir = TempDir::new();
        write(&dir, "a.bin", &[7u8; 32]);
        let path = dir.join("a.bin");
        assert_eq!(read_bounded_regular_file_at_path(&path, 32, false).unwrap().0.len(), 32);
        assert_eq!(read_bounded_regular_file_at_path(&path, 31, true).unwrap_err().to_string(), "file exceeds 31 bytes");
    }
}
