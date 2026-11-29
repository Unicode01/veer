//! The build information Go's toolchain stamped into the veer binary
//! (`debug.ReadBuildInfo`, read by `veer version`), computed the way
//! `go build` does (Go 1.24+, -buildvcs=auto) and handed to src/main.rs as
//! compile-time environment variables:
//!
//! - `VEER_RUST_VERSION`: Go's `runtime.Version()` counterpart, the Rust
//!   toolchain (`rust1.91.1`; docs/RIIR.md §5.1);
//! - `VEER_VCS_REVISION`, `VEER_VCS_TIME`, `VEER_VCS_MODIFIED`: the
//!   `vcs.revision`, `vcs.time` (RFC 3339, UTC) and `vcs.modified` build
//!   settings (`git log -1 --format=%H:%ct`; modified when `git status
//!   --porcelain` prints anything, untracked files included);
//! - `VEER_MODULE_VERSION`: the main module version: the highest canonical
//!   v0/v1 semver tag on HEAD, else a pseudo-version from the highest such
//!   tag HEAD contains (`vX.Y.(Z+1)-0.<commit time>-<12 hex>`), with
//!   `+dirty` on a modified tree (release.yml compares `veer version`'s
//!   first line with the tag).
//!
//! Outside a git checkout, without git, or with `VEER_BUILD_VCS=false`
//! (Go's `-buildvcs=false`) the VCS fields stay empty and the binary
//! reports `veer devel`, as Go did. The build nonce (Go's `-ldflags -X
//! main.buildNonce`) is `VEER_BUILD_NONCE`, read by src/main.rs.
//!
//! Go recomputed this on every build; cargo reruns this script when HEAD,
//! the index, a ref or a tag changes (a commit, `git add`, a checkout, a
//! tag), so an edit that is not staged yet does not flip `modified` until
//! then (deviation; release builds start from a fresh checkout).

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=VEER_BUILD_VCS");
    println!("cargo:rustc-env=VEER_RUST_VERSION={}", rust_version());
    let vcs = if std::env::var("VEER_BUILD_VCS").is_ok_and(|v| v == "false" || v == "0") { None } else { git_info() };
    let vcs = vcs.unwrap_or_default();
    println!("cargo:rustc-env=VEER_VCS_REVISION={}", vcs.revision);
    println!("cargo:rustc-env=VEER_VCS_TIME={}", vcs.time);
    println!("cargo:rustc-env=VEER_VCS_MODIFIED={}", if vcs.modified { "true" } else { "" });
    println!("cargo:rustc-env=VEER_MODULE_VERSION={}", vcs.module_version);
}

/// `rustc -vV`'s release: `rust1.91.1` (Go printed `go1.26.11`).
fn rust_version() -> String {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let out = Command::new(rustc).arg("-vV").output().ok().filter(|o| o.status.success());
    let text = out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    match text.lines().find_map(|line| line.strip_prefix("release: ")) {
        Some(release) => format!("rust{}", release.trim()),
        None => "rust".to_string(),
    }
}

#[derive(Default)]
struct Vcs {
    revision: String,
    time: String,
    modified: bool,
    module_version: String,
}

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git").arg("-C").arg(dir).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn git_info() -> Option<Vcs> {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").ok()?);
    let root = PathBuf::from(git(&manifest, &["rev-parse", "--show-toplevel"])?.trim());
    if let Some(git_dir) = git(&root, &["rev-parse", "--absolute-git-dir"]) {
        let git_dir = PathBuf::from(git_dir.trim());
        for watched in ["HEAD", "index", "packed-refs", "refs/tags"] {
            println!("cargo:rerun-if-changed={}", git_dir.join(watched).display());
        }
        if let Some(head_ref) = git(&root, &["symbolic-ref", "-q", "HEAD"]) {
            println!("cargo:rerun-if-changed={}", git_dir.join(head_ref.trim()).display());
        }
    }
    let log = git(&root, &["-c", "log.showsignature=false", "log", "-1", "--format=%H:%ct"])?;
    let (revision, seconds) = log.trim().split_once(':')?;
    let seconds: i64 = seconds.parse().ok()?;
    let modified = !git(&root, &["--no-optional-locks", "status", "--porcelain"])?.is_empty();
    let time = rfc3339_utc(seconds);

    let mut module_version = String::new();
    let tags_at = |args: &[&str]| -> Vec<Semver> { git(&root, args).unwrap_or_default().lines().filter_map(|t| Semver::parse_allowed(t.trim())).collect() };
    if let Some(tag) = tags_at(&["tag", "--points-at", "HEAD"]).into_iter().max() {
        module_version = tag.text;
    } else if revision.len() >= 12 {
        let base = tags_at(&["tag", "--merged", "HEAD"]).into_iter().max();
        module_version = pseudo_version(base.as_ref(), &pseudo_timestamp(seconds), &revision[..12]);
    }
    if !module_version.is_empty() && modified {
        module_version.push_str("+dirty");
    }
    Some(Vcs { revision: revision.to_string(), time, modified, module_version })
}

/// golang.org/x/mod/module `PseudoVersion` for a module without a major
/// version suffix.
fn pseudo_version(base: Option<&Semver>, timestamp: &str, rev: &str) -> String {
    let segment = format!("{timestamp}-{rev}");
    match base {
        None => format!("v0.0.0-{segment}"),
        Some(base) if !base.pre.is_empty() => format!("{}.0.{segment}", base.text),
        Some(base) => format!("v{}.{}.{}-0.{segment}", base.major, base.minor, base.patch + 1),
    }
}

/// Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn utc_fields(seconds: i64) -> (i64, i64, i64, i64, i64, i64) {
    let (days, rem) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    let (y, m, d) = civil(days);
    (y, m, d, rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Go `time.Unix(t, 0).UTC().Format(time.RFC3339Nano)`.
fn rfc3339_utc(seconds: i64) -> String {
    let (y, m, d, hh, mm, ss) = utc_fields(seconds);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Go `module.PseudoVersionTimestampFormat` ("20060102150405") in UTC.
fn pseudo_timestamp(seconds: i64) -> String {
    let (y, m, d, hh, mm, ss) = utc_fields(seconds);
    format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}")
}

/// A canonical semver tag the Go toolchain accepts as a version of this
/// module (golang.org/x/mod/semver `IsValid` and `v == Canonical(v)`,
/// major v0 or v1: the module path has no /vN suffix).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Semver {
    text: String,
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<String>,
}

impl Semver {
    fn parse_allowed(tag: &str) -> Option<Semver> {
        let rest = tag.strip_prefix('v')?;
        if rest.contains('+') {
            return None; // build metadata: not canonical
        }
        let (core, pre) = match rest.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (rest, None),
        };
        let nums: Vec<&str> = core.split('.').collect();
        if nums.len() != 3 {
            return None;
        }
        let num = |s: &str| -> Option<u64> {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
                return None;
            }
            s.parse().ok()
        };
        let (major, minor, patch) = (num(nums[0])?, num(nums[1])?, num(nums[2])?);
        if major > 1 {
            return None;
        }
        let mut ids = Vec::new();
        if let Some(pre) = pre {
            for id in pre.split('.') {
                let ok = !id.is_empty()
                    && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !(id.bytes().all(|b| b.is_ascii_digit()) && id.len() > 1 && id.starts_with('0'));
                if !ok {
                    return None;
                }
                ids.push(id.to_string());
            }
        }
        Some(Semver { text: tag.to_string(), major, minor, patch, pre: ids })
    }
}

impl Ord for Semver {
    /// golang.org/x/mod/semver `Compare`.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        let core = (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch));
        if core != Ordering::Equal {
            return core;
        }
        match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Greater,
            (false, true) => return Ordering::Less,
            _ => {}
        }
        for (a, b) in self.pre.iter().zip(other.pre.iter()) {
            let numeric = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
            let ord = match (numeric(a), numeric(b)) {
                (true, true) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
                (true, false) => Ordering::Less,
                (false, true) => Ordering::Greater,
                (false, false) => a.cmp(b),
            };
            if ord != Ordering::Equal {
                return ord;
            }
        }
        self.pre.len().cmp(&other.pre.len())
    }
}

impl PartialOrd for Semver {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
