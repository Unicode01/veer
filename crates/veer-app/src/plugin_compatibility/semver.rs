//! Port of github.com/Masterminds/semver/v3 v3.5.0 as Veer uses it:
//! `StrictNewVersion`, `NewVersion` (with the package defaults
//! `CoerceNewVersion = true`), `Version.String`, `NewConstraint` and
//! `Constraints.Check`. Error texts are the library's (they end up in
//! manifest errors). The constraint grammar is matched with the library's
//! own regular expressions; Go's RE2 and the regex crate share the
//! leftmost-first semantics these rely on (`\s` is spelled as RE2's ASCII
//! class).
//!
//! RIIR-NEEDS: a Go third-party library; it could move to veer-gocompat.

use std::cmp::Ordering;
use std::fmt;
use std::sync::OnceLock;

use regex::Regex;
use veer_gocompat::fmt::quote;
use veer_gocompat::strconv;

pub const MAX_VERSION_LEN: usize = 256;
pub const MAX_CONSTRAINT_LEN: usize = 512;
pub const MAX_CONSTRAINT_GROUPS: usize = 32;

/// The errors of the library, with its texts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemverError {
    InvalidSemVer,
    EmptyString,
    InvalidCharacters,
    SegmentStartsZero,
    InvalidMetadata,
    InvalidPrerelease,
    VersionTooLong,
    ConstraintTooLong,
    TooManyConstraintGroups,
    /// `strconv.ParseUint` failures and the other formatted errors.
    Other(String),
}

impl fmt::Display for SemverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SemverError::InvalidSemVer => f.write_str("invalid semantic version"),
            SemverError::EmptyString => f.write_str("version string empty"),
            SemverError::InvalidCharacters => f.write_str("invalid characters in version"),
            SemverError::SegmentStartsZero => f.write_str("version segment starts with 0"),
            SemverError::InvalidMetadata => f.write_str("invalid metadata string"),
            SemverError::InvalidPrerelease => f.write_str("invalid prerelease string"),
            SemverError::VersionTooLong => write!(f, "version string is too long (max {MAX_VERSION_LEN} bytes)"),
            SemverError::ConstraintTooLong => write!(f, "constraint string is too long (max {MAX_CONSTRAINT_LEN} bytes)"),
            SemverError::TooManyConstraintGroups => write!(f, "too many constraint groups (max {MAX_CONSTRAINT_GROUPS})"),
            SemverError::Other(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for SemverError {}

/// `semver.Version`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Version {
    major: u64,
    minor: u64,
    patch: u64,
    pre: String,
    metadata: String,
}

const NUM: &str = "0123456789";
const ALLOWED: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789";

fn contains_only(s: &str, comp: &str) -> bool {
    s.chars().all(|c| comp.contains(c))
}

fn parse_uint(s: &str) -> Result<u64, SemverError> {
    strconv::parse_uint(s, 10, 64).map_err(|err| SemverError::Other(err.to_string()))
}

fn parse_segment(s: &str) -> Result<u64, SemverError> {
    strconv::parse_uint(s, 10, 64).map_err(|err| SemverError::Other(format!("error parsing version segment: {err}")))
}

/// `validatePrerelease`.
fn validate_prerelease(p: &str) -> Result<(), SemverError> {
    for part in p.split('.') {
        if part.is_empty() {
            return Err(SemverError::InvalidPrerelease);
        } else if contains_only(part, NUM) {
            if part.len() > 1 && part.starts_with('0') {
                return Err(SemverError::SegmentStartsZero);
            }
        } else if !contains_only(part, ALLOWED) {
            return Err(SemverError::InvalidPrerelease);
        }
    }
    Ok(())
}

/// `validateMetadata`.
fn validate_metadata(m: &str) -> Result<(), SemverError> {
    for part in m.split('.') {
        if part.is_empty() || !contains_only(part, ALLOWED) {
            return Err(SemverError::InvalidMetadata);
        }
    }
    Ok(())
}

impl Version {
    /// `StrictNewVersion`.
    pub fn strict_new(v: &str) -> Result<Version, SemverError> {
        if v.is_empty() {
            return Err(SemverError::EmptyString);
        }
        if v.len() > MAX_VERSION_LEN {
            return Err(SemverError::VersionTooLong);
        }
        let mut parts: Vec<String> = v.splitn(3, '.').map(str::to_string).collect();
        if parts.len() != 3 {
            return Err(SemverError::InvalidSemVer);
        }
        let mut sv = Version::default();
        if let Some((rest, metadata)) = parts[2].clone().split_once('+') {
            sv.metadata = metadata.to_string();
            parts[2] = rest.to_string();
            validate_metadata(&sv.metadata)?;
        }
        if let Some((rest, pre)) = parts[2].clone().split_once('-') {
            sv.pre = pre.to_string();
            parts[2] = rest.to_string();
            validate_prerelease(&sv.pre)?;
        }
        for p in &parts {
            if !contains_only(p, NUM) {
                return Err(SemverError::InvalidCharacters);
            }
            if p.len() > 1 && p.starts_with('0') {
                return Err(SemverError::SegmentStartsZero);
            }
        }
        sv.major = parse_uint(&parts[0])?;
        sv.minor = parse_uint(&parts[1])?;
        sv.patch = parse_uint(&parts[2])?;
        Ok(sv)
    }

    /// `NewVersion` (coercing, the package default).
    pub fn new(v: &str) -> Result<Version, SemverError> {
        if v.len() > MAX_VERSION_LEN {
            return Err(SemverError::VersionTooLong);
        }
        let Some(m) = loose_version_regex().captures(v) else {
            return Err(SemverError::InvalidSemVer);
        };
        let group = |i: usize| m.get(i).map_or("", |g| g.as_str());
        let mut sv = Version { metadata: group(8).to_string(), pre: group(5).to_string(), ..Version::default() };
        sv.major = parse_segment(group(1))?;
        if !group(2).is_empty() {
            sv.minor = parse_segment(group(2).trim_start_matches('.'))?;
        }
        if !group(3).is_empty() {
            sv.patch = parse_segment(group(3).trim_start_matches('.'))?;
        }
        if !sv.pre.is_empty() {
            validate_prerelease(&sv.pre)?;
        }
        if !sv.metadata.is_empty() {
            validate_metadata(&sv.metadata)?;
        }
        Ok(sv)
    }

    pub fn major(&self) -> u64 {
        self.major
    }

    pub fn minor(&self) -> u64 {
        self.minor
    }

    pub fn patch(&self) -> u64 {
        self.patch
    }

    pub fn prerelease(&self) -> &str {
        &self.pre
    }

    /// `Version.Compare`.
    pub fn compare(&self, o: &Version) -> Ordering {
        let d = self.major.cmp(&o.major).then(self.minor.cmp(&o.minor)).then(self.patch.cmp(&o.patch));
        if d != Ordering::Equal {
            return d;
        }
        match (self.pre.is_empty(), o.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => compare_prerelease(&self.pre, &o.pre),
        }
    }
}

impl fmt::Display for Version {
    /// `Version.String`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre)?;
        }
        if !self.metadata.is_empty() {
            write!(f, "+{}", self.metadata)?;
        }
        Ok(())
    }
}

fn compare_prerelease(v: &str, o: &str) -> Ordering {
    let sparts: Vec<&str> = v.split('.').collect();
    let oparts: Vec<&str> = o.split('.').collect();
    for i in 0..sparts.len().max(oparts.len()) {
        let s = sparts.get(i).copied().unwrap_or("");
        let o = oparts.get(i).copied().unwrap_or("");
        let d = compare_pre_part(s, o);
        if d != Ordering::Equal {
            return d;
        }
    }
    Ordering::Equal
}

fn compare_pre_part(s: &str, o: &str) -> Ordering {
    if s == o {
        return Ordering::Equal;
    }
    if s.is_empty() {
        return Ordering::Less;
    }
    if o.is_empty() {
        return Ordering::Greater;
    }
    let oi = strconv::parse_uint(o, 10, 64);
    let si = strconv::parse_uint(s, 10, 64);
    match (si, oi) {
        (Err(_), Err(_)) => {
            if s > o {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
        (_, Err(_)) => Ordering::Less,
        (Err(_), _) => Ordering::Greater,
        (Ok(si), Ok(oi)) => {
            if si > oi {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
    }
}

// ---- constraints ----

/// RE2's `\s`.
const WS: &str = r"[\t\n\f\r ]";

const CV_REGEX: &str = r"v?([0-9|x|X|\*]+)(\.[0-9|x|X|\*]+)?(\.[0-9|x|X|\*]+)?(-([0-9A-Za-z\-]+(\.[0-9A-Za-z\-]+)*))?(\+([0-9A-Za-z\-]+(\.[0-9A-Za-z\-]+)*))?";
const OPS: &str = r"=||!=|>|<|>=|=>|<=|=<|~|~>|\^";
const LOOSE_SEM_VER_REGEX: &str = r"v?([0-9]+)(\.[0-9]+)?(\.[0-9]+)?(-([0-9A-Za-z\-]+(\.[0-9A-Za-z\-]+)*))?(\+([0-9A-Za-z\-]+(\.[0-9A-Za-z\-]+)*))?";

struct Regexes {
    constraint: Regex,
    constraint_range: Regex,
    find_constraint: Regex,
    valid_constraint: Regex,
}

fn regexes() -> &'static Regexes {
    static REGEXES: OnceLock<Regexes> = OnceLock::new();
    REGEXES.get_or_init(|| {
        let compile = |pattern: String| Regex::new(&pattern).expect("semver regex");
        Regexes {
            constraint: compile(format!(r"^{WS}*({OPS}){WS}*({CV_REGEX}){WS}*$")),
            constraint_range: compile(format!(r"{WS}*({CV_REGEX}){WS}+-{WS}+({CV_REGEX}){WS}*")),
            find_constraint: compile(format!(r"({OPS}){WS}*({CV_REGEX})")),
            valid_constraint: compile(format!(r"^({WS}*({OPS}){WS}*({CV_REGEX}){WS}*)((?:{WS}+|,{WS}*)({OPS}){WS}*({CV_REGEX}){WS}*)*$")),
        }
    })
}

fn loose_version_regex() -> &'static Regex {
    static REGEX: OnceLock<Regex> = OnceLock::new();
    REGEX.get_or_init(|| Regex::new(&format!("^{LOOSE_SEM_VER_REGEX}$")).expect("semver regex"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    TildeOrEqual,
    NotEqual,
    GreaterThan,
    LessThan,
    GreaterThanEqual,
    LessThanEqual,
    Tilde,
    Caret,
}

fn op_for(text: &str) -> Option<Op> {
    Some(match text {
        "" | "=" => Op::TildeOrEqual,
        "!=" => Op::NotEqual,
        ">" => Op::GreaterThan,
        "<" => Op::LessThan,
        ">=" | "=>" => Op::GreaterThanEqual,
        "<=" | "=<" => Op::LessThanEqual,
        "~" | "~>" => Op::Tilde,
        "^" => Op::Caret,
        _ => return None,
    })
}

#[derive(Debug, Clone)]
struct Constraint {
    con: Version,
    op: Op,
    minor_dirty: bool,
    dirty: bool,
    patch_dirty: bool,
}

/// `semver.Constraints`.
#[derive(Debug, Clone)]
pub struct Constraints {
    constraints: Vec<Vec<Constraint>>,
    contains_pre: Vec<bool>,
}

fn is_x(x: &str) -> bool {
    matches!(x, "x" | "*" | "X")
}

/// `rewriteRange`: `a - b` becomes `>= a, <= b`.
fn rewrite_range(i: &str) -> String {
    let re = &regexes().constraint_range;
    let matches: Vec<(String, String, String)> = re
        .captures_iter(i)
        .map(|m| {
            (
                m.get(0).map_or("", |g| g.as_str()).to_string(),
                m.get(1).map_or("", |g| g.as_str()).to_string(),
                m.get(11).map_or("", |g| g.as_str()).to_string(),
            )
        })
        .collect();
    if matches.is_empty() {
        return i.to_string();
    }
    let mut o = i.to_string();
    for (whole, from, to) in matches {
        let t = format!(">= {from}, <= {to} ");
        o = o.replacen(&whole, &t, 1);
    }
    o
}

fn parse_constraint(c: &str) -> Result<Constraint, SemverError> {
    if !c.is_empty() {
        let Some(m) = regexes().constraint.captures(c) else {
            return Err(SemverError::Other(format!("improper constraint: {}", quote(c))));
        };
        let group = |i: usize| m.get(i).map_or("", |g| g.as_str());
        let mut ver = group(2).to_string();
        let (mut minor_dirty, mut patch_dirty, mut dirty) = (false, false, false);
        if is_x(group(3)) || group(3).is_empty() {
            ver = format!("0.0.0{}", group(6));
            dirty = true;
        } else if is_x(group(4).trim_start_matches('.')) || group(4).is_empty() {
            minor_dirty = true;
            dirty = true;
            ver = format!("{}.0.0{}", group(3), group(6));
        } else if is_x(group(5).trim_start_matches('.')) || group(5).is_empty() {
            dirty = true;
            patch_dirty = true;
            ver = format!("{}{}.0{}", group(3), group(4), group(6));
        }
        let con = Version::new(&ver).map_err(|_| SemverError::Other("constraint parser error".to_string()))?;
        let op = op_for(group(1)).ok_or_else(|| SemverError::Other(format!("improper constraint: {}", quote(c))))?;
        return Ok(Constraint { con, op, minor_dirty, dirty, patch_dirty });
    }
    Ok(Constraint { con: Version::default(), op: Op::TildeOrEqual, minor_dirty: false, patch_dirty: false, dirty: true })
}

impl Constraints {
    /// `NewConstraint`.
    pub fn new(c: &str) -> Result<Constraints, SemverError> {
        if c.len() > MAX_CONSTRAINT_LEN {
            return Err(SemverError::ConstraintTooLong);
        }
        let c = rewrite_range(c);
        let ors: Vec<&str> = c.split("||").collect();
        if ors.len() > MAX_CONSTRAINT_GROUPS {
            return Err(SemverError::TooManyConstraintGroups);
        }
        let mut constraints = Vec::with_capacity(ors.len());
        let mut contains_pre = vec![false; ors.len()];
        for (k, v) in ors.iter().enumerate() {
            if !regexes().valid_constraint.is_match(v) {
                return Err(SemverError::Other(format!("improper constraint: {}", quote(v))));
            }
            let mut cs: Vec<&str> = regexes().find_constraint.find_iter(v).map(|m| m.as_str()).collect();
            if cs.is_empty() {
                cs.push(v);
            }
            let mut result = Vec::with_capacity(cs.len());
            for s in cs {
                let pc = parse_constraint(s)?;
                if !pc.con.pre.is_empty() {
                    contains_pre[k] = true;
                }
                result.push(pc);
            }
            constraints.push(result);
        }
        Ok(Constraints { constraints, contains_pre })
    }

    /// `Constraints.Check` (IncludePrerelease false).
    pub fn check(&self, v: &Version) -> bool {
        self.constraints.iter().enumerate().any(|(i, group)| group.iter().all(|c| c.check(v, self.contains_pre[i])))
    }
}

impl Constraint {
    fn check(&self, v: &Version, include_pre: bool) -> bool {
        if !v.pre.is_empty() && !include_pre {
            return false;
        }
        let c = self;
        match c.op {
            Op::NotEqual => {
                if c.dirty {
                    if c.con.major != v.major {
                        return true;
                    }
                    if c.con.minor != v.minor && !c.minor_dirty {
                        return true;
                    } else if c.minor_dirty {
                        return false;
                    } else if c.con.patch != v.patch && !c.patch_dirty {
                        return true;
                    } else if c.patch_dirty {
                        if !v.pre.is_empty() || !c.con.pre.is_empty() {
                            return compare_prerelease(&v.pre, &c.con.pre) != Ordering::Equal;
                        }
                        return false;
                    }
                }
                v.compare(&c.con) != Ordering::Equal
            }
            Op::GreaterThan => {
                if !c.dirty {
                    return v.compare(&c.con) == Ordering::Greater;
                }
                if v.major > c.con.major {
                    true
                } else if v.major < c.con.major || c.minor_dirty {
                    false
                } else if c.patch_dirty {
                    v.minor > c.con.minor
                } else {
                    v.compare(&c.con) == Ordering::Greater
                }
            }
            Op::LessThan => v.compare(&c.con) == Ordering::Less,
            Op::GreaterThanEqual => v.compare(&c.con) != Ordering::Less,
            Op::LessThanEqual => {
                if !c.dirty {
                    return v.compare(&c.con) != Ordering::Greater;
                }
                !(v.major > c.con.major || (v.major == c.con.major && v.minor > c.con.minor && !c.minor_dirty))
            }
            Op::Tilde => constraint_tilde(v, c),
            Op::TildeOrEqual => {
                if c.dirty {
                    return constraint_tilde(v, c);
                }
                v.compare(&c.con) == Ordering::Equal
            }
            Op::Caret => {
                if v.compare(&c.con) == Ordering::Less {
                    return false;
                }
                if c.con.major > 0 || c.minor_dirty {
                    return v.major == c.con.major;
                }
                if c.con.major == 0 && v.major > 0 {
                    return false;
                }
                if c.con.minor > 0 || c.patch_dirty {
                    return v.minor == c.con.minor;
                }
                if c.con.minor == 0 && v.minor > 0 {
                    return false;
                }
                c.con.patch == v.patch
            }
        }
    }
}

fn constraint_tilde(v: &Version, c: &Constraint) -> bool {
    if v.compare(&c.con) == Ordering::Less {
        return false;
    }
    if c.con.major == 0 && c.con.minor == 0 && c.con.patch == 0 && !c.minor_dirty && !c.patch_dirty {
        return true;
    }
    if v.major != c.con.major {
        return false;
    }
    if v.minor != c.con.minor && !c.minor_dirty {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_versions() {
        assert_eq!(Version::strict_new("1.2.3-beta.1+build.7").unwrap().to_string(), "1.2.3-beta.1+build.7");
        for (input, want) in [
            ("", "version string empty"),
            ("1.2", "invalid semantic version"),
            ("v1.2.3", "invalid characters in version"),
            ("01.2.3", "version segment starts with 0"),
            ("1.2.3-", "invalid prerelease string"),
            ("1.2.3-01", "version segment starts with 0"),
            ("1.2.3+", "invalid metadata string"),
            ("1.2.3+a..b", "invalid metadata string"),
            ("99999999999999999999.0.0", "strconv.ParseUint: parsing \"99999999999999999999\": value out of range"),
        ] {
            assert_eq!(Version::strict_new(input).unwrap_err().to_string(), want, "{input:?}");
        }
    }

    #[test]
    fn constraints_check_like_masterminds() {
        let check = |c: &str, v: &str| Constraints::new(c).unwrap().check(&Version::new(v).unwrap());
        assert!(check(">=1.0.0 <2.0.0", "1.4.0"));
        assert!(!check(">=1.0.0 <2.0.0", "2.0.0"));
        assert!(check("^2.0.0", "2.9.1"));
        assert!(!check("^2.0.0", "3.0.0"));
        assert!(check("~1.2", "1.2.9"));
        assert!(!check("~1.2", "1.3.0"));
        assert!(check("1.2 - 1.4.5", "1.4.5"));
        assert!(!check("1.2 - 1.4.5", "1.4.6"));
        assert!(check("*", "0.0.1"));
        assert!(!check("*", "1.0.0-beta"));
        assert!(check(">=1.0.0-0", "1.0.0-beta"));
        assert!(check("<1.0.0 || >=3", "3.1.0"));
        assert!(check("!=1.2.x", "1.3.0"));
        assert!(!check("!=1.2.x", "1.2.7"));
        assert_eq!(Constraints::new("not-a-range").unwrap_err().to_string(), "improper constraint: \"not-a-range\"");
        assert_eq!(Constraints::new(&"1".repeat(513)).unwrap_err().to_string(), "constraint string is too long (max 512 bytes)");
    }
}
