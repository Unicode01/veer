//! Go `path/filepath` with Unix rules (the daemon only runs on Linux); on
//! Unix `path.Clean` is the same as [`clean`].

use crate::os::SyscallError;

/// Go `filepath.IsAbs`.
pub fn is_abs(path: &str) -> bool {
    path.starts_with('/')
}

/// Go `filepath.Clean`.
pub fn clean(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    let mut dotdot = 0usize; // leading ".." elements that cannot be removed
    for elem in path.split('/') {
        match elem {
            "" | "." => {}
            ".." => {
                if parts.len() > dotdot {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                    dotdot = parts.len();
                }
            }
            _ => parts.push(elem),
        }
    }
    let joined = parts.join("/");
    match (rooted, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".to_string(),
        (false, false) => joined,
    }
}

/// Go `filepath.Join`.
pub fn join(parts: &[&str]) -> String {
    match parts.iter().position(|p| !p.is_empty()) {
        Some(first) => clean(&parts[first..].join("/")),
        None => String::new(),
    }
}

/// Go `filepath.Split`.
pub fn split(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(i) => (&path[..i + 1], &path[i + 1..]),
        None => ("", path),
    }
}

/// Go `filepath.Dir`.
pub fn dir(path: &str) -> String {
    clean(split(path).0)
}

/// Go `filepath.Base`.
pub fn base(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    split(trimmed).1.to_string()
}

/// Go `filepath.Ext`.
pub fn ext(path: &str) -> &str {
    let name = split(path).1;
    match name.rfind('.') {
        Some(i) => &name[i..],
        None => "",
    }
}

/// Go `filepath.ErrBadPattern`.
#[derive(Debug, PartialEq, Eq)]
pub struct ErrBadPattern;

impl std::fmt::Display for ErrBadPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("syntax error in pattern")
    }
}

impl std::error::Error for ErrBadPattern {}

/// One rune of `s` the way Go's utf8.DecodeRune reads it.
fn decode_rune(s: &[u8]) -> (u32, usize) {
    let len = match s.first() {
        None => return (0xfffd, 0),
        Some(b) if *b < 0x80 => return (*b as u32, 1),
        Some(0xc2..=0xdf) => 2,
        Some(0xe0..=0xef) => 3,
        Some(0xf0..=0xf4) => 4,
        Some(_) => return (0xfffd, 1),
    };
    match s.get(..len).and_then(|b| std::str::from_utf8(b).ok()) {
        Some(text) => (text.chars().next().map_or(0xfffd, |c| c as u32), len),
        None => (0xfffd, 1),
    }
}

/// Go `filepath.Match`.
pub fn match_pattern(pattern: &str, name: &str) -> Result<bool, ErrBadPattern> {
    let mut pattern = pattern.as_bytes();
    let mut name = name.as_bytes();
    'pattern: while !pattern.is_empty() {
        let (star, chunk, rest) = scan_chunk(pattern);
        pattern = rest;
        if star && chunk.is_empty() {
            // A trailing * matches the rest unless it has a '/'.
            return Ok(!name.contains(&b'/'));
        }
        let (t, ok, err) = match_chunk(chunk, name);
        if ok && (t.is_empty() || !pattern.is_empty()) {
            name = t;
            continue;
        }
        if let Some(err) = err {
            return Err(err);
        }
        if star {
            // Look for a match skipping i+1 bytes; never skip a '/'.
            let mut i = 0;
            while i < name.len() && name[i] != b'/' {
                let (t, ok, err) = match_chunk(chunk, &name[i + 1..]);
                if ok {
                    if pattern.is_empty() && !t.is_empty() {
                        i += 1;
                        continue;
                    }
                    name = t;
                    continue 'pattern;
                }
                if let Some(err) = err {
                    return Err(err);
                }
                i += 1;
            }
        }
        return Ok(false);
    }
    Ok(name.is_empty())
}

fn scan_chunk(mut pattern: &[u8]) -> (bool, &[u8], &[u8]) {
    let mut star = false;
    while pattern.first() == Some(&b'*') {
        pattern = &pattern[1..];
        star = true;
    }
    let mut inrange = false;
    let mut i = 0;
    while i < pattern.len() {
        match pattern[i] {
            b'\\' if i + 1 < pattern.len() => i += 1,
            b'[' => inrange = true,
            b']' => inrange = false,
            b'*' if !inrange => return (star, &pattern[..i], &pattern[i..]),
            _ => {}
        }
        i += 1;
    }
    (star, pattern, &[])
}

/// Whether `chunk` (no '*') matches the start of `s`: (rest, ok, error).
/// After a mismatch the chunk is still checked for syntax errors.
fn match_chunk<'a>(mut chunk: &[u8], mut s: &'a [u8]) -> (&'a [u8], bool, Option<ErrBadPattern>) {
    let mut failed = false;
    while !chunk.is_empty() {
        failed = failed || s.is_empty();
        match chunk[0] {
            b'[' => {
                let mut r = 0u32;
                if !failed {
                    let (rr, n) = decode_rune(s);
                    r = rr;
                    s = &s[n..];
                }
                chunk = &chunk[1..];
                let negated = chunk.first() == Some(&b'^');
                if negated {
                    chunk = &chunk[1..];
                }
                let mut matched = false;
                let mut nrange = 0;
                loop {
                    if chunk.first() == Some(&b']') && nrange > 0 {
                        chunk = &chunk[1..];
                        break;
                    }
                    let (lo, rest) = match get_esc(chunk) {
                        Ok(v) => v,
                        Err(e) => return (&[], false, Some(e)),
                    };
                    chunk = rest;
                    let mut hi = lo;
                    if chunk[0] == b'-' {
                        match get_esc(&chunk[1..]) {
                            Ok((h, rest)) => {
                                hi = h;
                                chunk = rest;
                            }
                            Err(e) => return (&[], false, Some(e)),
                        }
                    }
                    matched = matched || (lo <= r && r <= hi);
                    nrange += 1;
                }
                failed = failed || matched == negated;
            }
            b'?' => {
                if !failed {
                    failed = s[0] == b'/';
                    s = &s[decode_rune(s).1..];
                }
                chunk = &chunk[1..];
            }
            c => {
                let mut c = c;
                if c == b'\\' {
                    chunk = &chunk[1..];
                    match chunk.first() {
                        Some(escaped) => c = *escaped,
                        None => return (&[], false, Some(ErrBadPattern)),
                    }
                }
                if !failed {
                    failed = c != s[0];
                    s = &s[1..];
                }
                chunk = &chunk[1..];
            }
        }
    }
    if failed {
        return (&[], false, None);
    }
    (s, true, None)
}

/// A possibly escaped character of a class and the rest of the chunk.
fn get_esc(chunk: &[u8]) -> Result<(u32, &[u8]), ErrBadPattern> {
    let mut chunk = match chunk.first() {
        None | Some(b'-') | Some(b']') => return Err(ErrBadPattern),
        Some(b'\\') => &chunk[1..],
        Some(_) => chunk,
    };
    if chunk.is_empty() {
        return Err(ErrBadPattern);
    }
    let (r, n) = decode_rune(chunk);
    if r == 0xfffd && n == 1 {
        return Err(ErrBadPattern);
    }
    chunk = &chunk[n..];
    if chunk.is_empty() {
        return Err(ErrBadPattern);
    }
    Ok((r, chunk))
}

fn has_meta(path: &str) -> bool {
    path.bytes().any(|b| matches!(b, b'*' | b'?' | b'[' | b'\\'))
}

/// Go `filepath.Glob`: matches sorted per directory; file system errors
/// are ignored, only a malformed pattern is an error.
pub fn glob(pattern: &str) -> Result<Vec<String>, ErrBadPattern> {
    glob_depth(pattern, 0)
}

fn glob_depth(pattern: &str, depth: usize) -> Result<Vec<String>, ErrBadPattern> {
    if depth == 10000 {
        return Err(ErrBadPattern);
    }
    match_pattern(pattern, "")?;
    if !has_meta(pattern) {
        return Ok(match std::fs::symlink_metadata(pattern) {
            Ok(_) => vec![pattern.to_string()],
            Err(_) => Vec::new(),
        });
    }
    let (dir, file) = split(pattern);
    let dir = match dir {
        "" => ".".to_string(),
        "/" => "/".to_string(),
        _ => dir[..dir.len() - 1].to_string(),
    };
    if !has_meta(&dir) {
        return glob_dir(&dir, file, Vec::new());
    }
    if dir == pattern {
        return Err(ErrBadPattern);
    }
    let mut matches = Vec::new();
    for d in glob_depth(&dir, depth + 1)? {
        matches = glob_dir(&d, file, matches)?;
    }
    Ok(matches)
}

fn glob_dir(dir: &str, pattern: &str, mut matches: Vec<String>) -> Result<Vec<String>, ErrBadPattern> {
    if !std::fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
        return Ok(matches);
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(matches);
    };
    let mut names: Vec<String> = entries.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    for name in names {
        if match_pattern(pattern, &name)? {
            matches.push(join(&[dir, &name]));
        }
    }
    Ok(matches)
}

/// Go `filepath.Abs`: a clean absolute path, joined to the working
/// directory when relative.
pub fn abs(path: &str) -> Result<String, SyscallError> {
    if is_abs(path) {
        return Ok(clean(path));
    }
    let cwd = std::env::current_dir().map_err(|err| SyscallError::new("getwd", err))?;
    Ok(join(&[&cwd.to_string_lossy(), path]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_join_dir_follow_go() {
        for (input, want) in [
            ("/etc/network/../x//y/.", "/etc/x/y"),
            ("", "."),
            ("/", "/"),
            ("//", "/"),
            ("/..", "/"),
            ("/../a", "/a"),
            ("a/b/..", "a"),
            ("a/../..", ".."),
            ("../../a/b/..", "../../a"),
            ("./a/./b/", "a/b"),
            ("abc/def/../../..", ".."),
            ("/abc/def/../../..", "/"),
            ("a//b/./c/", "a/b/c"),
        ] {
            assert_eq!(clean(input), want, "{input}");
        }
        assert_eq!(join(&["/etc/network", "interfaces.d/*.cfg"]), "/etc/network/interfaces.d/*.cfg");
        assert_eq!(join(&["", "", "a", "", "b"]), "a/b");
        assert_eq!(join(&["", ""]), "");
        assert_eq!(dir("/etc/network/interfaces"), "/etc/network");
        assert_eq!(dir("interfaces"), ".");
        assert_eq!(dir("/opt/veer/"), "/opt/veer");
        assert_eq!(base("/etc/pve/lxc/101.conf"), "101.conf");
        assert_eq!(base("/"), "/");
        assert_eq!(ext("/etc/pve/lxc/101.conf"), ".conf");
        assert_eq!(ext("/etc.d/noext"), "");
        assert_eq!(abs("/opt/veer/../veer").unwrap(), "/opt/veer");
        assert!(is_abs(&abs("x").unwrap()) || cfg!(windows));
    }

    #[test]
    fn match_follows_go() {
        for (p, n, want) in [
            ("*.cfg", "a.cfg", true),
            ("*.cfg", ".hidden.cfg", true),
            ("*", "a/b", false),
            ("a?c", "abc", true),
            ("[a-c]x", "bx", true),
            ("[^a-c]x", "bx", false),
            (r"\*", "*", true),
            ("*x*y", "axbxcy", true),
        ] {
            assert_eq!(match_pattern(p, n), Ok(want), "{p} {n}");
        }
        for bad in ["[", "a\\", "[]", "[a-"] {
            assert!(match_pattern(bad, "x").is_err(), "{bad}");
        }
    }
}
