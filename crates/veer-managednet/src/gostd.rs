//! The bits of Go's standard library this package needs that no shared
//! crate has yet: `net.ParseMAC`, the Unix `path/filepath` functions
//! (`Clean`, `Join`, `Dir`, `Base`, `Ext`, `Match`, `Glob`) and the text of
//! an `*os.PathError`.
//!
// RIIR-NEEDS: veer-gocompat (net.ParseMAC, path/filepath, os.PathError text).
// Private copies; move them once veer-gocompat has them.

/// Go `net.ParseMAC`: colon/dash pairs or dotted quads, 6, 8 or 20 bytes.
pub(crate) fn parse_mac(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if s.len() < 14 {
        return None;
    }
    let xtoi2 = |s: &[u8], e: u8| -> Option<u8> {
        if s.len() > 2 && s[2] != e {
            return None;
        }
        let hex = |c: u8| (c as char).to_digit(16);
        Some((hex(*s.first()?)? * 16 + hex(*s.get(1)?)?) as u8)
    };
    if s[2] == b':' || s[2] == b'-' {
        if (s.len() + 1) % 3 != 0 {
            return None;
        }
        let n = (s.len() + 1) / 3;
        if n != 6 && n != 8 && n != 20 {
            return None;
        }
        return (0..n).map(|i| xtoi2(&s[3 * i..], s[2])).collect();
    }
    if s[4] == b'.' {
        if (s.len() + 1) % 5 != 0 {
            return None;
        }
        let n = 2 * (s.len() + 1) / 5;
        if n != 6 && n != 8 && n != 20 {
            return None;
        }
        let mut hw = Vec::with_capacity(n);
        for x in (0..n / 2).map(|i| 5 * i) {
            hw.push(xtoi2(&s[x..x + 2], 0)?);
            hw.push(xtoi2(&s[x + 2..], s[4])?);
        }
        return Some(hw);
    }
    None
}

/// Go `*os.PathError` text: `<op> <path>: <errno text>`.
pub(crate) fn path_error(op: &str, path: &str, err: &std::io::Error) -> String {
    format!("{op} {path}: {}", io_error_text(err))
}

/// The Go text of an OS error (its errno text), else Rust's.
pub(crate) fn io_error_text(err: &std::io::Error) -> String {
    match err.raw_os_error() {
        Some(code) => veer_sys::errno::errno_text(code),
        None => err.to_string(),
    }
}

/// Go `path/filepath` with Unix rules (the daemon only runs on Linux).
pub(crate) mod filepath {
    /// Go `filepath.IsAbs`.
    pub(crate) fn is_abs(path: &str) -> bool {
        path.starts_with('/')
    }

    /// Go `filepath.Clean`.
    pub(crate) fn clean(path: &str) -> String {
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
    pub(crate) fn join(parts: &[&str]) -> String {
        match parts.iter().position(|p| !p.is_empty()) {
            Some(first) => clean(&parts[first..].join("/")),
            None => String::new(),
        }
    }

    /// Go `filepath.Split`.
    pub(crate) fn split(path: &str) -> (&str, &str) {
        match path.rfind('/') {
            Some(i) => (&path[..i + 1], &path[i + 1..]),
            None => ("", path),
        }
    }

    /// Go `filepath.Dir`.
    pub(crate) fn dir(path: &str) -> String {
        clean(split(path).0)
    }

    /// Go `filepath.Base`.
    pub(crate) fn base(path: &str) -> String {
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
    pub(crate) fn ext(path: &str) -> &str {
        let name = split(path).1;
        match name.rfind('.') {
            Some(i) => &name[i..],
            None => "",
        }
    }

    /// Go `filepath.ErrBadPattern`.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct ErrBadPattern;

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
    pub(crate) fn match_pattern(pattern: &str, name: &str) -> Result<bool, ErrBadPattern> {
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
    pub(crate) fn glob(pattern: &str) -> Result<Vec<String>, ErrBadPattern> {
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mac_formats() {
        assert_eq!(parse_mac("BC:24:11:31:53:DB"), Some(vec![0xbc, 0x24, 0x11, 0x31, 0x53, 0xdb]));
        assert_eq!(parse_mac("bc-24-11-31-53-db"), Some(vec![0xbc, 0x24, 0x11, 0x31, 0x53, 0xdb]));
        assert_eq!(parse_mac("bc24.1131.53db"), Some(vec![0xbc, 0x24, 0x11, 0x31, 0x53, 0xdb]));
        assert_eq!(parse_mac("02:00:00:00:00:00:00:01").map(|m| m.len()), Some(8));
        for bad in ["vmbr1", "bc:24:11:31:53-db", "bc:24:11:31:53:d", "zz:24:11:31:53:db", "bc:24:11:31:53:db:"] {
            assert_eq!(parse_mac(bad), None, "{bad}");
        }
    }

    #[test]
    fn filepath_clean_join_dir() {
        for (input, want) in [
            ("/etc/network/../x//y/.", "/etc/x/y"),
            ("", "."),
            ("a/../..", ".."),
            ("../../a/b/..", "../../a"),
            ("/..", "/"),
            ("a//b/./c/", "a/b/c"),
        ] {
            assert_eq!(filepath::clean(input), want, "{input}");
        }
        assert_eq!(filepath::join(&["/etc/network", "interfaces.d/*.cfg"]), "/etc/network/interfaces.d/*.cfg");
        assert_eq!(filepath::join(&["", "", "a", "", "b"]), "a/b");
        assert_eq!(filepath::dir("/etc/network/interfaces"), "/etc/network");
        assert_eq!(filepath::dir("interfaces"), ".");
        assert_eq!(filepath::base("/etc/pve/lxc/101.conf"), "101.conf");
        assert_eq!(filepath::ext("/etc/pve/lxc/101.conf"), ".conf");
        assert_eq!(filepath::ext("/etc.d/noext"), "");
    }

    #[test]
    fn filepath_match_follows_go() {
        for (p, n, want) in [
            ("*.cfg", "a.cfg", true),
            ("*.cfg", ".hidden.cfg", true),
            ("*", "a/b", false),
            ("a?c", "abc", true),
            ("[a-c]x", "bx", true),
            ("[^a-c]x", "bx", false),
            ("\\*", "*", true),
            ("*x*y", "axbxcy", true),
        ] {
            assert_eq!(filepath::match_pattern(p, n), Ok(want), "{p} {n}");
        }
        for bad in ["[", "a\\", "[]", "[a-"] {
            assert!(filepath::match_pattern(bad, "x").is_err(), "{bad}");
        }
    }
}
