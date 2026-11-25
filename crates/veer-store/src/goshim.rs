//! Private stand-ins for the Go standard-library behaviour this crate needs
//! (`log.Printf`, `%q`, `strconv`, `encoding/json.Valid`, RFC3339Nano,
//! errno text, `strings.ToLower`).
//!
//! RIIR-NEEDS: every item here belongs in `veer-gocompat`; it had no API yet
//! when this crate was ported. Replace the bodies with calls into
//! `veer_gocompat` once it has them:
//! - `log_printf` / `set_log_output` -> `veer_gocompat::log` (Go `log.Printf`,
//!   `log.SetOutput`). The stand-in stamps UTC; Go stamps local time.
//! - `quote` -> Go `strconv.Quote` (`%q`). The stand-in knows the common
//!   non-printable ranges but not Unicode's unassigned code points.
//! - `format_float_g` -> Go `strconv.FormatFloat(v, 'g', -1, 64)`.
//! - `parse_int` / `parse_uint` -> Go `strconv.ParseInt/ParseUint(s, 10, 64)`.
//! - `json_valid` -> Go `encoding/json.Valid`.
//! - `rfc3339_nano_utc_now` -> `GoTime` formatting with `time.RFC3339Nano`.
//! - `errno_text` / `path_error` -> Go `syscall.Errno.Error()` and
//!   `*fs.PathError` text.
//! - `to_lower` -> Go `strings.ToLower`.

use std::io::Write;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

type LogSink = Box<dyn Write + Send>;

static LOG_OUTPUT: Mutex<Option<LogSink>> = Mutex::new(None);

/// Go `log.SetOutput` for the log lines this crate writes. `None` restores
/// stderr.
pub fn set_log_output(output: Option<Box<dyn Write + Send>>) {
    *LOG_OUTPUT.lock().unwrap_or_else(|e| e.into_inner()) = output;
}

/// Go `log.Printf(msg)` with the standard flags: `YYYY/MM/DD HH:MM:SS msg\n`.
pub(crate) fn log_printf(msg: &str) {
    let (date, _) = civil_from_unix(SystemTime::now());
    let line = format!(
        "{:04}/{:02}/{:02} {:02}:{:02}:{:02} {}{}",
        date.0,
        date.1,
        date.2,
        date.3,
        date.4,
        date.5,
        msg,
        if msg.ends_with('\n') { "" } else { "\n" }
    );
    let mut guard = LOG_OUTPUT.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_mut() {
        Some(out) => {
            let _ = out.write_all(line.as_bytes());
        }
        None => {
            let _ = std::io::stderr().write_all(line.as_bytes());
        }
    }
}

/// (year, month, day, hour, minute, second) in UTC and the nanoseconds.
fn civil_from_unix(t: SystemTime) -> ((i64, u32, u32, u32, u32, u32), u32) {
    let (secs, nanos) = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            let mut secs = -(d.as_secs() as i64);
            let mut nanos = d.subsec_nanos();
            if nanos > 0 {
                secs -= 1;
                nanos = 1_000_000_000 - nanos;
            }
            (secs, nanos)
        }
    };
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400) as u32;
    // Howard Hinnant's days_from_civil inverse.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    ((y, m, d, sod / 3600, sod / 60 % 60, sod % 60), nanos)
}

/// Go `time.Now().UTC().Format(time.RFC3339Nano)`.
pub(crate) fn rfc3339_nano_utc_now() -> String {
    rfc3339_nano_utc(SystemTime::now())
}

pub(crate) fn rfc3339_nano_utc(t: SystemTime) -> String {
    let ((y, mo, d, h, mi, s), nanos) = civil_from_unix(t);
    let mut out = format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}");
    if nanos != 0 {
        let frac = format!("{nanos:09}");
        out.push('.');
        out.push_str(frac.trim_end_matches('0'));
    }
    out.push('Z');
    out
}

/// Go `strconv.Quote` (`%q`) over raw bytes; invalid UTF-8 bytes become
/// `\xNN` like in Go.
pub(crate) fn quote_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 2);
    out.push('"');
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                for c in valid.chars() {
                    push_quoted_rune(&mut out, c);
                }
                break;
            }
            Err(e) => {
                let (valid, after) = rest.split_at(e.valid_up_to());
                for c in std::str::from_utf8(valid).unwrap_or_default().chars() {
                    push_quoted_rune(&mut out, c);
                }
                // Go decodes an invalid sequence one byte at a time.
                out.push_str(&format!("\\x{:02x}", after[0]));
                rest = &after[1..];
            }
        }
    }
    out.push('"');
    out
}

/// Go `strconv.Quote` (`%q`) for a string.
pub(crate) fn quote(s: &str) -> String {
    quote_bytes(s.as_bytes())
}

fn push_quoted_rune(out: &mut String, c: char) {
    if c == '"' || c == '\\' {
        out.push('\\');
        out.push(c);
        return;
    }
    if is_print(c) {
        out.push(c);
        return;
    }
    match c {
        '\u{07}' => out.push_str("\\a"),
        '\u{08}' => out.push_str("\\b"),
        '\u{0c}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{0b}' => out.push_str("\\v"),
        _ => {
            let r = c as u32;
            if r < 0x20 || r == 0x7f {
                out.push_str(&format!("\\x{r:02x}"));
            } else if r < 0x10000 {
                out.push_str(&format!("\\u{r:04x}"));
            } else {
                out.push_str(&format!("\\U{r:08x}"));
            }
        }
    }
}

/// Approximation of Go `strconv.IsPrint`: letters, marks, numbers,
/// punctuation, symbols and the ASCII space.
fn is_print(c: char) -> bool {
    let r = c as u32;
    if r < 0x80 {
        return (0x20..0x7f).contains(&r);
    }
    if c.is_control() {
        return false;
    }
    const NOT_PRINT: &[(u32, u32)] = &[
        (0x00a0, 0x00a0),
        (0x00ad, 0x00ad),
        (0x0600, 0x0605),
        (0x061c, 0x061c),
        (0x06dd, 0x06dd),
        (0x070f, 0x070f),
        (0x08e2, 0x08e2),
        (0x1680, 0x1680),
        (0x180e, 0x180e),
        (0x2000, 0x200f),
        (0x2028, 0x202f),
        (0x205f, 0x2064),
        (0x2066, 0x206f),
        (0x3000, 0x3000),
        (0xd800, 0xdfff),
        (0xe000, 0xf8ff),
        (0xfeff, 0xfeff),
        (0xfff9, 0xfffb),
        (0xfffe, 0xffff),
        (0x110bd, 0x110bd),
        (0x110cd, 0x110cd),
        (0x13430, 0x1343f),
        (0x1bca0, 0x1bca3),
        (0x1d173, 0x1d17a),
        (0xe0001, 0xe0001),
        (0xe0020, 0xe007f),
        (0xf0000, 0x10ffff),
    ];
    !NOT_PRINT.iter().any(|&(lo, hi)| (lo..=hi).contains(&r))
}

/// Go `strconv.FormatFloat(v, 'g', -1, 64)`.
pub(crate) fn format_float_g(v: f64) -> String {
    if v.is_nan() {
        return "NaN".to_string();
    }
    if v.is_infinite() {
        return if v > 0.0 { "+Inf" } else { "-Inf" }.to_string();
    }
    let neg = v.is_sign_negative();
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    if v == 0.0 {
        out.push('0');
        return out;
    }
    // Shortest round-trip digits, as Go's Ryu-based shortest formatting.
    let sci = format!("{:e}", v.abs());
    let (mant, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let digits: Vec<u8> = mant.bytes().filter(|b| b.is_ascii_digit()).collect();
    let exp10: i64 = exp.parse().unwrap_or(0);
    let nd = digits.len() as i64;
    let dp = exp10 + 1;
    let x = dp - 1;
    if x < -4 || x >= 6 {
        out.push(digits[0] as char);
        if nd > 1 {
            out.push('.');
            for &d in &digits[1..] {
                out.push(d as char);
            }
        }
        out.push('e');
        out.push(if x < 0 { '-' } else { '+' });
        let ax = x.abs();
        if ax < 10 {
            out.push('0');
        }
        out.push_str(&ax.to_string());
        return out;
    }
    if dp > 0 {
        for i in 0..dp {
            out.push(if i < nd { digits[i as usize] as char } else { '0' });
        }
    } else {
        out.push('0');
    }
    let frac = (nd - dp).max(0);
    if frac > 0 {
        out.push('.');
        for i in 1..=frac {
            let j = dp + i - 1;
            out.push(if (0..nd).contains(&j) { digits[j as usize] as char } else { '0' });
        }
    }
    out
}

/// Error text of Go `strconv.NumError.Err`.
pub(crate) const ERR_SYNTAX: &str = "invalid syntax";
pub(crate) const ERR_RANGE: &str = "value out of range";

/// Go `strconv.ParseUint(s, 10, 64)`; the error is `NumError.Err` text.
pub(crate) fn parse_uint(s: &[u8]) -> Result<u64, &'static str> {
    if s.is_empty() {
        return Err(ERR_SYNTAX);
    }
    let mut n: u64 = 0;
    const CUTOFF: u64 = u64::MAX / 10 + 1;
    for &c in s {
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u64,
            b'a'..=b'z' | b'A'..=b'Z' => return Err(ERR_SYNTAX),
            _ => return Err(ERR_SYNTAX),
        };
        if n >= CUTOFF {
            return Err(ERR_RANGE);
        }
        n *= 10;
        let n1 = n.wrapping_add(d);
        if n1 < n {
            return Err(ERR_RANGE);
        }
        n = n1;
    }
    Ok(n)
}

/// Go `strconv.ParseInt(s, 10, 64)`; the error is `NumError.Err` text.
pub(crate) fn parse_int(s: &[u8]) -> Result<i64, &'static str> {
    if s.is_empty() {
        return Err(ERR_SYNTAX);
    }
    let (neg, digits) = match s[0] {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    let un = parse_uint(digits)?;
    let cutoff = 1u64 << 63;
    if !neg && un >= cutoff {
        return Err(ERR_RANGE);
    }
    if neg && un > cutoff {
        return Err(ERR_RANGE);
    }
    Ok(if neg { (un as i64).wrapping_neg() } else { un as i64 })
}

/// Go `strings.ToLower` (simple per-rune case mapping, so U+0130 becomes
/// `i` and a final sigma stays `σ`).
pub(crate) fn to_lower(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let mut lower = c.to_lowercase();
        if lower.len() == 1 {
            out.extend(lower);
        } else if c == '\u{130}' {
            out.push('i');
        } else {
            out.push(lower.next().unwrap_or(c));
        }
    }
    out
}

/// Go `encoding/json.Valid`: one JSON value with optional surrounding
/// whitespace, nesting up to 10000 levels, any byte >= 0x20 inside strings.
pub(crate) fn json_valid(data: &[u8]) -> bool {
    const MAX_DEPTH: usize = 10_000;
    #[derive(Clone, Copy, PartialEq)]
    enum Ctx {
        Array,
        Object,
    }
    let mut stack: Vec<Ctx> = Vec::new();
    let mut i = 0usize;
    let n = data.len();
    let skip_ws = |i: &mut usize| {
        while *i < n && matches!(data[*i], b' ' | b'\t' | b'\n' | b'\r') {
            *i += 1;
        }
    };
    // Parse a value at i; containers push onto the stack and return to the
    // loop below, which handles separators.
    loop {
        // Expect a value.
        skip_ws(&mut i);
        if i >= n {
            return false;
        }
        match data[i] {
            b'{' => {
                stack.push(Ctx::Object);
                if stack.len() > MAX_DEPTH {
                    return false;
                }
                i += 1;
                skip_ws(&mut i);
                if i < n && data[i] == b'}' {
                    stack.pop();
                    i += 1;
                } else {
                    if !scan_object_key(data, &mut i) {
                        return false;
                    }
                    continue;
                }
            }
            b'[' => {
                stack.push(Ctx::Array);
                if stack.len() > MAX_DEPTH {
                    return false;
                }
                i += 1;
                skip_ws(&mut i);
                if i < n && data[i] == b']' {
                    stack.pop();
                    i += 1;
                } else {
                    continue;
                }
            }
            b'"' => {
                if !scan_string(data, &mut i) {
                    return false;
                }
            }
            b'-' | b'0'..=b'9' => {
                if !scan_number(data, &mut i) {
                    return false;
                }
            }
            b't' => {
                if !data[i..].starts_with(b"true") {
                    return false;
                }
                i += 4;
            }
            b'f' => {
                if !data[i..].starts_with(b"false") {
                    return false;
                }
                i += 5;
            }
            b'n' => {
                if !data[i..].starts_with(b"null") {
                    return false;
                }
                i += 4;
            }
            _ => return false,
        }
        // After a value: close containers or move to the next element.
        loop {
            skip_ws(&mut i);
            match stack.last() {
                None => return i == n,
                Some(Ctx::Array) => {
                    if i >= n {
                        return false;
                    }
                    match data[i] {
                        b',' => {
                            i += 1;
                            break;
                        }
                        b']' => {
                            stack.pop();
                            i += 1;
                        }
                        _ => return false,
                    }
                }
                Some(Ctx::Object) => {
                    if i >= n {
                        return false;
                    }
                    match data[i] {
                        b',' => {
                            i += 1;
                            skip_ws(&mut i);
                            if !scan_object_key(data, &mut i) {
                                return false;
                            }
                            break;
                        }
                        b'}' => {
                            stack.pop();
                            i += 1;
                        }
                        _ => return false,
                    }
                }
            }
        }
    }
}

/// Scans `"key"` and the following `:`.
fn scan_object_key(data: &[u8], i: &mut usize) -> bool {
    if *i >= data.len() || data[*i] != b'"' || !scan_string(data, i) {
        return false;
    }
    while *i < data.len() && matches!(data[*i], b' ' | b'\t' | b'\n' | b'\r') {
        *i += 1;
    }
    if *i >= data.len() || data[*i] != b':' {
        return false;
    }
    *i += 1;
    true
}

fn scan_string(data: &[u8], i: &mut usize) -> bool {
    let n = data.len();
    *i += 1; // opening quote
    while *i < n {
        let c = data[*i];
        match c {
            b'"' => {
                *i += 1;
                return true;
            }
            b'\\' => {
                *i += 1;
                if *i >= n {
                    return false;
                }
                match data[*i] {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => *i += 1,
                    b'u' => {
                        *i += 1;
                        for _ in 0..4 {
                            if *i >= n || !data[*i].is_ascii_hexdigit() {
                                return false;
                            }
                            *i += 1;
                        }
                    }
                    _ => return false,
                }
            }
            _ if c < 0x20 => return false,
            _ => *i += 1,
        }
    }
    false
}

fn scan_number(data: &[u8], i: &mut usize) -> bool {
    let n = data.len();
    if data[*i] == b'-' {
        *i += 1;
    }
    if *i >= n {
        return false;
    }
    match data[*i] {
        b'0' => *i += 1,
        b'1'..=b'9' => {
            while *i < n && data[*i].is_ascii_digit() {
                *i += 1;
            }
        }
        _ => return false,
    }
    if *i < n && data[*i] == b'.' {
        *i += 1;
        if *i >= n || !data[*i].is_ascii_digit() {
            return false;
        }
        while *i < n && data[*i].is_ascii_digit() {
            *i += 1;
        }
    }
    if *i < n && (data[*i] == b'e' || data[*i] == b'E') {
        *i += 1;
        if *i < n && (data[*i] == b'+' || data[*i] == b'-') {
            *i += 1;
        }
        if *i >= n || !data[*i].is_ascii_digit() {
            return false;
        }
        while *i < n && data[*i].is_ascii_digit() {
            *i += 1;
        }
    }
    true
}

/// Go `syscall.Errno.Error()` text for the errno of `err` (Linux table);
/// other platforms fall back to the OS text.
pub(crate) fn errno_text(err: &std::io::Error) -> String {
    #[cfg(target_os = "linux")]
    if let Some(code) = err.raw_os_error() {
        let text = match code {
            1 => "operation not permitted",
            2 => "no such file or directory",
            4 => "interrupted system call",
            5 => "input/output error",
            6 => "no such device or address",
            9 => "bad file descriptor",
            11 => "resource temporarily unavailable",
            12 => "cannot allocate memory",
            13 => "permission denied",
            14 => "bad address",
            16 => "device or resource busy",
            17 => "file exists",
            18 => "invalid cross-device link",
            19 => "no such device",
            20 => "not a directory",
            21 => "is a directory",
            22 => "invalid argument",
            23 => "too many open files in system",
            24 => "too many open files",
            26 => "text file busy",
            27 => "file too large",
            28 => "no space left on device",
            30 => "read-only file system",
            31 => "too many links",
            36 => "file name too long",
            40 => "too many levels of symbolic links",
            75 => "value too large for defined data type",
            95 => "operation not supported",
            116 => "stale NFS file handle",
            122 => "disk quota exceeded",
            _ => return format!("errno {code}"),
        };
        return text.to_string();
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

/// Go `*fs.PathError` text: `op path: errno`.
pub(crate) fn path_error(op: &str, path: &str, err: &std::io::Error) -> String {
    format!("{op} {path}: {}", errno_text(err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn quote_matches_go() {
        assert_eq!(quote("abc"), r#""abc""#);
        assert_eq!(quote("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(quote("\n\t\u{7}\u{0}\u{7f}"), r#""\n\t\a\x00\x7f""#);
        assert_eq!(quote("é漢\u{a0}\u{2028}"), "\"é漢\\u00a0\\u2028\"");
        assert_eq!(quote("\u{1f600}"), "\"\u{1f600}\"");
        assert_eq!(quote_bytes(b"A\xffB"), r#""A\xffB""#);
    }

    #[test]
    fn format_float_g_matches_go() {
        for (v, want) in [
            (1.5, "1.5"),
            (2.0, "2"),
            (1e300, "1e+300"),
            (1e20, "1e+20"),
            (123456.0, "123456"),
            (1234567.0, "1.234567e+06"),
            (1e6, "1e+06"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (-0.5, "-0.5"),
            (0.0, "0"),
            (-0.0, "-0"),
            (100.0, "100"),
            (f64::INFINITY, "+Inf"),
        ] {
            assert_eq!(format_float_g(v), want, "{v}");
        }
    }

    #[test]
    fn parse_int_matches_go() {
        assert_eq!(parse_int(b"42"), Ok(42));
        assert_eq!(parse_int(b"+42"), Ok(42));
        assert_eq!(parse_int(b"-9223372036854775808"), Ok(i64::MIN));
        assert_eq!(parse_int(b"9223372036854775808"), Err(ERR_RANGE));
        assert_eq!(parse_int(b"abc"), Err(ERR_SYNTAX));
        assert_eq!(parse_int(b""), Err(ERR_SYNTAX));
        assert_eq!(parse_int(b"1.5"), Err(ERR_SYNTAX));
        assert_eq!(parse_uint(b"-1"), Err(ERR_SYNTAX));
        assert_eq!(parse_uint(b"18446744073709551615"), Ok(u64::MAX));
        assert_eq!(parse_uint(b"18446744073709551616"), Err(ERR_RANGE));
    }

    #[test]
    fn json_valid_matches_go() {
        for ok in [
            "{}", "[]", " null ", "0", "-0.5e+10", r#"{"a":[1,2,{"b":null}],"c":"\u00e9"}"#, "\"x\"", "[[]]",
        ] {
            assert!(json_valid(ok.as_bytes()), "{ok}");
        }
        for bad in [
            "", " ", "{", "[1,]", "{\"a\":}", "01", "1.", "tru", "{} {}", "\"\u{1}\"", "{,}", "[1 2]", "{\"a\" 1}", "\"\\x\"",
        ] {
            assert!(!json_valid(bad.as_bytes()), "{bad}");
        }
        let deep_ok = "[".repeat(10_000) + &"]".repeat(10_000);
        assert!(json_valid(deep_ok.as_bytes()));
        let deep_bad = "[".repeat(10_001) + &"]".repeat(10_001);
        assert!(!json_valid(deep_bad.as_bytes()));
    }

    #[test]
    fn rfc3339_nano_matches_go() {
        let t = UNIX_EPOCH + Duration::new(1_764_065_430, 123_400_000);
        assert_eq!(rfc3339_nano_utc(t), "2025-11-25T10:10:30.1234Z");
        let t = UNIX_EPOCH + Duration::new(951_782_400, 0);
        assert_eq!(rfc3339_nano_utc(t), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn to_lower_matches_go() {
        assert_eq!(to_lower("ABC"), "abc");
        assert_eq!(to_lower("\u{130}X"), "ix");
        assert_eq!(to_lower("ΣΑΣ"), "σασ");
    }
}
