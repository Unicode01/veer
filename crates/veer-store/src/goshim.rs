//! Go standard-library behaviour the store needs, mostly from
//! `veer-gocompat`; the few helpers it does not have yet live here.
//!
//! RIIR-NEEDS (move to veer-gocompat when it grows them):
//! - `log.SetOutput`: `set_log_output` redirects this crate's log lines
//!   (tests capture the migration log with it);
//! - `strconv.ParseInt/ParseUint` error kinds (`parse_int`, `parse_uint`);
//! - `syscall.Errno.Error()` / `*fs.PathError` text (`errno_text`,
//!   `path_error`);
//! - `strings.ToLower` (`to_lower`).

use std::io::Write;
use std::sync::Mutex;

use veer_gocompat::time::GoTime;

pub(crate) use veer_gocompat::fmt::{quote, quote_bytes};
pub(crate) use veer_gocompat::json::valid as json_valid;

type LogSink = Box<dyn Write + Send>;

static LOG_OUTPUT: Mutex<Option<LogSink>> = Mutex::new(None);

/// Go `log.SetOutput` for the log lines this crate writes. `None` restores
/// the standard logger (stderr).
pub fn set_log_output(output: Option<Box<dyn Write + Send>>) {
    *LOG_OUTPUT.lock().unwrap_or_else(|e| e.into_inner()) = output;
}

/// Go `log.Printf(msg)` with the standard flags.
pub(crate) fn log_printf(msg: &str) {
    let mut guard = LOG_OUTPUT.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_mut() {
        Some(out) => {
            let line = veer_gocompat::log::format_line(&GoTime::now().local(), msg);
            let _ = out.write_all(&line);
        }
        None => {
            drop(guard);
            veer_gocompat::log::output(msg);
        }
    }
}

/// Go `time.Now().UTC().Format(time.RFC3339Nano)`.
pub(crate) fn rfc3339_nano_utc_now() -> String {
    GoTime::now().utc().format_rfc3339_nano()
}

/// Go `strconv.FormatFloat(v, 'g', -1, 64)`.
pub(crate) fn format_float_g(v: f64) -> String {
    veer_gocompat::fmt::format_float(v, b'g', -1, 64)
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
    for &c in s {
        if !c.is_ascii_digit() {
            return Err(ERR_SYNTAX);
        }
        n = n
            .checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(c - b'0')))
            .ok_or(ERR_RANGE)?;
    }
    Ok(n)
}

/// Go `strconv.ParseInt(s, 10, 64)`; the error is `NumError.Err` text.
pub(crate) fn parse_int(s: &[u8]) -> Result<i64, &'static str> {
    let (neg, digits) = match s.first() {
        Some(b'+') => (false, &s[1..]),
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    let un = parse_uint(digits)?;
    const CUTOFF: u64 = 1 << 63;
    if (!neg && un >= CUTOFF) || (neg && un > CUTOFF) {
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
    s.chars()
        .map(|c| {
            let mut lower = c.to_lowercase();
            if lower.len() == 1 {
                lower.next().unwrap_or(c)
            } else if c == '\u{130}' {
                'i'
            } else {
                lower.next().unwrap_or(c)
            }
        })
        .collect()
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

    #[test]
    fn helpers_match_go() {
        assert_eq!(quote("a\"b\n"), r#""a\"b\n""#);
        assert_eq!(quote_bytes(b"A\xffB"), r#""A\xffB""#);
        for (v, want) in [(1.5, "1.5"), (2.0, "2"), (1e300, "1e+300"), (1e20, "1e+20"), (1234567.0, "1.234567e+06")] {
            assert_eq!(format_float_g(v), want, "{v}");
        }
        assert!(json_valid(br#"{"a":[1,{"b":null}]}"#));
        assert!(!json_valid(b"[1,]"));
        let now = rfc3339_nano_utc_now();
        assert!(now.ends_with('Z') && now.len() >= 20, "{now}");
    }

    #[test]
    fn parse_int_matches_go() {
        assert_eq!(parse_int(b"42"), Ok(42));
        assert_eq!(parse_int(b"+42"), Ok(42));
        assert_eq!(parse_int(b"-9223372036854775808"), Ok(i64::MIN));
        assert_eq!(parse_int(b"9223372036854775808"), Err(ERR_RANGE));
        assert_eq!(parse_int(b"abc"), Err(ERR_SYNTAX));
        assert_eq!(parse_int(b""), Err(ERR_SYNTAX));
        assert_eq!(parse_int(b"-"), Err(ERR_SYNTAX));
        assert_eq!(parse_int(b"1.5"), Err(ERR_SYNTAX));
        assert_eq!(parse_uint(b"-1"), Err(ERR_SYNTAX));
        assert_eq!(parse_uint(b"18446744073709551615"), Ok(u64::MAX));
        assert_eq!(parse_uint(b"18446744073709551616"), Err(ERR_RANGE));
    }

    #[test]
    fn to_lower_matches_go() {
        assert_eq!(to_lower("ABC"), "abc");
        assert_eq!(to_lower("\u{130}X"), "ix");
        assert_eq!(to_lower("ΣΑΣ"), "σασ");
    }
}
