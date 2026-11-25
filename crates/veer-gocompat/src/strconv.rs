//! Go `strconv` parsing with Go's error values (`*strconv.NumError`):
//! `strconv.ParseInt: parsing "x": invalid syntax` / `value out of range`.
//!
//! Formatting (FormatFloat, Quote) lives in [`crate::fmt`].
//! Not supported: base 0 (prefix detection) for the integer parsers and
//! hexadecimal floats in [`parse_float`]; the daemon does not use them.

use std::fmt;

/// `strconv.ErrSyntax` / `strconv.ErrRange`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumErrorKind {
    Syntax,
    Range,
}

impl NumErrorKind {
    /// The `NumError.Err` text.
    pub fn text(self) -> &'static str {
        match self {
            NumErrorKind::Syntax => "invalid syntax",
            NumErrorKind::Range => "value out of range",
        }
    }
}

/// Go `*strconv.NumError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NumError {
    /// "ParseInt", "ParseUint", "ParseFloat", "Atoi", "ParseBool".
    pub func: &'static str,
    pub num: String,
    pub kind: NumErrorKind,
}

impl NumError {
    fn new(func: &'static str, num: &str, kind: NumErrorKind) -> NumError {
        NumError { func, num: num.to_string(), kind }
    }
}

impl fmt::Display for NumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "strconv.{}: parsing {}: {}", self.func, crate::fmt::quote(&self.num), self.kind.text())
    }
}

impl std::error::Error for NumError {}

fn digit_value(c: u8) -> Option<u64> {
    match c {
        b'0'..=b'9' => Some((c - b'0') as u64),
        b'a'..=b'z' => Some((c - b'a' + 10) as u64),
        b'A'..=b'Z' => Some((c - b'A' + 10) as u64),
        _ => None,
    }
}

fn parse_uint_impl(func: &'static str, s: &str, base: u32, bit_size: u32) -> Result<u64, NumError> {
    assert!((2..=36).contains(&base), "strconv: base {base} is not supported");
    if s.is_empty() {
        return Err(NumError::new(func, s, NumErrorKind::Syntax));
    }
    let bit_size = if bit_size == 0 { 64 } else { bit_size };
    let max: u64 = if bit_size >= 64 { u64::MAX } else { (1u64 << bit_size) - 1 };
    let mut n: u64 = 0;
    let mut overflow = false;
    for &c in s.as_bytes() {
        let d = match digit_value(c) {
            Some(d) if d < base as u64 => d,
            _ => return Err(NumError::new(func, s, NumErrorKind::Syntax)),
        };
        if overflow {
            continue;
        }
        match n.checked_mul(base as u64).and_then(|v| v.checked_add(d)) {
            Some(v) if v <= max => n = v,
            _ => overflow = true,
        }
    }
    if overflow {
        return Err(NumError::new(func, s, NumErrorKind::Range));
    }
    Ok(n)
}

/// Go `strconv.ParseUint(s, base, bitSize)` for bases 2 to 36.
pub fn parse_uint(s: &str, base: u32, bit_size: u32) -> Result<u64, NumError> {
    parse_uint_impl("ParseUint", s, base, bit_size)
}

fn parse_int_impl(func: &'static str, s: &str, base: u32, bit_size: u32) -> Result<i64, NumError> {
    if s.is_empty() {
        return Err(NumError::new(func, s, NumErrorKind::Syntax));
    }
    let (neg, digits) = match s.as_bytes()[0] {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    let bit_size = if bit_size == 0 { 64 } else { bit_size };
    let un = match parse_uint_impl(func, digits, base, 64) {
        Ok(v) => v,
        Err(e) if e.kind == NumErrorKind::Range => return Err(NumError::new(func, s, NumErrorKind::Range)),
        Err(_) => return Err(NumError::new(func, s, NumErrorKind::Syntax)),
    };
    let cutoff = 1u64 << (bit_size - 1);
    if !neg && un >= cutoff || neg && un > cutoff {
        return Err(NumError::new(func, s, NumErrorKind::Range));
    }
    Ok(if neg { (un as i64).wrapping_neg() } else { un as i64 })
}

/// Go `strconv.ParseInt(s, base, bitSize)` for bases 2 to 36.
pub fn parse_int(s: &str, base: u32, bit_size: u32) -> Result<i64, NumError> {
    parse_int_impl("ParseInt", s, base, bit_size)
}

/// Go `strconv.Atoi`.
pub fn atoi(s: &str) -> Result<i64, NumError> {
    parse_int_impl("Atoi", s, 10, 64)
}

/// Go `strconv.ParseBool`.
pub fn parse_bool(s: &str) -> Result<bool, NumError> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(NumError::new("ParseBool", s, NumErrorKind::Syntax)),
    }
}

/// Go `underscoreOK` for a decimal number.
fn underscore_ok(s: &str) -> bool {
    let s = s.strip_prefix(['+', '-']).unwrap_or(s);
    let mut saw = b'^';
    for &c in s.as_bytes() {
        if c.is_ascii_digit() {
            saw = b'0';
            continue;
        }
        if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
            continue;
        }
        if saw == b'_' {
            return false;
        }
        saw = b'!';
    }
    saw != b'_'
}

/// Go `strconv.ParseFloat(s, bitSize)` for decimal input (with Go's
/// `inf`/`infinity`/`nan` spellings and digit-separating underscores).
pub fn parse_float(s: &str, bit_size: u32) -> Result<f64, NumError> {
    let syntax = || NumError::new("ParseFloat", s, NumErrorKind::Syntax);
    if s.is_empty() {
        return Err(syntax());
    }
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    let lower = body.to_ascii_lowercase();
    if lower == "inf" || lower == "infinity" {
        return Ok(if s.starts_with('-') { f64::NEG_INFINITY } else { f64::INFINITY });
    }
    if lower == "nan" && body.len() == s.len() {
        return Ok(f64::NAN);
    }
    if body.is_empty()
        || !body.bytes().all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-' | b'_'))
        || body.starts_with(['+', '-'])
    {
        return Err(syntax());
    }
    let cleaned;
    let text = if s.contains('_') {
        if !underscore_ok(s) {
            return Err(syntax());
        }
        cleaned = s.replace('_', "");
        cleaned.as_str()
    } else {
        s
    };
    if bit_size == 32 {
        let f: f32 = text.parse().map_err(|_| syntax())?;
        if f.is_infinite() {
            return Err(NumError::new("ParseFloat", s, NumErrorKind::Range));
        }
        Ok(f as f64)
    } else {
        let f: f64 = text.parse().map_err(|_| syntax())?;
        if f.is_infinite() {
            return Err(NumError::new("ParseFloat", s, NumErrorKind::Range));
        }
        Ok(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e<T: std::fmt::Debug>(r: Result<T, NumError>) -> String {
        r.unwrap_err().to_string()
    }

    #[test]
    fn errors_like_go() {
        assert_eq!(e(parse_int("", 10, 64)), "strconv.ParseInt: parsing \"\": invalid syntax");
        assert_eq!(e(parse_int("+", 10, 64)), "strconv.ParseInt: parsing \"+\": invalid syntax");
        assert_eq!(parse_int("+5", 10, 64), Ok(5));
        assert_eq!(parse_int("-0", 10, 64), Ok(0));
        assert_eq!(
            e(parse_int("99999999999999999999", 10, 64)),
            "strconv.ParseInt: parsing \"99999999999999999999\": value out of range"
        );
        assert_eq!(e(parse_int("-9223372036854775809", 10, 64)).ends_with("value out of range"), true);
        assert_eq!(parse_int("-9223372036854775808", 10, 64), Ok(i64::MIN));
        assert_eq!(e(parse_int("200", 10, 8)), "strconv.ParseInt: parsing \"200\": value out of range");
        assert_eq!(e(parse_int("1_0", 10, 64)), "strconv.ParseInt: parsing \"1_0\": invalid syntax");
        assert_eq!(e(parse_uint("+5", 10, 64)), "strconv.ParseUint: parsing \"+5\": invalid syntax");
        assert_eq!(e(parse_uint("-9223372036854775809", 10, 64)).ends_with("invalid syntax"), true);
        assert_eq!(parse_uint("fF", 16, 8), Ok(255));
        assert_eq!(e(atoi(" 1")), "strconv.Atoi: parsing \" 1\": invalid syntax");
        assert_eq!(e(atoi("99999999999999999999")), "strconv.Atoi: parsing \"99999999999999999999\": value out of range");
        assert_eq!(parse_float("1e-400", 64), Ok(0.0));
        assert_eq!(e(parse_float("1e400", 64)), "strconv.ParseFloat: parsing \"1e400\": value out of range");
        assert_eq!(parse_float("1_0", 64), Ok(10.0));
        assert_eq!(parse_float(".5", 64), Ok(0.5));
        assert_eq!(parse_float("5.", 64), Ok(5.0));
        assert_eq!(parse_float("+Inf", 64), Ok(f64::INFINITY));
        assert!(parse_float("nan", 64).unwrap().is_nan());
        assert_eq!(e(parse_float("+-1", 64)), "strconv.ParseFloat: parsing \"+-1\": invalid syntax");
        assert_eq!(e(parse_float(" 1", 64)), "strconv.ParseFloat: parsing \" 1\": invalid syntax");
        assert_eq!(parse_bool("T"), Ok(true));
        assert_eq!(e(parse_bool("yes")), "strconv.ParseBool: parsing \"yes\": invalid syntax");
    }
}
