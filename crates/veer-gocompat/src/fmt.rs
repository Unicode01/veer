//! Go `strconv` and `fmt` number and string formatting, for the places
//! where Go code formats values into messages, logs or wire text.
//!
//! - [`format_float`] is `strconv.FormatFloat` (formats `'e'`, `'f'`, `'g'`,
//!   shortest or fixed precision, 32 or 64 bits).
//! - [`v_float`] / [`v_float32`] are `%v` (and `%g`) of a float64/float32.
//! - [`quote`] / [`quote_bytes`] are `strconv.Quote` and `%q` of a string;
//!   [`quote_rune`] is `strconv.QuoteRune` (`%q` of a rune).
//! - [`f_float`] is `%.Nf`, [`e_float`] is `%.Ne`.

use crate::unicode::{append_rune, decode_rune, is_print, valid_rune, RUNE_ERROR};

const LOWERHEX: &[u8; 16] = b"0123456789abcdef";

/// Decimal digits of a float: `d` holds `nd` significant digits (no
/// trailing zeros), the decimal point sits `dp` digits from the left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Digits {
    pub d: Vec<u8>,
    pub dp: i32,
}

impl Digits {
    fn nd(&self) -> i32 {
        self.d.len() as i32
    }
}

/// Parses Rust `{:e}` output ("1.2345e-7", "1e21", "5e-324") of a
/// non-negative finite value into digits (trailing zeros trimmed).
fn parse_exp_form(s: &str) -> Digits {
    let (mant, exp) = s.split_once('e').expect("exponent form");
    let exp: i32 = exp.parse().expect("exponent");
    let mut d: Vec<u8> = mant.bytes().filter(|b| *b != b'.').collect();
    while d.len() > 1 && *d.last().unwrap() == b'0' {
        d.pop();
    }
    if d == b"0" {
        return Digits { d: Vec::new(), dp: 0 };
    }
    Digits { d, dp: exp + 1 }
}

/// Shortest decimal digits that round-trip at the given bit size (what Go's
/// Ryu-based shortest formatting produces).
pub(crate) fn shortest_digits(abs: f64, bits: u32) -> Digits {
    if abs == 0.0 {
        return Digits { d: Vec::new(), dp: 0 };
    }
    let s = if bits == 32 {
        format!("{:e}", abs as f32)
    } else {
        format!("{:e}", abs)
    };
    let digits = parse_exp_form(&s);
    round_tie_to_even(abs, bits, digits)
}

/// Rust's shortest formatting breaks an exact tie between two shortest
/// candidates upwards; Go's (Ryu) picks the even one. When `abs` lies
/// exactly halfway between the candidate and its lower neighbour (same
/// digit count), switch to the even neighbour if it also round-trips.
fn round_tie_to_even(abs: f64, bits: u32, digits: Digits) -> Digits {
    let nd = digits.d.len();
    if nd == 0 || (digits.d[nd - 1] - b'0') % 2 == 0 {
        return digits;
    }
    // Cheap filter: rounded to nd+1 digits, a tie ends in 5.
    let probe = if bits == 32 { format!("{:.*e}", nd, abs as f32) } else { format!("{:.*e}", nd, abs) };
    if !probe.split_once('e').is_some_and(|(m, _)| m.ends_with('5')) {
        return digits;
    }
    // Exact decimal expansion of abs (at most 767 significant digits).
    let exact = if bits == 32 { format!("{:.800e}", abs as f32) } else { format!("{:.800e}", abs) };
    let exact = parse_exp_form(&exact);
    // Tie: exactly nd+1 significant digits ending in 5, one below the candidate.
    if exact.d.len() != nd + 1 || exact.d[nd] != b'5' || exact.dp != digits.dp {
        return digits;
    }
    let mut lower = exact.d[..nd].to_vec();
    let mut upper = lower.clone();
    // upper = lower + 1 in the last digit (with carry).
    let mut i = nd;
    loop {
        if i == 0 {
            return digits; // carry out of the top digit: not a plain tie
        }
        i -= 1;
        if upper[i] == b'9' {
            upper[i] = b'0';
        } else {
            upper[i] += 1;
            break;
        }
    }
    let even = if (lower[nd - 1] - b'0') % 2 == 0 { std::mem::take(&mut lower) } else { upper };
    if even == digits.d {
        return digits;
    }
    let text = format!("0.{}e{}", String::from_utf8_lossy(&even), digits.dp);
    let round_trips = if bits == 32 {
        text.parse::<f32>().map(|v| v == abs as f32).unwrap_or(false)
    } else {
        text.parse::<f64>().map(|v| v == abs).unwrap_or(false)
    };
    if !round_trips {
        return digits;
    }
    let mut d = even;
    while d.len() > 1 && *d.last().unwrap() == b'0' {
        d.pop();
    }
    Digits { d, dp: digits.dp }
}

/// Digits of `abs` correctly rounded to `n` significant digits (n >= 1).
fn fixed_digits(abs: f64, bits: u32, n: usize) -> Digits {
    if abs == 0.0 {
        return Digits { d: Vec::new(), dp: 0 };
    }
    let s = if bits == 32 {
        format!("{:.*e}", n - 1, abs as f32)
    } else {
        format!("{:.*e}", n - 1, abs)
    };
    parse_exp_form(&s)
}

fn fmt_e(dst: &mut Vec<u8>, neg: bool, d: &Digits, prec: i32, fmt: u8) {
    if neg {
        dst.push(b'-');
    }
    let ch = if d.nd() == 0 { b'0' } else { d.d[0] };
    dst.push(ch);
    if prec > 0 {
        dst.push(b'.');
        let mut i = 1;
        let m = d.nd().min(prec + 1);
        if i < m {
            dst.extend_from_slice(&d.d[i as usize..m as usize]);
            i = m;
        }
        while i <= prec {
            dst.push(b'0');
            i += 1;
        }
    }
    dst.push(fmt);
    let mut exp = d.dp - 1;
    if d.nd() == 0 {
        exp = 0;
    }
    if exp < 0 {
        dst.push(b'-');
        exp = -exp;
    } else {
        dst.push(b'+');
    }
    if exp < 10 {
        dst.push(b'0');
        dst.push(b'0' + exp as u8);
    } else if exp < 100 {
        dst.push(b'0' + (exp / 10) as u8);
        dst.push(b'0' + (exp % 10) as u8);
    } else {
        dst.push(b'0' + (exp / 100) as u8);
        dst.push(b'0' + ((exp / 10) % 10) as u8);
        dst.push(b'0' + (exp % 10) as u8);
    }
}

fn fmt_f(dst: &mut Vec<u8>, neg: bool, d: &Digits, prec: i32) {
    if neg {
        dst.push(b'-');
    }
    if d.dp > 0 {
        let m = d.nd().min(d.dp);
        dst.extend_from_slice(&d.d[..m as usize]);
        for _ in m..d.dp {
            dst.push(b'0');
        }
    } else {
        dst.push(b'0');
    }
    if prec > 0 {
        dst.push(b'.');
        for i in 1..=prec {
            let j = d.dp + i - 1;
            let ch = if 0 <= j && j < d.nd() { d.d[j as usize] } else { b'0' };
            dst.push(ch);
        }
    }
}

/// Go `strconv.AppendFloat(dst, f, fmt, prec, bits)` for `fmt` in
/// `'e' 'E' 'f' 'g' 'G'`; `prec < 0` means shortest.
pub fn append_float(dst: &mut Vec<u8>, f: f64, fmt: u8, prec: i32, bits: u32) {
    let f = if bits == 32 { f as f32 as f64 } else { f };
    if f.is_nan() {
        dst.extend_from_slice(b"NaN");
        return;
    }
    if f.is_infinite() {
        dst.extend_from_slice(if f > 0.0 { b"+Inf" } else { b"-Inf" });
        return;
    }
    let neg = f.is_sign_negative();
    let abs = f.abs();
    let shortest = prec < 0;
    let mut prec = prec;
    let digs;
    if shortest {
        digs = shortest_digits(abs, bits);
        prec = match fmt {
            b'e' | b'E' => (digs.nd() - 1).max(0),
            b'f' => (digs.nd() - digs.dp).max(0),
            _ => digs.nd(),
        };
    } else if fmt == b'f' {
        // Round at dp + prec: Rust's fixed formatting rounds the same way
        // (exact, ties to even).
        let s = if bits == 32 {
            format!("{:.*}", prec as usize, abs as f32)
        } else {
            format!("{:.*}", prec as usize, abs)
        };
        if neg {
            dst.push(b'-');
        }
        dst.extend_from_slice(s.as_bytes());
        return;
    } else {
        let mut digits = prec;
        match fmt {
            b'e' | b'E' => digits += 1,
            _ => {
                if prec == 0 {
                    prec = 1;
                }
                digits = prec;
            }
        }
        digs = fixed_digits(abs, bits, digits.max(1) as usize);
    }
    match fmt {
        b'e' | b'E' => fmt_e(dst, neg, &digs, prec, fmt),
        b'f' => fmt_f(dst, neg, &digs, prec),
        _ => {
            let mut eprec = prec;
            if eprec > digs.nd() && digs.nd() >= digs.dp {
                eprec = digs.nd();
            }
            if shortest {
                eprec = 6;
            }
            let exp = digs.dp - 1;
            if exp < -4 || exp >= eprec {
                if prec > digs.nd() {
                    prec = digs.nd();
                }
                let efmt = if fmt == b'G' { b'E' } else { b'e' };
                fmt_e(dst, neg, &digs, prec - 1, efmt);
                return;
            }
            if prec > digs.dp {
                prec = digs.nd();
            }
            fmt_f(dst, neg, &digs, (prec - digs.dp).max(0));
        }
    }
}

/// Go `strconv.FormatFloat`.
pub fn format_float(f: f64, fmt: u8, prec: i32, bits: u32) -> String {
    let mut out = Vec::with_capacity(24);
    append_float(&mut out, f, fmt, prec, bits);
    String::from_utf8(out).expect("ascii")
}

/// Go `%v` / `%g` of a float64 (and of a float64 held in an interface).
pub fn v_float(f: f64) -> String {
    format_float(f, b'g', -1, 64)
}

/// Go `%v` / `%g` of a float32.
pub fn v_float32(f: f32) -> String {
    format_float(f as f64, b'g', -1, 32)
}

/// Go `%.<prec>f` of a float64.
pub fn f_float(f: f64, prec: usize) -> String {
    format_float(f, b'f', prec as i32, 64)
}

/// Go `%.<prec>e` of a float64.
pub fn e_float(f: f64, prec: usize) -> String {
    format_float(f, b'e', prec as i32, 64)
}

fn append_escaped_rune(buf: &mut Vec<u8>, r: u32, quote: u8) {
    if r == quote as u32 || r == '\\' as u32 {
        buf.push(b'\\');
        append_rune(buf, r);
        return;
    }
    if is_print(r) {
        append_rune(buf, r);
        return;
    }
    match r {
        0x07 => buf.extend_from_slice(b"\\a"),
        0x08 => buf.extend_from_slice(b"\\b"),
        0x0C => buf.extend_from_slice(b"\\f"),
        0x0A => buf.extend_from_slice(b"\\n"),
        0x0D => buf.extend_from_slice(b"\\r"),
        0x09 => buf.extend_from_slice(b"\\t"),
        0x0B => buf.extend_from_slice(b"\\v"),
        _ => {
            if r < ' ' as u32 || r == 0x7F {
                buf.extend_from_slice(b"\\x");
                buf.push(LOWERHEX[(r >> 4) as usize & 0xF]);
                buf.push(LOWERHEX[r as usize & 0xF]);
            } else {
                let r = if valid_rune(r) { r } else { 0xFFFD };
                if r < 0x10000 {
                    buf.extend_from_slice(b"\\u");
                    for s in [12, 8, 4, 0] {
                        buf.push(LOWERHEX[(r >> s) as usize & 0xF]);
                    }
                } else {
                    buf.extend_from_slice(b"\\U");
                    for s in [28, 24, 20, 16, 12, 8, 4, 0] {
                        buf.push(LOWERHEX[(r >> s) as usize & 0xF]);
                    }
                }
            }
        }
    }
}

fn append_quoted(buf: &mut Vec<u8>, s: &[u8], quote: u8) {
    buf.push(quote);
    let mut i = 0;
    while i < s.len() {
        let mut r = s[i] as u32;
        let mut width = 1;
        if r >= 0x80 {
            let (rr, w) = decode_rune(&s[i..]);
            r = rr;
            width = w;
        }
        if width == 1 && r == RUNE_ERROR {
            buf.extend_from_slice(b"\\x");
            buf.push(LOWERHEX[(s[i] >> 4) as usize]);
            buf.push(LOWERHEX[(s[i] & 0xF) as usize]);
            i += 1;
            continue;
        }
        append_escaped_rune(buf, r, quote);
        i += width;
    }
    buf.push(quote);
}

/// Go `strconv.Quote` (and `%q` of a string).
pub fn quote(s: &str) -> String {
    quote_bytes(s.as_bytes())
}

/// Go `strconv.Quote(string(b))` / `%q` of a `[]byte`: invalid UTF-8 bytes
/// are written as `\xNN`.
pub fn quote_bytes(s: &[u8]) -> String {
    let mut buf = Vec::with_capacity(s.len() + 2);
    append_quoted(&mut buf, s, b'"');
    String::from_utf8(buf).expect("quote output is UTF-8")
}

/// Go `strconv.QuoteRune` (and `%q` of a rune).
pub fn quote_rune(r: u32) -> String {
    let r = if valid_rune(r) { r } else { RUNE_ERROR };
    let mut buf = Vec::with_capacity(8);
    buf.push(b'\'');
    append_escaped_rune(&mut buf, r, b'\'');
    buf.push(b'\'');
    String::from_utf8(buf).expect("quote output is UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_like_strconv() {
        assert_eq!(v_float(1e6), "1e+06");
        assert_eq!(v_float(123456.0), "123456");
        assert_eq!(v_float(1234567.0), "1.234567e+06");
        assert_eq!(v_float(0.0001), "0.0001");
        assert_eq!(v_float(0.00001), "1e-05");
        assert_eq!(v_float(0.0), "0");
        assert_eq!(v_float(-0.0), "-0");
        assert_eq!(v_float(f64::NAN), "NaN");
        assert_eq!(v_float(f64::INFINITY), "+Inf");
        assert_eq!(format_float(1.5, b'g', 4, 64), "1.5");
        assert_eq!(format_float(100.0, b'g', 3, 64), "100");
        assert_eq!(format_float(0.0, b'e', 2, 64), "0.00e+00");
        assert_eq!(format_float(0.0, b'e', -1, 64), "0e+00");
        assert_eq!(format_float(1e21, b'e', -1, 64), "1e+21");
        assert_eq!(format_float(1.5e-7, b'e', -1, 64), "1.5e-07");
        assert_eq!(format_float(1e100, b'f', -1, 64).len(), 101);
        assert_eq!(f_float(2.5, 0), "2");
        assert_eq!(f_float(0.125, 2), "0.12");
        assert_eq!(f_float(-0.001, 2), "-0.00");
        assert_eq!(v_float32(0.1), "0.1");
        assert_eq!(e_float(12345.678, 2), "1.23e+04");
    }

    #[test]
    fn quoting_like_strconv() {
        assert_eq!(quote("a\"b\\c\n\t\x07\x7f"), r#""a\"b\\c\n\t\a\x7f""#);
        assert_eq!(quote("中文"), "\"中文\"");
        assert_eq!(quote("\u{200b}\u{a0}"), "\"\\u200b\\u00a0\"");
        assert_eq!(quote("\u{e0001}"), r#""\U000e0001""#);
        assert_eq!(quote_bytes(&[b'a', 0xff]), r#""a\xff""#);
        assert_eq!(quote_rune('\'' as u32), r"'\''");
        assert_eq!(quote_rune('x' as u32), "'x'");
    }
}
