//! Private stand-ins for the Go standard-library behaviour this crate needs:
//! `net.IP` / `net.ParseIP` / `net.ParseCIDR` / `net.IPNet.String`,
//! `net.HardwareAddr.String`, `strconv.Quote` (`%q`), `fmt`'s `%v` of a
//! string slice, FNV-1a-32, `syscall.Errno` text and the `log` package's line
//! format.
// RIIR-NEEDS: veer-gocompat (net, strconv.Quote, fmt %v, hash/fnv, errno,
// log). These are private copies until that crate has them; move them there
// and delete this module.

mod errno;
mod log;
mod net;

pub(crate) use self::errno::errno_text;
pub(crate) use self::log::log_line;
pub use self::net::{parse_cidr, parse_ip, IpMask, IpNet, NetIp};
pub(crate) use self::net::{hardware_addr_string, ParseError};

/// Go `hash/fnv` New32a over data.
pub(crate) fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in data {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Go `fmt.Sprintf("%v", items)` for a `[]string`: `[a b c]`.
pub(crate) fn fmt_string_slice(items: &[String]) -> String {
    let mut out = String::from("[");
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(' ');
        }
        out.push_str(item);
    }
    out.push(']');
    out
}

/// Go `strconv.Quote` (what `%q` prints for a string).
pub(crate) fn go_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            c if is_go_print(c) => out.push(c),
            c if (c as u32) < 0x80 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push('"');
    out
}

/// Approximates Go `strconv.IsPrint`: exact for ASCII and Latin-1; above
/// that, control, format, separator, surrogate and private-use code points
/// count as not printable.
fn is_go_print(c: char) -> bool {
    let code = c as u32;
    if code < 0x80 {
        return (0x20..0x7f).contains(&code);
    }
    if code < 0xa1 {
        return false; // C1 controls and U+00A0 (a space separator)
    }
    if code == 0xad {
        return false; // soft hyphen, a format character
    }
    if c.is_control() || c.is_whitespace() {
        return false;
    }
    !matches!(code,
        0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f | 0xfeff | 0xfff9..=0xfffb
        | 0xe000..=0xf8ff | 0xf0000..=0x10ffff | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f
        | 0x180e | 0x110bd | 0xe0001..=0xe007f | 0xfffe | 0xffff)
}

/// A Go `syscall.Errno`: its `Display` is Go's text for the number, so an
/// error chain renders as Go's `err.Error()` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GoErrno(pub i32);

impl std::fmt::Display for GoErrno {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&errno_text(self.0))
    }
}

impl std::error::Error for GoErrno {}

/// Whether any error in err's chain is the errno, as Go's `errors.Is(err,
/// unix.EXXX)`.
pub(crate) fn error_is_errno(err: &anyhow::Error, errno: i32) -> bool {
    err.chain()
        .any(|cause| cause.downcast_ref::<GoErrno>().map(|e| e.0) == Some(errno))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a32_matches_go() {
        assert_eq!(fnv1a32(b""), 0x811c9dc5);
        assert_eq!(fnv1a32(b"a"), 0xe40c292c);
        assert_eq!(fnv1a32(b"foobar"), 0xbf9cf968);
    }

    #[test]
    fn go_quote_escapes_like_strconv() {
        assert_eq!(go_quote("br-lan"), "\"br-lan\"");
        assert_eq!(go_quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(go_quote("\t\n\u{1}"), "\"\\t\\n\\x01\"");
        assert_eq!(go_quote("\u{80}é"), "\"\\u0080é\"");
    }

    #[test]
    fn fmt_string_slice_is_go_v() {
        assert_eq!(fmt_string_slice(&[]), "[]");
        assert_eq!(fmt_string_slice(&["a".into(), "b".into()]), "[a b]");
    }
}
