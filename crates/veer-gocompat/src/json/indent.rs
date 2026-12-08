//! Port of encoding/json indent.go (Compact, Indent, HTMLEscape) and Valid.

use super::error::{Error, Result};
use super::scanner::{check_valid, Scanner, SCAN_CONTINUE, SCAN_END_ARRAY, SCAN_END_OBJECT, SCAN_ERROR, SCAN_SKIP_SPACE};

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Go `json.Valid`.
pub fn valid(data: &[u8]) -> bool {
    check_valid(data, &mut Scanner::new()).is_ok()
}

/// Go `appendHTMLEscape` / `json.HTMLEscape`: `<`, `>`, `&`, U+2028 and
/// U+2029 escaped anywhere in `src`.
pub fn html_escape(dst: &mut Vec<u8>, src: &[u8]) {
    let mut start = 0;
    let mut i = 0;
    while i < src.len() {
        let c = src[i];
        if c == b'<' || c == b'>' || c == b'&' {
            dst.extend_from_slice(&src[start..i]);
            dst.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX[(c >> 4) as usize], HEX[(c & 0xF) as usize]]);
            start = i + 1;
        }
        if c == 0xE2 && i + 2 < src.len() && src[i + 1] == 0x80 && src[i + 2] & !1 == 0xA8 {
            dst.extend_from_slice(&src[start..i]);
            dst.extend_from_slice(&[b'\\', b'u', b'2', b'0', b'2', HEX[(src[i + 2] & 0xF) as usize]]);
            start = i + 3;
        }
        i += 1;
    }
    dst.extend_from_slice(&src[start..]);
}

/// Go `appendCompact`: removes insignificant space; with `escape`, also
/// HTML-escapes like the encoder. On error `dst` is left as it was.
pub(crate) fn append_compact(dst: &mut Vec<u8>, src: &[u8], escape: bool) -> Result<()> {
    let orig_len = dst.len();
    let mut scan = Scanner::new();
    let mut start = 0;
    for (i, &c) in src.iter().enumerate() {
        if escape && (c == b'<' || c == b'>' || c == b'&') {
            if start < i {
                dst.extend_from_slice(&src[start..i]);
            }
            dst.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX[(c >> 4) as usize], HEX[(c & 0xF) as usize]]);
            start = i + 1;
        }
        if escape && c == 0xE2 && i + 2 < src.len() && src[i + 1] == 0x80 && src[i + 2] & !1 == 0xA8 {
            if start < i {
                dst.extend_from_slice(&src[start..i]);
            }
            dst.extend_from_slice(&[b'\\', b'u', b'2', b'0', b'2', HEX[(src[i + 2] & 0xF) as usize]]);
            start = i + 3;
        }
        let v = scan.step(c);
        if v >= SCAN_SKIP_SPACE {
            if v == SCAN_ERROR {
                break;
            }
            if start < i {
                dst.extend_from_slice(&src[start..i]);
            }
            start = i + 1;
        }
    }
    if scan.eof() == SCAN_ERROR {
        dst.truncate(orig_len);
        return Err(scan.take_error());
    }
    if start < src.len() {
        dst.extend_from_slice(&src[start..]);
    }
    Ok(())
}

/// Go `json.Compact`.
pub fn compact(dst: &mut Vec<u8>, src: &[u8]) -> Result<()> {
    append_compact(dst, src, false)
}

fn append_newline(dst: &mut Vec<u8>, prefix: &str, indent: &str, depth: usize) {
    dst.push(b'\n');
    dst.extend_from_slice(prefix.as_bytes());
    for _ in 0..depth {
        dst.extend_from_slice(indent.as_bytes());
    }
}

/// Go `appendIndent` / `json.Indent`. On error `dst` is left as it was.
pub fn indent(dst: &mut Vec<u8>, src: &[u8], prefix: &str, indent: &str) -> Result<()> {
    let orig_len = dst.len();
    let mut scan = Scanner::new();
    let mut need_indent = false;
    let mut depth: usize = 0;
    for &c in src {
        scan.bytes += 1;
        let v = scan.step(c);
        if v == SCAN_SKIP_SPACE {
            continue;
        }
        if v == SCAN_ERROR {
            break;
        }
        if need_indent && v != SCAN_END_OBJECT && v != SCAN_END_ARRAY {
            need_indent = false;
            depth += 1;
            append_newline(dst, prefix, indent, depth);
        }
        if v == SCAN_CONTINUE {
            dst.push(c);
            continue;
        }
        match c {
            b'{' | b'[' => {
                need_indent = true;
                dst.push(c);
            }
            b',' => {
                dst.push(c);
                append_newline(dst, prefix, indent, depth);
            }
            b':' => {
                dst.push(c);
                dst.push(b' ');
            }
            b'}' | b']' => {
                if need_indent {
                    need_indent = false;
                } else {
                    depth = depth.saturating_sub(1);
                    append_newline(dst, prefix, indent, depth);
                }
                dst.push(c);
            }
            _ => dst.push(c),
        }
    }
    if scan.eof() == SCAN_ERROR {
        dst.truncate(orig_len);
        let err: Error = scan.take_error();
        return Err(err);
    }
    Ok(())
}
