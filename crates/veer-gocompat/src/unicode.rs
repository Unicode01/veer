//! Go `unicode/utf8` decoding and the Unicode predicates of `strconv` and
//! `encoding/json` (ports of utf8.DecodeRune, strconv.IsPrint and
//! encoding/json's foldRune).

use crate::tables::{FOLD, IS_PRINT};

/// U+FFFD, Go's `utf8.RuneError`.
pub const RUNE_ERROR: u32 = 0xFFFD;

/// Go `utf8.DecodeRune`: the first rune of `b` and its width. Invalid or
/// truncated encodings, surrogates and overlong forms yield
/// `(RUNE_ERROR, 1)`; an empty slice yields `(RUNE_ERROR, 0)`.
pub fn decode_rune(b: &[u8]) -> (u32, usize) {
    let n = b.len();
    if n < 1 {
        return (RUNE_ERROR, 0);
    }
    let p0 = b[0];
    if p0 < 0x80 {
        return (p0 as u32, 1);
    }
    // Go's first-byte table: (size, accept range).
    let (size, lo, hi) = match p0 {
        0xC2..=0xDF => (2, 0x80, 0xBF),
        0xE0 => (3, 0xA0, 0xBF),
        0xE1..=0xEC | 0xEE..=0xEF => (3, 0x80, 0xBF),
        0xED => (3, 0x80, 0x9F),
        0xF0 => (4, 0x90, 0xBF),
        0xF1..=0xF3 => (4, 0x80, 0xBF),
        0xF4 => (4, 0x80, 0x8F),
        _ => return (RUNE_ERROR, 1),
    };
    if n < size {
        return (RUNE_ERROR, 1);
    }
    let b1 = b[1];
    if b1 < lo || hi < b1 {
        return (RUNE_ERROR, 1);
    }
    if size == 2 {
        return (((p0 & 0x1F) as u32) << 6 | (b1 & 0x3F) as u32, 2);
    }
    let b2 = b[2];
    if !(0x80..=0xBF).contains(&b2) {
        return (RUNE_ERROR, 1);
    }
    if size == 3 {
        return (
            ((p0 & 0x0F) as u32) << 12 | ((b1 & 0x3F) as u32) << 6 | (b2 & 0x3F) as u32,
            3,
        );
    }
    let b3 = b[3];
    if !(0x80..=0xBF).contains(&b3) {
        return (RUNE_ERROR, 1);
    }
    (
        ((p0 & 0x07) as u32) << 18
            | ((b1 & 0x3F) as u32) << 12
            | ((b2 & 0x3F) as u32) << 6
            | (b3 & 0x3F) as u32,
        4,
    )
}

/// Appends the UTF-8 encoding of `r` like Go `utf8.AppendRune` (invalid
/// runes become U+FFFD).
pub fn append_rune(dst: &mut Vec<u8>, r: u32) {
    let c = char::from_u32(r).unwrap_or('\u{FFFD}');
    let mut buf = [0u8; 4];
    dst.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

/// Go `utf8.ValidRune`.
pub fn valid_rune(r: u32) -> bool {
    r < 0xD800 || (0xE000..=0x10FFFF).contains(&r)
}

/// Converts bytes that may hold invalid UTF-8 the way Go code that ranges
/// over a string sees them: every invalid byte becomes U+FFFD.
pub fn lossy_string(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_owned(),
        Err(_) => {
            let mut out = Vec::with_capacity(b.len() + 8);
            let mut i = 0;
            while i < b.len() {
                let (r, size) = decode_rune(&b[i..]);
                if r == RUNE_ERROR && size == 1 {
                    out.extend_from_slice("\u{FFFD}".as_bytes());
                } else {
                    out.extend_from_slice(&b[i..i + size]);
                }
                i += size;
            }
            // SAFETY-free: every chunk pushed is valid UTF-8.
            String::from_utf8(out).expect("lossy_string produced valid UTF-8")
        }
    }
}

/// Go `strconv.IsPrint`.
pub fn is_print(r: u32) -> bool {
    if r < 0x80 {
        return (0x20..0x7F).contains(&r);
    }
    IS_PRINT
        .binary_search_by(|&(lo, hi)| {
            if hi < r {
                std::cmp::Ordering::Less
            } else if lo > r {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// encoding/json `foldRune`: the smallest rune of `r`'s simple case-fold
/// orbit, with ASCII letters folded to upper case like `appendFoldedName`.
pub fn fold_rune(r: u32) -> u32 {
    if r < 0x80 {
        let c = r as u8;
        return if c.is_ascii_lowercase() { (c - 32) as u32 } else { r };
    }
    match FOLD.binary_search_by_key(&r, |&(from, _)| from) {
        Ok(i) => FOLD[i].1,
        Err(_) => r,
    }
}

/// encoding/json `foldName`: ASCII letters upper-cased, other runes folded
/// with [`fold_rune`]; invalid UTF-8 bytes become U+FFFD.
pub fn fold_name(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len());
    let mut i = 0;
    while i < name.len() {
        let c = name[i];
        if c < 0x80 {
            out.push(c.to_ascii_uppercase());
            i += 1;
            continue;
        }
        let (r, n) = decode_rune(&name[i..]);
        append_rune(&mut out, fold_rune(r));
        i += n;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_rune_matches_go() {
        assert_eq!(decode_rune("é".as_bytes()), (0xE9, 2));
        assert_eq!(decode_rune(&[0xE2, 0x82]), (RUNE_ERROR, 1));
        assert_eq!(decode_rune(&[0xED, 0xA0, 0x80]), (RUNE_ERROR, 1)); // surrogate
        assert_eq!(decode_rune(&[0xC0, 0x80]), (RUNE_ERROR, 1)); // overlong
        assert_eq!(decode_rune("😀".as_bytes()), (0x1F600, 4));
        assert_eq!(lossy_string(&[b'a', 0xE2, 0x82, b'b']), "a\u{FFFD}\u{FFFD}b");
    }

    #[test]
    fn printable_and_fold() {
        assert!(is_print('a' as u32));
        assert!(!is_print(0x7F));
        assert!(!is_print(0xA0));
        assert!(!is_print(0xAD));
        assert!(is_print('中' as u32));
        assert!(!is_print(0x200B));
        assert_eq!(fold_rune(0x17F), 'S' as u32);
        assert_eq!(fold_rune(0x212A), 'K' as u32);
        assert_eq!(fold_name(b"web_Port"), b"WEB_PORT".to_vec());
    }
}
