//! Go `strings` case mapping where it differs from Rust's: Go maps rune by
//! rune with Unicode simple case mappings (`unicode.ToLower`), Rust's
//! `str::to_lowercase` uses full mappings and context (final sigma).

/// Go `strings.ToLower`: every rune through `unicode.ToLower` (simple
/// mapping; U+0130 becomes plain `i`, Σ always becomes σ).
pub fn to_lower(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    s.chars().map(simple_lower).collect()
}

/// Go `strings.ToLower` of bytes that may hold invalid UTF-8 (invalid
/// bytes become U+FFFD, as Go's strings.Map writes them).
pub fn to_lower_bytes(b: &[u8]) -> String {
    to_lower(&crate::unicode::lossy_string(b))
}

/// Go `unicode.ToLower` for one rune: the simple lowercase mapping. The
/// only rune whose full lowercase mapping has several runes is U+0130,
/// whose simple mapping is its first rune.
pub fn simple_lower(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

/// Go `strings.EqualFold` (simple Unicode case folding).
pub fn equal_fold(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(b);
    }
    let fold = |c: char| crate::unicode::fold_rune(c as u32);
    a.chars().map(fold).eq(b.chars().map(fold))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_like_go() {
        assert_eq!(to_lower("WEB_Port"), "web_port");
        // Go: strings.ToLower("ÀİΣK\xff") == "àiσk�".
        assert_eq!(to_lower_bytes(b"\xc3\x80\xc4\xb0\xce\xa3K\xff"), "\u{e0}i\u{3c3}k\u{fffd}");
        assert!(equal_fold("Token", "TOKEN"));
    }
}
