//! Go `net/http.Header` and `textproto.CanonicalMIMEHeaderKey`.
//!
//! Keys are kept in Go's canonical form. A key can be present with no
//! values (Go `h["Content-Type"] = nil`), which turns off content sniffing
//! and is not written out.

use std::collections::BTreeMap;

/// Go `validHeaderFieldByte`: a token character (RFC 7230 tchar).
pub fn valid_header_field_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(c, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}

/// Go `textproto.CanonicalMIMEHeaderKey`.
pub fn canonical_mime_header_key(s: &str) -> String {
    let b = s.as_bytes();
    let mut upper = true;
    let mut needs = false;
    for &c in b {
        if !valid_header_field_byte(c) {
            return s.to_string();
        }
        if (upper && c.is_ascii_lowercase()) || (!upper && c.is_ascii_uppercase()) {
            needs = true;
            break;
        }
        upper = c == b'-';
    }
    if !needs {
        return s.to_string();
    }
    // Go canonicalMIMEHeaderKey: a key with any byte that is not a token
    // character (a space included) is left as it is.
    if b.iter().any(|c| !valid_header_field_byte(*c)) {
        return s.to_string();
    }
    let mut out = Vec::with_capacity(b.len());
    let mut upper = true;
    for &c in b {
        let c = if upper && c.is_ascii_lowercase() {
            c.to_ascii_uppercase()
        } else if !upper && c.is_ascii_uppercase() {
            c.to_ascii_lowercase()
        } else {
            c
        };
        out.push(c);
        upper = c == b'-';
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Go `textproto.TrimString`: ASCII space and tab trimmed (and CR/LF).
pub fn trim_string(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
}

/// Go `http.Header`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Header(BTreeMap<String, Vec<String>>);

impl Header {
    pub fn new() -> Header {
        Header::default()
    }

    /// Go `Header.Get`: the first value of the canonical key, "" if none.
    pub fn get(&self, key: &str) -> &str {
        self.0.get(&canonical_mime_header_key(key)).and_then(|v| v.first()).map(|s| s.as_str()).unwrap_or("")
    }

    /// Go `Header.Values`.
    pub fn values(&self, key: &str) -> &[String] {
        self.0.get(&canonical_mime_header_key(key)).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// Go `Header.Set`.
    pub fn set(&mut self, key: &str, value: &str) {
        self.0.insert(canonical_mime_header_key(key), vec![value.to_string()]);
    }

    /// Go `Header.Add`.
    pub fn add(&mut self, key: &str, value: &str) {
        self.0.entry(canonical_mime_header_key(key)).or_default().push(value.to_string());
    }

    /// Go `Header.Del`.
    pub fn del(&mut self, key: &str) {
        self.0.remove(&canonical_mime_header_key(key));
    }

    /// Go `h.has(key)` / `_, ok := h[key]` with a canonical key: present,
    /// even without values.
    pub fn has(&self, key: &str) -> bool {
        self.0.contains_key(&canonical_mime_header_key(key))
    }

    /// Go `h[key] = nil`: present without values.
    pub fn set_none(&mut self, key: &str) {
        self.0.insert(canonical_mime_header_key(key), Vec::new());
    }

    /// Adds a value under a key exactly as given (Go's `h[k] = append(..)`
    /// of a request header the parser did not canonicalize).
    pub fn add_raw(&mut self, key: String, value: String) {
        self.0.entry(key).or_default().push(value);
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &Vec<String>)> {
        self.0.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_keys_follow_textproto() {
        assert_eq!(canonical_mime_header_key("x-real-ip"), "X-Real-Ip");
        assert_eq!(canonical_mime_header_key("WWW-AUTHENTICATE"), "Www-Authenticate");
        assert_eq!(canonical_mime_header_key("Content-Type"), "Content-Type");
        assert_eq!(canonical_mime_header_key("bad key"), "bad key");
        let mut h = Header::new();
        h.add("x-veer-csrf", "a");
        h.add("X-VEER-CSRF", "b");
        assert_eq!(h.values("X-Veer-Csrf"), &["a".to_string(), "b".to_string()]);
        h.set_none("Content-Type");
        assert!(h.has("content-type") && h.get("content-type").is_empty());
    }
}
