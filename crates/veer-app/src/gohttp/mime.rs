//! Go `mime`: `TypeByExtension` (the built-in table of Go 1.26.11 plus,
//! on Linux, the host's shared-mime-info globs2 or mime.types files, read
//! once like Go's `initMimeUnix`), `ParseMediaType` and `FormatMediaType`.
//!
//! Go on Windows reads the registry's `Content Type` values; this port
//! does not (only the built-in table there). The daemon runs on Linux.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

const BUILTIN_TYPES_LOWER: &[(&str, &str)] = &[
    (".ai", "application/postscript"),
    (".apk", "application/vnd.android.package-archive"),
    (".apng", "image/apng"),
    (".avif", "image/avif"),
    (".bin", "application/octet-stream"),
    (".bmp", "image/bmp"),
    (".com", "application/octet-stream"),
    (".css", "text/css; charset=utf-8"),
    (".csv", "text/csv; charset=utf-8"),
    (".doc", "application/msword"),
    (".docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    (".ehtml", "text/html; charset=utf-8"),
    (".eml", "message/rfc822"),
    (".eps", "application/postscript"),
    (".exe", "application/octet-stream"),
    (".flac", "audio/flac"),
    (".gif", "image/gif"),
    (".gz", "application/gzip"),
    (".htm", "text/html; charset=utf-8"),
    (".html", "text/html; charset=utf-8"),
    (".ico", "image/vnd.microsoft.icon"),
    (".ics", "text/calendar; charset=utf-8"),
    (".jfif", "image/jpeg"),
    (".jpeg", "image/jpeg"),
    (".jpg", "image/jpeg"),
    (".js", "text/javascript; charset=utf-8"),
    (".json", "application/json"),
    (".m4a", "audio/mp4"),
    (".mjs", "text/javascript; charset=utf-8"),
    (".mp3", "audio/mpeg"),
    (".mp4", "video/mp4"),
    (".oga", "audio/ogg"),
    (".ogg", "audio/ogg"),
    (".ogv", "video/ogg"),
    (".opus", "audio/ogg"),
    (".pdf", "application/pdf"),
    (".pjp", "image/jpeg"),
    (".pjpeg", "image/jpeg"),
    (".png", "image/png"),
    (".ppt", "application/vnd.ms-powerpoint"),
    (".pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
    (".ps", "application/postscript"),
    (".rdf", "application/rdf+xml"),
    (".rtf", "application/rtf"),
    (".shtml", "text/html; charset=utf-8"),
    (".svg", "image/svg+xml"),
    (".text", "text/plain; charset=utf-8"),
    (".tif", "image/tiff"),
    (".tiff", "image/tiff"),
    (".txt", "text/plain; charset=utf-8"),
    (".vtt", "text/vtt; charset=utf-8"),
    (".wasm", "application/wasm"),
    (".wav", "audio/wav"),
    (".webm", "audio/webm"),
    (".webp", "image/webp"),
    (".xbl", "text/xml; charset=utf-8"),
    (".xbm", "image/x-xbitmap"),
    (".xht", "application/xhtml+xml"),
    (".xhtml", "application/xhtml+xml"),
    (".xls", "application/vnd.ms-excel"),
    (".xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    (".xml", "text/xml; charset=utf-8"),
    (".xsl", "text/xml; charset=utf-8"),
    (".zip", "application/zip"),
];

#[derive(Default)]
struct Tables {
    types: HashMap<String, String>,
    types_lower: HashMap<String, String>,
}

impl Tables {
    /// Go `setExtensionType`.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn set_extension_type(&mut self, extension: &str, mime_type: &str) {
        let Ok((_, mut params)) = parse_media_type(mime_type) else { return };
        let mut mime_type = mime_type.to_string();
        if mime_type.starts_with("text/") && params.get("charset").map(|s| s.is_empty()).unwrap_or(true) {
            params.insert("charset".into(), "utf-8".into());
            mime_type = format_media_type(&mime_type, &params);
        }
        self.types.insert(extension.to_string(), mime_type.clone());
        self.types_lower.insert(veer_gocompat::strings::to_lower(extension), mime_type);
    }

    #[cfg(target_os = "linux")]
    fn load_globs(&mut self, filename: &str) -> bool {
        let Ok(data) = std::fs::read(filename) else { return false };
        for line in String::from_utf8_lossy(&data).lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 3 || fields[0].is_empty() || fields[2].len() < 3 {
                continue;
            }
            let f2 = fields[2].as_bytes();
            if fields[0].starts_with('#') || f2[0] != b'*' || f2[1] != b'.' {
                continue;
            }
            let extension = &fields[2][1..];
            if extension.contains(['?', '*', '[']) || self.types.contains_key(extension) {
                continue;
            }
            self.set_extension_type(extension, fields[1]);
        }
        true
    }

    #[cfg(target_os = "linux")]
    fn load_mime_file(&mut self, filename: &str) {
        let Ok(data) = std::fs::read(filename) else { return };
        for line in String::from_utf8_lossy(&data).lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() <= 1 || fields[0].starts_with('#') {
                continue;
            }
            for ext in &fields[1..] {
                if ext.starts_with('#') {
                    break;
                }
                self.set_extension_type(&format!(".{ext}"), fields[0]);
            }
        }
    }
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut t = Tables::default();
        for (ext, typ) in BUILTIN_TYPES_LOWER {
            t.types.insert(ext.to_string(), typ.to_string());
            t.types_lower.insert(ext.to_string(), typ.to_string());
        }
        #[cfg(target_os = "linux")]
        {
            let globs = ["/usr/local/share/mime/globs2", "/usr/share/mime/globs2"];
            if !globs.iter().any(|g| t.load_globs(g)) {
                for f in ["/etc/mime.types", "/etc/apache2/mime.types", "/etc/apache/mime.types", "/etc/httpd/conf/mime.types"] {
                    t.load_mime_file(f);
                }
            }
        }
        t
    })
}

/// Go `mime.TypeByExtension`.
pub fn type_by_extension(ext: &str) -> String {
    let t = tables();
    if let Some(v) = t.types.get(ext) {
        return v.clone();
    }
    t.types_lower.get(&veer_gocompat::strings::to_lower(ext)).cloned().unwrap_or_default()
}

fn is_tspecial(c: u8) -> bool {
    b"()<>@,;:\\\"/[]?=".contains(&c)
}

fn is_token_char(c: u8) -> bool {
    c > 0x20 && c < 0x7f && !is_tspecial(c)
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_token_char)
}

fn consume_token(v: &str) -> (&str, &str) {
    match v.bytes().position(|c| !is_token_char(c)) {
        Some(i) => (&v[..i], &v[i..]),
        None => (v, ""),
    }
}

fn consume_value(v: &str) -> (String, &str) {
    if v.is_empty() {
        return (String::new(), v);
    }
    if !v.starts_with('"') {
        let (t, rest) = consume_token(v);
        return (t.to_string(), rest);
    }
    let b = v.as_bytes();
    let mut out = Vec::new();
    let mut i = 1;
    while i < b.len() {
        let r = b[i];
        if r == b'"' {
            return (String::from_utf8_lossy(&out).into_owned(), &v[i + 1..]);
        }
        if r == b'\\' && i + 1 < b.len() && is_tspecial(b[i + 1]) {
            out.push(b[i + 1]);
            i += 2;
            continue;
        }
        if r == b'\r' || r == b'\n' {
            return (String::new(), v);
        }
        out.push(r);
        i += 1;
    }
    (String::new(), v)
}

fn trim_left_space(s: &str) -> &str {
    s.trim_start_matches(char::is_whitespace)
}

fn consume_media_param(v: &str) -> (String, String, &str) {
    let rest = trim_left_space(v);
    let Some(rest) = rest.strip_prefix(';') else { return (String::new(), String::new(), v) };
    let rest = trim_left_space(rest);
    let (param, rest) = consume_token(rest);
    let param = param.to_ascii_lowercase();
    if param.is_empty() {
        return (String::new(), String::new(), v);
    }
    let rest = trim_left_space(rest);
    let Some(rest) = rest.strip_prefix('=') else { return (String::new(), String::new(), v) };
    let rest = trim_left_space(rest);
    let (value, rest2) = consume_value(rest);
    if value.is_empty() && rest2.len() == rest.len() {
        return (String::new(), String::new(), v);
    }
    (param, value, rest2)
}

fn percent_hex_unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'%' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
            return None;
        }
        let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok()?;
        out.push(u8::from_str_radix(hex, 16).ok()?);
        i += 3;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn decode_2231_enc(v: &str) -> Option<String> {
    let (charset, v) = v.split_once('\'')?;
    let (_, ext) = v.split_once('\'')?;
    match charset.to_ascii_lowercase().as_str() {
        "us-ascii" | "utf-8" => percent_hex_unescape(ext),
        _ => None,
    }
}

/// The errors of Go's `mime.ParseMediaType`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaTypeError {
    /// The media type Go still returns with `ErrInvalidMediaParameter`.
    pub media_type: String,
    pub message: &'static str,
}

impl std::fmt::Display for MediaTypeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

fn check_media_type_disposition(s: &str) -> Result<(), &'static str> {
    let (typ, rest) = consume_token(s);
    if typ.is_empty() {
        return Err("mime: no media type");
    }
    if rest.is_empty() {
        return Ok(());
    }
    let Some(rest) = rest.strip_prefix('/') else { return Err("mime: expected slash after first token") };
    let (subtype, rest) = consume_token(rest);
    if subtype.is_empty() {
        return Err("mime: expected token after slash");
    }
    if !rest.is_empty() {
        return Err("mime: unexpected content after media subtype");
    }
    Ok(())
}

/// Go `mime.ParseMediaType`.
pub fn parse_media_type(v: &str) -> Result<(String, BTreeMap<String, String>), MediaTypeError> {
    let base = v.split(';').next().unwrap_or("");
    let mediatype = veer_gocompat::strings::to_lower(base).trim().to_string();
    if let Err(message) = check_media_type_disposition(&mediatype) {
        return Err(MediaTypeError { media_type: String::new(), message });
    }
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    let mut continuation: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut v = &v[base.len()..];
    while !v.is_empty() {
        v = trim_left_space(v);
        if v.is_empty() {
            break;
        }
        let (key, value, rest) = consume_media_param(v);
        if key.is_empty() {
            if rest.trim() == ";" {
                break;
            }
            return Err(MediaTypeError { media_type: mediatype, message: "mime: invalid media parameter" });
        }
        let pmap = match key.split_once('*') {
            Some((base_name, _)) => continuation.entry(base_name.to_string()).or_default(),
            None => &mut params,
        };
        if let Some(existing) = pmap.get(&key) {
            if *existing != value {
                return Err(MediaTypeError { media_type: String::new(), message: "mime: duplicate parameter name" });
            }
        }
        pmap.insert(key, value);
        v = rest;
    }
    for (key, piece_map) in continuation {
        if let Some(v) = piece_map.get(&format!("{key}*")) {
            if let Some(dec) = decode_2231_enc(v) {
                params.insert(key, dec);
            }
            continue;
        }
        let mut buf = String::new();
        let mut valid = false;
        let mut n = 0;
        loop {
            let simple = format!("{key}*{n}");
            if let Some(v) = piece_map.get(&simple) {
                valid = true;
                buf.push_str(v);
                n += 1;
                continue;
            }
            let Some(v) = piece_map.get(&format!("{simple}*")) else { break };
            valid = true;
            if n == 0 {
                if let Some(dec) = decode_2231_enc(v) {
                    buf.push_str(&dec);
                }
            } else {
                buf.push_str(&percent_hex_unescape(v).unwrap_or_default());
            }
            n += 1;
        }
        if valid {
            params.insert(key, buf);
        }
    }
    Ok((mediatype, params))
}

/// Go `mime.FormatMediaType`.
pub fn format_media_type(t: &str, params: &BTreeMap<String, String>) -> String {
    const UPPERHEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut b = String::new();
    match t.split_once('/') {
        None => {
            if !is_token(t) {
                return String::new();
            }
            b.push_str(&t.to_ascii_lowercase());
        }
        Some((major, sub)) => {
            if !is_token(major) || !is_token(sub) {
                return String::new();
            }
            b.push_str(&major.to_ascii_lowercase());
            b.push('/');
            b.push_str(&sub.to_ascii_lowercase());
        }
    }
    for (attribute, value) in params {
        b.push_str("; ");
        if !is_token(attribute) {
            return String::new();
        }
        b.push_str(&attribute.to_ascii_lowercase());
        let need_enc = value.bytes().any(|c| (c < b' ' || c > b'~') && c != b'\t');
        if need_enc {
            b.push_str("*=utf-8''");
            for ch in value.bytes() {
                if ch <= b' ' || ch >= 0x7f || ch == b'*' || ch == b'\'' || ch == b'%' || is_tspecial(ch) {
                    b.push('%');
                    b.push(UPPERHEX[(ch >> 4) as usize] as char);
                    b.push(UPPERHEX[(ch & 15) as usize] as char);
                } else {
                    b.push(ch as char);
                }
            }
            continue;
        }
        b.push('=');
        if is_token(value) {
            b.push_str(value);
            continue;
        }
        b.push('"');
        for ch in value.chars() {
            if ch == '"' || ch == '\\' {
                b.push('\\');
            }
            b.push(ch);
        }
        b.push('"');
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_types_parse_like_go() {
        assert_eq!(parse_media_type("Application/JSON; charset=utf-8").unwrap().0, "application/json");
        assert_eq!(parse_media_type("application/json;").unwrap().0, "application/json");
        let err = parse_media_type("application/json; charset").unwrap_err();
        assert_eq!((err.media_type.as_str(), err.message), ("application/json", "mime: invalid media parameter"));
        assert_eq!(parse_media_type("").unwrap_err().message, "mime: no media type");
        assert_eq!(parse_media_type("text/plain; a=1; a=2").unwrap_err().message, "mime: duplicate parameter name");
        assert_eq!(parse_media_type("application/json x").unwrap_err().message, "mime: unexpected content after media subtype");
        assert_eq!(type_by_extension(".JS"), "text/javascript; charset=utf-8");
        assert_eq!(type_by_extension(".json"), "application/json");
    }

    /// What is read from a Content-Type comes out the same when written.
    #[test]
    fn random_media_types() {
        let valid = ["application/json; charset=utf-8", "multipart/form-data; boundary=\"a b\\\"c\"", "text/plain; a*0=x; a*1*=%41y; b*=utf-8'en'%e4%bd%a0"];
        let tokens = [";", "=", "\"", "\\", "*", "*0", "*0*", "'", "%", "%4", "/", " ", "\u{e9}", "utf-8''"];
        veer_plugin::testing::fuzz::run("media_types", 40_000, |fuzz| {
            let text = fuzz.pick(&valid);
            let text = fuzz.damaged_text(text, &tokens);
            let Ok((name, params)) = parse_media_type(&text) else { return };
            let written = format_media_type(&name, &params);
            if !written.is_empty() {
                assert_eq!(parse_media_type(&written).unwrap_or_else(|err| panic!("{text:?} -> {written:?}: {}", err.message)), (name, params), "{text:?}");
            }
        });
    }
}
