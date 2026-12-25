//! Go `net/url` as the management API uses it: `Parse`, `ParseRequestURI`,
//! escaping and unescaping per URL part, `URL.EscapedPath`, `RequestURI`,
//! `String`, and `ParseQuery`/`Values` (Go 1.26.11, net/url/url.go and
//! gen_encoding_table.go).
//!
//! Go strings are byte strings; here the decoded parts are `String`s, so a
//! percent escape that decodes to invalid UTF-8 becomes U+FFFD. No caller
//! can tell: such a path names no route and no file either way.

use std::collections::BTreeMap;
use std::fmt;

/// Go `encoding`: the URL part a string is escaped for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Path,
    PathSegment,
    Host,
    Zone,
    UserPassword,
    QueryComponent,
    Fragment,
}

/// Go `shouldEscape` (gen_encoding_table.go).
pub fn should_escape(c: u8, mode: Encoding) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }
    if matches!(mode, Encoding::Host | Encoding::Zone)
        && matches!(c, b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'[' | b']' | b'<' | b'>' | b'"')
    {
        return false;
    }
    match c {
        b'-' | b'_' | b'.' | b'~' => return false,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => match mode {
            Encoding::Path => return c == b'?',
            Encoding::PathSegment => return c == b'/' || c == b';' || c == b',' || c == b'?',
            Encoding::UserPassword => return c == b'@' || c == b'/' || c == b'?' || c == b':',
            Encoding::QueryComponent => return true,
            Encoding::Fragment => return false,
            _ => {}
        },
        _ => {}
    }
    if mode == Encoding::Fragment && matches!(c, b'!' | b'(' | b')' | b'*') {
        return false;
    }
    true
}

fn ishex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

fn unhex(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

/// Go's `net/url` errors (`EscapeError`, `InvalidHostError` and the
/// `errors.New` texts), rendered like Go's `Error()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlError(pub String);

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UrlError {}

fn escape_error(s: &[u8]) -> UrlError {
    UrlError(format!("invalid URL escape {}", veer_gocompat::fmt::quote(&String::from_utf8_lossy(s))))
}

/// Go `unescape`.
pub fn unescape(s: &str, mode: Encoding) -> Result<String, UrlError> {
    let b = s.as_bytes();
    let mut n = 0;
    let mut has_plus = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                n += 1;
                if i + 2 >= b.len() || !ishex(b[i + 1]) || !ishex(b[i + 2]) {
                    let rest = &b[i..];
                    return Err(escape_error(&rest[..rest.len().min(3)]));
                }
                if mode == Encoding::Host && unhex(b[i + 1]) < 8 && &b[i..i + 3] != b"%25" {
                    return Err(escape_error(&b[i..i + 3]));
                }
                if mode == Encoding::Zone {
                    let v = (unhex(b[i + 1]) << 4) | unhex(b[i + 2]);
                    if &b[i..i + 3] != b"%25" && v != b' ' && should_escape(v, Encoding::Host) {
                        return Err(escape_error(&b[i..i + 3]));
                    }
                }
                i += 3;
            }
            b'+' => {
                has_plus = mode == Encoding::QueryComponent;
                i += 1;
            }
            c => {
                if matches!(mode, Encoding::Host | Encoding::Zone) && c < 0x80 && should_escape(c, mode) {
                    return Err(UrlError(format!(
                        "invalid character {} in host name",
                        veer_gocompat::fmt::quote(&(c as char).to_string())
                    )));
                }
                i += 1;
            }
        }
    }
    if n == 0 && !has_plus {
        return Ok(s.to_string());
    }
    let plus = if mode == Encoding::QueryComponent { b' ' } else { b'+' };
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                out.push((unhex(b[i + 1]) << 4) | unhex(b[i + 2]));
                i += 2;
            }
            b'+' => out.push(plus),
            c => out.push(c),
        }
        i += 1;
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Go `QueryUnescape`.
pub fn query_unescape(s: &str) -> Result<String, UrlError> {
    unescape(s, Encoding::QueryComponent)
}

/// Go `PathUnescape`.
pub fn path_unescape(s: &str) -> Result<String, UrlError> {
    unescape(s, Encoding::PathSegment)
}

/// Go `escape`.
pub fn escape(s: &str, mode: Encoding) -> String {
    const UPPERHEX: &[u8; 16] = b"0123456789ABCDEF";
    let b = s.as_bytes();
    if !b.iter().any(|&c| should_escape(c, mode)) {
        return s.to_string();
    }
    let mut out = Vec::with_capacity(b.len() + 8);
    for &c in b {
        if c == b' ' && mode == Encoding::QueryComponent {
            out.push(b'+');
        } else if should_escape(c, mode) {
            out.push(b'%');
            out.push(UPPERHEX[(c >> 4) as usize]);
            out.push(UPPERHEX[(c & 15) as usize]);
        } else {
            out.push(c);
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Go `QueryEscape`.
pub fn query_escape(s: &str) -> String {
    escape(s, Encoding::QueryComponent)
}

/// Go `PathEscape`.
pub fn path_escape(s: &str) -> String {
    escape(s, Encoding::PathSegment)
}

/// Go `url.Userinfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Userinfo {
    pub username: String,
    pub password: Option<String>,
}

impl Userinfo {
    /// Go `Userinfo.String`.
    pub fn string(&self) -> String {
        let mut s = escape(&self.username, Encoding::UserPassword);
        if let Some(password) = &self.password {
            s.push(':');
            s.push_str(&escape(password, Encoding::UserPassword));
        }
        s
    }
}

/// Go `url.URL`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    pub opaque: String,
    pub user: Option<Userinfo>,
    pub host: String,
    pub path: String,
    pub fragment: String,
    pub raw_query: String,
    pub raw_path: String,
    pub raw_fragment: String,
    pub force_query: bool,
    pub omit_host: bool,
}

fn get_scheme(raw: &str) -> Result<(String, &str), UrlError> {
    for (i, c) in raw.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' => {
                if i == 0 {
                    return Ok((String::new(), raw));
                }
            }
            b':' => {
                if i == 0 {
                    return Err(UrlError("missing protocol scheme".into()));
                }
                return Ok((raw[..i].to_string(), &raw[i + 1..]));
            }
            _ => return Ok((String::new(), raw)),
        }
    }
    Ok((String::new(), raw))
}

fn string_contains_ctl_byte(s: &str) -> bool {
    s.bytes().any(|b| b < b' ' || b == 0x7f)
}

fn valid_userinfo(s: &str) -> bool {
    s.chars().all(|r| {
        r.is_ascii_alphanumeric()
            || matches!(r, '-' | '.' | '_' | ':' | '~' | '!' | '$' | '&' | '\'' | '(' | ')' | '*' | '+' | ',' | ';' | '=' | '%' | '@')
    })
}

/// Go `validOptionalPort`.
pub fn valid_optional_port(port: &str) -> bool {
    if port.is_empty() {
        return true;
    }
    let Some(digits) = port.strip_prefix(':') else { return false };
    digits.bytes().all(|b| b.is_ascii_digit())
}

fn parse_host(scheme: &str, host: &str) -> Result<String, UrlError> {
    if let Some(open) = host.rfind('[') {
        if open > 0 {
            return Err(UrlError("invalid IP-literal".into()));
        }
        let Some(close) = host.rfind(']') else {
            return Err(UrlError("missing ']' in host".into()));
        };
        let colon_port = &host[close + 1..];
        if !valid_optional_port(colon_port) {
            return Err(UrlError(format!("invalid port {} after host", veer_gocompat::fmt::quote(colon_port))));
        }
        let unescaped_colon_port = unescape(colon_port, Encoding::Host)?;
        let hostname = &host[open + 1..close];
        let unescaped_hostname = match hostname.find("%25") {
            Some(zone) => {
                let host_part = unescape(&hostname[..zone], Encoding::Host)?;
                let zone_part = unescape(&hostname[zone..], Encoding::Zone)?;
                host_part + &zone_part
            }
            None => unescape(hostname, Encoding::Host)?,
        };
        match veer_sys::goip::parse_addr(&unescaped_hostname) {
            Err(err) => return Err(UrlError(format!("invalid host: {err}"))),
            Ok((std::net::IpAddr::V4(_), _)) => return Err(UrlError("invalid IP-literal".into())),
            Ok(_) => {}
        }
        return Ok(format!("[{unescaped_hostname}]{unescaped_colon_port}"));
    }
    if let Some(i) = host.find(':') {
        let last = host.rfind(':').unwrap_or(i);
        // Go 1.26: strict colons for http and https (urlstrictcolons).
        let i = if last != i && !(scheme == "http" || scheme == "https") { last } else { i };
        let colon_port = &host[i..];
        if !valid_optional_port(colon_port) {
            return Err(UrlError(format!("invalid port {} after host", veer_gocompat::fmt::quote(colon_port))));
        }
    }
    unescape(host, Encoding::Host)
}

fn parse_authority(scheme: &str, authority: &str) -> Result<(Option<Userinfo>, String), UrlError> {
    let at = authority.rfind('@');
    let host = match at {
        None => parse_host(scheme, authority)?,
        Some(i) => parse_host(scheme, &authority[i + 1..])?,
    };
    let Some(i) = at else { return Ok((None, host)) };
    let userinfo = &authority[..i];
    if !valid_userinfo(userinfo) {
        return Err(UrlError("net/url: invalid userinfo".into()));
    }
    let user = match userinfo.split_once(':') {
        None => Userinfo { username: unescape(userinfo, Encoding::UserPassword)?, password: None },
        Some((username, password)) => Userinfo {
            username: unescape(username, Encoding::UserPassword)?,
            password: Some(unescape(password, Encoding::UserPassword)?),
        },
    };
    Ok((Some(user), host))
}

impl Url {
    /// Go `setPath`.
    fn set_path(&mut self, p: &str) -> Result<(), UrlError> {
        let path = unescape(p, Encoding::Path)?;
        self.raw_path = if escape(&path, Encoding::Path) == p { String::new() } else { p.to_string() };
        self.path = path;
        Ok(())
    }

    fn set_fragment(&mut self, f: &str) -> Result<(), UrlError> {
        let frag = unescape(f, Encoding::Fragment)?;
        self.raw_fragment = if escape(&frag, Encoding::Fragment) == f { String::new() } else { f.to_string() };
        self.fragment = frag;
        Ok(())
    }

    /// Go `EscapedPath`.
    pub fn escaped_path(&self) -> String {
        if !self.raw_path.is_empty() && valid_encoded(&self.raw_path, Encoding::Path) {
            if let Ok(p) = unescape(&self.raw_path, Encoding::Path) {
                if p == self.path {
                    return self.raw_path.clone();
                }
            }
        }
        if self.path == "*" {
            return "*".into();
        }
        escape(&self.path, Encoding::Path)
    }

    /// The path for a log line: escaped, so that it holds no space or line
    /// break to make up another message with, and not without end.
    pub fn path_for_log(&self) -> String {
        const MAX: usize = 200;
        let mut path = self.escaped_path();
        if let Some((at, _)) = path.char_indices().nth(MAX) {
            path.truncate(at);
            path.push_str("...");
        }
        path
    }

    /// Go `EscapedFragment`.
    pub fn escaped_fragment(&self) -> String {
        if !self.raw_fragment.is_empty() && valid_encoded(&self.raw_fragment, Encoding::Fragment) {
            if let Ok(f) = unescape(&self.raw_fragment, Encoding::Fragment) {
                if f == self.fragment {
                    return self.raw_fragment.clone();
                }
            }
        }
        escape(&self.fragment, Encoding::Fragment)
    }

    /// Go `RequestURI`.
    pub fn request_uri(&self) -> String {
        let mut result = self.opaque.clone();
        if result.is_empty() {
            result = self.escaped_path();
            if result.is_empty() {
                result = "/".into();
            }
        } else if result.starts_with("//") {
            result = format!("{}:{}", self.scheme, result);
        }
        if self.force_query || !self.raw_query.is_empty() {
            result.push('?');
            result.push_str(&self.raw_query);
        }
        result
    }

    /// Go `URL.String`.
    pub fn string(&self) -> String {
        let mut buf = String::new();
        if !self.scheme.is_empty() {
            buf.push_str(&self.scheme);
            buf.push(':');
        }
        if !self.opaque.is_empty() {
            buf.push_str(&self.opaque);
        } else {
            if !self.scheme.is_empty() || !self.host.is_empty() || self.user.is_some() {
                if !(self.omit_host && self.host.is_empty() && self.user.is_none()) {
                    if !self.host.is_empty() || !self.path.is_empty() || self.user.is_some() {
                        buf.push_str("//");
                    }
                    if let Some(user) = &self.user {
                        buf.push_str(&user.string());
                        buf.push('@');
                    }
                    if !self.host.is_empty() {
                        buf.push_str(&escape(&self.host, Encoding::Host));
                    }
                }
            }
            let path = self.escaped_path();
            if !path.is_empty() && !path.starts_with('/') && !self.host.is_empty() {
                buf.push('/');
            }
            if buf.is_empty() {
                let segment = path.split('/').next().unwrap_or("");
                if segment.contains(':') {
                    buf.push_str("./");
                }
            }
            buf.push_str(&path);
        }
        if self.force_query || !self.raw_query.is_empty() {
            buf.push('?');
            buf.push_str(&self.raw_query);
        }
        if !self.fragment.is_empty() {
            buf.push('#');
            buf.push_str(&self.escaped_fragment());
        }
        buf
    }

    /// Go `URL.Query`.
    pub fn query(&self) -> Values {
        parse_query(&self.raw_query).0
    }

    /// Go `URL.Hostname`.
    pub fn hostname(&self) -> String {
        let mut host = self.host.as_str();
        if let Some(colon) = host.rfind(':') {
            if valid_optional_port(&host[colon..]) {
                host = &host[..colon];
            }
        }
        if host.starts_with('[') && host.ends_with(']') && host.len() >= 2 {
            host = &host[1..host.len() - 1];
        }
        host.to_string()
    }
}

/// Go `validEncoded`.
pub fn valid_encoded(s: &str, mode: Encoding) -> bool {
    s.bytes().all(|c| match c {
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'[' | b']' | b'%' => true,
        _ => !should_escape(c, mode),
    })
}

/// Go `parse`.
fn parse_inner(raw: &str, via_request: bool) -> Result<Url, UrlError> {
    if string_contains_ctl_byte(raw) {
        return Err(UrlError("net/url: invalid control character in URL".into()));
    }
    if raw.is_empty() && via_request {
        return Err(UrlError("empty url".into()));
    }
    let mut url = Url::default();
    if raw == "*" {
        url.path = "*".into();
        return Ok(url);
    }
    let (scheme, mut rest) = get_scheme(raw)?;
    url.scheme = scheme.to_ascii_lowercase();
    let rest_owned;
    if rest.ends_with('?') && rest.matches('?').count() == 1 {
        url.force_query = true;
        rest = &rest[..rest.len() - 1];
    } else if let Some((before, query)) = rest.split_once('?') {
        url.raw_query = query.to_string();
        rest_owned = before.to_string();
        rest = &rest_owned;
    }
    let rest_string = rest.to_string();
    let mut rest = rest_string.as_str();
    if !rest.starts_with('/') {
        if !url.scheme.is_empty() {
            url.opaque = rest.to_string();
            return Ok(url);
        }
        if via_request {
            return Err(UrlError("invalid URI for request".into()));
        }
        let segment = rest.split('/').next().unwrap_or("");
        if segment.contains(':') {
            return Err(UrlError("first path segment in URL cannot contain colon".into()));
        }
    }
    let path_part;
    if (!url.scheme.is_empty() || !via_request && !rest.starts_with("///")) && rest.starts_with("//") {
        let mut authority = &rest[2..];
        let mut tail = "";
        if let Some(i) = authority.find('/') {
            tail = &authority[i..];
            authority = &authority[..i];
        }
        let (user, host) = parse_authority(&url.scheme, authority)?;
        url.user = user;
        url.host = host;
        path_part = tail.to_string();
        rest = &path_part;
    } else if !url.scheme.is_empty() && rest.starts_with('/') {
        url.omit_host = true;
    }
    url.set_path(rest)?;
    Ok(url)
}

/// Go `url.Parse`; the error text is Go's `*url.Error` (`parse "<url>": <err>`).
pub fn parse(raw: &str) -> Result<Url, UrlError> {
    let (u, frag) = match raw.split_once('#') {
        Some((u, f)) => (u, Some(f)),
        None => (raw, None),
    };
    let mut url = parse_inner(u, false).map_err(|e| UrlError(format!("parse {}: {}", veer_gocompat::fmt::quote(u), e)))?;
    if let Some(frag) = frag {
        if !frag.is_empty() {
            url.set_fragment(frag).map_err(|e| UrlError(format!("parse {}: {}", veer_gocompat::fmt::quote(raw), e)))?;
        }
    }
    Ok(url)
}

/// Go `url.ParseRequestURI`.
pub fn parse_request_uri(raw: &str) -> Result<Url, UrlError> {
    parse_inner(raw, true).map_err(|e| UrlError(format!("parse {}: {}", veer_gocompat::fmt::quote(raw), e)))
}

/// Go `url.Values`: keys sorted (Go maps are unordered; `Encode` sorts).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Values(pub BTreeMap<String, Vec<String>>);

impl Values {
    /// Go `Values.Get`: the first value, "" when none.
    pub fn get(&self, key: &str) -> String {
        self.0.get(key).and_then(|v| v.first()).cloned().unwrap_or_default()
    }

    /// `v[key]`.
    pub fn values(&self, key: &str) -> &[String] {
        self.0.get(key).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// Go `Values.Has`.
    pub fn has(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }
}

/// Go `url.ParseQuery`: the values and the first error.
pub fn parse_query(query: &str) -> (Values, Option<UrlError>) {
    let mut m = Values::default();
    let mut err: Option<UrlError> = None;
    if query.matches('&').count() + 1 > 10000 {
        return (m, Some(UrlError("number of URL query parameters exceeded limit".into())));
    }
    for key in query.split('&') {
        if key.contains(';') {
            err = Some(UrlError("invalid semicolon separator in query".into()));
            continue;
        }
        if key.is_empty() {
            continue;
        }
        let (k, v) = key.split_once('=').unwrap_or((key, ""));
        let k = match query_unescape(k) {
            Ok(k) => k,
            Err(e) => {
                err.get_or_insert(e);
                continue;
            }
        };
        let v = match query_unescape(v) {
            Ok(v) => v,
            Err(e) => {
                err.get_or_insert(e);
                continue;
            }
        };
        m.0.entry(k).or_default().push(v);
    }
    (m, err)
}

/// Go `path.Clean`.
pub fn path_clean(p: &str) -> String {
    veer_gocompat::filepath::clean(p)
}

/// Go `path.Base`.
pub fn path_base(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".into();
    }
    match trimmed.rfind('/') {
        Some(i) => trimmed[i + 1..].to_string(),
        None => trimmed.to_string(),
    }
}

/// Go `path.Split`.
pub fn path_split(p: &str) -> (&str, &str) {
    match p.rfind('/') {
        Some(i) => (&p[..i + 1], &p[i + 1..]),
        None => ("", p),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_origins_like_go() {
        let u = parse("https://Panel.Example:8443").unwrap();
        assert_eq!((u.scheme.as_str(), u.host.as_str()), ("https", "Panel.Example:8443"));
        let u = parse("HTTP://[::1]:80/x").unwrap();
        assert_eq!((u.scheme.as_str(), u.host.as_str(), u.path.as_str()), ("http", "[::1]:80", "/x"));
        assert!(parse("http://a:b:c").is_err());
        assert!(parse("http://[::1").is_err());
        assert!(parse("http://host:8x").is_err());
        assert!(parse("http://ho%20st").is_err());
        assert!(parse("null").unwrap().host.is_empty());
        assert!(parse("http://a\u{1}b").is_err());
        assert_eq!(parse("http://[1.2.3.4]").unwrap_err().0, "parse \"http://[1.2.3.4]\": invalid IP-literal");
    }

    #[test]
    fn request_uris_keep_their_raw_path() {
        let u = parse_request_uri("/api/%72ules?x=1").unwrap();
        assert_eq!((u.path.as_str(), u.raw_path.as_str(), u.raw_query.as_str()), ("/api/rules", "/api/%72ules", "x=1"));
        assert_eq!(u.escaped_path(), "/api/%72ules");
        assert_eq!(u.request_uri(), "/api/%72ules?x=1");
        assert!(parse_request_uri("/a%zz").is_err());
        assert!(parse_request_uri("a/b").is_err());
        let u = Url { path: "/a/%41".into(), ..Default::default() };
        assert_eq!(u.string(), "/a/%2541");
    }

    #[test]
    fn queries_drop_semicolon_pairs() {
        let (v, err) = parse_query("a=1&b=2;c=3&a=x%20y&d=%zz");
        assert_eq!(v.values("a"), &["1".to_string(), "x y".to_string()]);
        assert!(!v.has("b") && !v.has("d"));
        assert_eq!(err.unwrap().0, "invalid semicolon separator in query");
    }

    /// A log line shows a path as it was asked for, never decoded.
    #[test]
    fn a_path_in_a_log_line_makes_up_no_message() {
        let log = |path: &str| parse_request_uri(path).unwrap().path_for_log();
        assert_eq!(log("/api/rules?x=1"), "/api/rules");
        assert_eq!(log("/%0Aauth:%20login%20failed%20client=192.0.2.7"), "/%0Aauth:%20login%20failed%20client=192.0.2.7");
        assert_eq!(log(&format!("/{}", "a".repeat(300))), format!("/{}...", "a".repeat(199)));
    }

    #[test]
    fn random_request_targets() {
        let valid = ["/api/plugins/dns_core/actions/save?x=1&y=%41+b;c", "/a%2Fb/../c//d/%E4%BD%A0", "http://user:pw@[2001:db8::1%25eth0]:8080/x?y#z", "*", "//host/path"];
        let tokens = ["%", "%0a", "%zz", "//", "?", "#", "@", "[", "]", ":", " ", "\u{e9}", "\u{0}", "..", "&", "=", ";", "+"];
        veer_plugin::testing::fuzz::run("request_targets", 40_000, |fuzz| {
            let text = fuzz.pick(&valid);
            let text = fuzz.damaged_text(text, &tokens);
            let _ = parse(&text);
            let Ok(url) = parse_request_uri(&text) else { return };
            let logged = url.path_for_log();
            assert!(logged.len() <= 203 && logged.bytes().all(|b| b > 0x20 && b != 0x7f), "{text:?} is logged as {logged:?}");
            if text.starts_with('/') {
                let again = parse_request_uri(&url.request_uri()).unwrap_or_else(|err| panic!("{text:?}: {err:?}"));
                assert_eq!((&again.path, &again.raw_query), (&url.path, &url.raw_query), "{text:?}");
            }
            let (values, _) = parse_query(&url.raw_query);
            let held: usize = values.0.iter().map(|(key, all)| key.len() + all.iter().map(String::len).sum::<usize>()).sum();
            assert!(held <= url.raw_query.len(), "{text:?}");
            path_clean(&url.path);
            url.query();
            url.hostname();
        });
    }
}
