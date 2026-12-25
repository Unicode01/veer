//! Go net/url's `Parse`, `Hostname`, `Port`, `String` and
//! `ResolveReference` as the plugin HTTP client uses them: which URLs it
//! accepts and the text a plugin sees as `final_url` follow Go's parser.

use anyhow::{anyhow, Result};

/// Go `url.URL` (the fields the client uses).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GoUrl {
    pub scheme: String,
    pub opaque: String,
    /// Go `User != nil` and its raw text.
    pub user: Option<String>,
    pub host: String,
    pub path: String,
    pub raw_path: String,
    pub omit_host: bool,
    pub force_query: bool,
    pub raw_query: String,
    pub fragment: String,
    pub raw_fragment: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum Encoding {
    Path,
    PathSegment,
    Host,
    Zone,
    UserPassword,
    QueryComponent,
    Fragment,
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

fn should_escape(c: u8, mode: Encoding) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }
    if mode == Encoding::Host || mode == Encoding::Zone {
        if matches!(c, b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'[' | b']' | b'<' | b'>' | b'"') {
            return false;
        }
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

/// Go `unescape`.
fn unescape(s: &str, mode: Encoding) -> Result<String> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut has_plus = false;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if i + 2 >= b.len() || !ishex(b[i + 1]) || !ishex(b[i + 2]) {
                    let end = (i + 3).min(b.len());
                    return Err(anyhow!("invalid URL escape {}", veer_gocompat::fmt::quote(&String::from_utf8_lossy(&b[i..end]))));
                }
                if mode == Encoding::Host && unhex(b[i + 1]) < 8 && &s[i..i + 3] != "%25" {
                    return Err(anyhow!("invalid URL escape {}", veer_gocompat::fmt::quote(&s[i..i + 3])));
                }
                if mode == Encoding::Zone {
                    let v = unhex(b[i + 1]) << 4 | unhex(b[i + 2]);
                    if &s[i..i + 3] != "%25" && v != b' ' && should_escape(v, Encoding::Host) {
                        return Err(anyhow!("invalid URL escape {}", veer_gocompat::fmt::quote(&s[i..i + 3])));
                    }
                }
                i += 3;
            }
            b'+' => {
                has_plus = mode == Encoding::QueryComponent;
                i += 1;
            }
            c => {
                if (mode == Encoding::Host || mode == Encoding::Zone) && c < 0x80 && should_escape(c, mode) {
                    return Err(anyhow!("invalid character {} in host name", veer_gocompat::fmt::quote(&s[i..i + 1])));
                }
                i += 1;
            }
        }
    }
    let _ = has_plus;
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                out.push(unhex(b[i + 1]) << 4 | unhex(b[i + 2]));
                i += 3;
            }
            b'+' if mode == Encoding::QueryComponent => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Go `escape`.
fn escape(s: &str, mode: Encoding) -> String {
    let mut out = String::with_capacity(s.len());
    for &c in s.as_bytes() {
        if should_escape(c, mode) {
            if c == b' ' && mode == Encoding::QueryComponent {
                out.push('+');
            } else {
                out.push_str(&format!("%{c:02X}"));
            }
        } else {
            out.push(c as char);
        }
    }
    out
}

/// Go `validOptionalPort`.
fn valid_optional_port(port: &str) -> bool {
    if port.is_empty() {
        return true;
    }
    let Some(digits) = port.strip_prefix(':') else { return false };
    digits.bytes().all(|b| b.is_ascii_digit())
}

/// Go `getScheme`.
fn get_scheme(raw: &str) -> Result<(String, &str)> {
    for (i, c) in raw.bytes().enumerate() {
        if c.is_ascii_alphabetic() {
            continue;
        }
        if c.is_ascii_digit() || c == b'+' || c == b'-' || c == b'.' {
            if i == 0 {
                return Ok((String::new(), raw));
            }
            continue;
        }
        if c == b':' {
            if i == 0 {
                return Err(anyhow!("missing protocol scheme"));
            }
            return Ok((raw[..i].to_string(), &raw[i + 1..]));
        }
        return Ok((String::new(), raw));
    }
    Ok((String::new(), raw))
}

/// Go `parseHost`.
fn parse_host(host: &str) -> Result<String> {
    if host.starts_with('[') {
        let Some(i) = host.rfind(']') else { return Err(anyhow!("missing ']' in host")) };
        let colon_port = &host[i + 1..];
        if !valid_optional_port(colon_port) {
            return Err(anyhow!("invalid port {} after host", veer_gocompat::fmt::quote(colon_port)));
        }
        if let Some(zone) = host[..i].find("%25") {
            let host1 = unescape(&host[..zone], Encoding::Host)?;
            let host2 = unescape(&host[zone..i], Encoding::Zone)?;
            let host3 = unescape(&host[i..], Encoding::Host)?;
            return Ok(host1 + &host2 + &host3);
        }
    } else if let Some(i) = host.rfind(':') {
        let colon_port = &host[i..];
        if !valid_optional_port(colon_port) {
            return Err(anyhow!("invalid port {} after host", veer_gocompat::fmt::quote(colon_port)));
        }
    }
    unescape(host, Encoding::Host)
}

/// Go `validUserinfo`.
fn valid_userinfo(s: &str) -> bool {
    s.bytes().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, b'-' | b'.' | b'_' | b':' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b'%' | b'@')
    })
}

/// Go `parseAuthority`.
fn parse_authority(authority: &str) -> Result<(Option<String>, String)> {
    let at = authority.rfind('@');
    let host = match at {
        None => parse_host(authority)?,
        Some(i) => parse_host(&authority[i + 1..])?,
    };
    let Some(i) = at else { return Ok((None, host)) };
    let userinfo = &authority[..i];
    if !valid_userinfo(userinfo) {
        return Err(anyhow!("net/url: invalid userinfo"));
    }
    Ok((Some(userinfo.to_string()), host))
}

impl GoUrl {
    /// Go `setPath`.
    fn set_path(&mut self, p: &str) -> Result<()> {
        let path = unescape(p, Encoding::Path)?;
        let escaped = escape(&path, Encoding::Path);
        self.raw_path = if p == escaped { String::new() } else { p.to_string() };
        self.path = path;
        Ok(())
    }

    /// Go `EscapedPath`.
    pub fn escaped_path(&self) -> String {
        if !self.raw_path.is_empty() && valid_encoded(&self.raw_path, Encoding::Path) {
            if let Ok(path) = unescape(&self.raw_path, Encoding::Path) {
                if path == self.path {
                    return self.raw_path.clone();
                }
            }
        }
        if self.path == "*" {
            return "*".to_string();
        }
        escape(&self.path, Encoding::Path)
    }

    /// Go `Hostname`.
    pub fn hostname(&self) -> String {
        split_host_port(&self.host).0
    }

    /// Go `Port`.
    pub fn port(&self) -> String {
        split_host_port(&self.host).1
    }

    /// Go `RequestURI`: the target of an HTTP request line.
    pub fn request_uri(&self) -> String {
        let mut result = self.opaque.clone();
        if result.is_empty() {
            result = self.escaped_path();
            if result.is_empty() {
                result = "/".to_string();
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

    /// Go `String`.
    pub fn to_go_string(&self) -> String {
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
                        buf.push_str(user);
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
                if let Some(segment) = path.split('/').next() {
                    if segment.contains(':') {
                        buf.push_str("./");
                    }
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
            buf.push_str(&escape(&self.fragment, Encoding::Fragment));
        }
        buf
    }

    /// Go `ResolveReference` for the absolute or relative `Location` of a
    /// redirect.
    pub fn resolve_reference(&self, reference: &GoUrl) -> GoUrl {
        let mut url = reference.clone();
        if reference.scheme.is_empty() {
            url.scheme = self.scheme.clone();
        }
        if !reference.scheme.is_empty() || !reference.host.is_empty() || reference.user.is_some() {
            url.set_path(&resolve_path(&reference.escaped_path(), "")).ok();
            return url;
        }
        if !reference.opaque.is_empty() {
            url.user = None;
            url.host.clear();
            url.path.clear();
            return url;
        }
        if reference.path.is_empty() && !reference.force_query && reference.raw_query.is_empty() {
            url.raw_query = self.raw_query.clone();
            if reference.fragment.is_empty() {
                url.fragment = self.fragment.clone();
                url.raw_fragment = self.raw_fragment.clone();
            }
        }
        if reference.path.is_empty() && !self.opaque.is_empty() {
            url.opaque = self.opaque.clone();
            url.user = None;
            url.host.clear();
            url.path.clear();
            return url;
        }
        url.host = self.host.clone();
        url.user = self.user.clone();
        url.set_path(&resolve_path(&self.escaped_path(), &reference.escaped_path())).ok();
        url
    }
}

/// Go `validEncoded`.
fn valid_encoded(s: &str, mode: Encoding) -> bool {
    for &c in s.as_bytes() {
        match c {
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'[' | b']' => {}
            b'%' => {}
            _ => {
                if should_escape(c, mode) {
                    return false;
                }
            }
        }
    }
    true
}

/// Go `resolvePath`.
fn resolve_path(base: &str, reference: &str) -> String {
    let full = if reference.is_empty() {
        base.to_string()
    } else if !reference.starts_with('/') {
        let i = base.rfind('/').map(|i| i + 1).unwrap_or(0);
        format!("{}{}", &base[..i], reference)
    } else {
        reference.to_string()
    };
    if full.is_empty() {
        return String::new();
    }
    let mut dst = String::from("/");
    let mut first = true;
    let mut elem = "";
    let mut remaining = full.as_str();
    let mut found = true;
    while found {
        match remaining.find('/') {
            Some(i) => {
                elem = &remaining[..i];
                remaining = &remaining[i + 1..];
            }
            None => {
                elem = remaining;
                remaining = "";
                found = false;
            }
        }
        if elem == "." {
            first = false;
            continue;
        }
        if elem == ".." {
            // In place: a server may send a very long Location.
            match dst[1..].rfind('/') {
                None => {
                    dst.truncate(1);
                    first = true;
                }
                Some(index) => dst.truncate(1 + index),
            }
        } else {
            if !first {
                dst.push('/');
            }
            dst.push_str(elem);
            first = false;
        }
    }
    if elem == "." || elem == ".." {
        dst.push('/');
    }
    if dst.len() > 1 && dst.as_bytes()[1] == b'/' {
        dst.remove(0);
    }
    dst
}

/// Go `splitHostPort` of net/url.
fn split_host_port(host_port: &str) -> (String, String) {
    let (mut host, mut port) = (host_port, "");
    if let Some(colon) = host_port.rfind(':') {
        if valid_optional_port(&host_port[colon..]) {
            host = &host_port[..colon];
            port = &host_port[colon + 1..];
        }
    }
    if host.starts_with('[') && host.ends_with(']') && host.len() >= 2 {
        host = &host[1..host.len() - 1];
    }
    (host.to_string(), port.to_string())
}

/// Go `url.Parse`.
pub fn parse_go_url(raw: &str) -> Result<GoUrl> {
    let (u, frag) = match raw.find('#') {
        Some(i) => (&raw[..i], Some(&raw[i + 1..])),
        None => (raw, None),
    };
    let mut url = parse(u).map_err(|err| anyhow!("parse {}: {err:#}", veer_gocompat::fmt::quote(u)))?;
    if let Some(frag) = frag {
        if !frag.is_empty() {
            let fragment = unescape(frag, Encoding::Fragment).map_err(|err| anyhow!("parse {}: {err:#}", veer_gocompat::fmt::quote(raw)))?;
            url.raw_fragment = if escape(&fragment, Encoding::Fragment) == frag { String::new() } else { frag.to_string() };
            url.fragment = fragment;
        }
    }
    Ok(url)
}

fn parse(raw: &str) -> Result<GoUrl> {
    if raw.bytes().any(|b| b < b' ' || b == 0x7f) {
        return Err(anyhow!("net/url: invalid control character in URL"));
    }
    let mut url = GoUrl::default();
    if raw == "*" {
        url.path = "*".to_string();
        return Ok(url);
    }
    let (scheme, rest) = get_scheme(raw)?;
    url.scheme = veer_gocompat::strings::to_lower(&scheme);
    let mut rest = rest.to_string();
    if rest.ends_with('?') && rest.matches('?').count() == 1 {
        url.force_query = true;
        rest.pop();
    } else if let Some(i) = rest.find('?') {
        url.raw_query = rest[i + 1..].to_string();
        rest.truncate(i);
    }
    if !rest.starts_with('/') {
        if !url.scheme.is_empty() {
            url.opaque = rest;
            return Ok(url);
        }
        if let Some(colon) = rest.find(':') {
            if rest.find('/').is_none_or(|slash| colon < slash) {
                return Err(anyhow!("first path segment in URL cannot contain colon"));
            }
        }
    }
    if (!url.scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
        let mut authority = rest[2..].to_string();
        rest = String::new();
        if let Some(i) = authority.find('/') {
            rest = authority[i..].to_string();
            authority.truncate(i);
        }
        let (user, host) = parse_authority(&authority)?;
        url.user = user;
        url.host = host;
    } else if !url.scheme.is_empty() && rest.starts_with('/') {
        url.omit_host = true;
    }
    url.set_path(&rest)?;
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_like_go() {
        let url = parse_go_url("HTTPS://API.example.test:8443/a%20b/c?x=1").unwrap();
        assert_eq!(url.scheme, "https");
        assert_eq!(url.host, "API.example.test:8443");
        assert_eq!(url.hostname(), "API.example.test");
        assert_eq!(url.port(), "8443");
        assert_eq!(url.path, "/a b/c");
        assert_eq!(url.to_go_string(), "https://API.example.test:8443/a%20b/c?x=1");
        assert_eq!(url.request_uri(), "/a%20b/c?x=1");
        let v6 = parse_go_url("http://[::1]:80/").unwrap();
        assert_eq!((v6.hostname().as_str(), v6.port().as_str()), ("::1", "80"));
        assert!(parse_go_url("https://user:pass@example.test/").unwrap().user.is_some());
        assert_eq!(format!("{:#}", parse_go_url("http://a b/").unwrap_err()), "parse \"http://a b/\": invalid character \" \" in host name");
        assert_eq!(format!("{:#}", parse_go_url(":foo").unwrap_err()), "parse \":foo\": missing protocol scheme");
        assert_eq!(format!("{:#}", parse_go_url("http://x:y/").unwrap_err()), "parse \"http://x:y/\": invalid port \":y\" after host");
        assert_eq!(parse_go_url("https://example.test#frag").unwrap().fragment, "frag");
    }

    #[test]
    fn resolves_redirects_like_go() {
        let base = parse_go_url("http://127.0.0.1:8080/redirect?x=1").unwrap();
        let ok = base.resolve_reference(&parse_go_url("/ok").unwrap());
        assert_eq!(ok.to_go_string(), "http://127.0.0.1:8080/ok");
        let relative = base.resolve_reference(&parse_go_url("next").unwrap());
        assert_eq!(relative.to_go_string(), "http://127.0.0.1:8080/next");
        let absolute = base.resolve_reference(&parse_go_url("http://127.0.0.1:9/x").unwrap());
        assert_eq!(absolute.to_go_string(), "http://127.0.0.1:9/x");
        let dots = parse_go_url("http://h/a/b/c").unwrap().resolve_reference(&parse_go_url("../d").unwrap());
        assert_eq!(dots.to_go_string(), "http://h/a/d");
    }

    /// Paths by their elements, as Go resolves them, and a Location of
    /// 400 KB that goes up 40,000 times in no time.
    #[test]
    fn paths_resolve_like_a_list_of_elements() {
        fn by_elements(path: &str) -> String {
            let mut out: Vec<&str> = Vec::new();
            for elem in path.split('/') {
                match elem {
                    "." => {}
                    ".." => drop(out.pop()),
                    elem => out.push(elem),
                }
            }
            let last = path.rsplit('/').next().unwrap();
            format!("/{}{}", out.join("/"), if !out.is_empty() && (last == "." || last == "..") { "/" } else { "" })
        }
        veer_plugin::testing::fuzz::run("resolve_path", 20_000, |fuzz| {
            let elements: Vec<&str> = (0..1 + fuzz.below(8)).map(|_| fuzz.pick(&["a", "bc", ".", "..", "...", "a."])).collect();
            let path = format!("/{}", elements.join("/"));
            assert_eq!(resolve_path("/base/x", &path), by_elements(&path[1..]), "{path}");
        });
        let path = format!("/{}{}", "a".repeat(200_000), "/x/..".repeat(40_000));
        let begin = std::time::Instant::now();
        assert_eq!(resolve_path("/", &path).len(), 200_002);
        assert!(begin.elapsed() < std::time::Duration::from_millis(500), "{:?}", begin.elapsed());
    }
}
