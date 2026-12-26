//! Go `http.Cookie`: `Cookie.String` (what `http.SetCookie` adds as a
//! `Set-Cookie` value), `readCookies` (`Request.Cookie`) and
//! `ParseSetCookie` (`Response.Cookies`, for tests and clients).

use super::header::{trim_string, valid_header_field_byte, Header};

/// Go `http.SameSite`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SameSite {
    #[default]
    Unset,
    Default,
    Lax,
    Strict,
    None,
}

/// Go `http.Cookie` (the fields the daemon uses).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub quoted: bool,
    pub path: String,
    pub domain: String,
    /// Go `Expires` as written ("" when zero).
    pub raw_expires: String,
    /// Go `MaxAge`: 0 none, < 0 delete now ("Max-Age=0"), > 0 seconds.
    pub max_age: i64,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: SameSite,
    pub partitioned: bool,
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(valid_header_field_byte)
}

fn valid_cookie_value_byte(b: u8) -> bool {
    (0x20..0x7f).contains(&b) && b != b'"' && b != b';' && b != b'\\'
}

fn valid_cookie_path_byte(b: u8) -> bool {
    (0x20..0x7f).contains(&b) && b != b';'
}

fn sanitize_or_warn(field: &str, valid: fn(u8) -> bool, v: &str) -> String {
    if let Some(bad) = v.bytes().find(|b| !valid(*b)) {
        veer_gocompat::log::printf!(
            "net/http: invalid byte {} in {field}; dropping invalid bytes",
            veer_gocompat::fmt::quote_rune(bad as u32)
        );
        return v.bytes().filter(|b| valid(*b)).map(|b| b as char).collect();
    }
    v.to_string()
}

impl Cookie {
    /// Go `Cookie.String` (no Expires or Domain support needed by the
    /// daemon beyond what is written here).
    pub fn string(&self) -> String {
        if !is_token(&self.name) {
            return String::new();
        }
        let mut b = String::with_capacity(self.name.len() + self.value.len() + 110);
        b.push_str(&self.name);
        b.push('=');
        let value = sanitize_or_warn("Cookie.Value", valid_cookie_value_byte, &self.value);
        if value.contains([' ', ',']) || self.quoted {
            b.push('"');
            b.push_str(&value);
            b.push('"');
        } else {
            b.push_str(&value);
        }
        if !self.path.is_empty() {
            b.push_str("; Path=");
            b.push_str(&sanitize_or_warn("Cookie.Path", valid_cookie_path_byte, &self.path));
        }
        if !self.domain.is_empty() {
            let d = self.domain.strip_prefix('.').unwrap_or(&self.domain);
            b.push_str("; Domain=");
            b.push_str(d);
        }
        if !self.raw_expires.is_empty() {
            b.push_str("; Expires=");
            b.push_str(&self.raw_expires);
        }
        if self.max_age > 0 {
            b.push_str(&format!("; Max-Age={}", self.max_age));
        } else if self.max_age < 0 {
            b.push_str("; Max-Age=0");
        }
        if self.http_only {
            b.push_str("; HttpOnly");
        }
        if self.secure {
            b.push_str("; Secure");
        }
        match self.same_site {
            SameSite::Unset | SameSite::Default => {}
            SameSite::None => b.push_str("; SameSite=None"),
            SameSite::Lax => b.push_str("; SameSite=Lax"),
            SameSite::Strict => b.push_str("; SameSite=Strict"),
        }
        if self.partitioned {
            b.push_str("; Partitioned");
        }
        b
    }
}

/// Go `http.SetCookie`.
pub fn set_cookie(h: &mut Header, cookie: &Cookie) {
    let v = cookie.string();
    if !v.is_empty() {
        h.add("Set-Cookie", &v);
    }
}

/// Go `parseCookieValue`.
fn parse_cookie_value(raw: &str, allow_double_quote: bool) -> Option<(String, bool)> {
    let mut raw = raw;
    let mut quoted = false;
    if allow_double_quote && raw.len() > 1 && raw.starts_with('"') && raw.ends_with('"') {
        raw = &raw[1..raw.len() - 1];
        quoted = true;
    }
    raw.bytes().all(valid_cookie_value_byte).then(|| (raw.to_string(), quoted))
}

/// Go `readCookies(h, filter)`.
pub fn read_cookies(h: &Header, filter: &str) -> Vec<Cookie> {
    let lines = h.values("Cookie");
    if lines.is_empty() {
        return Vec::new();
    }
    let count: usize = lines.iter().map(|l| l.matches(';').count() + 1).sum();
    if count > 3000 {
        return Vec::new();
    }
    let mut cookies = Vec::new();
    for line in lines {
        for part in trim_string(line).split(';') {
            let part = trim_string(part);
            if part.is_empty() {
                continue;
            }
            let (name, val) = part.split_once('=').unwrap_or((part, ""));
            let name = trim_string(name);
            if !is_token(name) || (!filter.is_empty() && filter != name) {
                continue;
            }
            let Some((value, quoted)) = parse_cookie_value(val, true) else { continue };
            cookies.push(Cookie { name: name.to_string(), value, quoted, ..Default::default() });
        }
    }
    cookies
}

/// Go `ParseSetCookie` (the attributes the daemon writes).
pub fn parse_set_cookie(line: &str) -> Option<Cookie> {
    let mut parts = trim_string(line).split(';');
    let first = trim_string(parts.next()?);
    let (name, value) = first.split_once('=')?;
    let name = trim_string(name);
    if !is_token(name) {
        return None;
    }
    let (value, quoted) = parse_cookie_value(value, true)?;
    let mut c = Cookie { name: name.to_string(), value, quoted, ..Default::default() };
    for part in parts {
        let part = trim_string(part);
        if part.is_empty() {
            continue;
        }
        let (attr, val) = part.split_once('=').unwrap_or((part, ""));
        let Some((val, _)) = parse_cookie_value(val, false) else { continue };
        match attr.to_ascii_lowercase().as_str() {
            "samesite" => {
                c.same_site = match val.to_ascii_lowercase().as_str() {
                    "lax" => SameSite::Lax,
                    "strict" => SameSite::Strict,
                    "none" => SameSite::None,
                    _ => SameSite::Default,
                }
            }
            "secure" => c.secure = true,
            "httponly" => c.http_only = true,
            "domain" => c.domain = val,
            "max-age" => {
                if let Ok(secs) = val.parse::<i64>() {
                    if !(secs != 0 && val.starts_with('0')) {
                        c.max_age = if secs <= 0 { -1 } else { secs };
                    }
                }
            }
            "expires" => c.raw_expires = val,
            "path" => c.path = val,
            "partitioned" => c.partitioned = true,
            _ => {}
        }
    }
    Some(c)
}

/// Go `readSetCookies` (`Response.Cookies`).
pub fn read_set_cookies(h: &Header) -> Vec<Cookie> {
    h.values("Set-Cookie").iter().filter_map(|line| parse_set_cookie(line)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_format_and_parse_like_go() {
        let c = Cookie {
            name: "veer_session".into(),
            value: "abc.def".into(),
            path: "/".into(),
            http_only: true,
            secure: true,
            same_site: SameSite::Strict,
            ..Default::default()
        };
        assert_eq!(c.string(), "veer_session=abc.def; Path=/; HttpOnly; Secure; SameSite=Strict");
        let clear = Cookie { max_age: -1, value: String::new(), secure: false, ..c.clone() };
        assert_eq!(clear.string(), "veer_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict");
        let mut h = Header::new();
        h.add("Cookie", "a=1; veer_session=\"x\"; bad name=2; veer_session=y");
        let got = read_cookies(&h, "veer_session");
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].value.as_str(), got[0].quoted), ("x", true));
        let parsed = parse_set_cookie(&clear.string()).unwrap();
        assert_eq!((parsed.max_age, parsed.http_only, parsed.same_site), (-1, true, SameSite::Strict));
    }

    #[test]
    fn random_cookies() {
        let tokens = [";", "=", "\"", ",", " ", "veer_session=", "\u{e9}", "\u{0}", "\\"];
        veer_plugin::testing::fuzz::run("cookies", 20_000, |fuzz| {
            let text = fuzz.damaged_text("a=1; veer_session=\"x.y\"; b=2; veer_session=z", &tokens);
            let mut h = Header::new();
            h.add("Cookie", &text);
            let all = read_cookies(&h, "");
            assert!(all.len() <= text.matches(';').count() + 1);
            for cookie in &all {
                assert!(is_token(&cookie.name) && cookie.value.bytes().all(valid_cookie_value_byte) , "{text:?}: {cookie:?}");
            }
            let named = all.iter().filter(|cookie| cookie.name == "veer_session").count();
            assert_eq!(read_cookies(&h, "veer_session").len(), named, "{text:?}");
            parse_set_cookie(&text);
        });
    }
}
