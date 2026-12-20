//! The HTTP or SOCKS5 proxy a subscription, a remote rule set or a core is
//! downloaded through, next to its interface or exit. The URL and the user
//! name are ordinary data, the password is not: it is kept in the encrypted
//! secret of the subscription, in an encrypted field of a rule-set source,
//! and for cores in a secret of its own.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};

use veer_plugin::js::{self, get as g};
use veer_plugin::{json, Result, Value};

use crate::{fail, Ctx};

/// Hosts that take `proxy` in `net.http.request`; others ignore it and would
/// connect directly.
pub const FEATURE: &str = "control.http_proxy.v1";
/// Hosts that take `proxy` in `process.binaryInstall`.
pub const BINARY_FEATURE: &str = "control.process_binaries.proxy.v1";
/// `{proxy, proxy_username, proxy_password}` of the last core download.
pub const CORE_SECRET: &str = "core_download_proxy";

const MAX_URL: usize = 300;
const MAX_CREDENTIAL: usize = 255;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Proxy {
    /// `http://host:port` or `socks5://host:port`, or empty: no proxy.
    pub url: String,
    pub username: String,
    pub password: String,
}

/// The host and port of a proxy URL.
fn authority(url: &str) -> Option<(String, u16)> {
    let lower = url.to_ascii_lowercase();
    let rest = ["http://", "socks5://", "socks5h://"].iter().find_map(|scheme| lower.strip_prefix(scheme))?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.contains(['/', '?', '#', '@', '\\']) || rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (host, port) = rest.rsplit_once(':')?;
    let port = Some(port).filter(|port| port.bytes().all(|b| b.is_ascii_digit()))?.parse().ok().filter(|port| *port > 0)?;
    let host = match host.strip_prefix('[') {
        Some(inner) => inner.strip_suffix(']').filter(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok())?,
        None => Some(host).filter(|host| !host.is_empty() && !host.contains([':', '[', ']']))?,
    };
    Some((host.to_string(), port))
}

/// Without the login: this may end up in a log.
impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.url)
    }
}

impl Proxy {
    /// From `proxy`, `proxy_username` and `proxy_password` of `data`. A
    /// password that is not given is `saved`, as long as there is a user
    /// name for it; an empty one drops it.
    pub fn from(data: &Value, saved: &str) -> Result<Proxy> {
        let url = js::text(g(data, "proxy")).trim().to_string();
        if url.is_empty() {
            return Ok(Proxy::default());
        }
        if url.len() > MAX_URL || authority(&url).is_none() {
            return Err(fail("proxy_invalid", "The proxy must be http://host:port or socks5://host:port"));
        }
        let username = js::text(g(data, "proxy_username")).trim().to_string();
        let given = g(data, "proxy_password");
        let password = match given.is_null() {
            true if username.is_empty() => String::new(),
            true => saved.to_string(),
            false => js::string(given),
        };
        if [&username, &password].iter().any(|text| text.len() > MAX_CREDENTIAL || text.chars().any(char::is_control)) {
            return Err(fail("proxy_invalid", "The proxy user name and password may have 255 bytes each and no control characters"));
        }
        if username.is_empty() && !password.is_empty() {
            return Err(fail("proxy_invalid", "A proxy password needs a user name"));
        }
        Ok(Proxy { url, username, password })
    }

    pub fn is_set(&self) -> bool {
        !self.url.is_empty()
    }

    /// Adds the proxy to a host request.
    pub fn put(&self, request: &mut Value) {
        if !self.is_set() {
            return;
        }
        request["proxy"] = json!(self.url);
        if !self.username.is_empty() {
            request["proxy_username"] = json!(self.username);
            request["proxy_password"] = json!(self.password);
        }
    }
}

/// The plugin may reach nothing on this host but the control ports of its
/// cores (`net_access`), so no proxy here either.
fn local(host: &str) -> veer_plugin::Error {
    fail("proxy_local", &format!("The proxy {host} runs on this host, which this plugin may not connect to"))
}

/// The source address the kernel picks for `target`; a UDP connect, which
/// sends nothing.
pub fn source_for(target: SocketAddr) -> Option<IpAddr> {
    let socket = UdpSocket::bind(if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).ok()?;
    socket.connect(target).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

impl Ctx<'_> {
    /// Refuses a proxy this host would not use.
    pub(crate) fn check_proxy(&self, proxy: &Proxy) -> Result<()> {
        if proxy.is_set() && !self.http_proxy {
            return Err(fail("proxy_unsupported", "This Veer version cannot download through a proxy; upgrade Veer"));
        }
        match authority(&proxy.url) {
            Some((host, _)) if host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) => Err(local(&host)),
            _ => Ok(()),
        }
    }

    /// The interface a download without an exit leaves by to reach `proxy`:
    /// the one its route uses, which may be a LAN's. The proxy is then
    /// named by the address found here, since its name may not resolve over
    /// that interface. None leaves the choice to the caller: `configured`,
    /// or the uplink for a name that cannot be looked up here.
    pub(crate) fn proxy_interface(&self, proxy: &mut Proxy, configured: &str, code: &str) -> Result<Option<String>> {
        let Some((host, port)) = authority(&proxy.url) else {
            return Ok(None);
        };
        let found = match host.parse::<IpAddr>() {
            Ok(ip) => Some(SocketAddr::new(ip, port)),
            Err(_) => (host.as_str(), port).to_socket_addrs().ok().and_then(|mut found| found.next()),
        };
        let Some(target) = found else {
            return Ok(None);
        };
        let source = (self.st.source_for)(target);
        if target.ip().is_loopback() || source == Some(target.ip()) {
            return Err(local(&host));
        }
        if !configured.is_empty() {
            return Ok(None);
        }
        let Some(source) = source else {
            return Err(fail(code, &format!("No route to the proxy {target}")));
        };
        let links = js::array(&self.host.call("net.link.list", json!([]))?);
        let holds = |link: &Value| js::array(g(link, "addresses")).iter().any(|a| js::string(a).split('/').next().and_then(|a| a.parse::<IpAddr>().ok()) == Some(source));
        let name = links.iter().find(|link| holds(link)).map(|link| js::text(g(link, "name"))).filter(|name| !name.is_empty());
        if name.is_some() {
            let scheme = proxy.url.split("://").next().unwrap_or_default();
            proxy.url = format!("{scheme}://{target}");
        }
        Ok(name)
    }

    /// The saved proxy of core downloads.
    pub(crate) fn core_proxy(&self) -> Result<Proxy> {
        let saved = self.secret_get(CORE_SECRET)?.and_then(|raw| serde_json::from_str::<Value>(&raw).ok()).unwrap_or(Value::Null);
        // One that no longer passes is none.
        Ok(Proxy::from(&saved, "").unwrap_or_default())
    }

    /// The proxy of a `core_install` payload, kept for the next one. A
    /// payload without the field downloads directly and changes nothing.
    pub(crate) fn core_install_proxy(&mut self, payload: &Value, available: &[Value]) -> Result<Proxy> {
        if g(payload, "proxy").is_null() {
            return Ok(Proxy::default());
        }
        let saved = self.core_proxy()?;
        let proxy = Proxy::from(payload, &saved.password)?;
        self.check_proxy(&proxy)?;
        if proxy.is_set() && !available.iter().any(|f| f.as_str() == Some(BINARY_FEATURE)) {
            return Err(fail("proxy_unsupported", "This Veer version cannot download cores through a proxy; upgrade Veer"));
        }
        if proxy != saved {
            if proxy.is_set() {
                self.secret_set(CORE_SECRET, &json!({"proxy": proxy.url, "proxy_username": proxy.username, "proxy_password": proxy.password}).to_string())?;
            } else {
                self.secret_delete(CORE_SECRET)?;
            }
        }
        Ok(proxy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxies_are_checked_and_keep_their_password() {
        for url in ["http://proxy.lan:3128", "socks5://127.0.0.1:1080", "SOCKS5H://[fd00::1]:1080/", "http://10.0.0.1:1"] {
            assert_eq!(Proxy::from(&json!({"proxy": url}), "old").unwrap(), Proxy { url: url.to_string(), ..Proxy::default() }, "{url}");
        }
        for url in ["proxy.lan:3128", "https://proxy.lan:443", "http://proxy.lan", "http://proxy.lan:0", "http://proxy.lan:70000", "http://proxy.lan:+80", "http://u:p@proxy.lan:80", "http://proxy.lan:80/x", "http://fd00::1:80", "http://[fd00::x]:80", "http://:80", "http://a b:80"] {
            assert!(Proxy::from(&json!({"proxy": url}), "").is_err_and(|err| err.to_string().contains("proxy_invalid")), "{url}");
        }
        let password = |data: Value| Proxy::from(&data, "old").map(|proxy| proxy.password).map_err(|err| err.to_string());
        let url = "http://p:1";
        assert_eq!(password(json!({"proxy": url, "proxy_username": "u"})).as_deref(), Ok("old"));
        assert_eq!(password(json!({"proxy": url, "proxy_username": "u", "proxy_password": ""})).as_deref(), Ok(""));
        assert_eq!(password(json!({"proxy": url, "proxy_username": "u", "proxy_password": " new "})).as_deref(), Ok(" new "));
        assert_eq!(password(json!({"proxy": url})).as_deref(), Ok(""));
        assert!(password(json!({"proxy": url, "proxy_password": "x"})).unwrap_err().contains("needs a user name"));
        assert!(password(json!({"proxy": url, "proxy_username": "x".repeat(256)})).is_err());
        assert_eq!(Proxy::from(&json!({"proxy": " ", "proxy_username": "u"}), "old").unwrap(), Proxy::default());
    }

    #[test]
    fn requests_get_a_login_only_with_a_user_name() {
        let mut request = json!({"url": "https://example.com"});
        Proxy::default().put(&mut request);
        assert_eq!(request, json!({"url": "https://example.com"}));
        Proxy { url: "http://p:1".into(), ..Proxy::default() }.put(&mut request);
        assert_eq!(request, json!({"url": "https://example.com", "proxy": "http://p:1"}));
        Proxy { url: "http://p:1".into(), username: "u".into(), password: String::new() }.put(&mut request);
        assert_eq!((request["proxy_username"].as_str(), request["proxy_password"].as_str()), (Some("u"), Some("")));
    }
}
