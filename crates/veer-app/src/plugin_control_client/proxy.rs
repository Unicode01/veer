//! The `proxy` of `net.http.request` (`control.http_proxy.v1`): an HTTP
//! proxy (CONNECT for `https` targets, the absolute-form request for `http`
//! ones) or a SOCKS5 proxy (RFC 1928, with RFC 1929 user and password).
//! Either way the proxy resolves the target's name. Other proxies and a
//! TLS connection to the proxy itself are not supported.

use anyhow::{anyhow, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::url::parse_go_url;
use super::{normalize_plugin_control_dns_name, valid_header_field_value};

/// The largest head of a CONNECT answer.
const MAX_CONNECT_REPLY: usize = 16 << 10;
/// SOCKS5 lengths are one byte; the same limit holds for HTTP proxies.
const MAX_CREDENTIAL: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyKind {
    Http,
    Socks5,
}

/// A proxy with the credentials it wants, if any.
#[derive(Clone, PartialEq, Eq)]
pub struct PluginControlHTTPProxy {
    pub kind: ProxyKind,
    /// A name or an address without brackets.
    pub host: String,
    pub port: i64,
    pub username: String,
    pub password: String,
}

/// The password stays out of logs and panics.
impl std::fmt::Debug for PluginControlHTTPProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?} proxy {}{}", self.kind, self.address(), if self.username.is_empty() { "" } else { " with a user" })
    }
}

fn authority(host: &str, port: i64) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

impl PluginControlHTTPProxy {
    /// `http://host:port`, `socks5://host:port` or `socks5h://host:port`
    /// (the same: names always go to the proxy). Credentials are separate
    /// fields, so that the address can be shown and logged.
    pub fn parse(url: &str, username: &str, password: &str) -> Result<PluginControlHTTPProxy> {
        let invalid = || anyhow!("HTTP proxy must be http://host:port or socks5://host:port");
        let parsed = parse_go_url(url).map_err(|_| invalid())?;
        if parsed.user.is_some() {
            return Err(anyhow!("HTTP proxy credentials go in proxy_username and proxy_password, not in the address"));
        }
        let kind = match veer_gocompat::strings::to_lower(&parsed.scheme).as_str() {
            "http" => ProxyKind::Http,
            "socks5" | "socks5h" => ProxyKind::Socks5,
            "https" => return Err(anyhow!("HTTP proxy over TLS (https://) is not supported")),
            _ => return Err(invalid()),
        };
        if !matches!(parsed.path.as_str(), "" | "/") || parsed.force_query || !parsed.raw_query.is_empty() || !parsed.fragment.is_empty() {
            return Err(invalid());
        }
        let host = match veer_sys::goip::parse_ip(&parsed.hostname()) {
            Some(ip) if ip.is_unspecified() || ip.is_multicast() => return Err(invalid()),
            Some(ip) => veer_sys::goip::ip_string(&ip),
            None => normalize_plugin_control_dns_name(&parsed.hostname(), false).map_err(|_| invalid())?,
        };
        let port = parsed.port().parse::<i64>().ok().filter(|port| (1..=65535).contains(port)).ok_or_else(invalid)?;
        if username.is_empty() && !password.is_empty() {
            return Err(anyhow!("HTTP proxy_password needs a proxy_username"));
        }
        for value in [username, password] {
            if value.len() > MAX_CREDENTIAL || !valid_header_field_value(value) {
                return Err(anyhow!("HTTP proxy credentials must be at most {MAX_CREDENTIAL} bytes without control characters"));
            }
        }
        if kind == ProxyKind::Http && username.contains(':') {
            return Err(anyhow!("HTTP proxy_username must not contain a colon"));
        }
        Ok(PluginControlHTTPProxy { kind, host, port, username: username.to_string(), password: password.to_string() })
    }

    pub fn address(&self) -> String {
        authority(&self.host, self.port)
    }

    /// Requests for `http` targets are sent to the proxy itself, with the
    /// whole URL and [`Self::authorization`].
    pub fn forwards(&self, https: bool) -> bool {
        self.kind == ProxyKind::Http && !https
    }

    /// The value of `Proxy-Authorization`.
    pub fn authorization(&self) -> Option<String> {
        (!self.username.is_empty()).then(|| format!("Basic {}", veer_gocompat::base64::encode_to_string(format!("{}:{}", self.username, self.password).as_bytes())))
    }

    /// Asks the proxy for a connection to `host:port` on a fresh connection
    /// to it. The stream then carries what goes to and comes from the target.
    pub async fn open<T: AsyncRead + AsyncWrite + Unpin>(&self, stream: &mut T, host: &str, port: i64) -> Result<()> {
        match self.kind {
            ProxyKind::Http => self.connect(stream, host, port).await,
            ProxyKind::Socks5 => self.socks5(stream, host, port).await,
        }
        .map_err(|err| anyhow!("proxy {}: {err:#}", self.address()))
    }

    async fn connect<T: AsyncRead + AsyncWrite + Unpin>(&self, stream: &mut T, host: &str, port: i64) -> Result<()> {
        let target = authority(host, port);
        let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
        if let Some(value) = self.authorization() {
            request.push_str(&format!("Proxy-Authorization: {value}\r\n"));
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await?;
        // Byte by byte: what follows the head belongs to the target.
        let mut head = Vec::with_capacity(256);
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() == MAX_CONNECT_REPLY {
                return Err(anyhow!("the answer to CONNECT is too long"));
            }
            match stream.read_u8().await {
                Ok(byte) => head.push(byte),
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Err(anyhow!("the connection was closed before CONNECT was answered")),
                Err(err) => return Err(err.into()),
            }
        }
        let line = String::from_utf8_lossy(head.split(|byte| *byte == b'\r').next().unwrap_or_default()).into_owned();
        let mut parts = line.splitn(3, ' ');
        let version = parts.next().unwrap_or("");
        let code = parts.next().and_then(|code| code.parse::<u16>().ok()).filter(|_| version.starts_with("HTTP/1."));
        let reason: String = parts.next().unwrap_or("").chars().filter(|c| !c.is_control()).take(80).collect();
        match code {
            Some(200..=299) => Ok(()),
            Some(407) if self.username.is_empty() => Err(anyhow!("a user name and password are required (HTTP 407)")),
            Some(407) => Err(anyhow!("the user name or password was refused (HTTP 407)")),
            Some(code) => Err(anyhow!("CONNECT to {target} was refused: {}", format!("HTTP {code} {reason}").trim_end())),
            None => Err(anyhow!("the answer to CONNECT is not HTTP")),
        }
    }

    async fn socks5<T: AsyncRead + AsyncWrite + Unpin>(&self, stream: &mut T, host: &str, port: i64) -> Result<()> {
        const NO_AUTH: u8 = 0;
        const PASSWORD: u8 = 2;
        let closed = |err: std::io::Error| match err.kind() {
            std::io::ErrorKind::UnexpectedEof => anyhow!("the connection was closed during the SOCKS5 handshake"),
            _ => err.into(),
        };
        let greeting: &[u8] = if self.username.is_empty() { &[5, 1, NO_AUTH] } else { &[5, 2, NO_AUTH, PASSWORD] };
        stream.write_all(greeting).await?;
        let mut chosen = [0u8; 2];
        stream.read_exact(&mut chosen).await.map_err(closed)?;
        if chosen[0] != 5 {
            return Err(anyhow!("the answer is not SOCKS5"));
        }
        match chosen[1] {
            NO_AUTH => {}
            PASSWORD if !self.username.is_empty() => {
                let mut login = vec![1, self.username.len() as u8];
                login.extend_from_slice(self.username.as_bytes());
                login.push(self.password.len() as u8);
                login.extend_from_slice(self.password.as_bytes());
                stream.write_all(&login).await?;
                let mut answer = [0u8; 2];
                stream.read_exact(&mut answer).await.map_err(closed)?;
                if answer[1] != 0 {
                    return Err(anyhow!("the user name or password was refused"));
                }
            }
            _ if self.username.is_empty() => return Err(anyhow!("a user name and password are required")),
            _ => return Err(anyhow!("it accepts neither a password nor a connection without one")),
        }
        let mut request = vec![5, 1, 0];
        match veer_sys::goip::parse_ip(host) {
            Some(std::net::IpAddr::V4(ip)) => {
                request.push(1);
                request.extend_from_slice(&ip.octets());
            }
            Some(std::net::IpAddr::V6(ip)) => {
                request.push(4);
                request.extend_from_slice(&ip.octets());
            }
            None => {
                let length = u8::try_from(host.len()).map_err(|_| anyhow!("the target's name is too long"))?;
                request.extend_from_slice(&[3, length]);
                request.extend_from_slice(host.as_bytes());
            }
        }
        request.extend_from_slice(&(port as u16).to_be_bytes());
        stream.write_all(&request).await?;
        let mut answer = [0u8; 4];
        stream.read_exact(&mut answer).await.map_err(closed)?;
        if answer[0] != 5 {
            return Err(anyhow!("the answer is not SOCKS5"));
        }
        if answer[1] != 0 {
            let reason = match answer[1] {
                1 => "general failure",
                2 => "not allowed by its rules",
                3 => "network unreachable",
                4 => "host unreachable",
                5 => "connection refused",
                6 => "TTL expired",
                7 => "command not supported",
                8 => "address type not supported",
                _ => "unknown error",
            };
            return Err(anyhow!("the connection to {} failed: {reason} (SOCKS5 {})", authority(host, port), answer[1]));
        }
        // The address the proxy connected from is of no use, but is sent.
        let rest = match answer[3] {
            1 => 4,
            4 => 16,
            3 => stream.read_u8().await.map_err(closed)? as usize,
            _ => return Err(anyhow!("the answer is not SOCKS5")),
        };
        let mut bound = [0u8; 257];
        stream.read_exact(&mut bound[..rest + 2]).await.map_err(closed)?;
        Ok(())
    }
}
