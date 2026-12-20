//! The client's side of opening a connection through an HTTP CONNECT or
//! SOCKS5 (RFC 1928, 1929) proxy, as bytes.

use std::net::IpAddr;

const MAX_HEAD: usize = 8 * 1024;

/// A proxy and how to sign in there.
#[derive(Clone)]
pub struct Via {
    pub socks: bool,
    pub username: String,
    pub password: String,
}

enum Step {
    Http,
    /// Waiting for the method the proxy picked.
    Method,
    /// Waiting for what it says to the user name and password.
    Login,
    /// Waiting for the connection.
    Connect,
}

pub struct Tunnel {
    via: Via,
    step: Step,
    input: Vec<u8>,
    /// The SOCKS5 request, sent once the login is done.
    request: Vec<u8>,
}

/// Standard base64.
fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let bits = chunk.iter().fold(0u32, |bits, byte| bits << 8 | *byte as u32) << (8 * (3 - chunk.len()));
        for place in 0..4 {
            text.push(if place <= chunk.len() { DIGITS[(bits >> (18 - 6 * place) & 63) as usize] as char } else { '=' });
        }
    }
    text
}

impl Tunnel {
    /// Asks for a connection to `host`, a name or an address; writes what
    /// goes to the proxy first.
    pub fn start(via: &Via, host: &str, port: u16, out: &mut Vec<u8>) -> Tunnel {
        let mut tunnel = Tunnel { via: via.clone(), step: Step::Http, input: Vec::new(), request: Vec::new() };
        let address: Option<IpAddr> = host.parse().ok();
        if !via.socks {
            let host = if matches!(address, Some(IpAddr::V6(_))) { format!("[{host}]") } else { host.to_string() };
            let login = match via.username.as_str() {
                "" => String::new(),
                name => format!("Proxy-Authorization: Basic {}\r\n", base64(format!("{name}:{}", via.password).as_bytes())),
            };
            out.extend_from_slice(format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{login}\r\n").as_bytes());
            return tunnel;
        }
        tunnel.step = Step::Method;
        tunnel.request.extend_from_slice(&[5, 1, 0]);
        match address {
            Some(IpAddr::V4(v4)) => {
                tunnel.request.push(1);
                tunnel.request.extend_from_slice(&v4.octets());
            }
            Some(IpAddr::V6(v6)) => {
                tunnel.request.push(4);
                tunnel.request.extend_from_slice(&v6.octets());
            }
            None => {
                // At most 253 bytes (config.rs).
                tunnel.request.extend_from_slice(&[3, host.len() as u8]);
                tunnel.request.extend_from_slice(host.as_bytes());
            }
        }
        tunnel.request.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(if via.username.is_empty() { &[5, 1, 0] } else { &[5, 2, 0, 2] });
        tunnel
    }

    /// Takes what the proxy sent; true once the connection is there. The
    /// other end says nothing before this one has, so nothing follows.
    pub fn feed(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> Result<bool, String> {
        self.input.extend_from_slice(bytes);
        loop {
            match self.step {
                Step::Http => {
                    let Some(end) = self.input.windows(4).position(|window| window == b"\r\n\r\n") else {
                        return if self.input.len() > MAX_HEAD { Err("the proxy's answer is too long".to_string()) } else { Ok(false) };
                    };
                    let head = String::from_utf8_lossy(&self.input[..end]).into_owned();
                    let line = head.lines().next().unwrap_or("");
                    let status: u16 = line.strip_prefix("HTTP/1.").and_then(|rest| rest.split(' ').nth(1)?.parse().ok()).ok_or("the proxy does not speak HTTP")?;
                    return match status {
                        200..=299 => Ok(true),
                        407 => Err("the proxy refused the user name or password".to_string()),
                        status => Err(format!("the proxy refused the connection: HTTP {status}")),
                    };
                }
                Step::Method => {
                    let Some(reply) = self.take(2) else { return Ok(false) };
                    match (reply[0], reply[1]) {
                        (5, 0) => self.request(out),
                        (5, 2) if !self.via.username.is_empty() => {
                            for (at, part) in [&self.via.username, &self.via.password].into_iter().enumerate() {
                                if at == 0 {
                                    out.push(1);
                                }
                                // At most 255 bytes each (config.rs).
                                out.push(part.len() as u8);
                                out.extend_from_slice(part.as_bytes());
                            }
                            self.step = Step::Login;
                        }
                        (5, _) => return Err("the proxy wants a user name and password".to_string()),
                        _ => return Err("the proxy does not speak SOCKS5".to_string()),
                    }
                }
                Step::Login => {
                    let Some(reply) = self.take(2) else { return Ok(false) };
                    if reply[1] != 0 {
                        return Err("the proxy refused the user name or password".to_string());
                    }
                    self.request(out);
                }
                Step::Connect => {
                    let Some(head) = self.input.get(..5) else { return Ok(false) };
                    if head[0] != 5 {
                        return Err("the proxy does not speak SOCKS5".to_string());
                    }
                    if head[1] != 0 {
                        let reason = ["", "failure", "not allowed", "network unreachable", "host unreachable", "connection refused", "TTL expired", "not supported", "address type not supported"];
                        return Err(format!("the proxy refused the connection: {}", reason.get(head[1] as usize).unwrap_or(&"failure")));
                    }
                    let address = match head[3] {
                        1 => 4,
                        4 => 16,
                        3 => 1 + head[4] as usize,
                        _ => return Err("the proxy does not speak SOCKS5".to_string()),
                    };
                    return Ok(self.take(4 + address + 2).is_some());
                }
            }
        }
    }

    fn request(&mut self, out: &mut Vec<u8>) {
        out.append(&mut self.request);
        self.step = Step::Connect;
    }

    fn take(&mut self, count: usize) -> Option<Vec<u8>> {
        (self.input.len() >= count).then(|| self.input.drain(..count).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn via(socks: bool, username: &str, password: &str) -> Via {
        Via { socks, username: username.to_string(), password: password.to_string() }
    }

    /// What is sent at first, and the end after `replies`, given a byte at a
    /// time.
    fn run(via: &Via, host: &str, replies: &[&[u8]]) -> (Vec<u8>, Result<bool, String>) {
        let mut out = Vec::new();
        let mut tunnel = Tunnel::start(via, host, 853, &mut out);
        let mut end = Ok(false);
        for byte in replies.concat() {
            assert_eq!(end, Ok(false));
            end = tunnel.feed(&[byte], &mut out);
        }
        (out, end)
    }

    #[test]
    fn http_proxies_are_asked_to_connect() {
        let (sent, end) = run(&via(false, "", ""), "dns.example", &[b"HTTP/1.1 200 Connection established\r\nX: y\r\n\r\n"]);
        assert_eq!((String::from_utf8(sent).unwrap().as_str(), end), ("CONNECT dns.example:853 HTTP/1.1\r\nHost: dns.example:853\r\n\r\n", Ok(true)));
        let (sent, end) = run(&via(false, "user", "pass!"), "2001:db8::1", &[b"HTTP/1.0 407 No\r\n\r\n"]);
        assert_eq!(
            (String::from_utf8(sent).unwrap().as_str(), end),
            (
                "CONNECT [2001:db8::1]:853 HTTP/1.1\r\nHost: [2001:db8::1]:853\r\nProxy-Authorization: Basic dXNlcjpwYXNzIQ==\r\n\r\n",
                Err("the proxy refused the user name or password".to_string())
            )
        );
        assert_eq!(run(&via(false, "", ""), "a", &[b"HTTP/1.1 502 Bad\r\n\r\n"]).1, Err("the proxy refused the connection: HTTP 502".to_string()));
        assert_eq!(run(&via(false, "", ""), "a", &[b"SSH-2.0\r\n\r\n"]).1, Err("the proxy does not speak HTTP".to_string()));
    }

    #[test]
    fn socks5_proxies_are_signed_in_to() {
        let (sent, end) = run(&via(true, "", ""), "dns.example", &[&[5, 0], &[5, 0, 0, 1, 10, 0, 0, 1, 0, 80]]);
        assert_eq!((sent, end), ([&[5, 1, 0, 5, 1, 0, 3, 11][..], b"dns.example", &[3, 85]].concat(), Ok(true)));
        let (sent, end) = run(&via(true, "ab", "c"), "10.0.0.9", &[&[5, 2], &[1, 0], &[5, 0, 0, 3, 2, b'h', b'i', 0, 80]]);
        assert_eq!((sent, end), (vec![5, 2, 0, 2, 1, 2, b'a', b'b', 1, b'c', 5, 1, 0, 1, 10, 0, 0, 9, 3, 85], Ok(true)));
        let refused = "the proxy refused the user name or password".to_string();
        assert_eq!(run(&via(true, "ab", "c"), "h", &[&[5, 2], &[1, 1]]).1, Err(refused));
        assert_eq!(run(&via(true, "", ""), "h", &[&[5, 255]]).1, Err("the proxy wants a user name and password".to_string()));
        assert_eq!(run(&via(true, "", ""), "::1", &[&[5, 0], &[5, 5, 0, 1, 0]]).1, Err("the proxy refused the connection: connection refused".to_string()));
        assert_eq!(run(&via(true, "", ""), "h", &[b"HT"]).1, Err("the proxy does not speak SOCKS5".to_string()));
    }
}
