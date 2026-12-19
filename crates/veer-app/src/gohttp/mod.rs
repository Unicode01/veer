//! Go `net/http` server behaviour the management API shows its clients
//! (Go 1.26.11), on hyper: handlers are synchronous like Go's and run on
//! tokio's blocking pool (they touch the store and other blocking code).
//!
//! - [`Request`]/[`ResponseWriter`]/[`Handler`]: Go's `*http.Request`,
//!   `http.ResponseWriter` and `http.Handler`, with Go's response rules
//!   (one `WriteHeader`, header snapshot, Content-Type sniffing,
//!   automatic Content-Length up to 2048 bytes and chunking above, HEAD,
//!   1xx/204/304, `MaxBytesReader` closing the connection).
//! - [`error`], [`not_found`], [`redirect`], [`cookie::set_cookie`]: Go's
//!   `http.Error`, `http.NotFound`, `http.Redirect`, `http.SetCookie`.
//! - [`mux::ServeMux`]: Go 1.22+ `http.ServeMux` for literal patterns
//!   (cleaned paths and trailing-slash redirects with 307, precedence).
//! - [`fs`]: `http.FileServer` (index.html, directory redirects and
//!   listings, preconditions, Range, multipart ranges, sniffing).
//! - [`server`]: `http.Server` on hyper (HTTP/1.1, and HTTP/2 by ALPN on
//!   TLS), Go's timeouts, header limit, `Shutdown` and `Close`.
//! - [`url`], [`mime`], [`sniff`], [`header`], [`cookie`]: the parts of
//!   `net/url`, `mime`, `textproto` and `net/http` they rest on.

pub mod cookie;
pub mod fs;
pub mod gzip;
pub mod header;
pub mod mime;
pub mod mux;
pub mod request;
pub mod response;
pub mod server;
pub mod sniff;
#[cfg(test)]
pub mod testclient;
pub mod url;

use std::sync::Arc;

pub use header::Header;
pub use request::{Body, Request, RequestContext, TlsState};
pub use response::ResponseWriter;

/// Go `http.Handler`.
pub trait Handler: Send + Sync + 'static {
    fn serve_http(&self, w: &mut ResponseWriter, r: &mut Request);
}

impl<F> Handler for F
where
    F: Fn(&mut ResponseWriter, &mut Request) + Send + Sync + 'static,
{
    fn serve_http(&self, w: &mut ResponseWriter, r: &mut Request) {
        self(w, r)
    }
}

/// A shared handler (Go's `http.Handler` interface value).
pub type BoxHandler = Arc<dyn Handler>;

/// Wraps a closure as a [`BoxHandler`] (Go `http.HandlerFunc`).
pub fn handler_func<F>(f: F) -> BoxHandler
where
    F: Fn(&mut ResponseWriter, &mut Request) + Send + Sync + 'static,
{
    Arc::new(f)
}

/// Go `http.StatusText`.
pub fn status_text(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Request Entity Too Large",
        414 => "Request URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Requested Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => "",
    }
}

/// Go `http.Error`.
pub fn error(w: &mut ResponseWriter, message: &str, code: u16) {
    let h = w.header();
    h.del("Content-Length");
    h.set("Content-Type", "text/plain; charset=utf-8");
    h.set("X-Content-Type-Options", "nosniff");
    w.write_header(code);
    w.write_str(&format!("{message}\n"));
}

/// Go `http.NotFound`.
pub fn not_found(w: &mut ResponseWriter, _r: &Request) {
    error(w, "404 page not found", 404);
}

/// Go `htmlReplacer`.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Go `hexEscapeNonASCII`.
fn hex_escape_non_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b >= 0x80 {
            out.push_str(&format!("%{b:02x}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

/// Go `http.Redirect`.
pub fn redirect(w: &mut ResponseWriter, r: &Request, target: &str, code: u16) {
    let mut target = target.to_string();
    if let Ok(u) = url::parse(&target) {
        if u.scheme.is_empty() && u.host.is_empty() {
            let mut oldpath = r.url.escaped_path();
            if oldpath.is_empty() {
                oldpath = "/".into();
            }
            if target.is_empty() || !target.starts_with('/') {
                let (olddir, _) = url::path_split(&oldpath);
                target = format!("{olddir}{target}");
            }
            let mut query = String::new();
            if let Some(i) = target.find('?') {
                query = target[i..].to_string();
                target.truncate(i);
            }
            let trailing = target.ends_with('/');
            target = url::path_clean(&target);
            if trailing && !target.ends_with('/') {
                target.push('/');
            }
            target.push_str(&query);
        }
    }
    let had_ct = w.header().has("Content-Type");
    w.header().set("Location", &hex_escape_non_ascii(&target));
    if !had_ct && (r.method == "GET" || r.method == "HEAD") {
        w.header().set("Content-Type", "text/html; charset=utf-8");
    }
    w.write_header(code);
    if !had_ct && r.method == "GET" {
        let body = format!("<a href=\"{}\">{}</a>.\n", html_escape(&target), status_text(code));
        w.write_str(&format!("{body}\n"));
    }
}

/// Go `net.SplitHostPort`.
pub fn split_host_port(hostport: &str) -> Result<(String, String), String> {
    let missing_port = || format!("address {hostport}: missing port in address");
    let too_many = || format!("address {hostport}: too many colons in address");
    let Some(i) = hostport.rfind(':') else { return Err(missing_port()) };
    let (host, j, k);
    if hostport.starts_with('[') {
        let Some(end) = hostport.find(']') else { return Err(format!("address {hostport}: missing ']' in address")) };
        if end + 1 == hostport.len() {
            return Err(missing_port());
        }
        if end + 1 != i {
            if hostport.as_bytes()[end + 1] == b':' {
                return Err(too_many());
            }
            return Err(missing_port());
        }
        host = &hostport[1..end];
        j = 1;
        k = end + 1;
    } else {
        host = &hostport[..i];
        if host.contains(':') {
            return Err(too_many());
        }
        j = 0;
        k = 0;
    }
    if hostport[j..].contains('[') {
        return Err(format!("address {hostport}: unexpected '[' in address"));
    }
    if hostport[k..].contains(']') {
        return Err(format!("address {hostport}: unexpected ']' in address"));
    }
    Ok((host.to_string(), hostport[i + 1..].to_string()))
}

/// Go `net.JoinHostPort`.
pub fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_host_port_matches_go() {
        assert_eq!(split_host_port("127.0.0.1:80").unwrap(), ("127.0.0.1".into(), "80".into()));
        assert_eq!(split_host_port("[::1]:80").unwrap(), ("::1".into(), "80".into()));
        assert_eq!(split_host_port(":80").unwrap(), ("".into(), "80".into()));
        assert!(split_host_port("::1").is_err());
        assert!(split_host_port("host").is_err());
        assert!(split_host_port("[::1]").is_err());
        assert_eq!(join_host_port("::1", "8080"), "[::1]:8080");
    }

    #[test]
    fn redirect_writes_go_body() {
        let r = Request::new("GET", "/debug/pprof", Vec::new());
        let mut w = ResponseWriter::new();
        redirect(&mut w, &r, "/debug/pprof/", 307);
        assert_eq!(w.code(), 307);
        assert_eq!(w.result_header().get("Location"), "/debug/pprof/");
        assert_eq!(w.body(), b"<a href=\"/debug/pprof/\">Temporary Redirect</a>.\n\n");
    }
}
