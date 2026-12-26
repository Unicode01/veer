//! The HTTP client of the plugin network broker: Go's `http.Client` with a
//! transport that dials through the broker, HTTP/1.1, the request's timeout
//! over the whole exchange, and the broker's redirect policy (same origin
//! only, bounded count). A connection serves one request, unless the
//! request asks for it to be kept ([`super::pool`]).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;

use super::pool::PoolKey;
use super::proxy::PluginControlHTTPProxy;
use super::url::{parse_go_url, GoUrl};
use super::{
    bounded_plugin_control_http_headers, canonical_header_key, plugin_control_http_origin, plugin_control_http_remote_port, DefaultPluginControlNetworkBroker,
    PluginControlHTTPRequest, PluginControlHTTPResponse,
};
use crate::config::go_trim_space;

/// The TLS side of a request (Go's `tls.Config`).
pub struct PluginControlTlsConfig {
    config: Arc<rustls::ClientConfig>,
    server_name: String,
}

/// Go's certificate bundle files (crypto/x509 root_linux.go), the first one
/// that reads is used.
const GO_CERT_FILES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];
/// Go's certificate directories (crypto/x509 root_unix.go).
const GO_CERT_DIRECTORIES: &[&str] = &["/etc/ssl/certs", "/etc/pki/tls/certs"];

fn pem_certificates(data: &[u8]) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::CertificateDer::pem_slice_iter(data).filter_map(|cert| cert.ok()).collect()
}

/// Go `x509.SystemCertPool()` on Linux: `SSL_CERT_FILE` or the first bundle
/// that reads, then every file of `SSL_CERT_DIR` or the directories; loaded
/// once. Empty off Linux.
pub(crate) fn go_system_roots() -> &'static Vec<rustls::pki_types::CertificateDer<'static>> {
    static ROOTS: OnceLock<Vec<rustls::pki_types::CertificateDer<'static>>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut roots = Vec::new();
        if !cfg!(target_os = "linux") {
            return roots;
        }
        let files: Vec<String> = match std::env::var("SSL_CERT_FILE") {
            Ok(file) if !file.is_empty() => vec![file],
            _ => GO_CERT_FILES.iter().map(|file| file.to_string()).collect(),
        };
        for file in files {
            if let Ok(data) = std::fs::read(&file) {
                roots.extend(pem_certificates(&data));
                break;
            }
        }
        let dirs: Vec<String> = match std::env::var("SSL_CERT_DIR") {
            Ok(dirs) if !dirs.is_empty() => dirs.split(':').map(str::to_string).collect(),
            _ => GO_CERT_DIRECTORIES.iter().map(|dir| dir.to_string()).collect(),
        };
        for dir in dirs {
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            for entry in entries.flatten() {
                // Go skips symlinks into the same directory (the hashed names).
                if let Ok(target) = std::fs::read_link(entry.path()) {
                    if !target.to_string_lossy().contains('/') {
                        continue;
                    }
                }
                if let Ok(data) = std::fs::read(entry.path()) {
                    roots.extend(pem_certificates(&data));
                }
            }
        }
        roots
    })
}

/// Go `pluginControlHTTPClientTLSConfig`.
pub fn plugin_control_http_client_tls_config(req: &PluginControlHTTPRequest, parsed: &GoUrl) -> Result<PluginControlTlsConfig> {
    use rustls::pki_types::pem::PemObject;
    let mut server_name = go_trim_space(&req.server_name).to_string();
    if server_name.is_empty() {
        server_name = parsed.hostname();
    }
    if server_name.contains(['\0', '\r', '\n', ' ', '\t']) {
        return Err(anyhow!("HTTP TLS server_name is invalid"));
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(go_system_roots().iter().cloned());
    if !req.ca_pem.is_empty() {
        let extra = pem_certificates(&req.ca_pem);
        let (added, _) = roots.add_parsable_certificates(extra);
        if added == 0 {
            return Err(anyhow!("HTTP ca_pem contains no valid certificates"));
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|err| anyhow!("{err}"))?
        .with_root_certificates(roots);
    let config = if req.client_cert_pem.is_empty() {
        builder.with_no_client_auth()
    } else {
        let certs = pem_certificates(&req.client_cert_pem);
        if certs.is_empty() {
            return Err(anyhow!("HTTP client certificate: tls: failed to find any PEM data in certificate input"));
        }
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&req.client_key_pem)
            .map_err(|_| anyhow!("HTTP client certificate: tls: failed to find any PEM data in key input"))?;
        builder.with_client_auth_cert(certs, key).map_err(|err| anyhow!("HTTP client certificate: {err}"))?
    };
    Ok(PluginControlTlsConfig { config: Arc::new(config), server_name })
}

/// Go `urlErrorOp`: "Get", "Post", ...
fn url_error_op(method: &str) -> String {
    let mut chars = method.chars();
    match chars.next() {
        Some(first) => format!("{first}{}", chars.as_str().to_lowercase()),
        None => "Get".to_string(),
    }
}

/// One response of the exchange.
struct RawResponse {
    status_code: u16,
    status: String,
    headers: Vec<(String, Vec<String>)>,
    location: Option<String>,
    body: Vec<u8>,
}

/// Go's client-side timeout texts.
const TIMEOUT_AWAITING_HEADERS: &str = "context deadline exceeded (Client.Timeout exceeded while awaiting headers)";
const TIMEOUT_READING_BODY: &str = "context deadline exceeded (Client.Timeout or context cancellation while reading body)";

/// An open connection to the target (or to its proxy) and what drives it:
/// the runtime runs only while a request waits, so nothing happens on a
/// connection that is only kept.
pub struct Connection {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    runtime: tokio::runtime::Runtime,
    peer: IpAddr,
    opened: Instant,
}

impl Connection {
    /// Speaks to the target over `stream`, which goes to it or to `proxy`.
    fn open(
        stream: std::net::TcpStream,
        proxy: Option<&PluginControlHTTPProxy>,
        tls: Option<&PluginControlTlsConfig>,
        url: &GoUrl,
        deadline: Instant,
        handshake_timeout: Duration,
    ) -> Result<Connection> {
        let opened = Instant::now();
        let peer = stream.peer_addr()?.ip().to_canonical();
        stream.set_nonblocking(true)?;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let sender = runtime.block_on(async {
            let mut tcp = tokio::net::TcpStream::from_std(stream)?;
            let deadline = tokio::time::Instant::from_std(deadline);
            // A proxy either takes the request for the target itself, or opens
            // a connection on which the target is spoken to as without a proxy.
            if let Some(proxy) = proxy.filter(|proxy| !proxy.forwards(tls.is_some())) {
                match tokio::time::timeout_at(deadline, proxy.open(&mut tcp, &url.hostname(), plugin_control_http_remote_port(url))).await {
                    Err(_) => return Err(anyhow!("proxy {}: {TIMEOUT_AWAITING_HEADERS}", proxy.address())),
                    Ok(opened) => opened?,
                }
            }
            let Some(tls) = tls else {
                return start(TokioIo::new(tcp)).await;
            };
            let name = rustls::pki_types::ServerName::try_from(tls.server_name.clone()).map_err(|err| anyhow!("tls: {err}"))?;
            let connector = tokio_rustls::TlsConnector::from(tls.config.clone());
            let handshake = tokio::time::timeout(handshake_timeout, connector.connect(name, tcp));
            match tokio::time::timeout_at(deadline, handshake).await {
                Err(_) => Err(anyhow!("{TIMEOUT_AWAITING_HEADERS}")),
                Ok(Err(_)) => Err(anyhow!("net/http: TLS handshake timeout")),
                Ok(Ok(Err(err))) => Err(anyhow!("tls: {err}")),
                Ok(Ok(Ok(stream))) => start(TokioIo::new(stream)).await,
            }
        })?;
        Ok(Connection { sender, runtime, peer, opened })
    }

    /// The address the connection goes to: the target's, or the proxy's.
    pub fn peer(&self) -> IpAddr {
        self.peer
    }

    pub fn opened(&self) -> Instant {
        self.opened
    }

    /// Whether the other end has not closed it, as far as it has been heard.
    pub fn is_open(&mut self) -> bool {
        self.runtime.block_on(async {
            // A turn of the runtime reads what arrived since the last request.
            for _ in 0..3 {
                tokio::task::yield_now().await;
            }
        });
        self.sender.is_ready()
    }

    /// Sends `request` and waits for the head of its response.
    fn send(&mut self, request: hyper::Request<Full<Bytes>>, deadline: Instant) -> Result<hyper::Response<hyper::body::Incoming>> {
        let sender = &mut self.sender;
        self.runtime.block_on(async {
            match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), sender.send_request(request)).await {
                Err(_) => Err(anyhow!("{TIMEOUT_AWAITING_HEADERS}")),
                Ok(Err(err)) => Err(anyhow!("{err}")),
                Ok(Ok(response)) => Ok(response),
            }
        })
    }

    /// The response with its body, up to one byte more than
    /// `max_response_bytes`, and whether the connection can take another
    /// request.
    fn read(&mut self, response: hyper::Response<hyper::body::Incoming>, max_response_bytes: i64, deadline: Instant) -> Result<(RawResponse, bool)> {
        let (response, ended) = self.runtime.block_on(read_response(response, max_response_bytes, tokio::time::Instant::from_std(deadline)))?;
        Ok((response, ended && self.is_open()))
    }
}

async fn start<T>(io: TokioIo<T>) -> Result<hyper::client::conn::http1::SendRequest<Full<Bytes>>>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // Header names go out in Go's canonical case (Host, User-Agent,
    // X-Custom), not hyper's lowercase: some embedded servers match them
    // case-sensitively.
    let (sender, conn) = hyper::client::conn::http1::Builder::new().title_case_headers(true).handshake::<_, Full<Bytes>>(io).await.map_err(|err| anyhow!("{err}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

/// `forwarded`: the HTTP proxy that gets the request instead of the target,
/// with the whole URL in the request line. `keep`: the connection may stay
/// open after the response.
fn build_request(
    url: &GoUrl,
    method: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    forwarded: Option<&PluginControlHTTPProxy>,
    keep: bool,
) -> Result<hyper::Request<Full<Bytes>>> {
    let uri = match forwarded {
        Some(_) => format!("{}://{}{}", url.scheme, url.host, url.request_uri()),
        None => url.request_uri(),
    };
    let mut builder = hyper::Request::builder().method(method).uri(uri).header("Host", url.host.as_str());
    if let Some(value) = forwarded.and_then(PluginControlHTTPProxy::authorization) {
        builder = builder.header("Proxy-Authorization", value);
    }
    let mut has_user_agent = false;
    for (name, value) in headers {
        has_user_agent |= name.eq_ignore_ascii_case("User-Agent");
        builder = builder.header(name.as_str(), value.as_str());
    }
    if !has_user_agent {
        builder = builder.header("User-Agent", "Go-http-client/1.1");
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        builder = builder.header("Content-Length", body.len().to_string());
    }
    if !keep {
        builder = builder.header("Connection", "close");
    }
    builder.body(Full::new(Bytes::copy_from_slice(body))).map_err(|err| anyhow!("{err}"))
}

/// The response with its body, up to one byte more than
/// `max_response_bytes`, and whether the body came to its end.
async fn read_response(response: hyper::Response<hyper::body::Incoming>, max_response_bytes: i64, deadline: tokio::time::Instant) -> Result<(RawResponse, bool)> {
    let status_code = response.status().as_u16();
    let reason = response
        .extensions()
        .get::<hyper::ext::ReasonPhrase>()
        .map(|reason| String::from_utf8_lossy(reason.as_bytes()).into_owned())
        .unwrap_or_else(|| response.status().canonical_reason().unwrap_or("").to_string());
    let status = if reason.is_empty() { status_code.to_string() } else { format!("{status_code} {reason}") };
    let mut headers: Vec<(String, Vec<String>)> = Vec::new();
    for name in response.headers().keys() {
        let key = canonical_header_key(name.as_str());
        // Go moves Transfer-Encoding out of the header map.
        if key == "Transfer-Encoding" {
            continue;
        }
        let values = response.headers().get_all(name).iter().map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned()).collect();
        headers.push((key, values));
    }
    let location = response.headers().get("location").map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned());
    let limit = max_response_bytes as usize + 1;
    let mut body = response.into_body();
    let mut out = Vec::new();
    let mut ended = false;
    let reading = async {
        while out.len() < limit {
            match body.frame().await {
                None => {
                    ended = true;
                    break;
                }
                Some(Err(err)) => return Err(anyhow!("{err}")),
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        let take = data.len().min(limit - out.len());
                        out.extend_from_slice(&data[..take]);
                    }
                }
            }
        }
        Ok(())
    };
    match tokio::time::timeout_at(deadline, reading).await {
        Err(_) => return Err(anyhow!("{TIMEOUT_READING_BODY}")),
        Ok(Err(err)) => return Err(err),
        Ok(Ok(())) => {}
    }
    Ok((RawResponse { status_code, status, headers, location, body: out }, ended))
}

/// Go's `client.Do` with the broker's redirect policy, then the body and
/// header bounds of `HTTPRequest`.
pub fn run_http_request(broker: &DefaultPluginControlNetworkBroker, req: &PluginControlHTTPRequest, parsed: GoUrl) -> Result<PluginControlHTTPResponse> {
    let deadline = Instant::now() + req.timeout;
    let handshake_timeout = req.timeout.min(Duration::from_secs(10));
    // Redirects stay within the origin, so one key and one TLS
    // configuration serve them all.
    let key = PoolKey::of(req, &parsed);
    let policy = if req.proxy.is_some() { &req.proxy_policy } else { &req.endpoint_policy };
    let mut tls: Option<PluginControlTlsConfig> = None;
    let origin = plugin_control_http_origin(&parsed);
    let first_op = url_error_op(&req.method);
    let mut url = parsed;
    let mut method = req.method.clone();
    let mut body = req.body.clone();
    let mut requests = 0i64;
    let mut dns_failures: Vec<String> = Vec::new();
    let mut reused = false;
    loop {
        let url_text = url.to_go_string();
        let wrap = |err: anyhow::Error| anyhow!("{first_op} {}: {err:#}", veer_gocompat::fmt::quote(&url_text));
        if Instant::now() >= deadline {
            return Err(wrap(anyhow!("{TIMEOUT_AWAITING_HEADERS}")));
        }
        let https = url.scheme == "https";
        let forwarded = req.proxy.as_ref().filter(|proxy| proxy.forwards(https));
        let request = || build_request(&url, &method, &req.headers, &body, forwarded, key.is_some());
        let mut answered = None;
        if let Some(mut connection) = key.as_ref().and_then(|key| broker.pool.take(key, |peer| policy.allows_ip(Some(peer)))) {
            match connection.send(request().map_err(wrap)?, deadline) {
                Ok(response) => {
                    reused = true;
                    answered = Some((connection, response));
                }
                Err(err) if Instant::now() >= deadline => return Err(wrap(err)),
                // The server closed it at the same moment: the request has
                // no effect on it (GET or HEAD) and is sent on a new one.
                Err(_) => {}
            }
        }
        let (mut connection, response) = match answered {
            Some(answered) => answered,
            None => {
                // Made for every new connection's request, so that wrong TLS
                // material is refused whatever the scheme.
                if tls.is_none() {
                    tls = Some(plugin_control_http_client_tls_config(req, &url)?);
                }
                let tls = tls.as_ref().filter(|_| https);
                let (stream, failures) =
                    broker.http_dial(req, &url.hostname(), plugin_control_http_remote_port(&url), deadline).map_err(|err| wrap(anyhow!("dial: {err:#}")))?;
                for failure in failures {
                    if !dns_failures.contains(&failure) {
                        dns_failures.push(failure);
                    }
                }
                let mut connection = Connection::open(stream, req.proxy.as_ref(), tls, &url, deadline, handshake_timeout).map_err(wrap)?;
                let response = connection.send(request().map_err(wrap)?, deadline).map_err(wrap)?;
                (connection, response)
            }
        };
        let (response, open) = connection.read(response, req.max_response_bytes, deadline).map_err(wrap)?;
        if let Some(key) = key.as_ref().filter(|_| open) {
            broker.pool.put(key.clone(), connection);
        }
        requests += 1;
        let redirect = matches!(response.status_code, 301 | 302 | 303 | 307 | 308);
        if let (true, Some(location)) = (redirect, response.location.clone()) {
            let next = parse_go_url(&location)
                .map(|reference| url.resolve_reference(&reference))
                .map_err(|err| wrap(anyhow!("failed to parse Location header {}: {err:#}", veer_gocompat::fmt::quote(&location))))?;
            if !req.follow_redirects {
                return finish(req, response, &url, dns_failures, reused);
            }
            let redirect_err = |err: anyhow::Error| anyhow!("{first_op} {}: {err:#}", veer_gocompat::fmt::quote(&location));
            if requests > req.max_redirects {
                return Err(redirect_err(anyhow!("HTTP redirect limit {} exceeded", req.max_redirects)));
            }
            if next.scheme != "http" && next.scheme != "https" {
                return Err(redirect_err(anyhow!("HTTP redirect uses unsupported scheme {}", veer_gocompat::fmt::quote(&next.scheme))));
            }
            if plugin_control_http_origin(&next) != origin {
                return Err(redirect_err(anyhow!("cross-origin HTTP redirects are not allowed")));
            }
            if matches!(response.status_code, 301 | 302 | 303) {
                if method != "GET" && method != "HEAD" {
                    method = "GET".to_string();
                }
                body.clear();
            }
            url = next;
            continue;
        }
        return finish(req, response, &url, dns_failures, reused);
    }
}

fn finish(req: &PluginControlHTTPRequest, response: RawResponse, url: &GoUrl, resolver_failures: Vec<String>, reused: bool) -> Result<PluginControlHTTPResponse> {
    if response.body.len() as i64 > req.max_response_bytes {
        return Err(anyhow!("HTTP response body exceeds {} bytes", req.max_response_bytes));
    }
    let headers = bounded_plugin_control_http_headers(&response.headers)?;
    Ok(PluginControlHTTPResponse {
        status_code: response.status_code as i64,
        status: response.status,
        headers: headers.into(),
        body: response.body,
        final_url: url.to_go_string(),
        resolver_failures,
        connection_reused: req.reuse_connection.then_some(reused),
    })
}
