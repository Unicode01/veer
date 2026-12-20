//! The HTTP client of the plugin network broker: Go's `http.Client` with a
//! transport that dials through the broker, keep-alives off, HTTP/1.1, the
//! request's timeout over the whole exchange, and the broker's redirect
//! policy (same origin only, bounded count).

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;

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

#[allow(clippy::too_many_arguments)]
async fn send_one(
    stream: std::net::TcpStream,
    proxy: Option<&PluginControlHTTPProxy>,
    tls: &PluginControlTlsConfig,
    https: bool,
    url: &GoUrl,
    method: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    max_response_bytes: i64,
    deadline: Instant,
    handshake_timeout: Duration,
) -> Result<RawResponse> {
    stream.set_nonblocking(true)?;
    let mut tcp = tokio::net::TcpStream::from_std(stream)?;
    let deadline = tokio::time::Instant::from_std(deadline);
    // A proxy either takes the request for the target itself, or opens a
    // connection on which the target is spoken to as without a proxy.
    let forwarded = proxy.filter(|proxy| proxy.forwards(https));
    if let Some(proxy) = proxy.filter(|proxy| !proxy.forwards(https)) {
        match tokio::time::timeout_at(deadline, proxy.open(&mut tcp, &url.hostname(), plugin_control_http_remote_port(url))).await {
            Err(_) => return Err(anyhow!("proxy {}: {TIMEOUT_AWAITING_HEADERS}", proxy.address())),
            Ok(opened) => opened?,
        }
    }
    let request = build_request(url, method, headers, body, forwarded)?;
    if https {
        let name = rustls::pki_types::ServerName::try_from(tls.server_name.clone()).map_err(|err| anyhow!("tls: {err}"))?;
        let connector = tokio_rustls::TlsConnector::from(tls.config.clone());
        let handshake = tokio::time::timeout(handshake_timeout, connector.connect(name, tcp));
        let stream = match tokio::time::timeout_at(deadline, handshake).await {
            Err(_) => return Err(anyhow!("{TIMEOUT_AWAITING_HEADERS}")),
            Ok(Err(_)) => return Err(anyhow!("net/http: TLS handshake timeout")),
            Ok(Ok(Err(err))) => return Err(anyhow!("tls: {err}")),
            Ok(Ok(Ok(stream))) => stream,
        };
        exchange(TokioIo::new(stream), request, max_response_bytes, deadline).await
    } else {
        exchange(TokioIo::new(tcp), request, max_response_bytes, deadline).await
    }
}

/// `forwarded`: the HTTP proxy that gets the request instead of the target,
/// with the whole URL in the request line.
fn build_request(url: &GoUrl, method: &str, headers: &BTreeMap<String, String>, body: &[u8], forwarded: Option<&PluginControlHTTPProxy>) -> Result<hyper::Request<Full<Bytes>>> {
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
    builder = builder.header("Connection", "close");
    builder.body(Full::new(Bytes::copy_from_slice(body))).map_err(|err| anyhow!("{err}"))
}

async fn exchange<T>(io: TokioIo<T>, request: hyper::Request<Full<Bytes>>, max_response_bytes: i64, deadline: tokio::time::Instant) -> Result<RawResponse>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let headers_phase = async {
        // Header names go out in Go's canonical case (Host, User-Agent,
        // X-Custom), not hyper's lowercase: some embedded servers match
        // them case-sensitively.
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new().title_case_headers(true).handshake::<_, Full<Bytes>>(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender.send_request(request).await
    };
    let response = match tokio::time::timeout_at(deadline, headers_phase).await {
        Err(_) => return Err(anyhow!("{TIMEOUT_AWAITING_HEADERS}")),
        Ok(Err(err)) => return Err(anyhow!("{err}")),
        Ok(Ok(response)) => response,
    };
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
    let reading = async {
        while out.len() < limit {
            match body.frame().await {
                None => break,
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
    Ok(RawResponse { status_code, status, headers, location, body: out })
}

/// Go's `client.Do` with the broker's redirect policy, then the body and
/// header bounds of `HTTPRequest`.
pub fn run_http_request(
    broker: &DefaultPluginControlNetworkBroker,
    req: &PluginControlHTTPRequest,
    parsed: GoUrl,
    tls: PluginControlTlsConfig,
) -> Result<PluginControlHTTPResponse> {
    let deadline = Instant::now() + req.timeout;
    let handshake_timeout = req.timeout.min(Duration::from_secs(10));
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let origin = plugin_control_http_origin(&parsed);
    let first_op = url_error_op(&req.method);
    let mut url = parsed;
    let mut method = req.method.clone();
    let mut body = req.body.clone();
    let mut requests = 0i64;
    let mut dns_failures: Vec<String> = Vec::new();
    loop {
        let url_text = url.to_go_string();
        let wrap = |err: anyhow::Error| anyhow!("{first_op} {}: {err:#}", veer_gocompat::fmt::quote(&url_text));
        if Instant::now() >= deadline {
            return Err(wrap(anyhow!("{TIMEOUT_AWAITING_HEADERS}")));
        }
        let (stream, failures) = broker.http_dial(req, &url.hostname(), plugin_control_http_remote_port(&url), deadline).map_err(|err| wrap(anyhow!("dial: {err:#}")))?;
        for failure in failures {
            if !dns_failures.contains(&failure) {
                dns_failures.push(failure);
            }
        }
        let https = url.scheme == "https";
        let response = runtime
            .block_on(send_one(stream, req.proxy.as_ref(), &tls, https, &url, &method, &req.headers, &body, req.max_response_bytes, deadline, handshake_timeout))
            .map_err(wrap)?;
        requests += 1;
        let redirect = matches!(response.status_code, 301 | 302 | 303 | 307 | 308);
        if let (true, Some(location)) = (redirect, response.location.clone()) {
            let next = parse_go_url(&location)
                .map(|reference| url.resolve_reference(&reference))
                .map_err(|err| wrap(anyhow!("failed to parse Location header {}: {err:#}", veer_gocompat::fmt::quote(&location))))?;
            if !req.follow_redirects {
                return finish(req, response, &url, dns_failures);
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
        return finish(req, response, &url, dns_failures);
    }
}

fn finish(req: &PluginControlHTTPRequest, response: RawResponse, url: &GoUrl, resolver_failures: Vec<String>) -> Result<PluginControlHTTPResponse> {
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
    })
}
