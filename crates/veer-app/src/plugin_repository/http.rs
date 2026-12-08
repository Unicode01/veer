//! Go `newPluginRepositoryHTTPClient` with go-tuf's `DefaultFetcher`: a
//! blocking HTTPS GET on hyper and rustls (the stack of the plugin HTTP
//! client) on a current-thread runtime owned by the download.
//!
//! Go's limits: TLS 1.2+, the whole exchange within the client timeout (30
//! s), at most two redirects (the third is "repository redirect limit
//! exceeded") and none to another scheme or host ("repository redirect
//! changed origin"), a non-200 status as go-tuf's `ErrDownloadHTTP`, a body
//! (or Content-Length) above the limit as `ErrDownloadLengthMismatch`, Go's
//! transparent gzip. Transport errors read `Get "<url>": <cause>` like Go's
//! `*url.Error`; the causes follow Go's texts for the common cases
//! (connection refused, timeouts, unknown certificate authority).

use std::io::Read;
use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;

use crate::plugin_control_client::url::{parse_go_url, GoUrl};
use crate::plugin_repository_tuf::{Fetcher, TufError};
use crate::plugin_repository_types::PLUGIN_REPOSITORY_HTTP_TIMEOUT_SECONDS;

/// Go's `*http.Client` of the repository code.
#[derive(Debug, Clone, Default)]
pub struct PluginRepositoryHttpClient {
    /// Trust anchors besides Go's system roots (tests: a local server's CA).
    pub extra_roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    /// Go `Client.Timeout`; `None` is the repository's 30 s.
    pub timeout: Option<Duration>,
}

const TIMEOUT_AWAITING_HEADERS: &str = "context deadline exceeded (Client.Timeout exceeded while awaiting headers)";
const TIMEOUT_READING_BODY: &str = "context deadline exceeded (Client.Timeout or context cancellation while reading body)";

impl Fetcher for PluginRepositoryHttpClient {
    /// Go `(*DefaultFetcher).DownloadFile` (one attempt).
    fn download_file(&self, url: &str, max_length: i64) -> Result<Vec<u8>> {
        let timeout = self.timeout.unwrap_or(Duration::from_secs(PLUGIN_REPOSITORY_HTTP_TIMEOUT_SECONDS));
        let deadline = Instant::now() + timeout;
        let original = parse_go_url(url).map_err(|err| anyhow!("{err:#}"))?;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let tls = self.tls_config()?;
        let mut current = original.clone();
        let mut via: Vec<GoUrl> = Vec::new();
        loop {
            let response = send(&runtime, &tls, &current, deadline).map_err(|err| anyhow!("Get \"{}\": {err:#}", current.to_go_string()))?;
            via.push(current.clone());
            let status = response.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if let Some(location) = response.headers().get("location").and_then(|value| value.to_str().ok()) {
                    let next = parse_go_url(location).map(|reference| current.resolve_reference(&reference)).map_err(|err| anyhow!("{err:#}"))?;
                    // Go `CheckRedirect` of newPluginRepositoryHTTPClient.
                    if via.len() >= 3 {
                        return Err(anyhow!("Get \"{}\": repository redirect limit exceeded", next.to_go_string()));
                    }
                    if next.scheme != via[0].scheme || !veer_gocompat::strings::equal_fold(&next.host, &via[0].host) {
                        return Err(anyhow!("Get \"{}\": repository redirect changed origin", next.to_go_string()));
                    }
                    current = next;
                    continue;
                }
            }
            if status != 200 {
                return Err(TufError::DownloadHttp { status_code: status, url: url.to_string() }.into());
            }
            let gzip = response.headers().get("content-encoding").is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
            if !gzip {
                if let Some(header) = response.headers().get("content-length") {
                    let text = String::from_utf8_lossy(header.as_bytes()).into_owned();
                    let length: i64 = text.parse().map_err(|_| anyhow!("strconv.ParseInt: parsing {}: invalid syntax", veer_gocompat::fmt::quote(&text)))?;
                    if length > max_length {
                        return Err(length_mismatch(url, length, max_length));
                    }
                }
            }
            let body = Body { runtime, body: response.into_body(), pending: Bytes::new(), deadline };
            let mut reader: Box<dyn Read> = if gzip { Box::new(flate2::read::GzDecoder::new(body)) } else { Box::new(body) };
            let mut data = Vec::new();
            let limit = u64::try_from(max_length).unwrap_or(0).saturating_add(1);
            (&mut reader).take(limit).read_to_end(&mut data).map_err(|err| anyhow!("{err}"))?;
            if data.len() as i64 > max_length {
                return Err(length_mismatch(url, data.len() as i64, max_length));
            }
            return Ok(data);
        }
    }
}

fn length_mismatch(url: &str, length: i64, max_length: i64) -> anyhow::Error {
    TufError::DownloadLengthMismatch(format!("download failed for {url}, length {length} is larger than expected {max_length}")).into()
}

impl PluginRepositoryHttpClient {
    fn tls_config(&self) -> Result<Arc<rustls::ClientConfig>> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(crate::plugin_control_client::http::go_system_roots().iter().cloned());
        roots.add_parsable_certificates(self.extra_roots.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|err| anyhow!("{err}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Arc::new(config))
    }
}

/// The response body as a blocking reader, bounded by the deadline.
struct Body {
    runtime: tokio::runtime::Runtime,
    body: hyper::body::Incoming,
    pending: Bytes,
    deadline: Instant,
}

impl Read for Body {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.pending.is_empty() {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, TIMEOUT_READING_BODY));
            }
            let body = &mut self.body;
            match self.runtime.block_on(async { tokio::time::timeout(remaining, body.frame()).await }) {
                Err(_) => return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, TIMEOUT_READING_BODY)),
                Ok(None) => return Ok(0),
                Ok(Some(Err(err))) => return Err(std::io::Error::other(hyper_error_text(&err))),
                Ok(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        self.pending = data;
                    }
                }
            }
        }
        let n = buf.len().min(self.pending.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        let _ = self.pending.split_to(n);
        Ok(n)
    }
}

/// Go's text of a failed HTTP exchange.
fn hyper_error_text(err: &hyper::Error) -> String {
    if err.is_incomplete_message() || err.is_closed() {
        return "unexpected EOF".to_string();
    }
    err.to_string()
}

/// Go's dial: every resolved address in turn, within the deadline.
fn connect(url: &GoUrl, deadline: Instant) -> Result<std::net::TcpStream> {
    let host = url.hostname();
    let port: u16 = if url.port().is_empty() {
        if url.scheme == "https" { 443 } else { 80 }
    } else {
        url.port().parse().map_err(|_| anyhow!("dial tcp: address {}: invalid port", url.host))?
    };
    let addrs: Vec<std::net::SocketAddr> = (host.as_str(), port).to_socket_addrs().map_err(|_| anyhow!("dial tcp: lookup {host}: no such host"))?.collect();
    let mut last = anyhow!("dial tcp: lookup {host}: no such host");
    for addr in addrs {
        let timeout = deadline.saturating_duration_since(Instant::now());
        if timeout.is_zero() {
            return Err(anyhow!("{TIMEOUT_AWAITING_HEADERS}"));
        }
        match std::net::TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => last = anyhow!("{TIMEOUT_AWAITING_HEADERS}"),
            Err(err) => last = anyhow!("dial tcp {addr}: connect: {}", veer_gocompat::os::io_text(&err)),
        }
    }
    Err(last)
}

/// Go's text of a TLS handshake failure.
fn tls_error_text(err: &std::io::Error) -> String {
    if let Some(tls) = err.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
        return match tls {
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer) => {
                "tls: failed to verify certificate: x509: certificate signed by unknown authority".to_string()
            }
            rustls::Error::InvalidCertificate(rustls::CertificateError::Expired | rustls::CertificateError::NotValidYet) => {
                "tls: failed to verify certificate: x509: certificate has expired or is not yet valid".to_string()
            }
            rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName) => "tls: failed to verify certificate: x509: certificate is not valid for this host".to_string(),
            other => format!("tls: {other}"),
        };
    }
    if err.kind() == std::io::ErrorKind::UnexpectedEof {
        return "EOF".to_string();
    }
    veer_gocompat::os::io_text(err)
}

/// One request: the response headers, or why it failed (Go's cause text).
fn send(runtime: &tokio::runtime::Runtime, tls: &Arc<rustls::ClientConfig>, url: &GoUrl, deadline: Instant) -> Result<hyper::Response<hyper::body::Incoming>> {
    if url.scheme != "https" {
        return Err(anyhow!("unsupported protocol scheme {}", veer_gocompat::fmt::quote(&url.scheme)));
    }
    let stream = connect(url, deadline)?;
    stream.set_nonblocking(true)?;
    let host = url.hostname();
    let request = hyper::Request::builder()
        .method("GET")
        .uri(url.request_uri())
        .header("Host", url.host.as_str())
        .header("User-Agent", "Go-http-client/1.1")
        .header("Accept-Encoding", "gzip")
        .body(Empty::<Bytes>::new())
        .map_err(|err| anyhow!("{err}"))?;
    let tls = tls.clone();
    runtime.block_on(async move {
        let deadline = tokio::time::Instant::from_std(deadline);
        let exchange = async {
            let tcp = tokio::net::TcpStream::from_std(stream)?;
            let name = rustls::pki_types::ServerName::try_from(host).map_err(|err| anyhow!("tls: {err}"))?;
            let tls_stream = match tokio::time::timeout(Duration::from_secs(10), tokio_rustls::TlsConnector::from(tls).connect(name, tcp)).await {
                Err(_) => return Err(anyhow!("net/http: TLS handshake timeout")),
                Ok(Err(err)) => return Err(anyhow!("{}", tls_error_text(&err))),
                Ok(Ok(stream)) => stream,
            };
            let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(tls_stream)).await.map_err(|err| anyhow!("{}", hyper_error_text(&err)))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender.send_request(request).await.map_err(|err| anyhow!("{}", hyper_error_text(&err)))
        };
        match tokio::time::timeout_at(deadline, exchange).await {
            Err(_) => Err(anyhow!("{TIMEOUT_AWAITING_HEADERS}")),
            Ok(result) => result,
        }
    })
}
