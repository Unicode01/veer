//! Test clients for the server: raw HTTP/1.x exchanges over TCP or TLS
//! (blocking, with Go's response framing read back), and HTTP/2 over TLS
//! through hyper's client.

use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

/// A response as it came off the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawResponse {
    pub proto: String,
    pub status: u16,
    pub reason: String,
    /// Header lines in wire order, names as sent.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// "length", "chunked", "close" or "none".
    pub framing: String,
}

impl RawResponse {
    /// The first value of a header, compared case-insensitively.
    pub fn header(&self, name: &str) -> String {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).unwrap_or_default()
    }

    pub fn headers_named(&self, name: &str) -> Vec<String> {
        self.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).collect()
    }

    pub fn body_string(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn read_line(r: &mut impl BufRead) -> io::Result<String> {
    let mut line = Vec::new();
    r.read_until(b'\n', &mut line)?;
    if line.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
    }
    while matches!(line.last(), Some(b'\n') | Some(b'\r')) {
        line.pop();
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

/// Reads one response; `head` when it answers a HEAD request.
pub fn read_response(r: &mut impl BufRead, head: bool) -> io::Result<RawResponse> {
    let status_line = read_line(r)?;
    let mut parts = status_line.splitn(3, ' ');
    let proto = parts.next().unwrap_or("").to_string();
    let status = parts.next().unwrap_or("0").parse().unwrap_or(0);
    let reason = parts.next().unwrap_or("").to_string();
    let mut resp = RawResponse { proto, status, reason, ..Default::default() };
    loop {
        let line = read_line(r)?;
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            resp.headers.push((k.to_string(), v.trim().to_string()));
        }
    }
    if head || (100..200).contains(&resp.status) || resp.status == 204 || resp.status == 304 {
        resp.framing = "none".into();
        return Ok(resp);
    }
    if resp.header("Transfer-Encoding").eq_ignore_ascii_case("chunked") {
        resp.framing = "chunked".into();
        loop {
            let size_line = read_line(r)?;
            let size = usize::from_str_radix(size_line.split(';').next().unwrap_or("0").trim(), 16).unwrap_or(0);
            if size == 0 {
                loop {
                    if read_line(r)?.is_empty() {
                        break;
                    }
                }
                break;
            }
            let mut chunk = vec![0u8; size];
            r.read_exact(&mut chunk)?;
            resp.body.extend_from_slice(&chunk);
            read_line(r)?;
        }
    } else if let Ok(n) = resp.header("Content-Length").parse::<usize>() {
        resp.framing = "length".into();
        let mut body = vec![0u8; n];
        r.read_exact(&mut body)?;
        resp.body = body;
    } else {
        resp.framing = "close".into();
        r.read_to_end(&mut resp.body)?;
    }
    Ok(resp)
}

/// Sends `request` on a new TCP connection and reads one response.
pub fn raw_exchange(addr: SocketAddr, request: &[u8], head: bool) -> io::Result<RawResponse> {
    let stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut writer = stream.try_clone()?;
    writer.write_all(request)?;
    let mut reader = BufReader::new(stream);
    read_response(&mut reader, head)
}

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, _m: &[u8], _c: &CertificateDer<'_>, _d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(&self, _m: &[u8], _c: &CertificateDer<'_>, _d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

/// A client config that accepts any certificate (Go's InsecureSkipVerify)
/// and offers `alpn`.
pub fn insecure_client_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    insecure_client_config_with(rustls::crypto::ring::default_provider(), rustls::DEFAULT_VERSIONS, alpn)
}

/// [`insecure_client_config`] on `provider` with `versions`.
pub fn insecure_client_config_with(
    provider: rustls::crypto::CryptoProvider,
    versions: &[&'static rustls::SupportedProtocolVersion],
    alpn: &[&[u8]],
) -> Arc<rustls::ClientConfig> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

/// What a TLS exchange saw.
pub struct TlsExchange {
    pub response: RawResponse,
    pub alpn: Option<Vec<u8>>,
    pub peer_certificate: Vec<u8>,
}

/// Sends `request` over a new TLS connection (HTTP/1.1, ALPN `alpn`).
pub fn raw_tls_exchange(addr: SocketAddr, request: &[u8], head: bool, alpn: &[&[u8]]) -> io::Result<TlsExchange> {
    let tcp = TcpStream::connect(addr)?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    let name = ServerName::try_from("localhost").expect("name");
    let conn = rustls::ClientConnection::new(insecure_client_config(alpn), name).map_err(io::Error::other)?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(request)?;
    let alpn = tls.conn.alpn_protocol().map(|p| p.to_vec());
    let peer_certificate = tls.conn.peer_certificates().and_then(|c| c.first()).map(|c| c.to_vec()).unwrap_or_default();
    let mut reader = BufReader::new(tls);
    let response = read_response(&mut reader, head)?;
    Ok(TlsExchange { response, alpn, peer_certificate })
}

/// One HTTP/2 GET over TLS (ALPN h2): status, body and the protocol.
pub async fn h2_get(addr: SocketAddr, path: &str) -> io::Result<(u16, Vec<u8>, String)> {
    let (status, _, body, alpn) = h2_request(addr, "GET", path, &[]).await?;
    Ok((status, body, alpn))
}

/// One HTTP/2 request over TLS: status, headers, body and the protocol.
pub async fn h2_request(addr: SocketAddr, method: &str, path: &str, headers: &[(String, String)]) -> io::Result<(u16, Vec<(String, String)>, Vec<u8>, String)> {
    use http_body_util::BodyExt;
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let connector = tokio_rustls::TlsConnector::from(insecure_client_config(&[b"h2"]));
    let tls = connector.connect(ServerName::try_from("localhost").expect("name"), tcp).await?;
    let alpn = tls.get_ref().1.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned()).unwrap_or_default();
    let (mut sender, conn) = hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), hyper_util::rt::TokioIo::new(tls))
        .await
        .map_err(io::Error::other)?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = hyper::Request::builder().method(method).uri(format!("https://{addr}{path}"));
    for (k, v) in headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let req = builder.body(http_body_util::Empty::<bytes::Bytes>::new()).map_err(io::Error::other)?;
    let res = sender.send_request(req).await.map_err(io::Error::other)?;
    let status = res.status().as_u16();
    let headers = res.headers().iter().map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
    let body = res.into_body().collect().await.map_err(io::Error::other)?.to_bytes().to_vec();
    Ok((status, headers, body, alpn))
}
