//! Port of internal/app/shared_proxy_http.go: the sites' HTTP port, Go's
//! `net/http` server with an `httputil.ReverseProxy` per request, on hyper.
//!
//! What follows Go: routing by the request's host (an absolute-form
//! target's host, else `Host`), `400 invalid request` for a bad host or
//! CONNECT, `421 unknown host`, HTTP/1.1 requests without (or with several)
//! `Host` rejected like Go's server; the rewrite (hop-by-hop headers and
//! the ones `Connection` names removed, client `Forwarded`/`X-Forwarded-*`/
//! `X-Real-IP` replaced by the proxy's, `Host` kept, no `Via`, no added
//! `User-Agent` or `Accept-Encoding`, `cleanQueryParams`); upgrades
//! (101) relayed both ways with the bytes buffered on either side; `502`
//! with an empty body and `http: proxy error: ...` on backend failures;
//! one backend connection kept per client connection (re-dialled when the
//! route changes) and counted per backend connection in the site stats;
//! timeouts: 15 s to receive a request head, 120 s idle between requests;
//! request heads up to 64 KiB (+4 KiB, Go's slack), else 431.
//!
//! Deviations (hyper): at most 100 header fields per request (431 beyond),
//! 1xx responses other than 101 are not forwarded, and the backend gets
//! the body without waiting for `100 Continue`.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Version};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use veer_gocompat::log;

use crate::gocontext::Ctx;
use crate::gosync::Mutex;
use crate::shared_proxy::{
    build_shared_proxy_forwarding_headers, dial_shared_proxy_backend, normalize_shared_proxy_client_ip, normalize_shared_proxy_host_header, SharedProxyEngine,
    SharedProxyRoute, SiteStats, SHARED_PROXY_INITIAL_READ_TIMEOUT, SHARED_PROXY_MAX_HEADER_BYTES,
};
use crate::userspace_accept::{accept_userspace_tcp, TcpBudgetPermit};
use crate::worker::gonet::set_go_tcp_accepted_options;
use crate::worker::tcp_relay::proxy_streams;

/// Go's `IdleTimeout` of the server and `IdleConnTimeout` of the backend
/// pool.
pub const SHARED_HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

type ProxyBody = BoxBody<Bytes, hyper::Error>;

fn empty_body() -> ProxyBody {
    Empty::<Bytes>::new().map_err(|never| match never {}).boxed()
}

fn full_body(text: impl Into<Bytes>) -> ProxyBody {
    Full::new(text.into()).map_err(|never| match never {}).boxed()
}

// ---- connection activity (Go's ReadHeaderTimeout and IdleTimeout) ----

#[derive(Debug)]
struct ActivityState {
    busy: u32,
    idle_since: Instant,
    /// When the first byte of the next request head arrived (the accept
    /// time for the first request).
    head_started: Option<Instant>,
}

/// What the server knows about a client connection's requests.
#[derive(Debug)]
struct ConnActivity(Mutex<ActivityState>);

impl ConnActivity {
    fn new() -> Arc<ConnActivity> {
        let now = Instant::now();
        Arc::new(ConnActivity(Mutex::new(ActivityState { busy: 0, idle_since: now, head_started: Some(now) })))
    }

    fn read_bytes(&self) {
        let mut state = self.0.lock();
        if state.busy == 0 && state.head_started.is_none() {
            state.head_started = Some(Instant::now());
        }
    }

    fn begin(self: &Arc<Self>) -> ActivityGuard {
        let mut state = self.0.lock();
        state.busy += 1;
        state.head_started = None;
        ActivityGuard(self.clone())
    }

    /// Ends when the connection should be closed: 15 s without a complete
    /// request head once one started, 120 s idle between requests.
    async fn watchdog(&self) {
        loop {
            let deadline = {
                let state = self.0.lock();
                if state.busy > 0 {
                    None
                } else if let Some(started) = state.head_started {
                    Some(started + SHARED_PROXY_INITIAL_READ_TIMEOUT)
                } else {
                    Some(state.idle_since + SHARED_HTTP_IDLE_TIMEOUT)
                }
            };
            match deadline {
                Some(deadline) if Instant::now() >= deadline => return,
                Some(deadline) => tokio::time::sleep_until(tokio::time::Instant::from_std(deadline).min(tokio::time::Instant::now() + Duration::from_secs(1))).await,
                None => tokio::time::sleep(Duration::from_secs(1)).await,
            }
        }
    }
}

/// A request in flight; dropped with its response body.
struct ActivityGuard(Arc<ConnActivity>);

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        let mut state = self.0 .0.lock();
        state.busy = state.busy.saturating_sub(1);
        state.idle_since = Instant::now();
    }
}

/// The response body with the request's activity guard.
struct TrackedBody {
    inner: ProxyBody,
    _guard: ActivityGuard,
}

impl Body for TrackedBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The client connection, noting when request bytes arrive.
struct ActivityStream {
    inner: TcpStream,
    activity: Arc<ConnActivity>,
}

impl AsyncRead for ActivityStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.activity.read_bytes();
        }
        result
    }
}

impl AsyncWrite for ActivityStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---- backend connections ----

/// Go `sharedHTTPStatsConn`: a backend connection counted in the site's
/// stats (bytes written count in, bytes read count out; the connection is
/// active until dropped).
struct StatsStream {
    inner: TcpStream,
    stats: Option<Arc<SiteStats>>,
}

impl StatsStream {
    fn new(inner: TcpStream, stats: Option<Arc<SiteStats>>) -> StatsStream {
        if let Some(ss) = &stats {
            ss.total_conns.fetch_add(1, Ordering::Relaxed);
            ss.active_conns.fetch_add(1, Ordering::Relaxed);
        }
        StatsStream { inner, stats }
    }
}

impl Drop for StatsStream {
    fn drop(&mut self) {
        if let Some(ss) = &self.stats {
            ss.active_conns.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl AsyncRead for StatsStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        if let Some(ss) = &self.stats {
            if n > 0 {
                ss.bytes_out.fetch_add(n as i64, Ordering::Relaxed);
            }
        }
        result
    }
}

impl AsyncWrite for StatsStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, data);
        if let (Poll::Ready(Ok(n)), Some(ss)) = (&result, &self.stats) {
            ss.bytes_in.fetch_add(*n as i64, Ordering::Relaxed);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

type Sender = hyper::client::conn::http1::SendRequest<ProxyBody>;

/// Go `sharedHTTPSession`: each frontend connection owns its backend pool
/// (one idle connection), including the transparent source address.
#[derive(Default)]
struct SharedHttpSession {
    inner: Mutex<SessionInner>,
    /// The client's place in the budget, until the connection has ended and
    /// the tunnel it may have become.
    _permit: Option<TcpBudgetPermit>,
}

#[derive(Default)]
struct SessionInner {
    route: Option<SharedProxyRoute>,
    idle: Option<(Sender, Instant)>,
}

impl SharedHttpSession {
    /// Go `closeIdle`.
    fn close_idle(&self) {
        self.inner.lock().idle = None;
    }

    /// The idle connection for `route` (a route change drops the pool).
    fn take_idle(&self, route: &SharedProxyRoute) -> Option<Sender> {
        let mut inner = self.inner.lock();
        if inner.route.as_ref() != Some(route) {
            inner.route = Some(route.clone());
            inner.idle = None;
        }
        match inner.idle.take() {
            Some((sender, since)) if since.elapsed() < SHARED_HTTP_IDLE_TIMEOUT && !sender.is_closed() => Some(sender),
            _ => None,
        }
    }

    fn put_idle(&self, route: &SharedProxyRoute, sender: Sender) {
        let mut inner = self.inner.lock();
        if inner.route.as_ref() == Some(route) && !sender.is_closed() {
            inner.idle = Some((sender, Instant::now()));
        }
    }
}

/// Go `route.httpDialContext(clientIP)`: a counted backend connection.
async fn dial_http_backend(route: &SharedProxyRoute, client_ip: &str) -> anyhow::Result<Sender> {
    let client = if route.transparent {
        match veer_sys::goip::parse_ip(client_ip).and_then(|ip| veer_sys::goip::to4(&ip)) {
            Some(ip4) => std::net::IpAddr::V4(ip4),
            None => return Err(anyhow::anyhow!("transparent HTTP requires an IPv4 client")),
        }
    } else {
        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    };
    let stream = dial_shared_proxy_backend(&Ctx::background(), route, &client, "").await?;
    let io = TokioIo::new(StatsStream::new(stream, route.stats.clone()));
    let (sender, conn) = hyper::client::conn::http1::Builder::new()
        .title_case_headers(true)
        .handshake::<_, ProxyBody>(io)
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    Ok(sender)
}

// ---- the request ----

/// Go `http.Error(w, msg, code)`.
fn http_error(code: StatusCode, msg: &str) -> Response<ProxyBody> {
    let mut res = Response::new(full_body(format!("{msg}\n")));
    *res.status_mut() = code;
    let headers = res.headers_mut();
    headers.insert("content-type", HeaderValue::from_static("text/plain; charset=utf-8"));
    headers.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    res
}

/// Go server's `badRequestError(msg)` (connection closed).
fn bad_request(msg: &str) -> Response<ProxyBody> {
    let mut res = Response::new(full_body(format!("400 Bad Request: {msg}")));
    *res.status_mut() = StatusCode::BAD_REQUEST;
    res.headers_mut().insert("content-type", HeaderValue::from_static("text/plain; charset=utf-8"));
    res.headers_mut().insert("connection", HeaderValue::from_static("close"));
    res
}

/// Go ReverseProxy's default error handler.
fn proxy_error(err: impl std::fmt::Display) -> Response<ProxyBody> {
    log::printf!("http: proxy error: {err}");
    let mut res = Response::new(empty_body());
    *res.status_mut() = StatusCode::BAD_GATEWAY;
    res
}

/// Go hop-by-hop headers (`httputil` `hopHeaders`).
const HOP_HEADERS: &[&str] = &["connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"];

/// Go `httpguts.HeaderValuesContainsToken(values, token)`.
fn header_values_contain_token(headers: &HeaderMap, name: &str, token: &str) -> bool {
    headers.get_all(name).iter().filter_map(|v| v.to_str().ok()).any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
}

/// Go `removeHopByHopHeaders`.
fn remove_hop_by_hop_headers(headers: &mut HeaderMap) {
    let named: Vec<String> = headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    for name in named {
        if let Ok(name) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(name);
        }
    }
    for name in HOP_HEADERS {
        headers.remove(*name);
    }
}

/// Go `upgradeType(h)`.
fn upgrade_type(headers: &HeaderMap) -> Option<String> {
    if !header_values_contain_token(headers, "connection", "upgrade") {
        return None;
    }
    headers.get("upgrade").map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
}

fn ishex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

/// Go `url.QueryUnescape`.
fn query_unescape(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if i + 2 >= b.len() || !ishex(b[i + 1]) || !ishex(b[i + 2]) {
                    return None;
                }
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Some(out)
}

/// Go `url.QueryEscape`.
fn query_escape(s: &[u8]) -> String {
    let mut out = String::with_capacity(s.len());
    for &c in s {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(c as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{c:02X}")),
        }
    }
    out
}

/// Go httputil `cleanQueryParams`: a query `url.ParseQuery` cannot read
/// (a `;` or a bad escape) is re-encoded without the parts it drops.
pub fn clean_query_params(s: &str) -> String {
    let reencode = |s: &str| -> String {
        let mut values: std::collections::BTreeMap<Vec<u8>, Vec<Vec<u8>>> = std::collections::BTreeMap::new();
        for key in s.split('&') {
            if key.contains(';') || key.is_empty() {
                continue;
            }
            let (k, v) = key.split_once('=').unwrap_or((key, ""));
            let (Some(k), Some(v)) = (query_unescape(k), query_unescape(v)) else { continue };
            values.entry(k).or_default().push(v);
        }
        let mut out = String::new();
        for (k, vs) in &values {
            let key = query_escape(k);
            for v in vs {
                if !out.is_empty() {
                    out.push('&');
                }
                out.push_str(&key);
                out.push('=');
                out.push_str(&query_escape(v));
            }
        }
        out
    };
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b';' => return reencode(s),
            b'%' => {
                if i + 2 >= b.len() || !ishex(b[i + 1]) || !ishex(b[i + 2]) {
                    return reencode(s);
                }
                i += 3;
            }
            _ => i += 1,
        }
    }
    s.to_string()
}

/// Go's `r.Host`, or the server's own rejection of the request.
fn request_host(req: &Request<Incoming>) -> Result<String, Response<ProxyBody>> {
    let hosts: Vec<&HeaderValue> = req.headers().get_all("host").iter().collect();
    if hosts.len() > 1 {
        return Err(bad_request("too many Host headers"));
    }
    if req.version() >= Version::HTTP_11 && hosts.is_empty() && req.method() != Method::CONNECT {
        return Err(bad_request("missing required Host header"));
    }
    if req.method() != Method::CONNECT {
        if let Some(authority) = req.uri().authority() {
            let text = authority.as_str();
            return Ok(text.rsplit_once('@').map(|(_, host)| host).unwrap_or(text).to_string());
        }
    }
    Ok(hosts.first().map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).unwrap_or_default())
}

/// Go `handleHTTPRequest`.
async fn handle_http_request(engine: &SharedProxyEngine, session: &Arc<SharedHttpSession>, peer: SocketAddr, mut req: Request<Incoming>) -> Response<ProxyBody> {
    let in_host = match request_host(&req) {
        Ok(host) => host,
        Err(res) => return res,
    };
    let host = match normalize_shared_proxy_host_header(&in_host) {
        Ok(host) if req.method() != Method::CONNECT => host,
        _ => return http_error(StatusCode::BAD_REQUEST, "invalid request"),
    };
    let host = host.strip_suffix('.').unwrap_or(&host).to_string();
    let Some(route) = engine.http_route(&host) else { return http_error(StatusCode::MISDIRECTED_REQUEST, "unknown host") };
    let client_ip = normalize_shared_proxy_client_ip(&veer_sys::goip::ip_string(&peer.ip()));

    // The outbound request (Go ReverseProxy.ServeHTTP and Rewrite).
    let req_up_type = upgrade_type(req.headers());
    if let Some(up) = &req_up_type {
        if !up.bytes().all(|c| (0x20..0x7f).contains(&c)) {
            return proxy_error(format!("client tried to switch to invalid protocol {}", veer_gocompat::fmt::quote(up)));
        }
    }
    let client_upgrade = req_up_type.as_ref().map(|_| hyper::upgrade::on(&mut req));
    let te_trailers = header_values_contain_token(req.headers(), "te", "trailers");
    let (parts, body) = req.into_parts();
    let mut headers = parts.headers;
    headers.remove("host");
    headers.remove("content-length");
    remove_hop_by_hop_headers(&mut headers);
    if te_trailers {
        headers.insert("te", HeaderValue::from_static("trailers"));
    }
    if let Some(up) = &req_up_type {
        headers.insert("connection", HeaderValue::from_static("Upgrade"));
        if let Ok(value) = HeaderValue::from_str(up) {
            headers.insert("upgrade", value);
        }
    }
    for name in ["forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip"] {
        headers.remove(name);
    }
    for line in build_shared_proxy_forwarding_headers(&client_ip) {
        if let Some((name, value)) = line.split_once(": ") {
            if let (Ok(name), Ok(value)) = (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(value)) {
                headers.insert(name, value);
            }
        }
    }
    if headers.get("user-agent").is_some_and(|v| v.is_empty()) {
        headers.remove("user-agent");
    }
    if let Ok(value) = HeaderValue::from_str(&in_host) {
        headers.insert("host", value);
    }
    let target = match parts.uri.path_and_query() {
        Some(pq) => {
            let path = if pq.path().is_empty() { "/" } else { pq.path() };
            match pq.query() {
                Some(query) => format!("{path}?{}", clean_query_params(query)),
                None => path.to_string(),
            }
        }
        None => "/".to_string(),
    };
    // A length for an empty body too, which hyper leaves out: some servers
    // answer 411 to such a request without one.
    if matches!(parts.method, Method::POST | Method::PUT | Method::PATCH) && body.is_end_stream() {
        headers.insert("content-length", HeaderValue::from_static("0"));
    }
    let mut out = Request::new(body.boxed());
    *out.method_mut() = parts.method;
    *out.uri_mut() = match target.parse() {
        Ok(uri) => uri,
        Err(err) => return proxy_error(err),
    };
    *out.headers_mut() = headers;

    // Round trip: an idle connection first; a request it could not send
    // goes out on a new one.
    let mut out = Some(out);
    let mut reused = session.take_idle(&route);
    let (sender, mut res) = loop {
        let was_reused = reused.is_some();
        let mut sender = match reused.take() {
            Some(mut sender) => match sender.ready().await {
                Ok(()) => sender,
                Err(_) => continue,
            },
            None => match dial_http_backend(&route, &client_ip).await {
                Ok(sender) => sender,
                Err(err) => return proxy_error(format!("{err:#}")),
            },
        };
        match sender.try_send_request(out.take().expect("request")).await {
            Ok(res) => break (sender, res),
            Err(mut err) => match err.take_message() {
                // Not written on a reused connection: retry on a new one
                // (Go's Transport retries requests it did not write).
                Some(request) if was_reused => {
                    out = Some(request);
                    continue;
                }
                _ => return proxy_error(err.error()),
            },
        }
    };

    if res.status() == StatusCode::SWITCHING_PROTOCOLS {
        let res_up_type = upgrade_type(res.headers()).unwrap_or_default();
        let req_up = req_up_type.unwrap_or_default();
        if !res_up_type.bytes().all(|c| (0x20..0x7f).contains(&c)) {
            return proxy_error(format!("backend tried to switch to invalid protocol {}", veer_gocompat::fmt::quote(&res_up_type)));
        }
        if !req_up.eq_ignore_ascii_case(&res_up_type) {
            return proxy_error(format!("backend tried to switch protocol {} when {} was requested", veer_gocompat::fmt::quote(&res_up_type), veer_gocompat::fmt::quote(&req_up)));
        }
        let backend_upgrade = hyper::upgrade::on(&mut res);
        if let Some(client_upgrade) = client_upgrade {
            let session = session.clone();
            tokio::spawn(async move {
                let _session = session;
                let (Ok(client), Ok(backend)) = tokio::join!(client_upgrade, backend_upgrade) else { return };
                let mut client = TokioIo::new(client);
                let mut backend = TokioIo::new(backend);
                proxy_streams(&mut client, &mut backend).await;
            });
        }
        let mut out_res = Response::new(empty_body());
        *out_res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        *out_res.headers_mut() = res.headers().clone();
        return out_res;
    }
    session.put_idle(&route, sender);
    let (mut parts, body) = res.into_parts();
    remove_hop_by_hop_headers(&mut parts.headers);
    Response::from_parts(parts, body.boxed())
}

impl SharedProxyEngine {
    /// Go `serveHTTP(ctx, ln, addr)`: an HTTP/1 server on the listener;
    /// closing the listener stops accepts, existing requests and upgrades
    /// drain.
    pub async fn serve_http(self: &Arc<Self>, ctx: &Ctx, ln: TcpListener) {
        loop {
            let Ok((conn, peer)) = accept_userspace_tcp(ctx, || ln.accept()).await else { return };
            let Some(permit) = TcpBudgetPermit::try_acquire() else { continue };
            set_go_tcp_accepted_options(&conn);
            tokio::spawn(serve_http_conn(self.clone(), conn, peer, permit));
        }
    }
}

/// One client connection of [`SharedProxyEngine::serve_http`].
async fn serve_http_conn(engine: Arc<SharedProxyEngine>, conn: TcpStream, peer: SocketAddr, permit: TcpBudgetPermit) {
    let activity = ConnActivity::new();
    let session = Arc::new(SharedHttpSession { _permit: Some(permit), ..Default::default() });
    let io = TokioIo::new(ActivityStream { inner: conn, activity: activity.clone() });
    let service = {
        let (engine, session, activity) = (engine.clone(), session.clone(), activity.clone());
        hyper::service::service_fn(move |req: Request<Incoming>| {
            let (engine, session, activity) = (engine.clone(), session.clone(), activity.clone());
            async move {
                let guard = activity.begin();
                let res = handle_http_request(&engine, &session, peer, req).await;
                Ok::<_, Infallible>(res.map(|inner| TrackedBody { inner, _guard: guard }))
            }
        })
    };
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder.title_case_headers(true).header_read_timeout(None).max_header_size(SHARED_PROXY_MAX_HEADER_BYTES + 4096);
    let connection = builder.serve_connection(io, service).with_upgrades();
    tokio::select! {
        _ = connection => {}
        _ = activity.watchdog() => {}
    }
    session.close_idle();
}

#[cfg(test)]
mod tests;
