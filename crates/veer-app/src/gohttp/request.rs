//! Go `*http.Request` as handlers see it: method, URL, headers, `Host`,
//! `RemoteAddr`, the local address (`http.LocalAddrContextKey`), `TLS`,
//! the body (an `io.Reader`, with `http.MaxBytesReader`) and the request
//! context (cancellation and values, Go `context.WithValue`).

use std::any::Any;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::cookie::{read_cookies, Cookie};
use super::header::Header;
use super::url::{self, Url};

/// Go `*tls.ConnectionState` (what handlers look at: that it is set).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsState {
    pub negotiated_protocol: String,
    pub server_name: String,
}

/// State a request shares with its response: Go's `response.requestTooLarge`
/// path from the body reader back to the writer.
#[derive(Default)]
pub struct ConnShared {
    pub(crate) body_limit_hit: AtomicBool,
    /// The handler moves a large body ([`ConnShared::allow_slow`]).
    pub(crate) slow: AtomicBool,
    /// Tells the connection's timers (server.rs).
    pub(crate) on_slow: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for ConnShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnShared").field("body_limit_hit", &self.body_limit_hit).field("slow", &self.slow).finish()
    }
}

impl ConnShared {
    /// The read and write timeouts bound each wait for the client from here
    /// on, not the whole request.
    pub(crate) fn allow_slow(&self) {
        self.slow.store(true, Ordering::SeqCst);
        if let Some(hook) = self.on_slow.get() {
            hook();
        }
    }
}

#[derive(Default)]
struct Signal {
    done: Mutex<bool>,
    cv: Condvar,
}

/// Go's request `context.Context`: done when the client went away or the
/// handler returned (the server cancels it), plus values set with
/// `context.WithValue` by middlewares.
#[derive(Clone, Default)]
pub struct RequestContext {
    signal: Arc<Signal>,
    values: Vec<Arc<dyn Any + Send + Sync>>,
}

impl RequestContext {
    /// Go `ctx.Value(key)`, keyed by the value's type.
    pub fn value<T: Any + Send + Sync>(&self) -> Option<Arc<T>> {
        self.values.iter().rev().find_map(|v| Arc::clone(v).downcast::<T>().ok())
    }

    /// Go `context.WithValue`.
    pub fn with_value<T: Any + Send + Sync>(&self, value: Arc<T>) -> RequestContext {
        let mut values = self.values.clone();
        values.push(value);
        RequestContext { signal: Arc::clone(&self.signal), values }
    }

    /// Whether `ctx.Done()` is closed.
    pub fn is_done(&self) -> bool {
        *self.signal.done.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Cancels the context (the server, when the request ends).
    pub fn cancel(&self) {
        *self.signal.done.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.signal.cv.notify_all();
    }

    /// Waits up to `timeout` for the context to be done; true when it is.
    pub fn wait_done(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut done = self.signal.done.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            done = self.signal.cv.wait_timeout(done, deadline - now).unwrap_or_else(|e| e.into_inner()).0;
        }
        true
    }
}

/// A body streamed from hyper, read from a blocking thread.
pub(crate) struct StreamSource {
    pub(crate) incoming: Option<hyper::body::Incoming>,
    pub(crate) buf: bytes::Bytes,
    pub(crate) handle: tokio::runtime::Handle,
    /// Go's ReadTimeout deadline for the whole request.
    pub(crate) deadline: Option<tokio::time::Instant>,
    /// After [`Body::allow_slow`]: how long one read may wait instead.
    pub(crate) idle_timeout: Option<Duration>,
    pub(crate) slow: bool,
    /// What the reading ahead ended with, after `buf`.
    pub(crate) failed: Option<(io::ErrorKind, String)>,
}

pub(crate) enum BodySource {
    Empty,
    Memory { data: Vec<u8>, pos: usize },
    Stream(StreamSource),
}

struct MaxBytes {
    n: i64,
    limit: i64,
    hit: bool,
}

/// Go's `Request.Body`: never nil (`http.NoBody` without one).
pub struct Body {
    pub(crate) src: BodySource,
    limits: Vec<MaxBytes>,
    pub(crate) shared: Arc<ConnShared>,
    pub(crate) saw_eof: bool,
    err: Option<(io::ErrorKind, String)>,
}

fn max_bytes_error(limit: i64) -> io::Error {
    let _ = limit;
    io::Error::other("http: request body too large")
}

impl Body {
    pub(crate) fn new(src: BodySource, shared: Arc<ConnShared>) -> Body {
        Body { src, limits: Vec::new(), shared, saw_eof: false, err: None }
    }

    /// A body from memory (tests, `httptest.NewRequest`).
    pub fn from_bytes(data: Vec<u8>) -> Body {
        if data.is_empty() {
            return Body::new(BodySource::Empty, Arc::default());
        }
        Body::new(BodySource::Memory { data, pos: 0 }, Arc::default())
    }

    /// Whether reading this body may wait for data that HTTP/1's
    /// connection task still has to read off the socket (a streamed body
    /// not at its end). Such a handler must not run on that task's own
    /// thread (server.rs `handle`).
    pub(crate) fn streams_from_connection(&self) -> bool {
        matches!(&self.src, BodySource::Stream(s) if s.incoming.as_ref().is_some_and(|i| !hyper::body::Body::is_end_stream(i)))
    }

    /// Reads up to about `limit` bytes on the connection's own task, so
    /// that a client which holds a small body back keeps no thread waiting.
    /// True when the handler will wait for nothing more; false when the
    /// body is longer, or slower than the read timeout.
    pub(crate) async fn read_ahead(&mut self, limit: usize) -> bool {
        let BodySource::Stream(source) = &mut self.src else { return true };
        let mut data = Vec::new();
        while let Some(incoming) = source.incoming.as_mut() {
            if data.len() >= limit {
                source.buf = data.into();
                return !self.streams_from_connection();
            }
            let next = std::future::poll_fn(|cx| hyper::body::Body::poll_frame(std::pin::Pin::new(&mut *incoming), cx));
            let frame = match source.deadline {
                Some(deadline) => match tokio::time::timeout_at(deadline, next).await {
                    Ok(frame) => frame,
                    Err(_) => {
                        source.buf = data.into();
                        return false;
                    }
                },
                None => next.await,
            };
            match frame {
                None => source.incoming = None,
                Some(Err(err)) => {
                    source.incoming = None;
                    source.failed = Some((io::ErrorKind::UnexpectedEof, err.to_string()));
                }
                Some(Ok(frame)) => {
                    if let Ok(part) = frame.into_data() {
                        data.extend_from_slice(&part);
                    }
                }
            }
        }
        source.buf = data.into();
        true
    }

    /// For a large upload (not in Go): the read timeout bounds each wait
    /// for data instead of the whole body, and the answer may come as late
    /// as the handler needs.
    pub fn allow_slow(&mut self) {
        if let BodySource::Stream(source) = &mut self.src {
            source.slow = true;
        }
        self.shared.allow_slow();
    }

    /// Go `http.MaxBytesReader(w, r.Body, n)`: reads past `n` bytes fail
    /// with "http: request body too large" and the connection closes after
    /// the response.
    pub fn limit(&mut self, n: i64) {
        let n = if n < 0 { 0 } else { n };
        self.limits.push(MaxBytes { n, limit: n, hit: false });
    }

    fn read_source(&mut self, p: &mut [u8]) -> io::Result<usize> {
        if let Some((kind, msg)) = &self.err {
            return Err(io::Error::new(*kind, msg.clone()));
        }
        let res = match &mut self.src {
            BodySource::Empty => Ok(0),
            BodySource::Memory { data, pos } => {
                let n = (data.len() - *pos).min(p.len());
                p[..n].copy_from_slice(&data[*pos..*pos + n]);
                *pos += n;
                Ok(n)
            }
            BodySource::Stream(s) => s.read(p),
        };
        match &res {
            Ok(0) if !p.is_empty() => self.saw_eof = true,
            Err(e) => self.err = Some((e.kind(), e.to_string())),
            _ => {}
        }
        res
    }

    fn read_layer(&mut self, depth: usize, p: &mut [u8]) -> io::Result<usize> {
        if depth == 0 {
            return self.read_source(p);
        }
        let i = depth - 1;
        if self.limits[i].hit {
            return Err(max_bytes_error(self.limits[i].limit));
        }
        if p.is_empty() {
            return Ok(0);
        }
        let n_left = self.limits[i].n;
        let want = if (p.len() as i64) - 1 > n_left { (n_left + 1) as usize } else { p.len() };
        let n = self.read_layer(i, &mut p[..want])?;
        if n == 0 {
            return Ok(0);
        }
        if (n as i64) <= self.limits[i].n {
            self.limits[i].n -= n as i64;
            return Ok(n);
        }
        let keep = self.limits[i].n as usize;
        self.limits[i].n = 0;
        self.limits[i].hit = true;
        self.shared.body_limit_hit.store(true, Ordering::SeqCst);
        if keep > 0 {
            return Ok(keep);
        }
        Err(max_bytes_error(self.limits[i].limit))
    }

    /// Reads everything (Go `io.ReadAll(r.Body)`).
    pub fn read_all(&mut self) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.read_to_end(&mut out)?;
        Ok(out)
    }
}

impl Read for Body {
    fn read(&mut self, p: &mut [u8]) -> io::Result<usize> {
        let depth = self.limits.len();
        self.read_layer(depth, p)
    }
}

impl StreamSource {
    fn read(&mut self, p: &mut [u8]) -> io::Result<usize> {
        use hyper::body::Body as _;
        loop {
            if !self.buf.is_empty() {
                let n = self.buf.len().min(p.len());
                p[..n].copy_from_slice(&self.buf[..n]);
                let _ = bytes::Buf::advance(&mut self.buf, n);
                return Ok(n);
            }
            let Some(incoming) = self.incoming.as_mut() else {
                return match self.failed.take() {
                    Some((kind, text)) => Err(io::Error::new(kind, text)),
                    None => Ok(0),
                };
            };
            if incoming.is_end_stream() {
                self.incoming = None;
                return Ok(0);
            }
            let deadline = if self.slow { self.idle_timeout.map(|d| tokio::time::Instant::now() + d) } else { self.deadline };
            let frame = self.handle.block_on(async {
                let next = std::future::poll_fn(|cx| std::pin::Pin::new(&mut *incoming).poll_frame(cx));
                match deadline {
                    Some(d) => tokio::time::timeout_at(d, next).await.map_err(|_| ()),
                    None => Ok(next.await),
                }
            });
            match frame {
                Err(()) => return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")),
                Ok(None) => {
                    self.incoming = None;
                    return Ok(0);
                }
                Ok(Some(Err(err))) => {
                    self.incoming = None;
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("{err}")));
                }
                Ok(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        self.buf = data;
                    }
                }
            }
        }
    }
}

/// Go `*http.Request`.
pub struct Request {
    pub method: String,
    pub url: Url,
    pub proto: String,
    pub proto_major: u8,
    pub proto_minor: u8,
    pub header: Header,
    pub host: String,
    pub remote_addr: String,
    /// Go `r.Context().Value(http.LocalAddrContextKey)`.
    pub local_addr: Option<SocketAddr>,
    /// Go `r.TLS`.
    pub tls: Option<TlsState>,
    /// Go `r.ContentLength`: -1 unknown.
    pub content_length: i64,
    /// Go `r.RequestURI`.
    pub request_uri: String,
    pub body: Body,
    pub ctx: RequestContext,
}

impl Request {
    /// Go `httptest.NewRequest(method, target, body)`: RemoteAddr
    /// 192.0.2.1:1234, Host example.com unless the target names one, TLS
    /// set for an https target.
    pub fn new(method: &str, target: &str, body: Vec<u8>) -> Request {
        let mut r = Request::client(method, target, body);
        if r.host.is_empty() {
            r.host = "example.com".into();
        }
        r.remote_addr = "192.0.2.1:1234".into();
        if target.starts_with("https://") {
            r.tls = Some(TlsState::default());
        }
        r.request_uri = target.to_string();
        r
    }

    /// Go `http.NewRequest(method, url, body)` as a server would see it:
    /// no RemoteAddr, Host from the URL.
    pub fn client(method: &str, target: &str, body: Vec<u8>) -> Request {
        let mut u = url::parse(target).unwrap_or_default();
        let host = std::mem::take(&mut u.host);
        let scheme = std::mem::take(&mut u.scheme);
        let _ = scheme;
        let content_length = body.len() as i64;
        let request_uri = u.request_uri();
        Request {
            method: method.to_string(),
            url: u,
            proto: "HTTP/1.1".into(),
            proto_major: 1,
            proto_minor: 1,
            header: Header::new(),
            host,
            remote_addr: String::new(),
            local_addr: None,
            tls: None,
            content_length,
            request_uri,
            body: Body::from_bytes(body),
            ctx: RequestContext::default(),
        }
    }

    /// Go `r.ProtoAtLeast(major, minor)`.
    pub fn proto_at_least(&self, major: u8, minor: u8) -> bool {
        self.proto_major > major || self.proto_major == major && self.proto_minor >= minor
    }

    /// Go `r.Cookie(name)`.
    pub fn cookie(&self, name: &str) -> Option<Cookie> {
        if name.is_empty() {
            return None;
        }
        read_cookies(&self.header, name).into_iter().next()
    }

    /// Go `r.Cookies()`.
    pub fn cookies(&self) -> Vec<Cookie> {
        read_cookies(&self.header, "")
    }

    /// Go `r.AddCookie(c)`.
    pub fn add_cookie(&mut self, name: &str, value: &str) {
        let s = format!("{name}={value}");
        let existing = self.header.get("Cookie").to_string();
        if existing.is_empty() {
            self.header.set("Cookie", &s);
        } else {
            self.header.set("Cookie", &format!("{existing}; {s}"));
        }
    }

    /// Go `r.URL.Query()`.
    pub fn query(&self) -> url::Values {
        self.url.query()
    }

    /// The request's value of type `T` (Go `r.Context().Value`).
    pub fn ctx_value<T: Any + Send + Sync>(&self) -> Option<Arc<T>> {
        self.ctx.value::<T>()
    }
}
