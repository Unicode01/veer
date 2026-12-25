//! Go `http.Server` on hyper: one accept loop, HTTP/1.1 on plain
//! connections, and on TLS connections HTTP/2 or HTTP/1.1 by ALPN (Go's
//! `ServeTLS`; no h2c). With [`ServerConfig::tls`] set, both protocols
//! share the listener and the first byte of a connection picks one
//! (api_listener.go: 0x16 is a TLS handshake), waiting at most 10 s for it.
//!
//! Go's timeouts and limits:
//! - ReadHeaderTimeout from the first byte of a request (from the start of
//!   a new connection for its first request), IdleTimeout between
//!   requests, both closing the connection;
//! - ReadTimeout over the whole request: a body read past it fails with
//!   "i/o timeout";
//! - WriteTimeout from the end of the request header: a response not sent
//!   by then is lost and the connection closed (for an HTTP/2 stream the
//!   time starts again with each part of the response the client takes);
//! - MaxHeaderBytes (+4096 like Go) on the request head: 431;
//! - the TLS handshake bounded by the shortest of the three timeouts.
//!
//! Not in Go: a handler that moves a large body (`Body::allow_slow`,
//! `ResponseWriter::send_file`) is not held to these as a whole; they
//! bound each wait for the client instead. A short body is read before the
//! handler gets a thread, and only a few requests at a time may wait on one
//! for a long body: a client that announces bodies and holds them back
//! would otherwise use up the threads. With `max_conns` reached, a
//! connection that waits for its next request makes room for a new one,
//! and without any a client with many gives one up ([`Conns::admit`]).
//!
//! Handlers run on tokio's blocking pool; a panicking handler closes its
//! connection without a response (an HTTP/2 stream reset), as Go's server
//! recovers it (`http: panic serving <addr>: <value>`).
//!
//! `shutdown` stops accepting, closes connections that have not sent a
//! request (Go's StateNew and StateIdle: Veer's apiFreshConns sweep and
//! `closeIdleConns`), lets requests in flight finish and waits for every
//! connection; `close` drops them all.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::http::{HeaderName, HeaderValue, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify, Semaphore};
use tokio::time::Instant;

use super::header::{canonical_mime_header_key, trim_string, Header};
use super::request::{Body, BodySource, ConnShared, Request, RequestContext, StreamSource, TlsState};
use super::response::{Framing, ResponseWriter};
use super::url;
use super::{status_text, BoxHandler};

/// Go `http.DefaultMaxHeaderBytes`.
pub const DEFAULT_MAX_HEADER_BYTES: usize = 1 << 20;

/// The `http.Server` fields the daemon sets; `None` is Go's zero (no
/// limit).
#[derive(Debug, Clone, Copy, Default)]
pub struct ServerParams {
    pub read_header_timeout: Option<Duration>,
    pub read_timeout: Option<Duration>,
    pub write_timeout: Option<Duration>,
    pub idle_timeout: Option<Duration>,
    /// 0 is Go's default (1 MiB).
    pub max_header_bytes: usize,
    /// TCP connections at a time; 0 is no limit, as in Go.
    pub max_conns: usize,
}

impl ServerParams {
    fn header_timeout(&self) -> Option<Duration> {
        self.read_header_timeout.or(self.read_timeout)
    }

    fn idle(&self) -> Option<Duration> {
        self.idle_timeout.or(self.read_timeout)
    }

    /// Go `tlsHandshakeTimeout`: the shortest non-zero of the three.
    fn tls_handshake_timeout(&self) -> Option<Duration> {
        [self.read_header_timeout, self.read_timeout, self.write_timeout].into_iter().flatten().min()
    }

    fn max_header(&self) -> usize {
        if self.max_header_bytes == 0 {
            DEFAULT_MAX_HEADER_BYTES
        } else {
            self.max_header_bytes
        }
    }
}

/// How much of a request body is read before the handler runs, unless the
/// head says that it is longer: more than a request without a session may
/// send (the sign-in, 16 KiB).
const BODY_READ_AHEAD: usize = 20 << 10;

/// How many handlers may wait for more of a body at a time.
const MAX_WAITING_UPLOADS: usize = 32;

/// The streams of an HTTP/2 connection at a time.
const H2_MAX_STREAMS: u32 = 64;

/// The TLS side of a server.
pub struct TlsSetup {
    pub config: Arc<rustls::ServerConfig>,
    pub handler: BoxHandler,
    /// Blocking work before each handshake (the configured certificate's
    /// reload check); run on the blocking pool.
    pub before_handshake: Option<Arc<dyn Fn() + Send + Sync>>,
}

pub struct ServerConfig {
    pub params: ServerParams,
    /// Serves plain HTTP connections.
    pub plain_handler: BoxHandler,
    /// With TLS, the first byte of each connection picks the protocol.
    pub tls: Option<TlsSetup>,
}

const STATE_RUNNING: u8 = 0;
const STATE_SHUTDOWN: u8 = 1;
const STATE_CLOSED: u8 = 2;

struct Shared {
    cfg: ServerConfig,
    acceptor: Option<tokio_rustls::TlsAcceptor>,
    state: watch::Sender<u8>,
    active: AtomicUsize,
    idle: Notify,
    next_id: AtomicU64,
    accept_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    conns: Mutex<Conns>,
    uploads: Arc<Semaphore>,
}

/// Since when a connection waits for its next request. None while it has
/// one, while a part of the last answer waits for the client, and before its
/// first: a client that opens several at once would lose all but the last.
struct Idle(Mutex<Option<Instant>>);

impl Idle {
    fn new() -> Arc<Idle> {
        Arc::new(Idle(Mutex::new(None)))
    }

    fn set(&self, since: Option<Instant>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = since;
    }

    fn since(&self) -> Option<Instant> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The open connections, and by client the ones from the network.
#[derive(Default)]
struct Conns {
    open: HashMap<u64, (tokio::task::AbortHandle, Arc<Idle>)>,
    clients: HashMap<IpAddr, Vec<u64>>,
    full_logged: Option<Instant>,
}

/// Whom a connection counts for: an IPv4 address, or an IPv6 /64.
fn client_of(remote: &SocketAddr) -> IpAddr {
    match veer_sys::goip::canonical(&remote.ip()) {
        IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) >> 64 << 64).into()),
        ip => ip,
    }
}

impl Conns {
    /// Whether another connection of `client` may be served. When there are
    /// `max` already, one that waits for its next request makes room: the
    /// one that has waited for longest, of the client with the most, which
    /// may be this one but none with fewer. When all are busy, the client
    /// with the most gives up its oldest, unless that is this one.
    fn admit(&mut self, client: IpAddr, max: usize) -> bool {
        if max == 0 || self.clients.values().map(Vec::len).sum::<usize>() < max {
            return true;
        }
        if self.full_logged.is_none_or(|at| at.elapsed() >= Duration::from_secs(60)) {
            self.full_logged = Some(Instant::now());
            veer_gocompat::log::printf!("web server: {} connections are open, the most there may be; idle ones and those of clients with many are closed", max);
        }
        let own = self.clients.get(&client).map_or(0, Vec::len);
        let waiting = self.clients.iter().filter(|(_, ids)| ids.len() >= own).flat_map(|(owner, ids)| {
            ids.iter().filter_map(|id| Some((std::cmp::Reverse(ids.len()), self.open.get(id)?.1.since()?, *id, *owner)))
        });
        let busy = || self.clients.iter().max_by_key(|(_, ids)| ids.len()).filter(|(_, ids)| ids.len() > own + 1).map(|(owner, ids)| (ids[0], *owner));
        let Some((id, owner)) = waiting.min().map(|(_, _, id, owner)| (id, owner)).or_else(busy) else { return false };
        if let Some((task, _)) = self.open.get(&id) {
            task.abort();
        }
        self.remove(id, owner);
        true
    }

    fn remove(&mut self, id: u64, client: IpAddr) {
        self.open.remove(&id);
        if let Some(open) = self.clients.get_mut(&client) {
            open.retain(|other| *other != id);
            if open.is_empty() {
                self.clients.remove(&client);
            }
        }
    }
}

/// A running server (Go `*http.Server` after `Serve`).
#[derive(Clone)]
pub struct Server {
    shared: Arc<Shared>,
    local_addr: SocketAddr,
}

/// The process at the other end of a Unix socket connection (its
/// SO_PEERCRED), in the request context of [`Server::serve_unix`]
/// requests (not in Go).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixPeer {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
}

/// Go `net.TCPAddr.String()`: IPv4-mapped addresses print as IPv4.
pub fn go_addr_string(addr: &SocketAddr) -> String {
    let ip = veer_sys::goip::ip_string(&addr.ip());
    super::join_host_port(&ip, &addr.port().to_string())
}

struct ConnGuard {
    shared: Arc<Shared>,
    id: u64,
    client: Option<IpAddr>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        {
            let mut conns = self.shared.conns.lock().unwrap_or_else(|e| e.into_inner());
            match self.client {
                Some(client) => conns.remove(self.id, client),
                None => drop(conns.open.remove(&self.id)),
            }
        }
        if self.shared.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.shared.idle.notify_waiters();
        }
    }
}

impl Server {
    /// Go `srv.Serve(listener)` (and `ServeTLS` with `cfg.tls`): serves on
    /// the current tokio runtime until `shutdown` or `close`.
    pub fn serve(listener: std::net::TcpListener, cfg: ServerConfig) -> io::Result<Server> {
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let listener = TcpListener::from_std(listener)?;
        let acceptor = cfg.tls.as_ref().map(|t| tokio_rustls::TlsAcceptor::from(Arc::clone(&t.config)));
        let (state, _) = watch::channel(STATE_RUNNING);
        let shared = Arc::new(Shared {
            cfg,
            acceptor,
            state,
            active: AtomicUsize::new(0),
            idle: Notify::new(),
            next_id: AtomicU64::new(1),
            accept_task: Mutex::new(None),
            conns: Mutex::default(),
            uploads: Arc::new(Semaphore::new(MAX_WAITING_UPLOADS)),
        });
        let task = tokio::spawn(accept_loop(Arc::clone(&shared), listener));
        *shared.accept_task.lock().unwrap_or_else(|e| e.into_inner()) = Some(task);
        Ok(Server { shared, local_addr })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves plain HTTP/1.1 on a Unix socket (not in Go); each request
    /// carries the connecting process's [`UnixPeer`]. `cfg.tls` is
    /// ignored. `local_addr` is 0.0.0.0:0.
    #[cfg(unix)]
    pub fn serve_unix(listener: std::os::unix::net::UnixListener, cfg: ServerConfig) -> io::Result<Server> {
        listener.set_nonblocking(true)?;
        let listener = tokio::net::UnixListener::from_std(listener)?;
        let (state, _) = watch::channel(STATE_RUNNING);
        let shared = Arc::new(Shared {
            cfg,
            acceptor: None,
            state,
            active: AtomicUsize::new(0),
            idle: Notify::new(),
            next_id: AtomicU64::new(1),
            accept_task: Mutex::new(None),
            conns: Mutex::default(),
            uploads: Arc::new(Semaphore::new(MAX_WAITING_UPLOADS)),
        });
        let task = tokio::spawn(accept_loop_unix(Arc::clone(&shared), listener));
        *shared.accept_task.lock().unwrap_or_else(|e| e.into_inner()) = Some(task);
        Ok(Server { shared, local_addr: SocketAddr::from(([0, 0, 0, 0], 0)) })
    }

    /// Go `srv.Shutdown(ctx)` with a deadline: Err("context deadline
    /// exceeded") when connections remain.
    pub async fn shutdown(&self, timeout: Duration) -> Result<(), String> {
        let current = *self.shared.state.borrow();
        self.shared.state.send_replace(STATE_SHUTDOWN.max(current));
        let accept = self.shared.accept_task.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(task) = accept {
            task.abort();
            // The aborted task has dropped (closed) the listener once its
            // handle resolves: Go's Shutdown closes the listeners first.
            let _ = task.await;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let notified = self.shared.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.shared.active.load(Ordering::SeqCst) == 0 {
                return Ok(());
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return if self.shared.active.load(Ordering::SeqCst) == 0 {
                    Ok(())
                } else {
                    Err("context deadline exceeded".into())
                };
            }
        }
    }

    /// Go `srv.Close()`: closes the listener and every connection.
    pub fn close(&self) {
        self.shared.state.send_replace(STATE_CLOSED);
        if let Some(task) = self.shared.accept_task.lock().unwrap_or_else(|e| e.into_inner()).take() {
            task.abort();
        }
        for (_, (task, _)) in self.shared.conns.lock().unwrap_or_else(|e| e.into_inner()).open.drain() {
            task.abort();
        }
    }

    /// The number of open connections (tests).
    pub fn open_connections(&self) -> usize {
        self.shared.active.load(Ordering::SeqCst)
    }
}

async fn accept_loop(shared: Arc<Shared>, listener: TcpListener) {
    let mut delay = Duration::from_millis(5);
    loop {
        match listener.accept().await {
            Ok((tcp, remote)) => {
                delay = Duration::from_millis(5);
                if *shared.state.borrow() != STATE_RUNNING {
                    return;
                }
                let client = client_of(&remote);
                let mut conns = shared.conns.lock().unwrap_or_else(|e| e.into_inner());
                if !conns.admit(client, shared.cfg.params.max_conns) {
                    continue;
                }
                let _ = tcp.set_nodelay(true);
                let id = shared.next_id.fetch_add(1, Ordering::SeqCst);
                shared.active.fetch_add(1, Ordering::SeqCst);
                let guard = ConnGuard { shared: Arc::clone(&shared), id, client: Some(client) };
                let task_shared = Arc::clone(&shared);
                let idle = Idle::new();
                let task_idle = Arc::clone(&idle);
                let handle = tokio::spawn(async move {
                    let _guard = guard;
                    serve_tcp(task_shared, tcp, remote, task_idle).await;
                });
                conns.open.insert(id, (handle.abort_handle(), idle));
                conns.clients.entry(client).or_default().push(id);
            }
            Err(err) => {
                // Go's Serve backs off on temporary accept errors.
                veer_gocompat::log::printf!("http: Accept error: {}; retrying in {}", err, veer_gocompat::time::GoDuration::from_std(delay).go_string());
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(1));
            }
        }
    }
}

#[cfg(unix)]
async fn accept_loop_unix(shared: Arc<Shared>, listener: tokio::net::UnixListener) {
    let mut delay = Duration::from_millis(5);
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                delay = Duration::from_millis(5);
                if *shared.state.borrow() != STATE_RUNNING {
                    return;
                }
                // A connection whose peer cannot be named is not served.
                let Ok(cred) = stream.peer_cred() else { continue };
                let peer = UnixPeer { uid: cred.uid(), gid: cred.gid(), pid: cred.pid() };
                let id = shared.next_id.fetch_add(1, Ordering::SeqCst);
                shared.active.fetch_add(1, Ordering::SeqCst);
                let guard = ConnGuard { shared: Arc::clone(&shared), id, client: None };
                let task_shared = Arc::clone(&shared);
                let mut conns = shared.conns.lock().unwrap_or_else(|e| e.into_inner());
                let idle = Idle::new();
                let task_idle = Arc::clone(&idle);
                let handle = tokio::spawn(async move {
                    let _guard = guard;
                    let state = task_shared.state.subscribe();
                    let handler = Arc::clone(&task_shared.cfg.plain_handler);
                    serve_http1(&task_shared, stream, SocketAddr::from(([0, 0, 0, 0], 0)), Some(peer), None, None, handler, state, task_idle).await;
                });
                conns.open.insert(id, (handle.abort_handle(), idle));
            }
            Err(err) => {
                veer_gocompat::log::printf!("http: Accept error: {}; retrying in {}", err, veer_gocompat::time::GoDuration::from_std(delay).go_string());
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(1));
            }
        }
    }
}

/// Go `apiTLSRecordHandshake`.
const TLS_RECORD_HANDSHAKE: u8 = 0x16;
/// Go `apiProtocolPeekWait`.
const PROTOCOL_PEEK_WAIT: Duration = Duration::from_secs(10);

async fn serve_tcp(shared: Arc<Shared>, tcp: TcpStream, remote: SocketAddr, idle: Arc<Idle>) {
    let local = tcp.local_addr().ok();
    let mut state = shared.state.subscribe();
    let Some(acceptor) = shared.acceptor.clone() else {
        let handler = Arc::clone(&shared.cfg.plain_handler);
        serve_http1(&shared, tcp, remote, None, local, None, handler, state, idle).await;
        return;
    };
    let mut first = [0u8; 1];
    let peeked = tokio::select! {
        r = tokio::time::timeout(PROTOCOL_PEEK_WAIT, tcp.peek(&mut first)) => r,
        _ = state.wait_for(|s| *s != STATE_RUNNING) => return,
    };
    match peeked {
        Ok(Ok(n)) if n > 0 => {}
        _ => return,
    }
    if first[0] != TLS_RECORD_HANDSHAKE {
        let handler = Arc::clone(&shared.cfg.plain_handler);
        serve_http1(&shared, tcp, remote, None, local, None, handler, state, idle).await;
        return;
    }
    let tls = shared.cfg.tls.as_ref().expect("tls setup");
    if let Some(hook) = tls.before_handshake.clone() {
        let _ = tokio::task::spawn_blocking(move || hook()).await;
    }
    let handler = Arc::clone(&tls.handler);
    let handshake = async { acceptor.accept(tcp).await };
    let result = match shared.cfg.params.tls_handshake_timeout() {
        Some(d) => tokio::select! {
            r = tokio::time::timeout(d, handshake) => r.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")).and_then(|r| r),
            _ = state.wait_for(|s| *s != STATE_RUNNING) => return,
        },
        None => tokio::select! {
            r = handshake => r,
            _ = state.wait_for(|s| *s != STATE_RUNNING) => return,
        },
    };
    let stream = match result {
        Ok(s) => s,
        Err(err) => {
            veer_gocompat::log::printf!("http: TLS handshake error from {}: {}", go_addr_string(&remote), err);
            return;
        }
    };
    let (_, conn) = stream.get_ref();
    let tls_state = TlsState {
        negotiated_protocol: conn.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned()).unwrap_or_default(),
        server_name: conn.server_name().unwrap_or_default().to_string(),
    };
    if tls_state.negotiated_protocol == "h2" {
        serve_http2(&shared, stream, remote, local, tls_state, handler, state, idle).await;
    } else {
        serve_http1(&shared, stream, remote, None, local, Some(tls_state), handler, state, idle).await;
    }
}

/// Where an HTTP/1 connection is between requests (Go's conn states).
#[derive(Debug, Clone, Copy)]
enum Phase {
    /// Waiting for a request head; `first_byte` once one started.
    AwaitingHead { since: Instant, first_byte: Option<Instant>, first_request: bool },
    /// A request is being served; its header was read at `header_done`.
    InRequest { header_done: Instant },
    /// The start of a body is read, or the handler moves a large one: each
    /// of these reads has a deadline.
    Slow,
    /// The answer after that, or a file, is on its way; the client last
    /// took a part of it at `since`.
    Sending { since: Instant },
}

struct ConnTimers {
    phase: Mutex<Phase>,
    changed: Notify,
    idle: Arc<Idle>,
}

impl ConnTimers {
    fn new(idle: Arc<Idle>) -> Arc<ConnTimers> {
        Arc::new(ConnTimers {
            phase: Mutex::new(Phase::AwaitingHead { since: Instant::now(), first_byte: None, first_request: true }),
            changed: Notify::new(),
            idle,
        })
    }

    fn phase(&self) -> Phase {
        *self.phase.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set(&self, phase: Phase) {
        *self.phase.lock().unwrap_or_else(|e| e.into_inner()) = phase;
        self.idle.set(match phase {
            Phase::AwaitingHead { since, first_byte: None, .. } => Some(since),
            _ => None,
        });
        self.changed.notify_waiters();
    }

    fn note_read(&self) {
        let mut phase = self.phase.lock().unwrap_or_else(|e| e.into_inner());
        if let Phase::AwaitingHead { first_byte: first @ None, .. } = &mut *phase {
            *first = Some(Instant::now());
            drop(phase);
            self.idle.set(None);
            self.changed.notify_waiters();
        }
    }

    /// Something was written, or could not be. An answer has ended once hyper
    /// has all of it, and the client may take its time for the rest.
    fn note_write(&self, pending: bool) {
        if matches!(self.phase(), Phase::AwaitingHead { first_byte: None, first_request: false, .. }) {
            self.idle.set((!pending).then(Instant::now));
        }
    }

    /// The request's start for Go's ReadTimeout, when a request began.
    fn request_start(&self) -> Instant {
        match self.phase() {
            Phase::AwaitingHead { since, first_byte, first_request } => {
                if first_request {
                    since
                } else {
                    first_byte.unwrap_or(since)
                }
            }
            Phase::InRequest { header_done } => header_done,
            Phase::Slow | Phase::Sending { .. } => Instant::now(),
        }
    }

    fn deadline(&self, params: &ServerParams) -> Option<Instant> {
        match self.phase() {
            Phase::AwaitingHead { since, first_byte, first_request } => {
                if first_request {
                    params.header_timeout().map(|d| since + d)
                } else {
                    match first_byte {
                        None => params.idle().map(|d| since + d),
                        Some(t) => params.header_timeout().map(|d| t + d),
                    }
                }
            }
            Phase::InRequest { header_done } => params.write_timeout.map(|d| header_done + d),
            Phase::Slow => None,
            Phase::Sending { since } => params.write_timeout.map(|d| since + d),
        }
    }

    /// Whether the connection has not started a request (Go StateNew or
    /// StateIdle).
    fn fresh(&self) -> bool {
        matches!(self.phase(), Phase::AwaitingHead { first_byte: None, .. })
    }
}

/// An IO that tells [`ConnTimers`] when request bytes arrive and whether
/// the client takes what is written.
struct TimedIo<T> {
    inner: T,
    timers: Arc<ConnTimers>,
}

impl<T: AsyncRead + Unpin> AsyncRead for TimedIo<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            if buf.filled().len() > before {
                self.timers.note_read();
            }
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TimedIo<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.timers.note_write(res.is_pending());
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let res = Pin::new(&mut self.inner).poll_flush(cx);
        self.timers.note_write(res.is_pending());
        res
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.timers.note_write(res.is_pending());
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// The response body: Go's buffered response, then a signal that it was
/// written (or dropped).
pub(crate) struct RespBody {
    data: Option<Bytes>,
    file: Option<FileSender>,
    exact: Option<u64>,
    _done: Option<DoneGuard>,
}

/// How much of a file one frame carries.
const FILE_FRAME_BYTES: u64 = 256 << 10;

/// How much of a response in memory is handed to an HTTP/2 stream at once:
/// the rest waits here, where [`Streams`] sees that the client takes none.
const H2_FRAME_BYTES: usize = 64 << 10;

/// How long an HTTP/2 client that was told to go has to answer once it has
/// everything (Go's goAwayTimeout).
const H2_GOODBYE: Duration = Duration::from_secs(1);

/// A body read from a file on the blocking pool, a frame at a time.
struct FileSender {
    file: Arc<std::fs::File>,
    left: u64,
    reading: Option<tokio::task::JoinHandle<io::Result<Bytes>>>,
    timers: Option<Arc<ConnTimers>>,
}

impl FileSender {
    fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        if self.left == 0 {
            return Poll::Ready(None);
        }
        if let Some(timers) = self.timers.as_ref().filter(|_| self.reading.is_none()) {
            timers.set(Phase::Sending { since: Instant::now() });
        }
        let (file, want) = (&self.file, self.left.min(FILE_FRAME_BYTES));
        let reading = self.reading.get_or_insert_with(|| {
            let file = Arc::clone(file);
            tokio::task::spawn_blocking(move || {
                let mut data = Vec::with_capacity(want as usize);
                io::Read::read_to_end(&mut io::Read::take(&*file, want), &mut data)?;
                Ok(Bytes::from(data))
            })
        });
        let read = std::task::ready!(std::future::Future::poll(Pin::new(reading), cx));
        self.reading = None;
        Poll::Ready(Some(match read {
            Ok(Ok(data)) if !data.is_empty() => {
                self.left -= data.len() as u64;
                Ok(Frame::data(data))
            }
            // The file got shorter: the connection ends short of the
            // promised length.
            Ok(Ok(_)) => Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(Err(err)) => Err(err),
            Err(err) => Err(io::Error::other(err)),
        }))
    }
}

enum DoneGuard {
    H1(Arc<ConnTimers>),
    H2(Arc<Streams>, u64),
}

impl Drop for DoneGuard {
    fn drop(&mut self) {
        match self {
            DoneGuard::H1(timers) => {
                timers.set(Phase::AwaitingHead { since: Instant::now(), first_byte: None, first_request: false });
            }
            DoneGuard::H2(streams, id) => streams.end(*id),
        }
    }
}

impl hyper::body::Body for RespBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        if let Some(DoneGuard::H2(streams, id)) = &self._done {
            streams.sending(*id);
            if let Some(data) = self.data.as_mut().filter(|data| data.len() > H2_FRAME_BYTES) {
                return Poll::Ready(Some(Ok(Frame::data(data.split_to(H2_FRAME_BYTES)))));
            }
        }
        if let Some(file) = &mut self.file {
            return file.poll_frame(cx);
        }
        Poll::Ready(self.data.take().map(|d| Ok(Frame::data(d))))
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none() && self.file.as_ref().is_none_or(|file| file.left == 0)
    }

    fn size_hint(&self) -> SizeHint {
        match self.exact {
            Some(n) => SizeHint::with_exact(n),
            None => SizeHint::default(),
        }
    }
}

/// The open streams of an HTTP/2 connection.
struct Streams {
    state: Mutex<StreamsState>,
    changed: Notify,
    idle: Arc<Idle>,
}

struct StreamsState {
    next: u64,
    open: usize,
    /// When one last ended, or the connection began.
    ended: Instant,
    /// When the client last took something. A stream has ended once all of
    /// its response is handed to h2, which may still hold hundreds of
    /// kilobytes of it.
    written: Instant,
    /// Those with a response on its way, and when h2 last took a part of it.
    sending: Vec<(u64, Instant)>,
}

/// The connection of an HTTP/2 client, which notes what the client takes.
struct WatchedIo<T> {
    inner: T,
    streams: Arc<Streams>,
}

impl<T: AsyncRead + Unpin> AsyncRead for WatchedIo<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WatchedIo<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.streams.wrote(&res);
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let res = Pin::new(&mut self.inner).poll_flush(cx);
        self.streams.note_write(&self.streams.state(), res.is_pending());
        res
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.streams.wrote(&res);
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl Streams {
    fn new(idle: Arc<Idle>) -> Arc<Streams> {
        let now = Instant::now();
        let state = StreamsState { next: 0, open: 0, ended: now, written: now, sending: Vec::new() };
        Arc::new(Streams { state: Mutex::new(state), changed: Notify::new(), idle })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, StreamsState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn begin(self: &Arc<Self>) -> DoneGuard {
        let mut state = self.state();
        state.open += 1;
        state.next += 1;
        let id = state.next;
        self.idle.set(None);
        drop(state);
        self.changed.notify_waiters();
        DoneGuard::H2(Arc::clone(self), id)
    }

    /// The client took something of what waits for it. No timer needs to
    /// know: the one that runs finds it.
    fn wrote(&self, res: &Poll<io::Result<usize>>) {
        let mut state = self.state();
        if matches!(res, Poll::Ready(Ok(n)) if *n > 0) {
            state.written = Instant::now();
        }
        self.note_write(&state, res.is_pending());
    }

    /// As [`ConnTimers::note_write`], once there has been a stream.
    fn note_write(&self, state: &StreamsState, pending: bool) {
        if state.open == 0 && state.next > 0 {
            self.idle.set((!pending).then(Instant::now));
        }
    }

    /// The response of a stream is ready, or a part of it is taken.
    fn sending(&self, id: u64) {
        let mut state = self.state();
        let now = Instant::now();
        // A later moment needs no other timer: the one that runs finds it.
        match state.sending.iter_mut().find(|(stream, _)| *stream == id) {
            Some((_, since)) => *since = now,
            None => {
                state.sending.push((id, now));
                drop(state);
                self.changed.notify_waiters();
            }
        }
    }

    fn end(&self, id: u64) {
        let mut state = self.state();
        state.open = state.open.saturating_sub(1);
        state.sending.retain(|(stream, _)| *stream != id);
        state.ended = Instant::now();
        if state.open == 0 {
            self.idle.set(Some(state.ended));
        }
        drop(state);
        self.changed.notify_waiters();
    }

    /// When to tell the client to go: nothing was asked for a while, or it
    /// takes no more of a response. Once it was `told`, when to close the
    /// connection: nothing on it moves any more, and what other streams
    /// left behind is out. A client that is asleep or gone would never
    /// answer, and never end it.
    fn due(&self, params: &ServerParams, told: Option<Instant>) -> Option<Instant> {
        let state = self.state();
        let taken = state.sending.iter().map(|(_, since)| *since);
        match told {
            None if state.open == 0 => Some(state.ended + params.idle()?),
            None => Some(taken.min()? + params.write_timeout?),
            Some(told) if state.open == 0 => Some(told.max(state.ended).max(state.written) + H2_GOODBYE),
            Some(_) if state.sending.len() < state.open => None,
            Some(told) => Some((told + H2_GOODBYE).max(taken.max()?.max(state.ended).max(state.written) + params.write_timeout?)),
        }
    }
}

struct ConnInfo {
    remote: SocketAddr,
    /// The process on a Unix socket connection (not in Go).
    peer: Option<UnixPeer>,
    local: Option<SocketAddr>,
    tls: Option<TlsState>,
    params: ServerParams,
    handler: BoxHandler,
    uploads: Arc<Semaphore>,
    h2: bool,
}

/// Go's `badRequestError` answers and other replies the server writes
/// before any handler runs.
fn server_reply(status: u16, body: &str) -> hyper::Response<RespBody> {
    let mut res = hyper::Response::new(RespBody { data: Some(Bytes::from(body.to_string())), file: None, exact: Some(body.len() as u64), _done: None });
    *res.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
    let h = res.headers_mut();
    h.insert(HeaderName::from_static("content-type"), HeaderValue::from_static("text/plain; charset=utf-8"));
    h.insert(HeaderName::from_static("connection"), HeaderValue::from_static("close"));
    set_reason(&mut res, status);
    res
}

fn set_reason(res: &mut hyper::Response<RespBody>, status: u16) {
    let text = status_text(status);
    let reason = if text.is_empty() { format!("status code {status}") } else { text.to_string() };
    if res.status().canonical_reason() != Some(reason.as_str()) {
        if let Ok(phrase) = hyper::ext::ReasonPhrase::try_from(reason) {
            res.extensions_mut().insert(phrase);
        }
    }
}

/// Go `httpguts.ValidHostHeader`.
fn valid_host_header(h: &str) -> bool {
    h.bytes().all(|c| c.is_ascii_alphanumeric() || b"!$%&()*+,-.:;=['_~]".contains(&c))
}

/// Go's `readRequest` checks and conversion into a [`Request`].
fn build_request(
    req: hyper::Request<Incoming>,
    info: &ConnInfo,
    body_deadline: Option<Instant>,
) -> Result<Request, hyper::Response<RespBody>> {
    let (parts, incoming) = req.into_parts();
    let (proto, major, minor) = match parts.version {
        hyper::Version::HTTP_10 => ("HTTP/1.0", 1, 0),
        hyper::Version::HTTP_2 => ("HTTP/2.0", 2, 0),
        hyper::Version::HTTP_09 => ("HTTP/0.9", 0, 9),
        _ => ("HTTP/1.1", 1, 1),
    };
    let mut header = Header::new();
    let mut hosts: Vec<String> = Vec::new();
    for (name, value) in parts.headers.iter() {
        let value = trim_string(&String::from_utf8_lossy(value.as_bytes())).to_string();
        let key = canonical_mime_header_key(name.as_str());
        if key == "Host" {
            hosts.push(value);
            continue;
        }
        header.add_raw(key, value);
    }
    let request_uri = if info.h2 {
        parts.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into())
    } else {
        parts.uri.to_string()
    };
    // Go's statusError answers: the text in the status line and the body.
    let bad = |msg: &str| {
        let mut res = server_reply(400, &format!("400 Bad Request: {msg}"));
        if let Ok(phrase) = hyper::ext::ReasonPhrase::try_from(format!("Bad Request: {msg}")) {
            res.extensions_mut().insert(phrase);
        }
        res
    };
    let url = match url::parse_request_uri(&request_uri) {
        Ok(u) => u,
        Err(_) => return Err(server_reply(400, "400 Bad Request")),
    };
    let mut host = if info.h2 { parts.uri.authority().map(|a| a.as_str().to_string()).unwrap_or_default() } else { url.host.clone() };
    if !info.h2 {
        if hosts.len() > 1 {
            // Go: a plain error (not a statusError), so the generic reply.
            return Err(server_reply(400, "400 Bad Request"));
        }
        if (major, minor) >= (1, 1) && hosts.is_empty() && parts.method != hyper::Method::CONNECT {
            return Err(bad("missing required Host header"));
        }
        if let Some(h) = hosts.first() {
            if !valid_host_header(h) {
                return Err(bad("malformed Host header"));
            }
        }
        if host.is_empty() {
            host = hosts.first().cloned().unwrap_or_default();
        }
    }
    if (major, minor) >= (1, 1) {
        let expect = header.get("Expect").to_string();
        if !expect.is_empty() && !expect.split(',').any(|t| trim_string(t).eq_ignore_ascii_case("100-continue")) {
            let mut res = server_reply(417, "");
            res.headers_mut().remove("content-type");
            return Err(res);
        }
    }
    use hyper::body::Body as _;
    let content_length = match incoming.size_hint().exact() {
        Some(n) => n as i64,
        None if incoming.is_end_stream() => 0,
        None => -1,
    };
    let shared = Arc::new(ConnShared::default());
    let src = if content_length == 0 {
        BodySource::Empty
    } else {
        BodySource::Stream(StreamSource {
            incoming: Some(incoming),
            buf: Bytes::new(),
            handle: tokio::runtime::Handle::current(),
            deadline: body_deadline,
            idle_timeout: info.params.read_timeout,
            slow: false,
            failed: None,
        })
    };
    Ok(Request {
        method: parts.method.as_str().to_string(),
        url,
        proto: proto.to_string(),
        proto_major: major,
        proto_minor: minor,
        header,
        host,
        remote_addr: if info.peer.is_some() { "unix".to_string() } else { go_addr_string(&info.remote) },
        local_addr: info.local,
        tls: info.tls.clone(),
        content_length,
        request_uri,
        body: Body::new(src, shared),
        ctx: match &info.peer {
            Some(peer) => RequestContext::default().with_value(Arc::new(peer.clone())),
            None => RequestContext::default(),
        },
    })
}

/// Go `globalOptionsHandler`: 200 with an empty body; up to 4 KiB of a
/// request body is read (Go: also the start of a longer one).
fn global_options_handler(w: &mut ResponseWriter, r: &mut Request) {
    w.header().set("Content-Length", "0");
    if r.content_length != 0 && r.content_length <= 4 << 10 {
        r.body.limit(4 << 10);
        let _ = std::io::copy(&mut r.body, &mut std::io::sink());
    }
}

struct CancelOnDrop(RequestContext);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Runs the handler for one request and builds hyper's response.
async fn handle(
    req: hyper::Request<Incoming>,
    info: Arc<ConnInfo>,
    start: Instant,
    done: DoneGuard,
) -> Result<hyper::Response<RespBody>, io::Error> {
    let body_deadline = info.params.read_timeout.map(|d| start + d);
    let refuse = |mut res: hyper::Response<RespBody>, done: DoneGuard| {
        if let DoneGuard::H2(streams, id) = &done {
            streams.sending(*id);
        }
        res.body_mut()._done = Some(done);
        Ok(res)
    };
    let mut r = match build_request(req, &info, body_deadline) {
        Ok(r) => r,
        Err(res) => return refuse(res, done),
    };
    let _cancel = CancelOnDrop(r.ctx.clone());
    let timers = match &done {
        DoneGuard::H1(timers) => Some(Arc::clone(timers)),
        DoneGuard::H2(..) => None,
    };
    // Nothing of a long body is waited for: the handler may refuse the
    // request for its length alone, or for want of a session, and a client
    // that asks first (Expect: 100-continue) then sends none of it.
    let mut waits = r.content_length > BODY_READ_AHEAD as i64;
    if !waits && !matches!(r.body.src, BodySource::Empty) {
        if let Some(timers) = &timers {
            timers.set(Phase::Slow);
        }
        waits = !r.body.read_ahead(BODY_READ_AHEAD).await;
        if let Some(timers) = &timers {
            timers.set(Phase::InRequest { header_done: Instant::now() });
        }
    }
    let mut upload = None;
    if waits {
        match Arc::clone(&info.uploads).try_acquire_owned() {
            Ok(permit) => upload = Some(permit),
            Err(_) => return refuse(server_reply(503, "503 Service Unavailable: too many uploads at a time"), done),
        }
    }
    let write_deadline = info.params.write_timeout.map(|d| Instant::now() + d);
    let shared = Arc::clone(&r.body.shared);
    if let Some(timers) = timers.clone() {
        let _ = shared.on_slow.set(Box::new(move || timers.set(Phase::Slow)));
    }
    let slow = || shared.slow.load(Ordering::SeqCst);
    // Go serverHandler: "OPTIONS *" goes to globalOptionsHandler.
    let handler: BoxHandler =
        if r.request_uri == "*" && r.method == "OPTIONS" { Arc::new(global_options_handler) } else { Arc::clone(&info.handler) };
    let method = r.method.clone();
    let proto11 = r.proto_at_least(1, 1);
    let remote = r.remote_addr.clone();
    // HTTP/1 feeds a request body from the connection task, which is the
    // task this handler would block in place (HTTP/2 streams are tasks of
    // their own): such a request goes to the blocking pool.
    let in_place = (info.h2 || !r.body.streams_from_connection())
        && tokio::runtime::Handle::current().runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread;
    let run = move || {
        let mut w = ResponseWriter::for_request(&r);
        handler.serve_http(&mut w, &mut r);
        let finished = w.finish(&method, proto11);
        drop(r);
        drop(upload);
        finished
    };
    let panicked = |payload: Box<dyn std::any::Any + Send>| {
        let msg = if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else if let Some(s) = payload.downcast_ref::<&str>() {
            s.to_string()
        } else {
            "panic".into()
        };
        veer_gocompat::log::printf!("http: panic serving {remote}: {msg}");
        io::Error::other(msg)
    };
    let f = if in_place {
        // The handler blocks (store, netlink, locks), so it must not hold
        // a worker's core; block_in_place hands the core on and runs the
        // handler on this thread, as Go runs it on the connection's
        // goroutine. spawn_blocking cost two thread hand-offs per request,
        // a wake-up each way, which made /api/kernel/runtime slower than
        // Go's (docs/riir/phase5.md §8, §11). Handlers do not watch the
        // request context, so a client that goes away meanwhile changes
        // nothing; the write timeout is checked once the handler returns
        // (Go's handler runs on past it too, its writes then fail).
        match tokio::task::block_in_place(|| std::panic::catch_unwind(std::panic::AssertUnwindSafe(run))) {
            Ok(f) => {
                if !slow() && write_deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
                }
                f
            }
            Err(payload) => return Err(panicked(payload)),
        }
    } else {
        // More of a body still on the HTTP/1 connection, or a current-thread
        // runtime (tests), which cannot block in place.
        let mut job = tokio::task::spawn_blocking(run);
        let joined = match write_deadline {
            Some(d) => match tokio::time::timeout_at(d, &mut job).await {
                Ok(j) => j,
                Err(_) if slow() => job.await,
                Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")),
            },
            None => job.await,
        };
        match joined {
            Ok(f) => f,
            Err(err) if err.is_panic() => return Err(panicked(err.into_panic())),
            Err(_) => {
                veer_gocompat::log::printf!("http: panic serving {remote}: handler cancelled");
                return Err(io::Error::other("handler cancelled"));
            }
        }
    };
    let exact = match f.framing {
        Framing::Length(n) => Some(n),
        Framing::NoBody => Some(0),
        Framing::Chunked | Framing::Close => None,
    };
    if let Some(timers) = timers.as_ref().filter(|_| slow() || f.file.is_some()) {
        timers.set(Phase::Sending { since: Instant::now() });
    }
    let data = if f.body.is_empty() { None } else { Some(Bytes::from(f.body)) };
    let file = f.file.map(|file| FileSender { file: file.file, left: file.len, reading: None, timers });
    if let DoneGuard::H2(streams, id) = &done {
        streams.sending(*id);
    }
    let mut res = hyper::Response::new(RespBody { data, file, exact, _done: Some(done) });
    *res.status_mut() = StatusCode::from_u16(f.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let headers = res.headers_mut();
    for (key, values) in f.header.iter() {
        let Ok(name) = HeaderName::from_bytes(key.to_ascii_lowercase().as_bytes()) else { continue };
        for v in values {
            let v: String = v.chars().map(|c| if c == '\r' || c == '\n' { ' ' } else { c }).collect();
            if let Ok(value) = HeaderValue::from_str(trim_string(&v)) {
                headers.append(name.clone(), value);
            }
        }
    }
    if !info.h2 {
        set_reason(&mut res, f.status);
    }
    Ok(res)
}

#[allow(clippy::too_many_arguments)]
async fn serve_http1<IO>(
    shared: &Arc<Shared>,
    io: IO,
    remote: SocketAddr,
    peer: Option<UnixPeer>,
    local: Option<SocketAddr>,
    tls: Option<TlsState>,
    handler: BoxHandler,
    mut state: watch::Receiver<u8>,
    idle: Arc<Idle>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let params = shared.cfg.params;
    let timers = ConnTimers::new(idle);
    let info = Arc::new(ConnInfo { remote, peer, local, tls, params, handler, uploads: Arc::clone(&shared.uploads), h2: false });
    let svc_timers = Arc::clone(&timers);
    let service = hyper::service::service_fn(move |req| {
        let start = svc_timers.request_start();
        svc_timers.set(Phase::InRequest { header_done: Instant::now() });
        let done = DoneGuard::H1(Arc::clone(&svc_timers));
        handle(req, Arc::clone(&info), start, done)
    });
    let max = params.max_header() + 4096;
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(None)
        .title_case_headers(true)
        .half_close(true)
        .max_headers(512)
        .max_header_size(max)
        .max_buf_size(max + 8192);
    let conn = builder.serve_connection(TokioIo::new(TimedIo { inner: io, timers: Arc::clone(&timers) }), service);
    tokio::pin!(conn);
    let mut graceful = false;
    loop {
        if !graceful && *state.borrow() == STATE_SHUTDOWN {
            if timers.fresh() {
                return;
            }
            conn.as_mut().graceful_shutdown();
            graceful = true;
        }
        if *state.borrow() == STATE_CLOSED {
            return;
        }
        // Registered before the deadline is read, so no phase change is
        // missed in between.
        let changed = timers.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let deadline = timers.deadline(&params);
        tokio::select! {
            _ = conn.as_mut() => return,
            _ = async { match deadline { Some(d) => tokio::time::sleep_until(d).await, None => std::future::pending().await } } => {
                if timers.deadline(&params).map(|d| d <= Instant::now()).unwrap_or(false) {
                    return;
                }
            }
            _ = changed => {}
            r = state.changed() => {
                if r.is_err() {
                    return;
                }
                if graceful && timers.fresh() {
                    return;
                }
            }
        }
        if graceful && timers.fresh() {
            return;
        }
    }
}

async fn serve_http2<IO>(
    shared: &Arc<Shared>,
    io: IO,
    remote: SocketAddr,
    local: Option<SocketAddr>,
    tls: TlsState,
    handler: BoxHandler,
    mut state: watch::Receiver<u8>,
    idle: Arc<Idle>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let params = shared.cfg.params;
    let info = Arc::new(ConnInfo { remote, peer: None, local, tls: Some(tls), params, handler, uploads: Arc::clone(&shared.uploads), h2: true });
    let streams = Streams::new(idle);
    let svc_streams = Arc::clone(&streams);
    let service = hyper::service::service_fn(move |req| handle(req, Arc::clone(&info), Instant::now(), svc_streams.begin()));
    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder.timer(TokioTimer::new()).max_concurrent_streams(H2_MAX_STREAMS).max_header_list_size((params.max_header() + 10 * 32) as u32);
    let conn = builder.serve_connection(TokioIo::new(WatchedIo { inner: io, streams: Arc::clone(&streams) }), service);
    tokio::pin!(conn);
    let mut told = None;
    loop {
        if told.is_none() && *state.borrow() == STATE_SHUTDOWN {
            conn.as_mut().graceful_shutdown();
            told = Some(Instant::now());
        }
        if *state.borrow() == STATE_CLOSED {
            return;
        }
        let changed = streams.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let due = streams.due(&params, told);
        tokio::select! {
            _ = conn.as_mut() => return,
            _ = async { match due { Some(d) => tokio::time::sleep_until(d).await, None => std::future::pending().await } } => {
                if streams.due(&params, told).is_some_and(|d| d <= Instant::now()) {
                    if told.is_some() {
                        return;
                    }
                    conn.as_mut().graceful_shutdown();
                    told = Some(Instant::now());
                }
            }
            _ = changed => {}
            r = state.changed() => {
                if r.is_err() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Idle connections make room first. A client that opens many gives them
    /// up for others, and not the other way round.
    #[tokio::test]
    async fn a_full_server_closes_idle_connections_then_those_of_the_client_with_the_most() {
        let addr = |text: &str| client_of(&SocketAddr::new(text.parse().unwrap(), 1));
        assert_eq!(addr("2001:db8:1:2:3:4:5:6"), addr("2001:db8:1:2::1"));
        assert_ne!(addr("2001:db8:1:2::1"), addr("2001:db8:1:3::1"));
        assert_eq!(addr("::ffff:192.0.2.1"), addr("192.0.2.1"));

        let (many, few, new) = (addr("192.0.2.1"), addr("192.0.2.2"), addr("192.0.2.3"));
        let mut conns = Conns::default();
        let open = |conns: &mut Conns, client: IpAddr, id: u64| {
            if !conns.admit(client, 5) {
                return None;
            }
            let task = tokio::spawn(std::future::pending::<()>());
            conns.open.insert(id, (task.abort_handle(), Idle::new()));
            conns.clients.entry(client).or_default().push(id);
            Some(task)
        };
        let ids = |conns: &Conns, client: IpAddr| conns.clients.get(&client).cloned().unwrap_or_default();
        let first = open(&mut conns, many, 1).unwrap();
        for id in 2..=5 {
            open(&mut conns, many, id).unwrap();
        }
        assert!(open(&mut conns, many, 6).is_none(), "the client's own busy connections are not traded");
        for id in 7..=8 {
            assert!(open(&mut conns, few, id).is_some(), "{id}");
        }
        assert!(first.await.unwrap_err().is_cancelled());
        assert_eq!((ids(&conns, many), ids(&conns, few), conns.open.len()), (vec![3, 4, 5], vec![7, 8], 5));
        assert!(open(&mut conns, few, 9).is_none(), "3 and 2 stay as they are");

        let now = Instant::now();
        let waits = |conns: &Conns, id: u64, seconds: u64| conns.open[&id].1.set(Some(now - Duration::from_secs(seconds)));
        waits(&conns, 7, 9);
        waits(&conns, 4, 1);
        waits(&conns, 5, 2);
        assert!(open(&mut conns, few, 10).is_some());
        assert_eq!((ids(&conns, many), ids(&conns, few)), (vec![3, 4], vec![7, 8, 10]), "the longest idle of the client with the most");
        assert!(open(&mut conns, few, 11).is_some());
        assert_eq!((ids(&conns, many), ids(&conns, few)), (vec![3, 4], vec![8, 10, 11]), "its own idle one, not that of a client with fewer");
        assert!(open(&mut conns, new, 12).is_some());
        assert_eq!((ids(&conns, many), ids(&conns, few)), (vec![3], vec![8, 10, 11]), "an idle one before a busy one of the client with the most");
        assert!(open(&mut conns, new, 13).is_some());
        assert_eq!((ids(&conns, few), ids(&conns, new)), (vec![10, 11], vec![12, 13]));
        for id in [10, 11] {
            conns.remove(id, few);
        }
        assert!(!conns.clients.contains_key(&few));
        assert!(open(&mut conns, many, 14).is_some());
    }

    /// When an HTTP/2 connection is told to go and when it is closed, in
    /// seconds. Data of a stream that ended may still wait for a slow
    /// client: what is written counts, not what was handed over.
    #[test]
    fn an_h2_connection_ends_when_nothing_on_it_moves() {
        let params = ServerParams { idle_timeout: Some(Duration::from_secs(120)), write_timeout: Some(Duration::from_secs(30)), ..Default::default() };
        let begin = Instant::now();
        let at = |n: u64| begin + Duration::from_secs(n);
        let due = |open: usize, sending: &[u64], (ended, written): (u64, u64), told: Option<u64>| {
            let sending = sending.iter().enumerate().map(|(id, since)| (id as u64, at(*since))).collect();
            let state = StreamsState { next: 9, open, ended: at(ended), written: at(written), sending };
            let streams = Streams { state: Mutex::new(state), changed: Notify::new(), idle: Idle::new() };
            streams.due(&params, told.map(at)).map(|due| due.duration_since(begin).as_secs())
        };
        // Nothing open: told after the idle time, closed a second later.
        assert_eq!(due(0, &[], (10, 5), None), Some(130));
        assert_eq!(due(0, &[], (10, 130), Some(130)), Some(131));
        // The rest of the last answer is still on its way.
        assert_eq!(due(0, &[], (129, 140), Some(130)), Some(141));
        // A handler at work is waited for, however long it takes.
        assert_eq!((due(1, &[], (0, 0), None), due(1, &[], (0, 0), Some(500))), (None, None));
        assert_eq!(due(2, &[100], (0, 100), Some(130)), None);
        // An answer has 30 s for each part. One that is stuck has the client
        // told, and the connection closed once the others are out as well.
        assert_eq!(due(2, &[100, 129], (0, 129), None), Some(130));
        assert_eq!(due(2, &[100, 129], (0, 129), Some(130)), Some(159));
        assert_eq!(due(1, &[100], (200, 150), Some(130)), Some(230));
        assert_eq!(due(1, &[100], (200, 215), Some(130)), Some(245));
    }
}
