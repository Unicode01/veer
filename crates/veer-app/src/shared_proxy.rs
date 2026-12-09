//! Port of internal/app/shared_proxy.go: the shared proxy process
//! (`--shared-proxy --sock S`) that serves the sites: HTTP on TCP 80 (by
//! Host, shared_proxy_http.rs), HTTPS on TCP 443 (by the ClientHello's SNI,
//! passed through), QUIC on UDP 443 (by the Initial's SNI,
//! shared_proxy_quic.rs); its route tables and listeners, per-site stats
//! and the IPC loop.
//!
//! Go's `sp.mu` (an RWMutex held for a whole `applySites`) is split: the
//! route and listener tables are behind a [`RwLock`] that request handlers
//! read briefly, and an async `apply` mutex serializes `applySites`,
//! `closeAll` and the periodic status read, so the status never sees a
//! half-applied configuration (Go's write lock) while listeners are closed
//! and awaited between the phases of an apply.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use tokio::net::TcpStream;
use veer_gocompat::json::GoSlice;
use veer_gocompat::log;
use veer_sys::socketio::Dialer;

use crate::gocontext::Ctx;
use crate::gosync::RwLock;
use crate::ip_family::tcp_listen_network_for_addr;
use crate::listener_set::{stats_send_interval, stats_update_interval, WORKER_STATS_IDLE_SEND_INTERVAL, WORKER_STATS_IDLE_UPDATE_INTERVAL};
use crate::model::{IPCMessage, Site, SiteStatsReport};
use crate::procmgr::Latch;
use crate::runtime_support::{configure_outbound_tcp_dialer, control_bind_to_device};
use crate::shared_site_domain::normalize_shared_site_domain;
use crate::shared_proxy_tls::{peek_shared_proxy_client_hello, PeekReader};
use crate::userspace_accept::{accept_userspace_tcp, TcpBudgetPermit};
use crate::userspace_transparent_dial::configure_transparent_tcp_dialer;
use crate::worker::engine::drain_ticker;
use crate::worker::gonet::{go_dial_tcp, go_listen_tcp, join_host_port, set_go_tcp_conn_options};
use crate::worker::ipc::{run_ipc_loop, signal_context, IpcClient, IpcDialer, IpcFlow, IpcHandler, UnixSocketDialer};
use crate::worker::tcp_relay::proxy_tcp_bidirectional;
use crate::worker::{compute_binary_hash, run_worker_runtime, sorted_int64_set_keys, USERSPACE_TCP_DIAL_TIMEOUT};

pub const SHARED_PROXY_INITIAL_READ_TIMEOUT: Duration = Duration::from_secs(15);
pub const SHARED_PROXY_HTTP_READ_BUFFER_SIZE: usize = 8 * 1024;
pub const SHARED_PROXY_TLS_READ_BUFFER_SIZE: usize = 64 * 1024;
pub const SHARED_PROXY_MAX_HEADER_BYTES: usize = 64 * 1024;
pub const SHARED_PROXY_MAX_HEADER_LINES: usize = 128;
pub const SHARED_PROXY_MAX_TLS_RECORD_BYTES: usize = 16 * 1024;

// ---- stats ----

/// Go `siteStats`.
#[derive(Debug, Default)]
pub struct SiteStats {
    pub active_conns: AtomicI64,
    pub total_conns: AtomicI64,
    pub bytes_in: AtomicI64,
    pub bytes_out: AtomicI64,
    pub speed_in: AtomicI64,
    pub speed_out: AtomicI64,
    last_bytes_in: AtomicI64,
    last_bytes_out: AtomicI64,
}

impl SiteStats {
    /// Go `updateSpeed`.
    pub fn update_speed(&self) {
        let cur_in = self.bytes_in.load(Ordering::Relaxed);
        let cur_out = self.bytes_out.load(Ordering::Relaxed);
        self.speed_in.store((cur_in - self.last_bytes_in.load(Ordering::Relaxed)).max(0), Ordering::Relaxed);
        self.speed_out.store((cur_out - self.last_bytes_out.load(Ordering::Relaxed)).max(0), Ordering::Relaxed);
        self.last_bytes_in.store(cur_in, Ordering::Relaxed);
        self.last_bytes_out.store(cur_out, Ordering::Relaxed);
    }
}

/// Go `siteStatsMapHasActivity`.
pub fn site_stats_map_has_activity<K>(stats: &BTreeMap<K, Arc<SiteStats>>) -> bool {
    stats.values().any(|ss| ss.active_conns.load(Ordering::Relaxed) > 0)
}

/// Go `sharedProxyApplyResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedProxyApplyResult {
    pub failed_site_ids: Vec<i64>,
    pub failed_listeners: Vec<String>,
    pub active_listener_count: i64,
}

impl SharedProxyApplyResult {
    /// Go `summary`.
    pub fn summary(&self) -> String {
        match self.failed_listeners.len() {
            0 if self.failed_site_ids.is_empty() => String::new(),
            0 => format!("{} site listener(s) unavailable", self.failed_site_ids.len()),
            1 => format!("listener unavailable: {}", self.failed_listeners[0]),
            n => format!("{n} listeners unavailable: {}", self.failed_listeners.join(", ")),
        }
    }
}

// ---- tables ----

/// Go `sharedProxyRoute`; equality compares the stats by identity, as Go's
/// struct comparison compares the pointer.
#[derive(Debug, Clone, Default)]
pub struct SharedProxyRoute {
    pub backend: String,
    pub source_ip: String,
    pub transparent: bool,
    pub stats: Option<Arc<SiteStats>>,
}

impl PartialEq for SharedProxyRoute {
    fn eq(&self, other: &Self) -> bool {
        self.backend == other.backend
            && self.source_ip == other.source_ip
            && self.transparent == other.transparent
            && match (&self.stats, &other.stats) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }
}

/// Go `managedListener`: `done` is closed when the serve loop ended (none:
/// never, Go's nil channel); `cancel` stops it and closes its socket.
#[derive(Debug, Default)]
pub struct ManagedListener {
    pub done: Option<Arc<Latch>>,
    pub iface: String,
    pub addr: String,
    pub cancel: Option<Ctx>,
}

/// Go `managedQUICListener`.
pub type ManagedQuicListener = ManagedListener;

/// Go `listenerKey`.
pub fn listener_key(iface: &str, addr: &str) -> String {
    format!("{iface}\0{addr}")
}

/// The tables Go guarded with `sp.mu`.
#[derive(Debug, Default)]
pub struct SharedProxyState {
    pub route_failures: BTreeSet<i64>,
    pub generation: u64,
    pub listener_sites: BTreeMap<String, BTreeSet<i64>>,
    pub quic_listener_sites: BTreeMap<String, BTreeSet<i64>>,
    pub http_routes: HashMap<String, SharedProxyRoute>,
    pub https_routes: HashMap<String, SharedProxyRoute>,
    pub quic_routes: HashMap<String, SharedProxyRoute>,
    pub listeners: BTreeMap<String, ManagedListener>,
    pub quic_listeners: BTreeMap<String, ManagedQuicListener>,
    pub site_domains: BTreeMap<i64, String>,
    pub domain_stats: BTreeMap<i64, Arc<SiteStats>>,
}

/// Go `sharedProxyEngine`.
#[derive(Debug, Default)]
pub struct SharedProxyEngine {
    pub state: RwLock<SharedProxyState>,
    apply: tokio::sync::Mutex<()>,
}

impl SharedProxyEngine {
    pub fn new(state: SharedProxyState) -> Arc<SharedProxyEngine> {
        Arc::new(SharedProxyEngine { state: RwLock::new(state), apply: tokio::sync::Mutex::new(()) })
    }

    /// The HTTP route for a host (request handlers).
    pub fn http_route(&self, host: &str) -> Option<SharedProxyRoute> {
        self.state.read().http_routes.get(host).cloned()
    }

    /// The HTTPS route for a server name.
    pub fn https_route(&self, sni: &str) -> Option<SharedProxyRoute> {
        self.state.read().https_routes.get(sni).cloned()
    }

    /// The QUIC route for a server name.
    pub fn quic_route(&self, sni: &str) -> Option<SharedProxyRoute> {
        self.state.read().quic_routes.get(sni).cloned()
    }

    /// Go `listenerStatusLocked` with the apply lock held (what Go's read
    /// lock saw).
    pub async fn listener_status(&self) -> (SharedProxyApplyResult, u64, bool) {
        let _apply = self.apply.lock().await;
        let state = self.state.read();
        let has_sites = state.listener_sites.len() + state.quic_listener_sites.len() + state.route_failures.len() > 0;
        (state.listener_status_locked(), state.generation, has_sites)
    }

    /// The site stats reports (Go `sendSiteStats`).
    pub fn site_stats_reports(&self) -> Vec<SiteStatsReport> {
        let state = self.state.read();
        state
            .domain_stats
            .iter()
            .map(|(site_id, ss)| SiteStatsReport {
                site_id: *site_id,
                domain: state.site_domains.get(site_id).cloned().unwrap_or_default(),
                active_conns: ss.active_conns.load(Ordering::Relaxed),
                total_conns: ss.total_conns.load(Ordering::Relaxed),
                bytes_in: ss.bytes_in.load(Ordering::Relaxed),
                bytes_out: ss.bytes_out.load(Ordering::Relaxed),
                speed_in: ss.speed_in.load(Ordering::Relaxed),
                speed_out: ss.speed_out.load(Ordering::Relaxed),
            })
            .collect()
    }

    /// Go `applySites(ctx, sites, generation)`: rebuilds the route tables
    /// (a domain that does not normalize, and two sites routing the same
    /// HTTP or HTTPS domain, fail), keeps the stats of sites that stay
    /// (and of removed sites with live connections), closes the listeners
    /// no longer needed and opens missing or dead ones.
    pub async fn apply_sites(self: &Arc<Self>, parent: &Ctx, sites: &[Site], generation: u64) -> SharedProxyApplyResult {
        let _apply = self.apply.lock().await;

        let mut route_failures = BTreeSet::new();
        let mut seen_routes: HashMap<String, i64> = HashMap::new();
        for s in sites {
            let Ok(domain) = normalize_shared_site_domain(&s.domain) else {
                route_failures.insert(s.id);
                continue;
            };
            for (kind, port) in [("http", s.backend_http), ("https", s.backend_https)] {
                if port == 0 {
                    continue;
                }
                let key = format!("{kind}\0{domain}");
                if let Some(previous) = seen_routes.get(&key) {
                    route_failures.insert(*previous);
                    route_failures.insert(s.id);
                }
                seen_routes.insert(key, s.id);
            }
        }

        let mut new_http = HashMap::new();
        let mut new_https = HashMap::new();
        let mut new_quic = HashMap::new();
        let mut needed: BTreeMap<String, (String, String)> = BTreeMap::new();
        let mut needed_quic: BTreeMap<String, (String, String)> = BTreeMap::new();
        let mut listener_site_ids: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
        let mut quic_listener_site_ids: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
        let mut new_domains = BTreeMap::new();
        let mut new_stats: BTreeMap<i64, Arc<SiteStats>> = BTreeMap::new();

        let to_stop: Vec<ManagedListener> = {
            let mut guard = self.state.write();
            let state = &mut *guard;
            for s in sites {
                let domain = normalize_shared_site_domain(&s.domain).unwrap_or_default();
                new_domains.insert(s.id, domain.clone());
                let stats = state.domain_stats.get(&s.id).cloned().unwrap_or_default();
                new_stats.insert(s.id, stats.clone());
                if route_failures.contains(&s.id) {
                    continue;
                }
                let mut route = SharedProxyRoute { backend: String::new(), source_ip: s.backend_source_ip.clone(), transparent: s.transparent, stats: Some(stats) };
                if s.backend_http > 0 {
                    route.backend = join_host_port(&s.backend_ip, &s.backend_http.to_string());
                    new_http.insert(domain.clone(), route.clone());
                    let addr = join_host_port(&s.listen_ip, "80");
                    let key = listener_key(&s.listen_iface, &addr);
                    needed.insert(key.clone(), (s.listen_iface.clone(), addr));
                    listener_site_ids.entry(key).or_default().insert(s.id);
                }
                if s.backend_https > 0 {
                    route.backend = join_host_port(&s.backend_ip, &s.backend_https.to_string());
                    new_https.insert(domain.clone(), route.clone());
                    let addr = join_host_port(&s.listen_ip, "443");
                    let key = listener_key(&s.listen_iface, &addr);
                    needed.insert(key.clone(), (s.listen_iface.clone(), addr));
                    listener_site_ids.entry(key).or_default().insert(s.id);
                }
                if s.quic && s.backend_https > 0 {
                    new_quic.insert(domain.clone(), route.clone());
                    let addr = join_host_port(&s.listen_ip, "443");
                    let key = listener_key(&s.listen_iface, &addr);
                    needed_quic.insert(key.clone(), (s.listen_iface.clone(), addr));
                    quic_listener_site_ids.entry(key).or_default().insert(s.id);
                }
            }
            for (id, stats) in &state.domain_stats {
                if !new_stats.contains_key(id) && stats.active_conns.load(Ordering::Relaxed) > 0 {
                    new_stats.insert(*id, stats.clone());
                    new_domains.insert(*id, state.site_domains.get(id).cloned().unwrap_or_default());
                }
            }
            state.generation = generation;
            state.route_failures = route_failures.clone();
            state.http_routes = new_http;
            state.https_routes = new_https;
            state.quic_routes = new_quic;
            state.site_domains = new_domains;
            state.domain_stats = new_stats;
            state.listener_sites = listener_site_ids.clone();
            state.quic_listener_sites = quic_listener_site_ids.clone();

            let mut to_stop = Vec::new();
            for (map, wanted, what) in [(&mut state.listeners, &needed, "listener"), (&mut state.quic_listeners, &needed_quic, "QUIC listener")] {
                let keys: Vec<String> = map.keys().filter(|k| !wanted.contains_key(*k)).cloned().collect();
                for key in keys {
                    let ml = map.remove(&key).expect("present");
                    if ml.iface.is_empty() {
                        log::printf!("shared proxy: stopped {what} {}", ml.addr);
                    } else {
                        log::printf!("shared proxy: stopped {what} {} on {}", ml.addr, ml.iface);
                    }
                    to_stop.push(ml);
                }
                // A listener whose serve loop ended is replaced below.
                let dead: Vec<String> = map.iter().filter(|(_, ml)| crate::shared_proxy_health::shared_listener_stopped(ml.done.as_deref())).map(|(k, _)| k.clone()).collect();
                for key in dead {
                    to_stop.push(map.remove(&key).expect("present"));
                }
            }
            to_stop
        };
        close_listeners(to_stop).await;

        let mut failed_site_ids = route_failures;
        let mut failed_listeners = Vec::new();
        for (key, (iface, addr)) in &needed {
            if self.state.read().listeners.contains_key(key) {
                continue;
            }
            let control = control_bind_to_device(iface);
            let ln = go_listen_tcp(tcp_listen_network_for_addr(addr), addr, control.as_ref()).and_then(|ln| Ok(tokio::net::TcpListener::from_std(ln)?));
            let ln = match ln {
                Ok(ln) => ln,
                Err(_) => {
                    failed_site_ids.extend(listener_site_ids.get(key).into_iter().flatten().copied());
                    failed_listeners.push(if iface.is_empty() { addr.clone() } else { format!("{addr} via {iface}") });
                    continue;
                }
            };
            let ctx = parent.child();
            let done = Arc::new(Latch::new());
            self.state.write().listeners.insert(key.clone(), ManagedListener { done: Some(done.clone()), iface: iface.clone(), addr: addr.clone(), cancel: Some(ctx.clone()) });
            let engine = self.clone();
            let http = addr.ends_with(":80");
            tokio::spawn(async move {
                if http {
                    engine.serve_http(&ctx, ln).await;
                } else {
                    engine.serve_https(&ctx, ln).await;
                }
                done.close();
            });
            if iface.is_empty() {
                log::printf!("shared proxy: listening on {addr}");
            } else {
                log::printf!("shared proxy: listening on {addr} via {iface}");
            }
        }
        // QUIC uses UDP 443 and therefore needs a listener separate from
        // HTTPS/TCP.
        for (key, (iface, addr)) in &needed_quic {
            if self.state.read().quic_listeners.contains_key(key) {
                continue;
            }
            let conn = match crate::shared_proxy_quic::listen_shared_proxy_quic(iface, addr) {
                Ok(conn) => conn,
                Err(_) => {
                    failed_site_ids.extend(quic_listener_site_ids.get(key).into_iter().flatten().copied());
                    failed_listeners.push(if iface.is_empty() { format!("UDP {addr}") } else { format!("UDP {addr} via {iface}") });
                    continue;
                }
            };
            let ctx = parent.child();
            let done = Arc::new(Latch::new());
            self.state.write().quic_listeners.insert(key.clone(), ManagedListener { done: Some(done.clone()), iface: iface.clone(), addr: addr.clone(), cancel: Some(ctx.clone()) });
            let engine = self.clone();
            let addr_text = addr.clone();
            tokio::spawn(async move {
                engine.serve_quic(&ctx, conn, &addr_text).await;
                done.close();
            });
            if iface.is_empty() {
                log::printf!("shared proxy: listening for QUIC on {addr}");
            } else {
                log::printf!("shared proxy: listening for QUIC on {addr} via {iface}");
            }
        }
        failed_listeners.sort();
        let state = self.state.read();
        SharedProxyApplyResult {
            failed_site_ids: sorted_int64_set_keys(&failed_site_ids),
            failed_listeners,
            active_listener_count: (state.listeners.len() + state.quic_listeners.len()) as i64,
        }
    }

    /// Go `closeAll`: closes every listener (and waits until their sockets
    /// are closed). Live connections are not touched.
    pub async fn close_all(&self) {
        let _apply = self.apply.lock().await;
        let listeners: Vec<ManagedListener> = {
            let mut state = self.state.write();
            let mut all: Vec<ManagedListener> = std::mem::take(&mut state.listeners).into_values().collect();
            all.extend(std::mem::take(&mut state.quic_listeners).into_values());
            all
        };
        close_listeners(listeners).await;
    }

    /// Go `serveHTTPS`: accepts until the listener's context is cancelled
    /// or the listener fails; each connection takes one unit of the TCP
    /// budget (over it: closed at once).
    pub async fn serve_https(self: &Arc<Self>, ctx: &Ctx, ln: tokio::net::TcpListener) {
        loop {
            let Ok((conn, peer)) = accept_userspace_tcp(ctx, || ln.accept()).await else { return };
            let Some(permit) = TcpBudgetPermit::try_acquire() else { continue };
            set_go_tcp_conn_options(&conn);
            let (engine, ctx) = (self.clone(), ctx.clone());
            tokio::spawn(async move {
                let _permit = permit;
                engine.handle_https_conn(&ctx, conn, peer).await;
            });
        }
    }

    /// Go `handleHTTPSConn`: routes by the ClientHello's server name (15 s
    /// to receive it) and relays the TLS stream unchanged.
    pub async fn handle_https_conn(&self, ctx: &Ctx, mut src: TcpStream, peer: SocketAddr) {
        let (record, prefix) = {
            let mut br = PeekReader::new(&mut src, SHARED_PROXY_TLS_READ_BUFFER_SIZE);
            let record = match tokio::time::timeout(SHARED_PROXY_INITIAL_READ_TIMEOUT, peek_shared_proxy_client_hello(&mut br)).await {
                Ok(Ok(record)) => record,
                _ => return,
            };
            (record, br.into_parts().1)
        };
        let sni = extract_sni(&record);
        if sni.is_empty() {
            return;
        }
        let sni = String::from_utf8_lossy(&sni);
        let sni = veer_gocompat::strings::to_lower(sni.strip_suffix('.').unwrap_or(&sni));
        let Some(route) = self.https_route(&sni) else { return };
        let dst = match dial_shared_proxy_backend(ctx, &route, &peer.ip(), "").await {
            Ok(dst) => dst,
            Err(err) => {
                log::printf!("shared proxy https dial {sni} -> {}: {err:#}", route.backend);
                return;
            }
        };
        let stats = route.stats.clone();
        if let Some(ss) = &stats {
            ss.total_conns.fetch_add(1, Ordering::Relaxed);
            ss.active_conns.fetch_add(1, Ordering::Relaxed);
        }
        proxy_tcp_bidirectional(&dst, &src, &prefix, stats.as_deref().map(|s| &s.bytes_in), stats.as_deref().map(|s| &s.bytes_out)).await;
        if let Some(ss) = &stats {
            ss.active_conns.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Cancels listeners and waits until their serve loops ended.
async fn close_listeners(listeners: Vec<ManagedListener>) {
    for ml in &listeners {
        if let Some(cancel) = &ml.cancel {
            cancel.cancel();
        }
    }
    for ml in listeners {
        if let Some(done) = ml.done {
            if ml.cancel.is_some() {
                done.wait().await;
            }
        }
    }
}

/// The backend dial of the HTTPS and HTTP paths: transparent from the
/// client's address (`configureTransparentTCPDialer` with no outbound
/// interface), or from the site's source address.
pub async fn dial_shared_proxy_backend(ctx: &Ctx, route: &SharedProxyRoute, client: &std::net::IpAddr, out_iface: &str) -> Result<TcpStream> {
    let mut dialer = Dialer::default();
    let network = if route.transparent {
        let (client, backend, out_iface) = (*client, route.backend.clone(), out_iface.to_string());
        let (configured, network) = tokio::task::spawn_blocking(move || {
            let mut dialer = Dialer::default();
            configure_transparent_tcp_dialer(&mut dialer, &client, &backend, &out_iface).map(|network| (dialer, network))
        })
        .await
        .map_err(|err| anyhow!("{err}"))??;
        dialer = configured;
        network
    } else {
        configure_outbound_tcp_dialer(&mut dialer, out_iface, &route.source_ip)?;
        "tcp"
    };
    go_dial_tcp(ctx, &dialer, network, &route.backend, USERSPACE_TCP_DIAL_TIMEOUT).await
}

// ---- parsing helpers ----

/// Go `normalizeSharedProxyClientIP`: the canonical text of an IP (zone
/// dropped), "" when it is none.
pub fn normalize_shared_proxy_client_ip(client_ip: &str) -> String {
    let mut ip = crate::config::go_trim_space(client_ip);
    if ip.is_empty() {
        return String::new();
    }
    if let Some(zone) = ip.find('%') {
        ip = &ip[..zone];
    }
    match veer_sys::goip::parse_ip(ip) {
        Some(ip) => veer_sys::goip::ip_string(&ip),
        None => String::new(),
    }
}

/// Go `normalizeSharedProxyHostHeader`: the lowercase host of a Host
/// header (brackets and port stripped); malformed values are rejected.
pub fn normalize_shared_proxy_host_header(value: &str) -> Result<String> {
    let host = crate::config::go_trim_space(value);
    if host.is_empty() {
        return Err(anyhow!("empty host header"));
    }
    if host.contains([' ', '\t', ',', '/', '\r', '\n']) {
        return Err(anyhow!("invalid host header"));
    }
    if host.starts_with('[') {
        if host.ends_with(']') {
            return Ok(veer_gocompat::strings::to_lower(host.trim_matches(|c| c == '[' || c == ']')));
        }
        return match veer_sys::netutil::split_host_port(host) {
            Ok((parsed, _)) => Ok(veer_gocompat::strings::to_lower(&parsed)),
            Err(_) => Err(anyhow!("invalid host header")),
        };
    }
    let mut host = host.to_string();
    match veer_sys::netutil::split_host_port(&host) {
        Ok((parsed, _)) => host = parsed,
        Err(_) if host.matches(':').count() > 1 => return Err(anyhow!("invalid host header")),
        Err(_) => {}
    }
    let host = crate::config::go_trim_space(&host);
    if host.is_empty() {
        return Err(anyhow!("empty host header"));
    }
    Ok(veer_gocompat::strings::to_lower(host))
}

/// Go `buildSharedProxyForwardingHeaders`: `X-Forwarded-For`, `X-Real-IP`
/// and `Forwarded` lines for the client.
pub fn build_shared_proxy_forwarding_headers(client_ip: &str) -> Vec<String> {
    let client_ip = normalize_shared_proxy_client_ip(client_ip);
    if client_ip.is_empty() {
        return Vec::new();
    }
    let forwarded = if client_ip.contains(':') { format!("for=\"[{client_ip}]\"") } else { format!("for={client_ip}") };
    vec![format!("X-Forwarded-For: {client_ip}"), format!("X-Real-IP: {client_ip}"), format!("Forwarded: {forwarded}")]
}

/// Go `sharedProxyHTTPHeaders`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedProxyHttpHeaders {
    pub lines: Vec<String>,
    pub host: String,
}

/// Go `readSharedProxyHTTPHeaders(br, clientIP)` (the header reader of the
/// former hand-written HTTP proxy; only its tests use it): the request
/// head with the client's forwarding headers replaced by the proxy's.
/// `input` is consumed as Go's 8 KiB `bufio.Reader`.
pub fn read_shared_proxy_http_headers(input: &mut &[u8], client_ip: &str) -> Result<SharedProxyHttpHeaders> {
    let mut result = SharedProxyHttpHeaders::default();
    let (mut total_bytes, mut line_count, mut host_seen) = (0usize, 0usize, false);
    loop {
        let line = match input.iter().position(|&b| b == b'\n') {
            Some(i) if i < SHARED_PROXY_HTTP_READ_BUFFER_SIZE => {
                let (line, rest) = input.split_at(i + 1);
                *input = rest;
                line
            }
            _ if input.len() >= SHARED_PROXY_HTTP_READ_BUFFER_SIZE => return Err(anyhow!("http header line exceeds {SHARED_PROXY_HTTP_READ_BUFFER_SIZE} bytes")),
            _ => return Err(anyhow!("EOF")),
        };
        total_bytes += line.len();
        if total_bytes > SHARED_PROXY_MAX_HEADER_BYTES {
            return Err(anyhow!("http headers exceed {SHARED_PROXY_MAX_HEADER_BYTES} bytes"));
        }
        line_count += 1;
        if line_count > SHARED_PROXY_MAX_HEADER_LINES {
            return Err(anyhow!("http headers exceed {SHARED_PROXY_MAX_HEADER_LINES} lines"));
        }
        let text = String::from_utf8_lossy(line);
        let trimmed = text.trim_end_matches(['\r', '\n']).to_string();
        if trimmed.is_empty() {
            break;
        }
        if result.lines.is_empty() {
            result.lines.push(trimmed);
            continue;
        }
        if let Some(colon) = trimmed.find(':').filter(|&i| i > 0) {
            let name = veer_gocompat::strings::to_lower(crate::config::go_trim_space(&trimmed[..colon]));
            let value = &trimmed[colon + 1..];
            match name.as_str() {
                "host" => {
                    if host_seen {
                        return Err(anyhow!("duplicate host header"));
                    }
                    result.host = normalize_shared_proxy_host_header(value)?;
                    host_seen = true;
                }
                // Drop client-supplied forwarding metadata so only
                // proxy-derived source-address headers reach the backend.
                "x-forwarded-for" | "x-real-ip" | "forwarded" => continue,
                _ => {}
            }
        }
        result.lines.push(trimmed);
    }
    if result.host.is_empty() {
        return Err(anyhow!("missing host header"));
    }
    result.lines.extend(build_shared_proxy_forwarding_headers(client_ip));
    Ok(result)
}

/// Go `peekSharedProxyTLSRecord(br)` (the former single-record peek; only
/// its tests use it).
pub async fn peek_shared_proxy_tls_record<R: tokio::io::AsyncRead + Unpin>(br: &mut PeekReader<R>) -> Result<Vec<u8>> {
    let header = br.peek(5).await.map_err(|err| anyhow!("{}", veer_gocompat::os::io_text(&err)))?.to_vec();
    if header[0] != 0x16 {
        return Err(anyhow!("not a tls handshake record"));
    }
    let record_len = (header[3] as usize) << 8 | header[4] as usize;
    if record_len == 0 {
        return Err(anyhow!("invalid tls record length"));
    }
    if record_len > SHARED_PROXY_MAX_TLS_RECORD_BYTES {
        return Err(anyhow!("tls record exceeds {SHARED_PROXY_MAX_TLS_RECORD_BYTES} bytes"));
    }
    Ok(br.peek(5 + record_len).await.map_err(|err| anyhow!("{}", veer_gocompat::os::io_text(&err)))?.to_vec())
}

/// Go `extractSNI`: the `server_name` (host_name) of a ClientHello record,
/// empty when there is none.
pub fn extract_sni(data: &[u8]) -> Vec<u8> {
    let len = data.len();
    if len < 5 || data[0] != 0x16 {
        return Vec::new();
    }
    let mut pos = 5usize;
    if pos + 4 > len || data[pos] != 0x01 {
        return Vec::new();
    }
    pos += 4;
    if pos + 34 > len {
        return Vec::new();
    }
    pos += 34;
    if pos >= len {
        return Vec::new();
    }
    pos += 1 + data[pos] as usize;
    if pos + 2 > len {
        return Vec::new();
    }
    pos += 2 + ((data[pos] as usize) << 8 | data[pos + 1] as usize);
    if pos >= len {
        return Vec::new();
    }
    pos += 1 + data[pos] as usize;
    if pos + 2 > len {
        return Vec::new();
    }
    let ext_len = (data[pos] as usize) << 8 | data[pos + 1] as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(len);
    while pos + 4 <= ext_end {
        let ext_type = (data[pos] as usize) << 8 | data[pos + 1] as usize;
        let e_len = (data[pos + 2] as usize) << 8 | data[pos + 3] as usize;
        pos += 4;
        if ext_type == 0 {
            if pos + 5 > ext_end {
                break;
            }
            let mut sni_pos = pos + 2;
            if sni_pos >= ext_end {
                break;
            }
            let name_type = data[sni_pos];
            sni_pos += 1;
            if name_type != 0 {
                pos += e_len;
                continue;
            }
            if sni_pos + 2 > ext_end {
                break;
            }
            let name_len = (data[sni_pos] as usize) << 8 | data[sni_pos + 1] as usize;
            sni_pos += 2;
            if sni_pos + name_len > ext_end {
                break;
            }
            return data[sni_pos..sni_pos + name_len].to_vec();
        }
        pos += e_len;
    }
    Vec::new()
}

// ---- the process ----

/// The shared proxy process: engine, IPC and the upgrade state.
pub struct SharedProxyProcess {
    pub engine: Arc<SharedProxyEngine>,
    pub ipc: IpcClient,
    pub hash: String,
    pub ctx: Ctx,
    pending_upgrade: AtomicBool,
    /// Signalled once `pending_upgrade` turns true.
    upgrade_started: tokio::sync::Notify,
}

impl SharedProxyProcess {
    pub fn new(ctx: Ctx, hash: String) -> Arc<SharedProxyProcess> {
        Arc::new(SharedProxyProcess {
            engine: SharedProxyEngine::new(SharedProxyState::default()),
            ipc: IpcClient::default(),
            hash,
            ctx,
            pending_upgrade: AtomicBool::new(false),
            upgrade_started: tokio::sync::Notify::new(),
        })
    }

    async fn send_status(&self, generation: u64, status: &str, error: &str, failed: Vec<i64>) {
        let msg = IPCMessage { r#type: "status".into(), generation, status: status.into(), error: error.into(), failed_site_ids: GoSlice::appended(failed), ..Default::default() };
        let _ = self.ipc.send(&msg).await;
    }

    async fn send_site_stats(&self) {
        let msg = IPCMessage { r#type: "site_stats".into(), site_stats: GoSlice::from_vec(self.engine.site_stats_reports()), ..Default::default() };
        let _ = self.ipc.send(&msg).await;
    }

    /// Go's periodic stats goroutine.
    async fn stats_loop(&self) {
        let start = tokio::time::Instant::now();
        let mut speed_at = start + WORKER_STATS_IDLE_UPDATE_INTERVAL;
        let mut send_at = start + WORKER_STATS_IDLE_SEND_INTERVAL;
        loop {
            let speed_first = speed_at <= send_at;
            tokio::select! {
                _ = self.ctx.done() => return,
                _ = tokio::time::sleep_until(if speed_first { speed_at } else { send_at }) => {}
            }
            let active = {
                let state = self.engine.state.read();
                if speed_first {
                    for ss in state.domain_stats.values() {
                        ss.update_speed();
                    }
                }
                site_stats_map_has_activity(&state.domain_stats)
            };
            if speed_first {
                speed_at = tokio::time::Instant::now() + stats_update_interval(active);
                continue;
            }
            let (result, generation, has_sites) = self.engine.listener_status().await;
            if self.ipc.is_connected() {
                if has_sites && !self.pending_upgrade.load(Ordering::SeqCst) {
                    let status = if result.active_listener_count == 0 { "error" } else { "running" };
                    self.send_status(generation, status, &result.summary(), result.failed_site_ids.clone()).await;
                }
                self.send_site_stats().await;
            }
            send_at = tokio::time::Instant::now() + stats_send_interval(active);
        }
    }

    /// Go's drain checker, ticking only once an upgrade is pending.
    async fn drain_loop(&self, exit: bool) {
        let Some(mut ticker) = drain_ticker(&self.ctx, &self.pending_upgrade, &self.upgrade_started).await else { return };
        loop {
            tokio::select! {
                _ = self.ctx.done() => return,
                _ = ticker.tick() => {}
            }
            let total: i64 = self.engine.state.read().domain_stats.values().map(|ss| ss.active_conns.load(Ordering::Relaxed)).sum();
            if total == 0 {
                log::printf!("shared proxy: binary upgraded and connections drained, exiting");
                if exit {
                    std::process::exit(0);
                }
                self.ctx.cancel();
                return;
            }
        }
    }

    /// Whether a binary upgrade is pending.
    pub fn pending_upgrade(&self) -> bool {
        self.pending_upgrade.load(Ordering::SeqCst)
    }
}

impl IpcHandler for SharedProxyProcess {
    fn handle(&self, msg: IPCMessage) -> impl std::future::Future<Output = IpcFlow> + Send {
        async move {
            match msg.r#type.as_str() {
                "sites_config" => {
                    if !msg.binary_hash.is_empty() && msg.binary_hash != self.hash && !self.pending_upgrade.swap(true, Ordering::SeqCst) {
                        self.upgrade_started.notify_one();
                        log::printf!("shared proxy: binary update detected, closing listeners for new proxy");
                        self.engine.close_all().await;
                    }
                    if self.pending_upgrade.load(Ordering::SeqCst) {
                        log::printf!("shared proxy: pending upgrade, ignoring config update");
                        self.send_status(msg.generation, "draining", "", Vec::new()).await;
                        return IpcFlow::Continue;
                    }
                    log::printf!("shared proxy: updating {} sites", msg.sites.len());
                    let result = self.engine.apply_sites(&self.ctx, &msg.sites, msg.generation).await;
                    if !result.failed_site_ids.is_empty() {
                        let status = if result.active_listener_count == 0 { "error" } else { "running" };
                        self.send_status(msg.generation, status, &result.summary(), result.failed_site_ids.clone()).await;
                    } else if msg.sites.is_empty() {
                        self.send_status(msg.generation, "idle", "", Vec::new()).await;
                    } else {
                        self.send_status(msg.generation, "running", "", Vec::new()).await;
                    }
                    IpcFlow::Continue
                }
                "stop" => {
                    log::printf!("shared proxy: received stop");
                    self.ctx.cancel();
                    self.engine.close_all().await;
                    IpcFlow::Exit
                }
                _ => IpcFlow::Continue,
            }
        }
    }
}

/// Go `runSharedProxy` after the hash; `exit_on_drain` is Go's `os.Exit(0)`
/// once an upgrade drained (tests end the loop instead).
pub async fn run_shared_proxy_with(proxy: Arc<SharedProxyProcess>, dialer: &dyn IpcDialer, exit_on_drain: bool) {
    let stats = {
        let proxy = proxy.clone();
        tokio::spawn(async move { proxy.stats_loop().await })
    };
    let drain = {
        let proxy = proxy.clone();
        tokio::spawn(async move { proxy.drain_loop(exit_on_drain).await })
    };
    let register = IPCMessage { r#type: "register_proxy".into(), binary_hash: proxy.hash.clone(), ..Default::default() };
    run_ipc_loop(&proxy.ctx, dialer, &proxy.ipc, &register, "shared proxy: disconnected from master, reconnecting...", proxy.as_ref()).await;
    proxy.ipc.close_current();
    proxy.engine.close_all().await;
    proxy.ctx.cancel();
    let _ = stats.await;
    let _ = drain.await;
}

/// Go `runSharedProxy(sockPath)`: the shared proxy process.
pub fn run_shared_proxy(sock_path: &str) {
    let dialer = UnixSocketDialer(sock_path.to_string());
    let hash = compute_binary_hash();
    run_worker_runtime(async move {
        let proxy = SharedProxyProcess::new(signal_context(), hash);
        run_shared_proxy_with(proxy, &dialer, true).await;
    });
}

#[cfg(test)]
mod tests;
