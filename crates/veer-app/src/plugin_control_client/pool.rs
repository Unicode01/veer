//! Connections kept for a moment after a `net.http.request` that asked for
//! it (`reuse_connection`, `control.http_keep_alive.v1`), so that a file
//! fetched in parts does not pay for a name lookup, a TCP and a TLS
//! handshake per part.
//!
//! A connection goes back only to the plugin that opened it, for the same
//! origin, reached the same way: interface (and its index: an interface
//! made anew under the same name is another one), source address,
//! resolvers, proxy with its credentials, and TLS trust. There are few of
//! them, they are kept for seconds, and the thread that drops them runs
//! only while there are any.

use std::net::IpAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use crate::gosync::Mutex;

use super::http::Connection;
use super::proxy::PluginControlHTTPProxy;
use super::url::GoUrl;
use super::{plugin_control_http_origin, PluginControlHTTPRequest};

/// How long an unused connection is kept. Servers close theirs after 15 s
/// or more, so one that is taken again is nearly always still open.
const IDLE: Duration = Duration::from_secs(10);
/// No connection is used longer than this: names and routes change.
const LIFETIME: Duration = Duration::from_secs(300);
const MAX_IDLE: usize = 8;
const MAX_IDLE_PER_KEY: usize = 2;

/// Everything that decides where a request ends up and who it trusts.
#[derive(Clone, PartialEq, Eq)]
pub struct PoolKey {
    plugin: String,
    origin: String,
    server_name: String,
    interface: String,
    interface_index: u32,
    namespace: String,
    source_ip: Option<IpAddr>,
    resolver: Option<(IpAddr, i64)>,
    resolvers: Vec<(IpAddr, i64)>,
    dns_transport: String,
    proxy: Option<PluginControlHTTPProxy>,
    /// SHA-256 over `ca_pem`, `client_cert_pem` and `client_key_pem`.
    tls: [u8; 32],
}

impl PoolKey {
    /// The key of `req`, or `None` when its connection is not kept: the
    /// request did not ask for it, or is not one that may be sent again
    /// when a kept connection turns out to be closed.
    pub fn of(req: &PluginControlHTTPRequest, url: &GoUrl) -> Option<PoolKey> {
        if !req.reuse_connection || req.plugin.is_empty() || !matches!(req.method.as_str(), "GET" | "HEAD") {
            return None;
        }
        let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
        for part in [&req.ca_pem, &req.client_cert_pem, &req.client_key_pem] {
            digest.update(&(part.len() as u64).to_be_bytes());
            digest.update(part);
        }
        let mut tls = [0u8; 32];
        tls.copy_from_slice(digest.finish().as_ref());
        Some(PoolKey {
            plugin: req.plugin.clone(),
            origin: plugin_control_http_origin(url),
            server_name: req.server_name.clone(),
            interface: req.interface.clone(),
            interface_index: if req.namespace.is_empty() { interface_index(&req.interface) } else { 0 },
            namespace: req.namespace.clone(),
            source_ip: req.source_ip,
            resolver: req.resolver_ip.map(|ip| (ip, req.resolver_port)),
            resolvers: req.resolvers.clone(),
            dns_transport: req.dns_transport.clone(),
            proxy: req.proxy.clone(),
            tls,
        })
    }
}

#[cfg(target_os = "linux")]
fn interface_index(name: &str) -> u32 {
    veer_ebpf::netlink::ifindex(name).unwrap_or(0) as u32
}

#[cfg(not(target_os = "linux"))]
fn interface_index(_name: &str) -> u32 {
    0
}

struct Idle {
    key: PoolKey,
    connection: Connection,
    until: Instant,
}

#[derive(Default)]
struct State {
    /// Oldest first.
    idle: Vec<Idle>,
    reaper: bool,
}

pub struct HttpPool {
    state: Mutex<State>,
    idle: Duration,
}

impl HttpPool {
    pub fn new() -> Arc<HttpPool> {
        HttpPool::with_idle(IDLE)
    }

    pub fn with_idle(idle: Duration) -> Arc<HttpPool> {
        Arc::new(HttpPool { state: Mutex::default(), idle })
    }

    /// The connection used last for `key` that is still open and whose
    /// peer `allowed` still takes: what the plugin may reach can have
    /// changed since.
    pub fn take(&self, key: &PoolKey, allowed: impl Fn(IpAddr) -> bool) -> Option<Connection> {
        loop {
            let mut idle = {
                let mut state = self.state.lock();
                let at = state.idle.iter().rposition(|idle| idle.key == *key)?;
                state.idle.remove(at)
            };
            if idle.until > Instant::now() && allowed(idle.connection.peer()) && idle.connection.is_open() {
                return Some(idle.connection);
            }
        }
    }

    /// Keeps `connection` for the next request with `key`.
    pub fn put(self: &Arc<Self>, key: PoolKey, connection: Connection) {
        let now = Instant::now();
        let until = (now + self.idle).min(connection.opened() + LIFETIME);
        if until <= now {
            return;
        }
        // What has to go is closed after the lock is released.
        let mut closed = Vec::new();
        let start = {
            let mut state = self.state.lock();
            state.idle.push(Idle { key, connection, until });
            let key = &state.idle[state.idle.len() - 1].key;
            if state.idle.iter().filter(|idle| idle.key == *key).count() > MAX_IDLE_PER_KEY {
                let at = state.idle.iter().position(|idle| idle.key == *key).unwrap_or(0);
                closed.push(state.idle.remove(at));
            } else if state.idle.len() > MAX_IDLE {
                closed.push(state.idle.remove(0));
            }
            !std::mem::replace(&mut state.reaper, true)
        };
        drop(closed);
        if start {
            let pool = Arc::downgrade(self);
            if std::thread::Builder::new().name("veer-http-idle".to_string()).stack_size(256 << 10).spawn(move || reap(pool)).is_err() {
                // Nobody would close them in time.
                let mut state = self.state.lock();
                state.reaper = false;
                let closed = std::mem::take(&mut state.idle);
                drop(state);
                drop(closed);
            }
        }
    }

    /// Closes what `plugin` left: it was disabled or removed.
    pub fn close_plugin(&self, plugin: &str) {
        let mut state = self.state.lock();
        let (closed, kept) = std::mem::take(&mut state.idle).into_iter().partition::<Vec<_>, _>(|idle| idle.key.plugin == plugin);
        state.idle = kept;
        drop(state);
        drop(closed);
    }

    #[cfg(test)]
    pub fn idle_connections(&self) -> usize {
        self.state.lock().idle.len()
    }
}

/// Closes connections when their time is over, and ends with the last one.
fn reap(pool: Weak<HttpPool>) {
    loop {
        let wait = {
            let Some(pool) = pool.upgrade() else { return };
            let now = Instant::now();
            let mut state = pool.state.lock();
            let (closed, kept) = std::mem::take(&mut state.idle).into_iter().partition::<Vec<_>, _>(|idle| idle.until <= now);
            state.idle = kept;
            let next = state.idle.iter().map(|idle| idle.until).min();
            state.reaper = next.is_some();
            drop(state);
            drop(closed);
            match next {
                Some(next) => next.saturating_duration_since(now),
                None => return,
            }
        };
        std::thread::sleep(wait.max(Duration::from_millis(1)));
    }
}
