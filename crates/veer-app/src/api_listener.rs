//! Port of internal/app/api_listener.go: the panel's listener, the
//! web_tls protocol split and the plain-HTTP guard.
//!
//! With web_tls on, the panel port takes both protocols: the first byte of
//! a connection tells them apart (0x16 opens a TLS handshake; the server
//! in [`crate::gohttp::server`] waits up to 10 s for it). Plain HTTP is
//! still served to clients on this host (loopback, or a connection from
//! one of the host's own addresses), so deploy.sh's readiness probe, a
//! local WHMCS and a reverse proxy in front of the panel keep working. A
//! remote browser is sent to https; any other remote request is refused.
//!
//! A relay on this host makes remote clients look local, so two kinds of
//! local request count as remote too: one with forwarding headers
//! (served only when the proxy says its client used HTTPS), and any
//! request while one of Veer's own TCP forwards relays clients to the
//! panel port (/healthz and /readyz still served).
//!
//! `Shutdown` stops accepting, closes connections that have not sent a
//! request at once (Go: apiFreshConns), lets requests in flight finish.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;

use crate::api::write_json;
use crate::api_tls::PanelTls;
use crate::gohttp::server::{Server, ServerConfig, ServerParams, TlsSetup};
use crate::gohttp::{self, BoxHandler, Request, ResponseWriter};
use crate::gosync::{Mutex, RwLock};

/// Go `apiPlainRefusalLogGap`.
pub const API_PLAIN_REFUSAL_LOG_GAP: Duration = Duration::from_secs(60);

/// Go `apiServer`: the running panel.
#[derive(Clone)]
pub struct ApiServer {
    /// The panel and API over TCP; none in a build without the network
    /// API (crate::edition::NET_API).
    server: Option<Server>,
    /// The local API socket (crate::api_local), when it started.
    local: Option<Server>,
}

impl ApiServer {
    /// Go `Shutdown(ctx)` with the context's deadline; the local socket
    /// shuts down with it.
    pub async fn shutdown(&self, timeout: Duration) -> Result<(), String> {
        let local = async {
            match &self.local {
                Some(local) => local.shutdown(timeout).await,
                None => Ok(()),
            }
        };
        let tcp = async {
            match &self.server {
                Some(server) => server.shutdown(timeout).await,
                None => Ok(()),
            }
        };
        let (tcp, local) = tokio::join!(tcp, local);
        tcp.and(local)
    }

    /// Go `Close`.
    pub fn close(&self) {
        if let Some(server) = &self.server {
            server.close();
        }
        if let Some(local) = &self.local {
            local.close();
        }
    }

    /// The local API socket's server alone: a build without the network
    /// API.
    pub fn local_only(local: Option<Server>) -> ApiServer {
        ApiServer { server: None, local }
    }

    /// Adds the local API socket's server.
    pub fn with_local(mut self, local: Option<Server>) -> ApiServer {
        self.local = local;
        self
    }

    /// Whether the local API socket is served.
    pub fn serves_local(&self) -> bool {
        self.local.is_some()
    }

    /// The TCP listener's address (tests). Panics without one.
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.server.as_ref().expect("the API listens on TCP").local_addr()
    }

    /// Open connections over TCP (tests).
    pub fn open_connections(&self) -> usize {
        self.server.as_ref().map_or(0, Server::open_connections)
    }
}

pub type PanelRelayFn = Arc<dyn Fn() -> String + Send + Sync>;

/// Go `serveAPIListener`: serves `handler` on `listener`, over HTTPS and
/// plain HTTP when `panel` is set. Runs on the current tokio runtime.
pub fn serve_api_listener(
    listener: std::net::TcpListener,
    handler: BoxHandler,
    panel: Option<Arc<PanelTls>>,
    panel_relay: Option<PanelRelayFn>,
    params: ServerParams,
) -> Result<ApiServer> {
    let cfg = match &panel {
        None => ServerConfig { params, plain_handler: handler, tls: None },
        Some(panel) => {
            let guard = new_api_plain_http_guard(Arc::clone(&handler), Some(Arc::clone(panel)), panel_relay);
            let before_handshake = {
                let panel = Arc::clone(panel);
                Some(Arc::new(move || panel.refresh()) as Arc<dyn Fn() + Send + Sync>)
            };
            ServerConfig {
                params,
                plain_handler: guard,
                tls: Some(TlsSetup { config: Arc::clone(&panel.config), handler, before_handshake }),
            }
        }
    };
    let server = Server::serve(listener, cfg)?;
    Ok(ApiServer { server: Some(server), local: None })
}

type LocalOverride = Arc<dyn Fn(&Request) -> bool + Send + Sync>;

static API_PLAIN_REQUEST_IS_LOCAL_OVERRIDE: RwLock<Option<LocalOverride>> = RwLock::new(None);

/// Replaces `apiPlainRequestIsLocal` (Go tests assign the variable);
/// `None` restores it.
pub fn set_api_plain_request_is_local(f: Option<LocalOverride>) {
    *API_PLAIN_REQUEST_IS_LOCAL_OVERRIDE.write() = f;
}

/// Go `apiPlainRequestIsLocal`: loopback, or the connection's own local
/// address.
pub fn api_plain_request_is_local(r: &Request) -> bool {
    if let Some(f) = API_PLAIN_REQUEST_IS_LOCAL_OVERRIDE.read().clone() {
        return f(r);
    }
    let Some(remote) = api_addr_ip(&r.remote_addr) else { return false };
    if veer_sys::goip::is_loopback(&remote) {
        return true;
    }
    match r.local_addr {
        Some(local) => api_addr_ip(&crate::gohttp::server::go_addr_string(&local)).map(|l| veer_sys::goip::ip_equal(&remote, &l)).unwrap_or(false),
        None => false,
    }
}

/// Go `apiAddrIP`: the IP of "host:port" (or of a bare host), in its
/// 4-byte form when it has one.
pub fn api_addr_ip(addr: &str) -> Option<IpAddr> {
    let host = match gohttp::split_host_port(addr) {
        Ok((host, _)) => host,
        Err(_) => addr.to_string(),
    };
    veer_sys::goip::parse_ip(&host).map(|ip| veer_sys::goip::canonical(&ip))
}

/// Go `apiPlainUnauthenticatedPaths`.
fn api_plain_unauthenticated_path(path: &str) -> bool {
    path == "/healthz" || path == "/readyz"
}

/// Go `apiPlainRelayHeaders`.
const API_PLAIN_RELAY_HEADERS: [&str; 5] = ["Forwarded", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Real-Ip"];

/// Go `apiPlainRequestRelayed`: whether a proxy relayed `r`, and whether
/// it says its client used HTTPS.
pub fn api_plain_request_relayed(r: &Request) -> (bool, bool) {
    if !API_PLAIN_RELAY_HEADERS.iter().any(|name| !r.header.values(name).is_empty()) {
        return (false, false);
    }
    let proto = r.header.get("X-Forwarded-Proto");
    if !proto.is_empty() {
        let first = proto.split(',').next().unwrap_or("");
        return (true, veer_gocompat::strings::equal_fold(crate::config::go_trim_space(first), "https"));
    }
    let forwarded = r.header.get("Forwarded");
    if !forwarded.is_empty() {
        let first = forwarded.split(',').next().unwrap_or("");
        for pair in first.split(';') {
            if let Some((key, value)) = crate::config::go_trim_space(pair).split_once('=') {
                if veer_gocompat::strings::equal_fold(key, "proto") {
                    let v = crate::config::go_trim_space(value).trim_matches('"');
                    return (true, veer_gocompat::strings::equal_fold(v, "https"));
                }
            }
        }
    }
    (true, false)
}

/// Go `apiPlainHTTPRefusal`: why the panel refuses `r` over plain HTTP, or
/// "" when it serves it.
pub fn api_plain_http_refusal(r: &Request, panel_relay: Option<&PanelRelayFn>) -> String {
    if !api_plain_request_is_local(r) {
        return "from a remote client".into();
    }
    let (relayed, https) = api_plain_request_relayed(r);
    if relayed && !https {
        if api_plain_unauthenticated_path(&r.url.path) {
            return String::new();
        }
        return "relayed by a proxy on this host for a client that did not use HTTPS".into();
    }
    if let Some(relay_fn) = panel_relay {
        let relay = relay_fn();
        if !relay.is_empty() && !api_plain_unauthenticated_path(&r.url.path) {
            return format!("from this host while its {relay} relays clients to the panel port, so local connections may come from anywhere");
        }
    }
    String::new()
}

/// Go `newAPIPlainHTTPGuard`.
pub fn new_api_plain_http_guard(next: BoxHandler, panel: Option<Arc<PanelTls>>, panel_relay: Option<PanelRelayFn>) -> BoxHandler {
    let last_log: Mutex<Option<Instant>> = Mutex::new(None);
    Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
        let refusal = api_plain_http_refusal(r, panel_relay.as_ref());
        if refusal.is_empty() {
            next.serve_http(w, r);
            return;
        }
        {
            let mut last = last_log.lock();
            if last.map(|t| t.elapsed() >= API_PLAIN_REFUSAL_LOG_GAP).unwrap_or(true) {
                *last = Some(Instant::now());
                veer_gocompat::log::printf!(
                    "web server: plain HTTP {} {} from {} refused ({refusal}); the panel serves remote clients over HTTPS only",
                    r.method,
                    r.url.path_for_log(),
                    r.remote_addr
                );
            }
        }
        w.header().set("Cache-Control", "no-store");
        if r.method == "GET" || r.method == "HEAD" {
            let target = api_plain_redirect_target(r, panel.as_deref());
            if !target.is_empty() {
                gohttp::redirect(w, r, &target, 308);
                return;
            }
        }
        write_json(w, 400, &crate::api::string_map(&[("error", "this panel accepts remote requests over HTTPS only")]));
    })
}

/// Go `apiPlainRedirectTarget`: the https URL a refused GET is sent to, or
/// "" for none.
pub fn api_plain_redirect_target(r: &Request, panel: Option<&PanelTls>) -> String {
    let uri = r.url.request_uri();
    if !r.host.is_empty() && crate::api_tls::panel_covers_host(panel, &api_host_name(&r.host)) {
        return format!("https://{}{uri}", r.host);
    }
    let Some(local) = r.local_addr else { return String::new() };
    let local = crate::gohttp::server::go_addr_string(&local);
    let Ok((host, port)) = gohttp::split_host_port(&local) else { return String::new() };
    let Some(ip) = veer_sys::goip::parse_ip(&host) else { return String::new() };
    if veer_sys::goip::is_loopback(&ip) || veer_sys::goip::is_unspecified(&ip) {
        return String::new();
    }
    let ip = veer_sys::goip::canonical(&ip);
    format!("https://{}{uri}", gohttp::join_host_port(&veer_sys::goip::ip_string(&ip), &port))
}

/// Go `apiHostName`: a Host header without its port.
pub fn api_host_name(hostport: &str) -> String {
    if let Ok((host, _)) = gohttp::split_host_port(hostport) {
        return host;
    }
    let s = hostport.strip_prefix('[').unwrap_or(hostport);
    s.strip_suffix(']').unwrap_or(s).to_string()
}

#[cfg(test)]
pub(crate) mod tests;
