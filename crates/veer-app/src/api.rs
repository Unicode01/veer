//! Port of internal/app/api.go, the server half: `startAPI`, the route
//! table of `buildAPIHandlerWithAuth` (every pattern, method check and
//! per-route middleware), the security headers, the authentication failure
//! limiter, the auth/static middlewares, `writeJSON`,
//! `/healthz`, `/readyz` and the embedded WebUI (`//go:embed web`, served
//! like Go's `http.FileServer`).
//!
//! The core routes' handlers (the rest of api.go, group 3d-2) are in
//! [`rules`], [`sites`], [`ranges`], [`egress_nats`], [`workers`] and
//! [`stats`] (shared pieces in [`support`], validation in
//! [`crate::api_validation`]); the area routes (group 3d-3) in [`ipv6`]
//! (with `/api/host-network`), [`managed_networks`], [`reservations`],
//! [`plugin_data`] (the `/api/plugins/` sub-routes and
//! `/api/plugins/reload`), [`plugin_metrics`], [`plugin_packages`],
//! [`plugin_repositories`], [`plugin_audit`], [`plugin_events`] and
//! [`plugin_secrets`]; plugin assets are served by
//! [`crate::plugin_assets`], plugin logs by [`crate::plugin_control_logs`].
//!
//! Handlers are synchronous and run on tokio's blocking pool (see
//! [`crate::gohttp`]), so they call the store and other blocking code
//! directly.

pub mod dataplane;
pub mod devices;
pub mod drops;
pub mod egress_nats;
pub mod ipv6;
pub mod managed_networks;
pub mod plugin_audit;
pub mod plugin_data;
pub mod plugin_events;
pub mod plugin_files;
pub mod plugin_metrics;
pub mod plugin_packages;
pub mod plugin_repositories;
pub mod plugin_secrets;
pub mod ranges;
pub mod reservations;
pub mod rules;
pub mod settings;
#[cfg(feature = "sites")]
pub mod sites;
pub mod stats;
pub mod support;
pub mod workers;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use veer_gocompat::json::{self, GoValue};
use veer_gocompat::time::{GoDuration, GoTime};
use veer_store::Db;

use crate::api_listener::{serve_api_listener, ApiServer};
use crate::api_plugin_install_policy::plugin_installation_policy_middleware;
use crate::api_pprof::register_pprof_handlers;
use crate::api_tls::setup_panel_tls;
use crate::config::{go_trim_space, normalize_web_bind};
use crate::edition;
use crate::gohttp::fs::{EmbedFs, EmbeddedFile, FileServer};
use crate::gohttp::mux::ServeMux;
use crate::gohttp::server::ServerParams;
use crate::gohttp::{self, BoxHandler, Handler, Request, ResponseWriter};
use crate::gosync::Mutex;
use crate::host_settings::{ApiHost, HostSettings};
use crate::management_token::management_token_matches;
use crate::model::Config;
use crate::procmgr::ProcessManager;
use crate::read_only_keys::ReadOnlyKeys;
use crate::web_auth::{
    go_fields, load_or_create_web_session_key, log_web_auth_startup, new_web_auth, web_auth_state_from_request, WebAccess, WebAuth,
    WebAuthOptions, WEB_AUTH_REASON_HEADER,
};

pub const API_SERVER_READ_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
pub const API_SERVER_READ_TIMEOUT: Duration = Duration::from_secs(30);
pub const API_SERVER_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
pub const API_SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub const API_SERVER_MAX_HEADER_BYTES: usize = 64 << 10;
pub const API_AUTH_FAILURE_LIMIT: i64 = 10;
pub const API_AUTH_FAILURE_WINDOW: GoDuration = GoDuration::MINUTE;
pub const API_AUTH_FAILURE_MAX_CLIENTS: usize = 4096;

/// How many TCP connections the panel serves at a time: an eighth of the
/// files the process may open and one for 4 MiB of memory, 32 to 512.
fn api_server_max_conns() -> usize {
    let files = crate::userspace_limits::userspace_listener_limit() as usize;
    let memory = match veer_sys::kernelcap::detect_adaptive_map_total_memory() {
        0 => usize::MAX,
        bytes => (bytes >> 22) as usize,
    };
    files.min(memory).clamp(32, 512)
}

/// The `http.Server` parameters of `startAPI`.
pub fn api_server_params() -> ServerParams {
    ServerParams {
        read_header_timeout: Some(API_SERVER_READ_HEADER_TIMEOUT),
        read_timeout: Some(API_SERVER_READ_TIMEOUT),
        write_timeout: Some(API_SERVER_WRITE_TIMEOUT),
        idle_timeout: Some(API_SERVER_IDLE_TIMEOUT),
        max_header_bytes: API_SERVER_MAX_HEADER_BYTES,
        max_conns: api_server_max_conns(),
    }
}

// ---- the embedded WebUI ----

include!(concat!(env!("OUT_DIR"), "/web_files.rs"));

/// Go `webFS` under `web/` (`fs.Sub(webFS, "web")`).
pub fn web_fs() -> EmbedFs {
    EmbedFs::new(WEB_FILES)
}

// ---- the authentication failure limiter ----

#[derive(Debug, Clone)]
struct ApiAuthFailureEntry {
    failures: i64,
    window_start: GoTime,
}

/// Go `apiAuthFailureLimiter`: failures per client within a window,
/// bounded at 4096 clients.
pub struct ApiAuthFailureLimiter {
    entries: Mutex<HashMap<String, ApiAuthFailureEntry>>,
    now: Mutex<Arc<dyn Fn() -> GoTime + Send + Sync>>,
}

impl Default for ApiAuthFailureLimiter {
    fn default() -> Self {
        ApiAuthFailureLimiter::new()
    }
}

/// Go `apiAuthLimiterKey`: an IPv4 address, the /64 of an IPv6 address,
/// or anything else as is.
pub fn api_auth_limiter_key(client: &str) -> String {
    let Some(ip) = veer_sys::goip::parse_ip(client) else { return client.to_string() };
    if let Some(v4) = veer_sys::goip::to4(&ip) {
        return v4.to_string();
    }
    match veer_sys::goip::ip_mask(&ip, 64, 128) {
        Some(masked) => format!("{}/64", veer_sys::goip::ip_string(&masked)),
        None => client.to_string(),
    }
}

impl ApiAuthFailureLimiter {
    /// Go `newAPIAuthFailureLimiter`.
    pub fn new() -> ApiAuthFailureLimiter {
        ApiAuthFailureLimiter { entries: Mutex::new(HashMap::new()), now: Mutex::new(Arc::new(GoTime::now)) }
    }

    /// Replaces the clock (Go `limiter.now`).
    pub fn set_now(&self, now: Arc<dyn Fn() -> GoTime + Send + Sync>) {
        *self.now.lock() = now;
    }

    fn now(&self) -> GoTime {
        let now = Arc::clone(&self.now.lock());
        now()
    }

    /// Go `allowFailure`: counts one failure and reports whether the client
    /// is still within its limit (else how long until it is).
    pub fn allow_failure(&self, client: &str) -> (bool, GoDuration) {
        let client = api_auth_limiter_key(client);
        let now = self.now();
        let mut entries = self.entries.lock();
        let mut entry = entries.get(&client).cloned();
        if let Some(e) = &entry {
            if !now.before(&e.window_start.add(API_AUTH_FAILURE_WINDOW)) {
                entries.remove(&client);
                entry = None;
            }
        }
        if let Some(e) = &entry {
            if e.failures >= API_AUTH_FAILURE_LIMIT {
                return (false, e.window_start.add(API_AUTH_FAILURE_WINDOW).sub(&now));
            }
        }
        let mut entry = match entry {
            Some(e) => e,
            None => {
                if entries.len() >= API_AUTH_FAILURE_MAX_CLIENTS {
                    prune_expired_locked(&mut entries, &now);
                }
                if entries.len() >= API_AUTH_FAILURE_MAX_CLIENTS {
                    evict_oldest_locked(&mut entries);
                }
                ApiAuthFailureEntry { failures: 0, window_start: now.clone() }
            }
        };
        entry.failures += 1;
        entries.insert(client, entry);
        (true, GoDuration(0))
    }

    /// Go `reset`.
    pub fn reset(&self, client: &str) {
        self.entries.lock().remove(&api_auth_limiter_key(client));
    }

    /// Go `release`: gives back one attempt counted for a request that then
    /// could not be checked at all.
    pub fn release(&self, client: &str) {
        let client = api_auth_limiter_key(client);
        let now = self.now();
        let mut entries = self.entries.lock();
        let Some(entry) = entries.get_mut(&client) else { return };
        if entry.failures == 0 || !now.before(&entry.window_start.add(API_AUTH_FAILURE_WINDOW)) {
            return;
        }
        entry.failures -= 1;
    }

    /// The number of clients in the table (Go `len(l.entries)`).
    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the table holds `key` (a limiter key).
    pub fn contains(&self, key: &str) -> bool {
        self.entries.lock().contains_key(key)
    }
}

/// Go `evictOldestLocked`: the entry whose window started first (the
/// lowest key among equal starts, where Go's map order picks any).
fn evict_oldest_locked(entries: &mut HashMap<String, ApiAuthFailureEntry>) {
    let oldest = entries
        .iter()
        .min_by(|a, b| a.1.window_start.compare(&b.1.window_start).then_with(|| a.0.cmp(b.0)))
        .map(|(k, _)| k.clone());
    if let Some(k) = oldest {
        entries.remove(&k);
    }
}

/// Go `pruneExpiredLocked`.
fn prune_expired_locked(entries: &mut HashMap<String, ApiAuthFailureEntry>, now: &GoTime) {
    entries.retain(|_, e| now.before(&e.window_start.add(API_AUTH_FAILURE_WINDOW)));
}

// ---- the server ----

/// Go `startAPI`: the session key, the web login, the listener and the
/// servers. Call it on the daemon's tokio runtime from a blocking context
/// (it reads and may create files, and reads the host's addresses).
///
/// Its state (tls/, auth/) is under `host.base_dir`, the daemon's working
/// directory.
pub fn start_api(cfg: Arc<Config>, db: Option<Db>, pm: Option<Arc<ProcessManager>>, host: ApiHost) -> Result<ApiServer> {
    if !edition::NET_API {
        return start_local_only_api(cfg, db, pm, host);
    }
    let base_dir = &host.base_dir.clone();
    let addr = api_listen_addr(Some(&cfg));
    let mut panel = None;
    if cfg.web_tls_enabled() {
        panel = Some(Arc::new(setup_panel_tls(Some(&cfg), base_dir).map_err(|e| anyhow!("web TLS: {e:#}"))?));
    } else if api_bind_exposes_remote_clients(Some(&cfg)) {
        veer_gocompat::log::printf!(
            "SECURITY WARNING: management API {addr} is exposed over plaintext HTTP; set web_tls to true, restrict it to a trusted network, or place it behind TLS"
        );
    }
    let session_key = load_or_create_web_session_key(base_dir).map_err(|e| anyhow!("panel session key: {e:#}"))?;
    let panel_relay = pm.as_ref().map(|pm| {
        let pm = Arc::clone(pm);
        Arc::new(move || pm.panel_relay_forward()) as Arc<dyn Fn() -> String + Send + Sync>
    });
    let auth = Arc::new(new_web_auth(Arc::clone(&cfg), db.clone(), panel_relay.clone(), WebAuthOptions { key: session_key, read_only_keys: Some(ReadOnlyKeys::in_dir(base_dir)), ..Default::default() }));
    log_web_auth_startup(&cfg, &auth);
    if let Some(pm) = &pm {
        let _ = pm.live_config.set(Arc::clone(&auth.live));
    }
    // The daemon's plugins share the mode (one cache, one log line a change).
    let read_only = pm.as_ref().and_then(|pm| pm.read_only_mode()).unwrap_or_else(|| crate::api_read_only::ReadOnlyMode::in_dir(base_dir));
    // Logs the mode at startup when it is on.
    let _ = read_only.status();
    let settings = Arc::new(HostSettings::new(Arc::clone(&cfg), db.clone(), host, panel.clone())?);
    settings.remove_leftovers();
    let handlers = build_api_handlers(Arc::clone(&cfg), db, pm, auth, Some(read_only), Some(settings));
    let listener = listen_tcp(&addr)?;
    let server = serve_api_listener(listener, handlers.tcp, panel.clone(), panel_relay, api_server_params())?;
    let server = server.with_local(start_local_api_logged(base_dir, handlers.local));
    match &panel {
        Some(panel) => veer_gocompat::log::printf!(
            "web server listening on {addr} over HTTPS (certificate sha256 {}); plain HTTP only from this host",
            panel.fingerprint()
        ),
        None => veer_gocompat::log::printf!("web server listening on {addr}"),
    }
    Ok(server)
}

/// [`start_api`] in a build without the network API: the routes on the
/// local socket alone, with no listener on web_bind:web_port, no TLS, no
/// sign-in and no session key. A socket that does not start is logged;
/// the daemon goes on forwarding with what it has stored.
fn start_local_only_api(cfg: Arc<Config>, db: Option<Db>, pm: Option<Arc<ProcessManager>>, host: ApiHost) -> Result<ApiServer> {
    let base_dir = host.base_dir.clone();
    let auth = Arc::new(new_web_auth(Arc::clone(&cfg), db.clone(), None, WebAuthOptions::default()));
    if let Some(pm) = &pm {
        let _ = pm.live_config.set(Arc::clone(&auth.live));
    }
    let read_only = pm.as_ref().and_then(|pm| pm.read_only_mode()).unwrap_or_else(|| crate::api_read_only::ReadOnlyMode::in_dir(&base_dir));
    let _ = read_only.status();
    let settings = Arc::new(HostSettings::new(Arc::clone(&cfg), db.clone(), host, None)?);
    settings.remove_leftovers();
    let handlers = build_api_handlers(cfg, db, pm, auth, Some(read_only), Some(settings));
    veer_gocompat::log::printf!("{}; web_bind, web_port and web_tls are not used", edition::NO_NET_API);
    Ok(ApiServer::local_only(start_local_api_logged(&base_dir, handlers.local)))
}

/// Starts the local API socket in `base_dir`; a failure is logged and
/// leaves the daemon without it (the panel and the API over TCP work).
fn start_local_api_logged(base_dir: &str, handler: BoxHandler) -> Option<gohttp::server::Server> {
    #[cfg(target_os = "linux")]
    {
        let path = crate::api_local::local_api_socket_path(base_dir);
        match crate::api_local::start_local_api(&path, handler, crate::api_local::local_api_server_params()) {
            Ok(server) => {
                let shown = veer_gocompat::filepath::abs(&path).unwrap_or_else(|_| path.clone());
                veer_gocompat::log::printf!("local api listening on {shown}");
                Some(server)
            }
            Err(err) => {
                veer_gocompat::log::printf!("local api unavailable: {err:#}");
                None
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (base_dir, handler);
        None
    }
}

/// The address [`listen_tcp`] binds for `addr`. A name is looked up, which
/// blocks.
fn listen_address(addr: &str) -> Result<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<std::net::SocketAddr> = addr.to_socket_addrs().map_err(|e| anyhow!("listen tcp {addr}: {e}"))?.collect();
    addrs.iter().find(|a| a.is_ipv4()).or_else(|| addrs.first()).copied().ok_or_else(|| anyhow!("listen tcp {addr}: no suitable address"))
}

/// Go `net.Listen("tcp", addr)`: SO_REUSEADDR (std sets it on Unix), IPv6
/// sockets dual-stack, a host name resolved to its first IPv4 address
/// when it has one.
pub fn listen_tcp(addr: &str) -> Result<std::net::TcpListener> {
    let target = listen_address(addr)?;
    let domain = if target.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP)).map_err(|e| anyhow!("listen tcp {addr}: socket: {}", veer_gocompat::os::io_text(&e)))?;
    #[cfg(unix)]
    let _ = socket.set_reuse_address(true);
    if target.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket.bind(&target.into()).map_err(|e| anyhow!("listen tcp {addr}: bind: {}", veer_gocompat::os::io_text(&e)))?;
    socket.listen(4096).map_err(|e| anyhow!("listen tcp {addr}: listen: {}", veer_gocompat::os::io_text(&e)))?;
    Ok(socket.into())
}

/// Go `buildAPIHandler`: a session key that lives only as long as the
/// handler.
pub fn build_api_handler(cfg: Arc<Config>, db: Option<Db>, pm: Option<Arc<ProcessManager>>) -> BoxHandler {
    let panel_relay = pm.as_ref().map(|pm| {
        let pm = Arc::clone(pm);
        Arc::new(move || pm.panel_relay_forward()) as Arc<dyn Fn() -> String + Send + Sync>
    });
    let auth = Arc::new(new_web_auth(Arc::clone(&cfg), db.clone(), panel_relay, WebAuthOptions::default()));
    build_api_handler_with_auth(cfg, db, pm, auth)
}

/// What every route handler closure captures.
#[derive(Clone)]
pub struct ApiDeps {
    pub cfg: Arc<Config>,
    pub db: Option<Db>,
    pub pm: Option<Arc<ProcessManager>>,
    /// The installation, for the Settings page; None without a daemon.
    pub settings: Option<Arc<HostSettings>>,
    /// The panel's sign-in: who asks, and the settings that apply while
    /// the daemon runs.
    pub auth: Option<Arc<WebAuth>>,
}

fn method_not_allowed(w: &mut ResponseWriter) {
    gohttp::error(w, "method not allowed", 405);
}

/// Go `buildAPIHandlerWithAuth`: the route table behind the chain
/// securityHeadersMiddleware -> webAuth.middleware ->
/// pluginInstallationPolicyMiddleware -> ServeMux.
pub fn build_api_handler_with_auth(cfg: Arc<Config>, db: Option<Db>, pm: Option<Arc<ProcessManager>>, auth: Arc<WebAuth>) -> BoxHandler {
    build_api_handlers(cfg, db, pm, auth, None, None).tcp
}

/// The TCP chain and the sign-in routes: with the network API, and in
/// tests of every build, which drive the routes through that chain
/// ([`build_api_handler`]). Without the network API the daemon builds
/// neither (edition/tests.rs has the socket side).
const SIGN_IN: bool = edition::NET_API || cfg!(test);

/// The two ways into one route table (not in Go).
pub struct ApiHandlers {
    /// The panel and API over TCP: security headers -> gzip -> web login ->
    /// read-only mode (with `read_only`) -> plugin installation policy ->
    /// routes.
    pub tcp: BoxHandler,
    /// The local socket (crate::api_local): its peer is root on this host,
    /// signed in as such, never read-only, and not bound by the remote
    /// plugin installation policy.
    pub local: BoxHandler,
}

/// The route table and its two chains.
pub fn build_api_handlers(
    cfg: Arc<Config>,
    db: Option<Db>,
    pm: Option<Arc<ProcessManager>>,
    auth: Arc<WebAuth>,
    read_only: Option<Arc<crate::api_read_only::ReadOnlyMode>>,
    settings: Option<Arc<HostSettings>>,
) -> ApiHandlers {
    let mux = build_api_mux(ApiDeps { cfg: Arc::clone(&cfg), db, pm, settings, auth: Some(Arc::clone(&auth)) }, &auth);
    let routes: BoxHandler = Arc::new(mux);
    // Over TCP every build refuses installs with 403; on the local socket a
    // build without a plugin host has its routes refuse them (501).
    let policy = plugin_installation_policy_middleware(&cfg, Arc::clone(&routes));
    let gated = match &read_only {
        Some(mode) => crate::api_read_only::read_only_gate_middleware(Arc::clone(mode), policy),
        None => policy,
    };
    // Without the network API nothing serves the TCP chain; it is not
    // built, so its sign-in code is not in the binary.
    let tcp = if SIGN_IN { security_headers_middleware(gohttp::gzip::gzip_middleware(auth.middleware(gated))) } else { gated };
    ApiHandlers { tcp, local: crate::api_local::local_api_middleware(read_only, routes) }
}

/// The routes for installing plugins in a build without a plugin host: the
/// panel's look at what was installed finds nothing, the rest answers 501.
fn register_no_plugin_host_routes(mux: &mut ServeMux, cfg: &Arc<Config>) {
    for name in ["history", "provenance", "probations", "probation-groups"] {
        let nothing = |w: &mut ResponseWriter, r: &mut Request| match r.method.as_str() {
            "GET" => write_json(w, 200, &GoValue::Array(Vec::new())),
            _ => method_not_allowed(w),
        };
        mux.handle(&format!("/api/plugin-packages/{name}"), auth_middleware(cfg, Arc::new(nothing)));
    }
    let patterns = [
        "/api/plugins/reload",
        "/api/plugin-packages/",
        "/api/plugin-trust",
        "/api/plugin-repositories",
        "/api/plugin-repositories/",
        "/api/plugin-repository-policies",
    ];
    refuse_routes(mux, cfg, &patterns, edition::NO_PLUGIN_HOST);
}

/// Routes of a part this build was made without: 501 with the reason, for
/// whoever may use the API.
fn refuse_routes(mux: &mut ServeMux, cfg: &Arc<Config>, patterns: &[&str], missing: &'static str) {
    for pattern in patterns {
        let refused = move |w: &mut ResponseWriter, _r: &mut Request| write_json(w, 501, &string_map(&[("error", missing)]));
        mux.handle(pattern, auth_middleware(cfg, Arc::new(refused)));
    }
}

/// The routes of [`build_api_handlers`].
pub fn build_api_mux(d: ApiDeps, auth: &Arc<WebAuth>) -> ServeMux {
    use managed_networks as mn;
    use plugin_packages as pkg;
    use plugin_repositories as repo;
    use reservations as res;
    let cfg = Arc::clone(&d.cfg);
    let mut mux = ServeMux::new();
    if SIGN_IN {
        auth.register(&mut mux);
    } else {
        use crate::web_auth_api::{WEB_AUTH_LOGIN_PATH, WEB_AUTH_LOGOUT_PATH, WEB_AUTH_SESSION_PATH};
        refuse_routes(&mut mux, &cfg, &[WEB_AUTH_SESSION_PATH, WEB_AUTH_LOGIN_PATH, WEB_AUTH_LOGOUT_PATH], edition::NO_NET_API);
    }

    mux.handle_func("/healthz", |w, r| {
        if r.method != "GET" {
            method_not_allowed(w);
            return;
        }
        w.header().set("Cache-Control", "no-store");
        write_json(w, 200, &string_map(&[("status", "ok")]));
    });
    let deps = d.clone();
    mux.handle_func("/readyz", move |w, r| {
        if r.method != "GET" {
            method_not_allowed(w);
            return;
        }
        w.header().set("Cache-Control", "no-store");
        handle_readyz(w, deps.pm.as_deref());
    });
    // A route with Go's authMiddleware around `f(w, r, deps)`.
    let auth_route = |mux: &mut ServeMux, pattern: &str, d: &ApiDeps, f: fn(&mut ResponseWriter, &mut Request, &ApiDeps)| {
        let deps = d.clone();
        mux.handle(pattern, auth_middleware(&d.cfg, Arc::new(move |w: &mut ResponseWriter, r: &mut Request| f(w, r, &deps))));
    };
    auth_route(&mut mux, settings::SETTINGS_PREFIX, &d, settings::handle_settings);
    auth_route(&mut mux, "/metrics", &d, |w, r, d| plugin_metrics::handle_plugin_prometheus_metrics(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref()));
    register_pprof_handlers(&mut mux, &cfg);

    let web_ui_enabled = edition::WEB_UI && cfg.web_ui_enabled();
    let static_file_server = FileServer { root: web_fs() };
    mux.handle_func("/", move |w, r| {
        if r.url.path.starts_with("/api/") || !web_ui_enabled {
            gohttp::not_found(w, r);
            return;
        }
        w.header().set("Cache-Control", "no-store, no-cache, must-revalidate");
        w.header().set("Pragma", "no-cache");
        w.header().set("Expires", "0");
        static_file_server.serve_http(w, r);
    });

    auth_route(&mut mux, "/api/host-network", &d, |w, r, d| ipv6::handle_host_network(w, r, d.db.as_ref()));
    auth_route(&mut mux, "/api/interfaces", &d, |w, r, d| workers::handle_interfaces(w, r, d.db.as_ref()));
    if edition::MANAGED_NET {
        auth_route(&mut mux, "/api/managed-networks", &d, |w, r, d| match r.method.as_str() {
            "GET" => mn::handle_list_managed_networks(w, r, d.db.as_ref(), d.pm.as_ref()),
            "POST" => mn::handle_add_managed_network(w, r, d.db.as_ref(), d.pm.as_ref()),
            "PUT" => mn::handle_update_managed_network(w, r, d.db.as_ref(), d.pm.as_ref()),
            "DELETE" => mn::handle_delete_managed_network(w, r, d.db.as_ref(), d.pm.as_ref()),
            _ => method_not_allowed(w),
        });
        auth_route(&mut mux, "/api/managed-networks/toggle", &d, |w, r, d| mn::handle_toggle_managed_network(w, r, d.db.as_ref(), d.pm.as_ref()));
        auth_route(&mut mux, "/api/managed-networks/persist-bridge", &d, |w, r, d| {
            mn::handle_persist_managed_network_bridge(w, r, d.db.as_ref(), d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/managed-networks/reload-runtime", &d, |w, r, d| mn::handle_reload_managed_network_runtime(w, r, d.pm.as_ref()));
        auth_route(&mut mux, "/api/managed-networks/repair", &d, |w, r, d| mn::handle_repair_managed_network_runtime(w, r, d.pm.as_ref()));
        auth_route(&mut mux, "/api/managed-networks/runtime-status", &d, |w, r, d| {
            mn::handle_managed_network_runtime_reload_status(w, r, d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/managed-network-reservations", &d, |w, r, d| match r.method.as_str() {
            "GET" => res::handle_list_managed_network_reservations(w, r, d.db.as_ref()),
            "POST" => res::handle_add_managed_network_reservation(w, r, d.db.as_ref(), d.pm.as_ref()),
            "PUT" => res::handle_update_managed_network_reservation(w, r, d.db.as_ref(), d.pm.as_ref()),
            "DELETE" => res::handle_delete_managed_network_reservation(w, r, d.db.as_ref(), d.pm.as_ref()),
            _ => method_not_allowed(w),
        });
        auth_route(&mut mux, "/api/managed-network-reservation-candidates", &d, |w, r, d| {
            if r.method != "GET" {
                method_not_allowed(w);
                return;
            }
            res::handle_list_managed_network_reservation_candidates(w, r, d.db.as_ref())
        });
        auth_route(&mut mux, "/api/ipv6-assignments", &d, |w, r, d| match r.method.as_str() {
            "GET" => ipv6::handle_list_ipv6_assignments(w, r, d.db.as_ref(), d.pm.as_ref()),
            "POST" => ipv6::handle_add_ipv6_assignment(w, r, d.db.as_ref(), d.pm.as_ref()),
            "PUT" => ipv6::handle_update_ipv6_assignment(w, r, d.db.as_ref(), d.pm.as_ref()),
            "DELETE" => ipv6::handle_delete_ipv6_assignment(w, r, d.db.as_ref(), d.pm.as_ref()),
            _ => method_not_allowed(w),
        });
    } else {
        let patterns = [
            "/api/managed-networks",
            "/api/managed-networks/toggle",
            "/api/managed-networks/persist-bridge",
            "/api/managed-networks/reload-runtime",
            "/api/managed-networks/repair",
            "/api/managed-networks/runtime-status",
            "/api/managed-network-reservations",
            "/api/managed-network-reservation-candidates",
            "/api/ipv6-assignments",
        ];
        refuse_routes(&mut mux, &cfg, &patterns, edition::NO_MANAGED_NET);
    }
    auth_route(&mut mux, "/api/tags", &d, |w, r, d| {
        if r.method != "GET" {
            method_not_allowed(w);
            return;
        }
        let tags: Vec<String> = d.auth.as_ref().map_or_else(|| d.cfg.tags.to_vec(), |auth| auth.live.tags());
        write_json(w, 200, &tags);
    });
    auth_route(&mut mux, "/api/plugins", &d, |w, r, d| {
        if r.method != "GET" {
            method_not_allowed(w);
            return;
        }
        match &d.pm {
            Some(pm) => write_json(w, 200, &pm.plugin_catalog_with_config(Some(&d.cfg))),
            None => {
                let store = d.db.as_ref().map(|db| db as &dyn veer_store::RuleStore);
                write_json(w, 200, &crate::plugin_dataplane::load_plugin_catalog_with_control_registration_and_state(Some(&d.cfg), store))
            }
        }
    });
    auth_route(&mut mux, "/api/plugin-sdk-contract", &d, |w, r, _d| {
        if r.method != "GET" {
            method_not_allowed(w);
            return;
        }
        write_json(w, 200, &crate::plugin_sdk_contract::current_plugin_sdk_api_contract());
    });
    if edition::PLUGIN_HOST {
        auth_route(&mut mux, "/api/plugins/reload", &d, |w, r, d| {
            if r.method != "POST" {
                method_not_allowed(w);
                return;
            }
            plugin_data::handle_plugins_reload(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/plugin-packages/stage", &d, |w, r, d| pkg::handle_plugin_package_stage_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref()));
        auth_route(&mut mux, "/api/plugin-packages/apply", &d, |w, r, d| pkg::handle_plugin_package_apply_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref()));
        auth_route(&mut mux, "/api/plugin-packages/apply-batch", &d, |w, r, d| {
            pkg::handle_plugin_package_batch_apply_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/plugin-packages/history", &d, |w, r, d| {
            pkg::handle_plugin_package_history_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/plugin-packages/provenance", &d, |w, r, d| {
            pkg::handle_plugin_package_provenance_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/plugin-packages/probations", &d, |w, r, d| {
            pkg::handle_plugin_package_probations_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/plugin-packages/probation-groups", &d, |w, r, d| {
            pkg::handle_plugin_package_probation_groups_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/plugin-packages/rollback", &d, |w, r, d| {
            pkg::handle_plugin_package_rollback_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/plugin-packages/uninstall", &d, |w, r, d| {
            pkg::handle_plugin_package_uninstall_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/plugin-trust", &d, |w, r, d| pkg::handle_plugin_trust_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref()));
        auth_route(&mut mux, "/api/plugin-repositories", &d, |w, r, d| repo::handle_plugin_repositories_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref()));
        auth_route(&mut mux, "/api/plugin-repositories/catalog", &d, |w, r, d| {
            repo::handle_plugin_repository_catalog_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/plugin-repositories/refresh", &d, |w, r, d| {
            repo::handle_plugin_repository_refresh_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/plugin-repositories/stage", &d, |w, r, d| {
            repo::handle_plugin_repository_stage_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/plugin-repositories/plan", &d, |w, r, d| {
            repo::handle_plugin_repository_plan_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/plugin-repository-policies", &d, |w, r, d| {
            repo::handle_plugin_repository_policies_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref())
        });
        auth_route(&mut mux, "/api/plugin-repositories/updates", &d, |w, r, d| {
            repo::handle_plugin_repository_updates_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref())
        });
    } else {
        register_no_plugin_host_routes(&mut mux, &cfg);
    }
    auth_route(&mut mux, "/api/plugin-audit", &d, |w, r, d| plugin_audit::handle_plugin_audit_api(w, r, d.db.as_ref()));
    auth_route(&mut mux, "/api/plugin-event-dead-letters", &d, |w, r, d| plugin_events::handle_plugin_event_dead_letters_api(w, r, d.db.as_ref()));
    auth_route(&mut mux, "/api/plugin-event-dead-letters/retry", &d, |w, r, d| {
        plugin_events::handle_plugin_event_dead_letter_retry_api(w, r, d.db.as_ref(), d.pm.as_ref())
    });
    auth_route(&mut mux, "/api/plugin-event-dead-letters/discard", &d, |w, r, d| {
        plugin_events::handle_plugin_event_dead_letter_discard_api(w, r, d.db.as_ref(), d.pm.as_ref())
    });
    auth_route(&mut mux, "/api/plugin-secrets", &d, |w, r, d| plugin_secrets::handle_plugin_secrets_api(w, r, &d.cfg, d.db.as_ref(), d.pm.as_ref()));
    auth_route(&mut mux, "/api/plugin-admin/status", &d, |w, r, _d| {
        if r.method != "GET" {
            method_not_allowed(w);
            return;
        }
        // Kept for clients that read it. Nothing installs plugins over the
        // network, so locally installed plugins may run programs.
        let status: BTreeMap<String, bool> = [("remote_install_enabled", false), ("exec_enabled", true)]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        write_json(w, 200, &status);
    });
    let deps = d.clone();
    mux.handle(
        "/api/plugins/",
        auth_static_middleware(
            &cfg,
            Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
                if plugin_data::handle_plugin_api_route(w, r, &deps.cfg, deps.db.as_ref(), deps.pm.as_ref()) {
                    return;
                }
                crate::plugin_assets::handle_plugin_asset(w, r, &deps.cfg, deps.db.as_ref(), deps.pm.as_deref());
            }),
        ),
    );
    auth_route(&mut mux, "/api/rules/validate", &d, |w, r, d| {
        if r.method != "POST" {
            method_not_allowed(w);
            return;
        }
        rules::handle_validate_rules(w, r, d.db.as_ref())
    });
    auth_route(&mut mux, "/api/rules/batch", &d, |w, r, d| {
        if r.method != "POST" {
            method_not_allowed(w);
            return;
        }
        rules::handle_batch_rules(w, r, d.db.as_ref(), d.pm.as_ref())
    });
    auth_route(&mut mux, "/api/rules", &d, |w, r, d| match r.method.as_str() {
        "GET" => rules::handle_list_rules(w, r, d.db.as_ref(), d.pm.as_ref()),
        "POST" => rules::handle_add_rule(w, r, d.db.as_ref(), d.pm.as_ref()),
        "PUT" => rules::handle_update_rule(w, r, d.db.as_ref(), d.pm.as_ref()),
        "DELETE" => rules::handle_delete_rule(w, r, d.db.as_ref(), d.pm.as_ref()),
        _ => method_not_allowed(w),
    });
    auth_route(&mut mux, "/api/ranges", &d, |w, r, d| match r.method.as_str() {
        "GET" => ranges::handle_list_ranges(w, r, d.db.as_ref(), d.pm.as_ref()),
        "POST" => ranges::handle_add_range(w, r, d.db.as_ref(), d.pm.as_ref()),
        "PUT" => ranges::handle_update_range(w, r, d.db.as_ref(), d.pm.as_ref()),
        "DELETE" => ranges::handle_delete_range(w, r, d.db.as_ref(), d.pm.as_ref()),
        _ => method_not_allowed(w),
    });
    auth_route(&mut mux, "/api/egress-nats", &d, |w, r, d| match r.method.as_str() {
        "GET" => egress_nats::handle_list_egress_nats(w, r, d.db.as_ref(), d.pm.as_ref()),
        "POST" => egress_nats::handle_add_egress_nat(w, r, d.db.as_ref(), d.pm.as_ref()),
        "PUT" => egress_nats::handle_update_egress_nat(w, r, d.db.as_ref(), d.pm.as_ref()),
        "DELETE" => egress_nats::handle_delete_egress_nat(w, r, d.db.as_ref(), d.pm.as_ref()),
        _ => method_not_allowed(w),
    });
    auth_route(&mut mux, "/api/rules/toggle", &d, |w, r, d| rules::handle_toggle_rule(w, r, d.db.as_ref(), d.pm.as_ref()));
    auth_route(&mut mux, "/api/rules/enabled", &d, |w, r, d| rules::handle_toggle_rule(w, r, d.db.as_ref(), d.pm.as_ref()));
    auth_route(&mut mux, "/api/ranges/toggle", &d, |w, r, d| ranges::handle_toggle_range(w, r, d.db.as_ref(), d.pm.as_ref()));
    auth_route(&mut mux, "/api/egress-nats/toggle", &d, |w, r, d| egress_nats::handle_toggle_egress_nat(w, r, d.db.as_ref(), d.pm.as_ref()));
    let get_only = |mux: &mut ServeMux, pattern: &str, d: &ApiDeps, f: fn(&mut ResponseWriter, &mut Request, &ApiDeps)| {
        let deps = d.clone();
        mux.handle(
            pattern,
            auth_middleware(
                &d.cfg,
                Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
                    if r.method != "GET" {
                        method_not_allowed(w);
                        return;
                    }
                    f(w, r, &deps)
                }),
            ),
        );
    };
    get_only(&mut mux, "/api/workers", &d, |w, r, d| workers::handle_list_workers(w, r, d.db.as_ref(), d.pm.as_ref()));
    get_only(&mut mux, "/api/kernel/runtime", &d, |w, r, d| workers::handle_kernel_runtime(w, r, d.pm.as_ref()));
    auth_route(&mut mux, "/api/kernel/runtime/dismiss-note", &d, |w, r, d| {
        if r.method != "POST" {
            method_not_allowed(w);
            return;
        }
        workers::handle_dismiss_kernel_runtime_note(w, r, d.pm.as_ref())
    });
    get_only(&mut mux, "/api/kernel/memory", &d, |w, r, d| workers::handle_kernel_memory(w, r, d.pm.as_ref()));
    get_only(&mut mux, "/api/rules/stats", &d, |w, r, d| stats::handle_list_rule_stats(w, r, d.db.as_ref(), d.pm.as_ref()));
    get_only(&mut mux, "/api/ranges/stats", &d, |w, r, d| stats::handle_list_range_stats(w, r, d.db.as_ref(), d.pm.as_ref()));
    get_only(&mut mux, "/api/egress-nats/stats", &d, |w, r, d| stats::handle_list_egress_nat_stats(w, r, d.db.as_ref(), d.pm.as_ref()));
    #[cfg(feature = "sites")]
    {
        auth_route(&mut mux, "/api/sites", &d, |w, r, d| match r.method.as_str() {
            "GET" => sites::handle_list_sites(w, r, d.db.as_ref(), d.pm.as_ref()),
            "POST" => sites::handle_add_site(w, r, d.db.as_ref(), d.pm.as_ref()),
            "PUT" => sites::handle_update_site(w, r, d.db.as_ref(), d.pm.as_ref()),
            "DELETE" => sites::handle_delete_site(w, r, d.db.as_ref(), d.pm.as_ref()),
            _ => method_not_allowed(w),
        });
        auth_route(&mut mux, "/api/sites/toggle", &d, |w, r, d| sites::handle_toggle_site(w, r, d.db.as_ref(), d.pm.as_ref()));
        auth_route(&mut mux, "/api/sites/enabled", &d, |w, r, d| sites::handle_toggle_site(w, r, d.db.as_ref(), d.pm.as_ref()));
        get_only(&mut mux, "/api/sites/stats", &d, |w, r, d| stats::handle_list_site_stats(w, r, d.pm.as_ref()));
    }
    #[cfg(not(feature = "sites"))]
    refuse_routes(&mut mux, &cfg, &["/api/sites", "/api/sites/toggle", "/api/sites/enabled", "/api/sites/stats"], edition::NO_SITES);
    get_only(&mut mux, "/api/stats/current-conns", &d, |w, r, d| stats::handle_list_current_conns(w, r, d.db.as_ref(), d.pm.as_ref()));
    get_only(&mut mux, "/api/egress-targets", &d, |w, r, d| dataplane::handle_list_egress_targets(w, r, d.pm.as_ref()));
    get_only(&mut mux, "/api/dataplane/accounting", &d, |w, r, d| dataplane::handle_dataplane_accounting(w, r, d.pm.as_ref()));
    get_only(&mut mux, "/api/dataplane/latency", &d, |w, _r, d| dataplane::handle_dataplane_latency(w, d.pm.as_ref()));
    auth_route(&mut mux, "/api/dataplane/flows/evict", &d, |w, r, d| {
        if r.method != "POST" {
            method_not_allowed(w);
            return;
        }
        dataplane::handle_dataplane_flows_evict(w, r, d.pm.as_ref())
    });
    auth_route(&mut mux, "/api/diagnostics/drops", &d, |w, r, d| drops::handle_drop_watch(w, r, d.pm.as_ref()));
    get_only(&mut mux, "/api/devices", &d, |w, r, d| devices::handle_list_devices(w, r, d.db.as_ref(), d.pm.as_ref()));
    auth_route(&mut mux, "/api/devices/", &d, |w, r, d| devices::handle_device_route(w, r, d.pm.as_ref()));
    mux
}

/// The `/readyz` body (Go's map: keys sorted).
fn handle_readyz(w: &mut ResponseWriter, pm: Option<&ProcessManager>) {
    let (ready, reconcile, plugins) = match pm {
        Some(pm) => pm.readiness_reconcile_snapshot(),
        None => (
            false,
            crate::model::DataplaneReconcileStatus { status: "unavailable".into(), ..Default::default() },
            crate::model::PluginReconcileStatus { status: "unavailable".into(), ..Default::default() },
        ),
    };
    let mut status_code = 503;
    let mut status = "starting";
    if ready {
        status_code = 200;
        status = "ready";
    } else if reconcile.status == "error" || plugins.status == "error" {
        status = "error";
    } else if reconcile.status == "pending" {
        status = "reconciling";
    }
    let dataplane: BTreeMap<String, GoValue> = [
        ("status".to_string(), GoValue::String(reconcile.status.clone())),
        ("desired_generation".to_string(), GoValue::Uint(reconcile.desired_generation)),
        ("applied_generation".to_string(), GoValue::Uint(reconcile.applied_generation)),
        ("pending_generations".to_string(), GoValue::Uint(reconcile.pending_generations)),
    ]
    .into_iter()
    .collect();
    let body: BTreeMap<String, GoValue> = [
        ("status".to_string(), GoValue::String(status.into())),
        ("ready".to_string(), GoValue::Bool(ready)),
        ("dataplane".to_string(), GoValue::Object(dataplane)),
        ("plugins".to_string(), GoValue::Object([("status".to_string(), GoValue::String(plugins.status))].into_iter().collect())),
    ]
    .into_iter()
    .collect();
    write_json(w, status_code, &body);
}

/// A Go `map[string]string`.
pub fn string_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

/// Go `apiListenAddr`.
pub fn api_listen_addr(cfg: Option<&Config>) -> String {
    let mut bind = normalize_web_bind("");
    let mut port = 8080;
    if let Some(cfg) = cfg {
        bind = normalize_web_bind(&cfg.web_bind);
        if cfg.web_port > 0 {
            port = cfg.web_port;
        }
    }
    gohttp::join_host_port(&bind, &port.to_string())
}

/// Go `apiBindExposesRemoteClients`.
pub fn api_bind_exposes_remote_clients(cfg: Option<&Config>) -> bool {
    let bind = match cfg {
        Some(cfg) => normalize_web_bind(&cfg.web_bind),
        None => normalize_web_bind(""),
    };
    let bind = go_trim_space(&bind).to_lowercase();
    if bind == "localhost" || bind == "localhost." {
        return false;
    }
    if let Some(ip) = veer_sys::goip::parse_ip(&bind) {
        return !veer_sys::goip::is_loopback(&ip);
    }
    true
}

/// Whether the panel of `cfg` could be reached from another host.
/// [`api_bind_exposes_remote_clients`] takes a host name for an address
/// others reach; here it is looked up, which blocks: the name of a Debian
/// host is often 127.0.1.1. One that is not found counts as reachable.
pub fn panel_reaches_remote_clients(cfg: &Config) -> bool {
    let name = veer_sys::goip::parse_ip(go_trim_space(&normalize_web_bind(&cfg.web_bind))).is_none();
    api_bind_exposes_remote_clients(Some(cfg)) && !(name && listen_address(&api_listen_addr(Some(cfg))).is_ok_and(|addr| veer_sys::goip::is_loopback(&addr.ip())))
}

/// Go `securityHeadersMiddleware`.
pub fn security_headers_middleware(next: BoxHandler) -> BoxHandler {
    Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
        let h = w.header();
        h.set("X-Content-Type-Options", "nosniff");
        h.set("X-Frame-Options", "DENY");
        h.set("X-Permitted-Cross-Domain-Policies", "none");
        h.set("Referrer-Policy", "no-referrer");
        h.set("Cross-Origin-Resource-Policy", "same-origin");
        h.set("Cross-Origin-Opener-Policy", "same-origin");
        h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=()");
        h.set(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        );
        next.serve_http(w, r);
    })
}

/// Go `apiCredentialProtectedPath`.
pub fn api_credential_protected_path(path: &str) -> bool {
    path == "/metrics" || path == "/api" || path.starts_with("/api/")
}

/// Go `apiAuthClientKey`.
pub fn api_auth_client_key(r: Option<&Request>) -> String {
    let Some(r) = r else { return "unknown".into() };
    let value = go_trim_space(&r.remote_addr);
    if let Ok((host, _)) = gohttp::split_host_port(value) {
        if let Some(ip) = veer_sys::goip::parse_ip(&host) {
            return veer_sys::goip::ip_string(&ip);
        }
        return host;
    }
    if let Some(ip) = veer_sys::goip::parse_ip(value) {
        return veer_sys::goip::ip_string(&ip);
    }
    if value.is_empty() {
        return "unknown".into();
    }
    value.to_string()
}

/// Go `writeAPIAuthRateLimit`.
pub fn write_api_auth_rate_limit(w: &mut ResponseWriter, retry_after: GoDuration) {
    let mut seconds = (retry_after.0 + GoDuration::SECOND.0 - 1) / GoDuration::SECOND.0;
    if seconds < 1 {
        seconds = 1;
    }
    w.header().set("Cache-Control", "no-store");
    w.header().set("Retry-After", &seconds.to_string());
    write_json(w, 429, &string_map(&[("error", "too many authentication attempts")]));
}

/// Go `writeAPIUnauthorized`.
pub fn write_api_unauthorized(w: &mut ResponseWriter, r: &Request) {
    w.header().set("Cache-Control", "no-store");
    if let Some(state) = web_auth_state_from_request(r) {
        if !state.refused.is_empty() {
            w.header().set(WEB_AUTH_REASON_HEADER, &state.refused);
        }
    }
    gohttp::error(w, "unauthorized", 401);
}

/// Go `authMiddleware`.
pub fn auth_middleware(cfg: &Arc<Config>, next: BoxHandler) -> BoxHandler {
    let cfg = Arc::clone(cfg);
    Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
        if !authorized_api_request(Some(&cfg), Some(r)) {
            write_api_unauthorized(w, r);
            return;
        }
        w.header().set("Cache-Control", "no-store");
        w.header().set("Content-Type", "application/json");
        next.serve_http(w, r);
    })
}

/// Go `authStaticMiddleware`.
pub fn auth_static_middleware(cfg: &Arc<Config>, next: BoxHandler) -> BoxHandler {
    let cfg = Arc::clone(cfg);
    Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
        if !authorized_api_request(Some(&cfg), Some(r)) {
            write_api_unauthorized(w, r);
            return;
        }
        next.serve_http(w, r);
    })
}

/// Go `authorizedAPIRequest`: the identity the web auth middleware found,
/// or for a handler used without it, the Bearer token.
pub fn authorized_api_request(cfg: Option<&Config>, r: Option<&Request>) -> bool {
    let (Some(cfg), Some(r)) = (cfg, r) else { return false };
    if let Some(state) = web_auth_state_from_request(r) {
        // The web auth middleware turns a read-only key away already; a route
        // that asks here does not depend on that.
        return state.identity.as_ref().is_some_and(|identity| identity.access == WebAccess::Full || crate::read_only_keys::read_only_key_allows(r));
    }
    let header = go_trim_space(r.header.get("Authorization"));
    let fields = go_fields(header);
    let token = if fields.len() == 2 && veer_gocompat::strings::equal_fold(fields[0], "Bearer") { fields[1] } else { "" };
    management_token_matches(cfg.api_key_digest().as_ref(), token)
}

/// Go `writeJSON`: Content-Type application/json, the status, then
/// `json.NewEncoder(w).Encode(v)` (a trailing newline; an encoding error
/// leaves the body empty).
pub fn write_json<T: json::Marshal + ?Sized>(w: &mut ResponseWriter, code: u16, v: &T) {
    w.header().set("Content-Type", "application/json");
    w.write_header(code);
    if let Ok(body) = json::encode_to_vec(v) {
        let _ = w.write(&body);
    }
}

/// Go `ruleFilter` (the rule list's query filters). It has the same fields
/// as internal/store's `RuleFilter`, which Go copies it into field by field
/// (db.go `dbGetRulesFiltered`); here it is that type.
pub type RuleFilter = veer_store::RuleFilter;

#[cfg(test)]
mod tests;

/// The local socket's chain for tests: every request comes from root on
/// this host, as `veer plugin install` and the other daemon commands do.
#[cfg(test)]
pub(crate) fn local_api_handler_for_test(cfg: Arc<Config>, db: Option<Db>, pm: Option<Arc<ProcessManager>>) -> BoxHandler {
    let auth = Arc::new(new_web_auth(Arc::clone(&cfg), db.clone(), None, WebAuthOptions::default()));
    let local = build_api_handlers(cfg, db, pm, auth, None, None).local;
    Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
        r.ctx = r.ctx.with_value(Arc::new(crate::gohttp::server::UnixPeer { uid: 0, gid: 0, pid: Some(1) }));
        local.serve_http(w, r);
    })
}

#[cfg(test)]
mod fixture_tests;

#[cfg(test)]
mod core_tests;

#[cfg(test)]
mod area_tests;

#[cfg(test)]
mod plugin_tests;
