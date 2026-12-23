//! The local API socket (not in Go): the same routes as the panel's API,
//! on a Unix socket in the install directory (`api.sock`, mode 0600) for
//! `veer` commands run as root on the host.
//!
//! A request is served only when the connecting process runs as root or
//! as the daemon's own user (SO_PEERCRED); it is signed in as that user,
//! read-only mode does not apply to it, and neither does the remote
//! plugin installation policy (the host's root can install plugins
//! anyway). Writes are logged with the peer.

use std::sync::Arc;

use crate::api_read_only::{ApiCallSource, ReadOnlyMode, READ_ONLY_HEADER};
use crate::gohttp::server::{ServerParams, UnixPeer};
use crate::gohttp::{BoxHandler, Request, ResponseWriter};
use crate::web_auth::{WebAccess, WebAuthRequestState, WebIdentity};

/// The socket's file name in the install directory.
pub const LOCAL_API_SOCKET_NAME: &str = "api.sock";

/// The realm of a local identity.
pub const LOCAL_API_REALM: &str = "local";

/// sun_path holds 108 bytes with the terminating NUL.
pub const LOCAL_API_SOCKET_PATH_MAX: usize = 107;

/// Marks a request that came in on the local socket.
#[derive(Debug, Clone)]
pub struct LocalApiRequest {
    pub peer: UnixPeer,
}

/// The local peer of `r`, when it came in on the local socket and passed
/// [`local_api_middleware`].
pub fn local_api_request(r: &Request) -> Option<Arc<LocalApiRequest>> {
    r.ctx_value::<LocalApiRequest>()
}

/// The socket in `base_dir`.
pub fn local_api_socket_path(base_dir: &str) -> String {
    let dir = if base_dir.is_empty() { "." } else { base_dir };
    veer_gocompat::filepath::join(&[dir, LOCAL_API_SOCKET_NAME])
}

/// Whether `uid` may use the socket: root, or the user the daemon runs as.
pub fn local_api_peer_allowed(uid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        uid == 0 || uid == rustix::process::geteuid().as_raw()
    }
    #[cfg(not(target_os = "linux"))]
    {
        uid == 0
    }
}

fn peer_user_name(uid: u32) -> String {
    if uid == 0 {
        return "root".to_string();
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(data) = std::fs::read_to_string("/etc/passwd") {
            for line in data.lines() {
                let fields: Vec<&str> = line.split(':').collect();
                if fields.len() > 2 && fields[2] == uid.to_string() {
                    return fields[0].to_string();
                }
            }
        }
    }
    format!("uid {uid}")
}

/// The local chain: checks the peer, signs it in, attaches the call source
/// ("cli", never read-only) and sends the read-only header like the TCP
/// chain so `veer readonly status` sees what the daemon sees.
pub fn local_api_middleware(read_only: Option<Arc<ReadOnlyMode>>, next: BoxHandler) -> BoxHandler {
    Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
        let Some(peer) = r.ctx_value::<UnixPeer>() else {
            crate::api::write_json(w, 403, &crate::api::string_map(&[("error", "the local API serves only its Unix socket")]));
            return;
        };
        if !local_api_peer_allowed(peer.uid) {
            crate::api::write_json(w, 403, &crate::api::string_map(&[("error", "the local API serves only root")]));
            return;
        }
        let user = peer_user_name(peer.uid);
        if let Some(mode) = &read_only {
            w.header().set(READ_ONLY_HEADER, if mode.active() { "1" } else { "0" });
        }
        let state = WebAuthRequestState {
            identity: Some(WebIdentity { realm: LOCAL_API_REALM.into(), user: user.clone(), via: "socket".into(), ticket: None, access: WebAccess::Full }),
            refused: String::new(),
        };
        r.ctx = r
            .ctx
            .with_value(Arc::new(state))
            .with_value(Arc::new(ApiCallSource { source: "cli".into(), read_only: false, wired: read_only.is_some() }))
            .with_value(Arc::new(LocalApiRequest { peer: (*peer).clone() }));
        if !matches!(r.method.as_str(), "GET" | "HEAD" | "OPTIONS") {
            let pid = peer.pid.map(|pid| format!(" pid {pid}")).unwrap_or_default();
            veer_gocompat::log::printf!("local api: {} {} by {user}{pid}", r.method, r.url.path);
        }
        next.serve_http(w, r);
    })
}

/// Binds the socket at `path` (replacing a stale socket, never another
/// kind of file), mode 0600, and serves `handler` on it.
#[cfg(target_os = "linux")]
pub fn start_local_api(path: &str, handler: BoxHandler, params: ServerParams) -> anyhow::Result<crate::gohttp::server::Server> {
    use crate::gohttp::server::{Server, ServerConfig};
    use anyhow::anyhow;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    if path.len() > LOCAL_API_SOCKET_PATH_MAX {
        return Err(anyhow!("local API socket path {path} is longer than {LOCAL_API_SOCKET_PATH_MAX} bytes"));
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            std::fs::remove_file(path).map_err(|e| anyhow!(veer_gocompat::os::path_error("remove", path, &e)))?;
        }
        Ok(_) => return Err(anyhow!("{path} exists and is not a socket")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(anyhow!(veer_gocompat::os::path_error("stat", path, &err))),
    }
    // The umask is the process's, so it is left alone: the peer check is what
    // keeps other users out, and the socket is made 0600 before serving.
    let listener = std::os::unix::net::UnixListener::bind(path).map_err(|e| anyhow!("listen unix {path}: {}", veer_gocompat::os::io_text(&e)))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| anyhow!(veer_gocompat::os::path_error("chmod", path, &e)))?;
    let server = Server::serve_unix(listener, ServerConfig { params, plain_handler: handler, tls: None }).map_err(|e| anyhow!("serve unix {path}: {e}"))?;
    Ok(server)
}

/// The local socket's server parameters: the API's, with five minutes for
/// a response (a command may wait for a reconcile).
pub fn local_api_server_params() -> ServerParams {
    let mut params = crate::api::api_server_params();
    params.write_timeout = Some(std::time::Duration::from_secs(300));
    params.read_timeout = Some(std::time::Duration::from_secs(300));
    params
}
