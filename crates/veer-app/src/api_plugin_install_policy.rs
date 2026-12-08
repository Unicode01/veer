//! Port of internal/app/api_plugin_install_policy.go: with
//! plugins_remote_install_enabled off, the routes that install or trust
//! plugins answer 403 (401 without credentials) before anything else.

use std::sync::Arc;

use crate::api::{auth_middleware, string_map, write_json};
use crate::gohttp::{BoxHandler, Request, ResponseWriter};
use crate::model::Config;

/// Go `pluginRemoteInstallAPIRequest`.
pub fn plugin_remote_install_api_request(r: &Request) -> bool {
    let path = r.url.path.as_str();
    if path == "/api/plugins/reload" {
        return true;
    }
    for prefix in ["/api/plugin-trust", "/api/plugin-repositories", "/api/plugin-repository-policies"] {
        if path == prefix || path.starts_with(&format!("{prefix}/")) {
            return true;
        }
    }
    // Installation history and probation state remain readable for diagnostics.
    path.starts_with("/api/plugin-packages/") && r.method != "GET"
}

/// Go `pluginInstallationPolicyMiddleware`.
pub fn plugin_installation_policy_middleware(cfg: &Arc<Config>, next: BoxHandler) -> BoxHandler {
    let deny = auth_middleware(
        cfg,
        Arc::new(|w: &mut ResponseWriter, _r: &mut Request| {
            write_json(
                w,
                403,
                &string_map(&[("error", "remote plugin installation is disabled; configure plugins_remote_install_enabled locally and restart Veer")]),
            );
        }),
    );
    let cfg = Arc::clone(cfg);
    Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
        if !cfg.plugin_remote_install_enabled() && plugin_remote_install_api_request(r) {
            deny.serve_http(w, r);
            return;
        }
        next.serve_http(w, r);
    })
}
