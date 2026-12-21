//! The routes that install, update, roll back, uninstall or trust plugins,
//! manage their repositories or load changed plugin code answer 403 over
//! the network (401 without credentials) before anything else. Root on the
//! host reaches them through the local socket (`veer plugin install` ...),
//! whose chain does not have this middleware. Go had this behind
//! plugins_remote_install_enabled; the switch is gone: no configuration
//! lets the network change which plugin code runs on the host.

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

/// What the network hears on those routes.
pub const PLUGIN_INSTALL_ON_HOST: &str = "plugins are installed, updated, rolled back and removed on the host: run veer plugin install (or update, rollback, uninstall) there";

/// Go `pluginInstallationPolicyMiddleware`, without its switch.
pub fn plugin_installation_policy_middleware(cfg: &Arc<Config>, next: BoxHandler) -> BoxHandler {
    let deny = auth_middleware(
        cfg,
        Arc::new(|w: &mut ResponseWriter, _r: &mut Request| {
            write_json(w, 403, &string_map(&[("error", PLUGIN_INSTALL_ON_HOST)]));
        }),
    );
    Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
        if plugin_remote_install_api_request(r) {
            deny.serve_http(w, r);
            return;
        }
        next.serve_http(w, r);
    })
}
