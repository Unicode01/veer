//! Port of internal/app/api_plugin_secrets.go: `/api/plugin-secrets`, the
//! secret store's status (GET) and a key rotation (POST, plugin admin),
//! audited.

use std::sync::Arc;

use veer_gocompat::json::GoValue;
use veer_store::Db;

use super::plugin_audit::{audit_details, record_plugin_audit};
use super::support::{write_error, Pm};
use super::write_json;
use crate::gohttp::{Request, ResponseWriter};
use crate::model::Config;
use crate::plugin_package_trust::pending::lock_plugin_package_operations;
use crate::plugin_secrets::{plugin_secret_store_for_request_db, unavailable_plugin_secret_status, PluginSecretStore};

/// Go `handlePluginSecretsAPI`. Without a control runtime and a database
/// the store is Go's nil store: status `{"available":false}`, rotation
/// unavailable (409).
pub fn handle_plugin_secrets_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Config, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "GET" && !super::require_plugin_admin_request(w, r, Some(cfg)) {
        return;
    }
    let Some(pm) = pm else { return write_error(w, 503, "plugin secret runtime is unavailable") };
    let has_runtime = pm.plugin_control_runtime().and_then(|runtime| runtime.as_plugin_control_manager()).is_some();
    let secrets: Option<Arc<PluginSecretStore>> = match db {
        Some(db) => match plugin_secret_store_for_request_db(db, Some(pm)) {
            Ok(secrets) => Some(secrets),
            Err(err) => return write_error(w, 503, &format!("{err:#}")),
        },
        None if has_runtime => match pm.plugin_control_runtime().and_then(|runtime| runtime.as_plugin_control_manager()).map(|rt| rt.require_plugin_secret_store()) {
            Some(Ok(secrets)) => Some(secrets),
            Some(Err(err)) => return write_error(w, 503, &format!("{err:#}")),
            None => None,
        },
        None => None,
    };
    match r.method.as_str() {
        "GET" => match &secrets {
            Some(secrets) => write_json(w, 200, &secrets.status()),
            None => write_json(w, 200, &unavailable_plugin_secret_status()),
        },
        "POST" => {
            let _unlock = lock_plugin_package_operations(Some(pm));
            let result = match &secrets {
                Some(secrets) => secrets.rotate(&pm.plugin_catalog_with_config(Some(cfg))),
                None => Err(anyhow::anyhow!("persistent plugin secret key rotation is unavailable")),
            };
            match result {
                Ok(result) => {
                    record_plugin_audit(db, "", "secrets.rotate", "api", "success", audit_details([("active_key", GoValue::from(result.active_key.as_str()))]));
                    write_json(w, 200, &result);
                }
                Err(err) => {
                    let message = format!("{err:#}");
                    record_plugin_audit(db, "", "secrets.rotate", "api", "error", audit_details([("error", GoValue::from(message.as_str()))]));
                    write_error(w, 409, &message);
                }
            }
        }
        _ => crate::gohttp::error(w, "method not allowed", 405),
    }
}
