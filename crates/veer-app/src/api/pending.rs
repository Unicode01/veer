//! The handlers behind the route table of `buildAPIHandlerWithAuth` that
//! group 3d-3 (area routes: api_ipv6.go, api_managed_network*.go,
//! api_plugin_*.go) ports.
//! Each stub is named after its Go handler and takes the Go arguments; it
//! answers `501` with a `X-Veer-Riir-Pending: <Go name>` header until its
//! group replaces the body (the chain, authentication and the route
//! table's own method checks before it are done).

use std::sync::Arc;

use veer_store::Db;

use crate::gohttp::{self, Request, ResponseWriter};
use crate::model::Config;
use crate::procmgr::ProcessManager;

/// The answer of a route whose handler is not ported yet.
pub fn not_ported(w: &mut ResponseWriter, owner: &str, go_name: &str) {
    w.header().set("X-Veer-Riir-Pending", go_name);
    gohttp::error(w, &format!("RIIR-NEEDS({owner}): {go_name} is not ported yet"), 501);
}

type Pm<'a> = Option<&'a Arc<ProcessManager>>;

macro_rules! stub {
    ($owner:literal, $go:literal, $name:ident ( $($arg:ident : $ty:ty),* )) => {
        #[doc = concat!("RIIR-NEEDS(", $owner, "): Go `", $go, "`.")]
        pub fn $name(w: &mut ResponseWriter, _r: &mut Request $(, $arg: $ty)*) {
            $(let _ = $arg;)*
            not_ported(w, $owner, $go);
        }
    };
}

// ---- 3d-3: api_ipv6.go, api_managed_network*.go, api_plugin_*.go ----
stub!("3d-3", "handlePluginPrometheusMetrics", handle_plugin_prometheus_metrics(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handleHostNetwork", handle_host_network(db: Option<&Db>));
stub!("3d-3", "handleListManagedNetworks", handle_list_managed_networks(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handleAddManagedNetwork", handle_add_managed_network(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handleUpdateManagedNetwork", handle_update_managed_network(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handleDeleteManagedNetwork", handle_delete_managed_network(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handleToggleManagedNetwork", handle_toggle_managed_network(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePersistManagedNetworkBridge", handle_persist_managed_network_bridge(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handleReloadManagedNetworkRuntime", handle_reload_managed_network_runtime(pm: Pm<'_>));
stub!("3d-3", "handleRepairManagedNetworkRuntime", handle_repair_managed_network_runtime(pm: Pm<'_>));
stub!("3d-3", "handleManagedNetworkRuntimeReloadStatus", handle_managed_network_runtime_reload_status(pm: Pm<'_>));
stub!("3d-3", "handleListManagedNetworkReservations", handle_list_managed_network_reservations(db: Option<&Db>));
stub!("3d-3", "handleAddManagedNetworkReservation", handle_add_managed_network_reservation(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handleUpdateManagedNetworkReservation", handle_update_managed_network_reservation(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handleDeleteManagedNetworkReservation", handle_delete_managed_network_reservation(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handleListManagedNetworkReservationCandidates", handle_list_managed_network_reservation_candidates(db: Option<&Db>));
stub!("3d-3", "handleListIPv6Assignments", handle_list_ipv6_assignments(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handleAddIPv6Assignment", handle_add_ipv6_assignment(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handleUpdateIPv6Assignment", handle_update_ipv6_assignment(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handleDeleteIPv6Assignment", handle_delete_ipv6_assignment(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "/api/plugins/reload (inline handler after the method check)", handle_plugins_reload(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginPackageStageAPI", handle_plugin_package_stage_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginPackageApplyAPI", handle_plugin_package_apply_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginPackageBatchApplyAPI", handle_plugin_package_batch_apply_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginPackageHistoryAPI", handle_plugin_package_history_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginPackageProvenanceAPI", handle_plugin_package_provenance_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginPackageProbationsAPI", handle_plugin_package_probations_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginPackageProbationGroupsAPI", handle_plugin_package_probation_groups_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginPackageRollbackAPI", handle_plugin_package_rollback_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginPackageUninstallAPI", handle_plugin_package_uninstall_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginTrustAPI", handle_plugin_trust_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginRepositoriesAPI", handle_plugin_repositories_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginRepositoryCatalogAPI", handle_plugin_repository_catalog_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginRepositoryRefreshAPI", handle_plugin_repository_refresh_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginRepositoryStageAPI", handle_plugin_repository_stage_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginRepositoryPlanAPI", handle_plugin_repository_plan_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginRepositoryPoliciesAPI", handle_plugin_repository_policies_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginRepositoryUpdatesAPI", handle_plugin_repository_updates_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginAuditAPI", handle_plugin_audit_api(db: Option<&Db>));
stub!("3d-3", "handlePluginEventDeadLettersAPI", handle_plugin_event_dead_letters_api(db: Option<&Db>));
stub!("3d-3", "handlePluginEventDeadLetterRetryAPI", handle_plugin_event_dead_letter_retry_api(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginEventDeadLetterDiscardAPI", handle_plugin_event_dead_letter_discard_api(db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginSecretsAPI", handle_plugin_secrets_api(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));
stub!("3d-3", "handlePluginAsset", handle_plugin_asset(cfg: &Config, db: Option<&Db>, pm: Pm<'_>));

/// RIIR-NEEDS(3d-3): Go `handlePluginAPIRoute` (api_plugin_data.go): true
/// when it answered; `/api/plugins/<id>/assets/...` falls through to
/// `handlePluginAsset`.
pub fn handle_plugin_api_route(w: &mut ResponseWriter, r: &mut Request, cfg: &Config, db: Option<&Db>, pm: Pm<'_>) -> bool {
    let _ = (cfg, db, pm);
    let rest = r.url.path.strip_prefix("/api/plugins/").unwrap_or("");
    let mut parts = rest.split('/');
    let _id = parts.next();
    if parts.next() == Some("assets") {
        return false;
    }
    not_ported(w, "3d-3", "handlePluginAPIRoute");
    true
}
