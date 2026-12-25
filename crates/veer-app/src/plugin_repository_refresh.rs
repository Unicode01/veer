//! Port of internal/app/plugin_repository_refresh.go: the background
//! refresh of every repository, `plugins_repository_refresh_minutes`
//! apart (the first one 30 s after start, or sooner with a shorter
//! interval), while plugins are enabled (Go: and remote installation; the
//! repositories are added on the host now, `veer plugin repos add`).
//! Refreshing never downloads targets: it brings revocations and the
//! updates `veer plugin updates` lists.

use std::sync::Arc;
use std::time::Duration;

use veer_gocompat::log;

use crate::plugin_package_trust::new_plugin_package_manager;
use crate::plugin_repository_update::plugin_repository_refresh_results_error;
use crate::procmgr::ProcessManager;

/// Go `pluginRepositoryInitialRefreshDelay`.
pub const PLUGIN_REPOSITORY_INITIAL_REFRESH_DELAY: Duration = Duration::from_secs(30);

impl ProcessManager {
    /// Go `pluginRepositoryRefreshLoop` (a tokio task): closes
    /// `plugin_repository_refresh_done` when it ends.
    pub async fn plugin_repository_refresh_loop(self: Arc<Self>) {
        struct Done(Arc<ProcessManager>);
        impl Drop for Done {
            fn drop(&mut self) {
                self.0.plugin_repository_refresh_done.close();
            }
        }
        let _done = Done(self.clone());
        if !self.cfg.as_deref().is_some_and(|cfg| cfg.plugins_enabled()) {
            return;
        }
        let mut interval = Duration::from_secs(360 * 60);
        if let Some(cfg) = self.cfg.as_deref() {
            if cfg.plugins_repository_refresh_minutes > 0 {
                interval = Duration::from_secs(cfg.plugins_repository_refresh_minutes as u64 * 60);
            }
        }
        let mut delay = PLUGIN_REPOSITORY_INITIAL_REFRESH_DELAY.min(interval);
        loop {
            tokio::select! {
                _ = self.shutdown.wait() => return,
                _ = tokio::time::sleep(delay) => {
                    let pm = self.clone();
                    if let Err(err) = tokio::task::spawn_blocking(move || pm.refresh_plugin_repositories()).await {
                        log::printf!("plugin repository refresh ended early: {err}");
                    }
                    delay = interval;
                }
            }
        }
    }

    /// Go `refreshPluginRepositories`: under the package mutex, every
    /// repository refreshed; failures logged.
    pub fn refresh_plugin_repositories(&self) {
        let Some(cfg) = self.cfg.clone() else { return };
        if !cfg.plugins_enabled() {
            return;
        }
        let _guard = self.plugin_package_mu.lock();
        let manager = match new_plugin_package_manager(Some(cfg), self.db.clone(), Some(self)) {
            Ok(manager) => manager,
            Err(err) => {
                log::printf!("plugin repository refresh: initialize manager: {err:#}");
                return;
            }
        };
        let results = manager.refresh_all_repositories();
        if let Err(err) = plugin_repository_refresh_results_error(&results) {
            log::printf!("plugin repository refresh: {err:#}");
        }
    }
}
