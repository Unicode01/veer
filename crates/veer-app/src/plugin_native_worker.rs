//! Port of internal/app/plugin_native_worker.go: the pool of
//! veer-plugin-worker processes that load native plugins, the worker
//! groups and demotion, and the host methods the worker serves itself
//! (with the `worker_methods` gate that keeps test doubles on the host).

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::log;

use crate::edition;
use crate::gosync::Mutex;
use crate::model::{Config, LoadedPlugin, PluginNativeWorkerState};
use crate::plugin_builtin::{linked_library_plugin, LINKED_GROUP_PREFIX};
use crate::plugin_control_runtime::{err_plugin_runtime_target_not_loaded, PluginControlManager};
use crate::plugin_native_instance::{start_plugin_native_worker, PluginNativeInstance, PluginNativeWorker};
use crate::plugin_native_manifest::{plugin_native_host_triple, PLUGIN_NATIVE_WORKER_DEDICATED, PLUGIN_NATIVE_WORKER_SHARED};

/// Go `pluginNativeWorkerEnv`: overrides the worker executable.
pub const PLUGIN_NATIVE_WORKER_ENV: &str = "VEER_PLUGIN_WORKER";
pub const PLUGIN_NATIVE_WORKER_START_TIMEOUT: Duration = Duration::from_secs(10);
pub const PLUGIN_NATIVE_WORKER_STOP_GRACE: Duration = Duration::from_millis(500);
pub const PLUGIN_NATIVE_MAX_CALLS_PER_EVENT: i64 = crate::plugin_host_protocol::PLUGIN_HOST_MAX_CALLS_PER_EVENT;

/// Go `errPluginNativeUnsupported`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginNativeUnsupported;

impl std::fmt::Display for PluginNativeUnsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("native plugins are not supported on this platform")
    }
}

impl std::error::Error for PluginNativeUnsupported {}

/// Go `errPluginNativeUnsupported` as an error value.
pub fn err_plugin_native_unsupported() -> anyhow::Error {
    anyhow::Error::new(PluginNativeUnsupported)
}

/// Go `errors.Is(err, errPluginNativeUnsupported)`.
pub fn is_plugin_native_unsupported(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.downcast_ref::<PluginNativeUnsupported>().is_some())
}

/// Go `pluginNativeWorkerMethods`: the host methods veer-plugin-worker
/// answers in the plugin's process, with the same checks and results as
/// the host: they are system calls with no host state behind them. The
/// list must match the method table in sdk/native/worker/src/local/mod.rs.
pub const PLUGIN_NATIVE_WORKER_METHODS: &[&str] = &[
    "crypto.md5",
    "crypto.randomBytes",
    // Read from handles of ebpf.mapOpen in onLocalTimer; host handlers
    // still read through the host.
    "ebpf.mapGet",
    "ebpf.mapGetPerCPU",
    "net.icmp.ping",
    "net.l2.exchange",
    "net.l2.exchangeMany",
    "net.l2.recv",
    "net.l2.recvMany",
    "net.l2.send",
    "net.link.get",
    "net.link.getOffloads",
    "net.link.list",
    "net.udp.exchange",
    "net.udp.recv",
    "net.udp.send",
    "timer.local.clear",
    "timer.local.list",
    "timer.local.setInterval",
    "timer.local.setTimeout",
];

/// Go `pluginNativeInstanceHooks`.
#[derive(Clone, Default)]
pub struct PluginNativeInstanceHooks {
    /// Receives a wake message the plugin posted from any thread.
    pub post: Option<Arc<dyn Fn(Vec<u8>) + Send + Sync>>,
    /// Receives a log line from the plugin.
    pub log: Option<Arc<dyn Fn(i32, String) + Send + Sync>>,
    /// The methods the worker may serve itself; the rest come to the host.
    /// None is Go's nil slice (`null` in the LOAD config: the worker then
    /// serves all of them).
    pub local_methods: Option<Vec<String>>,
    /// Receives the exit error when the instance's dedicated worker exits
    /// without the host stopping it (see
    /// `PluginNativeWorker::restarts_plugins_on_exit`).
    pub exit: Option<Arc<dyn Fn(String) + Send + Sync>>,
}

/// What Go's `pluginNativeWorkerPool.mu` guarded.
#[derive(Default)]
struct PoolState {
    workers: HashMap<String, Arc<PluginNativeWorker>>,
    demoted: HashMap<String, String>,
    closed: bool,
}

/// Go `pluginNativeWorkerPool`: the worker processes. Plugins that declare
/// worker "shared" share one process; "dedicated" plugins and plugins
/// demoted after a crash or hang get their own; any other name is a group
/// several plugins share.
pub struct PluginNativeWorkerPool {
    self_ref: Weak<PluginNativeWorkerPool>,
    mu: Mutex<PoolState>,
    pub cfg: Option<Arc<Config>>,
    /// Keeps a missing cgroup setup to one log line.
    pub limit_warned: AtomicBool,
}

/// Go `newPluginNativeWorkerPool`.
pub fn new_plugin_native_worker_pool(cfg: Option<Arc<Config>>) -> Arc<PluginNativeWorkerPool> {
    Arc::new_cyclic(|self_ref| PluginNativeWorkerPool {
        self_ref: self_ref.clone(),
        mu: Mutex::new(PoolState::default()),
        cfg,
        limit_warned: AtomicBool::new(false),
    })
}

impl PluginNativeWorkerPool {
    fn arc(&self) -> Arc<PluginNativeWorkerPool> {
        self.self_ref.upgrade().expect("worker pool is alive while in use")
    }

    /// Go `groupFor`.
    pub fn group_for(&self, plugin: &LoadedPlugin) -> String {
        let group = self.group_name_for(plugin);
        // Code in this binary runs in this process.
        match linked_library_plugin(&plugin.native_library_path) {
            Some(_) => format!("{LINKED_GROUP_PREFIX}{group}"),
            None => group,
        }
    }

    fn group_name_for(&self, plugin: &LoadedPlugin) -> String {
        let demoted = self.mu.lock().demoted.contains_key(plugin.id());
        let worker = match plugin.control() {
            Some(control) if !control.worker.is_empty() => control.worker.as_str(),
            _ => PLUGIN_NATIVE_WORKER_SHARED,
        };
        if demoted || worker == PLUGIN_NATIVE_WORKER_DEDICATED {
            return format!("dedicated:{}", plugin.id());
        }
        if worker == PLUGIN_NATIVE_WORKER_SHARED {
            return PLUGIN_NATIVE_WORKER_SHARED.to_string();
        }
        format!("group:{worker}")
    }

    /// Go `demote`: moves a plugin that crashed or hung its worker into a
    /// worker of its own, so it cannot take its neighbours down again.
    pub fn demote(&self, plugin_id: &str, reason: &str) {
        let mut st = self.mu.lock();
        if !st.demoted.contains_key(plugin_id) {
            st.demoted.insert(plugin_id.to_string(), reason.to_string());
            log::printf!("plugin {} moved to a dedicated worker: {}", plugin_id, reason);
        }
    }

    /// Go `demotionReason`.
    pub fn demotion_reason(&self, plugin_id: &str) -> String {
        self.mu.lock().demoted.get(plugin_id).cloned().unwrap_or_default()
    }

    /// Go `load`: starts or reuses the plugin's worker and creates an
    /// instance in it.
    pub fn load(&self, plugin: &LoadedPlugin, hooks: PluginNativeInstanceHooks, deadline: Instant) -> Result<Arc<PluginNativeInstance>> {
        if plugin.native_library_path.is_empty() {
            if !edition::PLUGIN_HOST {
                return Err(anyhow!("plugin {} is not compiled into this build of veer", plugin.id()));
            }
            let triple = plugin_native_host_triple();
            if triple.is_empty() {
                return Err(super::plugin_native_worker::err_plugin_native_unsupported());
            }
            return Err(anyhow!("plugin {} has no native library for {triple}", plugin.id()));
        }
        for _ in 0..2 {
            let worker = self.worker(&self.group_for(plugin), deadline)?;
            match worker.load(plugin, hooks.clone(), deadline) {
                Ok(instance) => return Ok(instance),
                Err((err, false)) => return Err(err),
                Err((err, true)) => {
                    // The library changed after this worker mapped an older
                    // copy: restart the worker so every plugin in it loads
                    // its current build.
                    worker.stop(&format!("{err:#}"));
                }
            }
        }
        Err(anyhow!("plugin {}: worker restart did not pick up the new library", plugin.id()))
    }

    /// Go `worker`: the running worker of `group`, or a new one.
    pub fn worker(&self, group: &str, deadline: Instant) -> Result<Arc<PluginNativeWorker>> {
        {
            let st = self.mu.lock();
            if st.closed {
                return Err(err_plugin_runtime_target_not_loaded());
            }
            if let Some(existing) = st.workers.get(group).filter(|worker| worker.alive()) {
                return Ok(existing.clone());
            }
        }
        let worker = start_plugin_native_worker(&self.arc(), group, deadline)?;
        let mut st = self.mu.lock();
        if st.closed {
            drop(st);
            worker.stop("plugin runtime closed");
            return Err(err_plugin_runtime_target_not_loaded());
        }
        if let Some(existing) = st.workers.get(group).filter(|worker| worker.alive()).cloned() {
            drop(st);
            worker.stop("another worker for this group started first");
            return Ok(existing);
        }
        st.workers.insert(group.to_string(), worker.clone());
        Ok(worker)
    }

    /// Go `forget`.
    pub fn forget(&self, worker: &Arc<PluginNativeWorker>) {
        let mut st = self.mu.lock();
        if st.workers.get(&worker.group).is_some_and(|known| Arc::ptr_eq(known, worker)) {
            st.workers.remove(&worker.group);
        }
    }

    /// Go `Close`: stops every worker; the pool starts no more.
    pub fn close(&self) {
        let workers: Vec<Arc<PluginNativeWorker>> = {
            let mut st = self.mu.lock();
            st.closed = true;
            std::mem::take(&mut st.workers).into_values().collect()
        };
        for worker in workers {
            worker.stop("plugin runtime closed");
        }
    }

    /// Go `snapshot`: the running workers for the plugin runtime status.
    pub fn snapshot(&self) -> Vec<PluginNativeWorkerState> {
        let mut workers: Vec<Arc<PluginNativeWorker>> = self.mu.lock().workers.values().cloned().collect();
        workers.sort_by(|a, b| a.group.cmp(&b.group));
        workers.iter().map(|worker| worker.state()).collect()
    }
}

/// Go `pluginWorkerReplaceable`: a host implementation that only makes the
/// system calls the worker can make itself; while the host uses it, the
/// worker may serve its methods without the host. A test double or any
/// other implementation keeps them on the host.
pub trait PluginWorkerReplaceable {
    fn worker_can_replace(&self) -> bool {
        false
    }
}

impl PluginControlManager {
    /// Go `nativeWorkerLocalMethods`: the worker methods this host lets the
    /// worker serve, those whose host implementation is the plain system
    /// one.
    pub fn native_worker_local_methods(&self) -> Vec<String> {
        let net_reads = pending::net_admin_worker_can_replace(self);
        let l2 = self.ext.l2_transport.lock().as_ref().is_some_and(|transport| transport.worker_can_replace());
        let udp = self.ext.udp_transport.lock().as_ref().is_some_and(|transport| transport.worker_can_replace());
        let icmp = self.ext.icmp_transport.lock().as_ref().is_some_and(|transport| transport.worker_can_replace());
        PLUGIN_NATIVE_WORKER_METHODS
            .iter()
            .filter(|method| {
                if method.starts_with("net.link.") {
                    net_reads
                } else if method.starts_with("net.l2.") {
                    l2
                } else if method.starts_with("net.udp.") {
                    udp
                } else if method.starts_with("net.icmp.") {
                    icmp
                } else {
                    true
                }
            })
            .map(|method| method.to_string())
            .collect()
    }
}

/// Items of later groups the pool consults.
pub mod pending {
    use crate::plugin_control_runtime::PluginControlManager;

    /// Go `pluginWorkerCanReplace(rt.netAdmin)`: the worker serves the link
    /// reads only while the runtime's net admin is the plain system one
    /// (tests that install a fake keep them on the host).
    pub fn net_admin_worker_can_replace(rt: &PluginControlManager) -> bool {
        rt.ext.net_admin.lock().as_ref().is_some_and(|admin| admin.worker_can_replace())
    }
}

#[cfg(test)]
mod tests;
