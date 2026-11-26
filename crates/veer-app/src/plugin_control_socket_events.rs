//! Port of internal/app/plugin_control_socket_events.go: socket watchers.
//! `net.socket.watch` hands a socket to a thread that reads (or accepts)
//! in 250 ms slices and delivers each `data`, `eof`, `accept` or `error`
//! event to a worker handler of the owning generation (`kind: "socket"`,
//! context field `socket`). A watcher follows its socket across a
//! generation transfer; an event the plugin may no longer receive (an
//! endpoint outside its policy) is counted as rejected and, for an
//! accepted connection, the connection is closed.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoValue;
use veer_gocompat::time::GoTime;

use crate::gosync::Mutex;
use crate::model::LoadedPlugin;
use crate::plugin_control::{plugin_control_has_namespace_access, plugin_control_has_net_access, plugin_control_net_endpoint_policy_for};
use crate::plugin_control_runtime::{
    err_plugin_runtime_target_not_loaded, is_plugin_runtime_target_not_loaded, PluginControlEvent, PluginControlManager, PluginControlWorkerEvent,
    PLUGIN_CONTROL_EXECUTION_LOCK_TIMEOUT,
};
use crate::plugin_control_socket::{
    accepted_entry, new_plugin_control_socket_handle, plugin_control_socket_error_is_closed, plugin_control_socket_error_is_timeout,
    plugin_control_socket_permission, plugin_control_socket_remote_endpoint, plugin_socket_count_locked, is_plugin_control_socket_not_found,
    PluginControlSocketAddr, PluginControlSocketEntry, PluginControlSocketInfo, PluginControlSocketOwner, PluginControlSocketRegistry,
    PLUGIN_CONTROL_SOCKET_MAX_PAYLOAD, PLUGIN_CONTROL_SOCKET_MAX_PER_PLUGIN,
};
use crate::plugin_control_socket_api::{plugin_control_socket_addr_string_object, plugin_control_socket_info_object};
use crate::plugin_manifest::pending::plugin_control_has_permission;
use crate::plugin_native_manifest::plugin_handles_async_events;

/// Go `pluginControlSocketWatchDefaultBytes`.
pub const PLUGIN_CONTROL_SOCKET_WATCH_DEFAULT_BYTES: i64 = 64 << 10;
/// Go `pluginControlSocketWatchPollTimeout`.
pub const PLUGIN_CONTROL_SOCKET_WATCH_POLL_TIMEOUT: Duration = Duration::from_millis(250);

/// Go `errPluginControlSocketEventRejected`.
#[derive(Debug, Clone)]
pub struct PluginControlSocketEventRejected(pub String);

impl std::fmt::Display for PluginControlSocketEventRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.is_empty() {
            f.write_str("plugin socket event endpoint rejected")
        } else {
            write!(f, "plugin socket event endpoint rejected: {}", self.0)
        }
    }
}

impl std::error::Error for PluginControlSocketEventRejected {}

/// `errors.Is(err, errPluginControlSocketEventRejected)`.
pub fn is_plugin_control_socket_event_rejected(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.downcast_ref::<PluginControlSocketEventRejected>().is_some())
}

/// Go `pluginControlSocketWatchSpec`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlSocketWatchSpec {
    pub worker: String,
    pub handler: String,
    pub max_bytes: i64,
}

/// Go `pluginControlSocketWatchInfo`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlSocketWatchInfo {
    pub worker: String,
    pub handler: String,
    pub max_bytes: i64,
    pub events: u64,
    pub rejected: u64,
    pub last_event_at: GoTime,
    pub last_error: String,
}

/// Go `pluginControlSocketEvent`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlSocketEvent {
    pub r#type: String,
    pub occurred_at: GoTime,
    pub socket: PluginControlSocketInfo,
    pub accepted: Option<PluginControlSocketInfo>,
    /// Go's `[]byte`: None is nil (no `payload_hex`), an empty slice is not.
    pub payload: Option<Vec<u8>>,
    pub remote_addr: Option<PluginControlSocketAddr>,
    pub error: String,
}

impl PluginControlSocketEvent {
    /// The payload bytes the worker queue budgets count.
    pub fn payload_len(&self) -> usize {
        self.payload.as_ref().map_or(0, Vec::len)
    }
}

/// Go `pluginControlSocketEventHandler`.
pub type PluginControlSocketEventHandler = Arc<dyn Fn(&PluginControlSocketOwner, &PluginControlSocketWatchSpec, &PluginControlSocketEvent) -> Result<()> + Send + Sync>;

/// Go `pluginControlSocketWatchRuntime`.
pub struct PluginControlSocketWatchRuntime {
    pub spec: PluginControlSocketWatchSpec,
    handler: PluginControlSocketEventHandler,
    stop: AtomicBool,
    events: AtomicU64,
    rejected: AtomicU64,
    meta: Mutex<(GoTime, String)>,
}

impl std::fmt::Debug for PluginControlSocketWatchRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginControlSocketWatchRuntime").field("spec", &self.spec).finish_non_exhaustive()
    }
}

impl PluginControlSocketWatchRuntime {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    fn note_event(&self, at: &GoTime) {
        self.events.fetch_add(1, Ordering::Relaxed);
        let mut meta = self.meta.lock();
        meta.0 = at.clone();
        meta.1.clear();
    }

    fn note_rejected(&self) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
    }

    fn note_error(&self, err: &anyhow::Error) {
        self.meta.lock().1 = format!("{err:#}");
    }

    /// Go `info`.
    pub fn info(&self) -> PluginControlSocketWatchInfo {
        let (last_event_at, last_error) = self.meta.lock().clone();
        PluginControlSocketWatchInfo {
            worker: self.spec.worker.clone(),
            handler: self.spec.handler.clone(),
            max_bytes: self.spec.max_bytes,
            events: self.events.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            last_event_at,
            last_error,
        }
    }
}

impl PluginControlSocketEntry {
    /// Go `watching`.
    pub fn watching(&self) -> bool {
        self.watch.lock().is_some()
    }

    /// Go `watchInfo`.
    pub fn watch_info(&self) -> Option<PluginControlSocketWatchInfo> {
        let watch = self.watch.lock().clone();
        watch.map(|watch| watch.info())
    }

    /// Go `stopWatch`: whether a watcher was stopped.
    pub fn stop_watch(&self) -> bool {
        let Some(watch) = self.watch.lock().take() else { return false };
        watch.stop.store(true, Ordering::Release);
        true
    }

    /// Go `clearWatch`.
    fn clear_watch(&self, watch: &Arc<PluginControlSocketWatchRuntime>) {
        let mut current = self.watch.lock();
        if current.as_ref().is_some_and(|current| Arc::ptr_eq(current, watch)) {
            *current = None;
        }
    }
}

impl PluginControlSocketRegistry {
    /// Go `Watch`: starts the watcher of a socket; the same spec again is a
    /// no-op, another one an error.
    pub fn watch(
        self: &Arc<Self>,
        plugin_id: &str,
        generation: &str,
        handle: &str,
        mut spec: PluginControlSocketWatchSpec,
        handler: Option<PluginControlSocketEventHandler>,
    ) -> Result<PluginControlSocketWatchInfo> {
        let Some(handler) = handler else { return Err(anyhow!("plugin socket event handler is unavailable")) };
        if crate::config::go_trim_space(&spec.worker).is_empty() || crate::config::go_trim_space(&spec.handler).is_empty() {
            return Err(anyhow!("socket watcher worker and handler are required"));
        }
        if spec.max_bytes == 0 {
            spec.max_bytes = PLUGIN_CONTROL_SOCKET_WATCH_DEFAULT_BYTES;
        }
        if spec.max_bytes < 1 || spec.max_bytes > PLUGIN_CONTROL_SOCKET_MAX_PAYLOAD {
            return Err(anyhow!("socket watcher max_bytes must be between 1 and {PLUGIN_CONTROL_SOCKET_MAX_PAYLOAD}"));
        }
        let entry = self.entry(plugin_id, generation, handle)?;
        let watch = Arc::new(PluginControlSocketWatchRuntime {
            spec: spec.clone(),
            handler,
            stop: AtomicBool::new(false),
            events: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            meta: Mutex::new((GoTime::default(), String::new())),
        });
        {
            let mut current = entry.watch.lock();
            if let Some(current) = current.as_ref() {
                let info = current.info();
                if current.spec == spec {
                    return Ok(info);
                }
                return Err(anyhow!("socket {handle} already has a watcher"));
            }
            *current = Some(watch.clone());
        }
        let registry = self.clone();
        let thread_entry = entry.clone();
        let thread_watch = watch.clone();
        let started = std::thread::Builder::new()
            .name("veer-socket-watch".to_string())
            .spawn(move || registry.run_socket_watch(&thread_entry, &thread_watch));
        if let Err(err) = started {
            entry.clear_watch(&watch);
            return Err(anyhow!("start socket watcher: {err}"));
        }
        Ok(watch.info())
    }

    /// Go `Unwatch`: whether a watcher was stopped (false for an unknown
    /// handle).
    pub fn unwatch(&self, plugin_id: &str, generation: &str, handle: &str) -> Result<bool> {
        match self.entry(plugin_id, generation, handle) {
            Ok(entry) => Ok(entry.stop_watch()),
            Err(err) if is_plugin_control_socket_not_found(&err) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Go `runSocketWatch`.
    fn run_socket_watch(&self, entry: &Arc<PluginControlSocketEntry>, watch: &Arc<PluginControlSocketWatchRuntime>) {
        loop {
            if watch.stopped() || !self.socket_entry_current(entry) {
                break;
            }
            let (event, timed_out, err) = self.next_socket_watch_event(entry, watch.spec.max_bytes);
            if timed_out {
                continue;
            }
            if watch.stopped() {
                break;
            }
            let event = match (event, err) {
                (_, Some(err)) => {
                    if plugin_control_socket_error_is_closed(&err) || is_plugin_control_socket_not_found(&err) || !self.socket_entry_current(entry) {
                        break;
                    }
                    entry.mark_error(&err);
                    PluginControlSocketEvent { r#type: "error".into(), occurred_at: GoTime::now(), socket: entry.info(), error: format!("{err:#}"), ..Default::default() }
                }
                (Some(event), None) => event,
                (None, None) => continue,
            };
            match self.deliver_socket_watch_event(entry, watch, &event) {
                Err(err) if is_plugin_control_socket_event_rejected(&err) => {
                    watch.note_rejected();
                    if let Some(accepted) = &event.accepted {
                        if let Some(owner) = self.socket_entry_owner(entry) {
                            let _ = self.close(&owner.plugin_id, &owner.generation, &accepted.handle);
                        }
                    }
                    continue;
                }
                Err(err) => {
                    watch.note_error(&err);
                    entry.mark_error(&anyhow!("socket watch handler: {err:#}"));
                    break;
                }
                Ok(()) => {}
            }
            watch.note_event(&event.occurred_at);
            if event.r#type == "eof" || event.r#type == "error" {
                break;
            }
        }
        entry.clear_watch(watch);
    }

    /// Go `nextSocketWatchEvent`: `(event, timed out, error)`.
    fn next_socket_watch_event(&self, entry: &Arc<PluginControlSocketEntry>, max_bytes: i64) -> (Option<PluginControlSocketEvent>, bool, Option<anyhow::Error>) {
        if entry.listener.is_some() {
            return match self.accept_watched(entry, PLUGIN_CONTROL_SOCKET_WATCH_POLL_TIMEOUT) {
                Err(err) => (None, false, Some(err)),
                Ok((_, true)) => (None, true, None),
                Ok((accepted, false)) => (
                    Some(PluginControlSocketEvent { r#type: "accept".into(), occurred_at: GoTime::now(), socket: entry.info(), accepted: Some(accepted), ..Default::default() }),
                    false,
                    None,
                ),
            };
        }
        let Some(owner) = self.socket_entry_owner(entry) else { return (None, false, Some(anyhow::Error::new(crate::plugin_control_socket::PluginControlSocketNotFound))) };
        let result = match self.read_with(&owner.plugin_id, &owner.generation, &entry.handle(), max_bytes, PLUGIN_CONTROL_SOCKET_WATCH_POLL_TIMEOUT, true) {
            Err(err) => return (None, false, Some(err)),
            Ok(result) => result,
        };
        if result.timeout {
            return (None, true, None);
        }
        let r#type = if result.eof { "eof" } else { "data" };
        // Go copied the bytes with append([]byte(nil), ...): nil for an EOF
        // and for an empty datagram, so neither has a payload_hex.
        let payload = if result.payload.is_empty() { None } else { Some(result.payload) };
        (
            Some(PluginControlSocketEvent {
                r#type: r#type.into(),
                occurred_at: GoTime::now(),
                socket: entry.info(),
                payload,
                remote_addr: result.remote_addr,
                ..Default::default()
            }),
            false,
            None,
        )
    }

    /// Go `acceptWatched`: `(child, timed out)`.
    fn accept_watched(&self, parent: &Arc<PluginControlSocketEntry>, timeout: Duration) -> Result<(PluginControlSocketInfo, bool)> {
        let _read = parent.read_mu.lock();
        let listener = parent.listener.as_ref().expect("a watched listener entry");
        let conn = match listener.accept(timeout) {
            Ok(conn) => conn,
            Err(err) if plugin_control_socket_error_is_timeout(&err) => return Ok((PluginControlSocketInfo::default(), true)),
            Err(err) => {
                parent.mark_error(&err);
                return Err(err);
            }
        };
        let accepted = Arc::new(accepted_entry(parent, conn)?);
        match self.commit_watched_accept(parent, accepted.clone()) {
            Ok(info) => Ok((info, false)),
            Err(err) => {
                let _ = accepted.close();
                Err(err)
            }
        }
    }

    /// Go `commitWatchedAccept`: the child under the listener's owner,
    /// within the plugin's socket limit.
    fn commit_watched_accept(&self, parent: &Arc<PluginControlSocketEntry>, accepted: Arc<PluginControlSocketEntry>) -> Result<PluginControlSocketInfo> {
        let mut handle = new_plugin_control_socket_handle()?;
        let mut st = self.mu.lock();
        if st.closed || !st.entries.get(&parent.handle()).is_some_and(|current| Arc::ptr_eq(current, parent)) {
            return Err(err_plugin_runtime_target_not_loaded());
        }
        let owner = parent.owner();
        if plugin_socket_count_locked(&st, &owner.plugin_id) >= PLUGIN_CONTROL_SOCKET_MAX_PER_PLUGIN {
            return Err(anyhow!("plugin socket limit reached: {PLUGIN_CONTROL_SOCKET_MAX_PER_PLUGIN}"));
        }
        while st.entries.contains_key(&handle) {
            handle = new_plugin_control_socket_handle()?;
        }
        *accepted.owner.lock() = owner;
        let _ = accepted.handle.set(handle.clone());
        st.entries.insert(handle, accepted.clone());
        Ok(accepted.info())
    }

    /// Go `deliverSocketWatchEvent`: retried once when the owner changed
    /// (a generation transfer) between the attempt and its failure.
    fn deliver_socket_watch_event(&self, entry: &Arc<PluginControlSocketEntry>, watch: &PluginControlSocketWatchRuntime, event: &PluginControlSocketEvent) -> Result<()> {
        for _ in 0..2 {
            let Some(owner) = self.socket_entry_owner(entry) else { return Err(err_plugin_runtime_target_not_loaded()) };
            let result = (watch.handler)(&owner, &watch.spec, event);
            let err = match result {
                Ok(()) => return Ok(()),
                Err(err) if !is_plugin_runtime_target_not_loaded(&err) => return Err(err),
                Err(err) => err,
            };
            match self.socket_entry_owner(entry) {
                Some(current) if current != owner => continue,
                _ => return Err(err),
            }
        }
        Err(err_plugin_runtime_target_not_loaded())
    }

    /// Go `socketEntryOwner`: the entry's owner while it is registered.
    pub(crate) fn socket_entry_owner(&self, entry: &Arc<PluginControlSocketEntry>) -> Option<PluginControlSocketOwner> {
        let st = self.mu.lock();
        if st.closed || !st.entries.get(&entry.handle()).is_some_and(|current| Arc::ptr_eq(current, entry)) {
            return None;
        }
        Some(entry.owner())
    }

    /// Go `socketEntryCurrent`.
    fn socket_entry_current(&self, entry: &Arc<PluginControlSocketEntry>) -> bool {
        self.socket_entry_owner(entry).is_some()
    }
}

impl PluginControlManager {
    /// Go `deliverPluginControlSocketEvent`: the event to the watcher's
    /// worker of the owning generation (refused once the generation is no
    /// longer the plugin's control instance).
    pub fn deliver_plugin_control_socket_event(&self, owner: &PluginControlSocketOwner, spec: &PluginControlSocketWatchSpec, event: &PluginControlSocketEvent) -> Result<()> {
        let deadline = Instant::now() + PLUGIN_CONTROL_EXECUTION_LOCK_TIMEOUT;
        let lease = self.acquire_plugin_control_upgrade_lease(&owner.plugin_id, Some(deadline), false)?;
        let _lease = crate::plugin_control_lifecycle::LeaseGuard(lease);
        let (plugin, current) = {
            let st = self.mu.lock();
            let plugin = st.plugins.as_ref().and_then(|plugins| plugins.get(&owner.plugin_id)).cloned().unwrap_or_default();
            let current = st.control_vms.as_ref().and_then(|vms| vms.get(&owner.plugin_id)).is_some_and(|vm| vm.key == owner.generation);
            (plugin, current && !st.closed)
        };
        if !current || plugin.id().is_empty() {
            return Err(err_plugin_runtime_target_not_loaded());
        }
        if !plugin_handles_async_events(&plugin) {
            return Err(anyhow!("socket watcher requires worker permission"));
        }
        validate_plugin_control_socket_event_access(&plugin, event)?;
        let vm = self.get_plugin_control_vm(&plugin, "worker", &spec.worker)?;
        vm.run(
            &plugin,
            PluginControlEvent {
                kind: "socket".into(),
                worker: Some(PluginControlWorkerEvent { name: spec.worker.clone(), handler: spec.handler.clone() }),
                socket_event: Some(event.clone()),
                bypass_upgrade_gate: true,
                ..Default::default()
            },
            false,
        )?;
        Ok(())
    }
}

/// Go `validatePluginControlSocketEventAccess`: the plugin may still use
/// the socket, and the event's remote endpoint is within its policy (a
/// rejection otherwise).
pub fn validate_plugin_control_socket_event_access(plugin: &LoadedPlugin, event: &PluginControlSocketEvent) -> Result<()> {
    let info = &event.socket;
    let (permission, operation) = plugin_control_socket_permission(&info.network);
    if !plugin_control_has_permission(plugin, permission) || !plugin_control_has_net_access(plugin, operation, &info.interface) {
        return Err(anyhow!("socket event is no longer authorized for {operation} on interface {}", info.interface));
    }
    if info.namespace != "host" && (!plugin_control_has_permission(plugin, "net.namespace") || !plugin_control_has_namespace_access(plugin, &info.namespace)) {
        return Err(anyhow!("socket event namespace {} is no longer authorized", info.namespace));
    }
    let remote = if let Some(accepted) = &event.accepted {
        accepted.remote_addr.clone()
    } else if let Some(addr) = &event.remote_addr {
        addr.go_string()
    } else {
        info.remote_addr.clone()
    };
    if crate::config::go_trim_space(&remote).is_empty() {
        return Ok(());
    }
    let Some((ip, port)) = plugin_control_socket_remote_endpoint(&remote) else {
        return Err(anyhow::Error::new(PluginControlSocketEventRejected("invalid remote endpoint".into())));
    };
    if let (_, Err(err)) = plugin_control_net_endpoint_policy_for(plugin, operation, &info.interface, "", Some(ip), port) {
        return Err(anyhow::Error::new(PluginControlSocketEventRejected(format!("{err:#}"))));
    }
    Ok(())
}

/// Go `pluginControlSocketEventObject`: the `socket` field of the handler
/// context.
pub fn plugin_control_socket_event_object(event: &PluginControlSocketEvent) -> GoValue {
    let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
    out.insert("type".into(), GoValue::String(event.r#type.clone()));
    out.insert("occurred_at".into(), GoValue::String(event.occurred_at.utc().format_rfc3339_nano()));
    out.insert("socket".into(), plugin_control_socket_info_object(&event.socket));
    if let Some(accepted) = &event.accepted {
        out.insert("accepted".into(), plugin_control_socket_info_object(accepted));
    }
    if let Some(payload) = &event.payload {
        out.insert("payload_hex".into(), GoValue::String(payload.iter().map(|byte| format!("{byte:02x}")).collect()));
        out.insert("bytes".into(), GoValue::Int(payload.len() as i64));
    }
    if let Some(addr) = &event.remote_addr {
        plugin_control_socket_addr_string_object(&mut out, "remote", &addr.go_string());
    }
    if !event.error.is_empty() {
        out.insert("error".into(), GoValue::String(event.error.clone()));
    }
    GoValue::Object(out)
}
