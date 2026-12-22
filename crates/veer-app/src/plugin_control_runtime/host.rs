//! The host side of a plugin handler (Go `pluginControlHost`): the method
//! table (`install`), the phase and permission gates, and the argument and
//! record helpers the host methods share.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::hostvalue::{self as hv, Exception, FunctionCall, Value};
use veer_gocompat::json::{self, Decoder, GoValue, Unmarshal};
use veer_store::{Db, PluginRecord, RuleStore};

use super::pending;
use super::timers::PluginControlTimerSpec;
use super::{
    plugin_control_decode_json, plugin_control_reserved_map_reason, PluginControlManager, PluginControlTimerOperation, PluginControlVM,
    PLUGIN_CONTROL_MAX_TIMER_DELAY, PLUGIN_CONTROL_MAX_TIMER_PAYLOAD_BYTES, PLUGIN_CONTROL_MIN_TIMER_DELAY,
    PLUGIN_CONTROL_WORKER_MAX_PAYLOAD_BYTES,
};
use crate::config::go_trim_space;
use crate::gosync::{Mutex, MutexGuard};
use crate::model::{Config, LoadedPlugin, PluginAction, PluginResource, PluginResourceLimits, PluginRuntimeSurface};
use crate::plugin_manifest::pending::plugin_control_has_permission;
use crate::plugin_resource_limits::plugin_resource_limits_from_config;

/// A host method's result: a value, or the exception the plugin receives
/// (Go threw a `*hostvalue.Exception` with the same text).
pub type HostResult<T> = std::result::Result<T, Exception>;

/// Go `h.throwf(format, args...)`.
macro_rules! throwf {
    ($($arg:tt)*) => {
        return Err(::veer_gocompat::hostvalue::Exception::new(format!($($arg)*)))
    };
}
pub(crate) use throwf;

/// Go's text for a nil pointer dereference: what a Go host method returned
/// when it used a runtime the host did not have.
pub(crate) const GO_NIL_DEREFERENCE: &str = "runtime error: invalid memory address or nil pointer dereference";

/// Go `pluginControlRemoteEventInvoker`.
pub type RemoteEventInvoker =
    Arc<dyn Fn(super::PluginControlEvent, bool) -> Result<(PluginRuntimeSurface, GoValue, bool)> + Send + Sync>;

/// What a host method may change (Go's fields written during a handler).
pub struct PluginControlHostState {
    pub db: Option<Db>,
    pub cfg: Option<Arc<Config>>,
    pub plugin: Arc<LoadedPlugin>,
    pub timer_ops: Vec<PluginControlTimerOperation>,
    pub timer_event: Option<PluginControlTimerSpec>,
    pub surface: PluginRuntimeSurface,
    pub registration_phase: bool,
    pub upgrade_phase: bool,
    pub migration_phase: bool,
    pub ebpf_migration_phase: bool,
    pub resource_mutation_transaction: String,
    pub event_stack: Vec<String>,
    pub execution_deadline: Option<Instant>,
    pub remote_event_invoker: Option<RemoteEventInvoker>,
    /// Go `mapController` and the interfaces asserted on it (from the runtime).
    pub controllers: super::PluginControlControllers,
    /// Go `l2Transport` and `udpTransport` (3c-7's; from the runtime).
    pub l2_transport: Option<Arc<dyn pending::PluginControlL2Transport>>,
    pub udp_transport: Option<Arc<dyn pending::PluginControlUDPTransport>>,
    /// `net.icmp.ping`'s probes (from the runtime).
    pub icmp_transport: Option<Arc<dyn crate::plugin_control_icmp::PluginControlICMPTransport>>,
    /// Go `netAdmin` (3c-6's; from the runtime).
    pub net_admin: Option<Arc<dyn crate::plugin_control_net::PluginControlNetAdmin>>,
}

/// Go `pluginControlHost`. Host methods are called on the VM's thread (or
/// the thread a test drives them from); the state is locked only for short
/// reads and writes, never across a call that can run a nested handler.
pub struct PluginControlHost {
    self_ref: Weak<PluginControlHost>,
    vm: Mutex<hv::Runtime>,
    pub runtime: Option<Weak<PluginControlManager>>,
    pub worker_vm: bool,
    pub worker_name: String,
    pub control_generation: String,
    pub execution_stop: Option<Weak<PluginControlVM>>,
    pub state: Mutex<PluginControlHostState>,
}

impl std::fmt::Debug for PluginControlHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginControlHost").field("plugin", &self.plugin().id()).field("worker", &self.worker_name).finish_non_exhaustive()
    }
}

impl PluginControlHost {
    fn build(
        plugin: LoadedPlugin,
        runtime: Option<&PluginControlManager>,
        worker_vm: bool,
        worker_name: &str,
        control_generation: &str,
        execution_stop: Option<Weak<PluginControlVM>>,
        registration_phase: bool,
    ) -> Arc<PluginControlHost> {
        Arc::new_cyclic(|self_ref| PluginControlHost {
            self_ref: self_ref.clone(),
            vm: Mutex::new(hv::Runtime::new()),
            runtime: runtime.map(|rt| rt.weak()),
            worker_vm,
            worker_name: worker_name.to_string(),
            control_generation: control_generation.to_string(),
            execution_stop,
            state: Mutex::new(PluginControlHostState {
                db: runtime.and_then(|rt| rt.db.clone()),
                cfg: runtime.and_then(|rt| rt.cfg.clone()),
                plugin: Arc::new(plugin),
                timer_ops: Vec::new(),
                timer_event: None,
                surface: PluginRuntimeSurface::default(),
                registration_phase,
                upgrade_phase: false,
                migration_phase: false,
                ebpf_migration_phase: false,
                resource_mutation_transaction: String::new(),
                event_stack: Vec::new(),
                execution_deadline: None,
                remote_event_invoker: None,
                controllers: runtime.map(|rt| rt.controllers.clone()).unwrap_or_default(),
                l2_transport: runtime.and_then(|rt| rt.ext.l2_transport.lock().clone()),
                udp_transport: runtime.and_then(|rt| rt.ext.udp_transport.lock().clone()),
                icmp_transport: runtime.and_then(|rt| rt.ext.icmp_transport.lock().clone()),
                net_admin: runtime.and_then(|rt| rt.ext.net_admin.lock().clone()),
            }),
        })
    }

    /// Go `&pluginControlHost{vm: hv.New(), plugin: plugin}`: a host with no
    /// runtime (the method discovery and the capability probes). Call
    /// [`install`](Self::install) before use.
    pub fn new_unbound(plugin: LoadedPlugin) -> Arc<PluginControlHost> {
        Self::build(plugin, None, false, "", "", None, false)
    }

    /// [`new_unbound`](Self::new_unbound) in a worker's context (Go's
    /// `workerVM` and `workerName` set on a bare host).
    pub fn new_unbound_worker(plugin: LoadedPlugin, worker_name: &str) -> Arc<PluginControlHost> {
        Self::build(plugin, None, true, worker_name, "", None, false)
    }

    /// Go `newControlHost`: a host for a VM, installed, in the
    /// registration phase.
    pub fn new_for_vm(vm: &Arc<PluginControlVM>, rt: &PluginControlManager, plugin: &LoadedPlugin) -> Result<Arc<PluginControlHost>> {
        let control_generation = super::plugin_control_vm_key(plugin, "control", "")?;
        let host = Self::build(
            plugin.clone(),
            Some(rt),
            vm.mode == "worker",
            &vm.worker_name,
            &control_generation,
            Some(Arc::downgrade(vm)),
            true,
        );
        host.install()?;
        Ok(host)
    }

    /// The host as an `Arc`.
    pub fn arc(&self) -> Arc<PluginControlHost> {
        self.self_ref.upgrade().expect("plugin control host is alive while in use")
    }

    /// The method table (Go `h.vm`).
    pub fn vm(&self) -> MutexGuard<'_, hv::Runtime> {
        self.vm.lock()
    }

    /// Go `h.runtime` (None when the host has none or it is gone).
    pub fn runtime(&self) -> Option<Arc<PluginControlManager>> {
        self.runtime.as_ref()?.upgrade()
    }

    pub fn plugin(&self) -> Arc<LoadedPlugin> {
        self.state.lock().plugin.clone()
    }

    pub fn set_plugin(&self, plugin: LoadedPlugin) {
        self.state.lock().plugin = Arc::new(plugin);
    }

    pub fn db(&self) -> Option<Db> {
        self.state.lock().db.clone()
    }

    pub fn set_db(&self, db: Option<Db>) {
        self.state.lock().db = db;
    }

    pub fn cfg(&self) -> Option<Arc<Config>> {
        self.state.lock().cfg.clone()
    }

    pub fn set_cfg(&self, cfg: Option<Arc<Config>>) {
        self.state.lock().cfg = cfg;
    }

    pub fn set_registration_phase(&self, registration: bool) {
        self.state.lock().registration_phase = registration;
    }

    pub fn registration_phase(&self) -> bool {
        self.state.lock().registration_phase
    }

    pub fn surface(&self) -> PluginRuntimeSurface {
        self.state.lock().surface.clone()
    }

    pub fn execution_deadline(&self) -> Option<Instant> {
        self.state.lock().execution_deadline
    }

    pub fn set_execution_deadline(&self, deadline: Option<Instant>) {
        self.state.lock().execution_deadline = deadline;
    }

    pub fn set_remote_event_invoker(&self, invoker: Option<RemoteEventInvoker>) {
        self.state.lock().remote_event_invoker = invoker;
    }

    pub fn resource_mutation_transaction(&self) -> String {
        self.state.lock().resource_mutation_transaction.clone()
    }

    fn bind(&self, method: fn(&PluginControlHost, &FunctionCall) -> HostResult<Value>) -> Value {
        let weak = self.self_ref.clone();
        Value::function(move |call| match weak.upgrade() {
            Some(host) => method(&host, &call),
            None => Err(Exception::new("plugin host capability broker is unavailable")),
        })
    }

    /// Go `install`: the host API objects and their functions.
    pub fn install(&self) -> Result<()> {
        type Method = fn(&PluginControlHost, &FunctionCall) -> HostResult<Value>;
        let mut vm = self.vm.lock();
        let object = |entries: &[(&str, Method)]| -> Result<hv::Object> {
            let object = vm.new_object();
            for (name, method) in entries {
                object.set(name, self.bind(*method)).map_err(|err| anyhow!(err))?;
            }
            Ok(object)
        };

        let process = object(&[
            ("start", Self::process_start),
            ("status", Self::process_status),
            ("list", Self::process_list),
            ("stop", Self::process_stop),
            ("restart", Self::process_restart),
            ("logs", Self::process_logs),
            ("clearWorkDir", Self::process_clear_work_dir),
            ("binaryInstall", Self::process_binary_install),
            ("binaryStatus", Self::process_binary_status),
            ("binarySelect", Self::process_binary_select),
            ("binaryRemove", Self::process_binary_remove),
            ("exec", Self::process_exec),
        ])?;
        let plugin = object(&[
            ("host", Self::plugin_host_info),
            ("attachments", Self::plugin_attachments),
            ("capabilities", Self::plugin_register_capabilities),
            ("resource", Self::plugin_register_resource),
            ("action", Self::plugin_register_action),
            ("service", Self::plugin_register_service),
            ("virtualInterface", Self::plugin_register_virtual_interface),
            ("pipelineNode", Self::plugin_register_pipeline_node),
            ("handoff", Self::plugin_register_handoff),
        ])?;
        let pipeline = object(&[
            ("node", Self::plugin_register_pipeline_node),
            ("handoff", Self::plugin_register_handoff),
            ("attach", Self::pipeline_attach),
        ])?;
        let kv = object(&[("get", Self::kv_get), ("set", Self::kv_set), ("delete", Self::kv_delete), ("list", Self::kv_list)])?;
        let resources = object(&[
            ("get", Self::resource_get),
            ("set", Self::resource_set),
            ("delete", Self::resource_delete),
            ("list", Self::resource_list),
            ("transaction", Self::resource_transaction),
        ])?;
        let plugins = vm.new_object();
        let plugin_resources = object(&[
            ("get", Self::plugin_resource_get),
            ("list", Self::plugin_resource_list),
            ("set", Self::plugin_resource_set),
            ("delete", Self::plugin_resource_delete),
            ("transaction", Self::plugin_resource_transaction),
        ])?;
        plugins.set("resources", plugin_resources).map_err(|err| anyhow!(err))?;
        plugins.set("actions", object(&[("call", Self::plugin_action_call)])?).map_err(|err| anyhow!(err))?;
        plugins
            .set(
                "services",
                object(&[("list", Self::plugin_service_list), ("resolve", Self::plugin_service_resolve), ("call", Self::plugin_service_call)])?,
            )
            .map_err(|err| anyhow!(err))?;
        let ebpf = object(&[
            ("loadObject", Self::ebpf_load_object),
            ("mapPut", Self::ebpf_map_put),
            ("mapTransaction", Self::ebpf_map_transaction),
            ("mapGet", Self::ebpf_map_get),
            ("mapGetPerCPU", Self::ebpf_map_get_per_cpu),
            ("mapScan", Self::ebpf_map_scan),
            ("mapDelete", Self::ebpf_map_delete),
            ("mapClear", Self::ebpf_map_clear),
            ("ringRead", Self::ebpf_ring_read),
            ("ringSubscribe", Self::ebpf_ring_subscribe),
            ("ringStats", Self::ebpf_ring_stats),
            ("monotonicMs", Self::ebpf_monotonic_ms),
            ("mapOpen", Self::ebpf_map_open),
            ("mapShare", Self::ebpf_map_share),
        ])?;
        let hooks = object(&[("attach", Self::hook_attach)])?;
        let ui = object(&[("register", Self::ui_register)])?;

        let net = vm.new_object();
        let set = |parent: &hv::Object, name: &str, child: hv::Object| parent.set(name, child).map_err(|err| anyhow!(err));
        set(
            &net,
            "l2",
            object(&[
                ("send", Self::l2_send),
                ("recv", Self::l2_recv),
                ("recvMany", Self::l2_recv_many),
                ("exchange", Self::l2_exchange),
                ("exchangeMany", Self::l2_exchange_many),
            ])?,
        )?;
        set(&net, "udp", object(&[("send", Self::udp_send), ("recv", Self::udp_recv), ("exchange", Self::udp_exchange)])?)?;
        set(&net, "icmp", object(&[("ping", Self::net_icmp_ping)])?)?;
        set(
            &net,
            "socket",
            object(&[
                ("open", Self::socket_open),
                ("listen", Self::socket_listen),
                ("accept", Self::socket_accept),
                ("read", Self::socket_read),
                ("write", Self::socket_write),
                ("close", Self::socket_close),
                ("status", Self::socket_status),
                ("list", Self::socket_list),
                ("watch", Self::socket_watch),
                ("unwatch", Self::socket_unwatch),
                ("watchList", Self::socket_watch_list),
            ])?,
        )?;
        set(&net, "http", object(&[("request", Self::http_request)])?)?;
        set(&net, "dns", object(&[("lookup", Self::dns_lookup)])?)?;
        set(&net, "prefix", object(&[("subnet", Self::net_prefix_subnet)])?)?;
        set(&net, "lease", object(&[("list", Self::net_lease_list), ("restore", Self::net_lease_restore)])?)?;
        set(
            &net,
            "namespace",
            object(&[
                ("get", Self::net_namespace_get),
                ("list", Self::net_namespace_list),
                ("ensure", Self::net_namespace_ensure),
                ("delete", Self::net_namespace_delete),
                ("release", Self::net_namespace_release),
                ("owned", Self::net_namespace_owned),
            ])?,
        )?;
        set(
            &net,
            "tuntap",
            object(&[
                ("ensure", Self::net_tuntap_ensure),
                ("close", Self::net_tuntap_close),
                ("read", Self::net_tuntap_read),
                ("write", Self::net_tuntap_write),
                ("list", Self::net_tuntap_list),
                ("owned", Self::net_tuntap_owned),
            ])?,
        )?;
        set(
            &net,
            "link",
            object(&[
                ("get", Self::net_link_get),
                ("list", Self::net_link_list),
                ("ensureBridge", Self::net_link_ensure_bridge),
                ("ensureVeth", Self::net_link_ensure_veth),
                ("ensureHelperWAN", Self::net_link_ensure_helper_wan),
                ("ensureDummy", Self::net_link_ensure_dummy),
                ("ensureMacvlan", Self::net_link_ensure_macvlan),
                ("ensureVLAN", Self::net_link_ensure_vlan),
                ("ensureVRF", Self::net_link_ensure_vrf),
                ("delete", Self::net_link_delete),
                ("release", Self::net_link_release),
                ("owned", Self::net_link_owned),
                ("setMaster", Self::net_link_set_master),
                ("clearMaster", Self::net_link_clear_master),
                ("setUp", Self::net_link_set_up),
                ("setMTU", Self::net_link_set_mtu),
                ("setARP", Self::net_link_set_arp),
                ("setPromiscuous", Self::net_link_set_promiscuous),
                ("getOffloads", Self::net_link_get_offloads),
                ("setOffloads", Self::net_link_set_offloads),
                ("setGSO", Self::net_link_set_gso),
            ])?,
        )?;
        set(&net, "addr", object(&[("replace", Self::net_addr_replace), ("delete", Self::net_addr_delete)])?)?;
        set(
            &net,
            "route",
            object(&[("replace", Self::net_route_replace), ("delete", Self::net_route_delete), ("transaction", Self::net_route_transaction)])?,
        )?;
        set(
            &net,
            "rule",
            object(&[("replace", Self::net_rule_replace), ("delete", Self::net_rule_delete), ("transaction", Self::net_rule_transaction)])?,
        )?;
        set(
            &net,
            "neigh",
            object(&[
                ("list", Self::net_neigh_list),
                ("replace", Self::net_neigh_replace),
                ("delete", Self::net_neigh_delete),
                ("transaction", Self::net_neigh_transaction),
            ])?,
        )?;
        let bridge = vm.new_object();
        set(&bridge, "fdb", object(&[("list", Self::net_bridge_fdb_list)])?)?;
        set(&net, "bridge", bridge)?;
        set(&net, "qdisc", object(&[("list", Self::net_qdisc_list), ("replace", Self::net_qdisc_replace), ("delete", Self::net_qdisc_delete)])?)?;

        let timer = object(&[
            ("setTimeout", Self::timer_set_timeout),
            ("setInterval", Self::timer_set_interval),
            ("clear", Self::timer_clear),
            ("list", Self::timer_list),
        ])?;
        // The worker serves these (sdk/native/worker/src/local/timers.rs).
        set(
            &timer,
            "local",
            object(&[
                ("setTimeout", Self::timer_local_unavailable),
                ("setInterval", Self::timer_local_unavailable),
                ("clear", Self::timer_local_unavailable),
                ("list", Self::timer_local_unavailable),
            ])?,
        )?;
        let worker = object(&[
            ("call", Self::worker_call),
            ("dispatch", Self::worker_dispatch),
            ("list", Self::worker_list),
            ("stats", Self::worker_stats),
        ])?;
        let events = object(&[
            ("subscribe", Self::event_subscribe),
            ("publish", Self::event_publish),
            ("stats", Self::event_stats),
            ("deadLetters", Self::event_dead_letters),
            ("retry", Self::event_retry),
            ("discard", Self::event_discard),
        ])?;
        let operations = object(&[
            ("begin", Self::operation_begin),
            ("get", Self::operation_get),
            ("getByKey", Self::operation_get_by_key),
            ("list", Self::operation_list),
            ("claim", Self::operation_claim),
            ("checkpoint", Self::operation_checkpoint),
            ("complete", Self::operation_complete),
            ("retry", Self::operation_retry),
            ("fail", Self::operation_fail),
            ("cancel", Self::operation_cancel),
            ("remove", Self::operation_remove),
            ("stats", Self::operation_stats),
        ])?;
        let metrics = object(&[
            ("counter", Self::metric_counter),
            ("gauge", Self::metric_gauge),
            ("delete", Self::metric_delete),
            ("clear", Self::metric_clear),
            ("list", Self::metric_list),
        ])?;
        let crypto = object(&[("md5", Self::crypto_md5), ("randomBytes", Self::crypto_random_bytes), ("sha256File", Self::crypto_sha256_file)])?;
        let secret = object(&[("get", Self::secret_get), ("set", Self::secret_set), ("delete", Self::secret_delete)])?;
        let blob = object(&[
            ("begin", Self::blob_begin),
            ("write", Self::blob_write),
            ("commit", Self::blob_commit),
            ("abort", Self::blob_abort),
            ("put", Self::blob_put),
            ("read", Self::blob_read),
            ("stat", Self::blob_stat),
            ("list", Self::blob_list),
            ("delete", Self::blob_delete),
            ("verify", Self::blob_verify),
        ])?;
        let files = object(&[
            ("list", Self::files_list),
            ("stat", Self::files_stat),
            ("read", Self::files_read),
            ("put", Self::files_put),
            ("delete", Self::files_delete),
        ])?;
        let log = object(&[("info", Self::log_info), ("error", Self::log_error), ("warn", Self::log_warn), ("debug", Self::log_debug)])?;
        let dataplane = vm.new_object();
        set(&dataplane, "flows", object(&[("evict", Self::dataplane_flows_evict)])?)?;
        set(&dataplane, "accounting", object(&[("read", Self::dataplane_accounting_read)])?)?;
        set(&dataplane, "latency", object(&[("read", Self::dataplane_latency_read)])?)?;
        set(&dataplane, "egressTargets", object(&[("list", Self::dataplane_egress_targets_list)])?)?;
        let devices = object(&[("list", Self::devices_list)])?;

        vm.set("process", process);
        vm.set("plugin", plugin);
        vm.set("pipeline", pipeline);
        vm.set("kv", kv);
        vm.set("resources", resources);
        vm.set("plugins", plugins);
        vm.set("ebpf", ebpf);
        vm.set("hooks", hooks);
        vm.set("ui", ui);
        vm.set("net", net);
        vm.set("timer", timer);
        vm.set("worker", worker);
        vm.set("events", events);
        vm.set("operations", operations);
        vm.set("metrics", metrics);
        vm.set("crypto", crypto);
        vm.set("secret", secret);
        vm.set("blob", blob);
        vm.set("files", files);
        vm.set("log", log);
        vm.set("dataplane", dataplane);
        vm.set("devices", devices);
        Ok(())
    }

    // ---- gates ----

    /// Go `requirePermission`.
    pub fn require_permission(&self, permission: &str) -> HostResult<()> {
        let st = self.state.lock();
        if st.migration_phase {
            throwf!("permission {permission} is unavailable during plugin resource migration");
        }
        if st.upgrade_phase {
            throwf!("permission {permission} is unavailable during plugin upgrade snapshot/restore");
        }
        if st.ebpf_migration_phase && permission != "ebpf.map_read" && permission != "ebpf.map_write" {
            throwf!("permission {permission} is unavailable during eBPF state migration");
        }
        if st.registration_phase && !plugin_control_registration_permission_allowed(permission) {
            throwf!("permission {permission} is unavailable during plugin registration");
        }
        if !plugin_control_has_permission(&st.plugin, permission) {
            throwf!("permission {permission} is required");
        }
        Ok(())
    }

    /// Go `requireDeclaredPermission`.
    pub fn require_declared_permission(&self, permission: &str) -> HostResult<()> {
        if !plugin_control_has_permission(&self.plugin(), permission) {
            throwf!("permission {permission} is required");
        }
        Ok(())
    }

    /// Go `requireRegistrationPermission`.
    pub fn require_registration_permission(&self, permission: &str, api: &str) -> HostResult<()> {
        {
            let st = self.state.lock();
            if st.migration_phase {
                throwf!("{api} is unavailable during plugin resource migration");
            }
            if st.upgrade_phase {
                throwf!("{api} is unavailable during plugin upgrade snapshot/restore");
            }
            if st.ebpf_migration_phase {
                throwf!("{api} is unavailable during eBPF state migration");
            }
            if !st.registration_phase {
                throwf!("{api} is only available during plugin registration");
            }
        }
        self.require_permission(permission)
    }

    /// Go `requirePluginResourceAccess`.
    pub fn require_plugin_resource_access(&self, target_plugin_id: &str, resource_id: &str, method: &str, api: &str) -> HostResult<()> {
        if !pending::plugin_control_has_resource_access(&self.plugin(), target_plugin_id, resource_id, method) {
            throwf!("{api}: resource access {target_plugin_id}/{resource_id} method {method} is not declared");
        }
        Ok(())
    }

    /// Go `requirePluginActionAccess`.
    pub fn require_plugin_action_access(&self, target_plugin_id: &str, action_id: &str, api: &str) -> HostResult<()> {
        if !pending::plugin_control_has_action_access(&self.plugin(), target_plugin_id, action_id) {
            throwf!("{api}: action access {target_plugin_id}/{action_id} is not declared");
        }
        Ok(())
    }

    /// Go `requireWritablePluginMap`.
    pub fn require_writable_plugin_map(&self, map_name: &str, api: &str) -> HostResult<()> {
        self.require_plugin_map(map_name, api)
    }

    /// Go `requirePluginMap`.
    pub fn require_plugin_map(&self, map_name: &str, api: &str) -> HostResult<()> {
        let map_name = go_trim_space(map_name);
        if let Some(reason) = plugin_control_reserved_map_reason(map_name) {
            throwf!("{api}: map {map_name} is reserved for {reason}");
        }
        Ok(())
    }

    /// Go `requirePluginObjectID`.
    pub fn require_plugin_object_id(&self, object_id: &str, api: &str) -> HostResult<()> {
        if object_id.is_empty() {
            return Ok(());
        }
        let st = self.state.lock();
        if st.surface.objects.iter().any(|object| object.id == object_id) || st.plugin.objects.iter().any(|object| object.id == object_id) {
            return Ok(());
        }
        throwf!("{api}: object {object_id} is not declared");
    }

    /// Go `requiredResource`.
    pub fn required_resource(&self, call: &FunctionCall, index: usize) -> HostResult<PluginResource> {
        let resource_id = self.required_token_arg(call, index, "resource")?;
        let st = self.state.lock();
        if let Some(resource) = st.surface.resources.iter().find(|resource| resource.id == resource_id) {
            return Ok(resource.clone());
        }
        if let Some(resource) = st.plugin.resources.iter().find(|resource| resource.id == resource_id) {
            return Ok(resource.clone());
        }
        throwf!("resource {resource_id} is not declared");
    }

    /// Go's lookup of a target plugin in `requiredTargetPluginResource` and
    /// `requiredTargetPluginAction`.
    fn required_target_plugin(&self, plugin_id: &str) -> HostResult<LoadedPlugin> {
        let mut found: Option<LoadedPlugin> = None;
        if let Some(rt) = self.runtime() {
            found = rt.mu.lock().plugins.as_ref().and_then(|plugins| plugins.get(plugin_id)).cloned();
        }
        if found.is_none() {
            let runtime = self.runtime();
            let catalog_cfg = pending::plugin_catalog_config_for_process(
                super::plugin_control_process_manager(runtime.as_deref()).as_deref(),
                self.cfg().as_deref(),
            );
            let catalog = pending::load_plugin_catalog_with_control_registration_and_state(catalog_cfg.as_ref(), self.db().as_ref());
            found = catalog.plugins.iter().find(|candidate| candidate.id() == plugin_id).cloned();
        }
        match found {
            Some(plugin) if !plugin.builtin && plugin.status == crate::plugin_manifest::pending::PLUGIN_STATUS_ACTIVE => {
                self.require_target_plugin_enabled(plugin_id)?;
                Ok(plugin)
            }
            _ => throwf!("plugin {plugin_id} is not active"),
        }
    }

    /// Go `requiredTargetPluginResource`.
    pub fn required_target_plugin_resource(&self, plugin_id: &str, resource_id: &str) -> HostResult<(LoadedPlugin, PluginResource)> {
        let plugin_id = match pending::plugin_path_token(plugin_id) {
            Ok(id) => id,
            Err(err) => throwf!("plugin: {err:#}"),
        };
        let resource_id = match pending::plugin_path_token(resource_id) {
            Ok(id) => id,
            Err(err) => throwf!("resource: {err:#}"),
        };
        let plugin = self.required_target_plugin(&plugin_id)?;
        if let Some(resource) = plugin.resources.iter().find(|resource| resource.id == resource_id).cloned() {
            return Ok((plugin, resource));
        }
        throwf!("resource {plugin_id}/{resource_id} is not declared");
    }

    /// Go `requiredTargetPluginAction`.
    pub fn required_target_plugin_action(&self, plugin_id: &str, action_id: &str) -> HostResult<(LoadedPlugin, PluginAction)> {
        let plugin_id = match pending::plugin_path_token(plugin_id) {
            Ok(id) => id,
            Err(err) => throwf!("plugin: {err:#}"),
        };
        let action_id = match pending::plugin_path_token(action_id) {
            Ok(id) => id,
            Err(err) => throwf!("action: {err:#}"),
        };
        let plugin = self.required_target_plugin(&plugin_id)?;
        if let Some(action) = plugin.actions.iter().find(|action| action.id == action_id).cloned() {
            return Ok((plugin, action));
        }
        throwf!("action {plugin_id}/{action_id} is not declared");
    }

    /// Go `requireTargetPluginEnabled`.
    pub fn require_target_plugin_enabled(&self, plugin_id: &str) -> HostResult<()> {
        let Some(db) = self.db() else { return Ok(()) };
        match veer_store::plugin_state_or_nil(&db, plugin_id) {
            Err(err) => throwf!("plugin {plugin_id} state lookup failed: {err:#}"),
            Ok(Some(state)) if !state.enabled => throwf!("plugin {plugin_id} is not active"),
            Ok(_) => Ok(()),
        }
    }

    // ---- arguments ----

    /// Go `requiredTokenArg`.
    pub fn required_token_arg(&self, call: &FunctionCall, index: usize, name: &str) -> HostResult<String> {
        let value = call.argument(index);
        if value.is_undefined() || value.is_null() {
            throwf!("{name} is required");
        }
        match pending::plugin_path_token(&value.string()) {
            Ok(token) => Ok(token),
            Err(err) => throwf!("{name}: {err:#}"),
        }
    }

    /// Go `requiredHandlerArg`.
    pub fn required_handler_arg(&self, call: &FunctionCall, index: usize, name: &str) -> HostResult<String> {
        let value = call.argument(index);
        if value.is_undefined() || value.is_null() {
            throwf!("{name} is required");
        }
        let value = go_trim_space(&value.string()).to_string();
        if !valid_plugin_control_handler_name(&value) {
            throwf!("{name} contains invalid handler name");
        }
        Ok(value)
    }

    /// Go `requiredMapNameArg`.
    pub fn required_map_name_arg(&self, call: &FunctionCall, index: usize, name: &str) -> HostResult<String> {
        let value = call.argument(index);
        if value.is_undefined() || value.is_null() {
            throwf!("{name} is required");
        }
        let value = go_trim_space(&value.string()).to_string();
        if value.is_empty() || value.contains('\0') || value.len() > 64 {
            throwf!("{name} contains invalid characters");
        }
        Ok(value)
    }

    /// Go `jsonFromValue`.
    pub fn json_from_value(&self, value: &Value) -> HostResult<String> {
        if value.is_undefined() {
            throwf!("value must not be undefined");
        }
        let data = match json::marshal(&value.export()) {
            Ok(data) => data,
            Err(err) => throwf!("marshal json: {err}"),
        };
        match pending::canonical_plugin_record_json(&data) {
            Ok(out) => Ok(out),
            Err(err) => throwf!("{err:#}"),
        }
    }

    /// Go `exportJSONValue`: the value through JSON into `out`, unknown
    /// fields rejected.
    pub fn export_json_value<T: Unmarshal>(&self, value: &Value, out: &mut T, api: &str) -> HostResult<()> {
        let raw = match json::marshal(&value.export()) {
            Ok(raw) => raw,
            Err(err) => throwf!("{api}: {err}"),
        };
        let mut decoder = Decoder::new(&raw[..]);
        decoder.disallow_unknown_fields();
        if let Err(err) = decoder.decode(out) {
            throwf!("{api}: {err}");
        }
        Ok(())
    }

    /// Go `workerRequestFromCall`.
    pub fn worker_request_from_call(&self, call: &FunctionCall, api: &str) -> HostResult<(String, String, Vec<u8>)> {
        if self.worker_vm {
            throwf!("{api} is unavailable inside plugin workers");
        }
        let name = self.required_token_arg(call, 0, "worker")?;
        let handler = self.required_handler_arg(call, 1, "handler")?;
        let mut payload = b"{}".to_vec();
        let argument = call.argument(2);
        if !argument.is_undefined() && !argument.is_null() {
            payload = self.json_from_value(&argument)?.into_bytes();
        }
        if payload.len() > PLUGIN_CONTROL_WORKER_MAX_PAYLOAD_BYTES {
            throwf!("{api} payload exceeds {PLUGIN_CONTROL_WORKER_MAX_PAYLOAD_BYTES} bytes");
        }
        Ok((name, handler, payload))
    }

    /// Go `pluginResourceJSONFromValue`.
    pub fn plugin_resource_json_from_value(&self, value: &Value, resource: &PluginResource, existing: Option<&PluginRecord>, api: &str) -> HostResult<String> {
        if value.is_undefined() {
            throwf!("{api}: value must not be undefined");
        }
        let data = match json::marshal(&value.export()) {
            Ok(data) => data,
            Err(err) => throwf!("{api}: marshal json: {err}"),
        };
        let out = match existing {
            Some(existing) => pending::plugin_record_data_json_for_update(&data, resource, &existing.data_json),
            None => pending::plugin_record_data_json(&data, resource),
        };
        match out {
            Ok(out) => Ok(out),
            Err(err) => throwf!("{api}: {err:#}"),
        }
    }

    /// Go `listPageFromArg`.
    pub fn list_page_from_arg(&self, call: &FunctionCall, index: usize, api: &str) -> HostResult<pending::PluginRecordListPage> {
        let value = call.argument(index);
        if value.is_undefined() || value.is_null() {
            return Ok(pending::normalize_plugin_record_list_page(0, false, 0, false).expect("default page is valid"));
        }
        let obj = match value.to_object() {
            Ok(obj) => obj,
            Err(_) => throwf!("{api} options must be an object"),
        };
        let (limit, has_limit) = optional_list_int_object_field(&obj, "limit");
        let (offset, has_offset) = optional_list_int_object_field(&obj, "offset");
        match pending::normalize_plugin_record_list_page(limit, has_limit, offset, has_offset) {
            Ok(page) => Ok(page),
            Err(err) => throwf!("{api}: {err:#}"),
        }
    }

    /// Go `valueFromRecord`.
    pub fn value_from_record(&self, record: &PluginRecord) -> Value {
        hv::to_value(record_object(record, record.data_json.as_bytes()))
    }

    /// Go `valueFromRecordWithResource`.
    pub fn value_from_record_with_resource(&self, record: &PluginRecord, resource: &PluginResource, redact: bool) -> Value {
        let data = if redact { pending::redact_plugin_resource_data(&record.data_json, resource) } else { record.data_json.clone().into_bytes() };
        hv::to_value(record_object(record, &data))
    }

    /// Go `recordsForScriptWithResource` (`recordsForScript` without one).
    pub fn records_for_script(&self, records: &[PluginRecord], resource: Option<&PluginResource>) -> Value {
        let items: Vec<GoValue> = records
            .iter()
            .map(|record| match resource {
                Some(resource) => record_object(record, &pending::redact_plugin_resource_data(&record.data_json, resource)),
                None => record_object(record, record.data_json.as_bytes()),
            })
            .collect();
        go_typed_slice(GoValue::Array(items))
    }

    /// Go `ebpfMapPutArgs`.
    pub fn ebpf_map_put_args(&self, call: &FunctionCall) -> HostResult<(String, String, Vec<u8>, Vec<u8>)> {
        let mut offset = 0;
        let mut object_id = String::new();
        if call.arguments.len() == 4 {
            object_id = self.required_token_arg(call, 0, "object")?;
            offset = 1;
        }
        let map_name = self.required_map_name_arg(call, offset, "map")?;
        let key = self.hex_arg(call, offset + 1, "key")?;
        let value = self.hex_arg(call, offset + 2, "value")?;
        Ok((object_id, map_name, key, value))
    }

    /// Go `ebpfMapDeleteArgs`.
    pub fn ebpf_map_delete_args(&self, call: &FunctionCall) -> HostResult<(String, String, Vec<u8>)> {
        let mut offset = 0;
        let mut object_id = String::new();
        if call.arguments.len() == 3 {
            object_id = self.required_token_arg(call, 0, "object")?;
            offset = 1;
        }
        let map_name = self.required_map_name_arg(call, offset, "map")?;
        let key = self.hex_arg(call, offset + 1, "key")?;
        Ok((object_id, map_name, key))
    }

    /// Go `ebpfMapClearArgs`.
    pub fn ebpf_map_clear_args(&self, call: &FunctionCall) -> HostResult<(String, String)> {
        let mut offset = 0;
        let mut object_id = String::new();
        if call.arguments.len() == 2 {
            object_id = self.required_token_arg(call, 0, "object")?;
            offset = 1;
        }
        let map_name = self.required_map_name_arg(call, offset, "map")?;
        Ok((object_id, map_name))
    }

    /// Go `ebpfBoundedReadArgs`.
    pub fn ebpf_bounded_read_args(&self, call: &FunctionCall, api: &str) -> HostResult<(String, String, Value)> {
        if call.arguments.len() != 2 && call.arguments.len() != 3 {
            throwf!("{api} requires map/options or object/map/options");
        }
        let mut offset = 0;
        let mut object_id = String::new();
        if call.arguments.len() == 3 {
            object_id = self.required_token_arg(call, 0, "object")?;
            offset = 1;
        }
        let map_name = self.required_map_name_arg(call, offset, "map")?;
        let options = call.argument(offset + 1);
        if options.is_undefined() || options.is_null() || options.to_object().is_err() {
            throwf!("{api} options must be an object");
        }
        Ok((object_id, map_name, options))
    }

    /// Go `timerSpecFromCall`.
    pub fn timer_spec_from_call(&self, call: &FunctionCall, kind: &str) -> HostResult<PluginControlTimerSpec> {
        let name = self.required_token_arg(call, 0, "timer")?;
        let delay_arg = call.argument(1);
        if delay_arg.is_undefined() || delay_arg.is_null() {
            throwf!("timer delay is required");
        }
        let delay_ms = delay_arg.to_integer();
        let min = PLUGIN_CONTROL_MIN_TIMER_DELAY.as_millis() as i64;
        let max = PLUGIN_CONTROL_MAX_TIMER_DELAY.as_millis() as i64;
        // Go multiplied into a time.Duration (int64 nanoseconds), which
        // wraps for huge values; compare the same wrapped duration.
        let delay_ns = delay_ms.wrapping_mul(1_000_000);
        if delay_ns < min * 1_000_000 || delay_ns > max * 1_000_000 {
            throwf!("timer delay must be between {min} and {max} ms");
        }
        let mut payload = b"{}".to_vec();
        let payload_arg = call.argument(2);
        if !payload_arg.is_undefined() && !payload_arg.is_null() {
            payload = self.json_from_value(&payload_arg)?.into_bytes();
        }
        if payload.len() > PLUGIN_CONTROL_MAX_TIMER_PAYLOAD_BYTES {
            throwf!("timer payload exceeds {PLUGIN_CONTROL_MAX_TIMER_PAYLOAD_BYTES} bytes");
        }
        Ok(PluginControlTimerSpec {
            name,
            kind: kind.to_string(),
            delay: Duration::from_nanos(delay_ns as u64),
            payload,
            next_fire: veer_gocompat::time::GoTime::default(),
            next_fire_at: None,
        })
    }

    /// Go `requiredObjectArg`.
    pub fn required_object_arg(&self, call: &FunctionCall, index: usize, name: &str) -> HostResult<hv::Object> {
        let value = call.argument(index);
        if value.is_undefined() || value.is_null() {
            throwf!("{name} is required");
        }
        match value.to_object() {
            Ok(obj) => Ok(obj),
            Err(_) => throwf!("{name} must be an object"),
        }
    }

    /// Go `requiredStringObjectField`: a required identifier (handle,
    /// interface, id, version, key) of at most
    /// [`PLUGIN_CONTROL_STRING_FIELD_MAX_BYTES`] bytes. Fields with their own,
    /// longer limit (a URL, a DNS name, a file name) use
    /// [`Self::required_string_object_field_within`].
    pub fn required_string_object_field(&self, obj: &hv::Object, field: &str) -> HostResult<String> {
        self.required_string_object_field_within(obj, field, PLUGIN_CONTROL_STRING_FIELD_MAX_BYTES)
    }

    /// A required string field of at most `max_bytes` bytes after trimming:
    /// missing or blank is "required", NUL and over-long values say so.
    pub fn required_string_object_field_within(&self, obj: &hv::Object, field: &str, max_bytes: usize) -> HostResult<String> {
        let raw = object_field(obj, field);
        if raw.is_undefined() || raw.is_null() {
            throwf!("{field} is required");
        }
        let value = go_trim_space(&raw.string()).to_string();
        if value.is_empty() {
            throwf!("{field} is required");
        }
        if value.contains('\0') {
            throwf!("{field} contains a NUL character");
        }
        if value.len() > max_bytes {
            throwf!("{field} exceeds {max_bytes} bytes");
        }
        Ok(value)
    }

    /// Go `requiredUDPInterfaceObjectField`.
    pub fn required_udp_interface_object_field(&self, obj: &hv::Object, field: &str) -> HostResult<String> {
        self.optional_udp_interface_object_field(obj, "", &[field])
    }

    /// Go `optionalUDPInterfaceObjectField`.
    pub fn optional_udp_interface_object_field(&self, obj: &hv::Object, fallback: &str, fields: &[&str]) -> HostResult<String> {
        let mut value = go_trim_space(fallback).to_string();
        for field in fields {
            let current = optional_string_object_field(obj, field);
            if !current.is_empty() {
                value = current;
                break;
            }
        }
        if value.is_empty() {
            throwf!("{} is required", fields[0]);
        }
        if let Err(err) = pending::validate_plugin_control_interface_name(&value, fields[0]) {
            throwf!("{err:#}");
        }
        Ok(value)
    }

    /// Go `requiredIPObjectField`.
    pub fn required_ip_object_field(&self, obj: &hv::Object, fields: &[&str]) -> HostResult<IpAddr> {
        match self.optional_ip_object_field(obj, fields)? {
            Some(ip) => Ok(ip),
            None => throwf!("{} is required", fields[0]),
        }
    }

    /// Go `optionalIPObjectField`.
    pub fn optional_ip_object_field(&self, obj: &hv::Object, fields: &[&str]) -> HostResult<Option<IpAddr>> {
        self.optional_ip_object_field_with_default(obj, None, fields)
    }

    /// Go `optionalIPObjectFieldWithDefault`.
    pub fn optional_ip_object_field_with_default(&self, obj: &hv::Object, fallback: Option<IpAddr>, fields: &[&str]) -> HostResult<Option<IpAddr>> {
        for field in fields {
            let raw = optional_string_object_field(obj, field);
            if raw.is_empty() {
                continue;
            }
            match veer_sys::goip::parse_ip(&raw) {
                Some(ip) => return Ok(Some(ip)),
                None => throwf!("{field} must be a valid IP address"),
            }
        }
        Ok(fallback)
    }

    /// Go `requiredPortObjectField`.
    pub fn required_port_object_field(&self, obj: &hv::Object, fields: &[&str]) -> HostResult<i64> {
        let port = self.optional_port_object_field(obj, 0, fields)?;
        if port <= 0 {
            throwf!("{} is required", fields[0]);
        }
        Ok(port)
    }

    /// Go `optionalPortObjectField`.
    pub fn optional_port_object_field(&self, obj: &hv::Object, fallback: i64, fields: &[&str]) -> HostResult<i64> {
        for field in fields {
            let raw = object_field(obj, field);
            if raw.is_undefined() || raw.is_null() {
                continue;
            }
            let value = raw.to_integer();
            if !(0..=65535).contains(&value) {
                throwf!("{field} must be between 0 and 65535");
            }
            return Ok(value);
        }
        Ok(fallback)
    }

    /// Go `udpTimeoutObjectField`.
    pub fn udp_timeout_object_field(&self, obj: &hv::Object, field: &str) -> HostResult<Duration> {
        let mut timeout = pending::PLUGIN_CONTROL_UDP_DEFAULT_TIMEOUT;
        let raw = object_field(obj, field);
        if !raw.is_undefined() && !raw.is_null() {
            let ms = raw.to_integer();
            let max = pending::PLUGIN_CONTROL_UDP_MAX_TIMEOUT.as_millis() as i64;
            if ms <= 0 || ms.saturating_mul(1_000_000) > max * 1_000_000 {
                throwf!("net.udp timeout_ms must be between 1 and {max}");
            }
            timeout = Duration::from_millis(ms as u64);
        }
        self.bounded_transport_timeout(timeout, "net.udp")
    }

    /// Go `boundedTransportTimeout`.
    pub fn bounded_transport_timeout(&self, timeout: Duration, api: &str) -> HostResult<Duration> {
        let Some(deadline) = self.execution_deadline() else { return Ok(timeout) };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining <= Duration::from_millis(1) {
            throwf!("{api}: plugin execution deadline exceeded");
        }
        Ok(timeout.min(remaining))
    }

    /// Go `optionalUintObjectField`.
    pub fn optional_uint_object_field(&self, obj: &hv::Object, field: &str, bits: u32) -> HostResult<Option<u64>> {
        let value = object_field(obj, field);
        if value.is_undefined() || value.is_null() {
            return Ok(None);
        }
        match parse_plugin_control_uint(&value, bits) {
            Ok(parsed) => Ok(Some(parsed)),
            Err(err) => throwf!("{field}: {err:#}"),
        }
    }

    /// Go `requiredEtherTypeObjectField`.
    pub fn required_ether_type_object_field(&self, obj: &hv::Object, field: &str) -> HostResult<u16> {
        match parse_plugin_control_ether_type(&object_field(obj, field)) {
            Ok(value) => Ok(value),
            Err(err) => throwf!("{field}: {err:#}"),
        }
    }

    /// Go `requiredMACObjectField`.
    pub fn required_mac_object_field(&self, obj: &hv::Object, field: &str) -> HostResult<[u8; 6]> {
        let text = self.required_string_object_field(obj, field)?;
        match parse_plugin_control_mac(&text) {
            Ok(mac) => Ok(mac),
            Err(err) => throwf!("{field}: {err:#}"),
        }
    }

    /// Go `optionalHexObjectField`.
    pub fn optional_hex_object_field(&self, obj: &hv::Object, fields: &[&str]) -> HostResult<Option<Vec<u8>>> {
        for field in fields {
            let value = object_field(obj, field);
            if value.is_undefined() || value.is_null() {
                continue;
            }
            let raw = go_trim_space(&value.string()).to_string();
            if raw.is_empty() {
                continue;
            }
            match decode_plugin_control_hex_bytes(&raw) {
                Ok(out) => return Ok(Some(out)),
                Err(err) => throwf!("{field}: {err:#}"),
            }
        }
        Ok(None)
    }

    /// Go `hexArg`.
    pub fn hex_arg(&self, call: &FunctionCall, index: usize, name: &str) -> HostResult<Vec<u8>> {
        let value = call.argument(index);
        if value.is_undefined() || value.is_null() {
            throwf!("{name} is required");
        }
        match decode_plugin_control_hex_bytes(&value.string()) {
            Ok(out) => Ok(out),
            Err(err) => throwf!("{name}: {err:#}"),
        }
    }

    /// Go `pluginResourceLimits`.
    pub fn plugin_resource_limits(&self) -> PluginResourceLimits {
        let st = self.state.lock();
        if st.plugin.resource_limits.objects_per_plugin > 0 {
            return st.plugin.resource_limits.clone();
        }
        plugin_resource_limits_from_config(st.cfg.as_deref())
    }

    /// Go `requirePluginRegistrationCapacity`.
    pub fn require_plugin_registration_capacity(&self, resource: &str, value: i64, limit: i64) -> HostResult<()> {
        if value > limit {
            throwf!("plugin resource budget: {resource} = {value} exceeds limit {limit}");
        }
        Ok(())
    }

}

/// Go `pluginControlRegistrationPermissionAllowed`.
pub fn plugin_control_registration_permission_allowed(permission: &str) -> bool {
    matches!(permission, "plugin.register" | "ebpf.load" | "event" | "hook.attach" | "ui")
}

/// Go `objectField`: undefined for a missing property.
pub fn object_field(obj: &hv::Object, field: &str) -> Value {
    obj.get(field).unwrap_or(Value::Undefined)
}

/// Go `optionalStringObjectField`.
pub fn optional_string_object_field(obj: &hv::Object, field: &str) -> String {
    let value = object_field(obj, field);
    if value.is_undefined() || value.is_null() {
        return String::new();
    }
    go_trim_space(&value.string()).to_string()
}

/// Go `optionalListIntObjectField`.
fn optional_list_int_object_field(obj: &hv::Object, field: &str) -> (i64, bool) {
    let raw = object_field(obj, field);
    if raw.is_undefined() || raw.is_null() {
        return (0, false);
    }
    (raw.to_integer(), true)
}

/// Go's record map of `valueFromRecordWithData` and `recordsForScript`.
fn record_object(record: &PluginRecord, data: &[u8]) -> GoValue {
    let mut map: BTreeMap<String, GoValue> = BTreeMap::new();
    map.insert("key".into(), GoValue::String(record.record_key.clone()));
    map.insert("data".into(), plugin_control_decode_json(data));
    map.insert("enabled".into(), GoValue::Bool(record.enabled));
    map.insert("revision".into(), GoValue::Int(record.revision));
    map.insert("created_at".into(), GoValue::String(record.created_at.clone()));
    map.insert("updated_at".into(), GoValue::String(record.updated_at.clone()));
    GoValue::Object(map)
}

/// The byte limit of a required identifier field
/// ([`PluginControlHost::required_string_object_field`]).
pub const PLUGIN_CONTROL_STRING_FIELD_MAX_BYTES: usize = 64;

/// Go `validPluginControlHandlerName`.
pub fn valid_plugin_control_handler_name(value: &str) -> bool {
    if value.is_empty() || value.len() > 64 {
        return false;
    }
    value.chars().enumerate().all(|(i, r)| r == '_' || r == '$' || r.is_ascii_alphabetic() || (i > 0 && r.is_ascii_digit()))
}

/// Go `upsertPluginControlRecord`.
#[allow(clippy::too_many_arguments)]
pub fn upsert_plugin_control_record(
    db: &dyn RuleStore,
    plugin_id: &str,
    resource_id: &str,
    record_key: &str,
    data_json: &str,
    enabled: bool,
    max_records: i64,
    transaction_id: &str,
    limits: &PluginResourceLimits,
) -> Result<()> {
    veer_store::ensure_plugin_resource_mutation_allowed_for_transaction(db, plugin_id, resource_id, transaction_id)?;
    let next = PluginRecord {
        plugin_id: plugin_id.to_string(),
        resource_id: resource_id.to_string(),
        record_key: record_key.to_string(),
        data_json: data_json.to_string(),
        enabled,
        ..Default::default()
    };
    match veer_store::get_plugin_record(db, plugin_id, resource_id, record_key) {
        Ok(previous) => {
            crate::plugin_storage_limits::ensure_plugin_record_storage_quota(Some(db), plugin_id, Some(&previous), &next, limits)?;
            return veer_store::update_plugin_record(db, &next);
        }
        Err(err) if !veer_store::is_no_rows(&err) => return Err(err),
        Err(_) => {}
    }
    if max_records > 0 {
        let count = veer_store::count_plugin_records(db, plugin_id, resource_id)?;
        if count >= max_records {
            return Err(anyhow!("resource record limit reached"));
        }
    }
    crate::plugin_storage_limits::ensure_plugin_record_storage_quota(Some(db), plugin_id, None, &next, limits)?;
    match veer_store::add_plugin_record(db, &next) {
        Ok(_) => Ok(()),
        Err(err) if veer_store::sqlite_unique_constraint_index_name(&err) == veer_store::CONSTRAINT_INDEX_PLUGIN_RECORD_KEY => {
            veer_store::update_plugin_record(db, &next)
        }
        Err(err) => Err(err),
    }
}

/// Go `deletePluginControlRecord`.
pub fn delete_plugin_control_record(db: &Db, plugin_id: &str, resource_id: &str, record_key: &str, transaction_id: &str) -> Result<()> {
    let tx = db.begin()?;
    veer_store::ensure_plugin_resource_mutation_allowed_for_transaction(&tx, plugin_id, resource_id, transaction_id)?;
    veer_store::delete_plugin_record(&tx, plugin_id, resource_id, record_key)?;
    tx.commit()
}

/// Go `decodePluginControlHexBytes`.
pub fn decode_plugin_control_hex_bytes(value: &str) -> Result<Vec<u8>> {
    let value = go_trim_space(value);
    let value = value.strip_prefix("0x").unwrap_or(value);
    let value = value.strip_prefix("0X").unwrap_or(value);
    let value: String = value.chars().filter(|c| !matches!(c, ' ' | '\t' | '\n' | '\r' | ':' | '-' | '_')).collect();
    if value.is_empty() {
        return Err(anyhow!("empty hex string"));
    }
    if value.len() % 2 != 0 {
        return Err(anyhow!("hex string must contain an even number of characters"));
    }
    go_hex_decode(&value)
}

/// Go `hex.DecodeString` with its error texts.
pub fn go_hex_decode(value: &str) -> Result<Vec<u8>> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut i = 0;
    while i + 1 < bytes.len() {
        let Some(hi) = nibble(bytes[i]) else { return Err(anyhow!("encoding/hex: invalid byte: {}", go_quote_byte_rune(value, i))) };
        let Some(lo) = nibble(bytes[i + 1]) else { return Err(anyhow!("encoding/hex: invalid byte: {}", go_quote_byte_rune(value, i + 1))) };
        out.push(hi << 4 | lo);
        i += 2;
    }
    if bytes.len() % 2 == 1 {
        if nibble(bytes[i]).is_none() {
            return Err(anyhow!("encoding/hex: invalid byte: {}", go_quote_byte_rune(value, i)));
        }
        return Err(anyhow!("encoding/hex: odd length hex string"));
    }
    Ok(out)
}

/// Go `InvalidByteError`: `fmt.Sprintf("%#U", rune(b))` of one byte.
fn go_quote_byte_rune(value: &str, index: usize) -> String {
    let b = value.as_bytes()[index];
    let r = b as u32;
    let printable = char::from_u32(r).is_some_and(|c| !c.is_control() && (r < 0x7f || r >= 0xa0));
    if printable {
        format!("U+{:04X} '{}'", r, char::from_u32(r).unwrap())
    } else {
        format!("U+{:04X}", r)
    }
}

/// Go `parsePluginControlEtherType`.
pub fn parse_plugin_control_ether_type(value: &Value) -> Result<u16> {
    let parsed = parse_plugin_control_uint(value, 16)?;
    if parsed == 0 {
        return Err(anyhow!("ethertype must be non-zero"));
    }
    Ok(parsed as u16)
}

/// Go `parsePluginControlUint`.
pub fn parse_plugin_control_uint(value: &Value, bits: u32) -> Result<u64> {
    if value.is_undefined() || value.is_null() {
        return Err(anyhow!("value is required"));
    }
    let text = value.string();
    let mut raw = go_trim_space(&text);
    if raw.is_empty() {
        return Err(anyhow!("value is required"));
    }
    let mut base = 10;
    if raw.starts_with("0x") || raw.starts_with("0X") {
        raw = &raw[2..];
        base = 16;
    }
    veer_gocompat::strconv::parse_uint(raw, base, bits).map_err(|err| anyhow!("{err}"))
}

/// Go `parsePluginControlMAC`.
pub fn parse_plugin_control_mac(value: &str) -> Result<[u8; 6]> {
    let value = go_trim_space(value);
    let Some(mac) = veer_sys::goip::parse_mac(value) else {
        return Err(anyhow!("address {value}: invalid MAC address"));
    };
    if mac.len() != 6 {
        return Err(anyhow!("expected 6-byte ethernet MAC"));
    }
    let mut out = [0u8; 6];
    out.copy_from_slice(&mac);
    Ok(out)
}

/// Go `formatPluginControlMAC`.
pub fn format_plugin_control_mac(value: &[u8; 6]) -> String {
    veer_sys::goip::hardware_addr_string(value)
}

/// Go `bytesFromCryptoArg`.
pub fn bytes_from_crypto_arg(value: &Value) -> Result<Vec<u8>> {
    if value.is_undefined() || value.is_null() {
        return Err(anyhow!("value is required"));
    }
    match value.export() {
        GoValue::String(text) => Ok(text.into_bytes()),
        GoValue::Raw(raw) => Ok(raw.as_bytes().to_vec()),
        GoValue::Array(items) => bytes_from_number_slice(&items),
        GoValue::Object(map) => {
            if let Some(raw_hex) = map.get("hex") {
                return decode_plugin_control_hex_bytes(&raw_hex.sprint());
            }
            if let Some(raw_text) = map.get("text") {
                return Ok(raw_text.sprint().into_bytes());
            }
            Err(anyhow!("object must contain hex or text"))
        }
        other => Err(anyhow!("unsupported value type {}", go_type_name(&other))),
    }
}

/// `fmt.Sprintf("%T")` of an exported value.
fn go_type_name(value: &GoValue) -> &'static str {
    match value {
        GoValue::Nil => "<nil>",
        GoValue::Bool(_) => "bool",
        GoValue::Float(_) => "float64",
        GoValue::Int(_) => "int64",
        GoValue::Uint(_) => "uint64",
        GoValue::Number(_) => "json.Number",
        GoValue::String(_) => "string",
        GoValue::Array(_) => "[]interface {}",
        GoValue::Object(_) => "map[string]interface {}",
        GoValue::Raw(_) => "[]uint8",
        GoValue::Dyn(_) => "hostvalue.Function",
    }
}

/// Go `bytesFromNumberSlice`.
pub fn bytes_from_number_slice(values: &[GoValue]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(values.len());
    for (i, value) in values.iter().enumerate() {
        match numeric_byte(value) {
            Some(number) => out.push(number),
            None => return Err(anyhow!("byte array item {i} must be an integer between 0 and 255")),
        }
    }
    Ok(out)
}

/// Go `numericByte`.
fn numeric_byte(value: &GoValue) -> Option<u8> {
    match value {
        GoValue::Int(i) if (0..=255).contains(i) => Some(*i as u8),
        GoValue::Uint(u) if *u <= 255 => Some(*u as u8),
        GoValue::Float(f) if *f >= 0.0 && *f <= 255.0 && *f == (*f as u8) as f64 => Some(*f as u8),
        GoValue::Number(n) => veer_gocompat::strconv::parse_uint(&n.0, 10, 8).ok().map(|v| v as u8),
        _ => None,
    }
}

/// A Go typed slice (`[]map[string]any`, `[]string`) handed to the script:
/// it exports as itself, so `validatePluginHostJSONValue` does not walk
/// into it (Go's type switch only recurses into `map[string]any` and
/// `[]any`). `GoValue::Nil` stands for the nil slice (`null`).
pub fn go_typed_slice(value: GoValue) -> Value {
    match value {
        GoValue::Array(items) => Value::opaque("Array", GoValue::dynamic(items.into_iter().collect::<json::GoSlice<GoValue>>())),
        other => Value::opaque("Array", other),
    }
}
