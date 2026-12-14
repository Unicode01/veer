//! The host methods plugin_control_runtime.go implements: `plugin.host`,
//! the registration API, kv, resources, `plugins.resources`,
//! `plugins.actions.call`, the eBPF map reads and writes, timers, workers,
//! raw L2 and UDP, crypto, secrets and logs.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{anyhow, Result};
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::GoValue;

use super::host::{bytes_from_crypto_arg, object_field, optional_string_object_field, throwf, HostResult, PluginControlHost, GO_NIL_DEREFERENCE};
use super::pending::{self, *};
use super::timers::plugin_control_worker_queue_snapshot_map;
use super::{
    err_plugin_runtime_target_not_loaded, is_plugin_runtime_target_not_loaded, PluginControlEvent, PluginControlTimerOperation,
    PluginControlWorkerEvent, PLUGIN_CONTROL_KV_RESOURCE_ID, PLUGIN_CONTROL_MAX_KV_RECORDS, PLUGIN_CONTROL_MAX_KV_RECORD_BYTES,
    PLUGIN_CONTROL_MAX_RANDOM_BYTES, PLUGIN_CONTROL_MAX_SECRETS, PLUGIN_CONTROL_MAX_SECRET_BYTES, PLUGIN_CONTROL_NATIVE_DISPATCH_MODE,
    PLUGIN_CONTROL_SECRET_RESOURCE_ID, PLUGIN_CONTROL_TIMER_KIND_INTERVAL, PLUGIN_CONTROL_TIMER_KIND_TIMEOUT, PLUGIN_CONTROL_TIMER_OPERATION_CLEAR,
    PLUGIN_CONTROL_TIMER_OPERATION_SET, PLUGIN_CONTROL_WORKER_MAX_PENDING, PLUGIN_CONTROL_WORKER_MAX_PENDING_BYTES,
};
use crate::config::go_trim_space;
use crate::model::{
    LoadedPlugin, PluginAction, PluginControlMapScanOptions, PluginControlPipelineAttachment, PluginControlRingReadOptions,
    PluginControlUIRegistration, PluginControlWorkerQueueState, PluginHook, PluginObject, PluginResource, PluginUI, PluginVirtualInterface,
};
use crate::plugin_manifest::pending::{
    plugin_control_has_permission, BUILTIN_PLUGIN_PIPELINE_ID, PLUGIN_ENGINE_NETFILTER, PLUGIN_OBJECT_MAX_SIZE, PLUGIN_PIPELINE_CORE_PRIORITY,
};
use crate::plugin_manifest::{
    normalize_plugin_action, normalize_plugin_hook, normalize_plugin_object, normalize_plugin_resource, normalize_plugin_tokens, normalize_plugin_ui,
    normalize_plugin_virtual_interface,
};
use crate::plugin_resource_limits::plugin_resource_limits_from_config;

fn s(value: &str) -> GoValue {
    GoValue::String(value.to_string())
}

fn strings_value(values: &[String]) -> GoValue {
    GoValue::Array(values.iter().map(|value| GoValue::String(value.clone())).collect())
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn spec_required(call: &FunctionCall) -> bool {
    let first = call.argument(0);
    call.arguments.is_empty() || first.is_undefined() || first.is_null()
}

impl PluginControlHost {
    // ---- plugin.host and registration ----

    /// Go `pluginHostInfo`.
    pub fn plugin_host_info(&self, _call: &FunctionCall) -> HostResult<Value> {
        let env = crate::plugin_compatibility::current_plugin_host_environment();
        let features: Vec<String> = crate::plugin_compatibility::PLUGIN_RUNTIME_FEATURES.iter().map(|f| f.to_string()).collect();
        let availability = pending::current_plugin_host_feature_availability();
        let cfg = self.cfg();
        let mut map = BTreeMap::new();
        map.insert("runtime_version".to_string(), s(&env.runtime_version));
        map.insert("control_api_abi".to_string(), GoValue::Int(env.control_api_abi));
        map.insert("tc_pipeline_abi".to_string(), GoValue::Int(env.tc_pipeline_abi));
        map.insert("os".to_string(), s(&env.os));
        map.insert("arch".to_string(), s(&env.arch));
        map.insert("kernel_release".to_string(), s(&env.kernel_release));
        map.insert("core_priority".to_string(), GoValue::Int(PLUGIN_PIPELINE_CORE_PRIORITY));
        map.insert("features".to_string(), strings_value(&features));
        map.insert("available_features".to_string(), strings_value(&availability.available));
        // Go stores the typed map and the struct: they export as themselves
        // and marshal in field order.
        map.insert("feature_status".to_string(), GoValue::dynamic(availability.status));
        map.insert("resource_limits".to_string(), GoValue::dynamic(plugin_resource_limits_from_config(cfg.as_deref())));
        // Additive in control.attachment_status.v1: the configured core
        // engine order, and whether active plugin hooks pin the core to TC.
        map.insert("kernel_engine_order".to_string(), strings_value(&pending::host_kernel_engine_order(cfg.as_deref())));
        map.insert("core_engine_pinned_to_tc".to_string(), GoValue::Bool(pending::host_core_engine_pinned_to_tc(self)));
        // Not in Go (control.read_only_events.v1): read-only mode now.
        let read_only = crate::api_read_only_watch::read_only_state(self.runtime().and_then(|rt| rt.read_only_mode()).as_deref());
        map.insert("read_only".to_string(), GoValue::Bool(read_only.read_only));
        map.insert("read_only_paused_until".to_string(), GoValue::Int(read_only.paused_until));
        Ok(hv::to_value(GoValue::Object(map)))
    }

    /// Go `pluginRegisterCapabilities`.
    pub fn plugin_register_capabilities(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_registration_permission("plugin.register", "plugin.capabilities")?;
        let mut values: Vec<String> = Vec::with_capacity(call.arguments.len());
        if call.arguments.len() == 1 {
            if let GoValue::Array(list) = call.arguments[0].export() {
                for item in list {
                    values.push(item.sprint());
                }
            }
        }
        if values.is_empty() {
            for arg in &call.arguments {
                if arg.is_undefined() || arg.is_null() {
                    continue;
                }
                values.push(arg.string());
            }
        }
        let normalized = match normalize_plugin_tokens(&values, "capability") {
            Ok(normalized) => normalized,
            Err(err) => throwf!("plugin.capabilities: {err:#}"),
        };
        self.require_plugin_registration_capacity("capabilities", normalized.len() as i64, self.plugin_resource_limits().capabilities_per_plugin)?;
        self.state.lock().surface.capabilities = normalized;
        Ok(Value::Undefined)
    }

    /// Go `pluginRegisterResource`.
    pub fn plugin_register_resource(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_registration_permission("plugin.register", "plugin.resource")?;
        if spec_required(call) {
            throwf!("plugin.resource: spec is required");
        }
        let mut resource = PluginResource::default();
        self.export_json_value(&call.arguments[0], &mut resource, "plugin.resource")?;
        if let Err(err) = normalize_plugin_resource(&mut resource) {
            throwf!("plugin.resource: {err:#}");
        }
        let count = {
            let st = self.state.lock();
            if st.surface.resources.iter().any(|existing| existing.id == resource.id) {
                throwf!("plugin.resource: duplicate resource {}", veer_gocompat::fmt::quote(&resource.id));
            }
            st.surface.resources.len() as i64
        };
        self.require_plugin_registration_capacity("resources", count + 1, self.plugin_resource_limits().resources_per_plugin)?;
        self.state.lock().surface.resources.push(resource);
        Ok(Value::Undefined)
    }

    /// Go `pluginRegisterAction`.
    pub fn plugin_register_action(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_registration_permission("plugin.register", "plugin.action")?;
        if spec_required(call) {
            throwf!("plugin.action: spec is required");
        }
        let mut action = PluginAction::default();
        self.export_json_value(&call.arguments[0], &mut action, "plugin.action")?;
        if let Err(err) = normalize_plugin_action(&mut action) {
            throwf!("plugin.action: {err:#}");
        }
        let count = {
            let st = self.state.lock();
            if st.surface.actions.iter().any(|existing| existing.id == action.id) {
                throwf!("plugin.action: duplicate action {}", veer_gocompat::fmt::quote(&action.id));
            }
            st.surface.actions.len() as i64
        };
        self.require_plugin_registration_capacity("actions", count + 1, self.plugin_resource_limits().actions_per_plugin)?;
        self.state.lock().surface.actions.push(action);
        Ok(Value::Undefined)
    }

    /// Go `pluginRegisterVirtualInterface`.
    pub fn plugin_register_virtual_interface(&self, call: &FunctionCall) -> HostResult<Value> {
        self.plugin_register_virtual_interface_with_default(call, "", "plugin.virtualInterface")
    }

    /// Go `pluginRegisterPipelineNode`.
    pub fn plugin_register_pipeline_node(&self, call: &FunctionCall) -> HostResult<Value> {
        self.plugin_register_virtual_interface_with_default(call, "pipeline", "plugin.pipelineNode")
    }

    /// Go `pluginRegisterHandoff`.
    pub fn plugin_register_handoff(&self, call: &FunctionCall) -> HostResult<Value> {
        self.plugin_register_virtual_interface_with_default(call, "handoff", "plugin.handoff")
    }

    /// Go `pluginRegisterVirtualInterfaceWithDefault`.
    fn plugin_register_virtual_interface_with_default(&self, call: &FunctionCall, default_type: &str, api: &str) -> HostResult<Value> {
        self.require_registration_permission("plugin.register", api)?;
        if spec_required(call) {
            throwf!("{api}: spec is required");
        }
        let mut vif = PluginVirtualInterface::default();
        self.export_json_value(&call.arguments[0], &mut vif, api)?;
        if go_trim_space(&vif.r#type).is_empty() {
            vif.r#type = default_type.to_string();
        }
        if let Err(err) = normalize_plugin_virtual_interface(&mut vif) {
            throwf!("{api}: {err:#}");
        }
        let count = {
            let st = self.state.lock();
            if st.surface.virtual_interfaces.iter().any(|existing| existing.id == vif.id) {
                throwf!("{api}: duplicate virtual interface {}", veer_gocompat::fmt::quote(&vif.id));
            }
            st.surface.virtual_interfaces.len() as i64
        };
        self.require_plugin_registration_capacity("virtual interfaces", count + 1, self.plugin_resource_limits().virtual_ifaces_per_plugin)?;
        self.state.lock().surface.virtual_interfaces.push(vif);
        Ok(Value::Undefined)
    }

    /// Go `ebpfLoadObject`.
    pub fn ebpf_load_object(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_registration_permission("ebpf.load", "ebpf.loadObject")?;
        if spec_required(call) {
            throwf!("ebpf.loadObject: spec is required");
        }
        let mut object = PluginObject::default();
        self.export_json_value(&call.arguments[0], &mut object, "ebpf.loadObject")?;
        if let Err(err) = normalize_plugin_object(&mut object) {
            throwf!("ebpf.loadObject: {err:#}");
        }
        let count = {
            let st = self.state.lock();
            if st.surface.objects.iter().any(|existing| existing.id == object.id) {
                throwf!("ebpf.loadObject: duplicate object {}", veer_gocompat::fmt::quote(&object.id));
            }
            st.surface.objects.len() as i64
        };
        self.require_plugin_registration_capacity("objects", count + 1, self.plugin_resource_limits().objects_per_plugin)?;
        self.state.lock().surface.objects.push(object);
        Ok(Value::Undefined)
    }

    /// Go `hookAttach`.
    pub fn hook_attach(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_registration_permission("hook.attach", "hooks.attach")?;
        if spec_required(call) {
            throwf!("hooks.attach: spec is required");
        }
        let mut hook = PluginHook::default();
        self.export_json_value(&call.arguments[0], &mut hook, "hooks.attach")?;
        if let Err(err) = normalize_plugin_hook(&mut hook) {
            throwf!("hooks.attach: {err:#}");
        }
        if hook.engine == PLUGIN_ENGINE_NETFILTER && hook.namespace != "host" {
            self.require_declared_permission("net.namespace")?;
            pending::require_namespace_access(self, &hook.namespace, "hooks.attach")?;
        }
        self.add_surface_hook(hook, "hooks.attach")
    }

    fn add_surface_hook(&self, hook: PluginHook, api: &str) -> HostResult<Value> {
        let count = {
            let st = self.state.lock();
            if st.surface.hooks.iter().any(|existing| existing.id == hook.id) {
                throwf!("{api}: duplicate hook {}", veer_gocompat::fmt::quote(&hook.id));
            }
            st.surface.hooks.len() as i64
        };
        self.require_plugin_registration_capacity("hooks", count + 1, self.plugin_resource_limits().hooks_per_plugin)?;
        self.state.lock().surface.hooks.push(hook);
        Ok(Value::Undefined)
    }

    /// Go `pipelineAttach`.
    pub fn pipeline_attach(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_registration_permission("hook.attach", "pipeline.attach")?;
        if spec_required(call) {
            throwf!("pipeline.attach: spec is required");
        }
        let mut spec = PluginControlPipelineAttachment::default();
        self.export_json_value(&call.arguments[0], &mut spec, "pipeline.attach")?;
        let mut pipeline_id = go_trim_space(&veer_gocompat::strings::to_lower(&spec.pipeline)).to_string();
        if pipeline_id.is_empty() {
            pipeline_id = BUILTIN_PLUGIN_PIPELINE_ID.to_string();
        }
        if pipeline_id != BUILTIN_PLUGIN_PIPELINE_ID {
            throwf!("pipeline.attach: only Veer pipeline is supported, got {}", veer_gocompat::fmt::quote(&spec.pipeline));
        }
        let direction = go_trim_space(&veer_gocompat::strings::to_lower(&spec.direction)).to_string();
        if direction != "forward" && direction != "reply" {
            throwf!("pipeline.attach: direction must be forward or reply");
        }
        let phase = go_trim_space(&veer_gocompat::strings::to_lower(&spec.phase)).to_string();
        let mut stage = direction.clone();
        match phase.as_str() {
            "" | "around_core" => {}
            "after_apply" => stage = if direction == "reply" { "post_reply_apply".to_string() } else { "post_apply".to_string() },
            _ => throwf!("pipeline.attach: phase must be around_core or after_apply"),
        }
        let mut hook = PluginHook {
            id: spec.id.clone(),
            engine: spec.engine.clone(),
            attach: spec.attach.clone(),
            stage,
            priority: spec.priority,
            program: spec.program.clone(),
            mode: spec.mode.clone(),
            context: veer_gocompat::json::GoSlice::appended(spec.context.to_vec()),
            interfaces: veer_gocompat::json::GoSlice::appended(spec.interfaces.to_vec()),
            binding_required: spec.binding_required,
            policy: veer_gocompat::json::GoSlice::appended(spec.policy.to_vec()),
            flow_cache: spec.flow_cache.clone(),
            ..Default::default()
        };
        if hook.engine.is_empty() {
            hook.engine = pending::KERNEL_ENGINE_TC.to_string();
        }
        if hook.attach.is_empty() {
            hook.attach = "ingress".to_string();
        }
        if let Err(err) = normalize_plugin_hook(&mut hook) {
            throwf!("pipeline.attach: {err:#}");
        }
        if hook.engine != pending::KERNEL_ENGINE_TC {
            throwf!("pipeline.attach: only tc hooks can join the Veer pipeline");
        }
        if hook.attach != "ingress" && hook.attach != "egress" && hook.attach != "both" {
            throwf!("pipeline.attach: attach must be ingress, egress or both for Veer pipeline hooks");
        }
        if phase != "after_apply" && hook.priority == PLUGIN_PIPELINE_CORE_PRIORITY {
            throwf!(
                "pipeline.attach: priority {PLUGIN_PIPELINE_CORE_PRIORITY} collides with Veer Core priority; use a lower value for pre-core or a higher value for post-core"
            );
        }
        self.add_surface_hook(hook, "pipeline.attach")
    }

    /// Go `uiRegister`.
    pub fn ui_register(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_registration_permission("ui", "ui.register")?;
        if spec_required(call) {
            throwf!("ui.register: spec is required");
        }
        let mut spec = PluginControlUIRegistration::default();
        self.export_json_value(&call.arguments[0], &mut spec, "ui.register")?;
        let mut ui = PluginUI {
            static_dir: spec.static_dir.clone(),
            entry: spec.entry.clone(),
            page: spec.page.clone(),
            page_title: spec.page_title.clone(),
            sha256: spec.sha256.clone(),
            resources: spec.resources.clone(),
            actions: spec.actions.clone(),
            resource_access: spec.resource_access.clone(),
            navigate: spec.navigate.clone(),
            dashboard_widgets: spec.dashboard_widgets.clone(),
            ..Default::default()
        };
        if let Err(err) = normalize_plugin_ui(&mut ui) {
            throwf!("ui.register: {err:#}");
        }
        if ui.static_dir.is_empty() && !ui.entry.is_empty() {
            throwf!("ui.register: static_dir is required when entry is set");
        }
        if !ui.static_dir.is_empty() || !ui.entry.is_empty() {
            self.state.lock().surface.ui = Some(Box::new(ui));
        }
        Ok(Value::Undefined)
    }

    // ---- kv ----

    /// Go `kvGet`.
    pub fn kv_get(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("kv")?;
        let key = self.required_token_arg(call, 0, "key")?;
        let Some(db) = self.db() else { throwf!("{GO_NIL_DEREFERENCE}") };
        match veer_store::get_plugin_record(&db, self.plugin().id(), PLUGIN_CONTROL_KV_RESOURCE_ID, &key) {
            Ok(record) => Ok(self.value_from_record(&record)),
            Err(err) if veer_store::is_no_rows(&err) => Ok(Value::Null),
            Err(err) => throwf!("kv.get: {err:#}"),
        }
    }

    /// Go `kvSet`.
    pub fn kv_set(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("kv")?;
        let key = self.required_token_arg(call, 0, "key")?;
        if call.arguments.len() < 2 {
            throwf!("kv.set: value is required");
        }
        let data_json = self.json_from_value(&call.arguments[1])?;
        if data_json.len() > PLUGIN_CONTROL_MAX_KV_RECORD_BYTES {
            throwf!("kv.set: value exceeds {PLUGIN_CONTROL_MAX_KV_RECORD_BYTES} bytes");
        }
        let plugin = self.plugin();
        let resource = PluginResource { id: PLUGIN_CONTROL_KV_RESOURCE_ID.to_string(), ..Default::default() };
        if let Err(err) = self.prepare_plugin_resource_mutation(&plugin, &resource) {
            throwf!("kv.set: {err:#}");
        }
        let db = self.db().expect("prepare checked the store");
        let result = (|| -> Result<()> {
            let tx = db.begin()?;
            super::upsert_plugin_control_record(
                &tx,
                plugin.id(),
                PLUGIN_CONTROL_KV_RESOURCE_ID,
                &key,
                &data_json,
                true,
                PLUGIN_CONTROL_MAX_KV_RECORDS,
                &self.resource_mutation_transaction(),
                &plugin_resource_limits_from_config(self.cfg().as_deref()),
            )?;
            tx.commit()
        })();
        if let Err(err) = result {
            throwf!("kv.set: {err:#}");
        }
        Ok(Value::Undefined)
    }

    /// Go `kvDelete`.
    pub fn kv_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("kv")?;
        let key = self.required_token_arg(call, 0, "key")?;
        let plugin = self.plugin();
        let resource = PluginResource { id: PLUGIN_CONTROL_KV_RESOURCE_ID.to_string(), ..Default::default() };
        if let Err(err) = self.prepare_plugin_resource_mutation(&plugin, &resource) {
            throwf!("kv.delete: {err:#}");
        }
        let db = self.db().expect("prepare checked the store");
        match super::delete_plugin_control_record(&db, plugin.id(), PLUGIN_CONTROL_KV_RESOURCE_ID, &key, &self.resource_mutation_transaction()) {
            Err(err) if !veer_store::is_no_rows(&err) => throwf!("kv.delete: {err:#}"),
            _ => Ok(Value::Undefined),
        }
    }

    /// Go `kvList`.
    pub fn kv_list(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("kv")?;
        let page = self.list_page_from_arg(call, 0, "kv.list")?;
        let Some(db) = self.db() else { throwf!("{GO_NIL_DEREFERENCE}") };
        match veer_store::get_plugin_records_page(&db, self.plugin().id(), PLUGIN_CONTROL_KV_RESOURCE_ID, page.limit, page.offset) {
            Ok(records) => Ok(self.records_for_script(&records, None)),
            Err(err) => throwf!("kv.list: {err:#}"),
        }
    }

    // ---- resources ----

    /// Go `resourceGet`.
    pub fn resource_get(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("resource")?;
        let resource = self.required_resource(call, 0)?;
        let key = self.required_token_arg(call, 1, "key")?;
        if !pending::plugin_resource_control_allows(&resource, "get") {
            throwf!("resources.get: resource {} does not allow get", resource.id);
        }
        let Some(db) = self.db() else { throwf!("{GO_NIL_DEREFERENCE}") };
        let record = match veer_store::get_plugin_record(&db, self.plugin().id(), &resource.id, &key) {
            Ok(record) => record,
            Err(err) if veer_store::is_no_rows(&err) => return Ok(Value::Null),
            Err(err) => throwf!("resources.get: {err:#}"),
        };
        let record = pending::decrypt_plugin_record(self, record, &resource, "resources.get")?;
        Ok(self.value_from_record(&record))
    }

    /// Go `resourceSet`.
    pub fn resource_set(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("resource")?;
        let resource = self.required_resource(call, 0)?;
        let key = self.required_token_arg(call, 1, "key")?;
        if call.arguments.len() < 3 {
            throwf!("resources.set: value is required");
        }
        let plugin = self.plugin();
        if let Err(err) = self.prepare_plugin_resource_mutation(&plugin, &resource) {
            throwf!("resources.set: {err:#}");
        }
        let db = self.db().expect("prepare checked the store");
        let tx = match db.begin() {
            Ok(tx) => tx,
            Err(err) => throwf!("resources.set: {err:#}"),
        };
        let mut existing = match veer_store::get_plugin_record(&tx, plugin.id(), &resource.id, &key) {
            Ok(record) => Some(record),
            Err(err) if veer_store::is_no_rows(&err) => None,
            Err(err) => throwf!("resources.set: {err:#}"),
        };
        if let Some(record) = existing.take() {
            existing = Some(pending::decrypt_plugin_record(self, record, &resource, "resources.set")?);
        }
        if existing.is_none() {
            if !pending::plugin_resource_control_allows(&resource, "create") {
                throwf!("resources.set: resource {} does not allow create", resource.id);
            }
        } else if !pending::plugin_resource_control_allows(&resource, "update") {
            throwf!("resources.set: resource {} does not allow update", resource.id);
        }
        let enabled_arg = call.argument(3);
        let enabled = if !enabled_arg.is_undefined() && !enabled_arg.is_null() { enabled_arg.to_boolean() } else { true };
        let apply_arg = call.argument(4);
        let apply = !apply_arg.is_undefined() && !apply_arg.is_null() && apply_arg.to_boolean();
        let data_json = self.plugin_resource_json_from_value(&call.arguments[2], &resource, existing.as_ref(), "resources.set")?;
        if !apply {
            if let Some(existing) = &existing {
                if existing.data_json == data_json && existing.enabled == enabled {
                    return Ok(Value::Undefined);
                }
            }
        }
        let stored = pending::encrypt_plugin_record_data(self, plugin.id(), &resource, &key, &data_json, "resources.set")?;
        let written = (|| -> Result<()> {
            super::upsert_plugin_control_record(
                &tx,
                plugin.id(),
                &resource.id,
                &key,
                &stored,
                enabled,
                pending::plugin_resource_max_records(&resource),
                &self.resource_mutation_transaction(),
                &plugin_resource_limits_from_config(self.cfg().as_deref()),
            )?;
            pending::mark_plugin_resource_mutation(&tx, &plugin, &resource)?;
            tx.commit()
        })();
        if let Err(err) = written {
            throwf!("resources.set: {err:#}");
        }
        pending::publish_plugin_resource_changed(self.runtime().as_deref(), plugin.id(), &plugin, &resource, "set", &key);
        if apply {
            if let Err(err) = self.apply_target_plugin_resource_runtime_update(&plugin, &resource) {
                let _ = pending::mark_plugin_runtime_error(&db, plugin.id(), "resource", &resource.id, &err);
                throwf!("resources.set: apply {}: {err:#}", resource.id);
            }
        }
        Ok(Value::Undefined)
    }

    /// Go `resourceDelete`.
    pub fn resource_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("resource")?;
        let resource = self.required_resource(call, 0)?;
        let key = self.required_token_arg(call, 1, "key")?;
        let apply_arg = call.argument(2);
        let apply = !apply_arg.is_undefined() && !apply_arg.is_null() && apply_arg.to_boolean();
        if !pending::plugin_resource_control_allows(&resource, "delete") {
            throwf!("resources.delete: resource {} does not allow delete", resource.id);
        }
        let plugin = self.plugin();
        if let Err(err) = self.prepare_plugin_resource_mutation(&plugin, &resource) {
            throwf!("resources.delete: {err:#}");
        }
        let db = self.db().expect("prepare checked the store");
        let tx = match db.begin() {
            Ok(tx) => tx,
            Err(err) => throwf!("resources.delete: {err:#}"),
        };
        if let Err(err) = self.ensure_plugin_resource_mutation_allowed(&tx, &plugin, &resource) {
            throwf!("resources.delete: {err:#}");
        }
        if let Err(err) = veer_store::delete_plugin_record(&tx, plugin.id(), &resource.id, &key) {
            if veer_store::is_no_rows(&err) && !apply {
                return Ok(Value::Undefined);
            }
            if !veer_store::is_no_rows(&err) {
                throwf!("resources.delete: {err:#}");
            }
        }
        if let Err(err) = pending::mark_plugin_resource_mutation(&tx, &plugin, &resource).and_then(|_| tx.commit()) {
            throwf!("resources.delete: {err:#}");
        }
        pending::publish_plugin_resource_changed(self.runtime().as_deref(), plugin.id(), &plugin, &resource, "delete", &key);
        if apply {
            if let Err(err) = self.apply_target_plugin_resource_runtime_update(&plugin, &resource) {
                let _ = pending::mark_plugin_runtime_error(&db, plugin.id(), "resource", &resource.id, &err);
                throwf!("resources.delete: apply {}: {err:#}", resource.id);
            }
        }
        Ok(Value::Undefined)
    }

    /// Go `resourceList`.
    pub fn resource_list(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("resource")?;
        let resource = self.required_resource(call, 0)?;
        if !pending::plugin_resource_control_allows(&resource, "list") {
            throwf!("resources.list: resource {} does not allow list", resource.id);
        }
        let page = self.list_page_from_arg(call, 1, "resources.list")?;
        let Some(db) = self.db() else { throwf!("{GO_NIL_DEREFERENCE}") };
        let records = match veer_store::get_plugin_records_page(&db, self.plugin().id(), &resource.id, page.limit, page.offset) {
            Ok(records) => records,
            Err(err) => throwf!("resources.list: {err:#}"),
        };
        let records = pending::decrypt_plugin_records(self, records, &resource, "resources.list")?;
        Ok(self.records_for_script(&records, None))
    }

    // ---- plugins.resources, plugins.actions ----

    /// Go `pluginResourceGet`.
    pub fn plugin_resource_get(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("plugin.resource")?;
        let target = self.required_token_arg(call, 0, "plugin")?;
        let resource_id = self.required_token_arg(call, 1, "resource")?;
        let key = self.required_token_arg(call, 2, "key")?;
        let (plugin, resource) = self.required_target_plugin_resource(&target, &resource_id)?;
        self.require_plugin_resource_access(plugin.id(), &resource.id, "get", "plugins.resources.get")?;
        if !pending::plugin_resource_allows(&resource, "get") {
            throwf!("plugins.resources.get: resource {}/{} does not allow get", plugin.id(), resource.id);
        }
        let Some(db) = self.db() else { throwf!("{GO_NIL_DEREFERENCE}") };
        let record = match veer_store::get_plugin_record(&db, plugin.id(), &resource.id, &key) {
            Ok(record) => record,
            Err(err) if veer_store::is_no_rows(&err) => return Ok(Value::Null),
            Err(err) => throwf!("plugins.resources.get: {err:#}"),
        };
        let record = pending::decrypt_plugin_record(self, record, &resource, "plugins.resources.get")?;
        Ok(self.value_from_record_with_resource(&record, &resource, true))
    }

    /// Go `pluginResourceList`.
    pub fn plugin_resource_list(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("plugin.resource")?;
        let target = self.required_token_arg(call, 0, "plugin")?;
        let resource_id = self.required_token_arg(call, 1, "resource")?;
        let (plugin, resource) = self.required_target_plugin_resource(&target, &resource_id)?;
        self.require_plugin_resource_access(plugin.id(), &resource.id, "list", "plugins.resources.list")?;
        if !pending::plugin_resource_allows(&resource, "list") {
            throwf!("plugins.resources.list: resource {}/{} does not allow list", plugin.id(), resource.id);
        }
        let page = self.list_page_from_arg(call, 2, "plugins.resources.list")?;
        let Some(db) = self.db() else { throwf!("{GO_NIL_DEREFERENCE}") };
        let records = match veer_store::get_plugin_records_page(&db, plugin.id(), &resource.id, page.limit, page.offset) {
            Ok(records) => records,
            Err(err) => throwf!("plugins.resources.list: {err:#}"),
        };
        let records = pending::decrypt_plugin_records(self, records, &resource, "plugins.resources.list")?;
        Ok(self.records_for_script(&records, Some(&resource)))
    }

    /// Go `pluginResourceSet`.
    pub fn plugin_resource_set(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("plugin.resource")?;
        let target = self.required_token_arg(call, 0, "plugin")?;
        let resource_id = self.required_token_arg(call, 1, "resource")?;
        let key = self.required_token_arg(call, 2, "key")?;
        if call.arguments.len() < 4 {
            throwf!("plugins.resources.set: value is required");
        }
        let enabled_arg = call.argument(4);
        let enabled = if !enabled_arg.is_undefined() && !enabled_arg.is_null() { enabled_arg.to_boolean() } else { true };
        let apply_arg = call.argument(5);
        let apply = !apply_arg.is_undefined() && !apply_arg.is_null() && apply_arg.to_boolean();
        let (plugin, resource) = self.required_target_plugin_resource(&target, &resource_id)?;
        if let Err(err) = self.prepare_plugin_resource_mutation(&plugin, &resource) {
            throwf!("plugins.resources.set: {err:#}");
        }
        let db = self.db().expect("prepare checked the store");
        let tx = match db.begin() {
            Ok(tx) => tx,
            Err(err) => throwf!("plugins.resources.set: {err:#}"),
        };
        let mut existing = match veer_store::get_plugin_record(&tx, plugin.id(), &resource.id, &key) {
            Ok(record) => Some(record),
            Err(err) if veer_store::is_no_rows(&err) => None,
            Err(err) => throwf!("plugins.resources.set: {err:#}"),
        };
        if let Some(record) = existing.take() {
            existing = Some(pending::decrypt_plugin_record(self, record, &resource, "plugins.resources.set")?);
        }
        let method = if existing.is_none() { "create" } else { "update" };
        self.require_plugin_resource_access(plugin.id(), &resource.id, method, "plugins.resources.set")?;
        if !pending::plugin_resource_allows(&resource, method) {
            throwf!("plugins.resources.set: resource {}/{} does not allow {method}", plugin.id(), resource.id);
        }
        let data_json = self.plugin_resource_json_from_value(&call.arguments[3], &resource, existing.as_ref(), "plugins.resources.set")?;
        if !apply {
            if let Some(existing) = &existing {
                if existing.data_json == data_json && existing.enabled == enabled {
                    return Ok(self.value_from_record_with_resource(existing, &resource, true));
                }
            }
        }
        let stored = pending::encrypt_plugin_record_data(self, plugin.id(), &resource, &key, &data_json, "plugins.resources.set")?;
        let written = (|| -> Result<()> {
            super::upsert_plugin_control_record(
                &tx,
                plugin.id(),
                &resource.id,
                &key,
                &stored,
                enabled,
                pending::plugin_resource_max_records(&resource),
                &self.resource_mutation_transaction(),
                &plugin_resource_limits_from_config(self.cfg().as_deref()),
            )?;
            pending::mark_plugin_resource_mutation(&tx, &plugin, &resource)?;
            tx.commit()
        })();
        if let Err(err) = written {
            throwf!("plugins.resources.set: {err:#}");
        }
        pending::publish_plugin_resource_changed(self.runtime().as_deref(), self.plugin().id(), &plugin, &resource, "set", &key);
        if apply {
            let _release = pending::begin_synchronous_plugin_call(self, plugin.id(), &format!("resource {}", resource.id))?;
            if let Err(err) = self.apply_target_plugin_resource_runtime_update(&plugin, &resource) {
                let _ = pending::mark_plugin_runtime_error(&db, plugin.id(), "resource", &resource.id, &err);
                throwf!("plugins.resources.set: apply {}/{}: {err:#}", plugin.id(), resource.id);
            }
        }
        let record = match veer_store::get_plugin_record(&db, plugin.id(), &resource.id, &key) {
            Ok(record) => record,
            Err(err) => throwf!("plugins.resources.set: {err:#}"),
        };
        let record = pending::decrypt_plugin_record(self, record, &resource, "plugins.resources.set")?;
        Ok(self.value_from_record_with_resource(&record, &resource, true))
    }

    /// Go `pluginResourceDelete`.
    pub fn plugin_resource_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("plugin.resource")?;
        let target = self.required_token_arg(call, 0, "plugin")?;
        let resource_id = self.required_token_arg(call, 1, "resource")?;
        let key = self.required_token_arg(call, 2, "key")?;
        let apply_arg = call.argument(3);
        let apply = !apply_arg.is_undefined() && !apply_arg.is_null() && apply_arg.to_boolean();
        let (plugin, resource) = self.required_target_plugin_resource(&target, &resource_id)?;
        self.require_plugin_resource_access(plugin.id(), &resource.id, "delete", "plugins.resources.delete")?;
        if !pending::plugin_resource_allows(&resource, "delete") {
            throwf!("plugins.resources.delete: resource {}/{} does not allow delete", plugin.id(), resource.id);
        }
        if let Err(err) = self.prepare_plugin_resource_mutation(&plugin, &resource) {
            throwf!("plugins.resources.delete: {err:#}");
        }
        let db = self.db().expect("prepare checked the store");
        let tx = match db.begin() {
            Ok(tx) => tx,
            Err(err) => throwf!("plugins.resources.delete: {err:#}"),
        };
        if let Err(err) = self.ensure_plugin_resource_mutation_allowed(&tx, &plugin, &resource) {
            throwf!("plugins.resources.delete: {err:#}");
        }
        if let Err(err) = veer_store::delete_plugin_record(&tx, plugin.id(), &resource.id, &key) {
            if veer_store::is_no_rows(&err) && !apply {
                return Ok(hv::to_value(GoValue::Object([("status".to_string(), s("not_found"))].into_iter().collect())));
            }
            if !veer_store::is_no_rows(&err) {
                throwf!("plugins.resources.delete: {err:#}");
            }
        }
        if let Err(err) = pending::mark_plugin_resource_mutation(&tx, &plugin, &resource).and_then(|_| tx.commit()) {
            throwf!("plugins.resources.delete: {err:#}");
        }
        pending::publish_plugin_resource_changed(self.runtime().as_deref(), self.plugin().id(), &plugin, &resource, "delete", &key);
        if apply {
            let _release = pending::begin_synchronous_plugin_call(self, plugin.id(), &format!("resource {}", resource.id))?;
            if let Err(err) = self.apply_target_plugin_resource_runtime_update(&plugin, &resource) {
                let _ = pending::mark_plugin_runtime_error(&db, plugin.id(), "resource", &resource.id, &err);
                throwf!("plugins.resources.delete: apply {}/{}: {err:#}", plugin.id(), resource.id);
            }
        }
        Ok(hv::to_value(GoValue::Object([("status".to_string(), s("deleted"))].into_iter().collect())))
    }

    /// Go `pluginActionCall`.
    pub fn plugin_action_call(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("plugin.action")?;
        let target = self.required_token_arg(call, 0, "plugin")?;
        let action_id = self.required_token_arg(call, 1, "action")?;
        let (plugin, action) = self.required_target_plugin_action(&target, &action_id)?;
        let mut payload = b"{}".to_vec();
        let argument = call.argument(2);
        if !argument.is_undefined() && !argument.is_null() {
            payload = self.json_from_value(&argument)?.into_bytes();
        }
        let result = pending::invoke_plugin_action(self, &plugin, &action, &payload, "plugins.actions.call")?;
        Ok(hv::to_value(result))
    }

    /// Go `applyTargetPluginResourceRuntimeUpdate`.
    pub fn apply_target_plugin_resource_runtime_update(&self, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<()> {
        let Some(rt) = self.runtime() else { return Err(anyhow!("plugin control runtime is unavailable")) };
        self.target_plugin_runtime_update_allowed(plugin, resource)?;
        if resource.runtime_update == "plugin_reconcile" {
            if let Some(provider) = &rt.controllers.reconcile_provider {
                return provider.apply_plugin_resource_reconcile_from_control(plugin, resource);
            }
        }
        if plugin.id() == self.plugin().id() && resource.runtime_update == "runtime_apply" {
            return self.apply_current_plugin_resource_runtime_apply(plugin, resource);
        }
        if let Some(provider) = &rt.controllers.update_provider {
            return provider.apply_plugin_resource_runtime_update(plugin, resource);
        }
        match resource.runtime_update.as_str() {
            "none" | "manual" | "" => Ok(()),
            "plugin_reconcile" => Err(anyhow!("plugin_reconcile runtime update requires process manager")),
            "runtime_apply" => {
                let records = pending::load_plugin_resource_records_with_secret_store(&rt, plugin, resource)?;
                self.apply_target_plugin_resource_data(plugin, resource, &records)?;
                pending::mark_plugin_runtime_applied_to_current_revision(rt.db.as_ref().expect("checked by callers"), plugin.id(), "resource", &resource.id)
            }
            other => Err(anyhow!("unsupported resource runtime_update {}", veer_gocompat::fmt::quote(other))),
        }
    }

    /// Go `targetPluginRuntimeUpdateAllowed`.
    pub fn target_plugin_runtime_update_allowed(&self, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<()> {
        if matches!(resource.runtime_update.as_str(), "plugin_reconcile" | "runtime_apply") {
            let (ok, reason) = pending::plugin_control_stability_allowed(plugin, self.cfg().as_deref());
            if !ok {
                return Err(anyhow!("{reason}"));
            }
        }
        Ok(())
    }

    /// Go `applyCurrentPluginResourceRuntimeApply`.
    pub fn apply_current_plugin_resource_runtime_apply(&self, plugin: &LoadedPlugin, resource: &PluginResource) -> Result<()> {
        let rt = self.runtime().ok_or_else(|| anyhow!("{GO_NIL_DEREFERENCE}"))?;
        let db = self.db().ok_or_else(|| anyhow!("{GO_NIL_DEREFERENCE}"))?;
        let records = pending::load_plugin_resource_records_with_secret_store(&rt, plugin, resource)?;
        let mut control_err: Option<anyhow::Error> = None;
        if !plugin.control_main_path.is_empty() {
            let event = PluginControlEvent { resource: Some(resource.clone()), records: records.clone(), ..PluginControlEvent::kind("resource_apply") };
            let outcome = if self.plugin().id() == plugin.id() {
                let invoker = self.state.lock().remote_event_invoker.clone();
                match invoker {
                    Some(invoker) => invoker(event, false).map(|_| ()),
                    None => Err(err_plugin_runtime_target_not_loaded()),
                }
            } else {
                rt.run_plugin_control_with_surface(plugin, event, false).map(|_| ())
            };
            match outcome {
                Ok(()) => return pending::mark_plugin_runtime_applied_to_current_revision(&db, plugin.id(), "resource", &resource.id),
                Err(err) if !is_plugin_runtime_target_not_loaded(&err) => return Err(err),
                Err(err) => control_err = Some(err),
            }
        }
        let appliers = rt.runtime_data_appliers_excluding_control();
        if appliers.is_empty() {
            return Err(control_err.unwrap_or_else(|| anyhow!("plugin runtime data applier is unavailable")));
        }
        pending::apply_plugin_resource_data_with_appliers(&appliers, plugin, resource, &records)?;
        pending::mark_plugin_runtime_applied_to_current_revision(&db, plugin.id(), "resource", &resource.id)
    }

    /// Go `applyTargetPluginActionRuntimeUpdate`.
    pub fn apply_target_plugin_action_runtime_update(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()> {
        let Some(rt) = self.runtime() else { return Err(anyhow!("plugin control runtime is unavailable")) };
        self.target_plugin_action_runtime_update_allowed(plugin, action)?;
        let status = if action.runtime_update == "none" || action.runtime_update.is_empty() { "completed" } else { "pending" };
        let db = self.db().ok_or_else(|| anyhow!("{GO_NIL_DEREFERENCE}"))?;
        veer_store::upsert_plugin_runtime_status(
            &db,
            veer_store::PluginRuntimeStatus {
                plugin_id: plugin.id().to_string(),
                target_type: "action".to_string(),
                target_id: action.id.clone(),
                status: status.to_string(),
                last_error: String::new(),
                ..Default::default()
            },
        )?;
        if let Some(provider) = &rt.controllers.action_update_provider {
            return provider.apply_plugin_action_runtime_update(plugin, action, payload);
        }
        match action.runtime_update.as_str() {
            "none" | "" => Ok(()),
            "plugin_reconcile" => Err(anyhow!("plugin_reconcile runtime update requires process manager")),
            "runtime_apply" => {
                self.apply_target_plugin_action_data(plugin, action, payload)?;
                pending::mark_plugin_runtime_applied_to_current_revision(&db, plugin.id(), "action", &action.id)
            }
            other => Err(anyhow!("unsupported action runtime_update {}", veer_gocompat::fmt::quote(other))),
        }
    }

    /// Go `targetPluginActionRuntimeUpdateAllowed`.
    pub fn target_plugin_action_runtime_update_allowed(&self, plugin: &LoadedPlugin, action: &PluginAction) -> Result<()> {
        if matches!(action.runtime_update.as_str(), "plugin_reconcile" | "runtime_apply" | "runtime_query") {
            let (ok, reason) = pending::plugin_control_stability_allowed(plugin, self.cfg().as_deref());
            if !ok {
                return Err(anyhow!("{reason}"));
            }
        }
        Ok(())
    }

    /// Go `applyTargetPluginActionData`.
    pub fn apply_target_plugin_action_data(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()> {
        let Some(rt) = self.runtime() else { return Err(anyhow!("plugin control runtime is unavailable")) };
        pending::apply_plugin_action_with_appliers(&rt.runtime_data_appliers(), plugin, action, payload)
    }

    /// Go `applyTargetPluginResourceData`.
    pub fn apply_target_plugin_resource_data(
        &self,
        plugin: &LoadedPlugin,
        resource: &PluginResource,
        records: &[crate::model::PluginResourceRecord],
    ) -> Result<()> {
        let Some(rt) = self.runtime() else { return Err(anyhow!("plugin control runtime is unavailable")) };
        pending::apply_plugin_resource_data_with_appliers(&rt.runtime_data_appliers(), plugin, resource, records)
    }

    // ---- eBPF maps ----

    /// Go `ebpfMapPut`.
    pub fn ebpf_map_put(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("ebpf.map_write")?;
        let Some(controller) = self.state.lock().controllers.map.clone() else { throwf!("ebpf.mapPut: eBPF map controller is unavailable") };
        let (object_id, map_name, key, value) = self.ebpf_map_put_args(call)?;
        self.require_plugin_object_id(&object_id, "ebpf.mapPut")?;
        self.require_writable_plugin_map(&map_name, "ebpf.mapPut")?;
        if let Err(err) = controller.put_plugin_map_value(self.plugin().id(), &object_id, &map_name, &key, &value) {
            throwf!("ebpf.mapPut: {err:#}");
        }
        Ok(Value::Undefined)
    }

    /// Go `ebpfMapGet`.
    pub fn ebpf_map_get(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("ebpf.map_read")?;
        let Some(controller) = self.state.lock().controllers.map.clone() else { throwf!("ebpf.mapGet: eBPF map controller is unavailable") };
        let (object_id, map_name, key) = self.ebpf_map_delete_args(call)?;
        self.require_plugin_object_id(&object_id, "ebpf.mapGet")?;
        self.require_plugin_map(&map_name, "ebpf.mapGet")?;
        match controller.get_plugin_map_value(self.plugin().id(), &object_id, &map_name, &key) {
            Ok(value) => Ok(Value::String(hex_encode(&value))),
            Err(err) => throwf!("ebpf.mapGet: {err:#}"),
        }
    }

    /// Go `ebpfMapGetPerCPU`.
    pub fn ebpf_map_get_per_cpu(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("ebpf.map_read")?;
        let controller = self.state.lock().controllers.per_cpu.clone();
        let Some(controller) = controller else { throwf!("ebpf.mapGetPerCPU: per-CPU eBPF map controller is unavailable") };
        let (object_id, map_name, key) = self.ebpf_map_delete_args(call)?;
        self.require_plugin_object_id(&object_id, "ebpf.mapGetPerCPU")?;
        self.require_plugin_map(&map_name, "ebpf.mapGetPerCPU")?;
        match controller.get_plugin_map_per_cpu_values(self.plugin().id(), &object_id, &map_name, &key) {
            Ok(values) => Ok(super::host::go_typed_slice(GoValue::Array(values.iter().map(|value| GoValue::String(hex_encode(value))).collect()))),
            Err(err) => throwf!("ebpf.mapGetPerCPU: {err:#}"),
        }
    }

    /// Go `ebpfMapScan`.
    pub fn ebpf_map_scan(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("ebpf.map_read")?;
        let controller = self.state.lock().controllers.scan.clone();
        let Some(controller) = controller else { throwf!("ebpf.mapScan: eBPF map scan controller is unavailable") };
        let (object_id, map_name, options_value) = self.ebpf_bounded_read_args(call, "ebpf.mapScan")?;
        self.require_plugin_object_id(&object_id, "ebpf.mapScan")?;
        self.require_plugin_map(&map_name, "ebpf.mapScan")?;
        let mut options = PluginControlMapScanOptions::default();
        self.export_json_value(&options_value, &mut options, "ebpf.mapScan")?;
        if options.limit == 0 {
            options.limit = PLUGIN_CONTROL_MAP_SCAN_DEFAULT_ENTRIES;
        }
        if options.limit < 1 || options.limit > PLUGIN_CONTROL_MAP_SCAN_MAX_ENTRIES {
            throwf!("ebpf.mapScan: limit must be between 1 and {PLUGIN_CONTROL_MAP_SCAN_MAX_ENTRIES}");
        }
        if options.max_bytes == 0 {
            options.max_bytes = PLUGIN_CONTROL_MAP_SCAN_DEFAULT_BYTES;
        }
        if options.max_bytes < 1 || options.max_bytes > PLUGIN_CONTROL_MAP_SCAN_MAX_BYTES {
            throwf!("ebpf.mapScan: max_bytes must be between 1 and {PLUGIN_CONTROL_MAP_SCAN_MAX_BYTES}");
        }
        let mut cursor = Vec::new();
        if !go_trim_space(&options.cursor).is_empty() {
            cursor = match super::decode_plugin_control_hex_bytes(&options.cursor) {
                Ok(cursor) => cursor,
                Err(err) => throwf!("ebpf.mapScan cursor: {err:#}"),
            };
        }
        let request = PluginEBPFMapScanRequest { cursor, limit: options.limit, max_bytes: options.max_bytes };
        let result = match controller.scan_plugin_map(self.plugin().id(), &object_id, &map_name, &request) {
            Ok(result) => result,
            Err(err) => throwf!("ebpf.mapScan: {err:#}"),
        };
        let entries: Vec<GoValue> = result
            .entries
            .iter()
            .map(|entry| {
                GoValue::Object(
                    [("key".to_string(), GoValue::String(hex_encode(&entry.key))), ("value".to_string(), GoValue::String(hex_encode(&entry.value)))]
                        .into_iter()
                        .collect(),
                )
            })
            .collect();
        let mut map = BTreeMap::new();
        map.insert("entries".to_string(), GoValue::Array(entries));
        map.insert("cursor".to_string(), GoValue::String(hex_encode(&result.cursor)));
        map.insert("done".to_string(), GoValue::Bool(result.done));
        Ok(hv::to_value(GoValue::Object(map)))
    }

    /// Go `ebpfRingRead`.
    pub fn ebpf_ring_read(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("ebpf.map_read")?;
        let controller = self.state.lock().controllers.ring_read.clone();
        let Some(controller) = controller else { throwf!("ebpf.ringRead: eBPF ring buffer controller is unavailable") };
        let (object_id, map_name, options_value) = self.ebpf_bounded_read_args(call, "ebpf.ringRead")?;
        self.require_plugin_object_id(&object_id, "ebpf.ringRead")?;
        self.require_plugin_map(&map_name, "ebpf.ringRead")?;
        if let Err(err) = pending::plugin_ring_read_conflict_error(&self.plugin(), &object_id, &map_name) {
            throwf!("ebpf.ringRead: {err:#}");
        }
        let mut options = PluginControlRingReadOptions::default();
        self.export_json_value(&options_value, &mut options, "ebpf.ringRead")?;
        if options.max_records == 0 {
            options.max_records = PLUGIN_CONTROL_RING_DEFAULT_RECORDS;
        }
        if options.max_records < 1 || options.max_records > PLUGIN_CONTROL_RING_MAX_RECORDS {
            throwf!("ebpf.ringRead: max_records must be between 1 and {PLUGIN_CONTROL_RING_MAX_RECORDS}");
        }
        if options.max_bytes == 0 {
            options.max_bytes = PLUGIN_CONTROL_RING_DEFAULT_BYTES;
        }
        if options.max_bytes < 1 || options.max_bytes > PLUGIN_CONTROL_RING_MAX_BYTES {
            throwf!("ebpf.ringRead: max_bytes must be between 1 and {PLUGIN_CONTROL_RING_MAX_BYTES}");
        }
        if options.timeout_ms == 0 {
            options.timeout_ms = 1000;
        }
        if options.timeout_ms < 1 || options.timeout_ms > 15000 {
            throwf!("ebpf.ringRead: timeout_ms must be between 1 and 15000");
        }
        let timeout = self.bounded_transport_timeout(Duration::from_millis(options.timeout_ms as u64), "ebpf.ringRead")?;
        let request = PluginEBPFRingReadRequest {
            max_records: options.max_records,
            max_bytes: options.max_bytes,
            timeout_ms: (timeout.as_millis() as i64).max(1),
            wake: None,
        };
        let result = match controller.read_plugin_ring_buffer(self.plugin().id(), &object_id, &map_name, &request) {
            Ok(result) => result,
            Err(err) => throwf!("ebpf.ringRead: {err:#}"),
        };
        let records: Vec<GoValue> = result
            .records
            .iter()
            .map(|record| {
                GoValue::Object(
                    [
                        ("data".to_string(), GoValue::String(hex_encode(&record.raw_sample))),
                        ("size".to_string(), GoValue::Int(record.raw_sample.len() as i64)),
                        ("remaining".to_string(), GoValue::Int(record.remaining)),
                    ]
                    .into_iter()
                    .collect(),
                )
            })
            .collect();
        let mut map = BTreeMap::new();
        map.insert("records".to_string(), GoValue::Array(records));
        map.insert("bytes".to_string(), GoValue::Int(result.bytes));
        map.insert("dropped_records".to_string(), GoValue::Uint(result.dropped_records));
        map.insert("remaining".to_string(), GoValue::Int(result.remaining));
        map.insert("timed_out".to_string(), GoValue::Bool(result.timed_out));
        map.insert("limit_reached".to_string(), GoValue::Bool(result.limit_reached));
        Ok(hv::to_value(GoValue::Object(map)))
    }

    /// Go `ebpfMapDelete`.
    pub fn ebpf_map_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("ebpf.map_write")?;
        let Some(controller) = self.state.lock().controllers.map.clone() else { throwf!("ebpf.mapDelete: eBPF map controller is unavailable") };
        let (object_id, map_name, key) = self.ebpf_map_delete_args(call)?;
        self.require_plugin_object_id(&object_id, "ebpf.mapDelete")?;
        self.require_writable_plugin_map(&map_name, "ebpf.mapDelete")?;
        if let Err(err) = controller.delete_plugin_map_value(self.plugin().id(), &object_id, &map_name, &key) {
            throwf!("ebpf.mapDelete: {err:#}");
        }
        Ok(Value::Undefined)
    }

    /// Go `ebpfMapClear`.
    pub fn ebpf_map_clear(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("ebpf.map_write")?;
        let Some(controller) = self.state.lock().controllers.map.clone() else { throwf!("ebpf.mapClear: eBPF map controller is unavailable") };
        let (object_id, map_name) = self.ebpf_map_clear_args(call)?;
        self.require_plugin_object_id(&object_id, "ebpf.mapClear")?;
        self.require_writable_plugin_map(&map_name, "ebpf.mapClear")?;
        if let Err(err) = controller.clear_plugin_map(self.plugin().id(), &object_id, &map_name) {
            throwf!("ebpf.mapClear: {err:#}");
        }
        Ok(Value::Undefined)
    }

    // ---- timers ----

    /// Go `timerSetTimeout`.
    pub fn timer_set_timeout(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("timer")?;
        let spec = self.timer_spec_from_call(call, PLUGIN_CONTROL_TIMER_KIND_TIMEOUT)?;
        self.state.lock().timer_ops.push(PluginControlTimerOperation { op: PLUGIN_CONTROL_TIMER_OPERATION_SET, spec });
        Ok(Value::Undefined)
    }

    /// Go `timerSetInterval`.
    pub fn timer_set_interval(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("timer")?;
        let spec = self.timer_spec_from_call(call, PLUGIN_CONTROL_TIMER_KIND_INTERVAL)?;
        self.state.lock().timer_ops.push(PluginControlTimerOperation { op: PLUGIN_CONTROL_TIMER_OPERATION_SET, spec });
        Ok(Value::Undefined)
    }

    /// Go `timerClear`.
    pub fn timer_clear(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("timer")?;
        let name = self.required_token_arg(call, 0, "timer")?;
        let spec = super::PluginControlTimerSpec { name, ..Default::default() };
        self.state.lock().timer_ops.push(PluginControlTimerOperation { op: PLUGIN_CONTROL_TIMER_OPERATION_CLEAR, spec });
        Ok(Value::Undefined)
    }

    /// Go `timerList`.
    pub fn timer_list(&self, _call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("timer")?;
        match self.runtime() {
            // Go `[]map[string]any(nil)`: null.
            None => Ok(Value::opaque("Array", GoValue::Nil)),
            Some(rt) => Ok(super::host::go_typed_slice(rt.plugin_timer_list(self.plugin().id()))),
        }
    }

    // ---- workers ----

    /// Go `workerCall`.
    pub fn worker_call(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("worker")?;
        let (name, handler, payload) = self.worker_request_from_call(call, "worker.call")?;
        let plugin = self.plugin();
        let vm = match self.worker_vm_for(&plugin, "worker", &name) {
            Ok(vm) => vm,
            Err(err) => throwf!("worker.call: {err:#}"),
        };
        let event = PluginControlEvent {
            payload,
            worker: Some(PluginControlWorkerEvent { name, handler }),
            inherit_upgrade_gate: true,
            ..PluginControlEvent::kind("worker")
        };
        match vm.run(&plugin, event, false) {
            Ok(result) => Ok(hv::to_value(result.value)),
            Err(err) => throwf!("worker.call: {err:#}"),
        }
    }

    /// The runtime's worker VM (Go `h.runtime.getPluginControlVM`), with
    /// Go's nil-runtime dereference when the host has no runtime.
    fn worker_vm_for(&self, plugin: &LoadedPlugin, mode: &str, name: &str) -> Result<std::sync::Arc<super::PluginControlVM>> {
        // Go computed the VM key before touching the (possibly nil) runtime.
        super::plugin_control_vm_key(plugin, if mode == PLUGIN_CONTROL_NATIVE_DISPATCH_MODE { "worker" } else { mode }, name)?;
        let Some(rt) = self.runtime() else { return Err(anyhow!("{GO_NIL_DEREFERENCE}")) };
        rt.get_plugin_control_vm(plugin, mode, name)
    }

    /// Go `workerDispatch`.
    pub fn worker_dispatch(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("worker")?;
        let (name, handler, payload) = self.worker_request_from_call(call, "worker.dispatch")?;
        let plugin = self.plugin();
        let mode = if crate::plugin_native_manifest::plugin_uses_native_control(&plugin) { PLUGIN_CONTROL_NATIVE_DISPATCH_MODE } else { "worker" };
        let vm = match self.worker_vm_for(&plugin, mode, &name) {
            Ok(vm) => vm,
            Err(err) => throwf!("worker.dispatch: {err:#}"),
        };
        let event = PluginControlEvent {
            payload,
            worker: Some(PluginControlWorkerEvent { name: name.clone(), handler: handler.clone() }),
            inherit_upgrade_gate: true,
            ..PluginControlEvent::kind("worker")
        };
        if let Err(err) = vm.dispatch(&plugin, event, false) {
            throwf!("worker.dispatch: {err:#}");
        }
        let mut map = BTreeMap::new();
        map.insert("queued".to_string(), GoValue::Bool(true));
        map.insert("worker".to_string(), GoValue::String(name));
        map.insert("handler".to_string(), GoValue::String(handler));
        Ok(hv::to_value(GoValue::Object(map)))
    }

    /// Go `workerList`.
    pub fn worker_list(&self, _call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("worker")?;
        match self.runtime() {
            None => Ok(Value::opaque("Array", GoValue::Nil)),
            Some(rt) => Ok(super::host::go_typed_slice(rt.plugin_worker_list(self.plugin().id()))),
        }
    }

    /// Go `workerStats`.
    pub fn worker_stats(&self, _call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("worker")?;
        let snapshot = match self.runtime() {
            None => PluginControlWorkerQueueState {
                request_limit: PLUGIN_CONTROL_WORKER_MAX_PENDING,
                byte_limit: PLUGIN_CONTROL_WORKER_MAX_PENDING_BYTES,
                ..Default::default()
            },
            Some(rt) => rt.plugin_control_worker_queue_snapshot(self.plugin().id()),
        };
        Ok(hv::to_value(plugin_control_worker_queue_snapshot_map(&snapshot)))
    }

    // ---- crypto ----

    /// Go `cryptoMD5`.
    pub fn crypto_md5(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("crypto")?;
        if call.arguments.is_empty() {
            throwf!("crypto.md5: at least one value is required");
        }
        let mut data: Vec<u8> = Vec::new();
        for (i, arg) in call.arguments.iter().enumerate() {
            match bytes_from_crypto_arg(arg) {
                Ok(part) => data.extend_from_slice(&part),
                Err(err) => throwf!("crypto.md5 argument {}: {err:#}", i + 1),
            }
        }
        Ok(Value::String(hex_encode(&pending::md5_digest(&data))))
    }

    /// Go `cryptoRandomBytes`.
    pub fn crypto_random_bytes(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("crypto")?;
        let first = call.argument(0);
        if first.is_undefined() || first.is_null() {
            throwf!("crypto.randomBytes: length is required");
        }
        let length = first.to_integer();
        if length <= 0 || length > PLUGIN_CONTROL_MAX_RANDOM_BYTES {
            throwf!("crypto.randomBytes: length must be between 1 and {PLUGIN_CONTROL_MAX_RANDOM_BYTES}");
        }
        let mut out = vec![0u8; length as usize];
        if let Err(err) = pending::fill_random(&mut out) {
            throwf!("crypto.randomBytes: {err:#}");
        }
        Ok(Value::String(hex_encode(&out)))
    }

    /// Go `cryptoSHA256File`.
    pub fn crypto_sha256_file(&self, call: &FunctionCall) -> HostResult<Value> {
        {
            let st = self.state.lock();
            if st.migration_phase {
                throwf!("crypto.sha256File is unavailable during plugin resource migration");
            }
            if st.ebpf_migration_phase {
                throwf!("crypto.sha256File is unavailable during eBPF state migration");
            }
            if st.upgrade_phase {
                throwf!("crypto.sha256File is unavailable during plugin upgrade snapshot/restore");
            }
        }
        if !plugin_control_has_permission(&self.plugin(), "crypto") {
            throwf!("permission crypto is required");
        }
        let first = call.argument(0);
        if first.is_undefined() || first.is_null() {
            throwf!("crypto.sha256File: path is required");
        }
        let real_path = match self.resolve_plugin_file_arg(&first.string(), "crypto.sha256File") {
            Ok(path) => path,
            Err(err) => throwf!("crypto.sha256File: {err:#}"),
        };
        let info = match std::fs::metadata(&real_path) {
            Ok(info) => info,
            Err(err) => throwf!("crypto.sha256File: {}", veer_gocompat::os::path_error("stat", &real_path, &err)),
        };
        if info.is_dir() {
            throwf!("crypto.sha256File: path is a directory");
        }
        if info.len() as i64 > PLUGIN_OBJECT_MAX_SIZE {
            throwf!("crypto.sha256File: file exceeds {PLUGIN_OBJECT_MAX_SIZE} bytes");
        }
        match crate::plugin_object::sha256_file(&real_path) {
            Ok(sum) => Ok(Value::String(sum)),
            Err(err) => throwf!("crypto.sha256File: {err:#}"),
        }
    }

    /// Go `resolvePluginFileArg`.
    pub fn resolve_plugin_file_arg(&self, value: &str, label: &str) -> Result<String> {
        use crate::plugin_paths::path_within_root;
        let value = go_trim_space(value);
        if value.is_empty() {
            return Err(anyhow!("path is required"));
        }
        if value.contains('\0') || pending::filepath_is_abs(value) {
            return Err(anyhow!("path must be relative to plugin directory"));
        }
        let root_dir = self.plugin().root_dir.clone();
        let clean_root = pending::filepath_abs(&root_dir).map_err(|err| anyhow!("resolve plugin root: {err:#}"))?;
        let real_root = pending::filepath_eval_symlinks(&clean_root).map_err(|err| anyhow!("resolve plugin root: {err:#}"))?;
        let target = pending::filepath_join(&clean_root, &pending::filepath_from_slash(value));
        let clean_target = pending::filepath_abs(&target).map_err(|err| anyhow!("resolve {label} path: {err:#}"))?;
        if !path_within_root(&clean_root, &clean_target) {
            return Err(anyhow!("path escapes plugin root"));
        }
        let real_target = pending::filepath_eval_symlinks(&clean_target)?;
        if !path_within_root(&real_root, &real_target) {
            return Err(anyhow!("path escapes plugin root"));
        }
        Ok(real_target)
    }

    // ---- secrets ----

    /// Go `secretGet`.
    pub fn secret_get(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("secret")?;
        let key = self.required_token_arg(call, 0, "key")?;
        let Some(db) = self.db() else { throwf!("{GO_NIL_DEREFERENCE}") };
        let record = match veer_store::get_plugin_record(&db, self.plugin().id(), PLUGIN_CONTROL_SECRET_RESOURCE_ID, &key) {
            Ok(record) => record,
            Err(err) if veer_store::is_no_rows(&err) => return Ok(Value::Null),
            Err(err) => throwf!("secret.get: {err:#}"),
        };
        let resource = PluginResource { id: PLUGIN_CONTROL_SECRET_RESOURCE_ID.to_string(), ..Default::default() };
        let decrypted = pending::decrypt_plugin_record(self, record, &resource, "secret.get")?;
        Ok(hv::to_value(super::plugin_control_decode_json(decrypted.data_json.as_bytes())))
    }

    /// Go `secretSet`.
    pub fn secret_set(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("secret")?;
        let key = self.required_token_arg(call, 0, "key")?;
        let value = call.argument(1);
        if call.arguments.len() < 2 || value.is_undefined() {
            throwf!("secret.set: value is required");
        }
        let data_json = self.json_from_value(&value)?;
        if data_json.len() > PLUGIN_CONTROL_MAX_SECRET_BYTES {
            throwf!("secret.set: value exceeds {PLUGIN_CONTROL_MAX_SECRET_BYTES} bytes");
        }
        let plugin = self.plugin();
        let resource = PluginResource { id: PLUGIN_CONTROL_SECRET_RESOURCE_ID.to_string(), ..Default::default() };
        if let Err(err) = self.prepare_plugin_resource_mutation(&plugin, &resource) {
            throwf!("secret.set: {err:#}");
        }
        let data_json = pending::encrypt_plugin_record_data(self, plugin.id(), &resource, &key, &data_json, "secret.set")?;
        let db = self.db().expect("prepare checked the store");
        let result = (|| -> Result<()> {
            let tx = db.begin()?;
            super::upsert_plugin_control_record(
                &tx,
                plugin.id(),
                PLUGIN_CONTROL_SECRET_RESOURCE_ID,
                &key,
                &data_json,
                true,
                PLUGIN_CONTROL_MAX_SECRETS,
                &self.resource_mutation_transaction(),
                &plugin_resource_limits_from_config(self.cfg().as_deref()),
            )?;
            tx.commit()
        })();
        if let Err(err) = result {
            throwf!("secret.set: {err:#}");
        }
        Ok(Value::Undefined)
    }

    /// Go `secretDelete`.
    pub fn secret_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("secret")?;
        let key = self.required_token_arg(call, 0, "key")?;
        let plugin = self.plugin();
        let resource = PluginResource { id: PLUGIN_CONTROL_SECRET_RESOURCE_ID.to_string(), ..Default::default() };
        if let Err(err) = self.prepare_plugin_resource_mutation(&plugin, &resource) {
            throwf!("secret.delete: {err:#}");
        }
        let db = self.db().expect("prepare checked the store");
        match super::delete_plugin_control_record(&db, plugin.id(), PLUGIN_CONTROL_SECRET_RESOURCE_ID, &key, &self.resource_mutation_transaction()) {
            Err(err) if !veer_store::is_no_rows(&err) => throwf!("secret.delete: {err:#}"),
            _ => Ok(Value::Undefined),
        }
    }

    // ---- logs ----

    /// Go `logInfo`.
    pub fn log_info(&self, call: &FunctionCall) -> HostResult<Value> {
        pending::write_plugin_log(self, "info", call);
        Ok(Value::Undefined)
    }

    /// Go `logError`.
    pub fn log_error(&self, call: &FunctionCall) -> HostResult<Value> {
        pending::write_plugin_log(self, "error", call);
        Ok(Value::Undefined)
    }

    /// Go `logWarn`.
    pub fn log_warn(&self, call: &FunctionCall) -> HostResult<Value> {
        pending::write_plugin_log(self, "warn", call);
        Ok(Value::Undefined)
    }

    /// Go `logDebug`.
    pub fn log_debug(&self, call: &FunctionCall) -> HostResult<Value> {
        pending::write_plugin_log(self, "debug", call);
        Ok(Value::Undefined)
    }

    // ---- raw L2 and UDP ----

    /// Go `l2Send`.
    pub fn l2_send(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("net.l2")?;
        let Some(transport) = self.state.lock().l2_transport.clone() else { throwf!("net.l2.send: raw l2 transport is unavailable") };
        let req = self.l2_send_request(call)?;
        if let Err(err) = transport.send(&req) {
            throwf!("net.l2.send: {err:#}");
        }
        Ok(Value::Undefined)
    }

    /// Go `l2Recv`.
    pub fn l2_recv(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("net.l2")?;
        let Some(transport) = self.state.lock().l2_transport.clone() else { throwf!("net.l2.recv: raw l2 transport is unavailable") };
        let req = self.l2_recv_request(call)?;
        match transport.recv(&req) {
            Ok(frame) => Ok(hv::to_value(l2_frame_object(&frame))),
            Err(err) if is_plugin_control_l2_timeout(&err) => Ok(Value::Null),
            Err(err) => throwf!("net.l2.recv: {err:#}"),
        }
    }

    /// Go `l2RecvMany`.
    pub fn l2_recv_many(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("net.l2")?;
        let Some(transport) = self.state.lock().l2_transport.clone() else { throwf!("net.l2.recvMany: raw l2 transport is unavailable") };
        let req = self.l2_recv_many_request(call)?;
        match transport.recv_many(&req) {
            Ok(frames) => Ok(hv::to_value(GoValue::Array(frames.iter().map(l2_frame_object).collect()))),
            Err(err) => throwf!("net.l2.recvMany: {err:#}"),
        }
    }

    /// Go `l2Exchange`.
    pub fn l2_exchange(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("net.l2")?;
        let Some(transport) = self.state.lock().l2_transport.clone() else { throwf!("net.l2.exchange: raw l2 transport is unavailable") };
        let req = self.l2_exchange_request(call)?;
        match transport.exchange(&req) {
            Ok(frame) => Ok(hv::to_value(l2_frame_object(&frame))),
            Err(err) if is_plugin_control_l2_timeout(&err) => Ok(Value::Null),
            Err(err) => throwf!("net.l2.exchange: {err:#}"),
        }
    }

    /// Go `l2ExchangeMany`.
    pub fn l2_exchange_many(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("net.l2")?;
        let Some(transport) = self.state.lock().l2_transport.clone() else { throwf!("net.l2.exchangeMany: raw l2 transport is unavailable") };
        let req = self.l2_exchange_many_request(call)?;
        match transport.exchange_many(&req) {
            Ok(frames) => Ok(hv::to_value(GoValue::Array(frames.iter().map(l2_frame_object).collect()))),
            Err(err) => throwf!("net.l2.exchangeMany: {err:#}"),
        }
    }

    /// Go `udpSend`.
    pub fn udp_send(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("net.udp")?;
        let Some(transport) = self.state.lock().udp_transport.clone() else { throwf!("net.udp.send: udp transport is unavailable") };
        let req = self.udp_send_request(call)?;
        match transport.send(&req) {
            Ok(result) => Ok(hv::to_value(udp_result_object(&result))),
            Err(err) => throwf!("net.udp.send: {err:#}"),
        }
    }

    /// Go `udpRecv`.
    pub fn udp_recv(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("net.udp")?;
        let Some(transport) = self.state.lock().udp_transport.clone() else { throwf!("net.udp.recv: udp transport is unavailable") };
        let req = self.udp_recv_request(call)?;
        let datagram = match transport.recv(&req) {
            Ok(datagram) => datagram,
            Err(err) if is_plugin_control_udp_timeout(&err) => return Ok(Value::Null),
            Err(err) => throwf!("net.udp.recv: {err:#}"),
        };
        if let Some(remote) = &datagram.remote_addr {
            pending::require_net_endpoint_access(self, "udp", &req.interface, "", remote.ip, remote.port, "net.udp.recv")?;
        }
        Ok(hv::to_value(udp_datagram_object(&datagram)))
    }

    /// Go `udpExchange`.
    pub fn udp_exchange(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("net.udp")?;
        let Some(transport) = self.state.lock().udp_transport.clone() else { throwf!("net.udp.exchange: udp transport is unavailable") };
        let req = self.udp_exchange_request(call)?;
        let datagram = match transport.exchange(&req) {
            Ok(datagram) => datagram,
            Err(err) if is_plugin_control_udp_timeout(&err) => return Ok(Value::Null),
            Err(err) => throwf!("net.udp.exchange: {err:#}"),
        };
        if let Some(remote) = &datagram.remote_addr {
            pending::require_net_endpoint_access(self, "udp", &req.send.interface, "", remote.ip, remote.port, "net.udp.exchange")?;
        }
        Ok(hv::to_value(udp_datagram_object(&datagram)))
    }

    /// Go `l2SendRequest`.
    fn l2_send_request(&self, call: &FunctionCall) -> HostResult<PluginControlL2SendRequest> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let mut req = self.l2_send_request_from_object(&obj)?;
        req.namespace = pending::require_plugin_network_namespace(self, &req.namespace, "net.l2.send")?;
        pending::require_net_access(self, "l2", &req.interface, "net.l2.send")?;
        Ok(req)
    }

    /// Go `l2RecvRequest`.
    fn l2_recv_request(&self, call: &FunctionCall) -> HostResult<PluginControlL2RecvRequest> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let mut req = self.l2_recv_request_from_object(&obj)?;
        req.namespace = pending::require_plugin_network_namespace(self, &req.namespace, "net.l2.recv")?;
        pending::require_net_access(self, "l2", &req.interface, "net.l2.recv")?;
        Ok(req)
    }

    /// Go `l2RecvManyRequest`.
    fn l2_recv_many_request(&self, call: &FunctionCall) -> HostResult<PluginControlL2RecvManyRequest> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let mut req = self.l2_recv_many_request_from_object(&obj)?;
        req.recv.namespace = pending::require_plugin_network_namespace(self, &req.recv.namespace, "net.l2.recvMany")?;
        pending::require_net_access(self, "l2", &req.recv.interface, "net.l2.recvMany")?;
        Ok(req)
    }

    /// Go `l2ExchangeRequest`.
    fn l2_exchange_request(&self, call: &FunctionCall) -> HostResult<PluginControlL2ExchangeRequest> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let mut req = PluginControlL2ExchangeRequest { send: self.l2_send_request_from_object(&obj)?, recv: self.l2_exchange_recv_request_from_object(&obj)? };
        req.send.namespace = pending::require_plugin_network_namespace(self, &req.send.namespace, "net.l2.exchange")?;
        req.recv.namespace = pending::require_plugin_network_namespace(self, &req.recv.namespace, "net.l2.exchange")?;
        if req.send.namespace != req.recv.namespace {
            throwf!("net.l2.exchange: send and receive namespace must match");
        }
        pending::require_net_access(self, "l2", &req.send.interface, "net.l2.exchange")?;
        pending::require_net_access(self, "l2", &req.recv.interface, "net.l2.exchange")?;
        Ok(req)
    }

    /// Go `l2ExchangeManyRequest`.
    fn l2_exchange_many_request(&self, call: &FunctionCall) -> HostResult<PluginControlL2ExchangeManyRequest> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let send = self.l2_send_request_from_object(&obj)?;
        let mut recv = self.l2_recv_many_request_from_object(&obj)?;
        recv.recv = self.l2_exchange_recv_request_from_object(&obj)?;
        let mut req = PluginControlL2ExchangeManyRequest { send, recv };
        req.send.namespace = pending::require_plugin_network_namespace(self, &req.send.namespace, "net.l2.exchangeMany")?;
        req.recv.recv.namespace = pending::require_plugin_network_namespace(self, &req.recv.recv.namespace, "net.l2.exchangeMany")?;
        if req.send.namespace != req.recv.recv.namespace {
            throwf!("net.l2.exchangeMany: send and receive namespace must match");
        }
        pending::require_net_access(self, "l2", &req.send.interface, "net.l2.exchangeMany")?;
        pending::require_net_access(self, "l2", &req.recv.recv.interface, "net.l2.exchangeMany")?;
        Ok(req)
    }

    /// Go `udpSendRequest`.
    fn udp_send_request(&self, call: &FunctionCall) -> HostResult<PluginControlUDPSendRequest> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let mut req = self.udp_send_request_from_object(&obj)?;
        req.namespace = pending::require_plugin_network_namespace(self, &req.namespace, "net.udp.send")?;
        pending::require_net_access(self, "udp", &req.interface, "net.udp.send")?;
        pending::require_net_endpoint_access(self, "udp", &req.interface, "", req.remote_ip, req.remote_port, "net.udp.send")?;
        Ok(req)
    }

    /// Go `udpRecvRequest`.
    fn udp_recv_request(&self, call: &FunctionCall) -> HostResult<PluginControlUDPRecvRequest> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let mut req = self.udp_recv_request_from_object_with_defaults(&obj, "", None, 0, true, true)?;
        req.namespace = pending::require_plugin_network_namespace(self, &req.namespace, "net.udp.recv")?;
        pending::require_net_access(self, "udp", &req.interface, "net.udp.recv")?;
        if req.has_remote_filter {
            pending::require_net_endpoint_access(self, "udp", &req.interface, "", req.remote_ip, req.remote_port, "net.udp.recv")?;
        }
        Ok(req)
    }

    /// Go `udpExchangeRequest`.
    fn udp_exchange_request(&self, call: &FunctionCall) -> HostResult<PluginControlUDPExchangeRequest> {
        let obj = self.required_object_arg(call, 0, "request")?;
        let send = self.udp_send_request_from_object(&obj)?;
        let recv = self.udp_recv_request_from_object_with_defaults(&obj, &send.interface, send.local_ip, send.local_port, false, false)?;
        let mut req = PluginControlUDPExchangeRequest { send, recv };
        req.send.namespace = pending::require_plugin_network_namespace(self, &req.send.namespace, "net.udp.exchange")?;
        req.recv.namespace = pending::require_plugin_network_namespace(self, &req.recv.namespace, "net.udp.exchange")?;
        if req.recv.remote_ip.is_none() {
            req.recv.remote_ip = req.send.remote_ip;
        }
        if req.recv.remote_port <= 0 {
            req.recv.remote_port = req.send.remote_port;
        }
        req.recv.has_remote_filter = true;
        if req.send.interface != req.recv.interface {
            throwf!("net.udp.exchange: send and receive interface must match");
        }
        if req.send.namespace != req.recv.namespace {
            throwf!("net.udp.exchange: send and receive namespace must match");
        }
        pending::require_net_access(self, "udp", &req.send.interface, "net.udp.exchange")?;
        pending::require_net_endpoint_access(self, "udp", &req.send.interface, "", req.send.remote_ip, req.send.remote_port, "net.udp.exchange")?;
        Ok(req)
    }

    /// Go `l2SendRequestFromObject`.
    fn l2_send_request_from_object(&self, obj: &hv::Object) -> HostResult<PluginControlL2SendRequest> {
        let payload = self.optional_hex_object_field(obj, &["payload"])?.unwrap_or_default();
        if payload.len() > PLUGIN_CONTROL_L2_MAX_PAYLOAD_BYTES {
            throwf!("net.l2.send: payload exceeds {PLUGIN_CONTROL_L2_MAX_PAYLOAD_BYTES} bytes");
        }
        let mut req = PluginControlL2SendRequest {
            namespace: pending::net_namespace_object_field(self, obj, "net.l2")?,
            interface: self.required_string_object_field(obj, "interface")?,
            ether_type: self.required_ether_type_object_field(obj, "ethertype")?,
            dst_mac: self.required_mac_object_field(obj, "dst_mac")?,
            payload,
            ..Default::default()
        };
        if let Err(err) = pending::validate_plugin_control_interface_name(&req.interface, "interface") {
            throwf!("net.l2.send: {err:#}");
        }
        let src = optional_string_object_field(obj, "src_mac");
        if !src.is_empty() {
            match super::parse_plugin_control_mac(&src) {
                Ok(mac) => {
                    req.src_mac = mac;
                    req.has_src_mac = true;
                }
                Err(err) => throwf!("net.l2.send src_mac: {err:#}"),
            }
        }
        Ok(req)
    }

    /// Go `l2RecvRequestFromObject`.
    fn l2_recv_request_from_object(&self, obj: &hv::Object) -> HostResult<PluginControlL2RecvRequest> {
        let mut timeout = PLUGIN_CONTROL_L2_DEFAULT_TIMEOUT;
        let raw = object_field(obj, "timeout_ms");
        let max_ms = PLUGIN_CONTROL_L2_MAX_TIMEOUT.as_millis() as i64;
        if !raw.is_undefined() && !raw.is_null() {
            let ms = raw.to_integer();
            if ms <= 0 || ms.saturating_mul(1_000_000) > max_ms * 1_000_000 {
                throwf!("net.l2.recv timeout_ms must be between 1 and {max_ms}");
            }
            timeout = Duration::from_millis(ms as u64);
        }
        let timeout = self.bounded_transport_timeout(timeout, "net.l2.recv")?;
        let mut max_bytes: i64 = 2048;
        let raw = object_field(obj, "max_bytes");
        let limit = PLUGIN_CONTROL_L2_MAX_PAYLOAD_BYTES as i64 + 14;
        if !raw.is_undefined() && !raw.is_null() {
            max_bytes = raw.to_integer();
            if max_bytes < 64 || max_bytes > limit {
                throwf!("net.l2.recv max_bytes must be between 64 and {limit}");
            }
        }
        let mut req = PluginControlL2RecvRequest {
            namespace: pending::net_namespace_object_field(self, obj, "net.l2")?,
            interface: self.required_string_object_field(obj, "interface")?,
            ether_type: self.required_ether_type_object_field(obj, "ethertype")?,
            timeout,
            max_bytes,
            ..Default::default()
        };
        if let Err(err) = pending::validate_plugin_control_interface_name(&req.interface, "interface") {
            throwf!("net.l2.recv: {err:#}");
        }
        let src = optional_string_object_field(obj, "recv_src_mac");
        if !src.is_empty() {
            match super::parse_plugin_control_mac(&src) {
                Ok(mac) => {
                    req.src_mac = mac;
                    req.has_src_mac = true;
                }
                Err(err) => throwf!("net.l2.recv recv_src_mac: {err:#}"),
            }
        }
        let dst = optional_string_object_field(obj, "recv_dst_mac");
        if !dst.is_empty() {
            match super::parse_plugin_control_mac(&dst) {
                Ok(mac) => {
                    req.dst_mac = mac;
                    req.has_dst_mac = true;
                }
                Err(err) => throwf!("net.l2.recv recv_dst_mac: {err:#}"),
            }
        }
        if let Some(code) = self.optional_uint_object_field(obj, "pppoe_code", 8)? {
            req.pppoe_code = code as u8;
            req.has_pppoe_code = true;
        }
        if let Some(session) = self.optional_uint_object_field(obj, "pppoe_session_id", 16)? {
            req.pppoe_session_id = session as u16;
            req.has_pppoe_session_id = true;
        }
        Ok(req)
    }

    /// Go `l2ExchangeRecvRequestFromObject`.
    fn l2_exchange_recv_request_from_object(&self, obj: &hv::Object) -> HostResult<PluginControlL2RecvRequest> {
        let mut req = self.l2_recv_request_from_object(obj)?;
        let value = object_field(obj, "recv_ethertype");
        if value.is_undefined() || value.is_null() {
            return Ok(req);
        }
        match super::parse_plugin_control_ether_type(&value) {
            Ok(ether_type) => req.ether_type = ether_type,
            Err(err) => throwf!("recv_ethertype: {err:#}"),
        }
        Ok(req)
    }

    /// Go `l2RecvManyRequestFromObject`.
    fn l2_recv_many_request_from_object(&self, obj: &hv::Object) -> HostResult<PluginControlL2RecvManyRequest> {
        let mut max_frames: i64 = 8;
        let raw = object_field(obj, "max_frames");
        if !raw.is_undefined() && !raw.is_null() {
            max_frames = raw.to_integer();
            if max_frames <= 0 || max_frames > PLUGIN_CONTROL_L2_MAX_RECV_FRAMES {
                throwf!("net.l2.recvMany max_frames must be between 1 and {PLUGIN_CONTROL_L2_MAX_RECV_FRAMES}");
            }
        }
        let mut idle_timeout = Duration::from_millis(10);
        let raw = object_field(obj, "idle_timeout_ms");
        let max_ms = PLUGIN_CONTROL_L2_MAX_TIMEOUT.as_millis() as i64;
        if !raw.is_undefined() && !raw.is_null() {
            let ms = raw.to_integer();
            if ms <= 0 || ms.saturating_mul(1_000_000) > max_ms * 1_000_000 {
                throwf!("net.l2.recvMany idle_timeout_ms must be between 1 and {max_ms}");
            }
            idle_timeout = Duration::from_millis(ms as u64);
        }
        let idle_timeout = self.bounded_transport_timeout(idle_timeout, "net.l2.recvMany")?;
        Ok(PluginControlL2RecvManyRequest { recv: self.l2_recv_request_from_object(obj)?, max_frames, idle_timeout })
    }

    /// Go `udpSendRequestFromObject`.
    fn udp_send_request_from_object(&self, obj: &hv::Object) -> HostResult<PluginControlUDPSendRequest> {
        let payload = self.optional_hex_object_field(obj, &["payload", "payload_hex"])?.unwrap_or_default();
        if payload.len() > PLUGIN_CONTROL_UDP_MAX_PAYLOAD_BYTES {
            throwf!("net.udp.send: payload exceeds {PLUGIN_CONTROL_UDP_MAX_PAYLOAD_BYTES} bytes");
        }
        Ok(PluginControlUDPSendRequest {
            namespace: pending::net_namespace_object_field(self, obj, "net.udp")?,
            interface: self.required_udp_interface_object_field(obj, "interface")?,
            local_ip: self.optional_ip_object_field(obj, &["local_ip", "bind_ip", "source_ip"])?,
            local_port: self.optional_port_object_field(obj, 0, &["local_port", "bind_port", "source_port"])?,
            remote_ip: Some(self.required_ip_object_field(obj, &["remote_ip", "dst_ip", "target_ip"])?),
            remote_port: self.required_port_object_field(obj, &["remote_port", "dst_port", "target_port", "port"])?,
            payload,
            timeout: self.udp_timeout_object_field(obj, "timeout_ms")?,
        })
    }

    /// Go `udpRecvRequestFromObjectWithDefaults`.
    fn udp_recv_request_from_object_with_defaults(
        &self,
        obj: &hv::Object,
        default_interface: &str,
        default_local_ip: Option<std::net::IpAddr>,
        default_local_port: i64,
        require_local_port: bool,
        allow_port_alias: bool,
    ) -> HostResult<PluginControlUDPRecvRequest> {
        let mut max_bytes: i64 = 2048;
        let raw = object_field(obj, "max_bytes");
        if !raw.is_undefined() && !raw.is_null() {
            max_bytes = raw.to_integer();
            if max_bytes < 1 || max_bytes > PLUGIN_CONTROL_UDP_MAX_PAYLOAD_BYTES as i64 {
                throwf!("net.udp.recv max_bytes must be between 1 and {PLUGIN_CONTROL_UDP_MAX_PAYLOAD_BYTES}");
            }
        }
        let mut local_port_fields = vec!["local_port", "bind_port"];
        if allow_port_alias {
            local_port_fields.push("port");
        }
        let local_port = self.optional_port_object_field(obj, default_local_port, &local_port_fields)?;
        if require_local_port && local_port <= 0 {
            throwf!("net.udp.recv: local_port is required");
        }
        let mut req = PluginControlUDPRecvRequest {
            namespace: pending::net_namespace_object_field(self, obj, "net.udp")?,
            interface: self.optional_udp_interface_object_field(obj, default_interface, &["interface"])?,
            local_ip: self.optional_ip_object_field_with_default(obj, default_local_ip, &["local_ip", "bind_ip"])?,
            local_port,
            timeout: self.udp_timeout_object_field(obj, "timeout_ms")?,
            max_bytes,
            ..Default::default()
        };
        if req.interface.is_empty() {
            throwf!("net.udp.recv: interface is required");
        }
        if let Some(remote_ip) = self.optional_ip_object_field(obj, &["remote_ip", "src_ip", "peer_ip"])? {
            req.remote_ip = Some(remote_ip);
            req.has_remote_filter = true;
        }
        let remote_port = self.optional_port_object_field(obj, 0, &["remote_port", "src_port", "peer_port"])?;
        if remote_port > 0 {
            req.remote_port = remote_port;
            req.has_remote_filter = true;
        }
        Ok(req)
    }
}

/// Go `l2FrameObject`.
fn l2_frame_object(frame: &PluginControlL2Frame) -> GoValue {
    let mut map = BTreeMap::new();
    map.insert("namespace".to_string(), s(&crate::plugin_manifest::pending::normalize_plugin_control_namespace(&frame.namespace)));
    map.insert("interface".to_string(), s(&frame.interface));
    map.insert("ifindex".to_string(), GoValue::Int(frame.if_index));
    map.insert("ethertype".to_string(), s(&format!("0x{:04x}", frame.ether_type)));
    map.insert("dst_mac".to_string(), s(&super::format_plugin_control_mac(&frame.dst_mac)));
    map.insert("src_mac".to_string(), s(&super::format_plugin_control_mac(&frame.src_mac)));
    map.insert("payload_hex".to_string(), s(&hex_encode(&frame.payload)));
    map.insert("frame_hex".to_string(), s(&hex_encode(&frame.frame)));
    GoValue::Object(map)
}

fn addr_entries(map: &mut BTreeMap<String, GoValue>, prefix: &str, addr: &pending::PluginControlUDPAddr) {
    map.insert(format!("{prefix}_ip"), s(&addr.ip_string()));
    map.insert(format!("{prefix}_port"), GoValue::Int(addr.port));
    map.insert(format!("{prefix}_addr"), s(&pending::go_udp_addr_string(addr)));
}

/// Go `udpResultObject`.
fn udp_result_object(result: &PluginControlUDPResult) -> GoValue {
    let mut map = BTreeMap::new();
    map.insert("namespace".to_string(), s(&result.namespace));
    map.insert("interface".to_string(), s(&result.interface));
    map.insert("bytes".to_string(), GoValue::Int(result.bytes));
    if let Some(local) = &result.local_addr {
        addr_entries(&mut map, "local", local);
    }
    if let Some(remote) = &result.remote_addr {
        addr_entries(&mut map, "remote", remote);
    }
    GoValue::Object(map)
}

/// Go `udpDatagramObject`.
fn udp_datagram_object(datagram: &PluginControlUDPDatagram) -> GoValue {
    let mut map = BTreeMap::new();
    map.insert("namespace".to_string(), s(&datagram.namespace));
    map.insert("interface".to_string(), s(&datagram.interface));
    map.insert("payload_hex".to_string(), s(&hex_encode(&datagram.payload)));
    map.insert("bytes".to_string(), GoValue::Int(datagram.payload.len() as i64));
    if let Some(local) = &datagram.local_addr {
        addr_entries(&mut map, "local", local);
    }
    if let Some(remote) = &datagram.remote_addr {
        addr_entries(&mut map, "remote", remote);
    }
    GoValue::Object(map)
}

