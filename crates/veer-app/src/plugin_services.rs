//! Port of internal/app/plugin_services.go: typed services a plugin
//! registers (`plugin.service`), their validation and the compatibility
//! rules of an upgrade, and service discovery and calls for other plugins
//! (`plugins.services.list/resolve/call`), which expose only the action and
//! resource endpoints the caller's manifest already grants.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, Result};
use veer_gocompat::go_json_struct;
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::{self, GoSlice, GoValue, RawJson};
use veer_gocompat::strings::to_lower;

use crate::config::go_trim_space;
use crate::model::{LoadedPlugin, PluginAction, PluginResource, PluginService, PluginServiceProvider};
use crate::plugin_compatibility::semver::Version;
use crate::plugin_compatibility::{normalize_plugin_semantic_version, normalize_plugin_version_constraint, plugin_version_satisfies};
use crate::plugin_control::{plugin_control_has_action_access, plugin_control_has_permission, plugin_control_has_resource_access};
use crate::plugin_control_lifecycle::begin_synchronous_plugin_call;
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost};
use crate::plugin_manifest::normalize_plugin_tokens;
use crate::plugin_runtime::{plugin_id_matches, plugin_token_matches, PLUGIN_ID_PATTERN, PLUGIN_STATUS_ACTIVE, PLUGIN_TOKEN_PATTERN};
use crate::plugin_runtime_update::mark_plugin_runtime_error;

#[cfg(test)]
mod tests;

/// Go `pluginServiceEndpointLimit`.
pub const PLUGIN_SERVICE_ENDPOINT_LIMIT: usize = 64;

go_json_struct! {
    /// Go `pluginControlServiceQuery`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginControlServiceQuery ["app.pluginControlServiceQuery"] {
        pub service: String => "service" [omitempty],
        pub version: String => "version" [omitempty],
        pub provider: String => "provider" [omitempty],
    }
}

go_json_struct! {
    /// Go `pluginControlServiceCallRequest`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginControlServiceCallRequest ["app.pluginControlServiceCallRequest"] {
        pub service: String => "service",
        pub version: String => "version" [omitempty],
        pub provider: String => "provider" [omitempty],
        pub action: String => "action",
        pub payload: RawJson => "payload" [omitempty],
    }
}

/// Go `normalizePluginService`.
pub fn normalize_plugin_service(service: &mut PluginService) -> Result<()> {
    service.id = go_trim_space(&to_lower(&service.id)).to_string();
    if !plugin_token_matches(&service.id) {
        return Err(anyhow!("id must match {PLUGIN_TOKEN_PATTERN}"));
    }
    service.version = normalize_plugin_semantic_version(&service.version).map_err(|err| anyhow!("version: {err:#}"))?;
    service.description = go_trim_space(&service.description).to_string();
    if service.description.len() > 1024 || service.description.contains('\0') {
        return Err(anyhow!("description exceeds 1024 bytes or contains NUL"));
    }
    if service.actions.len() > PLUGIN_SERVICE_ENDPOINT_LIMIT || service.resources.len() > PLUGIN_SERVICE_ENDPOINT_LIMIT {
        return Err(anyhow!("service endpoints exceed {PLUGIN_SERVICE_ENDPOINT_LIMIT} actions or resources"));
    }
    // Go assigns the result before checking the error: a failed list is nil.
    service.actions = match normalize_plugin_tokens(&service.actions, "service action") {
        Ok(actions) => actions,
        Err(err) => {
            service.actions = GoSlice::default();
            return Err(err);
        }
    };
    service.resources = match normalize_plugin_tokens(&service.resources, "service resource") {
        Ok(resources) => resources,
        Err(err) => {
            service.resources = GoSlice::default();
            return Err(err);
        }
    };
    if service.actions.is_empty() && service.resources.is_empty() {
        return Err(anyhow!("service must expose at least one action or resource"));
    }
    Ok(())
}

/// Go `pluginActionIndex`.
pub fn plugin_action_index(actions: &[PluginAction], id: &str) -> Option<usize> {
    actions.iter().position(|action| action.id == id)
}

/// Go `pluginResourceIndex`.
pub fn plugin_resource_index(resources: &[PluginResource], id: &str) -> Option<usize> {
    resources.iter().position(|resource| resource.id == id)
}

/// Go `validatePluginServices`: each service normalised, unique, and naming
/// only the plugin's own declared actions and resources.
pub fn validate_plugin_services(plugin: &mut LoadedPlugin) -> Result<()> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for i in 0..plugin.services.len() {
        let mut service = plugin.services[i].clone();
        let result = normalize_plugin_service(&mut service);
        plugin.services[i] = service.clone();
        result.map_err(|err| anyhow!("service {i}: {err:#}"))?;
        if !seen.insert(service.id.clone()) {
            return Err(anyhow!("duplicate service {}", veer_gocompat::fmt::quote(&service.id)));
        }
        for action_id in service.actions.iter() {
            if plugin_action_index(&plugin.actions, action_id).is_none() {
                return Err(anyhow!("service {} references undeclared action {action_id}", service.id));
            }
        }
        for resource_id in service.resources.iter() {
            if plugin_resource_index(&plugin.resources, resource_id).is_none() {
                return Err(anyhow!("service {} references undeclared resource {resource_id}", service.id));
            }
        }
    }
    Ok(())
}

/// Go `pluginServiceIndex`.
pub fn plugin_service_index(services: &[PluginService], id: &str) -> Option<usize> {
    services.iter().position(|service| service.id == id)
}

/// Go `clonePluginServices` (nil when empty).
pub fn clone_plugin_services(services: &[PluginService]) -> GoSlice<PluginService> {
    GoSlice::appended(services.to_vec())
}

go_json_struct! {
    /// Go `pluginServiceActionContract`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginServiceActionContract ["app.pluginServiceActionContract"] {
        pub id: String => "id",
        pub runtime_update: String => "runtime_update",
        pub max_payload_bytes: i64 => "max_payload_bytes",
        pub request_schema_version: i64 => "request_schema_version",
        pub request_schema_digest: String => "request_schema_digest",
        pub response_schema_version: i64 => "response_schema_version",
        pub response_schema_digest: String => "response_schema_digest",
    }
}

go_json_struct! {
    /// Go `pluginServiceResourceContract`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginServiceResourceContract ["app.pluginServiceResourceContract"] {
        pub id: String => "id",
        pub methods: GoSlice<String> => "methods",
        pub control_methods: GoSlice<String> => "control_methods",
        pub runtime_update: String => "runtime_update",
        pub max_records: i64 => "max_records",
        pub max_record_bytes: i64 => "max_record_bytes",
        pub secret_fields: GoSlice<String> => "secret_fields",
        pub schema_version: i64 => "schema_version",
        pub schema_digest: String => "schema_digest",
    }
}

go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct PluginServiceContract ["app.pluginServiceContract"] {
        actions: GoSlice<PluginServiceActionContract> => "actions" [omitempty],
        resources: GoSlice<PluginServiceResourceContract> => "resources" [omitempty],
    }
}

/// Go `pluginServiceContractSignature`: the JSON of what a service's
/// endpoints promise callers.
pub fn plugin_service_contract_signature(plugin: &LoadedPlugin, service: &PluginService) -> String {
    let mut contract = PluginServiceContract::default();
    for id in service.actions.iter() {
        let Some(index) = plugin_action_index(&plugin.actions, id) else { continue };
        let action = &plugin.actions[index];
        contract.actions.push(PluginServiceActionContract {
            id: action.id.clone(),
            runtime_update: action.runtime_update.clone(),
            max_payload_bytes: action.max_payload_bytes,
            request_schema_version: action.request_schema_version,
            request_schema_digest: action.request_schema_digest.clone(),
            response_schema_version: action.response_schema_version,
            response_schema_digest: action.response_schema_digest.clone(),
        });
    }
    for id in service.resources.iter() {
        let Some(index) = plugin_resource_index(&plugin.resources, id) else { continue };
        let resource = &plugin.resources[index];
        contract.resources.push(PluginServiceResourceContract {
            id: resource.id.clone(),
            methods: GoSlice::appended(resource.methods.to_vec()),
            control_methods: GoSlice::appended(resource.control_methods.to_vec()),
            runtime_update: resource.runtime_update.clone(),
            max_records: resource.max_records,
            max_record_bytes: resource.max_record_bytes,
            secret_fields: GoSlice::appended(resource.secret_fields.to_vec()),
            schema_version: resource.schema_version,
            schema_digest: resource.schema_digest.clone(),
        });
    }
    String::from_utf8(json::marshal(&contract).unwrap_or_default()).unwrap_or_default()
}

/// Go `pluginServiceEndpointsContain`: every previous endpoint is still
/// offered.
pub fn plugin_service_endpoints_contain(candidate: &[String], previous: &[String]) -> bool {
    let available: BTreeSet<&str> = candidate.iter().map(String::as_str).collect();
    previous.iter().all(|value| available.contains(value.as_str()))
}

/// Go `validatePluginServiceContractUpgrade`: removing a service needs a
/// plugin major version; a service version may not go back; removing an
/// endpoint needs a service major version; a changed contract needs a new
/// service version.
pub fn validate_plugin_service_contract_upgrade(previous: &LoadedPlugin, candidate: &LoadedPlugin) -> Result<()> {
    let plugin_major_changed = match (Version::strict_new(previous.version()), Version::strict_new(candidate.version())) {
        (Ok(previous), Ok(candidate)) => candidate.major() > previous.major(),
        _ => false,
    };
    let candidate_services: BTreeMap<&str, &PluginService> = candidate.services.iter().map(|service| (service.id.as_str(), service)).collect();
    for old_service in previous.services.iter() {
        let Some(next_service) = candidate_services.get(old_service.id.as_str()) else {
            if !plugin_major_changed {
                return Err(anyhow!("service {} was removed without increasing plugin major version", old_service.id));
            }
            continue;
        };
        let (Ok(old_version), Ok(next_version)) = (Version::strict_new(&old_service.version), Version::strict_new(&next_service.version)) else {
            return Err(anyhow!("service {} has an invalid semantic version during upgrade", old_service.id));
        };
        if next_version.compare(&old_version).is_lt() {
            return Err(anyhow!("service {} version decreased from {} to {}", old_service.id, old_service.version, next_service.version));
        }
        if old_version.major() == next_version.major()
            && (!plugin_service_endpoints_contain(&next_service.actions, &old_service.actions)
                || !plugin_service_endpoints_contain(&next_service.resources, &old_service.resources))
        {
            return Err(anyhow!("service {} removed an endpoint without increasing service major version {}", old_service.id, old_version.major()));
        }
        if plugin_service_contract_signature(previous, old_service) != plugin_service_contract_signature(candidate, next_service)
            && next_version.compare(&old_version).is_eq()
        {
            return Err(anyhow!("service {} contract changed without increasing service version {}", old_service.id, old_service.version));
        }
    }
    Ok(())
}

/// Go `pluginServiceProviderObject`: a provider as a JSON object (numbers
/// as float64).
pub fn plugin_service_provider_object(provider: &PluginServiceProvider) -> Result<GoValue> {
    let raw = json::marshal(provider)?;
    let value: GoValue = json::from_slice(&raw)?;
    Ok(value)
}

/// Go `pluginControlHasAnyResourceAccess`.
pub fn plugin_control_has_any_resource_access(plugin: &LoadedPlugin, target_plugin_id: &str, resource_id: &str) -> bool {
    ["get", "list", "create", "update", "delete"].iter().any(|method| plugin_control_has_resource_access(plugin, target_plugin_id, resource_id, method))
}

fn argument_missing(call: &FunctionCall) -> bool {
    call.arguments.is_empty() || call.arguments[0].is_undefined() || call.arguments[0].is_null()
}

impl PluginControlHost {
    /// Go `pluginRegisterService`: `plugin.service(spec)`.
    pub fn plugin_register_service(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_registration_permission("plugin.register", "plugin.service")?;
        if argument_missing(call) {
            throwf!("plugin.service: spec is required");
        }
        let mut service = PluginService::default();
        self.export_json_value(&call.arguments[0], &mut service, "plugin.service")?;
        if let Err(err) = normalize_plugin_service(&mut service) {
            throwf!("plugin.service: {err:#}");
        }
        let count = {
            let st = self.state.lock();
            if plugin_service_index(&st.surface.services, &service.id).is_some() {
                throwf!("plugin.service: duplicate service {}", veer_gocompat::fmt::quote(&service.id));
            }
            st.surface.services.len() as i64
        };
        self.require_plugin_registration_capacity("services", count + 1, self.plugin_resource_limits().services_per_plugin)?;
        self.state.lock().surface.services.push(service);
        Ok(Value::Undefined)
    }

    /// Go `pluginServiceList`: `plugins.services.list(query?)`.
    pub fn plugin_service_list(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_any_permission("plugins.services.list", &["plugin.action", "plugin.resource"])?;
        let query = self.plugin_service_query(call, false, "plugins.services.list")?;
        let providers = self.plugin_service_providers(&query, "")?;
        let mut values = Vec::with_capacity(providers.len());
        for provider in &providers {
            match plugin_service_provider_object(provider) {
                Ok(value) => values.push(value),
                Err(err) => throwf!("plugins.services.list: encode provider {}: {err:#}", provider.plugin_id),
            }
        }
        Ok(hv::to_value(GoValue::Array(values)))
    }

    /// Go `pluginServiceResolve`: `plugins.services.resolve(query)`.
    pub fn plugin_service_resolve(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_any_permission("plugins.services.resolve", &["plugin.action", "plugin.resource"])?;
        let query = self.plugin_service_query(call, true, "plugins.services.resolve")?;
        let provider = self.resolve_plugin_service_provider(&query, "", "plugins.services.resolve")?;
        match plugin_service_provider_object(&provider) {
            Ok(value) => Ok(hv::to_value(value)),
            Err(err) => throwf!("plugins.services.resolve: encode provider {}: {err:#}", provider.plugin_id),
        }
    }

    /// Go `pluginServiceCall`: `plugins.services.call(request)`.
    pub fn plugin_service_call(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("plugin.action")?;
        if argument_missing(call) {
            throwf!("plugins.services.call: request is required");
        }
        let mut request = PluginControlServiceCallRequest::default();
        self.export_json_value(&call.arguments[0], &mut request, "plugins.services.call")?;
        let query = self.normalize_plugin_service_query(
            PluginControlServiceQuery { service: request.service.clone(), version: request.version.clone(), provider: request.provider.clone() },
            true,
            "plugins.services.call",
        )?;
        let action_id = match crate::plugin_control_runtime::pending::plugin_path_token(&request.action) {
            Ok(id) => id,
            Err(err) => throwf!("plugins.services.call: action: {err:#}"),
        };
        let provider = self.resolve_plugin_service_provider(&query, &action_id, "plugins.services.call")?;
        let (plugin, action) = self.required_target_plugin_action(&provider.plugin_id, &action_id)?;
        let mut payload = request.payload.as_bytes().to_vec();
        if payload.is_empty() || payload == b"null" {
            payload = b"{}".to_vec();
        }
        let mut response = match invoke_plugin_action(self, &plugin, &action, &payload, "plugins.services.call")? {
            GoValue::Object(response) => response,
            _ => BTreeMap::new(),
        };
        response.insert("service".to_string(), GoValue::String(provider.service.id.clone()));
        response.insert("service_version".to_string(), GoValue::String(provider.service.version.clone()));
        Ok(hv::to_value(GoValue::Object(response)))
    }

    /// Go `pluginServiceQuery`.
    fn plugin_service_query(&self, call: &FunctionCall, required: bool, api: &str) -> HostResult<PluginControlServiceQuery> {
        let mut query = PluginControlServiceQuery::default();
        if !argument_missing(call) {
            self.export_json_value(&call.arguments[0], &mut query, api)?;
        } else if required {
            throwf!("{api}: query is required");
        }
        self.normalize_plugin_service_query(query, required, api)
    }

    /// Go `normalizePluginServiceQuery`.
    pub fn normalize_plugin_service_query(&self, mut query: PluginControlServiceQuery, required: bool, api: &str) -> HostResult<PluginControlServiceQuery> {
        query.service = go_trim_space(&to_lower(&query.service)).to_string();
        if query.service.is_empty() {
            if required {
                throwf!("{api}: service is required");
            }
        } else if !plugin_token_matches(&query.service) {
            throwf!("{api}: service must match {PLUGIN_TOKEN_PATTERN}");
        }
        query.version = match normalize_plugin_version_constraint(&query.version) {
            Ok(constraint) => constraint,
            Err(err) => throwf!("{api}: version: {err:#}"),
        };
        query.provider = go_trim_space(&to_lower(&query.provider)).to_string();
        if !query.provider.is_empty() && !plugin_id_matches(&query.provider) {
            throwf!("{api}: provider must match {PLUGIN_ID_PATTERN}");
        }
        Ok(query)
    }

    /// Go `resolvePluginServiceProvider`: exactly one authorized provider.
    pub fn resolve_plugin_service_provider(&self, query: &PluginControlServiceQuery, required_action: &str, api: &str) -> HostResult<PluginServiceProvider> {
        let mut providers = self.plugin_service_providers(query, required_action)?;
        if providers.is_empty() {
            throwf!("{api}: no authorized provider satisfies service {} {}", query.service, query.version);
        }
        if providers.len() > 1 {
            let mut ids: Vec<&str> = providers.iter().map(|provider| provider.plugin_id.as_str()).collect();
            ids.sort();
            throwf!("{api}: service {} is ambiguous across providers {}; select provider explicitly", query.service, ids.join(", "));
        }
        Ok(providers.remove(0))
    }

    /// Go `pluginServiceProviders`: the matching services of other active,
    /// enabled plugins with the endpoints the caller may use, newest
    /// service version first.
    pub fn plugin_service_providers(&self, query: &PluginControlServiceQuery, required_action: &str) -> HostResult<Vec<PluginServiceProvider>> {
        let own_id = self.plugin().id().to_string();
        let mut providers: Vec<PluginServiceProvider> = Vec::new();
        for plugin in self.plugin_service_catalog() {
            if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE || plugin.id() == own_id || !self.plugin_service_target_enabled(plugin.id())? {
                continue;
            }
            if !query.provider.is_empty() && plugin.id() != query.provider {
                continue;
            }
            for service in plugin.services.iter() {
                if !query.service.is_empty() && service.id != query.service {
                    continue;
                }
                if !plugin_version_satisfies(&service.version, &query.version) {
                    continue;
                }
                if let Some(provider) = self.authorized_plugin_service_provider(&plugin, service, required_action) {
                    providers.push(provider);
                }
            }
        }
        providers.sort_by(|a, b| {
            if a.service.id != b.service.id {
                return a.service.id.cmp(&b.service.id);
            }
            if let (Ok(left), Ok(right)) = (Version::strict_new(&a.service.version), Version::strict_new(&b.service.version)) {
                if left.compare(&right).is_ne() {
                    return right.compare(&left);
                }
            }
            a.plugin_id.cmp(&b.plugin_id)
        });
        Ok(providers)
    }

    /// Go `authorizedPluginServiceProvider`.
    fn authorized_plugin_service_provider(&self, plugin: &LoadedPlugin, service: &PluginService, required_action: &str) -> Option<PluginServiceProvider> {
        let caller = self.plugin();
        let mut filtered = service.clone();
        filtered.actions = GoSlice::default();
        filtered.resources = GoSlice::default();
        let mut actions: Vec<PluginAction> = Vec::with_capacity(service.actions.len());
        let mut resources: Vec<PluginResource> = Vec::with_capacity(service.resources.len());
        if plugin_control_has_permission(&caller, "plugin.action") {
            for action_id in service.actions.iter() {
                if !required_action.is_empty() && action_id != required_action {
                    continue;
                }
                if !plugin_control_has_action_access(&caller, plugin.id(), action_id) {
                    continue;
                }
                if let Some(index) = plugin_action_index(&plugin.actions, action_id) {
                    filtered.actions.push(action_id.clone());
                    actions.push(plugin.actions[index].clone());
                }
            }
        }
        if required_action.is_empty() && plugin_control_has_permission(&caller, "plugin.resource") {
            for resource_id in service.resources.iter() {
                if !plugin_control_has_any_resource_access(&caller, plugin.id(), resource_id) {
                    continue;
                }
                if let Some(index) = plugin_resource_index(&plugin.resources, resource_id) {
                    filtered.resources.push(resource_id.clone());
                    resources.push(plugin.resources[index].clone());
                }
            }
        }
        if filtered.actions.is_empty() && filtered.resources.is_empty() {
            return None;
        }
        Some(PluginServiceProvider {
            plugin_id: plugin.id().to_string(),
            plugin_name: plugin.plugin_manifest__name.clone(),
            plugin_version: plugin.plugin_manifest__version.clone(),
            stability: plugin.plugin_manifest__stability.clone(),
            service: filtered,
            actions: actions.into(),
            resources: resources.into(),
        })
    }

    /// Go `pluginServiceCatalog`: the runtime's registered plugins, or the
    /// catalog with control registration when the runtime has none.
    pub fn plugin_service_catalog(&self) -> Vec<LoadedPlugin> {
        let runtime = self.runtime();
        let mut plugins: Vec<LoadedPlugin> = match &runtime {
            Some(rt) => rt.mu.lock().plugins.as_ref().map(|plugins| plugins.values().cloned().collect()).unwrap_or_default(),
            None => Vec::new(),
        };
        if plugins.is_empty() {
            let pm = crate::plugin_control_runtime::plugin_control_process_manager(runtime.as_deref());
            let catalog_cfg = crate::plugin_hot_reload::plugin_catalog_config_for_process(pm.as_deref(), self.cfg().as_deref());
            let catalog = crate::plugin_control_runtime::pending::load_plugin_catalog_with_control_registration_and_state(catalog_cfg.as_ref(), self.db().as_ref());
            plugins.extend(catalog.plugins.into_iter());
        }
        plugins.sort_by(|a, b| a.id().cmp(b.id()));
        plugins
    }

    /// Go `pluginServiceTargetEnabled`.
    pub fn plugin_service_target_enabled(&self, plugin_id: &str) -> HostResult<bool> {
        let Some(db) = self.db() else { return Ok(true) };
        match veer_store::plugin_state_or_nil(&db, plugin_id) {
            Err(err) => throwf!("plugin {plugin_id} state lookup failed: {err:#}"),
            Ok(state) => Ok(state.is_none_or(|state| state.enabled)),
        }
    }

    /// Go `requireAnyPermission`.
    pub fn require_any_permission(&self, api: &str, permissions: &[&str]) -> HostResult<()> {
        {
            let st = self.state.lock();
            if st.migration_phase {
                throwf!("{api} is unavailable during plugin resource migration");
            }
            if st.upgrade_phase {
                throwf!("{api} is unavailable during plugin upgrade snapshot/restore");
            }
            if st.registration_phase {
                throwf!("{api} is unavailable during plugin registration");
            }
        }
        let plugin = self.plugin();
        if permissions.iter().any(|permission| plugin_control_has_permission(&plugin, permission)) {
            return Ok(());
        }
        throwf!("{api} requires one of permissions {}", permissions.join(", "));
    }
}

/// Go `invokePluginAction`: another plugin's action run for this one
/// (access checked, payload validated, the call graph kept acyclic); the
/// response object.
pub fn invoke_plugin_action(host: &PluginControlHost, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8], api: &str) -> HostResult<GoValue> {
    if plugin.id() == host.plugin().id() {
        throwf!("{api}: self action calls are not supported");
    }
    host.require_plugin_action_access(plugin.id(), &action.id, api)?;
    if let Err(err) = crate::plugin_control_runtime::pending::validate_plugin_action_request(action, payload) {
        throwf!("{api}: invalid action payload: {err:#}");
    }
    let _release = begin_synchronous_plugin_call(host, plugin.id(), &format!("action {}", action.id))?;
    let mut result = GoValue::Nil;
    let outcome = if action.runtime_update == "runtime_query" {
        match host.runtime() {
            Some(rt) => rt.query_action(plugin, action, payload).map(|value| result = value),
            None => throwf!("{}", crate::plugin_control_runtime::GO_NIL_DEREFERENCE),
        }
    } else {
        host.apply_target_plugin_action_runtime_update(plugin, action, payload)
    };
    if let Err(err) = outcome {
        if action.runtime_update != "runtime_query" {
            if let Some(db) = host.db() {
                let _ = mark_plugin_runtime_error(&db, plugin.id(), "action", &action.id, &err);
            }
        }
        throwf!("{api}: apply {}/{}: {err:#}", plugin.id(), action.id);
    }
    let mut response: BTreeMap<String, GoValue> = BTreeMap::new();
    response.insert("status".to_string(), GoValue::String("completed".to_string()));
    response.insert("plugin".to_string(), GoValue::String(plugin.id().to_string()));
    response.insert("action".to_string(), GoValue::String(action.id.clone()));
    response.insert("runtime_update".to_string(), GoValue::String(action.runtime_update.clone()));
    if !matches!(result, GoValue::Nil) {
        response.insert("result".to_string(), result);
    }
    Ok(GoValue::Object(response))
}
