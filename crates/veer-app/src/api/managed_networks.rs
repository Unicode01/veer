//! Port of internal/app/api_managed_networks.go: the managed network model
//! helpers (normalization, bridge and IPv6 modes, the create/update/toggle
//! checks), the list with its derived preview, repair hints and runtime
//! status, the write routes, `persist-bridge`, `reload-runtime`, `repair`
//! and `runtime-status`, and the runtime reload every write queues.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoSlice;
use veer_gocompat::log;
use veer_gocompat::strings::{equal_fold, to_lower};
use veer_gocompat::time::{GoDuration, GoTime};
use veer_store::{is_no_rows, Db};

use super::support::{
    query_id, require_db, write_deleted, write_enabled_state, write_error, write_internal_error, write_invalid_request_body, write_validation_issue_response,
    Pm,
};
use super::write_json;
use crate::api_request::{decode_json_request_body, API_JSON_BODY_MAX_BYTES};
use crate::api_validation::{has_validation_message, single_validation_issue, text_length_refusal, MAX_LABEL_CHARS, MAX_REMARK_CHARS};
use crate::config::go_trim_space;
use crate::db::{
    db_add_managed_network, db_delete_managed_network, db_get_enabled_egress_nats, db_get_enabled_ipv6_assignments, db_get_managed_network,
    db_get_managed_network_reservation_counts, db_get_managed_networks, db_set_managed_network_enabled, db_update_managed_network, SqlRuleStore,
};
use crate::egress_nat::{normalize_egress_nat_items_with_snapshot, EgressNATInterfaceSnapshot};
use crate::gohttp::{Request, ResponseWriter};
use crate::gosync::{Mutex, MutexGuard, RwLock};
use crate::host_network::{build_host_network_interface_map, load_current_host_network_interfaces, load_interface_infos, HostNetworkInterface, InterfaceInfo};
use crate::ipv6_assignment_runtime::{sort_and_dedupe_strings, Ipv6AssignmentRuntimeStats};
use crate::managed_network_runtime::{build_managed_network_interface_inventory, compile_managed_network_runtime_with_inventory, resolve_managed_network_ipv6_parent_for_current_host};
use crate::managed_network_support::{
    build_managed_network_repair_interface_parent_map, build_managed_network_repair_issue_map, persist_managed_network_bridge_with_hook,
    repair_managed_network_host_state_with_hook, ManagedNetworkPersistBridgeIssue, ManagedNetworkRepairResult,
};
use crate::model::{ManagedNetwork, ManagedNetworkRepairResponse, ManagedNetworkRuntimeReloadResponse, ManagedNetworkRuntimeReloadStatus, ManagedNetworkStatus, RuleValidationIssue};
use crate::plugin_control_net::LINUX_INTERFACE_NAME_MAX_BYTES;
use crate::procmgr::ProcessManager;

pub const MANAGED_NETWORK_BRIDGE_MODE_CREATE: &str = veer_managednet::BRIDGE_MODE_CREATE;
pub const MANAGED_NETWORK_BRIDGE_MODE_EXISTING: &str = veer_managednet::BRIDGE_MODE_EXISTING;
pub const MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128: &str = veer_managednet::IPV6_ASSIGNMENT_MODE_SINGLE_128;
pub const MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64: &str = veer_managednet::IPV6_ASSIGNMENT_MODE_PREFIX_64;

/// A replacement for the interface inventory of the list's preview (Go
/// `loadInterfaceInfosForManagedNetworkPreviewTests`).
pub type ManagedNetworkPreviewInterfaceInfosLoader = Arc<dyn Fn() -> Result<Vec<InterfaceInfo>> + Send + Sync>;
/// A replacement for the host interfaces the bridge checks and the IPv6
/// parent resolution read (Go `loadHostNetworkInterfacesForManagedNetworkTests`).
pub type ManagedNetworkHostInterfacesLoader = Arc<dyn Fn() -> Result<Vec<HostNetworkInterface>> + Send + Sync>;

/// Go `loadInterfaceInfosForManagedNetworkPreviewTests`; process-wide like
/// the Go variable.
pub static LOAD_INTERFACE_INFOS_FOR_MANAGED_NETWORK_PREVIEW_TESTS: RwLock<Option<ManagedNetworkPreviewInterfaceInfosLoader>> = RwLock::new(None);
/// Go `loadHostNetworkInterfacesForManagedNetworkTests`.
pub static LOAD_HOST_NETWORK_INTERFACES_FOR_MANAGED_NETWORK_TESTS: RwLock<Option<ManagedNetworkHostInterfacesLoader>> = RwLock::new(None);
static MANAGED_NETWORK_API_TEST_HOOK_LOCK: Mutex<()> = Mutex::new(());

/// Serializes the tests that set this file's hooks.
pub fn managed_network_api_test_hook_guard() -> MutexGuard<'static, ()> {
    MANAGED_NETWORK_API_TEST_HOOK_LOCK.lock()
}

/// Go `normalizeManagedNetwork`: trimmed fields, canonical modes; an
/// existing bridge keeps no create-only settings.
pub fn normalize_managed_network(mut item: ManagedNetwork) -> ManagedNetwork {
    for field in [
        &mut item.name,
        &mut item.bridge,
        &mut item.uplink_interface,
        &mut item.i_pv4_cidr,
        &mut item.i_pv4_gateway,
        &mut item.i_pv4_pool_start,
        &mut item.i_pv4_pool_end,
        &mut item.i_pv4_dns_servers,
        &mut item.i_pv6_parent_interface,
        &mut item.i_pv6_parent_prefix,
        &mut item.remark,
    ] {
        *field = go_trim_space(field).to_string();
    }
    item.bridge_mode = normalize_managed_network_bridge_mode(&item.bridge_mode);
    item.i_pv6_assignment_mode = normalize_managed_network_ipv6_assignment_mode(&item.i_pv6_assignment_mode);
    if item.bridge_mode == MANAGED_NETWORK_BRIDGE_MODE_EXISTING {
        item.bridge_mtu = 0;
        item.bridge_vlan_aware = false;
    }
    item
}

/// Go `normalizeManagedNetworkBridgeMode`.
pub fn normalize_managed_network_bridge_mode(value: &str) -> String {
    let lowered = to_lower(go_trim_space(value));
    match lowered.as_str() {
        "" | MANAGED_NETWORK_BRIDGE_MODE_CREATE => MANAGED_NETWORK_BRIDGE_MODE_CREATE.to_string(),
        MANAGED_NETWORK_BRIDGE_MODE_EXISTING => MANAGED_NETWORK_BRIDGE_MODE_EXISTING.to_string(),
        _ => lowered,
    }
}

/// Go `normalizeManagedNetworkIPv6AssignmentMode`.
pub fn normalize_managed_network_ipv6_assignment_mode(value: &str) -> String {
    let lowered = to_lower(go_trim_space(value));
    match lowered.as_str() {
        "" | "single" | "single_ip" | "single_128" | "ip_128" => MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128.to_string(),
        "prefix" | "prefix64" | "prefix_64" => MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64.to_string(),
        _ => lowered,
    }
}

/// Go `isValidManagedNetworkBridgeMode`.
pub fn is_valid_managed_network_bridge_mode(value: &str) -> bool {
    value == MANAGED_NETWORK_BRIDGE_MODE_CREATE || value == MANAGED_NETWORK_BRIDGE_MODE_EXISTING
}

/// Go `isValidManagedNetworkIPv6AssignmentMode`.
pub fn is_valid_managed_network_ipv6_assignment_mode(value: &str) -> bool {
    value == MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_SINGLE128 || value == MANAGED_NETWORK_IPV6_ASSIGNMENT_MODE_PREFIX64
}

/// Go `validateManagedNetworkBridgeConfig`.
pub fn validate_managed_network_bridge_config(item: &ManagedNetwork, scope: &str) -> Vec<RuleValidationIssue> {
    let item = normalize_managed_network(item.clone());
    if item.bridge_mode != MANAGED_NETWORK_BRIDGE_MODE_CREATE {
        return Vec::new();
    }
    if item.bridge_mtu < 0 || item.bridge_mtu > 65535 {
        return single_validation_issue(scope, item.id, "bridge_mtu", "bridge_mtu must be between 0 and 65535");
    }
    Vec::new()
}

/// Go `loadManagedNetworkHostInterfaces` (blocks: netlink).
pub fn load_managed_network_host_interfaces() -> Result<Vec<HostNetworkInterface>> {
    let hook = LOAD_HOST_NETWORK_INTERFACES_FOR_MANAGED_NETWORK_TESTS.read().clone();
    match hook {
        Some(load) => load(),
        None => load_current_host_network_interfaces(),
    }
}

/// Go `loadManagedNetworkPreviewInterfaceInfos` (blocks: netlink).
pub fn load_managed_network_preview_interface_infos() -> Result<Vec<InterfaceInfo>> {
    let hook = LOAD_INTERFACE_INFOS_FOR_MANAGED_NETWORK_PREVIEW_TESTS.read().clone();
    match hook {
        Some(load) => load(),
        None => load_interface_infos(),
    }
}

/// Go `validateManagedNetworkBridgeHostState`: a bridge to create must not
/// be taken by another kind of link, an existing one must exist. An
/// unreadable inventory lets a create through and fails an existing one.
pub fn validate_managed_network_bridge_host_state(item: &ManagedNetwork) -> Result<Vec<RuleValidationIssue>> {
    let item = normalize_managed_network(item.clone());
    if item.bridge.is_empty() {
        return Ok(Vec::new());
    }
    if item.bridge_mode == MANAGED_NETWORK_BRIDGE_MODE_CREATE {
        let Ok(host_ifaces) = load_managed_network_host_interfaces() else { return Ok(Vec::new()) };
        if let Some(iface) = build_host_network_interface_map(&host_ifaces).get(&item.bridge) {
            if !equal_fold(go_trim_space(&iface.kind), "bridge") {
                return Ok(single_validation_issue("request", item.id, "bridge", "bridge name is already used by a non-bridge interface"));
            }
        }
        return Ok(Vec::new());
    }
    if item.bridge_mode != MANAGED_NETWORK_BRIDGE_MODE_EXISTING {
        return Ok(Vec::new());
    }
    let host_ifaces = load_managed_network_host_interfaces()?;
    if !build_host_network_interface_map(&host_ifaces).contains_key(&item.bridge) {
        return Ok(single_validation_issue("request", item.id, "bridge", "bridge interface does not exist on this host"));
    }
    Ok(Vec::new())
}

/// The kernel's rule for the name of a link (dev_valid_name).
fn is_valid_interface_name(name: &str) -> bool {
    let odd = |c: char| c.is_whitespace() || c.is_control() || matches!(c, '/' | ':');
    (1..=LINUX_INTERFACE_NAME_MAX_BYTES).contains(&name.len()) && !matches!(name, "." | "..") && !name.contains(odd)
}

/// The checks create and update share after their ID checks.
fn validate_managed_network_fields(item: &ManagedNetwork, scope: &str, id: i64) -> Result<Vec<RuleValidationIssue>> {
    if item.name.is_empty() {
        return Ok(single_validation_issue(scope, id, "name", "is required"));
    }
    for (field, value, max) in [("name", &item.name, MAX_LABEL_CHARS), ("remark", &item.remark, MAX_REMARK_CHARS)] {
        if let Some(message) = text_length_refusal(value, max) {
            return Ok(single_validation_issue(scope, id, field, &message));
        }
    }
    if item.bridge.is_empty() {
        return Ok(single_validation_issue(scope, id, "bridge", "is required"));
    }
    if !is_valid_managed_network_bridge_mode(&item.bridge_mode) {
        return Ok(single_validation_issue(scope, id, "bridge_mode", "must be one of create, existing"));
    }
    if item.bridge_mode == MANAGED_NETWORK_BRIDGE_MODE_CREATE && !is_valid_interface_name(&item.bridge) {
        let message = "must be an interface name of at most 15 characters without spaces, slashes or colons";
        return Ok(single_validation_issue(scope, id, "bridge", message));
    }
    if !is_valid_managed_network_ipv6_assignment_mode(&item.i_pv6_assignment_mode) {
        return Ok(single_validation_issue(scope, id, "ipv6_assignment_mode", "must be one of single_128, prefix_64"));
    }
    let issues = validate_managed_network_bridge_config(item, scope);
    if !issues.is_empty() {
        return Ok(issues);
    }
    let mut issues = validate_managed_network_bridge_host_state(item)?;
    if let Some(first) = issues.first_mut() {
        first.scope = scope.to_string();
        if scope == "update" {
            first.id = id;
        }
    }
    Ok(issues)
}

/// Go `prepareManagedNetworkCreate`: created enabled.
pub fn prepare_managed_network_create(item: ManagedNetwork) -> Result<(ManagedNetwork, Vec<RuleValidationIssue>)> {
    let mut item = normalize_managed_network(item);
    if item.id != 0 {
        return Ok((ManagedNetwork::default(), single_validation_issue("create", 0, "id", "must be omitted when creating a managed network")));
    }
    let issues = validate_managed_network_fields(&item, "create", 0)?;
    if !issues.is_empty() {
        return Ok((ManagedNetwork::default(), issues));
    }
    item.enabled = true;
    Ok((item, Vec::new()))
}

/// Go `prepareManagedNetworkUpdate`: keeps the stored enabled state.
pub fn prepare_managed_network_update(db: &dyn SqlRuleStore, item: ManagedNetwork) -> Result<(ManagedNetwork, Vec<RuleValidationIssue>)> {
    let mut item = normalize_managed_network(item);
    if item.id <= 0 {
        return Ok((ManagedNetwork::default(), single_validation_issue("update", item.id, "id", "is required")));
    }
    let existing = match db_get_managed_network(db, item.id) {
        Ok(existing) => existing,
        Err(err) if is_no_rows(&err) => return Ok((ManagedNetwork::default(), single_validation_issue("update", item.id, "id", "managed network not found"))),
        Err(err) => return Err(err),
    };
    let issues = validate_managed_network_fields(&item, "update", item.id)?;
    if !issues.is_empty() {
        return Ok((ManagedNetwork::default(), issues));
    }
    item.enabled = existing.enabled;
    Ok((item, Vec::new()))
}

/// Go `prepareManagedNetworkToggle`: the stored network with its enabled
/// state flipped.
pub fn prepare_managed_network_toggle(db: &dyn SqlRuleStore, id: i64) -> Result<(ManagedNetwork, Vec<RuleValidationIssue>)> {
    match db_get_managed_network(db, id) {
        Ok(mut item) => {
            item.enabled = !item.enabled;
            Ok((item, Vec::new()))
        }
        Err(err) if is_no_rows(&err) => Ok((ManagedNetwork::default(), single_validation_issue("toggle", id, "id", "managed network not found"))),
        Err(err) => Err(err),
    }
}

/// Go `ManagedNetworkStatus{ManagedNetwork: item}`.
pub fn managed_network_status_of(item: &ManagedNetwork) -> ManagedNetworkStatus {
    ManagedNetworkStatus {
        managed_network_id: item.id,
        managed_network__name: item.name.clone(),
        managed_network__bridge_mode: item.bridge_mode.clone(),
        managed_network__bridge: item.bridge.clone(),
        managed_network__bridge_mtu: item.bridge_mtu,
        managed_network__bridge_vlan_aware: item.bridge_vlan_aware,
        managed_network__uplink_interface: item.uplink_interface.clone(),
        managed_network_i_pv4_enabled: item.i_pv4_enabled,
        managed_network_i_pv4_cidr: item.i_pv4_cidr.clone(),
        managed_network_i_pv4_gateway: item.i_pv4_gateway.clone(),
        managed_network_i_pv4_pool_start: item.i_pv4_pool_start.clone(),
        managed_network_i_pv4_pool_end: item.i_pv4_pool_end.clone(),
        managed_network_i_pv4_dns_servers: item.i_pv4_dns_servers.clone(),
        managed_network_i_pv6_enabled: item.i_pv6_enabled,
        managed_network_i_pv6_parent_interface: item.i_pv6_parent_interface.clone(),
        managed_network_i_pv6_parent_prefix: item.i_pv6_parent_prefix.clone(),
        managed_network_i_pv6_assignment_mode: item.i_pv6_assignment_mode.clone(),
        managed_network__auto_egress_nat: item.auto_egress_nat,
        managed_network__remark: item.remark.clone(),
        managed_network__enabled: item.enabled,
        ..Default::default()
    }
}

/// Go `buildManagedNetworkStatuses` (blocks: store, netlink, /etc/pve):
/// each network with its derived children, generated IPv6 assignments and
/// egress NAT, reservation count, preview warnings, repair hints and the
/// runtime's IPv4/IPv6 status.
pub fn build_managed_network_statuses(db: &dyn SqlRuleStore, items: &[ManagedNetwork], pm: Option<&ProcessManager>) -> Result<Vec<ManagedNetworkStatus>> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let infos = match load_managed_network_preview_interface_infos() {
        Ok(infos) => infos,
        Err(err) => {
            let warning = format!("interface inventory unavailable: {err:#}");
            return Ok(items
                .iter()
                .map(|item| {
                    let mut status = managed_network_status_of(item);
                    if item.enabled {
                        status.preview_warnings = vec![warning.clone()].into();
                    }
                    status
                })
                .collect());
        }
    };
    let explicit_ipv6 = db_get_enabled_ipv6_assignments(db)?;
    let reservation_counts = db_get_managed_network_reservation_counts(db)?;
    let explicit_egress_nats = db_get_enabled_egress_nats(db)?;

    let inventory = build_managed_network_interface_inventory(&infos, false);
    let normalized_egress_nats = normalize_egress_nat_items_with_snapshot(explicit_egress_nats, &EgressNATInterfaceSnapshot { infos: infos.clone(), ..Default::default() });
    let compiled = compile_managed_network_runtime_with_inventory(items, &explicit_ipv6, &normalized_egress_nats, inventory);
    let repair_issues = build_managed_network_repair_issue_map(items, &build_managed_network_repair_interface_parent_map(&infos));
    let mut host_iface_by_name = BTreeMap::new();
    if has_managed_network_ipv6(items) {
        if let Ok(host_ifaces) = load_managed_network_host_interfaces() {
            host_iface_by_name = build_host_network_interface_map(&host_ifaces);
        }
    }
    let ipv6_runtime_stats = match pm {
        Some(pm) if !compiled.ipv6_assignments.is_empty() => pm.snapshot_ipv6_assignment_runtime_stats(),
        _ => BTreeMap::new(),
    };
    let ipv4_runtime_statuses = pm.map(|pm| pm.snapshot_managed_network_runtime_status()).unwrap_or_default();
    let mut statuses = Vec::with_capacity(items.len());
    for item in items {
        let preview = compiled.previews.get(&item.id).cloned().unwrap_or_default();
        let issues = repair_issues.get(&item.id).cloned().unwrap_or_default();
        let mut status = managed_network_status_of(item);
        status.child_interface_count = preview.child_interfaces.len() as i64;
        status.child_interfaces = GoSlice::appended(preview.child_interfaces.clone());
        status.generated_i_pv6_assignment_count = preview.generated_ipv6_assignment_count;
        status.generated_egress_nat = preview.generated_egress_nat;
        status.reservation_count = reservation_counts.get(&item.id).copied().unwrap_or(0);
        status.preview_warnings = GoSlice::appended(preview.warnings.clone());
        status.repair_recommended = !issues.is_empty();
        status.repair_issues = GoSlice::appended(issues);
        if let Some(runtime) = ipv4_runtime_statuses.get(&item.id) {
            status.i_pv4_runtime_status = runtime.runtime_status.clone();
            status.i_pv4_runtime_detail = runtime.runtime_detail.clone();
            status.i_pv4_dhc_pv4_reply_count = runtime.dhcpv4_reply_count;
        }
        if item.enabled && item.i_pv6_enabled {
            let (current_prefix, current_prefix_warnings) = resolve_managed_network_ipv6_parent_for_current_host(item, &host_iface_by_name);
            if !current_prefix.is_empty() {
                status.managed_network_i_pv6_parent_prefix = current_prefix;
            }
            if !current_prefix_warnings.is_empty() {
                let mut warnings = status.preview_warnings.as_slice().to_vec();
                warnings.extend(current_prefix_warnings);
                status.preview_warnings = GoSlice::appended(sort_and_dedupe_strings(&warnings));
            }
        }
        if !preview.generated_ipv6_assignment_ids.is_empty() {
            let (runtime_status, runtime_detail, ra_count, dhcp_count) = aggregate_managed_network_ipv6_runtime_status(&preview.generated_ipv6_assignment_ids, &ipv6_runtime_stats);
            status.i_pv6_runtime_status = runtime_status;
            status.i_pv6_runtime_detail = runtime_detail;
            status.i_pv6_ra_advertisement_count = ra_count;
            status.i_pv6_dhc_pv6_reply_count = dhcp_count;
        }
        statuses.push(status);
    }
    Ok(statuses)
}

/// Go `hasManagedNetworkIPv6`.
pub fn has_managed_network_ipv6(items: &[ManagedNetwork]) -> bool {
    items.iter().any(|item| {
        let item = normalize_managed_network(item.clone());
        item.enabled && item.i_pv6_enabled
    })
}

/// Go `aggregateManagedNetworkIPv6RuntimeStatus`: the worst status of the
/// generated assignments (a missing one is still draining), their
/// details in assignment order and the summed counters.
pub fn aggregate_managed_network_ipv6_runtime_status(ids: &[i64], stats: &BTreeMap<i64, Ipv6AssignmentRuntimeStats>) -> (String, String, u64, u64) {
    if ids.is_empty() {
        return (String::new(), String::new(), 0, 0);
    }
    let mut status = "running";
    let mut details: Vec<String> = Vec::new();
    let (mut ra_count, mut dhcp_count) = (0u64, 0u64);
    for &id in ids {
        let Some(stat) = stats.get(&id) else {
            if status != "error" {
                status = "draining";
            }
            details.push(format!("assignment #{id}: waiting for runtime apply"));
            continue;
        };
        ra_count = ra_count.wrapping_add(stat.ra_advertisement_count);
        dhcp_count = dhcp_count.wrapping_add(stat.dhcpv6_reply_count);
        match go_trim_space(&stat.runtime_status) {
            "error" => status = "error",
            "draining" | "" => {
                if status != "error" {
                    status = "draining";
                }
            }
            _ => {}
        }
        let detail = go_trim_space(&stat.runtime_detail);
        if !detail.is_empty() {
            details.push(format!("assignment #{id}: {detail}"));
        }
    }
    (status.to_string(), details.join("; "), ra_count, dhcp_count)
}

/// Go `handleListManagedNetworks`.
pub fn handle_list_managed_networks(w: &mut ResponseWriter, _r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let Some(db) = require_db(w, db) else { return };
    let items = match db_get_managed_networks(db) {
        Ok(items) => items,
        Err(err) => return write_internal_error(w, &err),
    };
    let mut statuses = match build_managed_network_statuses(db, &items, pm.map(|pm| &**pm)) {
        Ok(statuses) => statuses,
        Err(err) => return write_internal_error(w, &err),
    };
    statuses.sort_by_key(|status| status.managed_network_id);
    write_json(w, 200, &statuses);
}

/// Go `maybeRedistributeManagedNetworkWorkers`: a runtime reload after an
/// API change, for a manager with its database and configuration.
pub fn maybe_redistribute_managed_network_workers(pm: Option<&ProcessManager>) {
    let Some(pm) = pm else { return };
    if pm.db.is_none() || pm.cfg.is_none() {
        return;
    }
    let resp = queue_managed_network_runtime_reload(Some(pm));
    if !go_trim_space(&resp.error).is_empty() {
        log::printf!(
            "managed network runtime reload after api change finished with status={}: {}",
            go_trim_space(&resp.status),
            go_trim_space(&resp.error)
        );
    }
}

/// Records a manual reload request the way Go did inline.
fn note_manual_managed_network_runtime_reload_request(pm: &ProcessManager) {
    let mut st = pm.state.lock();
    st.managed.managed_runtime_reload_last_requested_at = GoTime::now();
    st.managed.managed_runtime_reload_last_request_source = "manual".to_string();
    st.managed.managed_runtime_reload_last_request_summary = String::new();
}

/// Go `queueManagedNetworkRuntimeReload` (blocks when it reloads in
/// place): wakes the reload loop when the manager has one (`queued`);
/// otherwise reloads the managed network runtime now, falling back to a
/// queued full redistribute when that fails or the manager lacks its
/// database or configuration (`fallback`).
pub fn queue_managed_network_runtime_reload(pm: Option<&ProcessManager>) -> ManagedNetworkRuntimeReloadResponse {
    let Some(pm) = pm else { return ManagedNetworkRuntimeReloadResponse::default() };
    if pm.db.is_none() || pm.cfg.is_none() {
        note_manual_managed_network_runtime_reload_request(pm);
        pm.mark_managed_network_runtime_reload_started();
        let err = anyhow!("managed network runtime reload requires database/config context");
        pm.mark_managed_network_runtime_reload_completed("fallback", "", Some(&err));
        pm.request_redistribute_workers(GoDuration(0));
        return ManagedNetworkRuntimeReloadResponse { status: "fallback".into(), error: format!("{err:#}") };
    }
    if pm.managed_runtime_reload_loop.load(std::sync::atomic::Ordering::SeqCst) {
        pm.request_managed_network_runtime_reload_with_source(GoDuration(0), "manual", &[]);
        return ManagedNetworkRuntimeReloadResponse { status: "queued".into(), ..Default::default() };
    }
    note_manual_managed_network_runtime_reload_request(pm);
    pm.mark_managed_network_runtime_reload_started();
    if let Err(err) = pm.reload_managed_network_runtime_only() {
        pm.mark_managed_network_runtime_reload_completed("fallback", "", Some(&err));
        log::printf!("managed network runtime reload: targeted reload failed, falling back to full redistribute: {err:#}");
        pm.request_redistribute_workers(GoDuration(0));
        return ManagedNetworkRuntimeReloadResponse { status: "fallback".into(), error: format!("{err:#}") };
    }
    let status = pm.snapshot_managed_network_runtime_reload_status();
    let mut result = go_trim_space(&status.last_result).to_string();
    if result.is_empty() {
        result = "success".into();
    }
    ManagedNetworkRuntimeReloadResponse { status: result, error: go_trim_space(&status.last_error).to_string() }
}

/// Go `repairManagedNetworkHostStateForProcessManager` (blocks: store,
/// netlink, /etc/pve): the result and the error together, as Go returns
/// them.
pub fn repair_managed_network_host_state_for_process_manager(pm: &ProcessManager) -> (ManagedNetworkRepairResult, Result<()>) {
    let Some(db) = pm.db.as_ref() else { return (ManagedNetworkRepairResult::default(), Ok(())) };
    match db_get_managed_networks(db) {
        Ok(networks) => repair_managed_network_host_state_with_hook(&networks),
        Err(err) => (ManagedNetworkRepairResult::default(), Err(anyhow!("load managed networks: {err:#}"))),
    }
}

/// Go `hasManagedNetworkRepairChanges`.
pub fn has_managed_network_repair_changes(result: &ManagedNetworkRepairResult) -> bool {
    !result.bridges.is_empty() || !result.guest_links.is_empty()
}

/// Go `handleAddManagedNetwork`: validated before the transaction; created
/// enabled.
pub fn handle_add_managed_network(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut item = ManagedNetwork::default();
    if decode_json_request_body(w, r, &mut item, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let (mut item, issues) = match prepare_managed_network_create(item) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        return write_validation_issue_response(w, 400, issues);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    match db_add_managed_network(&tx, &item) {
        Ok(id) => item.id = id,
        Err(err) => return write_internal_error(w, &err),
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    maybe_redistribute_managed_network_workers(pm.map(|pm| &**pm));
    write_json(w, 200, &item);
}

/// Go `handleUpdateManagedNetwork`: 404 for `managed network not found`.
pub fn handle_update_managed_network(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut item = ManagedNetwork::default();
    if decode_json_request_body(w, r, &mut item, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let (item, issues) = match prepare_managed_network_update(&tx, item) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        let status = if has_validation_message(&issues, "managed network not found") { 404 } else { 400 };
        return write_validation_issue_response(w, status, issues);
    }
    if let Err(err) = db_update_managed_network(&tx, &item) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    maybe_redistribute_managed_network_workers(pm.map(|pm| &**pm));
    write_json(w, 200, &item);
}

/// Go `handleToggleManagedNetwork`.
pub fn handle_toggle_managed_network(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let Some(id) = query_id(r) else {
        return write_validation_issue_response(w, 400, single_validation_issue("toggle", 0, "id", "invalid id"));
    };
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let (item, issues) = match prepare_managed_network_toggle(&tx, id) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        let status = if has_validation_message(&issues, "managed network not found") { 404 } else { 400 };
        return write_validation_issue_response(w, status, issues);
    }
    if let Err(err) = db_set_managed_network_enabled(&tx, id, item.enabled) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    maybe_redistribute_managed_network_workers(pm.map(|pm| &**pm));
    write_enabled_state(w, id, item.enabled);
}

/// Go `handlePersistManagedNetworkBridge`: writes the bridge into the
/// host's interfaces configuration, then stores the network in existing
/// mode.
pub fn handle_persist_managed_network_bridge(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let Some(id) = query_id(r) else {
        return write_validation_issue_response(w, 400, single_validation_issue("persist", 0, "id", "invalid id"));
    };
    let Some(db) = require_db(w, db) else { return };
    let mut item = match db_get_managed_network(db, id) {
        Ok(item) => item,
        Err(err) if is_no_rows(&err) => return write_validation_issue_response(w, 404, single_validation_issue("persist", id, "id", "managed network not found")),
        Err(err) => return write_internal_error(w, &err),
    };
    if item.bridge_mode != MANAGED_NETWORK_BRIDGE_MODE_CREATE {
        return write_validation_issue_response(
            w,
            400,
            single_validation_issue("persist", id, "bridge_mode", "managed network bridge persistence requires create mode"),
        );
    }
    let result = match persist_managed_network_bridge_with_hook(&item) {
        Ok(result) => result,
        Err(err) => {
            if let Some(issue) = err.chain().find_map(|cause| cause.downcast_ref::<ManagedNetworkPersistBridgeIssue>()) {
                let issues = vec![RuleValidationIssue { scope: "persist".into(), id, field: issue.field.clone(), message: issue.message.clone(), ..Default::default() }];
                return write_validation_issue_response(w, 400, issues);
            }
            return write_internal_error(w, &err);
        }
    };
    item.bridge_mode = MANAGED_NETWORK_BRIDGE_MODE_EXISTING.into();
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    if let Err(err) = db_update_managed_network(&tx, &item) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    maybe_redistribute_managed_network_workers(pm.map(|pm| &**pm));
    write_json(w, 200, &result);
}

/// Go `handleReloadManagedNetworkRuntime`.
pub fn handle_reload_managed_network_runtime(w: &mut ResponseWriter, r: &mut Request, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    write_json(w, 200, &queue_managed_network_runtime_reload(pm.map(|pm| &**pm)));
}

/// Go `handleRepairManagedNetworkRuntime`: repairs the host state, then
/// queues a runtime reload; a failed repair that still changed something
/// answers 200 `partial`.
pub fn handle_repair_managed_network_runtime(w: &mut ResponseWriter, r: &mut Request, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let pm = pm.map(|pm| &**pm);
    let (result, repaired) = match pm {
        Some(pm) => repair_managed_network_host_state_for_process_manager(pm),
        None => (ManagedNetworkRepairResult::default(), Ok(())),
    };
    if let Err(err) = repaired {
        log::printf!("managed network repair: {err:#}");
        if has_managed_network_repair_changes(&result) {
            queue_managed_network_runtime_reload(pm);
            return write_json(
                w,
                200,
                &ManagedNetworkRepairResponse {
                    status: "partial".into(),
                    bridges: GoSlice::appended(result.bridges.clone()),
                    guest_links: GoSlice::appended(result.guest_links.clone()),
                    error: format!("{err:#}"),
                },
            );
        }
        return write_error(w, 500, &format!("{err:#}"));
    }
    queue_managed_network_runtime_reload(pm);
    write_json(
        w,
        200,
        &ManagedNetworkRepairResponse {
            status: "queued".into(),
            bridges: GoSlice::appended(result.bridges.clone()),
            guest_links: GoSlice::appended(result.guest_links.clone()),
            ..Default::default()
        },
    );
}

/// Go `handleManagedNetworkRuntimeReloadStatus`.
pub fn handle_managed_network_runtime_reload_status(w: &mut ResponseWriter, r: &mut Request, pm: Pm<'_>) {
    if r.method != "GET" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    match pm {
        Some(pm) => write_json(w, 200, &pm.snapshot_managed_network_runtime_reload_status()),
        None => write_json(w, 200, &ManagedNetworkRuntimeReloadStatus::default()),
    }
}

/// Go `handleDeleteManagedNetwork`.
pub fn handle_delete_managed_network(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let Some(id) = query_id(r) else {
        return write_validation_issue_response(w, 400, single_validation_issue("delete", 0, "id", "invalid id"));
    };
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    match db_get_managed_network(&tx, id) {
        Ok(_) => {}
        Err(err) if is_no_rows(&err) => return write_validation_issue_response(w, 404, single_validation_issue("delete", id, "id", "managed network not found")),
        Err(err) => return write_internal_error(w, &err),
    }
    if let Err(err) = db_delete_managed_network(&tx, id) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    maybe_redistribute_managed_network_workers(pm.map(|pm| &**pm));
    write_deleted(w);
}
