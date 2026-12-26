//! Port of internal/app/api.go's `handleListWorkers` (the worker list:
//! kernel, rule, range, egress NAT and shared proxy workers with their
//! items, the reconcile status, paging), `trueInt64Keys`, the kernel runtime
//! view (`handleKernelRuntime`) and its note dismissal, and
//! `handleInterfaces`.
//!
//! The worker sort is Go's `sort.Slice`: a draining worker shown under the
//! index of its replacement ties with it, and they come out in the order
//! Go's unstable sort leaves them (Go's input order follows its worker map,
//! here the worker index).

use std::collections::{BTreeMap, BTreeSet};

use veer_gocompat::json::GoSlice;
use veer_gocompat::time::GoTime;
use veer_store::Db;

use super::egress_nats::load_effective_enabled_egress_nat_items;
use super::support::{build_egress_nat_status, build_range_status, build_rule_status, process_manager_config, require_db, write_error, write_internal_error, Pm};
use super::write_json;
use crate::api_request::{decode_json_request_body, API_JSON_BODY_MAX_BYTES};
use crate::api_validation::load_api_interface_infos;
use crate::config::go_trim_space;
use crate::db::{db_count_enabled_sites, db_get_enabled_ranges_by_ids, db_get_enabled_rules_by_ids};
use crate::egress_nat::WORKER_KIND_EGRESS_NAT;
use crate::gohttp::{Request, ResponseWriter};
use crate::interface_visibility::user_interface_infos;
use crate::kernel_runtime_log::normalize_kernel_runtime_note_key;
use crate::web_auth::{request_web_identity, WebAccess};
use crate::model::{DataplaneReconcileStatus, KernelRuntimeResponse, PluginReconcileStatus, PortRange, Rule, WorkerListResponse, WorkerView};

const WORKER_KIND_SHARED: &str = "shared";

/// Go `handleInterfaces`: the host's interfaces, without the links plugins
/// own as internal plumbing unless `include_internal=true`.
pub fn handle_interfaces(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>) {
    if r.method != "GET" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let ifaces = match load_api_interface_infos() {
        Ok(ifaces) => ifaces,
        Err(err) => return write_internal_error(w, &err),
    };
    match db {
        Some(db) if r.query().get("include_internal") != "true" => {
            let admin = crate::plugin_control_net::new_plugin_control_net_admin();
            let visible = user_interface_infos(db, &ifaces, &|name| admin.link_get(name));
            write_json(w, 200, &visible);
        }
        // Go copies the inventory with append(nil, ...): an empty one is null.
        _ => write_json(w, 200, &GoSlice::appended(ifaces)),
    }
}

/// Go's `workerSnap` of `handleListWorkers`.
#[derive(Debug, Clone, Default)]
struct WorkerSnap {
    kind: String,
    index: i64,
    running: bool,
    errored: bool,
    draining: bool,
    active_rule_ids: BTreeSet<i64>,
    active_range_ids: BTreeSet<i64>,
    binary_hash: String,
    rules: Vec<Rule>,
    ranges: Vec<PortRange>,
    failed_rules: BTreeSet<i64>,
    failed_ranges: BTreeSet<i64>,
    rule_errors: BTreeMap<i64, String>,
    range_errors: BTreeMap<i64, String>,
    last_error: String,
}

/// The index a draining worker is shown under: the active worker that now
/// owns all of its (still active) items, else its own.
fn mapped_draining_index(own: i64, ids: Vec<i64>, owner: &BTreeMap<i64, i64>) -> i64 {
    if ids.is_empty() {
        return own;
    }
    let mut candidate = -1;
    for id in ids {
        let Some(&idx) = owner.get(&id) else { continue };
        if candidate == -1 {
            candidate = idx;
            continue;
        }
        if candidate != idx {
            return own;
        }
    }
    if candidate >= 0 {
        candidate
    } else {
        own
    }
}

/// Go `handleListWorkers`.
pub fn handle_list_workers(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let query = r.query();
    let mut page: i64 = 1;
    let mut page_size: i64 = 0;
    let page_value = query.get("page");
    if !page_value.is_empty() {
        if let Ok(p) = veer_gocompat::strconv::atoi(&page_value) {
            if p > 0 {
                page = p;
            }
        }
    }
    let page_size_value = query.get("page_size");
    if !page_size_value.is_empty() {
        if let Ok(s) = veer_gocompat::strconv::atoi(&page_size_value) {
            page_size = s;
        }
    }
    if page_size > 1000 {
        page_size = 1000;
    }
    let Some(db) = require_db(w, db) else { return };

    let mut snaps: Vec<WorkerSnap> = Vec::new();
    let mut kernel_rule_ids: BTreeSet<i64> = BTreeSet::new();
    let mut kernel_range_ids: BTreeSet<i64> = BTreeSet::new();
    let mut kernel_binary_hash = String::new();
    let mut needs_shared_site_count = false;
    let (dataplane_status, mut plugin_status) = match pm {
        None => (
            DataplaneReconcileStatus { status: "unavailable".into(), ..Default::default() },
            PluginReconcileStatus { status: "unavailable".into(), ..Default::default() },
        ),
        Some(pm) => {
            let st = pm.state.lock();
            let statuses = (st.dataplane_reconcile_status_locked(), st.plugin_reconcile_status_locked());
            kernel_rule_ids.extend(st.kernel.kernel_rules.keys().copied());
            kernel_range_ids.extend(st.kernel.kernel_ranges.keys().copied());
            kernel_binary_hash = pm.binary_hash.clone();
            let mut rule_owner: BTreeMap<i64, i64> = BTreeMap::new();
            let mut range_owner: BTreeMap<i64, i64> = BTreeMap::new();
            for (&idx, wi) in &st.workers.rule_workers {
                for rule in &wi.rules {
                    rule_owner.insert(rule.id, idx);
                }
                if wi.rules.is_empty() {
                    continue;
                }
                snaps.push(WorkerSnap {
                    kind: "rule".into(),
                    index: idx,
                    running: wi.running,
                    errored: wi.errored,
                    draining: wi.draining,
                    binary_hash: wi.binary_hash.clone(),
                    rules: wi.rules.clone(),
                    failed_rules: wi.failed_rules.keys().copied().collect(),
                    rule_errors: wi.rule_errors.clone(),
                    last_error: go_trim_space(&wi.last_error).to_string(),
                    active_rule_ids: if wi.draining { wi.active_rule_ids.iter().copied().collect() } else { BTreeSet::new() },
                    ..Default::default()
                });
            }
            for (&idx, wi) in &st.workers.range_workers {
                for pr in &wi.ranges {
                    range_owner.insert(pr.id, idx);
                }
                if wi.ranges.is_empty() {
                    continue;
                }
                snaps.push(WorkerSnap {
                    kind: "range".into(),
                    index: idx,
                    running: wi.running,
                    errored: wi.errored,
                    draining: wi.draining,
                    binary_hash: wi.binary_hash.clone(),
                    ranges: wi.ranges.clone(),
                    failed_ranges: wi.failed_ranges.keys().copied().collect(),
                    range_errors: wi.range_errors.clone(),
                    last_error: go_trim_space(&wi.last_error).to_string(),
                    active_range_ids: if wi.draining { wi.active_range_ids.iter().copied().collect() } else { BTreeSet::new() },
                    ..Default::default()
                });
            }
            if let Some(proxy) = &st.workers.shared_proxy {
                needs_shared_site_count = true;
                snaps.push(WorkerSnap {
                    kind: WORKER_KIND_SHARED.into(),
                    index: 0,
                    running: proxy.running,
                    errored: proxy.errored,
                    draining: proxy.draining,
                    binary_hash: proxy.binary_hash.clone(),
                    last_error: go_trim_space(&proxy.last_error).to_string(),
                    ..Default::default()
                });
            }
            for dw in &st.workers.draining_workers {
                if !dw.draining && !dw.running && !dw.errored {
                    continue;
                }
                let mut mapped_index = dw.worker_index;
                if dw.kind == "rule" {
                    let rule_set: BTreeSet<i64> = dw.rules.iter().map(|rule| rule.id).collect();
                    let mut ids: Vec<i64> = dw.active_rule_ids.iter().copied().filter(|id| rule_set.contains(id)).collect();
                    if ids.is_empty() {
                        ids = dw.rules.iter().map(|rule| rule.id).collect();
                    }
                    mapped_index = mapped_draining_index(mapped_index, ids, &rule_owner);
                } else if dw.kind == "range" {
                    let range_set: BTreeSet<i64> = dw.ranges.iter().map(|pr| pr.id).collect();
                    let mut ids: Vec<i64> = dw.active_range_ids.iter().copied().filter(|id| range_set.contains(id)).collect();
                    if ids.is_empty() {
                        ids = dw.ranges.iter().map(|pr| pr.id).collect();
                    }
                    mapped_index = mapped_draining_index(mapped_index, ids, &range_owner);
                }
                let mut snap = WorkerSnap {
                    kind: dw.kind.clone(),
                    index: mapped_index,
                    running: dw.running,
                    errored: dw.errored,
                    draining: dw.draining,
                    binary_hash: dw.binary_hash.clone(),
                    rule_errors: dw.rule_errors.clone(),
                    range_errors: dw.range_errors.clone(),
                    last_error: go_trim_space(&dw.last_error).to_string(),
                    ..Default::default()
                };
                if dw.kind == "rule" {
                    snap.rules = dw.rules.clone();
                    snap.active_rule_ids = dw.active_rule_ids.iter().copied().collect();
                } else if dw.kind == "range" {
                    snap.ranges = dw.ranges.clone();
                    snap.active_range_ids = dw.active_range_ids.iter().copied().collect();
                }
                snaps.push(snap);
            }
            statuses
        }
    };

    let mut enabled_sites = 0;
    if needs_shared_site_count {
        match db_count_enabled_sites(db) {
            Ok(count) => enabled_sites = count,
            Err(err) => return write_internal_error(w, &err),
        }
        if enabled_sites == 0 {
            snaps.retain(|snap| snap.kind != WORKER_KIND_SHARED);
        }
    }

    if !kernel_rule_ids.is_empty() {
        let ids = true_int64_keys(&kernel_rule_ids.iter().map(|&id| (id, true)).collect());
        let mut kernel_rules = match db_get_enabled_rules_by_ids(db, &ids) {
            Ok(rules) => rules,
            Err(err) => return write_internal_error(w, &err),
        };
        if !kernel_rules.is_empty() {
            kernel_rules.sort_by_key(|rule| rule.id);
            snaps.push(WorkerSnap { kind: "kernel".into(), index: 0, running: true, binary_hash: kernel_binary_hash.clone(), rules: kernel_rules, ..Default::default() });
        }
    }
    if !kernel_range_ids.is_empty() {
        let ids = true_int64_keys(&kernel_range_ids.iter().map(|&id| (id, true)).collect());
        let mut kernel_ranges = match db_get_enabled_ranges_by_ids(db, &ids) {
            Ok(ranges) => ranges,
            Err(err) => return write_internal_error(w, &err),
        };
        if !kernel_ranges.is_empty() {
            kernel_ranges.sort_by_key(|pr| pr.id);
            snaps.push(WorkerSnap { kind: "kernel".into(), index: 1, running: true, binary_hash: kernel_binary_hash.clone(), ranges: kernel_ranges, ..Default::default() });
        }
    }

    let mut workers: Vec<WorkerView> = Vec::with_capacity(snaps.len());
    for s in &snaps {
        let mut view = WorkerView {
            kind: s.kind.clone(),
            index: s.index,
            status: "stopped".into(),
            binary_hash: s.binary_hash.clone(),
            last_error: s.last_error.clone(),
            ..Default::default()
        };
        if s.errored {
            view.status = "error".into();
        } else if s.draining {
            view.status = "draining".into();
        } else if s.running {
            view.status = "running".into();
        }
        match s.kind.as_str() {
            "kernel" => {
                if !s.rules.is_empty() {
                    view.rule_count = s.rules.len() as i64;
                    for rule in &s.rules {
                        let mut item = build_rule_status(pm, rule, "running");
                        item.runtime_error = s.rule_errors.get(&rule.id).cloned().unwrap_or_default();
                        view.rules.push(item);
                    }
                } else {
                    view.range_count = s.ranges.len() as i64;
                    for pr in &s.ranges {
                        let mut item = build_range_status(pm, pr, "running");
                        item.runtime_error = s.range_errors.get(&pr.id).cloned().unwrap_or_default();
                        view.ranges.push(item);
                    }
                }
            }
            "rule" => {
                view.rule_count = s.rules.len() as i64;
                for rule in &s.rules {
                    let status = if !rule.enabled {
                        "disabled"
                    } else if s.failed_rules.contains(&rule.id) {
                        "error"
                    } else if s.running || (s.draining && s.active_rule_ids.contains(&rule.id)) {
                        "running"
                    } else {
                        "stopped"
                    };
                    let mut item = build_rule_status(pm, rule, status);
                    let err_text = go_trim_space(s.rule_errors.get(&rule.id).map(String::as_str).unwrap_or(""));
                    if !err_text.is_empty() {
                        item.runtime_error = err_text.to_string();
                    } else if status == "error" {
                        item.runtime_error = s.last_error.clone();
                    }
                    view.rules.push(item);
                }
                if view.status == "stopped" && !s.rules.is_empty() && s.failed_rules.len() == s.rules.len() {
                    view.status = "error".into();
                }
            }
            "range" => {
                view.range_count = s.ranges.len() as i64;
                for pr in &s.ranges {
                    let status = if !pr.enabled {
                        "disabled"
                    } else if s.failed_ranges.contains(&pr.id) {
                        "error"
                    } else if s.running || (s.draining && s.active_range_ids.contains(&pr.id)) {
                        "running"
                    } else {
                        "stopped"
                    };
                    let mut item = build_range_status(pm, pr, status);
                    let err_text = go_trim_space(s.range_errors.get(&pr.id).map(String::as_str).unwrap_or(""));
                    if !err_text.is_empty() {
                        item.runtime_error = err_text.to_string();
                    } else if status == "error" {
                        item.runtime_error = s.last_error.clone();
                    }
                    view.ranges.push(item);
                }
                if view.status == "stopped" && !s.ranges.is_empty() && s.failed_ranges.len() == s.ranges.len() {
                    view.status = "error".into();
                }
            }
            WORKER_KIND_SHARED => view.site_count = enabled_sites,
            _ => {}
        }
        workers.push(view);
    }

    let all_egress_nats = match load_effective_enabled_egress_nat_items(db, process_manager_config(pm).as_ref()) {
        Ok(items) => items,
        Err(err) => return write_internal_error(w, &err),
    };
    let mut enabled_egress_nats: Vec<_> = all_egress_nats.iter().map(|item| build_egress_nat_status(pm, item)).collect();
    if !enabled_egress_nats.is_empty() {
        enabled_egress_nats.sort_by_key(|item| item.egress_nat_id);
        let mut status = "stopped";
        let mut has_error = false;
        for item in &enabled_egress_nats {
            if item.status == "running" {
                status = "running";
                has_error = false;
                break;
            }
            if item.status == "error" {
                has_error = true;
            }
        }
        if status != "running" && has_error {
            status = "error";
        }
        workers.push(WorkerView {
            kind: WORKER_KIND_EGRESS_NAT.into(),
            index: 0,
            status: status.into(),
            binary_hash: kernel_binary_hash.clone(),
            egress_nat_count: enabled_egress_nats.len() as i64,
            egress_nats: enabled_egress_nats.into(),
            ..Default::default()
        });
    }

    let kind_order = |kind: &str| match kind {
        "kernel" => 0,
        "rule" => 1,
        "range" => 2,
        WORKER_KIND_EGRESS_NAT => 3,
        WORKER_KIND_SHARED => 4,
        // Go's map lookup of an unknown kind: 0.
        _ => 0,
    };
    crate::api_validation::go_sort_slice(&mut workers, |a, b| kind_order(&a.kind).cmp(&kind_order(&b.kind)).then_with(|| a.index.cmp(&b.index)).is_lt());

    let total = workers.len() as i64;
    let out: Vec<WorkerView> = if page_size > 0 {
        let total_pages = if total > 0 { (total + page_size - 1) / page_size } else { 1 };
        if page > total_pages {
            page = total_pages;
        }
        let start = ((page - 1) * page_size).clamp(0, total);
        let end = (start + page_size).min(total);
        workers[start as usize..end as usize].to_vec()
    } else {
        page = 1;
        page_size = total;
        workers
    };
    // A plugin's error is its own words: a web address with a token in it
    // may be among them. The state is enough for a read-only key.
    if request_web_identity(r).is_some_and(|identity| identity.access != WebAccess::Full) {
        plugin_status.last_error.clear();
    }
    let resp = WorkerListResponse {
        page,
        page_size,
        total,
        binary_hash: kernel_binary_hash,
        dataplane: dataplane_status,
        plugins: plugin_status,
        workers: GoSlice::from_vec(out),
    };
    write_json(w, 200, &resp);
}

/// Go `trueInt64Keys`: the IDs set to true.
pub fn true_int64_keys(values: &BTreeMap<i64, bool>) -> Vec<i64> {
    values.iter().filter(|(_, &ok)| ok).map(|(&id, _)| id).collect()
}

/// Go `handleKernelRuntime`: the shared runtime view, fresh with
/// `?refresh=1` or `Cache-Control: no-cache`.
pub fn handle_kernel_runtime(w: &mut ResponseWriter, r: &mut Request, pm: Pm<'_>) {
    let cache_control = veer_gocompat::strings::to_lower(r.header.get("Cache-Control"));
    let force_fresh = cache_control.contains("no-cache") || veer_gocompat::strings::equal_fold(&r.query().get("refresh"), "1");
    let view = match pm {
        Some(pm) => pm.snapshot_kernel_runtime_shared(GoTime::default(), force_fresh),
        None => KernelRuntimeResponse::default(),
    };
    write_json(w, 200, &view);
}

/// `GET /api/kernel/memory`: the kernel memory of the daemon's eBPF maps
/// and programs and their run time when the kernel counts it
/// (crate::kernel_memory), reused for 5 s. Not in Go.
pub fn handle_kernel_memory(w: &mut ResponseWriter, _r: &mut Request, pm: Pm<'_>) {
    let view = match pm {
        Some(pm) => pm.snapshot_kernel_memory(),
        None => crate::model::KernelMemoryResponse::default(),
    };
    write_json(w, 200, &view);
}

veer_gocompat::go_json_struct! {
    /// The body of `POST /api/kernel/runtime/dismiss-note`.
    #[derive(Debug, Clone, Default)]
    pub struct DismissKernelRuntimeNoteRequest ["app.dismissKernelRuntimeNoteRequest"] {
        pub key: String => "key",
    }
}

/// Go `handleDismissKernelRuntimeNote`.
pub fn handle_dismiss_kernel_runtime_note(w: &mut ResponseWriter, r: &mut Request, pm: Pm<'_>) {
    let mut req = DismissKernelRuntimeNoteRequest::default();
    if decode_json_request_body(w, r, &mut req, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_error(w, 400, "invalid request body");
    }
    let key = normalize_kernel_runtime_note_key(&req.key);
    if key.is_empty() {
        return write_error(w, 400, "key is required");
    }
    let keys = match pm {
        Some(pm) => pm.dismiss_kernel_runtime_note(&key),
        None => GoSlice::nil(),
    };
    let body: BTreeMap<String, GoSlice<String>> = [("dismissed_note_keys".to_string(), keys)].into_iter().collect();
    write_json(w, 200, &body);
}
