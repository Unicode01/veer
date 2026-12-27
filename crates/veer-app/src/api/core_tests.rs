//! Ports of the Go tests of the core API handlers (group 3d-2):
//! api_validation_response_test.go (all but
//! TestHandleAddIPv6AssignmentRejectsTrailingJSONPayload, 3d-3's handler),
//! api_enabled_test.go, api_stats_test.go, api_workers_test.go,
//! db_query_test.go's TestHandleListRulesCombinesDBAndRuntimeFilters,
//! rule_source_ip_test.go's TestListRulesIncludesOutSourceIP,
//! procmgr_worker_recovery_test.go's TestHandleListSitesMarksSharedProxyFailures
//! and plugin_forward_rule_plan_test.go.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex as StdMutex};

use anyhow::{anyhow, Result};
use veer_gocompat::json::{self, GoSlice, Marshal, Unmarshal};
use veer_gocompat::time::{GoDuration, GoTime};
use veer_store::Db;

use super::ranges::*;
use super::rules::*;
#[cfg(feature = "sites")]
use super::sites::*;
use super::stats::*;
use super::support::Pm;
use super::workers::*;
use crate::api_request::API_JSON_BATCH_BODY_MAX_BYTES;
use crate::api_validation::summarize_rule_issues;
use crate::config::{EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG, EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG_VERBOSE, EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC, KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MODE_FIXED};
use crate::dataplane::{RuleDataplanePlan, RULE_ENGINE_AUTO, RULE_ENGINE_FALLBACK, RULE_ENGINE_KERNEL};
use crate::dataplane_policy::{egress_target_rule_id, EgressTarget, EgressTargetStatus, FlowEvictFilter, FlowEvictResult, KernelPolicyRuntime};
use crate::db::test_support::open_test_db;
use crate::db::{db_add_egress_nat, db_add_managed_network, db_add_range, db_add_rule, db_get_ranges, db_get_rules};
#[cfg(feature = "sites")]
use crate::db::db_add_site;
#[cfg(all(feature = "userspace-forward", feature = "sites"))]
use crate::db::{db_get_rule, db_get_site};
use crate::egress_nat::{EGRESS_NAT_TYPE_FULL_CONE, EGRESS_NAT_TYPE_SYMMETRIC, WORKER_KIND_EGRESS_NAT};
use crate::gohttp::{Request, ResponseWriter};
use crate::host_network::InterfaceInfo;
use crate::kernel_capacity::{KernelAdaptiveMapProfile, KERNEL_ADAPTIVE_MAP_PROFILE_MEDIUM, KERNEL_RULES_MAP_BASE_LIMIT};
use crate::kernel_runtime::{
    empty_kernel_rule_stats_snapshot, KernelRuleApplyResults, KernelRuleRuntime, KernelRuleStats, KernelRuleStatsSnapshot, KernelRuleSupportRuntime, KERNEL_ENGINE_TC,
};
use crate::managed_network_runtime::managed_network_synthetic_id;
use crate::model::{
    Config, CurrentConnsResponse, EgressNAT, EgressNATStatsListResponse, EgressNATStatsReport, KernelRuntimeResponse, ManagedNetwork, PortRange, PortRangeStatus,
    RangeStatsListResponse, RangeStatsReport, Rule, RuleBatchRequest, RuleStatsListResponse, RuleStatsReport, RuleStatus, RuleValidateResponse,
    ValidationErrorResponse, WorkerListResponse,
};
#[cfg(feature = "sites")]
use crate::model::{Site, SiteStatus};
use crate::procmgr::{KernelCandidateOwner, ProcessManager, WorkerInfo, WORKER_KIND_RANGE, WORKER_KIND_RULE};
use crate::procmgr_kernel_netlink::new_kernel_netlink_recovery_trigger;
use crate::procmgr_kernel_retry_partial::KernelNetlinkOwnerRetryCooldownState;

type Handler = fn(&mut ResponseWriter, &mut Request, Option<&Db>, Pm<'_>);

/// Go `newJSONRequest`.
fn json_request<T: Marshal + ?Sized>(method: &str, target: &str, body: Option<&T>) -> Request {
    let body = body.map(|b| json::marshal(b).unwrap()).unwrap_or_default();
    let mut r = Request::new(method, target, body);
    r.header.set("Content-Type", "application/json");
    r
}

fn raw_request(method: &str, target: &str, body: &str) -> Request {
    let mut r = Request::new(method, target, body.as_bytes().to_vec());
    r.header.set("Content-Type", "application/json");
    r
}

fn call(f: Handler, mut r: Request, db: Option<&Db>, pm: Option<&Arc<ProcessManager>>) -> ResponseWriter {
    let mut w = ResponseWriter::for_request(&r);
    f(&mut w, &mut r, db, pm);
    w
}

fn get(f: Handler, target: &str, db: &Db, pm: &Arc<ProcessManager>) -> ResponseWriter {
    call(f, Request::new("GET", target, Vec::new()), Some(db), Some(pm))
}

fn decode<T: Unmarshal + Default>(w: &ResponseWriter) -> T {
    json::from_slice(w.body()).unwrap_or_else(|e| panic!("decode {:?}: {e:#}", w.body_string()))
}

/// Go `assertValidationIssue`.
fn assert_validation_issue(w: &ResponseWriter, status: u16, scope: &str, field: &str, message: &str) {
    assert_eq!(w.code(), status, "body={}", w.body_string());
    let resp: ValidationErrorResponse = decode(w);
    let issue = resp.issues.first().unwrap_or_else(|| panic!("no issues: {}", w.body_string()));
    assert_eq!((issue.scope.as_str(), issue.field.as_str(), issue.message.as_str()), (scope, field, message), "{}", w.body_string());
    assert_eq!(resp.error, summarize_rule_issues(&resp.issues));
}

fn pm() -> Arc<ProcessManager> {
    Arc::new(ProcessManager::bare())
}

fn rule(in_ip: &str, in_port: i64, out_ip: &str, out_port: i64, protocol: &str) -> Rule {
    Rule { in_ip: in_ip.into(), in_port, out_ip: out_ip.into(), out_port, protocol: protocol.into(), enabled: true, ..Default::default() }
}

fn port_range(in_ip: &str, start: i64, end: i64, out_ip: &str, out_start: i64, protocol: &str) -> PortRange {
    PortRange {
        in_ip: in_ip.into(),
        start_port: start,
        end_port: end,
        out_ip: out_ip.into(),
        out_start_port: out_start,
        protocol: protocol.into(),
        enabled: true,
        ..Default::default()
    }
}

#[cfg(feature = "sites")]
fn site(domain: &str, backend_ip: &str, http: i64, https: i64) -> Site {
    Site { domain: domain.into(), listen_ip: "0.0.0.0".into(), backend_ip: backend_ip.into(), backend_http: http, backend_https: https, enabled: true, ..Default::default() }
}

fn egress(parent: &str, child: &str, out: &str, source: &str, protocol: &str, nat_type: &str) -> EgressNAT {
    EgressNAT {
        parent_interface: parent.into(),
        child_interface: child.into(),
        out_interface: out.into(),
        out_source_ip: source.into(),
        protocol: protocol.into(),
        nat_type: nat_type.into(),
        enabled: true,
        ..Default::default()
    }
}

// ---- api_validation_response_test.go ----

#[cfg(feature = "sites")]
#[test]
fn handle_add_site_validation_error_includes_issues() {
    let db = open_test_db();
    let w = call(handle_add_site, json_request("POST", "/api/sites", Some(&Site::default())), Some(&db.db), Some(&pm()));
    assert_validation_issue(&w, 400, "create", "site", "domain and backend_ip are required");
}

#[test]
fn handle_toggle_rule_not_found_and_invalid_id_include_issues() {
    let db = open_test_db();
    let w = call(handle_toggle_rule, json_request::<Rule>("POST", "/api/rules/toggle?id=404", None), Some(&db.db), Some(&pm()));
    assert_validation_issue(&w, 404, "toggle", "id", "rule not found");
    let w = call(handle_toggle_rule, json_request::<Rule>("POST", "/api/rules/toggle?id=bad", None), Some(&db.db), Some(&pm()));
    assert_validation_issue(&w, 400, "toggle", "id", "invalid id");
}

#[test]
fn handle_validate_and_batch_rules_empty_batch_include_issues() {
    let db = open_test_db();
    let mut r = json_request("POST", "/api/rules/validate", Some(&RuleBatchRequest::default()));
    let mut w = ResponseWriter::for_request(&r);
    handle_validate_rules(&mut w, &mut r, Some(&db.db));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let resp: RuleValidateResponse = decode(&w);
    assert!(!resp.valid);
    let issue = &resp.issues[0];
    assert_eq!((issue.scope.as_str(), issue.field.as_str(), issue.message.as_str()), ("request", "", "at least one batch operation is required"));
    assert_eq!(resp.error, summarize_rule_issues(&resp.issues));

    let w = call(handle_batch_rules, json_request("POST", "/api/rules/batch", Some(&RuleBatchRequest::default())), Some(&db.db), Some(&pm()));
    assert_eq!(w.code(), 400, "{}", w.body_string());
    let resp: RuleValidateResponse = decode(&w);
    assert!(!resp.valid && resp.issues[0].scope == "request" && resp.error == summarize_rule_issues(&resp.issues));
}

#[test]
fn handle_delete_not_found_and_invalid_id_include_issues() {
    let db = open_test_db();
    let p = pm();
    let w = call(handle_delete_rule, json_request::<Rule>("DELETE", "/api/rules?id=404", None), Some(&db.db), Some(&p));
    assert_validation_issue(&w, 404, "delete", "id", "rule not found");
    #[cfg(feature = "sites")]
    for (id, code, message) in [("404", 404, "site not found"), ("bad", 400, "invalid id")] {
        let w = call(handle_delete_site, json_request::<Rule>("DELETE", &format!("/api/sites?id={id}"), None), Some(&db.db), Some(&p));
        assert_validation_issue(&w, code, "delete", "id", message);
    }
    let w = call(handle_delete_range, json_request::<Rule>("DELETE", "/api/ranges?id=404", None), Some(&db.db), Some(&p));
    assert_validation_issue(&w, 404, "delete", "id", "range not found");
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn handle_update_and_toggle_not_found_include_issues() {
    let db = open_test_db();
    let p = pm();
    #[cfg(feature = "sites")]
    {
        let mut s = site("example.com", "192.0.2.10", 8080, 0);
        s.id = 404;
        s.enabled = false;
        let w = call(handle_update_site, json_request("PUT", "/api/sites", Some(&s)), Some(&db.db), Some(&p));
        assert_validation_issue(&w, 404, "update", "id", "site not found");
        let w = call(handle_toggle_site, json_request::<Rule>("POST", "/api/sites/toggle?id=404", None), Some(&db.db), Some(&p));
        assert_validation_issue(&w, 404, "toggle", "id", "site not found");
    }
    let w = call(handle_add_range, json_request("POST", "/api/ranges", Some(&PortRange::default())), Some(&db.db), Some(&p));
    assert_validation_issue(&w, 400, "create", "range", "in_ip, start_port, end_port, out_ip are required");
    let mut pr = port_range("0.0.0.0", 10000, 10000, "192.0.2.20", 10000, "tcp");
    pr.id = 404;
    pr.enabled = false;
    let w = call(handle_update_range, json_request("PUT", "/api/ranges", Some(&pr)), Some(&db.db), Some(&p));
    assert_validation_issue(&w, 404, "update", "id", "range not found");
    let w = call(handle_toggle_range, json_request::<Rule>("POST", "/api/ranges/toggle?id=404", None), Some(&db.db), Some(&p));
    assert_validation_issue(&w, 404, "toggle", "id", "range not found");
}

#[test]
fn handle_add_site_rejects_unknown_json_field_and_batch_rejects_oversized_body() {
    let db = open_test_db();
    #[cfg(feature = "sites")]
    {
        let body = r#"{"domain":"example.com","listen_ip":"0.0.0.0","backend_ip":"192.0.2.10","backend_http":8080,"unexpected":true}"#;
        let w = call(handle_add_site, raw_request("POST", "/api/sites", body), Some(&db.db), Some(&pm()));
        assert_eq!((w.code(), w.body_string().as_str()), (400, "{\"error\":\"invalid request body\"}\n"));
    }
    let payload = format!(
        r#"{{"create":[{{"in_ip":"0.0.0.0","in_port":10000,"out_ip":"192.0.2.10","out_port":10000,"protocol":"tcp","remark":"{}"}}]}}"#,
        "x".repeat(API_JSON_BATCH_BODY_MAX_BYTES as usize)
    );
    let w = call(handle_batch_rules, raw_request("POST", "/api/rules/batch", &payload), Some(&db.db), Some(&pm()));
    assert_eq!((w.code(), w.body_string().as_str()), (400, "{\"error\":\"invalid request body\"}\n"));
}

// ---- api_enabled_test.go ----

#[cfg(all(feature = "userspace-forward", feature = "sites"))]
#[test]
fn explicit_resource_enabled_is_idempotent() {
    let db = open_test_db();
    let rule_id = db_add_rule(&db.db, &rule("127.0.0.1", 23001, "127.0.0.1", 9, "tcp")).unwrap();
    let mut s = site("enabled.example.test", "127.0.0.1", 8080, 0);
    s.listen_ip = "127.0.0.1".into();
    let site_id = db_add_site(&db.db, &s).unwrap();
    for enabled in [false, false, true, true] {
        for (kind, id, f) in [("rules", rule_id, handle_toggle_rule as Handler), ("sites", site_id, handle_toggle_site as Handler)] {
            let w = call(f, Request::new("POST", &format!("/api/{kind}/enabled?id={id}&enabled={enabled}"), Vec::new()), Some(&db.db), None);
            assert_eq!(w.code(), 200, "{kind} enabled={enabled}: {}", w.body_string());
        }
        let (rule, site) = (db_get_rule(&db.db, rule_id).unwrap(), db_get_site(&db.db, site_id).unwrap());
        assert!(rule.enabled == enabled && site.enabled == enabled, "state reversed on repeat: rule={} site={} want={enabled}", rule.enabled, site.enabled);
    }
}

#[test]
fn explicit_resource_enabled_rejects_ambiguous_input() {
    for query in ["", "&enabled=", "&enabled=1", "&enabled=true&enabled=false"] {
        let w = call(handle_toggle_rule, Request::new("POST", &format!("/api/rules/enabled?id=1{query}"), Vec::new()), None, None);
        assert_eq!(w.code(), 400, "query={query:?}");
    }
}

// ---- list filters and runtime status ----

// TestHandleListRulesCombinesDBAndRuntimeFilters (db_query_test.go).
#[test]
fn handle_list_rules_combines_db_and_runtime_filters() {
    let db = open_test_db();
    let base = |in_ip: &str, out_ip: &str, remark: &str| Rule {
        in_interface: "wan0".into(),
        remark: remark.into(),
        tag: "edge".into(),
        ..rule(in_ip, 443, out_ip, 8443, "tcp")
    };
    let running_id = db_add_rule(&db.db, &base("198.51.100.20", "203.0.113.20", "primary route")).unwrap();
    db_add_rule(&db.db, &base("198.51.100.21", "203.0.113.21", "primary standby")).unwrap();
    let query_miss_id = db_add_rule(&db.db, &base("198.51.100.22", "203.0.113.22", "secondary route")).unwrap();
    let p = pm();
    p.state.lock().kernel.kernel_rules.extend([(running_id, true), (query_miss_id, true)]);
    let w = get(handle_list_rules, "/api/rules?enabled=true&tag=edge&protocol=tcp&status=running&q=primary", &db.db, &p);
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let items: Vec<RuleStatus> = decode(&w);
    assert_eq!(items.len(), 1);
    assert_eq!((items[0].rule_id, items[0].status.as_str()), (running_id, "running"));
}

// TestListRulesIncludesOutSourceIP (rule_source_ip_test.go).
#[test]
fn list_rules_includes_out_source_ip() {
    let db = open_test_db();
    db_add_rule(&db.db, &Rule { out_source_ip: "203.0.113.2".into(), ..rule("198.51.100.2", 20022, "203.0.113.20", 22, "tcp") }).unwrap();
    let w = get(handle_list_rules, "/api/rules", &db.db, &pm());
    assert_eq!(w.code(), 200);
    let got: Vec<RuleStatus> = decode(&w);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].rule__out_source_ip, "203.0.113.2");
}

#[test]
fn handle_list_rules_filter_errors_and_empty_list() {
    let db = open_test_db();
    let p = pm();
    let w = get(handle_list_rules, "/api/rules", &db.db, &p);
    assert_eq!((w.code(), w.body_string().as_str()), (200, "[]\n"));
    for (query, message) in [
        ("id=0", "invalid id filter: invalid value \"0\""),
        ("ids=1,x", "invalid id filter: invalid value \"x\""),
        ("protocol=sctp", "invalid protocol value \"sctp\""),
        ("status=paused", "invalid status value \"paused\""),
        ("enabled=maybe", "invalid enabled filter: invalid value \"maybe\""),
        ("transparent=2", "invalid transparent filter: invalid value \"2\""),
        ("in_port=0", "invalid in_port filter: must be between 1 and 65535"),
        ("out_port=x", "invalid out_port filter: must be between 1 and 65535"),
    ] {
        let w = get(handle_list_rules, &format!("/api/rules?{query}"), &db.db, &p);
        assert_eq!(w.code(), 400, "{query}");
        assert_eq!(w.body_string(), format!("{{\"error\":{}}}\n", veer_gocompat::fmt::quote(message)), "{query}");
    }
}

// TestHandleListSitesMarksSharedProxyFailures (procmgr_worker_recovery_test.go).
#[cfg(feature = "sites")]
#[test]
fn handle_list_sites_marks_shared_proxy_failures() {
    let db = open_test_db();
    let first_id = db_add_site(&db.db, &site("bad.example.com", "192.0.2.11", 8080, 0)).unwrap();
    let second_id = db_add_site(&db.db, &site("ok.example.com", "192.0.2.12", 8081, 0)).unwrap();
    let p = pm();
    p.state.lock().workers.shared_proxy = Some(WorkerInfo {
        running: true,
        errored: true,
        failed_sites: BTreeMap::from([(first_id, true)]),
        last_error: "listener unavailable: 0.0.0.0:80".into(),
        ..Default::default()
    });
    let w = get(handle_list_sites, "/api/sites", &db.db, &p);
    assert_eq!(w.code(), 200);
    let statuses: Vec<SiteStatus> = decode(&w);
    let got: BTreeMap<i64, SiteStatus> = statuses.into_iter().map(|s| (s.site_id, s)).collect();
    assert_eq!((got[&first_id].status.as_str(), got[&first_id].runtime_error.as_str()), ("error", "listener unavailable: 0.0.0.0:80"));
    assert_eq!((got[&second_id].status.as_str(), got[&second_id].runtime_error.as_str()), ("running", ""));
}

// ---- api_stats_test.go ----

fn worker_with_rule_stats(stats: &[RuleStatsReport]) -> WorkerInfo {
    WorkerInfo { rule_stats: stats.iter().map(|s| (s.rule_id, s.clone())).collect(), ..Default::default() }
}

#[test]
fn handle_list_rule_stats_paginates_and_includes_remark() {
    let db = open_test_db();
    let mut ids = Vec::new();
    for (i, (protocol, remark)) in [("tcp", "alpha"), ("udp", "beta"), ("tcp+udp", "gamma")].into_iter().enumerate() {
        let n = i as i64 + 1;
        let r = Rule { remark: remark.into(), ..rule(&format!("198.51.100.{n}"), 10000 + n, &format!("203.0.113.{n}"), 20000 + n, protocol) };
        ids.push(db_add_rule(&db.db, &r).unwrap());
    }
    let p = pm();
    p.state.lock().workers.rule_workers.insert(
        0,
        worker_with_rule_stats(&[
            RuleStatsReport { rule_id: ids[0], bytes_in: 10, active_conns: 1, ..Default::default() },
            RuleStatsReport { rule_id: ids[1], bytes_in: 40, nat_table_size: 3, ..Default::default() },
            RuleStatsReport { rule_id: ids[2], bytes_in: 30, active_conns: 2, nat_table_size: 4, ..Default::default() },
        ]),
    );
    let w = get(handle_list_rule_stats, "/api/rules/stats?page=2&page_size=1&sort_key=bytes_in&sort_asc=false", &db.db, &p);
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let resp: RuleStatsListResponse = decode(&w);
    assert_eq!((resp.total, resp.page, resp.page_size, resp.items.len()), (3, 2, 1, 1));
    assert_eq!((resp.items[0].rule_stats_report__rule_id, resp.items[0].remark.as_str()), (ids[2], "gamma"));
}

#[test]
fn handle_list_rule_stats_sorts_by_current_conns_and_includes_remark() {
    let db = open_test_db();
    let a = db_add_rule(&db.db, &Rule { remark: "tcp-rule".into(), ..rule("198.51.100.11", 11001, "203.0.113.11", 21001, "tcp") }).unwrap();
    let b = db_add_rule(&db.db, &Rule { remark: "udp-icmp-rule".into(), ..rule("198.51.100.12", 11002, "203.0.113.12", 21002, "udp+icmp") }).unwrap();
    let p = pm();
    p.state.lock().workers.rule_workers.insert(
        0,
        worker_with_rule_stats(&[
            RuleStatsReport { rule_id: a, active_conns: 4, ..Default::default() },
            RuleStatsReport { rule_id: b, nat_table_size: 7, icmp_nat_size: 3, ..Default::default() },
        ]),
    );
    let w = get(handle_list_rule_stats, "/api/rules/stats?page=1&page_size=1&sort_key=current_conns&sort_asc=false", &db.db, &p);
    let resp: RuleStatsListResponse = decode(&w);
    assert_eq!(resp.items.len(), 1);
    assert_eq!((resp.items[0].rule_stats_report__rule_id, resp.items[0].remark.as_str()), (b, "udp-icmp-rule"));
}

#[test]
fn handle_list_range_stats_rejects_invalid_query_and_sorts_by_current_conns() {
    let db = open_test_db();
    let p = pm();
    for (query, message) in [("sort_key=bad_key", "invalid sort_key"), ("page=0", "invalid page"), ("page_size=x", "invalid page_size"), ("sort_asc=maybe", "invalid sort_asc")] {
        let w = get(handle_list_range_stats, &format!("/api/ranges/stats?{query}"), &db.db, &p);
        assert_eq!((w.code(), w.body_string()), (400, format!("{{\"error\":\"{message}\"}}\n")), "{query}");
    }
    let w = get(handle_list_range_stats, "/api/ranges/stats?page_size=9999", &db.db, &p);
    assert_eq!(w.body_string(), "{\"page\":1,\"page_size\":5000,\"total\":0,\"sort_asc\":true,\"items\":[]}\n");

    let a = db_add_range(&db.db, &PortRange { remark: "tcp-range".into(), ..port_range("198.51.100.21", 12001, 12001, "203.0.113.21", 22001, "tcp") }).unwrap();
    let b = db_add_range(&db.db, &PortRange { remark: "icmp-range".into(), ..port_range("198.51.100.22", 12002, 12002, "203.0.113.22", 22002, "icmp") }).unwrap();
    p.state.lock().workers.range_workers.insert(
        0,
        WorkerInfo {
            range_stats: BTreeMap::from([
                (a, RangeStatsReport { range_id: a, active_conns: 5, ..Default::default() }),
                (b, RangeStatsReport { range_id: b, nat_table_size: 6, icmp_nat_size: 6, ..Default::default() }),
            ]),
            ..Default::default()
        },
    );
    let w = get(handle_list_range_stats, "/api/ranges/stats?page=1&page_size=1&sort_key=current_conns&sort_asc=false", &db.db, &p);
    let resp: RangeStatsListResponse = decode(&w);
    assert_eq!(resp.items.len(), 1);
    assert_eq!((resp.items[0].range_stats_report__range_id, resp.items[0].remark.as_str()), (b, "icmp-range"));
}

fn egress_stats(entries: &[EgressNATStatsReport]) -> BTreeMap<i64, EgressNATStatsReport> {
    entries.iter().map(|s| (s.egress_natid, s.clone())).collect()
}

#[test]
fn handle_list_egress_nat_stats_sorts_by_current_conns() {
    let db = open_test_db();
    let ids: Vec<i64> = [
        egress("vmbr1", "tap100i0", "vmbr0", "198.51.100.10", "udp", EGRESS_NAT_TYPE_FULL_CONE),
        egress("vmbr2", "", "vmbr0", "198.51.100.11", "tcp", EGRESS_NAT_TYPE_SYMMETRIC),
        egress("vmbr3", "tap300i0", "vmbr9", "198.51.100.12", "tcp+udp", EGRESS_NAT_TYPE_SYMMETRIC),
    ]
    .iter()
    .map(|item| db_add_egress_nat(&db.db, item).unwrap())
    .collect();
    let p = pm();
    p.state.lock().kernel_stats.kernel_egress_nat_stats = egress_stats(&[
        EgressNATStatsReport { egress_natid: ids[0], total_conns: 12, nat_table_size: 7, bytes_in: 100, ..Default::default() },
        EgressNATStatsReport { egress_natid: ids[1], active_conns: 5, total_conns: 8, bytes_in: 200, ..Default::default() },
        EgressNATStatsReport { egress_natid: ids[2], active_conns: 2, total_conns: 9, nat_table_size: 3, bytes_in: 300, ..Default::default() },
    ]);
    let w = get(handle_list_egress_nat_stats, "/api/egress-nats/stats?page=1&page_size=1&sort_key=current_conns&sort_asc=false", &db.db, &p);
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let resp: EgressNATStatsListResponse = decode(&w);
    assert_eq!((resp.total, resp.page, resp.page_size, resp.items.len()), (3, 1, 1, 1));
    let item = &resp.items[0];
    assert_eq!(item.egress_nat_stats_report__egress_natid, ids[0]);
    assert_eq!((item.parent_interface.as_str(), item.out_interface.as_str(), item.nat_type.as_str()), ("vmbr1", "vmbr0", EGRESS_NAT_TYPE_FULL_CONE));
}

#[test]
fn handle_list_egress_nat_stats_sorts_icmp_current_conns_correctly() {
    let db = open_test_db();
    let a = db_add_egress_nat(&db.db, &egress("vmbr1", "", "vmbr0", "198.51.100.30", "icmp", EGRESS_NAT_TYPE_SYMMETRIC)).unwrap();
    let b = db_add_egress_nat(&db.db, &egress("vmbr2", "", "vmbr0", "198.51.100.31", "udp", EGRESS_NAT_TYPE_SYMMETRIC)).unwrap();
    let p = pm();
    p.state.lock().kernel_stats.kernel_egress_nat_stats = egress_stats(&[
        EgressNATStatsReport { egress_natid: a, nat_table_size: 5, icmp_nat_size: 5, ..Default::default() },
        EgressNATStatsReport { egress_natid: b, nat_table_size: 4, ..Default::default() },
    ]);
    let w = get(handle_list_egress_nat_stats, "/api/egress-nats/stats?page=1&page_size=1&sort_key=current_conns&sort_asc=false", &db.db, &p);
    let resp: EgressNATStatsListResponse = decode(&w);
    assert_eq!(resp.items[0].egress_nat_stats_report__egress_natid, a);
}

fn managed_network(db: &Db) -> (ManagedNetwork, i64) {
    let network = ManagedNetwork {
        name: "managed-net".into(),
        bridge_mode: veer_managednet::BRIDGE_MODE_EXISTING.into(),
        bridge: "vmbr1".into(),
        uplink_interface: "vmbr0".into(),
        auto_egress_nat: true,
        enabled: true,
        ..Default::default()
    };
    let id = db_add_managed_network(db, &network).unwrap();
    let synthetic = managed_network_synthetic_id("egress_nat", id, &network.bridge);
    (network, synthetic)
}

#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn handle_list_egress_nat_stats_includes_managed_network_auto_egress_nat_metadata() {
    let db = open_test_db();
    let (network, synthetic) = managed_network(&db.db);
    let p = pm();
    p.state.lock().kernel_stats.kernel_egress_nat_stats =
        egress_stats(&[EgressNATStatsReport { egress_natid: synthetic, active_conns: 3, total_conns: 5, nat_table_size: 2, bytes_in: 123, ..Default::default() }]);
    let w = get(handle_list_egress_nat_stats, "/api/egress-nats/stats", &db.db, &p);
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let resp: EgressNATStatsListResponse = decode(&w);
    assert_eq!(resp.items.len(), 1);
    let item = &resp.items[0];
    assert_eq!(item.egress_nat_stats_report__egress_natid, synthetic);
    assert_eq!((item.parent_interface.as_str(), item.out_interface.as_str()), (network.bridge.as_str(), network.uplink_interface.as_str()));
    assert_eq!((item.protocol.as_str(), item.nat_type.as_str()), ("tcp+udp+icmp", EGRESS_NAT_TYPE_SYMMETRIC));
}

#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn handle_list_egress_nat_stats_sorts_synthetic_current_conns_correctly() {
    let db = open_test_db();
    let explicit = db_add_egress_nat(&db.db, &egress("vmbr2", "", "vmbr0", "198.51.100.40", "tcp", EGRESS_NAT_TYPE_SYMMETRIC)).unwrap();
    let (network, synthetic) = managed_network(&db.db);
    let p = pm();
    p.state.lock().kernel_stats.kernel_egress_nat_stats = egress_stats(&[
        EgressNATStatsReport { egress_natid: explicit, active_conns: 5, ..Default::default() },
        EgressNATStatsReport { egress_natid: synthetic, active_conns: 2, nat_table_size: 7, icmp_nat_size: 4, ..Default::default() },
    ]);
    let w = get(handle_list_egress_nat_stats, "/api/egress-nats/stats?page=1&page_size=1&sort_key=current_conns&sort_asc=false", &db.db, &p);
    let resp: EgressNATStatsListResponse = decode(&w);
    let item = &resp.items[0];
    assert_eq!(item.egress_nat_stats_report__egress_natid, synthetic);
    assert_eq!((item.protocol.as_str(), item.parent_interface.as_str()), ("tcp+udp+icmp", network.bridge.as_str()));
}

/// Go `stubKernelStatsRuntime` and `failingKernelStatsRuntime`.
struct StatsRuntime {
    snapshot: KernelRuleStatsSnapshot,
    err: Option<String>,
}

impl KernelRuleRuntime for StatsRuntime {
    fn available(&self) -> (bool, String) {
        (true, "ok".into())
    }
    fn reconcile(&self, _rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        Ok(KernelRuleApplyResults::new())
    }
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        match &self.err {
            Some(err) => Err(anyhow!("{err}")),
            None => Ok(self.snapshot.clone()),
        }
    }
    fn maintain(&self) -> Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        BTreeMap::new()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

fn stats_pm(entry: u32, stats: KernelRuleStats, owner: KernelCandidateOwner) -> ProcessManager {
    let snapshot = KernelRuleStatsSnapshot { by_rule_id: BTreeMap::from([(entry, stats)]) };
    let pm = ProcessManager { kernel_runtime: Some(Arc::new(StatsRuntime { snapshot, err: None })), ..ProcessManager::bare() };
    pm.state.lock().kernel.kernel_flow_owners.insert(entry, owner);
    pm
}

#[test]
fn handle_list_current_conns_includes_egress_nats() {
    let db = open_test_db();
    let id = db_add_egress_nat(&db.db, &egress("vmbr1", "", "vmbr0", "198.51.100.20", "udp+icmp", "")).unwrap();
    let p = Arc::new(stats_pm(33, KernelRuleStats { udp_nat_entries: 4, icmp_nat_entries: 5, ..Default::default() }, KernelCandidateOwner { kind: WORKER_KIND_EGRESS_NAT.into(), id }));
    p.state.lock().kernel.kernel_egress_nats.insert(id, true);
    let w = get(handle_list_current_conns, "/api/stats/current-conns", &db.db, &p);
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let resp: CurrentConnsResponse = decode(&w);
    assert_eq!(resp.egress_nats.len(), 1);
    assert_eq!((resp.egress_nats[0].egress_natid, resp.egress_nats[0].current_conns), (id, 9));
    assert_eq!(w.body_string(), format!("{{\"rules\":[],\"ranges\":[],\"sites\":[],\"egress_nats\":[{{\"egress_nat_id\":{id},\"current_conns\":9}}]}}\n"));
}

#[test]
fn handle_list_current_conns_includes_synthetic_managed_network_egress_nats() {
    let db = open_test_db();
    let (_, synthetic) = managed_network(&db.db);
    let p = Arc::new(stats_pm(
        44,
        KernelRuleStats { tcp_active_conns: 2, udp_nat_entries: 3, icmp_nat_entries: 4, ..Default::default() },
        KernelCandidateOwner { kind: WORKER_KIND_EGRESS_NAT.into(), id: synthetic },
    ));
    p.state.lock().kernel.kernel_egress_nats.insert(synthetic, true);
    let w = get(handle_list_current_conns, "/api/stats/current-conns", &db.db, &p);
    let resp: CurrentConnsResponse = decode(&w);
    assert_eq!(resp.egress_nats.len(), 1);
    assert_eq!((resp.egress_nats[0].egress_natid, resp.egress_nats[0].current_conns), (synthetic, 9));
}

/// A kernel runtime that takes egress targets and counts for them.
#[derive(Default)]
struct TargetRuntime {
    targets: StdMutex<Vec<EgressTarget>>,
    stats: StdMutex<KernelRuleStatsSnapshot>,
}

impl KernelRuleRuntime for TargetRuntime {
    fn available(&self) -> (bool, String) {
        (true, "ok".into())
    }
    fn reconcile(&self, _rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        Ok(KernelRuleApplyResults::new())
    }
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        Ok(self.stats.lock().unwrap().clone())
    }
    fn maintain(&self) -> Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        BTreeMap::new()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
    fn as_policy(&self) -> Option<&dyn KernelPolicyRuntime> {
        Some(self)
    }
}

impl KernelPolicyRuntime for TargetRuntime {
    fn set_egress_targets(&self, targets: Vec<EgressTarget>) -> bool {
        *self.targets.lock().unwrap() = targets;
        true
    }
    fn egress_target_statuses(&self) -> Vec<EgressTargetStatus> {
        self.targets.lock().unwrap().iter().map(|target| EgressTargetStatus { target: target.clone(), ..Default::default() }).collect()
    }
    fn evict_flows(&self, _filter: &FlowEvictFilter) -> Result<FlowEvictResult> {
        Ok(Default::default())
    }
}

// Not in Go: a plugin's egress targets in both statistics routes, from its
// records through a reconcile.
#[test]
fn egress_targets_of_plugins_are_in_the_egress_nat_statistics() {
    let dir = crate::db::test_support::TempDir::new();
    crate::plugin_control_runtime::test_support::write_test_plugin(
        &dir.0,
        "vpn_exit",
        r#"{"api_version":"v1","id":"vpn_exit","name":"VPN Exit","version":"0.1.0","kind":"control",
  "resources":[{"id":"egress_target_plans","methods":["list","get","create","update","delete"],"runtime_update":"manual"}]}"#,
    );
    let db = open_test_db();
    let nat = db_add_egress_nat(&db.db, &EgressNAT { enabled: false, ..egress("vmbr1", "", "vmbr0", "198.51.100.40", "tcp", EGRESS_NAT_TYPE_SYMMETRIC) }).unwrap();
    for (key, data) in [
        ("hk", r#"{"egress_id":64001,"out_interface":"veervpn1","remark":"VPN hk"}"#),
        ("jp", r#"{"egress_id":64002,"out_interface":"veervpn2","out_source_ip":"10.9.0.2"}"#),
    ] {
        let record = veer_store::PluginRecord {
            plugin_id: "vpn_exit".into(),
            resource_id: crate::dataplane_policy::PLUGIN_EGRESS_TARGET_PLANS_RESOURCE_ID.into(),
            record_key: key.into(),
            data_json: data.into(),
            enabled: true,
            ..Default::default()
        };
        veer_store::add_plugin_record(&db.db, &record).unwrap();
    }
    let mut cfg = plugin_cfg(&dir.0, None, RULE_ENGINE_KERNEL);
    cfg.experimental.insert(EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC.into(), true);
    let hk = i64::from(egress_target_rule_id(64001));
    let jp = i64::from(egress_target_rule_id(64002));
    let count = |bytes: i64| KernelRuleStats { tcp_active_conns: 2, udp_nat_entries: 3, icmp_nat_entries: 1, total_conns: 11, bytes_in: bytes, bytes_out: 2 * bytes };
    let runtime = Arc::new(TargetRuntime::default());
    runtime.stats.lock().unwrap().by_rule_id = BTreeMap::from([(egress_target_rule_id(64002), count(1000))]);
    let p = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::new(cfg)), kernel_runtime: Some(runtime.clone()), ..ProcessManager::bare() });
    p.redistribute_workers();

    // No Egress NAT is in the kernel: the targets alone fill the list, the
    // idle one with zeros.
    let w = get(handle_list_egress_nat_stats, "/api/egress-nats/stats", &db.db, &p);
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let resp: EgressNATStatsListResponse = decode(&w);
    assert_eq!(resp.items.iter().map(|item| item.egress_nat_stats_report__egress_natid).collect::<Vec<_>>(), vec![hk, jp], "{}", w.body_string());
    assert_eq!(
        (resp.items[0].egress_id, resp.items[0].plugin_id.as_str(), resp.items[0].remark.as_str(), resp.items[0].out_interface.as_str()),
        (64001, "vpn_exit", "VPN hk", "veervpn1")
    );
    let item = &resp.items[1];
    assert_eq!((item.out_interface.as_str(), item.out_source_ip.as_str(), item.egress_id), ("veervpn2", "10.9.0.2", 64002));
    assert_eq!((item.parent_interface.as_str(), item.protocol.as_str(), item.nat_type.as_str()), ("", "", ""), "what the matched Egress NAT decides stays empty");
    assert_eq!((item.egress_nat_stats_report__active_conns, item.egress_nat_stats_report__nat_table_size, item.egress_nat_stats_report__total_conns), (2, 4, 11));
    assert_eq!((item.egress_nat_stats_report__bytes_in, item.egress_nat_stats_report__bytes_out), (1000, 2000));

    let w = get(handle_list_current_conns, "/api/stats/current-conns", &db.db, &p);
    assert_eq!(w.body_string(), format!("{{\"rules\":[],\"ranges\":[],\"sites\":[],\"egress_nats\":[{{\"egress_nat_id\":{jp},\"current_conns\":6,\"egress_id\":64002}}]}}\n"));

    // Two seconds later, next to an Egress NAT: speeds, and both sorts that
    // look at every item (by connections, by a field of the metadata).
    {
        let mut st = p.state.lock();
        st.kernel_stats.kernel_stats_at = GoTime::now().add(-GoDuration::from_secs(6));
        st.kernel_stats.kernel_stats_snapshot_at = GoTime::default();
        st.kernel.kernel_egress_nats.insert(nat, true);
        st.kernel.kernel_flow_owners.insert(33, KernelCandidateOwner { kind: WORKER_KIND_EGRESS_NAT.into(), id: nat });
    }
    runtime.stats.lock().unwrap().by_rule_id =
        BTreeMap::from([(egress_target_rule_id(64002), count(61000)), (33, KernelRuleStats { tcp_active_conns: 5, ..Default::default() })]);
    let list = |query: &str| -> EgressNATStatsListResponse { decode(&get(handle_list_egress_nat_stats, &format!("/api/egress-nats/stats?{query}"), &db.db, &p)) };
    let top = list("page_size=1&sort_key=current_conns&sort_asc=false");
    assert_eq!((top.total, top.items[0].egress_nat_stats_report__egress_natid, top.items[0].plugin_id.as_str()), (3, jp, "vpn_exit"));
    let speed = top.items[0].egress_nat_stats_report__speed_in;
    assert!((9000..=10000).contains(&speed), "60000 bytes in 6 s: {speed}");
    let by_exit = list("sort_key=out_interface");
    assert_eq!(by_exit.items.iter().map(|item| item.out_interface.as_str()).collect::<Vec<_>>(), vec!["veervpn1", "veervpn2", "vmbr0"]);
    let plain = by_exit.items.iter().find(|item| item.egress_nat_stats_report__egress_natid == nat).unwrap();
    assert_eq!((plain.parent_interface.as_str(), plain.egress_id, plain.plugin_id.as_str()), ("vmbr1", 0, ""));
    let body = get(handle_list_egress_nat_stats, "/api/egress-nats/stats?page_size=1", &db.db, &p).body_string();
    assert!(!body.contains("egress_id") && !body.contains("plugin_id") && !body.contains("remark"), "a plain Egress NAT keeps its fields: {body}");

    // The plugin drops its records: the next reconcile ends their entries.
    for key in ["hk", "jp"] {
        veer_store::delete_plugin_record(&db.db, "vpn_exit", crate::dataplane_policy::PLUGIN_EGRESS_TARGET_PLANS_RESOURCE_ID, key).unwrap();
    }
    p.redistribute_workers();
    assert_eq!(list("").total, 0);
    let w = get(handle_list_current_conns, "/api/stats/current-conns", &db.db, &p);
    assert!(w.body_string().contains("\"egress_nats\":[]"), "{}", w.body_string());
}

#[test]
fn handle_list_current_conns_returns_kernel_snapshot_error() {
    let db = open_test_db();
    let p = Arc::new(ProcessManager {
        kernel_runtime: Some(Arc::new(StatsRuntime { snapshot: empty_kernel_rule_stats_snapshot(), err: Some("snapshot failed".into()) })),
        ..ProcessManager::bare()
    });
    p.state.lock().kernel.kernel_rules.insert(1, true);
    let w = get(handle_list_current_conns, "/api/stats/current-conns", &db.db, &p);
    assert_eq!(w.code(), 500, "{}", w.body_string());
    assert!(w.body_string().contains("snapshot failed"), "{}", w.body_string());
}

#[test]
fn handle_list_current_conns_uses_shared_kernel_snapshot_instead_of_aggregate_cache() {
    let db = open_test_db();
    let rule_id = db_add_rule(&db.db, &rule("198.51.100.51", 15001, "203.0.113.51", 25001, "udp")).unwrap();
    let p = Arc::new(stats_pm(91, KernelRuleStats { udp_nat_entries: 7, ..Default::default() }, KernelCandidateOwner { kind: WORKER_KIND_RULE.into(), id: rule_id }));
    {
        let mut st = p.state.lock();
        st.kernel.kernel_rules.insert(rule_id, true);
        st.kernel_stats.kernel_rule_stats.insert(rule_id, RuleStatsReport { rule_id, nat_table_size: 1, ..Default::default() });
        st.kernel_stats.kernel_stats_at = GoTime::now();
    }
    let w = get(handle_list_current_conns, "/api/stats/current-conns", &db.db, &p);
    let resp: CurrentConnsResponse = decode(&w);
    assert_eq!(resp.rules.len(), 1);
    assert_eq!((resp.rules[0].rule_id, resp.rules[0].current_conns), (rule_id, 7));
}

#[cfg(feature = "sites")]
#[test]
fn handle_list_site_stats_is_sorted_and_never_null() {
    let w = call(|w, r, _, pm| handle_list_site_stats(w, r, pm), Request::new("GET", "/api/sites/stats", Vec::new()), None, Some(&pm()));
    assert_eq!(w.body_string(), "[]\n");
}

/// Go `stubKernelRuntimeViewRuntime`.
struct ViewRuntime;

impl KernelRuleRuntime for ViewRuntime {
    fn available(&self) -> (bool, String) {
        (true, "ok".into())
    }
    fn reconcile(&self, _rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        Ok(KernelRuleApplyResults::new())
    }
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        Ok(empty_kernel_rule_stats_snapshot())
    }
    fn maintain(&self) -> Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        BTreeMap::new()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

fn kernel_runtime(p: &Arc<ProcessManager>, target: &str, no_cache: bool) -> KernelRuntimeResponse {
    let mut r = Request::new("GET", target, Vec::new());
    if no_cache {
        r.header.set("Cache-Control", "no-cache");
    }
    let mut w = ResponseWriter::for_request(&r);
    handle_kernel_runtime(&mut w, &mut r, Some(p));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    decode(&w)
}

fn plan(fallback: &str) -> RuleDataplanePlan {
    RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_FALLBACK.into(), fallback_reason: fallback.into(), ..Default::default() }
}

#[test]
fn handle_kernel_runtime_includes_fallback_summary() {
    let profile = KernelAdaptiveMapProfile { total_memory_bytes: 4 << 30, flows_base_limit: 131072, nat_base_limit: 131072, egress_nat_auto_floor: 131072, ..Default::default() };
    crate::kernel_capacity::with_kernel_adaptive_map_profile_for_test(profile, || {
        let retry_at = GoTime::unix(1712200000, 0).utc();
        let snapshot_at = retry_at.add(GoDuration::SECOND * 15);
        let netlink_requested_at = retry_at.add(GoDuration::SECOND * 7);
        let attachment_heal_at = retry_at.add(GoDuration::SECOND * 9);
        let now = GoTime::now();
        let next_expiry = now.add(GoDuration::SECOND * 30);
        let clear_at = now.add(GoDuration::SECOND * 50);
        let cfg = Config {
            default_engine: RULE_ENGINE_AUTO.into(),
            kernel_engine_order: vec![KERNEL_ENGINE_TC.to_string()].into(),
            kernel_tcp_established_idle_timeout_seconds: 3600,
            experimental: [EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC, EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG, EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG_VERBOSE]
                .into_iter()
                .map(|k| (k.to_string(), true))
                .collect(),
            ..Default::default()
        };
        let p = Arc::new(ProcessManager { cfg: Some(Arc::new(cfg)), ..ProcessManager::bare() });
        {
            let mut st = p.state.lock();
            st.kernel.kernel_rules.insert(101, true);
            st.kernel.kernel_ranges.insert(202, true);
            let rr = &mut st.kernel_retry;
            rr.kernel_retry_count = 3;
            rr.last_kernel_retry_at = retry_at.clone();
            rr.last_kernel_retry_reason = "rules=2 ranges=1 reasons=tc retry=3".into();
            rr.kernel_incremental_retry_count = 2;
            rr.kernel_incremental_retry_fallback_count = 1;
            rr.last_kernel_incremental_retry_at = retry_at.add(GoDuration::SECOND * 5);
            rr.last_kernel_incremental_retry_result =
                "incremental retry recovered rule_owners=1 range_owners=0 entries=2 retained_rule_owners=3 retained_range_owners=1".into();
            rr.last_kernel_incremental_retry_matched_rule_owners = 4;
            rr.last_kernel_incremental_retry_matched_range_owners = 2;
            rr.last_kernel_incremental_retry_attempted_rule_owners = 2;
            rr.last_kernel_incremental_retry_attempted_range_owners = 1;
            rr.last_kernel_incremental_retry_retained_rule_owners = 3;
            rr.last_kernel_incremental_retry_retained_range_owners = 1;
            rr.last_kernel_incremental_retry_recovered_rule_owners = 1;
            rr.last_kernel_incremental_retry_recovered_range_owners = 0;
            rr.last_kernel_incremental_retry_cooldown_rule_owners = 2;
            rr.last_kernel_incremental_retry_cooldown_range_owners = 1;
            rr.last_kernel_incremental_retry_cooldown_summary = "neighbor=2,link=1".into();
            rr.last_kernel_incremental_retry_cooldown_scope = "rule_ids=301,303; range_ids=302".into();
            rr.last_kernel_incremental_retry_backoff_rule_owners = 1;
            rr.last_kernel_incremental_retry_backoff_range_owners = 1;
            rr.last_kernel_incremental_retry_backoff_summary = "neighbor=1,fdb=1".into();
            rr.last_kernel_incremental_retry_backoff_scope = "rule_ids=304; range_ids=305".into();
            rr.last_kernel_incremental_retry_backoff_max_failures = 2;
            rr.last_kernel_incremental_retry_backoff_max_delay = GoDuration::SECOND * 12;
            let nl = &mut st.kernel_netlink;
            let owner = |kind: &str, id: i64| KernelCandidateOwner { kind: kind.into(), id };
            nl.kernel_netlink_owner_retry_cooldown_until = BTreeMap::from([
                (owner(WORKER_KIND_RULE, 301), KernelNetlinkOwnerRetryCooldownState { until: next_expiry.clone(), source: "neighbor".into() }),
                (owner(WORKER_KIND_RANGE, 302), KernelNetlinkOwnerRetryCooldownState { until: clear_at.clone(), source: "fdb".into() }),
                (owner(WORKER_KIND_RULE, 303), KernelNetlinkOwnerRetryCooldownState { until: now.add(-(GoDuration::SECOND * 30)), source: "link".into() }),
            ]);
            nl.kernel_netlink_recover_pending = true;
            nl.kernel_netlink_recover_source = "neighbor,fdb".into();
            nl.kernel_netlink_recover_summary = "rules=1 ranges=1 reasons=fdb_missing=1,neighbor_missing=1".into();
            nl.kernel_netlink_recover_requested_at = netlink_requested_at.clone();
            let mut trigger = new_kernel_netlink_recovery_trigger("neighbor");
            trigger.add_interface_name("eno2");
            trigger.add_link_fdb_interface("vmbr1");
            trigger.add_backend_ip("198.51.100.31");
            trigger.add_backend_mac("02:00:5e:10:00:31");
            nl.kernel_netlink_recover_trigger = trigger;
            st.kernel.last_kernel_attachment_issue = "tc(active_entries=3)".into();
            st.kernel.kernel_attachment_heal_at = attachment_heal_at.clone();
            st.kernel.last_kernel_attachment_heal_summary = "tc(reattach=1 detach=0)".into();
            st.kernel.last_kernel_attachment_heal_error = "repair tc attachment on ifindex 7: link down".into();
            st.kernel_stats.kernel_stats_snapshot_at = snapshot_at.clone();
            st.kernel_stats.kernel_stats_last_duration = GoDuration::MILLISECOND * 125;
            st.plans.rule_plans.insert(1, plan(r#"xdp: skip; tc: resolve outbound path on "vmbr1": no forwarding database entry matched the backend MAC"#));
            st.plans.rule_plans.insert(2, plan("xdp: skip; tc: verifier rejected program"));
            st.plans.range_plans.insert(3, plan(r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 192.0.2.10 on "eno1"; tc: skipped"#));
        }
        let resp = kernel_runtime(&p, "/api/kernel/runtime", false);
        assert_eq!(resp.default_engine, RULE_ENGINE_AUTO);
        assert!(resp.kernel_helper_module.name == "veer_kfuncs" && resp.kernel_helper_module.compiled == crate::kernel_module_status::OPTIONAL_KERNEL_MODULE_COMPILED);
        assert_eq!(resp.configured_order.as_slice(), [KERNEL_ENGINE_TC.to_string()]);
        assert!(resp.traffic_stats && resp.tc_diagnostics && resp.tc_diagnostics_verbose);
        assert_eq!((resp.kernel_tcp_established_idle_timeout_seconds, resp.kernel_tcp_established_idle_timeout_mode.as_str()), (3600, KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MODE_FIXED));
        assert_eq!((resp.kernel_map_profile.as_str(), resp.kernel_map_total_memory_bytes), (KERNEL_ADAPTIVE_MAP_PROFILE_MEDIUM, 4 << 30));
        assert_eq!(
            (resp.kernel_rules_map_base_limit, resp.kernel_flows_map_base_limit, resp.kernel_nat_map_base_limit, resp.kernel_egress_nat_auto_floor),
            (KERNEL_RULES_MAP_BASE_LIMIT, 131072, 131072, 131072)
        );
        assert_eq!(
            (resp.kernel_rules_map_capacity_mode.as_str(), resp.kernel_flows_map_capacity_mode.as_str(), resp.kernel_nat_map_capacity_mode.as_str()),
            ("adaptive", "adaptive", "adaptive")
        );
        assert_eq!((resp.active_rule_count, resp.active_range_count), (1, 1));
        assert_eq!((resp.kernel_fallback_rule_count, resp.kernel_fallback_range_count), (2, 1));
        assert_eq!((resp.transient_fallback_rule_count, resp.transient_fallback_range_count), (1, 1));
        assert!(resp.retry_pending);
        assert_eq!(resp.kernel_retry_count, 3);
        assert!(resp.last_kernel_retry_at.equal(&retry_at));
        assert_eq!(resp.last_kernel_retry_reason, "rules=2 ranges=1 reasons=tc retry=3");
        assert_eq!((resp.kernel_incremental_retry_count, resp.kernel_incremental_retry_fallback_count), (2, 1));
        assert_eq!((resp.cooldown_rule_owner_count, resp.cooldown_range_owner_count, resp.cooldown_summary.as_str()), (1, 1, "neighbor=1,fdb=1"));
        assert!(resp.cooldown_next_expiry_at.equal(&next_expiry) && resp.cooldown_clear_at.equal(&clear_at));
        assert!(resp.last_kernel_incremental_retry_at.equal(&retry_at.add(GoDuration::SECOND * 5)));
        assert!(!resp.last_kernel_incremental_retry_result.is_empty());
        assert_eq!((resp.last_kernel_incremental_retry_matched_rule_owners, resp.last_kernel_incremental_retry_matched_range_owners), (4, 2));
        assert_eq!((resp.last_kernel_incremental_retry_attempted_rule_owners, resp.last_kernel_incremental_retry_attempted_range_owners), (2, 1));
        assert_eq!((resp.last_kernel_incremental_retry_retained_rule_owners, resp.last_kernel_incremental_retry_retained_range_owners), (3, 1));
        assert_eq!((resp.last_kernel_incremental_retry_recovered_rule_owners, resp.last_kernel_incremental_retry_recovered_range_owners), (1, 0));
        assert_eq!((resp.last_kernel_incremental_retry_cooldown_rule_owners, resp.last_kernel_incremental_retry_cooldown_range_owners), (2, 1));
        assert_eq!(resp.last_kernel_incremental_retry_cooldown_summary, "neighbor=2,link=1");
        assert_eq!(resp.last_kernel_incremental_retry_cooldown_scope, "rule_ids=301,303; range_ids=302");
        assert_eq!((resp.last_kernel_incremental_retry_backoff_rule_owners, resp.last_kernel_incremental_retry_backoff_range_owners), (1, 1));
        assert_eq!(resp.last_kernel_incremental_retry_backoff_summary, "neighbor=1,fdb=1");
        assert_eq!(resp.last_kernel_incremental_retry_backoff_scope, "rule_ids=304; range_ids=305");
        assert_eq!((resp.last_kernel_incremental_retry_backoff_max_failures, resp.last_kernel_incremental_retry_backoff_max_delay_ms), (2, 12000));
        assert!(resp.kernel_netlink_recover_pending);
        assert_eq!(resp.kernel_netlink_recover_source, "neighbor,fdb");
        assert_eq!(resp.kernel_netlink_recover_summary, "rules=1 ranges=1 reasons=fdb_missing=1,neighbor_missing=1");
        assert!(resp.kernel_netlink_recover_requested_at.equal(&netlink_requested_at));
        assert_eq!(resp.kernel_netlink_recover_trigger_summary, "if=eno2; fdb_if=vmbr1; backend_ip=198.51.100.31; backend_mac=02:00:5e:10:00:31");
        assert_eq!(resp.last_kernel_attachment_issue, "tc(active_entries=3)");
        assert!(resp.last_kernel_attachment_heal_at.equal(&attachment_heal_at));
        assert_eq!(resp.last_kernel_attachment_heal_summary, "tc(reattach=1 detach=0)");
        assert_eq!(resp.last_kernel_attachment_heal_error, "repair tc attachment on ifindex 7: link down");
        assert!(resp.last_stats_snapshot_at.equal(&snapshot_at));
        assert_eq!(resp.last_stats_snapshot_ms, 125);
        assert!(!resp.transient_fallback_summary.is_empty());
    });
}

#[test]
fn handle_kernel_runtime_pressure_fallback_does_not_set_retry_pending() {
    let cfg = Config { default_engine: RULE_ENGINE_AUTO.into(), kernel_engine_order: vec![KERNEL_ENGINE_TC.to_string()].into(), ..Default::default() };
    let p = Arc::new(ProcessManager { cfg: Some(Arc::new(cfg)), ..ProcessManager::bare() });
    p.state.lock().plans.rule_plans.insert(
        1,
        plan("kernel dataplane pressure: flows 242000/262144 (92.3%) exceeded 92% high watermark, routing new sessions back to userspace until usage drops below 85%"),
    );
    let resp = kernel_runtime(&p, "/api/kernel/runtime", false);
    assert_eq!((resp.transient_fallback_rule_count, resp.transient_fallback_range_count), (0, 0));
    assert!(resp.transient_fallback_summary.is_empty() && !resp.retry_pending);
}

#[test]
fn handle_dismiss_kernel_runtime_note_persists_across_refresh_and_rejects_blank_key() {
    let p = pm();
    kernel_runtime(&p, "/api/kernel/runtime", false);
    let dismiss = |body: &str| {
        let mut r = raw_request("POST", "/api/kernel/runtime/dismiss-note", body);
        let mut w = ResponseWriter::for_request(&r);
        handle_dismiss_kernel_runtime_note(&mut w, &mut r, Some(&p));
        w
    };
    let w = dismiss(r#"{"key":"attachment_issue|tc(active_entries=3)"}"#);
    assert_eq!((w.code(), w.body_string().as_str()), (200, "{\"dismissed_note_keys\":[\"attachment_issue|tc(active_entries=3)\"]}\n"));
    let resp = kernel_runtime(&p, "/api/kernel/runtime", false);
    assert_eq!(resp.dismissed_note_keys.as_slice(), ["attachment_issue|tc(active_entries=3)".to_string()]);
    let w = dismiss(r#"{"key":"   "}"#);
    assert_eq!((w.code(), w.body_string().as_str()), (400, "{\"error\":\"key is required\"}\n"));
    let w = dismiss(r#"{"key":"x","other":1}"#);
    assert_eq!((w.code(), w.body_string().as_str()), (400, "{\"error\":\"invalid request body\"}\n"));
}

#[test]
fn handle_kernel_runtime_uses_shared_snapshot_cache() {
    let p = Arc::new(ProcessManager {
        cfg: Some(Arc::new(Config { default_engine: RULE_ENGINE_AUTO.into(), ..Default::default() })),
        kernel_runtime: Some(Arc::new(ViewRuntime)),
        ..ProcessManager::bare()
    });
    {
        let mut st = p.state.lock();
        st.kernel.kernel_rules.insert(101, true);
        st.plans.rule_plans.insert(201, plan("initial fallback"));
        st.kernel_retry.kernel_retry_count = 1;
        st.kernel_retry.last_kernel_retry_reason = "initial retry".into();
    }
    let first = kernel_runtime(&p, "/api/kernel/runtime", false);
    assert_eq!((first.active_rule_count, first.kernel_fallback_rule_count, first.kernel_retry_count), (1, 1, 1));
    {
        let mut st = p.state.lock();
        st.kernel.kernel_rules.insert(102, true);
        st.plans.rule_plans.clear();
        st.kernel_retry.kernel_retry_count = 2;
        st.kernel_retry.last_kernel_retry_reason = "updated retry".into();
    }
    let cached = kernel_runtime(&p, "/api/kernel/runtime", false);
    assert_eq!(
        (cached.active_rule_count, cached.kernel_fallback_rule_count, cached.kernel_retry_count, cached.last_kernel_retry_reason.as_str()),
        (first.active_rule_count, first.kernel_fallback_rule_count, first.kernel_retry_count, first.last_kernel_retry_reason.as_str())
    );
    let fresh = kernel_runtime(&p, "/api/kernel/runtime?refresh=1", true);
    assert_eq!((fresh.active_rule_count, fresh.kernel_fallback_rule_count, fresh.kernel_retry_count), (2, 0, 2));
    assert_eq!(fresh.last_kernel_retry_reason, "updated retry");
}

// ---- api_workers_test.go ----

fn workers(db: &Db, p: &Arc<ProcessManager>) -> WorkerListResponse {
    let w = get(handle_list_workers, "/api/workers", db, p);
    assert_eq!(w.code(), 200, "{}", w.body_string());
    decode(&w)
}

#[test]
fn handle_list_workers_includes_detailed_reconcile_status() {
    let db = open_test_db();
    let p = Arc::new(ProcessManager { binary_hash: "deadbeefcafebabe".into(), ..ProcessManager::bare() });
    {
        let mut st = p.state.lock();
        st.reconcile.desired_generation = 4;
        st.reconcile.applied_generation = 3;
        st.reconcile.reconcile_last_error = "dataplane apply failed".into();
        st.reconcile.reconcile_retry_count = 2;
        st.plugin_reconcile.plugin_reconcile_last_error = "plugin apply failed".into();
        st.plugin_reconcile.plugin_reconcile_retry_count = 3;
    }
    let resp = workers(&db.db, &p);
    let d = &resp.dataplane;
    assert!(d.status == "error" && d.desired_generation == 4 && d.applied_generation == 3 && d.retry_count == 2 && d.last_error.contains("dataplane apply failed"), "{d:?}");
    let pl = &resp.plugins;
    assert!(pl.status == "error" && pl.retry_count == 3 && pl.last_error.contains("plugin apply failed"), "{pl:?}");
    assert_eq!(resp.workers.len(), 0);
    assert!(!resp.workers.is_nil(), "workers is never null");
}

fn kernel_egress_pm(id: i64) -> Arc<ProcessManager> {
    let p = Arc::new(ProcessManager { binary_hash: "deadbeefcafebabe".into(), ..ProcessManager::bare() });
    {
        let mut st = p.state.lock();
        st.kernel.kernel_egress_nats.insert(id, true);
        st.plans.egress_nat_plans.insert(id, RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() });
        st.kernel.kernel_egress_nat_engines.insert(id, KERNEL_ENGINE_TC.into());
    }
    p
}

#[test]
fn handle_list_workers_includes_egress_nat_worker() {
    let db = open_test_db();
    let enabled_id = db_add_egress_nat(&db.db, &egress("vmbr1", "tap100i0", "vmbr0", "198.51.100.30", "tcp+udp", EGRESS_NAT_TYPE_FULL_CONE)).unwrap();
    let mut disabled = egress("vmbr2", "tap200i0", "vmbr0", "198.51.100.31", "udp", EGRESS_NAT_TYPE_SYMMETRIC);
    disabled.enabled = false;
    db_add_egress_nat(&db.db, &disabled).unwrap();
    let resp = workers(&db.db, &kernel_egress_pm(enabled_id));
    assert_eq!(resp.workers.len(), 1);
    let worker = &resp.workers[0];
    assert_eq!((worker.kind.as_str(), worker.status.as_str(), worker.egress_nat_count, worker.egress_nats.len()), (WORKER_KIND_EGRESS_NAT, "running", 1, 1));
    let item = &worker.egress_nats[0];
    assert_eq!((item.egress_nat_id, item.effective_kernel_engine.as_str(), item.egress_nat_nat_type.as_str()), (enabled_id, KERNEL_ENGINE_TC, EGRESS_NAT_TYPE_FULL_CONE));
}

#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn handle_list_workers_includes_managed_network_auto_egress_nat_worker() {
    let _guard = crate::egress_nat::egress_nat_test_hook_guard();
    crate::egress_nat::set_load_interface_infos_for_egress_nat_tests(Some(Arc::new(|| {
        let info = |name: &str, parent: &str, kind: &str| InterfaceInfo { name: name.into(), parent: parent.into(), kind: kind.into(), ..Default::default() };
        Ok(vec![info("eno1", "", "device"), info("vmbr1", "", "bridge"), info("tap100i0", "vmbr1", "tap")])
    })));
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::egress_nat::set_load_interface_infos_for_egress_nat_tests(None);
        }
    }
    let _restore = Restore;
    let db = open_test_db();
    let network = ManagedNetwork {
        name: "managed-net".into(),
        bridge_mode: veer_managednet::BRIDGE_MODE_EXISTING.into(),
        bridge: "vmbr1".into(),
        uplink_interface: "eno1".into(),
        auto_egress_nat: true,
        enabled: true,
        ..Default::default()
    };
    let network_id = db_add_managed_network(&db.db, &network).unwrap();
    let synthetic = managed_network_synthetic_id("egress_nat", network_id, &network.bridge);
    let resp = workers(&db.db, &kernel_egress_pm(synthetic));
    assert_eq!(resp.workers.len(), 1);
    let worker = &resp.workers[0];
    assert_eq!((worker.kind.as_str(), worker.status.as_str(), worker.egress_nat_count), (WORKER_KIND_EGRESS_NAT, "running", 1));
    let item = &worker.egress_nats[0];
    assert_eq!(item.egress_nat_id, synthetic);
    assert_eq!((item.egress_nat__parent_interface.as_str(), item.egress_nat__out_interface.as_str()), ("vmbr1", "eno1"));
    assert_eq!((item.egress_nat__protocol.as_str(), item.egress_nat_nat_type.as_str()), ("tcp+udp+icmp", EGRESS_NAT_TYPE_SYMMETRIC));
    assert_eq!(item.effective_kernel_engine, KERNEL_ENGINE_TC);
}

#[cfg(feature = "sites")]
#[test]
fn handle_list_workers_includes_shared_proxy_enabled_site_count() {
    let db = open_test_db();
    let mut disabled = site("c.example.com", "127.0.0.1", 8081, 0);
    disabled.enabled = false;
    for s in [site("a.example.com", "127.0.0.1", 8080, 0), site("b.example.com", "127.0.0.1", 0, 8443), disabled] {
        db_add_site(&db.db, &s).unwrap();
    }
    let p = Arc::new(ProcessManager { binary_hash: "proxyhash".into(), ..ProcessManager::bare() });
    p.state.lock().workers.shared_proxy = Some(WorkerInfo { kind: crate::procmgr::WORKER_KIND_SHARED.into(), running: true, binary_hash: "proxyhash".into(), ..Default::default() });
    let resp = workers(&db.db, &p);
    assert_eq!(resp.workers.len(), 1);
    let worker = &resp.workers[0];
    assert_eq!((worker.kind.as_str(), worker.status.as_str(), worker.site_count), (crate::procmgr::WORKER_KIND_SHARED, "running", 2));
}

#[test]
fn handle_list_workers_includes_kernel_rules_from_enabled_id_query() {
    let db = open_test_db();
    let enabled_id = db_add_rule(&db.db, &Rule { remark: "enabled".into(), tag: "prod".into(), ..rule("198.51.100.10", 443, "203.0.113.10", 8443, "tcp") }).unwrap();
    let disabled_id =
        db_add_rule(&db.db, &Rule { remark: "disabled".into(), tag: "prod".into(), enabled: false, ..rule("198.51.100.11", 443, "203.0.113.11", 8443, "tcp") }).unwrap();
    let p = Arc::new(ProcessManager { binary_hash: "kernelhash".into(), ..ProcessManager::bare() });
    {
        let mut st = p.state.lock();
        st.kernel.kernel_rules.extend([(enabled_id, true), (disabled_id, true)]);
        st.plans.rule_plans.insert(enabled_id, RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() });
        st.kernel.kernel_rule_engines.insert(enabled_id, KERNEL_ENGINE_TC.into());
    }
    let resp = workers(&db.db, &p);
    assert_eq!(resp.workers.len(), 1);
    let worker = &resp.workers[0];
    assert_eq!((worker.kind.as_str(), worker.rule_count, worker.rules.len()), ("kernel", 1, 1));
    assert_eq!((worker.rules[0].rule_id, worker.rules[0].status.as_str()), (enabled_id, "running"));
}

#[test]
fn handle_list_workers_and_rules_include_userspace_rule_runtime_error() {
    let db = open_test_db();
    let rule_id = db_add_rule(&db.db, &Rule { remark: "failed-rule".into(), ..rule("0.0.0.0", 53333, "192.0.2.10", 53333, "tcp+udp") }).unwrap();
    let rules = db_get_rules(&db.db).unwrap();
    let runtime_err = "all bindings failed: tcp listen 0.0.0.0:53333: bind: address already in use";
    let p = Arc::new(ProcessManager { binary_hash: "workerhash".into(), ..ProcessManager::bare() });
    p.state.lock().workers.rule_workers.insert(
        0,
        WorkerInfo {
            kind: WORKER_KIND_RULE.into(),
            errored: true,
            binary_hash: "workerhash".into(),
            rules,
            failed_rules: BTreeMap::from([(rule_id, true)]),
            rule_errors: BTreeMap::from([(rule_id, runtime_err.to_string())]),
            last_error: "all 1 rule bindings failed".into(),
            ..Default::default()
        },
    );
    let resp = workers(&db.db, &p);
    assert_eq!(resp.workers.len(), 1);
    let worker = &resp.workers[0];
    assert_eq!((worker.status.as_str(), worker.last_error.as_str(), worker.rules.len()), ("error", "all 1 rule bindings failed", 1));
    assert_eq!((worker.rules[0].status.as_str(), worker.rules[0].runtime_error.as_str()), ("error", runtime_err));

    let w = get(handle_list_rules, "/api/rules", &db.db, &p);
    let items: Vec<RuleStatus> = decode(&w);
    assert_eq!(items.len(), 1);
    assert_eq!((items[0].status.as_str(), items[0].runtime_error.as_str()), ("error", runtime_err));
}

#[test]
fn handle_list_rules_includes_transparent_routing_runtime_error() {
    let _serial = crate::runtime_support::TRANSPARENT_ERROR_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let db = open_test_db();
    let transparent = Rule { transparent: true, ..rule("0.0.0.0", 53333, "192.0.2.10", 53333, "tcp") };
    db_add_rule(&db.db, &transparent).unwrap();
    let runtime_err = "transparent routing setup failed: iptables not found";
    crate::runtime_support::set_transparent_routing_last_error_provider(Some(Arc::new(move || Some(runtime_err.to_string()))));
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::runtime_support::set_transparent_routing_last_error_provider(None);
        }
    }
    let _restore = Restore;
    let p = pm();
    p.state.lock().workers.rule_workers.insert(0, WorkerInfo { kind: WORKER_KIND_RULE.into(), running: true, rules: vec![Rule { id: 1, ..transparent }], ..Default::default() });
    let w = get(handle_list_rules, "/api/rules", &db.db, &p);
    let items: Vec<RuleStatus> = decode(&w);
    assert_eq!(items.len(), 1);
    assert_eq!((items[0].status.as_str(), items[0].runtime_error.as_str()), ("running", runtime_err));
}

#[test]
fn handle_list_workers_and_ranges_include_userspace_range_runtime_error() {
    let db = open_test_db();
    let range_id = db_add_range(&db.db, &PortRange { remark: "failed-range".into(), ..port_range("0.0.0.0", 61000, 61000, "192.0.2.20", 61000, "tcp+udp") }).unwrap();
    let ranges = db_get_ranges(&db.db).unwrap();
    let runtime_err = "all 2 port bindings failed: tcp listen 0.0.0.0:61000: bind: address already in use";
    let p = Arc::new(ProcessManager { binary_hash: "rangehash".into(), ..ProcessManager::bare() });
    p.state.lock().workers.range_workers.insert(
        0,
        WorkerInfo {
            kind: WORKER_KIND_RANGE.into(),
            errored: true,
            binary_hash: "rangehash".into(),
            ranges,
            failed_ranges: BTreeMap::from([(range_id, true)]),
            range_errors: BTreeMap::from([(range_id, runtime_err.to_string())]),
            last_error: "all 1 port range bindings failed".into(),
            ..Default::default()
        },
    );
    let resp = workers(&db.db, &p);
    assert_eq!(resp.workers.len(), 1);
    let worker = &resp.workers[0];
    assert_eq!((worker.last_error.as_str(), worker.ranges.len()), ("all 1 port range bindings failed", 1));
    assert_eq!((worker.ranges[0].status.as_str(), worker.ranges[0].runtime_error.as_str()), ("error", runtime_err));

    let w = get(handle_list_ranges, "/api/ranges", &db.db, &p);
    let items: Vec<PortRangeStatus> = decode(&w);
    assert_eq!(items.len(), 1);
    assert_eq!((items[0].status.as_str(), items[0].runtime_error.as_str()), ("error", runtime_err));
}

#[test]
fn handle_list_workers_pages_and_maps_draining_workers() {
    let db = open_test_db();
    let r1 = Rule { id: 1, ..rule("0.0.0.0", 1001, "192.0.2.1", 1, "tcp") };
    let r2 = Rule { id: 2, enabled: false, ..rule("0.0.0.0", 1002, "192.0.2.1", 2, "tcp") };
    let p = Arc::new(ProcessManager { binary_hash: "h".into(), ..ProcessManager::bare() });
    {
        let mut st = p.state.lock();
        st.workers.rule_workers.insert(3, WorkerInfo { kind: WORKER_KIND_RULE.into(), worker_index: 3, running: true, rules: vec![r1.clone(), r2.clone()], ..Default::default() });
        st.workers.rule_workers.insert(5, WorkerInfo { kind: WORKER_KIND_RULE.into(), worker_index: 5, ..Default::default() });
        st.workers.draining_workers.push(WorkerInfo {
            kind: WORKER_KIND_RULE.into(),
            worker_index: 9,
            draining: true,
            rules: vec![r1.clone()],
            active_rule_ids: vec![1, 77],
            ..Default::default()
        });
        st.workers.draining_workers.push(WorkerInfo { kind: WORKER_KIND_RULE.into(), worker_index: 8, rules: vec![r1], ..Default::default() });
    }
    let resp = workers(&db.db, &p);
    let summary: Vec<(String, i64, String)> = resp.workers.iter().map(|w| (w.kind.clone(), w.index, w.status.clone())).collect();
    assert_eq!(summary, [("rule".to_string(), 3, "running".to_string()), ("rule".to_string(), 3, "draining".to_string())]);
    assert_eq!(resp.workers[0].rules.iter().map(|r| r.status.as_str()).collect::<Vec<_>>(), ["running", "disabled"]);
    assert_eq!(resp.workers[1].rules[0].status, "running");
    let w = get(handle_list_workers, "/api/workers?page=5&page_size=1", &db.db, &p);
    let paged: WorkerListResponse = decode(&w);
    assert_eq!((paged.page, paged.page_size, paged.total, paged.workers.len()), (2, 1, 2, 1));
    assert_eq!(paged.workers[0].status, "draining");
    let w = get(handle_list_workers, "/api/workers?page=x&page_size=-3", &db.db, &p);
    let all: WorkerListResponse = decode(&w);
    assert_eq!((all.page, all.page_size, all.total), (1, 2, 2));
}

// ---- writes ----

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn rule_writes_round_trip_through_the_handlers() {
    let db = open_test_db();
    let p = pm();
    let w = call(handle_add_rule, raw_request("POST", "/api/rules", r#"{"IN_IP":" 0.0.0.0 ","in_port":8080,"out_ip":"192.0.2.10","out_port":80,"enabled":false,"remark":" web "}"#), Some(&db.db), Some(&p));
    assert_eq!(w.code(), 200, "{}", w.body_string());
    assert_eq!(
        w.body_string(),
        "{\"id\":1,\"in_interface\":\"\",\"in_ip\":\"0.0.0.0\",\"in_port\":8080,\"out_interface\":\"\",\"out_ip\":\"192.0.2.10\",\"out_source_ip\":\"\",\"out_port\":80,\"protocol\":\"tcp\",\"remark\":\"web\",\"tag\":\"\",\"enabled\":true,\"transparent\":false,\"engine_preference\":\"auto\"}\n"
    );
    let w = call(handle_add_rule, raw_request("POST", "/api/rules", r#"{"in_ip":"0.0.0.0","in_port":8080,"out_ip":"192.0.2.11","out_port":81}"#), Some(&db.db), Some(&p));
    assert_eq!(w.code(), 400);
    let resp: RuleValidateResponse = decode(&w);
    assert_eq!(resp.error, "create[1] in_port: listener conflicts with rule #1 * 0.0.0.0:8080 [TCP]");
    assert_eq!(resp.create.len(), 1);
    let w = call(handle_update_rule, raw_request("PUT", "/api/rules", r#"{"id":9,"in_ip":"0.0.0.0","in_port":8081,"out_ip":"192.0.2.10","out_port":80}"#), Some(&db.db), Some(&p));
    assert_eq!(w.code(), 404, "{}", w.body_string());
    let w = call(handle_toggle_rule, Request::new("POST", "/api/rules/toggle?id=1", Vec::new()), Some(&db.db), Some(&p));
    assert_eq!(w.body_string(), "{\"enabled\":false,\"id\":1}\n");
    let w = call(handle_toggle_rule, Request::new("GET", "/api/rules/toggle?id=1", Vec::new()), Some(&db.db), Some(&p));
    assert_eq!((w.code(), w.body_string().as_str()), (405, "method not allowed\n"));
    let w = call(
        handle_batch_rules,
        raw_request("POST", "/api/rules/batch", r#"{"delete_ids":[1,1,5],"create":[{"in_ip":"::","in_port":53,"out_ip":"2001:db8::1","out_port":53,"protocol":"UDP"}]}"#),
        Some(&db.db),
        Some(&p),
    );
    assert_eq!(w.code(), 200, "{}", w.body_string());
    assert!(w.body_string().contains("\"deleted_ids\":[1]") && w.body_string().contains("\"protocol\":\"udp\""), "{}", w.body_string());
    let w = call(handle_delete_rule, Request::new("DELETE", "/api/rules?id=2", Vec::new()), Some(&db.db), Some(&p));
    assert_eq!(w.body_string(), "{\"status\":\"deleted\"}\n");
    // Each write ran a reconcile of a new generation (the bare manager has no
    // database, so each one failed; the API answers anyway).
    assert!(p.state.lock().reconcile.desired_generation >= 4);
}

// ---- plugin_forward_rule_plan_test.go ----

fn write_forward_rule_plan_plugin_for_test(plugins_dir: &std::path::Path, id: &str) {
    crate::plugin_control_runtime::test_support::write_test_plugin(
        plugins_dir,
        id,
        &format!(
            r#"{{"api_version":"v1","id":"{id}","name":"Rule Orchestrator","version":"0.1.0","kind":"control",
  "resources":[{{"id":"forward_rule_plans","methods":["list","get","create","update","delete"],"runtime_update":"manual"}}]}}"#
        ),
    );
}

/// The plan names an interface of this machine for both sides, as a build that
/// forwards in the kernel only wants it. Only Linux lists the interfaces.
fn insert_plugin_forward_rule_plan_for_test(db: &Db, plugin_id: &str, key: &str, data_json: &str, enabled: bool) {
    let (interfaces, _) = crate::api_validation::load_host_validation_data().unwrap();
    let data_json = match interfaces.first() {
        Some(name) => format!(r#"{{"in_interface":"{name}","out_interface":"{name}",{}"#, data_json.strip_prefix('{').unwrap()),
        None => data_json.into(),
    };
    veer_store::add_plugin_record(
        db,
        &veer_store::PluginRecord {
            plugin_id: plugin_id.into(),
            resource_id: crate::plugin_forward_rule_plan::PLUGIN_FORWARD_RULE_PLANS_RESOURCE_ID.into(),
            record_key: key.into(),
            data_json,
            enabled,
            ..Default::default()
        },
    )
    .unwrap();
}

fn plugin_cfg(dir: &std::path::Path, plugins_enabled: Option<bool>, default_engine: &str) -> Config {
    crate::plugin_control_runtime::test_support::plugins_enabled_test_config(Config {
        plugins_dir: dir.to_string_lossy().into_owned(),
        plugins_enabled_setting: plugins_enabled.map(Box::new),
        default_engine: default_engine.into(),
        ..Default::default()
    })
}

#[cfg_attr(not(any(feature = "userspace-forward", target_os = "linux")), ignore = "needs the host's interfaces or userspace forwarding")]
#[test]
fn plugin_forward_rule_plan_compiles_active_plugin_record() {
    let dir = crate::db::test_support::TempDir::new();
    write_forward_rule_plan_plugin_for_test(&dir.0, "forward_orchestrator");
    let db = open_test_db();
    insert_plugin_forward_rule_plan_for_test(
        &db.db,
        "forward_orchestrator",
        "web",
        r#"{"enabled":true,"in_ip":"0.0.0.0","in_port":18080,"out_ip":"198.51.100.10","out_port":80,"protocol":"tcp+udp","remark":"generated-web","tag":"plugin","engine_preference":"kernel"}"#,
        true,
    );
    let mut next_id = 1;
    let cfg = plugin_cfg(&dir.0, None, "");
    let (rules, warnings) = crate::plugin_forward_rule_plan::load_plugin_forward_rules_with_catalog(&db.db, Some(&cfg), None, &[], &[], &[], &mut next_id).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(rules.len(), 1, "{rules:?}");
    let rule = &rules[0];
    assert!(rule.id > 0);
    assert!(
        rule.in_ip == "0.0.0.0" && rule.in_port == 18080 && rule.out_ip == "198.51.100.10" && rule.out_port == 80 && rule.protocol == "tcp+udp" && rule.engine_preference == RULE_ENGINE_KERNEL && rule.enabled,
        "{rule:?}"
    );
    assert_eq!(rule.kernel_owner_key, crate::plugin_forward_rule_plan::plugin_forward_rule_owner_key("forward_orchestrator", "web"));
}

#[cfg_attr(not(any(feature = "userspace-forward", target_os = "linux")), ignore = "needs the host's interfaces or userspace forwarding")]
#[test]
fn plugin_forward_rule_plan_requires_active_plugin_and_no_conflict() {
    let dir = crate::db::test_support::TempDir::new();
    write_forward_rule_plan_plugin_for_test(&dir.0, "forward_orchestrator");
    let db = open_test_db();
    insert_plugin_forward_rule_plan_for_test(&db.db, "forward_orchestrator", "web", r#"{"enabled":true,"in_ip":"0.0.0.0","in_port":18080,"out_ip":"198.51.100.10","out_port":80,"protocol":"tcp"}"#, true);
    let load = |cfg: &Config, existing: &[Rule], next_id: i64| {
        let mut next_id = next_id;
        crate::plugin_forward_rule_plan::load_plugin_forward_rules_with_catalog(&db.db, Some(cfg), None, existing, &[], &[], &mut next_id).unwrap()
    };
    let (rules, warnings) = load(&plugin_cfg(&dir.0, Some(false), ""), &[], 1);
    assert!(rules.is_empty() && warnings.is_empty(), "disabled plugins: {rules:?} {warnings:?}");
    veer_store::set_plugin_enabled(&db.db, "forward_orchestrator", false).unwrap();
    let (rules, warnings) = load(&plugin_cfg(&dir.0, Some(true), ""), &[], 1);
    assert!(rules.is_empty() && warnings.is_empty(), "plugin-state disabled: {rules:?} {warnings:?}");
    veer_store::set_plugin_enabled(&db.db, "forward_orchestrator", true).unwrap();
    let explicit = Rule { id: 7, ..rule("0.0.0.0", 18080, "203.0.113.7", 8080, "tcp") };
    let (rules, warnings) = load(&plugin_cfg(&dir.0, None, ""), &[explicit], 8);
    assert!(rules.is_empty(), "{rules:?}");
    assert!(warnings.first().is_some_and(|w| w.contains("listener conflicts")), "{warnings:?}");
}

/// Go `pluginRuntimeApplyTestRuntime`: a kernel runtime that supports every
/// rule and records the last reconcile.
#[derive(Default)]
struct RecordingKernelRuntime {
    last_rules: StdMutex<Vec<Rule>>,
    assignments: StdMutex<BTreeMap<i64, String>>,
}

impl KernelRuleRuntime for RecordingKernelRuntime {
    fn available(&self) -> (bool, String) {
        (true, "ok".into())
    }
    fn reconcile(&self, rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        *self.last_rules.lock().unwrap() = rules.to_vec();
        *self.assignments.lock().unwrap() = rules.iter().map(|rule| (rule.id, KERNEL_ENGINE_TC.to_string())).collect();
        let mut results = KernelRuleApplyResults::new();
        for rule in rules {
            results.insert(rule.id, crate::kernel_runtime::KernelRuleApplyResult { running: true, engine: KERNEL_ENGINE_TC.into(), ..Default::default() });
        }
        Ok(results)
    }
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        Ok(empty_kernel_rule_stats_snapshot())
    }
    fn maintain(&self) -> Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        self.assignments.lock().unwrap().clone()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
    fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
        Some(self)
    }
}

impl KernelRuleSupportRuntime for RecordingKernelRuntime {
    fn supports_rule(&self, _rule: &Rule) -> (bool, String) {
        (true, String::new())
    }
}

fn forward_plan_pm(db: &Db, cfg: Config, runtime: Arc<RecordingKernelRuntime>) -> Arc<ProcessManager> {
    Arc::new(ProcessManager { db: Some(db.clone()), cfg: Some(Arc::new(cfg)), kernel_runtime: Some(runtime), ..ProcessManager::bare() })
}

#[cfg_attr(not(any(feature = "userspace-forward", target_os = "linux")), ignore = "needs the host's interfaces or userspace forwarding")]
#[test]
fn plugin_forward_rule_plan_redistributes_to_kernel_runtime() {
    let dir = crate::db::test_support::TempDir::new();
    write_forward_rule_plan_plugin_for_test(&dir.0, "forward_orchestrator");
    let cfg = plugin_cfg(&dir.0, None, RULE_ENGINE_KERNEL);
    let plugin = crate::plugin_control_runtime::test_support::load_test_plugin_by_id(&Arc::new(cfg.clone()), "forward_orchestrator");
    let plugin = crate::plugin_control_runtime::test_support::plugin_with_runtime_surface_for_test(&plugin);
    let resource = plugin.resources.iter().find(|r| r.id == "forward_rule_plans").cloned().expect("forward_rule_plans resource");
    let db = open_test_db();
    insert_plugin_forward_rule_plan_for_test(
        &db.db,
        "forward_orchestrator",
        "web",
        r#"{"enabled":true,"in_ip":"0.0.0.0","in_port":18080,"out_ip":"198.51.100.10","out_port":80,"protocol":"tcp","engine_preference":"kernel"}"#,
        true,
    );
    let runtime = Arc::new(RecordingKernelRuntime::default());
    let p = forward_plan_pm(&db.db, cfg, Arc::clone(&runtime));
    crate::plugin_runtime_update::apply_plugin_resource_runtime_update(&db.db, Some(&p), &plugin, &resource).unwrap();
    let last = runtime.last_rules.lock().unwrap().clone();
    assert_eq!(last.len(), 1, "{last:?}");
    let rule = &last[0];
    assert!(rule.id > 0 && rule.in_port == 18080 && rule.out_ip == "198.51.100.10" && rule.protocol == "tcp", "{rule:?}");
    let st = p.state.lock();
    assert_eq!((st.plans.rule_plans.len(), st.kernel.kernel_rules.len()), (1, 1));
    assert!(st.kernel.kernel_rules.get(&rule.id).copied().unwrap_or(false));
}

#[cfg_attr(not(any(feature = "userspace-forward", target_os = "linux")), ignore = "needs the host's interfaces or userspace forwarding")]
#[test]
fn plugin_forward_rule_plan_appears_in_effective_rule_apis() {
    let dir = crate::db::test_support::TempDir::new();
    write_forward_rule_plan_plugin_for_test(&dir.0, "forward_orchestrator");
    let db = open_test_db();
    insert_plugin_forward_rule_plan_for_test(
        &db.db,
        "forward_orchestrator",
        "web",
        r#"{"enabled":true,"in_ip":"0.0.0.0","in_port":18080,"out_ip":"198.51.100.10","out_port":80,"protocol":"udp","remark":"generated-web","tag":"plugin","engine_preference":"kernel"}"#,
        true,
    );
    let cfg = plugin_cfg(&dir.0, None, RULE_ENGINE_KERNEL);
    let runtime = Arc::new(RecordingKernelRuntime::default());
    let p = forward_plan_pm(&db.db, cfg.clone(), Arc::clone(&runtime));
    p.redistribute_workers();
    let last = runtime.last_rules.lock().unwrap().clone();
    assert_eq!(last.len(), 1, "{last:?}");
    let rule_id = last[0].id;

    let w = get(handle_list_rules, "/api/rules?tag=plugin", &db.db, &p);
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let rules: Vec<RuleStatus> = decode(&w);
    assert_eq!(rules.len(), 1, "{}", w.body_string());
    let r = &rules[0];
    assert!(r.rule_id == rule_id && r.rule__remark == "generated-web" && r.rule__tag == "plugin" && r.rule__protocol == "udp" && r.status == "running", "{r:?}");
    let meta = load_effective_rule_meta_by_ids(&db.db, &[rule_id], Some(&p)).unwrap();
    assert_eq!(meta[&rule_id].remark, "generated-web");
    let protocols = load_effective_rule_protocol_by_ids(&db.db, &[rule_id], Some(&p)).unwrap();
    assert_eq!(protocols[&rule_id], "udp");

    let p = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::new(cfg)), ..ProcessManager::bare() });
    p.state.lock().kernel_stats.kernel_rule_stats.insert(rule_id, RuleStatsReport { rule_id, active_conns: 3, total_conns: 7, ..Default::default() });
    let w = get(handle_list_rule_stats, "/api/rules/stats?sort_key=remark", &db.db, &p);
    assert_eq!(w.code(), 200, "{}", w.body_string());
    let stats: RuleStatsListResponse = decode(&w);
    assert_eq!(stats.items.len(), 1);
    assert_eq!((stats.items[0].rule_stats_report__rule_id, stats.items[0].remark.as_str()), (rule_id, "generated-web"));
    let _ = (GoSlice::<i64>::nil(), BTreeSet::<i64>::new());
}

/// The panel asks for the rules, NATs and workers every 5 s: with a plan of
/// a plugin these lookups go through the cached catalog, not over every
/// file of every plugin.
#[cfg_attr(not(any(feature = "userspace-forward", target_os = "linux")), ignore = "needs the host's interfaces or userspace forwarding")]
#[test]
fn plan_lookups_read_no_plugin_files() {
    use crate::plugin_control_runtime::PluginControlRuntime;
    let dir = crate::db::test_support::TempDir::new();
    write_forward_rule_plan_plugin_for_test(&dir.0, "forward_orchestrator");
    let db = open_test_db();
    let plan = r#"{"enabled":true,"in_ip":"0.0.0.0","in_port":18080,"out_ip":"198.51.100.10","out_port":80,"protocol":"udp"}"#;
    insert_plugin_forward_rule_plan_for_test(&db.db, "forward_orchestrator", "web", plan, true);
    let p = forward_plan_pm(&db.db, plugin_cfg(&dir.0, None, RULE_ENGINE_KERNEL), Default::default());
    p.initialize_plugin_catalog_snapshot();
    // Before the plugins have registered, their manifests say what they have.
    let control = crate::plugin_control_runtime::new_plugin_control_manager(Some(db.db.clone()), p.cfg.clone(), Default::default()).unwrap();
    let _ = control.reconcile(&p.plugin_catalog_with_control_surface(p.cfg.as_deref()));
    assert!(p.plugin_control_runtime.set(control.clone()).is_ok());
    let applied = p.state.lock().plugin_catalog.plugin_catalog_applied_dir.clone();
    assert!(!applied.is_empty());
    let ports = || crate::api::rules::load_effective_forward_rules(&db.db, Some(&p)).unwrap().iter().map(|rule| rule.in_port).collect::<Vec<_>>();
    assert_eq!(ports(), [18080]);
    // Never edited in place; without its files a read from disk shows.
    std::fs::remove_dir_all(std::path::Path::new(&applied).join("forward_orchestrator")).unwrap();
    assert_eq!(ports(), [18080], "the lookup read the plugin files again");
    p.invalidate_plugin_catalog_cache();
    assert!(ports().is_empty());
    let _ = control.close_runtime();
    p.cleanup_plugin_catalog_snapshot();
}
