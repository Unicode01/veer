//! Port of the statistics routes of internal/app/api.go: the paged and
//! sorted rule, range and egress NAT stats (`statsListQuery`,
//! `parseStatsListQuery`, the `paginate*` and `*StatsLess` helpers), the
//! site stats and the current connections.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use veer_gocompat::json::GoSlice;
use veer_gocompat::strings::to_lower;
use veer_store::Db;

use super::egress_nats::{load_effective_egress_nat_meta_by_ids, load_effective_egress_nat_protocol_by_ids};
use super::rules::{load_effective_rule_meta_by_ids, load_effective_rule_protocol_by_ids, parse_optional_bool_query};
use super::support::{process_manager_config, require_db, trimmed, write_error, write_internal_error, Pm};
use super::write_json;
use crate::dataplane_policy::{egress_target_id_for_rule_id, EgressTarget};
use crate::db::{db_get_range_meta_by_ids, db_get_range_protocol_map_by_ids};
use crate::gohttp::{Request, ResponseWriter};
use crate::model::{
    CurrentConnsResponse, EgressNAT, EgressNATCurrentConnsReport, EgressNATStatsListItem, EgressNATStatsListResponse, EgressNATStatsReport, RangeCurrentConnsReport,
    RangeStatsListItem, RangeStatsListResponse, RangeStatsReport, RuleCurrentConnsReport, RuleStatsListItem, RuleStatsListResponse, RuleStatsReport, SiteCurrentConnsReport,
    SiteStatsReport,
};
use crate::procmgr_stats::{current_conn_count_for_protocol_datagrams, current_conn_count_for_protocol_with_icmp};

/// Go `maxStatsPageSize`.
pub const MAX_STATS_PAGE_SIZE: i64 = 5000;

/// Go `statsListQuery`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatsListQuery {
    pub page: i64,
    pub page_size: i64,
    pub sort_key: String,
    pub sort_asc: bool,
}

impl Default for StatsListQuery {
    fn default() -> Self {
        StatsListQuery { page: 1, page_size: 20, sort_key: String::new(), sort_asc: true }
    }
}

/// Go `parseStatsListQuery`: page (default 1), page_size (default 20, at
/// most 5000), sort_key (one of `allowed`), sort_asc (default true).
pub fn parse_stats_list_query(r: &Request, allowed_sort_keys: &[&str]) -> Result<StatsListQuery, String> {
    let mut query = StatsListQuery::default();
    let values = r.query();
    let page = trimmed(&values.get("page"));
    if !page.is_empty() {
        match veer_gocompat::strconv::atoi(&page) {
            Ok(page) if page > 0 => query.page = page,
            _ => return Err("invalid page".into()),
        }
    }
    let page_size = trimmed(&values.get("page_size"));
    if !page_size.is_empty() {
        match veer_gocompat::strconv::atoi(&page_size) {
            Ok(page_size) if page_size > 0 => query.page_size = page_size.min(MAX_STATS_PAGE_SIZE),
            _ => return Err("invalid page_size".into()),
        }
    }
    query.sort_key = trimmed(&values.get("sort_key"));
    if !query.sort_key.is_empty() && !allowed_sort_keys.contains(&query.sort_key.as_str()) {
        return Err("invalid sort_key".into());
    }
    let sort_asc = trimmed(&values.get("sort_asc"));
    if !sort_asc.is_empty() {
        match parse_optional_bool_query(&sort_asc) {
            Ok(Some(asc)) => query.sort_asc = asc,
            Ok(None) => {}
            Err(_) => return Err("invalid sort_asc".into()),
        }
    }
    Ok(query)
}

/// The page of `total` items: (page, page size, start, end) as Go's
/// `paginate*StatsItems` clamp them.
fn page_bounds(total: usize, query: &StatsListQuery) -> (i64, i64, usize, usize) {
    let total = total as i64;
    let page_size = if query.page_size <= 0 { 20 } else { query.page_size };
    let total_pages = if total > 0 { (total + page_size - 1) / page_size } else { 1 };
    let page = query.page.min(total_pages).max(1);
    let start = ((page - 1) * page_size).min(total);
    let end = (start + page_size).min(total);
    (page, page_size, start as usize, end as usize)
}

/// Go `paginateRuleStatsItems`.
pub fn paginate_rule_stats_items(items: &[RuleStatsListItem], query: &StatsListQuery) -> RuleStatsListResponse {
    let (page, page_size, start, end) = page_bounds(items.len(), query);
    RuleStatsListResponse {
        page,
        page_size,
        total: items.len() as i64,
        sort_key: query.sort_key.clone(),
        sort_asc: query.sort_asc,
        items: GoSlice::from_vec(items[start..end].to_vec()),
    }
}

/// Go `paginateRangeStatsItems`.
pub fn paginate_range_stats_items(items: &[RangeStatsListItem], query: &StatsListQuery) -> RangeStatsListResponse {
    let (page, page_size, start, end) = page_bounds(items.len(), query);
    RangeStatsListResponse {
        page,
        page_size,
        total: items.len() as i64,
        sort_key: query.sort_key.clone(),
        sort_asc: query.sort_asc,
        items: GoSlice::from_vec(items[start..end].to_vec()),
    }
}

/// Go `paginateEgressNATStatsItems`.
pub fn paginate_egress_nat_stats_items(items: &[EgressNATStatsListItem], query: &StatsListQuery) -> EgressNATStatsListResponse {
    let (page, page_size, start, end) = page_bounds(items.len(), query);
    EgressNATStatsListResponse {
        page,
        page_size,
        total: items.len() as i64,
        sort_key: query.sort_key.clone(),
        sort_asc: query.sort_asc,
        items: GoSlice::from_vec(items[start..end].to_vec()),
    }
}

/// Go `RuleStatsListItem{RuleStatsReport: s}`.
pub fn rule_stats_list_item(s: &RuleStatsReport) -> RuleStatsListItem {
    RuleStatsListItem {
        rule_stats_report__rule_id: s.rule_id,
        rule_stats_report__active_conns: s.active_conns,
        rule_stats_report__total_conns: s.total_conns,
        rule_stats_report__rejected_conns: s.rejected_conns,
        rule_stats_report__bytes_in: s.bytes_in,
        rule_stats_report__bytes_out: s.bytes_out,
        rule_stats_report__speed_in: s.speed_in,
        rule_stats_report__speed_out: s.speed_out,
        rule_stats_report__nat_table_size: s.nat_table_size,
        ..Default::default()
    }
}

/// Go `RangeStatsListItem{RangeStatsReport: s}`.
pub fn range_stats_list_item(s: &RangeStatsReport) -> RangeStatsListItem {
    RangeStatsListItem {
        range_stats_report__range_id: s.range_id,
        range_stats_report__active_conns: s.active_conns,
        range_stats_report__total_conns: s.total_conns,
        range_stats_report__rejected_conns: s.rejected_conns,
        range_stats_report__bytes_in: s.bytes_in,
        range_stats_report__bytes_out: s.bytes_out,
        range_stats_report__speed_in: s.speed_in,
        range_stats_report__speed_out: s.speed_out,
        range_stats_report__nat_table_size: s.nat_table_size,
        ..Default::default()
    }
}

/// Go `EgressNATStatsListItem{EgressNATStatsReport: s}`.
pub fn egress_nat_stats_list_item(s: &EgressNATStatsReport) -> EgressNATStatsListItem {
    EgressNATStatsListItem {
        egress_nat_stats_report__egress_natid: s.egress_natid,
        egress_nat_stats_report__active_conns: s.active_conns,
        egress_nat_stats_report__total_conns: s.total_conns,
        egress_nat_stats_report__bytes_in: s.bytes_in,
        egress_nat_stats_report__bytes_out: s.bytes_out,
        egress_nat_stats_report__speed_in: s.speed_in,
        egress_nat_stats_report__speed_out: s.speed_out,
        egress_nat_stats_report__nat_table_size: s.nat_table_size,
        ..Default::default()
    }
}

/// Go `egressNATStatsSortNeedsAllMeta`.
pub fn egress_nat_stats_sort_needs_all_meta(sort_key: &str) -> bool {
    matches!(sort_key, "parent_interface" | "child_interface" | "out_interface" | "out_source_ip" | "protocol" | "nat_type")
}

/// Go `populateEgressNATStatsItemsMeta`. An item with the ID of an egress
/// target gets the target's exit and plugin; it has no LAN interface,
/// protocol or NAT type of its own (those come from the Egress NAT each
/// steered flow matched).
pub fn populate_egress_nat_stats_items_meta(
    items: &mut [EgressNATStatsListItem],
    meta_by_id: &BTreeMap<i64, EgressNAT>,
    targets: &BTreeMap<i64, EgressTarget>,
) {
    let empty = EgressNAT::default();
    for item in items {
        if let Some(target) = targets.get(&item.egress_nat_stats_report__egress_natid) {
            item.out_interface = target.out_interface.clone();
            item.out_source_ip = target.out_source_ip.clone();
            item.egress_id = target.egress_id;
            item.plugin_id = target.plugin_id.clone();
            item.remark = target.remark.clone();
            continue;
        }
        let meta = meta_by_id.get(&item.egress_nat_stats_report__egress_natid).unwrap_or(&empty);
        item.parent_interface = meta.parent_interface.clone();
        item.child_interface = meta.child_interface.clone();
        item.out_interface = meta.out_interface.clone();
        item.out_source_ip = meta.out_source_ip.clone();
        item.protocol = meta.protocol.clone();
        item.nat_type = meta.nat_type.clone();
    }
}

fn compare_text(a: &str, b: &str) -> Ordering {
    to_lower(a).cmp(&to_lower(b))
}

fn directed(compare: Ordering, sort_asc: bool) -> Ordering {
    if sort_asc {
        compare
    } else {
        compare.reverse()
    }
}

/// Go `ruleStatsLess` as an ordering: by `sort_key` (the rule ID by
/// default), ties by rule ID, reversed when descending.
pub fn rule_stats_order(a: &RuleStatsListItem, b: &RuleStatsListItem, sort_key: &str, sort_asc: bool) -> Ordering {
    let compare = match sort_key {
        "remark" => compare_text(&a.remark, &b.remark),
        "current_conns" => a.current_conns.cmp(&b.current_conns),
        "total_conns" => a.rule_stats_report__total_conns.cmp(&b.rule_stats_report__total_conns),
        "rejected_conns" => a.rule_stats_report__rejected_conns.cmp(&b.rule_stats_report__rejected_conns),
        "speed_in" => a.rule_stats_report__speed_in.cmp(&b.rule_stats_report__speed_in),
        "speed_out" => a.rule_stats_report__speed_out.cmp(&b.rule_stats_report__speed_out),
        "bytes_in" => a.rule_stats_report__bytes_in.cmp(&b.rule_stats_report__bytes_in),
        "bytes_out" => a.rule_stats_report__bytes_out.cmp(&b.rule_stats_report__bytes_out),
        _ => Ordering::Equal,
    };
    directed(compare.then_with(|| a.rule_stats_report__rule_id.cmp(&b.rule_stats_report__rule_id)), sort_asc)
}

/// Go `rangeStatsLess` as an ordering.
pub fn range_stats_order(a: &RangeStatsListItem, b: &RangeStatsListItem, sort_key: &str, sort_asc: bool) -> Ordering {
    let compare = match sort_key {
        "remark" => compare_text(&a.remark, &b.remark),
        "current_conns" => a.current_conns.cmp(&b.current_conns),
        "total_conns" => a.range_stats_report__total_conns.cmp(&b.range_stats_report__total_conns),
        "rejected_conns" => a.range_stats_report__rejected_conns.cmp(&b.range_stats_report__rejected_conns),
        "speed_in" => a.range_stats_report__speed_in.cmp(&b.range_stats_report__speed_in),
        "speed_out" => a.range_stats_report__speed_out.cmp(&b.range_stats_report__speed_out),
        "bytes_in" => a.range_stats_report__bytes_in.cmp(&b.range_stats_report__bytes_in),
        "bytes_out" => a.range_stats_report__bytes_out.cmp(&b.range_stats_report__bytes_out),
        _ => Ordering::Equal,
    };
    directed(compare.then_with(|| a.range_stats_report__range_id.cmp(&b.range_stats_report__range_id)), sort_asc)
}

/// Go `egressNATStatsLess` as an ordering.
pub fn egress_nat_stats_order(a: &EgressNATStatsListItem, b: &EgressNATStatsListItem, sort_key: &str, sort_asc: bool) -> Ordering {
    let compare = match sort_key {
        "parent_interface" => compare_text(&a.parent_interface, &b.parent_interface),
        "child_interface" => compare_text(&a.child_interface, &b.child_interface),
        "out_interface" => compare_text(&a.out_interface, &b.out_interface),
        "out_source_ip" => compare_text(&a.out_source_ip, &b.out_source_ip),
        "protocol" => compare_text(&a.protocol, &b.protocol),
        "nat_type" => compare_text(&a.nat_type, &b.nat_type),
        "current_conns" => a.current_conns.cmp(&b.current_conns),
        "total_conns" => a.egress_nat_stats_report__total_conns.cmp(&b.egress_nat_stats_report__total_conns),
        "speed_in" => a.egress_nat_stats_report__speed_in.cmp(&b.egress_nat_stats_report__speed_in),
        "speed_out" => a.egress_nat_stats_report__speed_out.cmp(&b.egress_nat_stats_report__speed_out),
        "bytes_in" => a.egress_nat_stats_report__bytes_in.cmp(&b.egress_nat_stats_report__bytes_in),
        "bytes_out" => a.egress_nat_stats_report__bytes_out.cmp(&b.egress_nat_stats_report__bytes_out),
        _ => Ordering::Equal,
    };
    directed(compare.then_with(|| a.egress_nat_stats_report__egress_natid.cmp(&b.egress_nat_stats_report__egress_natid)), sort_asc)
}

const RULE_STATS_SORT_KEYS: &[&str] = &["rule_id", "remark", "current_conns", "total_conns", "rejected_conns", "speed_in", "speed_out", "bytes_in", "bytes_out"];
const RANGE_STATS_SORT_KEYS: &[&str] = &["range_id", "remark", "current_conns", "total_conns", "rejected_conns", "speed_in", "speed_out", "bytes_in", "bytes_out"];
const EGRESS_NAT_STATS_SORT_KEYS: &[&str] = &[
    "egress_nat_id",
    "parent_interface",
    "child_interface",
    "out_interface",
    "out_source_ip",
    "protocol",
    "nat_type",
    "current_conns",
    "total_conns",
    "speed_in",
    "speed_out",
    "bytes_in",
    "bytes_out",
];

/// Go's `markKernelStatsDemand` + `refreshKernelStatsCacheIfNeeded`.
fn refresh_kernel_stats(pm: Pm<'_>) {
    if let Some(pm) = pm {
        pm.mark_kernel_stats_demand();
        pm.refresh_kernel_stats_cache_if_needed();
    }
}

/// Go `handleListRuleStats`.
pub fn handle_list_rule_stats(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let query = match parse_stats_list_query(r, RULE_STATS_SORT_KEYS) {
        Ok(query) => query,
        Err(message) => return write_error(w, 400, &message),
    };
    refresh_kernel_stats(pm);
    let stats_map = pm.map(|pm| pm.collect_rule_stats()).unwrap_or_default();
    if stats_map.is_empty() {
        return write_json(w, 200, &paginate_rule_stats_items(&[], &query));
    }
    let Some(db) = require_db(w, db) else { return };
    let cfg = process_manager_config(pm);
    let mut result: Vec<RuleStatsListItem> = stats_map.values().map(rule_stats_list_item).collect();
    let stats_ids: Vec<i64> = stats_map.keys().copied().collect();
    let needs_all_meta = query.sort_key == "remark";
    if needs_all_meta {
        let meta = match load_effective_rule_meta_by_ids(db, &stats_ids, cfg.as_ref()) {
            Ok(meta) => meta,
            Err(err) => return write_internal_error(w, &err),
        };
        for item in &mut result {
            item.remark = meta.get(&item.rule_stats_report__rule_id).map(|rule| rule.remark.clone()).unwrap_or_default();
        }
    } else if query.sort_key == "current_conns" {
        let protocols = match load_effective_rule_protocol_by_ids(db, &stats_ids, cfg.as_ref()) {
            Ok(protocols) => protocols,
            Err(err) => return write_internal_error(w, &err),
        };
        for item in &mut result {
            let protocol = protocols.get(&item.rule_stats_report__rule_id).map(String::as_str).unwrap_or("");
            let icmp = stats_map.get(&item.rule_stats_report__rule_id).map(|s| s.icmp_nat_size).unwrap_or(0);
            item.current_conns =
                current_conn_count_for_protocol_with_icmp(protocol, item.rule_stats_report__active_conns, item.rule_stats_report__nat_table_size, icmp);
        }
    }
    result.sort_by(|a, b| rule_stats_order(a, b, &query.sort_key, query.sort_asc));
    let mut resp = paginate_rule_stats_items(&result, &query);
    if !needs_all_meta && !resp.items.is_empty() {
        let ids: Vec<i64> = resp.items.iter().map(|item| item.rule_stats_report__rule_id).collect();
        let meta = match load_effective_rule_meta_by_ids(db, &ids, cfg.as_ref()) {
            Ok(meta) => meta,
            Err(err) => return write_internal_error(w, &err),
        };
        for item in resp.items.iter_mut() {
            item.remark = meta.get(&item.rule_stats_report__rule_id).map(|rule| rule.remark.clone()).unwrap_or_default();
        }
    }
    write_json(w, 200, &resp);
}

/// Go `handleListRangeStats`.
pub fn handle_list_range_stats(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let query = match parse_stats_list_query(r, RANGE_STATS_SORT_KEYS) {
        Ok(query) => query,
        Err(message) => return write_error(w, 400, &message),
    };
    refresh_kernel_stats(pm);
    let stats_map = pm.map(|pm| pm.collect_range_stats()).unwrap_or_default();
    if stats_map.is_empty() {
        return write_json(w, 200, &paginate_range_stats_items(&[], &query));
    }
    let Some(db) = require_db(w, db) else { return };
    let mut result: Vec<RangeStatsListItem> = stats_map.values().map(range_stats_list_item).collect();
    let stats_ids: Vec<i64> = stats_map.keys().copied().collect();
    let needs_all_meta = query.sort_key == "remark";
    if needs_all_meta {
        let meta = match db_get_range_meta_by_ids(db, &stats_ids) {
            Ok(meta) => meta,
            Err(err) => return write_internal_error(w, &err),
        };
        for item in &mut result {
            item.remark = meta.get(&item.range_stats_report__range_id).map(|pr| pr.remark.clone()).unwrap_or_default();
        }
    } else if query.sort_key == "current_conns" {
        let protocols = match db_get_range_protocol_map_by_ids(db, &stats_ids) {
            Ok(protocols) => protocols,
            Err(err) => return write_internal_error(w, &err),
        };
        for item in &mut result {
            let protocol = protocols.get(&item.range_stats_report__range_id).map(String::as_str).unwrap_or("");
            let icmp = stats_map.get(&item.range_stats_report__range_id).map(|s| s.icmp_nat_size).unwrap_or(0);
            item.current_conns =
                current_conn_count_for_protocol_with_icmp(protocol, item.range_stats_report__active_conns, item.range_stats_report__nat_table_size, icmp);
        }
    }
    result.sort_by(|a, b| range_stats_order(a, b, &query.sort_key, query.sort_asc));
    let mut resp = paginate_range_stats_items(&result, &query);
    if !needs_all_meta && !resp.items.is_empty() {
        let ids: Vec<i64> = resp.items.iter().map(|item| item.range_stats_report__range_id).collect();
        let meta = match db_get_range_meta_by_ids(db, &ids) {
            Ok(meta) => meta,
            Err(err) => return write_internal_error(w, &err),
        };
        for item in resp.items.iter_mut() {
            item.remark = meta.get(&item.range_stats_report__range_id).map(|pr| pr.remark.clone()).unwrap_or_default();
        }
    }
    write_json(w, 200, &resp);
}

/// Go `handleListEgressNATStats`, and the plugins' egress targets: traffic
/// steered to one counts for it, not for the Egress NAT it matched.
pub fn handle_list_egress_nat_stats(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let query = match parse_stats_list_query(r, EGRESS_NAT_STATS_SORT_KEYS) {
        Ok(query) => query,
        Err(message) => return write_error(w, 400, &message),
    };
    refresh_kernel_stats(pm);
    let stats_map = pm.map(|pm| pm.collect_egress_nat_stats()).unwrap_or_default();
    let targets = pm.map(|pm| pm.egress_targets_by_rule_id()).unwrap_or_default();
    if stats_map.is_empty() {
        return write_json(w, 200, &paginate_egress_nat_stats_items(&[], &query));
    }
    let Some(db) = require_db(w, db) else { return };
    let cfg = process_manager_config(pm);
    let mut result: Vec<EgressNATStatsListItem> = stats_map.values().map(egress_nat_stats_list_item).collect();
    let stats_ids: Vec<i64> = stats_map.keys().copied().collect();
    let needs_all_meta = egress_nat_stats_sort_needs_all_meta(&query.sort_key);
    if needs_all_meta {
        let meta = match load_effective_egress_nat_meta_by_ids(db, &stats_ids, cfg.as_ref()) {
            Ok(meta) => meta,
            Err(err) => return write_internal_error(w, &err),
        };
        populate_egress_nat_stats_items_meta(&mut result, &meta, &targets);
    } else if query.sort_key == "current_conns" {
        let protocols = match load_effective_egress_nat_protocol_by_ids(db, &stats_ids, cfg.as_ref()) {
            Ok(protocols) => protocols,
            Err(err) => return write_internal_error(w, &err),
        };
        for item in &mut result {
            let id = item.egress_nat_stats_report__egress_natid;
            let protocol = protocols.get(&id).map(String::as_str).unwrap_or("");
            let icmp = stats_map.get(&id).map(|s| s.icmp_nat_size).unwrap_or(0);
            item.current_conns =
                current_conn_count_for_protocol_with_icmp(protocol, item.egress_nat_stats_report__active_conns, item.egress_nat_stats_report__nat_table_size, icmp);
        }
    }
    result.sort_by(|a, b| egress_nat_stats_order(a, b, &query.sort_key, query.sort_asc));
    let mut resp = paginate_egress_nat_stats_items(&result, &query);
    if !needs_all_meta && !resp.items.is_empty() {
        let ids: Vec<i64> = resp.items.iter().map(|item| item.egress_nat_stats_report__egress_natid).collect();
        let meta = match load_effective_egress_nat_meta_by_ids(db, &ids, cfg.as_ref()) {
            Ok(meta) => meta,
            Err(err) => return write_internal_error(w, &err),
        };
        populate_egress_nat_stats_items_meta(resp.items.as_vec_mut(), &meta, &targets);
    }
    write_json(w, 200, &resp);
}

/// Go `handleListSiteStats`: sorted by site ID; `[]` when there are none.
pub fn handle_list_site_stats(w: &mut ResponseWriter, _r: &mut Request, pm: Pm<'_>) {
    let mut stats: Vec<SiteStatsReport> = pm.map(|pm| pm.collect_site_stats()).unwrap_or_default();
    stats.sort_by_key(|s| s.site_id);
    write_json(w, 200, &stats);
}

/// Go `handleListCurrentConns`: the open connections of every rule, range,
/// site and egress NAT (datagram flows counted for the protocols each one
/// carries), and of every plugin egress target (all of its flows).
pub fn handle_list_current_conns(w: &mut ResponseWriter, _r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let (rule_stats, range_stats, site_counts, egress_nat_stats) = match pm {
        Some(pm) => {
            pm.mark_kernel_stats_demand();
            match pm.collect_current_conn_stats() {
                Ok(stats) => stats,
                Err(err) => return write_internal_error(w, &err),
            }
        }
        None => Default::default(),
    };
    let Some(db) = require_db(w, db) else { return };
    let cfg = process_manager_config(pm);
    let rule_ids: Vec<i64> = rule_stats.keys().copied().collect();
    let rule_protocols = match load_effective_rule_protocol_by_ids(db, &rule_ids, cfg.as_ref()) {
        Ok(protocols) => protocols,
        Err(err) => return write_internal_error(w, &err),
    };
    let range_ids: Vec<i64> = range_stats.keys().copied().collect();
    let range_protocols = match db_get_range_protocol_map_by_ids(db, &range_ids) {
        Ok(protocols) => protocols,
        Err(err) => return write_internal_error(w, &err),
    };
    let egress_nat_ids: Vec<i64> = egress_nat_stats.keys().copied().collect();
    let egress_nat_protocols = match load_effective_egress_nat_protocol_by_ids(db, &egress_nat_ids, cfg.as_ref()) {
        Ok(protocols) => protocols,
        Err(err) => return write_internal_error(w, &err),
    };
    let count = |protocols: &BTreeMap<i64, String>, id: &i64, s: &crate::procmgr_stats::CurrentConnProtocolStats| {
        current_conn_count_for_protocol_datagrams(protocols.get(id).map(String::as_str).unwrap_or(""), s.active_conns, s.udp_nat_entries, s.icmp_nat_entries)
    };
    let resp = CurrentConnsResponse {
        rules: rule_stats.iter().map(|(id, s)| RuleCurrentConnsReport { rule_id: *id, current_conns: count(&rule_protocols, id, s) }).collect::<Vec<_>>().into(),
        ranges: range_stats.iter().map(|(id, s)| RangeCurrentConnsReport { range_id: *id, current_conns: count(&range_protocols, id, s) }).collect::<Vec<_>>().into(),
        sites: site_counts.iter().map(|(id, current)| SiteCurrentConnsReport { site_id: *id, current_conns: *current }).collect::<Vec<_>>().into(),
        egress_nats: egress_nat_stats
            .iter()
            .map(|(id, s)| EgressNATCurrentConnsReport {
                egress_natid: *id,
                current_conns: count(&egress_nat_protocols, id, s),
                egress_id: u32::try_from(*id).ok().and_then(egress_target_id_for_rule_id).unwrap_or(0),
            })
            .collect::<Vec<_>>()
            .into(),
    };
    write_json(w, 200, &resp);
}
