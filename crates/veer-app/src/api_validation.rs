//! Port of internal/app/api_validation.go and the validation half of
//! internal/app/api.go: the issue list (`ruleValidationIssue` helpers and
//! summaries), the host data the checks read (`loadHostValidationData`),
//! the normalizers and validators of rules, sites, port ranges and egress
//! NATs, the projected states and the listener and domain conflict checks
//! across kinds, and the `prepare*` steps of the write handlers (the rule
//! batch of `prepareRuleBatch` included).
//!
//! The message texts are a contract: the WebUI translates them by exact
//! text and the handlers pick 404 by message.
//!
//! The listener sort is Go's `sort.Slice` ([`go_sort_slice`]): listeners
//! tie often (untouched existing items report ID 0), and the issues follow
//! the order Go's unstable sort leaves them in.
//!
//! Go deviations (order only, where Go iterated a map): the site domain
//! conflicts come out by (domain, kind) instead of Go's random map order,
//! and the rule batch's projected states go into the listener sort by rule
//! ID instead of Go's random map order (Go's issue order then varies
//! between runs for batches of more than 12 listeners with ties; Rust's is
//! one of Go's outcomes, always the same).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::Result;
use veer_gocompat::strings::to_lower;
use veer_store::is_no_rows;

use crate::config::go_trim_space;
use crate::dataplane::{forward_backend_is_local, is_valid_rule_engine_preference, load_host_interface_addrs, normalize_rule_engine_preference, HostInterfaceAddrs};
use crate::db::{
    db_get_egress_nat, db_get_enabled_egress_nats, db_get_enabled_ranges, db_get_enabled_rules, db_get_enabled_sites, db_get_range, db_get_rules_by_ids,
    db_get_site, SqlRuleStore,
};
use crate::egress_nat::{
    egress_nat_uses_single_target_parent, is_valid_egress_nat_protocol, is_valid_egress_nat_type, normalize_egress_nat_protocol, normalize_egress_nat_scope,
    normalize_egress_nat_type, protocol_mask_from_string,
};
use crate::gosync::RwLock;
use crate::host_network::{build_interface_info_map, load_interface_infos, InterfaceInfo};
use crate::ip_family::{canonical_ip_literal, ip_literal_family, ip_literal_is_wildcard, ip_literal_pair_is_pure_ipv4, normalize_ip_literal, parse_ip_literal, IP_FAMILY_IPV4};
use crate::model::{EgressNAT, PortRange, Rule, RuleBatchRequest, RuleSetEnabledRequest, RuleValidationIssue, Site};
use crate::port_validation::validate_port_range_ports;
use crate::shared_site_domain::normalize_shared_site_domain;

mod gosort;
pub use gosort::go_sort_slice;

// ---- the host data the checks read ----

/// Fixed host data for tests: what `loadInterfaceInfos` and
/// `loadHostInterfaceAddrs` would read (Go has no such hook; its tests and
/// the differential harness run on the host's or a namespace's interfaces).
#[derive(Debug, Clone, Default)]
pub struct HostValidationDataOverride {
    pub interface_infos: Vec<InterfaceInfo>,
    pub host_addrs: HostInterfaceAddrs,
}

static HOST_VALIDATION_DATA_FOR_TESTS: RwLock<Option<Arc<HostValidationDataOverride>>> = RwLock::new(None);

/// Sets or clears (`None`) the fixed host data, process-wide. Tests that
/// set it serialize themselves (the API fixture corpus holds the egress
/// NAT hook guard too).
pub fn set_host_validation_data_for_tests(data: Option<HostValidationDataOverride>) {
    *HOST_VALIDATION_DATA_FOR_TESTS.write() = data.map(Arc::new);
}

fn host_validation_data_override() -> Option<Arc<HostValidationDataOverride>> {
    HOST_VALIDATION_DATA_FOR_TESTS.read().clone()
}

/// Go `loadInterfaceInfos` as the API reads it (the fixed host data of a
/// test when set). Blocks (netlink).
pub fn load_api_interface_infos() -> Result<Vec<InterfaceInfo>> {
    match host_validation_data_override() {
        Some(data) => Ok(data.interface_infos.clone()),
        None => load_interface_infos(),
    }
}

/// Go `loadHostValidationData`: the host's interface names and their
/// addresses. Blocks (netlink).
pub fn load_host_validation_data() -> Result<(BTreeSet<String>, HostInterfaceAddrs)> {
    let host_addrs = match host_validation_data_override() {
        Some(data) => data.host_addrs.clone(),
        None => load_host_interface_addrs()?,
    };
    let known_ifaces = host_addrs.keys().cloned().collect();
    Ok((known_ifaces, host_addrs))
}

/// Go `loadValidationInterfaceData`: [`load_host_validation_data`] plus
/// the interface inventory by name.
pub fn load_validation_interface_data() -> Result<(BTreeSet<String>, BTreeMap<String, InterfaceInfo>, HostInterfaceAddrs)> {
    let (known_ifaces, host_addrs) = load_host_validation_data()?;
    let items = load_api_interface_infos()?;
    Ok((known_ifaces, build_interface_info_map(&items), host_addrs))
}

// ---- issues ----

/// Go `appendRuleIssue`, appending in place.
pub fn append_rule_issue(issues: &mut Vec<RuleValidationIssue>, scope: &str, index: i64, id: i64, field: &str, message: &str) {
    issues.push(RuleValidationIssue { scope: scope.to_string(), index, id, field: field.to_string(), message: message.to_string() });
}

/// Go `singleValidationIssue`.
pub fn single_validation_issue(scope: &str, id: i64, field: &str, message: &str) -> Vec<RuleValidationIssue> {
    vec![RuleValidationIssue { scope: scope.to_string(), index: 0, id, field: field.to_string(), message: message.to_string() }]
}

/// Go `summarizeRuleIssues`: the first issue as `scope[index] field:
/// message`, `scope#id field: message` or `scope field: message`.
pub fn summarize_rule_issues(issues: &[RuleValidationIssue]) -> String {
    let Some(issue) = issues.first() else { return String::new() };
    let prefix = if issue.index > 0 {
        format!("{}[{}]", issue.scope, issue.index)
    } else if issue.id > 0 {
        format!("{}#{}", issue.scope, issue.id)
    } else {
        issue.scope.clone()
    };
    if !issue.field.is_empty() {
        return format!("{prefix} {}: {}", issue.field, issue.message);
    }
    format!("{prefix}: {}", issue.message)
}

/// Go `hasRuleNotFoundIssue`.
pub fn has_rule_not_found_issue(issues: &[RuleValidationIssue]) -> bool {
    issues.iter().any(|issue| issue.field == "id" && issue.message == "rule not found")
}

/// Go `hasValidationMessage`.
pub fn has_validation_message(issues: &[RuleValidationIssue], message: &str) -> bool {
    issues.iter().any(|issue| issue.message == message)
}

// ---- field checks ----

/// Go `normalizeOptionalSpecificIP`: "" stays ""; otherwise a canonical
/// IP that is neither loopback nor unspecified.
pub fn normalize_optional_specific_ip(value: &str) -> std::result::Result<String, String> {
    let value = go_trim_space(value);
    if value.is_empty() {
        return Ok(String::new());
    }
    let Some(ip) = parse_ip_literal(value) else { return Err("must be a valid IP address".into()) };
    if veer_sys::goip::is_loopback(&ip) || veer_sys::goip::is_unspecified(&ip) {
        return Err("must be a specific non-loopback IP address".into());
    }
    Ok(canonical_ip_literal(Some(&ip)))
}

/// Go `hostHasIP`: whether `ip` is an address of `iface_name` (of any
/// interface when it is "").
pub fn host_has_ip(host_addrs: &HostInterfaceAddrs, iface_name: &str, ip: &str) -> bool {
    if ip.is_empty() {
        return false;
    }
    if !iface_name.is_empty() {
        return host_addrs.get(iface_name).is_some_and(|addrs| addrs.contains(ip));
    }
    host_addrs.values().any(|addrs| addrs.contains(ip))
}

/// Go `validateLocalSourceIP`: "" when the source address is local.
pub fn validate_local_source_ip(source_ip: &str, out_interface: &str, host_addrs: &HostInterfaceAddrs) -> &'static str {
    if source_ip.is_empty() {
        return "";
    }
    if !out_interface.is_empty() {
        if host_has_ip(host_addrs, out_interface, source_ip) {
            return "";
        }
        return "must be assigned to the selected outbound interface";
    }
    if host_has_ip(host_addrs, "", source_ip) {
        return "";
    }
    "must be assigned to a local interface"
}

/// Go `transparentLocalBackendMessage`: a transparent forward to this host
/// itself would be answered by the ordinary route, out of the host, and
/// never back through the forward.
pub const TRANSPARENT_LOCAL_BACKEND_MESSAGE: &str = "cannot be an address of this host in transparent mode";

fn error_text(err: &anyhow::Error) -> String {
    format!("{err:#}")
}

/// Go `normalizeAndValidateRule`: the trimmed, normalized rule and every
/// issue it has (all of them, unlike sites and ranges).
pub fn normalize_and_validate_rule(
    mut rule: Rule,
    scope: &str,
    index: i64,
    require_id: bool,
    known_ifaces: &BTreeSet<String>,
    host_addrs: &HostInterfaceAddrs,
) -> (Rule, Vec<RuleValidationIssue>) {
    rule.in_interface = go_trim_space(&rule.in_interface).to_string();
    rule.in_ip = go_trim_space(&rule.in_ip).to_string();
    rule.out_interface = go_trim_space(&rule.out_interface).to_string();
    rule.out_ip = go_trim_space(&rule.out_ip).to_string();
    rule.out_source_ip = go_trim_space(&rule.out_source_ip).to_string();
    rule.protocol = to_lower(go_trim_space(&rule.protocol));
    rule.remark = go_trim_space(&rule.remark).to_string();
    rule.tag = go_trim_space(&rule.tag).to_string();
    rule.engine_preference = normalize_rule_engine_preference(&rule.engine_preference);
    if rule.protocol.is_empty() {
        rule.protocol = "tcp".into();
    }

    let mut issues = Vec::new();
    let id = rule.id;
    let issue = |issues: &mut Vec<RuleValidationIssue>, field: &str, message: &str| append_rule_issue(issues, scope, index, id, field, message);
    if require_id {
        if rule.id <= 0 {
            issue(&mut issues, "id", "is required");
        }
    } else if rule.id != 0 {
        issue(&mut issues, "id", "must be omitted when creating a rule");
    }

    let mut in_family = "";
    if rule.in_ip.is_empty() {
        issue(&mut issues, "in_ip", "is required");
    } else {
        match normalize_ip_literal(&rule.in_ip) {
            Err(err) => issue(&mut issues, "in_ip", &error_text(&err)),
            Ok(normalized) => {
                rule.in_ip = normalized;
                in_family = ip_literal_family(&rule.in_ip);
            }
        }
    }
    let mut out_family = "";
    if rule.out_ip.is_empty() {
        issue(&mut issues, "out_ip", "is required");
    } else {
        match normalize_ip_literal(&rule.out_ip) {
            Err(err) => issue(&mut issues, "out_ip", &error_text(&err)),
            Ok(normalized) => {
                rule.out_ip = normalized;
                out_family = ip_literal_family(&rule.out_ip);
            }
        }
    }
    match normalize_optional_specific_ip(&rule.out_source_ip) {
        Err(message) => issue(&mut issues, "out_source_ip", &message),
        Ok(normalized) => rule.out_source_ip = normalized,
    }
    if rule.in_port < 1 || rule.in_port > 65535 {
        issue(&mut issues, "in_port", "must be between 1 and 65535");
    }
    if rule.out_port < 1 || rule.out_port > 65535 {
        issue(&mut issues, "out_port", "must be between 1 and 65535");
    }
    if rule.protocol != "tcp" && rule.protocol != "udp" && rule.protocol != "tcp+udp" {
        issue(&mut issues, "protocol", "must be tcp, udp, or tcp+udp");
    }
    if !is_valid_rule_engine_preference(&rule.engine_preference) {
        issue(&mut issues, "engine_preference", "must be auto, userspace, or kernel");
    }
    if !rule.in_interface.is_empty() && !known_ifaces.contains(&rule.in_interface) {
        issue(&mut issues, "in_interface", "interface does not exist on this host");
    }
    let mut out_iface_valid = true;
    if !rule.out_interface.is_empty() && !known_ifaces.contains(&rule.out_interface) {
        issue(&mut issues, "out_interface", "interface does not exist on this host");
        out_iface_valid = false;
    }
    let pure_ipv4 = ip_literal_pair_is_pure_ipv4(&rule.in_ip, &rule.out_ip);
    if !in_family.is_empty() && !out_family.is_empty() && rule.transparent && !pure_ipv4 {
        issue(&mut issues, "transparent", "transparent mode currently supports only IPv4 rules");
    }
    if rule.transparent && !out_family.is_empty() && forward_backend_is_local(&rule.out_ip, host_addrs) {
        issue(&mut issues, "out_ip", TRANSPARENT_LOCAL_BACKEND_MESSAGE);
    }
    if rule.transparent && !rule.out_source_ip.is_empty() {
        issue(&mut issues, "out_source_ip", "must be omitted when transparent mode is enabled");
    } else if !rule.out_source_ip.is_empty() {
        if !out_family.is_empty() && ip_literal_family(&rule.out_source_ip) != out_family {
            issue(&mut issues, "out_source_ip", "must match outbound IP address family");
        } else if out_iface_valid {
            let message = validate_local_source_ip(&rule.out_source_ip, &rule.out_interface, host_addrs);
            if !message.is_empty() {
                issue(&mut issues, "out_source_ip", message);
            }
        }
    }
    (rule, issues)
}

/// Go `normalizeAndValidateSite`: the normalized site and the first
/// problem ("" when valid).
pub fn normalize_and_validate_site(mut site: Site, require_id: bool, known_ifaces: &BTreeSet<String>, host_addrs: &HostInterfaceAddrs) -> (Site, String) {
    site.domain = go_trim_space(&site.domain).to_string();
    site.listen_ip = go_trim_space(&site.listen_ip).to_string();
    site.listen_iface = go_trim_space(&site.listen_iface).to_string();
    site.backend_ip = go_trim_space(&site.backend_ip).to_string();
    site.backend_source_ip = go_trim_space(&site.backend_source_ip).to_string();
    site.tag = go_trim_space(&site.tag).to_string();
    if site.listen_ip.is_empty() {
        site.listen_ip = "0.0.0.0".into();
    }

    if require_id && site.id == 0 {
        return (site, "id is required".into());
    }
    if site.domain.is_empty() || site.backend_ip.is_empty() {
        return (site, "domain and backend_ip are required".into());
    }
    match normalize_shared_site_domain(&site.domain) {
        Err(err) => return (site, error_text(&err)),
        Ok(domain) => site.domain = domain,
    }
    if site.backend_http == 0 && site.backend_https == 0 {
        return (site, "at least one of backend_http_port or backend_https_port is required".into());
    }
    if site.quic && site.backend_https == 0 {
        return (site, "backend_https_port is required when quic is enabled".into());
    }
    if !site.listen_iface.is_empty() && !known_ifaces.contains(&site.listen_iface) {
        return (site, "listen_interface does not exist on this host".into());
    }
    match normalize_ip_literal(&site.listen_ip) {
        Err(err) => return (site, format!("listen_ip {}", error_text(&err))),
        Ok(normalized) => site.listen_ip = normalized,
    }
    match normalize_ip_literal(&site.backend_ip) {
        Err(err) => return (site, format!("backend_ip {}", error_text(&err))),
        Ok(normalized) => site.backend_ip = normalized,
    }
    match normalize_optional_specific_ip(&site.backend_source_ip) {
        Err(message) => return (site, format!("backend_source_ip {message}")),
        Ok(normalized) => site.backend_source_ip = normalized,
    }
    let pure_ipv4 = ip_literal_pair_is_pure_ipv4(&site.listen_ip, &site.backend_ip);
    let backend_family = ip_literal_family(&site.backend_ip);
    if site.transparent && !pure_ipv4 {
        return (site, "transparent mode currently supports only IPv4 rules".into());
    }
    if site.transparent && forward_backend_is_local(&site.backend_ip, host_addrs) {
        return (site, format!("backend_ip {TRANSPARENT_LOCAL_BACKEND_MESSAGE}"));
    }
    if site.transparent && !site.backend_source_ip.is_empty() {
        return (site, "backend_source_ip must be omitted when transparent mode is enabled".into());
    }
    if !site.backend_source_ip.is_empty() {
        if !backend_family.is_empty() && ip_literal_family(&site.backend_source_ip) != backend_family {
            return (site, "backend_source_ip must match backend_ip address family".into());
        }
        let message = validate_local_source_ip(&site.backend_source_ip, "", host_addrs);
        if !message.is_empty() {
            return (site, format!("backend_source_ip {message}"));
        }
    }
    (site, String::new())
}

/// Go `normalizeAndValidateRange`: the normalized range (`out_start_port`
/// defaults to `start_port`) and the first problem ("" when valid).
pub fn normalize_and_validate_range(mut pr: PortRange, require_id: bool, known_ifaces: &BTreeSet<String>, host_addrs: &HostInterfaceAddrs) -> (PortRange, String) {
    pr.in_interface = go_trim_space(&pr.in_interface).to_string();
    pr.in_ip = go_trim_space(&pr.in_ip).to_string();
    pr.out_interface = go_trim_space(&pr.out_interface).to_string();
    pr.out_ip = go_trim_space(&pr.out_ip).to_string();
    pr.out_source_ip = go_trim_space(&pr.out_source_ip).to_string();
    pr.protocol = to_lower(go_trim_space(&pr.protocol));
    pr.remark = go_trim_space(&pr.remark).to_string();
    pr.tag = go_trim_space(&pr.tag).to_string();
    if pr.protocol.is_empty() {
        pr.protocol = "tcp".into();
    }
    if pr.out_start_port == 0 {
        pr.out_start_port = pr.start_port;
    }

    if require_id && pr.id == 0 {
        return (pr, "id is required".into());
    }
    if pr.in_ip.is_empty() || pr.start_port == 0 || pr.end_port == 0 || pr.out_ip.is_empty() {
        return (pr, "in_ip, start_port, end_port, out_ip are required".into());
    }
    if pr.start_port > pr.end_port {
        return (pr, "start_port must be <= end_port".into());
    }
    if pr.protocol != "tcp" && pr.protocol != "udp" && pr.protocol != "tcp+udp" {
        return (pr, "protocol must be tcp, udp, or tcp+udp".into());
    }
    match normalize_ip_literal(&pr.in_ip) {
        Err(err) => return (pr, format!("in_ip {}", error_text(&err))),
        Ok(normalized) => pr.in_ip = normalized,
    }
    match normalize_ip_literal(&pr.out_ip) {
        Err(err) => return (pr, format!("out_ip {}", error_text(&err))),
        Ok(normalized) => pr.out_ip = normalized,
    }
    let message = validate_port_range_ports(&pr);
    if !message.is_empty() {
        return (pr, message.into());
    }
    if !pr.in_interface.is_empty() && !known_ifaces.contains(&pr.in_interface) {
        return (pr, "in_interface does not exist on this host".into());
    }
    if !pr.out_interface.is_empty() && !known_ifaces.contains(&pr.out_interface) {
        return (pr, "out_interface does not exist on this host".into());
    }
    match normalize_optional_specific_ip(&pr.out_source_ip) {
        Err(message) => return (pr, format!("out_source_ip {message}")),
        Ok(normalized) => pr.out_source_ip = normalized,
    }
    let pure_ipv4 = ip_literal_pair_is_pure_ipv4(&pr.in_ip, &pr.out_ip);
    let out_family = ip_literal_family(&pr.out_ip);
    if pr.transparent && !pure_ipv4 {
        return (pr, "transparent mode currently supports only IPv4 rules".into());
    }
    if pr.transparent && forward_backend_is_local(&pr.out_ip, host_addrs) {
        return (pr, format!("out_ip {TRANSPARENT_LOCAL_BACKEND_MESSAGE}"));
    }
    if pr.transparent && !pr.out_source_ip.is_empty() {
        return (pr, "out_source_ip must be omitted when transparent mode is enabled".into());
    }
    if !pr.out_source_ip.is_empty() {
        if !out_family.is_empty() && ip_literal_family(&pr.out_source_ip) != out_family {
            return (pr, "out_source_ip must match out_ip address family".into());
        }
        let message = validate_local_source_ip(&pr.out_source_ip, &pr.out_interface, host_addrs);
        if !message.is_empty() {
            return (pr, format!("out_source_ip {message}"));
        }
    }
    (pr, String::new())
}

// ---- overlaps ----

/// Go `ruleProtocolMask` (egress_nat.go `protocolMaskFromString`).
pub fn rule_protocol_mask(protocol: &str) -> i64 {
    protocol_mask_from_string(protocol)
}

/// Go `ruleProtocolsOverlap`.
pub fn rule_protocols_overlap(a: &str, b: &str) -> bool {
    rule_protocol_mask(a) & rule_protocol_mask(b) != 0
}

/// Go `ruleInterfacesOverlap`: "" is every interface.
pub fn rule_interfaces_overlap(a: &str, b: &str) -> bool {
    a.is_empty() || b.is_empty() || a == b
}

/// Go `ruleIPsOverlap`: the same family and a wildcard or the same
/// address.
pub fn rule_ips_overlap(a: &str, b: &str) -> bool {
    let a_family = ip_literal_family(a);
    let b_family = ip_literal_family(b);
    if a_family.is_empty() || b_family.is_empty() || a_family != b_family {
        return false;
    }
    ip_literal_is_wildcard(a) || ip_literal_is_wildcard(b) || a == b
}

/// Go `portRangesOverlap`.
pub fn port_ranges_overlap(a_start: i64, a_end: i64, b_start: i64, b_end: i64) -> bool {
    a_start <= b_end && b_start <= a_end
}

// ---- projected states ----

/// Go `projectedRuleState`: a rule as a write would leave it, with where
/// its content and its enabled state come from (scope "existing", "create",
/// "update" or "set_enabled", and the 1-based index; -1 for existing).
#[derive(Debug, Clone, Default)]
pub struct ProjectedRuleState {
    pub rule: Rule,
    pub content_scope: String,
    pub content_index: i64,
    pub enable_scope: String,
    pub enable_index: i64,
}

/// Go `projectedSiteState`.
#[derive(Debug, Clone, Default)]
pub struct ProjectedSiteState {
    pub site: Site,
    pub content_scope: String,
    pub content_index: i64,
    pub enable_scope: String,
    pub enable_index: i64,
}

/// Go `projectedRangeState`.
#[derive(Debug, Clone, Default)]
pub struct ProjectedRangeState {
    pub port_range: PortRange,
    pub content_scope: String,
    pub content_index: i64,
    pub enable_scope: String,
    pub enable_index: i64,
}

fn existing_scope() -> (String, i64, String, i64) {
    ("existing".into(), -1, "existing".into(), -1)
}

impl ProjectedRuleState {
    /// A state whose content and enabled state come from `scope` at
    /// `index`.
    pub fn new(rule: Rule, scope: &str, index: i64) -> ProjectedRuleState {
        ProjectedRuleState { rule, content_scope: scope.into(), content_index: index, enable_scope: scope.into(), enable_index: index }
    }

    /// The state of a stored rule.
    pub fn existing(rule: Rule) -> ProjectedRuleState {
        let (content_scope, content_index, enable_scope, enable_index) = existing_scope();
        ProjectedRuleState { rule, content_scope, content_index, enable_scope, enable_index }
    }
}

impl ProjectedSiteState {
    pub fn new(site: Site, scope: &str, index: i64) -> ProjectedSiteState {
        ProjectedSiteState { site, content_scope: scope.into(), content_index: index, enable_scope: scope.into(), enable_index: index }
    }

    pub fn existing(site: Site) -> ProjectedSiteState {
        let (content_scope, content_index, enable_scope, enable_index) = existing_scope();
        ProjectedSiteState { site, content_scope, content_index, enable_scope, enable_index }
    }
}

impl ProjectedRangeState {
    pub fn new(port_range: PortRange, scope: &str, index: i64) -> ProjectedRangeState {
        ProjectedRangeState { port_range, content_scope: scope.into(), content_index: index, enable_scope: scope.into(), enable_index: index }
    }

    pub fn existing(port_range: PortRange) -> ProjectedRangeState {
        let (content_scope, content_index, enable_scope, enable_index) = existing_scope();
        ProjectedRangeState { port_range, content_scope, content_index, enable_scope, enable_index }
    }
}

/// Go `projectExistingRuleStates`.
pub fn project_existing_rule_states(rules: &[Rule]) -> Vec<ProjectedRuleState> {
    rules.iter().cloned().map(ProjectedRuleState::existing).collect()
}

/// Go `projectExistingSiteStates`.
pub fn project_existing_site_states(sites: &[Site]) -> Vec<ProjectedSiteState> {
    sites.iter().cloned().map(ProjectedSiteState::existing).collect()
}

/// Go `projectExistingRangeStates`.
pub fn project_existing_range_states(ranges: &[PortRange]) -> Vec<ProjectedRangeState> {
    ranges.iter().cloned().map(ProjectedRangeState::existing).collect()
}

/// Go `projectedListener`: one port listener a projected item opens.
#[derive(Debug, Clone, Default)]
struct ProjectedListener {
    kind: &'static str,
    scope: String,
    index: i64,
    id: i64,
    field: &'static str,
    iface: String,
    ip: String,
    start_port: i64,
    end_port: i64,
    protocol_mask: i64,
    label: String,
}

/// Go `ruleConflictIssueTarget`: where a conflict of this rule is
/// reported (no scope: an untouched existing rule reports nothing).
pub fn rule_conflict_issue_target(state: &ProjectedRuleState) -> (String, i64, i64, &'static str) {
    match state.content_scope.as_str() {
        "create" | "update" => return (state.content_scope.clone(), state.content_index, state.rule.id, "in_port"),
        "existing" if state.enable_scope == "set_enabled" => return ("set_enabled".into(), state.enable_index, state.rule.id, "in_port"),
        _ => {}
    }
    (String::new(), 0, 0, "")
}

/// Go `siteConflictIssueTarget`.
pub fn site_conflict_issue_target(state: &ProjectedSiteState) -> (String, i64, i64, &'static str) {
    match state.content_scope.as_str() {
        "create" | "update" => return (state.content_scope.clone(), state.content_index, state.site.id, "listen_ip"),
        "existing" if state.enable_scope == "toggle" => return ("toggle".into(), 0, state.site.id, "listen_ip"),
        _ => {}
    }
    (String::new(), 0, 0, "")
}

/// Go `rangeConflictIssueTarget`.
pub fn range_conflict_issue_target(state: &ProjectedRangeState) -> (String, i64, i64, &'static str) {
    match state.content_scope.as_str() {
        "create" | "update" => return (state.content_scope.clone(), state.content_index, state.port_range.id, "start_port"),
        "existing" if state.enable_scope == "toggle" => return ("toggle".into(), 0, state.port_range.id, "start_port"),
        _ => {}
    }
    (String::new(), 0, 0, "")
}

/// Go `strings.ToUpper` for the short texts the messages print: Unicode
/// simple case mapping (a character without a one-character upper case
/// stays as it is).
pub fn go_to_upper(s: &str) -> String {
    s.chars()
        .map(|c| {
            let mut upper = c.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(u), None) => u,
                _ => c,
            }
        })
        .collect()
}

fn wildcard_iface(iface: &str) -> &str {
    if iface.is_empty() {
        "*"
    } else {
        iface
    }
}

/// Go `describeRuleConflict`.
pub fn describe_rule_conflict(state: &ProjectedRuleState) -> String {
    let rule = &state.rule;
    let iface = wildcard_iface(&rule.in_interface);
    let protocol = go_to_upper(&rule.protocol);
    match state.content_scope.as_str() {
        "create" => format!("create[{}] {iface} {}:{} [{protocol}]", state.content_index, rule.in_ip, rule.in_port),
        _ => format!("rule #{} {iface} {}:{} [{protocol}]", rule.id, rule.in_ip, rule.in_port),
    }
}

/// Go `describeSiteConflict`.
pub fn describe_site_conflict(state: &ProjectedSiteState, kind: &str) -> String {
    let site = &state.site;
    let iface = wildcard_iface(&site.listen_iface);
    let port = if kind == "https" || kind == "quic" { 443 } else { 80 };
    let protocol = if kind == "quic" { "UDP" } else { "TCP" };
    let domain = to_lower(&site.domain);
    match state.content_scope.as_str() {
        "create" => format!("create[{}] site {iface} {}:{port} [{protocol}] domain={domain}", state.content_index, site.listen_ip),
        _ => format!("site #{} {iface} {}:{port} [{protocol}] domain={domain}", site.id, site.listen_ip),
    }
}

/// Go `describeSiteDomainConflict`.
pub fn describe_site_domain_conflict(state: &ProjectedSiteState, kind: &str) -> String {
    let domain = to_lower(&state.site.domain);
    let kind = go_to_upper(kind);
    match state.content_scope.as_str() {
        "create" => format!("create[{}] domain={domain} [{kind}]", state.content_index),
        _ => format!("site #{} domain={domain} [{kind}]", state.site.id),
    }
}

/// Go `describeRangeConflict`.
pub fn describe_range_conflict(state: &ProjectedRangeState) -> String {
    let pr = &state.port_range;
    let iface = wildcard_iface(&pr.in_interface);
    let protocol = go_to_upper(&pr.protocol);
    match state.content_scope.as_str() {
        "create" => format!("create[{}] {iface} {}:{}-{} [{protocol}]", state.content_index, pr.in_ip, pr.start_port, pr.end_port),
        _ => format!("range #{} {iface} {}:{}-{} [{protocol}]", pr.id, pr.in_ip, pr.start_port, pr.end_port),
    }
}

/// Go `detectProjectedConflicts`: listener conflicts across rules, sites
/// and ranges, then site domain conflicts.
pub fn detect_projected_conflicts(rule_states: &[ProjectedRuleState], site_states: &[ProjectedSiteState], range_states: &[ProjectedRangeState]) -> Vec<RuleValidationIssue> {
    let mut issues = detect_listener_conflicts(build_projected_listeners(rule_states, site_states, range_states));
    issues.extend(detect_site_domain_conflicts(site_states));
    issues
}

/// Go `buildProjectedListeners`.
fn build_projected_listeners(rule_states: &[ProjectedRuleState], site_states: &[ProjectedSiteState], range_states: &[ProjectedRangeState]) -> Vec<ProjectedListener> {
    let mut listeners = Vec::with_capacity(rule_states.len() + site_states.len() * 3 + range_states.len());
    for state in rule_states {
        if !state.rule.enabled {
            continue;
        }
        let (scope, index, id, field) = rule_conflict_issue_target(state);
        listeners.push(ProjectedListener {
            kind: "rule",
            scope,
            index,
            id,
            field,
            iface: state.rule.in_interface.clone(),
            ip: state.rule.in_ip.clone(),
            start_port: state.rule.in_port,
            end_port: state.rule.in_port,
            protocol_mask: rule_protocol_mask(&state.rule.protocol),
            label: describe_rule_conflict(state),
        });
    }
    for state in site_states {
        if !state.site.enabled {
            continue;
        }
        let (scope, index, id, field) = site_conflict_issue_target(state);
        let site_listener = |port: i64, protocol: &str, kind: &str| ProjectedListener {
            kind: "site",
            scope: scope.clone(),
            index,
            id,
            field,
            iface: state.site.listen_iface.clone(),
            ip: state.site.listen_ip.clone(),
            start_port: port,
            end_port: port,
            protocol_mask: rule_protocol_mask(protocol),
            label: describe_site_conflict(state, kind),
        };
        if state.site.backend_http > 0 {
            listeners.push(site_listener(80, "tcp", "http"));
        }
        if state.site.backend_https > 0 {
            listeners.push(site_listener(443, "tcp", "https"));
        }
        if state.site.quic {
            listeners.push(site_listener(443, "udp", "quic"));
        }
    }
    for state in range_states {
        if !state.port_range.enabled {
            continue;
        }
        let (scope, index, id, field) = range_conflict_issue_target(state);
        listeners.push(ProjectedListener {
            kind: "range",
            scope,
            index,
            id,
            field,
            iface: state.port_range.in_interface.clone(),
            ip: state.port_range.in_ip.clone(),
            start_port: state.port_range.start_port,
            end_port: state.port_range.end_port,
            protocol_mask: rule_protocol_mask(&state.port_range.protocol),
            label: describe_range_conflict(state),
        });
    }
    listeners
}

/// Go `detectListenerConflicts`: listeners sorted by port, address,
/// interface, protocols, kind and ID; each conflicting pair reported on
/// both sides (on the sides that have a scope).
fn detect_listener_conflicts(mut listeners: Vec<ProjectedListener>) -> Vec<RuleValidationIssue> {
    if listeners.len() < 2 {
        return Vec::new();
    }
    // Go's unstable sort.Slice: untouched existing listeners all have ID 0,
    // so equal keys are common and their order is Go's.
    go_sort_slice(&mut listeners, |a, b| {
        a.start_port
            .cmp(&b.start_port)
            .then_with(|| a.end_port.cmp(&b.end_port))
            .then_with(|| a.ip.cmp(&b.ip))
            .then_with(|| a.iface.cmp(&b.iface))
            .then_with(|| a.protocol_mask.cmp(&b.protocol_mask))
            .then_with(|| a.kind.cmp(b.kind))
            .then_with(|| a.id.cmp(&b.id))
            .is_lt()
    });
    let mut issues = Vec::new();
    for i in 0..listeners.len() {
        for j in i + 1..listeners.len() {
            if listeners[j].start_port > listeners[i].end_port {
                break;
            }
            if !listener_items_conflict(&listeners[i], &listeners[j]) {
                continue;
            }
            append_projected_conflict_issue(&mut issues, &listeners[i], &listeners[j]);
            append_projected_conflict_issue(&mut issues, &listeners[j], &listeners[i]);
        }
    }
    issues
}

/// Go `listenerItemsConflict`: sites share their ports with each other.
fn listener_items_conflict(a: &ProjectedListener, b: &ProjectedListener) -> bool {
    if a.kind == "site" && b.kind == "site" {
        return false;
    }
    if a.protocol_mask & b.protocol_mask == 0 {
        return false;
    }
    rule_interfaces_overlap(&a.iface, &b.iface) && rule_ips_overlap(&a.ip, &b.ip) && port_ranges_overlap(a.start_port, a.end_port, b.start_port, b.end_port)
}

/// Go `appendProjectedConflictIssue`.
fn append_projected_conflict_issue(issues: &mut Vec<RuleValidationIssue>, current: &ProjectedListener, other: &ProjectedListener) {
    if current.scope.is_empty() {
        return;
    }
    append_rule_issue(issues, &current.scope, current.index, current.id, current.field, &format!("listener conflicts with {}", other.label));
}

/// Go `detectSiteDomainConflicts`: two enabled sites routing the same
/// domain over the same protocol (HTTP or HTTPS).
fn detect_site_domain_conflicts(states: &[ProjectedSiteState]) -> Vec<RuleValidationIssue> {
    if states.len() < 2 {
        return Vec::new();
    }
    let mut by_route: BTreeMap<(String, &'static str), Vec<&ProjectedSiteState>> = BTreeMap::new();
    for state in states {
        if !state.site.enabled {
            continue;
        }
        let Ok(domain) = normalize_shared_site_domain(&state.site.domain) else { continue };
        if state.site.backend_http > 0 {
            by_route.entry((domain.clone(), "http")).or_default().push(state);
        }
        if state.site.backend_https > 0 {
            by_route.entry((domain, "https")).or_default().push(state);
        }
    }
    let mut issues = Vec::new();
    for ((_, kind), group) in &by_route {
        if group.len() < 2 {
            continue;
        }
        for i in 0..group.len() {
            for j in i + 1..group.len() {
                append_site_domain_conflict_issue(&mut issues, group[i], group[j], kind);
                append_site_domain_conflict_issue(&mut issues, group[j], group[i], kind);
            }
        }
    }
    issues
}

/// Go `appendSiteDomainConflictIssue`.
fn append_site_domain_conflict_issue(issues: &mut Vec<RuleValidationIssue>, current: &ProjectedSiteState, other: &ProjectedSiteState, kind: &str) {
    let (scope, index, id, _) = site_conflict_issue_target(current);
    if scope.is_empty() {
        return;
    }
    let message = format!("{} route conflicts with {}", go_to_upper(kind), describe_site_domain_conflict(other, kind));
    append_rule_issue(issues, &scope, index, id, "domain", &message);
}

// ---- the rule batch ----

/// Go `preparedRuleBatch`: the normalized operations of a valid batch.
#[derive(Debug, Clone, Default)]
pub struct PreparedRuleBatch {
    pub create: Vec<Rule>,
    pub update: Vec<Rule>,
    pub delete_ids: Vec<i64>,
    pub set_enabled: Vec<RuleSetEnabledRequest>,
}

/// Go `collectReferencedRuleBatchIDs`.
pub fn collect_referenced_rule_batch_ids(req: &RuleBatchRequest) -> Vec<i64> {
    let mut ids = Vec::with_capacity(req.delete_ids.len() + req.update.len() + req.set_enabled.len());
    ids.extend(req.delete_ids.iter().copied());
    ids.extend(req.update.iter().map(|rule| rule.id));
    ids.extend(req.set_enabled.iter().map(|change| change.id));
    ids
}

/// Go `prepareRuleBatch`: validates every operation against the stored
/// rules (deletes first, then updates, enabled changes and creates) and
/// checks the projected enabled rules for listener conflicts with each
/// other and the enabled sites and ranges.
pub fn prepare_rule_batch(db: &dyn SqlRuleStore, req: &RuleBatchRequest) -> Result<(PreparedRuleBatch, Vec<RuleValidationIssue>)> {
    let mut prepared = PreparedRuleBatch::default();
    if req.create.is_empty() && req.update.is_empty() && req.delete_ids.is_empty() && req.set_enabled.is_empty() {
        let issue = RuleValidationIssue { scope: "request".into(), message: "at least one batch operation is required".into(), ..Default::default() };
        return Ok((prepared, vec![issue]));
    }

    let (known_ifaces, host_addrs) = load_host_validation_data()?;
    let existing_rules = db_get_enabled_rules(db)?;
    let referenced_rules = db_get_rules_by_ids(db, &collect_referenced_rule_batch_ids(req))?;
    let existing_sites = db_get_enabled_sites(db)?;
    let existing_ranges = db_get_enabled_ranges(db)?;

    let mut existing_by_id: BTreeMap<i64, Rule> = BTreeMap::new();
    let mut projected: BTreeMap<i64, ProjectedRuleState> = BTreeMap::new();
    for rule in existing_rules {
        existing_by_id.insert(rule.id, rule.clone());
        projected.insert(rule.id, ProjectedRuleState::existing(rule));
    }
    for rule in referenced_rules {
        existing_by_id.insert(rule.id, rule.clone());
        projected.entry(rule.id).or_insert_with(|| ProjectedRuleState::existing(rule));
    }

    let mut issues = Vec::new();
    let mut delete_set: BTreeSet<i64> = BTreeSet::new();
    for &id in req.delete_ids.iter() {
        if id <= 0 {
            append_rule_issue(&mut issues, "delete_ids", 0, id, "id", "must be greater than 0");
            continue;
        }
        if !delete_set.insert(id) {
            continue;
        }
        if projected.remove(&id).is_some() {
            prepared.delete_ids.push(id);
        }
    }

    let mut update_seen: BTreeSet<i64> = BTreeSet::new();
    for (i, raw) in req.update.iter().enumerate() {
        let index = i as i64 + 1;
        let (mut rule, rule_issues) = normalize_and_validate_rule(raw.clone(), "update", index, true, &known_ifaces, &host_addrs);
        let invalid = !rule_issues.is_empty();
        issues.extend(rule_issues);
        if invalid {
            continue;
        }
        if !update_seen.insert(rule.id) {
            append_rule_issue(&mut issues, "update", index, rule.id, "id", "duplicate rule id in update list");
            continue;
        }
        if delete_set.contains(&rule.id) {
            append_rule_issue(&mut issues, "update", index, rule.id, "id", "cannot update a rule scheduled for deletion");
            continue;
        }
        let Some(existing) = existing_by_id.get(&rule.id) else {
            append_rule_issue(&mut issues, "update", index, rule.id, "id", "rule not found");
            continue;
        };
        rule.enabled = existing.enabled;
        prepared.update.push(rule.clone());
        projected.insert(rule.id, ProjectedRuleState::new(rule, "update", index));
    }

    let mut set_enabled_seen: BTreeSet<i64> = BTreeSet::new();
    for (i, change) in req.set_enabled.iter().enumerate() {
        let index = i as i64 + 1;
        if change.id <= 0 {
            append_rule_issue(&mut issues, "set_enabled", index, change.id, "id", "must be greater than 0");
            continue;
        }
        if !set_enabled_seen.insert(change.id) {
            append_rule_issue(&mut issues, "set_enabled", index, change.id, "id", "duplicate rule id in set_enabled list");
            continue;
        }
        if delete_set.contains(&change.id) {
            append_rule_issue(&mut issues, "set_enabled", index, change.id, "id", "cannot change enabled state for a rule scheduled for deletion");
            continue;
        }
        let Some(state) = projected.get_mut(&change.id) else {
            append_rule_issue(&mut issues, "set_enabled", index, change.id, "id", "rule not found");
            continue;
        };
        state.rule.enabled = change.enabled;
        state.enable_scope = "set_enabled".into();
        state.enable_index = index;
        prepared.set_enabled.push(change.clone());
    }

    for (i, raw) in req.create.iter().enumerate() {
        let index = i as i64 + 1;
        let (mut rule, rule_issues) = normalize_and_validate_rule(raw.clone(), "create", index, false, &known_ifaces, &host_addrs);
        let invalid = !rule_issues.is_empty();
        issues.extend(rule_issues);
        if invalid {
            continue;
        }
        rule.id = 0;
        rule.enabled = true;
        prepared.create.push(rule);
    }

    let mut conflict_states: Vec<ProjectedRuleState> = projected.into_values().filter(|state| state.rule.enabled).collect();
    for (i, rule) in prepared.create.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        conflict_states.push(ProjectedRuleState::new(rule.clone(), "create", i as i64 + 1));
    }
    issues.extend(detect_projected_conflicts(&conflict_states, &project_existing_site_states(&existing_sites), &project_existing_range_states(&existing_ranges)));

    prepared.delete_ids.sort_unstable();
    Ok((prepared, issues))
}

// ---- sites, ranges and egress NATs ----

/// Go `loadEnabledValidationEntities`.
pub fn load_enabled_validation_entities(db: &dyn SqlRuleStore) -> Result<(Vec<Rule>, Vec<Site>, Vec<PortRange>)> {
    Ok((db_get_enabled_rules(db)?, db_get_enabled_sites(db)?, db_get_enabled_ranges(db)?))
}

fn single_item_issue(scope: &str, index: i64, id: i64, field: &str, message: &str) -> Vec<RuleValidationIssue> {
    vec![RuleValidationIssue { scope: scope.into(), index, id, field: field.into(), message: message.into() }]
}

/// Go `prepareSiteCreate`: the normalized site (enabled) and its issues.
pub fn prepare_site_create(db: &dyn SqlRuleStore, raw: Site) -> Result<(Site, Vec<RuleValidationIssue>)> {
    let (known_ifaces, host_addrs) = load_host_validation_data()?;
    let (mut site, validation_err) = normalize_and_validate_site(raw, false, &known_ifaces, &host_addrs);
    if !validation_err.is_empty() {
        return Ok((site, single_item_issue("create", 1, 0, "site", &validation_err)));
    }
    site.enabled = true;
    let (rules, sites, ranges) = load_enabled_validation_entities(db)?;
    let mut site_states = project_existing_site_states(&sites);
    site_states.push(ProjectedSiteState::new(site.clone(), "create", 1));
    let issues = detect_projected_conflicts(&project_existing_rule_states(&rules), &site_states, &project_existing_range_states(&ranges));
    Ok((site, issues))
}

/// Go `prepareSiteUpdate`: the normalized site (keeping its enabled state)
/// and its issues; `site not found` when it does not exist.
pub fn prepare_site_update(db: &dyn SqlRuleStore, raw: Site) -> Result<(Site, Vec<RuleValidationIssue>)> {
    let (known_ifaces, host_addrs) = load_host_validation_data()?;
    let raw_id = raw.id;
    let (mut site, validation_err) = normalize_and_validate_site(raw, true, &known_ifaces, &host_addrs);
    if !validation_err.is_empty() {
        return Ok((site, single_item_issue("update", 1, raw_id, "site", &validation_err)));
    }
    let (rules, sites, ranges) = load_enabled_validation_entities(db)?;
    let current = match db_get_site(db, site.id) {
        Ok(current) => current,
        Err(err) if is_no_rows(&err) => return Ok((site, single_item_issue("update", 1, raw_id, "id", "site not found"))),
        Err(err) => return Err(err),
    };
    site.enabled = current.enabled;
    let mut site_states: Vec<ProjectedSiteState> = sites.into_iter().filter(|existing| existing.id != site.id).map(ProjectedSiteState::existing).collect();
    site_states.push(ProjectedSiteState::new(site.clone(), "update", 1));
    let issues = detect_projected_conflicts(&project_existing_rule_states(&rules), &site_states, &project_existing_range_states(&ranges));
    Ok((site, issues))
}

/// Go `prepareSiteEnabledState`: the site with its enabled state flipped
/// (or set to `enabled`) and the conflicts that would cause.
pub fn prepare_site_enabled_state(db: &dyn SqlRuleStore, id: i64, enabled: Option<bool>) -> Result<(Site, Vec<RuleValidationIssue>)> {
    let (rules, sites, ranges) = load_enabled_validation_entities(db)?;
    let current = match db_get_site(db, id) {
        Ok(current) => current,
        Err(err) if is_no_rows(&err) => return Ok((Site::default(), single_item_issue("toggle", 0, id, "id", "site not found"))),
        Err(err) => return Err(err),
    };
    let mut site_states: Vec<ProjectedSiteState> = sites.into_iter().filter(|existing| existing.id != id).map(ProjectedSiteState::existing).collect();
    let mut target = current.clone();
    target.enabled = enabled.unwrap_or(!current.enabled);
    site_states.push(ProjectedSiteState {
        site: target.clone(),
        content_scope: "existing".into(),
        content_index: -1,
        enable_scope: "toggle".into(),
        enable_index: 0,
    });
    let issues = detect_projected_conflicts(&project_existing_rule_states(&rules), &site_states, &project_existing_range_states(&ranges));
    Ok((target, issues))
}

/// Go `prepareRangeCreate`.
pub fn prepare_range_create(db: &dyn SqlRuleStore, raw: PortRange) -> Result<(PortRange, Vec<RuleValidationIssue>)> {
    let (known_ifaces, host_addrs) = load_host_validation_data()?;
    let (mut pr, validation_err) = normalize_and_validate_range(raw, false, &known_ifaces, &host_addrs);
    if !validation_err.is_empty() {
        return Ok((pr, single_item_issue("create", 1, 0, "range", &validation_err)));
    }
    pr.enabled = true;
    let (rules, sites, ranges) = load_enabled_validation_entities(db)?;
    let mut range_states = project_existing_range_states(&ranges);
    range_states.push(ProjectedRangeState::new(pr.clone(), "create", 1));
    let issues = detect_projected_conflicts(&project_existing_rule_states(&rules), &project_existing_site_states(&sites), &range_states);
    Ok((pr, issues))
}

/// Go `prepareRangeUpdate`.
pub fn prepare_range_update(db: &dyn SqlRuleStore, raw: PortRange) -> Result<(PortRange, Vec<RuleValidationIssue>)> {
    let (known_ifaces, host_addrs) = load_host_validation_data()?;
    let raw_id = raw.id;
    let (mut pr, validation_err) = normalize_and_validate_range(raw, true, &known_ifaces, &host_addrs);
    if !validation_err.is_empty() {
        return Ok((pr, single_item_issue("update", 1, raw_id, "range", &validation_err)));
    }
    let (rules, sites, ranges) = load_enabled_validation_entities(db)?;
    let current = match db_get_range(db, pr.id) {
        Ok(current) => current,
        Err(err) if is_no_rows(&err) => return Ok((pr, single_item_issue("update", 1, raw_id, "id", "range not found"))),
        Err(err) => return Err(err),
    };
    pr.enabled = current.enabled;
    let mut range_states: Vec<ProjectedRangeState> = ranges.into_iter().filter(|existing| existing.id != pr.id).map(ProjectedRangeState::existing).collect();
    range_states.push(ProjectedRangeState::new(pr.clone(), "update", 1));
    let issues = detect_projected_conflicts(&project_existing_rule_states(&rules), &project_existing_site_states(&sites), &range_states);
    Ok((pr, issues))
}

/// Go `prepareRangeToggle`: the range with its enabled state flipped.
pub fn prepare_range_toggle(db: &dyn SqlRuleStore, id: i64) -> Result<(PortRange, Vec<RuleValidationIssue>)> {
    let (rules, sites, ranges) = load_enabled_validation_entities(db)?;
    let current = match db_get_range(db, id) {
        Ok(current) => current,
        Err(err) if is_no_rows(&err) => return Ok((PortRange::default(), single_item_issue("toggle", 0, id, "id", "range not found"))),
        Err(err) => return Err(err),
    };
    let mut range_states: Vec<ProjectedRangeState> = ranges.into_iter().filter(|existing| existing.id != id).map(ProjectedRangeState::existing).collect();
    let mut target = current.clone();
    target.enabled = !current.enabled;
    range_states.push(ProjectedRangeState {
        port_range: target.clone(),
        content_scope: "existing".into(),
        content_index: -1,
        enable_scope: "toggle".into(),
        enable_index: 0,
    });
    let issues = detect_projected_conflicts(&project_existing_rule_states(&rules), &project_existing_site_states(&sites), &range_states);
    Ok((target, issues))
}

/// Go `normalizeAndValidateEgressNAT`: the normalized NAT (child `*` is
/// the parent's every child; a single-target parent becomes its parent
/// with it as child) and the first problem ("" when valid).
pub fn normalize_and_validate_egress_nat(
    mut raw: EgressNAT,
    require_id: bool,
    known_ifaces: &BTreeSet<String>,
    iface_by_name: &BTreeMap<String, InterfaceInfo>,
    host_addrs: &HostInterfaceAddrs,
) -> (EgressNAT, String) {
    raw.parent_interface = go_trim_space(&raw.parent_interface).to_string();
    raw.child_interface = go_trim_space(&raw.child_interface).to_string();
    raw.out_interface = go_trim_space(&raw.out_interface).to_string();
    raw.out_source_ip = go_trim_space(&raw.out_source_ip).to_string();
    raw.protocol = normalize_egress_nat_protocol(&raw.protocol);
    raw.nat_type = normalize_egress_nat_type(&raw.nat_type);
    if raw.child_interface == "*" {
        raw.child_interface.clear();
    }

    if require_id && raw.id <= 0 {
        return (raw, "id is required".into());
    }
    if !require_id && raw.id != 0 {
        return (raw, "id must be omitted when creating an egress nat".into());
    }
    if raw.parent_interface.is_empty() || raw.out_interface.is_empty() {
        return (raw, "parent_interface and out_interface are required".into());
    }
    if !is_valid_egress_nat_protocol(&raw.protocol) {
        return (raw, "protocol must include one or more of tcp, udp, icmp".into());
    }
    if !is_valid_egress_nat_type(&raw.nat_type) {
        return (raw, "nat_type must be symmetric or full_cone".into());
    }
    if egress_nat_uses_single_target_parent(&raw, iface_by_name) && raw.parent_interface == raw.out_interface {
        return (raw, "parent_interface must be different from out_interface when selecting a single target interface".into());
    }
    let mut raw = normalize_egress_nat_scope(raw, iface_by_name);
    if !raw.child_interface.is_empty() && raw.child_interface == raw.out_interface {
        return (raw, "child_interface must be different from out_interface".into());
    }
    if !known_ifaces.contains(&raw.parent_interface) {
        return (raw, "parent_interface does not exist on this host".into());
    }
    if !known_ifaces.contains(&raw.out_interface) {
        return (raw, "out_interface does not exist on this host".into());
    }
    if !raw.child_interface.is_empty() {
        let Some(child_info) = iface_by_name.get(&raw.child_interface) else {
            return (raw, "child_interface does not exist on this host".into());
        };
        if go_trim_space(&child_info.parent) != raw.parent_interface {
            return (raw, "child_interface is not attached to the selected parent_interface".into());
        }
    }
    match normalize_optional_specific_ip(&raw.out_source_ip) {
        Err(message) => return (raw, format!("out_source_ip {message}")),
        Ok(normalized) => raw.out_source_ip = normalized,
    }
    if !raw.out_source_ip.is_empty() {
        if ip_literal_family(&raw.out_source_ip) != IP_FAMILY_IPV4 {
            return (raw, "out_source_ip must be a valid IPv4 address".into());
        }
        let message = validate_local_source_ip(&raw.out_source_ip, &raw.out_interface, host_addrs);
        if !message.is_empty() {
            return (raw, format!("out_source_ip {message}"));
        }
    }
    (raw, String::new())
}

/// Go `egressNATValidationField`: the field an egress NAT message is
/// about, by its leading field name.
pub fn egress_nat_validation_field(message: &str) -> String {
    let text = go_trim_space(message);
    for prefix in ["id ", "parent_interface ", "child_interface ", "out_interface ", "out_source_ip ", "protocol ", "nat_type "] {
        if text.starts_with(prefix) {
            return prefix.trim_end_matches(' ').to_string();
        }
    }
    match text {
        "id is required" | "id must be omitted when creating an egress nat" => "id".into(),
        "parent_interface must be different from out_interface when selecting a single target interface" => "parent_interface".into(),
        _ => "egress_nat".into(),
    }
}

/// Go `egressNATScopeDescriptor`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressNATScopeDescriptor {
    pub parent: String,
    pub target: String,
    pub wildcard: bool,
}

/// Go `describeEgressNATScope`.
pub fn describe_egress_nat_scope(item: &EgressNAT, iface_by_name: &BTreeMap<String, InterfaceInfo>) -> EgressNATScopeDescriptor {
    let item = normalize_egress_nat_scope(item.clone(), iface_by_name);
    let parent = go_trim_space(&item.parent_interface).to_string();
    let child = go_trim_space(&item.child_interface).to_string();
    if !child.is_empty() {
        return EgressNATScopeDescriptor { parent, target: child, wildcard: false };
    }
    EgressNATScopeDescriptor { parent, target: String::new(), wildcard: true }
}

/// Go `egressNATScopesOverlap`.
pub fn egress_nat_scopes_overlap(a: &EgressNAT, b: &EgressNAT, iface_by_name: &BTreeMap<String, InterfaceInfo>) -> bool {
    let (scope_a, scope_b) = (describe_egress_nat_scope(a, iface_by_name), describe_egress_nat_scope(b, iface_by_name));
    if scope_a.parent.is_empty() || scope_b.parent.is_empty() {
        return false;
    }
    if scope_a.wildcard || scope_b.wildcard {
        return scope_a.parent == scope_b.parent;
    }
    !scope_a.target.is_empty() && scope_a.target == scope_b.target
}

/// Go `egressNATScopesConflict`: a child scope overrides its parent's
/// default for the selected protocols; equal scopes stay ambiguous.
pub fn egress_nat_scopes_conflict(a: &EgressNAT, b: &EgressNAT, iface_by_name: &BTreeMap<String, InterfaceInfo>) -> bool {
    if !egress_nat_scopes_overlap(a, b, iface_by_name) {
        return false;
    }
    let (scope_a, scope_b) = (describe_egress_nat_scope(a, iface_by_name), describe_egress_nat_scope(b, iface_by_name));
    scope_a.wildcard == scope_b.wildcard || scope_a.parent != scope_b.parent
}

/// Go `validateProjectedEgressNATs`: the first enabled NAT whose protocols
/// and scope conflict with the target's (ID 0 for a create, else `id`).
pub fn validate_projected_egress_nats(items: &[EgressNAT], iface_by_name: &BTreeMap<String, InterfaceInfo>, scope: &str, id: i64) -> Vec<RuleValidationIssue> {
    let target_index = items.iter().position(|item| if scope == "create" { item.id == 0 } else { item.id == id });
    let Some(target_index) = target_index else { return Vec::new() };
    let target = &items[target_index];
    if !target.enabled {
        return Vec::new();
    }
    let field = if go_trim_space(&target.child_interface).is_empty() { "parent_interface" } else { "child_interface" };
    for (i, other) in items.iter().enumerate() {
        if i == target_index || !other.enabled {
            continue;
        }
        if !rule_protocols_overlap(&normalize_egress_nat_protocol(&target.protocol), &normalize_egress_nat_protocol(&other.protocol)) {
            continue;
        }
        if !egress_nat_scopes_conflict(target, other, iface_by_name) {
            continue;
        }
        return single_item_issue(scope, 0, id, field, &format!("egress nat scope conflicts with egress nat #{}", other.id));
    }
    Vec::new()
}

/// Go `prepareEgressNATCreate`: the normalized NAT (enabled) and its
/// issues.
pub fn prepare_egress_nat_create(db: &dyn SqlRuleStore, raw: EgressNAT) -> Result<(EgressNAT, Vec<RuleValidationIssue>)> {
    let (known_ifaces, iface_by_name, host_addrs) = load_validation_interface_data()?;
    let (mut item, validation_err) = normalize_and_validate_egress_nat(raw, false, &known_ifaces, &iface_by_name, &host_addrs);
    if !validation_err.is_empty() {
        return Ok((item, single_item_issue("create", 1, 0, &egress_nat_validation_field(&validation_err), &validation_err)));
    }
    item.enabled = true;
    let mut projected = db_get_enabled_egress_nats(db)?;
    projected.push(item.clone());
    let issues = validate_projected_egress_nats(&projected, &iface_by_name, "create", 0);
    Ok((item, issues))
}

/// Go `prepareEgressNATUpdate`: the normalized NAT (keeping its enabled
/// state) and its issues; `egress nat not found` when it does not exist.
pub fn prepare_egress_nat_update(db: &dyn SqlRuleStore, raw: EgressNAT) -> Result<(EgressNAT, Vec<RuleValidationIssue>)> {
    let (known_ifaces, iface_by_name, host_addrs) = load_validation_interface_data()?;
    let raw_id = raw.id;
    let (mut item, validation_err) = normalize_and_validate_egress_nat(raw, true, &known_ifaces, &iface_by_name, &host_addrs);
    if !validation_err.is_empty() {
        return Ok((item, single_item_issue("update", 1, raw_id, &egress_nat_validation_field(&validation_err), &validation_err)));
    }
    let existing = db_get_enabled_egress_nats(db)?;
    let current = match db_get_egress_nat(db, item.id) {
        Ok(current) => current,
        Err(err) if is_no_rows(&err) => return Ok((item, single_item_issue("update", 1, raw_id, "id", "egress nat not found"))),
        Err(err) => return Err(err),
    };
    item.enabled = current.enabled;
    let mut projected: Vec<EgressNAT> = existing.into_iter().filter(|other| other.id != item.id).collect();
    projected.push(item.clone());
    let issues = validate_projected_egress_nats(&projected, &iface_by_name, "update", item.id);
    Ok((item, issues))
}

/// Go `prepareEgressNATToggle`: the NAT with its enabled state flipped.
pub fn prepare_egress_nat_toggle(db: &dyn SqlRuleStore, id: i64) -> Result<(EgressNAT, Vec<RuleValidationIssue>)> {
    let (_, iface_by_name, _) = load_validation_interface_data()?;
    let items = db_get_enabled_egress_nats(db)?;
    let current = match db_get_egress_nat(db, id) {
        Ok(current) => current,
        Err(err) if is_no_rows(&err) => return Ok((EgressNAT::default(), single_item_issue("toggle", 0, id, "id", "egress nat not found"))),
        Err(err) => return Err(err),
    };
    let mut projected: Vec<EgressNAT> = items.into_iter().filter(|item| item.id != id).collect();
    let mut target = current.clone();
    target.enabled = !current.enabled;
    projected.push(target.clone());
    let issues = validate_projected_egress_nats(&projected, &iface_by_name, "toggle", id);
    Ok((target, issues))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod fixture_tests;
