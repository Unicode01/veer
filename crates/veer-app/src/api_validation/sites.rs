//! The validation only the site handlers need: the normalizer, the domain
//! conflicts and the `prepareSite*` steps.

use super::*;
use crate::db::db_get_site;
use crate::shared_site_domain::normalize_shared_site_domain;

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
    if let Some(message) = text_length_refusal(&site.tag, MAX_LABEL_CHARS) {
        return (site, format!("tag {message}"));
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

/// Go `detectSiteDomainConflicts`: two enabled sites routing the same
/// domain over the same protocol (HTTP or HTTPS).
pub(super) fn detect_site_domain_conflicts(states: &[ProjectedSiteState]) -> Vec<RuleValidationIssue> {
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
