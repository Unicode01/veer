//! Port of internal/app/ipv6_assignment.go: IPv6 assignment normalization
//! and validation, the intent of an assigned prefix (single address,
//! SLAAC /64, manual delegation), and the rebasing of an assignment onto
//! the parent interface's current prefix after a delegation change.
//!
//! Go's `*net.IPNet` is `veer_sys::goip::IpNet` (`None` for nil).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_sys::goip::{self, IpNet};
use veer_sys::netutil;

use crate::config::go_trim_space;
use crate::gosync::{Mutex, MutexGuard, RwLock};
use crate::host_network::{load_current_host_network_interfaces, HostNetworkInterface};
use crate::ip_family::{canonical_ip_literal, parse_ip_literal, IP_FAMILY_IPV6};
use crate::model::{IPv6Assignment, RuleValidationIssue};

pub use pending::*;

/// Go `ipv6AssignmentIntent`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ipv6AssignmentIntent {
    pub kind: String,
    pub addressing: String,
    pub prefix_len: i64,
}

pub const IPV6_ASSIGNMENT_INTENT_SINGLE_ADDRESS: &str = "single_address";
pub const IPV6_ASSIGNMENT_INTENT_DELEGATED_PREFIX: &str = "delegated_prefix";
pub const IPV6_ASSIGNMENT_ADDRESSING_STATIC: &str = "static";
pub const IPV6_ASSIGNMENT_ADDRESSING_SLAAC_RECOMMENDED: &str = "slaac_recommended";
pub const IPV6_ASSIGNMENT_ADDRESSING_MANUAL_DELEGATION: &str = "manual_delegation";

/// A replacement for the host interface inventory (Go
/// `loadHostNetworkInterfacesForIPv6AssignmentTests`).
pub type Ipv6AssignmentHostInterfacesLoader = Arc<dyn Fn() -> Result<Vec<HostNetworkInterface>> + Send + Sync>;

static LOAD_HOST_NETWORK_INTERFACES_FOR_IPV6_ASSIGNMENT_TESTS: RwLock<Option<Ipv6AssignmentHostInterfacesLoader>> = RwLock::new(None);
static IPV6_ASSIGNMENT_TEST_HOOK_LOCK: Mutex<()> = Mutex::new(());

/// Sets or clears (`None`) the test hook; process-wide like the Go
/// variable. Tests that set it hold [`ipv6_assignment_test_hook_guard`].
pub fn set_load_host_network_interfaces_for_ipv6_assignment_tests(loader: Option<Ipv6AssignmentHostInterfacesLoader>) {
    *LOAD_HOST_NETWORK_INTERFACES_FOR_IPV6_ASSIGNMENT_TESTS.write() = loader;
}

/// Serializes the tests that set the hook.
pub fn ipv6_assignment_test_hook_guard() -> MutexGuard<'static, ()> {
    IPV6_ASSIGNMENT_TEST_HOOK_LOCK.lock()
}

/// Go `loadIPv6AssignmentHostNetworkInterfaces` (blocks: netlink).
pub fn load_ipv6_assignment_host_network_interfaces() -> Result<Vec<HostNetworkInterface>> {
    let hook = LOAD_HOST_NETWORK_INTERFACES_FOR_IPV6_ASSIGNMENT_TESTS.read().clone();
    match hook {
        Some(load) => load(),
        None => load_current_host_network_interfaces(),
    }
}

/// Go `normalizeSpecificIPv6`: the canonical literal and the address.
pub fn normalize_specific_ipv6(value: &str) -> Result<(String, IpAddr)> {
    let Some(ip) = parse_ip_literal(value) else {
        return Err(anyhow!("must be a valid IPv6 address"));
    };
    if goip::to4(&ip).is_some() {
        return Err(anyhow!("must be a valid IPv6 address"));
    }
    let ip = IpAddr::from(goip::to16(&ip));
    if goip::is_loopback(&ip) || goip::is_unspecified(&ip) {
        return Err(anyhow!("must be a specific non-loopback IPv6 address"));
    }
    Ok((canonical_ip_literal(Some(&ip)), ip))
}

/// Go `normalizeIPv6Prefix`.
pub fn normalize_ipv6_prefix(value: &str) -> Result<(String, IpNet)> {
    netutil::normalize_ipv6_prefix(value)
}

/// Go `normalizeIPv6AssignmentLegacyPrefix`: an address with a prefix
/// length (128 when 0), or a CIDR.
pub fn normalize_ipv6_assignment_legacy_prefix(address: &str, prefix_len: i64) -> Result<(String, IpNet)> {
    let text = go_trim_space(address);
    if text.is_empty() {
        return Err(anyhow!("is required"));
    }
    if text.contains('/') {
        return normalize_ipv6_prefix(text);
    }
    let (_, ip) = normalize_specific_ipv6(text)?;
    let prefix_len = if prefix_len == 0 { 128 } else { prefix_len };
    if !(1..=128).contains(&prefix_len) {
        return Err(anyhow!("must be between 1 and 128"));
    }
    let Some(masked) = goip::ip_mask(&ip, prefix_len as i32, 128) else {
        return Err(anyhow!("must be between 1 and 128"));
    };
    let prefix = IpNet::new(masked, prefix_len as u8);
    Ok((prefix.to_string(), prefix))
}

/// Go `hydrateIPv6AssignmentCompatibilityFields`: trims the text fields and
/// fills assigned_prefix, address and prefix_len from each other.
pub fn hydrate_ipv6_assignment_compatibility_fields(item: &mut IPv6Assignment) {
    for field in [&mut item.parent_interface, &mut item.target_interface, &mut item.parent_prefix, &mut item.assigned_prefix, &mut item.address, &mut item.remark] {
        *field = go_trim_space(field).to_string();
    }
    let parsed = if !item.assigned_prefix.is_empty() {
        normalize_ipv6_prefix(&item.assigned_prefix)
    } else if !item.address.is_empty() {
        normalize_ipv6_assignment_legacy_prefix(&item.address, item.prefix_len)
    } else {
        return;
    };
    let Ok((normalized, prefix)) = parsed else { return };
    item.assigned_prefix = normalized;
    item.address = canonical_ip_literal(Some(&prefix.ip));
    item.prefix_len = prefix.size().0 as i64;
}

/// Go `normalizeIPv6AssignmentRequestedPrefix`: the normalized assigned
/// prefix, or the field the error belongs to.
pub fn normalize_ipv6_assignment_requested_prefix(item: &IPv6Assignment) -> (Result<(String, IpNet)>, &'static str) {
    let assigned_prefix = go_trim_space(&item.assigned_prefix);
    if !assigned_prefix.is_empty() {
        return (normalize_ipv6_prefix(assigned_prefix), "assigned_prefix");
    }
    if go_trim_space(&item.address).is_empty() {
        return (Err(anyhow!("is required")), "assigned_prefix");
    }
    let result = normalize_ipv6_assignment_legacy_prefix(&item.address, item.prefix_len);
    let field = match &result {
        Err(err) if format!("{err:#}") == "must be between 1 and 128" => "prefix_len",
        _ => "address",
    };
    (result, field)
}

/// Go `classifyIPv6AssignmentIntent`: the target-side use of a prefix. The
/// runtime routes or delegates the prefix to the target instead of binding
/// it onto the host-side target interface.
pub fn classify_ipv6_assignment_intent(prefix: Option<&IpNet>) -> Ipv6AssignmentIntent {
    let mut intent = Ipv6AssignmentIntent {
        kind: IPV6_ASSIGNMENT_INTENT_DELEGATED_PREFIX.into(),
        addressing: IPV6_ASSIGNMENT_ADDRESSING_MANUAL_DELEGATION.into(),
        prefix_len: 0,
    };
    let Some(prefix) = prefix else { return intent };
    let (ones, bits) = prefix.size();
    intent.prefix_len = ones as i64;
    if ones < 0 || bits != 128 {
        return intent;
    }
    if ones == 128 {
        intent.kind = IPV6_ASSIGNMENT_INTENT_SINGLE_ADDRESS.into();
        intent.addressing = IPV6_ASSIGNMENT_ADDRESSING_STATIC.into();
        return intent;
    }
    if ones == 64 {
        intent.addressing = IPV6_ASSIGNMENT_ADDRESSING_SLAAC_RECOMMENDED.into();
    }
    intent
}

/// Go `ipv6PrefixContainsPrefix`.
pub fn ipv6_prefix_contains_prefix(parent: Option<&IpNet>, child: Option<&IpNet>) -> bool {
    netutil::ipv6_prefix_contains(parent, child)
}

/// Go `ipv6PrefixesOverlap`.
pub fn ipv6_prefixes_overlap(a: Option<&IpNet>, b: Option<&IpNet>) -> bool {
    netutil::ipv6_prefixes_overlap(a, b)
}

/// Go `hostNetworkInterfaceIPv6Prefixes`: the interface's IPv6 CIDRs,
/// deduplicated in order.
pub fn host_network_interface_ipv6_prefixes(item: &HostNetworkInterface) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for address in item.addresses.iter() {
        if address.family != IP_FAMILY_IPV6 {
            continue;
        }
        let prefix = go_trim_space(&address.cidr);
        if prefix.is_empty() || !seen.insert(prefix.to_string()) {
            continue;
        }
        out.push(prefix.to_string());
    }
    out
}

/// Go `ipv6ParentPrefixSelectionClass`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6ParentPrefixSelectionClass {
    Other,
    Public,
    Ula,
}

impl Ipv6ParentPrefixSelectionClass {
    /// The Go string value.
    pub fn as_str(self) -> &'static str {
        match self {
            Ipv6ParentPrefixSelectionClass::Other => "other",
            Ipv6ParentPrefixSelectionClass::Public => "public",
            Ipv6ParentPrefixSelectionClass::Ula => "ula",
        }
    }
}

/// Go `ipv6ParentPrefixCandidate`.
#[derive(Debug, Clone)]
struct Ipv6ParentPrefixCandidate {
    text: String,
    prefix: IpNet,
}

/// Go `isIPv6ULA`.
pub fn is_ipv6_ula(ip: &IpAddr) -> bool {
    goip::to4(ip).is_none() && goip::to16(ip)[0] & 0xfe == 0xfc
}

/// Go `net.IP.IsGlobalUnicast` of a 16-byte address.
fn is_global_unicast(ip: &IpAddr) -> bool {
    let broadcast = goip::to4(ip).is_some_and(|v4| v4 == std::net::Ipv4Addr::BROADCAST);
    !broadcast && !goip::is_unspecified(ip) && !goip::is_loopback(ip) && !goip::is_multicast(ip) && !goip::is_link_local_unicast(ip)
}

/// Go `classifyIPv6ParentPrefixSelection`.
pub fn classify_ipv6_parent_prefix_selection(prefix: Option<&IpNet>) -> Ipv6ParentPrefixSelectionClass {
    let Some(ip) = prefix.and_then(IpNet::masked_ip) else {
        return Ipv6ParentPrefixSelectionClass::Other;
    };
    if goip::to4(&ip).is_some() {
        return Ipv6ParentPrefixSelectionClass::Other;
    }
    if is_ipv6_ula(&ip) {
        Ipv6ParentPrefixSelectionClass::Ula
    } else if is_global_unicast(&ip) && !goip::is_link_local_unicast(&ip) {
        Ipv6ParentPrefixSelectionClass::Public
    } else {
        Ipv6ParentPrefixSelectionClass::Other
    }
}

/// Go `selectCurrentIPv6ParentPrefix`: the stored parent prefix if the
/// interface still has it, else its only current prefix of the same length
/// and class.
pub fn select_current_ipv6_parent_prefix(item: &HostNetworkInterface, stored: Option<&IpNet>) -> Result<(String, IpNet)> {
    let Some(stored) = stored else {
        return Err(anyhow!("parent prefix is required"));
    };
    let stored_text = stored.to_string();
    if host_network_interface_has_prefix(item, &stored_text) {
        return Ok((stored_text, *stored));
    }
    let (stored_ones, stored_bits) = stored.size();
    if stored_ones < 0 || stored_bits != 128 {
        return Err(anyhow!("parent prefix {stored_text} must be a valid IPv6 prefix"));
    }
    let mut candidates = Vec::new();
    for prefix_text in host_network_interface_ipv6_prefixes(item) {
        let Ok((normalized, prefix)) = normalize_ipv6_prefix(&prefix_text) else { continue };
        let (ones, bits) = prefix.size();
        if ones != stored_ones || bits != 128 {
            continue;
        }
        candidates.push(Ipv6ParentPrefixCandidate { text: normalized, prefix });
    }
    let candidates = filter_ipv6_parent_prefix_candidates_by_class(candidates, classify_ipv6_parent_prefix_selection(Some(stored)));
    let name = go_trim_space(&item.name);
    match candidates.len() {
        0 => Err(anyhow!("parent prefix {stored_text} is not present on {name} and no current matching IPv6 /{stored_ones} prefix is available")),
        1 => Ok((candidates[0].text.clone(), candidates[0].prefix)),
        _ => {
            let names: Vec<&str> = candidates.iter().map(|c| c.text.as_str()).collect();
            Err(anyhow!(
                "parent prefix {stored_text} is not present on {name} and multiple current matching IPv6 /{stored_ones} prefixes exist: {}",
                names.join(", ")
            ))
        }
    }
}

/// Go `filterIPv6ParentPrefixCandidatesByClass`.
fn filter_ipv6_parent_prefix_candidates_by_class(candidates: Vec<Ipv6ParentPrefixCandidate>, want: Ipv6ParentPrefixSelectionClass) -> Vec<Ipv6ParentPrefixCandidate> {
    if candidates.is_empty() || want == Ipv6ParentPrefixSelectionClass::Other {
        return candidates;
    }
    candidates.into_iter().filter(|c| classify_ipv6_parent_prefix_selection(Some(&c.prefix)) == want).collect()
}

/// Go `rebaseIPv6PrefixWithinParent`.
pub fn rebase_ipv6_prefix_within_parent(stored_parent: Option<&IpNet>, current_parent: Option<&IpNet>, assigned: Option<&IpNet>) -> Result<IpNet> {
    netutil::rebase_ipv6_prefix_within_parent(stored_parent, current_parent, assigned)
}

/// Go `resolveIPv6AssignmentForCurrentHost`: the assignment moved onto the
/// parent interface's current prefix (true when it changed).
pub fn resolve_ipv6_assignment_for_current_host(mut item: IPv6Assignment, iface_by_name: &BTreeMap<String, HostNetworkInterface>) -> Result<(IPv6Assignment, bool)> {
    hydrate_ipv6_assignment_compatibility_fields(&mut item);
    if item.upstream_routed || iface_by_name.is_empty() {
        return Ok((item, false));
    }
    let parent_interface = go_trim_space(&item.parent_interface).to_string();
    if parent_interface.is_empty() {
        return Ok((item, false));
    }
    let Some(iface) = iface_by_name.get(&parent_interface) else {
        return Ok((item, false));
    };
    let parent_prefix_text = go_trim_space(&item.parent_prefix).to_string();
    if parent_prefix_text.is_empty() {
        return Ok((item, false));
    }
    let Ok((normalized_parent_prefix, stored_parent)) = normalize_ipv6_prefix(&parent_prefix_text) else {
        return Ok((item, false));
    };
    if host_network_interface_has_prefix(iface, &normalized_parent_prefix) {
        return Ok((item, false));
    }
    let (current_parent_text, current_parent) = select_current_ipv6_parent_prefix(iface, Some(&stored_parent))?;
    let (requested, _) = normalize_ipv6_assignment_requested_prefix(&item);
    let Ok((assigned_prefix_text, assigned_prefix)) = requested else {
        return Ok((item, false));
    };
    let rebased = rebase_ipv6_prefix_within_parent(Some(&stored_parent), Some(&current_parent), Some(&assigned_prefix))?;
    item.parent_prefix = current_parent_text;
    item.assigned_prefix = rebased.to_string();
    item.address = canonical_ip_literal(Some(&rebased.ip));
    item.prefix_len = rebased.size().0 as i64;
    if item.assigned_prefix == assigned_prefix_text && item.parent_prefix == normalized_parent_prefix {
        return Ok((item, false));
    }
    Ok((item, true))
}

/// Go `resolveIPv6AssignmentsForCurrentHost`: every enabled assignment
/// resolved, with a warning for each that could not be.
pub fn resolve_ipv6_assignments_for_current_host(items: &[IPv6Assignment], iface_by_name: &BTreeMap<String, HostNetworkInterface>) -> (Vec<IPv6Assignment>, Vec<String>) {
    let mut resolved = items.to_vec();
    if items.is_empty() || iface_by_name.is_empty() {
        return (resolved, Vec::new());
    }
    let mut warnings = Vec::new();
    for item in resolved.iter_mut() {
        if !item.enabled {
            continue;
        }
        match resolve_ipv6_assignment_for_current_host(item.clone(), iface_by_name) {
            Ok((current, _)) => *item = current,
            Err(err) => warnings.push(format!("assignment #{} resolve current parent prefix: {err:#}", item.id)),
        }
    }
    (resolved, warnings)
}

/// Go `hostNetworkInterfaceHasPrefix`.
pub fn host_network_interface_has_prefix(item: &HostNetworkInterface, prefix: &str) -> bool {
    item.addresses.iter().any(|address| address.family == IP_FAMILY_IPV6 && address.cidr == prefix)
}

/// Go `hostNetworkHasAddress`.
pub fn host_network_has_address(items: &[HostNetworkInterface], address: &str) -> bool {
    items.iter().any(|item| item.addresses.iter().any(|current| current.ip == address))
}

/// Go `normalizeAndValidateIPv6Assignment`.
pub fn normalize_and_validate_ipv6_assignment(
    mut item: IPv6Assignment,
    scope: &str,
    require_id: bool,
    iface_by_name: &BTreeMap<String, HostNetworkInterface>,
    host_ifaces: &[HostNetworkInterface],
    existing: &[IPv6Assignment],
) -> (IPv6Assignment, Vec<RuleValidationIssue>) {
    for field in [&mut item.parent_interface, &mut item.target_interface, &mut item.parent_prefix, &mut item.assigned_prefix, &mut item.address, &mut item.remark] {
        *field = go_trim_space(field).to_string();
    }
    let mut issues = Vec::new();
    let id = item.id;
    let mut issue = |field: &str, message: &str| append_rule_issue(&mut issues, scope, 0, id, field, message);
    if require_id {
        if item.id <= 0 {
            issue("id", "is required");
        }
    } else if item.id != 0 {
        issue("id", "must be omitted when creating an ipv6 assignment");
    }
    if item.parent_interface.is_empty() {
        issue("parent_interface", "is required");
    }
    if item.target_interface.is_empty() {
        issue("target_interface", "is required");
    }
    if !item.parent_interface.is_empty() && !iface_by_name.contains_key(&item.parent_interface) {
        issue("parent_interface", "interface does not exist on this host");
    }
    if !item.target_interface.is_empty() && !iface_by_name.contains_key(&item.target_interface) {
        issue("target_interface", "interface does not exist on this host");
    }
    if !item.parent_interface.is_empty() && !item.target_interface.is_empty() && item.parent_interface == item.target_interface {
        issue("target_interface", "must be different from parent_interface");
    }

    let mut prefix_net = None;
    match normalize_ipv6_prefix(&item.parent_prefix) {
        Err(err) => issue("parent_prefix", &format!("{err:#}")),
        Ok((normalized, parsed)) => {
            item.parent_prefix = normalized;
            prefix_net = Some(parsed);
        }
    }
    let mut assigned_prefix_net = None;
    match normalize_ipv6_assignment_requested_prefix(&item) {
        (Err(err), field) => issue(field, &format!("{err:#}")),
        (Ok((normalized, parsed)), _) => {
            item.assigned_prefix = normalized;
            item.address = canonical_ip_literal(Some(&parsed.ip));
            item.prefix_len = parsed.size().0 as i64;
            assigned_prefix_net = Some(parsed);
        }
    }
    let intent = classify_ipv6_assignment_intent(assigned_prefix_net.as_ref());

    if !item.parent_interface.is_empty() && !item.parent_prefix.is_empty() {
        if let Some(iface) = iface_by_name.get(&item.parent_interface) {
            if !host_network_interface_has_prefix(iface, &item.parent_prefix) {
                issue("parent_prefix", "must exist on the selected parent_interface");
            }
        }
    }
    if prefix_net.is_some() && assigned_prefix_net.is_some() && !ipv6_prefix_contains_prefix(prefix_net.as_ref(), assigned_prefix_net.as_ref()) {
        issue("assigned_prefix", "must be contained within parent_prefix");
    }
    if intent.kind == IPV6_ASSIGNMENT_INTENT_SINGLE_ADDRESS && !item.address.is_empty() && host_network_has_address(host_ifaces, &item.address) {
        issue("address", "is already assigned on the host");
    }
    for current in existing {
        if current.id == item.id {
            continue;
        }
        let mut current = current.clone();
        hydrate_ipv6_assignment_compatibility_fields(&mut current);
        if current.assigned_prefix.is_empty() || assigned_prefix_net.is_none() {
            continue;
        }
        let Ok((_, current_prefix_net)) = normalize_ipv6_prefix(&current.assigned_prefix) else { continue };
        if ipv6_prefixes_overlap(assigned_prefix_net.as_ref(), Some(&current_prefix_net)) {
            issue("assigned_prefix", &format!("overlaps with ipv6 assignment #{}", current.id));
        }
    }
    hydrate_ipv6_assignment_compatibility_fields(&mut item);
    (item, issues)
}

/// Items of other groups' files this module uses.
pub mod pending {
    use crate::model::RuleValidationIssue;

    /// RIIR-NEEDS(3d-2): api.go `appendRuleIssue` (faithful), appending in
    /// place.
    pub fn append_rule_issue(issues: &mut Vec<RuleValidationIssue>, scope: &str, index: i64, id: i64, field: &str, message: &str) {
        issues.push(RuleValidationIssue { scope: scope.to_string(), index, id, field: field.to_string(), message: message.to_string() });
    }
}

#[cfg(test)]
mod tests;
