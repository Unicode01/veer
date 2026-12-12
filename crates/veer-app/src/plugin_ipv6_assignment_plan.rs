//! Port of internal/app/plugin_ipv6_assignment_plan.go: the
//! `ipv6_assignment_plans` plugin resource, compiled into IPv6 prefix
//! assignments (a prefix of a parent prefix routed to a target interface,
//! with an optional gateway, unassigned-traffic rejection and DNS servers).

use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr};

use anyhow::{anyhow, Result};
use veer_gocompat::json::{self, GoSlice};
use veer_gocompat::time::GoTime;
use veer_store::{PluginRecord, RuleStore};
use veer_sys::goip::{self, IpNet};

use crate::config::go_trim_space;
use crate::ip_family::canonical_ip_literal;
use crate::ipv6_assignment::{hydrate_ipv6_assignment_compatibility_fields, ipv6_prefix_contains_prefix, ipv6_prefixes_overlap, normalize_ipv6_prefix};
use crate::model::{Config, IPv6Assignment, LoadedPlugin, PluginCatalog, PluginResource};
use crate::plugin_runtime::PLUGIN_STATUS_ACTIVE;

/// Go `pluginIPv6AssignmentPlansResourceID`.
pub const PLUGIN_IPV6_ASSIGNMENT_PLANS_RESOURCE_ID: &str = "ipv6_assignment_plans";

veer_gocompat::go_json_struct! {
    /// Go `pluginIPv6AssignmentPlan`. The deadlines are when parent_prefix
    /// stops being preferred and valid, in Unix milliseconds (0: unknown or
    /// unlimited); router advertisements of the assigned prefix keep within
    /// them.
    #[derive(Debug, Clone, Default)]
    pub struct PluginIPv6AssignmentPlan ["app.pluginIPv6AssignmentPlan"] {
        pub parent_interface: String => "parent_interface",
        pub target_interface: String => "target_interface",
        pub parent_prefix: String => "parent_prefix",
        pub assigned_prefix: String => "assigned_prefix",
        pub assigned_prefix_len: i64 => "assigned_prefix_length" as "int",
        pub subnet_index: u64 => "subnet_index" as "uint64",
        pub upstream_routed: bool => "upstream_routed",
        pub configure_gateway: bool => "configure_gateway",
        pub reject_unassigned: bool => "reject_unassigned",
        pub dns_servers: GoSlice<String> => "dns_servers",
        pub remark: String => "remark",
        pub enabled: bool => "enabled",
        pub parent_preferred_until_ms: f64 => "parent_preferred_until_ms",
        pub parent_valid_until_ms: f64 => "parent_valid_until_ms",
    }
}

/// Go `pluginIPv6PlanDeadline`: anything but a positive finite number up
/// to 2^53 is no deadline.
pub fn plugin_ipv6_plan_deadline(ms: f64) -> GoTime {
    if !(ms > 0.0) || ms.is_infinite() || ms > (1u64 << 53) as f64 {
        return GoTime::default();
    }
    GoTime::unix_milli_time(ms as i64)
}

/// Go `unixMilliOrZero`.
pub fn unix_milli_or_zero(t: &GoTime) -> i64 {
    if t.is_zero() {
        0
    } else {
        t.unix_milli()
    }
}

/// Go `loadActivePluginIPv6AssignmentPlanRecordsWithCatalog`.
pub fn load_active_plugin_ipv6_assignment_plan_records_with_catalog(
    db: &dyn RuleStore,
    cfg: Option<&Config>,
    catalog: Option<&PluginCatalog>,
) -> Result<Vec<PluginRecord>> {
    if !plugin_ipv6_assignment_plans_enabled(cfg) {
        return Ok(Vec::new());
    }
    crate::plugin_dataplane::load_active_plugin_core_resource_records(
        db,
        cfg,
        catalog,
        PLUGIN_IPV6_ASSIGNMENT_PLANS_RESOURCE_ID,
        plugin_ipv6_assignment_plans_resource_active,
    )
}

/// Go `compilePluginIPv6AssignmentPlansWithWarnings`.
pub fn compile_plugin_ipv6_assignment_plans_with_warnings(records: &[PluginRecord], existing: &[IPv6Assignment]) -> (Vec<IPv6Assignment>, Vec<String>) {
    if records.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut active: Vec<IPv6Assignment> = existing.iter().filter(|item| item.enabled).cloned().collect();
    let mut used_ids: HashSet<i64> = existing.iter().map(|item| item.id).collect();
    let (mut out, mut warnings) = (Vec::new(), Vec::new());
    for record in records {
        let (item, warning) = plugin_ipv6_assignment_plan_record_to_item(record, &active, &used_ids);
        if !warning.is_empty() {
            warnings.push(warning);
        }
        if item.id == 0 {
            continue;
        }
        used_ids.insert(item.id);
        active.push(item.clone());
        out.push(item);
    }
    (out, warnings)
}

/// Go `pluginIPv6AssignmentPlanRecordToItem`.
pub fn plugin_ipv6_assignment_plan_record_to_item(record: &PluginRecord, existing: &[IPv6Assignment], used_ids: &HashSet<i64>) -> (IPv6Assignment, String) {
    let plugin_id = go_trim_space(&record.plugin_id);
    let key = go_trim_space(&record.record_key);
    let scope = format!("plugin {plugin_id}/{key}");
    let skip = |message: String| (IPv6Assignment::default(), format!("{scope}: skip ipv6 assignment plan: {message}"));
    if !record.enabled {
        return (IPv6Assignment::default(), String::new());
    }
    let mut plan = PluginIPv6AssignmentPlan::default();
    if let Err(err) = json::unmarshal(record.data_json.as_bytes(), &mut plan) {
        return skip(format!("{err:#}"));
    }
    if !plan.enabled {
        return (IPv6Assignment::default(), String::new());
    }
    let parent_interface = go_trim_space(&plan.parent_interface).to_string();
    let target_interface = go_trim_space(&plan.target_interface).to_string();
    if parent_interface.is_empty() {
        return skip("parent_interface is required".to_string());
    }
    if target_interface.is_empty() {
        return skip("target_interface is required".to_string());
    }
    if parent_interface == target_interface {
        return skip("target_interface must differ from parent_interface".to_string());
    }
    let (parent_prefix, parent_net) = match normalize_ipv6_prefix(&plan.parent_prefix) {
        Ok(parsed) => parsed,
        Err(err) => return skip(format!("invalid parent_prefix: {err:#}")),
    };
    let mut assigned_prefix = go_trim_space(&plan.assigned_prefix).to_string();
    let assigned_net;
    if assigned_prefix.is_empty() {
        let prefix_len = if plan.assigned_prefix_len == 0 { 64 } else { plan.assigned_prefix_len };
        assigned_net = match plugin_ipv6_subnet_by_index(&parent_net, prefix_len, plan.subnet_index) {
            Ok(net) => net,
            Err(err) => return skip(format!("{err:#}")),
        };
        assigned_prefix = assigned_net.to_string();
    } else {
        if plan.assigned_prefix_len != 0 {
            return skip("assigned_prefix cannot be combined with assigned_prefix_length".to_string());
        }
        (assigned_prefix, assigned_net) = match normalize_ipv6_prefix(&assigned_prefix) {
            Ok(parsed) => parsed,
            Err(err) => return skip(format!("invalid assigned_prefix: {err:#}")),
        };
        if plan.subnet_index != 0 {
            let assigned_len = assigned_net.size().0 as i64;
            let matches = plugin_ipv6_subnet_by_index(&parent_net, assigned_len, plan.subnet_index).is_ok_and(|expected| expected.to_string() == assigned_prefix);
            if !matches {
                return skip(format!("assigned_prefix does not match subnet_index {}", plan.subnet_index));
            }
        }
    }
    if !ipv6_prefix_contains_prefix(Some(&parent_net), Some(&assigned_net)) {
        return skip("assigned_prefix must be contained within parent_prefix".to_string());
    }
    let id = plugin_ipv6_assignment_synthetic_id(plugin_id, key);
    if used_ids.contains(&id) {
        return skip("synthetic id collision".to_string());
    }
    let assigned_len = assigned_net.size().0 as i64;
    let dns_servers = match normalize_plugin_ipv6_dns_servers(&plan.dns_servers) {
        Ok(servers) => servers,
        Err(err) => return skip(format!("{err:#}")),
    };
    let mut item = IPv6Assignment {
        id,
        parent_interface,
        target_interface,
        parent_prefix: parent_prefix.clone(),
        assigned_prefix,
        address: canonical_ip_literal(Some(&assigned_net.masked_ip().unwrap_or(assigned_net.ip))),
        prefix_len: assigned_len,
        remark: go_trim_space(&plan.remark).to_string(),
        enabled: true,
        upstream_routed: plan.upstream_routed,
        dns_servers,
        prefix_preferred_until: plugin_ipv6_plan_deadline(plan.parent_preferred_until_ms),
        prefix_valid_until: plugin_ipv6_plan_deadline(plan.parent_valid_until_ms),
        ..Default::default()
    };
    if item.remark.is_empty() {
        item.remark = format!("plugin {plugin_id}/{key}");
    }
    let parent_len = parent_net.size().0 as i64;
    if plan.configure_gateway {
        item.gateway_cidr = match plugin_ipv6_gateway_cidr(&assigned_net, parent_len) {
            Ok(cidr) => cidr,
            Err(err) => return skip(format!("{err:#}")),
        };
    }
    if plan.reject_unassigned {
        if !plan.upstream_routed {
            return skip("reject_unassigned requires upstream_routed".to_string());
        }
        if parent_len < assigned_len {
            item.reject_prefix = parent_prefix;
        }
    }
    for current in existing.iter().filter(|current| current.enabled) {
        let mut current = current.clone();
        hydrate_ipv6_assignment_compatibility_fields(&mut current);
        let Ok((_, current_net)) = normalize_ipv6_prefix(&current.assigned_prefix) else { continue };
        if ipv6_prefixes_overlap(Some(&assigned_net), Some(&current_net)) {
            return (
                IPv6Assignment::default(),
                format!("{scope}: skip ipv6 assignment plan because assigned_prefix overlaps ipv6 assignment #{}", current.id),
            );
        }
    }
    (item, String::new())
}

/// Distinct global IPv6 unicast addresses, at most 8, in the order given:
/// clients ask the first server first, so the order is the plugin's to
/// choose (the Go daemon sorted them).
pub fn normalize_plugin_ipv6_dns_servers(values: &[String]) -> Result<GoSlice<String>> {
    if values.is_empty() {
        return Ok(GoSlice::nil());
    }
    let mut out: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for value in values {
        let value = go_trim_space(value);
        if value.is_empty() {
            continue;
        }
        let ip = goip::parse_ip(value);
        let valid = match ip {
            Some(IpAddr::V6(v6)) if goip::to4(&IpAddr::V6(v6)).is_none() => {
                !(v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80)
            }
            _ => false,
        };
        let Some(ip) = ip.filter(|_| valid) else {
            return Err(anyhow!("dns_servers contains invalid downstream IPv6 DNS address {}", veer_gocompat::fmt::quote(value)));
        };
        let normalized = canonical_ip_literal(Some(&ip));
        if !seen.insert(normalized.clone()) {
            continue;
        }
        out.push(normalized);
        if out.len() > 8 {
            return Err(anyhow!("dns_servers cannot contain more than 8 addresses"));
        }
    }
    Ok(GoSlice::from_vec(out))
}

/// Go `pluginIPv6SubnetByIndex`: the `index`th /`prefix_len` subnet of
/// `parent`.
pub fn plugin_ipv6_subnet_by_index(parent: &IpNet, prefix_len: i64, index: u64) -> Result<IpNet> {
    if goip::to4(&parent.ip).is_some() {
        return Err(anyhow!("parent_prefix must be IPv6"));
    }
    let (parent_len, bits) = parent.size();
    let parent_len = parent_len as i64;
    if parent_len < 0 || bits != 128 || prefix_len < parent_len || prefix_len > 128 {
        return Err(anyhow!("assigned_prefix_length must be between /{parent_len} and /128"));
    }
    let extra_bits = prefix_len - parent_len;
    if extra_bits > 64 {
        return Err(anyhow!("assigned subnet selection wider than 64 bits is not supported"));
    }
    if extra_bits == 0 && index != 0 {
        return Err(anyhow!("subnet_index must be zero when prefix lengths are equal"));
    }
    if extra_bits > 0 && extra_bits < 64 && index >= 1u64 << extra_bits {
        return Err(anyhow!("subnet_index {index} exceeds /{prefix_len} capacity"));
    }
    let masked = parent.masked_ip().unwrap_or(parent.ip);
    let mut ip = goip::to16(&masked);
    for offset in 0..extra_bits {
        if index & (1u64 << (extra_bits - 1 - offset)) == 0 {
            continue;
        }
        let bit = (parent_len + offset) as usize;
        ip[bit / 8] |= 1 << (7 - bit % 8);
    }
    let subnet = IpNet::new(IpAddr::V6(Ipv6Addr::from(ip)), prefix_len as u8);
    Ok(IpNet::new(subnet.masked_ip().unwrap_or(subnet.ip), prefix_len as u8))
}

/// Go `pluginIPv6GatewayCIDR`: the first address after the prefix's
/// network address, shown with `display_prefix_len`.
pub fn plugin_ipv6_gateway_cidr(prefix: &IpNet, display_prefix_len: i64) -> Result<String> {
    if goip::to4(&prefix.ip).is_some() {
        return Err(anyhow!("assigned_prefix must be IPv6"));
    }
    let (prefix_len, bits) = prefix.size();
    let prefix_len = prefix_len as i64;
    if prefix_len < 0 || bits != 128 || prefix_len >= 128 {
        return Err(anyhow!("configure_gateway requires an assigned prefix shorter than /128"));
    }
    if display_prefix_len < 0 || display_prefix_len > prefix_len {
        return Err(anyhow!("gateway prefix length must be between /0 and /{prefix_len}"));
    }
    let mut ip = goip::to16(&prefix.masked_ip().unwrap_or(prefix.ip));
    for byte in ip.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
    let gateway = IpAddr::V6(Ipv6Addr::from(ip));
    if !prefix.contains(&gateway) {
        return Err(anyhow!("assigned_prefix has no usable gateway address"));
    }
    Ok(format!("{}/{display_prefix_len}", canonical_ip_literal(Some(&gateway))))
}

/// Go `pluginIPv6AssignmentPlansEnabled`.
pub fn plugin_ipv6_assignment_plans_enabled(cfg: Option<&Config>) -> bool {
    cfg.is_some_and(Config::plugins_enabled)
}

/// Go `pluginIPv6AssignmentPlansResourceActive`.
pub fn plugin_ipv6_assignment_plans_resource_active(plugin: &LoadedPlugin, cfg: Option<&Config>) -> bool {
    plugin.status == PLUGIN_STATUS_ACTIVE
        && plugin_has_ipv6_assignment_plans_resource(plugin)
        && crate::plugin_egress_nat_plan::plugin_core_resource_stability_allowed(plugin, cfg)
}

/// Go `pluginHasIPv6AssignmentPlansResource`.
pub fn plugin_has_ipv6_assignment_plans_resource(plugin: &LoadedPlugin) -> bool {
    plugin.resources.iter().any(|resource| resource.id == PLUGIN_IPV6_ASSIGNMENT_PLANS_RESOURCE_ID)
}

/// Go `pluginResourceAffectsCoreIPv6Assignments`.
pub fn plugin_resource_affects_core_ipv6_assignments(resource: &PluginResource) -> bool {
    resource.id == PLUGIN_IPV6_ASSIGNMENT_PLANS_RESOURCE_ID
}

/// Go `pluginIPv6AssignmentSyntheticID`.
pub fn plugin_ipv6_assignment_synthetic_id(plugin_id: &str, key: &str) -> i64 {
    crate::plugin_dhcpv4_plan::plugin_synthetic_id("plugin_ipv6_assignment", plugin_id, key)
}
