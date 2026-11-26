//! Port of internal/app/dataplane.go: the rule engine preference, the
//! host address inventory the kernel eligibility checks use, the rule
//! dataplanes (user space, the TC eBPF checks, a kernel runtime's own
//! support check) and the planner that picks each rule's engine with the
//! fallback reason and the metadata the netlink recovery matches on.
//!
//! Go's `ruleDataplane` interface is the [`RuleDataplane`] trait; Go's
//! `hostInterfaceAddrs` (`map[string]map[string]struct{}`) is a `BTreeMap`
//! of `BTreeSet`s.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::Result;

use crate::config::go_trim_space;
use crate::ip_family::{analyze_ip_literal_pair, canonical_ip_literal, ip_literal_family, parse_ip_literal, IP_FAMILY_IPV4};
use crate::kernel_runtime::KernelRuleRuntime;
use crate::model::Rule;

pub use pending::*;

pub const RULE_ENGINE_AUTO: &str = "auto";
pub const RULE_ENGINE_USERSPACE: &str = "userspace";
pub const RULE_ENGINE_KERNEL: &str = "kernel";
pub const KERNEL_FLOWS_MAP_LIMIT: i64 = 262144;

/// Go `hostInterfaceAddrs`: the visible addresses (canonical literals) of
/// each interface, by interface name.
pub type HostInterfaceAddrs = BTreeMap<String, BTreeSet<String>>;

/// Go `loadHostInterfaceAddrs`: every interface with its visible addresses.
/// Go listed `net.Interfaces()` and each one's `Addrs()`, which read the
/// same netlink dumps on Linux; an interface whose addresses cannot be read
/// gets an empty set. It blocks (netlink).
#[cfg(target_os = "linux")]
pub fn load_host_interface_addrs() -> Result<HostInterfaceAddrs> {
    use veer_sys::{netlink, nlretry};

    let links = nlretry::link_list()?;
    let addrs = nlretry::addrs_by_link_index(netlink::AF_UNSPEC).ok();
    let mut result = HostInterfaceAddrs::new();
    for link in &links {
        let mut set = BTreeSet::new();
        if let Some(by_index) = &addrs {
            for addr in by_index.get(&link.attrs.index).map(Vec::as_slice).unwrap_or_default() {
                let ip = addr.ip();
                if !crate::ip_family::is_visible_interface_ip(ip.as_ref()) {
                    continue;
                }
                set.insert(canonical_ip_literal(ip.as_ref()));
            }
        }
        result.insert(link.attrs.name.clone(), set);
    }
    Ok(result)
}

/// Go `loadHostInterfaceAddrs` off Linux: the daemon only runs on Linux and
/// the port has no interface API elsewhere, so there are none.
#[cfg(not(target_os = "linux"))]
pub fn load_host_interface_addrs() -> Result<HostInterfaceAddrs> {
    Ok(HostInterfaceAddrs::new())
}

/// Go `ruleDataplane`.
pub trait RuleDataplane: Send + Sync {
    fn name(&self) -> &'static str;
    fn available(&self) -> (bool, String);
    fn supports_rule(&self, rule: &Rule) -> (bool, String);
}

/// Go `userspaceRuleDataplane`.
#[derive(Debug, Clone, Copy, Default)]
pub struct UserspaceRuleDataplane;

impl RuleDataplane for UserspaceRuleDataplane {
    fn name(&self) -> &'static str {
        RULE_ENGINE_USERSPACE
    }

    fn available(&self) -> (bool, String) {
        (true, String::new())
    }

    fn supports_rule(&self, _rule: &Rule) -> (bool, String) {
        (true, String::new())
    }
}

/// Go `tcEBPFRuleDataplane`: the eligibility checks of the TC eBPF engine
/// against the host's interface addresses.
#[derive(Debug, Clone, Default)]
pub struct TcEbpfRuleDataplane {
    pub host_addrs: HostInterfaceAddrs,
    pub host_err: String,
    pub available: bool,
    pub reason: String,
}

/// Go `kernelRuntimeRuleDataplane`: a kernel runtime that checks rules
/// itself, with the TC checks behind it.
pub struct KernelRuntimeRuleDataplane {
    /// The runtime; its `as_rule_support()` is Go's `supporter`.
    pub supporter: Option<Arc<dyn KernelRuleRuntime>>,
    pub fallback: Option<Box<dyn RuleDataplane>>,
    pub available: bool,
    pub reason: String,
}

impl RuleDataplane for TcEbpfRuleDataplane {
    fn name(&self) -> &'static str {
        RULE_ENGINE_KERNEL
    }

    fn available(&self) -> (bool, String) {
        (self.available, self.reason.clone())
    }

    fn supports_rule(&self, rule: &Rule) -> (bool, String) {
        tc_ebpf_supports_rule(self, rule)
    }
}

impl RuleDataplane for KernelRuntimeRuleDataplane {
    fn name(&self) -> &'static str {
        RULE_ENGINE_KERNEL
    }

    fn available(&self) -> (bool, String) {
        (self.available, self.reason.clone())
    }

    fn supports_rule(&self, rule: &Rule) -> (bool, String) {
        if let Some(supporter) = self.supporter.as_ref().and_then(|rt| rt.as_rule_support()) {
            return supporter.supports_rule(rule);
        }
        if let Some(fallback) = &self.fallback {
            return fallback.supports_rule(rule);
        }
        (false, "kernel dataplane could not evaluate rule eligibility".to_string())
    }
}

fn no(reason: &str) -> (bool, String) {
    (false, reason.to_string())
}

fn yes() -> (bool, String) {
    (true, String::new())
}

/// Go `net.ParseIP(s).To4()`.
fn parse_ipv4(s: &str) -> Option<std::net::Ipv4Addr> {
    veer_sys::goip::parse_ip(s).and_then(|ip| veer_sys::goip::to4(&ip))
}

/// Whether one of the addresses is a non-loopback IPv4 address.
fn has_outbound_ipv4(addrs: &BTreeSet<String>) -> bool {
    addrs.iter().any(|addr| matches!(parse_ipv4(addr), Some(ip4) if !ip4.is_loopback()))
}

/// Go `tcEBPFRuleDataplane.SupportsRule`.
fn tc_ebpf_supports_rule(dp: &TcEbpfRuleDataplane, rule: &Rule) -> (bool, String) {
    if !dp.host_err.is_empty() {
        return no("kernel dataplane could not inspect host interfaces");
    }
    let protocol = rule.protocol.as_str();
    if is_kernel_egress_nat_passthrough_rule(rule) {
        if protocol != "tcp" && protocol != "udp" && protocol != "icmp" {
            return no("kernel dataplane currently supports only single-protocol TCP/UDP/ICMP egress nat rules");
        }
        if go_trim_space(&rule.in_interface).is_empty() {
            return no("kernel dataplane requires an explicit inbound interface");
        }
        if go_trim_space(&rule.out_interface).is_empty() {
            return no("kernel dataplane requires an explicit outbound interface");
        }
        if !dp.host_addrs.contains_key(&rule.in_interface) {
            return no("kernel dataplane cannot resolve the inbound interface");
        }
        let in_ip = go_trim_space(&rule.in_ip);
        if in_ip.is_empty() || in_ip == "0.0.0.0" {
            return no("kernel dataplane passthrough guard requires a specific inbound IPv4 address");
        }
        if parse_ipv4(in_ip).is_none() {
            return no("kernel dataplane passthrough guard requires a valid inbound IPv4 address");
        }
        if rule.in_port != 0 || rule.out_port != 0 {
            return no("kernel dataplane passthrough guard requires wildcard TCP/UDP port matching");
        }
        if rule.transparent {
            return no("kernel dataplane passthrough guard does not support transparent mode");
        }
        if !dp.host_addrs.contains_key(&rule.out_interface) {
            return no("kernel dataplane cannot resolve the outbound interface");
        }
        return yes();
    }
    if is_kernel_egress_nat_rule(rule) {
        if protocol != "tcp" && protocol != "udp" && protocol != "icmp" {
            return no("kernel dataplane currently supports only single-protocol TCP/UDP/ICMP egress nat rules");
        }
        if go_trim_space(&rule.in_interface).is_empty() {
            return no("kernel dataplane requires an explicit inbound interface");
        }
        if go_trim_space(&rule.out_interface).is_empty() {
            return no("kernel dataplane requires an explicit outbound interface");
        }
        if !dp.host_addrs.contains_key(&rule.in_interface) {
            return no("kernel dataplane cannot resolve the inbound interface");
        }
        if go_trim_space(&rule.in_ip) != "0.0.0.0" || rule.in_port != 0 {
            return no("kernel dataplane egress nat takeover requires wildcard inbound IPv4/port matching");
        }
        if rule.transparent {
            return no("kernel dataplane egress nat takeover does not support transparent mode");
        }
        let Some(iface_addrs) = dp.host_addrs.get(&rule.out_interface) else {
            return no("kernel dataplane cannot resolve the outbound interface");
        };
        let out_source_ip = go_trim_space(&rule.out_source_ip);
        if !out_source_ip.is_empty() {
            let Some(ip4) = parse_ipv4(out_source_ip) else {
                return no("kernel dataplane requires a valid outbound source IPv4 address");
            };
            if ip4.is_loopback() || ip4.is_unspecified() {
                return no("kernel dataplane requires a specific non-loopback outbound source IPv4 address");
            }
            if !iface_addrs.contains(out_source_ip) {
                return no("outbound source IP is not assigned to the selected outbound interface");
            }
            return yes();
        }
        if !has_outbound_ipv4(iface_addrs) {
            return no("kernel dataplane requires an outbound interface IPv4 address for egress nat takeover");
        }
        return yes();
    }
    if protocol != "tcp" && protocol != "udp" {
        return no("kernel dataplane currently supports only single-protocol TCP/UDP rules");
    }
    if go_trim_space(&rule.in_interface).is_empty() {
        return no("kernel dataplane requires an explicit inbound interface");
    }
    if go_trim_space(&rule.out_interface).is_empty() {
        return no("kernel dataplane requires an explicit outbound interface");
    }
    let Some(in_ip) = parse_ipv4(go_trim_space(&rule.in_ip)) else {
        return no("kernel dataplane requires a valid inbound IPv4 address");
    };
    if parse_ipv4(go_trim_space(&rule.out_ip)).is_none() {
        return no("kernel dataplane requires an explicit outbound IPv4 address");
    }
    let out_source_ip = go_trim_space(&rule.out_source_ip);
    if !out_source_ip.is_empty() {
        let Some(ip4) = parse_ipv4(out_source_ip) else {
            return no("kernel dataplane requires a valid outbound source IPv4 address");
        };
        if ip4.is_loopback() || ip4.is_unspecified() {
            return no("kernel dataplane requires a specific non-loopback outbound source IPv4 address");
        }
        if rule.transparent {
            return no("kernel dataplane does not support fixed source IP with transparent rules");
        }
    }
    if !rule.transparent {
        let Some(out_iface_addrs) = dp.host_addrs.get(&rule.out_interface) else {
            return no("kernel dataplane cannot resolve the outbound interface");
        };
        if !out_source_ip.is_empty() {
            if !out_iface_addrs.contains(out_source_ip) {
                return no("outbound source IP is not assigned to the selected outbound interface");
            }
        } else if !has_outbound_ipv4(out_iface_addrs) {
            return no("kernel dataplane requires an outbound interface IPv4 address for full-NAT");
        }
    }
    let Some(iface_addrs) = dp.host_addrs.get(&rule.in_interface) else {
        return no("kernel dataplane cannot resolve the inbound interface");
    };
    let in_ip = in_ip.to_string();
    if in_ip == "0.0.0.0" {
        return yes();
    }
    if !iface_addrs.contains(&in_ip) {
        return no("inbound IP is not assigned to the selected inbound interface");
    }
    yes()
}

/// Go `ruleDataplanePlan`: the engine a rule asked for, the one it got, and
/// why it did not get the kernel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleDataplanePlan {
    pub preferred_engine: String,
    pub effective_engine: String,
    pub kernel_eligible: bool,
    pub kernel_reason: String,
    pub fallback_reason: String,
    pub transient_fallback: KernelTransientFallbackMetadata,
    pub addr_refresh: KernelAddressRefreshMetadata,
}

/// Go `rangeDataplanePlan = ruleDataplanePlan`.
pub type RangeDataplanePlan = RuleDataplanePlan;

/// Go `kernelTransientFallbackMetadata`: what a transient fallback waits
/// for (a neighbour, an FDB entry, a source address), for the netlink
/// recovery to match events against.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelTransientFallbackMetadata {
    pub reason_class: String,
    pub out_interface: String,
    pub backend_ip: String,
    pub backend_mac: String,
}

/// Go `kernelAddressRefreshMetadata`: the outbound interface and family
/// whose address changes concern a rule.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelAddressRefreshMetadata {
    pub out_interface: String,
    pub family: String,
}

/// Go `ruleDataplanePlanner`.
pub struct RuleDataplanePlanner {
    pub userspace: Box<dyn RuleDataplane>,
    pub kernel: Box<dyn RuleDataplane>,
    pub default_engine: String,
    pub kernel_available: bool,
    pub kernel_unavailable_reason: String,
    pub host_addrs: HostInterfaceAddrs,
}

/// Go `newRuleDataplanePlanner`. It reads the host's addresses (netlink):
/// call it on a blocking thread.
pub fn new_rule_dataplane_planner(kernel_runtime: Option<Arc<dyn KernelRuleRuntime>>, default_engine: &str) -> RuleDataplanePlanner {
    let (host_addrs, host_err) = match load_host_interface_addrs() {
        Ok(addrs) => (addrs, String::new()),
        Err(err) => (HostInterfaceAddrs::new(), format!("{err:#}")),
    };
    new_rule_dataplane_planner_with_addrs(kernel_runtime, default_engine, host_addrs, host_err)
}

/// [`new_rule_dataplane_planner`] with the host addresses given.
pub fn new_rule_dataplane_planner_with_addrs(
    kernel_runtime: Option<Arc<dyn KernelRuleRuntime>>,
    default_engine: &str,
    host_addrs: HostInterfaceAddrs,
    host_err: String,
) -> RuleDataplanePlanner {
    let (available, reason) = match &kernel_runtime {
        Some(rt) => rt.available(),
        None => (false, "kernel dataplane is not enabled in this build yet".to_string()),
    };
    let fallback_kernel = TcEbpfRuleDataplane { host_addrs: host_addrs.clone(), host_err, available, reason: reason.clone() };
    let kernel: Box<dyn RuleDataplane> = match kernel_runtime {
        Some(rt) if rt.as_rule_support().is_some() => Box::new(KernelRuntimeRuleDataplane {
            supporter: Some(rt),
            fallback: Some(Box::new(fallback_kernel)),
            available,
            reason: reason.clone(),
        }),
        _ => Box::new(fallback_kernel),
    };
    RuleDataplanePlanner {
        userspace: Box::new(UserspaceRuleDataplane),
        kernel,
        default_engine: normalize_rule_engine_preference(default_engine),
        kernel_available: available,
        kernel_unavailable_reason: reason,
        host_addrs,
    }
}

impl RuleDataplanePlanner {
    /// Go `Plan`.
    pub fn plan(&self, rule: &Rule) -> RuleDataplanePlan {
        self.plan_with_preferred_and_kernel_reason(rule, &self.resolve_preferred_engine(&rule.engine_preference), &kernel_rule_family_fallback_reason(rule))
    }

    /// Go `planWithPreferredAndKernelReason`.
    pub fn plan_with_preferred_and_kernel_reason(&self, rule: &Rule, preferred: &str, kernel_reason: &str) -> RuleDataplanePlan {
        let mut plan = RuleDataplanePlan {
            preferred_engine: preferred.to_string(),
            effective_engine: RULE_ENGINE_USERSPACE.to_string(),
            addr_refresh: kernel_address_refresh_metadata_for_rule(rule),
            ..Default::default()
        };
        let mut kernel_eligible = false;
        let mut kernel_reason = kernel_reason.to_string();
        if kernel_reason.is_empty() {
            kernel_reason = kernel_local_backend_reason(rule, &self.host_addrs);
        }
        if kernel_reason.is_empty() {
            (kernel_eligible, kernel_reason) = self.kernel.supports_rule(rule);
        }
        plan.kernel_eligible = kernel_eligible;
        plan.kernel_reason = kernel_reason.clone();

        match preferred {
            RULE_ENGINE_KERNEL => {
                if kernel_eligible && self.kernel_available {
                    plan.effective_engine = RULE_ENGINE_KERNEL.to_string();
                    return plan;
                }
                plan.fallback_reason = if !kernel_eligible { kernel_reason } else { self.kernel_unavailable_reason.clone() };
            }
            RULE_ENGINE_AUTO => {
                if kernel_eligible && self.kernel_available {
                    plan.effective_engine = RULE_ENGINE_KERNEL.to_string();
                } else if !kernel_eligible {
                    plan.fallback_reason = kernel_reason;
                } else if !self.kernel_available {
                    plan.fallback_reason = self.kernel_unavailable_reason.clone();
                }
            }
            _ => {}
        }
        plan.transient_fallback = kernel_transient_fallback_metadata_for_rule(rule, &plan.fallback_reason);
        plan
    }

    /// Go `resolvePreferredEngine`.
    pub fn resolve_preferred_engine(&self, rule_preference: &str) -> String {
        let preferred = normalize_rule_engine_preference(rule_preference);
        if preferred != RULE_ENGINE_AUTO {
            return preferred;
        }
        if self.default_engine == RULE_ENGINE_USERSPACE || self.default_engine == RULE_ENGINE_KERNEL {
            return self.default_engine.clone();
        }
        RULE_ENGINE_AUTO.to_string()
    }

    /// Go `PlanAll`.
    pub fn plan_all(&self, rules: &[Rule]) -> BTreeMap<i64, RuleDataplanePlan> {
        rules.iter().map(|rule| (rule.id, self.plan(rule))).collect()
    }
}

/// Go `kernelLocalBackendFallbackReason`.
pub const KERNEL_LOCAL_BACKEND_FALLBACK_REASON: &str =
    "kernel dataplane does not forward to an address of this host; user space connects to the local service";

/// Go `kernelLocalBackendReason`: forwards whose backend is this host itself
/// (a loopback address or an address of one of its interfaces) stay out of
/// the kernel paths, which hand packets to a next hop; user space connects
/// to the local service directly.
pub fn kernel_local_backend_reason(rule: &Rule, host_addrs: &HostInterfaceAddrs) -> String {
    if is_kernel_egress_nat_rule(rule) || is_kernel_egress_nat_passthrough_rule(rule) {
        return String::new();
    }
    if forward_backend_is_local(&rule.out_ip, host_addrs) {
        return KERNEL_LOCAL_BACKEND_FALLBACK_REASON.to_string();
    }
    String::new()
}

/// Go `forwardBackendIsLocal`: a loopback address or an address of an
/// interface of this host.
pub fn forward_backend_is_local(backend: &str, host_addrs: &HostInterfaceAddrs) -> bool {
    let Some(ip) = parse_ip_literal(go_trim_space(backend)) else {
        return false;
    };
    if veer_sys::goip::is_unspecified(&ip) {
        return false;
    }
    if veer_sys::goip::is_loopback(&ip) {
        return true;
    }
    host_has_ip(host_addrs, "", &canonical_ip_literal(Some(&ip)))
}

/// Go `kernelRuleFamilyFallbackReason`.
pub fn kernel_rule_family_fallback_reason(rule: &Rule) -> String {
    kernel_rule_family_fallback_reason_from_ips(&rule.in_ip, &rule.out_ip, rule.transparent)
}

/// Go `kernelRuleFamilyFallbackReasonFromIPs`.
pub fn kernel_rule_family_fallback_reason_from_ips(in_ip: &str, out_ip: &str, transparent: bool) -> String {
    let pair = analyze_ip_literal_pair(in_ip, out_ip);
    if pair.mixed_family() {
        return "kernel dataplane does not support mixed IPv4/IPv6 forwarding".to_string();
    }
    if transparent && pair.uses_ipv6() {
        return "kernel dataplane currently does not support transparent IPv6 rules".to_string();
    }
    String::new()
}

/// Go `kernelTransientFallbackMetadataForRule`.
pub fn kernel_transient_fallback_metadata_for_rule(rule: &Rule, reason: &str) -> KernelTransientFallbackMetadata {
    let reason_class = normalize_transient_kernel_fallback_reason(reason);
    match reason_class.as_str() {
        "neighbor_missing" | "fdb_missing" => {
            let mut metadata = KernelTransientFallbackMetadata {
                reason_class: reason_class.clone(),
                out_interface: normalize_kernel_transient_fallback_interface(&rule.out_interface),
                backend_ip: normalize_kernel_transient_fallback_backend_ip(&rule.out_ip),
                backend_mac: String::new(),
            };
            if reason_class == "fdb_missing" {
                metadata.backend_mac = resolve_kernel_transient_fallback_backend_mac(rule, &reason_class);
            }
            metadata
        }
        "source_ip_unassigned" => KernelTransientFallbackMetadata {
            reason_class,
            out_interface: normalize_kernel_transient_fallback_interface(&rule.out_interface),
            ..Default::default()
        },
        _ => KernelTransientFallbackMetadata::default(),
    }
}

/// Go `kernelAddressRefreshMetadataForRule`.
pub fn kernel_address_refresh_metadata_for_rule(rule: &Rule) -> KernelAddressRefreshMetadata {
    if go_trim_space(&rule.out_interface).is_empty() || rule.transparent {
        return KernelAddressRefreshMetadata::default();
    }
    let mut family = ip_literal_family(&rule.out_source_ip).to_string();
    if family.is_empty() {
        if is_kernel_egress_nat_rule(rule) || is_kernel_egress_nat_passthrough_rule(rule) {
            family = IP_FAMILY_IPV4.to_string();
        } else {
            let pair = analyze_ip_literal_pair(&rule.in_ip, &rule.out_ip);
            if !pair.first_family.is_empty() && pair.second_family.is_empty() {
                family = pair.first_family;
            } else if !pair.second_family.is_empty() && pair.first_family.is_empty() {
                family = pair.second_family;
            } else if pair.first_family == pair.second_family {
                family = pair.first_family;
            }
        }
    }
    KernelAddressRefreshMetadata { out_interface: normalize_kernel_transient_fallback_interface(&rule.out_interface), family }
}

/// Go `normalizeKernelTransientFallbackInterface`.
pub fn normalize_kernel_transient_fallback_interface(name: &str) -> String {
    go_trim_space(name).to_lowercase()
}

/// Go `normalizeKernelTransientFallbackBackendIP`: the canonical literal of
/// an address, else the trimmed text.
pub fn normalize_kernel_transient_fallback_backend_ip(value: &str) -> String {
    let text = go_trim_space(value);
    if text.is_empty() {
        return String::new();
    }
    match veer_sys::goip::parse_ip(text) {
        Some(ip) => match veer_sys::goip::to4(&ip) {
            Some(ip4) => ip4.to_string(),
            None => veer_sys::goip::ip_string(&ip),
        },
        None => text.to_string(),
    }
}

/// Go `normalizeKernelTransientFallbackBackendMAC`: the lowercase colon
/// form of a MAC of at least 6 bytes, else "".
pub fn normalize_kernel_transient_fallback_backend_mac(value: &str) -> String {
    let text = go_trim_space(value);
    if text.is_empty() {
        return String::new();
    }
    match veer_sys::goip::parse_mac(text) {
        Some(hw) if hw.len() >= 6 => veer_sys::goip::hardware_addr_string(&hw).to_lowercase(),
        _ => String::new(),
    }
}

pub fn normalize_rule_engine_preference(value: &str) -> String {
    let lowered = go_trim_space(value).to_lowercase();
    match lowered.as_str() {
        "" | RULE_ENGINE_AUTO => RULE_ENGINE_AUTO.to_string(),
        RULE_ENGINE_USERSPACE => RULE_ENGINE_USERSPACE.to_string(),
        RULE_ENGINE_KERNEL => RULE_ENGINE_KERNEL.to_string(),
        _ => lowered,
    }
}

pub fn is_valid_rule_engine_preference(value: &str) -> bool {
    matches!(
        normalize_rule_engine_preference(value).as_str(),
        RULE_ENGINE_AUTO | RULE_ENGINE_USERSPACE | RULE_ENGINE_KERNEL
    )
}

/// Items of other groups' files this module uses.
pub mod pending {
    use super::HostInterfaceAddrs;
    #[cfg(not(target_os = "linux"))]
    use crate::model::Rule;

    /// The egress NAT predicates (egress_nat.go, group 3b-7) and the TC
    /// runtime's backend MAC lookup.
    pub use crate::kernel_runtime::resolve_kernel_transient_fallback_backend_mac;
    #[cfg(target_os = "linux")]
    pub use crate::kernel_runtime_linux::pending::{is_kernel_egress_nat_passthrough_rule, is_kernel_egress_nat_rule};

    /// RIIR-NEEDS(3b-7): egress_nat.go `isKernelEgressNATRule` (the Linux
    /// stub in kernel_runtime_linux::pending is the one to replace).
    #[cfg(not(target_os = "linux"))]
    pub fn is_kernel_egress_nat_rule(_rule: &Rule) -> bool {
        todo!("RIIR-NEEDS(3b-7): is_kernel_egress_nat_rule")
    }

    /// RIIR-NEEDS(3b-7): egress_nat.go `isKernelEgressNATPassthroughRule`.
    #[cfg(not(target_os = "linux"))]
    pub fn is_kernel_egress_nat_passthrough_rule(_rule: &Rule) -> bool {
        todo!("RIIR-NEEDS(3b-7): is_kernel_egress_nat_passthrough_rule")
    }

    /// RIIR-NEEDS(3d-2): api.go `hostHasIP` (faithful).
    pub fn host_has_ip(host_addrs: &HostInterfaceAddrs, iface_name: &str, ip: &str) -> bool {
        if ip.is_empty() {
            return false;
        }
        if !iface_name.is_empty() {
            return host_addrs.get(iface_name).is_some_and(|addrs| addrs.contains(ip));
        }
        host_addrs.values().any(|addrs| addrs.contains(ip))
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `normalizeTransientKernelFallbackReason`
    /// (faithful): the class of a fallback reason the retries match on.
    pub fn normalize_transient_kernel_fallback_reason(reason: &str) -> String {
        let text = crate::config::go_trim_space(reason).to_lowercase();
        let has = |needle: &str| text.contains(needle);
        if has("no learned ipv4 neighbor entry was found") || has("requires a learned ipv4 neighbor entry") {
            return "neighbor_missing".to_string();
        }
        if has("no forwarding database entry matched the backend mac") {
            return "fdb_missing".to_string();
        }
        if has("outbound source ip is not assigned to the selected outbound interface")
            || (has("preferred source ipv4") && has("is not assigned"))
            || (has("preferred source ipv6") && has("is not assigned"))
            || has("route lookup returned no usable source ipv4")
            || has("route lookup returned no usable source ipv6")
        {
            return "source_ip_unassigned".to_string();
        }
        if has("kernel dataplane pressure") {
            return "table_pressure".to_string();
        }
        if text.is_empty() {
            return "unknown".to_string();
        }
        text
    }
}

#[cfg(test)]
mod tests {
    //! Port of dataplane_runtime_support_test.go, plus the planner helpers.
    use std::collections::BTreeMap;

    use super::*;
    use crate::kernel_runtime::{empty_kernel_rule_stats_snapshot, KernelRuleApplyResults, KernelRuleStatsSnapshot, KernelRuleSupportRuntime};

    /// Go `stubKernelSupportRuntime`.
    struct StubKernelSupportRuntime {
        available: bool,
        available_text: String,
        supported: bool,
        support_text: String,
    }

    impl KernelRuleRuntime for StubKernelSupportRuntime {
        fn available(&self) -> (bool, String) {
            (self.available, self.available_text.clone())
        }
        fn reconcile(&self, _rules: &[Rule]) -> Result<KernelRuleApplyResults> {
            Ok(BTreeMap::new())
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
        fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
            Some(self)
        }
    }

    impl KernelRuleSupportRuntime for StubKernelSupportRuntime {
        fn supports_rule(&self, _rule: &Rule) -> (bool, String) {
            (self.supported, self.support_text.clone())
        }
    }

    fn planner(supported: bool, support_text: &str) -> RuleDataplanePlanner {
        let rt: Arc<dyn KernelRuleRuntime> = Arc::new(StubKernelSupportRuntime {
            available: true,
            available_text: String::new(),
            supported,
            support_text: support_text.into(),
        });
        new_rule_dataplane_planner_with_addrs(Some(rt), RULE_ENGINE_KERNEL, HostInterfaceAddrs::new(), String::new())
    }

    fn rule(in_if: &str, out_if: &str) -> Rule {
        Rule {
            id: 1,
            in_interface: in_if.into(),
            in_ip: "192.0.2.10".into(),
            in_port: 8080,
            out_interface: out_if.into(),
            out_ip: "192.0.2.20".into(),
            out_port: 80,
            protocol: "tcp".into(),
            engine_preference: RULE_ENGINE_KERNEL.into(),
            ..Default::default()
        }
    }

    // TestRuleDataplanePlannerUsesKernelRuntimeSupporter. The plan checks
    // is_kernel_egress_nat_*_rule (egress_nat.go) first.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-7): is_kernel_egress_nat_rule is a stub"]
    fn rule_dataplane_planner_uses_kernel_runtime_supporter() {
        let plan = planner(true, "").plan(&rule("missing-in", "missing-out"));
        assert!(plan.kernel_eligible);
        assert_eq!(plan.kernel_reason, "");
        assert_eq!(plan.effective_engine, RULE_ENGINE_KERNEL);
        assert_eq!(plan.fallback_reason, "");
    }

    // TestRuleDataplanePlannerPrefersKernelRuntimeSupportReason.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-7): is_kernel_egress_nat_rule is a stub"]
    fn rule_dataplane_planner_prefers_kernel_runtime_support_reason() {
        let want = "xdp: needs learned neighbor; tc: skipped";
        let plan = planner(false, want).plan(&rule("eno1", "eno2"));
        assert!(!plan.kernel_eligible);
        assert_eq!(plan.kernel_reason, want);
        assert_eq!(plan.effective_engine, RULE_ENGINE_USERSPACE);
        assert_eq!(plan.fallback_reason, want);
    }

    // TestKernelRuleFamilyFallbackReasonFromIPs.
    #[test]
    fn kernel_rule_family_fallback_reason_from_ips_matches_go() {
        let cases = [
            ("mixed family rejected", "192.0.2.10", "2001:db8::20", false, "kernel dataplane does not support mixed IPv4/IPv6 forwarding"),
            ("transparent ipv6 rejected", "2001:db8::10", "2001:db8::20", true, "kernel dataplane currently does not support transparent IPv6 rules"),
            ("transparent ipv4 allowed", "192.0.2.10", "192.0.2.20", true, ""),
            ("missing literal allowed", "", "192.0.2.20", false, ""),
        ];
        for (name, in_ip, out_ip, transparent, want) in cases {
            assert_eq!(kernel_rule_family_fallback_reason_from_ips(in_ip, out_ip, transparent), want, "{name}");
        }
    }

    // The TC checks run is_kernel_egress_nat_*_rule first (3b-7 stubs).
    #[test]
    #[ignore = "RIIR-NEEDS(3b-7): is_kernel_egress_nat_rule is a stub"]
    fn tc_checks_follow_go() {
        let addrs: HostInterfaceAddrs = BTreeMap::from([
            ("eno1".to_string(), ["192.0.2.10".to_string()].into()),
            ("eno2".to_string(), ["198.51.100.1".to_string(), "127.0.0.1".to_string()].into()),
            ("lo".to_string(), ["127.0.0.1".to_string()].into()),
        ]);
        let dp = TcEbpfRuleDataplane { host_addrs: addrs, available: true, ..Default::default() };
        let base = rule("eno1", "eno2");
        assert_eq!(dp.supports_rule(&base), (true, String::new()));
        let check = |mutate: &dyn Fn(&mut Rule), want: &str| {
            let mut r = base.clone();
            mutate(&mut r);
            assert_eq!(dp.supports_rule(&r), (false, want.to_string()), "{r:?}");
        };
        check(&|r| r.protocol = "tcp+udp".into(), "kernel dataplane currently supports only single-protocol TCP/UDP rules");
        check(&|r| r.in_interface = " ".into(), "kernel dataplane requires an explicit inbound interface");
        check(&|r| r.out_ip = "2001:db8::1".into(), "kernel dataplane requires an explicit outbound IPv4 address");
        check(&|r| r.in_ip = "192.0.2.99".into(), "inbound IP is not assigned to the selected inbound interface");
        check(&|r| r.out_source_ip = "127.0.0.1".into(), "kernel dataplane requires a specific non-loopback outbound source IPv4 address");
        check(&|r| r.out_source_ip = "198.51.100.9".into(), "outbound source IP is not assigned to the selected outbound interface");
        check(&|r| r.out_interface = "lo".into(), "kernel dataplane requires an outbound interface IPv4 address for full-NAT");
        check(&|r| r.out_interface = "missing".into(), "kernel dataplane cannot resolve the outbound interface");
        let mut wildcard = base.clone();
        wildcard.in_ip = "0.0.0.0".into();
        assert!(dp.supports_rule(&wildcard).0);
        let broken = TcEbpfRuleDataplane { host_err: "boom".into(), ..dp.clone() };
        assert_eq!(broken.supports_rule(&base).1, "kernel dataplane could not inspect host interfaces");
    }

    // The local backend check runs is_kernel_egress_nat_*_rule first (3b-7).
    #[test]
    #[ignore = "RIIR-NEEDS(3b-7): is_kernel_egress_nat_rule is a stub"]
    fn planner_falls_back_for_local_backends() {
        let addrs: HostInterfaceAddrs = BTreeMap::from([("eno1".to_string(), ["192.0.2.10".to_string()].into())]);
        let unavailable = new_rule_dataplane_planner_with_addrs(None, RULE_ENGINE_AUTO, addrs, String::new());
        let mut r = rule("eno1", "eno1");
        r.engine_preference = String::new();
        r.out_ip = "127.0.0.1".into();
        let plan = unavailable.plan(&r);
        assert_eq!((plan.preferred_engine.as_str(), plan.effective_engine.as_str()), ("auto", "userspace"));
        assert_eq!(plan.fallback_reason, KERNEL_LOCAL_BACKEND_FALLBACK_REASON);
        r.out_ip = "192.0.2.10".into();
        assert_eq!(unavailable.plan(&r).kernel_reason, KERNEL_LOCAL_BACKEND_FALLBACK_REASON);
    }

    #[test]
    fn planner_resolves_preferences() {
        let user = new_rule_dataplane_planner_with_addrs(None, RULE_ENGINE_USERSPACE, HostInterfaceAddrs::new(), String::new());
        assert_eq!(user.resolve_preferred_engine(""), RULE_ENGINE_USERSPACE);
        assert_eq!(user.resolve_preferred_engine(" Kernel "), RULE_ENGINE_KERNEL);
        assert_eq!(user.kernel_unavailable_reason, "kernel dataplane is not enabled in this build yet");
        let auto = new_rule_dataplane_planner_with_addrs(None, "bogus", HostInterfaceAddrs::new(), String::new());
        assert_eq!(auto.resolve_preferred_engine("auto"), RULE_ENGINE_AUTO);
        assert_eq!(auto.resolve_preferred_engine("other"), "other");
    }

    #[test]
    fn transient_fallback_metadata_classifies_reasons() {
        let r = Rule { out_interface: " ENO2 ".into(), out_ip: "::ffff:198.51.100.31".into(), ..Default::default() };
        let neighbor = kernel_transient_fallback_metadata_for_rule(&r, "xdp: xdp dataplane requires a learned IPv4 neighbor entry for 198.51.100.31");
        assert_eq!(
            neighbor,
            KernelTransientFallbackMetadata {
                reason_class: "neighbor_missing".into(),
                out_interface: "eno2".into(),
                backend_ip: "198.51.100.31".into(),
                backend_mac: String::new()
            }
        );
        let source = kernel_transient_fallback_metadata_for_rule(&r, "outbound source IP is not assigned to the selected outbound interface");
        assert_eq!((source.reason_class.as_str(), source.out_interface.as_str(), source.backend_ip.as_str()), ("source_ip_unassigned", "eno2", ""));
        assert_eq!(kernel_transient_fallback_metadata_for_rule(&r, "something else"), KernelTransientFallbackMetadata::default());
        assert_eq!(normalize_transient_kernel_fallback_reason("  "), "unknown");
        assert_eq!(normalize_transient_kernel_fallback_reason("Kernel Dataplane Pressure: x"), "table_pressure");
        assert_eq!(normalize_transient_kernel_fallback_reason(" Other "), "other");
    }

    #[test]
    fn backend_normalizers_match_go() {
        assert_eq!(normalize_kernel_transient_fallback_backend_ip(" 2001:DB8::1 "), "2001:db8::1");
        assert_eq!(normalize_kernel_transient_fallback_backend_ip("::ffff:10.0.0.1"), "10.0.0.1");
        assert_eq!(normalize_kernel_transient_fallback_backend_ip("not-an-ip"), "not-an-ip");
        assert_eq!(normalize_kernel_transient_fallback_backend_mac("02:00:5E:10:00:31"), "02:00:5e:10:00:31");
        assert_eq!(normalize_kernel_transient_fallback_backend_mac("0200.5e10.0031"), "02:00:5e:10:00:31");
        assert_eq!(normalize_kernel_transient_fallback_backend_mac("02-00-5e-10-00-31"), "02:00:5e:10:00:31");
        assert_eq!(normalize_kernel_transient_fallback_backend_mac("02:00:5e:10:00"), "");
        assert_eq!(normalize_kernel_transient_fallback_backend_mac("zz:00:5e:10:00:31"), "");
        assert!(forward_backend_is_local("127.0.0.2", &HostInterfaceAddrs::new()));
        assert!(!forward_backend_is_local("0.0.0.0", &HostInterfaceAddrs::new()));
        assert!(!forward_backend_is_local("bogus", &HostInterfaceAddrs::new()));
    }
}
