//! The plugin dataplane policy features: egress targets
//! (dataplane.egress_targets.v1, the `egress_target_plans` resource), flow
//! eviction (dataplane.flow_evict.v1) and policy accounting
//! (dataplane.accounting.v1). The per-packet record they work with
//! (dataplane.policy.v1) lives in the TC object; see docs/PLUGIN.md.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use anyhow::{anyhow, Result};
use serde_json::{json, Map, Value};
use veer_store::{PluginRecord, RuleStore};

use crate::config::go_trim_space;
use crate::egress_nat::{is_valid_egress_nat_redirect_mode, normalize_egress_nat_redirect_mode};
use crate::kernel_rule_id::KERNEL_EGRESS_TARGET_RULE_ID_BASE;
use crate::model::{Config, LoadedPlugin, PluginCatalog, PluginResource};
use crate::nptv6::{Nptv6Prefix, NPTV6_MAX_PREFIX_LEN};

/// The plugin resource that declares egress targets.
pub const PLUGIN_EGRESS_TARGET_PLANS_RESOURCE_ID: &str = "egress_target_plans";
/// The highest egress_id (the low 16 bits of the target's rule ID).
pub const EGRESS_TARGET_ID_MAX: u32 = 0xffff;
/// The most interfaces one `dataplane.flows.evict` request names.
pub const FLOW_EVICT_INTERFACES_MAX: usize = 4096;
/// The accounting groups of tc_policy_accounting_v1; group 0 counts nothing.
pub const POLICY_ACCOUNTING_GROUPS: u32 = 1024;
/// The permission of `dataplane.flows.evict`.
pub const PLUGIN_PERMISSION_FLOW_EVICT: &str = "dataplane.flow_evict";
/// The permission of `dataplane.accounting.read`.
pub const PLUGIN_PERMISSION_ACCOUNTING_READ: &str = "dataplane.accounting_read";

/// An egress target a plugin declared: the exit an Egress NAT match can be
/// steered to, and with `ipv6_mode` "route" or "nptv6" the exit of the
/// IPv6 packets that choose it.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct EgressTarget {
    pub egress_id: u32,
    pub plugin_id: String,
    pub record_key: String,
    pub out_interface: String,
    pub out_source_ip: String,
    pub redirect_mode: String,
    pub remark: String,
    /// What the target does with IPv6: empty (off, the packets follow the
    /// main routing), [`EGRESS_TARGET_IPV6_MODE_ROUTE`] or
    /// [`EGRESS_TARGET_IPV6_MODE_NPTV6`].
    pub ipv6_mode: String,
    /// In mode "nptv6": the LAN prefix whose sources the exit translates
    /// and the line's prefix it translates them into ("addr/len").
    pub ipv6_lan_prefix: String,
    pub ipv6_prefix: String,
    /// The port of a transparent listener on this host's 127.0.0.1 that
    /// takes the target's IPv4 TCP connections; 0 for none
    /// (crate::kernel_local_listener_linux).
    pub tcp_listener_port: u16,
}

impl EgressTarget {
    /// The kernel rule ID of the target's flows and traffic stats.
    pub fn rule_id(&self) -> u32 {
        egress_target_rule_id(self.egress_id)
    }

    /// Whether the IPv6 packets that choose the target leave by its exit.
    pub fn routes_ipv6(&self) -> bool {
        self.ipv6_mode == EGRESS_TARGET_IPV6_MODE_ROUTE || self.ipv6_mode == EGRESS_TARGET_IPV6_MODE_NPTV6
    }

    /// The LAN prefix and the block of the line's prefix it maps to, for a
    /// target in mode "nptv6".
    pub fn nptv6_prefixes(&self) -> Option<(Nptv6Prefix, Nptv6Prefix)> {
        if self.ipv6_mode != EGRESS_TARGET_IPV6_MODE_NPTV6 {
            return None;
        }
        let lan = Nptv6Prefix::parse(&self.ipv6_lan_prefix).ok()?;
        let prefix = Nptv6Prefix::parse(&self.ipv6_prefix).ok()?;
        Some((lan, Nptv6Prefix::mapped(&lan, &prefix)))
    }
}

/// `ipv6.mode` of an egress target: the IPv6 packets that choose it are
/// routed by its own routing table, which leaves by its exit
/// (docs/EGRESS-IPV6.md).
pub const EGRESS_TARGET_IPV6_MODE_ROUTE: &str = "route";
/// `ipv6.mode` "nptv6": route mode, and the exit translates the source
/// prefix of the packets from `lan_prefix` to the line's `prefix` (RFC
/// 6296) and the destination prefix of what comes back.
pub const EGRESS_TARGET_IPV6_MODE_NPTV6: &str = "nptv6";
/// `ipv6.mode` "off", the default: the target does not apply to IPv6.
pub const EGRESS_TARGET_IPV6_MODE_OFF: &str = "off";
/// The firewall mark of the IPv6 packets that choose target `egress_id`:
/// this base with the target's egress_id in the low 16 bits.
pub const EGRESS_TARGET_IPV6_MARK_BASE: u32 = 0x7665_0000;
/// The bits of the mark the base takes.
pub const EGRESS_TARGET_IPV6_MARK_MASK: u32 = 0xffff_0000;
/// The routing table of target `egress_id`: this base plus its egress_id.
pub const EGRESS_TARGET_IPV6_TABLE_BASE: u32 = 0x7665_0000;

/// The firewall mark of the IPv6 packets of target `egress_id`.
pub fn egress_target_ipv6_mark(egress_id: u32) -> u32 {
    EGRESS_TARGET_IPV6_MARK_BASE | (egress_id & EGRESS_TARGET_ID_MAX)
}

/// The routing table of target `egress_id`.
pub fn egress_target_ipv6_table(egress_id: u32) -> u32 {
    EGRESS_TARGET_IPV6_TABLE_BASE + (egress_id & EGRESS_TARGET_ID_MAX)
}

/// The egress_id of a routing table in the targets' range.
pub fn egress_target_id_for_ipv6_table(table: u32) -> Option<u32> {
    let id = table.checked_sub(EGRESS_TARGET_IPV6_TABLE_BASE)?;
    (1..=EGRESS_TARGET_ID_MAX).contains(&id).then_some(id)
}

/// The kernel rule ID of egress target `egress_id`.
pub fn egress_target_rule_id(egress_id: u32) -> u32 {
    KERNEL_EGRESS_TARGET_RULE_ID_BASE | (egress_id & EGRESS_TARGET_ID_MAX)
}

/// The egress_id of a kernel rule ID in the targets' range.
pub fn egress_target_id_for_rule_id(rule_id: u32) -> Option<u32> {
    (rule_id & !EGRESS_TARGET_ID_MAX == KERNEL_EGRESS_TARGET_RULE_ID_BASE).then_some(rule_id & EGRESS_TARGET_ID_MAX)
}

/// Whether the plugin declares the egress targets resource.
pub fn plugin_has_egress_target_plans_resource(plugin: &LoadedPlugin) -> bool {
    plugin.resources.iter().any(|resource| resource.id == PLUGIN_EGRESS_TARGET_PLANS_RESOURCE_ID)
}

/// Whether a write to the resource changes the egress targets.
pub fn plugin_resource_affects_egress_targets(resource: &PluginResource) -> bool {
    resource.id == PLUGIN_EGRESS_TARGET_PLANS_RESOURCE_ID
}

/// Whether the plugin's egress targets apply: active, declaring the
/// resource, and of a stability that may contribute core plans.
pub fn plugin_egress_target_plans_resource_active(plugin: &LoadedPlugin, cfg: Option<&Config>) -> bool {
    plugin.status == crate::plugin_runtime::PLUGIN_STATUS_ACTIVE
        && plugin_has_egress_target_plans_resource(plugin)
        && crate::plugin_egress_nat_plan::plugin_core_resource_stability_allowed(plugin, cfg)
}

/// The `egress_target_plans` records of the active plugins.
pub fn load_active_plugin_egress_target_plan_records_with_catalog(
    db: &dyn RuleStore,
    cfg: Option<&Config>,
    catalog: Option<&PluginCatalog>,
) -> Result<Vec<PluginRecord>> {
    if !cfg.is_some_and(Config::plugins_enabled) {
        return Ok(Vec::new());
    }
    crate::plugin_dataplane::load_active_plugin_core_resource_records(
        db,
        cfg,
        catalog,
        PLUGIN_EGRESS_TARGET_PLANS_RESOURCE_ID,
        plugin_egress_target_plans_resource_active,
    )
}

fn string_field(data: &Map<String, Value>, name: &str) -> Result<String> {
    match data.get(name) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) => Ok(go_trim_space(text).to_string()),
        Some(_) => Err(anyhow!("{name} must be a string")),
    }
}

/// One record of `egress_target_plans`: the target, None for a disabled
/// record, or why the record is invalid.
pub fn parse_egress_target_plan_record(record: &PluginRecord) -> Result<Option<EgressTarget>> {
    if !record.enabled {
        return Ok(None);
    }
    let data: Value = serde_json::from_str(&record.data_json).map_err(|err| anyhow!("invalid JSON: {err}"))?;
    let Value::Object(data) = data else {
        return Err(anyhow!("record must be an object"));
    };
    if let Some(enabled) = data.get("enabled") {
        match enabled {
            Value::Bool(false) => return Ok(None),
            Value::Bool(true) | Value::Null => {}
            _ => return Err(anyhow!("enabled must be a boolean")),
        }
    }
    let egress_id = match data.get("egress_id") {
        Some(Value::Number(number)) => number.as_u64().filter(|id| (1..=EGRESS_TARGET_ID_MAX as u64).contains(id)),
        _ => None,
    }
    .ok_or_else(|| anyhow!("egress_id must be an integer between 1 and {EGRESS_TARGET_ID_MAX}"))? as u32;
    let out_interface = string_field(&data, "out_interface")?;
    if out_interface.is_empty() {
        return Err(anyhow!("out_interface is required"));
    }
    let out_source_ip = string_field(&data, "out_source_ip")?;
    if !out_source_ip.is_empty() && !matches!(out_source_ip.parse::<IpAddr>(), Ok(IpAddr::V4(_))) {
        return Err(anyhow!("out_source_ip must be an IPv4 address"));
    }
    let raw_redirect_mode = string_field(&data, "redirect_mode")?;
    let redirect_mode = normalize_egress_nat_redirect_mode(&raw_redirect_mode);
    if !is_valid_egress_nat_redirect_mode(&redirect_mode) {
        return Err(anyhow!("invalid redirect_mode {raw_redirect_mode:?}"));
    }
    let mut remark = string_field(&data, "remark")?;
    remark.truncate(remark.char_indices().nth(128).map_or(remark.len(), |(index, _)| index));
    let (ipv6_mode, ipv6_lan_prefix, ipv6_prefix) = parse_egress_target_ipv6(data.get("ipv6"))?;
    let tcp_listener_port = match data.get("tcp_listener_port") {
        None | Some(Value::Null) => 0,
        Some(value) => value.as_u64().and_then(|port| u16::try_from(port).ok()).ok_or_else(|| anyhow!("tcp_listener_port must be an integer between 0 and 65535"))?,
    };
    Ok(Some(EgressTarget {
        egress_id,
        plugin_id: go_trim_space(&record.plugin_id).to_string(),
        record_key: go_trim_space(&record.record_key).to_string(),
        out_interface,
        out_source_ip,
        redirect_mode,
        remark,
        ipv6_mode,
        ipv6_lan_prefix,
        ipv6_prefix,
        tcp_listener_port,
    }))
}

/// The `ipv6` object of a target record: its mode (empty for off) and in
/// mode "nptv6" the LAN prefix and the line's prefix.
fn parse_egress_target_ipv6(value: Option<&Value>) -> Result<(String, String, String)> {
    let data = match value {
        None | Some(Value::Null) => return Ok(Default::default()),
        Some(Value::Object(data)) => data,
        Some(_) => return Err(anyhow!("ipv6 must be an object")),
    };
    let mode = string_field(data, "mode").map_err(|_| anyhow!("ipv6.mode must be a string"))?.to_ascii_lowercase();
    match mode.as_str() {
        "" | EGRESS_TARGET_IPV6_MODE_OFF => Ok(Default::default()),
        EGRESS_TARGET_IPV6_MODE_ROUTE => Ok((mode, String::new(), String::new())),
        EGRESS_TARGET_IPV6_MODE_NPTV6 => {
            let (lan, prefix) = parse_egress_target_nptv6(data)?;
            Ok((mode, lan.to_string(), prefix.to_string()))
        }
        _ => Err(anyhow!("invalid ipv6.mode {mode:?}: want \"off\", \"route\" or \"nptv6\"")),
    }
}

/// The prefixes of a target in mode "nptv6": a LAN prefix of /1 to /64 and
/// a line prefix no longer than it that does not hold it.
fn parse_egress_target_nptv6(data: &Map<String, Value>) -> Result<(Nptv6Prefix, Nptv6Prefix)> {
    let field = |name: &str| -> Result<String> {
        let text = string_field(data, name).map_err(|_| anyhow!("ipv6.{name} must be a string"))?;
        if text.is_empty() {
            return Err(anyhow!("ipv6.{name} is required in mode \"nptv6\""));
        }
        Ok(text)
    };
    let lan = Nptv6Prefix::parse(&field("lan_prefix")?).map_err(|err| anyhow!("ipv6.lan_prefix: {err}"))?;
    if lan.len == 0 || lan.len > NPTV6_MAX_PREFIX_LEN {
        return Err(anyhow!("ipv6.lan_prefix must be /1 to /{NPTV6_MAX_PREFIX_LEN}"));
    }
    let text = field("prefix")?;
    if text.eq_ignore_ascii_case("auto") {
        return Err(anyhow!("ipv6.prefix \"auto\" is not supported: give the line's prefix"));
    }
    let prefix = Nptv6Prefix::parse(&text).map_err(|err| anyhow!("ipv6.prefix: {err}"))?;
    if prefix.len == 0 || prefix.len > lan.len {
        return Err(anyhow!("ipv6.prefix must be /1 to /{} (no longer than ipv6.lan_prefix)", lan.len));
    }
    if prefix.overlaps(&lan) {
        return Err(anyhow!("ipv6.prefix {prefix} holds ipv6.lan_prefix {lan}"));
    }
    Ok((lan, prefix))
}

/// The targets of the active plugins' records, ordered by egress_id. Of
/// records with the same egress_id the first by plugin and key wins; the
/// others, and invalid records, become warnings.
pub fn compile_egress_target_plans(records: &[PluginRecord]) -> (Vec<EgressTarget>, Vec<String>) {
    let mut records: Vec<&PluginRecord> = records.iter().collect();
    records.sort_by(|a, b| (go_trim_space(&a.plugin_id), go_trim_space(&a.record_key)).cmp(&(go_trim_space(&b.plugin_id), go_trim_space(&b.record_key))));
    let mut by_id: BTreeMap<u32, EgressTarget> = BTreeMap::new();
    let mut warnings = Vec::new();
    for record in records {
        let scope = format!("plugin {}/{}", go_trim_space(&record.plugin_id), go_trim_space(&record.record_key));
        match parse_egress_target_plan_record(record) {
            Err(err) => warnings.push(format!("{scope}: skip egress target: {err:#}")),
            Ok(None) => {}
            Ok(Some(target)) => match by_id.get(&target.egress_id) {
                Some(winner) => warnings.push(format!(
                    "{scope}: skip egress target {}: egress_id is already declared by plugin {}/{}",
                    target.egress_id, winner.plugin_id, winner.record_key
                )),
                None => {
                    by_id.insert(target.egress_id, target);
                }
            },
        }
    }
    (by_id.into_values().collect(), warnings)
}

/// The state of an egress target in the dataplane.
pub const EGRESS_TARGET_STATUS_RUNNING: &str = "running";
pub const EGRESS_TARGET_STATUS_DOWN: &str = "down";
pub const EGRESS_TARGET_STATUS_PENDING: &str = "pending";

/// What the dataplane made of an egress target.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressTargetStatus {
    pub target: EgressTarget,
    /// The interface index of the exit, 0 when it is gone.
    pub out_ifindex: u32,
    /// The source address the target's flows leave with.
    pub nat_addr: String,
    pub status: String,
    pub error: String,
    /// The IPv6 side of a target with `ipv6.mode` "route"; None while it
    /// is pending or off.
    pub ipv6: Option<EgressTargetIpv6Status>,
    /// Whether the target's TCP goes to its listener; None while it is
    /// pending or the target has none.
    pub tcp_listener: Option<EgressTargetTcpListenerStatus>,
}

/// The listener side of an egress target with `tcp_listener_port`. While it
/// is down, TCP leaves by the target's interface like everything else.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressTargetTcpListenerStatus {
    pub status: String,
    pub error: String,
    /// The connections the listener has now.
    pub active_connections: i64,
}

/// The IPv6 side of an egress target in route mode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressTargetIpv6Status {
    /// The interface index of the exit, 0 while the target is down.
    pub out_ifindex: u32,
    /// The next hop of the target's default route; empty for an exit
    /// without neighbours (TUN, PPP, ARP-less Ethernet).
    pub gateway: String,
    pub status: String,
    pub error: String,
}

impl EgressTargetIpv6Status {
    /// The side of a target that is down.
    pub fn down(error: String) -> EgressTargetIpv6Status {
        EgressTargetIpv6Status { status: EGRESS_TARGET_STATUS_DOWN.to_string(), error, ..Default::default() }
    }
}

impl EgressTargetStatus {
    pub fn to_json(&self, stats: Option<(u64, u64, i64)>) -> Value {
        let mut item = json!({
            "egress_id": self.target.egress_id,
            "rule_id": self.target.rule_id(),
            "plugin_id": self.target.plugin_id,
            "record_key": self.target.record_key,
            "out_interface": self.target.out_interface,
            "out_source_ip": self.target.out_source_ip,
            "redirect_mode": self.target.redirect_mode,
            "remark": self.target.remark,
            "out_ifindex": self.out_ifindex,
            "nat_addr": self.nat_addr,
            "status": self.status,
        });
        if !self.error.is_empty() {
            item["error"] = json!(self.error);
        }
        if self.target.routes_ipv6() {
            let pending = EgressTargetIpv6Status { status: EGRESS_TARGET_STATUS_PENDING.to_string(), ..Default::default() };
            let ipv6 = self.ipv6.as_ref().unwrap_or(&pending);
            let mut side = json!({
                "mode": self.target.ipv6_mode,
                "out_ifindex": ipv6.out_ifindex,
                "gateway": ipv6.gateway,
                "table": egress_target_ipv6_table(self.target.egress_id),
                "mark": egress_target_ipv6_mark(self.target.egress_id),
                "status": ipv6.status,
            });
            if !ipv6.error.is_empty() {
                side["error"] = json!(ipv6.error);
            }
            if let Some((lan, mapped)) = self.target.nptv6_prefixes() {
                side["lan_prefix"] = json!(lan.to_string());
                side["prefix"] = json!(self.target.ipv6_prefix);
                side["mapped_prefix"] = json!(mapped.to_string());
            }
            item["ipv6"] = side;
        }
        if self.target.tcp_listener_port != 0 {
            let pending = EgressTargetTcpListenerStatus { status: EGRESS_TARGET_STATUS_PENDING.to_string(), ..Default::default() };
            let listener = self.tcp_listener.as_ref().unwrap_or(&pending);
            let mut side = json!({
                "port": self.target.tcp_listener_port,
                "status": listener.status,
                "active_connections": listener.active_connections,
            });
            if !listener.error.is_empty() {
                side["error"] = json!(listener.error);
            }
            item["tcp_listener"] = side;
        }
        if let Some((bytes_in, bytes_out, active)) = stats {
            item["bytes_in"] = json!(bytes_in);
            item["bytes_out"] = json!(bytes_out);
            item["active_flows"] = json!(active);
        }
        item
    }
}

/// An IPv4 or IPv6 prefix of `dataplane.flows.evict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EvictPrefix {
    pub addr: IpAddr,
    pub bits: u8,
}

impl EvictPrefix {
    pub fn parse(text: &str) -> Result<EvictPrefix> {
        let text = text.trim();
        let (addr, bits) = match text.split_once('/') {
            Some((addr, bits)) => (addr, Some(bits)),
            None => (text, None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| anyhow!("invalid client_ip {text:?}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            None => max,
            Some(bits) => bits.parse::<u8>().ok().filter(|bits| *bits <= max).ok_or_else(|| anyhow!("invalid client_ip prefix {text:?}"))?,
        };
        Ok(EvictPrefix { addr, bits })
    }

    pub fn contains_v4(&self, addr: u32) -> bool {
        match self.addr {
            IpAddr::V4(prefix) => {
                let mask = if self.bits == 0 { 0 } else { u32::MAX << (32 - self.bits as u32) };
                (u32::from(prefix) & mask) == (addr & mask)
            }
            IpAddr::V6(_) => false,
        }
    }

    pub fn contains_v6(&self, addr: &[u8; 16]) -> bool {
        match self.addr {
            IpAddr::V6(prefix) => {
                let mask = if self.bits == 0 { 0 } else { u128::MAX << (128 - self.bits as u32) };
                (u128::from(prefix) & mask) == (u128::from_be_bytes(*addr) & mask)
            }
            IpAddr::V4(_) => false,
        }
    }
}

/// The conditions of `dataplane.flows.evict`, all of which a flow meets to
/// be evicted. `client_prefixes` is empty when the request gave no client;
/// a client MAC the neighbour table does not know gives `no_client`.
/// `in_ifindexes` is empty when it named no interface; a flow entered by one
/// of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowEvictFilter {
    pub client_prefixes: Vec<EvictPrefix>,
    pub no_client: bool,
    pub rule_id: Option<u32>,
    pub in_ifindexes: BTreeSet<u32>,
}

impl FlowEvictFilter {
    /// Whether the filter can match nothing (a client MAC with no address).
    pub fn matches_nothing(&self) -> bool {
        self.no_client
    }

    fn matches_rule_and_interface(&self, rule_id: u32, in_ifindex: u32) -> bool {
        !self.no_client && self.rule_id.is_none_or(|id| id == rule_id) && (self.in_ifindexes.is_empty() || self.in_ifindexes.contains(&in_ifindex))
    }

    pub fn matches_v4(&self, rule_id: u32, in_ifindex: u32, client_addr: u32) -> bool {
        if !self.matches_rule_and_interface(rule_id, in_ifindex) {
            return false;
        }
        self.client_prefixes.is_empty() || self.client_prefixes.iter().any(|prefix| prefix.contains_v4(client_addr))
    }

    pub fn matches_v6(&self, rule_id: u32, in_ifindex: u32, client_addr: &[u8; 16]) -> bool {
        if !self.matches_rule_and_interface(rule_id, in_ifindex) {
            return false;
        }
        self.client_prefixes.is_empty() || self.client_prefixes.iter().any(|prefix| prefix.contains_v6(client_addr))
    }
}

/// What a platform resolves for a flow eviction request.
pub trait FlowEvictResolver {
    /// The addresses the neighbour table holds for a MAC.
    fn addresses_for_mac(&self, mac: &[u8; 6]) -> Result<Vec<IpAddr>>;
    /// The index of a named interface.
    fn interface_index(&self, name: &str) -> Result<u32>;
}

fn parse_mac(text: &str) -> Result<[u8; 6]> {
    let parts: Vec<&str> = text.trim().split([':', '-']).collect();
    if parts.len() != 6 {
        return Err(anyhow!("invalid client_mac {text:?}"));
    }
    let mut mac = [0u8; 6];
    for (slot, part) in mac.iter_mut().zip(parts) {
        if part.len() != 2 {
            return Err(anyhow!("invalid client_mac {text:?}"));
        }
        *slot = u8::from_str_radix(part, 16).map_err(|_| anyhow!("invalid client_mac {text:?}"))?;
    }
    Ok(mac)
}

fn u32_field(request: &Map<String, Value>, name: &str, max: u64) -> Result<Option<u32>> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => {
            number.as_u64().filter(|value| (1..=max).contains(value)).map(|value| Some(value as u32)).ok_or_else(|| anyhow!("{name} must be an integer between 1 and {max}"))
        }
        Some(_) => Err(anyhow!("{name} must be an integer")),
    }
}

/// The `in_ifindex` of a request: an interface index, or a list of them.
fn ifindex_field(request: &Map<String, Value>) -> Result<BTreeSet<u32>> {
    let max = i32::MAX as u64;
    let Some(Value::Array(items)) = request.get("in_ifindex") else {
        return Ok(u32_field(request, "in_ifindex", max)?.into_iter().collect());
    };
    if items.is_empty() || items.len() > FLOW_EVICT_INTERFACES_MAX {
        return Err(anyhow!("in_ifindex must list 1 to {FLOW_EVICT_INTERFACES_MAX} interfaces"));
    }
    items
        .iter()
        .map(|item| item.as_u64().filter(|index| (1..=max).contains(index)).map(|index| index as u32))
        .collect::<Option<_>>()
        .ok_or_else(|| anyhow!("in_ifindex must list integers between 1 and {max}"))
}

/// Parses a `dataplane.flows.evict` request; at least one condition is
/// required.
pub fn parse_flow_evict_request(request: &Value, resolver: &dyn FlowEvictResolver) -> Result<FlowEvictFilter> {
    let Value::Object(request) = request else {
        return Err(anyhow!("request must be an object"));
    };
    for key in request.keys() {
        if !matches!(key.as_str(), "client_ip" | "client_mac" | "rule_id" | "egress_id" | "in_interface" | "in_ifindex") {
            return Err(anyhow!("unknown field {key:?}"));
        }
    }
    let mut filter = FlowEvictFilter::default();
    let mut conditions = 0;
    match request.get("client_ip") {
        None | Some(Value::Null) => {}
        Some(Value::String(text)) => {
            filter.client_prefixes.push(EvictPrefix::parse(text)?);
            conditions += 1;
        }
        Some(_) => return Err(anyhow!("client_ip must be a string")),
    }
    match request.get("client_mac") {
        None | Some(Value::Null) => {}
        Some(Value::String(text)) => {
            let mac = parse_mac(text)?;
            let addresses: BTreeSet<IpAddr> = resolver.addresses_for_mac(&mac)?.into_iter().collect();
            let from_mac: Vec<EvictPrefix> =
                addresses.into_iter().map(|addr| EvictPrefix { addr, bits: if addr.is_ipv4() { 32 } else { 128 } }).collect();
            if filter.client_prefixes.is_empty() {
                filter.no_client = from_mac.is_empty();
                filter.client_prefixes = from_mac;
            } else {
                // Both: the client_ip prefix, if the MAC holds an address in it.
                let prefix = filter.client_prefixes[0];
                let kept: Vec<EvictPrefix> = from_mac
                    .into_iter()
                    .filter(|item| match item.addr {
                        IpAddr::V4(addr) => prefix.contains_v4(u32::from(addr)),
                        IpAddr::V6(addr) => prefix.contains_v6(&addr.octets()),
                    })
                    .collect();
                filter.no_client = kept.is_empty();
                filter.client_prefixes = kept;
            }
            conditions += 1;
        }
        Some(_) => return Err(anyhow!("client_mac must be a string")),
    }
    let rule_id = u32_field(request, "rule_id", u32::MAX as u64)?;
    let egress_id = u32_field(request, "egress_id", EGRESS_TARGET_ID_MAX as u64)?;
    match (rule_id, egress_id) {
        (Some(_), Some(_)) => return Err(anyhow!("rule_id and egress_id are mutually exclusive")),
        (Some(id), None) => filter.rule_id = Some(id),
        (None, Some(id)) => filter.rule_id = Some(egress_target_rule_id(id)),
        (None, None) => {}
    }
    if filter.rule_id.is_some() {
        conditions += 1;
    }
    filter.in_ifindexes = ifindex_field(request)?;
    let in_interface = match request.get("in_interface") {
        None | Some(Value::Null) => None,
        Some(Value::String(name)) if !name.trim().is_empty() => Some(resolver.interface_index(name.trim())?),
        Some(_) => return Err(anyhow!("in_interface must be an interface name")),
    };
    if let Some(index) = in_interface {
        if filter.in_ifindexes.iter().any(|other| *other != index) {
            return Err(anyhow!("in_interface and in_ifindex name different interfaces"));
        }
        filter.in_ifindexes.insert(index);
    }
    if !filter.in_ifindexes.is_empty() {
        conditions += 1;
    }
    if conditions == 0 {
        return Err(anyhow!("at least one of client_ip, client_mac, rule_id, egress_id, in_interface or in_ifindex is required"));
    }
    Ok(filter)
}

/// What a flow eviction removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlowEvictResult {
    pub flows: i64,
}

/// One accounting group's counters, summed over the CPUs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PolicyAccountingGroup {
    pub group: u32,
    pub forward_packets: u64,
    pub forward_bytes: u64,
    pub reply_packets: u64,
    pub reply_bytes: u64,
}

impl PolicyAccountingGroup {
    pub fn is_zero(&self) -> bool {
        self.forward_packets == 0 && self.forward_bytes == 0 && self.reply_packets == 0 && self.reply_bytes == 0
    }

    pub fn to_json(&self) -> Value {
        json!({
            "group": self.group,
            "forward_packets": self.forward_packets,
            "forward_bytes": self.forward_bytes,
            "reply_packets": self.reply_packets,
            "reply_bytes": self.reply_bytes,
        })
    }
}

/// Parses the groups of `dataplane.accounting.read` (None for all groups).
pub fn parse_accounting_groups(value: Option<&Value>) -> Result<Option<Vec<u32>>> {
    let Some(value) = value.filter(|value| !value.is_null()) else { return Ok(None) };
    let Value::Array(items) = value else {
        return Err(anyhow!("groups must be an array"));
    };
    if items.len() > POLICY_ACCOUNTING_GROUPS as usize {
        return Err(anyhow!("groups has more than {POLICY_ACCOUNTING_GROUPS} entries"));
    }
    let mut groups = BTreeSet::new();
    for item in items {
        let group = item.as_u64().filter(|group| (1..POLICY_ACCOUNTING_GROUPS as u64).contains(group)).ok_or_else(|| {
            anyhow!("groups entries must be integers between 1 and {}", POLICY_ACCOUNTING_GROUPS - 1)
        })?;
        groups.insert(group as u32);
    }
    Ok(Some(groups.into_iter().collect()))
}

/// The policy side of a kernel runtime: egress targets, flow eviction and
/// accounting. The TC engine implements all of it; an XDP engine only
/// evicts.
pub trait KernelPolicyRuntime {
    /// Replaces the egress targets; the next reconcile applies them.
    /// Returns whether they changed.
    fn set_egress_targets(&self, targets: Vec<EgressTarget>) -> bool {
        let _ = targets;
        false
    }

    /// The targets as the dataplane has them.
    fn egress_target_statuses(&self) -> Vec<EgressTargetStatus> {
        Vec::new()
    }

    /// The interfaces the targets leave by, each with whether every target
    /// on it is running. A netlink event on one of them refreshes its
    /// targets (crate::procmgr_kernel_netlink). It does not wait for a
    /// reconcile.
    fn egress_target_exits(&self) -> BTreeMap<String, bool> {
        BTreeMap::new()
    }

    /// Prepares the targets on these exits again and applies what changed.
    fn refresh_egress_targets(&self, exits: &BTreeSet<String>) -> EgressTargetRefresh {
        let _ = exits;
        EgressTargetRefresh::default()
    }

    /// Whether a target routes IPv6, so that a change of an IPv6 default
    /// route concerns the targets (crate::procmgr_kernel_netlink). It does
    /// not wait for a reconcile.
    fn routes_egress_ipv6(&self) -> bool {
        false
    }

    /// Prepares the IPv6 side of the targets that route IPv6 again (their
    /// next hops) and applies what changed.
    fn refresh_egress_routes_v6(&self) -> EgressTargetRefresh {
        EgressTargetRefresh::default()
    }

    /// Evicts the flows the filter matches.
    fn evict_flows(&self, filter: &FlowEvictFilter) -> Result<FlowEvictResult>;

    /// The counters of the given groups, or of every group with traffic.
    fn read_policy_accounting(&self, groups: Option<&[u32]>) -> Result<Vec<PolicyAccountingGroup>> {
        let _ = groups;
        Err(anyhow!("policy accounting is unavailable"))
    }

    /// The handshake times of the last minutes (config `tcp_latency`,
    /// crate::tcp_latency); None while this engine does not time them.
    fn read_tcp_latency(&self) -> Result<Option<crate::tcp_latency::TcpLatencySnapshot>> {
        Ok(None)
    }
}

/// What a refresh of the egress targets on some exits did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressTargetRefresh {
    /// The targets prepared again.
    pub checked: usize,
    /// One line per target whose entry changed: now running (and by which
    /// address), or down (and why).
    pub changed: Vec<String>,
    /// A target can run again only on reply attachments the last reconcile
    /// did not make. It stays as it was until a reconcile attaches them.
    pub needs_reconcile: bool,
}

impl EgressTargetRefresh {
    pub fn merge(&mut self, other: EgressTargetRefresh) {
        self.checked += other.checked;
        self.changed.extend(other.changed);
        self.needs_reconcile |= other.needs_reconcile;
    }
}

/// A serde value as a Go value; integers stay integers, so 64-bit counters
/// keep every digit.
pub fn go_value_from_serde(value: &Value) -> veer_gocompat::json::GoValue {
    use veer_gocompat::json::GoValue;
    match value {
        Value::Null => GoValue::Nil,
        Value::Bool(value) => GoValue::Bool(*value),
        Value::Number(number) => match (number.as_u64(), number.as_i64()) {
            (Some(value), _) => GoValue::Uint(value),
            (None, Some(value)) => GoValue::Int(value),
            _ => GoValue::Float(number.as_f64().unwrap_or_default()),
        },
        Value::String(text) => GoValue::String(text.clone()),
        Value::Array(items) => GoValue::Array(items.iter().map(go_value_from_serde).collect()),
        Value::Object(fields) => GoValue::Object(fields.iter().map(|(key, value)| (key.clone(), go_value_from_serde(value))).collect()),
    }
}

/// What the plugin host and the HTTP API use: the process manager's kernel
/// runtime, or a test fake.
pub trait DataplanePolicyController: Send + Sync {
    fn evict_flows(&self, request: &Value) -> Result<FlowEvictResult>;
    fn read_policy_accounting(&self, groups: Option<&[u32]>) -> Result<Vec<PolicyAccountingGroup>>;
    /// `{enabled, window_seconds, interfaces}` (crate::tcp_latency).
    fn read_tcp_latency(&self) -> Result<Value>;
    fn egress_targets(&self) -> Vec<Value>;
}

/// The resolver of the platform: the kernel neighbour table and links.
#[cfg(target_os = "linux")]
pub fn platform_flow_evict_resolver() -> &'static dyn FlowEvictResolver {
    &crate::kernel_policy_linux::NetlinkFlowEvictResolver
}

#[cfg(not(target_os = "linux"))]
pub fn platform_flow_evict_resolver() -> &'static dyn FlowEvictResolver {
    struct Unsupported;
    impl FlowEvictResolver for Unsupported {
        fn addresses_for_mac(&self, _mac: &[u8; 6]) -> Result<Vec<IpAddr>> {
            Err(anyhow!("client_mac is supported on Linux only"))
        }
        fn interface_index(&self, _name: &str) -> Result<u32> {
            Err(anyhow!("in_interface is supported on Linux only"))
        }
    }
    &Unsupported
}

impl crate::procmgr::ProcessManager {
    pub(crate) fn dataplane_policy_runtime(&self) -> Option<&dyn KernelPolicyRuntime> {
        self.kernel_runtime.as_deref().and_then(|runtime| runtime.as_policy())
    }

    /// `dataplane.flows.evict` and `POST /api/dataplane/flows/evict`.
    pub fn evict_dataplane_flows(&self, request: &Value) -> Result<FlowEvictResult> {
        let filter = parse_flow_evict_request(request, platform_flow_evict_resolver())?;
        let Some(policy) = self.dataplane_policy_runtime() else { return Ok(FlowEvictResult::default()) };
        let result = policy.evict_flows(&filter)?;
        if result.flows > 0 {
            veer_gocompat::log::printf!("kernel dataplane: evicted {} flow entr(ies) matching {request}", result.flows);
        }
        Ok(result)
    }

    /// `dataplane.accounting.read` and `GET /api/dataplane/accounting`.
    pub fn read_dataplane_policy_accounting(&self, groups: Option<&[u32]>) -> Result<Vec<PolicyAccountingGroup>> {
        match self.dataplane_policy_runtime() {
            Some(policy) => policy.read_policy_accounting(groups),
            None => Ok(Vec::new()),
        }
    }

    /// The egress targets with their state and traffic.
    pub fn egress_target_status_values(&self) -> Vec<Value> {
        let Some(policy) = self.dataplane_policy_runtime() else { return Vec::new() };
        let statuses = policy.egress_target_statuses();
        if statuses.is_empty() {
            return Vec::new();
        }
        let stats = self.kernel_runtime.as_deref().and_then(|runtime| runtime.snapshot_stats().ok()).unwrap_or_default();
        statuses
            .iter()
            .map(|status| {
                let item = stats.by_rule_id.get(&status.target.rule_id()).copied().unwrap_or_default();
                status.to_json(Some((item.bytes_in.max(0) as u64, item.bytes_out.max(0) as u64, item.tcp_active_conns + item.udp_nat_entries + item.icmp_nat_entries)))
            })
            .collect()
    }
}

/// The controller of a running daemon.
pub struct ProcessManagerDataplanePolicy(pub std::sync::Weak<crate::procmgr::ProcessManager>);

impl ProcessManagerDataplanePolicy {
    fn manager(&self) -> Result<std::sync::Arc<crate::procmgr::ProcessManager>> {
        self.0.upgrade().ok_or_else(|| anyhow!("process manager is unavailable"))
    }
}

impl DataplanePolicyController for ProcessManagerDataplanePolicy {
    fn evict_flows(&self, request: &Value) -> Result<FlowEvictResult> {
        self.manager()?.evict_dataplane_flows(request)
    }

    fn read_policy_accounting(&self, groups: Option<&[u32]>) -> Result<Vec<PolicyAccountingGroup>> {
        self.manager()?.read_dataplane_policy_accounting(groups)
    }

    fn read_tcp_latency(&self) -> Result<Value> {
        self.manager()?.tcp_latency_view()
    }

    fn egress_targets(&self) -> Vec<Value> {
        self.manager().map(|pm| pm.egress_target_status_values()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(plugin: &str, key: &str, data: Value) -> PluginRecord {
        PluginRecord { plugin_id: plugin.into(), record_key: key.into(), enabled: true, data_json: data.to_string(), ..Default::default() }
    }

    #[test]
    fn compile_egress_target_plans_orders_and_resolves_conflicts() {
        let records = vec![
            record("b", "x", json!({"egress_id": 2, "out_interface": "wan2"})),
            record("a", "y", json!({"egress_id": 2, "out_interface": "wan3", "remark": "first"})),
            record("a", "z", json!({"egress_id": 1, "out_interface": "wan1", "out_source_ip": "192.0.2.1"})),
            record("a", "off", json!({"egress_id": 3, "out_interface": "wan1", "enabled": false})),
            record("a", "bad", json!({"egress_id": 0, "out_interface": "wan1"})),
            record("a", "nowan", json!({"egress_id": 4})),
            record("a", "v6", json!({"egress_id": 5, "out_interface": "wan1", "out_source_ip": "2001:db8::1"})),
        ];
        let (targets, warnings) = compile_egress_target_plans(&records);
        assert_eq!(targets.iter().map(|t| (t.egress_id, t.out_interface.as_str())).collect::<Vec<_>>(), vec![(1, "wan1"), (2, "wan3")]);
        assert_eq!(targets[1].remark, "first");
        assert_eq!(targets[0].rule_id(), 0xffff_0001);
        assert_eq!(warnings.len(), 4, "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("plugin b/x") && w.contains("already declared by plugin a/y")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("a/bad") && w.contains("egress_id")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("a/nowan") && w.contains("out_interface")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("a/v6") && w.contains("IPv4")), "{warnings:?}");
    }

    #[test]
    fn egress_target_rule_ids_round_trip() {
        assert_eq!(egress_target_rule_id(7), 0xffff_0007);
        assert_eq!(egress_target_id_for_rule_id(0xffff_0007), Some(7));
        assert_eq!(egress_target_id_for_rule_id(0xfffe_0007), None);
        assert_eq!(egress_target_id_for_rule_id(42), None);
        assert_eq!(egress_target_ipv6_mark(7), 0x7665_0007);
        assert_eq!(egress_target_ipv6_table(7), 0x7665_0007);
        assert_eq!(egress_target_id_for_ipv6_table(0x7665_0007), Some(7));
        assert_eq!(egress_target_id_for_ipv6_table(0x7665_0000), None);
        assert_eq!(egress_target_id_for_ipv6_table(254), None);
    }

    #[test]
    fn egress_target_ipv6_mode() {
        let parse = |data: Value| parse_egress_target_plan_record(&record("p", "k", data));
        let target = |ipv6: Value| parse(json!({"egress_id": 2, "out_interface": "wan2", "ipv6": ipv6}));
        assert_eq!(parse(json!({"egress_id": 2, "out_interface": "wan2"})).unwrap().unwrap().ipv6_mode, "");
        assert_eq!(target(Value::Null).unwrap().unwrap().ipv6_mode, "");
        assert_eq!(target(json!({})).unwrap().unwrap().ipv6_mode, "");
        assert_eq!(target(json!({"mode": "off"})).unwrap().unwrap().ipv6_mode, "");
        let routed = target(json!({"mode": " Route "})).unwrap().unwrap();
        assert_eq!(routed.ipv6_mode, EGRESS_TARGET_IPV6_MODE_ROUTE);
        assert!(routed.routes_ipv6());
        assert!(target(json!("route")).unwrap_err().to_string().contains("ipv6 must be an object"));
        assert!(target(json!({"mode": 1})).unwrap_err().to_string().contains("ipv6.mode must be a string"));
        assert!(target(json!({"mode": "nat66"})).unwrap_err().to_string().contains("invalid ipv6.mode"));

        // The status carries the IPv6 side only for a target that routes
        // IPv6, pending until the dataplane prepared it.
        let status = EgressTargetStatus { target: routed.clone(), status: EGRESS_TARGET_STATUS_PENDING.into(), ..Default::default() };
        let item = status.to_json(None);
        assert_eq!(item["ipv6"]["mode"], "route");
        assert_eq!(item["ipv6"]["status"], "pending");
        assert_eq!(item["ipv6"]["table"], 0x7665_0002u32);
        assert_eq!(item["ipv6"]["mark"], 0x7665_0002u32);
        let running = EgressTargetStatus {
            ipv6: Some(EgressTargetIpv6Status { out_ifindex: 9, gateway: "fe80::1".into(), status: EGRESS_TARGET_STATUS_RUNNING.into(), error: String::new() }),
            ..status.clone()
        };
        let item = running.to_json(None);
        assert_eq!((item["ipv6"]["out_ifindex"].as_u64(), item["ipv6"]["gateway"].as_str()), (Some(9), Some("fe80::1")));
        assert!(item["ipv6"].get("error").is_none());
        let plain = EgressTargetStatus { target: target(Value::Null).unwrap().unwrap(), ..Default::default() };
        assert!(plain.to_json(None).get("ipv6").is_none());
    }

    #[test]
    fn egress_target_tcp_listener() {
        let target = |port: Value| parse_egress_target_plan_record(&record("p", "k", json!({"egress_id": 2, "out_interface": "tun0", "tcp_listener_port": port})));
        assert_eq!(target(Value::Null).unwrap().unwrap().tcp_listener_port, 0);
        assert_eq!(target(json!(0)).unwrap().unwrap().tcp_listener_port, 0);
        let listening = target(json!(7893)).unwrap().unwrap();
        assert_eq!(listening.tcp_listener_port, 7893);
        for bad in [json!(65536), json!(-1), json!("7893"), json!(1.5)] {
            assert!(target(bad.clone()).unwrap_err().to_string().contains("tcp_listener_port"), "{bad}");
        }

        // The status carries the listener side only for a target with one,
        // pending until the dataplane prepared it.
        let mut status = EgressTargetStatus { target: listening, status: EGRESS_TARGET_STATUS_PENDING.into(), ..Default::default() };
        assert_eq!(status.to_json(None)["tcp_listener"], json!({"port": 7893, "status": "pending", "active_connections": 0}));
        status.tcp_listener =
            Some(EgressTargetTcpListenerStatus { status: EGRESS_TARGET_STATUS_DOWN.into(), error: "needs Linux 5.7".into(), active_connections: 0 });
        assert_eq!(status.to_json(None)["tcp_listener"], json!({"port": 7893, "status": "down", "active_connections": 0, "error": "needs Linux 5.7"}));
        status.target.tcp_listener_port = 0;
        assert!(status.to_json(None).get("tcp_listener").is_none());
    }

    #[test]
    fn egress_target_nptv6_mode() {
        let target = |ipv6: Value| parse_egress_target_plan_record(&record("p", "k", json!({"egress_id": 3, "out_interface": "wan2", "ipv6": ipv6})));
        let nptv6 = target(json!({"mode": "NPTv6", "lan_prefix": " 2001:db8:a:5::/64", "prefix": "2001:db8:b200::/56"})).unwrap().unwrap();
        assert_eq!(nptv6.ipv6_mode, EGRESS_TARGET_IPV6_MODE_NPTV6);
        assert_eq!((nptv6.ipv6_lan_prefix.as_str(), nptv6.ipv6_prefix.as_str()), ("2001:db8:a:5::/64", "2001:db8:b200::/56"));
        assert!(nptv6.routes_ipv6());
        let (lan, mapped) = nptv6.nptv6_prefixes().unwrap();
        assert_eq!((lan.to_string(), mapped.to_string()), ("2001:db8:a:5::/64".to_string(), "2001:db8:b200:5::/64".to_string()));
        let routed = target(json!({"mode": "route", "lan_prefix": "2001:db8:a::/64"})).unwrap().unwrap();
        assert_eq!((routed.ipv6_lan_prefix.as_str(), routed.nptv6_prefixes()), ("", None));

        let error = |ipv6: Value| target(ipv6).unwrap_err().to_string();
        assert!(error(json!({"mode": "nptv6", "prefix": "2001:db8:b2::/48"})).contains("ipv6.lan_prefix is required"));
        assert!(error(json!({"mode": "nptv6", "lan_prefix": "2001:db8:a::/64"})).contains("ipv6.prefix is required"));
        assert!(error(json!({"mode": "nptv6", "lan_prefix": 5, "prefix": "2001:db8:b2::/48"})).contains("ipv6.lan_prefix must be a string"));
        assert!(error(json!({"mode": "nptv6", "lan_prefix": "2001:db8:a::1/64", "prefix": "2001:db8:b2::/48"})).contains("bits set after"));
        assert!(error(json!({"mode": "nptv6", "lan_prefix": "2001:db8:a::/72", "prefix": "2001:db8:b2::/48"})).contains("/1 to /64"));
        assert!(error(json!({"mode": "nptv6", "lan_prefix": "2001:db8:a::/56", "prefix": "2001:db8:b2::/64"})).contains("no longer than"));
        assert!(error(json!({"mode": "nptv6", "lan_prefix": "2001:db8:a::/64", "prefix": "2001:db8::/32"})).contains("holds ipv6.lan_prefix"));
        assert!(error(json!({"mode": "nptv6", "lan_prefix": "2001:db8:a::/64", "prefix": "auto"})).contains("\"auto\" is not supported"));
        assert!(error(json!({"mode": "nptv6", "lan_prefix": "2001:db8:a::/64", "prefix": "10.0.0.0/8"})).contains("ipv6.prefix"));

        let status = EgressTargetStatus {
            target: nptv6.clone(),
            ipv6: Some(EgressTargetIpv6Status::down("prefix overlap".into())),
            ..Default::default()
        };
        let item = status.to_json(None);
        assert_eq!(item["ipv6"]["mode"], "nptv6");
        assert_eq!(item["ipv6"]["status"], "down");
        assert_eq!(item["ipv6"]["error"], "prefix overlap");
        assert_eq!(item["ipv6"]["lan_prefix"], "2001:db8:a:5::/64");
        assert_eq!(item["ipv6"]["prefix"], "2001:db8:b200::/56");
        assert_eq!(item["ipv6"]["mapped_prefix"], "2001:db8:b200:5::/64");
    }

    struct Resolver;

    impl FlowEvictResolver for Resolver {
        fn addresses_for_mac(&self, mac: &[u8; 6]) -> Result<Vec<IpAddr>> {
            if mac == &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff] {
                return Ok(vec!["192.168.1.20".parse().unwrap(), "2001:db8::20".parse().unwrap()]);
            }
            Ok(Vec::new())
        }

        fn interface_index(&self, name: &str) -> Result<u32> {
            match name {
                "br-lan" => Ok(7),
                _ => Err(anyhow!("interface {name:?} not found")),
            }
        }
    }

    #[test]
    fn parse_flow_evict_request_builds_filters() {
        let filter = parse_flow_evict_request(&json!({"client_mac": "AA:BB:CC:DD:EE:FF", "egress_id": 2}), &Resolver).unwrap();
        assert_eq!(filter.rule_id, Some(0xffff_0002));
        assert_eq!(filter.client_prefixes.len(), 2);
        let client = u32::from("192.168.1.20".parse::<std::net::Ipv4Addr>().unwrap());
        assert!(filter.matches_v4(0xffff_0002, 9, client));
        assert!(!filter.matches_v4(0xffff_0003, 9, client));
        assert!(!filter.matches_v4(0xffff_0002, 9, client + 1));
        assert!(filter.matches_v6(0xffff_0002, 9, &"2001:db8::20".parse::<std::net::Ipv6Addr>().unwrap().octets()));

        let filter = parse_flow_evict_request(&json!({"client_ip": "10.0.0.0/8", "in_interface": "br-lan"}), &Resolver).unwrap();
        assert_eq!(filter.in_ifindexes, BTreeSet::from([7]));
        assert!(filter.matches_v4(5, 7, u32::from(std::net::Ipv4Addr::new(10, 1, 2, 3))));
        assert!(!filter.matches_v4(5, 8, u32::from(std::net::Ipv4Addr::new(10, 1, 2, 3))));

        let filter = parse_flow_evict_request(&json!({"in_ifindex": [9, 12, 9]}), &Resolver).unwrap();
        assert_eq!(filter.in_ifindexes, BTreeSet::from([9, 12]));
        assert_eq!([8, 9, 12].map(|index| filter.matches_v4(5, index, 1)), [false, true, true]);
        assert_eq!([8, 9, 12].map(|index| filter.matches_v6(5, index, &[0x20; 16])), [false, true, true]);
        for same in [json!({"in_interface": "br-lan", "in_ifindex": 7}), json!({"in_interface": "br-lan", "in_ifindex": [7]})] {
            assert_eq!(parse_flow_evict_request(&same, &Resolver).unwrap().in_ifindexes, BTreeSet::from([7]), "{same}");
        }
        let most: Vec<usize> = (1..=FLOW_EVICT_INTERFACES_MAX).collect();
        assert_eq!(parse_flow_evict_request(&json!({"in_ifindex": most}), &Resolver).unwrap().in_ifindexes.len(), FLOW_EVICT_INTERFACES_MAX);

        let unknown = parse_flow_evict_request(&json!({"client_mac": "00:11:22:33:44:55"}), &Resolver).unwrap();
        assert!(unknown.matches_nothing());
        assert!(!unknown.matches_v4(1, 1, 1));

        let narrowed = parse_flow_evict_request(&json!({"client_mac": "aa-bb-cc-dd-ee-ff", "client_ip": "192.168.1.0/24"}), &Resolver).unwrap();
        assert_eq!(narrowed.client_prefixes, vec![EvictPrefix { addr: "192.168.1.20".parse().unwrap(), bits: 32 }]);

        for bad in [
            json!({}),
            json!({"client_ip": "300.1.1.1"}),
            json!({"client_ip": "10.0.0.0/33"}),
            json!({"client_mac": "aa:bb"}),
            json!({"rule_id": 1, "egress_id": 2}),
            json!({"egress_id": 70000}),
            json!({"in_interface": "nope"}),
            json!({"in_interface": "br-lan", "in_ifindex": 8}),
            json!({"in_interface": "br-lan", "in_ifindex": [7, 8]}),
            json!({"in_ifindex": 0}),
            json!({"in_ifindex": []}),
            json!({"in_ifindex": [7, 0]}),
            json!({"in_ifindex": [7, "8"]}),
            json!({"in_ifindex": vec![7; FLOW_EVICT_INTERFACES_MAX + 1]}),
            json!({"client": "x"}),
            json!([1]),
        ] {
            assert!(parse_flow_evict_request(&bad, &Resolver).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_accounting_groups_validates() {
        assert_eq!(parse_accounting_groups(None).unwrap(), None);
        assert_eq!(parse_accounting_groups(Some(&json!([3, 1, 3]))).unwrap(), Some(vec![1, 3]));
        for bad in [json!([0]), json!([1024]), json!("1"), json!([-1])] {
            assert!(parse_accounting_groups(Some(&bad)).is_err(), "{bad}");
        }
    }
}
