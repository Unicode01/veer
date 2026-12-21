//! `net.qdisc.list|replace|delete`: a plugin manages the root qdisc of an
//! interface, of a whitelisted kind (`cake`, and `fq`, which holds a packet
//! until the departure time a paced device limit gives it) with the options
//! listed here, each checked against its range. Design:
//! docs/plugins/qos/DESIGN.md section 2.
//!
//! On an interface with several transmit queues `fq` goes on each of them,
//! under a root `mq`, so that they stay independent; such a root counts as
//! the plugin's like any other.
//!
//! Ownership is a link-property lease ([`PLUGIN_OWNED_RESOURCE_TYPE_LINK_QDISC`],
//! property `qdisc`, original `"default"`): a plugin takes over only a root
//! the kernel attached itself (handle major 0) or one it set before, the
//! lease is written before the kernel is changed, and restoring it deletes
//! the root (the kernel then attaches its default again). The lease does
//! not depend on who created the link: a link another plugin created is
//! shaped under the same rules as one nobody owns. On a link the plugin
//! created itself there is no lease and no check, except that a root
//! another plugin leased there is not its to replace or delete.

use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use veer_gocompat::fmt::quote;
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::GoValue;
use veer_sys::netlink::qdisc::{self as tc, CakeOptions, CakeStats, FqOptions, QdiscStats};

use crate::config::go_trim_space;
use crate::plugin_control::{normalize_plugin_control_namespace, plugin_control_has_net_access};
use crate::plugin_control_net::{
    first_string_object_field, net_namespace_object_field, plugin_net_mutation_error, require_any_net_access, require_net_access,
    validate_plugin_control_interface_name, PluginControlNetAdmin,
};
use crate::plugin_resource_ownership::{as_store, release_plugin_owned_resource_refs, PluginLinkOwner, PluginLinkQdiscLease, PLUGIN_OWNED_RESOURCE_TYPE_LINK_QDISC};
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost};

#[cfg(test)]
mod tests;

/// The qdisc kinds a plugin may set.
pub const PLUGIN_CONTROL_NET_QDISC_KINDS: &[&str] = &["cake", "fq"];
/// The root of an interface whose transmit queues each have their own qdisc.
const MQ: &str = "mq";
/// The link property of a qdisc lease.
pub const PLUGIN_CONTROL_NET_QDISC_PROPERTY: &str = "qdisc";
/// The original value a qdisc lease records: the kernel's default root.
pub const PLUGIN_CONTROL_NET_QDISC_ORIGINAL: &str = "default";

/// Whether plugins may set (and so delete) a root qdisc of this kind.
pub fn plugin_control_net_qdisc_kind_allowed(kind: &str) -> bool {
    PLUGIN_CONTROL_NET_QDISC_KINDS.contains(&kind)
}

/// The root qdisc operations, in the calling thread's network namespace
/// (a scoped admin runs them in another one).
pub trait PluginControlNetQdiscAdmin: Send + Sync {
    /// The root qdisc of `interface`, or of every link when it is empty
    /// (sorted by name).
    fn qdisc_list(&self, interface: &str) -> Result<Vec<PluginControlNetQdiscInfo>>;
    /// `tc qdisc replace dev <interface> root <kind> <options>`, with the
    /// classifier of `veer_nat` put on the new root or taken off it. A
    /// failure leaves the root as it was.
    fn qdisc_replace(&self, req: &PluginControlNetQdiscRequest) -> Result<()>;
    /// Deletes the root of `interface` if its handle is `handle`; false
    /// when it is not there (another handle, or the kernel's default).
    fn qdisc_delete(&self, interface: &str, handle: u32) -> Result<bool>;
}

/// The root qdisc of one link.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetQdiscInfo {
    pub namespace: String,
    pub interface: String,
    pub if_index: i64,
    pub kind: String,
    pub handle: u32,
    /// The options, for a cake.
    pub cake: Option<CakeOptions>,
    /// The option `veer_nat`: the cake has the classifier that reads the
    /// marks of the forwarding programs (crate::lan_sender_mark_linux).
    pub veer_nat: bool,
    pub stats: Option<QdiscStats>,
    /// The cake xstats, for a cake.
    pub cake_stats: Option<CakeStats>,
    /// The options, for an fq or an `mq` of them.
    pub fq: Option<FqOptions>,
    /// For an `mq`: the kind every one of its queues has, empty when they
    /// differ.
    pub leaf: String,
}

impl PluginControlNetQdiscInfo {
    /// A root the kernel attached itself (handle major 0).
    pub fn is_default(&self) -> bool {
        self.handle & tc::TC_H_MAJ_MASK == 0
    }

    /// A root a plugin may have set: not a default one, of a whitelisted
    /// kind or the `mq` that an `fq` on several queues has.
    pub fn is_managed_kind(&self) -> bool {
        !self.is_default() && (plugin_control_net_qdisc_kind_allowed(&self.kind) || self.kind == MQ)
    }
}

/// A `net.qdisc.replace` request after validation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlNetQdiscRequest {
    pub namespace: String,
    pub interface: String,
    pub kind: String,
    pub cake: CakeOptions,
    /// See [`PluginControlNetQdiscInfo::veer_nat`].
    pub veer_nat: bool,
    pub fq: FqOptions,
}

// ======== the fq options ========

/// The most packets an fq may be told to hold.
pub const FQ_MAX_LIMIT: i64 = 1_000_000;
pub const FQ_MAX_ORPHAN_MASK: i64 = 0xff_ffff;

/// The fq options a request may carry, in the order they are checked.
pub const FQ_OPTION_NAMES: &[&str] = &["limit", "flow_limit", "orphan_mask"];

/// The fq settings of a request's `options`, by the rules of
/// [`parse_plugin_control_cake_options`].
pub fn parse_plugin_control_fq_options(options: Option<&hv::Object>) -> Result<FqOptions> {
    let mut o = FqOptions::default();
    let given = given_options("fq", FQ_OPTION_NAMES, options)?;
    for name in FQ_OPTION_NAMES {
        let Some(value) = given.get(*name) else { continue };
        match *name {
            "limit" => o.limit = int_value(name, value, 1, FQ_MAX_LIMIT)? as u32,
            "flow_limit" => o.flow_limit = int_value(name, value, 1, FQ_MAX_LIMIT)? as u32,
            "orphan_mask" => o.orphan_mask = int_value(name, value, 0, FQ_MAX_ORPHAN_MASK)? as u32,
            _ => unreachable!("every name of FQ_OPTION_NAMES has an arm"),
        }
    }
    Ok(o)
}

/// The `options` of a list item, see [`plugin_control_cake_options_map`].
pub fn plugin_control_fq_options_map(o: &FqOptions) -> GoValue {
    GoValue::Object(BTreeMap::from([
        ("limit".to_string(), GoValue::Int(o.limit as i64)),
        ("flow_limit".to_string(), GoValue::Int(o.flow_limit as i64)),
        ("orphan_mask".to_string(), GoValue::Int(o.orphan_mask as i64)),
    ]))
}

/// The options that are set (not null) by name; a name that is not one of
/// `names` is refused.
fn given_options(kind: &str, names: &[&str], options: Option<&hv::Object>) -> Result<BTreeMap<String, Value>> {
    let mut given: BTreeMap<String, Value> = BTreeMap::new();
    let Some(options) = options else { return Ok(given) };
    for key in options.keys() {
        if !names.contains(&key.as_str()) {
            return Err(anyhow!("unsupported {kind} option {}", quote(&key)));
        }
        let value = options.get(&key).unwrap_or(Value::Undefined);
        if !value.is_undefined() && !value.is_null() {
            given.insert(key, value);
        }
    }
    Ok(given)
}

// ======== the cake options ========

pub const CAKE_MAX_BANDWIDTH_BPS: i64 = 1_000_000_000_000;
pub const CAKE_MIN_RTT_US: i64 = 1_000;
pub const CAKE_MAX_RTT_US: i64 = 1_000_000;
pub const CAKE_MIN_MEMORY_LIMIT: i64 = 64 * 1024;
pub const CAKE_MAX_MEMORY_LIMIT: i64 = 256 * 1024 * 1024;

const DIFFSERV_NAMES: &[(&str, u32)] = &[
    ("diffserv3", tc::CAKE_DIFFSERV_DIFFSERV3),
    ("diffserv4", tc::CAKE_DIFFSERV_DIFFSERV4),
    ("diffserv8", tc::CAKE_DIFFSERV_DIFFSERV8),
    ("besteffort", tc::CAKE_DIFFSERV_BESTEFFORT),
    ("precedence", tc::CAKE_DIFFSERV_PRECEDENCE),
];

const FLOW_MODE_NAMES: &[(&str, u32)] = &[
    ("flowblind", tc::CAKE_FLOW_NONE),
    ("srchost", tc::CAKE_FLOW_SRC_IP),
    ("dsthost", tc::CAKE_FLOW_DST_IP),
    ("hosts", tc::CAKE_FLOW_HOSTS),
    ("flows", tc::CAKE_FLOW_FLOWS),
    ("dual-srchost", tc::CAKE_FLOW_DUAL_SRC),
    ("dual-dsthost", tc::CAKE_FLOW_DUAL_DST),
    ("triple-isolate", tc::CAKE_FLOW_TRIPLE),
];

const ACK_FILTER_NAMES: &[(&str, u32)] = &[("off", tc::CAKE_ACK_NONE), ("on", tc::CAKE_ACK_FILTER), ("aggressive", tc::CAKE_ACK_AGGRESSIVE)];

const LINK_LAYER_NAMES: &[(&str, u32)] = &[("none", tc::CAKE_ATM_NONE), ("atm", tc::CAKE_ATM_ATM), ("ptm", tc::CAKE_ATM_PTM)];

/// The cake options a request may carry, in the order they are checked.
pub const CAKE_OPTION_NAMES: &[&str] = &[
    "bandwidth_bps",
    "diffserv",
    "flow_mode",
    "nat",
    "veer_nat",
    "ack_filter",
    "overhead",
    "mpu",
    "link_layer",
    "raw",
    "rtt_us",
    "memory_limit",
    "wash",
    "ingress",
    "split_gso",
    "autorate_ingress",
    "fwmark",
];

fn enum_value(table: &[(&str, u32)], name: &str, value: &Value) -> Result<u32> {
    let names = || table.iter().map(|(text, _)| *text).collect::<Vec<_>>().join(", ");
    let Value::String(text) = value else { return Err(anyhow!("option {name} must be a string, one of {}", names())) };
    match table.iter().find(|(candidate, _)| candidate == text) {
        Some((_, number)) => Ok(*number),
        None => Err(anyhow!("option {name} must be one of {}, not {}", names(), quote(text))),
    }
}

fn enum_name(table: &[(&str, u32)], number: u32) -> GoValue {
    match table.iter().find(|(_, candidate)| *candidate == number) {
        Some((text, _)) => GoValue::String(text.to_string()),
        None => GoValue::Int(number as i64),
    }
}

fn int_value(name: &str, value: &Value, min: i64, max: i64) -> Result<i64> {
    let number = match value {
        Value::Int(number) => Some(*number),
        Value::Float(number) if number.is_finite() && number.fract() == 0.0 && number.abs() < 9.0e15 => Some(*number as i64),
        _ => None,
    };
    match number {
        Some(number) if (min..=max).contains(&number) => Ok(number),
        Some(number) => Err(anyhow!("option {name} must be between {min} and {max}, not {number}")),
        None => Err(anyhow!("option {name} must be an integer")),
    }
}

fn bool_value(name: &str, value: &Value) -> Result<bool> {
    match value {
        Value::Bool(flag) => Ok(*flag),
        _ => Err(anyhow!("option {name} must be a boolean")),
    }
}

/// A request's cake options: the kernel's, and the one Veer adds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PluginControlCakeOptions {
    pub kernel: CakeOptions,
    /// See [`PluginControlNetQdiscInfo::veer_nat`].
    pub veer_nat: bool,
}

/// The cake settings of a request's `options` (None = none given): every
/// option not given takes the value a cake added without options has, so
/// a replace sets the whole state, not a merge. Unknown names, values of
/// the wrong type and values out of range are refused by name.
pub fn parse_plugin_control_cake_options(options: Option<&hv::Object>) -> Result<PluginControlCakeOptions> {
    let mut o = CakeOptions::default();
    let mut veer_nat = false;
    let given = given_options("cake", CAKE_OPTION_NAMES, options)?;
    let mut overhead_given = false;
    let mut raw: Option<bool> = None;
    for name in CAKE_OPTION_NAMES {
        let Some(value) = given.get(*name) else { continue };
        match *name {
            // bit/s, floored to the kernel's byte/s.
            "bandwidth_bps" => o.base_rate = (int_value(name, value, 0, CAKE_MAX_BANDWIDTH_BPS)? / 8) as u64,
            "diffserv" => o.diffserv_mode = enum_value(DIFFSERV_NAMES, name, value)?,
            "flow_mode" => o.flow_mode = enum_value(FLOW_MODE_NAMES, name, value)?,
            "nat" => o.nat = bool_value(name, value)?,
            "veer_nat" => veer_nat = bool_value(name, value)?,
            "ack_filter" => o.ack_filter = enum_value(ACK_FILTER_NAMES, name, value)?,
            "overhead" => {
                o.overhead = int_value(name, value, -64, 256)? as i32;
                overhead_given = true;
            }
            "mpu" => o.mpu = int_value(name, value, 0, 256)? as u32,
            "link_layer" => o.atm_mode = enum_value(LINK_LAYER_NAMES, name, value)?,
            "raw" => raw = Some(bool_value(name, value)?),
            "rtt_us" => {
                // tc: the target is a twentieth of the interval.
                let rtt = int_value(name, value, CAKE_MIN_RTT_US, CAKE_MAX_RTT_US)? as u32;
                o.rtt = rtt;
                o.target = (rtt / 20).max(1);
            }
            "memory_limit" => {
                let limit = int_value(name, value, 0, CAKE_MAX_MEMORY_LIMIT)?;
                if limit != 0 && limit < CAKE_MIN_MEMORY_LIMIT {
                    return Err(anyhow!("option memory_limit must be 0 (automatic) or between {CAKE_MIN_MEMORY_LIMIT} and {CAKE_MAX_MEMORY_LIMIT}, not {limit}"));
                }
                o.memory = limit as u32;
            }
            "wash" => o.wash = bool_value(name, value)?,
            "ingress" => o.ingress = bool_value(name, value)?,
            "split_gso" => o.split_gso = bool_value(name, value)?,
            "autorate_ingress" => o.autorate = bool_value(name, value)?,
            "fwmark" => o.fwmark = int_value(name, value, 0, u32::MAX as i64)? as u32,
            _ => unreachable!("every name of CAKE_OPTION_NAMES has an arm"),
        }
    }
    // Overhead compensation is on once an overhead is given (tc's
    // `overhead N`), off (raw, the kernel's default) otherwise.
    o.raw = match raw {
        Some(true) if o.overhead != 0 => return Err(anyhow!("options raw and overhead exclude each other: raw needs overhead 0 or none")),
        Some(flag) => flag,
        None => !overhead_given,
    };
    Ok(PluginControlCakeOptions { kernel: o, veer_nat })
}

/// The `options` of a list item: every option, under its request name, so
/// that the map given back to replace sets the same state.
pub fn plugin_control_cake_options_map(o: &CakeOptions, veer_nat: bool) -> GoValue {
    let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
    out.insert("bandwidth_bps".into(), GoValue::Uint(o.base_rate.saturating_mul(8)));
    out.insert("diffserv".into(), enum_name(DIFFSERV_NAMES, o.diffserv_mode));
    out.insert("flow_mode".into(), enum_name(FLOW_MODE_NAMES, o.flow_mode));
    out.insert("nat".into(), GoValue::Bool(o.nat));
    out.insert("veer_nat".into(), GoValue::Bool(veer_nat));
    out.insert("ack_filter".into(), enum_name(ACK_FILTER_NAMES, o.ack_filter));
    out.insert("overhead".into(), GoValue::Int(o.overhead as i64));
    out.insert("mpu".into(), GoValue::Int(o.mpu as i64));
    out.insert("link_layer".into(), enum_name(LINK_LAYER_NAMES, o.atm_mode));
    out.insert("raw".into(), GoValue::Bool(o.raw));
    out.insert("rtt_us".into(), GoValue::Int(o.rtt as i64));
    out.insert("memory_limit".into(), GoValue::Int(o.memory as i64));
    out.insert("wash".into(), GoValue::Bool(o.wash));
    out.insert("ingress".into(), GoValue::Bool(o.ingress));
    out.insert("split_gso".into(), GoValue::Bool(o.split_gso));
    out.insert("autorate_ingress".into(), GoValue::Bool(o.autorate));
    out.insert("fwmark".into(), GoValue::Int(o.fwmark as i64));
    GoValue::Object(out)
}

fn uint(value: u64) -> GoValue {
    GoValue::Uint(value)
}

/// The `stats` of a list item.
pub fn plugin_control_qdisc_stats_map(stats: &QdiscStats, cake: Option<&CakeStats>) -> GoValue {
    let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
    out.insert("bytes".into(), uint(stats.bytes));
    out.insert("packets".into(), uint(stats.packets));
    out.insert("drops".into(), uint(stats.drops as u64));
    out.insert("overlimits".into(), uint(stats.overlimits as u64));
    out.insert("requeues".into(), uint(stats.requeues as u64));
    out.insert("backlog_bytes".into(), uint(stats.backlog as u64));
    out.insert("backlog_packets".into(), uint(stats.qlen as u64));
    if let Some(cake) = cake {
        let tins = cake
            .tins
            .iter()
            .map(|tin| {
                let mut t: BTreeMap<String, GoValue> = BTreeMap::new();
                t.insert("threshold_rate_bps".into(), uint(tin.threshold_rate.saturating_mul(8)));
                t.insert("sent_bytes".into(), uint(tin.sent_bytes));
                t.insert("sent_packets".into(), uint(tin.sent_packets as u64));
                t.insert("dropped_packets".into(), uint(tin.dropped_packets as u64));
                t.insert("ecn_marked_packets".into(), uint(tin.ecn_marked_packets as u64));
                t.insert("backlog_bytes".into(), uint(tin.backlog_bytes as u64));
                t.insert("peak_delay_us".into(), uint(tin.peak_delay_us as u64));
                t.insert("avg_delay_us".into(), uint(tin.avg_delay_us as u64));
                t.insert("base_delay_us".into(), uint(tin.base_delay_us as u64));
                t.insert("sparse_flows".into(), uint(tin.sparse_flows as u64));
                t.insert("bulk_flows".into(), uint(tin.bulk_flows as u64));
                t.insert("unresponsive_flows".into(), uint(tin.unresponsive_flows as u64));
                GoValue::Object(t)
            })
            .collect();
        let mut c: BTreeMap<String, GoValue> = BTreeMap::new();
        c.insert("capacity_estimate_bps".into(), uint(cake.capacity_estimate.saturating_mul(8)));
        c.insert("memory_used".into(), uint(cake.memory_used as u64));
        c.insert("memory_limit".into(), uint(cake.memory_limit as u64));
        c.insert("tins".into(), GoValue::Array(tins));
        out.insert("cake".into(), GoValue::Object(c));
    }
    GoValue::Object(out)
}

/// One list item.
pub fn plugin_control_qdisc_info_map(info: &PluginControlNetQdiscInfo, owned: bool, with_stats: bool) -> GoValue {
    let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
    out.insert("namespace".into(), GoValue::String(info.namespace.clone()));
    out.insert("interface".into(), GoValue::String(info.interface.clone()));
    out.insert("ifindex".into(), GoValue::Int(info.if_index));
    out.insert("kind".into(), GoValue::String(info.kind.clone()));
    out.insert("handle".into(), GoValue::String(tc::handle_string(info.handle)));
    out.insert("owned".into(), GoValue::Bool(owned));
    if let Some(cake) = info.cake.as_ref().filter(|_| info.kind == "cake") {
        out.insert("options".into(), plugin_control_cake_options_map(cake, info.veer_nat));
    }
    if let Some(fq) = info.fq.as_ref().filter(|_| info.kind == "fq" || info.leaf == "fq") {
        out.insert("options".into(), plugin_control_fq_options_map(fq));
    }
    if !info.leaf.is_empty() {
        out.insert("leaf".into(), GoValue::String(info.leaf.clone()));
    }
    if with_stats {
        let stats = info.stats.unwrap_or_default();
        let cake = if info.kind == "cake" { info.cake_stats.as_ref() } else { None };
        out.insert("stats".into(), plugin_control_qdisc_stats_map(&stats, cake));
    }
    GoValue::Object(out)
}

fn api_error(api: &str, err: &anyhow::Error) -> hv::Exception {
    hv::Exception::new(format!("{api}: {err:#}"))
}

fn qdisc_admin<'a>(admin: &'a dyn PluginControlNetAdmin, api: &str) -> HostResult<&'a dyn PluginControlNetQdiscAdmin> {
    match admin.qdisc_admin() {
        Some(qdisc) => Ok(qdisc),
        None => throwf!("{api}: qdisc control is unavailable"),
    }
}

/// The root of `interface` in a list (the kernel always has one for a
/// link; a link it shows none for has the builtin `noop`).
fn root_of(items: Vec<PluginControlNetQdiscInfo>, interface: &str) -> PluginControlNetQdiscInfo {
    items
        .into_iter()
        .find(|item| item.interface == interface)
        .unwrap_or_else(|| PluginControlNetQdiscInfo { interface: interface.to_string(), kind: "noop".into(), ..Default::default() })
}

/// The object argument of a qdisc method (an empty one when `optional`
/// and none is given).
fn request_object(host: &PluginControlHost, call: &FunctionCall, optional: bool) -> HostResult<Option<hv::Object>> {
    let value = call.argument(0);
    if optional && (value.is_undefined() || value.is_null()) {
        return Ok(None);
    }
    host.required_object_arg(call, 0, "request").map(Some)
}

fn interface_field(obj: &hv::Object, api: &str, required: bool) -> HostResult<String> {
    let interface = first_string_object_field(obj, &["interface", "dev", "link"]);
    if interface.is_empty() && !required {
        return Ok(interface);
    }
    if let Err(err) = validate_plugin_control_interface_name(&interface, "interface") {
        return Err(api_error(api, &err));
    }
    Ok(interface)
}

impl PluginControlHost {
    /// Whether the plugin set the root `info` shows: on a link it created,
    /// any whitelisted non-default root no other plugin holds the qdisc
    /// lease of; elsewhere (nobody's or another plugin's link), one its
    /// valid lease covers.
    fn plugin_qdisc_owned(&self, admin: &dyn PluginControlNetAdmin, namespace: &str, info: &PluginControlNetQdiscInfo) -> Result<bool> {
        if !info.is_managed_kind() {
            return Ok(false);
        }
        let lease = self.plugin_link_qdisc_lease(admin, namespace, &info.interface)?;
        Ok(match self.plugin_link_owner(namespace, &info.interface)? {
            PluginLinkOwner::Mine => !matches!(lease, PluginLinkQdiscLease::Other(_)),
            PluginLinkOwner::Unowned | PluginLinkOwner::Other(_) => matches!(lease, PluginLinkQdiscLease::Mine),
        })
    }

    /// `net.qdisc.list({interface?, stats?, namespace?})` -> `{items}`: the
    /// root qdisc of the interface, or of every interface `qdisc.read`
    /// covers.
    pub fn net_qdisc_list(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.qdisc.list";
        let obj = request_object(self, call, true)?;
        let (namespace, interface, with_stats) = match &obj {
            None => ("host".to_string(), String::new(), false),
            Some(obj) => {
                let stats = match obj.get("stats").unwrap_or(Value::Undefined) {
                    Value::Undefined | Value::Null => false,
                    Value::Bool(flag) => flag,
                    _ => throwf!("{API}: stats must be a boolean"),
                };
                (net_namespace_object_field(self, obj, API)?, interface_field(obj, API, false)?, stats)
            }
        };
        if interface.is_empty() {
            require_any_net_access(self, "qdisc.read", API)?;
        } else {
            require_net_access(self, "qdisc.read", &interface, API)?;
        }
        let admin = self.net_admin_in_namespace_or_throw(&namespace, API)?;
        let qdisc = qdisc_admin(admin.as_ref(), API)?;
        let items = match qdisc.qdisc_list(&interface) {
            Ok(items) => items,
            Err(err) => return Err(api_error(API, &err)),
        };
        let plugin = self.plugin();
        let namespace = normalize_plugin_control_namespace(&namespace);
        let mut out: Vec<GoValue> = Vec::with_capacity(items.len());
        for mut item in items {
            if !plugin_control_has_net_access(&plugin, "qdisc.read", &item.interface) {
                continue;
            }
            item.namespace = namespace.clone();
            let owned = match self.plugin_qdisc_owned(admin.as_ref(), &namespace, &item) {
                Ok(owned) => owned,
                Err(err) => return Err(api_error(API, &err)),
            };
            out.push(plugin_control_qdisc_info_map(&item, owned, with_stats));
        }
        let mut result: BTreeMap<String, GoValue> = BTreeMap::new();
        result.insert("items".into(), GoValue::Array(out));
        Ok(hv::to_value(GoValue::Object(result)))
    }

    /// `net.qdisc.replace({interface, kind, options, namespace?})` -> the
    /// list item of the root after the change.
    pub fn net_qdisc_replace(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.qdisc.replace";
        let obj = request_object(self, call, false)?.expect("required");
        let namespace = net_namespace_object_field(self, &obj, API)?;
        let interface = interface_field(&obj, API, true)?;
        let kind = go_trim_space(&match obj.get("kind").unwrap_or(Value::Undefined) {
            Value::Undefined | Value::Null => throwf!("{API}: kind is required"),
            Value::String(kind) => kind,
            _ => throwf!("{API}: kind must be a string"),
        })
        .to_string();
        if !plugin_control_net_qdisc_kind_allowed(&kind) {
            throwf!("{API}: unsupported qdisc kind {} (supported: {})", quote(&kind), PLUGIN_CONTROL_NET_QDISC_KINDS.join(", "));
        }
        let options = match obj.get("options").unwrap_or(Value::Undefined) {
            Value::Undefined | Value::Null => None,
            Value::Object(options) if options.class_name() == "Object" => Some(options),
            _ => throwf!("{API}: options must be an object"),
        };
        let parsed = if kind == "fq" {
            parse_plugin_control_fq_options(options.as_ref()).map(|fq| (PluginControlCakeOptions::default(), fq))
        } else {
            parse_plugin_control_cake_options(options.as_ref()).map(|cake| (cake, FqOptions::default()))
        };
        let (PluginControlCakeOptions { kernel: cake, veer_nat }, fq) = match parsed {
            Ok(parsed) => parsed,
            Err(err) => return Err(api_error(API, &err)),
        };
        // A packet loses its mark on the way into another namespace.
        if veer_nat && normalize_plugin_control_namespace(&namespace) != "host" {
            throwf!("{API}: option veer_nat works only in the host namespace, where Veer forwards");
        }
        let admin = self.net_admin_in_namespace_or_throw(&namespace, API)?;
        require_net_access(self, "qdisc.write", &interface, API)?;
        let qdisc = qdisc_admin(admin.as_ref(), API)?;
        let _unlock = self.lock_plugin_net_links(&namespace, API, &[&interface])?;
        let info = match admin.link_get(&interface) {
            Ok(info) => info,
            Err(err) => throwf!("{API}: inspect current link: {err:#}"),
        };
        let current = match qdisc.qdisc_list(&interface) {
            Ok(items) => root_of(items, &interface),
            Err(err) => throwf!("{API}: inspect current qdisc: {err:#}"),
        };
        let owned_link = match self.plugin_link_owner(&namespace, &interface) {
            Ok(owner) => owner == PluginLinkOwner::Mine,
            Err(err) => return Err(api_error(API, &err)),
        };
        let lease = match self.plugin_link_qdisc_lease(admin.as_ref(), &namespace, &interface) {
            Ok(lease) => lease,
            Err(err) => throwf!("{API}: inspect qdisc ownership: {err:#}"),
        };
        // Even on a link this plugin created: a root another plugin leased
        // there is that plugin's.
        if let PluginLinkQdiscLease::Other(owner) = &lease {
            throwf!("{API}: the root qdisc of {interface} is owned by plugin {owner}");
        }
        if !owned_link {
            let mine = matches!(lease, PluginLinkQdiscLease::Mine) && current.is_managed_kind();
            if !current.is_default() && !mine {
                throwf!(
                    "{API}: {interface} has a root qdisc {} {} that this plugin did not set; refusing to replace it",
                    current.kind,
                    tc::handle_string(current.handle)
                );
            }
        }
        let originals = BTreeMap::from([(PLUGIN_CONTROL_NET_QDISC_PROPERTY.to_string(), GoValue::String(PLUGIN_CONTROL_NET_QDISC_ORIGINAL.into()))]);
        // Lease first, kernel second; a link this plugin created gets none.
        // The lease does not ask who created the link.
        let refs = if owned_link {
            Vec::new()
        } else {
            match self.claim_plugin_link_mutation_leases(&info, &originals) {
                Ok(refs) => refs,
                Err(err) => return Err(api_error(API, &err)),
            }
        };
        let req = PluginControlNetQdiscRequest { namespace: namespace.clone(), interface: interface.clone(), kind, cake, veer_nat, fq };
        if let Err(err) = qdisc.qdisc_replace(&req) {
            // One qdisc change is atomic in the kernel: nothing to undo but
            // the lease this call took.
            let rollback = release_plugin_owned_resource_refs(as_store(&self.db()), self.plugin().id(), &refs).err();
            return Err(plugin_net_mutation_error(API, &err, rollback.as_ref()));
        }
        let mut after = match qdisc.qdisc_list(&interface) {
            Ok(items) => root_of(items, &interface),
            Err(err) => throwf!("{API}: read back the qdisc: {err:#}"),
        };
        after.namespace = normalize_plugin_control_namespace(&namespace);
        Ok(hv::to_value(plugin_control_qdisc_info_map(&after, after.is_managed_kind(), false)))
    }

    /// `net.qdisc.delete({interface, namespace?})` -> whether a root qdisc
    /// of this plugin was deleted. The lease goes with it.
    pub fn net_qdisc_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.qdisc.delete";
        let obj = request_object(self, call, false)?.expect("required");
        let namespace = net_namespace_object_field(self, &obj, API)?;
        let interface = interface_field(&obj, API, true)?;
        let admin = self.net_admin_in_namespace_or_throw(&namespace, API)?;
        require_net_access(self, "qdisc.write", &interface, API)?;
        let qdisc = qdisc_admin(admin.as_ref(), API)?;
        let _unlock = self.lock_plugin_net_links(&namespace, API, &[&interface])?;
        let current = match qdisc.qdisc_list(&interface) {
            Ok(items) => root_of(items, &interface),
            Err(err) => throwf!("{API}: inspect current qdisc: {err:#}"),
        };
        let delete = |current: &PluginControlNetQdiscInfo| -> HostResult<bool> {
            if !current.is_managed_kind() {
                return Ok(false);
            }
            match qdisc.qdisc_delete(&interface, current.handle) {
                Ok(deleted) => Ok(deleted),
                Err(err) => Err(api_error(API, &err)),
            }
        };
        let owned_link = match self.plugin_link_owner(&namespace, &interface) {
            Ok(owner) => owner == PluginLinkOwner::Mine,
            Err(err) => return Err(api_error(API, &err)),
        };
        let lease = match self.plugin_link_qdisc_lease(admin.as_ref(), &namespace, &interface) {
            Ok(lease) => lease,
            Err(err) => throwf!("{API}: inspect qdisc ownership: {err:#}"),
        };
        if owned_link {
            // A root another plugin leased on this plugin's link stays.
            if matches!(lease, PluginLinkQdiscLease::Other(_)) {
                return Ok(Value::Bool(false));
            }
            return delete(&current).map(Value::Bool);
        }
        let deleted = match lease {
            PluginLinkQdiscLease::None | PluginLinkQdiscLease::Other(_) => return Ok(Value::Bool(false)),
            // The link was replaced since: its root is not this plugin's.
            PluginLinkQdiscLease::MineStale => false,
            PluginLinkQdiscLease::Mine => delete(&current)?,
        };
        let key = crate::plugin_resource_ownership::plugin_control_net_scoped_resource_key(&namespace, &format!("{interface}/{PLUGIN_CONTROL_NET_QDISC_PROPERTY}"));
        if let Err(err) = self.delete_plugin_owned_lease(PLUGIN_OWNED_RESOURCE_TYPE_LINK_QDISC, &key) {
            throwf!("{API}: release qdisc lease: {err:#}");
        }
        Ok(Value::Bool(deleted))
    }
}

/// Restores a qdisc lease (`restore_plugin_owned_link_mutation` for the
/// property `qdisc`): deletes the root if it is a whitelisted kind the
/// kernel did not attach itself. A default root is already restored.
pub fn restore_plugin_control_net_qdisc(admin: &dyn PluginControlNetAdmin, interface: &str) -> Result<()> {
    let Some(qdisc) = admin.qdisc_admin() else { return Err(anyhow!("qdisc control is unavailable")) };
    let current = root_of(qdisc.qdisc_list(interface)?, interface);
    if current.is_managed_kind() {
        qdisc.qdisc_delete(interface, current.handle)?;
    }
    Ok(())
}

// ======== Linux ========

#[cfg(target_os = "linux")]
mod linux {
    use anyhow::{anyhow, Result};
    use veer_sys::netlink::{self, qdisc as tc, qdisc::FqOptions, Link};

    use super::{PluginControlNetQdiscAdmin, PluginControlNetQdiscInfo, PluginControlNetQdiscRequest};
    use crate::config::go_trim_space;
    use crate::lan_sender_mark_linux::{lan_sender_classifier_attached, set_lan_sender_classifier};
    use crate::plugin_control_net_linux::{plugin_control_net_link_by_name, plugin_control_net_retry_dump, LinuxPluginControlNetAdmin};

    /// A link's item from a dump of every qdisc. A root cake takes one more
    /// request, for its classifiers.
    fn info_of(link: &Link, qdiscs: &[tc::Qdisc]) -> PluginControlNetQdiscInfo {
        let root = root_of(qdiscs, link.attrs.index);
        let mut info = PluginControlNetQdiscInfo { interface: link.attrs.name.clone(), if_index: link.attrs.index as i64, ..Default::default() };
        let Some(root) = root else {
            // A link the dump shows no root for has the builtin noop.
            info.kind = "noop".into();
            return info;
        };
        info.kind = root.kind.clone();
        info.handle = root.handle;
        info.stats = root.stats;
        if root.kind == "cake" {
            info.cake = tc::decode_cake_options(&root.options).ok();
            if !root.app_stats.is_empty() {
                info.cake_stats = tc::decode_cake_stats(&root.app_stats).ok();
            }
            info.veer_nat = !root.is_default() && lan_sender_classifier_attached(link.attrs.index, root.handle);
        }
        if root.kind == "fq" {
            info.fq = tc::decode_fq_options(&root.options).ok();
        }
        if root.kind == "mq" {
            let queues: Vec<&tc::Qdisc> = queues_of(qdiscs, root).collect();
            if let Some(first) = queues.first().filter(|first| queues.iter().all(|queue| queue.kind == first.kind)) {
                info.leaf = first.kind.clone();
                if first.kind == "fq" {
                    // Options that differ between the queues are not the
                    // ones anybody asked for.
                    let options: Vec<Option<FqOptions>> = queues.iter().map(|queue| tc::decode_fq_options(&queue.options).ok()).collect();
                    info.fq = options[0].filter(|_| options.iter().all(|other| *other == options[0]));
                }
            }
        }
        info
    }

    /// The qdiscs of an `mq` root's queues.
    fn queues_of<'a>(qdiscs: &'a [tc::Qdisc], root: &'a tc::Qdisc) -> impl Iterator<Item = &'a tc::Qdisc> {
        let major = root.handle & tc::TC_H_MAJ_MASK;
        qdiscs.iter().filter(move |q| q.ifindex == root.ifindex && q.parent != tc::TC_H_ROOT && q.parent & tc::TC_H_MAJ_MASK == major && q.parent & tc::TC_H_MIN_MASK != 0)
    }

    /// `fq` as the root, or on every transmit queue in use under an `mq`
    /// root. The first failure takes an `mq` away that this call put there.
    /// `current` is the kind of the root somebody set. An `fq` changes in
    /// place, also on a link made for more queues than it uses (a veth): by
    /// way of `mq` it would lose the packets it holds.
    fn replace_fq(link: &Link, current: &str, options: &FqOptions) -> Result<()> {
        let index = link.attrs.index;
        let attr = || Some(tc::fq_options_attr(options));
        if link.attrs.num_tx_queues < 2 || current == "fq" {
            return netlink::qdisc_replace_root(index, "fq", attr());
        }
        // The kernel shows a qdisc for each queue in use, however many the
        // link was made for.
        netlink::qdisc_replace_root(index, "mq", None)?;
        let qdiscs = plugin_control_net_retry_dump(netlink::qdisc_list)?;
        let root = root_of(&qdiscs, index).filter(|q| q.kind == "mq" && !q.is_default()).ok_or_else(|| anyhow!("the mq root is gone"))?;
        let queues: Vec<u32> = queues_of(&qdiscs, root).map(|q| q.parent).collect();
        let set = if queues.len() < 2 {
            netlink::qdisc_replace_root(index, "fq", attr())
        } else {
            queues.iter().try_for_each(|parent| netlink::qdisc_replace_at(index, *parent, "fq", attr()))
        };
        if set.is_err() && current != "mq" {
            let _ = netlink::qdisc_delete_root(index, root.handle);
        }
        set
    }

    fn root_of(qdiscs: &[tc::Qdisc], ifindex: i32) -> Option<&tc::Qdisc> {
        qdiscs.iter().find(|q| q.ifindex == ifindex && q.parent == tc::TC_H_ROOT)
    }

    fn errno(code: rustix::io::Errno) -> i32 {
        code.raw_os_error()
    }

    impl PluginControlNetQdiscAdmin for LinuxPluginControlNetAdmin {
        fn qdisc_list(&self, interface: &str) -> Result<Vec<PluginControlNetQdiscInfo>> {
            let interface = go_trim_space(interface);
            let mut links = if interface.is_empty() {
                plugin_control_net_retry_dump(netlink::link_list)?
            } else {
                vec![plugin_control_net_link_by_name(interface)?]
            };
            links.sort_by(|a, b| a.attrs.name.cmp(&b.attrs.name));
            let qdiscs = plugin_control_net_retry_dump(netlink::qdisc_list)?;
            Ok(links.iter().map(|link| info_of(link, &qdiscs)).collect())
        }

        fn qdisc_replace(&self, req: &PluginControlNetQdiscRequest) -> Result<()> {
            if !matches!(req.kind.as_str(), "cake" | "fq") {
                return Err(anyhow!("unsupported qdisc kind {}", veer_gocompat::fmt::quote(&req.kind)));
            }
            let link = plugin_control_net_link_by_name(go_trim_space(&req.interface))?;
            let index = link.attrs.index;
            let qdiscs = plugin_control_net_retry_dump(netlink::qdisc_list)?;
            if req.kind == "fq" {
                let current = root_of(&qdiscs, index).filter(|q| !q.is_default()).map_or("", |q| q.kind.as_str());
                return replace_fq(&link, current, &req.fq).map_err(|err| {
                    if netlink::errno_is(&err, errno(rustix::io::Errno::NOENT)) {
                        anyhow!("the kernel has no fq qdisc (module sch_fq is not available)")
                    } else {
                        err
                    }
                });
            }
            let current = root_of(&qdiscs, index)
                .filter(|q| q.kind == "cake" && !q.is_default())
                .and_then(|q| tc::decode_cake_options(&q.options).ok());
            // A cake with nat on changed in place needs nat turned off; NAT
            // is sent only then or when wanted (see cake_options_attr).
            let options = tc::cake_options_attr(&req.cake, current.is_some_and(|o| o.nat));
            match netlink::qdisc_replace_root(index, "cake", Some(options)) {
                Ok(()) => {
                    let handle = netlink::qdisc_root(index)?.filter(|q| q.kind == "cake").map(|q| q.handle).unwrap_or_default();
                    let Err(err) = set_lan_sender_classifier(index, handle, req.veer_nat) else { return Ok(()) };
                    // Back to what was there: one change or none.
                    let undone = match &current {
                        Some(before) => netlink::qdisc_replace_root(index, "cake", Some(tc::cake_options_attr(before, req.cake.nat))),
                        None => netlink::qdisc_delete_root(index, handle),
                    };
                    let err = err.context("cake veer_nat");
                    Err(match undone {
                        Ok(()) => err,
                        Err(undo) => err.context(format!("the qdisc could not be put back ({undo:#})")),
                    })
                }
                Err(err) if netlink::errno_is(&err, errno(rustix::io::Errno::NOENT)) => {
                    Err(anyhow!("the kernel has no cake qdisc (module sch_cake is not available)"))
                }
                Err(err) if req.cake.nat && netlink::errno_is(&err, errno(rustix::io::Errno::OPNOTSUPP)) => {
                    Err(err.context("cake nat needs connection tracking in the kernel"))
                }
                Err(err) => Err(err),
            }
        }

        fn qdisc_delete(&self, interface: &str, handle: u32) -> Result<bool> {
            let link = plugin_control_net_link_by_name(go_trim_space(interface))?;
            match netlink::qdisc_delete_root(link.attrs.index, handle) {
                Ok(()) => Ok(true),
                // ENOENT: the default root; EINVAL: another handle.
                Err(err) if netlink::errno_is(&err, errno(rustix::io::Errno::NOENT)) || netlink::errno_is(&err, errno(rustix::io::Errno::INVAL)) => Ok(false),
                Err(err) => Err(err),
            }
        }
    }
}
