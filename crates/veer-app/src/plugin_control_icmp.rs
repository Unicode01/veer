//! `net.icmp.ping`: ICMP echo probes from an interface, IPv4 or IPv6, in
//! the host namespace or one the plugin may use.
//!
//! The probes themselves are crates/veer-icmp's: an unprivileged ICMP
//! datagram socket, else a raw one whose replies count only when the
//! source, type, code, identifier, sequence number and payload cookie all
//! match. A native plugin's worker serves the call itself in the host
//! namespace (sdk/native/worker/src/local/icmp.rs, the same crate and
//! checks); the host serves named namespaces and the other runtimes.
//!
//! The call needs the `net.icmp` permission and a `net_access` entry with
//! the `icmp` operation for the interface; that entry's `remote_cidrs`, when
//! it has any, bound the remote addresses.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Result;
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::GoValue;
use veer_icmp::{Outcome, Params, Request};

use crate::plugin_control::normalize_plugin_control_namespace;
use crate::plugin_control_net::{net_namespace_object_field, require_net_access, require_net_endpoint_access, require_plugin_network_namespace};
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost};

#[cfg(test)]
mod tests;

const API: &str = "net.icmp.ping";

/// Runs the probes of one call.
pub trait PluginControlICMPTransport: Send + Sync {
    /// True only for the plain system transport, whose method the plugin
    /// worker may then serve itself.
    fn worker_can_replace(&self) -> bool {
        false
    }
    /// The probes of `req` in `namespace` ("host" or a named namespace).
    fn ping(&self, namespace: &str, req: &Request) -> Result<Outcome>;
}

/// The system transport.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPluginControlICMPTransport;

impl PluginControlICMPTransport for SystemPluginControlICMPTransport {
    /// Probes are socket calls the plugin worker makes itself.
    fn worker_can_replace(&self) -> bool {
        cfg!(target_os = "linux")
    }

    #[cfg(target_os = "linux")]
    fn ping(&self, namespace: &str, req: &Request) -> Result<Outcome> {
        if namespace == "host" {
            return veer_icmp::ping(req).map_err(anyhow::Error::msg);
        }
        let mut out = None;
        crate::plugin_control_netns_linux::linux_plugin_run_in_namespace(namespace, &mut || {
            out = Some(veer_icmp::ping(req).map_err(anyhow::Error::msg)?);
            Ok(())
        })?;
        Ok(out.expect("the namespace runner calls the operation once"))
    }

    #[cfg(not(target_os = "linux"))]
    fn ping(&self, _namespace: &str, _req: &Request) -> Result<Outcome> {
        Err(anyhow::anyhow!("net.icmp is supported only on linux"))
    }
}

pub fn new_plugin_control_icmp_transport() -> Arc<dyn PluginControlICMPTransport> {
    Arc::new(SystemPluginControlICMPTransport)
}

fn optional_integer(obj: &hv::Object, field: &str) -> Option<i64> {
    let raw = obj.get(field).unwrap_or(Value::Undefined);
    (!raw.is_undefined() && !raw.is_null()).then(|| raw.to_integer())
}

/// The result object, as the worker builds it too.
pub fn plugin_control_icmp_result_object(namespace: &str, req: &Request, outcome: &Outcome) -> GoValue {
    let mut map: BTreeMap<String, GoValue> = BTreeMap::new();
    let text = |value: &str| GoValue::String(value.to_string());
    map.insert("namespace".into(), text(namespace));
    map.insert("interface".into(), text(&req.interface));
    map.insert("family".into(), text(if req.is_v6() { "ipv6" } else { "ipv4" }));
    map.insert("remote_ip".into(), GoValue::String(req.remote.to_string()));
    map.insert("local_ip".into(), GoValue::String(outcome.local.map(|ip| ip.to_string()).unwrap_or_default()));
    map.insert("socket".into(), text(outcome.socket.as_str()));
    map.insert("count".into(), GoValue::Int(i64::from(req.count)));
    let (sent, received) = (outcome.sent(), outcome.received());
    map.insert("sent".into(), GoValue::Int(sent as i64));
    map.insert("received".into(), GoValue::Int(received as i64));
    map.insert("lost".into(), GoValue::Int((sent - received) as i64));
    if let Some((min, avg, max)) = outcome.rtt_us() {
        map.insert("rtt_min_us".into(), GoValue::Int(min as i64));
        map.insert("rtt_avg_us".into(), GoValue::Int(avg as i64));
        map.insert("rtt_max_us".into(), GoValue::Int(max as i64));
    }
    let probes = outcome
        .probes
        .iter()
        .map(|probe| {
            let mut item: BTreeMap<String, GoValue> = BTreeMap::new();
            item.insert("seq".into(), GoValue::Int(i64::from(probe.seq)));
            item.insert("received".into(), GoValue::Bool(probe.rtt.is_some()));
            if let Some(rtt) = probe.rtt {
                item.insert("rtt_us".into(), GoValue::Int(rtt.as_micros() as i64));
                item.insert("bytes".into(), GoValue::Int(probe.bytes as i64));
            }
            if let Some(error) = &probe.error {
                item.insert("error".into(), GoValue::String(error.clone()));
            }
            GoValue::Object(item)
        })
        .collect();
    map.insert("probes".into(), GoValue::Array(probes));
    if let Some(error) = &outcome.error {
        map.insert("error".into(), GoValue::String(error.clone()));
    }
    GoValue::Object(map)
}

impl PluginControlHost {
    /// `net.icmp.ping({interface, remote_ip, local_ip?, count?, interval_ms?,
    /// timeout_ms?, size?, ttl?, namespace?})`.
    pub fn net_icmp_ping(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("net.icmp")?;
        let Some(transport) = self.state.lock().icmp_transport.clone() else { throwf!("{API}: icmp transport is unavailable") };
        let obj = self.required_object_arg(call, 0, "request")?;
        let namespace = net_namespace_object_field(self, &obj, "net.icmp")?;
        let interface = self.required_udp_interface_object_field(&obj, "interface")?;
        let params = Params {
            remote: Some(self.required_ip_object_field(&obj, &["remote_ip", "dst_ip", "target_ip"])?),
            interface: interface.clone(),
            local: self.optional_ip_object_field(&obj, &["local_ip", "bind_ip", "source_ip"])?,
            count: optional_integer(&obj, "count"),
            interval_ms: optional_integer(&obj, "interval_ms"),
            timeout_ms: optional_integer(&obj, "timeout_ms"),
            size: optional_integer(&obj, "size"),
            ttl: optional_integer(&obj, "ttl"),
        };
        let req = match Request::new(&params) {
            Ok(req) => req,
            Err(err) => throwf!("{err}"),
        };
        let namespace = require_plugin_network_namespace(self, &namespace, API)?;
        require_net_access(self, "icmp", &interface, API)?;
        require_net_endpoint_access(self, "icmp", &interface, "", Some(req.remote), 0, API)?;
        let total = req.total();
        if self.bounded_transport_timeout(total, API)? < total {
            throwf!("{API}: the probes take up to {} ms, more than is left of the handler's deadline", total.as_millis());
        }
        let namespace = normalize_plugin_control_namespace(&namespace);
        match transport.ping(&namespace, &req) {
            Ok(outcome) => Ok(hv::to_value(plugin_control_icmp_result_object(&namespace, &req, &outcome))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }
}
