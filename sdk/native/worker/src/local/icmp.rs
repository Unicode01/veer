//! net.icmp.ping in the worker: the host's checks and the same probes
//! (crates/veer-icmp), in the host namespace. A named namespace goes to the
//! host (crates/veer-app/src/plugin_control_icmp.rs).

use std::net::IpAddr;

use veer_icmp::{Outcome as Probes, Params, Request};
use veer_plugin::{Map, Value};

use super::fields::{self, field};
use super::{Failure, Local, Outcome};

const API: &str = "net.icmp.ping";

fn host_namespace(object: &Value) -> Option<()> {
    let namespace = ["namespace", "netns"].iter().map(|name| fields::optional_string(object, name)).find(|text| !text.is_empty()).unwrap_or_default();
    let namespace = namespace.to_ascii_lowercase();
    (namespace.is_empty() || namespace == "host").then_some(())
}

/// optionalUDPInterfaceObjectField with no fallback.
fn interface_field(object: &Value) -> Result<String, Failure> {
    let value = fields::optional_string(object, "interface");
    if value.is_empty() {
        return Err(Failure::error("interface is required"));
    }
    if value.contains('\0') || value.contains(['/', '\\', ' ', '\t', '\r', '\n']) || value.len() > 15 {
        return Err(Failure::error("interface contains invalid characters or exceeds 15 bytes"));
    }
    Ok(value)
}

fn ip_field(object: &Value, names: &[&str]) -> Result<Option<IpAddr>, Failure> {
    for name in names {
        let raw = fields::optional_string(object, name);
        if raw.is_empty() {
            continue;
        }
        return raw.parse::<IpAddr>().map(Some).map_err(|_| Failure::error(format!("{name} must be a valid IP address")));
    }
    Ok(None)
}

fn integer_field(object: &Value, name: &str) -> Option<i64> {
    field(object, name).map(fields::integer)
}

fn request(object: &Value) -> Result<Request, Failure> {
    let interface = interface_field(object)?;
    let Some(remote) = ip_field(object, &["remote_ip", "dst_ip", "target_ip"])? else {
        return Err(Failure::error("remote_ip is required"));
    };
    let params = Params {
        remote: Some(remote),
        interface,
        local: ip_field(object, &["local_ip", "bind_ip", "source_ip"])?,
        count: integer_field(object, "count"),
        interval_ms: integer_field(object, "interval_ms"),
        timeout_ms: integer_field(object, "timeout_ms"),
        size: integer_field(object, "size"),
        ttl: integer_field(object, "ttl"),
    };
    Request::new(&params).map_err(Failure::error)
}

/// plugin_control_icmp_result_object.
pub fn result_json(req: &Request, outcome: &Probes) -> Value {
    let mut out = Map::new();
    out.insert("namespace".into(), Value::from("host"));
    out.insert("interface".into(), Value::from(req.interface.clone()));
    out.insert("family".into(), Value::from(if req.is_v6() { "ipv6" } else { "ipv4" }));
    out.insert("remote_ip".into(), Value::from(req.remote.to_string()));
    out.insert("local_ip".into(), Value::from(outcome.local.map(|ip| ip.to_string()).unwrap_or_default()));
    out.insert("socket".into(), Value::from(outcome.socket.as_str()));
    out.insert("count".into(), Value::from(req.count));
    let (sent, received) = (outcome.sent(), outcome.received());
    out.insert("sent".into(), Value::from(sent));
    out.insert("received".into(), Value::from(received));
    out.insert("lost".into(), Value::from(sent - received));
    if let Some((min, avg, max)) = outcome.rtt_us() {
        out.insert("rtt_min_us".into(), Value::from(min));
        out.insert("rtt_avg_us".into(), Value::from(avg));
        out.insert("rtt_max_us".into(), Value::from(max));
    }
    let probes = outcome
        .probes
        .iter()
        .map(|probe| {
            let mut item = Map::new();
            item.insert("seq".into(), Value::from(probe.seq));
            item.insert("received".into(), Value::from(probe.rtt.is_some()));
            if let Some(rtt) = probe.rtt {
                item.insert("rtt_us".into(), Value::from(rtt.as_micros() as u64));
                item.insert("bytes".into(), Value::from(probe.bytes));
            }
            if let Some(error) = &probe.error {
                item.insert("error".into(), Value::from(error.clone()));
            }
            Value::Object(item)
        })
        .collect();
    out.insert("probes".into(), Value::Array(probes));
    if let Some(error) = &outcome.error {
        out.insert("error".into(), Value::from(error.clone()));
    }
    Value::Object(out)
}

pub fn ping(local: &Local, kind: u32, args: &[Value]) -> Option<Outcome> {
    if let Err(failure) = local.policy().require(kind, "net.icmp") {
        return Some(Err(failure));
    }
    let object = match fields::required_object(args, 0, "request") {
        Ok(object) => object,
        Err(failure) => return Some(Err(failure)),
    };
    host_namespace(object)?;
    Some((|| {
        let req = request(object)?;
        local.policy().require_net_access("icmp", &req.interface, API)?;
        local.policy().endpoint("icmp", &req.interface, "", Some(req.remote), 0).map_err(|err| Failure::error(format!("{API}: {err}")))?;
        let total = req.total().as_millis() as i64;
        if local.bounded_timeout(total, API)? < total {
            return Err(Failure::error(format!("{API}: the probes take up to {total} ms, more than is left of the handler's deadline")));
        }
        let outcome = veer_icmp::ping(&req).map_err(|err| Failure::error(format!("{API}: {err}")))?;
        Ok(result_json(&req, &outcome))
    })())
}

#[cfg(test)]
mod tests {
    use super::*;
    use veer_plugin::json;

    fn local() -> Local {
        Local::new(&json!({"permissions": ["net.icmp"], "net_access": [{"interfaces": ["lo"], "operations": ["icmp"], "remote_cidrs": ["127.0.0.0/8", "::1/128"]}]}))
    }

    fn error(local: &Local, request: Value) -> String {
        ping(local, 0, &[request]).expect("served here").unwrap_err().message
    }

    #[test]
    fn requests_parse_like_the_host() {
        let req = request(&json!({"interface": "lo", "dst_ip": "127.0.0.1", "count": 3, "interval_ms": 200, "timeout_ms": 500, "size": 16, "ttl": 9})).unwrap();
        assert_eq!((req.count, req.size, req.ttl), (3, 16, Some(9)));
        assert_eq!(req.total().as_millis(), 900);
        assert_eq!(request(&json!({"remote_ip": "127.0.0.1"})).unwrap_err().message, "interface is required");
        assert_eq!(request(&json!({"interface": "lo"})).unwrap_err().message, "remote_ip is required");
        assert_eq!(request(&json!({"interface": "lo", "remote_ip": "x"})).unwrap_err().message, "remote_ip must be a valid IP address");
        assert_eq!(request(&json!({"interface": "lo", "remote_ip": "127.0.0.1", "count": 11})).unwrap_err().message, "net.icmp.ping count must be between 1 and 10");
        assert_eq!(request(&json!({"interface": "lo", "remote_ip": "127.0.0.1", "local_ip": "::1"})).unwrap_err().message, "net.icmp.ping local_ip and remote_ip must be of the same IP family");
    }

    #[test]
    fn permissions_and_endpoints_are_checked() {
        let none = Local::new(&json!({"permissions": []}));
        assert!(error(&none, json!({"interface": "lo", "remote_ip": "127.0.0.1"})).contains("net.icmp"));
        let local = local();
        assert_eq!(error(&local, json!({"interface": "eth0", "remote_ip": "127.0.0.1"})), "net.icmp.ping: net_access operation icmp on interface eth0 is not declared");
        assert_eq!(
            error(&local, json!({"interface": "lo", "remote_ip": "10.0.0.1"})),
            "net.icmp.ping: network endpoint access icmp on interface lo for 10.0.0.1 is outside remote_cidrs"
        );
        // A named namespace is the host's.
        assert!(ping(&local, 0, &[json!({"interface": "lo", "remote_ip": "127.0.0.1", "netns": "wan"})]).is_none());
    }

    #[test]
    fn the_probes_fit_the_deadline() {
        let local = local();
        local.set_deadline_ms(veer_plugin::js::now_ms() + 2000);
        let message = error(&local, json!({"interface": "lo", "remote_ip": "127.0.0.1", "count": 3, "interval_ms": 1000, "timeout_ms": 1000}));
        assert_eq!(message, "net.icmp.ping: the probes take up to 3000 ms, more than is left of the handler's deadline");
    }

    #[test]
    fn results_carry_every_probe() {
        let req = request(&json!({"interface": "lo", "remote_ip": "127.0.0.1", "count": 2})).unwrap();
        let outcome = Probes {
            socket: veer_icmp::SocketKind::Datagram,
            local: None,
            probes: vec![
                veer_icmp::Probe { seq: 1, rtt: Some(std::time::Duration::from_micros(80)), bytes: 64, error: None },
                veer_icmp::Probe { seq: 2, ..Default::default() },
            ],
            error: None,
        };
        let value = result_json(&req, &outcome);
        assert_eq!(
            value,
            json!({
                "namespace": "host", "interface": "lo", "family": "ipv4", "remote_ip": "127.0.0.1", "local_ip": "", "socket": "dgram",
                "count": 2, "sent": 2, "received": 1, "lost": 1, "rtt_min_us": 80, "rtt_avg_us": 80, "rtt_max_us": 80,
                "probes": [{"seq": 1, "received": true, "rtt_us": 80, "bytes": 64}, {"seq": 2, "received": false}],
            })
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;
    use veer_plugin::json;

    /// A real probe on lo through the worker's handler. Hosts that allow
    /// neither ICMP socket (an unprivileged user outside
    /// ping_group_range) only check the error.
    #[test]
    fn ping_loopback() {
        let local = Local::new(&json!({"permissions": ["net.icmp"], "net_access": [{"interfaces": ["lo"], "operations": ["icmp"]}]}));
        let outcome = ping(&local, 0, &[json!({"interface": "lo", "remote_ip": "127.0.0.1", "count": 2, "interval_ms": 10, "timeout_ms": 500})]).unwrap();
        match outcome {
            Ok(value) => {
                assert_eq!(value["received"], json!(2), "{value}");
                assert_eq!(value["family"], json!("ipv4"));
            }
            Err(failure) => assert!(failure.message.starts_with("net.icmp.ping: socket: "), "{}", failure.message),
        }
    }
}
