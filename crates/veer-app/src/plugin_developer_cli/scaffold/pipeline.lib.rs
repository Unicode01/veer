//! __PLUGIN_NAME__: a Veer native plugin with an eBPF hook. It attaches the
//! hook to those interfaces of the `settings` record that are there, also
//! when one comes later, and reads the counters of the hook.

use veer_plugin::{bail, export_plugin, json, Host, Message, Outcome, Plugin, Result, Value};

/// The id of the hook in plugin.json.
const HOOK: &str = "count";
const BIND_TIMER: &str = "bind";
const RETRY_TIMER: &str = "retry";
const RETRY_MS: u64 = 60_000;

#[derive(Default)]
pub struct Control {
    problem: Option<String>,
}

impl Plugin for Control {
    fn create(_host: &Host, _config: &Value) -> Result<Self> {
        Ok(Control::default())
    }

    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        match msg.handler.as_str() {
            // These run again and again: `bind` writes only what is different.
            "onReconcile" | "onResourceApply" => {
                self.check(host, true);
                Ok(Outcome::Done)
            }
            "onTimer" => {
                self.check(host, msg.ctx["timer"]["name"] == json!(RETRY_TIMER));
                Ok(Outcome::Done)
            }
            // Links change in bursts: one timer for all of it.
            "onLink" => {
                host.timer_set_timeout(BIND_TIMER, 500, &json!({}))?;
                Ok(Outcome::Done)
            }
            "onAction" => match msg.ctx["action"]["id"].as_str().unwrap_or_default() {
                "counters" => Ok(Outcome::Value(self.counters(host)?)),
                other => bail!("unsupported action {other}"),
            },
            _ => Ok(Outcome::Unhandled),
        }
    }
}

impl Control {
    /// Trouble goes to the page and the log, and the timer tries again. As an
    /// error of the handler it would keep every plugin of this host from
    /// being installed or updated.
    fn check(&mut self, host: &Host, retry: bool) {
        let problem = bind(host, retry).err().map(|error| error.to_string());
        if problem.is_some() && !host.timer_pending(RETRY_TIMER).unwrap_or(true) {
            let _ = host.timer_set_timeout(RETRY_TIMER, RETRY_MS, &json!({}));
        }
        if problem != self.problem {
            if let Some(text) = &problem {
                host.warn(text);
            }
            self.problem = problem;
        }
    }

    /// Keys and values of a map are its raw bytes in hex, and a per-CPU map
    /// answers with one value for each CPU. The map is there only while the
    /// hook is attached.
    fn counters(&self, host: &Host) -> Result<Value> {
        let status = host.call("plugin.attachments", json!([]))?;
        let mut out = json!({"attached": status["attached"], "problem": self.problem});
        if status["attached"] != json!(true) {
            return Ok(out);
        }
        for (index, name) in ["ipv4", "ipv6", "other"].iter().enumerate() {
            let key = format!("{:08x}", (index as u32).to_be());
            let cpus: Vec<String> = host.call_as("ebpf.mapGetPerCPU", json!(["main", "packets", key]))?;
            let total: u64 = cpus.iter().filter_map(|value| u64::from_str_radix(value, 16).ok()).map(u64::from_be).sum();
            out[*name] = json!(total);
        }
        Ok(out)
    }
}

/// Attaches the hook to the chosen interfaces that are there, or nowhere.
/// `retry`: also when that failed before. An event of a link does not, for
/// the attempt itself can cause the next one.
fn bind(host: &Host, retry: bool) -> Result<()> {
    let settings = host.resources_data("settings", "default")?;
    let links = host.call("net.link.list", json!([]))?;
    let there = |name: &&Value| links.as_array().is_some_and(|links| links.iter().any(|link| link["name"] == **name));
    let interfaces: Vec<&Value> = settings["interfaces"].as_array().into_iter().flatten().filter(there).collect();
    let enabled = !interfaces.is_empty();
    let data = json!({"hook_id": HOOK, "interfaces": interfaces});
    let stored = match host.resources_get("hook_bindings", HOOK)? {
        Some(record) => record["enabled"] == json!(enabled) && record["data"] == data,
        None => !enabled,
    };
    // A binding that could not be attached is stored as well.
    let status = host.call("plugin.attachments", json!([]))?;
    let failure = status["error"].as_str().unwrap_or_default();
    let failed = enabled && !failure.is_empty();
    if stored && failed && !retry {
        bail!("{failure}");
    }
    if !stored || failed {
        // The last argument is `apply`: the hook is attached when this returns.
        host.call("resources.set", json!(["hook_bindings", HOOK, data, enabled, true]))?;
    }
    Ok(())
}

export_plugin!(Control, "__PLUGIN_ID__");

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use veer_plugin::testing::{FakeHost, Harness};

    #[test]
    fn the_hook_follows_the_settings_and_the_interfaces() {
        let fake = FakeHost::new();
        let links = Arc::new(Mutex::new(vec!["eth1"]));
        let there = links.clone();
        fake.adapter("net.link.list", move |_| Ok(there.lock().unwrap().iter().map(|name| json!({"name": name})).collect()));
        let attachments = Arc::new(Mutex::new(json!({"attached": false})));
        let status = attachments.clone();
        fake.adapter("plugin.attachments", move |_| Ok(status.lock().unwrap().clone()));
        // Two CPUs with 1 and 256 packets, as the kernel stores them on x86 and ARM.
        fake.adapter("ebpf.mapGetPerCPU", |_| Ok(json!(["0100000000000000", "0001000000000000"])));
        let mut plugin = Harness::<Control>::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), fake.clone());
        plugin.reconcile().unwrap();
        assert!(fake.record("hook_bindings", HOOK).is_none());
        assert_eq!(plugin.query("counters", json!({})), json!({"attached": false, "problem": null}));

        fake.put_record("settings", "default", json!({"interfaces": ["eth1", "ppp0"]}), true);
        plugin.apply_resource("settings").unwrap();
        assert_eq!(fake.data("hook_bindings", HOOK), json!({"hook_id": "count", "interfaces": ["eth1"]}));
        *attachments.lock().unwrap() = json!({"attached": true});
        assert_eq!(plugin.query("counters", json!({})), json!({"attached": true, "problem": null, "ipv4": 257, "ipv6": 257, "other": 257}));
        assert_eq!(fake.calls_to("ebpf.mapGetPerCPU")[1], json!(["main", "packets", "01000000"]));

        // Nothing is written when nothing is different.
        fake.clear_calls();
        plugin.reconcile().unwrap();
        assert!(fake.calls_to("resources.set").is_empty());

        // An interface that comes later is taken in.
        links.lock().unwrap().push("ppp0");
        plugin.emit("net.link", json!({"operation": "update", "name": "ppp0"})).unwrap();
        plugin.fire_timer(BIND_TIMER).unwrap();
        assert_eq!(fake.data("hook_bindings", HOOK)["interfaces"], json!(["eth1", "ppp0"]));

        // A hook that could not be attached is tried again, but not by an event.
        *attachments.lock().unwrap() = json!({"attached": false, "error": "device busy"});
        fake.clear_calls();
        plugin.emit("net.link", json!({"operation": "update", "name": "ppp0"})).unwrap();
        plugin.fire_timer(BIND_TIMER).unwrap();
        assert!(fake.calls_to("resources.set").is_empty());
        assert_eq!(plugin.query("counters", json!({})), json!({"attached": false, "problem": "device busy"}));
        plugin.fire_timer(RETRY_TIMER).unwrap();
        assert_eq!(fake.calls_to("resources.set").len(), 1);

        // None is left over.
        fake.put_record("settings", "default", json!({"interfaces": []}), true);
        plugin.apply_resource("settings").unwrap();
        assert_eq!(fake.record("hook_bindings", HOOK).unwrap()["enabled"], json!(false));
    }
}
