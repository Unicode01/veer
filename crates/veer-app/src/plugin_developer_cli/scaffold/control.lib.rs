//! __PLUGIN_NAME__: a Veer native plugin. `apply` brings the router in line
//! with the stored records. It runs at start, after every change of a record
//! and on a timer, so it must change nothing when nothing is different.

use veer_plugin::{bail, export_plugin, json, Host, Message, Outcome, Plugin, Result, Value};

const CHECK_TIMER: &str = "check";
const CHECK_MS: u64 = 60_000;

/// Lost at every restart; what must outlive one belongs in a resource or kv.
#[derive(Default)]
pub struct Control {
    applied: Vec<String>,
    problem: Option<String>,
}

impl Plugin for Control {
    fn create(_host: &Host, _config: &Value) -> Result<Self> {
        Ok(Control::default())
    }

    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        let ctx = &msg.ctx;
        match msg.handler.as_str() {
            // At start, and again whenever any plugin of this host changes.
            "onReconcile" => {
                if !host.timer_pending(CHECK_TIMER)? {
                    host.timer_set_interval(CHECK_TIMER, CHECK_MS, &json!({}))?;
                }
                self.check(host);
                Ok(Outcome::Done)
            }
            // After every write to `items`, and once a minute.
            "onResourceApply" | "onTimer" => {
                self.check(host);
                Ok(Outcome::Done)
            }
            "onAction" => match ctx["action"]["id"].as_str().unwrap_or_default() {
                "status" => Ok(Outcome::Value(json!({"applied": self.applied, "problem": self.problem}))),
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
    fn check(&mut self, host: &Host) {
        let problem = self.apply(host).err().map(|error| error.to_string());
        if problem != self.problem {
            if let Some(text) = &problem {
                host.warn(text);
            }
            self.problem = problem;
        }
    }

    fn apply(&mut self, host: &Host) -> Result<()> {
        let mut names = Vec::new();
        for record in host.resources_list("items")? {
            if record["enabled"] == json!(true) {
                names.push(record["data"]["name"].as_str().unwrap_or_default().to_string());
            }
        }
        // Do the work here. When it fails: bail!("a text for the user").
        self.applied = names;
        Ok(())
    }
}

export_plugin!(Control, "__PLUGIN_ID__");

#[cfg(test)]
mod tests {
    use super::*;
    use veer_plugin::testing::{FakeHost, Harness};

    #[test]
    fn stored_items_are_applied() {
        let fake = FakeHost::new();
        fake.put_record("items", "a", json!({"name": "first"}), true);
        fake.put_record("items", "b", json!({"name": "off"}), false);
        let mut plugin = Harness::<Control>::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), fake.clone());
        plugin.reconcile().unwrap();
        assert_eq!(plugin.query("status", json!({})), json!({"applied": ["first"], "problem": null}));
        assert!(fake.timer(CHECK_TIMER).is_some());

        fake.put_record("items", "c", json!({"name": "second"}), true);
        plugin.apply_resource("items").unwrap();
        assert_eq!(plugin.query("status", json!({}))["applied"], json!(["first", "second"]));

        // No handler fails because of trouble, and what was applied stays.
        fake.adapter("resources.list", |_| Err("no answer".into()));
        plugin.reconcile().unwrap();
        plugin.fire_timer(CHECK_TIMER).unwrap();
        let status = plugin.query("status", json!({}));
        assert_eq!(status["applied"], json!(["first", "second"]));
        assert!(status["problem"].as_str().unwrap().contains("no answer"), "{status}");
    }
}
