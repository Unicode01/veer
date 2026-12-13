//! Packet Observer: the example plugin. Its eBPF object, pipeline hook,
//! resource, action and page are declared in plugin.json; the control side
//! validates and records the last apply request.

use veer_plugin::js::{self, get as g};
use veer_plugin::{bail, export_plugin, json, Host, Message, Outcome, Plugin, Result, Value};

const MAX_PAYLOAD_BYTES: usize = 4096;

pub struct PacketObserver;

impl Plugin for PacketObserver {
    fn create(_host: &Host, _config: &Value) -> Result<Self> {
        Ok(PacketObserver)
    }

    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
        match msg.handler.as_str() {
            "onReconcile" => {
                host.call("log.info", json!(["packet_observer native control loaded"]))?;
                Ok(Outcome::Done)
            }
            "onDeactivate" => Ok(Outcome::Done),
            "onAction" => {
                let action = js::text(g(g(&msg.ctx, "action"), "id"));
                if action != "apply" {
                    bail!("unsupported action {action}");
                }
                if msg.request_read_only() {
                    bail!("read-only mode: apply is disabled");
                }
                let raw_payload = g(&msg.ctx, "payload");
                if !raw_payload.is_null() && !raw_payload.is_object() {
                    bail!("apply payload must be a JSON object");
                }
                let payload = if raw_payload.is_object() { raw_payload.clone() } else { json!({}) };
                if payload.to_string().len() > MAX_PAYLOAD_BYTES {
                    bail!("apply payload exceeds {MAX_PAYLOAD_BYTES} bytes");
                }
                let record = json!({
                    "action": action,
                    "payload": payload,
                    "updated_at": js::iso_now(),
                });
                host.kv_set("last_apply", &record)?;
                Ok(Outcome::Done)
            }
            _ => Ok(Outcome::Unhandled),
        }
    }
}

export_plugin!(PacketObserver, "packet_observer");

#[cfg(test)]
mod tests {
    use super::*;
    use veer_plugin::testing::{FakeHost, Harness};

    #[test]
    fn apply_records_the_request() {
        let mut h = Harness::<PacketObserver>::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), FakeHost::new());
        h.reconcile().unwrap();
        h.action("apply", json!({"source": "test"})).unwrap();
        let record = h.fake.kv("last_apply").expect("last_apply");
        assert_eq!(record["data"]["action"], "apply");
        assert_eq!(record["data"]["payload"]["source"], "test");
        assert!(record["data"]["updated_at"].as_str().unwrap().ends_with('Z'));
    }

    #[test]
    fn read_only_mode_blocks_apply() {
        let mut h = Harness::<PacketObserver>::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), FakeHost::new());
        let ctx = json!({"kind": "action", "action": {"id": "apply"}, "payload": {"source": "ui"}, "request": {"source": "api", "read_only": true}});
        let err = h.run(veer_plugin::MsgKind::Action, "onAction", ctx).unwrap_err();
        assert!(err.to_string().contains("read-only"), "{err}");
        assert!(h.fake.kv("last_apply").is_none());
    }

    #[test]
    fn unsupported_action_and_invalid_payloads_are_rejected() {
        let mut h = Harness::<PacketObserver>::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), FakeHost::new());
        let unknown_ctx = json!({"kind": "action", "action": {"id": "unknown"}, "payload": {}});
        assert!(h.run(veer_plugin::MsgKind::Action, "onAction", unknown_ctx).unwrap_err().to_string().contains("unsupported action"));
        assert!(h.action("apply", json!(["not-an-object"])).unwrap_err().to_string().contains("JSON object"));
        assert!(h.action("apply", json!({"blob": "x".repeat(5000)})).unwrap_err().to_string().contains("4096 bytes"));
        h.deactivate().unwrap();
    }
}
