//! Shorthands for the host API methods most plugins use. Everything else is
//! reached with [`Host::call`] and the method name.

use serde_json::{json, Value};

use crate::{Host, Result};

impl Host {
    /// `resources.get(resource, key)`: the record, or None.
    pub fn resources_get(&self, resource: &str, key: &str) -> Result<Option<Value>> {
        let value = self.call("resources.get", json!([resource, key]))?;
        Ok(if value.is_null() { None } else { Some(value) })
    }

    /// `resources.get(resource, key).data`, or an empty object.
    pub fn resources_data(&self, resource: &str, key: &str) -> Result<Value> {
        Ok(match self.resources_get(resource, key)? {
            Some(record) => match record.get("data") {
                Some(data) if !data.is_null() => data.clone(),
                _ => json!({}),
            },
            None => json!({}),
        })
    }

    /// `resources.list(resource) || []`.
    pub fn resources_list(&self, resource: &str) -> Result<Vec<Value>> {
        Ok(match self.call("resources.list", json!([resource]))? {
            Value::Array(items) => items,
            _ => Vec::new(),
        })
    }

    /// `resources.set(resource, key, data, enabled)`.
    pub fn resources_set(&self, resource: &str, key: &str, data: &Value, enabled: bool) -> Result<()> {
        self.call("resources.set", json!([resource, key, data, enabled]))?;
        Ok(())
    }

    /// `resources.delete(resource, key)`.
    pub fn resources_delete(&self, resource: &str, key: &str) -> Result<()> {
        self.call("resources.delete", json!([resource, key]))?;
        Ok(())
    }

    /// `kv.get(key)`: the record, or None.
    pub fn kv_get(&self, key: &str) -> Result<Option<Value>> {
        let value = self.call("kv.get", json!([key]))?;
        Ok(if value.is_null() { None } else { Some(value) })
    }

    pub fn kv_set(&self, key: &str, value: &Value) -> Result<()> {
        self.call("kv.set", json!([key, value]))?;
        Ok(())
    }

    pub fn kv_delete(&self, key: &str) -> Result<()> {
        self.call("kv.delete", json!([key]))?;
        Ok(())
    }

    /// `timer.setTimeout(name, delayMs, payload)`.
    pub fn timer_set_timeout(&self, name: &str, delay_ms: u64, payload: &Value) -> Result<()> {
        self.call("timer.setTimeout", json!([name, delay_ms, payload]))?;
        Ok(())
    }

    /// `timer.setInterval(name, delayMs, payload)`.
    pub fn timer_set_interval(&self, name: &str, delay_ms: u64, payload: &Value) -> Result<()> {
        self.call("timer.setInterval", json!([name, delay_ms, payload]))?;
        Ok(())
    }

    pub fn timer_clear(&self, name: &str) -> Result<()> {
        self.call("timer.clear", json!([name]))?;
        Ok(())
    }

    /// `timer.list()`: `{name, kind, delay_ms, next_fire}` of every timer
    /// that is set, by name. `kind` is "interval" or "timeout", `next_fire` a
    /// UTC time as text. What the running handler sets or clears shows only
    /// after it has returned.
    pub fn timer_list(&self) -> Result<Vec<Value>> {
        Ok(match self.call("timer.list", json!([]))? {
            Value::Array(items) => items,
            _ => Vec::new(),
        })
    }

    /// True when a timer with this name is set.
    pub fn timer_pending(&self, name: &str) -> Result<bool> {
        Ok(self.timer_list()?.iter().any(|timer| timer.get("name").and_then(Value::as_str) == Some(name)))
    }

    /// `timer.local.setInterval(name, delayMs, payload)`: a worker timer,
    /// run as `onLocalTimer` in the plugin worker without the host
    /// (`control.worker_timers.v1`). It takes effect at once, is not
    /// journaled and ends with the instance: set it again in onReconcile.
    pub fn timer_local_set_interval(&self, name: &str, delay_ms: u64, payload: &Value) -> Result<()> {
        self.call("timer.local.setInterval", json!([name, delay_ms, payload]))?;
        Ok(())
    }

    /// `timer.local.setTimeout(name, delayMs, payload)`.
    pub fn timer_local_set_timeout(&self, name: &str, delay_ms: u64, payload: &Value) -> Result<()> {
        self.call("timer.local.setTimeout", json!([name, delay_ms, payload]))?;
        Ok(())
    }

    pub fn timer_local_clear(&self, name: &str) -> Result<()> {
        self.call("timer.local.clear", json!([name]))?;
        Ok(())
    }

    /// `timer.local.list() || []`.
    pub fn timer_local_list(&self) -> Result<Vec<Value>> {
        Ok(match self.call("timer.local.list", json!([]))? {
            Value::Array(items) => items,
            _ => Vec::new(),
        })
    }

    /// `ebpf.mapOpen(object, map)`: hands the plugin worker a descriptor of
    /// the map, so `ebpf.mapGet` and `ebpf.mapGetPerCPU` in onLocalTimer
    /// read it there. Returns the map's shape. Open it again after the
    /// object may have been replaced (from onReconcile, for instance).
    pub fn ebpf_map_open(&self, object: &str, map: &str) -> Result<Value> {
        self.call("ebpf.mapOpen", json!([object, map]))
    }
}
