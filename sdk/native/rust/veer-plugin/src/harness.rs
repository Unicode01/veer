//! FakeHost and Harness: the Rust counterpart of the old JavaScript test
//! host. Enabled with the `testing` feature.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::host::{Host, HostBackend, LogLevel};
use crate::{js, Message, MsgKind, Outcome, Plugin};

/// An adapter answers one host method in a test: it gets the call's
/// arguments and returns the result or an error message.
pub type Adapter = Box<dyn FnMut(&[Value]) -> Result<Value, String> + Send>;

#[derive(Default)]
struct FakeState {
    resources: BTreeMap<String, BTreeMap<String, Value>>,
    kv: BTreeMap<String, Value>,
    timers: BTreeMap<String, Value>,
    calls: Vec<(String, Value)>,
    logs: Vec<(LogLevel, String)>,
    posts: Vec<Value>,
    pending_applies: Vec<String>,
    dataplane_reconciles: u64,
    clock_ms: u64,
    /// Worker timers (`timer.local.*`).
    local_timers: BTreeMap<String, Value>,
    /// Maps opened with `ebpf.mapOpen`, as "object/map".
    open_maps: Vec<String>,
    /// onLocalTimer runs: only the worker's methods answer.
    local_handler: bool,
    interrupt: Interrupt,
    /// The method of the first call that failed for it.
    interrupted: String,
}

/// Where calls are to fail, counted down from the call they were set at.
#[derive(Clone, Copy, Default, PartialEq)]
enum Interrupt {
    #[default]
    None,
    /// After so many more calls every call fails.
    Cut(usize),
    /// After so many more calls one call fails.
    FailOnce(usize),
    /// It has happened, and calls still fail.
    WasCut,
    /// It has happened, and calls work again.
    Failed,
}

/// The methods a plugin worker serves itself in onLocalTimer
/// (PLUGIN_NATIVE_WORKER_METHODS).
const WORKER_LOCAL_METHODS: &[&str] = &[
    "crypto.md5",
    "crypto.randomBytes",
    "ebpf.mapGet",
    "ebpf.mapGetPerCPU",
    "net.icmp.ping",
    "net.l2.exchange",
    "net.l2.exchangeMany",
    "net.l2.recv",
    "net.l2.recvMany",
    "net.l2.send",
    "net.link.get",
    "net.link.getOffloads",
    "net.link.list",
    "net.udp.exchange",
    "net.udp.recv",
    "net.udp.send",
    "timer.local.clear",
    "timer.local.list",
    "timer.local.setInterval",
    "timer.local.setTimeout",
];

/// An in-memory host: resources, kv and timers behave like the real host's,
/// every call is recorded, and adapters model the rest (the kernel, other
/// plugins, processes).
pub struct FakeHost {
    state: Mutex<FakeState>,
    adapters: Mutex<HashMap<String, Adapter>>,
    runtime_updates: Mutex<HashMap<String, String>>,
    /// `max_record_bytes` of the resources that have one.
    record_limits: Mutex<HashMap<String, usize>>,
    features: Mutex<Vec<String>>,
    /// `plugin.host()`'s `read_only` and `read_only_paused_until`.
    read_only: Mutex<(bool, i64)>,
}

impl FakeHost {
    pub fn new() -> Arc<Self> {
        Arc::new(FakeHost {
            state: Mutex::new(FakeState { clock_ms: 1_700_000_000_000, ..FakeState::default() }),
            adapters: Mutex::new(HashMap::new()),
            runtime_updates: Mutex::new(HashMap::new()),
            record_limits: Mutex::new(HashMap::new()),
            features: Mutex::new(Vec::new()),
            read_only: Mutex::new((false, 0)),
        })
    }

    pub fn host(self: &Arc<Self>) -> Host {
        Host::new(self.clone())
    }

    /// Answers `method` with `adapter(arguments)` instead of the built-in model.
    pub fn adapter(&self, method: &str, adapter: impl FnMut(&[Value]) -> Result<Value, String> + Send + 'static) {
        self.adapters.lock().unwrap().insert(method.to_string(), Box::new(adapter));
    }

    pub fn set_available_features(&self, features: &[&str]) {
        *self.features.lock().unwrap() = features.iter().map(|feature| feature.to_string()).collect();
    }

    /// Read-only mode as `plugin.host()` reports it (`paused_until`: Unix
    /// seconds a `veer readonly off --for` pause ends, or 0). Deliver the
    /// `readonly.changed` event with [`Harness::run`].
    pub fn set_read_only(&self, read_only: bool, paused_until: i64) {
        *self.read_only.lock().unwrap() = (read_only, paused_until);
    }

    pub fn calls(&self) -> Vec<(String, Value)> {
        self.state.lock().unwrap().calls.clone()
    }

    /// The names of the methods called, in order.
    pub fn call_names(&self) -> Vec<String> {
        self.state.lock().unwrap().calls.iter().map(|(name, _)| name.clone()).collect()
    }

    pub fn calls_to(&self, method: &str) -> Vec<Value> {
        self.state.lock().unwrap().calls.iter().filter(|(name, _)| name == method).map(|(_, args)| args.clone()).collect()
    }

    /// Lets `calls` more host calls through and fails every one after them,
    /// until [`Harness::restart`]: what a handler leaves behind that the host
    /// stopped there, or whose worker died.
    pub fn cut_after(&self, calls: usize) {
        self.state.lock().unwrap().interrupt = Interrupt::Cut(calls);
    }

    /// Lets `calls` more host calls through and fails the one after them.
    pub fn fail_after(&self, calls: usize) {
        self.state.lock().unwrap().interrupt = Interrupt::FailOnce(calls);
    }

    /// Ends what cut_after or fail_after began, and whether it got there:
    /// a handler that made fewer calls ran to its end.
    pub fn take_interrupt(&self) -> bool {
        matches!(std::mem::take(&mut self.state.lock().unwrap().interrupt), Interrupt::WasCut | Interrupt::Failed)
    }

    /// Whether the call that is being made fails.
    fn interrupted(&self, method: &str) -> bool {
        let mut state = self.state.lock().unwrap();
        if matches!(state.interrupt, Interrupt::Cut(0) | Interrupt::FailOnce(0)) {
            state.interrupted = method.to_string();
        }
        let (next, fails) = match state.interrupt {
            Interrupt::Cut(0) | Interrupt::WasCut => (Interrupt::WasCut, true),
            Interrupt::Cut(calls) => (Interrupt::Cut(calls - 1), false),
            Interrupt::FailOnce(0) => (Interrupt::Failed, true),
            Interrupt::FailOnce(calls) => (Interrupt::FailOnce(calls - 1), false),
            other => (other, false),
        };
        state.interrupt = next;
        fails
    }

    pub fn clear_calls(&self) {
        self.state.lock().unwrap().calls.clear();
    }

    pub fn logs(&self) -> Vec<(LogLevel, String)> {
        self.state.lock().unwrap().logs.clone()
    }

    pub fn posts(&self) -> Vec<Value> {
        self.state.lock().unwrap().posts.clone()
    }

    /// A stored record, or None.
    pub fn record(&self, resource: &str, key: &str) -> Option<Value> {
        self.state.lock().unwrap().resources.get(resource).and_then(|records| records.get(key)).cloned()
    }

    /// A stored record's data, or null.
    pub fn data(&self, resource: &str, key: &str) -> Value {
        self.record(resource, key).and_then(|record| record.get("data").cloned()).unwrap_or(Value::Null)
    }

    pub fn records(&self, resource: &str) -> Vec<Value> {
        self.state.lock().unwrap().resources.get(resource).map(|records| records.values().cloned().collect()).unwrap_or_default()
    }

    /// Stores a record as the host would, bumping its revision.
    pub fn put_record(&self, resource: &str, key: &str, data: Value, enabled: bool) {
        let mut state = self.state.lock().unwrap();
        Self::store(&mut state, resource, key, data, enabled);
    }

    /// Edits a stored record's data in place and bumps its revision.
    pub fn edit_record(&self, resource: &str, key: &str, edit: impl FnOnce(&mut Value)) {
        let mut state = self.state.lock().unwrap();
        state.clock_ms += 1;
        let clock = state.clock_ms;
        if let Some(record) = state.resources.get_mut(resource).and_then(|records| records.get_mut(key)) {
            if let Some(data) = record.get_mut("data") {
                edit(data);
            }
            let revision = record.get("revision").and_then(Value::as_u64).unwrap_or(0) + 1;
            record["revision"] = json!(revision);
            record["updated_at"] = json!(format!("t{clock}"));
        }
    }

    pub fn delete_record(&self, resource: &str, key: &str) {
        if let Some(records) = self.state.lock().unwrap().resources.get_mut(resource) {
            records.remove(key);
        }
    }

    pub fn kv(&self, key: &str) -> Option<Value> {
        self.state.lock().unwrap().kv.get(key).cloned()
    }

    pub fn timers(&self) -> BTreeMap<String, Value> {
        self.state.lock().unwrap().timers.clone()
    }

    /// The worker timers (`timer.local.*`) the plugin has set.
    pub fn local_timers(&self) -> BTreeMap<String, Value> {
        self.state.lock().unwrap().local_timers.clone()
    }

    pub fn local_timer(&self, name: &str) -> Option<Value> {
        self.state.lock().unwrap().local_timers.get(name).cloned()
    }

    /// The maps opened with `ebpf.mapOpen`, as "object/map".
    pub fn open_maps(&self) -> Vec<String> {
        self.state.lock().unwrap().open_maps.clone()
    }

    /// Drops the worker's timers and map handles, like a new instance.
    pub fn reset_worker(&self) {
        let mut state = self.state.lock().unwrap();
        state.local_timers.clear();
        state.open_maps.clear();
    }

    pub fn timer(&self, name: &str) -> Option<Value> {
        self.state.lock().unwrap().timers.get(name).cloned()
    }

    pub fn remove_timer(&self, name: &str) {
        self.state.lock().unwrap().timers.remove(name);
    }

    /// Changes a set timer in place, e.g. to tell a re-armed one apart.
    pub fn edit_timer(&self, name: &str, edit: impl FnOnce(&mut Value)) {
        if let Some(timer) = self.state.lock().unwrap().timers.get_mut(name) {
            edit(timer);
        }
    }

    /// Drops every timer, like a new host process.
    pub fn clear_timers(&self) {
        self.state.lock().unwrap().timers.clear();
    }

    pub fn advance_ms(&self, ms: u64) {
        self.state.lock().unwrap().clock_ms += ms;
    }

    /// How many writes to plugin_reconcile resources made the host
    /// reconcile the plugin's dataplane.
    pub fn dataplane_reconciles(&self) -> u64 {
        self.state.lock().unwrap().dataplane_reconciles
    }

    /// The host takes no record over the limit of its resource.
    fn check_record_size(&self, resource: &str, data: &Value) -> Result<(), String> {
        match self.record_limits.lock().unwrap().get(resource) {
            Some(limit) if data.to_string().len() > *limit => Err("data exceeds resource max_record_bytes".to_string()),
            _ => Ok(()),
        }
    }

    fn store(state: &mut FakeState, resource: &str, key: &str, data: Value, enabled: bool) {
        state.clock_ms += 1;
        let clock = state.clock_ms;
        let records = state.resources.entry(resource.to_string()).or_default();
        let revision = records.get(key).and_then(|record| record.get("revision")).and_then(Value::as_u64).unwrap_or(0) + 1;
        records.insert(
            key.to_string(),
            json!({"key": key, "data": data, "enabled": enabled, "revision": revision, "updated_at": format!("t{clock}")}),
        );
    }

    /// Runs the built-in model of `method`, for an adapter that only
    /// intercepts some calls (for example to fail one resource's writes).
    pub fn call_builtin(&self, method: &str, args: &[Value]) -> Result<Value, String> {
        self.builtin(method, args)
    }

    fn take_pending_applies(&self) -> Vec<String> {
        std::mem::take(&mut self.state.lock().unwrap().pending_applies)
    }

    fn builtin(&self, method: &str, args: &[Value]) -> Result<Value, String> {
        let arg = |index: usize| args.get(index).cloned().unwrap_or(Value::Null);
        let key_of = |index: usize| js::token(&arg(index));
        let mut state = self.state.lock().unwrap();
        match method {
            "resources.get" => Ok(state
                .resources
                .get(&js::text(&arg(0)))
                .and_then(|records| records.get(&key_of(1)))
                .cloned()
                .unwrap_or(Value::Null)),
            "resources.list" => Ok(Value::Array(
                state.resources.get(&js::text(&arg(0))).map(|records| records.values().cloned().collect()).unwrap_or_default(),
            )),
            "resources.set" => {
                let resource = js::text(&arg(0));
                let enabled = !js::is_false(&arg(3));
                self.check_record_size(&resource, &arg(2))?;
                Self::store(&mut state, &resource, &key_of(1), arg(2), enabled);
                if js::is_true(&arg(4)) {
                    state.pending_applies.push(resource);
                }
                Ok(Value::Null)
            }
            "resources.delete" => {
                let resource = js::text(&arg(0));
                if let Some(records) = state.resources.get_mut(&resource) {
                    records.remove(&key_of(1));
                }
                if js::is_true(&arg(2)) {
                    state.pending_applies.push(resource);
                }
                Ok(Value::Null)
            }
            "resources.transaction" => {
                let operations = js::array(&arg(0));
                if operations.is_empty() {
                    return Err("resources.transaction requires operations".to_string());
                }
                let backup = state.resources.clone();
                let mut touched: Vec<String> = Vec::new();
                for operation in &operations {
                    let resource = js::text(js::get(operation, "resource"));
                    let key = js::token(js::get(operation, "key"));
                    match js::lower(js::get(operation, "op")).as_str() {
                        "set" => {
                            let enabled = !js::is_false(js::get(operation, "enabled"));
                            if let Err(err) = self.check_record_size(&resource, js::get(operation, "data")) {
                                state.resources = backup;
                                return Err(err);
                            }
                            Self::store(&mut state, &resource, &key, js::get(operation, "data").clone(), enabled)
                        }
                        "delete" => {
                            if let Some(records) = state.resources.get_mut(&resource) {
                                records.remove(&key);
                            }
                        }
                        other => {
                            state.resources = backup;
                            return Err(format!("unsupported resource transaction operation {other}"));
                        }
                    }
                    if !touched.contains(&resource) {
                        touched.push(resource);
                    }
                }
                let apply = js::is_true(js::get(&arg(1), "apply"));
                if apply {
                    state.pending_applies.extend(touched.iter().cloned());
                }
                Ok(json!({"status": "completed", "operations": operations.len(), "mutated_resources": touched.len(), "applied": apply}))
            }
            "kv.get" => Ok(state.kv.get(&key_of(0)).cloned().unwrap_or(Value::Null)),
            "kv.set" => {
                state.clock_ms += 1;
                let key = key_of(0);
                let record = json!({"key": key, "data": arg(1), "enabled": true, "revision": 1, "updated_at": format!("t{}", state.clock_ms)});
                state.kv.insert(key, record);
                Ok(Value::Null)
            }
            "kv.delete" => {
                state.kv.remove(&key_of(0));
                Ok(Value::Null)
            }
            "kv.list" => {
                // {limit, offset} pages through the records in key order.
                let page = arg(0);
                let offset = page.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = page.get("limit").and_then(Value::as_u64).map(|n| n as usize).unwrap_or(usize::MAX);
                Ok(Value::Array(state.kv.values().skip(offset).take(limit).cloned().collect()))
            }
            "timer.setTimeout" | "timer.setInterval" => {
                let name = key_of(0);
                let delay = js::number(&arg(1));
                if !(10.0..=86_400_000.0).contains(&delay) || delay != delay.trunc() {
                    return Err("timer delay is out of range".to_string());
                }
                let kind = if method == "timer.setInterval" { "interval" } else { "timeout" };
                let next_fire = state.clock_ms + delay as u64;
                let payload = if arg(2).is_null() { json!({}) } else { arg(2) };
                state.timers.insert(
                    name.clone(),
                    json!({"name": name, "kind": kind, "delay_ms": delay as u64, "payload": payload, "next_fire": next_fire}),
                );
                Ok(Value::Null)
            }
            "timer.clear" => {
                state.timers.remove(&key_of(0));
                Ok(Value::Null)
            }
            // As the host lists them: no payload, and the time as text.
            "timer.list" => {
                let listed = |timer: &Value| {
                    let next_fire = js::iso_time(timer["next_fire"].as_u64().unwrap_or_default());
                    json!({"name": timer["name"], "kind": timer["kind"], "delay_ms": timer["delay_ms"], "next_fire": next_fire})
                };
                Ok(Value::Array(state.timers.values().map(listed).collect()))
            }
            // The map's shape; adapters model real maps.
            "ebpf.mapOpen" => Ok(json!({"object": arg(0), "map": arg(1), "type": 1, "key_size": 4, "value_size": 8, "max_entries": 1, "per_cpu": false})),
            "log.info" | "log.warn" | "log.error" | "log.debug" => {
                let level = match method {
                    "log.warn" => LogLevel::Warn,
                    "log.error" => LogLevel::Error,
                    "log.debug" => LogLevel::Debug,
                    _ => LogLevel::Info,
                };
                state.logs.push((level, args.iter().map(js::string).collect::<Vec<_>>().join(" ")));
                Ok(Value::Null)
            }
            "plugin.host" => {
                drop(state);
                let features = self.features.lock().unwrap().clone();
                let (read_only, paused_until) = *self.read_only.lock().unwrap();
                Ok(json!({
                    "os": "linux",
                    "arch": "amd64",
                    "available_features": features,
                    "features": [],
                    "read_only": read_only,
                    "read_only_paused_until": paused_until
                }))
            }
            _ => Err(format!("{method}: not modeled by the fake host")),
        }
    }
}

impl FakeHost {
    /// The worker's side of a call: refuses host methods in onLocalTimer
    /// and map reads without a handle there, and keeps worker timers and
    /// map handles. Some(result) when the worker answered on its own.
    fn worker_call(&self, method: &str, list: &[Value]) -> Option<Result<Value, String>> {
        let arg = |index: usize| list.get(index).cloned().unwrap_or(Value::Null);
        let mut state = self.state.lock().unwrap();
        if state.local_handler && !WORKER_LOCAL_METHODS.contains(&method) {
            return Some(Err(format!("{method} is not available in onLocalTimer, which runs in the plugin worker without the host; post a wake (host.post) and continue in onWake")));
        }
        match method {
            "timer.local.setTimeout" | "timer.local.setInterval" => {
                let name = js::token(&arg(0));
                let delay = js::number(&arg(1));
                if !(10.0..=86_400_000.0).contains(&delay) {
                    return Some(Err("timer delay must be between 10 and 86400000 ms".to_string()));
                }
                let kind = if method == "timer.local.setInterval" { "interval" } else { "timeout" };
                let payload = if arg(2).is_null() { json!({}) } else { arg(2) };
                state.local_timers.insert(name.clone(), json!({"name": name, "kind": kind, "delay_ms": delay.trunc() as u64, "payload": payload}));
                Some(Ok(Value::Null))
            }
            "timer.local.clear" => {
                state.local_timers.remove(&js::token(&arg(0)));
                Some(Ok(Value::Null))
            }
            "timer.local.list" => Some(Ok(Value::Array(state.local_timers.values().cloned().collect()))),
            "ebpf.mapGet" | "ebpf.mapGetPerCPU" if state.local_handler => {
                let (object, map) = if list.len() == 3 { (js::text(&arg(0)), js::text(&arg(1))) } else { (String::new(), js::text(&arg(0))) };
                if !state.open_maps.contains(&format!("{object}/{map}")) {
                    return Some(Err(format!("{method}: map {map} is not open in this worker; call ebpf.mapOpen in a host handler first")));
                }
                None
            }
            _ => None,
        }
    }
}

impl HostBackend for FakeHost {
    fn call(&self, method: &str, arguments: &[u8]) -> Result<Vec<u8>, String> {
        let args: Value = serde_json::from_slice(arguments).map_err(|err| err.to_string())?;
        let list = match &args {
            Value::Array(items) => items.clone(),
            _ => Vec::new(),
        };
        if self.interrupted(method) {
            return Err(format!("{method}: interrupted by the test"));
        }
        self.state.lock().unwrap().calls.push((method.to_string(), args));
        if let Some(result) = self.worker_call(method, &list) {
            return serde_json::to_vec(&result?).map_err(|err| err.to_string());
        }
        // Take the adapter out while it runs, so it may call back into the
        // fake host (for example to read a resource).
        let adapter = self.adapters.lock().unwrap().remove(method);
        let result = match adapter {
            Some(mut adapter) => {
                let result = adapter(&list);
                self.adapters.lock().unwrap().entry(method.to_string()).or_insert(adapter);
                result?
            }
            None => self.builtin(method, &list)?,
        };
        // The worker keeps the handle a successful ebpf.mapOpen brought.
        if method == "ebpf.mapOpen" {
            let (object, map) = if list.len() >= 2 { (js::text(&list[0]), js::text(&list[1])) } else { (String::new(), js::text(list.first().unwrap_or(&Value::Null))) };
            let key = format!("{object}/{map}");
            let mut state = self.state.lock().unwrap();
            if !state.open_maps.contains(&key) {
                state.open_maps.push(key);
            }
        }
        serde_json::to_vec(&result).map_err(|err| err.to_string())
    }

    fn log(&self, level: LogLevel, message: &str) {
        self.state.lock().unwrap().logs.push((level, message.to_string()));
    }

    fn post(&self, payload: &[u8]) -> Result<(), String> {
        let value: Value = serde_json::from_slice(payload).map_err(|err| err.to_string())?;
        self.state.lock().unwrap().posts.push(value);
        Ok(())
    }

    fn monotonic_ns(&self) -> u64 {
        self.state.lock().unwrap().clock_ms * 1_000_000
    }
}

/// Runs a plugin against a [`FakeHost`] the way the real host does: it reads
/// the registration from plugin.json, builds handler contexts, delivers
/// events to matching subscriptions and applies the plugin's own
/// runtime_apply resources after the handler that changed them.
pub struct Harness<P: Plugin> {
    pub fake: Arc<FakeHost>,
    pub host: Host,
    pub plugin: P,
    manifest: Value,
    sequence: u64,
}

impl<P: Plugin> Harness<P> {
    /// Loads the plugin described by the plugin.json at `manifest_path`.
    pub fn load(manifest_path: &str, fake: Arc<FakeHost>) -> Self {
        let text = std::fs::read_to_string(manifest_path).unwrap_or_else(|err| panic!("read {manifest_path}: {err}"));
        let manifest: Value = serde_json::from_str(&text).unwrap_or_else(|err| panic!("parse {manifest_path}: {err}"));
        for resource in js::array(manifest.pointer("/control/register/resources").unwrap_or(&Value::Null)) {
            fake.runtime_updates
                .lock()
                .unwrap()
                .insert(js::text(js::get(&resource, "id")), js::text(js::get(&resource, "runtime_update")));
            if let Some(limit) = js::get(&resource, "max_record_bytes").as_u64() {
                fake.record_limits.lock().unwrap().insert(js::text(js::get(&resource, "id")), limit as usize);
            }
        }
        let host = fake.host();
        let config = json!({"plugin": {"id": manifest["id"], "name": manifest["name"], "version": manifest["version"]}, "root": "", "instance": 1});
        let plugin = P::create(&host, &config).unwrap_or_else(|err| panic!("create plugin: {err}"));
        Harness { fake, host, plugin, manifest, sequence: 0 }
    }

    fn context(&self, kind: &str, extra: Value) -> Value {
        let mut ctx = json!({
            "kind": kind,
            "plugin": {"id": self.manifest["id"], "name": self.manifest["name"], "version": self.manifest["version"]},
        });
        if let (Value::Object(target), Value::Object(fields)) = (&mut ctx, extra) {
            for (key, value) in fields {
                target.insert(key, value);
            }
        }
        ctx
    }

    /// Delivers one message, then the applies it left pending.
    pub fn run(&mut self, kind: MsgKind, handler: &str, ctx: Value) -> crate::Result<Outcome> {
        self.sequence += 1;
        let message = Message { kind, handler: handler.to_string(), sequence: self.sequence, ctx };
        let outcome = self.plugin.handle(&self.host, &message);
        for resource in self.fake.take_pending_applies() {
            self.apply_resource(&resource)?;
        }
        outcome
    }

    pub fn apply_resource(&mut self, resource: &str) -> crate::Result<()> {
        let update = self.fake.runtime_updates.lock().unwrap().get(resource).cloned().unwrap_or_default();
        match update.as_str() {
            // The host reconciles the dataplane (objects, hooks, rings) while
            // the write runs; the plugin gets no message for it.
            "plugin_reconcile" => {
                self.fake.state.lock().unwrap().dataplane_reconciles += 1;
            }
            "runtime_apply" => {
                let records = Value::Array(self.fake.records(resource));
                let ctx = self.context("resource_apply", json!({"resource": {"id": resource, "runtime_update": update}, "records": records}));
                self.run(MsgKind::ResourceApply, "onResourceApply", ctx)?;
            }
            _ => {}
        }
        Ok(())
    }

    pub fn reconcile(&mut self) -> crate::Result<Outcome> {
        let ctx = self.context("reconcile", json!({}));
        self.run(MsgKind::Reconcile, "onReconcile", ctx)
    }

    /// The next instance of the plugin over what this one stored and did,
    /// the way the host starts one after a stopped handler, a dead worker or
    /// a restart: no timers, no map handles, then onReconcile and an apply of
    /// every runtime_apply resource. Ends cut_after and fail_after.
    pub fn restart(&mut self) -> crate::Result<()> {
        self.fake.take_interrupt();
        self.fake.clear_timers();
        self.fake.reset_worker();
        self.fake.take_pending_applies();
        self.fake.state.lock().unwrap().posts.clear();
        let config = json!({"plugin": {"id": self.manifest["id"], "name": self.manifest["name"], "version": self.manifest["version"]}, "root": "", "instance": 1});
        self.plugin = P::create(&self.host, &config)?;
        let mut result = self.reconcile().map(|_| ());
        for resource in js::array(self.manifest.pointer("/control/register/resources").unwrap_or(&Value::Null)) {
            if resource["runtime_update"] == "runtime_apply" {
                result = result.and(self.apply_resource(&js::text(js::get(&resource, "id"))));
            }
        }
        result
    }

    pub fn deactivate(&mut self) -> crate::Result<Outcome> {
        let ctx = self.context("deactivate", json!({}));
        self.run(MsgKind::Deactivate, "onDeactivate", ctx)
    }

    /// Runs an action the manifest registers.
    pub fn action(&mut self, id: &str, payload: Value) -> crate::Result<Outcome> {
        let contract = js::array(self.manifest.pointer("/control/register/actions").unwrap_or(&Value::Null))
            .into_iter()
            .find(|action| js::text(js::get(action, "id")) == id)
            .unwrap_or_else(|| panic!("action {id} is not registered"));
        let ctx = self.context("action", json!({"action": {"id": id, "runtime_update": contract["runtime_update"]}, "payload": payload}));
        self.run(MsgKind::Action, "onAction", ctx)
    }

    /// The value an action returned; panics on errors.
    pub fn query(&mut self, id: &str, payload: Value) -> Value {
        match self.action(id, payload) {
            Ok(Outcome::Value(value)) => value,
            Ok(_) => Value::Null,
            Err(err) => panic!("action {id} failed: {err}"),
        }
    }

    /// Fires a set timer: a timeout is removed first, an interval rescheduled.
    pub fn fire_timer(&mut self, name: &str) -> crate::Result<Outcome> {
        let timer = self.fake.timer(name).unwrap_or_else(|| panic!("timer {name} is not set"));
        if js::text(js::get(&timer, "kind")) == "timeout" {
            self.fake.remove_timer(name);
        }
        let ctx = self.context("timer", json!({"timer": timer}));
        self.run(MsgKind::Timer, "onTimer", ctx)
    }

    /// Fires a worker timer as the plugin worker does: `onLocalTimer`, where
    /// only the worker's own methods answer. A timeout is removed first.
    pub fn fire_local_timer(&mut self, name: &str) -> crate::Result<Outcome> {
        let timer = self.fake.local_timer(name).unwrap_or_else(|| panic!("worker timer {name} is not set"));
        if js::text(js::get(&timer, "kind")) == "timeout" {
            self.fake.state.lock().unwrap().local_timers.remove(name);
        }
        let mut info = timer.clone();
        info["local"] = json!(true);
        info["fired_at"] = json!(self.fake.state.lock().unwrap().clock_ms);
        let ctx = self.context("timer", json!({"timer": info}));
        self.fake.state.lock().unwrap().local_handler = true;
        let outcome = self.run(MsgKind::Timer, "onLocalTimer", ctx);
        self.fake.state.lock().unwrap().local_handler = false;
        outcome
    }

    /// Delivers what the plugin posted (`host.post`) as `onWake` messages,
    /// the way the host does, and clears the posts.
    pub fn deliver_posts(&mut self) -> crate::Result<usize> {
        let posts = std::mem::take(&mut self.fake.state.lock().unwrap().posts);
        let count = posts.len();
        for payload in posts {
            let ctx = self.context("wake", json!({"payload": payload}));
            self.run(MsgKind::Wake, "onWake", ctx)?;
        }
        Ok(count)
    }

    /// Delivers one batch of ring buffer records (hex) to a registered ring
    /// subscription, shaped like the host's batches.
    pub fn ring(&mut self, subscription: &str, records: &[String]) -> crate::Result<Outcome> {
        let spec = js::array(self.manifest.pointer("/control/register/ring_subscriptions").unwrap_or(&Value::Null))
            .into_iter()
            .find(|item| js::text(js::get(item, "id")) == subscription)
            .unwrap_or_else(|| panic!("ring subscription {subscription} is not registered"));
        let records: Vec<Value> = records.iter().map(|data| json!({"data": data.to_lowercase(), "size": data.len() / 2, "remaining": 0})).collect();
        let bytes: usize = records.iter().map(|record| record["size"].as_u64().unwrap_or(0) as usize).sum();
        let payload = json!({
            "subscription": subscription, "object": spec["object"], "map": spec["map"], "records": records, "bytes": bytes,
            "dropped_records": 0, "remaining": 0, "limit_reached": false, "read_at": js::iso_now(),
        });
        let handler = js::text(js::get(&spec, "handler"));
        let ctx = self.context("worker", json!({"worker": {"name": "", "handler": handler}, "payload": payload}));
        self.run(MsgKind::Event, &handler, ctx)
    }

    /// Publishes an event to the plugin's matching subscriptions and returns
    /// how many received it.
    pub fn emit(&mut self, topic: &str, payload: Value) -> crate::Result<usize> {
        let mut delivered = 0;
        for subscription in js::array(self.manifest.pointer("/control/register/subscriptions").unwrap_or(&Value::Null)) {
            let wanted = js::text(js::get(&subscription, "topic"));
            let matched = if js::text(js::get(&subscription, "match")) == "prefix" {
                topic == wanted || topic.starts_with(&format!("{wanted}."))
            } else {
                topic == wanted
            };
            if !matched {
                continue;
            }
            self.sequence += 1;
            let event = json!({
                "topic": topic, "subscription": subscription["id"], "sequence": self.sequence, "published_at": "",
                "source_plugin": "veer", "target_plugin": self.manifest["id"],
                "resource": payload.get("resource_id").cloned().unwrap_or(json!("")),
                "schema_version": 1, "delivery": "volatile", "payload": payload,
            });
            let handler = js::text(js::get(&subscription, "handler"));
            let ctx = self.context(
                "event",
                json!({"worker": {"name": "", "handler": handler}, "payload": payload, "event": event, "events": [event]}),
            );
            self.run(MsgKind::Event, &handler, ctx)?;
            delivered += 1;
        }
        Ok(delivered)
    }
}

/// Runs `step` over and over, each time over a fresh `start` and interrupted
/// one host call later than before, until a run is not interrupted any more.
/// First as if the plugin was killed there, with the next instance started
/// after it, then with an error of that one call. `check` gets what `start`
/// returned, the plugin after it and where it was.
pub fn interrupt_everywhere<P: Plugin, W>(start: impl Fn() -> (W, Harness<P>), step: impl Fn(&mut Harness<P>), check: impl Fn(&W, &mut Harness<P>, &str)) {
    for killed in [true, false] {
        for calls in 0.. {
            let (world, mut harness) = start();
            if killed {
                harness.fake.cut_after(calls);
            } else {
                harness.fake.fail_after(calls);
            }
            step(&mut harness);
            if !harness.fake.take_interrupt() {
                assert!(calls > 0, "the step makes no host call");
                break;
            }
            let method = harness.fake.state.lock().unwrap().interrupted.clone();
            let at = format!("{} at call {calls}, {method}", if killed { "killed" } else { "an error" });
            if killed {
                harness.restart().unwrap_or_else(|err| panic!("{at}: restart: {err}"));
            }
            check(&world, &mut harness, &at);
        }
    }
}
