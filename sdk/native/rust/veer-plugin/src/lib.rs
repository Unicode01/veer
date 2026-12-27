//! Rust SDK for Veer native plugins.
//!
//! A plugin implements [`Plugin`] and exports it with [`export_plugin!`]:
//!
//! ```ignore
//! use veer_plugin::{export_plugin, json, Host, Message, Outcome, Plugin, Result, Value};
//!
//! struct Echo;
//!
//! impl Plugin for Echo {
//!     fn create(_host: &Host, _config: &Value) -> Result<Self> {
//!         Ok(Echo)
//!     }
//!
//!     fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome> {
//!         match msg.handler.as_str() {
//!             "onAction" => Ok(Outcome::Value(msg.ctx["payload"].clone())),
//!             "onReconcile" => {
//!                 host.call("kv.set", json!(["seen", true]))?;
//!                 Ok(Outcome::Done)
//!             }
//!             _ => Ok(Outcome::Unhandled),
//!         }
//!     }
//! }
//!
//! export_plugin!(Echo, "echo");
//! ```
//!
//! Every host API method is reached through [`Host::call`] with the method
//! name and its arguments as a JSON array.

pub mod js;
pub mod netconf;
pub mod service;
pub mod sys;

mod api;
mod error;
mod host;
mod json;
mod maps;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

#[cfg(any(test, feature = "testing"))]
mod harness;

pub use error::{Context, Error, Result};
pub use host::{Host, HostBackend, LogLevel};
pub use json::ValueExt;
pub use maps::{SharedMap, MAP_FULL};
pub use serde_json::{json, Map, Value};

use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

/// The kind of a message, from `veer_msg_kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsgKind {
    Reconcile,
    Deactivate,
    Event,
    Timer,
    Action,
    ResourceApply,
    ResourceMigrate,
    EbpfStateMigrate,
    UpgradeSnapshot,
    UpgradeRestore,
    Wake,
    Unknown(u32),
}

impl MsgKind {
    pub fn from_code(code: u32) -> Self {
        match code {
            1 => MsgKind::Reconcile,
            2 => MsgKind::Deactivate,
            3 => MsgKind::Event,
            4 => MsgKind::Timer,
            5 => MsgKind::Action,
            6 => MsgKind::ResourceApply,
            7 => MsgKind::ResourceMigrate,
            8 => MsgKind::EbpfStateMigrate,
            9 => MsgKind::UpgradeSnapshot,
            10 => MsgKind::UpgradeRestore,
            11 => MsgKind::Wake,
            other => MsgKind::Unknown(other),
        }
    }

    pub fn code(self) -> u32 {
        match self {
            MsgKind::Reconcile => 1,
            MsgKind::Deactivate => 2,
            MsgKind::Event => 3,
            MsgKind::Timer => 4,
            MsgKind::Action => 5,
            MsgKind::ResourceApply => 6,
            MsgKind::ResourceMigrate => 7,
            MsgKind::EbpfStateMigrate => 8,
            MsgKind::UpgradeSnapshot => 9,
            MsgKind::UpgradeRestore => 10,
            MsgKind::Wake => 11,
            MsgKind::Unknown(other) => other,
        }
    }
}

/// One message for a plugin instance.
#[derive(Clone, Debug)]
pub struct Message {
    pub kind: MsgKind,
    /// The handler name: `onReconcile`, `onAction`, `onTimer`, a subscription
    /// handler such as `onNetEvent`, and so on.
    pub handler: String,
    pub sequence: u64,
    /// The handler context, the same object a JavaScript handler received.
    pub ctx: Value,
}

impl Message {
    pub fn new(kind: MsgKind, handler: impl Into<String>, ctx: Value) -> Self {
        Message { kind, handler: handler.into(), sequence: 0, ctx }
    }

    /// Who asked for an action: `ctx.request.source`, "api" (the panel or
    /// an API client over the network), "cli" (`veer` on the host) or
    /// "internal" (the daemon or another plugin). Empty outside `onAction`
    /// and on hosts before contract 22.
    pub fn request_source(&self) -> &str {
        self.ctx.get("request").and_then(|r| r.get("source")).and_then(Value::as_str).unwrap_or("")
    }

    /// Read-only mode applies to this action (`ctx.request.read_only`,
    /// contract 22): the host lets a runtime query or an action declared
    /// `read_only: "plugin"` through, and the plugin must not change
    /// anything for it.
    pub fn request_read_only(&self) -> bool {
        self.ctx.get("request").and_then(|r| r.get("read_only")).and_then(Value::as_bool).unwrap_or(false)
    }
}

/// What a handler did.
#[derive(Debug)]
pub enum Outcome {
    /// Handled; no result value.
    Done,
    /// Handled with a result (query actions, snapshots, migrations).
    Value(Value),
    /// The plugin has no handler for this message.
    Unhandled,
}

/// A native plugin.
pub trait Plugin: Send + 'static {
    /// Creates the instance. `config` holds `plugin` (id, name, version),
    /// `root` (the plugin directory) and `instance` (a number).
    fn create(host: &Host, config: &Value) -> Result<Self>
    where
        Self: Sized;

    /// Handles one message. Never called concurrently for one instance.
    fn handle(&mut self, host: &Host, msg: &Message) -> Result<Outcome>;
}

#[doc(hidden)]
pub mod __export {
    use super::*;

    struct Instance<P: Plugin> {
        plugin: P,
        host: Host,
        ffi_table: *const sys::veer_host_v1,
        poisoned: bool,
    }

    fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
        if let Some(text) = payload.downcast_ref::<&str>() {
            (*text).to_string()
        } else if let Some(text) = payload.downcast_ref::<String>() {
            text.clone()
        } else {
            "unknown panic".to_string()
        }
    }

    /// # Safety
    /// Called by the worker with a valid host table and config slice.
    pub unsafe fn create<P: Plugin>(table: *const sys::veer_host_v1, config: sys::veer_slice) -> *mut c_void {
        if table.is_null() || ((*table).struct_size as usize) < std::mem::size_of::<sys::veer_host_v1>() {
            return std::ptr::null_mut();
        }
        let config_bytes = config.as_bytes().to_vec();
        let result = catch_unwind(AssertUnwindSafe(|| {
            let backend = Arc::new(host::FfiHost::new(table));
            let host = Host::new(backend);
            let config: Value = if config_bytes.is_empty() {
                Value::Object(Map::new())
            } else {
                match serde_json::from_slice(&config_bytes) {
                    Ok(value) => value,
                    Err(err) => {
                        host.error(&format!("plugin config is not valid JSON: {err}"));
                        return None;
                    }
                }
            };
            match P::create(&host, &config) {
                Ok(plugin) => Some(Box::new(Instance { plugin, host, ffi_table: table, poisoned: false })),
                Err(err) => {
                    host.error(&format!("plugin create failed: {err}"));
                    None
                }
            }
        }));
        match result {
            Ok(Some(instance)) => Box::into_raw(instance) as *mut c_void,
            _ => std::ptr::null_mut(),
        }
    }

    /// # Safety
    /// `instance` must come from `create::<P>` and not be used afterwards.
    pub unsafe fn destroy<P: Plugin>(instance: *mut c_void) {
        if instance.is_null() {
            return;
        }
        let instance = Box::from_raw(instance as *mut Instance<P>);
        let _ = catch_unwind(AssertUnwindSafe(move || drop(instance)));
    }

    /// # Safety
    /// Called by the worker with pointers it owns.
    pub unsafe fn handle<P: Plugin>(instance: *mut c_void, msg: *const sys::veer_msg, reply: *mut sys::veer_buf) -> i32 {
        if instance.is_null() || msg.is_null() {
            return sys::VEER_EINVAL;
        }
        let instance = &mut *(instance as *mut Instance<P>);
        let table = instance.ffi_table;
        if instance.poisoned {
            sys::write_buf(table, reply, b"plugin instance is unusable after a panic");
            return sys::VEER_ESHUTDOWN;
        }
        let raw = &*msg;
        let handler = String::from_utf8_lossy(raw.handler.as_bytes()).into_owned();
        let payload = raw.payload.as_bytes();
        let ctx: Value = if payload.is_empty() {
            Value::Object(Map::new())
        } else {
            match serde_json::from_slice(payload) {
                Ok(value) => value,
                Err(err) => {
                    sys::write_buf(table, reply, format!("message payload is not valid JSON: {err}").as_bytes());
                    return sys::VEER_EINVAL;
                }
            }
        };
        let message = Message { kind: MsgKind::from_code(raw.kind), handler, sequence: raw.sequence, ctx };
        let host = instance.host.clone();
        let plugin = &mut instance.plugin;
        match catch_unwind(AssertUnwindSafe(|| plugin.handle(&host, &message))) {
            Ok(Ok(Outcome::Done)) => sys::VEER_OK,
            Ok(Ok(Outcome::Value(value))) => match serde_json::to_vec(&value) {
                Ok(bytes) => sys::write_buf(table, reply, &bytes),
                Err(err) => {
                    sys::write_buf(table, reply, format!("encode result: {err}").as_bytes());
                    sys::VEER_ERROR
                }
            },
            Ok(Ok(Outcome::Unhandled)) => sys::VEER_UNHANDLED,
            Ok(Err(err)) => {
                let text = err.to_string();
                sys::write_buf(table, reply, if text.is_empty() { b"plugin handler failed" } else { text.as_bytes() });
                sys::VEER_ERROR
            }
            Err(panic) => {
                instance.poisoned = true;
                let text = format!("plugin panicked in {}: {}", message.handler, panic_message(panic.as_ref()));
                sys::write_buf(table, reply, text.as_bytes());
                sys::VEER_ESHUTDOWN
            }
        }
    }
}

/// Exports a [`Plugin`] type as the library's `veer_plugin_entry`.
#[cfg(not(feature = "static"))]
#[macro_export]
macro_rules! export_plugin {
    ($plugin:ty, $id:literal) => {
        #[no_mangle]
        pub extern "C" fn veer_plugin_entry(host_abi_major: u16) -> *const $crate::sys::veer_plugin_v1 {
            $crate::__plugin_table!(host_abi_major, $plugin, $id)
        }
    };
}

/// Exports a [`Plugin`] type as the crate's `veer_plugin_entry`, for a
/// plugin linked into the host's binary.
#[cfg(feature = "static")]
#[macro_export]
macro_rules! export_plugin {
    ($plugin:ty, $id:literal) => {
        pub extern "C" fn veer_plugin_entry(host_abi_major: u16) -> *const $crate::sys::veer_plugin_v1 {
            $crate::__plugin_table!(host_abi_major, $plugin, $id)
        }
    };
}

/// The body of `veer_plugin_entry`: the plugin's table, or null for a host
/// of another ABI.
#[doc(hidden)]
#[macro_export]
macro_rules! __plugin_table {
    ($host_abi_major:ident, $plugin:ty, $id:literal) => {{
        unsafe extern "C" fn __veer_create(
            host: *const $crate::sys::veer_host_v1,
            config: $crate::sys::veer_slice,
        ) -> *mut ::std::ffi::c_void {
            $crate::__export::create::<$plugin>(host, config)
        }
        unsafe extern "C" fn __veer_destroy(instance: *mut ::std::ffi::c_void) {
            $crate::__export::destroy::<$plugin>(instance)
        }
        unsafe extern "C" fn __veer_handle(
            instance: *mut ::std::ffi::c_void,
            msg: *const $crate::sys::veer_msg,
            reply: *mut $crate::sys::veer_buf,
        ) -> i32 {
            $crate::__export::handle::<$plugin>(instance, msg, reply)
        }
        static TABLE: $crate::sys::veer_plugin_v1 = $crate::sys::veer_plugin_v1 {
            struct_size: ::std::mem::size_of::<$crate::sys::veer_plugin_v1>() as u32,
            abi_major: $crate::sys::VEER_PLUGIN_ABI_MAJOR,
            abi_minor: $crate::sys::VEER_PLUGIN_ABI_MINOR,
            id: concat!($id, "\0").as_ptr() as *const ::std::ffi::c_char,
            create: Some(__veer_create),
            destroy: Some(__veer_destroy),
            handle: Some(__veer_handle),
        };
        if $host_abi_major != $crate::sys::VEER_PLUGIN_ABI_MAJOR {
            return ::std::ptr::null();
        }
        &TABLE
    }};
}

#[cfg(test)]
mod message_tests {
    use super::*;

    #[test]
    fn request_fields_read_ctx_request() {
        let msg = Message::new(MsgKind::Action, "onAction", json!({"request": {"source": "api", "read_only": true}}));
        assert_eq!(msg.request_source(), "api");
        assert!(msg.request_read_only());
        let old = Message::new(MsgKind::Action, "onAction", json!({"payload": {}}));
        assert_eq!(old.request_source(), "");
        assert!(!old.request_read_only());
    }

    /// As the host lists them: without the payload, the time as text.
    #[test]
    fn fake_host_lists_timers_like_the_host() {
        let fake = crate::testing::FakeHost::new();
        fake.call_builtin("timer.setInterval", &[json!("check"), json!(60_000), json!({"n": 1})]).unwrap();
        let listed = fake.call_builtin("timer.list", &[]).unwrap();
        assert_eq!(listed, json!([{"name": "check", "kind": "interval", "delay_ms": 60_000, "next_fire": "2023-11-14T22:14:20.000Z"}]));
        assert_eq!(fake.timer("check").unwrap()["payload"], json!({"n": 1}));
    }

    #[test]
    fn fake_host_reports_read_only_mode() {
        let fake = crate::testing::FakeHost::new();
        let host = fake.call_builtin("plugin.host", &[]).unwrap();
        assert_eq!((host["read_only"].as_bool(), host["read_only_paused_until"].as_i64()), (Some(false), Some(0)));
        fake.set_read_only(false, 1_700_000_600);
        let host = fake.call_builtin("plugin.host", &[]).unwrap();
        assert_eq!((host["read_only"].as_bool(), host["read_only_paused_until"].as_i64()), (Some(false), Some(1_700_000_600)));
    }
}
