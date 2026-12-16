//! Port of internal/app/plugin_control_script_test.go: the test-only
//! JavaScript engine the host's tests drive the plugin host API with. Every
//! host API function is a proxy to `call_plugin_host_method`, the dispatch
//! native plugins use, so the tests cover the same method table,
//! permission checks and validation.
//!
//! # Design
//!
//! The engine is boa (pure Rust). A boa `Context` is not `Send` and a
//! running call holds it mutably, so each script owns a dedicated engine
//! thread, and the host side ([`TestControlScript`], `Send + Sync`) talks
//! to it over two channels:
//!
//! - the caller (the plugin VM's thread, or a test) sends `Run`/`Eval`/
//!   `Load` and then serves `HostCall`s until `Done` arrives, so host
//!   methods run on the caller's thread, as they did in Go;
//! - a proxy function on the engine thread sends `HostCall` and then serves
//!   nested `Run`/`Eval` requests until the `HostResult` arrives. A host
//!   method that runs a nested handler of the same script (Go's re-entrancy
//!   through the same goroutine) therefore re-enters the script on the
//!   engine thread, with the `Context` the proxy holds.
//!
//! Messages nest strictly, so one pair of channels serves every depth.
//!
//! # Values
//!
//! Host-call arguments reach the host the way a native plugin's JSON does:
//! `JSON.stringify` of each argument, decoded with numbers as float64
//! (undefined arguments are null), not as goja's `Export` (int64). Results
//! come back through `JSON.parse` of the host's JSON. Handler results are
//! `JSON.stringify`'d, validated and re-encoded with Go's encoder.
//!
//! # Deadlines and interrupts
//!
//! boa cannot be interrupted from another thread. The engine emulates
//! goja's `Interrupt` and the deadline: every proxy call and `Date.now()`
//! checks the interrupt flag and the outermost deadline and then throws an
//! uncatchable error; a pure-JavaScript loop is stopped by boa's loop
//! iteration limit ([`LOOP_ITERATION_LIMIT`] per call frame), reported as
//! the deadline. A test loop longer than that limit fails as timed out.
//!
//! # Porting a Go JS test
//!
//! Write the plugin with `test_support::write_test_plugin` and
//! `write_plugin_control_script` (same arguments as Go's helpers), load it
//! with `test_support::load_test_plugin`, and run handlers through the
//! runtime as Go did (`apply_action`, `reconcile_catalog`, ...). For a host
//! without a VM (`host.runTestJS`), use [`run_test_js`] and
//! [`set_test_js_global`]. The JavaScript sources port verbatim.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, OnceLock, Weak};
use std::thread::ThreadId;
use std::time::Instant;

use anyhow::{anyhow, Result};
use boa_engine::error::RuntimeLimitError;
use boa_engine::object::FunctionObjectBuilder;
use boa_engine::property::Attribute;
use boa_engine::{js_string, Context, JsError, JsNativeError, JsObject, JsResult, JsString, JsValue, NativeFunction, Source};
use veer_gocompat::json::{self, GoValue};

use super::test_modules::{self, ModuleLoader};
use super::PluginControlScript;
use crate::gosync::{Condvar, Mutex};
use crate::model::LoadedPlugin;
use crate::plugin_control_runtime::{wrap_target_not_loaded, PluginControlHost, PLUGIN_CONTROL_MAX_CALL_STACK_DEPTH, PLUGIN_CONTROL_TIMEOUT};
use crate::plugin_host_protocol::{plugin_host_control_methods, validate_plugin_host_json_value, PluginHostEventRequest, PluginHostEventResponse};

/// boa's loop iteration limit per call frame: the deadline of a script
/// that never calls the host (boa has no interrupt). Unoptimised builds run
/// some 40 000 iterations a second, so this ends `while (true) {}` within
/// about a quarter of a second.
pub const LOOP_ITERATION_LIMIT: u64 = 10_000;

/// The text goja's deadline interrupt carried.
pub const SCRIPT_TIMEOUT_TEXT: &str = "plugin control script timed out";

/// A value a test script evaluated to (Go's `goja.Value` of `runTestJS`).
#[derive(Debug, Clone)]
pub struct TestJsValue {
    /// JavaScript `String(value)`.
    pub string: String,
    /// The value through `JSON.stringify` and Go's decoder; None for
    /// undefined (and functions).
    pub json: Option<GoValue>,
}

enum ToEngine {
    Load { plugin: Box<LoadedPlugin>, main_id: String, source: String, deadline: Instant },
    Run { request: Box<PluginHostEventRequest>, deadline: Instant },
    Eval { source: String, deadline: Instant },
    SetGlobal { name: String, json: String },
    HostResult(std::result::Result<Option<Vec<u8>>, String>),
    Close,
}

enum Outcome {
    Loaded(std::result::Result<(), String>),
    Ran(PluginHostEventResponse, Option<RunError>),
    Evaluated(std::result::Result<TestJsValue, String>),
    Done,
}

/// How a handler run failed (Go wrapped some errors with sentinels).
enum RunError {
    NotLoaded(String),
    Other(String),
    /// The handler threw: its own answer, not a runtime fault
    /// (plugin_control_health.rs).
    Handler(String),
}

enum FromEngine {
    HostCall { method: String, args: Vec<GoValue> },
    Done(Outcome),
}

/// The interrupt flag a caller sets (goja `Interrupt`).
#[derive(Default)]
struct InterruptState {
    flag: AtomicBool,
    reason: Mutex<String>,
}

/// Who drives the engine: one caller thread at a time, re-entrantly.
#[derive(Default)]
struct Owner {
    state: Mutex<(Option<ThreadId>, usize)>,
    cond: Condvar,
}

impl Owner {
    fn acquire(&self) {
        let me = std::thread::current().id();
        let mut st = self.state.lock();
        loop {
            match st.0 {
                None => {
                    *st = (Some(me), 1);
                    return;
                }
                Some(owner) if owner == me => {
                    st.1 += 1;
                    return;
                }
                Some(_) => st = self.cond.wait(st),
            }
        }
    }

    fn release(&self) {
        let mut st = self.state.lock();
        st.1 -= 1;
        if st.1 == 0 {
            st.0 = None;
            self.cond.notify_all();
        }
    }
}

/// A loaded test script (Go `gojaTestControlScript`): the host side of the
/// engine thread.
pub struct TestControlScript {
    host: Weak<PluginControlHost>,
    to_engine: Mutex<Sender<ToEngine>>,
    from_engine: Mutex<Receiver<FromEngine>>,
    interrupt: Arc<InterruptState>,
    owner: Owner,
}

impl TestControlScript {
    fn start(host: &Arc<PluginControlHost>, with_module: bool) -> Result<Arc<TestControlScript>> {
        let (to_engine, engine_rx) = channel::<ToEngine>();
        let (engine_tx, from_engine) = channel::<FromEngine>();
        let interrupt = Arc::new(InterruptState::default());
        let engine_interrupt = interrupt.clone();
        std::thread::Builder::new()
            .name("plugin-test-js".to_string())
            .stack_size(64 << 20)
            .spawn(move || engine_main(engine_rx, engine_tx, engine_interrupt, with_module))
            .map_err(|err| anyhow!("start the test script engine: {err}"))?;
        Ok(Arc::new(TestControlScript {
            host: Arc::downgrade(host),
            to_engine: Mutex::new(to_engine),
            from_engine: Mutex::new(from_engine),
            interrupt,
            owner: Owner::default(),
        }))
    }

    /// Sends a request and serves the engine's host calls until it is done.
    fn drive(&self, request: ToEngine) -> Outcome {
        self.owner.acquire();
        let outcome = self.drive_locked(request);
        self.owner.release();
        outcome
    }

    fn drive_locked(&self, request: ToEngine) -> Outcome {
        if self.to_engine.lock().send(request).is_err() {
            return Outcome::Loaded(Err("test script engine stopped".to_string()));
        }
        loop {
            let message = { self.from_engine.lock().recv() };
            match message {
                Err(_) => return Outcome::Loaded(Err("test script engine stopped".to_string())),
                Ok(FromEngine::Done(outcome)) => return outcome,
                Ok(FromEngine::HostCall { method, args }) => {
                    let reply = match self.host.upgrade() {
                        None => Err("plugin host capability broker is unavailable".to_string()),
                        Some(host) => match host.call_plugin_host_method(&method, args) {
                            Ok((_, true)) => Ok(None),
                            Ok((value, false)) => json::marshal(&value).map(Some).map_err(|err| format!("{err}")),
                            Err(err) => Err(format!("{err:#}")),
                        },
                    };
                    if self.to_engine.lock().send(ToEngine::HostResult(reply)).is_err() {
                        return Outcome::Loaded(Err("test script engine stopped".to_string()));
                    }
                }
            }
        }
    }

    /// Go `runTestJS` on this script's runtime.
    pub fn eval(&self, source: &str) -> std::result::Result<TestJsValue, String> {
        match self.drive(ToEngine::Eval { source: source.to_string(), deadline: Instant::now() + PLUGIN_CONTROL_TIMEOUT }) {
            Outcome::Evaluated(result) => result,
            Outcome::Loaded(Err(err)) => Err(err),
            _ => Err("unexpected engine reply".to_string()),
        }
    }

    /// Go `setTestJSGlobal`.
    pub fn set_global(&self, name: &str, value: &GoValue) -> Result<()> {
        let json = String::from_utf8(json::marshal(value).map_err(|err| anyhow!("{err}"))?)?;
        match self.drive(ToEngine::SetGlobal { name: name.to_string(), json }) {
            Outcome::Done => Ok(()),
            Outcome::Loaded(Err(err)) => Err(anyhow!(err)),
            _ => Err(anyhow!("unexpected engine reply")),
        }
    }
}

impl PluginControlScript for TestControlScript {
    fn run(&self, request: PluginHostEventRequest, deadline: Instant) -> (PluginHostEventResponse, Option<anyhow::Error>) {
        match self.drive(ToEngine::Run { request: Box::new(request), deadline }) {
            Outcome::Ran(response, None) => (response, None),
            Outcome::Ran(response, Some(RunError::NotLoaded(detail))) => (response, Some(wrap_target_not_loaded(&detail))),
            Outcome::Ran(response, Some(RunError::Other(text))) => (response, Some(anyhow!(text))),
            Outcome::Ran(response, Some(RunError::Handler(text))) => (response, Some(anyhow::Error::new(crate::plugin_control_health::PluginControlHandlerError(text)))),
            Outcome::Loaded(Err(err)) => (PluginHostEventResponse::default(), Some(anyhow!(err))),
            _ => (PluginHostEventResponse::default(), Some(anyhow!("unexpected engine reply"))),
        }
    }

    fn interrupt(&self, reason: &str) {
        *self.interrupt.reason.lock() = reason.to_string();
        self.interrupt.flag.store(true, Ordering::SeqCst);
    }

    fn close(&self) {
        let _ = self.to_engine.lock().send(ToEngine::Close);
    }
}

impl Drop for TestControlScript {
    fn drop(&mut self) {
        let _ = self.to_engine.lock().send(ToEngine::Close);
    }
}

/// Go `newGojaTestControlScript`: the engine for the control runtime's
/// test plugins (registered as `plugin_control_script_engine`).
pub fn new_test_control_script(host: &Arc<PluginControlHost>, plugin: &LoadedPlugin, source: &str, deadline: Instant) -> Result<Arc<dyn PluginControlScript>> {
    let script = TestControlScript::start(host, true)?;
    let main_id = test_modules::plugin_control_main_module_id(plugin)?;
    match script.drive(ToEngine::Load { plugin: Box::new(plugin.clone()), main_id, source: source.to_string(), deadline }) {
        Outcome::Loaded(Ok(())) => Ok(script),
        Outcome::Loaded(Err(err)) => Err(anyhow!(err)),
        _ => Err(anyhow!("unexpected engine reply")),
    }
}

fn host_scripts() -> &'static Mutex<HashMap<usize, (Weak<PluginControlHost>, Arc<TestControlScript>)>> {
    static SCRIPTS: OnceLock<Mutex<HashMap<usize, (Weak<PluginControlHost>, Arc<TestControlScript>)>>> = OnceLock::new();
    SCRIPTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Go `testJSScript`: the host-only runtime of a host (proxies, no
/// module), kept per host so globals persist between calls.
pub fn test_js_script(host: &Arc<PluginControlHost>) -> Result<Arc<TestControlScript>> {
    let key = Arc::as_ptr(host) as usize;
    let mut scripts = host_scripts().lock();
    scripts.retain(|_, (weak, _)| weak.strong_count() > 0);
    if let Some((weak, script)) = scripts.get(&key) {
        if weak.upgrade().is_some_and(|alive| Arc::ptr_eq(&alive, host)) {
            return Ok(script.clone());
        }
    }
    let script = TestControlScript::start(host, false)?;
    scripts.insert(key, (Arc::downgrade(host), script.clone()));
    Ok(script)
}

/// Go `runTestJS`: evaluates JavaScript against a host's bindings through
/// the proxies a test plugin uses; globals persist per host.
pub fn run_test_js(host: &Arc<PluginControlHost>, source: &str) -> std::result::Result<TestJsValue, String> {
    test_js_script(host).map_err(|err| format!("{err:#}"))?.eval(source)
}

/// Go `setTestJSGlobal`.
pub fn set_test_js_global(host: &Arc<PluginControlHost>, name: &str, value: &GoValue) -> Result<()> {
    test_js_script(host)?.set_global(name, value)
}

// ---- the engine thread ----

struct EngineIo {
    rx: Receiver<ToEngine>,
    tx: Sender<FromEngine>,
}

/// The engine thread's state besides the `Context` (which calls pass in).
struct EngineState {
    interrupt: Arc<InterruptState>,
    json_parse: Option<JsObject>,
    json_stringify: Option<JsObject>,
    module: Option<JsObject>,
    loader: Option<ModuleLoader>,
    control_main: String,
    depth: usize,
    deadline: Option<Instant>,
}

thread_local! {
    static IO: RefCell<Option<EngineIo>> = const { RefCell::new(None) };
    static STATE: RefCell<Option<EngineState>> = const { RefCell::new(None) };
}

fn with_state<R>(f: impl FnOnce(&mut EngineState) -> R) -> R {
    STATE.with(|state| f(state.borrow_mut().as_mut().expect("engine state")))
}

fn engine_main(rx: Receiver<ToEngine>, tx: Sender<FromEngine>, interrupt: Arc<InterruptState>, with_module: bool) {
    IO.with(|io| *io.borrow_mut() = Some(EngineIo { rx, tx }));
    STATE.with(|state| {
        *state.borrow_mut() = Some(EngineState {
            interrupt,
            json_parse: None,
            json_stringify: None,
            module: None,
            loader: None,
            control_main: String::new(),
            depth: 0,
            deadline: None,
        })
    });
    let mut context = Context::default();
    context.runtime_limits_mut().set_loop_iteration_limit(LOOP_ITERATION_LIMIT);
    context.runtime_limits_mut().set_recursion_limit(PLUGIN_CONTROL_MAX_CALL_STACK_DEPTH);
    if let Err(err) = install_runtime(&mut context, with_module) {
        let _ = send(FromEngine::Done(Outcome::Loaded(Err(err))));
        return;
    }
    loop {
        let Some(message) = recv() else { break };
        match message {
            ToEngine::Close => break,
            ToEngine::HostResult(_) => {}
            other => {
                let outcome = handle(&mut context, other);
                if send(FromEngine::Done(outcome)).is_err() {
                    break;
                }
            }
        }
    }
    // Drop the engine's JavaScript handles before the context.
    STATE.with(|state| *state.borrow_mut() = None);
    drop(context);
}

fn recv() -> Option<ToEngine> {
    IO.with(|io| io.borrow().as_ref().and_then(|io| io.rx.recv().ok()))
}

fn send(message: FromEngine) -> std::result::Result<(), ()> {
    IO.with(|io| io.borrow().as_ref().map(|io| io.tx.send(message).map_err(|_| ())).unwrap_or(Err(())))
}

fn handle(context: &mut Context, message: ToEngine) -> Outcome {
    match message {
        ToEngine::Load { plugin, main_id, source, deadline } => Outcome::Loaded(load(context, &plugin, &main_id, &source, deadline)),
        ToEngine::Run { request, deadline } => {
            let (response, err) = run_handler(context, &request, deadline);
            Outcome::Ran(response, err)
        }
        ToEngine::Eval { source, deadline } => Outcome::Evaluated(eval(context, &source, deadline)),
        ToEngine::SetGlobal { name, json } => {
            if let Ok(value) = json_parse(context, &json) {
                let _ = context.global_object().set(JsString::from(name.as_str()), value, false, context);
            }
            Outcome::Done
        }
        ToEngine::HostResult(_) | ToEngine::Close => Outcome::Done,
    }
}

/// Go `newGojaTestHostScript` and `installProxy`: JSON helpers and a proxy
/// for every host method.
fn install_runtime(context: &mut Context, with_module: bool) -> std::result::Result<(), String> {
    let json_object = context
        .global_object()
        .get(js_string!("JSON"), context)
        .ok()
        .and_then(|value| value.as_object())
        .ok_or("JSON is unavailable")?;
    let parse = json_object.get(js_string!("parse"), context).ok().and_then(|value| value.as_callable()).ok_or("JSON.parse is unavailable")?;
    let stringify = json_object
        .get(js_string!("stringify"), context)
        .ok()
        .and_then(|value| value.as_callable())
        .ok_or("JSON.stringify is unavailable")?;
    with_state(|state| {
        state.json_parse = Some(parse);
        state.json_stringify = Some(stringify);
    });
    install_date_now(context)?;
    let mut objects: HashMap<String, JsObject> = HashMap::new();
    for method in plugin_host_control_methods() {
        let parts: Vec<&str> = method.split('.').collect();
        let mut object: Option<JsObject> = None;
        for i in 0..parts.len() - 1 {
            let path = parts[..=i].join(".");
            if let Some(existing) = objects.get(&path) {
                object = Some(existing.clone());
                continue;
            }
            let created = JsObject::with_object_proto(context.intrinsics());
            if i == 0 {
                context
                    .register_global_property(JsString::from(parts[0]), created.clone(), Attribute::all())
                    .map_err(|err| err.to_string())?;
            } else {
                let parent = objects.get(&parts[..i].join(".")).expect("parent created first").clone();
                parent.set(JsString::from(parts[i]), created.clone(), true, context).map_err(|err| err.to_string())?;
            }
            objects.insert(path, created.clone());
            object = Some(created);
        }
        let function = FunctionObjectBuilder::new(
            context.realm(),
            NativeFunction::from_copy_closure_with_captures(
                |_this, args, method: &JsString, context| call_host(&method.to_std_string_escaped(), args, context),
                JsString::from(method.as_str()),
            ),
        )
        .name(JsString::from(parts[parts.len() - 1]))
        .build();
        object
            .expect("method has an object")
            .set(JsString::from(parts[parts.len() - 1]), function, true, context)
            .map_err(|err| err.to_string())?;
    }
    if with_module {
        let exports = JsObject::with_object_proto(context.intrinsics());
        let module = JsObject::with_object_proto(context.intrinsics());
        module.set(js_string!("exports"), exports.clone(), true, context).map_err(|err| err.to_string())?;
        context.register_global_property(js_string!("exports"), exports, Attribute::all()).map_err(|err| err.to_string())?;
        context.register_global_property(js_string!("module"), module.clone(), Attribute::all()).map_err(|err| err.to_string())?;
        with_state(|state| state.module = Some(module));
    }
    Ok(())
}

/// `Date.now()` also checks the deadline and the interrupt flag, so a loop
/// waiting on the clock stops like a goja interrupt stopped it.
fn install_date_now(context: &mut Context) -> std::result::Result<(), String> {
    let date = context.global_object().get(js_string!("Date"), context).ok().and_then(|value| value.as_object()).ok_or("Date is unavailable")?;
    let now = FunctionObjectBuilder::new(
        context.realm(),
        NativeFunction::from_copy_closure(|_this, _args, _context| {
            check_interrupt()?;
            let millis = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as f64).unwrap_or(0.0);
            Ok(JsValue::from(millis))
        }),
    )
    .name(js_string!("now"))
    .build();
    date.set(js_string!("now"), now, true, context).map_err(|err| err.to_string())?;
    Ok(())
}

/// Throws goja's uncatchable interrupt when one was requested or the
/// outermost deadline passed.
fn check_interrupt() -> JsResult<()> {
    let tripped = with_state(|state| {
        if state.interrupt.flag.load(Ordering::SeqCst) {
            return true;
        }
        if state.deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            *state.interrupt.reason.lock() = SCRIPT_TIMEOUT_TEXT.to_string();
            state.interrupt.flag.store(true, Ordering::SeqCst);
            return true;
        }
        false
    });
    if tripped {
        return Err(RuntimeLimitError::LoopIteration.into());
    }
    Ok(())
}

/// Go `callHost`: a proxy call.
fn call_host(method: &str, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    check_interrupt()?;
    let mut arguments: Vec<GoValue> = Vec::with_capacity(args.len());
    for value in args {
        arguments.push(if value.is_undefined() { GoValue::Nil } else { js_to_go(value, context)?.unwrap_or(GoValue::Nil) });
    }
    if let Err(err) = validate_plugin_host_json_value(&GoValue::Array(arguments.clone()), 0) {
        return Err(JsNativeError::typ().with_message(format!("{err:#}")).into());
    }
    if send(FromEngine::HostCall { method: method.to_string(), args: arguments }).is_err() {
        return Err(JsNativeError::typ().with_message("plugin host capability broker is unavailable").into());
    }
    // Serve nested handler runs until the host call returns.
    let reply = loop {
        match recv() {
            None | Some(ToEngine::Close) => break Err("plugin host capability broker is unavailable".to_string()),
            Some(ToEngine::HostResult(reply)) => break reply,
            Some(nested) => {
                let outcome = handle(context, nested);
                if send(FromEngine::Done(outcome)).is_err() {
                    break Err("plugin host capability broker is unavailable".to_string());
                }
            }
        }
    };
    check_interrupt()?;
    match reply {
        Err(message) => Err(JsNativeError::typ().with_message(message).into()),
        Ok(None) => Ok(JsValue::undefined()),
        Ok(Some(data)) => json_parse(context, &String::from_utf8_lossy(&data)),
    }
}

fn json_parse(context: &mut Context, text: &str) -> JsResult<JsValue> {
    let parse = with_state(|state| state.json_parse.clone()).expect("JSON.parse");
    parse.call(&JsValue::undefined(), &[JsValue::from(JsString::from(text))], context)
}

/// A JavaScript value as a native plugin's JSON would carry it: None for
/// what `JSON.stringify` leaves undefined.
fn js_to_go(value: &JsValue, context: &mut Context) -> JsResult<Option<GoValue>> {
    let stringify = with_state(|state| state.json_stringify.clone()).expect("JSON.stringify");
    let text = stringify.call(&JsValue::undefined(), std::slice::from_ref(value), context)?;
    let Some(text) = text.as_string() else { return Ok(None) };
    let text = text.to_std_string_escaped();
    json::from_slice::<GoValue>(text.as_bytes()).map(Some).map_err(|err| JsNativeError::typ().with_message(format!("{err}")).into())
}

/// Starts a call: the outermost one sets the deadline (Go `withDeadline`).
fn enter(deadline: Instant) -> std::result::Result<bool, String> {
    with_state(|state| {
        state.depth += 1;
        if state.depth > 1 {
            return Ok(false);
        }
        if Instant::now() >= deadline {
            state.depth -= 1;
            return Err(SCRIPT_TIMEOUT_TEXT.to_string());
        }
        state.deadline = Some(deadline);
        Ok(true)
    })
}

/// Ends a call; the outermost one clears the deadline and the interrupt
/// (Go `ClearInterrupt`).
fn leave(outer: bool) {
    with_state(|state| {
        state.depth -= 1;
        if outer {
            state.deadline = None;
            state.interrupt.flag.store(false, Ordering::SeqCst);
            state.interrupt.reason.lock().clear();
        }
    });
}

/// Runs `f` within the deadline and renders an error as Go's text.
fn with_deadline<T>(context: &mut Context, deadline: Instant, f: impl FnOnce(&mut Context) -> JsResult<T>) -> std::result::Result<T, String> {
    with_deadline_status(context, deadline, f).map_err(|(text, _)| text)
}

/// As with_deadline, and whether a failure is a runtime fault (the
/// deadline, a stop, a runaway loop or stack) rather than an exception
/// the script threw.
fn with_deadline_status<T>(context: &mut Context, deadline: Instant, f: impl FnOnce(&mut Context) -> JsResult<T>) -> std::result::Result<T, (String, bool)> {
    let outer = enter(deadline).map_err(|text| (text, true))?;
    let result = f(context);
    let interrupted = with_state(|state| state.interrupt.flag.load(Ordering::SeqCst).then(|| state.interrupt.reason.lock().clone()));
    let out = match result {
        Ok(value) => match interrupted {
            Some(reason) if outer => Err((reason, true)),
            _ => Ok(value),
        },
        Err(err) => {
            let was_interrupted = interrupted.is_some();
            let text = js_error_text(err, interrupted, context);
            let fault = was_interrupted || text == SCRIPT_TIMEOUT_TEXT || text.starts_with("RangeError: Maximum call stack size exceeded");
            Err((text, fault))
        }
    };
    leave(outer);
    out
}

/// The text of a JavaScript failure, as goja's error carried it.
fn js_error_text(err: JsError, interrupted: Option<String>, context: &mut Context) -> String {
    if let Some(reason) = interrupted {
        return reason;
    }
    let display = err.to_string();
    if display.starts_with("RuntimeLimitError: reached the maximum number of iteration loops") {
        return SCRIPT_TIMEOUT_TEXT.to_string();
    }
    if display.starts_with("RuntimeLimitError: reached the maximum number of recursive calls") || display.starts_with("RuntimeLimitError: reached the maximum stack size") {
        return "RangeError: Maximum call stack size exceeded".to_string();
    }
    match err.into_opaque(context) {
        Ok(value) => match value.to_string(context) {
            Ok(text) => text.to_std_string_escaped(),
            Err(_) => display,
        },
        Err(_) => display,
    }
}

/// Go `newGojaTestControlScript`'s load of the control script.
fn load(context: &mut Context, plugin: &LoadedPlugin, main_id: &str, source: &str, deadline: Instant) -> std::result::Result<(), String> {
    let module = with_state(|state| state.module.clone()).ok_or("module is unavailable")?;
    let loader = ModuleLoader::new(plugin.clone(), main_id, module).map_err(|err| format!("{err:#}"))?;
    with_state(|state| {
        state.loader = Some(loader);
        state.control_main = plugin.control().map(|control| control.main.clone()).unwrap_or_default();
    });
    test_modules::install_require(context, main_id).map_err(|err| format!("{err:#}"))?;
    with_deadline(context, deadline, |context| context.eval(Source::from_bytes(source.as_bytes()))).map(|_| ())
}

/// Go `runTestJS`.
fn eval(context: &mut Context, source: &str, deadline: Instant) -> std::result::Result<TestJsValue, String> {
    let value = with_deadline(context, deadline, |context| context.eval(Source::from_bytes(source.as_bytes())))?;
    let string = value.to_string(context).map(|text| text.to_std_string_escaped()).unwrap_or_default();
    let json = js_to_go(&value, context).ok().flatten();
    Ok(TestJsValue { string, json })
}

/// Go `gojaTestControlScript.run`.
fn run_handler(context: &mut Context, request: &PluginHostEventRequest, deadline: Instant) -> (PluginHostEventResponse, Option<RunError>) {
    let handled = || PluginHostEventResponse { handled: true, ..Default::default() };
    let module = with_state(|state| state.module.clone());
    let control_main = with_state(|state| state.control_main.clone());
    let mut exports: Option<JsObject> = None;
    if let Some(module) = &module {
        if let Ok(value) = module.get(js_string!("exports"), context) {
            if !value.is_null_or_undefined() {
                exports = value.to_object(context).ok();
            }
        }
    }
    let handler_key = JsString::from(request.handler.as_str());
    let owns = exports.as_ref().is_some_and(|exports| exports.has_own_property(handler_key.clone(), context).unwrap_or(false));
    if !owns {
        if request.optional {
            return (PluginHostEventResponse::default(), None);
        }
        return (
            PluginHostEventResponse::default(),
            Some(RunError::NotLoaded(format!("control script {control_main} does not export {}", request.handler))),
        );
    }
    let exports = exports.expect("owns");
    let Some(handler) = exports.get(handler_key, context).ok().and_then(|value| value.as_callable()) else {
        return (PluginHostEventResponse::default(), Some(RunError::Other(format!("control export {} is not a function", request.handler))));
    };
    if request.probe {
        return (handled(), None);
    }
    let context_json = match json::marshal(&GoValue::Object(request.context.clone().into_map())) {
        Ok(data) => String::from_utf8_lossy(&data).into_owned(),
        Err(err) => return (handled(), Some(RunError::Other(format!("control handler {} failed: {err}", request.handler)))),
    };
    let result = with_deadline_status(context, deadline, |context| {
        let argument = json_parse(context, &context_json)?;
        handler.call(&JsValue::undefined(), &[argument], context)
    });
    let value = match result {
        Ok(value) => value,
        Err((text, fault)) => {
            let text = format!("control handler {} failed: {text}", request.handler);
            return (handled(), Some(if fault { RunError::Other(text) } else { RunError::Handler(text) }));
        }
    };
    let mut response = handled();
    if !request.capture_result {
        return (response, None);
    }
    if value.is_undefined() {
        response.undefined = true;
        return (response, None);
    }
    let exported = match js_to_go(&value, context) {
        Ok(Some(exported)) => exported,
        Ok(None) => {
            return (
                response,
                Some(RunError::Other(format!("control handler {} result is not JSON serializable: json: unsupported value", request.handler))),
            )
        }
        Err(err) => {
            let text = js_error_text(err, None, context);
            return (response, Some(RunError::Other(format!("control handler {} result is not JSON serializable: {text}", request.handler))));
        }
    };
    if let Err(err) = validate_plugin_host_json_value(&exported, 0) {
        return (response, Some(RunError::Other(format!("control handler {} result is invalid: {err:#}", request.handler))));
    }
    match json::marshal(&exported) {
        Ok(raw) => response.value = json::RawJson::new(raw),
        Err(err) => return (response, Some(RunError::Other(format!("control handler {} result is not JSON serializable: {err}", request.handler)))),
    }
    (response, None)
}

/// The engine's module loader (for `test_modules`).
pub(super) fn with_loader<R>(f: impl FnOnce(&mut ModuleLoader) -> R) -> Option<R> {
    with_state(|state| state.loader.as_mut().map(f))
}

/// Runs module code inside a `require` call (no new deadline).
pub(super) fn eval_module_wrapper(context: &mut Context, source: &str) -> JsResult<JsValue> {
    check_interrupt()?;
    context.eval(Source::from_bytes(source.as_bytes()))
}
