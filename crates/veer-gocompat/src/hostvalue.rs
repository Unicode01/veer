//! Port of internal/hostvalue/value.go: the value model of the plugin host
//! API bindings. Call arguments and results are JSON-shaped values,
//! host-built objects and host functions, converted with JavaScript's rules
//! (`String(v)`, `Boolean(v)`, `ToIntegerOrInfinity`, `Number(v)`); there
//! is no interpreter.
//!
//! Differences from the Go package (no caller depends on them):
//! - host functions return `Result<Value, Exception>` instead of panicking
//!   with an `*Exception`, and [`Value::to_object`] returns an error for
//!   undefined/null instead of panicking;
//! - a Go value other than `map[string]any`/`[]any`/scalars is wrapped as an
//!   opaque object ([`Value::opaque`]): it exports and marshals like the Go
//!   value, but Rust has no reflection, so `Get`/`Keys` on it see no fields;
//! - wrapping a [`GoValue`] map or array moves it into the object (Rust
//!   ownership), so later `set`/`delete` on the object do not show up in
//!   the caller's original value; clones of an [`Object`] share state like
//!   Go pointers do.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::json::{GoValue, Number};

/// A host function.
pub type Function = Arc<dyn Fn(FunctionCall) -> Result<Value, Exception> + Send + Sync>;

/// One call of a host function.
#[derive(Clone, Debug, Default)]
pub struct FunctionCall {
    pub this: Value,
    pub arguments: Vec<Value>,
}

impl FunctionCall {
    /// Argument `i`, or undefined.
    pub fn argument(&self, i: usize) -> Value {
        self.arguments.get(i).cloned().unwrap_or(Value::Undefined)
    }
}

/// One argument or result.
#[derive(Clone, Default)]
pub enum Value {
    #[default]
    Undefined,
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Object(Object),
}

/// A thrown host error; its message is what a caller reads.
#[derive(Clone)]
pub struct Exception {
    message: String,
    cause: Option<Arc<dyn std::error::Error + Send + Sync>>,
}

impl Exception {
    /// `Runtime.NewTypeError(format, args...)` with the message formatted.
    pub fn new(message: impl Into<String>) -> Exception {
        Exception { message: message.into(), cause: None }
    }

    /// `Runtime.NewGoError(err)`: the error's text, keeping the error as
    /// the cause.
    pub fn from_error<E: std::error::Error + Send + Sync + 'static>(err: E) -> Exception {
        Exception { message: err.to_string(), cause: Some(Arc::new(err)) }
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn cause(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        self.cause.as_deref()
    }
}

impl fmt::Display for Exception {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl fmt::Debug for Exception {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Exception({:?})", self.message)
    }
}

impl std::error::Error for Exception {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause.as_deref().map(|e| e as &(dyn std::error::Error + 'static))
    }
}

const TO_OBJECT_ERROR: &str = "Cannot convert undefined or null to object";

impl Value {
    /// Wraps a Go value with no JavaScript view (a struct, a typed slice or
    /// map): it exports as itself. `class` is "Array" for Go slices and
    /// arrays, "Object" otherwise.
    pub fn opaque(class: &'static str, v: GoValue) -> Value {
        Value::Object(Object::new(ObjectData::Opaque { class, value: v }))
    }

    /// A host function value.
    pub fn function(f: impl Fn(FunctionCall) -> Result<Value, Exception> + Send + Sync + 'static) -> Value {
        Value::Object(Object::new(ObjectData::Function(Arc::new(f))))
    }

    /// Go `IsUndefined` (a missing value counts too: use
    /// `Option<Value>::None` for Go's nil).
    pub fn is_undefined(&self) -> bool {
        matches!(self, Value::Undefined)
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    /// `Export()`: the Go value (as a [`GoValue`]).
    pub fn export(&self) -> GoValue {
        match self {
            Value::Undefined | Value::Null => GoValue::Nil,
            Value::Bool(b) => GoValue::Bool(*b),
            Value::Int(i) => GoValue::Int(*i),
            Value::Float(f) => GoValue::Float(*f),
            Value::String(s) => GoValue::String(s.clone()),
            Value::Object(o) => o.export(),
        }
    }

    /// `String()`: JavaScript's `String(value)`.
    pub fn string(&self) -> String {
        match self {
            Value::Undefined => "undefined".to_string(),
            Value::Null => "null".to_string(),
            Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            Value::Int(i) => i.to_string(),
            Value::Float(f) => format_number(*f),
            Value::String(s) => s.clone(),
            Value::Object(o) => o.string(),
        }
    }

    /// `ToBoolean()`: JavaScript's `Boolean(value)` (`"false"` is true).
    pub fn to_boolean(&self) -> bool {
        match self {
            Value::Undefined | Value::Null => false,
            Value::Bool(b) => *b,
            Value::Int(i) => *i != 0,
            Value::Float(f) => *f != 0.0 && !f.is_nan(),
            Value::String(s) => !s.is_empty(),
            Value::Object(_) => true,
        }
    }

    /// `ToInteger()`: ToIntegerOrInfinity with NaN as 0 and the infinities
    /// clamped to the int64 range.
    pub fn to_integer(&self) -> i64 {
        match self {
            Value::Undefined | Value::Null => 0,
            Value::Bool(b) => *b as i64,
            Value::Int(i) => *i,
            Value::Float(f) => float_to_integer(*f),
            Value::String(s) => float_to_integer(string_to_number(s)),
            Value::Object(o) => float_to_integer(o.to_float()),
        }
    }

    /// `ToFloat()`: JavaScript's `Number(value)`.
    pub fn to_float(&self) -> f64 {
        match self {
            Value::Undefined => f64::NAN,
            Value::Null => 0.0,
            Value::Bool(b) => *b as i64 as f64,
            Value::Int(i) => *i as f64,
            Value::Float(f) => *f,
            Value::String(s) => string_to_number(s),
            Value::Object(o) => o.to_float(),
        }
    }

    /// `ToObject()`: objects as themselves, primitives in a wrapper;
    /// undefined and null throw.
    pub fn to_object(&self) -> Result<Object, Exception> {
        let (class, value) = match self {
            Value::Undefined | Value::Null => return Err(Exception::new(TO_OBJECT_ERROR)),
            Value::Object(o) => return Ok(o.clone()),
            Value::Bool(_) => ("Boolean", self.clone()),
            Value::Int(_) | Value::Float(_) => ("Number", self.clone()),
            Value::String(_) => ("String", self.clone()),
        };
        Ok(Object::new(ObjectData::Primitive { class, value: Box::new(value) }))
    }

    /// `AssertFunction`: a callable for a host function value.
    pub fn as_function(&self) -> Option<Function> {
        match self {
            Value::Object(o) => match &*o.lock() {
                ObjectData::Function(f) => Some(f.clone()),
                _ => None,
            },
            _ => None,
        }
    }

    /// Calls a host function value (`AssertFunction` then the callable):
    /// `this` defaults to undefined.
    pub fn call(&self, this: Option<Value>, args: Vec<Value>) -> Option<Result<Value, Exception>> {
        let f = self.as_function()?;
        Some(f(FunctionCall { this: this.unwrap_or(Value::Undefined), arguments: args }))
    }
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Undefined => f.write_str("undefined"),
            Value::Null => f.write_str("null"),
            Value::Bool(b) => write!(f, "{b}"),
            Value::Int(i) => write!(f, "{i}"),
            Value::Float(v) => write!(f, "{v:?}"),
            Value::String(s) => write!(f, "{s:?}"),
            Value::Object(o) => write!(f, "[{} {:?}]", o.class_name(), o.export()),
        }
    }
}

/// `ToValue` of a Go value. Integral floats within ±2^53 (but not -0)
/// become integers, as in goja.
pub fn to_value(v: GoValue) -> Value {
    match v {
        GoValue::Nil => Value::Null,
        GoValue::Bool(b) => Value::Bool(b),
        GoValue::Float(f) => number_to_value(f),
        GoValue::Int(i) => Value::Int(i),
        GoValue::Uint(u) => uint_to_value(u),
        GoValue::Number(n) => number_value(&n),
        GoValue::String(s) => Value::String(s),
        GoValue::Array(a) => Value::Object(Object::new(ObjectData::Array(a))),
        GoValue::Object(m) => Value::Object(Object::new(ObjectData::Map(m))),
        GoValue::Raw(r) => Value::opaque("Array", GoValue::Raw(r)),
        GoValue::Dyn(d) => Value::opaque("Object", GoValue::Dyn(d)),
    }
}

fn number_value(n: &Number) -> Value {
    match crate::strconv::parse_float(&n.0, 64) {
        Ok(f) => number_to_value(f),
        Err(_) => Value::String(n.0.clone()),
    }
}

impl From<GoValue> for Value {
    fn from(v: GoValue) -> Value {
        to_value(v)
    }
}

macro_rules! value_from_int {
    ($($t:ty),*) => {$(
        impl From<$t> for Value {
            fn from(v: $t) -> Value { Value::Int(v as i64) }
        }
    )*};
}
value_from_int!(i8, i16, i32, i64, isize, u8, u16, u32);

impl From<u64> for Value {
    fn from(v: u64) -> Value {
        uint_to_value(v)
    }
}

impl From<usize> for Value {
    fn from(v: usize) -> Value {
        uint_to_value(v as u64)
    }
}

impl From<f64> for Value {
    fn from(v: f64) -> Value {
        number_to_value(v)
    }
}

impl From<f32> for Value {
    fn from(v: f32) -> Value {
        number_to_value(v as f64)
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Value {
        Value::Bool(v)
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Value {
        Value::String(v.to_string())
    }
}

impl From<String> for Value {
    fn from(v: String) -> Value {
        Value::String(v)
    }
}

impl From<Object> for Value {
    fn from(v: Object) -> Value {
        Value::Object(v)
    }
}

impl<T: Into<Value>> From<Option<T>> for Value {
    /// `None` is a Go nil (null).
    fn from(v: Option<T>) -> Value {
        match v {
            Some(v) => v.into(),
            None => Value::Null,
        }
    }
}

fn uint_to_value(v: u64) -> Value {
    if v > i64::MAX as u64 {
        Value::Float(v as f64)
    } else {
        Value::Int(v as i64)
    }
}

fn number_to_value(v: f64) -> Value {
    const LIMIT: f64 = (1u64 << 53) as f64;
    if v == v.trunc() && (-LIMIT..=LIMIT).contains(&v) && !(v == 0.0 && v.is_sign_negative()) {
        Value::Int(v as i64)
    } else {
        Value::Float(v)
    }
}

fn float_to_integer(v: f64) -> i64 {
    if v.is_nan() {
        0
    } else if v >= i64::MAX as f64 {
        i64::MAX
    } else if v <= i64::MIN as f64 {
        i64::MIN
    } else {
        v.trunc() as i64
    }
}

fn is_js_whitespace(r: char) -> bool {
    matches!(
        r,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2028}' | '\u{2029}' | '\u{202f}'
            | '\u{205f}' | '\u{3000}' | '\u{feff}'
    ) || ('\u{2000}'..='\u{200a}').contains(&r)
}

/// JavaScript's `Number(string)`.
pub fn string_to_number(text: &str) -> f64 {
    let text = text.trim_matches(is_js_whitespace);
    if text.is_empty() {
        return 0.0;
    }
    match text {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    let b = text.as_bytes();
    if b.len() > 2 && b[0] == b'0' {
        let base = match b[1] {
            b'x' | b'X' => 16,
            b'o' | b'O' => 8,
            b'b' | b'B' => 2,
            _ => 0,
        };
        if base != 0 {
            return match crate::strconv::parse_uint(&text[2..], base, 64) {
                Ok(n) if !text.contains('_') => n as f64,
                _ => f64::NAN,
            };
        }
    }
    if !b.iter().all(|&c| c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-')) {
        return f64::NAN;
    }
    match crate::strconv::parse_float(text, 64) {
        Ok(f) => f,
        Err(e) if e.kind == crate::strconv::NumErrorKind::Range => {
            if text.starts_with('-') {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }
        }
        Err(_) => f64::NAN,
    }
}

/// JavaScript's `Number.prototype.toString()`.
pub fn format_number(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    if value == 0.0 {
        return "0".to_string();
    }
    let abs = value.abs();
    if !(1e-6..1e21).contains(&abs) {
        let text = crate::fmt::format_float(value, b'e', -1, 64);
        let (mantissa, exponent) = text.split_once('e').expect("exponent");
        let (sign, digits) = exponent.split_at(1);
        let digits = digits.trim_start_matches('0');
        return format!("{mantissa}e{sign}{}", if digits.is_empty() { "0" } else { digits });
    }
    crate::fmt::format_float(value, b'f', -1, 64)
}

enum ObjectData {
    /// Built by the host (`NewObject` then `Set`): insertion-ordered keys.
    Plain { keys: Vec<String>, props: HashMap<String, Value> },
    Function(Function),
    /// A wrapped `map[string]any`.
    Map(BTreeMap<String, GoValue>),
    /// A wrapped `[]any`.
    Array(Vec<GoValue>),
    /// A primitive wrapper from `ToObject`.
    Primitive { class: &'static str, value: Box<Value> },
    /// Any other Go value.
    Opaque { class: &'static str, value: GoValue },
}

/// A host-built object, a host function, a wrapped Go map or slice, or a
/// primitive wrapper. Clones share the object, like Go's `*Object`.
#[derive(Clone)]
pub struct Object(Arc<Mutex<ObjectData>>);

fn array_index(name: &str) -> Option<usize> {
    if name.is_empty() || (name.len() > 1 && name.starts_with('0')) {
        return None;
    }
    crate::strconv::atoi(name).ok().and_then(|i| usize::try_from(i).ok())
}

impl Object {
    fn new(data: ObjectData) -> Object {
        Object(Arc::new(Mutex::new(data)))
    }

    fn lock(&self) -> MutexGuard<'_, ObjectData> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether two handles are the same object.
    pub fn same(&self, other: &Object) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// "Object", "Array", "Function", or the primitive wrapper's class.
    pub fn class_name(&self) -> &'static str {
        match &*self.lock() {
            ObjectData::Plain { .. } | ObjectData::Map(_) => "Object",
            ObjectData::Function(_) => "Function",
            ObjectData::Array(_) => "Array",
            ObjectData::Primitive { class, .. } | ObjectData::Opaque { class, .. } => class,
        }
    }

    /// `Export()`.
    pub fn export(&self) -> GoValue {
        match &*self.lock() {
            ObjectData::Function(_) => GoValue::dynamic(UnsupportedFunction),
            ObjectData::Map(m) => GoValue::Object(m.clone()),
            ObjectData::Array(a) => GoValue::Array(a.clone()),
            ObjectData::Opaque { value, .. } => value.clone(),
            ObjectData::Primitive { value, .. } => value.export(),
            ObjectData::Plain { keys, props } => {
                GoValue::Object(keys.iter().map(|k| (k.clone(), props[k].export())).collect())
            }
        }
    }

    fn string(&self) -> String {
        let length = {
            let data = self.lock();
            match &*data {
                ObjectData::Primitive { value, .. } => return value.string(),
                ObjectData::Function(_) => return "function () { [native code] }".to_string(),
                _ => {}
            }
            if self.class_is_array(&data) {
                Some(self.length_locked(&data))
            } else {
                None
            }
        };
        match length {
            Some(n) => (0..n)
                .map(|i| match self.get(&i.to_string()) {
                    Some(item) if !item.is_undefined() && !item.is_null() => item.string(),
                    _ => String::new(),
                })
                .collect::<Vec<_>>()
                .join(","),
            None => "[object Object]".to_string(),
        }
    }

    fn class_is_array(&self, data: &ObjectData) -> bool {
        matches!(data, ObjectData::Array(_) | ObjectData::Opaque { class: "Array", .. })
    }

    fn length_locked(&self, data: &ObjectData) -> usize {
        match data {
            ObjectData::Array(a) => a.len(),
            ObjectData::Opaque { value: GoValue::Raw(r), .. } => r.len(),
            ObjectData::Plain { props, .. } => match props.get("length") {
                Some(v) => v.to_integer().max(0) as usize,
                None => 0,
            },
            _ => 0,
        }
    }

    pub fn to_float(&self) -> f64 {
        let (is_array, n) = {
            let data = self.lock();
            if let ObjectData::Primitive { value, .. } = &*data {
                return value.to_float();
            }
            (self.class_is_array(&data), self.length_locked(&data))
        };
        if is_array {
            match n {
                0 => return 0.0,
                1 => {
                    if let Some(item) = self.get("0") {
                        return string_to_number(&item.string());
                    }
                }
                _ => {}
            }
        }
        f64::NAN
    }

    pub fn to_integer(&self) -> i64 {
        float_to_integer(self.to_float())
    }

    /// `Get(name)`: the property, or `None` when the object has none.
    pub fn get(&self, name: &str) -> Option<Value> {
        match &*self.lock() {
            ObjectData::Plain { props, .. } => props.get(name).cloned(),
            ObjectData::Map(m) => m.get(name).cloned().map(to_value),
            ObjectData::Array(a) => {
                if name == "length" {
                    return Some(Value::Int(a.len() as i64));
                }
                array_index(name).and_then(|i| a.get(i)).cloned().map(to_value)
            }
            ObjectData::Opaque { value: GoValue::Raw(r), .. } => {
                if name == "length" {
                    return Some(Value::Int(r.len() as i64));
                }
                array_index(name).and_then(|i| r.as_bytes().get(i)).map(|b| Value::Int(*b as i64))
            }
            _ => None,
        }
    }

    /// `Set(name, value)`. On a wrapped map it stores the exported value.
    pub fn set(&self, name: &str, value: impl Into<Value>) -> Result<(), String> {
        let value = value.into();
        let mut data = self.lock();
        match &mut *data {
            ObjectData::Map(m) => {
                m.insert(name.to_string(), value.export());
                Ok(())
            }
            ObjectData::Array(_) => Err(format!("cannot set property {name} of a []interface {{}}")),
            ObjectData::Opaque { .. } => Err(format!("cannot set property {name} of a Go value")),
            ObjectData::Function(_) => Err(format!("cannot set property {name} of a Function")),
            ObjectData::Primitive { class, .. } => Err(format!("cannot set property {name} of a {class}")),
            ObjectData::Plain { keys, props } => {
                if !props.contains_key(name) {
                    keys.push(name.to_string());
                }
                props.insert(name.to_string(), value);
                Ok(())
            }
        }
    }

    /// `Delete(name)`.
    pub fn delete(&self, name: &str) -> Result<(), String> {
        let mut data = self.lock();
        match &mut *data {
            ObjectData::Map(m) => {
                m.remove(name);
                Ok(())
            }
            ObjectData::Array(_) => Err(format!("cannot delete property {name} of a []interface {{}}")),
            ObjectData::Opaque { .. } => Err(format!("cannot delete property {name} of a Go value")),
            ObjectData::Plain { keys, props } => {
                if props.remove(name).is_some() {
                    keys.retain(|k| k != name);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// `Keys()`: insertion order for host-built objects, sorted for maps,
    /// indexes for arrays.
    pub fn keys(&self) -> Vec<String> {
        match &*self.lock() {
            ObjectData::Plain { keys, .. } => keys.clone(),
            ObjectData::Map(m) => m.keys().cloned().collect(),
            ObjectData::Array(a) => (0..a.len()).map(|i| i.to_string()).collect(),
            ObjectData::Opaque { value: GoValue::Raw(r), .. } => (0..r.len()).map(|i| i.to_string()).collect(),
            _ => Vec::new(),
        }
    }
}

impl fmt::Debug for Object {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{} {:?}]", self.class_name(), self.export())
    }
}

/// What `Export` of a host function marshals to: Go's json.Marshal of a
/// func fails with "json: unsupported type".
struct UnsupportedFunction;

impl crate::json::Marshal for UnsupportedFunction {
    fn marshal_json(&self, _e: &mut crate::json::EncodeState) -> crate::json::Result<()> {
        Err(crate::json::Error::UnsupportedType("hostvalue.Function".to_string()))
    }
    fn is_zero_value(&self) -> bool {
        false
    }
}

/// The global host API objects (`Runtime`).
#[derive(Default)]
pub struct Runtime {
    globals: HashMap<String, Value>,
    names: Vec<String>,
}

impl Runtime {
    pub fn new() -> Runtime {
        Runtime::default()
    }

    /// `NewObject()`.
    pub fn new_object(&self) -> Object {
        Object::new(ObjectData::Plain { keys: Vec::new(), props: HashMap::new() })
    }

    /// `Set(name, value)` of a global.
    pub fn set(&mut self, name: &str, value: impl Into<Value>) {
        if !self.globals.contains_key(name) {
            self.names.push(name.to_string());
        }
        self.globals.insert(name.to_string(), value.into());
    }

    /// `Get(name)`: a global, or `None`.
    pub fn get(&self, name: &str) -> Option<Value> {
        self.globals.get(name).cloned()
    }

    /// `GlobalNames()`: in the order they were set.
    pub fn global_names(&self) -> Vec<String> {
        self.names.clone()
    }
}

/// A new host-built object (`Runtime.NewObject` without a runtime).
pub fn new_object() -> Object {
    Object::new(ObjectData::Plain { keys: Vec::new(), props: HashMap::new() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arr(items: Vec<GoValue>) -> GoValue {
        GoValue::Array(items)
    }

    #[test]
    fn conversions_follow_javascript() {
        let cases: Vec<(GoValue, &str, bool, i64)> = vec![
            (GoValue::Nil, "null", false, 0),
            (GoValue::Bool(true), "true", true, 1),
            (GoValue::Bool(false), "false", false, 0),
            (GoValue::Int(42), "42", true, 42),
            (GoValue::Float(42.0), "42", true, 42),
            (GoValue::Float(1.5), "1.5", true, 1),
            (GoValue::Float(-1.5), "-1.5", true, -1),
            (GoValue::Float(1e21), "1e+21", true, i64::MAX),
            (GoValue::Float(1.5e-7), "1.5e-7", true, 0),
            (GoValue::Float(f64::NAN), "NaN", false, 0),
            (GoValue::Float(f64::INFINITY), "Infinity", true, i64::MAX),
            ("".into(), "", false, 0),
            (" 12 ".into(), " 12 ", true, 12),
            ("0x10".into(), "0x10", true, 16),
            ("1e3".into(), "1e3", true, 1000),
            ("12px".into(), "12px", true, 0),
            ("inf".into(), "inf", true, 0),
            (GoValue::Object([("a".to_string(), GoValue::Int(1))].into_iter().collect()), "[object Object]", true, 0),
            (arr(vec![GoValue::Int(1), "x".into()]), "1,x", true, 0),
            (arr(vec!["7".into()]), "7", true, 7),
        ];
        for (input, s, boolean, integer) in cases {
            let v = to_value(input.clone());
            assert_eq!(v.string(), s, "String({input:?})");
            assert_eq!(v.to_boolean(), boolean, "ToBoolean({input:?})");
            assert_eq!(v.to_integer(), integer, "ToInteger({input:?})");
        }
        assert!(Value::Undefined.is_undefined() && !Value::Null.is_undefined() && Value::Null.is_null());
        assert_eq!(Value::Undefined.string(), "undefined");
        assert!(Value::Undefined.to_float().is_nan());
    }

    /// Integral numbers export as int64, as goja's did; others as float64.
    #[test]
    fn numbers_export_like_goja() {
        assert_eq!(to_value(GoValue::Float(3.0)).export(), GoValue::Int(3));
        assert_eq!(to_value(GoValue::Float(3.25)).export(), GoValue::Float(3.25));
        let neg_zero = to_value(GoValue::Float(-0.0)).export();
        assert!(matches!(neg_zero, GoValue::Float(f) if f == 0.0 && f.is_sign_negative()));
        assert_eq!(to_value(GoValue::Uint(u64::MAX)).export(), GoValue::Float(u64::MAX as f64));
        assert_eq!(to_value(GoValue::Number(Number("12".into()))).export(), GoValue::Int(12));
        assert_eq!(to_value(GoValue::Number(Number("x".into()))).export(), GoValue::String("x".into()));
    }

    #[test]
    fn objects_wrap_and_build() {
        let data: BTreeMap<String, GoValue> = [
            ("name".to_string(), GoValue::from("eth0")),
            ("mtu".to_string(), GoValue::Float(1500.0)),
            ("tags".to_string(), arr(vec!["a".into(), "b".into()])),
            ("none".to_string(), GoValue::Nil),
        ]
        .into_iter()
        .collect();
        let object = to_value(GoValue::Object(data)).to_object().unwrap();
        assert_eq!(object.class_name(), "Object");
        assert_eq!(object.get("name").unwrap().string(), "eth0");
        assert_eq!(object.get("mtu").unwrap().export(), GoValue::Int(1500));
        assert!(object.get("missing").is_none(), "a missing property must be None, as in goja");
        assert!(object.get("none").unwrap().is_null(), "a JSON null property is null");
        let tags = object.get("tags").unwrap().to_object().unwrap();
        assert_eq!(tags.class_name(), "Array");
        assert_eq!(tags.get("length").unwrap().to_integer(), 2);
        assert_eq!(tags.get("1").unwrap().string(), "b");
        assert!(tags.get("2").is_none());
        assert_eq!(object.keys(), vec!["mtu", "name", "none", "tags"], "map keys sorted");

        let built = new_object();
        built.set("z", 1).unwrap();
        built.set("a", GoValue::Object([("x".to_string(), GoValue::Bool(true))].into_iter().collect())).unwrap();
        built.set("z", 2).unwrap();
        assert_eq!(built.keys(), vec!["z", "a"], "insertion order");
        let exported = built.export();
        assert_eq!(exported.get("z"), Some(&GoValue::Int(2)));
        assert_eq!(exported.get("a").and_then(|a| a.get("x")), Some(&GoValue::Bool(true)));
        built.delete("z").unwrap();
        assert!(built.get("z").is_none() && built.keys().len() == 1);
        assert_eq!(Value::Null.to_object().unwrap_err().message(), "Cannot convert undefined or null to object");
        assert_eq!(Value::from(3).to_object().unwrap().class_name(), "Number");
    }

    #[test]
    fn functions_and_exceptions() {
        let mut r = Runtime::new();
        let api = r.new_object();
        api.set(
            "echo",
            Value::function(|call| {
                if call.arguments.is_empty() {
                    return Err(Exception::new(format!("echo: {} is required", "value")));
                }
                Ok(call.argument(0))
            }),
        )
        .unwrap();
        r.set("api", api);
        let echo = r.get("api").unwrap().to_object().unwrap().get("echo").unwrap();
        let result = echo.call(None, vec!["hi".into()]).unwrap().unwrap();
        assert_eq!(result.string(), "hi");
        assert_eq!(echo.call(None, vec![]).unwrap().unwrap_err().to_string(), "echo: value is required");
        assert!(Value::from("not a function").call(None, vec![]).is_none());
        let cause = std::io::Error::other("disk full");
        let e = Exception::from_error(cause);
        assert_eq!(e.to_string(), "disk full");
        assert!(e.cause().is_some());
        assert_eq!(r.global_names(), vec!["api"]);
        assert_eq!(echo.to_object().unwrap().class_name(), "Function");
        assert!(crate::json::marshal(&echo.export()).is_err());
    }
}
