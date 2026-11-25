//! Go `interface{}` values ([`GoValue`]), `json.Number` ([`Number`]) and
//! `json.RawMessage` ([`RawJson`]).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use super::decode::{unquote, DecodeState, Kind, Unmarshal};
use super::encode::{marshal_array, marshal_map, EncodeState, Marshal};
use super::error::{Error, Result};
use crate::fmt::quote_bytes;

/// A Go `interface{}` value.
///
/// Decoding produces `Nil`, `Bool`, `Float` (or `Number` with UseNumber),
/// `String`, `Array` and `Object` exactly like Go (`[]interface{}` and
/// `map[string]interface{}`). Go code that stores other values in an
/// interface (ints, typed slices, structs) uses `Int`/`Uint`/`Raw`/`Dyn`,
/// which encode like the Go value they stand for.
#[derive(Clone, Default)]
pub enum GoValue {
    /// A nil interface.
    #[default]
    Nil,
    Bool(bool),
    /// A float64.
    Float(f64),
    /// Any Go signed integer kind.
    Int(i64),
    /// Any Go unsigned integer kind.
    Uint(u64),
    /// A json.Number.
    Number(Number),
    String(String),
    /// A `[]interface{}` (non-nil).
    Array(Vec<GoValue>),
    /// A `map[string]interface{}` (non-nil).
    Object(BTreeMap<String, GoValue>),
    /// A json.RawMessage.
    Raw(RawJson),
    /// Any other Go value (a struct, a typed slice or map, a pointer...).
    Dyn(Arc<dyn Marshal + Send + Sync>),
}

impl GoValue {
    /// Wraps any marshalable value (Go: storing it in an interface).
    pub fn dynamic<T: Marshal + Send + Sync + 'static>(v: T) -> GoValue {
        GoValue::Dyn(Arc::new(v))
    }

    pub fn is_nil(&self) -> bool {
        matches!(self, GoValue::Nil)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            GoValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            GoValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            GoValue::Float(f) => Some(*f),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, GoValue>> {
        match self {
            GoValue::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut BTreeMap<String, GoValue>> {
        match self {
            GoValue::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&Vec<GoValue>> {
        match self {
            GoValue::Array(a) => Some(a),
            _ => None,
        }
    }

    /// Object member lookup (`v.(map[string]any)[key]`).
    pub fn get(&self, key: &str) -> Option<&GoValue> {
        self.as_object().and_then(|m| m.get(key))
    }

    /// Go `fmt.Sprint(v)` / `%v` for the decoded kinds: `<nil>`, `true`,
    /// floats like `%v`, strings verbatim, `[a b]`, `map[k:v]` (sorted).
    pub fn sprint(&self) -> String {
        let mut out = String::new();
        self.sprint_into(&mut out, true);
        out
    }

    fn sprint_into(&self, out: &mut String, top: bool) {
        match self {
            GoValue::Nil => out.push_str("<nil>"),
            GoValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            GoValue::Float(f) => out.push_str(&crate::fmt::v_float(*f)),
            GoValue::Int(i) => out.push_str(&i.to_string()),
            GoValue::Uint(u) => out.push_str(&u.to_string()),
            GoValue::Number(n) => out.push_str(&n.0),
            GoValue::String(s) => out.push_str(s),
            GoValue::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(' ');
                    }
                    item.sprint_into(out, false);
                }
                out.push(']');
            }
            GoValue::Object(m) => {
                out.push_str("map[");
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        out.push(' ');
                    }
                    out.push_str(k);
                    out.push(':');
                    v.sprint_into(out, false);
                }
                out.push(']');
            }
            GoValue::Raw(r) => {
                // %v of a []byte-kind value: [1 2 3].
                out.push('[');
                for (i, b) in r.as_bytes().iter().enumerate() {
                    if i > 0 {
                        out.push(' ');
                    }
                    out.push_str(&b.to_string());
                }
                out.push(']');
            }
            GoValue::Dyn(v) => {
                let _ = top;
                match super::marshal(v.as_ref()) {
                    Ok(b) => out.push_str(&String::from_utf8_lossy(&b)),
                    Err(_) => out.push_str("<?>"),
                }
            }
        }
    }
}

impl fmt::Debug for GoValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GoValue::Nil => f.write_str("Nil"),
            GoValue::Bool(b) => write!(f, "Bool({b})"),
            GoValue::Float(v) => write!(f, "Float({v:?})"),
            GoValue::Int(v) => write!(f, "Int({v})"),
            GoValue::Uint(v) => write!(f, "Uint({v})"),
            GoValue::Number(n) => write!(f, "Number({:?})", n.0),
            GoValue::String(s) => write!(f, "String({s:?})"),
            GoValue::Array(a) => f.debug_tuple("Array").field(a).finish(),
            GoValue::Object(m) => f.debug_tuple("Object").field(m).finish(),
            GoValue::Raw(r) => write!(f, "Raw({:?})", String::from_utf8_lossy(r.as_bytes())),
            GoValue::Dyn(v) => match super::marshal(v.as_ref()) {
                Ok(b) => write!(f, "Dyn({})", String::from_utf8_lossy(&b)),
                Err(e) => write!(f, "Dyn(<{e}>)"),
            },
        }
    }
}

impl PartialEq for GoValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (GoValue::Nil, GoValue::Nil) => true,
            (GoValue::Bool(a), GoValue::Bool(b)) => a == b,
            (GoValue::Float(a), GoValue::Float(b)) => a == b,
            (GoValue::Int(a), GoValue::Int(b)) => a == b,
            (GoValue::Uint(a), GoValue::Uint(b)) => a == b,
            (GoValue::Number(a), GoValue::Number(b)) => a == b,
            (GoValue::String(a), GoValue::String(b)) => a == b,
            (GoValue::Array(a), GoValue::Array(b)) => a == b,
            (GoValue::Object(a), GoValue::Object(b)) => a == b,
            (GoValue::Raw(a), GoValue::Raw(b)) => a == b,
            (GoValue::Dyn(a), GoValue::Dyn(b)) => {
                Arc::ptr_eq(a, b) || matches!((super::marshal(a.as_ref()), super::marshal(b.as_ref())), (Ok(x), Ok(y)) if x == y)
            }
            _ => false,
        }
    }
}

macro_rules! govalue_from {
    ($($t:ty => $variant:ident as $conv:ty),*) => {$(
        impl From<$t> for GoValue {
            fn from(v: $t) -> GoValue { GoValue::$variant(v as $conv) }
        }
    )*};
}
govalue_from!(
    i8 => Int as i64, i16 => Int as i64, i32 => Int as i64, i64 => Int as i64, isize => Int as i64,
    u8 => Uint as u64, u16 => Uint as u64, u32 => Uint as u64, u64 => Uint as u64, usize => Uint as u64,
    f64 => Float as f64
);

impl From<bool> for GoValue {
    fn from(v: bool) -> GoValue {
        GoValue::Bool(v)
    }
}

impl From<&str> for GoValue {
    fn from(v: &str) -> GoValue {
        GoValue::String(v.to_string())
    }
}

impl From<String> for GoValue {
    fn from(v: String) -> GoValue {
        GoValue::String(v)
    }
}

impl From<Vec<GoValue>> for GoValue {
    fn from(v: Vec<GoValue>) -> GoValue {
        GoValue::Array(v)
    }
}

impl From<BTreeMap<String, GoValue>> for GoValue {
    fn from(v: BTreeMap<String, GoValue>) -> GoValue {
        GoValue::Object(v)
    }
}

impl From<Number> for GoValue {
    fn from(v: Number) -> GoValue {
        GoValue::Number(v)
    }
}

impl From<RawJson> for GoValue {
    fn from(v: RawJson) -> GoValue {
        GoValue::Raw(v)
    }
}

impl Marshal for GoValue {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        match self {
            GoValue::Nil => {
                e.write_raw(b"null");
                Ok(())
            }
            GoValue::Bool(b) => b.marshal_json(e),
            GoValue::Float(f) => f.marshal_json(e),
            GoValue::Int(i) => i.marshal_json(e),
            GoValue::Uint(u) => u.marshal_json(e),
            GoValue::Number(n) => n.marshal_json(e),
            GoValue::String(s) => s.marshal_json(e),
            GoValue::Array(a) => marshal_array(a, e),
            GoValue::Object(m) => marshal_map(m.iter(), m.len(), e),
            GoValue::Raw(r) => r.marshal_json(e),
            GoValue::Dyn(v) => v.marshal_json(e),
        }
    }
    fn is_empty_value(&self) -> bool {
        self.is_nil()
    }
    fn is_zero_value(&self) -> bool {
        self.is_nil()
    }
}

impl Unmarshal for GoValue {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        match d.peek() {
            Kind::Array | Kind::Object => *self = d.value_interface(),
            Kind::Null => {
                d.literal();
                *self = GoValue::Nil;
            }
            Kind::Bool => *self = GoValue::Bool(d.literal()[0] == b't'),
            Kind::String => {
                let item = d.literal();
                *self = GoValue::String(unquote(item).unwrap_or(Cow::Borrowed("")).into_owned());
            }
            Kind::Number => {
                let item = d.literal();
                match d.convert_number(item) {
                    Ok(v) => *self = v,
                    Err(err) => d.save_error(err),
                }
            }
        }
        Ok(())
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("interface {}")
    }
}

/// Go `json.Number`: a number literal kept as text.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Number(pub String);

impl Number {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Go `Number.Float64` (strconv.ParseFloat).
    pub fn float64(&self) -> std::result::Result<f64, String> {
        super::decode::parse_go_float(&self.0, 64)
            .ok_or_else(|| format!("strconv.ParseFloat: parsing {}: invalid syntax", crate::fmt::quote(&self.0)))
    }

    /// Go `Number.Int64` (strconv.ParseInt). Error texts distinguish syntax
    /// and range like strconv.
    pub fn int64(&self) -> std::result::Result<i64, String> {
        match super::decode::parse_go_int(&self.0) {
            Some(v) => Ok(v),
            None => {
                let s = self.0.strip_prefix(['+', '-']).unwrap_or(&self.0);
                let kind = if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) {
                    "value out of range"
                } else {
                    "invalid syntax"
                };
                Err(format!("strconv.ParseInt: parsing {}: {kind}", crate::fmt::quote(&self.0)))
            }
        }
    }
}

impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Go `isValidNumber` (encode.go).
pub fn is_valid_number(s: &str) -> bool {
    let mut s = s.as_bytes();
    if s.is_empty() {
        return false;
    }
    if s[0] == b'-' {
        s = &s[1..];
        if s.is_empty() {
            return false;
        }
    }
    if s[0] == b'0' {
        s = &s[1..];
    } else if (b'1'..=b'9').contains(&s[0]) {
        s = &s[1..];
        while !s.is_empty() && s[0].is_ascii_digit() {
            s = &s[1..];
        }
    } else {
        return false;
    }
    if s.len() >= 2 && s[0] == b'.' && s[1].is_ascii_digit() {
        s = &s[2..];
        while !s.is_empty() && s[0].is_ascii_digit() {
            s = &s[1..];
        }
    }
    if s.len() >= 2 && (s[0] == b'e' || s[0] == b'E') {
        s = &s[1..];
        if s[0] == b'+' || s[0] == b'-' {
            s = &s[1..];
            if s.is_empty() {
                return false;
            }
        }
        while !s.is_empty() && s[0].is_ascii_digit() {
            s = &s[1..];
        }
    }
    s.is_empty()
}

impl Marshal for Number {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        let s = if self.0.is_empty() { "0" } else { self.0.as_str() };
        if !is_valid_number(s) {
            return Err(Error::Message(format!("json: invalid number literal {}", crate::fmt::quote(s))));
        }
        e.write_raw(s.as_bytes());
        Ok(())
    }
    fn marshal_json_quoted(&self, e: &mut EncodeState) -> Result<()> {
        let s = if self.0.is_empty() { "0" } else { self.0.as_str() };
        if !is_valid_number(s) {
            return Err(Error::Message(format!("json: invalid number literal {}", crate::fmt::quote(s))));
        }
        e.write_byte(b'"');
        e.write_raw(s.as_bytes());
        e.write_byte(b'"');
        Ok(())
    }
    fn is_empty_value(&self) -> bool {
        self.0.is_empty()
    }
    fn is_zero_value(&self) -> bool {
        self.0.is_empty()
    }
}

fn invalid_string_tag(item: &[u8], t: &str) -> Error {
    Error::Message(format!("json: invalid use of ,string struct tag, trying to unmarshal {} into {t}", quote_bytes(item)))
}

impl Unmarshal for Number {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        match d.peek() {
            Kind::Null => {
                d.literal();
            }
            Kind::Number => self.0 = String::from_utf8_lossy(d.literal()).into_owned(),
            Kind::String => {
                let item = d.literal();
                let s = unquote(item).unwrap_or(Cow::Borrowed(""));
                if !is_valid_number(&s) {
                    return Err(Error::Message(format!(
                        "json: invalid number literal, trying to unmarshal {} into Number",
                        quote_bytes(item)
                    )));
                }
                self.0 = s.into_owned();
            }
            k => d.mismatch(k, || Cow::Borrowed("json.Number")),
        }
        Ok(())
    }
    fn unmarshal_json_quoted(&mut self, d: &mut DecodeState<'_>, item: &[u8]) -> Result<()> {
        let t = d.type_name(|| Cow::Borrowed("json.Number"));
        if item.is_empty() {
            d.save_error(invalid_string_tag(item, &t));
            return Ok(());
        }
        match item[0] {
            b'n' => {
                if item != b"null" {
                    d.save_error(invalid_string_tag(item, &t));
                }
            }
            b't' | b'f' => d.save_error(invalid_string_tag(item, &t)),
            b'"' => {
                let s = match unquote(item) {
                    Some(s) => s,
                    None => return Err(invalid_string_tag(item, &t)),
                };
                if !is_valid_number(&s) {
                    return Err(Error::Message(format!(
                        "json: invalid number literal, trying to unmarshal {} into Number",
                        quote_bytes(item)
                    )));
                }
                self.0 = s.into_owned();
            }
            c if c == b'-' || c.is_ascii_digit() => self.0 = String::from_utf8_lossy(item).into_owned(),
            _ => return Err(invalid_string_tag(item, &t)),
        }
        Ok(())
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("json.Number")
    }
}

/// Go `json.RawMessage`: raw JSON text, passed through on encode (validated
/// and compacted like Go) and captured verbatim on decode. `None` is a nil
/// RawMessage (encodes as `null`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct RawJson(pub Option<Vec<u8>>);

impl RawJson {
    pub fn nil() -> RawJson {
        RawJson(None)
    }

    pub fn new(bytes: impl Into<Vec<u8>>) -> RawJson {
        RawJson(Some(bytes.into()))
    }

    pub fn is_nil(&self) -> bool {
        self.0.is_none()
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_deref().unwrap_or(&[])
    }

    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }
}

impl From<Vec<u8>> for RawJson {
    fn from(v: Vec<u8>) -> RawJson {
        RawJson(Some(v))
    }
}

impl From<&str> for RawJson {
    fn from(v: &str) -> RawJson {
        RawJson(Some(v.as_bytes().to_vec()))
    }
}

impl From<String> for RawJson {
    fn from(v: String) -> RawJson {
        RawJson(Some(v.into_bytes()))
    }
}

impl Marshal for RawJson {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        let b: &[u8] = match &self.0 {
            None => b"null",
            Some(b) => b,
        };
        e.write_marshaler_output(b, "json.RawMessage")
    }
    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
    fn is_zero_value(&self) -> bool {
        self.0.is_none()
    }
}

impl Unmarshal for RawJson {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        let raw = d.raw_value();
        self.0 = Some(raw.to_vec());
        Ok(())
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("json.RawMessage")
    }
}
