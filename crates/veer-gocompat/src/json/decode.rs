//! Port of encoding/json decode.go: the [`Unmarshal`] trait, the decode
//! state with Go's error context and saved-error rules, and impls for Rust
//! primitives and std containers.
//!
//! Go semantics kept:
//! - the whole input is syntax-checked first (SyntaxError, nothing assigned);
//! - type mismatches are saved (the first one is returned at the end) and
//!   decoding goes on, so other fields are still filled;
//! - errors from custom unmarshalers (time.Time, `,string` misuse) abort;
//! - `null` leaves bools, numbers, strings and structs unchanged and sets
//!   pointers, slices, maps and interfaces to nil;
//! - object keys match fields exactly first, then case-insensitively (Go's
//!   fold), duplicate keys: last wins;
//! - decoding into an existing struct/slice merges like Go (slice elements
//!   are decoded into the existing elements, map values are fresh).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, Hash};
use std::sync::OnceLock;

use super::encode::MapKey;
use super::error::{Error, Result};
use super::scanner::{check_valid, Scanner};
use crate::fmt::quote_bytes;
use crate::unicode::{append_rune, decode_rune, RUNE_ERROR};

/// The JSON kind of the next value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
}

impl Kind {
    /// The `Value` text of an UnmarshalTypeError for this kind.
    pub fn value_name(self) -> &'static str {
        match self {
            Kind::Null => "null",
            Kind::Bool => "bool",
            Kind::Number => "number",
            Kind::String => "string",
            Kind::Array => "array",
            Kind::Object => "object",
        }
    }
}

/// One field of a struct type, in Go's field order after embedding and
/// dominance rules.
#[derive(Debug)]
pub struct FieldDesc {
    /// The JSON name.
    pub name: &'static str,
    /// Go field names of the embedded structs the field is promoted
    /// through (used in error paths), outermost first.
    pub embed_path: &'static [&'static str],
}

impl FieldDesc {
    pub const fn new(name: &'static str) -> FieldDesc {
        FieldDesc { name, embed_path: &[] }
    }

    pub const fn embedded(name: &'static str, embed_path: &'static [&'static str]) -> FieldDesc {
        FieldDesc { name, embed_path }
    }
}

struct FieldIndex {
    exact: HashMap<&'static [u8], usize>,
    folded: HashMap<Vec<u8>, usize>,
}

/// The field table of a struct type (Go `structFields`).
pub struct StructFields {
    /// `reflect.Type.String()`, e.g. "app.Config".
    pub type_name: &'static str,
    /// `reflect.Type.Name()`, e.g. "Config" ("" for an anonymous struct).
    pub struct_name: &'static str,
    pub fields: &'static [FieldDesc],
    index: OnceLock<FieldIndex>,
}

impl StructFields {
    pub const fn new(type_name: &'static str, struct_name: &'static str, fields: &'static [FieldDesc]) -> StructFields {
        StructFields { type_name, struct_name, fields, index: OnceLock::new() }
    }

    fn index(&self) -> &FieldIndex {
        self.index.get_or_init(|| {
            let mut exact = HashMap::with_capacity(self.fields.len());
            let mut folded = HashMap::with_capacity(self.fields.len());
            for (i, f) in self.fields.iter().enumerate() {
                exact.insert(f.name.as_bytes(), i);
                folded.entry(crate::unicode::fold_name(f.name.as_bytes())).or_insert(i);
            }
            FieldIndex { exact, folded }
        })
    }

    /// Go's lookup: exact name first, then the folded name.
    pub fn lookup(&self, key: &[u8]) -> Option<usize> {
        let index = self.index();
        if let Some(&i) = index.exact.get(key) {
            return Some(i);
        }
        index.folded.get(&crate::unicode::fold_name(key)).copied()
    }
}

/// A Go value that `encoding/json` can unmarshal into.
pub trait Unmarshal {
    /// Decodes the next JSON value into `self` (Go's `d.value(v)`), consuming
    /// exactly one value.
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()>;

    /// Decodes a field tagged `,string`: `item` is the content of the JSON
    /// string (Go `literalStore(item, v, true)`). Only bool, numbers and
    /// strings support it.
    fn unmarshal_json_quoted(&mut self, d: &mut DecodeState<'_>, item: &[u8]) -> Result<()> {
        let _ = item;
        let _ = d;
        Ok(())
    }

    /// `reflect.Type.String()` of the Go type, for error messages.
    fn go_type_name() -> Cow<'static, str>
    where
        Self: Sized;

    /// Decodes a JSON string into a slice of this element type. `u8`
    /// overrides it for base64 `[]byte`; others report a type error.
    #[doc(hidden)]
    fn unmarshal_slice_from_string(items: &mut Vec<Self>, d: &mut DecodeState<'_>, raw: &[u8]) -> Result<bool>
    where
        Self: Sized,
    {
        let _ = (items, d, raw);
        Ok(false)
    }
}

/// The state of one Unmarshal/Decode call (Go `decodeState`).
pub struct DecodeState<'a> {
    data: &'a [u8],
    off: usize,
    saved_error: Option<Error>,
    ctx_struct: Option<&'static str>,
    ctx_fields: Vec<&'static str>,
    declared: Option<&'static str>,
    use_number: bool,
    disallow_unknown_fields: bool,
}

impl<'a> DecodeState<'a> {
    /// A decoder over already validated JSON text.
    pub(crate) fn new(data: &'a [u8], use_number: bool, disallow_unknown_fields: bool) -> DecodeState<'a> {
        DecodeState {
            data,
            off: 0,
            saved_error: None,
            ctx_struct: None,
            ctx_fields: Vec::new(),
            declared: None,
            use_number,
            disallow_unknown_fields,
        }
    }

    /// Go `d.unmarshal(v)` after checkValid.
    pub(crate) fn run<T: Unmarshal + ?Sized>(mut self, v: &mut T) -> Result<()> {
        self.ws();
        if let Err(err) = v.unmarshal_json(&mut self) {
            return Err(self.add_error_context(err));
        }
        match self.saved_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub fn use_number(&self) -> bool {
        self.use_number
    }

    pub fn disallow_unknown_fields(&self) -> bool {
        self.disallow_unknown_fields
    }

    fn ws(&mut self) {
        while self.off < self.data.len() && super::scanner::is_space(self.data[self.off]) {
            self.off += 1;
        }
    }

    /// The kind of the next value.
    pub fn peek(&mut self) -> Kind {
        self.ws();
        match self.data.get(self.off) {
            Some(b'{') => Kind::Object,
            Some(b'[') => Kind::Array,
            Some(b'"') => Kind::String,
            Some(b't') | Some(b'f') => Kind::Bool,
            Some(b'n') => Kind::Null,
            _ => Kind::Number,
        }
    }

    /// Offset of the next value (Go `readIndex`-like, for error offsets).
    pub fn offset(&self) -> i64 {
        self.off as i64
    }

    /// Consumes a literal (string with quotes, number, true, false, null)
    /// and returns its bytes (Go `rescanLiteral`).
    pub fn literal(&mut self) -> &'a [u8] {
        self.ws();
        let data = self.data;
        let start = self.off;
        let mut i = start + 1;
        match data[start] {
            b'"' => {
                while i < data.len() {
                    match data[i] {
                        b'\\' => i += 1,
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => {}
                    }
                    i += 1;
                }
            }
            b'0'..=b'9' | b'-' => {
                while i < data.len() && matches!(data[i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                    i += 1;
                }
            }
            b't' | b'n' => i += 3,
            b'f' => i += 4,
            _ => {}
        }
        let i = i.min(data.len());
        self.off = i;
        &data[start..i]
    }

    /// Consumes the next value and returns its raw bytes (what Go passes to
    /// an UnmarshalJSON method).
    pub fn raw_value(&mut self) -> &'a [u8] {
        self.ws();
        let start = self.off;
        self.skip();
        &self.data[start..self.off]
    }

    /// Consumes the next value (Go `d.skip()`).
    pub fn skip(&mut self) {
        self.ws();
        let data = self.data;
        match data.get(self.off) {
            Some(b'{') | Some(b'[') => {
                let mut depth = 0usize;
                let mut i = self.off;
                while i < data.len() {
                    match data[i] {
                        b'"' => {
                            i += 1;
                            while i < data.len() {
                                match data[i] {
                                    b'\\' => i += 1,
                                    b'"' => break,
                                    _ => {}
                                }
                                i += 1;
                            }
                        }
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth -= 1;
                            if depth == 0 {
                                i += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
                self.off = i.min(data.len());
            }
            Some(_) => {
                self.literal();
            }
            None => {}
        }
    }

    /// Consumes a value of kind `k` that will not be stored.
    fn consume(&mut self, k: Kind) {
        match k {
            Kind::Array | Kind::Object => self.skip(),
            _ => {
                self.literal();
            }
        }
    }

    /// Go `addErrorContext`.
    fn add_error_context(&self, mut err: Error) -> Error {
        if self.ctx_struct.is_some() || !self.ctx_fields.is_empty() {
            if let Error::UnmarshalType { struct_name, field, .. } = &mut err {
                *struct_name = self.ctx_struct.unwrap_or("").to_string();
                let mut stack: Vec<&str> = self.ctx_fields.clone();
                let own = std::mem::take(field);
                if !own.is_empty() {
                    stack.push(&own);
                    *field = stack.join(".");
                } else {
                    *field = stack.join(".");
                }
            }
        }
        err
    }

    /// Go `saveError`: keeps the first error, with the current context.
    pub fn save_error(&mut self, err: Error) {
        if self.saved_error.is_none() {
            self.saved_error = Some(self.add_error_context(err));
        }
    }

    /// The Go type name to report for the value being decoded: the declared
    /// type of the enclosing field (Go `int` vs `int64` etc.) when known,
    /// else `default`.
    pub fn type_name(&self, default: impl FnOnce() -> Cow<'static, str>) -> Cow<'static, str> {
        match self.declared {
            Some(t) => Cow::Borrowed(t),
            None => default(),
        }
    }

    /// The declared type string of the value being decoded, if a field
    /// declaration provided one.
    pub fn declared(&self) -> Option<&'static str> {
        self.declared
    }

    /// Runs `f` with `declared` as the declared Go type of the next value.
    pub fn with_declared<R>(&mut self, declared: Option<&'static str>, f: impl FnOnce(&mut Self) -> R) -> R {
        let saved = std::mem::replace(&mut self.declared, declared);
        let r = f(self);
        self.declared = saved;
        r
    }

    /// Saves an UnmarshalTypeError for the current value.
    pub fn save_type_error(&mut self, value: impl Into<String>, type_name: Cow<'static, str>) {
        let offset = self.off as i64;
        self.save_type_error_at(value, type_name, offset);
    }

    pub(crate) fn save_type_error_at(&mut self, value: impl Into<String>, type_name: Cow<'static, str>, offset: i64) {
        self.save_error(Error::UnmarshalType {
            value: value.into(),
            type_name: type_name.into_owned(),
            offset,
            struct_name: String::new(),
            field: String::new(),
        });
    }

    /// Consumes a value of the wrong kind and saves the type error
    /// (`value_name` of the kind, the declared or default type name).
    pub fn mismatch(&mut self, k: Kind, default: impl FnOnce() -> Cow<'static, str>) {
        let t = self.type_name(default);
        let offset = self.off as i64;
        self.consume(k);
        self.save_type_error_at(k.value_name(), t, offset);
    }

    /// Iterates the elements of the array at the current position; `f`
    /// must consume exactly one value per call. Returns the element count.
    pub fn array_each(&mut self, mut f: impl FnMut(&mut Self, usize) -> Result<()>) -> Result<usize> {
        self.ws();
        debug_assert_eq!(self.data[self.off], b'[');
        self.off += 1;
        self.ws();
        if self.data[self.off] == b']' {
            self.off += 1;
            return Ok(0);
        }
        let mut i = 0;
        loop {
            self.ws();
            f(self, i)?;
            i += 1;
            self.ws();
            match self.data[self.off] {
                b',' => self.off += 1,
                _ => {
                    self.off += 1; // ']'
                    break;
                }
            }
        }
        Ok(i)
    }

    /// Iterates the members of the object at the current position: `f`
    /// gets the unquoted key and its offset and must consume the value.
    pub fn object_each(&mut self, mut f: impl FnMut(&mut Self, Cow<'a, str>, i64) -> Result<()>) -> Result<()> {
        self.ws();
        debug_assert_eq!(self.data[self.off], b'{');
        self.off += 1;
        self.ws();
        if self.data[self.off] == b'}' {
            self.off += 1;
            return Ok(());
        }
        loop {
            self.ws();
            let key_off = self.off as i64;
            let item = self.literal();
            let key = unquote(item).unwrap_or(Cow::Borrowed(""));
            self.ws();
            self.off += 1; // ':'
            self.ws();
            f(self, key, key_off)?;
            self.ws();
            match self.data[self.off] {
                b',' => self.off += 1,
                _ => {
                    self.off += 1; // '}'
                    break;
                }
            }
        }
        Ok(())
    }

    /// Decodes an object into a struct with the given field table (Go
    /// `d.object` for a struct). `f(d, i)` decodes field `i` (use
    /// [`DecodeState::field`] / [`DecodeState::field_quoted`]).
    pub fn decode_struct(
        &mut self,
        fields: &'static StructFields,
        mut f: impl FnMut(&mut Self, usize) -> Result<()>,
    ) -> Result<()> {
        match self.peek() {
            Kind::Object => {}
            Kind::Null => {
                self.literal();
                return Ok(());
            }
            k => {
                self.mismatch(k, || Cow::Borrowed(fields.type_name));
                return Ok(());
            }
        }
        let orig_struct = self.ctx_struct;
        let orig_len = self.ctx_fields.len();
        self.object_each(|d, key, _| {
            match fields.lookup(key.as_bytes()) {
                Some(i) => {
                    let desc = &fields.fields[i];
                    d.ctx_fields.extend_from_slice(desc.embed_path);
                    d.ctx_struct = Some(fields.struct_name);
                    d.ctx_fields.push(desc.name);
                    f(d, i)?;
                }
                None => {
                    if d.disallow_unknown_fields {
                        d.save_error(Error::Message(format!("json: unknown field {}", quote_bytes(key.as_bytes()))));
                    }
                    d.skip();
                }
            }
            d.ctx_fields.truncate(orig_len);
            d.ctx_struct = orig_struct;
            Ok(())
        })
    }

    /// Decodes a struct field of declared Go type `go_type`.
    pub fn field<T: Unmarshal + ?Sized>(&mut self, v: &mut T, go_type: Option<&'static str>) -> Result<()> {
        self.with_declared(go_type, |d| v.unmarshal_json(d))
    }

    /// Decodes a struct field tagged `,string` (Go `valueQuoted` then
    /// `literalStore(item, v, true)`).
    pub fn field_quoted<T: Unmarshal>(&mut self, v: &mut T, go_type: Option<&'static str>) -> Result<()> {
        self.with_declared(go_type, |d| {
            let k = d.peek();
            match k {
                Kind::Array | Kind::Object => {
                    d.skip();
                    let t = d.type_name(T::go_type_name);
                    d.save_error(Error::Message(format!(
                        "json: invalid use of ,string struct tag, trying to unmarshal unquoted value into {t}"
                    )));
                    Ok(())
                }
                Kind::Null => v.unmarshal_json(d),
                Kind::String => {
                    let item = d.literal();
                    let s = unquote(item).unwrap_or(Cow::Borrowed(""));
                    v.unmarshal_json_quoted(d, s.as_bytes())
                }
                Kind::Number => {
                    let item = d.literal();
                    if !d.use_number {
                        if parse_go_float(std::str::from_utf8(item).unwrap_or(""), 64).is_none() {
                            let s = String::from_utf8_lossy(item).into_owned();
                            d.save_type_error(format!("number {s}"), Cow::Borrowed("float64"));
                        }
                    }
                    let t = d.type_name(T::go_type_name);
                    d.save_error(Error::Message(format!(
                        "json: invalid use of ,string struct tag, trying to unmarshal unquoted value into {t}"
                    )));
                    Ok(())
                }
                Kind::Bool => {
                    d.literal();
                    let t = d.type_name(T::go_type_name);
                    d.save_error(Error::Message(format!(
                        "json: invalid use of ,string struct tag, trying to unmarshal unquoted value into {t}"
                    )));
                    Ok(())
                }
            }
        })
    }

    /// Decodes the next value as a Go `interface{}` (Go `valueInterface`).
    pub fn value_interface(&mut self) -> super::GoValue {
        use super::GoValue;
        match self.peek() {
            Kind::Array => {
                let mut items = Vec::new();
                let _ = self.array_each(|d, _| {
                    items.push(d.value_interface());
                    Ok(())
                });
                GoValue::Array(items)
            }
            Kind::Object => {
                let mut map = BTreeMap::new();
                let _ = self.object_each(|d, key, _| {
                    let v = d.value_interface();
                    map.insert(key.into_owned(), v);
                    Ok(())
                });
                GoValue::Object(map)
            }
            _ => self.literal_interface(),
        }
    }

    /// Go `literalInterface`.
    fn literal_interface(&mut self) -> super::GoValue {
        use super::GoValue;
        let item = self.literal();
        match item[0] {
            b'n' => GoValue::Nil,
            b't' => GoValue::Bool(true),
            b'f' => GoValue::Bool(false),
            b'"' => GoValue::String(unquote(item).unwrap_or(Cow::Borrowed("")).into_owned()),
            _ => match self.convert_number(item) {
                Ok(v) => v,
                Err(err) => {
                    self.save_error(err);
                    GoValue::Nil
                }
            },
        }
    }

    /// Go `convertNumber`: float64, or json.Number with UseNumber.
    pub(crate) fn convert_number(&self, item: &[u8]) -> Result<super::GoValue> {
        let s = std::str::from_utf8(item).unwrap_or("");
        if self.use_number {
            return Ok(super::GoValue::Number(super::Number(s.to_string())));
        }
        match parse_go_float(s, 64) {
            Some(f) => Ok(super::GoValue::Float(f)),
            None => Err(Error::UnmarshalType {
                value: format!("number {s}"),
                type_name: "float64".to_string(),
                offset: self.off as i64,
                struct_name: String::new(),
                field: String::new(),
            }),
        }
    }
}

/// Go `unquoteBytes`: the content of a JSON string literal, with escapes
/// resolved, lone surrogates and invalid UTF-8 replaced by U+FFFD.
pub fn unquote(s: &[u8]) -> Option<Cow<'_, str>> {
    if s.len() < 2 || s[0] != b'"' || s[s.len() - 1] != b'"' {
        return None;
    }
    let s = &s[1..s.len() - 1];
    let mut r = 0;
    while r < s.len() {
        let c = s[r];
        if c == b'\\' || c == b'"' || c < b' ' {
            break;
        }
        if c < 0x80 {
            r += 1;
            continue;
        }
        let (rr, size) = decode_rune(&s[r..]);
        if rr == RUNE_ERROR && size == 1 {
            break;
        }
        r += size;
    }
    if r == s.len() {
        return Some(Cow::Borrowed(std::str::from_utf8(s).expect("checked UTF-8")));
    }
    let mut b: Vec<u8> = Vec::with_capacity(s.len() + 8);
    b.extend_from_slice(&s[..r]);
    while r < s.len() {
        let c = s[r];
        if c == b'\\' {
            r += 1;
            if r >= s.len() {
                return None;
            }
            match s[r] {
                b'"' | b'\\' | b'/' | b'\'' => {
                    b.push(s[r]);
                    r += 1;
                }
                b'b' => {
                    b.push(0x08);
                    r += 1;
                }
                b'f' => {
                    b.push(0x0C);
                    r += 1;
                }
                b'n' => {
                    b.push(b'\n');
                    r += 1;
                }
                b'r' => {
                    b.push(b'\r');
                    r += 1;
                }
                b't' => {
                    b.push(b'\t');
                    r += 1;
                }
                b'u' => {
                    r -= 1;
                    let rr = getu4(&s[r..])?;
                    r += 6;
                    if (0xD800..0xE000).contains(&rr) {
                        if let Some(rr1) = getu4(&s[r..]) {
                            if (0xD800..0xDC00).contains(&rr) && (0xDC00..0xE000).contains(&rr1) {
                                let dec = (((rr - 0xD800) << 10) | (rr1 - 0xDC00)) + 0x10000;
                                r += 6;
                                append_rune(&mut b, dec);
                                continue;
                            }
                        }
                        append_rune(&mut b, RUNE_ERROR);
                        continue;
                    }
                    append_rune(&mut b, rr);
                }
                _ => return None,
            }
        } else if c == b'"' || c < b' ' {
            return None;
        } else if c < 0x80 {
            b.push(c);
            r += 1;
        } else {
            let (rr, size) = decode_rune(&s[r..]);
            r += size;
            append_rune(&mut b, rr);
        }
    }
    Some(Cow::Owned(String::from_utf8(b).expect("unquote produced UTF-8")))
}

fn getu4(s: &[u8]) -> Option<u32> {
    if s.len() < 6 || s[0] != b'\\' || s[1] != b'u' {
        return None;
    }
    let mut r: u32 = 0;
    for &c in &s[2..6] {
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        r = r * 16 + v as u32;
    }
    Some(r)
}

/// Go `strconv.ParseInt(s, 10, 64)`.
pub fn parse_go_int(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.is_empty() {
        return None;
    }
    let (neg, digits) = match b[0] {
        b'-' => (true, &b[1..]),
        b'+' => (false, &b[1..]),
        _ => (false, b),
    };
    let u = parse_digits(digits)?;
    if neg {
        if u > (i64::MAX as u64) + 1 {
            return None;
        }
        Some((u as i64).wrapping_neg())
    } else {
        i64::try_from(u).ok()
    }
}

/// Go `strconv.ParseUint(s, 10, 64)`.
pub fn parse_go_uint(s: &str) -> Option<u64> {
    parse_digits(s.as_bytes())
}

fn parse_digits(b: &[u8]) -> Option<u64> {
    if b.is_empty() {
        return None;
    }
    let mut n: u64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add((c - b'0') as u64)?;
    }
    Some(n)
}

/// Go `strconv.ParseFloat(s, bits)` for decimal input: `None` on a syntax
/// or range error. ("inf", "infinity", "nan" are accepted like Go; hex
/// floats are not supported.)
pub fn parse_go_float(s: &str, bits: u32) -> Option<f64> {
    if s.is_empty() || s.contains('_') {
        return None;
    }
    let lower = s.trim_start_matches(['+', '-']).to_ascii_lowercase();
    let special = lower == "inf" || lower == "infinity" || lower == "nan";
    if !special {
        // Rust also accepts these spellings; Go only accepts decimal
        // digits, '.', exponents and one leading sign.
        let body = s.strip_prefix(['+', '-']).unwrap_or(s);
        if body.starts_with(['+', '-']) || !body.bytes().all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-')) {
            return None;
        }
        if body.starts_with("0x") || body.starts_with("0X") {
            return None;
        }
    }
    if bits == 32 {
        let f: f32 = s.parse().ok()?;
        if f.is_infinite() && !special {
            return None;
        }
        Some(f as f64)
    } else {
        let f: f64 = s.parse().ok()?;
        if f.is_infinite() && !special {
            return None;
        }
        Some(f)
    }
}

/// Go `json.Unmarshal`.
pub fn unmarshal<T: Unmarshal + ?Sized>(data: &[u8], v: &mut T) -> Result<()> {
    check_valid(data, &mut Scanner::new())?;
    DecodeState::new(data, false, false).run(v)
}

/// Go `json.Unmarshal` into a fresh value.
pub fn from_slice<T: Unmarshal + Default>(data: &[u8]) -> Result<T> {
    let mut v = T::default();
    unmarshal(data, &mut v)?;
    Ok(v)
}

// ---- literal stores --------------------------------------------------------

fn invalid_string_tag(item: &[u8], t: &str) -> Error {
    Error::Message(format!("json: invalid use of ,string struct tag, trying to unmarshal {} into {t}", quote_bytes(item)))
}

impl Unmarshal for bool {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        match d.peek() {
            Kind::Null => {
                d.literal();
            }
            Kind::Bool => *self = d.literal()[0] == b't',
            k => d.mismatch(k, || Cow::Borrowed("bool")),
        }
        Ok(())
    }

    fn unmarshal_json_quoted(&mut self, d: &mut DecodeState<'_>, item: &[u8]) -> Result<()> {
        let t = d.type_name(|| Cow::Borrowed("bool"));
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
            b't' | b'f' => {
                if item != b"true" && item != b"false" {
                    d.save_error(invalid_string_tag(item, &t));
                } else {
                    *self = item[0] == b't';
                }
            }
            b'"' => {
                if unquote(item).is_none() {
                    return Err(invalid_string_tag(item, &t));
                }
                d.save_type_error("string", t);
            }
            c if c == b'-' || c.is_ascii_digit() => return Err(invalid_string_tag(item, &t)),
            _ => return Err(invalid_string_tag(item, &t)),
        }
        Ok(())
    }

    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("bool")
    }
}

/// Shared `literalStore(item, v, fromQuoted=true)` for numeric targets:
/// handles everything but the number itself; returns the number text when
/// the caller should parse it.
fn quoted_number_prelude<'i>(d: &mut DecodeState<'_>, item: &'i [u8], t: &str) -> Result<Option<&'i str>> {
    if item.is_empty() {
        d.save_error(invalid_string_tag(item, t));
        return Ok(None);
    }
    match item[0] {
        b'n' => {
            if item != b"null" {
                d.save_error(invalid_string_tag(item, t));
            }
            Ok(None)
        }
        b't' | b'f' => {
            // Not "true"/"false" -> invalid use; a bool into a number with
            // fromQuoted -> invalid use too.
            d.save_error(invalid_string_tag(item, t));
            Ok(None)
        }
        b'"' => {
            if unquote(item).is_none() {
                return Err(invalid_string_tag(item, t));
            }
            d.save_type_error("string", Cow::Owned(t.to_string()));
            Ok(None)
        }
        c if c == b'-' || c.is_ascii_digit() => Ok(Some(std::str::from_utf8(item).unwrap_or(""))),
        _ => Err(invalid_string_tag(item, t)),
    }
}

macro_rules! int_unmarshal {
    ($($t:ty => $name:literal, $parse:ident),*) => {$(
        impl Unmarshal for $t {
            fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
                match d.peek() {
                    Kind::Null => { d.literal(); }
                    Kind::Number => {
                        let offset = d.offset();
                        let item = d.literal();
                        let s = std::str::from_utf8(item).unwrap_or("");
                        match $parse(s).and_then(|n| <$t>::try_from(n).ok()) {
                            Some(v) => *self = v,
                            None => {
                                let t = d.type_name(|| Cow::Borrowed($name));
                                d.save_type_error_at(format!("number {s}"), t, offset);
                            }
                        }
                    }
                    k => d.mismatch(k, || Cow::Borrowed($name)),
                }
                Ok(())
            }

            fn unmarshal_json_quoted(&mut self, d: &mut DecodeState<'_>, item: &[u8]) -> Result<()> {
                let t = d.type_name(|| Cow::Borrowed($name));
                if let Some(s) = quoted_number_prelude(d, item, &t)? {
                    match $parse(s).and_then(|n| <$t>::try_from(n).ok()) {
                        Some(v) => *self = v,
                        None => d.save_type_error(format!("number {s}"), t),
                    }
                }
                Ok(())
            }

            fn go_type_name() -> Cow<'static, str> { Cow::Borrowed($name) }
        }
    )*};
}
int_unmarshal!(
    i8 => "int8", parse_go_int, i16 => "int16", parse_go_int, i32 => "int32", parse_go_int,
    i64 => "int64", parse_go_int, isize => "int", parse_go_int,
    u16 => "uint16", parse_go_uint, u32 => "uint32", parse_go_uint, u64 => "uint64", parse_go_uint,
    usize => "uint", parse_go_uint
);

impl Unmarshal for u8 {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        match d.peek() {
            Kind::Null => {
                d.literal();
            }
            Kind::Number => {
                let offset = d.offset();
                let item = d.literal();
                let s = std::str::from_utf8(item).unwrap_or("");
                match parse_go_uint(s).and_then(|n| u8::try_from(n).ok()) {
                    Some(v) => *self = v,
                    None => {
                        let t = d.type_name(|| Cow::Borrowed("uint8"));
                        d.save_type_error_at(format!("number {s}"), t, offset);
                    }
                }
            }
            k => d.mismatch(k, || Cow::Borrowed("uint8")),
        }
        Ok(())
    }

    fn unmarshal_json_quoted(&mut self, d: &mut DecodeState<'_>, item: &[u8]) -> Result<()> {
        let t = d.type_name(|| Cow::Borrowed("uint8"));
        if let Some(s) = quoted_number_prelude(d, item, &t)? {
            match parse_go_uint(s).and_then(|n| u8::try_from(n).ok()) {
                Some(v) => *self = v,
                None => d.save_type_error(format!("number {s}"), t),
            }
        }
        Ok(())
    }

    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("uint8")
    }

    fn unmarshal_slice_from_string(items: &mut Vec<Self>, d: &mut DecodeState<'_>, raw: &[u8]) -> Result<bool> {
        let s = unquote(raw).unwrap_or(Cow::Borrowed(""));
        let (out, res) = crate::base64::decode(s.as_bytes());
        match res {
            Ok(()) => *items = out,
            Err(err) => d.save_error(Error::Message(err.to_string())),
        }
        Ok(true)
    }
}

macro_rules! float_unmarshal {
    ($($t:ty => $name:literal, $bits:literal),*) => {$(
        impl Unmarshal for $t {
            fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
                match d.peek() {
                    Kind::Null => { d.literal(); }
                    Kind::Number => {
                        let offset = d.offset();
                        let item = d.literal();
                        let s = std::str::from_utf8(item).unwrap_or("");
                        match parse_go_float(s, $bits) {
                            Some(v) => *self = v as $t,
                            None => {
                                let t = d.type_name(|| Cow::Borrowed($name));
                                d.save_type_error_at(format!("number {s}"), t, offset);
                            }
                        }
                    }
                    k => d.mismatch(k, || Cow::Borrowed($name)),
                }
                Ok(())
            }

            fn unmarshal_json_quoted(&mut self, d: &mut DecodeState<'_>, item: &[u8]) -> Result<()> {
                let t = d.type_name(|| Cow::Borrowed($name));
                if let Some(s) = quoted_number_prelude(d, item, &t)? {
                    match parse_go_float(s, $bits) {
                        Some(v) => *self = v as $t,
                        None => d.save_type_error(format!("number {s}"), t),
                    }
                }
                Ok(())
            }

            fn go_type_name() -> Cow<'static, str> { Cow::Borrowed($name) }
        }
    )*};
}
float_unmarshal!(f32 => "float32", 32, f64 => "float64", 64);

impl Unmarshal for String {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        match d.peek() {
            Kind::Null => {
                d.literal();
            }
            Kind::String => {
                let item = d.literal();
                *self = unquote(item).unwrap_or(Cow::Borrowed("")).into_owned();
            }
            k => d.mismatch(k, || Cow::Borrowed("string")),
        }
        Ok(())
    }

    fn unmarshal_json_quoted(&mut self, d: &mut DecodeState<'_>, item: &[u8]) -> Result<()> {
        let t = d.type_name(|| Cow::Borrowed("string"));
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
            b't' | b'f' => {
                d.save_error(invalid_string_tag(item, &t));
            }
            b'"' => match unquote(item) {
                Some(s) => *self = s.into_owned(),
                None => return Err(invalid_string_tag(item, &t)),
            },
            // A number into a string with fromQuoted: invalid use, returned.
            _ => return Err(invalid_string_tag(item, &t)),
        }
        Ok(())
    }

    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("string")
    }
}

// ---- pointers and boxes ----------------------------------------------------

/// `Box<T>` is transparent.
impl<T: Unmarshal> Unmarshal for Box<T> {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        (**self).unmarshal_json(d)
    }
    fn unmarshal_json_quoted(&mut self, d: &mut DecodeState<'_>, item: &[u8]) -> Result<()> {
        (**self).unmarshal_json_quoted(d, item)
    }
    fn go_type_name() -> Cow<'static, str> {
        T::go_type_name()
    }
}

/// Strips one level of a declared pointer type ("*T" -> "T").
fn strip_ptr(declared: Option<&'static str>) -> Option<&'static str> {
    declared.and_then(|t| t.strip_prefix('*'))
}

/// A Go pointer: `null` sets nil; anything else allocates (also when the
/// value then fails to decode) and decodes into the pointee.
impl<T: Unmarshal + Default> Unmarshal for Option<T> {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        if d.peek() == Kind::Null {
            d.literal();
            *self = None;
            return Ok(());
        }
        let inner = strip_ptr(d.declared());
        let v = self.get_or_insert_with(T::default);
        d.with_declared(inner, |d| v.unmarshal_json(d))
    }
    fn unmarshal_json_quoted(&mut self, d: &mut DecodeState<'_>, item: &[u8]) -> Result<()> {
        if item.is_empty() || (item[0] == b'n' && item != b"null") {
            let t = d.type_name(|| Self::go_type_name());
            d.save_error(invalid_string_tag(item, &t));
            return Ok(());
        }
        if item == b"null" {
            *self = None;
            return Ok(());
        }
        let inner = strip_ptr(d.declared());
        let v = self.get_or_insert_with(T::default);
        d.with_declared(inner, |d| v.unmarshal_json_quoted(d, item))
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Owned(format!("*{}", T::go_type_name()))
    }
}

// ---- slices, arrays, maps ------------------------------------------------

/// Strips a declared slice/array type ("[]T" / "[N]T" -> "T").
pub(crate) fn strip_seq(declared: Option<&'static str>) -> Option<&'static str> {
    let t = declared?;
    let rest = t.strip_prefix('[')?;
    let close = rest.find(']')?;
    if !rest[..close].bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(&rest[close + 1..])
}

/// Strips a declared map type ("map[K]V" -> "V").
pub(crate) fn strip_map(declared: Option<&'static str>) -> Option<&'static str> {
    let t = declared?;
    let rest = t.strip_prefix("map[")?;
    let mut depth = 1;
    for (i, c) in rest.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&rest[i + 1..]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Go slice decoding into `items`; `nil` reports whether the result should
/// be a nil slice (JSON null).
pub(crate) fn unmarshal_slice<T: Unmarshal + Default>(
    items: &mut Vec<T>,
    d: &mut DecodeState<'_>,
    type_name: impl FnOnce() -> Cow<'static, str>,
) -> Result<SliceOutcome> {
    match d.peek() {
        Kind::Null => {
            d.literal();
            items.clear();
            Ok(SliceOutcome::Nil)
        }
        Kind::Array => {
            let inner = strip_seq(d.declared());
            let n = d.with_declared(inner, |d| {
                d.array_each(|d, i| {
                    if i < items.len() {
                        items[i].unmarshal_json(d)
                    } else {
                        items.push(T::default());
                        items[i].unmarshal_json(d)
                    }
                })
            })?;
            items.truncate(n);
            Ok(SliceOutcome::Set)
        }
        Kind::String => {
            let raw = d.raw_value();
            if T::unmarshal_slice_from_string(items, d, raw)? {
                return Ok(SliceOutcome::Set);
            }
            let t = d.type_name(type_name);
            d.save_type_error("string", t);
            Ok(SliceOutcome::Unchanged)
        }
        k => {
            d.mismatch(k, type_name);
            Ok(SliceOutcome::Unchanged)
        }
    }
}

pub(crate) enum SliceOutcome {
    Nil,
    Set,
    Unchanged,
}

/// A non-nil Go slice: JSON null empties it.
impl<T: Unmarshal + Default> Unmarshal for Vec<T> {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        unmarshal_slice(self, d, Self::go_type_name).map(|_| ())
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Owned(format!("[]{}", T::go_type_name()))
    }
}

/// A Go array: extra JSON elements are dropped, missing ones zeroed.
impl<T: Unmarshal + Default, const N: usize> Unmarshal for [T; N] {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        match d.peek() {
            Kind::Null => {
                d.literal();
                Ok(())
            }
            Kind::Array => {
                let inner = strip_seq(d.declared());
                let n = d.with_declared(inner, |d| {
                    d.array_each(|d, i| {
                        if i < N {
                            self[i].unmarshal_json(d)
                        } else {
                            d.skip();
                            Ok(())
                        }
                    })
                })?;
                for item in self.iter_mut().skip(n) {
                    *item = T::default();
                }
                Ok(())
            }
            k => {
                d.mismatch(k, Self::go_type_name);
                Ok(())
            }
        }
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Owned(format!("[{N}]{}", T::go_type_name()))
    }
}

/// Go map decoding: every value is decoded into a fresh zero value and
/// stored; keys that do not convert are dropped with a saved error.
pub(crate) fn unmarshal_map_entries<K: MapKey, V: Unmarshal + Default>(
    d: &mut DecodeState<'_>,
    mut insert: impl FnMut(K, V),
) -> Result<()> {
    let inner = strip_map(d.declared());
    d.object_each(|d, key, key_off| {
        let mut elem = V::default();
        d.with_declared(inner, |d| elem.unmarshal_json(d))?;
        if let Some(k) = K::key_from_str(&key, d, key_off + 1)? {
            insert(k, elem);
        }
        Ok(())
    })
}

/// A non-nil Go map: JSON null empties it.
impl<K: MapKey + Ord, V: Unmarshal + Default> Unmarshal for BTreeMap<K, V> {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        match d.peek() {
            Kind::Null => {
                d.literal();
                self.clear();
                Ok(())
            }
            Kind::Object => unmarshal_map_entries(d, |k, v| {
                self.insert(k, v);
            }),
            k => {
                d.mismatch(k, Self::go_type_name);
                Ok(())
            }
        }
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Owned(format!("map[{}]{}", K::key_type_name(), V::go_type_name()))
    }
}

impl<K: MapKey + Eq + Hash, V: Unmarshal + Default, S: BuildHasher> Unmarshal for HashMap<K, V, S> {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        match d.peek() {
            Kind::Null => {
                d.literal();
                self.clear();
                Ok(())
            }
            Kind::Object => unmarshal_map_entries(d, |k, v| {
                self.insert(k, v);
            }),
            k => {
                d.mismatch(k, Self::go_type_name);
                Ok(())
            }
        }
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Owned(format!("map[{}]{}", K::key_type_name(), V::go_type_name()))
    }
}

static EMPTY_STRUCT_FIELDS: StructFields = StructFields::new("struct {}", "", &[]);

impl Unmarshal for super::EmptyStruct {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        d.decode_struct(&EMPTY_STRUCT_FIELDS, |_, _| Ok(()))
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("struct {}")
    }
}

/// Checks `data` like Go's scanner would before decoding (exposed for the
/// stream decoder and custom unmarshalers).
pub fn check(data: &[u8]) -> Result<()> {
    check_valid(data, &mut Scanner::new())
}
