//! Port of encoding/json encode.go: the [`Marshal`] trait, Go's string
//! escaping and number formatting, and impls for Rust primitives and std
//! containers.
//!
//! Mapping of Go kinds to Rust types:
//! - `bool`, `string`, `int*`, `uint*`, `float32`, `float64`: the Rust
//!   primitives and `String`/`str`;
//! - `*T`: `Option<T>` or `Option<Box<T>>` (`None` is nil);
//! - `[]T`: [`GoSlice<T>`](super::GoSlice) (keeps nil vs empty), or `Vec<T>`
//!   (always non-nil); `[]byte` is `GoSlice<u8>`/`Vec<u8>` and encodes as
//!   base64 like Go;
//! - `[N]T`: `[T; N]` (always an array, also for bytes);
//! - `map[K]V`: [`GoMap<K, V>`](super::GoMap), or `BTreeMap`/`HashMap`
//!   (always non-nil); keys are sorted by their string form;
//! - `interface{}`: [`GoValue`](super::GoValue).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

use super::error::{Error, Result};
use super::indent::html_escape;
use crate::unicode::{decode_rune, RUNE_ERROR};

const HEX: &[u8; 16] = b"0123456789abcdef";

/// The output buffer and options of one Marshal/Encode call (Go
/// `encodeState` plus `encOpts.escapeHTML`).
#[derive(Debug, Default)]
pub struct EncodeState {
    buf: Vec<u8>,
    escape_html: bool,
}

impl EncodeState {
    pub fn new(escape_html: bool) -> EncodeState {
        EncodeState { buf: Vec::with_capacity(128), escape_html }
    }

    /// Whether `<`, `>`, `&`, U+2028 and U+2029 are escaped (Go default on;
    /// `Encoder::set_escape_html(false)` turns it off).
    pub fn escape_html(&self) -> bool {
        self.escape_html
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Appends raw bytes. The caller guarantees they are valid JSON text in
    /// context.
    pub fn write_raw(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    pub fn write_byte(&mut self, b: u8) {
        self.buf.push(b);
    }

    /// Writes a JSON string with Go's escaping (`appendString`).
    pub fn write_str(&mut self, s: &str) {
        append_string(&mut self.buf, s.as_bytes(), self.escape_html);
    }

    /// Writes bytes that may not be valid UTF-8 as a JSON string; invalid
    /// bytes become the escaped replacement character like Go.
    pub fn write_byte_string(&mut self, s: &[u8]) {
        append_string(&mut self.buf, s, self.escape_html);
    }

    /// Writes the output of a Go `MarshalJSON` method: validated and
    /// compacted (and HTML-escaped when enabled) like Go's marshalerEncoder.
    /// `type_name` is used in the MarshalerError.
    pub fn write_marshaler_output(&mut self, b: &[u8], type_name: &str) -> Result<()> {
        super::indent::append_compact(&mut self.buf, b, self.escape_html).map_err(|err| Error::Marshaler {
            type_name: type_name.to_string(),
            source_func: "MarshalJSON",
            err: Box::new(err),
        })
    }

    /// Writes the output of a Go `MarshalText` method as a JSON string.
    pub fn write_text_marshaler_output(&mut self, b: &[u8]) {
        append_string(&mut self.buf, b, self.escape_html);
    }

    /// Starts a struct (Go structEncoder). Fields are written through the
    /// returned writer in Go field order; omitempty/omitzero checks are the
    /// caller's (see [`Marshal::is_empty_value`], [`Marshal::is_zero_value`]).
    pub fn begin_struct(&mut self) -> StructWriter {
        StructWriter { first: true }
    }
}

/// Writes the fields of one struct (see [`EncodeState::begin_struct`]).
#[derive(Debug)]
pub struct StructWriter {
    first: bool,
}

impl StructWriter {
    fn name(&mut self, e: &mut EncodeState, name: &str) {
        e.buf.push(if self.first { b'{' } else { b',' });
        self.first = false;
        e.buf.push(b'"');
        if e.escape_html {
            html_escape(&mut e.buf, name.as_bytes());
        } else {
            e.buf.extend_from_slice(name.as_bytes());
        }
        e.buf.extend_from_slice(b"\":");
    }

    /// Writes `"name":value`.
    pub fn field<T: Marshal + ?Sized>(&mut self, e: &mut EncodeState, name: &str, value: &T) -> Result<()> {
        self.name(e, name);
        value.marshal_json(e)
    }

    /// Writes `"name":value` for a field tagged `,string`.
    pub fn field_quoted<T: Marshal + ?Sized>(&mut self, e: &mut EncodeState, name: &str, value: &T) -> Result<()> {
        self.name(e, name);
        value.marshal_json_quoted(e)
    }

    /// Closes the struct (`{}` when no field was written).
    pub fn end(self, e: &mut EncodeState) -> Result<()> {
        if self.first {
            e.buf.extend_from_slice(b"{}");
        } else {
            e.buf.push(b'}');
        }
        Ok(())
    }
}

/// A Go value that `encoding/json` can marshal.
pub trait Marshal {
    /// Appends the JSON encoding (Go's type encoder).
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()>;

    /// Encoding under the `,string` option. Only bool, numbers and strings
    /// (and pointers to them) are quoted, like Go; other types ignore it.
    fn marshal_json_quoted(&self, e: &mut EncodeState) -> Result<()> {
        self.marshal_json(e)
    }

    /// Go's `isEmptyValue`, used by `omitempty`.
    fn is_empty_value(&self) -> bool {
        false
    }

    /// Go's `omitzero` test: `IsZero()` when the type has one, else
    /// `reflect.Value.IsZero`.
    fn is_zero_value(&self) -> bool;

    /// Encodes a slice of this element type. `u8` overrides it for Go's
    /// `[]byte` as base64.
    #[doc(hidden)]
    fn marshal_slice(items: &[Self], e: &mut EncodeState) -> Result<()>
    where
        Self: Sized,
    {
        marshal_array(items, e)
    }
}

/// Encodes items as a JSON array (Go arrayEncoder).
pub fn marshal_array<T: Marshal>(items: &[T], e: &mut EncodeState) -> Result<()> {
    e.buf.push(b'[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            e.buf.push(b',');
        }
        item.marshal_json(e)?;
    }
    e.buf.push(b']');
    Ok(())
}

/// Go `appendString`: `"` + escaped `src` + `"`. Invalid UTF-8 becomes
/// an escaped U+FFFD; U+2028/U+2029 are always escaped; `<>&` only with
/// `escape_html`.
pub fn append_string(dst: &mut Vec<u8>, src: &[u8], escape_html: bool) {
    dst.push(b'"');
    let mut start = 0;
    let mut i = 0;
    while i < src.len() {
        let b = src[i];
        if b < 0x80 {
            if html_safe(b) || (!escape_html && safe(b)) {
                i += 1;
                continue;
            }
            dst.extend_from_slice(&src[start..i]);
            match b {
                b'\\' | b'"' => {
                    dst.push(b'\\');
                    dst.push(b);
                }
                0x08 => dst.extend_from_slice(b"\\b"),
                0x0C => dst.extend_from_slice(b"\\f"),
                b'\n' => dst.extend_from_slice(b"\\n"),
                b'\r' => dst.extend_from_slice(b"\\r"),
                b'\t' => dst.extend_from_slice(b"\\t"),
                _ => dst.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX[(b >> 4) as usize], HEX[(b & 0xF) as usize]]),
            }
            i += 1;
            start = i;
            continue;
        }
        let n = (src.len() - i).min(4);
        let (c, size) = decode_rune(&src[i..i + n]);
        if c == RUNE_ERROR && size == 1 {
            dst.extend_from_slice(&src[start..i]);
            dst.extend_from_slice(b"\\ufffd");
            i += size;
            start = i;
            continue;
        }
        if c == 0x2028 || c == 0x2029 {
            dst.extend_from_slice(&src[start..i]);
            dst.extend_from_slice(&[b'\\', b'u', b'2', b'0', b'2', HEX[(c & 0xF) as usize]]);
            i += size;
            start = i;
            continue;
        }
        i += size;
    }
    dst.extend_from_slice(&src[start..]);
    dst.push(b'"');
}

/// Go `safeSet`: ASCII that needs no escaping without HTML escaping.
fn safe(b: u8) -> bool {
    b >= 0x20 && b != b'"' && b != b'\\'
}

/// Go `htmlSafeSet`.
fn html_safe(b: u8) -> bool {
    safe(b) && b != b'<' && b != b'>' && b != b'&'
}

/// Go's floatEncoder: shortest representation, `'f'` unless the magnitude
/// is below 1e-6 or at least 1e21, then `'e'` with a one-digit negative
/// exponent cleaned up (`1e-07` -> `1e-7`).
pub fn append_float(dst: &mut Vec<u8>, f: f64, bits: u32) -> Result<()> {
    if f.is_infinite() || f.is_nan() {
        return Err(Error::UnsupportedValue(crate::fmt::format_float(f, b'g', -1, bits)));
    }
    let abs = f.abs();
    let mut fmt = b'f';
    if abs != 0.0 {
        let small_or_big = if bits == 64 {
            abs < 1e-6 || abs >= 1e21
        } else {
            (abs as f32) < 1e-6 || (abs as f32) >= 1e21
        };
        if small_or_big {
            fmt = b'e';
        }
    }
    let start = dst.len();
    crate::fmt::append_float(dst, f, fmt, -1, bits);
    if fmt == b'e' {
        let n = dst.len();
        if n - start >= 4 && dst[n - 4] == b'e' && dst[n - 3] == b'-' && dst[n - 2] == b'0' {
            dst[n - 2] = dst[n - 1];
            dst.truncate(n - 1);
        }
    }
    Ok(())
}

// ---- primitives -----------------------------------------------------------

impl Marshal for bool {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        e.buf.extend_from_slice(if *self { b"true" } else { b"false" });
        Ok(())
    }
    fn marshal_json_quoted(&self, e: &mut EncodeState) -> Result<()> {
        e.buf.extend_from_slice(if *self { b"\"true\"" } else { b"\"false\"" });
        Ok(())
    }
    fn is_empty_value(&self) -> bool {
        !*self
    }
    fn is_zero_value(&self) -> bool {
        !*self
    }
}

macro_rules! int_marshal {
    ($($t:ty),*) => {$(
        impl Marshal for $t {
            fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
                e.buf.extend_from_slice(self.to_string().as_bytes());
                Ok(())
            }
            fn marshal_json_quoted(&self, e: &mut EncodeState) -> Result<()> {
                e.buf.push(b'"');
                e.buf.extend_from_slice(self.to_string().as_bytes());
                e.buf.push(b'"');
                Ok(())
            }
            fn is_empty_value(&self) -> bool { *self == 0 }
            fn is_zero_value(&self) -> bool { *self == 0 }
        }
    )*};
}
int_marshal!(i8, i16, i32, i64, isize, u16, u32, u64, usize);

impl Marshal for u8 {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        e.buf.extend_from_slice(self.to_string().as_bytes());
        Ok(())
    }
    fn marshal_json_quoted(&self, e: &mut EncodeState) -> Result<()> {
        e.buf.push(b'"');
        e.buf.extend_from_slice(self.to_string().as_bytes());
        e.buf.push(b'"');
        Ok(())
    }
    fn is_empty_value(&self) -> bool {
        *self == 0
    }
    fn is_zero_value(&self) -> bool {
        *self == 0
    }
    fn marshal_slice(items: &[Self], e: &mut EncodeState) -> Result<()> {
        e.buf.push(b'"');
        crate::base64::append_encode(&mut e.buf, items);
        e.buf.push(b'"');
        Ok(())
    }
}

impl Marshal for f64 {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        append_float(&mut e.buf, *self, 64)
    }
    fn marshal_json_quoted(&self, e: &mut EncodeState) -> Result<()> {
        if self.is_finite() {
            e.buf.push(b'"');
        }
        append_float(&mut e.buf, *self, 64)?;
        e.buf.push(b'"');
        Ok(())
    }
    fn is_empty_value(&self) -> bool {
        *self == 0.0
    }
    fn is_zero_value(&self) -> bool {
        *self == 0.0
    }
}

impl Marshal for f32 {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        append_float(&mut e.buf, *self as f64, 32)
    }
    fn marshal_json_quoted(&self, e: &mut EncodeState) -> Result<()> {
        if self.is_finite() {
            e.buf.push(b'"');
        }
        append_float(&mut e.buf, *self as f64, 32)?;
        e.buf.push(b'"');
        Ok(())
    }
    fn is_empty_value(&self) -> bool {
        *self == 0.0
    }
    fn is_zero_value(&self) -> bool {
        *self == 0.0
    }
}

impl Marshal for str {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        append_string(&mut e.buf, self.as_bytes(), e.escape_html);
        Ok(())
    }
    fn marshal_json_quoted(&self, e: &mut EncodeState) -> Result<()> {
        // Go: appendString(appendString(nil, s, escapeHTML), false).
        let mut inner = Vec::with_capacity(self.len() + 2);
        append_string(&mut inner, self.as_bytes(), e.escape_html);
        append_string(&mut e.buf, &inner, false);
        Ok(())
    }
    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
    fn is_zero_value(&self) -> bool {
        self.is_empty()
    }
}

impl Marshal for String {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        self.as_str().marshal_json(e)
    }
    fn marshal_json_quoted(&self, e: &mut EncodeState) -> Result<()> {
        self.as_str().marshal_json_quoted(e)
    }
    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
    fn is_zero_value(&self) -> bool {
        self.is_empty()
    }
}

impl Marshal for Cow<'_, str> {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        self.as_ref().marshal_json(e)
    }
    fn marshal_json_quoted(&self, e: &mut EncodeState) -> Result<()> {
        self.as_ref().marshal_json_quoted(e)
    }
    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
    fn is_zero_value(&self) -> bool {
        self.is_empty()
    }
}

// ---- references and pointers ---------------------------------------------

impl<T: Marshal + ?Sized> Marshal for &T {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        (**self).marshal_json(e)
    }
    fn marshal_json_quoted(&self, e: &mut EncodeState) -> Result<()> {
        (**self).marshal_json_quoted(e)
    }
    fn is_empty_value(&self) -> bool {
        (**self).is_empty_value()
    }
    fn is_zero_value(&self) -> bool {
        (**self).is_zero_value()
    }
}

/// `Box<T>` is transparent (use `Option<Box<T>>` for a Go pointer).
impl<T: Marshal + ?Sized> Marshal for Box<T> {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        (**self).marshal_json(e)
    }
    fn marshal_json_quoted(&self, e: &mut EncodeState) -> Result<()> {
        (**self).marshal_json_quoted(e)
    }
    fn is_empty_value(&self) -> bool {
        (**self).is_empty_value()
    }
    fn is_zero_value(&self) -> bool {
        (**self).is_zero_value()
    }
}

impl<T: Marshal + ?Sized> Marshal for std::sync::Arc<T> {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        (**self).marshal_json(e)
    }
    fn marshal_json_quoted(&self, e: &mut EncodeState) -> Result<()> {
        (**self).marshal_json_quoted(e)
    }
    fn is_empty_value(&self) -> bool {
        (**self).is_empty_value()
    }
    fn is_zero_value(&self) -> bool {
        (**self).is_zero_value()
    }
}

/// A Go pointer: `None` is nil and encodes as `null`.
impl<T: Marshal> Marshal for Option<T> {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        match self {
            None => {
                e.buf.extend_from_slice(b"null");
                Ok(())
            }
            Some(v) => v.marshal_json(e),
        }
    }
    fn marshal_json_quoted(&self, e: &mut EncodeState) -> Result<()> {
        match self {
            None => {
                e.buf.extend_from_slice(b"null");
                Ok(())
            }
            Some(v) => v.marshal_json_quoted(e),
        }
    }
    fn is_empty_value(&self) -> bool {
        self.is_none()
    }
    fn is_zero_value(&self) -> bool {
        self.is_none()
    }
}

// ---- sequences -------------------------------------------------------------

/// A non-nil Go slice (never `null`; use `GoSlice` for nil).
impl<T: Marshal> Marshal for Vec<T> {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        T::marshal_slice(self, e)
    }
    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
    fn is_zero_value(&self) -> bool {
        false
    }
}

impl<T: Marshal> Marshal for [T] {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        T::marshal_slice(self, e)
    }
    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
    fn is_zero_value(&self) -> bool {
        false
    }
}

/// A Go array `[N]T`: always a JSON array, also for bytes.
impl<T: Marshal, const N: usize> Marshal for [T; N] {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        marshal_array(self, e)
    }
    fn is_empty_value(&self) -> bool {
        N == 0
    }
    fn is_zero_value(&self) -> bool {
        self.iter().all(|v| v.is_zero_value())
    }
}

// ---- maps ------------------------------------------------------------------

/// A Go map key type: string kinds, integer kinds, or a TextMarshaler.
pub trait MapKey: Sized {
    /// Go `resolveKeyName`.
    fn key_string(&self) -> Result<Cow<'_, str>>;
    /// Decodes a key (Go object(): string kinds, ParseInt/ParseUint, or
    /// UnmarshalText). `Ok(None)` means the key was rejected and the error
    /// was saved in the decode state.
    fn key_from_str(key: &str, d: &mut super::DecodeState<'_>, offset: i64) -> Result<Option<Self>>;
    /// `reflect.Type.String()` of the key type.
    fn key_type_name() -> Cow<'static, str>;
}

impl MapKey for String {
    fn key_string(&self) -> Result<Cow<'_, str>> {
        Ok(Cow::Borrowed(self.as_str()))
    }
    fn key_from_str(key: &str, _d: &mut super::DecodeState<'_>, _offset: i64) -> Result<Option<Self>> {
        Ok(Some(key.to_string()))
    }
    fn key_type_name() -> Cow<'static, str> {
        Cow::Borrowed("string")
    }
}

macro_rules! int_key {
    ($($t:ty => $name:literal, $parse:ident),*) => {$(
        impl MapKey for $t {
            fn key_string(&self) -> Result<Cow<'_, str>> {
                Ok(Cow::Owned(self.to_string()))
            }
            fn key_from_str(key: &str, d: &mut super::DecodeState<'_>, offset: i64) -> Result<Option<Self>> {
                match crate::json::decode::$parse(key).and_then(|n| <$t>::try_from(n).ok()) {
                    Some(v) => Ok(Some(v)),
                    None => {
                        let t = d.type_name(|| Cow::Borrowed($name));
                        d.save_type_error_at(format!("number {key}"), t, offset);
                        Ok(None)
                    }
                }
            }
            fn key_type_name() -> Cow<'static, str> { Cow::Borrowed($name) }
        }
    )*};
}
int_key!(
    i8 => "int8", parse_go_int, i16 => "int16", parse_go_int, i32 => "int32", parse_go_int,
    i64 => "int64", parse_go_int, u8 => "uint8", parse_go_uint, u16 => "uint16", parse_go_uint,
    u32 => "uint32", parse_go_uint, u64 => "uint64", parse_go_uint
);

/// Go mapEncoder: keys sorted by their string form, then encoded.
pub fn marshal_map<'a, K, V, I>(entries: I, len: usize, e: &mut EncodeState) -> Result<()>
where
    K: MapKey + 'a,
    V: Marshal + 'a,
    I: Iterator<Item = (&'a K, &'a V)>,
{
    let mut sv: Vec<(Cow<'a, str>, &'a V)> = Vec::with_capacity(len);
    for (k, v) in entries {
        let ks = k.key_string()?;
        sv.push((ks, v));
    }
    sv.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    e.buf.push(b'{');
    for (i, (k, v)) in sv.iter().enumerate() {
        if i > 0 {
            e.buf.push(b',');
        }
        append_string(&mut e.buf, k.as_bytes(), e.escape_html);
        e.buf.push(b':');
        v.marshal_json(e)?;
    }
    e.buf.push(b'}');
    Ok(())
}

/// A non-nil Go map (never `null`; use `GoMap` for nil).
impl<K: MapKey, V: Marshal> Marshal for BTreeMap<K, V> {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        marshal_map(self.iter(), self.len(), e)
    }
    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
    fn is_zero_value(&self) -> bool {
        false
    }
}

impl<K: MapKey, V: Marshal, S> Marshal for HashMap<K, V, S> {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        marshal_map(self.iter(), self.len(), e)
    }
    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
    fn is_zero_value(&self) -> bool {
        false
    }
}

/// Go `struct{}`: encodes as `{}`; decoding accepts any object (every key
/// is unknown).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EmptyStruct;

impl Marshal for EmptyStruct {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        e.buf.extend_from_slice(b"{}");
        Ok(())
    }
    fn is_zero_value(&self) -> bool {
        true
    }
}

impl Marshal for () {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        e.buf.extend_from_slice(b"null");
        Ok(())
    }
    fn is_empty_value(&self) -> bool {
        true
    }
    fn is_zero_value(&self) -> bool {
        true
    }
}

/// Go `json.Marshal`.
pub fn marshal<T: Marshal + ?Sized>(v: &T) -> Result<Vec<u8>> {
    let mut e = EncodeState::new(true);
    v.marshal_json(&mut e)?;
    Ok(e.into_bytes())
}

/// `json.Marshal` without HTML escaping (what an Encoder with
/// `SetEscapeHTML(false)` writes, minus the newline).
pub fn marshal_no_html_escape<T: Marshal + ?Sized>(v: &T) -> Result<Vec<u8>> {
    let mut e = EncodeState::new(false);
    v.marshal_json(&mut e)?;
    Ok(e.into_bytes())
}

/// `string(json.Marshal(v))` for convenience; the output is always UTF-8.
pub fn marshal_string<T: Marshal + ?Sized>(v: &T) -> Result<String> {
    Ok(String::from_utf8(marshal(v)?).expect("json output is UTF-8"))
}

/// Go `json.MarshalIndent`.
pub fn marshal_indent<T: Marshal + ?Sized>(v: &T, prefix: &str, indent: &str) -> Result<Vec<u8>> {
    let b = marshal(v)?;
    let mut out = Vec::with_capacity(2 * b.len());
    super::indent::indent(&mut out, &b, prefix, indent)?;
    Ok(out)
}
