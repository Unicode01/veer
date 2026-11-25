//! Go `encoding/json`, byte for byte (Go 1.26, the version the daemon is
//! built with).
//!
//! Port of encoding/json encode.go, decode.go, scanner.go, indent.go,
//! stream.go, fold.go and tags.go.
//!
//! - [`marshal`], [`marshal_indent`], [`Encoder`] produce the bytes
//!   `json.Marshal`, `json.MarshalIndent` and `json.NewEncoder(w).Encode`
//!   do: struct fields in Go order, map keys sorted by their string form,
//!   `<>&` and U+2028/U+2029 escaped (off with
//!   [`Encoder::set_escape_html`]), invalid UTF-8 as U+FFFD, Go float
//!   formatting, `[]byte` as base64, `null` for nil slices, maps, pointers
//!   and interfaces, `RawMessage` validated and compacted.
//! - [`unmarshal`] and [`Decoder`] decode with Go's rules (see
//!   [`decode`] module docs) and error texts.
//!
//! Types implement [`Marshal`] and [`Unmarshal`]. veer-model's generated
//! types and [`go_json_struct!`](crate::go_json_struct) provide struct
//! impls; nil-aware containers are [`GoSlice`] and [`GoMap`]; `interface{}`
//! is [`GoValue`]. Go type names in decode errors come from the field
//! declarations (`as "int"` in the macro) or [`unmarshal_as`] at the top
//! level; otherwise the Rust type's default (`i64` -> "int64") is used.
//!
//! Not reproduced (no daemon caller needs them): cycle detection, generic
//! TextMarshaler map keys and values (implement [`MapKey`]/[`Marshal`] by
//! hand for such a type), decoding into the spare capacity of an existing
//! slice (Go reuses old elements beyond `len`; here they start zeroed),
//! decoding through a non-nil pointer held in an `interface{}`, and
//! SyntaxError/UnmarshalTypeError offsets beyond the scanner's (type error
//! offsets are approximate; no message prints them).

mod collections;
pub mod decode;
mod encode;
mod error;
mod indent;
pub mod macros;
mod scanner;
mod stream;
mod value;

pub use collections::{GoMap, GoSlice};
pub use decode::{
    from_slice, parse_go_float, parse_go_int, parse_go_uint, unmarshal, unmarshal_as, unquote, DecodeState, FieldDesc, Kind,
    StructFields, Unmarshal,
};
pub use encode::{
    append_float, append_string, marshal, marshal_array, marshal_indent, marshal_map, marshal_no_html_escape,
    marshal_string, EmptyStruct, EncodeState, MapKey, Marshal, StructWriter,
};
pub use error::{Error, Result};
pub use indent::{compact, html_escape, indent, valid};
pub use stream::{decode_single, Decoder, Encoder, Token};
pub use value::{is_valid_number, GoValue, Number, RawJson};

/// `reflect.Type.Name()` from `reflect.Type.String()`: the part after the
/// last '.' ("app.Config" -> "Config"); "" for anonymous struct types.
pub const fn go_struct_name(type_name: &'static str) -> &'static str {
    let b = type_name.as_bytes();
    if b.len() >= 6
        && b[0] == b's'
        && b[1] == b't'
        && b[2] == b'r'
        && b[3] == b'u'
        && b[4] == b'c'
        && b[5] == b't'
        && (b.len() == 6 || b[6] == b' ' || b[6] == b'{')
    {
        return "";
    }
    let mut i = b.len();
    while i > 0 {
        if b[i - 1] == b'.' {
            let (_, tail) = type_name.split_at(i);
            return tail;
        }
        i -= 1;
    }
    type_name
}

/// Marshals with an [`Encoder`] into a vector: the JSON plus a newline,
/// what Go's `json.NewEncoder(w).Encode(v)` writes.
pub fn encode_to_vec<T: Marshal + ?Sized>(v: &T) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    Encoder::new(&mut out).encode(v)?;
    Ok(out)
}

#[cfg(test)]
mod tests;
