//! Port of github.com/secure-systems-lab/go-securesystemslib v0.11.0
//! `cjson`: the OLPC canonical JSON TUF signs. The value is first encoded
//! with Go's `json.Marshal`, decoded again with `UseNumber`, then written
//! with sorted object keys, no whitespace, strings escaping only `\` and
//! `"`, and integers only (a number that is not an int64 is refused with
//! securesystemslib's message).

use anyhow::{anyhow, Result};
use veer_gocompat::json::{self, GoValue, Marshal};

/// Go `cjson.EncodeCanonical`.
pub fn encode_canonical<T: Marshal + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let data = json::marshal(value).map_err(|err| anyhow!("{err}"))?;
    let mut decoder = json::Decoder::new(data.as_slice());
    decoder.use_number();
    let mut tree = GoValue::Nil;
    decoder.decode(&mut tree).map_err(|err| anyhow!("{err}"))?;
    let mut out = Vec::with_capacity(data.len());
    encode_value(&tree, &mut out)?;
    Ok(out)
}

/// Go `encodeCanonicalString`.
fn encode_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for b in s.bytes() {
        if b == b'\\' || b == b'"' {
            out.push(b'\\');
        }
        out.push(b);
    }
    out.push(b'"');
}

/// Go `encodeCanonical`.
fn encode_value(value: &GoValue, out: &mut Vec<u8>) -> Result<()> {
    match value {
        GoValue::String(s) => encode_string(s, out),
        GoValue::Bool(true) => out.extend_from_slice(b"true"),
        GoValue::Bool(false) => out.extend_from_slice(b"false"),
        GoValue::Number(number) => {
            if number.as_str().parse::<i64>().is_err() || !go_parse_int_syntax(number.as_str()) {
                return Err(anyhow!("Can't canonicalize floating point number '{}'", number.as_str()));
            }
            out.extend_from_slice(number.as_str().as_bytes());
        }
        GoValue::Nil => out.extend_from_slice(b"null"),
        GoValue::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                encode_value(item, out)?;
                if i + 1 < items.len() {
                    out.push(b',');
                }
            }
            out.push(b']');
        }
        GoValue::Object(map) => {
            out.push(b'{');
            for (i, (key, item)) in map.iter().enumerate() {
                encode_string(key, out);
                out.push(b':');
                encode_value(item, out)?;
                if i + 1 < map.len() {
                    out.push(b',');
                }
            }
            out.push(b'}');
        }
        // A decode with UseNumber yields only the kinds above.
        other => return Err(anyhow!("Can't canonicalize '{}' of type '{}'", other.sprint(), "unknown")),
    }
    Ok(())
}

/// The syntax `strconv.ParseInt(s, 10, 64)` accepts for a JSON number: an
/// optional sign and decimal digits (Rust's `i64::from_str` also takes a
/// leading `+`, which JSON numbers never have).
fn go_parse_int_syntax(s: &str) -> bool {
    let digits = s.strip_prefix('-').unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}
