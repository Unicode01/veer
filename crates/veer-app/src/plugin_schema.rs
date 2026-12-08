//! Port of internal/app/plugin_schema.go: the JSON Schema (draft 2020-12)
//! contracts of resources, actions and events: their canonical form and
//! digest, compilation (no external references, formats asserted) and
//! validation of values.
//!
//! The canonical form and the digest are persisted (resource schema rows)
//! and compared across versions, so they are Go's byte for byte: Go
//! `json.Marshal` of the document decoded with numbers kept as literals.
//!
//! Go compiles and validates with github.com/santhosh-tekuri/jsonschema/v6;
//! this port uses boon, the Rust implementation of the same author with the
//! same validation model and error tree, and renders its errors in Go's
//! words (kind/kind.go, output.go, the English printer of
//! golang.org/x/text that groups digits). boon is vendored with an exact
//! `multipleOf` (third_party/boon/RIIR-PATCHES.md). Go deviations: the
//! texts of `format` and regex-syntax failures come from boon and the
//! regex crate; enum/const values print from their parsed form (`2.5`
//! where Go keeps the literal `2.50`); minimum, maximum and their exclusive
//! forms compare f64 values where Go compares the exact decimals, and a
//! literal beyond f64's range (`1e400`) stays a number as ±f64::MAX.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::json::{self, Decoder, GoValue, RawJson};

use crate::plugin_manifest::trim_lower;

pub const PLUGIN_SCHEMA_MAX_BYTES: usize = 64 << 10;
pub const PLUGIN_SCHEMA_MAX_VERSION: i64 = 1_000_000;
pub const PLUGIN_SCHEMA_CACHE_LIMIT: usize = 512;

/// A compiled schema (Go `*jsonschema.Schema`).
pub struct PluginSchema {
    schemas: boon::Schemas,
    index: boon::SchemaIndex,
}

fn plugin_schemas() -> &'static Mutex<HashMap<String, Arc<PluginSchema>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<PluginSchema>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Go `pluginSchemaLoader`: no schema may load another document.
struct PluginSchemaLoader;

impl boon::UrlLoader for PluginSchemaLoader {
    fn load(&self, url: &str) -> std::result::Result<serde_json::Value, Box<dyn std::error::Error>> {
        Err(format!("external schema reference {} is not allowed", veer_gocompat::fmt::quote(url)).into())
    }
}

/// Go `jsonschema.UnmarshalJSON`: one JSON value with numbers kept as
/// `json.Number`, nothing but whitespace after it.
fn unmarshal_schema_json(data: &[u8]) -> std::result::Result<GoValue, json::Error> {
    let mut decoder = Decoder::new(data);
    decoder.use_number();
    let mut document = GoValue::Nil;
    decoder.decode(&mut document)?;
    match decoder.token() {
        Err(err) if err.is_eof() => Ok(document),
        _ => Err(json::Error::msg("invalid character after top-level value")),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Go `normalizePluginSchema`: defaults the version, canonicalizes the
/// schema, fills its digest and compiles it.
pub fn normalize_plugin_schema(version: &mut i64, raw: &mut RawJson, digest: &mut String) -> Result<()> {
    if *version <= 0 {
        *version = 1;
    }
    if *version > PLUGIN_SCHEMA_MAX_VERSION {
        return Err(anyhow!("schema_version exceeds {PLUGIN_SCHEMA_MAX_VERSION}"));
    }
    *digest = String::new();
    if raw.is_empty() || trim_ascii(raw.as_bytes()) == b"null" {
        *raw = RawJson::nil();
        return Ok(());
    }
    if raw.len() > PLUGIN_SCHEMA_MAX_BYTES {
        return Err(anyhow!("schema exceeds {PLUGIN_SCHEMA_MAX_BYTES} bytes"));
    }
    let document = unmarshal_schema_json(raw.as_bytes()).map_err(|err| anyhow!("schema must be valid JSON: {err}"))?;
    if !matches!(document, GoValue::Object(_)) {
        return Err(anyhow!("schema must be a JSON object"));
    }
    let canonical = json::marshal(&document).map_err(|err| anyhow!("canonicalize schema: {err}"))?;
    if canonical.len() > PLUGIN_SCHEMA_MAX_BYTES {
        return Err(anyhow!("schema exceeds {PLUGIN_SCHEMA_MAX_BYTES} bytes"));
    }
    *digest = sha256_hex(&canonical);
    *raw = RawJson::new(canonical);
    compile_plugin_schema(digest, raw).map_err(|err| anyhow!("schema: {err:#}"))?;
    Ok(())
}

/// `bytes.TrimSpace` (a raw JSON value has at most ASCII whitespace
/// around it).
fn trim_ascii(data: &[u8]) -> &[u8] {
    let is_space = |b: &u8| matches!(*b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c');
    let start = data.iter().position(|b| !is_space(b)).unwrap_or(data.len());
    let end = data.iter().rposition(|b| !is_space(b)).map_or(start, |i| i + 1);
    &data[start..end.max(start)]
}

/// Go `validatePluginSchema`: `data` is valid JSON matching the schema.
pub fn validate_plugin_schema(digest: &str, raw: &RawJson, data: &[u8]) -> Result<()> {
    if !json::valid(data) {
        return Err(anyhow!("value is not valid JSON"));
    }
    if raw.is_empty() {
        return Ok(());
    }
    let schema = compile_plugin_schema(digest, raw).map_err(|err| anyhow!("schema is invalid: {err:#}"))?;
    let instance = unmarshal_schema_json(data).map_err(|err| anyhow!("value is invalid JSON: {err}"))?;
    let instance = go_value_to_serde(&instance);
    if let Err(err) = schema.schemas.validate(&instance, schema.index) {
        return Err(anyhow!("value does not match schema: {}", compact_plugin_schema_error(&go_validation_error_text(&err))));
    }
    Ok(())
}

/// Go `compilePluginSchema`: the compiled schema for a canonical schema
/// and its digest, from the cache when compiled before.
pub fn compile_plugin_schema(digest: &str, raw: &RawJson) -> Result<Arc<PluginSchema>> {
    let digest = trim_lower(digest);
    if raw.is_empty() || digest.len() != 64 {
        return Err(anyhow!("schema digest is missing or invalid"));
    }
    if sha256_hex(raw.as_bytes()) != digest {
        return Err(anyhow!("schema digest does not match schema content"));
    }
    if let Some(schema) = plugin_schemas().lock().unwrap_or_else(PoisonError::into_inner).get(&digest) {
        return Ok(schema.clone());
    }
    let document = unmarshal_schema_json(raw.as_bytes()).map_err(|err| anyhow!("{err}"))?;
    let document = go_value_to_serde(&document);
    let mut compiler = boon::Compiler::new();
    compiler.set_default_draft(boon::Draft::V2020_12);
    compiler.enable_format_assertions();
    compiler.use_loader(Box::new(PluginSchemaLoader));
    let location = format!("https://veer.invalid/plugin-schema/{digest}/schema.json");
    compiler.add_resource(&location, document).map_err(|err| anyhow!("{}", go_compile_error_text(&err)))?;
    let mut schemas = boon::Schemas::new();
    let index = compiler.compile(&location, &mut schemas).map_err(|err| anyhow!("{}", go_compile_error_text(&err)))?;
    let schema = Arc::new(PluginSchema { schemas, index });
    let mut cache = plugin_schemas().lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(existing) = cache.get(&digest) {
        return Ok(existing.clone());
    }
    if cache.len() >= PLUGIN_SCHEMA_CACHE_LIMIT {
        cache.clear();
    }
    cache.insert(digest, schema.clone());
    Ok(schema)
}

/// Go `compactPluginSchemaError`: whitespace runs become single spaces,
/// longer than 1024 bytes is cut.
pub fn compact_plugin_schema_error(message: &str) -> String {
    let message = message.split_whitespace().collect::<Vec<_>>().join(" ");
    if message.len() > 1024 {
        // Go cuts bytes; an incomplete rune prints as U+FFFD once encoded.
        return format!("{}...<truncated>", String::from_utf8_lossy(&message.as_bytes()[..1024]));
    }
    message
}

/// A decoded Go JSON value as boon's input (numbers through their text).
fn go_value_to_serde(value: &GoValue) -> serde_json::Value {
    match value {
        GoValue::Nil => serde_json::Value::Null,
        GoValue::Bool(b) => serde_json::Value::Bool(*b),
        GoValue::Number(n) => serde_json::from_str(n.as_str()).unwrap_or_else(|_| {
            // serde_json refuses literals beyond f64 (`1e400`); they stay
            // numbers, the largest finite ones (underflow is 0).
            let f = n.as_str().parse::<f64>().unwrap_or_default().clamp(-f64::MAX, f64::MAX);
            serde_json::Number::from_f64(f).map_or(serde_json::Value::Null, serde_json::Value::Number)
        }),
        GoValue::Float(f) => serde_json::Number::from_f64(*f).map_or(serde_json::Value::Null, serde_json::Value::Number),
        GoValue::Int(i) => serde_json::Value::from(*i),
        GoValue::Uint(u) => serde_json::Value::from(*u),
        GoValue::String(s) => serde_json::Value::String(s.clone()),
        GoValue::Array(items) => serde_json::Value::Array(items.iter().map(go_value_to_serde).collect()),
        GoValue::Object(map) => serde_json::Value::Object(map.iter().map(|(k, v)| (k.clone(), go_value_to_serde(v))).collect()),
        other => serde_json::from_slice(&json::marshal(other).unwrap_or_default()).unwrap_or(serde_json::Value::Null),
    }
}

// ---- Go's error texts (santhosh-tekuri/jsonschema/v6) ----

/// kind.go `quote`: `%q` with `"` unescaped and `'` escaped, in single
/// quotes.
fn kind_quote(s: &str) -> String {
    let q = veer_gocompat::fmt::quote(s);
    let inner = &q[1..q.len() - 1];
    format!("'{}'", inner.replace("\\\"", "\"").replace('\'', "\\'"))
}

fn join_quoted<'a>(items: impl Iterator<Item = &'a str>) -> String {
    items.map(kind_quote).collect::<Vec<_>>().join(", ")
}

/// kind.go `display` of a primitive (Go `%v` of the decoded value).
fn kind_display(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => kind_quote(s),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => "value".to_string(),
        serde_json::Value::Null => "<nil>".to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
    }
}

fn primitive(v: &serde_json::Value) -> bool {
    !matches!(v, serde_json::Value::Array(_) | serde_json::Value::Object(_))
}

/// golang.org/x/text's English `%d`: digits grouped by thousands.
fn group_digits(digits: &str) -> String {
    let (sign, digits) = digits.strip_prefix('-').map_or(("", digits), |d| ("-", d));
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    format!("{sign}{out}")
}

fn xd(n: impl ToString) -> String {
    group_digits(&n.to_string())
}

/// golang.org/x/text's English `%v` of a float64: the shortest `%g`
/// digits, the integer part grouped, an exponent as `×10` and superscript
/// digits.
fn xv_float(f: f64) -> String {
    let g = veer_gocompat::fmt::format_float(f, b'g', -1, 64);
    let (mantissa, exponent) = match g.split_once('e') {
        Some((m, e)) => (m.to_string(), Some(e.to_string())),
        None => (g, None),
    };
    let (int_part, frac) = match mantissa.split_once('.') {
        Some((i, f)) => (i.to_string(), format!(".{f}")),
        None => (mantissa, String::new()),
    };
    let mut out = format!("{}{frac}", group_digits(&int_part));
    if let Some(exponent) = exponent {
        out.push_str("×10");
        for c in exponent.chars() {
            match c {
                '-' => out.push('⁻'),
                '+' => {}
                d => out.push(['⁰', '¹', '²', '³', '⁴', '⁵', '⁶', '⁷', '⁸', '⁹'][d.to_digit(10).unwrap_or(0) as usize]),
            }
        }
    }
    out
}

fn number_f64(n: &serde_json::Number) -> f64 {
    n.as_f64().unwrap_or_default()
}

/// kind.go `LocalizedString` of each error kind.
fn kind_message(kind: &boon::ErrorKind<'_, '_>) -> String {
    use boon::ErrorKind as K;
    match kind {
        K::Group | K::Reference { .. } => "validation failed".to_string(),
        K::Schema { url } => format!("jsonschema validation failed with {}", kind_quote(url)),
        K::ContentSchema => "'contentSchema' failed".to_string(),
        K::PropertyName { prop } => format!("invalid propertyName {}", kind_quote(prop)),
        K::RefCycle { url, kw_loc1, kw_loc2 } => {
            format!("both {kw_loc1} and {kw_loc2} resolve to {} causing reference cycle", veer_gocompat::fmt::quote(url))
        }
        K::FalseSchema => "false schema".to_string(),
        K::Type { got, want } => {
            let want: Vec<String> = want.iter().map(|t| t.to_string()).collect();
            format!("got {got}, want {}", want.join(" or "))
        }
        K::Enum { want } => {
            if want.iter().all(primitive) {
                if want.len() == 1 {
                    return format!("value must be {}", kind_display(&want[0]));
                }
                let want: Vec<String> = want.iter().map(kind_display).collect();
                return format!("value must be one of {}", want.join(", "));
            }
            "'enum' failed".to_string()
        }
        K::Const { want } => {
            if primitive(want) {
                format!("value must be {}", kind_display(want))
            } else {
                "'const' failed".to_string()
            }
        }
        K::Format { got, want, err } => format!("{} is not valid {want}: {err}", kind_display(got)),
        K::MinProperties { got, want } => format!("minProperties: got {}, want {}", xd(got), xd(want)),
        K::MaxProperties { got, want } => format!("maxProperties: got {}, want {}", xd(got), xd(want)),
        K::AdditionalProperties { got } => format!("additional properties {} not allowed", join_quoted(got.iter().map(|s| s.as_ref()))),
        K::Required { want } => {
            if want.len() == 1 {
                format!("missing property {}", kind_quote(want[0]))
            } else {
                format!("missing properties {}", join_quoted(want.iter().copied()))
            }
        }
        K::Dependency { prop, missing } | K::DependentRequired { prop, missing } => {
            format!("properties {} required, if {} exists", join_quoted(missing.iter().copied()), kind_quote(prop))
        }
        K::MinItems { got, want } => format!("minItems: got {}, want {}", xd(got), xd(want)),
        K::MaxItems { got, want } => format!("maxItems: got {}, want {}", xd(got), xd(want)),
        K::Contains => "no items match contains schema".to_string(),
        K::MinContains { got, want } => {
            if got.is_empty() {
                format!("min {} items required to match contains schema, but none matched", xd(want))
            } else {
                let at: Vec<String> = got.iter().map(|i| i.to_string()).collect();
                format!("min {} items required to match contains schema, but matched {} items at {}", xd(want), xd(got.len()), at.join(" "))
            }
        }
        K::MaxContains { got, want } => {
            let at: Vec<String> = got.iter().map(|i| i.to_string()).collect();
            format!("max {} items required to match contains schema, but matched {} items at {}", xd(want), xd(got.len()), at.join(" "))
        }
        K::UniqueItems { got: [i, j] } => format!("items at {} and {} are equal", xd(i), xd(j)),
        K::AdditionalItems { got } => format!("last {} additionalItem(s) not allowed", xd(got)),
        K::MinLength { got, want } => format!("minLength: got {}, want {}", xd(got), xd(want)),
        K::MaxLength { got, want } => format!("maxLength: got {}, want {}", xd(got), xd(want)),
        K::Pattern { got, want } => format!("{} does not match pattern {}", kind_quote(got), kind_quote(want)),
        K::ContentEncoding { want, err } => format!("value is not {} encoded: {err}", kind_quote(want)),
        K::ContentMediaType { want, err, .. } => format!("value if not of mediatype {}: {err}", kind_quote(want)),
        K::Minimum { got, want } => format!("minimum: got {}, want {}", xv_float(number_f64(got)), xv_float(number_f64(want))),
        K::Maximum { got, want } => format!("maximum: got {}, want {}", xv_float(number_f64(got)), xv_float(number_f64(want))),
        K::ExclusiveMinimum { got, want } => {
            format!("exclusiveMinimum: got {}, want {}", xv_float(number_f64(got)), xv_float(number_f64(want)))
        }
        K::ExclusiveMaximum { got, want } => {
            format!("exclusiveMaximum: got {}, want {}", xv_float(number_f64(got)), xv_float(number_f64(want)))
        }
        K::MultipleOf { got, want } => format!("multipleOf: got {}, want {}", xv_float(number_f64(got)), xv_float(number_f64(want))),
        K::Not => "'not' failed".to_string(),
        K::AllOf => "'allOf' failed".to_string(),
        K::AnyOf => "'anyOf' failed".to_string(),
        K::OneOf(None) => "'oneOf' failed, none matched".to_string(),
        K::OneOf(Some((i, j))) => format!("'oneOf' failed, subschemas {}, {} matched", xd(i), xd(j)),
    }
}

/// output.go `display` (not verbose): `ValidationError.Error()`.
///
/// boon drops an `allOf`/`anyOf`/`oneOf` error with a single cause and
/// keeps only the cause; Go keeps the node. A cause whose schema location
/// is `<parent>/allOf/<n>` (`anyOf`, `oneOf`) under a parent that is not
/// such a node was one of those, so the node is printed again here.
pub fn go_validation_error_text(err: &boon::ValidationError<'_, '_>) -> String {
    fn line(sb: &mut String, indent: usize, text: &str) {
        if indent > 0 {
            sb.push('\n');
            for _ in 0..indent - 1 {
                sb.push_str("  ");
            }
            sb.push_str("- ");
        }
        sb.push_str(text);
    }
    fn dropped_combinator(rel: &str) -> Option<(&'static str, &str)> {
        for (keyword, message) in [("/allOf/", "'allOf' failed"), ("/anyOf/", "'anyOf' failed"), ("/oneOf/", "'oneOf' failed, none matched")] {
            if let Some(rest) = rel.strip_prefix(keyword) {
                let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
                if digits > 0 {
                    return Some((message, &rest[digits..]));
                }
            }
        }
        None
    }
    fn display(e: &boon::ValidationError<'_, '_>, sb: &mut String, mut indent: usize, parent: Option<(&str, &str)>) {
        if let Some((base, location)) = parent {
            let mut rel = e.schema_url.strip_prefix(base);
            while let Some((message, rest)) = rel.and_then(dropped_combinator) {
                line(sb, indent, &format!("at {}: {message}", kind_quote(location)));
                indent += 1;
                rel = Some(rest);
            }
        }
        let skip = e.causes.len() == 1 && matches!(e.kind, boon::ErrorKind::Reference { .. });
        if !skip {
            if let boon::ErrorKind::Schema { .. } = e.kind {
                line(sb, indent, &kind_message(&e.kind));
            } else {
                line(sb, indent, &format!("at {}: {}", kind_quote(&e.instance_location.to_string()), kind_message(&e.kind)));
            }
            indent += 1;
        }
        let location = e.instance_location.to_string();
        let base = match &e.kind {
            boon::ErrorKind::AllOf | boon::ErrorKind::AnyOf | boon::ErrorKind::OneOf(_) => None,
            boon::ErrorKind::Reference { url, .. } => Some(*url),
            _ => Some(e.schema_url),
        };
        for cause in &e.causes {
            display(cause, sb, indent, base.map(|base| (base, location.as_str())));
        }
    }
    let mut sb = String::new();
    display(err, &mut sb, 0, None);
    sb
}

/// The `Error()` texts of the Go library's compile errors.
fn go_compile_error_text(err: &boon::CompileError) -> String {
    use boon::CompileError as E;
    let q = veer_gocompat::fmt::quote;
    match err {
        E::ParseUrlError { url, src } => format!("error in parsing {}: {src}", q(url)),
        E::LoadUrlError { url, src } => format!("failing loading {}: {src}", q(url)),
        E::UnsupportedUrlScheme { url } => format!("no URLLoader registered for {}", q(url)),
        E::InvalidMetaSchemaUrl { url, src } => format!("invalid $schema in {}: {src}", q(url)),
        E::UnsupportedDraft { url } => format!("draft {} is not supported", q(url)),
        E::MetaSchemaCycle { url } => format!("cycle in resolving $schema in {}", q(url)),
        E::ValidationError { url, src } => format!("{} is not valid against metaschema: {}", q(url), go_validation_error_text(src)),
        E::ParseIdError { loc } => format!("error in parsing id at {}", q(loc)),
        E::ParseAnchorError { loc } => format!("error in parsing anchor at {}", q(loc)),
        E::DuplicateId { url, id, ptr1, ptr2 } => format!("duplicate id {} in {} at {} and {}", q(id), q(url), q(ptr1), q(ptr2)),
        E::DuplicateAnchor { anchor, url, ptr1, ptr2 } => {
            format!("duplicate anchor {} in {} at {} and {}", q(anchor), q(url), q(ptr1), q(ptr2))
        }
        E::InvalidJsonPointer(url) => format!("invalid json-pointer {}", q(url)),
        E::JsonPointerNotFound(url) => format!("json-pointer in {} not found", q(url)),
        E::AnchorNotFound { url, reference } => format!("anchor in {} not found in schema {}", q(reference), q(url)),
        E::UnsupportedVocabulary { url, vocabulary } => format!("unsupported vocabulary {} in {}", q(vocabulary), q(url)),
        E::InvalidRegex { url, regex, src } => format!("invalid regex {} at {}: {src}", q(regex), q(url)),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x_text_number_formatting() {
        assert_eq!(xd(999), "999");
        assert_eq!(xd(1000), "1,000");
        assert_eq!(xd(1234567), "1,234,567");
        assert_eq!(group_digits("-1234"), "-1,234");
        for (f, want) in [
            (0.0, "0"),
            (1.5, "1.5"),
            (1000.0, "1,000"),
            (1234.5, "1,234.5"),
            (1e6, "1×10⁰⁶"),
            (1e21, "1×10²¹"),
            (1.25e-7, "1.25×10⁻⁰⁷"),
            (-2500.75, "-2,500.75"),
            (123456789.125, "1.23456789125×10⁰⁸"),
        ] {
            assert_eq!(xv_float(f), want, "{f}");
        }
    }

    #[test]
    fn normalize_canonicalizes_and_digests() {
        let mut version = 0;
        let mut raw = RawJson::new(br#" {"type":"object", "properties":{"b":{"type":"integer"},"a":{"maximum":1.50}}} "#.to_vec());
        let mut digest = String::new();
        normalize_plugin_schema(&mut version, &mut raw, &mut digest).unwrap();
        assert_eq!(version, 1);
        assert_eq!(raw.as_bytes(), br#"{"properties":{"a":{"maximum":1.50},"b":{"type":"integer"}},"type":"object"}"#);
        assert_eq!(digest, sha256_hex(raw.as_bytes()));
        let err = validate_plugin_schema(&digest, &raw, br#"{"b":"x","a":2}"#).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.starts_with("value does not match schema: jsonschema validation failed with '"), "{text}");
        assert!(text.contains("at '/b': got string, want integer"), "{text}");
        validate_plugin_schema(&digest, &raw, br#"{"b":3}"#).unwrap();
        assert_eq!(format!("{:#}", validate_plugin_schema(&digest, &raw, b"{").unwrap_err()), "value is not valid JSON");

        for (input, want) in [
            ("[1]", "schema must be a JSON object"),
            ("{} {}", "schema must be valid JSON: invalid character after top-level value"),
        ] {
            let (mut version, mut raw, mut digest) = (1, RawJson::new(input.as_bytes().to_vec()), String::new());
            assert_eq!(format!("{:#}", normalize_plugin_schema(&mut version, &mut raw, &mut digest).unwrap_err()), want);
        }
        // multipleOf is exact on decimals (the patched boon), as Go's big.Rat.
        let (mut version, mut raw, mut digest) = (1, RawJson::new(br#"{"multipleOf":0.01}"#.to_vec()), String::new());
        normalize_plugin_schema(&mut version, &mut raw, &mut digest).unwrap();
        for ok in ["0.07", "1.23", "-0.2", "100", "0"] {
            validate_plugin_schema(&digest, &raw, ok.as_bytes()).unwrap_or_else(|err| panic!("{ok}: {err:#}"));
        }
        let text = format!("{:#}", validate_plugin_schema(&digest, &raw, b"0.075").unwrap_err());
        assert!(text.ends_with("at '': multipleOf: got 0.075, want 0.01"), "{text}");
        // A literal beyond f64 stays a number.
        let (mut version, mut raw, mut digest) = (1, RawJson::new(br#"{"type":"string"}"#.to_vec()), String::new());
        normalize_plugin_schema(&mut version, &mut raw, &mut digest).unwrap();
        let text = format!("{:#}", validate_plugin_schema(&digest, &raw, b"-1e999").unwrap_err());
        assert!(text.ends_with("at '': got number, want string"), "{text}");

        let (mut version, mut raw, mut digest) = (1, RawJson::new(b" null ".to_vec()), "x".to_string());
        normalize_plugin_schema(&mut version, &mut raw, &mut digest).unwrap();
        assert!(raw.is_nil() && digest.is_empty());
    }
}
