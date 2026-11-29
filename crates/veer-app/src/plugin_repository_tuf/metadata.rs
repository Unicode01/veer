//! Port of go-tuf v2 `metadata` (types.go, marshal.go, keys.go and the
//! parts of metadata.go the repository code uses): the four top-level
//! roles, their keys, signatures, meta and target files, Go's JSON
//! encoding of them (unrecognized fields kept), signing and threshold
//! verification.
//!
//! Decoding follows go-tuf's `UnmarshalJSON` methods: each object is
//! decoded once into its "Alias" struct (Go's rules: case-insensitive
//! fields, last duplicate wins, Go's type errors) and once into a
//! `map[string]any` whose remaining keys are the unrecognized fields.
//! Encoding is go-tuf's `MarshalJSON`: a map, so keys come out sorted.

use std::borrow::Cow;
use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256, Sha512};
use veer_gocompat::json::{self, DecodeState, EncodeState, GoMap, GoSlice, GoValue, Marshal, RawJson, Unmarshal};
use veer_gocompat::time::GoTime;

use super::cjson::encode_canonical;
use super::TufError;

/// Go `SPECIFICATION_VERSION`.
pub const SPECIFICATION_VERSION: &str = "1.0.31";
pub const ROOT: &str = "root";
pub const SNAPSHOT: &str = "snapshot";
pub const TARGETS: &str = "targets";
pub const TIMESTAMP: &str = "timestamp";

pub const KEY_TYPE_ED25519: &str = "ed25519";
pub const KEY_SCHEME_ED25519: &str = "ed25519";

/// Go `UnrecognizedFields map[string]any`.
pub type Unrecognized = BTreeMap<String, GoValue>;

/// Go `HexBytes`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HexBytes(pub Vec<u8>);

/// Go `Hashes`.
pub type Hashes = GoMap<String, HexBytes>;

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Go `hex.DecodeString`'s error texts.
pub fn go_hex_decode(value: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let digit = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(value.len() / 2);
    let mut i = 0;
    while i + 1 < value.len() {
        let hi = digit(value[i]).ok_or_else(|| invalid_hex_byte(value[i]))?;
        let lo = digit(value[i + 1]).ok_or_else(|| invalid_hex_byte(value[i + 1]))?;
        out.push(hi << 4 | lo);
        i += 2;
    }
    if value.len() % 2 == 1 {
        if digit(value[i]).is_none() {
            return Err(invalid_hex_byte(value[i]));
        }
        return Err("encoding/hex: odd length hex string".to_string());
    }
    Ok(out)
}

/// Go `hex.InvalidByteError.Error()`: `%#U` of the byte.
fn invalid_hex_byte(b: u8) -> String {
    let c = b as char;
    if b.is_ascii_graphic() || b == b' ' || b >= 0x80 && char::from_u32(b as u32).is_some_and(|c| !c.is_control()) {
        format!("encoding/hex: invalid byte: U+{:04X} '{c}'", b)
    } else {
        format!("encoding/hex: invalid byte: U+{:04X}", b)
    }
}

impl Unmarshal for HexBytes {
    /// Go `(*HexBytes).UnmarshalJSON`: the raw token must be a quoted string
    /// of even length; its content is hex (no JSON unescaping).
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> json::Result<()> {
        let data = d.raw_value();
        if data.len() < 2 || data.len() % 2 != 0 || data[0] != b'"' || data[data.len() - 1] != b'"' {
            return Err(json::Error::msg("tuf: invalid JSON hex bytes"));
        }
        self.0 = go_hex_decode(&data[1..data.len() - 1]).map_err(json::Error::msg)?;
        Ok(())
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("metadata.HexBytes")
    }
}

impl Marshal for HexBytes {
    fn marshal_json(&self, e: &mut EncodeState) -> json::Result<()> {
        e.write_raw(format!("\"{}\"", hex(&self.0)).as_bytes());
        Ok(())
    }
    fn is_empty_value(&self) -> bool {
        self.0.is_empty()
    }
    fn is_zero_value(&self) -> bool {
        self.0.is_empty()
    }
}

fn hashes_value(hashes: &Hashes) -> GoValue {
    if hashes.is_nil() {
        return GoValue::Nil;
    }
    GoValue::Object(hashes.iter().map(|(k, v)| (k.clone(), GoValue::String(hex(&v.0)))).collect())
}

fn strings_value(values: &GoSlice<String>) -> GoValue {
    if values.is_nil() {
        return GoValue::Nil;
    }
    GoValue::Array(values.iter().map(|v| GoValue::String(v.clone())).collect())
}

fn time_value(t: &GoTime) -> GoValue {
    GoValue::dynamic(t.clone())
}

fn with_unrecognized(unrecognized: &Unrecognized, fields: Vec<(&str, GoValue)>) -> GoValue {
    let mut dict = unrecognized.clone();
    for (name, value) in fields {
        dict.insert(name.to_string(), value);
    }
    GoValue::Object(dict)
}

fn map_value<V>(map: &GoMap<String, Option<V>>, f: impl Fn(&V) -> GoValue) -> GoValue {
    if map.is_nil() {
        return GoValue::Nil;
    }
    GoValue::Object(map.iter().map(|(k, v)| (k.clone(), v.as_ref().map(&f).unwrap_or(GoValue::Nil))).collect())
}

/// One go-tuf `UnmarshalJSON`: the Alias struct and the remaining fields.
fn decode_alias<A: Unmarshal + Default>(data: &[u8], known: &[&str]) -> json::Result<(A, Unrecognized)> {
    let mut alias = A::default();
    json::unmarshal(data, &mut alias)?;
    let mut dict: GoMap<String, GoValue> = GoMap::nil();
    json::unmarshal(data, &mut dict)?;
    let mut rest = dict.into_map();
    for key in known {
        rest.remove(*key);
    }
    Ok((alias, rest))
}

/// Implements Marshal (through `to_value`) and Unmarshal (through the
/// Alias struct) for a go-tuf object type.
macro_rules! tuf_object {
    ($ty:ident, $go:literal, $alias:ident, [$($known:literal),* $(,)?], |$a:ident, $rest:ident| $build:block) => {
        impl Unmarshal for $ty {
            fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> json::Result<()> {
                let data = d.raw_value();
                let ($a, $rest): ($alias, Unrecognized) = decode_alias(data, &[$($known),*])?;
                *self = $build;
                Ok(())
            }
            fn go_type_name() -> Cow<'static, str> {
                Cow::Borrowed($go)
            }
        }

        impl Marshal for $ty {
            fn marshal_json(&self, e: &mut EncodeState) -> json::Result<()> {
                self.to_value().marshal_json(e)
            }
            fn is_zero_value(&self) -> bool {
                false
            }
        }
    };
}

// ---- KeyVal, Key -----------------------------------------------------------

/// Go `KeyVal`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct KeyVal {
    pub public_key: String,
    pub unrecognized: Unrecognized,
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct KeyValAlias ["metadata.Alias"] {
        public: String => "public",
    }
}

impl KeyVal {
    pub fn to_value(&self) -> GoValue {
        with_unrecognized(&self.unrecognized, vec![("public", GoValue::String(self.public_key.clone()))])
    }
}

tuf_object!(KeyVal, "metadata.KeyVal", KeyValAlias, ["public"], |a, rest| { KeyVal { public_key: a.public, unrecognized: rest } });

/// Go `Key`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Key {
    pub key_type: String,
    pub scheme: String,
    pub value: KeyVal,
    pub unrecognized: Unrecognized,
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct KeyAlias ["metadata.Alias"] {
        keytype: String => "keytype",
        scheme: String => "scheme",
        keyval: KeyVal => "keyval" as "metadata.KeyVal",
    }
}

impl Key {
    pub fn to_value(&self) -> GoValue {
        with_unrecognized(
            &self.unrecognized,
            vec![("keytype", GoValue::String(self.key_type.clone())), ("scheme", GoValue::String(self.scheme.clone())), ("keyval", self.value.to_value())],
        )
    }

    /// Go `KeyFromPublicKey` for an Ed25519 public key.
    pub fn from_ed25519_public_key(public_key: &[u8]) -> Key {
        Key {
            key_type: KEY_TYPE_ED25519.to_string(),
            scheme: KEY_SCHEME_ED25519.to_string(),
            value: KeyVal { public_key: hex(public_key), unrecognized: Unrecognized::new() },
            unrecognized: Unrecognized::new(),
        }
    }

    /// Go `(*Key).ID`: the sha256 of the key's canonical JSON, hex.
    pub fn id(&self) -> Result<String> {
        let data = encode_canonical(self).map_err(|err| anyhow!("error creating key ID: {err:#}"))?;
        Ok(hex(&Sha256::digest(&data)))
    }

    /// Go `(*Key).ToPublicKey` for the key types Veer repositories use: the
    /// Ed25519 public key bytes. ECDSA and RSA keys are refused (see the
    /// module docs).
    pub fn to_public_key(&self) -> Result<Vec<u8>> {
        match self.key_type.as_str() {
            KEY_TYPE_ED25519 => go_hex_decode(self.value.public_key.as_bytes()).map_err(|err| anyhow!("{err}")),
            _ => Err(anyhow!("unsupported public key type")),
        }
    }
}

tuf_object!(Key, "metadata.Key", KeyAlias, ["keytype", "scheme", "keyval"], |a, rest| {
    Key { key_type: a.keytype, scheme: a.scheme, value: a.keyval, unrecognized: rest }
});

// ---- Role, Signature -------------------------------------------------------

/// Go `Role`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Role {
    pub key_ids: GoSlice<String>,
    pub threshold: i64,
    pub unrecognized: Unrecognized,
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct RoleAlias ["metadata.Alias"] {
        keyids: GoSlice<String> => "keyids" as "[]string",
        threshold: i64 => "threshold" as "int",
    }
}

impl Role {
    pub fn to_value(&self) -> GoValue {
        with_unrecognized(&self.unrecognized, vec![("keyids", strings_value(&self.key_ids)), ("threshold", GoValue::Int(self.threshold))])
    }
}

tuf_object!(Role, "metadata.Role", RoleAlias, ["keyids", "threshold"], |a, rest| { Role { key_ids: a.keyids, threshold: a.threshold, unrecognized: rest } });

/// Go `Signature`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Signature {
    pub key_id: String,
    pub signature: HexBytes,
    pub unrecognized: Unrecognized,
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct SignatureAlias ["metadata.Alias"] {
        keyid: String => "keyid",
        sig: HexBytes => "sig" as "metadata.HexBytes",
    }
}

impl Signature {
    pub fn to_value(&self) -> GoValue {
        with_unrecognized(&self.unrecognized, vec![("keyid", GoValue::String(self.key_id.clone())), ("sig", GoValue::String(hex(&self.signature.0)))])
    }
}

tuf_object!(Signature, "metadata.Signature", SignatureAlias, ["keyid", "sig"], |a, rest| {
    Signature { key_id: a.keyid, signature: a.sig, unrecognized: rest }
});

// ---- MetaFiles, TargetFiles ------------------------------------------------

/// Go `MetaFiles`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MetaFiles {
    pub length: i64,
    pub hashes: Hashes,
    pub version: i64,
    pub unrecognized: Unrecognized,
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct MetaFilesAlias ["metadata.Alias"] {
        length: i64 => "length" as "int64",
        hashes: Hashes => "hashes" as "metadata.Hashes",
        version: i64 => "version" as "int64",
    }
}

impl MetaFiles {
    /// Go `MetaFile(version)`.
    pub fn new(version: i64) -> MetaFiles {
        MetaFiles { length: 0, hashes: GoMap::new(), version: version.max(1), unrecognized: Unrecognized::new() }
    }

    pub fn to_value(&self) -> GoValue {
        let mut fields = Vec::new();
        if self.length != 0 {
            fields.push(("length", GoValue::Int(self.length)));
        }
        if !self.hashes.is_empty() {
            fields.push(("hashes", hashes_value(&self.hashes)));
        }
        fields.push(("version", GoValue::Int(self.version)));
        with_unrecognized(&self.unrecognized, fields)
    }

    /// Go `(*MetaFiles).VerifyLengthHashes`: hashes and length are optional.
    pub fn verify_length_hashes(&self, data: &[u8]) -> std::result::Result<(), TufError> {
        if !self.hashes.is_empty() {
            verify_hashes(data, &self.hashes)?;
        }
        if self.length != 0 {
            verify_length(data, self.length)?;
        }
        Ok(())
    }
}

tuf_object!(MetaFiles, "metadata.MetaFiles", MetaFilesAlias, ["length", "hashes", "version"], |a, rest| {
    MetaFiles { length: a.length, hashes: a.hashes, version: a.version, unrecognized: rest }
});

/// Go `TargetFiles`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TargetFiles {
    pub length: i64,
    pub hashes: Hashes,
    pub custom: Option<RawJson>,
    /// Go `Path` (`json:"-"`): the key in the targets map.
    pub path: String,
    pub unrecognized: Unrecognized,
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct TargetFilesAlias ["metadata.Alias"] {
        length: i64 => "length" as "int64",
        hashes: Hashes => "hashes" as "metadata.Hashes",
        custom: Option<RawJson> => "custom" as "*json.RawMessage",
    }
}

impl TargetFiles {
    pub fn to_value(&self) -> GoValue {
        let mut fields = vec![("length", GoValue::Int(self.length)), ("hashes", hashes_value(&self.hashes))];
        if let Some(custom) = &self.custom {
            fields.push(("custom", GoValue::Raw(custom.clone())));
        }
        with_unrecognized(&self.unrecognized, fields)
    }

    /// Go `(*TargetFiles).FromBytes`: the length and the named hashes of
    /// `data` (sha256 when none is named).
    pub fn from_bytes(local_path: &str, data: &[u8], hashes: &[&str]) -> std::result::Result<TargetFiles, TufError> {
        let mut target = TargetFiles { length: data.len() as i64, hashes: GoMap::new(), custom: None, path: local_path.to_string(), unrecognized: Unrecognized::new() };
        let names: &[&str] = if hashes.is_empty() { &["sha256"] } else { hashes };
        for name in names {
            let digest = match *name {
                "sha256" => Sha256::digest(data).to_vec(),
                "sha512" => Sha512::digest(data).to_vec(),
                other => return Err(TufError::Value(format!("failed generating TargetFile - unsupported hashing algorithm - {other}"))),
            };
            target.hashes.insert(name.to_string(), HexBytes(digest));
        }
        Ok(target)
    }

    /// Go `(*TargetFiles).VerifyLengthHashes`: hashes are mandatory.
    pub fn verify_length_hashes(&self, data: &[u8]) -> std::result::Result<(), TufError> {
        if self.hashes.is_empty() {
            return Err(TufError::LengthOrHashMismatch("hashes must not be empty for target files".to_string()));
        }
        verify_hashes(data, &self.hashes)?;
        verify_length(data, self.length)
    }
}

impl Unmarshal for TargetFiles {
    /// Go `(*TargetFiles).UnmarshalJSON`: hashes are mandatory.
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> json::Result<()> {
        let data = d.raw_value();
        let mut alias = TargetFilesAlias::default();
        json::unmarshal(data, &mut alias)?;
        if alias.hashes.is_empty() {
            return Err(json::Error::msg("hashes must not be empty for target files"));
        }
        let mut dict: GoMap<String, GoValue> = GoMap::nil();
        json::unmarshal(data, &mut dict)?;
        let mut rest = dict.into_map();
        for key in ["length", "hashes", "custom"] {
            rest.remove(key);
        }
        *self = TargetFiles { length: alias.length, hashes: alias.hashes, custom: alias.custom, path: String::new(), unrecognized: rest };
        Ok(())
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("metadata.TargetFiles")
    }
}

impl Marshal for TargetFiles {
    fn marshal_json(&self, e: &mut EncodeState) -> json::Result<()> {
        self.to_value().marshal_json(e)
    }
    fn is_zero_value(&self) -> bool {
        false
    }
}

/// Go `verifyLength`.
fn verify_length(data: &[u8], length: i64) -> std::result::Result<(), TufError> {
    let got = data.len() as i64;
    if length != got {
        return Err(TufError::LengthOrHashMismatch(format!("length verification failed - expected {length}, got {got}")));
    }
    Ok(())
}

/// Go `verifyHashes`. Go walks the map in random order; here the names
/// come sorted, so with several bad hashes the first failing name is
/// reported deterministically.
fn verify_hashes(data: &[u8], hashes: &Hashes) -> std::result::Result<(), TufError> {
    for (name, value) in hashes.iter() {
        let digest = match name.as_str() {
            "sha256" => Sha256::digest(data).to_vec(),
            "sha512" => Sha512::digest(data).to_vec(),
            other => return Err(TufError::LengthOrHashMismatch(format!("hash verification failed - unknown hashing algorithm - {other}"))),
        };
        if hex(&value.0) != hex(&digest) {
            return Err(TufError::LengthOrHashMismatch(format!("hash verification failed - mismatch for algorithm {name}")));
        }
    }
    Ok(())
}

// ---- Delegations -----------------------------------------------------------

/// Go `DelegatedRole`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DelegatedRole {
    pub name: String,
    pub key_ids: GoSlice<String>,
    pub threshold: i64,
    pub terminating: bool,
    pub path_hash_prefixes: GoSlice<String>,
    pub paths: GoSlice<String>,
    pub unrecognized: Unrecognized,
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct DelegatedRoleAlias ["metadata.Alias"] {
        name: String => "name",
        keyids: GoSlice<String> => "keyids" as "[]string",
        threshold: i64 => "threshold" as "int",
        terminating: bool => "terminating",
        path_hash_prefixes: GoSlice<String> => "path_hash_prefixes" as "[]string",
        paths: GoSlice<String> => "paths" as "[]string",
    }
}

impl DelegatedRole {
    /// Go `DelegatedRole.MarshalJSON` (which refuses both path kinds).
    pub fn to_value(&self) -> std::result::Result<GoValue, TufError> {
        let mut fields = vec![
            ("name", GoValue::String(self.name.clone())),
            ("keyids", strings_value(&self.key_ids)),
            ("threshold", GoValue::Int(self.threshold)),
            ("terminating", GoValue::Bool(self.terminating)),
        ];
        if !self.paths.is_nil() && !self.path_hash_prefixes.is_nil() {
            return Err(TufError::Value("failed to marshal: not allowed to have both \"paths\" and \"path_hash_prefixes\" present".to_string()));
        }
        if !self.paths.is_nil() {
            fields.push(("paths", strings_value(&self.paths)));
        } else if !self.path_hash_prefixes.is_nil() {
            fields.push(("path_hash_prefixes", strings_value(&self.path_hash_prefixes)));
        }
        Ok(with_unrecognized(&self.unrecognized, fields))
    }
}

impl Unmarshal for DelegatedRole {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> json::Result<()> {
        let data = d.raw_value();
        let (a, rest): (DelegatedRoleAlias, Unrecognized) =
            decode_alias(data, &["name", "keyids", "threshold", "terminating", "paths", "path_hash_prefixes"])?;
        *self = DelegatedRole {
            name: a.name,
            key_ids: a.keyids,
            threshold: a.threshold,
            terminating: a.terminating,
            path_hash_prefixes: a.path_hash_prefixes,
            paths: a.paths,
            unrecognized: rest,
        };
        Ok(())
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("metadata.DelegatedRole")
    }
}

impl Marshal for DelegatedRole {
    fn marshal_json(&self, e: &mut EncodeState) -> json::Result<()> {
        match self.to_value() {
            Ok(value) => value.marshal_json(e),
            Err(err) => Err(json::Error::Marshaler { type_name: "metadata.DelegatedRole".to_string(), source_func: "MarshalJSON", err: Box::new(json::Error::msg(err.to_string())) }),
        }
    }
    fn is_zero_value(&self) -> bool {
        false
    }
}

/// Go `SuccinctRoles`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SuccinctRoles {
    pub key_ids: GoSlice<String>,
    pub threshold: i64,
    pub bit_length: i64,
    pub name_prefix: String,
    pub unrecognized: Unrecognized,
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct SuccinctRolesAlias ["metadata.Alias"] {
        keyids: GoSlice<String> => "keyids" as "[]string",
        threshold: i64 => "threshold" as "int",
        bit_length: i64 => "bit_length" as "int",
        name_prefix: String => "name_prefix",
    }
}

impl SuccinctRoles {
    pub fn to_value(&self) -> GoValue {
        with_unrecognized(
            &self.unrecognized,
            vec![
                ("keyids", strings_value(&self.key_ids)),
                ("threshold", GoValue::Int(self.threshold)),
                ("bit_length", GoValue::Int(self.bit_length)),
                ("name_prefix", GoValue::String(self.name_prefix.clone())),
            ],
        )
    }
}

impl Unmarshal for SuccinctRoles {
    /// Go `(*SuccinctRoles).UnmarshalJSON`: bit_length is 1 to 32.
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> json::Result<()> {
        let data = d.raw_value();
        let mut a = SuccinctRolesAlias::default();
        json::unmarshal(data, &mut a)?;
        if a.bit_length < 1 || a.bit_length > 32 {
            return Err(json::Error::msg(format!("invalid bit_length: {}, must be between 1 and 32", a.bit_length)));
        }
        let (_, rest): (SuccinctRolesAlias, Unrecognized) = decode_alias(data, &["keyids", "threshold", "bit_length", "name_prefix"])?;
        *self = SuccinctRoles { key_ids: a.keyids, threshold: a.threshold, bit_length: a.bit_length, name_prefix: a.name_prefix, unrecognized: rest };
        Ok(())
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("metadata.SuccinctRoles")
    }
}

impl Marshal for SuccinctRoles {
    fn marshal_json(&self, e: &mut EncodeState) -> json::Result<()> {
        self.to_value().marshal_json(e)
    }
    fn is_zero_value(&self) -> bool {
        false
    }
}

/// Go `Delegations`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Delegations {
    pub keys: GoMap<String, Option<Key>>,
    pub roles: GoSlice<DelegatedRole>,
    pub succinct_roles: Option<SuccinctRoles>,
    pub unrecognized: Unrecognized,
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct DelegationsAlias ["metadata.Alias"] {
        keys: GoMap<String, Option<Key>> => "keys" as "map[string]*metadata.Key",
        roles: GoSlice<DelegatedRole> => "roles" as "[]metadata.DelegatedRole",
        succinct_roles: Option<SuccinctRoles> => "succinct_roles" as "*metadata.SuccinctRoles",
    }
}

impl Delegations {
    pub fn to_value(&self) -> std::result::Result<GoValue, TufError> {
        let mut fields = vec![("keys", map_value(&self.keys, Key::to_value))];
        if !self.roles.is_nil() {
            let roles = self.roles.iter().map(DelegatedRole::to_value).collect::<std::result::Result<Vec<_>, _>>()?;
            fields.push(("roles", GoValue::Array(roles)));
        } else if let Some(succinct) = &self.succinct_roles {
            fields.push(("succinct_roles", succinct.to_value()));
        }
        Ok(with_unrecognized(&self.unrecognized, fields))
    }
}

impl Unmarshal for Delegations {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> json::Result<()> {
        let data = d.raw_value();
        let (a, rest): (DelegationsAlias, Unrecognized) = decode_alias(data, &["keys", "roles", "succinct_roles"])?;
        *self = Delegations { keys: a.keys, roles: a.roles, succinct_roles: a.succinct_roles, unrecognized: rest };
        Ok(())
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("metadata.Delegations")
    }
}

impl Marshal for Delegations {
    fn marshal_json(&self, e: &mut EncodeState) -> json::Result<()> {
        match self.to_value() {
            Ok(value) => value.marshal_json(e),
            Err(err) => Err(json::Error::msg(err.to_string())),
        }
    }
    fn is_zero_value(&self) -> bool {
        false
    }
}

// ---- the signed portions ---------------------------------------------------

/// What every signed portion offers (Go's `Roles` type constraint).
pub trait SignedType: Marshal + Unmarshal + Default + Clone {
    /// The role name `_type` must carry.
    const TYPE: &'static str;
    /// Go's `json.Marshal` value of the signed portion.
    fn to_value(&self) -> std::result::Result<GoValue, TufError>;
    fn type_name(&self) -> &str;
    fn version(&self) -> i64;
    fn expires(&self) -> &GoTime;
    /// Go `IsExpired`: `reference_time.After(expires)`.
    fn is_expired(&self, reference_time: &GoTime) -> bool {
        reference_time.after(self.expires())
    }
}

macro_rules! signed_marshal {
    ($ty:ident, $go:literal) => {
        impl Marshal for $ty {
            fn marshal_json(&self, e: &mut EncodeState) -> json::Result<()> {
                match SignedType::to_value(self) {
                    Ok(value) => value.marshal_json(e),
                    Err(err) => Err(json::Error::msg(err.to_string())),
                }
            }
            fn is_zero_value(&self) -> bool {
                false
            }
        }
    };
}

/// Go `RootType`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RootType {
    pub type_: String,
    pub spec_version: String,
    pub consistent_snapshot: bool,
    pub version: i64,
    pub expires: GoTime,
    pub keys: GoMap<String, Option<Key>>,
    pub roles: GoMap<String, Option<Role>>,
    pub unrecognized: Unrecognized,
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct RootAlias ["metadata.Alias"] {
        type_: String => "_type",
        spec_version: String => "spec_version",
        consistent_snapshot: bool => "consistent_snapshot",
        version: i64 => "version" as "int64",
        expires: GoTime => "expires" as "time.Time",
        keys: GoMap<String, Option<Key>> => "keys" as "map[string]*metadata.Key",
        roles: GoMap<String, Option<Role>> => "roles" as "map[string]*metadata.Role",
    }
}

impl SignedType for RootType {
    const TYPE: &'static str = ROOT;
    fn to_value(&self) -> std::result::Result<GoValue, TufError> {
        Ok(with_unrecognized(
            &self.unrecognized,
            vec![
                ("_type", GoValue::String(self.type_.clone())),
                ("spec_version", GoValue::String(self.spec_version.clone())),
                ("consistent_snapshot", GoValue::Bool(self.consistent_snapshot)),
                ("version", GoValue::Int(self.version)),
                ("expires", time_value(&self.expires)),
                ("keys", map_value(&self.keys, Key::to_value)),
                ("roles", map_value(&self.roles, Role::to_value)),
            ],
        ))
    }
    fn type_name(&self) -> &str {
        &self.type_
    }
    fn version(&self) -> i64 {
        self.version
    }
    fn expires(&self) -> &GoTime {
        &self.expires
    }
}

impl Unmarshal for RootType {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> json::Result<()> {
        let data = d.raw_value();
        let (a, rest): (RootAlias, Unrecognized) = decode_alias(data, &["_type", "spec_version", "consistent_snapshot", "version", "expires", "keys", "roles"])?;
        *self = RootType {
            type_: a.type_,
            spec_version: a.spec_version,
            consistent_snapshot: a.consistent_snapshot,
            version: a.version,
            expires: a.expires,
            keys: a.keys,
            roles: a.roles,
            unrecognized: rest,
        };
        Ok(())
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("metadata.RootType")
    }
}
signed_marshal!(RootType, "metadata.RootType");

impl RootType {
    /// Go `(*RootType).AddKey`.
    pub fn add_key(&mut self, key: &Key, role: &str) -> Result<()> {
        if !self.roles.contains_key(role) {
            return Err(TufError::Value(format!("role {role} doesn't exist")).into());
        }
        let key_id = key.id()?;
        let entry = self.roles.get_mut(role).expect("role checked above");
        let role_entry = entry.get_or_insert_with(Role::default);
        if !role_entry.key_ids.contains(&key_id) {
            role_entry.key_ids.push(key_id.clone());
        }
        self.keys.insert(key_id, Some(key.clone()));
        Ok(())
    }

    /// Go `(*RootType).RevokeKey`.
    pub fn revoke_key(&mut self, key_id: &str, role: &str) -> Result<()> {
        if !self.roles.contains_key(role) {
            return Err(TufError::Value(format!("role {role} doesn't exist")).into());
        }
        let used = self.roles.get(role).and_then(Option::as_ref).is_some_and(|entry| entry.key_ids.iter().any(|id| id == key_id));
        if !used {
            return Err(TufError::Value(format!("key with id {key_id} is not used by {role}")).into());
        }
        if let Some(Some(entry)) = self.roles.get_mut(role) {
            entry.key_ids = entry.key_ids.iter().filter(|id| id.as_str() != key_id).cloned().collect::<Vec<_>>().into();
        }
        if self.roles.values().flatten().any(|entry| entry.key_ids.iter().any(|id| id == key_id)) {
            return Ok(());
        }
        self.keys.remove(key_id);
        Ok(())
    }
}

/// Go `SnapshotType` and `TimestampType` (the same shape).
macro_rules! meta_type {
    ($ty:ident, $alias:ident, $role:expr, $go:literal) => {
        #[derive(Debug, Clone, Default, PartialEq)]
        pub struct $ty {
            pub type_: String,
            pub spec_version: String,
            pub version: i64,
            pub expires: GoTime,
            pub meta: GoMap<String, Option<MetaFiles>>,
            pub unrecognized: Unrecognized,
        }

        veer_gocompat::go_json_struct! {
            #[derive(Debug, Clone, Default)]
            struct $alias ["metadata.Alias"] {
                type_: String => "_type",
                spec_version: String => "spec_version",
                version: i64 => "version" as "int64",
                expires: GoTime => "expires" as "time.Time",
                meta: GoMap<String, Option<MetaFiles>> => "meta" as "map[string]*metadata.MetaFiles",
            }
        }

        impl SignedType for $ty {
            const TYPE: &'static str = $role;
            fn to_value(&self) -> std::result::Result<GoValue, TufError> {
                Ok(with_unrecognized(
                    &self.unrecognized,
                    vec![
                        ("_type", GoValue::String(self.type_.clone())),
                        ("spec_version", GoValue::String(self.spec_version.clone())),
                        ("version", GoValue::Int(self.version)),
                        ("expires", time_value(&self.expires)),
                        ("meta", map_value(&self.meta, MetaFiles::to_value)),
                    ],
                ))
            }
            fn type_name(&self) -> &str {
                &self.type_
            }
            fn version(&self) -> i64 {
                self.version
            }
            fn expires(&self) -> &GoTime {
                &self.expires
            }
        }

        impl Unmarshal for $ty {
            fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> json::Result<()> {
                let data = d.raw_value();
                let (a, rest): ($alias, Unrecognized) = decode_alias(data, &["_type", "spec_version", "version", "expires", "meta"])?;
                *self = $ty { type_: a.type_, spec_version: a.spec_version, version: a.version, expires: a.expires, meta: a.meta, unrecognized: rest };
                Ok(())
            }
            fn go_type_name() -> Cow<'static, str> {
                Cow::Borrowed($go)
            }
        }
        signed_marshal!($ty, $go);
    };
}

meta_type!(SnapshotType, SnapshotAlias, SNAPSHOT, "metadata.SnapshotType");
meta_type!(TimestampType, TimestampAlias, TIMESTAMP, "metadata.TimestampType");

/// Go `TargetsType`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TargetsType {
    pub type_: String,
    pub spec_version: String,
    pub version: i64,
    pub expires: GoTime,
    pub targets: GoMap<String, Option<TargetFiles>>,
    pub delegations: Option<Delegations>,
    pub unrecognized: Unrecognized,
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct TargetsAlias ["metadata.Alias"] {
        type_: String => "_type",
        spec_version: String => "spec_version",
        version: i64 => "version" as "int64",
        expires: GoTime => "expires" as "time.Time",
        targets: GoMap<String, Option<TargetFiles>> => "targets" as "map[string]*metadata.TargetFiles",
        delegations: Option<Delegations> => "delegations" as "*metadata.Delegations",
    }
}

impl SignedType for TargetsType {
    const TYPE: &'static str = TARGETS;
    fn to_value(&self) -> std::result::Result<GoValue, TufError> {
        let mut fields = vec![
            ("_type", GoValue::String(self.type_.clone())),
            ("spec_version", GoValue::String(self.spec_version.clone())),
            ("version", GoValue::Int(self.version)),
            ("expires", time_value(&self.expires)),
            ("targets", map_value(&self.targets, TargetFiles::to_value)),
        ];
        if let Some(delegations) = &self.delegations {
            fields.push(("delegations", delegations.to_value()?));
        }
        Ok(with_unrecognized(&self.unrecognized, fields))
    }
    fn type_name(&self) -> &str {
        &self.type_
    }
    fn version(&self) -> i64 {
        self.version
    }
    fn expires(&self) -> &GoTime {
        &self.expires
    }
}

impl Unmarshal for TargetsType {
    /// Go `(*TargetsType).UnmarshalJSON`: each target file learns its path.
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> json::Result<()> {
        let data = d.raw_value();
        let (a, rest): (TargetsAlias, Unrecognized) = decode_alias(data, &["_type", "spec_version", "version", "expires", "targets", "delegations"])?;
        let mut targets = a.targets;
        for (name, target) in targets.iter_mut() {
            if let Some(target) = target {
                target.path = name.clone();
            }
        }
        *self = TargetsType {
            type_: a.type_,
            spec_version: a.spec_version,
            version: a.version,
            expires: a.expires,
            targets,
            delegations: a.delegations,
            unrecognized: rest,
        };
        Ok(())
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Borrowed("metadata.TargetsType")
    }
}
signed_marshal!(TargetsType, "metadata.TargetsType");

// ---- Metadata --------------------------------------------------------------

/// Go `Metadata[T]`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Metadata<T: SignedType> {
    pub signed: T,
    pub signatures: GoSlice<Signature>,
    pub unrecognized: Unrecognized,
}

/// The anonymous `struct { Signed T; Signatures []Signature }` Go's
/// `Metadata[T].UnmarshalJSON` decodes into.
macro_rules! envelope {
    ($name:ident, $ty:ty, $go:literal) => {
        veer_gocompat::go_json_struct! {
            #[derive(Debug, Clone, Default)]
            struct $name [$go] {
                signed: $ty => "signed",
                signatures: GoSlice<Signature> => "signatures" as "[]metadata.Signature",
            }
        }
    };
}

envelope!(RootEnvelope, RootType, "struct { Signed metadata.RootType \"json:\\\"signed\\\"\"; Signatures []metadata.Signature \"json:\\\"signatures\\\"\" }");
envelope!(SnapshotEnvelope, SnapshotType, "struct { Signed metadata.SnapshotType \"json:\\\"signed\\\"\"; Signatures []metadata.Signature \"json:\\\"signatures\\\"\" }");
envelope!(TimestampEnvelope, TimestampType, "struct { Signed metadata.TimestampType \"json:\\\"signed\\\"\"; Signatures []metadata.Signature \"json:\\\"signatures\\\"\" }");
envelope!(TargetsEnvelope, TargetsType, "struct { Signed metadata.TargetsType \"json:\\\"signed\\\"\"; Signatures []metadata.Signature \"json:\\\"signatures\\\"\" }");

/// The decode of one envelope type into `(signed, signatures)`.
pub trait EnvelopeDecode: SignedType {
    fn decode_envelope(data: &[u8]) -> json::Result<(Self, GoSlice<Signature>)>;
}

macro_rules! envelope_decode {
    ($ty:ty, $env:ident) => {
        impl EnvelopeDecode for $ty {
            fn decode_envelope(data: &[u8]) -> json::Result<(Self, GoSlice<Signature>)> {
                let mut envelope = $env::default();
                json::unmarshal(data, &mut envelope)?;
                Ok((envelope.signed, envelope.signatures))
            }
        }
    };
}

envelope_decode!(RootType, RootEnvelope);
envelope_decode!(SnapshotType, SnapshotEnvelope);
envelope_decode!(TimestampType, TimestampEnvelope);
envelope_decode!(TargetsType, TargetsEnvelope);

impl<T: SignedType + EnvelopeDecode> Metadata<T> {
    /// Go `fromBytes[T]`: the `_type` check, the decode, unique signature
    /// key ids.
    pub fn from_bytes(data: &[u8]) -> Result<Metadata<T>> {
        check_type::<T>(data)?;
        // Go `Metadata[T].UnmarshalJSON`.
        let mut dict: GoMap<String, GoValue> = GoMap::nil();
        json::unmarshal(data, &mut dict).map_err(|err| anyhow!("{err}"))?;
        let (signed, signatures) = T::decode_envelope(data).map_err(|err| anyhow!("{err}"))?;
        let mut rest = dict.into_map();
        rest.remove("signed");
        rest.remove("signatures");
        let meta = Metadata { signed, signatures, unrecognized: rest };
        let mut seen: Vec<&str> = Vec::new();
        for signature in meta.signatures.iter() {
            if seen.contains(&signature.key_id.as_str()) {
                return Err(TufError::Value(format!("multiple signatures found for key ID {}", signature.key_id)).into());
            }
            seen.push(&signature.key_id);
        }
        Ok(meta)
    }
}

impl<T: SignedType> Metadata<T> {
    /// Go's `json.Marshal` value of the metadata.
    pub fn to_value(&self) -> std::result::Result<GoValue, TufError> {
        let signatures = if self.signatures.is_nil() { GoValue::Nil } else { GoValue::Array(self.signatures.iter().map(Signature::to_value).collect()) };
        Ok(with_unrecognized(&self.unrecognized, vec![("signed", self.signed.to_value()?), ("signatures", signatures)]))
    }

    /// Go `(*Metadata[T]).ToBytes(false)`: `json.Marshal`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let value = self.to_value()?;
        json::marshal(&value).map_err(|err| anyhow!("{err}"))
    }

    /// Go `(*Metadata[T]).Sign` with an Ed25519 signer: the signature over
    /// the canonical JSON of `signed`, appended.
    pub fn sign(&mut self, key_pair: &ring::signature::Ed25519KeyPair) -> Result<Signature> {
        use ring::signature::KeyPair;
        let payload = encode_canonical(&self.signed)?;
        let signature = key_pair.sign(&payload).as_ref().to_vec();
        let key = Key::from_ed25519_public_key(key_pair.public_key().as_ref());
        let key_id = key.id()?;
        let signature = Signature { key_id, signature: HexBytes(signature), unrecognized: Unrecognized::new() };
        if self.signatures.is_nil() {
            self.signatures = GoSlice::from(Vec::new());
        }
        self.signatures.push(signature.clone());
        Ok(signature)
    }

    /// Go `ClearSignatures`.
    pub fn clear_signatures(&mut self) {
        self.signatures = GoSlice::from(Vec::new());
    }
}

impl Marshal for Metadata<RootType> {
    fn marshal_json(&self, e: &mut EncodeState) -> json::Result<()> {
        self.to_value().map_err(|err| json::Error::msg(err.to_string()))?.marshal_json(e)
    }
    fn is_zero_value(&self) -> bool {
        false
    }
}

/// Go `checkType[T]`.
fn check_type<T: SignedType>(data: &[u8]) -> Result<()> {
    let mut dict: GoMap<String, GoValue> = GoMap::nil();
    json::unmarshal(data, &mut dict).map_err(|err| anyhow!("{err}"))?;
    let signed = match dict.get("signed") {
        Some(GoValue::Object(signed)) => signed,
        _ => return Err(TufError::Value("metadata 'signed' field is missing or not an object".to_string()).into()),
    };
    let signed_type = match signed.get("_type") {
        Some(GoValue::String(value)) => value.clone(),
        _ => return Err(TufError::Value("no _type found in signed".to_string()).into()),
    };
    if signed_type != T::TYPE {
        return Err(TufError::Value(format!("expected metadata type {}, got - {signed_type}", T::TYPE)).into());
    }
    Ok(())
}

/// Go `Root(expires)`: version 1, consistent snapshots, the four roles
/// with threshold 1 and no keys.
pub fn new_root(expires: GoTime) -> Metadata<RootType> {
    let mut roles = GoMap::new();
    for role in [ROOT, SNAPSHOT, TARGETS, TIMESTAMP] {
        roles.insert(role.to_string(), Some(Role { key_ids: GoSlice::from(Vec::new()), threshold: 1, unrecognized: Unrecognized::new() }));
    }
    Metadata {
        signed: RootType {
            type_: ROOT.to_string(),
            spec_version: SPECIFICATION_VERSION.to_string(),
            consistent_snapshot: true,
            version: 1,
            expires,
            keys: GoMap::new(),
            roles,
            unrecognized: Unrecognized::new(),
        },
        signatures: GoSlice::from(Vec::new()),
        unrecognized: Unrecognized::new(),
    }
}

/// Go `Snapshot(expires)`.
pub fn new_snapshot(expires: GoTime) -> Metadata<SnapshotType> {
    let mut meta = GoMap::new();
    meta.insert("targets.json".to_string(), Some(MetaFiles { version: 1, ..Default::default() }));
    Metadata {
        signed: SnapshotType { type_: SNAPSHOT.to_string(), spec_version: SPECIFICATION_VERSION.to_string(), version: 1, expires, meta, unrecognized: Unrecognized::new() },
        signatures: GoSlice::from(Vec::new()),
        unrecognized: Unrecognized::new(),
    }
}

/// Go `Timestamp(expires)`.
pub fn new_timestamp(expires: GoTime) -> Metadata<TimestampType> {
    let mut meta = GoMap::new();
    meta.insert("snapshot.json".to_string(), Some(MetaFiles { version: 1, ..Default::default() }));
    Metadata {
        signed: TimestampType { type_: TIMESTAMP.to_string(), spec_version: SPECIFICATION_VERSION.to_string(), version: 1, expires, meta, unrecognized: Unrecognized::new() },
        signatures: GoSlice::from(Vec::new()),
        unrecognized: Unrecognized::new(),
    }
}

/// Go `Targets(expires)`.
pub fn new_targets(expires: GoTime) -> Metadata<TargetsType> {
    Metadata {
        signed: TargetsType {
            type_: TARGETS.to_string(),
            spec_version: SPECIFICATION_VERSION.to_string(),
            version: 1,
            expires,
            targets: GoMap::new(),
            delegations: None,
            unrecognized: Unrecognized::new(),
        },
        signatures: GoSlice::from(Vec::new()),
        unrecognized: Unrecognized::new(),
    }
}

/// The DER prefix of an Ed25519 SubjectPublicKeyInfo (Go's
/// `x509.MarshalPKIXPublicKey`), whose sha256 go-tuf counts thresholds by.
const ED25519_SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

impl Metadata<RootType> {
    /// Go `(*Metadata[RootType]).VerifyDelegate`: `delegated` carries at
    /// least the threshold of valid signatures of `role`'s keys (keys
    /// counted once per distinct public key).
    pub fn verify_delegate<T: SignedType>(&self, role: &str, delegated: &Metadata<T>) -> Result<()> {
        let keys = &self.signed.keys;
        let (role_key_ids, threshold) = match self.signed.roles.get(role) {
            Some(Some(entry)) => (entry.key_ids.as_slice().to_vec(), entry.threshold),
            // Go dereferences a nil role and panics; refuse it here.
            Some(None) => return Err(TufError::Value(format!("no delegation found for {role}")).into()),
            None => return Err(TufError::Value(format!("no delegation found for {role}")).into()),
        };
        if role_key_ids.is_empty() {
            return Err(TufError::Value(format!("no delegation found for {role}")).into());
        }
        if threshold < 1 {
            return Err(TufError::Value(format!("insufficient threshold ({threshold}) configured for {role}")).into());
        }
        let mut payload: Option<Vec<u8>> = None;
        let mut signing_keys: std::collections::BTreeSet<Vec<u8>> = std::collections::BTreeSet::new();
        for key_id in &role_key_ids {
            let key = match keys.get(key_id) {
                Some(Some(key)) => key,
                // A nil key: Go panics on it; refuse it like a missing one.
                _ => return Err(TufError::Value(format!("key with ID {key_id} not found in {role} keyids")).into()),
            };
            let public_key = key.to_public_key()?;
            let mut spki = ED25519_SPKI_PREFIX.to_vec();
            spki.extend_from_slice(&public_key);
            let fingerprint = Sha256::digest(&spki).to_vec();
            if payload.is_none() {
                payload = Some(encode_canonical(&delegated.signed)?);
            }
            let payload = payload.as_deref().unwrap_or_default();
            // The last signature with this key id (Go's loop does not break).
            let signature = delegated.signatures.iter().filter(|signature| &signature.key_id == key_id).last();
            let Some(signature) = signature else { continue };
            // Go's ed25519.Verify panics on a public key that is not 32
            // bytes; such a key verifies nothing here.
            if public_key.len() == 32 && crate::plugin_package_trust::ed25519_verify(&public_key, payload, &signature.signature.0) {
                signing_keys.insert(fingerprint);
            }
        }
        if (signing_keys.len() as i64) < threshold {
            return Err(TufError::UnsignedMetadata(format!("Verifying {role} failed, not enough signatures, got {}, want {threshold}", signing_keys.len())).into());
        }
        Ok(())
    }
}

/// Go `hex.EncodeToString` of a hash value.
pub fn hex_string(value: &HexBytes) -> String {
    hex(&value.0)
}

/// sigstore `signature.LoadSigner` for a Go `ed25519.PrivateKey` (seed and
/// public key, 64 bytes): the signer, or sigstore's error text.
pub fn ed25519_key_pair_from_private(private_key: &[u8]) -> Result<ring::signature::Ed25519KeyPair> {
    if private_key.len() != 64 {
        return Err(anyhow!("invalid size for ED25519 key"));
    }
    ring::signature::Ed25519KeyPair::from_seed_unchecked(&private_key[..32]).map_err(|_| anyhow!("invalid size for ED25519 key"))
}
