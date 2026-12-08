//! Tests of the go-tuf port (the Go-generated fixtures of
//! plugin_repository::fixture_tests cover the wire formats; these pin a few
//! rules directly).

use veer_gocompat::json::GoValue;
use veer_gocompat::time::{GoTime, Location};

use super::*;

fn key(seed: u8) -> [u8; 64] {
    crate::plugin_package_cli::private_key_from_seed(&[seed; 32]).expect("key")
}

fn far() -> GoTime {
    GoTime::date(2100, 1, 1, 0, 0, 0, 0, Location::Utc)
}

/// securesystemslib's canonical form: sorted keys, only `\` and `"`
/// escaped, integers only.
#[test]
fn canonical_json_rules() {
    let mut map = std::collections::BTreeMap::new();
    map.insert("b".to_string(), GoValue::String("tab\there \"q\" back\\slash <&>".to_string()));
    map.insert("a".to_string(), GoValue::Array(vec![GoValue::Int(-3), GoValue::Bool(false), GoValue::Nil]));
    let encoded = cjson::encode_canonical(&GoValue::Object(map)).expect("encode");
    assert_eq!(String::from_utf8(encoded).expect("utf8"), "{\"a\":[-3,false,null],\"b\":\"tab\there \\\"q\\\" back\\\\slash <&>\"}");
    let float = cjson::encode_canonical(&GoValue::Float(2.5)).unwrap_err();
    assert_eq!(format!("{float:#}"), "Can't canonicalize floating point number '2.5'");
}

/// A threshold counts distinct public keys, not key ids.
#[test]
fn threshold_counts_distinct_keys() {
    let signer = key(3);
    let public = Key::from_ed25519_public_key(&signer[32..]);
    let mut aliased = public.clone();
    aliased.unrecognized.insert("alias".to_string(), GoValue::Bool(true));
    let mut root = new_root(far());
    root.signed.add_key(&public, ROOT).expect("add");
    root.signed.add_key(&aliased, ROOT).expect("add alias");
    root.signed.roles.get_mut(ROOT).and_then(Option::as_mut).expect("root role").threshold = 2;
    let mut signed = root.clone();
    crate::plugin_repository_cli::sign_plugin_repository_metadata(&mut signed, &signer).expect("sign");
    let mut both = signed.clone();
    let alias_id = aliased.id().expect("id");
    let mut copy = both.signatures[0].clone();
    copy.key_id = alias_id;
    both.signatures.push(copy);
    let err = root.verify_delegate(ROOT, &both).unwrap_err();
    assert_eq!(format!("{err:#}"), "unsigned metadata error: Verifying root failed, not enough signatures, got 1, want 2");
}

/// Unrecognized fields survive a decode and encode, and are signed.
#[test]
fn unrecognized_fields_round_trip() {
    let signer = key(5);
    let mut root = new_root(far());
    for role in [ROOT, TARGETS, SNAPSHOT, TIMESTAMP] {
        root.signed.add_key(&Key::from_ed25519_public_key(&signer[32..]), role).expect("add");
    }
    root.signed.unrecognized.insert("x-extra".to_string(), GoValue::String("kept".to_string()));
    crate::plugin_repository_cli::sign_plugin_repository_metadata(&mut root, &signer).expect("sign");
    let bytes = root.to_bytes().expect("bytes");
    let parsed = Metadata::<RootType>::from_bytes(&bytes).expect("parse");
    assert_eq!(parsed.to_bytes().expect("bytes"), bytes);
    parsed.verify_delegate(ROOT, &parsed).expect("self-signed");
    let mut changed = parsed.clone();
    changed.signed.unrecognized.insert("x-extra".to_string(), GoValue::String("changed".to_string()));
    assert!(parsed.verify_delegate(ROOT, &changed).is_err(), "a changed unrecognized field still verified");
}

/// go-tuf's `_type` check and duplicate signature refusal.
#[test]
fn from_bytes_checks_type_and_signatures() {
    let err = Metadata::<TimestampType>::from_bytes(br#"{"signed":{"_type":"root"},"signatures":[]}"#).unwrap_err();
    assert_eq!(format!("{err:#}"), "value error: expected metadata type timestamp, got - root");
    let err = Metadata::<RootType>::from_bytes(br#"{"signatures":[]}"#).unwrap_err();
    assert_eq!(format!("{err:#}"), "value error: metadata 'signed' field is missing or not an object");
    let err = Metadata::<RootType>::from_bytes(br#"{"signed":{"_type":"root"},"signatures":[{"keyid":"a","sig":"00"},{"keyid":"a","sig":"00"}]}"#).unwrap_err();
    assert_eq!(format!("{err:#}"), "value error: multiple signatures found for key ID a");
}
