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

/// One repository's metadata as a client takes it in: the first root, the
/// second one, timestamp, snapshot and targets, each role with its own key.
/// Nothing names a hash of another file: the signature alone has to hold.
fn repository_files() -> [Vec<u8>; 5] {
    fn signed<T: SignedType>(mut metadata: Metadata<T>, signer: u8) -> Vec<u8> {
        metadata.unrecognized.insert("x-outside".to_string(), GoValue::Bool(true));
        // The second one is of a key nobody knows.
        for signer in [signer, 99] {
            crate::plugin_repository_cli::sign_plugin_repository_metadata(&mut metadata, &key(signer)).expect("sign");
        }
        metadata.to_bytes().expect("bytes")
    }
    let mut root = new_root(far());
    for (signer, role) in [(1, ROOT), (2, TIMESTAMP), (3, SNAPSHOT), (4, TARGETS)] {
        root.signed.add_key(&Key::from_ed25519_public_key(&key(signer)[32..]), role).expect("add");
    }
    root.signed.unrecognized.insert("x-extra".to_string(), GoValue::Object([("n".to_string(), GoValue::Int(7))].into()));
    let mut second = root.clone();
    second.signed.version = 2;
    let mut timestamp = new_timestamp(far());
    timestamp.signed.version = 5;
    timestamp.signed.meta.insert("snapshot.json".to_string(), Some(MetaFiles::new(6)));
    let mut snapshot = new_snapshot(far());
    snapshot.signed.version = 6;
    snapshot.signed.meta.insert("targets.json".to_string(), Some(MetaFiles::new(7)));
    let mut targets = new_targets(far());
    targets.signed.version = 7;
    for name in ["plugins/stable/a/1.0.0/a.tar.gz", "plugins/stable/b/1.0.0/b \u{e9}.tar.gz"] {
        targets.signed.targets.insert(name.to_string(), Some(TargetFiles::from_bytes(name, name.as_bytes(), &["sha256"]).expect("target")));
    }
    [signed(root, 1), signed(second, 1), signed(timestamp, 2), signed(snapshot, 3), signed(targets, 4)]
}

fn take_in(trusted: &mut TrustedMetadata, step: usize, data: &[u8]) -> anyhow::Result<()> {
    match step {
        0 => TrustedMetadata::new_at(data, trusted.ref_time.clone()).map(|new| *trusted = new),
        1 => trusted.update_root(data),
        2 => trusted.update_timestamp(data),
        3 => trusted.update_snapshot(data, false),
        _ => trusted.update_delegated_targets(data, TARGETS, ROOT),
    }
}

/// What a client goes by.
fn believed(trusted: &TrustedMetadata) -> (RootType, Option<TimestampType>, Option<SnapshotType>, Option<TargetsType>) {
    (
        trusted.root.signed.clone(),
        trusted.timestamp.as_ref().map(|role| role.signed.clone()),
        trusted.snapshot.as_ref().map(|role| role.signed.clone()),
        trusted.targets.get(TARGETS).map(|role| role.signed.clone()),
    )
}

/// What reads is written and read again as the same.
fn reads_back<T: SignedType + EnvelopeDecode>(data: &[u8]) {
    let Ok(parsed) = Metadata::<T>::from_bytes(data) else { return };
    let bytes = parsed.to_bytes().expect("bytes");
    assert_eq!(Metadata::<T>::from_bytes(&bytes).expect("parse").to_bytes().expect("bytes"), bytes);
}

/// Damaged metadata is refused, or says what was signed.
#[test]
fn damaged_metadata_is_refused_or_says_what_was_signed() {
    let files = repository_files();
    let now = GoTime::date(2050, 1, 1, 0, 0, 0, 0, Location::Utc);
    let mut trusted = TrustedMetadata::new_at(&files[0], now).expect("root");
    let mut steps = vec![(trusted.clone(), believed(&trusted))];
    for (step, data) in files.iter().enumerate().skip(1) {
        let before = trusted.clone();
        take_in(&mut trusted, step, data).unwrap_or_else(|err| panic!("step {step}: {err:#}"));
        steps.push((before, believed(&trusted)));
    }
    let tokens = [
        "\"version\":9,", "\"Version\":9,", "\"threshold\":0,", "\"signed\":{},", "\"signatures\":[],", "\"_type\":\"root\",", "\"keyids\":null,", "null", "{}", "[", "}", ",", "1e3", "-1",
        "9223372036854775808", "\\ud800", "\"\"",
    ];
    let mut taken = 0;
    veer_plugin::testing::fuzz::run("repository metadata", 2_000, |fuzz| {
        let step = fuzz.below(files.len());
        let data = match fuzz.below(5) {
            0 => fuzz.damaged(&files[step]),
            // Another role's file.
            1 => files[fuzz.below(files.len())].clone(),
            _ => fuzz.damaged_text(std::str::from_utf8(&files[step]).unwrap(), &tokens).into_bytes(),
        };
        reads_back::<RootType>(&data);
        reads_back::<TimestampType>(&data);
        reads_back::<SnapshotType>(&data);
        reads_back::<TargetsType>(&data);
        let (before, after) = &steps[step];
        let mut trusted = before.clone();
        match take_in(&mut trusted, step, &data) {
            Ok(()) => {
                taken += 1;
                // The second root is as good a first one.
                assert!(believed(&trusted) == *after || (step == 0 && believed(&trusted) == steps[1].1));
            }
            Err(_) => assert!(believed(&trusted) == believed(before)),
        }
    });
    assert!(taken > 20 || std::env::var("VEER_FUZZ_SEED").is_ok(), "{taken} files were taken");
}
