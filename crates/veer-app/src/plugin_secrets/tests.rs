//! Ports of plugin_secrets_test.go and plugin_secret_fields_test.go.

use veer_gocompat::json::{self, GoValue};
use veer_store::{self as store, PluginRecord, PluginResourceMigration};

use super::*;
use crate::db::test_support::{open_test_db, TempDir};
use crate::plugin_secret_fields::{merge_plugin_secret_fields_for_update, redact_plugin_resource_data};

fn resource(id: &str, secret_fields: &[&str]) -> PluginResource {
    PluginResource { id: id.to_string(), secret_fields: secret_fields.iter().map(|field| field.to_string()).collect::<Vec<_>>().into(), ..Default::default() }
}

fn catalog_with(plugin_id: &str, resources: Vec<PluginResource>) -> PluginCatalog {
    let plugin = LoadedPlugin { plugin_manifest_id: plugin_id.to_string(), resources: resources.into(), ..Default::default() };
    PluginCatalog { plugins: vec![plugin].into(), ..Default::default() }
}

fn add_record(db: &Db, plugin_id: &str, resource_id: &str, key: &str, data_json: &str) {
    store::add_plugin_record(
        db,
        &PluginRecord { plugin_id: plugin_id.into(), resource_id: resource_id.into(), record_key: key.into(), data_json: data_json.into(), enabled: true, ..Default::default() },
    )
    .unwrap();
}

fn get_record(db: &Db, plugin_id: &str, resource_id: &str, key: &str) -> PluginRecord {
    store::get_plugin_record(db, plugin_id, resource_id, key).unwrap()
}

/// Go `assertSecretJSONEqual`: equal as decoded JSON values.
fn assert_secret_json_equal(got: &[u8], want: &str) {
    let mut left = GoValue::Nil;
    let mut right = GoValue::Nil;
    json::unmarshal(got, &mut left).unwrap();
    json::unmarshal(want.as_bytes(), &mut right).unwrap();
    assert_eq!(left, right, "got {}, want {want}", String::from_utf8_lossy(got));
}

/// Go `assertPluginSecretsEncryptedAndReadable`.
fn assert_plugin_secrets_encrypted_and_readable(db: &Db, secrets: &PluginSecretStore, resource: &PluginResource, active_key: &str) {
    let secret_record = get_record(db, "secret_plugin", PLUGIN_CONTROL_SECRET_RESOURCE_ID, "token");
    let settings_record = get_record(db, "secret_plugin", &resource.id, "default");
    for record in [&secret_record, &settings_record] {
        assert!(
            !record.data_json.contains("plain-") && record.data_json.contains(PLUGIN_SECRET_ENVELOPE_FIELD),
            "raw record {}/{} is not encrypted: {}",
            record.resource_id,
            record.record_key,
            record.data_json
        );
    }
    let mut whole = PluginSecretEnvelopeObject::default();
    json::unmarshal(secret_record.data_json.as_bytes(), &mut whole).unwrap();
    assert_eq!(whole.secret.as_ref().map(|secret| secret.key_id.as_str()), Some(active_key), "whole secret envelope");
    let decrypted = secrets.decrypt_record(secret_record, &resource_of(PLUGIN_CONTROL_SECRET_RESOURCE_ID)).unwrap();
    assert_eq!(decrypted.data_json, r#""plain-token""#);
    let decrypted = secrets.decrypt_record(settings_record, resource).unwrap();
    assert!(decrypted.data_json.contains(r#""password":"plain-password""#), "decrypted settings = {}", decrypted.data_json);
}

fn resource_of(id: &str) -> PluginResource {
    resource(id, &[])
}

/// Go TestPluginSecretsEncryptAtRestAndSurviveRuntimeRestart.
#[test]
fn secrets_encrypt_at_rest_and_survive_runtime_restart() {
    let db = open_test_db();
    let secrets = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
    let settings = resource("settings", &["password"]);
    let plaintext = r#"{"username":"alice","password":"plain-password"}"#;
    let encrypted = secrets.encrypt_record_data("secret_plugin", &settings, "default", plaintext).unwrap();
    assert!(!encrypted.contains("plain-password") && encrypted.contains(PLUGIN_SECRET_ENVELOPE_FIELD), "encrypted record = {encrypted}");
    add_record(&db, "secret_plugin", &settings.id, "default", &encrypted);

    let restarted = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
    let record = get_record(&db, "secret_plugin", &settings.id, "default");
    let decrypted = restarted.decrypt_record(record, &settings).unwrap();
    assert!(
        decrypted.data_json.contains(r#""username":"alice""#) && decrypted.data_json.contains(r#""password":"plain-password""#),
        "decrypted record = {}",
        decrypted.data_json
    );
    let err = restarted.decrypt_record_data("secret_plugin", &settings, "other-key", &encrypted).unwrap_err();
    assert!(format!("{err:#}").contains("authenticate plugin secret"), "decrypt with changed AAD error = {err:#}");
    assert!(!secrets.key_path.is_empty(), "file-backed test database did not create a persistent key path");
    let info = std::fs::symlink_metadata(&secrets.key_path).unwrap();
    assert!(info.is_file() && !info.file_type().is_symlink());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(info.permissions().mode() & 0o777, 0o600, "plugin secret key mode");
    }
}

/// Go TestPluginSecretKeyringRejectsSymlink.
#[test]
fn keyring_rejects_symlink() {
    let dir = TempDir::new();
    let target = dir.join("target.json");
    std::fs::write(&target, b"{}").unwrap();
    let link = dir.join("keyring.json");
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&target, &link);
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_file(&target, &link);
    if let Err(err) = linked {
        eprintln!("symlink unavailable: {err}");
        return;
    }
    let err = load_or_create_plugin_secret_keyring(&link).unwrap_err();
    assert!(format!("{err:#}").contains("regular file"), "loadOrCreatePluginSecretKeyring(symlink) error = {err:#}");
}

/// Go TestPluginSecretsMigratePlaintextAndRotate.
#[test]
fn secrets_migrate_plaintext_and_rotate() {
    let db = open_test_db();
    add_record(&db, "secret_plugin", PLUGIN_CONTROL_SECRET_RESOURCE_ID, "token", r#""plain-token""#);
    add_record(&db, "secret_plugin", "settings", "default", r#"{"username":"alice","password":"plain-password"}"#);
    let settings = resource("settings", &["password"]);
    let catalog = catalog_with("secret_plugin", vec![settings.clone()]);
    let secrets = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
    let old_key = secrets.active_key_id();
    secrets.migrate_plugin_secrets(&catalog).unwrap();
    assert_plugin_secrets_encrypted_and_readable(&db, &secrets, &settings, &old_key);

    let result = secrets.rotate(&catalog).unwrap();
    assert!(!result.active_key.is_empty() && result.active_key != old_key, "rotation result = {result:?}, old key = {old_key}");
    assert_plugin_secrets_encrypted_and_readable(&db, &secrets, &settings, &result.active_key);
    let reloaded = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
    assert_eq!((reloaded.active_key_id(), reloaded.key_count()), (result.active_key.clone(), 1), "reloaded keyring");
    // Go `status()`.
    let status = String::from_utf8(json::marshal(&reloaded.status()).unwrap()).unwrap();
    assert_eq!(status, format!(r#"{{"active_key":"{}","available":true,"key_count":1,"persistent":true}}"#, result.active_key));
    assert_eq!(String::from_utf8(json::marshal(&unavailable_plugin_secret_status()).unwrap()).unwrap(), r#"{"available":false}"#);
}

/// Go TestPluginSecretRotationRejectsPendingResourceMigration.
#[test]
fn rotation_rejects_pending_resource_migration() {
    let db = open_test_db();
    let secrets = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
    store::add_plugin_resource_migration(
        &db.db,
        &PluginResourceMigration {
            transaction_id: "0123456789abcdef0123456789abcdef".into(),
            plugin_id: "secret_plugin".into(),
            resource_id: "settings".into(),
            records_json: "[]".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let err = secrets.rotate(&PluginCatalog::default()).unwrap_err();
    assert!(format!("{err:#}").contains("pending resource migration"), "rotate with pending migration error = {err:#}");
}

/// Go TestPluginSecretRejectsMalformedEnvelope.
#[test]
fn rejects_malformed_envelope() {
    let db = open_test_db();
    let secrets = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
    let encrypted = secrets.encrypt_json("secret_plugin", "settings", "default", "password", br#""value""#).unwrap();
    let mut envelope = PluginSecretEnvelopeObject::default();
    json::unmarshal(&encrypted, &mut envelope).unwrap();
    envelope.secret.as_mut().unwrap().nonce = veer_gocompat::base64::encode_to_string(&[1]);
    let malformed_nonce = json::marshal(&envelope).unwrap();
    let err = secrets.decrypt_json("secret_plugin", "settings", "default", "password", &malformed_nonce).unwrap_err();
    assert!(format!("{err:#}").contains("nonce has length"), "decrypt malformed nonce error = {err:#}");

    envelope.secret.as_mut().unwrap().nonce = veer_gocompat::base64::encode_to_string(&[0; 12]);
    envelope.secret.as_mut().unwrap().ciphertext = veer_gocompat::base64::encode_to_string(&[1]);
    let short_ciphertext = json::marshal(&envelope).unwrap();
    let err = secrets.decrypt_json("secret_plugin", "settings", "default", "password", &short_ciphertext).unwrap_err();
    assert!(format!("{err:#}").contains("shorter than the authentication tag"), "decrypt short ciphertext error = {err:#}");

    let mut with_unknown_field = encrypted[..encrypted.len() - 1].to_vec();
    with_unknown_field.extend_from_slice(br#","unexpected":true}"#);
    let err = secrets.decrypt_json("secret_plugin", "settings", "default", "password", &with_unknown_field).unwrap_err();
    assert!(format!("{err:#}").contains("unknown field"), "decrypt envelope with unknown field error = {err:#}");
}

/// Go TestPluginSecretMigrationIgnoresForgedEnvelopeOutsideSecretContracts.
#[test]
fn migration_ignores_forged_envelope_outside_secret_contracts() {
    let db = open_test_db();
    let secrets = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
    let forged = r#"{"$veer_secret":{"v":1,"kid":"00000000000000000000000000000000","nonce":"AA==","ciphertext":"AA=="}}"#;
    let nested = format!(r#"{{"payload":{forged}}}"#);
    let records = [("whole", forged.to_string()), ("nested", nested)];
    for (key, data) in &records {
        add_record(&db, "ordinary_plugin", "settings", key, data);
    }
    secrets.migrate_plugin_secrets(&PluginCatalog::default()).unwrap();
    for (key, data) in &records {
        assert_eq!(&get_record(&db, "ordinary_plugin", "settings", key).data_json, data, "ordinary record {key} after migration");
    }
    add_record(&db, "secret_plugin", "settings", "default", &format!(r#"{{"password":{forged}}}"#));
    let catalog = catalog_with("secret_plugin", vec![resource("settings", &["password"])]);
    let err = secrets.migrate_plugin_secrets(&catalog).unwrap_err();
    assert!(format!("{err:#}").contains("key 00000000000000000000000000000000 is unavailable"), "declared secret with forged envelope error = {err:#}");
}

/// Go TestPluginSecretRotationRecoversTransitionalKeyring.
#[test]
fn rotation_recovers_transitional_keyring() {
    let db = open_test_db();
    let settings = resource("settings", &["password"]);
    let catalog = catalog_with("secret_plugin", vec![settings.clone()]);
    let secrets = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
    let encrypted = secrets.encrypt_record_data("secret_plugin", &settings, "default", r#"{"username":"alice","password":"plain-password"}"#).unwrap();
    add_record(&db, "secret_plugin", &settings.id, "default", &encrypted);
    let secret_value = secrets.encrypt_record_data("secret_plugin", &resource_of(PLUGIN_CONTROL_SECRET_RESOURCE_ID), "token", r#""plain-token""#).unwrap();
    add_record(&db, "secret_plugin", PLUGIN_CONTROL_SECRET_RESOURCE_ID, "token", &secret_value);

    let transition_key = vec![0x5a; PLUGIN_SECRET_MASTER_KEY_BYTES];
    let transition_id = plugin_secret_key_id(&transition_key);
    let keyring_keys = secrets.insert_active_key_for_test(transition_key);
    write_plugin_secret_keyring_atomic(
        Path::new(&secrets.key_path),
        &PluginSecretKeyringFile { version: PLUGIN_SECRET_KEYRING_VERSION, active_key: transition_id.clone(), keys: keyring_keys.into(), updated_at: String::new() },
    )
    .unwrap();

    let result = secrets.rotate(&catalog).unwrap();
    assert!(!result.active_key.is_empty() && result.active_key != transition_id, "rotation result after transition recovery = {result:?}");
    assert_plugin_secrets_encrypted_and_readable(&db, &secrets, &settings, &result.active_key);
    let reloaded = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
    assert_eq!((reloaded.active_key_id(), reloaded.key_count()), (result.active_key.clone(), 1), "reloaded recovered keyring");
}

/// Go TestPluginSecretsNestedMigrationAndRotation.
#[test]
fn nested_migration_and_rotation() {
    let db = open_test_db();
    let secrets = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
    let config = resource("config", &["password"]);
    let plaintext = r#"{"password":"old-top-secret","wan":{"password":"legacy-secret","pppoe":{"password":"nested-secret","username":"alice"}},"accounts":[{"Password":"array-secret"}]}"#;
    // A record may already have an encrypted top-level field when nested
    // protection is introduced: migration still encrypts every descendant.
    let mut mixed: GoMap<String, RawJson> = GoMap::nil();
    json::unmarshal(plaintext.as_bytes(), &mut mixed).unwrap();
    let password = mixed.get("password").unwrap().as_bytes().to_vec();
    mixed.insert("password".into(), RawJson::new(secrets.encrypt_json("router_wizard", &config.id, "default", "password", &password).unwrap()));
    let data = String::from_utf8(json::marshal(&mixed).unwrap()).unwrap();
    add_record(&db, "router_wizard", &config.id, "default", &data);
    let catalog = catalog_with("router_wizard", vec![config.clone()]);
    secrets.migrate_plugin_secrets(&catalog).unwrap();
    let check = || {
        let record = get_record(&db, "router_wizard", &config.id, "default");
        let redacted = String::from_utf8(redact_plugin_resource_data(plaintext, &config)).unwrap();
        for value in ["old-top-secret", "legacy-secret", "nested-secret", "array-secret"] {
            assert!(!record.data_json.contains(value) && !redacted.contains(value), "secret {value} remained in stored or API-visible data");
        }
        let (plain, encrypted) = secrets.decrypt_record_data("router_wizard", &config, "default", &record.data_json).unwrap();
        assert!(encrypted, "decrypt migrated record");
        assert_secret_json_equal(plain.as_bytes(), plaintext);
    };
    check();
    secrets.rotate(&catalog).unwrap();
    check();
    // Removed or unavailable plugins keep readable nested envelopes too.
    secrets.rotate(&PluginCatalog::default()).unwrap();
    check();
}

/// Go TestPluginSecretsNestedUpdatePreservesOnlyOmittedSecrets.
#[test]
fn nested_update_preserves_only_omitted_secrets() {
    let config = resource("", &["password"]);
    let existing = r#"{"wan":{"pppoe":{"password":"saved","username":"alice"}},"accounts":[{"password":"array-secret","name":"old"}]}"#;
    for (next, want) in [
        (r#"{"wan":{"pppoe":{"password":"__redacted__","username":"bob"}}}"#, r#"{"wan":{"pppoe":{"password":"saved","username":"bob"}}}"#),
        (r#"{"wan":{"mode":"existing"}}"#, r#"{"wan":{"mode":"existing","pppoe":{"password":"saved"}}}"#),
        (r#"{"wan":{"pppoe":{"password":""}}}"#, r#"{"wan":{"pppoe":{"password":""}}}"#),
        (r#"{"wan":null,"accounts":[{"password":"__redacted__","name":"new"}]}"#, r#"{"wan":null,"accounts":[{"password":"array-secret","name":"new"}]}"#),
    ] {
        let (merged, _) = merge_plugin_secret_fields_for_update(next.as_bytes(), existing.as_bytes(), &config).unwrap();
        assert_secret_json_equal(&merged, want);
    }
}

/// The value paths and the redaction of nested and array fields follow
/// Go's encodings (`$` + the JSON path, sorted keys, HTML escaping).
#[test]
fn value_paths_and_redaction_follow_go() {
    assert_eq!(plugin_secret_value_path(&["password".into()]), "password");
    assert_eq!(plugin_secret_value_path(&["wan".into(), "<p>".into(), "0".into()]), r#"$["wan","\u003cp\u003e","0"]"#);
    let config = resource("config", &[" Password "]);
    let redacted = redact_plugin_resource_data(r#"{"z":1,"a":[{"PASSWORD":"x"}],"b":"<"}"#, &config);
    assert_eq!(String::from_utf8(redacted).unwrap(), r#"{"a":[{"PASSWORD":"__redacted__"}],"b":"\u003c","z":1}"#);
    assert_eq!(redact_plugin_resource_data("  ", &config), b"null");
    assert_eq!(redact_plugin_resource_data("[1]", &config), b"[1]");
}
