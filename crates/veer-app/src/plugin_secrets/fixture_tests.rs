//! Group 3c-11's secret fields against the Go code:
//! tests/fixtures/plugin_secrets/cases.json holds the cases and
//! results.jsonl what Go makes of each
//! (tests/gocompat/plugin_stores_fixture_test.go.txt). Redaction, the
//! walk (value paths and a deterministic transform), the merge of an
//! update and pluginRecordDataJSONForUpdate must match byte for byte; the
//! data Go encrypted under the fixed key must decrypt here to what this
//! side's own encryption decrypts to.

use std::collections::BTreeMap;

use veer_gocompat::json::{self, GoSlice, GoValue};

use super::*;
use crate::plugin_secret_fields::{merge_plugin_secret_fields_for_update, redact_plugin_resource_data, transform_plugin_secret_fields};

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct SecretCase ["app.riirSecretCase"] {
        name: String => "name",
        secret_fields: GoSlice<String> => "secret_fields",
        data: String => "data",
        existing: String => "existing" [omitempty],
        next: String => "next" [omitempty],
    }
}

const CASES: &str = include_str!("../../tests/fixtures/plugin_secrets/cases.json");
const RESULTS: &str = include_str!("../../tests/fixtures/plugin_secrets/results.jsonl");

fn err_text(err: Option<anyhow::Error>) -> GoValue {
    GoValue::String(err.map(|err| format!("{err:#}")).unwrap_or_default())
}

#[test]
fn secret_fields_match_go() {
    let mut cases: GoSlice<SecretCase> = GoSlice::nil();
    json::unmarshal(CASES.as_bytes(), &mut cases).unwrap();
    let results: Vec<&str> = RESULTS.lines().collect();
    assert_eq!(cases.len(), results.len(), "one Go result per case");
    let secrets = PluginSecretStore::with_key(vec![0x11; PLUGIN_SECRET_MASTER_KEY_BYTES]);
    let mut differ = Vec::new();
    for (case, want_line) in cases.iter().zip(results) {
        let resource = PluginResource { id: "settings".into(), secret_fields: case.secret_fields.clone(), ..Default::default() };
        let mut result: BTreeMap<String, GoValue> = BTreeMap::new();
        result.insert("name".into(), GoValue::String(case.name.clone()));
        result.insert("redact".into(), GoValue::String(String::from_utf8_lossy(&redact_plugin_resource_data(&case.data, &resource)).into_owned()));
        let mut paths: Vec<String> = Vec::new();
        let transformed = transform_plugin_secret_fields(case.data.as_bytes(), &resource, &mut |path, value| {
            paths.push(path.to_string());
            Ok(json::marshal(&format!("<{path}|{}>", String::from_utf8_lossy(value)))?)
        });
        paths.sort();
        result.insert("paths".into(), GoValue::Array(paths.into_iter().map(GoValue::String).collect()));
        let (transformed, transform_err) = match transformed {
            Ok(out) => (String::from_utf8_lossy(&out).into_owned(), None),
            Err(err) => (String::new(), Some(err)),
        };
        result.insert("transformed".into(), GoValue::String(transformed));
        result.insert("transform_error".into(), err_text(transform_err));
        if !case.next.is_empty() {
            let (merged, changed, merge_err) = match merge_plugin_secret_fields_for_update(case.next.as_bytes(), case.existing.as_bytes(), &resource) {
                Ok((merged, changed)) => (merged, changed, None),
                Err(err) => (Vec::new(), false, Some(err)),
            };
            result.insert("merged".into(), GoValue::String(String::from_utf8_lossy(&merged).into_owned()));
            result.insert("changed".into(), GoValue::Bool(changed));
            result.insert("merge_error".into(), err_text(merge_err));
            let (for_update, for_update_err) = match crate::plugin_control_runtime::pending::plugin_record_data_json_for_update(case.next.as_bytes(), &resource, &case.existing) {
                Ok(out) => (out, None),
                Err(err) => (String::new(), Some(err)),
            };
            result.insert("for_update".into(), GoValue::String(for_update));
            result.insert("for_update_error".into(), err_text(for_update_err));
        }
        let encrypted = secrets.encrypt_record_data("riir_plugin", &resource, "default", &case.data);
        let mut want: BTreeMap<String, GoValue> = BTreeMap::new();
        json::unmarshal(want_line.as_bytes(), &mut want).unwrap();
        let go_encrypted = want.remove("encrypted");
        match (&encrypted, &go_encrypted) {
            (Ok(ours), Some(GoValue::String(theirs))) => {
                let mine = secrets.decrypt_record_data("riir_plugin", &resource, "default", ours).map(|(plain, _)| plain).map_err(|err| format!("{err:#}"));
                let go = secrets.decrypt_record_data("riir_plugin", &resource, "default", theirs).map(|(plain, _)| plain).map_err(|err| format!("{err:#}"));
                if mine != go {
                    differ.push(format!("{}: Go's encryption decrypts to {go:?}, ours to {mine:?}", case.name));
                }
            }
            (Err(_), None) => {}
            _ => differ.push(format!("{}: encryption {:?} where Go has {:?}", case.name, encrypted.as_ref().map(|_| "ok"), go_encrypted.is_some())),
        }
        result.insert("encrypt_error".into(), err_text(encrypted.err()));
        let got = String::from_utf8(json::marshal(&GoValue::Object(result)).unwrap()).unwrap();
        let want = String::from_utf8(json::marshal(&GoValue::Object(want)).unwrap()).unwrap();
        if got != want {
            differ.push(format!("{}:\n  go:   {want}\n  rust: {got}", case.name));
        }
    }
    assert!(differ.is_empty(), "{} of {} cases differ:\n{}", differ.len(), cases.len(), differ.join("\n"));
}
