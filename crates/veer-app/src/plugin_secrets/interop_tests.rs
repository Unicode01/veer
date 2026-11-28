//! The Rust side of TestRIIRPluginStoresInterop
//! (tests/gocompat/plugin_stores_fixture_test.go.txt): the secret, blob and
//! binary stores written by one implementation and read by the other.
//! Ignored; run with RIIR_STORES_DIR, RIIR_STORES_MODE=write|read and (to
//! read) RIIR_STORES_OUT.

use std::collections::BTreeMap;
use std::sync::Arc;

use veer_gocompat::json::{self, GoValue, RawJson};
use veer_store::{self as store, PluginRecord};

use super::*;
use crate::model::Config;
use crate::plugin_blob_store::new_plugin_blob_store;
use crate::plugin_process_binaries::{new_plugin_binary_store, PluginBinaryDownload, PluginBinaryFetcher, PluginBinaryRequest};

const PLUGIN: &str = "riir_plugin";

fn settings() -> PluginResource {
    PluginResource { id: "settings".into(), secret_fields: vec!["password".to_string()].into(), ..Default::default() }
}

fn secret_resource() -> PluginResource {
    PluginResource { id: PLUGIN_CONTROL_SECRET_RESOURCE_ID.into(), ..Default::default() }
}

fn config(dir: &str) -> Config {
    crate::plugin_control_runtime::test_support::plugins_enabled_test_config(Config { plugins_dir: std::path::Path::new(dir).join("plugins").to_string_lossy().into_owned(), ..Default::default() })
}

fn catalog() -> PluginCatalog {
    let plugin = LoadedPlugin { plugin_manifest_id: PLUGIN.into(), resources: vec![settings()].into(), ..Default::default() };
    PluginCatalog { plugins: vec![plugin].into(), ..Default::default() }
}

fn err_text<T>(result: &Result<T>) -> GoValue {
    GoValue::String(result.as_ref().err().map(|err| format!("{err:#}")).unwrap_or_default())
}

fn raw<T: json::Marshal>(value: &T) -> GoValue {
    GoValue::Raw(RawJson::new(json::marshal(value).unwrap()))
}

fn object(entries: Vec<(&str, GoValue)>) -> GoValue {
    GoValue::Object(entries.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

/// Go `pluginBinaryTestELF`.
fn test_elf() -> Vec<u8> {
    let mut data = vec![0u8; 64];
    data[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    let machine: u16 = if crate::host_summary::GOARCH == "arm64" { 183 } else { 62 };
    data[16..18].copy_from_slice(&2u16.to_le_bytes());
    data[18..20].copy_from_slice(&machine.to_le_bytes());
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    data
}

struct ElfFetcher;

impl PluginBinaryFetcher for ElfFetcher {
    fn get(&self, _url: &str, _cancel: Arc<std::sync::atomic::AtomicBool>, _deadline: std::time::Instant) -> Result<PluginBinaryDownload> {
        let body = test_elf();
        let length = body.len() as i64;
        Ok(PluginBinaryDownload { body: Box::new(std::io::Cursor::new(body)), content_length: length })
    }
}

#[test]
#[ignore = "interop: run with RIIR_STORES_DIR and RIIR_STORES_MODE against the Go side"]
fn stores_interop_with_go() {
    let dir = std::env::var("RIIR_STORES_DIR").expect("RIIR_STORES_DIR");
    let mode = std::env::var("RIIR_STORES_MODE").expect("RIIR_STORES_MODE");
    let db = crate::db::init_db(&std::path::Path::new(&dir).join("forward.db").to_string_lossy()).unwrap();
    let cfg = config(&dir);
    match mode.as_str() {
        "write" => {
            let secrets = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
            let token = secrets.encrypt_record_data(PLUGIN, &secret_resource(), "token", r#""<plain-token>""#).unwrap();
            let data = secrets
                .encrypt_record_data(PLUGIN, &settings(), "default", r#"{"username":"alice","password":"top","wan":{"password":"nested"},"list":[{"Password":"array"}]}"#)
                .unwrap();
            for (resource, key, data_json) in [
                (PLUGIN_CONTROL_SECRET_RESOURCE_ID, "token", token),
                ("settings", "default", data),
                ("settings", "plain", r#"{"password":"was-plain","n":1}"#.to_string()),
            ] {
                store::add_plugin_record(&db, &PluginRecord { plugin_id: PLUGIN.into(), resource_id: resource.into(), record_key: key.into(), data_json, enabled: true, ..Default::default() })
                    .unwrap();
            }
            secrets.rotate(&catalog()).unwrap();
            let blobs = new_plugin_blob_store(Some(&cfg)).unwrap();
            blobs.put(PLUGIN, "generation", "state", b"hello <blob>", "").unwrap();
            let upload = blobs.begin(PLUGIN, "generation", "chunked", 6, "").unwrap();
            for (i, chunk) in [b"ab", b"cd", b"ef"].iter().enumerate() {
                blobs.write(PLUGIN, "generation", &upload.upload_id, 2 * i as i64, *chunk).unwrap();
            }
            blobs.commit(PLUGIN, "generation", &upload.upload_id).unwrap();
            blobs.close().unwrap();
            let binaries = new_plugin_binary_store(Some(&cfg), std::sync::Weak::new()).unwrap();
            *binaries.fetcher.lock() = Arc::new(ElfFetcher);
            for version in ["v1.0.0", "v2.0.0"] {
                let elf = test_elf();
                let req = PluginBinaryRequest {
                    id: "mihomo".into(),
                    version: version.into(),
                    url: "https://binaries.test/core".into(),
                    sha256: Sha256::digest(&elf).iter().map(|b| format!("{b:02x}")).collect(),
                    executable: "mihomo".into(),
                    format: "raw".into(),
                    ..Default::default()
                };
                binaries.install(PLUGIN, req.clone()).unwrap();
                assert!(binaries.job(PLUGIN, &req.id).unwrap().done.wait_timeout(std::time::Duration::from_secs(10)));
                // Go's installed_at has nanoseconds; keep the versions apart.
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            binaries.cancel_owner("", true);
        }
        "read" => {
            let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
            let secrets = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
            out.insert(
                "secret_status".into(),
                object(vec![("available", GoValue::Bool(true)), ("persistent", GoValue::Bool(!secrets.key_path.is_empty())), ("key_count", GoValue::Int(secrets.key_count() as i64))]),
            );
            let records = |secrets: &PluginSecretStore| -> GoValue {
                let mut rows: Vec<String> = store::get_all_plugin_records(&db)
                    .unwrap()
                    .into_iter()
                    .map(|record| {
                        let resource = if record.resource_id == PLUGIN_CONTROL_SECRET_RESOURCE_ID { secret_resource() } else { settings() };
                        let (plain, encrypted, err) = match secrets.decrypt_record_data(&record.plugin_id, &resource, &record.record_key, &record.data_json) {
                            Ok((plain, encrypted)) => (plain, encrypted, String::new()),
                            Err(err) => (String::new(), true, format!("{err:#}")),
                        };
                        format!("{}/{} encrypted={} {plain} {err}", record.resource_id, record.record_key, if encrypted { "yes" } else { "no" })
                    })
                    .collect();
                rows.sort();
                GoValue::Array(rows.into_iter().map(GoValue::String).collect())
            };
            out.insert("records".into(), records(&secrets));
            secrets.rotate(&catalog()).unwrap();
            out.insert("records_after_rotation".into(), records(&secrets));
            let reloaded = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
            out.insert(
                "secret_status_after_rotation".into(),
                object(vec![("key_count", GoValue::Int(reloaded.key_count() as i64)), ("same_active", GoValue::Bool(reloaded.active_key_id() == secrets.active_key_id()))]),
            );
            let blobs = new_plugin_blob_store(Some(&cfg)).unwrap();
            let listed = blobs.list(PLUGIN, "", 0);
            out.insert("blob_list".into(), listed.as_ref().map(|list| raw(&list.clone())).unwrap_or(GoValue::Nil));
            out.insert("blob_list_error".into(), err_text(&listed));
            let read = blobs.read(PLUGIN, "chunked", 1, 3);
            let (data, eof, offset, info) = match &read {
                Ok(read) => (String::from_utf8_lossy(&read.data).into_owned(), read.eof, read.offset, raw(&read.info)),
                Err(_) => (String::new(), false, 0, raw(&crate::plugin_blob_store::PluginBlobInfo::default())),
            };
            out.insert("blob_read".into(), object(vec![("data", GoValue::String(data)), ("eof", GoValue::Bool(eof)), ("offset", GoValue::Int(offset)), ("info", info), ("error", err_text(&read))]));
            let verified = blobs.verify(PLUGIN, "state");
            out.insert("blob_verify".into(), raw(&verified.as_ref().cloned().unwrap_or_default()));
            out.insert("blob_verify_error".into(), err_text(&verified));
            blobs.close().unwrap();
            let binaries = new_plugin_binary_store(Some(&cfg), std::sync::Weak::new()).unwrap();
            let status = binaries.status(PLUGIN, "mihomo");
            let mut shown = status.as_ref().cloned().unwrap_or_default();
            let trim = |path: &str| path.strip_prefix(dir.as_str()).unwrap_or(path).to_string();
            shown.directory = trim(&shown.directory);
            shown.path = trim(&shown.path);
            for version in shown.versions.as_vec_mut() {
                version.path = trim(&version.path);
            }
            out.insert("binary_status".into(), raw(&shown));
            out.insert("binary_status_error".into(), err_text(&status));
            let previous = status.as_ref().map(|status| status.previous.clone()).unwrap_or_default();
            let selected = binaries.select(PLUGIN, "mihomo", &previous);
            let (version, previous_after) = selected.as_ref().map(|status| (status.version.clone(), status.previous.clone())).unwrap_or_default();
            out.insert("binary_rollback".into(), object(vec![("version", GoValue::String(version)), ("previous", GoValue::String(previous_after)), ("error", err_text(&selected))]));
            binaries.select(PLUGIN, "mihomo", &status.as_ref().map(|status| status.version.clone()).unwrap_or_default()).unwrap();
            binaries.cancel_owner("", true);
            let data = json::marshal_indent(&GoValue::Object(out), "", "  ").unwrap();
            std::fs::write(std::env::var("RIIR_STORES_OUT").expect("RIIR_STORES_OUT"), data).unwrap();
        }
        other => panic!("unknown RIIR_STORES_MODE {other:?}"),
    }
    let _ = db.close();
}
