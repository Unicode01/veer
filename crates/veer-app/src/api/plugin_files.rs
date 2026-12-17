//! `/api/plugins/{id}/files[/{area}[/{name}]]` (control.files.v1): the
//! file areas a plugin declares. GET lists the areas or an area's files,
//! or streams a file; PUT streams the raw request body into the area (the
//! SHA-256 computed while writing, then the plugin's verify action, then an
//! atomic replace); DELETE removes a file. Writes are refused in read-only
//! mode. plugin_file_store.rs keeps the files.

use std::collections::BTreeMap;
use std::io::Read as _;

use veer_gocompat::json::GoValue;
use veer_store::Db;

use super::plugin_audit::{audit_details, record_plugin_audit};
use super::plugin_data::loaded_plugin_for_control_api;
use super::support::write_error;
use super::write_json;
use crate::config::go_trim_space;
use crate::gohttp::{Request, ResponseWriter};
use crate::model::{Config, LoadedPlugin, PluginFileArea, PluginFileInfo};
use crate::plugin_file_store::{plugin_file_areas, plugin_file_error_kind, plugin_file_store, PluginFileErrorKind, PluginFileStore};
use crate::plugin_runtime::plugin_id_matches;
use crate::procmgr::ProcessManager;

/// The header a client may send with the expected SHA-256 of an upload;
/// a GET answers with the file's.
pub const PLUGIN_FILE_SHA256_HEADER: &str = "X-Veer-File-Sha256";
const PLUGIN_FILE_COPY_BUFFER_BYTES: usize = 256 << 10;

fn object(entries: Vec<(&str, GoValue)>) -> GoValue {
    GoValue::Object(entries.into_iter().map(|(key, value)| (key.to_string(), value)).collect::<BTreeMap<_, _>>())
}

fn strings(values: &[String]) -> GoValue {
    GoValue::Array(values.iter().map(|value| GoValue::from(value.as_str())).collect())
}

pub fn plugin_file_info_value(info: &PluginFileInfo) -> GoValue {
    object(vec![
        ("area", GoValue::from(info.area.as_str())),
        ("name", GoValue::from(info.name.as_str())),
        ("bytes", GoValue::Int(info.bytes)),
        ("sha256", GoValue::from(info.sha256.as_str())),
        ("updated_at", GoValue::from(info.updated_at.as_str())),
    ])
}

fn area_value(area: &PluginFileArea, files: Option<Vec<PluginFileInfo>>) -> GoValue {
    let mut entries = vec![
        ("area", GoValue::from(area.area.as_str())),
        ("description", GoValue::from(area.description.as_str())),
        ("max_bytes", GoValue::Int(area.max_bytes)),
        ("max_files", GoValue::Int(area.max_files)),
        ("extensions", strings(&area.extensions)),
        ("verified", GoValue::Bool(!area.verify_action.is_empty())),
        ("ui", strings(&area.ui)),
    ];
    if let Some(files) = files {
        entries.push(("bytes", GoValue::Int(files.iter().map(|file| file.bytes).sum())));
        entries.push(("files", GoValue::Array(files.iter().map(plugin_file_info_value).collect())));
    }
    object(entries)
}

/// The HTTP status of a file store error.
pub fn plugin_file_error_status(err: &anyhow::Error) -> u16 {
    match plugin_file_error_kind(err) {
        Some(PluginFileErrorKind::Invalid) => 400,
        Some(PluginFileErrorKind::NotFound) => 404,
        Some(PluginFileErrorKind::TooLarge) => 413,
        Some(PluginFileErrorKind::TooMany) => 409,
        Some(PluginFileErrorKind::Quota) => 507,
        Some(PluginFileErrorKind::Busy) => 429,
        None => 500,
    }
}

fn write_file_error(w: &mut ResponseWriter, err: &anyhow::Error) {
    write_error(w, plugin_file_error_status(err), &format!("{err:#}"))
}

/// Asks the area's verify action (a runtime query of the plugin) whether
/// `request` may take effect: Err with the plugin's reason when it refuses
/// or fails.
pub fn verify_plugin_file(pm: Option<&ProcessManager>, plugin: &LoadedPlugin, area: &PluginFileArea, request: GoValue, source: &str) -> Result<(), String> {
    if area.verify_action.is_empty() {
        return Ok(());
    }
    let Some(action) = plugin.actions.iter().find(|action| action.id == area.verify_action) else {
        return Err(format!("verify action {} of area {} is not registered", area.verify_action, area.area));
    };
    let payload = veer_gocompat::json::marshal(&request).map_err(|err| format!("{err:#}"))?;
    let call = crate::plugin_control_runtime::PluginCallRequest { source: source.to_string(), read_only: false };
    let result = crate::plugin_control_runtime::with_plugin_call_request(call, || crate::plugin_runtime_update::query_plugin_action_runtime(pm, plugin, action, &payload))
        .map_err(|err| format!("{err:#}"))?;
    if let GoValue::Object(fields) = &result {
        if matches!(fields.get("accept"), Some(GoValue::Bool(false))) {
            let reason = match fields.get("error").or_else(|| fields.get("message")) {
                Some(GoValue::String(reason)) if !reason.trim().is_empty() => reason.trim().to_string(),
                _ => "the plugin refused the file".to_string(),
            };
            return Err(reason);
        }
    }
    Ok(())
}

/// The `files` route of `/api/plugins/{id}/...`; `parts` is the split path
/// (`[id, "files", area?, name?]`).
pub fn handle_plugin_files_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Config, db: Option<&Db>, pm: Option<&ProcessManager>, parts: &[String]) {
    if parts.len() < 2 || parts.len() > 4 {
        return crate::gohttp::not_found(w, r);
    }
    let plugin_id = go_trim_space(&veer_gocompat::strings::to_lower(&parts[0])).to_string();
    if !plugin_id_matches(&plugin_id) {
        return write_error(w, 404, "not found");
    }
    let Some(plugin) = loaded_plugin_for_control_api(cfg, db, pm, &plugin_id) else {
        return write_error(w, 404, "plugin not found");
    };
    let areas = plugin_file_areas(&plugin);
    if areas.is_empty() {
        return write_error(w, 404, "plugin has no file areas");
    }
    let store = match plugin_file_store(Some(cfg)) {
        Ok(store) => store,
        Err(err) => return write_error(w, 500, &format!("{err:#}")),
    };
    if parts.len() == 2 {
        if r.method != "GET" {
            return crate::gohttp::error(w, "method not allowed", 405);
        }
        let mut values = Vec::new();
        for area in &areas {
            match store.list(&plugin_id, &area.area) {
                Ok(files) => values.push(area_value(area, Some(files))),
                Err(err) => return write_file_error(w, &err),
            }
        }
        let (plugin_limit, _) = store.limits();
        let used = store.usage(&plugin_id).unwrap_or(0);
        let body = object(vec![
            ("plugin_id", GoValue::from(plugin_id.as_str())),
            ("bytes", GoValue::Int(used)),
            ("limit_bytes", GoValue::Int(plugin_limit)),
            ("areas", GoValue::Array(values)),
        ]);
        return write_json(w, 200, &body);
    }
    let area_id = go_trim_space(&veer_gocompat::strings::to_lower(&parts[2])).to_string();
    let Some(area) = areas.iter().find(|area| area.area == area_id).cloned() else {
        return write_error(w, 404, "file area not found");
    };
    if parts.len() == 3 {
        if r.method != "GET" {
            return crate::gohttp::error(w, "method not allowed", 405);
        }
        return match store.list(&plugin_id, &area.area) {
            Ok(files) => write_json(w, 200, &area_value(&area, Some(files))),
            Err(err) => write_file_error(w, &err),
        };
    }
    let name = parts[3].clone();
    match r.method.as_str() {
        "GET" | "HEAD" => serve_plugin_file(w, r, &store, &plugin_id, &area, &name),
        "PUT" => {
            if crate::api_read_only::api_request_read_only(r) {
                return crate::api_read_only::write_read_only_refusal(w);
            }
            put_plugin_file(w, r, db, pm, &store, &plugin, &area, &name);
        }
        "DELETE" => {
            if crate::api_read_only::api_request_read_only(r) {
                return crate::api_read_only::write_read_only_refusal(w);
            }
            delete_plugin_file(w, r, db, pm, &store, &plugin, &area, &name);
        }
        _ => crate::gohttp::error(w, "method not allowed", 405),
    }
}

fn request_source(r: &Request) -> String {
    crate::api_read_only::api_call_source(r).map(|source| source.source.clone()).unwrap_or_else(|| "api".to_string())
}

fn serve_plugin_file(w: &mut ResponseWriter, r: &Request, store: &PluginFileStore, plugin_id: &str, area: &PluginFileArea, name: &str) {
    let (info, mut file) = match store.open(plugin_id, &area.area, name) {
        Ok(Some(found)) => found,
        Ok(None) => return write_error(w, 404, "file not found"),
        Err(err) => return write_file_error(w, &err),
    };
    let header = w.header();
    header.set("Content-Type", "application/octet-stream");
    header.set("X-Content-Type-Options", "nosniff");
    header.set("Cache-Control", "no-store");
    header.set("Content-Length", &info.bytes.to_string());
    header.set("ETag", &format!("\"{}\"", info.sha256));
    header.set(PLUGIN_FILE_SHA256_HEADER, &info.sha256);
    header.set("Content-Disposition", &format!("attachment; filename=\"{}\"", info.name));
    w.write_header(200);
    if r.method == "HEAD" {
        return;
    }
    let mut buf = vec![0u8; PLUGIN_FILE_COPY_BUFFER_BYTES];
    loop {
        match file.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if w.write(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn put_plugin_file(
    w: &mut ResponseWriter,
    r: &mut Request,
    db: Option<&Db>,
    pm: Option<&ProcessManager>,
    store: &std::sync::Arc<PluginFileStore>,
    plugin: &LoadedPlugin,
    area: &PluginFileArea,
    name: &str,
) {
    let plugin_id = plugin.id().to_string();
    let expected_sha256 = go_trim_space(&r.header.get(PLUGIN_FILE_SHA256_HEADER)).to_ascii_lowercase();
    if !expected_sha256.is_empty() && !(expected_sha256.len() == 64 && expected_sha256.bytes().all(|c| c.is_ascii_hexdigit())) {
        return write_error(w, 400, &format!("{PLUGIN_FILE_SHA256_HEADER} must be 64 hexadecimal characters"));
    }
    let replaces = match store.stat(&plugin_id, &area.area, name) {
        Ok(info) => info,
        Err(err) => return write_file_error(w, &err),
    };
    let mut upload = match store.begin(&plugin_id, area, name, r.content_length) {
        Ok(upload) => upload,
        Err(err) => return write_file_error(w, &err),
    };
    // The connection closes after the answer when a client sends more than
    // the area takes.
    r.body.limit(area.max_bytes.saturating_add(1));
    let mut buf = vec![0u8; PLUGIN_FILE_COPY_BUFFER_BYTES];
    loop {
        let n = match r.body.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) => return write_error(w, 400, &format!("read request body: {err}")),
        };
        if let Err(err) = upload.write(&buf[..n]) {
            return write_file_error(w, &err);
        }
    }
    let (bytes, sha256) = match upload.finish() {
        Ok(done) => done,
        Err(err) => return write_file_error(w, &err),
    };
    if !expected_sha256.is_empty() && expected_sha256 != sha256 {
        return write_error(w, 400, "the uploaded data does not match its SHA-256");
    }
    let request = object(vec![
        ("op", GoValue::from("put")),
        ("area", GoValue::from(area.area.as_str())),
        ("name", GoValue::from(name)),
        ("bytes", GoValue::Int(bytes)),
        ("sha256", GoValue::from(sha256.as_str())),
        ("upload", GoValue::from(upload.id())),
        ("replaces", GoValue::from(replaces.as_ref().map(|info| info.sha256.as_str()).unwrap_or(""))),
    ]);
    let details = |outcome: &str| {
        audit_details([
            ("area", GoValue::from(area.area.as_str())),
            ("name", GoValue::from(name)),
            ("bytes", GoValue::Int(bytes)),
            ("sha256", GoValue::from(sha256.as_str())),
            ("error", GoValue::from(outcome)),
        ])
    };
    if let Err(reason) = verify_plugin_file(pm, plugin, area, request, &request_source(r)) {
        record_plugin_audit(db, &plugin_id, "file.put", "api", "rejected", details(&reason));
        return write_json(w, 422, &object(vec![("error", GoValue::from(reason.as_str())), ("code", GoValue::from("plugin_file_rejected"))]));
    }
    match upload.commit() {
        Ok(info) => {
            record_plugin_audit(db, &plugin_id, "file.put", "api", "success", details(""));
            write_json(w, 200, &plugin_file_info_value(&info));
        }
        Err(err) => {
            record_plugin_audit(db, &plugin_id, "file.put", "api", "error", details(&format!("{err:#}")));
            write_file_error(w, &err);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn delete_plugin_file(
    w: &mut ResponseWriter,
    r: &Request,
    db: Option<&Db>,
    pm: Option<&ProcessManager>,
    store: &PluginFileStore,
    plugin: &LoadedPlugin,
    area: &PluginFileArea,
    name: &str,
) {
    let plugin_id = plugin.id().to_string();
    let info = match store.stat(&plugin_id, &area.area, name) {
        Ok(Some(info)) => info,
        Ok(None) => return write_error(w, 404, "file not found"),
        Err(err) => return write_file_error(w, &err),
    };
    let request = object(vec![
        ("op", GoValue::from("delete")),
        ("area", GoValue::from(area.area.as_str())),
        ("name", GoValue::from(name)),
        ("bytes", GoValue::Int(info.bytes)),
        ("sha256", GoValue::from(info.sha256.as_str())),
    ]);
    let details = |outcome: &str| audit_details([("area", GoValue::from(area.area.as_str())), ("name", GoValue::from(name)), ("error", GoValue::from(outcome))]);
    if let Err(reason) = verify_plugin_file(pm, plugin, area, request, &request_source(r)) {
        record_plugin_audit(db, &plugin_id, "file.delete", "api", "rejected", details(&reason));
        return write_json(w, 422, &object(vec![("error", GoValue::from(reason.as_str())), ("code", GoValue::from("plugin_file_rejected"))]));
    }
    match store.delete(&plugin_id, &area.area, name) {
        Ok(deleted) => {
            record_plugin_audit(db, &plugin_id, "file.delete", "api", "success", details(""));
            write_json(w, 200, &object(vec![("deleted", GoValue::Bool(deleted))]));
        }
        Err(err) => write_file_error(w, &err),
    }
}
