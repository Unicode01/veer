//! The `files.*` host methods (control.files.v1) over plugin_file_store:
//! list, stat, read (a file or, for a verify action, the upload it is
//! asked about), put (a small file the plugin writes itself) and delete,
//! each on an area the plugin declares under `control.files`. Large files
//! come in through the raw HTTP API (api/plugin_files.rs), never here.

use std::fs::File;
use std::sync::Arc;

use anyhow::anyhow;
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::GoValue;

use crate::config::go_trim_space;
use crate::model::{PluginFileArea, PluginFileInfo};
use crate::plugin_control_runtime::{decode_plugin_control_hex_bytes, throwf, HostResult, PluginControlHost};
use crate::plugin_file_store::{parse_plugin_file_ref, plugin_file_area, plugin_file_store, PluginFileStore, PLUGIN_FILE_MAX_CHUNK_BYTES, PLUGIN_FILE_NAME_MAX_BYTES};

/// The most `files.put` writes at once (the host frame carries it).
pub const PLUGIN_FILE_MAX_PUT_BYTES: usize = 8 << 20;

fn object_field(obj: &hv::Object, field: &str) -> Value {
    obj.get(field).unwrap_or(Value::Undefined)
}

fn object(entries: Vec<(&str, GoValue)>) -> GoValue {
    GoValue::Object(entries.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

fn info_object(info: &PluginFileInfo) -> GoValue {
    crate::api::plugin_files::plugin_file_info_value(info)
}

fn optional_string(obj: &hv::Object, field: &str) -> String {
    let raw = object_field(obj, field);
    if raw.is_undefined() || raw.is_null() {
        return String::new();
    }
    go_trim_space(&raw.string()).to_string()
}

impl PluginControlHost {
    fn files_store(&self, api: &str) -> HostResult<Arc<PluginFileStore>> {
        self.require_permission("files")?;
        match plugin_file_store(self.cfg().as_deref()) {
            Ok(store) => Ok(store),
            Err(err) => throwf!("{api}: {err:#}"),
        }
    }

    /// A file name: up to 128 bytes, checked by the store's pattern.
    fn file_name_field(&self, obj: &hv::Object) -> HostResult<String> {
        self.required_string_object_field_within(obj, "name", PLUGIN_FILE_NAME_MAX_BYTES)
    }

    fn files_area(&self, obj: &hv::Object, api: &str) -> HostResult<PluginFileArea> {
        let area = optional_string(obj, "area").to_ascii_lowercase();
        match plugin_file_area(&self.plugin(), &area) {
            Some(area) => Ok(area),
            None => throwf!("{api}: file area {} is not declared", veer_gocompat::fmt::quote(&area)),
        }
    }

    /// A file of the plugin's areas by reference `<area>/<name>`, opened
    /// (process.binaryInstall, process.start).
    pub fn plugin_file_open(&self, file: &str) -> anyhow::Result<(PluginFileInfo, File)> {
        let (area, name) = parse_plugin_file_ref(file)?;
        if plugin_file_area(&self.plugin(), &area).is_none() {
            return Err(anyhow!("file area {area} is not declared"));
        }
        let store = plugin_file_store(self.cfg().as_deref())?;
        store.open(self.plugin().id(), &area, &name)?.ok_or_else(|| anyhow!("file not found"))
    }

    /// `files.list({area})`.
    pub fn files_list(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "files.list";
        let store = self.files_store(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let area = self.files_area(&obj, API)?;
        match store.list(self.plugin().id(), &area.area) {
            Ok(files) => Ok(hv::to_value(GoValue::Array(files.iter().map(info_object).collect()))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// `files.stat({area, name})`: null when missing.
    pub fn files_stat(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "files.stat";
        let store = self.files_store(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let area = self.files_area(&obj, API)?;
        let name = self.file_name_field(&obj)?;
        match store.stat(self.plugin().id(), &area.area, &name) {
            Ok(Some(info)) => Ok(hv::to_value(info_object(&info))),
            Ok(None) => Ok(Value::Null),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// `files.read({area, name} | {upload}, offset?, max_bytes?, encoding?)`:
    /// up to 1 MiB as `payload_hex` (or `text` with encoding "text"); null
    /// for a missing file.
    pub fn files_read(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "files.read";
        let store = self.files_store(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let offset = object_field(&obj, "offset");
        let offset = if offset.is_undefined() || offset.is_null() { 0 } else { offset.to_integer() };
        if offset < 0 {
            throwf!("{API}: offset must be non-negative");
        }
        let raw = object_field(&obj, "max_bytes");
        let mut max_bytes = PLUGIN_FILE_MAX_CHUNK_BYTES;
        if !raw.is_undefined() && !raw.is_null() {
            let value = raw.to_integer();
            if value < 1 || value > PLUGIN_FILE_MAX_CHUNK_BYTES as i64 {
                throwf!("{API}: max_bytes must be between 1 and {PLUGIN_FILE_MAX_CHUNK_BYTES}");
            }
            max_bytes = value as usize;
        }
        let encoding = optional_string(&obj, "encoding");
        if !encoding.is_empty() && encoding != "hex" && encoding != "text" {
            throwf!("{API}: encoding must be hex or text");
        }
        let upload = optional_string(&obj, "upload");
        let (mut fields, data, eof) = if !upload.is_empty() {
            match store.read_upload(self.plugin().id(), &upload, offset, max_bytes) {
                Ok((size, data, eof)) => (vec![("upload", GoValue::from(upload.as_str())), ("size", GoValue::Int(size))], data, eof),
                Err(err) => throwf!("{API}: {err:#}"),
            }
        } else {
            let area = self.files_area(&obj, API)?;
            let name = self.file_name_field(&obj)?;
            match store.read(self.plugin().id(), &area.area, &name, offset, max_bytes) {
                Ok(Some((info, data, eof))) => (vec![("file", info_object(&info)), ("size", GoValue::Int(info.bytes))], data, eof),
                Ok(None) => return Ok(Value::Null),
                Err(err) => throwf!("{API}: {err:#}"),
            }
        };
        fields.push(("offset", GoValue::Int(offset)));
        fields.push(("bytes", GoValue::Int(data.len() as i64)));
        fields.push(("eof", GoValue::Bool(eof)));
        if encoding == "text" {
            // A chunk boundary may split a character: the plugin reads the
            // whole file in one call (max_bytes) when it wants text.
            match String::from_utf8(data) {
                Ok(text) => fields.push(("text", GoValue::String(text))),
                Err(_) => throwf!("{API}: the data is not UTF-8 text"),
            }
        } else {
            fields.push(("payload_hex", GoValue::String(data.iter().map(|b| format!("{b:02x}")).collect())));
        }
        Ok(hv::to_value(object(fields)))
    }

    /// `files.put({area, name, text | payload_hex})`: a file of at most
    /// 8 MiB the plugin writes itself (no verify action).
    pub fn files_put(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "files.put";
        let store = self.files_store(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let area = self.files_area(&obj, API)?;
        let name = self.file_name_field(&obj)?;
        let text = object_field(&obj, "text");
        let data = if !text.is_undefined() && !text.is_null() {
            text.string().into_bytes()
        } else {
            let hex = optional_string(&obj, "payload_hex");
            if hex.len() > PLUGIN_FILE_MAX_PUT_BYTES * 2 {
                throwf!("{API}: payload exceeds {PLUGIN_FILE_MAX_PUT_BYTES} bytes");
            }
            match decode_plugin_control_hex_bytes(&hex) {
                Ok(data) => data,
                Err(err) => throwf!("{API}: payload_hex: {err:#}"),
            }
        };
        if data.len() > PLUGIN_FILE_MAX_PUT_BYTES {
            throwf!("{API}: payload exceeds {PLUGIN_FILE_MAX_PUT_BYTES} bytes");
        }
        match store.put(self.plugin().id(), &area, &name, &data) {
            Ok(info) => Ok(hv::to_value(info_object(&info))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// `files.delete({area, name})`.
    pub fn files_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "files.delete";
        let store = self.files_store(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let area = self.files_area(&obj, API)?;
        let name = self.file_name_field(&obj)?;
        match store.delete(self.plugin().id(), &area.area, &name) {
            Ok(deleted) => Ok(hv::to_value(object(vec![("deleted", GoValue::Bool(deleted))]))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }
}
