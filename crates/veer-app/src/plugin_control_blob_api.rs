//! Port of internal/app/plugin_control_blob_api.go: the `blob.*` host
//! methods (begin/write/commit/abort uploads, put, read, stat, list,
//! delete, verify). The store itself (plugin_blob_store.go) is 3c-11's;
//! this module calls it through [`pending::PluginBlobStore`] and keeps
//! Go's argument handling, error texts and result shapes.

use std::sync::Arc;

use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::GoValue;

use crate::config::go_trim_space;
use crate::plugin_control_runtime::{decode_plugin_control_hex_bytes, throwf, HostResult, PluginControlHost, PluginControlManager};

pub use pending::{
    plugin_blob_error_is_not_exist, PluginBlobInfo, PluginBlobReadResult, PluginBlobStore, PluginBlobUploadInfo, PLUGIN_BLOB_MAX_CHUNK_BYTES,
};

/// Go `objectField`.
fn object_field(obj: &hv::Object, field: &str) -> Value {
    obj.get(field).unwrap_or(Value::Undefined)
}

fn object(entries: Vec<(&str, GoValue)>) -> GoValue {
    GoValue::Object(entries.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

impl PluginControlHost {
    /// Go `blobBegin`.
    pub fn blob_begin(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "blob.begin";
        let store = self.plugin_blob_store_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let key = self.required_string_object_field(&obj, "key")?;
        let expected_bytes = optional_non_negative_int64_object_field(&obj, "expected_bytes", API)?;
        let expected_sha256 = blob_optional_string_object_field(&obj, &["sha256", "expected_sha256"]);
        match store.begin(self.plugin().id(), &self.control_generation, &key, expected_bytes, &expected_sha256) {
            Ok(info) => Ok(hv::to_value(plugin_blob_upload_info_object(&info))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `blobWrite`.
    pub fn blob_write(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "blob.write";
        let store = self.plugin_blob_store_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let upload_id = self.required_string_object_field(&obj, "upload_id")?;
        let offset = optional_non_negative_int64_object_field(&obj, "offset", API)?;
        let data = blob_payload_object_field(&obj, API)?;
        match store.write(self.plugin().id(), &self.control_generation, &upload_id, offset, &data) {
            Ok(info) => Ok(hv::to_value(plugin_blob_upload_info_object(&info))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `blobCommit`.
    pub fn blob_commit(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "blob.commit";
        let store = self.plugin_blob_store_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let upload_id = self.required_string_object_field(&obj, "upload_id")?;
        match store.commit(self.plugin().id(), &self.control_generation, &upload_id) {
            Ok(info) => Ok(hv::to_value(plugin_blob_info_object(&info))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `blobAbort`.
    pub fn blob_abort(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "blob.abort";
        let store = self.plugin_blob_store_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let upload_id = self.required_string_object_field(&obj, "upload_id")?;
        match store.abort(self.plugin().id(), &self.control_generation, &upload_id) {
            Ok(aborted) => Ok(hv::to_value(object(vec![("aborted", GoValue::Bool(aborted))]))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `blobPut`.
    pub fn blob_put(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "blob.put";
        let store = self.plugin_blob_store_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let key = self.required_string_object_field(&obj, "key")?;
        let data = blob_payload_object_field(&obj, API)?;
        let expected_sha256 = blob_optional_string_object_field(&obj, &["sha256", "expected_sha256"]);
        match store.put(self.plugin().id(), &self.control_generation, &key, &data, &expected_sha256) {
            Ok(info) => Ok(hv::to_value(plugin_blob_info_object(&info))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `blobRead`: null for a missing blob.
    pub fn blob_read(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "blob.read";
        let store = self.plugin_blob_store_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let key = self.required_string_object_field(&obj, "key")?;
        let offset = optional_non_negative_int64_object_field(&obj, "offset", API)?;
        let mut max_bytes = 0;
        let raw = object_field(&obj, "max_bytes");
        if !raw.is_undefined() && !raw.is_null() {
            let value = raw.to_integer();
            if value < 1 || value > PLUGIN_BLOB_MAX_CHUNK_BYTES as i64 {
                throwf!("{API}: max_bytes must be between 1 and {PLUGIN_BLOB_MAX_CHUNK_BYTES}");
            }
            max_bytes = value as usize;
        }
        let result = match store.read(self.plugin().id(), &key, offset, max_bytes) {
            Ok(result) => result,
            Err(err) if plugin_blob_error_is_not_exist(&err) => return Ok(Value::Null),
            Err(err) => throwf!("{API}: {err:#}"),
        };
        Ok(hv::to_value(object(vec![
            ("blob", plugin_blob_info_object(&result.info)),
            ("offset", GoValue::Int(result.offset)),
            ("payload_hex", GoValue::String(result.data.iter().map(|b| format!("{b:02x}")).collect())),
            ("bytes", GoValue::Int(result.data.len() as i64)),
            ("eof", GoValue::Bool(result.eof)),
        ])))
    }

    /// Go `blobStat`: null for a missing blob.
    pub fn blob_stat(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "blob.stat";
        let store = self.plugin_blob_store_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let key = self.required_string_object_field(&obj, "key")?;
        match store.stat(self.plugin().id(), &key) {
            Ok(info) => Ok(hv::to_value(plugin_blob_info_object(&info))),
            Err(err) if plugin_blob_error_is_not_exist(&err) => Ok(Value::Null),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `blobList`.
    pub fn blob_list(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "blob.list";
        let store = self.plugin_blob_store_or_throw(API)?;
        let mut after = String::new();
        let mut limit = 0i64;
        let arg = call.argument(0);
        if !arg.is_undefined() && !arg.is_null() {
            let obj = arg.to_object()?;
            after = blob_optional_string_object_field(&obj, &["after"]);
            let raw = object_field(&obj, "limit");
            if !raw.is_undefined() && !raw.is_null() {
                limit = raw.to_integer();
            }
        }
        match store.list(self.plugin().id(), &after, limit) {
            Ok(infos) => Ok(hv::to_value(GoValue::Array(infos.iter().map(plugin_blob_info_object).collect()))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `blobDelete`.
    pub fn blob_delete(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "blob.delete";
        let store = self.plugin_blob_store_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let key = self.required_string_object_field(&obj, "key")?;
        match store.delete(self.plugin().id(), &key) {
            Ok(deleted) => Ok(hv::to_value(object(vec![("deleted", GoValue::Bool(deleted))]))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `blobVerify`.
    pub fn blob_verify(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "blob.verify";
        let store = self.plugin_blob_store_or_throw(API)?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let key = self.required_string_object_field(&obj, "key")?;
        match store.verify(self.plugin().id(), &key) {
            Ok(info) => Ok(hv::to_value(object(vec![("verified", GoValue::Bool(true)), ("blob", plugin_blob_info_object(&info))]))),
            Err(err) => throwf!("{API}: {err:#}"),
        }
    }

    /// Go `pluginBlobStoreOrThrow`.
    fn plugin_blob_store_or_throw(&self, api: &str) -> HostResult<Arc<dyn PluginBlobStore>> {
        self.require_permission("blob")?;
        let Some(rt) = self.runtime() else { throwf!("{api}: plugin blob runtime is unavailable") };
        match rt.plugin_blob_store_or_create() {
            Ok(store) => Ok(store),
            Err(err) => throwf!("{api}: {err:#}"),
        }
    }
}

/// Go `blobPayloadObjectField`: `payload_hex` (or `data`), at most 1 MiB.
fn blob_payload_object_field(obj: &hv::Object, api: &str) -> HostResult<Vec<u8>> {
    let mut raw = object_field(obj, "payload_hex");
    if raw.is_undefined() || raw.is_null() {
        raw = object_field(obj, "data");
    }
    if raw.is_undefined() || raw.is_null() {
        throwf!("{api}: payload_hex is required");
    }
    let encoded = go_trim_space(&raw.string()).to_string();
    if encoded.len() > PLUGIN_BLOB_MAX_CHUNK_BYTES * 2 {
        throwf!("{api}: encoded payload exceeds {PLUGIN_BLOB_MAX_CHUNK_BYTES} bytes");
    }
    let data = match decode_plugin_control_hex_bytes(&encoded) {
        Ok(data) => data,
        Err(err) => throwf!("{api}: payload_hex: {err:#}"),
    };
    if data.len() > PLUGIN_BLOB_MAX_CHUNK_BYTES {
        throwf!("{api}: payload exceeds {PLUGIN_BLOB_MAX_CHUNK_BYTES} bytes");
    }
    Ok(data)
}

/// Go `optionalNonNegativeInt64ObjectField`.
fn optional_non_negative_int64_object_field(obj: &hv::Object, field: &str, api: &str) -> HostResult<i64> {
    let raw = object_field(obj, field);
    if raw.is_undefined() || raw.is_null() {
        return Ok(0);
    }
    let value = raw.to_integer();
    if value < 0 {
        throwf!("{api}: {field} must be non-negative");
    }
    Ok(value)
}

/// Go `blobOptionalStringObjectField`: the first of `fields` that is set.
fn blob_optional_string_object_field(obj: &hv::Object, fields: &[&str]) -> String {
    for field in fields {
        let raw = object_field(obj, field);
        if !raw.is_undefined() && !raw.is_null() {
            return go_trim_space(&raw.string()).to_string();
        }
    }
    String::new()
}

/// Go `pluginBlobInfoObject`.
pub fn plugin_blob_info_object(info: &PluginBlobInfo) -> GoValue {
    object(vec![
        ("key", GoValue::String(info.key.clone())),
        ("bytes", GoValue::Int(info.bytes)),
        ("sha256", GoValue::String(info.sha256.clone())),
        ("created_at", GoValue::String(info.created_at.clone())),
        ("updated_at", GoValue::String(info.updated_at.clone())),
    ])
}

/// Go `pluginBlobUploadInfoObject`.
pub fn plugin_blob_upload_info_object(info: &PluginBlobUploadInfo) -> GoValue {
    let mut entries = vec![
        ("upload_id", GoValue::String(info.upload_id.clone())),
        ("key", GoValue::String(info.key.clone())),
        ("bytes", GoValue::Int(info.bytes)),
        ("created_at", GoValue::String(info.created_at.clone())),
    ];
    if info.expected_bytes > 0 {
        entries.push(("expected_bytes", GoValue::Int(info.expected_bytes)));
    }
    if !info.expected_sha256.is_empty() {
        entries.push(("expected_sha256", GoValue::String(info.expected_sha256.clone())));
    }
    object(entries)
}

impl PluginControlManager {
    /// Go `pluginBlobStoreOrCreate` (plugin_control_runtime.go): the
    /// runtime's blob store, opened on first use.
    pub fn plugin_blob_store_or_create(&self) -> anyhow::Result<Arc<dyn PluginBlobStore>> {
        let mut store = self.ext.blob_store.lock();
        if let Some(store) = store.as_ref() {
            return Ok(store.clone());
        }
        if self.is_closed() {
            return Err(crate::plugin_control_runtime::err_plugin_runtime_target_not_loaded());
        }
        let created = pending::new_plugin_blob_store(self.cfg.as_deref())?;
        *store = Some(created.clone());
        Ok(created)
    }

    /// Go `currentPluginBlobStore`.
    pub fn current_plugin_blob_store(&self) -> Option<Arc<dyn PluginBlobStore>> {
        self.ext.blob_store.lock().clone()
    }
}

/// Items of plugin_blob_store.go (3c-11) the host methods call.
pub mod pending {
    use std::sync::Arc;

    use anyhow::Result;

    use crate::model::Config;

    /// Go `pluginBlobMaxChunkBytes` (RIIR-NEEDS(3c-11), faithful).
    pub const PLUGIN_BLOB_MAX_CHUNK_BYTES: usize = 1 << 20;

    /// Go `pluginBlobInfo` (RIIR-NEEDS(3c-11), faithful).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct PluginBlobInfo {
        pub key: String,
        pub bytes: i64,
        pub sha256: String,
        pub created_at: String,
        pub updated_at: String,
    }

    /// Go `pluginBlobReadResult` (RIIR-NEEDS(3c-11), faithful).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct PluginBlobReadResult {
        pub info: PluginBlobInfo,
        pub offset: i64,
        pub data: Vec<u8>,
        pub eof: bool,
    }

    /// Go `pluginBlobUploadInfo` (RIIR-NEEDS(3c-11), faithful).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct PluginBlobUploadInfo {
        pub upload_id: String,
        pub key: String,
        pub bytes: i64,
        pub expected_bytes: i64,
        pub expected_sha256: String,
        pub created_at: String,
    }

    /// Go `*pluginBlobStore`'s methods (RIIR-NEEDS(3c-11)): 3c-11's store
    /// implements this trait.
    pub trait PluginBlobStore: Send + Sync {
        fn begin(&self, plugin_id: &str, generation: &str, key: &str, expected_bytes: i64, expected_sha256: &str) -> Result<PluginBlobUploadInfo>;
        fn write(&self, plugin_id: &str, generation: &str, upload_id: &str, offset: i64, data: &[u8]) -> Result<PluginBlobUploadInfo>;
        fn commit(&self, plugin_id: &str, generation: &str, upload_id: &str) -> Result<PluginBlobInfo>;
        fn put(&self, plugin_id: &str, generation: &str, key: &str, data: &[u8], expected_sha256: &str) -> Result<PluginBlobInfo>;
        fn abort(&self, plugin_id: &str, generation: &str, upload_id: &str) -> Result<bool>;
        fn read(&self, plugin_id: &str, key: &str, offset: i64, max_bytes: usize) -> Result<PluginBlobReadResult>;
        fn stat(&self, plugin_id: &str, key: &str) -> Result<PluginBlobInfo>;
        fn list(&self, plugin_id: &str, after: &str, limit: i64) -> Result<Vec<PluginBlobInfo>>;
        fn delete(&self, plugin_id: &str, key: &str) -> Result<bool>;
        fn verify(&self, plugin_id: &str, key: &str) -> Result<PluginBlobInfo>;
        fn abort_generation(&self, plugin_id: &str, generation: &str) -> usize;
        fn abort_plugin(&self, plugin_id: &str) -> usize;
        fn close(&self) -> Result<()>;
    }

    /// Go `newPluginBlobStore` (RIIR-NEEDS(3c-11)).
    pub fn new_plugin_blob_store(cfg: Option<&Config>) -> Result<Arc<dyn PluginBlobStore>> {
        let _ = cfg;
        todo!("RIIR-NEEDS(3c-11): new_plugin_blob_store")
    }

    /// Go `errors.Is(err, os.ErrNotExist)` of a blob store error
    /// (RIIR-NEEDS(3c-11), faithful for io and Go path errors).
    pub fn plugin_blob_error_is_not_exist(err: &anyhow::Error) -> bool {
        err.chain().any(|cause| {
            cause.downcast_ref::<std::io::Error>().is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                || cause.downcast_ref::<veer_gocompat::os::PathError>().is_some_and(|path| path.is_not_exist())
        })
    }
}
