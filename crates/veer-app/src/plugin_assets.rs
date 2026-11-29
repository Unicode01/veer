//! Port of internal/app/plugin_assets.go: a plugin's static UI directory
//! and entry page, the file system its assets are served from, and
//! `/api/plugins/<id>/assets/` (`handlePluginAsset`, `pluginAssetHandler`:
//! Go's `http.StripPrefix` and `http.FileServer` over
//! [`PluginStaticFileSystem`], GET/HEAD only, `Cache-Control: no-store`).

use std::fs::File;
use std::io::Read;

use anyhow::{anyhow, Result};
use veer_gocompat::time::GoTime;
use veer_store::Db;

use crate::gohttp::fs::{File as HttpFile, FileInfo, FileServer, FileSystem, FsError};
use crate::gohttp::{Handler, Request, ResponseWriter};
use crate::model::Config;
use crate::procmgr::ProcessManager;

use crate::model::LoadedPlugin;
use crate::plugin_manifest::pending::{PLUGIN_PACKAGE_MAX_ENTRY_BYTES, PLUGIN_STABILITY_PREVIEW, PLUGIN_STABILITY_STABLE};
use crate::plugin_manifest::trim_lower;
use crate::plugin_native_manifest::join_native;
use crate::plugin_object::{abs_path, eval_symlinks, sha256_hex};
use crate::plugin_paths::{path_clean, path_within_root, read_plugin_rooted_regular_file};

/// Go `resolvePluginAssets`: checks the UI's static directory and entry
/// page stay inside the plugin root, hashes the entry page and sets the
/// plugin's asset base path.
pub fn resolve_plugin_assets(plugin: &mut LoadedPlugin) -> Result<()> {
    let Some(ui) = plugin.ui.as_deref() else {
        return Ok(());
    };
    if ui.static_dir.is_empty() {
        return Ok(());
    }
    let static_dir = join_native(&plugin.root_dir, &ui.static_dir);
    let clean_root = abs_path(&plugin.root_dir).map_err(|err| anyhow!("resolve plugin root: {err:#}"))?;
    let real_root = eval_symlinks(&clean_root).map_err(|err| anyhow!("resolve plugin root: {err}"))?;
    let clean_static = abs_path(&static_dir).map_err(|err| anyhow!("resolve static_dir: {err:#}"))?;
    if !path_within_root(&clean_root, &clean_static) {
        return Err(anyhow!("ui.static_dir escapes plugin root"));
    }
    let real_static = eval_symlinks(&clean_static).map_err(|err| anyhow!("ui.static_dir: {err}"))?;
    if !path_within_root(&real_root, &real_static) {
        return Err(anyhow!("ui.static_dir escapes plugin root"));
    }
    let info = std::fs::metadata(&real_static).map_err(|err| anyhow!("ui.static_dir: {}", veer_gocompat::os::path_error("stat", &real_static, &err)))?;
    if !info.is_dir() {
        return Err(anyhow!("ui.static_dir is not a directory"));
    }
    let entry = ui.entry.clone();
    if !entry.is_empty() {
        let entry_path = join_native(&real_static, &entry);
        if !path_within_root(&real_static, &entry_path) {
            return Err(anyhow!("ui.entry escapes static_dir"));
        }
        let real_entry = eval_symlinks(&entry_path).map_err(|err| anyhow!("ui.entry: {err}"))?;
        if !path_within_root(&real_static, &real_entry) {
            return Err(anyhow!("ui.entry escapes static_dir"));
        }
        let (data, _) =
            read_plugin_rooted_regular_file(&real_static, &entry, PLUGIN_PACKAGE_MAX_ENTRY_BYTES).map_err(|err| anyhow!("ui.entry: {err:#}"))?;
        let got = sha256_hex(&data);
        let required = plugin_ui_sha256_required(plugin);
        let ui = plugin.ui.as_deref_mut().expect("checked above");
        ui.resolved_sha256 = got.clone();
        if required && ui.sha256.is_empty() {
            return Err(anyhow!("ui.sha256 is required for stable or preview UI entry files"));
        }
        if !ui.sha256.is_empty() && ui.sha256 != got {
            return Err(anyhow!("ui.sha256 mismatch"));
        }
    }
    plugin.static_dir = real_static;
    plugin.asset_base_path = format!("/api/plugins/{}/assets/", plugin.plugin_manifest_id);
    Ok(())
}

/// Go `pluginUISHA256Required`.
pub fn plugin_ui_sha256_required(plugin: &LoadedPlugin) -> bool {
    if plugin.builtin || plugin.ui.as_deref().is_none_or(|ui| ui.entry.is_empty()) {
        return false;
    }
    matches!(trim_lower(&plugin.plugin_manifest__stability).as_str(), PLUGIN_STABILITY_STABLE | PLUGIN_STABILITY_PREVIEW)
}

/// Go `pluginStaticFileSystem`: the `http.FileSystem` of a plugin's static
/// directory, opened through an os.Root; a directory opens only when it
/// has an index.html.
#[derive(Debug, Clone)]
pub struct PluginStaticFileSystem {
    pub root: String,
}

/// Go `newPluginStaticFileSystem`.
pub fn new_plugin_static_file_system(root: &str) -> PluginStaticFileSystem {
    PluginStaticFileSystem { root: abs_path(root).unwrap_or_else(|_| root.to_string()) }
}

impl PluginStaticFileSystem {
    /// Go `Open`: `name` is the request path below the asset prefix.
    pub fn open(&self, name: &str) -> std::io::Result<File> {
        let clean = path_clean(&format!("/{}", name.trim_start_matches('/')));
        let mut clean_name = clean.trim_start_matches('/').to_string();
        if clean_name == "." {
            clean_name = String::new();
        }
        let root = cap_std::fs::Dir::open_ambient_dir(&self.root, cap_std::ambient_authority())?;
        let native_name = if clean_name.is_empty() { ".".to_string() } else { clean_name };
        let file = root.open(&native_name)?.into_std();
        if !file.metadata()?.is_dir() {
            return Ok(file);
        }
        if root.open(format!("{native_name}/index.html")).is_err() {
            return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        }
        Ok(file)
    }
}

/// A file or directory [`PluginStaticFileSystem`] opened for Go's
/// `http.FileServer`.
struct PluginAssetFile {
    info: FileInfo,
    file: Option<File>,
    dir: Option<cap_std::fs::Dir>,
}

/// Go's `toHTTPError` classes of an open error. An os.Root path that
/// escapes the root is neither "not exist" nor "permission" in Go (500);
/// cap-std reports it as permission denied.
fn plugin_asset_fs_error(err: &std::io::Error) -> FsError {
    if err.to_string().contains("outside of the filesystem") {
        return FsError::Other(err.to_string());
    }
    match err.kind() {
        std::io::ErrorKind::NotFound => FsError::NotExist,
        std::io::ErrorKind::PermissionDenied => FsError::Permission,
        // ENOTDIR: Go's os.ErrNotExist too (a file used as a directory).
        _ if err.raw_os_error() == Some(20) && cfg!(unix) => FsError::NotExist,
        _ => FsError::Other(err.to_string()),
    }
}

fn mod_time_of(meta: &std::fs::Metadata) -> Option<GoTime> {
    let modified = meta.modified().ok()?;
    let d = modified.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(GoTime::unix(d.as_secs() as i64, d.subsec_nanos() as i64))
}

impl FileSystem for PluginStaticFileSystem {
    /// Go `pluginStaticFileSystem.Open` behind `http.FileServer`.
    fn open(&self, name: &str) -> std::result::Result<Box<dyn HttpFile>, FsError> {
        let clean = path_clean(&format!("/{}", name.trim_start_matches('/')));
        let clean_name = match clean.trim_start_matches('/') {
            "." => String::new(),
            other => other.to_string(),
        };
        let root = cap_std::fs::Dir::open_ambient_dir(&self.root, cap_std::ambient_authority()).map_err(|err| plugin_asset_fs_error(&err))?;
        let native_name = if clean_name.is_empty() { ".".to_string() } else { clean_name };
        let meta = root.metadata(&native_name).map_err(|err| plugin_asset_fs_error(&err))?;
        let base = if native_name == "." { ".".to_string() } else { crate::gohttp::url::path_base(&native_name) };
        if !meta.is_dir() {
            let file = root.open(&native_name).map_err(|err| plugin_asset_fs_error(&err))?.into_std();
            let meta = file.metadata().map_err(|err| plugin_asset_fs_error(&err))?;
            let info = FileInfo { name: base, size: meta.len() as i64, is_dir: false, mod_time: mod_time_of(&meta) };
            return Ok(Box::new(PluginAssetFile { info, file: Some(file), dir: None }));
        }
        if root.open(format!("{native_name}/index.html")).is_err() {
            return Err(FsError::NotExist);
        }
        let dir = root.open_dir(&native_name).map_err(|err| plugin_asset_fs_error(&err))?;
        let dir_meta = dir.dir_metadata().map_err(|err| plugin_asset_fs_error(&err))?;
        let modified = dir_meta.modified().ok().and_then(|t| t.into_std().duration_since(std::time::UNIX_EPOCH).ok());
        let info = FileInfo { name: base, size: 0, is_dir: true, mod_time: modified.map(|d| GoTime::unix(d.as_secs() as i64, d.subsec_nanos() as i64)) };
        Ok(Box::new(PluginAssetFile { info, file: None, dir: Some(dir) }))
    }
}

impl HttpFile for PluginAssetFile {
    fn stat(&self) -> std::result::Result<FileInfo, FsError> {
        Ok(self.info.clone())
    }

    fn read_dir(&mut self) -> std::result::Result<Vec<FileInfo>, FsError> {
        let Some(dir) = &self.dir else { return Err(FsError::Other("not a directory".into())) };
        let mut entries = Vec::new();
        for entry in dir.entries().map_err(|err| plugin_asset_fs_error(&err))? {
            let entry = entry.map_err(|err| plugin_asset_fs_error(&err))?;
            let meta = entry.metadata().map_err(|err| plugin_asset_fs_error(&err))?;
            entries.push(FileInfo { name: entry.file_name().to_string_lossy().into_owned(), size: meta.len() as i64, is_dir: meta.is_dir(), mod_time: None });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn read_all(&mut self) -> std::result::Result<Vec<u8>, FsError> {
        let Some(file) = &mut self.file else { return Err(FsError::Other("is a directory".into())) };
        let mut out = Vec::new();
        file.read_to_end(&mut out).map_err(|err| plugin_asset_fs_error(&err))?;
        Ok(out)
    }
}

/// Go `pluginAssetHandler`: GET/HEAD, `Cache-Control: no-store`, then
/// `http.StripPrefix(prefix, http.FileServer(fs))`.
pub fn plugin_asset_handler(w: &mut ResponseWriter, r: &mut Request, prefix: &str, static_dir: &str) {
    if r.method != "GET" && r.method != "HEAD" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    w.header().set("Cache-Control", "no-store");
    // Go `http.StripPrefix`: both the path and a raw path must carry it.
    let Some(path) = r.url.path.strip_prefix(prefix).map(str::to_string) else { return crate::gohttp::not_found(w, r) };
    let raw_path = r.url.raw_path.strip_prefix(prefix).map(str::to_string);
    if !r.url.raw_path.is_empty() && raw_path.is_none() {
        return crate::gohttp::not_found(w, r);
    }
    let old_path = std::mem::replace(&mut r.url.path, path);
    let old_raw = std::mem::replace(&mut r.url.raw_path, raw_path.unwrap_or_default());
    FileServer { root: new_plugin_static_file_system(static_dir) }.serve_http(w, r);
    r.url.path = old_path;
    r.url.raw_path = old_raw;
}

/// Go `handlePluginAsset`: `/api/plugins/<id>/assets/<path>` of an active
/// plugin with a static directory; the id is matched as written (not
/// lower-cased).
pub fn handle_plugin_asset(w: &mut ResponseWriter, r: &mut Request, cfg: &Config, db: Option<&Db>, pm: Option<&ProcessManager>) {
    if r.method != "GET" && r.method != "HEAD" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let rest = r.url.path.strip_prefix("/api/plugins/").unwrap_or(&r.url.path).to_string();
    let parts: Vec<&str> = rest.splitn(3, '/').collect();
    if parts.len() != 3 || parts[1] != "assets" || !crate::plugin_manifest::pending::plugin_id_matches(parts[0]) {
        return crate::gohttp::not_found(w, r);
    }
    let id = parts[0];
    let catalog = crate::api::plugin_data::control_api_plugin_catalog(cfg, db, pm);
    for plugin in catalog.plugins.iter() {
        if plugin.id() != id || plugin.status != crate::plugin_runtime::PLUGIN_STATUS_ACTIVE || plugin.static_dir.is_empty() || plugin.asset_base_path.is_empty() {
            continue;
        }
        return plugin_asset_handler(w, r, &plugin.asset_base_path, &plugin.static_dir);
    }
    crate::gohttp::not_found(w, r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::test_support::TempDir;
    use crate::model::{PluginManifest, PluginUI};

    fn plugin_with_ui(root: &str, stability: &str, ui: PluginUI) -> LoadedPlugin {
        let mut plugin = LoadedPlugin::from_manifest(PluginManifest { id: "ui_plugin".into(), stability: stability.into(), ..Default::default() });
        plugin.root_dir = root.to_string();
        plugin.ui = Some(Box::new(ui));
        plugin
    }

    #[test]
    fn resolves_static_dir_and_entry_hash() {
        let dir = TempDir::new();
        std::fs::create_dir_all(dir.0.join("web/sub")).unwrap();
        std::fs::write(dir.0.join("web/index.html"), b"<html></html>").unwrap();
        let root = dir.0.to_string_lossy().into_owned();
        let digest = sha256_hex(b"<html></html>");

        let mut plugin = plugin_with_ui(&root, "lab", PluginUI { static_dir: "web".into(), entry: "index.html".into(), ..Default::default() });
        resolve_plugin_assets(&mut plugin).unwrap();
        assert_eq!(plugin.ui.as_ref().unwrap().resolved_sha256, digest);
        assert_eq!(plugin.asset_base_path, "/api/plugins/ui_plugin/assets/");
        assert!(!plugin.static_dir.is_empty());

        let mut stable = plugin_with_ui(&root, "stable", PluginUI { static_dir: "web".into(), entry: "index.html".into(), ..Default::default() });
        assert_eq!(format!("{:#}", resolve_plugin_assets(&mut stable).unwrap_err()), "ui.sha256 is required for stable or preview UI entry files");
        let mut wrong =
            plugin_with_ui(&root, "lab", PluginUI { static_dir: "web".into(), entry: "index.html".into(), sha256: "0".repeat(64), ..Default::default() });
        assert_eq!(format!("{:#}", resolve_plugin_assets(&mut wrong).unwrap_err()), "ui.sha256 mismatch");
        let mut not_dir = plugin_with_ui(&root, "lab", PluginUI { static_dir: "web/index.html".into(), ..Default::default() });
        assert_eq!(format!("{:#}", resolve_plugin_assets(&mut not_dir).unwrap_err()), "ui.static_dir is not a directory");

        let fs = new_plugin_static_file_system(&plugin.static_dir);
        assert!(fs.open("/index.html").is_ok());
        if cfg!(unix) {
            // Windows cannot open a directory as a file.
            assert!(fs.open("/").is_ok());
        }
        assert!(fs.open("/sub").is_err(), "a directory without index.html opens");
        assert!(fs.open("/../../etc/passwd").is_err());
    }
}
