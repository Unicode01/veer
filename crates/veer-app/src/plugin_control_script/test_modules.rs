//! Port of internal/app/plugin_control_script_modules_test.go: the test
//! engine's `require()`, plugin-relative CommonJS modules.

use std::collections::HashMap;

use anyhow::{anyhow, Result};
use boa_engine::object::FunctionObjectBuilder;
use boa_engine::property::Attribute;
use boa_engine::{js_string, Context, JsNativeError, JsObject, JsResult, JsString, JsValue, NativeFunction};

use super::test_engine::{eval_module_wrapper, with_loader};
use crate::model::LoadedPlugin;
use crate::plugin_paths::{path_within_root, read_plugin_rooted_regular_file};

pub const PLUGIN_CONTROL_MODULE_MAX_COUNT: usize = 128;
pub const PLUGIN_CONTROL_MODULE_MAX_BYTES: usize = 256 << 10;
pub const PLUGIN_CONTROL_MODULE_MAX_TOTAL_BYTES: usize = 8 << 20;

/// Go `pluginControlModuleSource`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlModuleSource {
    pub id: String,
    pub source: String,
}

/// Go `pluginControlModuleLoader` (the JavaScript objects stay on the
/// engine thread).
pub struct ModuleLoader {
    plugin: LoadedPlugin,
    modules: HashMap<String, JsObject>,
    resolutions: HashMap<String, String>,
    total_bytes: usize,
}

impl ModuleLoader {
    /// Go `installPluginControlModuleLoader`'s state.
    pub fn new(plugin: LoadedPlugin, main_id: &str, main_module: JsObject) -> Result<ModuleLoader> {
        let main_id = normalize_plugin_control_module_id(main_id).map_err(|err| anyhow!("control.main module id: {err:#}"))?;
        Ok(ModuleLoader { plugin, modules: [(main_id, main_module)].into_iter().collect(), resolutions: HashMap::new(), total_bytes: 0 })
    }
}

/// Go `installPluginControlModuleLoader`: the global `require`.
pub fn install_require(context: &mut Context, main_id: &str) -> Result<()> {
    let main_id = normalize_plugin_control_module_id(main_id)?;
    let require = require_from(context, &main_id);
    context.register_global_property(js_string!("require"), require, Attribute::all()).map_err(|err| anyhow!("{err}"))?;
    Ok(())
}

/// Go `requireFrom`.
fn require_from(context: &mut Context, referrer: &str) -> JsValue {
    FunctionObjectBuilder::new(
        context.realm(),
        NativeFunction::from_copy_closure_with_captures(
            |_this, args, referrer: &JsString, context| {
                if args.len() != 1 {
                    return Err(JsNativeError::typ().with_message("require expects exactly one relative module path").into());
                }
                let request = args[0].to_string(context)?.to_std_string_escaped();
                let request = crate::config::go_trim_space(&request).to_string();
                load(context, &referrer.to_std_string_escaped(), &request)
            },
            JsString::from(referrer),
        ),
    )
    .name(js_string!("require"))
    .build()
    .into()
}

fn go_error(message: String) -> boa_engine::JsError {
    JsNativeError::error().with_message(message).into()
}

/// Go `pluginControlModuleLoader.load`.
fn load(context: &mut Context, referrer: &str, request: &str) -> JsResult<JsValue> {
    let resolution_key = format!("{referrer}\x00{request}");
    let cached = with_loader(|loader| loader.resolutions.get(&resolution_key).and_then(|id| loader.modules.get(id)).cloned()).flatten();
    if let Some(module) = cached {
        return module.get(js_string!("exports"), context);
    }
    let Some(plugin) = with_loader(|loader| loader.plugin.clone()) else {
        return Err(go_error("plugin control module loader is unavailable".to_string()));
    };
    let mut source = resolve_plugin_control_module(&plugin, referrer, request).map_err(|err| go_error(format!("{err:#}")))?;
    source.id = normalize_plugin_control_module_id(&source.id).map_err(|err| go_error(format!("resolved module id: {err:#}")))?;
    let existing = with_loader(|loader| {
        loader.resolutions.insert(resolution_key.clone(), source.id.clone());
        loader.modules.get(&source.id).cloned()
    })
    .flatten();
    if let Some(module) = existing {
        return module.get(js_string!("exports"), context);
    }
    let limit_error = with_loader(|loader| {
        if loader.modules.len() - 1 >= PLUGIN_CONTROL_MODULE_MAX_COUNT {
            return Some(format!("plugin control module limit reached: {PLUGIN_CONTROL_MODULE_MAX_COUNT}"));
        }
        if source.source.len() > PLUGIN_CONTROL_MODULE_MAX_BYTES {
            return Some(format!("plugin control module {} exceeds {PLUGIN_CONTROL_MODULE_MAX_BYTES} bytes", source.id));
        }
        if loader.total_bytes + source.source.len() > PLUGIN_CONTROL_MODULE_MAX_TOTAL_BYTES {
            return Some(format!("plugin control modules exceed {PLUGIN_CONTROL_MODULE_MAX_TOTAL_BYTES} total bytes"));
        }
        None
    })
    .flatten();
    if let Some(message) = limit_error {
        return Err(go_error(message));
    }

    let exports = JsObject::with_object_proto(context.intrinsics());
    let module = JsObject::with_object_proto(context.intrinsics());
    module.set(js_string!("exports"), exports.clone(), true, context)?;
    with_loader(|loader| {
        loader.modules.insert(source.id.clone(), module.clone());
        loader.total_bytes += source.source.len();
    });
    let unload = |context: &mut Context| {
        let _ = context;
        with_loader(|loader| {
            loader.modules.remove(&source.id);
            loader.total_bytes -= source.source.len();
        });
    };

    let wrapper = format!("(function(exports,module,require,__filename,__dirname){{\n{}\n}})", source.source);
    let value = match eval_module_wrapper(context, &wrapper) {
        Ok(value) => value,
        Err(err) => {
            unload(context);
            return Err(go_error(format!("compile plugin module {}: {}", source.id, js_text(err, context))));
        }
    };
    let Some(function) = value.as_callable() else {
        unload(context);
        return Err(go_error(format!("plugin module {} did not compile to a function", source.id)));
    };
    let require = require_from(context, &source.id);
    let dirname = veer_gocompat::filepath::dir(&source.id);
    let args = [
        JsValue::from(exports),
        JsValue::from(module.clone()),
        require,
        JsValue::from(JsString::from(source.id.as_str())),
        JsValue::from(JsString::from(dirname.as_str())),
    ];
    if let Err(err) = function.call(&JsValue::undefined(), &args, context) {
        unload(context);
        return Err(go_error(format!("run plugin module {}: {}", source.id, js_text(err, context))));
    }
    module.get(js_string!("exports"), context)
}

fn js_text(err: boa_engine::JsError, context: &mut Context) -> String {
    let display = err.to_string();
    match err.into_opaque(context) {
        Ok(value) => value.to_string(context).map(|text| text.to_std_string_escaped()).unwrap_or(display),
        Err(_) => display,
    }
}

/// Go `pluginControlMainModuleID`.
pub fn plugin_control_main_module_id(plugin: &LoadedPlugin) -> Result<String> {
    if plugin.control_main_path.is_empty() || plugin.root_dir.is_empty() {
        let mut main_id = plugin.control().map(|control| control.main.clone()).unwrap_or_default();
        if main_id.is_empty() && !plugin.control_main_path.is_empty() {
            main_id = std::path::Path::new(&plugin.control_main_path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        }
        if !main_id.is_empty() {
            return normalize_plugin_control_module_id(&main_id.replace('\\', "/"));
        }
        return Err(crate::plugin_control_runtime::err_plugin_runtime_target_not_loaded());
    }
    let real_root = plugin_control_real_root(plugin)?;
    let main = crate::plugin_control_runtime::pending::filepath_eval_symlinks(&plugin.control_main_path).unwrap_or_else(|_| plugin.control_main_path.clone());
    let relative = relative_path(&real_root, &main)
        .or_else(|| crate::plugin_control_runtime::pending::filepath_abs(&plugin.root_dir).ok().and_then(|root| relative_path(&root, &plugin.control_main_path)))
        .ok_or_else(|| anyhow!("resolve control.main module id: {} is not under {}", plugin.control_main_path, real_root))?;
    normalize_plugin_control_module_id(&relative)
}

/// `filepath.Rel` for a target inside the root, with `/` separators.
fn relative_path(root: &str, target: &str) -> Option<String> {
    let root = std::path::Path::new(root);
    let target = std::path::Path::new(target);
    let rel = target.strip_prefix(root).ok()?;
    let parts: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    Some(parts.join("/"))
}

/// Go `resolvePluginControlModule`.
pub fn resolve_plugin_control_module(plugin: &LoadedPlugin, referrer: &str, request: &str) -> Result<PluginControlModuleSource> {
    use veer_gocompat::filepath as path;
    let referrer = normalize_plugin_control_module_id(referrer).map_err(|err| anyhow!("invalid module referrer: {err:#}"))?;
    let request = crate::config::go_trim_space(request);
    if request.is_empty() || request.contains('\0') || request.contains('\\') || request.starts_with('/') || (!request.starts_with("./") && !request.starts_with("../")) {
        return Err(anyhow!("require path must be relative to the current plugin module"));
    }
    let base = path::clean(&path::join(&[&path::dir(&referrer), request]));
    if base == "." || base == ".." || base.starts_with("../") {
        return Err(anyhow!("required module escapes the plugin root"));
    }
    let candidates = match path::ext(&base) {
        "" => vec![format!("{base}.js"), path::join(&[&base, "index.js"])],
        ".js" => vec![base.clone()],
        _ => return Err(anyhow!("plugin control modules must use the .js extension")),
    };
    let real_root = plugin_control_real_root(plugin)?;
    for candidate in candidates {
        let candidate = normalize_plugin_control_module_id(&candidate)?;
        let candidate_path = std::path::Path::new(&real_root).join(&candidate).to_string_lossy().into_owned();
        if !path_within_root(&real_root, &candidate_path) {
            return Err(anyhow!("required module escapes the plugin root"));
        }
        let real_path = match crate::plugin_control_runtime::pending::filepath_eval_symlinks(&candidate_path) {
            Ok(real) => real,
            Err(_) if !std::path::Path::new(&candidate_path).exists() => continue,
            Err(err) => return Err(anyhow!("resolve plugin module {candidate}: {err:#}")),
        };
        if !path_within_root(&real_root, &real_path) {
            return Err(anyhow!("required module escapes the plugin root"));
        }
        let Some(real_relative) = relative_path(&real_root, &real_path) else {
            return Err(anyhow!("required module escapes the plugin root"));
        };
        match read_plugin_rooted_regular_file(&real_root, &real_relative, PLUGIN_CONTROL_MODULE_MAX_BYTES as i64) {
            Ok((data, _)) => {
                let id = normalize_plugin_control_module_id(&real_relative)?;
                return Ok(PluginControlModuleSource { id, source: String::from_utf8_lossy(&data).into_owned() });
            }
            Err(err) if crate::plugin_paths::error_is_not_exist(&err) => continue,
            Err(err) if std::fs::metadata(&real_path).is_ok_and(|meta| !meta.is_file()) => {
                let _ = err;
                continue;
            }
            Err(err) => return Err(anyhow!("read plugin module {candidate}: {err:#}")),
        }
    }
    Err(anyhow!("plugin control module {} was not found from {referrer}", veer_gocompat::fmt::quote(request)))
}

/// Go `pluginControlRealRoot`.
pub fn plugin_control_real_root(plugin: &LoadedPlugin) -> Result<String> {
    let root = crate::plugin_control_runtime::pending::filepath_abs(&plugin.root_dir).map_err(|err| anyhow!("resolve plugin root: {err:#}"))?;
    crate::plugin_control_runtime::pending::filepath_eval_symlinks(&root).map_err(|err| anyhow!("resolve plugin root: {err:#}"))
}

/// Go `normalizePluginControlModuleID`.
pub fn normalize_plugin_control_module_id(value: &str) -> Result<String> {
    use veer_gocompat::filepath as path;
    let value = crate::config::go_trim_space(value);
    let has_volume = value.len() >= 2 && value.as_bytes()[1] == b':' && value.as_bytes()[0].is_ascii_alphabetic();
    if value.is_empty() || value.contains('\0') || value.contains('\\') || value.starts_with('/') || has_volume {
        return Err(anyhow!("module id must be a plugin-relative POSIX path"));
    }
    let value = path::clean(value);
    if value == "." || value == ".." || value.starts_with("../") {
        return Err(anyhow!("module id escapes the plugin root"));
    }
    if path::ext(&value) != ".js" {
        return Err(anyhow!("module id must use the .js extension"));
    }
    Ok(value)
}
