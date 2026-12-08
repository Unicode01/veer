//! Port of internal/app/plugin_object.go: verifying a plugin's eBPF
//! objects (path, size, sha256, variants, programs, state maps, resource
//! budget) and the `object:program` references of its hooks.
//!
//! Objects are parsed with veer-ebpf (`CollectionSpec::from_bytes`, the
//! cilium/ebpf parser port), so the program and map summary is what the
//! loaders see. A parse error's text is veer-ebpf's, not cilium's.

use std::collections::BTreeMap;
use std::io::Read;

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_ebpf::{CollectionSpec, MapType, ProgramType};
use veer_gocompat::fmt::quote;

use crate::config::go_trim_space;
use crate::host_summary::GOARCH;
use crate::kernel_runtime::{KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};
use crate::model::{LoadedPlugin, PluginHook, PluginObject, PluginObjectProgram, PluginObjectStateMap, PluginResourceLimits};
use crate::plugin_manifest::pending::*;
use crate::plugin_manifest::{normalize_plugin_object_architecture, trim_lower};
use crate::plugin_native_manifest::join_native;
use crate::plugin_object_summary::{load_verified_plugin_object_spec_summary, summarize_plugin_object_spec};
use crate::plugin_paths::{path_within_root, read_bounded_regular_file_at_path};
use crate::plugin_resource_limits::plugin_resource_limits_from_config;

/// Go `resolvePluginObjects`: verifies every object of the plugin and picks
/// the variant for the host architecture (or `objectArchitecture`).
pub fn resolve_plugin_objects(plugin: &mut LoadedPlugin) -> Result<()> {
    let mut architecture = go_trim_space(&plugin.object_architecture).to_string();
    if architecture.is_empty() {
        architecture = GOARCH.to_string();
    }
    let snapshot = plugin.clone();
    for i in 0..plugin.objects.len() {
        let object = &mut plugin.objects[i];
        if object.path.starts_with("builtin:") {
            return Err(anyhow!("objects[{i}]: builtin objects are reserved for internal plugins"));
        }
        let fail = |object: &mut PluginObject, message: String| {
            object.status = PLUGIN_OBJECT_STATUS_ERROR.to_string();
            object.error = message;
        };
        if let Err(err) = validate_plugin_object_artifacts(&snapshot, object) {
            fail(object, format!("{err:#}"));
            return Err(anyhow!("objects[{i}]: {err:#}"));
        }
        if let Err(err) = select_plugin_object_variant(object, &architecture) {
            fail(object, format!("{err:#}"));
            return Err(anyhow!("objects[{i}]: {err:#}"));
        }
        object.status = String::new();
        object.error = String::new();
        object.resolved_sha256 = String::new();
        object.program_count = 0;
        object.map_count = 0;

        let real_object_path = match resolve_plugin_object_real_path(&snapshot, object) {
            Ok(path) => path,
            Err(err) => {
                fail(object, format!("{err:#}"));
                return Err(anyhow!("objects[{i}]: path escapes plugin root"));
            }
        };
        let info = match std::fs::metadata(&real_object_path) {
            Ok(info) => info,
            Err(err) => {
                let message = veer_gocompat::os::path_error("stat", &real_object_path, &err);
                fail(object, message.clone());
                return Err(anyhow!("objects[{i}]: {message}"));
            }
        };
        if info.is_dir() {
            fail(object, "path is a directory".to_string());
            return Err(anyhow!("objects[{i}]: path is a directory"));
        }
        if info.len() > PLUGIN_OBJECT_MAX_SIZE as u64 {
            fail(object, format!("object exceeds {PLUGIN_OBJECT_MAX_SIZE} bytes"));
            return Err(anyhow!("objects[{i}]: object exceeds {PLUGIN_OBJECT_MAX_SIZE} bytes"));
        }
        let got = match sha256_file(&real_object_path) {
            Ok(got) => got,
            Err(err) => {
                fail(object, format!("hash object: {err:#}"));
                return Err(anyhow!("objects[{i}]: hash object: {err:#}"));
            }
        };
        object.resolved_sha256 = got.clone();
        if plugin_object_sha256_required(&snapshot, object) && object.sha256.is_empty() {
            fail(object, "sha256 is required for stable or preview external objects".to_string());
            return Err(anyhow!("objects[{i}]: sha256 is required for stable or preview external objects"));
        }
        if !object.sha256.is_empty() && got != object.sha256 {
            fail(object, "sha256 mismatch".to_string());
            return Err(anyhow!("objects[{i}]: sha256 mismatch"));
        }
        if let Err(err) = resolve_plugin_object_spec(object, &real_object_path, &got, &snapshot.resource_limits) {
            fail(object, format!("{err:#}"));
            return Err(anyhow!("objects[{i}]: {err:#}"));
        }
        object.status = PLUGIN_OBJECT_STATUS_VERIFIED.to_string();
    }
    Ok(())
}

/// Go `validatePluginObjectArtifacts`: every build of the object (the
/// fallback and each variant) must verify, not only the one this host
/// selects.
pub fn validate_plugin_object_artifacts(plugin: &LoadedPlugin, object: &PluginObject) -> Result<()> {
    let mut artifacts: Vec<(String, String, String)> = Vec::with_capacity(object.variants.len() + 1);
    if !go_trim_space(&object.path).is_empty() {
        artifacts.push(("fallback".to_string(), object.path.clone(), object.sha256.clone()));
    }
    for variant in object.variants.iter() {
        artifacts.push((format!("variant {}", variant.architecture), variant.path.clone(), variant.sha256.clone()));
    }
    for (label, path, sha256) in artifacts {
        let mut candidate = object.clone();
        candidate.path = path;
        candidate.sha256 = sha256;
        candidate.variants = Default::default();
        if plugin_object_sha256_required(plugin, &candidate) && candidate.sha256.is_empty() {
            return Err(anyhow!("{label} sha256 is required for stable or preview external objects"));
        }
        let Ok(real_path) = resolve_plugin_object_real_path(plugin, &candidate) else {
            return Err(anyhow!("{label} path escapes plugin root"));
        };
        let info = std::fs::metadata(&real_path).map_err(|err| anyhow!("{label}: {}", veer_gocompat::os::path_error("stat", &real_path, &err)))?;
        if info.is_dir() {
            return Err(anyhow!("{label} path is a directory"));
        }
        if info.len() > PLUGIN_OBJECT_MAX_SIZE as u64 {
            return Err(anyhow!("{label} exceeds {PLUGIN_OBJECT_MAX_SIZE} bytes"));
        }
        let got = sha256_file(&real_path).map_err(|err| anyhow!("hash {label}: {err:#}"))?;
        if !candidate.sha256.is_empty() && got != candidate.sha256 {
            return Err(anyhow!("{label} sha256 mismatch"));
        }
        resolve_plugin_object_spec(&mut candidate, &real_path, &got, &plugin.resource_limits).map_err(|err| anyhow!("{label}: {err:#}"))?;
    }
    Ok(())
}

/// Go `selectPluginObjectVariant`.
pub fn select_plugin_object_variant(object: &mut PluginObject, architecture: &str) -> Result<()> {
    object.selected_arch = String::new();
    let architecture = normalize_plugin_object_architecture(architecture);
    if let Some(variant) = object.variants.iter().find(|variant| normalize_plugin_object_architecture(&variant.architecture) == architecture) {
        object.path = variant.path.clone();
        object.sha256 = variant.sha256.clone();
        object.selected_arch = architecture;
        return Ok(());
    }
    if !go_trim_space(&object.path).is_empty() {
        object.selected_arch = "fallback".to_string();
        return Ok(());
    }
    Err(anyhow!("no eBPF object variant is available for architecture {architecture}"))
}

/// Go `pluginObjectSHA256Required`.
pub fn plugin_object_sha256_required(plugin: &LoadedPlugin, object: &PluginObject) -> bool {
    if plugin.builtin || object.path.starts_with("builtin:") {
        return false;
    }
    matches!(trim_lower(&plugin.plugin_manifest__stability).as_str(), PLUGIN_STABILITY_STABLE | PLUGIN_STABILITY_PREVIEW)
}

/// Go `filepath.Abs`.
pub(crate) fn abs_path(path: &str) -> Result<String> {
    if cfg!(unix) {
        veer_gocompat::filepath::abs(path).map_err(anyhow::Error::new)
    } else {
        Ok(std::path::absolute(path)?.to_string_lossy().into_owned())
    }
}

/// Go `resolvePluginObjectRealPath`: the object's path with symlinks
/// resolved, which must stay inside the (resolved) plugin root.
pub fn resolve_plugin_object_real_path(plugin: &LoadedPlugin, object: &PluginObject) -> Result<String> {
    let clean_root = abs_path(&plugin.root_dir).map_err(|err| anyhow!("resolve plugin root: {err:#}"))?;
    let real_root = eval_symlinks(&clean_root).map_err(|err| anyhow!("resolve plugin root: {err}"))?;
    let object_path = join_native(&plugin.root_dir, &object.path);
    if !path_within_root(&plugin.root_dir, &object_path) {
        return Err(anyhow!("path escapes plugin root"));
    }
    let real_object_path = eval_symlinks(&object_path).map_err(|err| anyhow!("{err}"))?;
    if !path_within_root(&real_root, &real_object_path) {
        return Err(anyhow!("path escapes plugin root"));
    }
    Ok(real_object_path)
}

/// Go `resolvePluginObjectSpec`: the object's programs, map count and
/// resource usage from its (cached) summary; declared programs must exist
/// with the declared type.
pub fn resolve_plugin_object_spec(object: &mut PluginObject, object_path: &str, expected_sha256: &str, limits: &PluginResourceLimits) -> Result<()> {
    let summary = load_verified_plugin_object_spec_summary(object_path, expected_sha256).map_err(|err| anyhow!("parse eBPF object: {err:#}"))?;
    object.program_count = summary.program_count;
    object.map_count = summary.map_count;
    let limits = if limits.objects_per_plugin == 0 { plugin_resource_limits_from_config(None) } else { limits.clone() };
    let usage = summary.resource_usage(&limits).map_err(|err| anyhow!("resource budget: {err:#}"))?;
    object.resource_usage = Some(Box::new(usage));
    summary.validate_state_maps(&object.state_maps)?;

    let discovered = summary.programs.clone();
    if object.programs.is_empty() {
        object.programs = veer_gocompat::json::GoSlice::appended(discovered);
        return Ok(());
    }
    let by_section: BTreeMap<&str, &PluginObjectProgram> = discovered.iter().map(|program| (program.section.as_str(), program)).collect();
    for declared in object.programs.iter_mut() {
        let Some(found) = by_section.get(declared.section.as_str()) else {
            return Err(anyhow!("program {} section {} not found in object", quote(&declared.id), quote(&declared.section)));
        };
        if !declared.r#type.is_empty() && declared.r#type != found.r#type {
            return Err(anyhow!(
                "program {} section {} type = {}, want {}",
                quote(&declared.id),
                quote(&declared.section),
                quote(&found.r#type),
                quote(&declared.r#type)
            ));
        }
        declared.r#type = found.r#type.clone();
        declared.attach_type = found.attach_type.clone();
        declared.instruction_count = found.instruction_count;
    }
    Ok(())
}

/// Go `validatePluginObjectStateMapSpecs`.
pub fn validate_plugin_object_state_map_specs(contracts: &[PluginObjectStateMap], spec: Option<&CollectionSpec>) -> Result<()> {
    if contracts.is_empty() {
        return Ok(());
    }
    let Some(spec) = spec else {
        return Err(anyhow!("state map validation requires an eBPF collection spec"));
    };
    summarize_plugin_object_spec(spec).validate_state_maps(contracts)
}

/// Go `pluginObjectMapTypeSupportsStatePreservation`.
pub fn plugin_object_map_type_supports_state_preservation(map_type: MapType) -> bool {
    matches!(
        map_type,
        MapType::HASH | MapType::ARRAY | MapType::PER_CPU_HASH | MapType::PER_CPU_ARRAY | MapType::LRU_HASH | MapType::LRU_CPU_HASH | MapType::LPM_TRIE
    )
}

/// Go `loadVerifiedPluginObjectCollectionSpec`: the object parsed after
/// checking it still has the verified hash.
pub fn load_verified_plugin_object_collection_spec(object_path: &str, expected_sha256: &str) -> Result<CollectionSpec> {
    let expected = trim_lower(expected_sha256);
    if expected.is_empty() {
        return Err(anyhow!("verified sha256 is required"));
    }
    let (data, _) = read_bounded_regular_file_at_path(object_path, PLUGIN_OBJECT_MAX_SIZE, true)?;
    let got = sha256_hex(&data);
    if got != expected {
        return Err(anyhow!("sha256 changed after catalog verification: got {got}, want {expected}"));
    }
    let mut spec = CollectionSpec::from_bytes(&data).map_err(|err| anyhow!("{err:#}"))?;
    prepare_plugin_object_context_functions(&mut spec)?;
    Ok(spec)
}

/// Go `preparePluginObjectContextFunctions`: without the running kernel's
/// vmlinux BTF, global subprograms taking the program context are
/// localized so the verifier checks them in their caller's context.
pub fn prepare_plugin_object_context_functions(spec: &mut CollectionSpec) -> Result<()> {
    if !cfg!(target_os = "linux") {
        return Ok(());
    }
    match std::fs::metadata("/sys/kernel/btf/vmlinux") {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            spec.localize_context_functions().map_err(|err| anyhow!("{err:#}"))?;
        }
        _ => {}
    }
    Ok(())
}

/// Go `pluginObjectProgramsFromSpec`: the programs sorted by section, then
/// ID.
pub fn plugin_object_programs_from_spec(spec: &CollectionSpec) -> Vec<PluginObjectProgram> {
    let mut programs: Vec<PluginObjectProgram> = spec
        .programs
        .iter()
        .map(|(name, program)| {
            let mut id = trim_lower(name);
            if !plugin_id_matches(&id) {
                id = plugin_program_id_from_section(&program.section_name);
            }
            PluginObjectProgram {
                id,
                section: program.section_name.clone(),
                r#type: plugin_object_program_kind(program.program_type).to_string(),
                attach_type: program.attach_type.to_string(),
                instruction_count: program.instruction_count() as i64,
            }
        })
        .collect();
    programs.sort_by(|a, b| (&a.section, &a.id).cmp(&(&b.section, &b.id)));
    programs
}

/// Go `pluginProgramIDFromSection`.
pub fn plugin_program_id_from_section(section: &str) -> String {
    let value = trim_lower(section);
    let mut value = value.trim_matches('/').replace(['/', '.', '-'], "_");
    while value.contains("__") {
        value = value.replace("__", "_");
    }
    let value = value.trim_matches('_').to_string();
    if plugin_id_matches(&value) {
        return value;
    }
    "program".to_string()
}

/// Go `pluginObjectProgramKind`.
pub fn plugin_object_program_kind(program_type: ProgramType) -> &'static str {
    match program_type {
        ProgramType::SCHED_CLS | ProgramType::SCHED_ACT => KERNEL_ENGINE_TC,
        ProgramType::XDP => KERNEL_ENGINE_XDP,
        ProgramType::NETFILTER => PLUGIN_ENGINE_NETFILTER,
        _ => "control",
    }
}

/// The lowercase hex sha256 of `data` (Go `fmt.Sprintf("%x", sha256.Sum256(data))`).
pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Go `sha256File`: the hex sha256 of the file, opened through an os.Root
/// on its directory.
pub fn sha256_file(file_path: &str) -> Result<String> {
    let abs = abs_path(file_path)?;
    let (dir, base) = match abs.rfind(['/', '\\']) {
        Some(i) => (if i == 0 { abs[..1].to_string() } else { abs[..i].to_string() }, abs[i + 1..].to_string()),
        None => (".".to_string(), abs.clone()),
    };
    let root = cap_std::fs::Dir::open_ambient_dir(&dir, cap_std::ambient_authority())
        .map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("open", &dir, &err)))?;
    let mut file = root.open(&base).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("openat", &base, &err)))?.into_std();
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 64 << 10];
    loop {
        let n = file.read(&mut buf).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("read", &base, &err)))?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Go `validatePluginHookProgramRefs`: every tc/xdp/netfilter hook names a
/// verified object's program of its engine; tc programs of an object with
/// xdp programs serve only as tc_fallback or tc_egress; one object belongs
/// to one engine's hooks.
pub fn validate_plugin_hook_program_refs(plugin: &LoadedPlugin) -> Result<()> {
    if plugin.objects.is_empty() || plugin.hooks.is_empty() {
        return Ok(());
    }
    let mut objects: BTreeMap<String, &PluginObject> = BTreeMap::new();
    for object in plugin.objects.iter() {
        if object.status != PLUGIN_OBJECT_STATUS_VERIFIED {
            continue;
        }
        objects.insert(object.id.clone(), object);
        objects.insert(object.path.clone(), object);
    }
    let objects_with_xdp: std::collections::BTreeSet<&str> = plugin
        .objects
        .iter()
        .filter(|object| object.programs.iter().any(|program| program.r#type == KERNEL_ENGINE_XDP))
        .map(|object| object.id.as_str())
        .collect();
    let mut object_engines: BTreeMap<String, String> = BTreeMap::new();
    for (i, hook) in plugin.hooks.iter().enumerate() {
        if hook.engine == "control" || hook.program.starts_with("builtin:") {
            continue;
        }
        let Some((object_ref, program_ref)) = parse_plugin_program_ref(&hook.program) else {
            return Err(anyhow!("hooks[{i}]: program must use object:program when objects are declared"));
        };
        let Some(object) = objects.get(&object_ref) else {
            return Err(anyhow!("hooks[{i}]: object {} not found", quote(&object_ref)));
        };
        let Some(program) = plugin_object_program_by_ref(object, &program_ref) else {
            return Err(anyhow!("hooks[{i}]: program {} not found in object {}", quote(&program_ref), quote(&object_ref)));
        };
        if hook.engine != program.r#type {
            return Err(anyhow!(
                "hooks[{i}]: program {} type = {}, want hook engine {}",
                quote(&program_ref),
                quote(&program.r#type),
                quote(&hook.engine)
            ));
        }
        if objects_with_xdp.contains(object.id.as_str()) && hook.engine == KERNEL_ENGINE_TC {
            return Err(anyhow!(
                "hooks[{i}]: object {} holds xdp programs; its tc programs can only serve as an xdp hook's tc_fallback or tc_egress",
                quote(&object.id)
            ));
        }
        if !hook.tc_fallback.is_empty() {
            plugin_hook_tc_fallback_program(hook, object, &objects).map_err(|err| anyhow!("hooks[{i}]: {err:#}"))?;
        }
        if !hook.tc_egress.is_empty() {
            plugin_hook_tc_egress_program(hook, object, &objects).map_err(|err| anyhow!("hooks[{i}]: {err:#}"))?;
        }
        if let Some(previous) = object_engines.get(&object.id) {
            if *previous != hook.engine {
                return Err(anyhow!(
                    "hooks[{i}]: object {} is shared by {previous} and {} hooks; split cross-engine programs into separate objects so private map ownership remains deterministic",
                    quote(&object.id),
                    hook.engine
                ));
            }
        }
        object_engines.insert(object.id.clone(), hook.engine.clone());
    }
    Ok(())
}

fn plugin_hook_tc_side_program(
    value: &str,
    label: &str,
    object: &PluginObject,
    objects: &BTreeMap<String, &PluginObject>,
) -> Result<PluginObjectProgram> {
    let Some((object_ref, program_ref)) = parse_plugin_program_ref(value) else {
        return Err(anyhow!("{label} must use object:program"));
    };
    if !objects.get(&object_ref).is_some_and(|found| found.id == object.id) {
        return Err(anyhow!("{label} must name a program in object {}, the object of the xdp program", quote(&object.id)));
    }
    let Some(program) = plugin_object_program_by_ref(object, &program_ref) else {
        return Err(anyhow!("{label} program {} not found in object {}", quote(&program_ref), quote(&object.id)));
    };
    if program.r#type != KERNEL_ENGINE_TC {
        return Err(anyhow!("{label} program {} type = {}, want tc", quote(&program_ref), quote(&program.r#type)));
    }
    Ok(program)
}

/// Go `pluginHookTCFallbackProgram`: the tc_fallback of an xdp hook, a tc
/// program in the object of the hook's xdp program (they share its maps).
pub fn plugin_hook_tc_fallback_program(hook: &PluginHook, object: &PluginObject, objects: &BTreeMap<String, &PluginObject>) -> Result<PluginObjectProgram> {
    plugin_hook_tc_side_program(&hook.tc_fallback, "tc_fallback", object, objects)
}

/// Go `pluginHookTCEgressProgram`, under the same rule as tc_fallback.
pub fn plugin_hook_tc_egress_program(hook: &PluginHook, object: &PluginObject, objects: &BTreeMap<String, &PluginObject>) -> Result<PluginObjectProgram> {
    plugin_hook_tc_side_program(&hook.tc_egress, "tc_egress", object, objects)
}

/// Go `parsePluginProgramRef`: `object:program` split at the last colon.
pub fn parse_plugin_program_ref(value: &str) -> Option<(String, String)> {
    let value = go_trim_space(value);
    let idx = value.rfind(':')?;
    if idx == 0 || idx >= value.len() - 1 {
        return None;
    }
    let object_ref = go_trim_space(&value[..idx]);
    let program_ref = go_trim_space(&value[idx + 1..]);
    if object_ref.is_empty() || program_ref.is_empty() {
        return None;
    }
    Some((object_ref.to_string(), program_ref.to_string()))
}

/// Go `pluginObjectProgramByRef`: a program by ID or section.
pub fn plugin_object_program_by_ref(object: &PluginObject, program_ref: &str) -> Option<PluginObjectProgram> {
    let program_ref = go_trim_space(program_ref);
    if program_ref.is_empty() {
        return None;
    }
    object.programs.iter().find(|program| program.id == program_ref || program.section == program_ref).cloned()
}

/// Go `filepath.EvalSymlinks` (path/filepath/symlink.go `walkSymlinks` on
/// Unix), with Go's error texts.
/// RIIR-NEEDS: veer-gocompat's filepath has no EvalSymlinks yet.
pub fn eval_symlinks(path: &str) -> std::result::Result<String, String> {
    #[cfg(unix)]
    {
        walk_symlinks(path)
    }
    #[cfg(not(unix))]
    {
        // The daemon runs on Linux; portable tests resolve with std.
        match std::fs::canonicalize(path) {
            Ok(real) => {
                let real = real.to_string_lossy().into_owned();
                Ok(real.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(real))
            }
            Err(err) => Err(veer_gocompat::os::path_error("lstat", path, &err)),
        }
    }
}

#[cfg(unix)]
fn walk_symlinks(path: &str) -> std::result::Result<String, String> {
    let mut path = path.to_string();
    let mut vol_len = usize::from(path.starts_with('/'));
    let mut vol = path[..vol_len].to_string();
    let mut dest = vol.clone();
    let mut links_walked = 0;
    let mut start = vol_len;
    while start < path.len() {
        let b = path.as_bytes();
        while start < b.len() && b[start] == b'/' {
            start += 1;
        }
        let mut end = start;
        while end < b.len() && b[end] != b'/' {
            end += 1;
        }
        if end == start {
            break;
        }
        let component = path[start..end].to_string();
        if component == "." {
            start = end;
            continue;
        }
        if component == ".." {
            let r = dest[vol_len.min(dest.len())..].rfind('/').map(|i| i + vol_len);
            match r {
                Some(r) if &dest[r + 1..] != ".." => dest.truncate(r),
                _ => {
                    if dest.len() > vol_len {
                        dest.push('/');
                    }
                    dest.push_str("..");
                }
            }
            start = end;
            continue;
        }
        if !dest.is_empty() && !dest.ends_with('/') {
            dest.push('/');
        }
        dest.push_str(&component);
        let info = std::fs::symlink_metadata(&dest).map_err(|err| veer_gocompat::os::path_error("lstat", &dest, &err))?;
        if !info.file_type().is_symlink() {
            if !info.is_dir() && end < path.len() {
                return Err("not a directory".to_string());
            }
            start = end;
            continue;
        }
        links_walked += 1;
        if links_walked > 255 {
            return Err("EvalSymlinks: too many links".to_string());
        }
        let link = std::fs::read_link(&dest).map_err(|err| veer_gocompat::os::path_error("readlink", &dest, &err))?;
        let link = link.to_string_lossy().into_owned();
        path = format!("{link}{}", &path[end..]);
        if link.starts_with('/') {
            dest = "/".to_string();
            end = 1;
            vol = "/".to_string();
            vol_len = 1;
        } else {
            match dest[vol_len.min(dest.len())..].rfind('/').map(|i| i + vol_len) {
                Some(r) => dest.truncate(r),
                None => dest = vol.clone(),
            }
            end = 0;
        }
        start = end;
    }
    Ok(veer_gocompat::filepath::clean(&dest))
}

#[cfg(test)]
mod tests;
