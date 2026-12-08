//! Go plugin_secret_fields.go: walking plugin JSON for the secret fields a
//! resource declares (at any depth), the AAD path of a nested value, and
//! the merge that keeps stored secrets an update omits or redacts.
//!
//! Go walks objects in map order; here keys go in sorted order (only the
//! first error of a broken record can differ, and Go's choice is random).

use std::collections::HashSet;

use anyhow::Result;
use veer_gocompat::json::{self, GoMap, GoSlice, RawJson};

use crate::model::PluginResource;

/// Go `pluginSecretValuePath`: a top-level field is its own name (the AAD
/// of records written before nested protection); a nested location is
/// `$` and the path as a JSON array.
pub fn plugin_secret_value_path(path: &[String]) -> String {
    if path.len() == 1 {
        return path[0].clone();
    }
    // Go marshals the nil slice of the root as `null`.
    let encoded = if path.is_empty() { b"null".to_vec() } else { json::marshal(&path.to_vec()).unwrap_or_default() };
    format!("${}", String::from_utf8_lossy(&encoded))
}

/// What a visit of [`walk_plugin_json`] returns: the value to put in place
/// and whether the walk stops descending there.
pub type PluginJSONVisit<'a> = dyn FnMut(&[String], &[u8]) -> Result<(Vec<u8>, bool)> + 'a;

/// Go `walkPluginJSON`: visits `raw` and, unless the visit handled it,
/// every member of its objects and arrays; changed children are written
/// back (objects re-marshaled with sorted keys, as Go does).
pub fn walk_plugin_json(raw: &[u8], path: &mut Vec<String>, visit: &mut PluginJSONVisit<'_>) -> Result<Vec<u8>> {
    let (next, handled) = visit(path, raw)?;
    if handled {
        return Ok(next);
    }
    let trimmed = go_trim_space_bytes(raw);
    let Some(first) = trimmed.first() else { return Ok(raw.to_vec()) };
    match first {
        b'{' => {
            let mut object: GoMap<String, RawJson> = GoMap::nil();
            json::unmarshal(raw, &mut object)?;
            let mut changed = false;
            let keys: Vec<String> = object.keys().cloned().collect();
            for key in keys {
                let value = object.get(&key).map(|value| value.as_bytes().to_vec()).unwrap_or_default();
                path.push(key.clone());
                let updated = walk_plugin_json(&value, path, visit);
                path.pop();
                let updated = updated?;
                if value != updated {
                    object.insert(key, RawJson::new(updated));
                    changed = true;
                }
            }
            if changed {
                return Ok(json::marshal(&object)?);
            }
        }
        b'[' => {
            let mut items: GoSlice<RawJson> = GoSlice::nil();
            json::unmarshal(raw, &mut items)?;
            let mut changed = false;
            for index in 0..items.len() {
                let value = items[index].as_bytes().to_vec();
                path.push(index.to_string());
                let updated = walk_plugin_json(&value, path, visit);
                path.pop();
                let updated = updated?;
                if value != updated {
                    items[index] = RawJson::new(updated);
                    changed = true;
                }
            }
            if changed {
                return Ok(json::marshal(&items)?);
            }
        }
        _ => {}
    }
    Ok(raw.to_vec())
}

/// Go `bytes.TrimSpace` for JSON text (ASCII and Unicode white space).
fn go_trim_space_bytes(raw: &[u8]) -> &[u8] {
    match std::str::from_utf8(raw) {
        Ok(text) => crate::config::go_trim_space(text).as_bytes(),
        Err(_) => raw.trim_ascii(),
    }
}

/// Go `pluginSecretFieldSet`: the declared secret field names, trimmed
/// and lower-cased.
pub fn plugin_secret_field_set(resource: &PluginResource) -> HashSet<String> {
    resource.secret_fields.iter().map(|field| veer_gocompat::strings::to_lower(crate::config::go_trim_space(field))).collect()
}

/// Go `transformPluginSecretFields`: `transform(path, value)` replaces
/// each value whose member name is a secret field (at any depth; the walk
/// does not descend into a secret value).
pub fn transform_plugin_secret_fields(raw: &[u8], resource: &PluginResource, transform: &mut dyn FnMut(&str, &[u8]) -> Result<Vec<u8>>) -> Result<Vec<u8>> {
    let fields = plugin_secret_field_set(resource);
    let mut visit = |path: &[String], value: &[u8]| -> Result<(Vec<u8>, bool)> {
        let Some(last) = path.last() else { return Ok((value.to_vec(), false)) };
        if !fields.contains(&veer_gocompat::strings::to_lower(last)) {
            return Ok((value.to_vec(), false));
        }
        Ok((transform(&plugin_secret_value_path(path), value)?, true))
    };
    walk_plugin_json(raw, &mut Vec::new(), &mut visit)
}

/// Go `mergePluginSecretJSON`: `next` with the stored secrets of
/// `existing` it omits or redacts. An omitted object keeps only its secret
/// descendants; arrays are matched by position while still present
/// (removing an array removes its elements). Empty `next` is Go's nil.
pub fn merge_plugin_secret_json(next: &[u8], existing: &[u8], fields: &HashSet<String>) -> Result<Vec<u8>> {
    let mut previous: GoMap<String, RawJson> = GoMap::nil();
    if json::unmarshal(existing, &mut previous).is_ok() && !previous.is_nil() {
        let mut current: GoMap<String, RawJson> = GoMap::new();
        if !next.is_empty() && (json::unmarshal(next, &mut current).is_err() || current.is_nil()) {
            return Ok(next.to_vec());
        }
        let mut changed = false;
        for (key, value) in previous.iter() {
            let mut next_key = key.clone();
            if !current.contains_key(key) {
                if let Some(candidate) = current.keys().find(|candidate| veer_gocompat::strings::equal_fold(candidate, key)) {
                    next_key = candidate.clone();
                }
            }
            let input = current.get(&next_key).map(|input| input.as_bytes().to_vec());
            let present = input.is_some();
            let input = input.unwrap_or_default();
            let merged = if fields.contains(&veer_gocompat::strings::to_lower(key)) {
                if present && !plugin_secret_field_value_is_redacted(&input) {
                    continue;
                }
                value.as_bytes().to_vec()
            } else {
                merge_plugin_secret_json(&input, value.as_bytes(), fields)?
            };
            if !merged.is_empty() && input != merged {
                current.insert(next_key, RawJson::new(merged));
                changed = true;
            }
        }
        if changed {
            return Ok(json::marshal(&current)?);
        }
        return Ok(next.to_vec());
    }
    let mut old_items: GoSlice<RawJson> = GoSlice::nil();
    let mut new_items: GoSlice<RawJson> = GoSlice::nil();
    if !next.is_empty() && json::unmarshal(existing, &mut old_items).is_ok() && json::unmarshal(next, &mut new_items).is_ok() {
        let mut changed = false;
        for index in 0..old_items.len().min(new_items.len()) {
            let merged = merge_plugin_secret_json(new_items[index].as_bytes(), old_items[index].as_bytes(), fields)?;
            if new_items[index].as_bytes() != merged.as_slice() {
                new_items[index] = RawJson::new(merged);
                changed = true;
            }
        }
        if changed {
            return Ok(json::marshal(&new_items)?);
        }
    }
    Ok(next.to_vec())
}

/// Go `pluginSecretFieldValueIsRedacted` (api_plugin_data.go).
pub fn plugin_secret_field_value_is_redacted(raw: &[u8]) -> bool {
    let mut value = String::new();
    json::unmarshal(raw, &mut value).is_ok() && value == "__redacted__"
}

/// Go `mergePluginSecretFieldsForUpdate` (api_plugin_data.go): the merged
/// update and whether it differs from `next_json`; nothing to merge
/// unless both are JSON objects.
pub fn merge_plugin_secret_fields_for_update(next_json: &[u8], existing_json: &[u8], resource: &PluginResource) -> Result<(Vec<u8>, bool)> {
    let mut next: GoMap<String, RawJson> = GoMap::nil();
    if json::unmarshal(next_json, &mut next).is_err() || next.is_nil() {
        return Ok((Vec::new(), false));
    }
    let mut existing: GoMap<String, RawJson> = GoMap::nil();
    if json::unmarshal(existing_json, &mut existing).is_err() || existing.is_nil() {
        return Ok((Vec::new(), false));
    }
    let out = merge_plugin_secret_json(next_json, existing_json, &plugin_secret_field_set(resource)).map_err(|err| anyhow::anyhow!("merge secret fields: {err:#}"))?;
    let changed = out != next_json;
    Ok((out, changed))
}

/// Go `redactPluginResourceData` (api_plugin_data.go): the record data an
/// API response shows, every secret field `"__redacted__"`.
pub fn redact_plugin_resource_data(data_json: &str, resource: &PluginResource) -> Vec<u8> {
    if crate::config::go_trim_space(data_json).is_empty() {
        return b"null".to_vec();
    }
    if resource.secret_fields.is_empty() {
        return data_json.as_bytes().to_vec();
    }
    let mut object: GoMap<String, RawJson> = GoMap::nil();
    if json::unmarshal(data_json.as_bytes(), &mut object).is_err() || object.is_nil() {
        return data_json.as_bytes().to_vec();
    }
    transform_plugin_secret_fields(data_json.as_bytes(), resource, &mut |_, _| Ok(b"\"__redacted__\"".to_vec())).unwrap_or_else(|_| data_json.as_bytes().to_vec())
}
