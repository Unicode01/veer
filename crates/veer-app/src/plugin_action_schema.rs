//! Port of internal/app/plugin_action_schema.go: the request and response
//! schemas of plugin actions, the validation of payloads and results, and
//! the rule that a changed schema needs a new schema_version.

use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use veer_gocompat::json::{self, Marshal};

use crate::model::{LoadedPlugin, PluginAction};
use crate::plugin_manifest::pending::plugin_action_max_payload_bytes;
use crate::plugin_schema::{normalize_plugin_schema, validate_plugin_schema};

/// Go `normalizePluginActionSchemas`.
pub fn normalize_plugin_action_schemas(action: &mut PluginAction) -> Result<()> {
    normalize_plugin_schema(&mut action.request_schema_version, &mut action.request_schema, &mut action.request_schema_digest)
        .map_err(|err| anyhow!("request_schema: {err:#}"))?;
    normalize_plugin_schema(&mut action.response_schema_version, &mut action.response_schema, &mut action.response_schema_digest)
        .map_err(|err| anyhow!("response_schema: {err:#}"))?;
    if !action.response_schema.is_empty() && action.runtime_update != "runtime_query" {
        return Err(anyhow!("response_schema is supported only for runtime_query actions"));
    }
    Ok(())
}

/// Go `validatePluginActionRequest`.
pub fn validate_plugin_action_request(action: &PluginAction, payload: &[u8]) -> Result<()> {
    let payload: &[u8] = if payload.is_empty() { b"{}" } else { payload };
    let max = plugin_action_max_payload_bytes(action);
    if payload.len() as i64 > max {
        return Err(anyhow!("action {} request exceeds {max} bytes", action.id));
    }
    validate_plugin_schema(&action.request_schema_digest, &action.request_schema, payload)
        .map_err(|err| anyhow!("action {} request {err:#}", action.id))
}

/// Go `validatePluginActionResponse`: `result` encoded with Go's
/// `json.Marshal`.
pub fn validate_plugin_action_response(action: &PluginAction, result: &dyn Marshal) -> Result<()> {
    if action.response_schema.is_empty() {
        return Ok(());
    }
    let raw = json::marshal(result).map_err(|err| anyhow!("action {} response is not JSON serializable: {err}", action.id))?;
    validate_plugin_schema(&action.response_schema_digest, &action.response_schema, &raw)
        .map_err(|err| anyhow!("action {} response {err:#}", action.id))
}

/// Go `validatePluginSchemaVersionChange`.
pub fn validate_plugin_schema_version_change(
    kind: &str,
    id: &str,
    side: &str,
    previous_version: i64,
    previous_digest: &str,
    candidate_version: i64,
    candidate_digest: &str,
) -> Result<()> {
    if previous_version == candidate_version && previous_digest != candidate_digest {
        return Err(anyhow!("{kind} {id} {side} schema changed without increasing schema_version {candidate_version}"));
    }
    Ok(())
}

/// Go `validatePluginActionContractUpgrade`.
pub fn validate_plugin_action_contract_upgrade(previous: &LoadedPlugin, candidate: &LoadedPlugin) -> Result<()> {
    let previous_actions: BTreeMap<&str, &PluginAction> = previous.actions.iter().map(|action| (action.id.as_str(), action)).collect();
    for action in candidate.actions.iter() {
        let Some(old) = previous_actions.get(action.id.as_str()) else {
            continue;
        };
        validate_plugin_schema_version_change(
            "action",
            &action.id,
            "request",
            old.request_schema_version,
            &old.request_schema_digest,
            action.request_schema_version,
            &action.request_schema_digest,
        )?;
        validate_plugin_schema_version_change(
            "action",
            &action.id,
            "response",
            old.response_schema_version,
            &old.response_schema_digest,
            action.response_schema_version,
            &action.response_schema_digest,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use veer_gocompat::json::RawJson;

    use super::*;
    use crate::plugin_manifest::normalize_plugin_action;

    fn normalized_action(version: i64, schema: &str) -> PluginAction {
        let mut action = PluginAction {
            id: "lookup".into(),
            runtime_update: "runtime_query".into(),
            request_schema_version: version,
            request_schema: RawJson::new(schema.as_bytes().to_vec()),
            ..Default::default()
        };
        normalize_plugin_action(&mut action).unwrap();
        action
    }

    /// Go TestPluginActionAndEventSchemaVersionsAreImmutable (the action
    /// half; the event half is in plugin_control_events' tests).
    #[test]
    fn plugin_action_schema_versions_are_immutable() {
        let mut non_query =
            PluginAction { id: "apply".into(), runtime_update: "runtime_apply".into(), response_schema: RawJson::new(br#"{"type":"object"}"#.to_vec()), ..Default::default() };
        let err = normalize_plugin_action(&mut non_query).unwrap_err();
        assert!(format!("{err:#}").contains("only for runtime_query"), "{err:#}");

        let previous = LoadedPlugin {
            actions: vec![normalized_action(1, r#"{"type":"object","properties":{"value":{"type":"integer"}}}"#)].into(),
            ..Default::default()
        };
        let mut candidate = LoadedPlugin {
            actions: vec![normalized_action(1, r#"{"type":"object","properties":{"value":{"type":"string"}}}"#)].into(),
            ..Default::default()
        };
        let err = validate_plugin_action_contract_upgrade(&previous, &candidate).unwrap_err();
        assert!(format!("{err:#}").contains("without increasing schema_version 1"), "{err:#}");
        candidate.actions[0] = normalized_action(2, r#"{"type":"object","properties":{"value":{"type":"string"}}}"#);
        validate_plugin_action_contract_upgrade(&previous, &candidate).unwrap();
    }

    /// The request and response validation of Go
    /// TestPluginActionSchemasValidateHTTPRequestsAndQueryResponses (its
    /// HTTP and control-runtime parts are 3d-3's and 3c-2's).
    #[test]
    fn plugin_action_schemas_validate_requests_and_responses() {
        let mut action = PluginAction {
            id: "lookup".into(),
            runtime_update: "runtime_query".into(),
            request_schema_version: 2,
            request_schema: RawJson::new(
                br#"{"type":"object","required":["value"],"properties":{"value":{"type":"integer"}},"additionalProperties":false}"#.to_vec(),
            ),
            response_schema_version: 3,
            response_schema: RawJson::new(
                br#"{"type":"object","required":["value","calls"],"properties":{"value":{"type":"integer"},"calls":{"type":"integer"}},"additionalProperties":false}"#
                    .to_vec(),
            ),
            ..Default::default()
        };
        normalize_plugin_action(&mut action).unwrap();
        assert_eq!((action.request_schema_version, action.response_schema_version), (2, 3));
        assert_eq!((action.request_schema_digest.len(), action.response_schema_digest.len()), (64, 64));
        let err = validate_plugin_action_request(&action, br#"{"value":"bad"}"#).unwrap_err();
        assert!(format!("{err:#}").contains("does not match schema"), "{err:#}");
        validate_plugin_action_request(&action, br#"{"value":7}"#).unwrap();
        let mut result = json::GoValue::Object(Default::default());
        result.as_object_mut().unwrap().insert("value".into(), json::GoValue::String("not-an-integer".into()));
        let err = validate_plugin_action_response(&action, &result).unwrap_err();
        assert!(format!("{err:#}").contains("response value does not match schema"), "{err:#}");
        let big = vec![b' '; 70 << 10];
        assert_eq!(format!("{:#}", validate_plugin_action_request(&action, &big).unwrap_err()), "action lookup request exceeds 65536 bytes");
    }
}
