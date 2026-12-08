//! Port of internal/app/plugin_resource_schema.go: a resource's JSON schema
//! normalized at registration (version, compact schema, digest) and the
//! check of record data against it.

use anyhow::{anyhow, Result};

use crate::model::PluginResource;
use crate::plugin_schema::{normalize_plugin_schema, validate_plugin_schema};

/// Go `normalizePluginResourceSchema`.
pub fn normalize_plugin_resource_schema(resource: &mut PluginResource) -> Result<()> {
    normalize_plugin_schema(&mut resource.schema_version, &mut resource.schema, &mut resource.schema_digest)
}

/// Go `validatePluginResourceData`: `resource <id> data <schema error>`.
pub fn validate_plugin_resource_data(resource: &PluginResource, data: &[u8]) -> Result<()> {
    validate_plugin_schema(&resource.schema_digest, &resource.schema, data).map_err(|err| anyhow!("resource {} data {err:#}", resource.id))
}

#[cfg(test)]
mod tests {
    //! Port of plugin_resource_schema_test.go (TestPluginResourceSchemaIsEnforcedByHTTPAPI
    //! drives the HTTP API: api/plugin_tests.rs).

    use veer_gocompat::json::RawJson;

    use super::*;
    use crate::plugin_manifest::normalize_plugin_resource;

    /// Go TestPluginResourceSchemaNormalizesAndValidatesData.
    #[test]
    fn normalizes_and_validates_data() {
        let mut resource = PluginResource {
            id: "profiles".into(),
            schema: RawJson::new(
                r#"{
  "type": "object",
  "required": ["name", "port"],
  "properties": {
    "name": {"type": "string", "minLength": 1},
    "port": {"type": "integer", "minimum": 1, "maximum": 65535},
    "address": {"type": "string", "format": "ipv4"}
  },
  "additionalProperties": false
}"#,
            ),
            ..Default::default()
        };
        normalize_plugin_resource(&mut resource).unwrap_or_else(|err| panic!("normalizePluginResource() error = {err:#}"));
        assert!(
            resource.schema_version == 1 && resource.schema_digest.len() == 64 && !resource.schema.is_empty(),
            "normalized schema resource = {resource:?}"
        );
        validate_plugin_resource_data(&resource, br#"{"name":"edge","port":443,"address":"192.0.2.1"}"#).unwrap();
        for invalid in [
            r#"{"name":"edge"}"#,
            r#"{"name":"edge","port":70000}"#,
            r#"{"name":"edge","port":443,"address":"not-an-ip"}"#,
            r#"{"name":"edge","port":443,"extra":true}"#,
        ] {
            let err = validate_plugin_resource_data(&resource, invalid.as_bytes()).expect_err(invalid);
            assert!(format!("{err:#}").contains("does not match schema"), "validatePluginResourceData({invalid}) error = {err:#}");
        }
    }

    /// Go TestPluginResourceSchemaRejectsUnsafeOrInvalidSchemas.
    #[test]
    fn rejects_unsafe_or_invalid_schemas() {
        for (name, schema, want) in [("scalar", "true", "JSON object"), ("invalid", "{", "valid JSON"), ("external ref", r#"{"$ref":"file:///etc/passwd"}"#, "external schema reference")] {
            let mut resource = PluginResource { id: "settings".into(), schema: RawJson::new(schema), ..Default::default() };
            let err = normalize_plugin_resource(&mut resource).expect_err(name);
            assert!(format!("{err:#}").contains(want), "{name}: normalizePluginResource() error = {err:#}, want {want:?}");
        }
    }
}
