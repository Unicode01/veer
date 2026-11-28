//! Port of internal/app/plugin_package_publisher.go: which approvals a
//! stage's source needs (unsigned, unknown or untrusted publisher), and a
//! first-seen publisher remembered as a trust key scoped to exactly what
//! it was approved for (rolled back when the install fails).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, Result};
use veer_gocompat::json::{GoSlice, GoValue};

use crate::config::go_trim_space;
use crate::plugin_control_exec::pending::record_plugin_audit;
use crate::plugin_package_trust::{audit_details, plugin_package_error_is_not_exist, PluginPackageManager};
use crate::plugin_package_trust_rotation::equal_plugin_trust_keys;
use crate::plugin_package_types::{
    PluginPackageApplyRequest, PluginPackageStage, PluginTrustKey, PluginTrustKeyRequest, PluginTrustScope, PLUGIN_PACKAGE_PUBLISHER_UNKNOWN,
};

/// Go `pluginPackagePublisherApproval`.
#[derive(Debug, Clone, Default)]
pub struct PluginPackagePublisherApproval {
    pub stage: PluginPackageStage,
    pub request: PluginPackageApplyRequest,
}

/// Go `pluginPackagePublisherTrustDraft`.
#[derive(Debug, Clone, Default)]
struct PluginPackagePublisherTrustDraft {
    name: String,
    public_key: String,
    plugin_ids: BTreeSet<String>,
    permissions: BTreeSet<String>,
    tiers: BTreeSet<String>,
    stabilities: BTreeSet<String>,
}

impl PluginPackageManager<'_> {
    /// Go `validatePluginPackageSourceApproval`: history and repository
    /// stages need nothing; unsigned ones need `approve_unsigned` (and the
    /// policy to allow them); untrusted signers need `approve_publisher`;
    /// only an unknown publisher can be remembered.
    pub fn validate_plugin_package_source_approval(&self, stage: &PluginPackageStage, request: &PluginPackageApplyRequest) -> Result<()> {
        if stage.trust_source == "history" || stage.trust_source == "tuf" {
            if request.remember_publisher {
                return Err(anyhow!("verified history and repository packages do not have a local publisher to remember"));
            }
            return Ok(());
        }
        if !stage.signed {
            if self.cfg().plugins_require_signed_packages() {
                return Err(anyhow!("plugin package is unsigned and plugins_require_signed_packages is enabled"));
            }
            if !request.approve_unsigned {
                return Err(anyhow!("plugin package is unsigned; explicit approve_unsigned confirmation is required"));
            }
            if request.remember_publisher {
                return Err(anyhow!("an unsigned plugin package has no publisher to remember"));
            }
            return Ok(());
        }
        if !stage.trusted && !request.approve_publisher {
            return Err(anyhow!("plugin package publisher is {}; explicit approve_publisher confirmation is required", stage.publisher_status));
        }
        if request.remember_publisher && !stage.trusted && stage.publisher_status != PLUGIN_PACKAGE_PUBLISHER_UNKNOWN {
            return Err(anyhow!("plugin publisher in state {} cannot be remembered from the install flow", stage.publisher_status));
        }
        Ok(())
    }

    /// Go `rememberPluginPackagePublishers`: one trust key per unknown
    /// signer to remember, scoped to the plugins, permissions, tiers and
    /// stabilities of its approved stages; the keys created.
    pub fn remember_plugin_package_publishers(&self, items: &[PluginPackagePublisherApproval]) -> Result<Vec<PluginTrustKey>> {
        let mut drafts: BTreeMap<String, PluginPackagePublisherTrustDraft> = BTreeMap::new();
        for item in items {
            let stage = &item.stage;
            if !item.request.remember_publisher || stage.trusted {
                continue;
            }
            if !stage.signed || stage.publisher_status != PLUGIN_PACKAGE_PUBLISHER_UNKNOWN || stage.signer_id.len() != 32 || stage.signer_public_key.is_empty() {
                return Err(anyhow!("plugin {} does not have an unknown verified publisher that can be remembered", stage.plugin_id));
            }
            let draft = drafts.entry(stage.signer_id.clone()).or_insert_with(|| PluginPackagePublisherTrustDraft {
                name: format!("{} / {}", stage.plugin_id, &stage.signer_id[..8]),
                public_key: stage.signer_public_key.clone(),
                ..Default::default()
            });
            if draft.public_key != stage.signer_public_key {
                return Err(anyhow!("publisher {} uses inconsistent public keys in the batch", stage.signer_id));
            }
            draft.plugin_ids.insert(stage.plugin_id.clone());
            draft.permissions.extend(stage.permissions.iter().cloned());
            draft.tiers.insert(stage.execution_tier.clone());
            draft.stabilities.insert(stage.stability.clone());
        }
        let mut created = Vec::with_capacity(drafts.len());
        for draft in drafts.values() {
            let request = PluginTrustKeyRequest {
                name: draft.name.clone(),
                public_key: draft.public_key.clone(),
                scope: Some(Box::new(PluginTrustScope {
                    plugin_ids: sorted_plugin_package_publisher_values(&draft.plugin_ids),
                    permissions: sorted_plugin_package_publisher_values(&draft.permissions),
                    permissions_restricted: true,
                    execution_tiers: sorted_plugin_package_publisher_values(&draft.tiers),
                    stabilities: sorted_plugin_package_publisher_values(&draft.stabilities),
                })),
                ..Default::default()
            };
            match self.add_trust_key(&request) {
                Ok(key) => created.push(key),
                Err(err) => {
                    self.rollback_remembered_plugin_publishers(&created, &format!("trust creation failed: {err:#}"));
                    return Err(err);
                }
            }
        }
        Ok(created)
    }

    /// Go `rollbackRememberedPluginPublishers`: the keys an apply created
    /// removed again, newest first, unless they changed meanwhile.
    pub fn rollback_remembered_plugin_publishers(&self, keys: &[PluginTrustKey], reason: &str) {
        let audit_error = |id: &str, error: String| {
            record_plugin_audit(
                self.db(),
                "",
                "trust.install_rollback",
                "system",
                "error",
                audit_details([("key_id", GoValue::String(id.to_string())), ("reason", GoValue::String(reason.to_string())), ("error", GoValue::String(error))]),
            );
        };
        for created in keys.iter().rev() {
            let id = go_trim_space(&veer_gocompat::strings::to_lower(&created.id)).to_string();
            if id.len() != 32 {
                continue;
            }
            let current = match self.load_plugin_trust_key(&id) {
                Ok(current) => current,
                Err(err) => {
                    if !plugin_package_error_is_not_exist(&err) {
                        audit_error(&id, format!("{err:#}"));
                    }
                    continue;
                }
            };
            if !equal_plugin_trust_keys(&current, created) {
                audit_error(&id, "trust key changed during plugin apply".to_string());
                continue;
            }
            let path = self.state_path(&["trust", &format!("{id}.json")]);
            if let Err(err) = std::fs::remove_file(&path) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    audit_error(&id, format!("{}", veer_gocompat::os::PathError::new("remove", &path, err)));
                    continue;
                }
            }
            record_plugin_audit(
                self.db(),
                "",
                "trust.install_rollback",
                "system",
                "success",
                audit_details([("key_id", GoValue::String(id)), ("reason", GoValue::String(reason.to_string()))]),
            );
        }
    }
}

/// Go `sortedPluginPackagePublisherValues`: trimmed, lower-cased, non-empty
/// and sorted (an empty, non-nil list when none).
fn sorted_plugin_package_publisher_values(values: &BTreeSet<String>) -> GoSlice<String> {
    let mut out: Vec<String> = values
        .iter()
        .map(|value| go_trim_space(&veer_gocompat::strings::to_lower(value)).to_string())
        .filter(|value| !value.is_empty())
        .collect();
    out.sort();
    GoSlice::from(out)
}
