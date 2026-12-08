//! Port of internal/app/plugin_package_types.go: the package limits, the
//! names of the files under `<plugins_dir>.veer-state/`, the probation
//! numbers, the execution tiers and publisher states the stages report.
//! The JSON types (stage, transactions, batches, history, probation, trust
//! keys) are generated in model.rs and re-exported here.

use veer_gocompat::time::GoDuration;

pub use crate::model::{
    PluginPackageApplyRequest, PluginPackageBatchApplyRequest, PluginPackageBatchOperationResult, PluginPackageBatchTransaction,
    PluginPackageBatchTransactionItem, PluginPackageHistoryEntry, PluginPackageOperationResult, PluginPackageProbation,
    PluginPackageProbationGroup, PluginPackageProbationGroupMember, PluginPackageRollbackRequest, PluginPackageStage, PluginPackageTransaction,
    PluginPackageUninstallRequest, PluginTrustKey, PluginTrustKeyRequest, PluginTrustScope,
};

pub const PLUGIN_PACKAGE_FORMAT_VERSION: i64 = 1;
pub const PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES: i64 = 32 << 20;
pub const PLUGIN_PACKAGE_MAX_EXTRACTED_BYTES: i64 = 128 << 20;
pub const PLUGIN_PACKAGE_MAX_ENTRY_BYTES: i64 = 16 << 20;
pub const PLUGIN_PACKAGE_MAX_ENTRIES: usize = 2048;
pub const PLUGIN_PACKAGE_STAGE_LIFETIME: GoDuration = GoDuration::from_secs(24 * 60 * 60);
pub const PLUGIN_PACKAGE_HISTORY_LIMIT: usize = 10;
/// What a signature covers: this domain, then the archive's sha256.
pub const PLUGIN_PACKAGE_SIGNATURE_DOMAIN: &[u8] = b"veer-plugin-package-v2\x00";
pub const PLUGIN_PACKAGE_STATE_SUFFIX: &str = ".veer-state";
pub const PLUGIN_PACKAGE_STAGE_METADATA_FILE: &str = "stage.json";
pub const PLUGIN_PACKAGE_HISTORY_METADATA_FILE: &str = "history.json";
pub const PLUGIN_PACKAGE_TRANSACTION_FILE: &str = "transaction.json";
pub const PLUGIN_PACKAGE_BATCH_METADATA_FILE: &str = "batch.json";
pub const PLUGIN_PACKAGE_PROBATION_FILE_SUFFIX: &str = ".json";
pub const PLUGIN_PACKAGE_PROBATION_GROUP_FILE_SUFFIX: &str = ".json";
pub const PLUGIN_PACKAGE_PROBATION_DURATION: GoDuration = GoDuration::from_secs(10 * 60);
pub const PLUGIN_PACKAGE_PROBATION_RESTARTS: u64 = 3;
pub const PLUGIN_PACKAGE_PROBATION_BOOTS: i64 = 3;
pub const PLUGIN_PACKAGE_BATCH_MAX_STAGES: usize = 16;
pub const PLUGIN_PACKAGE_EXECUTION_TIER_CONTROL: &str = "control";
pub const PLUGIN_PACKAGE_EXECUTION_TIER_DATAPLANE: &str = "dataplane";
pub const PLUGIN_PACKAGE_PUBLISHER_NONE: &str = "none";
pub const PLUGIN_PACKAGE_PUBLISHER_UNKNOWN: &str = "unknown";
pub const PLUGIN_PACKAGE_PUBLISHER_TRUSTED: &str = "trusted";
pub const PLUGIN_PACKAGE_PUBLISHER_REVOKED: &str = "revoked";
pub const PLUGIN_PACKAGE_PUBLISHER_SCOPE_MISMATCH: &str = "scope_mismatch";

/// Go `pluginPackageSignature`: the signer a package carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginPackageSignature {
    pub signer_id: String,
    pub public_key: String,
    pub signature: String,
}
