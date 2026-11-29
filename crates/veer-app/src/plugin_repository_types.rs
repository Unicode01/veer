//! Port of internal/app/plugin_repository_types.go: the repository format
//! versions, channels and limits. The JSON types (`PluginRepository*`,
//! `pluginRepositoryTargetMetadata`, the version ledger, the provenance)
//! are generated in model.rs.

pub use crate::model::{
    PluginPackageProvenance, PluginPackageProvenanceStatus, PluginRepository, PluginRepositoryCatalog, PluginRepositoryInstallPlan,
    PluginRepositoryInstallPlanRequest, PluginRepositoryInstallPlanReuse, PluginRepositoryRequest, PluginRepositoryStageRequest, PluginRepositoryTarget,
    PluginRepositoryTargetMetadata, PluginRepositoryVersionLedger, PluginRepositoryVersionRecord,
};

pub const PLUGIN_REPOSITORY_FORMAT_VERSION: i64 = 1;
pub const PLUGIN_REPOSITORY_TARGET_FORMAT_VERSION: i64 = 1;
pub const PLUGIN_REPOSITORY_CHANNEL_STABLE: &str = "stable";
pub const PLUGIN_REPOSITORY_CHANNEL_PREVIEW: &str = "preview";
pub const PLUGIN_REPOSITORY_MAX_ROOT_BYTES: i64 = 512 << 10;
pub const PLUGIN_REPOSITORY_MAX_TARGETS: usize = 4096;
pub const PLUGIN_REPOSITORY_MAX_CATALOG_BYTES: i64 = 4 << 20;
pub const PLUGIN_REPOSITORY_HTTP_TIMEOUT_SECONDS: u64 = 30;
pub const PLUGIN_REPOSITORY_TARGET_KIND: &str = "veer-plugin";
