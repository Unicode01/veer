//! Port of internal/app/kernel_module_disabled.go: the optional kernel
//! module support of a build without it (Go `!linux || !veer_kfuncs`;
//! here: not Linux, or without the `veer_kfuncs` cargo feature). Use it
//! through [`crate::kernel_module_status`].

use anyhow::Result;

use crate::kernel_module_install::KernelHelperSource;
use crate::kernel_module_status::KernelModuleRelease;
use crate::model::PluginHostFeatureStatus;

/// Go `optionalKernelModuleCompiled`.
pub const OPTIONAL_KERNEL_MODULE_COMPILED: bool = false;

/// Go `kernelHelperEmbeddedSource`: none.
pub fn kernel_helper_embedded_source() -> Option<KernelHelperSource> {
    None
}

/// Go `startOptionalKernelModule`: nothing to start.
pub fn start_optional_kernel_module() -> (KernelModuleRelease, Result<()>) {
    (KernelModuleRelease::noop(), Ok(()))
}

/// Go `optionalKernelModuleFeatureStatus`.
pub fn optional_kernel_module_feature_status() -> PluginHostFeatureStatus {
    PluginHostFeatureStatus { available: false, reason: "host was built without Linux veer_kfuncs support".to_string() }
}

/// Go `optionalKernelModuleIngressFeatureStatus`.
pub fn optional_kernel_module_ingress_feature_status() -> PluginHostFeatureStatus {
    optional_kernel_module_feature_status()
}

/// Go `optionalKernelModuleWANFeatureStatus`.
pub fn optional_kernel_module_wan_feature_status() -> PluginHostFeatureStatus {
    optional_kernel_module_feature_status()
}

/// The bridge path kfunc (veer_bridge_path_v1, docs/KERNEL.md).
pub fn optional_kernel_module_bridge_feature_status() -> PluginHostFeatureStatus {
    optional_kernel_module_feature_status()
}
