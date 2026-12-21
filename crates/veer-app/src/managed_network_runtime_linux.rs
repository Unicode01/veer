//! Port of internal/app/managed_network_runtime_linux.go: the Linux
//! managed network runtime and the hot-restart checks of the managed
//! network and user-space worker state. The non-Linux versions are in
//! kernel_runtime.rs (`other`, Go kernel_runtime_other.go).

use std::sync::Arc;

use crate::config::go_trim_space;
use crate::kernel_runtime_hotrestart_linux::kernel_hot_restart_marker_path;
use crate::managed_network_runtime::{new_managed_ipv4_network_runtime, ManagedNetworkRuntime};

/// Go `newManagedNetworkRuntime`; none without the `managed-net` feature.
pub fn new_managed_network_runtime() -> Option<Arc<dyn ManagedNetworkRuntime>> {
    if !crate::edition::MANAGED_NET {
        return None;
    }
    Some(Arc::new(new_managed_ipv4_network_runtime(Some(veer_managednet::new_linux_net_ops()))))
}

/// Go `managedNetworkPreserveStateOnClose`: the hot-restart marker exists.
pub fn managed_network_preserve_state_on_close() -> bool {
    let marker_path = kernel_hot_restart_marker_path();
    if go_trim_space(&marker_path).is_empty() {
        return false;
    }
    std::fs::metadata(&marker_path).is_ok()
}

/// Go `userspaceWorkerPreserveOnClose`.
pub fn userspace_worker_preserve_on_close() -> bool {
    veer_sys::hotrestart::should_preserve_on_close(&kernel_hot_restart_marker_path())
}
