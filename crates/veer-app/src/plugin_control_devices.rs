//! The plugin host's `devices.list` (docs/DEVICES.md 6.8): the device
//! inventory of `GET /api/devices`, behind the `devices.read` permission.

use std::sync::Arc;

use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};

use crate::plugin_control_runtime::{HostResult, PluginControlHost};

/// The permission `devices.list` needs: the inventory names every LAN
/// device with its addresses and host name, so no other permission
/// carries it.
pub const PLUGIN_PERMISSION_DEVICES_READ: &str = "devices.read";

/// The device inventory as plugins see it.
pub trait DeviceInventoryController: Send + Sync {
    /// The object `GET /api/devices` answers.
    fn list_devices(&self) -> anyhow::Result<serde_json::Value>;
}

/// The controller of a running daemon.
pub struct ProcessManagerDevices(pub std::sync::Weak<crate::procmgr::ProcessManager>);

impl DeviceInventoryController for ProcessManagerDevices {
    fn list_devices(&self) -> anyhow::Result<serde_json::Value> {
        let pm = self.0.upgrade().ok_or_else(|| anyhow::anyhow!("process manager is unavailable"))?;
        pm.list_devices(false).map(|list| list.to_json()).map_err(|err| anyhow::anyhow!("{}", err.message()))
    }
}

impl PluginControlHost {
    fn devices_controller(&self, api: &str) -> HostResult<Arc<dyn DeviceInventoryController>> {
        match self.state.lock().controllers.devices.clone() {
            Some(controller) => Ok(controller),
            None => Err(hv::Exception::new(format!("{api}: device inventory is unavailable"))),
        }
    }

    /// `devices.list()`: `{enabled, capacity, devices}`.
    pub fn devices_list(&self, _call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "devices.list";
        self.require_permission(PLUGIN_PERMISSION_DEVICES_READ)?;
        let controller = self.devices_controller(API)?;
        match controller.list_devices() {
            Ok(list) => Ok(hv::to_value(crate::dataplane_policy::go_value_from_serde(&list))),
            Err(err) => Err(hv::Exception::new(format!("{API}: {err:#}"))),
        }
    }
}

#[cfg(test)]
mod tests;
