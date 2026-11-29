//! Port of internal/app/host_network.go: the interface inventories of
//! internal/netinfo (veer_sys::netinfo), with the test hook the API tests
//! use.
//!
//! The loaders block (netlink dumps); call them through `spawn_blocking`
//! from async code. Go copies the slices netinfo returns so callers cannot
//! alias them; the Rust loaders return owned vectors already. Go's
//! `map[string]T` indexes are `BTreeMap`s.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Result;

use crate::gosync::RwLock;
pub use crate::model::HostNetworkInterface;
/// Go model.go aliases `InterfaceInfo = netinfo.InterfaceInfo` and
/// `HostInterfaceAddress = netinfo.HostInterfaceAddress`: a Go type alias
/// is the same type, as this re-export is (callers name them through this
/// module; typegen emits no aliases).
pub use veer_model::netinfo::{HostInterfaceAddress, InterfaceInfo};

/// A replacement for [`load_host_network_interfaces`] (Go
/// `loadHostNetworkInterfacesForTests`).
pub type HostNetworkInterfacesLoader = Arc<dyn Fn() -> Result<Vec<HostNetworkInterface>> + Send + Sync>;

static LOAD_HOST_NETWORK_INTERFACES_FOR_TESTS: RwLock<Option<HostNetworkInterfacesLoader>> = RwLock::new(None);

/// Sets or clears (`None`) the test hook of [`load_current_host_network_interfaces`].
/// Process-wide, like the Go variable.
pub fn set_load_host_network_interfaces_for_tests(loader: Option<HostNetworkInterfacesLoader>) {
    *LOAD_HOST_NETWORK_INTERFACES_FOR_TESTS.write() = loader;
}

pub fn load_current_host_network_interfaces() -> Result<Vec<HostNetworkInterface>> {
    let hook = LOAD_HOST_NETWORK_INTERFACES_FOR_TESTS.read().clone();
    match hook {
        Some(load) => load(),
        None => load_host_network_interfaces(),
    }
}

pub fn load_host_network_interfaces() -> Result<Vec<HostNetworkInterface>> {
    veer_sys::netinfo::load_host_network_interfaces()
}

pub fn build_host_network_interface_map(items: &[HostNetworkInterface]) -> BTreeMap<String, HostNetworkInterface> {
    items.iter().map(|item| (item.name.clone(), item.clone())).collect()
}

pub fn load_interface_infos() -> Result<Vec<InterfaceInfo>> {
    veer_sys::netinfo::load_interface_infos()
}

pub fn build_interface_info_map(items: &[InterfaceInfo]) -> BTreeMap<String, InterfaceInfo> {
    items.iter().map(|item| (item.name.clone(), item.clone())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_index_by_name_and_last_duplicate_wins() {
        let infos = vec![
            InterfaceInfo { name: "eth0".into(), kind: "device".into(), ..Default::default() },
            InterfaceInfo { name: "eth0".into(), kind: "veth".into(), ..Default::default() },
            InterfaceInfo { name: "vmbr0".into(), ..Default::default() },
        ];
        let by_name = build_interface_info_map(&infos);
        assert_eq!(by_name.len(), 2);
        assert_eq!(by_name["eth0"].kind, "veth");
        assert!(build_interface_info_map(&[]).is_empty());
        let hosts = vec![HostNetworkInterface { name: "eth0".into(), ..Default::default() }];
        assert!(build_host_network_interface_map(&hosts).contains_key("eth0"));
    }

    #[test]
    fn current_loader_uses_the_test_hook() {
        set_load_host_network_interfaces_for_tests(Some(Arc::new(|| {
            Ok(vec![HostNetworkInterface { name: "hooked0".into(), ..Default::default() }])
        })));
        let got = load_current_host_network_interfaces().unwrap();
        set_load_host_network_interfaces_for_tests(None);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].name, "hooked0");
    }
}
