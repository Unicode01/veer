//! Port of internal/app/plugin_control_net_other.go: the net admin of a
//! platform without one. Every operation fails with Go's text.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{anyhow, Result};

use crate::model::{
    PluginControlNetAddrRequest, PluginControlNetNeighRequest, PluginControlNetNeighState, PluginControlNetRouteRequest, PluginControlNetRouteState,
    PluginControlNetRuleRequest, PluginControlNetRuleState,
};
use crate::plugin_control_net::{
    PluginControlNetAdmin, PluginControlNetBridgeRequest, PluginControlNetDummyRequest, PluginControlNetDummyResult, PluginControlNetFDBInfo,
    PluginControlNetGSORequest, PluginControlNetLinkInfo, PluginControlNetMacvlanRequest, PluginControlNetMacvlanResult, PluginControlNetMasterRequest,
    PluginControlNetNeighborInfo, PluginControlNetOffloadRequest, PluginControlNetReadAdmin, PluginControlNetReadRequest, PluginControlNetVLANRequest,
    PluginControlNetVLANResult, PluginControlNetVRFRequest, PluginControlNetVRFResult, PluginControlNetVethRequest, PluginControlNetVethResult,
};

use crate::plugin_control_net_qdisc::{PluginControlNetQdiscAdmin, PluginControlNetQdiscInfo, PluginControlNetQdiscRequest};

const UNSUPPORTED: &str = "net.admin is supported only on linux";

/// Go `newPluginControlNetAdmin`.
pub fn new_plugin_control_net_admin() -> Arc<dyn PluginControlNetAdmin> {
    Arc::new(UnsupportedPluginControlNetAdmin)
}

/// Go `unsupportedPluginControlNetAdmin`.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnsupportedPluginControlNetAdmin;

impl PluginControlNetAdmin for UnsupportedPluginControlNetAdmin {
    fn link_get(&self, _name: &str) -> Result<PluginControlNetLinkInfo> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_lookup(&self, _name: &str) -> Result<(PluginControlNetLinkInfo, bool)> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_list(&self) -> Result<Vec<PluginControlNetLinkInfo>> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_ensure_bridge(&self, _req: &PluginControlNetBridgeRequest) -> Result<PluginControlNetLinkInfo> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_ensure_veth(&self, _req: &PluginControlNetVethRequest) -> Result<PluginControlNetVethResult> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_ensure_dummy(&self, _req: &PluginControlNetDummyRequest) -> Result<PluginControlNetDummyResult> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_ensure_helper_wan(&self, _req: &PluginControlNetDummyRequest) -> Result<PluginControlNetDummyResult> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_ensure_macvlan(&self, _req: &PluginControlNetMacvlanRequest) -> Result<PluginControlNetMacvlanResult> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_ensure_vlan(&self, _req: &PluginControlNetVLANRequest) -> Result<PluginControlNetVLANResult> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_ensure_vrf(&self, _req: &PluginControlNetVRFRequest) -> Result<PluginControlNetVRFResult> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_delete(&self, _name: &str) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_set_master(&self, _req: &PluginControlNetMasterRequest) -> Result<PluginControlNetLinkInfo> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_clear_master(&self, _name: &str) -> Result<PluginControlNetLinkInfo> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_set_up(&self, _name: &str, _up: bool) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_set_mtu(&self, _name: &str, _mtu: i64) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_set_arp(&self, _name: &str, _enabled: bool) -> Result<PluginControlNetLinkInfo> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_set_promiscuous(&self, _name: &str, _enabled: bool) -> Result<PluginControlNetLinkInfo> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_get_offloads(&self, _name: &str) -> Result<BTreeMap<String, bool>> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_set_offloads(&self, _req: &PluginControlNetOffloadRequest) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn link_set_gso(&self, _req: &PluginControlNetGSORequest) -> Result<PluginControlNetLinkInfo> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn addr_replace(&self, _req: &PluginControlNetAddrRequest) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn addr_delete(&self, _req: &PluginControlNetAddrRequest) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn route_snapshot(&self, _req: &PluginControlNetRouteRequest) -> Result<Vec<PluginControlNetRouteState>> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn route_restore(&self, _states: &[PluginControlNetRouteState]) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn route_replace(&self, _req: &PluginControlNetRouteRequest) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn route_delete(&self, _req: &PluginControlNetRouteRequest) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn rule_snapshot(&self, _req: &PluginControlNetRuleRequest) -> Result<Vec<PluginControlNetRuleState>> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn rule_restore(&self, _states: &[PluginControlNetRuleState]) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn rule_replace(&self, _req: &PluginControlNetRuleRequest) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn rule_delete(&self, _req: &PluginControlNetRuleRequest) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn neigh_snapshot(&self, _req: &PluginControlNetNeighRequest) -> Result<Vec<PluginControlNetNeighState>> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn neigh_restore(&self, _states: &[PluginControlNetNeighState]) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn neigh_replace(&self, _req: &PluginControlNetNeighRequest) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn neigh_delete(&self, _req: &PluginControlNetNeighRequest) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    /// Go: the unsupported admin has NeighList and BridgeFDBList.
    fn read_admin(&self) -> Option<&dyn PluginControlNetReadAdmin> {
        Some(self)
    }

    fn qdisc_admin(&self) -> Option<&dyn PluginControlNetQdiscAdmin> {
        Some(self)
    }
}

impl PluginControlNetQdiscAdmin for UnsupportedPluginControlNetAdmin {
    fn qdisc_list(&self, _interface: &str) -> Result<Vec<PluginControlNetQdiscInfo>> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn qdisc_replace(&self, _req: &PluginControlNetQdiscRequest) -> Result<()> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn qdisc_delete(&self, _interface: &str, _handle: u32) -> Result<bool> {
        Err(anyhow!(UNSUPPORTED))
    }
}

impl PluginControlNetReadAdmin for UnsupportedPluginControlNetAdmin {
    fn neigh_list(&self, _req: &PluginControlNetReadRequest) -> Result<Vec<PluginControlNetNeighborInfo>> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn bridge_fdb_list(&self, _req: &PluginControlNetReadRequest) -> Result<Vec<PluginControlNetFDBInfo>> {
        Err(anyhow!(UNSUPPORTED))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_operation_reports_linux_only() {
        let admin = new_plugin_control_net_admin();
        assert_eq!(format!("{:#}", admin.link_get("eth0").unwrap_err()), UNSUPPORTED);
        assert_eq!(format!("{:#}", admin.route_restore(&[]).unwrap_err()), UNSUPPORTED);
        assert_eq!(format!("{:#}", admin.read_admin().unwrap().bridge_fdb_list(&PluginControlNetReadRequest::default()).unwrap_err()), UNSUPPORTED);
        let qdisc = admin.qdisc_admin().unwrap();
        assert_eq!(format!("{:#}", qdisc.qdisc_list("").unwrap_err()), UNSUPPORTED);
        assert_eq!(format!("{:#}", qdisc.qdisc_replace(&PluginControlNetQdiscRequest::default()).unwrap_err()), UNSUPPORTED);
        assert_eq!(format!("{:#}", qdisc.qdisc_delete("eth0", 0x8001_0000).unwrap_err()), UNSUPPORTED);
        assert!(!admin.worker_can_replace());
        assert!(admin.namespace_runner().is_none() && admin.network_provider().is_none());
    }
}
