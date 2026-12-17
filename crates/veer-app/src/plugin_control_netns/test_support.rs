//! Go's `pluginControlNetworkProviderTest` (plugin_control_netns_test.go):
//! the recording net admin of plugin_control_net/test_support.rs with a
//! fake namespace and TUN/TAP provider and a namespace runner that records
//! entering and leaving. It also carries the failure hooks of Go's
//! recovery test admins (`failingPluginNetRecoveryAdmin`,
//! `pluginNetSelectiveRecoveryAdmin`, `auditRollbackFailAdmin`), which the
//! journal tests use with the provider off.

use std::collections::BTreeMap;
use std::sync::Mutex;

use anyhow::{anyhow, Result};

use super::*;
use crate::model::{
    PluginControlNetAddrRequest, PluginControlNetNeighRequest, PluginControlNetNeighState, PluginControlNetRouteRequest, PluginControlNetRouteState,
    PluginControlNetRuleRequest, PluginControlNetRuleState,
};
use crate::plugin_control_net::test_support::PluginControlNetAdminTest;
use crate::plugin_control_net::*;
use crate::plugin_control_net_scope::PluginControlNetNamespaceRunner;

/// The fake. With `provider` off it is only the admin with its hooks.
pub struct PluginControlNetworkProviderTest {
    pub inner: PluginControlNetAdminTest,
    pub provider: bool,
    pub namespaces: Mutex<BTreeMap<String, PluginControlNetNamespaceInfo>>,
    pub devices: Mutex<BTreeMap<String, PluginControlNetTunTapInfo>>,
    pub owners: Mutex<BTreeMap<String, String>>,
    pub read_packet: Vec<u8>,
    /// The provider's and runner's calls (the admin's are `inner.calls`).
    pub calls: Mutex<Vec<String>>,
    pub active_ns: Mutex<String>,
    /// `failingPluginNetRecoveryAdmin.routeRestoreErr`.
    pub route_restore_err: Option<String>,
    /// `pluginNetSelectiveRecoveryAdmin.failed`: route deletes of this dst
    /// fail.
    pub failed_route_dst: Mutex<String>,
    /// `auditRollbackFailAdmin`: replaces and deletes fail.
    pub fail_mutations: bool,
}

impl PluginControlNetworkProviderTest {
    /// Go `newPluginControlNetworkProviderTest`.
    pub fn new() -> PluginControlNetworkProviderTest {
        PluginControlNetworkProviderTest::with_admin(PluginControlNetAdminTest::default(), true)
    }

    pub fn with_admin(inner: PluginControlNetAdminTest, provider: bool) -> PluginControlNetworkProviderTest {
        PluginControlNetworkProviderTest {
            inner,
            provider,
            namespaces: Mutex::new(BTreeMap::new()),
            devices: Mutex::new(BTreeMap::new()),
            owners: Mutex::new(BTreeMap::new()),
            read_packet: vec![0x45, 0, 0, 20],
            calls: Mutex::new(Vec::new()),
            active_ns: Mutex::new(String::new()),
            route_restore_err: None,
            failed_route_dst: Mutex::new(String::new()),
            fail_mutations: false,
        }
    }

    pub fn add_namespace(&self, name: &str, device: u64, inode: u64) {
        self.namespaces.lock().unwrap().insert(name.to_string(), PluginControlNetNamespaceInfo { name: name.to_string(), identity: PluginControlNetNamespaceIdentity { device, inode } });
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    pub fn admin_calls(&self) -> Vec<String> {
        self.inner.calls()
    }

    fn record(&self, call: String) {
        self.calls.lock().unwrap().push(call);
    }
}

impl PluginControlNetNamespaceRunner for PluginControlNetworkProviderTest {
    /// Go `RunInNamespace`: records entering and leaving, runs on the
    /// calling thread.
    fn run_in_namespace(&self, name: &str, f: &mut (dyn FnMut() -> Result<()> + Send)) -> Result<()> {
        let previous = std::mem::replace(&mut *self.active_ns.lock().unwrap(), name.to_string());
        self.record(format!("namespace.enter:{name}"));
        let result = f();
        self.record(format!("namespace.exit:{name}"));
        *self.active_ns.lock().unwrap() = previous;
        result
    }
}

impl PluginControlNetworkProvider for PluginControlNetworkProviderTest {
    fn namespace_lookup(&self, name: &str) -> Result<(PluginControlNetNamespaceInfo, bool)> {
        Ok(match self.namespaces.lock().unwrap().get(name) {
            Some(item) => (item.clone(), true),
            None => (PluginControlNetNamespaceInfo::default(), false),
        })
    }

    fn namespace_list(&self) -> Result<Vec<PluginControlNetNamespaceInfo>> {
        Ok(self.namespaces.lock().unwrap().values().cloned().collect())
    }

    fn namespace_ensure(&self, req: &PluginControlNetNamespaceRequest) -> Result<PluginControlNetNamespaceResult> {
        let mut namespaces = self.namespaces.lock().unwrap();
        if let Some(item) = namespaces.get(&req.name) {
            return Ok(PluginControlNetNamespaceResult { info: item.clone(), created: false });
        }
        let item = PluginControlNetNamespaceInfo {
            name: req.name.clone(),
            identity: PluginControlNetNamespaceIdentity { device: 7, inode: 100 + namespaces.len() as u64 },
        };
        namespaces.insert(req.name.clone(), item.clone());
        drop(namespaces);
        self.record(format!("namespace.ensure:{}", req.name));
        Ok(PluginControlNetNamespaceResult { info: item, created: true })
    }

    fn namespace_delete(&self, name: &str, identity: &PluginControlNetNamespaceIdentity) -> Result<()> {
        let mut namespaces = self.namespaces.lock().unwrap();
        let Some(item) = namespaces.get(name) else { return Ok(()) };
        if (identity.device != 0 || identity.inode != 0) && !plugin_control_namespace_identity_equal(&item.identity, identity) {
            return Err(anyhow!("namespace changed identity"));
        }
        namespaces.remove(name);
        drop(namespaces);
        self.record(format!("namespace.delete:{name}"));
        Ok(())
    }

    fn tuntap_ensure(&self, owner: &str, req: &PluginControlNetTunTapRequest) -> Result<PluginControlNetTunTapResult> {
        let key = plugin_control_tuntap_resource_key(&req.namespace, &req.name);
        if let Some(item) = self.devices.lock().unwrap().get(&key) {
            if self.owners.lock().unwrap().get(&key).map(String::as_str) != Some(owner) {
                return Err(anyhow!("owner conflict"));
            }
            return Ok(PluginControlNetTunTapResult { info: item.clone(), created: false });
        }
        let item = PluginControlNetTunTapInfo { name: req.name.clone(), namespace: req.namespace.clone(), mode: req.mode.clone(), if_index: 55, mtu: 1500, up: true, ..Default::default() };
        self.devices.lock().unwrap().insert(key.clone(), item.clone());
        self.owners.lock().unwrap().insert(key.clone(), owner.to_string());
        self.record(format!("tuntap.ensure:{key}"));
        Ok(PluginControlNetTunTapResult { info: item, created: true })
    }

    fn tuntap_close(&self, owner: &str, req: &PluginControlNetTunTapCloseRequest) -> Result<()> {
        let key = plugin_control_tuntap_resource_key(&req.namespace, &req.name);
        if let Some(current) = self.owners.lock().unwrap().get(&key) {
            if !current.is_empty() && current != owner {
                return Err(anyhow!("owner conflict"));
            }
        }
        self.devices.lock().unwrap().remove(&key);
        self.owners.lock().unwrap().remove(&key);
        self.record(format!("tuntap.close:{key}"));
        Ok(())
    }

    fn tuntap_read(&self, owner: &str, req: &PluginControlNetTunTapReadRequest) -> Result<PluginControlNetTunTapPacket> {
        let key = plugin_control_tuntap_resource_key(&req.namespace, &req.name);
        if self.owners.lock().unwrap().get(&key).map(String::as_str) != Some(owner) {
            return Err(anyhow!("device is not open"));
        }
        self.record(format!("tuntap.read:{key}"));
        Ok(PluginControlNetTunTapPacket { packet: self.read_packet.clone(), timed_out: false })
    }

    fn tuntap_write(&self, owner: &str, req: &PluginControlNetTunTapWriteRequest) -> Result<i64> {
        let key = plugin_control_tuntap_resource_key(&req.namespace, &req.name);
        if self.owners.lock().unwrap().get(&key).map(String::as_str) != Some(owner) {
            return Err(anyhow!("device is not open"));
        }
        self.record(format!("tuntap.write:{key}"));
        Ok(req.packet.len() as i64)
    }

    fn tuntap_list(&self, owner: &str) -> Vec<PluginControlNetTunTapInfo> {
        let owners = self.owners.lock().unwrap();
        self.devices.lock().unwrap().iter().filter(|(key, _)| owners.get(*key).map(String::as_str) == Some(owner)).map(|(_, item)| item.clone()).collect()
    }

    fn tuntap_close_all(&self, owner: &str) {
        let mut owners = self.owners.lock().unwrap();
        let mut devices = self.devices.lock().unwrap();
        owners.retain(|key, current| {
            let close = owner.is_empty() || owner == current;
            if close {
                devices.remove(key);
            }
            !close
        });
    }
}

impl PluginControlNetAdmin for PluginControlNetworkProviderTest {
    fn link_get(&self, name: &str) -> Result<PluginControlNetLinkInfo> {
        self.inner.link_get(name)
    }
    fn link_lookup(&self, name: &str) -> Result<(PluginControlNetLinkInfo, bool)> {
        self.inner.link_lookup(name)
    }
    fn link_list(&self) -> Result<Vec<PluginControlNetLinkInfo>> {
        self.inner.link_list()
    }
    fn link_ensure_bridge(&self, req: &PluginControlNetBridgeRequest) -> Result<PluginControlNetLinkInfo> {
        self.inner.link_ensure_bridge(req)
    }
    fn link_ensure_veth(&self, req: &PluginControlNetVethRequest) -> Result<PluginControlNetVethResult> {
        self.inner.link_ensure_veth(req)
    }
    fn link_ensure_dummy(&self, req: &PluginControlNetDummyRequest) -> Result<PluginControlNetDummyResult> {
        self.inner.link_ensure_dummy(req)
    }
    fn link_ensure_helper_wan(&self, req: &PluginControlNetDummyRequest) -> Result<PluginControlNetDummyResult> {
        self.inner.link_ensure_helper_wan(req)
    }
    fn link_ensure_macvlan(&self, req: &PluginControlNetMacvlanRequest) -> Result<PluginControlNetMacvlanResult> {
        self.inner.link_ensure_macvlan(req)
    }
    fn link_ensure_vlan(&self, req: &PluginControlNetVLANRequest) -> Result<PluginControlNetVLANResult> {
        self.inner.link_ensure_vlan(req)
    }
    fn link_ensure_vrf(&self, req: &PluginControlNetVRFRequest) -> Result<PluginControlNetVRFResult> {
        self.inner.link_ensure_vrf(req)
    }
    fn link_delete(&self, name: &str) -> Result<()> {
        self.inner.link_delete(name)
    }
    fn link_set_master(&self, req: &PluginControlNetMasterRequest) -> Result<PluginControlNetLinkInfo> {
        self.inner.link_set_master(req)
    }
    fn link_clear_master(&self, name: &str) -> Result<PluginControlNetLinkInfo> {
        self.inner.link_clear_master(name)
    }
    fn link_set_up(&self, name: &str, up: bool) -> Result<()> {
        self.inner.link_set_up(name, up)
    }
    fn link_set_mtu(&self, name: &str, mtu: i64) -> Result<()> {
        self.inner.link_set_mtu(name, mtu)
    }
    fn link_set_arp(&self, name: &str, enabled: bool) -> Result<PluginControlNetLinkInfo> {
        self.inner.link_set_arp(name, enabled)
    }
    fn link_set_promiscuous(&self, name: &str, enabled: bool) -> Result<PluginControlNetLinkInfo> {
        self.inner.link_set_promiscuous(name, enabled)
    }
    fn link_get_offloads(&self, name: &str) -> Result<BTreeMap<String, bool>> {
        self.inner.link_get_offloads(name)
    }
    fn link_set_offloads(&self, req: &PluginControlNetOffloadRequest) -> Result<()> {
        self.inner.link_set_offloads(req)
    }
    fn link_set_gso(&self, req: &PluginControlNetGSORequest) -> Result<PluginControlNetLinkInfo> {
        self.inner.link_set_gso(req)
    }
    fn addr_replace(&self, req: &PluginControlNetAddrRequest) -> Result<()> {
        self.inner.addr_replace(req)
    }
    fn addr_delete(&self, req: &PluginControlNetAddrRequest) -> Result<()> {
        self.inner.addr_delete(req)
    }
    fn route_snapshot(&self, req: &PluginControlNetRouteRequest) -> Result<Vec<PluginControlNetRouteState>> {
        self.inner.route_snapshot(req)
    }
    fn route_restore(&self, states: &[PluginControlNetRouteState]) -> Result<()> {
        if let Some(text) = &self.route_restore_err {
            self.inner.calls.lock().unwrap().push(format!("routeRestore:{}", states.len()));
            return Err(anyhow!("{text}"));
        }
        self.inner.route_restore(states)
    }
    fn route_replace(&self, req: &PluginControlNetRouteRequest) -> Result<()> {
        if self.fail_mutations {
            return Err(anyhow!("injected apply failure"));
        }
        self.inner.route_replace(req)
    }
    fn route_delete(&self, req: &PluginControlNetRouteRequest) -> Result<()> {
        if self.fail_mutations {
            return Err(anyhow!("injected rollback failure"));
        }
        let failed = self.failed_route_dst.lock().unwrap().clone();
        if !failed.is_empty() && req.dst == failed {
            return Err(anyhow!("injected failure for {}", req.dst));
        }
        self.inner.route_delete(req)
    }
    fn rule_snapshot(&self, req: &PluginControlNetRuleRequest) -> Result<Vec<PluginControlNetRuleState>> {
        self.inner.rule_snapshot(req)
    }
    fn rule_restore(&self, states: &[PluginControlNetRuleState]) -> Result<()> {
        self.inner.rule_restore(states)
    }
    fn rule_replace(&self, req: &PluginControlNetRuleRequest) -> Result<()> {
        if self.fail_mutations {
            return Err(anyhow!("injected apply failure"));
        }
        self.inner.rule_replace(req)
    }
    fn rule_delete(&self, req: &PluginControlNetRuleRequest) -> Result<()> {
        if self.fail_mutations {
            return Err(anyhow!("injected rollback failure"));
        }
        self.inner.rule_delete(req)
    }
    fn neigh_snapshot(&self, req: &PluginControlNetNeighRequest) -> Result<Vec<PluginControlNetNeighState>> {
        self.inner.neigh_snapshot(req)
    }
    fn neigh_restore(&self, states: &[PluginControlNetNeighState]) -> Result<()> {
        self.inner.neigh_restore(states)
    }
    fn neigh_replace(&self, req: &PluginControlNetNeighRequest) -> Result<()> {
        if self.fail_mutations {
            return Err(anyhow!("injected apply failure"));
        }
        self.inner.neigh_replace(req)
    }
    fn neigh_delete(&self, req: &PluginControlNetNeighRequest) -> Result<()> {
        if self.fail_mutations {
            return Err(anyhow!("injected rollback failure"));
        }
        self.inner.neigh_delete(req)
    }
    fn read_admin(&self) -> Option<&dyn PluginControlNetReadAdmin> {
        self.inner.read_admin()
    }
    fn qdisc_admin(&self) -> Option<&dyn crate::plugin_control_net_qdisc::PluginControlNetQdiscAdmin> {
        self.inner.qdisc_admin()
    }
    fn namespace_runner(&self) -> Option<&dyn PluginControlNetNamespaceRunner> {
        self.provider.then_some(self as &dyn PluginControlNetNamespaceRunner)
    }
    fn network_provider(&self) -> Option<&dyn PluginControlNetworkProvider> {
        self.provider.then_some(self as &dyn PluginControlNetworkProvider)
    }
}
