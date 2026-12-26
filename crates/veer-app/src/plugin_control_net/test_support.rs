//! Go's `pluginControlNetAdminTest` (plugin_runtime_test.go): a recording
//! net admin for the host tests of this group and of the later ones (3c-7,
//! 3c-8). It also takes the per-slot replace failures of Go's
//! `pluginControlNetBatchAdminTest` and, with `runner`, acts as its own
//! namespace runner (running the operation on the calling thread).

use std::collections::BTreeMap;
use std::sync::Mutex;

use anyhow::{anyhow, Result};

use super::pending::{plugin_control_net_neigh_lease_key, plugin_control_net_route_lease_key, plugin_control_net_rule_lease_key};
use super::*;
use crate::plugin_control_net_qdisc::{PluginControlNetQdiscAdmin, PluginControlNetQdiscInfo, PluginControlNetQdiscRequest};
use crate::plugin_control_net_scope::PluginControlNetNamespaceRunner;

#[derive(Default)]
pub struct PluginControlNetAdminTest {
    pub calls: Mutex<Vec<String>>,
    pub links: Mutex<BTreeMap<String, PluginControlNetLinkInfo>>,
    pub list_names: Option<Vec<String>>,
    pub offloads: Mutex<BTreeMap<String, BTreeMap<String, bool>>>,
    pub get_offload_errors: BTreeMap<String, String>,
    pub get_errors: Mutex<BTreeMap<String, String>>,
    pub ensure_veth_errors: BTreeMap<String, String>,
    pub ensure_dummy_errors: BTreeMap<String, String>,
    pub ensure_helper_wan_errors: BTreeMap<String, String>,
    pub ensure_macvlan_errors: BTreeMap<String, String>,
    pub delete_errors: BTreeMap<String, String>,
    pub set_master_errors: BTreeMap<String, String>,
    pub clear_master_errors: BTreeMap<String, String>,
    pub set_arp_errors: BTreeMap<String, String>,
    pub set_offload_errors: BTreeMap<String, String>,
    pub route_snapshots: BTreeMap<String, Vec<PluginControlNetRouteState>>,
    pub rule_snapshots: BTreeMap<String, Vec<PluginControlNetRuleState>>,
    pub neigh_snapshots: BTreeMap<String, Vec<PluginControlNetNeighState>>,
    pub neighbors: Vec<PluginControlNetNeighborInfo>,
    pub fdb_entries: Vec<PluginControlNetFDBInfo>,
    /// Go `pluginControlNetBatchAdminTest`: errors after the call is
    /// recorded, keyed by the slot's lease key.
    pub route_replace_errors: BTreeMap<String, String>,
    pub rule_replace_errors: BTreeMap<String, String>,
    pub neigh_replace_errors: BTreeMap<String, String>,
    /// Serve [`PluginControlNetAdmin::namespace_runner`].
    pub runner: bool,
    pub run_namespaces: Mutex<Vec<String>>,
    /// Root qdiscs by interface (a link without one has the default
    /// `noqueue`, handle 0).
    pub qdiscs: Mutex<BTreeMap<String, PluginControlNetQdiscInfo>>,
    /// Errors of `qdisc_replace` by interface, after the call is recorded.
    pub qdisc_replace_errors: BTreeMap<String, String>,
}

fn injected(errors: &BTreeMap<String, String>, key: &str) -> Result<()> {
    match errors.get(key) {
        Some(text) => Err(anyhow!("{text}")),
        None => Ok(()),
    }
}

/// Go `containsPluginNetAdminCall`.
pub fn contains_plugin_net_admin_call(calls: &[String], expected: &str) -> bool {
    calls.iter().any(|call| call == expected)
}

impl PluginControlNetAdminTest {
    pub fn with_links(links: &[PluginControlNetLinkInfo]) -> PluginControlNetAdminTest {
        let admin = PluginControlNetAdminTest::default();
        *admin.links.lock().unwrap() = links.iter().map(|info| (info.name.clone(), info.clone())).collect();
        admin
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn record(&self, call: String) {
        self.calls.lock().unwrap().push(call);
    }

    /// Go `linkInfo`.
    pub fn link_info(&self, name: &str) -> PluginControlNetLinkInfo {
        if let Some(info) = self.links.lock().unwrap().get(name) {
            return info.clone();
        }
        let info = |if_index: i64, kind: &str, mtu: i64, mac: &str| PluginControlNetLinkInfo {
            name: name.to_string(),
            if_index,
            kind: kind.to_string(),
            mtu,
            mac: mac.to_string(),
            up: true,
            arp: true,
            ..Default::default()
        };
        match name {
            "eth0" => info(7, "device", 1500, "02:00:00:00:00:01"),
            "veerlocal0" => info(101, "veth", 1492, "02:00:00:00:10:01"),
            "brlan0" => info(201, "bridge", 1500, "02:00:00:00:20:01"),
            _ => info(102, "veth", 1492, "02:00:00:00:10:02"),
        }
    }

    /// Go `updateLinkInfo`.
    pub fn update_link_info(&self, info: PluginControlNetLinkInfo) {
        if info.name.is_empty() {
            return;
        }
        self.links.lock().unwrap().insert(info.name.clone(), info);
    }

    fn existed(&self, name: &str) -> bool {
        self.links.lock().unwrap().contains_key(name)
    }

    fn forget_get_error(&self, name: &str) {
        self.get_errors.lock().unwrap().remove(name);
    }
}

impl PluginControlNetNamespaceRunner for PluginControlNetAdminTest {
    fn run_in_namespace(&self, name: &str, f: &mut (dyn FnMut() -> Result<()> + Send)) -> Result<()> {
        self.run_namespaces.lock().unwrap().push(name.to_string());
        f()
    }
}

impl PluginControlNetReadAdmin for PluginControlNetAdminTest {
    fn neigh_list(&self, req: &PluginControlNetReadRequest) -> Result<Vec<PluginControlNetNeighborInfo>> {
        self.record(format!("neigh-list:{}:{}", req.interface, req.family));
        Ok(self.neighbors.clone())
    }

    fn bridge_fdb_list(&self, req: &PluginControlNetReadRequest) -> Result<Vec<PluginControlNetFDBInfo>> {
        self.record(format!("fdb-list:{}", req.interface));
        Ok(self.fdb_entries.clone())
    }
}

impl PluginControlNetAdmin for PluginControlNetAdminTest {
    fn link_get(&self, name: &str) -> Result<PluginControlNetLinkInfo> {
        self.record(format!("get:{name}"));
        if let Some(text) = self.get_errors.lock().unwrap().get(name) {
            return Err(anyhow!("{text}"));
        }
        Ok(self.link_info(name))
    }

    fn link_lookup(&self, name: &str) -> Result<(PluginControlNetLinkInfo, bool)> {
        if let Some(text) = self.get_errors.lock().unwrap().get(name) {
            if text.to_lowercase().contains("not found") {
                return Ok((PluginControlNetLinkInfo::default(), false));
            }
            return Err(anyhow!("{text}"));
        }
        if let Some(info) = self.links.lock().unwrap().get(name) {
            return Ok((info.clone(), true));
        }
        Ok((self.link_info(name), true))
    }

    fn link_list(&self) -> Result<Vec<PluginControlNetLinkInfo>> {
        self.record("list".to_string());
        if let Some(names) = &self.list_names {
            return Ok(names.iter().map(|name| self.link_info(name)).collect());
        }
        Ok(vec![self.link_info("veerlocal0"), self.link_info("veervtap0")])
    }

    fn link_ensure_bridge(&self, req: &PluginControlNetBridgeRequest) -> Result<PluginControlNetLinkInfo> {
        self.record(format!("ensureBridge:{}:{}:{}", req.name, req.mtu, req.up));
        let existed = self.existed(&req.name);
        let mut info = self.link_info(&req.name);
        info.mtu = req.mtu;
        info.up = req.up;
        info.created = !existed;
        self.update_link_info(info.clone());
        if !existed {
            self.forget_get_error(&req.name);
        }
        Ok(info)
    }

    fn link_ensure_veth(&self, req: &PluginControlNetVethRequest) -> Result<PluginControlNetVethResult> {
        self.record(format!("ensureVeth:{}:{}:{}:{}", req.host, req.peer, req.mtu, req.up));
        injected(&self.ensure_veth_errors, &req.host)?;
        injected(&self.ensure_veth_errors, &req.peer)?;
        let host_existed = self.existed(&req.host);
        let peer_existed = self.existed(&req.peer);
        let mut host = self.link_info(&req.host);
        let mut peer = self.link_info(&req.peer);
        host.kind = "veth".into();
        peer.kind = "veth".into();
        host.mtu = req.mtu;
        peer.mtu = req.mtu;
        host.up = req.up;
        peer.up = req.up;
        host.peer_name = peer.name.clone();
        host.peer_if_index = peer.if_index;
        peer.peer_name = host.name.clone();
        peer.peer_if_index = host.if_index;
        self.update_link_info(host.clone());
        self.update_link_info(peer.clone());
        if !host_existed && !peer_existed {
            self.forget_get_error(&req.host);
            self.forget_get_error(&req.peer);
        }
        Ok(PluginControlNetVethResult { host, peer, created: !host_existed && !peer_existed })
    }

    fn link_ensure_dummy(&self, req: &PluginControlNetDummyRequest) -> Result<PluginControlNetDummyResult> {
        self.record(format!("ensureDummy:{}:{}:{}", req.name, req.mtu, req.up));
        injected(&self.ensure_dummy_errors, &req.name)?;
        self.ensure_single(req, "dummy")
    }

    fn link_ensure_helper_wan(&self, req: &PluginControlNetDummyRequest) -> Result<PluginControlNetDummyResult> {
        self.record(format!("ensureHelperWAN:{}:{}:{}", req.name, req.mtu, req.up));
        injected(&self.ensure_helper_wan_errors, &req.name)?;
        self.ensure_single(req, "veerwan")
    }

    fn link_ensure_macvlan(&self, req: &PluginControlNetMacvlanRequest) -> Result<PluginControlNetMacvlanResult> {
        self.record(format!("ensureMacvlan:{}:{}:{}:{}:{}:{}", req.name, req.parent, req.mode, req.mac, req.mtu, req.up));
        injected(&self.ensure_macvlan_errors, &req.name)?;
        let mut info = self.link_info(&req.name);
        info.kind = "macvlan".into();
        info.parent = req.parent.clone();
        info.mac = req.mac.clone();
        info.mtu = req.mtu;
        info.up = req.up;
        self.update_link_info(info.clone());
        self.forget_get_error(&req.name);
        Ok(PluginControlNetDummyResult { link: info, created: true })
    }

    fn link_ensure_vlan(&self, req: &PluginControlNetVLANRequest) -> Result<PluginControlNetVLANResult> {
        self.record(format!("ensureVLAN:{}:{}:{}:{}:{}:{}", req.name, req.parent, req.vlan_id, req.protocol, req.mtu, req.up));
        let existed = self.existed(&req.name);
        let mut info = self.link_info(&req.name);
        info.kind = "vlan".into();
        info.parent = req.parent.clone();
        info.vlan_id = req.vlan_id;
        info.vlan_protocol = req.protocol.clone();
        info.mtu = req.mtu;
        info.up = req.up;
        self.update_link_info(info.clone());
        Ok(PluginControlNetDummyResult { link: info, created: !existed })
    }

    fn link_ensure_vrf(&self, req: &PluginControlNetVRFRequest) -> Result<PluginControlNetVRFResult> {
        self.record(format!("ensureVRF:{}:{}:{}", req.name, req.table, req.up));
        let existed = self.existed(&req.name);
        let mut info = self.link_info(&req.name);
        info.kind = "vrf".into();
        info.vrf_table = req.table;
        info.up = req.up;
        self.update_link_info(info.clone());
        Ok(PluginControlNetDummyResult { link: info, created: !existed })
    }

    fn link_delete(&self, name: &str) -> Result<()> {
        self.record(format!("delete:{name}"));
        injected(&self.delete_errors, name)?;
        let mut links = self.links.lock().unwrap();
        let peer_name = links.get(name).map(|info| info.peer_name.clone()).unwrap_or_default();
        links.remove(name);
        if !peer_name.is_empty() {
            links.remove(&peer_name);
        }
        Ok(())
    }

    fn link_set_master(&self, req: &PluginControlNetMasterRequest) -> Result<PluginControlNetLinkInfo> {
        self.record(format!("setMaster:{}:{}:{}", req.link, req.master, req.up));
        injected(&self.set_master_errors, &req.link)?;
        let mut info = self.link_info(&req.link);
        info.master_name = req.master.clone();
        info.master_if_index = self.link_info(&req.master).if_index;
        info.up = req.up;
        self.update_link_info(info.clone());
        Ok(info)
    }

    fn link_clear_master(&self, name: &str) -> Result<PluginControlNetLinkInfo> {
        self.record(format!("clearMaster:{name}"));
        injected(&self.clear_master_errors, name)?;
        let mut info = self.link_info(name);
        info.master_name.clear();
        info.master_if_index = 0;
        self.update_link_info(info.clone());
        Ok(info)
    }

    fn link_set_up(&self, name: &str, up: bool) -> Result<()> {
        self.record(format!("setUp:{name}:{up}"));
        let mut info = self.link_info(name);
        info.up = up;
        self.update_link_info(info);
        Ok(())
    }

    fn link_set_mtu(&self, name: &str, mtu: i64) -> Result<()> {
        self.record(format!("setMTU:{name}:{mtu}"));
        let mut info = self.link_info(name);
        info.mtu = mtu;
        self.update_link_info(info);
        Ok(())
    }

    fn link_set_arp(&self, name: &str, enabled: bool) -> Result<PluginControlNetLinkInfo> {
        self.record(format!("setARP:{name}:{enabled}"));
        injected(&self.set_arp_errors, name)?;
        let mut info = self.link_info(name);
        info.arp = enabled;
        self.update_link_info(info.clone());
        Ok(info)
    }

    fn link_set_promiscuous(&self, name: &str, enabled: bool) -> Result<PluginControlNetLinkInfo> {
        self.record(format!("setPromiscuous:{name}:{enabled}"));
        let mut info = self.link_info(name);
        info.promiscuous = enabled;
        self.update_link_info(info.clone());
        Ok(info)
    }

    fn link_get_offloads(&self, name: &str) -> Result<BTreeMap<String, bool>> {
        self.record(format!("getOffloads:{name}"));
        injected(&self.get_offload_errors, name)?;
        Ok(self.offloads.lock().unwrap().get(name).cloned().unwrap_or_else(|| BTreeMap::from([("gro".to_string(), false)])))
    }

    fn link_set_offloads(&self, req: &PluginControlNetOffloadRequest) -> Result<()> {
        let features: Vec<String> = req.features.iter().map(|(feature, enabled)| format!("{feature}={enabled}")).collect();
        self.record(format!("setOffloads:{}:{}", req.interface, features.join(",")));
        injected(&self.set_offload_errors, &req.interface)?;
        let mut offloads = self.offloads.lock().unwrap();
        let current = offloads.entry(req.interface.clone()).or_insert_with(|| BTreeMap::from([("gro".to_string(), false)]));
        for (feature, enabled) in &req.features {
            current.insert(feature.clone(), *enabled);
        }
        Ok(())
    }

    fn link_set_gso(&self, req: &PluginControlNetGSORequest) -> Result<PluginControlNetLinkInfo> {
        self.record(format!("setGSO:{}:{}:{}", req.interface, req.max_size, req.max_segs));
        let mut info = self.link_info(&req.interface);
        info.gso_max_size = req.max_size;
        info.gso_max_segs = req.max_segs;
        self.update_link_info(info.clone());
        Ok(info)
    }

    fn addr_replace(&self, req: &PluginControlNetAddrRequest) -> Result<()> {
        self.record(format!("addrReplace:{}:{}", req.interface, req.cidr));
        let mut info = self.link_info(&req.interface);
        if !info.addresses.iter().any(|address| *address == req.cidr) {
            info.addresses.push(req.cidr.clone());
        }
        self.update_link_info(info);
        Ok(())
    }

    fn addr_delete(&self, req: &PluginControlNetAddrRequest) -> Result<()> {
        self.record(format!("addrDelete:{}:{}", req.interface, req.cidr));
        let mut info = self.link_info(&req.interface);
        info.addresses.retain(|address| *address != req.cidr);
        self.update_link_info(info);
        Ok(())
    }

    fn route_snapshot(&self, req: &PluginControlNetRouteRequest) -> Result<Vec<PluginControlNetRouteState>> {
        let key = plugin_control_net_route_lease_key(req);
        self.record(format!("routeSnapshot:{key}"));
        Ok(self.route_snapshots.get(&key).cloned().unwrap_or_default())
    }

    fn route_restore(&self, states: &[PluginControlNetRouteState]) -> Result<()> {
        self.record(format!("routeRestore:{}", states.len()));
        Ok(())
    }

    fn route_replace(&self, req: &PluginControlNetRouteRequest) -> Result<()> {
        self.record(format!("routeReplace:{}:{}:{}:{}:{}", req.dst, req.dev, req.gateway, req.table, req.metric));
        injected(&self.route_replace_errors, &plugin_control_net_route_lease_key(req))
    }

    fn route_delete(&self, req: &PluginControlNetRouteRequest) -> Result<()> {
        self.record(format!("routeDelete:{}:{}:{}:{}:{}", req.dst, req.dev, req.gateway, req.table, req.metric));
        Ok(())
    }

    fn rule_snapshot(&self, req: &PluginControlNetRuleRequest) -> Result<Vec<PluginControlNetRuleState>> {
        let key = plugin_control_net_rule_lease_key(req);
        self.record(format!("ruleSnapshot:{key}"));
        Ok(self.rule_snapshots.get(&key).cloned().unwrap_or_default())
    }

    fn rule_restore(&self, states: &[PluginControlNetRuleState]) -> Result<()> {
        self.record(format!("ruleRestore:{}", states.len()));
        Ok(())
    }

    fn rule_replace(&self, req: &PluginControlNetRuleRequest) -> Result<()> {
        self.record(format!(
            "ruleReplace:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            req.family, req.priority, req.table, req.src, req.dst, req.mark, req.mask, req.iif, req.oif, req.invert
        ));
        injected(&self.rule_replace_errors, &plugin_control_net_rule_lease_key(req))
    }

    fn rule_delete(&self, req: &PluginControlNetRuleRequest) -> Result<()> {
        self.record(format!("ruleDelete:{}", plugin_control_net_rule_lease_key(req)));
        Ok(())
    }

    fn neigh_snapshot(&self, req: &PluginControlNetNeighRequest) -> Result<Vec<PluginControlNetNeighState>> {
        let key = plugin_control_net_neigh_lease_key(req);
        self.record(format!("neighSnapshot:{key}"));
        Ok(self.neigh_snapshots.get(&key).cloned().unwrap_or_default())
    }

    fn neigh_restore(&self, states: &[PluginControlNetNeighState]) -> Result<()> {
        self.record(format!("neighRestore:{}", states.len()));
        Ok(())
    }

    fn neigh_replace(&self, req: &PluginControlNetNeighRequest) -> Result<()> {
        self.record(format!("neighReplace:{}:{}:{}:{}:{}", req.interface, req.ip, req.mac, req.state, req.vlan));
        injected(&self.neigh_replace_errors, &plugin_control_net_neigh_lease_key(req))
    }

    fn neigh_delete(&self, req: &PluginControlNetNeighRequest) -> Result<()> {
        self.record(format!("neighDelete:{}", plugin_control_net_neigh_lease_key(req)));
        Ok(())
    }

    fn read_admin(&self) -> Option<&dyn PluginControlNetReadAdmin> {
        Some(self)
    }

    fn qdisc_admin(&self) -> Option<&dyn PluginControlNetQdiscAdmin> {
        Some(self)
    }

    fn namespace_runner(&self) -> Option<&dyn PluginControlNetNamespaceRunner> {
        self.runner.then_some(self as &dyn PluginControlNetNamespaceRunner)
    }
}

impl PluginControlNetAdminTest {
    /// The root of `interface` as the admin reports it.
    pub fn qdisc_root(&self, interface: &str) -> PluginControlNetQdiscInfo {
        if let Some(info) = self.qdiscs.lock().unwrap().get(interface) {
            return info.clone();
        }
        PluginControlNetQdiscInfo { interface: interface.into(), if_index: self.link_info(interface).if_index, kind: "noqueue".into(), ..Default::default() }
    }

    /// Puts a root qdisc on `interface` (as `tc qdisc add` would).
    pub fn set_qdisc_root(&self, interface: &str, kind: &str, handle: u32) {
        let info = PluginControlNetQdiscInfo { interface: interface.into(), if_index: self.link_info(interface).if_index, kind: kind.into(), handle, ..Default::default() };
        self.qdiscs.lock().unwrap().insert(interface.into(), info);
    }
}

impl PluginControlNetQdiscAdmin for PluginControlNetAdminTest {
    fn qdisc_list(&self, interface: &str) -> Result<Vec<PluginControlNetQdiscInfo>> {
        self.record(format!("qdiscList:{interface}"));
        if !interface.is_empty() {
            return Ok(vec![self.qdisc_root(interface)]);
        }
        let mut names: Vec<String> = self.links.lock().unwrap().keys().cloned().collect();
        names.extend(self.qdiscs.lock().unwrap().keys().cloned());
        names.sort();
        names.dedup();
        Ok(names.iter().map(|name| self.qdisc_root(name)).collect())
    }

    fn qdisc_replace(&self, req: &PluginControlNetQdiscRequest) -> Result<()> {
        self.record(format!("qdiscReplace:{}:{}", req.interface, req.kind));
        injected(&self.qdisc_replace_errors, &req.interface)?;
        let mut info = self.qdisc_root(&req.interface);
        // The kernel changes a root of the same kind in place and gives a
        // new one the next free handle.
        if info.kind != req.kind || info.is_default() {
            info.handle = 0x8001_0000;
        }
        info.kind = req.kind.clone();
        info.cake = (req.kind == "cake").then_some(req.cake);
        info.veer_nat = req.veer_nat;
        info.fq = (req.kind == "fq").then_some(req.fq);
        self.qdiscs.lock().unwrap().insert(req.interface.clone(), info);
        Ok(())
    }

    fn qdisc_delete(&self, interface: &str, handle: u32) -> Result<bool> {
        self.record(format!("qdiscDelete:{interface}:{handle:x}"));
        let current = self.qdisc_root(interface);
        if current.is_default() || current.handle != handle {
            return Ok(false);
        }
        self.qdiscs.lock().unwrap().remove(interface);
        Ok(true)
    }
}

impl PluginControlNetAdminTest {
    fn ensure_single(&self, req: &PluginControlNetDummyRequest, kind: &str) -> Result<PluginControlNetDummyResult> {
        let existed = self.existed(&req.name);
        let mut info = self.link_info(&req.name);
        info.kind = kind.into();
        info.mtu = req.mtu;
        info.up = req.up;
        self.update_link_info(info.clone());
        if !existed {
            self.forget_get_error(&req.name);
        }
        Ok(PluginControlNetDummyResult { link: info, created: !existed })
    }
}
