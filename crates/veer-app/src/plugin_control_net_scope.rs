//! Port of internal/app/plugin_control_net_scope.go: a net admin that runs
//! every operation in a named network namespace (through the base admin's
//! namespace runner) and marks what it returns with that namespace, and the
//! namespace argument normalization the net host methods share.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{anyhow, Result};

use crate::config::go_trim_space;
use crate::model::{
    PluginControlNetAddrRequest, PluginControlNetNeighRequest, PluginControlNetNeighState, PluginControlNetRouteRequest, PluginControlNetRouteState,
    PluginControlNetRuleRequest, PluginControlNetRuleState,
};
use crate::plugin_control::normalize_plugin_control_namespace;
use crate::plugin_control_net::{
    PluginControlNetAdmin, PluginControlNetBridgeRequest, PluginControlNetDummyRequest, PluginControlNetDummyResult, PluginControlNetFDBInfo,
    PluginControlNetGSORequest, PluginControlNetLinkInfo, PluginControlNetMacvlanRequest, PluginControlNetMacvlanResult, PluginControlNetMasterRequest,
    PluginControlNetNeighborInfo, PluginControlNetOffloadRequest, PluginControlNetReadAdmin, PluginControlNetReadRequest, PluginControlNetVLANRequest,
    PluginControlNetVLANResult, PluginControlNetVRFRequest, PluginControlNetVRFResult, PluginControlNetVethRequest, PluginControlNetVethResult,
};

use crate::plugin_control_net_qdisc::{PluginControlNetQdiscAdmin, PluginControlNetQdiscInfo, PluginControlNetQdiscRequest};

/// Go `pluginControlNetNamespaceRunner`: runs one bounded control-plane
/// operation in a named network namespace. Implementations must leave the
/// caller's namespace as it was (§3 of the conventions: on a thread that
/// ends with the operation).
pub trait PluginControlNetNamespaceRunner: Send + Sync {
    fn run_in_namespace(&self, name: &str, f: &mut (dyn FnMut() -> Result<()> + Send)) -> Result<()>;
}

/// Go `scopedPluginControlNetAdmin`.
pub struct ScopedPluginControlNetAdmin {
    base: Arc<dyn PluginControlNetAdmin>,
    namespace: String,
}

/// Go `pluginControlNetAdminInNamespace`: the base admin for the host
/// namespace, a scoped one otherwise.
pub fn plugin_control_net_admin_in_namespace(base: Arc<dyn PluginControlNetAdmin>, namespace: &str) -> Result<Arc<dyn PluginControlNetAdmin>> {
    let namespace = normalize_plugin_control_namespace(namespace);
    if namespace == "host" {
        return Ok(base);
    }
    if base.namespace_runner().is_none() {
        return Err(anyhow!("network namespace scoped net.admin operations are unavailable"));
    }
    Ok(Arc::new(ScopedPluginControlNetAdmin { base, namespace }))
}

/// Go `normalizePluginControlRequestNamespace`.
pub fn normalize_plugin_control_request_namespace(value: &str) -> Result<String> {
    let namespace = normalize_plugin_control_namespace(value);
    if namespace == "host" {
        return Ok(namespace);
    }
    crate::plugin_manifest::pending::validate_plugin_control_namespace_name(go_trim_space(&namespace), false)
}

impl ScopedPluginControlNetAdmin {
    /// Go `run`: `f` on the base admin inside the namespace.
    fn run<T: Send>(&self, f: impl FnOnce(&dyn PluginControlNetAdmin) -> Result<T> + Send) -> Result<T> {
        let Some(runner) = self.base.namespace_runner() else {
            return Err(anyhow!("network namespace scoped net.admin controller is unavailable"));
        };
        let base = self.base.as_ref();
        let mut f = Some(f);
        let mut out: Option<Result<T>> = None;
        let result = runner.run_in_namespace(&self.namespace, &mut || {
            let f = f.take().expect("the runner calls the operation once");
            match f(base) {
                Ok(value) => {
                    out = Some(Ok(value));
                    Ok(())
                }
                Err(err) => Err(err),
            }
        });
        match (result, out) {
            (Err(err), _) => Err(err),
            (Ok(()), Some(out)) => out,
            (Ok(()), None) => Err(anyhow!("network namespace operation did not run")),
        }
    }

    /// Go `annotate`.
    fn annotate(&self, mut info: PluginControlNetLinkInfo) -> PluginControlNetLinkInfo {
        info.namespace = self.namespace.clone();
        info
    }

    fn annotate_result(&self, mut result: PluginControlNetDummyResult) -> PluginControlNetDummyResult {
        result.link = self.annotate(result.link);
        result
    }
}

impl PluginControlNetAdmin for ScopedPluginControlNetAdmin {
    fn link_get(&self, name: &str) -> Result<PluginControlNetLinkInfo> {
        self.run(|base| base.link_get(name)).map(|info| self.annotate(info))
    }

    fn link_lookup(&self, name: &str) -> Result<(PluginControlNetLinkInfo, bool)> {
        self.run(|base| base.link_lookup(name)).map(|(info, present)| (self.annotate(info), present))
    }

    fn link_list(&self) -> Result<Vec<PluginControlNetLinkInfo>> {
        self.run(|base| base.link_list()).map(|infos| infos.into_iter().map(|info| self.annotate(info)).collect())
    }

    fn link_ensure_bridge(&self, req: &PluginControlNetBridgeRequest) -> Result<PluginControlNetLinkInfo> {
        self.run(|base| base.link_ensure_bridge(req)).map(|info| self.annotate(info))
    }

    fn link_ensure_veth(&self, req: &PluginControlNetVethRequest) -> Result<PluginControlNetVethResult> {
        self.run(|base| base.link_ensure_veth(req)).map(|mut result| {
            result.host = self.annotate(result.host);
            result.peer = self.annotate(result.peer);
            result
        })
    }

    fn link_ensure_dummy(&self, req: &PluginControlNetDummyRequest) -> Result<PluginControlNetDummyResult> {
        self.run(|base| base.link_ensure_dummy(req)).map(|result| self.annotate_result(result))
    }

    fn link_ensure_helper_wan(&self, req: &PluginControlNetDummyRequest) -> Result<PluginControlNetDummyResult> {
        self.run(|base| base.link_ensure_helper_wan(req)).map(|result| self.annotate_result(result))
    }

    fn link_ensure_macvlan(&self, req: &PluginControlNetMacvlanRequest) -> Result<PluginControlNetMacvlanResult> {
        self.run(|base| base.link_ensure_macvlan(req)).map(|result| self.annotate_result(result))
    }

    fn link_ensure_vlan(&self, req: &PluginControlNetVLANRequest) -> Result<PluginControlNetVLANResult> {
        self.run(|base| base.link_ensure_vlan(req)).map(|result| self.annotate_result(result))
    }

    fn link_ensure_vrf(&self, req: &PluginControlNetVRFRequest) -> Result<PluginControlNetVRFResult> {
        self.run(|base| base.link_ensure_vrf(req)).map(|result| self.annotate_result(result))
    }

    fn link_delete(&self, name: &str) -> Result<()> {
        self.run(|base| base.link_delete(name))
    }

    fn link_set_master(&self, req: &PluginControlNetMasterRequest) -> Result<PluginControlNetLinkInfo> {
        self.run(|base| base.link_set_master(req)).map(|info| self.annotate(info))
    }

    fn link_clear_master(&self, name: &str) -> Result<PluginControlNetLinkInfo> {
        self.run(|base| base.link_clear_master(name)).map(|info| self.annotate(info))
    }

    fn link_set_up(&self, name: &str, up: bool) -> Result<()> {
        self.run(|base| base.link_set_up(name, up))
    }

    fn link_set_mtu(&self, name: &str, mtu: i64) -> Result<()> {
        self.run(|base| base.link_set_mtu(name, mtu))
    }

    fn link_set_arp(&self, name: &str, enabled: bool) -> Result<PluginControlNetLinkInfo> {
        self.run(|base| base.link_set_arp(name, enabled)).map(|info| self.annotate(info))
    }

    fn link_set_promiscuous(&self, name: &str, enabled: bool) -> Result<PluginControlNetLinkInfo> {
        self.run(|base| base.link_set_promiscuous(name, enabled)).map(|info| self.annotate(info))
    }

    fn link_get_offloads(&self, name: &str) -> Result<BTreeMap<String, bool>> {
        self.run(|base| base.link_get_offloads(name))
    }

    fn link_set_offloads(&self, req: &PluginControlNetOffloadRequest) -> Result<()> {
        self.run(|base| base.link_set_offloads(req))
    }

    fn link_set_gso(&self, req: &PluginControlNetGSORequest) -> Result<PluginControlNetLinkInfo> {
        self.run(|base| base.link_set_gso(req)).map(|info| self.annotate(info))
    }

    fn addr_replace(&self, req: &PluginControlNetAddrRequest) -> Result<()> {
        self.run(|base| base.addr_replace(req))
    }

    fn addr_delete(&self, req: &PluginControlNetAddrRequest) -> Result<()> {
        self.run(|base| base.addr_delete(req))
    }

    fn route_snapshot(&self, req: &PluginControlNetRouteRequest) -> Result<Vec<PluginControlNetRouteState>> {
        self.run(|base| base.route_snapshot(req)).map(|states| {
            states
                .into_iter()
                .map(|mut state| {
                    state.namespace = self.namespace.clone();
                    state
                })
                .collect()
        })
    }

    fn route_restore(&self, states: &[PluginControlNetRouteState]) -> Result<()> {
        self.run(|base| base.route_restore(states))
    }

    fn route_replace(&self, req: &PluginControlNetRouteRequest) -> Result<()> {
        self.run(|base| base.route_replace(req))
    }

    fn route_delete(&self, req: &PluginControlNetRouteRequest) -> Result<()> {
        self.run(|base| base.route_delete(req))
    }

    fn rule_snapshot(&self, req: &PluginControlNetRuleRequest) -> Result<Vec<PluginControlNetRuleState>> {
        self.run(|base| base.rule_snapshot(req)).map(|states| {
            states
                .into_iter()
                .map(|mut state| {
                    state.request.namespace = self.namespace.clone();
                    state
                })
                .collect()
        })
    }

    fn rule_restore(&self, states: &[PluginControlNetRuleState]) -> Result<()> {
        self.run(|base| base.rule_restore(states))
    }

    fn rule_replace(&self, req: &PluginControlNetRuleRequest) -> Result<()> {
        self.run(|base| base.rule_replace(req))
    }

    fn rule_delete(&self, req: &PluginControlNetRuleRequest) -> Result<()> {
        self.run(|base| base.rule_delete(req))
    }

    fn neigh_snapshot(&self, req: &PluginControlNetNeighRequest) -> Result<Vec<PluginControlNetNeighState>> {
        self.run(|base| base.neigh_snapshot(req)).map(|states| {
            states
                .into_iter()
                .map(|mut state| {
                    state.request.namespace = self.namespace.clone();
                    state
                })
                .collect()
        })
    }

    fn neigh_restore(&self, states: &[PluginControlNetNeighState]) -> Result<()> {
        self.run(|base| base.neigh_restore(states))
    }

    fn neigh_replace(&self, req: &PluginControlNetNeighRequest) -> Result<()> {
        self.run(|base| base.neigh_replace(req))
    }

    fn neigh_delete(&self, req: &PluginControlNetNeighRequest) -> Result<()> {
        self.run(|base| base.neigh_delete(req))
    }

    /// Go: the scoped admin has NeighList and BridgeFDBList, so it is a
    /// `pluginControlNetReadAdmin` whatever its base is.
    fn read_admin(&self) -> Option<&dyn PluginControlNetReadAdmin> {
        Some(self)
    }

    /// Whatever its base is; an operation fails when the base has none.
    fn qdisc_admin(&self) -> Option<&dyn PluginControlNetQdiscAdmin> {
        Some(self)
    }
}

impl PluginControlNetQdiscAdmin for ScopedPluginControlNetAdmin {
    fn qdisc_list(&self, interface: &str) -> Result<Vec<PluginControlNetQdiscInfo>> {
        self.run(|base| match base.qdisc_admin() {
            Some(qdisc) => qdisc.qdisc_list(interface),
            None => Err(anyhow!("qdisc control is unavailable")),
        })
        .map(|items| {
            items
                .into_iter()
                .map(|mut item| {
                    item.namespace = self.namespace.clone();
                    item
                })
                .collect()
        })
    }

    fn qdisc_replace(&self, req: &PluginControlNetQdiscRequest) -> Result<()> {
        self.run(|base| match base.qdisc_admin() {
            Some(qdisc) => qdisc.qdisc_replace(req),
            None => Err(anyhow!("qdisc control is unavailable")),
        })
    }

    fn qdisc_delete(&self, interface: &str, handle: u32) -> Result<bool> {
        self.run(|base| match base.qdisc_admin() {
            Some(qdisc) => qdisc.qdisc_delete(interface, handle),
            None => Err(anyhow!("qdisc control is unavailable")),
        })
    }
}

impl PluginControlNetReadAdmin for ScopedPluginControlNetAdmin {
    fn neigh_list(&self, req: &PluginControlNetReadRequest) -> Result<Vec<PluginControlNetNeighborInfo>> {
        self.run(|base| match base.read_admin() {
            Some(reader) => reader.neigh_list(req),
            None => Err(anyhow!("read-only network inventory is unavailable")),
        })
        .map(|items| {
            items
                .into_iter()
                .map(|mut item| {
                    item.namespace = self.namespace.clone();
                    item
                })
                .collect()
        })
    }

    fn bridge_fdb_list(&self, req: &PluginControlNetReadRequest) -> Result<Vec<PluginControlNetFDBInfo>> {
        self.run(|base| match base.read_admin() {
            Some(reader) => reader.bridge_fdb_list(req),
            None => Err(anyhow!("read-only network inventory is unavailable")),
        })
        .map(|items| {
            items
                .into_iter()
                .map(|mut item| {
                    item.namespace = self.namespace.clone();
                    item
                })
                .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin_control_net::test_support::PluginControlNetAdminTest;

    #[test]
    fn host_namespace_is_the_base_admin() {
        let base: Arc<dyn PluginControlNetAdmin> = Arc::new(PluginControlNetAdminTest::default());
        let scoped = plugin_control_net_admin_in_namespace(base.clone(), " HOST ").unwrap();
        assert!(Arc::ptr_eq(&base, &scoped));
    }

    #[test]
    fn scoped_admin_needs_a_runner() {
        let base: Arc<dyn PluginControlNetAdmin> = Arc::new(PluginControlNetAdminTest::default());
        let err = plugin_control_net_admin_in_namespace(base, "lab").err().unwrap();
        assert_eq!(format!("{err:#}"), "network namespace scoped net.admin operations are unavailable");
    }

    #[test]
    fn scoped_admin_runs_in_namespace_and_annotates() {
        let admin = Arc::new(PluginControlNetAdminTest { runner: true, ..Default::default() });
        let scoped = plugin_control_net_admin_in_namespace(admin.clone(), "Lab1").unwrap();
        let info = scoped.link_get("veth0").unwrap();
        assert_eq!(info.namespace, "lab1");
        let list = scoped.link_list().unwrap();
        assert!(list.iter().all(|info| info.namespace == "lab1"));
        let neighbors = scoped.read_admin().unwrap().neigh_list(&PluginControlNetReadRequest::default()).unwrap();
        assert!(neighbors.iter().all(|item| item.namespace == "lab1"));
        assert_eq!(admin.run_namespaces.lock().unwrap().as_slice(), ["lab1", "lab1", "lab1"]);
    }

    #[test]
    fn request_namespace_normalization() {
        assert_eq!(normalize_plugin_control_request_namespace("").unwrap(), "host");
        assert_eq!(normalize_plugin_control_request_namespace(" Host ").unwrap(), "host");
        assert_eq!(normalize_plugin_control_request_namespace("Lab-1.x_y").unwrap(), "lab-1.x_y");
        for bad in ["a/b", "a*", "..", "a b", &"x".repeat(64)] {
            let err = normalize_plugin_control_request_namespace(bad).unwrap_err();
            assert_eq!(format!("{err:#}"), "namespace must be 1 to 63 lowercase letters, digits, dots, underscores or hyphens", "{bad}");
        }
    }
}
