//! Test helpers of the ownership tests (Go's in plugin_resource_ownership_test.go,
//! plugin_bundled_repair_test.go and plugin_control_net_noop_test.go),
//! shared with the net journal tests that waited for the leases.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};

use anyhow::Result;

use crate::model::{
    PluginCatalog, PluginControlNetAddrRequest, PluginControlNetNeighRequest, PluginControlNetNeighState, PluginControlNetRouteRequest, PluginControlNetRouteState,
    PluginControlNetRuleRequest, PluginControlNetRuleState,
};
use crate::plugin_control_net::test_support::PluginControlNetAdminTest;
use crate::plugin_control_net::*;
use crate::plugin_control_runtime::test_support::{new_test_runtime, open_test_db, test_catalog, test_config, write_plugin_control_script, write_test_plugin, TempDir, TestDb};
use crate::plugin_control_runtime::PluginControlManager;
use crate::plugin_resource_migration::test_support::{assert_plugin_reconcile_success, transaction_plugin_with_runtime_surface_for_test};
use crate::plugin_resource_ownership::{plugin_control_net_neigh_lease_key, plugin_control_net_route_lease_key, plugin_control_net_rule_lease_key};

pub fn link(name: &str, if_index: i64, kind: &str, mtu: i64, mac: &str, up: bool, arp: bool) -> PluginControlNetLinkInfo {
    PluginControlNetLinkInfo { name: name.into(), if_index, kind: kind.into(), mtu, mac: mac.into(), up, arp, ..Default::default() }
}

/// Go `writeOwnedLinkPlugin`.
pub fn write_owned_link_plugin(dir: &Path, handler: &str) {
    write_test_plugin(
        dir,
        "owned_link_plugin",
        r#"{
  "api_version":"v1","id":"owned_link_plugin","name":"Owned Link Plugin","version":"1.0.0","kind":"control",
  "control":{
    "main":"control.js",
    "permissions":["plugin.register","net.admin"],
    "net_access":[{"interfaces":["veer*"],"operations":["link.create","link.delete","link.read"]}]
  }
}"#,
    );
    write_plugin_control_script(dir, "owned_link_plugin", &format!("\nplugin.action({{id:\"apply\", runtime_update:\"runtime_query\"}});\nexports.onReconcile = function () {{}};\n{handler}"));
}

/// Go `writeNetworkLeasePlugin`.
pub fn write_network_lease_plugin(dir: &Path, plugin_id: &str, handler: &str) {
    write_test_plugin(
        dir,
        plugin_id,
        &format!(
            r#"{{
  "api_version":"v1","id":"{plugin_id}","name":"Network Lease Plugin","version":"1.0.0","kind":"control",
  "control":{{
    "main":"control.js",
    "permissions":["plugin.register","net.admin"],
    "net_access":[
      {{"interfaces":["host*"],"operations":["addr.write","link.delete","link.master","link.offload","link.read","link.state","neigh.write","route.write","rule.write"]}},
      {{"interfaces":["br*"],"operations":["link.master","link.read"]}}
    ]
  }}
}}"#
        ),
    );
    write_plugin_control_script(dir, plugin_id, &format!("\nplugin.action({{id:\"apply\", runtime_update:\"runtime_query\"}});\nexports.onReconcile = function () {{}};\n{handler}"));
}

/// A runtime with the plugins of `dir` and `admin` as its net admin, one
/// plugin reconciled (Go `assertPluginReconcileSuccess`).
pub struct LeaseTestRuntime {
    _dir: TempDir,
    pub db: TestDb,
    pub rt: Arc<PluginControlManager>,
    pub catalog: PluginCatalog,
}

impl LeaseTestRuntime {
    pub fn new(dir: TempDir, admin: Arc<dyn PluginControlNetAdmin>, reconciled: &str) -> LeaseTestRuntime {
        Self::with_db(dir, open_test_db(), admin, reconciled)
    }

    pub fn with_db(dir: TempDir, db: TestDb, admin: Arc<dyn PluginControlNetAdmin>, reconciled: &str) -> LeaseTestRuntime {
        let cfg = test_config(&dir.0);
        let rt = new_test_runtime(&db, &cfg);
        *rt.ext.net_admin.lock() = Some(admin);
        let catalog = test_catalog(&cfg, Some(&db));
        assert_plugin_reconcile_success(&rt, &catalog, reconciled);
        LeaseTestRuntime { _dir: dir, db, rt, catalog }
    }

    /// Go `transactionPluginWithRuntimeSurfaceForTest`.
    pub fn plugin(&self, id: &str) -> crate::model::LoadedPlugin {
        transaction_plugin_with_runtime_surface_for_test(&self.rt, &self.catalog, id)
    }

    /// Go `QueryPluginAction(plugin, plugin.Actions[0], payload)`.
    pub fn query(&self, id: &str, payload: &str) -> Result<veer_gocompat::json::GoValue> {
        let plugin = self.plugin(id);
        self.rt.query_action(&plugin, &plugin.actions[0], payload.as_bytes())
    }

    pub fn owned(&self, id: &str) -> Vec<veer_store::PluginOwnedResource> {
        veer_store::get_plugin_owned_resources(&self.db.db, id).unwrap()
    }
}

impl Drop for LeaseTestRuntime {
    fn drop(&mut self) {
        let _ = self.rt.close_runtime();
    }
}

/// The recording admin with Go's test overrides:
/// - `lookup_only_links` (Go `ownedVethDeleteTestAdmin`): lookups see only
///   the links it holds, so deleted ones are absent;
/// - `delete_errors`: link deletes that fail, changeable during a test;
/// - `repair` (Go `bundledRepairNetAdmin`): a replace leaves the snapshot
///   the kernel then holds; snapshots a test can change.
pub struct WrappedNetAdmin {
    pub inner: PluginControlNetAdminTest,
    pub lookup_only_links: bool,
    pub delete_errors: StdMutex<BTreeMap<String, String>>,
    pub repair: bool,
    pub route_snapshots: StdMutex<BTreeMap<String, Vec<PluginControlNetRouteState>>>,
    pub rule_snapshots: StdMutex<BTreeMap<String, Vec<PluginControlNetRuleState>>>,
    pub neigh_snapshots: StdMutex<BTreeMap<String, Vec<PluginControlNetNeighState>>>,
}

impl WrappedNetAdmin {
    fn new(inner: PluginControlNetAdminTest, lookup_only_links: bool, repair: bool) -> WrappedNetAdmin {
        let route_snapshots = StdMutex::new(inner.route_snapshots.clone());
        let rule_snapshots = StdMutex::new(inner.rule_snapshots.clone());
        let neigh_snapshots = StdMutex::new(inner.neigh_snapshots.clone());
        WrappedNetAdmin { inner, lookup_only_links, delete_errors: StdMutex::new(BTreeMap::new()), repair, route_snapshots, rule_snapshots, neigh_snapshots }
    }

    /// Go `ownedVethDeleteTestAdmin`.
    pub fn owned_veth_delete(inner: PluginControlNetAdminTest) -> WrappedNetAdmin {
        WrappedNetAdmin::new(inner, true, false)
    }

    /// Go `bundledRepairNetAdmin`.
    pub fn bundled_repair(inner: PluginControlNetAdminTest) -> WrappedNetAdmin {
        WrappedNetAdmin::new(inner, false, true)
    }

    pub fn calls(&self) -> Vec<String> {
        self.inner.calls()
    }

    fn record(&self, call: String) {
        self.inner.calls.lock().unwrap().push(call);
    }
}

macro_rules! delegate {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        $(fn $name(&self, $($arg: $ty),*) -> $ret { self.inner.$name($($arg),*) })*
    };
}

impl PluginControlNetAdmin for WrappedNetAdmin {
    fn link_lookup(&self, name: &str) -> Result<(PluginControlNetLinkInfo, bool)> {
        if !self.lookup_only_links {
            return self.inner.link_lookup(name);
        }
        match self.inner.links.lock().unwrap().get(name) {
            Some(info) => Ok((info.clone(), true)),
            None => Ok((PluginControlNetLinkInfo::default(), false)),
        }
    }

    fn link_delete(&self, name: &str) -> Result<()> {
        if let Some(text) = self.delete_errors.lock().unwrap().get(name) {
            self.record(format!("delete:{name}"));
            return Err(anyhow::anyhow!("{text}"));
        }
        self.inner.link_delete(name)
    }

    fn route_snapshot(&self, req: &PluginControlNetRouteRequest) -> Result<Vec<PluginControlNetRouteState>> {
        let key = plugin_control_net_route_lease_key(req);
        self.record(format!("routeSnapshot:{key}"));
        Ok(self.route_snapshots.lock().unwrap().get(&key).cloned().unwrap_or_default())
    }

    fn route_replace(&self, req: &PluginControlNetRouteRequest) -> Result<()> {
        self.inner.route_replace(req)?;
        if self.repair {
            let state = PluginControlNetRouteState {
                namespace: req.namespace.clone(),
                dst: req.dst.clone(),
                gateway: req.gateway.clone(),
                dev: req.dev.clone(),
                dev_if_index: self.inner.link_info(&req.dev).if_index,
                src: req.src.clone(),
                table: req.table,
                metric: req.metric,
                scope: req.scope,
                ..Default::default()
            };
            self.route_snapshots.lock().unwrap().insert(plugin_control_net_route_lease_key(req), vec![state]);
        }
        Ok(())
    }

    fn rule_snapshot(&self, req: &PluginControlNetRuleRequest) -> Result<Vec<PluginControlNetRuleState>> {
        let key = plugin_control_net_rule_lease_key(req);
        self.record(format!("ruleSnapshot:{key}"));
        Ok(self.rule_snapshots.lock().unwrap().get(&key).cloned().unwrap_or_default())
    }

    fn rule_replace(&self, req: &PluginControlNetRuleRequest) -> Result<()> {
        self.inner.rule_replace(req)?;
        if self.repair {
            self.rule_snapshots.lock().unwrap().insert(plugin_control_net_rule_lease_key(req), vec![PluginControlNetRuleState { request: req.clone(), ..Default::default() }]);
        }
        Ok(())
    }

    fn neigh_snapshot(&self, req: &PluginControlNetNeighRequest) -> Result<Vec<PluginControlNetNeighState>> {
        let key = plugin_control_net_neigh_lease_key(req);
        self.record(format!("neighSnapshot:{key}"));
        Ok(self.neigh_snapshots.lock().unwrap().get(&key).cloned().unwrap_or_default())
    }

    fn neigh_replace(&self, req: &PluginControlNetNeighRequest) -> Result<()> {
        self.inner.neigh_replace(req)?;
        if self.repair {
            let state = PluginControlNetNeighState { request: req.clone(), link_if_index: self.inner.link_info(&req.interface).if_index, ..Default::default() };
            self.neigh_snapshots.lock().unwrap().insert(plugin_control_net_neigh_lease_key(req), vec![state]);
        }
        Ok(())
    }

    fn qdisc_admin(&self) -> Option<&dyn crate::plugin_control_net_qdisc::PluginControlNetQdiscAdmin> {
        self.inner.qdisc_admin()
    }

    delegate! {
        link_get(name: &str) -> Result<PluginControlNetLinkInfo>;
        link_list() -> Result<Vec<PluginControlNetLinkInfo>>;
        link_ensure_bridge(req: &PluginControlNetBridgeRequest) -> Result<PluginControlNetLinkInfo>;
        link_ensure_veth(req: &PluginControlNetVethRequest) -> Result<PluginControlNetVethResult>;
        link_ensure_dummy(req: &PluginControlNetDummyRequest) -> Result<PluginControlNetDummyResult>;
        link_ensure_helper_wan(req: &PluginControlNetDummyRequest) -> Result<PluginControlNetDummyResult>;
        link_ensure_macvlan(req: &PluginControlNetMacvlanRequest) -> Result<PluginControlNetMacvlanResult>;
        link_ensure_vlan(req: &PluginControlNetVLANRequest) -> Result<PluginControlNetVLANResult>;
        link_ensure_vrf(req: &PluginControlNetVRFRequest) -> Result<PluginControlNetVRFResult>;
        link_set_master(req: &PluginControlNetMasterRequest) -> Result<PluginControlNetLinkInfo>;
        link_clear_master(name: &str) -> Result<PluginControlNetLinkInfo>;
        link_set_up(name: &str, up: bool) -> Result<()>;
        link_set_mtu(name: &str, mtu: i64) -> Result<()>;
        link_set_arp(name: &str, enabled: bool) -> Result<PluginControlNetLinkInfo>;
        link_set_promiscuous(name: &str, enabled: bool) -> Result<PluginControlNetLinkInfo>;
        link_get_offloads(name: &str) -> Result<BTreeMap<String, bool>>;
        link_set_offloads(req: &PluginControlNetOffloadRequest) -> Result<()>;
        link_set_gso(req: &PluginControlNetGSORequest) -> Result<PluginControlNetLinkInfo>;
        addr_replace(req: &PluginControlNetAddrRequest) -> Result<()>;
        addr_delete(req: &PluginControlNetAddrRequest) -> Result<()>;
        route_restore(states: &[PluginControlNetRouteState]) -> Result<()>;
        route_delete(req: &PluginControlNetRouteRequest) -> Result<()>;
        rule_restore(states: &[PluginControlNetRuleState]) -> Result<()>;
        rule_delete(req: &PluginControlNetRuleRequest) -> Result<()>;
        neigh_restore(states: &[PluginControlNetNeighState]) -> Result<()>;
        neigh_delete(req: &PluginControlNetNeighRequest) -> Result<()>;
    }
}

/// Go `countPluginNetStoreWrites`: triggers count the rows written to the
/// recovery journal and the lease table; the returned function reads and
/// resets them.
#[cfg(feature = "store-sqlite")]
pub fn count_plugin_net_store_writes(db: &veer_store::Db) -> impl Fn() -> (i64, i64) + '_ {
    for statement in [
        "CREATE TABLE test_net_writes (journal INTEGER NOT NULL, leases INTEGER NOT NULL)",
        "INSERT INTO test_net_writes VALUES (0, 0)",
        "CREATE TRIGGER test_journal_insert AFTER INSERT ON plugin_net_transactions BEGIN UPDATE test_net_writes SET journal = journal + 1; END",
        "CREATE TRIGGER test_journal_update AFTER UPDATE ON plugin_net_transactions BEGIN UPDATE test_net_writes SET journal = journal + 1; END",
        "CREATE TRIGGER test_journal_delete AFTER DELETE ON plugin_net_transactions BEGIN UPDATE test_net_writes SET journal = journal + 1; END",
        "CREATE TRIGGER test_lease_insert AFTER INSERT ON plugin_owned_resources BEGIN UPDATE test_net_writes SET leases = leases + 1; END",
        "CREATE TRIGGER test_lease_update AFTER UPDATE ON plugin_owned_resources BEGIN UPDATE test_net_writes SET leases = leases + 1; END",
        "CREATE TRIGGER test_lease_delete AFTER DELETE ON plugin_owned_resources BEGIN UPDATE test_net_writes SET leases = leases + 1; END",
    ] {
        veer_store::RuleStore::exec(db, statement, &[]).unwrap_or_else(|err| panic!("{statement}: {err:#}"));
    }
    move || {
        let counts = veer_store::query_row(db, "SELECT journal, leases FROM test_net_writes", &[], |row| Ok((row.int64(0)?, row.int64(1)?))).unwrap();
        veer_store::RuleStore::exec(db, "UPDATE test_net_writes SET journal = 0, leases = 0", &[]).unwrap();
        counts
    }
}

/// Go `pluginNetMutationCalls`.
pub fn plugin_net_mutation_calls(calls: &[String]) -> Vec<String> {
    calls.iter().filter(|call| call.contains("Replace:") || call.contains("Delete:")).cloned().collect()
}
