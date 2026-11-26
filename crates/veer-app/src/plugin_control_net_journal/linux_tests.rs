//! Root tests of the journal against the kernel: the journal interop with
//! Go (tests/gocompat/plugin_control_net_journal_interop_test.go.txt; Go
//! and Rust write and recover each other's crashed transactions) and the
//! port of plugin_net_recovery_integration_linux_test.go.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use veer_sys::netlink;

use super::*;
use crate::db::init_db;
use crate::model::{
    PluginControlNetAddrRequest, PluginControlNetNamespaceIdentity, PluginControlNetNeighRequest, PluginControlNetRouteRequest, PluginControlNetRuleRequest,
    PluginOwnedNeighMutation, PluginOwnedRouteLinkIdentity, PluginOwnedRouteMutation, PluginOwnedRuleMutation,
};
use crate::plugin_control_net::pending::{
    plugin_control_net_neigh_lease_key, plugin_control_net_route_lease_key, plugin_control_net_rule_lease_key, PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR,
    PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, PLUGIN_OWNED_RESOURCE_TYPE_RULE,
};
use crate::plugin_control_net::{new_plugin_control_net_admin, PluginControlNetDummyRequest, PluginControlNetVethRequest, LINUX_INTERFACE_NAME_MAX_BYTES};
use crate::plugin_control_net_batch::{PluginControlNetNeighBatchItem, PluginControlNetRouteBatchItem, PluginControlNetRuleBatchItem};
use crate::plugin_control_net_scope::plugin_control_net_admin_in_namespace;
use crate::plugin_control_netns::PluginControlNetNamespaceRequest;
use crate::plugin_control_netns_linux::linux_plugin_run_in_namespace;
use crate::db::test_support::{open_test_db, TempDir};

/// A thread in a network namespace of its own (CLONE_NEWNET only), with
/// loopback up.
fn in_new_netns<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                #[allow(deprecated)]
                rustix::thread::unshare(rustix::thread::UnshareFlags::NEWNET).expect("unshare a network namespace (root?)");
                let lo = netlink::link_by_name("lo").expect("lo");
                netlink::link_set_up(&lo).expect("lo up");
                f()
            })
            .join()
            .expect("netns thread")
    })
}

// ---- the interop ----

const INTEROP_PLUGIN: &str = "interop_plugin";

#[derive(Clone)]
struct Scenario {
    name: String,
    kind: &'static str,
    variant: &'static str,
    link: String,
    ns: String,
    index: i64,
}

/// Go `riirInteropScenarios`.
fn scenarios() -> Vec<Scenario> {
    let mut out = Vec::new();
    let mut index = 0;
    for kind in ["route", "rule", "neighbor"] {
        for variant in ["new", "replace", "recreated", "namespace"] {
            out.push(Scenario {
                name: format!("{kind}/{variant}"),
                kind,
                variant,
                link: format!("rj{index}"),
                ns: if variant == "namespace" { "rjns".into() } else { String::new() },
                index,
            });
            index += 1;
        }
    }
    out
}

impl Scenario {
    fn route(&self) -> PluginControlNetRouteRequest {
        PluginControlNetRouteRequest {
            namespace: self.ns.clone(),
            dst: "198.51.100.0/24".into(),
            gateway: "192.0.2.2".into(),
            dev: self.link.clone(),
            table: 100 + self.index,
            ..Default::default()
        }
    }

    fn rule(&self) -> PluginControlNetRuleRequest {
        PluginControlNetRuleRequest {
            namespace: self.ns.clone(),
            family: "ipv4".into(),
            priority: 1000 + self.index,
            table: 100 + self.index,
            src: "192.0.2.0/24".into(),
            iif: self.link.clone(),
            ..Default::default()
        }
    }

    fn neigh(&self) -> PluginControlNetNeighRequest {
        PluginControlNetNeighRequest {
            namespace: self.ns.clone(),
            interface: self.link.clone(),
            ip: "192.0.2.9".into(),
            mac: "02:00:00:00:00:09".into(),
            state: "permanent".into(),
            ..Default::default()
        }
    }

    fn lease_ref(&self) -> (&'static str, String) {
        match self.kind {
            "route" => (PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, plugin_control_net_route_lease_key(&self.route())),
            "rule" => (PLUGIN_OWNED_RESOURCE_TYPE_RULE, plugin_control_net_rule_lease_key(&self.rule())),
            _ => (PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR, plugin_control_net_neigh_lease_key(&self.neigh())),
        }
    }

    fn admin(&self, base: &Arc<dyn PluginControlNetAdmin>) -> Result<Arc<dyn PluginControlNetAdmin>> {
        if self.ns.is_empty() {
            return Ok(base.clone());
        }
        plugin_control_net_admin_in_namespace(base.clone(), &self.ns)
    }
}

fn go_value<T: json::Marshal + ?Sized>(value: &T) -> serde_json::Value {
    serde_json::from_slice(&json::marshal(value).unwrap()).unwrap()
}

fn line(step: &str, scenario: Option<&str>, result: Option<serde_json::Value>, error: Option<String>) -> String {
    let mut map = serde_json::Map::new();
    map.insert("step".into(), step.into());
    if let Some(scenario) = scenario {
        map.insert("scenario".into(), scenario.into());
    }
    if let Some(result) = result {
        map.insert("result".into(), result);
    }
    if let Some(error) = error {
        map.insert("error".into(), error.into());
    }
    serde_json::Value::Object(map).to_string()
}

/// Go `riirInteropSnapshot`.
fn snapshot(base: &Arc<dyn PluginControlNetAdmin>, s: &Scenario) -> String {
    let admin = match s.admin(base) {
        Ok(admin) => admin,
        Err(err) => return line("kernel", Some(&s.name), None, Some(format!("{err:#}"))),
    };
    let value = match s.kind {
        "route" => admin.route_snapshot(&s.route()).map(|v| go_value(&GoSlice::from_vec(v))),
        "rule" => admin.rule_snapshot(&s.rule()).map(|v| go_value(&GoSlice::from_vec(v))),
        _ => admin.neigh_snapshot(&s.neigh()).map(|v| go_value(&GoSlice::from_vec(v))),
    };
    match value {
        Ok(value) => line("kernel", Some(&s.name), Some(value), None),
        Err(err) => line("kernel", Some(&s.name), None, Some(format!("{err:#}"))),
    }
}

/// Go `riirInteropWriteOne`: one transaction as the batch host methods run
/// it, stopped after the kernel change and the lease update.
fn write_one(db: &Db, base: &Arc<dyn PluginControlNetAdmin>, s: &Scenario) -> Result<()> {
    let mut namespace_id = PluginControlNetNamespaceIdentity::default();
    if !s.ns.is_empty() {
        let provider = base.network_provider().expect("the Linux admin is a provider");
        let ns = provider
            .namespace_ensure(&PluginControlNetNamespaceRequest { name: s.ns.clone(), loopback_up: true })
            .map_err(|err| anyhow!("ensure namespace: {err:#}"))?;
        namespace_id = ns.info.identity;
    }
    let admin = s.admin(base)?;
    let created = admin
        .link_ensure_dummy(&PluginControlNetDummyRequest { name: s.link.clone(), mtu: 1500, up: true, ..Default::default() })
        .map_err(|err| anyhow!("create link: {err:#}"))?;
    admin
        .addr_replace(&PluginControlNetAddrRequest { interface: s.link.clone(), cidr: "192.0.2.1/24".into(), ..Default::default() })
        .map_err(|err| anyhow!("add address: {err:#}"))?;
    let (resource_type, resource_key) = s.lease_ref();
    if s.variant == "replace" {
        let applied = match s.kind {
            "route" => admin.route_replace(&PluginControlNetRouteRequest { gateway: "192.0.2.3".into(), ..s.route() }),
            "rule" => admin.rule_replace(&s.rule()),
            _ => admin.neigh_replace(&PluginControlNetNeighRequest { mac: "02:00:00:00:00:08".into(), ..s.neigh() }),
        };
        applied.map_err(|err| anyhow!("apply original: {err:#}"))?;
        veer_store::add_plugin_owned_resource(
            db,
            &PluginOwnedResource {
                plugin_id: INTEROP_PLUGIN.into(),
                resource_type: resource_type.into(),
                resource_key: resource_key.clone(),
                metadata_json: r#"{"version":1,"state":"before"}"#.into(),
                ..Default::default()
            },
        )?;
    }
    let current: Vec<u8>;
    let applied = match s.kind {
        "route" => {
            let mut item = PluginControlNetRouteBatchItem { namespace_id, ..PluginControlNetRouteBatchItem::new(s.route(), true) };
            item.lease_before = capture_plugin_net_lease_snapshot(Some(db), INTEROP_PLUGIN, resource_type, &resource_key, &mut PluginOwnedRouteMutation::default())?;
            item.original = admin.route_snapshot(&item.request)?;
            item.links = capture_plugin_net_transaction_links(
                admin.as_ref(),
                &PluginNetTransactionEntry {
                    route_request: Some(Box::new(item.request.clone())),
                    route_original: GoSlice::from_vec(item.original.clone()),
                    ..Default::default()
                },
            )?;
            let mut record = begin_plugin_route_net_transaction(Some(db), INTEROP_PLUGIN, std::slice::from_ref(&item))?;
            mark_plugin_net_transaction_started(Some(db), &mut record, 1)?;
            current = json::marshal(&item.request)?;
            admin.route_replace(&item.request)
        }
        "rule" => {
            let mut item = PluginControlNetRuleBatchItem { namespace_id, ..PluginControlNetRuleBatchItem::new(s.rule(), true) };
            item.lease_before = capture_plugin_net_lease_snapshot(Some(db), INTEROP_PLUGIN, resource_type, &resource_key, &mut PluginOwnedRuleMutation::default())?;
            item.original = admin.rule_snapshot(&item.request)?;
            item.links = capture_plugin_net_transaction_links(
                admin.as_ref(),
                &PluginNetTransactionEntry {
                    rule_request: Some(Box::new(item.request.clone())),
                    rule_original: GoSlice::from_vec(item.original.clone()),
                    ..Default::default()
                },
            )?;
            let mut record = begin_plugin_rule_net_transaction(Some(db), INTEROP_PLUGIN, std::slice::from_ref(&item))?;
            mark_plugin_net_transaction_started(Some(db), &mut record, 1)?;
            current = json::marshal(&item.request)?;
            admin.rule_replace(&item.request)
        }
        _ => {
            let mut item = PluginControlNetNeighBatchItem { namespace_id, if_index: created.link.if_index, ..PluginControlNetNeighBatchItem::new(s.neigh(), true) };
            item.lease_before = capture_plugin_net_lease_snapshot(Some(db), INTEROP_PLUGIN, resource_type, &resource_key, &mut PluginOwnedNeighMutation::default())?;
            item.original = admin.neigh_snapshot(&item.request)?;
            item.links = capture_plugin_net_transaction_links(
                admin.as_ref(),
                &PluginNetTransactionEntry {
                    neigh_request: Some(Box::new(item.request.clone())),
                    neigh_original: GoSlice::from_vec(item.original.clone()),
                    ..Default::default()
                },
            )?;
            let mut record = begin_plugin_neigh_net_transaction(Some(db), INTEROP_PLUGIN, std::slice::from_ref(&item))?;
            mark_plugin_net_transaction_started(Some(db), &mut record, 1)?;
            current = json::marshal(&item.request)?;
            admin.neigh_replace(&item.request)
        }
    };
    applied.map_err(|err| anyhow!("apply: {err:#}"))?;
    // Go marshals a map: keys sorted.
    let metadata = format!(
        r#"{{"boot_id":{},"current":{},"current_present":true,"dev_ifindex":{},"version":1}}"#,
        String::from_utf8(json::marshal(&plugin_ownership_boot_id())?)?,
        String::from_utf8(current)?,
        created.link.if_index
    );
    if s.variant == "replace" {
        veer_store::update_plugin_owned_resource(db, INTEROP_PLUGIN, resource_type, &resource_key, &metadata)?;
    } else {
        veer_store::add_plugin_owned_resource(
            db,
            &PluginOwnedResource { plugin_id: INTEROP_PLUGIN.into(), resource_type: resource_type.into(), resource_key, metadata_json: metadata, ..Default::default() },
        )?;
    }
    if s.variant == "recreated" {
        admin.link_delete(&s.link)?;
        admin.link_ensure_dummy(&PluginControlNetDummyRequest { name: s.link.clone(), mtu: 1500, up: true, ..Default::default() })?;
    }
    Ok(())
}

/// Go `riirInteropTables`.
fn tables(db: &Db, out: &mut Vec<String>) {
    let rows: Vec<serde_json::Value> = veer_store::get_plugin_net_transactions(db)
        .unwrap()
        .into_iter()
        .map(|record| {
            serde_json::json!({"transaction_id": record.transaction_id, "plugin_id": record.plugin_id, "kind": record.kind, "state_json": record.state_json, "started_count": record.started_count})
        })
        .collect();
    out.push(line("rows", None, Some(rows.into()), None));
    let mut owned = veer_store::get_plugin_owned_resources(db, "").unwrap();
    owned.sort_by(|a, b| a.resource_type.cmp(&b.resource_type).then_with(|| a.resource_key.cmp(&b.resource_key)));
    let leases: Vec<serde_json::Value> = owned
        .into_iter()
        .map(|item| serde_json::json!({"plugin_id": item.plugin_id, "resource_type": item.resource_type, "resource_key": item.resource_key, "metadata_json": item.metadata_json}))
        .collect();
    out.push(line("leases", None, Some(leases.into()), None));
}

/// Go `TestRIIRNetJournalInterop`: one role over the database at `db_path`.
fn interop_run(mode: &str, db_path: &str) -> Vec<String> {
    let db = init_db(db_path).expect("init db");
    let base = new_plugin_control_net_admin();
    let mut out = Vec::new();
    match mode {
        "write" => {
            for s in scenarios() {
                let error = write_one(&db, &base, &s).err().map(|err| format!("{err:#}"));
                out.push(line("write", Some(&s.name), None, error));
            }
        }
        "recover" => {
            let error = recover_pending_plugin_net_transactions(Some(&db), Some(&base)).err().map(|err| format!("{err:#}"));
            out.push(line("recover", None, None, error));
        }
        other => panic!("unknown mode {other}"),
    }
    for s in scenarios() {
        out.push(snapshot(&base, &s));
    }
    tables(&db, &mut out);
    let _ = db.close();
    out
}

/// What differs between runs: transaction IDs, the random MACs of the
/// dummy links and the namespace's device and inode. The journal and
/// lease JSON is parsed so its contents are masked too.
fn mask_interop(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                match (key.as_str(), &*item) {
                    ("transaction_id", serde_json::Value::String(_)) => *item = "<tx>".into(),
                    ("state_json" | "metadata_json", serde_json::Value::String(text)) => {
                        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(text) {
                            *item = parsed;
                        }
                        mask_interop(item);
                    }
                    ("device" | "inode", serde_json::Value::Number(n)) if n.as_u64() != Some(0) => *item = "<ns>".into(),
                    _ => mask_interop(item),
                }
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(mask_interop),
        serde_json::Value::String(text) => {
            let is_mac = text.len() == 17 && text.split(':').count() == 6 && text.split(':').all(|part| part.len() == 2 && u8::from_str_radix(part, 16).is_ok());
            if is_mac && !text.starts_with("02:00:00:00:00:") {
                *text = "<mac>".into();
            }
        }
        _ => {}
    }
}

fn masked_lines(text: &str) -> Vec<serde_json::Value> {
    text.lines()
        .map(|raw| {
            let mut value: serde_json::Value = serde_json::from_str(raw).unwrap();
            mask_interop(&mut value);
            value
        })
        .collect()
}

/// Compares masked runs with the first; returns the differences.
fn compare_interop(files: &[(String, String)]) -> Vec<String> {
    let (first_name, first) = &files[0];
    let want = masked_lines(first);
    let mut mismatches = Vec::new();
    for (name, text) in &files[1..] {
        let got = masked_lines(text);
        if got.len() != want.len() {
            mismatches.push(format!("{name}: {} lines, {first_name}: {}", got.len(), want.len()));
            continue;
        }
        for (index, (a, b)) in want.iter().zip(got.iter()).enumerate() {
            if a != b {
                mismatches.push(format!("line {index}:\n  {first_name}: {a}\n  {name}: {b}"));
            }
        }
    }
    mismatches
}

/// The journal interop. `RIIR_JOURNAL_INTEROP=write|recover` with
/// `RIIR_JOURNAL_INTEROP_DB` and `RIIR_JOURNAL_INTEROP_OUT` plays one role
/// in the current network namespace, as the Go test does;
/// `RIIR_JOURNAL_INTEROP=compare` with `RIIR_JOURNAL_INTEROP_FILES`
/// (comma separated) compares masked runs with the first. Without the
/// variables it writes and recovers in a namespace of its own and checks
/// that recovery undid every transaction whose interface it could prove.
#[test]
#[ignore = "needs root: changes links, routes, rules and neighbours in network namespaces of its own (and /run/netns/rjns)"]
fn root_journal_interop() {
    match std::env::var("RIIR_JOURNAL_INTEROP").as_deref() {
        Ok("compare") => {
            let files: Vec<(String, String)> = std::env::var("RIIR_JOURNAL_INTEROP_FILES")
                .unwrap()
                .split(',')
                .map(|path| (path.to_string(), std::fs::read_to_string(path).unwrap()))
                .collect();
            let mismatches = compare_interop(&files);
            assert!(mismatches.is_empty(), "{} differences:\n{}", mismatches.len(), mismatches.join("\n"));
            eprintln!("{} interop runs match", files.len());
        }
        Ok(mode) => {
            let db_path = std::env::var("RIIR_JOURNAL_INTEROP_DB").unwrap();
            let out_path = std::env::var("RIIR_JOURNAL_INTEROP_OUT").unwrap();
            let lines = interop_run(mode, &db_path);
            std::fs::write(out_path, lines.join("\n") + "\n").unwrap();
        }
        Err(_) => {
            let dir = TempDir::new();
            let path = dir.join("interop.db");
            let (written, recovered) = in_new_netns(|| {
                let written = interop_run("write", &path);
                let recovered = interop_run("recover", &path);
                let base = new_plugin_control_net_admin();
                if let Some(provider) = base.network_provider() {
                    if let Ok((info, true)) = provider.namespace_lookup("rjns") {
                        let _ = provider.namespace_delete("rjns", &info.identity);
                    }
                }
                (written, recovered)
            });
            for raw in &written {
                assert!(!raw.contains("\"error\""), "write failed: {raw}");
            }
            assert_eq!(recovered[0], r#"{"step":"recover"}"#, "recovery failed");
            let recovered = masked_lines(&(recovered.join("\n") + "\n"));
            // Only the leases held before the replaced transactions are
            // left, as they were.
            let leases = recovered.last().unwrap()["result"].as_array().unwrap().clone();
            assert_eq!(leases.len(), 3, "leases after recovery: {leases:?}");
            for lease in &leases {
                assert_eq!(lease["metadata_json"], serde_json::json!({"version": 1, "state": "before"}), "lease after recovery: {lease}");
            }
            assert_eq!(recovered[recovered.len() - 2]["result"], serde_json::json!([]), "journals left behind");
            let by_scenario: BTreeMap<String, serde_json::Value> =
                recovered.iter().filter(|v| v["step"] == "kernel").map(|v| (v["scenario"].as_str().unwrap().to_string(), v["result"].clone())).collect();
            for s in scenarios() {
                let state = &by_scenario[&s.name];
                let entries = state.as_array().map(Vec::len).unwrap_or(0);
                // The plugin's change is gone everywhere; where it replaced
                // something, the original is back. (On the recreated
                // interface nothing was restored.)
                let expected = usize::from(s.variant == "replace");
                assert_eq!(entries, expected, "{}: {state}", s.name);
                if s.variant == "replace" && s.kind == "route" {
                    assert_eq!(state[0]["gateway"], "192.0.2.3", "{}: {state}", s.name);
                }
                if s.variant == "replace" && s.kind == "neighbor" {
                    assert_eq!(state[0]["request"]["mac"], "02:00:00:00:00:08", "{}: {state}", s.name);
                }
            }
        }
    }
}

// ---- plugin_net_recovery_integration_linux_test.go ----

fn integration_link_name(prefix: &str) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let suffix = format!("{:x}{}", std::process::id() % 0xfff, NEXT.fetch_add(1, Ordering::SeqCst));
    let mut name = format!("{prefix}{suffix}");
    name.truncate(LINUX_INTERFACE_NAME_MAX_BYTES);
    name
}

/// Go `assertPluginNetPolicyTransactionState`.
fn assert_policy_state(
    admin: &dyn PluginControlNetAdmin,
    route: &PluginControlNetRouteRequest,
    rule: &PluginControlNetRuleRequest,
    neighbor: &PluginControlNetNeighRequest,
    present: bool,
) {
    let want = usize::from(present);
    let routes = admin.route_snapshot(route);
    assert!(routes.as_ref().is_ok_and(|v| v.len() == want), "route state = {routes:?}, want {want}");
    let rules = admin.rule_snapshot(rule);
    assert!(rules.as_ref().is_ok_and(|v| v.len() == want), "rule state = {rules:?}, want {want}");
    let neighbors = admin.neigh_snapshot(neighbor);
    assert!(neighbors.as_ref().is_ok_and(|v| v.len() == want), "neighbor state = {neighbors:?}, want {want}");
}

/// Deletes the named namespace when dropped.
struct DeleteNamespace(Arc<dyn PluginControlNetAdmin>, String, PluginControlNetNamespaceIdentity);

impl Drop for DeleteNamespace {
    fn drop(&mut self) {
        if let Some(provider) = self.0.network_provider() {
            let _ = provider.namespace_delete(&self.1, &self.2);
        }
    }
}

/// Go `TestPluginNetRecoveryInterfaceFaultsLinuxIntegration`: crashed
/// route, rule and neighbour transactions on an interface that went down,
/// changed MTU and address, was removed or recreated are recovered while
/// healthy TCP and UDP long flows over other plugin state keep running.
#[test]
#[ignore = "needs root: builds a topology in network namespaces of its own (and /run/netns)"]
fn root_plugin_net_recovery_interface_faults() {
    in_new_netns(recovery_interface_faults);
}

fn recovery_interface_faults() {
    let base = new_plugin_control_net_admin();
    let provider = base.network_provider().expect("the Linux admin is a provider");
    let ns_name = integration_link_name("vrns");
    let ns = provider.namespace_ensure(&PluginControlNetNamespaceRequest { name: ns_name.clone(), loopback_up: true }).unwrap();
    let _delete_namespace = DeleteNamespace(base.clone(), ns_name.clone(), ns.info.identity.clone());
    let (host, peer) = (integration_link_name("vrh"), integration_link_name("vrp"));
    let veth = base.link_ensure_veth(&PluginControlNetVethRequest { host: host.clone(), peer: peer.clone(), up: true, ..Default::default() }).unwrap();
    let peer_link = netlink::link_by_name(&peer).unwrap();
    let handle = netlink::netns::get_from_name(&ns_name).unwrap();
    netlink::link_set_ns_fd(&peer_link, handle.fd()).unwrap();
    drop(handle);
    base.addr_replace(&PluginControlNetAddrRequest { interface: host.clone(), cidr: "198.18.42.1/32".into(), ..Default::default() }).unwrap();
    let table = 27000;
    let healthy_route = PluginControlNetRouteRequest { dst: "198.18.42.2/32".into(), dev: host.clone(), table, scope: 253, ..Default::default() };
    let healthy_rule = PluginControlNetRuleRequest { family: "ipv4".into(), priority: table, table, dst: "198.18.42.2/32".into(), ..Default::default() };
    let healthy_neigh = PluginControlNetNeighRequest {
        interface: host.clone(),
        ip: "198.18.42.2".into(),
        mac: veth.peer.mac.clone(),
        state: "permanent".into(),
        ..Default::default()
    };
    base.route_replace(&healthy_route).unwrap();
    base.rule_replace(&healthy_rule).unwrap();
    base.neigh_replace(&healthy_neigh).unwrap();
    let mut listeners: Option<(TcpListener, UdpSocket)> = None;
    linux_plugin_run_in_namespace(&ns_name, &mut || {
        base.addr_replace(&PluginControlNetAddrRequest { interface: peer.clone(), cidr: "198.18.42.2/32".into(), ..Default::default() })?;
        base.link_set_up(&peer, true)?;
        base.route_replace(&PluginControlNetRouteRequest { dst: "198.18.42.1/32".into(), dev: peer.clone(), scope: 253, ..Default::default() })?;
        base.neigh_replace(&PluginControlNetNeighRequest {
            interface: peer.clone(),
            ip: "198.18.42.1".into(),
            mac: veth.host.mac.clone(),
            state: "permanent".into(),
            ..Default::default()
        })?;
        listeners = Some((TcpListener::bind("198.18.42.2:0")?, UdpSocket::bind("198.18.42.2:0")?));
        Ok(())
    })
    .unwrap();
    let (tcp_listener, udp_listener) = listeners.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let udp_addr = udp_listener.local_addr().unwrap();
    udp_listener.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let exchanges = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let Ok((mut conn, _)) = tcp_listener.accept() else { return };
            let mut buf = [0u8; 256];
            while let Ok(n) = conn.read(&mut buf) {
                if n == 0 || conn.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
        });
        let udp_server = &udp_listener;
        let stop_ref = &stop;
        scope.spawn(move || {
            let mut buf = [0u8; 256];
            while !stop_ref.load(Ordering::SeqCst) {
                if let Ok((n, addr)) = udp_server.recv_from(&mut buf) {
                    if udp_server.send_to(&buf[..n], addr).is_err() {
                        return;
                    }
                }
            }
        });
        let mut tcp = TcpStream::connect_timeout(&tcp_addr, Duration::from_secs(2)).unwrap();
        let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
        udp.connect(udp_addr).unwrap();
        let exchanges_ref = &exchanges;
        let flows = scope.spawn(move || -> Result<()> {
            let payload = b"healthy-plugin-long-flow";
            let mut buf = vec![0u8; payload.len()];
            while !stop_ref.load(Ordering::SeqCst) {
                tcp.set_read_timeout(Some(Duration::from_secs(2)))?;
                tcp.set_write_timeout(Some(Duration::from_secs(2)))?;
                tcp.write_all(payload)?;
                tcp.read_exact(&mut buf)?;
                if buf != payload {
                    return Err(anyhow!("corrupt echo"));
                }
                udp.set_read_timeout(Some(Duration::from_secs(2)))?;
                udp.send(payload)?;
                let n = udp.recv(&mut buf)?;
                if buf[..n] != payload[..] {
                    return Err(anyhow!("corrupt echo"));
                }
                exchanges_ref.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(1));
            }
            // Closing the client ends the TCP echo thread.
            drop(tcp);
            Ok(())
        });
        let assert_healthy = || {
            let before = exchanges.load(Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_secs(3);
            while exchanges.load(Ordering::SeqCst) <= before && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(exchanges.load(Ordering::SeqCst) > before, "healthy long flows stopped making progress");
            assert_policy_state(base.as_ref(), &healthy_route, &healthy_rule, &healthy_neigh, true);
        };
        assert_healthy();
        for kind in ["route", "rule", "neighbor"] {
            for scenario in ["down", "mtu_address_change", "removed", "recreated"] {
                recovery_fault_case(&base, table, kind, scenario);
                assert_healthy();
            }
        }
        stop.store(true, Ordering::SeqCst);
        let flow_result = flows.join().expect("flow thread");
        assert!(flow_result.is_ok(), "healthy TCP/UDP flow interrupted: {flow_result:?}");
        eprintln!("healthy TCP and UDP long connections completed {} paired exchanges during interface faults", exchanges.load(Ordering::SeqCst));
    });
}

/// One subtest of the Go test: a crashed transaction of `kind` on an
/// interface that then suffers `scenario`, recovered at startup.
fn recovery_fault_case(base: &Arc<dyn PluginControlNetAdmin>, table: i64, kind: &str, scenario: &str) {
    let name = integration_link_name("vrbad");
    let created = base.link_ensure_dummy(&PluginControlNetDummyRequest { name: name.clone(), mtu: 1500, up: true, ..Default::default() }).unwrap();
    let link = created.link;
    let db = open_test_db();
    let mut entry = PluginNetTransactionEntry {
        present: true,
        link_identities: GoSlice::from_vec(vec![PluginNetTransactionLinkIdentity { name: name.clone(), if_index: link.if_index, kind: link.kind.clone(), mac: link.mac.clone() }]),
        ..Default::default()
    };
    let mut metadata = serde_json::Map::new();
    metadata.insert("version".into(), 1.into());
    metadata.insert("boot_id".into(), plugin_ownership_boot_id().into());
    metadata.insert("dev_ifindex".into(), link.if_index.into());
    let mut rule_cleanup = None;
    match kind {
        "route" => {
            let req = PluginControlNetRouteRequest { dst: "203.0.113.0/24".into(), dev: name.clone(), table: table + 1, ..Default::default() };
            entry.resource_type = PLUGIN_OWNED_RESOURCE_TYPE_ROUTE.into();
            entry.resource_key = plugin_control_net_route_lease_key(&req);
            metadata.insert("current".into(), go_value(&req));
            entry.route_request = Some(Box::new(req.clone()));
            base.route_replace(&req).unwrap();
        }
        "rule" => {
            // Same priority as the healthy rule, with a distinct selector
            // and table.
            let req = PluginControlNetRuleRequest {
                family: "ipv4".into(),
                priority: table,
                table: table + 1,
                dst: "203.0.113.0/24".into(),
                iif: name.clone(),
                ..Default::default()
            };
            entry.resource_type = PLUGIN_OWNED_RESOURCE_TYPE_RULE.into();
            entry.resource_key = plugin_control_net_rule_lease_key(&req);
            metadata.insert("current".into(), go_value(&req));
            let identities = vec![PluginOwnedRouteLinkIdentity { dev: name.clone(), if_index: link.if_index, kind: link.kind.clone(), mac: link.mac.clone() }];
            metadata.insert("link_identities".into(), go_value(&GoSlice::from_vec(identities)));
            entry.rule_request = Some(Box::new(req.clone()));
            rule_cleanup = Some(req.clone());
            base.rule_replace(&req).unwrap();
        }
        _ => {
            let req = PluginControlNetNeighRequest {
                interface: name.clone(),
                ip: "192.0.2.9".into(),
                mac: "02:00:00:00:00:09".into(),
                state: "permanent".into(),
                ..Default::default()
            };
            entry.resource_type = PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR.into();
            entry.resource_key = plugin_control_net_neigh_lease_key(&req);
            metadata.insert("current".into(), go_value(&req));
            entry.neigh_request = Some(Box::new(req.clone()));
            base.neigh_replace(&req).unwrap();
        }
    }
    metadata.insert("current_present".into(), true.into());
    let state = marshal_text(&PluginNetTransactionState {
        version: PLUGIN_NET_TRANSACTION_JOURNAL_VERSION,
        boot_id: plugin_ownership_boot_id(),
        entries: GoSlice::from_vec(vec![entry.clone()]),
    })
    .unwrap();
    veer_store::add_plugin_net_transaction(
        &db.db,
        &PluginNetTransaction { transaction_id: kind.into(), plugin_id: "bad".into(), kind: kind.into(), state_json: state, started_count: 1, ..Default::default() },
    )
    .unwrap();
    veer_store::add_plugin_owned_resource(
        &db.db,
        &PluginOwnedResource {
            plugin_id: "bad".into(),
            resource_type: entry.resource_type.clone(),
            resource_key: entry.resource_key.clone(),
            metadata_json: serde_json::Value::Object(metadata).to_string(),
            ..Default::default()
        },
    )
    .unwrap();
    match scenario {
        "down" => base.link_set_up(&name, false).unwrap(),
        "mtu_address_change" => {
            base.link_set_mtu(&name, 1300).unwrap();
            base.addr_replace(&PluginControlNetAddrRequest { interface: name.clone(), cidr: "192.0.2.1/24".into(), ..Default::default() }).unwrap();
        }
        _ => {
            base.link_delete(&name).unwrap();
            if scenario == "recreated" {
                base.link_ensure_dummy(&PluginControlNetDummyRequest { name: name.clone(), mtu: 1400, up: true, ..Default::default() }).unwrap();
            }
        }
    }
    recover_pending_plugin_net_transactions(Some(&db.db), Some(base)).unwrap_or_else(|err| panic!("{kind}/{scenario}: {err:#}"));
    let left = veer_store::get_plugin_net_transactions(&db.db).unwrap();
    assert!(left.is_empty(), "{kind}/{scenario}: journals left: {left:?}");
    if let Some(req) = &rule_cleanup {
        let rules = base.rule_snapshot(req);
        assert!(rules.as_ref().is_ok_and(Vec::is_empty), "{kind}/{scenario}: stale rule leaked: {rules:?}");
        let _ = base.rule_delete(req);
    }
    if let Ok(existing) = netlink::link_by_name(&name) {
        let _ = netlink::link_del(&existing);
    }
}
