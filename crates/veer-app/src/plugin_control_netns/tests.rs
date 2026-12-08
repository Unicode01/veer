//! Port of plugin_control_netns_test.go (JS test plugins through the test
//! engine, with the fake provider of test_support.rs), and the manifest
//! case of plugin_control_socket_test.go.

use std::sync::Arc;

use veer_gocompat::json::{self, GoSlice};

use super::test_support::PluginControlNetworkProviderTest;
use super::*;
use crate::model::{PluginCatalog, PluginControl, PluginManifest, PluginNetAccess};
use crate::plugin_control_runtime::pending::apply_plugin_runtime_snapshot;
use crate::plugin_control_runtime::test_support::*;
use crate::plugin_control_runtime::PluginControlManager;
use crate::plugin_manifest::normalize_plugin_manifest;
use crate::plugin_resource_ownership::{
    PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS, PLUGIN_OWNED_RESOURCE_TYPE_LINK, PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR, PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, PLUGIN_OWNED_RESOURCE_TYPE_RULE,
};

fn strings(values: &[&str]) -> GoSlice<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// Go TestNormalizePluginManifestRequiresScopedNamespaceProviderAccess.
#[test]
fn normalize_manifest_requires_scoped_namespace_provider_access() {
    let mut manifest = PluginManifest {
        api_version: "v1".into(),
        id: "netns_scope".into(),
        name: "Netns Scope".into(),
        version: "1.0.0".into(),
        kind: "control".into(),
        control: Some(Box::new(PluginControl { main: "control.js".into(), permissions: strings(&["net.namespace"]), ..Default::default() })),
        ..Default::default()
    };
    let err = normalize_plugin_manifest(&mut manifest.clone()).unwrap_err();
    assert!(format!("{err:#}").contains("namespace_access is required"), "missing namespace_access error = {err:#}");
    manifest.control.as_mut().unwrap().namespace_access = strings(&["veer-*"]);
    normalize_plugin_manifest(&mut manifest.clone()).unwrap_or_else(|err| panic!("valid namespace manifest: {err:#}"));
    {
        let control = manifest.control.as_mut().unwrap();
        control.permissions = strings(&["net.tuntap"]);
        control.net_access = vec![PluginNetAccess { interfaces: strings(&["tun*"]), operations: strings(&["tuntap"]), ..Default::default() }].into();
    }
    normalize_plugin_manifest(&mut manifest.clone()).unwrap_or_else(|err| panic!("valid TUN/TAP manifest: {err:#}"));
    manifest.control.as_mut().unwrap().net_access[0].operations = strings(&["link.read"]);
    let err = normalize_plugin_manifest(&mut manifest).unwrap_err();
    assert!(format!("{err:#}").contains("requires net.admin"), "cross-permission net_access error = {err:#}");
}

/// Go TestPluginManifestPersistentTCPPermission (plugin_control_socket_test.go).
#[test]
fn manifest_persistent_tcp_permission() {
    let mut manifest = PluginManifest {
        api_version: "v1".into(),
        id: "bgp_control".into(),
        name: "BGP Control".into(),
        version: "0.1.0".into(),
        kind: "control".into(),
        control: Some(Box::new(PluginControl {
            main: "control.js".into(),
            permissions: strings(&["net.tcp"]),
            net_access: vec![PluginNetAccess { interfaces: strings(&["veer*"]), operations: strings(&["tcp"]), ..Default::default() }].into(),
            ..Default::default()
        })),
        ..Default::default()
    };
    normalize_plugin_manifest(&mut manifest.clone()).unwrap_or_else(|err| panic!("net.tcp manifest: {err:#}"));
    manifest.control.as_mut().unwrap().permissions = strings(&["net.udp"]);
    let err = normalize_plugin_manifest(&mut manifest).unwrap_err();
    assert!(format!("{err:#}").contains("requires net.tcp permission"), "tcp without permission: {err:#}");
}

/// A reconciled runtime with the fake provider as its net admin (Go
/// `assertPluginReconcileSuccess` and `transactionPluginWithRuntimeSurfaceForTest`).
struct ProviderRuntime {
    _dir: TempDir,
    db: TestDb,
    rt: Arc<PluginControlManager>,
    plugin: crate::model::LoadedPlugin,
    provider: Arc<PluginControlNetworkProviderTest>,
}

impl ProviderRuntime {
    fn new(plugin_id: &str, manifest: &str, script: &str, provider: PluginControlNetworkProviderTest) -> ProviderRuntime {
        let dir = TempDir::new();
        write_test_plugin(&dir.0, plugin_id, manifest);
        write_plugin_control_script(&dir.0, plugin_id, script);
        let cfg = test_config(&dir.0);
        let db = open_test_db();
        let rt = new_test_runtime(&db, &cfg);
        let provider = Arc::new(provider);
        *rt.ext.net_admin.lock() = Some(provider.clone());
        let mut catalog: PluginCatalog = crate::plugin_runtime::load_plugin_catalog_with_state(Some(&cfg), Some(&db.db));
        let snapshot = rt.reconcile_catalog(&catalog);
        let state = snapshot.state_for(plugin_id).unwrap_or_else(|| panic!("no runtime state for {plugin_id}"));
        assert!(state.error.is_empty(), "plugin reconcile failed: {state:?}");
        apply_plugin_runtime_snapshot(&mut catalog, &rt.snapshot_state());
        let plugin = catalog.plugins.iter().find(|plugin| plugin.id() == plugin_id).cloned().unwrap_or_else(|| panic!("plugin {plugin_id} not found"));
        ProviderRuntime { _dir: dir, db, rt, plugin, provider }
    }
}

impl Drop for ProviderRuntime {
    fn drop(&mut self) {
        let _ = self.rt.close_runtime();
    }
}

/// Go TestPluginControlNamespaceAndTunTapLifecycle.
#[test]
fn namespace_and_tuntap_lifecycle() {
    let run = ProviderRuntime::new(
        "net_provider",
        r#"{
  "api_version":"v1","id":"net_provider","name":"Net Provider","version":"1.0.0","kind":"control",
  "control":{"main":"control.js","permissions":["plugin.register","net.namespace","net.tuntap"],
    "namespace_access":["veer-*"],
    "net_access":[{"interfaces":["tun*"],"operations":["tuntap"]}]}
}"#,
        r#"
plugin.action({id:"apply", runtime_update:"runtime_query"});
exports.onReconcile = function () {};
exports.onAction = function () {
  var ns = net.namespace.ensure({name:"veer-test", loopback_up:true});
  var device = net.tuntap.ensure({name:"tun0", namespace:"veer-test", mode:"tun", mtu:1400});
  var write = net.tuntap.write({name:"tun0", namespace:"veer-test", data:"45000014"});
  var read = net.tuntap.read({name:"tun0", namespace:"veer-test", timeout_ms:10});
  return {namespace:ns, device:device, write:write, read:read};
};"#,
        PluginControlNetworkProviderTest::new(),
    );
    let result = run.rt.query_action(&run.plugin, &run.plugin.actions[0], b"{}").unwrap();
    let encoded = String::from_utf8(json::marshal(&result).unwrap()).unwrap();
    assert!(encoded.contains(r#""data":"45000014""#) && encoded.contains(r#""bytes":4"#), "provider action result = {encoded}");
    assert!(encoded.contains(r#""identity":"7:100""#) && encoded.contains(r#""created":true"#) && encoded.contains(r#""owned":true"#), "namespace result = {encoded}");
    let owned = veer_store::get_plugin_owned_resources(&run.db.db, run.plugin.id()).unwrap();
    assert_eq!(owned.len(), 2, "owned provider resources = {owned:?}");
    let namespace = owned.iter().find(|item| item.resource_type == PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE).expect("namespace lease");
    assert_eq!(namespace.resource_key, "veer-test");
    let boot = plugin_ownership_boot_id();
    let boot_field = if boot.is_empty() { String::new() } else { format!(r#","boot_id":{}"#, veer_gocompat::fmt::quote(&boot)) };
    assert_eq!(namespace.metadata_json, format!(r#"{{"name":"veer-test","identity":{{"device":7,"inode":100}}{boot_field}}}"#));
    let device = owned.iter().find(|item| item.resource_type == PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP).expect("tuntap lease");
    assert_eq!(device.resource_key, "veer-test/tun0");
    assert_eq!(
        device.metadata_json,
        format!(r#"{{"name":"tun0","namespace":"veer-test","mode":"tun","ifindex":55,"namespace_identity":{{"device":7,"inode":100}}{boot_field}}}"#)
    );
    assert_eq!(run.provider.calls(), ["namespace.ensure:veer-test", "tuntap.ensure:veer-test/tun0", "tuntap.write:veer-test/tun0", "tuntap.read:veer-test/tun0"]);

    run.rt.reconcile_catalog(&PluginCatalog::default());
    let calls = run.provider.calls();
    assert!(calls.len() >= 2 && calls[calls.len() - 2..] == ["tuntap.close:veer-test/tun0", "namespace.delete:veer-test"], "cleanup calls = {calls:?}");
    let remaining = veer_store::get_plugin_owned_resources(&run.db.db, run.plugin.id()).unwrap();
    assert!(remaining.is_empty(), "remaining provider ownership = {remaining:?}");
}

/// Go TestPluginControlTunTapRejectsUndeclaredNamespaceBeforeProvider.
#[test]
fn tuntap_rejects_undeclared_namespace_before_provider() {
    let run = ProviderRuntime::new(
        "net_provider_denied",
        r#"{
  "api_version":"v1","id":"net_provider_denied","name":"Net Provider Denied","version":"1.0.0","kind":"control",
  "control":{"main":"control.js","permissions":["plugin.register","net.tuntap"],
    "namespace_access":["veer-ok"],
    "net_access":[{"interfaces":["tun*"],"operations":["tuntap"]}]}
}"#,
        r#"
plugin.action({id:"apply", runtime_update:"runtime_query"});
exports.onReconcile = function () {};
exports.onAction = function () { return net.tuntap.ensure({name:"tun0", namespace:"veer-denied", mode:"tun"}); };"#,
        PluginControlNetworkProviderTest::new(),
    );
    let err = run.rt.query_action(&run.plugin, &run.plugin.actions[0], b"{}").unwrap_err();
    assert!(format!("{err:#}").contains("namespace_access"), "namespace denial = {err:#}");
    assert!(run.provider.calls().is_empty(), "the denied request reached the provider: {:?}", run.provider.calls());
}

/// Go TestPluginControlScopedNamespaceNetAdminLifecycle.
#[test]
fn scoped_namespace_net_admin_lifecycle() {
    let provider = PluginControlNetworkProviderTest::new();
    provider.add_namespace("veer-test", 7, 101);
    let run = ProviderRuntime::new(
        "netns_admin",
        r#"{
  "api_version":"v1","id":"netns_admin","name":"Netns Admin","version":"1.0.0","kind":"control",
  "control":{"main":"control.js","permissions":["plugin.register","net.admin","net.namespace"],
    "namespace_access":["veer-test"],
    "net_access":[{"interfaces":["nsdummy0","eth0"],"operations":["link.create","link.read","addr.write","route.write","rule.write","neigh.write"]}]}
}"#,
        r#"
plugin.action({id:"apply", runtime_update:"runtime_apply"});
exports.onReconcile = function () {};
exports.onAction = function () {
  net.link.ensureDummy({namespace:"veer-test", name:"nsdummy0", mtu:1400, up:true});
  net.addr.replace({namespace:"veer-test", interface:"eth0", cidr:"192.0.2.1/24"});
  net.route.replace({namespace:"veer-test", dst:"198.51.100.0/24", dev:"eth0", table:100});
  net.rule.replace({namespace:"veer-test", family:"ipv4", priority:1000, table:100, iif:"eth0"});
  net.neigh.replace({namespace:"veer-test", interface:"eth0", ip:"192.0.2.2", mac:"02:00:00:00:00:02"});
};"#,
        provider,
    );
    run.rt.apply_action(&run.plugin, &run.plugin.actions[0], b"{}").unwrap();
    assert!(run.provider.active_ns.lock().unwrap().is_empty(), "provider namespace leaked after action: {:?}", run.provider.active_ns.lock().unwrap());
    let entered = run.provider.calls().iter().filter(|call| *call == "namespace.enter:veer-test").count();
    assert!(entered >= 10, "scoped operations did not consistently enter namespace: calls={:?}", run.provider.calls());
    let owned = veer_store::get_plugin_owned_resources(&run.db.db, run.plugin.id()).unwrap();
    assert!(owned.len() >= 5, "scoped owned resources = {owned:?}");
    for item in &owned {
        if [PLUGIN_OWNED_RESOURCE_TYPE_LINK, PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS, PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, PLUGIN_OWNED_RESOURCE_TYPE_RULE, PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR]
            .contains(&item.resource_type.as_str())
        {
            assert!(item.resource_key.starts_with("veer-test/"), "scoped resource key {:?} does not include namespace", item.resource_key);
        }
    }
    run.rt.reconcile_catalog(&PluginCatalog::default());
    let remaining = veer_store::get_plugin_owned_resources(&run.db.db, run.plugin.id()).unwrap();
    assert!(remaining.is_empty(), "remaining scoped ownership = {remaining:?}");
}

/// Go TestCleanupScopedNetworkLeaseSkipsReplacedNamespace.
#[test]
fn cleanup_scoped_network_lease_skips_replaced_namespace() {
    let db = open_test_db();
    let provider = PluginControlNetworkProviderTest::new();
    provider.add_namespace("veer-test", 7, 202);
    provider.inner.links.lock().unwrap().insert(
        "nsdummy0".into(),
        crate::plugin_control_net::PluginControlNetLinkInfo { name: "nsdummy0".into(), if_index: 44, kind: "dummy".into(), mac: "02:00:00:00:00:44".into(), ..Default::default() },
    );
    let metadata = crate::model::PluginOwnedLinkClaim {
        boot_id: plugin_ownership_boot_id(),
        namespace: "veer-test".into(),
        namespace_identity: crate::model::PluginControlNetNamespaceIdentity { device: 7, inode: 101 },
        name: "nsdummy0".into(),
        kind: "dummy".into(),
        if_index: 44,
        mac: "02:00:00:00:00:44".into(),
        ..Default::default()
    };
    veer_store::add_plugin_owned_resource(
        &db.db,
        &veer_store::PluginOwnedResource {
            plugin_id: "netns_owner".into(),
            resource_type: PLUGIN_OWNED_RESOURCE_TYPE_LINK.into(),
            resource_key: crate::plugin_resource_ownership::plugin_control_net_scoped_resource_key("veer-test", "nsdummy0"),
            metadata_json: String::from_utf8(json::marshal(&metadata).unwrap()).unwrap(),
            ..Default::default()
        },
    )
    .unwrap();
    let provider = Arc::new(provider);
    let admin: Arc<dyn crate::plugin_control_net::PluginControlNetAdmin> = provider.clone();
    crate::plugin_resource_ownership::cleanup_plugin_owned_resources(Some(&db.db), Some(&admin), "netns_owner").unwrap();
    for call in provider.calls().iter().chain(provider.admin_calls().iter()) {
        assert!(call != "delete:nsdummy0" && call != "namespace.enter:veer-test", "cleanup touched replacement namespace: {:?} {:?}", provider.calls(), provider.admin_calls());
    }
    let remaining = veer_store::get_plugin_owned_resources(&db.db, "netns_owner").unwrap();
    assert!(remaining.is_empty(), "replacement namespace lease was not retired: {remaining:?}");
}

/// Go TestPluginControlNetTransactionRejectsMixedNamespaces.
#[test]
fn net_transaction_rejects_mixed_namespaces() {
    let provider = PluginControlNetworkProviderTest::new();
    provider.add_namespace("veer-a", 7, 101);
    provider.add_namespace("veer-b", 7, 102);
    let run = ProviderRuntime::new(
        "netns_mixed_tx",
        r#"{
  "api_version":"v1","id":"netns_mixed_tx","name":"Netns Mixed Transaction","version":"1.0.0","kind":"control",
  "control":{"main":"control.js","permissions":["plugin.register","net.admin","net.namespace"],
    "namespace_access":["veer-a","veer-b"],
    "net_access":[{"interfaces":["eth0"],"operations":["route.write"]}]}
}"#,
        r#"
plugin.action({id:"apply", runtime_update:"runtime_apply"});
exports.onReconcile = function () {};
exports.onAction = function () {
  net.route.transaction([
    {op:"replace", request:{namespace:"veer-a", dst:"192.0.2.0/24", dev:"eth0", table:100}},
    {op:"replace", request:{namespace:"veer-b", dst:"198.51.100.0/24", dev:"eth0", table:100}}
  ]);
};"#,
        provider,
    );
    let err = run.rt.apply_action(&run.plugin, &run.plugin.actions[0], b"{}").unwrap_err();
    assert!(format!("{err:#}").contains("same namespace"), "mixed namespace transaction error = {err:#}");
    assert!(run.provider.calls().is_empty(), "the mixed namespace transaction reached the provider: {:?}", run.provider.calls());
}

/// The host methods' argument checks and results, on a host without a
/// runtime (the native call path), against the fake provider.
#[test]
fn host_methods_check_arguments_like_go() {
    let mut plugin = crate::model::LoadedPlugin::default();
    plugin.plugin_manifest_id = "probe".into();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl {
        main: "control.js".into(),
        permissions: strings(&["net.namespace", "net.tuntap"]),
        namespace_access: strings(&["lab*"]),
        net_access: vec![PluginNetAccess { interfaces: strings(&["tun*"]), operations: strings(&["tuntap"]), ..Default::default() }].into(),
        ..Default::default()
    }));
    let host = crate::plugin_control_runtime::PluginControlHost::new_unbound(plugin);
    host.install().unwrap();
    let db = open_test_db();
    host.set_db(Some(db.db.clone()));
    let provider = Arc::new(PluginControlNetworkProviderTest::new());
    host.state.lock().net_admin = Some(provider.clone());
    let call = |method: &str, args: &str| -> String {
        let arguments = match json::from_slice::<veer_gocompat::json::GoValue>(args.as_bytes()).unwrap() {
            veer_gocompat::json::GoValue::Array(items) => items,
            _ => Vec::new(),
        };
        match host.call_plugin_host_method(method, arguments) {
            Ok((_, true)) => "undefined".to_string(),
            Ok((value, false)) => String::from_utf8(json::marshal(&value).unwrap()).unwrap(),
            Err(err) => format!("error: {err:#}"),
        }
    };
    assert_eq!(call("net.namespace.get", "[]"), "error: name is required");
    assert_eq!(call("net.namespace.get", r#"["host"]"#), "error: net.namespace.get: host is reserved for the initial network namespace");
    assert_eq!(call("net.namespace.get", r#"["Bad Name"]"#), "error: net.namespace.get: namespace must be 1 to 63 lowercase letters, digits, dots, underscores or hyphens");
    assert_eq!(call("net.namespace.get", r#"["other"]"#), "error: net.namespace.get: namespace_access for other is not declared");
    assert_eq!(call("net.namespace.get", r#"["lab1"]"#), "null");
    assert_eq!(call("net.namespace.ensure", r#"[{"name":"lab1"}]"#), r#"{"created":true,"identity":"7:100","name":"lab1","owned":true}"#);
    assert_eq!(call("net.namespace.ensure", r#"[{"name":"lab1"}]"#), r#"{"created":false,"identity":"7:100","name":"lab1","owned":true}"#);
    assert_eq!(call("net.namespace.get", r#"["LAB1"]"#), r#"{"identity":"7:100","name":"lab1"}"#);
    assert_eq!(call("net.namespace.list", "[]"), r#"[{"identity":"7:100","name":"lab1"}]"#);
    assert_eq!(call("net.tuntap.ensure", r#"[{"name":"tun0","namespace":"lab1","mode":"tap","mtu":100}]"#), "error: net.tuntap.ensure: mtu must be between 576 and 65535");
    assert_eq!(call("net.tuntap.ensure", r#"[{"name":"tun0","namespace":"lab1","mode":"ppp"}]"#), "error: net.tuntap.ensure: mode must be tun or tap");
    assert_eq!(call("net.tuntap.ensure", r#"[{"name":"eth0","namespace":"lab1"}]"#), "error: net.tuntap.ensure: net_access operation tuntap on interface eth0 is not declared");
    assert_eq!(
        call("net.tuntap.ensure", r#"[{"name":"tun0","namespace":"lab1"}]"#),
        r#"{"created":true,"device":{"name":"tun0","namespace":"lab1","mode":"tun","ifindex":55,"mtu":1500,"up":true,"reads":0,"read_bytes":0,"writes":0,"write_bytes":0,"read_errors":0,"write_errors":0}}"#
    );
    assert_eq!(call("net.namespace.delete", r#"["lab1"]"#), "error: net.namespace.delete: close 1 owned TUN/TAP device(s) in namespace lab1 first");
    assert_eq!(call("net.tuntap.read", r#"[{"name":"tun0","namespace":"lab1","max_bytes":0}]"#), "error: net.tuntap.read: max_bytes must be between 1 and 65535");
    assert_eq!(call("net.tuntap.read", r#"[{"name":"tun0","namespace":"lab1","timeout_ms":15001}]"#), "error: net.tuntap.read: timeout_ms must be between 0 and 15000");
    assert_eq!(call("net.tuntap.read", r#"[{"name":"tun0","namespace":"lab1"}]"#), r#"{"bytes":4,"data":"45000014","timed_out":false}"#);
    assert_eq!(call("net.tuntap.write", r#"[{"name":"tun0","namespace":"lab1","data":"abc"}]"#), "error: net.tuntap.write: data must be non-empty even-length hex up to 65535 bytes");
    assert_eq!(call("net.tuntap.write", r#"[{"name":"tun0","namespace":"lab1","data":"zz"}]"#), "error: net.tuntap.write: data must be hexadecimal");
    assert_eq!(call("net.tuntap.write", r#"[{"name":"tun0","namespace":"lab1","packet":"0a0b"}]"#), r#"{"bytes":2}"#);
    assert_eq!(call("net.tuntap.read", r#"[{"name":"tun1","namespace":"lab1"}]"#), "error: net.tuntap.read: device lab1/tun1 is not owned by this plugin");
    assert!(call("net.tuntap.list", "[]").starts_with(r#"[{"name":"tun0","namespace":"lab1","mode":"tun""#));
    let owned = call("net.tuntap.owned", "[]");
    assert!(owned.starts_with(r#"[{"created_at":""#) && owned.contains(r#""key":"lab1/tun0""#) && owned.contains(r#""metadata":{"#), "{owned}");
    assert_eq!(call("net.tuntap.close", r#"[{"name":"tun0","namespace":"lab1"}]"#), "undefined");
    assert_eq!(call("net.namespace.release", r#"["lab2"]"#), "error: net.namespace.release: namespace is not owned by this plugin");
    assert_eq!(call("net.namespace.delete", r#"["lab1"]"#), "undefined");
    assert_eq!(call("net.namespace.owned", "[]"), "[]");
    assert_eq!(
        provider.calls(),
        ["namespace.ensure:lab1", "tuntap.ensure:lab1/tun0", "tuntap.read:lab1/tun0", "tuntap.write:lab1/tun0", "tuntap.close:lab1/tun0", "namespace.delete:lab1"]
    );
    host.state.lock().net_admin = Some(Arc::new(crate::plugin_control_net::test_support::PluginControlNetAdminTest::default()));
    assert_eq!(call("net.namespace.list", "[]"), "error: net.namespace.list: network provider is unavailable on this platform");
}

#[test]
fn namespace_names_and_identities_follow_go() {
    assert_eq!(validate_plugin_control_namespace_name(" Host ", true).unwrap(), "host");
    assert!(validate_plugin_control_namespace_name("a/b", false).is_err());
    assert!(validate_plugin_control_namespace_name("..", false).is_err());
    assert!(validate_plugin_control_namespace_name(&"a".repeat(64), false).is_err());
    assert_eq!(validate_plugin_control_namespace_name("veer-a_1.b", false).unwrap(), "veer-a_1.b");
    let id = |device, inode| PluginControlNetNamespaceIdentity { device, inode };
    assert!(plugin_control_namespace_identity_equal(&id(7, 1), &id(7, 1)));
    assert!(!plugin_control_namespace_identity_equal(&id(0, 0), &id(0, 0)), "unset identities are never equal");
    assert!(!plugin_control_namespace_identity_equal(&id(7, 1), &id(7, 2)));
    assert_eq!(plugin_control_tuntap_resource_key("", " tun0 "), "host/tun0");
}

/// Go TestPluginHostIsolationBrokersNamespaceAndTunTapWithoutFDs
/// (plugin_host_test.go): the host serves namespaces and TUN/TAP devices,
/// the plugin only sees packets.
#[test]
fn host_isolation_brokers_namespace_and_tuntap_without_fds() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "isolated_tuntap",
        r#"{
  "api_version":"v1",
  "id":"isolated_tuntap",
  "name":"Isolated TUN/TAP",
  "version":"1.0.0",
  "kind":"control",
  "stability":"lab",
  "actions":[{"id":"apply","runtime_update":"runtime_query"}],
  "control":{"main":"control.js","permissions":["net.namespace","net.tuntap"],
    "namespace_access":["veer-*"],
    "net_access":[{"interfaces":["tun*"],"operations":["tuntap"]}]}
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "isolated_tuntap",
        r#"
exports.onAction = function () {
  var ns = net.namespace.ensure({name:'veer-isolated'});
  var device = net.tuntap.ensure({name:'tun0', namespace:'veer-isolated', mode:'tun'});
  var packet = net.tuntap.read({name:'tun0', namespace:'veer-isolated', timeout_ms:10});
  return {namespace:ns, device:device, packet:packet};
};
"#,
    );
    let cfg = test_config(&dir.0);
    let plugin = load_test_plugin_by_id(&cfg, "isolated_tuntap");
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    *rt.ext.net_admin.lock() = Some(Arc::new(PluginControlNetworkProviderTest::new()));
    let result = rt.query_action(&plugin, &plugin.actions[0], b"{}");
    let _ = rt.close_runtime();
    let raw = String::from_utf8(json::marshal(&result.unwrap()).unwrap()).unwrap();
    for want in [r#""name":"veer-isolated""#, r#""name":"tun0""#, r#""data":"45000014""#] {
        assert!(raw.contains(want), "isolated provider result = {raw}, want {want}");
    }
}
