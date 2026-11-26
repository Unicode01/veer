//! Ports of plugin_control_net_test.go, plugin_control_net_batch_test.go,
//! plugin_control_net_multipath_test.go and the net admin cases of
//! plugin_runtime_test.go (JS test plugins through the test engine, the
//! recording admin of test_support).
//!
//! The cases that create links, take leases or write the transaction
//! journal are ported whole and ignored until the ownership layer (3c-8,
//! plugin_resource_ownership.go) and the journal (3c-7,
//! plugin_control_net_journal.go) land: their claims are stubs here.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex as StdMutex};

use anyhow::Result;
use veer_gocompat::json::{self, GoValue};

use super::pending::*;
use super::test_support::*;
use super::*;
use crate::model::{LoadedPlugin, PluginCatalog, PluginControlNetRouteNexthopState, PluginOwnedRouteMutation};
use crate::plugin_control_runtime::pending::apply_plugin_runtime_snapshot;
use crate::plugin_control_runtime::test_support::*;
use crate::plugin_control_runtime::{new_plugin_control_manager, PluginControlControllers, PluginControlManager, PluginEBPFMapController};

fn err_text(err: &anyhow::Error) -> String {
    format!("{err:#}")
}

fn link(name: &str, if_index: i64) -> PluginControlNetLinkInfo {
    PluginControlNetLinkInfo { name: name.into(), if_index, kind: "device".into(), mtu: 1500, up: true, arp: true, ..Default::default() }
}

/// Go `parsePluginControlOffloadFeatures` (plugin_control_net_test.go):
/// the legacy group states of `ethtool -k` output.
pub(crate) fn parse_plugin_control_offload_features(output: &str) -> BTreeMap<String, bool> {
    let aliases = [
        ("rx-checksumming", "rx"),
        ("tx-checksumming", "tx"),
        ("scatter-gather", "sg"),
        ("tcp-segmentation-offload", "tso"),
        ("udp-fragmentation-offload", "ufo"),
        ("generic-segmentation-offload", "gso"),
        ("generic-receive-offload", "gro"),
        ("large-receive-offload", "lro"),
    ];
    let mut out = BTreeMap::new();
    for line in output.split('\n') {
        let Some((name, state)) = line.trim().split_once(':') else { continue };
        let Some((_, feature)) = aliases.iter().find(|(alias, _)| *alias == name.trim().to_lowercase()) else { continue };
        let state = state.trim().to_lowercase();
        match state.split_whitespace().next() {
            Some("on") => out.insert(feature.to_string(), true),
            Some("off") => out.insert(feature.to_string(), false),
            _ => continue,
        };
    }
    out
}

// ---- plugin_control_net_test.go ----

/// Go TestPluginControlNetLinkInfoPreservesOwnershipAndTUNCapabilities.
#[test]
fn link_info_preserves_ownership_and_tun_capabilities() {
    let info = PluginControlNetLinkInfo {
        name: "tun0".into(),
        alias: "veer:vpn_core:default".into(),
        kind: "tuntap".into(),
        tun_mode: "tun".into(),
        tun_vnet_header: true,
        ..Default::default()
    };
    let GoValue::Object(got) = plugin_control_net_link_info_map(&info) else { panic!("not a map") };
    assert_eq!(got["alias"].as_str(), Some(info.alias.as_str()));
    assert_eq!(got["tun_mode"].as_str(), Some("tun"));
    assert_eq!(got["tun_vnet_hdr"].as_bool(), Some(true));
}

/// Go TestParsePluginControlOffloadFeatures.
#[test]
fn parse_offload_features() {
    let features = parse_plugin_control_offload_features(
        "Features for eth0:\nrx-checksumming: on\ntx-checksumming: off [fixed]\nscatter-gather: on\ntcp-segmentation-offload: on\nudp-fragmentation-offload: off [fixed]\ngeneric-segmentation-offload: on\ngeneric-receive-offload: off\nlarge-receive-offload: off [fixed]\n\ttx-scatter-gather: on\n",
    );
    let want: BTreeMap<String, bool> =
        [("rx", true), ("tx", false), ("sg", true), ("tso", true), ("ufo", false), ("gso", true), ("gro", false), ("lro", false)]
            .into_iter()
            .map(|(name, on)| (name.to_string(), on))
            .collect();
    assert_eq!(features, want);
}

/// The link map's JSON, as a native plugin receives it: every field, an
/// empty address list as null, statistics only when known.
#[test]
fn link_info_map_json() {
    let mut info = link("eth0", 7);
    info.mac = "02:00:00:00:00:01".into();
    let json = String::from_utf8(json::marshal(&plugin_control_net_link_info_map(&info)).unwrap()).unwrap();
    assert_eq!(
        json,
        r#"{"addresses":null,"alias":"","arp":true,"created":false,"gso_max_segs":0,"gso_max_size":0,"ifindex":7,"kind":"device","mac":"02:00:00:00:00:01","master_ifindex":0,"master_name":"","mtu":1500,"name":"eth0","namespace":"host","oper_state":"","parent":"","peer_ifindex":0,"peer_name":"","promiscuous":false,"tun_mode":"","tun_vnet_hdr":false,"up":true,"vlan_id":0,"vlan_protocol":"","vrf_table":0}"#
    );
    info.addresses = vec!["192.0.2.1/24".into()];
    info.statistics = Some(PluginControlNetLinkStatistics { rx_bytes: u64::MAX, ..Default::default() });
    let json = String::from_utf8(json::marshal(&plugin_control_net_link_info_map(&info)).unwrap()).unwrap();
    assert!(json.contains(r#""addresses":["192.0.2.1/24"]"#), "{json}");
    assert!(json.contains(r#""statistics":{"rx_bytes":18446744073709551615,"rx_dropped":0"#), "{json}");
}

// ---- plugin_runtime_test.go: TestNormalizePluginControlUnicastMAC ----

#[test]
fn normalize_unicast_mac() {
    let cases = [
        ("02-11-22-33-44-55", Ok("02:11:22:33:44:55")),
        ("00:11:22:33:44:55", Ok("00:11:22:33:44:55")),
        ("01:00:5e:00:00:01", Err("unicast")),
        ("ff:ff:ff:ff:ff:ff", Err("unicast")),
        ("00:00:00:00:00:00", Err("all zero")),
        ("not-a-mac", Err("6-byte")),
    ];
    for (input, want) in cases {
        match (normalize_plugin_control_unicast_mac(input), want) {
            (Ok(got), Ok(want)) => assert_eq!(got, want, "{input}"),
            (Err(err), Err(want)) => assert!(err_text(&err).contains(want), "{input}: {err:#}"),
            (got, want) => panic!("normalizePluginControlUnicastMAC({input:?}) = {got:?}, want {want:?}"),
        }
    }
}

// ---- the JS plugin harness ----

struct NetPlugin {
    _dir: TempDir,
    db: TestDb,
    rt: Arc<PluginControlManager>,
    plugin: LoadedPlugin,
    admin: Arc<PluginControlNetAdminTest>,
}

impl NetPlugin {
    fn new(manifest: &str, source: &str, admin: PluginControlNetAdminTest) -> NetPlugin {
        let dir = TempDir::new();
        write_test_plugin(&dir.0, "control_plugin", manifest);
        write_plugin_control_script(&dir.0, "control_plugin", source);
        let cfg = test_config(&dir.0);
        let plugin = load_seeded_test_plugin(&cfg);
        let db = open_test_db();
        // The events resource's schema state (its migration is 3c-8's).
        seed_plugin_resource_schemas(&db, &[("control_plugin", "events")]);
        let rt = new_test_runtime(&db, &cfg);
        let admin = Arc::new(admin);
        *rt.ext.net_admin.lock() = Some(admin.clone());
        NetPlugin { _dir: dir, db, rt, plugin, admin }
    }

    fn apply(&self) -> Result<()> {
        self.rt.apply_action(&self.plugin, &self.plugin.actions[0], b"{}")
    }

    fn record(&self, key: &str) -> String {
        veer_store::get_plugin_record(&self.db.db, "control_plugin", "events", key).unwrap_or_else(|err| panic!("GetPluginRecord(events/{key}) error = {err:#}")).data_json
    }
}

/// Go `loadTestPluginByID` for a plugin that may declare the `events`
/// resource: the throwaway database has its schema state (the first
/// resource migration is 3c-8's).
fn load_seeded_test_plugin(cfg: &Arc<crate::model::Config>) -> LoadedPlugin {
    let mut catalog = crate::plugin_runtime::load_plugin_catalog(Some(cfg));
    let db = open_test_db();
    seed_plugin_resource_schemas(&db, &[("control_plugin", "events")]);
    let rt = new_test_runtime(&db, cfg);
    let snapshot = rt.reconcile_catalog(&catalog);
    let _ = rt.close_runtime();
    apply_plugin_runtime_snapshot(&mut catalog, &snapshot);
    let plugin = catalog.plugins.iter().find(|plugin| plugin.id() == "control_plugin").cloned().expect("control_plugin in the catalog");
    assert_eq!(plugin.status, "active", "control_plugin status = {} error={}", plugin.status, plugin.error);
    plugin
}

impl Drop for NetPlugin {
    fn drop(&mut self) {
        let _ = self.rt.close_runtime();
    }
}

fn assert_contains_all(data: &str, wants: &[&str]) {
    for want in wants {
        assert!(data.contains(want), "data = {data}, want {want}");
    }
}

fn manifest(resources: bool, permissions: &str, net_access: &str) -> String {
    let resources = if resources { r#""resources": [{"id": "events", "methods": ["get", "create", "update"]}],"# } else { "" };
    format!(
        r#"{{
  "api_version": "v1",
  "id": "control_plugin",
  "name": "Control Plugin",
  "version": "0.1.0",
  "kind": "control",
  {resources}
  "actions": [{{"id": "apply", "runtime_update": "runtime_apply"}}],
  "control": {{
    "main": "control.js",
    "permissions": {permissions}{net_access}
  }}
}}"#
    )
}

fn veer_link_create() -> String {
    manifest(false, r#"["net.admin"]"#, r#", "net_access": [{"interfaces": ["veer*"], "operations": ["link.create"]}]"#)
}

/// Go TestPluginGojaControlNetAdminAPIUsesHostController.
#[test]
#[ignore = "RIIR-NEEDS(3c-8, 3c-7): link ownership claims (plugin_resource_ownership.go) and the route/rule/neighbour journal (plugin_control_net_journal.go)"]
fn net_admin_api_uses_host_controller() {
    let net_access = r#", "net_access": [{
      "interfaces": ["br*"],
      "operations": ["link.create", "link.master"]
    }, {
      "interfaces": ["veer*"],
      "operations": ["addr.write", "link.create", "link.master", "link.offload", "link.read", "link.state", "route.write"]
    }, {
      "interfaces": ["eth*"],
      "operations": ["link.read", "neigh.write", "rule.write"]
    }]"#;
    let js = NetPlugin::new(
        &manifest(true, r#"["resource", "net.admin"]"#, net_access),
        r#"
exports.onAction = function () {
  var bridge = net.link.ensureBridge({name: 'brlan0', mtu: 1500, up: true});
  var pair = net.link.ensureVeth({host: 'veerlocal0', peer: 'veervtap0', mtu: 1492, up: true});
  var dummy = net.link.ensureDummy({name: 'veerdummy0', mtu: 1492, up: true});
  var macvlan = net.link.ensureMacvlan({name: 'veerppp0', parent: 'eth0', mode: 'bridge', mac: '02:00:00:00:30:01', mtu: 1492, up: true});
  var vlan = net.link.ensureVLAN({name: 'veervlan0', parent: 'eth0', vlan_id: 120, protocol: '802.1q', mtu: 1500, up: true});
  var vrf = net.link.ensureVRF({name: 'veervrf0', table: 120, up: true});
  net.link.setMaster({link: vlan.link.name, master: vrf.link.name});
  var member = net.link.setMaster({link: 'veervtap0', master: bridge.name});
  net.addr.replace({interface: 'veerlocal0', cidr: '169.254.77.1/30'});
  net.route.replace({dst: '0.0.0.0/0', dev: 'veerlocal0', table: 100, metric: 10});
  net.rule.replace({family: 'ipv4', priority: 1000, table: 100, src: '192.0.2.0/24', mark: 17, mask: 255, iif: 'eth0'});
  net.neigh.replace({interface: 'eth0', ip: '192.0.2.1', mac: '02:00:00:00:40:01', state: 'permanent'});
  net.link.setMTU('veervtap0', 1492);
  var arp = net.link.setARP('veervtap0', false);
  net.link.setPromiscuous('veervtap0', true);
  net.link.setOffloads('veervtap0', {tx: false, tso: false, gso: false, gro: false, sg: false});
  var offloads = net.link.getOffloads('veervtap0');
  var gso = net.link.setGSO('veervtap0', {max_size: 1492, max_segs: 1});
  net.link.setUp('veervtap0', true);
  var link = net.link.get('veervtap0');
  var links = net.link.list();
  net.link.clearMaster('veervtap0');
  resources.set('events', 'last', {
    bridge: bridge.name, host: pair.host.name, peer: pair.peer.name,
    dummy: dummy.link.name, dummy_created: dummy.created,
    macvlan: macvlan.link.name, macvlan_created: macvlan.created,
    vlan_id: vlan.link.vlan_id, vrf_table: vrf.link.vrf_table,
    member_master: member.master_name, peer_ifindex: link.ifindex,
    arp: arp.arp, gro: offloads.gro,
    gso_max_size: gso.gso_max_size, gso_max_segs: gso.gso_max_segs,
    links: links.length
  });
};
"#,
        PluginControlNetAdminTest::default(),
    );
    js.apply().unwrap_or_else(|err| panic!("ApplyPluginAction() error = {err:#}"));
    let want_calls = [
        "ensureBridge:brlan0:1500:true",
        "ensureVeth:veerlocal0:veervtap0:1492:true",
        "ensureDummy:veerdummy0:1492:true",
        "ensureMacvlan:veerppp0:eth0:bridge:02:00:00:00:30:01:1492:true",
        "ensureVLAN:veervlan0:eth0:120:802.1q:1500:true",
        "ensureVRF:veervrf0:120:true",
        "setMaster:veervlan0:veervrf0:true",
        "setMaster:veervtap0:brlan0:true",
        "addrReplace:veerlocal0:169.254.77.1/30",
        "routeReplace:0.0.0.0/0:veerlocal0::100:10",
        "ruleSnapshot:ipv4|1000|100|192.0.2.0/24||17|255|true|eth0||false",
        "ruleReplace:ipv4:1000:100:192.0.2.0/24::17:255:eth0::false",
        "neighSnapshot:eth0|192.0.2.1|0",
        "neighReplace:eth0:192.0.2.1:02:00:00:00:40:01:permanent:0",
        "setMTU:veervtap0:1492",
        "setARP:veervtap0:false",
        "setPromiscuous:veervtap0:true",
        "setOffloads:veervtap0:gso=false,sg=false,tso=false,tx=false",
        "getOffloads:veervtap0",
        "setGSO:veervtap0:1492:1",
        "setUp:veervtap0:true",
        "get:veervtap0",
        "list",
        "clearMaster:veervtap0",
    ];
    let calls = js.admin.calls();
    let mut next = 0;
    for call in &calls {
        if next < want_calls.len() && call == want_calls[next] {
            next += 1;
        }
    }
    assert_eq!(next, want_calls.len(), "net admin calls = {calls:?}, missing ordered suffix {:?}", &want_calls[next..]);
    assert_contains_all(
        &js.record("last"),
        &[
            r#""bridge":"brlan0""#,
            r#""host":"veerlocal0""#,
            r#""peer":"veervtap0""#,
            r#""dummy":"veerdummy0""#,
            r#""dummy_created":true"#,
            r#""macvlan":"veerppp0""#,
            r#""macvlan_created":true"#,
            r#""vlan_id":120"#,
            r#""vrf_table":120"#,
            r#""member_master":"brlan0""#,
            r#""peer_ifindex":102"#,
            r#""arp":false"#,
            r#""gro":false"#,
            r#""gso_max_size":1492"#,
            r#""gso_max_segs":1"#,
            r#""links":2"#,
        ],
    );
}

/// Go TestPluginGojaControlRejectsUndeclaredNetAdminAccess.
#[test]
fn rejects_undeclared_net_admin_access() {
    let js = NetPlugin::new(&veer_link_create(), "exports.onAction = function () {\n  net.link.ensureVeth({host: 'eth0', peer: 'veervtap0'});\n};\n", Default::default());
    let err = js.apply().unwrap_err();
    assert!(err_text(&err).contains("net_access operation link.create on interface eth0 is not declared"), "error = {err:#}");
}

/// Go TestPluginGojaControlRejectsRouteWithoutDev.
#[test]
fn rejects_route_without_dev() {
    let js = NetPlugin::new(
        &manifest(false, r#"["net.admin"]"#, r#", "net_access": [{"interfaces": ["veer*"], "operations": ["route.write"]}]"#),
        "exports.onAction = function () {\n  net.route.replace({dst: '0.0.0.0/0', gateway: '192.0.2.1'});\n};\n",
        Default::default(),
    );
    let err = js.apply().unwrap_err();
    assert!(err_text(&err).contains("net.route.replace: dev is required for route.write net_access"), "error = {err:#}");
}

/// Go TestPluginGojaControlNetLinkListFiltersByNetAccess.
#[test]
fn net_link_list_filters_by_net_access() {
    let js = NetPlugin::new(
        &manifest(true, r#"["resource", "net.admin"]"#, r#", "net_access": [{"interfaces": ["veerlocal*"], "operations": ["link.read"]}]"#),
        "exports.onAction = function () {\n  var links = net.link.list();\n  resources.set('events', 'links', {count: links.length, name: links[0] ? links[0].name : ''});\n};\n",
        Default::default(),
    );
    js.apply().unwrap_or_else(|err| panic!("ApplyPluginAction() error = {err:#}"));
    assert_contains_all(&js.record("links"), &[r#""count":1"#, r#""name":"veerlocal0""#]);
}

/// Go TestPluginGojaControlReadsBoundedNeighborAndFDBInventory.
#[test]
fn reads_bounded_neighbor_and_fdb_inventory() {
    let neighbor = |ip: &str, mac: &str, state: &str| PluginControlNetNeighborInfo {
        interface: "br-test".into(),
        ip: ip.into(),
        mac: mac.into(),
        family: "ipv4".into(),
        state: state.into(),
        ..Default::default()
    };
    let fdb = |interface: &str, mac: &str, state: &str| PluginControlNetFDBInfo {
        interface: interface.into(),
        bridge: "br-test".into(),
        mac: mac.into(),
        state: state.into(),
        ..Default::default()
    };
    let admin = PluginControlNetAdminTest {
        neighbors: vec![neighbor("192.0.2.2", "02:00:00:00:00:02", "reachable"), neighbor("192.0.2.3", "02:00:00:00:00:03", "stale")],
        fdb_entries: vec![fdb("tap1", "02:00:00:00:00:01", "reachable"), fdb("tap2", "02:00:00:00:00:02", "stale")],
        ..Default::default()
    };
    let js = NetPlugin::new(
        &manifest(true, r#"["resource", "net.admin"]"#, r#", "net_access": [{"interfaces": ["br-test"], "operations": ["bridge.fdb.read", "neigh.read"]}]"#),
        r#"
exports.onAction = function () {
  var neigh = net.neigh.list({interface: 'br-test', family: 'ipv4', limit: 1});
  var fdb = net.bridge.fdb.list({interface: 'br-test', limit: 1});
  resources.set('events', 'inventory', {
    neigh_count: neigh.items.length,
    neigh_ip: neigh.items[0] ? neigh.items[0].ip : '',
    neigh_namespace: neigh.items[0] ? neigh.items[0].namespace : '',
    neigh_truncated: neigh.truncated,
    fdb_count: fdb.items.length,
    fdb_mac: fdb.items[0] ? fdb.items[0].mac : '',
    fdb_namespace: fdb.items[0] ? fdb.items[0].namespace : '',
    fdb_truncated: fdb.truncated
  });
};
"#,
        admin,
    );
    js.apply().unwrap_or_else(|err| panic!("ApplyPluginAction() error = {err:#}"));
    assert_contains_all(
        &js.record("inventory"),
        &[
            r#""neigh_count":1"#,
            r#""neigh_ip":"192.0.2.2""#,
            r#""neigh_namespace":"host""#,
            r#""neigh_truncated":true"#,
            r#""fdb_count":1"#,
            r#""fdb_mac":"02:00:00:00:00:01""#,
            r#""fdb_namespace":"host""#,
            r#""fdb_truncated":true"#,
        ],
    );
    let calls = js.admin.calls().join(",");
    assert!(calls.contains("neigh-list:br-test:ipv4") && calls.contains("fdb-list:br-test"), "network inventory calls = {calls}");
}

/// Go TestPluginGojaControlRejectsMissingNetAdminPermission.
#[test]
fn rejects_missing_net_admin_permission() {
    let dir = TempDir::new();
    write_test_plugin(&dir.0, "control_plugin", &manifest(false, r#"["kv"]"#, ""));
    write_plugin_control_script(&dir.0, "control_plugin", "exports.onAction = function () {\n  net.link.ensureVeth({host: 'veerlocal0', peer: 'veervtap0'});\n};\n");
    let cfg = test_config(&dir.0);
    let plugin = load_test_plugin_by_id(&cfg, "control_plugin");
    let db = open_test_db();
    // Go keeps the runtime's own admin here.
    let rt = new_test_runtime(&db, &cfg);
    let err = rt.apply_action(&plugin, &plugin.actions[0], b"{}").unwrap_err();
    let _ = rt.close_runtime();
    assert!(err_text(&err).contains("permission net.admin is required"), "error = {err:#}");
}

/// Go TestPluginGojaControlRejectsTooLongInterfaceName.
#[test]
fn rejects_too_long_interface_name() {
    let js = NetPlugin::new(
        &veer_link_create(),
        "exports.onAction = function () {\n  net.link.ensureVeth({host: 'veerlocal-realtest', peer: 'veervtap-realtest'});\n};\n",
        Default::default(),
    );
    let err = js.apply().unwrap_err();
    assert!(err_text(&err).contains("exceeds 15 bytes"), "error = {err:#}");
}

/// Go TestPluginGojaControlRejectsInvalidInterfaceNameCharacters.
#[test]
fn rejects_invalid_interface_name_characters() {
    for (name, iface) in [("slash", "veer/local0"), ("backslash", "veer\\\\local0"), ("space", "veer local0"), ("tab", "veer\\tlocal0")] {
        let js = NetPlugin::new(&veer_link_create(), &format!("exports.onAction = function () {{\n  net.link.ensureVeth({{host: \"{iface}\", peer: 'veervtap0'}});\n}};\n"), Default::default());
        let err = js.apply().unwrap_err();
        assert!(err_text(&err).contains("contains invalid characters or exceeds 15 bytes"), "{name}: error = {err:#}");
        assert!(js.admin.calls().is_empty(), "{name}: net admin calls = {:?}, want no calls for invalid interface name", js.admin.calls());
    }
}

#[derive(Default)]
struct RecordingMapController {
    calls: StdMutex<Vec<String>>,
}

impl PluginEBPFMapController for RecordingMapController {
    fn get_plugin_map_value(&self, _: &str, _: &str, map_name: &str, _: &[u8]) -> Result<Vec<u8>> {
        self.calls.lock().unwrap().push(format!("get:{map_name}"));
        Ok(vec![0; 8])
    }
    fn put_plugin_map_value(&self, _: &str, _: &str, map_name: &str, _: &[u8], _: &[u8]) -> Result<()> {
        self.calls.lock().unwrap().push(format!("put:{map_name}"));
        Ok(())
    }
    fn delete_plugin_map_value(&self, _: &str, _: &str, map_name: &str, _: &[u8]) -> Result<()> {
        self.calls.lock().unwrap().push(format!("delete:{map_name}"));
        Ok(())
    }
    fn clear_plugin_map(&self, _: &str, _: &str, map_name: &str) -> Result<()> {
        self.calls.lock().unwrap().push(format!("clear:{map_name}"));
        Ok(())
    }
}

/// Go TestPluginGojaControlRegistrationRejectsSideEffectAPIs: no host
/// method with side effects runs during registration, so a failed
/// registration leaves no record, timer, worker, map or network change.
#[test]
fn registration_rejects_side_effect_apis() {
    let cases = [
        ("kv_set", "kv.set('leak', {value: true});"),
        ("resource_set", "resources.set('settings', 'alpha', {value: true});"),
        ("plugin_resource_set", "plugins.resources.set('target_plugin', 'settings', 'alpha', {value: true});"),
        ("plugin_action_call", "plugins.actions.call('target_plugin', 'apply', {});"),
        ("ebpf_map_put", "ebpf.mapPut('bindings_v4', '01020304', '11121314');"),
        ("timer_set_timeout", "timer.setTimeout('leak', 1000, {});"),
        ("worker_call", "worker.call('bg', 'onWorker', {});"),
        ("net_link_write", "net.link.ensureVeth({host: 'veer0', peer: 'veer1'});"),
        ("net_l2_send", "net.l2.send({interface: 'veer0', ethertype: 2048, payload: '00'});"),
        ("net_udp_send", "net.udp.send({interface: 'veer0', remote_ip: '223.5.5.5', remote_port: 53, payload: '00'});"),
        ("secret_set", "secret.set('leak', 'value');"),
    ];
    for (name, script) in cases {
        let dir = TempDir::new();
        write_test_plugin(
            &dir.0,
            "control_plugin",
            r#"{
  "api_version": "v1",
  "id": "control_plugin",
  "name": "Control Plugin",
  "version": "0.1.0",
  "kind": "control",
  "control": {
    "main": "control.js",
    "permissions": ["ebpf.map_write", "kv", "net.admin", "net.l2", "net.udp", "plugin.action", "plugin.resource", "resource", "secret", "timer", "worker"],
    "resource_access": [{"plugin": "target_plugin", "resource": "settings", "methods": ["create", "delete", "get", "list", "update"]}],
    "action_access": [{"plugin": "target_plugin", "actions": ["apply"]}],
    "net_access": [{
      "interfaces": ["veer*"],
      "operations": ["addr.write", "l2", "link.create", "link.delete", "link.master", "link.offload", "link.read", "link.state", "route.write", "udp"]
    }]
  }
}"#,
        );
        write_plugin_control_script(&dir.0, "control_plugin", &format!("{script}\nexports.onWorker = function () {{}};\n"));
        write_test_plugin(
            &dir.0,
            "target_plugin",
            r#"{
  "api_version": "v1",
  "id": "target_plugin",
  "name": "Target Plugin",
  "version": "0.1.0",
  "kind": "control",
  "resources": [{"id": "settings", "methods": ["create", "delete", "get", "list", "update"], "runtime_update": "manual"}],
  "actions": [{"id": "apply", "runtime_update": "manual"}]
}"#,
        );
        let db = open_test_db();
        let cfg = test_config(&dir.0);
        let controller = Arc::new(RecordingMapController::default());
        let rt = new_plugin_control_manager(Some(db.db.clone()), Some(cfg.clone()), PluginControlControllers { map: Some(controller.clone()), ..Default::default() })
            .unwrap();
        let admin = Arc::new(PluginControlNetAdminTest::default());
        *rt.ext.net_admin.lock() = Some(admin.clone());
        let snapshot = rt.reconcile_catalog(&crate::plugin_runtime::load_plugin_catalog_with_state(Some(&cfg), Some(&db.db)));
        let state = snapshot.state_for("control_plugin").unwrap_or_else(|| panic!("{name}: no runtime state"));
        assert!(!state.error.is_empty(), "{name}: runtime state = {state:?}, want registration error");
        assert!(state.error.contains("unavailable during plugin registration"), "{name}: registration error = {:?}", state.error);
        let records = veer_store::query_row(&db.db, "SELECT COUNT(*) FROM plugin_records", &[], |row| row.int64(0)).unwrap();
        assert_eq!(records, 0, "{name}: plugin_records count, want no registration side effects");
        assert!(matches!(rt.plugin_timer_list("control_plugin"), GoValue::Array(items) if items.is_empty()), "{name}: timers after failed registration");
        assert!(matches!(rt.plugin_worker_list("control_plugin"), GoValue::Array(items) if items.is_empty()), "{name}: workers after failed registration");
        assert!(controller.calls.lock().unwrap().is_empty(), "{name}: map controller calls");
        assert!(admin.calls().is_empty(), "{name}: net admin calls = {:?}", admin.calls());
        let _ = rt.close_runtime();
    }
}

// ---- plugin_control_net_multipath_test.go ----

fn nexthop(dev: &str, gateway: &str, weight: i64, onlink: bool) -> PluginControlNetRouteNexthop {
    PluginControlNetRouteNexthop { dev: dev.into(), gateway: gateway.into(), weight, onlink }
}

/// Go TestPluginControlRouteRequestNormalizesMultipath.
#[test]
fn route_request_normalizes_multipath() {
    let req = validate_plugin_control_route_request(&PluginControlNetRouteRequest {
        dst: "default".into(),
        metric: 10,
        nexthops: vec![nexthop(" host1 ", "192.0.2.2", 2, true), nexthop("host0", "192.0.2.1", 0, false)].into(),
        ..Default::default()
    })
    .unwrap();
    assert!(req.dst == "0.0.0.0/0" && req.table == 254 && req.metric == 10, "normalized route = {req:?}");
    let got: Vec<(String, String, i64, bool)> = req.nexthops.iter().map(|n| (n.dev.clone(), n.gateway.clone(), n.weight, n.onlink)).collect();
    assert_eq!(got, vec![("host0".into(), "192.0.2.1".into(), 1, false), ("host1".into(), "192.0.2.2".into(), 2, true)]);
    assert_eq!(plugin_control_net_route_lease_key(&req), "0.0.0.0/0|254|10");
    assert_eq!(plugin_control_net_route_interfaces(&req), vec!["host0".to_string(), "host1".to_string()]);
}

/// Go TestPluginControlRouteRequestRejectsUnsafeMultipath.
#[test]
fn route_request_rejects_unsafe_multipath() {
    let route = |dst: &str, dev: &str, nexthops: Vec<PluginControlNetRouteNexthop>| PluginControlNetRouteRequest {
        dst: dst.into(),
        dev: dev.into(),
        nexthops: nexthops.into(),
        ..Default::default()
    };
    let cases = [
        ("mixed single and multipath", route("0.0.0.0/0", "host0", vec![nexthop("host1", "", 0, false)]), "cannot be combined"),
        ("family mismatch", route("::/0", "", vec![nexthop("host0", "192.0.2.1", 0, false)]), "does not match destination address family"),
        ("duplicate path", route("0.0.0.0/0", "", vec![nexthop("host0", "", 0, false), nexthop("host0", "", 2, false)]), "duplicates dev/gateway"),
        ("invalid weight", route("0.0.0.0/0", "", vec![nexthop("host0", "", 257, false)]), "weight must be between 1 and 256"),
        ("onlink without gateway", route("0.0.0.0/0", "", vec![nexthop("host0", "", 0, true)]), "onlink requires gateway"),
    ];
    for (name, req, want) in cases {
        let err = validate_plugin_control_route_request(&req).unwrap_err();
        assert!(err_text(&err).contains(want), "{name}: validation error = {err:#}, want {want:?}");
    }
}

// ---- plugin_control_net_batch_test.go and the lease-plugin harness ----

/// Go `writeNetworkLeasePlugin` (plugin_resource_ownership_test.go).
fn write_network_lease_plugin(dir: &TempDir, plugin_id: &str, handler: &str) {
    write_test_plugin(
        &dir.0,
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
    write_plugin_control_script(&dir.0, plugin_id, &format!("\nplugin.action({{id:\"apply\", runtime_update:\"runtime_query\"}});\nexports.onReconcile = function () {{}};\n{handler}"));
}

/// A reconciled runtime with the recording admin (Go
/// `assertPluginReconcileSuccess`) and the plugin with its registered
/// surface (`transactionPluginWithRuntimeSurfaceForTest`).
struct LeaseRuntime {
    _dir: TempDir,
    db: TestDb,
    rt: Arc<PluginControlManager>,
    plugin: LoadedPlugin,
    admin: Arc<PluginControlNetAdminTest>,
}

impl LeaseRuntime {
    fn new(dir: TempDir, plugin_id: &str, admin: PluginControlNetAdminTest) -> LeaseRuntime {
        let cfg = test_config(&dir.0);
        let db = open_test_db();
        let rt = new_test_runtime(&db, &cfg);
        let admin = Arc::new(admin);
        *rt.ext.net_admin.lock() = Some(admin.clone());
        let mut catalog: PluginCatalog = crate::plugin_runtime::load_plugin_catalog_with_state(Some(&cfg), Some(&db.db));
        let snapshot = rt.reconcile_catalog(&catalog);
        let state = snapshot.state_for(plugin_id).unwrap_or_else(|| panic!("plugin reconcile failed: no state for {plugin_id}"));
        assert!(state.error.is_empty(), "plugin reconcile failed: {state:?}");
        apply_plugin_runtime_snapshot(&mut catalog, &rt.snapshot_state());
        let plugin = catalog.plugins.iter().find(|plugin| plugin.id() == plugin_id).cloned().unwrap_or_else(|| panic!("plugin {plugin_id} not found"));
        LeaseRuntime { _dir: dir, db, rt, plugin, admin }
    }

    fn query(&self) -> Result<GoValue> {
        self.rt.query_action(&self.plugin, &self.plugin.actions[0], b"{}")
    }

    fn owned(&self) -> Vec<veer_store::PluginOwnedResource> {
        veer_store::get_plugin_owned_resources(&self.db.db, self.plugin.id()).unwrap()
    }
}

impl Drop for LeaseRuntime {
    fn drop(&mut self) {
        let _ = self.rt.close_runtime();
    }
}

fn lease_plugin(plugin_id: &str, handler: &str, admin: PluginControlNetAdminTest) -> LeaseRuntime {
    let dir = TempDir::new();
    write_network_lease_plugin(&dir, plugin_id, handler);
    LeaseRuntime::new(dir, plugin_id, admin)
}

fn host0_admin() -> PluginControlNetAdminTest {
    PluginControlNetAdminTest::with_links(&[link("host0", 50)])
}

/// Go `assertNoPluginNetTransactions`.
fn assert_no_plugin_net_transactions(db: &veer_store::Db) {
    let transactions = veer_store::get_plugin_net_transactions(db).unwrap();
    assert!(transactions.is_empty(), "pending plugin network transactions = {transactions:?}, want none");
}

/// Go TestPluginControlNetTransactionsApplyAllGroups.
#[test]
#[ignore = "RIIR-NEEDS(3c-7, 3c-8): the transaction journal and the route/rule/neighbour leases"]
fn transactions_apply_all_groups() {
    let run = lease_plugin(
        "net_batch",
        r#"
exports.onAction = function () {
  return {
    route: net.route.transaction([
      {op:"replace", request:{dst:"0.0.0.0/0", gateway:"192.0.2.1", dev:"host0", table:100}},
      {op:"delete", request:{dst:"198.51.100.0/24", dev:"host0", table:100}}
    ]),
    rule: net.rule.transaction([
      {op:"replace", request:{family:"ipv4", priority:1000, table:100, src:"192.0.2.0/24", iif:"host0"}}
    ]),
    neigh: net.neigh.transaction([
      {op:"replace", request:{interface:"host0", ip:"192.0.2.1", mac:"02:00:00:00:00:02", state:"permanent"}}
    ])
  };
};"#,
        host0_admin(),
    );
    let result = run.query().unwrap_or_else(|err| panic!("network transactions: {err:#}"));
    let data = String::from_utf8(json::marshal(&result).unwrap()).unwrap();
    for want in [r#""route":{"operations":2,"status":"completed"}"#, r#""rule":{"operations":1,"status":"completed"}"#, r#""neigh":{"operations":1,"status":"completed"}"#] {
        assert!(data.contains(want), "transaction result = {data}, missing {want}");
    }
    assert_eq!(run.owned().len(), 3, "owned resources");
    assert_no_plugin_net_transactions(&run.db);
}

/// Go TestPluginControlNetTransactionReleasesRestoredAbsentLease.
#[test]
#[ignore = "RIIR-NEEDS(3c-7, 3c-8): the transaction journal and the route leases"]
fn transaction_releases_restored_absent_lease() {
    let run = lease_plugin(
        "net_batch_release",
        r#"
exports.onAction = function () {
  var route = {dst:"0.0.0.0/0", gateway:"192.0.2.1", dev:"host0", table:100};
  net.route.replace(route);
  return net.route.transaction([{op:"delete", request:route}]);
};"#,
        host0_admin(),
    );
    run.query().unwrap();
    assert!(run.owned().is_empty(), "restored route lease = {:?}, want none", run.owned());
}

/// Go TestPluginControlNetTransactionsRollbackOnMutationFailure.
#[test]
#[ignore = "RIIR-NEEDS(3c-7, 3c-8): the transaction journal rollback and the leases"]
fn transactions_rollback_on_mutation_failure() {
    let route = |dst: &str| PluginControlNetRouteRequest { dst: dst.into(), dev: "host0".into(), table: 100, ..Default::default() };
    let rule = |priority: i64| PluginControlNetRuleRequest { family: "ipv4".into(), priority, table: 100, iif: "host0".into(), ..Default::default() };
    let neigh = PluginControlNetNeighRequest { interface: "host0".into(), ip: "192.0.2.2".into(), state: "permanent".into(), ..Default::default() };
    let cases: Vec<(&str, &str, PluginControlNetAdminTest, Vec<&str>)> = vec![
        (
            "route",
            r#"exports.onAction = function () { return net.route.transaction([
  {op:"replace", request:{dst:"198.51.100.0/24", dev:"host0", table:100}},
  {op:"replace", request:{dst:"203.0.113.0/24", dev:"host0", table:100}}
]); };"#,
            PluginControlNetAdminTest {
                route_replace_errors: BTreeMap::from([(plugin_control_net_route_lease_key(&route("203.0.113.0/24")), "injected route failure".to_string())]),
                ..host0_admin()
            },
            vec!["routeDelete:203.0.113.0/24:host0::100:0", "routeDelete:198.51.100.0/24:host0::100:0"],
        ),
        (
            "rule",
            r#"exports.onAction = function () { return net.rule.transaction([
  {op:"replace", request:{family:"ipv4", priority:1000, table:100, iif:"host0"}},
  {op:"replace", request:{family:"ipv4", priority:1001, table:100, iif:"host0"}}
]); };"#,
            PluginControlNetAdminTest {
                rule_replace_errors: BTreeMap::from([(plugin_control_net_rule_lease_key(&rule(1001)), "injected rule failure".to_string())]),
                ..host0_admin()
            },
            vec!["ruleDelete:ipv4|1001|100|||0|0|false|host0||false", "ruleDelete:ipv4|1000|100|||0|0|false|host0||false"],
        ),
        (
            "neighbor",
            r#"exports.onAction = function () { return net.neigh.transaction([
  {op:"replace", request:{interface:"host0", ip:"192.0.2.1", mac:"02:00:00:00:00:02"}},
  {op:"replace", request:{interface:"host0", ip:"192.0.2.2", mac:"02:00:00:00:00:03"}}
]); };"#,
            PluginControlNetAdminTest {
                neigh_replace_errors: BTreeMap::from([(plugin_control_net_neigh_lease_key(&neigh), "injected neighbor failure".to_string())]),
                ..host0_admin()
            },
            vec!["neighDelete:host0|192.0.2.2|0", "neighDelete:host0|192.0.2.1|0"],
        ),
    ];
    for (name, handler, admin, want_calls) in cases {
        let run = lease_plugin(&format!("net_batch_{name}"), handler, admin);
        let err = run.query().unwrap_err();
        assert!(err_text(&err).contains("injected"), "{name}: transaction error = {err:#}, want injected failure");
        assert!(run.owned().is_empty(), "{name}: owned resources after rollback = {:?}", run.owned());
        for want in want_calls {
            assert!(contains_plugin_net_admin_call(&run.admin.calls(), want), "{name}: net admin calls = {:?}, missing rollback {want}", run.admin.calls());
        }
        assert_no_plugin_net_transactions(&run.db);
    }
}

/// Go TestPluginControlNetTransactionPreflightRejectsWithoutMutation.
#[test]
fn transaction_preflight_rejects_without_mutation() {
    let dir = TempDir::new();
    write_network_lease_plugin(
        &dir,
        "net_batch_preflight",
        r#"
exports.onAction = function () {
  return net.route.transaction([
    {op:"replace", request:{dst:"198.51.100.0/24", dev:"host0", table:100}},
    {op:"replace", request:{dst:"203.0.113.0/24", dev:"host0", table:100}}
  ]);
};"#,
    );
    let run = LeaseRuntime::new(dir, "net_batch_preflight", host0_admin());
    let key = plugin_control_net_route_lease_key(&PluginControlNetRouteRequest { dst: "203.0.113.0/24".into(), dev: "host0".into(), table: 100, ..Default::default() });
    veer_store::add_plugin_owned_resource(
        &run.db.db,
        &veer_store::PluginOwnedResource {
            plugin_id: "other_plugin".into(),
            resource_type: PLUGIN_OWNED_RESOURCE_TYPE_ROUTE.into(),
            resource_key: key,
            metadata_json: "{}".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let err = run.query().unwrap_err();
    assert!(err_text(&err).contains("owned by plugin other_plugin"), "preflight error = {err:#}");
    for call in run.admin.calls() {
        assert!(!call.starts_with("routeReplace:") && !call.starts_with("routeDelete:"), "preflight mutated network state: {:?}", run.admin.calls());
    }
}

/// Go TestPluginControlNetTransactionValidationRejectsBeforeNetAdminCalls.
#[test]
fn transaction_validation_rejects_before_net_admin_calls() {
    let cases = [
        ("empty", "exports.onAction = function () { return net.route.transaction([]); };", "operation count must be between 1 and 128"),
        (
            "too_many",
            r#"exports.onAction = function () {
  var operations = [];
  for (var i = 0; i < 129; i++) operations.push({op:"replace", request:{dst:"198.51." + i + ".0/24", dev:"host0", table:100}});
  return net.route.transaction(operations);
};"#,
            "operation count must be between 1 and 128",
        ),
        (
            "duplicate",
            r#"exports.onAction = function () { return net.route.transaction([
  {op:"replace", request:{dst:"198.51.100.0/24", dev:"host0", table:100}},
  {op:"delete", request:{dst:"198.51.100.0/24", dev:"host0", table:100}}
]); };"#,
            "duplicate route slot",
        ),
    ];
    for (name, handler, want) in cases {
        let run = lease_plugin(&format!("net_batch_validate_{name}"), handler, PluginControlNetAdminTest::default());
        let err = run.query().unwrap_err();
        assert!(err_text(&err).contains(want), "{name}: validation error = {err:#}, want {want:?}");
        assert!(run.admin.calls().is_empty(), "{name}: validation reached net admin: {:?}", run.admin.calls());
    }
}

fn denied_plugin(dir: &TempDir, plugin_id: &str, net_access: &str, handler: &str) {
    write_test_plugin(
        &dir.0,
        plugin_id,
        &format!(
            r#"{{
  "api_version":"v1","id":"{plugin_id}","name":"Denied","version":"1.0.0","kind":"control",
  "control":{{"main":"control.js","permissions":["plugin.register","net.admin"],"net_access":{net_access}}}
}}"#
        ),
    );
    write_plugin_control_script(&dir.0, plugin_id, &format!("\nplugin.action({{id:\"apply\", runtime_update:\"runtime_query\"}});\nexports.onReconcile = function () {{}};\n{handler}"));
}

/// Go TestPluginControlNetTransactionPermissionDenialPrecedesNetAdminCalls.
#[test]
fn transaction_permission_denial_precedes_net_admin_calls() {
    let dir = TempDir::new();
    denied_plugin(
        &dir,
        "net_batch_denied",
        r#"[{"interfaces":["host*"],"operations":["link.read"]}]"#,
        r#"exports.onAction = function () {
  return net.route.transaction([{op:"replace", request:{dst:"198.51.100.0/24", dev:"host0", table:100}}]);
};"#,
    );
    let run = LeaseRuntime::new(dir, "net_batch_denied", PluginControlNetAdminTest::default());
    let err = run.query().unwrap_err();
    assert!(err_text(&err).contains("route.write"), "permission error = {err:#}");
    assert!(run.admin.calls().is_empty(), "permission denial reached net admin: {:?}", run.admin.calls());
}

/// Go TestPluginControlMultipathRouteChecksEveryInterfacePermission.
#[test]
fn multipath_route_checks_every_interface_permission() {
    let dir = TempDir::new();
    denied_plugin(
        &dir,
        "multipath_denied",
        r#"[{"interfaces":["host0"],"operations":["link.read","route.write"]}]"#,
        r#"exports.onAction = function () {
  return net.route.replace({dst:"0.0.0.0/0", nexthops:[{dev:"host0"},{dev:"host1"}]});
};"#,
    );
    let run = LeaseRuntime::new(dir, "multipath_denied", PluginControlNetAdminTest::default());
    let err = run.query().unwrap_err();
    assert!(err_text(&err).contains("host1"), "permission error = {err:#}");
    assert!(run.admin.calls().is_empty(), "permission denial reached net admin: {:?}", run.admin.calls());
}

/// Go TestPluginControlMultipathRouteIsLeasedAndRestored.
#[test]
#[ignore = "RIIR-NEEDS(3c-7, 3c-8): the route lease and its restore on deactivation"]
fn multipath_route_is_leased_and_restored() {
    let request = PluginControlNetRouteRequest {
        dst: "198.51.100.0/24".into(),
        table: 100,
        metric: 10,
        nexthops: vec![nexthop("host0", "192.0.2.2", 1, true), nexthop("host1", "192.0.3.2", 2, false)].into(),
        ..Default::default()
    };
    let original = PluginControlNetRouteState {
        dst: request.dst.clone(),
        table: 100,
        metric: 10,
        nexthops: vec![
            PluginControlNetRouteNexthopState { dev: "host0".into(), dev_if_index: 50, gateway: "192.0.2.1".into(), weight: 1, ..Default::default() },
            PluginControlNetRouteNexthopState { dev: "host1".into(), dev_if_index: 51, gateway: "192.0.3.1".into(), weight: 1, ..Default::default() },
        ]
        .into(),
        ..Default::default()
    };
    let mut admin = PluginControlNetAdminTest::with_links(&[link("host0", 50), link("host1", 51)]);
    admin.route_snapshots.insert(plugin_control_net_route_lease_key(&request), vec![original]);
    let run = lease_plugin(
        "multipath_route",
        r#"
exports.onAction = function () {
  return net.route.transaction([{op:"replace", request:{
    dst:"198.51.100.0/24", table:100, metric:10,
    nexthops:[
      {dev:"host1", gateway:"192.0.3.2", weight:2},
      {dev:"host0", gateway:"192.0.2.2", weight:1, onlink:true}
    ]
  }}]);
};"#,
        admin,
    );
    run.query().unwrap();
    let owned = run.owned();
    assert_eq!(owned.len(), 1, "owned routes = {owned:?}");
    let mut metadata = PluginOwnedRouteMutation::default();
    json::unmarshal(owned[0].metadata_json.as_bytes(), &mut metadata).unwrap();
    let identities: Vec<(String, i64, String)> = metadata.link_identities.iter().map(|id| (id.dev.clone(), id.if_index, id.kind.clone())).collect();
    assert!(
        metadata.current.nexthops.len() == 2 && identities == vec![("host0".into(), 50, "device".into()), ("host1".into(), 51, "device".into())],
        "multipath ownership = {metadata:?}"
    );
    run.rt.reconcile_catalog(&PluginCatalog::default());
    let calls = run.admin.calls();
    assert!(
        contains_plugin_net_admin_call(&calls, "routeRestore:1") && contains_plugin_net_admin_call(&calls, "routeDelete:198.51.100.0/24:::100:10"),
        "multipath restore calls = {calls:?}"
    );
}

// ---- argument checks of the remaining methods (no Go test; Go behaviour) ----

fn host_with(admin: Arc<PluginControlNetAdminTest>, permissions: &[&str], net_access: Vec<crate::model::PluginNetAccess>) -> (Arc<crate::plugin_control_runtime::PluginControlHost>, TestDb) {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = "probe".into();
    plugin.plugin_manifest__control = Some(Box::new(crate::model::PluginControl {
        main: "control.js".into(),
        permissions: permissions.iter().map(|p| p.to_string()).collect(),
        net_access: net_access.into(),
        ..Default::default()
    }));
    let host = crate::plugin_control_runtime::PluginControlHost::new_unbound(plugin);
    host.install().unwrap();
    let db = open_test_db();
    host.set_db(Some(db.db.clone()));
    host.state.lock().net_admin = Some(admin);
    (host, db)
}

fn access(interfaces: &[&str], operations: &[&str]) -> crate::model::PluginNetAccess {
    crate::model::PluginNetAccess {
        interfaces: interfaces.iter().map(|i| i.to_string()).collect(),
        operations: operations.iter().map(|o| o.to_string()).collect(),
        ..Default::default()
    }
}

fn call(host: &crate::plugin_control_runtime::PluginControlHost, method: &str, args: &str) -> std::result::Result<String, String> {
    let args: GoValue = json::from_slice(args.as_bytes()).unwrap();
    let GoValue::Array(args) = args else { panic!("args must be an array") };
    match host.call_plugin_host_method(method, args) {
        Ok((_, true)) => Ok("undefined".into()),
        Ok((value, false)) => Ok(String::from_utf8(json::marshal(&value).unwrap()).unwrap()),
        Err(err) => Err(err_text(&err)),
    }
}

#[test]
fn read_methods_and_prefix_subnet() {
    let admin = Arc::new(PluginControlNetAdminTest::default());
    let (host, _db) = host_with(admin.clone(), &["net.admin"], vec![access(&["eth*", "veer*"], &["link.read"])]);
    let link = call(&host, "net.link.get", r#"["eth0"]"#).unwrap();
    assert!(link.contains(r#""ifindex":7"#) && link.contains(r#""namespace":"host""#), "{link}");
    assert_eq!(call(&host, "net.link.get", r#"["wan0"]"#).unwrap_err(), "net.link.get: net_access operation link.read on interface wan0 is not declared");
    assert_eq!(call(&host, "net.link.get", "[]").unwrap_err(), "name is required");
    assert_eq!(call(&host, "net.link.getOffloads", r#"["eth0", {"namespace": " HOST "}]"#).unwrap(), r#"{"gro":false}"#);
    assert_eq!(
        call(&host, "net.link.get", r#"["eth0", "Bad NS"]"#).unwrap_err(),
        "net.link.get: namespace must be 1 to 63 lowercase letters, digits, dots, underscores or hyphens"
    );
    assert_eq!(call(&host, "net.link.get", r#"["eth0", "lab"]"#).unwrap_err(), "net.link.get: namespace_access for lab is not declared");
    let list = call(&host, "net.link.list", "[]").unwrap();
    assert!(list.starts_with(r#"[{"addresses":null"#) && list.contains("veervtap0"), "{list}");
    assert_eq!(call(&host, "net.prefix.subnet", r#"[{"prefix":"2001:db8::/48","new_length":64,"index":5}]"#).unwrap(), r#""2001:db8:0:5::/64""#);
    assert_eq!(call(&host, "net.prefix.subnet", r#"[{"prefix":"2001:db8::/48"}]"#).unwrap_err(), "net.prefix.subnet: new_length must be between 0 and 128");
    assert_eq!(call(&host, "net.prefix.subnet", r#"[{"prefix":"2001:db8::/48","new_length":64,"index":65536}]"#).unwrap_err(), "net.prefix.subnet: subnet_index 65536 exceeds /64 capacity");
    assert_eq!(call(&host, "net.lease.list", "[]").unwrap(), "[]");
    assert_eq!(call(&host, "net.link.owned", "[]").unwrap(), "[]");
    assert_eq!(call(&host, "net.lease.restore", r#"["net.route","x|1|0"]"#).unwrap(), r#"{"key":"x|1|0","restored":false,"type":"net.route"}"#);
    assert_eq!(call(&host, "net.lease.restore", r#"["net.bogus","x"]"#).unwrap_err(), r#"net.lease.restore: unsupported resource type "net.bogus""#);
}

#[test]
fn write_methods_validate_before_the_admin() {
    let admin = Arc::new(PluginControlNetAdminTest::default());
    let (host, _db) = host_with(
        admin.clone(),
        &["net.admin"],
        vec![access(&["veer*", "eth*"], &["link.create", "link.read", "link.state", "link.offload", "link.master", "addr.write", "neigh.write", "rule.write", "route.write"])],
    );
    let cases = [
        ("net.link.ensureVeth", r#"[{"host":"veer0","peer":"veer0"}]"#, "net.link.ensureVeth: host and peer must be different"),
        ("net.link.ensureVeth", r#"[{"host":"veer0","peer":"veer1","mtu":575}]"#, "net.link.ensureVeth: mtu must be between 576 and 65535"),
        ("net.link.ensureMacvlan", r#"[{"name":"veer0","parent":"eth0","mode":"x"}]"#, "net.link.ensureMacvlan: mode must be bridge, private, vepa or passthru"),
        ("net.link.ensureMacvlan", r#"[{"name":"veer0","parent":"eth0","mac":"01:00:00:00:00:01"}]"#, "net.link.ensureMacvlan: mac must be a unicast address"),
        ("net.link.ensureVLAN", r#"[{"name":"veer0","parent":"eth0","vlan_id":4095}]"#, "net.link.ensureVLAN: vlan_id must be between 1 and 4094"),
        ("net.link.ensureVLAN", r#"[{"name":"veer0","parent":"eth0","vlan_id":5,"protocol":"QinQ"}]"#, "net.link.ensureVLAN: protocol must be 802.1q or 802.1ad"),
        ("net.link.ensureVRF", r#"[{"name":"veer0"}]"#, "net.link.ensureVRF: table must be between 1 and 4294967295"),
        ("net.link.ensureVRF", r#"[{"name":"veer0","table":4294967296}]"#, "net.link.ensureVRF: table must be between 1 and 4294967295"),
        ("net.link.setMTU", r#"["veer0"]"#, "net.link.setMTU: mtu is required"),
        ("net.link.setMTU", r#"["veer0", 70000]"#, "net.link.setMTU: mtu must be between 576 and 65535"),
        ("net.link.setARP", r#"["veer0"]"#, "net.link.setARP: enabled is required"),
        ("net.link.setOffloads", r#"["veer0", {"TX": false, "bogus": true}]"#, r#"net.link.setOffloads: unsupported feature "bogus""#),
        ("net.link.setOffloads", r#"["veer0", {}]"#, "net.link.setOffloads: at least one feature is required"),
        ("net.link.setGSO", r#"["veer0", {"max_size": 1000}]"#, "net.link.setGSO: max_segs must be between 1 and 65535"),
        ("net.link.setGSO", r#"["veer0", {"max_size": 1000, "max_segs": 1, "x": 1}]"#, r#"net.link.setGSO: unsupported limit "x""#),
        ("net.link.setMaster", r#"[{"link":"veer0","master":"veer0"}]"#, "net.link.setMaster: link and master must be different"),
        ("net.addr.replace", r#"[{"interface":"veer0"}]"#, "net.addr.replace: cidr is required"),
        ("net.rule.replace", r#"[{"family":"ipv4","priority":0,"table":100}]"#, "net.rule.replace: priority must be between 1 and 32765"),
        ("net.rule.replace", r#"[{"family":"ipv4","priority":10,"table":100,"mask":255}]"#, "net.rule.replace: mask requires mark"),
        ("net.rule.replace", r#"[{"family":"ipv4","priority":10,"table":100,"mark":-1}]"#, "net.rule.replace: mark must be between 0 and 4294967295"),
        ("net.rule.replace", r#"[{"family":"ipv6","priority":10,"table":100,"src":"192.0.2.0/24"}]"#, "net.rule.replace: src does not match family ipv6"),
        ("net.neigh.replace", r#"[{"interface":"eth0","ip":"192.0.2.1"}]"#, "net.neigh.replace: mac is required"),
        ("net.neigh.replace", r#"[{"interface":"eth0","ip":"x","mac":"02:00:00:00:00:01"}]"#, "net.neigh.replace: ip is invalid"),
        ("net.neigh.delete", r#"[{"interface":"eth0","ip":"192.0.2.1","state":"stale"}]"#, "net.neigh.delete: state must be permanent or noarp"),
        ("net.route.replace", r#"[{"dst":"192.0.2.0/24","dev":"veer0","gateway":"2001:db8::1"}]"#, "net.route.replace: gateway does not match destination address family"),
        ("net.route.replace", r#"[{"dst":"192.0.2.0/24","nexthops":"x"}]"#, "net.route.replace: nexthops must be an array"),
        ("net.route.transaction", r#"[[{"op":"set","request":{}}]]"#, "net.route.transaction: operation 0 op must be replace or delete"),
        ("net.neigh.list", r#"[{"interface":"eth0","family":"x"}]"#, "net.neigh.list: family must be all, ipv4, or ipv6"),
        ("net.bridge.fdb.list", r#"[{"interface":"eth0","limit":5000}]"#, "net.bridge.fdb.list: limit must be between 1 and 4096"),
    ];
    for (method, args, want) in cases {
        assert_eq!(call(&host, method, args).unwrap_err(), want, "{method} {args}");
    }
    assert!(admin.calls().is_empty(), "validation reached the admin: {:?}", admin.calls());
}

#[test]
fn state_changes_without_a_lease_reach_the_admin() {
    // A link already in the requested state needs no claim: the faithful
    // part of the lease layer lets these through.
    let admin = Arc::new(PluginControlNetAdminTest::default());
    let (host, _db) = host_with(admin.clone(), &["net.admin"], vec![access(&["veer*"], &["link.state", "link.offload", "link.master"])]);
    assert_eq!(call(&host, "net.link.setUp", r#"["veer0", true]"#).unwrap(), "undefined");
    assert_eq!(call(&host, "net.link.setMTU", r#"["veer0", 1492]"#).unwrap(), "undefined");
    let arp = call(&host, "net.link.setARP", r#"["veer0", true]"#).unwrap();
    assert!(arp.contains(r#""arp":true"#), "{arp}");
    assert_eq!(call(&host, "net.link.setOffloads", r#"["veer0", {"gro": false}]"#).unwrap(), "undefined");
    let cleared = call(&host, "net.link.clearMaster", r#"["veer0"]"#).unwrap();
    assert!(cleared.contains(r#""master_name":"""#), "{cleared}");
    assert_eq!(
        admin.calls(),
        vec![
            "get:veer0",
            "setUp:veer0:true",
            "get:veer0",
            "setMTU:veer0:1492",
            "get:veer0",
            "setARP:veer0:true",
            "get:veer0",
            "getOffloads:veer0",
            "get:veer0",
            "clearMaster:veer0",
        ]
    );
}
