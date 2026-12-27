use std::sync::Arc;

use super::*;
use crate::model::{Config, PluginControl};
use crate::plugin_control_runtime::test_support::{plugins_enabled_test_config, runtime_test_host};
use crate::plugin_control_runtime::{new_plugin_control_manager, PluginControlControllers, PluginControlManager};
use crate::plugin_control_script::test_engine::run_test_js;
use crate::model::LoadedPlugin;

struct Closer(Arc<PluginControlManager>);

impl Drop for Closer {
    fn drop(&mut self) {
        let _ = self.0.close_runtime();
    }
}

fn plugin(permissions: &[&str]) -> LoadedPlugin {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = "devices_plugin".to_string();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl {
        main: "control.js".to_string(),
        permissions: permissions.iter().map(|value| value.to_string()).collect(),
        ..Default::default()
    }));
    plugin
}

/// A daemon with the table off and one stored device.
fn manager() -> (Arc<crate::procmgr::ProcessManager>, crate::db::test_support::TestDb) {
    let db = crate::db::test_support::open_test_db();
    veer_store::upsert_device(&db.db, &veer_store::DeviceRecord { mac: "aa:bb:cc:dd:ee:01".into(), device_index: 3, blocked: true, ..Default::default() }).unwrap();
    let pm = Arc::new(crate::procmgr::ProcessManager {
        db: Some(db.db.clone()),
        device_table: Some(crate::device_table::DeviceTable::new(false, Some(db.db.clone()))),
        ..crate::procmgr::ProcessManager::bare()
    });
    (pm, db)
}

fn runtime(pm: &Arc<crate::procmgr::ProcessManager>) -> Arc<PluginControlManager> {
    let controllers = PluginControlControllers { devices: Some(Arc::new(ProcessManagerDevices(Arc::downgrade(pm)))), ..Default::default() };
    new_plugin_control_manager(None, Some(Arc::new(plugins_enabled_test_config(Config::default()))), controllers).unwrap()
}

#[test]
fn devices_list_needs_devices_read() {
    let (pm, _db) = manager();
    let rt = runtime(&pm);
    let _closer = Closer(rt.clone());
    // Other read permissions do not carry it.
    let host = runtime_test_host(&rt, &plugin(&["dataplane.flow_evict", "dataplane.accounting_read", "net.admin"]), false);
    let err = run_test_js(&host, "devices.list()").unwrap_err();
    assert!(err.contains("permission devices.read is required"), "{err}");
}

#[test]
fn devices_list_answers_the_api_object() {
    let (pm, _db) = manager();
    let rt = runtime(&pm);
    let _closer = Closer(rt.clone());
    let host = runtime_test_host(&rt, &plugin(&["devices.read"]), false);
    let got = run_test_js(&host, "devices.list()").unwrap().json.expect("a JSON result");
    let want = crate::dataplane_policy::go_value_from_serde(&pm.list_devices(false).unwrap().to_json());
    // The script hands numbers back as floats: compare the JSON text.
    let text = |value: &veer_gocompat::json::GoValue| String::from_utf8(veer_gocompat::json::marshal(value).unwrap()).unwrap();
    assert_eq!(text(&got), text(&want));
    let list = got.get("devices").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].get("mac").and_then(|v| v.as_str()), Some("aa:bb:cc:dd:ee:01"));
    assert_eq!(list[0].get("sources").and_then(|v| v.as_array()).map(Vec::len), Some(1));
}

/// The device docs/PLUGIN-AI.md shows has the fields plugins get.
#[test]
fn the_plugin_guide_shows_the_fields_of_a_device() {
    use crate::device_table::{DeviceLease, DeviceList, DeviceReservation, DeviceView};
    let guide = include_str!("../../../../docs/PLUGIN-AI.md").replace('\r', "");
    let block = guide.split_once("\n**Devices.** ").and_then(|(_, rest)| rest.split_once("```json\n")).and_then(|(_, rest)| rest.split_once("\n```\n")).expect("the block of devices.list").0;
    let shown: serde_json::Value = serde_json::from_str(block).expect("JSON");
    // `connections` is counted only for the panel.
    let mut latency = crate::tcp_latency::TcpLatencyHistogram::default();
    latency.buckets[0] = 1;
    let device = DeviceView { lease: Some(DeviceLease::default()), reservation: Some(DeviceReservation::default()), tcp_latency: Some(latency), ..Default::default() };
    let real = DeviceList { devices: vec![device], ..Default::default() }.to_json();
    let keys = |value: &serde_json::Value| value.as_object().expect("an object").keys().cloned().collect::<std::collections::BTreeSet<_>>();
    assert!(keys(&shown).is_subset(&keys(&real)), "{shown}");
    let (shown, real) = (&shown["devices"][0], &real["devices"][0]);
    assert_eq!(keys(shown), keys(real));
    for field in ["lease", "reservation", "tcp_latency"] {
        assert_eq!(keys(&shown[field]), keys(&real[field]), "{field}");
    }
    let sources = [crate::device_table::DEVICE_SOURCE_TABLE, crate::device_table::DEVICE_SOURCE_NEIGHBOUR, crate::device_table::DEVICE_SOURCE_LEASE, crate::device_table::DEVICE_SOURCE_RESERVATION];
    assert_eq!(shown["sources"], serde_json::json!(sources));
}

#[test]
fn devices_list_without_a_controller_throws() {
    let rt = new_plugin_control_manager(None, Some(Arc::new(plugins_enabled_test_config(Config::default()))), PluginControlControllers::default()).unwrap();
    let _closer = Closer(rt.clone());
    let host = runtime_test_host(&rt, &plugin(&["devices.read"]), false);
    let err = run_test_js(&host, "devices.list()").unwrap_err();
    assert!(err.contains("devices.list: device inventory is unavailable"), "{err}");
}
