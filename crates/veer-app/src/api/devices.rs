//! `/api/devices` and `/api/devices/{device}/policy`: the terminal table
//! (crate::device_table, docs/DEVICES.md).

use veer_gocompat::json::{self, GoValue};

use super::support::{write_error, Pm};
use super::{method_not_allowed, write_json};
use crate::api_request::{decode_json_request_body, API_JSON_BODY_MAX_BYTES};
use crate::dataplane_policy::go_value_from_serde;
use crate::device_table::{parse_policy_body, DeviceTable, DeviceTableError, NoDeviceNetwork};
use crate::gohttp::{Request, ResponseWriter};
use veer_store::Db;

fn write_device_error(w: &mut ResponseWriter, err: &DeviceTableError) {
    write_error(w, err.status(), &err.message());
}

/// `GET /api/devices`; `?connections=1` adds each device's live flows
/// (docs/DEVICES.md 7.4).
pub fn handle_list_devices(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let connections = matches!(r.query().get("connections").as_str(), "1" | "true");
    let list = match pm {
        Some(pm) => pm.list_devices(connections),
        None => DeviceTable::new(false, db.cloned()).list(&NoDeviceNetwork, 0),
    };
    match list {
        Ok(list) => write_json(w, 200, &go_value_from_serde(&list.to_json())),
        Err(err) => write_device_error(w, &err),
    }
}

/// `/api/devices/{device}/policy`: PUT and DELETE.
pub fn handle_device_route(w: &mut ResponseWriter, r: &mut Request, pm: Pm<'_>) {
    let rest = r.url.path.strip_prefix("/api/devices/").unwrap_or_default().to_string();
    let Some(device) = rest.strip_suffix("/policy").filter(|device| !device.is_empty() && !device.contains('/')) else {
        return write_error(w, 404, "not found");
    };
    match r.method.as_str() {
        "PUT" => {
            let mut body = GoValue::Nil;
            if decode_json_request_body(w, r, &mut body, API_JSON_BODY_MAX_BYTES).is_err() {
                return write_error(w, 400, "invalid request body");
            }
            let request: serde_json::Value = match json::marshal(&body).ok().and_then(|raw| serde_json::from_slice(&raw).ok()) {
                Some(request) => request,
                None => return write_error(w, 400, "invalid request body"),
            };
            let policy = match parse_policy_body(&request) {
                Ok(policy) => policy,
                Err(err) => return write_device_error(w, &err),
            };
            let result = match pm {
                Some(pm) => pm.put_device_policy(device, policy),
                None => crate::device_table::parse_device_ref(device).and(Err(DeviceTableError::Disabled)),
            };
            match result {
                Ok(view) => write_json(w, 200, &go_value_from_serde(&view.to_json())),
                Err(err) => write_device_error(w, &err),
            }
        }
        "DELETE" => {
            let result = match pm {
                Some(pm) => pm.delete_device_policy(device),
                None => crate::device_table::parse_device_ref(device).and(Err(DeviceTableError::Disabled)),
            };
            match result {
                Ok(view) => write_json(w, 200, &go_value_from_serde(&view.to_json())),
                Err(err) => write_device_error(w, &err),
            }
        }
        _ => method_not_allowed(w),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::db::test_support::open_test_db;
    use crate::device_table::DeviceTable;
    use crate::procmgr::ProcessManager;

    fn call(pm: Option<&Arc<ProcessManager>>, db: Option<&Db>, method: &str, path: &str, body: &str) -> (u16, serde_json::Value) {
        let mut req = Request::new(method, path, body.as_bytes().to_vec());
        if !body.is_empty() {
            req.header.set("Content-Type", "application/json");
        }
        let mut rec = ResponseWriter::for_request(&req);
        if path.split('?').next() == Some("/api/devices") {
            handle_list_devices(&mut rec, &mut req, db, pm);
        } else {
            handle_device_route(&mut rec, &mut req, pm);
        }
        (rec.code(), serde_json::from_slice(rec.body()).unwrap_or(serde_json::Value::Null))
    }

    fn manager(enabled: bool, capacity: u32) -> (Arc<ProcessManager>, crate::db::test_support::TestDb) {
        let db = open_test_db();
        let table = DeviceTable::with_capacity(enabled, Some(db.db.clone()), capacity, 1);
        let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), device_table: Some(table), ..ProcessManager::bare() });
        (pm, db)
    }

    #[test]
    fn policies_are_set_listed_and_cleared() {
        let (pm, _db) = manager(true, 1);
        let (code, body) = call(Some(&pm), None, "GET", "/api/devices", "");
        assert_eq!((code, body["enabled"].as_bool(), body["capacity"].as_u64()), (200, Some(true), Some(4095)));
        assert_eq!(body["devices"], serde_json::json!([]));

        let (code, body) = call(Some(&pm), None, "PUT", "/api/devices/AA-BB-CC-DD-EE-01/policy", r#"{"download_kbps":10000}"#);
        assert_eq!(code, 200, "{body}");
        assert_eq!((body["mac"].as_str(), body["download_kbps"].as_u64(), body["upload_kbps"].as_u64()), (Some("aa:bb:cc:dd:ee:01"), Some(10_000), Some(0)));
        assert_eq!(body["blocked"], false);
        assert_eq!(body["addresses"], serde_json::json!([]));

        let (code, body) = call(Some(&pm), None, "GET", "/api/devices", "");
        assert_eq!(code, 200);
        assert_eq!(body["devices"][0]["download_kbps"], 10_000);

        // One index, taken by a device with a policy.
        let (code, body) = call(Some(&pm), None, "PUT", "/api/devices/aa:bb:cc:dd:ee:02/policy", r#"{"blocked":true}"#);
        assert_eq!((code, body["error"].is_string()), (507, true), "{body}");

        let (code, body) = call(Some(&pm), None, "DELETE", "/api/devices/aa:bb:cc:dd:ee:01/policy", "");
        assert_eq!((code, body["download_kbps"].as_u64()), (200, Some(0)), "{body}");
        let (code, _) = call(Some(&pm), None, "DELETE", "/api/devices/aa:bb:cc:dd:ee:03/policy", "");
        assert_eq!(code, 404);
    }

    #[test]
    fn bad_requests_are_refused() {
        let (pm, _db) = manager(true, 8);
        for (method, path, body, want) in [
            ("PUT", "/api/devices/01:00:5e:00:00:01/policy", "{}", 400),
            ("PUT", "/api/devices/not-a-device/policy", "{}", 400),
            ("PUT", "/api/devices/aa:bb:cc:dd:ee:01/policy", r#"{"upload_kbps":10000001}"#, 400),
            ("PUT", "/api/devices/aa:bb:cc:dd:ee:01/policy", r#"{"blocked":"yes"}"#, 400),
            ("PUT", "/api/devices/aa:bb:cc:dd:ee:01/policy", "{", 400),
            ("PUT", "/api/devices/192.168.1.50/policy", "{}", 404),
            ("DELETE", "/api/devices/192.168.1.50/policy", "", 404),
            ("PUT", "/api/devices/aa:bb:cc:dd:ee:01", "{}", 404),
            ("PUT", "/api/devices//policy", "{}", 404),
            ("POST", "/api/devices/aa:bb:cc:dd:ee:01/policy", "{}", 405),
        ] {
            let (code, body) = call(Some(&pm), None, method, path, body);
            assert_eq!(code, want, "{method} {path}: {body}");
            if code != 405 {
                assert!(body["error"].is_string(), "{method} {path}: {body}");
            }
        }
    }

    #[test]
    fn an_off_table_lists_the_store_and_refuses_writes() {
        let (pm, db) = manager(false, 8);
        veer_store::upsert_device(&db.db, &veer_store::DeviceRecord { mac: "aa:bb:cc:dd:ee:01".into(), device_index: 3, blocked: true, upload_bytes: 9, ..Default::default() }).unwrap();
        let (code, body) = call(Some(&pm), None, "GET", "/api/devices", "");
        assert_eq!((code, body["enabled"].as_bool()), (200, Some(false)));
        assert_eq!((body["devices"][0]["blocked"].as_bool(), body["devices"][0]["upload_bytes"].as_u64()), (Some(true), Some(9)));
        let (code, _) = call(Some(&pm), None, "PUT", "/api/devices/aa:bb:cc:dd:ee:01/policy", "{}");
        assert_eq!(code, 409);
        let (code, _) = call(Some(&pm), None, "DELETE", "/api/devices/aa:bb:cc:dd:ee:01/policy", "");
        assert_eq!(code, 409);
        // No manager: the store, read-only.
        let (code, body) = call(None, Some(&db.db), "GET", "/api/devices", "");
        assert_eq!((code, body["devices"].as_array().map(Vec::len)), (200, Some(1)));
        let (code, _) = call(None, None, "PUT", "/api/devices/aa:bb:cc:dd:ee:01/policy", "{}");
        assert_eq!(code, 409);
    }

    /// A managed network runtime with one lease and one reservation.
    struct LeaseRuntime;

    impl crate::managed_network_runtime::ManagedNetworkRuntime for LeaseRuntime {
        fn reconcile(&self, _items: &[crate::model::ManagedNetwork], _reservations: &[crate::model::ManagedNetworkReservation]) -> anyhow::Result<()> {
            Ok(())
        }
        fn snapshot_status(&self) -> std::collections::BTreeMap<i64, crate::managed_network_runtime::ManagedNetworkRuntimeStatus> {
            Default::default()
        }
        fn close(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn dhcpv4_leases(&self) -> Vec<crate::managed_network_runtime::ManagedNetworkDHCPv4LeaseRecord> {
            vec![crate::managed_network_runtime::ManagedNetworkDHCPv4LeaseRecord {
                bridge: "br-lan".into(),
                client_key: vec![1],
                mac: "aa:bb:cc:dd:ee:02".into(),
                ip: "192.168.1.50".into(),
                hostname: "phone".into(),
                expires_at: 1_800_000_000,
            }]
        }
        fn dhcpv4_configs(&self) -> Vec<crate::managed_network_runtime::ManagedNetworkDHCPv4Config> {
            vec![crate::managed_network_runtime::ManagedNetworkDHCPv4Config {
                bridge: "br-lan".into(),
                reservations: vec![veer_managednet::DHCPv4Reservation { mac_address: "AA:BB:CC:DD:EE:01".into(), ipv4_address: "192.168.1.20".into(), remark: "printer".into() }],
                ..Default::default()
            }]
        }
    }

    #[test]
    fn the_list_merges_the_inventory_whether_or_not_the_table_is_on() {
        for enabled in [false, true] {
            let db = open_test_db();
            let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), device_table: Some(DeviceTable::with_capacity(enabled, Some(db.db.clone()), 8, 1)), managed_network_runtime: Some(Arc::new(LeaseRuntime)), ..ProcessManager::bare() });
            if enabled {
                let (code, body) = call(Some(&pm), None, "PUT", "/api/devices/aa:bb:cc:dd:ee:01/policy", r#"{"blocked":true}"#);
                assert_eq!(code, 200, "{body}");
                // The policy answer carries the inventory fields.
                assert_eq!(body["reservation"], serde_json::json!({"interface": "br-lan", "address": "192.168.1.20", "remark": "printer"}));
                assert_eq!(body["sources"], serde_json::json!(["table", "reservation"]));
            } else {
                veer_store::upsert_device(&db.db, &veer_store::DeviceRecord { mac: "aa:bb:cc:dd:ee:01".into(), device_index: 1, blocked: true, ..Default::default() }).unwrap();
            }
            let (code, body) = call(Some(&pm), None, "GET", "/api/devices", "");
            assert_eq!((code, body["enabled"].as_bool()), (200, Some(enabled)), "{body}");
            let devices = body["devices"].as_array().cloned().unwrap_or_default();
            assert_eq!(devices.len(), 2, "{body}");
            let stored = &devices[0];
            assert_eq!((stored["mac"].as_str(), stored["blocked"].as_bool()), (Some("aa:bb:cc:dd:ee:01"), Some(true)));
            assert_eq!(stored["sources"], serde_json::json!(["table", "reservation"]));
            assert_eq!(stored["reservation"]["remark"], "printer");
            assert!(stored.get("lease").is_none());
            assert_eq!((stored["online"].as_bool(), stored["port"].as_str(), stored["hostname"].as_str()), (Some(false), Some(""), Some("")));
            let leased = &devices[1];
            assert_eq!(leased["mac"], "aa:bb:cc:dd:ee:02");
            assert_eq!(leased["sources"], serde_json::json!(["lease"]));
            assert_eq!(leased["hostname"], "phone");
            assert_eq!(leased["lease"], serde_json::json!({"interface": "br-lan", "address": "192.168.1.50", "expires_at": "2027-01-15T08:00:00Z"}));
            assert!(leased.get("reservation").is_none());
            assert_eq!((leased["upload_bytes"].as_u64(), leased["first_seen"].as_str(), leased["interface"].as_str()), (Some(0), Some(""), Some("")));
            assert_eq!(leased["addresses"], serde_json::json!([]));
        }
    }

    /// A kernel runtime that only evicts flows, and says how often.
    struct EvictingRuntime {
        evictions: std::sync::atomic::AtomicUsize,
    }

    impl crate::dataplane_policy::KernelPolicyRuntime for EvictingRuntime {
        fn evict_flows(&self, _filter: &crate::dataplane_policy::FlowEvictFilter) -> anyhow::Result<crate::dataplane_policy::FlowEvictResult> {
            self.evictions.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(crate::dataplane_policy::FlowEvictResult { flows: 3 })
        }
    }

    impl crate::kernel_runtime::KernelRuleRuntime for EvictingRuntime {
        fn available(&self) -> (bool, String) {
            (true, String::new())
        }
        fn reconcile(&self, _rules: &[crate::model::Rule]) -> anyhow::Result<crate::kernel_runtime::KernelRuleApplyResults> {
            Ok(Default::default())
        }
        fn snapshot_stats(&self) -> anyhow::Result<crate::kernel_runtime::KernelRuleStatsSnapshot> {
            Ok(Default::default())
        }
        fn maintain(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn snapshot_assignments(&self) -> std::collections::BTreeMap<i64, String> {
            Default::default()
        }
        fn close(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn as_policy(&self) -> Option<&dyn crate::dataplane_policy::KernelPolicyRuntime> {
            Some(self)
        }
    }

    #[test]
    fn a_block_evicts_the_flows_of_the_device_once() {
        // docs/DEVICES.md 8.2. The MAC resolves through the neighbour table
        // of the platform: Linux only; elsewhere the block stands and only
        // logs that it could not evict.
        let db = open_test_db();
        let runtime = Arc::new(EvictingRuntime { evictions: Default::default() });
        let pm = Arc::new(ProcessManager {
            db: Some(db.db.clone()),
            device_table: Some(DeviceTable::with_capacity(true, Some(db.db.clone()), 8, 1)),
            kernel_runtime: Some(runtime.clone()),
            ..ProcessManager::bare()
        });
        let evictions = || runtime.evictions.load(std::sync::atomic::Ordering::SeqCst);
        let put = |body: &str| {
            let (code, body) = call(Some(&pm), None, "PUT", "/api/devices/aa:bb:cc:dd:ee:01/policy", body);
            assert_eq!(code, 200, "{body}");
            body
        };
        let body = put(r#"{"upload_kbps":1000}"#);
        assert!(body.get("evicted").is_none(), "{body}");
        let body = put(r#"{"upload_kbps":1000,"blocked":true}"#);
        assert_eq!(body["blocked"], true);
        if cfg!(target_os = "linux") {
            assert_eq!((evictions(), body["evicted"].as_u64()), (1, Some(3)), "{body}");
        } else {
            assert_eq!(evictions(), 0);
            assert!(body.get("evicted").is_none(), "{body}");
        }
        let calls = evictions();
        // Already blocked, a new limit, an unblock: no eviction.
        for body in [r#"{"upload_kbps":1000,"blocked":true}"#, r#"{"blocked":true}"#, r#"{"upload_kbps":1000}"#] {
            let body = put(body);
            assert!(body.get("evicted").is_none(), "{body}");
        }
        let (code, _) = call(Some(&pm), None, "DELETE", "/api/devices/aa:bb:cc:dd:ee:01/policy", "");
        assert_eq!(code, 200);
        assert_eq!(evictions(), calls);
    }

    /// A kernel runtime that only counts flows by terminal index.
    struct TerminalFlows {
        /// None: an engine that keeps no terminals.
        counts: Option<std::collections::BTreeMap<u32, u64>>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl crate::kernel_runtime::KernelRuleRuntime for TerminalFlows {
        fn available(&self) -> (bool, String) {
            (true, String::new())
        }
        fn reconcile(&self, _rules: &[crate::model::Rule]) -> anyhow::Result<crate::kernel_runtime::KernelRuleApplyResults> {
            Ok(Default::default())
        }
        fn snapshot_stats(&self) -> anyhow::Result<crate::kernel_runtime::KernelRuleStatsSnapshot> {
            Ok(Default::default())
        }
        fn maintain(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn snapshot_assignments(&self) -> std::collections::BTreeMap<i64, String> {
            Default::default()
        }
        fn close(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn count_flows_by_terminal(&self) -> anyhow::Result<Option<std::collections::BTreeMap<u32, u64>>> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.counts.clone())
        }
    }

    #[test]
    fn connections_are_counted_on_request_and_kept_five_seconds() {
        let db = open_test_db();
        let table = DeviceTable::with_capacity(true, Some(db.db.clone()), 8, 1);
        let runtime = Arc::new(TerminalFlows { counts: Some([(1, 3), (7, 9)].into_iter().collect()), calls: Default::default() });
        let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), device_table: Some(table), kernel_runtime: Some(runtime.clone()), ..ProcessManager::bare() });
        for mac in ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"] {
            let (code, body) = call(Some(&pm), None, "PUT", &format!("/api/devices/{mac}/policy"), r#"{"blocked":true}"#);
            assert_eq!(code, 200, "{body}");
        }
        let indices = pm.device_table.as_ref().unwrap().snapshot_indices();
        assert_eq!(indices.values().copied().collect::<Vec<_>>(), vec![1, 2], "{indices:?}");

        // Without the parameter: the sample time, no count.
        let before = crate::device_table::unix_now_ms();
        let (code, body) = call(Some(&pm), None, "GET", "/api/devices", "");
        assert_eq!(code, 200);
        assert!(body["sampled_at_ms"].as_i64().unwrap() >= before, "{body}");
        assert!(body.get("connections_sampled_at_ms").is_none(), "{body}");
        assert!(body["devices"].as_array().unwrap().iter().all(|device| device.get("connections").is_none()), "{body}");
        assert_eq!(runtime.calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        // With it: each device of the table, 0 when it has no flow; a
        // terminal index no device holds is left out.
        let (code, body) = call(Some(&pm), None, "GET", "/api/devices?connections=1", "");
        assert_eq!(code, 200);
        assert!(body["connections_sampled_at_ms"].as_i64().unwrap() >= before, "{body}");
        let counts: Vec<(String, u64)> = body["devices"].as_array().unwrap().iter().map(|d| (d["mac"].as_str().unwrap().to_string(), d["connections"].as_u64().unwrap())).collect();
        assert_eq!(counts, vec![("aa:bb:cc:dd:ee:01".to_string(), 3), ("aa:bb:cc:dd:ee:02".to_string(), 0)]);
        let first = body["connections_sampled_at_ms"].clone();

        // A second list within 5 s reuses the count.
        let (_, body) = call(Some(&pm), None, "GET", "/api/devices?connections=true", "");
        assert_eq!((body["connections_sampled_at_ms"].clone(), runtime.calls.load(std::sync::atomic::Ordering::SeqCst)), (first, 1));
        assert_eq!(body["devices"][0]["connections"], 3);
    }

    #[test]
    fn connections_need_the_table_and_a_runtime_that_counts() {
        // The table off: no count, no sample time.
        let db = open_test_db();
        let runtime = Arc::new(TerminalFlows { counts: Some([(1, 3)].into_iter().collect()), calls: Default::default() });
        let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), device_table: Some(DeviceTable::with_capacity(false, Some(db.db.clone()), 8, 1)), kernel_runtime: Some(runtime.clone()), ..ProcessManager::bare() });
        let (code, body) = call(Some(&pm), None, "GET", "/api/devices?connections=1", "");
        assert_eq!((code, body["sampled_at_ms"].as_i64()), (200, Some(0)), "{body}");
        assert!(body.get("connections_sampled_at_ms").is_none(), "{body}");
        assert_eq!(runtime.calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        // The table on, a runtime that keeps no terminals: no count.
        let db = open_test_db();
        let pm = Arc::new(ProcessManager {
            db: Some(db.db.clone()),
            device_table: Some(DeviceTable::with_capacity(true, Some(db.db.clone()), 8, 1)),
            kernel_runtime: Some(Arc::new(TerminalFlows { counts: None, calls: Default::default() })),
            ..ProcessManager::bare()
        });
        let (code, body) = call(Some(&pm), None, "PUT", "/api/devices/aa:bb:cc:dd:ee:01/policy", r#"{"blocked":true}"#);
        assert_eq!(code, 200, "{body}");
        let (code, body) = call(Some(&pm), None, "GET", "/api/devices?connections=1", "");
        assert_eq!(code, 200);
        assert!(body.get("connections_sampled_at_ms").is_none(), "{body}");
    }
}
