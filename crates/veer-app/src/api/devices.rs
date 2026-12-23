//! `/api/devices`, `/api/devices/{device}/policy`, `/api/devices/{mac}`,
//! `/api/devices/{mac}/name`, `/api/devices/cleanup` and
//! `/api/devices/settings`: the terminal table
//! (crate::device_table, docs/DEVICES.md).

use veer_gocompat::json::{self, GoValue};

use super::support::{write_error, Pm};
use super::{method_not_allowed, write_json};
use crate::api_request::{decode_json_request_body, API_JSON_BODY_MAX_BYTES};
use crate::dataplane_policy::go_value_from_serde;
use crate::device_table::{parse_name_body, parse_policy_body, DeviceTable, DeviceTableError, NoDeviceNetwork, DEVICE_AUTO_CLEANUP_MAX_DAYS};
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

/// A JSON request body as serde_json, or the 400 already written.
fn request_json(w: &mut ResponseWriter, r: &mut Request) -> Option<serde_json::Value> {
    let mut body = GoValue::Nil;
    if decode_json_request_body(w, r, &mut body, API_JSON_BODY_MAX_BYTES).is_err() {
        write_error(w, 400, "invalid request body");
        return None;
    }
    match json::marshal(&body).ok().and_then(|raw| serde_json::from_slice(&raw).ok()) {
        Some(request) => Some(request),
        None => {
            write_error(w, 400, "invalid request body");
            None
        }
    }
}

/// A JSON object body that may be empty: `{}` then.
fn optional_request_json(w: &mut ResponseWriter, r: &mut Request) -> Option<serde_json::Value> {
    let mut raw = Vec::new();
    r.body.limit(API_JSON_BODY_MAX_BYTES);
    if std::io::Read::read_to_end(&mut r.body, &mut raw).is_err() {
        write_error(w, 400, "invalid request body");
        return None;
    }
    if raw.iter().all(u8::is_ascii_whitespace) {
        return Some(serde_json::json!({}));
    }
    match serde_json::from_slice::<serde_json::Value>(&raw) {
        Ok(value) if value.is_object() => Some(value),
        _ => {
            write_error(w, 400, "invalid request body");
            None
        }
    }
}

/// A day count from 0 to [`DEVICE_AUTO_CLEANUP_MAX_DAYS`]; a field left
/// out is `missing`.
fn days_field(body: &serde_json::Value, name: &str, missing: Option<u32>) -> Result<u32, DeviceTableError> {
    let Some(fields) = body.as_object() else {
        return Err(DeviceTableError::Invalid("invalid request body".into()));
    };
    match fields.get(name) {
        None | Some(serde_json::Value::Null) => missing.ok_or_else(|| DeviceTableError::Invalid(format!("{name} is required"))),
        Some(value) => match value.as_u64() {
            Some(days) if days <= u64::from(DEVICE_AUTO_CLEANUP_MAX_DAYS) => Ok(days as u32),
            _ => Err(DeviceTableError::Invalid(format!("{name} must be an integer from 0 to {DEVICE_AUTO_CLEANUP_MAX_DAYS}"))),
        },
    }
}

/// `/api/devices/cleanup` (POST) and `/api/devices/settings` (GET, PUT):
/// docs/DEVICES.md 9.3, 9.5. Without a manager there is nothing to clean or
/// set (409).
fn handle_cleanup_routes(w: &mut ResponseWriter, r: &mut Request, pm: Pm<'_>, route: &str) {
    match (route, r.method.as_str()) {
        ("cleanup", "POST") => {
            let Some(body) = optional_request_json(w, r) else { return };
            let days = match days_field(&body, "offline_days", Some(0)) {
                Ok(days) => days,
                Err(err) => return write_device_error(w, &err),
            };
            let Some(pm) = pm else { return write_device_error(w, &DeviceTableError::Disabled) };
            match pm.clean_offline_devices(days, false) {
                Ok(removal) => write_json(w, 200, &go_value_from_serde(&removal.to_json())),
                Err(err) => write_device_error(w, &err),
            }
        }
        ("settings", "GET") => {
            let Some(pm) = pm else { return write_device_error(w, &DeviceTableError::Disabled) };
            write_json(w, 200, &go_value_from_serde(&serde_json::json!({"auto_cleanup_days": pm.device_auto_cleanup_days()})));
        }
        ("settings", "PUT") => {
            let Some(body) = request_json(w, r) else { return };
            let days = match days_field(&body, "auto_cleanup_days", None) {
                Ok(days) => days,
                Err(err) => return write_device_error(w, &err),
            };
            let Some(pm) = pm else { return write_device_error(w, &DeviceTableError::Disabled) };
            match pm.put_device_auto_cleanup_days(days) {
                Ok(days) => write_json(w, 200, &go_value_from_serde(&serde_json::json!({"auto_cleanup_days": days}))),
                Err(err) => write_device_error(w, &err),
            }
        }
        _ => method_not_allowed(w),
    }
}

/// `PUT /api/devices/{mac}/name` (docs/DEVICES.md 10). Without a manager
/// there is no list to find the device on (409).
fn handle_device_name(w: &mut ResponseWriter, r: &mut Request, pm: Pm<'_>, device: &str) {
    if r.method != "PUT" {
        return method_not_allowed(w);
    }
    let Some(request) = request_json(w, r) else { return };
    let result = parse_name_body(&request).and_then(|name| match pm {
        Some(pm) => pm.put_device_name(device, &name),
        None => crate::device_table::parse_device_ref(device).and(Err(DeviceTableError::Disabled)),
    });
    match result {
        Ok(view) => write_json(w, 200, &go_value_from_serde(&view.to_json())),
        Err(err) => write_device_error(w, &err),
    }
}

/// `/api/devices/{device}/policy` (PUT, DELETE), `/api/devices/{mac}`
/// (DELETE), `/api/devices/{mac}/name` (PUT) and the routes of
/// [`handle_cleanup_routes`].
pub fn handle_device_route(w: &mut ResponseWriter, r: &mut Request, pm: Pm<'_>) {
    let rest = r.url.path.strip_prefix("/api/devices/").unwrap_or_default().to_string();
    if matches!(rest.as_str(), "cleanup" | "settings") {
        return handle_cleanup_routes(w, r, pm, &rest);
    }
    if !rest.is_empty() && !rest.contains('/') {
        // docs/DEVICES.md 9.2.
        if r.method != "DELETE" {
            return method_not_allowed(w);
        }
        let result = match pm {
            Some(pm) => pm.remove_device(&rest),
            None => crate::device_table::parse_device_ref(&rest).and(Err(DeviceTableError::Disabled)),
        };
        return match result {
            Ok(removal) => write_json(w, 200, &go_value_from_serde(&removal.to_json())),
            Err(err) => write_device_error(w, &err),
        };
    }
    let device_of = |suffix: &str| rest.strip_suffix(suffix).filter(|device| !device.is_empty() && !device.contains('/'));
    if let Some(device) = device_of("/name") {
        return handle_device_name(w, r, pm, device);
    }
    let Some(device) = device_of("/policy") else {
        return write_error(w, 404, "not found");
    };
    match r.method.as_str() {
        "PUT" => {
            let Some(request) = request_json(w, r) else { return };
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
            ("PUT", "/api/devices/aa:bb:cc:dd:ee:01", "{}", 405),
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

    #[test]
    fn a_device_keeps_its_given_name_with_or_without_a_record() {
        // docs/DEVICES.md 10.
        for enabled in [false, true] {
            let db = open_test_db();
            let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), device_table: Some(DeviceTable::with_capacity(enabled, Some(db.db.clone()), 8, 1)), managed_network_runtime: Some(Arc::new(LeaseRuntime)), ..ProcessManager::bare() });
            let names = || {
                let (_, body) = call(Some(&pm), None, "GET", "/api/devices", "");
                body["devices"].as_array().unwrap().iter().map(|d| (d["mac"].as_str().unwrap()[15..].to_string(), d["name"].as_str().unwrap().to_string())).collect::<Vec<_>>()
            };
            let two = |a: &str, b: &str| vec![("01".to_string(), a.to_string()), ("02".to_string(), b.to_string())];
            assert_eq!(names(), two("", ""));
            // ee:01 has a static address, ee:02 a lease; neither has a record.
            let (code, body) = call(Some(&pm), None, "PUT", "/api/devices/AA-BB-CC-DD-EE-01/name", r#"{"name":"  书房 NAS "}"#);
            assert_eq!((code, body["name"].as_str(), body["mac"].as_str()), (200, Some("书房 NAS"), Some("aa:bb:cc:dd:ee:01")), "{body}");
            assert_eq!(body["reservation"]["remark"], "printer", "the answer is the device of the list");
            let (code, body) = call(Some(&pm), None, "PUT", "/api/devices/aa:bb:cc:dd:ee:02/name", r#"{"name":"Ann's phone"}"#);
            assert_eq!((code, body["name"].as_str(), body["hostname"].as_str()), (200, Some("Ann's phone"), Some("phone")), "{body}");
            assert_eq!(names(), two("书房 NAS", "Ann's phone"));
            assert!(stored(&db.db).is_empty(), "a name makes no record");
            if enabled {
                // A record comes and goes; a policy write answers with the name.
                let (_, body) = call(Some(&pm), None, "PUT", "/api/devices/aa:bb:cc:dd:ee:02/policy", r#"{"upload_kbps":100}"#);
                assert_eq!(body["name"], "Ann's phone");
                assert_eq!(call(Some(&pm), None, "DELETE", "/api/devices/aa:bb:cc:dd:ee:02/policy", "").0, 200);
                assert_eq!(call(Some(&pm), None, "DELETE", "/api/devices/aa:bb:cc:dd:ee:02", "").0, 200);
                assert_eq!(names(), two("书房 NAS", "Ann's phone"));
            }
            let longest = "名".repeat(64);
            for (device, body, want) in [
                ("aa:bb:cc:dd:ee:01", serde_json::json!({"name": longest}), 200),
                ("aa:bb:cc:dd:ee:01", serde_json::json!({"name": format!("{longest}x")}), 400),
                ("aa:bb:cc:dd:ee:01", serde_json::json!({"name": "a\nb"}), 400),
                ("aa:bb:cc:dd:ee:01", serde_json::json!({"name": 7}), 400),
                ("aa:bb:cc:dd:ee:01", serde_json::json!({}), 400),
                ("aa:bb:cc:dd:ee:01", serde_json::json!([]), 400),
                ("192.168.1.50", serde_json::json!({"name": "x"}), 400),
                ("01:00:5e:00:00:01", serde_json::json!({"name": "x"}), 400),
                ("aa:bb:cc:dd:ee:09", serde_json::json!({"name": "x"}), 404),
            ] {
                let (code, answer) = call(Some(&pm), None, "PUT", &format!("/api/devices/{device}/name"), &body.to_string());
                assert_eq!(code, want, "{device} {body}: {answer}");
                assert!(code == 200 || answer["error"].is_string(), "{answer}");
            }
            assert_eq!(names(), two(&longest, "Ann's phone"), "a refused name changes nothing");
            let (code, body) = call(Some(&pm), None, "PUT", "/api/devices/aa:bb:cc:dd:ee:01/name", r#"{"name":" "}"#);
            assert_eq!((code, body["name"].as_str()), (200, Some("")));
            assert_eq!(names(), two("", "Ann's phone"));
            assert_eq!(call(Some(&pm), None, "DELETE", "/api/devices/aa:bb:cc:dd:ee:02/name", "").0, 405);
        }
        assert_eq!(call(None, None, "PUT", "/api/devices/aa:bb:cc:dd:ee:01/name", r#"{"name":"x"}"#).0, 409);
        assert_eq!(call(None, None, "PUT", "/api/devices//name", r#"{"name":"x"}"#).0, 404);
    }

    fn stored(db: &Db) -> Vec<String> {
        veer_store::get_devices(db).unwrap().into_iter().map(|record| record.mac).collect()
    }

    #[test]
    fn a_record_is_deleted_only_offline_without_a_policy_or_a_reservation() {
        // docs/DEVICES.md 9.2. No LAN interface here, so every device is
        // offline: the rules that remain are the record, the policy and
        // the reservation (ee:01 has one, ee:02 only a lease).
        let db = open_test_db();
        let pm = Arc::new(ProcessManager {
            db: Some(db.db.clone()),
            device_table: Some(DeviceTable::with_capacity(true, Some(db.db.clone()), 8, 1)),
            managed_network_runtime: Some(Arc::new(LeaseRuntime)),
            ..ProcessManager::bare()
        });
        for (mac, body) in [("aa:bb:cc:dd:ee:01", r#"{"upload_kbps":100}"#), ("aa:bb:cc:dd:ee:03", r#"{"blocked":true}"#), ("aa:bb:cc:dd:ee:04", r#"{"upload_kbps":100}"#)] {
            let (code, body) = call(Some(&pm), None, "PUT", &format!("/api/devices/{mac}/policy"), body);
            assert_eq!(code, 200, "{body}");
        }
        for mac in ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:04"] {
            assert_eq!(call(Some(&pm), None, "DELETE", &format!("/api/devices/{mac}/policy"), "").0, 200);
        }
        let (code, body) = call(Some(&pm), None, "GET", "/api/devices", "");
        assert_eq!(code, 200);
        let removable: Vec<(String, bool)> = body["devices"].as_array().unwrap().iter().map(|d| (d["mac"].as_str().unwrap().to_string(), d["removable"].as_bool().unwrap())).collect();
        assert_eq!(
            removable,
            vec![("aa:bb:cc:dd:ee:01".into(), false), ("aa:bb:cc:dd:ee:02".into(), false), ("aa:bb:cc:dd:ee:03".into(), false), ("aa:bb:cc:dd:ee:04".into(), true)]
        );
        assert_eq!(body["cleanup"], serde_json::json!({"auto_cleanup_days": 30, "removable": 1}));

        for (path, want, says) in [
            ("/api/devices/aa:bb:cc:dd:ee:03", 409, "clear its policy"),
            ("/api/devices/aa:bb:cc:dd:ee:01", 409, "static IP reservation"),
            ("/api/devices/aa:bb:cc:dd:ee:02", 404, "no record"),
            ("/api/devices/192.168.1.50", 400, "MAC address"),
            ("/api/devices/not-a-device", 400, ""),
            ("/api/devices/01:00:5e:00:00:01", 400, ""),
        ] {
            let (code, body) = call(Some(&pm), None, "DELETE", path, "");
            assert_eq!(code, want, "{path}: {body}");
            assert!(body["error"].as_str().unwrap().contains(says), "{path}: {body}");
        }
        let (code, body) = call(Some(&pm), None, "DELETE", "/api/devices/AA-BB-CC-DD-EE-04", "");
        assert_eq!((code, body), (200, serde_json::json!({"removed": ["aa:bb:cc:dd:ee:04"], "count": 1})));
        assert_eq!(call(Some(&pm), None, "DELETE", "/api/devices/aa:bb:cc:dd:ee:04", "").0, 404);
        assert_eq!(stored(&db.db), vec!["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:03"]);
        assert!(!pm.device_table.as_ref().unwrap().snapshot_indices().contains_key(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x04]));
        let (_, body) = call(Some(&pm), None, "GET", "/api/devices", "");
        assert_eq!(body["cleanup"]["removable"], 0);
        assert_eq!(body["devices"].as_array().unwrap().len(), 3);
        // Other methods on a device.
        assert_eq!(call(Some(&pm), None, "GET", "/api/devices/aa:bb:cc:dd:ee:01", "").0, 405);
        // No manager: nothing to delete.
        assert_eq!(call(None, None, "DELETE", "/api/devices/aa:bb:cc:dd:ee:01", "").0, 409);
    }

    /// A table loaded with devices last seen at the given Unix times, the
    /// second argument a policy.
    fn loaded(enabled: bool, rows: &[(&str, i64, bool)]) -> (Arc<ProcessManager>, crate::db::test_support::TestDb) {
        let db = open_test_db();
        let records: Vec<veer_store::DeviceRecord> = rows
            .iter()
            .enumerate()
            .map(|(i, (mac, seen, blocked))| veer_store::DeviceRecord {
                mac: mac.to_string(),
                device_index: i as i64 + 1,
                blocked: *blocked,
                first_seen: crate::device_table::format_unix(*seen - 60),
                last_seen: crate::device_table::format_unix(*seen),
                ..Default::default()
            })
            .collect();
        for record in &records {
            veer_store::upsert_device(&db.db, record).unwrap();
        }
        let table = DeviceTable::with_capacity(enabled, Some(db.db.clone()), 8, 1);
        table.load(&records);
        (Arc::new(ProcessManager { db: Some(db.db.clone()), device_table: Some(table), ..ProcessManager::bare() }), db)
    }

    #[test]
    fn cleanup_removes_offline_records_by_age() {
        // docs/DEVICES.md 9.3, with the table on and off.
        let now = crate::device_table::unix_now();
        let day = 86_400;
        for enabled in [true, false] {
            let rows = [("aa:bb:cc:dd:ee:01", now - 40 * day, false), ("aa:bb:cc:dd:ee:02", now - 2 * day, false), ("aa:bb:cc:dd:ee:03", now - 90 * day, true)];
            let (pm, db) = loaded(enabled, &rows);
            for (body, want) in [(r#"{"offline_days":-1}"#, 400), (r#"{"offline_days":3651}"#, 400), (r#"{"offline_days":"30"}"#, 400), ("[]", 400), ("{", 400)] {
                assert_eq!(call(Some(&pm), None, "POST", "/api/devices/cleanup", body).0, want, "{body}");
            }
            assert_eq!(stored(&db.db).len(), 3);
            let (code, body) = call(Some(&pm), None, "POST", "/api/devices/cleanup", r#"{"offline_days":30}"#);
            assert_eq!((code, body), (200, serde_json::json!({"removed": ["aa:bb:cc:dd:ee:01"], "count": 1})), "enabled {enabled}");
            // No body: every offline device without a policy.
            let (code, body) = call(Some(&pm), None, "POST", "/api/devices/cleanup", "");
            assert_eq!((code, body), (200, serde_json::json!({"removed": ["aa:bb:cc:dd:ee:02"], "count": 1})));
            let (code, body) = call(Some(&pm), None, "POST", "/api/devices/cleanup", "{}");
            assert_eq!((code, body), (200, serde_json::json!({"removed": [], "count": 0})));
            assert_eq!(stored(&db.db), vec!["aa:bb:cc:dd:ee:03"], "the blocked device stays");
            let (_, body) = call(Some(&pm), None, "GET", "/api/devices", "");
            assert_eq!(body["devices"].as_array().unwrap().len(), 1);
            assert_eq!(call(Some(&pm), None, "GET", "/api/devices/cleanup", "").0, 405);
        }
        assert_eq!(call(None, None, "POST", "/api/devices/cleanup", "").0, 409);
    }

    #[test]
    fn the_cleanup_setting_is_stored_and_checked() {
        let (pm, db) = loaded(true, &[]);
        assert_eq!(call(Some(&pm), None, "GET", "/api/devices/settings", ""), (200, serde_json::json!({"auto_cleanup_days": 30})));
        for body in [r#"{}"#, r#"{"auto_cleanup_days":3651}"#, r#"{"auto_cleanup_days":1.5}"#, r#"{"auto_cleanup_days":true}"#, r#"{"other":1}"#] {
            assert_eq!(call(Some(&pm), None, "PUT", "/api/devices/settings", body).0, 400, "{body}");
        }
        assert_eq!(call(Some(&pm), None, "PUT", "/api/devices/settings", r#"{"auto_cleanup_days":7}"#), (200, serde_json::json!({"auto_cleanup_days": 7})));
        assert_eq!(call(Some(&pm), None, "GET", "/api/devices", "").1["cleanup"]["auto_cleanup_days"], 7);
        // Kept in the store: a new daemon reads it.
        let next = ProcessManager { db: Some(db.db.clone()), ..ProcessManager::bare() };
        assert_eq!(next.device_auto_cleanup_days(), 7);
        assert_eq!(call(Some(&pm), None, "PUT", "/api/devices/settings", r#"{"auto_cleanup_days":0}"#).0, 200);
        assert_eq!(veer_store::get_device_setting(&db.db, "auto_cleanup_days").unwrap(), Some(0));
        assert_eq!(call(Some(&pm), None, "POST", "/api/devices/settings", "{}").0, 405);
        assert_eq!(call(None, None, "GET", "/api/devices/settings", "").0, 409);
    }

    #[test]
    fn the_monitor_cleans_old_records_hourly_after_a_delay() {
        // docs/DEVICES.md 9.4.
        use crate::device_inventory::{DEVICE_AUTO_CLEANUP_EVERY, DEVICE_AUTO_CLEANUP_FIRST};
        let now = crate::device_table::unix_now();
        let day = 86_400;
        let (pm, db) = loaded(true, &[("aa:bb:cc:dd:ee:01", now - 31 * day, false), ("aa:bb:cc:dd:ee:02", now - 29 * day, false), ("aa:bb:cc:dd:ee:03", now - 300 * day, true)]);
        let start = std::time::Instant::now();
        pm.auto_clean_devices(start);
        pm.auto_clean_devices(start + DEVICE_AUTO_CLEANUP_FIRST - std::time::Duration::from_secs(1));
        assert_eq!(stored(&db.db).len(), 3, "not before the first delay");
        pm.auto_clean_devices(start + DEVICE_AUTO_CLEANUP_FIRST);
        assert_eq!(stored(&db.db), vec!["aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03"]);
        // Off: the next run removes nothing.
        pm.put_device_auto_cleanup_days(0).unwrap();
        pm.auto_clean_devices(start + DEVICE_AUTO_CLEANUP_FIRST + DEVICE_AUTO_CLEANUP_EVERY);
        // A shorter setting acts on the run after.
        pm.put_device_auto_cleanup_days(1).unwrap();
        pm.auto_clean_devices(start + DEVICE_AUTO_CLEANUP_FIRST + DEVICE_AUTO_CLEANUP_EVERY + std::time::Duration::from_secs(60));
        assert_eq!(stored(&db.db).len(), 2, "within the hour");
        pm.auto_clean_devices(start + DEVICE_AUTO_CLEANUP_FIRST + DEVICE_AUTO_CLEANUP_EVERY * 2);
        assert_eq!(stored(&db.db), vec!["aa:bb:cc:dd:ee:03"]);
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
