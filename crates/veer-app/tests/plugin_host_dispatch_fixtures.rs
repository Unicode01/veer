//! Host method dispatch against the Go daemon (`callPluginHostMethod`):
//! tests/fixtures/plugin_host_dispatch/cases.json holds generated calls
//! (every method of this group with valid arguments, wrong arity, wrong
//! types, JS-coercion edge cases, limits at and over the boundary, JSON at
//! the depth and key-length limits; and each method's first call in every
//! phase, context and permission set), results.jsonl what Go makes of each,
//! from tests/gocompat/plugin_host_dispatch_fixture_test.go.txt. Each case
//! decodes its arguments as a native plugin's JSON arrives (numbers as
//! float64) and calls the method on a host without a runtime, as the Go
//! capability probe builds it, sharing one fresh SQLite database in case
//! order. Value, undefined flag, error text and the registration surface
//! must match byte for byte; timestamps, random bytes and the host
//! environment (`os`, `arch`, kernel release, feature availability) are
//! masked on both sides.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_app::model::{LoadedPlugin, PluginControl, PluginNetAccess, PluginObject, PluginResource};
use veer_app::plugin_control_runtime::pending::{
    PluginControlL2ExchangeManyRequest, PluginControlL2ExchangeRequest, PluginControlL2Frame, PluginControlL2RecvManyRequest,
    PluginControlL2RecvRequest, PluginControlL2SendRequest, PluginControlL2Timeout, PluginControlL2Transport, PluginControlUDPAddr, PluginControlUDPDatagram,
    PluginControlUDPExchangeRequest, PluginControlUDPRecvRequest, PluginControlUDPResult, PluginControlUDPSendRequest, PluginControlUDPTimeout,
    PluginControlUDPTransport, PluginEBPFMapScanController, PluginEBPFMapScanEntry, PluginEBPFMapScanRequest, PluginEBPFMapScanResult,
    PluginEBPFRingReadController, PluginEBPFRingReadRequest, PluginEBPFRingReadResult, PluginEBPFRingRecord,
};
use veer_app::plugin_control_runtime::{PluginControlControllers, PluginControlHost, PluginEBPFMapController, PluginEBPFPerCPUMapController};
use veer_app::plugin_host_protocol::decode_plugin_host_json_value;
use veer_app::plugin_manifest::normalize_plugin_resource;
use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, GoSlice, GoValue, RawJson};

const CASES: &[u8] = include_bytes!("fixtures/plugin_host_dispatch/cases.json");
const RESULTS: &str = include_str!("fixtures/plugin_host_dispatch/results.jsonl");

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Case ["app.riirDispatchCase"] {
        name: String => "name",
        method: String => "method",
        args: String => "args",
        permissions: GoSlice<String> => "permissions",
        phase: String => "phase",
        worker: bool => "worker" [omitempty],
        mask: String => "mask" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CaseResult ["app.riirDispatchResult"] {
        name: String => "name",
        value: RawJson => "value" [omitempty],
        undefined: bool => "undefined" [omitempty],
        error: String => "error" [omitempty],
        surface: RawJson => "surface",
    }
}

// ---- fakes (as in the Go fixture) ----

struct Controller;

fn map_failed(object_id: &str, map_name: &str) -> anyhow::Error {
    anyhow!("map {object_id}/{map_name} failed")
}

impl PluginEBPFMapController for Controller {
    fn get_plugin_map_value(&self, _: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<u8>> {
        if map_name == "fail" {
            return Err(map_failed(object_id, map_name));
        }
        let mut out = vec![object_id.len() as u8];
        out.extend_from_slice(key);
        Ok(out)
    }
    fn put_plugin_map_value(&self, _: &str, object_id: &str, map_name: &str, _: &[u8], _: &[u8]) -> Result<()> {
        if map_name == "fail" {
            return Err(map_failed(object_id, map_name));
        }
        Ok(())
    }
    fn delete_plugin_map_value(&self, _: &str, object_id: &str, map_name: &str, _: &[u8]) -> Result<()> {
        if map_name == "fail" {
            return Err(map_failed(object_id, map_name));
        }
        Ok(())
    }
    fn clear_plugin_map(&self, _: &str, object_id: &str, map_name: &str) -> Result<()> {
        if map_name == "fail" {
            return Err(map_failed(object_id, map_name));
        }
        Ok(())
    }
}

impl PluginEBPFPerCPUMapController for Controller {
    fn get_plugin_map_per_cpu_values(&self, _: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<Vec<u8>>> {
        if map_name == "fail" {
            return Err(map_failed(object_id, map_name));
        }
        Ok(vec![key.to_vec(), vec![0xff]])
    }
}

impl PluginEBPFMapScanController for Controller {
    fn scan_plugin_map(&self, _: &str, object_id: &str, map_name: &str, request: &PluginEBPFMapScanRequest) -> Result<PluginEBPFMapScanResult> {
        if map_name == "fail" {
            return Err(map_failed(object_id, map_name));
        }
        Ok(PluginEBPFMapScanResult {
            entries: vec![PluginEBPFMapScanEntry { key: request.cursor.clone(), value: vec![request.limit as u8, (request.max_bytes >> 8) as u8] }],
            cursor: vec![object_id.len() as u8],
            done: request.limit > 100,
        })
    }
}

impl PluginEBPFRingReadController for Controller {
    fn read_plugin_ring_buffer(&self, _: &str, object_id: &str, map_name: &str, request: &PluginEBPFRingReadRequest) -> Result<PluginEBPFRingReadResult> {
        if map_name == "fail" {
            return Err(map_failed(object_id, map_name));
        }
        Ok(PluginEBPFRingReadResult {
            records: vec![PluginEBPFRingRecord { raw_sample: vec![request.max_records as u8], remaining: request.max_bytes }],
            bytes: request.max_bytes / 1024,
            dropped_records: 2,
            remaining: 3,
            timed_out: request.timeout_ms > 1000,
            limit_reached: request.max_records == 1,
        })
    }
}

struct L2;

fn frame(namespace: &str, interface: &str, ether_type: u16) -> PluginControlL2Frame {
    PluginControlL2Frame {
        namespace: namespace.to_string(),
        interface: interface.to_string(),
        if_index: 7,
        ether_type,
        dst_mac: [2, 0, 0, 0, 0, 1],
        src_mac: [2, 0, 0, 0, 0, 2],
        payload: vec![1, 2],
        frame: vec![3, 4],
    }
}

impl PluginControlL2Transport for L2 {
    fn send(&self, req: &PluginControlL2SendRequest) -> Result<()> {
        if req.interface == "fail0" {
            return Err(anyhow!("send on {} failed", req.interface));
        }
        Ok(())
    }
    fn recv(&self, req: &PluginControlL2RecvRequest) -> Result<PluginControlL2Frame> {
        if req.interface == "timeout0" {
            return Err(anyhow::Error::new(PluginControlL2Timeout));
        }
        Ok(frame(&req.namespace, &req.interface, req.ether_type))
    }
    fn recv_many(&self, req: &PluginControlL2RecvManyRequest) -> Result<Vec<PluginControlL2Frame>> {
        Ok(vec![frame(&req.recv.namespace, &req.recv.interface, req.max_frames as u16)])
    }
    fn exchange(&self, req: &PluginControlL2ExchangeRequest) -> Result<PluginControlL2Frame> {
        if req.recv.interface == "timeout0" {
            return Err(anyhow::Error::new(PluginControlL2Timeout));
        }
        Ok(frame(&req.send.namespace, &req.send.interface, req.recv.ether_type))
    }
    fn exchange_many(&self, req: &PluginControlL2ExchangeManyRequest) -> Result<Vec<PluginControlL2Frame>> {
        Ok(vec![frame(&req.send.namespace, &req.send.interface, req.recv.max_frames as u16)])
    }
}

struct Udp;

fn addr(ip: Option<std::net::IpAddr>, port: i64) -> Option<PluginControlUDPAddr> {
    Some(PluginControlUDPAddr::new(ip, port))
}

fn fixed(addr: &str) -> Option<PluginControlUDPAddr> {
    Some(addr.parse::<SocketAddr>().unwrap().into())
}

impl PluginControlUDPTransport for Udp {
    fn send(&self, req: &PluginControlUDPSendRequest) -> Result<PluginControlUDPResult> {
        Ok(PluginControlUDPResult {
            namespace: req.namespace.clone(),
            interface: req.interface.clone(),
            local_addr: fixed("192.0.2.10:40000"),
            remote_addr: addr(req.remote_ip, req.remote_port),
            bytes: req.payload.len() as i64,
        })
    }
    fn recv(&self, req: &PluginControlUDPRecvRequest) -> Result<PluginControlUDPDatagram> {
        if req.interface == "timeout0" {
            return Err(anyhow::Error::new(PluginControlUDPTimeout));
        }
        Ok(PluginControlUDPDatagram {
            namespace: req.namespace.clone(),
            interface: req.interface.clone(),
            local_addr: addr(req.local_ip, req.local_port),
            remote_addr: fixed("198.51.100.10:51820"),
            payload: vec![0xaa],
        })
    }
    fn exchange(&self, req: &PluginControlUDPExchangeRequest) -> Result<PluginControlUDPDatagram> {
        if req.send.interface == "timeout0" {
            return Err(anyhow::Error::new(PluginControlUDPTimeout));
        }
        Ok(PluginControlUDPDatagram {
            namespace: req.send.namespace.clone(),
            interface: req.send.interface.clone(),
            local_addr: fixed("[2001:db8::10]:40000"),
            remote_addr: addr(req.send.remote_ip, req.send.remote_port),
            payload: vec![0xbb, 0xcc],
        })
    }
}

// ---- the host ----

fn strings(values: &[&str]) -> GoSlice<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn resources() -> Vec<PluginResource> {
    let mut resources = vec![
        PluginResource {
            id: "items".into(),
            methods: strings(&["get", "list"]),
            control_methods: strings(&["get", "list", "create", "update", "delete"]),
            max_records: 3,
            max_record_bytes: 64,
            ..Default::default()
        },
        PluginResource { id: "applied".into(), methods: strings(&["get", "list", "create", "update", "delete"]), runtime_update: "runtime_apply".into(), ..Default::default() },
        PluginResource { id: "readonly".into(), methods: strings(&["get", "list"]), ..Default::default() },
        PluginResource {
            id: "typed".into(),
            methods: strings(&["get", "list", "create", "update", "delete"]),
            schema_version: 1,
            schema: RawJson::new(
                br#"{"type":"object","properties":{"port":{"type":"integer","minimum":1,"maximum":65535}},"required":["port"],"additionalProperties":false}"#.to_vec(),
            ),
            ..Default::default()
        },
    ];
    for resource in resources.iter_mut() {
        normalize_plugin_resource(resource).unwrap();
    }
    resources
}

fn host_for(case: &Case, root: &str, db: &veer_store::Db) -> Arc<PluginControlHost> {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = "probe".into();
    plugin.plugin_manifest__name = "Probe".into();
    plugin.plugin_manifest__version = "1.0.0".into();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl {
        main: "control.js".into(),
        permissions: case.permissions.clone(),
        net_access: vec![
            PluginNetAccess {
                interfaces: strings(&["eth*", "timeout0", "fail0"]),
                operations: strings(&["l2", "udp"]),
                remote_cidrs: strings(&["198.51.100.0/24", "2001:db8::/32"]),
                ..Default::default()
            },
            PluginNetAccess { interfaces: strings(&["lan*"]), operations: strings(&["l2"]), ..Default::default() },
        ]
        .into(),
        namespace_access: strings(&["lab*"]),
        ..Default::default()
    }));
    plugin.root_dir = root.to_string();
    plugin.resources = resources().into();
    plugin.objects = vec![PluginObject { id: "obj".into(), ..Default::default() }].into();
    let host = if case.worker { PluginControlHost::new_unbound_worker(plugin, "bg") } else { PluginControlHost::new_unbound(plugin) };
    host.install().unwrap();
    {
        let controller = Arc::new(Controller);
        let mut st = host.state.lock();
        st.db = Some(db.clone());
        st.controllers = PluginControlControllers {
            map: Some(controller.clone()),
            per_cpu: Some(controller.clone()),
            scan: Some(controller.clone()),
            ring_read: Some(controller),
            ..Default::default()
        };
        st.l2_transport = Some(Arc::new(L2));
        st.udp_transport = Some(Arc::new(Udp));
        match case.phase.as_str() {
            "registration" => st.registration_phase = true,
            "migration" => st.migration_phase = true,
            "dataplane_migration" => st.ebpf_migration_phase = true,
            "upgrade" => st.upgrade_phase = true,
            _ => {}
        }
    }
    host
}

fn mask(value: GoValue, mode: &str) -> GoValue {
    match value {
        GoValue::Object(map) => GoValue::Object(
            map.into_iter()
                .map(|(key, item)| {
                    let masked = if matches!(key.as_str(), "created_at" | "updated_at" | "next_fire") {
                        GoValue::String("<time>".into())
                    } else if mode == "host" && matches!(key.as_str(), "os" | "arch" | "kernel_release" | "available_features" | "feature_status") {
                        GoValue::String("<env>".into())
                    } else {
                        mask(item, mode)
                    };
                    (key, masked)
                })
                .collect::<BTreeMap<_, _>>(),
        ),
        GoValue::Array(items) => GoValue::Array(items.into_iter().map(|item| mask(item, mode)).collect()),
        GoValue::String(text) if mode == "random" => GoValue::String(format!("<random:{}>", text.len())),
        // Go's mask walks a `[]map[string]any` too; other typed values
        // (structs, typed maps, `[]string`) stay as they are.
        GoValue::Dyn(typed) => {
            let dynamic = GoValue::Dyn(typed);
            let decoded: GoValue = json::from_slice(&json::marshal(&dynamic).unwrap()).unwrap();
            match decoded {
                GoValue::Array(items) if items.iter().all(|item| matches!(item, GoValue::Object(_))) => mask(GoValue::Array(items), mode),
                _ => dynamic,
            }
        }
        other => other,
    }
}

/// Go `riirDispatchExpand`.
fn expand(args: &str) -> String {
    let mut args = args.to_string();
    while let Some(start) = args.find("@@x*") {
        let Some(end) = args[start + 4..].find("@@") else { break };
        let n: usize = args[start + 4..start + 4 + end].parse().unwrap_or(0);
        args = format!("{}{}{}", &args[..start], "x".repeat(n), &args[start + 4 + end + 2..]);
    }
    args
}

fn run(case: &Case, root: &str, db: &veer_store::Db) -> CaseResult {
    let host = host_for(case, root, db);
    let mut result = CaseResult { name: case.name.clone(), ..Default::default() };
    let args = expand(&case.args);
    let decoded = decode_plugin_host_json_value(args.as_bytes()).and_then(|value| match value {
        GoValue::Array(items) => Ok(items),
        GoValue::Nil => Ok(Vec::new()),
        _ => Err(anyhow!("arguments must be a JSON array")),
    });
    match decoded {
        Err(err) => result.error = format!("{err:#}"),
        Ok(arguments) => match host.call_plugin_host_method(&case.method, arguments) {
            Err(err) => result.error = format!("{err:#}"),
            Ok((_, true)) => result.undefined = true,
            Ok((value, false)) => match json::marshal(&mask(value, &case.mask)) {
                Ok(data) => result.value = RawJson::new(data),
                Err(err) => result.error = format!("marshal result: {err}"),
            },
        },
    }
    result.surface = RawJson::new(json::marshal(&host.surface()).unwrap());
    result
}

/// The plugin root of the crypto.sha256File cases (Go `riirDispatchRoot`).
fn plugin_root(base: &std::path::Path) -> String {
    let root = base.join("plugin");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("control.js"), "exports.onAction = function () {};\n").unwrap();
    std::fs::write(base.join("outside.txt"), "outside").unwrap();
    root.to_string_lossy().into_owned()
}

#[test]
fn plugin_host_dispatch_matches_go() {
    let cases: Vec<Case> = json::from_slice(CASES).unwrap();
    let expected: Vec<&str> = RESULTS.lines().collect();
    assert_eq!(cases.len(), expected.len(), "cases and results differ in length");
    let base = std::env::temp_dir().join(format!("veer-host-dispatch-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&base).unwrap();
    let db = veer_app::db::init_db(&base.join("dispatch.db").to_string_lossy()).unwrap();
    let root = plugin_root(&base);
    let mut mismatches: Vec<String> = Vec::new();
    for (case, want) in cases.iter().zip(expected.iter()) {
        let got = String::from_utf8(json::marshal(&run(case, &root, &db)).unwrap()).unwrap();
        if got != *want {
            let at = want.bytes().zip(got.bytes()).position(|(a, b)| a != b).unwrap_or(want.len().min(got.len()));
            mismatches.push(format!("{} (first difference at byte {at}):\n  go:   {}\n  rust: {}", case.name, window(want, at), window(&got, at)));
        }
    }
    let _ = db.close();
    let _ = std::fs::remove_dir_all(&base);
    assert!(mismatches.is_empty(), "{} of {} cases differ:\n{}", mismatches.len(), cases.len(), mismatches.join("\n"));
}

/// About 600 bytes of `text` around byte `at`.
fn window(text: &str, at: usize) -> String {
    let mut start = at.saturating_sub(200);
    while !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (start + 600).min(text.len());
    while !text.is_char_boundary(end) {
        end += 1;
    }
    format!("{}{}{}", if start > 0 { "..." } else { "" }, &text[start..end], if end < text.len() { "..." } else { "" })
}
