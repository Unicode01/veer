//! The live socket, UDP and L2 sequence against Go: the control plugin in
//! tests/fixtures/plugin_control_socket/live_plugin.js runs every
//! persistent-socket, UDP and L2 host call on a runtime with the real
//! transports (loopback, a veth pair, a UDP echo server and an L2
//! responder), and the trace it stores is compared, masked, with what Go's
//! runtime made of the same plugin
//! (tests/gocompat/plugin_control_socket_live_test.go.txt).

use std::net::UdpSocket;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use veer_gocompat::json::GoSlice;

use crate::model::{Config, LoadedPlugin, PluginAction, PluginControl, PluginNetAccess};
use crate::plugin_control_l2::{new_plugin_control_l2_transport, PluginControlL2RecvRequest, PluginControlL2SendRequest};
use crate::plugin_control_runtime::test_support::*;

const LIVE_PLUGIN: &str = include_str!("../../tests/fixtures/plugin_control_socket/live_plugin.js");

/// Ports the sequence names; any other port is ephemeral.
const FIXED_PORTS: &[u64] = &[47002, 47003, 47004, 47005, 47009];

fn strings(values: &[&str]) -> GoSlice<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn ip(args: &[&str]) {
    let out = Command::new("ip").args(args).output().expect("run ip");
    assert!(out.status.success(), "ip {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

struct DeleteVeth;

impl Drop for DeleteVeth {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["link", "del", "lv0"]).output();
    }
}

/// Ephemeral ports after the addresses the sequence uses, and socket
/// handles, inside a string (addresses and error texts).
fn mask_text(text: &str) -> String {
    let mut text = text.to_string();
    for prefix in ["127.0.0.1:", "0.0.0.0:"] {
        let mut out = String::new();
        let mut rest = text.as_str();
        while let Some(at) = rest.find(prefix) {
            let (head, tail) = rest.split_at(at + prefix.len());
            out.push_str(head);
            let digits = tail.chars().take_while(char::is_ascii_digit).count();
            let port: u64 = tail[..digits].parse().unwrap_or(0);
            if digits > 0 && !FIXED_PORTS.contains(&port) {
                out.push_str("<port>");
            } else {
                out.push_str(&tail[..digits]);
            }
            rest = &tail[digits..];
        }
        out.push_str(rest);
        text = out;
    }
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(at) = rest.find("sock_") {
        let (head, tail) = rest.split_at(at);
        out.push_str(head);
        let hex = tail[5..].chars().take_while(char::is_ascii_hexdigit).count();
        if hex == 32 {
            out.push_str("<handle>");
            rest = &tail[5 + hex..];
        } else {
            out.push_str("sock_");
            rest = &tail[5..];
        }
    }
    out.push_str(rest);
    out
}

/// What differs between runs: handles, timestamps, ephemeral ports and
/// interface indexes.
fn mask_live(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                let ephemeral_port = item.as_u64().is_some_and(|port| !FIXED_PORTS.contains(&port));
                if (key == "handle" || key == "parent_handle") && item.as_str().is_some_and(|text| !text.is_empty()) {
                    *item = "<handle>".into();
                } else if key.ends_with("_at") && item.as_str().is_some_and(|text| !text.is_empty()) {
                    *item = "<time>".into();
                } else if (key == "port" || key.ends_with("_port")) && ephemeral_port && item.as_u64() != Some(0) {
                    *item = "<port>".into();
                } else if (key == "ifindex" || key == "if_index") && item.is_number() {
                    *item = "<index>".into();
                } else {
                    mask_live(item);
                }
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(mask_live),
        serde_json::Value::String(text) => *text = mask_text(text),
        _ => {}
    }
}

/// Runs the plugin in the current network namespace and returns the trace
/// it stored.
fn run_live_plugin() -> String {
    ip(&["link", "add", "lv0", "address", "02:00:00:00:00:a0", "type", "veth", "peer", "name", "lv1", "address", "02:00:00:00:00:a1"]);
    let _veth = DeleteVeth;
    ip(&["link", "set", "lv0", "up"]);
    ip(&["link", "set", "lv1", "up"]);
    std::thread::sleep(Duration::from_millis(200));
    let echo = UdpSocket::bind("127.0.0.1:47004").unwrap();
    echo.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let stop = &stop;
        let echo = &echo;
        scope.spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop.load(Ordering::SeqCst) {
                if let Ok((n, addr)) = echo.recv_from(&mut buf) {
                    let mut reply = vec![0x99];
                    reply.extend_from_slice(&buf[..n]);
                    let _ = echo.send_to(&reply, addr);
                }
            }
        });
        scope.spawn(move || {
            let responder = new_plugin_control_l2_transport();
            while !stop.load(Ordering::SeqCst) {
                let Ok(frame) = responder.recv(&PluginControlL2RecvRequest {
                    interface: "lv1".into(),
                    ether_type: 0x88b5,
                    timeout: Duration::from_secs(2),
                    max_bytes: 2048,
                    ..Default::default()
                }) else {
                    continue;
                };
                let mut payload = vec![0x21];
                payload.extend_from_slice(&frame.payload);
                let _ = responder.send(&PluginControlL2SendRequest { interface: "lv1".into(), ether_type: 0x88b5, dst_mac: frame.src_mac, payload, ..Default::default() });
            }
        });
        let dir = TempDir::new();
        let db = open_test_db();
        write_plugin_control_script(&dir.0, "live_net", LIVE_PLUGIN);
        let rt = new_test_runtime(&db, &Arc::new(plugins_enabled_test_config(Config::default())));
        let mut plugin = LoadedPlugin::default();
        plugin.plugin_manifest_api_version = "v1".into();
        plugin.plugin_manifest_id = "live_net".into();
        plugin.plugin_manifest__name = "Live Net".into();
        plugin.plugin_manifest__version = "0.1.0".into();
        plugin.plugin_manifest__kind = "control".into();
        plugin.plugin_manifest__stability = crate::plugin_runtime::PLUGIN_STABILITY_STABLE.into();
        plugin.plugin_manifest__control = Some(Box::new(PluginControl {
            main: "control.js".into(),
            permissions: strings(&["kv", "net.tcp", "net.udp", "net.l2"]),
            net_access: vec![
                PluginNetAccess { interfaces: strings(&["lo"]), operations: strings(&["tcp", "udp"]), remote_cidrs: strings(&["127.0.0.0/8"]), ..Default::default() },
                PluginNetAccess { interfaces: strings(&["lv*"]), operations: strings(&["l2"]), ..Default::default() },
            ]
            .into(),
            ..Default::default()
        }));
        plugin.status = "active".into();
        plugin.control_main_path = dir.0.join("live_net").join("control.js").to_string_lossy().into_owned();
        let applied = rt.apply_action(&plugin, &PluginAction { id: "run".into(), ..Default::default() }, b"{}");
        let trace = kv_data(&db.db, "live_net", "trace");
        let _ = rt.close_runtime();
        stop.store(true, Ordering::SeqCst);
        applied.expect("apply the live plugin action");
        trace.expect("the plugin stored its trace")
    })
}

fn step<'a>(trace: &'a serde_json::Value, op: &str) -> &'a serde_json::Value {
    trace["steps"].as_array().unwrap().iter().find(|item| item["op"] == op).unwrap_or_else(|| panic!("no step {op}"))
}

/// `RIIR_SOCKET_LIVE_OUT` keeps this run's trace; with `RIIR_SOCKET_LIVE_GO`
/// (the Go run's trace) every step must match after masking. Without it
/// the run checks the data paths themselves.
#[test]
#[ignore = "needs root: adds the veth pair lv0/lv1 and binds 127.0.0.1:47002-47005 in the current network namespace"]
fn root_live_socket_sequence_matches_go() {
    let raw = run_live_plugin();
    if let Ok(path) = std::env::var("RIIR_SOCKET_LIVE_OUT") {
        std::fs::write(path, format!("{raw}\n")).unwrap();
    }
    let mut got: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let Ok(go_path) = std::env::var("RIIR_SOCKET_LIVE_GO") else {
        for (op, field, want) in [
            ("tcp.read.partial", "payload_hex", "0102"),
            ("tcp.read.rest", "payload_hex", "0304"),
            ("tcp.read.client", "payload_hex", "aabbcc"),
            ("udp.read.client", "payload_hex", "cc"),
            ("udp.exchange", "payload_hex", "99ee01"),
            ("l2.exchange", "payload_hex", "210102030405"),
        ] {
            let item = step(&got, op);
            assert_eq!(item["result"][field], want, "{op}: {item}");
        }
        assert_eq!(step(&got, "tcp.read.eof")["result"]["eof"], true, "{}", step(&got, "tcp.read.eof"));
        eprintln!("RIIR_SOCKET_LIVE_GO is not set: checked the data paths only");
        return;
    };
    let mut want: serde_json::Value = serde_json::from_str(std::fs::read_to_string(go_path).unwrap().trim()).unwrap();
    mask_live(&mut want);
    mask_live(&mut got);
    let want_steps = want["steps"].as_array().unwrap();
    let got_steps = got["steps"].as_array().unwrap();
    assert_eq!(want_steps.len(), got_steps.len(), "Go and Rust ran different step counts");
    let mismatches: Vec<String> =
        want_steps.iter().zip(got_steps.iter()).filter(|(a, b)| a != b).map(|(a, b)| format!("{}:\n  go:   {a}\n  rust: {b}", a["op"])).collect();
    assert!(mismatches.is_empty(), "{} of {} steps differ:\n{}", mismatches.len(), want_steps.len(), mismatches.join("\n"));
    eprintln!("{} live socket steps match Go", want_steps.len());
}
