//! Ports of test-control.test.js and test-share.test.js. The fixture models
//! what the JavaScript test host did: links, WAN Core records and service
//! calls, the process supervisor, exec of ip/wg/sysctl, secrets, the adapter
//! map and durable operations.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use veer_plugin::testing::{FakeHost, Harness};
use veer_plugin::{json, js, MsgKind, Outcome, Value};

use crate::{drivers, health, share, VpnCore, CLOCK_SHIFT};

// ------------------------------------------------------------ helpers

fn b64_with(bytes: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(alphabet[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

fn b64(text: &str) -> String {
    b64_with(text.as_bytes(), b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", true)
}

fn b64url(bytes: &[u8]) -> String {
    b64_with(bytes, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", false)
}

fn key_of(byte: u8) -> String {
    b64_with(&[byte; 32], b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", true)
}

/// What the fake `wg pubkey` answers for keys other than private():
/// a different, valid key.
fn derived_public(private: &str) -> String {
    const ABC: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let shifted: String = private[..42].chars().map(|c| ABC.chars().nth((ABC.find(c).unwrap() + 1) % 64).unwrap()).collect();
    format!("{shifted}{}", &private[42..])
}

fn private() -> String {
    key_of(1)
}

fn public() -> String {
    key_of(2)
}

fn merge(base: Value, extra: Value) -> Value {
    js::merge(&base, &extra)
}

fn uri_encode(text: &str) -> String {
    text.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

fn profile(extra: Value) -> Value {
    merge(
        json!({"slot": 1, "addresses": ["10.77.0.1/32"], "peers": [{"public_key": public(), "endpoint": "192.0.2.2:51820", "allowed_ips": ["0.0.0.0/0"]}]}),
        extra,
    )
}

type Pred = Arc<dyn Fn(&Value) -> bool + Send + Sync>;

#[derive(Default)]
struct World {
    links: Vec<Value>,
    sessions: BTreeMap<String, Value>,
    status: BTreeMap<String, Value>,
    calls: Vec<Value>,
    services: Vec<Value>,
    next: u64,
    config: String,
    fail: Option<Pred>,
    fail_stderr: String,
    sysctl: BTreeMap<String, f64>,
    ignore_create_alias: bool,
    inventory: Vec<Value>,
    link_list_fails: bool,
    routes: Value,
    offloads: Value,
    vnet_header: bool,
    legacy_net_info: bool,
    procs: BTreeMap<String, Value>,
    /// What each process was started with, and by which plugin instance.
    owners: BTreeMap<String, (Value, u64)>,
    /// Raised by an update of the plugin: the host then lets the old
    /// instance's processes end.
    instance: u64,
    specs: Vec<Value>,
    /// The process id of every core that really began to run.
    started: Vec<String>,
    /// A core starts at the present time, not long ago: its TUN is not
    /// overdue yet.
    starts_now: bool,
    delayed: bool,
    secrets: BTreeMap<String, String>,
    map: BTreeMap<String, String>,
    map_get_throws: bool,
    map_reads: usize,
    map_writes: usize,
    wan_reads: usize,
    link_reads: usize,
    operations: BTreeMap<String, Value>,
    op_seq: u64,
    dispatched: Vec<Value>,
    hold_dispatch: bool,
    /// vpn_steer maps: map name -> key -> value.
    steer: BTreeMap<String, BTreeMap<String, String>>,
    /// Set while the vpn_steer object is not loaded.
    steer_unloaded: bool,
    steer_writes: usize,
    evictions: Vec<Value>,
    /// crypto.randomBytes draws.
    random: u64,
    /// net.http.request calls on loopback (control API) and the answer.
    api_calls: Vec<Value>,
    api_reply: Value,
    /// nft tables: name -> owner comment, and the scripts loaded.
    nft: BTreeMap<String, String>,
    nft_scripts: Vec<String>,
}

#[derive(Default)]
struct Opts {
    features: Option<Vec<&'static str>>,
    host_info: Value,
    vnet_header: bool,
    legacy_net_info: bool,
    offloads: Value,
    inventory: Vec<Value>,
    routes: Value,
    missing_key: bool,
    secrets: Vec<(String, String)>,
    resources: Value,
    delayed: bool,
    enabled: Option<bool>,
}

type W = Arc<Mutex<World>>;

fn tun_link(name: &str, ifindex: u64) -> Value {
    json!({"ifname": name, "ifindex": ifindex, "ifalias": "", "linkinfo": {"info_kind": "tun"}, "flags": ["UP"], "mtu": 1420})
}

fn install_adapters(fake: &Arc<FakeHost>, w: &W, opts: &Opts) {
    let features = opts.features.clone().unwrap_or_default();
    let info = opts.host_info.clone();
    fake.adapter("plugin.host", move |_| {
        Ok(merge(json!({"os": "linux", "arch": "amd64", "available_features": features, "features": []}), info.clone()))
    });
    let s = w.clone();
    fake.adapter("net.link.list", move |_| {
        let st = s.lock().unwrap();
        if st.link_list_fails { Err("net.link.list: interrupted".to_string()) } else { Ok(json!(st.inventory)) }
    });
    let s = w.clone();
    fake.adapter("net.link.get", move |args| {
        let mut st = s.lock().unwrap();
        st.link_reads += 1;
        let name = js::string(&args[0]);
        let found = st.links.iter().find(|l| l["ifname"] == json!(name)).cloned().or_else(|| st.inventory.iter().find(|l| l["name"] == json!(name)).cloned());
        let Some(l) = found else {
            return Err(format!("net.link.get: link not found: {name}"));
        };
        let kind = l.pointer("/linkinfo/info_kind").cloned().unwrap_or(Value::Null);
        if st.legacy_net_info {
            return Ok(json!({"name": name, "kind": kind}));
        }
        Ok(json!({"name": name, "ifindex": l.get("ifindex"), "alias": js::string(js::or(&l["ifalias"], &json!(""))), "kind": kind, "mtu": l.get("mtu"),
            "mac": l.get("address"), "up": js::array(&l["flags"]).contains(&json!("UP")), "peer_ifindex": l.get("link_index"), "peer_name": l.get("link"),
            "addresses": js::or(&l["addresses"], &json!([])), "tun_vnet_hdr": st.vnet_header, "statistics": l.get("statistics")}))
    });
    let s = w.clone();
    fake.adapter("net.link.getOffloads", move |_| Ok(s.lock().unwrap().offloads.clone()));
    let s = w.clone();
    fake.adapter("crypto.randomBytes", move |args| {
        let mut st = s.lock().unwrap();
        st.random += 1;
        let n = js::number(&args[0]) as usize;
        Ok(json!(format!("{:0width$x}", st.random, width = n * 2)))
    });
    fake.adapter("process.binaryStatus", |args| Ok(json!({"id": args[0], "versions": []})));
    fake.adapter("plugins.services.resolve", |_| Ok(json!({"provider": "wan_core", "service": "wan.adapter", "version": "1.0.0"})));
    let s = w.clone();
    fake.adapter("plugins.resources.get", move |args| {
        let mut st = s.lock().unwrap();
        st.wan_reads += 1;
        let key = js::string(&args[2]);
        let table = if js::string(&args[1]) == "sessions" { &st.sessions } else { &st.status };
        Ok(table.get(&key).cloned().unwrap_or(Value::Null))
    });
    let s = w.clone();
    fake.adapter("plugins.resources.set", move |args| {
        let mut st = s.lock().unwrap();
        let key = js::string(&args[2]);
        let record = json!({"data": args[3], "enabled": args[4]});
        if js::string(&args[1]) == "sessions" {
            st.sessions.insert(key.clone(), record.clone());
            let mut status = st.status.get(&key).cloned().unwrap_or(json!({"data": {}}));
            status["data"] = merge(merge(status["data"].clone(), args[3].clone()), json!({"phase": "applied"}));
            st.status.insert(key, status);
        } else {
            st.status.insert(key, record.clone());
        }
        Ok(record)
    });
    let s = w.clone();
    fake.adapter("plugins.services.call", move |args| {
        let mut st = s.lock().unwrap();
        let request = args[0].clone();
        st.services.push(request.clone());
        let p = &request["payload"];
        let k = js::string(js::or(&p["wan_id"], &p["key"]));
        if request["action"] == "teardown" {
            if js::is_true(&p["forget"]) {
                st.sessions.remove(&k);
                st.status.remove(&k);
                return Ok(json!({}));
            }
            let (local, pipeline) = (p["local_interface"].clone(), p["pipeline_interface"].clone());
            st.links.retain(|l| l["ifname"] != local && l["ifname"] != pipeline);
            st.sessions.insert(k.clone(), json!({"data": p, "enabled": false}));
            st.status.insert(k, json!({"enabled": false, "data": {"phase": "deleted", "local_interface": local, "pipeline_interface": pipeline}}));
            return Ok(json!({}));
        }
        assert_eq!(request["action"], "prepare_handoff");
        let direct = p["handoff_mode"] == "direct";
        let mut local = st.links.iter().find(|l| l["ifname"] == p["local_interface"]).cloned();
        let mut peer = st.links.iter().find(|l| l["ifname"] == p["pipeline_interface"]).cloned();
        if let Some(l) = &local {
            if l.pointer("/linkinfo/info_kind") != Some(&json!(if direct { "dummy" } else { "veth" })) {
                let (old_peer, old_index) = (l["link_index"].clone(), l["ifindex"].clone());
                st.links.retain(|x| x["ifindex"] != old_index && (old_peer.is_null() || x["ifindex"] != old_peer));
                local = None;
                peer = None;
            }
        }
        if local.is_none() && peer.is_none() {
            let index = st.next;
            st.next += 1;
            let mut l = json!({"ifname": p["local_interface"], "ifindex": index, "address": "02:00:00:00:00:01", "linkinfo": {"info_kind": if direct { "dummy" } else { "veth" }}});
            if !direct {
                let pindex = st.next;
                st.next += 1;
                let pl = json!({"ifname": p["pipeline_interface"], "ifindex": pindex, "address": "02:00:00:00:00:02", "linkinfo": {"info_kind": "veth"}, "link_index": index});
                l["link_index"] = json!(pindex);
                st.links.push(l.clone());
                st.links.push(pl.clone());
                peer = Some(pl);
            } else {
                st.links.push(l.clone());
            }
            local = Some(l);
        }
        let local = local.unwrap();
        let data = merge(p.clone(), json!({"phase": "prepared", "local_ifindex": local["ifindex"], "pipeline_ifindex": peer.map(|p| p["ifindex"].clone()).unwrap_or(json!(0))}));
        st.status.insert(k, json!({"enabled": false, "data": data}));
        Ok(data)
    });
    let s = w.clone();
    fake.adapter("process.exec", move |args| {
        let mut st = s.lock().unwrap();
        let request = args[0].clone();
        st.calls.push(request.clone());
        let ok = |stdout: String| json!({"stdout": stdout, "stderr": "", "exit_code": 0});
        if st.fail.as_ref().map(|f| f(&request)).unwrap_or(false) {
            let stderr = if st.fail_stderr.is_empty() { private() } else { st.fail_stderr.clone() };
            return Ok(json!({"stdout": "", "stderr": stderr, "exit_code": 2}));
        }
        let a: Vec<String> = js::array(&request["args"]).iter().map(js::string).collect();
        let command = js::string(&request["command"]);
        if command.ends_with("/wg") {
            if a[0] == "syncconf" {
                st.config = js::string(&request["stdin"]);
            }
            if a[0] == "genkey" {
                st.random += 1;
                return Ok(ok(format!("{}\n", key_of(100 + st.random as u8))));
            }
            let stdin = js::string(js::or(&request["stdin"], &json!(""))).trim().to_string();
            if a[0] == "pubkey" && !stdin.is_empty() && stdin != private() {
                return Ok(ok(format!("{}\n", derived_public(&stdin))));
            }
            assert!(a.get(2).map(|f| f != "dump" && f != "private-key").unwrap_or(true));
            return Ok(ok(if a[0] == "pubkey" || a.get(2).map(String::as_str) == Some("public-key") { public() } else { "peer\t123".to_string() }));
        }
        if command == "/usr/sbin/sysctl" {
            if a[0] == "-n" {
                return Ok(ok(format!("{}\n", st.sysctl.get(&a[1]).copied().unwrap_or(0.0))));
            }
            let last = a.last().unwrap();
            let (name, value) = last.split_once('=').unwrap();
            st.sysctl.insert(name.to_string(), value.parse().unwrap());
            return Ok(ok(String::new()));
        }
        if command.ends_with("/nft") {
            if a[0] == "-f" {
                let script = js::string(&request["stdin"]);
                let name = script.lines().find_map(|l| l.strip_prefix("table inet ").and_then(|r| r.strip_suffix(" {"))).unwrap().to_string();
                let owner = script.lines().find_map(|l| l.trim().strip_prefix("comment \"").and_then(|r| r.strip_suffix('"'))).unwrap().to_string();
                st.nft.insert(name, owner);
                st.nft_scripts.push(script);
                return Ok(ok(String::new()));
            }
            if a[0] == "delete" {
                st.nft.remove(&a[3]);
                return Ok(ok(String::new()));
            }
            let name = a.last().unwrap().clone();
            return Ok(match st.nft.get(&name) {
                Some(owner) => ok(json!({"nftables": [{"metainfo": {}}, {"table": {"family": "inet", "name": name, "handle": 1, "comment": owner}}]}).to_string()),
                None => json!({"stdout": "", "stderr": "Error: No such file or directory", "exit_code": 1}),
            });
        }
        assert!(command.ends_with("/ip"), "{command}");
        if a.contains(&"route".to_string()) {
            assert_eq!(a, ["-j", "-4", "route", "show", "table", "all"]);
            return Ok(ok(js::or(&st.routes, &json!([])).to_string()));
        }
        let args: Vec<&String> = a.iter().filter(|v| *v != "-j" && *v != "-d").collect();
        let field = |k: &str| args.iter().position(|v| *v == k).and_then(|i| args.get(i + 1)).map(|s| s.to_string()).unwrap_or_default();
        if args[0] == "addr" {
            let dev = field("dev");
            let addr = args[2].clone();
            let l = st.links.iter_mut().find(|l| l["ifname"] == json!(dev)).expect("ip addr on a missing link");
            let mut list = js::array(&l["addresses"]);
            list.retain(|v| *v != json!(addr));
            if args[1] == "replace" {
                list.push(json!(addr));
            }
            l["addresses"] = json!(list);
            return Ok(ok(String::new()));
        }
        assert_eq!(args[0], "link");
        match args[1].as_str() {
            "show" => return Ok(ok(json!(st.links).to_string())),
            "add" => {
                let index = st.next;
                st.next += 1;
                let alias = if st.ignore_create_alias { String::new() } else { field("alias") };
                st.links.push(json!({"ifname": field("name"), "ifindex": index, "ifalias": alias, "linkinfo": {"info_kind": "wireguard"}, "flags": [], "mtu": 1420}));
            }
            "set" => {
                let dev = field("dev");
                let has_alias = args.iter().any(|v| *v == "alias");
                let (alias, mtu) = (field("alias"), field("mtu"));
                let l = st.links.iter_mut().find(|l| l["ifname"] == json!(dev)).expect("ip link set on a missing link");
                if has_alias {
                    l["ifalias"] = json!(alias);
                } else {
                    l["mtu"] = json!(mtu.parse::<u64>().unwrap());
                    l["flags"] = json!(["UP"]);
                }
            }
            "del" => {
                let dev = field("dev");
                st.links.retain(|l| l["ifname"] != json!(dev));
            }
            _ => {}
        }
        Ok(ok(String::new()))
    });
    let s = w.clone();
    fake.adapter("process.status", move |args| {
        let st = s.lock().unwrap();
        let id = js::string(&args[0]);
        Ok(st.procs.get(&id).cloned().unwrap_or(json!({"id": id, "state": "stopped", "started_at": 0})))
    });
    let s = w.clone();
    fake.adapter("process.stop", move |args| {
        let mut st = s.lock().unwrap();
        let id = js::string(&args[0]);
        if st.procs.remove(&id).is_some() {
            let name = format!("vtun{}", &id[4..]);
            st.links.retain(|l| l["ifname"] != json!(name));
        }
        Ok(json!({"id": id, "state": "stopped"}))
    });
    let s = w.clone();
    fake.adapter("process.start", move |args| {
        let mut st = s.lock().unwrap();
        let spec = args[0].clone();
        let id = js::string(&spec["id"]);
        // As the host: only the instance that started it, with what it was
        // started with, gets a process as it is.
        let mut identity = spec.clone();
        identity.as_object_mut().unwrap().remove("files");
        let owner = (identity, st.instance);
        if st.procs.contains_key(&id) && st.owners.get(&id).is_some_and(|started| *started != owner) {
            return Err("process id is already owned by another specification or generation; stop it first".to_string());
        }
        st.specs.push(spec.clone());
        if !st.procs.contains_key(&id) {
            st.started.push(id.clone());
            st.owners.insert(id.clone(), owner);
            let started = if st.starts_now { crate::now() as u64 } else { 1000 * st.specs.len() as u64 };
            st.procs.insert(id.clone(), json!({"id": id, "state": "running", "pid": 100, "starts": 1, "started_at": started}));
            if !st.delayed {
                let index = st.next;
                st.next += 1;
                st.links.push(tun_link(&format!("vtun{}", &id[4..]), index));
            }
        }
        Ok(st.procs[&id].clone())
    });
    let s = w.clone();
    fake.adapter("process.restart", move |args| {
        let mut st = s.lock().unwrap();
        let id = js::string(&args[0]);
        let mut p = st.procs[&id].clone();
        if js::number(&p["starts"]) >= 4.0 {
            return Err("restart budget exhausted".to_string());
        }
        p["starts"] = json!(js::number(&p["starts"]) as u64 + 1);
        p["started_at"] = json!(js::number(&p["started_at"]) as u64 + 1000);
        st.procs.insert(id.clone(), p.clone());
        st.started.push(id.clone());
        let name = format!("vtun{}", &id[4..]);
        st.links.retain(|l| l["ifname"] != json!(name));
        let index = st.next;
        st.next += 1;
        st.links.push(tun_link(&name, index));
        Ok(merge(p, json!({"state": "restarting"})))
    });
    let s = w.clone();
    fake.adapter("secret.get", move |args| Ok(s.lock().unwrap().secrets.get(&js::string(&args[0])).map(|v| json!(v)).unwrap_or(Value::Null)));
    let s = w.clone();
    fake.adapter("secret.set", move |args| {
        s.lock().unwrap().secrets.insert(js::string(&args[0]), js::string(&args[1]));
        Ok(Value::Null)
    });
    let s = w.clone();
    fake.adapter("secret.delete", move |args| {
        s.lock().unwrap().secrets.remove(&js::string(&args[0]));
        Ok(Value::Null)
    });
    let s = w.clone();
    fake.adapter("ebpf.mapGet", move |args| {
        let mut st = s.lock().unwrap();
        if args[0] == "vpn_steer" {
            if st.steer_unloaded {
                return Err("ebpf.mapGet: plugin runtime target is not loaded".to_string());
            }
            let map = js::string(&args[1]);
            let key = js::string(&args[2]);
            // steer_config is an array: entry 0 always exists.
            return Ok(st.steer.get(&map).and_then(|m| m.get(&key)).cloned().map(Value::String).unwrap_or_else(|| {
                if map == "steer_config" { json!("0000000000000000") } else { Value::Null }
            }));
        }
        st.map_reads += 1;
        match st.map.get(&js::string(&args[2])) {
            Some(value) => Ok(json!(value)),
            None if st.map_get_throws => Err("ebpf.mapGet: get map tunnel_links: lookup: key does not exist".to_string()),
            None => Ok(Value::Null),
        }
    });
    let s = w.clone();
    fake.adapter("ebpf.mapDelete", move |args| {
        s.lock().unwrap().map.remove(&js::string(&args[2]));
        Ok(Value::Null)
    });
    let s = w.clone();
    fake.adapter("ebpf.mapTransaction", move |args| {
        let mut st = s.lock().unwrap();
        let ops = js::array(&args[0]["operations"]);
        assert!(ops.len() <= 256, "transaction of {} operations", ops.len());
        // As the host: an entry once per transaction.
        let slots: std::collections::BTreeSet<String> = ops.iter().map(|op| format!("{} {} {}", op["object"], op["map"], op["key"])).collect();
        if slots.len() != ops.len() {
            return Err("ebpf.mapTransaction: duplicate map slot".to_string());
        }
        if ops.iter().any(|op| op["object"] == "vpn_steer") {
            if st.steer_unloaded {
                return Err("ebpf.mapTransaction: plugin runtime target is not loaded".to_string());
            }
            for op in ops {
                assert_eq!(op["object"], "vpn_steer");
                let map = st.steer.entry(js::string(&op["map"])).or_default();
                if op["op"] == "put" {
                    map.insert(js::string(&op["key"]), js::string(&op["value"]));
                } else {
                    map.remove(&js::string(&op["key"]));
                }
                st.steer_writes += 1;
            }
            return Ok(json!({}));
        }
        for op in ops {
            let key = js::string(&op["key"]);
            if op["op"] == "put" {
                st.map_writes += 1;
                st.map.insert(key, js::string(&op["value"]));
            } else {
                st.map.remove(&key);
            }
        }
        Ok(json!({}))
    });
    let s = w.clone();
    fake.adapter("ebpf.mapScan", move |args| {
        let st = s.lock().unwrap();
        assert_eq!(args[0], "vpn_steer");
        if st.steer_unloaded {
            return Err("ebpf.mapScan: plugin runtime target is not loaded".to_string());
        }
        let cursor = js::string(&args[2]["cursor"]);
        let limit = js::number(&args[2]["limit"]) as usize;
        let empty = BTreeMap::new();
        let map = st.steer.get(&js::string(&args[1])).unwrap_or(&empty);
        let entries: Vec<Value> = map
            .iter()
            .filter(|(k, _)| cursor.is_empty() || k.as_str() > cursor.as_str())
            .take(limit)
            .map(|(k, v)| json!({"key": k, "value": v}))
            .collect();
        let last = entries.last().map(|e| js::string(&e["key"])).unwrap_or_default();
        let done = map.keys().filter(|k| k.as_str() > last.as_str()).count() == 0 || entries.is_empty();
        Ok(json!({"entries": entries, "cursor": last, "done": done}))
    });
    let s = w.clone();
    fake.adapter("dataplane.flows.evict", move |args| {
        s.lock().unwrap().evictions.push(args[0].clone());
        Ok(json!({"flows": 0}))
    });
    let targets = fake.clone();
    fake.adapter("dataplane.egressTargets.list", move |_| {
        Ok(Value::Array(
            targets
                .records("egress_target_plans")
                .iter()
                .filter(|r| r["enabled"] != false)
                .map(|r| merge(r["data"].clone(), json!({"plugin_id": "vpn_core", "record_key": r["key"], "status": "running", "bytes_in": 0, "bytes_out": 0, "active_flows": 0})))
                .collect(),
        ))
    });
    let s = w.clone();
    fake.adapter("operations.getByKey", move |args| Ok(s.lock().unwrap().operations.get(&js::string(&args[0])).cloned().unwrap_or(Value::Null)));
    let s = w.clone();
    fake.adapter("operations.get", move |args| {
        let st = s.lock().unwrap();
        Ok(st.operations.values().find(|op| op["id"] == args[0]).cloned().unwrap_or(Value::Null))
    });
    let s = w.clone();
    fake.adapter("operations.begin", move |args| {
        let mut st = s.lock().unwrap();
        let request = &args[0];
        let key = js::string(&request["key"]);
        if let Some(existing) = st.operations.get(&key).cloned() {
            let terminal = ["completed", "failed", "cancelled"].contains(&existing["status"].as_str().unwrap_or(""));
            if !js::is_true(&request["restart"]) || !terminal {
                return Ok(existing);
            }
            let mut restarted = existing.clone();
            for (k, v) in [("status", json!("pending")), ("input", request["input"].clone()), ("result", Value::Null), ("error", Value::Null)] {
                restarted[k] = v;
            }
            restarted["revision"] = json!(js::number(&existing["revision"]) as u64 + 1);
            st.operations.insert(key, restarted.clone());
            return Ok(restarted);
        }
        st.op_seq += 1;
        let item = json!({"id": format!("op{}", st.op_seq), "key": key, "kind": request["kind"], "status": "pending", "input": request["input"],
            "result": null, "error": null, "revision": 1});
        st.operations.insert(key, item.clone());
        Ok(item)
    });
    let transition = |w: &W, status: Option<&'static str>, need_running: bool| {
        let s = w.clone();
        move |args: &[Value]| -> Result<Value, String> {
            let mut st = s.lock().unwrap();
            let Some((key, item)) = st.operations.iter().find(|(_, op)| op["id"] == args[0]).map(|(k, v)| (k.clone(), v.clone())) else {
                return Err("operation was not found".to_string());
            };
            if item["revision"] != args[1] {
                return Err("operation is stale".to_string());
            }
            let state = item["status"].as_str().unwrap_or("").to_string();
            if need_running && state != "running" {
                return Err("operation is not running".to_string());
            }
            if !need_running && state != "pending" && state != "running" {
                return Err("operation is terminal".to_string());
            }
            let mut next = item.clone();
            next["status"] = json!(status.unwrap_or("running"));
            next["revision"] = json!(js::number(&item["revision"]) as u64 + 1);
            if status == Some("completed") {
                next["result"] = args[2].clone();
            }
            st.operations.insert(key, next.clone());
            Ok(next)
        }
    };
    fake.adapter("operations.claim", transition(w, None, false));
    fake.adapter("operations.complete", transition(w, Some("completed"), true));
    fake.adapter("operations.cancel", transition(w, Some("cancelled"), true));
    let s = w.clone();
    fake.adapter("operations.remove", move |args| {
        let mut st = s.lock().unwrap();
        let key = st.operations.iter().find(|(_, op)| op["id"] == args[0]).map(|(k, _)| k.clone());
        match key {
            Some(key) if ["completed", "failed", "cancelled"].contains(&st.operations[&key]["status"].as_str().unwrap_or("")) => {
                st.operations.remove(&key);
                Ok(Value::Null)
            }
            _ => Err("operations.remove: operation is missing or nonterminal".to_string()),
        }
    });
    let s = w.clone();
    fake.adapter("worker.dispatch", move |args| {
        s.lock().unwrap().dispatched.push(args[2].clone());
        Ok(json!({"queued": true, "worker": args[0], "handler": args[1]}))
    });
}

struct Env {
    h: Harness<VpnCore>,
    /// The health worker's own instance.
    worker: Harness<VpnCore>,
    w: W,
}

const MANIFEST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json");

fn fixture_with(config: Value, opts: Opts) -> Env {
    CLOCK_SHIFT.with(|shift| shift.set(0.0));
    let fake = FakeHost::new();
    let world = World {
        next: 10,
        inventory: opts.inventory.clone(),
        routes: opts.routes.clone(),
        offloads: if opts.offloads.is_null() { json!({}) } else { opts.offloads.clone() },
        vnet_header: opts.vnet_header,
        legacy_net_info: opts.legacy_net_info,
        delayed: opts.delayed,
        ..World::default()
    };
    let w: W = Arc::new(Mutex::new(world));
    {
        let mut st = w.lock().unwrap();
        if !opts.missing_key {
            st.secrets.insert("private_default".into(), private());
        }
        for (k, v) in &opts.secrets {
            st.secrets.insert(k.clone(), v.clone());
        }
    }
    install_adapters(&fake, &w, &opts);
    fake.put_record("profiles", "default", config, opts.enabled.unwrap_or(true));
    if let Value::Object(resources) = &opts.resources {
        for (resource, records) in resources {
            for (key, record) in records.as_object().unwrap() {
                fake.put_record(resource, key, record["data"].clone(), !js::is_false(&record["enabled"]));
            }
        }
    }
    let worker = Harness::<VpnCore>::load(MANIFEST, fake.clone());
    let h = Harness::<VpnCore>::load(MANIFEST, fake);
    Env { h, worker, w }
}

fn fixture(config: Value) -> Env {
    fixture_with(config, Opts::default())
}

fn core_config(driver: &str) -> String {
    if driver == "mihomo" {
        json!({"proxies": [{"password": "sensitive-core-password"}], "tun": {"auto-route": true}}).to_string()
    } else if driver == "xray" {
        json!({"outbounds": [{"protocol": "freedom", "tag": "direct"}]}).to_string()
    } else {
        json!({"outbounds": [{"type": "direct", "tag": "direct"}]}).to_string()
    }
}

fn vpn_with(driver: &str, extra: Value, mut opts: Opts) -> Env {
    let config = merge(json!({"driver": driver, "slot": 1, "mtu": 1420, "addresses": ["10.78.0.1/32"], "upstream_interface": "eth0"}), extra);
    let config = Value::Object(config.as_object().unwrap().iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), v.clone())).collect());
    opts.secrets.insert(0, ("core_default".into(), core_config(driver)));
    fixture_with(config, opts)
}

fn vpn(driver: &str) -> Env {
    vpn_with(driver, json!({}), Opts::default())
}

impl Env {
    fn fake(&self) -> &FakeHost {
        &self.h.fake
    }

    fn st(&self) -> std::sync::MutexGuard<'_, World> {
        self.w.lock().unwrap()
    }

    /// Runs queued worker.dispatch jobs on the worker instance, as the host does.
    fn drain(&mut self) {
        loop {
            let job = {
                let mut st = self.w.lock().unwrap();
                if st.hold_dispatch || st.dispatched.is_empty() {
                    return;
                }
                st.dispatched.remove(0)
            };
            self.worker.run(MsgKind::Event, "onHealthProbe", json!({"kind": "worker", "payload": job})).unwrap();
        }
    }

    fn try_act(&mut self, id: &str, payload: Value) -> Result<Value, String> {
        let result = self.h.action(id, payload).map_err(|err| err.to_string());
        self.drain();
        match result? {
            Outcome::Value(value) => Ok(value),
            _ => Ok(Value::Null),
        }
    }

    fn act(&mut self, id: &str, payload: Value) -> Value {
        self.try_act(id, payload.clone()).unwrap_or_else(|err| panic!("action {id} {payload}: {err}"))
    }

    fn act_err(&mut self, id: &str, payload: Value) -> String {
        match self.try_act(id, payload) {
            Ok(value) => panic!("action {id} succeeded: {value}"),
            Err(err) => err,
        }
    }

    fn try_apply(&mut self) -> Result<Value, String> {
        self.try_act("apply", json!({"key": "default"}))
    }

    fn apply(&mut self) -> Value {
        self.try_apply().unwrap_or_else(|err| panic!("apply: {err}"))
    }

    fn apply_err(&mut self) -> String {
        match self.try_apply() {
            Ok(value) => panic!("apply succeeded: {value}"),
            Err(err) => err,
        }
    }

    fn try_reconcile(&mut self) -> Result<(), String> {
        let result = self.h.reconcile().map(|_| ()).map_err(|err| err.to_string());
        self.drain();
        result
    }

    fn reconcile(&mut self) {
        self.try_reconcile().unwrap();
    }

    fn timer(&mut self, name: &str) {
        let _ = self.h.run(MsgKind::Timer, "onTimer", json!({"kind": "timer", "timer": {"name": name}}));
        self.drain();
    }

    fn repair(&mut self) {
        self.timer("tunnel_repair");
    }

    fn deactivate(&mut self) -> Result<(), String> {
        self.h.deactivate().map(|_| ()).map_err(|err| err.to_string())
    }

    fn kv(&self, key: &str) -> Value {
        self.fake().kv(key).map(|r| r["data"].clone()).unwrap_or(Value::Null)
    }

    fn kv_set(&self, key: &str, value: Value) {
        self.h.host.kv_set(key, &value).unwrap();
    }

    fn lease(&self) -> Value {
        self.kv("lease_default")
    }

    fn status(&self, key: &str) -> Value {
        self.fake().data("status", key)
    }

    fn status_record(&self, key: &str) -> Value {
        self.fake().record("status", key).unwrap_or(Value::Null)
    }

    fn binding(&self, hook: &str) -> Value {
        self.fake().record("hook_bindings", hook).unwrap_or(Value::Null)
    }

    fn set_profile(&self, key: &str, data: Value, enabled: bool) {
        self.fake().put_record("profiles", key, data, enabled);
    }

    fn links(&self) -> usize {
        self.st().links.len()
    }

    fn link_mut(&self, name: &str, edit: impl FnOnce(&mut Value)) {
        let mut st = self.st();
        let link = st.links.iter_mut().find(|l| l["ifname"] == json!(name)).unwrap_or_else(|| panic!("no link {name}"));
        edit(link);
    }

    fn drop_link(&self, name: &str) {
        self.st().links.retain(|l| l["ifname"] != json!(name));
    }

    fn map_size(&self) -> usize {
        self.st().map.len()
    }

    fn session(&self, id: &str) -> Value {
        self.st().sessions.get(id).cloned().unwrap_or(Value::Null)
    }

    fn proc(&self, key: &str) -> Value {
        self.st().procs.get(&format!("vpn_{key}")).cloned().unwrap_or(Value::Null)
    }

    fn proc_mut(&self, key: &str, edit: impl FnOnce(&mut Value)) {
        let mut st = self.st();
        edit(st.procs.get_mut(&format!("vpn_{key}")).unwrap());
    }

    fn specs(&self) -> Vec<Value> {
        self.st().specs.clone()
    }

    fn calls(&self) -> Vec<Value> {
        self.st().calls.clone()
    }

    fn services(&self) -> Vec<Value> {
        self.st().services.clone()
    }

    fn fail(&self, pred: impl Fn(&Value) -> bool + Send + Sync + 'static) {
        self.st().fail = Some(Arc::new(pred));
    }

    fn unfail(&self) {
        self.st().fail = None;
    }

    fn secret(&self, name: &str) -> Option<String> {
        self.st().secrets.get(name).cloned()
    }

    fn timers(&self) -> BTreeMap<String, Value> {
        self.fake().timers()
    }
}

fn args_of(request: &Value) -> Vec<String> {
    js::array(&request["args"]).iter().map(js::string).collect()
}

fn shift_clock(ms: f64) {
    CLOCK_SHIFT.with(|shift| shift.set(shift.get() + ms));
}

// ------------------------------------------------------------ WireGuard

#[test]
fn wg_is_opt_in_and_registration_and_drafts_do_not_change_networking() {
    let mut h = fixture(profile(json!({})));
    h.reconcile();
    assert!(h.calls().is_empty());
    assert!(h.services().is_empty());
    assert!(h.binding("tunnel-links").is_null());
    let manifest: Value = serde_json::from_str(include_str!("../plugin.json")).unwrap();
    let hooks = js::array(&manifest["control"]["register"]["pipeline_attach"]);
    assert!(hooks.iter().all(|hook| hook["binding_required"] == true));
    assert!(js::array(&manifest["compatibility"]["features"]).contains(&json!("dataplane.hook_bindings.v1")));
    assert_eq!(manifest["kind"], "pipeline");
    assert_eq!(manifest["stability"], "lab");
}

/// FakeHost answers every method; the real host refuses one the manifest's
/// permissions do not cover. Every host method the plugin's sources call
/// must be granted by plugin.json, as the SDK contract maps them.
#[test]
fn the_manifest_grants_every_host_method_the_plugin_calls() {
    let manifest: Value = serde_json::from_str(include_str!("../plugin.json")).unwrap();
    let granted: Vec<String> = js::array(&manifest["control"]["permissions"]).iter().map(js::string).collect();
    let contract: Value = serde_json::from_str(include_str!("../../../sdk/plugin/api-contract.json")).unwrap();
    let capabilities = js::array(&contract["control"]["capabilities"]);
    let sources = [
        include_str!("lib.rs"),
        include_str!("coreconf.rs"),
        include_str!("drivers.rs"),
        include_str!("health.rs"),
        include_str!("inbounds.rs"),
        include_str!("service.rs"),
        include_str!("share.rs"),
        include_str!("steer.rs"),
        include_str!("subs.rs"),
        include_str!("wgserver.rs"),
    ];
    let mut methods = std::collections::BTreeSet::new();
    for source in sources {
        for part in source.split(".call(\"").skip(1) {
            methods.insert(part.split('"').next().unwrap().to_string());
        }
    }
    assert!(methods.contains("crypto.randomBytes") && methods.len() > 30, "{methods:?}");
    for method in &methods {
        let capability = capabilities.iter().find(|c| c["method"] == json!(method)).unwrap_or_else(|| panic!("{method} is not a host method"));
        for permission in js::array(&capability["permissions"]) {
            assert!(granted.contains(&js::string(&permission)), "{method} needs permission {permission}");
        }
    }
}

#[test]
fn wg_publishes_a_segmented_wan_installs_both_directions_and_cleans_and_reapplies() {
    let mut h = fixture(profile(json!({})));
    h.act("set_key", json!({"value": private()}));
    let result = h.apply();
    assert_eq!(result["egress_nat_interface"], "veerwg1");
    assert_eq!(result["tc_ready"], true);
    let p = h.session("wg_default")["data"].clone();
    assert_eq!(p["egress_nat_redirect_mode"], "prepared_l2");
    assert_eq!(p["install_default_route"], false);
    assert_eq!(p["usable"], true);
    // Kernel WireGuard segments GSO skbs itself: the plain BPF boundary keeps GSO too.
    assert_eq!(p["interface_preparation"]["local_offloads"]["gso"], true);
    assert_eq!(p["interface_preparation"]["local_gso"]["max_segs"], 65535);
    assert_eq!(h.map_size(), 2);
    assert!(!h.calls().iter().any(|r| args_of(r).iter().any(|a| a.contains(&private()))));
    assert!(h.st().config.contains("PrivateKey = "));
    assert_eq!(h.act("inspect", json!({}))["public_key"], json!(public()));
    h.apply();
    assert_eq!(h.links(), 3);
    h.act("teardown", json!({}));
    assert_eq!(h.links(), 0);
    assert!(h.lease().is_null());
    h.apply();
    assert_eq!(h.links(), 3);
}

#[test]
fn wg_rejects_malformed_configuration_and_recursive_routes_before_mutation() {
    let changes = [
        json!({"bindings": []}),
        json!({"masquerade": false}),
        json!({"mtu": 1000}),
        json!({"slot": 9}),
        json!({"addresses": ["fd77::1/128"]}),
        json!({"addresses": ["192.168.01.1/24"]}),
        json!({"addresses": ["1.2.3.4\nPostUp=evil"]}),
        json!({"peers": [{"public_key": public(), "endpoint": "host.invalid:123", "allowed_ips": ["0.0.0.0/0"]}]}),
        json!({"peers": [{"public_key": public(), "endpoint": "1.2.3.4:123\nPostUp=evil", "allowed_ips": ["0.0.0.0/0"]}]}),
        json!({"addresses": ["192.0.2.1/24"]}),
        json!({"remote_routes": ["0.0.0.0/0"]}),
        json!({"remote_routes": ["192.0.2.0/24"]}),
        json!({"peers": [{"public_key": public(), "allowed_ips": ["10.0.0.0/8"]}], "remote_routes": ["192.168.20.0/24"]}),
    ];
    for change in changes {
        let mut h = fixture(profile(change.clone()));
        h.apply_err();
        assert!(h.calls().is_empty(), "{change}");
        assert!(h.services().is_empty(), "{change}");
    }
}

#[test]
fn wg_rejects_foreign_links_and_wan_records_and_validates_secrets_first() {
    for kind in ["link", "wan", "missing"] {
        let mut h = fixture_with(profile(json!({})), Opts { missing_key: kind == "missing", ..Opts::default() });
        if kind == "link" {
            h.st().links.push(json!({"ifname": "vwgdefault", "ifalias": "foreign", "linkinfo": {"info_kind": "wireguard"}}));
        }
        if kind == "wan" {
            h.st().sessions.insert("wg_default".into(), json!({"data": {"driver_plugin": "other"}, "enabled": true}));
        }
        h.apply_err();
        assert!(h.services().is_empty(), "{kind}");
        assert!(!h.calls().iter().any(|r| args_of(r).contains(&"add".to_string())), "{kind}");
    }
}

#[test]
fn wg_failure_does_not_expose_secrets_and_retry_recovers_the_journaled_wan() {
    let mut h = fixture(profile(json!({})));
    h.fail(|r| args_of(r).first().map(String::as_str) == Some("syncconf"));
    let err = h.apply_err();
    assert!(!err.contains(&private()) && err.contains("failed"), "{err}");
    assert_eq!(h.lease()["pending"], true);
    h.unfail();
    h.apply();
    assert_ne!(h.lease()["pending"], true);
    h.act("teardown", json!({}));
    assert_eq!(h.links(), 0);
}

#[test]
fn wg_pending_cleanup_retries_after_its_tunnel_is_already_gone() {
    for created in [None, Some(Value::Null)] {
        let mut h = fixture(profile(json!({})));
        h.apply();
        h.drop_link("vwgdefault");
        let mut lease = h.lease();
        lease["pending"] = json!(true);
        match &created {
            None => {
                lease.as_object_mut().unwrap().remove("created_ifindex");
            }
            Some(v) => lease["created_ifindex"] = v.clone(),
        }
        h.kv_set("lease_default", lease);
        h.act("teardown", json!({}));
        assert_eq!(h.links(), 0);
        assert!(h.lease().is_null());
        assert_eq!(h.map_size(), 0);
    }
}

#[test]
fn wg_repairs_ifindex_changes_and_restores_applied_settings_ignoring_draft_edits() {
    let mut h = fixture(profile(json!({})));
    h.apply();
    h.drop_link("vwgdefault");
    h.repair();
    assert_eq!(h.links(), 3);
    h.set_profile("default", profile(json!({"slot": 2})), true);
    h.reconcile();
    assert_eq!(h.lease()["plan"]["slot"], 1);
    h.deactivate().unwrap();
    assert_eq!(h.links(), 0);
}

#[test]
fn vpn_0_9_0_leases_and_bindings_move_to_the_tunnel_adapter_without_rebuilding() {
    let mut h = fixture(profile(json!({})));
    h.apply();
    let mut lease = h.lease();
    lease["wg_ifindex"] = lease["tunnel_ifindex"].clone();
    lease.as_object_mut().unwrap().remove("tunnel_ifindex");
    h.kv_set("lease_default", lease);
    h.fake().delete_record("hook_bindings", "tunnel-links");
    h.fake().delete_record("hook_bindings", "tunnel-direct-out");
    h.fake().put_record("hook_bindings", "wg-links", json!({"hook_id": "wg-links", "interfaces": ["vwgdefault", "veerwgp1"]}), true);
    h.fake().put_record("hook_bindings", "wg-direct-out", json!({"hook_id": "wg-direct-out", "interfaces": []}), false);
    let (calls, services) = (h.calls().len(), h.services().len());
    h.reconcile();
    assert!(!h.calls()[calls..].iter().any(|r| ["add", "del", "set", "syncconf"].iter().any(|a| args_of(r).contains(&a.to_string()))));
    assert_eq!(h.services().len(), services);
    let keys: Vec<String> = h.fake().records("hook_bindings").iter().map(|r| js::string(&r["key"])).collect();
    assert_eq!(keys, ["tunnel-direct-out", "tunnel-links"]);
    assert_eq!(h.binding("tunnel-links")["data"]["interfaces"], json!(["vwgdefault", "veerwgp1"]));
    assert_eq!(h.map_size(), 2);
    h.fake().edit_timer("wg_repair", |_| {});
    h.timer("wg_repair");
    assert!(!h.timers().contains_key("wg_repair"));
    assert!(h.timers().contains_key("tunnel_repair"));
    h.apply();
    let lease = h.lease();
    assert!(lease.get("wg_ifindex").is_none());
    let ifindex = h.st().links.iter().find(|l| l["ifname"] == "vwgdefault").unwrap()["ifindex"].clone();
    assert_eq!(lease["tunnel_ifindex"], ifindex);
}

#[test]
fn wg_reserves_slots_and_refuses_teardown_of_an_externally_replaced_link() {
    let mut h = fixture(profile(json!({})));
    h.apply();
    let mut other = h.lease();
    other["plan"]["key"] = json!("other");
    let mut second = fixture(profile(json!({})));
    second.kv_set("lease_other", other);
    assert!(second.apply_err().contains("reserved"));
    h.set_profile("default", profile(json!({"slot": 2})), true);
    assert!(h.apply_err().contains("changing the slot"));
    h.link_mut("vwgdefault", |l| l["ifalias"] = json!("foreign"));
    assert!(h.act_err("teardown", json!({})).contains("unowned"));
    assert_eq!(h.links(), 3);
}

#[test]
fn wg_recovers_an_alias_failure_using_the_journaled_creation_ifindex() {
    let mut h = fixture(profile(json!({})));
    h.st().ignore_create_alias = true;
    h.fail(|r| {
        let a = args_of(r);
        a.contains(&"alias".to_string()) && a.get(1).map(String::as_str) == Some("set")
    });
    assert!(h.apply_err().contains("failed"));
    assert!(js::number(&h.lease()["created_ifindex"]) > 0.0);
    assert_eq!(h.st().links.iter().find(|l| l["ifname"] == "vwgdefault").unwrap()["ifalias"], "");
    h.unfail();
    h.apply();
    assert_eq!(h.st().links.iter().find(|l| l["ifname"] == "vwgdefault").unwrap()["ifalias"], "veer:vpn_core:default");
}

#[test]
fn wg_multiple_wans_keep_their_own_maps_and_bindings() {
    let mut h = fixture(profile(json!({})));
    h.apply();
    h.set_profile("second", profile(json!({"slot": 2})), true);
    h.act("set_key", json!({"key": "second", "value": private()}));
    h.act("apply", json!({"key": "second"}));
    assert_eq!(h.links(), 6);
    assert_eq!(h.map_size(), 4);
    h.act("teardown", json!({"key": "default"}));
    assert_eq!(h.links(), 3);
    assert_eq!(h.map_size(), 2);
    assert_eq!(h.binding("tunnel-links")["data"]["interfaces"], json!(["vwgsecond", "veerwgp2"]));
    h.act("teardown", json!({"key": "second"}));
    assert_eq!(h.links(), 0);
    assert_eq!(h.binding("tunnel-links")["enabled"], false);
    assert_eq!(h.binding("tunnel-links")["data"]["interfaces"], json!([]));
}

#[test]
fn wg_rejects_a_mismatched_veth_peer_without_enabling_forwarding() {
    let mut h = fixture(profile(json!({})));
    h.apply();
    h.link_mut("veerwgp1", |l| l["link_index"] = json!(999));
    assert!(h.apply_err().contains("not ready"));
    assert_eq!(h.map_size(), 0);
}

#[test]
fn wg_disabled_profiles_are_torn_down_on_reconciliation() {
    let mut h = fixture(profile(json!({})));
    h.apply();
    h.set_profile("default", profile(json!({})), false);
    h.reconcile();
    assert_eq!(h.links(), 0);
    assert!(h.lease().is_null());
}

#[test]
fn wg_legacy_cleanup_accepts_only_the_owned_nft_marker_and_never_flushes() {
    let plan = json!({"key": "default", "interface": "vwgdefault", "owner": "veer:vpn_core:default", "nft": "veer_wg_1", "table": 52001,
        "bindings": [{"family": "4", "priority": 22032, "lan_interface": "br-lan", "source": "192.168.10.0/24", "destination": "0.0.0.0/0"}],
        "peers": [{"allowed_ips": ["0.0.0.0/0"]}], "bypass": ["192.168.10.0/24"]});
    for owned in [true, false] {
        let mut h = fixture(profile(json!({})));
        h.kv_set("lease_default", json!({"active": true, "plan": plan}));
        let mutations = Arc::new(Mutex::new(Vec::<String>::new()));
        let m = mutations.clone();
        h.fake().adapter("net.link.get", |_| Ok(json!({})));
        h.fake().adapter("process.exec", move |args| {
            let r = &args[0];
            let a = args_of(r);
            let ok = |stdout: &str| json!({"stdout": stdout, "exit_code": 0});
            assert!(!a.contains(&"flush".to_string()));
            if js::string(&r["command"]).ends_with("/nft") {
                if a[0] == "-j" {
                    return Ok(ok(&json!({"nftables": [{"table": {"name": "veer_wg_1"}}]}).to_string()));
                }
                if a[0] == "list" {
                    return Ok(ok(if owned {
                        "table inet veer_wg_1 {\n comment \"veer:vpn_core:default\"\n chain forward {\n }\n}\n"
                    } else {
                        "table inet veer_wg_1 {\n chain forward {\n comment \"veer:vpn_core:default\"\n }\n}\n"
                    }));
                }
                m.lock().unwrap().push("nft".into());
                return Ok(ok(""));
            }
            if a.contains(&"link".to_string()) && a.contains(&"show".to_string()) {
                return Ok(ok(&json!([{"ifname": "vwgdefault", "ifindex": 10, "ifalias": "veer:vpn_core:default", "linkinfo": {"info_kind": "wireguard"}}]).to_string()));
            }
            if a.contains(&"show".to_string()) {
                return Ok(ok("[]"));
            }
            m.lock().unwrap().push("ip".into());
            Ok(ok(""))
        });
        let err = h.apply_err();
        assert!(err.to_lowercase().contains("legacy"), "{err}");
        if owned {
            h.act("teardown", json!({}));
            assert_eq!(*mutations.lock().unwrap(), ["ip", "nft"]);
            assert!(h.lease().is_null());
        } else {
            assert!(h.act_err("teardown", json!({})).contains("owned by another"));
            assert!(mutations.lock().unwrap().is_empty());
            assert!(!h.lease().is_null());
        }
    }
}

#[test]
fn the_manifest_selects_the_tunnel_object_by_host_capability() {
    let manifest: Value = serde_json::from_str(include_str!("../plugin.json")).unwrap();
    let objects = js::array(&manifest["control"]["register"]["ebpf_objects"]);
    let picks = |features: &[&str]| -> Vec<String> {
        objects
            .iter()
            .filter(|o| {
                let when = &o["when"];
                let has = |f: &Value| f.as_str().map(|f| features.contains(&f)).unwrap_or(true);
                (when["feature"].is_null() || has(&when["feature"])) && (when["not_feature"].is_null() || !has(&when["not_feature"]))
            })
            .map(|o| js::string(&o["path"]))
            .collect()
    };
    // The steering object has one build for every host.
    assert_eq!(picks(&[]), ["tunnel_adapter.o", "vpn_steer.o"]);
    assert_eq!(picks(&["dataplane.kfuncs.handoff.v1"]), ["tunnel_adapter-kfuncs.o", "vpn_steer.o"]);
    assert_eq!(picks(&["dataplane.kfuncs.handoff.v1", "dataplane.kfuncs.handoff_ingress.v1"]), ["tunnel_adapter-direct.o", "vpn_steer.o"]);
}

#[test]
fn wg_reports_its_dataplane_and_keeps_gso_on_both_objects() {
    for (features, dataplane) in [(vec!["dataplane.kfuncs.handoff.v1"], "kfuncs"), (vec![], "bpf")] {
        let mut h = fixture_with(profile(json!({})), Opts { features: Some(features), ..Opts::default() });
        h.apply();
        let request = h.session("wg_default")["data"]["interface_preparation"].clone();
        assert_eq!(request["local_gso"]["max_segs"], 65535);
        assert_eq!(request["local_offloads"]["gso"], true);
        assert_eq!(request["pipeline_offloads"]["gro"], true);
        assert_eq!(h.status("default")["dataplane"], dataplane);
    }
}

// ------------------------------------------------------------ handoff modes

const DIRECT: [&str; 2] = ["dataplane.kfuncs.handoff.v1", "dataplane.kfuncs.handoff_ingress.v1"];

fn any_fixture(driver: &str, opts: Opts) -> Env {
    if driver == "wireguard" {
        fixture_with(profile(json!({})), opts)
    } else {
        vpn_with(driver, json!({}), opts)
    }
}

#[test]
fn vpn_selects_a_single_boundary_with_the_ingress_handoff() {
    for driver in ["wireguard", "mihomo", "sing_box"] {
        let mut h = any_fixture(driver, Opts { features: Some(DIRECT.to_vec()), ..Opts::default() });
        let result = h.apply();
        let local = if driver == "wireguard" { "veerwg1" } else { "veervpn1" };
        assert_eq!(result["handoff_mode"], "direct", "{driver}");
        assert_eq!(result["pipeline_interface"], "");
        assert_eq!(h.links(), 2);
        assert_eq!(h.st().links.iter().find(|l| l["ifname"] == local).unwrap()["linkinfo"]["info_kind"], "dummy");
        assert_eq!(h.binding("tunnel-direct-out")["data"]["interfaces"], json!([local]));
        assert_eq!(h.binding("tunnel-links")["data"]["interfaces"], json!([result["interface"]]));
        assert_eq!(h.map_size(), 2);
        assert!(h.st().map.values().any(|v| v.starts_with("03000000")));
        let before = h.services().len();
        h.reconcile();
        assert_eq!(h.services().len(), before);
        h.act("teardown", json!({}));
        assert_eq!(h.links(), 0);
        assert_eq!(h.map_size(), 0);
        h.apply();
        assert_eq!(h.links(), 2);
    }
    let mut old = fixture_with(profile(json!({})), Opts { features: Some(DIRECT[..1].to_vec()), ..Opts::default() });
    old.apply();
    assert_eq!(old.links(), 3);
}

#[test]
fn vpn_reapplies_after_teardown_and_a_restart_that_replaced_the_cleanup_journal() {
    for driver in ["wireguard", "mihomo", "sing_box"] {
        let mut h = any_fixture(driver, Opts::default());
        h.apply();
        h.act("teardown", json!({}));
        let id = if driver == "wireguard" { "wg_default" } else { "vpn_default" };
        legacy_disabled_wan(&h, id);
        assert_eq!(h.links(), 0);
        assert!(h.lease().is_null());
        // Switching between proxy cores must accept the previous core's withdrawn WAN session.
        if driver != "wireguard" {
            let other = if driver == "mihomo" { "sing_box" } else { "mihomo" };
            h.set_profile("default", json!({"driver": other, "slot": 1, "mtu": 1420, "addresses": ["10.78.0.1/32"], "upstream_interface": "eth0"}), true);
            h.st().secrets.insert("core_default".into(), core_config(other));
        }
        assert_eq!(h.apply()["tc_ready"], true, "{driver}");
        assert_eq!(h.links(), 3);
    }
}

fn legacy_disabled_wan(h: &Env, id: &str) {
    let mut st = h.st();
    let status = st.status[id]["data"].clone();
    let session = st.sessions[id]["data"].clone();
    let data = merge(session, json!({"local_interface": status["local_interface"], "pipeline_interface": status["pipeline_interface"],
        "phase": "disabled", "managed_link": false, "arp_disabled_by_plugin": false, "noarp_ready": false, "cleanup_errors": []}));
    st.status.insert(id.to_string(), json!({"enabled": false, "data": data}));
}

#[test]
fn withdrawn_wan_recovery_rejects_missing_ownership_and_leftovers_before_mutation() {
    type Damage = Box<dyn Fn(&mut World)>;
    let mut damage: Vec<Damage> = vec![
        Box::new(|w| w.sessions.get_mut("vpn_default").unwrap()["enabled"] = json!(true)),
        Box::new(|w| {
            w.sessions.remove("vpn_default");
        }),
        Box::new(|w| {
            w.status.remove("vpn_default");
        }),
        Box::new(|w| w.sessions.get_mut("vpn_default").unwrap()["data"]["profile_key"] = json!("other")),
        Box::new(|w| w.sessions.get_mut("vpn_default").unwrap()["data"]["real_interface"] = json!("foreign0")),
        Box::new(|w| w.status.get_mut("vpn_default").unwrap()["data"]["profile_key"] = json!("other")),
        Box::new(|w| w.status.get_mut("vpn_default").unwrap()["data"]["cleanup_errors"] = json!(["route cleanup failed"])),
        Box::new(|w| w.status.get_mut("vpn_default").unwrap()["data"]["managed_link"] = json!(true)),
        Box::new(|w| w.status.get_mut("vpn_default").unwrap()["data"]["arp_disabled_by_plugin"] = json!(true)),
        Box::new(|w| w.status.get_mut("vpn_default").unwrap()["data"]["noarp_ready"] = json!(true)),
        Box::new(|w| w.status.get_mut("vpn_default").unwrap()["data"]["phase"] = json!("delete_failed")),
    ];
    for name in ["vtundefault", "veervpn1", "veervpnp1"] {
        damage.push(Box::new(move |w| w.links.push(json!({"ifname": name, "ifindex": 99, "ifalias": "foreign", "linkinfo": {"info_kind": "tun"}}))));
    }
    for corrupt in damage {
        let mut h = vpn("mihomo");
        h.apply();
        h.act("teardown", json!({}));
        legacy_disabled_wan(&h, "vpn_default");
        corrupt(&mut h.st());
        let links = h.st().links.clone();
        let (services, specs) = (h.services().len(), h.specs().len());
        let err = h.apply_err();
        assert!(err.contains("ownership") || err.contains("owned"), "{err}");
        assert_eq!(h.st().links, links);
        assert_eq!(h.services().len(), services);
        assert_eq!(h.specs().len(), specs);
    }
}

#[test]
fn sing_box_binds_the_uplink_ip_for_concrete_outbounds_and_direct_dns() {
    let source = json!({"outbounds": [{"type": "selector", "tag": "pick", "outbounds": ["proxy"]}, {"type": "urltest", "tag": "test", "outbounds": ["proxy"]},
        {"type": "shadowsocks", "tag": "proxy"}, {"type": "direct", "tag": "direct"}, {"type": "socks", "tag": "chain", "detour": "proxy"}, {"type": "block", "tag": "block"}],
        "dns": {"servers": [{"type": "udp", "tag": "bootstrap", "server": "192.0.2.53"}, {"type": "udp", "tag": "remote", "server": "1.1.1.1", "detour": "proxy"},
            {"type": "hosts", "tag": "hosts", "predefined": {}}]}});
    for ip in ["192.0.2.9", "2001:db8::9"] {
        let p = json!({"driver": "sing_box", "slot": 1, "interface": "vtundefault", "mtu": 1420, "upstream_interface": "eth0", "upstream_ip": ip});
        let config: Value = serde_json::from_str(js::string(&drivers::build(&p, Some(&source.to_string()), None).unwrap()["config"]).as_str()).unwrap();
        let key = if ip.contains(':') { "inet6_bind_address" } else { "inet4_bind_address" };
        for v in [&config["outbounds"][2], &config["outbounds"][3], &config["dns"]["servers"][0]] {
            assert_eq!(v[key], ip);
            assert_eq!(v["bind_interface"], "eth0");
        }
        for v in [&config["outbounds"][0], &config["outbounds"][1], &config["outbounds"][4], &config["outbounds"][5], &config["dns"]["servers"][1], &config["dns"]["servers"][2]] {
            assert!(v.get(key).is_none());
        }
    }
    let mut h = vpn_with("sing_box", json!({"upstream_ip": "2001:db8::9"}), Opts {
        inventory: vec![json!({"name": "eth0", "addresses": ["2001:db8:0:0:0:0:0:9/64"]})],
        ..Opts::default()
    });
    h.apply();
    assert_eq!(h.lease()["settings"]["upstream_ip"], "2001:db8:0:0:0:0:0:9");
    let original = h.specs()[0]["config"].clone();
    let mut draft = h.fake().data("profiles", "default");
    draft["upstream_ip"] = json!("192.0.2.88");
    h.set_profile("default", draft, true);
    h.reconcile();
    assert_eq!(h.specs().last().unwrap()["config"], original, "recovery must ignore later drafts");
}

#[test]
fn an_xray_exit_needs_a_host_that_names_its_config_json() {
    // Xray reads only a config file with a known extension.
    let mut old = vpn_with("xray", json!({}), Opts { features: Some(vec![]), ..Opts::default() });
    assert!(old.apply_err().contains("core_format_unsupported"));
    assert!(old.specs().is_empty());
    let mut h = vpn_with("xray", json!({}), Opts { features: Some(vec!["control.process.config_json.v1"]), ..Opts::default() });
    h.apply();
    let spec = h.specs().last().cloned().expect("xray started");
    assert_eq!(spec["args"], json!(["run", "-format", "json", "-c", "{config.json}"]));
}

#[test]
fn vpn_rejects_invalid_non_local_and_wrong_driver_source_addresses() {
    let mut h = vpn_with("sing_box", json!({}), Opts { inventory: vec![json!({"name": "eth0", "addresses": ["192.0.2.1/24"]})], ..Opts::default() });
    h.apply();
    let links = h.st().links.clone();
    let specs = h.specs().len();
    for ip in ["192.0.2.1/24", "192.0.2.9", "0.0.0.0", "node.example", "192.00.2.1", "fe80::1%eth0"] {
        let mut draft = h.fake().data("profiles", "default");
        draft["upstream_ip"] = json!(ip);
        h.set_profile("default", draft, true);
        h.apply_err();
        assert_eq!(h.st().links, links, "{ip}");
        assert_eq!(h.specs().len(), specs);
    }
    let mut m = vpn_with("mihomo", json!({"upstream_ip": "192.0.2.1"}), Opts::default());
    assert!(m.apply_err().contains("仅支持 sing-box"));
    assert!(m.services().is_empty());
}

#[test]
fn vpn_deletes_only_after_owned_cleanup_and_retains_shared_credentials() {
    for driver in ["wireguard", "mihomo", "sing_box", "tun"] {
        let mut h = if driver == "tun" {
            vpn_with("tun", json!({"tun_interface": "tun0", "tun_alias": "external-owner"}), Opts::default())
        } else {
            any_fixture(driver, Opts::default())
        };
        if driver == "tun" {
            h.st().links.push(json!({"ifname": "tun0", "ifindex": 30, "ifalias": "external-owner", "linkinfo": {"info_kind": "tun"}, "flags": ["UP"], "mtu": 1420}));
        }
        h.apply();
        h.st().secrets.insert("core_default".into(), "shared".into());
        h.st().secrets.insert("psk_default_7".into(), private());
        h.set_profile("other", json!({"driver": "mihomo", "slot": 2, "config_secret": "core_default"}), false);
        h.act("health_settings", json!({"settings": {"enabled": true}}));
        assert_eq!(h.act("delete_profile", json!({}))["phase"], "deleted", "{driver}");
        assert!(h.fake().record("profiles", "default").is_none());
        assert!(h.fake().record("profiles", "other").is_some());
        assert!(h.fake().record("status", "default").is_none());
        assert!(h.secret("private_default").is_none());
        assert!(h.secret("psk_default_7").is_none());
        assert_eq!(h.secret("core_default").as_deref(), Some("shared"));
        for key in ["lease_default", "applied_default", "health_config_default", "health_generation_default", "health_result_default"] {
            assert!(h.kv(key).is_null(), "{driver} {key}");
        }
        assert_eq!(h.map_size(), 0);
        assert_eq!(h.links(), if driver == "tun" { 1 } else { 0 });
        assert!(h.st().sessions.is_empty());
        assert!(h.st().procs.is_empty());
        assert_eq!(h.act("delete_profile", json!({}))["phase"], "deleted", "retries are idempotent");
    }
}

#[test]
fn vpn_deletion_handles_drafts_delayed_health_workers_and_retryable_failures() {
    let mut draft = vpn("mihomo");
    draft.act("delete_profile", json!({}));
    assert!(draft.services().is_empty());
    assert!(draft.fake().records("profiles").is_empty());
    let mut h = vpn("mihomo");
    h.apply();
    h.st().hold_dispatch = true;
    h.act("health_check", json!({}));
    h.st().sessions.get_mut("vpn_default").unwrap()["data"]["driver_plugin"] = json!("foreign");
    assert!(h.act_err("delete_profile", json!({})).contains("another driver"));
    assert!(h.fake().record("profiles", "default").is_some());
    assert!(h.secret("core_default").is_some());
    h.st().sessions.get_mut("vpn_default").unwrap()["data"]["driver_plugin"] = json!("vpn_core");
    h.act("delete_profile", json!({}));
    h.st().hold_dispatch = false;
    h.drain();
    assert!(h.st().operations.is_empty());
    assert!(h.kv("health_result_default").is_null());
    assert!(h.fake().records("profiles").is_empty());
}

// ------------------------------------------------------------ health

fn health_state(h: &mut Env) -> Value {
    let items = js::array(&h.act("health_status", json!({}))["items"]);
    items.into_iter().find(|v| v["key"] == "default").unwrap()
}

fn health_tick(h: &mut Env) {
    h.timer("vpn_health");
}

#[test]
fn health_settings_are_bounded_and_reject_credentials_and_bad_urls() {
    assert_eq!(health::settings(&Value::Null).unwrap()["enabled"], false);
    let bad = [
        json!({"enabled": "yes"}),
        json!({"url": "http://user:secret@example.com/"}),
        json!({"url": "http://a..b/"}),
        json!({"url": "https://a/#secret"}),
        json!({"url": "https://a/\nheader"}),
        json!({"url": "ftp://example.com"}),
        json!({"url": "http://example.com:65536"}),
        json!({"resolver_ip": "127.00.0.1"}),
        json!({"resolver_ip": "300.1.1.1"}),
        json!({"interval_seconds": 14}),
        json!({"timeout_ms": 10001}),
        json!({"expected_status": 99}),
        json!({"extra": true}),
    ];
    for value in bad {
        assert!(health::settings(&value).is_err(), "{value}");
    }
    assert_eq!(health::settings(&json!({"expected_status": 0, "url": "http://192.168.20.1:8080/health"})).unwrap()["expected_status"], 0);
}

#[test]
fn health_settings_keep_an_ordered_exit_dns_list() {
    let list = |value: Value| health::settings(&value).map(|s| (s["resolver_ip"].clone(), s["resolvers"].clone()));
    assert_eq!(list(json!({})).unwrap(), (json!("1.1.1.1"), json!(["1.1.1.1", "8.8.8.8", "9.9.9.9"])));
    // An older single server stays first; the public fallbacks follow.
    assert_eq!(list(json!({"resolver_ip": "10.0.0.53"})).unwrap(), (json!("10.0.0.53"), json!(["10.0.0.53", "1.1.1.1", "8.8.8.8"])));
    assert_eq!(list(json!({"resolver_ip": "8.8.8.8"})).unwrap().1, json!(["8.8.8.8", "1.1.1.1", "9.9.9.9"]));
    // A list is taken as given.
    assert_eq!(list(json!({"resolvers": [" 223.5.5.5 ", "119.29.29.29"]})).unwrap(), (json!("223.5.5.5"), json!(["223.5.5.5", "119.29.29.29"])));
    assert_eq!(list(json!({"resolvers": ["9.9.9.9"], "resolver_ip": "9.9.9.9"})).unwrap().1, json!(["9.9.9.9"]));
    for bad in [
        json!({"resolvers": []}),
        json!({"resolvers": ["1.1.1.1", "8.8.8.8", "9.9.9.9", "1.0.0.1", "8.8.4.4"]}),
        json!({"resolvers": ["1.1.1.1", "1.1.1.1"]}),
        json!({"resolvers": ["dns.example"]}),
        json!({"resolvers": ["2001:db8::53"]}),
        json!({"resolvers": "1.1.1.1"}),
        json!({"resolvers": ["8.8.8.8"], "resolver_ip": "1.1.1.1"}),
    ] {
        assert!(health::settings(&bad).is_err(), "{bad}");
    }
}

/// On hosts with `control.dns_resolvers.v1`, everything that goes through
/// an exit asks the exit's DNS list in order (the host moves on past a
/// SERVFAIL or timeout); a server that failed first lands in the log.
#[test]
fn exit_requests_ask_the_exit_dns_list() {
    let opts = Opts {
        features: Some(vec!["control.dns_resolvers.v1", "control.process_binaries.interface.v1", "control.files.v1"]),
        host_info: json!({"os": "linux", "arch": "amd64"}),
        inventory: vec![json!({"name": "eth0", "ifindex": 2, "kind": "device", "up": true})],
        ..Opts::default()
    };
    let mut h = vpn_with("mihomo", json!({}), opts);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let r = requests.clone();
    let body = "ss://YWVzLTEyOC1nY206cGFzcw@192.0.2.50:8388#HK%2001\n".to_string();
    h.fake().adapter("net.http.request", move |args| {
        r.lock().unwrap().push(args[0].clone());
        Ok(json!({"status_code": 204, "headers": {}, "body_text": body, "bytes": body.len(), "resolver_failures": ["1.1.1.1:53: server misbehaving (SERVFAIL, EDE 10 RRSIGs Missing)"]}))
    });
    let installs = Arc::new(Mutex::new(Vec::new()));
    let i = installs.clone();
    h.fake().adapter("process.binaryInstall", move |args| {
        i.lock().unwrap().push(args[0].clone());
        Ok(json!({"install": {"state": "resolving"}}))
    });
    h.apply();
    let defaults = json!(["1.1.1.1", "8.8.8.8", "9.9.9.9"]);

    // Health check: the list, not resolver_ip.
    h.act("health_check", json!({}));
    health_tick(&mut h);
    let health = requests.lock().unwrap().last().cloned().unwrap();
    assert_eq!(health["resolvers"], defaults);
    assert!(health["resolver_ip"].is_null(), "{health}");

    // A subscription through the exit, then directly: only the first carries the list.
    h.act("sub_save", json!({"key": "tunnel_sub", "url": "https://sub.example.com/list?token=s3cret", "via_exit": "default"}));
    h.act("sub_refresh", json!({"key": "tunnel_sub"}));
    let sub = requests.lock().unwrap().last().cloned().unwrap();
    assert_eq!((sub["interface"].clone(), sub["resolvers"].clone()), (h.lease()["plan"]["local"].clone(), defaults.clone()));
    h.act("sub_save", json!({"key": "direct_sub", "url": "https://sub.example.com/direct", "interface": "eth0"}));
    h.act("sub_refresh", json!({"key": "direct_sub"}));
    assert!(requests.lock().unwrap().last().unwrap()["resolvers"].is_null(), "a direct fetch keeps the system's DNS");

    // The exit's own list, set through the health settings, is used as given.
    h.act("health_settings", json!({"key": "default", "settings": {"resolvers": ["223.5.5.5", "8.8.8.8"]}}));
    h.act("sub_refresh", json!({"key": "tunnel_sub"}));
    assert_eq!(requests.lock().unwrap().last().unwrap()["resolvers"], json!(["223.5.5.5", "8.8.8.8"]));
    h.act("core_install", json!({"driver": "sing_box", "via_exit": "default"}));
    assert_eq!(installs.lock().unwrap()[0]["resolvers"], json!(["223.5.5.5", "8.8.8.8"]));
    h.act("core_install", json!({"driver": "mihomo"}));
    assert!(installs.lock().unwrap()[1]["resolvers"].is_null());

    // The failed server is in the log with its reason; the URL is not.
    let logs: Vec<String> = h.fake().logs().into_iter().map(|(_, text)| text).filter(|t| t.contains("DNS servers failed")).collect();
    assert!(logs.iter().any(|t| t.starts_with("Subscription tunnel_sub: ") && t.contains("1.1.1.1:53: server misbehaving (SERVFAIL, EDE 10 RRSIGs Missing)")), "{logs:?}");
    assert!(logs.iter().any(|t| t.starts_with("Health check of default: ")), "{logs:?}");
    assert!(logs.iter().all(|t| !t.contains("s3cret") && !t.contains("sub.example.com")), "{logs:?}");
}

/// The host keeps sixteen worker names of a plugin for as long as it runs,
/// and an exit may be deleted and made anew any number of times.
#[test]
fn the_health_workers_go_by_the_slot() {
    let mut h = vpn("mihomo");
    let names = Arc::new(Mutex::new(std::collections::BTreeSet::new()));
    let (known, w) = (names.clone(), h.w.clone());
    h.fake().adapter("worker.dispatch", move |args| {
        let mut known = known.lock().unwrap();
        if known.len() == 16 && !known.contains(&js::string(&args[0])) {
            return Err("plugin worker limit reached: 16".to_string());
        }
        known.insert(js::string(&args[0]));
        w.lock().unwrap().dispatched.push(args[2].clone());
        Ok(json!({"queued": true, "worker": args[0], "handler": args[1]}))
    });
    h.fake().adapter("net.http.request", |_| Ok(json!({"status_code": 204})));
    let config = h.fake().data("profiles", "default");
    for round in 0..20 {
        let key = format!("exit{round}");
        h.st().secrets.insert(format!("core_{key}"), core_config("mihomo"));
        h.set_profile(&key, config.clone(), true);
        h.act("apply", json!({"key": key}));
        h.act("health_check", json!({"key": key}));
        h.act("teardown", json!({"key": key}));
        h.act("delete_profile", json!({"key": key}));
    }
    assert_eq!(names.lock().unwrap().iter().cloned().collect::<Vec<_>>(), ["health_1"]);
}

#[test]
fn health_uses_the_applied_wan_and_does_not_mutate_forwarding() {
    for driver in ["wireguard", "mihomo", "sing_box"] {
        let mut h = any_fixture(driver, Opts::default());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let r = requests.clone();
        h.fake().adapter("net.http.request", move |args| {
            r.lock().unwrap().push(args[0].clone());
            Ok(json!({"status_code": 204}))
        });
        assert!(h.act_err("health_check", json!({})).contains("尚未就绪"));
        h.apply();
        let links = h.st().links.clone();
        let specs = h.specs().len();
        assert_eq!(health_state(&mut h)["state"], "unknown");
        assert!(!h.timers().contains_key("vpn_health"));
        h.act("health_check", json!({}));
        health_tick(&mut h);
        let value = health_state(&mut h);
        assert_eq!(value["state"], "healthy", "{driver} {value}");
        assert_eq!(value["result"]["status_code"], 204);
        assert_eq!(value["result"]["consecutive_failures"], 0);
        assert!(js::number(&value["result"]["last_success_at"]) > 0.0);
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["interface"], if driver == "wireguard" { "veerwg1" } else { "veervpn1" });
        assert_eq!(requests[0]["source_ip"], if driver == "wireguard" { "10.77.0.1" } else { "10.78.0.1" });
        assert_eq!(requests[0]["follow_redirects"], false);
        assert_eq!(requests[0]["resolver_ip"], "1.1.1.1");
        assert_eq!(h.st().links, links);
        assert_eq!(h.specs().len(), specs);
        assert!(!h.timers().contains_key("vpn_health"));
    }
}

#[test]
fn health_counts_failures_sanitizes_errors_and_recovers() {
    let mut h = vpn("mihomo");
    let response = Arc::new(Mutex::new(Err::<Value, String>("password=sensitive-core-password TLS certificate failed".into())));
    let r = response.clone();
    h.fake().adapter("net.http.request", move |_| r.lock().unwrap().clone());
    h.apply();
    let check = |h: &mut Env| {
        h.act("health_check", json!({}));
        health_tick(h);
        health_state(h)
    };
    assert_eq!(check(&mut h)["result"]["reason"], "tls");
    assert_eq!(check(&mut h)["result"]["consecutive_failures"], 2);
    assert!(!health_state(&mut h).to_string().contains("sensitive-core-password"));
    *response.lock().unwrap() = Ok(json!({"status_code": 302}));
    assert_eq!(check(&mut h)["result"]["reason"], "http_status");
    *response.lock().unwrap() = Err("deadline exceeded".into());
    assert_eq!(check(&mut h)["result"]["reason"], "timeout");
    *response.lock().unwrap() = Ok(json!({"status_code": 201}));
    h.act("health_settings", json!({"settings": {"expected_status": 0}}));
    assert_eq!(check(&mut h)["state"], "healthy");
    assert_eq!(health_state(&mut h)["result"]["consecutive_failures"], 0);
    assert_eq!(h.specs().len(), 1);
}

#[test]
fn health_deduplicates_queued_work_rejects_old_generations_and_expires_jobs() {
    let mut h = fixture(profile(json!({})));
    let requests = Arc::new(Mutex::new(0));
    let r = requests.clone();
    h.fake().adapter("net.http.request", move |_| {
        *r.lock().unwrap() += 1;
        Ok(json!({"status_code": 204}))
    });
    h.apply();
    h.st().hold_dispatch = true;
    h.act("health_check", json!({}));
    h.act("health_check", json!({}));
    assert_eq!(h.st().dispatched.len(), 1);
    h.act("health_settings", json!({"settings": {"url": "http://192.168.20.1/"}}));
    let first = h.st().dispatched[0].clone();
    h.worker.run(MsgKind::Event, "onHealthProbe", json!({"payload": first})).unwrap();
    health_tick(&mut h);
    assert_eq!(*requests.lock().unwrap(), 0);
    h.act("health_check", json!({}));
    h.st().operations.get_mut("health_default").unwrap()["input"]["started_at"] = json!(1);
    health_tick(&mut h);
    assert_eq!(health_state(&mut h)["result"]["reason"], "timeout");
    h.act("health_check", json!({}));
    let queued = h.st().dispatched.clone();
    let newest = queued.last().unwrap().clone();
    h.worker.run(MsgKind::Event, "onHealthProbe", json!({"payload": queued[1]})).unwrap();
    health_tick(&mut h);
    assert_eq!(health_state(&mut h)["state"], "checking");
    h.worker.run(MsgKind::Event, "onHealthProbe", json!({"payload": newest})).unwrap();
    health_tick(&mut h);
    assert_eq!(health_state(&mut h)["state"], "healthy");
    assert_eq!(h.st().operations.len(), 1, "repeated probes reuse one durable record");
}

#[test]
fn health_cannot_publish_success_after_a_link_or_core_generation_changes() {
    for change in ["link", "core"] {
        let mut h = vpn("mihomo");
        let w = h.w.clone();
        h.fake().adapter("net.http.request", move |_| {
            let mut st = w.lock().unwrap();
            if change == "link" {
                let link = st.links.iter_mut().find(|l| l["ifname"] == "vtundefault").unwrap();
                link["ifindex"] = json!(js::number(&link["ifindex"]) as u64 + 1);
            } else {
                let p = st.procs.get_mut("vpn_default").unwrap();
                p["started_at"] = json!(js::number(&p["started_at"]) as u64 + 1);
            }
            Ok(json!({"status_code": 204}))
        });
        h.apply();
        h.act("health_check", json!({}));
        health_tick(&mut h);
        let state = health_state(&mut h);
        assert!(["stale", "unavailable"].contains(&state["state"].as_str().unwrap()), "{change}: {state}");
        assert_ne!(state["result"]["state"], "healthy");
    }
}

#[test]
fn health_automatic_probes_are_opt_in_and_respect_cadence() {
    let mut h = fixture(profile(json!({})));
    let requests = Arc::new(Mutex::new(0));
    let r = requests.clone();
    h.fake().adapter("net.http.request", move |_| {
        *r.lock().unwrap() += 1;
        Ok(json!({"status_code": 204}))
    });
    h.apply();
    // Additional health records must not push applied leases beyond the first KV page.
    for i in 0..45 {
        h.kv_set(&format!("health_padding_{i}"), json!({}));
    }
    health_tick(&mut h);
    assert_eq!(*requests.lock().unwrap(), 0);
    h.act("health_check", json!({}));
    health_tick(&mut h);
    assert_eq!(*requests.lock().unwrap(), 1);
    h.act("health_settings", json!({"settings": {"enabled": true, "interval_seconds": 15}}));
    health_tick(&mut h);
    health_tick(&mut h);
    health_tick(&mut h);
    assert_eq!(*requests.lock().unwrap(), 2, "enabling auto probes must immediately check the new settings");
    let started = js::number(&h.st().operations["health_default"]["input"]["started_at"]);
    h.st().operations.get_mut("health_default").unwrap()["input"]["started_at"] = js::num(started - 16000.0);
    health_tick(&mut h);
    health_tick(&mut h);
    assert_eq!(*requests.lock().unwrap(), 3);
    h.act("health_settings", json!({"settings": {"enabled": false}}));
    health_tick(&mut h);
    assert_eq!(*requests.lock().unwrap(), 3);
    h.reconcile();
    assert_eq!(h.lease()["active"], true);
    h.deactivate().unwrap();
    assert!(!h.timers().contains_key("vpn_health"));
    assert_eq!(h.links(), 0);
}

#[test]
fn health_wakes_only_when_a_probe_is_due_or_done() {
    let mut h = fixture(profile(json!({})));
    h.fake().adapter("net.http.request", |_| Ok(json!({"status_code": 204})));
    h.apply();
    assert!(!h.timers().contains_key("vpn_health"), "nothing is due without automatic probes");
    // Turning probes on makes one due at once.
    h.act("health_settings", json!({"settings": {"enabled": true, "interval_seconds": 60}}));
    let timer = h.timers()["vpn_health"].clone();
    assert_eq!(timer["kind"], "timeout", "{timer}");
    assert!(js::number(&timer["delay_ms"]) <= 250.0, "{timer}");
    // The probe runs on the worker, which wakes the main instance when it is done.
    h.st().hold_dispatch = true;
    health_tick(&mut h);
    assert_eq!(health_state(&mut h)["state"], "checking");
    let deadline = h.timers()["vpn_health"].clone();
    assert_eq!(deadline["kind"], "timeout");
    assert!(js::number(&deadline["delay_ms"]) > 5000.0, "a running probe waits for its deadline, not a poll: {deadline}");
    h.fake().remove_timer("vpn_health_done");
    h.st().hold_dispatch = false;
    h.drain();
    assert_eq!(h.timers()["vpn_health_done"]["kind"], "timeout");
    h.timer("vpn_health_done");
    assert_eq!(health_state(&mut h)["state"], "healthy");
    // The next wakeup is the next automatic probe.
    let next = h.timers()["vpn_health"].clone();
    assert_eq!(next["kind"], "timeout");
    let delay = js::number(&next["delay_ms"]);
    assert!(delay > 55_000.0 && delay <= 60_000.0, "{next}");
    // Health adds no interval: those left are the exit checks.
    assert!(h.timers().values().all(|t| t["kind"] != "interval" || t["name"] == "tunnel_repair" || t["name"] == "tunnel_maps"), "{:?}", h.timers());
}

// ------------------------------------------------------------ proxy cores

#[test]
fn vpn_allocates_its_wan_address_and_pins_it_across_reapply_and_recovery() {
    for driver in ["mihomo", "sing_box"] {
        let mut h = vpn_with(driver, json!({"addresses": null}), Opts::default());
        let applied = h.apply();
        let address = js::string(&applied["egress_nat_source_ip"]);
        assert!(!address.is_empty());
        assert_eq!(applied["wan_addresses"], json!([format!("{address}/32")]));
        assert_eq!(h.lease()["settings"]["addresses"], applied["wan_addresses"]);
        assert!(h.fake().data("profiles", "default").get("addresses").is_none(), "applying must not rewrite the draft");
        let route_reads = h.calls().iter().filter(|r| args_of(r).contains(&"route".to_string())).count();
        h.apply();
        h.reconcile();
        assert_eq!(h.session("vpn_default")["data"]["ipv4"], json!(address));
        assert_eq!(h.calls().iter().filter(|r| args_of(r).contains(&"route".to_string())).count(), route_reads);
        h.drop_link("vtundefault");
        h.repair();
        h.repair();
        assert_eq!(h.session("vpn_default")["data"]["ipv4"], json!(address));
    }
}

#[test]
fn vpn_allocation_avoids_host_networks_routes_drafts_and_active_leases() {
    let mut h = vpn_with("mihomo", json!({"addresses": null}), Opts {
        inventory: vec![json!({"name": "br-lan", "addresses": ["10.78.1.254/24"]})],
        routes: json!([{"dst": "default"}, {"dst": "10.78.9.1/32"}]),
        ..Opts::default()
    });
    h.set_profile("draft", json!({"driver": "wireguard", "slot": 2, "addresses": ["10.78.17.1/32"]}), false);
    h.kv_set("lease_running", json!({"active": true, "plan": {"slot": 3, "driver": "mihomo", "interface": "vtunrunning", "local": "veervpn3", "pipeline": "veervpnp3", "addresses": ["10.78.25.1/32"]}}));
    let result = h.apply();
    let ip = js::string(&result["egress_nat_source_ip"]);
    assert!(!["10.78.1.1", "10.78.9.1", "10.78.17.1", "10.78.25.1"].contains(&ip.as_str()), "{ip}");
    assert_eq!(h.session("vpn_default")["data"]["ipv4"], json!(ip));
}

#[test]
fn vpn_allocation_fails_before_mutation_when_inventory_fails_or_pools_conflict() {
    let mut full = vpn_with("mihomo", json!({"addresses": null}), Opts {
        inventory: vec![json!({"addresses": ["10.0.0.1/8", "172.16.0.1/12", "192.168.0.1/16", "198.18.0.1/15"]})],
        ..Opts::default()
    });
    assert!(full.apply_err().contains("No free internal WAN address"));
    let mut broken = vpn_with("mihomo", json!({"addresses": null}), Opts::default());
    broken.fake().adapter("net.link.list", |_| Err("inventory unavailable".into()));
    assert!(broken.apply_err().contains("inventory unavailable"));
    for h in [&full, &broken] {
        assert!(h.specs().is_empty());
        assert!(h.services().is_empty());
        assert!(h.lease().is_null());
    }
}

#[test]
fn vpn_installs_official_cores_in_the_background() {
    let mut h = vpn_with("mihomo", json!({}), Opts { host_info: json!({"os": "linux", "arch": "amd64"}), ..Opts::default() });
    let requests = Arc::new(Mutex::new(Vec::new()));
    let r = requests.clone();
    h.fake().adapter("process.binaryInstall", move |args| {
        r.lock().unwrap().push(args[0].clone());
        Ok(json!({"id": args[0]["id"], "versions": [], "install": {"state": "resolving"}}))
    });
    let result = h.act("core_install", json!({"driver": "mihomo", "version": "1.19.33"}));
    assert_eq!(result["install"]["state"], "resolving");
    assert!(h.services().is_empty());
    assert!(h.specs().is_empty());
    {
        let requests = requests.lock().unwrap();
        assert_eq!(requests[0]["release_url"], "https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/v1.19.33");
        assert!(js::string(&requests[0]["asset"]).contains("amd64-compatible"));
        assert_eq!(requests[0]["check_args"], json!(["-v"]));
    }
    h.act("core_install", json!({"driver": "sing_box"}));
    {
        let requests = requests.lock().unwrap();
        assert_eq!(requests[1]["release_url"], "https://api.github.com/repos/SagerNet/sing-box/releases/latest");
        assert_eq!(requests[1]["archive_path"], "sing-box-{version}-linux-amd64/sing-box");
    }
    for payload in [json!({"driver": "wireguard"}), json!({"driver": "mihomo", "version": "../../tmp"}), json!({"driver": "mihomo", "sha256": "bad"})] {
        h.act_err("core_install", payload);
    }
    // Xray needs the host's zip extraction.
    assert!(h.act_err("core_install", json!({"driver": "xray"})).contains("core_format_unsupported"));
    assert_eq!(requests.lock().unwrap().len(), 2);
    for (arch, asset, member) in [("amd64", "Xray-linux-64.zip", "xray"), ("arm", "Xray-linux-arm32-v5.zip", "xray"), ("mipsle", "Xray-linux-mips32le.zip", "xray_softfloat")] {
        let host = json!({"os": "linux", "arch": arch, "available_features": ["control.process_binaries.zip.v1"]});
        let request = drivers::install(&json!({"driver": "xray", "version": "26.11.9"}), &host).unwrap();
        assert_eq!(
            request,
            json!({"id": "xray", "executable": "xray", "format": "zip", "release_url": "https://api.github.com/repos/XTLS/Xray-core/releases/tags/v26.11.9",
                "asset": asset, "archive_path": member, "check_args": ["version"]})
        );
    }
    let host = json!({"os": "linux", "arch": "s390x", "available_features": ["control.process_binaries.zip.v1"]});
    assert!(drivers::install(&json!({"driver": "xray"}), &host).is_err());
}

#[test]
fn vpn_managed_default_updates_only_explicitly_reapplied_wans() {
    let mut h = vpn("mihomo");
    let selected = Arc::new(Mutex::new("/opt/veer/plugins.veer-state/cores/vpn_core/mihomo/linux-amd64/v1/mihomo".to_string()));
    let s = selected.clone();
    h.fake().adapter("process.binaryStatus", move |_| Ok(json!({"id": "mihomo", "path": *s.lock().unwrap(), "versions": []})));
    h.apply();
    let old = h.specs()[0]["command"].clone();
    assert_eq!(old, json!(*selected.lock().unwrap()));
    let next = selected.lock().unwrap().replace("/v1/", "/v2/");
    *selected.lock().unwrap() = next.clone();
    h.reconcile();
    assert_eq!(h.specs().last().unwrap()["command"], old);
    h.apply();
    assert_eq!(h.specs().last().unwrap()["command"], json!(next));
}

#[test]
fn vpn_core_rollback_chooses_the_previous_version_without_restarts() {
    let mut h = vpn("mihomo");
    let selected = Arc::new(Mutex::new(json!({"id": "mihomo", "version": "v2", "previous": "v1", "versions": []})));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let s = selected.clone();
    h.fake().adapter("process.binaryStatus", move |_| Ok(s.lock().unwrap().clone()));
    for method in ["process.binarySelect", "process.binaryRemove"] {
        let (c, s) = (calls.clone(), selected.clone());
        h.fake().adapter(method, move |args| {
            c.lock().unwrap().push(args[0].clone());
            Ok(s.lock().unwrap().clone())
        });
    }
    h.act("core_rollback", json!({"driver": "mihomo"}));
    h.act("core_select", json!({"driver": "mihomo", "version": "v3"}));
    h.act("core_remove", json!({"driver": "mihomo", "version": "v0"}));
    assert_eq!(*calls.lock().unwrap(), vec![json!({"id": "mihomo", "version": "v1"}), json!({"id": "mihomo", "version": "v3"}), json!({"id": "mihomo", "version": "v0"})]);
    assert!(h.services().is_empty());
    assert!(h.specs().is_empty());
    selected.lock().unwrap().as_object_mut().unwrap().remove("previous");
    assert!(h.act_err("core_rollback", json!({"driver": "mihomo"})).contains("No previous"));
}

#[test]
fn vpn_saves_the_core_configuration_to_the_selected_secret() {
    let mut h = vpn_with("sing_box", json!({"config_secret": "core_sing_box_default"}), Opts::default());
    let config = json!({"outbounds": [{"type": "direct", "tag": "selected-core"}]}).to_string();
    h.act("set_core_config", json!({"name": "core_sing_box_default", "value": config}));
    h.apply();
    let spec: Value = serde_json::from_str(&js::string(&h.specs()[0]["config"])).unwrap();
    assert_eq!(spec["outbounds"][0]["tag"], "selected-core");
    h.act("set_core_config", json!({"value": "{\"outbounds\":[]}"}));
    assert_eq!(h.secret("core_default").as_deref(), Some("{\"outbounds\":[]}"));
    assert!(h.act_err("set_core_config", json!({"name": "../../config", "value": config})).contains("identifier"));
}

fn proxies<'v>(config: &'v Value, driver: &str) -> &'v Value {
    &config[if driver == "mihomo" { "proxies" } else { "outbounds" }]
}

fn spec_config(spec: &Value) -> Value {
    serde_json::from_str(&js::string(&spec["config"])).unwrap()
}

#[test]
fn vpn_stores_imported_links_and_recovers_the_applied_snapshot() {
    for driver in ["mihomo", "sing_box"] {
        let mut h = vpn(driver);
        let source = format!("ss://{}@192.0.2.2:8388#first\ntrojan://another-secret@node.example:443?sni=example.com#second", b64url(b"aes-128-gcm:import-secret"));
        let saved = h.act("set_core_config", json!({"format": "links", "driver": driver, "value": b64(&source), "selected": 1, "options": {"direct_cidrs": ["10.0.0.0/8"]}}));
        assert_eq!(saved["stored"], true);
        assert_eq!(saved["form"]["selected"], 1);
        assert_eq!(js::array(&saved["form"]["nodes"]).iter().map(|n| js::string(&n["name"])).collect::<Vec<_>>(), ["first", "second"]);
        assert!(h.specs().is_empty());
        assert!(h.services().is_empty());
        let form = h.act("core_form", json!({}));
        assert_eq!(form, saved["form"]);
        for secret in ["import-secret", "another-secret", "192.0.2.2", "node.example"] {
            assert!(!form.to_string().contains(secret));
        }
        h.apply();
        let applied = h.specs()[0]["config"].clone();
        assert_eq!(proxies(&spec_config(&h.specs()[0]), driver)[0]["password"], "another-secret");
        h.act("set_core_config", json!({"format": "links", "driver": driver, "value": "", "selected": 0, "options": {"dns_hijack": true}}));
        assert_eq!(h.act("core_form", json!({}))["selected"], 0);
        h.st().procs.remove("vpn_default");
        h.drop_link("vtundefault");
        h.reconcile();
        assert_eq!(h.specs().last().unwrap()["config"], applied);
        h.apply();
        assert_eq!(proxies(&spec_config(h.specs().last().unwrap()), driver)[0]["password"], "import-secret");
        for resource in ["profiles", "status"] {
            assert!(!json!(h.fake().records(resource)).to_string().contains("import-secret"));
        }
    }
}

#[test]
fn vpn_stores_a_front_node_chain_and_shows_it_on_the_status() {
    for driver in ["mihomo", "sing_box"] {
        let m = driver == "mihomo";
        let mut h = vpn(driver);
        let source = format!("ss://{}@192.0.2.2:8388#front\ntrojan://exit-secret@node.example:443?sni=example.com#exit", b64url(b"aes-128-gcm:front-secret"));
        let saved = h.act("set_core_config", json!({"format": "links", "driver": driver, "value": source, "selected": 1, "via": [0]}));
        assert_eq!(saved["form"]["via"], json!([0]));
        assert_eq!(h.act("core_form", json!({}))["via"], json!([0]));
        h.apply();
        let config = spec_config(h.specs().last().unwrap());
        let list = js::array(proxies(&config, driver));
        let tag = |p: &Value| js::string(js::or(&p["name"], &p["tag"]));
        let main = list.iter().find(|p| tag(p) == "veer-node").unwrap();
        let hop = list.iter().find(|p| tag(p) == "veer-hop-1").unwrap();
        assert_eq!(main["password"], "exit-secret");
        assert_eq!(main[if m { "dialer-proxy" } else { "detour" }], "veer-hop-1");
        assert_eq!(hop["password"], "front-secret");
        let status = h.status("default");
        assert_eq!(status["node"], json!({"name": "exit", "type": "trojan", "via": [{"name": "front", "type": "ss"}]}));
        assert_eq!(h.act("inspect", json!({}))["node"], status["node"]);
        assert!(!status.to_string().contains("front-secret") && !status.to_string().contains("192.0.2.2"));
        assert!(h.act_err("set_core_config", json!({"format": "links", "driver": driver, "value": "", "selected": 1, "via": [1]})).contains("不能是所选节点"));
        assert_eq!(h.act("core_form", json!({}))["via"], json!([0]));
        h.act("set_core_config", json!({"format": "links", "driver": driver, "value": "", "selected": 1}));
        assert_eq!(h.act("core_form", json!({}))["via"], json!([]));
        h.apply();
        assert_eq!(h.status("default")["node"], json!({"name": "exit", "type": "trojan"}));
    }
}

#[test]
fn vpn_validates_the_entire_import_before_changing_a_saved_config() {
    for driver in ["mihomo", "sing_box"] {
        let mut h = vpn(driver);
        let source = format!("ss://{}@192.0.2.2:8388", b64url(b"aes-128-gcm:private-password"));
        h.act("set_core_config", json!({"format": "links", "driver": driver, "value": source}));
        let other = if driver == "mihomo" { "sing_box" } else { "mihomo" };
        for payload in [
            json!({"value": format!("{source}\ntrojan://private-password@host:0")}),
            json!({"selected": 100}),
            json!({"driver": other}),
            json!({"options": {"direct_cidrs": ["10.0.0.0/99"]}}),
        ] {
            let request = merge(json!({"format": "links", "driver": driver, "value": ""}), payload);
            let err = h.act_err("set_core_config", request);
            assert!(!err.contains("private-password"), "{err}");
            assert_eq!(h.act("core_form", json!({}))["selected"], 0);
        }
        assert!(h.specs().is_empty());
        assert!(h.services().is_empty());
        assert!(h.act_err("set_core_config", json!({"value": "{\"veer_proxy\":1}"})).contains("sharing-link"));
        h.apply();
        assert_eq!(proxies(&spec_config(h.specs().last().unwrap()), driver)[0]["password"], "private-password");
        let mut native = vpn(driver);
        assert_eq!(native.act("core_form", json!({}))["mode"], "native");
        assert!(native.act_err("set_core_config", json!({"format": "links", "driver": driver, "value": ""})).contains("重新导入"));
    }
}

#[test]
fn vpn_uses_a_managed_tun_wan_and_leaves_host_routing_to_the_upstream() {
    for driver in ["mihomo", "sing_box"] {
        let mut h = vpn(driver);
        let result = h.apply();
        assert_eq!(result["phase"], "applied");
        assert_eq!(result["egress_nat_interface"], "veervpn1");
        assert_eq!(result["egress_nat_redirect_mode"], "prepared_l2");
        assert_eq!(h.act("inspect", json!({}))["phase"], "applied");
        assert_eq!(h.map_size(), 2);
        let config = spec_config(&h.specs()[0]);
        if driver == "mihomo" {
            assert_eq!(config["tun"]["stack"], "gvisor");
            assert_eq!(config["tun"]["auto-route"], false);
            assert_eq!(config["tun"]["auto-redirect"], false);
            assert_eq!(config["interface-name"], "eth0");
            assert_eq!(config["tun"]["gso"], true);
            assert_eq!(config["tun"]["gso-max-size"], 65536);
        } else {
            assert_eq!(config["inbounds"][0]["stack"], "gvisor");
            assert_eq!(config["inbounds"][0]["auto_route"], false);
            assert_eq!(config["route"]["default_interface"], "eth0");
        }
        assert!(!json!(h.fake().records("status")).to_string().contains("sensitive-core-password"));
        h.act("teardown", json!({}));
        assert_eq!(h.links(), 0);
        assert!(h.st().procs.is_empty());
    }
}

#[test]
fn vpn_delayed_tun_is_withheld_until_ready_then_published_by_repair() {
    let mut h = vpn_with("mihomo", json!({}), Opts { delayed: true, ..Opts::default() });
    assert_eq!(h.apply()["phase"], "starting");
    assert_eq!(h.status_record("default")["enabled"], true);
    assert_ne!(h.st().status.get("vpn_default").map(|s| s["enabled"].clone()), Some(json!(true)));
    let index = h.st().next;
    h.st().next += 1;
    h.st().links.push(tun_link("vtundefault", index));
    h.repair();
    assert_eq!(h.status("default")["phase"], "applied");
    assert_eq!(h.st().links.iter().find(|l| l["ifname"] == "vtundefault").unwrap()["ifalias"], "veer:vpn_core:default");
}

#[test]
fn vpn_startup_without_a_tun_times_out_through_the_restart_budget() {
    let mut h = vpn_with("mihomo", json!({}), Opts { delayed: true, ..Opts::default() });
    h.apply();
    let now = crate::now();
    h.proc_mut("default", |p| p["started_at"] = js::num(now));
    h.repair();
    assert_eq!(h.proc("default")["starts"], 1);
    h.proc_mut("default", |p| p["started_at"] = js::num(now - 31000.0));
    h.repair();
    assert_eq!(h.proc("default")["starts"], 2);
    assert_eq!(h.session("vpn_default")["enabled"], false);
}

#[test]
fn vpn_core_death_withdraws_both_directions_and_keeps_an_exhausted_budget() {
    let mut h = vpn("mihomo");
    h.apply();
    h.proc_mut("default", |p| {
        p["state"] = json!("exited");
        p["exit_code"] = json!(2);
    });
    h.repair();
    assert_eq!(h.map_size(), 0);
    assert_eq!(h.session("vpn_default")["enabled"], false);
    assert_eq!(h.status("default")["phase"], "failed");
    assert_eq!(h.proc("default")["starts"], 1);
}

#[test]
fn vpn_deleted_tun_uses_bounded_recovery_and_drift_repairs_the_owned_link() {
    let mut h = vpn("mihomo");
    h.apply();
    h.link_mut("vtundefault", |l| {
        l["flags"] = json!([]);
        l["mtu"] = json!(1300);
    });
    h.repair();
    assert_eq!(h.st().links.iter().find(|l| l["ifname"] == "vtundefault").unwrap()["mtu"], 1420);
    assert_eq!(h.proc("default")["starts"], 1);
    h.drop_link("vtundefault");
    h.repair();
    assert_eq!(h.proc("default")["starts"], 2);
    h.repair();
    assert_eq!(h.status("default")["phase"], "applied");
    h.proc_mut("default", |p| p["starts"] = json!(4));
    h.drop_link("vtundefault");
    h.repair();
    assert!(js::string(&h.status("default")["error"]).contains("budget exhausted"));
    assert_eq!(h.map_size(), 0);
}

#[test]
fn vpn_recovery_restores_the_applied_configuration_and_ignores_newer_drafts() {
    let mut h = vpn("mihomo");
    h.apply();
    let applied = h.specs()[0]["config"].clone();
    h.act("set_core_config", json!({"value": json!({"proxies": [{"password": "new-draft"}]}).to_string()}));
    h.proc_mut("default", |p| p["started_at"] = json!(2000));
    h.drop_link("vtundefault");
    let index = h.st().next;
    h.st().next += 1;
    h.st().links.push(tun_link("vtundefault", index));
    h.repair();
    assert_eq!(h.specs().last().unwrap()["config"], applied);
    assert_eq!(h.status("default")["phase"], "applied");
}

#[test]
fn vpn_healthy_reconciliation_preserves_the_boundary_and_running_core() {
    let mut h = vpn("mihomo");
    h.apply();
    let preparations = h.services().len();
    h.reconcile();
    assert_eq!(h.services().len(), preparations);
    assert_eq!(h.proc("default")["starts"], 1);
    assert_eq!(h.session("vpn_default")["data"]["usable"], true);
    assert_eq!(h.status("default")["phase"], "applied");
}

#[test]
fn lost_or_corrupt_adapter_entries_are_repaired_without_touching_networking() {
    for driver in ["wireguard", "mihomo", "sing_box", "tun"] {
        let mut h = if driver == "tun" {
            vpn_with("tun", json!({"tun_interface": "vtundefault", "tun_alias": "veer:vpn_core:default"}), Opts::default())
        } else {
            any_fixture(driver, Opts::default())
        };
        if driver == "tun" {
            let index = h.st().next;
            h.st().next += 1;
            let mut link = tun_link("vtundefault", index);
            link["ifalias"] = json!("veer:vpn_core:default");
            h.st().links.push(link);
        }
        h.apply();
        h.st().map_get_throws = true;
        let expected = h.st().map.clone();
        let links = h.st().links.clone();
        let procs = h.st().procs.clone();
        let (lease, specs) = (h.lease(), h.specs().len());
        let tick = |h: &mut Env| {
            for _ in 0..5 {
                h.timer("tunnel_maps");
            }
        };
        h.st().map_writes = 0;
        tick(&mut h);
        assert_eq!(h.st().map_writes, 0, "healthy checks must not rewrite maps");
        let keys: Vec<String> = expected.keys().cloned().collect();
        for damage in ["empty", "missing-forward", "missing-reply", "corrupt-forward", "corrupt-reply"] {
            {
                let mut st = h.st();
                if damage == "empty" {
                    st.map.clear();
                } else {
                    let key = &keys[if damage.ends_with("forward") { 0 } else { 1 }];
                    if damage.starts_with("missing") {
                        st.map.remove(key);
                    } else {
                        st.map.insert(key.clone(), "00".repeat(24));
                    }
                }
            }
            tick(&mut h);
            assert_eq!(h.st().map, expected, "{driver} {damage}");
            let count = h.st().map_writes;
            tick(&mut h);
            assert_eq!(h.st().map_writes, count, "repair must stop writing after recovery");
            assert_eq!(h.st().links, links);
            assert_eq!(h.lease(), lease);
            assert_eq!(h.st().procs, procs);
            assert_eq!(h.specs().len(), specs);
        }
        // The five-minute check finds the same damage.
        h.st().map.clear();
        h.repair();
        assert_eq!(h.st().map, expected, "{driver} full check");
    }
}

#[test]
fn vpn_enables_gso_only_for_a_managed_tun_with_negotiated_capabilities() {
    let full = json!({"tx": true, "sg": true, "tso": true, "gso": true});
    let mut cases = vec![("sing_box", true, full.clone(), false, true), ("sing_box", false, full.clone(), false, false)];
    for k in ["tx", "sg", "tso", "gso"] {
        cases.push(("sing_box", true, merge(full.clone(), json!({k: false})), false, false));
    }
    cases.push(("sing_box", true, json!({}), false, false));
    cases.push(("mihomo", true, full.clone(), false, true));
    cases.push(("mihomo", false, full.clone(), false, false));
    cases.push(("mihomo", true, merge(full.clone(), json!({"tso": false})), false, false));
    cases.push(("sing_box", true, full.clone(), true, false));
    for (driver, vnet, offloads, legacy, want) in cases {
        let mut h = vpn_with(driver, json!({}), Opts { vnet_header: vnet, legacy_net_info: legacy, ..Opts::default() });
        let probes = Arc::new(Mutex::new(0));
        let (p, o) = (probes.clone(), offloads.clone());
        h.fake().adapter("net.link.getOffloads", move |_| {
            *p.lock().unwrap() += 1;
            Ok(o.clone())
        });
        let mut status = h.apply();
        for _ in 0..3 {
            if status["phase"] != "starting" {
                break;
            }
            shift_clock(1001.0);
            h.repair();
            status = h.act("inspect", json!({}));
        }
        assert_eq!(status["phase"], "applied", "{driver} {offloads}");
        let data = h.session("vpn_default")["data"].clone();
        assert_eq!(status["tun_gso"], want, "{driver} {vnet} {offloads} {legacy}");
        assert_eq!(data["interface_preparation"]["local_offloads"]["gso"], want);
        assert_eq!(data["interface_preparation"]["pipeline_offloads"]["gro"], want);
        assert_eq!(data["interface_preparation"]["local_gso"]["max_segs"], if want { 65535 } else { 1 });
        // WAN Core saves prepare_handoff settings as profile defaults: inspect the service call.
        let prepared = h.services().iter().rev().find(|r| r["action"] == "prepare_handoff").unwrap()["payload"].clone();
        assert_eq!(prepared["usable"], false);
        assert_eq!(prepared["interface_preparation"]["local_offloads"]["gso"], want);
        let before = *probes.lock().unwrap();
        h.repair();
        h.reconcile();
        assert_eq!(*probes.lock().unwrap(), before, "healthy polling/reconciliation must not probe");
    }
}

#[test]
fn vpn_waits_for_bounded_tun_offload_negotiation() {
    let mut h = vpn_with("sing_box", json!({}), Opts { vnet_header: true, ..Opts::default() });
    let probes = Arc::new(Mutex::new(0));
    let ready = Arc::new(Mutex::new(false));
    let (p, r) = (probes.clone(), ready.clone());
    h.fake().adapter("net.link.getOffloads", move |_| {
        *p.lock().unwrap() += 1;
        let ready = *r.lock().unwrap();
        Ok(json!({"tx": ready, "sg": ready, "tso": ready, "gso": ready}))
    });
    assert_eq!(h.apply()["phase"], "starting");
    assert_eq!(h.map_size(), 0);
    assert_ne!(h.session("vpn_default")["enabled"], true);
    h.reconcile();
    h.repair();
    assert_eq!(*probes.lock().unwrap(), 1);
    *ready.lock().unwrap() = true;
    shift_clock(1001.0);
    h.repair();
    assert_eq!(h.act("inspect", json!({}))["tun_gso"], true);
    assert_eq!(h.session("vpn_default")["enabled"], true);
    assert_eq!(*probes.lock().unwrap(), 2);
    for _ in 0..10 {
        h.repair();
    }
    assert_eq!(*probes.lock().unwrap(), 2);
}

#[test]
fn vpn_offload_query_failure_falls_back_and_a_new_core_reprobes() {
    let mut h = vpn_with("sing_box", json!({}), Opts { vnet_header: true, ..Opts::default() });
    let supported = Arc::new(Mutex::new(true));
    let probes = Arc::new(Mutex::new(0));
    let (s, p) = (supported.clone(), probes.clone());
    h.fake().adapter("net.link.getOffloads", move |_| {
        *p.lock().unwrap() += 1;
        if !*s.lock().unwrap() {
            return Err("ethtool unavailable".into());
        }
        Ok(json!({"tx": true, "sg": true, "tso": true, "gso": true}))
    });
    assert_eq!(h.apply()["tun_gso"], true);
    *supported.lock().unwrap() = false;
    h.drop_link("vtundefault");
    h.repair();
    assert_eq!(h.session("vpn_default")["enabled"], false);
    assert_eq!(h.session("vpn_default")["data"]["interface_preparation"]["local_offloads"]["gso"], false);
    h.repair();
    assert_eq!(h.status("default")["phase"], "applied");
    assert_eq!(h.session("vpn_default")["data"]["interface_preparation"]["local_offloads"]["gso"], false);
    assert_eq!(*probes.lock().unwrap(), 2);
}

#[test]
fn vpn_refuses_a_tun_replaced_during_capability_probing() {
    let mut h = vpn_with("sing_box", json!({}), Opts { vnet_header: true, ..Opts::default() });
    let w = h.w.clone();
    h.fake().adapter("net.link.getOffloads", move |_| {
        let mut st = w.lock().unwrap();
        let link = st.links.iter_mut().find(|l| l["ifname"] == "vtundefault").unwrap();
        link["ifindex"] = json!(js::number(&link["ifindex"]) as u64 + 1);
        Ok(json!({"tx": true, "sg": true, "tso": true, "gso": true}))
    });
    assert!(h.apply_err().contains("TUN changed"));
    assert_ne!(h.session("vpn_default")["enabled"], true);
    assert_eq!(h.map_size(), 0);
}

#[test]
fn vpn_healthy_polling_uses_native_reads_without_subprocesses() {
    let mut h = vpn("mihomo");
    h.apply();
    let map = h.st().map.clone();
    let (calls, preparations, kv) = (h.calls().len(), h.services().len(), h.lease());
    for _ in 0..10 {
        h.repair();
    }
    assert_eq!(h.calls().len(), calls);
    assert_eq!(h.services().len(), preparations);
    assert_eq!(h.specs().len(), 1);
    assert_eq!(h.lease(), kv);
    assert_eq!(h.st().map, map);
}

#[test]
fn vpn_older_native_metadata_falls_back_to_bounded_ip_queries() {
    let mut h = vpn_with("mihomo", json!({}), Opts { legacy_net_info: true, ..Opts::default() });
    h.apply();
    let before = h.calls().len();
    h.repair();
    let reads = h.calls()[before..].to_vec();
    assert_eq!(reads.len(), 3);
    for r in &reads {
        let a = args_of(r);
        assert_eq!(&a[..5], ["-j", "-d", "link", "show", "dev"]);
    }
    h.link_mut("vtundefault", |l| l["ifalias"] = json!("foreign"));
    h.repair();
    assert_eq!(h.session("vpn_default")["enabled"], false);
    assert!(js::string(&h.status("default")["error"]).contains("unowned"));
}

#[test]
fn vpn_native_lookup_errors_suspend_forwarding_without_exec() {
    let mut h = vpn("mihomo");
    h.apply();
    let calls = h.calls().len();
    h.fake().adapter("net.link.get", |_| Err("netlink permanent failure".into()));
    h.repair();
    assert_eq!(h.calls().len(), calls);
    assert_eq!(h.session("vpn_default")["enabled"], false);
    assert_eq!(h.map_size(), 0);
    assert!(js::string(&h.status("default")["error"]).contains("netlink permanent failure"));
}

#[test]
fn vpn_native_tuntap_metadata_distinguishes_tun_from_a_foreign_tap() {
    for mode in ["tun", "tap"] {
        let mut h = vpn_with("tun", json!({"tun_interface": "tun0", "tun_alias": "external-owner"}), Opts::default());
        h.st().links.push(json!({"ifname": "tun0", "ifindex": 30, "ifalias": "external-owner", "flags": ["UP"], "mtu": 1420}));
        let w = h.w.clone();
        h.fake().adapter("net.link.get", move |args| {
            let st = w.lock().unwrap();
            let name = js::string(&args[0]);
            let Some(l) = st.links.iter().find(|l| l["ifname"] == json!(name)) else {
                return Err(format!("link not found: {name}"));
            };
            let tun = name == "tun0";
            Ok(json!({"name": name, "ifindex": l["ifindex"], "alias": js::or(&l["ifalias"], &json!("")), "kind": if tun { json!("tuntap") } else { l["linkinfo"]["info_kind"].clone() },
                "tun_mode": if tun { mode } else { "" }, "mtu": l.get("mtu"), "mac": l.get("address"), "up": js::array(&l["flags"]).contains(&json!("UP")), "peer_ifindex": l.get("link_index")}))
        });
        if mode == "tap" {
            assert!(h.apply_err().contains("unowned"));
            assert!(h.services().is_empty());
        } else {
            assert_eq!(h.apply()["phase"], "applied");
        }
    }
}

#[test]
fn vpn_polling_withdraws_a_tap_even_with_a_matching_owner_and_ifindex() {
    let mut h = vpn("mihomo");
    h.apply();
    h.link_mut("vtundefault", |l| l["linkinfo"]["info_kind"] = json!("tap"));
    h.repair();
    assert_eq!(h.session("vpn_default")["enabled"], false);
    assert_eq!(h.map_size(), 0);
}

#[test]
fn vpn_logs_are_explicit_and_bounded() {
    let mut h = vpn("mihomo");
    h.fake().adapter("process.logs", |_| Ok(json!({"stdout": "x".repeat(64000), "stderr": "y".repeat(64000), "truncated": false})));
    h.apply();
    let logs = h.act("core_logs", json!({}));
    assert_eq!(js::string(&logs["stdout"]).len(), 4000);
    assert_eq!(js::string(&logs["stderr"]).len(), 4000);
    assert_eq!(logs["truncated"], true);
}

#[test]
fn vpn_rejects_recursive_upstreams_executable_injection_and_foreign_tuns() {
    for extra in [json!({"upstream_interface": "veervpn1"}), json!({"core_path": "/bin/sh"}), json!({"addresses": ["10.0.0.1/8"]}), json!({"remote_routes": ["0.0.0.0/0"]})] {
        let mut h = vpn_with("mihomo", extra.clone(), Opts::default());
        h.apply_err();
        assert!(h.services().is_empty(), "{extra}");
        assert!(h.specs().is_empty());
    }
    let mut h = vpn("mihomo");
    h.st().links.push(json!({"ifname": "vtundefault", "ifindex": 19, "ifalias": "foreign", "linkinfo": {"info_kind": "tun"}}));
    assert!(h.apply_err().contains("ownership"));
    assert!(h.specs().is_empty());
}

#[test]
fn vpn_external_tun_checks_ownership_and_leaves_the_device_intact() {
    let mut h = vpn_with("tun", json!({"tun_interface": "tun0", "tun_alias": "external-owner"}), Opts::default());
    h.st().links.push(json!({"ifname": "tun0", "ifindex": 30, "ifalias": "external-owner", "linkinfo": {"info_kind": "tun"}, "flags": ["UP"], "mtu": 1420}));
    h.apply();
    assert!(h.specs().is_empty());
    h.act("teardown", json!({}));
    let names: Vec<String> = h.st().links.iter().map(|l| js::string(&l["ifname"])).collect();
    assert_eq!(names, ["tun0"]);
}

#[test]
fn vpn_errors_carry_stable_codes_and_never_leak_keys() {
    // No private key saved: say so before touching the network.
    let mut missing = fixture_with(profile(json!({})), Opts { missing_key: true, ..Opts::default() });
    assert!(missing.apply_err().starts_with("[private_key_missing] "));
    assert!(missing.calls().is_empty());
    assert!(missing.services().is_empty());

    // ip explains why WireGuard could not be created; anything key-shaped is redacted.
    let mut h = fixture(profile(json!({})));
    h.act("set_key", json!({"value": private()}));
    h.fail(|r| args_of(r).contains(&"wireguard".to_string()));
    h.st().fail_stderr = format!("Error: Unknown device type. {}\nsecond line", private());
    assert_eq!(h.apply_err(), "[wireguard_unavailable] Command failed: /usr/sbin/ip link (exit 2): Error: Unknown device type. [redacted]");
    let status = h.status("default");
    assert_eq!(status["error_code"], "wireguard_unavailable");
    assert!(!status.to_string().contains(&private()));
    assert_eq!(status["driver"], "wireguard");
    assert_eq!(status["interface"], "vwgdefault");
    assert_eq!(status["local_interface"], "veerwg1");
    assert_eq!(status["wan_id"], "wg_default");
    assert!(!js::string(&status["error"]).starts_with('['));

    // wg never shows stderr: it can quote keys.
    h.fail(|r| args_of(r).first().map(String::as_str) == Some("syncconf"));
    h.st().fail_stderr = String::new();
    assert_eq!(h.apply_err(), "[command_failed] Command failed: /usr/bin/wg syncconf (exit 2)");

    // A repeating failure keeps the time it first appeared.
    let first = h.status("default")["failed_at"].clone();
    assert!(js::number(&first) > 0.0);
    shift_clock(5000.0);
    h.repair();
    assert_eq!(h.status("default")["failed_at"], first);
}

#[test]
fn vpn_names_leftover_interfaces_it_refuses_to_adopt() {
    let mut h = fixture(profile(json!({})));
    h.act("set_key", json!({"value": private()}));
    h.st().links.push(json!({"ifname": "veerwg1", "ifindex": 77, "ifalias": "", "linkinfo": {"info_kind": "veth"}}));
    assert_eq!(h.apply_err(), "[ownership_missing] Recorded ownership is missing; leftover: veerwg1");
    assert!(h.services().is_empty());
}

#[test]
fn vpn_reports_an_exhausted_core_with_supervisor_facts_only() {
    let mut h = vpn("mihomo");
    let failed = json!({"id": "vpn_default", "state": "failed", "pid": 0, "starts": 4, "exit_code": 1, "started_at": 5000});
    let f = failed.clone();
    h.fake().adapter("process.start", move |_| Ok(f.clone()));
    let f = failed.clone();
    h.fake().adapter("process.status", move |_| Ok(f.clone()));
    assert_eq!(h.apply()["phase"], "starting");
    let status = h.status("default");
    assert_eq!(status["phase"], "failed");
    assert_eq!(status["error_code"], "core_exited");
    assert_eq!(status["process"], json!({"state": "failed", "pid": 0, "starts": 4, "exit_code": 1, "started_at": 5000}));
    assert!(!status.to_string().contains("sensitive-core-password"));
}

#[test]
fn vpn_inspect_reports_wg_peers_and_traffic_without_the_private_key() {
    let mut h = fixture(profile(json!({})));
    h.apply();
    h.link_mut("vwgdefault", |l| l["statistics"] = json!({"rx_bytes": 2048, "tx_bytes": 1024, "rx_packets": 4, "tx_packets": 2}));
    let view = h.act("inspect", json!({}));
    assert_eq!(view["phase"], "configured");
    assert_eq!(view["driver"], "wireguard");
    assert_eq!(view["boundary_gso"], true);
    assert_eq!(view["handoff_mode"], "segmented_veth");
    assert_eq!(view["dataplane"], "bpf");
    assert_eq!(view["traffic"], json!({"rx_bytes": 2048, "tx_bytes": 1024, "rx_packets": 4, "tx_packets": 2}));
    // Configured peers come first, kernel-only ones after.
    let keys: Vec<String> = js::array(&view["peers"]).iter().map(|p| js::string(&p["public_key"])).collect();
    assert_eq!(keys, [public(), "peer".to_string()]);
    assert_eq!(view["peers"][1], json!({"public_key": "peer", "endpoint": "123", "latest_handshake": 123, "rx_bytes": 123, "tx_bytes": 0}));
    assert!(!view.to_string().contains(&private()));
    assert!(!h.calls().iter().any(|r| args_of(r).contains(&"dump".to_string())));
}

// ------------------------------------------------------------ chains

fn chain_fixture() -> Env {
    let mihomo = json!({"proxies": [{"name": "n", "type": "ss", "server": "192.0.2.9", "port": 8388, "cipher": "aes-128-gcm", "password": "chain-secret"}], "rules": ["MATCH,n"]});
    let proxy = |driver: &str, slot: u64, upstream: &str| {
        json!({"data": {"driver": driver, "slot": slot, "mtu": 1420, "upstream_interface": upstream, "config_secret": format!("core_{driver}_{slot}")}, "enabled": true})
    };
    let h = vpn_with("sing_box", json!({}), Opts {
        inventory: vec![json!({"name": "eth0", "ifindex": 2, "kind": "ethernet", "up": true, "addresses": ["192.0.2.1/24"]})],
        resources: json!({"profiles": {"bmid": proxy("sing_box", 2, "veerwg1"), "aback": proxy("mihomo", 3, "veervpn2"), "zfar": proxy("sing_box", 4, "veervpn3")}}),
        secrets: vec![
            ("core_sing_box_2".into(), json!({"outbounds": [{"type": "direct", "tag": "direct"}]}).to_string()),
            ("core_mihomo_3".into(), mihomo.to_string()),
            ("core_sing_box_4".into(), json!({"outbounds": []}).to_string()),
        ],
        ..Opts::default()
    });
    h.set_profile("default", profile(json!({})), true);
    h
}

#[test]
fn vpn_chains_proxy_exits_behind_applied_exits() {
    let mut h = chain_fixture();
    let apply = |h: &mut Env, key: &str| h.try_act("apply", json!({"key": key}));
    // A front that is not applied yet: nothing starts.
    assert!(apply(&mut h, "bmid").unwrap_err().contains("[upstream_exit_down]"));
    assert!(h.proc("bmid").is_null());
    h.act("set_key", json!({"value": private()}));
    apply(&mut h, "default").unwrap();
    // Strict reverse-path filtering would drop replies on the front boundary: loosen that boundary only.
    h.st().sysctl = BTreeMap::from([("net.ipv4.conf.all.rp_filter".to_string(), 1.0)]);
    assert_eq!(apply(&mut h, "bmid").unwrap()["phase"], "applied");
    assert_eq!(h.st().sysctl.get("net.ipv4.conf.veerwg1.rp_filter"), Some(&2.0));
    assert_eq!(h.st().sysctl.get("net.ipv4.conf.all.rp_filter"), Some(&1.0));
    let sing = spec_config(h.specs().iter().find(|s| s["id"] == "vpn_bmid").unwrap());
    assert_eq!(sing["route"]["default_interface"], "veerwg1");
    let front_index = h.st().links.iter().find(|l| l["ifname"] == "veerwg1").unwrap()["ifindex"].clone();
    assert_eq!(h.kv("lease_bmid")["upstream_ifindex"], front_index);
    // Loose already (2) or off (0) stays as it is.
    h.st().sysctl = BTreeMap::from([("net.ipv4.conf.all.rp_filter".to_string(), 2.0)]);
    assert_eq!(apply(&mut h, "aback").unwrap()["phase"], "applied");
    assert!(!h.st().sysctl.contains_key("net.ipv4.conf.veervpn2.rp_filter"));
    assert_eq!(spec_config(h.specs().iter().find(|s| s["id"] == "vpn_aback").unwrap())["interface-name"], "veervpn2");
    // Three exits in front are too many.
    assert!(apply(&mut h, "zfar").unwrap_err().contains("[upstream_chain_too_long]"));
    assert!(h.proc("zfar").is_null());
    // Applied exits are offered as upstreams after the physical interfaces.
    let items = js::array(&h.act("upstream_interfaces", json!({}))["items"]);
    let names: Vec<(String, String)> = items.iter().map(|i| (js::string(&i["name"]), js::string(js::or(&i["exit"], &json!(""))))).collect();
    assert_eq!(names, [("eth0", ""), ("veerwg1", "default"), ("veervpn2", "bmid"), ("veervpn3", "aback")].map(|(a, b)| (a.to_string(), b.to_string())));
    assert_eq!(items[1]["driver"], "wireguard");
    assert_eq!(items[1]["kind"], "vpn");
    // A front in use cannot be torn down or deleted; its dependents can.
    for id in ["teardown", "delete_profile"] {
        let err = h.act_err(id, json!({"key": "bmid"}));
        assert!(err.contains("[upstream_in_use]") && err.contains("aback"), "{err}");
    }
    let err = h.act_err("teardown", json!({}));
    assert!(err.contains("[upstream_in_use]") && err.contains("bmid"));
    assert_eq!(h.status("bmid")["phase"], "applied");
    // A loop through applied exits is refused before anything changes.
    let mut front = h.fake().data("profiles", "bmid");
    front["upstream_interface"] = json!("veervpn3");
    h.set_profile("bmid", front.clone(), true);
    assert!(apply(&mut h, "bmid").unwrap_err().contains("[upstream_cycle]"));
    assert_eq!(h.status("bmid")["phase"], "applied");
    front["upstream_interface"] = json!("veerwg1");
    h.set_profile("bmid", front, true);
    // Tunnels and pipelines of other exits stay refused.
    for upstream in ["vtunbmid", "veervpnp2", "vwgdefault"] {
        let mut far = h.fake().data("profiles", "zfar");
        far["upstream_interface"] = json!(upstream);
        h.set_profile("zfar", far, true);
        assert!(apply(&mut h, "zfar").unwrap_err().contains("[upstream_invalid]"), "{upstream}");
    }
    h.act("teardown", json!({"key": "aback"}));
    h.act("teardown", json!({"key": "bmid"}));
    h.act("teardown", json!({}));
    for key in ["lease_default", "lease_bmid", "lease_aback", "lease_zfar"] {
        assert!(h.kv(key).is_null());
    }
}

#[test]
fn vpn_recovers_chained_exits_front_first_and_rebinds_on_a_rebuilt_front() {
    let mut h = chain_fixture();
    h.act("set_key", json!({"value": private()}));
    for key in ["default", "bmid", "aback"] {
        h.act("apply", json!({"key": key}));
    }
    // A rebuilt front boundary (new ifindex): the same full check repairs the
    // front, then stops and restarts the exit chained to it.
    let before = h.proc("aback")["started_at"].clone();
    let starts = h.specs().iter().filter(|s| s["id"] == "vpn_aback").count();
    let old = h.st().links.iter().find(|l| l["ifname"] == "veervpn2").unwrap().clone();
    h.st().links.retain(|l| l["ifname"] != "veervpn2" && l["ifindex"] != old["link_index"]);
    h.repair();
    let rebuilt = h.st().links.iter().find(|l| l["ifname"] == "veervpn2").unwrap().clone();
    assert_ne!(rebuilt["ifindex"], old["ifindex"]);
    assert_eq!(h.kv("lease_aback")["upstream_ifindex"], rebuilt["ifindex"]);
    assert_eq!(h.specs().iter().filter(|s| s["id"] == "vpn_aback").count(), starts + 1);
    assert_ne!(h.proc("aback")["started_at"], before);
    assert_eq!(h.status("bmid")["phase"], "applied");
    assert_eq!(h.status("aback")["phase"], "applied");
    // A cold daemon start: every link and core is gone. One reconcile restores
    // the WG front, then the exits behind it, although "aback" sorts first.
    h.st().links.clear();
    h.st().procs.clear();
    h.reconcile();
    for key in ["default", "bmid", "aback"] {
        assert_eq!(h.status(key)["phase"], "applied", "{key}");
    }
    // While a front cannot recover, the exits behind it wait without starting their cores.
    h.st().links.clear();
    h.st().procs.clear();
    h.fail(|r| js::string(&r["command"]).ends_with("/wg"));
    // One broken exit does not fail the host's pass, which would refuse the
    // update of every plugin and take the status back.
    h.reconcile();
    assert!(h.proc("bmid").is_null());
    assert!(h.proc("aback").is_null());
    for key in ["bmid", "aback"] {
        assert_eq!((h.status(key)["phase"].clone(), h.status(key)["error_code"].clone()), (json!("error"), json!("upstream_exit_down")), "{key}");
    }
    assert!(h.timers().contains_key("tunnel_retry"));
    // Once the front is back, the next reconcile restores the whole chain.
    h.unfail();
    h.reconcile();
    for key in ["default", "bmid", "aback"] {
        assert_eq!(h.status(key)["phase"], "applied", "{key}");
    }
}

/// The control API's /proxies/<name> answers of a fake core, by name.
fn serve_proxies(h: &Env, proxies: Arc<Mutex<Value>>) -> Arc<Mutex<Vec<String>>> {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let c = calls.clone();
    h.fake().adapter("net.http.request", move |args| {
        let url = js::string(&args[0]["url"]);
        c.lock().unwrap().push(url.clone());
        assert_eq!(args[0]["interface"], "lo");
        assert!(args[0]["timeout_ms"].as_i64().unwrap() <= 2000);
        let segment = url.rsplit('/').next().unwrap();
        let mut bytes = Vec::new();
        let raw = segment.as_bytes();
        let mut i = 0;
        while i < raw.len() {
            if raw[i] == b'%' {
                bytes.push(u8::from_str_radix(&segment[i + 1..i + 3], 16).unwrap());
                i += 3;
            } else {
                bytes.push(raw[i]);
                i += 1;
            }
        }
        let name = String::from_utf8(bytes).unwrap();
        match proxies.lock().unwrap().get(&name) {
            Some(item) => Ok(json!({"status_code": 200, "body_text": item.to_string()})),
            None => Ok(json!({"status_code": 404, "body_text": "{\"message\":\"resource not found\"}"})),
        }
    });
    calls
}

#[test]
fn inspect_names_the_node_the_strategy_groups_chose() {
    let mut h = vpn("mihomo");
    let source = format!(
        "ss://{}@192.0.2.2:8388#first\ntrojan://another-secret@node.example:443?sni=example.com#second\ntrojan://third-secret@node3.example:443?sni=example.com#second",
        b64url(b"aes-128-gcm:import-secret")
    );
    let groups = json!([{"name": "Proxy", "type": "select", "nodes": ["Auto", "*"]}, {"name": "Auto", "type": "url-test", "nodes": ["*"]}]);
    h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": source, "selected": 0, "groups": groups}));
    h.apply();
    // The status keeps the node of the apply (a subscription resets it to the first).
    assert_eq!(h.status("default")["node"], json!({"name": "first", "type": "ss"}));
    assert_eq!(h.kv("applied_default")["group"], "Proxy");
    let proxies = Arc::new(Mutex::new(json!({
        "Proxy": {"name": "Proxy", "type": "Selector", "now": "Auto", "all": ["Auto", "first", "second", "second #2"], "history": []},
        "Auto": {"name": "Auto", "type": "URLTest", "now": "second #2", "all": ["first", "second", "second #2"]},
        "first": {"name": "first", "type": "Shadowsocks"},
        "second #2": {"name": "second #2", "type": "Trojan"},
        "Balance": {"name": "Balance", "type": "LoadBalance", "now": "", "all": ["first", "second"]},
    })));
    let calls = serve_proxies(&h, proxies.clone());
    // Proxy picks Auto, Auto picks the second "second": the card names that node.
    let live = json!({"name": "second #2", "type": "trojan", "group": "Proxy", "path": ["Proxy", "Auto"], "live": true});
    assert_eq!(h.act("inspect", json!({}))["node"], live);
    assert_eq!(*calls.lock().unwrap(), vec!["http://127.0.0.1:39090/proxies/Proxy", "http://127.0.0.1:39090/proxies/Auto", "http://127.0.0.1:39090/proxies/second%20%232"]);
    // A switch through the control API shows on the next read.
    proxies.lock().unwrap()["Proxy"]["now"] = json!("first");
    assert_eq!(h.act("inspect", json!({}))["node"], json!({"name": "first", "type": "ss", "group": "Proxy", "path": ["Proxy"], "live": true}));
    // A load balancer has no single node: the card names the group.
    proxies.lock().unwrap()["Proxy"]["now"] = json!("Balance");
    assert_eq!(h.act("inspect", json!({}))["node"], json!({"name": "Balance", "type": "load-balance", "group": "Proxy", "path": ["Proxy"], "live": true}));
    // A loop between groups names the group where it turns.
    proxies.lock().unwrap()["Proxy"]["now"] = json!("Auto");
    proxies.lock().unwrap()["Auto"]["now"] = json!("Proxy");
    assert_eq!(h.act("inspect", json!({}))["node"]["name"], "Auto");
    // A core that does not answer: the node of the apply.
    proxies.lock().unwrap().as_object_mut().unwrap().remove("Proxy");
    assert_eq!(h.act("inspect", json!({}))["node"], json!({"name": "first", "type": "ss"}));
    h.fake().adapter("net.http.request", |_| Err("dial tcp 127.0.0.1:39090: connect: connection refused".into()));
    assert_eq!(h.act("inspect", json!({}))["node"], json!({"name": "first", "type": "ss"}));
    assert!(!h.act("inspect", json!({})).to_string().contains(&h.secret("ctl_default").unwrap()));
}

#[test]
fn inspect_keeps_the_applied_node_without_strategy_groups() {
    let mut h = vpn("mihomo");
    let source = format!("ss://{}@192.0.2.2:8388#first\ntrojan://another-secret@node.example:443?sni=example.com#second", b64url(b"aes-128-gcm:import-secret"));
    h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": source, "selected": 1}));
    h.apply();
    let calls = serve_proxies(&h, Arc::new(Mutex::new(json!({}))));
    assert_eq!(h.act("inspect", json!({}))["node"], json!({"name": "second", "type": "trojan"}));
    assert!(calls.lock().unwrap().is_empty(), "a single-node core is not asked");
    assert_eq!(h.kv("applied_default")["group"], "");
}

/// A hot upgrade from before 0.17.1 keeps the applied record, which has no
/// `group`: inspect resolves the main group from the saved config and names
/// the live node without a new apply. The group is named in Chinese and
/// Emoji, so the control API URL runs past 100 bytes.
#[test]
fn inspect_resolves_the_group_of_a_record_from_before_0_17_1() {
    let mut h = vpn("mihomo");
    let source = format!("ss://{}@192.0.2.2:8388#first\ntrojan://another-secret@node.example:443?sni=example.com#second", b64url(b"aes-128-gcm:import-secret"));
    let group = "🚀 节点选择 | 香港";
    let groups = json!([{"name": group, "type": "select", "nodes": ["*"]}]);
    h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": source, "selected": 0, "groups": groups}));
    h.apply();
    let mut record = h.kv("applied_default");
    assert_eq!(record["group"], group);
    record.as_object_mut().unwrap().remove("group");
    h.kv_set("applied_default", record);
    let proxies = Arc::new(Mutex::new(json!({
        group: {"name": group, "type": "Selector", "now": "second", "all": ["first", "second"]},
        "second": {"name": "second", "type": "Trojan"},
    })));
    let calls = serve_proxies(&h, proxies);
    assert_eq!(h.act("inspect", json!({}))["node"], json!({"name": "second", "type": "trojan", "group": group, "path": [group], "live": true}));
    let url = calls.lock().unwrap()[0].clone();
    assert_eq!(url, "http://127.0.0.1:39090/proxies/%F0%9F%9A%80%20%E8%8A%82%E7%82%B9%E9%80%89%E6%8B%A9%20%7C%20%E9%A6%99%E6%B8%AF");
    assert!(url.len() > 100, "{url}");

    // An old record of a config without groups: nothing to ask.
    let source = format!("ss://{}@192.0.2.2:8388#first", b64url(b"aes-128-gcm:import-secret"));
    h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": source, "selected": 0, "groups": []}));
    h.apply();
    let mut record = h.kv("applied_default");
    assert_eq!(record["group"], "");
    record.as_object_mut().unwrap().remove("group");
    h.kv_set("applied_default", record);
    calls.lock().unwrap().clear();
    assert_eq!(h.act("inspect", json!({}))["node"], json!({"name": "first", "type": "ss"}));
    assert!(calls.lock().unwrap().is_empty(), "a single-node core is not asked");
}

#[test]
fn vpn_status_records_the_applied_revision_and_proxy_node() {
    let mut h = vpn("mihomo");
    let source = format!("ss://{}@192.0.2.2:8388#first\ntrojan://another-secret@node.example:443?sni=example.com#second", b64url(b"aes-128-gcm:import-secret"));
    h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": source, "selected": 1}));
    let revision = h.fake().record("profiles", "default").unwrap()["revision"].clone();
    h.apply();
    let status = h.status("default");
    assert_eq!(status["profile_revision"], revision);
    assert_eq!(status["node"], json!({"name": "second", "type": "trojan"}));
    assert_eq!(status["boundary_gso"], false);
    assert!(!status.to_string().contains("another-secret"));
    assert_eq!(h.act("inspect", json!({}))["node"], json!({"name": "second", "type": "trojan"}));
    // Recovery keeps the facts of the last explicit apply.
    h.reconcile();
    h.repair();
    assert_eq!(h.status("default")["node"], json!({"name": "second", "type": "trojan"}));
    h.act("teardown", json!({}));
    assert!(h.kv("applied_default").is_null());
}

#[test]
fn exits_are_checked_after_events_not_polled() {
    for driver in ["wireguard", "mihomo"] {
        let mut h = any_fixture(driver, Opts::default());
        h.apply();
        // The intervals left: the five-minute safety check and the five-second map check.
        let mut intervals: Vec<(String, Value)> = h
            .timers()
            .values()
            .filter(|t| t["kind"] == "interval" && t["name"] != "vpn_health")
            .map(|t| (js::string(&t["name"]), t["delay_ms"].clone()))
            .collect();
        intervals.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(intervals, vec![("tunnel_maps".to_string(), json!(5000)), ("tunnel_repair".to_string(), json!(300000))]);
        let fire = |h: &mut Env, name: &str| {
            {
                let mut st = h.st();
                st.wan_reads = 0;
                st.link_reads = 0;
                st.map_reads = 0;
            }
            h.h.fire_timer(name).unwrap();
            let st = h.st();
            (st.wan_reads, st.link_reads, st.map_reads)
        };
        // A link event arms one check of the tunnel, the WAN Core boundary and both map entries.
        h.fake().remove_timer("tunnel_event");
        h.h.emit("net.link", json!({"name": "eth9", "ifindex": 99, "operation": "update"})).unwrap();
        assert_eq!(h.timers()["tunnel_event"]["kind"], "timeout");
        // Later events, a resync among them, do not postpone it.
        let armed = h.timers()["tunnel_event"]["next_fire"].clone();
        h.h.emit("net.link", json!({"name": "eth9", "ifindex": 99, "operation": "update"})).unwrap();
        h.h.emit("net.link", json!({"operation": "resync", "reason": "queue_overflow"})).unwrap();
        assert_eq!(h.timers()["tunnel_event"]["next_fire"], armed);
        let (wan, links, maps) = fire(&mut h, "tunnel_event");
        assert!(wan > 0);
        assert_eq!(maps, 2);
        assert_eq!(links, 3, "{driver}");
        assert!(!h.timers().contains_key("tunnel_retry"), "a healthy exit arms no retry");
        // The map check reads the two adapter entries and nothing else, and puts back a lost one.
        assert_eq!(fire(&mut h, "tunnel_maps"), (0, 0, 2));
        let (lost_key, lost_value) = h.st().map.iter().next().map(|(k, v)| (k.clone(), v.clone())).unwrap();
        h.st().map.remove(&lost_key);
        fire(&mut h, "tunnel_maps");
        assert_eq!(h.st().map.get(&lost_key), Some(&lost_value), "the map check must restore a lost entry");
        assert_eq!(fire(&mut h, "tunnel_maps"), (0, 0, 2));
        // A managed core changing state arms the check; other processes do not.
        if driver == "mihomo" || h.timers().contains_key("tunnel_event") {
            h.fake().remove_timer("tunnel_event");
        }
        let delivered = h.h.emit("process.state", json!({"id": "other", "state": "exited"})).unwrap();
        assert!(!h.timers().contains_key("tunnel_event"));
        if delivered > 0 {
            h.h.emit("process.state", json!({"id": "vpn_default", "state": "backoff"})).unwrap();
            assert!(h.timers().contains_key("tunnel_event"));
            h.fake().remove_timer("tunnel_event");
        }
        // A changed tunnel is re-applied by the check that follows its event.
        let before = h.services().len();
        if driver == "wireguard" {
            h.link_mut("vwgdefault", |l| l["mtu"] = json!(1300));
        } else {
            h.proc_mut("default", |p| p["started_at"] = json!(js::number(&p["started_at"]) as u64 + 1));
        }
        h.h.emit("net.link", json!({"name": "vwgdefault", "operation": "update"})).unwrap();
        fire(&mut h, "tunnel_event");
        assert!(h.services().len() > before, "the check after an event must re-apply a changed tunnel");
    }
}

// ------------------------------------------------------------ share links

const ID: &str = "bf000d23-0752-40b4-affe-68f7707a9661";

fn samples() -> Vec<String> {
    let ss = format!("ss://{}@192.0.2.2:8388#{}", b64("aes-128-gcm:p@ss:word"), uri_encode("测试节点"));
    let vmess = json!({"v": "2", "ps": "VMess", "add": "node.example", "port": "443", "id": ID, "aid": "0", "scy": "auto", "net": "ws", "path": "/proxy",
        "host": "cdn.example", "tls": "tls", "sni": "cdn.example", "alpn": "h2,http/1.1", "fp": "chrome"});
    vec![
        ss,
        format!("vmess://{}", b64(&vmess.to_string())),
        format!("vless://{ID}@node.example:443?security=reality&sni=example.com&fp=chrome&pbk={}&sid=ab12&flow=xtls-rprx-vision#Reality", b64url(&[1; 32])),
        "trojan://p%40ss%3Aword@[2001:db8::1]:443?sni=example.com&type=grpc&serviceName=proxy".to_string(),
        "hy2://user%3Apass@node.example/?sni=example.com&obfs=salamander&obfs-password=obfs-secret".to_string(),
        "anytls://p%40ss%3Aword%2B%E5%AF%86%E7%A0%81@node.example/?sni=example.com&alpn=h2,http%2F1.1&fp=chrome#AnyTLS".to_string(),
    ]
}

fn parse(text: &str, driver: &str) -> Vec<Value> {
    share::parse(&json!(text), driver).unwrap_or_else(|err| panic!("{text}: {err}")).into_iter().map(Value::Object).collect()
}

fn create(driver: &str, source: &str, selected: Value, options: Value, via: Value) -> Value {
    share::create(driver, &json!(source), &selected, &options, &via).unwrap()
}

fn generate(driver: &str, source: &str) -> Value {
    share::generate(&create(driver, source, Value::Null, Value::Null, Value::Null)).unwrap()
}

const DRIVERS: [&str; 2] = ["mihomo", "sing_box"];

/// The Xray configuration test-share.test.js expects too.
const XRAY_EXPECTED: &str = r#"{"log":{"loglevel":"warning"},"outbounds":[{"tag":"veer-node","protocol":"vless","settings":{"vnext":[{"address":"node.example","port":443,"users":[{"id":"ID","encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"example.com","fingerprint":"chrome","publicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","shortId":"ab12"},"sockopt":{"dialerProxy":"veer-hop-2"}}},{"tag":"direct","protocol":"freedom"},{"tag":"veer-hop-1","protocol":"shadowsocks","settings":{"servers":[{"address":"192.0.2.2","port":8388,"method":"aes-128-gcm","password":"p@ss:word"}]},"streamSettings":{"network":"tcp"}},{"tag":"veer-hop-2","protocol":"trojan","settings":{"servers":[{"address":"2001:db8::1","port":443,"password":"p@ss:word"}]},"streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"proxy"},"security":"tls","tlsSettings":{"serverName":"example.com"},"sockopt":{"dialerProxy":"veer-hop-1"}}},{"tag":"dns-out","protocol":"dns"}],"dns":{"servers":["1.1.1.1"],"queryStrategy":"UseIPv4","tag":"veer-dns"},"inbounds":[{"tag":"veer-vpn","protocol":"tun","sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}}],"routing":{"domainStrategy":"AsIs","rules":[{"inboundTag":["veer-dns"],"outboundTag":"veer-node"},{"port":"53","outboundTag":"dns-out"},{"ip":["10.0.0.0/8"],"outboundTag":"direct"},{"domain":["domain:example.com"],"outboundTag":"direct"}]}}"#;

#[test]
fn share_imports_links_for_xray_with_chains_direct_rules_and_the_dns_hijack() {
    let source = samples()[..4].join("\n");
    assert_eq!(parse(&source, "xray").len(), 4);
    let bad = [samples()[4].clone(), samples()[5].clone(), format!("vless://{ID}@node.example:443?security=tls&type=h2&sni=example.com"),
        format!("ss://{}@host:443", b64("aes-192-gcm:private-password"))];
    for link in bad {
        let err = share::parse(&json!(link), "xray").unwrap_err().to_string();
        assert!(err.contains("Xray") && !err.contains("private-password"), "{link}: {err}");
    }
    let want: Value = serde_json::from_str(&XRAY_EXPECTED.replace("ID", ID)).unwrap();
    let v = create("xray", &source, json!(2), json!({"dns_hijack": true, "direct_domains": "example.com", "direct_cidrs": ["10.0.0.0/8"]}), json!([0, 3]));
    assert_eq!(share::generate(&v).unwrap(), want);
    let plain = generate("xray", &samples()[1]);
    assert_eq!(
        plain["outbounds"],
        json!([{"tag": "veer-node", "protocol": "vmess", "settings": {"vnext": [{"address": "node.example", "port": 443, "users": [{"id": ID, "security": "auto"}]}]},
            "streamSettings": {"network": "ws", "wsSettings": {"path": "/proxy", "host": "cdn.example"}, "security": "tls",
                "tlsSettings": {"serverName": "cdn.example", "alpn": ["h2", "http/1.1"], "fingerprint": "chrome"}}}, {"tag": "direct", "protocol": "freedom"}])
    );
    assert_eq!(plain["dns"]["servers"], json!(["223.5.5.5"]));
    assert_eq!(plain["routing"]["rules"], json!([{"inboundTag": ["veer-dns"], "outboundTag": "direct"}]));
    assert!(plain.get("inbounds").is_none());
    // The driver moves the placeholder's sniffing onto Veer's TUN, and a
    // service drops the placeholder.
    let p = json!({"driver": "xray", "slot": 1, "interface": "vtunx", "mtu": 1420, "upstream_interface": "eth0"});
    let built: Value = serde_json::from_str(&js::string(&drivers::build(&p, Some(&v.to_string()), None).unwrap()["config"])).unwrap();
    let inbounds = js::array(&built["inbounds"]);
    assert_eq!(inbounds.len(), 1);
    assert_eq!(inbounds[0]["settings"]["name"], "vtunx");
    assert_eq!(inbounds[0]["sniffing"]["routeOnly"], true);
    assert_eq!(built["outbounds"][0]["streamSettings"]["sockopt"], json!({"dialerProxy": "veer-hop-2"}));
    assert_eq!(built["outbounds"][2]["streamSettings"]["sockopt"], json!({"interface": "eth0"}));
    let service = json!({"driver": "xray", "role": "service"});
    let built: Value = serde_json::from_str(&js::string(&drivers::build(&service, Some(&v.to_string()), None).unwrap()["config"])).unwrap();
    assert!(js::array(&built["inbounds"]).is_empty());
}

#[test]
fn share_parses_plain_url_safe_and_wrapped_lists_without_losing_text() {
    for driver in DRIVERS {
        let all = samples().join("\r\n");
        let nodes = parse(&all, driver);
        assert_eq!(nodes.len(), 6);
        assert_eq!(nodes[0]["name"], "测试节点");
        assert_eq!(nodes[0]["password"], "p@ss:word");
        assert_eq!(parse(&b64url(samples().join("\n").as_bytes()), driver), nodes);
        let wrapped: String = b64(&samples().join("\n")).as_bytes().chunks(60).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\n");
        assert_eq!(parse(&wrapped, driver), nodes);
        assert_eq!(parse(&format!("ss://{}#legacy", b64("aes-128-gcm:secret@[2001:db8::2]:1234")), driver)[0]["server"], "2001:db8::2");
        assert_eq!(parse("ss://2022-blake3-aes-128-gcm:p%2Bss%3D@host.example:443", driver)[0]["password"], "p+ss=");
        assert_eq!(nodes[3]["password"], "p@ss:word");
        assert_eq!(nodes[4]["password"], "user:pass");
        assert_eq!(nodes[4]["port"], 443);
    }
}

#[test]
fn share_preserves_anytls_passwords_and_tls_verification() {
    for driver in DRIVERS {
        let node = parse(&samples()[5], driver).remove(0);
        assert_eq!(node["type"], "anytls");
        assert_eq!(node["password"], "p@ss:word+密码");
        assert_eq!(node["port"], 443);
        assert_eq!(node["tls"], json!({"server_name": "example.com", "insecure": false, "alpn": ["h2", "http/1.1"], "fingerprint": "chrome"}));
        let config = generate(driver, &samples()[5]);
        let p = &proxies(&config, driver)[0];
        assert_eq!(p["type"], "anytls");
        assert_eq!(p["password"], node["password"]);
        if driver == "mihomo" {
            assert_eq!(p["sni"], "example.com");
            assert_eq!(p["skip-cert-verify"], false);
            assert_eq!(p["client-fingerprint"], "chrome");
            assert_eq!(p["udp"], true);
        } else {
            assert_eq!(p["tls"]["enabled"], true);
            assert_eq!(p["tls"]["insecure"], false);
            assert_eq!(p["tls"]["utls"]["fingerprint"], "chrome");
        }
        for flag in ["insecure", "allowInsecure"] {
            let n = parse(&format!("anytls://private-password@[2001:db8::1]:8443?{flag}=1"), driver).remove(0);
            assert_eq!(n["server"], "2001:db8::1");
            assert_eq!(n["port"], 8443);
            assert_eq!(n["tls"]["insecure"], true);
        }
        assert_eq!(parse("anytls://secret@192.0.2.2?insecure=0", driver)[0]["tls"]["insecure"], false);
        assert_eq!(parse("anytls://YWJjZA==@node.example", driver)[0]["password"], "YWJjZA==");
    }
}

#[test]
fn share_accepts_explicit_anytls_defaults_without_changing_the_config() {
    for driver in DRIVERS {
        let plain = "anytls://private-password@node.example?sni=example.com&insecure=0&allowInsecure=0";
        let suffix = "&security=tls&type=tcp&headerType=none";
        for link in [format!("{plain}{suffix}"), format!("{plain}{}", suffix.replace("type=tcp", "type=raw"))] {
            assert_eq!(parse(&link, driver), parse(plain, driver));
            assert_eq!(generate(driver, &link), generate(driver, plain));
            assert_eq!(parse(&b64(&link), driver), parse(plain, driver));
        }
    }
}

#[test]
fn share_generates_complete_configs_and_keeps_wan_topology_under_plugin_control() {
    for driver in DRIVERS {
        for link in samples() {
            let v = create(driver, &link, json!(0), json!({}), Value::Null);
            let config = share::generate(&v).unwrap();
            let p = json!({"driver": driver, "slot": 2, "interface": "vtunhome", "mtu": 1420, "upstream_interface": "eth0"});
            let spec = drivers::build(&p, Some(&v.to_string()), None).unwrap();
            let text = js::string(&spec["config"]);
            let built: Value = serde_json::from_str(&text).unwrap();
            assert!(!text.contains("veer_proxy"));
            assert_eq!(js::array(&share::metadata(&v).unwrap()["nodes"]).len(), 1);
            if driver == "mihomo" {
                assert_eq!(js::array(&config["rules"]).last().unwrap(), "MATCH,veer-node");
                assert_eq!(built["interface-name"], "eth0");
                assert_eq!(built["tun"]["auto-route"], false);
                // The import opens no proxy port or controller of its own.
                assert!(built.get("mixed-port").is_none() && built.get("external-controller").is_none());
            } else {
                assert_eq!(config["route"]["final"], "veer-node");
                assert_eq!(config["route"]["default_domain_resolver"], "bootstrap");
                assert_eq!(js::array(&built["inbounds"]).len(), 1);
                assert_eq!(built["route"]["default_interface"], "eth0");
                assert_eq!(built["inbounds"][0]["auto_route"], false);
            }
        }
        let other = if driver == "mihomo" { "sing_box" } else { "mihomo" };
        let err = drivers::build(&json!({"driver": other}), Some(&create(driver, &samples()[0], Value::Null, Value::Null, Value::Null).to_string()), None).unwrap_err();
        assert!(err.to_string().contains("another core"));
    }
}

#[test]
fn share_selects_nodes_and_creates_direct_exceptions_and_tunneled_dns() {
    for driver in DRIVERS {
        let v = create(driver, &samples().join("\n"), json!(3), json!({"direct_cidrs": ["10.0.0.0/8", "fd00::/8"], "direct_domains": "*.example.com\ninternal.example", "dns_hijack": true}), Value::Null);
        let config = share::generate(&v).unwrap();
        let meta = share::metadata(&v).unwrap();
        assert_eq!(meta["selected"], 3);
        assert_eq!(meta["options"]["direct_domains"], json!(["example.com", "internal.example"]));
        assert_eq!(proxies(&config, driver)[0]["password"], "p@ss:word");
        let public = meta.to_string();
        for secret in ["p@ss:word", "obfs-secret", "node.example", "2001:db8::1", ID] {
            assert!(!public.contains(secret));
        }
        if driver == "mihomo" {
            assert_eq!(config["tun"]["dns-hijack"], json!(["any:53", "tcp://any:53"]));
            assert_eq!(config["dns"]["nameserver"], json!(["1.1.1.1#veer-node"]));
            assert!(js::array(&config["rules"]).contains(&json!("IP-CIDR6,fd00::/8,DIRECT,no-resolve")));
            assert_eq!(config["sniffer"]["enable"], true);
        } else {
            assert_eq!(config["dns"]["final"], "remote");
            assert_eq!(config["dns"]["servers"][1]["detour"], "veer-node");
            assert!(js::array(&config["route"]["rules"]).iter().any(|r| r["action"] == "hijack-dns"));
        }
    }
}

#[test]
fn share_chains_the_selected_node_through_front_nodes() {
    for driver in DRIVERS {
        let source = samples().join("\n");
        let m = driver == "mihomo";
        let key = if m { "dialer-proxy" } else { "detour" };
        // Selected AnyTLS, reached through SS (dialed first) and then VLESS REALITY.
        let v = create(driver, &source, json!(5), json!({"dns_hijack": true}), json!([0, 2]));
        let config = share::generate(&v).unwrap();
        let list = js::array(proxies(&config, driver));
        assert_eq!(v["via"], json!([0, 2]));
        assert_eq!(share::metadata(&v).unwrap()["via"], json!([0, 2]));
        let tag = |p: &Value| js::string(&p[if m { "name" } else { "tag" }]);
        let by_tag: BTreeMap<String, Value> = list.iter().map(|p| (tag(p), p.clone())).collect();
        assert_eq!(tag(&list[0]), "veer-node");
        assert_eq!(list[0]["type"], "anytls");
        assert_eq!(list[0][key], "veer-hop-2");
        assert_eq!(by_tag["veer-hop-1"]["type"], if m { "ss" } else { "shadowsocks" });
        assert!(by_tag["veer-hop-1"].get(key).is_none());
        assert_eq!(by_tag["veer-hop-2"]["type"], "vless");
        assert_eq!(by_tag["veer-hop-2"][key], "veer-hop-1");
        if m {
            assert_eq!(js::array(&config["rules"]).last().unwrap(), "MATCH,veer-node");
            assert_eq!(config["dns"]["nameserver"], json!(["1.1.1.1#veer-node"]));
        } else {
            assert_eq!(config["route"]["final"], "veer-node");
            assert_eq!(config["dns"]["servers"][1]["detour"], "veer-node");
            // A source address binds the sockets the core opens itself: direct and the first hop.
            let p = json!({"driver": driver, "slot": 1, "interface": "vtunhome", "mtu": 1420, "upstream_interface": "eth0", "upstream_ip": "192.0.2.9"});
            let built: Value = serde_json::from_str(&js::string(&drivers::build(&p, Some(&v.to_string()), None).unwrap()["config"])).unwrap();
            let mut bound: Vec<String> = js::array(&built["outbounds"]).iter().filter(|o| o["bind_interface"] == "eth0").map(|o| js::string(&o["tag"])).collect();
            bound.sort();
            assert_eq!(bound, ["direct", "veer-hop-1"]);
            assert!(js::array(&built["outbounds"]).iter().find(|o| o["tag"] == "veer-node").unwrap().get("inet4_bind_address").is_none());
        }
        let public = share::metadata(&v).unwrap().to_string();
        for secret in ["p@ss:word", "node.example", ID] {
            assert!(!public.contains(secret));
        }
        // One front node; an empty chain keeps the stored form of earlier versions.
        let one = share::generate(&create(driver, &source, json!(1), json!({}), json!(["3"]))).unwrap();
        assert_eq!(proxies(&one, driver)[0][key], "veer-hop-1");
        assert!(create(driver, &source, json!(1), json!({}), json!([])).get("via").is_none());
        assert_eq!(share::metadata(&create(driver, &source, json!(1), Value::Null, Value::Null)).unwrap()["via"], json!([]));
        assert_eq!(
            share::generate(&create(driver, &source, json!(1), json!({}), json!([]))).unwrap(),
            share::generate(&create(driver, &source, json!(1), Value::Null, Value::Null)).unwrap()
        );
    }
}

#[test]
fn share_rejects_bad_front_nodes() {
    for driver in DRIVERS {
        let source = samples().join("\n");
        let fails = |selected: u64, via: Value| share::create(driver, &json!(source), &json!(selected), &json!({}), &via).unwrap_err().to_string();
        for bad in [json!([6]), json!([-1]), json!([1.5]), json!(["x"]), json!([null])] {
            assert!(fails(0, bad.clone()).contains("前置节点"), "{bad}");
        }
        assert!(fails(2, json!([2])).contains("不能是所选节点"));
        assert!(fails(0, json!([1, 1])).contains("不能重复"));
        assert!(fails(0, json!([1, 2, 3])).contains("最多可设置 2 个"));
        for bad in [json!([2]), json!([1, 1]), json!([1, 2, 3])] {
            let err = fails(2, bad);
            assert!(!err.contains("p@ss:word") && !err.contains(ID));
        }
        // A stored chain is checked again against its links.
        let stored = json!({"veer_proxy": 1, "driver": driver, "links": samples()[0], "selected": 0, "via": [1], "options": {}});
        assert!(share::metadata(&stored).unwrap_err().to_string().contains("前置节点"));
    }
}

#[test]
fn share_rejects_incomplete_or_unsupported_links_without_credentials_in_errors() {
    for driver in DRIVERS {
        let ss = samples()[0].clone();
        let vmess = json!({"add": "host", "port": 443, "id": ID, "aid": "10"});
        let mut invalid = vec![
            String::new(), "!!!!".into(), "Zg===".into(), "/w==".into(), "Zh==".into(), "abc".into(), "x".repeat(256 * 1024 + 1),
            vec![ss.clone(); 129].join("\n"), "https://subscription.example/secret".into(),
            format!("vless://{ID}@node.example:443?type=kcp"), format!("vless://{ID}@node.example:443?security=tls&security=none"),
            format!("vless://{ID}@node.example:0"), format!("vless://{ID}@node.example:70000"), format!("vless://{ID}@bad..domain:443"),
            format!("vless://{ID}@[:::]:443"), format!("vless://{ID}@host:443?security=reality&pbk=bad"), format!("vless://{ID}@host:443?flow=xtls-rprx-vision"),
            "trojan://private-password@host:443?security=none".into(), "trojan://private-password@host:443?security=tls&sni=%ZZ".into(),
            format!("ss://{}@host:443?plugin=unavailable", b64("aes-128-gcm:private-password")),
            format!("vmess://{}", b64(&vmess.to_string())), "hy2://private-password@host:443?pinSHA256=unknown".into(),
        ];
        for tail in ["@host", "private-password@host:0", "private-password@host?insecure=perhaps", "private-password@host?security=none",
            "private-password@host?security=reality", "private-password@host?pbk=unknown", "private-password@host?type=ws",
            "private-password@host?headerType=http", "private-password@host?sni=bad/host"]
        {
            invalid.push(format!("anytls://{tail}"));
        }
        for value in &invalid {
            let err = share::parse(&json!(value), driver).map(|_| ()).expect_err(value).to_string();
            assert!(!err.contains("private-password") && !err.contains(ID), "{value}: {err}");
        }
        for o in [json!({"direct_cidrs": ["10.0.0.0/999"]}), json!({"direct_cidrs": ["1.2.3.999/32"]}), json!({"direct_domains": "example.com\ninvalid/host"}),
            json!({"proxy_dns": "host.example"}), json!({"dns_hijack": "perhaps"}), json!({"__unknown": true})]
        {
            assert!(share::options(&o).is_err(), "{o}");
        }
        for selected in [json!(-1), json!(10), json!(1.5), json!("oops")] {
            assert!(share::create(driver, &json!(ss), &selected, &Value::Null, &Value::Null).is_err(), "{selected}");
        }
        let names = vec![format!("{}#{}", ss.split('#').next().unwrap(), "<".repeat(128)); 128].join("\n");
        assert!(share::create(driver, &json!(names), &Value::Null, &Value::Null, &Value::Null).unwrap_err().to_string().contains("摘要过大"));
    }
}

/// The privileged VPN gate supplies pinned core executables
/// (VEER_TEST_MIHOMO, VEER_TEST_SING_BOX); their native parsers check the
/// generated protocol, transport, DNS and routing fields.
#[test]
fn generated_configurations_pass_the_real_core_check() {
    for (driver, var) in [("mihomo", "VEER_TEST_MIHOMO"), ("sing_box", "VEER_TEST_SING_BOX"), ("xray", "VEER_TEST_XRAY")] {
        let Ok(binary) = std::env::var(var) else {
            continue;
        };
        let dir = std::env::temp_dir().join(format!("veer-import-config-{}-{driver}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Xray has no Hysteria2, AnyTLS or HTTP/2 transport.
        let samples = || if driver == "xray" { samples()[..4].to_vec() } else { samples() };
        let mut links: Vec<String> = samples();
        let transports: &[&str] = if driver == "xray" { &["tcp", "ws", "grpc"] } else { &["tcp", "ws", "grpc", "h2"] };
        for &ty in transports {
            for protocol in ["vless", "vmess"] {
                let service = if ty == "grpc" { "&serviceName=proxy" } else { "" };
                links.push(format!("{protocol}://{ID}@node.example:443?security=tls&type={ty}{service}&sni=example.com"));
            }
        }
        // Every protocol alone, plus chains where each kind of node is reached through two others.
        let mut cases: Vec<(String, u64, Value)> = links.iter().map(|l| (l.clone(), 0, Value::Null)).collect();
        let n = samples().len() as u64;
        for i in 0..n {
            cases.push((samples().join("\n"), i, json!([(i + 1) % n, (i + 2) % n])));
        }
        for (link, selected, via) in cases {
            let mut all = vec![json!({}), json!({"dns_hijack": true, "direct_domains": ["example.com"], "direct_cidrs": ["10.0.0.0/8", "fd00::/8"]})];
            // The transparent-proxy switches (src/tproxy.rs), without files the check directory lacks.
            if driver != "xray" {
                all.push(json!({"dns_hijack": true, "block_quic": true, "persist_selection": true, "proxy_dns": "https://dns.google/dns-query", "direct_domains": ["example.com"],
                    "ipv6_mode": "block_listed", "ipv6_block": ["netflix.com", "example.com"], "dns_direct": ["example.cn"], "direct_dns": "119.29.29.29", "dns_follow_rules": true}));
                all.push(json!({"dns_hijack": true, "ipv6_mode": "ipv4_only", "proxy_dns": "https://1.1.1.1:443/dns-query"}));
            }
            for opts in all {
                let v = create(driver, &link, json!(selected), opts, via.clone());
                // `kernel_tcp`, with some of them.
                let tcp = if v["options"]["block_quic"] == true { json!(crate::inbounds::tcp_port(1)) } else { Value::Null };
                let p = json!({"driver": driver, "slot": 1, "interface": "vtuncheck", "mtu": 1420, "upstream_interface": "lo", "tcp_port": tcp});
                let config = js::string(&drivers::build(&p, Some(&v.to_string()), None).unwrap()["config"]);
                assert_eq!(config.contains("veer-tcp"), !tcp.is_null());
                let file = dir.join("config.json");
                std::fs::write(&file, config).unwrap();
                let args: Vec<String> = if driver == "mihomo" {
                    vec!["-t".into(), "-d".into(), dir.display().to_string(), "-f".into(), file.display().to_string()]
                } else if driver == "xray" {
                    vec!["run".into(), "-test".into(), "-c".into(), file.display().to_string()]
                } else {
                    vec!["check".into(), "-c".into(), file.display().to_string()]
                };
                let out = std::process::Command::new(&binary).args(&args).current_dir(&dir).output().unwrap();
                assert!(out.status.success(), "{driver} {link}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The real cores check configurations that read uploaded rule sets the
/// way core_check asks the host to run them: the rule sets copied into a
/// private directory, `{work_dir}` replaced by it, the command started
/// from `/` (the directory process.exec used before work_dir). The old
/// sing-box arguments fail there with the reported "open
/// /veer-rulesets/...: no such file or directory".
#[test]
fn rule_set_configurations_pass_the_real_core_check_in_a_work_dir() {
    use std::io::Write as _;
    for (driver, var) in [("mihomo", "VEER_TEST_MIHOMO"), ("sing_box", "VEER_TEST_SING_BOX")] {
        let Ok(binary) = std::env::var(var) else {
            continue;
        };
        let (name, data, native) = if driver == "mihomo" {
            ("google.list", "+.google.com\nexample.org\n", "proxies: []\nrule-providers:\n  google: {type: file, behavior: domain, format: text, path: ./veer-rulesets/google.list}\nrules:\n  - RULE-SET,google,DIRECT\n  - MATCH,DIRECT\n".to_string())
        } else {
            (
                "geosite-google.json",
                r#"{"version": 1, "rules": [{"domain_suffix": ["google.com"]}]}"#,
                json!({"outbounds": [{"type": "direct", "tag": "direct"}], "route": {"rule_set": [{"type": "local", "tag": "google", "format": "source", "path": "veer-rulesets/geosite-google.json"}],
                    "rules": [{"rule_set": ["google"], "outbound": "direct"}]}})
                .to_string(),
            )
        };
        let area = std::env::temp_dir().join(format!("veer-check-area-{}-{driver}", std::process::id()));
        std::fs::create_dir_all(&area).unwrap();
        std::fs::write(area.join(name), data).unwrap();
        let p = json!({"driver": driver, "slot": 1, "interface": "vtuncheck", "mtu": 1420, "upstream_interface": "lo"});
        let config = js::string(&drivers::build(&p, Some(&native), None).unwrap()["config"]);
        let uploaded = [json!({"area": "rulesets", "name": name, "bytes": data.len(), "sha256": "ab".repeat(32)})];
        let wanted = crate::files::process_files(driver, &config, &uploaded).unwrap();
        assert_eq!(wanted, vec![json!({"name": format!("veer-rulesets/{name}"), "file": format!("rulesets/{name}")})]);
        let run = |work_dir: bool| {
            let request = crate::service::check_request(driver, &json!(binary), &config, if work_dir { &wanted } else { &[] }, work_dir).unwrap();
            let dir = std::env::temp_dir().join(format!("veer-check-work-{}-{driver}-{work_dir}", std::process::id()));
            std::fs::create_dir_all(dir.join("veer-rulesets")).unwrap();
            for file in js::array(&request["files"]) {
                std::fs::copy(area.join(js::text(&file["file"]).trim_start_matches("rulesets/")), dir.join(js::text(&file["name"]))).unwrap();
            }
            let args: Vec<String> = js::array(&request["args"]).iter().map(|a| js::string(a).replace("{work_dir}", &dir.display().to_string())).collect();
            let mut child = std::process::Command::new(&binary)
                .args(&args)
                .current_dir("/")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(js::string(&request["stdin"]).as_bytes()).unwrap();
            let out = child.wait_with_output().unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            (out.status.success(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
        };
        let (ok, said) = run(true);
        assert!(ok, "{driver} with the rule set in its work directory: {said}");
        if driver == "sing_box" {
            let (ok, said) = run(false);
            assert!(!ok && said.contains("no such file"), "sing-box found the rule set without a work directory: {said}");
        }
        let _ = std::fs::remove_dir_all(&area);
    }
}

mod core;
mod lifecycle;
mod random;
mod reload;
mod steer;
mod subs;
mod wgserver;

// ------------------------------------------------------------ file areas

const FILE_FEATURES: [&str; 2] = ["control.process.work_dir.v1", "control.files.v1"];

/// A fixture whose host serves `uploaded` as the rulesets area.
fn vpn_files(driver: &str, uploaded: &[&str]) -> Env {
    let h = vpn_with(driver, json!({}), Opts { features: Some(FILE_FEATURES.to_vec()), ..Opts::default() });
    let list: Vec<Value> = uploaded.iter().map(|name| json!({"area": "rulesets", "name": name, "bytes": 10, "sha256": "ab".repeat(32)})).collect();
    h.fake().adapter("files.list", move |args| {
        assert_eq!(args[0]["area"], "rulesets");
        Ok(json!(list))
    });
    h
}

fn import_links() -> String {
    format!("ss://{}@192.0.2.2:8388#first\ntrojan://another-secret@node.example:443?sni=example.com#second", b64url(b"aes-128-gcm:import-secret"))
}

#[test]
fn vpn_rule_sets_reach_the_generated_config_and_the_core_work_directory() {
    let mut h = vpn_files("mihomo", &["cn.mrs", "GeoSite.dat", "ads.srs", "country.mmdb"]);
    let rules = json!([
        {"file": "cn.mrs", "behavior": "domain", "target": "DIRECT"},
        {"file": "GeoSite.dat", "value": "category-ads-all", "target": "REJECT"},
        {"file": "cn.mrs", "behavior": "domain", "target": "PROXY"}
    ]);
    let saved = h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": import_links(), "selected": 0, "options": {"direct_cidrs": ["10.0.0.0/8"]}, "rule_sets": rules}));
    assert_eq!(saved["form"]["rule_sets"][1], json!({"file": "GeoSite.dat", "value": "category-ads-all", "target": "REJECT"}));
    // Saving without rule_sets keeps them; the form shows them.
    h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": "", "selected": 0, "options": {"direct_cidrs": ["10.0.0.0/8"]}}));
    assert_eq!(js::array(&h.act("core_form", json!({}))["rule_sets"]).len(), 3);
    h.apply();
    let spec = h.specs()[0].clone();
    let config = spec_config(&spec);
    assert_eq!(config["rule-providers"]["cn.mrs"], json!({"type": "file", "behavior": "domain", "format": "mrs", "path": "./veer-rulesets/cn.mrs"}));
    let lines: Vec<String> = js::array(&config["rules"]).iter().map(js::string).collect();
    let at = |line: &str| lines.iter().position(|l| l == line).unwrap_or_else(|| panic!("{line} missing from {lines:?}"));
    assert!(at("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve") < at("RULE-SET,cn.mrs,DIRECT"));
    assert!(at("RULE-SET,cn.mrs,DIRECT") < at("GEOSITE,category-ads-all,REJECT"));
    assert!(at("RULE-SET,cn.mrs,veer-node") < at("MATCH,veer-node"));
    assert_eq!(lines.last().unwrap(), "MATCH,veer-node");
    assert_eq!(config["sniffer"]["enable"], true);
    assert_eq!(spec["files"], json!([{"name": "veer-rulesets/cn.mrs", "file": "rulesets/cn.mrs"}, {"name": "GeoSite.dat", "file": "rulesets/GeoSite.dat"}]));
    assert_eq!(spec["work_dir"], true);

    // Rules are checked against this core and its nodes.
    for (rule, code) in [
        (json!({"file": "cn.mrs", "target": "nowhere"}), "rule_set_invalid"),
        (json!({"file": "ads.srs", "target": "DIRECT"}), "rule_set_invalid"),
        (json!({"file": "GeoSite.dat", "target": "DIRECT"}), "rule_set_invalid"),
        (json!({"file": "cn.mrs", "behavior": "classical", "target": "DIRECT"}), "rule_set_invalid"),
        (json!({"file": "../cn.mrs", "target": "DIRECT"}), "rule_set_invalid"),
        (json!({"file": "cn.exe", "target": "DIRECT"}), "rule_set_invalid"),
    ] {
        let err = h.act_err("set_core_config", json!({"format": "links", "driver": "mihomo", "value": "", "selected": 0, "rule_sets": [rule]}));
        assert!(err.contains(code), "{rule}: {err}");
    }
    let err = h.act_err("set_core_config", json!({"format": "links", "driver": "xray", "value": import_links(), "selected": 0, "rule_sets": [{"file": "cn.mrs"}]}));
    assert!(err.contains("rule_sets_unsupported_driver"), "{err}");

    // GEOIP reads one database; GeoIP.dat turns on geodata mode.
    let err = h.act_err(
        "set_core_config",
        json!({"format": "links", "driver": "mihomo", "value": "", "selected": 0, "rule_sets": [{"file": "Country.mmdb", "value": "CN"}, {"file": "GeoIP.dat", "value": "CN"}]}),
    );
    assert!(err.contains("rule_set_invalid"), "{err}");

    // A rule set the configuration names but nobody uploaded stops the start.
    h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": "", "selected": 0, "rule_sets": [{"file": "gone.mrs", "behavior": "ipcidr"}]}));
    let err = h.try_apply().unwrap_err();
    assert!(err.contains("ruleset_missing") && err.contains("gone.mrs"), "{err}");
}

#[test]
fn vpn_sing_box_rule_sets_and_native_configs_get_their_files() {
    let mut h = vpn_files("sing_box", &["ads.srs", "direct.json", "cn.mrs"]);
    h.act(
        "set_core_config",
        json!({"format": "links", "driver": "sing_box", "value": import_links(), "selected": 1,
            "rule_sets": [{"file": "ads.srs", "target": "REJECT"}, {"file": "direct.json", "target": "DIRECT"}, {"file": "ads.srs", "target": "PROXY"}]}),
    );
    h.apply();
    let spec = h.specs()[0].clone();
    let config = spec_config(&spec);
    assert_eq!(
        config["route"]["rule_set"],
        json!([{"type": "local", "tag": "ads.srs", "format": "binary", "path": "veer-rulesets/ads.srs"}, {"type": "local", "tag": "direct.json", "format": "source", "path": "veer-rulesets/direct.json"}])
    );
    let rules = js::array(&config["route"]["rules"]);
    assert_eq!(rules[0]["action"], "sniff");
    assert!(rules.contains(&json!({"rule_set": ["ads.srs"], "action": "reject"})));
    assert!(rules.contains(&json!({"rule_set": ["direct.json"], "action": "route", "outbound": "direct"})));
    assert!(rules.contains(&json!({"rule_set": ["ads.srs"], "action": "route", "outbound": "veer-node"})));
    assert_eq!(spec["files"], json!([{"name": "veer-rulesets/ads.srs", "file": "rulesets/ads.srs"}, {"name": "veer-rulesets/direct.json", "file": "rulesets/direct.json"}]));
    let err = h.act_err("set_core_config", json!({"format": "links", "driver": "sing_box", "value": "", "selected": 1, "rule_sets": [{"file": "cn.mrs"}]}));
    assert!(err.contains("rule_set_invalid"), "{err}");

    // A native configuration names the path itself; nothing else is copied.
    let mut h = vpn_files("sing_box", &["ads.srs", "other.srs"]);
    let native = json!({"outbounds": [{"type": "direct", "tag": "direct"}], "route": {"rule_set": [{"type": "local", "tag": "ads", "format": "binary", "path": "veer-rulesets/ads.srs"}]}});
    h.act("set_core_config", json!({"value": native.to_string()}));
    h.apply();
    assert_eq!(h.specs()[0]["files"], json!([{"name": "veer-rulesets/ads.srs", "file": "rulesets/ads.srs"}]));
    // Without rule sets in the configuration the area is not even listed.
    let mut h = vpn_with("sing_box", json!({}), Opts { features: Some(FILE_FEATURES.to_vec()), ..Opts::default() });
    h.fake().adapter("files.list", |_| panic!("listed the rulesets area for a configuration without rule sets"));
    h.apply();
    assert!(h.specs()[0]["files"].is_null());
}

/// The check of an exit whose configuration reads uploaded rule sets
/// (veer-rulesets/geosite-google.srs) gets them as the running core does:
/// process.exec runs in a private work directory the host fills with the
/// files, and `-D`/`-d {work_dir}` resolve the relative paths there. A
/// host without control.exec.work_dir.v1 cannot, so the check says so
/// instead of failing on a missing file; Xray reads no uploaded rule sets.
#[test]
fn the_core_check_gets_the_rule_sets_the_configuration_reads() {
    const EXEC_WORK_DIR: &str = "control.exec.work_dir.v1";
    let checks = |h: &Env| {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let r = requests.clone();
        h.fake().adapter("process.exec", move |args| {
            r.lock().unwrap().push(args[0].clone());
            Ok(json!({"exit_code": 0, "stdout": "", "stderr": ""}))
        });
        requests
    };
    let features = |extra: &[&'static str]| {
        let mut all = FILE_FEATURES.to_vec();
        all.extend_from_slice(extra);
        Opts { features: Some(all), ..Opts::default() }
    };
    let uploaded = |h: &Env, names: &'static [&'static str]| {
        let list: Vec<Value> = names.iter().map(|name| json!({"area": "rulesets", "name": name, "bytes": 10, "sha256": "ab".repeat(32)})).collect();
        h.fake().adapter("files.list", move |_| Ok(json!(list)));
    };

    // sing-box, generated and native configurations.
    let mut h = vpn_with("sing_box", json!({}), features(&[EXEC_WORK_DIR]));
    uploaded(&h, &["geosite-google.srs", "other.srs"]);
    h.act("set_core_config", json!({"format": "links", "driver": "sing_box", "value": import_links(), "selected": 0, "rule_sets": [{"file": "geosite-google.srs", "target": "PROXY"}]}));
    // The check copies exactly what the started core gets.
    h.apply();
    let started = h.specs()[0]["files"].clone();
    let requests = checks(&h);
    let out = h.act("core_check", json!({}));
    assert_eq!((out["checked"].clone(), out["ok"].clone()), (json!(true), json!(true)), "{out}");
    let request = requests.lock().unwrap()[0].clone();
    assert_eq!(args_of(&request), ["check", "-c", "stdin", "-D", "{work_dir}"]);
    assert_eq!(request["work_dir"], true);
    assert_eq!(request["files"], json!([{"name": "veer-rulesets/geosite-google.srs", "file": "rulesets/geosite-google.srs"}]));
    assert_eq!(request["files"], started);
    assert!(js::string(&request["stdin"]).contains("\"path\":\"veer-rulesets/geosite-google.srs\""));
    let native = json!({"outbounds": [{"type": "direct", "tag": "direct"}], "route": {"rule_set": [{"type": "local", "tag": "google", "format": "binary", "path": "veer-rulesets/geosite-google.srs"}]}});
    h.act("set_core_config", json!({"value": native.to_string()}));
    requests.lock().unwrap().clear();
    h.act("core_check", json!({}));
    assert_eq!(requests.lock().unwrap()[0]["files"], json!([{"name": "veer-rulesets/geosite-google.srs", "file": "rulesets/geosite-google.srs"}]));

    // Mihomo: its home directory is the work directory, geodata included.
    let mut h = vpn_with("mihomo", json!({}), features(&[EXEC_WORK_DIR]));
    uploaded(&h, &["cn.mrs", "GeoSite.dat"]);
    h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": import_links(), "selected": 0,
        "rule_sets": [{"file": "cn.mrs", "behavior": "domain", "target": "DIRECT"}, {"file": "GeoSite.dat", "value": "google", "target": "PROXY"}]}));
    let requests = checks(&h);
    assert_eq!(h.act("core_check", json!({}))["ok"], true);
    let request = requests.lock().unwrap()[0].clone();
    assert_eq!(args_of(&request), ["-t", "-d", "{work_dir}", "-f", "/dev/stdin"]);
    assert_eq!(request["files"], json!([{"name": "veer-rulesets/cn.mrs", "file": "rulesets/cn.mrs"}, {"name": "GeoSite.dat", "file": "rulesets/GeoSite.dat"}]));
    // Without rule sets the check runs as before: Mihomo keeps its shared
    // home, where geodata it downloads stays for the next check.
    let mut h = vpn_with("mihomo", json!({}), features(&[EXEC_WORK_DIR]));
    h.fake().adapter("files.list", |_| panic!("listed the rulesets area for a configuration without rule sets"));
    let requests = checks(&h);
    h.act("core_check", json!({}));
    let request = requests.lock().unwrap()[0].clone();
    assert_eq!(args_of(&request), ["-t", "-d", "/tmp/veer-vpn-check", "-f", "/dev/stdin"]);
    assert!(request["work_dir"].is_null() && request["files"].is_null());
    // The host counts Go's escapes of <, > and &.
    assert_eq!(crate::service::check_request_bytes(&json!({"a": "<&>"})), r#"{"a":"<&>"}"#.len() + 15);
    // A rule set that was never uploaded is the apply's error.
    let mut h = vpn_with("sing_box", json!({}), features(&[EXEC_WORK_DIR]));
    uploaded(&h, &[]);
    let native = json!({"outbounds": [{"type": "direct", "tag": "direct"}], "route": {"rule_set": [{"type": "local", "tag": "gone", "format": "binary", "path": "veer-rulesets/gone.srs"}]}});
    h.act("set_core_config", json!({"value": native.to_string()}));
    let requests = checks(&h);
    let err = h.act_err("core_check", json!({}));
    assert!(err.contains("ruleset_missing") && err.contains("gone.srs"), "{err}");
    assert!(requests.lock().unwrap().is_empty());

    // An older host: no check that would fail on a missing file.
    let mut h = vpn_with("sing_box", json!({}), features(&[]));
    uploaded(&h, &["geosite-google.srs"]);
    h.act("set_core_config", json!({"format": "links", "driver": "sing_box", "value": import_links(), "selected": 0, "rule_sets": [{"file": "geosite-google.srs", "target": "PROXY"}]}));
    let requests = checks(&h);
    let out = h.act("core_check", json!({}));
    assert_eq!((out["checked"].clone(), out["reason"].clone()), (json!(false), json!("files_unsupported")), "{out}");
    assert!(requests.lock().unwrap().is_empty());
    // ... while a configuration without rule sets is checked as before.
    let mut h = vpn_with("sing_box", json!({}), features(&[]));
    let requests = checks(&h);
    assert_eq!(h.act("core_check", json!({}))["ok"], true);
    let request = requests.lock().unwrap()[0].clone();
    assert_eq!(args_of(&request), ["check", "-c", "stdin"]);
    assert!(request["work_dir"].is_null() && request["files"].is_null());
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

type Served = Arc<Mutex<BTreeMap<String, Result<Value, String>>>>;
type Seen = Arc<Mutex<Vec<Value>>>;

/// A host serving rule-set downloads by URL (the cores' control APIs do not
/// answer, and those requests are not kept) and keeping what files.put
/// writes (files.stat and files.read answer from it, reads in pieces of at
/// most `max_bytes`); the digest follows the content.
fn serve_rule_downloads(h: &Env) -> (Served, Seen, Seen) {
    let served: Served = Arc::default();
    let (requests, puts): (Seen, Seen) = (Arc::default(), Arc::default());
    let stored: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::default();
    let (s, r) = (served.clone(), requests.clone());
    h.fake().adapter("net.http.request", move |args| {
        let url = js::string(&args[0]["url"]);
        if url.starts_with("http://127.0.0.1:") {
            return Err("connect: connection refused".into());
        }
        r.lock().unwrap().push(args[0].clone());
        s.lock().unwrap().get(&url).cloned().unwrap_or_else(|| Err("no route to host".into()))
    });
    let info = |name: &Value, body: &[u8]| {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        body.hash(&mut hasher);
        json!({"area": "rulesets", "name": name, "bytes": body.len(), "sha256": format!("{:064x}", hasher.finish())})
    };
    let (p, files) = (puts.clone(), stored.clone());
    h.fake().adapter("files.put", move |args| {
        let body = if args[0]["text"].is_null() { unhex_test(&js::string(&args[0]["payload_hex"])) } else { js::string(&args[0]["text"]).into_bytes() };
        p.lock().unwrap().push(args[0].clone());
        files.lock().unwrap().insert(js::string(&args[0]["name"]), body.clone());
        Ok(info(&args[0]["name"], &body))
    });
    let files = stored.clone();
    h.fake().adapter("files.stat", move |args| Ok(files.lock().unwrap().get(&js::string(&args[0]["name"])).map(|body| info(&args[0]["name"], body)).unwrap_or(Value::Null)));
    let files = stored.clone();
    h.fake().adapter("files.read", move |args| {
        let files = files.lock().unwrap();
        let body = files.get(&js::string(&args[0]["name"])).ok_or("file not found")?;
        let offset = (js::number(&args[0]["offset"]) as usize).min(body.len());
        let end = (offset + (js::number(&args[0]["max_bytes"]) as usize).min(1 << 20)).min(body.len());
        Ok(json!({"payload_hex": hex(&body[offset..end])}))
    });
    (served, requests, puts)
}

fn unhex_test(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect()
}

#[test]
fn downloads_without_an_exit_leave_by_the_default_uplink() {
    let mut h = vpn_files("mihomo", &[]);
    let (served, requests, _) = serve_rule_downloads(&h);
    let link = |name: &str, addresses: Value| json!({"name": name, "kind": "device", "up": true, "addresses": addresses});
    let links = json!([link("br-lan", json!(["192.168.1.1/24", "2001:db8:1::1/64"])), link("eth0", json!(["203.0.113.2/24"])), link("wan6", json!(["2001:db8:2::2/64"]))]);
    h.fake().adapter("net.link.list", move |_| Ok(links.clone()));
    served.lock().unwrap().insert("https://rules.example/cn.txt".into(), Ok(json!({"status_code": 200, "body_text": "1.0.1.0/24\n"})));
    h.act("ruleset_source_save", json!({"name": "cn.txt", "url": "https://rules.example/cn.txt", "interval_hours": 0}));
    let mut interface = |sources: fn() -> Vec<IpAddr>| {
        h.h.plugin.default_sources = sources;
        h.act("ruleset_update", json!({"name": "cn.txt"}));
        js::string(&requests.lock().unwrap().last().unwrap()["interface"])
    };
    assert_eq!(interface(|| vec!["203.0.113.2".parse().unwrap(), "2001:db8:2::2".parse().unwrap()]), "eth0");
    assert_eq!(interface(|| vec!["2001:db8:2::2".parse().unwrap()]), "wan6", "an IPv6-only uplink");
    assert_eq!(interface(|| vec!["198.51.100.7".parse().unwrap()]), "br-lan", "unknown: the first one, as before");
    assert_eq!(interface(Vec::new), "br-lan");
}

#[test]
fn vpn_remote_rule_sets_download_check_replace_and_restart_their_cores() {
    let mut h = vpn_files("mihomo", &["cn.mrs", "other.yaml"]);
    let (served, requests, puts) = serve_rule_downloads(&h);
    let url = "https://rules.example/cn.mrs?token=s3cret";
    h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": import_links(), "selected": 0, "rule_sets": [{"file": "cn.mrs", "behavior": "domain", "target": "DIRECT"}]}));
    h.apply();
    assert_eq!(h.specs().len(), 1);

    // A new source is due at once; the page sees the URL without its query.
    h.act("ruleset_source_save", json!({"name": "cn.mrs", "url": url, "interval_hours": 6}));
    let record = h.fake().data("ruleset_sources", "cn.mrs");
    assert_eq!(record["url"], url);
    assert_eq!(record["url_display"], "https://rules.example/cn.mrs?…");
    assert_eq!(record["state"], "never");
    assert!(h.timers().contains_key("vpn_rulesets"));

    // The timer downloads it through the host routes, checks it, writes it
    // and, as this core's control API does not answer, restarts the core;
    // the restart copies the new file (tests/reload.rs has the reloads).
    served.lock().unwrap().insert(url.into(), Ok(json!({"status_code": 200, "body_hex": "28b52ffd0102"})));
    h.timer("vpn_rulesets");
    let request = requests.lock().unwrap().last().cloned().unwrap();
    assert_eq!(request["url"], url);
    assert_eq!(request["response_body"], "hex");
    assert_eq!(request["max_response_bytes"], 4 * 1024 * 1024);
    assert_eq!(request["timeout_ms"], 15000);
    assert!(!js::string(&request["interface"]).is_empty());
    assert_eq!(puts.lock().unwrap().last().unwrap(), &json!({"area": "rulesets", "name": "cn.mrs", "payload_hex": "28b52ffd0102"}));
    let record = h.fake().data("ruleset_sources", "cn.mrs");
    assert_eq!(record["state"], "ready");
    assert_eq!(record["restarted"], json!(["default"]));
    assert!(record["last_updated_at"].as_u64().unwrap() > 0);
    assert_eq!(record["consecutive_failures"], 0);
    assert!(h.proc("default").is_null(), "the core reading cn.mrs stopped");
    h.timer("tunnel_event");
    assert_eq!(h.specs().len(), 2, "the repair started the core again");
    assert_eq!(h.specs()[1]["files"], json!([{"name": "veer-rulesets/cn.mrs", "file": "rulesets/cn.mrs"}]));
    let updated = record["last_updated_at"].clone();

    // The same content again: not written, no restart, no new update time.
    shift_clock(60_000.0);
    let written = puts.lock().unwrap().len();
    h.act("ruleset_update", json!({"name": "cn.mrs"}));
    let record = h.fake().data("ruleset_sources", "cn.mrs");
    assert_eq!(record["last_updated_at"], updated);
    assert_eq!(record["changed"], false);
    assert!(record["last_checked_at"].as_u64().unwrap() > updated.as_u64().unwrap());
    assert_eq!(puts.lock().unwrap().len(), written, "identical content is not written again");
    assert!(!h.proc("default").is_null());
    assert_eq!(h.specs().len(), 2);
    // Same size, other bytes: written and restarted.
    served.lock().unwrap().insert(url.into(), Ok(json!({"status_code": 200, "body_hex": "28b52ffd0109"})));
    h.act("ruleset_update", json!({"name": "cn.mrs"}));
    assert_eq!(puts.lock().unwrap().len(), written + 1);
    assert_eq!(h.fake().data("ruleset_sources", "cn.mrs")["changed"], true);
    assert!(h.proc("default").is_null(), "changed content restarts the core");
    h.timer("tunnel_event");
    assert_eq!(h.specs().len(), 3);

    // A web page in place of the rule set is refused; the file and the core stay.
    let written = puts.lock().unwrap().len();
    served.lock().unwrap().insert(url.into(), Ok(json!({"status_code": 200, "body_hex": hex(b"<!DOCTYPE html><html>")})));
    let err = h.act_err("ruleset_update", json!({"name": "cn.mrs"}));
    assert!(err.contains("ruleset_invalid"), "{err}");
    assert_eq!(puts.lock().unwrap().len(), written);
    assert!(!h.proc("default").is_null());
    let record = h.fake().data("ruleset_sources", "cn.mrs");
    assert_eq!((record["state"].clone(), record["consecutive_failures"].clone()), (json!("error"), json!(1)));
    let checked = record["last_checked_at"].as_u64().unwrap();
    assert_eq!(record["next_update_at"].as_u64().unwrap(), checked + 60_000);
    // HTTP errors back off twice as long; an error never shows the URL's token.
    served.lock().unwrap().insert(url.into(), Ok(json!({"status_code": 404})));
    assert!(h.act_err("ruleset_update", json!({"name": "cn.mrs"})).contains("HTTP 404"));
    let record = h.fake().data("ruleset_sources", "cn.mrs");
    assert_eq!(record["next_update_at"].as_u64().unwrap(), record["last_checked_at"].as_u64().unwrap() + 120_000);
    served.lock().unwrap().insert(url.into(), Err(format!("Get \"{url}\": dial tcp: i/o timeout")));
    let err = h.act_err("ruleset_update", json!({"name": "cn.mrs"}));
    assert!(err.contains("ruleset_fetch_failed") && !err.contains("s3cret"), "{err}");
    assert!(!js::string(&h.fake().data("ruleset_sources", "cn.mrs")["last_error"]).contains("s3cret"));

    // Through an applied exit: its boundary interface. An empty URL keeps the stored one.
    h.act("ruleset_source_save", json!({"name": "cn.mrs", "url": "", "via_exit": "default", "interval_hours": 0}));
    served.lock().unwrap().insert(url.into(), Ok(json!({"status_code": 200, "body_hex": "28b52ffd0103"})));
    h.act("ruleset_update", json!({"name": "cn.mrs"}));
    let request = requests.lock().unwrap().last().cloned().unwrap();
    assert_eq!(request["interface"], h.lease()["plan"]["local"]);
    let record = h.fake().data("ruleset_sources", "cn.mrs");
    assert_eq!((record["url"].clone(), record["next_update_at"].clone(), record["state"].clone()), (json!(url), json!(0), json!("ready")));
    assert!(h.proc("default").is_null(), "new content restarts the core");
    h.timer("tunnel_event");
    assert!(!h.proc("default").is_null());

    // A text rule set downloads as text; one no core reads restarts nothing.
    served.lock().unwrap().insert("https://rules.example/other.yaml".into(), Ok(json!({"status_code": 200, "body_text": "payload:\n  - '+.example.org'\n"})));
    h.act("ruleset_source_save", json!({"name": "other.yaml", "url": "https://rules.example/other.yaml"}));
    h.act("ruleset_update", json!({"name": "other.yaml"}));
    assert_eq!(requests.lock().unwrap().last().unwrap()["response_body"], "text");
    assert_eq!(puts.lock().unwrap().last().unwrap()["text"], "payload:\n  - '+.example.org'\n");
    assert_eq!(h.fake().data("ruleset_sources", "other.yaml")["restarted"], json!([]));
    assert!(!h.proc("default").is_null());
    // Interval 0 is manual only, from the first save on.
    h.act("ruleset_source_save", json!({"name": "manual.list", "url": "https://rules.example/manual.list", "interval_hours": 0}));
    assert_eq!(h.fake().data("ruleset_sources", "manual.list")["next_update_at"], json!(0));

    // Names, URLs and intervals are checked; names differing only in case collide.
    for (payload, code) in [
        (json!({"name": "cn.exe", "url": url}), "ruleset_unsupported"),
        (json!({"name": "../cn.mrs", "url": url}), "file_name_invalid"),
        (json!({"name": "ads.mrs", "url": "ftp://rules.example/ads.mrs"}), "ruleset_url_invalid"),
        (json!({"name": "ads.mrs", "url": "https://user:pw@rules.example/ads.mrs"}), "ruleset_url_invalid"),
        (json!({"name": "ads.mrs"}), "ruleset_url_invalid"),
        (json!({"name": "ads.mrs", "url": url, "interval_hours": 200}), "ruleset_source_invalid"),
        (json!({"name": "CN.mrs", "url": url}), "ruleset_source_invalid"),
    ] {
        let err = h.act_err("ruleset_source_save", payload.clone());
        assert!(err.contains(code), "{payload}: {err}");
    }
    assert!(h.act_err("ruleset_update", json!({"name": "ads.mrs"})).contains("ruleset_source_missing"));

    // Forgetting the sources keeps the files and stops the timer.
    h.act("ruleset_source_delete", json!({"name": "cn.mrs"}));
    h.act("ruleset_source_delete", json!({"name": "other.yaml"}));
    assert!(h.fake().record("ruleset_sources", "cn.mrs").is_none());
    assert!(!h.timers().contains_key("vpn_rulesets"));
}

/// The host side of an upload: `files.read` of the staged data.
fn serve_uploads(h: &Env, uploads: Vec<(&'static str, Vec<u8>)>) {
    let uploads: BTreeMap<String, Vec<u8>> = uploads.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    h.fake().adapter("files.read", move |args| {
        let data = &uploads[&js::string(&args[0]["upload"])];
        let offset = args[0]["offset"].as_u64().unwrap_or(0) as usize;
        let max = args[0]["max_bytes"].as_u64().unwrap() as usize;
        let chunk = &data[offset.min(data.len())..(offset + max).min(data.len())];
        Ok(json!({"payload_hex": chunk.iter().map(|b| format!("{b:02x}")).collect::<String>(), "eof": offset + max >= data.len()}))
    });
}

#[test]
fn vpn_verifies_uploads_and_keeps_rule_sets_in_use() {
    let mut h = vpn_files("mihomo", &["cn.mrs"]);
    let mut mmdb = vec![0u8; 300 << 10];
    mmdb.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    mmdb.extend_from_slice(&[0; 64]);
    serve_uploads(
        &h,
        vec![
            ("elf", b"\x7fELF\x02\x01\x01".to_vec()),
            ("script", b"#!/bin/sh\necho".to_vec()),
            ("tgz", vec![0x1f, 0x8b, 8, 0]),
            ("mrs", vec![0x28, 0xb5, 0x2f, 0xfd, 4, 0]),
            ("yaml", "payload:\n  - '+.example.cn'\n".as_bytes().to_vec()),
            ("srs", b"SRS\x03rest".to_vec()),
            ("geosite", vec![0x0a, 0x20, 0x0a]),
            ("mmdb", mmdb.clone()),
            ("text", b"plain text".to_vec()),
        ],
    );
    let verify = |h: &mut Env, area: &str, name: &str, upload: &str, bytes: usize| {
        h.act("file_verify", json!({"op": "put", "area": area, "name": name, "upload": upload, "bytes": bytes, "sha256": "ab".repeat(32)}))
    };
    for (area, name, upload, bytes) in [
        ("cores", "mihomo", "elf", 7),
        ("cores", "sing-box-1.12.0-linux-amd64.tar.gz", "tgz", 4),
        ("rulesets", "cn.mrs", "mrs", 6),
        ("rulesets", "ads.yaml", "yaml", 26),
        ("rulesets", "ads.srs", "srs", 8),
        ("rulesets", "geosite.dat", "geosite", 3),
        ("rulesets", "Country.mmdb", "mmdb", mmdb.len()),
    ] {
        assert_eq!(verify(&mut h, area, name, upload, bytes), json!({"accept": true}), "{area}/{name}");
    }
    for (area, name, upload, bytes, code) in [
        ("cores", "mihomo", "script", 14, "core_file_invalid"),
        ("cores", "mihomo.zip", "tgz", 4, "core_file_invalid"),
        ("rulesets", "cn.mrs", "yaml", 26, "ruleset_invalid"),
        ("rulesets", "ads.srs", "text", 10, "ruleset_invalid"),
        ("rulesets", "GeoIP.dat", "text", 10, "ruleset_invalid"),
        ("rulesets", "Country.mmdb", "text", 10, "ruleset_invalid"),
        ("rulesets", "custom.dat", "geosite", 3, "ruleset_unsupported"),
        ("rulesets", "ads.json", "text", 10, "ruleset_invalid"),
        ("rulesets", "ads.yaml", "elf", 0, "file_empty"),
    ] {
        let answer = verify(&mut h, area, name, upload, bytes);
        assert_eq!(answer["accept"], false, "{area}/{name}: {answer}");
        assert!(js::string(&answer["error"]).starts_with(&format!("[{code}]")), "{area}/{name}: {answer}");
    }
    // A rule set a profile uses stays until the profile drops it.
    h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": import_links(), "selected": 0, "rule_sets": [{"file": "cn.mrs", "behavior": "domain"}]}));
    let answer = h.act("file_verify", json!({"op": "delete", "area": "rulesets", "name": "cn.mrs"}));
    assert_eq!(answer["accept"], false);
    assert!(js::string(&answer["error"]).starts_with("[ruleset_in_use]") && js::string(&answer["error"]).contains("default"), "{answer}");
    assert_eq!(h.act("file_verify", json!({"op": "delete", "area": "rulesets", "name": "other.mrs"})), json!({"accept": true}));
    assert_eq!(h.act("file_verify", json!({"op": "delete", "area": "cores", "name": "mihomo"})), json!({"accept": true}));
    h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": "", "selected": 0, "rule_sets": []}));
    assert_eq!(h.act("file_verify", json!({"op": "delete", "area": "rulesets", "name": "cn.mrs"})), json!({"accept": true}));
}

#[test]
fn vpn_imports_uploaded_cores_and_drops_the_upload() {
    // Hosts without file areas say so.
    let mut h = vpn("mihomo");
    assert!(h.act_err("core_import", json!({"driver": "mihomo", "name": "mihomo"})).contains("files_unsupported"));

    let mut h = vpn_with("mihomo", json!({}), Opts { features: Some(FILE_FEATURES.to_vec()), ..Opts::default() });
    let requests = Arc::new(Mutex::new(Vec::new()));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let r = requests.clone();
    h.fake().adapter("process.binaryInstall", move |args| {
        r.lock().unwrap().push(args[0].clone());
        Ok(json!({"id": args[0]["id"], "install": {"state": "resolving"}}))
    });
    let d = deleted.clone();
    h.fake().adapter("files.delete", move |args| {
        d.lock().unwrap().push(args[0].clone());
        Ok(json!({"deleted": true}))
    });
    h.fake().adapter("files.stat", |args| {
        let name = js::string(&args[0]["name"]);
        Ok(if name == "missing" { Value::Null } else { json!({"area": "cores", "name": name, "bytes": 100, "sha256": "0123456789ab".repeat(5) + "cdef"}) })
    });
    let result = h.act("core_import", json!({"driver": "sing_box", "name": "sing-box-1.12.0-linux-amd64.tar.gz"}));
    assert_eq!(result["install"]["state"], "resolving");
    assert_eq!(
        requests.lock().unwrap()[0],
        json!({"id": "sing_box", "executable": "sing-box", "version": "local-0123456789ab", "format": "tar.gz",
            "file": "cores/sing-box-1.12.0-linux-amd64.tar.gz", "archive_path": "sing-box", "check_args": ["version"]})
    );
    h.act("core_import", json!({"driver": "mihomo", "name": "mihomo-linux-amd64.gz", "version": "v1.19.9"}));
    assert_eq!(
        requests.lock().unwrap()[1],
        json!({"id": "mihomo", "executable": "mihomo", "version": "v1.19.9", "format": "gzip", "file": "cores/mihomo-linux-amd64.gz", "check_args": ["-v"]})
    );
    h.act("core_import", json!({"driver": "xray", "name": "Xray-linux-64.zip", "member": "bin/xray"}));
    assert_eq!(requests.lock().unwrap()[2]["archive_path"], "bin/xray");
    for (payload, code) in [
        (json!({"driver": "mihomo", "name": "mihomo", "version": "../x"}), "core_version_invalid"),
        (json!({"driver": "xray", "name": "x.zip", "member": "../xray"}), "core_member_invalid"),
        (json!({"driver": "mihomo", "name": "missing"}), "core_file_missing"),
        (json!({"driver": "mihomo", "name": "../etc"}), "core_file_missing"),
    ] {
        let err = h.act_err("core_import", payload.clone());
        assert!(err.contains(code), "{payload}: {err}");
    }
    assert_eq!(requests.lock().unwrap().len(), 3);
    // Every import that found its upload removed it, the failed ones too.
    let names: Vec<String> = deleted.lock().unwrap().iter().map(|d| js::string(&d["name"])).collect();
    assert_eq!(names, ["sing-box-1.12.0-linux-amd64.tar.gz", "mihomo-linux-amd64.gz", "Xray-linux-64.zip", "mihomo", "x.zip"]);
    assert!(deleted.lock().unwrap().iter().all(|d| d["area"] == "cores"));
}

const PROXY_FEATURES: [&str; 4] = ["control.http_proxy.v1", "control.process_binaries.proxy.v1", "control.process_binaries.interface.v1", "control.files.v1"];

#[test]
fn vpn_downloads_go_through_proxies() {
    let mut h = vpn_with("mihomo", json!({}), Opts { features: Some(PROXY_FEATURES.to_vec()), ..Opts::default() });
    let requests = Arc::new(Mutex::new(Vec::new()));
    let r = requests.clone();
    h.fake().adapter("net.http.request", move |args| {
        r.lock().unwrap().push(args[0].clone());
        Err("proxy 192.168.1.2:1080: connect: connection refused".into())
    });
    // The proxy on the LAN is reached over the LAN, whatever the uplink is.
    h.h.plugin.source_for = |target| match target.ip().to_string().as_str() {
        "192.168.1.2" => Some("192.168.1.1".parse().unwrap()),
        "192.168.1.1" => Some("192.168.1.1".parse().unwrap()),
        _ => None,
    };
    h.h.plugin.default_sources = || vec!["198.51.100.2".parse().unwrap()];
    h.fake().adapter("net.link.list", |_| {
        Ok(json!([
            {"name": "eth0", "ifindex": 2, "kind": "", "up": true, "addresses": ["198.51.100.2/24"]},
            {"name": "br-lan", "ifindex": 3, "kind": "bridge", "up": true, "addresses": ["192.168.1.1/24"]}
        ]))
    });
    h.apply();
    let last = || requests.lock().unwrap().last().cloned().unwrap();
    let login = |request: &Value| (js::text(&request["proxy"]), js::text(&request["proxy_username"]), js::text(&request["proxy_password"]));
    let full = |url: &str| (url.to_string(), "someone".to_string(), "hid den".to_string());

    // A subscription: the password is in the secret, not in the record.
    let url = "https://sub.example.com/list?token=s3cret";
    let proxy = "socks5://192.168.1.2:1080";
    h.act("sub_save", json!({"key": "s", "url": url, "proxy": proxy, "proxy_username": "someone", "proxy_password": "hid den"}));
    let record = h.fake().data("subscriptions", "s");
    assert_eq!((record["proxy"].as_str(), record["proxy_username"].as_str(), record["has_proxy_password"].as_bool()), (Some(proxy), Some("someone"), Some(true)));
    assert!(!record.to_string().contains("hid den"));
    let err = h.act_err("sub_refresh", json!({"key": "s"}));
    assert!(err.contains("sub_fetch_failed") && err.contains("192.168.1.2:1080") && !err.contains("hid den"), "{err}");
    assert_eq!((last()["interface"].as_str(), last()["url"].as_str(), login(&last())), (Some("br-lan"), Some(url), full(proxy)));
    // An interface of its own, then an exit.
    h.act("sub_save", json!({"key": "s", "proxy": proxy, "proxy_username": "someone", "interface": "eth0"}));
    h.act_err("sub_refresh", json!({"key": "s"}));
    assert_eq!((last()["interface"].as_str(), last()["url"].as_str(), login(&last())), (Some("eth0"), Some(url), full(proxy)), "what is left out is kept");
    // This host itself is out of reach, under any of its addresses.
    for local in ["http://127.0.0.1:7890", "socks5://localhost:7890", "http://[::1]:7890"] {
        assert!(h.act_err("sub_save", json!({"key": "s", "proxy": local})).contains("proxy_local"), "{local}");
    }
    let before = requests.lock().unwrap().len();
    h.act("sub_save", json!({"key": "s", "proxy": "http://192.168.1.1:7890", "interface": "eth0"}));
    assert!(h.act_err("sub_refresh", json!({"key": "s"})).contains("proxy_local"));
    assert_eq!(requests.lock().unwrap().len(), before);
    h.act("sub_save", json!({"key": "s", "proxy": "http://203.0.113.9:3128", "via_exit": "default"}));
    h.act_err("sub_refresh", json!({"key": "s"}));
    assert_eq!(last()["interface"], h.lease()["plan"]["local"]);
    // The password went with the user name.
    h.act("sub_save", json!({"key": "s", "proxy": proxy, "proxy_username": "someone"}));
    assert_eq!(h.fake().data("subscriptions", "s")["has_proxy_password"], false);
    h.act("sub_save", json!({"key": "s", "proxy": "http://203.0.113.9:3128"}));
    assert!(h.act_err("sub_refresh", json!({"key": "s"})).contains("No route to the proxy"));
    h.act("sub_save", json!({"key": "s"}));
    h.act_err("sub_refresh", json!({"key": "s"}));
    assert_eq!((last()["interface"].as_str(), last()["proxy"].is_null()), (Some("eth0"), true));
    assert!(h.act_err("sub_save", json!({"key": "s", "proxy": "https://192.168.1.2:443"})).contains("proxy_invalid"));

    // A rule set: the host keeps the password field encrypted.
    h.act("ruleset_source_save", json!({"name": "cn.yaml", "url": "https://rules.example/cn.yaml", "proxy": proxy, "proxy_username": "someone", "proxy_password": "hid den"}));
    h.act("ruleset_source_save", json!({"name": "cn.yaml", "proxy": proxy, "proxy_username": "someone"}));
    h.act_err("ruleset_update", json!({"name": "cn.yaml"}));
    assert_eq!((last()["interface"].as_str(), login(&last())), (Some("br-lan"), full(proxy)));
    assert_eq!(h.fake().data("ruleset_sources", "cn.yaml")["has_proxy_password"], true);
    h.act("ruleset_source_save", json!({"name": "cn.yaml"}));
    h.act_err("ruleset_update", json!({"name": "cn.yaml"}));
    assert_eq!((last()["interface"].as_str(), last()["proxy"].is_null()), (Some("eth0"), true));
    assert_eq!(h.fake().data("ruleset_sources", "cn.yaml")["proxy_password"], "");
}

#[test]
fn vpn_downloads_cores_through_a_proxy_it_remembers() {
    let mut h = vpn_with("mihomo", json!({}), Opts { features: Some(PROXY_FEATURES.to_vec()), ..Opts::default() });
    let requests = Arc::new(Mutex::new(Vec::new()));
    let r = requests.clone();
    h.fake().adapter("process.binaryInstall", move |args| {
        r.lock().unwrap().push(args[0].clone());
        Ok(json!({"install": {"state": "resolving"}}))
    });
    h.fake().adapter("process.binaryStatus", |_| Ok(json!({"version": "1.19.33"})));
    h.h.plugin.source_for = |_| Some("192.168.1.1".parse().unwrap());
    h.fake().adapter("net.link.list", |_| Ok(json!([{"name": "br-lan", "ifindex": 3, "kind": "bridge", "up": true, "addresses": ["192.168.1.1/24"]}])));
    h.apply();
    let last = || requests.lock().unwrap().last().cloned().unwrap();
    let proxy = "http://192.168.1.2:7890";
    h.act("core_install", json!({"driver": "mihomo", "proxy": proxy, "proxy_username": "someone", "proxy_password": "hidden"}));
    assert_eq!((last()["proxy"].as_str(), last()["proxy_username"].as_str(), last()["proxy_password"].as_str()), (Some(proxy), Some("someone"), Some("hidden")));
    assert_eq!(last()["interface"], "br-lan", "the proxy is on the LAN");
    let status = h.act("core_status", json!({"driver": "xray"}));
    assert_eq!(status["download_proxy"], json!({"proxy": proxy, "proxy_username": "someone", "has_proxy_password": true}));
    assert!(!status.to_string().contains("hidden"));
    // The password is kept, also on the way through an exit.
    h.act("core_install", json!({"driver": "sing_box", "proxy": proxy, "proxy_username": "someone", "via_exit": "default"}));
    assert_eq!((last()["proxy_password"].as_str(), last()["interface"].clone()), (Some("hidden"), h.lease()["plan"]["local"].clone()));
    // A caller that knows nothing of proxies downloads directly and leaves
    // the saved one alone; an empty one forgets it.
    h.act("core_install", json!({"driver": "mihomo"}));
    assert!(last()["proxy"].is_null());
    assert_eq!(h.act("core_status", json!({"driver": "mihomo"}))["download_proxy"]["proxy"], proxy);
    h.act("core_install", json!({"driver": "mihomo", "proxy": ""}));
    assert!(last()["proxy"].is_null());
    assert!(h.act("core_status", json!({"driver": "mihomo"}))["download_proxy"].is_null());
    let count = requests.lock().unwrap().len();
    assert!(h.act_err("core_install", json!({"driver": "mihomo", "proxy": "192.168.1.2:7890"})).contains("proxy_invalid"));
    assert_eq!(requests.lock().unwrap().len(), count);
}

#[test]
fn vpn_refuses_proxies_on_hosts_that_would_ignore_them() {
    let mut h = vpn_with("mihomo", json!({}), Opts { features: Some(vec!["control.files.v1"]), ..Opts::default() });
    for (action, payload) in [
        ("sub_save", json!({"key": "s", "url": "https://sub.example.com/x", "proxy": "http://192.168.1.2:1"})),
        ("ruleset_source_save", json!({"name": "cn.yaml", "url": "https://rules.example/cn.yaml", "proxy": "http://192.168.1.2:1"})),
        ("core_install", json!({"driver": "mihomo", "proxy": "http://192.168.1.2:1"})),
    ] {
        assert!(h.act_err(action, payload).contains("proxy_unsupported"), "{action}");
    }
    assert!(h.fake().records("subscriptions").is_empty());
}

#[test]
fn vpn_downloads_cores_through_an_applied_exit() {
    for supported in [false, true] {
        let features = if supported { vec!["control.process_binaries.interface.v1"] } else { vec![] };
        let mut h = vpn_with("mihomo", json!({}), Opts { features: Some(features), host_info: json!({"os": "linux", "arch": "amd64"}), ..Opts::default() });
        let requests = Arc::new(Mutex::new(Vec::new()));
        let r = requests.clone();
        h.fake().adapter("process.binaryInstall", move |args| {
            r.lock().unwrap().push(args[0].clone());
            Ok(json!({"install": {"state": "resolving"}}))
        });
        h.apply();
        let local = js::string(&h.lease()["plan"]["local"]);
        assert!(!local.is_empty());
        if !supported {
            assert!(h.act_err("core_install", json!({"driver": "mihomo", "via_exit": "default"})).contains("via_exit_unsupported"));
            continue;
        }
        h.act("core_install", json!({"driver": "sing_box", "via_exit": "default"}));
        let request = requests.lock().unwrap()[0].clone();
        assert_eq!(request["interface"], json!(local));
        assert!(request["source_ip"].is_null() || js::string(&request["source_ip"]).parse::<std::net::IpAddr>().is_ok(), "{request}");
        assert!(h.act_err("core_install", json!({"driver": "mihomo", "via_exit": "other"})).contains("via_exit_unavailable"));
        // Without via_exit the host's routes carry the download.
        h.act("core_install", json!({"driver": "mihomo"}));
        assert!(requests.lock().unwrap()[1]["interface"].is_null());
    }
}
