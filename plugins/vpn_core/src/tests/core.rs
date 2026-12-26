//! Listeners, overlays, native configurations, the service role, the
//! control API and the core check (DESIGN-V2.md §2.2, §2.3).

use super::*;
use crate::{coreconf, inbounds};

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBcert\n-----END CERTIFICATE-----";
const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIIEkey-material\n-----END PRIVATE KEY-----";

fn reality_key() -> String {
    "r".repeat(43)
}

fn norm(raw: Value, old: Value, driver: &str) -> Result<Vec<Value>, String> {
    inbounds::normalize(&raw, &old, driver).map_err(|e| e.to_string())
}

fn every_listener() -> Value {
    json!([
        {"type": "socks", "port": 1080, "listen": "0.0.0.0", "users": [{"name": "alice", "password": "socks-secret"}]},
        {"type": "mixed", "port": 7890, "listen": "127.0.0.1"},
        {"type": "shadowsocks", "port": 8388, "method": "2022-blake3-aes-128-gcm", "password": "c3MtcHJpdmF0ZS1rZXk="},
        {"type": "vless", "tag": "vless-reality", "port": 443, "users": [{"name": "bob", "uuid": UUID, "flow": "xtls-rprx-vision"}],
            "tls": {"mode": "reality", "server_name": "www.example.com", "private_key": reality_key(), "short_ids": ["0123abcd"]}},
        {"type": "trojan", "port": 8443, "users": [{"name": "carol", "password": "trojan-secret"}],
            "tls": {"mode": "tls", "server_name": "proxy.example.com", "certificate": CERT, "key": KEY}, "transport": {"type": "ws", "path": "/ws"}},
    ])
}

#[test]
fn listeners_are_validated_and_keep_saved_credentials() {
    // An open proxy may only listen where no one outside can reach it.
    let open = |listen: &str| norm(json!([{"type": "socks", "port": 1080, "listen": listen}]), Value::Null, "mihomo");
    assert!(open("0.0.0.0").unwrap_err().contains("inbound_open_proxy"));
    assert!(open("::").unwrap_err().contains("inbound_open_proxy"));
    assert!(open("203.0.113.1").unwrap_err().contains("inbound_open_proxy"));
    for private in ["127.0.0.1", "192.168.1.1", "10.0.0.1", "fd00::1"] {
        assert_eq!(open(private).unwrap().len(), 1, "{private}");
    }
    let first = norm(every_listener(), Value::Null, "sing_box").unwrap();
    assert_eq!(first.len(), 5);
    assert_eq!(first[2]["udp"], true);
    // Blank credentials keep the saved ones of the same listener and user.
    let mut blank = every_listener();
    blank[0]["users"][0]["password"] = json!("");
    blank[2]["password"] = json!("");
    blank[3]["users"][0]["uuid"] = json!("");
    blank[3]["tls"]["private_key"] = json!("");
    blank[4]["tls"]["key"] = json!("");
    let again = norm(blank.clone(), json!(first), "sing_box").unwrap();
    assert_eq!(again, first);
    // Without a saved listener they are required.
    assert!(norm(blank, Value::Null, "sing_box").is_err());
    // The page never sees a credential.
    let public = json!(inbounds::redact(&first)).to_string();
    for secret in ["socks-secret", "c3MtcHJpdmF0ZS1rZXk=", UUID, &reality_key(), "key-material", "trojan-secret"] {
        assert!(!public.contains(secret), "{secret}");
    }
    assert!(public.contains("\"has_password\":true") && public.contains("\"has_uuid\":true") && public.contains("\"has_private_key\":true"));
    let bad = |item: Value, driver: &str| norm(json!([item]), Value::Null, driver).unwrap_err();
    assert!(bad(json!({"type": "trojan", "port": 1, "users": [{"password": "x"}]}), "mihomo").contains("needs TLS"));
    assert!(bad(json!({"type": "tuic", "port": 1}), "xray").contains("inbound_unsupported"));
    assert!(bad(json!({"type": "wireguard", "port": 1}), "mihomo").contains("inbound_unsupported"));
    assert!(bad(json!({"type": "http", "port": 39095, "listen": "127.0.0.1"}), "mihomo").contains("reserved"));
    assert!(bad(json!({"type": "vless", "port": 1, "users": [{"uuid": UUID, "flow": "xtls-rprx-vision"}]}), "mihomo").contains("vision"));
    assert!(bad(json!({"type": "vless", "port": 1, "users": [{"uuid": UUID}], "tls": {"mode": "reality", "server_name": "a.example", "private_key": reality_key()},
        "transport": {"type": "ws"}}), "sing_box").contains("REALITY"));
    let twice = norm(json!([{"type": "mixed", "port": 7890, "listen": "127.0.0.1"}, {"type": "http", "port": 7890, "listen": "127.0.0.1"}]), Value::Null, "mihomo");
    assert!(twice.unwrap_err().contains("inbound_port_conflict"));
    // TCP and UDP listeners may share a number.
    let shared = json!([{"type": "http", "port": 443, "listen": "127.0.0.1"},
        {"type": "hysteria2", "port": 443, "users": [{"password": "h"}], "tls": {"mode": "tls", "certificate": CERT, "key": KEY}}]);
    assert_eq!(norm(shared, Value::Null, "sing_box").unwrap().len(), 2);
}

#[test]
fn listeners_are_written_in_each_core_s_own_form() {
    let list = norm(every_listener(), Value::Null, "sing_box").unwrap();
    let m = inbounds::mihomo(&list);
    assert_eq!(m[0], json!({"name": "socks-in-1", "type": "socks", "listen": "0.0.0.0", "port": 1080, "udp": true,
        "users": [{"username": "alice", "password": "socks-secret"}]}));
    assert!(m[1].get("users").is_none());
    assert_eq!(m[2]["cipher"], "2022-blake3-aes-128-gcm");
    assert_eq!(m[3]["users"][0], json!({"username": "bob", "uuid": UUID, "flow": "xtls-rprx-vision"}));
    assert_eq!(m[3]["reality-config"]["dest"], "www.example.com:443");
    assert_eq!(m[3]["reality-config"]["server-names"], json!(["www.example.com"]));
    assert_eq!(m[4]["ws-path"], "/ws");
    assert_eq!(m[4]["certificate"], CERT);

    let (ins, eps) = inbounds::sing_box(&list);
    assert!(eps.is_empty());
    assert_eq!(ins[0]["listen_port"], 1080);
    assert_eq!(ins[3]["tls"]["reality"]["handshake"], json!({"server": "www.example.com", "server_port": 443}));
    assert_eq!(ins[3]["users"][0]["flow"], "xtls-rprx-vision");
    assert_eq!(ins[4]["transport"], json!({"type": "ws", "path": "/ws"}));
    assert_eq!(ins[4]["tls"]["key"], KEY);

    let wg = norm(json!([{"type": "wireguard", "port": 51820, "wireguard": {"private_key": private(), "address": ["10.66.0.1/24"],
        "peers": [{"name": "phone", "public_key": public(), "allowed_ips": ["10.66.0.2/32"]}]}}]), Value::Null, "sing_box").unwrap();
    let (ins, eps) = inbounds::sing_box(&wg);
    assert!(ins.is_empty());
    assert_eq!(eps[0]["system"], false);
    assert_eq!(eps[0]["listen_port"], 51820);
    assert_eq!(eps[0]["peers"][0]["allowed_ips"], json!(["10.66.0.2/32"]));

    let x = inbounds::xray(&norm(json!([every_listener()[0], every_listener()[3], every_listener()[4], every_listener()[1]]), Value::Null, "xray").unwrap());
    // Xray's mixed inbound is its SOCKS server, which also answers HTTP.
    assert_eq!(x[3]["protocol"], "mixed");
    assert_eq!(x[3]["settings"], json!({"udp": true, "auth": "noauth"}));
    assert_eq!(x[0]["settings"]["accounts"], json!([{"user": "alice", "pass": "socks-secret"}]));
    assert_eq!(x[0]["settings"]["auth"], "password");
    assert_eq!(x[1]["settings"]["decryption"], "none");
    assert_eq!(x[1]["streamSettings"]["security"], "reality");
    assert_eq!(x[1]["streamSettings"]["realitySettings"]["target"], "www.example.com:443");
    assert_eq!(x[2]["streamSettings"]["network"], "ws");
    assert_eq!(x[2]["streamSettings"]["tlsSettings"]["certificates"][0]["key"], json!(KEY.lines().collect::<Vec<_>>()));
}

#[test]
fn overlays_put_user_entries_first() {
    let mut base = json!({"rules": ["MATCH,veer-node"], "dns": {"enable": true, "nameserver": ["1.1.1.1"]}, "mode": "rule"});
    coreconf::merge(&mut base, &json!({"rules": ["DOMAIN,example.org,DIRECT"], "dns": {"nameserver": ["9.9.9.9"], "ipv6": false}, "mode": "global"}));
    assert_eq!(base["rules"], json!(["DOMAIN,example.org,DIRECT", "MATCH,veer-node"]));
    assert_eq!(base["dns"], json!({"enable": true, "nameserver": ["9.9.9.9", "1.1.1.1"], "ipv6": false}));
    assert_eq!(base["mode"], "global");
    assert!(coreconf::overlay("[1]").is_err());
    assert!(coreconf::overlay("  ").unwrap().is_none());
}

fn import(h: &mut Env, driver: &str, extra: Value) -> Value {
    let source = format!("ss://{}@192.0.2.2:8388#node", b64url(b"aes-128-gcm:private-password"));
    h.act("set_core_config", merge(json!({"format": "links", "driver": driver, "value": source}), extra))
}

#[test]
fn an_exit_keeps_its_listeners_and_overlay_and_veer_keeps_its_keys() {
    let mut h = vpn("mihomo");
    let overlay = json!({"rules": ["DOMAIN,example.org,DIRECT"], "external-controller": "0.0.0.0:9090", "secret": "mine",
        "tun": {"auto-route": true}, "dns": {"listen": "0.0.0.0:1053"}}).to_string();
    let form = import(&mut h, "mihomo", json!({"inbounds": [{"type": "mixed", "port": 7890, "listen": "192.168.1.1"}], "overlay": overlay}));
    assert_eq!(form["form"]["inbounds"][0]["port"], 7890);
    assert!(form["form"]["overlay_bytes"].as_u64().unwrap() > 0);
    h.apply();
    let config = spec_config(h.specs().last().unwrap());
    assert_eq!(config["rules"][0], "DOMAIN,example.org,DIRECT");
    assert_eq!(js::array(&config["rules"]).last().unwrap(), "MATCH,veer-node");
    assert_eq!(config["listeners"][0]["port"], 7890);
    assert_eq!(config["dns"]["listen"], "0.0.0.0:1053");
    assert_eq!(config["tun"]["auto-route"], false);
    assert_eq!(config["interface-name"], "eth0");
    assert_eq!(config["external-controller"], "127.0.0.1:39090");
    let secret = h.secret("ctl_default").unwrap();
    assert_eq!(secret.len(), 32);
    assert_eq!(config["secret"], json!(secret));
    assert_eq!(h.lease()["controller_port"], 39090);
    // Saving the listeners again keeps the nodes; an invalid overlay changes nothing.
    let saved = h.secret("core_default").unwrap();
    assert!(h.act_err("set_core_config", json!({"format": "links", "driver": "mihomo", "value": "", "overlay": "[]"})).contains("core_config_invalid"));
    assert_eq!(h.secret("core_default").unwrap(), saved);
    h.act("set_core_config", json!({"format": "links", "driver": "mihomo", "value": "", "inbounds": []}));
    let stored: Value = serde_json::from_str(&h.secret("core_default").unwrap()).unwrap();
    assert!(stored.get("inbounds").is_none());
    assert_eq!(stored["overlay"], json!(overlay));
    assert!(js::string(&stored["links"]).starts_with("ss://"));

    let mut h = vpn("sing_box");
    let overlay = json!({"route": {"rules": [{"domain": ["example.org"], "outbound": "direct"}]},
        "experimental": {"clash_api": {"external_controller": "0.0.0.0:9090"}, "cache_file": {"enabled": true}},
        "inbounds": [{"type": "tun", "tag": "mine", "auto_route": true}]}).to_string();
    import(&mut h, "sing_box", json!({"inbounds": [{"type": "socks", "port": 1080, "listen": "127.0.0.1"}], "overlay": overlay}));
    h.apply();
    let config = spec_config(h.specs().last().unwrap());
    let ins = js::array(&config["inbounds"]);
    assert_eq!(ins.iter().filter(|i| i["type"] == "tun").count(), 1);
    assert_eq!(ins[0]["tag"], "veer-vpn");
    assert!(ins.iter().any(|i| i["type"] == "socks" && i["listen_port"] == 1080));
    assert_eq!(config["route"]["rules"][0]["domain"], json!(["example.org"]));
    assert_eq!(config["route"]["default_interface"], "eth0");
    assert_eq!(config["experimental"]["cache_file"]["enabled"], true);
    assert_eq!(config["experimental"]["clash_api"], json!({"external_controller": "127.0.0.1:39090", "secret": h.secret("ctl_default").unwrap()}));
}

#[test]
fn native_mihomo_yaml_passes_through_except_veer_s_blocks() {
    let yaml = "# my router\nmixed-port: 7890\nallow-lan: true\nexternal-controller: 0.0.0.0:9090\nsecret: \"mine\"\n\
        anchors: &base\n  type: ss\ntun:\n  enable: true\n  auto-route: true\n  dns-hijack:\n    - any:53\n    - \"tcp://any:53\"\n\
        proxies:\n  - <<: *base\n    name: a\n    server: 192.0.2.1\n    port: 8388\nrules:\n  - MATCH,a\n";
    let mut h = vpn("mihomo");
    h.act("set_core_config", json!({"value": yaml}));
    assert_eq!(h.act("core_form", json!({}))["mode"], "native");
    h.apply();
    let text = js::string(&h.specs().last().unwrap()["config"]);
    assert!(text.starts_with("# my router\nmixed-port: 7890\nallow-lan: true\n"), "{text}");
    assert!(text.contains("anchors: &base\n") && text.contains("  - <<: *base\n") && text.contains("rules:\n  - MATCH,a\n"));
    assert!(!text.contains("0.0.0.0:9090") && !text.contains("mine"));
    assert_eq!(text.lines().filter(|l| l.starts_with("tun:")).count(), 1);
    let line = |key: &str| -> Value {
        let l = text.lines().find(|l| l.starts_with(&format!("{key}: "))).unwrap_or_else(|| panic!("{key} in {text}"));
        serde_json::from_str(&l[key.len() + 2..]).unwrap()
    };
    assert_eq!(line("external-controller"), "127.0.0.1:39090");
    assert_eq!(line("secret"), json!(h.secret("ctl_default").unwrap()));
    assert_eq!(line("interface-name"), "eth0");
    assert_eq!(line("find-process-mode"), "off");
    let tun = line("tun");
    assert_eq!(tun["device"], "vtundefault");
    assert_eq!(tun["auto-route"], false);
    assert_eq!(tun["dns-hijack"], json!(["any:53", "tcp://any:53"]));
    // YAML is Mihomo's only.
    let mut s = vpn("sing_box");
    assert!(s.act_err("set_core_config", json!({"value": yaml})).contains("JSON object"));
    assert!(h.act_err("set_core_config", json!({"value": "just words"})).contains("core_config_invalid"));
    assert!(h.act_err("set_core_config", json!({"value": "a: 1\n---\nb: 2\n"})).contains("single YAML document"));
}

fn service(driver: &str) -> Env {
    vpn_with(driver, json!({"role": "service", "slot": null, "addresses": null, "upstream_interface": null}), Opts::default())
}

#[test]
fn a_service_runs_listeners_without_a_wan() {
    let mut h = service("sing_box");
    h.act("set_core_config", json!({"format": "links", "driver": "sing_box", "value": "", "inbounds": [{"type": "socks", "port": 1080, "listen": "127.0.0.1"}]}));
    let form = h.act("core_form", json!({}));
    assert_eq!(form["nodes"], json!([]));
    let result = h.apply();
    assert_eq!(result["phase"], "applied");
    assert_eq!(result["role"], "service");
    let config = spec_config(h.specs().last().unwrap());
    assert_eq!(config["inbounds"], json!([{"type": "socks", "tag": "socks-in-1", "listen": "127.0.0.1", "listen_port": 1080}]));
    assert_eq!(config["route"]["final"], "direct");
    assert!(config["route"].get("default_interface").is_none());
    assert_eq!(config["experimental"]["clash_api"]["external_controller"], "127.0.0.1:39090");
    // No WAN, adapter or steering target.
    assert!(h.services().is_empty());
    assert!(h.session("vpn_default").is_null());
    assert_eq!(h.map_size(), 0);
    assert!(js::array(&h.binding("tunnel-links")["data"]["interfaces"]).is_empty());
    assert!(h.fake().record("egress_target_plans", "default").is_none());
    let timers = h.timers();
    assert!(timers.contains_key("tunnel_repair") && !timers.contains_key("tunnel_maps"), "{timers:?}");
    assert_eq!(h.act("inspect", json!({}))["process"]["state"], "running");
    // The supervisor lost the core: repair starts the applied configuration again.
    let applied = h.specs().last().unwrap()["config"].clone();
    h.st().procs.clear();
    h.repair();
    assert_eq!(h.proc("default")["state"], "running");
    assert_eq!(h.specs().last().unwrap()["config"], applied);
    assert_eq!(h.status("default")["phase"], "applied");
    // A service opens no TUN, and an exit's TUN is not a service's.
    h.act("set_core_config", json!({"value": json!({"inbounds": [{"type": "tun", "tag": "t"}]}).to_string()}));
    assert!(h.apply_err().contains("cannot open a TUN"));
    h.act("teardown", json!({}));
    assert!(h.proc("default").is_null());
    assert!(h.lease().is_null());
    assert!(h.secret("ctl_default").is_none() && h.secret("active_default").is_none());
    assert_eq!(h.status("default")["phase"], "down");
}

#[test]
fn a_service_binds_only_a_physical_uplink() {
    let mut h = vpn_with("mihomo", json!({"role": "service", "slot": null, "addresses": null, "upstream_interface": "veervpn1"}), Opts::default());
    assert!(h.apply_err().contains("upstream_invalid"));
    let mut h = vpn_with("mihomo", json!({"role": "service", "slot": null, "addresses": null}), Opts::default());
    h.apply();
    let text = js::string(&h.specs().last().unwrap()["config"]);
    let config: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(config["tun"], json!({"enable": false}));
    assert_eq!(config["interface-name"], "eth0");
    assert_eq!(config["proxies"][0]["password"], "sensitive-core-password");
    // The role and driver change only through a teardown.
    h.set_profile("default", json!({"driver": "mihomo", "slot": 1, "mtu": 1420, "addresses": ["10.78.0.1/32"], "upstream_interface": "eth0"}), true);
    assert!(h.apply_err().contains("teardown_required"));
}

fn api(h: &mut Env, id: &str, payload: Value, read_only: bool) -> Result<Value, String> {
    let runtime = if id == "core_api" { "runtime_query" } else { "runtime_apply" };
    let ctx = json!({"kind": "action", "action": {"id": id, "runtime_update": runtime}, "payload": payload, "request": {"source": "api", "read_only": read_only}});
    match h.h.run(MsgKind::Action, "onAction", ctx).map_err(|e| e.to_string())? {
        Outcome::Value(v) => Ok(v),
        _ => Ok(Value::Null),
    }
}

fn serve_api(h: &Env) {
    let s = h.w.clone();
    h.fake().adapter("net.http.request", move |args| {
        let mut st = s.lock().unwrap();
        st.api_calls.push(args[0].clone());
        if st.api_reply.is_null() {
            return Ok(json!({"status_code": 200, "bytes": 13, "body_text": "{\"proxies\":{}}"}));
        }
        Ok(st.api_reply.clone())
    });
}

#[test]
fn the_control_api_is_whitelisted_proxied_and_honours_read_only() {
    let other = json!({"driver": "sing_box", "slot": 2, "mtu": 1420, "addresses": ["10.78.0.2/32"], "upstream_interface": "eth0"});
    let opts = Opts {
        secrets: vec![("core_home".into(), core_config("sing_box"))],
        resources: json!({"profiles": {"home": {"data": other}}}),
        ..Opts::default()
    };
    let mut h = vpn_with("mihomo", json!({}), opts);
    h.apply();
    h.act("apply", json!({"key": "home"}));
    assert_eq!(h.lease()["controller_port"], 39090);
    assert_eq!(h.kv("lease_home")["controller_port"], 39091);
    serve_api(&h);
    let secret = h.secret("ctl_default").unwrap();
    let out = api(&mut h, "core_api", json!({"path": "proxies"}), true).unwrap();
    assert_eq!(out, json!({"status": 200, "data": {"proxies": {}}, "truncated": false}));
    let call = h.st().api_calls.last().unwrap().clone();
    assert_eq!(call["interface"], "lo");
    assert_eq!(call["url"], "http://127.0.0.1:39090/proxies");
    assert_eq!(call["method"], "GET");
    assert_eq!(call["headers"]["Authorization"], json!(format!("Bearer {secret}")));
    // Delay tests are reads, with an encoded node name and bounded query.
    api(&mut h, "core_api", json!({"path": ["proxies", "节点 A/1", "delay"], "query": {"url": "https://cp.example/204", "timeout": "3000"}}), true).unwrap();
    let url = js::string(&h.st().api_calls.last().unwrap()["url"]);
    assert!(url.starts_with("http://127.0.0.1:39090/proxies/%E8%8A%82%E7%82%B9%20A%2F1/delay?"), "{url}");
    assert!(url.contains("timeout=3000") && url.contains("url=https%3A%2F%2Fcp.example%2F204"), "{url}");
    let calls = h.st().api_calls.len();
    for (id, payload, read_only, code) in [
        ("core_api", json!({"path": "logs"}), false, "core_api_denied"),
        ("core_api", json!({"path": "configs", "method": "PATCH"}), false, "core_api_denied"),
        ("core_api", json!({"path": "proxies/GLOBAL", "method": "PUT", "body": {"name": "node"}}), false, "core_api_denied"),
        ("core_api_call", json!({"path": "connections", "method": "DELETE"}), true, "read_only"),
        ("core_api_call", json!({"path": "proxies/GLOBAL", "method": "PUT", "body": {"name": "node"}}), true, "read_only"),
        ("core_api", json!({"path": ["proxies", "a", "delay"], "query": {"secret": "x"}}), false, "core_api_denied"),
        ("core_api", json!({"path": "../configs"}), false, "core_api_denied"),
    ] {
        let err = api(&mut h, id, payload.clone(), read_only).unwrap_err();
        assert!(err.contains(code), "{id} {payload}: {err}");
    }
    assert_eq!(h.st().api_calls.len(), calls);
    // Read-only still allows reads and delay tests through the apply action.
    api(&mut h, "core_api_call", json!({"path": "group/auto/delay", "query": {"url": "https://cp.example/204", "timeout": "2000"}}), true).unwrap();
    api(&mut h, "core_api_call", json!({"path": "proxies/GLOBAL", "method": "PUT", "body": {"name": "node"}}), false).unwrap();
    let call = h.st().api_calls.last().unwrap().clone();
    assert_eq!(call["method"], "PUT");
    assert_eq!(call["body_text"], "{\"name\":\"node\"}");
    api(&mut h, "core_api_call", json!({"path": "connections/abc", "method": "DELETE"}), false).unwrap();
    // A response past the bound is reported, not cut into invalid JSON.
    // The host returns no result for an apply action, so a refused change is an error.
    h.st().api_reply = json!({"status_code": 400, "bytes": 30, "body_text": "{\"message\":\"Selector update error: not found\"}"});
    let err = api(&mut h, "core_api_call", json!({"path": "proxies/GLOBAL", "method": "PUT", "body": {"name": "gone"}}), false).unwrap_err();
    assert!(err.contains("core_api_failed") && err.contains("HTTP 400: Selector update error: not found"), "{err}");
    assert_eq!(api(&mut h, "core_api", json!({"path": "proxies/gone"}), false).unwrap()["status"], 400);
    // Lists are read whole (MiB) and paged for the page.
    let many: Vec<Value> = (0..5000).map(|i| json!({"id": format!("c{i}"), "upload": i, "download": 1, "chains": ["n"], "metadata": {"host": format!("h{i}.example")}})).collect();
    let body = json!({"uploadTotal": 5, "downloadTotal": 6, "connections": many}).to_string();
    h.st().api_reply = json!({"status_code": 200, "bytes": body.len(), "body_text": body});
    let out = api(&mut h, "core_api", json!({"path": "connections", "limit": 20, "filter": "h49", "sort": "traffic"}), false).unwrap();
    assert_eq!(out["truncated"], false);
    assert_eq!((out["data"]["total"].clone(), out["data"]["matched"].clone(), out["data"]["uploadTotal"].clone()), (json!(5000), json!(111), json!(5)));
    assert_eq!(out["data"]["connections"][0]["id"], "c4999");
    assert_eq!(out["data"]["connections"].as_array().unwrap().len(), 20);
    let call = h.st().api_calls.last().unwrap().clone();
    assert_eq!(call["response_body"], "text");
    assert!(call["max_response_bytes"].as_i64().unwrap() >= 4 << 20, "{call}");
    h.st().api_reply = Value::Null;
    for (host_error, code) in [
        ("HTTP response body exceeds 8388608 bytes", "core_api_too_large"),
        ("GET \"http://127.0.0.1:39090/connections\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)", "core_api_timeout"),
        ("read: connection reset by peer", "core_api_unreachable"),
        ("HTTP destination is outside declared remote_cidrs", "core_api_failed"),
    ] {
        let text = host_error.to_string();
        h.fake().adapter("net.http.request", move |_| Err(text.clone()));
        let err = api(&mut h, "core_api", json!({"path": "connections"}), false).unwrap_err();
        assert!(err.contains(code), "{host_error}: {err}");
    }
    assert!(api(&mut h, "core_api", json!({"path": "connections"}), false).unwrap_err().contains("outside declared remote_cidrs"), "an unclassified failure keeps its cause");
    assert!(api(&mut h, "core_api", json!({"path": "connections", "limit": 9999}), false).unwrap_err().contains("core_api_denied"));
    serve_api(&h);
    // The second exit talks to its own port and secret.
    api(&mut h, "core_api", json!({"key": "home", "path": "version"}), false).unwrap();
    let call = h.st().api_calls.last().unwrap().clone();
    assert_eq!(call["url"], "http://127.0.0.1:39091/version");
    assert_ne!(call["headers"]["Authorization"], json!(format!("Bearer {secret}")));
    // Recovery restarts the stored configuration: same port and secret.
    h.reconcile();
    assert_eq!(h.secret("ctl_default").unwrap(), secret);
    assert_eq!(h.lease()["controller_port"], 39090);
    // An explicit apply issues a new secret on the same port.
    h.apply();
    let renewed = h.secret("ctl_default").unwrap();
    assert_ne!(renewed, secret);
    assert_eq!(spec_config(h.specs().last().unwrap())["secret"], json!(renewed));
    assert_eq!(h.lease()["controller_port"], 39090);
    // A failing core answers without echoing the request.
    h.fake().adapter("net.http.request", |_| Err(format!("connect: connection refused (Bearer {})", "x".repeat(32))));
    let err = api(&mut h, "core_api", json!({"path": "version"}), false).unwrap_err();
    assert!(err.contains("core_api_unreachable") && err.contains("not listening") && !err.contains("Bearer"), "{err}");
    let echoed = format!("proxy said Bearer {renewed}");
    h.fake().adapter("net.http.request", move |_| Err(echoed.clone()));
    let err = api(&mut h, "core_api", json!({"path": "version"}), false).unwrap_err();
    assert!(err.contains("core_api_failed") && !err.contains(&renewed), "{err}");
}

#[test]
fn a_core_without_a_controller_has_no_control_api() {
    let mut h = vpn_with("sing_box", json!({"controller": false}), Opts::default());
    h.apply();
    let config = spec_config(h.specs().last().unwrap());
    assert!(config.get("experimental").is_none());
    assert!(h.lease()["controller_port"].is_null());
    assert!(h.secret("ctl_default").is_none());
    serve_api(&h);
    assert!(api(&mut h, "core_api", json!({"path": "version"}), false).unwrap_err().contains("core_api_unavailable"));
    // A 0.14 lease has no port either until it is applied again.
    let mut h = vpn("mihomo");
    h.apply();
    let mut lease = h.lease();
    lease["controller_port"] = Value::Null;
    h.kv_set("lease_default", lease);
    serve_api(&h);
    assert!(api(&mut h, "core_api", json!({"path": "version"}), false).unwrap_err().contains("apply the profile again"));
}

#[test]
fn the_core_check_runs_on_the_configuration_an_apply_would_start() {
    for driver in ["mihomo", "sing_box"] {
        let mut h = vpn(driver);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let r = requests.clone();
        let key = private();
        h.fake().adapter("process.exec", move |args| {
            r.lock().unwrap().push(args[0].clone());
            Ok(json!({"exit_code": 1, "stdout": "configuration file /dev/stdin test failed\n",
                "stderr": format!("time=\"x\" level=error msg=\"parse config error: proxy 0: invalid key {key}\"\n")}))
        });
        let out = h.act("core_check", json!({}));
        assert_eq!(out["checked"], true);
        assert_eq!(out["ok"], false);
        let message = js::string(&out["message"]);
        assert!(message.contains("parse config error") && message.contains("[redacted]") && !message.contains(&private()), "{message}");
        let request = requests.lock().unwrap()[0].clone();
        let args = args_of(&request);
        if driver == "mihomo" {
            assert_eq!(args, ["-t", "-d", "/tmp/veer-vpn-check", "-f", "/dev/stdin"]);
        } else {
            assert_eq!(args, ["check", "-c", "stdin"]);
        }
        let stdin = js::string(&request["stdin"]);
        assert!(stdin.contains("127.0.0.1:39090") && stdin.contains("vtundefault"));
        // The check neither starts a core nor issues a control API secret.
        assert!(h.specs().is_empty());
        assert!(h.secret("ctl_default").is_none());
    }
    let big = json!({"outbounds": [{"type": "direct", "tag": "direct", "domain_strategy": "", "x": "a".repeat(70 * 1024)}]}).to_string();
    let opts = Opts { secrets: vec![], ..Opts::default() };
    let mut h = vpn_with("sing_box", json!({}), opts);
    h.st().secrets.insert("core_default".into(), big);
    assert_eq!(h.act("core_check", json!({}))["reason"], "too_large");
}

#[test]
fn xray_cores_get_veer_s_tun_and_bound_outbounds() {
    let native = json!({
        "api": {"tag": "api", "services": ["StatsService"]},
        "inbounds": [{"protocol": "tun", "settings": {"name": "mine", "autoSystemRoutingTable": ["vpn"]}},
            {"tag": "api", "protocol": "dokodemo-door", "listen": "127.0.0.1", "port": 10085},
            {"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080}],
        "outbounds": [{"protocol": "vless", "tag": "front"}, {"protocol": "vless", "tag": "exit", "streamSettings": {"sockopt": {"dialerProxy": "front"}}},
            {"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}],
    });
    let p = json!({"driver": "xray", "slot": 3, "interface": "vtunx", "mtu": 1420, "upstream_interface": "eth0", "core_path": "/usr/local/bin/xray"});
    let spec = drivers::build(&p, Some(&native.to_string()), None).unwrap();
    // Xray reads only a config file with a known extension.
    assert_eq!(spec["args"], json!(["run", "-format", "json", "-c", "{config.json}"]));
    let config = spec_config(&spec);
    assert!(config.get("api").is_none());
    let ins = js::array(&config["inbounds"]);
    assert_eq!(ins.len(), 2);
    assert_eq!(ins[0], json!({"tag": "veer-vpn", "protocol": "tun", "settings": {"name": "vtunx", "mtu": 1420, "gateway": ["198.18.3.1/30", "fdfe:dcba:9876:3::1/126"], "autoOutboundsInterface": "eth0"}}));
    assert_eq!(ins[1]["tag"], "socks");
    let outs = js::array(&config["outbounds"]);
    assert_eq!(outs[0]["streamSettings"]["sockopt"]["interface"], "eth0");
    assert!(outs[1]["streamSettings"]["sockopt"].get("interface").is_none());
    assert_eq!(outs[2]["streamSettings"]["sockopt"]["interface"], "eth0");
    assert!(outs[3].get("streamSettings").is_none());
    // "tunnel" is the newer name of dokodemo-door.
    let mut renamed = native.clone();
    renamed["inbounds"][1]["protocol"] = json!("tunnel");
    assert_eq!(spec_config(&drivers::build(&p, Some(&renamed.to_string()), None).unwrap()), config);
    let service = json!({"driver": "xray", "role": "service", "upstream_interface": "", "core_path": "/usr/local/bin/xray"});
    assert!(drivers::build(&service, Some(&native.to_string()), None).unwrap_err().to_string().contains("cannot open a TUN"));
    assert!(drivers::command("xray", &json!("/opt/bin/sing-box")).is_err());
}

#[test]
fn v30_persistent_work_dir_and_v31_incremental_logs_cursor() {
    let make_opts = || Opts {
        features: Some(vec!["control.process.work_dir.v1", "control.process.logs_cursor.v1"]),
        ..Opts::default()
    };
    // 1. Mihomo gets -d {work_dir} and work_dir: true
    let mut hm = vpn_with("mihomo", json!({}), make_opts());
    let cleared = Arc::new(Mutex::new(Vec::<String>::new()));
    let c1 = cleared.clone();
    hm.fake().adapter("process.clearWorkDir", move |args| {
        c1.lock().unwrap().push(js::string(&args[0]));
        Ok(json!({"id": args[0], "bytes": 4096}))
    });
    hm.apply();
    let spec = hm.specs().last().unwrap().clone();
    assert_eq!(spec["work_dir"], json!(true));
    assert_eq!(spec["args"], json!(["-d", "{work_dir}", "-f", "{config}"]));

    // 2. sing-box gets -D {work_dir} and work_dir: true
    let mut hsb = vpn_with("sing_box", json!({}), make_opts());
    hsb.apply();
    let sb_spec = hsb.specs().last().unwrap().clone();
    assert_eq!(sb_spec["work_dir"], json!(true));
    assert_eq!(sb_spec["args"], json!(["run", "-c", "{config}", "-D", "{work_dir}"]));

    // 3. v31 process.logs incremental cursor forwarding & reset handling
    let log_calls = Arc::new(Mutex::new(Vec::<Value>::new()));
    let lc = log_calls.clone();
    hm.fake().adapter("process.logs", move |args| {
        lc.lock().unwrap().push(Value::Array(args.to_vec()));
        if args.len() == 1 {
            Ok(json!({"stdout": "line1\n", "stderr": "", "next": "cur-1", "truncated": false, "reset": false}))
        } else if args[1]["since"] == "cur-1" {
            Ok(json!({"stdout": "line2\n", "stderr": "warn\n", "next": "cur-2", "truncated": false, "reset": false}))
        } else {
            Ok(json!({"stdout": "fresh\n", "stderr": "", "next": "cur-9", "truncated": false, "reset": true}))
        }
    });
    let first = hm.act("core_logs", json!({}));
    assert_eq!(first["stdout"], "line1\n");
    assert_eq!(first["next"], "cur-1");
    assert_eq!(first["reset"], true);

    let delta = hm.act("core_logs", json!({"since": "cur-1"}));
    assert_eq!(delta["stdout"], "line2\n");
    assert_eq!(delta["stderr"], "warn\n");
    assert_eq!(delta["next"], "cur-2");
    assert_eq!(delta["reset"], false);

    let reset = hm.act("core_logs", json!({"since": "stale-cur"}));
    assert_eq!(reset["stdout"], "fresh\n");
    assert_eq!(reset["next"], "cur-9");
    assert_eq!(reset["reset"], true);
    assert_eq!(log_calls.lock().unwrap()[1], json!(["vpn_default", {"since": "cur-1"}]));

    // 4. Deleting a managed core profile clears its persistent work_dir
    hm.act("delete_profile", json!({}));
    assert_eq!(*cleared.lock().unwrap(), vec!["vpn_default".to_string()]);
}

#[test]
fn the_manifest_declares_the_control_api_and_listener_roles() {
    let m: Value = serde_json::from_str(include_str!("../../plugin.json")).unwrap();
    let action = |id: &str| js::array(&m["control"]["register"]["actions"]).into_iter().find(|a| a["id"] == id).unwrap();
    assert_eq!(action("core_api")["runtime_update"], "runtime_query");
    assert_eq!(action("core_api_call")["read_only"], "plugin");
    // The host returns results of queries only; the check changes nothing.
    assert_eq!(action("core_check")["runtime_update"], "runtime_query");
    assert!(action("core_check").get("read_only").is_none());
    assert!(action("set_core_config").get("read_only").is_none());
    let lo = js::array(&m["control"]["net_access"]).into_iter().find(|n| n["interfaces"] == json!(["lo"])).unwrap();
    assert_eq!(lo["remote_cidrs"], json!(["127.0.0.1/32"]));
    let ports: Vec<u64> = js::array(&lo["remote_ports"]).iter().map(|p| p.as_u64().unwrap()).collect();
    assert_eq!(ports, inbounds::CONTROLLER_PORTS.map(u64::from).collect::<Vec<_>>());
    // Every uplink a subscription or core download may leave through,
    // PPPoE over a veerwan device included.
    let http_on = |link: &str| {
        js::array(&m["control"]["net_access"]).iter().any(|n| {
            js::array(&n["operations"]).contains(&json!("http"))
                && js::array(&n["interfaces"]).iter().any(|p| {
                    let p = js::string(p);
                    p == link || p.strip_suffix('*').is_some_and(|prefix| link.starts_with(prefix))
                })
        })
    };
    for link in ["eth0", "enp1s0", "wan0", "ppp0", "veerwan0", "vlan10", "bond0", "br-wan", "veerwg1", "veervpn2"] {
        assert!(http_on(link), "{link}");
    }
    let profiles = js::array(&m["control"]["register"]["resources"]).into_iter().find(|r| r["id"] == "profiles").unwrap();
    assert_eq!(profiles["max_records"], 16);
    assert_eq!(profiles["schema"]["properties"]["role"]["enum"], json!(["exit", "service", "server"]));
}

/// A host that hands the TCP of egress targets to a local listener.
fn tcp_vpn(driver: &str, raw: Value) -> Env {
    vpn_with(driver, raw, Opts { features: Some(vec!["dataplane.egress_targets.tcp_listener.v1"]), ..Opts::default() })
}

#[test]
fn kernel_tcp_adds_a_listener_next_to_the_tun_and_names_it_in_the_target() {
    let slot = json!({"kernel_tcp": true, "slot": 3});
    let sing = json!({"type": "tproxy", "tag": "veer-tcp", "listen": "127.0.0.1", "listen_port": 39124, "network": "tcp"});
    let mihomo = json!({"name": "veer-tcp", "type": "tproxy", "listen": "127.0.0.1", "port": 39124, "udp": false});

    let mut h = tcp_vpn("sing_box", slot.clone());
    import(&mut h, "sing_box", json!({"inbounds": [{"type": "socks", "port": 1080, "listen": "127.0.0.1"}]}));
    h.apply();
    let config = spec_config(h.specs().last().unwrap());
    let ins = js::array(&config["inbounds"]);
    assert_eq!((&ins[0]["tag"], &ins[1]), (&json!("veer-vpn"), &sing));
    assert!(ins.iter().any(|i| i["type"] == "socks"));
    let target = h.fake().data("egress_target_plans", "default");
    assert_eq!((&target["egress_id"], &target["tcp_listener_port"]), (&json!(64003), &json!(39124)));
    // A recovery starts the stored configuration for the same port.
    h.proc_mut("default", |p| p["state"] = json!("exited"));
    h.repair();
    assert_eq!(h.fake().data("egress_target_plans", "default")["tcp_listener_port"], 39124);

    let mut h = tcp_vpn("mihomo", slot.clone());
    import(&mut h, "mihomo", json!({"inbounds": [{"type": "socks", "port": 1080, "listen": "127.0.0.1"}]}));
    h.apply();
    let config = spec_config(h.specs().last().unwrap());
    assert_eq!(config["listeners"][0], mihomo);
    assert_eq!(config["listeners"][1]["port"], 1080);
    assert_eq!(config["tun"]["enable"], true);
    assert_eq!(h.fake().data("egress_target_plans", "default")["tcp_listener_port"], 39124);

    // A native document gets the listener, unless it has listeners itself.
    let yaml = "mode: rule\nproxies:\n  - {name: a, type: ss, server: 192.0.2.1, port: 8388}\nrules:\n  - MATCH,a\n";
    let mut h = tcp_vpn("mihomo", slot.clone());
    h.act("set_core_config", json!({"value": yaml}));
    h.apply();
    let text = js::string(&h.specs().last().unwrap()["config"]);
    let line = text.lines().find(|l| l.starts_with("listeners: ")).unwrap_or_else(|| panic!("no listeners in {text}"));
    assert_eq!(serde_json::from_str::<Value>(&line["listeners: ".len()..]).unwrap(), json!([mihomo]));
    h.act("set_core_config", json!({"value": format!("{yaml}listeners:\n  - {{name: mine, type: socks, port: 1080}}\n")}));
    assert!(h.apply_err().contains("[kernel_tcp_listeners]"));
}

#[test]
fn without_kernel_tcp_or_a_host_that_has_it_everything_uses_the_tun() {
    let plain = |mut h: Env, driver: &str| {
        import(&mut h, driver, json!({}));
        h.apply();
        let config = spec_config(h.specs().last().unwrap()).to_string();
        assert!(!config.contains("veer-tcp") && !config.contains("tproxy"), "{config}");
        assert!(h.fake().data("egress_target_plans", "default").get("tcp_listener_port").is_none());
        h
    };
    for driver in ["mihomo", "sing_box"] {
        plain(tcp_vpn(driver, json!({})), driver);
        plain(tcp_vpn(driver, json!({"kernel_tcp": false})), driver);
        // The choice stays in the settings for the day the host has it.
        let h = plain(vpn_with(driver, json!({"kernel_tcp": true}), Opts::default()), driver);
        assert_eq!(h.lease()["settings"]["kernel_tcp"], true);
    }
    let mut h = tcp_vpn("xray", json!({"kernel_tcp": true}));
    assert!(h.apply_err().contains("[kernel_tcp_driver]"));
}

#[test]
fn listeners_cannot_take_the_ports_of_kernel_tcp() {
    assert_eq!((1..=8).map(inbounds::tcp_port).collect::<Vec<_>>(), inbounds::TCP_PORTS.collect::<Vec<_>>());
    assert!(inbounds::TCP_PORTS.start() > inbounds::CONTROLLER_PORTS.end());
    for port in [39122, 39129] {
        let refused = norm(json!([{"type": "http", "port": port, "listen": "127.0.0.1"}]), Value::Null, "mihomo").unwrap_err();
        assert!(refused.contains("39090-39129"), "{refused}");
    }
}
