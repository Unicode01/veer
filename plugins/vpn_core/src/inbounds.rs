//! Inbound listeners of a managed core (DESIGN-V2.md §2.3.2): one form for
//! every core, validated here and written as Mihomo `listeners`, sing-box
//! `inbounds`/`endpoints` or xray `inbounds`. Traffic that enters a listener
//! follows the core's routing: the selected node of an exit, or direct.
//!
//! Credentials (passwords, UUIDs, private keys) stay in the encrypted core
//! Secret. The page gets a redacted copy; a credential it leaves blank keeps
//! the saved one of the same listener (and user).

use std::collections::BTreeSet;

use veer_plugin::js::{self, get as g, truthy};
use veer_plugin::{json, Map, Result, Value};

use crate::{fail, share};

pub const MAX_INBOUNDS: usize = 16;
const MAX_USERS: usize = 32;
/// Loopback ports the cores' control APIs use (see coreconf).
pub const CONTROLLER_PORTS: std::ops::RangeInclusive<u16> = 39090..=39121;
/// Where the core of an exit with `kernel_tcp` takes the LAN's connections,
/// a port for each slot (1..8).
pub const TCP_PORTS: std::ops::RangeInclusive<u16> = 39122..=39129;

/// The port of an exit's slot.
pub fn tcp_port(slot: u16) -> u16 {
    TCP_PORTS.start() + slot.saturating_sub(1).min(7)
}

pub const TYPES: [&str; 11] = ["socks", "http", "mixed", "shadowsocks", "vmess", "vless", "trojan", "hysteria2", "tuic", "anytls", "wireguard"];
const SS_METHODS: [&str; 7] = [
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
];

fn invalid(message: &str) -> veer_plugin::Error {
    fail("inbound_invalid", message)
}

/// Whether `driver` can serve an inbound of `ty`.
pub fn supported(driver: &str, ty: &str) -> bool {
    match driver {
        "mihomo" => ty != "wireguard",
        "sing_box" => true,
        // Xray's "mixed" is its SOCKS inbound, which also answers HTTP.
        "xray" => !matches!(ty, "hysteria2" | "tuic" | "anytls"),
        _ => false,
    }
}

fn s(value: &Value) -> String {
    js::string(js::or(value, &json!(""))).trim().to_string()
}

fn short(value: &Value, max: usize, label: &str) -> Result<String> {
    let text = s(value);
    if text.chars().count() > max || text.chars().any(|c| c.is_control()) {
        return Err(invalid(&format!("{label} is too long or contains control characters")));
    }
    Ok(text)
}

fn tag(value: &Value) -> Result<String> {
    let text = s(value);
    let ok = !text.is_empty() && text.len() <= 32 && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !ok {
        return Err(invalid("Listener tag must be 1-32 letters, digits, - or _"));
    }
    Ok(text)
}

fn listen_address(value: &Value) -> Result<String> {
    let text = s(value);
    let text = if text.is_empty() { "::".to_string() } else { text };
    let bytes = crate::address(&json!(text)).map_err(|_| invalid("Listen address must be an IP address"))?;
    Ok(crate::address_text(&bytes))
}

/// Loopback, RFC 1918, link-local, ULA: where an open proxy reaches no one
/// outside the router's own networks.
pub fn private_listen(addr: &str) -> bool {
    let Ok(bytes) = crate::address(&json!(addr)) else {
        return false;
    };
    if bytes.len() == 4 {
        return bytes[0] == 127 || bytes[0] == 10 || (bytes[0] == 172 && bytes[1] & 0xf0 == 16) || (bytes[0] == 192 && bytes[1] == 168) || (bytes[0] == 169 && bytes[1] == 254);
    }
    (bytes[..15].iter().all(|b| *b == 0) && bytes[15] == 1) || bytes[0] & 0xfe == 0xfc || (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80)
}

fn uuid(value: &Value) -> Result<String> {
    let text = s(value).to_lowercase();
    let parts: Vec<&str> = text.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    if parts.len() != 5 || parts.iter().zip(lens).any(|(p, n)| p.len() != n || !p.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(invalid("UUID must look like 8-4-4-4-12 hexadecimal digits"));
    }
    Ok(text)
}

fn pem(value: &Value, kind: &str, max: usize) -> Result<String> {
    let text = js::string(js::or(value, &json!(""))).trim().replace("\r\n", "\n");
    if text.len() > max || !text.starts_with("-----BEGIN ") || !text.contains("-----END ") || !text.contains(kind) {
        return Err(invalid(&format!("Paste the {kind} in PEM format")));
    }
    Ok(text)
}

fn reality_key(value: &Value) -> Result<String> {
    let text = s(value);
    if text.len() != 43 || !text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(invalid("REALITY private key must be 43 base64url characters"));
    }
    Ok(text)
}

/// The previous listener of the same tag, for credentials left blank.
fn previous<'a>(old: &'a [Value], tag: &str) -> Option<&'a Value> {
    old.iter().find(|i| js::string(g(i, "tag")) == tag)
}

fn kept(new: &Value, old: Option<&Value>, field: &str) -> Value {
    if truthy(new) {
        return new.clone();
    }
    old.map(|o| g(o, field).clone()).unwrap_or(Value::Null)
}

fn users(ty: &str, raw: &Value, old: Option<&Value>) -> Result<Vec<Value>> {
    let items = match raw {
        Value::Null => Vec::new(),
        Value::Array(items) if items.len() <= MAX_USERS => items.clone(),
        _ => return Err(invalid("At most 32 users per listener")),
    };
    let old_users = old.map(|o| js::array(g(o, "users"))).unwrap_or_default();
    let mut out = Vec::new();
    let mut names = BTreeSet::new();
    for (i, u) in items.iter().enumerate() {
        let mut name = short(g(u, "name"), 32, "User name")?;
        if name.is_empty() {
            name = format!("user{}", i + 1);
        }
        if !names.insert(name.clone()) {
            return Err(invalid("User names must be unique within a listener"));
        }
        let before = old_users.iter().find(|o| js::string(g(o, "name")) == name);
        let mut user = json!({"name": name});
        let needs_uuid = matches!(ty, "vmess" | "vless" | "tuic");
        let needs_password = matches!(ty, "socks" | "http" | "mixed" | "trojan" | "hysteria2" | "tuic" | "anytls");
        if needs_uuid {
            let value = kept(g(u, "uuid"), before, "uuid");
            user["uuid"] = json!(uuid(&value).map_err(|_| invalid(&format!("User {name}: enter or generate a UUID")))?);
        }
        if needs_password {
            let value = kept(g(u, "password"), before, "password");
            let password = js::string(js::or(&value, &json!("")));
            if password.is_empty() || password.len() > 128 || password.chars().any(|c| c.is_control()) {
                return Err(invalid(&format!("User {name}: password is required (at most 128 characters)")));
            }
            user["password"] = json!(password);
        }
        if ty == "vless" {
            let flow = s(g(u, "flow"));
            if !flow.is_empty() && flow != "xtls-rprx-vision" {
                return Err(invalid("VLESS flow must be empty or xtls-rprx-vision"));
            }
            if !flow.is_empty() {
                user["flow"] = json!(flow);
            }
        }
        out.push(user);
    }
    Ok(out)
}

fn tls(ty: &str, raw: &Value, old: Option<&Value>) -> Result<Value> {
    let mode = js::string(js::or(g(raw, "mode"), &json!("none")));
    let old_tls = old.map(|o| g(o, "tls").clone()).unwrap_or(Value::Null);
    let required = matches!(ty, "trojan" | "hysteria2" | "tuic" | "anytls");
    let reality_ok = matches!(ty, "vless" | "trojan");
    let tls_ok = !matches!(ty, "socks" | "mixed" | "shadowsocks" | "wireguard");
    match mode.as_str() {
        "none" if required => Err(invalid(&format!("{ty} needs TLS"))),
        "none" => Ok(json!({"mode": "none"})),
        "tls" if tls_ok => {
            let server_name = short(g(raw, "server_name"), 253, "Server name")?;
            let certificate = pem(g(raw, "certificate"), "CERTIFICATE", 16 * 1024)?;
            let key = pem(&kept(g(raw, "key"), Some(&old_tls), "key"), "PRIVATE KEY", 8 * 1024)?;
            Ok(json!({"mode": "tls", "server_name": server_name, "certificate": certificate, "key": key}))
        }
        "reality" if reality_ok => {
            let server_name = share::hostname(&s(g(raw, "server_name"))).map_err(|_| invalid("REALITY needs the server name of the borrowed site"))?;
            let handshake = s(g(raw, "handshake"));
            let handshake = if handshake.is_empty() { format!("{server_name}:443") } else { handshake };
            let (host, port) = handshake.rsplit_once(':').ok_or_else(|| invalid("REALITY handshake must be host:port"))?;
            let port: u16 = port.parse().ok().filter(|p| *p > 0).ok_or_else(|| invalid("REALITY handshake must be host:port"))?;
            if share::hostname(host.trim_matches(['[', ']'])).is_err() && !share::ip(host.trim_matches(['[', ']'])) {
                return Err(invalid("REALITY handshake must be host:port"));
            }
            let private_key = reality_key(&kept(g(raw, "private_key"), Some(&old_tls), "private_key"))?;
            let mut short_ids = Vec::new();
            for v in js::array(g(raw, "short_ids")).iter().take(8) {
                let id = s(v).to_lowercase();
                if id.len() > 16 || !id.len().is_multiple_of(2) || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(invalid("REALITY short IDs are up to 16 hexadecimal digits, even length"));
                }
                short_ids.push(id);
            }
            if short_ids.is_empty() {
                short_ids.push(String::new());
            }
            Ok(json!({"mode": "reality", "server_name": server_name, "handshake": format!("{host}:{port}"), "private_key": private_key, "short_ids": short_ids}))
        }
        _ => Err(invalid(&format!("{ty} does not support TLS mode {mode}"))),
    }
}

fn transport(ty: &str, raw: &Value) -> Result<Value> {
    let kind = js::string(js::or(g(raw, "type"), &json!("tcp")));
    match kind.as_str() {
        "tcp" => Ok(json!({"type": "tcp"})),
        "ws" if matches!(ty, "vmess" | "vless" | "trojan") => {
            let path = s(g(raw, "path"));
            let path = if path.is_empty() { "/".to_string() } else { path };
            if !path.starts_with('/') || path.len() > 128 || path.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(invalid("WebSocket path must start with / (at most 128 characters)"));
            }
            Ok(json!({"type": "ws", "path": path}))
        }
        _ => Err(invalid(&format!("{ty} does not support transport {kind}"))),
    }
}

fn wireguard(raw: &Value, old: Option<&Value>) -> Result<Value> {
    let old_wg = old.map(|o| g(o, "wireguard").clone()).unwrap_or(Value::Null);
    let private_key = crate::wg_key(&kept(g(raw, "private_key"), Some(&old_wg), "private_key")).map_err(|_| invalid("WireGuard listener needs a private key"))?;
    let mut address = Vec::new();
    for v in js::array(g(raw, "address")).iter().take(4) {
        address.push(crate::prefix(v, true).map_err(|_| invalid("WireGuard address must be a CIDR"))?.text);
    }
    if address.is_empty() {
        return Err(invalid("WireGuard listener needs a tunnel address"));
    }
    let mut peers = Vec::new();
    let mut keys = BTreeSet::new();
    for p in js::array(g(raw, "peers")).iter().take(64) {
        let public_key = crate::wg_key(g(p, "public_key")).map_err(|_| invalid("WireGuard peer needs a public key"))?;
        if !keys.insert(public_key.clone()) {
            return Err(invalid("Duplicate WireGuard peer"));
        }
        let mut allowed = Vec::new();
        for v in js::array(g(p, "allowed_ips")).iter().take(16) {
            allowed.push(crate::prefix(v, false).map_err(|_| invalid("Peer allowed IPs must be CIDRs"))?.text);
        }
        if allowed.is_empty() {
            return Err(invalid("WireGuard peer needs allowed IPs"));
        }
        peers.push(json!({"name": short(g(p, "name"), 32, "Peer name")?, "public_key": public_key, "allowed_ips": allowed}));
    }
    if peers.is_empty() {
        return Err(invalid("WireGuard listener needs at least one peer"));
    }
    let mtu = js::number(js::or(g(raw, "mtu"), &json!(1420)));
    if !(1280.0..=9000.0).contains(&mtu) || mtu.floor() != mtu {
        return Err(invalid("WireGuard MTU must be 1280-9000"));
    }
    Ok(json!({"private_key": private_key, "address": address, "peers": peers, "mtu": mtu as u64}))
}

/// Validates the listener list of a core. `old` is the saved list, whose
/// credentials fill the blanks.
pub fn normalize(raw: &Value, old: &Value, driver: &str) -> Result<Vec<Value>> {
    let items = match raw {
        Value::Null => return Ok(Vec::new()),
        Value::Array(items) if items.len() <= MAX_INBOUNDS => items.clone(),
        _ => return Err(fail("inbound_invalid", "At most 16 listeners")),
    };
    let old = js::array(old);
    let mut out = Vec::new();
    let mut tags = BTreeSet::new();
    let mut ports = BTreeSet::new();
    for (i, raw) in items.iter().enumerate() {
        let ty = s(g(raw, "type"));
        if !TYPES.contains(&ty.as_str()) {
            return Err(invalid("Unknown listener type"));
        }
        if !supported(driver, &ty) {
            return Err(fail("inbound_unsupported", &format!("This core has no {ty} listener")));
        }
        let tag = if truthy(g(raw, "tag")) { tag(g(raw, "tag"))? } else { format!("{ty}-in-{}", i + 1) };
        if !tags.insert(tag.clone()) {
            return Err(invalid("Listener tags must be unique"));
        }
        let before = previous(&old, &tag).filter(|o| s(g(o, "type")) == ty);
        let listen = listen_address(g(raw, "listen"))?;
        let port = js::number(g(raw, "port"));
        if !(1.0..=65535.0).contains(&port) || port.floor() != port {
            return Err(invalid("Listener port must be 1-65535"));
        }
        let port = port as u16;
        if CONTROLLER_PORTS.contains(&port) || TCP_PORTS.contains(&port) {
            return Err(invalid("Ports 39090-39129 are reserved for the cores' control APIs and exits"));
        }
        let udp_ports = matches!(ty.as_str(), "hysteria2" | "tuic" | "wireguard");
        if !ports.insert((port, udp_ports)) {
            return Err(fail("inbound_port_conflict", &format!("Port {port} is used by two listeners")));
        }
        let mut item = json!({"tag": tag, "type": ty, "listen": listen, "port": port});
        let remark = short(g(raw, "remark"), 64, "Remark")?;
        if !remark.is_empty() {
            item["remark"] = json!(remark);
        }
        if ty == "wireguard" {
            item["wireguard"] = wireguard(g(raw, "wireguard"), before)?;
            out.push(item);
            continue;
        }
        let list = users(&ty, g(raw, "users"), before)?;
        if matches!(ty.as_str(), "vmess" | "vless" | "trojan" | "hysteria2" | "tuic" | "anytls") && list.is_empty() {
            return Err(invalid(&format!("{ty} needs at least one user")));
        }
        if matches!(ty.as_str(), "socks" | "http" | "mixed") && list.is_empty() && !private_listen(&listen) {
            return Err(fail("inbound_open_proxy", "A listener without users may only listen on loopback or private addresses"));
        }
        if ty == "shadowsocks" {
            let method = s(g(raw, "method"));
            if !SS_METHODS.contains(&method.as_str()) {
                return Err(invalid("Unsupported Shadowsocks method"));
            }
            let password = js::string(js::or(&kept(g(raw, "password"), before, "password"), &json!("")));
            if password.is_empty() || password.len() > 128 {
                return Err(invalid("Shadowsocks needs a password"));
            }
            item["method"] = json!(method);
            item["password"] = json!(password);
        } else {
            item["users"] = json!(list);
        }
        if matches!(ty.as_str(), "socks" | "mixed" | "shadowsocks") {
            item["udp"] = json!(!js::is_false(g(raw, "udp")));
        }
        let t = tls(&ty, js::or(g(raw, "tls"), &json!({})), before)?;
        let tr = transport(&ty, js::or(g(raw, "transport"), &json!({})))?;
        if t["mode"] == "reality" && tr["type"] != "tcp" {
            return Err(invalid("REALITY works over TCP only"));
        }
        let vision = js::array(&item["users"]).iter().any(|u| truthy(g(u, "flow")));
        if vision && (t["mode"] == "none" || tr["type"] != "tcp") {
            return Err(invalid("xtls-rprx-vision needs TLS or REALITY over TCP"));
        }
        if t["mode"] != "none" {
            item["tls"] = t;
        }
        if tr["type"] != "tcp" {
            item["transport"] = tr;
        }
        out.push(item);
    }
    Ok(out)
}

/// The listener list without credentials, for the page.
pub fn redact(list: &[Value]) -> Vec<Value> {
    list.iter()
        .map(|item| {
            let mut item = item.clone();
            if let Some(map) = item.as_object_mut() {
                if map.remove("password").is_some() {
                    map.insert("has_password".into(), json!(true));
                }
                if let Some(Value::Array(users)) = map.get_mut("users") {
                    for u in users.iter_mut() {
                        if let Some(u) = u.as_object_mut() {
                            for field in ["password", "uuid"] {
                                if u.remove(field).is_some() {
                                    u.insert(format!("has_{field}"), json!(true));
                                }
                            }
                        }
                    }
                }
                for section in ["tls", "wireguard"] {
                    if let Some(Value::Object(inner)) = map.get_mut(section) {
                        for field in ["key", "private_key"] {
                            if inner.remove(field).is_some() {
                                inner.insert(format!("has_{field}"), json!(true));
                            }
                        }
                    }
                }
            }
            item
        })
        .collect()
}

// ------------------------------------------------------------ generators

fn port_of(item: &Value) -> Value {
    item["port"].clone()
}

fn named_map(users: &[Value], key: &str, value: &str) -> Value {
    let mut map = Map::new();
    for u in users {
        map.insert(js::string(g(u, key)), g(u, value).clone());
    }
    Value::Object(map)
}

/// Mihomo `listeners` entries. TLS material is given inline as PEM.
pub fn mihomo(list: &[Value]) -> Vec<Value> {
    list.iter()
        .map(|item| {
            let ty = js::string(&item["type"]);
            let users = js::array(g(item, "users"));
            let mut l = json!({"name": item["tag"], "type": ty, "listen": item["listen"], "port": port_of(item)});
            match ty.as_str() {
                "socks" | "http" | "mixed" => {
                    if !users.is_empty() {
                        l["users"] = Value::Array(users.iter().map(|u| json!({"username": u["name"], "password": u["password"]})).collect());
                    }
                }
                "shadowsocks" => {
                    l["cipher"] = item["method"].clone();
                    l["password"] = item["password"].clone();
                }
                "vmess" => l["users"] = Value::Array(users.iter().map(|u| json!({"username": u["name"], "uuid": u["uuid"], "alterId": 0})).collect()),
                "vless" => {
                    l["users"] = Value::Array(
                        users
                            .iter()
                            .map(|u| {
                                let mut v = json!({"username": u["name"], "uuid": u["uuid"]});
                                if truthy(g(u, "flow")) {
                                    v["flow"] = u["flow"].clone();
                                }
                                v
                            })
                            .collect(),
                    )
                }
                "trojan" => l["users"] = Value::Array(users.iter().map(|u| json!({"username": u["name"], "password": u["password"]})).collect()),
                "hysteria2" | "anytls" => l["users"] = named_map(&users, "name", "password"),
                "tuic" => {
                    l["users"] = named_map(&users, "uuid", "password");
                    l["alpn"] = json!(["h3"]);
                }
                _ => {}
            }
            if g(item, "udp").is_boolean() {
                l["udp"] = item["udp"].clone();
            }
            let t = g(item, "tls");
            match js::string(g(t, "mode")).as_str() {
                "tls" => {
                    l["certificate"] = t["certificate"].clone();
                    l["private-key"] = t["key"].clone();
                }
                "reality" => {
                    l["reality-config"] = json!({"dest": t["handshake"], "private-key": t["private_key"], "short-id": t["short_ids"],
                        "server-names": [t["server_name"]]});
                }
                _ => {}
            }
            if g(g(item, "transport"), "type") == "ws" {
                l["ws-path"] = item["transport"]["path"].clone();
            }
            l
        })
        .collect()
}

fn sing_box_tls(t: &Value) -> Value {
    match js::string(g(t, "mode")).as_str() {
        "tls" => {
            let mut v = json!({"enabled": true, "certificate": t["certificate"], "key": t["key"]});
            if truthy(g(t, "server_name")) {
                v["server_name"] = t["server_name"].clone();
            }
            v
        }
        "reality" => {
            let (host, port) = js::string(&t["handshake"]).rsplit_once(':').map(|(h, p)| (h.trim_matches(['[', ']']).to_string(), p.parse::<u16>().unwrap_or(443))).unwrap_or_default();
            json!({"enabled": true, "server_name": t["server_name"], "reality": {"enabled": true,
                "handshake": {"server": host, "server_port": port}, "private_key": t["private_key"], "short_id": t["short_ids"]}})
        }
        _ => Value::Null,
    }
}

/// sing-box `inbounds`, and `endpoints` for WireGuard listeners.
pub fn sing_box(list: &[Value]) -> (Vec<Value>, Vec<Value>) {
    let mut inbounds = Vec::new();
    let mut endpoints = Vec::new();
    for item in list {
        let ty = js::string(&item["type"]);
        if ty == "wireguard" {
            let wg = &item["wireguard"];
            let peers: Vec<Value> = js::array(&wg["peers"]).iter().map(|p| json!({"public_key": p["public_key"], "allowed_ips": p["allowed_ips"]})).collect();
            endpoints.push(json!({"type": "wireguard", "tag": item["tag"], "system": false, "mtu": wg["mtu"], "address": wg["address"],
                "private_key": wg["private_key"], "listen_port": item["port"], "peers": peers}));
            continue;
        }
        let users = js::array(g(item, "users"));
        let mut v = json!({"type": ty, "tag": item["tag"], "listen": item["listen"], "listen_port": item["port"]});
        let user = |u: &Value, fields: &[&str]| {
            let mut out = json!({"name": u["name"]});
            for f in fields {
                if truthy(g(u, f)) {
                    let key = if *f == "name" { "name" } else { f };
                    out[key] = u[*f].clone();
                }
            }
            out
        };
        match ty.as_str() {
            "socks" | "http" | "mixed" => {
                if !users.is_empty() {
                    v["users"] = Value::Array(users.iter().map(|u| json!({"username": u["name"], "password": u["password"]})).collect());
                }
            }
            "shadowsocks" => {
                v["method"] = item["method"].clone();
                v["password"] = item["password"].clone();
            }
            "vmess" => v["users"] = Value::Array(users.iter().map(|u| json!({"name": u["name"], "uuid": u["uuid"], "alterId": 0})).collect()),
            "vless" => v["users"] = Value::Array(users.iter().map(|u| user(u, &["uuid", "flow"])).collect()),
            "trojan" | "hysteria2" | "anytls" => v["users"] = Value::Array(users.iter().map(|u| user(u, &["password"])).collect()),
            "tuic" => v["users"] = Value::Array(users.iter().map(|u| user(u, &["uuid", "password"])).collect()),
            _ => {}
        }
        let mut tls = sing_box_tls(g(item, "tls"));
        if ty == "tuic" || ty == "hysteria2" {
            tls["alpn"] = json!(["h3"]);
        }
        if !tls.is_null() {
            v["tls"] = tls;
        }
        if g(g(item, "transport"), "type") == "ws" {
            v["transport"] = json!({"type": "ws", "path": item["transport"]["path"]});
        }
        inbounds.push(v);
    }
    (inbounds, endpoints)
}

/// xray `inbounds`.
pub fn xray(list: &[Value]) -> Vec<Value> {
    list.iter()
        .map(|item| {
            let ty = js::string(&item["type"]);
            let users = js::array(g(item, "users"));
            let mut v = json!({"tag": item["tag"], "listen": item["listen"], "port": item["port"], "protocol": ty});
            let settings = match ty.as_str() {
                "socks" | "mixed" => {
                    let mut s = json!({"udp": js::is_true(g(item, "udp")), "auth": if users.is_empty() { "noauth" } else { "password" }});
                    if !users.is_empty() {
                        s["accounts"] = Value::Array(users.iter().map(|u| json!({"user": u["name"], "pass": u["password"]})).collect());
                    }
                    s
                }
                "http" => {
                    let mut s = json!({});
                    if !users.is_empty() {
                        s["accounts"] = Value::Array(users.iter().map(|u| json!({"user": u["name"], "pass": u["password"]})).collect());
                    }
                    s
                }
                "shadowsocks" => json!({"method": item["method"], "password": item["password"], "network": if js::is_true(g(item, "udp")) { "tcp,udp" } else { "tcp" }}),
                "vmess" => json!({"clients": users.iter().map(|u| json!({"id": u["uuid"], "email": u["name"]})).collect::<Vec<_>>()}),
                "vless" => json!({"decryption": "none", "clients": users.iter().map(|u| {
                    let mut c = json!({"id": u["uuid"], "email": u["name"]});
                    if truthy(g(u, "flow")) { c["flow"] = u["flow"].clone(); }
                    c
                }).collect::<Vec<_>>()}),
                "trojan" => json!({"clients": users.iter().map(|u| json!({"password": u["password"], "email": u["name"]})).collect::<Vec<_>>()}),
                "wireguard" => {
                    let wg = &item["wireguard"];
                    json!({"secretKey": wg["private_key"], "mtu": wg["mtu"], "peers": js::array(&wg["peers"]).iter()
                        .map(|p| json!({"publicKey": p["public_key"], "allowedIPs": p["allowed_ips"]})).collect::<Vec<_>>()})
                }
                _ => json!({}),
            };
            v["settings"] = settings;
            let t = g(item, "tls");
            let mut stream = json!({"network": if g(g(item, "transport"), "type") == "ws" { "ws" } else { "raw" }});
            if stream["network"] == "ws" {
                stream["wsSettings"] = json!({"path": item["transport"]["path"]});
            }
            match js::string(g(t, "mode")).as_str() {
                "tls" => {
                    stream["security"] = json!("tls");
                    let mut s = json!({"certificates": [{"certificate": js::string(&t["certificate"]).lines().collect::<Vec<_>>(),
                        "key": js::string(&t["key"]).lines().collect::<Vec<_>>()}]});
                    if truthy(g(t, "server_name")) {
                        s["serverName"] = t["server_name"].clone();
                    }
                    stream["tlsSettings"] = s;
                }
                "reality" => {
                    stream["security"] = json!("reality");
                    stream["realitySettings"] = json!({"target": t["handshake"], "serverNames": [t["server_name"]], "privateKey": t["private_key"], "shortIds": t["short_ids"]});
                }
                _ => {}
            }
            if ty != "wireguard" && (stream["network"] != "raw" || truthy(g(&stream, "security"))) {
                v["streamSettings"] = stream;
            }
            v
        })
        .collect()
}
