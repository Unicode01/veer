//! Full core configuration (DESIGN-V2.md §2.3.3): the generated
//! configuration of a sharing-link import with its listeners and a JSON
//! overlay, or a native configuration kept as written. Either way Veer then
//! owns only the keys that would change the router or expose the core: the
//! TUN of an exit, the uplink binding and the control API.
//!
//! Earlier versions removed every listener, DNS listener and controller and
//! rejected sing-box endpoints; that is what changed.

use veer_plugin::js::{self, get as g, truthy};
use veer_plugin::{json, Map, Result, Value};

use crate::{fail, inbounds, share};

/// Native configurations and overlays are bounded like before.
pub const CONFIG_MAX: usize = 768 * 1024;
pub const OVERLAY_MAX: usize = 256 * 1024;

/// Mihomo keys Veer owns in every role; `tun` and `interface-name` are
/// written per role.
const MIHOMO_OWNED: [&str; 10] = [
    "external-controller",
    "external-controller-tls",
    "external-controller-unix",
    "external-controller-pipe",
    "external-controller-cors",
    "secret",
    "external-ui",
    "external-ui-name",
    "external-ui-url",
    "external-doh-server",
];

fn invalid(message: &str) -> veer_plugin::Error {
    fail("core_config_invalid", message)
}

/// Whether a saved Secret is a sharing-link import (managed form).
pub fn is_managed(saved: &Value) -> bool {
    js::strict_eq(g(saved, "veer_proxy"), &json!(1))
}

/// Whether the import has nodes. A listener-only core has none and sends
/// what enters its listeners direct.
pub fn has_nodes(saved: &Value) -> bool {
    !js::string(js::or(g(saved, "links"), &json!(""))).trim().is_empty()
}

/// The page's view of a saved import: nodes and options without
/// credentials, listeners redacted, the overlay's size.
pub fn metadata(saved: &Value) -> Result<Value> {
    if !is_managed(saved) {
        return Ok(json!({"mode": "native"}));
    }
    let mut out = if has_nodes(saved) {
        share::metadata(saved)?
    } else {
        json!({"mode": "links", "driver": saved["driver"], "nodes": [], "selected": null, "via": [], "options": share::options(&Value::Null)?})
    };
    out["inbounds"] = json!(inbounds::redact(&js::array(g(saved, "inbounds"))));
    let overlay = js::string(js::or(g(saved, "overlay"), &json!("")));
    out["overlay_bytes"] = json!(overlay.len());
    Ok(out)
}

/// A core with listeners only: everything goes direct.
fn base(driver: &str) -> Value {
    match driver {
        "mihomo" => json!({"mode": "rule", "log-level": "warning", "ipv6": true, "proxies": [], "rules": ["MATCH,DIRECT"]}),
        "xray" => json!({"log": {"loglevel": "warning"}, "outbounds": [{"protocol": "freedom", "tag": "direct"}]}),
        _ => json!({"log": {"level": "warn"}, "outbounds": [{"type": "direct", "tag": "direct"}], "route": {"final": "direct"}}),
    }
}

/// Parses an overlay: a JSON object, or empty.
pub fn overlay(text: &str) -> Result<Option<Value>> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if text.len() > OVERLAY_MAX {
        return Err(invalid("Overlay exceeds 256 KiB"));
    }
    match serde_json::from_str::<Value>(text) {
        Ok(v @ Value::Object(_)) => Ok(Some(v)),
        _ => Err(invalid("Overlay must be a JSON object")),
    }
}

/// Deep merge: objects key by key, arrays with the overlay's elements first
/// (user rules before generated ones), anything else replaced.
pub fn merge(base: &mut Value, top: &Value) {
    match (base, top) {
        (Value::Object(b), Value::Object(t)) => {
            for (k, v) in t {
                match b.get_mut(k) {
                    Some(existing) => merge(existing, v),
                    None => {
                        b.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (Value::Array(b), Value::Array(t)) => {
            let mut items = t.clone();
            items.append(b);
            *b = items;
        }
        (b, t) => *b = t.clone(),
    }
}

/// The configuration of a sharing-link import: nodes, listeners, overlay.
pub fn generate(saved: &Value) -> Result<Value> {
    let driver = js::string(g(saved, "driver"));
    let mut c = if has_nodes(saved) { share::generate(saved)? } else { base(&driver) };
    let list = js::array(g(saved, "inbounds"));
    if !list.is_empty() {
        match driver.as_str() {
            "mihomo" => c["listeners"] = json!(inbounds::mihomo(&list)),
            "sing_box" => {
                let (ins, eps) = inbounds::sing_box(&list);
                c["inbounds"] = json!(ins);
                if !eps.is_empty() {
                    c["endpoints"] = json!(eps);
                }
            }
            _ => c["inbounds"] = json!(inbounds::xray(&list)),
        }
    }
    if let Some(top) = overlay(&js::string(js::or(g(saved, "overlay"), &json!(""))))? {
        merge(&mut c, &top);
    }
    Ok(c)
}

// ------------------------------------------------------------ Mihomo YAML

/// A top-level mapping key of a block-style YAML document line.
fn top_key(line: &str) -> Option<String> {
    let first = line.chars().next()?;
    if first.is_whitespace() || matches!(first, '#' | '-' | '{' | '[' | '}' | ']' | '%') {
        return None;
    }
    let (key, rest) = line.split_once(':')?;
    if !(rest.is_empty() || rest.starts_with([' ', '\t'])) {
        return None;
    }
    Some(key.trim().trim_matches(['"', '\'']).to_string())
}

/// Items of a flow (`[a, "b"]`) or block (`- a`) list under `key:` inside
/// a block, as strings.
fn list_in_block(lines: &[&str], key: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let Some(rest) = trimmed.strip_prefix(key).and_then(|r| r.strip_prefix(':')) else {
            continue;
        };
        let indent = line.len() - trimmed.len();
        let rest = rest.split(" #").next().unwrap_or("").trim();
        let unquote = |s: &str| json!(s.trim().trim_matches(['"', '\'']).to_string());
        if let Some(flow) = rest.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            out.extend(flow.split(',').filter(|s| !s.trim().is_empty()).map(unquote));
        } else if rest.is_empty() {
            for next in &lines[i + 1..] {
                let t = next.trim_start();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if next.len() - t.len() <= indent && !t.starts_with('-') {
                    break;
                }
                match t.strip_prefix('-') {
                    Some(item) => out.push(unquote(item.split(" #").next().unwrap_or(""))),
                    None => break,
                }
            }
        }
        break;
    }
    out
}

/// Rewrites a native Mihomo YAML document: drops the top-level blocks of
/// `remove` (and of every key it sets) and appends `set` as JSON flow
/// values, which YAML reads as they are. Comments, anchors and everything
/// else pass through. Returns the text and the `tun.dns-hijack` the user had.
pub fn mihomo_yaml(text: &str, remove: &[&str], set: &Map<String, Value>) -> Result<(String, Value)> {
    if text.len() > CONFIG_MAX {
        return Err(invalid("Core configuration exceeds 768 KiB"));
    }
    if text.contains('\t') && text.lines().any(|l| l.starts_with('\t')) {
        return Err(invalid("YAML indentation must use spaces"));
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut keys = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim_end();
        if t == "---" {
            if keys.is_empty() {
                continue;
            }
            return Err(invalid("Use a single YAML document"));
        }
        if t == "..." {
            return Err(invalid("Use a single YAML document"));
        }
        if let Some(key) = top_key(line) {
            keys.push((i, key));
        }
    }
    if keys.is_empty() {
        return Err(invalid("Core configuration must be a JSON object or a YAML mapping"));
    }
    let mut out = String::with_capacity(text.len() + 1024);
    let mut hijack = json!([]);
    for (i, line) in lines.iter().enumerate().take(keys[0].0) {
        let _ = i;
        out.push_str(line);
        out.push('\n');
    }
    for (n, (start, key)) in keys.iter().enumerate() {
        let end = keys.get(n + 1).map(|k| k.0).unwrap_or(lines.len());
        let block = &lines[*start..end];
        if key == "tun" {
            hijack = json!(list_in_block(&block[1..], "dns-hijack"));
        }
        if remove.contains(&key.as_str()) || set.contains_key(key) {
            continue;
        }
        for line in block {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("# Set by Veer\n");
    for (k, v) in set {
        out.push_str(&format!("{k}: {v}\n"));
    }
    Ok((out, hijack))
}

/// What Veer writes into a Mihomo configuration for this role.
pub fn mihomo_owned(p: &Value, hijack: &Value, controller: Option<(u16, &str)>) -> Map<String, Value> {
    let mut set = Map::new();
    if js::string(g(p, "role")) == "service" {
        set.insert("tun".into(), json!({"enable": false}));
    } else {
        let tun_address = format!("198.18.{}.1/30", js::string(g(p, "slot")));
        // Mihomo negotiates TUN offloads only when asked (gso). The plugin keeps
        // the segmented boundary unless the kernel then reports vnet headers and
        // TSO/GSO on the TUN, so a core that ignores the option stays per-packet.
        set.insert(
            "tun".into(),
            json!({"enable": true, "device": p["interface"], "stack": "gvisor", "mtu": p["mtu"],
                "inet4-address": [tun_address], "auto-route": false, "auto-redirect": false,
                "auto-detect-interface": false, "dns-mode": "disabled", "gso": true, "gso-max-size": 65536,
                "dns-hijack": hijack}),
        );
    }
    if js::string(g(p, "role")) != "service" || truthy(g(p, "upstream_interface")) {
        set.insert("interface-name".into(), p["upstream_interface"].clone());
    }
    if let Some((port, secret)) = controller {
        set.insert("external-controller".into(), json!(format!("127.0.0.1:{port}")));
        set.insert("secret".into(), json!(secret));
    }
    set
}

pub fn mihomo_removed() -> &'static [&'static str] {
    &MIHOMO_OWNED
}
