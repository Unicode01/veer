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

use crate::{fail, files, inbounds, share};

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
    if !g(saved, "groups").is_null() {
        out["groups"] = g(saved, "groups").clone();
    }
    if !g(saved, "subscription").is_null() {
        out["subscription"] = g(saved, "subscription").clone();
    }
    if !g(saved, "rule_sets").is_null() {
        out["rule_sets"] = g(saved, "rule_sets").clone();
    }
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

/// Validates and normalizes strategy groups (`select`, `url-test`, `fallback`, `load-balance`).
pub fn normalize_groups(raw: &Value, driver: &str) -> Result<Value> {
    let items = js::array(raw);
    if items.is_empty() {
        return Ok(Value::Null);
    }
    if driver == "xray" {
        return Err(fail("groups_unsupported_driver", "Strategy groups are supported for Mihomo and sing-box only"));
    }
    if items.len() > 16 {
        return Err(invalid("At most 16 strategy groups are allowed"));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_object() {
            return Err(invalid("Strategy group must be an object"));
        }
        let name = js::text(g(&item, "name"));
        if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
            return Err(invalid("Strategy group name must be 1..64 printable characters"));
        }
        if !seen.insert(name.clone()) {
            return Err(invalid("Duplicate strategy group name"));
        }
        let kind = js::lower(g(&item, "type"));
        if !matches!(kind.as_str(), "select" | "url-test" | "fallback" | "load-balance") {
            return Err(invalid("Strategy group type must be select, url-test, fallback, or load-balance"));
        }
        let nodes: Vec<String> = js::array(g(&item, "nodes"))
            .into_iter()
            .map(|v| js::text(&v))
            .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
            .collect();
        if nodes.is_empty() {
            return Err(invalid("Strategy group requires at least one node or '*'"));
        }
        let url = {
            let u = js::text(g(&item, "url"));
            if u.is_empty() {
                "https://www.gstatic.com/generate_204".to_string()
            } else if u.starts_with("http://") || u.starts_with("https://") {
                u
            } else {
                return Err(invalid("Strategy group test URL must start with http:// or https://"));
            }
        };
        let interval = g(&item, "interval").as_i64().unwrap_or(300).clamp(30, 3600);
        let tolerance = g(&item, "tolerance").as_i64().unwrap_or(50).clamp(0, 5000);
        let strategy = {
            let s = js::lower(g(&item, "strategy"));
            if s == "round-robin" { "round-robin" } else { "consistent-hashing" }
        };
        let mut norm = json!({"name": name, "type": kind, "nodes": nodes});
        if kind != "select" {
            norm["url"] = json!(url);
            norm["interval"] = json!(interval);
        }
        if kind == "url-test" {
            norm["tolerance"] = json!(tolerance);
        }
        if kind == "load-balance" {
            norm["strategy"] = json!(strategy);
        }
        out.push(norm);
    }
    Ok(Value::Array(out))
}

/// The names the generated config gives the nodes next to strategy groups: a
/// name that is taken (a group, one of the core's own or an earlier node)
/// gets " #2", " #3" and so on.
fn unique_node_names(nodes: &[Map<String, Value>], group_names: &std::collections::BTreeSet<String>, driver: &str) -> Vec<String> {
    let mut used_names = group_names.clone();
    let of_mihomo: &[&str] = if driver == "mihomo" { &["REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"] } else { &[] };
    used_names.extend(["DIRECT", "REJECT", "direct"].iter().chain(of_mihomo).map(|name| name.to_string()));
    nodes
        .iter()
        .enumerate()
        .map(|(idx, node)| {
            let base_name = node.get("name").map(js::text).filter(|s| !s.is_empty()).unwrap_or_else(|| format!("node-{}", idx + 1));
            let mut unique = base_name.clone();
            let mut n = 2usize;
            while !used_names.insert(unique.clone()) {
                unique = format!("{base_name} #{n}");
                n += 1;
            }
            unique
        })
        .collect()
}

/// The primary strategy group of an import: the first group, which the
/// generated config's final rule targets. None without groups (a single
/// node, a native config, Xray).
pub fn primary_group(saved: &Value) -> Option<String> {
    if !is_managed(saved) || !has_nodes(saved) {
        return None;
    }
    let groups = js::array(&normalize_groups(g(saved, "groups"), &js::string(g(saved, "driver"))).ok()?);
    Some(js::text(g(groups.first()?, "name"))).filter(|name| !name.is_empty())
}

fn generate_with_groups(saved: &Value, driver: &str, groups: &[Value]) -> Result<Value> {
    let nodes = share::parse(g(saved, "links"), driver)?;
    let opts = share::options(g(saved, "options"))?;
    let cidrs = js::array(&opts["direct_cidrs"]);
    let domains = js::array(&opts["direct_domains"]);
    let dns_hijack = js::is_true(&opts["dns_hijack"]);

    let group_names: std::collections::BTreeSet<String> = groups.iter().map(|gr| js::text(g(gr, "name"))).collect();
    let node_names = unique_node_names(&nodes, &group_names, driver);
    let built_proxies: Vec<Value> = nodes.iter().zip(&node_names).map(|(node, name)| share::proxy(node, driver, name)).collect();

    // Only the user's own DIRECT leads past the exit, spelled as one of the
    // cores does: no node has these names (unique_node_names). "Direct" is a
    // node like the others, and dropped like them once the provider has none.
    let direct = if driver == "mihomo" { "DIRECT" } else { "direct" };
    let expand_members = |gr: &Value| -> Vec<String> {
        let mut out = Vec::new();
        for m in js::array(g(gr, "nodes")) {
            let s = js::text(&m);
            if s == "*" {
                for nm in &node_names {
                    if !out.contains(nm) {
                        out.push(nm.clone());
                    }
                }
                continue;
            }
            let member = if group_names.contains(&s) || node_names.contains(&s) {
                s
            } else if s == "DIRECT" || s == "direct" {
                direct.to_string()
            } else {
                continue;
            };
            if !out.contains(&member) {
                out.push(member);
            }
        }
        if out.is_empty() {
            out = node_names.clone();
        }
        out
    };

    let primary = js::text(g(&groups[0], "name"));

    if driver == "mihomo" {
        let proxy_groups: Vec<Value> = groups
            .iter()
            .map(|gr| {
                let kind = js::text(g(gr, "type"));
                let mut obj = json!({
                    "name": js::text(g(gr, "name")),
                    "type": kind,
                    "proxies": expand_members(gr),
                });
                if kind != "select" {
                    obj["url"] = g(gr, "url").clone();
                    obj["interval"] = g(gr, "interval").clone();
                }
                if kind == "url-test" {
                    obj["tolerance"] = g(gr, "tolerance").clone();
                }
                if kind == "load-balance" {
                    obj["strategy"] = g(gr, "strategy").clone();
                }
                obj
            })
            .collect();
        let nameserver = if dns_hijack {
            json!(format!("{}#{primary}", js::string(&opts["proxy_dns"])))
        } else {
            opts["bootstrap_dns"].clone()
        };
        let mut c = json!({
            "mode": "rule",
            "log-level": "warning",
            "ipv6": true,
            "proxies": built_proxies,
            "proxy-groups": proxy_groups,
            "rules": [],
            "dns": {
                "enable": true,
                "enhanced-mode": "redir-host",
                "default-nameserver": [opts["bootstrap_dns"]],
                "proxy-server-nameserver": [opts["bootstrap_dns"]],
                "nameserver": [nameserver],
            }
        });
        if !domains.is_empty() {
            c["sniffer"] = json!({"enable": true, "parse-pure-ip": true, "override-destination": false,
                "sniff": {"HTTP": {"ports": [80, 8080]}, "TLS": {"ports": [443]}, "QUIC": {"ports": [443]}}});
        }
        let mut rules = Vec::new();
        for cidr in &cidrs {
            let text = js::string(cidr);
            rules.push(json!(format!("{},{text},DIRECT,no-resolve", if text.contains(':') { "IP-CIDR6" } else { "IP-CIDR" })));
        }
        for domain in &domains {
            rules.push(json!(format!("DOMAIN-SUFFIX,{},DIRECT", js::string(domain))));
        }
        rules.push(json!(format!("MATCH,{primary}")));
        c["rules"] = Value::Array(rules);
        if dns_hijack {
            c["tun"] = json!({"dns-hijack": ["any:53", "tcp://any:53"]});
        }
        return Ok(c);
    }

    // sing-box: selector + urltest outbounds + all node outbounds + direct.
    let mut outbounds = Vec::new();
    for gr in groups {
        let kind = js::text(g(gr, "type"));
        let members = expand_members(gr);
        if kind == "select" {
            outbounds.push(json!({"type": "selector", "tag": js::text(g(gr, "name")), "outbounds": members}));
        } else {
            outbounds.push(json!({
                "type": "urltest",
                "tag": js::text(g(gr, "name")),
                "outbounds": members,
                "url": g(gr, "url"),
                "interval": format!("{}s", g(gr, "interval").as_i64().unwrap_or(300)),
                "tolerance": g(gr, "tolerance").as_i64().unwrap_or(50),
            }));
        }
    }
    outbounds.extend(built_proxies);
    outbounds.push(json!({"type": "direct", "tag": "direct"}));

    let mut c = json!({
        "log": {"level": "warn"},
        "outbounds": outbounds,
        "dns": {"servers": [{"type": "udp", "tag": "bootstrap", "server": opts["bootstrap_dns"]}], "final": "bootstrap", "strategy": "ipv4_only"},
        "route": {"default_domain_resolver": "bootstrap", "final": primary, "rules": []}
    });
    let mut rules = Vec::new();
    if !domains.is_empty() {
        rules.push(json!({"action": "sniff", "sniffer": ["http", "tls", "quic"], "timeout": "300ms"}));
    }
    if dns_hijack {
        c["dns"]["servers"].as_array_mut().unwrap().push(share::sing_proxy_dns(&js::string(&opts["proxy_dns"]), &primary));
        c["dns"]["final"] = json!("remote");
        rules.push(json!({"port": 53, "action": "hijack-dns"}));
    }
    if !cidrs.is_empty() {
        rules.push(json!({"ip_cidr": cidrs, "action": "route", "outbound": "direct"}));
    }
    if !domains.is_empty() {
        rules.push(json!({"domain_suffix": domains, "action": "route", "outbound": "direct"}));
    }
    c["route"]["rules"] = Value::Array(rules);
    Ok(c)
}

/// The configuration of a sharing-link import: nodes, strategy groups, listeners, overlay.
pub fn generate(saved: &Value) -> Result<Value> {
    let driver = js::string(g(saved, "driver"));
    let groups = js::array(g(saved, "groups"));
    let mut c = if has_nodes(saved) && !groups.is_empty() {
        let normalized = normalize_groups(&Value::Array(groups), &driver)?;
        generate_with_groups(saved, &driver, &js::array(&normalized))?
    } else if has_nodes(saved) {
        share::generate(saved)?
    } else {
        base(&driver)
    };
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
    files::apply(&mut c, &driver, g(saved, "rule_sets"))?;
    if has_nodes(saved) {
        let options = share::options(g(saved, "options"))?;
        crate::tproxy::apply(&mut c, &driver, &options, g(saved, "rule_sets"))?;
    }
    if let Some(top) = overlay(&js::string(js::or(g(saved, "overlay"), &json!(""))))? {
        merge(&mut c, &top);
    }
    Ok(c)
}

// ------------------------------------------------------------ Mihomo YAML

/// A top-level mapping key of a block-style YAML document line.
pub(crate) fn top_key(line: &str) -> Option<String> {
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

/// The inbound of an exit with `kernel_tcp`, next to its TUN.
pub const TCP_INBOUND: &str = "veer-tcp";

/// The Mihomo listener of an exit with `kernel_tcp`.
pub fn mihomo_tcp_listener(p: &Value) -> Option<Value> {
    let port = g(p, "tcp_port").as_u64()?;
    Some(json!({"name": TCP_INBOUND, "type": "tproxy", "listen": "127.0.0.1", "port": port, "udp": false}))
}

/// Whether a native Mihomo document has this top-level key.
pub fn has_top_key(text: &str, key: &str) -> bool {
    text.lines().any(|line| top_key(line).is_some_and(|found| found == key))
}

/// What Veer writes into a Mihomo configuration for this role.
pub fn mihomo_owned(p: &Value, hijack: &Value, controller: Option<(u16, &str)>) -> Map<String, Value> {
    let mut set = Map::new();
    if js::string(g(p, "role")) == "service" {
        set.insert("tun".into(), json!({"enable": false}));
    } else {
        let slot = js::string(g(p, "slot"));
        let tun_address = format!("198.18.{slot}.1/30");
        let tun_address_v6 = format!("fdfe:dcba:9876:{slot}::1/126");
        // Mihomo negotiates TUN offloads only when asked (gso). The plugin keeps
        // the segmented boundary unless the kernel then reports vnet headers and
        // TSO/GSO on the TUN, so a core that ignores the option stays per-packet.
        set.insert(
            "tun".into(),
            json!({"enable": true, "device": p["interface"], "stack": "gvisor", "mtu": p["mtu"],
                "inet4-address": [tun_address], "inet6-address": [tun_address_v6],
                "auto-route": false, "auto-redirect": false,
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
