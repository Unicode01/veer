//! Transparent-proxy switches of a sharing-link import (DESIGN-V2.md §4.7):
//! block QUIC, keep strategy-group choices across restarts, IPv6 handling,
//! and DNS split by domain, rule set or GeoSite category while the core
//! answers the LAN's DNS. Each core gets its own syntax; this runs after the
//! nodes, groups and rule-set rules are in place and before the overlay.

use veer_plugin::js::{self, get as g};
use veer_plugin::{json, Map, Result, Value};

use crate::fail;
use crate::files::{rule_file, RuleFile, DIR};

const QUIC_RULE: &str = "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT";

fn invalid(message: &str) -> veer_plugin::Error {
    fail("rule_set_invalid", message)
}

fn strings(value: &Value) -> Vec<String> {
    js::array(value).iter().map(js::string).collect()
}

/// The domain entries `o` sends to the direct DNS: its own list, and with
/// dns_follow_rules the direct domains and the rule sets routed DIRECT.
fn direct_entries(o: &Value, rule_sets: &Value, driver: &str) -> Vec<String> {
    let mut out = strings(&o["dns_direct"]);
    if js::is_true(&o["dns_follow_rules"]) {
        out.extend(strings(&o["direct_domains"]));
        for rule in js::array(rule_sets) {
            if js::text(g(&rule, "target")) != "DIRECT" {
                continue;
            }
            let file = js::text(g(&rule, "file"));
            match rule_file(&file) {
                Some(RuleFile::Provider(_)) if driver == "mihomo" && js::text(g(&rule, "behavior")) == "domain" => out.push(format!("rule-set:{file}")),
                Some(RuleFile::Geo("GeoSite.dat")) if driver == "mihomo" => out.push(format!("geosite:{}", js::text(g(&rule, "value")).to_ascii_lowercase())),
                Some(RuleFile::RuleSet(_)) if driver == "sing_box" => out.push(format!("rule-set:{file}")),
                _ => {}
            }
        }
    }
    let mut seen = Vec::new();
    out.retain(|e| {
        let fresh = !seen.contains(e);
        seen.push(e.clone());
        fresh
    });
    out
}

/// Applies the switches of `o` (normalized options) to a generated
/// configuration. `rule_sets` are the profile's rule-set rules.
pub fn apply(c: &mut Value, driver: &str, o: &Value, rule_sets: &Value) -> Result<()> {
    match driver {
        "mihomo" => mihomo(c, o, rule_sets),
        "sing_box" => sing_box(c, o, rule_sets),
        _ if crate::share::xray_unsupported(o) => Err(invalid("Xray configurations cannot block QUIC, keep selections, filter IPv6, split DNS or use DoH")),
        _ => Ok(()),
    }
}

/// The nameserver-policy key of an entry, declaring a rule provider the
/// routing rules do not already declare.
fn mihomo_key(c: &mut Value, entry: &str) -> Result<String> {
    if let Some(file) = entry.strip_prefix("rule-set:") {
        let Some(RuleFile::Provider(format)) = rule_file(file) else {
            return Err(invalid(&format!("{file} is not a Mihomo rule set; use .mrs, .yaml, .yml, .txt or .list")));
        };
        let declared = g(g(c, "rule-providers"), file).clone();
        if declared.is_null() {
            if !c["rule-providers"].is_object() {
                c["rule-providers"] = json!({});
            }
            c["rule-providers"][file] = json!({"type": "file", "behavior": "domain", "format": format, "path": format!("./{DIR}/{file}")});
        } else if js::text(g(&declared, "behavior")) != "domain" {
            return Err(invalid(&format!("{file} is routed as {}; DNS entries need a domain rule set", js::text(g(&declared, "behavior")))));
        }
        return Ok(format!("rule-set:{file}"));
    }
    if entry.starts_with("geosite:") {
        return Ok(entry.to_string());
    }
    Ok(format!("+.{entry}"))
}

fn with_param(server: &str, param: &str) -> String {
    if server.contains('#') { format!("{server}&{param}") } else { format!("{server}#{param}") }
}

fn mihomo(c: &mut Value, o: &Value, rule_sets: &Value) -> Result<()> {
    if js::is_true(&o["block_quic"]) {
        let mut rules = js::array(g(c, "rules"));
        rules.insert(0, json!(QUIC_RULE));
        c["rules"] = Value::Array(rules);
    }
    if js::is_true(&o["persist_selection"]) {
        c["profile"] = json!({"store-selected": true});
    }
    let mode = js::text(&o["ipv6_mode"]);
    match mode.as_str() {
        "ipv4_only" => {
            c["ipv6"] = json!(false);
            c["dns"]["ipv6"] = json!(false);
        }
        "block_listed" => c["dns"]["ipv6"] = json!(true),
        _ => {}
    }
    if !js::is_true(&o["dns_hijack"]) {
        return Ok(());
    }
    // The proxy nameserver, as share.rs or the groups wrote it.
    let proxy = js::array(&c["dns"]["nameserver"]).first().map(js::string).unwrap_or_default();
    let direct = js::text(&o["direct_dns"]);
    let mut policy = Map::new();
    for entry in direct_entries(o, rule_sets, "mihomo") {
        let key = mihomo_key(c, &entry)?;
        policy.insert(key, json!(direct));
    }
    if mode == "block_listed" {
        for entry in strings(&o["ipv6_block"]) {
            let key = mihomo_key(c, &entry)?;
            let base = policy.get(&key).map(js::string).unwrap_or_else(|| proxy.clone());
            policy.insert(key, json!(with_param(&base, "disable-ipv6=true")));
        }
    }
    if !policy.is_empty() {
        let policy: Map<String, Value> = policy.into_iter().map(|(k, v)| (k, json!([v]))).collect();
        c["dns"]["nameserver-policy"] = Value::Object(policy);
    }
    Ok(())
}

/// Splits entries into domain suffixes and rule-set tags, declaring the
/// rule sets route.rule_set does not have yet.
fn sing_box_match(c: &mut Value, entries: &[String]) -> Result<(Vec<String>, Vec<String>)> {
    let (mut suffixes, mut sets) = (Vec::new(), Vec::new());
    for entry in entries {
        if entry.starts_with("geosite:") {
            return Err(invalid("sing-box has no GeoSite database; use a sing-box rule set (.srs or .json) instead"));
        }
        let Some(file) = entry.strip_prefix("rule-set:") else {
            suffixes.push(entry.clone());
            continue;
        };
        let Some(RuleFile::RuleSet(format)) = rule_file(file) else {
            return Err(invalid(&format!("{file} is not a sing-box rule set; use .srs or .json")));
        };
        let mut declared = js::array(g(&c["route"], "rule_set"));
        if !declared.iter().any(|s| js::text(g(s, "tag")) == file) {
            declared.push(json!({"type": "local", "tag": file, "format": format, "path": format!("{DIR}/{file}")}));
            c["route"]["rule_set"] = Value::Array(declared);
        }
        sets.push(file.to_string());
    }
    Ok((suffixes, sets))
}

fn sing_box(c: &mut Value, o: &Value, rule_sets: &Value) -> Result<()> {
    if !c["route"].is_object() {
        c["route"] = json!({});
    }
    let mode = js::text(&o["ipv6_mode"]);
    let mut first = Vec::new();
    if js::is_true(&o["block_quic"]) {
        first.push(json!({"network": "udp", "port": 443, "action": "reject"}));
    }
    if mode == "ipv4_only" {
        first.push(json!({"ip_version": 6, "action": "reject"}));
    }
    if !first.is_empty() {
        // After sniffing and the DNS hijack, before any routing.
        let mut rules = js::array(g(&c["route"], "rules"));
        let at = rules.iter().position(|r| !matches!(js::text(g(r, "action")).as_str(), "sniff" | "hijack-dns")).unwrap_or(rules.len());
        rules.splice(at..at, first);
        c["route"]["rules"] = Value::Array(rules);
    }
    if js::is_true(&o["persist_selection"]) {
        if !c["experimental"].is_object() {
            c["experimental"] = json!({});
        }
        c["experimental"]["cache_file"] = json!({"enabled": true, "path": "cache.db"});
    }
    if mode == "block_listed" {
        c["dns"]["strategy"] = json!("prefer_ipv4");
    }
    if !js::is_true(&o["dns_hijack"]) {
        return Ok(());
    }
    let mut dns_rules = js::array(g(&c["dns"], "rules"));
    if mode == "block_listed" {
        let (suffixes, sets) = sing_box_match(c, &strings(&o["ipv6_block"]))?;
        // An empty answer for AAAA: listed names resolve to IPv4 only.
        if !suffixes.is_empty() {
            dns_rules.push(json!({"query_type": ["AAAA"], "domain_suffix": suffixes, "action": "predefined", "rcode": "NOERROR"}));
        }
        if !sets.is_empty() {
            dns_rules.push(json!({"query_type": ["AAAA"], "rule_set": sets, "action": "predefined", "rcode": "NOERROR"}));
        }
    }
    let (suffixes, sets) = sing_box_match(c, &direct_entries(o, rule_sets, "sing_box"))?;
    if !suffixes.is_empty() || !sets.is_empty() {
        let mut servers = js::array(g(&c["dns"], "servers"));
        servers.push(json!({"type": "udp", "tag": "local", "server": o["direct_dns"]}));
        c["dns"]["servers"] = Value::Array(servers);
        if !suffixes.is_empty() {
            dns_rules.push(json!({"domain_suffix": suffixes, "action": "route", "server": "local"}));
        }
        if !sets.is_empty() {
            dns_rules.push(json!({"rule_set": sets, "action": "route", "server": "local"}));
        }
    }
    if !dns_rules.is_empty() {
        c["dns"]["rules"] = Value::Array(dns_rules);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share;

    fn opts(raw: Value) -> Value {
        share::options(&raw).unwrap()
    }

    #[test]
    fn mihomo_switches() {
        let mut c = json!({"ipv6": true, "rules": ["DOMAIN-SUFFIX,example.cn,DIRECT", "MATCH,Proxy"],
            "dns": {"nameserver": ["https://dns.google/dns-query#Proxy"]}, "rule-providers": {"cn-ip.mrs": {"behavior": "ipcidr"}}});
        let o = opts(json!({"block_quic": true, "persist_selection": true, "ipv6_mode": "block_listed", "dns_hijack": true,
            "proxy_dns": "https://dns.google/dns-query", "ipv6_block": "netflix.com\nrule-set:stream.mrs\ngeosite:cn",
            "dns_direct": ["example.cn", "rule-set:cn.list", "geosite:cn"], "direct_dns": "119.29.29.29"}));
        apply(&mut c, "mihomo", &o, &Value::Null).unwrap();
        assert_eq!(c["rules"][0], QUIC_RULE);
        assert_eq!(c["profile"], json!({"store-selected": true}));
        assert_eq!((c["ipv6"].clone(), c["dns"]["ipv6"].clone()), (json!(true), json!(true)));
        let policy = &c["dns"]["nameserver-policy"];
        assert_eq!(policy["+.example.cn"], json!(["119.29.29.29"]));
        assert_eq!(policy["rule-set:cn.list"], json!(["119.29.29.29"]));
        // On both lists: the direct server without AAAA answers.
        assert_eq!(policy["geosite:cn"], json!(["119.29.29.29#disable-ipv6=true"]));
        assert_eq!(policy["+.netflix.com"], json!(["https://dns.google/dns-query#Proxy&disable-ipv6=true"]));
        assert_eq!(policy["rule-set:stream.mrs"], json!(["https://dns.google/dns-query#Proxy&disable-ipv6=true"]));
        // Rule sets named only for DNS are declared as domain providers.
        assert_eq!(c["rule-providers"]["cn.list"], json!({"type": "file", "behavior": "domain", "format": "text", "path": "./veer-rulesets/cn.list"}));
        assert_eq!(c["rule-providers"]["stream.mrs"]["behavior"], "domain");
        // An IP-range provider cannot split DNS; sing-box files are not Mihomo's.
        for entry in ["rule-set:cn-ip.mrs", "rule-set:cn.srs"] {
            let mut c = json!({"rules": [], "dns": {"nameserver": ["1.1.1.1#veer-node"]}, "rule-providers": {"cn-ip.mrs": {"behavior": "ipcidr"}}});
            let o = opts(json!({"dns_hijack": true, "dns_direct": [entry]}));
            assert!(apply(&mut c, "mihomo", &o, &Value::Null).unwrap_err().to_string().contains("rule_set_invalid"), "{entry}");
        }
        // IPv4 only turns IPv6 off everywhere; without the hijack DNS is untouched.
        let mut c = json!({"ipv6": true, "rules": ["MATCH,veer-node"], "dns": {"nameserver": ["223.5.5.5"]}});
        apply(&mut c, "mihomo", &opts(json!({"ipv6_mode": "ipv4_only", "dns_direct": ["example.cn"]})), &Value::Null).unwrap();
        assert_eq!((c["ipv6"].clone(), c["dns"]["ipv6"].clone()), (json!(false), json!(false)));
        assert!(c["dns"]["nameserver-policy"].is_null());
    }

    #[test]
    fn mihomo_dns_can_follow_the_direct_rules() {
        let mut c = json!({"rules": ["MATCH,veer-node"], "dns": {"nameserver": ["1.1.1.1#veer-node"]}, "rule-providers": {"cn.mrs": {"behavior": "domain"}}});
        let o = opts(json!({"dns_hijack": true, "dns_follow_rules": true, "direct_domains": "lan.example"}));
        let rules = json!([{"file": "cn.mrs", "behavior": "domain", "target": "DIRECT"}, {"file": "ip.mrs", "behavior": "ipcidr", "target": "DIRECT"},
            {"file": "GeoSite.dat", "value": "CN", "target": "DIRECT"}, {"file": "ads.mrs", "behavior": "domain", "target": "REJECT"}]);
        apply(&mut c, "mihomo", &o, &rules).unwrap();
        // The direct DNS defaults to the bootstrap server.
        assert_eq!(c["dns"]["nameserver-policy"], json!({"+.lan.example": ["223.5.5.5"], "geosite:cn": ["223.5.5.5"], "rule-set:cn.mrs": ["223.5.5.5"]}));
    }

    #[test]
    fn sing_box_switches() {
        let mut c = json!({"dns": {"servers": [{"tag": "bootstrap"}, {"tag": "remote"}], "final": "remote", "strategy": "ipv4_only"},
            "route": {"rules": [{"action": "sniff"}, {"port": 53, "action": "hijack-dns"}, {"ip_cidr": ["10.0.0.0/8"], "action": "route", "outbound": "direct"}],
                "rule_set": [{"type": "local", "tag": "cn.srs", "format": "binary", "path": "veer-rulesets/cn.srs"}]},
            "experimental": {"clash_api": {}}});
        let o = opts(json!({"block_quic": true, "persist_selection": true, "ipv6_mode": "block_listed", "dns_hijack": true, "ipv6_block": ["netflix.com", "rule-set:stream.json"],
            "dns_direct": ["example.cn", "rule-set:cn.srs"], "direct_dns": "119.29.29.29"}));
        apply(&mut c, "sing_box", &o, &Value::Null).unwrap();
        let rules = js::array(&c["route"]["rules"]);
        assert_eq!(rules[2], json!({"network": "udp", "port": 443, "action": "reject"}));
        assert_eq!(rules[3]["ip_cidr"], json!(["10.0.0.0/8"]));
        assert_eq!(c["experimental"], json!({"clash_api": {}, "cache_file": {"enabled": true, "path": "cache.db"}}));
        assert_eq!(c["dns"]["strategy"], "prefer_ipv4");
        assert_eq!(c["dns"]["servers"][2], json!({"type": "udp", "tag": "local", "server": "119.29.29.29"}));
        assert_eq!(
            c["dns"]["rules"],
            json!([
                {"query_type": ["AAAA"], "domain_suffix": ["netflix.com"], "action": "predefined", "rcode": "NOERROR"},
                {"query_type": ["AAAA"], "rule_set": ["stream.json"], "action": "predefined", "rcode": "NOERROR"},
                {"domain_suffix": ["example.cn"], "action": "route", "server": "local"},
                {"rule_set": ["cn.srs"], "action": "route", "server": "local"}
            ])
        );
        // Declared once, by the routing rules or here.
        assert_eq!(js::array(&c["route"]["rule_set"]).len(), 2);
        assert_eq!(c["route"]["rule_set"][1], json!({"type": "local", "tag": "stream.json", "format": "source", "path": "veer-rulesets/stream.json"}));
        // IPv4 only rejects IPv6 connections; GeoSite and Mihomo files are refused.
        let mut c = json!({"dns": {"strategy": "ipv4_only"}, "route": {"rules": []}});
        apply(&mut c, "sing_box", &opts(json!({"ipv6_mode": "ipv4_only"})), &Value::Null).unwrap();
        assert_eq!(c["route"]["rules"], json!([{"ip_version": 6, "action": "reject"}]));
        for entry in ["geosite:cn", "rule-set:cn.mrs"] {
            let mut c = json!({"dns": {"servers": []}, "route": {"rules": []}});
            assert!(apply(&mut c, "sing_box", &opts(json!({"dns_hijack": true, "dns_direct": [entry]})), &Value::Null).is_err(), "{entry}");
        }
    }

    #[test]
    fn generated_configs_carry_the_switches() {
        let links = "trojan://secret@node.example:443?sni=example.com#one\ntrojan://secret@two.example:443?sni=example.com#two";
        let options = json!({"dns_hijack": true, "block_quic": true, "persist_selection": true, "proxy_dns": "https://dns.google:8443/dns-query",
            "dns_direct": ["example.cn"], "direct_dns": "119.29.29.29", "ipv6_mode": "block_listed", "ipv6_block": ["netflix.com"]});
        // Mihomo with strategy groups: the proxy DNS goes through the first group.
        let saved = json!({"veer_proxy": 1, "driver": "mihomo", "links": links, "selected": 0, "options": options,
            "groups": [{"name": "Proxy", "type": "select", "nodes": ["*"]}]});
        let c = crate::coreconf::generate(&saved).unwrap();
        assert_eq!(c["rules"][0], QUIC_RULE);
        assert_eq!(js::array(&c["rules"]).last().unwrap(), "MATCH,Proxy");
        assert_eq!(c["dns"]["nameserver"], json!(["https://dns.google:8443/dns-query#Proxy"]));
        assert_eq!(c["dns"]["nameserver-policy"]["+.netflix.com"], json!(["https://dns.google:8443/dns-query#Proxy&disable-ipv6=true"]));
        assert_eq!(c["dns"]["nameserver-policy"]["+.example.cn"], json!(["119.29.29.29"]));
        assert_eq!(c["profile"]["store-selected"], true);
        // sing-box without groups: DoH through the node, resolved by the bootstrap server.
        let saved = json!({"veer_proxy": 1, "driver": "sing_box", "links": links, "selected": 1, "options": options});
        let c = crate::coreconf::generate(&saved).unwrap();
        assert_eq!(
            c["dns"]["servers"],
            json!([{"type": "udp", "tag": "bootstrap", "server": "223.5.5.5"},
                {"type": "https", "tag": "remote", "server": "dns.google", "server_port": 8443, "path": "/dns-query", "domain_resolver": "bootstrap", "detour": "veer-node"},
                {"type": "udp", "tag": "local", "server": "119.29.29.29"}])
        );
        assert_eq!(c["route"]["rules"][0]["action"], "hijack-dns");
        assert_eq!(c["route"]["rules"][1], json!({"network": "udp", "port": 443, "action": "reject"}));
        assert_eq!(c["experimental"]["cache_file"]["enabled"], true);
        // An IPv4 DoH server needs no resolver; an overlay still wins.
        let saved = json!({"veer_proxy": 1, "driver": "sing_box", "links": links, "options": {"dns_hijack": true, "proxy_dns": "https://1.1.1.1/dns-query"},
            "overlay": "{\"dns\": {\"strategy\": \"prefer_ipv6\"}}"});
        let c = crate::coreconf::generate(&saved).unwrap();
        assert_eq!(c["dns"]["servers"][1], json!({"type": "https", "tag": "remote", "server": "1.1.1.1", "path": "/dns-query", "detour": "veer-node"}));
        assert_eq!(c["dns"]["strategy"], "prefer_ipv6");
        // Xray takes none of them, saved through either path.
        let xray = json!({"veer_proxy": 1, "driver": "xray", "links": links, "options": {"block_quic": true}});
        assert!(crate::coreconf::generate(&xray).is_err());
        assert!(share::create("xray", &json!(links), &json!(0), &json!({"proxy_dns": "https://1.1.1.1/dns-query"}), &Value::Null).is_err());
        assert!(share::create("xray", &json!(links), &json!(0), &json!({"dns_hijack": true}), &Value::Null).is_ok());
    }

    #[test]
    fn options_round_trip_and_refusals() {
        // Defaults stay as before: no new keys.
        assert_eq!(opts(json!({})), json!({"direct_cidrs": [], "direct_domains": [], "dns_hijack": false, "bootstrap_dns": "223.5.5.5", "proxy_dns": "1.1.1.1"}));
        let o = opts(json!({"dns_direct": " .Example.CN \n*.foo.example\nrule-set:CN.mrs\ngeosite:CN\nexample.cn", "ipv6_block": "", "block_quic": "1"}));
        assert_eq!(o["dns_direct"], json!(["example.cn", "foo.example", "rule-set:CN.mrs", "geosite:cn"]));
        assert_eq!(o["block_quic"], true);
        assert_eq!(o["direct_dns"], "223.5.5.5");
        assert!(o["ipv6_block"].is_null());
        assert_eq!(opts(json!({"proxy_dns": "https://dns.alidns.com:443/dns-query"}))["proxy_dns"], "https://dns.alidns.com:443/dns-query");
        for bad in [
            json!({"ipv6_mode": "both"}),
            json!({"ipv6_mode": "block_listed"}),
            json!({"dns_direct": ["10.0.0.1"]}),
            json!({"dns_direct": ["rule-set:../x.mrs"]}),
            json!({"dns_direct": ["rule-set:GeoSite.dat"]}),
            json!({"dns_direct": ["geosite:"]}),
            json!({"dns_direct": ["a b"]}),
            json!({"direct_dns": "host.example", "dns_direct": ["example.cn"]}),
            json!({"proxy_dns": "http://dns.google/dns-query"}),
            json!({"proxy_dns": "https://dns.google/dns-query?x=1"}),
            json!({"proxy_dns": "https://dns.google:99999/dns-query"}),
            json!({"persist_selection": "perhaps"}),
        ] {
            assert!(share::options(&bad).is_err(), "{bad}");
        }
    }
}
