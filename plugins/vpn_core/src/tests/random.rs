//! Random and damaged input for what providers and cores send:
//! subscriptions, share links, the answers of a control API. Rule sets,
//! zstd frames and the bounds of JSON have theirs next to the parsers.

use veer_plugin::testing::fuzz::{self, Fuzz};

use super::*;
use crate::api_page::{self, Page};
use crate::subs::{parse_clash_yaml_proxies, parse_subscription_body};
use crate::{coreconf, share};

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Outbounds of every kind a subscription may have, sing-box's fields and
/// Mihomo's.
fn outbounds() -> Vec<Value> {
    vec![
        json!({"type": "shadowsocks", "tag": "HK 01", "server": "192.0.2.10", "server_port": 8388, "method": "aes-128-gcm", "password": "p:w@1"}),
        json!({"type": "trojan", "tag": "SG & 02", "server": "sg.example.com", "server_port": 443, "password": "pw", "tls": {"enabled": true, "server_name": "sni.example.com", "insecure": true}, "transport": {"type": "grpc", "service_name": "svc"}}),
        json!({"type": "vless", "tag": "香港 03", "server": "2001:db8::3", "server_port": 443, "uuid": UUID, "flow": "xtls-rprx-vision", "tls": {"enabled": true, "server_name": "a.example", "utls": {"fingerprint": "chrome"}, "reality": {"public_key": KEY, "short_id": "ab"}}}),
        json!({"type": "vless", "name": "US 04", "server": "us.example.com", "port": 8443, "uuid": UUID, "tls": true, "servername": "b.example", "network": "ws", "ws-opts": {"path": "/a?b", "headers": {"Host": "h.example"}}}),
        json!({"type": "vmess", "name": "JP 05", "server": "jp.example.com", "port": 80, "uuid": UUID, "cipher": "auto", "network": "ws", "ws-opts": {"path": "/x"}}),
        json!({"type": "hysteria2", "name": "KR 06", "server": "192.0.2.16", "port": 443, "password": "hy", "sni": "hy.example", "obfs": "salamander", "obfs-password": "ob"}),
        json!({"type": "anytls", "name": "DE 07", "server": "192.0.2.17", "port": 443, "password": "any", "sni": "any.example"}),
        json!({"type": "selector", "tag": "Proxy", "outbounds": ["HK 01"]}),
        json!({"type": "direct", "tag": "direct"}),
    ]
}

/// The same body in every format, whole.
fn bodies() -> [String; 5] {
    let json = json!({"log": {}, "outbounds": outbounds()}).to_string();
    let (_, entries, _) = parse_subscription_body("s", &json).unwrap();
    assert_eq!(entries.len(), 7);
    let links = entries.iter().map(|e| e.uri.as_str()).collect::<Vec<_>>().join("\r\n");
    let flow: String = outbounds().iter().map(|o| format!("  - {o}\n")).collect();
    let mut block = String::new();
    for outbound in outbounds() {
        for (n, (key, value)) in outbound.as_object().unwrap().iter().enumerate() {
            block.push_str(if n == 0 { "  - " } else { "    " });
            match value {
                Value::Object(fields) => {
                    block.push_str(&format!("{key}:\n"));
                    fields.iter().for_each(|(key, value)| block.push_str(&format!("        {key}: {value}\n")));
                }
                value => block.push_str(&format!("{key}: {value}\n")),
            }
        }
    }
    [json, format!("# a list\n{links}"), b64(&links), format!("port: 1\nproxies:\n{flow}rules: []\n"), format!("proxies: # list\n{block}proxy-groups:\n")]
}

/// What may be stored of an answer, whatever it was. The number of nodes.
fn check(body: &str) -> usize {
    let (entries, skipped) = match parse_subscription_body("s", body) {
        Ok((_, entries, skipped)) => (entries, skipped),
        Err(err) => {
            assert!(err.message().starts_with("[sub_parse_failed]") && err.message().len() < 200, "{err}");
            return 0;
        }
    };
    assert!((1..=128).contains(&entries.len()) && skipped <= body.len());
    let links = entries.iter().map(|e| e.uri.as_str()).collect::<Vec<_>>().join("\n");
    assert!(links.len() <= share::LIMIT && links.lines().count() == entries.len());
    // The stored list gives the same nodes again.
    let (format, again, skipped) = parse_subscription_body("s", &links).unwrap();
    assert_eq!((format, &again, skipped), ("links", &entries, 0));
    let mut ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), entries.len());
    for entry in &entries {
        assert!(!entry.uri.contains(char::is_control) && !entry.name.contains(['\n', '\r', '\0']), "{entry:?}");
        assert!(share::hostname(&entry.server).is_ok() && (1..=65535).contains(&entry.port), "{entry:?}");
    }
    // Every core takes the nodes marked as its own.
    for driver in ["mihomo", "sing_box", "xray"] {
        let list: Vec<&str> = entries.iter().filter(|e| e.compatible_drivers.contains(&driver)).map(|e| e.uri.as_str()).collect();
        if !list.is_empty() {
            let saved = share::create(driver, &json!(list.join("\n")), &json!(list.len() - 1), &json!({}), &Value::Null).unwrap();
            coreconf::generate(&saved).unwrap_or_else(|err| panic!("{driver}: {err}: {list:?}"));
            assert_eq!(js::array(&share::metadata(&saved).unwrap()["nodes"]).len(), list.len());
        }
    }
    entries.len()
}

#[test]
fn damaged_subscriptions_give_whole_nodes_or_an_error() {
    let bodies = bodies();
    assert!(bodies.iter().all(|body| check(body) >= 4), "{:?}", bodies.each_ref().map(|body| check(body)));
    let tokens = [
        "\n", "\r", "\0", "\\n", "\\u0000", "%0a", "%00", "%", "://", "ss://", "vmess://", "trojan://a@b.example:1#x", "#", "?", "&", "=", "@", ":", "[", "]", "{", "}", "{a:", ",", "\"", "'", "- ", "  - ",
        "proxies:", "proxies: ", "\"outbounds\":", "{\"\":0},", "\"server\":", "server: ", "name: ", "tls: {", "\u{feff}", "\u{2028}",
    ];
    let mut read = 0;
    fuzz::run("subscriptions", 250, |fuzz| {
        let body = &bodies[fuzz.below(bodies.len())];
        let body = fuzz.damaged_text(body, &tokens);
        read += usize::from(check(&body) > 0);
    });
    assert!(read > 120, "{read} subscriptions read");
}

/// The nesting and the number of values of a parsed node.
fn extent(value: &Value) -> (usize, usize) {
    let inner = value.as_object().into_iter().flat_map(|fields| fields.values()).map(extent);
    let (depth, count) = inner.fold((0, 0), |(depth, count), (d, c)| (depth.max(d), count + c + 1));
    (depth + usize::from(value.is_object()), count)
}

#[test]
fn yaml_nodes_stay_small() {
    let pieces = ["{", "}", "{a: ", "b: {", ", ", ":", "'", "\"", "\n", "\n- ", "\n  - ", "\n    ", "\n      d:", "\n        e: 2", "#", " #", "[", "]", "k: ", "é"];
    let deep = parse_clash_yaml_proxies(&format!("proxies:\n- {}x{}\n", "{a: ".repeat(20), "}".repeat(20)));
    assert_eq!(extent(&deep[0]), (8, 8));
    let mut most = 0;
    fuzz::run("yaml nodes", 1000, |fuzz| {
        let mut text = "proxies:\n".to_string();
        let flow = fuzz.one_in(3);
        text.push_str(if flow { "- {a: {" } else { "- a: 1\n" });
        for _ in 0..fuzz.below(60) {
            let many = if fuzz.one_in(8) { 1 + fuzz.below(400) } else { 1 };
            if fuzz.one_in(5) {
                let end = if flow { ", " } else { "\n    " };
                (0..many).for_each(|n| text.push_str(&format!("k{n}: 1{end}")));
            } else {
                let piece = fuzz.pick(&pieces);
                text.push_str(&if flow { piece.replace('\n', " ") } else { piece.to_string() }.repeat(many));
            }
        }
        if flow {
            text.push_str(&"}".repeat(2 + fuzz.below(20)));
        }
        let nodes = parse_clash_yaml_proxies(&text);
        assert!(nodes.len() <= 256);
        for node in &nodes {
            let (depth, count) = extent(node);
            // A block map stands above the flow maps in it.
            assert!(depth <= 9 && count <= 256, "{depth} {count}");
            most = most.max(count);
        }
        check(&text);
    });
    assert!(most >= 200, "{most}");
}

/// Text a provider may put into a name or a password.
fn word(fuzz: &mut Fuzz) -> String {
    let odd = ["a", "B", "0", " ", "%", "%41", "#", "?", "&", "=", "+", "/", "@", ":", ";", "|", "\"", "'", "\\", "<", "é", "香", "\u{1f1ed}\u{1f1f0}", "\u{2028}", "\n", "\t", "\0"];
    (0..1 + fuzz.below(12)).map(|_| fuzz.pick(&odd)).collect()
}

#[test]
fn a_link_made_of_a_node_reads_as_that_node() {
    let plain = |text: &str| !text.chars().any(|c| c.is_ascii_control());
    let mut read = 0;
    fuzz::run("structured nodes", 400, |fuzz| {
        let (name, secret) = (word(fuzz), word(fuzz));
        let server = fuzz.pick(&["a.example", "192.0.2.1", "2001:db8::1", "[2001:db8::1]"]);
        let port = 1 + fuzz.below(65535);
        let (kind, field) = [("ss", "password"), ("trojan", "password"), ("hysteria2", "password"), ("anytls", "password"), ("vless", "uuid"), ("vmess", "uuid")][fuzz.below(6)];
        let secret = if field == "uuid" { UUID.to_string() } else { secret };
        let mut node = json!({"type": kind, "name": name, "server": server, "port": port, "cipher": if kind == "ss" { "aes-256-gcm" } else { "auto" }});
        node[field] = json!(secret);
        let body = json!({"outbounds": [node]}).to_string();
        check(&body);
        // A trimmed secret, as every text of a node.
        let secret = secret.trim_matches(|c: char| c.is_whitespace());
        let Ok((_, entries, _)) = parse_subscription_body("s", &body) else {
            assert!(secret.is_empty() || !plain(secret), "{node}");
            return;
        };
        read += 1;
        let parsed = share::parse(&json!(entries[0].uri), "mihomo").unwrap().remove(0);
        assert_eq!((parsed["server"].as_str().unwrap(), parsed["port"].as_u64().unwrap()), (server.trim_matches(['[', ']']), port as u64));
        assert_eq!(parsed[field], json!(secret), "{node}");
        let shown: String = name.trim().chars().filter(|c| !c.is_ascii_control()).collect();
        let got = js::string(&parsed["name"]);
        assert!(if shown.trim().is_empty() { !got.is_empty() } else { got == shown || got == shown.trim() }, "{got:?} of {name:?}");
    });
    assert!(read > 250, "{read}");
}

/// What is saved for an exit reads back as it was, and saving that again
/// changes nothing.
#[test]
fn a_saved_import_reads_back() {
    let entries = parse_subscription_body("s", &bodies()[0]).unwrap().1;
    let mut made = 0;
    fuzz::run("saved imports", 400, |fuzz| {
        let driver = fuzz.pick(&["mihomo", "sing_box", "xray"]);
        let mut links: Vec<&str> = entries.iter().filter(|e| e.compatible_drivers.contains(&driver)).map(|e| e.uri.as_str()).collect();
        for _ in 0..fuzz.below(3) {
            links.swap_remove(fuzz.below(links.len()));
        }
        let count = links.len();
        let mut options = json!({
            "direct_cidrs": (0..fuzz.below(3)).map(|n| format!("10.{n}.0.0/16")).collect::<Vec<_>>().join(fuzz.pick(&["\n", ",", " , "])),
            "direct_domains": [fuzz.pick(&["*.A.example", ".b.example", "c.example"])],
            "dns_hijack": fuzz.one_in(2),
            "proxy_dns": fuzz.pick(&["9.9.9.9", "https://dns.example:8443/dns-query"]),
        });
        if fuzz.one_in(2) {
            options["dns_direct"] = json!([if driver == "mihomo" { "rule-set:cn.mrs" } else { "rule-set:cn.srs" }, "*.D.example", "d.example"]);
            options["ipv6_mode"] = json!(fuzz.pick(&["", "ipv4_only", "block_listed", "other"]));
        }
        if fuzz.one_in(3) {
            let text = fuzz.damaged_text(&options.to_string(), &["\"", "0", "/", "null", ",", "[]", "{}"]);
            options = serde_json::from_str(&text).unwrap_or(options);
        }
        let via: Vec<usize> = (0..fuzz.below(3)).map(|_| fuzz.below(count + 1)).collect();
        let selected = fuzz.below(count + 1);
        let source = json!(links.join("\n"));
        let Ok(saved) = share::create(driver, &source, &json!(selected), &options, &json!(via)) else { return };
        made += 1;
        let saved: Value = serde_json::from_str(&saved.to_string()).unwrap();
        assert_eq!(saved["links"], source);
        let shown = share::metadata(&saved).unwrap();
        let nodes = share::parse(&source, driver).unwrap();
        assert_eq!(js::array(&shown["nodes"]), nodes.iter().map(|n| json!({"name": n["name"], "type": n["type"]})).collect::<Vec<_>>());
        assert_eq!((&shown["selected"], &shown["via"], &shown["options"]), (&json!(selected), &json!(via), &saved["options"]));
        assert_eq!(share::create(driver, &source, &shown["selected"], &shown["options"], &shown["via"]).unwrap(), saved);
        coreconf::generate(&saved).unwrap();
    });
    assert!(made > 50, "{made}");
}

#[test]
fn answers_of_a_core_fit_the_page() {
    let proxy = json!({"name": "a", "type": "Selector", "now": "b", "all": ["b", "c"], "history": [{"delay": 3}]});
    let answers = [
        ("connections", json!({"uploadTotal": 1, "connections": [{"id": "1", "upload": 5, "download": 7, "start": "2026", "chains": ["a"], "metadata": {"host": "a.example"}}, {"id": "2"}]})),
        ("rules", json!({"rules": [{"type": "Domain", "payload": "a.example", "proxy": "DIRECT", "size": -1}]})),
        ("proxies", json!({"proxies": {"a": proxy}})),
        ("group", json!({"proxies": [proxy]})),
        ("proxies/a", proxy.clone()),
        ("providers/proxies", json!({"providers": {"p": {"name": "p", "proxies": [proxy]}}})),
        ("providers/proxies/p", json!({"name": "p", "proxies": [proxy]})),
        ("version", json!({"version": "sing-box 1.12.0"})),
    ];
    let long = format!("\"{}\"", "\u{1f600}\\\"".repeat(20_000));
    let tokens = ["{", "}", "[", "]", ",", ":", "null", "0", "-1", "1e300", "\"", "\"all\":", "\"proxies\":", "\"connections\":", long.as_str()];
    let mut read = 0;
    fuzz::run("core answers", 1500, |fuzz| {
        let (path, answer) = &answers[fuzz.below(answers.len())];
        let path: Vec<String> = path.split('/').map(str::to_string).collect();
        let body = fuzz.damaged_text(&answer.to_string(), &tokens);
        let page = Page::parse(&json!({"offset": fuzz.below(3), "limit": fuzz.below(4), "filter": fuzz.pick(&["", "a", "7"]), "sort": fuzz.pick(&["core", "newest", "traffic"]), "groups_only": fuzz.one_in(2)})).unwrap();
        let (data, truncated) = api_page::shape(&path, &body, &page);
        assert!(data.to_string().len() <= api_page::BUDGET && (!truncated || data.is_null()));
        read += usize::from(data.is_object());
    });
    assert!(read > 100, "{read}");
}
