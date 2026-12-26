//! Subscriptions, node library filtering, strategy groups, and linked profile sync (DESIGN-V2.md §4).

use super::*;
use crate::{coreconf, subs};

const UUID_A: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const UUID_B: &str = "11111111-2222-3333-4444-555555555555";

fn sample_ss(name: &str, host: &str, port: u16) -> String {
    format!("ss://{}@{host}:{port}#{}", b64url(b"aes-128-gcm:sub-secret-pw"), uri_encode(name))
}

fn sample_hy2(name: &str, host: &str, port: u16) -> String {
    format!("hysteria2://hy2-secret@{host}:{port}?sni=hy2.example#{}", uri_encode(name))
}

fn vpn_with_eth0(driver: &str) -> Env {
    vpn_with(
        driver,
        json!({}),
        Opts {
            inventory: vec![json!({"name": "eth0", "ifindex": 2, "kind": "ethernet", "up": true, "addresses": ["192.0.2.1/24"]})],
            ..Opts::default()
        },
    )
}

fn act_ro(h: &mut Env, id: &str, payload: Value, read_only: bool) -> Result<Value, String> {
    let ctx = json!({
        "kind": "action",
        "action": {"id": id, "runtime_update": "runtime_apply"},
        "payload": payload,
        "request": {"source": "api", "read_only": read_only},
    });
    match h.h.run(MsgKind::Action, "onAction", ctx).map_err(|e| e.to_string())? {
        Outcome::Value(v) => Ok(v),
        _ => Ok(Value::Null),
    }
}

#[test]
fn parse_userinfo_handles_full_partial_case_insensitive_and_missing() {
    let full = subs::parse_userinfo(&json!({
        "Subscription-Userinfo": ["upload=1024; download=2048; total=1048576; expire=1893456000"]
    }))
    .unwrap();
    assert_eq!(full, json!({"upload": 1024, "download": 2048, "total": 1048576, "expire": 1893456000}));

    let partial = subs::parse_userinfo(&json!({"subscription-userinfo": "download=500; total=1000"})).unwrap();
    assert_eq!(partial, json!({"upload": 0, "download": 500, "total": 1000, "expire": 0}));

    assert!(subs::parse_userinfo(&json!({"content-type": "text/plain"})).is_none());
    assert!(subs::parse_userinfo(&json!({"subscription-userinfo": "invalid=abc"})).is_none());
    assert!(subs::parse_userinfo(&Value::Null).is_none());
}

#[test]
fn parse_subscription_body_supports_base64_links_clash_yaml_and_sing_box_json() {
    let raw_links = format!("{}\n{}\n", sample_ss("HK 01", "192.0.2.10", 8388), sample_hy2("JP 02", "192.0.2.11", 443));
    // Raw URI list
    let (fmt, entries, skipped) = subs::parse_subscription_body("main", &raw_links).unwrap();
    assert_eq!(fmt, "links");
    assert_eq!(skipped, 0);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].protocol, "ss");
    assert!(entries[0].compatible_drivers.contains(&"xray"));
    assert_eq!(entries[1].protocol, "hysteria2");
    assert!(!entries[1].compatible_drivers.contains(&"xray"));

    // Base64-encoded URI list with renamed node keeps stable content ID
    let renamed_links = format!("{}\n", sample_ss("HK 01 Renamed", "192.0.2.10", 8388));
    let (fmt_b64, b64_entries, _) = subs::parse_subscription_body("main", &b64(&renamed_links)).unwrap();
    assert_eq!(fmt_b64, "links");
    assert_eq!(b64_entries.len(), 1);
    assert_eq!(b64_entries[0].id, entries[0].id, "node ID must remain stable across renames");

    // Clash YAML (both flow and block style, including nested opts)
    let clash_yaml = format!(
        "port: 7890\nproxies:\n  - {{name: \"SG Flow\", type: ss, server: 192.0.2.20, port: 8388, cipher: aes-128-gcm, password: secret}}\n  - name: US Block\n    type: vless\n    server: 192.0.2.21\n    port: 443\n    uuid: {UUID_A}\n    tls: true\n    servername: us.example.com\n    network: ws\n    ws-opts:\n      path: /vless\nproxy-groups:\n  - name: Auto\n"
    );
    let (fmt_yaml, yaml_entries, _) = subs::parse_subscription_body("clash", &clash_yaml).unwrap();
    assert_eq!(fmt_yaml, "clash_yaml");
    assert_eq!(yaml_entries.len(), 2);
    assert_eq!(yaml_entries[0].name, "SG Flow");
    assert_eq!(yaml_entries[1].name, "US Block");
    assert_eq!(yaml_entries[1].protocol, "vless");

    // sing-box JSON outbounds
    let sb_json = json!({
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "trojan", "tag": "TW Trojan", "server": "192.0.2.30", "server_port": 443, "password": "pw", "tls": {"enabled": true, "server_name": "tw.example.com"}},
            {"type": "vless", "tag": "DE VLESS", "server": "192.0.2.31", "server_port": 443, "uuid": UUID_B, "tls": {"enabled": true, "server_name": "de.example.com"}}
        ]
    })
    .to_string();
    let (fmt_sb, sb_entries, _) = subs::parse_subscription_body("sb", &sb_json).unwrap();
    assert_eq!(fmt_sb, "sing_box");
    assert_eq!(sb_entries.len(), 2);
    assert_eq!(sb_entries[0].protocol, "trojan");
    assert_eq!(sb_entries[1].protocol, "vless");

    // Reject empty / invalid bodies
    assert!(subs::parse_subscription_body("x", "   ").unwrap_err().to_string().contains("sub_parse_failed"));
    assert!(subs::parse_subscription_body("x", "{not-json").unwrap_err().to_string().contains("sub_parse_failed"));
    assert!(subs::parse_subscription_body("x", "not-valid-base64!!!").unwrap_err().to_string().contains("sub_parse_failed"));
}

#[test]
fn apply_filter_filters_by_include_exclude_and_protocol() {
    let body = format!(
        "{}\n{}\n{}\n",
        sample_ss("HK Premium 01", "192.0.2.1", 8388),
        sample_ss("HK Trial 02", "192.0.2.2", 8388),
        sample_hy2("HK Hy2 03", "192.0.2.3", 443),
    );
    let (_, entries, _) = subs::parse_subscription_body("f", &body).unwrap();
    let filtered = subs::apply_filter(
        &entries,
        &json!({"include": ["hk"], "exclude": ["trial"], "types": ["ss"]}),
    );
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "HK Premium 01");
}

#[test]
fn subscription_lifecycle_refresh_backoff_redaction_timer_and_read_only() {
    let mut h = vpn_with_eth0("mihomo");
    let secret_url = "https://sub.example.com/api/v1?token=SUPER_SECRET_TOKEN_123";
    // Read-only blocks mutations
    assert!(act_ro(&mut h, "sub_save", json!({"key": "provider_main_2026", "url": secret_url}), true).unwrap_err().contains("read_only"));

    // Save supports keys up to 32 chars (> 11-char profile_key limit)
    let saved = h.act(
        "sub_save",
        json!({
            "key": "provider_main_2026",
            "name": "Main Provider",
            "url": secret_url,
            "interval_hours": 6,
            "filter": {"exclude": ["expired"]}
        }),
    );
    assert_eq!(saved["stored"], true);
    assert!(h.secret("sub_url_provider_main_2026").unwrap().contains("SUPER_SECRET_TOKEN_123"));
    // Public resource never exposes the URL
    let list_before = h.act("sub_list", json!({}));
    assert!(!list_before.to_string().contains("SUPER_SECRET_TOKEN_123"));
    assert_eq!(list_before["items"][0]["has_url"], true);
    assert!(h.timers().contains_key("vpn_sub"));

    // Mock HTTP success
    let body = b64(&format!(
        "{}\n{}\n{}\n",
        sample_ss("HK 01", "192.0.2.10", 8388),
        sample_ss("Expired Info", "192.0.2.11", 8388),
        sample_hy2("JP 02", "192.0.2.12", 443),
    ));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let c_clone = calls.clone();
    let b_clone = body.clone();
    h.fake().adapter("net.http.request", move |args| {
        c_clone.lock().unwrap().push(args[0].clone());
        Ok(json!({
            "status_code": 200,
            "headers": {"subscription-userinfo": ["upload=100; download=200; total=1000; expire=1900000000"]},
            "body_text": b_clone,
            "bytes": b_clone.len(),
        }))
    });

    assert!(act_ro(&mut h, "sub_refresh", json!({"key": "provider_main_2026"}), true).unwrap_err().contains("read_only"));
    let res = h.act("sub_refresh", json!({"key": "provider_main_2026"}));
    assert_eq!(res["state"], "ready");
    assert_eq!(res["node_count"], 2);
    assert_eq!(calls.lock().unwrap()[0]["interface"], "eth0");
    let nodes_secret_before = h.secret("sub_nodes_provider_main_2026").unwrap();
    assert!(nodes_secret_before.contains("hy2-secret"));

    let list_ok = h.act("sub_list", json!({}));
    let item = &list_ok["items"][0];
    assert_eq!(item["node_count"], 2);
    assert_eq!(item["total_parsed"], 3);
    assert_eq!(item["userinfo"]["total"], 1000);
    assert!(!list_ok.to_string().contains("hy2-secret"));
    // The list leaves the nodes out; the previewed subscription has them.
    assert!(item.get("nodes").is_none(), "{item}");
    let preview = h.act("sub_list", json!({"nodes": "provider_main_2026"}));
    assert_eq!(preview["items"][0]["nodes"].as_array().unwrap().len(), 2);
    assert!(!preview.to_string().contains("hy2-secret"));

    // Subsequent fetch error must keep previous nodes intact, redact URL, and back off
    h.fake().adapter("net.http.request", move |_| {
        Err(format!("GET {secret_url}: dial tcp timeout"))
    });
    let err = h.act_err("sub_refresh", json!({"key": "provider_main_2026"}));
    assert!(err.contains("sub_fetch_failed"));
    assert!(!err.contains("SUPER_SECRET_TOKEN_123"), "URL leaked in error: {err}");
    assert_eq!(h.secret("sub_nodes_provider_main_2026").unwrap(), nodes_secret_before);
    let list_err = h.act("sub_list", json!({"nodes": "provider_main_2026"}));
    assert_eq!(list_err["items"][0]["state"], "error");
    assert_eq!(list_err["items"][0]["consecutive_failures"], 1);
    assert_eq!(list_err["items"][0]["nodes"].as_array().unwrap().len(), 2);

    // Timer tick retries due subscription once clock advances past backoff
    h.fake().adapter("net.http.request", move |_| {
        Ok(json!({"status_code": 200, "headers": {}, "body_text": body, "bytes": body.len()}))
    });
    CLOCK_SHIFT.with(|s| s.set(120_000.0));
    h.timer("vpn_sub");
    CLOCK_SHIFT.with(|s| s.set(0.0));
    let list_recovered = h.act("sub_list", json!({}));
    assert_eq!(list_recovered["items"][0]["state"], "ready");
    assert_eq!(list_recovered["items"][0]["consecutive_failures"], 0);

    // Delete cleans resource and both secrets
    assert!(act_ro(&mut h, "sub_delete", json!({"key": "provider_main_2026"}), true).unwrap_err().contains("read_only"));
    h.act("sub_delete", json!({"key": "provider_main_2026"}));
    assert!(h.secret("sub_url_provider_main_2026").is_none());
    assert!(h.secret("sub_nodes_provider_main_2026").is_none());
    assert!(h.act("sub_list", json!({}))["items"].as_array().unwrap().is_empty());
}

#[test]
fn subscription_via_exit_routes_http_through_exit_boundary_and_source_ip() {
    let mut h = vpn("mihomo");
    h.apply();
    h.act(
        "sub_save",
        json!({"key": "tunnel_sub", "url": "https://sub.example.com/list", "via_exit": "default"}),
    );
    let captured = Arc::new(Mutex::new(Value::Null));
    let cap = captured.clone();
    let body = sample_ss("HK 01", "192.0.2.50", 8388);
    h.fake().adapter("net.http.request", move |args| {
        *cap.lock().unwrap() = args[0].clone();
        Ok(json!({"status_code": 200, "headers": {}, "body_text": body, "bytes": body.len()}))
    });
    h.act("sub_refresh", json!({"key": "tunnel_sub"}));
    let req = captured.lock().unwrap().clone();
    assert_eq!(req["interface"], "veervpn1");
    assert!(req["source_ip"].as_str().unwrap_or("").starts_with("10."));
    assert_eq!(req["response_body"], "text");
    assert_eq!(req["max_response_bytes"], 4 * 1024 * 1024);
}

#[test]
fn subscription_uses_v29_8mib_limit_with_text_response_body_when_host_supports_it() {
    let opts = Opts {
        features: Some(vec!["control.http_large_response.v1"]),
        inventory: vec![json!({"name": "eth0", "ifindex": 2, "kind": "device", "up": true})],
        ..Opts::default()
    };
    let mut h = vpn_with("mihomo", json!({}), opts);
    h.act("sub_save", json!({"key": "large_sub", "url": "https://sub.example.com/huge.yaml", "interface": "eth0"}));
    let captured = Arc::new(Mutex::new(Value::Null));
    let cap = captured.clone();
    let body = sample_ss("HK Big", "192.0.2.55", 8388);
    h.fake().adapter("net.http.request", move |args| {
        *cap.lock().unwrap() = args[0].clone();
        Ok(json!({"status_code": 200, "headers": {}, "body_text": body, "bytes": body.len()}))
    });
    h.act("sub_refresh", json!({"key": "large_sub"}));
    let req = captured.lock().unwrap().clone();
    assert_eq!(req["max_response_bytes"], 8 * 1024 * 1024);
    assert_eq!(req["response_body"], "text");
}

#[test]
fn sub_apply_to_profile_and_strategy_groups_for_mihomo_sing_box_and_xray() {
    // 1. Mihomo with select_auto, select_fallback, select_balance + auto sync on refresh
    let mut h = vpn_with_eth0("mihomo");
    h.act("sub_save", json!({"key": "corp", "url": "https://sub.example.com/corp"}));
    let initial_body = format!(
        "{}\n{}\n",
        sample_ss("HK 01", "192.0.2.61", 8388),
        sample_hy2("SG 02", "192.0.2.62", 443),
    );
    let current_body = Arc::new(Mutex::new(initial_body));
    let body_ref = current_body.clone();
    h.fake().adapter("net.http.request", move |_| {
        let text = body_ref.lock().unwrap().clone();
        Ok(json!({"status_code": 200, "headers": {}, "body_text": text, "bytes": text.len()}))
    });
    h.act("sub_refresh", json!({"key": "corp"}));

    for (preset, second_type) in [
        ("select_auto", "url-test"),
        ("select_fallback", "fallback"),
        ("select_balance", "load-balance"),
    ] {
        let applied = h.act(
            "sub_apply_to_profile",
            json!({"subscription": "corp", "profile": "default", "group_preset": preset}),
        );
        assert_eq!(applied["node_count"], 2);
        let stored: Value = serde_json::from_str(&h.secret("core_default").unwrap()).unwrap();
        let gen = coreconf::generate(&stored).unwrap();
        let groups = js::array(&gen["proxy-groups"]);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0]["type"], "select");
        assert_eq!(groups[1]["type"], second_type);
        assert_eq!(groups[1]["proxies"], json!(["HK 01", "SG 02"]));
        assert_eq!(gen["rules"].as_array().unwrap().last().unwrap(), "MATCH,Proxy");
    }

    // Apply the exit, then refresh the subscription with a new node -> profile secret & running core auto-update!
    h.apply();
    let specs_before = h.specs().len();
    *current_body.lock().unwrap() = format!(
        "{}\n{}\n",
        sample_ss("HK 01", "192.0.2.61", 8388),
        sample_ss("JP 03", "192.0.2.63", 8388),
    );
    let refreshed = h.act("sub_refresh", json!({"key": "corp"}));
    assert_eq!(refreshed["updated_profiles"], json!(["default"]));
    assert!(h.specs().len() > specs_before, "active profile should be re-applied with refreshed nodes");
    let latest_cfg = spec_config(h.specs().last().unwrap());
    let proxy_names: Vec<String> = js::array(&latest_cfg["proxies"]).iter().map(|p| js::string(&p["name"])).collect();
    assert_eq!(proxy_names, vec!["HK 01", "JP 03"]);
    assert_eq!(refreshed["restarted_profiles"], json!(["default"]));
    assert_eq!(refreshed["nodes_changed"], true);
    let sync = &h.fake().data("subscriptions", "corp")["last_sync"];
    assert_eq!((sync["nodes_changed"].clone(), sync["restarted"].clone(), sync["unchanged"].clone()), (json!(true), json!(["default"]), json!([])));

    // The same content again: nothing is written and no core restarts.
    let specs_before = h.specs().len();
    let core_before = h.secret("core_default").unwrap();
    h.fake().clear_calls();
    let again = h.act("sub_refresh", json!({"key": "corp"}));
    assert_eq!(again["nodes_changed"], false);
    assert_eq!((again["updated_profiles"].clone(), again["restarted_profiles"].clone(), again["unchanged_profiles"].clone()), (json!([]), json!([]), json!(["default"])));
    assert_eq!(h.specs().len(), specs_before, "an unchanged subscription must not restart the core");
    assert_eq!(h.secret("core_default").unwrap(), core_before);
    let written: Vec<String> = h.fake().calls_to("secret.set").iter().map(|args| js::string(&args[0])).collect();
    assert!(written.is_empty(), "unchanged refresh wrote secrets: {written:?}");
    assert!(h.fake().calls_to("process.start").is_empty() && h.fake().calls_to("process.stop").is_empty());
    let sync = &h.fake().data("subscriptions", "corp")["last_sync"];
    assert_eq!((sync["nodes_changed"].clone(), sync["restarted"].clone(), sync["unchanged"].clone()), (json!(false), json!([]), json!(["default"])));
    // An edit of the subscription keeps what the last refresh did.
    h.act("sub_save", json!({"key": "corp", "url": "", "interval_hours": 12}));
    assert_eq!(h.fake().data("subscriptions", "corp")["last_sync"]["unchanged"], json!(["default"]));

    // 2. sing-box strategy groups generate selector + urltest outbounds
    let mut sb = vpn_with_eth0("sing_box");
    sb.act("sub_save", json!({"key": "corp", "url": "https://sub.example.com/corp"}));
    let sb_body = format!("{}\n{}\n", sample_ss("HK 01", "192.0.2.71", 8388), sample_hy2("US 02", "192.0.2.72", 443));
    sb.fake().adapter("net.http.request", move |_| {
        Ok(json!({"status_code": 200, "headers": {}, "body_text": sb_body, "bytes": sb_body.len()}))
    });
    sb.act("sub_refresh", json!({"key": "corp"}));
    sb.act("sub_apply_to_profile", json!({"subscription": "corp", "profile": "default", "group_preset": "select_auto"}));
    let sb_stored: Value = serde_json::from_str(&sb.secret("core_default").unwrap()).unwrap();
    let sb_gen = coreconf::generate(&sb_stored).unwrap();
    let outbounds = js::array(&sb_gen["outbounds"]);
    assert!(outbounds.iter().any(|o| o["type"] == "selector" && o["tag"] == "Proxy"));
    assert!(outbounds.iter().any(|o| o["type"] == "urltest" && o["tag"] == "Auto"));
    assert_eq!(sb_gen["route"]["final"], "Proxy");

    // 3. Xray filters out incompatible protocols (hysteria2) and rejects strategy groups cleanly
    let mut xr = vpn_with_eth0("xray");
    xr.act("sub_save", json!({"key": "corp", "url": "https://sub.example.com/corp"}));
    let xr_body = format!("{}\n{}\n", sample_ss("HK 01", "192.0.2.81", 8388), sample_hy2("US 02", "192.0.2.82", 443));
    xr.fake().adapter("net.http.request", move |_| {
        Ok(json!({"status_code": 200, "headers": {}, "body_text": xr_body, "bytes": xr_body.len()}))
    });
    xr.act("sub_refresh", json!({"key": "corp"}));
    let err = xr.act_err(
        "sub_apply_to_profile",
        json!({"subscription": "corp", "profile": "default", "group_preset": "select_auto"}),
    );
    assert!(err.contains("groups_unsupported_driver"), "{err}");
    // Without strategy groups, Xray succeeds and skips hysteria2 automatically
    let ok = xr.act(
        "sub_apply_to_profile",
        json!({"subscription": "corp", "profile": "default", "group_preset": "none"}),
    );
    assert_eq!(ok["node_count"], 1);
}

#[test]
fn subscription_list_stays_inside_the_query_result_bound_with_full_subscriptions() {
    let mut h = vpn_with_eth0("mihomo");
    let long = "🇭🇰 香港 HKG 01 | IPLC 专线 x1.5 倍率 | 超长节点名称用于测试换行与省略效果 Premium-Node-With-A-Very-Long-Name";
    let host = "very-long-subdomain-name-for-layout-testing.region-1.example-provider-network.com";
    for s in 0..32 {
        let nodes: Vec<Value> = (0..128)
            .map(|n| json!({"id": format!("{s}-{n}"), "name": format!("{long} #{n}"), "protocol": "vless", "server": host, "port": 443, "compatible_drivers": ["mihomo", "sing_box", "xray"]}))
            .collect();
        h.fake().put_record(
            "subscriptions",
            &format!("sub_{s:02}"),
            json!({"name": format!("Subscription {s} {long}"), "has_url": true, "state": "ready", "format": "clash", "node_count": 128, "total_parsed": 128, "nodes": nodes,
                "userinfo": {"upload": 5_000_000_000u64, "download": 95_000_000_000u64, "total": 200_000_000_000u64, "expire": 1_893_456_000}, "last_error": "", "interval_hours": 24}),
            true,
        );
    }
    // 64 KiB is the host's runtime_query result bound (escaping included).
    let bound = 64 << 10;
    let list = h.act("sub_list", json!({}));
    assert_eq!(list["items"].as_array().unwrap().len(), 32);
    assert!(serde_json::to_string(&list).unwrap().len() < bound / 2);
    let preview = h.act("sub_list", json!({"nodes": "sub_07"}));
    let items = preview["items"].as_array().unwrap();
    let shown: Vec<_> = items.iter().filter(|i| i.get("nodes").is_some()).collect();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0]["key"], "sub_07");
    assert_eq!(shown[0]["nodes"].as_array().unwrap().len(), 50);
    assert_eq!(shown[0]["node_count"], 128);
    assert!(serde_json::to_string(&preview).unwrap().len() < bound, "{}", serde_json::to_string(&preview).unwrap().len());
}

#[test]
fn http_net_access_covers_the_usual_uplinks_and_keeps_loopback_to_the_core_ports() {
    // Subscriptions and core downloads go out on the chosen (or first) uplink or
    // on an exit's boundary; a name the manifest misses fails with a denial.
    let manifest: Value = serde_json::from_str(&std::fs::read_to_string(MANIFEST).unwrap()).unwrap();
    let rules = manifest["control"]["net_access"].as_array().unwrap().clone();
    let glob = |pattern: &str, name: &str| match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => pattern == name,
    };
    let open_http = |name: &str| {
        rules.iter().any(|r| {
            r["operations"].as_array().unwrap().iter().any(|o| o == "http")
                && r.get("remote_ports").is_none()
                && r["interfaces"].as_array().unwrap().iter().any(|p| glob(p.as_str().unwrap(), name))
        })
    };
    for name in ["eth0", "enp3s0", "wan", "ppp0", "pppoe-wan", "vlan100", "bond0", "team0", "br-wan", "vmbr0", "wlan0", "wlp2s0", "wwan0", "usb0", "veerwan0", "veerlocal0", "veerwg3", "veervpn2"] {
        assert!(open_http(name), "{name} is not allowed for http");
    }
    assert!(!open_http("lo"), "loopback stays bound to the core controller ports");
    assert!(!rules.iter().any(|r| r["operations"].as_array().unwrap().iter().any(|o| o == "http") && r["interfaces"].as_array().unwrap().iter().any(|p| p == "*")));
}

/// Serves what the returned text says to every download.
fn served(h: &Env, body: String) -> Arc<Mutex<String>> {
    let list = Arc::new(Mutex::new(body));
    let sent = list.clone();
    h.fake().adapter("net.http.request", move |_| Ok(json!({"status_code": 200, "headers": {}, "body_text": *sent.lock().unwrap()})));
    list
}

const GOOD_YAML: &str = "proxies:\n  - {name: good, type: ss, server: 192.0.2.20, port: 8388, cipher: aes-128-gcm, password: secret}\n";

#[test]
fn a_node_of_thousands_of_nested_maps_is_skipped() {
    for line in [format!("- {}x{}", "{a:".repeat(20_000), "}".repeat(20_000)), format!("- name: b\n    opts: {}x{}", "{a:".repeat(20_000), "}".repeat(20_000))] {
        let (_, entries, _) = subs::parse_subscription_body("s", &format!("{GOOD_YAML}  {line}\n")).unwrap();
        assert_eq!(entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["good"]);
    }
}

#[test]
fn one_node_holds_no_more_values_than_a_node_has() {
    let many = (0..5000).map(|n| format!("k{n}: 1")).collect::<Vec<_>>();
    let flow = format!("proxies:\n  - {{{}}}\n", many.join(", "));
    let block = format!("proxies:\n  - {}\n    opts:\n        {}\n", many.join("\n    "), many.join("\n        "));
    for text in [flow, block] {
        let items = subs::parse_clash_yaml_proxies(&text);
        assert_eq!(items.len(), 1);
        assert!(items[0].to_string().matches(':').count() <= 256, "{}", items[0].to_string().len());
    }
}

#[test]
fn a_json_list_that_would_fill_the_memory_is_refused() {
    let good = json!({"type": "trojan", "tag": "good", "server": "192.0.2.30", "server_port": 443, "password": "pw"}).to_string();
    let list = |filler: &str, count: usize| format!("{{\"outbounds\":[{good}{}]}}", format!(",{filler}").repeat(count));
    assert_eq!(subs::parse_subscription_body("s", &list("{\"\":0}", 1000)).unwrap().1.len(), 1);
    assert!(subs::parse_subscription_body("s", &list("{\"\":0}", 250_000)).unwrap_err().to_string().contains("sub_parse_failed"));
    // A long list of real nodes is taken.
    assert_eq!(subs::parse_subscription_body("s", &list(&good, 20_000)).unwrap().1.len(), 128);
}

#[test]
fn a_structured_node_becomes_one_link_or_none() {
    let node = |server: &str| {
        let body = json!({"outbounds": [
            {"type": "trojan", "tag": "good", "server": "192.0.2.30", "server_port": 443, "password": "pw"},
            {"type": "trojan", "tag": "x", "server": server, "server_port": 443, "password": "pw"},
        ]});
        subs::parse_subscription_body("s", &body.to_string()).unwrap().1
    };
    for server in ["a.example:1\ntrojan://pw@b.example", "pw@b.example", "a.example:8443#", "a.example/?sni=b", "[::1", "a b", "[a.example]:1"] {
        assert_eq!(node(server).len(), 1, "{server:?}");
    }
    for (server, link) in [("b.example", "trojan://pw@b.example:443#x"), ("2001:db8::1", "trojan://pw@[2001:db8::1]:443#x"), ("[2001:db8::1]", "trojan://pw@[2001:db8::1]:443#x")] {
        assert_eq!(node(server)[1].uri, link);
    }
}

#[test]
fn a_link_is_stored_as_one_line() {
    let body = format!("{}\u{b}\r\nss://{}@192.0.2.11:8388#a\rb\n", sample_ss("HK 01", "192.0.2.10", 8388), b64url(b"aes-128-gcm:pw"));
    let (_, entries, _) = subs::parse_subscription_body("s", &body).unwrap();
    assert_eq!(entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["HK 01", "ab"]);
    assert!(entries.iter().all(|e| !e.uri.contains(char::is_control)), "{entries:?}");
}

#[test]
fn a_long_list_with_long_names_is_stored_and_not_fetched_again_and_again() {
    let mut h = vpn_with_eth0("mihomo");
    // 6 bytes each once they are escaped.
    for name in ["&".repeat(120), "超长节点名称".repeat(20)] {
        let list: Vec<String> = (0..128).map(|n| sample_ss(&format!("{n:03}{name}"), "192.0.2.10", 1000 + n)).collect();
        let _body = served(&h, list.join("\n"));
        h.act("sub_save", json!({"key": "corp", "url": "https://sub.example.com/corp", "interval_hours": 1}));
        let answer = h.act("sub_refresh", json!({"key": "corp"}));
        assert_eq!(answer["node_count"], 128);
        let record = h.fake().data("subscriptions", "corp");
        assert_eq!((record["state"].clone(), record["node_count"].clone()), (json!("ready"), json!(128)));
        assert!(js::number(&record["next_update_at"]) > crate::now());
        let shown = js::array(&record["nodes"]);
        assert!((20..=50).contains(&shown.len()), "{}", shown.len());
        assert!(js::string(&shown[0]["name"]).starts_with("000"));
        // As the host counts it, with what HTML could read escaped.
        let text = record.to_string();
        assert!(text.len() + 5 * text.matches('&').count() <= 32_768, "{}", text.len());
        // An edit keeps them.
        h.act("sub_save", json!({"key": "corp", "name": "Corp", "interval_hours": 1}));
        assert_eq!(js::array(&h.fake().data("subscriptions", "corp")["nodes"]).len(), shown.len());
    }
}

#[test]
fn a_refresh_that_cannot_be_stored_waits_like_a_failed_one() {
    let mut h = vpn_with_eth0("mihomo");
    let _body = served(&h, sample_ss("HK 01", "192.0.2.10", 8388));
    h.act("sub_save", json!({"key": "corp", "url": "https://sub.example.com/corp"}));
    let fake = h.h.fake.clone();
    h.fake().adapter("resources.set", move |args| {
        if args[0] == "subscriptions" && args[2]["state"] == "ready" {
            return Err("data exceeds resource max_record_bytes".into());
        }
        fake.call_builtin("resources.set", args)
    });
    for failures in 1..=3 {
        assert!(h.act_err("sub_refresh", json!({"key": "corp"})).contains("max_record_bytes"));
        let record = h.fake().data("subscriptions", "corp");
        assert_eq!((record["state"].clone(), record["consecutive_failures"].clone()), (json!("error"), json!(failures)));
        assert!(js::string(&record["last_error"]).contains("max_record_bytes"));
        assert!(js::number(&record["next_update_at"]) >= crate::now() + 50_000.0);
    }
}

#[test]
fn a_long_error_is_cut_before_it_is_stored() {
    let mut h = vpn_with_eth0("mihomo");
    h.act("sub_save", json!({"key": "corp", "url": "https://sub.example.com/corp"}));
    h.fake().adapter("net.http.request", |_| Err(format!("Get \"https://other.example/{}\": cross-origin HTTP redirects are not allowed", "a?b=1&c/".repeat(8000))));
    h.act_err("sub_refresh", json!({"key": "corp"}));
    let record = h.fake().data("subscriptions", "corp");
    assert_eq!((record["state"].clone(), record["consecutive_failures"].clone()), (json!("error"), json!(1)));
    assert!(js::string(&record["last_error"]).len() < 1000);
}

#[test]
fn a_refresh_is_noted_before_it_can_end_the_worker() {
    let mut h = vpn_with_eth0("mihomo");
    let _body = served(&h, sample_ss("HK 01", "192.0.2.10", 8388));
    h.act("sub_save", json!({"key": "corp", "url": "https://sub.example.com/corp", "interval_hours": 1}));
    h.act("sub_refresh", json!({"key": "corp"}));
    // The timer comes again and again, and each time the worker is gone
    // before the answer is read.
    let fake = h.h.fake.clone();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let records = seen.clone();
    h.fake().adapter("net.http.request", move |_| {
        records.lock().unwrap().push(fake.data("subscriptions", "corp"));
        fake.cut_after(0);
        Err("cut off".into())
    });
    for failures in 1..=3u32 {
        let due = js::number(&h.fake().data("subscriptions", "corp")["next_update_at"]);
        shift_clock(due - crate::now() + 1.0);
        let _ = h.h.fire_timer("vpn_sub");
        h.h.restart().unwrap();
        let record = h.fake().data("subscriptions", "corp");
        assert_eq!(seen.lock().unwrap().last(), Some(&record));
        // The first may just be running; after two the page says it.
        let state = if failures == 1 { "ready" } else { "error" };
        assert_eq!((record["state"].clone(), record["consecutive_failures"].clone(), record["node_count"].clone()), (json!(state), json!(failures), json!(1)));
        assert_eq!(js::string(&record["last_error"]).contains("did not finish"), failures > 1);
        assert!(js::number(&record["next_update_at"]) >= crate::now() + 50_000.0 * f64::from(1 << (failures - 1)));
        assert!(js::number(&h.timers()["vpn_sub"]["delay_ms"]) >= 50_000.0);
    }
    assert_eq!(seen.lock().unwrap().len(), 3);
}

/// Only the DIRECT the user wrote means "past the exit": a node of the
/// provider that is called so is a node.
#[test]
fn a_node_called_direct_does_not_lead_past_the_exit() {
    let names = ["Direct", "dIRECT", "direct", "DIRECT", "REJECT", "GLOBAL", "PASS", "COMPATIBLE", "REJECT-DROP"];
    let links = names.iter().enumerate().map(|(n, name)| sample_ss(name, "192.0.2.10", 1000 + n as u16)).collect::<Vec<_>>().join("\n");
    for driver in ["mihomo", "sing_box"] {
        let config = |members: Value| {
            let groups = json!([{"name": "Proxy", "type": "select", "nodes": ["Auto", "*"]}, {"name": "Auto", "type": "url-test", "nodes": members}]);
            coreconf::generate(&json!({"veer_proxy": 1, "driver": driver, "links": links, "selected": 0, "options": {}, "groups": groups})).unwrap()
        };
        let list = |config: &Value, group: &str| -> Vec<String> {
            let (groups, name, members) = if driver == "mihomo" { ("proxy-groups", "name", "proxies") } else { ("outbounds", "tag", "outbounds") };
            let found = js::array(&config[groups]).into_iter().find(|item| item[name] == group).unwrap();
            js::array(&found[members]).iter().map(js::string).collect()
        };
        let nodes: Vec<String> = {
            let config = config(json!(["*"]));
            let (key, name) = if driver == "mihomo" { ("proxies", "name") } else { ("outbounds", "tag") };
            js::array(&config[key]).iter().filter(|item| item["type"] == "ss" || item["type"] == "shadowsocks").map(|item| js::string(&item[name])).collect()
        };
        assert_eq!(nodes.len(), names.len());
        let special: &[&str] = if driver == "mihomo" { &["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"] } else { &["direct"] };
        assert!(nodes.iter().all(|name| !special.contains(&name.as_str())), "{driver}: {nodes:?}");
        // All nodes, and nothing else.
        let all = config(json!(["*"]));
        assert_eq!(list(&all, "Auto"), nodes, "{driver}");
        assert_eq!(list(&all, "Proxy"), [vec!["Auto".to_string()], nodes.clone()].concat(), "{driver}");
        // A node by its name, the user's own DIRECT, and a name nothing has.
        let direct = special[0].to_string();
        assert_eq!(list(&config(json!(["Direct", "dIRECT"])), "Auto"), ["Direct", "dIRECT"], "{driver}");
        assert_eq!(list(&config(json!(["DIRECT", "Direct", "gone"])), "Auto"), [direct.clone(), "Direct".to_string()], "{driver}");
        assert_eq!(list(&config(json!(["direct"])), "Auto"), [direct], "{driver}");
        // One that is gone, whatever the provider had called it, is dropped.
        assert_eq!(list(&config(json!(["DiReCt", "Direct"])), "Auto"), ["Direct"], "{driver}");
    }
}
