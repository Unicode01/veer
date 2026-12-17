//! WireGuard server profiles and their peers (DESIGN-V2.md §2.3.5).

use super::*;

fn server(extra: Value) -> Env {
    let profile = merge(
        json!({"driver": "wireguard", "role": "server", "listen_port": 51820, "addresses": ["10.66.0.1/24", "fd66::1/64"],
            "endpoint_host": "vpn.example.com", "client_dns": ["10.66.0.1"], "masquerade": true}),
        extra,
    );
    fixture_with(profile, Opts { missing_key: true, ..Opts::default() })
}

fn link_of(h: &Env, name: &str) -> Value {
    h.st().links.iter().find(|l| l["ifname"] == json!(name)).cloned().unwrap_or(Value::Null)
}

fn peers(h: &Env) -> Vec<Value> {
    js::array(&h.fake().data("profiles", "default")["peers"])
}

#[test]
fn a_wireguard_server_is_a_routed_interface_with_its_own_masquerade() {
    let mut h = server(json!({}));
    let result = h.apply();
    assert_eq!(result["phase"], "applied");
    assert_eq!(result["role"], "server");
    // The first explicit apply creates the server's key.
    let private = h.secret("private_default").unwrap();
    assert_eq!(private.len(), 44);
    let link = link_of(&h, "vwgdefault");
    assert_eq!(link["ifalias"], "veer:vpn_core:default");
    assert_eq!(link["addresses"], json!(["10.66.0.1/24", "fd66:0:0:0:0:0:0:1/64"]));
    assert_eq!(link["flags"], json!(["UP"]));
    let config = h.st().config.clone();
    assert!(config.contains("ListenPort = 51820") && config.contains(&format!("PrivateKey = {private}")) && !config.contains("[Peer]"));
    assert_eq!(h.st().nft.get("veer_vpn_default").map(String::as_str), Some("veer:vpn_core:default"));
    let script = h.st().nft_scripts.last().unwrap().clone();
    assert!(script.contains("ip saddr 10.66.0.0/24 oifname != \"vwgdefault\" masquerade"), "{script}");
    assert!(script.contains("ip6 saddr fd66:0:0:0:0:0:0:0/64 oifname != \"vwgdefault\" masquerade"), "{script}");
    // No WAN, adapter, steering target or map check.
    assert!(h.session("wg_default").is_null());
    assert!(h.services().is_empty());
    assert_eq!(h.map_size(), 0);
    assert!(js::array(&h.binding("tunnel-links")["data"]["interfaces"]).is_empty());
    assert!(h.fake().record("egress_target_plans", "default").is_none());
    assert!(!h.timers().contains_key("tunnel_maps"));
    let steer = h.try_act("steering_apply", json!({"plan": {"interfaces": ["br-lan"], "rules": [{"match": "interface", "value": "br-lan", "exit": "default"}]}}));
    assert!(steer.unwrap_err().contains("steer_exit_unknown"));
    // A healthy server is recovered without running anything.
    let calls = h.calls().len();
    h.reconcile();
    h.repair();
    assert_eq!(h.calls().len(), calls);
    // A lost interface is created again.
    h.drop_link("vwgdefault");
    h.repair();
    assert_eq!(link_of(&h, "vwgdefault")["addresses"], json!(["10.66.0.1/24", "fd66:0:0:0:0:0:0:1/64"]));
    assert_eq!(h.status("default")["phase"], "applied");
    // Turning masquerade off removes the table.
    h.set_profile("default", merge(h.fake().data("profiles", "default"), json!({"masquerade": false})), true);
    h.apply();
    assert!(h.st().nft.is_empty());
    h.act("teardown", json!({}));
    assert!(link_of(&h, "vwgdefault").is_null());
    assert!(h.lease().is_null());
    assert_eq!(h.status("default")["phase"], "down");
}

#[test]
fn server_peers_get_keys_addresses_and_client_configurations() {
    let mut h = server(json!({}));
    h.apply();
    let server_public = derived_public(&h.secret("private_default").unwrap());
    let phone = h.act("wg_peer_add", json!({"name": "phone"}));
    assert_eq!(phone["applied"], true);
    assert_eq!(phone["peer"]["allowed_ips"], json!(["10.66.0.2/32", "fd66:0:0:0:0:0:0:2/128"]));
    assert_eq!(phone["peer"]["has_key"], true);
    let phone_key = js::string(&phone["peer"]["public_key"]);
    let phone_private = h.secret("wgc_default_0").unwrap();
    assert_eq!(derived_public(&phone_private), phone_key);
    assert!(!phone.to_string().contains(&phone_private));
    let laptop = h.act("wg_peer_add", json!({"name": "laptop", "public_key": public()}));
    assert_eq!(laptop["peer"]["allowed_ips"], json!(["10.66.0.3/32", "fd66:0:0:0:0:0:0:3/128"]));
    assert_eq!(laptop["peer"]["has_key"], false);
    assert_eq!(peers(&h).len(), 2);
    let config = h.st().config.clone();
    assert!(config.contains(&format!("PublicKey = {phone_key}\nAllowedIPs = 10.66.0.2/32, fd66:0:0:0:0:0:0:2/128")), "{config}");
    assert!(config.contains(&format!("PublicKey = {}\nAllowedIPs = 10.66.0.3/32, fd66:0:0:0:0:0:0:3/128", public())));
    // The applied revision follows the peer change.
    assert_eq!(h.status("default")["profile_revision"], h.fake().record("profiles", "default").unwrap()["revision"]);

    let client = h.act("wg_peer_config", json!({"public_key": phone_key}));
    let text = js::string(&client["config"]);
    for line in [
        format!("PrivateKey = {phone_private}"),
        "Address = 10.66.0.2/32, fd66:0:0:0:0:0:0:2/128".to_string(),
        "DNS = 10.66.0.1".to_string(),
        format!("PublicKey = {server_public}"),
        "AllowedIPs = 0.0.0.0/0, 0:0:0:0:0:0:0:0/0".to_string(),
        "Endpoint = vpn.example.com:51820".to_string(),
        "PersistentKeepalive = 25".to_string(),
    ] {
        assert!(text.lines().any(|l| l == line), "{line} in {text}");
    }
    assert_eq!(client["complete"], true);
    let other = h.act("wg_peer_config", json!({"public_key": public()}));
    assert!(js::string(&other["config"]).contains("# PrivateKey = (kept on the client)"));
    assert_eq!(other["has_private_key"], false);
    // Forgetting the key keeps the peer.
    assert_eq!(h.act("wg_peer_forget_key", json!({"public_key": phone_key}))["forgotten"], true);
    assert!(h.secret("wgc_default_0").is_none());
    assert_eq!(h.act("wg_peer_config", json!({"public_key": phone_key}))["has_private_key"], false);
    // Removing a peer frees its address for the next one.
    h.act("wg_peer_remove", json!({"public_key": phone_key}));
    assert_eq!(peers(&h).len(), 1);
    assert!(!h.st().config.contains(&phone_key));
    let tablet = h.act("wg_peer_add", json!({"name": "tablet"}));
    assert_eq!(tablet["peer"]["allowed_ips"], json!(["10.66.0.2/32", "fd66:0:0:0:0:0:0:2/128"]));
    assert!(h.secret("wgc_default_0").is_some());
    let inspect = h.act("inspect", json!({}));
    assert_eq!(inspect["role"], "server");
    // The fake `wg show` also reports a peer only the kernel knows, without a name.
    let names: Vec<Value> = js::array(&inspect["peers"]).iter().map(|p| p["name"].clone()).filter(|n| !n.is_null()).collect();
    assert_eq!(names, [json!("laptop"), json!("tablet")]);
    // Client addresses stay inside the server's subnets.
    for (allowed, code) in [(json!(["10.99.0.2/32"]), "peer_invalid"), (json!(["10.66.0.1/32"]), "peer_invalid"), (json!(["10.66.0.3/32"]), "peer_invalid")] {
        let err = h.act_err("wg_peer_add", json!({"public_key": key_of(9), "allowed_ips": allowed}));
        assert!(err.contains(code), "{allowed}: {err}");
    }
    assert_eq!(peers(&h).len(), 2);
    // Deleting the profile deletes the stored client keys.
    h.act("delete_profile", json!({}));
    assert!(h.secret("wgc_default_0").is_none());
    assert!(h.secret("private_default").is_none());
}

#[test]
fn server_profiles_are_validated_before_anything_changes() {
    for (extra, code) in [
        (json!({"listen_port": null}), "listen_port_required"),
        (json!({"addresses": ["10.66.0.1/32"]}), "wg_address_invalid"),
        (json!({"endpoint_host": "bad host"}), "endpoint_invalid"),
        (json!({"peers": [{"public_key": public(), "allowed_ips": ["192.168.9.0/24"]}]}), "peer_invalid"),
    ] {
        let profile = merge(json!({"driver": "wireguard", "role": "server", "listen_port": 51820, "addresses": ["10.66.0.1/24"]}), extra.clone());
        let profile = Value::Object(profile.as_object().unwrap().iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), v.clone())).collect());
        let mut h = fixture_with(profile, Opts { missing_key: true, ..Opts::default() });
        let err = h.apply_err();
        assert!(err.contains(code), "{extra}: {err}");
        assert_eq!(h.links(), 0);
        assert!(h.secret("private_default").is_none());
    }
    // Two servers cannot share a port.
    let other = json!({"driver": "wireguard", "role": "server", "listen_port": 51820, "addresses": ["10.67.0.1/24"]});
    let mut h = fixture_with(
        json!({"driver": "wireguard", "role": "server", "listen_port": 51820, "addresses": ["10.66.0.1/24"]}),
        Opts { resources: json!({"profiles": {"home": {"data": other}}}), ..Opts::default() },
    );
    h.apply();
    assert!(h.act_err("apply", json!({"key": "home"})).contains("listen_port_reserved"));
}

#[test]
fn the_manifest_declares_the_peer_actions() {
    let m: Value = serde_json::from_str(include_str!("../../plugin.json")).unwrap();
    let action = |id: &str| js::array(&m["control"]["register"]["actions"]).into_iter().find(|a| a["id"] == id).unwrap();
    assert_eq!(action("wg_peer_config")["runtime_update"], "runtime_query");
    for id in ["wg_peer_add", "wg_peer_remove", "wg_peer_forget_key"] {
        assert_eq!(action(id)["runtime_update"], "runtime_apply");
        assert!(action(id).get("read_only").is_none(), "{id} is refused in read-only mode");
    }
}
