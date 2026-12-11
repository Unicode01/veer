//! Steering: egress targets of applied exits, the vpn_steer maps, hook
//! bindings, flow eviction and accounting (DESIGN-V2.md §2.1).

use super::*;

const MAC: &str = "aa:bb:cc:dd:ee:01";

fn choice(egress: u32, group: u32, flags: u32) -> String {
    [egress, group, flags, 0].iter().map(|n| n.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>()).collect()
}

fn lan(h: &Env, name: &str, ifindex: u64) {
    h.st().links.push(json!({"ifname": name, "ifindex": ifindex, "ifalias": "", "linkinfo": {"info_kind": "bridge"}, "flags": ["UP"], "mtu": 1500}));
}

fn wg_exit() -> Env {
    let mut h = fixture(profile(json!({})));
    lan(&h, "br-lan", 50);
    h.apply();
    h
}

impl Env {
    fn steer_map(&self, map: &str) -> BTreeMap<String, String> {
        self.st().steer.get(map).cloned().unwrap_or_default()
    }

    fn evictions(&self) -> Vec<Value> {
        std::mem::take(&mut self.st().evictions)
    }

    fn steer_apply(&mut self, plan: Value) -> Value {
        self.act("steering_apply", json!({"plan": plan}))
    }

    fn steer_err(&mut self, plan: Value) -> String {
        self.act_err("steering_apply", json!({"plan": plan}))
    }

    fn generation(&self) -> String {
        self.steer_map("steer_config").get("00000000").cloned().unwrap_or_default()
    }
}

fn plan(rules: Value) -> Value {
    json!({"interfaces": ["br-lan"], "bypass": ["10.0.0.0/8"], "rules": rules})
}

#[test]
fn an_applied_exit_is_an_egress_target_until_teardown() {
    let mut h = wg_exit();
    let target = h.fake().record("egress_target_plans", "default").expect("target record");
    assert_eq!(target["enabled"], true);
    assert_eq!(
        target["data"],
        json!({"egress_id": 64001, "out_interface": "veerwg1", "out_source_ip": "10.77.0.1", "redirect_mode": "prepared_l2", "remark": "VPN default"})
    );
    // Without a steering plan nothing touches the steering object or hooks.
    assert!(h.st().steer.is_empty());
    assert!(h.binding("steer").is_null());
    assert!(h.binding("steer-reply").is_null());
    let revision = target["revision"].clone();
    h.apply();
    h.reconcile();
    assert_eq!(h.fake().record("egress_target_plans", "default").unwrap()["revision"], revision, "unchanged targets are not rewritten");
    h.act("teardown", json!({}));
    assert!(h.fake().record("egress_target_plans", "default").is_none());
}

#[test]
fn a_proxy_exit_declares_its_internal_wan_address() {
    let mut h = vpn("sing_box");
    h.apply();
    let target = h.fake().data("egress_target_plans", "default");
    assert_eq!(target["egress_id"], 64001);
    assert_eq!(target["out_interface"], "veervpn1");
    assert_eq!(target["out_source_ip"], "10.78.0.1");
}

#[test]
fn rules_compile_into_the_steering_maps_and_bind_both_hooks() {
    let mut h = wg_exit();
    let view = h.steer_apply(plan(json!([
        {"match": "mac", "value": "AA-BB-CC-DD-EE-01", "action": "exit", "exit": "default", "remark": "TV"},
        {"match": "source", "value": "192.168.1.70/27", "action": "exit", "exit": "default", "ipv6": "allow"},
        {"match": "source", "value": "192.168.1.9", "action": "direct"},
        {"match": "interface", "value": "br-lan", "action": "exit", "exit": "default"}
    ])));
    let rules = js::array(&view["plan"]["rules"]);
    assert_eq!(rules.iter().map(|r| js::string(&r["id"])).collect::<Vec<_>>(), ["r1", "r2", "r3", "r4"]);
    assert_eq!(rules.iter().map(|r| r["group"].as_u64().unwrap()).collect::<Vec<_>>(), [768, 769, 770, 771]);
    assert_eq!(rules[0]["value"], MAC);
    assert_eq!(rules[1]["value"], "192.168.1.64/27", "a source prefix is stored as its network");
    assert_eq!(rules[0]["ipv6"], "block");
    assert!(rules[2]["exit"].is_null());

    // egress 64001 (slot 1), group 768, BLOCK_V6.
    assert_eq!(choice(64001, 768, 2), "01fa0000000300000200000000000000");
    assert_eq!(h.steer_map("steer_macs"), BTreeMap::from([("aabbccddee010000".to_string(), choice(64001, 768, 2))]));
    assert_eq!(
        h.steer_map("steer_src_v4"),
        BTreeMap::from([("1b000000c0a80140".to_string(), choice(64001, 769, 0)), ("20000000c0a80109".to_string(), choice(0, 770, 1))])
    );
    assert_eq!(h.steer_map("steer_ifaces"), BTreeMap::from([("32000000".to_string(), choice(64001, 771, 2))]));
    assert_eq!(h.steer_map("steer_bypass_v4"), BTreeMap::from([("080000000a000000".to_string(), "01000000".to_string())]));
    assert_eq!(h.generation(), "0100000000000000");

    assert_eq!(h.binding("steer")["data"], json!({"hook_id": "steer", "interfaces": ["br-lan"]}));
    assert_eq!(h.binding("steer")["enabled"], true);
    assert_eq!(h.binding("steer-reply")["data"], json!({"hook_id": "steer-reply", "interfaces": ["veerwg1"]}));
    // The adapter's own bindings are kept next to the steering hooks.
    assert_eq!(h.binding("tunnel-links")["enabled"], true);

    let mut evicted: Vec<String> = h.evictions().iter().map(|e| e.to_string()).collect();
    evicted.sort();
    assert_eq!(
        evicted,
        [
            r#"{"client_ip":"192.168.1.64/27"}"#,
            r#"{"client_ip":"192.168.1.9/32"}"#,
            r#"{"client_mac":"aa:bb:cc:dd:ee:01"}"#,
            r#"{"in_interface":"br-lan"}"#
        ]
    );
    assert_eq!(view["active"], true);
    assert_eq!(view["exits"], json!([{"key": "default", "egress_id": 64001, "interface": "veerwg1"}]));
    assert_eq!(js::array(&view["targets"]).len(), 1);
}

#[test]
fn applying_the_same_plan_writes_and_evicts_nothing() {
    let mut h = wg_exit();
    let p = plan(json!([{"match": "mac", "value": MAC, "exit": "default"}]));
    h.steer_apply(p.clone());
    h.evictions();
    let writes = h.st().steer_writes;
    let stored = h.fake().record("steering", "plan").unwrap();
    // Ids and groups come back from the page unchanged.
    let echoed = stored["data"].clone();
    h.steer_apply(echoed);
    h.reconcile();
    h.repair();
    assert_eq!(h.st().steer_writes, writes);
    assert!(h.evictions().is_empty());
    assert_eq!(h.fake().record("steering", "plan").unwrap()["revision"], stored["revision"]);
}

#[test]
fn only_clients_whose_choice_changed_are_evicted() {
    let mut h = wg_exit();
    h.set_profile("us", profile(json!({"slot": 2})), true);
    let rules = json!([
        {"id": "tv", "match": "mac", "value": MAC, "exit": "default"},
        {"id": "pc", "match": "source", "value": "192.168.1.20", "exit": "default"}
    ]);
    h.steer_apply(plan(rules.clone()));
    h.evictions();
    let mut changed = rules.clone();
    changed[1]["ipv6"] = json!("allow");
    h.steer_apply(plan(changed.clone()));
    assert_eq!(h.evictions(), [json!({"client_ip": "192.168.1.20/32"})]);
    // An exit that is saved but not applied is a blackhole, never the default WAN.
    changed[0]["exit"] = json!("us");
    h.steer_apply(plan(changed.clone()));
    assert_eq!(h.evictions(), [json!({"client_mac": MAC})]);
    assert_eq!(h.steer_map("steer_macs")["aabbccddee010000"], choice(64999, 768, 2));
    assert_eq!(h.binding("steer-reply")["data"]["interfaces"], json!(["veerwg1"]));
    // A bypass change moves every exit client.
    let mut p = plan(changed);
    p["bypass"] = json!(["10.0.0.0/8", "2001:db8::/32"]);
    h.steer_apply(p);
    let mut evicted: Vec<String> = h.evictions().iter().map(|e| e.to_string()).collect();
    evicted.sort();
    assert_eq!(evicted, [r#"{"client_ip":"192.168.1.20/32"}"#, r#"{"client_mac":"aa:bb:cc:dd:ee:01"}"#]);
    assert_eq!(h.steer_map("steer_bypass_v6"), BTreeMap::from([("2000000020010db8000000000000000000000000".to_string(), "01000000".to_string())]));
}

#[test]
fn exits_coming_and_going_switch_rules_between_target_and_blackhole() {
    let mut h = wg_exit();
    h.steer_apply(plan(json!([{"id": "tv", "match": "mac", "value": MAC, "exit": "default"}])));
    h.evictions();
    h.act("teardown", json!({}));
    assert!(h.fake().record("egress_target_plans", "default").is_none());
    assert_eq!(h.steer_map("steer_macs")["aabbccddee010000"], choice(64999, 768, 2));
    assert_eq!(h.evictions(), [json!({"client_mac": MAC})]);
    assert_eq!(h.act("steering_get", json!({}))["missing_exits"], json!(["default"]));
    // Still steering: the device stays blackholed, the reply hook has no exit.
    assert_eq!(h.binding("steer")["enabled"], true);
    assert_eq!(h.binding("steer-reply")["enabled"], false);
    assert!(h.timers().contains_key("tunnel_maps"), "steering maps are still checked");
    h.apply();
    assert_eq!(h.steer_map("steer_macs")["aabbccddee010000"], choice(64001, 768, 2));
    assert_eq!(h.evictions(), [json!({"client_mac": MAC})]);
    assert_eq!(h.binding("steer-reply")["enabled"], true);
}

#[test]
fn a_reloaded_object_gets_its_maps_back_from_the_map_check() {
    let mut h = wg_exit();
    h.steer_apply(plan(json!([{"match": "mac", "value": MAC, "exit": "default"}, {"match": "interface", "value": "br-lan", "exit": "default"}])));
    h.evictions();
    let expected = h.st().steer.clone();
    let writes = h.st().steer_writes;
    h.timer("tunnel_maps");
    assert_eq!(h.st().steer_writes, writes, "an intact object is only read");
    h.st().steer.clear();
    h.timer("tunnel_maps");
    let mut restored = h.st().steer.clone();
    assert_eq!(restored.remove("steer_config"), Some(BTreeMap::from([("00000000".to_string(), "0200000000000000".to_string())])));
    let mut expected = expected;
    expected.remove("steer_config");
    assert_eq!(restored, expected);
    // A new worker instance finds the maps intact and leaves them.
    let writes = h.st().steer_writes;
    h.h.plugin.steer_written = None;
    h.timer("tunnel_maps");
    assert_eq!(h.st().steer_writes, writes);
    assert!(h.evictions().is_empty(), "restoring maps moves no flows");
}

#[test]
fn a_recreated_lan_interface_is_steered_by_its_new_ifindex() {
    let mut h = wg_exit();
    h.steer_apply(plan(json!([{"match": "interface", "value": "br-lan", "exit": "default"}])));
    h.link_mut("br-lan", |l| l["ifindex"] = json!(77));
    h.timer("tunnel_event");
    assert_eq!(h.steer_map("steer_ifaces").keys().cloned().collect::<Vec<_>>(), ["4d000000"]);
    h.drop_link("br-lan");
    h.timer("tunnel_event");
    assert!(h.steer_map("steer_ifaces").is_empty());
    assert!(h.binding("steer")["enabled"] == false);
    let view = h.act("steering_get", json!({}));
    assert_eq!(view["missing"], json!(["br-lan"]));
}

#[test]
fn a_bridge_with_ports_is_steered_at_its_ports() {
    let mut h = wg_exit();
    h.link_mut("br-lan", |l| l["address"] = json!("02:00:00:00:00:32"));
    h.st().inventory.extend([
        json!({"name": "lan1", "ifindex": 61, "kind": "veth", "master_name": "br-lan"}),
        json!({"name": "lan0", "ifindex": 60, "kind": "device", "master_name": "br-lan"}),
        json!({"name": "eth9", "ifindex": 70, "kind": "device", "master_name": ""}),
    ]);
    h.steer_apply(plan(json!([
        {"match": "mac", "value": MAC, "exit": "default"},
        {"match": "interface", "value": "br-lan", "exit": "default"}
    ])));
    // Veer Core takes the bridge's Egress NAT at the ports: the hook runs
    // there, and only on frames addressed to the bridge's MAC.
    assert_eq!(h.binding("steer")["data"], json!({"hook_id": "steer", "interfaces": ["lan0", "lan1"]}));
    let router = "0200000000320000".to_string();
    assert_eq!(h.steer_map("steer_ports"), BTreeMap::from([("3c000000".to_string(), router.clone()), ("3d000000".to_string(), router)]));
    assert_eq!(h.steer_map("steer_ifaces").keys().cloned().collect::<Vec<_>>(), ["32000000", "3c000000", "3d000000"]);
    let mut evicted: Vec<String> = h.evictions().iter().map(|e| e.to_string()).collect();
    evicted.sort();
    assert_eq!(
        evicted,
        [r#"{"client_mac":"aa:bb:cc:dd:ee:01"}"#, r#"{"in_interface":"br-lan"}"#, r#"{"in_interface":"lan0"}"#, r#"{"in_interface":"lan1"}"#],
        "flows record the port they entered by"
    );
    assert_eq!(h.act("steering_get", json!({}))["steer_interfaces"], json!(["lan0", "lan1"]));

    // A port leaving the bridge is no longer steered; the clients move.
    h.st().inventory.retain(|l| l["name"] != "lan1");
    h.timer("tunnel_event");
    assert_eq!(h.binding("steer")["data"], json!({"hook_id": "steer", "interfaces": ["lan0"]}));
    assert_eq!(h.steer_map("steer_ports").keys().cloned().collect::<Vec<_>>(), ["3c000000"]);
    let evicted: Vec<String> = h.evictions().iter().map(|e| e.to_string()).collect();
    assert!(evicted.contains(&r#"{"client_mac":"aa:bb:cc:dd:ee:01"}"#.to_string()), "{evicted:?}");

    // A bridge without ports is steered itself.
    h.st().inventory.retain(|l| l["name"] != "lan0");
    h.timer("tunnel_event");
    assert_eq!(h.binding("steer")["data"], json!({"hook_id": "steer", "interfaces": ["br-lan"]}));
    assert!(h.steer_map("steer_ports").is_empty());
}

#[test]
fn removing_every_rule_clears_the_maps_and_unbinds_the_hooks() {
    let mut h = wg_exit();
    h.steer_apply(plan(json!([{"match": "mac", "value": MAC, "exit": "default"}])));
    h.evictions();
    h.steer_apply(plan(json!([])));
    assert!(h.st().steer.iter().all(|(map, entries)| map == "steer_config" || entries.is_empty()));
    assert_eq!(h.generation(), "0000000000000000");
    assert_eq!(h.binding("steer")["enabled"], false);
    assert_eq!(h.binding("steer-reply")["enabled"], false);
    assert_eq!(h.evictions(), [json!({"client_mac": MAC})]);
    let writes = h.st().steer_writes;
    h.timer("tunnel_maps");
    h.reconcile();
    assert_eq!(h.st().steer_writes, writes);
}

#[test]
fn rules_keep_their_group_and_new_rules_do_not_reuse_a_freed_one_at_once() {
    let mut h = wg_exit();
    h.steer_apply(plan(json!([
        {"id": "a", "match": "source", "value": "192.168.1.1", "exit": "default"},
        {"id": "b", "match": "source", "value": "192.168.1.2", "exit": "default"}
    ])));
    let view = h.steer_apply(plan(json!([
        {"id": "b", "match": "source", "value": "192.168.1.2", "exit": "default"},
        {"id": "c", "match": "source", "value": "192.168.1.3", "exit": "default"}
    ])));
    let groups: Vec<u64> = js::array(&view["plan"]["rules"]).iter().map(|r| r["group"].as_u64().unwrap()).collect();
    assert_eq!(groups, [769, 770]);
    assert_eq!(view["plan"]["next_group"], 771);
}

#[test]
fn invalid_plans_are_rejected_before_anything_changes() {
    let mut h = wg_exit();
    let cases = [
        (plan(json!([{"match": "mac", "value": MAC, "exit": "nope"}])), "steer_exit_unknown"),
        (plan(json!([{"match": "mac", "value": "01:00:5e:00:00:01", "exit": "default"}])), "steer_invalid"),
        (plan(json!([{"match": "mac", "value": MAC, "exit": "default"}, {"match": "mac", "value": MAC.to_uppercase(), "action": "direct"}])), "steer_duplicate"),
        (json!({"rules": [{"match": "source", "value": "192.168.1.2", "exit": "default"}]}), "steer_interfaces_required"),
        (plan(json!([{"match": "interface", "value": "veerwg1", "exit": "default"}])), "steer_invalid"),
        (plan(json!([{"match": "port", "value": "80", "exit": "default"}])), "steer_invalid"),
        (plan(json!([{"match": "mac", "value": MAC, "exit": "default", "ipv6": "tunnel"}])), "steer_invalid"),
        (json!({"interfaces": ["br-lan"], "bypass": vec!["10.0.0.0/8"; 65]}), "steer_limit"),
    ];
    for (p, code) in cases {
        let err = h.steer_err(p.clone());
        assert!(err.starts_with(&format!("[{code}]")), "{p}: {err}");
    }
    assert!(h.fake().record("steering", "plan").is_none());
    assert!(h.st().steer.is_empty());
    assert!(h.evictions().is_empty());
}

#[test]
fn an_interface_only_plan_needs_no_lan_interface_list() {
    let mut h = wg_exit();
    lan(&h, "br-guest", 51);
    h.steer_apply(json!({"rules": [{"match": "interface", "value": "br-guest", "exit": "default"}]}));
    assert_eq!(h.binding("steer")["data"]["interfaces"], json!(["br-guest"]));
    // Direct rules alone steer nothing.
    h.steer_apply(json!({"interfaces": ["br-lan"], "rules": [{"match": "source", "value": "192.168.1.2", "action": "direct"}]}));
    assert_eq!(h.binding("steer")["enabled"], false);
}

#[test]
fn many_changed_clients_are_evicted_per_interface_and_exit() {
    let mut h = wg_exit();
    let rules: Vec<Value> = (1..=40).map(|i| json!({"match": "source", "value": format!("192.168.1.{i}"), "exit": "default"})).collect();
    h.steer_apply(plan(json!(rules)));
    let mut evicted: Vec<String> = h.evictions().iter().map(|e| e.to_string()).collect();
    evicted.sort();
    assert_eq!(evicted, [r#"{"egress_id":64001}"#, r#"{"in_interface":"br-lan"}"#]);
    assert_eq!(h.steer_map("steer_src_v4").len(), 40);
}

#[test]
fn a_large_plan_is_written_in_bounded_transactions() {
    let mut h = wg_exit();
    let rules: Vec<Value> = (0..256).map(|i| json!({"match": "source", "value": format!("192.168.{}.{}", i / 200, i % 200 + 1), "exit": "default"})).collect();
    let mut p = plan(json!(rules));
    p["bypass"] = json!((0..64).map(|i| format!("10.{i}.0.0/16")).collect::<Vec<_>>());
    h.steer_apply(p);
    assert_eq!(h.steer_map("steer_src_v4").len(), 256);
    assert_eq!(h.steer_map("steer_bypass_v4").len(), 64);
    let err = h.steer_err(plan(json!((0..257).map(|i| json!({"match": "source", "value": format!("192.168.{}.{}", i / 200, i % 200 + 1), "exit": "default"})).collect::<Vec<_>>())));
    assert!(err.starts_with("[steer_limit]"), "{err}");
}

#[test]
fn maps_are_written_after_the_hooks_load_the_object() {
    let mut h = wg_exit();
    h.st().steer_unloaded = true;
    // The object loads when the steer hook is bound.
    h.fake().adapter("resources.set", {
        let fake = h.h.fake.clone();
        let w = h.w.clone();
        move |args| {
            if args[0] == "hook_bindings" && args[1] == "steer" && args[3] == true {
                w.lock().unwrap().steer_unloaded = false;
            }
            fake.call_builtin("resources.set", args)
        }
    });
    h.steer_apply(plan(json!([{"match": "mac", "value": MAC, "exit": "default"}])));
    assert_eq!(h.steer_map("steer_macs").len(), 1);
    assert_eq!(h.generation(), "0100000000000000");
}

#[test]
fn stats_report_per_rule_counters_and_exit_targets() {
    let mut h = wg_exit();
    h.steer_apply(plan(json!([{"id": "tv", "match": "mac", "value": MAC, "exit": "default"}, {"id": "pc", "match": "source", "value": "192.168.1.2", "exit": "default"}])));
    h.st().accounting.insert(768, json!({"group": 768, "forward_packets": 3, "forward_bytes": 300, "reply_packets": 5, "reply_bytes": 5000}));
    let stats = h.act("steering_stats", json!({}));
    assert_eq!(stats["rules"][0], json!({"id": "tv", "group": 768, "forward_packets": 3, "forward_bytes": 300, "reply_packets": 5, "reply_bytes": 5000}));
    assert_eq!(stats["rules"][1]["reply_bytes"], 0);
    assert_eq!(stats["targets"][0]["egress_id"], 64001);
    let calls = h.fake().calls_to("dataplane.accounting.read");
    assert_eq!(calls.last().unwrap(), &json!([{"groups": [768, 769]}]));
}

#[test]
fn the_manifest_declares_steering_with_read_only_writes_refused() {
    let manifest: Value = serde_json::from_str(include_str!("../../plugin.json")).unwrap();
    let reg = &manifest["control"]["register"];
    let action = |id: &str| js::array(&reg["actions"]).into_iter().find(|a| a["id"] == id).unwrap();
    assert_eq!(action("steering_get")["runtime_update"], "runtime_query");
    assert_eq!(action("steering_stats")["runtime_update"], "runtime_query");
    // The host refuses runtime_apply in read-only mode unless the plugin opts in.
    assert_eq!(action("steering_apply")["runtime_update"], "runtime_apply");
    assert!(action("steering_apply")["read_only"].is_null());
    let hooks = js::array(&reg["pipeline_attach"]);
    let hook = |id: &str| hooks.iter().find(|h| h["id"] == id).unwrap().clone();
    assert_eq!(hook("steer")["policy"], json!(["egress", "accounting"]));
    assert!(hook("steer")["priority"].as_u64().unwrap() < 1000);
    assert_eq!(hook("steer-reply")["direction"], "reply");
    assert!(hook("steer-reply")["priority"].as_u64().unwrap() > 1000);
    assert_eq!(hook("steer-reply")["policy"], json!(["accounting"]));
    let resources = js::array(&reg["resources"]);
    let bindings = resources.iter().find(|r| r["id"] == "hook_bindings").unwrap();
    assert_eq!(bindings["max_records"], 4);
    assert!(resources.iter().any(|r| r["id"] == "egress_target_plans"));
    let perms = js::array(&manifest["control"]["permissions"]);
    assert!(perms.contains(&json!("dataplane.flow_evict")) && perms.contains(&json!("dataplane.accounting_read")));
    for f in ["dataplane.policy.v1", "dataplane.egress_targets.v1", "dataplane.flow_evict.v1", "dataplane.accounting.v1"] {
        assert!(js::array(&manifest["compatibility"]["features"]).contains(&json!(f)), "{f}");
    }
    let ui = js::array(&reg["ui"]["actions"]);
    assert!(["steering_get", "steering_apply", "steering_stats"].iter().all(|a| ui.contains(&json!(a))));
}
