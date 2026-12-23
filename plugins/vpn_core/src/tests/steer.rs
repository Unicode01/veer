//! Steering: egress targets of applied exits, the vpn_steer maps, new_flows
//! hook binding, flow eviction and per-exit stats (DESIGN-V2.md §2.1).

use super::*;

const MAC: &str = "aa:bb:cc:dd:ee:01";

fn choice(egress: u32, flags: u32) -> String {
    [egress, 0, flags, 0].iter().map(|n| n.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>()).collect()
}

fn lan(h: &Env, name: &str, ifindex: u64) {
    h.st().links.push(json!({"ifname": name, "ifindex": ifindex, "ifalias": "", "linkinfo": {"info_kind": "bridge"}, "flags": ["UP"], "mtu": 1500}));
}

/// An applied exit on a host with plugin file areas.
fn files_exit() -> Env {
    let mut h = any_fixture("wireguard", Opts { features: Some(vec!["control.files.v1"]), ..Opts::default() });
    lan(&h, "br-lan", 50);
    h.apply();
    h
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

    /// A port of the bridge br-lan.
    fn port(&self, name: &str, ifindex: u64) {
        self.st().inventory.push(json!({"name": name, "ifindex": ifindex, "kind": "veth", "master_name": "br-lan"}));
    }

    fn state(&self) -> Value {
        self.fake().kv("steer_state").expect("steering state")["data"].clone()
    }

    fn put_state(&self, state: &Value) {
        self.fake().call_builtin("kv.set", &[json!("steer_state"), state.clone()]).unwrap();
    }

    fn unplug(&self, name: &str) {
        self.st().inventory.retain(|l| l["name"] != name);
    }

    /// Maps with the room they have in the kernel: as the host, it takes a
    /// transaction back that has an entry too many.
    fn full_size_maps(&self) {
        let w = self.w.clone();
        self.fake().adapter("ebpf.mapTransaction", move |args| {
            let mut st = w.lock().unwrap();
            let ops = js::array(&args[0]["operations"]);
            assert!(ops.len() <= 256);
            let before = st.steer.clone();
            for op in &ops {
                let (name, key) = (js::string(&op["map"]), js::string(&op["key"]));
                if op["object"] != "vpn_steer" {
                    assert_eq!(op["op"], "put");
                    st.map.insert(key, js::string(&op["value"]));
                    continue;
                }
                let map = st.steer.entry(name.clone()).or_default();
                if op["op"] == "put" {
                    map.insert(key, js::string(&op["value"]));
                } else {
                    map.remove(&key);
                }
                if map.len() > max_entries(&name) {
                    st.steer = before;
                    return Err(format!("ebpf.mapTransaction: put map {name}: argument list too long"));
                }
                st.steer_writes += 1;
            }
            Ok(json!({}))
        });
    }

    /// Another worker instance takes over, as after a restart of the daemon.
    fn new_worker(&mut self) {
        self.h = Harness::<VpnCore>::load(MANIFEST, self.h.fake.clone());
    }

    fn errors(&self) -> Vec<String> {
        self.fake().logs().into_iter().filter(|(level, _)| matches!(level, veer_plugin::LogLevel::Error)).map(|(_, text)| text).collect()
    }

    fn generation(&self) -> String {
        self.steer_map("steer_config").get("00000000").cloned().unwrap_or_default()
    }
}

/// The entries a map of vpn_steer.bpf.c has room for.
fn max_entries(map: &str) -> usize {
    let source = include_str!("../../vpn_steer.bpf.c");
    let definition = source.split_once(&format!("SEC(\"maps\") {map} = {{")).unwrap_or_else(|| panic!("no map {map}")).1;
    definition.split_once(".max_entries = ").unwrap().1.split(',').next().unwrap().parse().unwrap()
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
fn rules_compile_into_the_steering_maps_and_bind_only_new_flows_steer_hook() {
    let mut h = wg_exit();
    let view = h.steer_apply(plan(json!([
        {"match": "mac", "value": "AA-BB-CC-DD-EE-01", "action": "exit", "exit": "default", "remark": "TV"},
        {"match": "source", "value": "192.168.1.70/27", "action": "exit", "exit": "default", "ipv6": "allow"},
        {"match": "source", "value": "192.168.1.9", "action": "direct"},
        {"match": "interface", "value": "br-lan", "action": "exit", "exit": "default"}
    ])));
    let rules = js::array(&view["plan"]["rules"]);
    assert_eq!(rules.iter().map(|r| js::string(&r["id"])).collect::<Vec<_>>(), ["r1", "r2", "r3", "r4"]);
    assert!(rules.iter().all(|r| r["group"].is_null()), "new_flows rules do not allocate accounting groups");
    assert_eq!(rules[0]["value"], MAC);
    assert_eq!(rules[1]["value"], "192.168.1.64/27", "a source prefix is stored as its network");
    assert_eq!(rules[0]["ipv6"], "block");
    assert!(rules[2]["exit"].is_null());

    // egress 64001 (slot 1), reserved0 = 0, BLOCK_V6.
    assert_eq!(choice(64001, 2), "01fa0000000000000200000000000000");
    assert_eq!(h.steer_map("steer_macs"), BTreeMap::from([("aabbccddee010000".to_string(), choice(64001, 2))]));
    assert_eq!(
        h.steer_map("steer_src_v4"),
        BTreeMap::from([("1b000000c0a80140".to_string(), choice(64001, 0)), ("20000000c0a80109".to_string(), choice(0, 1))])
    );
    assert_eq!(h.steer_map("steer_links"), BTreeMap::from([("32000000".to_string(), choice(64001, 2))]));
    assert_eq!(h.steer_map("steer_bypass_v4"), BTreeMap::from([("080000000a000000".to_string(), "01000000".to_string())]));
    assert_eq!(h.generation(), "0100000000000000");

    assert_eq!(h.binding("steer")["data"], json!({"hook_id": "steer", "interfaces": ["br-lan"]}));
    assert_eq!(h.binding("steer")["enabled"], true);
    assert!(h.binding("steer-reply").is_null(), "steer-reply hook is removed under new_flows");
    // The adapter's own bindings are kept next to the steering hook.
    assert_eq!(h.binding("tunnel-links")["enabled"], true);

    let mut evicted: Vec<String> = h.evictions().iter().map(|e| e.to_string()).collect();
    evicted.sort();
    assert_eq!(
        evicted,
        [
            r#"{"client_ip":"192.168.1.64/27"}"#,
            r#"{"client_ip":"192.168.1.9/32"}"#,
            r#"{"client_mac":"aa:bb:cc:dd:ee:01"}"#,
            r#"{"in_ifindex":50}"#
        ]
    );
    assert_eq!(view["active"], true);
    assert_eq!(view["flow_cache"], "new_flows");
    assert_eq!(view["exits"], json!([{"key": "default", "egress_id": 64001, "interface": "veerwg1", "ipv6_route": false}]));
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
    assert_eq!(h.steer_map("steer_macs")["aabbccddee010000"], choice(64999, 2));
    assert!(h.binding("steer-reply").is_null());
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
    assert_eq!(h.steer_map("steer_macs")["aabbccddee010000"], choice(64999, 2));
    assert_eq!(h.evictions(), [json!({"client_mac": MAC})]);
    assert_eq!(h.act("steering_get", json!({}))["missing_exits"], json!(["default"]));
    // Still steering: the device stays blackholed, no reply hook is bound.
    assert_eq!(h.binding("steer")["enabled"], true);
    assert!(h.binding("steer-reply").is_null());
    assert!(h.timers().contains_key("tunnel_maps"), "steering maps are still checked");
    h.apply();
    assert_eq!(h.steer_map("steer_macs")["aabbccddee010000"], choice(64001, 2));
    assert_eq!(h.evictions(), [json!({"client_mac": MAC})]);
    assert!(h.binding("steer-reply").is_null());
}

#[test]
fn a_route_rule_blocks_ipv6_unless_its_exit_declares_ipv6_route_mode() {
    // The host follows the main table for IPv6 on a target without route
    // mode, so routing there would send the client's IPv6 out of the default
    // WAN: such a rule blocks IPv6 instead.
    for (driver, feature, routes) in [("wireguard", true, false), ("sing_box", true, true), ("sing_box", false, false)] {
        let features = if feature { vec!["dataplane.egress_targets.ipv6_route.v1"] } else { vec![] };
        let mut h = any_fixture(driver, Opts { features: Some(features), ..Opts::default() });
        lan(&h, "br-lan", 50);
        h.apply();
        let target = h.fake().data("egress_target_plans", "default");
        assert_eq!(target["ipv6"].is_object(), routes, "{driver} with the feature {feature}");
        let view = h.steer_apply(plan(json!([{"match": "mac", "value": MAC, "exit": "default", "ipv6": "route"}])));
        assert_eq!(view["plan"]["rules"][0]["ipv6"], "route", "the rule keeps what the user chose");
        assert_eq!(view["exits"][0]["ipv6_route"], routes);
        let flags = if routes { 4 } else { 2 };
        assert_eq!(h.steer_map("steer_macs")["aabbccddee010000"], choice(64001, flags), "{driver} with the feature {feature}");
    }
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
    // What was opened on empty maps took the default uplink.
    assert_eq!(h.evictions(), [json!({"client_mac": MAC}), json!({"in_ifindex": 50})]);
    let mut restored = h.st().steer.clone();
    assert_eq!(restored["steer_config"]["00000000"], "0200000000000000");
    // The direct table (entry 1 is what it was built from) is back as well.
    let mut expected = expected;
    for maps in [&mut restored, &mut expected] {
        maps.get_mut("steer_config").unwrap().remove("00000000");
    }
    assert_eq!(restored, expected);
    // A new worker instance finds the maps intact and leaves them.
    let writes = h.st().steer_writes;
    h.h.plugin.steer_written = None;
    h.timer("tunnel_maps");
    assert_eq!(h.st().steer_writes, writes);
    assert!(h.evictions().is_empty(), "intact maps move no flows");
}

/// The place of the first call of `method` whose arguments mention `what`.
fn first_call(h: &Env, method: &str, what: &str) -> usize {
    h.fake().calls().iter().position(|(name, args)| name == method && args.to_string().contains(what)).unwrap_or_else(|| panic!("no {method} with {what}"))
}

#[test]
fn a_cold_start_fills_the_maps_before_it_applies_the_exits() {
    let mut h = bridge_exit();
    h.steer_apply(plan(json!([
        {"match": "mac", "value": MAC, "exit": "default"},
        {"match": "source", "value": "192.168.1.9", "action": "direct"},
        {"match": "interface", "value": "br-lan", "exit": "default"}
    ])));
    h.evictions();
    let maps = |h: &Env| -> BTreeMap<_, _> { h.st().steer.clone().into_iter().filter(|(name, _)| name != "steer_config").collect() };
    let expected = maps(&h);
    h.st().steer.clear();
    h.new_worker();
    h.fake().clear_calls();
    h.reconcile();
    assert_eq!(maps(&h), expected);
    assert!(first_call(&h, "ebpf.mapTransaction", "vpn_steer") < first_call(&h, "plugins.services.resolve", "wan.adapter"));
    // The hook ran on empty maps until then: every client starts over.
    let all = [json!({"client_ip": "192.168.1.9/32"}), json!({"client_mac": MAC}), json!({"in_ifindex": 50}), json!({"in_ifindex": 60}), json!({"in_ifindex": 62})];
    assert_eq!(h.evictions(), all);

    // The maps outlive a hot restart: nothing is written and nobody moves.
    let writes = h.st().steer_writes;
    h.new_worker();
    h.fake().clear_calls();
    h.reconcile();
    h.timer("tunnel_maps");
    assert_eq!(h.st().steer_writes, writes);
    assert!(h.evictions().is_empty());
    assert!(!h.fake().calls_to("kv.set").iter().any(|args| args[0] == "steer_state"));

    // An object that is not there yet does not keep the exits from starting.
    h.st().steer.clear();
    h.st().steer_unloaded = true;
    h.new_worker();
    h.fake().clear_calls();
    h.reconcile();
    first_call(&h, "plugins.services.resolve", "wan.adapter");
    assert!(h.evictions().is_empty());
    assert_eq!(h.errors().len(), 1, "{:?}", h.errors());
    // It is about to be loaded: the next try is not left to the map check.
    // It takes the host more than a second, and nothing else is repaired.
    h.fake().clear_calls();
    for _ in 0..2 {
        assert_eq!(h.timers()["steer_retry"]["delay_ms"], 1000);
        h.fake().clear_timers();
        h.timer("steer_retry");
    }
    assert!(h.fake().calls_to("plugins.services.resolve").is_empty());
    assert_eq!(h.errors().len(), 1, "{:?}", h.errors());
    h.st().steer_unloaded = false;
    h.fake().clear_timers();
    h.timer("steer_retry");
    assert_eq!(maps(&h), expected);
    assert_eq!(h.evictions(), all);
    assert!(!h.timers().contains_key("steer_retry"));

    // What never loads is left to the map check after a while.
    h.st().steer.clear();
    h.st().steer_unloaded = true;
    h.new_worker();
    h.reconcile();
    let mut tries = 0;
    while h.timers().contains_key("steer_retry") {
        tries += 1;
        h.fake().clear_timers();
        h.timer("steer_retry");
    }
    assert_eq!(tries, 10);

    // A repair in the meantime does not let the clients wait either.
    h.st().steer_unloaded = false;
    h.fake().clear_calls();
    h.timer("tunnel_event");
    assert_eq!(maps(&h), expected);
    assert!(first_call(&h, "ebpf.mapTransaction", "vpn_steer") < first_call(&h, "net.link.get", "veerwg1"));
}

/// An update keeps the maps both versions know. After one from 0.24.0 or
/// before steer_links is new, and the hook steers by steer_ifaces until it is
/// filled.
#[test]
fn a_map_an_update_brings_is_filled_at_once() {
    let mut h = bridge_exit();
    h.steer_apply(plan(json!([{"match": "mac", "value": MAC, "exit": "default"}, {"match": "interface", "value": "br-lan", "exit": "default"}])));
    h.evictions();
    let links = h.st().steer.remove("steer_links").unwrap();
    assert_eq!(h.steer_map("steer_ifaces"), links);
    let writes = h.st().steer_writes;
    h.new_worker();
    h.fake().clear_calls();
    h.reconcile();
    assert_eq!(h.steer_map("steer_links"), links);
    assert_eq!(h.st().steer_writes, writes + links.len() + 1, "that map and the generation");
    assert!(first_call(&h, "ebpf.mapTransaction", "vpn_steer") < first_call(&h, "plugins.services.resolve", "wan.adapter"));
    assert!(h.evictions().is_empty(), "the rules were in force all along");

    // An interface that was in neither map does move.
    h.st().steer.get_mut("steer_ifaces").unwrap().remove("3c000000");
    h.st().steer.remove("steer_links");
    h.new_worker();
    h.reconcile();
    assert_eq!((h.steer_map("steer_ifaces"), h.steer_map("steer_links")), (links.clone(), links));
    assert_eq!(h.evictions(), [50, 60, 62].map(|index| json!({"in_ifindex": index})));
}

/// Versions up to 0.24.0 look for the interfaces in steer_ifaces alone, and
/// what they leave there is what the hook goes by before the next sync.
#[test]
fn the_map_of_older_versions_follows_the_interfaces() {
    let mut h = bridge_exit();
    h.full_size_maps();
    let same = |h: &Env| h.steer_map("steer_ifaces") == h.steer_map("steer_links");
    h.steer_apply(bridge_plan());
    assert!(same(&h) && h.steer_map("steer_ifaces").len() == 3);
    h.unplug("lan2");
    h.timer("tunnel_event");
    assert!(same(&h) && h.steer_map("steer_ifaces").len() == 2);
    h.act("teardown", json!({}));
    assert!(same(&h));
    // Past its size it has the interfaces that came first.
    (0..90).for_each(|i| h.port(&format!("tap{i}"), 100 + i));
    h.timer("tunnel_event");
    let (ifaces, links) = (h.steer_map("steer_ifaces"), h.steer_map("steer_links"));
    assert_eq!((ifaces.len(), links.len()), (64, 92));
    assert!(ifaces.iter().all(|(key, value)| links[key] == *value));
    assert!(ifaces.contains_key("a1000000") && !ifaces.contains_key("a2000000"));
    // Nothing goes from steer_links while the hook would still find it there.
    h.fake().clear_calls();
    h.steer_apply(plan(json!([])));
    assert!(h.steer_map("steer_ifaces").is_empty() && h.steer_map("steer_links").is_empty());
    let deletes: Vec<String> =
        h.fake().calls_to("ebpf.mapTransaction").iter().flat_map(|args| js::array(&args[0]["operations"])).filter(|op| op["op"] == "delete").map(|op| js::string(&op["map"])).collect();
    assert!(deletes.iter().rposition(|map| map == "steer_ifaces") < deletes.iter().position(|map| map == "steer_links"), "{deletes:?}");
}

#[test]
fn clients_of_lost_maps_still_move_when_the_sync_fails_after_writing_them() {
    let mut h = bridge_exit();
    h.steer_apply(plan(json!([{"match": "mac", "value": MAC, "exit": "default"}, {"match": "interface", "value": "br-lan", "exit": "default"}])));
    h.evictions();
    let broken = Arc::new(Mutex::new(true));
    let (what, fake) = (broken.clone(), h.h.fake.clone());
    h.fake().adapter("resources.set", move |args| {
        if *what.lock().unwrap() && args[0] == "hook_bindings" { Err("resources.set: attach failed".into()) } else { fake.call_builtin("resources.set", args) }
    });
    h.st().steer.clear();
    h.port("veth_dp0", 29);
    h.timer("tunnel_maps");
    assert_eq!(h.steer_map("steer_links").len(), 4);
    assert!(h.evictions().is_empty());
    *broken.lock().unwrap() = false;
    h.timer("tunnel_maps");
    assert_eq!(h.evictions(), [json!({"client_mac": MAC}), json!({"in_ifindex": 29}), json!({"in_ifindex": 50}), json!({"in_ifindex": 60}), json!({"in_ifindex": 62})]);

    // Also when their rule is gone by then: the entries that were written
    // moved them to the exit.
    *broken.lock().unwrap() = true;
    h.st().steer.clear();
    h.port("veth_dp1", 30);
    h.timer("tunnel_maps");
    assert!(h.evictions().is_empty());
    *broken.lock().unwrap() = false;
    h.steer_apply(plan(json!([{"match": "interface", "value": "br-lan", "exit": "default"}])));
    let evictions = h.evictions();
    assert!(evictions.contains(&json!({"client_mac": MAC})) && evictions.contains(&json!({"in_ifindex": 60})), "{evictions:?}");
}

/// The plugin and its program have to agree on the maps.
#[test]
fn the_plugin_knows_the_maps_of_its_program() {
    let manifest: Value = serde_json::from_str(include_str!("../../plugin.json")).unwrap();
    let object = js::array(&manifest["control"]["register"]["ebpf_objects"]).into_iter().find(|o| o["id"] == "vpn_steer").unwrap();
    let kept: BTreeMap<String, Value> = js::array(&object["state_maps"]).into_iter().map(|map| (js::string(&map["name"]), map)).collect();
    for (map, size) in crate::steer::MAPS {
        assert_eq!(size, max_entries(map), "{map}");
        assert_eq!(kept[map]["policy"], "preserve", "{map}");
    }
    // As versions up to 0.24.0 have it: an update from them and a step back
    // keep it.
    assert_eq!(kept["steer_ifaces"], json!({"name": "steer_ifaces", "policy": "preserve", "schema_version": 1}));
    assert_eq!(max_entries("steer_ifaces"), 64);
    // Below that a full trie takes no change on older kernels.
    assert!(crate::steer::MAX_RULES < max_entries("steer_src_v4") && crate::steer::MAX_RULES < max_entries("steer_src_v6"));
}

/// A host with the files `cn.txt` (text), `cn.srs` and `GeoIP.dat`, and
/// what the test puts there later.
fn direct_files(h: &Env) -> (super::Served, super::Seen) {
    let (served, _, puts) = serve_rule_downloads(h);
    let put = |name: &str, body: &[u8]| {
        h.h.fake.host().call("files.put", json!([{"area": "rulesets", "name": name, "payload_hex": hex(body)}])).unwrap();
    };
    put("cn.txt", b"1.0.1.0/24\n1.0.2.0/23\n10.1.0.0/16\n240e::/18\nfc00::/7\nDOMAIN-SUFFIX,cn\n");
    put("domains.txt", b"DOMAIN-SUFFIX,cn\n");
    // One country: cn with 36.0.0.0/8.
    put("GeoIP.dat", &[0x0a, 14, 0x0a, 2, b'C', b'N', 0x12, 8, 0x0a, 4, 36, 0, 0, 0, 0x10, 8]);
    puts.lock().unwrap().clear();
    (served, puts)
}

fn entry(prefix: &str) -> String {
    let (address, bits) = prefix.split_once('/').unwrap();
    let bytes = match address.parse::<std::net::IpAddr>().unwrap() {
        std::net::IpAddr::V4(a) => a.octets().to_vec(),
        std::net::IpAddr::V6(a) => a.octets().to_vec(),
    };
    format!("{:02x}000000{}", bits.parse::<u32>().unwrap(), hex(&bytes))
}

fn table(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries.iter().map(|(prefix, value)| (entry(prefix), format!("0{value}000000"))).collect()
}

#[test]
fn direct_rule_sets_fill_the_kernel_table_and_follow_their_files() {
    let mut h = files_exit();
    let (served, _) = direct_files(&h);
    let mut p = plan(json!([{"match": "mac", "value": MAC, "exit": "default"}]));
    p["bypass_sets"] = json!([{"file": "cn.txt", "value": "ignored"}, {"file": "GeoIP.dat", "value": "CN"}, {"file": "cn.txt"}]);
    let view = h.steer_apply(p.clone());
    assert_eq!(view["plan"]["bypass_sets"], json!([{"file": "cn.txt"}, {"file": "GeoIP.dat", "value": "cn"}]));
    // 10.1.0.0/16 is inside the plan's own 10.0.0.0/8; fc00::/7 never
    // leaves by the default uplink.
    assert_eq!(h.steer_map("steer_bypass_v4"), table(&[("10.0.0.0/8", "1"), ("1.0.1.0/24", "2"), ("1.0.2.0/23", "2"), ("36.0.0.0/8", "2")]));
    assert_eq!(h.steer_map("steer_bypass_v6"), table(&[("240e::/18", "2")]));
    assert_eq!(view["direct"]["v4"], 4);
    assert_eq!(view["direct"]["max_v4"], 65_536);
    assert_eq!(
        view["direct"]["sets"],
        json!([{"file": "cn.txt", "v4": 3, "v6": 1, "skipped": 1}, {"file": "GeoIP.dat", "value": "cn", "v4": 1, "v6": 0, "skipped": 0}])
    );
    h.evictions();

    // Nothing changed: no file is read and nothing is written, also by a
    // new worker.
    let writes = h.st().steer_writes;
    h.reconcile();
    h.h.plugin.steer_written = None;
    h.timer("tunnel_maps");
    assert_eq!(h.st().steer_writes, writes);

    // An update reaches the table at once, as a difference, and moves no
    // connection.
    let url = "https://rules.example/cn.txt";
    let serve = |body: &str| served.lock().unwrap().insert(url.to_string(), Ok(json!({"status_code": 200, "body_text": body, "body_hex": ""})));
    h.act("ruleset_source_save", json!({"name": "cn.txt", "url": url, "interval_hours": 0}));
    serve("1.0.1.0/24\n1.0.4.0/22\n");
    let outcome = h.act("ruleset_update", json!({"name": "cn.txt"}));
    assert_eq!(outcome["changed"], true);
    assert_eq!(outcome["direct"], true);
    assert_eq!(h.fake().data("ruleset_sources", "cn.txt")["direct"], true, "the page reads the result from the record");
    assert_eq!(h.steer_map("steer_bypass_v4"), table(&[("10.0.0.0/8", "1"), ("1.0.1.0/24", "2"), ("1.0.4.0/22", "2"), ("36.0.0.0/8", "2")]));
    assert!(h.steer_map("steer_bypass_v6").is_empty());
    assert_eq!(h.st().steer_writes, writes + 5, "two deletes, one put and the two marks");
    assert!(h.evictions().is_empty());
    assert_eq!(h.act("ruleset_update", json!({"name": "cn.txt"}))["direct"], false, "the same content is no news");

    // A download the table cannot use leaves the file and the table alone.
    serve("DOMAIN-SUFFIX,cn\n");
    let before = h.steer_map("steer_bypass_v4");
    let err = h.act_err("ruleset_update", json!({"name": "cn.txt"}));
    assert!(err.contains("steer_set_empty"), "{err}");
    h.reconcile();
    assert_eq!(h.steer_map("steer_bypass_v4"), before);

    // Without a set only the plan's own prefixes stay; its clients move.
    p["bypass_sets"] = json!([]);
    h.steer_apply(p.clone());
    assert_eq!(h.steer_map("steer_bypass_v4"), table(&[("10.0.0.0/8", "1")]));
    assert_eq!(h.evictions().len(), 1);
    // No exit rule: nothing is direct because nothing is steered.
    p["rules"] = json!([]);
    h.steer_apply(p);
    assert!(h.steer_map("steer_bypass_v4").is_empty());
    assert_eq!(h.steer_map("steer_config")["01000000"], "0000000000000000");
}

#[test]
fn a_direct_rule_set_is_checked_before_it_is_used() {
    let mut h = files_exit();
    direct_files(&h);
    let with = |sets: Value| {
        let mut p = plan(json!([{"match": "mac", "value": MAC, "exit": "default"}]));
        p["bypass_sets"] = sets;
        p
    };
    for (sets, code) in [
        (json!([{"file": "gone.txt"}]), "steer_set_missing"),
        (json!([{"file": "domains.txt"}]), "steer_set_empty"),
        (json!([{"file": "GeoIP.dat"}]), "steer_invalid"),
        (json!([{"file": "GeoIP.dat", "value": "us"}]), "steer_set_no_country"),
        (json!([{"file": "Country.mmdb", "value": "cn"}]), "steer_set_unsupported"),
        (json!([{"file": "../x.txt"}]), "steer_set_unsupported"),
        (json!((0..17).map(|i| json!({"file": format!("{i}.txt")})).collect::<Vec<_>>()), "steer_limit"),
    ] {
        let err = h.steer_err(with(sets.clone()));
        assert!(err.contains(code), "{sets}: {err}");
    }
    assert!(h.steer_map("steer_bypass_v4").is_empty());

    h.steer_apply(with(json!([{"file": "cn.txt"}])));
    let verify = |h: &mut Env, op: &str, name: &str, body: &[u8]| {
        let (body, bytes) = (body.to_vec(), body.len());
        h.fake().adapter("files.read", move |args| {
            assert_eq!(args[0]["upload"], "u1");
            let offset = (js::number(&args[0]["offset"]) as usize).min(body.len());
            Ok(json!({"payload_hex": hex(&body[offset..])}))
        });
        h.act("file_verify", json!({"op": op, "area": "rulesets", "name": name, "upload": "u1", "bytes": bytes}))
    };
    // A file in use stays; its new content has to work in the table and
    // the table takes it right after the upload.
    let reply = verify(&mut h, "delete", "cn.txt", b"");
    assert!(js::string(&reply["error"]).contains("ruleset_in_use"), "{reply}");
    assert_eq!(verify(&mut h, "delete", "domains.txt", b"")["accept"], true);
    let reply = verify(&mut h, "put", "cn.txt", b"DOMAIN,example.cn\n");
    assert!(js::string(&reply["error"]).contains("steer_set"), "{reply}");
    assert!(!h.timers().contains_key("vpn_direct"));
    assert_eq!(verify(&mut h, "put", "cn.txt", b"9.0.0.0/8\n")["accept"], true);
    assert!(h.timers().contains_key("vpn_direct"));
}

#[test]
fn an_upload_of_a_direct_rule_set_reaches_the_table() {
    let mut h = files_exit();
    direct_files(&h);
    let mut p = plan(json!([{"match": "mac", "value": MAC, "exit": "default"}]));
    p["bypass_sets"] = json!([{"file": "cn.txt"}]);
    h.steer_apply(p);
    let body = "9.0.0.0/8\n";
    h.h.fake.host().call("files.put", json!([{"area": "rulesets", "name": "cn.txt", "text": body}])).unwrap();
    h.timer("vpn_direct");
    assert_eq!(h.steer_map("steer_bypass_v4"), table(&[("10.0.0.0/8", "1"), ("9.0.0.0/8", "2")]));
}

#[test]
fn a_large_direct_rule_set_is_written_in_bounded_transactions() {
    let mut h = files_exit();
    direct_files(&h);
    let list = |from: u32, count: u32| (from..from + count).map(|i| format!("{}.{}.{}.0/24\n", 1 + (i >> 15), i >> 7 & 255, i << 1 & 255)).collect::<String>();
    let put = |h: &Env, body: String| h.h.fake.host().call("files.put", json!([{"area": "rulesets", "name": "big.txt", "text": body}])).unwrap();
    put(&h, list(0, 20_000));
    let mut p = plan(json!([{"match": "mac", "value": MAC, "exit": "default"}]));
    p["bypass_sets"] = json!([{"file": "big.txt"}]);
    let view = h.steer_apply(p.clone());
    assert_eq!(view["direct"]["v4"], 20_001);
    assert_eq!(h.steer_map("steer_bypass_v4").len(), 20_001);
    let writes = h.st().steer_writes;
    put(&h, list(100, 20_000));
    h.timer("vpn_direct");
    assert_eq!(h.st().steer_writes, writes + 202);
    // More than the kernel's table holds is refused as a whole.
    put(&h, list(0, 65_536));
    p["bypass_sets"] = json!([{"file": "big.txt"}, {"file": "cn.txt"}]);
    h.timer("vpn_direct");
    let view = h.act("steering_get", json!({}));
    assert!(js::string(&view["direct"]["sets"][0]["error"]).contains("steer_set_too_large"), "{}", view["direct"]);
    assert_eq!(h.steer_map("steer_bypass_v4"), table(&[("10.0.0.0/8", "1")]), "what does not fit goes through the exit");
}

#[test]
fn a_recreated_lan_interface_is_steered_by_its_new_ifindex() {
    let mut h = wg_exit();
    h.steer_apply(plan(json!([{"match": "interface", "value": "br-lan", "exit": "default"}])));
    h.link_mut("br-lan", |l| l["ifindex"] = json!(77));
    h.timer("tunnel_event");
    assert_eq!(h.steer_map("steer_links").keys().cloned().collect::<Vec<_>>(), ["4d000000"]);
    h.drop_link("br-lan");
    h.timer("tunnel_event");
    assert!(h.steer_map("steer_links").is_empty());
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
    assert_eq!(h.steer_map("steer_links").keys().cloned().collect::<Vec<_>>(), ["32000000", "3c000000", "3d000000"]);
    let mut evicted: Vec<String> = h.evictions().iter().map(|e| e.to_string()).collect();
    evicted.sort();
    assert_eq!(
        evicted,
        [r#"{"client_mac":"aa:bb:cc:dd:ee:01"}"#, r#"{"in_ifindex":50}"#, r#"{"in_ifindex":60}"#, r#"{"in_ifindex":61}"#],
        "flows record the port they entered by"
    );
    assert_eq!(h.act("steering_get", json!({}))["steer_interfaces"], json!(["lan0", "lan1"]));

    // A port leaving the bridge is no longer steered.
    h.st().inventory.retain(|l| l["name"] != "lan1");
    h.timer("tunnel_event");
    assert_eq!(h.binding("steer")["data"], json!({"hook_id": "steer", "interfaces": ["lan0"]}));
    assert_eq!(h.steer_map("steer_ports").keys().cloned().collect::<Vec<_>>(), ["3c000000"]);

    // A bridge without ports is steered itself.
    h.st().inventory.retain(|l| l["name"] != "lan0");
    h.timer("tunnel_event");
    assert_eq!(h.binding("steer")["data"], json!({"hook_id": "steer", "interfaces": ["br-lan"]}));
    assert!(h.steer_map("steer_ports").is_empty());
}

/// An exit and a bridge br-lan (50) with the ports lan0 (60) and lan2 (62).
fn bridge_exit() -> Env {
    let h = wg_exit();
    h.link_mut("br-lan", |l| l["address"] = json!("02:00:00:00:00:32"));
    h.port("lan0", 60);
    h.port("lan2", 62);
    h
}

/// A plan that sends br-lan, but not MAC, through the exit.
fn bridge_plan() -> Value {
    plan(json!([{"match": "interface", "value": "br-lan", "exit": "default"}, {"match": "mac", "value": MAC, "action": "direct"}]))
}

#[test]
fn a_rule_for_a_port_goes_before_the_one_of_its_bridge() {
    let port = json!({"match": "interface", "value": "lan0", "exit": "default"});
    let bridge = json!({"match": "interface", "value": "br-lan", "action": "direct"});
    for rules in [json!([port, bridge]), json!([bridge, port])] {
        let mut h = bridge_exit();
        h.steer_apply(plan(rules.clone()));
        let entries = |own: String| BTreeMap::from([("32000000", choice(0, 1)), ("3c000000", own), ("3e000000", choice(0, 1))].map(|(key, value)| (key.to_string(), value)));
        assert_eq!(h.steer_map("steer_links"), entries(choice(64001, 2)), "{rules}");
        assert_eq!(h.binding("steer")["data"]["interfaces"], json!(["lan0", "lan2"]));
        assert_eq!(h.evictions(), [50, 60, 62].map(|index| json!({"in_ifindex": index})));
        // Another choice for the bridge is none of the port's business.
        let mut changed = rules.clone();
        for rule in changed.as_array_mut().unwrap().iter_mut().filter(|rule| rule["value"] == "br-lan") {
            *rule = json!({"match": "interface", "value": "br-lan", "exit": "default", "ipv6": "allow"});
        }
        h.steer_apply(plan(changed));
        assert_eq!(h.evictions(), [50, 62].map(|index| json!({"in_ifindex": index})));
        // Without its own rule the port follows its bridge.
        h.steer_apply(plan(json!([bridge, port])));
        h.evictions();
        h.steer_apply(plan(json!([bridge, {"match": "mac", "value": MAC, "exit": "default"}])));
        assert_eq!(h.steer_map("steer_links"), entries(choice(0, 1)));
        assert_eq!(h.evictions(), [json!({"client_mac": MAC}), json!({"in_ifindex": 60})]);
    }
}

/// What the bridge switches between two LAN devices is not the router's, also
/// where only one of its ports is steered.
#[test]
fn a_port_steered_by_its_own_name_knows_its_bridge() {
    let mut h = wg_exit();
    let bridge = Arc::new(Mutex::new(("bridge", json!(["192.168.1.1/24", "fe80::32/64"]))));
    let master = bridge.clone();
    h.fake().adapter("net.link.get", move |args| {
        let (kind, addresses) = master.lock().unwrap().clone();
        Ok(match args[0].as_str().unwrap() {
            "lan0" => json!({"name": "lan0", "ifindex": 60, "kind": "device", "mac": "02:00:00:00:00:60", "master_name": "br-lan"}),
            name => json!({"name": name, "ifindex": 50, "kind": kind, "mac": "02:00:00:00:00:32", "addresses": addresses}),
        })
    });
    let p = plan(json!([{"match": "interface", "value": "lan0", "exit": "default"}]));
    h.steer_apply(p.clone());
    assert_eq!(h.steer_map("steer_ports"), BTreeMap::from([("3c000000".to_string(), "0200000000320000".to_string())]));
    assert_eq!(h.steer_map("steer_links").keys().cloned().collect::<Vec<_>>(), ["3c000000"]);
    assert_eq!(h.binding("steer")["data"]["interfaces"], json!(["lan0"]));
    assert_eq!(h.evictions(), [json!({"in_ifindex": 60})]);
    // A bond takes everything for itself.
    *bridge.lock().unwrap() = ("bond", json!(["192.168.1.1/24"]));
    h.steer_apply(p.clone());
    assert!(h.steer_map("steer_ports").is_empty());

    // Through a bridge that only switches, as the one before a guest with a
    // firewall, the router is one behind another port, with another MAC.
    let event = |h: &mut Env, address: &str| {
        h.fake().clear_timers();
        h.h.emit("net.addr", json!({"operation": "update", "interface": "br-lan", "address": address})).unwrap();
        h.fake().timer("tunnel_event").is_some()
    };
    for (addresses, address) in [(json!([]), "192.168.1.1/24"), (json!(["fe80::32/64", "169.254.3.2/16"]), "fd00:1::1/64")] {
        *bridge.lock().unwrap() = ("bridge", addresses);
        h.steer_apply(p.clone());
        assert!(h.steer_map("steer_ports").is_empty());
        assert_eq!(h.steer_map("steer_links").len(), 1);
        // Until it gets an address.
        assert!(!event(&mut h, "fe80::33/64"));
        assert!(event(&mut h, address));
        *bridge.lock().unwrap() = ("bridge", json!([address]));
        h.timer("tunnel_event");
        assert_eq!(h.steer_map("steer_ports").len(), 1);
        assert!(!event(&mut h, address));
    }

    // The port's own rule counts when its bridge is named as well.
    let lan = |routed: bool| {
        move |name: &str| {
            let bridge = name == "fwbr0";
            Some(crate::steer::Lan {
                ifindex: if bridge { 70 } else { 71 },
                mac: if bridge || routed { "020000000046".into() } else { String::new() },
                switch: (!bridge && !routed).then(|| "fwbr0".to_string()),
                ports: if bridge { vec![("fwln0".into(), 72), ("tap0".into(), 71)] } else { Vec::new() },
                ..Default::default()
            })
        }
    };
    let both = json!({"interfaces": ["fwbr0"], "rules": [
        {"match": "interface", "value": "tap0", "action": "exit", "exit": "hk", "enabled": true},
        {"match": "mac", "value": MAC, "action": "exit", "exit": "hk", "enabled": true}
    ]});
    let ports = |routed: bool| -> Vec<String> {
        crate::steer::compile(&both, &BTreeMap::new(), &lan(routed)).entries.into_keys().filter(|(map, _)| map == "steer_ports").map(|(_, key)| key).collect()
    };
    assert_eq!(ports(true), ["47000000", "48000000"]);
    assert_eq!(ports(false), ["48000000"]);
}

#[test]
fn a_bridge_with_many_ports_is_steered_at_each_of_them() {
    let mut h = bridge_exit();
    h.full_size_maps();
    (0..68).for_each(|i| h.port(&format!("tap{i}"), 100 + i));
    h.steer_apply(bridge_plan());
    assert_eq!(h.steer_map("steer_links").len(), 71);
    h.evictions();
    h.port("tap68", 168);
    h.timer("tunnel_event");
    assert_eq!(h.steer_map("steer_links").get("a8000000"), Some(&choice(64001, 2)));
    assert_eq!(js::array(&h.binding("steer")["data"]["interfaces"]).len(), 71);
    assert_eq!(h.evictions(), [json!({"in_ifindex": 168})]);
}

#[test]
fn a_plan_with_more_ports_than_the_maps_hold_is_refused_before_it_is_saved() {
    let mut h = bridge_exit();
    h.full_size_maps();
    lan(&h, "br-guest", 51);
    h.steer_apply(json!({"interfaces": ["br-guest"], "rules": [{"match": "mac", "value": MAC, "exit": "default"}]}));
    let (stored, maps) = (h.fake().record("steering", "plan"), h.st().steer.clone());
    (0..255).for_each(|i| h.port(&format!("tap{i}"), 100 + i));
    let err = h.steer_err(bridge_plan());
    assert_eq!(
        err,
        "[steer_too_many_ports] at most 256 bridge ports can be steered; past that, blocked IPv6 is blocked between LAN devices as well: tap254"
    );
    assert_eq!(h.fake().record("steering", "plan"), stored);
    assert_eq!(h.st().steer, maps);
    h.unplug("tap254");
    h.steer_apply(bridge_plan());
    assert_eq!((h.steer_map("steer_ports").len(), h.steer_map("steer_links").len()), (256, 257));
}

/// The plan is in force when its bridge grows past the maps: whatever fits
/// goes on, and what does not is said once.
#[test]
fn a_bridge_that_outgrows_the_maps_is_steered_as_far_as_they_go() {
    let mut h = bridge_exit();
    h.full_size_maps();
    h.steer_apply(bridge_plan());
    h.evictions();
    (0..1100).for_each(|i| h.port(&format!("tap{i:04}"), 100 + i));
    h.timer("tunnel_event");
    assert_eq!(js::array(&h.binding("steer")["data"]["interfaces"]).len(), 1102, "rules for devices work at every port");
    // br-lan, lan0, lan2 and the 1021 ports that came first.
    let links = h.steer_map("steer_links");
    assert_eq!(links.len(), 1024);
    let key = |index: u32| index.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert!(links.contains_key(&key(100 + 1020)) && !links.contains_key(&key(100 + 1021)));
    assert_eq!(h.steer_map("steer_ports").len(), 256);
    let view = h.act("steering_get", json!({}));
    assert_eq!(view["unsteered"], json!((1021..1100).map(|i| format!("tap{i}")).collect::<Vec<_>>()));
    let errors = h.errors();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].starts_with("Steering is incomplete: interface rules cover at most 1024 "), "{}", errors[0]);
    assert!(errors[0].contains("the default uplink: tap1021, ") && errors[0].contains(" and 71 more; at most 256 bridge ports "), "{}", errors[0]);

    // It is no failure to try again.
    h.evictions();
    let writes = h.st().steer_writes;
    h.timer("tunnel_maps");
    h.timer("tunnel_event");
    h.new_worker();
    h.reconcile();
    assert_eq!(h.st().steer_writes, writes);
    assert!(h.evictions().is_empty());
    assert_eq!(h.errors().len(), 2, "once per worker");

    // The plan can still be edited, as long as nothing more is left out.
    let mut rules = bridge_plan()["rules"].clone();
    rules[1] = json!({"match": "mac", "value": MAC, "exit": "default"});
    h.steer_apply(plan(rules.clone()));
    assert_eq!(h.steer_map("steer_macs").len(), 1);
    lan(&h, "br-guest", 51);
    rules.as_array_mut().unwrap().push(json!({"match": "interface", "value": "br-guest", "exit": "default"}));
    assert!(h.steer_err(plan(rules)).starts_with("[steer_too_many_ports] interface rules cover at most 1024 "));
    h.steer_apply(bridge_plan());

    // The rest of the plan still follows its exit.
    h.act("teardown", json!({}));
    assert_eq!(h.steer_map("steer_links")[&key(50)], choice(64999, 2));

    // A port that gets its entry after all moves its flows.
    h.evictions();
    h.unplug("tap0000");
    h.timer("tunnel_event");
    assert!(h.steer_map("steer_links").contains_key(&key(100 + 1021)));
    assert_eq!(h.evictions(), [json!({"in_ifindex": 100}), json!({"in_ifindex": 1121})]);
}

/// An interface of a direct rule is treated the same with and without its
/// entry.
#[test]
fn direct_interfaces_make_room_in_a_full_map() {
    let exits = BTreeMap::from([("hk".to_string(), crate::steer::Exit { egress_id: 64001, local: "veervpn1".into(), route_v6: false })]);
    let lan = |name: &str| {
        let (from, count) = if name == "br-hk" { (2000, 1020) } else { (100, 10) };
        let ports = (0..count).map(|i| (format!("{name}{i}"), from + i)).collect();
        Some(crate::steer::Lan { ifindex: from - 1, ports, ..Default::default() })
    };
    let rule = |name: &str, action: &str| json!({"match": "interface", "value": name, "action": action, "exit": "hk", "enabled": true});
    let compiled = crate::steer::compile(&json!({"rules": [rule("br-direct", "direct"), rule("br-hk", "exit")]}), &exits, &lan);
    let count = |map: &str, choice: String| compiled.entries.iter().filter(|((name, _), value)| name == map && **value == choice).count();
    assert_eq!((count("steer_links", choice(64001, 2)), count("steer_links", choice(0, 1))), (1021, 3));
    assert_eq!((count("steer_ifaces", choice(64001, 2)), compiled.entries.len()), (64, 1024 + 64));
    assert!(compiled.unsteered.is_empty());
}

/// A state that is too large for the store would fail every sync after it
/// moved the flows.
#[test]
fn the_state_of_the_largest_plan_fits_in_the_store() {
    let exits = BTreeMap::from([("hk".to_string(), crate::steer::Exit { egress_id: 64001, local: "veervpn1".into(), route_v6: false })]);
    // The host binds a hook to at most 2,048 interfaces, a bridge has at most
    // 1,024 ports, and the rules cover as many interfaces.
    let lan = |name: &str| {
        let from = if name == "br-a" { 90_000 } else { 95_000 };
        let ports = (0..1023).map(|i| (format!("{name}-port{i:04}"), from + i)).collect();
        Some(crate::steer::Lan { ifindex: from - 1, ports, ..Default::default() })
    };
    let mut rules: Vec<Value> = (2..crate::steer::MAX_RULES)
        .map(|i| json!({"match": "source", "value": format!("2001:db8:aaaa:bbbb:cccc:dddd:eeee:{i:04x}/128"), "action": "exit", "exit": "hk", "enabled": true}))
        .collect();
    rules.extend(["br-a", "br-b"].map(|name| json!({"match": "interface", "value": name, "action": "exit", "exit": "hk", "enabled": true})));
    let compiled = crate::steer::compile(&json!({"interfaces": ["br-a", "br-b"], "rules": rules}), &exits, &lan);
    let state = crate::steer::state(1 << 40, &compiled);
    let count = |place: &str| state["places"][place].as_object().unwrap().len();
    assert_eq!((count("scope"), count("if:br-a") + count("if:br-b"), state["selectors"].as_object().unwrap().len()), (2048, 1024, 255));
    assert!(state.to_string().len() < 64 * 1024, "{}", state.to_string().len());
}

#[test]
fn the_binding_of_the_largest_bridges_fits_its_record() {
    let manifest: Value = serde_json::from_str(include_str!("../../plugin.json")).unwrap();
    let resource = js::array(&manifest["control"]["register"]["resources"]).into_iter().find(|r| r["id"] == "hook_bindings").unwrap();
    // The kernel gives a bridge at most 1,024 ports.
    let names: Vec<String> = (0..crate::steer::MAX_INTERFACES * 1024).map(|i| format!("tap-of-guest{i:04}")).collect();
    let record = json!({"hook_id": "steer", "interfaces": names}).to_string();
    assert!(record.len() < resource["max_record_bytes"].as_u64().unwrap() as usize, "{}", record.len());
}

/// Two sets of MAC rules that do not fit in the map together.
#[test]
fn a_full_map_makes_room_before_it_takes_new_clients() {
    let mut h = wg_exit();
    h.full_size_maps();
    let device = |i: usize| format!("aa:bb:cc:dd:{:02x}:{:02x}", i >> 8, i & 255);
    let rules = |devices: std::ops::Range<usize>| plan(devices.map(|i| json!({"match": "mac", "value": device(i), "exit": "default"})).collect());
    let key = |i: usize| format!("{}0000", device(i).replace(':', ""));
    let keys = |h: &Env| h.steer_map("steer_macs").keys().cloned().collect::<Vec<_>>();
    let written = |h: &Env| -> Vec<String> {
        let calls = h.fake().calls_to("ebpf.mapTransaction");
        h.fake().clear_calls();
        calls.iter().flat_map(|args| js::array(&args[0]["operations"])).map(|op| format!("{} {}", js::string(&op["op"]), js::string(&op["map"]))).collect()
    };
    h.steer_apply(rules(0..255));
    written(&h);
    h.steer_apply(rules(200..455));
    assert_eq!(keys(&h), (200..455).map(key).collect::<Vec<_>>());
    let ops = written(&h);
    assert!(ops[..200].iter().all(|op| op == "delete steer_macs") && ops[200..400].iter().all(|op| op == "put steer_macs"), "{ops:?}");
    assert_eq!(ops[400..], ["put steer_config"]);
    // Nor is it full in between: older kernels then change no source rule.
    h.steer_apply(rules(200..454));
    written(&h);
    h.steer_apply(rules(201..456));
    assert_eq!(written(&h)[..2], ["delete steer_macs", "put steer_macs"]);

    // Where there is room a client is never without its entry.
    h.steer_apply(rules(200..210));
    written(&h);
    h.steer_apply(rules(209..211));
    let ops = written(&h);
    assert_eq!((ops[0].as_str(), ops[1].as_str(), ops.last().unwrap().as_str()), ("put steer_macs", "delete steer_macs", "put steer_config"));
    assert_eq!(ops.len(), 11);
}

#[test]
fn a_port_joining_or_leaving_a_bridge_moves_no_flows_of_its_siblings() {
    let mut h = bridge_exit();
    h.steer_apply(plan(json!([{"match": "interface", "value": "br-lan", "exit": "default"}])));
    h.evictions();
    h.port("veth_dp0", 29);
    h.timer("tunnel_event");
    assert_eq!(h.binding("steer")["data"]["interfaces"], json!(["lan0", "lan2", "veth_dp0"]), "the new port is steered");
    assert!(h.steer_map("steer_links").contains_key("1d000000"));
    // What entered there before the hook did took the default WAN.
    assert_eq!(h.evictions(), [json!({"in_ifindex": 29})]);
    // Nothing is left to move when the links are looked at again.
    h.timer("tunnel_event");
    h.reconcile();
    assert!(h.evictions().is_empty());
    // A deleted interface has no name to look up any more.
    h.unplug("veth_dp0");
    h.timer("tunnel_event");
    assert_eq!(h.binding("steer")["data"]["interfaces"], json!(["lan0", "lan2"]));
    assert_eq!(h.evictions(), [json!({"in_ifindex": 29})]);
    // The same name on another interface, as a guest's tap after a reboot.
    h.port("veth_dp0", 30);
    h.timer("tunnel_event");
    h.evictions();
    h.unplug("veth_dp0");
    h.port("veth_dp0", 31);
    h.timer("tunnel_event");
    assert_eq!(h.evictions(), [json!({"in_ifindex": 30}), json!({"in_ifindex": 31})]);
    // Another choice still moves the whole bridge.
    h.steer_apply(plan(json!([{"match": "interface", "value": "br-lan", "exit": "default", "ipv6": "allow"}])));
    assert_eq!(
        h.evictions(),
        [31, 50, 60, 62].map(|index| json!({"in_ifindex": index}))
    );
}

/// Each eviction is a walk over the flow table.
#[test]
fn a_host_that_takes_lists_walks_its_flows_once() {
    let mut h = any_fixture("wireguard", Opts { features: Some(vec!["dataplane.flow_evict.interfaces.v1"]), ..Opts::default() });
    lan(&h, "br-lan", 50);
    h.link_mut("br-lan", |l| l["address"] = json!("02:00:00:00:00:32"));
    h.apply();
    h.port("lan0", 60);
    h.port("lan2", 62);
    h.steer_apply(bridge_plan());
    assert_eq!(h.evictions(), [json!({"client_mac": MAC}), json!({"in_ifindex": [50, 60, 62]})]);
    // One interface is named as ever, and clients at those that changed.
    h.port("lan3", 63);
    h.timer("tunnel_event");
    assert_eq!(h.evictions(), [json!({"in_ifindex": 63})]);
    h.steer_apply(plan(json!([{"match": "mac", "value": MAC, "exit": "default"}])));
    h.evictions();
    (0..40).for_each(|i| h.port(&format!("tap{i}"), 100 + i));
    h.timer("tunnel_event");
    assert_eq!(h.evictions(), [json!({"client_mac": MAC, "in_ifindex": (100..140).collect::<Vec<_>>()})]);
}

#[test]
fn steered_clients_keep_their_flows_on_the_ports_that_stay() {
    let mut h = bridge_exit();
    h.steer_apply(plan(json!([
        {"match": "mac", "value": MAC, "exit": "default"},
        {"match": "source", "value": "192.168.1.20", "exit": "default"}
    ])));
    h.evictions();
    h.port("veth_dp0", 29);
    h.timer("tunnel_event");
    assert_eq!(
        h.evictions(),
        [json!({"client_ip": "192.168.1.20/32", "in_ifindex": 29}), json!({"client_mac": MAC, "in_ifindex": 29})]
    );
    h.unplug("veth_dp0");
    h.timer("tunnel_event");
    assert_eq!(h.evictions(), [json!({"client_ip": "192.168.1.20/32", "in_ifindex": 29}), json!({"client_mac": MAC, "in_ifindex": 29})]);

    // With many clients the port is walked once, and still only the port.
    let rules: Vec<Value> = (1..=40).map(|i| json!({"match": "source", "value": format!("192.168.1.{i}"), "exit": "default"})).collect();
    h.steer_apply(plan(json!(rules)));
    h.evictions();
    h.port("veth_dp0", 30);
    h.timer("tunnel_event");
    assert_eq!(h.evictions(), [json!({"in_ifindex": 30})]);
}

#[test]
fn links_that_cannot_be_listed_leave_the_steered_ports_alone() {
    let mut h = bridge_exit();
    h.steer_apply(plan(json!([{"match": "interface", "value": "br-lan", "exit": "default"}])));
    h.evictions();
    let ports = h.binding("steer")["data"].clone();
    h.st().link_list_fails = true;
    h.timer("tunnel_event");
    assert!(h.evictions().is_empty());
    assert_eq!(h.binding("steer")["data"], ports);
    // The map check makes up for it.
    h.st().link_list_fails = false;
    h.port("veth_dp0", 29);
    h.timer("tunnel_maps");
    assert_eq!(h.binding("steer")["data"]["interfaces"], json!(["lan0", "lan2", "veth_dp0"]));
    assert_eq!(h.evictions(), [json!({"in_ifindex": 29})]);
}

#[test]
fn the_state_of_an_older_version_is_taken_over_without_moving_flows() {
    let rules = json!([
        {"match": "interface", "value": "br-lan", "exit": "default"},
        {"match": "mac", "value": MAC, "exit": "default"},
        {"match": "source", "value": "192.168.1.9", "action": "direct"}
    ]);
    let mut h = bridge_exit();
    h.steer_apply(plan(rules.clone()));
    h.evictions();
    // What 0.22.2 left for this plan.
    let current = h.state();
    let old = json!({"generation": current["generation"], "selectors": {
        "if:br-lan": "799d1d5a426d6a9b", "mac:aa:bb:cc:dd:ee:01": "799d1d5a426d6a9b", "ip:192.168.1.9/32": "069d7077edf3c232"
    }});
    h.put_state(&old);
    h.reconcile();
    assert!(h.evictions().is_empty());
    assert_eq!(h.state(), current, "kept in the new form");
    // Versions up to 0.24.0 had the names of the interfaces in it.
    let mut named = current.clone();
    named["places"] = json!({"if:br-lan": {"br-lan": 50, "lan0": 60, "lan2": 62}, "scope": {"br-lan": 50, "lan0": 60, "lan2": 62}});
    h.put_state(&named);
    h.reconcile();
    assert!(h.evictions().is_empty());
    assert_eq!(h.state(), named, "nothing to write");
    assert_eq!(current["places"]["scope"], json!({"0": 50, "1": 60, "2": 62}));
    // A choice that changed meanwhile still moves its clients.
    let mut changed = old;
    changed["selectors"]["mac:aa:bb:cc:dd:ee:01"] = json!("0000000000000000");
    h.put_state(&changed);
    h.reconcile();
    assert_eq!(h.evictions(), [json!({"client_mac": MAC})]);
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
    assert!(h.binding("steer-reply").is_null());
    assert_eq!(h.evictions(), [json!({"client_mac": MAC})]);
    let writes = h.st().steer_writes;
    h.timer("tunnel_maps");
    h.reconcile();
    assert_eq!(h.st().steer_writes, writes);
}

#[test]
fn legacy_plans_with_accounting_groups_and_stale_reply_binding_upgrade_cleanly() {
    let mut h = wg_exit();
    // Simulate leftover steer-reply hook_bindings record from before the new_flows migration.
    h.fake().put_record("hook_bindings", "steer-reply", json!({"hook_id": "steer-reply", "interfaces": ["veerwg1"]}), true);
    let legacy = json!({
        "interfaces": ["br-lan"],
        "bypass": ["10.0.0.0/8"],
        "next_group": 771,
        "rules": [
            {"id": "a", "match": "source", "value": "192.168.1.1", "exit": "default", "group": 768},
            {"id": "b", "match": "source", "value": "192.168.1.2", "exit": "default", "group": 769}
        ]
    });
    let view = h.steer_apply(legacy);
    assert_eq!(view["flow_cache"], "new_flows");
    assert!(view["plan"]["next_group"].is_null());
    assert!(js::array(&view["plan"]["rules"]).iter().all(|r| r["group"].is_null()));
    assert!(h.fake().record("hook_bindings", "steer-reply").is_none(), "stale steer-reply binding must be deleted on upgrade");
    assert_eq!(h.steer_map("steer_src_v4")["20000000c0a80101"], choice(64001, 2));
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
    assert_eq!(evicted, [r#"{"egress_id":64001}"#, r#"{"in_ifindex":50}"#]);
    assert_eq!(h.steer_map("steer_src_v4").len(), 40);
}

#[test]
fn a_large_plan_is_written_in_bounded_transactions() {
    let mut h = wg_exit();
    let rules: Vec<Value> = (0..255).map(|i| json!({"match": "source", "value": format!("192.168.{}.{}", i / 200, i % 200 + 1), "exit": "default"})).collect();
    let mut p = plan(json!(rules));
    p["bypass"] = json!((0..64).map(|i| format!("10.{i}.0.0/16")).collect::<Vec<_>>());
    h.steer_apply(p);
    assert_eq!(h.steer_map("steer_src_v4").len(), 255);
    assert_eq!(h.steer_map("steer_bypass_v4").len(), 64);
    let err = h.steer_err(plan(json!((0..256).map(|i| json!({"match": "source", "value": format!("192.168.{}.{}", i / 200, i % 200 + 1), "exit": "default"})).collect::<Vec<_>>())));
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
fn stats_report_new_flows_mode_and_exit_targets_without_accounting_calls() {
    let mut h = wg_exit();
    h.steer_apply(plan(json!([{"id": "tv", "match": "mac", "value": MAC, "exit": "default"}, {"id": "pc", "match": "source", "value": "192.168.1.2", "exit": "default"}])));
    let stats = h.act("steering_stats", json!({}));
    assert_eq!(stats["flow_cache"], "new_flows");
    assert_eq!(stats["rules"], json!([]));
    assert_eq!(stats["targets"][0]["egress_id"], 64001);
    assert!(h.fake().calls_to("dataplane.accounting.read").is_empty(), "new_flows must not read policy accounting");
}

#[test]
fn v33_ipv6_route_mode_declares_egress_ipv6_and_compiles_route_flag() {
    let opts = Opts {
        features: Some(vec!["dataplane.egress_targets.ipv6_route.v1"]),
        ..Opts::default()
    };
    let mut h = vpn_with("sing_box", json!({}), opts);
    lan(&h, "br-lan", 50);
    h.apply();
    let target = h.fake().data("egress_target_plans", "default");
    assert_eq!(target["egress_id"], 64001);
    assert_eq!(target["ipv6"], json!({"mode": "route"}));

    let view = h.steer_apply(plan(json!([
        {"match": "mac", "value": MAC, "action": "exit", "exit": "default", "ipv6": "route"},
        {"match": "source", "value": "2001:db8:1::/64", "action": "exit", "exit": "default", "ipv6": "route"}
    ])));
    assert_eq!(view["ipv6_route_supported"], true);
    assert_eq!(view["plan"]["rules"][0]["ipv6"], "route");
    // F_ROUTE_V6 == 4
    assert_eq!(h.steer_map("steer_macs")["aabbccddee010000"], choice(64001, 4));
    assert_eq!(
        h.steer_map("steer_src_v6")["4000000020010db8000100000000000000000000"],
        choice(64001, 4)
    );
}

#[test]
fn the_manifest_declares_new_flows_steering_preserving_tc_flow_cache() {
    let manifest: Value = serde_json::from_str(include_str!("../../plugin.json")).unwrap();
    let reg = &manifest["control"]["register"];
    let action = |id: &str| js::array(&reg["actions"]).into_iter().find(|a| a["id"] == id).unwrap();
    assert_eq!(action("steering_get")["runtime_update"], "runtime_query");
    assert_eq!(action("steering_stats")["runtime_update"], "runtime_query");
    // The host refuses runtime_apply in read-only mode unless the plugin opts in.
    assert_eq!(action("steering_apply")["runtime_update"], "runtime_apply");
    assert!(action("steering_apply")["read_only"].is_null());
    let hooks = js::array(&reg["pipeline_attach"]);
    let hook = |id: &str| hooks.iter().find(|h| h["id"] == id).cloned();
    let steer = hook("steer").expect("steer hook");
    assert_eq!(steer["direction"], "forward");
    assert_eq!(steer["attach"], "ingress");
    assert_eq!(steer["policy"], json!(["egress"]));
    assert_eq!(steer["flow_cache"], "new_flows");
    assert!(steer["priority"].as_u64().unwrap() < 1000);
    assert!(steer["packet_metadata"].is_null());
    assert!(hook("steer-reply").is_none(), "steer-reply hook must be absent so TC flow_cache stays enabled");
    let obj = js::array(&reg["ebpf_objects"]).into_iter().find(|o| o["id"] == "vpn_steer").unwrap();
    assert_eq!(js::array(&obj["programs"]).len(), 1);
    assert_eq!(obj["programs"][0]["id"], "tc_steer");
    let resources = js::array(&reg["resources"]);
    let bindings = resources.iter().find(|r| r["id"] == "hook_bindings").unwrap();
    assert_eq!(bindings["max_records"], 4);
    assert!(resources.iter().any(|r| r["id"] == "egress_target_plans"));
    let perms = js::array(&manifest["control"]["permissions"]);
    assert!(perms.contains(&json!("dataplane.flow_evict")));
    assert!(!perms.contains(&json!("dataplane.accounting_read")));
    let features = js::array(&manifest["compatibility"]["features"]);
    for f in ["dataplane.policy.v1", "dataplane.egress_targets.v1", "dataplane.flow_evict.v1"] {
        assert!(features.contains(&json!(f)), "{f}");
    }
    assert!(!features.contains(&json!("dataplane.accounting.v1")));
    let ui = js::array(&reg["ui"]["actions"]);
    assert!(["steering_get", "steering_apply", "steering_stats"].iter().all(|a| ui.contains(&json!(a))));
}

/// The maps dns_core fills are shared with it while direct rule sets are in
/// use, and it is told which maps they are.
#[test]
fn the_proxied_addresses_are_shared_with_dns_core() {
    let mut h = any_fixture("wireguard", Opts { features: Some(vec!["control.files.v1", "ebpf.map_share.v1"]), ..Opts::default() });
    lan(&h, "br-lan", 50);
    h.apply();
    direct_files(&h);
    let shares = Arc::new(Mutex::new(Vec::new()));
    let ids = Arc::new(Mutex::new(Ok::<u64, String>(70)));
    let (seen, id) = (shares.clone(), ids.clone());
    h.fake().adapter("ebpf.mapShare", move |args| {
        assert_eq!(args[0], "vpn_steer");
        let id = id.lock().unwrap().clone()?;
        seen.lock().unwrap().push(format!("{} {}", js::string(&args[1]), args[2]["plugins"]));
        Ok(json!({"id": id + (args[1] == "steer_proxy_v6") as u64}))
    });
    let events = Arc::new(Mutex::new(Vec::new()));
    let told = events.clone();
    h.fake().adapter("events.publish", move |args| {
        assert_eq!(args[0], "plugin.vpn_core.proxy_addresses");
        told.lock().unwrap().push(args[1].clone());
        Ok(json!({"matched": 1}))
    });
    let take = |list: &Arc<Mutex<Vec<Value>>>| std::mem::take(&mut *list.lock().unwrap());
    let taken = || std::mem::take(&mut *shares.lock().unwrap());

    // Nothing to take back from the table: nothing is shared.
    let mut p = plan(json!([{"match": "mac", "value": MAC, "exit": "default"}]));
    h.steer_apply(p.clone());
    assert!(taken().is_empty() && take(&events).is_empty());

    p["bypass_sets"] = json!([{"file": "cn.txt"}]);
    h.steer_apply(p.clone());
    assert_eq!(taken(), ["steer_proxy_v4 [\"dns_core\"]", "steer_proxy_v6 [\"dns_core\"]"]);
    assert_eq!(take(&events), [json!({"shared": true, "v4": 70, "v6": 71})]);
    // The same maps are no news; others are.
    h.steer_apply(p.clone());
    assert!(take(&events).is_empty());
    *ids.lock().unwrap() = Ok(80);
    h.steer_apply(p.clone());
    assert_eq!(take(&events), [json!({"shared": true, "v4": 80, "v6": 81})]);

    // A refusal leaves the steering applied and is tried again.
    *ids.lock().unwrap() = Err("ebpf.mapShare: no".into());
    assert_eq!(h.steer_apply(p.clone())["direct"]["v4"], 3);
    *ids.lock().unwrap() = Ok(90);
    h.steer_apply(p.clone());
    assert_eq!(take(&events), [json!({"shared": true, "v4": 90, "v6": 91})]);

    taken();
    p["bypass_sets"] = json!([]);
    h.steer_apply(p.clone());
    assert_eq!(taken(), ["steer_proxy_v4 []", "steer_proxy_v6 []"]);
    assert_eq!(take(&events), [json!({"shared": false, "v4": 0, "v6": 0})]);
    h.steer_apply(p);
    assert!(taken().is_empty());
}

/// What dns_core reads to follow the exits.
#[test]
fn the_assignments_say_in_words_what_the_steering_maps_do() {
    let mut h = wg_exit();
    let published = |h: &Env| h.fake().record("steering_assignments", "current").map(|r| r["data"].clone());
    let revision = |h: &Env| h.fake().record("steering_assignments", "current").unwrap()["revision"].clone();
    assert_eq!(published(&h), None, "whoever steers nobody gets no record");

    let mut p = plan(json!([
        {"match": "interface", "value": "br-guest", "action": "exit", "exit": "default"},
        {"match": "source", "value": "192.168.1.70/27", "action": "exit", "exit": "default"},
        {"match": "mac", "value": "AA-BB-CC-DD-EE-01", "action": "direct"},
        {"match": "source", "value": "192.168.1.9", "action": "exit", "exit": "default", "enabled": false}
    ]));
    h.steer_apply(p.clone());
    let dns = json!(["1.1.1.1", "8.8.8.8", "9.9.9.9"]);
    let clients = json!([
        {"match": "interface", "value": "br-guest", "exit": "default"},
        {"match": "source", "value": "192.168.1.64/27", "exit": "default"},
        {"match": "mac", "value": MAC, "exit": ""}
    ]);
    // The maps are looked at wherever the hook runs: on the interface of an
    // interface rule, too.
    assert_eq!(
        published(&h).unwrap(),
        json!({"interfaces": ["br-guest", "br-lan"], "clients": clients, "exits": [{"key": "default", "interface": "veerwg1", "dns": dns}]})
    );

    // Nothing new is no news.
    let written = revision(&h);
    h.steer_apply(p.clone());
    h.apply();
    h.reconcile();
    assert_eq!(revision(&h), written);

    // The DNS servers of the exit are those its health check asks.
    h.act("health_settings", json!({"key": "default", "settings": {"resolvers": ["9.9.9.9"]}}));
    assert_eq!(published(&h).unwrap()["exits"][0]["dns"], json!(["9.9.9.9"]));

    // Its clients are dropped now, and whoever resolves for them has to know.
    h.act("teardown", json!({}));
    assert_eq!(published(&h).unwrap()["exits"], json!([{"key": "default", "interface": "", "dns": []}]));
    assert_eq!(published(&h).unwrap()["clients"], clients);
    h.apply();
    assert_eq!(published(&h).unwrap()["exits"][0]["interface"], "veerwg1");

    // Only direct rules steer nobody.
    let nobody = json!({"interfaces": [], "clients": [], "exits": []});
    p["rules"][0]["enabled"] = json!(false);
    p["rules"][1]["action"] = json!("direct");
    h.steer_apply(p.clone());
    assert_eq!(published(&h).unwrap(), nobody);
    p["rules"][0]["enabled"] = json!(true);
    h.steer_apply(p);
    assert_ne!(published(&h).unwrap(), nobody);
    // The hook goes with the plugin.
    h.deactivate().unwrap();
    assert_eq!(published(&h).unwrap(), nobody);
}

/// The hook takes new maps at once: what is read about them must not wait for
/// the rest of a sync.
#[test]
fn the_assignments_are_published_although_the_rest_of_a_sync_fails() {
    let mut h = wg_exit();
    lan(&h, "br-guest", 51);
    let steered = |h: &Env| js::array(&h.fake().data("steering_assignments", "current")["clients"]).len();
    let rules = |n: usize| plan((0..n).map(|i| json!({"match": "source", "value": format!("192.168.1.{}", 10 + i), "exit": "default"})).collect());
    h.steer_apply(rules(1));
    assert_eq!(steered(&h), 1);

    // Attaching the hook fails.
    let broken = Arc::new(Mutex::new("resources.set"));
    let what = broken.clone();
    let fake = h.h.fake.clone();
    h.fake().adapter("resources.set", move |args| {
        let hit = match *what.lock().unwrap() {
            "resources.set" => args[0] == "hook_bindings",
            "record" => args[0] == "steering_assignments",
            _ => false,
        };
        if hit { Err("resources.set: attach failed".into()) } else { fake.call_builtin("resources.set", args) }
    });
    let mut wider = rules(2);
    wider["interfaces"] = json!(["br-lan", "br-guest"]);
    assert!(h.steer_err(wider).contains("attach failed"));
    assert_eq!(h.steer_map("steer_src_v4").len(), 2);
    assert_eq!(steered(&h), 2);
    *broken.lock().unwrap() = "";
    h.timer("tunnel_maps");
    assert_eq!(h.binding("steer")["data"]["interfaces"], json!(["br-guest", "br-lan"]), "the map check makes up for it");

    // Writing the record fails.
    *broken.lock().unwrap() = "record";
    h.steer_apply(rules(3));
    assert_eq!((h.steer_map("steer_src_v4").len(), steered(&h)), (3, 2));
    *broken.lock().unwrap() = "";
    h.timer("tunnel_maps");
    assert_eq!(steered(&h), 3);
}

/// The host takes back what was written in a reconcile pass that fails.
#[test]
fn assignments_the_host_took_back_are_published_again() {
    let mut h = wg_exit();
    h.steer_apply(plan(json!([{"match": "mac", "value": MAC, "exit": "default"}])));
    let record = h.fake().data("steering_assignments", "current");
    h.timer("tunnel_maps");
    for lost in [Value::Null, json!({"interfaces": [], "clients": [], "exits": []})] {
        if lost.is_null() {
            h.fake().call_builtin("resources.delete", &[json!("steering_assignments"), json!("current")]).unwrap();
        } else {
            h.fake().call_builtin("resources.set", &[json!("steering_assignments"), json!("current"), lost]).unwrap();
        }
        h.timer("tunnel_maps");
        assert_eq!(h.fake().data("steering_assignments", "current"), record);
    }

    // The empty record of a plan that steers nobody any more, too; then the
    // map check has nothing left to do.
    h.act("teardown", json!({}));
    h.steer_apply(plan(json!([])));
    h.fake().call_builtin("resources.set", &[json!("steering_assignments"), json!("current"), record]).unwrap();
    h.timer("tunnel_maps");
    assert_eq!(h.fake().data("steering_assignments", "current")["clients"], json!([]));
    assert!(h.timers().contains_key("tunnel_maps"), "what was written is looked at once more");
    h.timer("tunnel_maps");
    assert!(!h.timers().contains_key("tunnel_maps"));
}

/// The maps are written and the clients steered, whatever fails after that.
#[test]
fn assignments_are_checked_while_the_sync_keeps_failing() {
    let mut h = wg_exit();
    h.steer_apply(plan(json!([{"match": "mac", "value": MAC, "exit": "default"}])));
    let record = h.fake().data("steering_assignments", "current");
    let broken = Arc::new(Mutex::new(true));
    let (locked, fake) = (broken.clone(), h.h.fake.clone());
    h.fake().adapter("kv.get", move |args| {
        if *locked.lock().unwrap() && args[0] == "steer_state" { Err("kv.get: database is locked".into()) } else { fake.call_builtin("kv.get", args) }
    });
    h.repair();
    for _ in 0..2 {
        h.fake().call_builtin("resources.delete", &[json!("steering_assignments"), json!("current")]).unwrap();
        h.timer("tunnel_maps");
        assert_eq!(h.fake().data("steering_assignments", "current"), record);
    }
    *broken.lock().unwrap() = false;
    h.timer("tunnel_maps");
    assert_eq!(h.fake().data("steering_assignments", "current"), record);
}

/// Taking the assignments back fails, and then the plan cannot be read.
#[test]
fn a_withdrawal_is_tried_until_it_is_written() {
    let mut h = wg_exit();
    h.steer_apply(plan(json!([{"match": "mac", "value": MAC, "exit": "default"}])));
    h.act("teardown", json!({}));
    let failing = Arc::new(Mutex::new("resources.set"));
    for method in ["resources.set", "resources.get"] {
        let (what, fake) = (failing.clone(), h.h.fake.clone());
        h.fake().adapter(method, move |args| {
            let refused = *what.lock().unwrap() == method && args[0] == if method == "resources.set" { "steering_assignments" } else { "steering" };
            if refused { Err("database is locked".into()) } else { fake.call_builtin(method, args) }
        });
    }
    h.steer_apply(plan(json!([])));
    let clients = |h: &Env| js::array(&h.fake().data("steering_assignments", "current")["clients"]).len();
    assert_eq!(clients(&h), 1, "it could not be written");
    *failing.lock().unwrap() = "resources.get";
    h.timer("tunnel_maps");
    *failing.lock().unwrap() = "";
    h.timer("tunnel_maps");
    assert_eq!(clients(&h), 0);
}

/// The host applies what a handler does to timers when it ends, and lists
/// them as they were until then.
#[test]
fn a_failed_sync_is_tried_again_although_the_last_exit_goes() {
    let mut h = wg_exit();
    assert!(h.timers().contains_key("tunnel_maps"));
    let broken = Arc::new(Mutex::new(true));
    let (before, fake) = (broken.clone(), h.h.fake.clone());
    h.fake().adapter("timer.list", move |args| if *before.lock().unwrap() { Ok(json!([{"name": "tunnel_maps"}])) } else { fake.call_builtin("timer.list", args) });
    let (locked, fake) = (broken.clone(), h.h.fake.clone());
    h.fake().adapter("kv.get", move |args| {
        if *locked.lock().unwrap() && args[0] == "steer_state" { Err("kv.get: database is locked".into()) } else { fake.call_builtin("kv.get", args) }
    });
    h.act("teardown", json!({}));
    assert!(h.timers().contains_key("tunnel_maps"), "the check that tries again was not cleared with the exit's");
    h.timer("tunnel_maps");
    assert!(h.timers().contains_key("tunnel_maps"), "still failing");
    *broken.lock().unwrap() = false;
    h.timer("tunnel_maps");
    assert!(!h.timers().contains_key("tunnel_maps"), "nothing is left to check");
}

/// A client whose IPv6 is blocked still reaches the router over IPv6.
#[test]
fn the_hook_knows_the_routers_own_addresses_where_it_steers() {
    let mut h = wg_exit();
    lan(&h, "br-guest", 51);
    let key = |address: &str| address.parse::<std::net::Ipv6Addr>().unwrap().octets().iter().map(|b| format!("{b:02x}")).collect::<String>();
    let own = |h: &Env| h.steer_map("steer_own_v6").keys().cloned().collect::<Vec<_>>();
    h.link_mut("br-lan", |l| l["addresses"] = json!(["192.168.1.1/24", "fe80::1/64", "fd00:1::1/64", "2001:db8:1::1/64"]));
    h.link_mut("br-guest", |l| l["addresses"] = json!(["2001:db8:2::1/64"]));
    h.steer_apply(plan(json!([{"match": "mac", "value": MAC, "exit": "default"}])));
    assert_eq!(own(&h), [key("2001:db8:1::1")], "of the interfaces steered at, the ones the hook drops packets to");

    // An address event that changes nothing wakes nobody.
    let event = |h: &mut Env, operation: &str, interface: &str, address: &str| {
        h.fake().clear_timers();
        h.h.emit("net.addr", json!({"operation": operation, "interface": interface, "address": address})).unwrap();
        h.fake().timer("tunnel_event").is_some()
    };
    assert!(!event(&mut h, "update", "br-lan", "2001:db8:1::1/64"));
    assert!(!event(&mut h, "update", "br-guest", "2001:db8:2::2/64"));
    assert!(!event(&mut h, "update", "br-lan", "192.168.2.1/24"));
    assert!(!event(&mut h, "delete", "br-lan", "2001:db8:9::1/64"));
    // The provider delegated another prefix.
    assert!(event(&mut h, "delete", "br-lan", "2001:db8:1::1/64"));
    assert!(event(&mut h, "update", "br-lan", "2001:db8:3::1/64"));
    h.link_mut("br-lan", |l| l["addresses"] = json!(["192.168.1.1/24", "2001:db8:3::1/64"]));
    h.timer("tunnel_event");
    assert_eq!(own(&h), [key("2001:db8:3::1")]);

    // At a port of a bridge it is the bridge that has the addresses.
    h.fake().adapter("net.link.get", |args| {
        Ok(match args[0].as_str().unwrap() {
            "eth5" => json!({"name": "eth5", "ifindex": 60, "kind": "device", "master_name": "br-lan", "addresses": []}),
            name => json!({"name": name, "ifindex": 50, "kind": "device", "addresses": ["2001:db8:4::1/64"]}),
        })
    });
    h.steer_apply(plan(json!([{"match": "interface", "value": "eth5", "exit": "default"}])));
    assert_eq!(own(&h), [key("2001:db8:4::1")]);
    h.steer_apply(plan(json!([])));
    assert!(own(&h).is_empty());
}

/// MAC and source rules alone apply on the plan's interfaces; interface
/// rules alone need none.
#[test]
fn the_assignments_name_the_interfaces_the_hook_runs_on() {
    let exits = BTreeMap::from([("hk".to_string(), crate::steer::Exit { egress_id: 64001, local: "veervpn1".into(), route_v6: false })]);
    let interfaces = |rules: Value| crate::steer::assignments(&json!({"interfaces": ["br-lan"], "rules": rules}), &exits, &|_| Vec::new())["interfaces"].clone();
    let mac = json!({"match": "mac", "value": MAC, "action": "exit", "exit": "hk", "enabled": true});
    let port = json!({"match": "interface", "value": "eth5", "action": "exit", "exit": "hk", "enabled": true});
    assert_eq!(interfaces(json!([mac])), json!(["br-lan"]));
    assert_eq!(interfaces(json!([port])), json!(["eth5"]));
    assert_eq!(interfaces(json!([mac, port])), json!(["br-lan", "eth5"]));
}

/// The largest plan fits in the record the manifest allows.
#[test]
fn the_assignments_of_the_largest_plan_fit_in_their_record() {
    let manifest: Value = serde_json::from_str(include_str!("../../plugin.json")).unwrap();
    let resource = js::array(&manifest["control"]["register"]["resources"]).into_iter().find(|r| r["id"] == "steering_assignments").unwrap();
    let rules: Vec<Value> = (0..crate::steer::MAX_RULES)
        .map(|i| json!({"match": "source", "value": format!("2001:db8:aaaa:bbbb:cccc:dddd:eeee:{i:04x}/128"), "action": "exit", "exit": format!("exit-{i:06}"), "enabled": true}))
        .collect();
    let record = crate::steer::assignments(&json!({"interfaces": ["br-lan"], "rules": rules}), &BTreeMap::new(), &|_| Vec::new());
    assert!(record.to_string().len() < resource["max_record_bytes"].as_u64().unwrap() as usize, "{}", record.to_string().len());
}
