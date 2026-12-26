//! Comprehensive unit tests for `plugins/multiwan` (v28 `net.icmp.ping`,
//! v33 IPv6 `route`, v34 IPv6 `nptv6` + `wan_core` `pd_prefix` tracking).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use veer_plugin::js;
use veer_plugin::testing::{FakeHost, Harness};
use veer_plugin::{json, MsgKind, Outcome, Value};

use crate::compile::{
    allocate_ring_counts, build_weighted_ring, compile, encode_choice_v1, encode_lpm_v4_key, encode_lpm_v6_key,
    encode_mac_key, u32_le_hex, Compiled, LanLink, ResolvedWan, CHOICE_DIRECT, CHOICE_EGRESS, CONFIG_MAP, HOOK,
    OBJECT, PORT_CAPACITY, RING_MAP,
};
use crate::config::{
    normalize_nptv6_prefix, normalize_rule, normalize_settings, normalize_wan, parse_ipv4_cidr, parse_ipv6_cidr,
    parse_tcp_target, validate_nptv6_pair, EGRESS_BLACKHOLE, RING_SLOTS,
};
use crate::probe::{link_usable, ProbeOutcome, WanHealth};
use crate::MultiWanPlugin;

#[derive(Default)]
struct MockEbpf {
    loaded: bool,
    maps: BTreeMap<(String, String), BTreeMap<String, String>>,
    evictions: Vec<Value>,
    dispatched: Vec<(String, String, Value)>,
}

fn setup_harness(links: Value, ebpf: Arc<Mutex<MockEbpf>>) -> (Arc<FakeHost>, Harness<MultiWanPlugin>) {
    let fake = FakeHost::new();

    let links_clone = links.clone();
    fake.adapter("net.link.list", move |_| Ok(links_clone.clone()));
    let links_get = links.clone();
    fake.adapter("net.link.get", move |args| {
        let name = args.first().and_then(Value::as_str).ok_or("name is required")?;
        for item in js::array(&links_get) {
            if item.get("name").and_then(Value::as_str) == Some(name) {
                return Ok(item);
            }
        }
        Err(format!("link {name} not found"))
    });
    fake.adapter("plugins.services.resolve", |_| {
        Ok(json!({"provider": "wan_core", "service": {"id": "wan.adapter", "resources": ["profiles", "sessions", "status"]}}))
    });
    fake.adapter("plugins.resources.list", |_| Ok(json!([])));
    fake.adapter("dataplane.egressTargets.list", |_| {
        Ok(json!([
            {"plugin_id": "multiwan", "egress_id": 63001, "out_interface": "eth0", "state": "running", "bytes": 123456},
            {"plugin_id": "multiwan", "egress_id": 63002, "out_interface": "eth1", "state": "running", "bytes": 45678}
        ]))
    });

    let e_scan = ebpf.clone();
    fake.adapter("ebpf.mapScan", move |args| {
        let st = e_scan.lock().unwrap();
        if !st.loaded {
            return Err("object not loaded".to_string());
        }
        let obj = args.first().and_then(Value::as_str).unwrap_or("").to_string();
        let map = args.get(1).and_then(Value::as_str).unwrap_or("").to_string();
        let entries: Vec<Value> = st
            .maps
            .get(&(obj, map))
            .map(|m| m.iter().map(|(k, v)| json!({"key": k, "value": v})).collect())
            .unwrap_or_default();
        Ok(json!({"entries": entries, "cursor": "", "done": true}))
    });

    let e_get = ebpf.clone();
    fake.adapter("ebpf.mapGet", move |args| {
        let st = e_get.lock().unwrap();
        if !st.loaded {
            return Err("object not loaded".to_string());
        }
        let obj = args.first().and_then(Value::as_str).unwrap_or("").to_string();
        let map = args.get(1).and_then(Value::as_str).unwrap_or("").to_string();
        let key = args.get(2).and_then(Value::as_str).unwrap_or("").to_lowercase();
        Ok(st
            .maps
            .get(&(obj, map))
            .and_then(|m| m.get(&key))
            .map(|v| json!(v))
            .unwrap_or(Value::Null))
    });

    let e_tx = ebpf.clone();
    fake.adapter("ebpf.mapTransaction", move |args| {
        let mut st = e_tx.lock().unwrap();
        if !st.loaded {
            return Err("object not loaded".to_string());
        }
        let ops = args
            .first()
            .and_then(|v| v.get("operations"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for op in ops {
            let kind = op.get("op").and_then(Value::as_str).unwrap_or("");
            let obj = op.get("object").and_then(Value::as_str).unwrap_or("").to_string();
            let map = op.get("map").and_then(Value::as_str).unwrap_or("").to_string();
            let key = op.get("key").and_then(Value::as_str).unwrap_or("").to_lowercase();
            let entry = st.maps.entry((obj, map)).or_default();
            if kind == "put" {
                let val = op.get("value").and_then(Value::as_str).unwrap_or("").to_lowercase();
                entry.insert(key, val);
            } else if kind == "delete" {
                entry.remove(&key);
            }
        }
        Ok(json!({"ok": true}))
    });

    let e_evict = ebpf.clone();
    fake.adapter("dataplane.flows.evict", move |args| {
        e_evict
            .lock()
            .unwrap()
            .evictions
            .push(args.first().cloned().unwrap_or(Value::Null));
        Ok(json!({"evicted": 1}))
    });

    let e_disp = ebpf.clone();
    fake.adapter("worker.dispatch", move |args| {
        let name = args.first().and_then(Value::as_str).unwrap_or("").to_string();
        let handler = args.get(1).and_then(Value::as_str).unwrap_or("").to_string();
        let payload = args.get(2).cloned().unwrap_or(Value::Null);
        e_disp.lock().unwrap().dispatched.push((name, handler, payload));
        Ok(json!({"queued": true}))
    });

    let manifest_path = concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json");
    let harness = Harness::load(manifest_path, fake.clone());
    (fake, harness)
}

fn default_links() -> Value {
    json!([
        {"name": "lo", "ifindex": 1, "kind": "loopback", "up": true},
        {"name": "eth0", "ifindex": 2, "kind": "device", "up": true},
        {"name": "eth1", "ifindex": 3, "kind": "device", "up": true},
        {"name": "eth2", "ifindex": 4, "kind": "device", "up": true},
        {"name": "br-lan", "ifindex": 10, "kind": "bridge", "up": true, "mac": "02:aa:bb:cc:dd:ee"},
        {"name": "lan1", "ifindex": 11, "kind": "device", "up": true, "master_ifindex": 10},
        {"name": "lan2", "ifindex": 12, "kind": "device", "up": true, "master_ifindex": 10}
    ])
}

#[test]
fn config_validation_rejects_invalid_inputs_and_normalizes_ipv4_ipv6() {
    assert!(normalize_settings(&json!({"enabled": true, "lan_interfaces": []})).is_err());
    assert!(normalize_settings(&json!({"sticky_mode": "random"})).is_err());
    assert!(normalize_settings(&json!({"fail_policy": "drop"})).is_err());
    assert!(normalize_settings(&json!({"probe_interval_seconds": 2})).is_err());
    assert!(normalize_settings(&json!({"ipv6_lan_prefix": "auto"})).is_err());
    assert!(normalize_settings(&json!({"ipv6_lan_prefix": "2001:db8::/80"})).is_err());
    assert!(normalize_settings(&json!({"unknown_key": 1})).is_err());

    let ok_settings = normalize_settings(&json!({
        "enabled": true,
        "lan_interfaces": ["br-lan", "br-lan"],
        "ipv6_lan_prefix": "2001:db8:1::1234/64",
        "sticky_mode": "src_ip",
        "probe_rise": 2,
        "probe_fall": 3
    }))
    .unwrap();
    assert_eq!(ok_settings["lan_interfaces"], json!(["br-lan"]));
    assert_eq!(ok_settings["ipv6_lan_prefix"], json!("2001:db8:1::/64"));

    // NPTv6 prefix validation rules (SDK v34)
    assert!(normalize_nptv6_prefix("auto", false, "prefix").is_err());
    assert_eq!(
        validate_nptv6_pair("2001:db8:1::/64", "2001:db8:aa00::/56").unwrap(),
        ("2001:db8:1::/64".to_string(), "2001:db8:aa00::/56".to_string())
    );
    // Line prefix longer than LAN prefix rejected
    assert!(validate_nptv6_pair("2001:db8:1::/48", "2001:db8:aa00::/56").is_err());
    // Line prefix containing LAN prefix rejected (2001:db8:aa00:0001::/64 lies inside 2001:db8:aa00::/56)
    assert!(validate_nptv6_pair("2001:db8:aa00:0001::/64", "2001:db8:aa00::/56").is_err());

    // WAN validation & slot conflict
    let mut used = BTreeSet::new();
    let w1 = normalize_wan(
        "wan1",
        &json!({
            "interface": "eth0",
            "slot": 1,
            "weight": 30,
            "tier": 1,
            "ipv6_mode": "route",
            "probe_mode": "ping",
            "probe_targets": ["223.5.5.5", "2001:4860:4860::8888"]
        }),
        &used,
        None,
    )
    .unwrap();
    assert_eq!(w1["slot"], json!(1));
    assert_eq!(w1["ipv6_mode"], json!("route"));
    used.insert(1);
    assert!(normalize_wan(
        "wan2",
        &json!({"interface": "eth1", "slot": 1, "probe_mode": "link"}),
        &used,
        None
    )
    .is_err());
    // NPTv6 without explicit ipv6_prefix AND without wan_id rejected
    assert!(normalize_wan(
        "wan2",
        &json!({"interface": "eth1", "slot": 2, "ipv6_mode": "nptv6", "probe_mode": "link"}),
        &used,
        None
    )
    .is_err());
    // NPTv6 with "auto" rejected explicitly
    assert!(normalize_wan(
        "wan2",
        &json!({"interface": "eth1", "slot": 2, "ipv6_mode": "nptv6", "ipv6_prefix": "auto", "probe_mode": "link"}),
        &used,
        None
    )
    .is_err());
    // NPTv6 tracking wan_core pd_prefix via wan_id is allowed with empty ipv6_prefix
    let w_npt = normalize_wan(
        "wan2",
        &json!({"interface": "eth1", "wan_id": "isp2", "slot": 2, "ipv6_mode": "nptv6", "probe_mode": "link"}),
        &used,
        None,
    )
    .unwrap();
    assert_eq!(w_npt["ipv6_mode"], json!("nptv6"));
    assert_eq!(w_npt["ipv6_prefix"], json!(""));

    // CIDR & TCP parsing (IPv4 + IPv6)
    assert_eq!(parse_ipv4_cidr("192.168.1.55/24").unwrap().text, "192.168.1.0/24");
    assert_eq!(parse_ipv6_cidr("2001:db8:1::99/64").unwrap().text, "2001:db8:1::/64");
    assert_eq!(parse_tcp_target("[2606:4700:4700::1111]:443", 80).unwrap().port, 443);

    // Policy rules accept IPv4 and IPv6 CIDRs
    let known: BTreeSet<String> = ["wan1".to_string(), "wan2".to_string()].into_iter().collect();
    let r_v6 = normalize_rule(
        "r_v6",
        &json!({"match_type": "dest_cidr", "match_value": "2606:4700::1/32", "action": "wan", "target_wan": "wan2"}),
        &known,
    )
    .unwrap();
    assert_eq!(r_v6["match_value"], json!("2606:4700::/32"));
}

#[test]
fn weighted_ring_exact_quotas_and_minimal_churn_on_failover() {
    let counts = allocate_ring_counts(&[(63001, 75), (63002, 25)]);
    assert_eq!(counts, vec![(63001, 192), (63002, 64)]);

    let ring_both = build_weighted_ring(&[(63001, 75), (63002, 25)], 0, None);
    assert_eq!(ring_both.iter().filter(|&&id| id == 63001).count(), 192);
    assert_eq!(ring_both.iter().filter(|&&id| id == 63002).count(), 64);

    let ring_after = build_weighted_ring(&[(63001, 75), (63003, 25)], 0, Some(&ring_both));
    assert_eq!(ring_after.iter().filter(|&&id| id == 63001).count(), 192);
    assert_eq!(ring_after.iter().filter(|&&id| id == 63003).count(), 64);
    for (i, &old_id) in ring_both.iter().enumerate() {
        if old_id == 63001 {
            assert_eq!(ring_after[i], 63001, "healthy WAN1 slot {i} shifted unnecessarily");
        }
    }

    let ring_bh = build_weighted_ring(&[], EGRESS_BLACKHOLE as u32, Some(&ring_both));
    assert!(ring_bh.iter().all(|&id| id == EGRESS_BLACKHOLE as u32));
}

#[test]
fn health_hysteresis_rise_fall_and_ewma_latency() {
    let mut h = WanHealth::default();
    assert!(h.effective_healthy(true));
    assert!(!h.effective_healthy(false));

    let fail_out = ProbeOutcome {
        ok: false,
        rtt_ms: None,
        target: "1.1.1.1".to_string(),
        reason: "timeout".to_string(),
        error: "icmp echo timeout".to_string(),
        checked_at: 1000,
    };
    assert_eq!(h.apply_outcome(&fail_out, 2, 3), None);
    assert_eq!(h.apply_outcome(&fail_out, 2, 3), None);
    assert_eq!(h.apply_outcome(&fail_out, 2, 3), Some(("unknown".to_string(), "down".to_string())));
    assert!(!h.effective_healthy(true));

    let ok_1 = ProbeOutcome {
        ok: true,
        rtt_ms: Some(20),
        target: "1.1.1.1".to_string(),
        reason: "ok".to_string(),
        error: String::new(),
        checked_at: 2000,
    };
    assert_eq!(h.apply_outcome(&ok_1, 2, 3), None);
    assert!(!h.effective_healthy(true));

    let ok_2 = ProbeOutcome { rtt_ms: Some(30), checked_at: 3000, ..ok_1 };
    assert_eq!(h.apply_outcome(&ok_2, 2, 3), Some(("down".to_string(), "up".to_string())));
    assert!(h.effective_healthy(true));
    assert_eq!(h.ewma_rtt_ms, Some(23.0));
}

#[test]
fn compile_bridge_ports_ipv4_ipv6_policy_rules_and_egress_ipv6_modes() {
    let settings = normalize_settings(&json!({
        "enabled": true,
        "lan_interfaces": ["br-lan"],
        "ipv6_lan_prefix": "2001:db8:1::/64",
        "sticky_mode": "src_ip"
    }))
    .unwrap();

    let w1 = ResolvedWan {
        key: "wan1".to_string(),
        name: "Primary".to_string(),
        enabled: true,
        interface: "eth0".to_string(),
        source_ip: String::new(),
        slot: 1,
        egress_id: 63001,
        weight: 30,
        tier: 1,
        healthy: true,
        ipv6_mode: "route".to_string(),
        ipv6_lan_prefix: "2001:db8:1::/64".to_string(),
        ipv6_prefix: String::new(),
        pd_prefix: String::new(),
        remark: String::new(),
    };
    let w2 = ResolvedWan {
        key: "wan2".to_string(),
        name: "Secondary".to_string(),
        enabled: true,
        interface: "eth1".to_string(),
        source_ip: String::new(),
        slot: 2,
        egress_id: 63002,
        weight: 10,
        tier: 1,
        healthy: true,
        ipv6_mode: "nptv6".to_string(),
        ipv6_lan_prefix: "2001:db8:1::/64".to_string(),
        ipv6_prefix: "2001:db8:aa00::/56".to_string(),
        pd_prefix: "2001:db8:aa00::/56".to_string(),
        remark: String::new(),
    };

    let known: BTreeSet<String> = ["wan1", "wan2"].into_iter().map(String::from).collect();
    let rules = vec![
        (
            "r_dst4".to_string(),
            normalize_rule(
                "r_dst4",
                &json!({"match_type": "dest_cidr", "match_value": "10.0.0.0/8", "action": "direct"}),
                &known,
            )
            .unwrap(),
        ),
        (
            "r_dst6".to_string(),
            normalize_rule(
                "r_dst6",
                &json!({"match_type": "dest_cidr", "match_value": "2606:4700::/32", "action": "wan", "target_wan": "wan2"}),
                &known,
            )
            .unwrap(),
        ),
        (
            "r_src6".to_string(),
            normalize_rule(
                "r_src6",
                &json!({"match_type": "source_cidr", "match_value": "2001:db8:1::50/128", "action": "wan", "target_wan": "wan1"}),
                &known,
            )
            .unwrap(),
        ),
        (
            "r_mac".to_string(),
            normalize_rule(
                "r_mac",
                &json!({"match_type": "mac", "match_value": "aa:bb:cc:dd:ee:02", "action": "wan", "target_wan": "wan2", "fallback": "blackhole"}),
                &known,
            )
            .unwrap(),
        ),
    ];

    let lookup = |name: &str| -> Option<LanLink> {
        if name == "br-lan" {
            Some(LanLink {
                ifindex: 10,
                mac: Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
                ports: vec![("lan1".to_string(), 11), ("lan2".to_string(), 12)],
            })
        } else {
            None
        }
    };

    let c1 = compile(&settings, &[w1, w2], &rules, &BTreeMap::new(), &lookup);
    assert!(c1.active);
    assert_eq!(c1.egress_targets["wan1"]["ipv6"], json!({"mode": "route"}));
    assert_eq!(
        c1.egress_targets["wan2"]["ipv6"],
        json!({"mode": "nptv6", "lan_prefix": "2001:db8:1::/64", "prefix": "2001:db8:aa00::/56"})
    );
    assert_eq!(
        c1.policy_entries.get(&("mwan_dst_v4".to_string(), encode_lpm_v4_key(8, [10, 0, 0, 0]))),
        Some(&encode_choice_v1(CHOICE_DIRECT, 0, 0))
    );
    let dst6 = parse_ipv6_cidr("2606:4700::/32").unwrap();
    assert_eq!(
        c1.policy_entries.get(&("mwan_dst_v6".to_string(), encode_lpm_v6_key(dst6.prefix_len, dst6.addr))),
        Some(&encode_choice_v1(CHOICE_EGRESS, 63002, 0))
    );
    let src6 = parse_ipv6_cidr("2001:db8:1::50/128").unwrap();
    assert_eq!(
        c1.policy_entries.get(&("mwan_src_v6".to_string(), encode_lpm_v6_key(src6.prefix_len, src6.addr))),
        Some(&encode_choice_v1(CHOICE_EGRESS, 63001, 0))
    );
    assert_eq!(
        c1.policy_entries.get(&("mwan_macs".to_string(), encode_mac_key([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02]))),
        Some(&encode_choice_v1(CHOICE_EGRESS, 63002, 0))
    );
    assert_eq!(c1.steer_interfaces, vec!["lan1".to_string(), "lan2".to_string()]);
    assert!(c1.policy_entries.contains_key(&("mwan_ports".to_string(), u32_le_hex(11))));
    assert!(c1.policy_entries.contains_key(&("mwan_ports".to_string(), u32_le_hex(12))));
}

#[test]
fn ports_the_maps_have_no_room_for_are_left_out_and_named() {
    let settings = normalize_settings(&json!({"enabled": true, "lan_interfaces": ["br0"]})).unwrap();
    let rules = vec![(
        "guests".to_string(),
        normalize_rule("guests", &json!({"match_type": "interface", "match_value": "br1", "action": "direct"}), &BTreeSet::new()).unwrap(),
    )];
    let bridge = |first: usize, count: usize| LanLink {
        ifindex: 1,
        mac: Some([2, 0, 0, 0, 0, 1]),
        ports: (first..first + count).map(|n| (format!("tap{n:04}"), n as u32)).collect(),
    };
    let with = |guests: usize| {
        let lookup = |name: &str| (name == "br0").then(|| bridge(100, 1000)).or_else(|| (name == "br1").then(|| bridge(2000, guests)));
        compile(&settings, &[], &rules, &BTreeMap::new(), &lookup)
    };
    let entries = |c: &Compiled, map: &str| c.policy_entries.keys().filter(|(name, _)| name == map).count();

    let fits = with(24);
    assert_eq!((fits.steer_interfaces.len(), entries(&fits, "mwan_ports"), entries(&fits, "mwan_ifaces")), (PORT_CAPACITY, PORT_CAPACITY, 24));
    assert!(fits.warnings.is_empty(), "{:?}", fits.warnings);

    let over = with(30);
    assert_eq!((over.steer_interfaces.len(), entries(&over, "mwan_ports"), entries(&over, "mwan_ifaces")), (PORT_CAPACITY, PORT_CAPACITY, 24));
    assert!(!over.steer_interfaces.contains(&"tap2024".to_string()));
    assert!(over.warnings.len() == 1 && over.warnings[0].contains("6 more are left out"), "{:?}", over.warnings);
}

#[test]
fn host_icmp_ping_probe_failover_eviction_readonly_and_deactivate() {
    let ebpf = Arc::new(Mutex::new(MockEbpf {
        loaded: true,
        ..Default::default()
    }));
    let (fake, mut h) = setup_harness(default_links(), ebpf.clone());

    let ping_calls = Arc::new(Mutex::new(Vec::<Value>::new()));
    let ping_fail = Arc::new(Mutex::new(false));
    let pc = ping_calls.clone();
    let pf = ping_fail.clone();
    fake.adapter("net.icmp.ping", move |args| {
        let req = args.first().cloned().unwrap_or(Value::Null);
        pc.lock().unwrap().push(req.clone());
        if *pf.lock().unwrap() && req["interface"] == "eth0" {
            Ok(json!({
                "interface": "eth0",
                "remote_ip": req["remote_ip"],
                "count": 1,
                "sent": 1,
                "received": 0,
                "lost": 1,
                "error": "timeout"
            }))
        } else {
            Ok(json!({
                "interface": req["interface"],
                "remote_ip": req["remote_ip"],
                "count": 1,
                "sent": 1,
                "received": 1,
                "lost": 0,
                "rtt_avg_us": 14600
            }))
        }
    });
    fake.adapter("net.http.request", |_| Ok(json!({"status_code": 204, "status": "204 No Content", "bytes": 0, "body_hex": ""})));

    fake.put_record(
        "settings",
        "default",
        json!({
            "enabled": true,
            "lan_interfaces": ["br-lan"],
            "sticky_mode": "src_ip",
            "evict_on_failover": true,
            "probe_interval_seconds": 15,
            "probe_timeout_ms": 2000,
            "probe_rise": 1,
            "probe_fall": 2
        }),
        true,
    );
    fake.put_record(
        "wans",
        "wan1",
        json!({
            "name": "ISP A",
            "enabled": true,
            "interface": "eth0",
            "source_ip": "198.51.100.10",
            "slot": 1,
            "weight": 20,
            "tier": 1,
            "ipv6_mode": "route",
            "probe_mode": "ping",
            "probe_targets": ["2001:4860:4860::8888"]
        }),
        true,
    );
    fake.put_record(
        "wans",
        "wan2",
        json!({
            "name": "ISP B",
            "enabled": true,
            "interface": "eth1",
            "slot": 2,
            "weight": 10,
            "tier": 2,
            "probe_mode": "http",
            "probe_targets": ["https://www.gstatic.com/generate_204"],
            "expected_status": 204
        }),
        true,
    );

    h.reconcile().unwrap();
    assert_eq!(fake.data("egress_target_plans", "wan1")["ipv6"], json!({"mode": "route"}));
    assert_eq!(fake.data("hook_bindings", HOOK)["interfaces"], json!(["lan1", "lan2"]));

    // Run 1 passing IPv6 ping probe on wan1: must call net.icmp.ping WITHOUT mismatched IPv4 local_ip!
    let _ = h.action("probe_now", json!({"wan": "wan1"})).unwrap();
    let job_ok = ebpf.lock().unwrap().dispatched.pop().unwrap();
    run_check(&mut h, &job_ok.2);
    {
        let calls = ping_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["interface"], json!("eth0"));
        assert_eq!(calls[0]["remote_ip"], json!("2001:4860:4860::8888"));
        assert!(calls[0]["local_ip"].is_null(), "IPv4 source_ip must not be passed for IPv6 ping target");
    }
    let st_ok = h.query("status", json!({}));
    assert_eq!(st_ok["wans"][0]["health"]["last_rtt_ms"], json!(15)); // 14600 us -> 15 ms

    // A host without dataplane.latency.read, then one that times handshakes.
    assert!(st_ok["wans"][0]["tcp_latency"].is_null());
    let latency = json!({"interface": "eth0", "samples": 40, "late": 2, "median_us": 23400, "p90_us": 81000});
    let view = json!({"enabled": true, "window_seconds": 90, "interfaces": [latency.clone(), {"interface": "ppp7", "samples": 1, "late": 0}]});
    fake.adapter("dataplane.latency.read", move |_| Ok(view.clone()));
    let st_latency = h.query("status", json!({}));
    assert_eq!(st_latency["wans"][0]["interface"], json!("eth0"));
    assert_eq!(st_latency["wans"][0]["tcp_latency"], latency);

    // Read-only mode blocks write actions while allowing status queries
    let ro_status = h
        .run(
            MsgKind::Action,
            "onAction",
            json!({"action": {"id": "status"}, "payload": {}, "request": {"source": "api", "read_only": true}}),
        )
        .unwrap();
    match ro_status {
        Outcome::Value(v) => assert_eq!(v["read_only"], json!(true)),
        _ => panic!("expected status value"),
    }
    for blocked in ["apply", "probe_now", "force_state", "evict_flows", "reset_health"] {
        let err = h
            .run(
                MsgKind::Action,
                "onAction",
                json!({"action": {"id": blocked}, "payload": {}, "request": {"source": "api", "read_only": true}}),
            )
            .unwrap_err();
        assert!(err.to_string().contains("read_only"));
    }

    // Fail 2 consecutive net.icmp.ping probes on wan1 -> failover to Tier-2 wan2 + flow eviction!
    *ping_fail.lock().unwrap() = true;
    for _ in 0..2 {
        let _ = h.action("probe_now", json!({"wan": "wan1"})).unwrap();
        let job = ebpf.lock().unwrap().dispatched.pop().unwrap();
        run_check(&mut h, &job.2);
    }
    let after_fail = h.query("status", json!({}));
    assert_eq!(after_fail["active_tier"], json!(2));
    assert_eq!(after_fail["active_wans"], json!(["wan2"]));
    assert_eq!(ebpf.lock().unwrap().evictions, vec![json!({"egress_id": 63001})]);

    // Map wipe self-repair + deactivate cleanup
    ebpf.lock().unwrap().maps.clear();
    h.fire_timer("mwan_map_check").unwrap();
    assert!(ebpf
        .lock()
        .unwrap()
        .maps
        .get(&(OBJECT.to_string(), CONFIG_MAP.to_string()))
        .and_then(|m| m.get(&u32_le_hex(0)))
        .is_some());
    assert_eq!(
        ebpf.lock().unwrap().maps.get(&(OBJECT.to_string(), RING_MAP.to_string())).unwrap().len(),
        RING_SLOTS
    );

    h.deactivate().unwrap();
    assert!(fake.records("egress_target_plans").is_empty());
    assert_eq!(fake.record("hook_bindings", HOOK).unwrap()["enabled"], json!(false));
    assert!(fake.timers().is_empty());
}

#[test]
fn nptv6_tracks_wan_core_pd_prefix_changes_and_lan_core_prefix() {
    let ebpf = Arc::new(Mutex::new(MockEbpf {
        loaded: true,
        ..Default::default()
    }));
    let (fake, mut h) = setup_harness(default_links(), ebpf);

    let pd_state = Arc::new(Mutex::new("".to_string()));
    let pd_read = pd_state.clone();
    fake.adapter("plugins.resources.list", move |args| {
        let plugin = args.first().and_then(Value::as_str).unwrap_or("");
        if plugin == "wan_core" {
            let pd = pd_read.lock().unwrap().clone();
            Ok(json!([
                {"key": "isp2", "enabled": true, "data": {"egress_nat_parent_interface": "eth1", "ipv4": "203.0.113.20", "pd_prefix": pd}}
            ]))
        } else if plugin == "lan_core" {
            Ok(json!([
                {"key": "default", "enabled": true, "data": {"bridge": "br-lan", "ipv6_assignment_plan": {"assigned_prefix": "2001:db8:1::/64"}}}
            ]))
        } else {
            Ok(json!([]))
        }
    });

    fake.put_record("settings", "default", json!({"enabled": true, "lan_interfaces": ["br-lan"]}), true);
    fake.put_record(
        "wans",
        "wan2",
        json!({
            "name": "ISP2",
            "wan_id": "isp2",
            "slot": 2,
            "ipv6_mode": "nptv6",
            "probe_mode": "link"
        }),
        true,
    );

    // 1. Before pd_prefix arrives: egress target is published for IPv4 without invalid "auto" ipv6 field, with warning!
    h.reconcile().unwrap();
    let t0 = fake.data("egress_target_plans", "wan2");
    assert_eq!(t0["out_interface"], json!("eth1"));
    assert!(t0["ipv6"].is_null(), "must not publish ipv6 before pd_prefix arrives");
    let st0 = h.query("status", json!({}));
    assert!(st0["wans"][0]["ipv6_note"].as_str().unwrap().contains("the ISP delegates"));

    // 2. wan_core delegates 2001:db8:aa00::/56 and emits resource.changed -> explicit NPTv6 published!
    *pd_state.lock().unwrap() = "2001:db8:aa00::/56".to_string();
    h.run(
        MsgKind::Event,
        "onRecordEvent",
        json!({"events": [{"plugin_id": "wan_core", "resource": "status", "key": "isp2"}]}),
    )
    .unwrap();
    h.fire_timer("mwan_reconcile").unwrap();
    let t1 = fake.data("egress_target_plans", "wan2");
    assert_eq!(
        t1["ipv6"],
        json!({"mode": "nptv6", "lan_prefix": "2001:db8:1::/64", "prefix": "2001:db8:aa00::/56"})
    );

    // 3. ISP rotates PD prefix to 2001:db8:bb00::/56 -> egress_target_plans updated explicitly!
    *pd_state.lock().unwrap() = "2001:db8:bb00::/56".to_string();
    h.run(
        MsgKind::Event,
        "onRecordEvent",
        json!({"events": [{"plugin_id": "wan_core", "resource": "status", "key": "isp2"}]}),
    )
    .unwrap();
    h.fire_timer("mwan_reconcile").unwrap();
    let t2 = fake.data("egress_target_plans", "wan2");
    assert_eq!(
        t2["ipv6"],
        json!({"mode": "nptv6", "lan_prefix": "2001:db8:1::/64", "prefix": "2001:db8:bb00::/56"})
    );

    // 4. The line redials and has no prefix for now -> the old one is not kept; the next one is taken up.
    for (pd, want) in [("", Value::Null), ("2001:db8:cc00::/56", json!({"mode": "nptv6", "lan_prefix": "2001:db8:1::/64", "prefix": "2001:db8:cc00::/56"}))] {
        *pd_state.lock().unwrap() = pd.to_string();
        h.run(MsgKind::Event, "onRecordEvent", json!({"events": [{"plugin_id": "wan_core", "resource": "status", "key": "isp2"}]})).unwrap();
        h.fire_timer("mwan_reconcile").unwrap();
        assert_eq!(fake.data("egress_target_plans", "wan2")["ipv6"], want, "{pd:?}");
    }
}

#[test]
fn a_line_without_a_carrier_is_down() {
    for (link, want) in [
        (json!({"up": true, "oper_state": "up"}), true),
        (json!({"up": true, "oper_state": "unknown"}), true),
        (json!({"up": true, "oper_state": "dormant"}), true),
        (json!({"up": true}), true),
        (json!({"up": false, "oper_state": "up"}), false),
        (json!({"up": true, "oper_state": "down"}), false),
        (json!({"up": true, "oper_state": "lower-layer-down"}), false),
        (json!({"up": true, "oper_state": "not-present"}), false),
        (Value::Null, false),
    ] {
        assert_eq!(link_usable(&link), want, "{link}");
    }

    let links = Arc::new(Mutex::new(default_links()));
    let (fake, mut h) = setup_harness(default_links(), Arc::new(Mutex::new(MockEbpf { loaded: true, ..Default::default() })));
    let (list, get) = (links.clone(), links.clone());
    fake.adapter("net.link.list", move |_| Ok(list.lock().unwrap().clone()));
    fake.adapter("net.link.get", move |args| Ok(js::array(&get.lock().unwrap()).into_iter().find(|l| l["name"] == args[0]).unwrap_or(Value::Null)));
    fake.put_record("settings", "default", json!({"enabled": true, "lan_interfaces": ["br-lan"]}), true);
    for (key, interface, slot) in [("one", "eth0", 1), ("two", "eth1", 2)] {
        fake.put_record("wans", key, json!({"name": key, "interface": interface, "slot": slot, "tier": slot, "probe_mode": "link"}), true);
    }
    let mut active = |state: &str| {
        for link in links.lock().unwrap().as_array_mut().unwrap() {
            if link["name"] == "eth0" {
                link["oper_state"] = json!(state);
            }
        }
        h.run(MsgKind::Event, "onNetEvent", json!({"events": [{"topic": "net.link"}]})).unwrap();
        h.fire_timer("mwan_reconcile").unwrap();
        h.query("status", json!({}))["active_wans"].clone()
    };
    // The cable of the first line is pulled and put back: no probe has to
    // run in between.
    assert_eq!(active("up"), json!(["one"]));
    assert_eq!(active("down"), json!(["two"]));
    assert_eq!(active("up"), json!(["one"]));
}

impl Lines {
    /// The state of an interface changes, and the plugin hears of it.
    fn carrier(&mut self, name: &str, state: &str) {
        self.change_link(name, |link| link["oper_state"] = json!(state));
        self.linked();
    }

    fn linked(&mut self) {
        self.h.run(MsgKind::Event, "onNetEvent", json!({"events": [{"topic": "net.link"}]})).unwrap();
        self.h.fire_timer("mwan_reconcile").unwrap();
    }

    fn active(&self) -> Value {
        self.stored()["active_wans"].clone()
    }

    fn next_check(&self) -> u64 {
        self.fake.timer("mwan_probe_tick").unwrap()["delay_ms"].as_u64().unwrap()
    }

    /// What the list tells of the first line, the latest first, without the
    /// `before` oldest.
    fn told(&mut self, before: usize) -> Vec<String> {
        let all = js::array(&self.h.query("events", json!({}))["events"]);
        let mut told: Vec<String> = all.iter().filter(|event| event["wan"] == "wan1").map(|event| js::text(&event["kind"])).collect();
        told.truncate(told.len() - before);
        told
    }
}

/// A modem that restarts gives the carrier back long before its uplink.
#[test]
fn a_line_whose_carrier_is_back_waits_for_a_check() {
    let _clocks = Clocks;
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    l.check(true);
    let checked = l.told(0).len();

    // Out at once, and the checks do not run faster while it is gone.
    l.carrier("eth0", "down");
    assert_eq!(l.active(), json!(["wan2"]));
    assert_eq!(l.evicted(), [json!({"egress_id": 63001})]);
    assert!(l.next_check() > 10_000);
    assert_eq!(l.told(checked), ["failover"]);

    // The carrier is back, the uplink is not: a check starts at once, and
    // the line is neither used nor are its connections cut again.
    l.carrier("eth0", "up");
    assert_eq!(l.active(), json!(["wan2"]));
    assert_eq!(l.next_check(), 100);
    l.check(false);
    assert_eq!(l.active(), json!(["wan2"]));
    assert!(l.next_check() > 10_000, "the next one at its time");
    assert!(l.evicted().is_empty());

    // The uplink is there: the first check that passes brings the line back.
    Clocks::pass(15_000);
    l.check(true);
    assert_eq!(l.active(), json!(["wan1"]));
    assert_eq!(l.told(checked), ["recovery", "failover"]);

    // A check that was begun before the loss says nothing about the line.
    Clocks::pass(15_000);
    l.h.fire_timer("mwan_probe_tick").unwrap();
    let before = l.dispatched();
    l.carrier("eth0", "lower-layer-down");
    l.carrier("eth0", "up");
    for (_, job) in before {
        run_check(&mut l.h, &job);
    }
    assert_eq!(l.active(), json!(["wan2"]));
    assert_eq!(l.next_check(), 100);
    l.check(true);
    assert_eq!(l.active(), json!(["wan1"]));

    // Forced up by hand it does not wait.
    l.h.action("force_state", json!({"wan": "wan1", "mode": "up"})).unwrap();
    l.carrier("eth0", "down");
    assert_eq!(l.active(), json!(["wan2"]));
    l.carrier("eth0", "up");
    assert_eq!(l.active(), json!(["wan1"]));
}

/// The carrier and the checks may both find out about one outage.
#[test]
fn an_outage_is_told_once() {
    let _clocks = Clocks;
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    l.check(true);
    let checked = l.told(0).len();
    // The carrier first, and long enough for the checks.
    l.carrier("eth0", "down");
    for _ in 0..3 {
        l.round([false, true]);
    }
    assert_eq!(l.states(), ["down", "up"]);
    l.carrier("eth0", "up");
    l.check(true);
    assert_eq!(l.active(), json!(["wan2"]), "as many checks as it takes for a line that is down");
    l.round([true, true]);
    assert_eq!(l.active(), json!(["wan1"]));
    assert_eq!(l.told(checked), ["recovery", "failover"]);

    // A check that ends before the plugin has looked at the links.
    let checked = l.told(0).len();
    l.round([false, true]);
    l.change_link("eth0", |link| link["oper_state"] = json!("down"));
    l.round([false, true]);
    assert_eq!((l.active(), l.states()), (json!(["wan2"]), vec!["down".to_string(), "up".to_string()]));
    l.linked();
    assert_eq!(l.told(checked), ["failover"]);
    l.carrier("eth0", "up");
    l.check(true);
    l.round([true, true]);
    assert_eq!(l.active(), json!(["wan1"]));
    assert_eq!(l.told(checked), ["recovery", "failover"]);
}

/// The interval of a line may be an hour, and its uplink back in a minute.
#[test]
fn a_line_that_waits_for_a_check_gets_one_soon() {
    let _clocks = Clocks;
    let mut l = Lines::new();
    l.fake.edit_record("settings", "default", |settings| settings["probe_interval_seconds"] = json!(3600));
    l.h.reconcile().unwrap();
    l.check(true);
    assert!(l.next_check() > 3_500_000);
    l.carrier("eth0", "down");
    assert!(l.next_check() > 3_500_000);
    l.carrier("eth0", "up");
    for ok in [false, true] {
        assert_eq!(l.active(), json!(["wan2"]));
        l.check(ok);
        assert_eq!(l.dispatched(), []);
        Clocks::pass(15_000);
    }
    assert_eq!(l.active(), json!(["wan1"]));
    assert!(l.next_check() > 3_500_000);
}

/// The instance that saw the carrier go may not be the one that sees it back.
#[test]
fn a_restart_does_not_spare_the_line_its_check() {
    let _clocks = Clocks;
    for back_before in [true, false] {
        let mut l = Lines::new();
        l.h.reconcile().unwrap();
        l.check(true);
        l.check(true);
        let checked = l.told(0).len();
        assert_eq!(l.states(), ["up", "up"]);
        l.carrier("eth0", "down");
        if back_before {
            l.carrier("eth0", "up");
        }
        l.h.restart().unwrap();
        if !back_before {
            l.carrier("eth0", "up");
        }
        assert_eq!(l.active(), json!(["wan2"]), "{back_before}");
        assert_eq!(l.next_check(), 100, "{back_before}");
        l.check(true);
        assert_eq!(l.active(), json!(["wan1"]), "{back_before}");
        assert_eq!(l.told(checked), ["recovery", "failover"], "{back_before}");
        l.h.restart().unwrap();
        assert_eq!(l.active(), json!(["wan1"]), "{back_before}");
    }
}

/// A PPPoE line leaves by a virtual boundary, whose carrier says nothing.
#[test]
fn the_port_below_a_pppoe_line_counts() {
    for named in [json!({"wan_id": "home"}), json!({"interface": "veerl0"})] {
        let mut l = Lines::new();
        let mut links = default_links();
        links.as_array_mut().unwrap().push(json!({"name": "veerl0", "ifindex": 30, "kind": "veth", "up": true, "oper_state": "up"}));
        *l.links.lock().unwrap() = Ok(links);
        let session = Arc::new(Mutex::new(true));
        let enabled = session.clone();
        l.fake.adapter("plugins.resources.list", move |args| {
            let line = json!({"egress_nat_parent_interface": "veerl0", "local_interface": "veerl0", "real_interface": "eth0", "ipv4": "192.0.2.9"});
            let status = json!([{"key": "home", "enabled": *enabled.lock().unwrap(), "data": line}]);
            Ok(if args[0] == "wan_core" { status } else { json!([]) })
        });
        l.fake.put_record("wans", "wan1", js::merge(&json!({"slot": 1, "tier": 1, "probe_mode": "link"}), &named), true);
        l.h.reconcile().unwrap();
        assert_eq!(l.active(), json!(["wan1"]), "{named}");
        assert_eq!(l.stored()["wans"][0]["interface"], "veerl0");

        // The session ends some time after the carrier. What it left by
        // stays, and says nothing about the cable.
        l.carrier("eth0", "down");
        assert_eq!(l.active(), json!(["wan2"]), "{named}");
        *session.lock().unwrap() = false;
        l.linked();
        assert_eq!(l.active(), json!(["wan2"]), "{named}");
        *session.lock().unwrap() = true;
        l.carrier("eth0", "up");
        assert_eq!(l.active(), json!(["wan1"]), "{named}");

        // The port is gone altogether: a USB one, or a VLAN.
        l.change_link("eth0", |link| link["name"] = json!("gone"));
        l.linked();
        assert_eq!(l.active(), json!(["wan2"]), "{named}");
        l.change_link("gone", |link| link["name"] = json!("eth0"));
        l.linked();
        assert_eq!(l.active(), json!(["wan1"]), "{named}");
    }
}

#[test]
fn tcp_probe_opens_and_closes_socket_cleanly() {
    let ebpf = Arc::new(Mutex::new(MockEbpf {
        loaded: true,
        ..Default::default()
    }));
    let (fake, mut h) = setup_harness(default_links(), ebpf.clone());

    let closed = Arc::new(Mutex::new(Vec::<String>::new()));
    fake.adapter("net.dns.lookup", |_| Ok(json!({"name": "cloudflare.com", "type": "a", "records": ["1.1.1.1"]})));
    fake.adapter("net.socket.open", |args| {
        assert_eq!(args[0]["network"], json!("tcp4"));
        assert_eq!(args[0]["interface"], json!("eth0"));
        assert_eq!(args[0]["remote_ip"], json!("1.1.1.1"));
        assert_eq!(args[0]["remote_port"], json!(443));
        Ok(json!({"handle": "sock-42"}))
    });
    let closed_c = closed.clone();
    fake.adapter("net.socket.close", move |args| {
        closed_c
            .lock()
            .unwrap()
            .push(args[0]["handle"].as_str().unwrap_or("").to_string());
        Ok(json!({"ok": true}))
    });

    fake.put_record("settings", "default", json!({"enabled": true, "lan_interfaces": ["br-lan"]}), true);
    fake.put_record(
        "wans",
        "wan1",
        json!({
            "interface": "eth0",
            "slot": 1,
            "probe_mode": "tcp",
            "probe_targets": ["cloudflare.com:443"]
        }),
        true,
    );
    h.reconcile().unwrap();
    let _ = h.action("probe_now", json!({"wan": "wan1"})).unwrap();
    let job = ebpf.lock().unwrap().dispatched.pop().unwrap();
    run_check(&mut h, &job.2);

    assert_eq!(*closed.lock().unwrap(), vec!["sock-42".to_string()]);
    let st = h.query("status", json!({}));
    assert_eq!(st["wans"][0]["health"]["state"], json!("up"));
}

#[test]
fn resource_apply_rejects_duplicate_rule_slot_conflict_and_read_only() {
    let ebpf = Arc::new(Mutex::new(MockEbpf {
        loaded: true,
        ..Default::default()
    }));
    let (fake, mut h) = setup_harness(default_links(), ebpf);

    fake.put_record("settings", "default", json!({"enabled": true, "lan_interfaces": ["br-lan"]}), true);
    fake.put_record("wans", "wan1", json!({"interface": "eth0", "slot": 1, "probe_mode": "link"}), true);
    fake.put_record("wans", "wan2", json!({"interface": "eth1", "slot": 1, "probe_mode": "link"}), true);

    let err = h
        .run(MsgKind::ResourceApply, "onResourceApply", json!({"resource": {"id": "wans"}}))
        .unwrap_err();
    assert!(err.to_string().contains("multiwan_slot_conflict"));

    fake.put_record("wans", "wan2", json!({"interface": "eth1", "slot": 2, "probe_mode": "link"}), true);
    fake.put_record(
        "rules",
        "r1",
        json!({"match_type": "source_cidr", "match_value": "192.168.1.50/32", "action": "wan", "target_wan": "wan1"}),
        true,
    );
    fake.put_record(
        "rules",
        "r2",
        json!({"match_type": "source_cidr", "match_value": "192.168.1.50", "action": "wan", "target_wan": "wan2"}),
        true,
    );
    let dup = h
        .run(MsgKind::ResourceApply, "onResourceApply", json!({"resource": {"id": "rules"}}))
        .unwrap_err();
    assert!(dup.to_string().contains("multiwan_duplicate_rule"));

    let ro = h
        .run(
            MsgKind::ResourceApply,
            "onResourceApply",
            json!({"resource": {"id": "rules"}, "request": {"read_only": true}}),
        )
        .unwrap_err();
    assert!(ro.to_string().contains("read_only"));
}

/// The host stores a record before the plugin hears of it: the page asks
/// first whether `apply` would refuse it.
#[test]
fn a_change_is_checked_before_it_is_stored() {
    let (fake, mut h) = setup_harness(default_links(), Arc::new(Mutex::new(MockEbpf { loaded: true, ..Default::default() })));
    let rule = |value: &str, wan: &str| json!({"match_type": "source_cidr", "match_value": value, "action": "wan", "target_wan": wan});
    fake.put_record("wans", "wan1", wan("eth0", 1, 1, json!({"probe_mode": "link"})), true);
    fake.put_record("wans", "wan3", wan("eth1", 3, 1, json!({"probe_mode": "link"})), true);
    fake.put_record("rules", "r1", rule("192.168.1.50/32", "wan1"), true);
    let mut check = |resource: &str, key: &str, data: Value| {
        let asked = h.action("check_record", json!({"resource": resource, "key": key, "data": data}));
        asked.map(|_| String::new()).unwrap_or_else(|err| err.to_string())
    };
    let ok = String::new();
    let link = |slot: u64| wan("eth1", slot, 1, json!({"probe_mode": "link"}));

    assert_eq!(check("settings", "default", json!({"enabled": true, "lan_interfaces": ["br-lan"]})), ok);
    assert!(check("settings", "default", json!({"enabled": true, "lan_interfaces": ["lo"]})).contains("Invalid interface name: lo"));
    assert_eq!(check("wans", "wan1", link(1)), ok, "a record does not stand in its own way");
    assert_eq!(check("wans", "wan2", link(2)), ok);
    // The other record of the slot comes later in the list and gets the blame.
    assert!(check("wans", "wan2", link(3)).contains("WAN slot 3 is already assigned"));
    assert!(check("wans", "wan4", link(3)).contains("WAN slot 3 is already assigned"));
    assert!(check("wans", "wan2", wan("eth1", 2, 1, json!({"probe_mode": "link", "source_ip": "999.1.1.1"}))).contains("source_ip"));
    assert!(check("wans", "wan1", Value::Null).contains("unknown WAN member: wan1"), "a rule still names it");
    assert_eq!(check("wans", "wan3", Value::Null), ok);
    assert_eq!(check("rules", "r2", rule("192.168.1.51", "wan3")), ok);
    assert!(check("rules", "r0", rule("192.168.1.50", "wan3")).contains("multiwan_duplicate_rule"));
    assert!(check("rules", "r2", rule("192.168.1.51", "wan2")).contains("unknown WAN member: wan2"));
    assert_eq!(check("rules", "r1", Value::Null), ok);
    assert!(check("status", "summary", json!({})).contains("resource must be"));

    // Two records that are wrong already can be put right one by one.
    fake.put_record("wans", "wan5", json!({"interface": "lo", "slot": 5, "probe_mode": "link"}), true);
    fake.put_record("wans", "wan6", json!({"interface": "lo", "slot": 6, "probe_mode": "link"}), true);
    assert_eq!(check("wans", "wan5", link(5)), ok);
    assert_eq!(check("wans", "wan6", Value::Null), ok);
    assert!(check("wans", "wan5", json!({"interface": "lo", "slot": 5, "probe_mode": "link"})).contains("Invalid interface name"));
    // Nothing of it was stored.
    assert_eq!(fake.records("rules").len(), 1);
}

fn wan(interface: &str, slot: u64, tier: u64, probe: Value) -> Value {
    js::merge(&json!({"interface": interface, "slot": slot, "tier": tier}), &probe)
}

/// Lets the worker of a check run, and its result come in.
fn run_check(h: &mut Harness<MultiWanPlugin>, job: &Value) {
    h.run(MsgKind::Event, "onProbeRun", json!({"payload": job})).unwrap();
    h.fire_timer(&format!("mwan_probe_done_{}", job["slot"])).unwrap();
}

/// Two lines behind `br-lan`, the second one a spare, checked by pings.
struct Lines {
    ebpf: Arc<Mutex<MockEbpf>>,
    links: Arc<Mutex<Result<Value, String>>>,
    fake: Arc<FakeHost>,
    h: Harness<MultiWanPlugin>,
}

impl Lines {
    fn new() -> Self {
        let ebpf = Arc::new(Mutex::new(MockEbpf { loaded: true, ..Default::default() }));
        let (fake, h) = setup_harness(default_links(), ebpf.clone());
        let links = Arc::new(Mutex::new(Ok(default_links())));
        let listed = links.clone();
        fake.adapter("net.link.list", move |_| listed.lock().unwrap().clone());
        fake.put_record("settings", "default", json!({"enabled": true, "lan_interfaces": ["br-lan"], "probe_interval_seconds": 15, "probe_fall": 2}), true);
        let ping = json!({"probe_mode": "ping", "probe_targets": ["192.0.2.1"]});
        fake.put_record("wans", "wan1", wan("eth0", 1, 1, ping.clone()), true);
        fake.put_record("wans", "wan2", wan("eth1", 2, 2, ping), true);
        Self { ebpf, links, fake, h }
    }

    fn change_link(&self, name: &str, change: impl Fn(&mut Value)) {
        let mut links = self.links.lock().unwrap();
        links.as_mut().unwrap().as_array_mut().unwrap().iter_mut().filter(|link| link["name"] == name).for_each(change);
    }

    fn summary(&mut self) -> Value {
        self.h.query("status", json!({}))
    }

    fn stored(&self) -> Value {
        self.fake.data("status", "summary")
    }

    fn evicted(&self) -> Vec<Value> {
        std::mem::take(&mut self.ebpf.lock().unwrap().evictions)
    }

    fn dispatched(&self) -> Vec<(String, Value)> {
        std::mem::take(&mut self.ebpf.lock().unwrap().dispatched).into_iter().map(|(name, _, job)| (name, job)).collect()
    }

    /// Lets the checks that are due start, and end with a result.
    fn check(&mut self, ok: bool) {
        self.fake.adapter("net.icmp.ping", move |_| Ok(json!({"sent": 1, "received": u64::from(ok), "lost": u64::from(!ok), "rtt_avg_us": 5000})));
        self.h.fire_timer("mwan_probe_tick").unwrap();
        for (_, job) in self.dispatched() {
            run_check(&mut self.h, &job);
        }
    }
}

struct Clocks;

impl Clocks {
    /// Both clocks go on.
    fn pass(ms: u64) {
        crate::CLOCK_SHIFT_MS.with(|shift| shift.set(shift.get() + ms as i64));
        crate::MONOTONIC_SHIFT_MS.with(|shift| shift.set(shift.get() + ms));
    }

    /// Somebody sets the wall clock.
    fn set(ms: i64) {
        crate::CLOCK_SHIFT_MS.with(|shift| shift.set(shift.get() + ms));
    }
}

impl Drop for Clocks {
    fn drop(&mut self) {
        crate::CLOCK_SHIFT_MS.with(|shift| shift.set(0));
        crate::MONOTONIC_SHIFT_MS.with(|shift| shift.set(0));
    }
}

/// The names of the host: `ifindex` and `master_ifindex` of a link, the link
/// by its name alone, `status_code` of an HTTP answer.
#[test]
fn the_host_is_read_by_its_own_names() {
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    assert_eq!(l.fake.data("hook_bindings", HOOK)["interfaces"], json!(["lan1", "lan2"]));
    let listed = l.h.query("interfaces", json!({}));
    let lan1 = js::array(&listed["interfaces"]).into_iter().find(|link| link["name"] == "lan1").unwrap();
    assert_eq!((lan1["index"].clone(), lan1["master_index"].clone()), (json!(11), json!(10)));

    let status_code = Arc::new(Mutex::new(204));
    let answer = status_code.clone();
    l.fake.adapter("net.http.request", move |_| {
        let code = *answer.lock().unwrap();
        Ok(json!({"status_code": code, "status": format!("{code} whatever"), "bytes": 0, "body_hex": ""}))
    });
    let job = |mode: &str, targets: Value| json!({"interface": "eth0", "probe_mode": mode, "probe_targets": targets, "timeout_ms": 1000});
    let run = |l: &Lines, job: Value| crate::probe::execute_probe_job(&l.fake.host(), &job, 1);
    assert!(run(&l, job("link", json!([]))).ok);
    assert!(run(&l, job("http", json!(["http://192.0.2.1/"]))).ok);
    *status_code.lock().unwrap() = 503;
    let refused = run(&l, job("http", json!(["http://192.0.2.1/"])));
    assert_eq!((refused.ok, refused.error.as_str()), (false, "unexpected HTTP status 503"));
}

#[test]
fn a_link_list_that_cannot_be_read_changes_nothing() {
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    let before = (l.fake.records("egress_target_plans"), l.stored(), l.ebpf.lock().unwrap().maps.clone());
    *l.links.lock().unwrap() = Err("net.link.list: dump was interrupted".to_string());
    l.h.fire_timer("mwan_map_check").unwrap();
    l.h.emit("net.link", json!({"operation": "update", "name": "eth0"})).unwrap();
    l.h.fire_timer("mwan_reconcile").unwrap();
    assert_eq!((l.fake.records("egress_target_plans"), l.stored(), l.ebpf.lock().unwrap().maps.clone()), before);
    assert!(l.evicted().is_empty(), "no line went down");
    // It is tried again, and an event does not have to wait for that.
    assert!(l.fake.timer("mwan_retry").is_some());
    *l.links.lock().unwrap() = Ok(default_links());
    l.change_link("eth0", |link| link["up"] = json!(false));
    l.h.emit("net.link", json!({"operation": "update", "name": "eth0"})).unwrap();
    assert_eq!(l.fake.timer("mwan_reconcile").unwrap()["delay_ms"], json!(crate::DEBOUNCE_MS));
    l.h.fire_timer("mwan_retry").unwrap();
    assert_eq!(l.stored()["active_wans"], json!(["wan2"]));
    assert_eq!(l.evicted(), [json!({"egress_id": 63001})]);
}

/// A failure while a result is taken in must not end the checks.
#[test]
fn the_checks_go_on_when_a_sync_fails() {
    let _clocks = Clocks;
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    l.check(true);
    for _ in 0..3 {
        Clocks::pass(15_000);
        *l.links.lock().unwrap() = Err("net.link.list: dump was interrupted".to_string());
        l.h.fire_timer("mwan_probe_tick").unwrap();
        assert!(l.dispatched().is_empty());
        assert!(l.fake.timer("mwan_probe_tick").is_some(), "the next check is due");
    }
    *l.links.lock().unwrap() = Ok(default_links());
    l.h.fire_timer("mwan_probe_tick").unwrap();
    assert_eq!(l.dispatched().len(), 2);
    // Both lines fail while the maps cannot be written.
    l.fake.adapter("ebpf.mapGet", |_| Err("ebpf.mapGet: interrupted".to_string()));
    l.fake.adapter("ebpf.mapScan", |_| Err("ebpf.mapScan: interrupted".to_string()));
    for _ in 0..2 {
        Clocks::pass(60_000);
        l.h.fire_timer("mwan_probe_tick").unwrap();
        assert_eq!(l.dispatched().len(), 2, "started although the state could not be applied");
    }
    assert!(l.fake.timer("mwan_retry").is_some());
}

/// The line failed while no instance was there to see it.
#[test]
fn a_line_that_fails_during_a_restart_loses_its_connections() {
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    l.h.restart().unwrap();
    assert!(l.evicted().is_empty(), "nothing changed");
    l.change_link("eth0", |link| link["up"] = json!(false));
    l.h.restart().unwrap();
    assert_eq!(l.evicted(), [json!({"egress_id": 63001})]);
    l.h.restart().unwrap();
    assert!(l.evicted().is_empty(), "once");
}

/// The host stops a handler after 20 s, and with it the result is lost.
#[test]
fn a_check_with_many_slow_targets_ends_in_time() {
    let _clocks = Clocks;
    let l = Lines::new();
    let asked = Arc::new(Mutex::new(Vec::new()));
    for method in ["net.http.request", "net.socket.open", "net.dns.lookup", "net.icmp.ping"] {
        let asked = asked.clone();
        l.fake.adapter(method, move |args| {
            let timeout = args[0]["timeout_ms"].as_u64().unwrap();
            asked.lock().unwrap().push(timeout);
            // The answer takes a moment longer than it was given.
            Clocks::pass(timeout + 5);
            if method == "net.dns.lookup" { Ok(json!({"records": ["192.0.2.7"]})) } else { Err("i/o timeout".to_string()) }
        });
    }
    let hosts = json!(["a.example", "b.example", "c.example", "d.example"]);
    for (mode, targets, waits) in [("http", json!(["http://a/", "http://b/", "http://c/", "http://d/"]), 4), ("ping", json!(["192.0.2.1", "192.0.2.2"]), 2), ("tcp", hosts, 8)] {
        for timeout_ms in [500, 5_000, 15_000] {
            asked.lock().unwrap().clear();
            let begun = crate::monotonic_ms();
            let job = json!({"interface": "eth0", "probe_mode": mode, "probe_targets": targets, "probe_port": 443, "timeout_ms": timeout_ms});
            let outcome = crate::probe::execute_probe_job(&l.fake.host(), &job, 1);
            let took = crate::monotonic_ms() - begun;
            assert!(!outcome.ok && took <= crate::probe::PROBE_BUDGET_MS + 1_000, "{mode} {timeout_ms}: {took} ms");
            let asked = asked.lock().unwrap();
            assert_eq!(asked.len(), waits, "{mode} {timeout_ms}: every target is tried: {asked:?}");
            if timeout_ms == 500 && mode != "tcp" {
                assert!(asked.iter().all(|wait| *wait == 500), "{mode}: a short one is left alone: {asked:?}");
            }
        }
    }
}

#[test]
fn a_check_that_never_reports_counts_as_failed() {
    let _clocks = Clocks;
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    l.check(true);
    let first = |l: &mut Lines| l.summary()["wans"][0].clone();
    for failed in 1..=2 {
        Clocks::pass(15_000);
        l.h.fire_timer("mwan_probe_tick").unwrap();
        // Of both lines only the second one's worker answers.
        let jobs = l.dispatched();
        assert_eq!(jobs.len(), 2);
        run_check(&mut l.h, &jobs[1].1);
        assert_eq!(first(&mut l)["health"]["consecutive_fail"], json!(failed - 1), "it may still come");
        let delay = l.fake.timer("mwan_probe_tick").unwrap()["delay_ms"].as_u64().unwrap();
        assert!((5_000..=6_000).contains(&delay), "it is looked for after {delay} ms");
        Clocks::pass(delay);
        l.h.fire_timer("mwan_probe_tick").unwrap();
        assert_eq!((first(&mut l)["health"]["consecutive_fail"].clone(), first(&mut l)["health"]["last_reason"].clone()), (json!(failed), json!("timeout")));
    }
    assert_eq!((first(&mut l)["health"]["state"].clone(), first(&mut l)["role"].clone()), (json!("down"), json!("down")));
    assert_eq!(l.evicted(), [json!({"egress_id": 63001})]);
}

/// The host refuses every change of a plugin whose hook is bound only to
/// interfaces that are gone.
#[test]
fn an_apply_gets_past_a_lan_port_that_is_gone() {
    for (name, change) in [("a new name", json!({"lan_interfaces": ["br-lan"]})), ("switched off", json!({"enabled": false}))] {
        let mut l = Lines::new();
        l.fake.put_record("settings", "default", json!({"enabled": true, "lan_interfaces": ["eth2"]}), true);
        l.h.reconcile().unwrap();
        assert_eq!(l.fake.data("hook_bindings", HOOK)["interfaces"], json!(["eth2"]));
        l.links.lock().unwrap().as_mut().unwrap().as_array_mut().unwrap().retain(|link| link["name"] != "eth2");
        let links = l.links.clone();
        let fake = l.fake.clone();
        l.fake.adapter("resources.transaction", move |args| {
            let links = links.lock().unwrap().clone().unwrap();
            let bound = fake.record("hook_bindings", HOOK).unwrap();
            let there = js::array(&bound["data"]["interfaces"]).iter().any(|name| js::array(&links).iter().any(|link| link["name"] == *name));
            if bound["enabled"] == true && !there {
                return Err("plugin multiwan: interface eth2 is not present".to_string());
            }
            fake.call_builtin("resources.transaction", args)
        });
        // The line has another address now, so its target changes as well.
        l.fake.edit_record("wans", "wan1", |wan| wan["source_ip"] = json!("192.0.2.10"));
        l.fake.edit_record("settings", "default", |settings| *settings = js::merge(settings, &change));
        l.h.apply_resource("settings").unwrap_or_else(|err| panic!("{name}: {err}"));
        let bound = l.fake.record("hook_bindings", HOOK).unwrap();
        if name == "switched off" {
            assert_eq!(bound["enabled"], false);
            assert!(l.fake.records("egress_target_plans").is_empty());
        } else {
            assert_eq!((bound["enabled"].clone(), bound["data"]["interfaces"].clone()), (json!(true), json!(["lan1", "lan2"])));
        }
    }
}

#[test]
fn a_clock_that_is_set_back_does_not_stop_the_checks() {
    let _clocks = Clocks;
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    l.check(true);
    Clocks::set(-8 * 3_600_000);
    l.h.emit("net.link", json!({"operation": "update", "name": "eth0"})).unwrap();
    l.h.fire_timer("mwan_reconcile").unwrap();
    let delay = l.fake.timer("mwan_probe_tick").unwrap()["delay_ms"].as_u64().unwrap();
    assert!(delay <= 15_000, "the next check is {delay} ms away");
    l.h.fire_timer("mwan_probe_tick").unwrap();
    assert_eq!(l.dispatched().len(), 2);
    // Nor does one that is set while a check runs.
    Clocks::set(-8 * 3_600_000);
    Clocks::pass(60_000);
    l.h.fire_timer("mwan_probe_tick").unwrap();
    assert_eq!(l.dispatched().len(), 2);
}

#[test]
fn a_wan_that_was_removed_leaves_no_override() {
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    l.h.action("force_state", json!({"wan": "wan1", "mode": "down"})).unwrap();
    l.h.action("force_state", json!({"wan": "wan2", "mode": "up"})).unwrap();
    // A record that is not valid for the moment is not a removed one.
    let stored = l.fake.data("wans", "wan1");
    l.fake.edit_record("wans", "wan1", |wan| wan["probe_mode"] = json!("no such mode"));
    l.h.reconcile().unwrap();
    l.fake.edit_record("wans", "wan1", |wan| *wan = stored.clone());
    l.h.reconcile().unwrap();
    assert_eq!(l.summary()["wans"][0]["health"]["override_mode"], "down");

    l.fake.host().resources_delete("wans", "wan1").unwrap();
    l.h.apply_resource("wans").unwrap();
    l.fake.put_record("wans", "wan1", stored, true);
    l.h.apply_resource("wans").unwrap();
    let wans = l.summary()["wans"].clone();
    assert_eq!((wans[0]["health"]["override_mode"].clone(), wans[0]["healthy"].clone()), (json!("auto"), json!(true)), "{wans}");
    assert_eq!(wans[1]["health"]["override_mode"], "up");
}

/// A check that still runs when its line is removed says nothing about the
/// next line with that key, nor does one of the instance before.
#[test]
fn a_check_of_a_removed_wan_counts_for_no_other_one() {
    let _clocks = Clocks;
    let new_line = |l: &mut Lines| {
        l.fake.put_record("wans", "wan3", wan("eth2", 3, 1, json!({"probe_mode": "ping", "probe_targets": ["198.51.100.1"]})), true);
        l.h.apply_resource("wans").unwrap();
    };
    let remove = |l: &mut Lines| {
        l.fake.host().resources_delete("wans", "wan3").unwrap();
        l.h.apply_resource("wans").unwrap();
    };
    let third = |l: &mut Lines| l.summary()["wans"][2]["health"].clone();
    let failing = |l: &Lines| l.fake.adapter("net.icmp.ping", |_| Ok(json!({"sent": 1, "received": 0, "lost": 1})));
    for (what, checked, restart) in [("never checked", false, false), ("checked before", true, false), ("another instance", false, true)] {
        let mut l = Lines::new();
        l.h.reconcile().unwrap();
        new_line(&mut l);
        if checked {
            l.check(true);
            Clocks::pass(15_000);
        }
        l.h.fire_timer("mwan_probe_tick").unwrap();
        let job = l.dispatched().into_iter().map(|(_, job)| job).find(|job| job["wan"] == "wan3").unwrap();
        remove(&mut l);
        // The worker tells after the line is gone.
        failing(&l);
        run_check(&mut l.h, &job);
        if restart {
            l.h.restart().unwrap();
        }
        new_line(&mut l);
        l.h.fire_timer("mwan_probe_tick").unwrap();
        assert_eq!((third(&mut l)["consecutive_fail"].clone(), third(&mut l)["state"].clone()), (json!(0), json!("unknown")), "{what}: {}", third(&mut l));

        // One that never tells leaves nothing either.
        let mut l = Lines::new();
        l.h.reconcile().unwrap();
        new_line(&mut l);
        l.h.fire_timer("mwan_probe_tick").unwrap();
        remove(&mut l);
        Clocks::pass(60_000);
        new_line(&mut l);
        l.h.fire_timer("mwan_probe_tick").unwrap();
        assert_eq!(third(&mut l)["consecutive_fail"], 0, "{what}: {}", third(&mut l));
    }
}

/// The host keeps sixteen worker names of a plugin, for as long as it runs.
#[test]
fn the_workers_go_by_the_slot_and_a_refused_one_waits() {
    let _clocks = Clocks;
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    l.h.fire_timer("mwan_probe_tick").unwrap();
    let names: Vec<String> = l.dispatched().into_iter().map(|(name, _)| name).collect();
    assert_eq!(names, ["probe_1", "probe_2"]);

    let mut l = Lines::new();
    let tried = Arc::new(Mutex::new(0));
    let count = tried.clone();
    l.fake.adapter("worker.dispatch", move |_| {
        *count.lock().unwrap() += 1;
        Err("plugin worker limit reached: 16".to_string())
    });
    l.h.reconcile().unwrap();
    l.h.fire_timer("mwan_probe_tick").unwrap();
    assert_eq!(*tried.lock().unwrap(), 2);
    let delay = l.fake.timer("mwan_probe_tick").unwrap()["delay_ms"].as_u64().unwrap();
    assert!((14_000..=15_000).contains(&delay), "{delay}");
    l.h.fire_timer("mwan_probe_tick").unwrap();
    assert_eq!(*tried.lock().unwrap(), 2, "not before the next check is due");
    Clocks::pass(15_000);
    l.h.fire_timer("mwan_probe_tick").unwrap();
    assert_eq!(*tried.lock().unwrap(), 4);

    // The checks are to come less often meanwhile: the line that waited for
    // another try is not due, and the timer does not spin.
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    l.check(true);
    Clocks::pass(15_000);
    l.fake.adapter("worker.dispatch", |_| Err("plugin worker limit reached: 16".to_string()));
    l.h.fire_timer("mwan_probe_tick").unwrap();
    l.fake.edit_record("settings", "default", |settings| settings["probe_interval_seconds"] = json!(300));
    l.h.apply_resource("settings").unwrap();
    Clocks::pass(15_000);
    l.h.fire_timer("mwan_probe_tick").unwrap();
    let delay = l.fake.timer("mwan_probe_tick").unwrap()["delay_ms"].as_u64().unwrap();
    assert!((260_000..=270_000).contains(&delay), "{delay}");
}

/// A line that is checked every few seconds must not keep the disk busy:
/// each commit is a write and an fsync.
#[test]
fn checks_that_change_nothing_store_nothing() {
    const STORES: [&str; 5] = ["kv.set", "kv.delete", "resources.set", "resources.delete", "resources.transaction"];
    let _clocks = Clocks;
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    l.check(true);
    assert_eq!(l.stored()["wans"][0]["health"]["state"], "up");
    let round = |l: &mut Lines, ok: bool| {
        l.fake.clear_calls();
        Clocks::pass(15_000);
        l.check(ok);
        let names = l.fake.call_names();
        assert!(!names.iter().any(|name| name == "timer.setInterval"), "the look at the maps would never come");
        assert!(l.fake.timer("mwan_probe_tick").is_some());
        STORES.iter().map(|store| names.iter().filter(|name| name == store).count()).sum::<usize>()
    };
    for _ in 0..5 {
        assert_eq!(round(&mut l, true), 0);
    }
    let health = l.summary()["wans"][0]["health"].clone();
    assert_eq!((health["total_probes"].clone(), health["last_rtt_ms"].clone()), (json!(6), json!(5)), "the page has the numbers");
    assert!(l.fake.timer("mwan_map_check").is_some());

    // The first failure may be a lost packet, the second one is the end.
    assert_eq!(round(&mut l, false), 0);
    assert!(round(&mut l, false) > 0);
    assert_eq!((l.stored()["wans"][0]["healthy"].clone(), l.evicted().len()), (json!(false), 2));
    assert_eq!(round(&mut l, false), 0);

    // Another instance knows which lines are down, also without the numbers.
    l.h.restart().unwrap();
    let wans = l.summary()["wans"].clone();
    assert_eq!((wans[0]["health"]["state"].clone(), wans[1]["role"].clone()), (json!("down"), json!("down")));
    assert!(l.evicted().is_empty());
}

#[test]
fn an_update_goes_on_with_the_numbers_of_the_checks() {
    let _clocks = Clocks;
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    for ok in [true, true, true, false] {
        l.check(ok);
        Clocks::pass(15_000);
    }
    let Outcome::Value(state) = l.h.run(MsgKind::Event, "onUpgradeSnapshot", json!({})).unwrap() else { panic!("no state") };
    let before = l.summary()["wans"][0]["health"].clone();
    assert_eq!((before["total_probes"].clone(), before["consecutive_fail"].clone()), (json!(4), json!(1)));
    let mut next = Harness::<MultiWanPlugin>::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), l.fake.clone());
    next.run(MsgKind::Event, "onUpgradeRestore", json!({"upgrade": {"state": state}})).unwrap();
    assert_eq!(next.query("status", json!({}))["wans"][0]["health"], before);
}

/// Whoever answers a check over HTTP writes a part of its error, and the
/// host's JSON has six bytes for a `<`.
#[test]
fn errors_of_checks_leave_room_for_the_status() {
    let _clocks = Clocks;
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    // Stored by an earlier version.
    let old = json!({"at": 1, "kind": "failover", "wan": "wan1", "detail": "<".repeat(560)});
    l.fake.call_builtin("kv.set", &[json!("mwan_events"), json!(vec![old; 50])]).unwrap();
    let answer_len = |l: &mut Lines| {
        let text = l.h.query("status", json!({})).to_string();
        text.len() + 5 * text.matches('<').count()
    };
    assert!(answer_len(&mut l) < 32 * 1024);

    let failing = Arc::new(Mutex::new(false));
    let fails = failing.clone();
    l.fake.adapter("net.icmp.ping", move |_| match *fails.lock().unwrap() {
        true => Err(format!("moved to {}", "<\u{7}ü".repeat(400))),
        false => Ok(json!({"received": 1, "rtt_avg_us": 5000})),
    });
    for round in 0..60 {
        *failing.lock().unwrap() = round % 2 == 0;
        for _ in 0..3 {
            l.h.fire_timer("mwan_probe_tick").unwrap();
            let jobs = l.dispatched();
            for (_, job) in &jobs {
                run_check(&mut l.h, job);
            }
            Clocks::pass(15_000);
        }
    }
    assert!(answer_len(&mut l) < 32 * 1024);
    let status = l.h.query("status", json!({}));
    let events = js::array(&status["events"]);
    assert!(events.len() > 20 && events[0]["kind"] == "recovery", "{} events", events.len());
    let failover = events.iter().find(|event| event["kind"] == "failover").map(|event| js::text(&event["detail"])).unwrap();
    assert!(failover.contains("moved to <") && failover.ends_with("…)"), "{failover}");
}

/// Both workers end before the plugin gets to either of them.
#[test]
fn results_that_come_together_all_count() {
    let _clocks = Clocks;
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    l.fake.adapter("net.icmp.ping", |_| Ok(json!({"received": 1, "rtt_avg_us": 5000})));
    l.h.fire_timer("mwan_probe_tick").unwrap();
    let jobs = l.dispatched();
    for (_, job) in &jobs {
        l.h.run(MsgKind::Event, "onProbeRun", json!({"payload": job})).unwrap();
    }
    for (_, job) in &jobs {
        l.h.fire_timer(&format!("mwan_probe_done_{}", job["slot"])).unwrap();
    }
    let wans = l.summary()["wans"].clone();
    assert_eq!((wans[0]["health"]["state"].clone(), wans[1]["health"]["state"].clone()), (json!("up"), json!("up")));
}

impl Lines {
    /// One round of checks with a result for each line.
    fn round(&mut self, ok: [bool; 2]) {
        Clocks::pass(15_000);
        self.h.fire_timer("mwan_probe_tick").unwrap();
        let mut jobs = self.dispatched();
        jobs.sort_by_key(|(_, job)| job["wan"].to_string());
        assert_eq!(jobs.len(), 2);
        for ((_, job), ok) in jobs.iter().zip(ok) {
            self.fake.adapter("net.icmp.ping", move |_| Ok(json!({"sent": 1, "received": u64::from(ok), "lost": u64::from(!ok), "rtt_avg_us": 5000})));
            run_check(&mut self.h, job);
        }
    }

    fn states(&mut self) -> Vec<String> {
        js::array(&self.summary()["wans"]).iter().map(|wan| js::text(&wan["health"]["state"])).collect()
    }
}

/// The state of one line is stored with what the other one's counts were at
/// that moment. They are no failures of the next day.
#[test]
fn counts_of_an_earlier_day_take_no_line_down() {
    let _clocks = Clocks;
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    for ok in [[true, true], [false, false], [false, true]] {
        l.round(ok);
    }
    assert_eq!(l.states(), ["down", "up"]);
    l.h.restart().unwrap();
    l.round([false, false]);
    assert_eq!(l.states(), ["down", "up"], "one lost packet");
    l.round([false, false]);
    assert_eq!(l.states(), ["down", "down"]);
}

/// The host starts a new instance for the next timer alone when the one
/// before ended with another plugin of its process.
#[test]
fn an_instance_started_by_a_timer_looks_after_the_maps() {
    let _clocks = Clocks;
    for timer in ["mwan_map_check", "mwan_probe_tick"] {
        let mut l = Lines::new();
        l.h.reconcile().unwrap();
        l.round([true, true]);
        let maps = l.ebpf.lock().unwrap().maps.clone();
        assert!(!maps.is_empty());
        l.h = Harness::<MultiWanPlugin>::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), l.fake.clone());
        l.ebpf.lock().unwrap().maps.clear();
        if timer == "mwan_map_check" {
            l.h.fire_timer(timer).unwrap();
        } else {
            l.round([true, true]);
        }
        assert_eq!(l.ebpf.lock().unwrap().maps.keys().collect::<Vec<_>>(), maps.keys().collect::<Vec<_>>(), "{timer}");
    }
}

/// A disk that is full for a moment.
#[test]
fn a_state_that_could_not_be_stored_is_stored_with_the_next_check() {
    let _clocks = Clocks;
    let mut l = Lines::new();
    l.h.reconcile().unwrap();
    l.round([true, true]);
    l.fake.adapter("kv.set", |_| Err("database or disk is full".to_string()));
    let err = l.h.action("force_state", json!({"wan": "wan1", "mode": "down"})).unwrap_err().to_string();
    assert!(err.contains("disk is full"), "{err}");
    l.round([false, true]);
    l.round([false, true]);
    let wans = l.summary()["wans"].clone();
    assert_eq!((wans[0]["health"]["state"].clone(), wans[0]["health"]["override_mode"].clone()), (json!("down"), json!("auto")), "refused, and down all the same");
    let fake = l.fake.clone();
    l.fake.adapter("kv.set", move |args| fake.call_builtin("kv.set", args));
    l.round([false, true]);
    l.h.restart().unwrap();
    assert_eq!(l.states(), ["down", "up"]);
}
