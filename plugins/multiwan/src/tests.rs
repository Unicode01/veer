//! Comprehensive unit tests for `plugins/multiwan`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use veer_plugin::js::{self, get as g};
use veer_plugin::testing::{FakeHost, Harness};
use veer_plugin::{json, MsgKind, Outcome, Value};

use crate::compile::{
    allocate_ring_counts, build_weighted_ring, compile, encode_choice_v1, encode_lpm_v4_key, encode_mac_key,
    u32_le_hex, LanLink, ResolvedWan, CHOICE_DIRECT, CHOICE_EGRESS, CHOICE_POOL, CONFIG_MAP, HOOK, OBJECT, RING_MAP,
};
use crate::config::{
    normalize_rule, normalize_settings, normalize_wan, parse_ipv4_cidr, parse_tcp_target, EGRESS_BLACKHOLE,
    RING_SLOTS,
};
use crate::probe::test_hooks::set_ping_mock;
use crate::probe::{build_icmp_echo_request, icmp_checksum, parse_icmp_echo_reply, ProbeOutcome, WanHealth};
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
        let name = args
            .first()
            .and_then(|v| v.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        for item in js::array(&links_get) {
            if item.get("name").and_then(Value::as_str) == Some(name) {
                return Ok(item);
            }
        }
        Err(format!("link {name} not found"))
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
        {"name": "lo", "index": 1, "kind": "loopback", "up": true},
        {"name": "eth0", "index": 2, "kind": "device", "up": true},
        {"name": "eth1", "index": 3, "kind": "device", "up": true},
        {"name": "eth2", "index": 4, "kind": "device", "up": true},
        {"name": "br-lan", "index": 10, "kind": "bridge", "up": true, "mac": "02:aa:bb:cc:dd:ee"},
        {"name": "lan1", "index": 11, "kind": "device", "up": true, "master_index": 10},
        {"name": "lan2", "index": 12, "kind": "device", "up": true, "master_index": 10}
    ])
}

#[test]
fn config_validation_rejects_invalid_inputs_and_normalizes_valid_ones() {
    // Settings validation
    assert!(normalize_settings(&json!({"enabled": true, "lan_interfaces": []})).is_err());
    assert!(normalize_settings(&json!({"sticky_mode": "random"})).is_err());
    assert!(normalize_settings(&json!({"fail_policy": "drop"})).is_err());
    assert!(normalize_settings(&json!({"probe_interval_seconds": 2})).is_err());
    assert!(normalize_settings(&json!({"unknown_key": 1})).is_err());

    let ok_settings = normalize_settings(&json!({
        "enabled": true,
        "lan_interfaces": ["br-lan", "br-lan"],
        "sticky_mode": "src_ip",
        "probe_rise": 2,
        "probe_fall": 3
    }))
    .unwrap();
    assert_eq!(ok_settings["lan_interfaces"], json!(["br-lan"]));

    // WAN validation & slot conflict
    let mut used = BTreeSet::new();
    let w1 = normalize_wan(
        "wan1",
        &json!({
            "interface": "eth0",
            "slot": 1,
            "weight": 30,
            "tier": 1,
            "probe_mode": "ping",
            "probe_targets": ["223.5.5.5", "1.1.1.1"]
        }),
        &used,
        None,
    )
    .unwrap();
    assert_eq!(w1["slot"], json!(1));
    used.insert(1);
    assert!(normalize_wan(
        "wan2",
        &json!({"interface": "eth1", "slot": 1, "probe_mode": "link"}),
        &used,
        None
    )
    .is_err());
    assert!(normalize_wan(
        "wan2",
        &json!({"interface": "eth1", "slot": 2, "probe_mode": "ping", "probe_targets": ["not-an-ip"]}),
        &used,
        None
    )
    .is_err());
    assert!(normalize_wan(
        "wan2",
        &json!({"interface": "eth1", "slot": 2, "probe_mode": "http", "probe_targets": ["https://user:pass@example.com"]}),
        &used,
        None
    )
    .is_err());
    let w_tcp = normalize_wan(
        "wan2",
        &json!({"interface": "eth1", "slot": 2, "probe_mode": "tcp", "probe_targets": ["1.1.1.1"], "probe_port": 443}),
        &used,
        None,
    )
    .unwrap();
    assert_eq!(w_tcp["probe_targets"], json!(["1.1.1.1:443"]));

    // CIDR & TCP parsing
    assert_eq!(parse_ipv4_cidr("192.168.1.55/24").unwrap().text, "192.168.1.0/24");
    assert_eq!(parse_ipv4_cidr("10.0.0.8").unwrap().text, "10.0.0.8/32");
    assert!(parse_ipv4_cidr("10.0.0.1/33").is_err());
    assert_eq!(parse_tcp_target("[2606:4700:4700::1111]:443", 80).unwrap().port, 443);

    // Rule validation
    let known: BTreeSet<String> = ["wan1".to_string(), "wan2".to_string()].into_iter().collect();
    assert!(normalize_rule(
        "r1",
        &json!({"match_type": "mac", "match_value": "ff:ff:ff:ff:ff:ff", "action": "wan", "target_wan": "wan1"}),
        &known
    )
    .is_err());
    assert!(normalize_rule(
        "r1",
        &json!({"match_type": "source_cidr", "match_value": "192.168.1.10", "action": "wan", "target_wan": "wan9"}),
        &known
    )
    .is_err());
    let r_ok = normalize_rule(
        "r1",
        &json!({"match_type": "mac", "match_value": "AA-BB-CC-DD-EE-02", "action": "wan", "target_wan": "wan1"}),
        &known
    )
    .unwrap();
    assert_eq!(r_ok["match_value"], json!("aa:bb:cc:dd:ee:02"));
}

#[test]
fn weighted_ring_exact_quotas_and_minimal_churn_on_failover() {
    let counts = allocate_ring_counts(&[(63001, 75), (63002, 25)]);
    assert_eq!(counts, vec![(63001, 192), (63002, 64)]);

    let ring_both = build_weighted_ring(&[(63001, 75), (63002, 25)], 0, None);
    assert_eq!(ring_both.iter().filter(|&&id| id == 63001).count(), 192);
    assert_eq!(ring_both.iter().filter(|&&id| id == 63002).count(), 64);

    // Simulate WAN2 failure while WAN1 and WAN3 (new equal sibling) share traffic:
    // every slot previously on WAN1 keeps WAN1 (zero disruption for healthy WAN1!).
    let ring_after = build_weighted_ring(&[(63001, 75), (63003, 25)], 0, Some(&ring_both));
    assert_eq!(ring_after.iter().filter(|&&id| id == 63001).count(), 192);
    assert_eq!(ring_after.iter().filter(|&&id| id == 63003).count(), 64);
    for (i, &old_id) in ring_both.iter().enumerate() {
        if old_id == 63001 {
            assert_eq!(ring_after[i], 63001, "healthy WAN1 slot {i} shifted unnecessarily");
        }
    }

    // All WANs down with blackhole policy fills ring with 63999.
    let ring_bh = build_weighted_ring(&[], EGRESS_BLACKHOLE as u32, Some(&ring_both));
    assert!(ring_bh.iter().all(|&id| id == EGRESS_BLACKHOLE as u32));
}

#[test]
fn icmp_echo_packet_checksum_and_reply_parsing() {
    let pkt = build_icmp_echo_request(false, 0x1234, 7, b"veermwan");
    assert_eq!(pkt[0], 8);
    assert_eq!(pkt[1], 0);
    // Verifying RFC 1071 checksum over packet including checksum must yield 0.
    assert_eq!(icmp_checksum(&pkt), 0);

    // Simulated DGRAM reply (type=0, kernel-assigned id, seq=7)
    let mut reply_dgram = pkt.clone();
    reply_dgram[0] = 0;
    reply_dgram[4] = 0x99;
    reply_dgram[5] = 0x88;
    assert!(parse_icmp_echo_reply(&reply_dgram, false, false, None, 7));
    assert!(!parse_icmp_echo_reply(&reply_dgram, false, false, None, 8));

    // Simulated RAW IPv4 reply (20-byte IP header + ICMP reply)
    let mut raw_reply = vec![0x45u8; 20];
    raw_reply.extend_from_slice(&pkt);
    raw_reply[20] = 0; // type=0 reply
    assert!(parse_icmp_echo_reply(&raw_reply, false, true, Some(0x1234), 7));
    assert!(!parse_icmp_echo_reply(&raw_reply, false, true, Some(0x9999), 7));

    // IPv6 ICMPv6 Echo Reply (type=129)
    let mut reply_v6 = build_icmp_echo_request(true, 0x0001, 42, b"veermwan");
    assert_eq!(reply_v6[0], 128);
    reply_v6[0] = 129;
    assert!(parse_icmp_echo_reply(&reply_v6, true, false, None, 42));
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
        error: "timeout".to_string(),
        checked_at: 1000,
    };
    assert_eq!(h.apply_outcome(&fail_out, 2, 3), None); // 1/3
    assert_eq!(h.apply_outcome(&fail_out, 2, 3), None); // 2/3
    assert_eq!(h.apply_outcome(&fail_out, 2, 3), Some(("unknown".to_string(), "down".to_string()))); // 3/3
    assert!(!h.effective_healthy(true));

    // Needs 2 consecutive successes (rise = 2) to recover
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
    // EWMA: 20 * 0.7 + 30 * 0.3 = 23.0
    assert_eq!(h.ewma_rtt_ms, Some(23.0));
}

#[test]
fn compile_bridge_ports_policy_rules_and_tier_failover() {
    let settings = normalize_settings(&json!({
        "enabled": true,
        "lan_interfaces": ["br-lan"],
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
        remark: String::new(),
    };
    let w3 = ResolvedWan {
        key: "wan3".to_string(),
        name: "Backup LTE".to_string(),
        enabled: true,
        interface: "eth2".to_string(),
        source_ip: String::new(),
        slot: 3,
        egress_id: 63003,
        weight: 10,
        tier: 2,
        healthy: true,
        remark: String::new(),
    };

    let known: BTreeSet<String> = ["wan1", "wan2", "wan3"].into_iter().map(String::from).collect();
    let rules = vec![
        (
            "r_dst".to_string(),
            normalize_rule(
                "r_dst",
                &json!({"match_type": "dest_cidr", "match_value": "10.0.0.0/8", "action": "direct"}),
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
        (
            "r_pool".to_string(),
            normalize_rule(
                "r_pool",
                &json!({"match_type": "source_cidr", "match_value": "192.168.10.0/24", "action": "pool", "pool_wans": ["wan2", "wan3"]}),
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

    let c1 = compile(&settings, &[w1.clone(), w2.clone(), w3.clone()], &rules, &BTreeMap::new(), &lookup);
    assert!(c1.active);
    assert_eq!(c1.active_tier, Some(1));
    assert_eq!(c1.active_wans, vec!["wan1".to_string(), "wan2".to_string()]);
    // Bridge expanded to member ports + router MAC recorded in mwan_ports!
    assert_eq!(c1.steer_interfaces, vec!["lan1".to_string(), "lan2".to_string()]);
    assert!(c1.policy_entries.contains_key(&("mwan_ports".to_string(), u32_le_hex(11))));
    assert!(c1.policy_entries.contains_key(&("mwan_ports".to_string(), u32_le_hex(12))));
    // Policy map entries encoded properly
    assert_eq!(
        c1.policy_entries.get(&("mwan_dst_v4".to_string(), encode_lpm_v4_key(8, [10, 0, 0, 0]))),
        Some(&encode_choice_v1(CHOICE_DIRECT, 0, 0))
    );
    assert_eq!(
        c1.policy_entries.get(&("mwan_macs".to_string(), encode_mac_key([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02]))),
        Some(&encode_choice_v1(CHOICE_EGRESS, 63002, 0))
    );
    assert_eq!(
        c1.policy_entries.get(&("mwan_src_v4".to_string(), encode_lpm_v4_key(24, [192, 168, 10, 0]))),
        Some(&encode_choice_v1(CHOICE_POOL, 0, 1))
    );
    // Pool 0 has 192 slots WAN1 and 64 slots WAN2 (30:10)
    assert_eq!(c1.pool0_shares.get("wan1"), Some(&192));
    assert_eq!(c1.pool0_shares.get("wan2"), Some(&64));
    assert_eq!(c1.pool0_shares.get("wan3"), None);

    // Fail BOTH Tier-1 WANs -> Tier-2 backup (wan3) takes over Pool 0 AND r_mac falls back to blackhole!
    let mut w1_down = w1;
    let mut w2_down = w2;
    w1_down.healthy = false;
    w2_down.healthy = false;
    let c2 = compile(&settings, &[w1_down, w2_down, w3], &rules, &c1.rings, &lookup);
    assert_eq!(c2.active_tier, Some(2));
    assert_eq!(c2.active_wans, vec!["wan3".to_string()]);
    assert_eq!(c2.pool0_shares.get("wan3"), Some(&RING_SLOTS));
    assert_eq!(
        c2.policy_entries.get(&("mwan_macs".to_string(), encode_mac_key([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02]))),
        Some(&encode_choice_v1(CHOICE_EGRESS, EGRESS_BLACKHOLE as u32, 0))
    );
}

#[test]
fn full_lifecycle_probe_failover_eviction_readonly_and_deactivate() {
    let ebpf = Arc::new(Mutex::new(MockEbpf {
        loaded: true,
        ..Default::default()
    }));
    let (fake, mut h) = setup_harness(default_links(), ebpf.clone());

    // Configure global settings + 2 Tier-1 WANs (ping + http) + 1 Tier-2 backup (tcp)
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
            "slot": 1,
            "weight": 20,
            "tier": 1,
            "probe_mode": "ping",
            "probe_targets": ["223.5.5.5"]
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

    // Verify egress_target_plans & hook_bindings published
    assert_eq!(fake.records("egress_target_plans").len(), 2);
    assert_eq!(fake.data("egress_target_plans", "wan1")["egress_id"], json!(63001));
    assert_eq!(fake.data("egress_target_plans", "wan2")["egress_id"], json!(63002));
    assert_eq!(fake.data("hook_bindings", HOOK)["interfaces"], json!(["lan1", "lan2"]));

    // Verify BPF maps populated with generation 1
    {
        let st = ebpf.lock().unwrap();
        assert!(st.maps.get(&(OBJECT.to_string(), CONFIG_MAP.to_string())).unwrap().contains_key(&u32_le_hex(0)));
        assert_eq!(st.maps.get(&(OBJECT.to_string(), RING_MAP.to_string())).unwrap().len(), RING_SLOTS);
    }

    // Read-only mode blocks write actions while allowing status/interfaces/events queries!
    let ro_status = h
        .run(
            MsgKind::Action,
            "onAction",
            json!({"action": {"id": "status"}, "payload": {}, "request": {"source": "api", "read_only": true}}),
        )
        .unwrap();
    match ro_status {
        Outcome::Value(v) => {
            assert_eq!(v["read_only"], json!(true));
            assert_eq!(v["flow_cache"], json!("new_flows"));
            assert_eq!(v["active_tier"], json!(1));
        }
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
        assert!(err.to_string().contains("read_only"), "action {blocked} was not blocked in read-only mode");
    }

    // Simulate 2 consecutive ping failures on wan1 -> failover to Tier-2 wan2 + flow eviction!
    set_ping_mock(Some(Box::new(|iface, _, _, _| {
        if iface == "eth0" {
            Err("timeout".to_string())
        } else {
            Ok(15)
        }
    })));
    fake.adapter("net.http.request", |_| Ok(json!({"status": 204, "elapsed_ms": 33})));

    for _ in 0..2 {
        let _ = h.action("probe_now", json!({"wan": "wan1"})).unwrap();
        let job = ebpf.lock().unwrap().dispatched.pop().unwrap();
        assert_eq!(job.1, "onProbeRun");
        h.run(MsgKind::Event, "onProbeRun", json!({"payload": job.2})).unwrap();
        h.fire_timer("mwan_probe_done").unwrap();
    }
    set_ping_mock(None);

    let after_fail = h.query("status", json!({}));
    assert_eq!(after_fail["active_tier"], json!(2));
    assert_eq!(after_fail["active_wans"], json!(["wan2"]));
    assert_eq!(ebpf.lock().unwrap().evictions, vec![json!({"egress_id": 63001})]);

    // Verify HTTP probe works on wan2
    let _ = h.action("probe_now", json!({"wan": "wan2"})).unwrap();
    let job_http = ebpf.lock().unwrap().dispatched.pop().unwrap();
    h.run(MsgKind::Event, "onProbeRun", json!({"payload": job_http.2})).unwrap();
    h.fire_timer("mwan_probe_done").unwrap();
    let st_http = h.query("status", json!({}));
    let wan2_row = js::array(g(&st_http, "wans")).into_iter().find(|r| r["key"] == "wan2").unwrap();
    assert_eq!(wan2_row["health"]["state"], json!("up"));
    assert_eq!(wan2_row["health"]["last_rtt_ms"], json!(33));

    // Simulate BPF map wipe (object reload -> generation 0) and verify mwan_map_check self-heals!
    ebpf.lock().unwrap().maps.clear();
    h.fire_timer("mwan_map_check").unwrap();
    assert!(
        ebpf.lock()
            .unwrap()
            .maps
            .get(&(OBJECT.to_string(), CONFIG_MAP.to_string()))
            .and_then(|m| m.get(&u32_le_hex(0)))
            .is_some(),
        "mwan_map_check did not repair wiped maps"
    );

    // Manual override drain & deactivate cleanup
    h.action("force_state", json!({"wan": "wan2", "mode": "down"})).unwrap();
    let drained = h.query("status", json!({}));
    assert_eq!(drained["active_wans"], json!([]));

    h.deactivate().unwrap();
    assert!(fake.records("egress_target_plans").is_empty());
    assert_eq!(fake.record("hook_bindings", HOOK).unwrap()["enabled"], json!(false));
    assert!(fake.timers().is_empty());
}

#[test]
fn tcp_probe_opens_and_closes_socket_cleanly() {
    let ebpf = Arc::new(Mutex::new(MockEbpf {
        loaded: true,
        ..Default::default()
    }));
    let (fake, mut h) = setup_harness(default_links(), ebpf.clone());

    let closed = Arc::new(Mutex::new(Vec::<String>::new()));
    fake.adapter("net.dns.lookup", |_| Ok(json!({"addresses": ["1.1.1.1"]})));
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
    h.run(MsgKind::Event, "onProbeRun", json!({"payload": job.2})).unwrap();
    h.fire_timer("mwan_probe_done").unwrap();

    assert_eq!(*closed.lock().unwrap(), vec!["sock-42".to_string()]);
    let st = h.query("status", json!({}));
    assert_eq!(st["wans"][0]["health"]["state"], json!("up"));
}

#[test]
fn multi_target_any_pass_wan_core_resolution_and_recovery_eviction() {
    let ebpf = Arc::new(Mutex::new(MockEbpf {
        loaded: true,
        ..Default::default()
    }));
    let (fake, mut h) = setup_harness(default_links(), ebpf.clone());

    fake.adapter("plugins.resources.list", |args| {
        if args.first().and_then(Value::as_str) == Some("wan_core") {
            Ok(json!([
                {"key": "primary", "data": {"local_interface": "eth0", "ipv4": "203.0.113.10"}}
            ]))
        } else {
            Ok(json!([]))
        }
    });

    fake.put_record(
        "settings",
        "default",
        json!({
            "enabled": true,
            "lan_interfaces": ["br-lan"],
            "evict_on_failover": true,
            "evict_on_recovery": true,
            "probe_rise": 1,
            "probe_fall": 1
        }),
        true,
    );
    // WAN1 resolved dynamically via wan_core/status without explicit interface!
    fake.put_record(
        "wans",
        "wan1",
        json!({
            "name": "Core WAN1",
            "wan_id": "primary",
            "slot": 1,
            "tier": 1,
            "weight": 10,
            "probe_mode": "ping",
            "probe_targets": ["198.51.100.1", "223.5.5.5"]
        }),
        true,
    );
    fake.put_record(
        "wans",
        "wan2",
        json!({
            "name": "Backup WAN2",
            "interface": "eth1",
            "slot": 2,
            "tier": 2,
            "weight": 10,
            "probe_mode": "link"
        }),
        true,
    );
    h.reconcile().unwrap();
    assert_eq!(fake.data("egress_target_plans", "wan1")["out_interface"], json!("eth0"));
    assert_eq!(fake.data("egress_target_plans", "wan1")["out_source_ip"], json!("203.0.113.10"));

    // Target 1 fails, target 2 succeeds -> ANY-pass keeps wan1 UP!
    set_ping_mock(Some(Box::new(|_, _, target, _| {
        if target == "198.51.100.1" {
            Err("timeout".to_string())
        } else {
            Ok(9)
        }
    })));
    let _ = h.action("probe_now", json!({"wan": "wan1"})).unwrap();
    let job = ebpf.lock().unwrap().dispatched.pop().unwrap();
    h.run(MsgKind::Event, "onProbeRun", json!({"payload": job.2})).unwrap();
    h.fire_timer("mwan_probe_done").unwrap();
    let st = h.query("status", json!({}));
    assert_eq!(st["active_tier"], json!(1));
    assert_eq!(st["wans"][0]["health"]["last_target"], json!("223.5.5.5"));

    // Fail both targets -> failover to tier 2 + evict wan1 (63001)
    set_ping_mock(Some(Box::new(|_, _, _, _| Err("timeout".to_string()))));
    let _ = h.action("probe_now", json!({"wan": "wan1"})).unwrap();
    let job2 = ebpf.lock().unwrap().dispatched.pop().unwrap();
    h.run(MsgKind::Event, "onProbeRun", json!({"payload": job2.2})).unwrap();
    h.fire_timer("mwan_probe_done").unwrap();
    assert_eq!(h.query("status", json!({}))["active_tier"], json!(2));

    // Recover wan1 -> evict_on_recovery evicts Tier-2 backup flows (63002)!
    set_ping_mock(Some(Box::new(|_, _, _, _| Ok(11))));
    let _ = h.action("probe_now", json!({"wan": "wan1"})).unwrap();
    let job3 = ebpf.lock().unwrap().dispatched.pop().unwrap();
    h.run(MsgKind::Event, "onProbeRun", json!({"payload": job3.2})).unwrap();
    h.fire_timer("mwan_probe_done").unwrap();
    set_ping_mock(None);

    assert_eq!(h.query("status", json!({}))["active_tier"], json!(1));
    assert_eq!(
        ebpf.lock().unwrap().evictions,
        vec![json!({"egress_id": 63001}), json!({"egress_id": 63002})]
    );

    // Upgrade snapshot & restore round-trip
    let snap = match h.run(MsgKind::UpgradeSnapshot, "onUpgradeSnapshot", json!({})).unwrap() {
        Outcome::Value(v) => v,
        _ => panic!("expected upgrade snapshot value"),
    };
    assert_eq!(snap["active"], json!(true));
    h.run(MsgKind::UpgradeRestore, "onUpgradeRestore", json!({"upgrade": {"state": snap}}))
        .unwrap();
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

    // Fix slot, then test duplicate policy routing rule rejection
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

    // Read-only mode blocks resource apply
    let ro = h
        .run(
            MsgKind::ResourceApply,
            "onResourceApply",
            json!({"resource": {"id": "rules"}, "request": {"read_only": true}}),
        )
        .unwrap_err();
    assert!(ro.to_string().contains("read_only"));
}
