//! Handler tests against the fake host. `net.qdisc.*` is modelled on the
//! host's rules (docs/PLUGIN.md "Interface queues"): every interface has a root
//! qdisc, the kernel's default until the plugin replaces it; a root
//! someone else set is refused; delete only touches the plugin's own.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use veer_plugin::testing::{FakeHost, Harness};
use veer_plugin::MsgKind;

use super::*;
use crate::config::{AckFilter, Line, Link};
use crate::plan::{build, lan_bandwidths, options_match, PPPOE_UPLOAD_OVERHEAD_ADJUST};

#[derive(Default)]
struct World {
    /// Interface -> its root qdisc as `net.qdisc.list` reports it.
    qdiscs: BTreeMap<String, Value>,
    /// WAN Core status records by id (the record, with `data`).
    wan: BTreeMap<String, Value>,
    /// LAN Core status records.
    lan: Vec<Value>,
    wan_core: bool,
    lan_core: bool,
    /// The kernel has no sch_cake.
    no_cake: bool,
    /// The host knows cake's `veer_nat`; the kernel cannot do it.
    veer_nat: bool,
    no_classifier: bool,
    /// The host's `net.qdisc` has fq; the kernel has none.
    fq: bool,
    no_fq: bool,
    /// Links as `net.link.list` reports them.
    links: Vec<Value>,
    engine_order: Vec<&'static str>,
}

type Shared = Arc<Mutex<World>>;

fn default_root(interface: &str) -> Value {
    json!({"namespace": "host", "interface": interface, "ifindex": 1, "kind": "noqueue", "handle": "0:", "owned": false})
}

fn fixture() -> (Harness<Qos>, Shared) {
    let fake = FakeHost::new();
    let world: Shared = Arc::new(Mutex::new(World { wan_core: true, lan_core: true, engine_order: vec!["tc"], ..Default::default() }));
    for name in ["eth0", "eth1", "br-lan", "br-guest"] {
        world.lock().unwrap().qdiscs.insert(name.into(), default_root(name));
    }
    let w = world.clone();
    fake.adapter("net.qdisc.list", move |args| {
        let with_stats = js::is_true(g(&args[0], "stats"));
        let items: Vec<Value> = w
            .lock()
            .unwrap()
            .qdiscs
            .values()
            .map(|item| {
                let mut item = item.clone();
                if with_stats {
                    item["stats"] = json!({"bytes": 1000, "packets": 10, "drops": 1, "overlimits": 0, "requeues": 0, "backlog_bytes": 0, "backlog_packets": 0,
                        "cake": {"capacity_estimate_bps": 0, "memory_used": 0, "memory_limit": 0, "tins": [{"sent_bytes": 1000, "avg_delay_us": 300, "peak_delay_us": 900}]}});
                }
                item
            })
            .collect();
        Ok(json!({"items": items}))
    });
    let w = world.clone();
    fake.adapter("net.qdisc.replace", move |args| {
        let request = &args[0];
        let interface = js::text(g(request, "interface"));
        let mut world = w.lock().unwrap();
        let kind = js::text(g(request, "kind"));
        if kind == "fq" && !world.fq {
            return Err("net.qdisc.replace: unsupported qdisc kind \"fq\" (supported: cake)".into());
        }
        if kind == "fq" && world.no_fq {
            return Err("net.qdisc.replace: the kernel has no fq qdisc (module sch_fq is not available)".into());
        }
        if kind == "cake" && world.no_cake {
            return Err("net.qdisc.replace: the kernel has no cake qdisc (module sch_cake is not available)".into());
        }
        match &request["options"]["veer_nat"] {
            Value::Null => {}
            _ if !world.veer_nat => return Err("net.qdisc.replace: unsupported cake option \"veer_nat\"".into()),
            on if *on == true && world.no_classifier => return Err("net.qdisc.replace: cake veer_nat: attach the classifier: no such file or directory".into()),
            _ => {}
        }
        let Some(item) = world.qdiscs.get_mut(&interface) else {
            return Err(format!("net.qdisc.replace: link {interface} not found"));
        };
        if !js::is_true(g(item, "owned")) && js::text(g(item, "handle")) != "0:" {
            return Err(format!("net.qdisc.replace: {interface} has a root qdisc {} {} that this plugin did not set; refusing to replace it", js::text(g(item, "kind")), js::text(g(item, "handle"))));
        }
        *item = json!({"namespace": "host", "interface": interface, "ifindex": 1, "kind": kind, "handle": "8001:", "owned": true, "options": request["options"]});
        Ok(item.clone())
    });
    let w = world.clone();
    fake.adapter("net.qdisc.delete", move |args| {
        let interface = js::text(g(&args[0], "interface"));
        let mut world = w.lock().unwrap();
        match world.qdiscs.get_mut(&interface) {
            Some(item) if js::is_true(g(item, "owned")) => {
                *item = default_root(&interface);
                Ok(json!(true))
            }
            _ => Ok(json!(false)),
        }
    });
    let w = world.clone();
    fake.adapter("plugins.services.resolve", move |args| {
        let service = js::text(g(&args[0], "service"));
        let world = w.lock().unwrap();
        let (up, plugin) = if service == "wan.adapter" { (world.wan_core, "wan_core") } else { (world.lan_core, "lan_core") };
        if !up {
            return Err(format!("plugins.services.resolve: no authorized provider satisfies service {service} ^1.0.0"));
        }
        Ok(json!({"plugin_id": plugin, "service": {"id": service, "resources": ["profiles", "status"]}}))
    });
    let w = world.clone();
    fake.adapter("plugins.resources.get", move |args| {
        assert_eq!((js::text(&args[0]), js::text(&args[1])), ("wan_core".to_string(), "status".to_string()));
        Ok(w.lock().unwrap().wan.get(&js::text(&args[2])).cloned().unwrap_or(Value::Null))
    });
    let w = world.clone();
    fake.adapter("plugins.resources.list", move |args| {
        assert_eq!(js::text(&args[1]), "status");
        let world = w.lock().unwrap();
        Ok(Value::Array(if js::text(&args[0]) == "wan_core" { world.wan.values().cloned().collect() } else { world.lan.clone() }))
    });
    let w = world.clone();
    fake.adapter("net.link.list", move |_| Ok(Value::Array(w.lock().unwrap().links.clone())));
    let w = world.clone();
    fake.adapter("plugin.host", move |_| {
        let world = w.lock().unwrap();
        let features: Vec<&str> = [(world.veer_nat, VEER_NAT_FEATURE), (world.fq, FQ_FEATURE)].into_iter().filter(|(has, _)| *has).map(|(_, name)| name).collect();
        Ok(json!({"os": "linux", "kernel_engine_order": world.engine_order, "features": [], "available_features": features}))
    });
    let h = Harness::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), fake);
    (h, world)
}

fn wan(world: &Shared, id: &str, usable: bool, real_interface: &str, driver: &str) {
    let record = json!({"key": id, "enabled": true, "data": {"wan_id": id, "usable": usable, "real_interface": real_interface, "driver": driver, "state": if usable { "up" } else { "down" }}});
    world.lock().unwrap().wan.insert(id.into(), record);
}

fn lan(world: &Shared, id: &str, bridge: &str) {
    world.lock().unwrap().lan.push(json!({"key": id, "enabled": true, "data": {"phase": "applied", "lan_id": id, "bridge": bridge}}));
}

/// Writes the settings and delivers the apply the host would run.
fn write(h: &mut Harness<Qos>, data: Value) -> Result<Outcome> {
    h.fake.put_record("settings", RECORD_KEY, data, true);
    let records = Value::Array(h.fake.records("settings"));
    let ctx = json!({"kind": "resource_apply", "resource": {"id": "settings", "runtime_update": "runtime_apply"}, "records": records});
    h.run(MsgKind::ResourceApply, "onResourceApply", ctx)
}

fn status(h: &Harness<Qos>) -> Value {
    h.fake.data("status", RECORD_KEY)
}

fn root(world: &Shared, interface: &str) -> Value {
    world.lock().unwrap().qdiscs[interface].clone()
}

fn line(upload: u64, download: u64) -> Value {
    json!({"wan": "wan", "upload_kbps": upload, "download_kbps": download})
}

/// The typical home setup: a PPPoE WAN on eth0 and one LAN on br-lan.
fn home() -> (Harness<Qos>, Shared) {
    let (h, world) = fixture();
    wan(&world, "wan", true, "eth0", "pppoe");
    lan(&world, "lan", "br-lan");
    (h, world)
}

fn plain_line(upload: u64, download: u64, link: Link) -> Line {
    Line { wan: "wan".into(), interface: String::new(), upload_kbps: upload, download_kbps: download, link, overhead: None, mpu: None, link_layer: None, ack_filter: AckFilter::Auto }
}

fn up(interface: &str, driver: &str) -> LineView {
    LineView { usable: true, interface: interface.into(), driver: driver.into(), reason: String::new() }
}

fn present(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| name.to_string()).collect()
}

// ---- options ----------------------------------------------------------

#[test]
fn each_line_type_sets_its_overhead_mpu_and_link_layer() {
    let cases = [
        (Link::Ethernet, "", json!([38, 84, "none", false])),
        (Link::Pppoe, "", json!([46, 84, "none", false])),
        (Link::Docsis, "", json!([18, 64, "none", false])),
        (Link::Vdsl2, "", json!([22, 0, "ptm", false])),
        (Link::Vdsl2Pppoe, "", json!([30, 0, "ptm", false])),
        (Link::AdslPppoe, "", json!([40, 0, "atm", false])),
        (Link::Raw, "", json!([0, 0, "none", true])),
        // Veer's own PPPoE: the frames on the interface carry the PPPoE
        // header, cake counts its 8 bytes itself (measured, DESIGN.md 3.7).
        (Link::Auto, "pppoe", json!([38, 84, "none", false])),
        (Link::Pppoe, "pppoe", json!([38, 84, "none", false])),
        (Link::Vdsl2Pppoe, "pppoe", json!([22, 0, "ptm", false])),
        (Link::Raw, "pppoe", json!([0, 0, "none", true])),
        (Link::Auto, "dhcp", json!([38, 84, "none", false])),
        (Link::Auto, "", json!([38, 84, "none", false])),
    ];
    for (link, driver, want) in cases {
        let settings = Settings { enabled: true, lines: vec![plain_line(19_000, 0, link)], ..Default::default() };
        let plan = build(&settings, &[up("eth0", driver)], &[], &present(&["eth0"]), HostView::default());
        let o = &plan.shapers[0].options;
        assert_eq!(json!([o["overhead"], o["mpu"], o["link_layer"], o["raw"]]), want, "{link:?} {driver:?}");
        let resolved = if link == Link::Auto { if driver == "pppoe" { "pppoe" } else { "ethernet" } } else { link.as_str() };
        assert_eq!(plan.entries[0].link, resolved);
    }
    // custom: the line's own values; a preset takes the line's values over its own.
    let mut custom = plain_line(19_000, 0, Link::Custom);
    custom.overhead = Some(-4);
    custom.mpu = Some(64);
    custom.link_layer = Some("atm");
    let plan = build(&Settings { enabled: true, lines: vec![custom], ..Default::default() }, &[up("eth0", "")], &[], &present(&["eth0"]), HostView::default());
    let o = &plan.shapers[0].options;
    assert_eq!(json!([o["overhead"], o["mpu"], o["link_layer"], o["raw"]]), json!([-4, 64, "atm", false]));
    let mut tuned = plain_line(19_000, 0, Link::Ethernet);
    tuned.overhead = Some(42);
    let plan = build(&Settings { enabled: true, lines: vec![tuned], ..Default::default() }, &[up("eth0", "")], &[], &present(&["eth0"]), HostView::default());
    assert_eq!(json!([plan.shapers[0].options["overhead"], plan.shapers[0].options["mpu"]]), json!([42, 84]));
    // The line's own overhead counts from the IP packet too.
    let mut tuned = plain_line(19_000, 0, Link::Custom);
    tuned.overhead = Some(44);
    let plan = build(&Settings { enabled: true, lines: vec![tuned], ..Default::default() }, &[up("eth0", "pppoe")], &[], &present(&["eth0"]), HostView::default());
    assert_eq!(plan.shapers[0].options["overhead"], 44 + PPPOE_UPLOAD_OVERHEAD_ADJUST);
    assert_eq!(PPPOE_UPLOAD_OVERHEAD_ADJUST, -8);
}

#[test]
fn upload_and_download_get_the_decided_cake_settings() {
    let settings = Settings { enabled: true, lines: vec![plain_line(19_000, 95_000, Link::Auto)], ..Default::default() };
    let lans = [Lan { id: "lan".into(), bridge: "br-lan".into() }];
    let plan = build(&settings, &[up("eth0", "pppoe")], &lans, &present(&["eth0", "br-lan"]), HostView::default());
    assert_eq!(plan.shapers.len(), 2);
    let upload = &plan.shapers[0].options;
    assert_eq!(plan.shapers[0].interface, "eth0");
    assert_eq!(json!([upload["bandwidth_bps"], upload["diffserv"], upload["flow_mode"], upload["nat"], upload["ingress"]]), json!([19_000_000, "diffserv3", "triple-isolate", false, false]));
    let download = &plan.shapers[1].options;
    assert_eq!(plan.shapers[1].interface, "br-lan");
    assert_eq!(
        json!([download["bandwidth_bps"], download["diffserv"], download["flow_mode"], download["ingress"], download["ack_filter"]]),
        json!([95_000_000, "besteffort", "dual-dsthost", true, "off"])
    );
    // The download uses the line's compensation, without the upload's PPPoE adjustment.
    assert_eq!(json!([download["overhead"], download["mpu"], download["raw"]]), json!([46, 84, false]));
    assert_eq!(json!([upload["overhead"], upload["mpu"], upload["raw"]]), json!([38, 84, false]));
    // Every option net.qdisc.list reports is there, so a replace sets the whole state.
    assert_eq!(upload.as_object().unwrap().len(), 16);
    assert!(options_match(upload, upload));
    let mut listed = upload.clone();
    listed["rtt_us"] = json!(50_000);
    assert!(!options_match(&listed, upload));
}

#[test]
fn the_ack_filter_follows_the_line_asymmetry_unless_forced() {
    let ack = |upload: u64, download: u64, mode: AckFilter| {
        let mut line = plain_line(upload, download, Link::Ethernet);
        line.ack_filter = mode;
        let plan = build(&Settings { enabled: true, lines: vec![line], ..Default::default() }, &[up("eth0", "")], &[], &present(&["eth0"]), HostView::default());
        js::text(&plan.shapers[0].options["ack_filter"])
    };
    assert_eq!(ack(19_000, 95_000, AckFilter::Auto), "off", "5 times");
    assert_eq!(ack(10_000, 100_000, AckFilter::Auto), "on", "10 times");
    assert_eq!(ack(5_000, 300_000, AckFilter::Auto), "on");
    assert_eq!(ack(5_000, 0, AckFilter::Auto), "off", "no download rate");
    assert_eq!(ack(19_000, 95_000, AckFilter::On), "on");
    assert_eq!(ack(5_000, 300_000, AckFilter::Off), "off");
}

#[test]
fn lans_split_the_download_by_their_shares() {
    let lans = |ids: &[&str]| ids.iter().map(|id| Lan { id: id.to_string(), bridge: format!("br-{id}") }).collect::<Vec<_>>();
    let shares = |pairs: &[(&str, u64)]| pairs.iter().map(|(id, share)| (id.to_string(), *share)).collect::<BTreeMap<_, _>>();
    assert_eq!(lan_bandwidths(&lans(&["lan"]), &shares(&[]), 95_000), [95_000]);
    assert_eq!(lan_bandwidths(&lans(&["lan"]), &shares(&[("lan", 50)]), 95_000), [47_500]);
    assert_eq!(lan_bandwidths(&lans(&["guest", "lan"]), &shares(&[("guest", 20)]), 100_000), [20_000, 80_000]);
    assert_eq!(lan_bandwidths(&lans(&["a", "b", "c"]), &shares(&[]), 90_000), [29_970, 29_970, 29_970]);
    // A share for a LAN that does not exist takes nothing from the others.
    assert_eq!(lan_bandwidths(&lans(&["a", "b"]), &shares(&[("gone", 60)]), 100_000), [50_000, 50_000]);
    // Nothing left: the smallest rate.
    assert_eq!(lan_bandwidths(&lans(&["a", "b"]), &shares(&[("a", 100)]), 100_000), [100_000, 100]);

    let settings = Settings { enabled: true, lines: vec![plain_line(0, 100_000, Link::Ethernet)], lan_shares: shares(&[("a", 100)]), ..Default::default() };
    let plan = build(&settings, &[up("eth0", "")], &lans(&["a", "b"]), &present(&["eth0", "br-a", "br-b"]), HostView::default());
    assert_eq!(plan.warnings.iter().map(|w| w.code).collect::<Vec<_>>(), ["lan_shares"]);
    assert_eq!(plan.shapers.iter().map(|s| s.options["bandwidth_bps"].clone()).collect::<Vec<_>>(), [json!(100_000_000), json!(100_000)]);
}

#[test]
fn usable_lines_sum_their_download_and_lines_on_one_interface_share_an_upload_shaper() {
    let mut second = plain_line(5_000, 50_000, Link::Ethernet);
    second.wan = "wan2".into();
    let lines = vec![plain_line(19_000, 95_000, Link::Pppoe), second.clone()];
    let settings = Settings { enabled: true, lines: lines.clone(), ..Default::default() };
    let lans = [Lan { id: "lan".into(), bridge: "br-lan".into() }];
    // Two PPPoE sessions on one NIC: one upload shaper with both rates.
    let plan = build(&settings, &[up("eth0", "pppoe"), up("eth0", "pppoe")], &lans, &present(&["eth0", "br-lan"]), HostView::default());
    assert_eq!(plan.shapers.len(), 2);
    assert_eq!(plan.shapers[0].options["bandwidth_bps"], 24_000_000);
    assert_eq!(plan.entries[0].lines, ["wan", "wan2"]);
    assert_eq!(plan.entries[0].message, "shared by lines wan, wan2");
    assert_eq!(plan.entries[0].to_json()["line"], "wan");
    assert_eq!(plan.shapers[1].options["bandwidth_bps"], 145_000_000);
    // Separate interfaces: separate shapers; a line that is down gives no download.
    let down = LineView { usable: false, reason: "WAN wan2 is not usable".into(), ..Default::default() };
    let plan = build(&settings, &[up("eth0", "pppoe"), down], &lans, &present(&["eth0", "eth1", "br-lan"]), HostView::default());
    assert_eq!(plan.shapers.iter().map(|s| (s.interface.as_str(), s.options["bandwidth_bps"].as_u64().unwrap())).collect::<Vec<_>>(), [("eth0", 19_000_000), ("br-lan", 95_000_000)]);
    assert_eq!((plan.entries[0].state, plan.entries[0].message.as_str()), ("waiting", "WAN wan2 is not usable"));
    let plan = build(&settings, &[up("eth0", "pppoe"), up("eth1", "dhcp")], &lans, &present(&["eth0", "eth1", "br-lan"]), HostView::default());
    assert_eq!(plan.shapers.iter().map(|s| s.interface.as_str()).collect::<Vec<_>>(), ["eth0", "eth1", "br-lan"]);
}

#[test]
fn the_xdp_engine_is_warned_about() {
    let settings = Settings { enabled: true, ..Default::default() };
    let plan = build(&settings, &[], &[], &present(&[]), HostView { xdp: true, ..Default::default() });
    assert_eq!(plan.warnings[0].code, "xdp_engine");
    assert!(build(&settings, &[], &[], &present(&[]), HostView::default()).warnings.is_empty());
}

// ---- settings ---------------------------------------------------------

#[test]
fn settings_are_checked_field_by_field() {
    let refused = |data: Value| Settings::from_record(&data).unwrap_err().to_string();
    assert_eq!(Settings::from_record(&Value::Null).unwrap(), Settings::default());
    let ok = Settings::from_record(&json!({"enabled": true, "lines": [{"wan": "wan", "interface": null, "upload_kbps": 19000, "download_kbps": 95000,
        "link": "auto", "overhead": null, "mpu": null, "link_layer": null, "ack_filter": "auto"}], "lan_shares": {"lan": 100}}))
    .unwrap();
    assert_eq!(ok.lines[0], Line { download_kbps: 95_000, ..plain_line(19_000, 95_000, Link::Auto) });
    assert_eq!(refused(json!({"enabled": true, "speed": 1})), "settings: unknown field \"speed\"");
    assert_eq!(refused(json!({"lines": [{"wan": "wan", "upload": 1}]})), "lines[0]: unknown field \"upload\"");
    assert_eq!(refused(json!({"lines": [{"upload_kbps": 1000}]})), "lines[0]: give wan (a WAN Core line) or interface");
    assert_eq!(refused(json!({"lines": [{"wan": "wan", "interface": "eth0"}]})), "lines[0]: give wan or interface, not both");
    assert_eq!(refused(json!({"lines": [line(99, 0)]})), "lines[0].upload_kbps must be 0 (not shaped) or a whole number from 100 to 10000000 (kbit/s)");
    assert_eq!(refused(json!({"lines": [line(0, 10_000_001)]})), "lines[0].download_kbps must be 0 (not shaped) or a whole number from 100 to 10000000 (kbit/s)");
    assert_eq!(refused(json!({"lines": [{"wan": "wan", "link": "fiber"}]})).split(',').next().unwrap(), "lines[0].link must be one of auto");
    assert_eq!(refused(json!({"lines": [{"wan": "wan", "overhead": 300}]})), "lines[0].overhead must be a whole number from -64 to 256, or null");
    assert_eq!(refused(json!({"lines": [{"wan": "wan", "link_layer": "dsl"}]})), "lines[0].link_layer must be none, atm or ptm, not \"dsl\"");
    assert_eq!(refused(json!({"lines": [{"wan": "wan", "link": "raw", "overhead": 8}]})), "lines[0]: link raw counts packets as the kernel sees them and takes no overhead, mpu or link_layer");
    assert_eq!(refused(json!({"lines": [{"wan": "wan", "ack_filter": "yes"}]})), "lines[0].ack_filter must be auto, on or off, not \"yes\"");
    assert_eq!(refused(json!({"lines": [line(1000, 0), line(2000, 0)]})), "lines[1]: wan is already lines[0]");
    assert_eq!(refused(json!({"lines": [{"interface": "a very long interface"}]})), "lines[0].interface contains invalid characters or exceeds 15 bytes");
    assert_eq!(refused(json!({"lan_shares": {"lan": 70, "guest": 40}})), "lan_shares add up to 110%, more than 100%");
    assert_eq!(refused(json!({"lan_shares": {"lan": 101}})), "lan_shares.lan must be a whole number of percent from 0 to 100");
    assert_eq!(refused(json!({"enabled": "yes"})), "enabled must be true or false");
    assert_eq!(refused(json!({"lines": (0..9).map(|i| json!({"interface": format!("eth{i}")})).collect::<Vec<_>>()})), "at most 8 lines");
}

#[test]
fn the_manifest_schema_matches_the_settings_fields_and_grants_what_the_plugin_calls() {
    let manifest: Value = include_str!("../plugin.json").parse().unwrap();
    let resources = js::array(&manifest["control"]["register"]["resources"]);
    let schema = &resources.iter().find(|r| r["id"] == "settings").unwrap()["schema"];
    let mut top: Vec<&String> = schema["properties"].as_object().unwrap().keys().collect();
    top.sort();
    assert_eq!(top, ["enabled", "lan_shares", "lines", "pace_limits"]);
    let mut line_fields: Vec<&String> = schema["properties"]["lines"]["items"]["properties"].as_object().unwrap().keys().collect();
    line_fields.sort();
    assert_eq!(line_fields, ["ack_filter", "download_kbps", "interface", "link", "link_layer", "mpu", "overhead", "upload_kbps", "wan"]);
    assert_eq!(schema["properties"]["lines"]["maxItems"], config::MAX_LINES);
    // A rate the plugin would refuse is refused by the schema first, before
    // the host stores the record.
    for field in ["upload_kbps", "download_kbps"] {
        let rate = &schema["properties"]["lines"]["items"]["properties"][field];
        assert_eq!(rate["anyOf"], json!([{"const": 0}, {"minimum": config::MIN_KBPS, "maximum": config::MAX_KBPS}]), "{field}");
    }
    let features = js::array(&manifest["compatibility"]["features"]);
    assert!(features.contains(&json!("control.resource_schema.v1")));
    assert!(features.contains(&json!("control.typed_services.v1")));
    assert_eq!(manifest["control"]["worker"], "shared");
    assert_eq!(manifest["control"]["net_access"][0]["operations"], json!(["link.read", "qdisc.read", "qdisc.write"]));
    let access: Vec<(Value, Value)> = js::array(&manifest["control"]["resource_access"]).iter().map(|a| (a["plugin"].clone(), a["resource"].clone())).collect();
    assert_eq!(access, [(json!("wan_core"), json!("status")), (json!("lan_core"), json!("status"))]);
}

// ---- reconcile --------------------------------------------------------

#[test]
fn without_settings_nothing_is_shaped_and_the_status_says_disabled() {
    let (mut h, world) = home();
    h.reconcile().unwrap();
    assert_eq!(status(&h), json!({"enabled": false, "interfaces": [], "warnings": []}));
    assert!(h.fake.calls_to("net.qdisc.replace").is_empty());
    assert_eq!(root(&world, "eth0")["kind"], "noqueue");
    assert!(h.fake.timers().is_empty());
}

#[test]
fn enabling_shapes_the_upload_on_the_wan_interface_and_the_download_on_the_bridge() {
    let (mut h, world) = home();
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    assert_eq!(root(&world, "eth0")["options"]["bandwidth_bps"], 19_000_000);
    assert_eq!(root(&world, "br-lan")["options"]["bandwidth_bps"], 95_000_000);
    assert_eq!(root(&world, "br-guest")["kind"], "noqueue");
    assert_eq!(
        status(&h),
        json!({"enabled": true, "warnings": [], "interfaces": [
            {"interface": "eth0", "role": "upload", "line": "wan", "lines": ["wan"], "state": "active", "bandwidth_kbps": 19000, "link": "pppoe", "message": ""},
            {"interface": "br-lan", "role": "download", "lan": "lan", "state": "active", "bandwidth_kbps": 95000, "link": "pppoe", "message": ""}
        ]})
    );
}

#[test]
fn the_same_values_are_not_sent_again_and_a_change_replaces_in_place() {
    let (mut h, world) = home();
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    assert_eq!(h.fake.calls_to("net.qdisc.replace").len(), 2);
    h.fake.clear_calls();
    h.reconcile().unwrap();
    assert!(h.fake.calls_to("net.qdisc.replace").is_empty());
    assert!(h.fake.calls_to("net.qdisc.delete").is_empty());
    assert!(h.fake.calls_to("resources.set").is_empty(), "an unchanged status is not written");

    write(&mut h, json!({"enabled": true, "lines": [line(20_000, 95_000)]})).unwrap();
    let replaced = h.fake.calls_to("net.qdisc.replace");
    assert_eq!(replaced.len(), 1, "only the upload changed");
    assert_eq!(replaced[0][0]["interface"], "eth0");
    assert_eq!(root(&world, "eth0")["options"]["bandwidth_bps"], 20_000_000);
}

#[test]
fn a_shaper_no_longer_wanted_is_removed() {
    let (mut h, world) = home();
    lan(&world, "guest", "br-guest");
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)], "lan_shares": {"lan": 80}})).unwrap();
    assert_eq!(root(&world, "br-lan")["options"]["bandwidth_bps"], 76_000_000);
    assert_eq!(root(&world, "br-guest")["options"]["bandwidth_bps"], 19_000_000);
    // No download rate: both bridges go back to their default.
    h.fake.clear_calls();
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 0)]})).unwrap();
    let deleted: Vec<Value> = h.fake.calls_to("net.qdisc.delete").iter().map(|args| args[0]["interface"].clone()).collect();
    assert_eq!(deleted, [json!("br-guest"), json!("br-lan")]);
    assert_eq!(root(&world, "br-lan")["kind"], "noqueue");
    assert_eq!(root(&world, "eth0")["kind"], "cake");
    assert_eq!(status(&h)["interfaces"].as_array().unwrap().len(), 1);
}

#[test]
fn a_wan_that_goes_down_takes_its_shapers_away_until_it_is_back() {
    let (mut h, world) = home();
    let mut second = line(5_000, 50_000);
    second["wan"] = json!("wan2");
    wan(&world, "wan2", true, "eth1", "dhcp");
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000), second]})).unwrap();
    assert_eq!(root(&world, "br-lan")["options"]["bandwidth_bps"], 145_000_000);

    wan(&world, "wan2", false, "eth1", "dhcp");
    h.emit("resource.changed", json!({"plugin_id": "wan_core", "resource_id": "status", "operation": "update", "key": "wan2"})).unwrap();
    assert_eq!(h.fake.timer(EVENT_TIMER).unwrap()["delay_ms"], 250);
    h.fire_timer(EVENT_TIMER).unwrap();
    assert_eq!(root(&world, "eth1")["kind"], "noqueue");
    assert_eq!(root(&world, "br-lan")["options"]["bandwidth_bps"], 95_000_000, "the download is recomputed from the usable line");
    let entries = js::array(&status(&h)["interfaces"]);
    let waiting = entries.iter().find(|entry| entry["line"] == "wan2").unwrap();
    assert_eq!((waiting["state"].clone(), waiting["message"].clone(), waiting["interface"].clone()), (json!("waiting"), json!("WAN wan2 is not usable (state down)"), json!("eth1")));

    wan(&world, "wan2", true, "eth1", "dhcp");
    h.emit("resource.changed", json!({"plugin_id": "wan_core", "resource_id": "status", "operation": "update", "key": "wan2"})).unwrap();
    h.fire_timer(EVENT_TIMER).unwrap();
    assert_eq!(root(&world, "eth1")["options"]["bandwidth_bps"], 5_000_000);
    assert_eq!(root(&world, "br-lan")["options"]["bandwidth_bps"], 145_000_000);
}

#[test]
fn without_wan_core_or_lan_core_lines_wait_and_nothing_fails() {
    let (mut h, world) = home();
    world.lock().unwrap().wan_core = false;
    world.lock().unwrap().lan_core = false;
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000), {"interface": "eth1", "upload_kbps": 8000, "download_kbps": 40000}]})).unwrap();
    let entries = js::array(&status(&h)["interfaces"]);
    assert_eq!(entries.len(), 2, "no LAN: no download shaper; {entries:?}");
    assert_eq!(entries[0]["state"], "waiting");
    assert!(js::text(&entries[0]["message"]).starts_with("WAN Core is not available: "), "{}", entries[0]);
    assert_eq!((entries[1]["interface"].clone(), entries[1]["state"].clone(), entries[1]["link"].clone()), (json!("eth1"), json!("active"), json!("ethernet")));
    assert_eq!(root(&world, "eth1")["options"]["bandwidth_bps"], 8_000_000);
}

#[test]
fn an_interface_line_waits_for_its_interface() {
    let (mut h, world) = fixture();
    write(&mut h, json!({"enabled": true, "lines": [{"interface": "eth9", "upload_kbps": 8000}]})).unwrap();
    assert_eq!(status(&h)["interfaces"][0]["state"], "waiting");
    assert_eq!(status(&h)["interfaces"][0]["message"], "interface eth9 does not exist");
    world.lock().unwrap().qdiscs.insert("eth9".into(), default_root("eth9"));
    h.emit("net.link", json!({"operation": "update", "name": "eth9"})).unwrap();
    h.fire_timer(EVENT_TIMER).unwrap();
    assert_eq!(status(&h)["interfaces"][0]["state"], "active");
}

#[test]
fn a_root_qdisc_someone_else_set_and_a_kernel_without_cake_are_reported() {
    let (mut h, world) = home();
    world.lock().unwrap().qdiscs.insert("eth0".into(), json!({"interface": "eth0", "kind": "fq_codel", "handle": "8001:", "owned": false}));
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    let entries = js::array(&status(&h)["interfaces"]);
    assert_eq!(entries[0]["state"], "conflict");
    assert_eq!(entries[0]["message"], "net.qdisc.replace: eth0 has a root qdisc fq_codel 8001: that this plugin did not set; refusing to replace it");
    assert_eq!(entries[1]["state"], "active", "the bridge is shaped anyway");
    assert_eq!(root(&world, "eth0")["kind"], "fq_codel");

    // Only the slow retry is armed, no event timer.
    assert!(h.fake.timer(EVENT_TIMER).is_none());
    assert_eq!(h.fake.timer(RETRY_TIMER).unwrap()["delay_ms"], 30_000);

    let (mut h, world) = home();
    world.lock().unwrap().no_cake = true;
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    let states: Vec<Value> = js::array(&status(&h)["interfaces"]).iter().map(|entry| entry["state"].clone()).collect();
    assert_eq!(states, [json!("unsupported"), json!("unsupported")]);
}

/// With a host that can tell the devices behind the NAT apart, the upload is
/// shared between devices; without one the option is not sent.
#[test]
fn the_upload_is_shared_between_devices_where_the_host_can() {
    let (mut h, world) = home();
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    let options = |world: &Shared, interface: &str| root(world, interface)["options"].clone();
    assert_eq!(options(&world, "eth0")["flow_mode"], "triple-isolate");
    assert!(options(&world, "eth0")["veer_nat"].is_null() && options(&world, "br-lan")["veer_nat"].is_null());

    // The daemon was updated: the next reconcile moves the upload over.
    world.lock().unwrap().veer_nat = true;
    h.reconcile().unwrap();
    assert_eq!(json!([options(&world, "eth0")["flow_mode"], options(&world, "eth0")["veer_nat"]]), json!(["dual-srchost", true]));
    assert_eq!(json!([options(&world, "br-lan")["flow_mode"], options(&world, "br-lan")["veer_nat"]]), json!(["dual-dsthost", false]));
    assert_eq!(status(&h)["warnings"], json!([]));
    h.fake.clear_calls();
    h.reconcile().unwrap();
    assert!(h.fake.calls_to("net.qdisc.replace").is_empty());
}

/// A kernel that cannot hold the classifier: the lines are shaped all the
/// same, shared between connections, with a notice and no retry timer.
#[test]
fn a_kernel_without_the_classifier_shapes_per_flow() {
    let (mut h, world) = home();
    wan(&world, "wan2", true, "eth1", "dhcp");
    world.lock().unwrap().veer_nat = true;
    world.lock().unwrap().no_classifier = true;
    let lines = json!([line(19_000, 95_000), {"wan": "wan2", "upload_kbps": 8000, "download_kbps": 0}]);
    write(&mut h, json!({"enabled": true, "lines": lines})).unwrap();
    for interface in ["eth0", "eth1"] {
        let options = root(&world, interface)["options"].clone();
        assert_eq!(json!([options["flow_mode"], options["veer_nat"]]), json!(["triple-isolate", false]), "{interface}");
    }
    assert!(js::array(&status(&h)["interfaces"]).iter().all(|entry| entry["state"] == "active"), "{}", status(&h));
    assert_eq!(status(&h)["warnings"], json!([{"code": "upload_per_flow", "message": "net.qdisc.replace: cake veer_nat: attach the classifier: no such file or directory"}]));
    assert!(h.fake.timers().is_empty());
    // Asked once, not at every reconcile.
    assert_eq!(h.fake.calls_to("net.qdisc.replace").len(), 4);
    h.fake.clear_calls();
    h.reconcile().unwrap();
    assert!(h.fake.calls_to("net.qdisc.replace").is_empty());
    assert_eq!(status(&h)["warnings"][0]["code"], "upload_per_flow");

    // Saving again tries again.
    world.lock().unwrap().no_classifier = false;
    write(&mut h, json!({"enabled": true, "lines": lines})).unwrap();
    assert_eq!(root(&world, "eth1")["options"]["flow_mode"], "dual-srchost");
    assert_eq!(status(&h)["warnings"], json!([]));
}

#[test]
fn disabling_and_deactivating_remove_every_shaper_of_the_plugin() {
    let (mut h, world) = home();
    world.lock().unwrap().qdiscs.insert("eth1".into(), json!({"interface": "eth1", "kind": "fq_codel", "handle": "8001:", "owned": false}));
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    write(&mut h, json!({"enabled": false, "lines": [line(19_000, 95_000)]})).unwrap();
    assert_eq!(root(&world, "eth0")["kind"], "noqueue");
    assert_eq!(root(&world, "br-lan")["kind"], "noqueue");
    assert_eq!(root(&world, "eth1")["kind"], "fq_codel", "someone else's qdisc stays");
    assert_eq!(status(&h), json!({"enabled": false, "interfaces": [], "warnings": []}));

    // A disabled settings record counts as disabled.
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    h.fake.put_record("settings", RECORD_KEY, json!({"enabled": true, "lines": [line(19_000, 95_000)]}), false);
    h.reconcile().unwrap();
    assert_eq!(root(&world, "eth0")["kind"], "noqueue");

    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    h.emit("net.link", json!({"operation": "update", "name": "eth0"})).unwrap();
    h.deactivate().unwrap();
    assert!(h.fake.timers().is_empty());
    assert_eq!(root(&world, "eth0")["kind"], "noqueue");
    assert_eq!(root(&world, "br-lan")["kind"], "noqueue");
    assert_eq!(status(&h)["enabled"], false);
}

#[test]
fn invalid_settings_are_refused_and_what_is_in_force_stays() {
    let (mut h, world) = home();
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    let before = status(&h);
    let err = write(&mut h, json!({"enabled": true, "lines": [line(50, 95_000)]})).unwrap_err();
    assert!(err.to_string().starts_with("lines[0].upload_kbps must be"), "{err}");
    assert_eq!(status(&h), before);
    assert_eq!(root(&world, "eth0")["options"]["bandwidth_bps"], 19_000_000);
}

#[test]
fn the_xdp_engine_shows_as_a_warning_in_the_status() {
    let (mut h, world) = home();
    world.lock().unwrap().engine_order = vec!["xdp", "tc"];
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    assert_eq!(status(&h)["warnings"][0]["code"], "xdp_engine");
}

// ---- triggers ---------------------------------------------------------

#[test]
fn status_changes_of_other_plugins_and_link_events_on_named_interfaces_arm_one_reconcile() {
    let (mut h, world) = home();
    h.emit("resource.changed", json!({"plugin_id": "wan_core", "resource_id": "status", "operation": "update", "key": "wan"})).unwrap();
    assert!(h.fake.timer(EVENT_TIMER).is_none(), "nothing to do while disabled");

    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    h.emit("resource.changed", json!({"plugin_id": "qos", "resource_id": "status", "operation": "update", "key": "default"})).unwrap();
    h.emit("resource.changed", json!({"plugin_id": "lan_core", "resource_id": "profiles", "operation": "update", "key": "lan"})).unwrap();
    h.emit("net.link", json!({"operation": "update", "name": "veth9"})).unwrap();
    assert!(h.fake.timer(EVENT_TIMER).is_none(), "its own status, other resources and other links are not news");

    h.emit("net.link", json!({"operation": "update", "name": "br-lan"})).unwrap();
    assert_eq!(h.fake.timer(EVENT_TIMER).unwrap()["delay_ms"], 250);
    h.fake.edit_timer(EVENT_TIMER, |timer| timer["payload"] = json!({"first": true}));
    h.emit("resource.changed", json!({"plugin_id": "lan_core", "resource_id": "status", "operation": "update", "key": "lan"})).unwrap();
    assert_eq!(h.fake.timer(EVENT_TIMER).unwrap()["payload"], json!({"first": true}), "a burst arms the timer once");
    h.fake.clear_calls();
    h.fire_timer(EVENT_TIMER).unwrap();
    assert!(h.fake.calls_to("net.qdisc.replace").is_empty());

    // A bridge deleted and made again comes back with the default qdisc.
    world.lock().unwrap().qdiscs.insert("br-lan".into(), default_root("br-lan"));
    h.emit("net.link", json!({"operation": "update", "name": "br-lan"})).unwrap();
    h.fire_timer(EVENT_TIMER).unwrap();
    assert_eq!(root(&world, "br-lan")["options"]["bandwidth_bps"], 95_000_000);

    h.emit("net.link", json!({"operation": "resync", "reason": "overrun"})).unwrap();
    assert!(h.fake.timer(EVENT_TIMER).is_some());
}

// ---- pacing of the device limits ---------------------------------------

/// `home` with its links: the bridge has two ports, one a VLAN of eth3.
fn paced_home() -> (Harness<Qos>, Shared) {
    let (h, world) = home();
    {
        let mut world = world.lock().unwrap();
        world.fq = true;
        for name in ["eth2", "eth3", "eth3.7", "eth4"] {
            world.qdiscs.insert(name.into(), default_root(name));
        }
        world.links = vec![
            json!({"name": "eth0", "ifindex": 2, "kind": "device", "parent": "", "master_name": ""}),
            json!({"name": "br-lan", "ifindex": 9, "kind": "bridge", "parent": "", "master_name": ""}),
            json!({"name": "eth2", "ifindex": 4, "kind": "device", "parent": "", "master_name": "br-lan"}),
            json!({"name": "eth3", "ifindex": 5, "kind": "device", "parent": "", "master_name": ""}),
            json!({"name": "eth3.7", "ifindex": 6, "kind": "vlan", "parent": "eth3", "master_name": "br-lan"}),
            json!({"name": "eth4", "ifindex": 7, "kind": "device", "parent": "", "master_name": ""}),
        ];
    }
    (h, world)
}

/// Interface -> (ports, state) of the status's rows for the device limits.
fn paced(h: &Harness<Qos>) -> BTreeMap<String, (Vec<String>, String)> {
    js::array(&status(h)["interfaces"])
        .iter()
        .filter(|row| row["role"] == "pace")
        .map(|row| (js::text(&row["interface"]), (js::array(&row["ports"]).iter().map(js::text).collect(), js::text(&row["state"]))))
        .collect()
}

#[test]
fn pacing_puts_fq_on_every_port_the_limited_packets_leave_by() {
    let (mut h, world) = paced_home();
    write(&mut h, json!({"pace_limits": true})).unwrap();
    assert_eq!(status(&h)["enabled"], false, "nothing is shaped");
    let row = |ports: &[&str], state: &str| (ports.iter().map(|port| port.to_string()).collect::<Vec<_>>(), state.to_string());
    assert_eq!(paced(&h), BTreeMap::from([("br-lan".to_string(), row(&["eth2", "eth3"], "active")), ("eth0".to_string(), row(&["eth0"], "active"))]));
    for port in ["eth0", "eth2", "eth3"] {
        let root = root(&world, port);
        assert_eq!((&root["kind"], &root["options"]), (&json!("fq"), &plan::fq_options()), "{port}");
    }
    // Neither the bridge nor the VLAN queues anything itself.
    for other in ["br-lan", "eth3.7", "eth4", "eth1"] {
        assert_eq!(root(&world, other)["kind"], "noqueue", "{other}");
    }

    // Nothing changed: nothing is sent again.
    h.fake.clear_calls();
    h.reconcile().unwrap();
    assert!(h.fake.calls_to("net.qdisc.replace").is_empty() && h.fake.calls_to("net.qdisc.delete").is_empty());

    // A port that joins the bridge gets its own.
    h.emit("net.link", json!({"operation": "update", "name": "eth4", "master_index": 3})).unwrap();
    assert!(h.fake.timer(EVENT_TIMER).is_none(), "a port of another bridge");
    world.lock().unwrap().links[5]["master_name"] = json!("br-lan");
    h.emit("net.link", json!({"operation": "update", "name": "eth4", "master_index": 9})).unwrap();
    h.fire_timer(EVENT_TIMER).unwrap();
    assert_eq!(root(&world, "eth4")["kind"], "fq");

    // Off: everything goes back.
    write(&mut h, json!({"pace_limits": false})).unwrap();
    assert!(world.lock().unwrap().qdiscs.values().all(|item| item["kind"] == "noqueue"));
    assert_eq!(status(&h), json!({"enabled": false, "interfaces": [], "warnings": []}));
}

#[test]
fn pacing_and_shaping_share_the_interfaces() {
    let (mut h, world) = paced_home();
    write(&mut h, json!({"enabled": true, "pace_limits": true, "lines": [line(19_000, 95_000)]})).unwrap();
    // The upload shaper stays where it is; the download shaper sits on the
    // bridge and its ports hold the paced packets.
    assert_eq!((root(&world, "eth0")["kind"].clone(), root(&world, "br-lan")["kind"].clone(), root(&world, "eth2")["kind"].clone()), (json!("cake"), json!("cake"), json!("fq")));
    let rows = paced(&h);
    assert_eq!((rows["eth0"].1.as_str(), rows["br-lan"].1.as_str()), ("shaped", "active"));
    // Without the upload shaper the port paces.
    write(&mut h, json!({"enabled": true, "pace_limits": true, "lines": [line(0, 95_000)]})).unwrap();
    assert_eq!(root(&world, "eth0")["kind"], "fq");
    assert_eq!(paced(&h)["eth0"].1, "active");
}

#[test]
fn an_fq_that_is_there_already_stays_and_what_cannot_be_set_is_said() {
    let (mut h, world) = paced_home();
    {
        let mut world = world.lock().unwrap();
        // The distribution's default is fq; a card with several queues has
        // one on each; eth3 has something of the administrator's.
        world.qdiscs.get_mut("eth0").unwrap()["kind"] = json!("fq");
        let eth2 = world.qdiscs.get_mut("eth2").unwrap();
        (eth2["kind"], eth2["leaf"], eth2["handle"]) = (json!("mq"), json!("fq"), json!("1:"));
        let eth3 = world.qdiscs.get_mut("eth3").unwrap();
        (eth3["kind"], eth3["handle"]) = (json!("htb"), json!("1:"));
    }
    write(&mut h, json!({"pace_limits": true})).unwrap();
    let asked: Vec<Value> = h.fake.calls_to("net.qdisc.replace").iter().map(|args| args[0]["interface"].clone()).collect();
    assert_eq!(asked, [json!("eth3")]);
    assert_eq!((paced(&h)["eth0"].1.as_str(), paced(&h)["br-lan"].1.as_str()), ("active", "conflict"));
    assert_eq!(timer_names(&h), [RETRY_TIMER], "until the administrator's is gone");

    // A kernel without fq; a Veer without it, which no retry changes.
    world.lock().unwrap().qdiscs.insert("eth0".into(), default_root("eth0"));
    world.lock().unwrap().no_fq = true;
    h.reconcile().unwrap();
    assert_eq!(paced(&h)["eth0"].1, "unsupported");
    world.lock().unwrap().fq = false;
    h.reconcile().unwrap();
    assert_eq!(paced(&h)["eth0"].1, "unsupported");
    assert!(timer_names(&h).is_empty());
}

#[test]
fn no_timer_runs_while_idle() {
    let (mut h, _world) = home();
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    assert!(h.fake.timers().is_empty());
}

fn timer_names(h: &Harness<Qos>) -> Vec<String> {
    h.fake.timers().keys().cloned().collect()
}

#[test]
fn a_conflict_is_retried_every_30_s_until_the_foreign_root_is_gone() {
    let (mut h, world) = home();
    world.lock().unwrap().qdiscs.insert("eth0".into(), json!({"interface": "eth0", "kind": "fq_codel", "handle": "8001:", "owned": false}));
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    assert_eq!(status(&h)["interfaces"][0]["state"], "conflict");
    assert_eq!(timer_names(&h), [RETRY_TIMER]);
    assert_eq!(h.fake.timer(RETRY_TIMER).unwrap()["delay_ms"], RETRY_DELAY_MS);

    // Still there: the retry changes nothing, writes no status, sets nothing
    // in force again, and arms itself again.
    h.fake.clear_calls();
    h.fire_timer(RETRY_TIMER).unwrap();
    assert_eq!(timer_names(&h), [RETRY_TIMER]);
    assert!(h.fake.calls_to("resources.set").is_empty(), "an unchanged status is not written");
    let replaced: Vec<Value> = h.fake.calls_to("net.qdisc.replace").iter().map(|args| args[0]["interface"].clone()).collect();
    assert_eq!(replaced, [json!("eth0")], "only the shaper not in force is tried");

    // The administrator removes it: the next retry takes the interface over.
    world.lock().unwrap().qdiscs.insert("eth0".into(), default_root("eth0"));
    h.fire_timer(RETRY_TIMER).unwrap();
    assert_eq!(status(&h)["interfaces"][0]["state"], "active");
    assert_eq!(root(&world, "eth0")["options"]["bandwidth_bps"], 19_000_000);
    assert!(h.fake.timers().is_empty());
}

#[test]
fn a_kernel_without_cake_is_retried_until_the_module_is_there() {
    let (mut h, world) = home();
    world.lock().unwrap().no_cake = true;
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    assert_eq!(timer_names(&h), [RETRY_TIMER]);
    world.lock().unwrap().no_cake = false;
    h.fire_timer(RETRY_TIMER).unwrap();
    let states: Vec<Value> = js::array(&status(&h)["interfaces"]).iter().map(|entry| entry["state"].clone()).collect();
    assert_eq!(states, [json!("active"), json!("active")]);
    assert_eq!(root(&world, "br-lan")["kind"], "cake");
    assert!(h.fake.timers().is_empty());
}

#[test]
fn no_retry_while_everything_is_active_or_waiting_or_shaping_is_off() {
    // Waiting has its own triggers.
    let (mut h, world) = fixture();
    wan(&world, "wan", false, "eth0", "dhcp");
    lan(&world, "iot", "br-iot");
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    let states: Vec<Value> = js::array(&status(&h)["interfaces"]).iter().map(|entry| entry["state"].clone()).collect();
    assert_eq!(states, [json!("waiting"), json!("waiting")]);
    assert!(h.fake.timers().is_empty());

    // A conflict, then disabled: the retry goes.
    let (mut h, world) = home();
    world.lock().unwrap().qdiscs.insert("eth0".into(), json!({"interface": "eth0", "kind": "fq_codel", "handle": "8001:", "owned": false}));
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    assert_eq!(timer_names(&h), [RETRY_TIMER]);
    write(&mut h, json!({"enabled": false, "lines": [line(19_000, 95_000)]})).unwrap();
    assert!(h.fake.timers().is_empty());

    // A conflict, then deactivated: the retry goes.
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    assert_eq!(timer_names(&h), [RETRY_TIMER]);
    h.deactivate().unwrap();
    assert!(h.fake.timers().is_empty());

    // Settings that cannot work are no reason to retry: other settings
    // are what helps.
    let (mut h, world) = fixture();
    wan(&world, "wan", true, "br-lan", "dhcp");
    lan(&world, "lan", "br-lan");
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    let states: Vec<Value> = js::array(&status(&h)["interfaces"]).iter().map(|entry| entry["state"].clone()).collect();
    assert!(states.contains(&json!("error")), "{states:?}");
    assert!(h.fake.timers().is_empty());

    // A conflict that a settings change makes moot: the retry goes.
    let (mut h, world) = home();
    world.lock().unwrap().qdiscs.insert("eth0".into(), json!({"interface": "eth0", "kind": "fq_codel", "handle": "8001:", "owned": false}));
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    write(&mut h, json!({"enabled": true, "lines": [line(0, 95_000)]})).unwrap();
    assert_eq!(status(&h)["interfaces"][0]["state"], "active");
    assert!(h.fake.timers().is_empty());
}

// ---- stats ------------------------------------------------------------

#[test]
fn stats_report_the_counters_of_the_plugins_own_shapers() {
    let (mut h, world) = home();
    world.lock().unwrap().qdiscs.insert("eth1".into(), json!({"interface": "eth1", "kind": "fq_codel", "handle": "8001:", "owned": false}));
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    let reply = h.query("stats", json!({}));
    let names: Vec<Value> = js::array(&reply["interfaces"]).iter().map(|item| item["interface"].clone()).collect();
    assert_eq!(names, [json!("br-lan"), json!("eth0")]);
    assert_eq!(reply["interfaces"][0]["stats"]["cake"]["tins"][0]["avg_delay_us"], 300);
    assert_eq!(reply["interfaces"][0]["options"]["bandwidth_bps"], 95_000_000);
    assert_eq!(reply["status"], status(&h));
    assert!(reply["sampled_at_ms"].as_u64().unwrap() > 0);
    assert_eq!(h.fake.calls_to("net.qdisc.list").last().unwrap()[0], json!({"stats": true}));
}

#[test]
fn the_download_waits_for_a_bridge_that_does_not_exist_yet() {
    let (mut h, world) = fixture();
    wan(&world, "wan", true, "eth0", "dhcp");
    lan(&world, "iot", "br-iot");
    write(&mut h, json!({"enabled": true, "lines": [line(0, 50_000)]})).unwrap();
    let entry = status(&h)["interfaces"][0].clone();
    assert_eq!((entry["state"].clone(), entry["message"].clone(), entry["bandwidth_kbps"].clone()), (json!("waiting"), json!("bridge br-iot does not exist"), json!(50_000)));
}

#[test]
fn hardening_rejects_bad_ids_and_interfaces_disables_broken_records_and_retries_delete() {
    // Reject `.`, `..`, `:`, and control chars in IDs and interface names.
    for bad in [
        json!({"lines": [{"wan": "..", "upload_kbps": 1000}]}),
        json!({"lines": [{"interface": "eth:0", "upload_kbps": 1000}]}),
        json!({"lines": [{"interface": "..", "upload_kbps": 1000}]}),
        json!({"lines": [{"interface": "eth\x1b0", "upload_kbps": 1000}]}),
        json!({"lan_shares": {".": 50}}),
    ] {
        assert!(Settings::from_record(&bad).is_err(), "{bad}");
    }

    // Duplicate bridge warning in plan::build + safe handling of truncated views slice.
    let settings = Settings { enabled: true, lines: vec![plain_line(0, 100_000, Link::Ethernet)], ..Default::default() };
    let dup_lans = vec![Lan { id: "a".into(), bridge: "br0".into() }, Lan { id: "b".into(), bridge: "br0".into() }];
    let p = build(&settings, &[up("eth0", "")], &dup_lans, &present(&["eth0", "br0"]), HostView::default());
    assert!(p.warnings.iter().any(|w| w.code == "duplicate_bridge"));
    let empty_views_plan = build(&settings, &[], &dup_lans, &present(&["eth0", "br0"]), HostView::default());
    assert!(empty_views_plan.shapers.is_empty());

    // Disabling an invalid settings record still cleanly disables QoS and removes shapers.
    let (mut h, world) = home();
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    assert!(root(&world, "eth0")["owned"] == true);
    h.fake.put_record("settings", RECORD_KEY, json!({"enabled": true, "lines": "corrupted"}), false);
    h.reconcile().unwrap();
    assert_eq!(status(&h)["enabled"], false);
    assert_eq!(root(&world, "eth0")["owned"], false);

    // Failed qdisc delete arms RETRY_TIMER so orphaned shapers are retried.
    let (mut h, _world) = home();
    write(&mut h, json!({"enabled": true, "lines": [line(19_000, 95_000)]})).unwrap();
    h.fake.adapter("net.qdisc.delete", |_| Err("busy".into()));
    write(&mut h, json!({"enabled": false, "lines": []})).unwrap();
    assert_eq!(status(&h)["warnings"][0]["code"], "remove_failed");
    assert!(h.fake.timer(RETRY_TIMER).is_some());
}
