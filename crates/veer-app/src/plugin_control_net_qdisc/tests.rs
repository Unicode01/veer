//! The cake option checks, the list maps and the `net.qdisc.*` host methods
//! against the recording admin of plugin_control_net/test_support.rs.

use std::sync::Arc;

use veer_gocompat::json::{self, GoValue};

use super::*;
use crate::db::test_support::{open_test_db, TestDb};
use crate::model::{LoadedPlugin, PluginControl, PluginNetAccess};
use crate::plugin_control_net::test_support::PluginControlNetAdminTest;
use crate::plugin_control_net::PluginControlNetLinkInfo;
use crate::plugin_resource_ownership::{plugin_owned_resource_cleanup_priority, restore_plugin_owned_resource};

// ---- options ----

fn object(text: &str) -> hv::Object {
    let value: GoValue = json::from_slice(text.as_bytes()).unwrap();
    hv::to_value(value).to_object().unwrap()
}

fn parse(text: &str) -> std::result::Result<CakeOptions, String> {
    parse_plugin_control_cake_options(Some(&object(text))).map(|o| o.kernel).map_err(|err| format!("{err:#}"))
}

#[test]
fn options_default_to_a_plain_cake() {
    let want = CakeOptions::default();
    assert_eq!(parse_plugin_control_cake_options(None).unwrap(), PluginControlCakeOptions { kernel: want, veer_nat: false });
    assert_eq!(parse("{}").unwrap(), want);
    // null is "not given".
    assert_eq!(parse(r#"{"bandwidth_bps": null, "raw": null}"#).unwrap(), want);
    assert_eq!(
        (want.base_rate, want.diffserv_mode, want.flow_mode, want.raw, want.rtt, want.target, want.memory, want.split_gso),
        (0, tc::CAKE_DIFFSERV_DIFFSERV3, tc::CAKE_FLOW_TRIPLE, true, 100_000, 5_000, 0, true)
    );
}

#[test]
fn options_set_every_field() {
    let o = parse(
        r#"{"bandwidth_bps": 20000007, "diffserv": "besteffort", "flow_mode": "dual-dsthost", "nat": true, "ack_filter": "aggressive",
            "overhead": 34, "mpu": 64, "link_layer": "ptm", "rtt_us": 50000, "memory_limit": 65536, "wash": true, "ingress": true,
            "split_gso": false, "autorate_ingress": true, "fwmark": 4294967295}"#,
    )
    .unwrap();
    assert_eq!(
        o,
        CakeOptions {
            base_rate: 2_500_000, // floored to bytes
            diffserv_mode: tc::CAKE_DIFFSERV_BESTEFFORT,
            atm_mode: tc::CAKE_ATM_PTM,
            flow_mode: tc::CAKE_FLOW_DUAL_DST,
            overhead: 34,
            raw: false, // an overhead turns compensation on
            rtt: 50_000,
            target: 2_500,
            autorate: true,
            memory: 65_536,
            nat: true,
            wash: true,
            mpu: 64,
            ingress: true,
            ack_filter: tc::CAKE_ACK_AGGRESSIVE,
            split_gso: false,
            fwmark: u32::MAX,
        }
    );
    // overhead 0 given: compensation on with no bytes added (tc `overhead 0`).
    assert!(!parse(r#"{"overhead": 0}"#).unwrap().raw);
    assert!(parse(r#"{"overhead": 0, "raw": true}"#).unwrap().raw);
    assert!(!parse(r#"{"raw": false}"#).unwrap().raw);
    assert_eq!(parse(r#"{"rtt_us": 1000}"#).unwrap().target, 50);
}

#[test]
fn options_bounds() {
    let ok = [
        r#"{"bandwidth_bps": 0}"#,
        r#"{"bandwidth_bps": 1000000000000}"#,
        r#"{"overhead": -64}"#,
        r#"{"overhead": 256}"#,
        r#"{"mpu": 0}"#,
        r#"{"mpu": 256}"#,
        r#"{"rtt_us": 1000}"#,
        r#"{"rtt_us": 1000000}"#,
        r#"{"memory_limit": 0}"#,
        r#"{"memory_limit": 65536}"#,
        r#"{"memory_limit": 268435456}"#,
        r#"{"fwmark": 0}"#,
        r#"{"fwmark": 4294967295}"#,
        r#"{"bandwidth_bps": 1e6}"#,
    ];
    for text in ok {
        assert!(parse(text).is_ok(), "{text}: {:?}", parse(text));
    }
    let refused = [
        (r#"{"bandwidth_bps": -1}"#, "option bandwidth_bps must be between 0 and 1000000000000, not -1"),
        (r#"{"bandwidth_bps": 1000000000001}"#, "option bandwidth_bps must be between 0 and 1000000000000, not 1000000000001"),
        (r#"{"overhead": -65}"#, "option overhead must be between -64 and 256, not -65"),
        (r#"{"overhead": 257}"#, "option overhead must be between -64 and 256, not 257"),
        (r#"{"mpu": -1}"#, "option mpu must be between 0 and 256, not -1"),
        (r#"{"mpu": 257}"#, "option mpu must be between 0 and 256, not 257"),
        (r#"{"rtt_us": 999}"#, "option rtt_us must be between 1000 and 1000000, not 999"),
        (r#"{"rtt_us": 1000001}"#, "option rtt_us must be between 1000 and 1000000, not 1000001"),
        (r#"{"memory_limit": 65535}"#, "option memory_limit must be 0 (automatic) or between 65536 and 268435456, not 65535"),
        (r#"{"memory_limit": 268435457}"#, "option memory_limit must be between 0 and 268435456, not 268435457"),
        (r#"{"fwmark": 4294967296}"#, "option fwmark must be between 0 and 4294967295, not 4294967296"),
        (r#"{"fwmark": -1}"#, "option fwmark must be between 0 and 4294967295, not -1"),
    ];
    for (text, want) in refused {
        assert_eq!(parse(text).unwrap_err(), want, "{text}");
    }
}

#[test]
fn options_refuse_unknown_names_and_wrong_types() {
    let refused = [
        (r#"{"bandwidth": 1}"#, r#"unsupported cake option "bandwidth""#),
        (r#"{"target_us": 1}"#, r#"unsupported cake option "target_us""#),
        (r#"{"bandwidth_bps": "20mbit"}"#, "option bandwidth_bps must be an integer"),
        (r#"{"bandwidth_bps": 1.5}"#, "option bandwidth_bps must be an integer"),
        (r#"{"overhead": true}"#, "option overhead must be an integer"),
        (r#"{"nat": 1}"#, "option nat must be a boolean"),
        (r#"{"raw": "yes"}"#, "option raw must be a boolean"),
        (r#"{"veer_nat": 1}"#, "option veer_nat must be a boolean"),
        (r#"{"diffserv": 3}"#, "option diffserv must be a string, one of diffserv3, diffserv4, diffserv8, besteffort, precedence"),
        (r#"{"diffserv": "diffserv5"}"#, r#"option diffserv must be one of diffserv3, diffserv4, diffserv8, besteffort, precedence, not "diffserv5""#),
        (
            r#"{"flow_mode": "triple"}"#,
            r#"option flow_mode must be one of flowblind, srchost, dsthost, hosts, flows, dual-srchost, dual-dsthost, triple-isolate, not "triple""#,
        ),
        (r#"{"ack_filter": true}"#, "option ack_filter must be a string, one of off, on, aggressive"),
        (r#"{"link_layer": "adsl"}"#, r#"option link_layer must be one of none, atm, ptm, not "adsl""#),
        (r#"{"raw": true, "overhead": 18}"#, "options raw and overhead exclude each other: raw needs overhead 0 or none"),
    ];
    for (text, want) in refused {
        assert_eq!(parse(text).unwrap_err(), want, "{text}");
    }
}

/// The options a list item shows set the same state when given back.
#[test]
fn options_map_round_trips() {
    let cases = [
        CakeOptions::default(),
        parse(r#"{"bandwidth_bps": 100000000, "overhead": -20, "flow_mode": "srchost", "nat": true, "rtt_us": 20000}"#).unwrap(),
        parse(r#"{"overhead": 0, "diffserv": "precedence", "ack_filter": "on", "link_layer": "atm", "memory_limit": 1048576}"#).unwrap(),
    ];
    for (o, veer_nat) in cases.into_iter().flat_map(|o| [(o, false), (o, true)]) {
        let GoValue::Object(map) = plugin_control_cake_options_map(&o, veer_nat) else { panic!("not a map") };
        assert_eq!(map.len(), CAKE_OPTION_NAMES.len());
        let text = String::from_utf8(json::marshal(&GoValue::Object(map)).unwrap()).unwrap();
        assert_eq!(parse_plugin_control_cake_options(Some(&object(&text))).unwrap(), PluginControlCakeOptions { kernel: o, veer_nat }, "{text}");
    }
}

#[test]
fn stats_map_converts_rates_to_bits() {
    let stats = QdiscStats { bytes: 10, packets: 2, qlen: 1, backlog: 100, drops: 3, requeues: 4, overlimits: 5 };
    let cake = CakeStats {
        capacity_estimate: 1000,
        memory_limit: 4_194_304,
        memory_used: 10,
        tins: vec![tc::CakeTinStats { threshold_rate: 125, sent_packets: 7, ..Default::default() }],
    };
    let text = String::from_utf8(json::marshal(&plugin_control_qdisc_stats_map(&stats, Some(&cake))).unwrap()).unwrap();
    assert_eq!(
        text,
        r#"{"backlog_bytes":100,"backlog_packets":1,"bytes":10,"cake":{"capacity_estimate_bps":8000,"memory_limit":4194304,"memory_used":10,"tins":[{"avg_delay_us":0,"backlog_bytes":0,"base_delay_us":0,"bulk_flows":0,"dropped_packets":0,"ecn_marked_packets":0,"peak_delay_us":0,"sent_bytes":0,"sent_packets":7,"sparse_flows":0,"threshold_rate_bps":1000,"unresponsive_flows":0}]},"drops":3,"overlimits":5,"packets":2,"requeues":4}"#
    );
}

// ---- host methods ----

fn host_with(admin: Arc<PluginControlNetAdminTest>, permissions: &[&str], net_access: Vec<PluginNetAccess>) -> (Arc<PluginControlHost>, TestDb) {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = "probe".into();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl {
        main: "control.js".into(),
        permissions: permissions.iter().map(|p| p.to_string()).collect(),
        net_access: net_access.into(),
        ..Default::default()
    }));
    let host = PluginControlHost::new_unbound(plugin);
    host.install().unwrap();
    let db = open_test_db();
    host.set_db(Some(db.db.clone()));
    host.state.lock().net_admin = Some(admin);
    (host, db)
}

fn access(interfaces: &[&str], operations: &[&str]) -> PluginNetAccess {
    PluginNetAccess {
        interfaces: interfaces.iter().map(|i| i.to_string()).collect(),
        operations: operations.iter().map(|o| o.to_string()).collect(),
        ..Default::default()
    }
}

fn call(host: &PluginControlHost, method: &str, args: &str) -> std::result::Result<String, String> {
    let args: GoValue = json::from_slice(args.as_bytes()).unwrap();
    let GoValue::Array(args) = args else { panic!("args must be an array") };
    match host.call_plugin_host_method(method, args) {
        Ok((_, true)) => Ok("undefined".into()),
        Ok((value, false)) => Ok(String::from_utf8(json::marshal(&value).unwrap()).unwrap()),
        Err(err) => Err(format!("{err:#}")),
    }
}

fn leases(db: &TestDb) -> Vec<(String, String, String)> {
    veer_store::get_plugin_owned_resources(&db.db, "")
        .unwrap()
        .into_iter()
        .map(|item| (item.plugin_id, item.resource_type, item.resource_key))
        .collect()
}

fn probe_leases(db: &TestDb) -> Vec<(String, String)> {
    veer_store::get_plugin_owned_resources(&db.db, "probe").unwrap().into_iter().map(|item| (item.resource_type, item.resource_key)).collect()
}

fn qdisc_calls(admin: &PluginControlNetAdminTest) -> Vec<String> {
    admin.calls().into_iter().filter(|call| call.starts_with("qdiscReplace") || call.starts_with("qdiscDelete")).collect()
}

fn writer() -> (Arc<PluginControlNetAdminTest>, Arc<PluginControlHost>, TestDb) {
    let admin = Arc::new(PluginControlNetAdminTest::default());
    let (host, db) = host_with(admin.clone(), &["net.admin"], vec![access(&["eth*", "veer*", "br*"], &["qdisc.read", "qdisc.write", "link.create"])]);
    (admin, host, db)
}

const CAKE_20M: &str = r#"[{"interface": "eth0", "kind": "cake", "options": {"bandwidth_bps": 20000000, "nat": true}}]"#;

#[test]
fn methods_check_arguments_permission_and_access() {
    let (admin, host, _db) = writer();
    let cases = [
        ("net.qdisc.replace", "[]", "request is required"),
        ("net.qdisc.replace", r#"[{"kind": "cake"}]"#, "net.qdisc.replace: interface is required"),
        ("net.qdisc.replace", r#"[{"interface": "eth0"}]"#, "net.qdisc.replace: kind is required"),
        ("net.qdisc.replace", r#"[{"interface": "eth0", "kind": "fq_codel"}]"#, r#"net.qdisc.replace: unsupported qdisc kind "fq_codel" (supported: cake, fq)"#),
        ("net.qdisc.replace", r#"[{"interface": "eth0", "kind": "cake", "options": [1]}]"#, "net.qdisc.replace: options must be an object"),
        ("net.qdisc.replace", r#"[{"interface": "eth0", "kind": "cake", "options": {"x": 1}}]"#, r#"net.qdisc.replace: unsupported cake option "x""#),
        ("net.qdisc.replace", r#"[{"interface": "wan0", "kind": "cake"}]"#, "net.qdisc.replace: net_access operation qdisc.write on interface wan0 is not declared"),
        ("net.qdisc.delete", r#"[{}]"#, "net.qdisc.delete: interface is required"),
        ("net.qdisc.delete", r#"[{"interface": "wan0"}]"#, "net.qdisc.delete: net_access operation qdisc.write on interface wan0 is not declared"),
        ("net.qdisc.list", r#"[{"interface": "wan0"}]"#, "net.qdisc.list: net_access operation qdisc.read on interface wan0 is not declared"),
        ("net.qdisc.list", r#"[{"stats": "yes"}]"#, "net.qdisc.list: stats must be a boolean"),
    ];
    for (method, args, want) in cases {
        assert_eq!(call(&host, method, args).unwrap_err(), want, "{method} {args}");
    }
    assert!(qdisc_calls(&admin).is_empty());

    // qdisc.read does not grant writes; net.admin is required.
    let reader = Arc::new(PluginControlNetAdminTest::default());
    let (host, _db) = host_with(reader.clone(), &["net.admin"], vec![access(&["eth*"], &["qdisc.read"])]);
    assert_eq!(call(&host, "net.qdisc.replace", CAKE_20M).unwrap_err(), "net.qdisc.replace: net_access operation qdisc.write on interface eth0 is not declared");
    assert!(call(&host, "net.qdisc.list", "[]").is_ok());
    let (host, _db) = host_with(reader.clone(), &[], vec![access(&["eth*"], &["qdisc.read", "qdisc.write"])]);
    assert!(call(&host, "net.qdisc.replace", CAKE_20M).unwrap_err().contains("permission"));
    assert!(call(&host, "net.qdisc.list", r#"[{"interface": "eth0"}]"#).unwrap_err().contains("permission"));
    let (host, _db) = host_with(reader.clone(), &["net.admin"], vec![access(&["eth*"], &["link.read"])]);
    assert_eq!(call(&host, "net.qdisc.list", "[]").unwrap_err(), "net.qdisc.list: net_access operation qdisc.read is not declared");
    assert!(qdisc_calls(&reader).is_empty());
}

/// fq: its own options, the lease as for cake; an `mq` of fqs counts as the
/// plugin's and lists what its queues have.
#[test]
fn fq_has_its_own_options_and_may_sit_under_an_mq() {
    let (admin, host, db) = writer();
    let replace = |options: &str| call(&host, "net.qdisc.replace", &format!(r#"[{{"interface": "eth0", "kind": "fq", "options": {options}}}]"#));
    let got = replace(r#"{"limit": 20000, "orphan_mask": 65535}"#).unwrap();
    assert!(got.contains(r#""kind":"fq""#) && got.contains(r#""options":{"flow_limit":100,"limit":20000,"orphan_mask":65535}"#) && got.contains(r#""owned":true"#), "{got}");
    assert_eq!(admin.qdisc_root("eth0").fq, Some(FqOptions { limit: 20000, orphan_mask: 65535, ..Default::default() }));
    for (options, want) in [
        (r#"{"bandwidth_bps": 1}"#, r#"net.qdisc.replace: unsupported fq option "bandwidth_bps""#),
        (r#"{"flow_limit": 0}"#, "net.qdisc.replace: option flow_limit must be between 1 and 1000000, not 0"),
        (r#"{"limit": "many"}"#, "net.qdisc.replace: option limit must be an integer"),
    ] {
        assert_eq!(replace(options).unwrap_err(), want);
    }

    // The kernel's own mq stays nobody's; the plugin's lists its queues.
    let mq = |handle: u32, leaf: &str| {
        let mut info = admin.qdisc_root("eth0");
        (info.kind, info.handle, info.leaf) = ("mq".into(), handle, leaf.into());
        admin.qdiscs.lock().unwrap().insert("eth0".into(), info);
    };
    mq(0x8002_0000, "fq");
    let listed = call(&host, "net.qdisc.list", r#"[{"interface": "eth0"}]"#).unwrap();
    assert!(listed.contains(r#""kind":"mq""#) && listed.contains(r#""leaf":"fq""#) && listed.contains(r#""limit":20000"#) && listed.contains(r#""owned":true"#), "{listed}");
    assert_eq!(call(&host, "net.qdisc.delete", r#"[{"interface": "eth0"}]"#).unwrap(), "true");
    assert!(probe_leases(&db).is_empty());
    mq(0, "fq_codel");
    let listed = call(&host, "net.qdisc.list", r#"[{"interface": "eth0"}]"#).unwrap();
    assert!(listed.contains(r#""leaf":"fq_codel""#) && !listed.contains("options") && listed.contains(r#""owned":false"#), "{listed}");
    // One somebody else made.
    mq(0x0001_0000, "fq");
    assert_eq!(replace("{}").unwrap_err(), "net.qdisc.replace: eth0 has a root qdisc mq 1: that this plugin did not set; refusing to replace it");
}

/// A default root is taken over: lease first, then the kernel; the result
/// is the root after the change.
#[test]
fn replace_takes_over_a_default_root() {
    let (admin, host, db) = writer();
    let got = call(&host, "net.qdisc.replace", CAKE_20M).unwrap();
    assert!(got.contains(r#""handle":"8001:""#) && got.contains(r#""kind":"cake""#) && got.contains(r#""owned":true"#), "{got}");
    assert!(got.contains(r#""bandwidth_bps":20000000"#) && got.contains(r#""nat":true"#) && !got.contains("stats"), "{got}");
    assert_eq!(qdisc_calls(&admin), ["qdiscReplace:eth0:cake"]);
    assert_eq!(probe_leases(&db), [("net.link.qdisc".to_string(), "eth0/qdisc".to_string())]);
    let lease = veer_store::get_plugin_owned_resources(&db.db, "probe").unwrap().remove(0);
    for part in [r#""property":"qdisc""#, r#""original":"default""#, r#""interface":"eth0""#, r#""original_ifindex":7"#] {
        assert!(lease.metadata_json.contains(part), "{}", lease.metadata_json);
    }
    // net.lease.list shows it like the other link leases.
    let listed = call(&host, "net.lease.list", "[]").unwrap();
    assert!(listed.contains("net.link.qdisc") && listed.contains("eth0/qdisc"), "{listed}");

    // Change: whole value, in place (same handle), the lease stays.
    let got = call(&host, "net.qdisc.replace", r#"[{"interface": "eth0", "kind": "cake", "options": {"flow_mode": "hosts"}}]"#).unwrap();
    assert!(got.contains(r#""handle":"8001:""#) && got.contains(r#""bandwidth_bps":0"#) && got.contains(r#""nat":false"#), "{got}");
    assert!(got.contains(r#""flow_mode":"hosts""#), "{got}");
    assert_eq!(admin.qdisc_root("eth0").cake.unwrap(), CakeOptions { flow_mode: tc::CAKE_FLOW_HOSTS, ..Default::default() });
    assert_eq!(probe_leases(&db).len(), 1);

    // Delete: true, the lease goes, the root is the default again.
    assert_eq!(call(&host, "net.qdisc.delete", r#"[{"interface": "eth0"}]"#).unwrap(), "true");
    assert!(admin.qdisc_root("eth0").is_default());
    assert!(probe_leases(&db).is_empty());
    assert_eq!(call(&host, "net.qdisc.delete", r#"[{"interface": "eth0"}]"#).unwrap(), "false");
    assert_eq!(qdisc_calls(&admin), ["qdiscReplace:eth0:cake", "qdiscReplace:eth0:cake", "qdiscDelete:eth0:80010000"]);
}

/// `veer_nat` is off unless given, reported like the others, and only for
/// the namespace Veer forwards in.
#[test]
fn replace_passes_veer_nat_to_the_kernel() {
    let (admin, host, _db) = writer();
    for (options, want) in [(r#"{"veer_nat": true}"#, true), ("{}", false)] {
        let got = call(&host, "net.qdisc.replace", &format!(r#"[{{"interface": "eth0", "kind": "cake", "options": {options}}}]"#)).unwrap();
        assert!(got.contains(&format!(r#""veer_nat":{want}"#)), "{got}");
        assert_eq!(admin.qdisc_root("eth0").veer_nat, want);
        let listed = call(&host, "net.qdisc.list", r#"[{"interface": "eth0"}]"#).unwrap();
        assert!(listed.contains(&format!(r#""veer_nat":{want}"#)), "{listed}");
    }
    let calls = qdisc_calls(&admin).len();
    assert_eq!(
        call(&host, "net.qdisc.replace", r#"[{"namespace": "veer-x", "interface": "eth0", "kind": "cake", "options": {"veer_nat": true}}]"#).unwrap_err(),
        "net.qdisc.replace: option veer_nat works only in the host namespace, where Veer forwards"
    );
    assert_eq!(qdisc_calls(&admin).len(), calls);
}

/// A root set outside the plugin is refused and left alone; delete leaves
/// it too.
#[test]
fn replace_refuses_a_foreign_root() {
    let (admin, host, db) = writer();
    admin.set_qdisc_root("eth0", "fq_codel", 0x8001_0000);
    assert_eq!(
        call(&host, "net.qdisc.replace", CAKE_20M).unwrap_err(),
        "net.qdisc.replace: eth0 has a root qdisc fq_codel 8001: that this plugin did not set; refusing to replace it"
    );
    // Not even a whitelisted kind: a cake someone else added.
    admin.set_qdisc_root("eth1", "cake", 0x0001_0000);
    assert_eq!(
        call(&host, "net.qdisc.replace", r#"[{"interface": "eth1", "kind": "cake"}]"#).unwrap_err(),
        "net.qdisc.replace: eth1 has a root qdisc cake 1: that this plugin did not set; refusing to replace it"
    );
    assert_eq!(call(&host, "net.qdisc.delete", r#"[{"interface": "eth1"}]"#).unwrap(), "false");
    assert!(qdisc_calls(&admin).is_empty());
    assert!(leases(&db).is_empty());
    assert_eq!(admin.qdisc_root("eth0").kind, "fq_codel");
    let listed = call(&host, "net.qdisc.list", r#"[{"interface": "eth1"}]"#).unwrap();
    assert!(listed.contains(r#""owned":false"#), "{listed}");
}

/// On a link the plugin created there is no lease and no check.
#[test]
fn replace_on_an_owned_link() {
    let (admin, host, db) = writer();
    call(&host, "net.link.ensureDummy", r#"[{"name": "veer9"}]"#).unwrap();
    admin.set_qdisc_root("veer9", "fq_codel", 0x8001_0000);
    let got = call(&host, "net.qdisc.replace", r#"[{"interface": "veer9", "kind": "cake"}]"#).unwrap();
    assert!(got.contains(r#""owned":true"#) && got.contains(r#""kind":"cake""#), "{got}");
    assert_eq!(probe_leases(&db), [("net.link".to_string(), "veer9".to_string())]);
    let listed = call(&host, "net.qdisc.list", r#"[{"interface": "veer9"}]"#).unwrap();
    assert!(listed.contains(r#""owned":true"#), "{listed}");
    assert_eq!(call(&host, "net.qdisc.delete", r#"[{"interface": "veer9"}]"#).unwrap(), "true");
    assert_eq!(probe_leases(&db), [("net.link".to_string(), "veer9".to_string())]);
}

/// A kernel failure after the claim removes the lease the call took, and
/// keeps one an earlier call took.
#[test]
fn kernel_failure_releases_the_new_lease() {
    let admin = Arc::new(PluginControlNetAdminTest {
        qdisc_replace_errors: [("eth0".to_string(), "the kernel has no cake qdisc (module sch_cake is not available)".to_string())].into(),
        ..Default::default()
    });
    let (host, db) = host_with(admin.clone(), &["net.admin"], vec![access(&["eth*"], &["qdisc.read", "qdisc.write"])]);
    assert_eq!(call(&host, "net.qdisc.replace", CAKE_20M).unwrap_err(), "net.qdisc.replace: the kernel has no cake qdisc (module sch_cake is not available)");
    assert_eq!(qdisc_calls(&admin), ["qdiscReplace:eth0:cake"]);
    assert!(leases(&db).is_empty());
    assert!(admin.qdisc_root("eth0").is_default());

    let admin = Arc::new(PluginControlNetAdminTest::default());
    let (host, db) = host_with(admin.clone(), &["net.admin"], vec![access(&["eth*"], &["qdisc.read", "qdisc.write"])]);
    call(&host, "net.qdisc.replace", CAKE_20M).unwrap();
    // A second call that fails leaves the first call's lease.
    let failing = Arc::new(PluginControlNetAdminTest {
        qdisc_replace_errors: [("eth0".to_string(), "injected".to_string())].into(),
        ..Default::default()
    });
    *failing.qdiscs.lock().unwrap() = admin.qdiscs.lock().unwrap().clone();
    host.state.lock().net_admin = Some(failing.clone());
    assert_eq!(call(&host, "net.qdisc.replace", CAKE_20M).unwrap_err(), "net.qdisc.replace: injected");
    assert_eq!(probe_leases(&db), [("net.link.qdisc".to_string(), "eth0/qdisc".to_string())]);
}

/// Another plugin's lease: replace refused, delete false, list not owned.
#[test]
fn another_plugins_lease_is_refused() {
    let (admin, host, db) = writer();
    admin.set_qdisc_root("eth0", "cake", 0x8001_0000);
    veer_store::add_plugin_owned_resource(
        &db.db,
        &veer_store::PluginOwnedResource {
            plugin_id: "other".into(),
            resource_type: PLUGIN_OWNED_RESOURCE_TYPE_LINK_QDISC.into(),
            resource_key: "eth0/qdisc".into(),
            metadata_json: r#"{"version":1,"interface":"eth0","property":"qdisc","original":"default","original_ifindex":7}"#.into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(call(&host, "net.qdisc.replace", CAKE_20M).unwrap_err(), "net.qdisc.replace: the root qdisc of eth0 is owned by plugin other");
    assert_eq!(call(&host, "net.qdisc.delete", r#"[{"interface": "eth0"}]"#).unwrap(), "false");
    let listed = call(&host, "net.qdisc.list", r#"[{"interface": "eth0"}]"#).unwrap();
    assert!(listed.contains(r#""owned":false"#), "{listed}");
    assert!(qdisc_calls(&admin).is_empty());
    assert_eq!(leases(&db), [("other".to_string(), "net.link.qdisc".to_string(), "eth0/qdisc".to_string())]);
}

/// A lease taken on a link since replaced (another ifindex) covers
/// nothing: the cake now there is refused and delete drops the lease only.
#[test]
fn a_stale_lease_covers_nothing() {
    let (admin, host, db) = writer();
    call(&host, "net.qdisc.replace", CAKE_20M).unwrap();
    admin.update_link_info(PluginControlNetLinkInfo { name: "eth0".into(), if_index: 70, kind: "device".into(), mac: "02:00:00:00:00:01".into(), ..Default::default() });
    let listed = call(&host, "net.qdisc.list", r#"[{"interface": "eth0"}]"#).unwrap();
    assert!(listed.contains(r#""owned":false"#), "{listed}");
    assert!(call(&host, "net.qdisc.replace", CAKE_20M).unwrap_err().contains("that this plugin did not set"));
    assert_eq!(call(&host, "net.qdisc.delete", r#"[{"interface": "eth0"}]"#).unwrap(), "false");
    assert!(probe_leases(&db).is_empty());
    assert_eq!(admin.qdisc_root("eth0").kind, "cake");
    assert_eq!(qdisc_calls(&admin), ["qdiscReplace:eth0:cake"]);
}

/// Restoring the lease (plugin disabled, uninstalled, `net.lease.restore`)
/// deletes the root; a root already gone or back to default is success.
#[test]
fn restore_deletes_the_root_and_tolerates_a_missing_one() {
    let (admin, host, db) = writer();
    call(&host, "net.qdisc.replace", CAKE_20M).unwrap();
    let got = call(&host, "net.lease.restore", r#"["net.link.qdisc", "eth0/qdisc"]"#).unwrap();
    assert_eq!(got, r#"{"key":"eth0/qdisc","restored":true,"type":"net.link.qdisc"}"#);
    assert!(admin.qdisc_root("eth0").is_default());
    assert!(probe_leases(&db).is_empty());
    assert_eq!(qdisc_calls(&admin), ["qdiscReplace:eth0:cake", "qdiscDelete:eth0:80010000"]);

    call(&host, "net.qdisc.replace", CAKE_20M).unwrap();
    admin.qdiscs.lock().unwrap().clear();
    let item = veer_store::get_plugin_owned_resources(&db.db, "probe").unwrap().remove(0);
    let base: Arc<dyn PluginControlNetAdmin> = admin.clone();
    restore_plugin_owned_resource(&base, &item).unwrap();
    // A root of a kind plugins cannot set is never deleted.
    admin.set_qdisc_root("eth0", "fq_codel", 0x8002_0000);
    restore_plugin_owned_resource(&base, &item).unwrap();
    assert_eq!(admin.qdisc_root("eth0").kind, "fq_codel");
    assert_eq!(qdisc_calls(&admin), ["qdiscReplace:eth0:cake", "qdiscDelete:eth0:80010000", "qdiscReplace:eth0:cake"]);
    assert_eq!(plugin_owned_resource_cleanup_priority(&item), 4);
}

#[test]
fn list_filters_by_access_and_shows_stats_on_request() {
    let admin = Arc::new(PluginControlNetAdminTest::with_links(&[
        PluginControlNetLinkInfo { name: "eth0".into(), if_index: 7, ..Default::default() },
        PluginControlNetLinkInfo { name: "wan0".into(), if_index: 8, ..Default::default() },
    ]));
    let (host, _db) = host_with(admin.clone(), &["net.admin"], vec![access(&["eth*"], &["qdisc.read", "qdisc.write"])]);
    call(&host, "net.qdisc.replace", CAKE_20M).unwrap();
    {
        let mut qdiscs = admin.qdiscs.lock().unwrap();
        let root = qdiscs.get_mut("eth0").unwrap();
        root.stats = Some(QdiscStats { bytes: 1500, packets: 1, ..Default::default() });
        root.cake_stats = Some(CakeStats { tins: vec![Default::default(); 3], ..Default::default() });
    }
    let all = call(&host, "net.qdisc.list", "[]").unwrap();
    assert!(all.starts_with(r#"{"items":[{"handle":"8001:","ifindex":7,"interface":"eth0","kind":"cake","namespace":"host","options":{"#), "{all}");
    assert!(!all.contains("wan0") && !all.contains("stats"), "{all}");
    let with_stats = call(&host, "net.qdisc.list", r#"[{"interface": "eth0", "stats": true}]"#).unwrap();
    assert!(with_stats.contains(r#""stats":{"backlog_bytes":0,"backlog_packets":0,"bytes":1500,"cake":{"#), "{with_stats}");
    assert_eq!(with_stats.matches("threshold_rate_bps").count(), 3, "{with_stats}");
    // A default root: kind and handle only.
    call(&host, "net.qdisc.delete", r#"[{"interface": "eth0"}]"#).unwrap();
    let plain = call(&host, "net.qdisc.list", r#"[{"interface": "eth0", "stats": true}]"#).unwrap();
    assert_eq!(
        plain,
        r#"{"items":[{"handle":"0:","ifindex":7,"interface":"eth0","kind":"noqueue","namespace":"host","owned":false,"stats":{"backlog_bytes":0,"backlog_packets":0,"bytes":0,"drops":0,"overlimits":0,"packets":0,"requeues":0}}]}"#
    );
}

// ---- a link another plugin created ----

/// A host of plugin `id` over a shared store and admin.
fn host_for(id: &str, admin: &Arc<PluginControlNetAdminTest>, db: &TestDb, operations: &[&str]) -> Arc<PluginControlHost> {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = id.into();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl {
        main: "control.js".into(),
        permissions: vec!["net.admin".to_string()].into(),
        net_access: vec![access(&["veer*", "eth*"], operations)].into(),
        ..Default::default()
    }));
    let host = PluginControlHost::new_unbound(plugin);
    host.install().unwrap();
    host.set_db(Some(db.db.clone()));
    host.state.lock().net_admin = Some(admin.clone());
    host
}

/// `owner` creates the link veer9 (as lan_core creates its bridges), `shaper`
/// sets root qdiscs (as qos does).
fn owner_and_shaper() -> (Arc<PluginControlNetAdminTest>, Arc<PluginControlHost>, Arc<PluginControlHost>, TestDb) {
    let admin = Arc::new(PluginControlNetAdminTest::default());
    let db = open_test_db();
    let owner = host_for("lan_core", &admin, &db, &["link.create", "link.delete", "qdisc.read", "qdisc.write"]);
    let shaper = host_for("qos", &admin, &db, &["qdisc.read", "qdisc.write"]);
    call(&owner, "net.link.ensureDummy", r#"[{"name": "veer9"}]"#).unwrap();
    (admin, owner, shaper, db)
}

const CAKE_VEER9: &str = r#"[{"interface": "veer9", "kind": "cake", "options": {"bandwidth_bps": 95000000, "ingress": true}}]"#;

fn owned_in_list(host: &PluginControlHost, interface: &str) -> bool {
    let listed = call(host, "net.qdisc.list", &format!(r#"[{{"interface": "{interface}"}}]"#)).unwrap();
    assert!(listed.contains(r#""owned":true"#) || listed.contains(r#""owned":false"#), "{listed}");
    listed.contains(r#""owned":true"#)
}

/// The root of another plugin's link is shaped under the lease rules of a
/// link nobody owns; the link's owner cannot replace or delete it.
#[test]
fn another_plugins_link_is_shaped_under_the_lease_rules() {
    let (admin, owner, shaper, db) = owner_and_shaper();
    assert!(!owned_in_list(&shaper, "veer9"));
    let got = call(&shaper, "net.qdisc.replace", CAKE_VEER9).unwrap();
    assert!(got.contains(r#""owned":true"#) && got.contains(r#""kind":"cake""#), "{got}");
    assert_eq!(
        leases(&db),
        [
            ("lan_core".to_string(), "net.link".to_string(), "veer9".to_string()),
            ("qos".to_string(), "net.link.qdisc".to_string(), "veer9/qdisc".to_string()),
        ]
    );
    let lease = veer_store::get_plugin_owned_resources(&db.db, "qos").unwrap().remove(0);
    assert!(lease.metadata_json.contains(r#""original_ifindex":102"#), "{}", lease.metadata_json);
    assert!(owned_in_list(&shaper, "veer9"));
    // Changed in place, the lease stays.
    call(&shaper, "net.qdisc.replace", r#"[{"interface": "veer9", "kind": "cake"}]"#).unwrap();
    assert_eq!(veer_store::get_plugin_owned_resources(&db.db, "qos").unwrap().len(), 1);

    // The link's owner: not its root, not to replace or delete.
    assert!(!owned_in_list(&owner, "veer9"));
    assert_eq!(call(&owner, "net.qdisc.replace", CAKE_VEER9).unwrap_err(), "net.qdisc.replace: the root qdisc of veer9 is owned by plugin qos");
    assert_eq!(call(&owner, "net.qdisc.delete", r#"[{"interface": "veer9"}]"#).unwrap(), "false");
    assert_eq!(admin.qdisc_root("veer9").kind, "cake");
    assert_eq!(qdisc_calls(&admin), ["qdiscReplace:veer9:cake", "qdiscReplace:veer9:cake"]);

    // Delete through the lease: the root and the lease go.
    assert_eq!(call(&shaper, "net.qdisc.delete", r#"[{"interface": "veer9"}]"#).unwrap(), "true");
    assert!(admin.qdisc_root("veer9").is_default());
    assert!(veer_store::get_plugin_owned_resources(&db.db, "qos").unwrap().is_empty());
    assert_eq!(call(&shaper, "net.qdisc.delete", r#"[{"interface": "veer9"}]"#).unwrap(), "false");

    // A root nobody leased that is not the default: refused, as on a link
    // nobody owns. The owner keeps today's rule on its own link.
    admin.set_qdisc_root("veer9", "fq_codel", 0x8002_0000);
    assert_eq!(
        call(&shaper, "net.qdisc.replace", CAKE_VEER9).unwrap_err(),
        "net.qdisc.replace: veer9 has a root qdisc fq_codel 8002: that this plugin did not set; refusing to replace it"
    );
    call(&owner, "net.qdisc.replace", CAKE_VEER9).unwrap();
    assert!(owned_in_list(&owner, "veer9"));
    assert!(!owned_in_list(&shaper, "veer9"));
    assert_eq!(call(&shaper, "net.qdisc.delete", r#"[{"interface": "veer9"}]"#).unwrap(), "false");
    assert_eq!(call(&owner, "net.qdisc.delete", r#"[{"interface": "veer9"}]"#).unwrap(), "true");
    // The owner sets no lease on its own link.
    assert_eq!(leases(&db), [("lan_core".to_string(), "net.link".to_string(), "veer9".to_string())]);
}

/// The no-longer-wanted error of before: nothing in net.qdisc.* says the
/// link is another plugin's.
#[test]
fn no_link_ownership_error_comes_out_of_net_qdisc() {
    let (_admin, _owner, shaper, _db) = owner_and_shaper();
    for (method, args) in [
        ("net.qdisc.list", r#"[{"interface": "veer9"}]"#),
        ("net.qdisc.list", "[]"),
        ("net.qdisc.replace", CAKE_VEER9),
        ("net.qdisc.delete", r#"[{"interface": "veer9"}]"#),
    ] {
        let got = call(&shaper, method, args);
        assert!(got.is_ok(), "{method}: {got:?}");
        assert!(!got.unwrap().contains("is owned by plugin"), "{method}");
    }
}

/// 6a and 6d (the shaper first): the shaper's cleanup restores its lease on
/// the other plugin's link; the owner's cleanup then deletes the link.
#[test]
fn cleanup_restores_a_qdisc_lease_on_another_plugins_link() {
    let (admin, _owner, shaper, db) = owner_and_shaper();
    call(&shaper, "net.qdisc.replace", CAKE_VEER9).unwrap();
    let base: Arc<dyn PluginControlNetAdmin> = admin.clone();
    crate::plugin_resource_ownership::cleanup_plugin_owned_resources(Some(&db.db), Some(&base), "qos").unwrap();
    assert!(admin.qdisc_root("veer9").is_default());
    assert_eq!(leases(&db), [("lan_core".to_string(), "net.link".to_string(), "veer9".to_string())]);
    crate::plugin_resource_ownership::cleanup_plugin_owned_resources(Some(&db.db), Some(&base), "lan_core").unwrap();
    assert!(admin.calls().contains(&"delete:veer9".to_string()));
    assert!(leases(&db).is_empty());
    assert!(admin.qdiscs.lock().unwrap().is_empty());
}

/// 6b and 6d (the owner first): the owner's cleanup deletes the link while
/// the shaper holds its qdisc lease; that lease is stale then and its
/// cleanup only releases it.
#[test]
fn the_owner_cleans_up_first_and_the_stale_lease_goes_quietly() {
    let (admin, _owner, shaper, db) = owner_and_shaper();
    call(&shaper, "net.qdisc.replace", CAKE_VEER9).unwrap();
    let base: Arc<dyn PluginControlNetAdmin> = admin.clone();
    crate::plugin_resource_ownership::cleanup_plugin_owned_resources(Some(&db.db), Some(&base), "lan_core").unwrap();
    assert!(admin.calls().contains(&"delete:veer9".to_string()));
    // The kernel takes the root with the link.
    admin.qdiscs.lock().unwrap().remove("veer9");
    admin.get_errors.lock().unwrap().insert("veer9".into(), "link veer9 not found".into());
    assert_eq!(leases(&db), [("qos".to_string(), "net.link.qdisc".to_string(), "veer9/qdisc".to_string())]);
    let deletes = qdisc_calls(&admin).len();
    crate::plugin_resource_ownership::cleanup_plugin_owned_resources(Some(&db.db), Some(&base), "qos").unwrap();
    assert!(leases(&db).is_empty());
    assert_eq!(qdisc_calls(&admin).len(), deletes, "nothing to delete on a link that is gone");
}

/// 6b and 6c: the owner deletes its link with net.link.delete while the
/// shaper holds the qdisc lease, then makes it again (another ifindex); the
/// shaper's next replace claims again and owns the new root.
#[test]
fn the_owner_deletes_and_recreates_its_link() {
    let (admin, owner, shaper, db) = owner_and_shaper();
    call(&shaper, "net.qdisc.replace", CAKE_VEER9).unwrap();
    call(&owner, "net.link.delete", r#"["veer9"]"#).unwrap();
    assert!(admin.calls().contains(&"delete:veer9".to_string()));
    admin.qdiscs.lock().unwrap().remove("veer9");
    admin.get_errors.lock().unwrap().insert("veer9".into(), "link veer9 not found".into());
    assert_eq!(leases(&db), [("qos".to_string(), "net.link.qdisc".to_string(), "veer9/qdisc".to_string())]);

    // Made again: the owner's link with a new ifindex.
    call(&owner, "net.link.ensureDummy", r#"[{"name": "veer9"}]"#).unwrap();
    admin.update_link_info(PluginControlNetLinkInfo { name: "veer9".into(), if_index: 302, kind: "dummy".into(), mac: "02:00:00:00:30:02".into(), ..Default::default() });
    // The old lease covers nothing on the new link.
    assert!(!owned_in_list(&shaper, "veer9"));
    let got = call(&shaper, "net.qdisc.replace", CAKE_VEER9).unwrap();
    assert!(got.contains(r#""owned":true"#), "{got}");
    assert!(owned_in_list(&shaper, "veer9"));
    let lease = veer_store::get_plugin_owned_resources(&db.db, "qos").unwrap().remove(0);
    assert!(lease.metadata_json.contains(r#""original_ifindex":302"#), "{}", lease.metadata_json);
    assert_eq!(call(&owner, "net.qdisc.replace", CAKE_VEER9).unwrap_err(), "net.qdisc.replace: the root qdisc of veer9 is owned by plugin qos");

    // Both cleaned up: no lease and no root left on the link.
    let base: Arc<dyn PluginControlNetAdmin> = admin.clone();
    crate::plugin_resource_ownership::cleanup_plugin_owned_resources(Some(&db.db), Some(&base), "qos").unwrap();
    crate::plugin_resource_ownership::cleanup_plugin_owned_resources(Some(&db.db), Some(&base), "lan_core").unwrap();
    assert!(leases(&db).is_empty());
    assert!(admin.qdisc_root("veer9").is_default());
}
