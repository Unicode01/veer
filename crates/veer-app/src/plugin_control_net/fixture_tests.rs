//! The net host methods and their shared helpers against the Go daemon:
//! tests/fixtures/plugin_control_net/cases.json holds generated cases,
//! results.jsonl what Go makes of each, from
//! tests/gocompat/plugin_control_net_fixture_test.go.txt (portable: it
//! runs on any host).
//!
//! A "host" case is one net.* call the way a native plugin makes it, on a
//! host without a runtime, with a fresh test database (optionally seeded
//! with lease rows) and the recording admin of test_support set up as the
//! Go fixture sets up Go's: the result or error text and every admin call
//! must match byte for byte. A "pure" case runs one request normalizer,
//! lease key or name check.
//!
//! Cases whose Go path takes or restores a lease reach the ownership
//! layer's RIIR-NEEDS(3c-8) stubs (the transaction journal, 3c-7, is
//! real): they are counted and skipped until 3c-8 lands, and then compare
//! like the others.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::anyhow;
use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, GoSlice, GoValue, RawJson};

use super::pending::*;
use super::test_support::PluginControlNetAdminTest;
use super::*;
use crate::model::{LoadedPlugin, PluginControl, PluginNetAccess};
use crate::plugin_control_runtime::test_support::open_test_db;

const CASES: &[u8] = include_bytes!("../../tests/fixtures/plugin_control_net/cases.json");
const RESULTS: &str = include_str!("../../tests/fixtures/plugin_control_net/results.jsonl");

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Seed ["app.riirNetSeed"] {
        plugin_id: String => "plugin_id",
        resource_type: String => "resource_type",
        resource_key: String => "resource_key",
        metadata_json: String => "metadata_json",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Case ["app.riirNetCase"] {
        name: String => "name",
        kind: String => "kind",
        method: String => "method",
        args: String => "args",
        permissions: GoSlice<String> => "permissions",
        seed: GoSlice<Seed> => "seed" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CaseResult ["app.riirNetResult"] {
        name: String => "name",
        value: RawJson => "value" [omitempty],
        undefined: bool => "undefined" [omitempty],
        error: String => "error" [omitempty],
        calls: GoSlice<String> => "calls",
    }
}

fn strings(values: &[&str]) -> GoSlice<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// Go `riirNetHost`'s admin.
fn fixture_admin() -> PluginControlNetAdminTest {
    let link = |name: &str, if_index: i64, kind: &str, mac: &str| PluginControlNetLinkInfo {
        name: name.into(),
        if_index,
        kind: kind.into(),
        mtu: 1500,
        mac: mac.into(),
        arp: true,
        ..Default::default()
    };
    let mut host0 = link("host0", 50, "device", "02:00:00:00:00:50");
    host0.up = true;
    host0.addresses = vec!["192.0.2.1/24".into(), "2001:db8::1/64".into()];
    host0.gso_max_size = 65536;
    host0.gso_max_segs = 65535;
    let mut bridge = link("veerbr0", 60, "bridge", "02:00:00:00:00:60");
    bridge.promiscuous = true;
    let admin = PluginControlNetAdminTest::with_links(&[host0, bridge]);
    admin.offloads.lock().unwrap().insert("host0".into(), BTreeMap::from([("gro".into(), true), ("tso".into(), false), ("sg".into(), true)]));
    let neighbor = |ip: &str, mac: &str, family: &str, state: &str| PluginControlNetNeighborInfo {
        interface: "eth0".into(),
        ip: ip.into(),
        mac: mac.into(),
        family: family.into(),
        state: state.into(),
        ..Default::default()
    };
    let mut second = neighbor("192.0.2.3", "02:00:00:00:00:03", "ipv4", "stale|noarp");
    second.vlan = 7;
    second.flags_ext = 2;
    second.r#type = 1;
    let mut first = neighbor("192.0.2.2", "02:00:00:00:00:02", "ipv4", "reachable");
    first.flags = 1;
    let fdb = |interface: &str, mac: &str, state: &str| PluginControlNetFDBInfo {
        interface: interface.into(),
        bridge: "br0".into(),
        mac: mac.into(),
        state: state.into(),
        ..Default::default()
    };
    let mut tap1 = fdb("tap1", "02:00:00:00:00:01", "permanent");
    tap1.vlan = 1;
    tap1.flags = 2;
    let mut tap2 = fdb("tap2", "02:00:00:00:00:02", "reachable");
    tap2.r#type = 1;
    PluginControlNetAdminTest { neighbors: vec![first, second, neighbor("2001:db8::2", "02:00:00:00:00:04", "ipv6", "permanent")], fdb_entries: vec![tap1, tap2], ..admin }
}

fn fixture_host(case: &Case) -> (Arc<crate::plugin_control_runtime::PluginControlHost>, Arc<PluginControlNetAdminTest>) {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = "probe".into();
    plugin.plugin_manifest__name = "Probe".into();
    plugin.plugin_manifest__version = "1.0.0".into();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl {
        main: "control.js".into(),
        permissions: case.permissions.clone(),
        net_access: vec![
            PluginNetAccess {
                interfaces: strings(&["veer*", "br*", "host*"]),
                operations: strings(&[
                    "addr.write", "bridge.fdb.read", "link.create", "link.delete", "link.master", "link.offload", "link.read", "link.state", "neigh.read",
                    "neigh.write", "route.write", "rule.write",
                ]),
                ..Default::default()
            },
            PluginNetAccess {
                interfaces: strings(&["eth*"]),
                operations: strings(&["addr.write", "bridge.fdb.read", "link.read", "neigh.read", "neigh.write", "route.write", "rule.write"]),
                ..Default::default()
            },
            PluginNetAccess { interfaces: strings(&["wan*"]), operations: strings(&["link.read"]), ..Default::default() },
        ]
        .into(),
        namespace_access: strings(&["lab*"]),
        ..Default::default()
    }));
    let host = crate::plugin_control_runtime::PluginControlHost::new_unbound(plugin);
    host.install().unwrap();
    let admin = Arc::new(fixture_admin());
    host.state.lock().net_admin = Some(admin.clone());
    (host, admin)
}

fn run_host(case: &Case, shared: &mut crate::plugin_control_runtime::test_support::TestDb) -> CaseResult {
    let (host, admin) = fixture_host(case);
    // Go opens a database per case. The cases without seed rows share one
    // while it stays empty (a case stopped at an ownership stub can leave a
    // journal behind: the next case gets a fresh one); a seeded case gets
    // its own.
    let dirty = veer_store::get_plugin_net_transactions(&shared.db).map(|rows| !rows.is_empty()).unwrap_or(true)
        || veer_store::get_plugin_owned_resources(&shared.db, "").map(|rows| !rows.is_empty()).unwrap_or(true);
    if dirty {
        *shared = open_test_db();
    }
    let own = (!case.seed.is_empty()).then(open_test_db);
    let db = own.as_ref().unwrap_or(&*shared);
    for seed in case.seed.iter() {
        veer_store::add_plugin_owned_resource(
            &db.db,
            &veer_store::PluginOwnedResource {
                plugin_id: seed.plugin_id.clone(),
                resource_type: seed.resource_type.clone(),
                resource_key: seed.resource_key.clone(),
                metadata_json: seed.metadata_json.clone(),
                ..Default::default()
            },
        )
        .unwrap();
    }
    host.set_db(Some(db.db.clone()));
    let mut result = CaseResult { name: case.name.clone(), ..Default::default() };
    let decoded = crate::plugin_host_protocol::decode_plugin_host_json_value(case.args.as_bytes()).and_then(|value| match value {
        GoValue::Array(items) => Ok(items),
        GoValue::Nil => Ok(Vec::new()),
        _ => Err(anyhow!("arguments must be a JSON array")),
    });
    match decoded {
        Err(err) => result.error = format!("{err:#}"),
        Ok(arguments) => match host.call_plugin_host_method(&case.method, arguments) {
            Err(err) => result.error = format!("{err:#}"),
            Ok((_, true)) => result.undefined = true,
            Ok((value, false)) => match json::marshal(&value) {
                Ok(data) => result.value = RawJson::new(data),
                Err(err) => result.error = format!("marshal result: {err}"),
            },
        },
    }
    result.calls = admin.calls().into();
    result
}

fn decode<T: json::Unmarshal + Default>(raw: &str) -> anyhow::Result<T> {
    let mut out = T::default();
    json::unmarshal(raw.as_bytes(), &mut out).map_err(|err| anyhow!("{err}"))?;
    Ok(out)
}

fn object(entries: Vec<(&str, GoValue)>) -> GoValue {
    GoValue::Object(entries.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

fn interfaces_value(names: Vec<String>) -> GoValue {
    GoValue::Array(names.into_iter().map(GoValue::String).collect())
}

/// Go `riirNetPure`.
fn pure(case: &Case) -> anyhow::Result<GoValue> {
    let raw = case.args.as_str();
    Ok(match case.method.as_str() {
        "validateRoute" => {
            let req: PluginControlNetRouteRequest = decode(raw)?;
            let normalized = validate_plugin_control_route_request(&req)?;
            object(vec![
                ("request", GoValue::dynamic(normalized)),
                ("key", GoValue::String(plugin_control_net_route_lease_key(&req))),
                ("interfaces", interfaces_value(plugin_control_net_route_interfaces(&req))),
            ])
        }
        "routeKey" => {
            let req: PluginControlNetRouteRequest = decode(raw)?;
            object(vec![
                ("key", GoValue::String(plugin_control_net_route_lease_key(&req))),
                ("normalized", GoValue::dynamic(normalize_plugin_control_route_request(&req))),
                ("interfaces", interfaces_value(plugin_control_net_route_interfaces(&req))),
            ])
        }
        "normalizeRule" => {
            let req: PluginControlNetRuleRequest = decode(raw)?;
            let mut out = vec![("key", GoValue::String(plugin_control_net_rule_lease_key(&req)))];
            match normalize_plugin_control_rule_request(&req) {
                Ok(normalized) => out.push(("request", GoValue::dynamic(normalized))),
                Err(err) => out.push(("error", GoValue::String(format!("{err:#}")))),
            }
            object(out)
        }
        "normalizeNeigh" => {
            let spec: serde_json::Value = serde_json::from_str(raw)?;
            let req: PluginControlNetNeighRequest = decode(&spec["request"].to_string())?;
            let require_mac = spec["require_mac"].as_bool().unwrap_or(false);
            let mut out = vec![("key", GoValue::String(plugin_control_net_neigh_lease_key(&req)))];
            match normalize_plugin_control_neigh_request(&req, require_mac) {
                Ok(normalized) => out.push(("request", GoValue::dynamic(normalized))),
                Err(err) => out.push(("error", GoValue::String(format!("{err:#}")))),
            }
            object(out)
        }
        "normalizeAddress" => GoValue::dynamic(normalize_plugin_control_address_request(&decode(raw)?)?),
        "routeForState" => GoValue::dynamic(plugin_control_net_route_request_for_state(&decode(raw)?)?),
        "routeMatches" | "ruleMatches" | "neighMatches" => {
            let spec: serde_json::Value = serde_json::from_str(raw)?;
            let part = |key: &str| spec.get(key).map(|v| v.to_string()).unwrap_or_else(|| "{}".to_string());
            GoValue::Bool(match case.method.as_str() {
                "routeMatches" => plugin_control_route_request_matches_state(&decode(&part("route"))?, &decode(&part("route_state"))?),
                "ruleMatches" => plugin_control_rule_request_matches_state(&decode(&part("rule"))?, &decode(&part("rule_state"))?),
                _ => plugin_control_neigh_request_matches_state(&decode(&part("neigh"))?, &decode(&part("neigh_state"))?),
            })
        }
        "unicastMAC" => GoValue::String(normalize_plugin_control_unicast_mac(&decode::<String>(raw)?)?),
        "interfaceName" => {
            let spec: Vec<String> = decode::<GoSlice<String>>(raw)?.into();
            validate_plugin_control_interface_name(&spec[0], &spec[1])?;
            GoValue::Nil
        }
        "requestNamespace" => GoValue::String(crate::plugin_control_net_scope::normalize_plugin_control_request_namespace(&decode::<String>(raw)?)?),
        "scopedKey" => {
            let spec: Vec<String> = decode::<GoSlice<String>>(raw)?.into();
            GoValue::String(plugin_control_net_scoped_resource_key(&spec[0], &spec[1]))
        }
        "linkHasAddress" => {
            let spec: serde_json::Value = serde_json::from_str(raw)?;
            let addresses = spec["addresses"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_string()).collect();
            let info = PluginControlNetLinkInfo { name: "x".into(), addresses, ..Default::default() };
            GoValue::Bool(plugin_control_net_link_has_address(&info, spec["cidr"].as_str().unwrap()))
        }
        "linkInfoMap" => {
            let spec: serde_json::Value = serde_json::from_str(raw)?;
            let s = |key: &str| spec.get(key).and_then(|v| v.as_str()).unwrap_or_default().to_string();
            let n = |key: &str| spec.get(key).and_then(|v| v.as_i64()).unwrap_or_default();
            let b = |key: &str| spec.get(key).and_then(|v| v.as_bool()).unwrap_or_default();
            let statistics = spec.get("Statistics").map(|stats| {
                let u = |key: &str| stats.get(key).and_then(|v| v.as_u64()).unwrap_or_default();
                PluginControlNetLinkStatistics {
                    rx_packets: u("RXPackets"),
                    tx_packets: u("TXPackets"),
                    rx_bytes: u("RXBytes"),
                    tx_bytes: u("TXBytes"),
                    rx_errors: u("RXErrors"),
                    tx_errors: u("TXErrors"),
                    rx_dropped: u("RXDropped"),
                    tx_dropped: u("TXDropped"),
                }
            });
            plugin_control_net_link_info_map(&PluginControlNetLinkInfo {
                namespace: s("Namespace"),
                name: s("Name"),
                alias: s("Alias"),
                created: b("Created"),
                if_index: n("IfIndex"),
                kind: s("Kind"),
                tun_mode: s("TunMode"),
                tun_vnet_header: b("TunVNetHeader"),
                parent: s("Parent"),
                mtu: n("MTU"),
                mac: s("MAC"),
                up: b("Up"),
                arp: b("ARP"),
                oper_state: s("OperState"),
                addresses: spec.get("Addresses").and_then(|v| v.as_array()).map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect()).unwrap_or_default(),
                peer_name: s("PeerName"),
                peer_if_index: n("PeerIfIndex"),
                master_name: s("MasterName"),
                master_if_index: n("MasterIfIndex"),
                promiscuous: b("Promiscuous"),
                gso_max_size: n("GSOMaxSize"),
                gso_max_segs: n("GSOMaxSegs"),
                vlan_id: n("VLANID"),
                vlan_protocol: s("VLANProtocol"),
                vrf_table: spec.get("VRFTable").and_then(|v| v.as_u64()).unwrap_or_default() as u32,
                statistics,
            })
        }
        other => return Err(anyhow!("unknown pure method {other}")),
    })
}

fn run_pure(case: &Case) -> CaseResult {
    let mut result = CaseResult { name: case.name.clone(), calls: GoSlice::from_vec(Vec::new()), ..Default::default() };
    match pure(case) {
        Err(err) => result.error = format!("{err:#}"),
        Ok(value) => match json::marshal(&value) {
            Ok(data) => result.value = RawJson::new(data),
            Err(err) => result.error = format!("marshal result: {err}"),
        },
    }
    result
}

fn window(text: &str, at: usize) -> String {
    let start = at.saturating_sub(60);
    let end = (at + 60).min(text.len());
    let start = (0..=start).rev().find(|i| text.is_char_boundary(*i)).unwrap_or(0);
    let end = (end..=text.len()).find(|i| text.is_char_boundary(*i)).unwrap_or(text.len());
    text[start..end].to_string()
}

#[test]
fn plugin_control_net_matches_go() {
    let cases: Vec<Case> = json::from_slice::<GoSlice<Case>>(CASES).unwrap().into();
    let expected: Vec<&str> = RESULTS.lines().collect();
    assert_eq!(cases.len(), expected.len(), "cases and results differ in length");
    let mut mismatches = Vec::new();
    let mut pending: BTreeMap<String, usize> = BTreeMap::new();
    let mut shared = open_test_db();
    for (case, want) in cases.iter().zip(expected.iter()) {
        let result = if case.kind == "pure" { run_pure(case) } else { run_host(case, &mut shared) };
        if let Some(at) = result.error.find("RIIR-NEEDS(") {
            let owner = result.error[at..].split(')').next().unwrap_or_default().to_string() + ")";
            *pending.entry(owner).or_default() += 1;
            continue;
        }
        let got = String::from_utf8(json::marshal(&result).unwrap()).unwrap();
        if got != *want {
            let at = want.bytes().zip(got.bytes()).position(|(a, b)| a != b).unwrap_or(want.len().min(got.len()));
            mismatches.push(format!("{} (first difference at byte {at}):\n  go:   {}\n  rust: {}", case.name, window(want, at), window(&got, at)));
        }
    }
    let skipped: usize = pending.values().sum();
    eprintln!("{} of {} cases compared; skipped until the owners land: {pending:?}", cases.len() - skipped, cases.len());
    assert!(mismatches.is_empty(), "{} cases differ from Go:\n{}", mismatches.len(), mismatches.join("\n"));
}
