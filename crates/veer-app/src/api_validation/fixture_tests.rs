//! Differential test of the validators as pure functions:
//! tests/fixtures/api/validators.json (rules, sites, ranges and egress NATs
//! through their normalizers and validators, listener and domain conflict
//! sets, projected egress NAT lists, on fixed host data) run here and
//! compared with Go's results (validators.jsonl, written by
//! TestRIIRAPIValidators in tests/gocompat/api_server_fixture_test.go.txt).

use serde_json::Value;
use veer_gocompat::json::{self, Marshal, Unmarshal};

use super::*;

const CASES: &str = include_str!("../../tests/fixtures/api/validators.json");
const RESULTS: &str = include_str!("../../tests/fixtures/api/validators.jsonl");

fn decode<T: Unmarshal + Default>(v: &Value) -> T {
    json::from_slice(&serde_json::to_vec(v).unwrap()).unwrap_or_else(|e| panic!("decode {v}: {e:#}"))
}

fn to_value<T: Marshal + ?Sized>(v: &T) -> Value {
    serde_json::from_slice(&json::marshal(v).unwrap()).unwrap()
}

fn states<T: Unmarshal + Default>(c: &Value, key: &str, item: &str) -> Vec<(T, String, i64, String, i64)> {
    c[key]
        .as_array()
        .into_iter()
        .flatten()
        .map(|st| {
            (
                decode(&st[item]),
                st["content_scope"].as_str().unwrap_or("").to_string(),
                st["content_index"].as_i64().unwrap_or(0),
                st["enable_scope"].as_str().unwrap_or("").to_string(),
                st["enable_index"].as_i64().unwrap_or(0),
            )
        })
        .collect()
}

#[test]
fn validators_match_go() {
    let file: Value = serde_json::from_str(CASES).unwrap();
    let interfaces: Vec<InterfaceInfo> = decode(&file["interfaces"]);
    let known_ifaces: BTreeSet<String> = interfaces.iter().map(|info| info.name.clone()).collect();
    let host_addrs: HostInterfaceAddrs = interfaces.iter().map(|info| (info.name.clone(), info.addrs.iter().cloned().collect())).collect();
    let iface_by_name = build_interface_info_map(&interfaces);
    let want: BTreeMap<String, Value> = RESULTS
        .lines()
        .map(|line| {
            let v: Value = serde_json::from_str(line).unwrap();
            (v["name"].as_str().unwrap().to_string(), v)
        })
        .collect();
    let cases = file["cases"].as_array().unwrap();
    let mut failures = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap().to_string();
        let scope = c["scope"].as_str().unwrap_or("");
        let require_id = c["require_id"].as_bool().unwrap_or(false);
        let mut item = None;
        let mut message = String::new();
        let mut field = String::new();
        let mut issues = Vec::new();
        match c["kind"].as_str().unwrap() {
            "rule" => {
                let (rule, found) = normalize_and_validate_rule(decode(&c["rule"]), scope, c["index"].as_i64().unwrap_or(0), require_id, &known_ifaces, &host_addrs);
                item = Some(to_value(&rule));
                issues = found;
            }
            "site" => {
                let (site, msg) = normalize_and_validate_site(decode(&c["site"]), require_id, &known_ifaces, &host_addrs);
                item = Some(to_value(&site));
                message = msg;
            }
            "range" => {
                let (pr, msg) = normalize_and_validate_range(decode(&c["range"]), require_id, &known_ifaces, &host_addrs);
                item = Some(to_value(&pr));
                message = msg;
            }
            "egress_nat" => {
                let (nat, msg) = normalize_and_validate_egress_nat(decode(&c["nat"]), require_id, &known_ifaces, &iface_by_name, &host_addrs);
                item = Some(to_value(&nat));
                if !msg.is_empty() {
                    field = egress_nat_validation_field(&msg);
                }
                message = msg;
            }
            "conflicts" => {
                let rules: Vec<ProjectedRuleState> = states::<Rule>(c, "rule_states", "rule")
                    .into_iter()
                    .map(|(rule, content_scope, content_index, enable_scope, enable_index)| ProjectedRuleState { rule, content_scope, content_index, enable_scope, enable_index })
                    .collect();
                let sites: Vec<ProjectedSiteState> = states::<Site>(c, "site_states", "site")
                    .into_iter()
                    .map(|(site, content_scope, content_index, enable_scope, enable_index)| ProjectedSiteState { site, content_scope, content_index, enable_scope, enable_index })
                    .collect();
                let ranges: Vec<ProjectedRangeState> = states::<PortRange>(c, "range_states", "range")
                    .into_iter()
                    .map(|(port_range, content_scope, content_index, enable_scope, enable_index)| ProjectedRangeState {
                        port_range,
                        content_scope,
                        content_index,
                        enable_scope,
                        enable_index,
                    })
                    .collect();
                issues = detect_projected_conflicts(&rules, &sites, &ranges);
            }
            "projected_egress" => {
                let nats: Vec<EgressNAT> = decode(&c["nats"]);
                issues = validate_projected_egress_nats(&nats, &iface_by_name, scope, c["id"].as_i64().unwrap_or(0));
            }
            other => panic!("unknown kind {other}"),
        }
        let mut got = serde_json::json!({
            "name": name,
            "message": message,
            "issues": issues.iter().map(to_value).collect::<Vec<_>>(),
            "summary": summarize_rule_issues(&issues),
        });
        if let Some(item) = item {
            got["item"] = item;
        }
        if !field.is_empty() {
            got["field"] = Value::String(field);
        }
        match want.get(&name) {
            None => failures.push(format!("{name}: no Go result")),
            Some(want) if *want != got => failures.push(format!("{name}:\n  go:   {want}\n  rust: {got}")),
            Some(_) => {}
        }
    }
    eprintln!("validators: {} cases, {} failures", cases.len(), failures.len());
    assert!(failures.is_empty(), "{} differences:\n{}", failures.len(), failures.iter().take(30).cloned().collect::<Vec<_>>().join("\n"));
}
