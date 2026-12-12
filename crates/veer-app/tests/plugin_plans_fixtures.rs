//! Group 3c-10's plugin plans against the Go daemon:
//! tests/fixtures/plugin_plans/cases.json holds the cases and results.jsonl
//! what Go makes of each (tests/gocompat/plugin_plans_fixture_test.go.txt).
//! One thing differs from Go on purpose since lan_core 1.6.0: handed-out
//! DNS servers keep the order the plan gives them (Go sorted them), and the
//! three results that show it were changed by hand.
//! The dhcpv4, egress NAT and IPv6 assignment compilers (with their
//! unexported fields), the synthetic IDs, the IPv6 subnet, gateway and DNS
//! helpers and the plan deadlines must match byte for byte.

use std::collections::BTreeMap;

use veer_app::egress_nat::EgressNATInterfaceSnapshot;
use veer_app::model::{EgressNAT, IPv6Assignment, ManagedNetwork};
use veer_app::plugin_dhcpv4_plan::{compile_plugin_dhcpv4_plans_and_reservations_with_warnings, plugin_dhcpv4_synthetic_id};
use veer_app::plugin_egress_nat_plan::{compile_plugin_egress_nat_plans_with_warnings, plugin_egress_nat_synthetic_id};
use veer_app::plugin_forward_rule_plan::plugin_forward_rule_owner_key;
use veer_app::plugin_ipv6_assignment_plan::{
    compile_plugin_ipv6_assignment_plans_with_warnings, normalize_plugin_ipv6_dns_servers, plugin_ipv6_assignment_synthetic_id, plugin_ipv6_gateway_cidr,
    plugin_ipv6_plan_deadline, plugin_ipv6_subnet_by_index, unix_milli_or_zero,
};
use veer_gocompat::json::{self, GoSlice, GoValue};
use veer_store::PluginRecord;

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct PlanRecord ["app.riirPlanRecord"] {
        plugin_id: String => "plugin_id",
        record_key: String => "record_key",
        data_json: String => "data_json",
        enabled: bool => "enabled",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct PlanCase ["app.riirPlanCase"] {
        name: String => "name",
        kind: String => "kind",
        records: GoSlice<PlanRecord> => "records" [omitempty],
        networks: GoSlice<ManagedNetwork> => "networks" [omitempty],
        egress: GoSlice<EgressNAT> => "egress" [omitempty],
        ipv6: GoSlice<IPv6Assignment> => "ipv6" [omitempty],
        values: GoSlice<String> => "values" [omitempty],
        prefix: String => "prefix" [omitempty],
        length: i64 => "length" [omitempty] as "int",
        index: u64 => "index" [omitempty] as "uint64",
        float: f64 => "float" [omitempty],
    }
}

const CASES: &str = include_str!("fixtures/plugin_plans/cases.json");
const RESULTS: &str = include_str!("fixtures/plugin_plans/results.jsonl");

fn records(case: &PlanCase) -> Vec<PluginRecord> {
    case.records
        .iter()
        .map(|r| PluginRecord { plugin_id: r.plugin_id.clone(), record_key: r.record_key.clone(), data_json: r.data_json.clone(), enabled: r.enabled, ..Default::default() })
        .collect()
}

fn obj(entries: Vec<(&str, GoValue)>) -> GoValue {
    GoValue::Object(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect::<BTreeMap<_, _>>())
}

fn s(value: impl Into<String>) -> GoValue {
    GoValue::String(value.into())
}

fn err_text(err: Option<anyhow::Error>) -> GoValue {
    s(err.map(|err| format!("{err:#}")).unwrap_or_default())
}

/// A compiler's result slice: nil without records (Go returns nil), else
/// non-nil.
fn slice<T: veer_gocompat::json::Marshal + Clone + Send + Sync + 'static>(items: Vec<T>, has_records: bool) -> GoValue {
    GoValue::dynamic(if has_records { GoSlice::from_vec(items) } else { GoSlice::nil() })
}

fn strings(items: Vec<String>, has_records: bool) -> GoValue {
    slice(items, has_records)
}

fn parse_cidr(prefix: &str) -> veer_sys::goip::IpNet {
    let (_, net) = veer_sys::goip::parse_cidr(prefix).expect("parse cidr");
    net
}

fn result(case: &PlanCase) -> GoValue {
    let has_records = !case.records.is_empty();
    match case.kind.as_str() {
        "dhcpv4" => {
            let (networks, reservations, warnings) = compile_plugin_dhcpv4_plans_and_reservations_with_warnings(&records(case), &case.networks);
            let private = networks.iter().map(|n| obj(vec![("skip_ipv4_address_management", GoValue::Bool(n.skip_i_pv4_address_management))])).collect();
            obj(vec![
                ("networks", slice(networks, has_records)),
                ("private", GoValue::Array(private)),
                ("reservations", slice(reservations, has_records)),
                ("warnings", strings(warnings, has_records)),
            ])
        }
        "egress_nat" => {
            let (items, warnings) = compile_plugin_egress_nat_plans_with_warnings(&records(case), &case.egress, &EgressNATInterfaceSnapshot::default());
            obj(vec![("items", slice(items, has_records)), ("warnings", strings(warnings, has_records))])
        }
        "ipv6" => {
            let (items, warnings) = compile_plugin_ipv6_assignment_plans_with_warnings(&records(case), &case.ipv6);
            let private = items
                .iter()
                .map(|item| {
                    obj(vec![
                        ("dns_servers", GoValue::dynamic(item.dns_servers.clone())),
                        ("gateway_cidr", s(item.gateway_cidr.clone())),
                        ("reject_prefix", s(item.reject_prefix.clone())),
                        ("upstream_routed", GoValue::Bool(item.upstream_routed)),
                        ("preferred_until_ms", GoValue::Int(unix_milli_or_zero(&item.prefix_preferred_until))),
                        ("valid_until_ms", GoValue::Int(unix_milli_or_zero(&item.prefix_valid_until))),
                    ])
                })
                .collect();
            obj(vec![("items", slice(items, has_records)), ("private", GoValue::Array(private)), ("warnings", strings(warnings, has_records))])
        }
        "ids" => {
            let (plugin, key) = (&case.values[0], &case.values[1]);
            obj(vec![
                ("dhcpv4", GoValue::Int(plugin_dhcpv4_synthetic_id(plugin, key))),
                ("egress_nat", GoValue::Int(plugin_egress_nat_synthetic_id(plugin, key))),
                ("ipv6", GoValue::Int(plugin_ipv6_assignment_synthetic_id(plugin, key))),
                ("owner_key", s(plugin_forward_rule_owner_key(plugin, key))),
            ])
        }
        "subnet" => match plugin_ipv6_subnet_by_index(&parse_cidr(&case.prefix), case.length, case.index) {
            Ok(subnet) => obj(vec![("error", s("")), ("subnet", s(subnet.to_string()))]),
            Err(err) => obj(vec![("error", err_text(Some(err)))]),
        },
        "gateway" => match plugin_ipv6_gateway_cidr(&parse_cidr(&case.prefix), case.length) {
            Ok(cidr) => obj(vec![("cidr", s(cidr)), ("error", s(""))]),
            Err(err) => obj(vec![("cidr", s("")), ("error", err_text(Some(err)))]),
        },
        "dns" => match normalize_plugin_ipv6_dns_servers(&case.values) {
            Ok(servers) => obj(vec![("error", s("")), ("servers", GoValue::dynamic(servers))]),
            Err(err) => obj(vec![("error", err_text(Some(err))), ("servers", GoValue::dynamic(GoSlice::<String>::nil()))]),
        },
        "deadline" => obj(vec![("ms", GoValue::Int(unix_milli_or_zero(&plugin_ipv6_plan_deadline(case.float))))]),
        other => panic!("unknown kind {other}"),
    }
}

#[test]
fn plugin_plans_match_go() {
    let mut cases: GoSlice<PlanCase> = GoSlice::nil();
    json::unmarshal(CASES.as_bytes(), &mut cases).expect("decode cases");
    let want: Vec<&str> = RESULTS.lines().collect();
    assert_eq!(cases.len(), want.len(), "cases and results differ in length");
    let mut failures = Vec::new();
    for (case, want) in cases.iter().zip(want) {
        let line = obj(vec![("name", s(case.name.clone())), ("result", result(case))]);
        let got = json::marshal_string(&line).expect("marshal");
        if got != want {
            failures.push(format!("{}:\n  go:   {want}\n  rust: {got}", case.name));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ from Go:\n{}", failures.len(), cases.len(), failures.join("\n"));
}
