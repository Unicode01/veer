//! Differential test of the kernelcap capacity arithmetic against Go
//! (tests/gocompat/kernelcap_fixture_test.go.txt generated the inputs and
//! wrote tests/fixtures/kernelcap/results.jsonl). Every result must match.

use veer_sys::kernelcap::*;

fn profile(v: &[i64]) -> AdaptiveMapProfile {
    AdaptiveMapProfile { total_memory_bytes: v[0] as u64, flows_base_limit: v[1], nat_base_limit: v[2], egress_nat_auto_floor: v[3] }
}

fn eval(func: &str, i: &[i64]) -> String {
    match func {
        "profile_for_total_memory" => {
            let p = adaptive_map_profile_for_total_memory(i[0] as u64);
            format!("{} {} {} {}", p.total_memory_bytes, p.flows_base_limit, p.nat_base_limit, p.egress_nat_auto_floor)
        }
        "format_total_memory" => format_adaptive_map_total_memory(i[0] as u64),
        "profile_log_fields" => adaptive_map_profile_log_fields(&adaptive_map_profile_for_total_memory(i[0] as u64)),
        "profile_name" => adaptive_map_profile_name(&profile(i)).to_string(),
        "normalize_rules" => normalize_rules_map_limit(i[0]).to_string(),
        "normalize_flows" => normalize_flows_map_limit(i[0]).to_string(),
        "normalize_nat" => normalize_nat_map_limit(i[0]).to_string(),
        "rules_mode" => rules_map_capacity_mode(i[0]).to_string(),
        "flows_mode" => flows_map_capacity_mode(i[0]).to_string(),
        "nat_mode" => nat_map_capacity_mode(i[0]).to_string(),
        "effective_rules" => effective_rules_map_limit(i[0], i[1]).to_string(),
        "rules_reason" => rules_capacity_reason(i[0], i[1]),
        "effective_flows" => effective_flows_map_limit(i[0], i[1], profile(&i[3..])).to_string(),
        "effective_nat" => effective_nat_map_limit(i[0], i[1], profile(&i[3..])).to_string(),
        "adaptive_limit" => adaptive_map_limit(i[0], i[1], i[2]).to_string(),
        "adaptive_limit_live" => adaptive_map_limit_for_live_entries(i[0], i[1], i[2]).to_string(),
        "requested_for_usage" => requested_entries_for_target_usage(i[0], i[1], i[2]).to_string(),
        "scale_requested" => scale_requested_entries(i[0], i[1], i[2]).to_string(),
        "egress_nat_floors" => {
            let (f, n) = egress_nat_auto_map_floors(i[0], i[1], i[2] != 0, profile(&i[3..]));
            format!("{f} {n}")
        }
        "desired" => {
            let counts = CountSnapshot { flows_entries: i[4], nat_entries: i[5] };
            let c = desired_map_capacities_with_occupancy(i[0], i[1], i[2], i[3], counts, i[6] != 0, i[7] != 0, i[8] != 0, true, profile(&i[9..]));
            format!("{} {} {}", c.rules, c.flows, c.nat_ports)
        }
        other => panic!("unknown fixture function {other}"),
    }
}

#[test]
fn kernelcap_capacity_matches_go() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/kernelcap/results.jsonl");
    let results = std::fs::read_to_string(path).unwrap();
    let mut failures = Vec::new();
    let mut count = 0;
    for line in results.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let func = v["fn"].as_str().unwrap();
        let input: Vec<i64> = serde_json::from_value(v["in"].clone()).unwrap();
        let want = v["out"].as_str().unwrap();
        let got = eval(func, &input);
        if got != want {
            failures.push(format!("{func}{input:?}: go {want:?} rust {got:?}"));
        }
        count += 1;
    }
    assert!(count > 10_000, "only {count} fixture lines");
    assert!(failures.is_empty(), "{} of {count} differ:\n{}", failures.len(), failures.iter().take(40).cloned().collect::<Vec<_>>().join("\n"));
}
