//! Differential test of the kernelcap capacity arithmetic against Go
//! (tests/gocompat/kernelcap_fixture_test.go.txt generated the inputs and
//! wrote tests/fixtures/kernelcap/results.jsonl). Every result must match,
//! except the NAT capacities without a configured limit: they are half of
//! the flow map's since 2026-12 (nat_map_limit_for_flows), where Go gave
//! both the same size. `go_result` leaves those out or halves them, and the
//! unit tests of capacity.rs cover them. The profiles of the inputs carry no
//! growth limits, so the maps grow to Go's here; the limits by memory are in
//! the unit tests too, as are the two tiers below 768 MiB that Go does not
//! have (`go_result` leaves out the profiles they change) and the rule maps'
//! starting size in the log fields.

use veer_sys::kernelcap::*;

fn profile(v: &[i64]) -> AdaptiveMapProfile {
    AdaptiveMapProfile { total_memory_bytes: v[0] as u64, flows_base_limit: v[1], nat_base_limit: v[2], egress_nat_auto_floor: v[3], ..Default::default() }
}

/// Go's result as this port has to give it, or None for a NAT capacity that
/// no longer follows Go's formula.
fn go_result(func: &str, i: &[i64], out: &str) -> Option<String> {
    let fields = || out.split(' ').collect::<Vec<_>>();
    let low_memory = i[0] > 0 && (i[0] as u64) < ADAPTIVE_MAP_MEMORY_TIER_LOW;
    match func {
        "profile_for_total_memory" | "profile_log_fields" if low_memory => None,
        // Without the memory the bases tell the tier: two more of them.
        "profile_name" if low_memory || (i[0] == 0 && i[1..4].iter().all(|base| *base <= 32768)) => None,
        "profile_for_total_memory" => {
            let f = fields();
            Some(format!("{} {} {} {}", f[0], f[1], f[2].parse::<i64>().unwrap() / 2, f[3]))
        }
        "profile_log_fields" => {
            let nat = fields().into_iter().find_map(|f| f.strip_prefix("nat_base=")).unwrap();
            let out = out.replace(&format!("nat_base={nat}"), &format!("nat_base={}", nat.parse::<i64>().unwrap() / 2));
            Some(format!("{out} rules_base={RULES_MAP_BASE_LIMIT}"))
        }
        // The default profile's NAT base is half of Go's.
        "profile_name" if out == "default" => None,
        "effective_nat" if i[0] <= 0 => None,
        "egress_nat_floors" if i[1] <= 0 && i[2] != 0 => None,
        _ => Some(out.to_string()),
    }
}

/// A `desired` result whose NAT capacity is not a configured limit alone.
fn nat_capacity_is_adaptive(i: &[i64]) -> bool {
    i[6] != 0 && (i[2] <= 0 || i[8] != 0)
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
        "effective_nat" => effective_nat_map_limit(i[0], FLOWS_MAP_BASE_LIMIT, i[1], profile(&i[3..])).to_string(),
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
        let Some(mut want) = go_result(func, &input, v["out"].as_str().unwrap()) else { continue };
        let mut got = eval(func, &input);
        if func == "desired" && nat_capacity_is_adaptive(&input) {
            for side in [&mut want, &mut got] {
                side.truncate(side.rfind(' ').unwrap());
            }
        }
        if got != want {
            failures.push(format!("{func}{input:?}: go {want:?} rust {got:?}"));
        }
        count += 1;
    }
    assert!(count > 9_000, "only {count} fixture lines");
    assert!(failures.is_empty(), "{} of {count} differ:\n{}", failures.len(), failures.iter().take(40).cloned().collect::<Vec<_>>().join("\n"));
}
