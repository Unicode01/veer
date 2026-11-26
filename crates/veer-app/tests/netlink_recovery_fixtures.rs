//! The netlink recovery's trigger matching, summaries, cooldown sources and
//! the dataplane normalizers against the Go daemon: the cases come from the
//! LCG of tests/gocompat/netlink_recovery_fixture_test.go.txt, which wrote
//! tests/fixtures/netlink_recovery/results.jsonl from the real Go
//! functions. Every line must match byte for byte.

use veer_app::dataplane::{
    kernel_rule_family_fallback_reason_from_ips, kernel_transient_fallback_metadata_for_rule, normalize_kernel_transient_fallback_backend_ip,
    normalize_kernel_transient_fallback_backend_mac, normalize_transient_kernel_fallback_reason, KernelAddressRefreshMetadata,
    KernelTransientFallbackMetadata, RuleDataplanePlan, RULE_ENGINE_AUTO, RULE_ENGINE_KERNEL, RULE_ENGINE_USERSPACE,
};
use veer_app::kernel_module_install::valid_kernel_release;
use veer_app::model::Rule;
use veer_app::panel_relay::rule_protocol_mask;
use veer_app::procmgr::{KernelCandidateOwner, WORKER_KIND_RANGE, WORKER_KIND_RULE};
use veer_app::procmgr_kernel_netlink::{
    merge_kernel_netlink_recovery_sources, next_kernel_netlink_retry_state, should_log_kernel_netlink_recovery_result,
    summarize_kernel_netlink_recovery_trigger, trigger_source_label, KernelNetlinkRecoveryTrigger,
};
use veer_app::procmgr_kernel_retry_partial::{
    is_addr_triggered_kernel_fallback_plan, is_kernel_incremental_retry_cooldown_plan, is_netlink_triggered_kernel_fallback_plan,
    kernel_incremental_retry_backoff_detail_suffix, kernel_netlink_owner_retry_cooldown_duration, kernel_netlink_owner_retry_cooldown_source_for_plan,
    summarize_kernel_incremental_retry_owner_scope, summarize_kernel_netlink_owner_retry_cooldown_source_counts, trigger_matches_addr_refresh_plan,
    trigger_matches_egress_nat_fallback_plan, KernelIncrementalRetryResult, WORKER_KIND_EGRESS_NAT,
};
use veer_gocompat::go_json_struct;
use veer_gocompat::time::{GoDuration, GoTime};

/// Go `riirNetlinkLCG`.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 11
    }

    fn pick(&mut self, n: usize) -> i64 {
        (self.next() % n as u64) as i64
    }

    fn one<'a>(&mut self, values: &[&'a str]) -> &'a str {
        values[self.pick(values.len()) as usize]
    }

    fn some<'a>(&mut self, values: &[&'a str]) -> Vec<&'a str> {
        values.iter().copied().filter(|_| self.pick(3) == 0).collect()
    }
}

const SOURCES: &[&str] = &["link", "neighbor", "fdb", "addr", "netlink", " "];
const INTERFACES: &[&str] = &["eno1", "ENO2", " vmbr1 ", "tap100i0", ""];
const FAMILIES: &[&str] = &["ipv4", "IPv6", "bogus", ""];
const IPS: &[&str] = &["198.51.100.31", "::ffff:198.51.100.31", "2001:DB8::1", "bad", ""];
const MACS: &[&str] = &["02:00:5e:10:00:31", "02-00-5E-10-00-32", "0200.5e10.0033", "bad", "02:00:5e:10:00", "02:00:5e:10:00:31:00:01", ""];
const INDEXES: &[i64] = &[3, 1 << 24, 0, -1];
const REASONS: &[&str] = &[
    r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 192.0.2.10 on "eno1"; tc: skipped"#,
    r#"tc: resolve outbound path on "vmbr1": no forwarding database entry matched the backend MAC"#,
    "outbound source IP is not assigned to the selected outbound interface",
    "tc: preferred source IPv6 2001:db8::1 is not assigned",
    "route lookup returned no usable source IPv4",
    "kernel dataplane pressure: flows 1/2",
    " Something Else ",
    "",
];
const CLASSES: &[&str] = &["", "neighbor_missing", "fdb_missing", "source_ip_unassigned", "other"];
const ENGINES: &[&str] = &[RULE_ENGINE_KERNEL, RULE_ENGINE_USERSPACE, RULE_ENGINE_AUTO, ""];
const PROTOCOLS: &[&str] = &["tcp", " TCP+udp ", "tcp, icmp", "udp|tcp", "tcp+sctp", "", "+", "icmp/udp"];
const LITERALS: &[&str] = &["192.0.2.10", "2001:db8::20", "", "0.0.0.0", "::", "bad", "::ffff:192.0.2.1"];

fn releases() -> Vec<String> {
    let mut out: Vec<String> =
        ["6.12.74+deb12-cloud-amd64", "7.0.14-8-pve", "", ".", "../6.1", "6.1 x", "_6.1", "veer_kfuncs"].iter().map(|s| s.to_string()).collect();
    out.push("6".repeat(64));
    out.push("6".repeat(65));
    out
}

/// Go `riirNLTrigger`.
fn trigger(g: &mut Lcg) -> KernelNetlinkRecoveryTrigger {
    let mut t = KernelNetlinkRecoveryTrigger::default();
    for s in g.some(SOURCES) {
        t.add_source(s);
    }
    for name in g.some(INTERFACES) {
        t.add_interface_name(name);
    }
    for name in g.some(INTERFACES) {
        t.add_link_neighbor_interface(name);
    }
    for name in g.some(INTERFACES) {
        t.add_link_fdb_interface(name);
    }
    for f in g.some(FAMILIES) {
        t.add_addr_family(f);
    }
    for ip in g.some(IPS) {
        t.add_backend_ip(ip);
    }
    for mac in g.some(MACS) {
        t.add_backend_mac(mac);
    }
    for &i in INDEXES {
        match g.pick(8) {
            0 => t.add_link_index(i),
            1 => t.add_link_neighbor_index(i),
            2 => t.add_link_fdb_index(i),
            _ => {}
        }
    }
    t
}

/// Go `riirNLPlan` (struct literal fields in order).
fn plan(g: &mut Lcg) -> RuleDataplanePlan {
    let preferred_engine = g.one(ENGINES).to_string();
    let effective_engine = g.one(ENGINES).to_string();
    let kernel_eligible = g.pick(4) != 0;
    let fallback_reason = g.one(REASONS).to_string();
    let transient_fallback = KernelTransientFallbackMetadata {
        reason_class: g.one(CLASSES).into(),
        out_interface: g.one(INTERFACES).into(),
        backend_ip: g.one(IPS).into(),
        backend_mac: g.one(MACS).into(),
    };
    let addr_refresh = KernelAddressRefreshMetadata { out_interface: g.one(INTERFACES).into(), family: g.one(FAMILIES).into() };
    RuleDataplanePlan { preferred_engine, effective_engine, kernel_eligible, fallback_reason, transient_fallback, addr_refresh, ..Default::default() }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CaseResult ["app.riirNetlinkResult"] {
        case: i64 => "case" as "int",
        summary: String => "summary",
        label: String => "label",
        matches_plan: bool => "matches_plan",
        matches_egress: bool => "matches_egress",
        matches_addr_refresh: bool => "matches_addr_refresh",
        cooldown_source: String => "cooldown_source",
        netlink_fallback: bool => "netlink_fallback",
        addr_fallback: bool => "addr_fallback",
        cooldown_plan: bool => "cooldown_plan",
        reason_class: String => "reason_class",
        merged_summary: String => "merged_summary",
        merged_sources: String => "merged_sources",
        out_interface: bool => "out_interface",
        neighbor_interface: bool => "neighbor_interface",
        fdb_interface: bool => "fdb_interface",
        backend_ip: bool => "backend_ip",
        backend_mac: bool => "backend_mac",
        addr_family: bool => "addr_family",
        normalized_ip: String => "normalized_ip",
        normalized_mac: String => "normalized_mac",
        cooldown_counts: String => "cooldown_counts",
        cooldown_duration_ms: i64 => "cooldown_duration_ms" as "int64",
        valid_release: bool => "valid_release",
        protocol_mask: i64 => "protocol_mask" as "int",
        family_fallback: String => "family_fallback",
        transient_class: String => "transient_class",
        transient_interface: String => "transient_interface",
        transient_backend_ip: String => "transient_backend_ip",
        should_log: bool => "should_log",
        backoff_suffix: String => "backoff_suffix",
        scope_summary: String => "scope_summary",
        next_retry: bool => "next_retry",
    }
}

#[test]
fn netlink_recovery_matches_go() {
    let want = include_str!("fixtures/netlink_recovery/results.jsonl");
    let releases = releases();
    let release_refs: Vec<&str> = releases.iter().map(String::as_str).collect();
    let mut g = Lcg(0x3b6);
    let mut lines = want.lines();
    for i in 0..600 {
        let t = trigger(&mut g);
        let other = trigger(&mut g);
        let p = plan(&mut g);
        let name = g.one(INTERFACES);
        let ip = g.one(IPS);
        let mac = g.one(MACS);
        let family = g.one(FAMILIES);
        let mut merged = t.normalized_clone();
        merged.merge(&other);
        let mut counts = std::collections::BTreeMap::new();
        for key in g.some(&["addr", "neighbor", "fdb", "link", "netlink", "mixed", "unknown", "zeta", "alpha"]) {
            counts.insert(key.to_string(), g.pick(3));
        }
        let failures = g.pick(7) - 1;
        let rule_out_interface = g.one(INTERFACES);
        let rule_out_ip = g.one(IPS);
        let rule = Rule { out_interface: rule_out_interface.into(), out_ip: rule_out_ip.into(), ..Default::default() };
        let transient = kernel_transient_fallback_metadata_for_rule(&rule, g.one(REASONS));
        let retry = KernelIncrementalRetryResult {
            handled: g.pick(2) == 0,
            recovered_rule_owners: g.pick(2),
            cooldown_range_owners: g.pick(4) / 3,
            backoff_egress_nats: g.pick(4) / 3,
            deferred_egress_nats: g.pick(4) / 3,
            recovered_egress_nats: g.pick(2),
            ..Default::default()
        };
        let mut owners = Vec::new();
        for kind in [WORKER_KIND_RULE, WORKER_KIND_RANGE, WORKER_KIND_EGRESS_NAT, "other"] {
            let mut n = g.pick(6);
            while n > 0 {
                owners.push(KernelCandidateOwner { kind: kind.to_string(), id: g.pick(9) - 1 });
                n -= 1;
            }
        }
        let last = GoTime::unix(1000, 0);
        let now = last.add(GoDuration::from_secs(g.pick(8)));
        let (next_retry, _) = next_kernel_netlink_retry_state(&last, &now, g.one(&["", "rules=1", " "]));

        let summary = summarize_kernel_netlink_recovery_trigger(&t);
        let label = trigger_source_label(&t);
        let merged_sources = merge_kernel_netlink_recovery_sources(&label, g.one(SOURCES));
        let valid_release = valid_kernel_release(g.one(&release_refs));
        let protocol_mask = rule_protocol_mask(g.one(PROTOCOLS));
        let in_ip = g.one(LITERALS);
        let out_ip = g.one(LITERALS);
        let family_fallback = kernel_rule_family_fallback_reason_from_ips(in_ip, out_ip, g.pick(2) == 0);
        let backoff_rules = g.pick(2);
        let backoff_egress = g.pick(2);
        let backoff_summary = g.one(&["", " link=1 "]);
        let backoff_failures = g.pick(3);
        let backoff_delay = GoDuration::from_millis(g.pick(3) * 1500);
        let res = CaseResult {
            case: i,
            summary: summary.clone(),
            label,
            matches_plan: t.matches_plan(&p),
            matches_egress: trigger_matches_egress_nat_fallback_plan(&t, &p),
            matches_addr_refresh: trigger_matches_addr_refresh_plan(&t, &p),
            cooldown_source: kernel_netlink_owner_retry_cooldown_source_for_plan(&t, &p),
            netlink_fallback: is_netlink_triggered_kernel_fallback_plan(&p),
            addr_fallback: is_addr_triggered_kernel_fallback_plan(&p),
            cooldown_plan: is_kernel_incremental_retry_cooldown_plan(&p),
            reason_class: normalize_transient_kernel_fallback_reason(&p.fallback_reason),
            merged_summary: summarize_kernel_netlink_recovery_trigger(&merged),
            merged_sources,
            out_interface: t.matches_out_interface(name),
            neighbor_interface: t.matches_link_neighbor_interface(name),
            fdb_interface: t.matches_link_fdb_interface(name),
            backend_ip: t.matches_backend_ip(ip),
            backend_mac: t.matches_backend_mac(mac),
            addr_family: t.matches_addr_family(family),
            normalized_ip: normalize_kernel_transient_fallback_backend_ip(ip),
            normalized_mac: normalize_kernel_transient_fallback_backend_mac(mac),
            cooldown_counts: summarize_kernel_netlink_owner_retry_cooldown_source_counts(&counts),
            cooldown_duration_ms: kernel_netlink_owner_retry_cooldown_duration(failures).milliseconds(),
            valid_release,
            protocol_mask,
            family_fallback,
            transient_class: transient.reason_class,
            transient_interface: transient.out_interface,
            transient_backend_ip: transient.backend_ip,
            should_log: should_log_kernel_netlink_recovery_result(&retry),
            backoff_suffix: kernel_incremental_retry_backoff_detail_suffix(backoff_rules, 0, backoff_egress, backoff_summary, backoff_failures, backoff_delay),
            scope_summary: summarize_kernel_incremental_retry_owner_scope(&owners),
            next_retry,
        };
        let got = veer_gocompat::json::marshal_string(&res).unwrap();
        let want = lines.next().expect("fewer Go results than cases");
        assert_eq!(got, want, "case {i}");
    }
    assert!(lines.next().is_none(), "more Go results than cases");
}
