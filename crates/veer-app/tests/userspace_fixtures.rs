//! The user-space forwarding contracts against the Go daemon (group 3b-8):
//! the IPC lines the workers send, the hot-restart handoff file, the TLS
//! ClientHello and QUIC Initial SNI parsers, the HTTP Host normalization,
//! the site domain normalization and the listen scope's interface release.
//! tests/gocompat/userspace_fixture_test.go.txt (and, on Linux,
//! userspace_handoff_fixture_test.go.txt) wrote
//! tests/fixtures/userspace/*.jsonl from the real Go functions; every line
//! must match byte for byte. The IPC and handoff-marshal cases come from
//! the Go file's LCG, which this file runs the same way; the parser cases
//! carry their inputs.
#![cfg(all(feature = "userspace-forward", feature = "sites"))]

use std::sync::Arc;

use veer_app::model::{IPCMessage, PortRange, RangeStatsReport, Rule, RuleStatsReport, Site, SiteStatsReport, UserspaceWorkerHandoffRecord, UserspaceWorkerHandoffState};
use veer_app::shared_proxy::{extract_sni, normalize_shared_proxy_client_ip, normalize_shared_proxy_host_header, SHARED_PROXY_TLS_READ_BUFFER_SIZE};
use veer_app::shared_proxy_quic_initial::new_shared_quic_crypto_accumulator;
use veer_app::shared_proxy_tls::{peek_shared_proxy_client_hello, PeekReader};
use veer_app::shared_site_domain::normalize_shared_site_domain;
use veer_app::userspace_listen_scope::{new_userspace_listen_scope_with, release_shared_site_listen_interfaces, release_userspace_listen_interfaces, SecondaryUplinkLookup, UserspaceUplinkRoutes};
use veer_app::worker::ipc::encode_ipc_line;
use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, GoMap, GoSlice};
use veer_gocompat::time::GoTime;

/// The fixture directory; `VEER_USERSPACE_FIXTURES` overrides it where the
/// test binary runs away from the checkout (the Linux test box).
fn dir() -> String {
    std::env::var("VEER_USERSPACE_FIXTURES").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/userspace").to_string())
}

fn lines(name: &str) -> Vec<String> {
    let text = std::fs::read_to_string(format!("{}/{name}", dir())).unwrap_or_else(|err| panic!("{name}: {err}"));
    text.lines().map(str::to_string).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn check(name: &str, index: usize, want: &str, got: &[u8]) {
    let got = String::from_utf8_lossy(got);
    assert_eq!(got, want, "{name} line {}", index + 1);
}

/// Go `riir3b8LCG`.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 11
    }

    fn pick(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn one<'a>(&mut self, values: &[&'a str]) -> &'a str {
        values[self.pick(values.len())]
    }
}

const GENERATIONS: [u64; 4] = [0, 1, 7, u64::MAX];
const STATUSES: &[&str] = &["running", "idle", "error", "draining"];
fn errors() -> Vec<String> {
    vec![
        String::new(),
        "all 3 rule bindings failed".into(),
        "1/2 listeners unavailable: tcp listen 0.0.0.0:80: listen tcp4 0.0.0.0:80: bind: address already in use".into(),
        format!("<>&{}{}\"\\ quote", '\u{2028}', '\u{2029}'),
        format!("h{}llo\x01\t\x7f", '\u{e9}'),
        "invalid port range: start_port must be <= end_port".into(),
        "2 listeners unavailable: TCP  :80, UDP vmbr0 [::]:443".into(),
    ]
}
const IDS: [i64; 8] = [1, 2, 9, 10, 100, -5, i64::MAX, 0];
const INDEXES: [i64; 4] = [0, 1, 2, 31];
const HASHES: &[&str] = &["", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "<script>&"];

fn domains() -> Vec<String> {
    vec![String::new(), "a.test".into(), format!("b{}cher.example", '\u{fc}'), "<x>&y".into(), "xn--bcher-kva.example".into()]
}

impl Lcg {
    fn ids(&mut self) -> Vec<i64> {
        IDS.iter().copied().filter(|_| self.pick(3) == 0).collect()
    }

    fn error(&mut self) -> String {
        let errors = errors();
        errors[self.pick(errors.len())].clone()
    }

    fn error_map(&mut self, ids: &[i64]) -> GoMap<i64, String> {
        if ids.is_empty() || self.pick(2) == 0 {
            return GoMap::nil();
        }
        let mut m = GoMap::new();
        for id in ids {
            let e = self.error();
            m.insert(*id, e);
        }
        m
    }

    fn counter(&mut self) -> i64 {
        match self.pick(4) {
            0 => 0,
            1 => (self.next() % 1000) as i64,
            2 => self.next() as i64,
            _ => -((self.next() % 5) as i64),
        }
    }

    fn rule_stats(&mut self, id: i64) -> RuleStatsReport {
        RuleStatsReport {
            rule_id: id,
            active_conns: self.counter(),
            total_conns: self.counter(),
            rejected_conns: self.counter(),
            bytes_in: self.counter(),
            bytes_out: self.counter(),
            speed_in: self.counter(),
            speed_out: self.counter(),
            nat_table_size: self.counter(),
            icmp_nat_size: 0,
        }
    }

    fn generation(&mut self) -> u64 {
        GENERATIONS[self.pick(4)]
    }

    /// Go `riir3b8IPCMessage`.
    fn ipc_message(&mut self) -> IPCMessage {
        let status = |g: &mut Lcg, ty: &str| IPCMessage { r#type: ty.into(), generation: g.generation(), status: g.one(STATUSES).into(), error: g.error(), ..Default::default() };
        match self.pick(12) {
            0 => IPCMessage { r#type: "register".into(), worker_index: INDEXES[self.pick(4)], binary_hash: self.one(HASHES).into(), ..Default::default() },
            1 => IPCMessage { r#type: "register_range".into(), worker_index: INDEXES[self.pick(4)], binary_hash: self.one(HASHES).into(), ..Default::default() },
            2 => IPCMessage { r#type: "register_proxy".into(), binary_hash: self.one(HASHES).into(), ..Default::default() },
            3 => {
                let ids = self.ids();
                let mut msg = status(self, "status");
                msg.rule_errors = self.error_map(&ids);
                msg.failed_rule_ids = GoSlice::appended(ids);
                msg
            }
            4 => {
                let ids = self.ids();
                let mut msg = status(self, "status");
                msg.range_errors = self.error_map(&ids);
                msg.failed_range_ids = GoSlice::appended(ids);
                msg
            }
            5 => {
                let mut msg = status(self, "status");
                msg.failed_site_ids = GoSlice::appended(self.ids());
                msg
            }
            6 => IPCMessage { r#type: "status".into(), generation: self.generation(), status: "draining".into(), active_rule_ids: GoSlice::appended(self.ids()), ..Default::default() },
            7 => IPCMessage { r#type: "status".into(), generation: self.generation(), status: "draining".into(), active_range_ids: GoSlice::appended(self.ids()), ..Default::default() },
            8 => {
                let stats: Vec<RuleStatsReport> = self.ids().into_iter().map(|id| self.rule_stats(id)).collect();
                IPCMessage { r#type: "stats".into(), stats: GoSlice::appended(stats), ..Default::default() }
            }
            9 => {
                let stats: Vec<RangeStatsReport> = self
                    .ids()
                    .into_iter()
                    .map(|id| {
                        let s = self.rule_stats(id);
                        RangeStatsReport {
                            range_id: s.rule_id,
                            active_conns: s.active_conns,
                            total_conns: s.total_conns,
                            rejected_conns: s.rejected_conns,
                            bytes_in: s.bytes_in,
                            bytes_out: s.bytes_out,
                            speed_in: s.speed_in,
                            speed_out: s.speed_out,
                            nat_table_size: s.nat_table_size,
                            icmp_nat_size: 0,
                        }
                    })
                    .collect();
                IPCMessage { r#type: "range_stats".into(), range_stats: GoSlice::appended(stats), ..Default::default() }
            }
            10 => {
                let domains = domains();
                let stats: Vec<SiteStatsReport> = self
                    .ids()
                    .into_iter()
                    .map(|id| SiteStatsReport {
                        site_id: id,
                        domain: domains[self.pick(domains.len())].clone(),
                        active_conns: self.counter(),
                        total_conns: self.counter(),
                        bytes_in: self.counter(),
                        bytes_out: self.counter(),
                        speed_in: self.counter(),
                        speed_out: self.counter(),
                    })
                    .collect();
                IPCMessage { r#type: "site_stats".into(), site_stats: GoSlice::from_vec(stats), ..Default::default() }
            }
            _ => IPCMessage { r#type: "status".into(), generation: self.generation(), status: "draining".into(), ..Default::default() },
        }
    }
}

#[test]
fn ipc_lines_match_go() {
    let want = lines("ipc_lines.jsonl");
    assert_eq!(want.len(), 600);
    let mut g = Lcg(0x3b8);
    for (i, want) in want.iter().enumerate() {
        let line = encode_ipc_line(&g.ipc_message()).unwrap();
        assert_eq!(line.last(), Some(&b'\n'));
        check("ipc_lines", i, want, &line[..line.len() - 1]);
        // And the lines decode back to the same bytes (the daemon side).
        let mut decoded = IPCMessage::default();
        json::unmarshal(want.as_bytes(), &mut decoded).unwrap();
        check("ipc_lines (decoded)", i, want, &json::marshal(&decoded).unwrap());
    }
}

#[test]
fn handoff_file_marshals_like_go() {
    let want = lines("handoff_marshal.jsonl");
    let mut g = Lcg(0x3b81);
    let kinds = ["rule", "range", "shared"];
    for (i, want) in want.iter().enumerate() {
        let mut records = Vec::new();
        for _ in 0..g.pick(4) {
            records.push(UserspaceWorkerHandoffRecord {
                kind: g.one(&kinds).into(),
                index: g.pick(40) as i64,
                pid: g.pick(1 << 22) as i64,
                start_ticks: g.next(),
                binary_hash: g.one(HASHES).into(),
            });
        }
        let owner_pid = g.pick(1 << 22) as i64;
        let sec = (g.next() % 4_000_000_000) as i64;
        let nsec = (g.next() % 1_000_000_000) as i64;
        let mut state = UserspaceWorkerHandoffState { format_version: 1, owner_pid, created_at: GoTime::unix(sec, nsec).utc(), workers: GoSlice::appended(records) };
        if i % 10 == 0 {
            state.workers = GoSlice::new();
        }
        check("handoff_marshal", i, want, &json::marshal(&state).unwrap());
        let mut decoded = UserspaceWorkerHandoffState::default();
        json::unmarshal(want.as_bytes(), &mut decoded).unwrap();
        check("handoff_marshal (decoded)", i, want, &json::marshal(&decoded).unwrap());
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct TlsCase ["app.riir3b8TLSCase"] {
        input: String => "in",
        err: String => "err",
        record: String => "record",
        sni: String => "sni",
    }
}

#[tokio::test]
async fn tls_client_hello_sni_matches_go() {
    for (i, want) in lines("tls_sni.jsonl").iter().enumerate() {
        let mut case = TlsCase::default();
        json::unmarshal(want.as_bytes(), &mut case).unwrap();
        let wire = unhex(&case.input);
        let mut br = PeekReader::new(&wire[..], SHARED_PROXY_TLS_READ_BUFFER_SIZE);
        let got = match peek_shared_proxy_client_hello(&mut br).await {
            Ok(record) => TlsCase { input: case.input.clone(), err: String::new(), record: hex(&record), sni: hex(&extract_sni(&record)) },
            Err(err) => TlsCase { input: case.input.clone(), err: format!("{err:#}"), ..Default::default() },
        };
        check("tls_sni", i, want, &json::marshal(&got).unwrap());
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct QuicStep ["app.riir3b8QUICStep"] {
        domain: String => "domain",
        complete: bool => "complete",
        err: String => "err",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct QuicCase ["app.riir3b8QUICCase"] {
        input: GoSlice<String> => "in",
        steps: GoSlice<QuicStep> => "steps",
    }
}

#[test]
fn quic_initial_sni_matches_go() {
    for (i, want) in lines("quic_sni.jsonl").iter().enumerate() {
        let mut case = QuicCase::default();
        json::unmarshal(want.as_bytes(), &mut case).unwrap();
        let mut acc = new_shared_quic_crypto_accumulator();
        let mut steps = Vec::new();
        for datagram in case.input.iter() {
            steps.push(match acc.feed(&unhex(datagram)) {
                Ok((domain, complete)) => QuicStep { domain: hex(&domain), complete, err: String::new() },
                Err(err) => QuicStep { domain: String::new(), complete: false, err: format!("{err:#}") },
            });
        }
        let got = QuicCase { input: case.input.clone(), steps: GoSlice::appended(steps) };
        check("quic_sni", i, want, &json::marshal(&got).unwrap());
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct HostCase ["app.riir3b8HostCase"] {
        input: String => "in",
        host: String => "host",
        err: String => "err",
        client_ip: String => "client_ip",
    }
}

#[test]
fn host_headers_match_go() {
    for (i, want) in lines("host_header.jsonl").iter().enumerate() {
        let mut case = HostCase::default();
        json::unmarshal(want.as_bytes(), &mut case).unwrap();
        let mut got = HostCase { input: case.input.clone(), client_ip: normalize_shared_proxy_client_ip(&case.input), ..Default::default() };
        match normalize_shared_proxy_host_header(&case.input) {
            Ok(host) => got.host = host,
            Err(err) => got.err = format!("{err:#}"),
        }
        check("host_header", i, want, &json::marshal(&got).unwrap());
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct DomainCase ["app.riir3b8DomainCase"] {
        input: String => "in",
        domain: String => "domain",
        err: String => "err",
    }
}

#[test]
fn site_domains_match_go() {
    let mut mismatches = Vec::new();
    for (i, want) in lines("site_domain.jsonl").iter().enumerate() {
        let mut case = DomainCase::default();
        json::unmarshal(want.as_bytes(), &mut case).unwrap();
        let mut got = DomainCase { input: case.input.clone(), ..Default::default() };
        match normalize_shared_site_domain(&case.input) {
            Ok(domain) => got.domain = domain,
            Err(err) => got.err = format!("{err:#}"),
        }
        let got = String::from_utf8(json::marshal(&got).unwrap()).unwrap();
        if &got != want {
            mismatches.push(format!("line {}: go {want}\n         rust {got}", i + 1));
        }
    }
    assert!(mismatches.is_empty(), "{} mismatches:\n{}", mismatches.len(), mismatches.join("\n"));
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct ScopeIn ["app.riir3b8ScopeIn"] {
        rules: GoSlice<Rule> => "rules",
        ranges: GoSlice<PortRange> => "ranges",
        sites: GoSlice<Site> => "sites",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct ScopeCase ["app.riir3b8ScopeCase"] {
        input: ScopeIn => "in",
        rule_ifaces: GoSlice<String> => "rule_ifaces",
        range_ifaces: GoSlice<String> => "range_ifaces",
        site_ifaces: GoSlice<String> => "site_ifaces",
    }
}

#[test]
fn listen_scope_releases_match_go() {
    // Go `riir3b8Secondary`.
    let secondary: SecondaryUplinkLookup =
        Arc::new(|_: &mut UserspaceUplinkRoutes, iface: &str, ip: &str| (iface == "ppp1" && ip == "198.51.100.7") || (iface == "vmbr1" && ip == "203.0.113.11"));
    for (i, want) in lines("listen_scope.jsonl").iter().enumerate() {
        let mut case = ScopeCase::default();
        json::unmarshal(want.as_bytes(), &mut case).unwrap();
        let input = case.input.clone();
        let mut rule_assign = vec![input.rules.to_vec()];
        let mut range_assign = vec![input.ranges.to_vec()];
        release_userspace_listen_interfaces(&mut rule_assign, &mut range_assign, &new_userspace_listen_scope_with(&input.rules, &input.ranges, &input.sites, secondary.clone()));
        let sites = release_shared_site_listen_interfaces(&input.sites, &new_userspace_listen_scope_with(&input.rules, &input.ranges, &input.sites, secondary.clone()));
        let got = ScopeCase {
            input: input.clone(),
            rule_ifaces: GoSlice::from_vec(rule_assign[0].iter().map(|r| r.in_interface.clone()).collect()),
            range_ifaces: GoSlice::from_vec(range_assign[0].iter().map(|r| r.in_interface.clone()).collect()),
            site_ifaces: GoSlice::from_vec(sites.iter().map(|s| s.listen_iface.clone()).collect()),
        };
        check("listen_scope", i, want, &json::marshal(&got).unwrap());
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct HandoffCase ["app.riir3b8HandoffCase"] {
        input: String => "in",
        mode: u32 => "mode" as "uint32",
        slots: GoSlice<String> => "slots",
        err: String => "err",
    }
}

/// Go `riir3b8HandoffInputs`.
fn handoff_inputs() -> Vec<(String, u32)> {
    let rec = |kind: &str, index: i64, pid: &str, ticks: &str, hash: &str| {
        let mut s = format!("{{\"kind\":\"{kind}\",\"index\":{index},\"pid\":{pid},\"start_ticks\":{ticks}");
        if !hash.is_empty() {
            s += &format!(",\"binary_hash\":\"{hash}\"");
        }
        s + "}"
    };
    let state = |version: &str, records: &[String]| {
        format!("{{\"format_version\":{version},\"owner_pid\":1,\"created_at\":\"2026-11-25T10:00:00.123456789Z\",\"workers\":[{}]}}", records.join(","))
    };
    let alive = |kind: &str, index: i64| rec(kind, index, "SELF_PID", "SELF_TICKS", "h");
    let dead = |kind: &str, index: i64| rec(kind, index, "DEAD_PID", "5", "");
    let many: Vec<String> = (0..4097).map(|i| dead("rule", i)).collect();
    let s = |x: &str| x.to_string();
    vec![
        (state("1", &[alive("rule", 3)]), 0o600),
        (state("1", &[alive("rule", 0), alive("range", 0), alive("shared", 7)]), 0o600),
        (state("1", &[dead("rule", 1), alive("range", 2)]), 0o600),
        (state("1", &[rec("rule", 1, "SELF_PID", "6", "")]), 0o600),
        (state("1", &[]), 0o600),
        (s(r#"{"format_version":1}"#), 0o600),
        (state("2", &[alive("rule", 3)]), 0o600),
        (state("0", &[]), 0o600),
        (state("1", &[alive("rule", 3)]), 0o644),
        (state("1", &[alive("rule", 3)]), 0o640),
        (state("1", &[alive("rule", 3)]), 0o700),
        (state("1", &[alive("rule", 3)]), 0o400),
        (state("1", &[alive("rule", 3), alive("rule", 3)]), 0o600),
        (state("1", &[dead("rule", 3), dead("rule", 3)]), 0o600),
        (state("1", &[dead("rule", 3), alive("rule", 3)]), 0o600),
        (state("1", &[alive("shared", 0), alive("shared", 1)]), 0o600),
        (state("1", &[alive("bogus", 0)]), 0o600),
        (state("1", &[alive("rule", -1)]), 0o600),
        (state("1", &[rec("rule", 1, "0", "SELF_TICKS", "")]), 0o600),
        (state("1", &[rec("rule", 1, "-4", "SELF_TICKS", "")]), 0o600),
        (state("1", &[rec("rule", 1, "SELF_PID", "0", "")]), 0o600),
        (state("1", &many), 0o600),
        (state("1", &many[..4096]), 0o600),
        (s(""), 0o600),
        (s("{"), 0o600),
        (s("[]"), 0o600),
        (s("null"), 0o600),
        (s(r#"{"format_version":"1"}"#), 0o600),
        (format!(r#"{{"FORMAT_VERSION":1,"Workers":[{}]}}"#, alive("rule", 9)), 0o600),
        (format!(r#"{{"format_version":1,"workers":[{}],"extra":true}}"#, alive("rule", 9)), 0o600),
        (s(r#"{"format_version":1,"workers":[{"kind":"rule","index":2,"pid":SELF_PID,"start_ticks":SELF_TICKS,"pid":DEAD_PID}]}"#), 0o600),
        (s(r#"{"format_version":1,"workers":null}"#), 0o600),
        (s(r#"{"format_version":1,"created_at":"yesterday"}"#), 0o600),
        (s(r#"{"format_version":1,"workers":[{"kind":"rule","index":1.5,"pid":SELF_PID,"start_ticks":SELF_TICKS}]}"#), 0o600),
        (s(r#"{"format_version":1} trailing"#), 0o600),
        (state("1", &[alive("rule", 1)]) + &" ".repeat(1 << 20), 0o600),
    ]
}

/// The Linux-only cases (`loadUserspaceWorkerHandoff` reads /proc and the
/// file's mode and owner). The fixture comes from the Go test binary on
/// Linux; both sides substitute their own pid.
#[cfg(target_os = "linux")]
#[test]
fn handoff_file_loads_like_go() {
    use std::os::unix::fs::PermissionsExt;
    use veer_app::kernel_runtime_hotrestart_linux::kernel_process_start_ticks;
    use veer_app::userspace_hotrestart::{load_userspace_worker_handoff, userspace_worker_handoff_path};

    let path = format!("{}/handoff_load.jsonl", dir());
    if !std::path::Path::new(&path).exists() {
        panic!("{path} is missing: generate it with tests/gocompat/userspace_handoff_fixture_test.go.txt on Linux");
    }
    let want = lines("handoff_load.jsonl");
    let pid = std::process::id().to_string();
    let ticks = kernel_process_start_ticks(std::process::id() as i64).unwrap().to_string();
    let inputs = handoff_inputs();
    assert_eq!(want.len(), inputs.len());
    for (i, ((input, mode), want)) in inputs.into_iter().zip(&want).enumerate() {
        let text = input.replace("SELF_PID", &pid).replace("SELF_TICKS", &ticks).replace("DEAD_PID", "2147483000");
        let dir = veer_gocompat::os::mkdir_temp("", "veer-handoff-fixture-*").unwrap();
        let sock = format!("{dir}/control.sock");
        let file = userspace_worker_handoff_path(&sock);
        std::fs::write(&file, text.as_bytes()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        let mut got = HandoffCase { input: if input.len() > 4096 { format!("LONG:{}", input.len()) } else { input.clone() }, mode, slots: GoSlice::new(), err: String::new() };
        match load_userspace_worker_handoff(&sock, true) {
            Ok(loaded) => {
                let mut slots: Vec<String> = loaded.iter().map(|(k, r)| format!("{}/{}/{}", k.kind, k.index, r.binary_hash)).collect();
                slots.sort();
                got.slots = GoSlice::from_vec(slots);
            }
            Err(err) => got.err = format!("{err:#}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
        // The size in "too large" depends on the substituted pid and ticks.
        let mut want = want.clone();
        if let Some(at) = want.find("is too large: ") {
            let start = at + "is too large: ".len();
            let end = start + want[start..].find(' ').unwrap();
            want.replace_range(start..end, &text.len().to_string());
        }
        // The field path of a JSON type error is veer-gocompat's (Go
        // 1.27 names the innermost struct; the text is only logged).
        let mut got_line = String::from_utf8(json::marshal(&got).unwrap()).unwrap();
        if let (Some(a), Some(b)) = (want.find("Go struct field "), got_line.find("Go struct field ")) {
            let (wa, ga) = (want[a..].find(" of type ").map(|x| a + x), got_line[b..].find(" of type ").map(|x| b + x));
            if let (Some(wa), Some(ga)) = (wa, ga) {
                got_line.replace_range(b..ga, &want[a..wa]);
            }
        }
        check("handoff_load", i, &want, got_line.as_bytes());
    }
}

#[test]
fn handoff_inputs_cover_the_go_list() {
    assert_eq!(handoff_inputs().len(), 36);
}
