//! Port of internal/app/plugin_firewall_bench_linux_test.go and
//! plugin_firewall_bench_ext_linux_test.go: BenchmarkFirewallProgram and
//! BenchmarkFirewallProgramStages as timing tests. Each case checks its
//! verdict with one run, then runs `VEER_XDP_PLUGIN_BENCH_REPEAT` times
//! (default 1000000; the repeat of 4d's BenchmarkKernelXDPPluginChain port)
//! with BPF_PROG_TEST_RUN and prints the kernel's ns/op, where Go's
//! benchmark picked b.N itself and printed ns/op of the wall clock.
//!
//! The rule set is Go's deployment-sized one, with one difference: Go drew
//! its generated source prefixes from math/rand (seeds 1 and 5), whose
//! sequence this does not reproduce; a SplitMix64 with the same seeds draws
//! them with Go's length mix and counts, so the tries hold as many prefixes
//! of the same shapes, at other addresses. The blocklist's generated
//! prefixes also skip the probe sources (Go's seed happened to miss them).

use super::ext::{fw_ct_key, fw_icmp, fw_set_key, fw_set_value, gcfg_value, monotonic_ns, FW_G_BAD_FLAGS, FW_G_BOGON, FW_G_CT, FW_G_PROTO, FW_PROTO_ICMP, FW_SET_BOGON};
use super::*;

/// Go `firewallBenchLimitedPort`.
const FIREWALL_BENCH_LIMITED_PORT: u32 = 9;

fn bench_repeat() -> u32 {
    std::env::var("VEER_XDP_PLUGIN_BENCH_REPEAT").ok().and_then(|raw| raw.parse().ok()).unwrap_or(1_000_000)
}

/// A deterministic generator in place of Go's `rand.New(rand.NewSource(seed))`
/// (SplitMix64).
struct BenchRng(u64);

impl BenchRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn intn(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

/// Go `firewallBenchRandomPrefix`: a public-looking prefix with a length
/// mix typical of allow lists: mostly /24 and host routes for IPv4, /32 to
/// /64 and hosts for IPv6.
fn firewall_bench_random_prefix(rng: &mut BenchRng, v6: bool) -> String {
    if v6 {
        let mut addr = [0u8; 16];
        addr[0..8].copy_from_slice(&rng.next_u64().to_be_bytes());
        addr[8..16].copy_from_slice(&rng.next_u64().to_be_bytes());
        addr[0] = 0x20 | (addr[0] & 0x1f); // 2000::/3
        const LENGTHS: [u32; 13] = [29, 32, 32, 36, 40, 44, 48, 48, 48, 56, 64, 64, 128];
        let ones = LENGTHS[rng.intn(LENGTHS.len())];
        mask_bytes(&mut addr, ones);
        return format!("{}/{ones}", std::net::Ipv6Addr::from(addr));
    }
    let mut addr = rng.next_u32().to_be_bytes();
    addr[0] = 1 + rng.intn(223) as u8; // 1.0.0.0 - 223.255.255.255
    const LENGTHS: [u32; 18] = [12, 16, 18, 20, 22, 23, 24, 24, 24, 24, 24, 26, 28, 29, 32, 32, 32, 32];
    let ones = LENGTHS[rng.intn(LENGTHS.len())];
    mask_bytes(&mut addr, ones);
    format!("{}/{ones}", std::net::Ipv4Addr::from(addr))
}

/// Go `firewallBenchCovers`.
fn firewall_bench_covers(cidr: &str, addrs: &[&str]) -> bool {
    let (network, ones) = parse_cidr(cidr);
    addrs.iter().any(|addr| {
        let mut bytes = ip_bytes(addr);
        if bytes.len() != network.len() {
            return false;
        }
        mask_bytes(&mut bytes, ones);
        bytes == network
    })
}

/// Go `firewallBenchPortPrefixes`: [lo, hi] as aligned power-of-two blocks
/// (port, prefix bits), as port_prefixes in the plugin's compile.rs.
fn firewall_bench_port_prefixes(lo: u16, hi: u16) -> Vec<(u16, u32)> {
    let mut out = Vec::new();
    let (mut a, b) = (lo as u32, hi as u32);
    while a <= b {
        let mut size = 1u32;
        while size < 65536 && a % (size * 2) == 0 && a + size * 2 - 1 <= b {
            size *= 2;
        }
        out.push((a as u16, 16 - size.trailing_zeros()));
        a += size;
    }
    out
}

/// Go `firewallBenchPolicy`.
#[derive(Default)]
struct FirewallBenchPolicy {
    slot: u16,
    protos: &'static [u8],
    ports: Vec<(u16, u16)>,
    /// Non-empty: scoped to these destinations.
    dsts: &'static [&'static str],
    default_drop: bool,
    /// Allowed.
    sources: &'static [&'static str],
    /// Dropped.
    drops: &'static [&'static str],
    /// Generated IPv4 source prefixes, mostly allowed.
    random4: usize,
    /// Generated IPv6 source prefixes, mostly allowed.
    random6: usize,
}

/// The probe sources no generated prefix may cover: each probe's verdict
/// must come from the entry the benchmark case names.
const FIREWALL_BENCH_AVOID: [&str; 5] = ["8.8.8.8", "203.0.113.5", "192.0.2.10", "2001:db8:100::5", "2001:db9::5"];

impl FirewallTestRig {
    /// Go `installRules`: one generation the way the plugin's compile.rs
    /// would write it for a busy host: 32 policies over 35 single ports and
    /// 7 ranges (tcp, udp, tcp+udp, two scoped to destinations), 1534 IPv4
    /// and 90 IPv6 source prefixes, 1002 and 66 of them on policy 1 (tcp
    /// 22), and six trusted sources. The policies cover disjoint ports, so
    /// each is its own port class and its class id is its slot.
    fn install_bench_rules(&self, gen: u8) {
        const TCP: &[u8] = &[FW_PROTO_TCP];
        const UDP: &[u8] = &[FW_PROTO_UDP];
        const BOTH: &[u8] = &[FW_PROTO_TCP, FW_PROTO_UDP];
        let single = |ports: &[u16]| ports.iter().map(|port| (*port, *port)).collect::<Vec<_>>();
        let p = |slot: u16, protos: &'static [u8], ports: Vec<(u16, u16)>, default_drop: bool, random4: usize| FirewallBenchPolicy { slot, protos, ports, default_drop, random4, ..Default::default() };
        let policies = vec![
            FirewallBenchPolicy {
                sources: &["203.0.113.0/24", "2001:db8:100::/48"],
                drops: &["203.0.113.66/32", "2001:db8:100:bad::/64"],
                random6: 64,
                ..p(1, TCP, single(&[22]), true, 1000)
            },
            p(2, TCP, single(&[21]), true, 16),
            p(3, TCP, single(&[25, 465, 587]), true, 24),
            FirewallBenchPolicy { dsts: &["10.0.0.53/32", "2001:db8:1::53/128"], random6: 4, ..p(4, BOTH, single(&[53]), true, 16) },
            p(5, TCP, single(&[110, 143]), true, 12),
            p(6, TCP, single(&[389, 636]), true, 8),
            FirewallBenchPolicy { dsts: &["10.0.1.0/24", "2001:db8:1:443::/64"], random6: 8, ..p(7, TCP, single(&[443]), true, 32) },
            p(8, UDP, single(&[500, 4500]), true, 16),
            p(9, TCP, single(&[993, 995]), true, 12),
            p(10, TCP, single(&[1433]), true, 8),
            p(11, UDP, single(&[1194]), true, 24),
            p(12, TCP, single(&[1521]), true, 8),
            p(13, BOTH, single(&[2049, 111]), true, 8),
            p(14, TCP, single(&[3306, 33060]), true, 16),
            FirewallBenchPolicy { random6: 4, ..p(15, BOTH, single(&[3389]), true, 24) },
            p(16, TCP, single(&[5432]), true, 16),
            p(17, TCP, vec![(5900, 5910)], true, 12),
            p(18, TCP, single(&[6379]), true, 8),
            FirewallBenchPolicy { random6: 4, ..p(19, TCP, single(&[8006]), true, 16) },
            p(20, TCP, single(&[8080]), true, 16),
            p(21, TCP, single(&[8443]), false, 32), // default allow, mostly a drop list
            p(22, TCP, vec![(9000, 9099)], true, 16),
            p(23, TCP, single(&[9200, 9300]), true, 8),
            p(24, TCP, vec![(10000, 10999)], true, 24),
            p(25, TCP, single(&[11211]), true, 8),
            p(26, UDP, vec![(27015, 27030)], false, 48), // default allow
            p(27, TCP, single(&[25565]), false, 32),     // default allow
            FirewallBenchPolicy { random6: 4, ..p(28, UDP, single(&[51820]), true, 16) },
            p(29, TCP, single(&[6443, 10250]), true, 16),
            p(30, TCP, vec![(2379, 2380)], true, 8),
            p(31, TCP, vec![(7000, 7999)], true, 16),
            p(32, BOTH, vec![(60000, 60100)], true, 16),
        ];
        let mut rng = BenchRng(1);
        let mut bits = std::collections::BTreeMap::<u32, u64>::new();
        for policy in &policies {
            self.install_bench_policy(gen, policy, &mut rng, &mut bits);
        }
        for (index, word) in bits {
            self.put("fw_port_bits", &index.to_ne_bytes(), &word.to_ne_bytes());
        }
        for cidr in ["192.0.2.10/32", "192.0.2.11/32", "198.51.100.0/29", "100.64.0.0/26", "2001:db8:ffff::1/128", "2001:db8:fffe::/64"] {
            self.source(gen, 0, cidr, false);
        }
    }

    /// Go `installPolicy`.
    fn install_bench_policy(&self, gen: u8, p: &FirewallBenchPolicy, rng: &mut BenchRng, bits: &mut std::collections::BTreeMap<u32, u64>) {
        let class = p.slot as u32;
        for proto in p.protos {
            for (lo, hi) in &p.ports {
                for (port, prefix) in firewall_bench_port_prefixes(*lo, *hi) {
                    self.put("fw_ports", &fw_port_key(gen, *proto, port, prefix), &class.to_ne_bytes());
                }
                for port in *lo as u32..=*hi as u32 {
                    *bits.entry(gen as u32 * 2048 + *proto as u32 * 1024 + (port >> 6)).or_default() |= 1 << (port & 63);
                }
            }
        }
        let mut class_value = [0u8; 4];
        if p.dsts.is_empty() {
            class_value[0..2].copy_from_slice(&p.slot.to_le_bytes());
        } else {
            class_value[2] = 1;
        }
        self.put("fw_class", &(gen as u32 * 1024 + class).to_ne_bytes(), &class_value);
        for cidr in p.dsts {
            self.destination(gen, p.slot, cidr, p.slot as u32);
        }
        self.policy(gen, p.slot as u32, p.default_drop);

        let mut seen = std::collections::BTreeSet::<String>::new();
        for cidr in p.sources {
            seen.insert(cidr.to_string());
            self.source(gen, p.slot, cidr, false);
        }
        for cidr in p.drops {
            seen.insert(cidr.to_string());
            self.source(gen, p.slot, cidr, true);
        }
        for v6 in [false, true] {
            let want = if v6 { p.random6 } else { p.random4 };
            let mut added = 0;
            while added < want {
                let cidr = firewall_bench_random_prefix(rng, v6);
                if seen.contains(&cidr) || firewall_bench_covers(&cidr, &FIREWALL_BENCH_AVOID) {
                    continue;
                }
                seen.insert(cidr.clone());
                // A default-drop policy mostly lists allowed sources, a
                // default-allow one mostly dropped sources.
                let drop = (rng.intn(10) == 0) != !p.default_drop;
                self.source(gen, p.slot, &cidr, drop);
                added += 1;
            }
        }
    }

    /// Go `installSynLimitedPolicy`: slot and class 250 on tcp 9, default
    /// allow, with a SYN limit no benchmark run reaches.
    fn install_bench_syn_limited_policy(&self, gen: u8) {
        const SLOT: u32 = 250;
        const CLASS: u32 = 250;
        self.set_port_bit(gen, FW_PROTO_TCP, FIREWALL_BENCH_LIMITED_PORT);
        self.put("fw_ports", &fw_port_key(gen, FW_PROTO_TCP, FIREWALL_BENCH_LIMITED_PORT as u16, 16), &CLASS.to_ne_bytes());
        self.bench_class(gen, CLASS, SLOT as u16);
        let index = (gen as u32 * 256 + SLOT).to_ne_bytes();
        self.put("fw_policy", &index, &[3, 0, 0, 0]);
        let mut limit = [0u8; 32];
        limit[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        limit[4..8].copy_from_slice(&3600u32.to_le_bytes());
        limit[8..12].copy_from_slice(&60u32.to_le_bytes());
        limit[12] = 64;
        limit[16..24].fill(0xff);
        self.put("fw_limit", &index, &limit);
    }

    /// Go `benchClass`.
    fn bench_class(&self, gen: u8, id: u32, slot: u16) {
        let mut value = [0u8; 4];
        value[0..2].copy_from_slice(&slot.to_le_bytes());
        self.put("fw_class", &(gen as u32 * 1024 + id).to_ne_bytes(), &value);
    }

    /// Go `benchPort`.
    fn bench_port(&self, gen: u8, proto: u8, port: u16, class: u32) {
        self.set_port_bit(gen, proto, port as u32);
        self.put("fw_ports", &fw_port_key(gen, proto, port, 16), &class.to_ne_bytes());
    }

    /// The timed part of a case: `repeat` runs, the kernel's ns/op printed.
    fn bench_time(&self, bench: &str, name: &str, prog: &Program, frame: &[u8], context: Option<&[u8]>, repeat: u32) -> u32 {
        let started = Instant::now();
        let result = self.run_program(prog, frame, context, repeat);
        let wall = started.elapsed();
        eprintln!("{bench}/{name}\t{repeat}\t{} ns/op (kernel)\t{:.1} ns/op (wall)", result.duration_ns, wall.as_nanos() as f64 / repeat as f64);
        result.retval
    }
}

/// Go `loadFirewallBenchRig`: the XDP entry point; a missing object fails.
fn load_bench_rig() -> Option<FirewallTestRig> {
    FirewallTestRig::load(false, true)
}

// BenchmarkFirewallProgram as a timing test: firewall.o per packet with
// BPF_PROG_TEST_RUN, including the empty tail call to the next plugin. The
// active generation holds a deployment-sized rule set (install_bench_rules).
// scripts/verify-plugin-release.sh (performance) gates Go's medians.
#[test]
#[ignore = "root: a timing test (BenchmarkFirewallProgram)"]
fn root_benchmark_firewall_program() {
    let Some(r) = load_bench_rig() else { return };
    let repeat = bench_repeat();
    const GEN: u8 = 1;
    r.install_bench_rules(GEN);
    r.install_bench_syn_limited_policy(GEN);

    let ssh = l4(6, 40000, 22);
    let vlan_allowed = fw_ethernet(0x0800, &[10], &fw_ipv4("203.0.113.5", "10.0.0.1", ssh.proto, 0, &fw_l4_bytes(ssh)));
    let limited = FIREWALL_BENCH_LIMITED_PORT as u16;
    for (name, frame, loaded, want) in [
        // fw_cfg still zero: generation 0 is empty, so the port bitmap lets
        // the packet through before any LPM lookup.
        ("not_loaded", fw_v4("8.8.8.8", "10.0.0.1", ssh), false, FW_VERDICT_PASS),
        ("unprotected_port_v4", fw_v4("8.8.8.8", "10.0.0.1", l4(6, 40000, 80)), true, FW_VERDICT_PASS),
        ("allowed_source_v4", fw_v4("203.0.113.5", "10.0.0.1", ssh), true, FW_VERDICT_PASS),
        ("dropped_source_v4", fw_v4("8.8.8.8", "10.0.0.1", ssh), true, FW_VERDICT_DROP),
        ("trusted_source_v4", fw_v4("192.0.2.10", "10.0.0.1", ssh), true, FW_VERDICT_PASS),
        ("allowed_source_v6", fw_v6("2001:db8:100::5", "2001:db8:1::22", &[], 0, ssh), true, FW_VERDICT_PASS),
        ("dropped_source_v6", fw_v6("2001:db9::5", "2001:db8:1::22", &[], 0, ssh), true, FW_VERDICT_DROP),
        ("vlan_allowed_source_v4", vlan_allowed.clone(), true, FW_VERDICT_PASS),
        // A SYN-limited policy: an established segment looks up the ban; a
        // SYN also counts in its window (the limit never trips here).
        ("limited_established_v4", fw_tcp("203.0.113.5", "10.0.0.1", 40000, limited, 0x10), true, FW_VERDICT_PASS),
        ("limited_syn_v4", fw_tcp("203.0.113.5", "10.0.0.1", 40000, limited, 0x02), true, FW_VERDICT_PASS),
    ] {
        if loaded {
            r.set_config(GEN as u32, FW_CFG_ACTIVE | FW_CFG_LOADED);
        } else {
            r.set_config(0, 0);
        }
        // Each source probe passes or drops for one reason only: the probes
        // sit outside every generated prefix, and slot 1 drops unlisted
        // sources, so a missing allow or trusted entry flips the verdict
        // instead of timing the wrong path.
        let got = r.run_program(r.prog(), &frame, None, 1).retval;
        r.check(name, got, want);
        if got != want {
            continue;
        }
        let got = r.bench_time("BenchmarkFirewallProgram", name, r.prog(), &frame, None, repeat);
        r.check(&format!("{name} (timed)"), got, want);
    }
    r.finish();
}

// BenchmarkFirewallProgramStages as a timing test: the firewall 1.1 stages
// per packet on top of the same rule set: connection tracking (a catch-all
// policy with the reply of a tracked connection, and without), blocklist
// sets of 1000 prefixes, bogon sources, reverse-path checks, an ICMP
// policy, policy source sets, and the tc_egress program that records
// connections.
//
// The reverse-path cases need a route lookup on an interface with
// forwarding on; VEER_FIREWALL_BENCH_IFINDEX names one (run it in a
// namespace with net.ipv4.ip_forward=1, a dummy interface and a default
// route through it), or they are left out (`skipped:`).
#[test]
#[ignore = "root: a timing test (BenchmarkFirewallProgramStages)"]
fn root_benchmark_firewall_program_stages() {
    let Some(r) = load_bench_rig() else { return };
    let repeat = bench_repeat();
    const GEN: u8 = 1;
    r.install_bench_rules(GEN);
    let egress = r.coll.program("tc_firewall_egress").unwrap_or_else(|| panic!("firewall.o has no tc_firewall_egress program"));

    // Catch-all policy: slot and class 240, default drop.
    const CATCH_ALL: u16 = 240;
    r.bench_class(GEN, CATCH_ALL as u32, CATCH_ALL);
    r.put("fw_policy", &(GEN as u32 * 256 + CATCH_ALL as u32).to_ne_bytes(), &[1, 1, 0, 0]);
    // ICMP echo requests: slot and class 241, default drop, 203.0.113.0/24
    // allowed.
    const ICMP: u16 = 241;
    r.put("fw_ports", &fw_port_key(GEN, FW_PROTO_ICMP, 8 << 8, 8), &(ICMP as u32).to_ne_bytes());
    r.bench_class(GEN, ICMP as u32, ICMP);
    r.put("fw_policy", &(GEN as u32 * 256 + ICMP as u32).to_ne_bytes(), &[1, 1, 0, 0]);
    r.source(GEN, ICMP, "203.0.113.0/24", false);
    // tcp 2300: slot and class 242, default drop, sources by sets 11 (miss)
    // then 12 (hit).
    const SETS: u16 = 242;
    r.bench_port(GEN, FW_PROTO_TCP, 2300, SETS as u32);
    r.bench_class(GEN, SETS as u32, SETS);
    r.put("fw_policy", &(GEN as u32 * 256 + SETS as u32).to_ne_bytes(), &[1, 1, 0, 0]);
    let mut px = [0u8; 40];
    px[1] = 2;
    px[8..10].copy_from_slice(&11u16.to_le_bytes());
    px[10..12].copy_from_slice(&12u16.to_le_bytes());
    r.put("fw_pext", &(GEN as u32 * 256 + SETS as u32).to_ne_bytes(), &px);
    r.put("fw_sets", &fw_set_key(12, "203.0.113.0/24"), &fw_set_value(0, 1));
    // Blocklist set 10: 1000 random prefixes plus 198.51.100.66; bogons.
    let mut rng = BenchRng(5);
    let mut listed = 0;
    while listed < 1000 {
        let cidr = firewall_bench_random_prefix(&mut rng, listed % 10 == 9);
        if firewall_bench_covers(&cidr, &["8.8.8.8", "2001:db8:5::20"]) {
            continue;
        }
        r.put("fw_sets", &fw_set_key(10, &cidr), &fw_set_value(0, 1));
        listed += 1;
    }
    r.put("fw_sets", &fw_set_key(10, "198.51.100.66/32"), &fw_set_value(0, 1));
    r.put("fw_sets", &fw_set_key(11, "100.100.0.0/16"), &fw_set_value(0, 1));
    for cidr in [
        "0.0.0.0/8",
        "127.0.0.0/8",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "198.18.0.0/15",
        "203.0.113.0/24",
        "224.0.0.0/3",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::/128",
        "::1/128",
        "2001:db8::/32",
        "fc00::/7",
        "ff00::/8",
    ] {
        r.put("fw_sets", &fw_set_key(FW_SET_BOGON, cidr), &fw_set_value(0, 1));
    }
    // Tracked connections: 10.0.0.1:40000 -> 198.51.100.20:443 and its IPv6
    // twin, plus the one the egress cases refresh.
    let mut tracked = [0u8; 16];
    tracked[0..8].copy_from_slice(&(monotonic_ns() + 3600 * 1_000_000_000).to_le_bytes()); // never refreshed during the run
    r.put("fw_ct", &fw_ct_key(FW_PROTO_TCP, "10.0.0.1", 40000, "198.51.100.20", 443), &tracked);
    r.put("fw_ct", &fw_ct_key(FW_PROTO_TCP, "2001:db8:1::22", 40000, "2001:db8:5::20", 443), &tracked);
    r.put("fw_ct", &fw_ct_key(FW_PROTO_TCP, "10.0.0.1", 40001, "198.51.100.20", 443), &tracked);

    let ifindex: u32 = std::env::var("VEER_FIREWALL_BENCH_IFINDEX").ok().and_then(|raw| raw.parse().ok()).unwrap_or(0);
    let reply4 = fw_tcp("198.51.100.20", "10.0.0.1", 443, 40000, 0x10);
    let reply6 = fw_tcp("2001:db8:5::20", "2001:db8:1::22", 443, 40000, 0x10);
    let unprotected = fw_tcp("8.8.8.8", "10.0.0.1", 40000, 80, 0x10);

    /// One case: gcfg flags, catch-all class, blocklists, frame, the
    /// egress program or not, the ingress interface or not, the verdict.
    struct Case {
        name: &'static str,
        flags: u32,
        any: u16,
        blocks: &'static [u16],
        frame: Vec<u8>,
        egress: bool,
        ifindex: bool,
        want: u32,
    }
    let case = |name: &'static str, flags: u32, any: u16, blocks: &'static [u16], frame: Vec<u8>, want: u32| Case { name, flags, any, blocks, frame, egress: false, ifindex: false, want };
    let cases = vec![
        case("base_unprotected_v4", 0, 0, &[], unprotected.clone(), FW_VERDICT_PASS),
        case("ct_on_unprotected_v4", FW_G_CT, 0, &[], unprotected.clone(), FW_VERDICT_PASS),
        case("ct_established_v4", FW_G_CT, CATCH_ALL, &[], reply4.clone(), FW_VERDICT_PASS),
        case("ct_established_v6", FW_G_CT, CATCH_ALL, &[], reply6, FW_VERDICT_PASS),
        case("ct_untracked_drop_v4", FW_G_CT, CATCH_ALL, &[], fw_tcp("198.51.100.21", "10.0.0.1", 443, 40000, 0x10), FW_VERDICT_DROP),
        case("catchall_no_ct_drop_v4", 0, CATCH_ALL, &[], reply4, FW_VERDICT_DROP),
        case("blocklist_pass_v4", 0, 0, &[10], unprotected.clone(), FW_VERDICT_PASS),
        case("blocklist_drop_v4", 0, 0, &[10], fw_tcp("198.51.100.66", "10.0.0.1", 40000, 80, 0x10), FW_VERDICT_DROP),
        case("blocklist_pass_v6", 0, 0, &[10], fw_tcp("2001:db8:5::20", "2001:db8:1::22", 40000, 80, 0x10), FW_VERDICT_PASS),
        case("bogon_pass_v4", FW_G_BOGON, 0, &[], unprotected.clone(), FW_VERDICT_PASS),
        case("bogon_drop_v4", FW_G_BOGON, 0, &[], fw_tcp("10.1.2.3", "10.0.0.1", 40000, 80, 0x10), FW_VERDICT_DROP),
        case("bad_flags_pass_v4", FW_G_BAD_FLAGS, 0, &[], unprotected.clone(), FW_VERDICT_PASS),
        Case { ifindex: true, ..case("urpf_strict_pass_v4", 32, 0, &[], unprotected.clone(), FW_VERDICT_PASS) },
        Case { ifindex: true, ..case("urpf_loose_pass_v4", 16, 0, &[], unprotected.clone(), FW_VERDICT_PASS) },
        case("icmp_allowed_v4", FW_G_PROTO, 0, &[], fw_icmp("203.0.113.9", "10.0.0.1", 8, 0, &[]), FW_VERDICT_PASS),
        case("icmp_dropped_v4", FW_G_PROTO, 0, &[], fw_icmp("8.8.8.8", "10.0.0.1", 8, 0, &[]), FW_VERDICT_DROP),
        case("source_set_allowed_v4", 0, 0, &[], fw_tcp("203.0.113.5", "10.0.0.1", 40000, 2300, 0x02), FW_VERDICT_PASS),
        Case { egress: true, ..case("egress_ct_off", 0, 0, &[], fw_tcp("10.0.0.1", "198.51.100.20", 40001, 443, 0x10), 0) },
        Case { egress: true, ..case("egress_tracked_v4", FW_G_CT, 0, &[], fw_tcp("10.0.0.1", "198.51.100.20", 40001, 443, 0x10), 0) },
        Case { egress: true, ..case("egress_untracked_ack_v4", FW_G_CT, 0, &[], fw_tcp("10.0.0.1", "198.51.100.20", 40002, 443, 0x10), 0) },
    ];
    let skb = [0u8; 192];
    for tc in &cases {
        if tc.ifindex && ifindex == 0 {
            eprintln!("skipped: BenchmarkFirewallProgramStages/{}: VEER_FIREWALL_BENCH_IFINDEX is not set", tc.name);
            continue;
        }
        r.set_config(GEN as u32, FW_CFG_ACTIVE | FW_CFG_LOADED);
        r.put("fw_gcfg", &(GEN as u32).to_ne_bytes(), &gcfg_value(tc.flags, tc.any, tc.blocks));
        let mut md = [0u8; 24];
        let (prog, context): (&Program, Option<&[u8]>) = if tc.egress {
            (egress, Some(&skb[..]))
        } else if tc.ifindex {
            md[4..8].copy_from_slice(&(tc.frame.len() as u32).to_le_bytes());
            md[12..16].copy_from_slice(&ifindex.to_le_bytes());
            (r.prog(), Some(&md[..]))
        } else {
            (r.prog(), None)
        };
        let got = r.run_program(prog, &tc.frame, context, 1).retval;
        if !tc.egress {
            r.check(tc.name, got, tc.want);
            if got != tc.want {
                continue;
            }
        }
        r.bench_time("BenchmarkFirewallProgramStages", tc.name, prog, &tc.frame, context, repeat);
    }
    r.finish();
}
