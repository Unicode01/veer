//! Port of internal/app/plugin_firewall_prog_linux_test.go (group 4f); the
//! firewall 1.1 stages of plugin_firewall_prog_ext_linux_test.go are in
//! `ext`, the two benchmarks (plugin_firewall_bench_linux_test.go and
//! plugin_firewall_bench_ext_linux_test.go) in `bench`.
//!
//! Runs both entry points of plugins/firewall's firewall.o, xdp_firewall and
//! tc_firewall, with BPF_PROG_TEST_RUN against crafted frames. Map contents
//! follow the layouts plugins/firewall/src/compile.rs writes;
//! `firewall_map_keys_match_compiler` pins both to the same bytes (literals
//! of plugins/firewall/src/tests.rs, as Go kept them).
//!
//! The object is the plugin's built firewall.o in the bundled plugins
//! directory (`VEER_TEST_PLUGINS_DIR`, default this checkout's plugins/),
//! which Go read from the repository root. When it is not built the tests
//! compile firewall.bpf.c with build.sh's flags, once per process (`clang`
//! on PATH; without it they print `skipped:`, and fail under
//! `VEER_TEST_REQUIRE_CLANG=1`). Loading programs needs root: the program
//! tests are `#[ignore]`d `root_*` tests (no namespace needed, but the
//! runner keeps them in its private one: BPF_PROG_TEST_RUN delivers on that
//! namespace's lo).
//!
//! Differences of harness: Go's subtests (the two entry points, the table
//! cases) run in turn inside one Rust test. As with Go's subtests, a failed
//! case or entry point does not stop the others: case failures are
//! collected, and the test fails at the end with all of them.

mod bench;
mod ext;

use std::cell::RefCell;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use veer_ebpf::program::RunOptions;
use veer_ebpf::{Collection, CollectionSpec, Map, Program};

// ---- the layout constants of plugin_firewall_prog_linux_test.go ----

const FW_VERDICT_DROP: u32 = 1;
/// Also what an empty dispatcher continue slot returns.
const FW_VERDICT_PASS: u32 = 2;

const FW_CFG_HAS_L3: u32 = 1;
const FW_CFG_ACTIVE: u32 = 2;
const FW_CFG_LOADED: u32 = 4;

const FW_PROTO_TCP: u8 = 0;
const FW_PROTO_UDP: u8 = 1;

const FW_CNT_PASS: u32 = 0;
const FW_CNT_DROP: u32 = 1;
const FW_CNT_TRUSTED: u32 = 2;
const FW_CNT_EVASIVE: u32 = 3;

// ---- keys ----

/// Lowercase hex, as Go's `hex.EncodeToString`.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap_or_else(|err| panic!("parse {text}: {err}"))
}

/// Go `net.ParseIP(text).To4()`, else `To16()`: 4 bytes for IPv4, 16 for
/// IPv6.
fn ip_bytes(text: &str) -> Vec<u8> {
    match ip(text) {
        IpAddr::V4(addr) => addr.octets().to_vec(),
        IpAddr::V6(addr) => addr.octets().to_vec(),
    }
}

/// Go `copy(dst, net.ParseIP(text).To4())`: an IPv6 address that is not
/// IPv4-mapped has no To4 and copies nothing (zeros).
fn ip_bytes4(text: &str) -> [u8; 4] {
    match ip(text) {
        IpAddr::V4(addr) => addr.octets(),
        IpAddr::V6(addr) => addr.to_ipv4_mapped().map(|v4| v4.octets()).unwrap_or_default(),
    }
}

/// Go `net.ParseIP(text).To16()`: an IPv4 address as ::ffff:a.b.c.d.
fn ip_bytes16(text: &str) -> [u8; 16] {
    match ip(text) {
        IpAddr::V4(addr) => addr.to_ipv6_mapped().octets(),
        IpAddr::V6(addr) => addr.octets(),
    }
}

fn is_v4(text: &str) -> bool {
    ip(text).is_ipv4()
}

/// Clears the bits of `bytes` past the first `ones` (Go's `IP.Mask`).
fn mask_bytes(bytes: &mut [u8], ones: u32) {
    for (i, byte) in bytes.iter_mut().enumerate() {
        let bits = ones as i64 - 8 * i as i64;
        *byte &= match bits {
            8.. => 0xff,
            1..=7 => 0xffu8 << (8 - bits),
            _ => 0,
        };
    }
}

/// Go `net.ParseCIDR`: the network's address (4 or 16 bytes) and its
/// prefix length.
fn parse_cidr(cidr: &str) -> (Vec<u8>, u32) {
    let (addr, len) = cidr.split_once('/').unwrap_or_else(|| panic!("invalid CIDR address: {cidr}"));
    let mut bytes = ip_bytes(addr);
    let ones: u32 = len.parse().unwrap_or_else(|err| panic!("invalid CIDR address {cidr}: {err}"));
    assert!(ones as usize <= bytes.len() * 8, "invalid CIDR address: {cidr}");
    mask_bytes(&mut bytes, ones);
    (bytes, ones)
}

/// Go `fwPortKey`: struct fw_port_key.
fn fw_port_key(gen: u8, proto: u8, port: u16, prefix: u32) -> Vec<u8> {
    let mut b = vec![0u8; 8];
    b[0..4].copy_from_slice(&(16 + prefix).to_le_bytes());
    b[4] = gen;
    b[5] = proto;
    b[6..8].copy_from_slice(&port.to_be_bytes());
    b
}

/// Go `fwAddrKey`: struct fw_addr4_key or fw_addr6_key.
fn fw_addr_key(gen: u8, id: u16, cidr: &str) -> Vec<u8> {
    let (addr, ones) = parse_cidr(cidr);
    let mut b = vec![0u8; 8];
    b[0..4].copy_from_slice(&(32 + ones).to_le_bytes());
    b[4] = gen;
    b[6..8].copy_from_slice(&id.to_be_bytes());
    b.extend_from_slice(&addr);
    b
}

// TestFirewallMapKeysMatchCompiler.
#[test]
fn firewall_map_keys_match_compiler() {
    // Literals from plugins/firewall/src/tests.rs.
    for (got, want) in [
        (fw_port_key(1, FW_PROTO_TCP, 22, 16), "2000000001000016"),
        (fw_port_key(1, FW_PROTO_TCP, 10022, 15), "1f00000001002726"),
        (fw_addr_key(1, 1, "203.0.113.0/24"), "3800000001000001cb007100"),
        (fw_addr_key(1, 0, "192.0.2.10/32"), "4000000001000000c000020a"),
        (fw_addr_key(1, 2, "2001:db8::/32"), "400000000100000220010db8000000000000000000000000"),
    ] {
        assert_eq!(hex(&got), want, "key = {}, want {want}", hex(&got));
    }
}

// ---- the object ----

/// The firewall object's bytes: plugins/firewall/firewall.o as the plugin
/// build left it, else firewall.bpf.c compiled with build.sh's flags (once
/// per process). Err: why there is none (the compile skip printed its own
/// line too; with `VEER_TEST_REQUIRE_CLANG=1` it panicked instead).
pub(crate) fn firewall_object() -> Result<&'static [u8], String> {
    static OBJECT: OnceLock<Result<Vec<u8>, String>> = OnceLock::new();
    OBJECT
        .get_or_init(|| {
            let dir = crate::plugin_integration_test_support::bundled_plugins_source_dir().join("firewall");
            let built = dir.join("firewall.o");
            if let Ok(data) = std::fs::read(&built) {
                return Ok(data);
            }
            let tmp = crate::db::test_support::TempDir::new();
            let object = tmp.0.join("firewall.o");
            // plugins/firewall/build.sh: BPF v1, as the release builds it.
            if !crate::dataplane_perf_test_support::compile_bpf_object_with_flags(&dir.join("firewall.bpf.c"), &object, &["-O2", "-g", "-target", "bpf", "-mcpu=v1"]) {
                return Err(format!("{} not built (scripts/build-plugin-ebpf.sh) and firewall.bpf.c did not compile", built.display()));
            }
            std::fs::read(&object).map_err(|err| format!("read {}: {err}", object.display()))
        })
        .as_ref()
        .map(|data| data.as_slice())
        .map_err(Clone::clone)
}

fn panic_message(panic: &(dyn std::any::Any + Send)) -> String {
    match (panic.downcast_ref::<&str>(), panic.downcast_ref::<String>()) {
        (Some(text), _) => text.to_string(),
        (_, Some(text)) => text.clone(),
        _ => "panic".to_string(),
    }
}

/// The map entries of rules that drop all but the replies to what this side
/// opens (generation 0: a catch-all policy that drops, connection tracking
/// on), as map, key and value; the last one turns them on.
pub(crate) fn firewall_replies_only_entries() -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
    let (generation, flags) = (0u32.to_le_bytes(), (FW_CFG_ACTIVE | FW_CFG_LOADED).to_le_bytes());
    vec![
        ("fw_class", 1u32.to_ne_bytes().to_vec(), vec![1, 0, 0, 0]),
        ("fw_policy", 1u32.to_ne_bytes().to_vec(), vec![1, 1, 0, 0]),
        ("fw_gcfg", 0u32.to_ne_bytes().to_vec(), ext::gcfg_value(ext::FW_G_CT, 1, &[]).to_vec()),
        ("fw_cfg", 0u32.to_ne_bytes().to_vec(), [generation, flags].concat()),
    ]
}

// ---- the rig ----

/// Go `firewallTestRig`: one entry point of firewall.o, xdp_firewall, or
/// tc_firewall, the hook's tc_fallback for interfaces without native XDP.
/// Both share the maps and the filter code; `run` translates TC verdicts
/// into the XDP ones, so every test states its expectations once.
struct FirewallTestRig {
    coll: Collection,
    tc: bool,
    /// Failed table cases (Go's failed subtests), reported by `finish`.
    failures: RefCell<Vec<String>>,
}

/// Go `forEachFirewallProgram`: runs `test` against "xdp" and then "tc",
/// each with freshly loaded maps; a failure of one does not stop the other.
fn for_each_firewall_program(test: impl Fn(&FirewallTestRig)) {
    let mut failed = Vec::new();
    for tc in [false, true] {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let Some(r) = FirewallTestRig::load(tc, false) else { return };
            test(&r);
            r.finish();
        }));
        if let Err(panic) = outcome {
            failed.push(format!("{}: {}", if tc { "tc" } else { "xdp" }, panic_message(panic.as_ref())));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

impl FirewallTestRig {
    /// Go `loadFirewallTestRig` (`required`: `loadFirewallBenchRig`, which
    /// fails instead of skipping when the object is missing). None: skipped.
    fn load(tc: bool, required: bool) -> Option<FirewallTestRig> {
        let object = match firewall_object() {
            Ok(object) => object,
            Err(reason) if required => panic!("{reason}"),
            Err(reason) => {
                eprintln!("skipped: {reason}");
                return None;
            }
        };
        if !rustix::process::geteuid().is_root() {
            eprintln!("skipped: loading BPF programs needs root");
            return None;
        }
        let _ = veer_ebpf::features::remove_memlock();
        let spec = CollectionSpec::from_bytes(object).unwrap_or_else(|err| panic!("load spec: {err}"));
        let coll = Collection::new(&spec).unwrap_or_else(|err| panic!("load firewall.o: {err}"));
        let rig = FirewallTestRig { coll, tc, failures: RefCell::new(Vec::new()) };
        rig.prog();
        Some(rig)
    }

    fn mode(&self) -> &'static str {
        if self.tc {
            "tc"
        } else {
            "xdp"
        }
    }

    /// The entry point under test.
    fn prog(&self) -> &Program {
        let name = if self.tc { "tc_firewall" } else { "xdp_firewall" };
        self.coll.program(name).unwrap_or_else(|| panic!("firewall.o has no program {name}"))
    }

    fn map(&self, name: &str) -> &Map {
        self.coll.map(name).unwrap_or_else(|| panic!("firewall.o has no map {name}"))
    }

    /// Go `t.Fatalf`: fails the test now, with the cases that failed
    /// before.
    fn fatal(&self, message: String) -> ! {
        let failures = self.failures.borrow();
        if failures.is_empty() {
            panic!("{}: {message}", self.mode());
        }
        panic!("{}: {message}\nfailed before:\n  {}", self.mode(), failures.join("\n  "));
    }

    /// One table case (a Go subtest): records a wrong verdict and goes on.
    fn check(&self, name: &str, got: u32, want: u32) {
        if got != want {
            eprintln!("{}/{name}: verdict = {got}, want {want}", self.mode());
            self.failures.borrow_mut().push(format!("{name}: verdict = {got}, want {want}"));
        }
    }

    /// Fails the test if a case failed.
    fn finish(&self) {
        let failures = self.failures.borrow();
        assert!(failures.is_empty(), "{}: {} case(s) failed:\n  {}", self.mode(), failures.len(), failures.join("\n  "));
    }

    fn put(&self, map_name: &str, key: &[u8], value: &[u8]) {
        if let Err(err) = self.map(map_name).put_raw(key, value) {
            self.fatal(format!("put {map_name}: {err}"));
        }
    }

    fn set_config(&self, gen: u32, flags: u32) {
        let mut value = [0u8; 8];
        value[0..4].copy_from_slice(&gen.to_le_bytes());
        value[4..8].copy_from_slice(&flags.to_le_bytes());
        self.put("fw_cfg", &0u32.to_ne_bytes(), &value);
    }

    /// Sets `port`'s bit in fw_port_bits.
    fn set_port_bit(&self, gen: u8, proto: u8, port: u32) {
        let index = (gen as u32 * 2048 + proto as u32 * 1024 + (port >> 6)).to_ne_bytes();
        let mut word = [0u8; 8];
        if self.map("fw_port_bits").lookup_raw(&index, &mut word).is_err() {
            word = [0u8; 8];
        }
        let word = u64::from_ne_bytes(word) | 1 << (port & 63);
        self.put("fw_port_bits", &index, &word.to_ne_bytes());
    }

    fn protect_ports(&self, gen: u8, proto: u8, from: u16, to: u16, class: u32) {
        for port in from as u32..=to as u32 {
            self.set_port_bit(gen, proto, port);
            self.put("fw_ports", &fw_port_key(gen, proto, port as u16, 16), &class.to_ne_bytes());
        }
    }

    fn class(&self, gen: u8, id: u32, any_policy: u16, scoped: bool) {
        let mut value = [0u8; 4];
        value[0..2].copy_from_slice(&any_policy.to_le_bytes());
        if scoped {
            value[2] = 1;
        }
        self.put("fw_class", &(gen as u32 * 1024 + id).to_ne_bytes(), &value);
    }

    fn policy(&self, gen: u8, slot: u32, default_drop: bool) {
        self.put("fw_policy", &(gen as u32 * 256 + slot).to_ne_bytes(), &[1, default_drop as u8, 0, 0]);
    }

    fn source(&self, gen: u8, slot: u16, cidr: &str, drop: bool) {
        let key = fw_addr_key(gen, slot, cidr);
        let name = if key.len() == 24 { "fw_src6" } else { "fw_src4" };
        self.put(name, &key, &[drop as u8, 0, 0, 0]);
    }

    fn destination(&self, gen: u8, class: u16, cidr: &str, slot: u32) {
        let key = fw_addr_key(gen, class, cidr);
        let name = if key.len() == 24 { "fw_dst6" } else { "fw_dst4" };
        self.put(name, &key, &slot.to_ne_bytes());
    }

    /// A per-CPU counter summed over the CPUs.
    fn per_cpu_sum(&self, map_name: &str, key: u32, what: &str) -> u64 {
        let values: Vec<u64> = self.map(map_name).lookup_per_cpu(&key).unwrap_or_else(|err| self.fatal(format!("{what}: {err}")));
        values.iter().fold(0u64, |total, v| total.wrapping_add(*v))
    }

    fn counter(&self, slot: u32, counter: u32) -> u64 {
        self.per_cpu_sum("fw_stats", slot * 4 + counter, "read counter")
    }

    /// One BPF_PROG_TEST_RUN of `prog`.
    fn run_program(&self, prog: &Program, frame: &[u8], context: Option<&[u8]>, repeat: u32) -> veer_ebpf::sys::TestRunResult {
        prog.run(&RunOptions { data: frame, data_out_size: 0, repeat, context }).unwrap_or_else(|err| self.fatal(format!("run: {err}")))
    }

    /// Go `run`: FW_VERDICT_DROP or FW_VERDICT_PASS; for TC, TC_ACT_SHOT and
    /// TC_ACT_UNSPEC. Any other TC verdict comes back as 1000 + the verdict.
    fn run(&self, frame: &[u8], ingress_ifindex: u32) -> u32 {
        if self.tc {
            // XDP runs deliver on lo unless told otherwise; so does this.
            let ingress_ifindex = if ingress_ifindex == 0 { 1 } else { ingress_ifindex };
            let mut ctx = [0u8; 192]; // struct __sk_buff
            ctx[36..40].copy_from_slice(&ingress_ifindex.to_le_bytes());
            let ret = self.run_program(self.prog(), frame, Some(&ctx), 1).retval;
            return match ret as i32 {
                2 => FW_VERDICT_DROP,  // TC_ACT_SHOT
                -1 => FW_VERDICT_PASS, // TC_ACT_UNSPEC: on to the Veer core
                _ => 1000u32.wrapping_add(ret),
            };
        }
        // struct xdp_md: data, data_end, data_meta, ingress_ifindex,
        // rx_queue_index, egress_ifindex.
        let mut ctx = [0u8; 24];
        let context = if ingress_ifindex != 0 {
            ctx[4..8].copy_from_slice(&(frame.len() as u32).to_le_bytes());
            ctx[12..16].copy_from_slice(&ingress_ifindex.to_le_bytes());
            Some(&ctx[..])
        } else {
            None
        };
        self.run_program(self.prog(), frame, context, 1).retval
    }

    // ---- SYN limits, bans and the drop log (P1) ----

    /// Go `limitedPolicy`: a policy with a SYN limit, the way compile.rs
    /// writes it.
    #[allow(clippy::too_many_arguments)]
    fn limited_policy(&self, gen: u8, slot: u32, default_drop: bool, max_new: u32, window: u32, ban: u32, v6_prefix: u8) {
        let index = (gen as u32 * 256 + slot).to_ne_bytes();
        self.put("fw_policy", &index, &[FW_POLICY_VALID | FW_POLICY_LIMIT, default_drop as u8, 0, 0]);
        let mut limit = [0u8; 32];
        limit[0..4].copy_from_slice(&max_new.to_le_bytes());
        limit[4..8].copy_from_slice(&window.to_le_bytes());
        limit[8..12].copy_from_slice(&ban.to_le_bytes());
        limit[12] = v6_prefix;
        limit[16..32].fill(0xff);
        mask_bytes(&mut limit[16..32], v6_prefix as u32);
        self.put("fw_limit", &index, &limit);
    }

    fn set_log(&self, interval_ns: u64, tolerance_ns: u64) {
        let mut value = [0u8; 16];
        value[0..8].copy_from_slice(&interval_ns.to_le_bytes());
        value[8..16].copy_from_slice(&tolerance_ns.to_le_bytes());
        self.put("fw_log_cfg", &0u32.to_ne_bytes(), &value);
    }

    fn lcounter(&self, slot: u32, counter: u32) -> u64 {
        self.per_cpu_sum("fw_lstats", slot * 4 + counter, "read limit counter")
    }

    fn banned(&self, slot: u16, src: &str, prefix: u32) -> bool {
        matches!(self.map("fw_ban").lookup_bytes(&fw_limit_key_bytes(slot, src, prefix)), Ok(Some(_)))
    }
}

// ---- frames ----

/// Go `fwL4`.
#[derive(Clone, Copy)]
struct FwL4 {
    /// 6 or 17.
    proto: u8,
    src: u16,
    dst: u16,
}

const fn l4(proto: u8, src: u16, dst: u16) -> FwL4 {
    FwL4 { proto, src, dst }
}

/// Go `fwL4Bytes`: a TCP SYN header or a UDP header.
fn fw_l4_bytes(l4: FwL4) -> Vec<u8> {
    if l4.proto == 6 {
        let mut b = vec![0u8; 20];
        b[0..2].copy_from_slice(&l4.src.to_be_bytes());
        b[2..4].copy_from_slice(&l4.dst.to_be_bytes());
        b[12] = 5 << 4;
        b[13] = 0x02; // SYN
        return b;
    }
    let mut b = vec![0u8; 8];
    b[0..2].copy_from_slice(&l4.src.to_be_bytes());
    b[2..4].copy_from_slice(&l4.dst.to_be_bytes());
    b[4..6].copy_from_slice(&8u16.to_be_bytes());
    b
}

/// Go `fwIPv4` (no checksum, as Go's).
fn fw_ipv4(src: &str, dst: &str, proto: u8, frag_off: u16, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 20];
    b[0] = 0x45;
    b[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    b[6..8].copy_from_slice(&frag_off.to_be_bytes());
    b[8] = 64;
    b[9] = proto;
    b[12..16].copy_from_slice(&ip_bytes4(src));
    b[16..20].copy_from_slice(&ip_bytes4(dst));
    b.extend_from_slice(payload);
    b
}

/// Go `fwIPv6`: `ext` lists extension headers (next-header values) between
/// the fixed header and l4; a 44 is a fragment header with `frag_off`.
fn fw_ipv6(src: &str, dst: &str, ext: &[u8], frag_off: u16, l4proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 40];
    b[0] = 0x60;
    b[7] = 64;
    b[8..24].copy_from_slice(&ip_bytes16(src));
    b[24..40].copy_from_slice(&ip_bytes16(dst));
    let mut chain = Vec::new();
    for (i, kind) in ext.iter().enumerate() {
        let mut h = [0u8; 8];
        h[0] = ext.get(i + 1).copied().unwrap_or(l4proto);
        if *kind == 44 {
            h[2..4].copy_from_slice(&frag_off.to_be_bytes());
        }
        chain.extend_from_slice(&h);
    }
    b[6] = ext.first().copied().unwrap_or(l4proto);
    b[4..6].copy_from_slice(&((chain.len() + payload.len()) as u16).to_be_bytes());
    b.extend_from_slice(&chain);
    b.extend_from_slice(payload);
    b
}

/// Go `fwEthernet`: two tags are 802.1ad (0x88a8) outside 802.1Q.
fn fw_ethernet(ethertype: u16, tags: &[u16], payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2];
    for (i, tag) in tags.iter().enumerate() {
        let tpid: u16 = if i == 0 && tags.len() == 2 { 0x88a8 } else { 0x8100 };
        b.extend_from_slice(&tpid.to_be_bytes());
        b.extend_from_slice(&tag.to_be_bytes());
    }
    b.extend_from_slice(&ethertype.to_be_bytes());
    b.extend_from_slice(payload);
    b
}

/// Go `fwPPPoE`: a PPPoE session frame.
fn fw_pppoe(ppp_proto: u16, payload: &[u8]) -> Vec<u8> {
    let mut h = vec![0x11, 0x00, 0x00, 0x01, 0, 0];
    h[4..6].copy_from_slice(&((2 + payload.len()) as u16).to_be_bytes());
    h.extend_from_slice(&ppp_proto.to_be_bytes());
    h.extend_from_slice(payload);
    fw_ethernet(0x8864, &[], &h)
}

fn fw_v4(src: &str, dst: &str, l4: FwL4) -> Vec<u8> {
    fw_ethernet(0x0800, &[], &fw_ipv4(src, dst, l4.proto, 0, &fw_l4_bytes(l4)))
}

fn fw_v6(src: &str, dst: &str, ext: &[u8], frag_off: u16, l4: FwL4) -> Vec<u8> {
    fw_ethernet(0x86dd, &[], &fw_ipv6(src, dst, ext, frag_off, l4.proto, &fw_l4_bytes(l4)))
}

/// Go `fwTCP`: a TCP segment with the given flags (fw_l4_bytes always sends
/// a SYN).
fn fw_tcp(src: &str, dst: &str, sport: u16, dport: u16, flags: u8) -> Vec<u8> {
    let mut b = vec![0u8; 20];
    b[0..2].copy_from_slice(&sport.to_be_bytes());
    b[2..4].copy_from_slice(&dport.to_be_bytes());
    b[12] = 5 << 4;
    b[13] = flags;
    if is_v4(src) {
        return fw_ethernet(0x0800, &[], &fw_ipv4(src, dst, 6, 0, &b));
    }
    fw_ethernet(0x86dd, &[], &fw_ipv6(src, dst, &[], 0, 6, &b))
}

/// BPF_PROG_RUN refuses a TC frame this short whose IP header is cut (the
/// shortest IPv4 frame it takes), whatever the program does.
const FW_TC_MIN_FRAME: usize = 34;

// TestFirewallProgramVerdicts loads one rule set into generation 1:
//
//   slot 1  tcp 23390, any destination, default drop; allow 203.0.113.0/24
//           but drop 203.0.113.66
//   slot 2  tcp+udp 22 to 198.51.100.7 only, default drop; allow 192.0.2.0/24
//   slot 3  tcp 443 to 2001:db8:1::443 only, default drop; allow 2001:db8::/32
//   trusted 192.0.2.10 and 2001:db8:ffff::1
#[test]
#[ignore = "root: loads BPF programs (BPF_PROG_TEST_RUN)"]
fn root_firewall_program_verdicts() {
    for_each_firewall_program(firewall_program_verdicts);
}

fn firewall_program_verdicts(r: &FirewallTestRig) {
    const GEN: u8 = 1;
    r.protect_ports(GEN, FW_PROTO_TCP, 23390, 23390, 1);
    r.class(GEN, 1, 1, false);
    r.policy(GEN, 1, true);
    r.source(GEN, 1, "203.0.113.0/24", false);
    r.source(GEN, 1, "203.0.113.66/32", true);

    r.protect_ports(GEN, FW_PROTO_TCP, 22, 22, 2);
    r.protect_ports(GEN, FW_PROTO_UDP, 22, 22, 2);
    r.class(GEN, 2, 0, true);
    r.destination(GEN, 2, "198.51.100.7/32", 2);
    r.policy(GEN, 2, true);
    r.source(GEN, 2, "192.0.2.0/24", false);

    r.protect_ports(GEN, FW_PROTO_TCP, 443, 443, 3);
    r.class(GEN, 3, 0, true);
    r.destination(GEN, 3, "2001:db8:1::443/128", 3);
    r.policy(GEN, 3, true);
    r.source(GEN, 3, "2001:db8::/32", false);

    r.source(GEN, 0, "192.0.2.10/32", false);
    r.source(GEN, 0, "2001:db8:ffff::1/128", false);
    r.set_config(GEN as u32, FW_CFG_ACTIVE | FW_CFG_LOADED | FW_CFG_HAS_L3);

    let rdp = l4(6, 40000, 23390);
    let ssh = l4(6, 40000, 22);
    let ssh_udp = l4(17, 40000, 22);
    let https = l4(6, 40000, 443);
    let ipv4_frag = |src: &str, dst: &str, l4: FwL4, off: u16, payload: Option<&[u8]>| {
        let default = fw_l4_bytes(l4);
        fw_ethernet(0x0800, &[], &fw_ipv4(src, dst, l4.proto, off, payload.unwrap_or(&default)))
    };
    let rdp_bytes = fw_l4_bytes(rdp);
    let https_bytes = fw_l4_bytes(https);
    // What follows the packet in the frame is padding, whatever is in it:
    // behind the first 8 bytes of a TCP header, `flags` where they would be.
    let padded = |mut frame: Vec<u8>, flags: u8| {
        frame.extend([0, 0, 0, 0, 5 << 4, flags, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        frame
    };
    let short_v4 = fw_ipv4("203.0.113.5", "10.0.0.1", 6, 0x2000, &rdp_bytes[..8]);
    let short_v6 = fw_ipv6("2001:db8::5", "2001:db8:1::443", &[44], 0x0001, 6, &https_bytes[..8]);
    let cases: Vec<(&str, Vec<u8>, u32, u32)> = vec![
        ("allowed source", fw_v4("203.0.113.5", "10.0.0.1", rdp), 0, FW_VERDICT_PASS),
        ("longer drop prefix wins", fw_v4("203.0.113.66", "10.0.0.1", rdp), 0, FW_VERDICT_DROP),
        ("default drop", fw_v4("8.8.8.8", "10.0.0.1", rdp), 0, FW_VERDICT_DROP),
        ("trusted source", fw_v4("192.0.2.10", "10.0.0.1", rdp), 0, FW_VERDICT_PASS),
        ("other protocol on the port", fw_v4("8.8.8.8", "10.0.0.1", l4(17, 40000, 23390)), 0, FW_VERDICT_PASS),
        ("unprotected port", fw_v4("8.8.8.8", "10.0.0.1", l4(6, 40000, 80)), 0, FW_VERDICT_PASS),
        ("scoped destination", fw_v4("8.8.8.8", "198.51.100.7", ssh), 0, FW_VERDICT_DROP),
        ("other destination", fw_v4("8.8.8.8", "198.51.100.8", ssh), 0, FW_VERDICT_PASS),
        ("scoped udp allowed", fw_v4("192.0.2.20", "198.51.100.7", ssh_udp), 0, FW_VERDICT_PASS),
        ("vlan", fw_ethernet(0x0800, &[10], &fw_ipv4("8.8.8.8", "10.0.0.1", 6, 0, &rdp_bytes)), 0, FW_VERDICT_DROP),
        ("qinq", fw_ethernet(0x0800, &[100, 10], &fw_ipv4("8.8.8.8", "10.0.0.1", 6, 0, &rdp_bytes)), 0, FW_VERDICT_DROP),
        // Linux takes any number of priority tags off, one after another.
        ("three tags", fw_ethernet(0x0800, &[0, 0, 0], &fw_ipv4("203.0.113.5", "10.0.0.1", 6, 0, &rdp_bytes)), 0, FW_VERDICT_DROP),
        ("four tags", fw_ethernet(0x86dd, &[0, 0, 0, 0], &fw_ipv6("2001:db8::5", "2001:db8:1::443", &[], 0, 6, &https_bytes)), 0, FW_VERDICT_DROP),
        ("pppoe session ipv4", fw_pppoe(0x0021, &fw_ipv4("8.8.8.8", "10.0.0.1", 6, 0, &rdp_bytes)), 0, FW_VERDICT_DROP),
        ("pppoe lcp", fw_pppoe(0xc021, &[0u8; 20]), 0, FW_VERDICT_PASS),
        ("pppoe discovery", fw_ethernet(0x8863, &[], &[0u8; 20]), 0, FW_VERDICT_PASS),
        ("ipv4 first fragment", ipv4_frag("8.8.8.8", "10.0.0.1", rdp, 0x2000, None), 0, FW_VERDICT_DROP),
        ("ipv4 later fragment", ipv4_frag("8.8.8.8", "10.0.0.1", rdp, 0x2001, None), 0, FW_VERDICT_PASS),
        ("ipv4 first fragment hiding its ports", ipv4_frag("8.8.8.8", "10.0.0.1", rdp, 0x2000, Some(&[0x9c])), 0, FW_VERDICT_DROP),
        // A TCP first fragment that ends before the flags would carry a SYN
        // past the SYN limit, so it is evasive even from an allowed source.
        ("ipv4 first fragment hiding its tcp flags", ipv4_frag("203.0.113.5", "10.0.0.1", rdp, 0x2000, Some(&rdp_bytes[..8])), 0, FW_VERDICT_DROP),
        // Linux drops what is behind the last whole 8 bytes of it, and takes
        // the flags from the next fragment.
        ("ipv4 first fragment cut behind its tcp flags", ipv4_frag("203.0.113.5", "10.0.0.1", rdp, 0x2000, Some(&rdp_bytes[..14])), 0, FW_VERDICT_DROP),
        ("ipv4 first fragment of 15 bytes", ipv4_frag("203.0.113.5", "10.0.0.1", rdp, 0x2000, Some(&rdp_bytes[..15])), 0, FW_VERDICT_DROP),
        ("ipv4 first fragment of 16 bytes", ipv4_frag("203.0.113.5", "10.0.0.1", rdp, 0x2000, Some(&rdp_bytes[..16])), 0, FW_VERDICT_PASS),
        ("ipv4 first fragment padded with zeros", padded(fw_ethernet(0x0800, &[], &short_v4), 0), 0, FW_VERDICT_DROP),
        ("ipv4 first fragment padded with an ACK", padded(fw_ethernet(0x0800, &[], &short_v4), 0x10), 0, FW_VERDICT_DROP),
        ("ipv4 first fragment padded in a pppoe session", padded(fw_pppoe(0x0021, &short_v4), 0x10), 0, FW_VERDICT_DROP),
        ("ipv6 first fragment padded with an ACK", padded(fw_ethernet(0x86dd, &[], &short_v6), 0x10), 0, FW_VERDICT_DROP),
        ("ipv4 unfragmented without tcp flags", ipv4_frag("203.0.113.5", "10.0.0.1", rdp, 0, Some(&rdp_bytes[..8])), 0, FW_VERDICT_PASS),
        ("ipv6 allowed", fw_v6("2001:db8::5", "2001:db8:1::443", &[], 0, https), 0, FW_VERDICT_PASS),
        ("ipv6 default drop", fw_v6("2001:db9::5", "2001:db8:1::443", &[], 0, https), 0, FW_VERDICT_DROP),
        ("ipv6 trusted", fw_v6("2001:db8:ffff::1", "2001:db8:1::443", &[], 0, https), 0, FW_VERDICT_PASS),
        ("ipv6 behind extension headers", fw_v6("2001:db9::5", "2001:db8:1::443", &[0, 60], 0, https), 0, FW_VERDICT_DROP),
        ("ipv6 first fragment", fw_v6("2001:db9::5", "2001:db8:1::443", &[44], 0x0001, https), 0, FW_VERDICT_DROP),
        ("ipv6 later fragment", fw_v6("2001:db9::5", "2001:db8:1::443", &[44], 0x0008, https), 0, FW_VERDICT_PASS),
        (
            "ipv6 first fragment hiding its tcp flags",
            fw_ethernet(0x86dd, &[], &fw_ipv6("2001:db8::5", "2001:db8:1::443", &[44], 0x0001, 6, &https_bytes[..8])),
            0,
            FW_VERDICT_DROP,
        ),
        ("ipv6 too many extension headers", fw_v6("2001:db9::5", "2001:db8:1::443", &[0, 60, 60, 60, 60, 60, 60], 0, https), 0, FW_VERDICT_DROP),
        ("truncated", fw_v4("8.8.8.8", "10.0.0.1", rdp)[..30].to_vec(), 0, FW_VERDICT_PASS),
        // Cut inside the ports (no ports, so it passes), and inside the TCP
        // header after them (the ports suffice for a verdict). On TC the
        // first parse of each runs short; the verdict comes from the second
        // parse, after the pull.
        ("truncated ports", fw_v4("8.8.8.8", "10.0.0.1", rdp)[..36].to_vec(), 0, FW_VERDICT_PASS),
        ("truncated tcp flags", fw_v4("8.8.8.8", "10.0.0.1", rdp)[..40].to_vec(), 0, FW_VERDICT_DROP),
    ];
    for (name, frame, ifindex, want) in &cases {
        // BPF_PROG_RUN refuses TC frames under FW_TC_MIN_FRAME bytes whose IP
        // header is cut, whatever the program does, so the TC run leaves
        // such frames out (as Go's, which the release gate would otherwise
        // count as a skipped subtest).
        if r.tc && frame.len() < FW_TC_MIN_FRAME {
            continue;
        }
        r.check(name, r.run(frame, *ifindex), *want);
    }

    // BPF_PROG_TEST_RUN delivers on lo (ifindex 1) unless told otherwise;
    // marked as an L3 interface, its frames start at the IP header.
    r.put("fw_ifaces", &1u32.to_ne_bytes(), &1u32.to_ne_bytes());
    for (name, frame, want) in [
        ("l3 interface", fw_ipv4("8.8.8.8", "10.0.0.1", 6, 0, &rdp_bytes), FW_VERDICT_DROP),
        ("l3 interface allowed", fw_ipv4("203.0.113.5", "10.0.0.1", 6, 0, &rdp_bytes), FW_VERDICT_PASS),
        ("l3 interface ipv6", fw_ipv6("2001:db9::5", "2001:db8:1::443", &[], 0, 6, &https_bytes), FW_VERDICT_DROP),
    ] {
        r.check(name, r.run(&frame, 1), want);
    }
    // An IP tunnel: before Linux 5.14 its packets come with the outer header
    // in front, and by that one the catch-all would drop the whole tunnel.
    r.put("fw_ifaces", &1u32.to_ne_bytes(), &2u32.to_ne_bytes());
    let inner = fw_ipv4("8.8.8.8", "10.0.0.1", 6, 0, &rdp_bytes);
    r.check("tunnel", r.run(&inner, 1), FW_VERDICT_DROP);
    r.check("tunnel ipv6", r.run(&fw_ipv6("2001:db9::5", "2001:db8:1::443", &[], 0, 6, &https_bytes), 1), FW_VERDICT_DROP);
    r.class(GEN, 9, 9, false);
    r.policy(GEN, 9, true);
    r.gcfg(GEN, 0, 9, &[]);
    r.check("tunnel, all traffic", r.run(&fw_ipv4("8.8.8.8", "10.0.0.1", 50, 0, &[0; 20]), 1), FW_VERDICT_DROP);
    for (name, frame) in [
        ("tunnel, outer ipip header", fw_ipv4("192.0.2.1", "192.0.2.2", 4, 0, &inner)),
        ("tunnel, outer sit header", fw_ipv4("192.0.2.1", "192.0.2.2", 41, 0, &inner)),
        ("tunnel, outer gre header", fw_ipv4("192.0.2.1", "192.0.2.2", 47, 0, &inner)),
        ("tunnel, outer ipv6 header", fw_ipv6("2001:db9::1", "2001:db9::2", &[], 0, 41, &inner)),
    ] {
        r.check(name, r.run(&frame, 1), FW_VERDICT_PASS);
    }
    r.gcfg(GEN, 0, 0, &[]);
    if let Err(err) = r.map("fw_ifaces").delete_raw(&1u32.to_ne_bytes()) {
        r.fatal(format!("unmark lo: {err}"));
    }

    // A GRO aggregate or an skb from a frag-based driver can keep its L4
    // header in a page fragment, past data_end; tc_firewall then pulls the
    // headers in and parses again. BPF_PROG_RUN builds a TC program's skb
    // from one linear buffer, so it cannot produce such an skb. The truncated
    // cases above take the same branch: the parse runs short, and "truncated
    // tcp flags" and the fragment hiding its ports reach their drop only
    // through the second parse. Bulk TCP through the tc fallback in
    // TestFirewallPluginThroughput covers real aggregates.

    let got = r.counter(1, FW_CNT_TRUSTED);
    if got != 1 {
        r.fatal(format!("slot 1 trusted = {got}, want 1"));
    }
    let got = r.counter(0, FW_CNT_EVASIVE);
    if got != 12 {
        r.fatal(format!("evasive drops = {got}, want 12"));
    }
    if r.counter(1, FW_CNT_DROP) == 0 || r.counter(1, FW_CNT_PASS) == 0 {
        r.fatal("slot 1 counted no pass or no drop".into());
    }

    // Generation 0 is empty: switching to it lets everything through, and
    // without anything that judges packets an evasive one passes too.
    r.set_config(0, FW_CFG_LOADED);
    for (name, frame) in [
        ("default drop", fw_v4("8.8.8.8", "10.0.0.1", rdp)),
        ("evasive", fw_v6("2001:db9::5", "2001:db8:1::443", &[0, 60, 60, 60, 60, 60, 60], 0, https)),
    ] {
        let got = r.run(&frame, 0);
        if got != FW_VERDICT_PASS {
            r.fatal(format!("{name} under the empty generation: verdict = {got}, want pass"));
        }
    }
    // A blocklist or a baseline check would judge the packet it hides.
    for (name, flags, blocks) in [("a blocklist", 0, &[1u16][..]), ("the bogon check", ext::FW_G_BOGON, &[]), ("the flags check", ext::FW_G_BAD_FLAGS, &[])] {
        r.gcfg(0, flags, 0, blocks);
        let hidden = fw_v6("2001:db9::5", "2001:db8:1::443", &[0, 60, 60, 60, 60, 60, 60], 0, https);
        r.check(&format!("evasive with only {name}"), r.run(&hidden, 0), FW_VERDICT_DROP);
        r.check(&format!("a plain packet with only {name}"), r.run(&fw_v4("8.8.8.8", "10.0.0.1", rdp), 0), FW_VERDICT_PASS);
    }
}

// TestFirewallProgramWithoutConfigPasses.
#[test]
#[ignore = "root: loads BPF programs (BPF_PROG_TEST_RUN)"]
fn root_firewall_program_without_config_passes() {
    for_each_firewall_program(|r| {
        let got = r.run(&fw_v4("8.8.8.8", "10.0.0.1", l4(6, 1, 22)), 0);
        if got != FW_VERDICT_PASS {
            r.fatal(format!("verdict = {got}, want pass"));
        }
        if r.coll.map("fw_cfg").is_none() {
            r.fatal("fw_cfg missing".into());
        }
    });
}

// ---- SYN limits, bans and the drop log (P1) ----

const FW_POLICY_VALID: u8 = 1;
const FW_POLICY_LIMIT: u8 = 2;

const FW_LCNT_BAN: u32 = 0;
const FW_LCNT_RATE: u32 = 1;
const FW_LCNT_LOGGED: u32 = 2;
const FW_LCNT_LOST: u32 = 3;

const FW_REASON_ACL: u8 = 1;
const FW_REASON_BAN: u8 = 2;
const FW_REASON_RATE: u8 = 3;

/// Go `fwLimitKeyBytes`: struct fw_limit_key.
fn fw_limit_key_bytes(slot: u16, src: &str, prefix: u32) -> Vec<u8> {
    let mut key = vec![0u8; 20];
    let mut addr = ip_bytes(src);
    if addr.len() == 4 {
        key[0] = 4;
        key[1] = 32;
    } else {
        key[0] = 6;
        key[1] = prefix as u8;
        mask_bytes(&mut addr, prefix);
    }
    key[4..4 + addr.len()].copy_from_slice(&addr);
    key[2..4].copy_from_slice(&slot.to_le_bytes());
    key
}

/// The CPUs this process may run on (Go `runtime.NumCPU`).
fn num_cpu() -> u64 {
    match rustix::thread::sched_getaffinity(None) {
        Ok(set) => set.count() as u64,
        Err(_) => std::thread::available_parallelism().map(|n| n.get() as u64).unwrap_or(1),
    }
}

// TestFirewallProgramSynLimit: slot 1 guards tcp 2222 (default allow) with
// at most 3 SYNs per 60 s and a 30 s ban, IPv6 counted per /64; slot 2
// guards tcp 2223 with the same limit and no ban; 203.0.113.66 is on slot
// 1's drop list and 192.0.2.10 is trusted.
#[test]
#[ignore = "root: loads BPF programs (BPF_PROG_TEST_RUN)"]
fn root_firewall_program_syn_limit() {
    for_each_firewall_program(firewall_program_syn_limit);
}

fn firewall_program_syn_limit(r: &FirewallTestRig) {
    const GEN: u8 = 1;
    r.protect_ports(GEN, FW_PROTO_TCP, 2222, 2222, 1);
    r.class(GEN, 1, 1, false);
    r.limited_policy(GEN, 1, false, 3, 60, 30, 64);
    r.source(GEN, 1, "203.0.113.66/32", true);
    r.protect_ports(GEN, FW_PROTO_TCP, 2223, 2223, 2);
    r.class(GEN, 2, 2, false);
    r.limited_policy(GEN, 2, false, 3, 60, 0, 64);
    r.source(GEN, 0, "192.0.2.10/32", false);
    r.set_config(GEN as u32, FW_CFG_ACTIVE | FW_CFG_LOADED);
    r.set_log(1, 1 << 40); // log every drop

    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    const SYN_ACK: u8 = 0x12;
    let send = |src: &str, dport: u16, flags: u8| r.run(&fw_tcp(src, "10.0.0.1", 40000, dport, flags), 0);
    let expect = |what: &str, got: u32, want: u32| {
        if got != want {
            r.fatal(format!("{what}: verdict {got}, want {want}"));
        }
    };

    for _ in 0..3 {
        expect("SYN within the limit", send("203.0.113.5", 2222, SYN), FW_VERDICT_PASS);
    }
    expect("SYN over the limit", send("203.0.113.5", 2222, SYN), FW_VERDICT_DROP);
    if !r.banned(1, "203.0.113.5", 32) {
        r.fatal("source over the limit was not banned".into());
    }
    expect("banned source, established segment", send("203.0.113.5", 2222, ACK), FW_VERDICT_DROP);
    expect("banned source, other policy", send("203.0.113.5", 2223, SYN), FW_VERDICT_PASS);
    let got = r.lcounter(1, FW_LCNT_RATE);
    if got != 1 {
        r.fatal(format!("rate drops = {got}, want 1"));
    }
    let got = r.lcounter(1, FW_LCNT_BAN);
    if got != 1 {
        r.fatal(format!("ban drops = {got}, want 1"));
    }

    for _ in 0..10 {
        expect("segments without a lone SYN do not count", send("203.0.113.6", 2222, ACK), FW_VERDICT_PASS);
        expect("SYN-ACK does not count", send("203.0.113.6", 2222, SYN_ACK), FW_VERDICT_PASS);
        expect("trusted source", send("192.0.2.10", 2222, SYN), FW_VERDICT_PASS);
    }
    expect("ACL drop list", send("203.0.113.66", 2222, SYN), FW_VERDICT_DROP);
    if r.lcounter(1, FW_LCNT_RATE) != 1 {
        r.fatal("ACL drops counted as rate drops".into());
    }

    // IPv6 sources share a counter per /64.
    expect("v6 a", send("2001:db8:1::1", 2222, SYN), FW_VERDICT_PASS);
    expect("v6 b", send("2001:db8:1::2", 2222, SYN), FW_VERDICT_PASS);
    expect("v6 a again", send("2001:db8:1::1", 2222, SYN), FW_VERDICT_PASS);
    expect("v6 b over the /64 limit", send("2001:db8:1::2", 2222, SYN), FW_VERDICT_DROP);
    expect("other /64", send("2001:db8:2::1", 2222, SYN), FW_VERDICT_PASS);
    if !r.banned(1, "2001:db8:1::99", 64) {
        r.fatal("the /64 was not banned".into());
    }

    // An expired ban is ignored.
    r.put("fw_ban", &fw_limit_key_bytes(1, "203.0.113.9", 32), &1u64.to_ne_bytes());
    expect("expired ban", send("203.0.113.9", 2222, ACK), FW_VERDICT_PASS);

    // Without ban_seconds only the SYNs over the limit are dropped.
    for _ in 0..3 {
        expect("no-ban SYN within the limit", send("203.0.113.7", 2223, SYN), FW_VERDICT_PASS);
    }
    expect("no-ban SYN over the limit", send("203.0.113.7", 2223, SYN), FW_VERDICT_DROP);
    expect("no-ban established segment", send("203.0.113.7", 2223, ACK), FW_VERDICT_PASS);
    if r.banned(2, "203.0.113.7", 32) {
        r.fatal("ban_seconds 0 banned the source".into());
    }

    // Every drop above was logged: rate x3 (v4, v6, no-ban), ban x1, ACL x1.
    let mut reader = veer_ebpf::ringbuf::Reader::new(r.map("fw_events")).unwrap_or_else(|err| r.fatal(format!("{err}")));
    let mut reasons = std::collections::BTreeMap::<u8, i32>::new();
    let mut rate_event: Option<Vec<u8>> = None;
    loop {
        reader.set_deadline(Some(Instant::now() + Duration::from_millis(200)));
        let Ok(record) = reader.read() else { break };
        if record.raw_sample.len() < 56 {
            r.fatal(format!("event of {} bytes", record.raw_sample.len()));
        }
        let reason = record.raw_sample[14];
        *reasons.entry(reason).or_default() += 1;
        if reason == FW_REASON_RATE && rate_event.is_none() {
            rate_event = Some(record.raw_sample.clone());
        }
    }
    let count = |reason: u8| reasons.get(&reason).copied().unwrap_or(0);
    if count(FW_REASON_RATE) != 3 || count(FW_REASON_BAN) != 1 || count(FW_REASON_ACL) != 1 {
        r.fatal(format!("logged reasons = {reasons:?}"));
    }
    let rate_event = rate_event.unwrap_or_default();
    if u16::from_le_bytes([rate_event[12], rate_event[13]]) != 1
        || rate_event[15] != 4
        || u16::from_be_bytes([rate_event[20], rate_event[21]]) != 2222
        || rate_event[24..28] != ip_bytes("203.0.113.5")[..]
        || rate_event[40..44] != ip_bytes("10.0.0.1")[..]
    {
        r.fatal(format!("rate event = {}", hex(&rate_event)));
    }
    let got = r.lcounter(0, FW_LCNT_LOGGED);
    if got != 5 {
        r.fatal(format!("logged = {got}, want 5"));
    }

    // One event per second per CPU, no burst: a run of drops logs at most
    // one per CPU it lands on.
    r.set_log(1_000_000_000, 0);
    let before = r.lcounter(0, FW_LCNT_LOGGED);
    for _ in 0..20 {
        expect("ACL drop", send("203.0.113.66", 2222, SYN), FW_VERDICT_DROP);
    }
    let delta = r.lcounter(0, FW_LCNT_LOGGED).wrapping_sub(before);
    if delta < 1 || delta > num_cpu() {
        r.fatal(format!("rate-limited log wrote {delta} events for 20 drops"));
    }
    // Logging off.
    r.set_log(0, 0);
    let before = r.lcounter(0, FW_LCNT_LOGGED);
    expect("ACL drop", send("203.0.113.66", 2222, SYN), FW_VERDICT_DROP);
    if r.lcounter(0, FW_LCNT_LOGGED) != before {
        r.fatal("logged with the log off".into());
    }
    if r.lcounter(0, FW_LCNT_LOST) != 0 {
        r.fatal("events lost to a full ring".into());
    }
}
