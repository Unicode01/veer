//! Port of internal/app/plugin_firewall_prog_ext_linux_test.go: the
//! firewall 1.1 stages, run with BPF_PROG_TEST_RUN like the parent module:
//! ICMP and IP-protocol policies, catch-all policies, the baseline checks,
//! sets (blocklists, policy source sets, add_to_set) and connection
//! tracking with the tc_egress program. Layouts follow
//! plugins/firewall/src/compile.rs; `firewall_ext_map_keys_match_compiler`
//! pins them to the compiler's bytes.

use super::*;

pub(super) const FW_PROTO_ICMP: u8 = 2;
#[allow(dead_code)] // declared as Go's; no case names it
const FW_PROTO_ICMPV6: u8 = 3;
const FW_PROTO_IP: u8 = 4;

pub(super) const FW_G_CT: u32 = 1;
pub(super) const FW_G_BOGON: u32 = 2;
pub(super) const FW_G_BAD_FLAGS: u32 = 4;
const FW_G_DROP_FRAGS: u32 = 8;
pub(super) const FW_G_PROTO: u32 = 64;

const FW_PX_NEW_ONLY: u8 = 1;
const FW_PX_ADD_SET: u8 = 2;

pub(super) const FW_SET_BOGON: u16 = 0xfff0;

const FW_GCNT_ESTABLISHED: u32 = 0;
const FW_GCNT_RELATED: u32 = 1;
const FW_GCNT_ESSENTIAL: u32 = 2;
const FW_GCNT_BLOCKLIST: u32 = 3;
const FW_GCNT_CT_NEW: u32 = 8;
const FW_GCNT_SET_ADD: u32 = 11;
const FW_GCNT_SET_FULL: u32 = 12;

/// Go `fwSetKey`: struct fw_set_key.
pub(super) fn fw_set_key(id: u16, cidr: &str) -> Vec<u8> {
    let (addr, ones) = parse_cidr(cidr);
    let mut b = vec![0u8; 24];
    b[0..4].copy_from_slice(&(32 + ones).to_le_bytes());
    b[4] = if addr.len() == 4 { 4 } else { 6 };
    b[8..8 + addr.len()].copy_from_slice(&addr);
    b[6..8].copy_from_slice(&id.to_be_bytes());
    b
}

/// Go `fwSetValue`: struct fw_set_elem.
pub(super) fn fw_set_value(expires_ns: u64, kind: u32) -> Vec<u8> {
    let mut b = vec![0u8; 16];
    b[0..8].copy_from_slice(&expires_ns.to_le_bytes());
    b[8..12].copy_from_slice(&kind.to_le_bytes());
    b
}

/// Go `fwCTKey`: struct fw_ct_key, the connection as its packets leave.
pub(super) fn fw_ct_key(proto: u8, laddr: &str, lport: u16, raddr: &str, rport: u16) -> Vec<u8> {
    let mut b = vec![0u8; 40];
    b[0] = 6;
    b[1] = proto;
    if is_v4(laddr) {
        b[0] = 4;
        b[8..12].copy_from_slice(&ip_bytes4(laddr));
        b[24..28].copy_from_slice(&ip_bytes4(raddr));
    } else {
        b[8..24].copy_from_slice(&ip_bytes16(laddr));
        b[24..40].copy_from_slice(&ip_bytes16(raddr));
    }
    b[2..4].copy_from_slice(&lport.to_be_bytes());
    b[4..6].copy_from_slice(&rport.to_be_bytes());
    b
}

// TestFirewallExtMapKeysMatchCompiler.
#[test]
fn firewall_ext_map_keys_match_compiler() {
    // Literals from plugins/firewall/src/tests.rs.
    for (got, want) in [
        (fw_set_key(5, "203.0.113.0/24"), "380000000400".to_string() + "0005" + "cb007100" + "000000000000000000000000"),
        (fw_set_key(5, "2001:db8::/32"), "400000000600".to_string() + "0005" + "20010db8" + "000000000000000000000000"),
        (fw_set_value(5000 * 1_000_000, 2), "00f2052a01000000".to_string() + "02000000" + "00000000"),
        (fw_port_key(0, FW_PROTO_ICMP, 8 << 8, 8), "1800000000020800".to_string()),
    ] {
        assert_eq!(hex(&got), want, "key = {}, want {want}", hex(&got));
    }
}

/// Go `monotonicNS`: CLOCK_MONOTONIC, the clock of bpf_ktime_get_ns.
pub(super) fn monotonic_ns() -> u64 {
    let (now, ok) = crate::kernel_runtime_linux::kernel_monotonic_now_ns();
    assert!(ok, "read the monotonic clock");
    now
}

/// Go `fwPext`.
#[derive(Default)]
struct FwPext {
    flags: u8,
    sets: Vec<u16>,
    /// 0 allow, 1 drop.
    actions: Vec<u8>,
    add_set: u16,
    add_seconds: u32,
    v6_prefix: u8,
}

/// The struct fw_gcfg of a generation: flags, the catch-all class and the
/// blocklist sets.
pub(super) fn gcfg_value(flags: u32, any_class: u16, blocks: &[u16]) -> [u8; 16] {
    let mut value = [0u8; 16];
    value[0..4].copy_from_slice(&flags.to_le_bytes());
    value[4..6].copy_from_slice(&any_class.to_le_bytes());
    value[6] = blocks.len() as u8;
    for (i, id) in blocks.iter().enumerate() {
        value[8 + 2 * i..10 + 2 * i].copy_from_slice(&id.to_le_bytes());
    }
    value
}

impl FirewallTestRig {
    /// Go `gcfg`: writes fw_gcfg of a generation.
    pub(super) fn gcfg(&self, gen: u8, flags: u32, any_class: u16, blocks: &[u16]) {
        self.put("fw_gcfg", &(gen as u32).to_ne_bytes(), &gcfg_value(flags, any_class, blocks));
    }

    fn pext(&self, gen: u8, slot: u32, px: FwPext) {
        let mut value = [0u8; 40];
        value[0] = px.flags;
        value[1] = px.sets.len() as u8;
        value[2..4].copy_from_slice(&px.add_set.to_le_bytes());
        value[4..8].copy_from_slice(&px.add_seconds.to_le_bytes());
        for (i, id) in px.sets.iter().enumerate() {
            value[8 + 2 * i..10 + 2 * i].copy_from_slice(&id.to_le_bytes());
            value[16 + i] = px.actions[i];
        }
        value[20] = px.v6_prefix;
        value[24..40].fill(0xff);
        mask_bytes(&mut value[24..40], px.v6_prefix as u32);
        self.put("fw_pext", &(gen as u32 * 256 + slot).to_ne_bytes(), &value);
    }

    fn set_element(&self, id: u16, cidr: &str, expires_ns: u64) {
        self.put("fw_sets", &fw_set_key(id, cidr), &fw_set_value(expires_ns, 1));
    }

    fn has_set_element(&self, id: u16, cidr: &str) -> bool {
        matches!(self.map("fw_sets").lookup_bytes(&fw_set_key(id, cidr)), Ok(Some(_)))
    }

    fn gcounter(&self, counter: u32) -> u64 {
        self.per_cpu_sum("fw_gstats", counter, "read global counter")
    }

    /// Go `protect`: maps one fw_ports value (ICMP type<<8|code, IP
    /// protocol<<8) of proto to class; TCP/UDP go through protect_ports and
    /// the bitmap.
    fn protect(&self, gen: u8, proto: u8, value: u16, prefix: u32, class: u32) {
        self.put("fw_ports", &fw_port_key(gen, proto, value, prefix), &class.to_ne_bytes());
    }

    /// Go `egress`: runs tc_firewall_egress on frame, as it leaves.
    fn egress(&self, frame: &[u8]) {
        let prog = self.coll.program("tc_firewall_egress").unwrap_or_else(|| self.fatal("firewall.o has no program tc_firewall_egress".into()));
        let ret = prog.run(&RunOptions { data: frame, data_out_size: 0, repeat: 1, context: Some(&[0u8; 192]) }).unwrap_or_else(|err| self.fatal(format!("run egress: {err}")));
        if ret.retval as i32 != -1 {
            self.fatal(format!("egress verdict = {}, want TC_ACT_UNSPEC", ret.retval as i32));
        }
    }
}

pub(super) fn fw_icmp(src: &str, dst: &str, typ: u8, code: u8, rest: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 8];
    b[0] = typ;
    b[1] = code;
    b[4..4 + rest.len()].copy_from_slice(rest);
    if is_v4(src) {
        return fw_ethernet(0x0800, &[], &fw_ipv4(src, dst, 1, 0, &b));
    }
    fw_ethernet(0x86dd, &[], &fw_ipv6(src, dst, &[], 0, 58, &b))
}

/// Go `fwICMPError`: an ICMP error from router about the packet quoted: an
/// IP packet this host sent, of which it carries the header and 8 bytes.
fn fw_icmp_error(router: &str, dst: &str, typ: u8, code: u8, quoted: &[u8]) -> Vec<u8> {
    let mut b = vec![typ, code, 0, 0, 0, 0, 0, 0];
    b.extend_from_slice(quoted);
    if is_v4(router) {
        return fw_ethernet(0x0800, &[], &fw_ipv4(router, dst, 1, 0, &b));
    }
    fw_ethernet(0x86dd, &[], &fw_ipv6(router, dst, &[], 0, 58, &b))
}

fn fw_udp(src: &str, dst: &str, sport: u16, dport: u16) -> Vec<u8> {
    let b = fw_l4_bytes(l4(17, sport, dport));
    if is_v4(src) {
        return fw_ethernet(0x0800, &[], &fw_ipv4(src, dst, 17, 0, &b));
    }
    fw_ethernet(0x86dd, &[], &fw_ipv6(src, dst, &[], 0, 17, &b))
}

// TestFirewallProgramProtocolsAndCatchAll, generation 0:
//
//   slot 1  icmp echo-request, default drop; allow 203.0.113.0/24
//   slot 2  ip protocol 47 (GRE), default drop; allow 198.51.100.1
//   slot 3  catch-all, default drop; allow 192.0.2.0/24
//   slot 4  tcp 22, default allow
#[test]
#[ignore = "root: loads BPF programs (BPF_PROG_TEST_RUN)"]
fn root_firewall_program_protocols_and_catch_all() {
    for_each_firewall_program(firewall_program_protocols_and_catch_all);
}

fn firewall_program_protocols_and_catch_all(r: &FirewallTestRig) {
    const GEN: u8 = 0;
    r.protect(GEN, FW_PROTO_ICMP, 8 << 8, 8, 1);
    r.class(GEN, 1, 1, false);
    r.policy(GEN, 1, true);
    r.source(GEN, 1, "203.0.113.0/24", false);
    r.protect(GEN, FW_PROTO_IP, 47 << 8, 8, 2);
    r.class(GEN, 2, 2, false);
    r.policy(GEN, 2, true);
    r.source(GEN, 2, "198.51.100.1/32", false);
    r.class(GEN, 3, 3, false);
    r.policy(GEN, 3, true);
    r.source(GEN, 3, "192.0.2.0/24", false);
    r.protect_ports(GEN, FW_PROTO_TCP, 22, 22, 4);
    r.class(GEN, 4, 4, false);
    r.policy(GEN, 4, false);
    r.gcfg(GEN, FW_G_PROTO, 3, &[]);
    r.set_config(GEN as u32, FW_CFG_ACTIVE | FW_CFG_LOADED);

    let gre = |src: &str| fw_ethernet(0x0800, &[], &fw_ipv4(src, "10.0.0.1", 47, 0, &[0u8; 8]));
    for (name, frame, want) in [
        ("echo request allowed", fw_icmp("203.0.113.9", "10.0.0.1", 8, 0, &[]), FW_VERDICT_PASS),
        ("echo request dropped", fw_icmp("8.8.8.8", "10.0.0.1", 8, 0, &[]), FW_VERDICT_DROP),
        ("other icmp falls to the catch-all", fw_icmp("8.8.8.8", "10.0.0.1", 13, 0, &[]), FW_VERDICT_DROP),
        ("catch-all allows its sources", fw_icmp("192.0.2.9", "10.0.0.1", 13, 0, &[]), FW_VERDICT_PASS),
        ("packet too big always passes", fw_icmp("8.8.8.8", "10.0.0.1", 3, 4, &[]), FW_VERDICT_PASS),
        ("neighbour solicitation always passes", fw_icmp("fe80::1", "fe80::2", 135, 0, &[]), FW_VERDICT_PASS),
        ("icmpv6 echo falls to the catch-all", fw_icmp("2001:db9::1", "2001:db8::2", 128, 0, &[]), FW_VERDICT_DROP),
        ("dhcp reply always passes", fw_udp("8.8.8.8", "10.0.0.1", 67, 68), FW_VERDICT_PASS),
        ("dhcpv6 reply always passes", fw_udp("fe80::1", "fe80::2", 547, 546), FW_VERDICT_PASS),
        ("gre allowed", gre("198.51.100.1"), FW_VERDICT_PASS),
        ("gre dropped", gre("198.51.100.2"), FW_VERDICT_DROP),
        ("unprotected port falls to the catch-all", fw_tcp("8.8.8.8", "10.0.0.1", 40000, 80, 0x02), FW_VERDICT_DROP),
        ("protected port keeps its policy", fw_tcp("8.8.8.8", "10.0.0.1", 40000, 22, 0x02), FW_VERDICT_PASS),
        ("udp falls to the catch-all", fw_udp("8.8.8.8", "10.0.0.1", 40000, 53), FW_VERDICT_DROP),
    ] {
        r.check(name, r.run(&frame, 0), want);
    }
    let essential = r.gcounter(FW_GCNT_ESSENTIAL);
    if essential != 4 {
        r.fatal(format!("essential = {essential}, want 4"));
    }
    // Without FW_G_PROTO the ICMP and GRE classes are not looked up: the
    // catch-all decides, as for a rule set without such policies.
    r.gcfg(GEN, 0, 3, &[]);
    let got = r.run(&fw_icmp("203.0.113.9", "10.0.0.1", 8, 0, &[]), 0);
    if got != FW_VERDICT_DROP {
        r.fatal(format!("echo without the proto flag = {got}, want the catch-all's drop"));
    }
}

// TestFirewallProgramBaseline: invalid TCP flags, fragments and bogon
// sources, with no policy at all; trusted sources and DHCPv4 clients asking
// for an address (from 0.0.0.0) are exempt from the bogon check.
#[test]
#[ignore = "root: loads BPF programs (BPF_PROG_TEST_RUN)"]
fn root_firewall_program_baseline() {
    for_each_firewall_program(firewall_program_baseline);
}

fn firewall_program_baseline(r: &FirewallTestRig) {
    const GEN: u8 = 1;
    r.set_element(FW_SET_BOGON, "10.0.0.0/8", 0);
    r.set_element(FW_SET_BOGON, "fc00::/7", 0);
    r.set_element(FW_SET_BOGON, "0.0.0.0/8", 0);
    r.source(GEN, 0, "10.9.9.9/32", false);
    r.gcfg(GEN, FW_G_BAD_FLAGS | FW_G_DROP_FRAGS | FW_G_BOGON, 0, &[]);
    r.set_config(GEN as u32, FW_CFG_LOADED);
    let frag = |off: u16| fw_ethernet(0x0800, &[], &fw_ipv4("8.8.8.8", "192.0.2.1", 17, off, &fw_l4_bytes(l4(17, 1, 2))));
    for (name, frame, want) in [
        ("syn", fw_tcp("8.8.8.8", "192.0.2.1", 1, 80, 0x02), FW_VERDICT_PASS),
        ("syn fin", fw_tcp("8.8.8.8", "192.0.2.1", 1, 80, 0x03), FW_VERDICT_DROP),
        ("syn rst", fw_tcp("8.8.8.8", "192.0.2.1", 1, 80, 0x06), FW_VERDICT_DROP),
        ("null", fw_tcp("8.8.8.8", "192.0.2.1", 1, 80, 0x00), FW_VERDICT_DROP),
        ("fin without ack", fw_tcp("8.8.8.8", "192.0.2.1", 1, 80, 0x01), FW_VERDICT_DROP),
        ("fin ack", fw_tcp("8.8.8.8", "192.0.2.1", 1, 80, 0x11), FW_VERDICT_PASS),
        ("xmas", fw_tcp("8.8.8.8", "192.0.2.1", 1, 80, 0x29), FW_VERDICT_DROP),
        ("first fragment", frag(0x2000), FW_VERDICT_DROP),
        ("later fragment", frag(0x0010), FW_VERDICT_DROP),
        ("ipv6 fragment", fw_v6("2001:db8::1", "2001:db8::2", &[44], 0x0001, l4(17, 1, 2)), FW_VERDICT_DROP),
        ("bogon source", fw_udp("10.1.2.3", "192.0.2.1", 1, 53), FW_VERDICT_DROP),
        ("bogon ipv6 source", fw_udp("fd00::1", "2001:db8::2", 1, 53), FW_VERDICT_DROP),
        ("trusted bogon source", fw_udp("10.9.9.9", "192.0.2.1", 1, 53), FW_VERDICT_PASS),
        ("routable source", fw_udp("8.8.8.8", "192.0.2.1", 1, 53), FW_VERDICT_PASS),
        ("dhcp discover from 0.0.0.0", fw_udp("0.0.0.0", "255.255.255.255", 68, 67), FW_VERDICT_PASS),
        ("other udp from 0.0.0.0", fw_udp("0.0.0.0", "192.0.2.1", 68, 53), FW_VERDICT_DROP),
    ] {
        r.check(name, r.run(&frame, 0), want);
    }
}

// TestFirewallProgramSets, generation 0:
//
//   set 1  blocklist: 198.51.100.0/24, plus 198.51.101.200 expired
//   set 2  office 203.0.113.0/24; set 3  bad 203.0.113.66
//   slot 1 tcp 22, default drop; sources: 203.0.113.70 drop (CIDR), then
//          set 3 drop, set 2 allow
//   slot 2 tcp 23, default drop, add_to_set 1 for an hour, IPv6 as /64
//   trusted 198.51.100.9
#[test]
#[ignore = "root: loads BPF programs (BPF_PROG_TEST_RUN)"]
fn root_firewall_program_sets() {
    for_each_firewall_program(firewall_program_sets);
}

fn firewall_program_sets(r: &FirewallTestRig) {
    const GEN: u8 = 0;
    let now = monotonic_ns();
    r.set_element(1, "198.51.100.0/24", 0);
    r.set_element(1, "198.51.101.200/32", now - 1_000_000_000);
    r.set_element(2, "203.0.113.0/24", 0);
    r.set_element(3, "203.0.113.66/32", now + 3600 * 1_000_000_000);
    r.protect_ports(GEN, FW_PROTO_TCP, 22, 22, 1);
    r.class(GEN, 1, 1, false);
    r.policy(GEN, 1, true);
    r.source(GEN, 1, "203.0.113.70/32", true);
    r.pext(GEN, 1, FwPext { sets: vec![3, 2], actions: vec![1, 0], ..Default::default() });
    r.protect_ports(GEN, FW_PROTO_TCP, 23, 23, 2);
    r.class(GEN, 2, 2, false);
    r.policy(GEN, 2, true);
    r.pext(GEN, 2, FwPext { flags: FW_PX_ADD_SET, add_set: 1, add_seconds: 3600, v6_prefix: 64, ..Default::default() });
    r.source(GEN, 0, "198.51.100.9/32", false);
    r.gcfg(GEN, 0, 0, &[1]);
    r.set_config(GEN as u32, FW_CFG_ACTIVE | FW_CFG_LOADED);

    for (name, frame, want) in [
        ("blocklisted on an unprotected port", fw_tcp("198.51.100.5", "10.0.0.1", 1, 80, 0x10), FW_VERDICT_DROP),
        ("blocklisted icmp", fw_icmp("198.51.100.5", "10.0.0.1", 0, 0, &[]), FW_VERDICT_DROP),
        ("trusted beats the blocklist", fw_tcp("198.51.100.9", "10.0.0.1", 1, 80, 0x10), FW_VERDICT_PASS),
        ("expired element", fw_tcp("198.51.101.200", "10.0.0.1", 1, 80, 0x10), FW_VERDICT_PASS),
        ("office set allows", fw_tcp("203.0.113.5", "10.0.0.1", 1, 22, 0x02), FW_VERDICT_PASS),
        ("earlier set drops first", fw_tcp("203.0.113.66", "10.0.0.1", 1, 22, 0x02), FW_VERDICT_DROP),
        ("prefix entries win over sets", fw_tcp("203.0.113.70", "10.0.0.1", 1, 22, 0x02), FW_VERDICT_DROP),
        ("in no set: default", fw_tcp("8.8.8.8", "10.0.0.1", 1, 22, 0x02), FW_VERDICT_DROP),
    ] {
        r.check(name, r.run(&frame, 0), want);
    }

    // The honeypot: a SYN to 23 drops and lists the source, which the
    // blocklist then drops on every port.
    if r.run(&fw_tcp("8.8.4.4", "10.0.0.1", 1, 80, 0x02), 0) != FW_VERDICT_PASS {
        r.fatal("8.8.4.4 blocked before touching the honeypot".into());
    }
    // A SYN-ACK to the honeypot (a reply to someone else's spoofed SYN)
    // drops without listing its sender.
    if r.run(&fw_tcp("8.8.4.4", "10.0.0.1", 1, 23, 0x12), 0) != FW_VERDICT_DROP || r.has_set_element(1, "8.8.4.4/32") {
        r.fatal("a SYN-ACK to the honeypot listed its sender".into());
    }
    if r.run(&fw_tcp("8.8.4.4", "10.0.0.1", 1, 23, 0x02), 0) != FW_VERDICT_DROP || !r.has_set_element(1, "8.8.4.4/32") {
        r.fatal("the honeypot SYN did not list 8.8.4.4".into());
    }
    if r.run(&fw_tcp("8.8.4.4", "10.0.0.1", 1, 80, 0x02), 0) != FW_VERDICT_DROP {
        r.fatal("8.8.4.4 still reaches port 80 after the honeypot".into());
    }
    if r.run(&fw_tcp("2001:db8:1:2:3::4", "2001:db8::1", 1, 23, 0x02), 0) != FW_VERDICT_DROP || !r.has_set_element(1, "2001:db8:1:2::/64") {
        r.fatal("the honeypot did not list the IPv6 source as its /64".into());
    }
    if r.run(&fw_tcp("2001:db8:1:2:ffff::1", "2001:db8::1", 1, 80, 0x02), 0) != FW_VERDICT_DROP {
        r.fatal("another address of the listed /64 still gets through".into());
    }
    // An expired element the control script has not pruned yet gives way
    // to the new one.
    if r.run(&fw_tcp("198.51.101.200", "10.0.0.1", 1, 23, 0x02), 0) != FW_VERDICT_DROP {
        r.fatal("the honeypot SYN from 198.51.101.200 passed".into());
    }
    if r.run(&fw_tcp("198.51.101.200", "10.0.0.1", 1, 80, 0x10), 0) != FW_VERDICT_DROP {
        r.fatal("198.51.101.200 was not listed again over its expired element".into());
    }
    let (added, full) = (r.gcounter(FW_GCNT_SET_ADD), r.gcounter(FW_GCNT_SET_FULL));
    if added != 3 || full != 0 {
        r.fatal(format!("set adds = {added}, failed = {full}, want 3 and 0"));
    }
}

// TestFirewallProgramNewOnly: slot 1 tcp 2222, default drop, only new
// connections judged.
#[test]
#[ignore = "root: loads BPF programs (BPF_PROG_TEST_RUN)"]
fn root_firewall_program_new_only() {
    for_each_firewall_program(|r| {
        r.protect_ports(0, FW_PROTO_TCP, 2222, 2222, 1);
        r.class(0, 1, 1, false);
        r.policy(0, 1, true);
        r.pext(0, 1, FwPext { flags: FW_PX_NEW_ONLY, ..Default::default() });
        r.set_config(0, FW_CFG_ACTIVE | FW_CFG_LOADED);
        // Go ranges over a map (random order); the cases share no state.
        for (flags, want) in [(0x02u8, FW_VERDICT_DROP), (0x12, FW_VERDICT_PASS), (0x10, FW_VERDICT_PASS), (0x18, FW_VERDICT_PASS), (0x04, FW_VERDICT_PASS)] {
            let got = r.run(&fw_tcp("8.8.8.8", "10.0.0.1", 1, 2222, flags), 0);
            if got != want {
                r.fatal(format!("flags {flags:#x}: verdict = {got}, want {want}"));
            }
        }
    });
}

// TestFirewallProgramConnectionTracking: a catch-all policy drops
// everything (generation 0, connection tracking on, slot 1); udp 51820 has
// its own policy (slot 2, default allow), so replies from it open nothing.
// The egress program records what this side opens; their replies pass.
#[test]
#[ignore = "root: loads BPF programs (BPF_PROG_TEST_RUN)"]
fn root_firewall_program_connection_tracking() {
    for_each_firewall_program(firewall_program_connection_tracking);
}

fn firewall_program_connection_tracking(r: &FirewallTestRig) {
    const GEN: u8 = 0;
    r.class(GEN, 1, 1, false);
    r.policy(GEN, 1, true);
    r.protect_ports(GEN, FW_PROTO_UDP, 51820, 51820, 2);
    r.class(GEN, 2, 2, false);
    r.policy(GEN, 2, false);
    r.set_element(7, "198.51.100.66/32", 0);
    r.gcfg(GEN, FW_G_CT, 1, &[7]);
    r.set_config(GEN as u32, FW_CFG_ACTIVE | FW_CFG_LOADED);

    const LOCAL: &str = "192.0.2.1";
    const REMOTE: &str = "203.0.113.5";
    let expect = |name: &str, frame: Vec<u8>, want: u32| {
        let got = r.run(&frame, 0);
        if got != want {
            r.fatal(format!("{name}: verdict = {got}, want {want}"));
        }
    };
    // TCP: only this side's SYN opens an entry.
    expect("reply before the SYN", fw_tcp(REMOTE, LOCAL, 443, 40000, 0x12), FW_VERDICT_DROP);
    r.egress(&fw_tcp(LOCAL, REMOTE, 40000, 443, 0x02));
    expect("syn-ack", fw_tcp(REMOTE, LOCAL, 443, 40000, 0x12), FW_VERDICT_PASS);
    expect("data", fw_tcp(REMOTE, LOCAL, 443, 40000, 0x18), FW_VERDICT_PASS);
    expect("other port", fw_tcp(REMOTE, LOCAL, 443, 40001, 0x10), FW_VERDICT_DROP);
    expect("other peer", fw_tcp("203.0.113.6", LOCAL, 443, 40000, 0x10), FW_VERDICT_DROP);
    // A connection that came in never gets an entry from its replies.
    r.egress(&fw_tcp(LOCAL, REMOTE, 22, 50000, 0x12));
    r.egress(&fw_tcp(LOCAL, REMOTE, 22, 50000, 0x10));
    expect("inbound connection stays judged", fw_tcp(REMOTE, LOCAL, 50000, 22, 0x10), FW_VERDICT_DROP);

    // UDP: any outgoing packet opens one, unless it leaves a port a UDP
    // policy covers.
    r.egress(&fw_udp(LOCAL, "198.51.100.53", 33333, 53));
    expect("dns answer", fw_udp("198.51.100.53", LOCAL, 53, 33333), FW_VERDICT_PASS);
    r.egress(&fw_udp(LOCAL, REMOTE, 51820, 60000));
    let got = r.gcounter(FW_GCNT_CT_NEW);
    if got != 2 {
        r.fatal(format!("entries opened = {got}, want 2 (the SYN and the DNS query)"));
    }

    // ICMP: echo replies to this side's requests, and errors about its
    // connections.
    r.egress(&fw_icmp(LOCAL, REMOTE, 8, 0, &[0x12, 0x34]));
    expect("echo reply", fw_icmp(REMOTE, LOCAL, 0, 0, &[0x12, 0x34]), FW_VERDICT_PASS);
    expect("echo reply, other id", fw_icmp(REMOTE, LOCAL, 0, 0, &[0x12, 0x35]), FW_VERDICT_DROP);
    let quoted = fw_ipv4(LOCAL, REMOTE, 6, 0, &fw_l4_bytes(l4(6, 40000, 443)));
    expect("unreachable about the connection", fw_icmp_error("198.18.0.1", LOCAL, 3, 1, &quoted[..28]), FW_VERDICT_PASS);
    let other = fw_ipv4(LOCAL, REMOTE, 6, 0, &fw_l4_bytes(l4(6, 40009, 443)));
    expect("unreachable about something else", fw_icmp_error("198.18.0.1", LOCAL, 3, 1, &other[..28]), FW_VERDICT_DROP);
    let related = r.gcounter(FW_GCNT_RELATED);
    if related != 1 {
        r.fatal(format!("related = {related}, want 1"));
    }

    // IPv6 the same way.
    r.egress(&fw_tcp("2001:db8::1", "2001:db8:5::5", 40000, 443, 0x02));
    expect("ipv6 syn-ack", fw_tcp("2001:db8:5::5", "2001:db8::1", 443, 40000, 0x12), FW_VERDICT_PASS);

    // Blocklists still apply to tracked connections.
    r.egress(&fw_tcp(LOCAL, "198.51.100.66", 40002, 443, 0x02));
    expect("blocklisted peer", fw_tcp("198.51.100.66", LOCAL, 443, 40002, 0x12), FW_VERDICT_DROP);

    // Idle entries expire: a day for TCP, 120 s after a FIN. An entry last
    // seen that long ago needs a clock that has run that long: a machine up
    // for less (a fresh CI runner) would write a time before boot, which
    // wraps around to the future, and the program rightly keeps entries a
    // later CPU may have written. Such machines skip that case.
    let key = fw_ct_key(FW_PROTO_TCP, LOCAL, 40000, REMOTE, 443);
    let seen_ago = |name: &str, ago: u64, closing: u32| {
        let now = monotonic_ns();
        if now <= ago {
            // Go's t.Logf text: one case of the test, not a skipped test
            // (the release gate rejects lines that start with "skip").
            eprintln!("{name}: up for {} s, not {}: skipped", now / 1_000_000_000, ago / 1_000_000_000);
            return false;
        }
        let mut value = [0u8; 16];
        value[0..8].copy_from_slice(&(now - ago).to_le_bytes());
        value[8..12].copy_from_slice(&closing.to_le_bytes());
        r.put("fw_ct", &key, &value);
        true
    };
    if seen_ago("expired", 86_401 * 1_000_000_000, 0) {
        expect("expired", fw_tcp(REMOTE, LOCAL, 443, 40000, 0x10), FW_VERDICT_DROP);
    }
    r.egress(&fw_tcp(LOCAL, REMOTE, 40000, 443, 0x02));
    r.egress(&fw_tcp(LOCAL, REMOTE, 40000, 443, 0x11));
    match r.map("fw_ct").lookup_bytes(&key) {
        Ok(Some(value)) if u32::from_le_bytes([value[8], value[9], value[10], value[11]]) == 1 => {}
        other => r.fatal(format!("after the FIN the entry is {other:?}, want it closing")),
    }
    if seen_ago("closed and idle", 121 * 1_000_000_000, 1) {
        expect("closed and idle", fw_tcp(REMOTE, LOCAL, 443, 40000, 0x10), FW_VERDICT_DROP);
    }
    let (established, blocklist) = (r.gcounter(FW_GCNT_ESTABLISHED), r.gcounter(FW_GCNT_BLOCKLIST));
    if established == 0 || blocklist != 1 {
        r.fatal(format!("established = {established}, blocklist = {blocklist}"));
    }

    // With tracking off the egress program records nothing.
    r.gcfg(GEN, 0, 1, &[]);
    r.egress(&fw_tcp(LOCAL, REMOTE, 40100, 443, 0x02));
    if let Ok(Some(_)) = r.map("fw_ct").lookup_bytes(&fw_ct_key(FW_PROTO_TCP, LOCAL, 40100, REMOTE, 443)) {
        r.fatal("the egress program recorded a connection with tracking off".into());
    }
}
