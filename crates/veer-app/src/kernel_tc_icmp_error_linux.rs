//! Port of internal/app/kernel_tc_icmp_error_linux.go.
//!
//! ICMP errors about egress NAT flows (destination unreachable, time
//! exceeded, parameter problem) quote the packet they report as it was
//! where the error was raised. The IPv4 parsers of the core reject them;
//! the core then hands them to icmp_error_forward_v4 (on the hooks where LAN
//! hosts send) or icmp_error_reply_v4 (on the hooks where replies arrive),
//! which undo the NAT on the error and the quote so it reaches the host the
//! flow belongs to.
//!
//! The install the reconcile runs is veer-ebpf's `chains::configure_tc`;
//! this module keeps Go's names and error texts.

use anyhow::Result;

use crate::kernel_runtime_linux::KernelCollectionPieces;

pub const KERNEL_TC_ICMP_ERROR_CHAIN_MAP_NAME: &str = "tc_icmp_error_chain_v4";
pub const KERNEL_ICMP_ERROR_FORWARD_PROGRAM_NAME: &str = "icmp_error_forward_v4";
pub const KERNEL_ICMP_ERROR_REPLY_PROGRAM_NAME: &str = "icmp_error_reply_v4";
pub const TC_ICMP_ERROR_CHAIN_INDEX_FORWARD: u32 = 0;
pub const TC_ICMP_ERROR_CHAIN_INDEX_REPLY: u32 = 1;

/// Go `configureKernelTCICMPErrorChain`: installs the translators. An
/// object built before them has no chain, and its errors keep passing to
/// the stack.
pub fn configure_kernel_tc_icmp_error_chain(pieces: &KernelCollectionPieces<'_>) -> Result<()> {
    let (Some(chain), Some(forward), Some(reply)) = (pieces.icmp_error_chain_v4, pieces.icmp_error_forward_prog, pieces.icmp_error_reply_prog)
    else {
        return Ok(());
    };
    chain
        .put_fd(TC_ICMP_ERROR_CHAIN_INDEX_FORWARD, forward.fd())
        .map_err(|err| anyhow::Error::from(err).context("install tc ICMP error forward translator"))?;
    chain
        .put_fd(TC_ICMP_ERROR_CHAIN_INDEX_REPLY, reply.fd())
        .map_err(|err| anyhow::Error::from(err).context("install tc ICMP error reply translator"))
}

#[cfg(test)]
mod tests {
    //! kernel_tc_icmp_error_prog_linux_test.go (the program tests; the
    //! namespace test of kernel_tc_icmp_error_linux_test.go runs a whole
    //! daemon and needs the other groups).
    use std::net::Ipv4Addr;

    use veer_ebpf::{Map, Program};

    use super::*;
    use crate::kernel_runtime_linux::{
        TcFlowKeyV4, TcFlowValueV4, TcRuleKeyV4, TcRuleValueV4, KERNEL_FLOWS_MAP_NAME, KERNEL_FLOW_FLAG_EGRESS_NAT, KERNEL_FLOW_FLAG_FRONT_ENTRY,
        KERNEL_FLOW_FLAG_FULL_CONE, KERNEL_FLOW_FLAG_FULL_NAT, KERNEL_FLOW_FLAG_REPLY_SEEN, KERNEL_RULES_MAP_NAME, KERNEL_RULE_FLAG_DROP,
        KERNEL_RULE_FLAG_EGRESS_NAT, KERNEL_RULE_FLAG_FULL_NAT, KERNEL_TC_EGRESS_TARGETS_MAP_NAME_V4,
    };
    use crate::kernel_tc_flow_cache_linux::prog_test_support::*;

    #[test]
    fn an_object_without_the_chain_is_left_alone() {
        configure_kernel_tc_icmp_error_chain(&KernelCollectionPieces::default()).unwrap();
    }

    const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
    const REMOTE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
    const ROUTER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
    const NAT: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
    const OTHER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
    const CLIENT_PORT: u16 = 51000;
    const REMOTE_PORT: u16 = 53;
    const NAT_PORT: u16 = 40000;
    const RULE_ID: u32 = 7;
    /// BPF_PROG_TEST_RUN runs on the loopback device.
    const IFINDEX: u32 = 1;
    const UDP: u8 = 17;
    const TCP: u8 = 6;
    const ICMP: u8 = 1;

    fn ones_complement_sum(parts: &[&[u8]]) -> u16 {
        let mut sum: u32 = 0;
        for part in parts {
            let mut i = 0;
            while i < part.len() {
                let mut word = (part[i] as u32) << 8;
                if i + 1 < part.len() {
                    word |= part[i + 1] as u32;
                }
                sum += word;
                i += 2;
            }
        }
        while sum > 0xffff {
            sum = (sum >> 16) + (sum & 0xffff);
        }
        sum as u16
    }

    fn checksum(parts: &[&[u8]]) -> u16 {
        !ones_complement_sum(parts)
    }

    fn pseudo_header(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, length: usize) -> Vec<u8> {
        let mut header = vec![0u8; 12];
        header[0..4].copy_from_slice(&src.octets());
        header[4..8].copy_from_slice(&dst.octets());
        header[9] = proto;
        header[10..12].copy_from_slice(&(length as u16).to_be_bytes());
        header
    }

    fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 20 + l4.len()];
        packet[0] = 0x45;
        let len = packet.len() as u16;
        packet[2..4].copy_from_slice(&len.to_be_bytes());
        packet[8] = 64;
        packet[9] = proto;
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        let sum = checksum(&[&packet[..20]]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet[20..].copy_from_slice(l4);
        packet
    }

    /// Go `quotedPacketForTest`: a whole small packet to quote.
    fn quoted_packet(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
        let mut l4;
        match proto {
            UDP => {
                l4 = vec![0u8; 8 + 12];
                l4[0..2].copy_from_slice(&sport.to_be_bytes());
                l4[2..4].copy_from_slice(&dport.to_be_bytes());
                let len = l4.len() as u16;
                l4[4..6].copy_from_slice(&len.to_be_bytes());
                l4[8..].copy_from_slice(b"quoted udp..");
                let sum = checksum(&[&pseudo_header(src, dst, proto, l4.len()), &l4]);
                l4[6..8].copy_from_slice(&sum.to_be_bytes());
            }
            TCP => {
                l4 = vec![0u8; 20];
                l4[0..2].copy_from_slice(&sport.to_be_bytes());
                l4[2..4].copy_from_slice(&dport.to_be_bytes());
                l4[4..8].copy_from_slice(&0x01020304u32.to_be_bytes());
                l4[12] = 5 << 4;
                l4[13] = 0x02;
                l4[14..16].copy_from_slice(&64240u16.to_be_bytes());
                let sum = checksum(&[&pseudo_header(src, dst, proto, l4.len()), &l4]);
                l4[16..18].copy_from_slice(&sum.to_be_bytes());
            }
            _ => {
                l4 = vec![0u8; 8 + 12];
                l4[0] = 8;
                l4[4..6].copy_from_slice(&sport.to_be_bytes());
                l4[6..8].copy_from_slice(&1u16.to_be_bytes());
                l4[8..].copy_from_slice(b"quoted echo.");
                let sum = checksum(&[&l4]);
                l4[2..4].copy_from_slice(&sum.to_be_bytes());
            }
        }
        ipv4_packet(src, dst, proto, &l4)
    }

    /// Go `icmpErrorFrameForTest`.
    fn icmp_error_frame(outer_src: Ipv4Addr, outer_dst: Ipv4Addr, icmp_type: u8, code: u8, quoted: &[u8]) -> Vec<u8> {
        let mut message = vec![0u8; 8 + quoted.len()];
        message[0] = icmp_type;
        message[1] = code;
        message[8..].copy_from_slice(quoted);
        let sum = checksum(&[&message]);
        message[2..4].copy_from_slice(&sum.to_be_bytes());
        let mut frame = vec![0u8; 14];
        frame[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0xaa]);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame.extend(ipv4_packet(outer_src, outer_dst, ICMP, &message));
        frame
    }

    fn ip_at(bytes: &[u8]) -> Ipv4Addr {
        Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])
    }

    /// Go `checkTranslatedICMPErrorForTest`: the outer addresses and every
    /// checksum of a translated error; returns the quoted packet.
    fn check_translated_icmp_error(frame: &[u8], outer_src: Ipv4Addr, outer_dst: Ipv4Addr) -> Vec<u8> {
        let outer = &frame[14..];
        assert_eq!(checksum(&[&outer[..20]]), 0, "outer IPv4 checksum does not verify");
        assert_eq!((ip_at(&outer[12..16]), ip_at(&outer[16..20])), (outer_src, outer_dst), "outer addresses");
        let message = &outer[20..];
        assert_eq!(checksum(&[message]), 0, "ICMP checksum does not verify");
        let quoted = &message[8..];
        assert_eq!(checksum(&[&quoted[..20]]), 0, "quoted IPv4 checksum does not verify");
        let (src, dst, proto) = (ip_at(&quoted[12..16]), ip_at(&quoted[16..20]), quoted[9]);
        let l4 = &quoted[20..];
        match proto {
            UDP | TCP => assert_eq!(checksum(&[&pseudo_header(src, dst, proto, l4.len()), l4]), 0, "quoted L4 checksum does not verify"),
            _ => assert_eq!(checksum(&[l4]), 0, "quoted ICMP checksum does not verify"),
        }
        quoted.to_vec()
    }

    /// Go `putICMPErrorFlowForTest` (the caller deletes the key).
    fn put_flow(flows: &Map, key: &TcFlowKeyV4, flags: u16) {
        let value = TcFlowValueV4 {
            rule_id: RULE_ID,
            front_addr: u32::from(REMOTE),
            client_addr: u32::from(CLIENT),
            nat_addr: u32::from(NAT),
            in_if_index: IFINDEX,
            front_port: if key.proto == ICMP { 0 } else { REMOTE_PORT },
            client_port: CLIENT_PORT,
            nat_port: NAT_PORT,
            flags,
            ..Default::default()
        };
        flows.put(key, &value).expect("write flow");
    }

    fn run(prog: &Program, frame: &[u8]) -> (u32, Vec<u8>) {
        run_program_for_test(prog, frame)
    }

    // TestTCICMPErrorReplyTranslatesToTheLANHost: errors from the WAN about
    // a packet a LAN host sent through egress NAT go back to that host, with
    // the quote showing the packet as the host sent it.
    #[test]
    #[ignore = "needs root"]
    fn root_tc_icmp_error_reply_translates_to_the_lan_host() {
        let Some(coll) = load_tc_programs_for_test(&[KERNEL_ICMP_ERROR_REPLY_PROGRAM_NAME]) else { return };
        let prog = &coll.programs[KERNEL_ICMP_ERROR_REPLY_PROGRAM_NAME];
        let flows = &coll.maps[KERNEL_FLOWS_MAP_NAME];
        let reply_key = |proto: u8, wildcard: bool| {
            let mut key = TcFlowKeyV4 {
                if_index: IFINDEX,
                src_addr: u32::from(REMOTE),
                dst_addr: u32::from(NAT),
                src_port: REMOTE_PORT,
                dst_port: NAT_PORT,
                proto,
                pad: [0; 3],
            };
            if proto == ICMP {
                key.src_port = 0;
            }
            if wildcard {
                (key.src_addr, key.src_port) = (0, 0);
            }
            key
        };
        let reply_flags = KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_EGRESS_NAT | KERNEL_FLOW_FLAG_REPLY_SEEN;
        for (name, proto, icmp_type, code, wildcard) in [
            ("udp port unreachable", UDP, 3u8, 3u8, false),
            ("tcp time exceeded", TCP, 11, 0, false),
            ("udp fragmentation needed", UDP, 3, 4, false),
            ("echo request time exceeded", ICMP, 11, 0, false),
            ("full cone udp", UDP, 3, 3, true),
        ] {
            let flags = if wildcard { reply_flags | KERNEL_FLOW_FLAG_FULL_CONE } else { reply_flags };
            let key = reply_key(proto, wildcard);
            put_flow(flows, &key, flags);
            let quoted = quoted_packet(proto, NAT, REMOTE, NAT_PORT, REMOTE_PORT);
            let frame = icmp_error_frame(ROUTER, NAT, icmp_type, code, &quoted);
            let (ret, out) = run(prog, &frame);
            let _ = flows.delete(&key);
            assert_eq!(ret, TC_ACT_REDIRECT, "{name}: verdict");
            let got = check_translated_icmp_error(&out, ROUTER, CLIENT);
            assert_eq!((ip_at(&got[12..16]), ip_at(&got[16..20])), (CLIENT, REMOTE), "{name}: quoted addresses");
            let port = if proto == ICMP { u16::from_be_bytes([got[24], got[25]]) } else { u16::from_be_bytes([got[20], got[21]]) };
            assert_eq!(port, CLIENT_PORT, "{name}: quoted source port");
            assert_eq!((out[14 + 20], out[14 + 21]), (icmp_type, code), "{name}: ICMP type/code");
        }

        let key = reply_key(UDP, false);
        put_flow(flows, &key, reply_flags);
        let mut echo_reply = quoted_packet(ICMP, NAT, REMOTE, NAT_PORT, 0);
        echo_reply[20] = 0;
        for (name, frame) in [
            ("error for another address", icmp_error_frame(ROUTER, OTHER, 3, 3, &quoted_packet(UDP, NAT, REMOTE, NAT_PORT, REMOTE_PORT))),
            ("no flow", icmp_error_frame(ROUTER, NAT, 3, 3, &quoted_packet(UDP, NAT, REMOTE, NAT_PORT + 1, REMOTE_PORT))),
            ("quoted echo reply", icmp_error_frame(ROUTER, NAT, 3, 3, &echo_reply)),
            ("echo request", icmp_error_frame(ROUTER, NAT, 8, 0, &quoted_packet(UDP, NAT, REMOTE, NAT_PORT, REMOTE_PORT))),
        ] {
            let (ret, out) = run(prog, &frame);
            assert_eq!(ret, TC_ACT_UNSPEC, "{name}: verdict");
            assert_eq!(out, frame, "{name}: a declined error was changed");
        }
        let _ = flows.delete(&key);
    }

    // TestTCICMPErrorForwardTranslatesToTheRemoteHost: an error a LAN host
    // sends about a packet it received through egress NAT goes to the remote
    // host, with the quote showing that packet as the remote host sent it.
    #[test]
    #[ignore = "needs root"]
    fn root_tc_icmp_error_forward_translates_to_the_remote_host() {
        let Some(coll) = load_tc_programs_for_test(&[KERNEL_ICMP_ERROR_FORWARD_PROGRAM_NAME]) else { return };
        let prog = &coll.programs[KERNEL_ICMP_ERROR_FORWARD_PROGRAM_NAME];
        let flows = &coll.maps[KERNEL_FLOWS_MAP_NAME];
        let rules = &coll.maps[KERNEL_RULES_MAP_NAME];
        let rule_key = TcRuleKeyV4 { if_index: IFINDEX, proto: UDP, ..Default::default() };
        let rule = TcRuleValueV4 { rule_id: RULE_ID, flags: KERNEL_RULE_FLAG_EGRESS_NAT, out_if_index: IFINDEX, nat_addr: u32::from(NAT), ..Default::default() };
        // The datagram the LAN host received after the NAT, and its reply.
        let error_frame = || icmp_error_frame(CLIENT, REMOTE, 3, 3, &quoted_packet(UDP, REMOTE, CLIENT, REMOTE_PORT, CLIENT_PORT));
        let front_flags = KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY | KERNEL_FLOW_FLAG_EGRESS_NAT | KERNEL_FLOW_FLAG_REPLY_SEEN;
        let front_key = TcFlowKeyV4 {
            if_index: IFINDEX,
            src_addr: u32::from(CLIENT),
            dst_addr: u32::from(REMOTE),
            src_port: CLIENT_PORT,
            dst_port: REMOTE_PORT,
            proto: UDP,
            pad: [0; 3],
        };
        for (name, wildcard) in [("symmetric", false), ("full cone", true)] {
            rules.put(&rule_key, &rule).expect("write rule");
            let mut key = front_key;
            let mut flags = front_flags;
            if wildcard {
                (key.dst_addr, key.dst_port) = (0, 0);
                flags |= KERNEL_FLOW_FLAG_FULL_CONE;
            }
            put_flow(flows, &key, flags);
            let (ret, out) = run(prog, &error_frame());
            let _ = flows.delete(&key);
            let _ = rules.delete(&rule_key);
            assert_eq!(ret, TC_ACT_REDIRECT, "{name}: verdict");
            let got = check_translated_icmp_error(&out, NAT, REMOTE);
            assert_eq!((ip_at(&got[12..16]), ip_at(&got[16..20])), (REMOTE, NAT), "{name}: quoted addresses");
            assert_eq!(u16::from_be_bytes([got[22], got[23]]), NAT_PORT, "{name}: quoted destination port");
        }
        // No rule.
        put_flow(flows, &front_key, front_flags);
        let frame = error_frame();
        let (ret, out) = run(prog, &frame);
        let _ = flows.delete(&front_key);
        assert_eq!(ret, TC_ACT_UNSPEC, "no rule: verdict");
        assert_eq!(out, frame, "no rule: the error was changed");

        // A flow an egress target opened: the error leaves by the target,
        // and is dropped while the target is gone or down, like the flow's
        // own packets; never by the stack's routes.
        let targets = &coll.maps[KERNEL_TC_EGRESS_TARGETS_MAP_NAME_V4];
        let egress_id: u32 = 5;
        let target_rule_id = crate::dataplane_policy::egress_target_rule_id(egress_id);
        let target_flow = TcFlowValueV4 {
            rule_id: target_rule_id,
            front_addr: u32::from(REMOTE),
            client_addr: u32::from(CLIENT),
            nat_addr: u32::from(NAT),
            in_if_index: IFINDEX,
            front_port: REMOTE_PORT,
            client_port: CLIENT_PORT,
            nat_port: NAT_PORT,
            flags: front_flags,
            ..Default::default()
        };
        let up = TcRuleValueV4 {
            rule_id: target_rule_id,
            flags: KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT,
            out_if_index: IFINDEX,
            nat_addr: u32::from(NAT),
            ..Default::default()
        };
        let down = TcRuleValueV4 { rule_id: target_rule_id, flags: KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT | KERNEL_RULE_FLAG_DROP, ..Default::default() };
        let without_exit = TcRuleValueV4 { out_if_index: 0, ..up };
        for (name, entry, want) in [
            ("target up", Some(up), TC_ACT_REDIRECT),
            ("target down", Some(down), TC_ACT_SHOT),
            ("target without an exit", Some(without_exit), TC_ACT_SHOT),
            ("target gone", None, TC_ACT_SHOT),
        ] {
            rules.put(&rule_key, &rule).expect("write rule");
            flows.put(&front_key, &target_flow).expect("write flow");
            match entry {
                Some(value) => targets.put(&egress_id, &value).expect("write egress target"),
                None => {
                    let _ = targets.delete(&egress_id);
                }
            }
            let (ret, out) = run(prog, &error_frame());
            let _ = flows.delete(&front_key);
            let _ = rules.delete(&rule_key);
            let _ = targets.delete(&egress_id);
            assert_eq!(ret, want, "{name}: verdict");
            if want == TC_ACT_REDIRECT {
                let got = check_translated_icmp_error(&out, NAT, REMOTE);
                assert_eq!((ip_at(&got[12..16]), ip_at(&got[16..20])), (REMOTE, NAT), "{name}: quoted addresses");
            }
        }
    }
}
