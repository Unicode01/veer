//! Port of internal/app/kernel_tc_fragment_linux.go.
//!
//! Only the first fragment of an IPv4 datagram carries the ports the NAT
//! translates by. The core translates it like any packet and records in
//! tc_fragments_v4 where it went; the IPv4 parsers reject the later
//! fragments, and the core hands them to fragment_forward_v4 (on the hooks
//! where LAN hosts send) or fragment_reply_v4 (on the hooks where replies
//! arrive), which give them the same addresses and send them the same way.
//!
//! The install the reconcile runs is veer-ebpf's `chains::configure_tc`;
//! this module keeps Go's names, the map mirrors and the error texts.

use anyhow::Result;

use crate::kernel_runtime_linux::KernelCollectionPieces;

pub const KERNEL_TC_FRAGMENT_CHAIN_MAP_NAME: &str = "tc_fragment_chain_v4";
pub const KERNEL_TC_FRAGMENTS_MAP_NAME: &str = "tc_fragments_v4";
pub const KERNEL_FRAGMENT_FORWARD_PROGRAM_NAME: &str = "fragment_forward_v4";
pub const KERNEL_FRAGMENT_REPLY_PROGRAM_NAME: &str = "fragment_reply_v4";
pub const TC_FRAGMENT_CHAIN_INDEX_FORWARD: u32 = 0;
pub const TC_FRAGMENT_CHAIN_INDEX_REPLY: u32 = 1;

veer_ebpf::pod! {
    /// Go `tcFragmentKeyV4` (struct tc_fragment_key_v4, 16 bytes): the later
    /// fragments of a datagram as they arrive, addresses and IP ID in
    /// network byte order.
    #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct TcFragmentKeyV4 {
        pub if_index: u32,
        pub src_addr: u32,
        pub dst_addr: u32,
        pub id: u16,
        pub proto: u8,
        pub pad: u8,
    }
}

veer_ebpf::pod! {
    /// Go `tcFragmentValueV4` (struct tc_fragment_value_v4, 24 bytes): where
    /// the first fragment went, addresses in host byte order. `action` says
    /// whether the later ones are dropped with it (0x1), that they go to the
    /// LAN (0x2), and from bit 8 on which device they count into.
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct TcFragmentValueV4 {
        pub expires_ns: u64,
        pub out_if_index: u32,
        pub src_addr: u32,
        pub dst_addr: u32,
        pub action: u32,
    }
}

/// Go `configureKernelTCFragmentChain`: installs the later-fragment
/// programs. An object built before them has no chain, and those fragments
/// keep passing to the stack.
pub fn configure_kernel_tc_fragment_chain(pieces: &KernelCollectionPieces<'_>) -> Result<()> {
    let (Some(chain), Some(forward), Some(reply)) = (pieces.fragment_chain_v4, pieces.fragment_forward_prog, pieces.fragment_reply_prog)
    else {
        return Ok(());
    };
    chain
        .put_fd(TC_FRAGMENT_CHAIN_INDEX_FORWARD, forward.fd())
        .map_err(|err| anyhow::Error::from(err).context("install tc IPv4 later-fragment forward program"))?;
    chain
        .put_fd(TC_FRAGMENT_CHAIN_INDEX_REPLY, reply.fd())
        .map_err(|err| anyhow::Error::from(err).context("install tc IPv4 later-fragment reply program"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_mirrors_match_the_c_layouts() {
        assert_eq!(std::mem::size_of::<TcFragmentKeyV4>(), 16);
        assert_eq!(std::mem::size_of::<TcFragmentValueV4>(), 24);
        configure_kernel_tc_fragment_chain(&KernelCollectionPieces::default()).unwrap();
    }

    /// Go `fragmentTestFrames`: an IPv4 UDP datagram split in two, the
    /// first fragment with the UDP header, the later one only data.
    fn fragment_test_frames(dst_mac: [u8; 6], src: std::net::Ipv4Addr, dst: std::net::Ipv4Addr, src_port: u16, dst_port: u16, id: u16) -> (Vec<u8>, Vec<u8>) {
        use crate::kernel_tc_flow_cache_linux::prog_test_support::{flow_cache_test_frame, ipv4_header_checksum_for_test};
        let mut first = flow_cache_test_frame(dst_mac, src, dst, src_port, dst_port);
        let first_len = first.len();
        first[18..20].copy_from_slice(&id.to_be_bytes());
        first[20..22].copy_from_slice(&0x2000u16.to_be_bytes()); // MF
        // The UDP length covers the whole datagram.
        first[38..40].copy_from_slice(&((first_len - 34 + 64) as u16).to_be_bytes());
        let sum = ipv4_header_checksum_for_test(&first[14..34]);
        first[24..26].copy_from_slice(&sum.to_be_bytes());

        let payload = b"the rest of the datagram, no ports here......................!!";
        let mut later = vec![0u8; 14 + 20 + payload.len()];
        later[0..14].copy_from_slice(&first[0..14]);
        {
            let ip = &mut later[14..34];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
            ip[4..6].copy_from_slice(&id.to_be_bytes());
            ip[6..8].copy_from_slice(&(((first_len - 34) / 8) as u16).to_be_bytes());
            ip[8] = 64;
            ip[9] = 17;
            ip[12..16].copy_from_slice(&src.octets());
            ip[16..20].copy_from_slice(&dst.octets());
            let sum = ipv4_header_checksum_for_test(ip);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        later[34..].copy_from_slice(payload);
        (first, later)
    }

    // kernel_tc_fragment_linux_test.go TestTCLaterFragmentsFollowTheirFirstFragment:
    // only the first fragment of a datagram carries the ports the NAT
    // translates by. The reply dispatcher translates it and records where it
    // went; the later fragments, which the core cannot parse, get the same
    // addresses from fragment_reply_v4. Fragments of other datagrams, of a
    // datagram whose first fragment was dropped, and of an expired record
    // are left alone or dropped.
    #[test]
    #[ignore = "root: loads the embedded tc object's reply programs"]
    fn root_tc_later_fragments_follow_their_first_fragment() {
        use std::net::Ipv4Addr;

        use crate::kernel_runtime_linux::{
            kernel_monotonic_now_ns, TcFlowKeyV4, TcFlowValueV4, KERNEL_FLOWS_MAP_NAME, KERNEL_FLOW_FLAG_EGRESS_NAT, KERNEL_FLOW_FLAG_FULL_NAT,
            KERNEL_FLOW_FLAG_REPLY_SEEN, KERNEL_REPLY_DISPATCH_PROGRAM_NAME,
        };
        use crate::kernel_tc_flow_cache_linux::prog_test_support::*;

        let Some(coll) = load_tc_programs_for_test(&[KERNEL_REPLY_DISPATCH_PROGRAM_NAME, KERNEL_FRAGMENT_REPLY_PROGRAM_NAME]) else { return };
        let dispatch = &coll.programs[KERNEL_REPLY_DISPATCH_PROGRAM_NAME];
        let fragment = &coll.programs[KERNEL_FRAGMENT_REPLY_PROGRAM_NAME];
        let (Some(flows), Some(fragments)) = (coll.maps.get(KERNEL_FLOWS_MAP_NAME), coll.maps.get(KERNEL_TC_FRAGMENTS_MAP_NAME)) else {
            panic!("missing maps: {KERNEL_FLOWS_MAP_NAME}={} {KERNEL_TC_FRAGMENTS_MAP_NAME}={}", coll.maps.contains_key(KERNEL_FLOWS_MAP_NAME), coll.maps.contains_key(KERNEL_TC_FRAGMENTS_MAP_NAME));
        };
        let (now, ok) = kernel_monotonic_now_ns();
        if !ok {
            eprintln!("skipped: CLOCK_MONOTONIC is unavailable");
            return;
        }
        // BPF_PROG_TEST_RUN runs on the loopback device unless told otherwise.
        const ARRIVAL: u32 = 1;
        const ID: u16 = 0x4242;
        let router_mac = [0x02, 0, 0, 0, 0, 0xaa];
        let (client, remote, nat) = (Ipv4Addr::new(192, 168, 10, 2), Ipv4Addr::new(198, 51, 100, 7), Ipv4Addr::new(203, 0, 113, 1));
        flows
            .put(
                &TcFlowKeyV4 {
                    if_index: ARRIVAL,
                    src_addr: ipv4_to_host_order_for_test(remote),
                    dst_addr: ipv4_to_host_order_for_test(nat),
                    src_port: 443,
                    dst_port: 40000,
                    proto: 17,
                    pad: [0; 3],
                },
                &TcFlowValueV4 {
                    rule_id: 7,
                    front_addr: ipv4_to_host_order_for_test(remote),
                    client_addr: ipv4_to_host_order_for_test(client),
                    nat_addr: ipv4_to_host_order_for_test(nat),
                    in_if_index: ARRIVAL,
                    front_port: 443,
                    client_port: 51000,
                    nat_port: 40000,
                    flags: KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_EGRESS_NAT | KERNEL_FLOW_FLAG_REPLY_SEEN,
                    last_seen_ns: now - 2_000_000_000,
                    rule_revision: 1,
                    session_id: 0x5eed,
                    ..Default::default()
                },
            )
            .expect("write reply entry");

        let (first, later) = fragment_test_frames(router_mac, remote, nat, 443, 40000, ID);
        let (_, out) = run_program_for_test(dispatch, &first);
        assert_eq!(Ipv4Addr::new(out[30], out[31], out[32], out[33]), client, "first fragment destination");
        // Addresses and IP ID in network byte order (Go binary.NativeEndian
        // of the wire bytes).
        let key = TcFragmentKeyV4 {
            if_index: ARRIVAL,
            src_addr: u32::from_ne_bytes(remote.octets()),
            dst_addr: u32::from_ne_bytes(nat.octets()),
            id: u16::from_ne_bytes(ID.to_be_bytes()),
            proto: 17,
            pad: 0,
        };
        let recorded: TcFragmentValueV4 = fragments.lookup(&key).unwrap_or_else(|err| panic!("the first fragment left no record: {err}"));
        assert!(
            recorded.dst_addr == ipv4_to_host_order_for_test(client) && recorded.src_addr == ipv4_to_host_order_for_test(remote) && recorded.out_if_index == ARRIVAL && recorded.action == 0x2,
            "record = {recorded:?}, want the client {client} from {remote} via {ARRIVAL}"
        );

        // later fragment
        let (ret, out) = run_program_for_test(fragment, &later);
        assert_eq!(ret, TC_ACT_REDIRECT, "{KERNEL_FRAGMENT_REPLY_PROGRAM_NAME} returned {}, want TC_ACT_REDIRECT", ret as i32);
        assert_eq!(Ipv4Addr::new(out[30], out[31], out[32], out[33]), client, "later fragment: destination");
        assert_eq!(Ipv4Addr::new(out[26], out[27], out[28], out[29]), remote, "later fragment: source unchanged");
        assert_eq!(u16::from_be_bytes([out[24], out[25]]), ipv4_header_checksum_for_test(&out[14..34]), "later fragment: IP checksum");
        assert_eq!(out[34..], later[34..], "the fragment's data changed");

        // fragment of another datagram
        let (_, other) = fragment_test_frames(router_mac, remote, nat, 443, 40000, ID + 1);
        let (ret, out) = run_program_for_test(fragment, &other);
        assert!(ret == TC_ACT_UNSPEC && out == other, "fragment of another datagram: returned {}, changed={}; want TC_ACT_UNSPEC and the frame untouched", ret as i32, out != other);

        // first fragment dropped
        fragments.put(&key, &TcFragmentValueV4 { action: 1, ..recorded }).expect("write record");
        let (ret, _) = run_program_for_test(fragment, &later);
        assert_eq!(ret, TC_ACT_SHOT, "first fragment dropped: returned {}, want TC_ACT_SHOT", ret as i32);

        // expired record (long expired: the program's clock is not compared with this one)
        fragments.put(&key, &TcFragmentValueV4 { expires_ns: 1, ..recorded }).expect("write record");
        let (ret, out) = run_program_for_test(fragment, &later);
        assert!(
            ret == TC_ACT_UNSPEC && out == later,
            "expired record: returned {}, changed={}; want TC_ACT_UNSPEC and the frame untouched (record set to expire at {} by the program, now {})",
            ret as i32,
            out != later,
            recorded.expires_ns,
            kernel_monotonic_now_ns().0
        );
    }
}
