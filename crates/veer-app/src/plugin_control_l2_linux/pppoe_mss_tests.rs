//! plugin_pppoe_mss_linux_test.go: the bundled pppoe_client plugin's BPF
//! helpers under BPF_PROG_TEST_RUN (the MSS clamp, the PPPoE decapsulation
//! copy and the DHCPv6 control classification) and what an uploaded packet
//! looks like to the port's queue, compiled from
//! plugins/pppoe_client/pppoe_tunnel.bpf.c with test entry points, and its
//! installed tunnel program beside a protocol-bound L2 control socket of
//! this module. `#[ignore]`d root test: run it on the test box inside the
//! wrapper of docs/riir/CONVENTIONS.md section 6, with clang on PATH and
//! VEER_TEST_PLUGINS_DIR naming a plugins directory with pppoe_client and
//! include/ (default: this checkout's plugins/).

use std::time::Duration;

use veer_ebpf::netlink::{self as tcnl, BpfFilter};
use veer_ebpf::{Collection, CollectionSpec, UpdateFlags};

use super::*;
use crate::plugin_control_l2::is_plugin_control_l2_timeout;
use crate::plugin_control_net::{PluginControlNetAdmin, PluginControlNetDummyRequest, PluginControlNetVethRequest};
use crate::plugin_control_net_linux::LinuxPluginControlNetAdmin;
use crate::plugin_integration_test_support::{bundled_plugins_source_dir, delete_plugin_integration_link, integration_link_name};

/// BPF_F_STRICT_ALIGNMENT.
const BPF_F_STRICT_ALIGNMENT: u32 = 1;

/// Go `pppoeTestChecksum`.
fn pppoe_test_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Go `pppoeMSSTestPacket`: a TCP segment with an MSS option (and an IPv6
/// extension header), its TCP offset and its pseudo header.
fn pppoe_mss_test_packet(v6: bool, extension: u8, flags: u8, mss: u16) -> (Vec<u8>, usize, Vec<u8>) {
    let (ip_len, ext_len) = if v6 { (40, if extension != 0 { 8 } else { 0 }) } else { (20, 0) };
    let tcp_offset = 14 + ip_len + ext_len;
    let mut packet = vec![0u8; tcp_offset + 24];
    let pseudo;
    {
        let (head, ip) = packet.split_at_mut(14);
        if v6 {
            (head[12], head[13], ip[0], ip[6], ip[7]) = (0x86, 0xdd, 0x60, 6, 64);
            ip[4..6].copy_from_slice(&((24 + ext_len) as u16).to_be_bytes());
            (ip[8], ip[9], ip[23], ip[24], ip[25], ip[39]) = (0x20, 1, 1, 0x20, 1, 2);
            let mut p = ip[8..40].to_vec();
            p.extend_from_slice(&[0, 0, 0, 24, 0, 0, 0, 6]);
            pseudo = p;
            if ext_len != 0 {
                (ip[6], ip[40]) = (extension, 6);
            }
        } else {
            (head[12], head[13], ip[0], ip[8], ip[9]) = (8, 0, 0x45, 64, 6);
            ip[2..4].copy_from_slice(&44u16.to_be_bytes());
            ip[12..20].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
            let sum = pppoe_test_checksum(&ip[..20]);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
            let mut p = ip[12..20].to_vec();
            p.extend_from_slice(&[0, 6, 0, 24]);
            pseudo = p;
        }
    }
    let tcp = &mut packet[tcp_offset..];
    tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    (tcp[12], tcp[13], tcp[20], tcp[21]) = (0x60, flags, 2, 4);
    tcp[22..24].copy_from_slice(&mss.to_be_bytes());
    let mut sum_input = pseudo.clone();
    sum_input.extend_from_slice(tcp);
    let sum = pppoe_test_checksum(&sum_input);
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
    (packet, tcp_offset, pseudo)
}

fn parse_mac(text: &str) -> [u8; 6] {
    let bytes: Vec<u8> = text.split(':').map(|part| u8::from_str_radix(part, 16).unwrap_or_else(|_| panic!("parse MAC {text:?}"))).collect();
    <[u8; 6]>::try_from(bytes).unwrap_or_else(|_| panic!("parse MAC {text:?}"))
}

/// Links deleted when dropped (Go `deletePluginIntegrationLinkQuietly`).
struct LinksGuard(Vec<String>);

impl Drop for LinksGuard {
    fn drop(&mut self) {
        for name in &self.0 {
            let _ = delete_plugin_integration_link(name);
        }
    }
}

/// Go `assertPPPoEDHCPv6ControlSocket`: with the tunnel program on a WAN
/// link, a DHCPv6 reply in a PPPoE session still reaches a control socket
/// bound to the PPPoE session EtherType; an ordinary UDP packet, also to a
/// link-local address, enters the tunnel instead.
fn assert_pppoe_dhcpv6_control_socket(collection: &Collection) {
    let admin = LinuxPluginControlNetAdmin::default();
    let (wan, peer, local) = (integration_link_name("pdw"), integration_link_name("pdp"), integration_link_name("pdl"));
    let _links = LinksGuard(vec![wan.clone(), local.clone()]);
    let pair = admin.link_ensure_veth(&PluginControlNetVethRequest { host: wan.clone(), peer: peer.clone(), up: true, ..Default::default() }).expect("ensure the WAN veth pair");
    let boundary = admin.link_ensure_dummy(&PluginControlNetDummyRequest { name: local.clone(), up: true, ..Default::default() }).expect("ensure the boundary dummy");
    let (host_mac, peer_mac) = (parse_mac(&pair.host.mac), parse_mac(&pair.peer.mac));
    let mut config = vec![0u8; 52];
    config[0..4].copy_from_slice(&1u32.to_ne_bytes());
    config[4..8].copy_from_slice(&(boundary.link.if_index as u32).to_ne_bytes());
    config[12..16].copy_from_slice(&(pair.host.if_index as u32).to_ne_bytes());
    config[16..18].copy_from_slice(&77u16.to_ne_bytes());
    config[36..42].copy_from_slice(&host_mac);
    config[42..48].copy_from_slice(&peer_mac);
    collection.maps["pppoe_tunnel_config"].update_raw(&0u32.to_ne_bytes(), &config, UpdateFlags::ANY).expect("write pppoe_tunnel_config");
    attach_pppoe_program(collection, "tc_tunnel", pair.host.if_index, tcnl::HANDLE_MIN_INGRESS);
    let mut req = PluginControlL2RecvRequest {
        interface: wan.clone(),
        ether_type: 0x8864,
        timeout: Duration::from_secs(1),
        max_bytes: 1500,
        pppoe_session_id: 77,
        has_pppoe_session_id: true,
        ..Default::default()
    };
    let (fd, iface) = open_recv_socket(&req).expect("open the control socket");
    let mut payload = vec![0u8; 8 + 52];
    (payload[0], payload[6], payload[7], payload[8], payload[14]) = (0x11, 0, 0x57, 0x60, 17);
    payload[2..4].copy_from_slice(&77u16.to_be_bytes());
    payload[4..6].copy_from_slice(&54u16.to_be_bytes());
    payload[12..14].copy_from_slice(&12u16.to_be_bytes());
    (payload[16], payload[17], payload[31], payload[32], payload[33], payload[47]) = (0xfe, 0x80, 1, 0xfe, 0x80, 2);
    payload[48..50].copy_from_slice(&547u16.to_be_bytes());
    payload[50..52].copy_from_slice(&546u16.to_be_bytes());
    payload[52..54].copy_from_slice(&12u16.to_be_bytes());
    payload[56] = 7; // DHCPv6 Reply.
    let send = |payload: &[u8]| {
        let request = PluginControlL2SendRequest { interface: peer.clone(), ether_type: 0x8864, dst_mac: host_mac, payload: payload.to_vec(), ..Default::default() };
        LinuxPluginControlL2Transport.send(&request).expect("send on the peer");
    };
    send(&payload);
    match recv_frame(&fd, &iface, &req) {
        Ok(frame) if frame.payload == payload => {}
        other => panic!("installed tunnel hid DHCPv6 from protocol-bound control socket: {:?}", other.map(|frame| frame.payload)),
    }
    // A normal UDP packet must still enter the tunnel, including when its
    // destination is link-local. Keeping every IPv6 UDP frame would break it.
    payload[50..52].copy_from_slice(&45203u16.to_be_bytes());
    send(&payload);
    req.timeout = Duration::from_millis(100);
    match recv_frame(&fd, &iface, &req) {
        Err(err) if is_plugin_control_l2_timeout(&err) => {}
        other => panic!("ordinary UDP escaped tunnel: {:?}", other.map(|frame| frame.payload)),
    }
}

/// Compiles the bundled tunnel program with `extra` test entry points behind
/// it and loads everything. None, with a note, on a host without clang.
fn load_pppoe_with(extra: &str) -> Option<Collection> {
    veer_ebpf::features::remove_memlock().expect("remove memlock");
    let source = bundled_plugins_source_dir().join("pppoe_client").join("pppoe_tunnel.bpf.c");
    let source = source.canonicalize().unwrap_or_else(|err| panic!("{}: {err}", source.display()));
    let dir = crate::db::test_support::TempDir::new();
    let (cfile, object) = (dir.0.join("test.c"), dir.0.join("test.o"));
    std::fs::write(&cfile, format!("#include {:?}\n{extra}", source.to_string_lossy())).expect("write the wrapper");
    // Go fails when the compile fails; a host without clang is a skip.
    let output = match std::process::Command::new("clang").args(["-O2", "-g", "-target", "bpf", "-c"]).arg(&cfile).arg("-o").arg(&object).output() {
        Ok(output) => output,
        Err(err) => {
            let message = format!("clang unavailable: {err}");
            assert!(std::env::var("VEER_TEST_REQUIRE_CLANG").as_deref() != Ok("1"), "{message}");
            eprintln!("skipped: {message}");
            return None;
        }
    };
    assert!(output.status.success(), "compile PPPoE: {}\n{}", output.status, String::from_utf8_lossy(&output.stderr));
    let mut spec = CollectionSpec::from_file(&object.to_string_lossy()).unwrap_or_else(|err| panic!("load the PPPoE spec: {err}"));
    crate::plugin_object::prepare_plugin_object_context_functions(&mut spec).unwrap_or_else(|err| panic!("prepare context functions: {err:#}"));
    for program in spec.programs.values_mut() {
        program.flags |= BPF_F_STRICT_ALIGNMENT;
    }
    match Collection::new(&spec) {
        Ok(collection) => Some(collection),
        Err(err) => {
            for line in veer_ebpf::collection::kernel_verifier_log_lines(&err) {
                eprintln!("PPPoE verifier: {line}");
            }
            panic!("load PPPoE programs: {err}");
        }
    }
}

/// Attaches one of the collection's programs to a link's clsact.
fn attach_pppoe_program(collection: &Collection, program: &str, if_index: i64, parent: u32) {
    crate::kernel_runtime_linux::ensure_clsact_qdisc(if_index).expect("clsact");
    let filter = BpfFilter {
        link_index: if_index as i32,
        parent,
        handle: 1,
        priority: 1,
        protocol: tcnl::ETH_P_ALL,
        fd: collection.programs[program].fd(),
        name: "veer_pd_test".into(),
        direct_action: true,
        ..Default::default()
    };
    tcnl::filter_replace(&filter).unwrap_or_else(|err| panic!("attach {program}: {err}"));
}

/// What the queue of the port (cake, fq_codel, fq) and its driver see of an
/// uploaded packet: the frame on the wire is PPPoE, but its protocol and its
/// network header are those of the IP packet inside. cake reads the priority
/// class, the flow, the host and the ACKs there; with the network header on
/// the PPPoE header every IPv6 upload was voice traffic to it and the marks
/// of IPv4 did not count.
#[test]
#[ignore = "root: needs clang, the pppoe_client sources and links in the wrapper's namespace"]
fn root_pppoe_upload_shows_the_queue_its_ip_header() {
    let Some(collection) = load_pppoe_with(
        r#"
struct test_seen { __u32 frames; __u32 protocol; __u8 net[4]; };
struct bpf_map_def SEC("maps") test_seen_map = {
	.type = BPF_MAP_TYPE_ARRAY, .key_size = sizeof(__u32), .value_size = sizeof(struct test_seen), .max_entries = 1,
};
static long (*const test_load_relative)(const void *skb, __u32 offset, void *to, __u32 len, __u32 start_header) = (void *)68;
SEC("tc/test_egress") int test_egress(struct __sk_buff *skb)
{
	__u32 key = 0;
	__u16 ether_type = 0;
	struct test_seen *seen = bpf_map_lookup_elem(&test_seen_map, &key);

	if (!seen || bpf_skb_load_bytes(skb, 12, &ether_type, sizeof(ether_type)) < 0 || ether_type != htons16(ETH_P_PPP_SES))
		return TC_ACT_UNSPEC;
	seen->protocol = ntohs16((__u16)skb->protocol);
	/* 1: BPF_HDR_START_NET. */
	if (test_load_relative(skb, 0, seen->net, sizeof(seen->net), 1) < 0)
		return TC_ACT_UNSPEC;
	seen->frames++;
	return TC_ACT_UNSPEC;
}
"#,
    ) else {
        return;
    };
    let admin = LinuxPluginControlNetAdmin::default();
    let (wan, peer) = (integration_link_name("puw"), integration_link_name("pup"));
    let (local, pipeline) = (integration_link_name("pul"), integration_link_name("pui"));
    let _links = LinksGuard(vec![wan.clone(), local.clone()]);
    let line = admin.link_ensure_veth(&PluginControlNetVethRequest { host: wan, peer: peer.clone(), up: true, ..Default::default() }).expect("ensure the WAN veth pair");
    // The boundary has the MTU of a PPPoE line, as on a router. Its own IPv6
    // (router solicitations, MLD reports) would go up the tunnel and count
    // as frames of the test.
    let mut request = PluginControlNetVethRequest { host: local.clone(), peer: pipeline.clone(), mtu: 1492, up: false, ..Default::default() };
    admin.link_ensure_veth(&request).expect("ensure the boundary veth pair");
    for name in [&local, &pipeline] {
        std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1").unwrap_or_else(|err| panic!("disable IPv6 on {name}: {err}"));
    }
    request.up = true;
    let boundary = admin.link_ensure_veth(&request).expect("bring the boundary veth pair up");
    let (wan_mac, peer_mac) = (parse_mac(&line.host.mac), parse_mac(&line.peer.mac));
    let mut config = vec![0u8; 52];
    config[0..4].copy_from_slice(&1u32.to_ne_bytes());
    config[4..8].copy_from_slice(&(boundary.host.if_index as u32).to_ne_bytes());
    config[8..12].copy_from_slice(&(boundary.peer.if_index as u32).to_ne_bytes());
    config[12..16].copy_from_slice(&(line.host.if_index as u32).to_ne_bytes());
    config[16..18].copy_from_slice(&77u16.to_ne_bytes());
    config[36..42].copy_from_slice(&wan_mac);
    config[42..48].copy_from_slice(&peer_mac);
    collection.maps["pppoe_tunnel_config"].update_raw(&0u32.to_ne_bytes(), &config, UpdateFlags::ANY).expect("write pppoe_tunnel_config");
    attach_pppoe_program(&collection, "tc_tunnel", boundary.peer.if_index, tcnl::HANDLE_MIN_INGRESS);
    attach_pppoe_program(&collection, "test_egress", line.host.if_index, tcnl::HANDLE_MIN_EGRESS);

    let mut frames = 0u32;
    // DSCP 0, EF (voice) and CS1 (bulk), in a small and in a full packet.
    for (v6, dscp, length) in [(false, 0u8, 60usize), (false, 46, 60), (false, 8, 1492), (true, 0, 60), (true, 46, 1492), (true, 8, 60)] {
        let name = format!("IPv{} DSCP {dscp}, {length} bytes", if v6 { 6 } else { 4 });
        let mut packet: Vec<u8> = (0..length).map(|i| (i * 31) as u8).collect();
        if v6 {
            packet[..40].fill(0);
            (packet[0], packet[1], packet[6], packet[7]) = (0x60 | dscp >> 2, dscp << 6, 17, 64);
            packet[4..6].copy_from_slice(&((length - 40) as u16).to_be_bytes());
            (packet[8], packet[9], packet[23], packet[24], packet[25], packet[39]) = (0x20, 1, 1, 0x20, 1, 2);
        } else {
            packet[..20].fill(0);
            (packet[0], packet[1], packet[8], packet[9]) = (0x45, dscp << 2, 64, 17);
            packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
            packet[12..20].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
            let sum = pppoe_test_checksum(&packet[..20]);
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        let ether_type = if v6 { 0x86dd } else { 0x0800 };
        let recv = PluginControlL2RecvRequest {
            interface: peer.clone(),
            ether_type: 0x8864,
            timeout: Duration::from_secs(2),
            // The whole frame: 14 + 8 + 1492 bytes.
            max_bytes: 2048,
            pppoe_session_id: 77,
            has_pppoe_session_id: true,
            ..Default::default()
        };
        let (fd, iface) = open_recv_socket(&recv).expect("open the socket at the line's far end");
        let send = PluginControlL2SendRequest { interface: local.clone(), ether_type, dst_mac: parse_mac(&boundary.peer.mac), payload: packet.clone(), ..Default::default() };
        LinuxPluginControlL2Transport.send(&send).unwrap_or_else(|err| panic!("{name}: send: {err}"));
        let frame = recv_frame(&fd, &iface, &recv).unwrap_or_else(|err| panic!("{name}: no PPPoE frame reached the line: {err}"));
        let mut want = vec![0x11, 0, 0, 77];
        want.extend_from_slice(&((length + 2) as u16).to_be_bytes());
        want.extend_from_slice(if v6 { &[0, 0x57] } else { &[0, 0x21] });
        want.extend_from_slice(&packet);
        assert!(
            frame.payload == want,
            "{name}: the frame on the line is not the packet behind a PPPoE header: {} bytes, want {}: {:02x?}",
            frame.payload.len(),
            want.len(),
            &frame.payload[..frame.payload.len().min(40)]
        );

        frames += 1;
        let mut seen = [0u8; 12];
        collection.maps["test_seen_map"].lookup_raw(&0u32.to_ne_bytes(), &mut seen).expect("read test_seen_map");
        let word = |at: usize| u32::from_ne_bytes(seen[at..at + 4].try_into().expect("four bytes"));
        assert_eq!(word(0), frames, "{name}: frames seen at the port");
        assert_eq!((word(4), &seen[8..12]), (ether_type as u32, &packet[..4]), "{name}: protocol and network header at the port");
    }
}

// TestBundledPPPoEMSSClampLinux.
#[test]
#[ignore = "root: needs clang, the pppoe_client sources and links in the wrapper's namespace"]
fn root_bundled_pppoe_mss_clamp_linux() {
    let Some(collection) = load_pppoe_with(
        r#"
SEC("tc/test_mss_v4") int test_mss_v4(struct __sk_buff *skb) { return clamp_tcp_mss_v4(skb, 1400); }
SEC("tc/test_mss_v6") int test_mss_v6(struct __sk_buff *skb) { return clamp_tcp_mss_v6(skb, 1400); }
SEC("tc/test_mss_off") int test_mss_off(struct __sk_buff *skb) { return clamp_tcp_mss_v6(skb, 0); }
SEC("tc/test_compact") int test_compact(struct __sk_buff *skb) { return compact_pppoe_payload_to_l3(skb, skb->len - 22); }
SEC("tc/test_dhcpv6") int test_dhcpv6(struct __sk_buff *skb) { return pppoe_dhcpv6_to_client(skb, skb->len - 22); }
"#,
    ) else {
        return;
    };

    // installed_tunnel_dhcpv6_socket
    assert_pppoe_dhcpv6_control_socket(&collection);

    let test = |program: &str, packet: &[u8]| collection.programs[program].test(packet).unwrap_or_else(|err| panic!("run {program}: {err}"));
    type Mutate = fn(&mut Vec<u8>);
    let dhcpv6_cases: [(&str, Mutate, u32); 9] = [
        ("dhcpv6_link_local", |_| {}, 1),
        ("dhcpv6_multicast", |p| (p[46], p[47]) = (0xff, 2), 1),
        ("ordinary_udp", |p| p[62..64].copy_from_slice(&45203u16.to_be_bytes()), 0),
        ("downstream_global", |p| (p[46], p[47]) = (0x20, 1), 0),
        (
            "dhcpv6_wrong_direction",
            |p| {
                p[62..64].copy_from_slice(&546u16.to_be_bytes());
                p[64..66].copy_from_slice(&547u16.to_be_bytes());
            },
            0,
        ),
        ("dhcpv6_truncated", |p| p.truncate(p.len() - 1), 0),
        ("dhcpv6_bad_ip_length", |p| p[26..28].copy_from_slice(&999u16.to_be_bytes()), 0),
        ("dhcpv6_bad_udp_length", |p| p[66..68].copy_from_slice(&999u16.to_be_bytes()), 0),
        ("dhcpv6_not_udp", |p| p[28] = 6, 0),
    ];
    for (name, mutate, want) in dhcpv6_cases {
        let mut packet = vec![0u8; 22 + 48];
        (packet[22], packet[28], packet[46], packet[47]) = (0x60, 17, 0xfe, 0x80);
        packet[26..28].copy_from_slice(&8u16.to_be_bytes());
        packet[62..64].copy_from_slice(&547u16.to_be_bytes());
        packet[64..66].copy_from_slice(&546u16.to_be_bytes());
        packet[66..68].copy_from_slice(&8u16.to_be_bytes());
        mutate(&mut packet);
        let (result, output) = test("test_dhcpv6", &packet);
        assert!(result == want && output == packet, "{name}: DHCPv6 control classification: result={result} want={want}; changed packet={}", output != packet);
    }

    for (name, program, v6, extension, flags, mss, want) in [
        ("ipv4_syn", "test_mss_v4", false, 0, 2, 1460, 1400),
        ("ipv4_ack", "test_mss_v4", false, 0, 16, 1460, 1460),
        ("ipv6_syn", "test_mss_v6", true, 0, 2, 1460, 1400),
        ("ipv6_synack", "test_mss_v6", true, 0, 18, 1460, 1400),
        ("ipv6_small", "test_mss_v6", true, 0, 2, 1200, 1200),
        ("ipv6_ack", "test_mss_v6", true, 0, 16, 1460, 1460),
        ("ipv6_destination_options", "test_mss_v6", true, 60, 2, 1460, 1400),
        ("ipv6_fragment", "test_mss_v6", true, 44, 2, 1460, 1460),
        ("disabled", "test_mss_off", true, 0, 2, 1460, 1460),
    ] {
        let (packet, tcp_offset, pseudo) = pppoe_mss_test_packet(v6, extension, flags, mss);
        let (result, output) = test(program, &packet);
        assert_eq!(result, 0, "{name}: run MSS program: result");
        assert!(output.len() >= tcp_offset + 24 && u16::from_be_bytes([output[tcp_offset + 22], output[tcp_offset + 23]]) == want, "{name}: MSS did not become {want}");
        let mut sum_input = pseudo.clone();
        sum_input.extend_from_slice(&output[tcp_offset..tcp_offset + 24]);
        assert_eq!(pppoe_test_checksum(&sum_input), 0, "{name}: TCP checksum invalid after MSS adjustment");
    }

    for length in [20usize, 40, 63, 64, 65, 127, 128, 129, 1491, 1492] {
        let mut packet = vec![0u8; 22 + length];
        (packet[12], packet[13]) = (0x88, 0x64);
        for (i, byte) in packet.iter_mut().enumerate().skip(22) {
            *byte = (i * 31) as u8;
        }
        let (result, output) = test("test_compact", &packet);
        assert_eq!(result, 0, "decap_copy_{length}: compact PPPoE: result");
        assert!(
            output.len() == 14 + length && output[..14] == packet[..14] && output[14..] == packet[22..],
            "decap_copy_{length}: PPPoE decapsulation changed payload bytes or packet length"
        );
    }
}
