//! Port of internal/netservice/dhcpv6_linux_test.go,
//! router_advertisement_linux_test.go and ipv6_manager_linux_test.go (the
//! parts that need no sockets run everywhere).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::dhcpv6::*;
use crate::packet::{run_filter, IPv6ControlIdentity, PACKET_SOCKET_ACCEPT_BYTES};
use crate::router_advertisement::*;
use crate::types::*;

fn v6(text: &str) -> Ipv6Addr {
    text.parse().unwrap()
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

// ---------------------------------------------------------------- dhcpv6

fn dhcpv6_option(code: u16, value: &[u8]) -> Vec<u8> {
    [&code.to_be_bytes()[..], &(value.len() as u16).to_be_bytes(), value].concat()
}

#[test]
fn dhcpv6_server_update_only_applies_changes() {
    let config = DHCPv6Config {
        target_interface: "br-lan".into(),
        addresses: strings(&["2001:db8::10"]),
        dns_servers: strings(&["2001:4860:4860::8888"]),
    };
    let server = IPv6DHCPv6Server::new(&config);
    assert!(!server.update(&server.snapshot()), "equivalent DHCPv6 update reported a change");
    let mut changed = server.snapshot();
    changed.dns_servers[0] = "2400:3200::1".into();
    assert!(server.update(&changed), "changed DHCPv6 update was ignored");
    assert_eq!(server.snapshot().dns_servers[0], "2400:3200::1");
}

#[test]
fn dhcpv6_log_throttle_ignores_alternating_text() {
    let srv = IPv6DHCPv6Server::new(&DHCPv6Config { target_interface: "br-lan".into(), ..Default::default() });
    srv.log_issue("first");
    srv.log_seen_message("first");
    let (issue_at, seen_at) = {
        let state = srv.lock();
        (state.last_issue_log_at, state.last_seen_log_at)
    };
    srv.log_issue("second");
    srv.log_seen_message("second");
    let state = srv.lock();
    assert_eq!((state.last_issue_log_at, state.last_seen_log_at), (issue_at, seen_at));
    assert_eq!((state.last_issue_text.as_str(), state.last_seen_text.as_str()), ("second", "second"));
}

fn dhcpv6_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0u8; 14 + 40 + 8 + payload.len()];
    frame[0..6].copy_from_slice(&[0x33, 0x33, 0x00, 0x01, 0x00, 0x02]);
    frame[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    let h = &mut frame[14..];
    h[0] = 0x60;
    h[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    h[6] = IPV6_NEXT_HEADER_UDP;
    h[7] = 1;
    h[8..24].copy_from_slice(&v6("fe80::1234").octets());
    h[24..40].copy_from_slice(&DHCPV6_ALL_SERVERS_AND_RELAYS.octets());
    let udp = &mut h[40..];
    udp[0..2].copy_from_slice(&DHCPV6_CLIENT_PORT.to_be_bytes());
    udp[2..4].copy_from_slice(&DHCPV6_SERVER_PORT.to_be_bytes());
    udp[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    frame
}

#[test]
fn parse_ipv6_dhcpv6_frame_checks_lengths() {
    let payload = [DHCPV6_MESSAGE_SOLICIT, 1, 2, 3];
    let mut frame = dhcpv6_frame(&payload);
    let parsed = parse_ipv6_dhcpv6_frame(&frame).expect("valid frame");
    assert_eq!(parsed.src_ip, v6("fe80::1234"));
    assert_eq!(parsed.src_mac, [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    assert_eq!(parsed.payload, payload);
    frame[14 + 4..14 + 6].copy_from_slice(&13u16.to_be_bytes());
    assert!(parse_ipv6_dhcpv6_frame(&frame).is_none(), "IPv6 payload length beyond the frame");
    frame[14 + 4..14 + 6].copy_from_slice(&12u16.to_be_bytes());
    frame[14 + 44..14 + 46].copy_from_slice(&11u16.to_be_bytes());
    assert!(parse_ipv6_dhcpv6_frame(&frame).is_none(), "mismatched UDP length");
}

#[test]
fn dhcpv6_socket_filter() {
    let mut frame = dhcpv6_frame(&[0; 4]);
    assert_eq!(run_filter(&build_ipv6_dhcpv6_socket_filter(), &frame), PACKET_SOCKET_ACCEPT_BYTES);
    frame[14 + 42..14 + 44].copy_from_slice(&DHCPV6_CLIENT_PORT.to_be_bytes());
    assert_eq!(run_filter(&build_ipv6_dhcpv6_socket_filter(), &frame), 0, "non-server destination");
}

fn dhcpv6_state(addresses: &[&str], dns: &[&str]) -> DHCPv6State {
    DHCPv6State {
        if_index: 3,
        if_name: "br-lan".into(),
        mac: vec![2, 0, 0, 0, 0, 1],
        src_ip: v6("fe80::1"),
        duid: vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 1],
        config: DHCPv6Config { target_interface: "br-lan".into(), addresses: strings(addresses), dns_servers: strings(dns) },
    }
}

fn client_id() -> Vec<u8> {
    vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 2]
}

#[test]
fn build_dhcpv6_response_includes_recursive_dns_servers() {
    let state = dhcpv6_state(&["2001:db8:100::10"], &["2001:4860:4860::8888", "2400:3200::1"]);
    let msg = DHCPv6Message { msg_type: DHCPV6_MESSAGE_SOLICIT, tx_id: [1, 2, 3], client_id: client_id(), iaids: vec![[0, 0, 0, 7]], ..Default::default() };
    let response = build_dhcpv6_response(&state, &msg, DHCPV6_MESSAGE_ADVERTISE).unwrap();
    let mut options = &response[4..];
    let mut dns = Vec::new();
    while options.len() >= 4 {
        let code = u16::from_be_bytes([options[0], options[1]]);
        let length = usize::from(u16::from_be_bytes([options[2], options[3]]));
        if code == DHCPV6_OPTION_DNS_SERVERS {
            dns = options[4..4 + length].to_vec();
        }
        options = &options[4 + length..];
    }
    assert_eq!(dns, [v6("2001:4860:4860::8888").octets(), v6("2400:3200::1").octets()].concat());
}

#[test]
fn parse_dhcpv6_message_rejects_malformed_security_inputs() {
    let client = dhcpv6_option(DHCPV6_OPTION_CLIENT_ID, &client_id());
    let iana = |iaid: u32, len: usize| {
        let mut value = vec![0u8; len];
        value[..4].copy_from_slice(&iaid.to_be_bytes());
        dhcpv6_option(DHCPV6_OPTION_IANA, &value)
    };
    let head = || [DHCPV6_MESSAGE_REQUEST, 1, 2, 3].to_vec();
    let mut too_many = [head(), client.clone()].concat();
    for i in 0..=DHCPV6_MAX_IAIDS as u32 {
        too_many.extend(iana(i + 1, 12));
    }
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("trailing option header", [head(), client.clone(), vec![0]].concat()),
        ("truncated option value", [head(), client.clone(), vec![0, 3, 0, 12, 0, 0, 0, 1]].concat()),
        ("short IA_NA", [head(), client.clone(), iana(0, 11)].concat()),
        ("duplicate client id", [head(), client.clone(), client.clone(), iana(1, 12)].concat()),
        ("oversized client id", [head(), dhcpv6_option(DHCPV6_OPTION_CLIENT_ID, &[0; DHCPV6_MAX_DUID_LENGTH + 1])].concat()),
        ("oversized message", [head(), vec![0; DHCPV6_MAX_REQUEST_SIZE - 3]].concat()),
        ("duplicate IAID", [head(), client.clone(), iana(1, 12), iana(1, 12)].concat()),
        ("too many IA_NA", too_many),
    ];
    for (name, packet) in cases {
        assert!(parse_dhcpv6_message(&packet).is_err(), "{name}: accepted");
    }
}

fn iaids(n: u32) -> Vec<[u8; 4]> {
    (1..=n).map(u32::to_be_bytes).collect()
}

#[test]
fn build_dhcpv6_response_bounds_cve_2026_53921_style_ia_expansion() {
    let state = dhcpv6_state(&["2001:db8:100::10", "2001:db8:100::11"], &[]);
    let msg = DHCPv6Message { tx_id: [1, 2, 3], client_id: client_id(), iaids: iaids(12), ..Default::default() };
    let response = build_dhcpv6_response(&state, &msg, DHCPV6_MESSAGE_REPLY).unwrap();
    assert!(response.len() <= DHCPV6_MAX_MESSAGE_SIZE);
}

#[test]
fn build_dhcpv6_response_rejects_oversized_ia_expansion() {
    let state = dhcpv6_state(&["2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4"], &[]);
    let msg = DHCPv6Message { tx_id: [1, 2, 3], client_id: client_id(), iaids: iaids(DHCPV6_MAX_IAIDS as u32), ..Default::default() };
    assert!(build_dhcpv6_response(&state, &msg, DHCPV6_MESSAGE_REPLY).is_err());
}

#[test]
fn dhcpv6_parsers_handle_every_truncated_prefix() {
    let mut iana = vec![0u8; 12];
    iana[..4].copy_from_slice(&7u32.to_be_bytes());
    let packet =
        [vec![DHCPV6_MESSAGE_REQUEST, 1, 2, 3], dhcpv6_option(DHCPV6_OPTION_CLIENT_ID, &client_id()), dhcpv6_option(DHCPV6_OPTION_IANA, &iana)]
            .concat();
    for length in 0..=packet.len() {
        let _ = parse_dhcpv6_message(&packet[..length]);
    }
    for length in 0..=32 {
        let _ = parse_dhcpv6_client_hardware_addr(&vec![0; length]);
    }
}

#[test]
fn dhcpv6_reply_mac_falls_back_to_neighbours_then_duid() {
    let dst = IpAddr::V6(v6("fe80::5054:ff:fe12:3456"));
    let duid_ll = [0, 3, 0, 1, 0x52, 0x54, 0, 0x12, 0x34, 0x56];
    let neighbour = |_: i32, _: &IpAddr| Some(vec![0xaa; 6]);
    let none = |_: i32, _: &IpAddr| None;
    assert_eq!(resolve_ipv6_dhcpv6_remote_mac(1, &dst, &[1, 2, 3, 4, 5, 6], &duid_ll, &neighbour).unwrap(), [1, 2, 3, 4, 5, 6]);
    assert_eq!(resolve_ipv6_dhcpv6_remote_mac(1, &dst, &[], &duid_ll, &neighbour).unwrap(), [0xaa; 6]);
    assert_eq!(resolve_ipv6_dhcpv6_remote_mac(1, &dst, &[], &duid_ll, &none).unwrap(), duid_ll[4..]);
    let err = resolve_ipv6_dhcpv6_remote_mac(1, &dst, &[], &[0, 2, 0, 1], &none).unwrap_err();
    assert_eq!(format!("{err:#}"), "unable to resolve dhcpv6 client mac for fe80::5054:ff:fe12:3456");
}

// ---------------------------------------------------------------- router advertisements

fn rs_frame() -> Vec<u8> {
    let mut frame = vec![0u8; 14 + 40 + 8];
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    frame[14] = 0x60;
    frame[14 + 4..14 + 6].copy_from_slice(&8u16.to_be_bytes());
    frame[14 + 6] = IPV6_NEXT_HEADER_ICMPV6;
    frame[14 + 7] = IPV6_RA_HOP_LIMIT;
    frame[14 + 40] = ICMPV6_TYPE_ROUTER_SOLICIT;
    frame
}

#[test]
fn is_router_solicitation_frame() {
    let mut frame = rs_frame();
    assert!(is_ipv6_router_solicitation_frame(&frame));
    frame[14 + 40] = 134;
    assert!(!is_ipv6_router_solicitation_frame(&frame), "router advertisement");
    frame[14 + 40] = ICMPV6_TYPE_ROUTER_SOLICIT;
    frame[14 + 7] = 64;
    assert!(!is_ipv6_router_solicitation_frame(&frame), "hop limit 64");
}

#[test]
fn router_solicitation_socket_filter() {
    let mut frame = rs_frame();
    let filter = build_ipv6_router_solicitation_socket_filter();
    assert_eq!(run_filter(&filter, &frame), PACKET_SOCKET_ACCEPT_BYTES);
    frame[14 + 40] = 134;
    assert_eq!(run_filter(&filter, &frame), 0);
}

fn take_wake(adv: &IPv6RouterAdvertiser) -> bool {
    std::mem::take(&mut adv.signals().wake)
}

#[test]
fn advertiser_update_only_triggers_on_change() {
    let config = RAConfig {
        target_interface: "br-lan".into(),
        prefixes: strings(&["2001:db8:100::/64"]),
        dns_servers: strings(&["2001:4860:4860::8888"]),
        ..Default::default()
    };
    let advertiser = IPv6RouterAdvertiser::new(&config);
    assert!(!advertiser.update(&advertiser.snapshot()), "equivalent update reported a change");
    assert!(!take_wake(&advertiser), "equivalent update triggered an immediate send");
    let mut changed = advertiser.snapshot();
    changed.dns_servers[0] = "2400:3200::1".into();
    assert!(advertiser.update(&changed), "changed update was ignored");
    assert!(take_wake(&advertiser), "changed update did not trigger an immediate send");
    assert_eq!(advertiser.snapshot().dns_servers[0], "2400:3200::1");
}

#[test]
fn router_solicitation_trigger_is_coalesced() {
    let adv = IPv6RouterAdvertiser::new(&RAConfig { target_interface: "br-lan".into(), ..Default::default() });
    assert!(adv.trigger_router_solicitation(), "first solicitation did not trigger");
    assert!(std::mem::take(&mut adv.signals().rs_wake), "first solicitation was not queued");
    assert!(!adv.trigger_router_solicitation(), "solicitation bypassed pending-request coalescing");
    assert!(!adv.signals().rs_wake, "coalesced solicitation queued another advertisement");
    adv.clear_router_solicitation_pending();
    assert!(adv.trigger_router_solicitation(), "solicitation stayed blocked after the pending send");
}

#[test]
fn router_solicitation_delay_uses_last_send_attempt() {
    let adv = IPv6RouterAdvertiser::new(&RAConfig { target_interface: "br-lan".into(), ..Default::default() });
    let now = Instant::now();
    assert_eq!(adv.router_solicitation_delay(now), Duration::ZERO);
    adv.lock().last_send_attempt = Some(now);
    assert_eq!(adv.router_solicitation_delay(now + Duration::from_secs(1)), Duration::from_secs(2));
    assert_eq!(adv.router_solicitation_delay(now + IPV6_RA_MIN_SOLICITED_INTERVAL), Duration::ZERO);
}

#[test]
fn router_solicitation_log_throttle_ignores_alternating_text() {
    let adv = IPv6RouterAdvertiser::new(&RAConfig { target_interface: "br-lan".into(), ..Default::default() });
    adv.log_router_solicitation_issue("first");
    let log_at = adv.lock().last_rs_issue_log_at;
    adv.log_router_solicitation_issue("second");
    let state = adv.lock();
    assert_eq!(state.last_rs_issue_log_at, log_at);
    assert_eq!(state.last_rs_issue, "second");
}

fn ra_state(config: RAConfig) -> IPv6RouterAdvertisementState {
    IPv6RouterAdvertisementState {
        if_index: 7,
        if_name: config.target_interface.clone(),
        mtu: 1500,
        mac: vec![0x02, 0, 0, 0, 0, 1],
        src_ip: v6("fe80::1"),
        dst_ip: v6("ff02::1"),
        config,
        deprecated: Vec::new(),
        retired_dns_servers: Vec::new(),
        last: false,
        now: SystemTime::now(),
    }
}

/// The body (after the ICMPv6 header) and the options of an RA payload.
fn ra_options(payload: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
    assert!(payload.len() >= 16);
    assert_eq!(payload[0], ICMPV6_TYPE_ROUTER_ADVERTISEMENT);
    let body = payload[4..].to_vec();
    let mut options = Vec::new();
    let mut rest = &body[12..];
    while !rest.is_empty() {
        let len = usize::from(rest[1]) * 8;
        assert!(len > 0 && len <= rest.len(), "option length");
        options.push(rest[..len].to_vec());
        rest = &rest[len..];
    }
    (body, options)
}

fn find(options: &[Vec<u8>], kind: u8) -> Vec<Vec<u8>> {
    options.iter().filter(|o| o[0] == kind).cloned().collect()
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

#[test]
fn payload_includes_autonomous_prefix_info() {
    let state = ra_state(RAConfig { target_interface: "tap100i0".into(), prefixes: strings(&["2402:db8:100:1::/64"]), ..Default::default() });
    let (body, options) = ra_options(&build_ipv6_router_advertisement_payload(&state).unwrap());
    assert_eq!(body[1] & 0x80, 0, "managed flag set for a SLAAC RA");
    let pio = find(&options, 3);
    assert_eq!(pio.len(), 1);
    assert_eq!((pio[0][2], pio[0][3] & 0xc0), (64, 0xc0));
    assert_eq!((u32_at(&pio[0], 4), u32_at(&pio[0], 8)), (5400, 2700));
    assert!(find(&options, 24).is_empty(), "route info for a pure SLAAC RA");
}

#[test]
fn payload_managed_route_only() {
    let state = ra_state(RAConfig { target_interface: "tap100i0".into(), managed: true, routes: strings(&["2402:db8::/64"]), ..Default::default() });
    let (body, options) = ra_options(&build_ipv6_router_advertisement_payload(&state).unwrap());
    assert_ne!(body[1] & 0x80, 0, "managed flag clear for a DHCPv6 RA");
    assert!(find(&options, 3).is_empty());
    let rio = find(&options, 24);
    assert_eq!(rio.len(), 1);
    assert_eq!(rio[0][2], 64);
    assert_eq!(u32_at(&rio[0], 4), 1800);
}

#[test]
fn payload_includes_rdnss() {
    let state = ra_state(RAConfig {
        target_interface: "br-lan".into(),
        prefixes: strings(&["2001:db8:100::/64"]),
        dns_servers: strings(&["2001:4860:4860::8888", "2400:3200::1"]),
        ..Default::default()
    });
    let (_, options) = ra_options(&build_ipv6_router_advertisement_payload(&state).unwrap());
    let rdnss = find(&options, 25);
    assert_eq!((rdnss.len(), rdnss[0].len(), rdnss[0][1]), (1, 40, 5));
    assert_eq!(u32_at(&rdnss[0], 4), 1800);
    assert_eq!(rdnss[0][8..24], v6("2001:4860:4860::8888").octets());
    assert_eq!(rdnss[0][24..40], v6("2400:3200::1").octets());
}

#[test]
fn rdnss_option_rejects_too_many_servers() {
    let servers: Vec<String> = (1..=9).map(|i| format!("2001:db8::{i}")).collect();
    assert!(build_ipv6_rdnss_option(&servers, IPV6_RDNSS_LIFETIME).is_err());
}

#[test]
fn retire_prefixes() {
    let now = Instant::now() + Duration::from_secs(10 * 24 * 3600);
    let stale = retire_ipv6_ra_prefixes(None, &strings(&["2001:db8:1::/64"]), &strings(&["2001:db8:2::/64"]), now);
    assert_eq!(stale.len(), 1);
    assert_eq!(stale["2001:db8:1::/64"], now + IPV6_RA_STALE_PREFIX_RETENTION);
    assert!(retire_ipv6_ra_prefixes(Some(&stale), &[], &strings(&["2001:db8:1:0::/64"]), now).is_empty(), "prefix came back");
    assert!(retire_ipv6_ra_prefixes(Some(&stale), &[], &[], now + IPV6_RA_STALE_PREFIX_RETENTION).is_empty(), "after retention");
    assert!(
        retire_ipv6_ra_prefixes(None, &strings(&["2001:db8:1:0::/64"]), &strings(&["2001:db8:1::/64"]), now).is_empty(),
        "one prefix written two ways"
    );
    let many: Vec<String> = (1..=IPV6_RA_MAX_STALE_PREFIXES + 4).map(|i| format!("2001:db8:{i:x}::/64")).collect();
    assert_eq!(retire_ipv6_ra_prefixes(None, &many, &[], now).len(), IPV6_RA_MAX_STALE_PREFIXES);
}

#[test]
fn advertiser_deprecates_prefixes_it_stops_advertising() {
    let config = |prefix: &str| RAConfig { target_interface: "br-lan".into(), prefixes: strings(&[prefix]), ..Default::default() };
    let advertiser = IPv6RouterAdvertiser::new(&config("2001:db8:1::/64"));
    assert!(advertiser.deprecated_prefixes(Instant::now()).is_empty());
    advertiser.update(&config("2001:db8:2::/64"));
    assert_eq!(advertiser.deprecated_prefixes(Instant::now()), ["2001:db8:1::/64"]);
    advertiser.update(&config("2001:db8:1::/64"));
    assert_eq!(advertiser.deprecated_prefixes(Instant::now()), ["2001:db8:2::/64"]);
    let later = Instant::now() + IPV6_RA_STALE_PREFIX_RETENTION + Duration::from_secs(1);
    assert!(advertiser.deprecated_prefixes(later).is_empty());
}

#[test]
fn payload_deprecates_stale_prefixes() {
    let mut state = ra_state(RAConfig { target_interface: "br-lan".into(), prefixes: strings(&["2001:db8:2::/64"]), ..Default::default() });
    state.deprecated = strings(&["2001:db8:1::/64"]);
    let (body, options) = ra_options(&build_ipv6_router_advertisement_payload(&state).unwrap());
    assert_eq!(u16::from_be_bytes([body[2], body[3]]), 1800, "router lifetime");
    let pio = find(&options, 3);
    assert_eq!(pio.len(), 2);
    let lifetimes: BTreeMap<Ipv6Addr, (u32, u32)> = pio
        .iter()
        .map(|o| {
            assert_eq!(o[3] & 0xc0, 0xc0);
            let mut prefix = [0u8; 16];
            prefix.copy_from_slice(&o[16..32]);
            (Ipv6Addr::from(prefix), (u32_at(o, 4), u32_at(o, 8)))
        })
        .collect();
    assert_eq!(lifetimes[&v6("2001:db8:2::")], (5400, 2700));
    assert_eq!(lifetimes[&v6("2001:db8:1::")], (0, 0));
}

/// With DNS on the router itself, a new delegated prefix is a new server
/// address, and the old one is gone.
#[test]
fn advertiser_takes_back_dns_servers_it_stops_advertising() {
    let config = |servers: &[&str]| RAConfig { target_interface: "br-lan".into(), dns_servers: strings(servers), ..Default::default() };
    let advertiser = IPv6RouterAdvertiser::new(&config(&["2001:db8:1::1", "fd00::1"]));
    assert!(advertiser.retired_dns_servers(Instant::now()).is_empty());
    advertiser.update(&config(&["2001:db8:2::1", "fd00:0::1"]));
    assert_eq!(advertiser.retired_dns_servers(Instant::now()), ["2001:db8:1::1"], "one that is written another way is still there");
    let later = Instant::now() + IPV6_RDNSS_LIFETIME + Duration::from_secs(1);
    assert!(advertiser.retired_dns_servers(later).is_empty(), "no host has it any more");

    let mut state = ra_state(advertiser.snapshot());
    state.retired_dns_servers = advertiser.retired_dns_servers(Instant::now());
    let (_, options) = ra_options(&build_ipv6_router_advertisement_payload(&state).unwrap());
    let rdnss = find(&options, 25);
    assert_eq!(rdnss.len(), 2);
    assert_eq!((u32_at(&rdnss[0], 4), u32_at(&rdnss[1], 4)), (1800, 0));
    assert_eq!(rdnss[1][8..], v6("2001:db8:1::1").octets());

    // It comes back, also with another advertiser on the interface.
    advertiser.update(&config(&["2001:db8:1::1"]));
    assert_eq!(advertiser.retired_dns_servers(Instant::now()), ["2001:db8:2::1", "fd00::1"]);
    let next = IPv6RouterAdvertiser::new(&config(&["fd00::1"]));
    next.adopt_stale(&advertiser.stale_on_stop(Instant::now()), Instant::now());
    assert_eq!(next.retired_dns_servers(Instant::now()), ["2001:db8:1::1", "2001:db8:2::1"]);

    // One option names eight. What did not go out is not taken back.
    let many: Vec<String> = (1..=12).map(|i| format!("2001:db8:3::{i:x}")).collect();
    let gone = retire_ipv6_ra_dns_servers(None, &many, &[], Instant::now());
    assert_eq!(gone.len(), 8);
    assert!(many[..8].iter().all(|server| gone.contains_key(server)), "{gone:?}");
}

/// What an advertiser that stops for good says last.
#[test]
fn the_last_advertisement_takes_everything_back() {
    let mut state = ra_state(RAConfig {
        target_interface: "br-lan".into(),
        prefixes: strings(&["2001:db8:2::/64"]),
        routes: strings(&["2001:db8::/48"]),
        dns_servers: strings(&["2001:db8:2::1"]),
        ..Default::default()
    });
    state.deprecated = strings(&["2001:db8:1::/64"]);
    state.retired_dns_servers = strings(&["2001:db8:1::1"]);
    state.last = true;
    let (body, options) = ra_options(&build_ipv6_router_advertisement_payload(&state).unwrap());
    assert_eq!(u16::from_be_bytes([body[2], body[3]]), 0, "router lifetime");
    let pio = find(&options, 3);
    assert_eq!(pio.iter().map(|o| (u32_at(o, 4), u32_at(o, 8))).collect::<Vec<_>>(), [(0, 0), (0, 0)]);
    assert_eq!(find(&options, 24).iter().map(|o| u32_at(o, 4)).collect::<Vec<_>>(), [0]);
    assert_eq!(find(&options, 25).iter().map(|o| u32_at(o, 4)).collect::<Vec<_>>(), [0, 0]);
}

/// The state an advertisement goes out with used to keep only the prefixes
/// and routes of its config, so the DNS servers never reached RDNSS.
#[test]
fn new_ra_state_keeps_the_whole_config() {
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let mut lifetimes = BTreeMap::new();
    lifetimes.insert(
        "2001:db8:100::/64".to_string(),
        RAPrefixLifetime { preferred_until: Some(now + Duration::from_secs(600)), valid_until: Some(now + Duration::from_secs(1200)) },
    );
    let config = RAConfig {
        target_interface: "br-lan".into(),
        prefixes: strings(&["2001:db8:100::/64"]),
        routes: strings(&["2001:db8::/48"]),
        dns_servers: strings(&["2001:4860:4860::8888"]),
        prefix_lifetimes: lifetimes,
        ..Default::default()
    };
    let iface = NetInterface { index: 7, name: "br-lan".into(), mtu: 1500, ..Default::default() };
    let identity = IPv6ControlIdentity { source_interface: "br-lan".into(), source_mac: vec![2, 0, 0, 0, 0, 1], source_ip: v6("fe80::1") };
    let state = new_ipv6_router_advertisement_state(&iface, &identity, &config, now);
    assert_eq!(state.config, config);
    let (_, options) = ra_options(&build_ipv6_router_advertisement_payload(&state).unwrap());
    let rdnss = find(&options, 25);
    assert_eq!(rdnss.len(), 1);
    assert_eq!(rdnss[0][8..24], v6("2001:4860:4860::8888").octets());
    let pio = find(&options, 3);
    assert_eq!((u32_at(&pio[0], 4), u32_at(&pio[0], 8)), (1200, 600), "what is left of the delegation");
}

#[test]
fn prefix_lifetimes_keep_within_the_delegation() {
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let at = |offset: i64| {
        if offset >= 0 {
            now + Duration::from_millis(offset as u64)
        } else {
            now - Duration::from_millis(offset.unsigned_abs())
        }
    };
    let limit = |preferred: i64, valid: i64| {
        let mut lifetimes = BTreeMap::new();
        lifetimes.insert(
            "2001:db8:1::/64".to_string(),
            RAPrefixLifetime {
                preferred_until: (preferred != 0).then(|| at(preferred)),
                valid_until: (valid != 0).then(|| at(valid)),
            },
        );
        lifetimes
    };
    let (min, hour) = (60_000i64, 3_600_000i64);
    let secs = Duration::from_secs;
    let cases: Vec<(&str, BTreeMap<String, RAPrefixLifetime>, Duration, Duration)> = vec![
        ("no delegation lifetimes", BTreeMap::new(), IPV6_RA_VALID_LIFETIME, IPV6_RA_PREFERRED_LIFETIME),
        ("long delegation", limit(24 * hour, 48 * hour), IPV6_RA_VALID_LIFETIME, IPV6_RA_PREFERRED_LIFETIME),
        ("short delegation", limit(30 * min, hour), secs(3600), secs(1800)),
        ("only valid known", limit(0, 20 * min), secs(1200), secs(1200)),
        ("fractions round down", limit(90_900, 0), IPV6_RA_VALID_LIFETIME, secs(90)),
        ("no longer preferred", limit(-min, 10 * min), secs(600), Duration::ZERO),
        ("expired", limit(-hour, -min), Duration::ZERO, Duration::ZERO),
    ];
    for (name, lifetimes, valid, preferred) in cases {
        let config = RAConfig { prefixes: strings(&["2001:db8:1::/64"]), prefix_lifetimes: lifetimes, ..Default::default() };
        assert_eq!(ipv6_ra_prefix_lifetimes(&config, "2001:db8:1::/64", now), (valid, preferred), "{name}");
    }
    assert_eq!((IPV6_RA_VALID_LIFETIME, IPV6_RA_PREFERRED_LIFETIME), (secs(5400), secs(2700)));
}

#[test]
fn advertiser_update_notices_a_renewed_delegation() {
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let lifetime = |valid: Duration| {
        let mut lifetimes = BTreeMap::new();
        lifetimes.insert("2001:db8:1::/64".to_string(), RAPrefixLifetime { preferred_until: None, valid_until: Some(now + valid) });
        lifetimes
    };
    let config = RAConfig {
        target_interface: "br-lan".into(),
        prefixes: strings(&["2001:db8:1::/64"]),
        prefix_lifetimes: lifetime(Duration::from_secs(3600)),
        ..Default::default()
    };
    let advertiser = IPv6RouterAdvertiser::new(&config);
    assert!(!advertiser.update(&config.clone()), "the same deadline reported a change");
    let renewed = RAConfig { prefix_lifetimes: lifetime(Duration::from_secs(7200)), ..config };
    assert!(advertiser.update(&renewed), "a renewed delegation was ignored");
    assert_eq!(advertiser.snapshot().prefix_lifetimes["2001:db8:1::/64"].valid_until, Some(now + Duration::from_secs(7200)));
}

#[test]
fn ra_status_strings() {
    let adv = IPv6RouterAdvertiser::new(&RAConfig { target_interface: "br-lan".into(), ..Default::default() });
    assert_eq!(adv.snapshot_status().detail, "waiting for router advertisement runtime");
    adv.lock().last_send_at = Some(Instant::now());
    adv.lock().send_count = 3;
    let status = adv.snapshot_status();
    assert_eq!((status.status.as_str(), status.detail.as_str()), ("running", "router advertisements active (sent=3)"));
    adv.note_router_solicitation_issue("read: network is down");
    let status = adv.snapshot_status();
    assert_eq!((status.status.as_str(), status.detail.as_str()), ("draining", "router solicitation listener: read: network is down"));
}
