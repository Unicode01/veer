//! Port of internal/netservice/dhcpv4_linux_test.go (portable here: the
//! interface lookups go through a fake `DHCPv4Interfaces`).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::fixtures::NoInterfaces;
use crate::dhcpv4::*;
use crate::types::*;

fn server(config: DHCPv4Config) -> ManagedNetworkDHCPv4Server {
    ManagedNetworkDHCPv4Server::with_host(config, Arc::new(NoInterfaces))
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> Option<IpAddr> {
    Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
}

fn reservation(mac: &str, ip: &str) -> DHCPv4Reservation {
    DHCPv4Reservation { mac_address: mac.into(), ipv4_address: ip.into(), remark: String::new() }
}

fn base_config() -> DHCPv4Config {
    DHCPv4Config {
        bridge: "vmbr0".into(),
        server_cidr: "192.0.2.1/24".into(),
        server_ip: "192.0.2.1".into(),
        gateway: "192.0.2.1".into(),
        ..Default::default()
    }
}

#[test]
fn allocate_lease_honors_reservation_outside_pool() {
    let srv = server(DHCPv4Config::default());
    let mut msg = DHCPv4Message {
        chaddr: vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        message_type: DHCPV4_MESSAGE_DISCOVER,
        ..Default::default()
    };
    let config = DHCPv4Config {
        pool_start: "192.0.2.100".into(),
        pool_end: "192.0.2.150".into(),
        reservations: vec![reservation("aa:bb:cc:dd:ee:ff", "192.0.2.10")],
        ..base_config()
    };
    assert_eq!(srv.allocate_lease(&config, &msg, false).unwrap(), "192.0.2.10");
    msg.message_type = DHCPV4_MESSAGE_REQUEST;
    msg.requested_ip = v4(192, 0, 2, 10);
    assert_eq!(srv.allocate_lease(&config, &msg, true).unwrap(), "192.0.2.10");
}

#[test]
fn allocate_lease_skips_reserved_pool_address() {
    let srv = server(DHCPv4Config::default());
    let config = DHCPv4Config {
        pool_start: "192.0.2.100".into(),
        pool_end: "192.0.2.101".into(),
        reservations: vec![reservation("aa:bb:cc:dd:ee:ff", "192.0.2.100")],
        ..base_config()
    };
    let msg = DHCPv4Message { chaddr: vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x55], ..Default::default() };
    assert_eq!(srv.allocate_lease(&config, &msg, false).unwrap(), "192.0.2.101");
}

#[test]
fn offer_uses_short_hold_until_acknowledged() {
    let srv = server(DHCPv4Config::default());
    let config = DHCPv4Config { pool_start: "192.0.2.100".into(), pool_end: "192.0.2.110".into(), ..Default::default() };
    let msg = DHCPv4Message { client_id: b"client-a".to_vec(), ..Default::default() };
    let key = managed_network_dhcpv4_client_key(&msg);
    let expiry = || srv.lock().leases[&key].expires_at;
    let about = |got: Duration, want: Duration| got + Duration::from_secs(1) >= want && got <= want + Duration::from_secs(1);

    let before_offer = Instant::now();
    srv.offer_lease(&config, &msg).unwrap();
    let offer_expiry = expiry();
    assert!(about(offer_expiry - before_offer, DHCPV4_OFFER_HOLD_TIME), "offer hold");
    let invalid_request = DHCPv4Message { requested_ip: v4(192, 0, 2, 200), ..msg.clone() };
    assert!(srv.ack_lease(&config, &invalid_request).is_err(), "ack of an out-of-pool request");
    assert_eq!(expiry(), offer_expiry, "rejected DHCPv4 request extended the pending offer");

    let before_ack = Instant::now();
    srv.ack_lease(&config, &msg).unwrap();
    assert!(about(expiry() - before_ack, DHCPV4_LEASE_TIME), "acknowledged lease");
}

#[test]
fn lease_cleanup_is_rate_limited() {
    let srv = server(DHCPv4Config::default());
    let now = Instant::now();
    {
        let mut state = srv.lock();
        state.leases.insert(b"expired".to_vec(), DHCPv4Lease { ip: "192.0.2.10".into(), expires_at: now - Duration::from_secs(1), mac: String::new(), hostname: String::new(), acked: true });
        state.ip_owners.insert("192.0.2.10".into(), b"expired".to_vec());
        state.last_lease_cleanup_at = Some(now);
    }
    let mut state = srv.lock();
    state.cleanup_expired_leases_locked(now + DHCPV4_LEASE_CLEANUP_EVERY / 2);
    assert!(state.leases.contains_key(b"expired".as_slice()), "lease cleanup ran again inside its rate limit");
    state.cleanup_expired_leases_locked(now + DHCPV4_LEASE_CLEANUP_EVERY);
    assert!(!state.leases.contains_key(b"expired".as_slice()), "expired lease remained after the cleanup interval");
    assert!(!state.ip_owners.contains_key("192.0.2.10"), "expired lease owner remained");
}

#[test]
fn rejects_new_lease_at_hard_limit() {
    let srv = server(DHCPv4Config::default());
    {
        let mut state = srv.lock();
        let expires_at = Instant::now() + Duration::from_secs(3600);
        for index in 0..DHCPV4_MAX_ACTIVE_LEASES {
            state.leases.insert(format!("client-{index}").into_bytes(), DHCPv4Lease { ip: "192.0.2.10".into(), expires_at, mac: String::new(), hostname: String::new(), acked: true });
        }
        state.last_lease_cleanup_at = Some(Instant::now());
    }
    let config = DHCPv4Config { pool_start: "10.0.0.1".into(), pool_end: "10.0.255.254".into(), ..Default::default() };
    let err = srv.offer_lease(&config, &DHCPv4Message { client_id: b"new-client".to_vec(), ..Default::default() }).unwrap_err();
    assert!(err.to_string().contains("active lease limit reached"), "{err}");
}

#[test]
fn configs_equal() {
    let base = DHCPv4Config {
        bridge: "vmbr1".into(),
        uplink_interface: "eno1".into(),
        server_cidr: "192.0.2.1/24".into(),
        server_ip: "192.0.2.1".into(),
        gateway: "192.0.2.1".into(),
        pool_start: "192.0.2.10".into(),
        pool_end: "192.0.2.20".into(),
        dns_servers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
        reservations: vec![DHCPv4Reservation { mac_address: "aa:bb:cc:dd:ee:ff".into(), ipv4_address: "192.0.2.11".into(), remark: "vm100".into() }],
    };
    let srv = server(base.clone());
    assert!(!srv.update(&base.clone()), "identical config reported a change");
    let changed_dns = DHCPv4Config { dns_servers: vec!["1.1.1.1".into()], ..base.clone() };
    assert!(srv.update(&changed_dns), "dns change ignored");
    let mut changed_reservation = base.clone();
    changed_reservation.reservations[0].ipv4_address = "192.0.2.12".into();
    assert!(srv.update(&changed_reservation), "reservation change ignored");
    assert_eq!(srv.snapshot(), changed_reservation);
}

#[test]
fn log_throttle_ignores_alternating_text() {
    let srv = server(DHCPv4Config { bridge: "vmbr0".into(), ..Default::default() });
    srv.log_issue("first");
    srv.log_seen_message("first");
    let (issue_log_at, seen_log_at) = {
        let state = srv.lock();
        (state.last_issue_log_at, state.last_seen_log_at)
    };
    srv.log_issue("second");
    srv.log_seen_message("second");
    let state = srv.lock();
    assert_eq!((state.last_issue_log_at, state.last_seen_log_at), (issue_log_at, seen_log_at), "alternating text bypassed the throttle");
    assert_eq!((state.last_issue_text.as_str(), state.last_seen_text.as_str()), ("second", "second"));
}

#[test]
fn build_reply_frame_sets_udp_checksum() {
    let state = DHCPv4State {
        if_name: "vmbr0".into(),
        mac: vec![0x02, 0x00, 0x5e, 0x10, 0x00, 0x01],
        config: DHCPv4Config { server_ip: "192.0.2.1".into(), ..Default::default() },
        ..Default::default()
    };
    let payload = [0x02, 0x01, 0x06, 0x00, 0xde, 0xad, 0xbe, 0xef];
    let frame = build_managed_network_dhcpv4_reply_frame(&state, v4(255, 255, 255, 255).as_ref(), &[0xff; 6], &payload).unwrap();
    assert_ne!(u16::from_be_bytes([frame[14 + 20 + 6], frame[14 + 20 + 7]]), 0, "udp checksum");
}

#[test]
fn reply_if_index_prefers_ingress_interface() {
    let mut state = DHCPv4State { if_index: 11, bridge_if_index: 22, ..Default::default() };
    assert_eq!(managed_network_dhcpv4_reply_if_index(&state), 11);
    state.if_index = 0;
    assert_eq!(managed_network_dhcpv4_reply_if_index(&state), 22);
}

#[test]
fn udp_checksum_returns_stable_value() {
    let mut udp = vec![0u8; 12];
    udp[0..2].copy_from_slice(&DHCPV4_SERVER_PORT.to_be_bytes());
    udp[2..4].copy_from_slice(&DHCPV4_CLIENT_PORT.to_be_bytes());
    udp[4..6].copy_from_slice(&12u16.to_be_bytes());
    udp[8..].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    assert_ne!(managed_network_dhcpv4_udp_checksum(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::BROADCAST, &udp), 0);
}

fn offer_msg() -> DHCPv4Message {
    DHCPv4Message { xid: 0x0102_0304, chaddr: vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], ..Default::default() }
}

#[test]
fn build_reply_pads_to_bootp_minimum_size() {
    let reply = build_managed_network_dhcpv4_reply(&base_config(), &offer_msg(), DHCPV4_MESSAGE_OFFER, "192.0.2.100").unwrap();
    assert!(reply.len() >= DHCPV4_MIN_MESSAGE_SIZE);
}

#[test]
fn build_reply_includes_dns_servers_option() {
    let config = DHCPv4Config { dns_servers: vec!["223.5.5.5".into(), "1.1.1.1".into()], ..base_config() };
    let reply = build_managed_network_dhcpv4_reply(&config, &offer_msg(), DHCPV4_MESSAGE_OFFER, "192.0.2.100").unwrap();
    let mut options = &reply[240..];
    while let Some((&code, rest)) = options.split_first() {
        if code == 0 {
            options = rest;
            continue;
        }
        if code == DHCPV4_OPTION_END {
            break;
        }
        let length = usize::from(rest[0]);
        let value = &rest[1..1 + length];
        if code == DHCPV4_OPTION_DNS {
            assert_eq!(value, [223, 5, 5, 5, 1, 1, 1, 1]);
            return;
        }
        options = &rest[1 + length..];
    }
    panic!("DHCPv4 reply does not contain option 6");
}

#[test]
fn parse_message_rejects_truncated_options() {
    let mut packet = vec![0u8; 240];
    packet[0] = DHCPV4_BOOT_REQUEST;
    packet[1] = DHCPV4_HW_TYPE_ETHERNET;
    packet[2] = 6;
    packet[236..240].copy_from_slice(&DHCPV4_MAGIC_COOKIE.to_be_bytes());
    packet.extend_from_slice(&[DHCPV4_OPTION_MESSAGE_TYPE, 1]);
    assert!(parse_dhcpv4_message(&packet).is_err(), "truncated option accepted");
    assert!(parse_dhcpv4_message(&vec![0u8; DHCPV4_MAX_MESSAGE_SIZE + 1]).is_err(), "oversized message accepted");
    for length in 0..=packet.len() {
        let _ = parse_dhcpv4_message(&packet[..length]);
    }
}

#[test]
fn build_reply_rejects_oversized_hardware_address() {
    let msg = DHCPv4Message { chaddr: vec![0; 17], ..Default::default() };
    assert!(build_managed_network_dhcpv4_reply(&base_config(), &msg, DHCPV4_MESSAGE_OFFER, "192.0.2.100").is_err());
}

/// Go's fuzz targets, run over pseudo-random inputs: the parsers never
/// panic.
#[test]
fn parsers_survive_random_input() {
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut valid = vec![0u8; 240];
    valid[..3].copy_from_slice(&[1, 1, 6]);
    valid[236..240].copy_from_slice(&DHCPV4_MAGIC_COOKIE.to_be_bytes());
    valid.extend_from_slice(&[53, 1, 1, 255]);
    for round in 0..20_000 {
        let len = (next() % 600) as usize;
        let mut buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if round % 3 == 0 && buf.len() > valid.len() {
            buf[..valid.len()].copy_from_slice(&valid);
        }
        let _ = parse_dhcpv4_message(&buf);
        let _ = parse_dhcpv4_frame(&buf);
        let _ = crate::dhcpv6::parse_dhcpv6_message(&buf);
        let _ = crate::dhcpv6::parse_ipv6_dhcpv6_frame(&buf);
        let _ = crate::dhcpv6::parse_dhcpv6_client_hardware_addr(&buf);
        let _ = crate::router_advertisement::is_ipv6_router_solicitation_frame(&buf);
    }
}

/// A fake host: a fixed inventory and interfaces.
struct FakeInterfaces {
    infos: Vec<InterfaceInfo>,
    interfaces: Vec<NetInterface>,
}

impl DHCPv4Interfaces for FakeInterfaces {
    fn load_interface_infos(&self) -> anyhow::Result<Vec<InterfaceInfo>> {
        Ok(self.infos.clone())
    }
    fn lookup_interface(&self, name: &str) -> anyhow::Result<NetInterface> {
        self.interfaces.iter().find(|i| i.name == name).cloned().ok_or_else(|| anyhow::anyhow!("interface {name:?} not found"))
    }
}

fn info(name: &str, parent: &str, kind: &str) -> InterfaceInfo {
    InterfaceInfo { name: name.into(), parent: parent.into(), kind: kind.into(), ..Default::default() }
}

fn iface(name: &str, index: i32, last: u8) -> NetInterface {
    NetInterface { index, name: name.into(), hardware_addr: vec![0x02, 0x00, 0x5e, 0x10, 0x00, last], ..Default::default() }
}

fn transient_inventory() -> FakeInterfaces {
    FakeInterfaces {
        infos: vec![info("vmbr1", "", "bridge"), info("vmbr0", "", "bridge")],
        interfaces: vec![iface("vmbr1", 10, 1), iface("tap100i0", 11, 2)],
    }
}

fn vmbr1() -> DHCPv4Config {
    DHCPv4Config { bridge: "vmbr1".into(), uplink_interface: "vmbr0".into(), ..Default::default() }
}

#[test]
fn resolve_listen_interfaces_keeps_sticky_dynamic_child_when_inventory_is_transiently_empty() {
    let got = resolve_managed_network_dhcpv4_listen_interfaces(&vmbr1(), &["tap100i0".into()], &transient_inventory()).unwrap();
    assert_eq!(got, ["tap100i0"]);
}

#[test]
fn resolve_listen_interfaces_drops_sticky_dynamic_child_attached_elsewhere() {
    let infos = [info("vmbr1", "", "bridge"), info("vmbr0", "", "bridge"), info("tap100i0", "vmbr9", "tap")];
    let got = resolve_managed_network_dhcpv4_listen_interfaces_with_infos(&vmbr1(), &infos, &["tap100i0".into()], &|_| true);
    assert_eq!(got, ["vmbr1"]);
}

#[test]
fn sockets_need_reopen_keeps_sticky_dynamic_child_during_transient_inventory_loss() {
    let config = vmbr1();
    let state = DHCPv4State {
        if_index: 11,
        if_name: "tap100i0".into(),
        bridge_if_index: 10,
        mac: vec![0x02, 0x00, 0x5e, 0x10, 0x00, 0x01],
        config: config.clone(),
    };
    assert!(!managed_network_dhcpv4_sockets_need_reopen(&config, &[&state], &transient_inventory()));
}

#[test]
fn socket_needs_reopen_when_bridge_identity_changes() {
    let host = FakeInterfaces { infos: Vec::new(), interfaces: vec![iface("tap100i0", 11, 2), iface("vmbr1", 99, 9)] };
    let state = DHCPv4State {
        if_index: 11,
        if_name: "tap100i0".into(),
        bridge_if_index: 10,
        mac: vec![0x02, 0x00, 0x5e, 0x10, 0x00, 0x01],
        config: DHCPv4Config { bridge: "vmbr1".into(), ..Default::default() },
    };
    assert!(managed_network_dhcpv4_socket_needs_reopen(&state, &host));
}

#[test]
fn status_follows_issues_and_listening() {
    let srv = server(base_config());
    assert_eq!(srv.snapshot_status().status, "draining");
    srv.lock().current_fds = vec![3];
    srv.lock().listening_since = Some(Instant::now());
    let status = srv.snapshot_status();
    assert_eq!((status.status.as_str(), status.detail.as_str()), ("running", "listening for dhcpv4 (replies=0)"));
    std::thread::sleep(Duration::from_millis(2));
    srv.note_issue("read on tap1i0: network is down");
    let status = srv.snapshot_status();
    assert_eq!((status.status.as_str(), status.detail.as_str()), ("error", "read on tap1i0: network is down"));
}

/// A BOOTREQUEST with the given options after the magic cookie.
fn request_packet(options: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 240];
    packet[..3].copy_from_slice(&[DHCPV4_BOOT_REQUEST, DHCPV4_HW_TYPE_ETHERNET, 6]);
    packet[28..34].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    packet[236..240].copy_from_slice(&DHCPV4_MAGIC_COOKIE.to_be_bytes());
    packet.extend_from_slice(options);
    packet.push(DHCPV4_OPTION_END);
    packet
}

fn host_name_of(value: &[u8]) -> String {
    let mut option = vec![DHCPV4_OPTION_MESSAGE_TYPE, 1, DHCPV4_MESSAGE_REQUEST, DHCPV4_OPTION_HOST_NAME, value.len() as u8];
    option.extend_from_slice(value);
    parse_dhcpv4_message(&request_packet(&option)).unwrap().hostname
}

#[test]
fn host_name_option_is_kept_only_when_acceptable() {
    assert_eq!(host_name_of(b"printer"), "printer");
    assert_eq!(host_name_of(b"printer\0\0"), "printer", "trailing NULs go");
    assert_eq!(host_name_of("打印机".as_bytes()), "打印机");
    assert_eq!(host_name_of(&[b'a'; DHCPV4_MAX_HOST_NAME_BYTES]), "a".repeat(DHCPV4_MAX_HOST_NAME_BYTES));
    for bad in [b"pri\x07nter".as_slice(), b"line\nbreak", b"\x7f", &[b'a'; DHCPV4_MAX_HOST_NAME_BYTES + 1], &[0xff, 0xfe, 0x41], b"", b"\0\0"] {
        assert_eq!(host_name_of(bad), "", "{bad:?}");
    }
    let absent = parse_dhcpv4_message(&request_packet(&[DHCPV4_OPTION_MESSAGE_TYPE, 1, DHCPV4_MESSAGE_REQUEST])).unwrap();
    assert_eq!(absent.hostname, "");
}

fn pool_config(start: &str, end: &str) -> DHCPv4Config {
    DHCPv4Config { pool_start: start.into(), pool_end: end.into(), ..base_config() }
}

fn client(id: &[u8], mac: [u8; 6], hostname: &str) -> DHCPv4Message {
    DHCPv4Message { client_id: id.to_vec(), chaddr: mac.to_vec(), hostname: hostname.into(), ..Default::default() }
}

const MAC_A: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
const MAC_B: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02];

#[test]
fn leases_list_acked_leases_with_mac_and_host_name() {
    let config = pool_config("192.0.2.100", "192.0.2.110");
    let srv = server(config.clone());
    let msg = client(b"client-a", MAC_A, "laptop");
    let ip = srv.offer_lease(&config, &msg).unwrap();
    assert!(srv.lease_records().is_empty(), "an offered address is not a lease yet");
    assert_eq!(srv.ack_lease(&config, &msg).unwrap(), ip);
    let records = srv.lease_records();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(
        (record.bridge.as_str(), record.client_key.as_slice(), record.mac.as_str(), record.ip.as_str(), record.hostname.as_str()),
        ("vmbr0", b"id:client-a".as_slice(), "aa:bb:cc:dd:ee:01", ip.as_str(), "laptop")
    );
    let left = record.expires_at - unix_now();
    assert!((DHCPV4_LEASE_TIME.as_secs() as i64 - 2..=DHCPV4_LEASE_TIME.as_secs() as i64).contains(&left), "expires in {left} s");

    // A renewal without option 12 keeps the name, a new name replaces it.
    srv.ack_lease(&config, &client(b"client-a", MAC_A, "")).unwrap();
    assert_eq!(srv.lease_records()[0].hostname, "laptop");
    srv.ack_lease(&config, &client(b"client-a", MAC_A, "desk")).unwrap();
    assert_eq!(srv.lease_records()[0].hostname, "desk");
    // A DISCOVER of the same client for the same address keeps it ACKed.
    srv.offer_lease(&config, &client(b"client-a", MAC_A, "")).unwrap();
    assert_eq!(srv.lease_records().len(), 1);

    srv.release_lease(&msg);
    assert!(srv.lease_records().is_empty(), "a released lease is gone");
}

fn saved(key: &[u8], mac: &str, ip: &str, hostname: &str, expires_at: i64) -> DHCPv4LeaseRecord {
    DHCPv4LeaseRecord { bridge: "vmbr0".into(), client_key: key.to_vec(), mac: mac.into(), ip: ip.into(), hostname: hostname.into(), expires_at }
}

#[test]
fn restored_leases_hold_their_addresses() {
    let now = unix_now();
    let mut pending = PendingLeases::default();
    pending.hold(vec![
        saved(b"id:client-a", "aa:bb:cc:dd:ee:01", "192.0.2.100", "laptop", now + 3600),
        saved(b"id:expired", "aa:bb:cc:dd:ee:03", "192.0.2.101", "", now - 1),
        saved(b"id:far", "aa:bb:cc:dd:ee:04", "192.0.2.102", "", now + 10 * 24 * 3600),
        saved(b"id:second", "aa:bb:cc:dd:ee:05", "192.0.2.100", "", now + 3600),
        DHCPv4LeaseRecord { bridge: "vmbr9".into(), ..saved(b"id:other", "aa:bb:cc:dd:ee:06", "192.0.2.103", "", now + 3600) },
    ]);
    let config = pool_config("192.0.2.100", "192.0.2.100");
    let srv = server(config.clone());
    assert_eq!(srv.load_lease_records(&pending.take("vmbr0")), 2);
    assert!(pending.take("vmbr0").is_empty(), "taken once");
    assert_eq!(pending.take("vmbr9").len(), 1, "other bridges stay held");

    let records = srv.lease_records();
    let keys: Vec<&[u8]> = records.iter().map(|r| r.client_key.as_slice()).collect();
    assert_eq!(keys, [b"id:client-a".as_slice(), b"id:far"], "expired dropped, the second owner of an address dropped");
    assert_eq!(records[0].hostname, "laptop");
    assert!((now + 3599..=now + 3601).contains(&records[0].expires_at), "{}", records[0].expires_at);
    assert!(records[1].expires_at <= unix_now() + DHCPV4_LEASE_TIME.as_secs() as i64, "far expiry not capped: {}", records[1].expires_at);

    // The one address of the pool is held: another client gets nothing,
    // the owner gets it back.
    let err = srv.offer_lease(&config, &client(b"client-b", MAC_B, "")).unwrap_err();
    assert!(err.to_string().contains("exhausted"), "{err}");
    assert_eq!(srv.ack_lease(&config, &client(b"client-a", MAC_A, "")).unwrap(), "192.0.2.100");
    assert_eq!(srv.lease_records()[0].hostname, "laptop");
}
