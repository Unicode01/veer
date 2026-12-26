//! What any device on the LAN can send to the DHCP servers: random requests,
//! valid and damaged, the same ones on every run.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use veer_plugin::testing::fuzz::{self, Fuzz};

use super::fixtures::NoInterfaces;
use crate::dhcpv4::*;
use crate::dhcpv6::*;
use crate::types::*;

const RESERVED_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 1];

fn option(out: &mut Vec<u8>, code: u8, value: &[u8]) {
    out.extend_from_slice(&[code, value.len() as u8]);
    out.extend_from_slice(value);
}

/// A request of one of six devices for one of some addresses in and around
/// the pool of `.100` to `.107`.
fn dhcpv4_request(fuzz: &mut Fuzz) -> Vec<u8> {
    let mac = [0x02, 0, 0, 0, 0, 1 + fuzz.below(6) as u8];
    let address = [192, 0, 2, [0, 1, 10, 99, 100, 101, 103, 107, 108, 255][fuzz.below(10)]];
    let mut message = vec![0u8; 240];
    message[..3].copy_from_slice(&[DHCPV4_BOOT_REQUEST, DHCPV4_HW_TYPE_ETHERNET, 6]);
    message[4..8].copy_from_slice(&(fuzz.number() as u32).to_be_bytes());
    if fuzz.one_in(2) {
        message[10] = 0x80;
    }
    if fuzz.one_in(4) {
        message[12..16].copy_from_slice(&address);
    }
    message[28..34].copy_from_slice(&mac);
    message[236..240].copy_from_slice(&DHCPV4_MAGIC_COOKIE.to_be_bytes());
    let kind = [DHCPV4_MESSAGE_DISCOVER, DHCPV4_MESSAGE_REQUEST, DHCPV4_MESSAGE_REQUEST, DHCPV4_MESSAGE_RELEASE, DHCPV4_MESSAGE_DECLINE, 8][fuzz.below(6)];
    option(&mut message, DHCPV4_OPTION_MESSAGE_TYPE, &[kind]);
    if fuzz.one_in(2) {
        option(&mut message, DHCPV4_OPTION_REQUESTED_IP, &address);
    }
    if fuzz.one_in(3) {
        option(&mut message, DHCPV4_OPTION_SERVER_ID, &[192, 0, 2, 1 + fuzz.below(2) as u8]);
    }
    if fuzz.one_in(3) {
        let id = fuzz.bytes(255);
        option(&mut message, DHCPV4_OPTION_CLIENT_ID, &id);
    }
    if fuzz.one_in(2) {
        let name = if fuzz.one_in(2) { b"phone\0".to_vec() } else { fuzz.bytes(80) };
        option(&mut message, DHCPV4_OPTION_HOST_NAME, &name);
    }
    if !fuzz.one_in(4) {
        message.push(DHCPV4_OPTION_END);
    }

    let mut frame = [&[0xff; 6][..], &mac, &[0x08, 0x00]].concat();
    frame.extend_from_slice(&[0x45, 0]);
    frame.extend_from_slice(&((28 + message.len()) as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0, 0, 64, IPV4_PROTOCOL_UDP, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 0, 68, 0, 67]);
    frame.extend_from_slice(&((8 + message.len()) as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend(message);
    frame
}

#[test]
fn dhcpv4_requests() {
    let config = DHCPv4Config {
        bridge: "br-lan".into(),
        server_cidr: "192.0.2.1/24".into(),
        server_ip: "192.0.2.1".into(),
        gateway: "192.0.2.1".into(),
        pool_start: "192.0.2.100".into(),
        pool_end: "192.0.2.107".into(),
        reservations: vec![
            DHCPv4Reservation { mac_address: "02:00:00:00:00:01".into(), ipv4_address: "192.0.2.10".into(), remark: String::new() },
            DHCPv4Reservation { mac_address: "02:00:00:00:00:77".into(), ipv4_address: "192.0.2.103".into(), remark: String::new() },
        ],
        ..Default::default()
    };
    let state = DHCPv4State { if_index: 5, if_name: "eth1".into(), bridge_if_index: 4, mac: vec![0x02, 0, 0, 0, 1, 1], config: config.clone() };
    let mut given = 0;
    fuzz::run("dhcpv4 requests", 3_000, |fuzz| {
        let server = ManagedNetworkDHCPv4Server::with_host(config.clone(), Arc::new(NoInterfaces));
        for _ in 0..12 {
            let mut frame = dhcpv4_request(fuzz);
            if fuzz.one_in(2) {
                frame = fuzz.damaged(&frame);
            }
            let Some(request) = parse_dhcpv4_frame(&frame) else { continue };
            let reply = server.handle_message(&state, &request);
            let leases = server.lease_records();
            let addresses: HashSet<&str> = leases.iter().map(|lease| lease.ip.as_str()).collect();
            assert_eq!(addresses.len(), leases.len(), "one address, two devices: {leases:?}");
            for lease in &leases {
                assert!(lease.hostname.len() <= DHCPV4_MAX_HOST_NAME_BYTES && !lease.hostname.contains(char::is_control), "{lease:?}");
            }
            let Ok(Some(reply)) = reply else { continue };
            assert!(reply.frame.len() <= 14 + 28 + 576, "{} bytes", reply.frame.len());
            let message = parse_dhcpv4_message(&reply.frame[14 + 28..]).expect("a reply that can be read");
            let Some(IpAddr::V4(address)) = message.yiaddr else { panic!("{message:?}") };
            if message.message_type == DHCPV4_MESSAGE_NAK {
                assert!(address.is_unspecified());
                continue;
            }
            given += 1;
            if message.chaddr == RESERVED_MAC {
                assert_eq!(address, Ipv4Addr::new(192, 0, 2, 10));
            } else {
                assert!((100..=107).contains(&address.octets()[3]) && address != Ipv4Addr::new(192, 0, 2, 103), "{address}");
            }
        }
    });
    assert!(given > 3_000, "{given} addresses given");
}

fn dhcpv6_request(fuzz: &mut Fuzz) -> Vec<u8> {
    let mut message = vec![[1, 3, 4, 5, 6, 8, 11][fuzz.below(7)], 1, 2, 3];
    let options = 1 + fuzz.below(5);
    for _ in 0..options {
        let (code, value): (u16, Vec<u8>) = match fuzz.below(5) {
            0 | 1 => (1, fuzz.bytes(20)),
            2 => (2, vec![0, 3, 0, 1, 2, 0, 0, 0, 1, 1]),
            3 => (3, [&[0, 0, 0, fuzz.below(3) as u8][..], &[0; 8], &fuzz.bytes(40)].concat()),
            _ => (fuzz.number() as u16, fuzz.bytes(60)),
        };
        message.extend_from_slice(&code.to_be_bytes());
        message.extend_from_slice(&(value.len() as u16).to_be_bytes());
        message.extend(value);
    }
    let length = ((8 + message.len()) as u16).to_be_bytes();
    let mut frame = vec![0x33, 0x33, 0, 1, 0, 2, 2, 0, 0, 0, 0, 9, 0x86, 0xdd, 0x60, 0, 0, 0, length[0], length[1], 17, 1];
    frame.extend_from_slice(&"fe80::9".parse::<Ipv6Addr>().unwrap().octets());
    frame.extend_from_slice(&DHCPV6_ALL_SERVERS_AND_RELAYS.octets());
    frame.extend_from_slice(&[0x02, 0x22, 0x02, 0x23, length[0], length[1], 0, 0]);
    frame.extend(message);
    frame
}

#[test]
fn dhcpv6_requests() {
    let state = DHCPv6State {
        if_index: 5,
        if_name: "br-lan".into(),
        duid: vec![0, 3, 0, 1, 2, 0, 0, 0, 1, 1],
        mac: vec![2, 0, 0, 0, 1, 1],
        src_ip: "fe80::1".parse().unwrap(),
        config: DHCPv6Config { target_interface: "br-lan".into(), addresses: vec!["2001:db8::100".into()], ..Default::default() },
    };
    let mut answered = 0;
    fuzz::run("dhcpv6 requests", 30_000, |fuzz| {
        let mut frame = dhcpv6_request(fuzz);
        if fuzz.one_in(2) {
            frame = fuzz.damaged(&frame);
        }
        let _ = crate::router_advertisement::is_ipv6_router_solicitation_frame(&frame);
        let Some(request) = parse_ipv6_dhcpv6_frame(&frame) else { return };
        let _ = parse_dhcpv6_client_hardware_addr(&request.payload);
        let reply = handle_ipv6_dhcpv6_message(&state, &IpAddr::V6(request.src_ip), &request.src_mac, &request.payload, &|_, _| None);
        let Ok(Some(reply)) = reply else { return };
        answered += 1;
        assert!(reply.frame.len() <= 14 + 48 + 1232, "{} bytes", reply.frame.len());
        let asked = parse_dhcpv6_message(&request.payload).unwrap();
        let answer = parse_dhcpv6_message(&reply.frame[14 + 48..]).expect("a reply that can be read");
        assert_eq!((answer.tx_id, &answer.client_id, &answer.server_id), (asked.tx_id, &asked.client_id, &state.duid));
    });
    assert!(answered > 1_000, "{answered} requests answered");
}
