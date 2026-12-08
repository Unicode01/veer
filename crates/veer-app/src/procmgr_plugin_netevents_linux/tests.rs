//! The rule and offload event payloads (Go has no test of its own here).

use veer_sys::netlink::nl::NlMsghdr;

use super::*;

fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut out = ((value.len() + 4) as u16).to_ne_bytes().to_vec();
    out.extend(kind.to_ne_bytes());
    out.extend(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn message(ty: u16, data: Vec<u8>) -> NetlinkMessage {
    NetlinkMessage { header: NlMsghdr { ty, ..Default::default() }, data }
}

#[test]
fn rule_event_payload_reads_header_and_attributes() {
    let mut data = vec![10, 0, 0, 0, 254, 0, 0, 1, 0, 0, 0, 0];
    data.extend(attr(FRA_PRIORITY, &100u32.to_ne_bytes()));
    data.extend(attr(FRA_TABLE, &1000u32.to_ne_bytes()));
    data.extend(attr(FRA_IIFNAME, b"eth0\0"));
    data.extend(attr(FRA_OIFNAME | 0x8000, b"wan0\0"));
    let payload = plugin_rule_event_payload(&message(RTM_DELRULE, data)).unwrap();
    assert_eq!(
        veer_gocompat::json::marshal_string(&payload).unwrap(),
        r#"{"action":1,"family":10,"iif":"eth0","oif":"wan0","operation":"delete","priority":100,"table":1000}"#
    );
    assert!(plugin_rule_event_payload(&message(RTM_NEWRULE, vec![0; 11])).is_none());
}

#[test]
fn offload_event_payload_needs_a_device_name() {
    let mut header = attr(ETHTOOL_A_HEADER_DEV_INDEX, &7u32.to_ne_bytes());
    header.extend(attr(ETHTOOL_A_HEADER_DEV_NAME, b"eth1\0"));
    let mut data = vec![ETHTOOL_MSG_FEATURES_NTF, 1, 0, 0];
    data.extend(attr(ETHTOOL_A_FEATURES_HEADER, &header));
    let payload = plugin_offload_event_payload(&message(20, data)).unwrap();
    assert_eq!(veer_gocompat::json::marshal_string(&payload).unwrap(), r#"{"ifindex":7,"interface":"eth1","operation":"update"}"#);
    let mut unnamed = vec![ETHTOOL_MSG_FEATURES_NTF, 1, 0, 0];
    unnamed.extend(attr(ETHTOOL_A_FEATURES_HEADER, &attr(ETHTOOL_A_HEADER_DEV_INDEX, &7u32.to_ne_bytes())));
    assert!(plugin_offload_event_payload(&message(20, unnamed)).is_none());
    assert!(plugin_offload_event_payload(&message(20, vec![12, 1, 0, 0])).is_none());
}

#[test]
fn netlink_attrs_stop_at_a_malformed_attribute() {
    let mut data = attr(1, b"ab");
    data.extend([2, 0, 0, 0]);
    let attrs = parse_netlink_attrs(&data);
    assert_eq!(attrs, vec![NetlinkAttr { kind: 1, value: b"ab" }]);
    assert_eq!(netlink_attr_string(b"lo\0\0"), "lo");
}
