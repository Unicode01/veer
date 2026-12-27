//! Port of test-control-node.js. The fixture plays what the JavaScript test
//! host did: the access concentrator behind the raw-L2 calls, WAN Core's
//! wan.adapter service, the links, the eBPF maps, secrets and crypto.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use veer_plugin::testing::fuzz::{self, Fuzz};
use veer_plugin::testing::{FakeHost, Harness};
use veer_plugin::{js, json, MsgKind, Outcome, Value};

use crate::codec::*;
use crate::{decode_tunnel_config_hex, lease, PppoeClient, ETH_P_PPP_DISC as DISC, ETH_P_PPP_SESS as SESS};

const SESSION_ID: u64 = 0x0010;
const PEER_LCP_ID: u64 = 0x31;
const PEER_IPCP_ID: u64 = 0x61;
const PEER_IPV6CP_ID: u64 = 0x62;
const PEER_ECHO_ID: u64 = 0x53;
// Compression Control Protocol, which pppd offers and the client does not have.
const PPP_CCP: u64 = 0x80fd;
const LOCAL_MAC: &str = "02:00:00:00:00:01";
const AC_MAC: &str = "02:00:00:00:00:02";
const LOCAL_BOUNDARY_MAC: &str = "02:00:00:00:10:01";
const PIPELINE: &str = "veerpipe0";
const PIPELINE_BOUNDARY_MAC: &str = "02:00:00:00:10:02";

fn zero() -> String {
    "00".repeat(52)
}

fn now() -> f64 {
    crate::now()
}

fn at(offset: f64) -> Value {
    js::num(now() + offset)
}

// ------------------------------------------------------------ MD5

/// MD5 for CHAP: the host's crypto.md5 and the concentrator's check.
fn md5(input: &[u8]) -> [u8; 16] {
    const SHIFT: [u32; 16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    let k: Vec<u32> = (0..64).map(|i| ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32).collect();
    let mut state: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut message = input.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&((input.len() as u64).wrapping_mul(8)).to_le_bytes());
    for chunk in message.chunks(64) {
        let m: Vec<u32> = (0..16).map(|i| u32::from_le_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]])).collect();
        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(SHIFT[(i / 16) * 4 + i % 4]));
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = [0u8; 16];
    for (i, word) in state.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[test]
fn md5_matches_known_digests() {
    assert_eq!(bytes_to_hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(bytes_to_hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
}

// ------------------------------------------------------------ fixture

#[derive(Clone, Default)]
struct Opts {
    auth: &'static str,
    echo_replies: bool,
    echo_reply_sequence: Vec<bool>,
    ipcp_dns: bool,
    ipcp_reject_dns: bool,
    omit_iana: bool,
    dhcpv6_no_address: bool,
    // The messages (2 Advertise, 7 Reply) that refuse a prefix.
    dhcpv6_no_prefix: Vec<u64>,
    // The Replies name the prefix with no lifetime left, and an address too.
    dhcpv6_prefix_withdrawn: bool,
    /// A Renew is told that there is no binding for the prefix it asks for;
    /// a Request makes one.
    dhcpv6_binds_on_request: bool,
    /// The address and its IA have this lifetime, and T1 and T2 of 0.
    dhcpv6_address_lifetime: Option<u64>,
    dhcpv6_address_withdrawn: bool,
    // The prefix that is leased besides, or in place of a withdrawn one.
    dhcpv6_new_prefix: bool,
    dhcpv6_timeout_types: Vec<u64>,
    dhcpv6_t1: Option<u64>,
    dhcpv6_t2: Option<u64>,
    no_peer_network_requests: bool,
    lost_peer_ipcp_request: bool,
    // The AC sends its LCP request right after PADS, before the client's
    // first session receive opens, and resends it on its restart timer.
    lost_peer_lcp_request: bool,
    // The client's first LCP request gets no answer.
    lost_client_lcp_request: bool,
    // With lost_client_lcp_request: the AC sends its own LCP request every
    // this many ms of the client's receives (its restart timer) until it has
    // the client's request, so a longer receive never comes back empty.
    peer_lcp_restart_ms: u64,
    // The AC answers PADR but nothing in the session.
    silent_lcp: bool,
    // What the AC sends on its own right before its answer to the client's
    // first IPCP request: its CCP request and an LCP echo.
    frames_before_ipcp_answer: bool,
    // That answer is lost, as when it comes between two of the client's
    // receives.
    lost_ipcp_answer: bool,
    // The AC answers no IPCP request.
    silent_ipcp: bool,
    // The AC has no IPv6CP and says so.
    ipv6cp_protocol_reject: bool,
    terminate_on_padt: bool,
    pado_timeout: bool,
    pads_timeout: bool,
    // Fails PPP session frame exchanges (after PADS) with this error.
    session_exchange_error: &'static str,
    resource_set_error: &'static str,
    plugin_resource_error: &'static str,
    link_get_error: String,
    per_cpu_values: Vec<String>,
    kfuncs: bool,
    direct: bool,
    // The host offers worker timers (control.worker_timers.v1).
    worker_timers: bool,
    /// Once its IPCP is open the AC passes on what the Internet sends to the
    /// line's address: more than any receive takes, and this many frames of
    /// it before each of its own.
    traffic: usize,
    /// The AC answers each LCP Configure-Ack with another Configure-Request.
    lcp_never_settles: bool,
    /// What else arrives before the router advertisement.
    before_router_advertisement: Vec<Value>,
    /// What else arrives before a DHCPv6 answer.
    before_dhcpv6: Vec<Value>,
}

fn auth(auth: &'static str) -> Opts {
    Opts { auth, ..Opts::default() }
}

fn link_info(name: &str) -> Value {
    match name {
        "eth0" => json!({"name": name, "ifindex": 7, "kind": "device", "mtu": 1500, "mac": LOCAL_MAC, "up": true, "promiscuous": false}),
        "veerlocal0" => json!({"name": name, "ifindex": 101, "kind": "veth", "mtu": 1492, "mac": LOCAL_BOUNDARY_MAC, "up": true, "promiscuous": false,
            "peer_name": PIPELINE, "peer_ifindex": 102}),
        PIPELINE => json!({"name": name, "ifindex": 102, "kind": "veth", "mtu": 1492, "mac": PIPELINE_BOUNDARY_MAC, "up": true, "promiscuous": false,
            "peer_name": "veerlocal0", "peer_ifindex": 101}),
        _ => json!({"name": name, "ifindex": 200, "kind": "device", "mtu": 1500, "mac": "02:00:00:00:20:00", "up": true, "promiscuous": false}),
    }
}

fn discovery_code(payload: &str) -> u64 {
    u64::from_str_radix(payload.get(2..4).unwrap_or(""), 16).unwrap_or(0)
}

fn discovery_frame(code: u64, session_id: u64, tags: &[String]) -> Value {
    json!({"interface": "eth0", "ifindex": 7, "ethertype": DISC, "src_mac": AC_MAC, "dst_mac": LOCAL_MAC,
        "payload_hex": pppoe_discovery(code, session_id, tags)})
}

fn session_frame(protocol: u64, payload_hex: &str) -> Value {
    json!({"interface": "eth0", "ifindex": 7, "ethertype": SESS, "src_mac": AC_MAC, "dst_mac": LOCAL_MAC,
        "payload_hex": pppoe_session(SESSION_ID, &format!("{}{payload_hex}", u16hex(protocol)))})
}

fn router_advertisement_frame() -> Value {
    let prefix = "20010db8cafe00010000000000000000";
    let prefix_info = format!("030440c0{}{}{}{prefix}", u32hex(7200), u32hex(3600), u32hex(0));
    let rdnss = format!("19030000{}20014860486000000000000000008888", u32hex(600));
    let body = format!("40000708{}{}{prefix_info}{rdnss}", u32hex(0), u32hex(0));
    session_frame(PPP_IPV6, &ipv6_icmp("fe80::2", "fe80::11:2233:4455:6677", 134, 0, &body, 255).unwrap())
}

fn has_option(message: &Dhcp6, code: u64) -> bool {
    message.options.iter().any(|option| option.code == code)
}

#[derive(Default)]
struct World {
    o: Opts,
    links: BTreeMap<String, Value>,
    plugin_records: BTreeMap<String, Value>,
    plugin_action_calls: Vec<Value>,
    secrets: BTreeMap<String, Value>,
    map_puts: Vec<Value>,
    map_values: BTreeMap<String, String>,
    l2_sends: Vec<Value>,
    l2_exchanges: Vec<Value>,
    l2_recvs: Vec<Value>,
    dhcpv6: Vec<Dhcp6>,
    net_calls: Vec<String>,
    random_byte: u64,
    last_echo_identifier: Option<u64>,
    ipcp_nak_sent: bool,
    peer_ncp_frames: Vec<Value>,
    peer_ipcp_resend: Option<(Value, u32)>,
    peer_lcp_resend: Option<(Value, u32)>,
    sent_peer_lcp_request: bool,
    client_lcp_requests: u32,
    // The identifiers of the client's IPCP requests, resends included.
    client_ipcp_requests: Vec<u64>,
    client_ipv6cp_requests: u32,
    peer_lcp_requests: u32,
    client_ipcp_acked: bool,
    recvs_at_client_ipcp_ack: usize,
    pending_terminate: Option<u64>,
    recv_error: String,
    /// Fails sending a PADT with this error.
    padt_send_error: String,
    missing_link: String,
    set_gso_error: String,
    /// What net.link.getOffloads answers for an interface; else a card with
    /// every offload.
    offloads: BTreeMap<String, Value>,
    // Another access concentrator (MAC, session id) answers from now on, as
    // when a redial reaches a different BRAS.
    peer: Option<(&'static str, u64)>,
    /// Damages some of the frames the access concentrator sends.
    noise: Option<Fuzz>,
    /// What waits behind the traffic of `Opts::traffic`.
    behind_traffic: VecDeque<Value>,
    client_link_local: String,
    client_lcp_acks: u32,
}

impl World {
    /// The frames a receive gets when traffic arrives with them.
    fn among_traffic(&mut self, req: &Value, frames: Vec<Value>) -> Vec<Value> {
        if self.o.traffic == 0 || !self.client_ipcp_acked {
            return frames;
        }
        let packet = |n: usize| session_frame(0x0021, &format!("45000020{n:04x}000040110000cb007109640000010035d431000c0000deadbeef"));
        for frame in frames {
            let traffic = self.o.traffic;
            self.behind_traffic.extend((0..traffic).map(packet));
            self.behind_traffic.push_back(frame);
        }
        let limit = js::number(js::or(js::get(req, "max_frames"), &json!(1))) as usize;
        let mut out: Vec<Value> = self.behind_traffic.drain(..limit.min(self.behind_traffic.len())).collect();
        out.extend((out.len()..limit).map(packet));
        out
    }

    /// Frames as the current access concentrator sends them.
    fn as_peer(&mut self, mut frames: Vec<Value>) -> Vec<Value> {
        if let Some(fuzz) = &mut self.noise {
            for frame in &mut frames {
                if fuzz.one_in(3) {
                    let mut bytes = hex_to_bytes(&js::text(&frame["payload_hex"]));
                    // Mostly past the PPPoE header, which only says whose
                    // frame it is.
                    let kept = if fuzz.one_in(4) { 0 } else { 6.min(bytes.len()) };
                    let damaged = fuzz.damaged(&bytes[kept..]);
                    bytes.splice(kept.., damaged);
                    frame["payload_hex"] = json!(bytes_to_hex(&bytes));
                }
            }
        }
        let Some((mac, session_id)) = self.peer else {
            return frames;
        };
        for frame in &mut frames {
            frame["src_mac"] = json!(mac);
            let payload = js::text(&frame["payload_hex"]);
            let pads = js::text(&frame["ethertype"]) == DISC && discovery_code(&payload) == CODE_PADS;
            if (js::text(&frame["ethertype"]) == SESS || pads) && payload.len() >= 8 {
                frame["payload_hex"] = json!(format!("{}{}{}", &payload[..4], u16hex(session_id), &payload[8..]));
            }
        }
        frames
    }

    /// The answer to anything about an interface that is not there.
    fn check_link(&self, name: &str) -> Result<(), String> {
        if !self.missing_link.is_empty() && name == self.missing_link {
            return Err(format!("link not found: {name}"));
        }
        Ok(())
    }

    fn check_l2(&self, req: &Value) -> Result<(), String> {
        self.check_link(&js::text(&req["interface"]))
    }

    fn link(&self, name: &str) -> Value {
        self.links.get(name).cloned().unwrap_or_else(|| link_info(name))
    }

    fn link_mut(&mut self, name: &str) -> &mut Value {
        let link = self.link(name);
        self.links.entry(name.to_string()).or_insert(link)
    }

    fn set_gso(&mut self, name: &str, limits: &Value) -> Result<Value, String> {
        if !self.set_gso_error.is_empty() {
            return Err(self.set_gso_error.clone());
        }
        self.net_calls.push(format!("setGSO:{name}:{}:{}", js::string(&limits["max_size"]), js::string(&limits["max_segs"])));
        Ok(json!({"name": name, "gso_max_size": limits["max_size"], "gso_max_segs": limits["max_segs"]}))
    }

    fn set_offloads(&mut self, name: &str, features: &Value) {
        let mut parts: Vec<String> =
            features.as_object().map(|map| map.iter().map(|(key, value)| format!("{key}={}", js::string(value))).collect()).unwrap_or_default();
        parts.sort();
        self.net_calls.push(format!("setOffloads:{name}:{}", parts.join(",")));
        if let (Some(current), Some(features)) = (self.offloads.get_mut(name), features.as_object()) {
            for (key, value) in features {
                current[key] = value.clone();
            }
        }
    }

    fn plugin_record_data(&self, key: &str) -> Value {
        self.plugin_records.get(key).map(|record| record["data"].clone()).unwrap_or(Value::Null)
    }

    /// WAN Core's prepare_handoff and apply_session.
    fn plugin_action(&mut self, plugin: &str, action: &str, payload: &Value) -> Result<Value, String> {
        self.plugin_action_calls.push(json!({"plugin": plugin, "action": action, "payload": payload}));
        if plugin == "wan_core" && action == "apply_session" {
            let key = js::text(&payload["key"]);
            let status_key = format!("wan_core/status/{key}");
            let mut status = self.plugin_record_data(&status_key);
            let session = self.plugin_record_data(&format!("wan_core/sessions/{key}"));
            let request = &payload["interface_preparation"];
            if js::truthy(&request["local_gso"]) {
                self.set_gso(&js::text(&status["local_interface"]), &request["local_gso"])?;
            }
            if js::truthy(&request["local_offloads"]) {
                self.set_offloads(&js::text(&status["local_interface"]), &request["local_offloads"]);
            }
            if js::truthy(&request["pipeline_offloads"]) && js::truthy(&status["pipeline_interface"]) {
                self.set_offloads(&js::text(&status["pipeline_interface"]), &request["pipeline_offloads"]);
            }
            status["interface_preparation"] = json!({"applied": true});
            status["usable"] = session["usable"].clone();
            if let Some(record) = self.plugin_records.get_mut(&status_key) {
                record["data"] = status.clone();
            }
            return Ok(status);
        }
        if plugin != "wan_core" || action != "prepare_handoff" {
            return Err(format!("unexpected plugin action {plugin}/{action}"));
        }
        let key = js::string(js::first(&[&payload["wan_id"], &payload["profile_key"], &payload["key"], &json!("default")]));
        let local = js::string(js::first(&[&payload["local_interface"], &json!("veerlocal0")]));
        let pipeline = js::string(js::first(&[&payload["pipeline_interface"], &json!(PIPELINE)]));
        self.links.insert(local.clone(), link_info(&local));
        self.links.insert(pipeline.clone(), link_info(&pipeline));
        let preparation = &payload["interface_preparation"];
        let mut status = json!({
            "phase": "prepared", "wan_id": key, "usable": false,
            "local_interface": local, "local_ifindex": link_info(&local)["ifindex"],
            "pipeline_interface": pipeline, "pipeline_ifindex": link_info(&pipeline)["ifindex"],
            "handoff_mode": "segmented_veth", "segmentation_ready": true,
            "interface_preparation": if js::truthy(preparation) {
                json!({"applied": true, "local_gso": preparation["local_gso"], "local_offloads": preparation["local_offloads"],
                    "pipeline_offloads": preparation["pipeline_offloads"], "warnings": []})
            } else {
                json!({"applied": false, "warnings": []})
            },
            "veer_core": {"mode": "segmented_veth", "parent_interface": local, "tunnel_interface": pipeline, "segmentation_ready": true},
        });
        if js::text(&payload["handoff_mode"]) == "direct_gro" {
            let mut helper = link_info(&local);
            helper["kind"] = json!("veerwan");
            helper["peer_ifindex"] = json!(0);
            self.links.insert(local.clone(), helper);
            self.links.remove(&pipeline);
            status["handoff_mode"] = json!("direct_gro");
            status["pipeline_interface"] = json!("");
            status["pipeline_ifindex"] = json!(0);
            status["segmentation_ready"] = json!(false);
            status["veer_core"] = json!({"mode": "single_local_boundary", "parent_interface": local});
        }
        self.plugin_records.insert(format!("wan_core/status/{key}"), json!({"data": status, "enabled": false}));
        Ok(status)
    }

    fn session_exchange_error(&self, req: &Value) -> Result<(), String> {
        if !self.o.session_exchange_error.is_empty() && js::text(&req["ethertype"]) == SESS {
            return Err(self.o.session_exchange_error.to_string());
        }
        Ok(())
    }

    fn send(&mut self, req: &Value) {
        self.l2_sends.push(req.clone());
        let ethertype = js::text(&req["ethertype"]);
        let payload = js::text(&req["payload"]);
        if ethertype == SESS && !payload.is_empty() {
            if let Ok(parsed) = parse_session_frame(&json!({"payload_hex": payload})) {
                if parsed.protocol == PPP_LCP {
                    let cp = parse_cp(&parsed.payload);
                    if cp.code == 9 {
                        self.last_echo_identifier = Some(cp.identifier);
                    }
                }
            }
        }
        if self.o.terminate_on_padt && ethertype == DISC && !payload.is_empty() && discovery_code(&payload) == CODE_PADT {
            self.pending_terminate = Some(0x7e);
        }
    }

    // Like pppd, the peer sends its own IPCP and IPv6CP requests once it has
    // its LCP request acked. lost_peer_ipcp_request drops the first IPCP one,
    // as when it arrives between two of the client's receives.
    fn queue_peer_network_requests(&mut self) {
        self.client_ipcp_acked = false;
        self.peer_ipcp_resend = None;
        if self.o.no_peer_network_requests {
            self.peer_ncp_frames.clear();
            return;
        }
        let ipcp = session_frame(PPP_IPCP, &cp_packet(1, PEER_IPCP_ID, &cp_option_ipv4(3, "198.51.100.1")));
        let ipv6cp = session_frame(PPP_IPV6CP, &cp_packet(1, PEER_IPV6CP_ID, &cp_option_hex(1, "0200000000000001")));
        self.peer_ncp_frames = vec![ipv6cp];
        if self.o.lost_peer_ipcp_request {
            self.peer_ipcp_resend = Some((ipcp, 2));
        } else {
            self.peer_ncp_frames.insert(0, ipcp);
        }
    }

    fn dhcpv6_frame(&self, message_type: u64, xid: &str) -> Value {
        let (preferred, valid) = (3600, 7200);
        let t1 = self.o.dhcpv6_t1.unwrap_or(1800);
        let t2 = self.o.dhcpv6_t2.unwrap_or(2880);
        let left = |withdrawn: bool| if withdrawn && message_type == 7 { (0, 0) } else { (preferred, valid) };
        let (mut address, prefix) = (left(self.o.dhcpv6_address_withdrawn), left(self.o.dhcpv6_prefix_withdrawn));
        let mut na_timers = (t1, t2);
        if let Some(lifetime) = self.o.dhcpv6_address_lifetime {
            (address, na_timers) = ((lifetime, lifetime), (0, 0));
        }
        let ia_address = format!("20010db8abcd00000000000000000010{}{}", u32hex(address.0), u32hex(address.1));
        let ia_na_data = if self.o.dhcpv6_no_address {
            dhcpv6_option(13, &format!("{}{}", u16hex(2), string_hex("NOADDRS-AVAIL")))
        } else {
            dhcpv6_option(5, &ia_address)
        };
        let ia_na = format!("{}{}{}{ia_na_data}", u32hex(1), u32hex(na_timers.0), u32hex(na_timers.1));
        let asks_in_renew = self.dhcpv6.last().is_some_and(|dhcp| {
            dhcp.message_type == 5 && dhcp.options.iter().any(|option| option.code == 25 && option.value_hex.len() == 24)
        });
        let mut ia_pd_data = if self.o.dhcpv6_binds_on_request && asks_in_renew {
            dhcpv6_option(13, &format!("{}{}", u16hex(3), string_hex("NO-BINDING")))
        } else if self.o.dhcpv6_no_prefix.contains(&message_type) {
            dhcpv6_option(13, &format!("{}{}", u16hex(6), string_hex("NOPREFIX-AVAIL")))
        } else {
            dhcpv6_option(26, &format!("{}{}3820010db8123400000000000000000000", u32hex(prefix.0), u32hex(prefix.1)))
        };
        if self.o.dhcpv6_new_prefix {
            ia_pd_data += &dhcpv6_option(26, &format!("{}{}3820010db8567800000000000000000000", u32hex(preferred), u32hex(valid)));
        }
        let ia_pd = format!("{}{}{}{ia_pd_data}", u32hex(1), u32hex(t1), u32hex(t2));
        let dns = "2001486048600000000000000000888824003200000000000000000000000001";
        let iana = if self.o.omit_iana { String::new() } else { dhcpv6_option(3, &ia_na) };
        let payload = format!(
            "{}{xid}{}{iana}{}{}",
            hb(message_type),
            dhcpv6_option(2, "00030001020000000002"),
            dhcpv6_option(25, &ia_pd),
            dhcpv6_option(23, dns)
        );
        let client = if self.client_link_local.is_empty() { "fe80::1" } else { &self.client_link_local };
        session_frame(PPP_IPV6, &ipv6_udp("fe80::2", client, 547, 546, &payload).unwrap())
    }

    /// The access concentrator's answer to one exchange.
    fn exchange(&mut self, req: &Value) -> Vec<Value> {
        let ethertype = js::text(&req["ethertype"]);
        let payload = js::text(&req["payload"]);
        if ethertype == DISC {
            let code = discovery_code(&payload);
            let discovery = parse_discovery_frame(&json!({"payload_hex": payload})).unwrap();
            let host_uniq = first_tag_hex(&discovery, TAG_HOST_UNIQ);
            if code == CODE_PADT && self.o.terminate_on_padt {
                return vec![session_frame(PPP_LCP, &cp_packet(5, 0x7e, &string_hex("Received PADT")))];
            }
            let tags = [tag_string(TAG_SERVICE_NAME, ""), tag_string(TAG_AC_NAME, "test-ac"), tag_hex(TAG_HOST_UNIQ, &host_uniq)];
            if code == CODE_PADI {
                if self.o.pado_timeout {
                    return vec![];
                }
                return vec![discovery_frame(CODE_PADO, 0, &tags)];
            }
            if self.o.pads_timeout {
                return vec![];
            }
            if code == CODE_PADR {
                return vec![discovery_frame(CODE_PADS, SESSION_ID, &tags)];
            }
            return vec![];
        }
        if ethertype != SESS || payload.is_empty() {
            return vec![];
        }
        let parsed = parse_session_frame(&json!({"payload_hex": payload})).unwrap();
        let cp = if parsed.protocol == PPP_IPV6 { Cp::default() } else { parse_cp(&parsed.payload) };
        if parsed.protocol == PPP_LCP && cp.code == 9 {
            let mut reply = self.o.echo_replies;
            if !self.o.echo_reply_sequence.is_empty() {
                reply = self.o.echo_reply_sequence.remove(0);
            }
            return if reply { vec![session_frame(PPP_LCP, &cp_packet(10, cp.identifier, "00000000"))] } else { vec![] };
        }
        if parsed.protocol == PPP_LCP && cp.code == 1 {
            self.client_lcp_requests += 1;
            if self.o.lost_client_lcp_request && self.client_lcp_requests == 1 && self.o.peer_lcp_restart_ms > 0 {
                return self.peer_lcp_restart(req);
            }
            if self.o.silent_lcp || (self.o.lost_client_lcp_request && self.client_lcp_requests == 1) {
                return vec![];
            }
            let auth_option = match self.o.auth {
                "pap" | "pap-reject" => cp_option_hex(3, &u16hex(PPP_PAP)),
                "chap" => cp_option_hex(3, &format!("{}05", u16hex(PPP_CHAP))),
                "chap-unsupported" => cp_option_hex(3, &format!("{}80", u16hex(PPP_CHAP))),
                _ => String::new(),
            };
            let peer_request = cp_packet(1, PEER_LCP_ID, &format!("{}{auth_option}", cp_option_u16(1, 1492)));
            let ack = session_frame(PPP_LCP, &cp_packet(2, cp.identifier, &cp.data_hex));
            if self.o.lost_peer_lcp_request {
                if !self.sent_peer_lcp_request {
                    self.sent_peer_lcp_request = true;
                    self.peer_lcp_resend = Some((session_frame(PPP_LCP, &peer_request), 2));
                }
                return vec![ack];
            }
            let mut frames = vec![session_frame(PPP_LCP, &peer_request), ack];
            if self.o.auth == "chap" {
                frames.push(session_frame(PPP_CHAP, &cp_packet(1, 0x42, &format!("04aabbccdd{}", string_hex("test-ac")))));
            }
            return frames;
        }
        if parsed.protocol == PPP_LCP && cp.code == 2 {
            self.client_lcp_acks += 1;
            if self.o.lcp_never_settles {
                return vec![session_frame(PPP_LCP, &cp_packet(1, self.client_lcp_acks as u64 & 0xff, &cp_option_u16(1, 1492)))];
            }
        }
        if parsed.protocol == PPP_LCP && cp.code == 2 && cp.identifier == PEER_LCP_ID {
            self.queue_peer_network_requests();
            return vec![];
        }
        if parsed.protocol == PPP_PAP && cp.code == 1 {
            assert!(cp.data_hex.contains(&string_hex("user")), "PAP Authenticate-Request should include username");
            if self.o.auth == "pap-reject" {
                return vec![session_frame(PPP_PAP, &cp_packet(3, cp.identifier, &format!("06{}", string_hex("denied"))))];
            }
            return vec![session_frame(PPP_PAP, &cp_packet(2, cp.identifier, &string_hex("ok")))];
        }
        if parsed.protocol == PPP_CHAP && cp.code == 2 {
            let bytes = hex_to_bytes(&cp.data_hex);
            assert_eq!(bytes[0], 16, "CHAP Response value-size should be 16");
            let mut input = vec![cp.identifier as u8];
            input.extend_from_slice(b"chap-pass");
            input.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
            if self.noise.is_none() {
                assert_eq!(bytes_to_hex(&bytes[1..17]), bytes_to_hex(&md5(&input)), "CHAP response digest should match MD5(ID + password + challenge)");
            }
            return vec![session_frame(PPP_CHAP, &cp_packet(3, cp.identifier, &string_hex("ok")))];
        }
        if parsed.protocol == PPP_IPCP && cp.code == 1 {
            self.client_ipcp_requests.push(cp.identifier);
            if self.o.silent_ipcp {
                return vec![];
            }
            if self.client_ipcp_requests.len() == 1 && (self.o.frames_before_ipcp_answer || self.o.lost_ipcp_answer) {
                let mut frames = vec![];
                if self.o.frames_before_ipcp_answer {
                    frames.push(session_frame(PPP_CCP, &cp_packet(1, 1, "1a047800")));
                    frames.push(session_frame(PPP_LCP, &cp_packet(9, PEER_ECHO_ID, "00000000")));
                }
                if !self.o.lost_ipcp_answer {
                    frames.extend(self.ipcp_answer(&cp));
                }
                return frames;
            }
            return self.ipcp_answer(&cp);
        }
        if parsed.protocol == PPP_IPV6CP && cp.code == 1 && self.o.ipv6cp_protocol_reject {
            self.client_ipv6cp_requests += 1;
            return vec![session_frame(PPP_LCP, &cp_packet(8, 0x21, &format!("{}{}", u16hex(PPP_IPV6CP), parsed.payload)))];
        }
        if parsed.protocol == PPP_IPV6CP && cp.code == 1 {
            return vec![session_frame(PPP_IPV6CP, &cp_packet(2, cp.identifier, &cp.data_hex))];
        }
        if parsed.protocol == PPP_IPV6 {
            if parse_ipv6_icmp(&parsed.payload).is_some_and(|icmp| icmp.ty == 133) {
                let mut frames = self.o.before_router_advertisement.clone();
                frames.push(router_advertisement_frame());
                return frames;
            }
            let packet = parse_ipv6_udp(&parsed.payload).expect("DHCPv6 test path should send IPv6/UDP");
            let dhcp = parse_dhcpv6(&packet.payload_hex);
            self.client_link_local = packet.src;
            self.dhcpv6.push(dhcp.clone());
            assert!(!has_option(&dhcp, 20), "unsupported Reconfigure Accept must not be sent");
            // What the client asks for follows from what it was offered.
            if self.noise.is_none() {
                if dhcp.message_type == 1 || (!self.o.omit_iana && !self.o.dhcpv6_no_address) {
                    assert!(has_option(&dhcp, 3), "DHCPv6 should request IA_NA");
                } else if self.o.dhcpv6_no_address {
                    assert!(!has_option(&dhcp, 3), "failed IA_NA must be omitted after Solicit");
                }
                let refused = dhcp.message_type == 3 && self.o.dhcpv6_no_prefix.contains(&2);
                assert_eq!(has_option(&dhcp, 25), !refused, "DHCPv6 should request IA_PD, also again in a renewal without one");
            }
            if self.o.dhcpv6_timeout_types.contains(&dhcp.message_type) {
                return vec![];
            }
            match dhcp.message_type {
                1 => {
                    let mut frames = self.o.before_dhcpv6.clone();
                    for frame in &mut frames {
                        // Whoever sends it has seen the transaction id.
                        let payload = js::text(&frame["payload_hex"]).replace("aabbcc", &dhcp.transaction_id);
                        frame["payload_hex"] = json!(payload);
                    }
                    frames.push(self.dhcpv6_frame(2, &dhcp.transaction_id));
                    return frames;
                }
                3 => return vec![self.dhcpv6_frame(7, &dhcp.transaction_id)],
                5 => {
                    assert!(has_option(&dhcp, 2), "Renew must include Server Identifier");
                    return vec![self.dhcpv6_frame(7, &dhcp.transaction_id)];
                }
                6 => {
                    assert!(!has_option(&dhcp, 2), "Rebind must omit Server Identifier");
                    return vec![self.dhcpv6_frame(7, &dhcp.transaction_id)];
                }
                _ => {}
            }
        }
        vec![]
    }

    /// The AC's answer to the client's IPCP request.
    fn ipcp_answer(&mut self, cp: &Cp) -> Vec<Value> {
        let requested = parse_cp_options(&cp.data_hex);
        if self.o.ipcp_dns && !self.ipcp_nak_sent {
            self.ipcp_nak_sent = true;
            assert!(requested.iter().any(|item| item.ty == 129), "IPCP should request primary DNS");
            assert!(requested.iter().any(|item| item.ty == 131), "IPCP should request secondary DNS");
            let nak = format!("{}{}{}", cp_option_ipv4(3, "198.51.100.10"), cp_option_ipv4(129, "223.5.5.5"), cp_option_ipv4(131, "1.1.1.1"));
            return vec![session_frame(PPP_IPCP, &cp_packet(3, cp.identifier, &nak))];
        }
        if self.o.ipcp_reject_dns && !self.ipcp_nak_sent {
            self.ipcp_nak_sent = true;
            let rejected: String =
                requested.iter().filter(|item| item.ty == 129 || item.ty == 131).map(|item| cp_option_hex(item.ty, &item.value_hex)).collect();
            return vec![session_frame(PPP_IPCP, &cp_packet(4, cp.identifier, &rejected))];
        }
        self.client_ipcp_acked = true;
        self.recvs_at_client_ipcp_ack = self.l2_recvs.len();
        vec![session_frame(PPP_IPCP, &cp_packet(2, cp.identifier, &cp.data_hex))]
    }

    /// The AC's own LCP request on its restart timer, while it lacks the
    /// client's: the receive lasts until the next one, or ends empty when
    /// its window is shorter. Moves the plugin's clock as far.
    fn peer_lcp_restart(&mut self, req: &Value) -> Vec<Value> {
        let restart = self.o.peer_lcp_restart_ms as f64;
        let window = js::number(&req["timeout_ms"]);
        crate::CLOCK_SHIFT.with(|shift| shift.set(shift.get() + window.min(restart)));
        if window < restart {
            return vec![];
        }
        self.peer_lcp_requests += 1;
        vec![session_frame(PPP_LCP, &cp_packet(1, PEER_LCP_ID, &cp_option_u16(1, 1492)))]
    }

    /// What the concentrator sends on its own between exchanges.
    fn recv(&mut self, req: &Value) -> Vec<Value> {
        if js::text(&req["ethertype"]) != SESS {
            return vec![];
        }
        if self.o.peer_lcp_restart_ms > 0 && self.client_lcp_requests == 1 {
            return self.peer_lcp_restart(req);
        }
        if let Some(id) = self.pending_terminate.take() {
            return vec![session_frame(PPP_LCP, &cp_packet(5, id, &string_hex("Received PADT")))];
        }
        // The AC resends a lost LCP request on its restart timer, after a few
        // of the client's receives came back empty.
        if let Some((frame, polls)) = self.peer_lcp_resend.take() {
            if polls > 0 {
                self.peer_lcp_resend = Some((frame, polls - 1));
                return vec![];
            }
            return vec![frame];
        }
        if !self.peer_ncp_frames.is_empty() {
            return std::mem::take(&mut self.peer_ncp_frames);
        }
        // The peer resends a lost IPCP request on its restart timer, after
        // the client's own request was acked and a few receives came back empty.
        if self.client_ipcp_acked {
            if let Some((frame, polls)) = self.peer_ipcp_resend.take() {
                if polls > 0 {
                    self.peer_ipcp_resend = Some((frame, polls - 1));
                    return vec![];
                }
                return vec![frame];
            }
        }
        if self.o.echo_replies {
            if let Some(id) = self.last_echo_identifier.take() {
                return vec![session_frame(PPP_LCP, &cp_packet(10, id, "00000000"))];
            }
        }
        vec![]
    }
}

type HostFn = fn(&mut World, &[Value]) -> Result<Value, String>;

fn arg(args: &[Value], index: usize) -> Value {
    args.get(index).cloned().unwrap_or(Value::Null)
}

fn check_wan_adapter(request: &Value) -> Result<(), String> {
    if js::text(&request["service"]) != "wan.adapter" || js::text(&request["provider"]) != "wan_core" {
        return Err("unexpected service resolution".to_string());
    }
    Ok(())
}

fn first_or_null(frames: Vec<Value>) -> Value {
    frames.into_iter().next().unwrap_or(Value::Null)
}

const HOST: &[(&str, HostFn)] = &[
    ("net.link.get", |w, a| {
        if !w.o.link_get_error.is_empty() {
            return Err(w.o.link_get_error.clone());
        }
        let name = js::text(&arg(a, 0));
        w.check_link(&name)?;
        Ok(w.link(&name))
    }),
    ("net.link.setPromiscuous", |w, a| {
        let name = js::text(&arg(a, 0));
        let enabled = js::truthy(&arg(a, 1));
        w.check_link(&name)?;
        let link = w.link_mut(&name);
        link["promiscuous"] = json!(enabled);
        let link = link.clone();
        w.net_calls.push(format!("setPromiscuous:{name}:{enabled}"));
        Ok(link)
    }),
    ("net.link.setMTU", |w, a| {
        w.net_calls.push(format!("setMTU:{}:{}", js::text(&arg(a, 0)), js::string(&arg(a, 1))));
        Ok(Value::Null)
    }),
    ("net.link.list", |w, _| Ok(Value::Array(w.links.values().cloned().collect()))),
    ("net.link.getOffloads", |w, a| {
        let name = js::text(&arg(a, 0));
        w.check_link(&name)?;
        Ok(w.offloads.get(&name).cloned().unwrap_or_else(
            || json!({"rx": true, "tx": true, "sg": true, "tso": true, "gso": true, "gro": true, "lro": false, "tx_generic": true}),
        ))
    }),
    ("net.link.setOffloads", |w, a| {
        w.set_offloads(&js::text(&arg(a, 0)), &arg(a, 1));
        Ok(Value::Null)
    }),
    ("net.link.setGSO", |w, a| w.set_gso(&js::text(&arg(a, 0)), &arg(a, 1))),
    ("ebpf.mapPut", |w, a| {
        let (object, map, key, value) = (js::text(&arg(a, 0)), js::text(&arg(a, 1)), js::text(&arg(a, 2)), js::text(&arg(a, 3)));
        w.map_values.insert(format!("{object}/{map}/{key}"), value.clone());
        w.map_puts.push(json!({"object": object, "map": map, "key": key, "value": value}));
        Ok(Value::Null)
    }),
    ("ebpf.mapGet", |w, a| {
        let key = format!("{}/{}/{}", js::text(&arg(a, 0)), js::text(&arg(a, 1)), js::text(&arg(a, 2)));
        Ok(json!(w.map_values.get(&key).cloned().unwrap_or_else(|| "00".repeat(8))))
    }),
    ("ebpf.mapGetPerCPU", |w, _| {
        Ok(if w.o.per_cpu_values.is_empty() { json!(["00".repeat(32)]) } else { json!(w.o.per_cpu_values) })
    }),
    ("ebpf.mapClear", |_, _| Ok(Value::Null)),
    ("plugins.resources.get", |w, a| {
        let key = format!("{}/{}/{}", js::text(&arg(a, 0)), js::text(&arg(a, 1)), js::text(&arg(a, 2)));
        Ok(w.plugin_records.get(&key).cloned().unwrap_or(Value::Null))
    }),
    ("plugins.resources.set", |w, a| {
        if !w.o.plugin_resource_error.is_empty() {
            return Err(w.o.plugin_resource_error.to_string());
        }
        let key = format!("{}/{}/{}", js::text(&arg(a, 0)), js::text(&arg(a, 1)), js::text(&arg(a, 2)));
        w.plugin_records.insert(key, json!({"data": arg(a, 3), "enabled": !js::is_false(&arg(a, 4)), "apply": js::is_true(&arg(a, 5))}));
        Ok(Value::Null)
    }),
    ("plugins.services.resolve", |_, a| {
        check_wan_adapter(&arg(a, 0))?;
        Ok(json!({"plugin_id": "wan_core", "service": {"id": "wan.adapter", "version": "1.0.0",
            "actions": ["apply_session", "prepare_handoff", "teardown"], "resources": ["profiles", "sessions", "status"]}}))
    }),
    ("plugins.services.call", |w, a| {
        let request = arg(a, 0);
        check_wan_adapter(&request)?;
        let payload = if request["payload"].is_null() { json!({}) } else { request["payload"].clone() };
        let result = w.plugin_action(&js::text(&request["provider"]), &js::text(&request["action"]), &payload)?;
        Ok(json!({"status": "completed", "plugin": request["provider"], "action": request["action"], "result": result}))
    }),
    ("secret.set", |w, a| {
        w.secrets.insert(js::text(&arg(a, 0)), arg(a, 1));
        Ok(Value::Null)
    }),
    ("secret.get", |w, a| Ok(w.secrets.get(&js::text(&arg(a, 0))).cloned().unwrap_or(Value::Null))),
    ("crypto.randomBytes", |w, a| {
        let mut out = String::new();
        for _ in 0..js::number(&arg(a, 0)) as usize {
            out.push_str(&hb(w.random_byte));
            w.random_byte += 1;
        }
        Ok(json!(out))
    }),
    ("crypto.md5", |_, a| {
        let mut input = Vec::new();
        for part in a {
            match part {
                Value::Array(items) => input.extend(items.iter().map(|item| js::number(item) as u8)),
                Value::Object(map) if map.contains_key("hex") => input.extend(hex_to_bytes(&js::string(&map["hex"]))),
                Value::Null => {}
                other => input.extend(js::string(other).into_bytes()),
            }
        }
        Ok(json!(bytes_to_hex(&md5(&input))))
    }),
    ("net.l2.send", |w, a| {
        w.check_l2(&arg(a, 0))?;
        if !w.padt_send_error.is_empty() && js::text(&arg(a, 0)["payload"]).to_lowercase().starts_with("11a7") {
            return Err(w.padt_send_error.clone());
        }
        w.send(&arg(a, 0));
        Ok(Value::Null)
    }),
    ("net.l2.exchange", |w, a| {
        w.check_l2(&arg(a, 0))?;
        w.l2_exchanges.push(arg(a, 0));
        w.session_exchange_error(&arg(a, 0))?;
        let frames = w.exchange(&arg(a, 0));
        Ok(first_or_null(w.as_peer(frames)))
    }),
    ("net.l2.exchangeMany", |w, a| {
        w.check_l2(&arg(a, 0))?;
        w.l2_exchanges.push(arg(a, 0));
        w.session_exchange_error(&arg(a, 0))?;
        let frames = w.exchange(&arg(a, 0));
        let frames = w.among_traffic(&arg(a, 0), frames);
        Ok(Value::Array(w.as_peer(frames)))
    }),
    ("net.l2.recv", |w, a| {
        w.check_l2(&arg(a, 0))?;
        if !w.recv_error.is_empty() {
            return Err(w.recv_error.clone());
        }
        w.l2_recvs.push(arg(a, 0));
        let frames = w.recv(&arg(a, 0));
        Ok(first_or_null(w.as_peer(frames)))
    }),
    ("net.l2.recvMany", |w, a| {
        w.check_l2(&arg(a, 0))?;
        if !w.recv_error.is_empty() {
            return Err(w.recv_error.clone());
        }
        w.l2_recvs.push(arg(a, 0));
        let frames = w.recv(&arg(a, 0));
        let frames = w.among_traffic(&arg(a, 0), frames);
        Ok(Value::Array(w.as_peer(frames)))
    }),
];

struct T {
    h: Harness<PppoeClient>,
    world: Arc<Mutex<World>>,
}

impl T {
    fn new(o: Opts) -> T {
        let fake = FakeHost::new();
        let mut features = Vec::new();
        if o.kfuncs {
            features.push("dataplane.kfuncs.handoff.v1");
            if o.direct {
                features.push("dataplane.kfuncs.wan.v1");
            }
        }
        if o.worker_timers {
            features.push("control.worker_timers.v1");
        }
        fake.set_available_features(&features);
        let world = Arc::new(Mutex::new(World { o, random_byte: 1, ..World::default() }));
        for &(method, handler) in HOST {
            let world = world.clone();
            fake.adapter(method, move |args| handler(&mut world.lock().unwrap(), args));
        }
        let weak = Arc::downgrade(&fake);
        let failing = world.clone();
        fake.adapter("resources.set", move |args| {
            let resource = js::text(&arg(args, 0));
            let error = failing.lock().unwrap().o.resource_set_error;
            if !error.is_empty() && error == resource {
                return Err(format!("resource set failed: {resource}"));
            }
            weak.upgrade().unwrap().call_builtin("resources.set", args)
        });
        let h = Harness::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), fake);
        T { h, world }
    }

    fn w(&self) -> MutexGuard<'_, World> {
        self.world.lock().unwrap()
    }

    fn run(&mut self, id: &str, payload: Value) -> Value {
        match self.h.action(id, payload) {
            Ok(Outcome::Value(value)) => value,
            Ok(_) => Value::Null,
            Err(err) => panic!("action {id} failed: {err}"),
        }
    }

    fn fails(&mut self, id: &str, payload: Value) -> String {
        match self.h.action(id, payload) {
            Err(err) => err.to_string(),
            Ok(_) => panic!("action {id} should fail"),
        }
    }

    fn timer(&mut self, name: &str, payload: Value) {
        let ctx = json!({"kind": "timer", "timer": {"name": name, "payload": payload}});
        if let Err(err) = self.h.run(MsgKind::Timer, "onTimer", ctx) {
            panic!("timer {name} failed: {err}");
        }
    }

    /// Fires a timer with the payload it is set with.
    fn refire(&mut self, name: &str) {
        let payload = self.timer_payload(name);
        self.timer(name, payload);
    }

    fn repair(&mut self) {
        self.timer("tunnel_repair", json!({}));
    }

    fn timer_payload(&self, name: &str) -> Value {
        self.h.fake.timer(name).unwrap_or_else(|| panic!("timer {name} is not set"))["payload"].clone()
    }

    fn has_timer(&self, name: &str) -> bool {
        self.h.fake.timer(name).is_some()
    }

    fn record(&self, resource: &str, key: &str) -> Value {
        self.h.fake.record(resource, key).unwrap_or_else(|| panic!("missing resource {resource}/{key}"))
    }

    fn data(&self, resource: &str, key: &str) -> Value {
        self.record(resource, key)["data"].clone()
    }

    fn has(&self, resource: &str, key: &str) -> bool {
        self.h.fake.record(resource, key).is_some()
    }

    fn set(&self, resource: &str, key: &str, data: Value) {
        self.h.fake.put_record(resource, key, data, true);
    }

    fn plugin_record(&self, key: &str) -> Option<Value> {
        self.w().plugin_records.get(key).cloned()
    }

    fn deactivate(&mut self) {
        self.h.run(MsgKind::Deactivate, "onDeactivate", json!({})).unwrap_or_else(|err| panic!("deactivate failed: {err}"));
    }

    fn reconcile(&mut self) {
        self.h.reconcile().unwrap();
    }

    fn apply_tunnel_configs(&mut self, records: Value) {
        let ctx = json!({"kind": "resource_apply", "resource": {"id": "tunnel_configs", "runtime_update": "runtime_apply"}, "records": records});
        self.h.run(MsgKind::ResourceApply, "onResourceApply", ctx).unwrap();
    }

    fn l2_ops(&self) -> usize {
        let w = self.w();
        w.l2_sends.len() + w.l2_exchanges.len() + w.l2_recvs.len()
    }

    fn tunnel_puts(&self) -> Vec<String> {
        self.w()
            .map_puts
            .iter()
            .filter(|put| put["object"] == "pppoe_tunnel" && put["map"] == "pppoe_tunnel_config")
            .map(|put| js::text(&put["value"]))
            .collect()
    }

    fn last_put(&self) -> String {
        self.w().map_puts.last().map(|put| js::text(&put["value"])).unwrap_or_default()
    }

    fn net_call(&self, call: &str) -> bool {
        self.w().net_calls.iter().any(|item| item == call)
    }

    fn padt_sent(&self) -> bool {
        self.w().l2_sends.iter().any(|req| discovery_code(&js::text(&req["payload"])) == CODE_PADT)
    }

    /// Whether the client sent a control packet with this code and identifier.
    fn sent_control(&self, protocol: u64, code: u64, identifier: u64) -> bool {
        let w = self.w();
        w.l2_sends.iter().chain(w.l2_exchanges.iter()).any(|req| {
            let payload = js::text(&req["payload"]);
            if js::text(&req["ethertype"]) != SESS || payload.is_empty() {
                return false;
            }
            let Ok(parsed) = parse_session_frame(&json!({"payload_hex": payload})) else { return false };
            if parsed.protocol != protocol {
                return false;
            }
            let cp = parse_cp(&parsed.payload);
            cp.code == code && cp.identifier == identifier
        })
    }

    /// timeout_ms of the exchange that sent this control packet.
    fn exchange_timeout(&self, protocol: u64, code: u64, identifier: u64) -> Option<f64> {
        let w = self.w();
        w.l2_exchanges.iter().find_map(|req| {
            let payload = js::text(&req["payload"]);
            let parsed = parse_session_frame(&json!({"payload_hex": payload})).ok()?;
            let cp = parse_cp(&parsed.payload);
            (js::text(&req["ethertype"]) == SESS && parsed.protocol == protocol && cp.code == code && cp.identifier == identifier)
                .then(|| js::number(&req["timeout_ms"]))
        })
    }

    fn polls_since_client_ipcp_ack(&self) -> usize {
        let w = self.w();
        w.l2_recvs.len() - w.recvs_at_client_ipcp_ack
    }

    /// What the tunnel counted for its session: control frames,
    /// Terminate-Requests and PADTs from the AC.
    fn set_session_events(&self, control: u64, terminate: u64, padt: u64) {
        self.w().map_values.insert("pppoe_tunnel/pppoe_session_events/00000000".to_string(), format!("{}{}{}", u64le(control), u64le(terminate), u64le(padt)));
    }

    fn session_events(&self) -> (u64, u64, u64) {
        let hex = self.w().map_values.get("pppoe_tunnel/pppoe_session_events/00000000").cloned().unwrap_or_default();
        let at = |i: usize| hex.get(i * 16..i * 16 + 16).map(|part| u64::from_le_bytes(hex_to_bytes(part).try_into().unwrap_or([0; 8]))).unwrap_or(0);
        (at(0), at(1), at(2))
    }

    fn padts_sent(&self) -> usize {
        self.w().l2_sends.iter().filter(|req| discovery_code(&js::text(&req["payload"])) == CODE_PADT).count()
    }

    /// The magic numbers of the LCP Echo-Requests the client sent.
    fn lcp_echo_requests(&self) -> Vec<String> {
        let w = self.w();
        w.l2_sends
            .iter()
            .chain(w.l2_exchanges.iter())
            .filter_map(|req| {
                let payload = js::text(&req["payload"]);
                if js::text(&req["ethertype"]) != SESS || payload.is_empty() {
                    return None;
                }
                let parsed = parse_session_frame(&json!({"payload_hex": payload})).ok()?;
                let cp = parse_cp(&parsed.payload);
                (parsed.protocol == PPP_LCP && cp.code == 9).then(|| cp.data_hex.clone())
            })
            .collect()
    }

    /// Fires the worker's keepalive timer, then hands what it posted to
    /// the host (onWake). Returns how many posts there were.
    fn local_tick(&mut self) -> usize {
        if let Err(err) = self.h.fire_local_timer("lcp_echo") {
            panic!("worker lcp_echo failed: {err}");
        }
        self.h.deliver_posts().unwrap_or_else(|err| panic!("onWake failed: {err}"))
    }

    fn local_payload(&self) -> Value {
        self.h.fake.local_timer("lcp_echo").unwrap_or_else(|| panic!("worker timer lcp_echo is not set"))["payload"].clone()
    }

    /// A session that is up, with its WAN link, as a dial leaves them.
    fn seed_up_session(&self, link: Value) {
        self.set("sessions", "last", json!({"phase": "session_probe", "session_id": SESSION_ID, "ac_mac": AC_MAC, "lcp_ready": true}));
        self.set(
            "wan_links",
            "default",
            js::merge(&json!({"wan_id": "default", "driver": "pppoe", "driver_plugin": "pppoe_client", "state": "up", "usable": true,
                "session_id": SESSION_ID, "ac_mac": AC_MAC}), &link),
        );
    }
}

fn is_hex(value: &Value, len: usize) -> bool {
    let text = js::text(value);
    text.len() == len && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn u64le(value: u64) -> String {
    bytes_to_hex(&value.to_le_bytes())
}

fn texts(value: &Value) -> Vec<String> {
    js::array(value).iter().map(js::text).collect()
}

fn dhcpv6_payload(extra: Value) -> Value {
    js::merge(
        &json!({
            "interface": "eth0", "username": "user", "password": "pass", "auth": "pap", "timeout_ms": 50, "control_ack_timeout_ms": 10,
            "control_idle_timeout_ms": 1, "max_frames": 4, "negotiate_ipv4": true, "negotiate_ipv6": true, "ipv6_iid": "0011223344556677",
            "request_ipv6_address": true, "request_pd": true, "dhcpv6_timeout_ms": 8000, "ipv6_ra_timeout_ms": 8000, "dhcpv6_settle_ms": 0,
            "keepalive_interval_ms": 0, "auto_redial": true, "send_padt": false, "post_session_control_ms": 0, "local_interface": "veerlocal0",
            "prepare_interfaces": true, "prepare_local_mtu": true, "prepare_wan_mtu": false, "prepare_offloads": true,
            "wan_core_sync": true, "wan_core_apply": true,
        }),
        &extra,
    )
}

fn ipv4_dial(extra: Value) -> Value {
    js::merge(
        &json!({
            "interface": "eth0", "auth": "none", "timeout_ms": 50, "control_ack_timeout_ms": 10, "control_idle_timeout_ms": 1, "max_frames": 4,
            "negotiate_ipv4": true, "negotiate_ipv6": false, "send_padt": false, "keepalive_interval_ms": 0, "auto_redial": false,
            "install_tunnel": false, "local_interface": "veerlocal0", "pipeline_interface": PIPELINE, "wan_core_sync": false,
        }),
        &extra,
    )
}

fn plain_dial(extra: Value) -> Value {
    js::merge(
        &json!({
            "interface": "eth0", "timeout_ms": 50, "control_ack_timeout_ms": 10, "control_idle_timeout_ms": 1, "max_frames": 4,
            "negotiate_ipv4": false, "negotiate_ipv6": false, "send_padt": false, "wan_core_sync": false,
        }),
        &extra,
    )
}

fn ipv4_tunnel_probe() -> Value {
    json!({
        "interface": "eth0", "username": "user", "password": "pass", "auth": "pap", "timeout_ms": 50, "control_ack_timeout_ms": 10,
        "control_idle_timeout_ms": 1, "max_frames": 4, "negotiate_ipv4": true, "negotiate_ipv6": false, "send_padt": false,
        "post_session_control_ms": 0, "local_interface": "veerlocal0", "pipeline_interface": PIPELINE, "wan_core_sync": false,
    })
}

/// An lcp_echo timer payload for a session that is up.
fn echo_payload(extra: Value) -> Value {
    js::merge(
        &json!({
            "profile_key": "default", "interface": "eth0", "auth": "none", "timeout_ms": 20, "control_ack_timeout_ms": 10,
            "control_idle_timeout_ms": 1, "max_frames": 4, "negotiate_ipv4": false, "negotiate_ipv6": false, "request_pd": false,
            "keepalive_interval_ms": 1000, "session_id": SESSION_ID, "ac_mac": AC_MAC, "wan_core_sync": false,
        }),
        &extra,
    )
}

fn manifest() -> Value {
    serde_json::from_str(&std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json")).unwrap()).unwrap()
}

// ------------------------------------------------------------ registration

#[test]
fn registration_declares_the_tc_tunnel_and_actions() {
    let manifest = manifest();
    let register = &manifest["control"]["register"];
    let capabilities = texts(&register["capabilities"]);
    assert!(capabilities.iter().any(|item| item == "pppoe"), "pppoe capability should be registered");
    assert!(!capabilities.iter().any(|item| item == "xdp"), "PPPoE should not advertise the removed XDP receive path");
    assert!(js::array(&register["pipeline_nodes"]).iter().any(|item| item["id"] == "pppoe0"), "pppoe0 should be a logical pipeline node");
    let objects = js::array(&register["ebpf_objects"]);
    assert_eq!(objects.len(), 2, "one base and one kfuncs build of the tunnel");
    for object in &objects {
        assert_eq!(object["id"], "pppoe_tunnel");
        let programs = js::array(&object["programs"]);
        assert_eq!(programs.len(), 1, "PPPoE should register only the TC tunnel program");
        assert!(programs[0]["id"] == "tc_tunnel" && programs[0]["type"] == "tc");
    }
    let hooks = js::array(&register["pipeline_attach"]);
    let attach = |id: &str| hooks.iter().find(|hook| hook["id"] == id).map(|hook| js::text(&hook["attach"]));
    assert_eq!(attach("pppoe-ingress").as_deref(), Some("ingress"), "physical ingress hook should be registered");
    assert_eq!(attach("pppoe-egress").as_deref(), Some("ingress"), "segmented pipeline ingress hook should be registered");
    assert_eq!(attach("pppoe-local-egress").as_deref(), Some("egress"), "the direct helper hook runs on egress");
    for hook in &hooks {
        assert_eq!(hook["binding_required"], true, "{} must not run as a global hook before its binding exists", hook["id"]);
        assert_ne!(hook["engine"], "xdp", "PPPoE should not register an XDP hook");
    }
    let actions = js::array(&register["actions"]);
    assert!(actions.iter().any(|item| item["id"] == "traffic_probe"), "traffic_probe action should be registered");
    assert!(actions.iter().any(|item| item["id"] == "traffic_stats" && item["runtime_update"] == "runtime_query"));
    assert_eq!(register["ui"]["page"], "pppoe", "ui page should be registered");
}

#[test]
fn upgrade_lifecycle_checks_the_state_schema() {
    let mut t = T::new(auth("none"));
    match t.h.run(MsgKind::UpgradeSnapshot, "onUpgradeSnapshot", json!({"kind": "upgrade_snapshot"})).unwrap() {
        Outcome::Value(snapshot) => assert_eq!(snapshot["schema_version"].as_u64(), Some(1), "schema_version must be a number"),
        _ => panic!("onUpgradeSnapshot must return the state"),
    }
    t.h.run(MsgKind::UpgradeRestore, "onUpgradeRestore", json!({"upgrade": {"state": {"schema_version": 1}}})).unwrap();
    let err = match t.h.run(MsgKind::UpgradeRestore, "onUpgradeRestore", json!({"upgrade": {"state": {"schema_version": "1"}}})) {
        Err(err) => err.to_string(),
        Ok(_) => panic!("a string schema version must be refused"),
    };
    assert!(err.contains("unsupported PPPoE upgrade state schema"), "{err}");
}

// ------------------------------------------------------------ identity and reconcile

#[test]
fn raw_l2_random_identity_and_cleanup() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("chap") });
    let payload = json!({
        "profile_key": "secondary", "interface": "eth0", "mac_mode": "random", "wan_src_mac": "02:00:00:00:00:fe", "username": "chap-user",
        "password": "chap-pass", "auth": "chap", "timeout_ms": 50, "control_ack_timeout_ms": 10, "control_idle_timeout_ms": 1, "max_frames": 4,
        "negotiate_ipv4": false, "negotiate_ipv6": false, "request_pd": false, "send_padt": false, "keepalive_interval_ms": 1000,
        "install_tunnel": true, "local_interface": "veerlocal0", "pipeline_interface": PIPELINE, "prepare_interfaces": true,
        "prepare_offloads": true, "wan_core_sync": false,
    });
    t.run("dial", payload.clone());
    let managed = t.data("l2_identities", "secondary");
    let mac = js::text(&managed["mac_address"]);
    assert_eq!(managed["interface"], "eth0");
    assert_eq!(managed["custom_mac"], true);
    assert_eq!(managed["promisc_enabled_by_plugin"], true);
    assert!(mac.starts_with("02:"), "random raw-L2 MAC should be locally administered unicast: {mac}");
    assert!(t.net_call("setPromiscuous:eth0:true"), "custom MAC should enable promiscuous mode without creating a netdev");
    let session = t.data("sessions", "last");
    assert_eq!(session["tunnel_installed"], true);
    assert_eq!(session["tunnel"]["wan_interface"], "eth0");
    assert_eq!(session["tunnel"]["local_interface"], "veerlocal0");
    assert_eq!(session["tunnel"]["wan_src_mac"], mac.as_str(), "TC encapsulation should replace a stale WAN source MAC with the raw-L2 identity");
    assert_eq!(texts(&t.data("hook_bindings", "pppoe-ingress")["interfaces"]), ["eth0"]);
    assert_eq!(texts(&t.data("hook_bindings", "pppoe-egress")["interfaces"]), [PIPELINE]);
    assert_eq!(t.data("hook_bindings", "pppoe-egress")["output_interface"], "eth0", "the host paces device limits by the physical port");
    assert!(
        t.w().l2_exchanges.iter().any(|item| item["src_mac"] == mac.as_str() && item["recv_dst_mac"] == mac.as_str()),
        "raw-L2 requests must send and receive with the selected MAC"
    );
    assert!(!t.w().net_calls.iter().any(|item| item.starts_with("ensure") || item.starts_with("delete:")));

    let timer = t.timer_payload("lcp_echo");
    assert_eq!(timer["interface"], "eth0");
    assert_eq!(timer["wan_interface"], "eth0");
    assert_eq!(timer["prepare_wan_offloads"], false);
    t.timer("lcp_echo", timer);
    assert_eq!(t.data("l2_identities", "secondary")["mac_address"], mac.as_str(), "keepalive must reuse the random MAC");

    t.run("disconnect", payload);
    assert!(t.net_call("setPromiscuous:eth0:false"), "disconnect should restore plugin-owned promiscuous mode");
    assert!(!t.has("l2_identities", "secondary"), "disconnect should release the raw-L2 identity");
}

#[test]
fn reconcile_restores_only_active_control_state() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.set("profiles", "default", json!({"interface": "eth0", "auth": "none", "keepalive_interval_ms": 1000, "keepalive_failure_threshold": 3,
        "auto_redial": true, "install_tunnel": true, "local_interface": "veerlocal0", "pipeline_interface": PIPELINE, "wan_core_sync": false}));
    t.set("sessions", "last", json!({"phase": "session_probe", "profile_key": "default", "session_id": SESSION_ID, "ac_mac": AC_MAC,
        "lcp_ready": true, "padt_sent": false}));
    t.reconcile();
    let resumed = t.h.fake.timer("lcp_echo").expect("reconcile should promptly validate the active persisted session");
    assert_eq!(resumed["kind"], "timeout");
    assert_eq!(resumed["payload"]["session_id"], SESSION_ID);

    t.h.fake.clear_timers();
    t.set("sessions", "last", json!({"phase": "disconnected", "profile_key": "default", "session_id": SESSION_ID, "ac_mac": AC_MAC,
        "lcp_ready": false, "padt_sent": true}));
    t.reconcile();
    assert!(!t.has_timer("lcp_echo") && !t.has_timer("redial_retry"), "manual disconnect must remain down after reconcile");

    t.set("sessions", "last", json!({"phase": "redial_wait", "profile_key": "default", "lcp_ready": false, "redial_next_attempt": 2}));
    t.reconcile();
    assert_eq!(t.timer_payload("redial_retry")["redial_attempt"], 2, "reconcile should resume an interrupted redial sequence");
}

#[test]
fn profile_persistence_fails_before_dialing() {
    let mut t = T::new(Opts { resource_set_error: "profiles", ..auth("none") });
    let err = t.fails("dial", json!({"interface": "eth0", "auth": "none", "negotiate_ipv4": false, "negotiate_ipv6": false, "send_padt": false,
        "keepalive_interval_ms": 1000, "auto_redial": true, "wan_core_sync": false}));
    assert!(err.contains("resource set failed"), "{err}");
    assert_eq!(t.w().l2_exchanges.len(), 0, "profile persistence failure must happen before PADI");
}

#[test]
fn keepalive_redial_preserves_tunnel_preparation() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("traffic_probe", json!({
        "interface": "eth0", "username": "user", "password": "pass", "auth": "pap", "timeout_ms": 50, "control_ack_timeout_ms": 10,
        "control_idle_timeout_ms": 1, "max_frames": 4, "negotiate_ipv4": true, "negotiate_ipv6": false, "send_padt": false,
        "post_session_control_ms": 0, "keepalive_interval_ms": 1000, "auto_redial": true, "local_interface": "veerlocal0",
        "pipeline_interface": PIPELINE, "prepare_interfaces": true, "prepare_local_mtu": true, "prepare_wan_mtu": false,
        "prepare_offloads": false, "allow_unsafe_offloads": true, "sync_hook_bindings": true, "apply_hook_bindings": true,
        "decap_mode": "manual", "wan_core_sync": false,
    }));
    let payload = t.timer_payload("lcp_echo");
    assert_eq!(payload["prepare_interfaces"], true);
    assert_eq!(payload["prepare_local_mtu"], true);
    assert_eq!(payload["prepare_wan_mtu"], false);
    assert_eq!(payload["prepare_offloads"], false);
    assert_eq!(payload["allow_unsafe_offloads"], true);
    assert_eq!(payload["sync_hook_bindings"], true);
    assert_eq!(payload["apply_hook_bindings"], true);
    assert_eq!(payload["decap_mode"], "manual");
}

#[test]
fn required_wan_core_sync_fails_closed() {
    let mut t = T::new(Opts { plugin_resource_error: "wan core apply failed", ..auth("none") });
    let profile = json!({
        "interface": "eth0", "auth": "none", "timeout_ms": 50, "control_ack_timeout_ms": 10, "control_idle_timeout_ms": 1, "max_frames": 4,
        "negotiate_ipv4": false, "negotiate_ipv6": false, "send_padt": false, "post_session_control_ms": 0, "local_interface": "veerlocal0",
        "pipeline_interface": PIPELINE, "wan_core_sync": true, "wan_core_required": true,
    });
    let err = t.fails("traffic_probe", profile.clone());
    assert!(err.contains("required WAN core handoff failed: wan core apply failed"), "{err}");
    let session = t.data("sessions", "last");
    assert_eq!(session["phase"], "handoff_error");
    assert_eq!(session["tunnel_installed"], false);
    let link = t.data("wan_links", "default");
    assert_eq!(link["state"], "down");
    assert_eq!(link["usable"], false);
    assert!(t.tunnel_puts().contains(&zero()), "required WAN core failure should clear the tunnel map");

    // Nothing is left of the session, so the next dial is not told it is up.
    assert_eq!((session["lcp_ready"].clone(), t.padts_sent()), (json!(false), 1));
    assert!(t.fails("dial", profile.clone()).contains("required WAN core handoff failed"));
    assert_eq!(t.padts_sent(), 2);
    t.w().o.plugin_resource_error = "";
    t.run("dial", profile);
    let session = t.data("sessions", "last");
    assert_eq!((session["phase"].clone(), session["lcp_ready"].clone()), (json!("session_probe"), json!(true)));
    assert_eq!((t.data("wan_links", "default")["usable"].clone(), t.padts_sent()), (json!(true), 2));

    // The same for a session that is only tried out, ended already or not.
    for ended in [false, true] {
        let mut t = T::new(Opts { plugin_resource_error: "wan core apply failed", ..auth("none") });
        t.fails("probe_session", js::merge(&redialing_dial(json!({"wan_core_sync": true, "wan_core_required": true})), &json!({"send_padt": ended})));
        assert_eq!(padts_of(&t).len(), 1, "{ended}");
    }
}

// ------------------------------------------------------------ IPv6 and DHCPv6

#[test]
fn pap_ipv6_pd_tunnel() {
    let mut t = T::new(Opts { echo_replies: true, ipcp_dns: true, ..auth("pap") });
    t.run("traffic_probe", json!({
        "interface": "eth0", "username": "user", "password": "pass", "auth": "pap", "timeout_ms": 50, "control_ack_timeout_ms": 10,
        "control_idle_timeout_ms": 1, "max_frames": 4, "negotiate_ipv4": true, "negotiate_ipv6": true, "ipv6_iid": "0011223344556677",
        "request_pd": true, "dhcpv6_timeout_ms": 8000, "ipv6_ra_timeout_ms": 8000, "dhcpv6_settle_ms": 0, "keepalive_interval_ms": 1000,
        "auto_redial": true, "send_padt": false, "post_session_control_ms": 0, "local_interface": "veerlocal0", "prepare_interfaces": true,
        "prepare_local_mtu": true, "prepare_wan_mtu": false, "prepare_offloads": true, "wan_core_sync": true, "wan_core_apply": true,
    }));

    let session = t.data("sessions", "last");
    assert_eq!(session["phase"], "session_probe");
    assert_eq!(session["session_id"], SESSION_ID);
    assert!(is_hex(&session["lcp_magic"], 8));
    assert_eq!(session["lcp_ack"], true);
    assert_eq!(session["username"], "user", "whose session it is");
    assert_eq!(session["auth_sent"], true);
    assert_eq!(session["auth_method"], "pap");
    assert_eq!(session["auth_ok"], true);
    assert_eq!(session["ipcp"]["phase"], "configure_ack");
    assert_eq!(session["ipcp"]["address"], "198.51.100.10");
    assert_eq!(texts(&session["ipcp"]["dns_servers"]), ["223.5.5.5", "1.1.1.1"]);
    assert_eq!(session["ipv6cp"]["phase"], "configure_ack");
    assert_eq!(session["ipv6cp"]["up"], true);
    assert_eq!(session["ipv6_ra"]["phase"], "router_advertisement");
    assert_eq!(session["ipv6_ra"]["address"], "2001:db8:cafe:1:11:2233:4455:6677");
    assert_eq!(session["ipv6_ra"]["router"], "fe80::2");
    assert_eq!(session["dhcpv6_pd"]["phase"], "reply");
    assert_eq!(session["dhcpv6_pd"]["address"], "2001:db8:abcd::10");
    assert_eq!(session["dhcpv6_pd"]["prefix"], "2001:db8:1234::/56");
    assert_eq!(texts(&session["dhcpv6_pd"]["dns_servers"]), ["2001:4860:4860::8888", "2400:3200::1"]);
    assert_eq!(
        texts(&t.data("wan_links", "default")["dns_servers"]),
        ["223.5.5.5", "1.1.1.1", "2001:4860:4860::8888", "2400:3200::1"]
    );
    assert_eq!(session["tunnel_installed"], true);
    assert_eq!(session["tunnel"]["mode"], "segmented_veth");
    assert_eq!(session["tunnel"]["pipeline_interface"], PIPELINE);
    assert_eq!(session["tunnel"]["decap_mode"], "auto");

    let put = t.tunnel_puts().into_iter().find(|value| *value != zero()).expect("traffic_probe should install a non-zero tunnel config");
    assert_eq!(put.len(), 104, "tunnel config map value must stay ABI-sized");
    assert_eq!(&put[16..24], "66000000", "pipeline ifindex should be encoded after local ifindex");
    assert_eq!(&put[36..40], "0000", "default tunnel config should prefer automatic decapsulation");
    assert_eq!(&put[40..44], "ac05", "IPv4 TCP MSS clamp should default to 1452 for PPPoE MRU 1492");
    let record = t.record("tunnel_configs", "active");
    assert_eq!(record["enabled"], true, "traffic_probe should persist active tunnel config");
    assert_eq!(record["data"]["value_hex"], put.as_str(), "persisted tunnel config should match applied map value");
    assert!(is_hex(&record["data"]["lcp_magic"], 8), "active tunnel config should retain the negotiated LCP magic");
    assert_eq!(&put[96..], js::text(&record["data"]["lcp_magic"]), "eBPF tunnel config should include the local LCP magic");
    assert!(t.has_timer("tunnel_repair"), "active tunnel config should arm repair timer");
    assert!(t.has_timer("lcp_echo"), "traffic_probe should arm keepalive when requested");
    assert!(
        !t.w().net_calls.iter().any(|item| item.starts_with("setMTU:veerlocal0:")
            || item.starts_with("setGSO:veerlocal0:")
            || item.starts_with("setOffloads:veerlocal0:")
            || item.starts_with(&format!("setOffloads:{PIPELINE}:"))),
        "PPPoE must not modify WAN Core-owned handoff interfaces directly: {:?}",
        t.w().net_calls
    );
    assert!(
        t.w().l2_exchanges.iter().all(|item| !js::truthy(&item["timeout_ms"]) || js::number(&item["timeout_ms"]) <= 5000.0),
        "long IPv6 deadlines must use bounded L2 receive windows"
    );

    assert_eq!(texts(&t.data("hook_bindings", "pppoe-ingress")["interfaces"]), ["eth0"]);
    assert_eq!(texts(&t.data("hook_bindings", "pppoe-egress")["interfaces"]), [PIPELINE]);
    let prepare = t
        .w()
        .plugin_action_calls
        .iter()
        .find(|item| item["plugin"] == "wan_core" && item["action"] == "prepare_handoff")
        .cloned()
        .expect("WAN Core handoff should be prepared before dialing");
    let preparation = &prepare["payload"]["interface_preparation"];
    assert_eq!(preparation["local_gso"], json!({"max_size": 1492, "max_segs": 1}));
    assert_eq!(preparation["local_offloads"], json!({"tx": true, "sg": false, "tso": false, "gso": false}));
    assert_eq!(preparation["pipeline_offloads"], json!({"gro": false, "lro": false}));
    let sync = t.plugin_record("wan_core/sessions/default").expect("wan_core session handoff should be written through plugin.resource");
    assert_eq!(sync["data"]["driver"], "pppoe");
    assert_eq!(sync["data"]["usable"], true);
    assert_eq!(sync["data"]["ipv6"], "2001:db8:abcd::10");
}

fn edit_lease(t: &T, renew: f64, rebind: f64, expires: f64) -> Value {
    let mut session = t.data("sessions", "last");
    session["dhcpv6_pd"]["renew_at_ms"] = at(renew);
    session["dhcpv6_pd"]["rebind_at_ms"] = at(rebind);
    session["dhcpv6_pd"]["expires_at_ms"] = at(expires);
    session
}

#[test]
fn dhcpv6_renew_rebind_and_recovery() {
    let mut t = T::new(Opts { echo_replies: true, ipcp_dns: true, ..auth("pap") });
    t.run("traffic_probe", dhcpv6_payload(json!({})));

    let session = t.data("sessions", "last");
    assert_eq!(session["dhcpv6_pd"]["renew_seconds"], 1800);
    assert_eq!(session["dhcpv6_pd"]["rebind_seconds"], 2880);
    assert_eq!(session["dhcpv6_pd"]["valid_seconds"], 7200);
    assert!(t.has_timer("dhcpv6_lease"), "active DHCPv6 binding should arm a lease timer");
    assert!(t.w().dhcpv6.iter().all(|message| !has_option(message, 20)), "client must not advertise Reconfigure Accept");

    let session = edit_lease(&t, -1.0, 60000.0, 120000.0);
    t.set("sessions", "last", session);
    t.refire("dhcpv6_lease");
    let session = t.data("sessions", "last");
    assert_eq!(t.w().dhcpv6.last().unwrap().message_type, 5);
    assert_eq!(session["dhcpv6_pd"]["phase"], "renew_reply");
    assert_eq!(session["dhcpv6_pd"]["renew_attempts"], 0);
    assert!(t.has_timer("dhcpv6_lease"));

    let session = edit_lease(&t, -2000.0, -1.0, 120000.0);
    t.set("sessions", "last", session);
    t.refire("dhcpv6_lease");
    let session = t.data("sessions", "last");
    {
        let w = t.w();
        let rebind = w.dhcpv6.last().unwrap();
        assert_eq!(rebind.message_type, 6);
        assert!(!has_option(rebind, 2), "Rebind must omit Server Identifier");
    }
    assert_eq!(session["dhcpv6_pd"]["phase"], "rebind_reply");

    t.w().o.dhcpv6_timeout_types = vec![5];
    let session = edit_lease(&t, -1.0, 60000.0, 120000.0);
    let retained = session["dhcpv6_pd"]["prefix"].clone();
    t.set("sessions", "last", session);
    t.refire("dhcpv6_lease");
    let session = t.data("sessions", "last");
    assert_eq!(session["dhcpv6_pd"]["phase"], "renew_retry");
    assert_eq!(session["dhcpv6_pd"]["prefix"], retained, "Renew timeout must retain a still-valid binding");
    assert!(js::number(&session["dhcpv6_pd"]["next_retry_at_ms"]) > now());
    assert!(t.has_timer("dhcpv6_lease"));

    t.w().o.dhcpv6_timeout_types = vec![1];
    let mut session = session;
    session["dhcpv6_pd"]["expires_at_ms"] = at(-1.0);
    session["dhcpv6_pd"]["next_retry_at_ms"] = json!(0);
    t.set("sessions", "last", session);
    t.refire("dhcpv6_lease");
    let session = t.data("sessions", "last");
    assert_eq!(session["dhcpv6_pd"]["phase"], "reacquire_retry");
    assert_eq!(session["dhcpv6_pd"]["prefix"], "", "expired delegated prefix must fail closed");
    assert_eq!(t.data("wan_links", "default")["pd_prefix"], "");

    t.w().o.dhcpv6_timeout_types = vec![];
    let mut session = session;
    session["dhcpv6_pd"]["next_retry_at_ms"] = at(-1.0);
    t.set("sessions", "last", session);
    t.refire("dhcpv6_lease");
    let session = t.data("sessions", "last");
    assert_eq!(session["dhcpv6_pd"]["phase"], "reply");
    assert_eq!(session["dhcpv6_pd"]["prefix"], "2001:db8:1234::/56");
    assert_eq!(session["dhcpv6_pd"]["reacquire_attempts"], 0);
}

#[test]
fn a_failed_tunnel_install_clears_the_tunnel_config_even_when_the_padt_fails() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.w().missing_link = "veerlocal0".to_string();
    t.w().padt_send_error = "network is down".to_string();
    t.h.fake.clear_calls();
    let err = t.fails("probe_session", json!({
        "interface": "eth0", "username": "user", "password": "pass", "auth": "pap", "timeout_ms": 50, "control_ack_timeout_ms": 10,
        "control_idle_timeout_ms": 1, "max_frames": 4, "negotiate_ipv4": false, "negotiate_ipv6": false, "request_pd": false,
        "install_tunnel": true, "send_padt": false, "local_interface": "veerlocal0", "pipeline_interface": PIPELINE, "wan_core_sync": false,
    }));
    assert!(err.contains("link not found"), "the install error comes first: {err}");
    assert!(err.contains("network is down"), "the failed PADT is reported: {err}");
    let cleared = t.h.fake.calls_to("resources.delete").iter().any(|args| js::text(&args[0]) == "tunnel_configs");
    assert!(cleared, "the tunnel config must be cleared although the PADT failed");
}

#[test]
fn delegated_prefixes_carry_when_they_stop_being_preferred_and_valid() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    let before = now();
    t.run("traffic_probe", dhcpv6_payload(json!({})));
    let after = now();
    let session = t.data("sessions", "last");
    let acquired = js::number(&session["dhcpv6_pd"]["lease_acquired_ms"]);
    assert!(acquired >= before.floor() && acquired <= after.ceil(), "acquired {acquired} outside {before}..{after}");
    let published = js::array(&t.data("wan_links", "default")["pd_prefixes"]);
    assert_eq!(published.len(), 1);
    let prefix = &published[0];
    assert_eq!(prefix["prefix"], "2001:db8:1234::/56");
    assert_eq!(js::number(&prefix["preferred_until_ms"]), acquired + 3_600_000.0);
    assert_eq!(js::number(&prefix["valid_until_ms"]), acquired + 7_200_000.0);
    let address = &js::array(&session["dhcpv6_pd"]["addresses"])[0];
    assert_eq!(js::number(&address["valid_until_ms"]), acquired + 7_200_000.0);

    // An infinite lifetime has no deadline, and a zero one ends at once.
    let stamped = stamp_dhcpv6_lease(
        json!({"prefixes": [{"prefix": "2001:db8:1::/56", "preferred_lifetime": 0, "valid_lifetime": 4294967295u32}, {"prefix": "2001:db8:2::/56"}]}),
        1_000_000.0,
    );
    assert_eq!(js::number(&stamped["prefixes"][0]["preferred_until_ms"]), 1_000_000.0);
    assert_eq!(js::number(&stamped["prefixes"][0]["valid_until_ms"]), 0.0);
    assert_eq!(js::number(&stamped["prefixes"][1]["valid_until_ms"]), 0.0);
}

#[test]
fn dhcpv6_partial_ia_na_status_keeps_the_pd_lease() {
    let mut t = T::new(Opts { echo_replies: true, dhcpv6_no_address: true, ..auth("pap") });
    t.run("traffic_probe", dhcpv6_payload(json!({})));
    let session = t.data("sessions", "last");
    let pd = &session["dhcpv6_pd"];
    assert_eq!(pd["phase"], "reply");
    assert_eq!(pd["address"], "");
    assert_eq!(pd["prefix"], "2001:db8:1234::/56");
    assert_eq!(pd["partial_binding"], true);
    assert_eq!(texts(&pd["partial_ias"]), ["ia_na"]);
    assert!(js::text(&pd["partial_reason"]).contains("NOADDRS-AVAIL"));
    assert_eq!(pd["ia_na_hex"], "", "failed IA_NA must not enter Renew");
    assert_eq!(pd["renew_seconds"], 1800);
    assert!(t.has_timer("dhcpv6_lease"), "a valid IA_PD must retain lease maintenance");
    {
        let w = t.w();
        let request = w.dhcpv6.iter().find(|message| message.message_type == 3).expect("partial Advertise must proceed to Request");
        assert!(!has_option(request, 3), "Request must not echo a failed IA_NA status");
    }

    let session = edit_lease(&t, -1.0, 60000.0, 120000.0);
    t.set("sessions", "last", session);
    t.refire("dhcpv6_lease");
    let session = t.data("sessions", "last");
    assert_eq!(session["dhcpv6_pd"]["phase"], "renew_reply");
    assert_eq!(session["dhcpv6_pd"]["prefix"], "2001:db8:1234::/56");
    assert!(t.has_timer("dhcpv6_lease"));
}

/// Fires the lease timer with the renewal `renew` ms, the rebind `rebind`
/// ms and the end `expires` ms from now.
fn lease_timer(t: &mut T, renew: f64, rebind: f64, expires: f64) -> Value {
    let mut session = edit_lease(t, renew, rebind, expires);
    session["dhcpv6_pd"]["next_retry_at_ms"] = json!(0);
    t.set("sessions", "last", session);
    t.refire("dhcpv6_lease");
    assert!(t.has_timer("dhcpv6_lease"), "the lease is looked after further on");
    t.data("sessions", "last")["dhcpv6_pd"].clone()
}

const RENEW: (f64, f64, f64) = (-1.0, 60000.0, 120000.0);
const EXPIRED: (f64, f64, f64) = (-3000.0, -2000.0, -1.0);

fn pd_prefix(t: &T) -> Value {
    t.data("wan_links", "default")["pd_prefix"].clone()
}

/// A line that has only a prefix or only an address from the start is
/// renewed like any other, for as long as the session lives.
#[test]
fn a_lease_without_a_kind_the_provider_never_gave_is_renewed() {
    let kinds = [("an address without a word", Opts { omit_iana: true, ..auth("pap") }), ("no prefix", Opts { dhcpv6_no_prefix: vec![2, 7], ..auth("pap") })];
    for (name, opts) in kinds {
        let mut t = T::new(Opts { echo_replies: true, ..opts });
        t.run("traffic_probe", dhcpv6_payload(json!({})));
        let first = t.data("sessions", "last")["dhcpv6_pd"].clone();
        assert_eq!(first["partial_binding"], true, "{name}: {first}");
        for (what, (renew, rebind, expires), phase) in [("renew", RENEW, "renew_reply"), ("rebind", (-2000.0, -1.0, 120000.0), "rebind_reply"), ("reacquire", EXPIRED, "reply")] {
            let lease = lease_timer(&mut t, renew, rebind, expires);
            assert_eq!(lease["phase"], phase, "{name}, {what}: {lease}");
            assert_eq!((&lease["prefix"], &lease["address"], &lease["partial_ias"]), (&first["prefix"], &first["address"], &first["partial_ias"]), "{name}, {what}");
            assert!(js::number(&lease["expires_at_ms"]) > now() + 7_000_000.0, "{name}, {what}");
        }
        assert_eq!(pd_prefix(&t), first["prefix"], "{name}");
        // The provider has prefixes again.
        if name == "no prefix" {
            t.w().o.dhcpv6_no_prefix.clear();
            let lease = lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2);
            assert_eq!((&lease["prefix"], &lease["partial_ias"]), (&json!("2001:db8:1234::/56"), &json!([])));
            assert_eq!(pd_prefix(&t), "2001:db8:1234::/56");
        }
    }
}

/// An answer without the prefix the line had does not take its place: it
/// would be renewed without one for the rest of the session.
#[test]
fn a_prefix_the_line_had_is_asked_for_until_it_is_back() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("traffic_probe", dhcpv6_payload(json!({})));
    t.w().o.dhcpv6_no_prefix = vec![2, 7];
    let lease = lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2);
    assert_eq!((&lease["phase"], &lease["prefix"]), (&json!("renew_retry"), &json!("2001:db8:1234::/56")), "what is leased stays leased");
    for _ in 0..2 {
        let lease = lease_timer(&mut t, EXPIRED.0, EXPIRED.1, EXPIRED.2);
        assert_eq!((&lease["phase"], &lease["prefix"]), (&json!("reacquire_retry"), &json!("")));
    }
    t.w().o.dhcpv6_no_prefix.clear();
    assert_eq!(lease_timer(&mut t, 0.0, 0.0, 0.0)["prefix"], "2001:db8:1234::/56");
    // An address is not worth the prefix.
    t.w().o.dhcpv6_no_address = true;
    let lease = lease_timer(&mut t, EXPIRED.0, EXPIRED.1, EXPIRED.2);
    assert_eq!((&lease["phase"], &lease["prefix"], &lease["address"]), (&json!("reply"), &json!("2001:db8:1234::/56"), &json!("")));
}

/// A provider renumbers a line: the old prefix comes with no lifetime left.
#[test]
fn a_withdrawn_prefix_is_given_up_at_once() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("traffic_probe", dhcpv6_payload(json!({})));
    t.w().o.dhcpv6_prefix_withdrawn = true;
    t.w().o.dhcpv6_new_prefix = true;
    let lease = lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2);
    assert_eq!((&lease["phase"], &lease["prefix"], js::array(&lease["prefixes"]).len()), (&json!("renew_reply"), &json!("2001:db8:5678::/56"), 1));
    assert_eq!(lease["valid_seconds"], 7200, "the old prefix does not count");
    assert_eq!(pd_prefix(&t), "2001:db8:5678::/56");

    // Or there is no other one yet: the address, renewed by the same answer,
    // stays, and a prefix is asked for again soon.
    let address = t.data("wan_links", "default")["ipv6"].clone();
    assert_ne!(address, "");
    t.w().o.dhcpv6_new_prefix = false;
    let lease = lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2);
    assert_eq!((&lease["phase"], &lease["prefix"], &lease["address"]), (&json!("renew_reply"), &json!(""), &json!("2001:db8:abcd::10")), "{lease}");
    assert_eq!((pd_prefix(&t), t.data("wan_links", "default")["ipv6"].clone()), (json!(""), address));
    assert!(t.h.fake.timer("dhcpv6_lease").unwrap()["delay_ms"].as_f64().unwrap() <= 10_000.0);
    t.w().o.dhcpv6_prefix_withdrawn = false;
    assert_eq!(lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2)["phase"], "renew_reply");
    assert_eq!(pd_prefix(&t), "2001:db8:1234::/56");

    // With nothing left of the lease a new one is asked for.
    t.w().o.dhcpv6_prefix_withdrawn = true;
    t.w().o.dhcpv6_address_withdrawn = true;
    let lease = lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2);
    assert_eq!((&lease["phase"], &lease["prefix"], &lease["address"]), (&json!("reacquire_retry"), &json!(""), &json!("")), "{lease}");
    assert_eq!(pd_prefix(&t), "");
    assert!(t.h.fake.timer("dhcpv6_lease").unwrap()["delay_ms"].as_f64().unwrap() <= 5000.0);
    t.w().o.dhcpv6_prefix_withdrawn = false;
    t.w().o.dhcpv6_address_withdrawn = false;
    assert_eq!(lease_timer(&mut t, 0.0, 0.0, 0.0)["phase"], "reply");
    assert_eq!(pd_prefix(&t), "2001:db8:1234::/56");

    // Without its address a line keeps the prefix.
    t.w().o.dhcpv6_address_withdrawn = true;
    let lease = lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2);
    assert_eq!((&lease["phase"], &lease["prefix"], &lease["address"]), (&json!("renew_reply"), &json!("2001:db8:1234::/56"), &json!("")));
}

/// However long it takes the provider to have another prefix, and whether it
/// names the old one again, has none or says nothing of it in between.
#[test]
fn a_prefix_that_was_taken_back_is_asked_for_until_there_is_another() {
    type Change = fn(&mut Opts);
    let answers: [(&str, Change); 2] = [
        ("the old one, taken back", |_| {}),
        ("none", |o| {
            o.dhcpv6_prefix_withdrawn = false;
            o.dhcpv6_no_prefix = vec![2, 7];
        }),
    ];
    for (name, answer) in answers {
        // The address by itself would be renewed much later, or never.
        for lifetime in [7200, u32::MAX as u64] {
            let what = format!("{name}, {lifetime}");
            let mut t = T::new(Opts { echo_replies: true, dhcpv6_address_lifetime: Some(lifetime), ..auth("pap") });
            t.run("traffic_probe", dhcpv6_payload(json!({})));
            t.w().o.dhcpv6_prefix_withdrawn = true;
            lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2);
            let delay = |t: &T| t.h.fake.timer("dhcpv6_lease").unwrap()["delay_ms"].as_f64().unwrap();
            let mut last = delay(&t);
            assert!((1900.0..=2000.0).contains(&last), "{what}: {last}");
            answer(&mut t.w().o);
            for round in 0..9 {
                let mut session = t.data("sessions", "last");
                session["dhcpv6_pd"]["renew_at_ms"] = at(-1.0);
                t.set("sessions", "last", session);
                t.refire("dhcpv6_lease");
                let lease = t.data("sessions", "last")["dhcpv6_pd"].clone();
                assert_eq!((&lease["phase"], &lease["address"], &lease["prefix"]), (&json!("renew_reply"), &json!("2001:db8:abcd::10"), &json!("")), "{what}, {round}");
                let next = delay(&t);
                assert!(next <= 300_000.0 && (next > last * 1.8 || next > 250_000.0), "{what}, {round}: {last} then {next}");
                last = next;
            }
            // Nobody answers for a while; that changes nothing.
            t.w().o.dhcpv6_timeout_types = vec![5];
            lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2);
            t.w().o.dhcpv6_timeout_types.clear();
            t.w().o.dhcpv6_prefix_withdrawn = false;
            t.w().o.dhcpv6_no_prefix.clear();
            let lease = lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2);
            assert_eq!(pd_prefix(&t), "2001:db8:1234::/56", "{what}");
            assert_eq!(lease["prefix_attempts"], Value::Null, "{what}");
            assert!(delay(&t) > 1_700_000.0, "{what}: the usual renewal");
        }
    }
}

/// A server that makes no new binding in a renewal says so, and is asked for
/// one with a Request: after it took the prefix back, and for a line that
/// never had one.
#[test]
fn a_prefix_the_server_has_no_binding_for_is_requested() {
    for never_had_one in [false, true] {
        let mut o = Opts { echo_replies: true, dhcpv6_binds_on_request: true, ..auth("pap") };
        if never_had_one {
            o.dhcpv6_no_prefix = vec![2, 7];
        }
        let mut t = T::new(o);
        t.run("traffic_probe", dhcpv6_payload(json!({})));
        if !never_had_one {
            t.w().o.dhcpv6_prefix_withdrawn = true;
            lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2);
            t.w().o.dhcpv6_prefix_withdrawn = false;
        }
        t.w().o.dhcpv6_no_prefix.clear();
        let lease = lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2);
        assert_eq!((&lease["address"], &lease["prefix"]), (&json!("2001:db8:abcd::10"), &json!("")), "{never_had_one}");
        let delay = t.h.fake.timer("dhcpv6_lease").unwrap()["delay_ms"].as_f64().unwrap();
        assert!(delay <= 4000.0, "{never_had_one}: {delay}");
        let lease = lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2);
        assert_eq!((&lease["address"], pd_prefix(&t)), (&json!("2001:db8:abcd::10"), json!("2001:db8:1234::/56")), "{never_had_one}");
        let sent: Vec<u64> = t.w().dhcpv6.iter().map(|dhcp| dhcp.message_type).collect();
        assert_eq!(sent[sent.len() - 2..], [5, 3], "{never_had_one}");
        // What is bound is renewed.
        lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2);
        assert_eq!(t.w().dhcpv6.last().unwrap().message_type, 5, "{never_had_one}");
        assert_eq!(pd_prefix(&t), "2001:db8:1234::/56", "{never_had_one}");
    }
}

/// The time to ask for the prefix again may pass while nothing runs, and
/// that is the only deadline of an address that never ends.
#[test]
fn a_renewal_that_was_due_during_a_restart_is_made_up_for() {
    let mut t = T::new(Opts { echo_replies: true, dhcpv6_address_lifetime: Some(u32::MAX as u64), ..auth("pap") });
    t.run("traffic_probe", dhcpv6_payload(json!({})));
    t.w().o.dhcpv6_prefix_withdrawn = true;
    lease_timer(&mut t, RENEW.0, RENEW.1, RENEW.2);
    t.w().o.dhcpv6_prefix_withdrawn = false;
    let mut session = t.data("sessions", "last");
    assert_eq!((&session["dhcpv6_pd"]["rebind_at_ms"], &session["dhcpv6_pd"]["expires_at_ms"]), (&json!(0), &json!(0)));
    session["dhcpv6_pd"]["renew_at_ms"] = at(-5000.0);
    t.set("sessions", "last", session);
    t.h.fake.clear_timers();
    t.reconcile();
    assert!(t.has_timer("dhcpv6_lease"), "the renewal is due");
    t.refire("dhcpv6_lease");
    assert_eq!(pd_prefix(&t), "2001:db8:1234::/56");
}

/// A lease without a deadline that is not for ever, as an older version
/// stored one, is not kept for ever either.
#[test]
fn a_lease_without_a_deadline_is_renewed() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("traffic_probe", dhcpv6_payload(json!({})));
    let mut session = edit_lease(&t, 0.0, 0.0, 0.0);
    for (key, value) in [("renew_at_ms", json!(0)), ("rebind_at_ms", json!(0)), ("expires_at_ms", json!(0)), ("ia_states", json!([{"type": "ia_pd", "valid_lifetime": 0}]))] {
        session["dhcpv6_pd"][key] = value;
    }
    t.set("sessions", "last", session.clone());
    t.h.fake.clear_timers();
    t.reconcile();
    assert!(t.has_timer("dhcpv6_lease"));
    t.refire("dhcpv6_lease");
    assert_eq!(t.data("sessions", "last")["dhcpv6_pd"]["phase"], "renew_reply");
    session["dhcpv6_pd"]["ia_states"][0]["valid_lifetime"] = json!(4294967295u32);
    t.set("sessions", "last", session);
    t.h.fake.clear_timers();
    t.reconcile();
    assert!(!t.has_timer("dhcpv6_lease"), "one that never ends needs no renewal");

    // Nobody knows of it: it is not used any longer, and one is asked for.
    for (name, refuse) in [("no answer", Opts { dhcpv6_timeout_types: vec![5], dhcpv6_no_address: true, ..auth("pap") }), ("no such binding", Opts { dhcpv6_no_prefix: vec![7], dhcpv6_no_address: true, ..auth("pap") })] {
        let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
        t.run("traffic_probe", dhcpv6_payload(json!({})));
        let mut session = edit_lease(&t, 0.0, 0.0, 0.0);
        // Only the prefix was asked for in the end.
        let prefix_only = [("address", json!("")), ("addresses", json!([])), ("ia_na_hex", json!(""))];
        let no_deadline = [("renew_at_ms", json!(0)), ("rebind_at_ms", json!(0)), ("expires_at_ms", json!(0)), ("ia_states", json!([{"type": "ia_pd", "valid_lifetime": 0}]))];
        for (key, value) in prefix_only.into_iter().chain(no_deadline) {
            session["dhcpv6_pd"][key] = value;
        }
        t.set("sessions", "last", session);
        t.h.fake.clear_timers();
        t.reconcile();
        let before = t.w().o.clone();
        t.w().o = Opts { echo_replies: true, ..refuse };
        t.refire("dhcpv6_lease");
        assert_eq!((t.data("sessions", "last")["dhcpv6_pd"]["phase"].clone(), pd_prefix(&t)), (json!("reacquire_retry"), json!("")), "{name}");
        t.w().o = before;
        assert_eq!(lease_timer(&mut t, 0.0, 0.0, 0.0)["phase"], "reply", "{name}");
        assert_eq!(pd_prefix(&t), "2001:db8:1234::/56", "{name}");
    }
}

/// Only a Reply makes an offered prefix ours.
#[test]
fn a_prefix_that_was_only_offered_is_not_used() {
    for (name, opts) in [
        ("the Reply is lost", Opts { dhcpv6_timeout_types: vec![3], ..auth("pap") }),
        ("the Reply refuses the prefix", Opts { dhcpv6_no_prefix: vec![7], dhcpv6_no_address: true, ..auth("pap") }),
    ] {
        let mut t = T::new(Opts { echo_replies: true, ..opts });
        t.run("traffic_probe", dhcpv6_payload(json!({})));
        let lease = t.data("sessions", "last")["dhcpv6_pd"].clone();
        assert_eq!((&lease["prefix"], &lease["address"]), (&json!(""), &json!("")), "{name}: {lease}");
        assert_eq!(lease["advertise_prefixes"][0]["prefix"], "2001:db8:1234::/56", "{name}");
        assert_eq!(pd_prefix(&t), "", "{name}");
        // It is asked for again, also when the same happens again.
        t.refire("dhcpv6_lease");
        assert_eq!(pd_prefix(&t), "", "{name}");
        assert!(t.has_timer("dhcpv6_lease"), "{name}");
        t.w().o.dhcpv6_timeout_types.clear();
        t.w().o.dhcpv6_no_prefix.clear();
        let mut session = t.data("sessions", "last");
        session["dhcpv6_pd"]["next_retry_at_ms"] = json!(0);
        t.set("sessions", "last", session);
        t.refire("dhcpv6_lease");
        assert_eq!(pd_prefix(&t), "2001:db8:1234::/56", "{name}");
    }
}

#[test]
fn dhcpv6_reconcile_restores_the_lease_timer_without_keepalive() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("traffic_probe", dhcpv6_payload(json!({"keepalive_interval_ms": 0})));
    assert!(!t.has_timer("lcp_echo"));
    assert!(t.has_timer("dhcpv6_lease"));

    t.h.fake.clear_timers();
    t.reconcile();
    assert!(!t.has_timer("lcp_echo"));
    assert!(t.has_timer("dhcpv6_lease"), "reconcile must restore DHCPv6 independently of LCP keepalive");

    let stale = t.timer_payload("dhcpv6_lease");
    let exchanges = t.w().dhcpv6.len();
    t.run("disconnect", json!({"profile_key": "default"}));
    assert!(!t.has_timer("dhcpv6_lease"), "disconnect must cancel DHCPv6 lease maintenance");
    t.timer("dhcpv6_lease", stale);
    assert_eq!(t.w().dhcpv6.len(), exchanges, "queued lease timer must not revive a disconnected session");
}

#[test]
fn dhcpv6_invalid_lease_timers_fail_closed() {
    let mut t = T::new(Opts { echo_replies: true, dhcpv6_t1: Some(3000), dhcpv6_t2: Some(2000), ..auth("pap") });
    t.run("traffic_probe", dhcpv6_payload(json!({})));
    let session = t.data("sessions", "last");
    assert_eq!(session["dhcpv6_pd"]["phase"], "request_invalid_lease_timers");
    assert!(session["dhcpv6_pd"].get("prefix").is_none());
    assert_eq!(t.data("wan_links", "default")["pd_prefix"], "");
    assert!(t.has_timer("dhcpv6_lease"), "invalid DHCPv6 reply should retry without redialing the PPPoE session");
}

#[test]
fn ra_driven_ipv6_without_ia_na() {
    let mut t = T::new(Opts { echo_replies: true, omit_iana: true, ..auth("none") });
    t.run("traffic_probe", json!({
        "interface": "eth0", "auth": "none", "timeout_ms": 50, "control_ack_timeout_ms": 10, "control_idle_timeout_ms": 1, "max_frames": 4,
        "negotiate_ipv4": false, "negotiate_ipv6": true, "ipv6_iid": "0011223344556677", "request_pd": true, "dhcpv6_settle_ms": 0,
        "send_padt": false, "post_session_control_ms": 0, "local_interface": "veerlocal0", "wan_core_sync": true, "wan_core_apply": true,
    }));
    let session = t.data("sessions", "last");
    assert_eq!(session["dhcpv6_pd"]["address"], "");
    assert_eq!(session["ipv6_ra"]["address"], "2001:db8:cafe:1:11:2233:4455:6677");
    let sync = t.plugin_record("wan_core/sessions/default").unwrap();
    assert_eq!(sync["data"]["ipv6"], "2001:db8:cafe:1:11:2233:4455:6677");
    assert_eq!(sync["data"]["ipv6_gateway"], "fe80::2");
}

// ------------------------------------------------------------ authentication and IPCP

#[test]
fn auto_auth_negotiates_pap() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("dial", plain_dial(json!({"username": "user", "password": "pass", "keepalive_interval_ms": 0})));
    let session = t.data("sessions", "last");
    assert_eq!(session["auth"], "auto");
    assert_eq!(session["peer_lcp_ack_sent"], true);
    assert_eq!(session["peer_auth_method"], "pap");
    assert_eq!(session["auth_method"], "pap");
    assert_eq!(session["auth_ok"], true);
    assert_eq!(session["lcp_ready"], true);
    let profile = t.data("profiles", "default");
    assert_eq!(profile["auth"], "auto");
    // The page learns that a password is kept, not which.
    assert_eq!((&profile["password_stored"], profile.get("password")), (&json!(true), None), "{profile}");
}

#[test]
fn auto_auth_negotiates_chap() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("chap") });
    t.run("dial", plain_dial(json!({"username": "chap-user", "password": "chap-pass", "auth": "auto", "keepalive_interval_ms": 0})));
    let session = t.data("sessions", "last");
    assert_eq!(session["peer_auth_method"], "chap");
    assert_eq!(session["auth_method"], "chap");
    assert_eq!(session["auth_ok"], true);
    assert_eq!(session["lcp_ready"], true);
}

#[test]
fn explicit_auth_mismatch_fails_closed() {
    let mut t = T::new(auth("chap"));
    let err = t.fails("dial", plain_dial(json!({"username": "user", "password": "pass", "auth": "pap"})));
    assert!(err.contains("peer requires CHAP authentication but profile auth is pap"), "{err}");
}

#[test]
fn auto_auth_rejects_an_unsupported_chap_algorithm() {
    let mut t = T::new(auth("chap-unsupported"));
    let err = t.fails("dial", plain_dial(json!({"username": "user", "password": "pass", "auth": "auto"})));
    assert!(err.contains("unsupported CHAP algorithm"), "{err}");
}

#[test]
fn ipcp_dns_reject_falls_back() {
    let mut t = T::new(Opts { ipcp_reject_dns: true, ..auth("none") });
    t.run("traffic_probe", ipv4_dial(json!({})));
    let ipcp = t.data("sessions", "last")["ipcp"].clone();
    assert_eq!(ipcp["phase"], "configure_ack", "IPCP must continue when only DNS options are rejected");
    assert_eq!(ipcp["dns_servers"], json!([]));
}

// The peer's IPCP request, acked when it arrives after LCP opens, leaves
// nothing to wait for once the client's own request is acked.
#[test]
fn peer_ipcp_request_acked_after_lcp() {
    let mut t = T::new(auth("none"));
    t.run("traffic_probe", ipv4_dial(json!({})));
    assert_eq!(t.data("sessions", "last")["ipcp"]["up"], true);
    assert!(t.sent_control(PPP_IPCP, 2, PEER_IPCP_ID), "the peer IPCP request must be acked");
    assert!(t.sent_control(PPP_IPV6CP, 2, PEER_IPV6CP_ID), "the peer IPv6CP request must be acked");
    assert_eq!(t.polls_since_client_ipcp_ack(), 1, "an acked peer request must not be waited for");
}

// A peer IPCP request that came between two receives is lost; the session
// is not usable until the peer resends it and the client acks the resend.
#[test]
fn lost_peer_ipcp_request_waits_for_the_resend() {
    let mut t = T::new(Opts { lost_peer_ipcp_request: true, ..auth("none") });
    t.run("traffic_probe", ipv4_dial(json!({"peer_configure_wait_ms": 1000})));
    let ipcp = t.data("sessions", "last")["ipcp"].clone();
    assert_eq!(ipcp["up"], true);
    assert_eq!(ipcp["peer"]["target_acked"], 1, "the resent peer IPCP request must be acked: {}", ipcp["peer"]);
    assert!(t.sent_control(PPP_IPCP, 2, PEER_IPCP_ID));
    // Two empty receives, then the resend: the wait outlasted the first one.
    assert!(t.polls_since_client_ipcp_ack() >= 3, "the client must keep receiving until the resend");
}

// accel-ppp sends its LCP request right after PADS, before the client's
// first session receive opens. The client must wait for the resend rather
// than give up on the first silent window, and authenticate right after it
// acks the resend instead of waiting a whole timeout window first.
#[test]
fn lost_peer_lcp_request_waits_for_the_resend() {
    let mut t = T::new(Opts { lost_peer_lcp_request: true, ..auth("pap") });
    t.run("traffic_probe", ipv4_dial(json!({"username": "user", "password": "pass", "auth": "pap", "peer_configure_wait_ms": 1000})));
    let session = t.data("sessions", "last");
    assert_eq!(session["lcp_ready"], true, "{session}");
    assert_eq!(session["auth_ok"], true, "{session}");
    assert_eq!(session["ipcp"]["up"], true, "{session}");
    assert!(t.sent_control(PPP_LCP, 2, PEER_LCP_ID), "the resent peer request must be acked");
    assert_eq!(t.w().client_lcp_requests, 1, "an acked request must not be sent again");
    assert_eq!(t.exchange_timeout(PPP_LCP, 2, PEER_LCP_ID), Some(10.0), "the ack waits control_ack_timeout_ms before PAP goes out");
    // With our request acked the client waits in one receive, not in
    // timeout_ms windows with gaps between them.
    let longest = t.w().l2_recvs.iter().map(|req| js::number(&req["timeout_ms"])).fold(0.0, f64::max);
    assert!(longest > 500.0, "longest session receive = {longest} ms");
}

// After authentication the AC sends on its own as well: its requests of
// every network protocol and its LCP echoes. When some of it comes before the
// answer to the client's IPCP request, the client serves it and goes on
// waiting; it once took the first such frame for the answer and left the
// session without an address.
#[test]
fn frames_before_the_ipcp_answer_do_not_end_the_negotiation() {
    let mut t = T::new(Opts { frames_before_ipcp_answer: true, ..auth("none") });
    t.run("traffic_probe", ipv4_dial(json!({})));
    let session = t.data("sessions", "last");
    assert_eq!(session["ipcp"]["up"], true, "{session}");
    assert!(t.sent_control(PPP_LCP, 10, PEER_ECHO_ID), "the echo is answered meanwhile");
    assert_eq!(t.w().client_ipcp_requests.len(), 1, "the answer came: no resend");
}

// The answer is lost behind such a frame: the request goes again, the same
// one, and the rejected DNS options still lead to a second request.
#[test]
fn a_lost_ipcp_answer_is_asked_for_again() {
    for frames_before_ipcp_answer in [true, false] {
        let mut t = T::new(Opts { frames_before_ipcp_answer, lost_ipcp_answer: true, ipcp_reject_dns: true, ..auth("none") });
        t.run("traffic_probe", ipv4_dial(json!({})));
        let session = t.data("sessions", "last");
        assert_eq!(session["ipcp"]["up"], true, "{session}");
        let requests = t.w().client_ipcp_requests.clone();
        assert_eq!(requests.len(), 3, "{requests:?}");
        assert_eq!(requests[0], requests[1], "a resend keeps its identifier");
    }
}

// An AC without IPCP ends the negotiation after a few requests.
#[test]
fn a_silent_ipcp_peer_bounds_the_requests() {
    let mut t = T::new(Opts { silent_ipcp: true, ..auth("none") });
    t.run("traffic_probe", ipv4_dial(json!({})));
    assert_eq!(t.data("sessions", "last")["ipcp"]["phase"], "timeout");
    let w = t.w();
    assert_eq!(w.client_ipcp_requests.len(), 3);
    assert_eq!(w.client_ipcp_requests[0], w.client_ipcp_requests[2]);
}

// An AC without IPv6CP rejects the protocol: one request, no wait for more.
#[test]
fn a_rejected_ipv6cp_ends_at_once() {
    let mut t = T::new(Opts { ipv6cp_protocol_reject: true, ..auth("none") });
    t.run("traffic_probe", ipv4_dial(json!({"negotiate_ipv6": true})));
    let session = t.data("sessions", "last");
    assert_eq!(session["ipcp"]["up"], true, "{session}");
    assert_eq!(session["ipv6cp"]["phase"], "protocol_reject", "{session}");
    assert_eq!(t.w().client_ipv6cp_requests, 1);
}

// The AC's answer to the first LCP request is lost: the client sends the
// request again after a silent window.
#[test]
fn unanswered_lcp_request_is_sent_again() {
    let mut t = T::new(Opts { lost_client_lcp_request: true, ..auth("pap") });
    t.run("traffic_probe", ipv4_dial(json!({"username": "user", "password": "pass", "auth": "pap"})));
    let session = t.data("sessions", "last");
    assert_eq!(session["lcp_ready"], true, "{session}");
    assert_eq!(session["auth_ok"], true, "{session}");
    assert_eq!(t.w().client_lcp_requests, 2);
}

// accel-ppp missed the client's LCP request, which came right after PADS,
// and resends its own on its restart timer, more often than the client's
// timeout_ms: no receive comes back empty. The client still resends its
// request on its own restart timer instead of waiting for a silent window
// until the deadline.
#[test]
fn missed_lcp_request_is_sent_again_while_the_peer_resends_its_own() {
    let mut t = T::new(Opts { lost_client_lcp_request: true, peer_lcp_restart_ms: 30, ..auth("none") });
    t.run("traffic_probe", ipv4_dial(json!({"timeout_ms": 100})));
    let session = t.data("sessions", "last");
    assert_eq!(session["lcp_ready"], true, "{session}");
    assert_eq!(session["ipcp"]["up"], true, "{session}");
    let w = t.w();
    assert_eq!(w.client_lcp_requests, 2, "one resend when the restart timer fires");
    assert!(w.peer_lcp_requests >= 2, "the AC's requests must keep the receives busy: {}", w.peer_lcp_requests);
}

// An AC that never answers in the session: the client sends at most
// Max-Configure requests and does not spin on receives that return at once.
#[test]
fn silent_lcp_peer_bounds_the_retries() {
    let mut t = T::new(Opts { silent_lcp: true, ..auth("pap") });
    let _ = t.fails("traffic_probe", ipv4_dial(json!({"username": "user", "password": "pass", "auth": "pap", "peer_configure_wait_ms": 1000})));
    let w = t.w();
    assert!((2..=10).contains(&w.client_lcp_requests), "LCP requests = {}", w.client_lcp_requests);
    assert!(w.l2_recvs.len() <= 40, "receives = {}", w.l2_recvs.len());
}

// A peer that never sends its request still gets a usable session once the
// wait is over, and the wait does not spin on receives that return at once.
#[test]
fn missing_peer_ipcp_request_bounds_the_wait() {
    let mut t = T::new(Opts { no_peer_network_requests: true, ..auth("none") });
    t.run("traffic_probe", ipv4_dial(json!({"peer_configure_wait_ms": 300})));
    let ipcp = t.data("sessions", "last")["ipcp"].clone();
    assert_eq!(ipcp["up"], true);
    assert_eq!(ipcp["peer"]["phase"], "timeout");
    assert_eq!(ipcp["peer"]["target_acked"], 0);
    let polls = t.polls_since_client_ipcp_ack();
    assert!(polls <= 1 + 6 + 4, "wait polls = {polls}");
}

#[test]
fn manual_mac_uses_raw_l2_without_a_netdev() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    let manual = "02:00:00:00:00:99";
    t.run("traffic_probe", json!({
        "interface": "eth0", "mac_mode": "manual", "mac_address": manual, "username": "user", "password": "pass", "auth": "pap",
        "timeout_ms": 50, "control_ack_timeout_ms": 10, "control_idle_timeout_ms": 1, "max_frames": 4, "negotiate_ipv4": true,
        "negotiate_ipv6": false, "request_pd": false, "send_padt": false, "post_session_control_ms": 0, "local_interface": "veerlocal0",
        "pipeline_interface": PIPELINE, "prepare_interfaces": true, "prepare_local_mtu": true, "prepare_offloads": true, "wan_core_sync": false,
    }));
    let session = t.data("sessions", "last");
    assert_eq!(session["tunnel_installed"], true);
    assert_eq!(session["tunnel"]["wan_src_mac"], manual);
    assert!(
        t.w().l2_exchanges.iter().all(|item| item["src_mac"] == manual && item["recv_dst_mac"] == manual),
        "all PPPoE exchanges should use the manual MAC"
    );
    assert!(!t.w().net_calls.iter().any(|item| item.starts_with("ensure") || item.starts_with("delete:")));
}

// ------------------------------------------------------------ keepalive and redial

#[test]
fn chap_dial_keepalive_and_secret_boundary() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("chap") });
    t.run("dial", plain_dial(json!({"username": "chap-user", "password": "chap-pass", "auth": "chap", "request_pd": false,
        "keepalive_interval_ms": 1000})));
    let session = t.data("sessions", "last");
    assert_eq!(session["auth_sent"], true);
    assert_eq!(session["auth_method"], "chap");
    assert_eq!(session["auth_ok"], true);
    assert_eq!(t.w().secrets.get("pppoe-password-default"), Some(&json!("chap-pass")));
    let persisted = t.data("profiles", "default");
    assert_eq!(persisted["username"], "chap-user");
    assert_eq!(persisted["keepalive_failure_threshold"], 3);
    assert_eq!(persisted["keepalive_failure_grace_ms"], 0);
    assert_eq!(persisted["keepalive_confirm_timeout_ms"], 5000);
    assert_eq!(persisted["keepalive_adaptive"], true);
    assert!(persisted.get("password").is_none(), "runtime profile must not persist plaintext credentials");
    let timer = t.timer_payload("lcp_echo");
    assert!(!timer.to_string().contains("chap-pass"), "keepalive timer payload must not contain the password");

    t.timer("lcp_echo", timer);
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "keepalive_ok");
    assert_eq!(keepalive["session_id"], SESSION_ID);
}

/// The keepalive records written since the calls were cleared.
fn keepalive_writes(t: &T) -> usize {
    t.h.fake.calls_to("resources.set").iter().filter(|args| js::text(&args[0]) == "sessions" && js::text(&args[1]) == "keepalive").count()
}

#[test]
fn a_healthy_keepalive_is_written_on_change_and_then_every_minute() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.seed_up_session(json!({}));
    t.h.fake.clear_calls();
    t.timer("lcp_echo", echo_payload(json!({"keepalive_adaptive": false})));
    assert_eq!(keepalive_writes(&t), 1, "the first success is written");
    assert_eq!(t.data("sessions", "keepalive")["phase"], "keepalive_ok");
    for _ in 0..3 {
        t.refire("lcp_echo");
    }
    assert_eq!(keepalive_writes(&t), 1, "an unchanged healthy session is not written again within the refresh");

    // A missed echo is written at once, and so is the recovery after it.
    t.w().o.echo_replies = false;
    t.refire("lcp_echo");
    assert_eq!(keepalive_writes(&t), 2);
    assert_eq!(t.data("sessions", "keepalive")["phase"], "keepalive_timeout");
    t.w().o.echo_replies = true;
    t.refire("lcp_echo");
    assert_eq!(keepalive_writes(&t), 3, "the recovery replaces the failure record at once");
    assert_eq!(t.data("sessions", "keepalive")["phase"], "keepalive_ok");
    t.refire("lcp_echo");
    assert_eq!(keepalive_writes(&t), 3);

    // Past the refresh the healthy record is written again.
    let mut payload = t.timer_payload("lcp_echo");
    payload["keepalive_recorded_ms"] = js::num(now() - lease::KEEPALIVE_RECORD_REFRESH_MS - 1.0);
    t.timer("lcp_echo", payload);
    assert_eq!(keepalive_writes(&t), 4);
    t.refire("lcp_echo");
    assert_eq!(keepalive_writes(&t), 4);
}

#[test]
fn a_keepalive_stores_the_profile_password_only_when_it_changes() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.seed_up_session(json!({}));
    t.set("profiles", "default", json!({"interface": "eth0", "username": "user", "password": "first-pass"}));
    t.h.fake.clear_calls();
    let secret_sets = |t: &T| t.h.fake.calls_to("secret.set").len();
    t.timer("lcp_echo", echo_payload(json!({})));
    assert_eq!(secret_sets(&t), 1, "the first load stores the password");
    assert_eq!(t.w().secrets.get("pppoe-password-default"), Some(&json!("first-pass")));
    for _ in 0..5 {
        t.refire("lcp_echo");
    }
    assert_eq!(secret_sets(&t), 1, "an unchanged password is not stored again on every echo");

    t.set("profiles", "default", json!({"interface": "eth0", "username": "user", "password": "second-pass"}));
    t.refire("lcp_echo");
    assert_eq!(secret_sets(&t), 2, "a changed password is stored");
    assert_eq!(t.w().secrets.get("pppoe-password-default"), Some(&json!("second-pass")));
    t.refire("lcp_echo");
    assert_eq!(secret_sets(&t), 2);
}

#[test]
fn keepalive_record_plan_skips_only_a_fresh_unchanged_success() {
    let ok = json!({"phase": "keepalive_ok", "session_id": 7, "ac_mac": "02:00:00:00:00:01", "keepalive_failures": 0});
    let (write, first) = lease::keepalive_record_plan(&json!({"session_id": 7}), &ok, 1000.0);
    assert!(write);
    assert_eq!(first["keepalive_recorded"], "ok:7:02:00:00:00:00:01:");
    assert_eq!(first["keepalive_recorded_ms"], 1000.0);
    let (write, again) = lease::keepalive_record_plan(&first, &ok, 2000.0);
    assert!(!write);
    assert_eq!(again["keepalive_recorded_ms"], 1000.0, "a skipped write keeps the time of the last one");
    assert!(lease::keepalive_record_plan(&first, &ok, 1000.0 + lease::KEEPALIVE_RECORD_REFRESH_MS).0, "the refresh is due");
    assert!(lease::keepalive_record_plan(&first, &ok, 500.0).0, "a clock that went back writes");
    let other_peer = js::merge(&ok, &json!({"ac_mac": "02:00:00:00:00:02"}));
    assert!(lease::keepalive_record_plan(&first, &other_peer, 2000.0).0, "another peer writes");
    let peer_traffic = js::merge(&ok, &json!({"liveness": "peer_traffic"}));
    assert!(lease::keepalive_record_plan(&first, &peer_traffic, 2000.0).0, "a liveness switch writes");
    let recovered = js::merge(&ok, &json!({"keepalive_confirmation": "recovered"}));
    let (write, dropped) = lease::keepalive_record_plan(&first, &recovered, 2000.0);
    assert!(write);
    assert!(dropped.get("keepalive_recorded").is_none(), "a recovery drops the note");
    let failed = js::merge(&ok, &json!({"keepalive_failures": 1}));
    assert!(lease::keepalive_record_plan(&first, &failed, 2000.0).0);
}

#[test]
fn keepalive_failure_threshold_recovers_without_redial() {
    let mut t = T::new(auth("none"));
    t.seed_up_session(json!({}));
    let payload = echo_payload(json!({"send_padt": false, "keepalive_failure_threshold": 3, "auto_redial": true, "redial_clear_tunnel": true}));
    t.timer("lcp_echo", payload);
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "keepalive_timeout");
    assert_eq!(keepalive["keepalive_failures"], 1);
    assert!(t.has_timer("lcp_echo"), "a single missed echo should keep the current session armed");
    assert!(!t.has_timer("redial_retry"), "a single missed echo must not trigger redial");
    assert_eq!(t.data("wan_links", "default")["state"], "up");

    t.w().o.echo_replies = true;
    t.refire("lcp_echo");
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "keepalive_ok");
    assert_eq!(keepalive["keepalive_failures"], 0);
    assert_eq!(t.timer_payload("lcp_echo")["keepalive_failures"], 0);
    assert!(!t.padt_sent(), "recovered keepalive must not close the session");
}

#[test]
fn keepalive_grace_prevents_a_premature_redial() {
    let mut t = T::new(auth("none"));
    t.seed_up_session(json!({}));
    let started = now();
    t.timer("lcp_echo", echo_payload(json!({"keepalive_failure_threshold": 1, "keepalive_failure_grace_ms": 60000,
        "keepalive_confirm_timeout_ms": 100, "keepalive_failure_started_ms": js::num(started), "auto_redial": true})));
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "keepalive_timeout");
    assert!(js::number(&keepalive["keepalive_grace_remaining_ms"]) > 0.0, "failure grace should remain active");
    assert!(!t.has_timer("redial_retry"), "grace period must suppress redial");
    assert_eq!(js::number(&t.timer_payload("lcp_echo")["keepalive_failure_started_ms"]), started);
    assert_eq!(t.data("wan_links", "default")["state"], "up");
    assert!(!t.padt_sent());
}

#[test]
fn keepalive_final_confirmation_recovers_without_padt() {
    let mut t = T::new(Opts { echo_reply_sequence: vec![false, true], ..auth("none") });
    t.seed_up_session(json!({}));
    t.timer("lcp_echo", echo_payload(json!({"keepalive_failure_threshold": 1, "keepalive_failure_grace_ms": 0,
        "keepalive_confirm_timeout_ms": 100, "auto_redial": true})));
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "keepalive_ok");
    assert_eq!(keepalive["keepalive_confirmation"], "recovered");
    assert_eq!(keepalive["keepalive_recovered_after_failures"], 1);
    assert_eq!(t.timer_payload("lcp_echo")["keepalive_failures"], 0);
    assert!(!t.has_timer("redial_retry"));
    assert!(!t.has("sessions", "redial_last"));
    assert!(!t.padt_sent());
}

#[test]
fn disabled_auto_redial_honors_the_failure_grace() {
    let mut t = T::new(auth("none"));
    t.seed_up_session(json!({}));
    t.timer("lcp_echo", echo_payload(json!({"keepalive_failure_threshold": 1, "keepalive_failure_grace_ms": 60000, "auto_redial": false,
        "redial_clear_tunnel": true})));
    assert!(t.has_timer("lcp_echo"), "disabled redial must keep probing during grace");
    assert_eq!(t.data("wan_links", "default")["state"], "up");
    assert!(!t.tunnel_puts().contains(&zero()), "one timeout must not clear the tunnel when auto redial is disabled");

    // After it the session is down on record too, for a dial to start a new one.
    t.timer("lcp_echo", echo_payload(json!({"keepalive_failure_threshold": 1, "keepalive_failure_grace_ms": 0, "auto_redial": false,
        "redial_clear_tunnel": true})));
    assert!(!t.has_timer("lcp_echo"));
    let session = t.data("sessions", "last");
    assert_eq!((session["phase"].clone(), session["lcp_ready"].clone(), session["tunnel_installed"].clone()), (json!("keepalive_confirm_timeout"), json!(false), json!(false)));
    assert_eq!(session["session_id"], json!(SESSION_ID));
}

#[test]
fn keepalive_transport_error_keeps_the_retry_state() {
    let mut t = T::new(Opts { link_get_error: "link temporarily unavailable".to_string(), ..auth("none") });
    t.seed_up_session(json!({}));
    t.timer("lcp_echo", echo_payload(json!({"keepalive_failure_threshold": 1, "keepalive_failure_grace_ms": 0,
        "keepalive_confirm_timeout_ms": 100, "auto_redial": true, "redial_retry_initial_ms": 250})));
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "redial_wait");
    assert_eq!(keepalive["redial_trigger"], "keepalive_confirm_error");
    assert!(t.has_timer("redial_retry"));
    t.refire("redial_retry");
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "redial_wait");
    assert!(js::text(&keepalive["redial_error"]).contains("link temporarily unavailable"));
    assert_eq!(keepalive["redial_next_attempt"], 2);
    assert!(t.has_timer("redial_retry"), "a retry-time link error must schedule the next attempt");
}

#[test]
fn session_control_recovers_after_a_link_failure() {
    for failure in ["receive", "link"] {
        let mut t = T::new(auth("none"));
        let payload = json!({"profile_key": "default", "interface": "eth0", "auth": "none", "timeout_ms": 20, "control_ack_timeout_ms": 10,
            "control_idle_timeout_ms": 1, "max_frames": 4, "session_id": SESSION_ID, "ac_mac": AC_MAC, "deadline_ms": at(2000.0),
            "slice_ms": 20});
        t.set("sessions", "last", json!({"phase": "session_probe", "session_id": SESSION_ID, "ac_mac": AC_MAC, "lcp_ready": true}));
        let sends = t.w().l2_sends.len();
        if failure == "receive" {
            t.w().recv_error = "network is down".to_string();
        } else {
            t.w().o.link_get_error = "network is down".to_string();
        }
        let fire = |t: &mut T, value: Value| {
            t.h.fake.remove_timer("session_control");
            t.timer("session_control", value);
        };
        fire(&mut t, payload.clone());
        let control = t.data("sessions", "control");
        assert_eq!(control["io_errors"], 1, "{failure}");
        assert!(js::text(&control["events"][0]["message"]).contains("network is down"));
        assert!(t.has_timer("session_control"), "link failure must rearm the consumed one-shot timer");
        let retry = t.timer_payload("session_control");
        assert_eq!(js::number(&retry["deadline_ms"]), js::number(&payload["deadline_ms"]), "retry must not extend the window");
        t.w().recv_error.clear();
        t.w().o.link_get_error.clear();
        fire(&mut t, retry.clone());
        let control = t.data("sessions", "control");
        assert_eq!(control["io_errors"], 1, "recovered poll must preserve the diagnostic count");
        assert!(js::number(&control["polls"]) > 0.0, "recovered timer must resume receiving control frames");
        assert!(t.has_timer("session_control"));
        assert_eq!(t.data("sessions", "last")["session_id"], SESSION_ID);
        assert_eq!(t.w().l2_sends.len(), sends, "a transient control-window failure must not transmit PADT or start discovery");
        let mut expired = retry;
        expired["deadline_ms"] = at(-1.0);
        fire(&mut t, expired);
        assert!(!t.has_timer("session_control"), "expired window must stop retrying");
    }
}

// The last slice of a control window leaves less than the host's shortest
// timer (10 ms): the window's next timer asks for that much instead of a
// delay the host refuses, which failed the handler.
#[test]
fn session_control_rearms_within_the_host_timer_minimum() {
    let mut t = T::new(auth("none"));
    t.set("sessions", "last", json!({"phase": "session_probe", "session_id": SESSION_ID, "ac_mac": AC_MAC, "lcp_ready": true}));
    t.timer("session_control", json!({"profile_key": "default", "interface": "eth0", "auth": "none", "timeout_ms": 20, "control_ack_timeout_ms": 10,
        "control_idle_timeout_ms": 1, "max_frames": 4, "session_id": SESSION_ID, "ac_mac": AC_MAC, "remaining_ms": 29, "slice_ms": 20}));
    // A slice slower than 29 ms ends the window instead; both are fine.
    if let Some(timer) = t.h.fake.timer("session_control") {
        assert!(js::number(&timer["delay_ms"]) >= 10.0, "session_control timer: {timer}");
        assert!(js::number(&timer["payload"]["remaining_ms"]) < 10.0, "session_control timer: {timer}");
    }
}

#[test]
fn auto_redial_after_a_keepalive_timeout() {
    let mut t = T::new(auth("none"));
    t.seed_up_session(json!({}));
    t.timer("lcp_echo", echo_payload(json!({"send_padt": false, "auto_redial": true, "keepalive_failure_threshold": 1,
        "keepalive_failure_grace_ms": 0, "keepalive_confirm_timeout_ms": 100, "redial_clear_tunnel": true, "redial_retry_initial_ms": 250})));
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["redial_attempted"], true);
    assert_eq!(keepalive["phase"], "redial_wait");
    assert_eq!(keepalive["redial_next_attempt"], 1);
    assert!(!t.has_timer("lcp_echo"), "failed session keepalive must stop before redial");
    assert!(t.has_timer("redial_retry"), "redial should use an independent retry timer");
    assert!(t.padt_sent(), "redial should close the stale session first");
    assert_eq!(t.data("sessions", "redial_last")["trigger"], "keepalive_confirm_timeout");

    t.refire("redial_retry");
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "redial_ok");
    assert_eq!(keepalive["redial_session_id"], SESSION_ID);
    assert!(!t.has_timer("redial_retry"), "successful redial should clear retry state");
    assert!(t.has_timer("lcp_echo"), "successful redial should arm keepalive for the new session");
    let last = t.data("sessions", "last");
    assert_eq!(last["phase"], "session_probe");
    assert_eq!(last["padt_sent"], false);
}

#[test]
fn keepalive_redial_tunnels_to_the_new_access_concentrator() {
    // After the session is lost, the redial may be answered by another BRAS.
    // The new tunnel must send to the AC that sent PADS: frames addressed to
    // the old AC leave the WAN but nothing answers them.
    const NEW_AC_MAC: &str = "02:00:00:00:00:a2";
    const NEW_SESSION_ID: u64 = 0x0021;
    let lose_session = |t: &mut T, mut echo: Value| {
        t.w().o.echo_replies = false;
        for (key, value) in [("keepalive_failure_threshold", json!(1)), ("keepalive_failure_grace_ms", json!(0)), ("keepalive_confirm_timeout_ms", json!(100))] {
            echo[key] = value;
        }
        t.timer("lcp_echo", echo);
        assert_eq!(t.data("sessions", "keepalive")["phase"], "redial_wait");
        assert_eq!(t.last_put(), zero(), "redial should clear the lost session's tunnel");
    };
    let tunnel = |t: &T| decode_tunnel_config_hex(&t.tunnel_puts().last().cloned().unwrap()).unwrap();
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("traffic_probe", json!({
        "interface": "eth0", "username": "user", "password": "pass", "auth": "pap", "timeout_ms": 50, "control_ack_timeout_ms": 10,
        "control_idle_timeout_ms": 1, "max_frames": 4, "negotiate_ipv4": true, "negotiate_ipv6": false, "send_padt": false,
        "post_session_control_ms": 0, "keepalive_interval_ms": 1000, "auto_redial": true, "redial_retry_initial_ms": 250,
        "local_interface": "veerlocal0", "pipeline_interface": PIPELINE, "wan_core_sync": false,
    }));
    assert_eq!(tunnel(&t)["wan_dst_mac"], AC_MAC);
    assert_eq!(tunnel(&t)["session_id"], SESSION_ID);

    let echo = t.timer_payload("lcp_echo");
    lose_session(&mut t, echo);
    {
        let mut w = t.w();
        w.o.echo_replies = true;
        w.peer = Some((NEW_AC_MAC, NEW_SESSION_ID));
    }
    t.refire("redial_retry");
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "redial_ok", "{keepalive}");
    assert_eq!(keepalive["redial_session_id"], NEW_SESSION_ID);
    let config = tunnel(&t);
    assert_eq!(config["session_id"], NEW_SESSION_ID);
    assert_eq!(config["wan_dst_mac"], NEW_AC_MAC, "encapsulated traffic must go to the AC of the new session");
    assert_eq!(config["local_src_mac"], NEW_AC_MAC);
    assert_eq!(t.data("wan_links", "default")["ac_mac"], NEW_AC_MAC);
    let echo = t.timer_payload("lcp_echo");
    assert_eq!(echo["ac_mac"], NEW_AC_MAC);

    // A second loss must not bring back the first AC's address either.
    lose_session(&mut t, echo);
    {
        let mut w = t.w();
        w.o.echo_replies = true;
        w.peer = None;
    }
    t.refire("redial_retry");
    assert_eq!(t.data("sessions", "keepalive")["phase"], "redial_ok");
    let config = tunnel(&t);
    assert_eq!(config["session_id"], SESSION_ID);
    assert_eq!(config["wan_dst_mac"], AC_MAC);
    assert_eq!(config["local_src_mac"], AC_MAC);
}

#[test]
fn keepalive_redial_keeps_the_tunnel_mtu() {
    // A manual dial sends the profile's tunnel MTU from the page; a redial
    // only has what the dial stored and the timer payloads carry.
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.run("traffic_probe", json!({
        "interface": "eth0", "auth": "none", "timeout_ms": 50, "control_ack_timeout_ms": 10, "control_idle_timeout_ms": 1, "max_frames": 4,
        "negotiate_ipv4": false, "negotiate_ipv6": false, "send_padt": false, "post_session_control_ms": 0, "tunnel_mtu": 1400,
        "keepalive_interval_ms": 1000, "auto_redial": true, "redial_retry_initial_ms": 250,
        "local_interface": "veerlocal0", "pipeline_interface": PIPELINE, "wan_core_sync": false,
    }));
    assert!(t.net_call("setMTU:veerlocal0:1400"), "{:?}", t.w().net_calls);
    assert_eq!(t.data("profiles", "default")["tunnel_mtu"], 1400, "the stored profile must keep the tunnel MTU");

    t.w().net_calls.clear();
    t.w().o.echo_replies = false;
    let mut echo = t.timer_payload("lcp_echo");
    for (key, value) in [("keepalive_failure_threshold", json!(1)), ("keepalive_failure_grace_ms", json!(0)), ("keepalive_confirm_timeout_ms", json!(100))] {
        echo[key] = value;
    }
    t.timer("lcp_echo", echo);
    t.w().o.echo_replies = true;
    t.refire("redial_retry");
    assert_eq!(t.data("sessions", "keepalive")["phase"], "redial_ok");
    let calls = t.w().net_calls.clone();
    assert!(calls.iter().any(|call| call == "setMTU:veerlocal0:1400"), "redial must prepare the tunnel MTU: {calls:?}");
    assert!(!calls.iter().any(|call| call.starts_with("setMTU:veerlocal0:1492")), "redial fell back to the MRU: {calls:?}");
    assert_eq!(t.data("tunnel_configs", "active")["repair_preparation"]["tunnel_mtu"], 1400);
}

#[test]
fn link_local_sources_keep_leading_zero_groups() {
    // The IPV6CP interface id becomes the source of RS and DHCPv6; text
    // drops leading zeros of each group, the bytes must not.
    let iid = "05cd0b063e6dcb78";
    let text = link_local_from_iid(iid).unwrap();
    assert_eq!(text, "fe80::5cd:b06:3e6d:cb78");
    assert_eq!(ipv6_text_to_hex(&text).unwrap(), format!("fe80000000000000{iid}"));
    let packet = ipv6_udp(&text, "ff02::1:2", 546, 547, "01000000").unwrap();
    assert_eq!(&packet[16..48], format!("fe80000000000000{iid}"), "DHCPv6 source address");
    let solicit = ipv6_icmp(&text, "ff02::2", 133, 0, "00000000", 255).unwrap();
    assert_eq!(&solicit[16..48], format!("fe80000000000000{iid}"), "router solicitation source address");
    assert_eq!(ipv6_text_to_hex("ff02::1:2").unwrap(), "ff020000000000000000000000010002");
    assert_eq!(ipv6_text_to_hex("ff02::2").unwrap(), "ff020000000000000000000000000002");
    assert_eq!(ipv6_text_to_hex("fe80::1").unwrap(), "fe800000000000000000000000000001");
    assert!(ipv6_text_to_hex("fe80::1::2").is_err());
}

fn tunnel_dial(extra: Value) -> Value {
    js::merge(
        &json!({
            "interface": "eth0", "username": "user", "password": "pass", "auth": "pap", "timeout_ms": 50, "control_ack_timeout_ms": 10,
            "control_idle_timeout_ms": 1, "max_frames": 4, "negotiate_ipv4": true, "negotiate_ipv6": false, "send_padt": false,
            "post_session_control_ms": 0, "keepalive_interval_ms": 10000, "auto_redial": true, "redial_retry_initial_ms": 2000,
            "redial_retry_max_ms": 30000, "local_interface": "veerlocal0", "pipeline_interface": PIPELINE, "wan_core_sync": false,
        }),
        &extra,
    )
}

#[test]
fn keepalive_defaults_find_a_silent_loss_sooner() {
    // Echo every 10 s, 3 misses, no grace, one 5 s confirmation, adaptive.
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.run("dial", plain_dial(json!({"auth": "none"})));
    let timer = t.h.fake.timer("lcp_echo").expect("keepalive should be on by default");
    assert_eq!(timer["delay_ms"], 10000);
    let payload = &timer["payload"];
    assert_eq!(payload["keepalive_failure_threshold"], 3);
    assert_eq!(payload["keepalive_failure_grace_ms"], 0);
    assert_eq!(payload["keepalive_confirm_timeout_ms"], 5000);
    assert_eq!(payload["keepalive_adaptive"], true);

    // What a profile sets stays as it is.
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.run("dial", plain_dial(json!({"auth": "none", "keepalive_interval_ms": 15000, "keepalive_failure_threshold": 5,
        "keepalive_failure_grace_ms": 60000, "keepalive_adaptive": false})));
    let timer = t.h.fake.timer("lcp_echo").unwrap();
    assert_eq!(timer["delay_ms"], 15000);
    assert_eq!(timer["payload"]["keepalive_failure_threshold"], 5);
    assert_eq!(timer["payload"]["keepalive_failure_grace_ms"], 60000);
    assert_eq!(timer["payload"]["keepalive_adaptive"], false);
}

#[test]
fn adaptive_keepalive_skips_the_echo_while_the_peer_sends() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.run("dial", plain_dial(json!({"auth": "none", "keepalive_interval_ms": 10000})));
    t.refire("lcp_echo");
    assert_eq!(t.lcp_echo_requests().len(), 1, "the first tick has nothing to compare with");
    // The peer sent inner traffic since that tick: no echo.
    t.w().o.per_cpu_values = vec![format!("{}{}", u64le(5), "00".repeat(24))];
    t.refire("lcp_echo");
    assert_eq!(t.lcp_echo_requests().len(), 1, "an echo went out while the peer was sending");
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "keepalive_ok");
    assert_eq!(keepalive["liveness"], "peer_traffic");
    // A control frame from the peer (the tunnel counts those) also counts.
    t.set_session_events(1, 0, 0);
    t.refire("lcp_echo");
    assert_eq!(t.lcp_echo_requests().len(), 1);
    // Silence again: echoes again.
    t.refire("lcp_echo");
    assert_eq!(t.lcp_echo_requests().len(), 2, "a quiet peer must be probed");
    // Turned off, every tick sends one.
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.run("dial", plain_dial(json!({"auth": "none", "keepalive_interval_ms": 10000, "keepalive_adaptive": false})));
    t.refire("lcp_echo");
    t.w().o.per_cpu_values = vec![format!("{}{}", u64le(5), "00".repeat(24))];
    t.refire("lcp_echo");
    assert_eq!(t.lcp_echo_requests().len(), 2);
}

#[test]
fn lcp_echo_requests_carry_the_negotiated_magic_number() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.run("dial", plain_dial(json!({"auth": "none", "keepalive_interval_ms": 10000})));
    let magic = js::text(&t.data("sessions", "last")["lcp_magic"]);
    assert_eq!(magic.len(), 8);
    assert_ne!(magic, "00000000");
    t.refire("lcp_echo");
    assert_eq!(t.lcp_echo_requests(), vec![magic], "RFC 1661 5.8: the sender's magic number");
}

#[test]
fn a_padt_or_terminate_request_from_the_ac_redials_at_once() {
    for (events, trigger) in [((0, 0, 1), "ac_padt"), ((1, 1, 0), "ac_terminate")] {
        let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
        t.run("traffic_probe", tunnel_dial(json!({})));
        assert_eq!(t.session_events(), (0, 0, 0), "a new tunnel starts with no events");
        t.repair();
        assert!(!t.has_timer("redial_retry"), "no event, no redial");
        let padts_before = t.padts_sent();
        let (control, terminate, padt) = events;
        t.set_session_events(control, terminate, padt);
        t.repair();
        let keepalive = t.data("sessions", "keepalive");
        assert_eq!(keepalive["phase"], "redial_wait", "{keepalive}");
        assert_eq!(keepalive["redial_trigger"], trigger);
        assert!(t.has_timer("redial_retry"));
        assert_eq!(t.h.fake.timer("redial_retry").unwrap()["delay_ms"], 2000);
        assert!(!t.has_timer("lcp_echo"), "the ended session needs no keepalive");
        assert_eq!(t.last_put(), zero(), "the ended session's tunnel must go");
        assert_eq!(t.padts_sent(), padts_before, "the AC ended the session; no PADT of ours");
        assert_eq!(t.session_events(), (0, 0, 0), "an event is handled once");
        assert_eq!(t.data("sessions", "peer_termination")["trigger"], trigger);
        t.refire("redial_retry");
        assert_eq!(t.data("sessions", "keepalive")["phase"], "redial_ok");
        assert_eq!(t.data("sessions", "redial_last")["trigger"], trigger);
    }

    // Without auto redial the session is down and stays down.
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("traffic_probe", tunnel_dial(json!({"auto_redial": false})));
    t.set_session_events(0, 0, 1);
    t.repair();
    assert!(!t.has_timer("redial_retry"));
    let last = t.data("sessions", "last");
    assert_eq!(last["phase"], "peer_terminated");
    assert_eq!(last["lcp_ready"], false);
    assert_eq!(t.last_put(), zero());
    assert_eq!(t.data("wan_links", "default")["usable"], false);
}

#[test]
fn session_events_of_another_session_are_ignored() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("traffic_probe", tunnel_dial(json!({})));
    // The record moved on to another session than the installed tunnel's.
    let mut last = t.data("sessions", "last");
    last["session_id"] = json!(0x0099);
    t.set("sessions", "last", last);
    t.set_session_events(0, 0, 1);
    t.repair();
    assert!(!t.has_timer("redial_retry"), "events of the tunnel's session must not end another one");
}

#[test]
fn an_ac_that_keeps_ending_the_session_is_redialed_with_backoff() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("traffic_probe", tunnel_dial(json!({})));
    let mut delays = Vec::new();
    for _ in 0..4 {
        t.set_session_events(0, 0, 1);
        t.repair();
        delays.push(t.h.fake.timer("redial_retry").unwrap()["delay_ms"].clone());
        t.refire("redial_retry");
        assert_eq!(t.data("sessions", "keepalive")["phase"], "redial_ok");
    }
    assert_eq!(delays, vec![json!(2000), json!(4000), json!(8000), json!(16000)], "kicks in a row back off");
    assert_eq!(t.data("sessions", "redial_last")["count"], 4, "each kick starts a redial sequence");
    // A session that held for a while starts over.
    crate::CLOCK_SHIFT.with(|shift| shift.set(shift.get() + 300_000.0));
    t.set_session_events(0, 0, 1);
    t.repair();
    assert_eq!(t.h.fake.timer("redial_retry").unwrap()["delay_ms"], 2000);
}

#[test]
fn auto_redial_does_not_mask_an_auth_failure() {
    let mut t = T::new(auth("pap-reject"));
    t.seed_up_session(json!({}));
    t.timer("lcp_echo", echo_payload(json!({"username": "user", "password": "wrong-password", "auth": "pap", "send_padt": false,
        "auto_redial": true, "keepalive_failure_threshold": 1, "keepalive_failure_grace_ms": 0, "keepalive_confirm_timeout_ms": 100,
        "redial_clear_tunnel": true, "redial_retry_initial_ms": 250})));
    t.refire("redial_retry");
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["redial_attempted"], true);
    assert_eq!(keepalive["phase"], "redial_wait");
    assert_eq!(keepalive["redial_phase"], "session_probe");
    assert!(js::text(&keepalive["redial_error"]).contains("authentication failed"), "{}", keepalive["redial_error"]);
    assert_eq!(keepalive["redial_next_attempt"], 2);
    assert!(t.has_timer("redial_retry"), "authentication failure should stay visible and retry with backoff");
    let last = t.data("sessions", "last");
    assert_eq!(last["lcp_ready"], false);
    assert_eq!(last["phase"], "redial_wait");
}

/// Dials with automatic redial, and loses the session: the redial timer has
/// it, at this attempt, and the provider answers nothing.
fn waiting_for_redial(attempt: u32) -> T {
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.run("dial", redialing_dial(json!({})));
    lose_session(&mut t, attempt);
    t
}

fn lose_session(t: &mut T, attempt: u32) {
    {
        let mut w = t.w();
        w.o.echo_replies = false;
        w.o.pads_timeout = true;
    }
    let echo = t.timer_payload("lcp_echo");
    t.timer("lcp_echo", echo);
    for _ in 1..attempt {
        t.refire("redial_retry");
    }
    let last = t.data("sessions", "last");
    assert_eq!(last["phase"], "redial_wait");
    assert_eq!(last["redial_next_attempt"], attempt);
}

fn redialing_dial(extra: Value) -> Value {
    plain_dial(js::merge(
        &json!({"auth": "none", "request_pd": false, "install_tunnel": true, "local_interface": "veerlocal0", "pipeline_interface": PIPELINE,
            "post_session_control_ms": 0, "keepalive_interval_ms": 1000, "keepalive_failure_threshold": 1, "keepalive_failure_grace_ms": 0,
            "keepalive_confirm_timeout_ms": 100, "auto_redial": true, "redial_clear_tunnel": true, "redial_retry_initial_ms": 250,
            "redial_retry_max_ms": 60000}),
        &extra,
    ))
}

#[test]
fn a_dial_that_fails_leaves_the_redial_that_waits_as_it_was() {
    let secret = |t: &T| t.w().secrets.get("pppoe-password-default").cloned();
    for (action, change, error) in [
        ("dial", json!({"service": "isp"}), "PADS timeout"),
        // What is asked of the dial is not asked of what waits.
        ("dial", json!({"auto_redial": false}), "PADS timeout"),
        ("dial", json!({"auto_redial": false, "redial_on_failure": true}), "PADS timeout"),
        ("dial", json!({"interface": "eth9"}), "link not found: eth9"),
        ("dial", json!({"mac_mode": "other"}), "mac_mode must be"),
        ("traffic_probe", json!({"service": "isp"}), "PADS timeout"),
        ("traffic_probe", json!({"auto_redial": false}), "PADS timeout"),
        ("traffic_probe", json!({"interface": "eth9"}), "link not found: eth9"),
    ] {
        let what = format!("{action} {change}");
        let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
        t.run("dial", redialing_dial(json!({"auth": "pap", "username": "user-old", "password": "right"})));
        lose_session(&mut t, 3);
        t.w().missing_link = "eth9".to_string();
        let (last, keepalive, profile) = (t.data("sessions", "last"), t.data("sessions", "keepalive"), t.data("profiles", "default"));
        let told = t.fails(action, redialing_dial(js::merge(&json!({"auth": "pap", "username": "user-new", "password": "wrong"}), &change)));
        assert!(told.contains(error), "{what}: {told}");

        let still = |value: &Value| {
            let mut value = value.clone();
            for field in ["updated_at", "redial_updated_at"] {
                value.as_object_mut().unwrap().remove(field);
            }
            value
        };
        assert_eq!(still(&t.data("sessions", "last")), still(&last), "{what}");
        assert_eq!(still(&t.data("sessions", "keepalive")), still(&keepalive), "{what}");
        assert_eq!(t.data("profiles", "default"), profile, "{what}");
        assert_eq!(secret(&t), Some(json!("right")), "{what}");
        assert_eq!(t.data("wan_links", "default")["usable"], false, "{what}");
        let next = t.timer_payload("redial_retry");
        assert_eq!((&next["username"], &next["redial_attempt"], &next["interface"]), (&json!("user-old"), &json!(3), &json!("eth0")), "{what}");

        t.w().o.pads_timeout = false;
        t.refire("redial_retry");
        let last = t.data("sessions", "last");
        assert_eq!((&last["lcp_ready"], &last["username"], &last["interface"]), (&json!(true), &json!("user-old"), &json!("eth0")), "{what}");
        assert!(!t.has_timer("redial_retry"), "{what}");
    }

    // A random MAC address is picked once, whatever the other dial had.
    for change in [json!({"mac_mode": "interface"}), json!({"mac_mode": "manual", "mac_address": "02:00:00:00:00:99"}), json!({"mac_mode": "interface", "interface": "eth1"})] {
        let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
        t.run("dial", redialing_dial(json!({"mac_mode": "random"})));
        let mac = t.data("l2_identities", "default")["mac_address"].clone();
        lose_session(&mut t, 1);
        t.fails("dial", redialing_dial(change.clone()));
        let identity = t.data("l2_identities", "default");
        assert_eq!((&identity["mac_address"], &identity["mac_mode"], &identity["interface"]), (&mac, &json!("random"), &json!("eth0")), "{change}");
        assert_eq!(t.timer_payload("redial_retry")["mac_address"], mac, "{change}");
        assert_eq!(identity["promisc_enabled_by_plugin"], true, "{change}");
    }
}

#[test]
fn a_dial_that_succeeds_while_the_redial_waits_ends_the_redial() {
    let mut t = waiting_for_redial(2);
    t.w().o.pads_timeout = false;
    t.run("dial", redialing_dial(json!({})));
    assert_eq!(t.data("sessions", "last")["lcp_ready"], true);
    assert!(!t.has_timer("redial_retry"));
}

#[test]
fn a_stopped_redial_leaves_nothing_that_says_it_goes_on() {
    let mut t = waiting_for_redial(2);
    t.run("disconnect", json!({"profile_key": "default", "send_padt": true, "redial_only": true}));
    assert_eq!(t.data("sessions", "last")["phase"], "disconnected");
    assert!(!t.has("sessions", "keepalive"));
    assert!(!t.has_timer("redial_retry"));

    // Nor does a dial that puts an end to the wait.
    let mut t = waiting_for_redial(2);
    t.w().o.pads_timeout = false;
    t.run("dial", redialing_dial(json!({"keepalive_interval_ms": 0})));
    assert_eq!(t.data("sessions", "last")["lcp_ready"], true);
    assert!(!t.has("sessions", "keepalive"));
}

#[test]
fn stopping_a_redial_does_not_cut_off_what_it_has_just_brought_up() {
    let mut t = waiting_for_redial(2);
    t.w().o.pads_timeout = false;
    t.refire("redial_retry");
    let session = t.data("sessions", "last");
    assert_eq!(session["lcp_ready"], true);
    let padts = t.padts_sent();
    t.run("disconnect", json!({"profile_key": "default", "send_padt": true, "redial_only": true}));
    assert_eq!(t.data("sessions", "last"), session);
    assert_eq!(t.padts_sent(), padts);
    t.run("disconnect", json!({"profile_key": "default", "send_padt": true}));
    assert_eq!(t.data("sessions", "last")["phase"], "disconnected");
}

#[test]
fn a_redial_that_waits_for_another_interface_can_be_stopped() {
    let mut t = waiting_for_redial(2);
    t.w().missing_link = "eth9".to_string();
    // Told to go on with it all the same: the MAC is still set up on eth0.
    t.run("dial", redialing_dial(json!({"interface": "eth9", "redial_on_failure": true})));
    assert_eq!(t.data("sessions", "last")["interface"], "eth9");
    assert_eq!(t.data("l2_identities", "default")["interface"], "eth0");
    t.run("disconnect", json!({"profile_key": "default", "send_padt": true, "redial_only": true}));
    assert_eq!(t.data("sessions", "last")["phase"], "disconnected");
    assert!(!t.has("l2_identities", "default"));
    assert!(!t.has_timer("redial_retry"));
}

#[test]
fn a_failed_dial_of_another_profile_does_not_end_the_redial() {
    for (action, refused) in [("dial", true), ("dial", false), ("traffic_probe", true), ("traffic_probe", false)] {
        let mut t = waiting_for_redial(3);
        if refused {
            let mut w = t.w();
            w.o.pads_timeout = false;
            w.o.auth = "pap-reject";
        }
        t.fails(action, redialing_dial(json!({"profile_key": "backup", "auth": "pap", "username": "user", "password": "wrong"})));
        let last = t.data("sessions", "last");
        assert_eq!(last["profile_key"], "default", "{action} {refused}");
        assert_eq!(last["phase"], "redial_wait", "{action} {refused}");
        let next = t.timer_payload("redial_retry");
        assert_eq!(next["profile_key"], "default", "{action} {refused}");
        assert_eq!(next["redial_attempt"], 3, "{action} {refused}");
        t.reconcile();
        assert!(t.has_timer("redial_retry"), "{action} {refused}");
    }
}

/// The redial may bring a session up while the caller, who wants another one,
/// still takes it for lost.
#[test]
fn a_dial_that_replaces_the_session_does_not_take_the_one_that_is_up() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.run("dial", redialing_dial(json!({})));
    let session = t.data("sessions", "last");
    t.run("dial", redialing_dial(json!({"service": "isp"})));
    assert_eq!(t.data("sessions", "last"), session, "without a word about it the session stays");
    assert_eq!(padts_of(&t), []);
    let held = |t: &T| (t.data("l2_identities", "default"), t.data("profiles", "default"), t.w().secrets.clone());
    let before = held(&t);
    t.run("dial", redialing_dial(json!({"interface": "eth1", "mac_mode": "random", "username": "user-new", "password": "new"})));
    assert_eq!(held(&t), before, "nor does the dial change what it goes on with");
    t.run("dial", redialing_dial(json!({"service": "isp", "replace": true})));
    let last = t.data("sessions", "last");
    assert_eq!((&last["service"], &last["lcp_ready"]), (&json!("isp"), &json!(true)));
    assert_eq!(padts_of(&t), [("eth0".to_string(), SESSION_ID)], "the old one is ended first");
    assert!(!js::truthy(&t.data("profiles", "default")["replace"]), "it is asked of this dial only");
}

/// The redial may bring the session up just before a dial with other settings
/// that the provider refuses.
#[test]
fn a_session_whose_replacement_fails_is_dialed_again() {
    let up = |auto_redial: bool| {
        let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
        t.run("dial", redialing_dial(json!({"auth": "pap", "username": "user-old", "password": "right", "mac_mode": "random", "auto_redial": auto_redial})));
        t
    };
    let new = |change: Value| redialing_dial(js::merge(&json!({"auth": "pap", "username": "user-new", "password": "wrong", "replace": true}), &change));
    let secret = |t: &T| t.w().secrets.get("pppoe-password-default").cloned();

    // One that cannot be made at all does not end it.
    let mut t = up(true);
    let (session, identity) = (t.data("sessions", "last"), t.data("l2_identities", "default"));
    t.w().missing_link = "eth9".to_string();
    for (change, error) in [(json!({"interface": "eth9"}), "link not found: eth9"), (json!({"mac_mode": "other"}), "mac_mode must be"), (json!({"auth": "other"}), "auth must be")] {
        let told = t.fails("dial", new(change));
        assert!(told.contains(error), "{told}");
        assert_eq!((t.data("sessions", "last"), t.data("l2_identities", "default")), (session.clone(), identity.clone()), "{error}");
        assert_eq!((secret(&t), padts_of(&t).len()), (Some(json!("right")), 0), "{error}");
    }

    t.w().o.auth = "pap-reject";
    t.fails("dial", new(json!({"mac_mode": "interface"})));
    let last = t.data("sessions", "last");
    assert_eq!((&last["phase"], &last["desired_state"], &last["username"]), (&json!("redial_wait"), &json!("up"), &json!("user-old")));
    assert_eq!((secret(&t), t.data("profiles", "default")["username"].clone()), (Some(json!("right")), json!("user-old")));
    assert_eq!(t.data("l2_identities", "default")["mac_address"], identity["mac_address"]);
    t.w().o.auth = "pap";
    t.refire("redial_retry");
    let last = t.data("sessions", "last");
    assert_eq!((&last["lcp_ready"], &last["username"], &last["mac_address"]), (&json!(true), &json!("user-old"), &identity["mac_address"]));

    // Without automatic redial nobody dials it again.
    let mut t = up(false);
    t.w().o.auth = "pap-reject";
    t.fails("dial", new(json!({"auto_redial": false})));
    assert!(!t.has_timer("redial_retry"));
}

#[test]
fn a_redial_ends_with_the_plugin() {
    // The record of a dial that failed has no session to hang up.
    let mut t = T::new(Opts { pads_timeout: true, ..auth("none") });
    t.run("dial", redialing_dial(json!({"redial_on_failure": true})));
    assert!(!js::truthy(&t.data("sessions", "last")["session_id"]));
    t.deactivate();
    let last = t.data("sessions", "last");
    assert_eq!(last["phase"], "disconnected");
    assert_eq!(last["desired_state"], "down");
    t.reconcile();
    assert!(!t.has_timer("redial_retry"), "it does not dial by itself when it is enabled again");
}

#[test]
fn a_first_dial_that_fails_is_not_dialed_again() {
    let mut t = T::new(Opts { pads_timeout: true, ..auth("none") });
    t.fails("dial", redialing_dial(json!({})));
    assert!(!t.has_timer("redial_retry"));
    assert_eq!(t.data("sessions", "last")["phase"], "timeout");
}

#[test]
fn a_dial_for_a_session_that_is_wanted_goes_on_until_it_is_up() {
    let mut t = T::new(Opts { pads_timeout: true, ..auth("none") });
    // As after a disconnect: the record says that nobody wants the session.
    t.set("sessions", "last", json!({"phase": "disconnected", "profile_key": "default", "desired_state": "down", "padt_sent": true,
        "session_id": SESSION_ID, "ac_mac": AC_MAC, "lcp_ready": false}));
    t.run("dial", redialing_dial(json!({"redial_on_failure": true})));
    let last = t.data("sessions", "last");
    assert_eq!(last["phase"], "redial_wait");
    assert_eq!(last["desired_state"], "up");
    assert!(!js::truthy(&last["padt_sent"]), "the record is of the new session");
    assert_eq!(last["redial_next_attempt"], 1);
    assert_eq!(t.data("sessions", "keepalive")["phase"], "redial_wait");
    assert!(!js::truthy(&t.data("profiles", "default")["redial_on_failure"]), "it is asked of this dial only");
    // A restart of the plugin keeps it.
    t.reconcile();
    t.w().o.pads_timeout = false;
    t.refire("redial_retry");
    assert_eq!(t.data("sessions", "last")["lcp_ready"], true);

    // Without automatic redial it is a dial like any other.
    let mut t = T::new(Opts { pads_timeout: true, ..auth("none") });
    t.fails("dial", redialing_dial(json!({"redial_on_failure": true, "auto_redial": false})));
    assert!(!t.has_timer("redial_retry"));
}

#[test]
fn a_redial_that_waited_for_its_interface_survives_a_restart() {
    let mut t = waiting_for_redial(2);
    t.w().missing_link = "eth0".to_string();
    t.refire("redial_retry");
    assert_eq!(t.data("sessions", "last")["phase"], "redial_wait");
    assert!(js::text(&t.data("sessions", "last")["redial_error"]).contains("link not found: eth0"));
    t.reconcile();
    assert!(t.has_timer("redial_retry"), "the interface may come back");
    let mut w = t.w();
    w.missing_link.clear();
    w.o.pads_timeout = false;
    drop(w);
    t.refire("redial_retry");
    assert_eq!(t.data("sessions", "last")["lcp_ready"], true);
}

#[test]
fn redial_discovery_failure_retries_without_the_old_keepalive() {
    let mut t = T::new(Opts { pads_timeout: true, ..auth("none") });
    t.seed_up_session(json!({"local_interface": "veerlocal0"}));
    t.timer("lcp_echo", echo_payload(json!({"send_padt": false, "keepalive_failure_threshold": 1, "keepalive_failure_grace_ms": 0,
        "keepalive_confirm_timeout_ms": 100, "auto_redial": true, "redial_clear_tunnel": true, "redial_retry_initial_ms": 250,
        "redial_retry_max_ms": 1000, "local_interface": "veerlocal0", "wan_core_sync": true, "wan_core_required": true, "wan_core_apply": true})));
    t.refire("redial_retry");
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "redial_wait");
    assert_eq!(keepalive["redial_next_attempt"], 2);
    assert!(js::text(&keepalive["redial_error"]).contains("PADS timeout"));
    assert!(!t.has_timer("lcp_echo"), "failed discovery must not resume the stale session keepalive");
    let wan = t.plugin_record("wan_core/sessions/default").expect("failed discovery should publish WAN Core");
    assert_eq!(wan["enabled"], false, "failed discovery should keep WAN Core fail-closed");

    t.w().o.pads_timeout = false;
    t.refire("redial_retry");
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "redial_ok");
    assert_eq!(keepalive["redial_attempt"], 2);
    assert!(t.has_timer("lcp_echo"), "recovered discovery should arm only the new session keepalive");
    assert!(!t.has_timer("redial_retry"));
    let wan = t.plugin_record("wan_core/sessions/default").unwrap();
    assert!(wan["enabled"] == true && wan["apply"] == true, "successful retry should republish WAN Core");
}

// ------------------------------------------------------------ disconnect and stale timers

#[test]
fn disconnect_clears_tunnel_and_wan_state() {
    let mut t = T::new(Opts { terminate_on_padt: true, ..auth("none") });
    t.seed_up_session(json!({}));
    t.set("sessions", "last", json!({"phase": "session_probe", "wan_id": "default", "session_id": SESSION_ID, "ac_mac": AC_MAC,
        "lcp_ready": true}));
    t.run("disconnect", json!({"interface": "eth0", "wan_core_sync": true, "wan_core_apply": true}));

    {
        let w = t.w();
        let padt = w.l2_sends.iter().chain(w.l2_exchanges.iter()).any(|req| {
            req["ethertype"] == DISC && discovery_code(&js::text(&req["payload"])) == CODE_PADT
        });
        assert!(padt, "disconnect should send PADT");
    }
    assert!(t.sent_control(PPP_LCP, 6, 0x7e), "disconnect should acknowledge the peer LCP Terminate-Request");
    let last = t.data("sessions", "last");
    assert_eq!(last["phase"], "disconnected");
    assert_eq!(last["padt_sent"], true);
    assert_eq!(last["lcp_terminate_ack_sent"], true);
    assert_eq!(last["disconnect_control"]["phase"], "terminated");
    assert_eq!(last["disconnect_control"]["terminate_acks_sent"], 1);
    let wan = t.record("wan_links", "default");
    assert_eq!(wan["enabled"], false);
    assert_eq!(wan["data"]["usable"], false);
    assert_eq!(wan["data"]["phase"], "disconnected");
    assert!(t.tunnel_puts().contains(&zero()), "disconnect should clear tunnel config");
    assert!(!t.has_timer("tunnel_repair"), "disconnect should clear tunnel repair timer");
}

/// A session on eth0 with a random MAC, whose interface is gone since.
fn session_on_a_missing_interface() -> T {
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.run("dial", redialing_dial(json!({"mac_mode": "random"})));
    assert!(t.net_call("setPromiscuous:eth0:true"));
    t.w().missing_link = "eth0".to_string();
    t
}

#[test]
fn a_session_whose_interface_is_gone_can_be_disconnected() {
    let mut t = session_on_a_missing_interface();
    t.run("disconnect", json!({"profile_key": "default", "send_padt": true}));
    let last = t.data("sessions", "last");
    assert_eq!(last["phase"], "disconnected");
    assert_eq!(last["desired_state"], "down");
    assert!(js::text(&last["padt_error"]).contains("link not found: eth0"));
    assert!(!t.has("l2_identities", "default"));
    assert!(!t.has("tunnel_configs", "active"));
    assert!(!t.has_timer("lcp_echo") && !t.has_timer("redial_retry"));
    assert_eq!(t.data("wan_links", "default")["usable"], false);
}

#[test]
fn a_session_whose_interface_is_gone_can_move_to_another_one() {
    let mut t = session_on_a_missing_interface();
    t.run("disconnect", json!({"profile_key": "default", "interface": "eth0", "send_padt": true}));
    t.run("dial", redialing_dial(json!({"interface": "eth1", "mac_mode": "random"})));
    assert_eq!(t.data("l2_identities", "default")["interface"], "eth1");
    assert_eq!(t.data("sessions", "last")["lcp_ready"], true);

    // Without a disconnect before it, as from the redial.
    let mut t = session_on_a_missing_interface();
    t.w().o.echo_replies = false;
    let echo = t.timer_payload("lcp_echo");
    t.timer("lcp_echo", echo);
    t.run("dial", redialing_dial(json!({"interface": "eth1", "mac_mode": "random"})));
    assert_eq!(t.data("l2_identities", "default")["interface"], "eth1");
    assert_eq!(t.data("sessions", "last")["interface"], "eth1");
}

/// The PADTs the client sent, by interface and session.
fn padts_of(t: &T) -> Vec<(String, u64)> {
    let w = t.w();
    let padts = w.l2_sends.iter().chain(&w.l2_exchanges).map(|req| (js::text(&req["interface"]), js::text(&req["payload"])));
    padts.filter(|(_, payload)| discovery_code(payload) == CODE_PADT).map(|(interface, payload)| (interface, u64::from_str_radix(&payload[4..8], 16).unwrap())).collect()
}

/// The provider did not hear of its end, and an account may have one session.
#[test]
fn a_session_the_provider_still_keeps_is_ended_before_the_next_login() {
    const NEW: (&str, u64) = ("02:00:00:00:00:a2", 0x0021);
    // The interface is gone, and came back under another name.
    for hung_up in [false, true] {
        let mut t = session_on_a_missing_interface();
        if hung_up {
            t.run("disconnect", json!({"profile_key": "default", "send_padt": true}));
        } else {
            t.w().o.echo_replies = false;
            let echo = t.timer_payload("lcp_echo");
            t.timer("lcp_echo", echo);
        }
        assert_eq!(padts_of(&t), [], "nothing can be sent there");
        let mut last = t.data("sessions", "last");
        last["local_mac"] = json!("02:00:00:00:00:77");
        t.set("sessions", "last", last);
        t.w().peer = Some(NEW);
        t.run("dial", redialing_dial(json!({"interface": "eth1", "mac_mode": "random"})));
        assert_eq!(padts_of(&t), [("eth1".to_string(), SESSION_ID)], "hung up: {hung_up}");
        {
            let w = t.w();
            let padt = w.l2_sends.iter().find(|req| discovery_code(&js::text(&req["payload"])) == CODE_PADT).unwrap();
            assert_eq!(padt["src_mac"], "02:00:00:00:00:77", "of the session, not of the interface it is sent on");
        }
        let last = t.data("sessions", "last");
        assert_eq!((&last["session_id"], &last["lcp_ready"]), (&json!(NEW.1), &json!(true)));
        // Once is enough.
        t.run("disconnect", json!({"profile_key": "default", "send_padt": true}));
        t.w().peer = None;
        t.run("dial", redialing_dial(json!({"interface": "eth1", "mac_mode": "random"})));
        assert_eq!(padts_of(&t).len(), 2, "that one was told");
    }

    // The line was down when the session was given up.
    let mut t = waiting_for_redial(1);
    assert_eq!(padts_of(&t), [("eth0".to_string(), SESSION_ID)], "which may have come to nobody");
    t.w().o.pads_timeout = false;
    t.w().peer = Some(NEW);
    t.refire("redial_retry");
    assert_eq!(padts_of(&t), [("eth0".to_string(), SESSION_ID), ("eth0".to_string(), SESSION_ID)]);
    assert_eq!(t.data("sessions", "last")["session_id"], NEW.1);

    // Dials in between that find nobody do not make it forgotten, and neither
    // does a disconnect that nobody hears.
    for between in ["dial", "redial_on_failure", "discover", "disconnect"] {
        let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
        let manual = between == "dial" || between == "discover";
        t.run("dial", redialing_dial(json!({"auto_redial": !manual})));
        {
            let mut w = t.w();
            w.o.echo_replies = false;
            w.o.pado_timeout = true;
        }
        let echo = t.timer_payload("lcp_echo");
        t.timer("lcp_echo", echo);
        assert_eq!(t.data("sessions", "last")["lcp_ready"], false, "{between}");
        for _ in 0..2 {
            match between {
                "dial" => drop(t.fails("dial", redialing_dial(json!({"auto_redial": false})))),
                "discover" => drop(t.run("discover", redialing_dial(json!({"auto_redial": false})))),
                "disconnect" => drop(t.run("disconnect", json!({"profile_key": "default", "redial_only": true}))),
                _ => drop(t.run("dial", redialing_dial(json!({"redial_on_failure": true})))),
            }
        }
        let before = padts_of(&t).len();
        t.w().o.pado_timeout = false;
        t.w().peer = Some(NEW);
        t.run("dial", redialing_dial(json!({})));
        let padts = padts_of(&t);
        assert_eq!(padts[before..], [("eth0".to_string(), SESSION_ID)], "{between}");
        let last = t.data("sessions", "last");
        assert_eq!((&last["session_id"], &last["left_open"]), (&json!(NEW.1), &Value::Null), "{between}");
    }

    // Nor does a dial that replaces it, and fails too.
    let mut t = session_on_a_missing_interface();
    t.w().o.pado_timeout = true;
    t.fails("dial", redialing_dial(json!({"interface": "eth1", "replace": true})));
    assert_eq!((t.data("sessions", "last")["phase"].clone(), padts_of(&t)), (json!("redial_wait"), vec![]));
    {
        let mut w = t.w();
        w.missing_link = String::new();
        w.o.pado_timeout = false;
        w.peer = Some(NEW);
    }
    t.refire("redial_retry");
    assert_eq!(padts_of(&t), [("eth0".to_string(), SESSION_ID)]);
    assert_eq!(t.data("sessions", "last")["session_id"], NEW.1);

    // Not one of another profile, and not one that the provider ended.
    let mut t = waiting_for_redial(1);
    t.w().o.pads_timeout = false;
    let before = padts_of(&t).len();
    t.run("dial", redialing_dial(json!({"profile_key": "backup"})));
    assert_eq!(padts_of(&t).len(), before);
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.run("dial", redialing_dial(json!({})));
    t.set_session_events(0, 0, 1);
    t.repair();
    t.refire("redial_retry");
    assert_eq!(t.data("sessions", "last")["lcp_ready"], true);
    assert_eq!(padts_of(&t), []);
}

#[test]
fn a_disconnect_after_a_dial_that_set_nothing_up_succeeds() {
    let mut t = T::new(auth("none"));
    t.w().o.link_get_error = "net_access operation link.read on interface em1 is not declared".to_string();
    t.fails("dial", redialing_dial(json!({"interface": "em1"})));
    t.run("disconnect", json!({"profile_key": "default", "interface": "em1", "send_padt": true}));
    assert_eq!(t.data("sessions", "last")["phase"], "disconnected");
}

#[test]
fn a_missing_interface_does_not_hold_up_a_cleared_state_or_a_deactivation() {
    let mut t = session_on_a_missing_interface();
    t.run("clear_state", json!({"profile_key": "default"}));
    assert!(!t.has("l2_identities", "default") && !t.has("sessions", "last"));

    let mut t = session_on_a_missing_interface();
    t.deactivate();
    assert!(!t.has("l2_identities", "default"));
    assert_eq!(t.data("sessions", "last")["phase"], "disconnected");
}

#[test]
fn an_interface_that_does_not_answer_is_not_taken_for_gone() {
    let mut t = session_on_a_missing_interface();
    t.w().missing_link.clear();
    t.w().o.link_get_error = "netlink: operation timed out".to_string();
    let error = t.fails("disconnect", json!({"profile_key": "default", "send_padt": true}));
    assert!(error.contains("timed out"), "{error}");
    assert!(t.has("l2_identities", "default"), "its MAC and mode are still to be put back");
}

#[test]
fn a_disconnect_leaves_the_session_of_another_profile_alone() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.run("dial", redialing_dial(json!({"profile_key": "backup"})));
    let session = t.data("sessions", "last");
    let tunnel = t.data("tunnel_configs", "active");
    let ops = t.l2_ops();
    // What an earlier session of the default profile left.
    t.set("wan_links", "default", json!({"wan_id": "default", "state": "up", "usable": true}));
    t.set("l2_identities", "default", json!({"interface": "eth0", "mac_mode": "random", "mac_address": "02:00:00:00:00:77",
        "custom_mac": true, "promisc_enabled_by_plugin": false}));
    t.run("disconnect", json!({"profile_key": "default", "interface": "eth0", "send_padt": true}));
    assert_eq!(t.data("sessions", "last"), session);
    assert_eq!(t.data("tunnel_configs", "active"), tunnel);
    assert!(t.has_timer("lcp_echo"));
    assert_eq!(t.l2_ops(), ops, "the provider hears nothing of it");
    assert!(t.has("l2_identities", "backup"));
    assert!(!t.has("l2_identities", "default"), "its own things are cleaned up");
    assert_eq!(t.data("wan_links", "default")["usable"], false);
    assert_eq!(t.data("wan_links", "backup")["usable"], true);

    t.run("disconnect", json!({"profile_key": "backup", "send_padt": true}));
    assert_eq!(t.data("sessions", "last")["phase"], "disconnected");
    assert!(!t.has("tunnel_configs", "active"));
}

#[test]
fn a_disconnect_still_ends_a_tunnel_that_a_failed_dial_elsewhere_left() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.run("dial", redialing_dial(json!({})));
    t.w().o.pads_timeout = true;
    // The one session record is now of the dial that failed.
    t.fails("dial", redialing_dial(json!({"profile_key": "backup"})));
    assert_eq!(t.data("sessions", "last")["profile_key"], "backup");
    t.run("disconnect", json!({"profile_key": "default", "send_padt": true}));
    assert!(!t.has("tunnel_configs", "active"));
    assert!(!t.has("l2_identities", "default"));
}

#[test]
fn a_refused_password_is_told_in_plain_words() {
    let dial = |auth: &str| redialing_dial(json!({"auth": auth, "username": "user", "password": "wrong"}));
    let mut t = T::new(auth("pap-reject"));
    let error = t.fails("dial", dial("pap"));
    assert!(error.contains("PPPoE authentication failed: the provider refused the user name or password (\"denied\")"), "{error}");
    assert!(!error.contains("LCP"), "{error}");
    assert_eq!(t.padts_sent(), 1, "the provider does not keep the session");

    // Also without a tunnel, where nothing else needs the login.
    let mut t = T::new(auth("pap-reject"));
    let error = t.fails("dial", js::merge(&dial("pap"), &json!({"install_tunnel": false})));
    assert!(error.contains("the provider refused the user name or password"), "{error}");
    assert_eq!(t.padts_sent(), 1);
    assert!(!t.has_timer("lcp_echo"));

    // A probe has the refusal in its record.
    let mut t = T::new(auth("pap-reject"));
    t.run("probe_session", plain_dial(json!({"auth": "pap", "username": "user", "password": "wrong", "install_tunnel": false})));
    let last = t.data("sessions", "last");
    assert_eq!(last["auth_failed"], true);
    assert_eq!(last["auth_message"], "denied");
}

#[test]
fn the_reason_of_a_pap_refusal_is_read_with_and_without_its_length() {
    let read = |data: &[u8]| crate::session::pap_refusal(data);
    assert_eq!(read(b"\x06denied"), "denied");
    assert_eq!(read(b"\x06denied and padding"), "denied");
    assert_eq!(read(b"denied"), "denied");
    assert_eq!(read(b"\x00"), "");
    assert_eq!(read(b""), "");
    assert_eq!(read("\x0c\u{8d26}\u{53f7}\u{6b20}\u{8d39}".as_bytes()), "\u{8d26}\u{53f7}\u{6b20}\u{8d39}");
    assert_eq!(read(b"say \"no\"\r\n twice"), "say no twice");
    assert_eq!(read(&[b'x'; 200]).len(), 120, "one short line");
    assert_eq!(read(b"\x04\xd5\xca\xba\xc5"), "", "GBK");
}

#[test]
fn a_dial_that_ends_before_the_login_names_its_step() {
    let failure = |session: Value| crate::lease::session_failure(&js::merge(&json!({"session_id": 5}), &session));
    assert_eq!(failure(json!({"lcp_ready": false})), "PPPoE link negotiation failed: no answer from the provider, or it ended the session");
    assert_eq!(failure(json!({"lcp_ready": false, "peer_terminated": true})), "PPPoE link negotiation failed: the provider ended the session");
    assert_eq!(failure(json!({"auth_sent": true})), "PPPoE authentication failed: no answer from the provider, or it ended the session");
    assert_eq!(failure(json!({"auth_sent": true, "auth_failed": true, "auth_message": ""})),
        "PPPoE authentication failed: the provider refused the user name or password");
}

#[test]
fn dial_is_idempotent_while_a_session_is_active() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.run("dial", plain_dial(json!({"auth": "none", "request_pd": false, "keepalive_interval_ms": 1000, "post_session_control_ms": 0})));
    let first = t.data("sessions", "last");
    let exchanges = t.w().l2_exchanges.len();
    t.run("dial", json!({"profile_key": "default"}));
    let second = t.data("sessions", "last");
    assert_eq!(t.w().l2_exchanges.len(), exchanges, "dial on an active profile must not start another discovery");
    assert_eq!(second["session_id"], first["session_id"]);
    assert_eq!(second["session_generation"], first["session_generation"]);
    assert!(is_hex(&first["session_generation"], 16));
}

#[test]
fn queued_session_timers_cannot_revive_a_disconnected_session() {
    let mut t = T::new(Opts { echo_replies: true, terminate_on_padt: true, ..auth("none") });
    t.run("dial", plain_dial(json!({"auth": "none", "request_pd": false, "keepalive_interval_ms": 1000, "post_session_control_ms": 1000})));
    let stale_keepalive = t.timer_payload("lcp_echo");
    let stale_control = t.timer_payload("session_control");
    assert!(js::truthy(&stale_keepalive["session_generation"]), "keepalive must carry the active session generation");
    assert_eq!(stale_control["session_generation"], stale_keepalive["session_generation"]);

    t.run("disconnect", json!({"profile_key": "default"}));
    let ops = t.l2_ops();
    t.timer("lcp_echo", stale_keepalive.clone());
    t.timer("session_control", stale_control);
    let last = t.data("sessions", "last");
    assert_eq!(last["phase"], "disconnected");
    assert_eq!(last["desired_state"], "down");
    assert_eq!(t.l2_ops(), ops, "queued session timers must exit before any L2 operation");
    assert!(!t.has_timer("lcp_echo"));
    assert!(!t.has_timer("session_control"));
    assert!(!t.has_timer("redial_retry"));

    t.set("sessions", "last", json!({"phase": "session_probe", "profile_key": "default", "session_id": SESSION_ID, "ac_mac": AC_MAC,
        "session_generation": "ff".repeat(8), "desired_state": "up", "lcp_ready": true, "padt_sent": false}));
    t.timer("lcp_echo", stale_keepalive);
    assert_eq!(t.l2_ops(), ops, "a reused session id and AC MAC must still reject an older generation");
}

#[test]
fn queued_redial_cannot_run_after_disconnect() {
    let mut t = T::new(auth("none"));
    t.set("sessions", "last", json!({"phase": "session_probe", "profile_key": "default", "session_id": SESSION_ID, "ac_mac": AC_MAC,
        "lcp_ready": true}));
    t.set("wan_links", "default", json!({"wan_id": "default", "state": "up", "usable": true, "session_id": SESSION_ID, "ac_mac": AC_MAC}));
    t.timer("lcp_echo", echo_payload(json!({"keepalive_failure_threshold": 1, "keepalive_failure_grace_ms": 0,
        "keepalive_confirm_timeout_ms": 20, "auto_redial": true, "redial_clear_tunnel": true, "redial_retry_initial_ms": 250})));
    let stale = t.timer_payload("redial_retry");
    assert!(js::truthy(&stale["redial_generation"]), "redial retry must carry a cancellation generation");

    t.run("disconnect", json!({"profile_key": "default", "interface": "eth0", "auth": "none", "disconnect_drain_ms": 0,
        "session_id": SESSION_ID, "ac_mac": AC_MAC, "wan_core_sync": false}));
    let exchanges = t.w().l2_exchanges.len();
    t.timer("redial_retry", stale);
    assert_eq!(t.w().l2_exchanges.len(), exchanges, "queued redial must not send PADI after disconnect");
    assert_eq!(t.data("sessions", "last")["phase"], "disconnected");
    assert!(!t.has_timer("redial_retry"));
}

// ------------------------------------------------------------ tunnel config and repair

#[test]
fn tunnel_config_runtime_apply_replays_and_clears_the_map() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("traffic_probe", ipv4_tunnel_probe());
    let record = t.record("tunnel_configs", "active");
    let value = js::text(&record["data"]["value_hex"]);

    // A dataplane reload creates an empty map.
    t.w().map_puts.clear();
    t.w().map_values.clear();
    t.apply_tunnel_configs(json!([{"key": "active", "data": record["data"], "enabled": true}]));
    assert_eq!(t.tunnel_puts().first(), Some(&value), "runtime_apply should replay the tunnel config into the eBPF map");

    t.w().map_puts.clear();
    t.w().map_values.clear();
    let mut legacy = record["data"].clone();
    legacy["value_hex"] = json!(&value[..96]);
    for key in ["lcp_magic", "profile_key", "wan_link_mac", "local_dst_mac_explicit", "repair_preparation"] {
        legacy.as_object_mut().unwrap().remove(key);
    }
    t.apply_tunnel_configs(json!([{"key": "active", "data": legacy, "enabled": true}]));
    assert_eq!(t.tunnel_puts().first(), Some(&format!("{}{}", &value[..96], "00".repeat(4))), "legacy tunnel config should gain a zero LCP magic");

    t.w().map_puts.clear();
    t.h.fake.delete_record("tunnel_configs", "active");
    t.apply_tunnel_configs(json!([]));
    assert_eq!(t.tunnel_puts().first(), Some(&zero()), "empty tunnel config apply should write the zero ABI value");
}

// The host reads a resource_apply snapshot before the event waits for the
// plugin's queue, so a disconnect or a dial can run in between.
#[test]
fn stale_tunnel_config_snapshots_follow_the_stored_record() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    let map_key = "pppoe_tunnel/pppoe_tunnel_config/00000000";
    let empty = json!(t.h.fake.records("tunnel_configs"));
    t.run("traffic_probe", ipv4_tunnel_probe());
    let live = t.h.fake.records("tunnel_configs");
    assert_eq!(live.len(), 1, "traffic_probe should store the tunnel config");
    assert!(js::number(&live[0]["revision"]) > 0.0, "stored tunnel config should carry a revision");
    let tunnel = t.w().map_values.get(map_key).cloned().expect("traffic_probe should write the tunnel config");
    assert_ne!(tunnel, zero());

    // An empty snapshot taken before the session came up must not clear it.
    t.w().map_puts.clear();
    t.apply_tunnel_configs(empty);
    assert_eq!(t.w().map_values.get(map_key), Some(&tunnel), "stale empty snapshot must not clear a live tunnel");
    assert!(t.has_timer("tunnel_repair"), "live tunnel should keep its repair timer");

    t.run("disconnect", json!({"interface": "eth0", "profile_key": "default"}));
    assert!(!t.has("tunnel_configs", "active"), "disconnect should delete the tunnel config");
    assert_eq!(t.w().map_values.get(map_key), Some(&zero()), "disconnect should clear the tunnel map");
    assert!(!t.has_timer("tunnel_repair"), "disconnect should clear the repair timer");

    // A snapshot taken before the disconnect must not write the session back.
    t.w().map_puts.clear();
    t.apply_tunnel_configs(json!(live));
    assert_eq!(t.w().map_values.get(map_key), Some(&zero()), "stale live snapshot must not revive a disconnected tunnel");
    assert!(t.tunnel_puts().iter().all(|value| *value == zero()), "stale live snapshot must not write a tunnel config");
    assert!(!t.has_timer("tunnel_repair"), "stale live snapshot must not arm the repair timer");
    assert!(!t.has("tunnel_configs", "active"), "stale live snapshot must not recreate the record");
}

#[test]
fn tunnel_repair_follows_the_current_interfaces() {
    let mut t = T::new(auth("pap"));
    t.run("traffic_probe", json!({"interface": "eth0", "username": "user", "password": "pass", "auth": "pap", "timeout_ms": 50,
        "post_session_control_ms": 0, "send_padt": false, "local_interface": "veerlocal0", "pipeline_interface": PIPELINE,
        "wan_core_sync": false}));
    t.w().map_puts.clear();
    t.repair();
    t.repair();
    assert_eq!(t.w().map_puts.len(), 0, "stable repair must not rewrite the map");
    t.set("profiles", "default", json!({"interface": "eth0", "mru": 1200, "mac_mode": "manual", "mac_address": "02:00:00:00:99:88"}));
    {
        let mut w = t.w();
        w.net_calls.clear();
        let mut local = w.link("veerlocal0");
        local["ifindex"] = json!(201);
        local["peer_ifindex"] = json!(202);
        local["mac"] = json!("02:00:00:00:21:01");
        let mut peer = w.link(PIPELINE);
        peer["ifindex"] = json!(202);
        peer["peer_ifindex"] = json!(201);
        w.links.insert("veerlocal0".to_string(), local);
        w.links.insert(PIPELINE.to_string(), peer);
    }
    t.repair();
    let repaired = t.data("tunnel_configs", "active");
    let value = decode_tunnel_config_hex(&js::text(&repaired["value_hex"])).unwrap();
    assert_eq!(value["local_ifindex"], 201);
    assert_eq!(value["pipeline_ifindex"], 202);
    assert_eq!(value["local_dst_mac"], "02:00:00:00:21:01");
    assert_eq!(value["session_id"], SESSION_ID, "handoff repair must preserve the PPP session");
    assert_eq!(value["wan_src_mac"], LOCAL_MAC, "repair must retain the live client identity");
    assert!(t.net_call("setGSO:veerlocal0:1492:1"), "repair must retain the live MTU despite profile edits");
    assert_eq!(t.data("l2_identities", "default")["mac_address"], LOCAL_MAC);

    t.w().missing_link = "veerlocal0".to_string();
    t.repair();
    assert_eq!(t.last_put(), zero(), "missing interface must deactivate the tunnel");
    assert!(js::text(&t.data("tunnel_configs", "active")["last_repair_error"]).contains("link not found"));
    let cleared = t.w().map_puts.len();
    t.repair();
    assert_eq!(t.w().map_puts.len(), cleared, "an already disabled tunnel needs no repeated map writes");
    t.w().missing_link.clear();
    t.repair();
    assert_eq!(t.last_put(), js::text(&repaired["value_hex"]));
    assert_eq!(t.data("tunnel_configs", "active")["last_repair_error"], "");

    t.w().link_mut("veerlocal0")["up"] = json!(false);
    t.repair();
    assert_eq!(t.last_put(), zero(), "a down endpoint must deactivate the tunnel");
    t.w().link_mut("veerlocal0")["up"] = json!(true);
    t.repair();
    assert_eq!(t.last_put(), js::text(&repaired["value_hex"]));
    t.w().link_mut(PIPELINE)["peer_ifindex"] = json!(999);
    t.repair();
    assert_eq!(t.last_put(), zero(), "unrelated veth must not be adopted");
    t.w().link_mut(PIPELINE)["peer_ifindex"] = json!(201);
    t.w().link_mut("eth0")["mac"] = json!("02:00:00:00:99:01");
    t.repair();
    assert!(js::text(&t.data("tunnel_configs", "active")["last_repair_error"]).contains("WAN identity changed"));
}

#[test]
fn the_tunnel_wakes_the_plugin_when_the_ac_ends_the_session() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("traffic_probe", tunnel_dial(json!({})));
    let repair = t.h.fake.timer("tunnel_repair").unwrap();
    assert_eq!(repair["delay_ms"], 300000, "only the fallback check is armed: {repair}");
    t.h.ring("session_end", &["0100000034120000".to_string()]).unwrap();
    assert!(!t.has_timer("redial_retry"), "a wake without a count changes nothing");
    t.set_session_events(1, 1, 0);
    t.h.ring("session_end", &["0200000034120000".to_string()]).unwrap();
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "redial_wait", "{keepalive}");
    assert_eq!(keepalive["redial_trigger"], "ac_terminate");
    assert!(t.has_timer("redial_retry"));
    assert_eq!(t.session_events(), (0, 0, 0), "an event is handled once");
    assert!(!t.has_timer("tunnel_repair"), "the ended session's tunnel needs no checks");
}

#[test]
fn link_events_of_the_tunnel_interfaces_repair_it() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("traffic_probe", tunnel_dial(json!({})));
    let installed = t.last_put();
    assert_ne!(installed, zero());
    assert_eq!(t.h.emit("net.link", json!({"operation": "update", "name": "eth9", "ifindex": 99})).unwrap(), 1);
    assert!(!t.has_timer("tunnel_event"), "another interface needs no repair");

    t.w().link_mut("veerlocal0")["up"] = json!(false);
    t.h.emit("net.link", json!({"operation": "update", "name": "veerlocal0", "admin_up": false})).unwrap();
    assert_eq!(t.h.fake.timer("tunnel_event").unwrap()["delay_ms"], 250);
    t.h.fake.edit_timer("tunnel_event", |timer| timer["delay_ms"] = json!(1234));
    t.h.emit("net.link", json!({"operation": "update", "name": "eth0"})).unwrap();
    assert_eq!(t.h.fake.timer("tunnel_event").unwrap()["delay_ms"], 1234, "a pending repair is not pushed back");
    t.h.fire_timer("tunnel_event").unwrap();
    assert_eq!(t.last_put(), zero(), "a down endpoint must deactivate the tunnel");
    // A failed repair retries with backoff until it works.
    assert_eq!(t.h.fake.timer("tunnel_retry").unwrap()["delay_ms"], 2000);
    t.h.fire_timer("tunnel_retry").unwrap();
    assert_eq!(t.h.fake.timer("tunnel_retry").unwrap()["delay_ms"], 4000);
    t.w().link_mut("veerlocal0")["up"] = json!(true);
    t.h.fire_timer("tunnel_retry").unwrap();
    assert_eq!(t.last_put(), installed, "the endpoint is back");
    assert!(!t.has_timer("tunnel_retry"), "a working tunnel needs no retry");

    // A resync stands for events that may be lost, of any interface.
    t.h.emit("net.link", json!({"operation": "resync", "reason": "test"})).unwrap();
    assert!(t.has_timer("tunnel_event"));
    t.run("disconnect", json!({"interface": "eth0", "profile_key": "default"}));
    for timer in ["tunnel_event", "tunnel_retry", "tunnel_repair"] {
        assert!(!t.has_timer(timer), "disconnect clears {timer}");
    }
    t.h.emit("net.link", json!({"operation": "update", "name": "veerlocal0"})).unwrap();
    assert!(!t.has_timer("tunnel_event"), "no tunnel, nothing to repair");
}

#[test]
fn tunnel_dataplane_switch_preserves_the_session() {
    let mut t = T::new(auth("pap"));
    t.run("traffic_probe", json!({"interface": "eth0", "username": "user", "password": "pass", "auth": "pap", "timeout_ms": 50,
        "post_session_control_ms": 0, "send_padt": false, "local_interface": "veerlocal0", "pipeline_interface": PIPELINE,
        "wan_core_sync": true}));
    let original = t.data("tunnel_configs", "active");
    assert_eq!(original["repair_preparation"]["wan_core_prepared_interfaces"], true);
    for enhanced in [true, false] {
        t.h.plugin.features = Some((enhanced, false, false));
        t.w().net_calls.clear();
        t.w().map_puts.clear();
        let sends = t.w().l2_sends.len();
        t.repair();
        let current = t.data("tunnel_configs", "active");
        assert_eq!(current["dataplane"], if enhanced { "kfuncs" } else { "bpf" });
        assert_eq!(current["session_id"], original["session_id"]);
        assert_eq!(current["value_hex"], original["value_hex"]);
        assert_eq!(t.w().map_puts.len(), 0, "mode switch must preserve tunnel ABI and indices");
        assert_eq!(t.w().l2_sends.len(), sends, "mode switch must not redial");
        assert_eq!(t.w().plugin_action_calls.last().unwrap()["action"], "apply_session", "WAN Core must update its own offload leases");
        assert_eq!(t.w().plugin_record_data("wan_core/status/default")["usable"], true);
        let calls = t.w().net_calls.clone();
        let expect = |call: &str| assert!(calls.iter().any(|item| item == call), "missing {call} in {calls:?}");
        expect(&format!("setGSO:veerlocal0:{}", if enhanced { "65536:65535" } else { "1492:1" }));
        expect(if enhanced { "setOffloads:veerlocal0:gro=true,gso=true,sg=true,tso=true,tx=true" } else { "setOffloads:veerlocal0:gso=false,sg=false,tso=false,tx=true" });
        expect(&if enhanced { format!("setOffloads:{PIPELINE}:gro=true,lro=false,tso=false") } else { format!("setOffloads:{PIPELINE}:gro=false,lro=false") });
        t.w().net_calls.clear();
        t.repair();
        assert_eq!(t.w().net_calls.len(), 0, "stable mode must not repeatedly reconfigure interfaces");
    }
    t.h.plugin.features = Some((true, false, false));
    t.w().set_gso_error = "GSO preparation failed".to_string();
    t.repair();
    assert_eq!(t.last_put(), zero(), "failed mode switch must stop forwarding");
    assert_eq!(t.data("tunnel_configs", "active")["dataplane"], "bpf");
    t.w().set_gso_error.clear();
    t.repair();
    assert_eq!(t.last_put(), js::text(&original["value_hex"]), "retry must restore the same session");
    assert_eq!(t.data("tunnel_configs", "active")["dataplane"], "kfuncs");
}

/// Answers net.link.getOffloads for `port` as a card does whose checksum
/// offload covers plain IP packets only.
fn plain_ip_checksums(t: &mut T, port: &str) {
    t.w().offloads.insert(port.to_string(), json!({"rx": true, "tx": true, "sg": true, "tso": true, "gso": true, "gro": true, "lro": false, "tx_generic": false}));
}

fn tunnel_probe_with_wan_core() -> Value {
    json!({"interface": "eth0", "username": "user", "password": "pass", "auth": "pap", "timeout_ms": 50, "post_session_control_ms": 0, "send_padt": false,
        "local_interface": "veerlocal0", "pipeline_interface": PIPELINE, "wan_core_sync": true})
}

#[test]
fn the_boundary_finishes_checksums_the_port_cannot() {
    let sent = |t: &T| {
        let calls = t.w().plugin_action_calls.clone();
        let prepare = calls.iter().find(|item| item["action"] == "prepare_handoff").expect("WAN Core prepares the boundary");
        prepare["payload"]["interface_preparation"]["local_offloads"]["tx"].clone()
    };
    let link = |name: &str, kind: &str, more: Value| js::merge(&json!({"name": name, "ifindex": 30, "kind": kind, "mtu": 1500, "mac": LOCAL_MAC, "up": true}), &more);
    let dial = |setup: &dyn Fn(&mut T)| {
        let mut t = T::new(auth("pap"));
        setup(&mut t);
        t.run("traffic_probe", tunnel_probe_with_wan_core());
        let record = t.data("tunnel_configs", "active")["boundary_tx_offload"].clone();
        assert_eq!(record, sent(&t));
        record
    };
    assert_eq!(dial(&|_| {}), true, "a card that takes any packet");
    assert_eq!(dial(&|t| plain_ip_checksums(t, "eth0")), false);
    assert_eq!(dial(&|t| {
        plain_ip_checksums(t, "eth0");
        t.w().offloads.get_mut("eth0").unwrap()["tx"] = json!(false);
    }), true, "without any offload the kernel finishes them at the port");
    assert_eq!(dial(&|t| {
        t.w().offloads.insert("eth0".into(), json!({"tx": true}));
    }), true, "an older host does not say");
    // The port of a VLAN, and one of the ports of a bridge.
    assert_eq!(dial(&|t| {
        t.w().links.insert("eth0".into(), link("eth0", "vlan", json!({"parent": "eth9"})));
        plain_ip_checksums(t, "eth9");
    }), false);
    assert_eq!(dial(&|t| {
        t.w().links.insert("eth0".into(), link("eth0", "bridge", json!({})));
        t.w().links.insert("eth8".into(), link("eth8", "device", json!({"master_name": "eth0"})));
        t.w().links.insert("eth9".into(), link("eth9", "device", json!({"master_name": "eth0"})));
        plain_ip_checksums(t, "eth9");
    }), false);
    assert_eq!(dial(&|t| {
        t.w().links.insert("eth0".into(), link("eth0", "bridge", json!({})));
        t.w().links.insert("eth9".into(), link("eth9", "device", json!({"master_name": "br7"})));
        plain_ip_checksums(t, "eth9");
    }), true, "the port of another bridge");
    // A VLAN on a bridge on a bond, as on a virtualization host.
    assert_eq!(dial(&|t| {
        t.w().links.insert("eth0".into(), link("eth0", "vlan", json!({"parent": "vmbr0"})));
        t.w().links.insert("vmbr0".into(), link("vmbr0", "bridge", json!({})));
        t.w().links.insert("bond0".into(), link("bond0", "bond", json!({"master_name": "vmbr0"})));
        t.w().links.insert("nic1".into(), link("nic1", "device", json!({"master_name": "bond0"})));
        plain_ip_checksums(t, "nic1");
    }), false);
    // Interfaces that name each other end.
    assert_eq!(dial(&|t| {
        t.w().links.insert("eth0".into(), link("eth0", "vlan", json!({"parent": "eth9"})));
        t.w().links.insert("eth9".into(), link("eth9", "vlan", json!({"parent": "eth0"})));
    }), true);
}

/// The dial switches the offloads of the port itself off after it prepared
/// the boundary: applying the record finds that the boundary got something
/// else and brings it up to date.
#[test]
fn the_boundary_follows_a_port_the_dial_changes() {
    let mut t = T::new(auth("pap"));
    plain_ip_checksums(&mut t, "eth0");
    t.run("traffic_probe", js::merge(&tunnel_probe_with_wan_core(), &json!({"prepare_wan_offloads": true})));
    assert_eq!(t.w().offloads["eth0"]["tx"], false);
    // The first setting went through WAN Core.
    let calls = t.w().plugin_action_calls.clone();
    let prepare = calls.iter().find(|item| item["action"] == "prepare_handoff").unwrap();
    assert_eq!(prepare["payload"]["interface_preparation"]["local_offloads"]["tx"], false);
    let sent: Vec<String> = t.w().net_calls.iter().filter(|item| item.starts_with("setOffloads:veerlocal0:") || item.starts_with("setOffloads:eth0:")).cloned().collect();
    assert_eq!(sent, [
        "setOffloads:eth0:gro=false,gso=false,sg=false,tso=false,tx=false",
        "setOffloads:veerlocal0:gso=false,sg=false,tso=false,tx=true",
        "setOffloads:eth0:gro=false,gso=false,sg=false,tso=false,tx=false",
    ]);
    assert_eq!(t.data("tunnel_configs", "active")["boundary_tx_offload"], true);
}

/// The plugin may read every interface: the card below its port can have any
/// name.
#[test]
fn the_manifest_reads_every_interface() {
    let manifest: Value = serde_json::from_str(include_str!("../plugin.json")).unwrap();
    let rules = js::array(&manifest["control"]["net_access"]);
    assert!(rules.iter().any(|rule| rule["interfaces"] == json!(["*"]) && rule["operations"] == json!(["link.read"])));
}

#[test]
fn a_live_session_follows_what_the_port_does_with_checksums() {
    let mut t = T::new(auth("pap"));
    t.run("traffic_probe", tunnel_probe_with_wan_core());
    // Up to 1.13.12 the record says nothing, and the boundary keeps them open.
    t.h.fake.edit_record("tunnel_configs", "active", |data| {
        assert_eq!(data.as_object_mut().unwrap().remove("boundary_tx_offload"), Some(json!(true)));
    });
    let old = t.data("tunnel_configs", "active");
    assert_eq!(old.get("boundary_tx_offload"), None);
    let sends = t.w().l2_sends.len();
    t.w().net_calls.clear();
    t.w().map_puts.clear();
    t.repair();
    assert!(t.w().net_calls.is_empty(), "nothing to change for a card that takes any packet");
    assert_eq!(t.data("tunnel_configs", "active"), old);

    // The tunnel works without the change: a failure waits for the next check.
    plain_ip_checksums(&mut t, "eth0");
    t.w().set_gso_error = "GSO preparation failed".to_string();
    t.repair();
    assert_eq!(t.data("tunnel_configs", "active").get("boundary_tx_offload"), None);
    t.w().set_gso_error.clear();
    // So does a record that cannot be written, the last call of the check.
    t.h.fake.clear_calls();
    t.w().net_calls.clear();
    t.repair();
    let calls = t.h.fake.call_names();
    let write = calls.iter().rposition(|name| name.starts_with("resources.set")).expect("the record is written");
    let set = "setOffloads:veerlocal0:gso=false,sg=false,tso=false,tx=false";
    assert!(t.w().net_calls.iter().any(|item| item == set), "{:?}", t.w().net_calls);
    assert_eq!(t.data("tunnel_configs", "active")["boundary_tx_offload"], false);
    t.set("tunnel_configs", "active", old.clone());
    t.h.fake.fail_after(write);
    t.repair();
    assert!(t.h.fake.take_interrupt());
    assert_eq!(t.data("tunnel_configs", "active").get("boundary_tx_offload"), None, "the write that failed");
    assert!(!t.has_timer("tunnel_retry"));
    t.repair();
    let current = t.data("tunnel_configs", "active");
    assert_eq!(current["boundary_tx_offload"], false);
    assert_eq!(current["value_hex"], old["value_hex"]);
    t.w().net_calls.clear();
    t.repair();
    assert_eq!(t.w().net_calls.len(), 0, "sent once");

    // The offload of the card is switched off: the kernel finishes them there.
    t.w().offloads.get_mut("eth0").unwrap()["tx"] = json!(false);
    t.repair();
    assert!(t.w().net_calls.iter().any(|item| item == "setOffloads:veerlocal0:gso=false,sg=false,tso=false,tx=true"), "{:?}", t.w().net_calls);
    assert_eq!(t.data("tunnel_configs", "active")["boundary_tx_offload"], true);
    assert_eq!(t.w().map_puts.len(), 0, "the settings must not touch the tunnel");
    assert_eq!(t.w().l2_sends.len(), sends, "the settings must not redial");
}

#[test]
fn traffic_probe_timeout_fails_closed() {
    let mut t = T::new(Opts { pads_timeout: true, ..auth("pap") });
    let err = t.fails("traffic_probe", json!({
        "interface": "eth0", "username": "user", "password": "pass", "auth": "pap", "timeout_ms": 50, "control_ack_timeout_ms": 10,
        "control_idle_timeout_ms": 1, "max_frames": 4, "negotiate_ipv4": true, "negotiate_ipv6": false, "send_padt": false,
        "post_session_control_ms": 0, "local_interface": "veerlocal0", "wan_core_sync": false,
    }));
    assert!(err.contains("PADS timeout"), "{err}");
    let session = t.data("sessions", "last");
    assert_eq!(session["phase"], "timeout");
    assert_eq!(session["message"], "PADS timeout");
    assert!(!t.has("tunnel_configs", "active"), "failed traffic_probe must not persist tunnel config");
}

#[test]
fn traffic_probe_error_after_pads_releases_the_session() {
    // PADS allocated a session at the AC; an error in the session probe must
    // send PADT, or a single-session AC refuses the next dial until its LCP
    // gives up.
    let mut t = T::new(Opts { session_exchange_error: "network is down", ..auth("pap") });
    let err = t.fails("traffic_probe", json!({
        "interface": "eth0", "username": "user", "password": "pass", "auth": "pap", "timeout_ms": 50, "control_ack_timeout_ms": 10,
        "control_idle_timeout_ms": 1, "max_frames": 4, "negotiate_ipv4": true, "negotiate_ipv6": false, "send_padt": false,
        "post_session_control_ms": 0, "local_interface": "veerlocal0", "wan_core_sync": false,
    }));
    assert!(err.contains("network is down"), "{err}");
    assert!(t.padt_sent(), "a session probe error after PADS must send PADT");
    assert!(!t.has("tunnel_configs", "active"), "failed traffic_probe must not persist tunnel config");
}

#[test]
fn debug_stats_declare_the_counter_build_mode() {
    let mut t = T::new(auth("none"));
    t.run("debug_stats", json!({}));
    let stats = t.data("sessions", "debug_stats")["stats"].clone();
    assert_eq!(stats["counter_build"], "disabled_by_default");
    assert!(js::text(&stats["note"]).contains("PPPOE_TUNNEL_DIAG=1"), "debug stats should explain how to enable per-packet counters");
    assert_eq!(stats["local_encap_path"], 0);
    assert_eq!(stats["pppoe_seen"], 0);
}

#[test]
fn traffic_stats_aggregate_per_cpu_values() {
    let mut t = T::new(Opts {
        per_cpu_values: vec![
            format!("{}{}{}{}", u64le(1), u64le(100), u64le(2), u64le(200)),
            format!("{}{}{}{}", u64le(3), u64le(300), u64le(4), u64le(400)),
        ],
        ..auth("none")
    });
    t.set("sessions", "last", json!({"profile_key": "default", "session_id": SESSION_ID}));
    t.set("tunnel_configs", "active", json!({"session_id": SESSION_ID}));
    let stats = t.run("traffic_stats", json!({"profile_key": "default"}));
    assert_eq!(stats["available"], true);
    assert_eq!(stats["rx_packets"], 4);
    assert_eq!(stats["rx_bytes"], 400);
    assert_eq!(stats["tx_packets"], 6);
    assert_eq!(stats["tx_bytes"], 600);
    assert_eq!(stats["byte_scope"], "inner_ip");
}

#[test]
fn direct_helper_boundary() {
    let mut t = T::new(Opts { kfuncs: true, direct: true, ..auth("pap") });
    t.run("traffic_probe", json!({"interface": "eth0", "username": "user", "password": "pass", "auth": "pap", "timeout_ms": 50,
        "post_session_control_ms": 0, "send_padt": false, "local_interface": "veerlocal0", "wan_core_sync": true}));
    let original = t.data("tunnel_configs", "active");
    assert_eq!(original["mode"], "direct_gro");
    assert_eq!(original["pipeline_interface"], "");
    assert_eq!(original["pipeline_ifindex"], original["local_ifindex"]);
    assert_eq!(t.record("hook_bindings", "pppoe-egress")["enabled"], false);
    assert_eq!(texts(&t.data("hook_bindings", "pppoe-local-egress")["interfaces"]), ["veerlocal0"]);
    assert_eq!(t.data("hook_bindings", "pppoe-local-egress")["output_interface"], "eth0");
    assert_eq!(t.data("wan_links", "default")["handoff_mode"], "direct_gro");
    let sends = t.w().l2_sends.len();
    for change in ["down", "wrong-kind", "missing-helper"] {
        {
            let mut w = t.w();
            let local = w.link_mut("veerlocal0");
            local["up"] = json!(change != "down");
            local["kind"] = json!(if change == "wrong-kind" { "dummy" } else { "veerwan" });
        }
        t.h.plugin.features = Some((true, change != "missing-helper", false));
        t.repair();
        assert_eq!(t.last_put(), zero(), "{change} must stop this tunnel");
        {
            let mut w = t.w();
            let local = w.link_mut("veerlocal0");
            local["up"] = json!(true);
            local["kind"] = json!("veerwan");
        }
        t.h.plugin.features = Some((true, true, false));
        t.repair();
        assert_eq!(t.last_put(), js::text(&original["value_hex"]));
    }
    {
        let mut w = t.w();
        let local = w.link_mut("veerlocal0");
        local["ifindex"] = json!(301);
        local["mac"] = json!("02:00:00:00:21:01");
    }
    t.repair();
    let repaired = t.data("tunnel_configs", "active");
    assert_eq!(js::text(&repaired["last_repair_error"]), "");
    assert_eq!(repaired["local_ifindex"], 301);
    assert_eq!(repaired["pipeline_ifindex"], 301);
    assert_eq!(repaired["session_id"], original["session_id"]);
    assert_eq!(t.w().l2_sends.len(), sends, "boundary recovery must not redial");

    // Helper 1.0/1.1 (no direct feature) keeps the veth pair.
    let mut legacy = T::new(Opts { kfuncs: true, ..auth("none") });
    legacy.reconcile();
    assert_eq!(legacy.h.plugin.features, Some((true, false, false)), "helper 1.0/1.1 must keep veth");
}

// ------------------------------------------------------------ worker keepalive

/// What the plugin worker serves itself; anything else in a worker tick
/// would reach the host.
const WORKER_LOCAL: &[&str] = &[
    "crypto.md5", "crypto.randomBytes", "ebpf.mapGet", "ebpf.mapGetPerCPU", "net.l2.exchange", "net.l2.exchangeMany", "net.l2.recv",
    "net.l2.recvMany", "net.l2.send", "net.link.get", "net.link.getOffloads", "net.link.list", "timer.local.clear", "timer.local.list",
    "timer.local.setInterval", "timer.local.setTimeout",
];

/// A session dialed on a host with worker timers.
fn worker_dial(extra: Value) -> T {
    let mut t = T::new(Opts { echo_replies: true, worker_timers: true, ..auth("none") });
    t.run("dial", plain_dial(js::merge(&json!({"auth": "none", "keepalive_interval_ms": 10000}), &extra)));
    t
}

#[test]
fn a_healthy_keepalive_stays_in_the_worker() {
    let mut t = worker_dial(json!({}));
    assert!(!t.has_timer("lcp_echo"), "the keepalive is the worker's");
    let timer = t.h.fake.local_timer("lcp_echo").expect("worker keepalive timer");
    assert_eq!(timer["kind"], "interval");
    assert_eq!(timer["delay_ms"], 10000);
    let maps = t.h.fake.open_maps();
    assert!(maps.contains(&"pppoe_tunnel/pppoe_traffic_stats".to_string()) && maps.contains(&"pppoe_tunnel/pppoe_session_events".to_string()), "{maps:?}");

    // The first tick has a record to write: the host writes it.
    t.h.fake.clear_calls();
    assert_eq!(t.local_tick(), 1);
    assert_eq!(keepalive_writes(&t), 1);
    assert_eq!(t.data("sessions", "keepalive")["phase"], "keepalive_ok");
    assert_eq!(t.lcp_echo_requests().len(), 1, "the host takes the worker's echo and sends none");

    // Then a healthy tick ends in the worker.
    t.h.fake.clear_calls();
    for _ in 0..5 {
        assert_eq!(t.local_tick(), 0);
    }
    assert_eq!(t.lcp_echo_requests().len(), 6, "a quiet peer is probed every tick");
    assert_eq!(keepalive_writes(&t), 0);
    let host_calls: Vec<String> = t.h.fake.call_names().into_iter().filter(|name| !WORKER_LOCAL.contains(&name.as_str())).collect();
    assert!(host_calls.is_empty(), "a healthy tick reached the host: {host_calls:?}");

    // Past the refresh the record is written again.
    crate::CLOCK_SHIFT.with(|shift| shift.set(shift.get() + lease::KEEPALIVE_RECORD_REFRESH_MS + 1.0));
    assert_eq!(t.local_tick(), 1);
    assert_eq!(keepalive_writes(&t), 1);
    assert_eq!(t.local_tick(), 0);
    crate::CLOCK_SHIFT.with(|shift| shift.set(0.0));
}

#[test]
fn a_missed_worker_echo_is_counted_and_redialed_by_the_host() {
    let mut t = worker_dial(json!({"auto_redial": true, "keepalive_failure_threshold": 2, "keepalive_confirm_timeout_ms": 100,
        "redial_retry_initial_ms": 250}));
    assert_eq!(t.local_tick(), 1);
    t.w().o.echo_replies = false;
    let echoes = t.lcp_echo_requests().len();
    assert_eq!(t.local_tick(), 1, "a missed echo goes to the host");
    assert_eq!(t.lcp_echo_requests().len(), echoes + 1, "the host counts the worker's echo and sends none of its own");
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "keepalive_timeout");
    assert_eq!(keepalive["keepalive_failures"], 1);
    assert_eq!(t.local_payload()["keepalive_failures"], 1);
    assert!(!t.has_timer("lcp_echo"));

    // The recovery goes to the host too, which clears the count.
    t.w().o.echo_replies = true;
    assert_eq!(t.local_tick(), 1);
    assert_eq!(t.data("sessions", "keepalive")["keepalive_failures"], 0);
    assert_eq!(t.local_payload()["keepalive_failures"], 0);

    // Two misses in a row: the host confirms, then redials, and the lost
    // session's worker keepalive stops.
    t.w().o.echo_replies = false;
    assert_eq!(t.local_tick(), 1);
    assert_eq!(t.local_tick(), 1);
    let keepalive = t.data("sessions", "keepalive");
    assert_eq!(keepalive["phase"], "redial_wait", "{keepalive}");
    assert!(t.h.fake.local_timer("lcp_echo").is_none(), "the lost session's worker keepalive must stop");
    assert!(t.has_timer("redial_retry"));

    // The new session's keepalive is the worker's again.
    t.w().o.echo_replies = true;
    t.refire("redial_retry");
    assert_eq!(t.data("sessions", "keepalive")["phase"], "redial_ok");
    assert!(t.h.fake.local_timer("lcp_echo").is_some());
    assert!(!t.has_timer("lcp_echo"));
}

#[test]
fn the_worker_skips_the_echo_while_the_peer_sends() {
    let mut t = worker_dial(json!({}));
    t.local_tick();
    let echoes = t.lcp_echo_requests().len();
    t.w().o.per_cpu_values = vec![format!("{}{}", u64le(5), "00".repeat(24))];
    assert_eq!(t.local_tick(), 1, "the switch to peer traffic is recorded");
    assert_eq!(t.lcp_echo_requests().len(), echoes, "an echo went out while the peer was sending");
    assert_eq!(t.data("sessions", "keepalive")["liveness"], "peer_traffic");
    // A peer that keeps sending keeps the keepalive in the worker.
    for packets in 6..9 {
        t.w().o.per_cpu_values = vec![format!("{}{}", u64le(packets), "00".repeat(24))];
        assert_eq!(t.local_tick(), 0);
    }
    assert_eq!(t.lcp_echo_requests().len(), echoes);
    // A control frame counts as well.
    t.set_session_events(1, 0, 0);
    assert_eq!(t.local_tick(), 0);
    assert_eq!(t.lcp_echo_requests().len(), echoes);
    // A quiet peer is probed again.
    t.local_tick();
    assert_eq!(t.lcp_echo_requests().len(), echoes + 1);
}

#[test]
fn a_restart_moves_the_host_keepalive_into_the_worker() {
    let mut t = T::new(Opts { echo_replies: true, worker_timers: true, ..auth("none") });
    t.set("profiles", "default", json!({"interface": "eth0", "auth": "none", "keepalive_interval_ms": 1000, "keepalive_failure_threshold": 3,
        "wan_core_sync": false}));
    t.set("sessions", "last", json!({"phase": "session_probe", "profile_key": "default", "session_id": SESSION_ID, "ac_mac": AC_MAC,
        "lcp_ready": true, "padt_sent": false}));
    t.reconcile();
    assert_eq!(t.h.fake.timer("lcp_echo").expect("the first tick after a restart is the host's")["kind"], "timeout");
    assert!(t.h.fake.local_timer("lcp_echo").is_none());
    t.refire("lcp_echo");
    assert!(!t.has_timer("lcp_echo"), "the host keepalive must go once the worker has it");
    assert_eq!(t.h.fake.local_timer("lcp_echo").expect("worker keepalive")["delay_ms"], 1000);
    assert_eq!(t.data("sessions", "keepalive")["phase"], "keepalive_ok");
    assert_eq!(t.local_tick(), 0);
}

#[test]
fn the_repair_check_restores_a_lost_worker_keepalive() {
    let mut t = worker_dial(json!({}));
    t.local_tick();
    t.h.fake.reset_worker();
    t.repair();
    assert_eq!(t.h.fake.timer("lcp_echo").expect("a session without a worker keepalive gets a host tick")["kind"], "timeout");
    t.refire("lcp_echo");
    t.h.fake.remove_timer("lcp_echo");
    assert!(t.h.fake.local_timer("lcp_echo").is_some(), "the host tick sets the worker keepalive again");
    t.repair();
    assert!(!t.has_timer("lcp_echo"), "a worker keepalive that is set needs no host tick");
}

#[test]
fn a_stale_worker_tick_stops_its_timer() {
    let mut t = worker_dial(json!({}));
    t.local_tick();
    let mut last = t.data("sessions", "last");
    last["session_generation"] = json!("ffffffffffffffff");
    t.set("sessions", "last", last);
    t.w().o.echo_replies = false;
    assert_eq!(t.local_tick(), 1);
    assert!(t.h.fake.local_timer("lcp_echo").is_none(), "a stale session's worker keepalive must stop");
    assert_eq!(t.data("sessions", "keepalive")["phase"], "keepalive_ok", "a stale tick writes nothing");
}

#[test]
fn without_worker_timers_the_keepalive_stays_a_host_timer() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("none") });
    t.run("dial", plain_dial(json!({"auth": "none", "keepalive_interval_ms": 10000})));
    assert!(t.has_timer("lcp_echo"));
    assert!(t.h.fake.local_timers().is_empty());
    assert!(t.h.fake.open_maps().is_empty());
    assert!(t.h.fake.calls_to("timer.local.clear").is_empty(), "an older host has no worker timers to clear");
}

#[test]
fn the_worker_keepalive_sends_with_the_session_identity() {
    let mut t = T::new(Opts { echo_replies: true, worker_timers: true, ..auth("none") });
    t.run("dial", plain_dial(json!({"auth": "none", "profile_key": "default", "mac_mode": "random", "keepalive_interval_ms": 10000})));
    let mac = js::text(&t.data("l2_identities", "default")["mac_address"]);
    assert!(mac.starts_with("02:") && mac != LOCAL_MAC, "{mac}");
    assert_eq!(js::text(&t.local_payload()["mac_address"]), mac);
    // An adaptive tick handled on the host arms the worker with the same
    // identity, though that path does not prepare it.
    t.local_tick();
    t.w().o.per_cpu_values = vec![format!("{}{}", u64le(5), "00".repeat(24))];
    t.local_tick();
    assert_eq!(js::text(&t.local_payload()["mac_address"]), mac);
    // The peer goes quiet (its count stays where it was).
    t.w().l2_exchanges.clear();
    t.local_tick();
    let exchanges = t.w().l2_exchanges.clone();
    assert!(!exchanges.is_empty(), "a quiet peer is probed");
    assert!(exchanges.iter().all(|req| req["src_mac"] == mac.as_str()), "the worker's echo must use the session MAC: {exchanges:?}");
    // The interface losing promiscuous mode hands the tick to the host,
    // which turns it on again.
    t.w().link_mut("eth0")["promiscuous"] = json!(false);
    assert_eq!(t.local_tick(), 1);
    assert_eq!(t.w().link("eth0")["promiscuous"], true);
    assert_eq!(t.local_tick(), 0, "back in the worker");
}

/// Two ticks can come before the host takes the first one's result, as when
/// another handler runs: they miss the same echo, and count once.
#[test]
fn a_keepalive_tick_that_ran_twice_counts_once() {
    let mut t = worker_dial(json!({"keepalive_failure_threshold": 3, "auto_redial": true}));
    t.w().o.echo_replies = false;
    let twice = |t: &mut T| {
        t.h.fire_local_timer("lcp_echo").unwrap();
        t.h.fire_local_timer("lcp_echo").unwrap();
    };
    for failures in [1, 2] {
        twice(&mut t);
        assert_eq!(t.h.deliver_posts().unwrap(), 2);
        assert_eq!(t.local_payload()["keepalive_failures"], failures);
        assert_eq!(t.data("sessions", "keepalive")["keepalive_failures"], failures);
    }
    // The third is confirmed with an echo the server answers. The tick
    // behind it is no reason to ask again, and none to redial.
    twice(&mut t);
    t.w().o.echo_replies = true;
    let before = t.w().l2_exchanges.len();
    assert_eq!(t.h.deliver_posts().unwrap(), 2);
    assert_eq!(t.w().l2_exchanges.len(), before + 1, "one confirmation");
    assert_eq!(t.local_payload()["keepalive_failures"], 0);
    assert_eq!(t.data("sessions", "keepalive")["keepalive_confirmation"], "recovered");
}

/// The answer of the second of two such ticks is no repeat of the miss
/// before it: misses that are not in a row do not add up to a redial.
#[test]
fn an_answer_behind_a_miss_with_the_same_count_ends_the_count() {
    let mut t = worker_dial(json!({"keepalive_failure_threshold": 3, "auto_redial": true, "keepalive_adaptive": false}));
    for _ in 0..3 {
        t.w().o.echo_replies = false;
        t.h.fire_local_timer("lcp_echo").unwrap();
        assert_eq!(t.h.deliver_posts().unwrap(), 1);
        assert_eq!(t.local_payload()["keepalive_failures"], 1);
        t.h.fire_local_timer("lcp_echo").unwrap();
        t.w().o.echo_replies = true;
        t.h.fire_local_timer("lcp_echo").unwrap();
        assert_eq!(t.h.deliver_posts().unwrap(), 2);
        assert_eq!(t.local_payload()["keepalive_failures"], 0);
        let kept = t.data("sessions", "keepalive");
        assert_eq!((&kept["phase"], &kept["keepalive_failures"]), (&json!("keepalive_ok"), &json!(0)));
    }
}

#[test]
fn a_wake_that_waited_keeps_the_keepalive_cadence() {
    let mut t = worker_dial(json!({"keepalive_failure_threshold": 3}));
    t.w().o.echo_replies = false;
    // The failed tick's wake waits 400 ms behind another handler: the next
    // tick comes 400 ms sooner, where a host tick would have set it.
    t.h.fire_local_timer("lcp_echo").unwrap();
    crate::CLOCK_SHIFT.with(|shift| shift.set(shift.get() + 400.0));
    assert_eq!(t.h.deliver_posts().unwrap(), 1);
    crate::CLOCK_SHIFT.with(|shift| shift.set(0.0));
    let timer = t.h.fake.local_timer("lcp_echo").expect("worker keepalive");
    assert_eq!(timer["payload"]["keepalive_failures"], 1);
    let delay = js::number(&timer["delay_ms"]);
    assert!((9000.0..=9600.0).contains(&delay), "delay after a 400 ms wait = {delay}");
    // A wake handled at once keeps the full interval, but for what a busy
    // machine takes for it.
    let full = |t: &T| (9700.0..=10000.0).contains(&js::number(&t.h.fake.local_timer("lcp_echo").unwrap()["delay_ms"]));
    assert_eq!(t.local_tick(), 1);
    assert!(full(&t));
    // So does the next steady tick in the worker.
    t.w().o.echo_replies = true;
    assert_eq!(t.local_tick(), 1, "the recovery goes to the host");
    assert_eq!(t.local_tick(), 0);
    assert!(full(&t));
}

#[test]
fn read_only_mode_blocks_mutating_actions_and_keeps_stats_readonly() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("traffic_probe", tunnel_dial(json!({})));

    let run_ro = |t: &mut T, id: &str, payload: Value| {
        let ctx = json!({"kind": "action", "action": {"id": id}, "payload": payload, "request": {"source": "api", "read_only": true}});
        t.h.run(veer_plugin::MsgKind::Action, "onAction", ctx)
    };
    for action in ["discover", "probe_session", "traffic_probe", "dial", "disconnect", "clear_state"] {
        let err = run_ro(&mut t, action, json!({"profile_key": "default", "interface": "eth0"})).unwrap_err();
        assert!(err.to_string().contains("read-only"), "{action}: {err}");
    }
    let traffic = run_ro(&mut t, "traffic_stats", json!({"profile_key": "default"})).unwrap();
    assert!(matches!(traffic, Outcome::Value(_)));
    let debug = run_ro(&mut t, "debug_stats", json!({})).unwrap();
    match debug {
        Outcome::Value(val) => assert_eq!(val["phase"], "debug_stats"),
        other => panic!("expected read-only debug_stats to return value directly, got {other:?}"),
    }
    assert!(!t.has("sessions", "debug_stats"), "read-only debug_stats must not write sessions/debug_stats");
}

#[test]
fn redacted_password_placeholder_does_not_overwrite_secret_and_validation_rejects_garbage() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("dial", plain_dial(json!({"username": "user", "password": "pass", "auth": "pap"})));
    // Loading profile with "__redacted__" must NOT overwrite the real secret.
    t.h.fake.clear_calls();
    t.run("disconnect", json!({"profile_key": "default", "interface": "eth0", "password": "__redacted__"}));
    let secret_writes: Vec<_> = t
        .h
        .fake
        .calls_to("secret.set")
        .into_iter()
        .filter(|args| js::text(&args[1]) == "__redacted__")
        .collect();
    assert!(secret_writes.is_empty(), "redacted placeholder must never be persisted as secret");
    // Stored profile record must not store plaintext password.
    assert!(t.data("profiles", "default").get("password").is_none());

    // Boundary validation on interface names, MACs, IIDs, and LCP magic.
    assert!(iface_name(&json!(".."), "interface").is_err());
    assert!(iface_name(&json!("eth0:1"), "interface").is_err());
    assert!(iface_name(&json!("eth\x010"), "interface").is_err());
    assert!(mac_text(&json!("02:00:zz:00:00:01")).is_err());
    assert!(mac_text(&json!("evil020000000001")).is_err());
    assert_eq!(mac_text(&json!("0200.0000.0001")).unwrap(), "02:00:00:00:00:01");
    assert!(iid_hex(&json!("zzzz0102030405060708")).is_err());
    assert!(crate::normalize_lcp_magic_hex(&json!("zzzz01020304")).is_err());
}

#[test]
fn disconnect_fails_closed_even_when_padt_transmission_fails() {
    let mut t = T::new(Opts { echo_replies: true, ..auth("pap") });
    t.run("traffic_probe", tunnel_dial(json!({"wan_core_sync": true, "wan_core_apply": true})));
    t.w().padt_send_error = "link is down".to_string();
    t.run("disconnect", json!({"profile_key": "default", "interface": "eth0", "disconnect_drain_ms": 0}));
    let last = t.data("sessions", "last");
    assert_eq!(last["phase"], "disconnected");
    assert_eq!(last["padt_sent"], false);
    assert!(js::text(&last["padt_error"]).contains("link is down"));
    assert!(!t.has("tunnel_configs", "active"), "disconnect must clear tunnel config even if PADT fails");
    assert!(!t.has("l2_identities", "default"), "disconnect must release L2 identity even if PADT fails");
    assert_eq!(t.data("wan_links", "default")["usable"], false, "disconnect must fail-close wan_links");
}

#[test]
fn upgrade_restore_does_not_poison_feature_probing_and_worker_disconnect_clears_local_timer() {
    let mut t = T::new(Opts { echo_replies: true, kfuncs: true, direct: true, worker_timers: true, ..auth("none") });
    // First message is onUpgradeRestore where plugin.host is unavailable; features must stay uncached until reconcile.
    t.h.run(veer_plugin::MsgKind::UpgradeRestore, "onUpgradeRestore", json!({"upgrade": {"state": {"schema_version": 1}}})).unwrap();
    assert_eq!(t.h.plugin.features, None, "onUpgradeRestore must not cache empty features");
    t.reconcile();
    assert_eq!(t.h.plugin.features, Some((true, true, true)));

    t.run("dial", plain_dial(json!({"auth": "none", "keepalive_interval_ms": 10000})));
    assert!(t.h.fake.local_timer("lcp_echo").is_some());
    t.w().padt_send_error = "link is down".to_string();
    t.run("disconnect", json!({"profile_key": "default", "interface": "eth0", "disconnect_drain_ms": 0}));
    assert!(t.h.fake.local_timer("lcp_echo").is_none(), "fail-closed disconnect must clear worker local lcp_echo timer");
}

/// A router advertisement of another router, sent as given.
fn other_advertisement(src: &str, hop_limit: u64, code: u64) -> Value {
    let prefix_info = format!("030440c0{}{}{}20010db8dead00010000000000000000", u32hex(7200), u32hex(3600), u32hex(0));
    let rdnss = format!("19030000{}20010db8dead00000000000000000053", u32hex(600));
    let body = format!("40000708{}{}{prefix_info}{rdnss}", u32hex(0), u32hex(0));
    session_frame(PPP_IPV6, &ipv6_icmp(src, "fe80::11:2233:4455:6677", 134, code, &body, hop_limit).unwrap())
}

/// Whatever is sent to an address behind the line arrives in the session as
/// well: only a neighbour's word counts for a router advertisement.
#[test]
fn router_advertisements_from_beyond_the_link_are_ignored() {
    let mut damaged = other_advertisement("fe80::9", 255, 0);
    let payload = js::text(&damaged["payload_hex"]);
    damaged["payload_hex"] = json!(format!("{}ff", &payload[..payload.len() - 2]));
    let others = vec![
        other_advertisement("2001:db8:bad::1", 52, 0),
        other_advertisement("2001:db8:bad::1", 255, 0),
        other_advertisement("fe80::9", 52, 0),
        other_advertisement("fe80::9", 255, 1),
        damaged,
    ];
    let mut t = T::new(Opts { before_router_advertisement: others, ..auth("pap") });
    t.run("dial", dhcpv6_payload(json!({})));
    let ra = t.data("sessions", "last")["ipv6_ra"].clone();
    assert_eq!((&ra["router"], &ra["dns_servers"]), (&json!("fe80::2"), &json!(["2001:4860:4860::8888"])), "{ra}");
    assert_eq!(ra["prefix"], "2001:db8:cafe:1::/64");
}

#[test]
fn dhcpv6_answers_to_another_address_are_ignored() {
    let ia_pd = format!("{}{}{}{}", u32hex(1), u32hex(1800), u32hex(2880), dhcpv6_option(26, &format!("{}{}3820010db8bad000000000000000000000", u32hex(3600), u32hex(7200))));
    let payload = format!("02aabbcc{}{}", dhcpv6_option(2, "00030001020000000099"), dhcpv6_option(25, &ia_pd));
    let forged = session_frame(PPP_IPV6, &ipv6_udp("2001:db8:bad::1", "2001:db8:cafe::1", 547, 546, &payload).unwrap());
    let mut t = T::new(Opts { before_dhcpv6: vec![forged], ..auth("pap") });
    t.run("dial", dhcpv6_payload(json!({})));
    let lease = t.data("sessions", "last")["dhcpv6_pd"].clone();
    assert_eq!(lease["server_id"], "00030001020000000002", "{lease}");
}

/// A peer that never settles does not hold a dial until the host ends it.
#[test]
fn a_peer_that_asks_for_lcp_options_without_end_ends_the_dial() {
    let mut t = T::new(Opts { lcp_never_settles: true, ..auth("none") });
    let started = std::time::Instant::now();
    let error = t.fails("dial", plain_dial(json!({"auth": "none"})));
    assert!(error.contains("LCP options"), "{error}");
    assert_eq!(t.w().client_lcp_acks, 20);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

/// The Internet goes on sending to the line's address while it redials.
#[test]
fn traffic_during_the_dial_does_not_count_as_an_answer() {
    let mut t = T::new(Opts { ipcp_dns: true, traffic: 100, ..auth("pap") });
    t.run("dial", dhcpv6_payload(json!({"request_ipv6_address": true})));
    let session = t.data("sessions", "last");
    assert_eq!((&session["ipcp"]["up"], &session["ipv6cp"]["up"]), (&json!(true), &json!(true)), "{session}");
    assert_eq!(session["dhcpv6_pd"]["prefix"], "2001:db8:1234::/56", "{}", session["dhcpv6_pd"]);
    assert_eq!(session["ipv6_ra"]["router"], "fe80::2");
}

#[test]
fn a_lease_is_not_renewed_every_second() {
    let timing = |t1: u64, t2: u64, valid: u64| {
        dhcpv6_lease_timing(&json!({"ia_states": [{"type": "ia_pd", "t1": t1, "t2": t2, "valid_lifetime": valid}]}))
    };
    assert_eq!(timing(1, 2, 3600), Ok((30.0, 30.0, 3600.0)));
    assert_eq!(timing(0, 0, 60), Ok((30.0, 48.0, 60.0)));
    assert!(timing(1, 2, 3).unwrap_err().contains("3 seconds"));
    assert_eq!(timing(1800, 2880, 7200), Ok((1800.0, 2880.0, 7200.0)));
}

/// What the codec makes of a frame's bytes, as the callers go through it.
fn read_frame(bytes: &[u8]) {
    let frame = json!({"payload_hex": bytes_to_hex(bytes), "src_mac": AC_MAC});
    if let Ok(discovery) = parse_discovery_frame(&frame) {
        assert!(discovery.tags.iter().map(|tag| 4 + tag.value_hex.len() / 2).sum::<usize>() <= bytes.len());
        let _ = (tag_summary(&discovery.tags), first_tag_text(&discovery, TAG_AC_NAME));
    }
    let Ok(session) = parse_session_frame(&frame) else { return };
    let cp = parse_cp(&session.payload);
    assert!(cp.data_hex.len() <= session.payload.len());
    let options = parse_cp_options(&cp.data_hex);
    let _ = (first_cp_ipv4_option(&options, 3), first_cp_hex_option(&options, 1));
    let _ = parse_ipv6_icmp(&session.payload);
    if let Some(packet) = parse_ipv6_udp(&session.payload) {
        let reply = parse_dhcpv6(&packet.payload_hex);
        let lease = stamp_dhcpv6_lease(dhcpv6_lease_data(&reply.options), now());
        let _ = (dhcpv6_lease_timing(&lease), dhcpv6_top_level_status(&reply.options), dhcpv6_lease_never_ends(&lease));
        assert!(reply.options.iter().flat_map(|option| &option.options).all(|option| option.options.is_empty()));
    }
}

#[test]
fn damaged_frames() {
    let world = World::default();
    let reply = world.dhcpv6_frame(7, "010203");
    let valid: Vec<Vec<u8>> = [
        discovery_frame(CODE_PADO, 0, &[tag_string(TAG_AC_NAME, "ac"), tag_string(TAG_SERVICE_NAME, ""), tag_hex(TAG_HOST_UNIQ, "0102030405060708")]),
        session_frame(PPP_LCP, &cp_packet(1, 1, &format!("{}{}", cp_option_u16(1, 1492), cp_option_hex(3, "c22305")))),
        session_frame(PPP_IPCP, &cp_packet(3, 1, &format!("{}{}", cp_option_ipv4(3, "10.0.0.2"), cp_option_ipv4(129, "10.0.0.1")))),
        router_advertisement_frame(),
        reply,
    ]
    .iter()
    .map(|frame| hex_to_bytes(&js::text(&frame["payload_hex"])))
    .collect();
    valid.iter().for_each(|bytes| read_frame(bytes));
    fuzz::run("pppoe frames", 40_000, |fuzz| {
        let which = fuzz.below(valid.len());
        read_frame(&fuzz.damaged(&valid[which]));
    });
}

/// An IA holds no other IA: a message of nothing else does not become a tree
/// as deep as it is long.
#[test]
fn nested_dhcpv6_ias_go_one_level() {
    let mut value = String::new();
    while value.len() / 2 < 1400 {
        value = dhcpv6_option(25, &format!("{}{value}", "00".repeat(12)));
    }
    let packet = ipv6_udp("fe80::2", "fe80::11:2233:4455:6677", 547, 546, &format!("07010203{value}")).unwrap();
    read_frame(&hex_to_bytes(&js::text(&session_frame(PPP_IPV6, &packet)["payload_hex"])));
}

/// Whole dials with an access concentrator that sends some frames damaged:
/// they end, with a session or an error.
#[test]
fn dials_with_damaged_frames() {
    fuzz::run("pppoe dials", 150, |fuzz| {
        let kind = *fuzz.pick(&[&"none", &"pap", &"chap", &"auto"]);
        let mut t = T::new(Opts { ipcp_dns: true, echo_replies: true, ..auth(kind) });
        t.w().noise = Some(Fuzz::new(fuzz.number()));
        let mut payload = dhcpv6_payload(json!({"auth": if kind == "none" { "none" } else { "auto" }}));
        if fuzz.one_in(3) {
            payload["negotiate_ipv6"] = json!(false);
        }
        let _ = t.h.action("dial", payload);
        t.w().noise = None;
        t.deactivate();
    });
}
