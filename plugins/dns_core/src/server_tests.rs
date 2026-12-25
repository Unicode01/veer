//! The service against real sockets on the loopback address, with fake
//! upstream servers.

use super::*;
use crate::clients::{ClientSet, Follow, Prefix};
use crate::config::{Group, Upstream};
use crate::hosts::Hosts;
use crate::rules::{Action, RuleSet, Rules};
use crate::wire::BlockResponse;
use crate::wire::testing::*;
use crate::wire::{answer_records, parse_query, parse_response, FLAG_RD, RCODE_NOTIMP, RCODE_REFUSED, TYPE_A, TYPE_AAAA, TYPE_OPT};
use std::net::{IpAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use veer_plugin::testing::{MemoryMap, MockHost};

#[path = "secure_tests.rs"]
mod secure;

const WAIT: Duration = Duration::from_secs(5);

type Answers = Arc<dyn Fn(&[u8], usize) -> Vec<Vec<u8>> + Send + Sync>;

/// The same free port for UDP and TCP; another program may hold one for TCP.
fn both_ports() -> (StdUdpSocket, StdTcpListener) {
    loop {
        let socket = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        if let Ok(listener) = StdTcpListener::bind(socket.local_addr().unwrap()) {
            return (socket, listener);
        }
    }
}

/// A fake upstream server. `udp` gets every datagram and how many came
/// before it, and returns the datagrams to send back; `tcp` does the same
/// for framed messages on the same port.
struct FakeUpstream {
    address: SocketAddr,
    udp_seen: Arc<Mutex<Vec<Vec<u8>>>>,
    tcp_seen: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl FakeUpstream {
    fn udp(answers: impl Fn(&[u8], usize) -> Vec<Vec<u8>> + Send + Sync + 'static) -> FakeUpstream {
        FakeUpstream::start(Arc::new(answers), None)
    }

    fn udp_and_tcp(
        udp: impl Fn(&[u8], usize) -> Vec<Vec<u8>> + Send + Sync + 'static,
        tcp: impl Fn(&[u8], usize) -> Vec<Vec<u8>> + Send + Sync + 'static,
    ) -> FakeUpstream {
        FakeUpstream::start(Arc::new(udp), Some(Arc::new(tcp)))
    }

    fn start(udp: Answers, tcp: Option<Answers>) -> FakeUpstream {
        let (socket, listener) = both_ports();
        let address = socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let udp_seen = Arc::new(Mutex::new(Vec::new()));
        let tcp_seen = Arc::new(Mutex::new(Vec::new()));
        let mut threads = Vec::new();

        // A blocking read without a timeout: on Windows a read that times
        // out can lose a datagram arriving at that moment. Drop wakes the
        // thread with a datagram of its own.
        let (seen, stopping) = (udp_seen.clone(), stop.clone());
        threads.push(std::thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            loop {
                let received = socket.recv_from(&mut buffer);
                if stopping.load(Ordering::Acquire) {
                    break;
                }
                let Ok((len, peer)) = received else { continue };
                let before = {
                    let mut seen = seen.lock().unwrap();
                    seen.push(buffer[..len].to_vec());
                    seen.len() - 1
                };
                for reply in udp(&buffer[..len], before) {
                    let _ = socket.send_to(&reply, peer);
                }
            }
        }));

        listener.set_nonblocking(true).unwrap();
        let (seen, stopping) = (tcp_seen.clone(), stop.clone());
        threads.push(std::thread::spawn(move || {
            while !stopping.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                let Some(tcp) = &tcp else { continue };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                let Some(message) = read_frame(&mut stream) else { continue };
                let before = {
                    let mut seen = seen.lock().unwrap();
                    seen.push(message.clone());
                    seen.len() - 1
                };
                for reply in tcp(&message, before) {
                    let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&reply);
                    let _ = stream.write_all(&framed);
                }
            }
        }));
        FakeUpstream { address, udp_seen, tcp_seen, stop, threads }
    }

    fn udp_queries(&self) -> Vec<Vec<u8>> {
        self.udp_seen.lock().unwrap().clone()
    }

    fn tcp_queries(&self) -> usize {
        self.tcp_seen.lock().unwrap().len()
    }
}

impl Drop for FakeUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(waker) = StdUdpSocket::bind("127.0.0.1:0") {
            let _ = waker.send_to(&[], self.address);
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

fn read_frame(stream: &mut StdTcpStream) -> Option<Vec<u8>> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).ok()?;
    let mut message = vec![0u8; u16::from_be_bytes(header) as usize];
    stream.read_exact(&mut message).ok()?;
    Some(message)
}

fn eventually(mut done: impl FnMut() -> bool) {
    let end = Instant::now() + WAIT;
    while !done() {
        assert!(Instant::now() < end, "it did not happen");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn loopback() -> Listen {
    Listen { interface: String::new(), ifindex: 0, address: "127.0.0.1:0".parse().unwrap() }
}

fn config(servers: &[SocketAddr]) -> Config {
    Config {
        listen: vec![loopback()],
        cache_entries: 100,
        local_ttl: 60,
        groups: vec![Group { key: "default".into(), upstream: Upstream { servers: servers.iter().map(|server| (*server).into()).collect(), strategy: Strategy::Race, timeout: Duration::from_millis(300), ..Upstream::default() } }],
        query_deadline: Duration::from_secs(3),
        ..Config::default()
    }
}

struct Dns {
    service: ServiceThread<Control>,
    udp: SocketAddr,
    tcp: SocketAddr,
}

fn serve(config: Config) -> Dns {
    let service = start(&MockHost::new().host()).unwrap();
    let listeners = service.request(WAIT, |reply| Control::Configure(Box::new(config), reply)).unwrap();
    assert!(listeners[0].listening(), "{:?}", listeners[0]);
    Dns { udp: listeners[0].udp.unwrap(), tcp: listeners[0].tcp.unwrap(), service }
}

impl Dns {
    fn client(&self) -> StdUdpSocket {
        let socket = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(self.udp).unwrap();
        socket
    }

    /// The answer to `message` over UDP, if one comes within `wait`.
    fn try_ask(&self, message: &[u8], wait: Duration) -> Option<Vec<u8>> {
        let socket = self.client();
        socket.set_read_timeout(Some(wait)).unwrap();
        socket.send(message).unwrap();
        let mut buffer = [0u8; 4096];
        socket.recv(&mut buffer).ok().map(|len| buffer[..len].to_vec())
    }

    fn ask(&self, message: &[u8]) -> Vec<u8> {
        self.try_ask(message, WAIT).expect("no answer over UDP")
    }

    /// Sends every message on one connection and reads as many answers.
    fn ask_tcp(&self, messages: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut stream = StdTcpStream::connect(self.tcp).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        let mut framed = Vec::new();
        for message in messages {
            framed.extend_from_slice(&(message.len() as u16).to_be_bytes());
            framed.extend_from_slice(message);
        }
        stream.write_all(&framed).unwrap();
        messages.iter().map(|_| read_frame(&mut stream).expect("no answer over TCP")).collect()
    }

    fn stats(&self) -> Value {
        self.service.request(WAIT, Control::Stats).unwrap()
    }

    fn configure(&self, config: Config) -> Vec<ListenStatus> {
        self.service.request(WAIT, |reply| Control::Configure(Box::new(config), reply)).unwrap()
    }

    fn lookup(&self, name: &str, qtype: u16) -> Lookup {
        self.service.request(WAIT, |reply| Control::Lookup(question(name, qtype), None, reply)).unwrap()
    }
}

fn addresses(message: &[u8]) -> Vec<String> {
    answer_records(message).into_iter().map(|record| record.data).collect()
}

fn rcode(message: &[u8]) -> u8 {
    parse_response(message).expect("not a response").rcode()
}

fn answers_with(address: [u8; 4]) -> impl Fn(&[u8], usize) -> Vec<Vec<u8>> + Send + Sync + 'static {
    move |query, _| vec![a_response(query, 300, &[address])]
}

#[test]
fn an_answer_is_fetched_once_and_then_served_from_the_cache() {
    let upstream = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let dns = serve(config(&[upstream.address]));

    let asked = query(0x1001, "Example.com", TYPE_A, Some((1232, false)));
    let first = dns.ask(&asked);
    let reply = parse_response(&first).unwrap();
    assert_eq!((reply.id, reply.rcode()), (0x1001, RCODE_NOERROR));
    assert!(reply.opt.is_some());
    assert_eq!(addresses(&first), ["192.0.2.1"]);

    // Another client, another spelling, no EDNS.
    let again = query(0x1002, "example.COM", TYPE_A, None);
    let second = dns.ask(&again);
    let reply = parse_response(&second).unwrap();
    assert_eq!(reply.id, 0x1002);
    assert_eq!(reply.opt, None);
    assert_eq!(&second[HEADER_LEN..reply.question_end], parse_query(&again).unwrap().question, "the question comes back as it was asked");
    assert_eq!(addresses(&second), ["192.0.2.1"]);

    let seen = upstream.udp_queries();
    assert_eq!(seen.len(), 1, "the second answer came from the cache");
    let sent = parse_query(&seen[0]).unwrap();
    assert_eq!(sent.flags, FLAG_RD);
    assert_eq!(sent.edns, Some(Edns { udp_size: wire::UDP_EDNS_SIZE as u16, do_bit: false }));
    assert_eq!(sent.question, parse_query(&asked).unwrap().question);

    let stats = dns.stats();
    assert_eq!((stats["queries"].as_u64(), stats["forwarded"].as_u64(), stats["cache_hits"].as_u64()), (Some(2), Some(1), Some(1)));
    assert_eq!(stats["cache"]["entries"], 1);
    assert_eq!(stats["upstreams"][0]["answered"], 1);
    assert_eq!(stats["inflight"], 0);
}

#[test]
fn ttls_count_down_while_an_answer_sits_in_the_cache() {
    let upstream = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let dns = serve(config(&[upstream.address]));
    let asked = query(1, "example.com", TYPE_A, None);
    assert_eq!(answer_records(&dns.ask(&asked))[0].ttl, 300);
    std::thread::sleep(Duration::from_millis(1100));
    let ttl = answer_records(&dns.ask(&asked))[0].ttl;
    assert!((297..=299).contains(&ttl), "ttl after a second in the cache: {ttl}");
    assert_eq!(upstream.udp_queries().len(), 1);
}

#[test]
fn negative_answers_are_cached_too() {
    let upstream = FakeUpstream::udp(|query, _| vec![response(query, RCODE_NXDOMAIN, 0, [&[], &[soa(900, 60)], &[]], true)]);
    let dns = serve(config(&[upstream.address]));
    for id in 1..=3 {
        assert_eq!(rcode(&dns.ask(&query(id, "nope.example", TYPE_A, None))), RCODE_NXDOMAIN);
    }
    assert_eq!(upstream.udp_queries().len(), 1);
}

#[test]
fn local_names_are_answered_without_asking_upstream() {
    let upstream = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let mut hosts = Hosts::default();
    hosts.add("nas.lan", &["192.168.1.10".parse::<IpAddr>().unwrap(), "fd00::10".parse().unwrap()]).unwrap();
    let dns = serve(Config { hosts, ..config(&[upstream.address]) });

    let reply = dns.ask(&query(1, "NAS.lan", TYPE_A, None));
    assert_eq!(addresses(&reply), ["192.168.1.10"]);
    assert_eq!(answer_records(&reply)[0].ttl, 60);
    assert_eq!(addresses(&dns.ask(&query(2, "nas.lan", TYPE_AAAA, None))), ["fd00::10"]);
    let other = dns.ask(&query(3, "nas.lan", wire::TYPE_MX, None));
    assert_eq!((rcode(&other), addresses(&other).len()), (RCODE_NOERROR, 0), "a type the name has nothing of: empty, not forwarded");
    assert_eq!(addresses(&dns.ask(&query(4, "10.1.168.192.in-addr.arpa", wire::TYPE_PTR, None))), ["nas.lan"]);
    assert!(upstream.udp_queries().is_empty());
    assert_eq!(dns.stats()["local"], 4);
}

#[test]
fn the_same_question_from_two_clients_is_asked_upstream_once() {
    let upstream = FakeUpstream::udp(|query, _| {
        std::thread::sleep(Duration::from_millis(300));
        vec![a_response(query, 300, &[[192, 0, 2, 1]])]
    });
    let dns = serve(config(&[upstream.address]));
    let (first, second) = (dns.client(), dns.client());
    first.send(&query(1, "example.com", TYPE_A, None)).unwrap();
    second.send(&query(2, "EXAMPLE.com", TYPE_A, None)).unwrap();
    let mut buffer = [0u8; 512];
    for (socket, id) in [(&first, 1), (&second, 2)] {
        socket.set_read_timeout(Some(WAIT)).unwrap();
        let len = socket.recv(&mut buffer).unwrap();
        assert_eq!(parse_response(&buffer[..len]).unwrap().id, id);
        assert_eq!(addresses(&buffer[..len]), ["192.0.2.1"]);
    }
    assert_eq!(upstream.udp_queries().len(), 1);
    assert_eq!(dns.stats()["coalesced"], 1);
}

#[test]
fn a_client_that_asks_again_has_its_question_sent_upstream_again() {
    // The first datagram is lost.
    let upstream = FakeUpstream::udp(|query, before| if before == 0 { Vec::new() } else { vec![a_response(query, 300, &[[192, 0, 2, 1]])] });
    let dns = serve(config(&[upstream.address]));
    let client = dns.client();
    let asked = query(7, "example.com", TYPE_A, None);
    client.send(&asked).unwrap();
    std::thread::sleep(RESEND_AFTER + Duration::from_millis(100));
    client.send(&asked).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    let mut buffer = [0u8; 512];
    let len = client.recv(&mut buffer).unwrap();
    assert_eq!(addresses(&buffer[..len]), ["192.0.2.1"]);
    let seen = upstream.udp_queries();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0], seen[1], "the same exchange, sent again");
    // One answer for the client that asked twice under one ID.
    client.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    assert!(client.recv(&mut buffer).is_err());
}

#[test]
fn servers_are_raced_and_the_first_answer_wins() {
    let slow = FakeUpstream::udp(|query, _| {
        std::thread::sleep(Duration::from_millis(400));
        vec![a_response(query, 300, &[[192, 0, 2, 1]])]
    });
    let fast = FakeUpstream::udp(answers_with([192, 0, 2, 2]));
    let dns = serve(config(&[slow.address, fast.address]));
    assert_eq!(addresses(&dns.ask(&query(1, "example.com", TYPE_A, None))), ["192.0.2.2"]);
    // The slow one was asked too, though it may not have read the question yet.
    eventually(|| slow.udp_queries().len() == 1);
    assert_eq!(fast.udp_queries().len(), 1);
}

#[test]
fn in_order_the_next_server_is_asked_after_a_timeout() {
    let silent = FakeUpstream::udp(|_, _| Vec::new());
    let second = FakeUpstream::udp(answers_with([192, 0, 2, 2]));
    let mut config = config(&[silent.address, second.address]);
    config.groups[0].upstream.strategy = Strategy::Order;
    config.groups[0].upstream.timeout = Duration::from_millis(250);
    let dns = serve(config);
    let started = Instant::now();
    assert_eq!(addresses(&dns.ask(&query(1, "example.com", TYPE_A, None))), ["192.0.2.2"]);
    assert!(started.elapsed() >= Duration::from_millis(250), "the second server waits its turn: {:?}", started.elapsed());
    assert_eq!((silent.udp_queries().len(), second.udp_queries().len()), (1, 1));
    let stats = dns.stats();
    assert_eq!((stats["upstreams"][0]["sent"].as_u64(), stats["upstreams"][1]["answered"].as_u64()), (Some(1), Some(1)));
}

#[test]
fn in_order_the_next_server_is_asked_at_once_after_a_failure() {
    let refusing = FakeUpstream::udp(|query, _| vec![response(query, RCODE_REFUSED, 0, [&[], &[], &[]], true)]);
    let second = FakeUpstream::udp(answers_with([192, 0, 2, 2]));
    let mut config = config(&[refusing.address, second.address]);
    config.groups[0].upstream.strategy = Strategy::Order;
    config.groups[0].upstream.timeout = Duration::from_millis(2500);
    let dns = serve(config);
    let started = Instant::now();
    assert_eq!(addresses(&dns.ask(&query(1, "example.com", TYPE_A, None))), ["192.0.2.2"]);
    assert!(started.elapsed() < Duration::from_millis(2000), "no waiting for the timeout: {:?}", started.elapsed());
    assert_eq!(dns.stats()["upstreams"][0]["failed"], 1);
}

#[test]
fn a_failure_from_every_server_is_passed_on_and_not_cached() {
    let refusing = FakeUpstream::udp(|query, _| vec![response(query, RCODE_REFUSED, 0, [&[], &[], &[]], true)]);
    let dns = serve(config(&[refusing.address]));
    assert_eq!(rcode(&dns.ask(&query(1, "example.com", TYPE_A, None))), RCODE_REFUSED);
    assert_eq!(rcode(&dns.ask(&query(2, "example.com", TYPE_A, None))), RCODE_REFUSED);
    assert_eq!(refusing.udp_queries().len(), 2);

    // No server at all: SERVFAIL at once.
    let alone = serve(config(&[]));
    let reply = alone.ask(&query(3, "example.com", TYPE_A, Some((1232, false))));
    assert_eq!((rcode(&reply), parse_response(&reply).unwrap().id), (RCODE_SERVFAIL, 3));
    assert!(parse_response(&reply).unwrap().opt.is_some());
}

#[test]
fn a_silent_upstream_ends_in_servfail_at_the_deadline() {
    let silent = FakeUpstream::udp(|_, _| Vec::new());
    let mut config = config(&[silent.address]);
    config.query_deadline = Duration::from_millis(400);
    let dns = serve(config);
    let started = Instant::now();
    assert_eq!(rcode(&dns.ask(&query(1, "example.com", TYPE_A, None))), RCODE_SERVFAIL);
    assert!(started.elapsed() >= Duration::from_millis(400), "{:?}", started.elapsed());
    let stats = dns.stats();
    assert_eq!((stats["timeouts"].as_u64(), stats["upstreams"][0]["timeouts"].as_u64(), stats["inflight"].as_u64()), (Some(1), Some(1), Some(0)));
}

#[test]
fn an_answer_too_large_for_udp_is_fetched_over_tcp() {
    let many: Vec<[u8; 4]> = (0..40).map(|n| [192, 0, 2, n]).collect();
    let upstream = FakeUpstream::udp_and_tcp(
        |query, _| vec![response(query, RCODE_NOERROR, FLAG_TC, [&[], &[], &[]], true)],
        move |query, _| vec![a_response(query, 300, &many)],
    );
    let dns = serve(config(&[upstream.address]));

    // 40 records do not fit the 512 bytes of a client without EDNS.
    let plain = dns.ask(&query(1, "big.example", TYPE_A, None));
    let reply = parse_response(&plain).unwrap();
    assert_eq!((reply.flags & FLAG_TC, reply.answers), (FLAG_TC, 0));
    assert!(plain.len() <= wire::UDP_PLAIN_SIZE);
    // Over TCP, and to a client that takes 1232 bytes, the whole answer.
    let over_tcp = dns.ask_tcp(&[query(2, "big.example", TYPE_A, None)]);
    assert_eq!(addresses(&over_tcp[0]).len(), 40);
    let with_edns = dns.ask(&query(3, "big.example", TYPE_A, Some((4096, false))));
    assert_eq!(addresses(&with_edns).len(), 40);
    assert!(with_edns.len() <= wire::UDP_EDNS_SIZE);

    assert_eq!((upstream.udp_queries().len(), upstream.tcp_queries()), (1, 1), "fetched once, then from the cache");
    assert_eq!(dns.stats()["tcp_retries"], 1);
}

#[test]
fn tcp_clients_get_every_answer_in_a_frame_of_its_own() {
    let upstream = FakeUpstream::udp(|query, _| {
        std::thread::sleep(Duration::from_millis(100));
        vec![a_response(query, 300, &[[192, 0, 2, 1]])]
    });
    let mut hosts = Hosts::default();
    hosts.add("nas.lan", &["192.168.1.10".parse().unwrap()]).unwrap();
    let dns = serve(Config { hosts, ..config(&[upstream.address]) });
    // Two queries in one write: the local one is answered first.
    let replies = dns.ask_tcp(&[query(1, "example.com", TYPE_A, None), query(2, "nas.lan", TYPE_A, None)]);
    let ids: Vec<u16> = replies.iter().map(|reply| parse_response(reply).unwrap().id).collect();
    assert_eq!(ids, [2, 1]);
    assert_eq!(addresses(&replies[0]), ["192.168.1.10"]);
    assert_eq!(addresses(&replies[1]), ["192.0.2.1"]);
    let stats = dns.stats();
    assert_eq!((stats["tcp"].as_u64(), stats["udp"].as_u64()), (Some(2), Some(0)));
}

#[test]
fn answers_that_do_not_match_the_question_are_ignored() {
    let upstream = FakeUpstream::udp(|asked, _| {
        let mut wrong_id = a_response(asked, 300, &[[10, 6, 6, 6]]);
        wrong_id[0] ^= 0xff;
        let other_name = query(u16::from_be_bytes([asked[0], asked[1]]), "evil.example", TYPE_A, None);
        let mut wrong_question = a_response(&other_name, 300, &[[10, 6, 6, 7]]);
        wrong_question.truncate(wrong_question.len());
        vec![wrong_id, wrong_question, vec![1, 2, 3], a_response(asked, 300, &[[192, 0, 2, 1]])]
    });
    let dns = serve(config(&[upstream.address]));
    assert_eq!(addresses(&dns.ask(&query(1, "example.com", TYPE_A, None))), ["192.0.2.1"]);
    assert_eq!(dns.stats()["bogus"], 3);
}

#[test]
fn messages_that_are_not_queries_get_an_error_or_nothing() {
    let dns = serve(config(&[]));
    let short = Duration::from_millis(300);
    assert_eq!(dns.try_ask(&[1, 2, 3, 4, 5], short), None);
    let mut a_response_sent_to_us = query(9, "example.com", TYPE_A, None);
    a_response_sent_to_us[2] |= 0x80;
    assert_eq!(dns.try_ask(&a_response_sent_to_us, short), None);
    let mut update = query(0x0bad, "example.com", TYPE_A, None);
    update[2] |= 0x28;
    let reply = dns.ask(&update);
    assert_eq!(&reply[..2], [0x0b, 0xad]);
    assert_eq!(reply[3] & 0x0f, RCODE_NOTIMP);
    assert_eq!(dns.stats()["malformed"], 3);
}

#[test]
fn lookup_says_where_the_answer_came_from() {
    let upstream = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let mut hosts = Hosts::default();
    hosts.add("nas.lan", &["192.168.1.10".parse().unwrap()]).unwrap();
    let dns = serve(Config { hosts, ..config(&[upstream.address]) });

    let local = dns.lookup("nas.lan", TYPE_A);
    assert_eq!((local.source, local.server, addresses(&local.message)), (Source::Hosts, None, vec!["192.168.1.10".to_string()]));
    let fetched = dns.lookup("example.com", TYPE_A);
    assert_eq!((fetched.source, fetched.server), (Source::Upstream, Some(upstream.address.to_string().into())));
    assert_eq!(addresses(&fetched.message), ["192.0.2.1"]);
    let cached = dns.lookup("example.com", TYPE_A);
    assert_eq!((cached.source, cached.server), (Source::Cache, None));
    // A client asking the same question is served from the same entry.
    assert_eq!(addresses(&dns.ask(&query(1, "example.com", TYPE_A, Some((1232, false))))), ["192.0.2.1"]);
    assert_eq!(upstream.udp_queries().len(), 1);

    let alone = serve(config(&[]));
    let failed = alone.lookup("example.com", TYPE_A);
    assert_eq!((failed.source, rcode(&failed.message)), (Source::Failed, RCODE_SERVFAIL));
}

#[test]
fn the_cache_is_emptied_on_request_and_when_the_upstreams_change() {
    let first = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let second = FakeUpstream::udp(answers_with([192, 0, 2, 2]));
    let dns = serve(config(&[first.address]));
    let asked = query(1, "example.com", TYPE_A, None);
    assert_eq!(addresses(&dns.ask(&asked)), ["192.0.2.1"]);
    assert_eq!(dns.service.request(WAIT, Control::Flush).unwrap(), 1);
    assert_eq!(addresses(&dns.ask(&asked)), ["192.0.2.1"]);
    assert_eq!(first.udp_queries().len(), 2);

    // The same listener, other servers: the listener stays as it is.
    let listeners = dns.configure(config(&[second.address]));
    assert_eq!(listeners[0].udp, Some(dns.udp));
    assert_eq!(addresses(&dns.ask(&asked)), ["192.0.2.2"]);
    assert_eq!(dns.stats()["upstreams"][0]["server"], second.address.to_string());
}

#[test]
fn the_cache_keeps_no_more_than_its_size() {
    let upstream = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let dns = serve(Config { cache_entries: 2, ..config(&[upstream.address]) });
    for (id, name) in ["a.example", "b.example", "c.example"].iter().enumerate() {
        dns.ask(&query(id as u16, name, TYPE_A, None));
    }
    let stats = dns.stats();
    assert_eq!((stats["cache"]["entries"].as_u64(), stats["cache"]["evictions"].as_u64()), (Some(2), Some(1)));
    dns.ask(&query(9, "a.example", TYPE_A, None));
    assert_eq!(upstream.udp_queries().len(), 4, "the oldest entry was dropped and is fetched again");
}

#[test]
fn listeners_follow_the_configuration() {
    let upstream = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let dns = serve(config(&[upstream.address]));
    let asked = query(1, "example.com", TYPE_A, None);
    assert_eq!(addresses(&dns.ask(&asked)), ["192.0.2.1"]);

    // An address whose UDP port another program holds cannot be opened. Its
    // TCP port is held, too, so that nothing else gets it in the meantime.
    let (holder, tcp_holder) = both_ports();
    let held = Listen { interface: String::new(), ifindex: 0, address: holder.local_addr().unwrap() };
    let mut wanted = config(&[upstream.address]);
    wanted.listen = vec![loopback(), held.clone()];
    let listeners = dns.configure(wanted.clone());
    assert_eq!(listeners.len(), 2);
    assert!(listeners[0].listening());
    assert_eq!(listeners[0].udp, Some(dns.udp), "the listener that was there is the same socket");
    assert!(!listeners[1].listening());
    assert!(listeners[1].error.starts_with("udp: "), "{:?}", listeners[1].error);
    assert_eq!(addresses(&dns.ask(&asked)), ["192.0.2.1"]);

    // Once the port is free, the same configuration opens it.
    drop((holder, tcp_holder));
    let listeners = dns.configure(wanted.clone());
    assert!(listeners[1].listening(), "{:?}", listeners[1]);
    assert_eq!(listeners[1].error, "");
    let second = Dns { service: start(&MockHost::new().host()).unwrap(), udp: listeners[1].udp.unwrap(), tcp: listeners[1].tcp.unwrap() };
    assert_eq!(addresses(&second.ask(&asked)), ["192.0.2.1"]);

    // An address taken out of the configuration stops answering.
    wanted.listen = vec![held];
    let listeners = dns.configure(wanted);
    assert_eq!(listeners.len(), 1);
    assert_eq!(dns.try_ask(&asked, Duration::from_millis(300)), None);
    assert_eq!(addresses(&second.ask(&asked)), ["192.0.2.1"]);
}

#[test]
fn many_clients_at_once_are_all_answered() {
    let upstream = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let dns = serve(config(&[upstream.address]));
    dns.ask(&query(0, "example.com", TYPE_A, None));
    // More datagrams at once than one batch takes from the socket. The
    // questions go out 200 at a time, and the next ones once those are
    // answered: neither socket's buffer has to hold all 400.
    let client = dns.client();
    client.set_read_timeout(Some(WAIT)).unwrap();
    let total = 400u16;
    let reader = client.try_clone().unwrap();
    let answered = Arc::new(AtomicUsize::new(0));
    let count = answered.clone();
    let answers = std::thread::spawn(move || {
        let mut seen = std::collections::HashSet::new();
        let mut buffer = [0u8; 512];
        while seen.len() < total as usize {
            let Ok(len) = reader.recv(&mut buffer) else {
                break;
            };
            seen.insert(parse_response(&buffer[..len]).unwrap().id);
            count.store(seen.len(), Ordering::Release);
        }
        seen.len()
    });
    for id in 1..=total {
        client.send(&query(id, "example.com", TYPE_A, None)).unwrap();
        if id % 200 == 0 {
            eventually(|| answered.load(Ordering::Acquire) == id as usize);
        }
    }
    assert_eq!(answers.join().unwrap(), total as usize, "an answer went missing");
    assert_eq!(upstream.udp_queries().len(), 1);
}

#[test]
fn stopping_the_service_closes_its_sockets() {
    let dns = serve(config(&[]));
    let address = dns.udp;
    assert!(dns.service.stop());
    // The port can be bound again.
    let rebound = StdUdpSocket::bind(address);
    assert!(rebound.is_ok(), "{rebound:?}");
    let _ = TYPE_OPT;
}

fn demoted(stats: &Value) -> Vec<bool> {
    stats["upstreams"].as_array().unwrap().iter().map(|server| server["demoted"].as_bool().unwrap()).collect()
}

fn in_order(servers: &[SocketAddr], timeout_ms: u64) -> Config {
    let mut config = config(servers);
    config.groups[0].upstream.strategy = Strategy::Order;
    config.groups[0].upstream.timeout = Duration::from_millis(timeout_ms);
    config
}

#[test]
fn in_order_a_server_that_kept_a_query_waiting_is_asked_last_for_a_while() {
    let silent = FakeUpstream::udp(|_, _| Vec::new());
    let second = FakeUpstream::udp(answers_with([192, 0, 2, 2]));
    let dns = serve(in_order(&[silent.address, second.address], 300));
    assert_eq!(demoted(&dns.stats()), [false, false]);

    let started = Instant::now();
    let reply = dns.ask(&query(1, "one.example", TYPE_A, None));
    assert_eq!(addresses(&reply), ["192.0.2.2"], "rcode {} after {:?}, silent {}, second {}: {}", rcode(&reply), started.elapsed(), silent.udp_queries().len(), second.udp_queries().len(), dns.stats());
    assert!(started.elapsed() >= Duration::from_millis(300), "the second server waits its turn: {:?}", started.elapsed());
    assert_eq!(demoted(&dns.stats()), [true, false]);

    // The next name goes to the second server first.
    let started = Instant::now();
    assert_eq!(addresses(&dns.ask(&query(2, "two.example", TYPE_A, None))), ["192.0.2.2"]);
    assert!(started.elapsed() < Duration::from_millis(200), "no wait for the silent server: {:?}", started.elapsed());
    assert_eq!((asked(&silent, "two"), asked(&second, "two")), (0, 1));
    assert_eq!(demoted(&dns.stats()), [true, false]);
}

#[test]
fn in_order_a_server_still_silent_at_the_deadline_is_moved_back() {
    let silent = FakeUpstream::udp(|_, _| Vec::new());
    let mut config = in_order(&[silent.address], 2000);
    config.query_deadline = Duration::from_millis(300);
    let dns = serve(config);
    assert_eq!(rcode(&dns.ask(&query(1, "example.com", TYPE_A, None))), RCODE_SERVFAIL);
    assert_eq!(demoted(&dns.stats()), [true]);
}

/// Whether `message` asks about a name whose first label is `label`.
fn asks_for(message: &[u8], label: &str) -> bool {
    let mut wanted = vec![label.len() as u8];
    wanted.extend_from_slice(label.as_bytes());
    message.get(HEADER_LEN..).is_some_and(|question| question.starts_with(&wanted))
}

/// The questions `upstream` got about names starting with `label`.
fn asked(upstream: &FakeUpstream, label: &str) -> usize {
    upstream.udp_queries().iter().filter(|message| asks_for(message, label)).count()
}

#[test]
fn a_moved_back_server_that_answers_gets_its_place_back() {
    // Silent about "one", answering the rest.
    let first = FakeUpstream::udp(|query, _| if asks_for(query, "one") { Vec::new() } else { vec![a_response(query, 300, &[[192, 0, 2, 1]])] });
    // Answers "one", refuses the rest.
    let second = FakeUpstream::udp(|query, _| {
        if asks_for(query, "one") {
            vec![a_response(query, 300, &[[192, 0, 2, 2]])]
        } else {
            vec![response(query, RCODE_REFUSED, 0, [&[], &[], &[]], true)]
        }
    });
    let dns = serve(in_order(&[first.address, second.address], 300));
    assert_eq!(addresses(&dns.ask(&query(1, "one.example", TYPE_A, None))), ["192.0.2.2"]);
    assert_eq!(demoted(&dns.stats()), [true, false]);

    // The second server is asked first, refuses, and the moved-back first
    // server answers at once.
    let started = Instant::now();
    assert_eq!(addresses(&dns.ask(&query(2, "two.example", TYPE_A, None))), ["192.0.2.1"]);
    assert!(started.elapsed() < Duration::from_millis(200), "{:?}", started.elapsed());
    assert_eq!((asked(&first, "two"), asked(&second, "two")), (1, 1));
    assert_eq!(demoted(&dns.stats()), [false, false]);

    // Back in its configured place: the next name goes to it first.
    assert_eq!(addresses(&dns.ask(&query(3, "three.example", TYPE_A, None))), ["192.0.2.1"]);
    assert_eq!((asked(&first, "three"), asked(&second, "three")), (1, 0));
}

#[test]
fn the_hold_doubles_per_strike_up_to_ten_minutes_and_then_lapses() {
    let holds: Vec<u64> = (1..=8).map(|strikes| demotion_hold(strikes).as_secs()).collect();
    assert_eq!(holds, [30, 60, 120, 240, 480, 600, 600, 600]);
    assert_eq!(demotion_hold(u32::MAX), Duration::from_secs(600));

    let now = Instant::now();
    let address: SocketAddr = "192.0.2.53:53".parse().unwrap();
    let mut servers: Vec<ServerStats> = (0..3).map(|_| ServerStats::new(&address.into())).collect();
    servers[0].strikes = 1;
    servers[0].demoted_until = Some(now + demotion_hold(1));
    servers[1].strikes = 2;
    servers[1].demoted_until = Some(now + demotion_hold(2));
    let order = |at: Instant| {
        let order = server_order(&servers, at);
        (0..order.len()).map(|place| order.get(place)).collect::<Vec<_>>()
    };
    assert_eq!(order(now), [2, 0, 1]);
    assert_eq!(order(now + Duration::from_secs(30)), [0, 2, 1], "the first hold has lapsed");
    assert_eq!(order(now + Duration::from_secs(60)), [0, 1, 2]);
}

#[test]
fn race_moves_no_server_back() {
    let silent = FakeUpstream::udp(|_, _| Vec::new());
    let second = FakeUpstream::udp(answers_with([192, 0, 2, 2]));
    let dns = serve(config(&[silent.address, second.address]));
    assert_eq!(addresses(&dns.ask(&query(1, "example.com", TYPE_A, None))), ["192.0.2.2"]);
    assert_eq!(demoted(&dns.stats()), [false, false]);

    let mut config = config(&[silent.address]);
    config.query_deadline = Duration::from_millis(300);
    let alone = serve(config);
    assert_eq!(rcode(&alone.ask(&query(2, "example.com", TYPE_A, None))), RCODE_SERVFAIL);
    assert_eq!(demoted(&alone.stats()), [false]);
}

// ---- rules and upstream groups ------------------------------------------

fn rule_set(key: &str, action: Action, group: usize, domains: &[&str]) -> RuleSet {
    let entries = domains.iter().map(|domain| crate::rules::domain_entry(domain).expect("a valid domain")).collect();
    RuleSet { key: key.into(), action, group, inline: crate::rules::Table::from_unsorted(entries), list: None, clients: None, any: false }
}

fn group(key: &str, servers: &[SocketAddr]) -> Group {
    Group { key: key.into(), upstream: Upstream { servers: servers.iter().map(|server| (*server).into()).collect(), strategy: Strategy::Race, timeout: Duration::from_millis(300), ..Upstream::default() } }
}

/// `default` asks `main`; names under `corp.example` go to `office`, which
/// asks `vpn`; `ads.example` is blocked unless `ok.ads.example`.
fn split_config(main: SocketAddr, vpn: SocketAddr) -> Config {
    let mut config = config(&[main]);
    config.groups.push(group("office", &[vpn]));
    config.rules = Arc::new(Rules::new(vec![
        rule_set("ads", Action::Block, 0, &["ads.example"]),
        rule_set("corp", Action::Forward, 1, &["corp.example"]),
        rule_set("exceptions", Action::Allow, 0, &["=ok.ads.example"]),
    ]));
    config
}

#[test]
fn names_go_to_the_upstream_group_of_their_longest_matching_suffix() {
    let main = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let vpn = FakeUpstream::udp(answers_with([10, 8, 0, 1]));
    let mut config = split_config(main.address, vpn.address);
    // A longer suffix sends one name under corp.example back to default.
    let mut sets = config.rules.sets.clone();
    sets.push(rule_set("public", Action::Forward, 0, &["www.corp.example"]));
    config.rules = Arc::new(Rules::new(sets));
    let dns = serve(config);

    assert_eq!(addresses(&dns.ask(&query(1, "git.corp.example", TYPE_A, None))), ["10.8.0.1"]);
    assert_eq!(addresses(&dns.ask(&query(2, "CORP.example", TYPE_A, None))), ["10.8.0.1"]);
    assert_eq!(addresses(&dns.ask(&query(3, "www.corp.example", TYPE_A, None))), ["192.0.2.1"]);
    assert_eq!(addresses(&dns.ask(&query(4, "example.org", TYPE_A, None))), ["192.0.2.1"]);
    assert_eq!(addresses(&dns.ask(&query(5, "notcorp.example", TYPE_A, None))), ["192.0.2.1"], "a suffix is a whole label");
    assert_eq!((main.udp_queries().len(), vpn.udp_queries().len()), (3, 2));

    let found = dns.lookup("intranet.corp.example", TYPE_A);
    assert_eq!((found.source, found.group.as_deref(), found.server, found.rule), (Source::Upstream, Some("office"), Some(vpn.address.to_string().into()), None));
    let found = dns.lookup("example.org", TYPE_A);
    assert_eq!((found.source, found.group.as_deref()), (Source::Cache, Some("default")));

    let stats = dns.stats();
    assert_eq!(stats["groups"][1]["key"], "office");
    assert_eq!(stats["groups"][1]["upstreams"][0]["answered"], 3);
    assert_eq!(stats["groups"][0]["upstreams"][0]["answered"], 3);
    assert_eq!(stats["upstreams"], stats["groups"][0]["upstreams"], "upstreams are the default group's");
    let hits: Vec<(Value, Value)> = stats["rules"].as_array().unwrap().iter().map(|rule| (rule["key"].clone(), rule["hits"].clone())).collect();
    assert_eq!(hits, [(json!("ads"), json!(0)), (json!("corp"), json!(3)), (json!("exceptions"), json!(0)), (json!("public"), json!(1))]);
}

#[test]
fn blocked_names_get_zero_addresses_or_nxdomain_and_are_not_cached() {
    let main = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let vpn = FakeUpstream::udp(answers_with([10, 8, 0, 1]));
    let mut config = split_config(main.address, vpn.address);
    let dns = serve(config.clone());

    let zero = dns.ask(&query(1, "tracker.ads.example", TYPE_A, Some((1232, false))));
    assert_eq!((rcode(&zero), addresses(&zero)), (RCODE_NOERROR, vec!["0.0.0.0".to_string()]));
    assert!(parse_response(&zero).unwrap().opt.is_some());
    assert_eq!(answer_records(&zero)[0].ttl, 60);
    let six = dns.ask(&query(2, "ads.example", TYPE_AAAA, None));
    assert_eq!(addresses(&six), ["::"]);
    let https = dns.ask(&query(3, "ads.example", crate::wire::TYPE_HTTPS, None));
    assert_eq!((rcode(&https), addresses(&https).len()), (RCODE_NOERROR, 0));
    let allowed = dns.ask(&query(4, "ok.ads.example", TYPE_A, None));
    assert_eq!(addresses(&allowed), ["192.0.2.1"], "allow beats block");
    let tcp = dns.ask_tcp(&[query(5, "x.ads.example", TYPE_A, None)]);
    assert_eq!(addresses(&tcp[0]), ["0.0.0.0"]);
    assert_eq!(main.udp_queries().len(), 1, "only the allowed name went upstream");

    let found = dns.lookup("a.ads.example", TYPE_A);
    assert_eq!((found.source, found.rule.as_deref(), found.group), (Source::Blocked, Some("ads"), None));
    let stats = dns.stats();
    assert_eq!(stats["blocked"], 5);
    assert_eq!(stats["cache"]["entries"], 1, "blocked answers are not kept");
    assert_eq!(stats["rules"][0]["hits"], 5);
    assert_eq!(stats["rules"][2]["hits"], 1);

    config.block_response = BlockResponse::Nxdomain;
    dns.configure(config);
    let nx = dns.ask(&query(6, "ads.example", TYPE_A, None));
    assert_eq!((rcode(&nx), addresses(&nx).len()), (crate::wire::RCODE_NXDOMAIN, 0));
    assert_eq!(dns.stats()["rules"][0]["hits"], 6, "counts survive a new configuration");
}

#[test]
fn new_rules_empty_the_cache_so_they_apply_at_once() {
    let main = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let vpn = FakeUpstream::udp(answers_with([10, 8, 0, 1]));
    let mut config = config(&[main.address]);
    config.groups.push(group("office", &[vpn.address]));
    let dns = serve(config.clone());
    assert_eq!(addresses(&dns.ask(&query(1, "git.corp.example", TYPE_A, None))), ["192.0.2.1"]);
    assert_eq!(addresses(&dns.ask(&query(2, "ads.example", TYPE_A, None))), ["192.0.2.1"]);
    assert_eq!(dns.stats()["cache"]["entries"], 2);

    // The same configuration keeps the cache.
    dns.configure(config.clone());
    assert_eq!(dns.stats()["cache"]["entries"], 2);

    config.rules = Arc::new(Rules::new(vec![rule_set("ads", Action::Block, 0, &["ads.example"]), rule_set("corp", Action::Forward, 1, &["corp.example"])]));
    dns.configure(config);
    assert_eq!(dns.stats()["cache"]["entries"], 0);
    assert_eq!(addresses(&dns.ask(&query(3, "ads.example", TYPE_A, None))), ["0.0.0.0"]);
    assert_eq!(addresses(&dns.ask(&query(4, "git.corp.example", TYPE_A, None))), ["10.8.0.1"]);
}

/// A client with an address of its own on the loopback network.
fn ask_from(server: SocketAddr, address: &str, name: &str) -> Vec<u8> {
    let socket = StdUdpSocket::bind((address, 0)).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.send_to(&query(7, name, TYPE_A, None), server).unwrap();
    let mut buffer = [0u8; 4096];
    let len = socket.recv(&mut buffer).expect("no answer over UDP");
    buffer[..len].to_vec()
}

fn clients(entries: &[&str]) -> Option<ClientSet> {
    let mut set = ClientSet::default();
    assert!(entries.iter().all(|entry| set.add(entry)));
    Some(set)
}

#[test]
fn rule_sets_limited_to_clients_leave_the_others_answers_alone() {
    let main = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let vpn = FakeUpstream::udp(answers_with([10, 8, 0, 1]));
    let mut config = config(&[main.address]);
    config.groups.push(group("office", &[vpn.address]));
    config.rules = Arc::new(Rules::new(vec![
        RuleSet { clients: clients(&["127.0.0.2"]), ..rule_set("kids", Action::Block, 0, &["games.example"]) },
        RuleSet { clients: clients(&["127.0.0.3", "02:00:00:00:00:04"]), any: true, ..rule_set("laptop", Action::Forward, 1, &[]) },
    ]));
    config.test_neighbours = vec![(0, "127.0.0.4".parse().unwrap(), [2, 0, 0, 0, 0, 4]), (0, "127.0.0.5".parse().unwrap(), [2, 0, 0, 0, 0, 5])];
    let dns = serve(config);
    let from = |last: u8, name: &str| addresses(&ask_from(dns.udp, &format!("127.0.0.{last}"), name));

    // Whoever asks first, and whether the cache has the name for others.
    assert_eq!(from(5, "games.example"), ["192.0.2.1"]);
    assert_eq!(from(2, "games.example"), ["0.0.0.0"]);
    assert_eq!(from(3, "games.example"), ["10.8.0.1"]);
    assert_eq!(from(4, "games.example"), ["10.8.0.1"], "known by its MAC");
    assert_eq!(from(5, "games.example"), ["192.0.2.1"]);
    assert_eq!((main.udp_queries().len(), vpn.udp_queries().len()), (1, 1), "clients of one kind share their answers");
    let stats = dns.stats();
    assert_eq!((&stats["cache"]["entries"], &stats["blocked"]), (&json!(2), &json!(1)));

    // Over TCP, too; the query comes from 127.0.0.1.
    assert_eq!(addresses(&dns.ask_tcp(&[query(1, "games.example", TYPE_A, None)])[0]), ["192.0.2.1"]);
    // And for the page, which may ask as any of them.
    let lookup = |last: Option<u8>| {
        let client = last.map(|last| (0, IpAddr::from([127, 0, 0, last])));
        let found = dns.service.request(WAIT, |reply| Control::Lookup(question("games.example", TYPE_A), client, reply)).unwrap();
        (found.source, found.rule, found.group)
    };
    assert_eq!(lookup(None), (Source::Cache, None, Some("default".into())));
    assert_eq!(lookup(Some(2)), (Source::Blocked, Some("kids".into()), None));
    assert_eq!(lookup(Some(4)), (Source::Cache, None, Some("office".into())));
}

/// The groups of followed exits: `default`, `office`, `vpn:hk`, `vpn:us`.
#[test]
fn a_steered_clients_names_go_to_its_exit_unless_a_rule_set_says_otherwise() {
    let main = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let office = FakeUpstream::udp(answers_with([10, 8, 0, 1]));
    let hk = FakeUpstream::udp(answers_with([10, 9, 0, 1]));
    let mut config = config(&[main.address]);
    config.groups.extend([group("office", &[office.address]), group("vpn:hk", &[hk.address]), group("vpn:us", &[])]);
    config.query_log = true;
    config.hosts.add("nas.lan", &["192.168.1.5".parse().unwrap()]).unwrap();
    config.rules = Arc::new(Rules::new(vec![
        rule_set("ads", Action::Block, 0, &["ads.example"]),
        rule_set("corp", Action::Forward, 1, &["corp.example"]),
        rule_set("home", Action::Forward, 0, &["home.example"]),
    ]));
    let everyone = config.clone();
    config.follow = Follow {
        interfaces: vec![String::new()],
        macs: Default::default(),
        prefixes: [("127.0.0.2", 2), ("127.0.0.3", 3), ("127.0.0.4", 0)].map(|(client, group)| (Prefix::parse(client).unwrap(), group)).to_vec(),
        places: Default::default(),
        ..Follow::default()
    };
    let dns = serve(config.clone());
    let from = |last: u8, name: &str| addresses(&ask_from(dns.udp, &format!("127.0.0.{last}"), name));

    assert_eq!(from(1, "www.example"), ["192.0.2.1"]);
    assert_eq!(from(2, "www.example"), ["10.9.0.1"]);
    assert_eq!(from(4, "www.example"), ["192.0.2.1"]);
    assert_eq!(from(2, "nas.lan"), ["192.168.1.5"]);
    assert_eq!(from(2, "x.ads.example"), ["0.0.0.0"]);
    assert_eq!(from(2, "git.corp.example"), ["10.8.0.1"]);
    assert_eq!(from(2, "home.example"), ["192.0.2.1"]);
    // Its exit is not applied: nothing leaves another way.
    let asked = main.udp_queries().len();
    for name in ["www.example", "other.example"] {
        assert_eq!(rcode(&ask_from(dns.udp, "127.0.0.3", name)), RCODE_SERVFAIL);
    }
    assert_eq!((main.udp_queries().len(), hk.udp_queries().len()), (asked, 1));

    let log = dns.service.request(WAIT, |reply| Control::Log(Wanted { search: "www.example".into(), limit: 50, ..Wanted::default() }, reply)).unwrap();
    let groups: Vec<(String, String)> = log["entries"].as_array().unwrap().iter().map(|entry| (entry["client"].as_str().unwrap().into(), entry["upstream"].as_str().unwrap().into())).collect();
    let expected = [("127.0.0.3", "vpn:us"), ("127.0.0.4", "default"), ("127.0.0.2", "vpn:hk"), ("127.0.0.1", "default")];
    assert_eq!(groups, expected.map(|(client, group)| (client.to_string(), group.to_string())));

    // Steering that moves a client moves its names with the next query, and
    // what the others' names resolved to stays.
    config.follow.prefixes[2].1 = 2;
    dns.configure(config);
    assert_eq!(from(4, "www.example"), ["10.9.0.1"]);
    assert_eq!((main.udp_queries().len(), hk.udp_queries().len()), (asked, 1), "both from the cache");
    dns.configure(everyone);
    assert_eq!(from(2, "www.example"), ["192.0.2.1"]);
}

/// Only the clients change, as when the plugin's own settings cannot be used.
#[test]
fn whom_to_follow_changes_without_the_rest_of_the_configuration() {
    let main = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let hk = FakeUpstream::udp(answers_with([10, 9, 0, 1]));
    let mut config = config(&[main.address]);
    config.groups.extend([group("office", &[]), group("vpn:old", &[])]);
    config.hosts.add("nas.lan", &["192.168.1.5".parse().unwrap()]).unwrap();
    let dns = serve(config);
    let follow = |client: &str| Follow { interfaces: vec![String::new()], prefixes: vec![(Prefix::parse(client).unwrap(), 2)], ..Follow::default() };
    let change = |groups: Vec<Group>, follow: Follow| assert!(dns.service.request(WAIT, |reply| Control::Follow { configured: 2, groups, follow, reply }).unwrap());
    let from = |last: u8, name: &str| ask_from(dns.udp, &format!("127.0.0.{last}"), name);
    assert_eq!(addresses(&from(2, "www.example")), ["192.0.2.1"]);
    change(vec![group("vpn:hk", &[hk.address])], follow("127.0.0.2"));
    assert_eq!(addresses(&from(2, "www.example")), ["10.9.0.1"]);
    assert_eq!(addresses(&from(2, "nas.lan")), ["192.168.1.5"]);
    assert_eq!(addresses(&from(3, "www.example")), ["192.0.2.1"]);
    let keys: Vec<Value> = dns.stats()["groups"].as_array().unwrap().iter().map(|group| group["key"].clone()).collect();
    assert_eq!(keys, ["default", "office", "vpn:hk"]);
    // A client of which nobody can say whether it is steered: its group is
    // none, and not the default one.
    let asked = main.udp_queries().len();
    change(Vec::new(), Follow { prefixes: vec![(Prefix::parse("127.0.0.2").unwrap(), clients::UNDECIDED)], ..follow("127.0.0.2") });
    assert_eq!(rcode(&from(2, "www.example")), RCODE_SERVFAIL);
    assert_eq!(addresses(&from(2, "nas.lan")), ["192.168.1.5"]);
    assert_eq!(main.udp_queries().len(), asked);
}

/// Without its interface a client could not be told from one that is not
/// steered.
#[test]
fn a_connection_ends_with_the_listener_on_its_interface() {
    let main = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let mut config = config(&[main.address]);
    let dns = serve(config.clone());
    let mut stream = StdTcpStream::connect(dns.tcp).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let message = query(1, "www.example", TYPE_A, None);
    let ask = |stream: &mut StdTcpStream| {
        stream.write_all(&[&(message.len() as u16).to_be_bytes()[..], &message].concat()).ok()?;
        read_frame(stream)
    };
    assert_eq!(addresses(&ask(&mut stream).unwrap()), ["192.0.2.1"]);
    // Other settings leave it open.
    config.local_ttl += 1;
    dns.configure(config.clone());
    assert_eq!(addresses(&ask(&mut stream).unwrap()), ["192.0.2.1"]);
    // The interface was made anew.
    config.listen[0].ifindex = 77;
    dns.configure(config);
    assert!(ask(&mut stream).is_none());
}

/// Two clients of different exits that ask the same at the same time wait
/// for different queries.
#[test]
fn a_question_under_way_for_one_view_is_not_the_answer_for_another() {
    let slow = |address: [u8; 4]| {
        let answer = answers_with(address);
        move |message: &[u8], before: usize| {
            std::thread::sleep(Duration::from_millis(150));
            answer(message, before)
        }
    };
    let (main, hk) = (FakeUpstream::udp(slow([192, 0, 2, 1])), FakeUpstream::udp(slow([10, 9, 0, 1])));
    let mut config = config(&[main.address]);
    config.groups.push(group("vpn:hk", &[hk.address]));
    config.follow = Follow { interfaces: vec![String::new()], prefixes: vec![(Prefix::parse("127.0.0.2").unwrap(), 1)], ..Follow::default() };
    let dns = serve(config);
    let server = dns.udp;
    let asked = [1, 2, 1, 2].map(|last| std::thread::spawn(move || (last, addresses(&ask_from(server, &format!("127.0.0.{last}"), "www.example")))));
    for thread in asked {
        let (last, found) = thread.join().unwrap();
        assert_eq!(found, [if last == 2 { "10.9.0.1" } else { "192.0.2.1" }]);
    }
    assert_eq!((main.udp_queries().len(), hk.udp_queries().len()), (1, 1));
}

#[test]
fn a_group_bound_to_a_missing_interface_fails_its_queries() {
    let main = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let vpn = FakeUpstream::udp(answers_with([10, 8, 0, 1]));
    let mut config = split_config(main.address, vpn.address);
    config.groups[1].upstream.interface = "veer-no-such0".into();
    let dns = serve(config);
    let answer = dns.ask(&query(1, "git.corp.example", TYPE_A, None));
    if cfg!(any(target_os = "linux", target_os = "android")) {
        assert_eq!(rcode(&answer), RCODE_SERVFAIL);
        assert!(vpn.udp_queries().is_empty());
    } else {
        // Elsewhere the interface is not applied.
        assert_eq!(addresses(&answer), ["10.8.0.1"]);
    }
    assert_eq!(addresses(&dns.ask(&query(2, "example.org", TYPE_A, None))), ["192.0.2.1"], "other groups are not affected");
}

// ---- exit addresses -----------------------------------------------------

/// What maps hold, as addresses.
fn held(map: &MemoryMap) -> Vec<String> {
    let entries = map.entries.lock().unwrap();
    let keys = entries.keys().map(|key| match <[u8; 4]>::try_from(key.as_slice()) {
        Ok(v4) => IpAddr::from(v4).to_string(),
        Err(_) => IpAddr::from(<[u8; 16]>::try_from(key.as_slice()).unwrap()).to_string(),
    });
    keys.collect()
}

#[test]
fn the_addresses_of_an_exit_group_are_in_the_maps_before_the_answer_goes_out() {
    let main = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let abroad = FakeUpstream::udp(|query, _| match parse_query(query).unwrap().qtype {
        TYPE_AAAA => vec![response(query, RCODE_NOERROR, 0, [&[record(TYPE_AAAA, 300, &"2001:db8::7".parse::<Ipv6Addr>().unwrap().octets())], &[], &[]], false)],
        _ => vec![a_response(query, 300, &[[198, 51, 100, 7], [198, 51, 100, 8]])],
    });
    let mut config = split_config(main.address, abroad.address);
    config.groups[1].upstream.through_exit = true;
    let dns = serve(config.clone());
    let (v4, v6) = (MemoryMap::new(4, 8, 64), MemoryMap::new(16, 8, 64));
    let set = |exits: Option<Box<Exits>>| dns.service.request(WAIT, |reply| Control::Exits(exits, reply)).unwrap();

    // Without maps names resolve all the same.
    assert_eq!(dns.ask(&query(1, "git.corp.example", TYPE_A, None)).len(), dns.ask(&query(2, "git.corp.example", TYPE_A, None)).len());
    assert_eq!(dns.stats()["exits"], Value::Null);
    dns.ask(&query(3, "example.org", TYPE_A, None));

    // Answers given before the maps came are in them as well.
    set(Some(Box::new(Exits::open(v4.open(), v6.open(), 0).unwrap())));
    assert_eq!(held(&v4), ["198.51.100.7", "198.51.100.8"]);
    v4.entries.lock().unwrap().clear();

    // Only an answer from upstream is written, not one from the cache; and
    // nothing of the other group.
    dns.ask(&query(4, "git.corp.example", TYPE_A, None));
    dns.ask(&query(5, "www.example.org", TYPE_A, None));
    assert!(held(&v4).is_empty() && held(&v6).is_empty());
    dns.ask(&query(6, "corp.example", TYPE_AAAA, None));
    assert_eq!(held(&v6), ["2001:db8::7"]);
    assert_eq!(dns.stats()["exits"], json!({"held": 3, "written": 3, "failed": 0, "error": ""}));

    // A group that stops being one: its names are asked for again.
    set(None);
    config.groups[1].upstream.through_exit = false;
    dns.configure(config);
    assert_eq!(dns.stats()["cache"]["entries"], 0);
}

/// The table of an exit's addresses is full of names nobody uses otherwise.
#[test]
fn answers_through_an_exit_are_kept_for_an_hour_at_most() {
    let day = || FakeUpstream::udp(|query, _| vec![a_response(query, 86_400, &[[198, 51, 100, 7]])]);
    let (main, abroad) = (day(), day());
    let mut config = split_config(main.address, abroad.address);
    config.groups[1].upstream.through_exit = true;
    config.ttl.max_ttl = 86_400;
    let dns = serve(config);
    let (v4, v6) = (MemoryMap::new(4, 8, 64), MemoryMap::new(16, 8, 64));
    dns.service.request(WAIT, |reply| Control::Exits(Some(Box::new(Exits::open(v4.open(), v6.open(), 0).unwrap())), reply)).unwrap();
    let ttl = |name: &str| answer_records(&dns.ask(&query(1, name, TYPE_A, None)))[0].ttl;
    assert_eq!([ttl("example.org"), ttl("git.corp.example")], [86_400, exits::MAX_TTL]);
    let ends: Vec<u64> = v4.entries.lock().unwrap().values().map(|end| u64::from_ne_bytes(end.as_slice().try_into().unwrap())).collect();
    // An hour after the TTL, by a clock that says one second.
    assert_eq!(ends.iter().map(|end| end / 1_000_000_000).collect::<Vec<_>>(), [1 + 2 * 3600]);
    // From the cache as well: nothing writes the address again.
    assert!(ttl("git.corp.example") <= exits::MAX_TTL);
}

#[test]
fn stale_answers_are_given_at_once_and_replaced() {
    let upstream = FakeUpstream::udp(|message, before| vec![a_response(message, 1, &[[192, 0, 2, before as u8 + 1]])]);
    let dns = serve(Config { stale_seconds: 60, ..config(&[upstream.address]) });
    let ask = || {
        let records = answer_records(&dns.ask(&query(1, "a.example", TYPE_A, None)));
        (records[0].data.clone(), records[0].ttl)
    };
    assert_eq!(ask(), ("192.0.2.1".to_string(), 1));
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(ask(), ("192.0.2.1".to_string(), 5));
    eventually(|| upstream.udp_queries().len() == 2 && ask().0 == "192.0.2.2");
    let stats = dns.stats();
    assert_eq!((stats["stale"].as_u64().unwrap() >= 1, stats["refreshes"].as_u64(), stats["failed"].as_u64()), (true, Some(1), Some(0)));

    // The upstream is gone: the last answer keeps the name working, and
    // nobody waits for the timeout.
    std::thread::sleep(Duration::from_millis(1100));
    drop(upstream);
    let started = Instant::now();
    assert_eq!(ask(), ("192.0.2.2".to_string(), 5));
    assert_eq!(ask(), ("192.0.2.2".to_string(), 5));
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn answers_in_use_are_prefetched() {
    let upstream = FakeUpstream::udp(|message, _| vec![a_response(message, 2, &[[192, 0, 2, 1]])]);
    let dns = serve(Config { prefetch: true, ..config(&[upstream.address]) });
    let ask = |name: &str| assert_eq!(answer_records(&dns.ask(&query(1, name, TYPE_A, None))).len(), 1);
    ask("used.example");
    ask("once.example");
    ask("used.example");
    std::thread::sleep(Duration::from_millis(1050));
    ask("used.example");
    ask("once.example");
    eventually(|| upstream.udp_queries().len() == 3);
    let queries = upstream.udp_queries();
    assert_eq!(crate::wire::name_text(&queries[2], HEADER_LEN).as_deref(), Some("used.example"));
    let stats = dns.stats();
    assert_eq!((stats["refreshes"].as_u64(), stats["cache_misses"].as_u64(), stats["stale"].as_u64()), (Some(1), Some(2), Some(0)));
}

#[test]
fn the_query_log_says_what_became_of_each_query() {
    let upstream = FakeUpstream::udp(|message, _| match parse_query(message).unwrap().key.name()[1] {
        b'f' => vec![response(message, RCODE_SERVFAIL, 0, [&[], &[], &[]], false)],
        _ => vec![a_response(message, 300, &[[192, 0, 2, 1]])],
    });
    let mut hosts = Hosts::default();
    hosts.add("nas.lan", &["192.168.1.5".parse().unwrap()]).unwrap();
    let set = |key: &str, action, domain: &str| RuleSet {
        key: key.into(),
        action,
        group: 0,
        inline: crate::rules::Table::from_unsorted(vec![crate::rules::domain_entry(domain).unwrap()]),
        list: None,
        clients: None,
        any: false,
    };
    let rules = Arc::new(Rules::new(vec![set("ads", Action::Block, "ads.example"), set("split", Action::Forward, "up.example")]));
    let logged = Config { query_log: true, hosts, rules, ..config(&[upstream.address]) };
    let dns = serve(logged.clone());
    let log = |search: &str| {
        let wanted = Wanted { search: search.to_string(), limit: 50, ..Wanted::default() };
        dns.service.request(WAIT, |reply| Control::Log(wanted, reply)).unwrap()
    };
    for name in ["nas.lan", "x.ads.example", "a.up.example", "A.up.example", "fail.example"] {
        dns.ask(&query(1, name, TYPE_A, None));
    }
    dns.ask_tcp(&[query(2, "b.example", TYPE_AAAA, None)]);
    dns.service.request(WAIT, |reply| Control::Lookup(question("page.example", TYPE_A), None, reply)).unwrap();
    let page = log("");
    let lines: Vec<String> = page["entries"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .map(|entry| {
            let field = |name: &str| entry[name].as_str().unwrap_or("-").to_string();
            assert_eq!(field("client"), "127.0.0.1");
            ["name", "type", "rcode", "source", "rule", "upstream", "server"].map(field).join(" ")
        })
        .collect();
    let server = upstream.address;
    assert_eq!(
        lines,
        [
            "nas.lan A NOERROR hosts - - -".to_string(),
            "x.ads.example A NOERROR blocked ads - -".to_string(),
            format!("a.up.example A NOERROR upstream split default {server}"),
            "a.up.example A NOERROR cache split default -".to_string(),
            "fail.example A SERVFAIL failed - default -".to_string(),
            format!("b.example AAAA NOERROR upstream - default {server}"),
        ],
        "a lookup of the page is not a client's query"
    );
    assert!(page["entries"][3]["elapsed_ms"].as_f64().unwrap() > 0.0);
    assert_eq!(log("split")["entries"].as_array().unwrap().len(), 2);
    assert_eq!(dns.service.request(WAIT, Control::ClearLog).unwrap(), 6);
    assert_eq!(log("")["total"], 0);
    dns.ask(&query(1, "nas.lan", TYPE_A, None));
    assert_eq!(log("")["total"], 1);
    dns.service.request(WAIT, |reply| Control::Configure(Box::new(Config { query_log: false, ..logged }), reply)).unwrap();
    dns.ask(&query(1, "nas.lan", TYPE_A, None));
    assert_eq!((log("")["total"].as_u64(), log("")["enabled"].as_bool()), (Some(0), Some(false)));
}

// ---- limits and turns ----------------------------------------------------

#[test]
fn a_query_over_tcp_that_is_refused_at_once_is_in_the_query_log() {
    let upstream = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let mut config = config(&[]);
    config.groups.push(group("office", &[upstream.address]));
    config.rules = Arc::new(Rules::new(vec![rule_set("corp", Action::Forward, 1, &["corp.example"])]));
    config.query_log = true;
    let dns = serve(config);
    let replies = dns.ask_tcp(&[query(1, "www.example", TYPE_A, None)]);
    assert_eq!(rcode(&replies[0]), RCODE_SERVFAIL);
    assert_eq!(addresses(&dns.ask_tcp(&[query(2, "git.corp.example", TYPE_A, None)])[0]), ["192.0.2.1"]);
    let log = dns.service.request(WAIT, |reply| Control::Log(Wanted { limit: 50, ..Wanted::default() }, reply)).unwrap();
    let lines: Vec<String> = log["entries"].as_array().unwrap().iter().map(|entry| ["client", "name", "source"].map(|name| entry[name].as_str().unwrap()).join(" ")).collect();
    assert_eq!(lines, ["127.0.0.1 git.corp.example upstream", "127.0.0.1 www.example failed"]);
}

/// Asks for `count` names of their own from `address`, without waiting for
/// the answers.
fn ask_many(dns: &Dns, address: &str, label: &str, count: u16) -> StdUdpSocket {
    let socket = StdUdpSocket::bind((address, 0)).unwrap();
    let before = dns.stats()["udp"].as_u64().unwrap();
    for n in 1..=count {
        socket.send_to(&query(n, &format!("{label}{n}.example"), TYPE_A, None), dns.udp).unwrap();
        // The socket's buffer does not have to hold them all.
        if n % 100 == 0 || n == count {
            eventually(|| dns.stats()["udp"] == before + n as u64);
        }
    }
    socket
}

/// `default`, asking `main`, and two exits, of 127.0.0.2 and 127.0.0.3.
fn exits_config(main: SocketAddr, hk: SocketAddr, us: SocketAddr) -> Config {
    let mut config = config(&[main]);
    config.query_deadline = Duration::from_secs(30);
    config.stale_seconds = 60;
    config.groups.extend([group("vpn:hk", &[hk]), group("vpn:us", &[us])]);
    let prefixes = [("127.0.0.2", 1), ("127.0.0.3", 2)].map(|(client, group)| (Prefix::parse(client).unwrap(), group)).to_vec();
    config.follow = Follow { interfaces: vec![String::new()], prefixes, ..Follow::default() };
    config
}

#[test]
fn an_exit_that_swallows_everything_leaves_the_other_names_alone() {
    let main = FakeUpstream::udp(|query, _| vec![a_response(query, 1, &[[192, 0, 2, 1]])]);
    let silent = FakeUpstream::udp(|_, _| Vec::new());
    let us = FakeUpstream::udp(|query, _| vec![a_response(query, 1, &[[10, 9, 0, 2]])]);
    let dns = serve(exits_config(main.address, silent.address, us.address));
    let from = |last: u8, name: &str| ask_from(dns.udp, &format!("127.0.0.{last}"), name);
    assert_eq!([1, 3].map(|client| addresses(&from(client, "kept.example"))), [["192.0.2.1"], ["10.9.0.2"]]);

    let _waiting = ask_many(&dns, "127.0.0.2", "n", 600);
    assert_eq!(dns.stats()["inflight"], MAX_INFLIGHT / 4);
    assert_eq!(addresses(&from(1, "www.example")), ["192.0.2.1"]);
    assert_eq!(addresses(&from(3, "www.example")), ["10.9.0.2"]);

    // Nor does it keep answers past their TTL from being replaced.
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!([1, 3].map(|client| answer_records(&from(client, "kept.example"))[0].ttl), [5, 5]);
    eventually(|| asked(&main, "kept") == 2 && asked(&us, "kept") == 2);

    // Without exits one group may have every place.
    drop(dns);
    let mut config = config(&[silent.address]);
    config.query_deadline = Duration::from_secs(30);
    let dns = serve(config);
    let _waiting: Vec<StdUdpSocket> = (1..=3).map(|client| ask_many(&dns, &format!("127.0.0.{client}"), &format!("c{client}n"), 100)).collect();
    assert_eq!(dns.stats()["inflight"], 300);
}

#[test]
fn a_client_that_asks_for_names_nobody_answers_leaves_places_to_the_others() {
    let answers = answers_with([192, 0, 2, 1]);
    let main = FakeUpstream::udp(move |query, before| if asks_for(query, "www") { answers(query, before) } else { Vec::new() });
    let mut config = config(&[main.address]);
    config.query_deadline = Duration::from_secs(30);
    let dns = serve(config.clone());
    let _waiting = ask_many(&dns, "127.0.0.2", "n", 600);
    assert_eq!(dns.stats()["inflight"], CLIENT_INFLIGHT);
    assert_eq!(rcode(&ask_from(dns.udp, "127.0.0.2", "www.example")), RCODE_SERVFAIL);
    // What others ask for is there for this one too, and so is the cache.
    assert_eq!(addresses(&ask_from(dns.udp, "127.0.0.1", "www.example")), ["192.0.2.1"]);
    assert_eq!(addresses(&ask_from(dns.udp, "127.0.0.2", "www.example")), ["192.0.2.1"]);
    let _more = ask_many(&dns, "127.0.0.1", "m", 100);
    assert_eq!(dns.stats()["inflight"], CLIENT_INFLIGHT + 100);

    // Three servers asked at once: the first questions ask them all, those
    // after them one server at a time.
    drop(dns);
    config.groups = vec![group("default", &[main.address; 3])];
    let mut server = by_hand(config);
    let (udp, client) = (server.listeners[0].udp.unwrap().1, StdUdpSocket::bind("127.0.0.2:0").unwrap());
    for n in 0..CLIENT_INFLIGHT {
        client.send_to(&query(1, &format!("n{n}.example"), TYPE_A, None), udp).unwrap();
        eventually(|| {
            round(&mut server);
            server.queries.len() == n + 1
        });
    }
    assert!(server.queries.values().all(|pending| !pending.exchanges.is_empty()));
    let exchanges = server.exchanges.len();
    assert!((CLIENT_EXCHANGES..=CLIENT_EXCHANGES + CLIENT_INFLIGHT).contains(&exchanges) && exchanges < MAX_EXCHANGES, "{exchanges}");
}

/// With its share taken a client's question does not ask all servers at
/// once, but it gets to those after one that refuses or says nothing.
#[test]
fn a_client_with_its_share_taken_still_gets_to_every_server() {
    let answers = answers_with([192, 0, 2, 1]);
    let refusing = FakeUpstream::udp(|query, _| if asks_for(query, "refused") { vec![response(query, RCODE_REFUSED, 0, [&[], &[], &[]], true)] } else { Vec::new() });
    let silent = FakeUpstream::udp(|_, _| Vec::new());
    let live = FakeUpstream::udp(move |query, before| if asks_for(query, "refused") || asks_for(query, "silent") { answers(query, before) } else { Vec::new() });
    let mut config = config(&[]);
    config.query_deadline = Duration::from_secs(30);
    config.groups = vec![group("default", &[refusing.address, silent.address, live.address])];
    let timeout = config.groups[0].upstream.timeout;
    let dns = serve(config);
    let _waiting = ask_many(&dns, "127.0.0.2", "n", 100);
    for (name, silent) in [("refused.example", 1), ("silent.example", 2)] {
        let asked = Instant::now();
        assert_eq!(addresses(&ask_from(dns.udp, "127.0.0.2", name)), ["192.0.2.1"], "{name}");
        assert!(asked.elapsed() >= timeout * silent, "{name} went to all at once");
    }
}

#[test]
fn the_exits_have_one_half_together_and_each_of_several_half_of_it() {
    let main = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let silent = FakeUpstream::udp(|_, _| Vec::new());
    let both = exits_config(main.address, silent.address, silent.address);
    let inflight = |config: &Config, clients: &[&str]| {
        let dns = serve(config.clone());
        let _waiting: Vec<StdUdpSocket> = clients.iter().map(|client| ask_many(&dns, client, "n", 300)).collect();
        assert_eq!(addresses(&ask_from(dns.udp, "127.0.0.1", "www.example")), ["192.0.2.1"]);
        dns.stats()["inflight"].as_u64().unwrap() as usize
    };
    assert_eq!(inflight(&both, &["127.0.0.2"]), MAX_INFLIGHT / 4);
    assert_eq!(inflight(&both, &["127.0.0.2", "127.0.0.3"]), MAX_INFLIGHT / 2);
    // Two servers asked at once: each query has two sockets.
    let mut pairs = both.clone();
    pairs.groups[1] = group("vpn:hk", &[silent.address, silent.address]);
    assert_eq!(inflight(&pairs, &["127.0.0.2"]), MAX_EXCHANGES / 4 / 2);
    // The other exit is not applied and asks nobody.
    let mut one = both;
    one.groups[2] = group("vpn:us", &[]);
    let clients = ["127.0.0.4", "127.0.0.5", "127.0.0.6"];
    one.follow.prefixes.extend(clients.map(|client| (Prefix::parse(client).unwrap(), 1)));
    let dns = serve(one);
    let _waiting: Vec<StdUdpSocket> = clients.iter().zip(["a", "b", "c"]).map(|(client, label)| ask_many(&dns, client, label, 100)).collect();
    assert_eq!(dns.stats()["inflight"], MAX_INFLIGHT / 2);
}

/// The answers of an exit that went silent are all past their TTL, and so are
/// two of others. They are asked for `at_once`, or one after the other.
fn renewals_beside_a_silent_exit(at_once: bool) {
    let main = FakeUpstream::udp(|query, _| vec![a_response(query, 1, &[[192, 0, 2, 1]])]);
    let us = FakeUpstream::udp(|query, _| vec![a_response(query, 1, &[[10, 9, 0, 2]])]);
    let names = MAX_REFRESHES + 8;
    let hk = FakeUpstream::udp(move |query, before| if before < names { vec![a_response(query, 1, &[[10, 9, 0, 1]])] } else { Vec::new() });
    let dns = serve(exits_config(main.address, hk.address, us.address));
    let from = |last: u8, name: &str| addresses(&ask_from(dns.udp, &format!("127.0.0.{last}"), name));
    let ask_all = || (0..names).for_each(|n| assert_eq!(from(2, &format!("n{n}.example")), ["10.9.0.1"]));
    let ask_others = || [1, 3].map(|client| from(client, "kept.example"));
    ask_others();
    ask_all();
    std::thread::sleep(Duration::from_millis(1100));
    if at_once {
        let clients = [2, 1, 3].map(|last| StdUdpSocket::bind((format!("127.0.0.{last}"), 0)).unwrap());
        let messages: Vec<Vec<u8>> = (0..names).map(|n| query(7, &format!("n{n}.example"), TYPE_A, None)).collect();
        // The service finds them all when it goes on: one batch. Once it has
        // taken the first message it only waits for the second.
        let (taken, first) = std::sync::mpsc::sync_channel(0);
        let (go_on, second) = std::sync::mpsc::channel();
        dns.service.send(Control::Hold(first)).unwrap();
        dns.service.send(Control::Hold(second)).unwrap();
        taken.send(()).unwrap();
        for message in &messages {
            clients[0].send_to(message, dns.udp).unwrap();
        }
        for client in &clients[1..] {
            client.send_to(&query(7, "kept.example", TYPE_A, None), dns.udp).unwrap();
        }
        drop(go_on);
    } else {
        ask_all();
        ask_others();
    }
    eventually(|| asked(&main, "kept") == 2 && asked(&us, "kept") == 2);
    assert_eq!(dns.stats()["refreshes"], MAX_REFRESHES / 4 + 2);
}

#[test]
fn an_exit_that_went_silent_does_not_take_every_place_for_renewals() {
    renewals_beside_a_silent_exit(false);
}

#[test]
fn an_exit_that_went_silent_leaves_places_for_renewals_in_the_same_batch() {
    renewals_beside_a_silent_exit(true);
}

fn framed(message: &[u8]) -> Vec<u8> {
    [&(message.len() as u16).to_be_bytes()[..], message].concat()
}

/// Copies of a question under way get no answers, so no limit on those ends
/// it.
#[test]
fn a_tcp_client_that_never_pauses_does_not_keep_the_others_waiting() {
    let answers = answers_with([192, 0, 2, 1]);
    let upstream = FakeUpstream::udp(move |query, before| if asks_for(query, "flood") { Vec::new() } else { answers(query, before) });
    let dns = serve(config(&[upstream.address]));
    let mut stream = StdTcpStream::connect(dns.tcp).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    let flood = std::thread::spawn(move || {
        let copies = framed(&query(1, "flood.example", TYPE_A, None)).repeat(4000);
        while !stopping.load(Ordering::Acquire) && stream.write_all(&copies).is_ok() {}
    });
    eventually(|| dns.stats()["tcp"] != 0);
    for id in 0..20 {
        let started = Instant::now();
        let reply = dns.try_ask(&query(id, &format!("n{id}.example"), TYPE_A, None), Duration::from_secs(2));
        assert_eq!(addresses(&reply.expect("no answer")), ["192.0.2.1"], "{:?}", started.elapsed());
        std::thread::sleep(Duration::from_millis(10));
    }
    stop.store(true, Ordering::Release);
    flood.join().unwrap();
}

#[test]
fn a_tcp_client_that_asks_faster_than_it_reads_gets_every_answer() {
    let mut hosts = Hosts::default();
    let many: Vec<IpAddr> = (1..=32).map(|n| [192, 168, 1, n].into()).collect();
    hosts.add("many.lan", &many).unwrap();
    let dns = serve(Config { hosts, ..config(&[]) });
    let mut stream = StdTcpStream::connect(dns.tcp).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    // The answers are more than the buffers of both ends hold.
    let total = 20_000u16;
    let questions: Vec<u8> = (0..total).flat_map(|id| framed(&query(id, "many.lan", TYPE_A, None))).collect();
    let mut writer = stream.try_clone().unwrap();
    let written = std::thread::spawn(move || writer.write_all(&questions));
    std::thread::sleep(Duration::from_millis(300));
    for id in 0..total {
        let reply = read_frame(&mut stream).unwrap_or_else(|| panic!("no answer to question {id}"));
        assert_eq!((parse_response(&reply).unwrap().id, addresses(&reply).len()), (id, many.len()));
    }
    written.join().unwrap().unwrap();
}

#[test]
fn a_tcp_client_that_sends_nothing_more_still_gets_its_answers() {
    let upstream = FakeUpstream::udp(answers_with([192, 0, 2, 1]));
    let mut config = config(&[upstream.address]);
    config.hosts.add("nas.lan", &[[192, 168, 1, 2].into()]).unwrap();
    let dns = serve(config);
    let mut stream = StdTcpStream::connect(dns.tcp).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let questions = ["nas.lan", "one.example", "two.example"].iter().zip(1..).flat_map(|(name, id)| framed(&query(id, name, TYPE_A, None)));
    stream.write_all(&questions.collect::<Vec<u8>>()).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut answered: Vec<u16> = std::iter::from_fn(|| read_frame(&mut stream)).map(|reply| parse_response(&reply).unwrap().id).collect();
    answered.sort();
    assert_eq!(answered, [1, 2, 3]);
    eventually(|| dns.stats()["clients"] == 0);
}

/// The service without its thread: the test runs the rounds of its loop.
fn by_hand(config: Config) -> Server {
    let mut server = Server::new(Poll::new().unwrap(), MockHost::new().host());
    let listeners = server.configure(config, Instant::now());
    assert!(listeners[0].listening(), "{:?}", listeners[0]);
    server
}

fn round(server: &mut Server) {
    let mut events = Events::with_capacity(64);
    server.poll.poll(&mut events, Some(Duration::from_millis(20))).unwrap();
    let now = Instant::now();
    for token in std::mem::take(&mut server.backlog) {
        server.ready(token, now);
    }
    for event in events.iter() {
        server.ready(event.token().0, now);
    }
}

#[test]
fn whom_to_follow_is_not_put_on_a_configuration_it_was_not_made_for() {
    let mut server = by_hand(config(&[]));
    let exit = || vec![group("vpn:hk", &[])];
    let follow = |group: usize| Follow { interfaces: vec![String::new()], prefixes: vec![(Prefix::parse("127.0.0.2").unwrap(), group as u16)], ..Follow::default() };
    let keys = |server: &Server| server.config.groups.iter().map(|group| group.key.clone()).collect::<Vec<_>>();
    assert!(server.follow(1, exit(), follow(1), Instant::now()));
    let before = keys(&server);
    assert_eq!(before.last().unwrap(), "vpn:hk");
    // Made for a second group of the user's own.
    assert!(!server.follow(2, exit(), follow(2), Instant::now()));
    assert_eq!(keys(&server), before);
    assert!(server.follow(1, Vec::new(), Follow::default(), Instant::now()));
    assert_eq!(keys(&server).len(), 1);
}

#[test]
fn a_busy_socket_waits_for_its_next_turn_once() {
    let mut server = by_hand(config(&[]));
    let (udp, udp_address) = server.listeners[0].udp.unwrap();
    let client = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..2 * UDP_BATCH + 10 {
        client.send_to(&[0; 3], udp_address).unwrap();
    }
    std::thread::sleep(Duration::from_millis(50));
    let now = Instant::now();
    server.ready(udp, now);
    assert_eq!((server.stats.udp, &server.backlog), (UDP_BATCH as u64, &vec![udp]));
    server.ready(udp, now);
    assert_eq!((server.stats.udp, &server.backlog), (2 * UDP_BATCH as u64, &vec![udp]));
    eventually(|| {
        round(&mut server);
        server.stats.udp == 2 * UDP_BATCH as u64 + 10 && server.backlog.is_empty()
    });
}

#[test]
fn connections_and_what_comes_over_them_are_taken_a_part_at_a_time() {
    let silent = FakeUpstream::udp(|_, _| Vec::new());
    let mut server = by_hand(config(&[silent.address]));
    let (tcp, tcp_address) = server.listeners[0].tcp.unwrap();
    let mut streams: Vec<StdTcpStream> = (0..ACCEPT_BATCH + 3).map(|_| StdTcpStream::connect(tcp_address).unwrap()).collect();
    server.ready(tcp, Instant::now());
    assert_eq!((server.clients.len(), &server.backlog), (ACCEPT_BATCH, &vec![tcp]));
    round(&mut server);
    assert_eq!((server.clients.len(), server.backlog.len()), (streams.len(), 0));

    let local = streams[0].local_addr().unwrap();
    let client = *server.clients.iter().find(|(_, client)| client.stream.peer_addr().unwrap() == local).unwrap().0;
    let question = framed(&query(1, "slow.example", TYPE_A, None));
    let turn = CLIENT_BATCH * QUERY_BUFFER / question.len();
    streams[0].write_all(&question.repeat(2 * turn + 10)).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    server.ready(client, Instant::now());
    assert_eq!((server.stats.tcp, &server.backlog), (turn as u64, &vec![client]));
    server.ready(client, Instant::now());
    assert_eq!(server.backlog, [client]);
    eventually(|| {
        round(&mut server);
        server.stats.tcp == 2 * turn as u64 + 10 && server.backlog.is_empty()
    });
    assert_eq!((server.queries.len(), server.stats.coalesced), (1, 2 * turn as u64 + 9));

    // One that is gone when its turn comes is nobody's trouble.
    streams[0].write_all(&question.repeat(turn + 10)).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    server.ready(client, Instant::now());
    server.close_client(client);
    round(&mut server);
    assert!(server.backlog.is_empty());
}

#[test]
fn one_client_cannot_have_every_connection() {
    let mut server = by_hand(config(&[]));
    let (tcp, address) = server.listeners[0].tcp.unwrap();
    let start = Instant::now();
    let connect = |server: &mut Server, from: &str, now: Instant| {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        socket.bind(&SocketAddr::new(from.parse().unwrap(), 0).into()).unwrap();
        socket.connect(&address.into()).unwrap();
        server.ready(tcp, now);
        StdTcpStream::from(socket)
    };
    let of = |server: &Server, from: &str| {
        let from: IpAddr = from.parse().unwrap();
        server.clients.values().filter(|client| client.peer == from).count()
    };
    let _greedy: Vec<StdTcpStream> = (0..MAX_CLIENTS as u64).map(|n| connect(&mut server, "127.0.0.2", start + Duration::from_millis(n))).collect();
    assert_eq!(of(&server, "127.0.0.2"), MAX_CLIENTS);
    // No more for the one that has them all.
    let later = start + Duration::from_secs(1);
    let _refused = connect(&mut server, "127.0.0.2", later);
    assert_eq!((of(&server, "127.0.0.2"), server.stats.dropped), (MAX_CLIENTS, 1));
    // Another client gets the place of the one that is idle for longest,
    // and a half in the end.
    let _others: Vec<StdTcpStream> = (0..MAX_CLIENTS).map(|_| connect(&mut server, "127.0.0.3", later)).collect();
    assert_eq!((of(&server, "127.0.0.2"), of(&server, "127.0.0.3")), (MAX_CLIENTS / 2, MAX_CLIENTS / 2));
    let kept = server.clients.values().filter(|client| client.peer == IpAddr::from([127, 0, 0, 2])).map(|client| client.active).min();
    assert_eq!(kept, Some(start + Duration::from_millis(MAX_CLIENTS as u64 / 2)));
}

#[test]
fn a_part_of_a_message_does_not_keep_a_connection_open() {
    let mut hosts = Hosts::default();
    hosts.add("nas.lan", &[[192, 168, 1, 10].into()]).unwrap();
    let mut server = by_hand(Config { hosts, ..config(&[]) });
    let (tcp, address) = server.listeners[0].tcp.unwrap();
    let mut stream = StdTcpStream::connect(address).unwrap();
    let start = Instant::now();
    server.ready(tcp, start);
    let token = *server.clients.keys().next().unwrap();
    let message = framed(&query(1, "nas.lan", TYPE_A, None));
    let mut active = |bytes: &[u8], after: u64| {
        stream.write_all(bytes).unwrap();
        let before = server.clients[&token].input.len();
        eventually(|| {
            server.ready(token, start + Duration::from_secs(after));
            server.clients[&token].input.len() != before
        });
        server.clients[&token].active - start
    };
    assert_eq!(active(&message[..5], 3), Duration::ZERO);
    assert_eq!(active(&message[5..9], 6), Duration::ZERO);
    assert_eq!(active(&message[9..], 9), Duration::from_secs(9));
}

#[test]
fn the_loop_sleeps_without_a_timeout_once_nothing_is_under_way() {
    let first = FakeUpstream::udp(|query, _| if asks_for(query, "slow") { Vec::new() } else { vec![a_response(query, 300, &[[192, 0, 2, 1]])] });
    let mut server = by_hand(in_order(&[first.address, first.address], 200));
    let (udp, tcp) = (server.listeners[0].udp.unwrap().1, server.listeners[0].tcp.unwrap().1);
    let client = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(server.timeout(Instant::now()), None);

    client.send_to(&query(1, "www.example", TYPE_A, None), udp).unwrap();
    eventually(|| {
        round(&mut server);
        server.cache.len() == 1
    });
    assert_eq!(server.timeout(Instant::now()), None);

    // A connection has its timer as long as it is open.
    let stream = StdTcpStream::connect(tcp).unwrap();
    eventually(|| {
        round(&mut server);
        server.clients.len() == 1
    });
    assert!(server.timeout(Instant::now()).is_some_and(|timeout| timeout > Duration::from_secs(5)));
    // And so has a question, under one that is over.
    client.send_to(&query(2, "slow.example", TYPE_A, None), udp).unwrap();
    eventually(|| {
        round(&mut server);
        server.queries.len() == 1
    });
    assert!(server.timeout(Instant::now()).is_some_and(|timeout| timeout <= Duration::from_millis(200)));
    server.fire_timers(Instant::now() + Duration::from_secs(4));
    assert!(server.queries.is_empty());
    drop(stream);
    eventually(|| {
        round(&mut server);
        server.clients.is_empty()
    });
    assert_eq!(server.timeout(Instant::now()), None);
}
