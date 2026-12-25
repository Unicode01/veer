//! Upstream servers over TLS: the whole service against real TLS servers on
//! the loopback address, HTTP from hyper. A module of server_tests.rs, whose
//! helpers it uses.

use super::*;
use crate::config::{groups_from_records, Proxy};
use crate::secure::{Links, MAX_UNSENT};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::atomic::AtomicUsize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CA: &[u8] = include_bytes!("../../../crates/veer-app/tests/fixtures/plugin_control_client/test-ca.pem");
/// For `localhost` and 127.0.0.1.
const CHAIN: &[u8] = include_bytes!("../../../crates/veer-app/tests/fixtures/plugin_control_client/test-server-chain.pem");
const KEY: &[u8] = include_bytes!("../../../crates/veer-app/tests/fixtures/plugin_control_client/test-server-key.pem");

#[derive(Clone, Copy, PartialEq)]
enum Speaks {
    Dot,
    Http2,
    Http1,
}

/// What the fake servers do, and what they saw.
#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    /// Connections that were closed by either side.
    closed: AtomicUsize,
    /// For HTTP: the request lines and the headers of note.
    requests: Mutex<Vec<String>>,
    names: Mutex<Vec<String>>,
    /// Close a DNS-over-TLS connection after so many answers (0: never).
    answers_each: AtomicUsize,
    /// Read questions and never answer.
    silent: AtomicBool,
}

struct FakeSecure {
    port: u16,
    seen: Arc<Seen>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl Drop for FakeSecure {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// Names that start with "slow" take a while; the address says which one
/// was asked for.
async fn reply_to(seen: &Seen, message: &[u8]) -> Vec<u8> {
    let name = wire::name_text(message, HEADER_LEN).unwrap();
    seen.names.lock().unwrap().push(name.clone());
    if name.starts_with("slow") {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    while seen.silent.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    a_response(message, 300, &[address_of(&name)])
}

fn address_of(name: &str) -> [u8; 4] {
    [10, 1, name.len() as u8, name.as_bytes()[name.len() - 1]]
}

fn unbase64(text: &str) -> Vec<u8> {
    let digit = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => panic!("not base64url: {text}"),
    };
    let bits: Vec<u8> = text.bytes().flat_map(|c| (0..6).rev().map(move |bit| digit(c) >> bit & 1)).collect();
    bits.chunks_exact(8).map(|bits| bits.iter().fold(0, |byte, bit| byte << 1 | bit)).collect()
}

async fn answer_http(seen: Arc<Seen>, request: hyper::Request<Incoming>) -> Result<hyper::Response<Full<Bytes>>, std::convert::Infallible> {
    let header = |name: &str| request.headers().get(name).map(|value| value.to_str().unwrap().to_string()).unwrap_or_default();
    let authority = request.uri().authority().map(|authority| authority.to_string()).unwrap_or_else(|| header("host"));
    let query = request.uri().query().unwrap_or("");
    let (rest, question) = query.rsplit_once("dns=").expect("a question");
    let line = format!("{:?} {} {authority} {}?{rest} {} {}", request.version(), request.method(), request.uri().path(), header("accept"), header("cache-control"));
    seen.requests.lock().unwrap().push(line);
    let message = unbase64(question);
    assert_eq!(message[..2], [0, 0], "the ID is 0, for caches");
    let body = reply_to(&seen, &message).await;
    let status = if body.is_empty() { 500 } else { 200 };
    Ok(hyper::Response::builder().status(status).header("content-type", "application/dns-message").header("server", "a-test").body(Full::new(Bytes::from(body))).unwrap())
}

async fn answer_dot(seen: Arc<Seen>, stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (sender, mut answers) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let limit = seen.answers_each.load(Ordering::Acquire);
    let writing = tokio::spawn(async move {
        let mut sent = 0;
        while let Some(answer) = answers.recv().await {
            let framed = [&(answer.len() as u16).to_be_bytes()[..], &answer].concat();
            if writer.write_all(&framed).await.is_err() {
                return;
            }
            let _ = writer.flush().await;
            sent += 1;
            if sent == limit {
                let _ = writer.shutdown().await;
                return;
            }
        }
    });
    let reading = async {
        while let Ok(len) = reader.read_u16().await {
            let mut message = vec![0; len as usize];
            if reader.read_exact(&mut message).await.is_err() {
                return;
            }
            let (seen, sender) = (seen.clone(), sender.clone());
            tokio::spawn(async move {
                let _ = sender.send(reply_to(&seen, &message).await);
            });
        }
    };
    tokio::select! {
        _ = reading => {}
        _ = writing => {}
    }
}

impl FakeSecure {
    fn start(speaks: Speaks) -> FakeSecure {
        let certs: Vec<_> = CertificateDer::pem_slice_iter(CHAIN).map(|cert| cert.unwrap()).collect();
        let key = PrivateKeyDer::from_pem_slice(KEY).unwrap();
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        tls.alpn_protocols = match speaks {
            Speaks::Dot => vec![b"dot".to_vec()],
            Speaks::Http2 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            Speaks::Http1 => vec![b"http/1.1".to_vec()],
        };
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Seen::default());
        let all = seen.clone();
        runtime.spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { continue };
                let (seen, acceptor) = (all.clone(), acceptor.clone());
                seen.connections.fetch_add(1, Ordering::AcqRel);
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(stream).await {
                        let service = seen.clone();
                        let service = service_fn(move |request| answer_http(service.clone(), request));
                        match speaks {
                            Speaks::Dot => answer_dot(seen.clone(), stream).await,
                            Speaks::Http2 => drop(hyper::server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(stream), service).await),
                            Speaks::Http1 => drop(hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service).await),
                        }
                    }
                    seen.closed.fetch_add(1, Ordering::AcqRel);
                });
            }
        });
        FakeSecure { port, seen, runtime: Some(runtime) }
    }

    fn connections(&self) -> usize {
        self.seen.connections.load(Ordering::Acquire)
    }

    fn names(&self) -> Vec<String> {
        self.seen.names.lock().unwrap().clone()
    }
}

/// The service with one group, from the record's `data`.
fn secure_config(data: Value) -> Config {
    let groups = groups_from_records(&[json!({"key": "default", "data": data})]).unwrap();
    Config { groups, test_root: CA.to_vec(), ..config(&[]) }
}

fn a(name: &str) -> Vec<u8> {
    query(7, name, TYPE_A, None)
}

fn data(message: &[u8]) -> Vec<String> {
    answer_records(message).into_iter().map(|record| record.data).collect()
}

fn expect(name: &str) -> Vec<String> {
    vec![IpAddr::from(address_of(name)).to_string()]
}

/// Asks for every name at once and checks all answers.
fn ask_all(dns: &Dns, names: &[String]) {
    let socket = dns.client();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    for (id, name) in names.iter().enumerate() {
        socket.send(&query(id as u16, name, TYPE_A, None)).unwrap();
    }
    let mut left: HashMap<u16, &String> = names.iter().enumerate().map(|(id, name)| (id as u16, name)).collect();
    while !left.is_empty() {
        let mut buffer = [0u8; 4096];
        let len = socket.recv(&mut buffer).unwrap_or_else(|err| panic!("{err}: no answer for {left:?}"));
        let name = left.remove(&u16::from_be_bytes([buffer[0], buffer[1]])).expect("an answer nobody asked for");
        assert_eq!(data(&buffer[..len]), expect(name));
    }
}

fn server_stats(dns: &Dns) -> Value {
    dns.stats()["upstreams"][0].clone()
}

#[test]
fn dns_over_tls_asks_many_questions_on_one_connection() {
    let server = FakeSecure::start(Speaks::Dot);
    let dns = serve(secure_config(json!({"servers": [format!("tls://127.0.0.1:{}", server.port)]})));
    // The first ones wait for the connection; the slow ones are answered
    // after those sent later.
    let names: Vec<String> = (0..10).map(|n| if n < 3 { format!("slow{n}.example{n}") } else { format!("n{n}.example{n}") }).collect();
    ask_all(&dns, &names);
    let more: Vec<String> = (0..30).map(|n| format!("m{n}.example{n}")).collect();
    ask_all(&dns, &more);
    assert_eq!(server.connections(), 1);
    assert_eq!(server.names().len(), 40);
    let stats = server_stats(&dns);
    assert_eq!((stats["server"].as_str().unwrap(), stats["answered"].as_u64(), stats["failed"].as_u64(), stats["error"].as_str()), (&*format!("tls://127.0.0.1:{}", server.port), Some(40), Some(0), Some("")));
    let found = dns.service.request(WAIT, |reply| Control::Lookup(question("lookup.example", TYPE_A), None, reply)).unwrap();
    assert_eq!((found.source, found.server.as_deref()), (Source::Upstream, stats["server"].as_str()));
    assert_eq!(dns.stats()["connections"], 1);
}

#[test]
fn dns_over_https_asks_over_http2() {
    let server = FakeSecure::start(Speaks::Http2);
    let dns = serve(secure_config(json!({"servers": [format!("https://localhost:{}/q/r?key=1", server.port)], "bootstrap": ["127.0.0.1:9"]})));
    // Nobody answers at the bootstrap address.
    assert_eq!(parse_response(&dns.ask(&a("x.example"))).unwrap().rcode(), RCODE_SERVFAIL);
    let error = server_stats(&dns)["error"].as_str().unwrap().to_string();
    assert!(error.contains("the address of localhost"), "{error}");

    let dns = serve(secure_config(json!({"servers": [format!("https://127.0.0.1:{}/q/r?key=1", server.port)]})));
    let names: Vec<String> = (0..40).map(|n| if n % 7 == 0 { format!("slow{n}.example{n}") } else { format!("n{n}.example{n}") }).collect();
    ask_all(&dns, &names);
    assert_eq!(server.connections(), 1);
    let requests = server.seen.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 40);
    let expected = format!("HTTP/2.0 GET 127.0.0.1:{} /q/r?key=1& application/dns-message no-cache", server.port);
    assert!(requests.iter().all(|request| *request == expected), "{requests:?}");
}

#[test]
fn dns_over_https_asks_over_http1_on_a_few_connections() {
    let server = FakeSecure::start(Speaks::Http1);
    let dns = serve(secure_config(json!({"servers": [format!("https://127.0.0.1:{}", server.port)]})));
    let names: Vec<String> = (0..20).map(|n| if n < 2 { format!("slow{n}.example{n}") } else { format!("n{n}.example{n}") }).collect();
    ask_all(&dns, &names);
    ask_all(&dns, &names.iter().map(|name| format!("x{name}")).collect::<Vec<_>>());
    assert!((2..=4).contains(&server.connections()), "{}", server.connections());
    let requests = server.seen.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 40);
    assert_eq!(requests[0], format!("HTTP/1.1 GET 127.0.0.1:{} /dns-query? application/dns-message no-cache", server.port));
}

#[test]
fn a_connection_the_server_closed_is_opened_again() {
    let server = FakeSecure::start(Speaks::Dot);
    server.seen.answers_each.store(1, Ordering::Release);
    let dns = serve(secure_config(json!({"servers": [format!("tls://127.0.0.1:{}", server.port)]})));
    for n in 0..5 {
        let name = format!("n{n}.example{n}");
        assert_eq!(data(&dns.ask(&a(&name))), expect(&name));
    }
    assert!(server.connections() >= 5, "{}", server.connections());
    // Questions on a connection that ends are asked for once more.
    let names: Vec<String> = (0..2).map(|n| format!("slow{n}.example{n}")).collect();
    ask_all(&dns, &names);
    assert_eq!(server_stats(&dns)["failed"], 0);
}

#[test]
fn a_server_given_by_name_is_looked_up_at_the_bootstrap_servers() {
    let server = FakeSecure::start(Speaks::Dot);
    let bootstrap = FakeUpstream::udp(|message, _| {
        let asked = parse_query(message).unwrap();
        // Its first address does not work.
        vec![if asked.qtype == TYPE_A { a_response(message, 300, &[[127, 0, 0, 1]]) } else { response(message, RCODE_NOERROR, 0, [&[], &[], &[]], false) }]
    });
    let dns = serve(secure_config(json!({"servers": [format!("tls://localhost:{}", server.port)], "bootstrap": [bootstrap.address.to_string()]})));
    ask_all(&dns, &["a.example1".to_string(), "b.example2".to_string()]);
    let asked = bootstrap.udp_queries();
    assert_eq!((asked.len(), wire::name_text(&asked[0], HEADER_LEN).as_deref()), (1, Some("localhost")));
    assert_eq!(server.names().len(), 2);
}

/// A proxy on the loopback: its port, and the names it was asked for.
fn proxy(socks: bool) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    std::thread::spawn(move || {
        while let Ok((mut client, _)) = listener.accept() {
            let target = if socks {
                let mut greeting = [0; 4];
                client.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting, [5, 2, 0, 2]);
                client.write_all(&[5, 2]).unwrap();
                let mut login = [0; 11];
                client.read_exact(&mut login).unwrap();
                assert_eq!(&login, b"\x01\x04user\x04pass");
                client.write_all(&[1, 0]).unwrap();
                let mut head = [0; 5];
                client.read_exact(&mut head).unwrap();
                assert_eq!(head[..4], [5, 1, 0, 3]);
                let mut rest = vec![0; head[4] as usize + 2];
                client.read_exact(&mut rest).unwrap();
                client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                let (name, port) = rest.split_at(rest.len() - 2);
                format!("{}:{}", String::from_utf8_lossy(name), u16::from_be_bytes([port[0], port[1]]))
            } else {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    client.read_exact(&mut byte).unwrap();
                    head.push(byte[0]);
                }
                client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                String::from_utf8(head).unwrap().split(' ').nth(1).unwrap().to_string()
            };
            log.lock().unwrap().push(target.clone());
            let server = StdTcpStream::connect(("127.0.0.1", target.rsplit_once(':').unwrap().1.parse::<u16>().unwrap())).unwrap();
            for (mut from, mut to) in [(client.try_clone().unwrap(), server.try_clone().unwrap()), (server, client)] {
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(std::net::Shutdown::Write);
                });
            }
        }
    });
    (port, asked)
}

#[test]
fn servers_over_tls_are_reached_through_proxies() {
    let server = FakeSecure::start(Speaks::Http2);
    for (socks, scheme) in [(false, "http"), (true, "socks5")] {
        let (port, asked) = proxy(socks);
        // The proxy looks the name up, so nobody is asked for it here.
        let config = secure_config(json!({
            "servers": [format!("https://localhost:{}", server.port)],
            "proxy": format!("{scheme}://127.0.0.1:{port}"), "proxy_username": "user", "proxy_password": "pass"
        }));
        assert_eq!(config.groups[0].upstream.bootstrap, []);
        let dns = serve(config);
        ask_all(&dns, &["a.example1".to_string(), "b.example2".to_string(), "slow.example3".to_string()]);
        assert_eq!(*asked.lock().unwrap(), [format!("localhost:{}", server.port)]);
    }
    // A proxy that is not there.
    let gone = StdTcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let dns = serve(secure_config(json!({"servers": [format!("https://localhost:{}", server.port)], "proxy": format!("http://127.0.0.1:{gone}")})));
    assert_eq!(parse_response(&dns.ask(&a("x.example"))).unwrap().rcode(), RCODE_SERVFAIL);
    assert_ne!(server_stats(&dns)["error"], "");
}

#[test]
fn a_server_that_cannot_prove_its_name_is_not_used() {
    let server = FakeSecure::start(Speaks::Dot);
    let plain = FakeUpstream::udp(|message, _| vec![a_response(message, 300, &[[192, 0, 2, 9]])]);
    let servers = json!({"servers": [format!("tls://127.0.0.1:{}", server.port), plain.address.to_string()], "strategy": "order", "timeout_ms": 5000});
    // Its CA is not trusted here: the next server is asked at once.
    let end = CHAIN.windows(25).position(|window| window == b"-----END CERTIFICATE-----").unwrap() + 25;
    let dns = serve(Config { test_root: CHAIN[..end].to_vec(), ..secure_config(servers) });
    let started = Instant::now();
    assert_eq!(data(&dns.ask(&a("a.example"))), ["192.0.2.9"]);
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(server_stats(&dns)["error"], "the server's certificate is not from a CA this host trusts");
    assert_eq!(server.names(), Vec::<String>::new());

    // A certificate for localhost and 127.0.0.1 does not do for another
    // name, however that is looked up.
    let bootstrap = FakeUpstream::udp(|message, _| vec![a_response(message, 300, &[[127, 0, 0, 1]])]);
    let dns = serve(secure_config(json!({"servers": [format!("tls://dns.example:{}", server.port)], "bootstrap": [bootstrap.address.to_string()]})));
    assert_eq!(parse_response(&dns.ask(&a("b.example"))).unwrap().rcode(), RCODE_SERVFAIL);
    assert_eq!(server_stats(&dns)["error"], "the server's certificate is for another name");
}

#[test]
fn changed_groups_end_their_connections() {
    let server = FakeSecure::start(Speaks::Http2);
    let group = |timeout: u64| secure_config(json!({"servers": [format!("https://127.0.0.1:{}", server.port)], "timeout_ms": timeout}));
    let dns = serve(group(500));
    ask_all(&dns, &["a.example1".to_string()]);
    let configure = |config: Config| dns.service.request(WAIT, |reply| Control::Configure(Box::new(config), reply)).unwrap();
    // The same servers keep theirs.
    configure(Config { local_ttl: 5, ..group(500) });
    ask_all(&dns, &["b.example2".to_string()]);
    assert_eq!((server.connections(), dns.stats()["connections"].as_u64()), (1, Some(1)));
    configure(group(600));
    assert_eq!(dns.stats()["connections"], 0);
    ask_all(&dns, &["c.example3".to_string()]);
    assert_eq!(server.connections(), 2);
    // The password of a proxy is part of the group, too.
    let proxied = |password: &str| Proxy { url: "http://127.0.0.1:1".into(), username: "u".into(), password: password.into() };
    assert_ne!(proxied("a"), proxied("b"));
}

/// A question per call, driven by hand with a clock that is ahead.
struct ByHand {
    poll: Poll,
    links: Links,
    events: Events,
    exchange: usize,
}

impl ByHand {
    fn new(config: &Config) -> ByHand {
        let poll = Poll::new().unwrap();
        let mut links = Links::default();
        links.configure(poll.registry(), config, |_| true);
        ByHand { poll, links, events: Events::with_capacity(16), exchange: 0 }
    }

    fn ask(&mut self, name: &str, now: Instant) -> usize {
        let mut message = Vec::new();
        wire::upstream_query(&mut message, 0, &question(name, TYPE_A), false, false);
        self.exchange += 1;
        self.links.ask(self.poll.registry(), (0, 0), self.exchange, &message, now).unwrap();
        self.exchange
    }

    /// Runs until something is done.
    fn run(&mut self, now: Instant) -> Vec<(usize, Result<Vec<String>, String>)> {
        self.run_for(now, WAIT)
    }

    /// Runs for a moment in which nothing is to be done.
    fn run_quiet(&mut self, now: Instant) {
        assert_eq!(self.run_for(now, Duration::from_millis(400)), []);
    }

    fn run_for(&mut self, now: Instant, wait: Duration) -> Vec<(usize, Result<Vec<String>, String>)> {
        let end = Instant::now() + wait;
        while self.links.done.is_empty() && Instant::now() < end {
            let again = std::mem::take(&mut self.links.again);
            self.poll.poll(&mut self.events, Some(Duration::from_millis(if again.is_empty() { 20 } else { 0 }))).unwrap();
            for token in again.into_iter().chain(self.events.iter().map(|event| event.token().0)) {
                match token % KINDS {
                    KIND_NAME => self.links.name_ready(self.poll.registry(), token, now),
                    _ => self.links.ready(self.poll.registry(), token, now),
                }
            }
        }
        std::mem::take(&mut self.links.done).into_iter().map(|(exchange, result)| (exchange, result.map(|message| data(&message)))).collect()
    }

    /// Runs the timers that are due at `now`.
    fn timers(&mut self, now: Instant) {
        for (at, link) in std::mem::take(&mut self.links.timers) {
            if at <= now {
                self.links.check(self.poll.registry(), link, now);
            } else {
                self.links.timers.push((at, link));
            }
        }
    }
}

#[test]
fn connections_that_stall_are_replaced_and_idle_ones_closed() {
    let server = FakeSecure::start(Speaks::Dot);
    let mut hand = ByHand::new(&secure_config(json!({"servers": [format!("tls://127.0.0.1:{}", server.port)]})));
    let start = Instant::now();
    let first = hand.ask("a.example1", start);
    assert_eq!(hand.run(start), [(first, Ok(expect("a.example1")))]);

    server.seen.silent.store(true, Ordering::Release);
    let (second, third) = (hand.ask("b.example2", start), hand.ask("c.example3", start));
    hand.run_quiet(start);
    // Nobody waits for one of the two any more.
    hand.links.forget(third);
    hand.timers(start + Duration::from_secs(4));
    hand.run_quiet(start);
    assert_eq!(server.connections(), 1);
    // Five seconds without a word: asked again on another connection.
    server.seen.silent.store(false, Ordering::Release);
    let later = start + Duration::from_secs(6);
    hand.timers(later);
    assert_eq!(hand.run(later), [(second, Ok(expect("b.example2")))]);
    assert_eq!((server.connections(), hand.links.len()), (2, 1));

    // And only once.
    server.seen.silent.store(true, Ordering::Release);
    let fourth = hand.ask("d.example4", later);
    hand.run_quiet(later);
    let again = later + Duration::from_secs(6);
    hand.timers(again);
    hand.run_quiet(again);
    let end = again + Duration::from_secs(6);
    hand.timers(end);
    assert_eq!(hand.run(end), [(fourth, Err("the server stopped answering".to_string()))]);
    assert_eq!((server.connections(), hand.links.len()), (3, 0));

    server.seen.silent.store(false, Ordering::Release);
    let fifth = hand.ask("e.example5", end);
    assert_eq!(hand.run(end), [(fifth, Ok(expect("e.example5")))]);
    hand.timers(end + Duration::from_secs(50));
    assert_eq!(hand.links.len(), 1);
    hand.timers(end + Duration::from_secs(61));
    assert_eq!(hand.links.len(), 0, "unused for a minute");
}

/// A server that sends pings from the handshake on for as long as they are
/// taken. It decrypts nothing of what comes back, and leaves it unread when
/// `deaf`.
fn pings(deaf: bool) -> u16 {
    let certs: Vec<_> = CertificateDer::pem_slice_iter(CHAIN).map(|cert| cert.unwrap()).collect();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap();
    let mut tls = builder.with_no_client_auth().with_single_cert(certs, PrivateKeyDer::from_pem_slice(KEY).unwrap()).unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut tls = rustls::ServerConnection::new(Arc::new(tls)).unwrap();
        while tls.is_handshaking() {
            tls.complete_io(&mut stream).unwrap();
        }
        if !deaf {
            let mut answers = stream.try_clone().unwrap();
            std::thread::spawn(move || std::io::copy(&mut answers, &mut std::io::sink()));
        }
        // Empty settings, then pings.
        tls.writer().write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap();
        let some = [&[0, 0, 8, 6, 0, 0, 0, 0, 0][..], &[7; 8]].concat().repeat(500);
        while tls.writer().write_all(&some).is_ok() {
            while tls.wants_write() {
                if tls.write_tls(&mut stream).is_err() {
                    return;
                }
            }
        }
    });
    port
}

#[test]
fn a_server_that_never_pauses_gets_its_turn_and_no_more() {
    for deaf in [true, false] {
        let mut hand = ByHand::new(&secure_config(json!({"servers": [format!("https://127.0.0.1:{}/dns-query", pings(deaf))]})));
        let start = Instant::now();
        hand.ask("a.example", start);
        let mut full = 0;
        while full < 20 {
            // No answer, and a turn that ends.
            assert_eq!(hand.run_for(start, Duration::from_millis(20)), []);
            let unsent = hand.links.unsent();
            // The last read may bring as much again as a read holds.
            assert!(unsent <= MAX_UNSENT + 32 * 1024, "{unsent} bytes wait");
            full += usize::from(if deaf { unsent > MAX_UNSENT } else { !hand.links.again.is_empty() });
            assert!(start.elapsed() < 2 * WAIT, "{unsent} bytes wait");
        }
        assert_eq!(hand.links.len(), 1);
    }
}

/// A name server's wrong answer is not believed for as long as it says.
#[test]
fn an_address_that_does_not_work_is_asked_for_again() {
    let server = FakeSecure::start(Speaks::Dot);
    // No connection goes to the broadcast address.
    let bootstrap = FakeUpstream::udp(|query, before| match parse_query(query).unwrap().qtype {
        TYPE_A => vec![a_response(query, 86_400, &[if before < 2 { [255, 255, 255, 255] } else { [127, 0, 0, 1] }])],
        _ => vec![response(query, RCODE_NOERROR, 0, [&[], &[], &[]], false)],
    });
    let config = secure_config(json!({"servers": [format!("tls://localhost:{}", server.port)], "bootstrap": [bootstrap.address.to_string()]}));
    let mut hand = ByHand::new(&config);
    let now = Instant::now();
    let first = hand.ask("a.example", now);
    let failed = hand.run(now);
    assert!(matches!(&failed[..], [(exchange, Err(_))] if *exchange == first), "{failed:?}");
    let later = now + Duration::from_millis(300);
    let second = hand.ask("a.example1", later);
    assert_eq!(hand.run(later), [(second, Ok(expect("a.example1")))]);
}

#[test]
fn setups_end_and_failed_servers_rest() {
    // Accepts connections and says nothing.
    let silent = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let mut hand = ByHand::new(&secure_config(json!({"servers": [format!("tls://127.0.0.1:{}", silent.local_addr().unwrap().port())]})));
    let start = Instant::now();
    let first = hand.ask("a.example", start);
    let second = hand.ask("b.example", start);
    hand.run_quiet(start);
    assert_eq!(hand.links.len(), 1, "both wait for one connection");
    let late = start + Duration::from_secs(3);
    hand.timers(late);
    let error = "no TLS handshake in time".to_string();
    assert_eq!(hand.run(late), [(first, Err(error.clone())), (second, Err(error.clone()))]);
    // For a moment it is not tried again.
    let mut message = Vec::new();
    wire::upstream_query(&mut message, 0, &question("c.example", TYPE_A), false, false);
    assert_eq!(hand.links.ask(hand.poll.registry(), (0, 0), 9, &message, late + Duration::from_millis(100)), Err(error));
    assert_eq!(hand.links.ask(hand.poll.registry(), (0, 0), 9, &message, late + Duration::from_millis(300)), Ok(()));
}
