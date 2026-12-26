//! Connections to upstream servers over TLS: DNS over TLS (RFC 7858) and
//! DNS over HTTPS (RFC 8484, [`crate::doh`]).
//!
//! Unlike a UDP socket a connection is worth keeping: it is set up in
//! several round trips, and one carries many questions at once. Every server
//! has at most [`MAX_LINKS`] of them, opened when a question needs one and
//! closed after [`IDLE`] without any. Everything runs on the service thread
//! and nothing blocks: the server tells which socket or timer is due, and
//! takes what became of its questions from [`Links::done`].
//!
//! A server given by name is looked up by asking the group's bootstrap
//! servers, over the group's interface; behind a proxy, the proxy does it.

use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mio::net::{TcpStream, UdpSocket};
use mio::{Interest, Registry, Token};
use rustls::client::Resumption;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};

use crate::cache::{Answer, TtlLimits};
use crate::config::{Config, SecureServer, Server};
use crate::doh::{self, Http1, Http2, Reply};
use crate::server::{connect_tcp, open_udp_exchange, Ids, KINDS, KIND_LINK, KIND_NAME};
use crate::tunnel::{Tunnel, Via};
use crate::wire;

/// Connections to one server, and to all.
const MAX_LINKS: usize = 4;
const MAX_ALL_LINKS: usize = 64;
/// Questions under way on one connection that takes many.
const MAX_REQUESTS: usize = 64;
/// How long a name may take to look up; the question is repeated once.
const LOOKUP: Duration = Duration::from_millis(2500);
const LOOKUP_REPEAT: Duration = Duration::from_millis(800);
/// How long one address gets to be connected to, up to the end of the TLS
/// handshake.
const SETUP: Duration = Duration::from_millis(2500);
/// Sent and not acknowledged for this long: the kernel ends the connection
/// (Linux). The network changed, or the server forgot it.
#[cfg(any(target_os = "linux", target_os = "android"))]
const UNACKNOWLEDGED: Duration = Duration::from_millis(2000);
/// Nothing heard for this long with a question open: the connection is
/// taken for dead. Longer than a server needs for a name that is slow to
/// resolve.
const STALL: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(60);
/// After a failed setup the server is left alone for a moment, which doubles
/// with every further one.
const FIRST_REST: Duration = Duration::from_millis(250);
const LONGEST_REST: Duration = Duration::from_secs(4);
/// Nothing more is read from a server that has this much yet to take: what
/// it says may want answers (settings, pings), and it could go on forever.
/// Far more than the questions on one connection.
pub(crate) const MAX_UNSENT: usize = 64 * 1024;
/// Reads (of some 4 KiB) from one connection before the others get their
/// turn.
const LINK_BATCH: usize = 16;
/// How long the address of a server is kept; past that it is still used when
/// nobody answers.
const NAME_TTL: TtlLimits = TtlLimits { min_ttl: 60, max_ttl: 86_400, negative_max_ttl: 60 };

/// Where the system keeps the certificates it trusts.
const ROOT_FILES: [&str; 6] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// A server's place: its group and its index there.
type Place = (usize, usize);
/// A server's name, looked up for a group, as A (false) or AAAA records.
type NameKey = (usize, String, bool);

/// What the links need to know of a server.
struct Target {
    server: Arc<SecureServer>,
    name: ServerName<'static>,
    interface: String,
    bootstrap: Vec<SocketAddr>,
    /// The proxy, and its name or address and port.
    via: Option<(Via, String, u16)>,
    /// It speaks HTTP/1.1 only, so a connection takes one question at a
    /// time.
    single: bool,
    failures: u32,
    rest_until: Option<Instant>,
    error: String,
}

impl Target {
    /// Who is connected to: the server or its proxy.
    fn peer(&self) -> (&str, u16) {
        match &self.via {
            Some((_, host, port)) => (host, *port),
            None => (&self.server.host, self.server.port),
        }
    }
}

struct Request {
    /// The exchange that waits for it; None once nobody does.
    exchange: Option<usize>,
    /// Its ID on the connection, or its stream.
    key: u32,
    /// The question, with the ID 0.
    message: Vec<u8>,
    sent: Instant,
    /// It was sent before, on a connection that ended.
    again: bool,
}

enum Stage {
    Lookup { repeated: bool },
    Connecting,
    Tunnel(Tunnel),
    Handshake,
    Open,
}

enum Protocol {
    /// Not agreed on yet.
    Unknown,
    Tls(Vec<u8>),
    Http2(Http2),
    Http1(Http1),
}

struct Link {
    place: Place,
    stage: Stage,
    stream: Option<TcpStream>,
    tls: Option<Box<ClientConnection>>,
    protocol: Protocol,
    /// What the proxy still has to be sent.
    output: Vec<u8>,
    /// Addresses not tried yet, and whether the AAAA records were asked for.
    addresses: VecDeque<SocketAddr>,
    asked_v6: bool,
    /// Questions sent, and those that wait for their turn.
    requests: Vec<Request>,
    waiting: VecDeque<Request>,
    /// When the stage began.
    since: Instant,
    heard: Instant,
    /// When a question last came or was answered.
    used: Instant,
    armed: Option<Instant>,
    /// Its last turn ended before everything the server sent was read.
    unread: bool,
    /// Why the last address did not work.
    error: String,
}

/// A name being looked up at one bootstrap server.
struct Ask {
    key: NameKey,
    socket: UdpSocket,
    id: u16,
    question: Vec<u8>,
}

struct Known {
    addresses: Vec<IpAddr>,
    until: Instant,
}

struct Tls {
    dot: Arc<ClientConfig>,
    doh: Arc<ClientConfig>,
}

#[derive(Default)]
pub struct Links {
    targets: HashMap<Place, Target>,
    links: HashMap<usize, Link>,
    asks: HashMap<usize, Ask>,
    known: HashMap<NameKey, Known>,
    tls: Option<Tls>,
    ids: Ids,
    last_token: usize,
    /// Requests whose connection ended or turned out to take only one.
    moved: Vec<(Place, Request)>,
    /// What became of questions: the exchange, and the answer (its ID is 0)
    /// or what went wrong.
    pub done: Vec<(usize, Result<Vec<u8>, String>)>,
    /// When which link has to be looked at; the server sets the timers.
    pub timers: Vec<(Instant, usize)>,
    /// Links with something left to read after their turn. Their sockets do
    /// not say so again.
    pub again: Vec<usize>,
    #[cfg(test)]
    test_root: Vec<u8>,
}

impl Link {
    /// How many questions it takes at once; one that is not up yet is
    /// expected to turn out like the last one.
    fn capacity(&self, single: bool) -> usize {
        match &self.protocol {
            Protocol::Unknown if single => 1,
            Protocol::Unknown | Protocol::Tls(_) => MAX_REQUESTS,
            Protocol::Http2(http) => http.limit().clamp(1, MAX_REQUESTS),
            Protocol::Http1(_) => 1,
        }
    }

    fn load(&self) -> usize {
        self.requests.len() + self.waiting.len()
    }

    /// Takes no further questions.
    fn closing(&self) -> bool {
        match &self.protocol {
            Protocol::Http2(http) => http.closing(),
            Protocol::Http1(http) => http.closing(),
            _ => false,
        }
    }

    /// When [`Links::check`] has something to do, unless something happens
    /// before.
    fn due(&self) -> Instant {
        match &self.stage {
            Stage::Lookup { repeated: false } => self.since + LOOKUP_REPEAT,
            Stage::Lookup { repeated: true } => self.since + LOOKUP,
            Stage::Connecting | Stage::Tunnel(_) | Stage::Handshake => self.since + SETUP,
            Stage::Open => match self.requests.iter().map(|request| request.sent).min() {
                Some(sent) => sent.max(self.heard) + STALL,
                None => self.used + IDLE,
            },
        }
    }

    fn disconnect(&mut self, registry: &Registry) {
        if let Some(mut stream) = self.stream.take() {
            let _ = registry.deregister(&mut stream);
        }
        self.tls = None;
        self.protocol = Protocol::Unknown;
        self.output.clear();
    }
}

fn add_roots(roots: &mut RootCertStore, pem: &[u8]) {
    roots.add_parsable_certificates(CertificateDer::pem_slice_iter(pem).filter_map(Result::ok));
}

fn system_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let named = std::env::var("SSL_CERT_FILE").ok().filter(|file| !file.is_empty());
    let files: Vec<&str> = named.as_deref().map_or_else(|| ROOT_FILES.to_vec(), |file| vec![file]);
    if let Some(bundle) = files.into_iter().find_map(|file| std::fs::read(file).ok()) {
        add_roots(&mut roots, &bundle);
    }
    if roots.is_empty() {
        for entry in std::fs::read_dir("/etc/ssl/certs").into_iter().flatten().flatten() {
            if let Ok(certificate) = std::fs::read(entry.path()) {
                add_roots(&mut roots, &certificate);
            }
        }
    }
    roots
}

impl Tls {
    fn new(roots: RootCertStore) -> Result<Tls, String> {
        if roots.is_empty() {
            return Err("this host has no CA certificates to check the server with: install ca-certificates".to_string());
        }
        let roots = Arc::new(roots);
        let config = |protocols: &[&[u8]]| -> Result<Arc<ClientConfig>, String> {
            let mut config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|err| err.to_string())?
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            config.alpn_protocols = protocols.iter().map(|protocol| protocol.to_vec()).collect();
            config.resumption = Resumption::in_memory_sessions(32);
            Ok(Arc::new(config))
        };
        Ok(Tls { dot: config(&[b"dot"])?, doh: config(&[b"h2", b"http/1.1"])? })
    }
}

impl Links {
    /// Takes on the servers of `config`. The connections of groups that
    /// `changed` end; the server has ended their queries.
    pub fn configure(&mut self, registry: &Registry, config: &Config, changed: impl Fn(usize) -> bool) {
        let links: Vec<usize> = self.links.iter().filter(|(_, link)| changed(link.place.0)).map(|(token, _)| *token).collect();
        for token in links {
            if let Some(mut link) = self.links.remove(&token) {
                link.disconnect(registry);
            }
        }
        let asks: Vec<usize> = self.asks.iter().filter(|(_, ask)| changed(ask.key.0)).map(|(token, _)| *token).collect();
        for token in asks {
            self.close_ask(registry, token);
        }
        self.known.retain(|key, _| !changed(key.0));
        self.targets.retain(|place, _| !changed(place.0));
        for (group, upstream) in config.groups.iter().map(|group| &group.upstream).enumerate().filter(|(group, _)| changed(*group)) {
            let via = upstream.proxy.as_ref().and_then(|proxy| {
                let (host, port) = proxy.host()?;
                Some((Via { socks: proxy.socks(), username: proxy.username.clone(), password: proxy.password.clone() }, host, port))
            });
            for (index, server) in upstream.servers.iter().enumerate() {
                let Server::Secure(server) = server else { continue };
                let Ok(name) = ServerName::try_from(server.host.clone()) else { continue };
                let target = Target {
                    server: server.clone(),
                    name,
                    interface: upstream.interface.clone(),
                    bootstrap: upstream.bootstrap.clone(),
                    via: via.clone(),
                    single: false,
                    failures: 0,
                    rest_until: None,
                    error: String::new(),
                };
                self.targets.insert((group, index), target);
            }
        }
        if self.targets.is_empty() {
            // The certificates take some 100 KiB.
            self.tls = None;
        }
        #[cfg(test)]
        self.test_root.clone_from(&config.test_root);
    }

    /// What waits for the servers to take it.
    #[cfg(test)]
    pub fn unsent(&mut self) -> usize {
        let states = self.links.values_mut().filter_map(|link| link.tls.as_mut());
        states.map(|tls| tls.process_new_packets().map_or(0, |state| state.tls_bytes_to_write())).sum()
    }

    pub fn len(&self) -> usize {
        self.links.len()
    }

    fn tls_config(&mut self, https: bool) -> Result<Arc<ClientConfig>, String> {
        let tls = match &self.tls {
            Some(tls) => tls,
            None => {
                #[cfg_attr(not(test), allow(unused_mut))]
                let mut roots = system_roots();
                #[cfg(test)]
                add_roots(&mut roots, &self.test_root);
                self.tls.insert(Tls::new(roots)?)
            }
        };
        Ok(if https { tls.doh.clone() } else { tls.dot.clone() })
    }

    /// Puts a question (with the ID 0) to the server at `place`. What comes
    /// of it is in `done` later, under `exchange`.
    pub fn ask(&mut self, registry: &Registry, place: Place, exchange: usize, message: &[u8], now: Instant) -> Result<(), String> {
        let request = Request { exchange: Some(exchange), key: 0, message: message.to_vec(), sent: now, again: false };
        let placed = self.place(registry, place, request, now);
        self.settle(registry, now);
        placed.map_err(|(error, _)| error)
    }

    /// Nobody waits for `exchange` any more. What was sent keeps its place
    /// on the connection until the answer comes.
    pub fn forget(&mut self, exchange: usize) {
        for link in self.links.values_mut() {
            link.waiting.retain(|request| request.exchange != Some(exchange));
            for request in &mut link.requests {
                if request.exchange == Some(exchange) {
                    request.exchange = None;
                }
            }
        }
        self.done.retain(|(done, _)| *done != exchange);
    }

    /// Finds a connection for a request or opens one.
    fn place(&mut self, registry: &Registry, place: Place, request: Request, now: Instant) -> Result<(), (String, Request)> {
        let Some(target) = self.targets.get(&place) else {
            return Err(("no such server".to_string(), request));
        };
        let open = self.links.iter().filter(|(_, link)| link.place == place).count();
        let usable = || self.links.iter().filter(|(_, link)| link.place == place && !link.closing());
        // Of those that take more the busiest, so that the others can end.
        let room = usable().filter(|(_, link)| link.load() < link.capacity(target.single)).max_by_key(|(_, link)| link.load());
        let found = match room {
            None if open < MAX_LINKS && self.links.len() < MAX_ALL_LINKS => {
                if open == 0 && target.rest_until.is_some_and(|until| now < until) {
                    return Err((target.error.clone(), request));
                }
                return self.open(registry, place, request, now);
            }
            None => usable().min_by_key(|(_, link)| link.load()),
            room => room,
        };
        let Some(token) = found.map(|(token, _)| *token) else {
            return Err(("too many connections".to_string(), request));
        };
        if let Some(link) = self.links.get_mut(&token) {
            link.waiting.push_back(request);
            link.used = now;
        }
        self.advance(registry, token, now);
        Ok(())
    }

    fn open(&mut self, registry: &Registry, place: Place, request: Request, now: Instant) -> Result<(), (String, Request)> {
        self.last_token += 1;
        let token = (self.last_token * KINDS) | KIND_LINK;
        let mut link = Link {
            place,
            stage: Stage::Lookup { repeated: false },
            stream: None,
            tls: None,
            protocol: Protocol::Unknown,
            output: Vec::new(),
            addresses: VecDeque::new(),
            asked_v6: false,
            requests: Vec::new(),
            waiting: VecDeque::new(),
            since: now,
            heard: now,
            used: now,
            armed: None,
            unread: false,
            error: String::new(),
        };
        if let Err(error) = self.look_up(registry, token, &mut link, false, now) {
            self.setup_failed(place, &error, now);
            return Err((error, request));
        }
        link.waiting.push_back(request);
        self.keep(token, link);
        Ok(())
    }

    fn keep(&mut self, token: usize, mut link: Link) {
        let due = link.due();
        if link.armed.is_none_or(|armed| due < armed) {
            link.armed = Some(due);
            self.timers.push((due, token));
        }
        self.links.insert(token, link);
    }

    fn setup_failed(&mut self, place: Place, error: &str, now: Instant) {
        let Some(target) = self.targets.get_mut(&place) else { return };
        target.failures += 1;
        target.rest_until = Some(now + FIRST_REST.saturating_mul(1 << (target.failures - 1).min(8)).min(LONGEST_REST));
        target.error = error.to_string();
        // Its addresses may be wrong, whatever their TTL says: the next
        // setup asks for them again.
        for v6 in [false, true] {
            if let Some(known) = self.known.get_mut(&(place.0, target.peer().0.to_string(), v6)) {
                known.until = known.until.min(now);
            }
        }
    }

    // ---- names ------------------------------------------------------

    /// Finds the addresses to connect to. When they are known the next step
    /// is taken here, otherwise when the answer comes.
    fn look_up(&mut self, registry: &Registry, link_token: usize, link: &mut Link, v6: bool, now: Instant) -> Result<(), String> {
        let target = self.targets.get(&link.place).ok_or("no such server")?;
        let (host, port) = target.peer();
        link.asked_v6 = v6;
        if let Ok(ip) = host.parse::<IpAddr>() {
            link.addresses.push_back(SocketAddr::new(ip, port));
            // There is nothing else to try afterwards.
            link.asked_v6 = true;
            return self.connect_next(registry, link_token, link, now);
        }
        let key: NameKey = (link.place.0, host.to_string(), v6);
        link.stage = Stage::Lookup { repeated: false };
        link.since = now;
        if let Some(addresses) = self.known.get(&key).filter(|known| now < known.until).map(|known| known.addresses.clone()) {
            return self.found(registry, link_token, link, &addresses, now);
        }
        if self.asks.values().any(|ask| ask.key == key) {
            return Ok(());
        }
        let (bootstrap, interface) = (target.bootstrap.clone(), target.interface.clone());
        let mut question = wire::name_from_text(&key.1).ok_or("not a host name")?;
        question.extend_from_slice(&if v6 { wire::TYPE_AAAA } else { wire::TYPE_A }.to_be_bytes());
        question.extend_from_slice(&wire::CLASS_IN.to_be_bytes());
        let mut error = format!("nobody to ask for the address of {}", key.1);
        let mut message = Vec::new();
        for server in bootstrap {
            let id = self.ids.next();
            self.last_token += 1;
            let token = (self.last_token * KINDS) | KIND_NAME;
            wire::upstream_query(&mut message, id, &question, false, false);
            match open_udp_exchange(registry, token, server, &interface, &message) {
                Ok(socket) => {
                    self.asks.insert(token, Ask { key: key.clone(), socket, id, question: question.clone() });
                }
                Err(err) => error = format!("asking {server} for the address of {}: {err}", key.1),
            }
        }
        if self.asks.values().any(|ask| ask.key == key) {
            return Ok(());
        }
        self.unanswered(registry, link_token, link, &key, error, now)
    }

    /// Nobody told the address: one known from before may still be right.
    fn unanswered(&mut self, registry: &Registry, token: usize, link: &mut Link, key: &NameKey, error: String, now: Instant) -> Result<(), String> {
        match self.known.get(key).map(|known| known.addresses.clone()).filter(|addresses| !addresses.is_empty()) {
            Some(addresses) => self.found(registry, token, link, &addresses, now),
            None if link.error.is_empty() => Err(error),
            None => Err(link.error.clone()),
        }
    }

    fn found(&mut self, registry: &Registry, token: usize, link: &mut Link, addresses: &[IpAddr], now: Instant) -> Result<(), String> {
        let port = self.targets.get(&link.place).map_or(0, |target| target.peer().1);
        link.addresses = addresses.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
        self.connect_next(registry, token, link, now)
    }

    /// The socket of a lookup has something to read.
    pub fn name_ready(&mut self, registry: &Registry, token: usize, now: Instant) {
        let Some(ask) = self.asks.get(&token) else { return };
        let mut buffer = [0u8; 4096];
        let answer = loop {
            match ask.socket.recv(&mut buffer) {
                Ok(len) => {
                    let message = &buffer[..len];
                    let Some(response) = wire::parse_response(message) else { continue };
                    if response.id != ask.id || !wire::same_question(&message[wire::HEADER_LEN..response.question_end], &ask.question) {
                        continue;
                    }
                    let usable = matches!(response.rcode(), wire::RCODE_NOERROR | wire::RCODE_NXDOMAIN) && response.flags & wire::FLAG_TC == 0;
                    let ttl = Answer::from_response(message, &response, &NAME_TTL).ttl().max(NAME_TTL.min_ttl);
                    break usable.then(|| (wire::addresses(message, &response), Duration::from_secs(ttl as u64)));
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => return,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break None,
            }
        };
        let key = ask.key.clone();
        self.close_ask(registry, token);
        match &answer {
            Some((addresses, ttl)) => {
                self.close_asks(registry, &key);
                // The last good addresses outlive an empty answer.
                if !addresses.is_empty() || !self.known.contains_key(&key) {
                    self.known.insert(key.clone(), Known { addresses: addresses.clone(), until: now + *ttl });
                }
            }
            None if self.asks.values().any(|ask| ask.key == key) => return,
            None => {}
        }
        for token in self.looking_for(&key) {
            let Some(mut link) = self.links.remove(&token) else { continue };
            let result = match &answer {
                Some((addresses, _)) => self.found(registry, token, &mut link, addresses, now),
                None => self.unanswered(registry, token, &mut link, &key, format!("no bootstrap server knows the address of {}", key.1), now),
            };
            self.after(registry, token, link, result, now);
        }
        self.settle(registry, now);
    }

    /// The links that wait for a name.
    fn looking_for(&self, key: &NameKey) -> Vec<usize> {
        let waits = |link: &Link| {
            let (group, host, v6) = key;
            matches!(link.stage, Stage::Lookup { .. }) && (link.place.0, link.asked_v6) == (*group, *v6) && self.targets.get(&link.place).is_some_and(|target| target.peer().0 == host)
        };
        self.links.iter().filter(|(_, link)| waits(link)).map(|(token, _)| *token).collect()
    }

    fn close_ask(&mut self, registry: &Registry, token: usize) {
        if let Some(mut ask) = self.asks.remove(&token) {
            let _ = registry.deregister(&mut ask.socket);
        }
    }

    fn close_asks(&mut self, registry: &Registry, key: &NameKey) {
        let tokens: Vec<usize> = self.asks.iter().filter(|(_, ask)| ask.key == *key).map(|(token, _)| *token).collect();
        for token in tokens {
            self.close_ask(registry, token);
        }
    }

    // ---- setup ------------------------------------------------------

    /// Connects to the next address; without one, to those of the AAAA
    /// records; without any, fails with what went wrong last.
    fn connect_next(&mut self, registry: &Registry, token: usize, link: &mut Link, now: Instant) -> Result<(), String> {
        link.disconnect(registry);
        let interface = self.targets.get(&link.place).map(|target| target.interface.clone()).unwrap_or_default();
        while let Some(address) = link.addresses.pop_front() {
            let connected = connect_tcp(address, &interface).and_then(|mut stream| {
                let _ = stream.set_nodelay(true);
                #[cfg(any(target_os = "linux", target_os = "android"))]
                let _ = socket2::SockRef::from(&stream).set_tcp_user_timeout(Some(UNACKNOWLEDGED));
                registry.register(&mut stream, Token(token), Interest::READABLE | Interest::WRITABLE)?;
                Ok(stream)
            });
            match connected {
                Ok(stream) => {
                    link.stream = Some(stream);
                    link.stage = Stage::Connecting;
                    link.since = now;
                    return Ok(());
                }
                Err(err) => link.error = format!("{address}: {err}"),
            }
        }
        if !link.asked_v6 {
            return self.look_up(registry, token, link, true, now);
        }
        Err(if link.error.is_empty() { "the server's name has no address".to_string() } else { link.error.clone() })
    }

    fn start_tls(&mut self, link: &mut Link) -> Result<(), String> {
        let target = self.targets.get(&link.place).ok_or("no such server")?;
        let (name, https) = (target.name.clone(), target.server.path.is_some());
        let mut tls = ClientConnection::new(self.tls_config(https)?, name).map_err(|err| err.to_string())?;
        // What waits to be sent is bounded by the number of questions and by
        // MAX_UNSENT.
        tls.set_buffer_limit(None);
        link.tls = Some(Box::new(tls));
        link.stage = Stage::Handshake;
        Ok(())
    }

    // ---- traffic ----------------------------------------------------

    /// The socket of a link is ready.
    pub fn ready(&mut self, registry: &Registry, token: usize, now: Instant) {
        self.advance(registry, token, now);
        self.settle(registry, now);
    }

    fn advance(&mut self, registry: &Registry, token: usize, now: Instant) {
        if let Some(mut link) = self.links.remove(&token) {
            link.unread = false;
            let result = self.drive(&mut link, now);
            if link.unread {
                self.again.push(token);
            }
            self.after(registry, token, link, result, now);
        }
    }

    /// Keeps a link that goes on, and ends one that does not.
    fn after(&mut self, registry: &Registry, token: usize, mut link: Link, mut result: Result<(), String>, now: Instant) {
        loop {
            let Err(error) = result else {
                if link.closing() {
                    let place = link.place;
                    self.moved.extend(link.waiting.drain(..).map(|request| (place, request)));
                    if link.requests.is_empty() {
                        link.disconnect(registry);
                        return;
                    }
                }
                return self.keep(token, link);
            };
            if matches!(link.stage, Stage::Open) {
                // It worked before: whoever still waits is asked for again
                // on another connection, once.
                for mut request in link.requests.drain(..).chain(link.waiting.drain(..)) {
                    let Some(exchange) = request.exchange else { continue };
                    if request.again {
                        self.done.push((exchange, Err(error.clone())));
                    } else {
                        request.again = true;
                        self.moved.push((link.place, request));
                    }
                }
                return link.disconnect(registry);
            }
            if matches!(link.stage, Stage::Lookup { .. }) || (link.addresses.is_empty() && link.asked_v6) {
                self.setup_failed(link.place, &error, now);
                self.done.extend(link.waiting.drain(..).filter_map(|request| request.exchange).map(|exchange| (exchange, Err(error.clone()))));
                return link.disconnect(registry);
            }
            link.error = error;
            result = self.connect_next(registry, token, &mut link, now);
        }
    }

    /// Finds connections for the requests that lost theirs.
    fn settle(&mut self, registry: &Registry, now: Instant) {
        while let Some((place, request)) = self.moved.pop() {
            if let Err((error, request)) = self.place(registry, place, request, now) {
                self.done.extend(request.exchange.map(|exchange| (exchange, Err(error))));
            }
        }
    }

    fn drive(&mut self, link: &mut Link, now: Instant) -> Result<(), String> {
        loop {
            match link.stage {
                Stage::Lookup { .. } => return Ok(()),
                Stage::Connecting => {
                    let Some(stream) = &link.stream else { return Ok(()) };
                    if let Some(err) = stream.take_error().map_err(|err| err.to_string())? {
                        return Err(err.to_string());
                    }
                    match stream.peer_addr() {
                        Ok(_) => {}
                        Err(err) if err.kind() == ErrorKind::NotConnected => return Ok(()),
                        Err(err) => return Err(err.to_string()),
                    }
                    let target = self.targets.get(&link.place).ok_or("no such server")?;
                    match &target.via {
                        Some((via, _, _)) => link.stage = Stage::Tunnel(Tunnel::start(via, &target.server.host, target.server.port, &mut link.output)),
                        None => self.start_tls(link)?,
                    }
                }
                Stage::Tunnel(_) => {
                    if !drive_tunnel(link)? {
                        return Ok(());
                    }
                    self.start_tls(link)?;
                }
                Stage::Handshake | Stage::Open => return self.drive_tls(link, now),
            }
        }
    }

    fn drive_tls(&mut self, link: &mut Link, now: Instant) -> Result<(), String> {
        let mut plain = Vec::new();
        for turn in 0.. {
            if matches!(link.stage, Stage::Open) {
                self.send_waiting(link, now)?;
            }
            let (Some(stream), Some(tls)) = (&mut link.stream, &mut link.tls) else { return Ok(()) };
            while tls.wants_write() {
                match tls.write_tls(stream) {
                    Ok(_) => {}
                    Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == ErrorKind::Interrupted => {}
                    Err(err) => return Err(err.to_string()),
                }
            }
            // The socket says when it takes more.
            if tls.wants_write() && tls.process_new_packets().map_err(|err| tls_error(&err))?.tls_bytes_to_write() > MAX_UNSENT {
                return Ok(());
            }
            if turn == LINK_BATCH {
                link.unread = true;
                return Ok(());
            }
            let ended = match tls.read_tls(stream) {
                Ok(len) => len == 0,
                Err(err) if err.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(err.to_string()),
            };
            let state = match tls.process_new_packets() {
                Ok(state) => state,
                Err(err) => {
                    // Tell the server why, if it still listens.
                    let _ = tls.write_tls(stream);
                    return Err(tls_error(&err));
                }
            };
            plain.resize(state.plaintext_bytes_to_read(), 0);
            if !plain.is_empty() {
                tls.reader().read_exact(&mut plain).map_err(|err| err.to_string())?;
            }
            link.heard = now;
            if matches!(link.stage, Stage::Handshake) && !tls.is_handshaking() {
                let http2 = tls.alpn_protocol() == Some(b"h2");
                self.opened(link, http2, now);
            }
            let closed = ended || state.peer_has_closed();
            if !plain.is_empty() || closed {
                self.receive(link, &plain, closed, now)?;
            }
            if closed {
                return Err("the server closed the connection".to_string());
            }
        }
        Ok(())
    }

    fn opened(&mut self, link: &mut Link, http2: bool, now: Instant) {
        link.stage = Stage::Open;
        link.used = now;
        let Some(target) = self.targets.get_mut(&link.place) else { return };
        target.failures = 0;
        target.rest_until = None;
        link.protocol = match (&target.server.path, http2) {
            (None, _) => Protocol::Tls(Vec::new()),
            (Some(_), true) => {
                let mut begin = Vec::new();
                let http = Http2::new(&mut begin);
                if let Some(tls) = &mut link.tls {
                    let _ = tls.writer().write_all(&begin);
                }
                Protocol::Http2(http)
            }
            (Some(_), false) => {
                target.single = true;
                // The others would wait for each other here.
                let place = link.place;
                self.moved.extend(link.waiting.drain(1.min(link.waiting.len())..).map(|request| (place, request)));
                Protocol::Http1(Http1::default())
            }
        };
    }

    /// Sends the questions that wait, as many as the server takes.
    fn send_waiting(&mut self, link: &mut Link, now: Instant) -> Result<(), String> {
        let Some(server) = self.targets.get(&link.place).map(|target| target.server.clone()) else { return Ok(()) };
        let target = |message: &[u8]| doh::target(server.path.as_deref().unwrap_or("/"), message);
        while !link.closing() && link.requests.len() < link.capacity(false) {
            let Some(mut request) = link.waiting.pop_front() else { break };
            let mut out = Vec::new();
            match &mut link.protocol {
                Protocol::Unknown => return Ok(()),
                Protocol::Tls(_) => {
                    // An ID that is not in use on this connection; there are
                    // far more than questions.
                    let id = loop {
                        let id = self.ids.next();
                        if !link.requests.iter().any(|sent| sent.key == id as u32) {
                            break id;
                        }
                    };
                    request.key = id as u32;
                    out.extend_from_slice(&(request.message.len() as u16).to_be_bytes());
                    out.extend_from_slice(&id.to_be_bytes());
                    out.extend_from_slice(&request.message[2..]);
                }
                Protocol::Http2(http) => request.key = http.request(&authority(&server), &target(&request.message), &mut out),
                Protocol::Http1(_) => Http1::request(&authority(&server), &target(&request.message), &mut out),
            }
            if let Some(tls) = &mut link.tls {
                tls.writer().write_all(&out).map_err(|err| err.to_string())?;
            }
            request.sent = now;
            link.used = now;
            link.requests.push(request);
        }
        Ok(())
    }

    /// Takes what the server said.
    fn receive(&mut self, link: &mut Link, bytes: &[u8], ended: bool, now: Instant) -> Result<(), String> {
        let mut replies: Vec<(u32, Reply)> = Vec::new();
        let mut result = Ok(());
        match &mut link.protocol {
            Protocol::Unknown => {}
            Protocol::Tls(input) => {
                input.extend_from_slice(bytes);
                let mut at = 0;
                while let Some(header) = input.get(at..at + 2) {
                    let end = at + 2 + u16::from_be_bytes([header[0], header[1]]) as usize;
                    let Some(message) = input.get(at + 2..end) else { break };
                    at = end;
                    if message.len() >= wire::HEADER_LEN {
                        let id = u16::from_be_bytes([message[0], message[1]]) as u32;
                        let mut message = message.to_vec();
                        message[..2].fill(0);
                        replies.push((id, Reply::Message(message)));
                    }
                }
                input.drain(..at);
            }
            Protocol::Http2(http) => {
                let mut out = Vec::new();
                result = http.feed(bytes, &mut out, &mut replies);
                if let Some(tls) = link.tls.as_mut().filter(|_| !out.is_empty()) {
                    let _ = tls.writer().write_all(&out);
                }
            }
            Protocol::Http1(http) => match http.feed(bytes, ended) {
                Ok(reply) => replies.extend(reply.map(|reply| (0, reply))),
                Err(error) => result = Err(error),
            },
        }
        for (key, reply) in replies {
            let Some(at) = link.requests.iter().position(|request| request.key == key) else { continue };
            let mut request = link.requests.swap_remove(at);
            link.used = now;
            let Some(exchange) = request.exchange else { continue };
            match reply {
                Reply::Message(message) => self.done.push((exchange, Ok(message))),
                Reply::Refused if !request.again => {
                    request.again = true;
                    self.moved.push((link.place, request));
                }
                Reply::Refused => self.done.push((exchange, Err("the server refused the question".to_string()))),
                Reply::Failed(error) => self.done.push((exchange, Err(error))),
            }
        }
        result
    }

    // ---- timers -----------------------------------------------------

    /// The time set for a link has come.
    pub fn check(&mut self, registry: &Registry, token: usize, now: Instant) {
        let Some(mut link) = self.links.remove(&token) else { return };
        if link.armed.is_some_and(|armed| now < armed) {
            // An earlier time was set after this one.
            self.links.insert(token, link);
            return;
        }
        link.armed = None;
        if now < link.due() {
            return self.keep(token, link);
        }
        let error = match &mut link.stage {
            Stage::Lookup { repeated } => {
                let repeat = !std::mem::replace(repeated, true);
                let host = self.targets.get(&link.place).map(|target| target.peer().0.to_string()).unwrap_or_default();
                let key: NameKey = (link.place.0, host, link.asked_v6);
                if repeat {
                    let mut message = Vec::new();
                    for ask in self.asks.values().filter(|ask| ask.key == key) {
                        wire::upstream_query(&mut message, ask.id, &ask.question, false, false);
                        let _ = ask.socket.send(&message);
                    }
                    return self.keep(token, link);
                }
                self.close_asks(registry, &key);
                let error = format!("no bootstrap server told the address of {}", key.1);
                let result = self.unanswered(registry, token, &mut link, &key, error, now);
                self.after(registry, token, link, result, now);
                return self.settle(registry, now);
            }
            Stage::Connecting => "no connection in time",
            Stage::Tunnel(_) => "the proxy did not answer in time",
            Stage::Handshake => "no TLS handshake in time",
            Stage::Open if link.requests.is_empty() => {
                if let (Some(stream), Some(tls)) = (&mut link.stream, &mut link.tls) {
                    tls.send_close_notify();
                    let _ = tls.write_tls(stream);
                }
                return link.disconnect(registry);
            }
            Stage::Open => "the server stopped answering",
        };
        self.after(registry, token, link, Err(error.to_string()), now);
        self.settle(registry, now);
    }
}

/// True once the proxy has connected.
fn drive_tunnel(link: &mut Link) -> Result<bool, String> {
    let (Some(stream), Stage::Tunnel(tunnel)) = (&mut link.stream, &mut link.stage) else { return Ok(false) };
    let closed = || "the proxy closed the connection".to_string();
    let mut chunk = [0u8; 1024];
    loop {
        while !link.output.is_empty() {
            match stream.write(&link.output) {
                Ok(0) => return Err(closed()),
                Ok(written) => drop(link.output.drain(..written)),
                Err(err) if err.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) => return Err(format!("the proxy: {err}")),
            }
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err(closed()),
            Ok(len) => {
                if tunnel.feed(&chunk[..len], &mut link.output)? {
                    return Ok(true);
                }
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => return Ok(false),
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(format!("the proxy: {err}")),
        }
    }
}

/// The `Host` of a server over HTTPS.
fn authority(server: &SecureServer) -> String {
    let host = if server.host.contains(':') { format!("[{}]", server.host) } else { server.host.clone() };
    if server.port == 443 {
        host
    } else {
        format!("{host}:{}", server.port)
    }
}

fn tls_error(err: &rustls::Error) -> String {
    use rustls::CertificateError as Bad;
    match err {
        rustls::Error::InvalidCertificate(reason) => match reason {
            Bad::Expired | Bad::ExpiredContext { .. } => "the server's certificate has expired, or this host's clock is wrong".to_string(),
            Bad::NotValidYet | Bad::NotValidYetContext { .. } => "the server's certificate is not valid yet, or this host's clock is wrong".to_string(),
            Bad::UnknownIssuer => "the server's certificate is not from a CA this host trusts".to_string(),
            Bad::NotValidForName | Bad::NotValidForNameContext { .. } => "the server's certificate is for another name".to_string(),
            other => format!("the server's certificate is not valid: {other}"),
        },
        other => format!("TLS: {other}"),
    }
}
