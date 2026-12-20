//! The service thread: one event loop over the listening sockets, the
//! clients' TCP connections and the exchanges with upstream servers.
//!
//! A query is answered from the local names, then from the cache; on a
//! miss the rules block it or pick the upstream group it is forwarded to.
//! Everything here runs on the one thread, so nothing is locked. The loop sleeps without a timeout unless a forwarded query or
//! a client connection is waiting for something.

use std::cmp::Reverse;
use std::collections::hash_map::RandomState;
use std::collections::{BinaryHeap, HashMap};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use mio::net::{TcpListener, TcpStream, UdpSocket};
use mio::{Events, Interest, Poll, Registry, Token, Waker};
use socket2::{Domain, Protocol, Socket, Type};

use veer_plugin::service::{Inbox, Reply, ServiceThread};
use veer_plugin::{json, Error, Host, Result, Value};

use crate::cache::{Answer, Cache};
use crate::config::{Config, Listen, Strategy};
use crate::exits::Exits;
use crate::wire::{self, Asker, Edns, Query, Rejected, Response, FLAG_CD, FLAG_TC, HEADER_LEN, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_SERVFAIL};

const WAKE: Token = Token(usize::MAX);
const KIND_UDP: usize = 0;
const KIND_TCP: usize = 1;
const KIND_CLIENT: usize = 2;
const KIND_UPSTREAM: usize = 3;

/// How long a forwarded query may take before its askers get SERVFAIL.
pub const QUERY_DEADLINE: Duration = Duration::from_secs(5);
/// A repeated question finds its query still under way: ask upstream again
/// if the last send is at least this old.
const RESEND_AFTER: Duration = Duration::from_millis(800);
pub const MAX_INFLIGHT: usize = 512;
/// Every exchange with an upstream holds one socket. The limit keeps the
/// service well under the process's file descriptor limit.
const MAX_EXCHANGES: usize = 512;
const MAX_WAITERS: usize = 64;
pub const MAX_CLIENTS: usize = 64;
const CLIENT_IDLE: Duration = Duration::from_secs(10);
const CLIENT_OUTPUT_LIMIT: usize = 256 * 1024;
/// Datagrams taken from one socket before the others get their turn.
const UDP_BATCH: usize = 128;
const QUERY_BUFFER: usize = 4096;
/// The most servers one query walks through in turn.
const MAX_ORDER: usize = 16;
/// How long a server that kept a query waiting is asked after the others:
/// the first hold, doubled for each strike after it, up to the longest.
const FIRST_HOLD: Duration = Duration::from_secs(30);
const LONGEST_HOLD: Duration = Duration::from_secs(600);

/// What the plugin asks of the service.
pub enum Control {
    /// Run on this configuration; answers with the state of every listener.
    Configure(Box<Config>, Reply<Vec<ListenStatus>>),
    Stats(Reply<Value>),
    /// Resolve a question (in wire form) the way a client's would be.
    Lookup(Vec<u8>, Reply<Lookup>),
    /// Empty the cache; answers with the number of entries dropped.
    Flush(Reply<usize>),
    /// Where the addresses of `through_exit` groups go from now on.
    Exits(Option<Box<Exits>>, Reply<()>),
    /// Panic on the service thread, the way a bug would end it.
    #[cfg(test)]
    Panic,
}

/// One address the service is asked to listen on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenStatus {
    pub interface: String,
    pub address: SocketAddr,
    /// The bound addresses; `None` while a socket could not be opened.
    pub udp: Option<SocketAddr>,
    pub tcp: Option<SocketAddr>,
    pub error: String,
}

impl ListenStatus {
    pub fn listening(&self) -> bool {
        self.udp.is_some() && self.tcp.is_some()
    }
}

/// Where an answer came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Hosts,
    Cache,
    /// A rule set blocked the name.
    Blocked,
    Upstream,
    /// No upstream answered.
    Failed,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Hosts => "hosts",
            Source::Cache => "cache",
            Source::Blocked => "blocked",
            Source::Upstream => "upstream",
            Source::Failed => "failed",
        }
    }
}

/// The result of [`Control::Lookup`].
pub struct Lookup {
    pub source: Source,
    pub server: Option<SocketAddr>,
    /// The rule set that blocked the name.
    pub rule: Option<String>,
    /// The upstream group the query went to.
    pub group: Option<String>,
    /// For an answer of a group marked `through_exit`.
    pub exit: Option<LookupExit>,
    /// The answer as a client would get it over TCP.
    pub message: Vec<u8>,
    pub elapsed: Duration,
}

/// The addresses of an answer that belong behind a VPN exit, and how many of
/// them vpn_core's table has.
pub struct LookupExit {
    pub addresses: usize,
    pub held: usize,
    /// Why the table did not take one, as far as that is known.
    pub error: String,
}

/// Starts the service thread. It listens nowhere until it is configured.
pub fn start(host: &Host) -> Result<ServiceThread<Control>> {
    let poll = Poll::new().map_err(|err| Error::msg(format!("dns service: {err}")))?;
    let waker = Waker::new(poll.registry(), WAKE).map_err(|err| Error::msg(format!("dns service: {err}")))?;
    let thread_host = host.clone();
    ServiceThread::spawn(
        "dns",
        host,
        move || {
            let _ = waker.wake();
        },
        move |inbox| Server::new(poll, thread_host).run(inbox),
    )
}

struct Listener {
    listen: Listen,
    udp: Option<(usize, SocketAddr)>,
    tcp: Option<(usize, SocketAddr)>,
    error: String,
}

struct Client {
    stream: TcpStream,
    input: Vec<u8>,
    output: Vec<u8>,
    sent: usize,
    active: Instant,
    writing: bool,
}

fn push_frame(output: &mut Vec<u8>, message: &[u8]) -> bool {
    let Ok(len) = u16::try_from(message.len()) else {
        return false;
    };
    output.extend_from_slice(&len.to_be_bytes());
    output.extend_from_slice(message);
    true
}

impl Client {
    /// Writes what is queued. False when the connection must be closed.
    fn flush(&mut self, registry: &Registry, token: usize) -> bool {
        while self.sent < self.output.len() {
            match self.stream.write(&self.output[self.sent..]) {
                Ok(0) => return false,
                Ok(written) => self.sent += written,
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        if self.sent == self.output.len() {
            self.output.clear();
            self.sent = 0;
        } else if self.sent >= 65_536 {
            self.output.drain(..self.sent);
            self.sent = 0;
        }
        if self.output.len() - self.sent > CLIENT_OUTPUT_LIMIT {
            return false;
        }
        let waiting = self.sent < self.output.len();
        if waiting != self.writing {
            let interest = if waiting { Interest::READABLE | Interest::WRITABLE } else { Interest::READABLE };
            if registry.reregister(&mut self.stream, Token(token), interest).is_err() {
                return false;
            }
            self.writing = waiting;
        }
        true
    }
}

struct TcpExchange {
    stream: TcpStream,
    output: Vec<u8>,
    written: usize,
    input: Vec<u8>,
    connected: bool,
}

enum Link {
    Udp(UdpSocket),
    Tcp(Box<TcpExchange>),
}

/// One question put to one upstream server.
struct Exchange {
    query: u64,
    group: usize,
    /// The server's place in its group.
    server: usize,
    id: u16,
    sent: Instant,
    link: Link,
}

enum Verdict {
    /// Nothing usable yet.
    Wait,
    Answer(Vec<u8>, Response),
    /// The answer did not fit in UDP: ask the same server over TCP.
    Truncated,
    /// This server will not answer; with its response if it sent one.
    Failure(Option<Vec<u8>>),
}

enum Origin {
    Udp { listener: usize, peer: SocketAddr },
    Tcp { client: usize },
    Lookup { reply: Reply<Lookup>, started: Instant },
}

/// Someone waiting for a forwarded query.
struct Waiter {
    origin: Origin,
    id: u16,
    flags: u16,
    edns: Option<Edns>,
    question: Box<[u8]>,
}

impl Waiter {
    fn new(query: &Query, origin: Origin) -> Waiter {
        Waiter { origin, id: query.id, flags: query.flags, edns: query.edns, question: query.question.into() }
    }

    fn asker(&self) -> Asker<'_> {
        Asker { id: self.id, flags: self.flags, edns: self.edns, question: &self.question }
    }

    /// The same client asking again while its first query is under way.
    fn repeats(&self, other: &Waiter) -> bool {
        self.id == other.id
            && match (&self.origin, &other.origin) {
                (Origin::Udp { listener: a, peer: b }, Origin::Udp { listener: c, peer: d }) => a == c && b == d,
                (Origin::Tcp { client: a }, Origin::Tcp { client: b }) => a == b,
                _ => false,
            }
    }
}

/// A question under way upstream and everyone waiting for it.
struct Pending {
    key: Box<[u8]>,
    /// The upstream group asked.
    group: usize,
    question: Box<[u8]>,
    do_bit: bool,
    cd: bool,
    waiters: Vec<Waiter>,
    /// The tokens of the exchanges still open.
    exchanges: Vec<usize>,
    /// The servers in the order this query asks them, fixed when it starts.
    order: Order,
    /// The place in `order` of the next server to ask.
    next_server: usize,
    /// The exchange the next server's turn waits for.
    waiting: Option<usize>,
    /// When the next server in order is due.
    next_try: Instant,
    last_sent: Instant,
    /// The last response that was a failure (SERVFAIL, REFUSED and the like).
    failure: Option<Vec<u8>>,
}

/// Server indexes in the order one query asks them.
#[derive(Clone, Copy)]
struct Order {
    servers: [u8; MAX_ORDER],
    len: u8,
}

impl Order {
    fn len(&self) -> usize {
        self.len as usize
    }

    fn get(&self, at: usize) -> usize {
        self.servers[at] as usize
    }

    fn push(&mut self, server: usize) {
        if self.len() < MAX_ORDER {
            self.servers[self.len()] = server as u8;
            self.len += 1;
        }
    }
}

/// The servers that are not moved back come first, in their configured
/// order, then the moved-back ones, in their configured order.
fn server_order(servers: &[ServerStats], now: Instant) -> Order {
    let mut order = Order { servers: [0; MAX_ORDER], len: 0 };
    for demoted in [false, true] {
        for (index, server) in servers.iter().enumerate().take(MAX_ORDER) {
            if server.demoted(now) == demoted {
                order.push(index);
            }
        }
    }
    order
}

/// How long a server is moved back after its `strikes`-th strike in a row.
fn demotion_hold(strikes: u32) -> Duration {
    let doublings = strikes.saturating_sub(1).min(16);
    FIRST_HOLD.saturating_mul(1 << doublings).min(LONGEST_HOLD)
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum TimerKind {
    Deadline(u64),
    NextServer(u64),
    ClientIdle(usize),
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Timer {
    at: Instant,
    sequence: u64,
    kind: TimerKind,
}

struct ServerStats {
    address: SocketAddr,
    sent: u64,
    answered: u64,
    failed: u64,
    timeouts: u64,
    total_micros: u64,
    last_micros: u64,
    /// Times in a row the server kept a query waiting (strategy `order`).
    strikes: u32,
    /// Until then the server is asked after the others.
    demoted_until: Option<Instant>,
}

impl ServerStats {
    fn new(address: SocketAddr) -> ServerStats {
        ServerStats { address, sent: 0, answered: 0, failed: 0, timeouts: 0, total_micros: 0, last_micros: 0, strikes: 0, demoted_until: None }
    }

    fn demoted(&self, now: Instant) -> bool {
        self.demoted_until.is_some_and(|until| now < until)
    }
}

#[derive(Default)]
struct Stats {
    queries: u64,
    udp: u64,
    tcp: u64,
    local: u64,
    cache_hits: u64,
    cache_misses: u64,
    forwarded: u64,
    coalesced: u64,
    failed: u64,
    timeouts: u64,
    malformed: u64,
    dropped: u64,
    bogus: u64,
    tcp_retries: u64,
    blocked: u64,
    /// Per upstream group, per server.
    groups: Vec<Vec<ServerStats>>,
    /// Per rule set, in the order of `Config::rules`.
    rule_hits: Vec<u64>,
}

/// What became of a client's message.
enum Step<'a> {
    /// The answer is in `Server::out`.
    Answered(Source),
    /// To the upstream group with this index.
    Forward(Box<Query<'a>>, usize),
    Dropped,
}

struct Server {
    poll: Poll,
    host: Host,
    config: Config,
    cache: Cache,
    exits: Option<Box<Exits>>,
    listeners: Vec<Listener>,
    udp: HashMap<usize, UdpSocket>,
    tcp: HashMap<usize, TcpListener>,
    clients: HashMap<usize, Client>,
    exchanges: HashMap<usize, Exchange>,
    queries: HashMap<u64, Pending>,
    inflight: HashMap<Box<[u8]>, u64>,
    timers: BinaryHeap<Reverse<Timer>>,
    /// Sockets with datagrams left after their batch.
    backlog: Vec<usize>,
    last_token: usize,
    last_query: u64,
    last_timer: u64,
    ids: RandomState,
    id_counter: u64,
    /// The message being written: an answer for a client or a query for an
    /// upstream.
    out: Vec<u8>,
    stats: Stats,
    started: Instant,
    /// The rule set behind the last [`Source::Blocked`].
    last_block: usize,
}

/// A socket bound to `interface`, which is ignored where interfaces cannot
/// be bound to (anything but Linux).
fn upstream_socket(server: SocketAddr, kind: Type, protocol: Protocol, interface: &str) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(server), kind, Some(protocol))?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if !interface.is_empty() {
        socket.bind_device(Some(interface.as_bytes()))?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = interface;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn new_socket(listen: &Listen, kind: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(listen.address), kind, Some(protocol))?;
    if listen.address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    // Only what arrives on the interface itself reaches the socket: an
    // address of the LAN bridge is not served to a sender on the WAN side.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if !listen.interface.is_empty() {
        socket.bind_device(Some(listen.interface.as_bytes()))?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// What the listening sockets ask for as their receive buffer; the kernel
/// gives what its limit (`net.core.rmem_max`) allows.
const LISTEN_RECEIVE_BUFFER: usize = 1 << 20;

fn bind_udp(listen: &Listen) -> io::Result<UdpSocket> {
    let socket = new_socket(listen, Type::DGRAM, Protocol::UDP)?;
    // Queries that arrive while the thread is not running wait here; what
    // does not fit is dropped. The default holds about 10 ms of 20k qps.
    let _ = socket.set_recv_buffer_size(LISTEN_RECEIVE_BUFFER);
    socket.bind(&listen.address.into())?;
    Ok(UdpSocket::from_std(socket.into()))
}

fn bind_tcp(listen: &Listen) -> io::Result<TcpListener> {
    let socket = new_socket(listen, Type::STREAM, Protocol::TCP)?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&listen.address.into())?;
    socket.listen(128)?;
    Ok(TcpListener::from_std(socket.into()))
}

/// A connection to `server` under way.
fn connect_tcp(server: SocketAddr, interface: &str) -> io::Result<TcpStream> {
    if interface.is_empty() {
        return TcpStream::connect(server);
    }
    let socket = upstream_socket(server, Type::STREAM, Protocol::TCP, interface)?;
    match socket.connect(&server.into()) {
        Ok(()) => {}
        // EINPROGRESS (Linux) and WSAEWOULDBLOCK: the connection goes on.
        Err(err) if err.raw_os_error() == Some(115) || err.raw_os_error() == Some(10035) || err.kind() == ErrorKind::WouldBlock => {}
        Err(err) => return Err(err),
    }
    Ok(TcpStream::from_std(socket.into()))
}

fn open_udp_exchange(registry: &Registry, token: usize, server: SocketAddr, interface: &str, query: &[u8]) -> io::Result<UdpSocket> {
    // A socket of its own gives every exchange a source port of its own,
    // picked by the kernel: with the random ID, what a forged answer has
    // to guess.
    let local: SocketAddr = if server.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let socket = upstream_socket(server, Type::DGRAM, Protocol::UDP, interface)?;
    socket.bind(&local.into())?;
    let mut socket = UdpSocket::from_std(socket.into());
    socket.connect(server)?;
    registry.register(&mut socket, Token(token), Interest::READABLE)?;
    if let Err(err) = socket.send(query) {
        let _ = registry.deregister(&mut socket);
        return Err(err);
    }
    Ok(socket)
}

impl Server {
    fn new(poll: Poll, host: Host) -> Server {
        Server {
            poll,
            host,
            config: Config::default(),
            cache: Cache::new(0),
            exits: None,
            listeners: Vec::new(),
            udp: HashMap::new(),
            tcp: HashMap::new(),
            clients: HashMap::new(),
            exchanges: HashMap::new(),
            queries: HashMap::new(),
            inflight: HashMap::new(),
            timers: BinaryHeap::new(),
            backlog: Vec::new(),
            last_token: 0,
            last_query: 0,
            last_timer: 0,
            ids: RandomState::new(),
            id_counter: 0,
            out: Vec::with_capacity(QUERY_BUFFER),
            stats: Stats { groups: vec![Vec::new()], ..Stats::default() },
            started: Instant::now(),
            last_block: 0,
        }
    }

    fn run(mut self, inbox: Inbox<Control>) {
        let mut events = Events::with_capacity(256);
        while !inbox.stopping() {
            let now = Instant::now();
            let timeout = if self.backlog.is_empty() { self.timers.peek().map(|Reverse(timer)| timer.at.saturating_duration_since(now)) } else { Some(Duration::ZERO) };
            if let Err(err) = self.poll.poll(&mut events, timeout) {
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                self.host.error(&format!("dns service: poll failed: {err}"));
                return;
            }
            let now = Instant::now();
            for token in std::mem::take(&mut self.backlog) {
                self.udp_ready(token, now);
            }
            for event in events.iter() {
                let token = event.token();
                if token == WAKE {
                    continue;
                }
                match token.0 & 3 {
                    KIND_UDP => self.udp_ready(token.0, now),
                    KIND_TCP => self.accept(token.0, now),
                    KIND_CLIENT => self.client_ready(token.0, now),
                    _ => self.exchange_ready(token.0, now),
                }
            }
            while let Some(control) = inbox.try_recv() {
                self.control(control, Instant::now());
            }
            self.fire_timers(Instant::now());
        }
    }

    fn token(&mut self, kind: usize) -> usize {
        self.last_token += 1;
        (self.last_token << 2) | kind
    }

    fn timer(&mut self, at: Instant, kind: TimerKind) {
        self.last_timer += 1;
        self.timers.push(Reverse(Timer { at, sequence: self.last_timer, kind }));
    }

    /// A message ID an outsider cannot predict.
    fn message_id(&mut self) -> u16 {
        self.id_counter = self.id_counter.wrapping_add(1);
        let mut hasher = self.ids.build_hasher();
        hasher.write_u64(self.id_counter);
        hasher.finish() as u16
    }

    // ---- control ----------------------------------------------------

    fn control(&mut self, control: Control, now: Instant) {
        match control {
            Control::Configure(config, reply) => reply.send(self.configure(*config, now)),
            Control::Stats(reply) => reply.send(self.stats_json(now)),
            Control::Flush(reply) => reply.send(self.cache.clear()),
            Control::Exits(exits, reply) => {
                self.set_exits(exits, now);
                reply.send(())
            }
            Control::Lookup(question, reply) => self.lookup(&question, reply, now),
            #[cfg(test)]
            Control::Panic => panic!("told to panic"),
        }
    }

    fn configure(&mut self, config: Config, now: Instant) -> Vec<ListenStatus> {
        let groups_changed = config.groups != self.config.groups;
        if groups_changed {
            // A query under way holds places in its group's server list:
            // those of groups that changed end.
            let changed = |group: usize| config.groups.get(group) != self.config.groups.get(group);
            let ended: Vec<u64> = self.queries.iter().filter(|(_, pending)| changed(pending.group)).map(|(query, _)| *query).collect();
            for query in ended {
                if let Some(pending) = self.queries.remove(&query) {
                    self.fail(pending, now);
                }
            }
            let mut old = std::mem::take(&mut self.stats.groups);
            self.stats.groups = config
                .groups
                .iter()
                .enumerate()
                .map(|(index, group)| match old.get_mut(index) {
                    Some(stats) if self.config.groups.get(index) == Some(group) => std::mem::take(stats),
                    _ => group.upstream.servers.iter().map(|address| ServerStats::new(*address)).collect(),
                })
                .collect();
        }
        let rules_changed = config.rules != self.config.rules;
        if rules_changed {
            // Abort in-flight queries so pre-rule upstream answers cannot
            // coalesce with post-rule requests or poison the cleared cache.
            let ended: Vec<u64> = self.queries.keys().copied().collect();
            for query in ended {
                if let Some(pending) = self.queries.remove(&query) {
                    self.fail(pending, now);
                }
            }
            // Counts follow their rule set by key.
            let old: HashMap<&str, u64> = self.config.rules.sets.iter().zip(&self.stats.rule_hits).map(|(set, hits)| (set.key.as_str(), *hits)).collect();
            self.stats.rule_hits = config.rules.sets.iter().map(|set| old.get(set.key.as_str()).copied().unwrap_or(0)).collect();
        }
        // A cached answer may come from a group a name no longer goes to,
        // or be for a name that is blocked now.
        if groups_changed || rules_changed || config.ttl != self.config.ttl {
            self.cache.clear();
        }
        self.cache.set_capacity(config.cache_entries);
        self.listen_on(&config.listen);
        self.config = config;
        self.listeners.iter().map(|listener| ListenStatus {
            interface: listener.listen.interface.clone(),
            address: listener.listen.address,
            udp: listener.udp.map(|(_, address)| address),
            tcp: listener.tcp.map(|(_, address)| address),
            error: listener.error.clone(),
        })
        .collect()
    }

    /// New maps have nothing of the answers given so far, and clients go on
    /// using those.
    fn set_exits(&mut self, exits: Option<Box<Exits>>, now: Instant) {
        self.exits = exits;
        if let Some(exits) = &mut self.exits {
            let clock = self.host.monotonic_ns();
            for (answer, left) in self.cache.answers(now).filter(|(answer, _)| answer.through_exit) {
                exits.hold(&answer.addresses(), left, clock);
            }
        }
    }

    /// Opens what is wanted and not open, closes what is open and not
    /// wanted, and leaves the rest alone.
    fn listen_on(&mut self, wanted: &[Listen]) {
        let mut current = std::mem::take(&mut self.listeners);
        let mut listeners = Vec::with_capacity(wanted.len());
        for listen in wanted {
            let mut listener = match current.iter().position(|listener| listener.listen == *listen) {
                Some(at) => current.swap_remove(at),
                None => Listener { listen: listen.clone(), udp: None, tcp: None, error: String::new() },
            };
            self.open(&mut listener);
            listeners.push(listener);
        }
        for listener in current {
            if let Some(mut socket) = listener.udp.and_then(|(token, _)| self.udp.remove(&token)) {
                let _ = self.poll.registry().deregister(&mut socket);
            }
            if let Some(mut socket) = listener.tcp.and_then(|(token, _)| self.tcp.remove(&token)) {
                let _ = self.poll.registry().deregister(&mut socket);
            }
        }
        self.listeners = listeners;
    }

    fn open(&mut self, listener: &mut Listener) {
        listener.error.clear();
        if listener.udp.is_none() {
            let token = self.token(KIND_UDP);
            let opened = bind_udp(&listener.listen).and_then(|mut socket| {
                self.poll.registry().register(&mut socket, Token(token), Interest::READABLE)?;
                Ok(socket)
            });
            match opened {
                Ok(socket) => {
                    listener.udp = Some((token, socket.local_addr().unwrap_or(listener.listen.address)));
                    self.udp.insert(token, socket);
                }
                Err(err) => listener.error = format!("udp: {err}"),
            }
        }
        if listener.tcp.is_none() {
            let token = self.token(KIND_TCP);
            let opened = bind_tcp(&listener.listen).and_then(|mut socket| {
                self.poll.registry().register(&mut socket, Token(token), Interest::READABLE)?;
                Ok(socket)
            });
            match opened {
                Ok(socket) => {
                    listener.tcp = Some((token, socket.local_addr().unwrap_or(listener.listen.address)));
                    self.tcp.insert(token, socket);
                }
                Err(err) if listener.error.is_empty() => listener.error = format!("tcp: {err}"),
                Err(_) => {}
            }
        }
    }

    fn lookup(&mut self, question: &[u8], reply: Reply<Lookup>, now: Instant) {
        let mut message = Vec::with_capacity(question.len() + 24);
        wire::upstream_query(&mut message, 0, question, false, false);
        match self.answer_locally(&message, false, now) {
            Step::Answered(source) => {
                let cached = wire::parse_query(&message).ok().filter(|_| source == Source::Cache).and_then(|query| {
                    let (answer, _) = self.cache.get(query.key.as_bytes(), now)?;
                    answer.through_exit.then(|| answer.addresses())
                });
                let exit = cached.map(|addresses| self.lookup_exit(&addresses));
                let rule = (source == Source::Blocked).then(|| self.config.rules.sets.get(self.last_block).map(|set| set.key.clone())).flatten();
                reply.send(Lookup { source, server: None, rule, group: None, exit, message: self.out.clone(), elapsed: Duration::ZERO })
            }
            Step::Dropped => reply.send(Lookup { source: Source::Failed, server: None, rule: None, group: None, exit: None, message: Vec::new(), elapsed: Duration::ZERO }),
            Step::Forward(query, group) => {
                let waiter = Waiter::new(&query, Origin::Lookup { reply, started: now });
                if let Some(Waiter { origin: Origin::Lookup { reply, .. }, .. }) = self.forward(&query, group, waiter, now) {
                    let group = self.config.groups.get(group).map(|group| group.key.clone());
                    reply.send(Lookup { source: Source::Failed, server: None, rule: None, group, exit: None, message: self.out.clone(), elapsed: Duration::ZERO });
                }
            }
        }
    }

    fn lookup_exit(&self, addresses: &[std::net::IpAddr]) -> LookupExit {
        let held = self.exits.as_ref().map_or(0, |exits| addresses.iter().filter(|address| exits.holds(address)).count());
        LookupExit { addresses: addresses.len(), held, error: self.exits.as_ref().map(|exits| exits.error.clone()).unwrap_or_default() }
    }

    fn stats_json(&self, now: Instant) -> Value {
        let servers_json = |servers: &[ServerStats]| -> Vec<Value> {
            servers
                .iter()
                .map(|server| {
                    json!({
                    "server": server.address.to_string(),
                    "sent": server.sent,
                    "answered": server.answered,
                    "failed": server.failed,
                    "timeouts": server.timeouts,
                    "average_ms": server.total_micros.checked_div(server.answered).map_or(0.0, |avg| avg as f64 / 1000.0),
                    "last_ms": server.last_micros as f64 / 1000.0,
                    "demoted": server.demoted(now),
                    })
                })
                .collect()
        };
        let groups: Vec<Value> = self
            .config
            .groups
            .iter()
            .zip(&self.stats.groups)
            .map(|(group, servers)| {
                json!({
                    "key": group.key,
                    "strategy": group.upstream.strategy.as_str(),
                    "interface": group.upstream.interface,
                    "upstreams": servers_json(servers),
                })
            })
            .collect();
        let rules: Vec<Value> = self
            .config
            .rules
            .sets
            .iter()
            .zip(&self.stats.rule_hits)
            .map(|(set, hits)| json!({"key": set.key, "action": set.action.as_str(), "entries": set.entries(), "hits": hits}))
            .collect();
        json!({
            "exits": self.exits.as_ref().map(|exits| json!({"held": exits.held(), "written": exits.written, "failed": exits.failed, "error": exits.error})),
            "uptime_ms": now.saturating_duration_since(self.started).as_millis() as u64,
            "queries": self.stats.queries,
            "udp": self.stats.udp,
            "tcp": self.stats.tcp,
            "local": self.stats.local,
            "cache_hits": self.stats.cache_hits,
            "cache_misses": self.stats.cache_misses,
            "forwarded": self.stats.forwarded,
            "coalesced": self.stats.coalesced,
            "failed": self.stats.failed,
            "timeouts": self.stats.timeouts,
            "malformed": self.stats.malformed,
            "dropped": self.stats.dropped,
            "bogus": self.stats.bogus,
            "tcp_retries": self.stats.tcp_retries,
            "blocked": self.stats.blocked,
            "inflight": self.queries.len(),
            "clients": self.clients.len(),
            "cache": {"entries": self.cache.len(), "capacity": self.cache.capacity(), "evictions": self.cache.evictions()},
            // The default group's servers, as before there were groups.
            "upstreams": self.stats.groups.first().map(|servers| servers_json(servers)).unwrap_or_default(),
            "groups": groups,
            "rules": rules,
        })
    }

    // ---- clients ----------------------------------------------------

    /// Answers `message` from the local names or the cache into `out`, or
    /// says that it has to be forwarded. `udp` answers are cut down to
    /// what the client takes in one datagram.
    fn answer_locally<'a>(&mut self, message: &'a [u8], udp: bool, now: Instant) -> Step<'a> {
        self.stats.queries += 1;
        let query = match wire::parse_query(message) {
            Ok(query) => query,
            Err(Rejected::Drop) => {
                self.stats.malformed += 1;
                return Step::Dropped;
            }
            Err(Rejected::Reply { id, flags, rcode }) => {
                self.stats.malformed += 1;
                wire::header_only_reply(&mut self.out, id, flags, rcode);
                return Step::Answered(Source::Failed);
            }
        };
        let asker = query.asker();
        let source = if let Some(local) = (query.qclass == wire::CLASS_IN).then(|| self.config.hosts.answer(query.key.name(), query.qtype)).flatten() {
            wire::local_reply(&mut self.out, &asker, self.config.local_ttl, &local);
            self.stats.local += 1;
            Source::Hosts
        } else if let Some((answer, age)) = self.cache.get(query.key.as_bytes(), now) {
            answer.render(&mut self.out, &asker, age);
            self.stats.cache_hits += 1;
            Source::Cache
        } else {
            self.stats.cache_misses += 1;
            let mut group = 0;
            // Rules are read only after a miss: a hit costs no more than
            // without them, and the cache is emptied when they change.
            if query.qclass == wire::CLASS_IN && !self.config.rules.is_empty() {
                let decision = self.config.rules.decide(query.key.name());
                if let Some(allow) = decision.allow {
                    self.stats.rule_hits[allow] += 1;
                }
                if let Some(forward) = decision.forward {
                    self.stats.rule_hits[forward] += 1;
                    group = self.config.rules.sets[forward].group;
                }
                if let Some(block) = decision.block {
                    self.stats.rule_hits[block] += 1;
                    self.stats.blocked += 1;
                    self.last_block = block;
                    wire::blocked_reply(&mut self.out, &asker, query.qtype, self.config.block_response);
                    if udp && self.out.len() > asker.udp_limit() {
                        wire::empty_reply(&mut self.out, &asker, FLAG_TC, RCODE_NOERROR);
                    }
                    return Step::Answered(Source::Blocked);
                }
            }
            return Step::Forward(Box::new(query), group);
        };
        if udp && self.out.len() > asker.udp_limit() {
            wire::empty_reply(&mut self.out, &asker, FLAG_TC, RCODE_NOERROR);
        }
        Step::Answered(source)
    }

    fn udp_ready(&mut self, token: usize, now: Instant) {
        let Some(socket) = self.udp.remove(&token) else {
            return;
        };
        let mut buffer = [0u8; QUERY_BUFFER];
        let (mut taken, mut errors) = (0, 0);
        loop {
            if taken == UDP_BATCH {
                self.backlog.push(token);
                break;
            }
            match socket.recv_from(&mut buffer) {
                Ok((len, peer)) => {
                    taken += 1;
                    self.stats.udp += 1;
                    let answered = match self.answer_locally(&buffer[..len], true, now) {
                        Step::Answered(_) => true,
                        Step::Dropped => false,
                        Step::Forward(query, group) => {
                            let waiter = Waiter::new(&query, Origin::Udp { listener: token, peer });
                            self.forward(&query, group, waiter, now).is_some()
                        }
                    };
                    if answered && socket.send_to(&self.out, peer).is_err() {
                        self.stats.dropped += 1;
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                // An earlier answer bounced (the client's port is closed):
                // that says nothing about the datagrams still queued.
                Err(_) => {
                    errors += 1;
                    if errors > 16 {
                        break;
                    }
                }
            }
        }
        self.udp.insert(token, socket);
    }

    fn accept(&mut self, token: usize, now: Instant) {
        loop {
            let accepted = match self.tcp.get(&token) {
                Some(listener) => listener.accept(),
                None => return,
            };
            match accepted {
                Ok((mut stream, _)) => {
                    if self.clients.len() >= MAX_CLIENTS {
                        self.stats.dropped += 1;
                        continue;
                    }
                    let client = self.token(KIND_CLIENT);
                    if self.poll.registry().register(&mut stream, Token(client), Interest::READABLE).is_err() {
                        continue;
                    }
                    self.clients.insert(client, Client { stream, input: Vec::new(), output: Vec::new(), sent: 0, active: now, writing: false });
                    self.timer(now + CLIENT_IDLE, TimerKind::ClientIdle(client));
                    // The first query may have arrived with the connection.
                    self.client_ready(client, now);
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return,
            }
        }
    }

    fn client_ready(&mut self, token: usize, now: Instant) {
        let Some(mut client) = self.clients.remove(&token) else {
            return;
        };
        if self.client_read(&mut client, token, now) && client.flush(self.poll.registry(), token) {
            self.clients.insert(token, client);
        } else {
            let _ = self.poll.registry().deregister(&mut client.stream);
        }
    }

    /// Reads what the client sent and answers every whole query. False
    /// when the connection must be closed.
    fn client_read(&mut self, client: &mut Client, token: usize, now: Instant) -> bool {
        let mut chunk = [0u8; QUERY_BUFFER];
        loop {
            match client.stream.read(&mut chunk) {
                Ok(0) => return false,
                Ok(len) => {
                    client.input.extend_from_slice(&chunk[..len]);
                    client.active = now;
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => return true,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
            let mut at = 0;
            while let Some(header) = client.input.get(at..at + 2) {
                let len = u16::from_be_bytes([header[0], header[1]]) as usize;
                if len < HEADER_LEN {
                    return false;
                }
                let Some(message) = client.input.get(at + 2..at + 2 + len) else {
                    break;
                };
                self.stats.tcp += 1;
                let answered = match self.answer_locally(message, false, now) {
                    Step::Answered(_) => true,
                    Step::Dropped => false,
                    Step::Forward(query, group) => {
                        let waiter = Waiter::new(&query, Origin::Tcp { client: token });
                        self.forward(&query, group, waiter, now).is_some()
                    }
                };
                if answered && !push_frame(&mut client.output, &self.out) {
                    return false;
                }
                at += 2 + len;
                if client.output.len() - client.sent > CLIENT_OUTPUT_LIMIT {
                    return false;
                }
            }
            client.input.drain(..at);
        }
    }

    /// Queues `out` on a client's connection and writes what it takes.
    fn client_send(&mut self, token: usize) {
        let Some(client) = self.clients.get_mut(&token) else {
            return;
        };
        if !push_frame(&mut client.output, &self.out) || !client.flush(self.poll.registry(), token) {
            self.close_client(token);
        }
    }

    fn close_client(&mut self, token: usize) {
        if let Some(mut client) = self.clients.remove(&token) {
            let _ = self.poll.registry().deregister(&mut client.stream);
        }
    }

    // ---- forwarding -------------------------------------------------

    /// Puts `waiter` on the query for its question, starting one if none
    /// is under way. Returns the waiter when it cannot wait: then `out`
    /// holds the SERVFAIL for it.
    fn forward(&mut self, query: &Query, group: usize, waiter: Waiter, now: Instant) -> Option<Waiter> {
        if let Some(pending) = self.inflight.get(query.key.as_bytes()).and_then(|id| self.queries.get_mut(id)) {
            self.stats.coalesced += 1;
            if !pending.waiters.iter().any(|known| known.repeats(&waiter)) {
                if pending.waiters.len() >= MAX_WAITERS {
                    wire::empty_reply(&mut self.out, &waiter.asker(), 0, RCODE_SERVFAIL);
                    return Some(waiter);
                }
                pending.waiters.push(waiter);
            }
            // The first send may have been lost: a client that asks again
            // gets the question put upstream again.
            if now.saturating_duration_since(pending.last_sent) >= RESEND_AFTER {
                pending.last_sent = now;
                for token in &pending.exchanges {
                    if let Some(Exchange { id, link: Link::Udp(socket), .. }) = self.exchanges.get(token) {
                        wire::upstream_query(&mut self.out, *id, &pending.question, pending.do_bit, pending.cd);
                        let _ = socket.send(&self.out);
                    }
                }
            }
            return None;
        }
        let group = if group < self.config.groups.len() { group } else { 0 };
        let servers = self.config.groups[group].upstream.servers.len();
        let mut pending = Pending {
            key: query.key.as_bytes().into(),
            group,
            question: query.question.into(),
            do_bit: query.edns.is_some_and(|edns| edns.do_bit),
            cd: query.flags & FLAG_CD != 0,
            waiters: Vec::new(),
            exchanges: Vec::new(),
            order: server_order(&self.stats.groups[group], now),
            next_server: 0,
            waiting: None,
            next_try: now,
            last_sent: now,
            failure: None,
        };
        self.last_query += 1;
        let id = self.last_query;
        if self.queries.len() < MAX_INFLIGHT {
            match self.config.groups[group].upstream.strategy {
                Strategy::Race => {
                    for server in 0..servers {
                        self.start_udp_exchange(&mut pending, id, server, now);
                    }
                    pending.next_server = pending.order.len();
                }
                Strategy::Order => {
                    self.start_next_server(&mut pending, id, now);
                }
            }
        }
        if pending.exchanges.is_empty() {
            self.stats.failed += 1;
            wire::empty_reply(&mut self.out, &waiter.asker(), 0, RCODE_SERVFAIL);
            return Some(waiter);
        }
        self.stats.forwarded += 1;
        pending.waiters.push(waiter);
        self.inflight.insert(pending.key.clone(), id);
        self.queries.insert(id, pending);
        self.timer(now + self.config.query_deadline, TimerKind::Deadline(id));
        None
    }

    fn start_udp_exchange(&mut self, pending: &mut Pending, query: u64, server: usize, now: Instant) -> bool {
        if self.exchanges.len() >= MAX_EXCHANGES {
            return false;
        }
        let group = pending.group;
        let upstream = &self.config.groups[group].upstream;
        let (address, interface) = (upstream.servers[server], upstream.interface.clone());
        let token = self.token(KIND_UPSTREAM);
        let id = self.message_id();
        wire::upstream_query(&mut self.out, id, &pending.question, pending.do_bit, pending.cd);
        self.stats.groups[group][server].sent += 1;
        match open_udp_exchange(self.poll.registry(), token, address, &interface, &self.out) {
            Ok(socket) => {
                self.exchanges.insert(token, Exchange { query, group, server, id, sent: now, link: Link::Udp(socket) });
                pending.exchanges.push(token);
                true
            }
            Err(_) => {
                self.stats.groups[group][server].failed += 1;
                false
            }
        }
    }

    fn start_tcp_exchange(&mut self, pending: &mut Pending, query: u64, server: usize, now: Instant) -> bool {
        if self.exchanges.len() >= MAX_EXCHANGES {
            return false;
        }
        let token = self.token(KIND_UPSTREAM);
        let id = self.message_id();
        wire::upstream_query(&mut self.out, id, &pending.question, pending.do_bit, pending.cd);
        let mut output = Vec::with_capacity(self.out.len() + 2);
        push_frame(&mut output, &self.out);
        self.stats.tcp_retries += 1;
        let group = pending.group;
        let upstream = &self.config.groups[group].upstream;
        let connected = connect_tcp(upstream.servers[server], &upstream.interface).and_then(|mut stream| {
            self.poll.registry().register(&mut stream, Token(token), Interest::READABLE | Interest::WRITABLE)?;
            Ok(stream)
        });
        match connected {
            Ok(stream) => {
                let link = Link::Tcp(Box::new(TcpExchange { stream, output, written: 0, input: Vec::new(), connected: false }));
                self.exchanges.insert(token, Exchange { query, group, server, id, sent: now, link });
                pending.exchanges.push(token);
                true
            }
            Err(_) => {
                self.stats.groups[group][server].failed += 1;
                false
            }
        }
    }

    /// Asks the next server in order that can be asked, and sets the time
    /// for the one after it.
    fn start_next_server(&mut self, pending: &mut Pending, query: u64, now: Instant) -> bool {
        let servers = pending.order.len();
        while pending.next_server < servers {
            let server = pending.order.get(pending.next_server);
            pending.next_server += 1;
            if self.start_udp_exchange(pending, query, server, now) {
                pending.last_sent = now;
                pending.waiting = pending.exchanges.last().copied();
                if pending.next_server < servers {
                    pending.next_try = now + self.config.groups[pending.group].upstream.timeout;
                    self.timer(pending.next_try, TimerKind::NextServer(query));
                }
                return true;
            }
        }
        false
    }

    /// Under `order`, a server that kept a query waiting is asked after the
    /// others for a while; one strike per hold.
    fn strike(&mut self, group: usize, server: usize, now: Instant) {
        if self.config.groups.get(group).is_none_or(|group| group.upstream.strategy != Strategy::Order) {
            return;
        }
        let Some(stats) = self.stats.groups.get_mut(group).and_then(|servers| servers.get_mut(server)) else {
            return;
        };
        if !stats.demoted(now) {
            stats.strikes = stats.strikes.saturating_add(1);
            stats.demoted_until = Some(now + demotion_hold(stats.strikes));
        }
    }

    fn close_exchange(&mut self, mut exchange: Exchange) {
        let registry = self.poll.registry();
        let _ = match &mut exchange.link {
            Link::Udp(socket) => registry.deregister(socket),
            Link::Tcp(tcp) => registry.deregister(&mut tcp.stream),
        };
    }

    fn close_exchanges(&mut self, pending: &mut Pending) {
        for token in std::mem::take(&mut pending.exchanges) {
            if let Some(exchange) = self.exchanges.remove(&token) {
                self.close_exchange(exchange);
            }
        }
    }

    /// Whether `message` is the answer the exchange is waiting for.
    fn judge(&self, message: &[u8], query: u64, id: u16) -> Verdict {
        let Some(pending) = self.queries.get(&query) else {
            return Verdict::Failure(None);
        };
        let Some(response) = wire::parse_response(message) else {
            return Verdict::Wait;
        };
        if response.id != id || !wire::same_question(&message[HEADER_LEN..response.question_end], &pending.question) {
            return Verdict::Wait;
        }
        if response.flags & FLAG_TC != 0 {
            return Verdict::Truncated;
        }
        match response.rcode() {
            RCODE_NOERROR | RCODE_NXDOMAIN => Verdict::Answer(message.to_vec(), response),
            _ => Verdict::Failure(Some(message.to_vec())),
        }
    }

    fn read_udp_exchange(&mut self, socket: &UdpSocket, query: u64, id: u16) -> Verdict {
        let mut buffer = [0u8; QUERY_BUFFER];
        loop {
            match socket.recv(&mut buffer) {
                Ok(len) => match self.judge(&buffer[..len], query, id) {
                    // Not the answer: a stray datagram or a forgery.
                    Verdict::Wait => self.stats.bogus += 1,
                    verdict => return verdict,
                },
                Err(err) if err.kind() == ErrorKind::WouldBlock => return Verdict::Wait,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                // The server's port is closed, or the network is gone.
                Err(_) => return Verdict::Failure(None),
            }
        }
    }

    fn drive_tcp_exchange(&mut self, tcp: &mut TcpExchange, token: usize, query: u64, id: u16) -> Verdict {
        if !tcp.connected {
            match tcp.stream.take_error() {
                Ok(None) => {}
                _ => return Verdict::Failure(None),
            }
            match tcp.stream.peer_addr() {
                Ok(_) => tcp.connected = true,
                Err(err) if err.kind() == ErrorKind::NotConnected => return Verdict::Wait,
                Err(_) => return Verdict::Failure(None),
            }
        }
        while tcp.written < tcp.output.len() {
            match tcp.stream.write(&tcp.output[tcp.written..]) {
                Ok(0) => return Verdict::Failure(None),
                Ok(written) => tcp.written += written,
                Err(err) if err.kind() == ErrorKind::WouldBlock => return Verdict::Wait,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Verdict::Failure(None),
            }
            if tcp.written == tcp.output.len() && self.poll.registry().reregister(&mut tcp.stream, Token(token), Interest::READABLE).is_err() {
                return Verdict::Failure(None);
            }
        }
        let mut chunk = [0u8; QUERY_BUFFER];
        loop {
            if let Some(header) = tcp.input.get(..2) {
                let len = u16::from_be_bytes([header[0], header[1]]) as usize;
                if let Some(message) = tcp.input.get(2..2 + len) {
                    return match self.judge(message, query, id) {
                        // Over TCP there is nothing else to wait for.
                        Verdict::Wait | Verdict::Truncated => Verdict::Failure(None),
                        verdict => verdict,
                    };
                }
            }
            match tcp.stream.read(&mut chunk) {
                Ok(0) => return Verdict::Failure(None),
                Ok(len) => tcp.input.extend_from_slice(&chunk[..len]),
                Err(err) if err.kind() == ErrorKind::WouldBlock => return Verdict::Wait,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Verdict::Failure(None),
            }
        }
    }

    fn exchange_ready(&mut self, token: usize, now: Instant) {
        let Some(mut exchange) = self.exchanges.remove(&token) else {
            return;
        };
        let (query, id, group, server) = (exchange.query, exchange.id, exchange.group, exchange.server);
        let verdict = match &mut exchange.link {
            Link::Udp(socket) => self.read_udp_exchange(socket, query, id),
            Link::Tcp(tcp) => self.drive_tcp_exchange(tcp, token, query, id),
        };
        if let Verdict::Wait = verdict {
            self.exchanges.insert(token, exchange);
            return;
        }
        let was_udp = matches!(exchange.link, Link::Udp(_));
        let took = now.saturating_duration_since(exchange.sent).as_micros() as u64;
        self.close_exchange(exchange);
        // Any reply to our question shows the server is there.
        if matches!(verdict, Verdict::Answer(..) | Verdict::Truncated | Verdict::Failure(Some(_))) {
            if let Some(stats) = self.stats.groups.get_mut(group).and_then(|servers| servers.get_mut(server)) {
                stats.strikes = 0;
                stats.demoted_until = None;
            }
        }
        let Some(mut pending) = self.queries.remove(&query) else {
            return;
        };
        pending.exchanges.retain(|open| *open != token);
        match verdict {
            Verdict::Answer(message, response) => {
                let stats = &mut self.stats.groups[group][server];
                stats.answered += 1;
                stats.total_micros += took;
                stats.last_micros = took;
                self.complete(pending, &message, &response, server, now);
                return;
            }
            Verdict::Truncated if was_udp && self.start_tcp_exchange(&mut pending, query, server, now) => {}
            Verdict::Failure(Some(message)) => {
                self.stats.groups[group][server].failed += 1;
                pending.failure = Some(message);
            }
            _ => self.stats.groups[group][server].failed += 1,
        }
        // The servers after a failed one need not wait for their turn.
        if pending.exchanges.is_empty() {
            self.start_next_server(&mut pending, query, now);
        }
        if pending.exchanges.is_empty() {
            self.fail(pending, now);
        } else {
            self.queries.insert(query, pending);
        }
    }

    /// An upstream answered: everyone waiting gets the answer, and the
    /// cache keeps it if it may.
    fn complete(&mut self, mut pending: Pending, message: &[u8], response: &Response, server: usize, now: Instant) {
        self.inflight.remove(&pending.key);
        self.close_exchanges(&mut pending);
        let mut answer = Answer::from_response(message, response, &self.config.ttl);
        let upstream = self.config.groups.get(pending.group).map(|group| &group.upstream);
        let address = upstream.and_then(|upstream| upstream.servers.get(server)).copied();
        answer.through_exit = upstream.is_some_and(|upstream| upstream.through_exit);
        if let Some(exits) = self.exits.as_mut().filter(|_| answer.through_exit) {
            // Before anyone gets the answer and connects.
            exits.hold(&wire::addresses(message, response), answer.ttl(), self.host.monotonic_ns());
        }
        let key = std::mem::take(&mut pending.key);
        self.finish(pending, Some(&answer), Source::Upstream, address, now);
        self.cache.insert(&key, answer, now);
    }

    /// No upstream answered: everyone waiting gets the last failure a
    /// server sent, or SERVFAIL.
    fn fail(&mut self, mut pending: Pending, now: Instant) {
        self.inflight.remove(&pending.key);
        self.close_exchanges(&mut pending);
        self.stats.failed += 1;
        let answer = pending.failure.take().and_then(|message| wire::parse_response(&message).map(|response| Answer::from_response(&message, &response, &self.config.ttl)));
        self.finish(pending, answer.as_ref(), Source::Failed, None, now);
    }

    fn finish(&mut self, pending: Pending, answer: Option<&Answer>, source: Source, server: Option<SocketAddr>, now: Instant) {
        let group = self.config.groups.get(pending.group).map(|group| group.key.clone());
        let through_exit = answer.filter(|answer| answer.through_exit);
        for Waiter { origin, id, flags, edns, question } in pending.waiters {
            let asker = Asker { id, flags, edns, question: &question };
            match answer {
                Some(answer) => answer.render(&mut self.out, &asker, 0),
                None => wire::empty_reply(&mut self.out, &asker, 0, RCODE_SERVFAIL),
            }
            match origin {
                Origin::Udp { listener, peer } => {
                    if self.out.len() > asker.udp_limit() {
                        wire::empty_reply(&mut self.out, &asker, FLAG_TC, RCODE_NOERROR);
                    }
                    let sent = self.udp.get(&listener).is_some_and(|socket| socket.send_to(&self.out, peer).is_ok());
                    if !sent {
                        self.stats.dropped += 1;
                    }
                }
                Origin::Tcp { client } => self.client_send(client),
                Origin::Lookup { reply, started } => {
                    reply.send(Lookup {
                        source,
                        server,
                        rule: None,
                        group: group.clone(),
                        exit: through_exit.map(|answer| self.lookup_exit(&answer.addresses())),
                        message: self.out.clone(),
                        elapsed: now.saturating_duration_since(started),
                    });
                }
            }
        }
    }

    // ---- timers -----------------------------------------------------

    fn fire_timers(&mut self, now: Instant) {
        while self.timers.peek().is_some_and(|Reverse(timer)| timer.at <= now) {
            let Some(Reverse(timer)) = self.timers.pop() else {
                break;
            };
            match timer.kind {
                TimerKind::Deadline(query) => {
                    if let Some(pending) = self.queries.remove(&query) {
                        self.stats.timeouts += 1;
                        let silent: Vec<(usize, usize)> =
                            pending.exchanges.iter().filter_map(|token| self.exchanges.get(token)).map(|exchange| (exchange.group, exchange.server)).collect();
                        for (group, server) in silent {
                            if let Some(stats) = self.stats.groups.get_mut(group).and_then(|servers| servers.get_mut(server)) {
                                stats.timeouts += 1;
                            }
                            self.strike(group, server, now);
                        }
                        self.fail(pending, now);
                    }
                }
                TimerKind::NextServer(query) => {
                    // A failure may have moved on to the next server
                    // already and set a later time.
                    if let Some(mut pending) = self.queries.remove(&query) {
                        if pending.next_try <= now {
                            if let Some((group, server)) = pending.waiting.and_then(|token| self.exchanges.get(&token)).map(|exchange| (exchange.group, exchange.server)) {
                                self.strike(group, server, now);
                            }
                            self.start_next_server(&mut pending, query, now);
                        }
                        if pending.exchanges.is_empty() {
                            self.fail(pending, now);
                        } else {
                            self.queries.insert(query, pending);
                        }
                    }
                }
                TimerKind::ClientIdle(token) => {
                    if let Some(due) = self.clients.get(&token).map(|client| client.active + CLIENT_IDLE) {
                        if due <= now {
                            self.close_client(token);
                        } else {
                            self.timer(due, TimerKind::ClientIdle(token));
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
